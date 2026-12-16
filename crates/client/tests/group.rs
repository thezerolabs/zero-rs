//! A group client refused `NotLeader` by a node that names another: what
//! it sends again to the node named, and what it returns.
//!
//! Two scripted servers on local sockets play the nodes of a group. The
//! first refuses every message as a backup does, naming the second. The
//! second answers every message, and tells the test of each before it
//! answers, so that what it has taken is known once a call returns.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::{
    DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES, DEFAULT_EXCEPTION_CACHE_TTL, FrameLimits, GroupClient,
    IdemKey, Kind, Lsn, MAX_HOPS, Message, Outbound, PartitionRule, Position, Refusal, RefusalCode,
    RefusalRoute, Reply,
};
use zr_wire::PREFACE;
use zr_wire::frame::{self, ClientFrame, ClientHello, Direction, FrameDecoder, ServerHello};

/// How long a scripted server waits for the client before it gives the
/// test up.
const PATIENCE: Duration = Duration::from_secs(20);

/// The server's end of one connection.
struct Conn {
    stream: TcpStream,
    decoder: FrameDecoder,
    buf: Vec<u8>,
    at: usize,
    len: usize,
}

impl Conn {
    /// Takes a connection, reads the bytes every client opens with and its
    /// hello, and answers with a server's hello of this version.
    fn open(stream: TcpStream) -> Conn {
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_write_timeout(Some(PATIENCE)).unwrap();
        stream.set_nodelay(true).unwrap();
        let mut conn = Conn {
            stream,
            decoder: FrameDecoder::new(Direction::ToServer, FrameLimits::default()),
            buf: vec![0; 64 * 1024],
            at: 0,
            len: 0,
        };
        let mut opening = [0u8; 4];
        conn.stream
            .read_exact(&mut opening)
            .expect("the client opens the connection");
        assert_eq!(opening, PREFACE);
        let Some(ClientFrame::Ping(body)) = conn.next() else {
            panic!("the client's hello comes first");
        };
        ClientHello::parse(&body).expect("the client's hello");
        let mut out = Vec::new();
        frame::put_server_hello(
            &mut out,
            &ServerHello {
                cluster_id: Some(1),
                ..ServerHello::new()
            },
        )
        .unwrap();
        conn.write(&out);
        conn
    }

    /// The next frame from the client, or `None` once it has gone.
    fn next(&mut self) -> Option<ClientFrame> {
        loop {
            let mut input = &self.buf[self.at..self.len];
            let frame = self
                .decoder
                .decode(&mut input)
                .expect("a well-formed frame from the client");
            self.at = self.len - input.len();
            if let Some(frame) = frame {
                return Some(ClientFrame::parse(frame).expect("a frame that decodes"));
            }
            self.at = 0;
            self.len = loop {
                match self.stream.read(&mut self.buf) {
                    Ok(n) => break n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break 0,
                    Err(error) => panic!("reading from the client: {error}"),
                }
            };
            if self.len == 0 {
                return None;
            }
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("writing to the client");
    }
}

/// A scripted node, and every message it has taken, as it took them.
struct Node {
    thread: JoinHandle<()>,
    seen: mpsc::Receiver<Message>,
}

impl Node {
    /// Starts a node that takes one connection and answers each message
    /// on it with what `answer` says, once it has told the test of it.
    fn start(answer: fn(&Message) -> Reply) -> (SocketAddr, Node) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a local port");
        let addr = listener.local_addr().unwrap();
        let (saw, seen) = mpsc::channel();
        let thread = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection from the client");
            let mut conn = Conn::open(stream);
            while let Some(frame) = conn.next() {
                let mut out = Vec::new();
                match frame {
                    ClientFrame::Message(message) => {
                        let request = message.request;
                        let reply = answer(&message);
                        saw.send(message).unwrap();
                        let max = FrameLimits::default().max_outbound();
                        frame::put_outbound(&mut out, &Outbound::new(request, reply), max).unwrap();
                    }
                    ClientFrame::Ping(body) => frame::put_pong(&mut out, &body).unwrap(),
                    other => panic!("the client sent {other:?}"),
                }
                conn.write(&out);
            }
        });
        (addr, Node { thread, seen })
    }

    /// What the node has taken that the test has not looked at yet.
    fn taken(&self) -> Vec<Message> {
        self.seen.try_iter().collect()
    }

    /// Waits until the client has gone and returns what the node took that
    /// the test had not looked at.
    fn done(self) -> Vec<Message> {
        let Node { thread, seen } = self;
        thread.join().expect("the node's script");
        seen.try_iter().collect()
    }
}

/// A backup's answer: not the primary, which is replica 1.
fn refuse(_: &Message) -> Reply {
    Reply::Refused(Refusal::not_leader(Some(1), "replica 1 is the primary"))
}

/// A primary's answer.
fn decide(message: &Message) -> Reply {
    let position = Position {
        partition: 0,
        lsn: Lsn(1),
    };
    match message.kind {
        Kind::Query => Reply::Answer {
            position,
            body: Bytes::from_static(b"0"),
        },
        Kind::Command => Reply::Accepted {
            position,
            body: Bytes::new(),
        },
        Kind::Signal => Reply::Signalled,
        other => panic!("the test sends no {other:?}"),
    }
}

/// A group of a backup, replica 0, and its primary, replica 1, and a client
/// of it that sends to the backup first.
fn group() -> (GroupClient, Node, Node) {
    let (at_backup, backup) = Node::start(refuse);
    let (at_primary, primary) = Node::start(decide);
    let mut client = GroupClient::new(vec![at_backup, at_primary]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!(client.node(), 0);
    (client, backup, primary)
}

/// What matters of a message to the node that takes it: not its request
/// id, which each connection gives its own.
fn what(message: &Message) -> (Kind, Bytes, Bytes, Bytes, Option<IdemKey>) {
    (
        message.kind,
        message.name.clone(),
        message.key.clone(),
        message.payload.clone(),
        message.idem,
    )
}

/// Sends `message`, which is not safe to send again, and checks that the
/// backup's refusal comes back, that the primary has taken nothing, and
/// that the next request goes straight to the primary, with no hop.
fn refused_and_not_sent_again(message: Message) {
    let (mut client, backup, primary) = group();
    let sent = what(&message);
    let reply = client.call(message).unwrap();
    match &reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader);
            assert_eq!(refusal.leader, Some(1));
        }
        other => panic!("expected the refusal, got {other:?}"),
    }
    assert!(primary.taken().is_empty(), "it was sent again");
    assert_eq!(client.hops(), 0);
    // The refusal still steers the client.
    assert_eq!(client.node(), 1);
    let answer = client.query("balance", "k", "").unwrap();
    assert!(matches!(answer, Reply::Answer { .. }), "{answer:?}");
    assert_eq!(client.hops(), 0);
    drop(client);
    let at_backup: Vec<_> = backup.done().iter().map(what).collect();
    assert_eq!(at_backup, [sent]);
    let at_primary: Vec<_> = primary.done().iter().map(|m| m.kind).collect();
    assert_eq!(at_primary, [Kind::Query]);
}

/// Sends `message`, which is safe to send again, and checks that it
/// reaches the primary once, by one hop, and that the primary's answer
/// comes back.
fn sent_again_once(message: Message) -> Reply {
    let (mut client, backup, primary) = group();
    let sent = what(&message);
    let reply = client.call(message).unwrap();
    assert_eq!(client.hops(), 1);
    assert_eq!(client.node(), 1);
    drop(client);
    let at_backup: Vec<_> = backup.done().iter().map(what).collect();
    let at_primary: Vec<_> = primary.done().iter().map(what).collect();
    assert_eq!(
        at_primary, at_backup,
        "the primary took what the backup did"
    );
    assert_eq!(at_backup, [sent]);
    reply
}

#[test]
fn a_command_without_an_idempotency_key_refused_not_leader_comes_back_and_is_not_sent_again() {
    refused_and_not_sent_again(Message::command(0, "deposit", "k", "1"));
}

#[test]
fn a_signal_refused_not_leader_comes_back_and_is_not_sent_again() {
    refused_and_not_sent_again(Message::signal(0, "note", "k", "hello"));
}

#[test]
fn a_query_refused_not_leader_is_sent_once_to_the_node_named() {
    let reply = sent_again_once(Message::query(0, "balance", "k", ""));
    assert!(matches!(reply, Reply::Answer { .. }), "{reply:?}");
}

#[test]
fn a_command_with_an_idempotency_key_refused_not_leader_is_sent_once_to_the_node_named() {
    let command = Message::command(0, "deposit", "k", "1").with_idem(IdemKey(7));
    let reply = sent_again_once(command);
    assert!(matches!(reply, Reply::Accepted { .. }), "{reply:?}");
}

/// Flexible scripted node supporting closures, custom server capability bits,
/// legacy hint-only code 13 output, and clean shutdown even when never dialed.
struct ScriptNode {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    seen: mpsc::Receiver<Message>,
}

impl ScriptNode {
    fn start(
        capabilities: u32,
        hint_only_not_leader: bool,
        answer: impl FnMut(&Message) -> Reply + Send + 'static,
    ) -> ScriptNode {
        let server = ServerHello {
            capabilities,
            cluster_id: Some(1),
            ..ServerHello::new()
        };
        ScriptNode::start_with_hello(server, hint_only_not_leader, answer)
    }

    fn start_with_hello(
        server: ServerHello,
        hint_only_not_leader: bool,
        mut answer: impl FnMut(&Message) -> Reply + Send + 'static,
    ) -> ScriptNode {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a local port");
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let (saw, seen) = mpsc::channel();
        let thread = thread::spawn(move || {
            loop {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                stream.set_read_timeout(Some(PATIENCE)).unwrap();
                stream.set_write_timeout(Some(PATIENCE)).unwrap();
                stream.set_nodelay(true).unwrap();
                let mut conn = Conn {
                    stream,
                    decoder: FrameDecoder::new(Direction::ToServer, FrameLimits::default()),
                    buf: vec![0; 64 * 1024],
                    at: 0,
                    len: 0,
                };
                let mut opening = [0u8; 4];
                if conn.stream.read_exact(&mut opening).is_err() {
                    continue;
                }
                assert_eq!(opening, PREFACE);
                let Some(ClientFrame::Ping(body)) = conn.next() else {
                    panic!("the client's hello comes first");
                };
                let client_hello = ClientHello::parse(&body).expect("the client's hello");
                assert_ne!(client_hello.capabilities & frame::CAP_NOT_LEADER, 0);
                assert_ne!(client_hello.capabilities & frame::CAP_MOVED, 0);
                let mut out = Vec::new();
                frame::put_server_hello(&mut out, &server).unwrap();
                conn.write(&out);

                while let Some(frame) = conn.next() {
                    let mut out = Vec::new();
                    match frame {
                        ClientFrame::Message(message) => {
                            let request = message.request;
                            let reply = answer(&message);
                            saw.send(message).unwrap();
                            let outbound = Outbound::new(request, reply);
                            if hint_only_not_leader {
                                let mut payload = Vec::new();
                                zr_gateway::codec::encode_outbound_hint_only(
                                    &outbound,
                                    &mut payload,
                                );
                                let frame_len = (payload.len() + 1) as u32;
                                out.extend_from_slice(&frame_len.to_le_bytes());
                                out.push(frame::OUTBOUND);
                                out.extend_from_slice(&payload);
                            } else {
                                let max = FrameLimits::default().max_outbound();
                                frame::put_outbound(&mut out, &outbound, max).unwrap();
                            }
                        }
                        ClientFrame::Ping(body) => frame::put_pong(&mut out, &body).unwrap(),
                        other => panic!("the client sent {other:?}"),
                    }
                    conn.write(&out);
                }
            }
        });
        ScriptNode {
            addr,
            stop,
            thread: Some(thread),
            seen,
        }
    }

    fn done(mut self) -> Vec<Message> {
        self.shutdown();
        self.seen.try_iter().collect()
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the scripted node panicked");
        }
    }
}

impl Drop for ScriptNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn answer_at(partition: u32, lsn: u64, msg: &Message) -> Reply {
    let position = Position {
        partition,
        lsn: Lsn(lsn),
    };
    match msg.kind {
        Kind::Query => Reply::Answer {
            position,
            body: Bytes::from_static(b"ok"),
        },
        Kind::Command => Reply::Accepted {
            position,
            body: Bytes::new(),
        },
        other => panic!("unexpected kind {other:?}"),
    }
}

#[test]
fn not_leader_tlv_address_redirects_to_learned_node_outside_initial_list() {
    let target = ScriptNode::start(frame::CAPABILITIES, false, |m| answer_at(5, 1, m));
    let target_addr = target.addr;
    let entry = ScriptNode::start(frame::CAPABILITIES, false, move |_| {
        let route = RefusalRoute::default()
            .with_address(target_addr.to_string())
            .with_epoch(4)
            .with_view(2)
            .with_members(vec![(9, target_addr.to_string())])
            .with_own(true);
        Reply::Refused(
            Refusal::not_leader(Some(9), "non-holder")
                .with_partition(5)
                .with_route(route),
        )
    });

    let mut client = GroupClient::new(vec![entry.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let reply = client.query("get", "k", "").unwrap();
    assert!(matches!(
        reply,
        Reply::Answer {
            position: Position { partition: 5, .. },
            ..
        }
    ));
    assert_eq!(client.hops(), 1);

    // Next request goes straight to the learned address with no extra hop.
    let second = client.command("put", "k", "v").unwrap();
    assert!(matches!(second, Reply::Accepted { .. }));
    assert_eq!(client.hops(), 1);
    drop(client);
    assert_eq!(entry.done().len(), 1);
    assert_eq!(target.done().len(), 2);
}

#[test]
fn moved_and_not_leader_share_one_hop_bound_and_learn_partition_hints() {
    let n2 = ScriptNode::start(frame::CAPABILITIES, false, |m| answer_at(7, 1, m));
    let n1 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::not_leader(Some(2), "backup").with_partition(7))
    });
    let n0 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::moved(Some(7), "key moved"))
    });

    let mut client = GroupClient::new(vec![n0.addr, n1.addr, n2.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!(client.max_hops(), MAX_HOPS);

    // n0 -> Moved(7) -> n1 -> NotLeader(2, partition 7) -> n2 -> Accepted (2 hops).
    let reply = client.command("put", "k", "v").unwrap();
    assert!(matches!(reply, Reply::Accepted { .. }));
    assert_eq!(client.hops(), 2);
    assert_eq!(client.node(), 2);

    // Forced back to n0, Moved(7) now jumps straight to n2 via learned hint (1 hop).
    client.set_node(0);
    let reply = client.query("get", "k", "").unwrap();
    assert!(matches!(reply, Reply::Answer { .. }));
    assert_eq!(client.hops(), 3);
    assert_eq!(client.node(), 2);

    drop(client);
    assert_eq!(n0.done().len(), 2);
    assert_eq!(n1.done().len(), 1);
    assert_eq!(n2.done().len(), 2);
}

#[test]
fn moved_without_partition_rotates_multi_node_and_stops_on_single_node() {
    let n1 = ScriptNode::start(frame::CAPABILITIES, false, |m| answer_at(1, 1, m));
    let n0 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::moved(None, "moved elsewhere"))
    });
    let mut client = GroupClient::new(vec![n0.addr, n1.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(matches!(
        client.query("get", "k", "").unwrap(),
        Reply::Answer { .. }
    ));
    assert_eq!(client.hops(), 1);
    drop(client);
    assert_eq!(n0.done().len(), 1);
    assert_eq!(n1.done().len(), 1);

    let solo = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::moved(None, "moved elsewhere"))
    });
    let mut one = GroupClient::new(vec![solo.addr]);
    one.set_read_timeout(Some(PATIENCE)).unwrap();
    let Reply::Refused(r) = one.query("get", "k", "").unwrap() else {
        panic!("expected Moved refusal");
    };
    assert_eq!(r.code, RefusalCode::Moved);
    assert_eq!(r.partition, None);
    assert_eq!(one.hops(), 0);
    drop(one);
    assert_eq!(solo.done().len(), 1);
}

#[test]
fn shared_hop_bound_stops_at_max_hops_and_returns_last_refusal() {
    let n0 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::moved(Some(3), "hop-from-0"))
    });
    let n1 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::not_leader(Some(2), "hop-from-1"))
    });
    let n2 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::moved(Some(3), "hop-from-2"))
    });

    let mut client = GroupClient::new(vec![n0.addr, n1.addr, n2.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    // Initial try on n0 -> hop 1 to n1 -> hop 2 to n2 -> hop 3 to n0 -> returns n0's refusal.
    let Reply::Refused(last) = client.query("get", "k", "").unwrap() else {
        panic!("expected refusal once hop bound is exhausted");
    };
    assert_eq!(last.code, RefusalCode::Moved);
    assert_eq!(last.partition, Some(3));
    assert_eq!(last.detail, "hop-from-0");
    assert_eq!(client.hops(), u64::from(MAX_HOPS));
    drop(client);
    assert_eq!(n0.done().len(), 2);
    assert_eq!(n1.done().len(), 1);
    assert_eq!(n2.done().len(), 1);
}

#[test]
fn moved_and_tlv_not_leader_are_never_retried_when_unsafe_and_other_refusals_stop() {
    for unsafe_msg in [
        Message::command(0, "deposit", "k", "1"),
        Message::signal(0, "note", "k", "hi"),
    ] {
        // Moved refusal on unsafe message: returned immediately, steers next call.
        let n1 = ScriptNode::start(frame::CAPABILITIES, false, |m| answer_at(4, 1, m));
        let n0 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
            Reply::Refused(Refusal::moved(Some(4), "key moved"))
        });
        let mut client = GroupClient::new(vec![n0.addr, n1.addr]);
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        let Reply::Refused(r) = client.call(unsafe_msg.clone()).unwrap() else {
            panic!("expected Moved");
        };
        assert_eq!(r.code, RefusalCode::Moved);
        assert_eq!(r.partition, Some(4));
        assert_eq!(client.hops(), 0);
        assert_eq!(client.node(), 1);
        drop(client);
        assert_eq!(n0.done().len(), 1);
        assert!(n1.done().is_empty(), "unsafe message must not be retried");

        // TLV NotLeader with field 1 address on unsafe message: never retried.
        let remote = ScriptNode::start(frame::CAPABILITIES, false, |m| answer_at(4, 1, m));
        let remote_addr = remote.addr;
        let entry = ScriptNode::start(frame::CAPABILITIES, false, move |_| {
            Reply::Refused(
                Refusal::not_leader(Some(7), "elsewhere")
                    .with_leader_address(remote_addr.to_string()),
            )
        });
        let mut client = GroupClient::new(vec![entry.addr]);
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        let Reply::Refused(r) = client.call(unsafe_msg).unwrap() else {
            panic!("expected NotLeader");
        };
        assert_eq!(r.code, RefusalCode::NotLeader);
        assert_eq!(client.hops(), 0);
        drop(client);
        assert_eq!(entry.done().len(), 1);
        assert!(
            remote.done().is_empty(),
            "unsafe message must not be retried"
        );
    }

    // Non-redirectable refusals are never retried even for safe queries.
    for refusal in [Refusal::overloaded(50), Refusal::no_such_position()] {
        let expected_code = refusal.code;
        let n1 = ScriptNode::start(frame::CAPABILITIES, false, |m| answer_at(0, 1, m));
        let n0 = ScriptNode::start(frame::CAPABILITIES, false, move |_| {
            Reply::Refused(refusal.clone())
        });
        let mut client = GroupClient::new(vec![n0.addr, n1.addr]);
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        let Reply::Refused(r) = client.query("get", "k", "").unwrap() else {
            panic!("expected refusal");
        };
        assert_eq!(r.code, expected_code);
        assert_eq!(client.hops(), 0);
        drop(client);
        assert_eq!(n0.done().len(), 1);
        assert!(n1.done().is_empty());
    }
}

#[test]
fn client_interoperates_with_older_server_lacking_cap_moved_and_sending_hint_only_code_13() {
    let old_caps = frame::CAP_BATCHES | frame::CAP_NOT_LEADER | frame::CAP_MARKS;
    let n1 = ScriptNode::start(old_caps, true, |m| answer_at(0, 1, m));
    let n0 = ScriptNode::start(old_caps, true, |_| {
        Reply::Refused(Refusal::not_leader(Some(1), "backup"))
    });
    let mut client = GroupClient::new(vec![n0.addr, n1.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let reply = client.query("get", "k", "").unwrap();
    assert!(matches!(reply, Reply::Answer { .. }));
    assert_eq!(client.hops(), 1);
    assert_eq!(client.node(), 1);
    drop(client);
    assert_eq!(n0.done().len(), 1);
    assert_eq!(n1.done().len(), 1);
}

#[test]
fn unroutable_not_leader_field_1_addresses_are_ignored_and_fall_back_to_leader() {
    let bad_addrs = [
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 7070)),
        SocketAddr::from((Ipv4Addr::new(224, 0, 0, 1), 7070)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    ];
    for bad in bad_addrs {
        // Without a replica hint, unroutable field 1 causes zero hops.
        let solo = ScriptNode::start(frame::CAPABILITIES, false, move |_| {
            Reply::Refused(
                Refusal::not_leader(None, "bad hint").with_leader_address(bad.to_string()),
            )
        });
        let mut client = GroupClient::new(vec![solo.addr]);
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        let Reply::Refused(r) = client.query("get", "k", "").unwrap() else {
            panic!("expected NotLeader");
        };
        assert_eq!(r.code, RefusalCode::NotLeader);
        assert_eq!(client.hops(), 0);
        drop(client);
        assert_eq!(solo.done().len(), 1);

        // With a replica hint, unroutable field 1 falls back to the leader index.
        let n1 = ScriptNode::start(frame::CAPABILITIES, false, |m| answer_at(2, 1, m));
        let n0 = ScriptNode::start(frame::CAPABILITIES, false, move |_| {
            Reply::Refused(
                Refusal::not_leader(Some(1), "bad addr good leader")
                    .with_leader_address(bad.to_string()),
            )
        });
        let mut client = GroupClient::new(vec![n0.addr, n1.addr]);
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        assert!(matches!(
            client.query("get", "k", "").unwrap(),
            Reply::Answer { .. }
        ));
        assert_eq!(client.hops(), 1);
        assert_eq!(client.node(), 1);
        drop(client);
        assert_eq!(n0.done().len(), 1);
        assert_eq!(n1.done().len(), 1);
    }
}

#[test]
fn failed_target_prunes_stale_partition_hint_for_future_moved_redirects() {
    // Dedicated one-shot listener for n2 that serves one Answer(partition=7)
    // and then immediately drops its connection and stops listening.
    let n2_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let n2_addr = n2_listener.local_addr().unwrap();
    let n2_thread = thread::spawn(move || {
        let (stream, _) = n2_listener.accept().unwrap();
        let mut conn = Conn::open(stream);
        if let Some(ClientFrame::Message(msg)) = conn.next() {
            let mut out = Vec::new();
            let reply = answer_at(7, 1, &msg);
            frame::put_outbound(
                &mut out,
                &Outbound::new(msg.request, reply),
                FrameLimits::default().max_outbound(),
            )
            .unwrap();
            conn.write(&out);
        }
        drop(conn);
        drop(n2_listener);
    });

    let n1 = ScriptNode::start(frame::CAPABILITIES, false, |m| answer_at(7, 2, m));
    let n0 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::moved(Some(7), "moved"))
    });

    let mut client = GroupClient::new(vec![n0.addr, n1.addr, n2_addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.set_node(2);
    // Learn partition 7 -> node 2.
    assert!(matches!(
        client.query("get", "k", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 7, .. },
            ..
        }
    ));
    n2_thread.join().unwrap();

    // Next call directly to node 2 fails and must prune partition 7 -> node 2.
    assert!(client.query("get", "k", "").is_err());

    // Now sending to node 0 receives Moved(7) and rotates to live node 1
    // rather than re-dialing dead node 2.
    client.set_node(0);
    let reply = client.query("get", "k", "").unwrap();
    assert!(matches!(
        reply,
        Reply::Answer {
            position: Position {
                partition: 7,
                lsn: Lsn(2),
            },
            ..
        }
    ));
    assert_eq!(client.node(), 1);
    drop(client);
    assert_eq!(n0.done().len(), 1);
    assert_eq!(n1.done().len(), 1);
}

#[test]
fn exception_cache_avoids_extra_hop_for_queries_commands_and_subscribes() {
    // n0 owns partition 1 ("home"), redirects "hot" -> Moved(7).
    // n1 owns partition 7 ("hot"), redirects "home" -> NotLeader(0, 1).
    let n0 = ScriptNode::start(frame::CAPABILITIES, false, |m| {
        if m.key.as_ref() == b"hot" {
            Reply::Refused(Refusal::moved(Some(7), "moved"))
        } else {
            answer_at(1, 1, m)
        }
    });
    let n1 = ScriptNode::start(frame::CAPABILITIES, false, |m| {
        if m.key.as_ref() == b"hot" {
            match m.kind {
                Kind::Subscribe => Reply::Subscribed {
                    mark: Position {
                        partition: 7,
                        lsn: Lsn(5),
                    }
                    .into(),
                },
                _ => answer_at(7, 5, m),
            }
        } else {
            Reply::Refused(Refusal::not_leader(Some(0), "not leader").with_partition(1))
        }
    });

    let mut client = GroupClient::new(vec![n0.addr, n1.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!(
        client.exception_cache_max_entries(),
        DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES
    );
    assert_eq!(client.exception_cache_ttl(), DEFAULT_EXCEPTION_CACHE_TTL);

    // First call to "hot" hits n0 -> Moved(7) -> n1 (1 hop), populating cache.
    assert!(matches!(
        client.command("put", "hot", "v").unwrap(),
        Reply::Accepted {
            position: Position { partition: 7, .. },
            ..
        }
    ));
    assert_eq!(client.hops(), 1);
    assert_eq!(client.cached_exception(b"hot"), Some(7));

    // Call normal key "home": moves default `client.node()` back to 0 without caching "home".
    assert!(matches!(
        client.query("get", "home", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 1, .. },
            ..
        }
    ));
    assert_eq!(client.node(), 0);
    assert_eq!(client.hops(), 2);
    assert_eq!(client.cached_exception(b"home"), None);

    // Now calling "hot" (query + subscribe) skips n0 and goes straight to n1 with 0 hops.
    assert!(matches!(
        client.query("get", "hot", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 7, .. },
            ..
        }
    ));
    assert!(matches!(
        client.call(Message::subscribe(0, "hot")).unwrap(),
        Reply::Subscribed { .. }
    ));
    assert_eq!(client.hops(), 2);
    // Unrelated "home" still goes straight to n0 with 0 hops.
    assert!(matches!(
        client.query("get", "home", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 1, .. },
            ..
        }
    ));
    assert_eq!(client.hops(), 2);

    drop(client);
    // n0 saw: initial "hot" (Moved), first "home", second "home" = 3 messages.
    assert_eq!(n0.done().len(), 3);
    // n1 saw: initial "hot", first "home" (NotLeader), cached query "hot", cached subscribe "hot" = 4.
    assert_eq!(n1.done().len(), 4);
}

#[test]
fn exception_cache_updates_on_stale_moved_and_invalidates_on_nameless_moved() {
    let moved_again = Arc::new(AtomicBool::new(false));
    let n1_moved = Arc::clone(&moved_again);
    let n0 = ScriptNode::start(frame::CAPABILITIES, false, |m| {
        if m.key.as_ref() == b"scope" {
            Reply::Refused(Refusal::moved(Some(1), "moved to 1"))
        } else {
            answer_at(0, 1, m)
        }
    });
    let n1 = ScriptNode::start(frame::CAPABILITIES, false, move |m| {
        if m.key.as_ref() == b"scope" {
            if n1_moved.load(Ordering::Acquire) {
                Reply::Refused(Refusal::moved(Some(2), "moved to 2"))
            } else {
                answer_at(1, 2, m)
            }
        } else {
            Reply::Refused(Refusal::not_leader(Some(0), "back to 0").with_partition(0))
        }
    });
    let drop_hint = Arc::new(AtomicBool::new(false));
    let n2_drop = Arc::clone(&drop_hint);
    let n2 = ScriptNode::start(frame::CAPABILITIES, false, move |m| {
        if m.key.as_ref() == b"scope" {
            if n2_drop.load(Ordering::Acquire) {
                Reply::Refused(Refusal::moved(None, "moved somewhere"))
            } else {
                answer_at(2, 3, m)
            }
        } else {
            Reply::Refused(Refusal::not_leader(Some(0), "back to 0").with_partition(0))
        }
    });

    let mut client = GroupClient::new(vec![n0.addr, n1.addr, n2.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();

    // Learn scope -> partition 1 on n1.
    assert!(matches!(
        client.query("get", "scope", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 1, .. },
            ..
        }
    ));
    assert_eq!(client.cached_exception(b"scope"), Some(1));
    assert_eq!(client.hops(), 1);

    // Move scope from partition 1 (n1) -> partition 2 (n2); stale cache gets corrected.
    moved_again.store(true, Ordering::Release);
    assert!(matches!(
        client.query("get", "scope", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 2, .. },
            ..
        }
    ));
    assert_eq!(client.cached_exception(b"scope"), Some(2));
    assert_eq!(client.hops(), 2);

    // Move default node back to 0, then verify scope hits n2 directly with 0 hops.
    assert!(matches!(
        client.query("get", "other", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 0, .. },
            ..
        }
    ));
    let hops_before = client.hops();
    assert!(matches!(
        client.query("get", "scope", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 2, .. },
            ..
        }
    ));
    assert_eq!(client.hops(), hops_before);

    // Moved(None) invalidates the cached entry (non-repeatable message returns immediately).
    drop_hint.store(true, Ordering::Release);
    let reply = client
        .call(Message::command(0, "put", "scope", "no-idem"))
        .unwrap();
    assert!(matches!(
        reply,
        Reply::Refused(Refusal {
            code: RefusalCode::Moved,
            partition: None,
            ..
        })
    ));
    assert_eq!(client.cached_exception(b"scope"), None);
}

#[test]
fn exception_cache_prefix_rule_and_partition_bound_from_server_hello() {
    let rule = PartitionRule::prefix(0x1F, 2).unwrap();
    let make_hello = || ServerHello {
        capabilities: frame::CAPABILITIES,
        partitions: Some(8),
        partition_rule: Some(rule),
        ..ServerHello::new()
    };
    let n0 = ScriptNode::start_with_hello(make_hello(), false, |m| {
        if m.key.starts_with(b"acme\x1Froom1") {
            Reply::Refused(Refusal::moved(Some(5), "moved"))
        } else if m.key.starts_with(b"acme\x1Foob") {
            // Out-of-range partition (>= 8): must not be cached.
            Reply::Refused(Refusal::moved(Some(99), "out of range"))
        } else {
            answer_at(0, 1, m)
        }
    });
    let n1 = ScriptNode::start_with_hello(make_hello(), false, |m| {
        if m.key.starts_with(b"acme\x1Froom1") {
            answer_at(5, 10, m)
        } else if m.key.starts_with(b"acme\x1Foob") {
            answer_at(3, 1, m)
        } else {
            Reply::Refused(Refusal::not_leader(Some(0), "home").with_partition(0))
        }
    });

    let mut client = GroupClient::new(vec![n0.addr, n1.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();

    // Learn exception for placement prefix "acme\x1Froom1" via sub-key "msgs".
    assert!(matches!(
        client.query("get", "acme\x1Froom1\x1Fmsgs", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 5, .. },
            ..
        }
    ));
    assert_eq!(client.partition_rule(), rule);
    assert_eq!(client.cached_exception(b"acme\x1Froom1"), Some(5));

    // Switch default node back to n0.
    assert!(matches!(
        client.query("get", "acme\x1Fhome\x1Fmsgs", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 0, .. },
            ..
        }
    ));
    let hops_before = client.hops();

    // Different sub-key sharing placement prefix "acme\x1Froom1" hits n1 with 0 hops.
    assert!(matches!(
        client
            .query("get", "acme\x1Froom1\x1Fpresence", "")
            .unwrap(),
        Reply::Answer {
            position: Position { partition: 5, .. },
            ..
        }
    ));
    assert_eq!(client.hops(), hops_before);

    // Out-of-range Moved(99) is ignored by the exception cache.
    assert!(matches!(
        client.query("get", "acme\x1Foob\x1Fmsgs", "").unwrap(),
        Reply::Answer {
            position: Position { partition: 3, .. },
            ..
        }
    ));
    assert_eq!(client.cached_exception(b"acme\x1Foob"), None);
}

#[test]
fn exception_cache_ttl_expiry_cap_disabled_and_loop_cutoff() {
    let n0 = ScriptNode::start(frame::CAPABILITIES, false, |m| {
        if m.key.starts_with(b"mv-") {
            Reply::Refused(Refusal::moved(Some(2), "moved"))
        } else {
            answer_at(0, 1, m)
        }
    });
    let n1 = ScriptNode::start(frame::CAPABILITIES, false, |m| {
        if m.key.starts_with(b"mv-") {
            answer_at(2, 1, m)
        } else {
            Reply::Refused(Refusal::not_leader(Some(0), "home").with_partition(0))
        }
    });

    // TTL expiry via injectable `call_at`.
    let mut client = GroupClient::new(vec![n0.addr, n1.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.set_exception_cache_ttl(Duration::from_secs(30));
    let t0 = Instant::now();
    client
        .call_at(Message::query(0, "get", "mv-a", ""), t0)
        .unwrap();
    client
        .call_at(Message::query(0, "get", "home", ""), t0)
        .unwrap();
    let hops_cached = client.hops();
    // Before TTL: 0 extra hops (and reply refreshes confirmation timestamp to t0 + 10s).
    client
        .call_at(
            Message::query(0, "get", "mv-a", ""),
            t0 + Duration::from_secs(10),
        )
        .unwrap();
    assert_eq!(client.hops(), hops_cached);
    // Past TTL from last confirmation (t0 + 10s + 30s = t0 + 40s): triggers 1 hop again.
    client
        .call_at(
            Message::query(0, "get", "mv-a", ""),
            t0 + Duration::from_secs(41),
        )
        .unwrap();
    assert_eq!(client.hops(), hops_cached + 1);

    // Bounded max_entries enforcement over wire.
    client.clear_exception_cache();
    client.set_exception_cache_max_entries(2);
    for k in ["mv-1", "mv-2", "mv-3", "mv-4"] {
        client.set_node(0);
        client.query("get", k, "").unwrap();
        assert!(client.exception_cache_len() <= 2);
    }
    assert_eq!(client.exception_cache_len(), 2);

    // max_entries == 0 disables caching completely.
    client.set_exception_cache_max_entries(0);
    assert_eq!(client.exception_cache_len(), 0);
    client.set_node(0);
    client.query("get", "mv-1", "").unwrap();
    assert_eq!(client.exception_cache_len(), 0);
    assert_eq!(client.cached_exception(b"mv-1"), None);

    // Loop combining Moved and NotLeader cuts off at unified MAX_HOPS = 3.
    let l0 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::moved(Some(1), "go 1"))
    });
    let l1 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::not_leader(Some(2), "go 2").with_partition(1))
    });
    let l2 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::moved(Some(0), "back to 0"))
    });
    let mut looper = GroupClient::new(vec![l0.addr, l1.addr, l2.addr]);
    looper.set_read_timeout(Some(PATIENCE)).unwrap();
    let res = looper.query("get", "loop-key", "").unwrap();
    assert!(matches!(
        res,
        Reply::Refused(Refusal {
            code: RefusalCode::Moved | RefusalCode::NotLeader,
            ..
        })
    ));
    assert_eq!(looper.hops(), u64::from(MAX_HOPS));
}

#[test]
fn carrier_only_idem_input_command_not_leader_refusal_is_returned_not_followed() {
    use std::sync::atomic::AtomicUsize;
    use zr_core::IdemDomain;

    let seen_n1 = Arc::new(AtomicUsize::new(0));
    let seen_n1_srv = seen_n1.clone();
    let n0 = ScriptNode::start(frame::CAPABILITIES, false, |_| {
        Reply::Refused(Refusal::not_leader(Some(1), "stepped down"))
    });
    let n1 = ScriptNode::start(frame::CAPABILITIES, false, move |_| {
        seen_n1_srv.fetch_add(1, Ordering::SeqCst);
        Reply::Accepted {
            position: Position {
                partition: 0,
                lsn: Lsn(1),
            },
            body: Bytes::new(),
        }
    });

    let mut group = GroupClient::new(vec![n0.addr, n1.addr]);
    group.set_read_timeout(Some(PATIENCE)).unwrap();
    let cmd = Message::command(0, "debit", "acct-1", "10")
        .with_idem_text(IdemDomain::Http, Bytes::from_static(b"order-42"));
    let reply = group.call(cmd).unwrap();
    assert!(
        matches!(
            reply,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                ..
            })
        ),
        "NotLeader refusal on carrier-only idem_input command must not be followed, got {reply:?}"
    );
    assert_eq!(group.hops(), 0);
    assert_eq!(seen_n1.load(Ordering::SeqCst), 0);
}
