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
use std::time::Duration;

use bytes::Bytes;
use zero_rs_client::{
    FrameLimits, GroupClient, IdemKey, Kind, Lsn, MAX_HOPS, Message, Outbound, Position, Refusal,
    RefusalCode, RefusalRoute, Reply,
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
        frame::put_server_hello(&mut out, &ServerHello::new()).unwrap();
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
                let server = ServerHello {
                    capabilities,
                    ..ServerHello::new()
                };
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
