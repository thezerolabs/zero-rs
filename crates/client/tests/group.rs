//! A group client refused `NotLeader` by a node that names another: what
//! it sends again to the node named, and what it returns.
//!
//! Two scripted servers on local sockets play the nodes of a group. The
//! first refuses every message as a backup does, naming the second. The
//! second answers every message, and tells the test of each before it
//! answers, so that what it has taken is known once a call returns.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use zero_rs_client::{
    FrameLimits, GroupClient, IdemKey, Kind, Lsn, Message, Outbound, Position, Refusal,
    RefusalCode, Reply,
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
