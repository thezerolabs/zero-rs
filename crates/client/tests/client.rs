//! The client against a scripted server on a local socket.
//!
//! Each test starts a thread that accepts one connection and plays a script:
//! it reads the client's frames with the protocol's own decoder and writes
//! back what the script says. The two sides are never lined up by letting
//! time pass: the script and the test block on each other's bytes, or on a
//! channel.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Mutex, MutexGuard, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::{
    After, BatchCmd, BlobRef, Client, ClientConfig, ClientError, Fact, Follow, FrameLimits,
    IdemKey, Kind, Lsn, Mark, Message, Next, Outbound, Place, Position, Refusal, RefusalCode,
    Reply, RequestId,
};
use zr_wire::PREFACE;
use zr_wire::frame::{self, ClientFrame, ClientHello, Direction, FrameDecoder, ServerHello};

/// How long the scripted server waits for the client, or for the test,
/// before it gives the test up.
const PATIENCE: Duration = Duration::from_secs(20);

/// Held while a port is chosen, so that the test that needs a port with
/// nobody listening cannot have it taken by another test in between.
static PORTS: Mutex<()> = Mutex::new(());

fn ports() -> MutexGuard<'static, ()> {
    PORTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The server's end of one connection, driven by a script.
struct Peer {
    stream: TcpStream,
    decoder: FrameDecoder,
    buf: Vec<u8>,
    at: usize,
    len: usize,
}

impl Peer {
    /// Takes a connection, reads the bytes every client opens with and
    /// answers the client's hello with a server's of this version, which
    /// names every capability and none of its limits.
    fn new(stream: TcpStream) -> Peer {
        let (mut peer, _) = Peer::opened(stream);
        let mut out = Vec::new();
        frame::put_server_hello(&mut out, &ServerHello::new()).unwrap();
        peer.raw(&out);
        peer
    }

    /// Takes a connection and answers the client's hello as a server of
    /// the version before the hello does: as a ping, with a pong.
    fn older(stream: TcpStream) -> Peer {
        let (mut peer, hello) = Peer::opened(stream);
        peer.pong(&hello);
        peer
    }

    /// Takes a connection and reads the bytes every client opens with: the
    /// preface, and the ping that carries its hello, whose body it returns.
    fn opened(stream: TcpStream) -> (Peer, Bytes) {
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_write_timeout(Some(PATIENCE)).unwrap();
        stream.set_nodelay(true).unwrap();
        let mut peer = Peer {
            stream,
            decoder: FrameDecoder::new(Direction::ToServer, FrameLimits::default()),
            buf: vec![0; 64 * 1024],
            at: 0,
            len: 0,
        };
        let mut opening = [0u8; 4];
        peer.stream
            .read_exact(&mut opening)
            .expect("the client opens the connection");
        assert_eq!(opening, PREFACE);
        // Then it says hello, and waits for the server's.
        let ClientFrame::Ping(body) = peer.frame() else {
            panic!("the client's hello comes first");
        };
        let hello = ClientHello::parse(&body).expect("the client's hello");
        assert_eq!(hello.version, zr_wire::VERSION);
        (peer, body)
    }

    /// The next frame from the client, or `None` once the client has ended
    /// its side or gone away.
    fn try_frame(&mut self) -> Option<ClientFrame> {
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
                    // A signal that lands in the read is not the client.
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    // A client that goes away with replies it has not read
                    // resets the connection.
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break 0,
                    Err(error) => panic!("reading from the client: {error}"),
                }
            };
            if self.len == 0 {
                return None;
            }
        }
    }

    /// The next frame from the client, which has to come.
    fn frame(&mut self) -> ClientFrame {
        self.try_frame().expect("another frame from the client")
    }

    /// The next frame from the client, which has to be a message.
    fn message(&mut self) -> Message {
        match self.frame() {
            ClientFrame::Message(message) => message,
            other => panic!("expected a message, got {other:?}"),
        }
    }

    /// The next frame from the client, which has to be a batch: its shared
    /// credential and its messages.
    fn batch(&mut self) -> (Bytes, Vec<Message>) {
        match self.frame() {
            ClientFrame::MessageBatch {
                credential,
                messages,
            } => (credential, messages),
            other => panic!("expected a batch, got {other:?}"),
        }
    }

    /// Sends a reply or a push.
    fn reply(&mut self, request: RequestId, reply: Reply) {
        self.raw(&outbound_bytes(request, reply));
    }

    /// Answers a ping.
    fn pong(&mut self, body: &[u8]) {
        let mut out = Vec::new();
        frame::put_pong(&mut out, body).unwrap();
        self.raw(&out);
    }

    /// Says that the server is closing the connection.
    fn goaway(&mut self, code: RefusalCode, detail: &str) {
        let mut out = Vec::new();
        frame::put_goaway(&mut out, code, detail);
        self.raw(&out);
    }

    /// Sends bytes as they are.
    fn raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("writing to the client");
    }

    /// Ends the server's side and goes on taking what the client sends.
    fn end_writing(&mut self) {
        self.stream
            .shutdown(Shutdown::Write)
            .expect("ending the server's side");
    }

    /// Checks that the client ends its side without sending anything more.
    fn expect_end(&mut self) {
        if let Some(frame) = self.try_frame() {
            panic!("expected the client to be done, got {frame:?}");
        }
    }

    /// Closes the connection the way a server does: it ends its side and
    /// takes what the client still sends, so that nothing it sent itself is
    /// lost to a reset.
    fn close(mut self) {
        self.end_writing();
        while self.try_frame().is_some() {}
    }
}

/// The thread a script runs on.
struct Server {
    thread: JoinHandle<()>,
}

impl Server {
    /// Lets the client go, waits for the script to end and passes on its
    /// failures.
    fn done(self, client: Client) {
        drop(client);
        self.thread.join().expect("the server's script");
    }
}

/// Starts a server that plays `script` for the one connection it accepts.
fn serve<F>(script: F) -> (SocketAddr, Server)
where
    F: FnOnce(Peer) + Send + 'static,
{
    serve_as(Peer::new, script)
}

/// Starts a server that opens the one connection it accepts with `open`
/// and then plays `script` on it.
fn serve_as<F>(open: fn(TcpStream) -> Peer, script: F) -> (SocketAddr, Server)
where
    F: FnOnce(Peer) + Send + 'static,
{
    let listener = {
        let _ports = ports();
        TcpListener::bind("127.0.0.1:0").expect("a local port")
    };
    let addr = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("a connection from the client");
        script(open(stream));
    });
    (addr, Server { thread })
}

/// Starts a server that plays `script` and connects a client to it.
fn connect<F>(script: F) -> (Client, Server)
where
    F: FnOnce(Peer) + Send + 'static,
{
    let (addr, server) = serve(script);
    let client = Client::connect(addr).expect("connecting to the scripted server");
    (client, server)
}

fn at(lsn: u64) -> Position {
    Position {
        partition: 3,
        lsn: Lsn(lsn),
    }
}

fn push(topic: &'static str, lsn: u64, body: impl Into<Bytes>) -> Reply {
    Reply::Push {
        topic: Bytes::from_static(topic.as_bytes()),
        place: zr_core::Place::whole(at(lsn)),
        body: body.into(),
    }
}

/// A small message for when only its being there matters.
fn note() -> Message {
    Message::signal(0, "note", "k", "")
}

/// One reply or push, framed as a server sends it.
fn outbound_bytes(request: RequestId, reply: Reply) -> Vec<u8> {
    let mut out = Vec::new();
    let max = FrameLimits::default().max_outbound();
    frame::put_outbound(&mut out, &Outbound::new(request, reply), max).unwrap();
    out
}

/// Replies and pushes framed together, as a server sends them to a client
/// that has sent a batch.
fn outbound_batch_bytes(outbounds: &[Outbound]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::put_outbound_batch(&mut out, outbounds, &FrameLimits::default()).unwrap();
    out
}

/// The request ids of `messages`, in order.
fn ids(messages: &[Message]) -> Vec<RequestId> {
    messages.iter().map(|message| message.request).collect()
}

/// The protocol's own error inside an `io::Error`, if it carries one.
fn wire(error: &io::Error) -> Option<&ClientError> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
}

/// A generator that gives the same numbers on every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes(&mut self, n: u64) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn a_client_can_move_between_threads() {
    fn assert_send<T: Send>() {}
    assert_send::<Client>();
}

#[test]
fn connecting_sends_the_opening_bytes_and_nothing_else() {
    // The scripted server checks the opening bytes of every connection.
    let (client, server) = connect(|mut peer| peer.expect_end());
    assert_eq!(client.unsent(), 0);
    assert_eq!(client.waiting(), 0);
    assert_eq!(client.last_request(), 0);
    assert!(client.peer_addr().unwrap().ip().is_loopback());
    server.done(client);
}

#[test]
fn connecting_with_a_time_limit_works_the_same() {
    let (addr, server) = serve(|mut peer| {
        let ClientFrame::Ping(body) = peer.frame() else {
            panic!("expected a ping");
        };
        peer.pong(&body);
        peer.expect_end();
    });
    let mut client = Client::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    client.ping().unwrap();
    server.done(client);
}

#[test]
fn connecting_to_a_port_nobody_listens_on_fails() {
    let _ports = ports();
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    assert!(Client::connect(addr).is_err());
    assert!(Client::connect_timeout(&addr, Duration::from_secs(5)).is_err());
}

#[test]
fn every_kind_of_request_reaches_the_server_and_gets_its_reply() {
    let blob = BlobRef {
        hash: [7; 32],
        len: 5,
    };
    let (mut client, server) = connect(move |mut peer| {
        assert_eq!(
            peer.message(),
            Message::command(1, "deposit", "account-7", "100")
        );
        peer.reply(
            1,
            Reply::Accepted {
                position: at(3),
                body: "done".into(),
            },
        );

        assert_eq!(
            peer.message(),
            Message::command(2, "deposit", "account-7", "100").with_idem(IdemKey(99))
        );
        peer.reply(
            2,
            Reply::Rejected {
                body: "not enough".into(),
            },
        );

        assert_eq!(
            peer.message(),
            Message::query(3, "balance", "account-7", "")
        );
        peer.reply(
            3,
            Reply::Answer {
                position: at(4),
                body: "100".into(),
            },
        );

        assert_eq!(peer.message(), Message::signal(4, "typing", "room-1", "x"));
        peer.reply(4, Reply::Signalled);

        assert_eq!(peer.message(), Message::subscribe(5, "room-1"));
        peer.reply(
            5,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(4)),
            },
        );

        assert_eq!(peer.message(), Message::unsubscribe(5, "room-1"));
        peer.reply(5, Reply::Unsubscribed);

        assert_eq!(
            peer.frame(),
            ClientFrame::StoreBlob {
                request: 6,
                credential: Bytes::new(),
                data: Bytes::from_static(b"hello"),
            }
        );
        peer.reply(6, Reply::BlobStored { blob });

        assert_eq!(
            peer.frame(),
            ClientFrame::LoadBlob {
                request: 7,
                credential: Bytes::new(),
                blob
            }
        );
        peer.reply(
            7,
            Reply::Blob {
                blob,
                body: "hello".into(),
            },
        );

        let ClientFrame::Ping(body) = peer.frame() else {
            panic!("expected a ping");
        };
        assert_eq!(body.len(), 8);
        peer.pong(&body);

        // A message of the caller's own making, through `call`.
        let message = peer.message();
        assert_eq!(message.kind, Kind::Query);
        assert_eq!(message.request, 8);
        assert_eq!(message.after_position(), Some(at(4)));
        peer.reply(
            8,
            Reply::Answer {
                position: at(4),
                body: "100".into(),
            },
        );
        peer.expect_end();
    });

    assert_eq!(
        client.command("deposit", "account-7", "100").unwrap(),
        Reply::Accepted {
            position: at(3),
            body: "done".into(),
        }
    );
    assert_eq!(
        client
            .command_idem("deposit", "account-7", "100", IdemKey(99))
            .unwrap(),
        Reply::Rejected {
            body: "not enough".into(),
        }
    );
    assert_eq!(
        client.query("balance", "account-7", "").unwrap(),
        Reply::Answer {
            position: at(4),
            body: "100".into(),
        }
    );
    assert_eq!(
        client.signal("typing", "room-1", "x").unwrap(),
        Reply::Signalled
    );
    let (subscription, reply) = client.subscribe("room-1").unwrap();
    assert_eq!(subscription, 5);
    assert_eq!(
        reply,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(4))
        }
    );
    assert_eq!(
        client.unsubscribe(subscription, "room-1").unwrap(),
        Reply::Unsubscribed
    );
    assert_eq!(client.last_request(), 5);
    assert_eq!(
        client.store_blob(b"hello").unwrap(),
        Reply::BlobStored { blob }
    );
    assert_eq!(
        client.load_blob(&blob).unwrap(),
        Reply::Blob {
            blob,
            body: "hello".into(),
        }
    );
    assert_eq!(client.last_request(), 7);
    assert!(client.ping().unwrap() < PATIENCE);

    let mut message = Message::query(0, "balance", "account-7", "");
    message.after = Some(zr_gateway::After::Position(at(4)));
    assert_eq!(
        client.call(message).unwrap(),
        Reply::Answer {
            position: at(4),
            body: "100".into(),
        }
    );
    assert_eq!(client.waiting(), 0);
    server.done(client);
}

#[test]
fn a_refusal_is_a_reply_and_not_an_error() {
    let too_many = || Refusal::new(RefusalCode::RateLimited, "too many subscriptions");
    let (mut client, server) = connect(move |mut peer| {
        peer.message();
        peer.reply(1, Reply::Refused(Refusal::overloaded(250)));
        peer.message();
        peer.reply(2, Reply::Refused(too_many()));
        peer.expect_end();
    });
    assert_eq!(
        client.command("deposit", "account-7", "100").unwrap(),
        Reply::Refused(Refusal::overloaded(250))
    );
    let (subscription, reply) = client.subscribe("room-1").unwrap();
    assert_eq!(subscription, 2);
    assert_eq!(reply, Reply::Refused(too_many()));
    server.done(client);
}

#[test]
fn the_credential_goes_on_every_message_that_brings_none() {
    let (mut client, server) = connect(|mut peer| {
        for (request, credential) in [(1, ""), (2, "token-1"), (3, "its own"), (4, "token-1")] {
            let message = peer.message();
            assert_eq!(message.request, request);
            assert_eq!(message.credential, credential, "request {request}");
            peer.reply(request, Reply::Signalled);
        }
        let message = peer.message();
        assert_eq!(message.kind, Kind::Subscribe);
        assert_eq!(message.credential, "token-2");
        peer.reply(
            5,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1)),
            },
        );
        let message = peer.message();
        assert_eq!(message.credential, "");
        peer.reply(6, Reply::Signalled);
        peer.expect_end();
    });
    client.signal("note", "k", "").unwrap();
    client.set_credential("token-1");
    client.signal("note", "k", "").unwrap();
    client.call(note().with_credential("its own")).unwrap();
    client.signal("note", "k", "").unwrap();
    client.set_credential(Bytes::from_static(b"token-2"));
    client.subscribe("k").unwrap();
    client.set_credential("");
    client.signal("note", "k", "").unwrap();
    server.done(client);
}

#[test]
fn a_request_goes_out_at_once_unless_told_to_wait() {
    let (mut client, server) = connect(|mut peer| {
        assert_eq!(peer.message().request, 1);
        peer.reply(1, Reply::Signalled);
        peer.expect_end();
    });
    assert_eq!(client.send(note()).unwrap(), 1);
    assert_eq!(client.unsent(), 0);
    assert_eq!(
        client.recv().unwrap(),
        Outbound {
            request: 1,
            reply: Reply::Signalled,
            promised: None,
        }
    );
    server.done(client);
}

#[test]
fn requests_gathered_into_one_flush_are_answered_in_any_order() {
    const COUNT: u64 = 100;
    let answer = |request: u64| Reply::Answer {
        position: at(request),
        body: format!("answer {request}").into(),
    };
    let (mut client, server) = connect(move |mut peer| {
        for request in 1..=COUNT {
            let message = peer.message();
            assert_eq!(message.request, request);
            assert_eq!(message.payload, format!("question {request}"));
        }
        // The last one asked is the first one answered.
        for request in (1..=COUNT).rev() {
            peer.reply(request, answer(request));
        }
        peer.expect_end();
    });

    client.set_autoflush(false);
    let mut gathered = Vec::new();
    for request in 1..=COUNT {
        let mut message = Message::query(0, "get", "k", format!("question {request}"));
        assert_eq!(client.send(message.clone()).unwrap(), request);
        message.request = request;
        frame::put_message(&mut gathered, &message, usize::MAX).unwrap();
    }
    assert_eq!(client.last_request(), COUNT);
    // All of it is still here, and goes out in one piece.
    assert_eq!(client.unsent(), gathered.len());
    client.flush().unwrap();
    assert_eq!(client.unsent(), 0);

    for request in (1..=COUNT).rev() {
        assert_eq!(
            client.recv().unwrap(),
            Outbound {
                request,
                reply: answer(request),
                promised: None,
            }
        );
    }
    server.done(client);
}

#[test]
fn a_batch_goes_out_in_one_frame_and_its_replies_may_come_back_in_one() {
    let answer = |request: u64| Reply::Answer {
        position: at(request),
        body: format!("answer {request}").into(),
    };
    let (mut client, server) = connect(move |mut peer| {
        let (credential, messages) = peer.batch();
        // The credential goes once, for the messages that bring none.
        assert_eq!(credential, "token");
        assert_eq!(ids(&messages), [1, 2, 3]);
        assert_eq!(messages[0].credential, "");
        assert_eq!(messages[1].credential, "its own");
        assert_eq!(messages[2].credential, "");
        assert_eq!(messages[2], Message::query(3, "get", "c", "third"));
        // Two answers in one frame, then one on its own.
        peer.raw(&outbound_batch_bytes(&[
            Outbound {
                request: 3,
                reply: answer(3),
                promised: None,
            },
            Outbound {
                request: 1,
                reply: answer(1),
                promised: None,
            },
        ]));
        peer.reply(2, answer(2));
        peer.expect_end();
    });
    client.set_credential("token");
    let mut batch = [
        Message::query(0, "get", "a", "first"),
        Message::query(0, "get", "b", "second").with_credential("its own"),
        Message::query(0, "get", "c", "third"),
    ];
    client.send_batch(&mut batch).unwrap();
    assert_eq!(ids(&batch), [1, 2, 3]);
    assert_eq!(client.last_request(), 3);
    assert_eq!(client.unsent(), 0);
    // The batch of answers is handed out one at a time.
    for request in [3, 1, 2] {
        assert_eq!(
            client.recv().unwrap(),
            Outbound {
                request,
                reply: answer(request),
                promised: None,
            }
        );
    }
    server.done(client);
}

#[test]
fn a_command_batch_returns_the_replies_in_the_order_of_the_commands() {
    let (mut client, server) = connect(|mut peer| {
        // What was gathered before the batch goes first.
        assert_eq!(peer.message().request, 1);
        let (credential, commands) = peer.batch();
        assert_eq!(credential, "");
        assert_eq!(
            commands,
            [
                Message::command(2, "deposit", "a", "1"),
                Message::command(3, "deposit", "b", "2").with_idem(IdemKey(7)),
                Message::command(4, "withdraw", "c", "3"),
            ]
        );
        peer.raw(&outbound_batch_bytes(&[
            Outbound {
                request: 4,
                reply: Reply::Rejected { body: "no".into() },
                promised: None,
            },
            Outbound {
                request: 1,
                reply: Reply::Signalled,
                promised: None,
            },
        ]));
        peer.reply(
            3,
            Reply::Refused(Refusal::new(RefusalCode::Unauthorized, "who?")),
        );
        peer.reply(
            2,
            Reply::Accepted {
                position: at(8),
                body: "ok".into(),
            },
        );
        peer.expect_end();
    });
    client.set_autoflush(false);
    client.send(note()).unwrap();
    let replies = client
        .command_batch(&[
            BatchCmd::new("deposit", "a", "1"),
            BatchCmd::new("deposit", "b", "2").with_idem(IdemKey(7)),
            BatchCmd::new("withdraw", "c", "3"),
        ])
        .unwrap();
    assert_eq!(
        replies,
        [
            Reply::Accepted {
                position: at(8),
                body: "ok".into(),
            },
            Reply::Refused(Refusal::new(RefusalCode::Unauthorized, "who?")),
            Reply::Rejected { body: "no".into() },
        ]
    );
    assert_eq!(client.last_request(), 4);
    // The reply that came for another request was kept.
    assert_eq!(client.waiting(), 1);
    assert_eq!(
        client.recv().unwrap(),
        Outbound {
            request: 1,
            reply: Reply::Signalled,
            promised: None,
        }
    );
    server.done(client);
}

#[test]
fn a_batch_the_limits_do_not_allow_is_not_sent_and_uses_up_no_ids() {
    let (mut client, server) = connect(|mut peer| {
        let (_, messages) = peer.batch();
        assert_eq!(messages.len(), 4096);
        assert_eq!(messages[0].request, 1);
        assert_eq!(messages[4095].request, 4096);
        peer.expect_end();
    });
    let refused = |error: io::Error| {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert!(matches!(wire(&error), Some(ClientError::Request(_))));
    };
    refused(client.send_batch(&mut []).unwrap_err());
    let mut too_many: Vec<Message> = (0..4097).map(|_| note()).collect();
    refused(client.send_batch(&mut too_many).unwrap_err());
    let too_large = FrameLimits::default().max_frame;
    let mut with_a_large_one = [
        note(),
        Message::signal(0, "note", "k", vec![0u8; too_large]),
    ];
    refused(client.send_batch(&mut with_a_large_one).unwrap_err());
    let error = client.command_batch(&[]).unwrap_err();
    refused(error);
    assert_eq!(client.unsent(), 0);
    assert_eq!(client.last_request(), 0);
    // The connection goes on, and the ids that were not used are the next
    // ones.
    let mut most: Vec<Message> = (0..4096).map(|_| note()).collect();
    client.send_batch(&mut most).unwrap();
    assert_eq!(client.last_request(), 4096);
    server.done(client);
}

#[test]
fn a_pipeline_waits_for_an_answer_before_it_goes_past_its_limit() {
    let (mut client, server) = connect(|mut peer| {
        assert_eq!(peer.message().request, 1);
        assert_eq!(peer.message().request, 2);
        // The client is at its limit: the third request comes only once
        // there is an answer.
        peer.reply(1, Reply::Signalled);
        assert_eq!(peer.message().request, 3);
        // A batch of two comes only once both fit.
        peer.reply(2, Reply::Signalled);
        peer.reply(3, Reply::Signalled);
        let (_, messages) = peer.batch();
        assert_eq!(ids(&messages), [4, 5]);
        peer.reply(5, Reply::Signalled);
        peer.reply(4, Reply::Signalled);
        peer.expect_end();
    });
    let mut pipeline = client.pipeline(2);
    assert_eq!(pipeline.max_in_flight(), 2);
    assert_eq!(pipeline.send(note()).unwrap(), 1);
    assert_eq!(pipeline.send(note()).unwrap(), 2);
    assert_eq!((pipeline.in_flight(), pipeline.waiting()), (2, 0));
    // The answer it waited for is kept for `recv`.
    assert_eq!(pipeline.send(note()).unwrap(), 3);
    assert_eq!((pipeline.in_flight(), pipeline.waiting()), (2, 1));
    let mut batch = [note(), note()];
    pipeline.send_batch(&mut batch).unwrap();
    assert_eq!((pipeline.in_flight(), pipeline.waiting()), (2, 3));
    let answered: Vec<RequestId> = (0..5).map(|_| pipeline.recv().unwrap().request).collect();
    assert_eq!(answered, [1, 2, 3, 5, 4]);
    assert_eq!((pipeline.in_flight(), pipeline.waiting()), (0, 0));
    server.done(client);
}

#[test]
fn in_a_pipeline_a_subscribe_is_answered_by_its_first_reply_and_pushes_do_not_count() {
    let (mut client, server) = connect(|mut peer| {
        assert_eq!(peer.message(), Message::subscribe(1, "room"));
        peer.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1)),
            },
        );
        peer.reply(1, push("room", 2, "hi"));
        assert_eq!(peer.message().request, 2);
        peer.reply(1, push("room", 3, "again"));
        peer.reply(2, Reply::Signalled);
        // The unsubscribe carries the id of the subscription it ends.
        assert_eq!(peer.message(), Message::unsubscribe(1, "room"));
        peer.reply(1, Reply::Unsubscribed);
        peer.expect_end();
    });
    let mut pipeline = client.pipeline(1);
    assert_eq!(pipeline.send(Message::subscribe(0, "room")).unwrap(), 1);
    assert_eq!(pipeline.send(note()).unwrap(), 2);
    assert_eq!(pipeline.send(Message::unsubscribe(1, "room")).unwrap(), 1);
    assert_eq!((pipeline.in_flight(), pipeline.waiting()), (1, 4));
    let mut got = Vec::new();
    while pipeline.in_flight() + pipeline.waiting() > 0 {
        got.push(pipeline.recv().unwrap());
    }
    assert_eq!(
        got,
        [
            Outbound {
                request: 1,
                reply: Reply::Subscribed {
                    mark: zr_core::Mark::whole(at(1))
                },
                promised: None,
            },
            Outbound {
                request: 1,
                reply: push("room", 2, "hi"),
                promised: None,
            },
            Outbound {
                request: 1,
                reply: push("room", 3, "again"),
                promised: None,
            },
            Outbound {
                request: 2,
                reply: Reply::Signalled,
                promised: None,
            },
            Outbound {
                request: 1,
                reply: Reply::Unsubscribed,
                promised: None,
            },
        ]
    );
    server.done(client);
}

#[test]
fn a_subscribe_after_a_position_carries_it_and_waits_only_for_the_first_reply() {
    let (mut client, server) = connect(|mut peer| {
        assert_eq!(
            peer.message(),
            Message::subscribe(1, "room").with_after(at(4))
        );
        peer.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(4)),
            },
        );
        peer.reply(1, push("room", 5, "missed"));
        peer.reply(1, push("room", 9, "live"));
        assert_eq!(peer.message(), Message::unsubscribe(1, "room"));
        peer.reply(1, Reply::Unsubscribed);

        // A position the server's log no longer holds.
        assert_eq!(
            peer.message(),
            Message::subscribe(2, "room").with_after(at(1))
        );
        peer.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1)),
            },
        );
        let lagged = Reply::Lagged {
            topic: Bytes::from_static(b"room"),
            position: at(3),
        };
        peer.reply(2, lagged);
        peer.expect_end();
    });

    let (subscription, reply) = client.subscribe_after("room", at(4)).unwrap();
    assert_eq!(subscription, 1);
    assert_eq!(
        reply,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(4))
        }
    );
    let pushed = |lsn: u64, body: &'static str| Outbound {
        request: 1,
        reply: push("room", lsn, body),
        promised: None,
    };
    assert_eq!(client.recv().unwrap(), pushed(5, "missed"));
    assert_eq!(client.recv().unwrap(), pushed(9, "live"));
    assert_eq!(
        client.unsubscribe(subscription, "room").unwrap(),
        Reply::Unsubscribed
    );

    let (subscription, reply) = client.subscribe_after("room", at(1)).unwrap();
    assert_eq!(subscription, 2);
    assert_eq!(
        reply,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(1))
        }
    );
    assert_eq!(
        client.recv().unwrap(),
        Outbound {
            request: 2,
            reply: Reply::Lagged {
                topic: Bytes::from_static(b"room"),
                position: at(3),
            },
            promised: None,
        }
    );
    assert_eq!(client.waiting(), 0);
    server.done(client);
}

#[test]
fn a_batch_of_replies_cut_anywhere_gives_none_of_them_and_then_an_error() {
    let replies = [
        Outbound {
            request: 1,
            reply: Reply::Answer {
                position: at(5),
                body: "first".into(),
            },
            promised: None,
        },
        Outbound {
            request: 2,
            reply: Reply::Signalled,
            promised: None,
        },
    ];
    let stream = outbound_batch_bytes(&replies);
    let end = stream.len();
    for cut in 0..=end {
        let part = stream[..cut].to_vec();
        let (mut client, server) = connect(move |mut peer| {
            peer.raw(&part);
            peer.close();
        });
        let mut got = Vec::new();
        let error = loop {
            match client.recv() {
                Ok(outbound) => got.push(outbound),
                Err(error) => break error,
            }
        };
        let whole = if cut == end {
            replies.to_vec()
        } else {
            Vec::new()
        };
        assert_eq!(got, whole, "cut at {cut}");
        let expected = if cut == 0 || cut == end {
            io::ErrorKind::ConnectionAborted
        } else {
            io::ErrorKind::UnexpectedEof
        };
        assert_eq!(error.kind(), expected, "cut at {cut}: {error}");
        server.done(client);
    }
}

#[test]
fn a_call_sends_what_was_gathered_and_keeps_what_arrives_for_others() {
    let (mut client, server) = connect(|mut peer| {
        for request in 1..=3 {
            assert_eq!(peer.message().request, request);
        }
        peer.reply(2, Reply::Signalled);
        peer.reply(1, Reply::Signalled);
        peer.reply(
            3,
            Reply::Answer {
                position: at(9),
                body: "third".into(),
            },
        );
        peer.expect_end();
    });
    client.set_autoflush(false);
    client.send(note()).unwrap();
    client.send(note()).unwrap();
    assert!(client.unsent() > 0);
    assert_eq!(
        client.query("get", "k", "").unwrap(),
        Reply::Answer {
            position: at(9),
            body: "third".into(),
        }
    );
    assert_eq!(client.unsent(), 0);
    // The two that came first were kept, in the order they came.
    assert_eq!(client.waiting(), 2);
    assert_eq!(client.recv().unwrap().request, 2);
    assert_eq!(client.recv().unwrap().request, 1);
    assert_eq!(client.waiting(), 0);
    server.done(client);
}

#[test]
fn pushes_come_through_between_the_replies() {
    let (mut client, server) = connect(|mut peer| {
        assert_eq!(peer.message(), Message::subscribe(1, "room-1"));
        peer.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(10)),
            },
        );
        peer.reply(1, push("room-1", 11, "one"));

        assert_eq!(peer.message().kind, Kind::Command);
        peer.reply(1, push("room-1", 12, "two"));
        peer.reply(
            2,
            Reply::Accepted {
                position: at(13),
                body: Bytes::new(),
            },
        );
        peer.reply(1, push("room-1", 13, "three"));

        // Pushes already on their way when the subscription is ended still
        // arrive, ahead of the reply that ends it.
        assert_eq!(peer.message(), Message::unsubscribe(1, "room-1"));
        peer.reply(1, push("room-1", 14, "four"));
        peer.reply(1, Reply::Unsubscribed);
        peer.expect_end();
    });
    let pushed = |lsn: u64, body: &'static str| Outbound {
        request: 1,
        reply: push("room-1", lsn, body),
        promised: None,
    };

    let (subscription, reply) = client.subscribe("room-1").unwrap();
    assert_eq!(subscription, 1);
    assert_eq!(
        reply,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10))
        }
    );

    // The command's reply is behind two pushes, which are kept.
    assert_eq!(
        client.command("post", "room-1", "hello").unwrap(),
        Reply::Accepted {
            position: at(13),
            body: Bytes::new(),
        }
    );
    assert_eq!(client.waiting(), 2);
    assert_eq!(client.recv().unwrap(), pushed(11, "one"));
    assert_eq!(client.recv().unwrap(), pushed(12, "two"));
    assert_eq!(client.waiting(), 0);
    assert_eq!(client.recv().unwrap(), pushed(13, "three"));

    assert_eq!(
        client.unsubscribe(subscription, "room-1").unwrap(),
        Reply::Unsubscribed
    );
    assert_eq!(client.waiting(), 1);
    assert_eq!(client.recv().unwrap(), pushed(14, "four"));
    server.done(client);
}

#[test]
fn a_goaway_ends_the_connection_and_says_why() {
    let (mut client, server) = connect(|mut peer| {
        peer.message();
        peer.goaway(RefusalCode::ShuttingDown, "restarting");
        peer.close();
    });
    let error = client.command("deposit", "account-7", "100").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(
        error.to_string(),
        "the server closed the connection: ShuttingDown: restarting"
    );
    assert_eq!(
        wire(&error),
        Some(&ClientError::GoneAway {
            code: RefusalCode::ShuttingDown,
            detail: "restarting".into(),
        })
    );

    // From here on every call says the same.
    let blob = BlobRef {
        hash: [0; 32],
        len: 0,
    };
    let later = [
        client.command("deposit", "account-7", "100").unwrap_err(),
        client.send(note()).unwrap_err(),
        client.recv().unwrap_err(),
        client.flush().unwrap_err(),
        client.subscribe("room-1").unwrap_err(),
        client.store_blob(b"x").unwrap_err(),
        client.load_blob(&blob).unwrap_err(),
        client.ping().unwrap_err(),
        client.finish().unwrap_err(),
    ];
    for error in later {
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            error.to_string(),
            "the server closed the connection: ShuttingDown: restarting"
        );
    }
    assert_eq!(client.last_request(), 1);
    server.done(client);
}

#[test]
fn a_goaway_with_a_code_from_a_newer_server_ends_the_connection_as_unknown() {
    let (mut client, server) = connect(|mut peer| {
        peer.message();
        peer.raw(&[4, 0, 0, 0, frame::GOAWAY, 200, b'b', b'y']);
        peer.close();
    });
    let error = client.command("deposit", "account-7", "100").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(
        error.to_string(),
        "the server closed the connection: Unknown: by"
    );
    assert_eq!(
        wire(&error),
        Some(&ClientError::GoneAway {
            code: RefusalCode::Unknown,
            detail: "by".into(),
        })
    );
    server.done(client);
}

#[test]
fn what_the_server_sent_before_a_goaway_is_still_received() {
    let (mut client, server) = connect(|mut peer| {
        for _ in 0..3 {
            peer.message();
        }
        peer.reply(2, Reply::Signalled);
        peer.reply(1, Reply::Signalled);
        peer.goaway(RefusalCode::Overloaded, "");
        peer.close();
    });
    for _ in 0..3 {
        client.send(note()).unwrap();
    }
    assert_eq!(client.recv().unwrap().request, 2);
    assert_eq!(client.recv().unwrap().request, 1);
    for _ in 0..2 {
        let error = client.recv().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            error.to_string(),
            "the server closed the connection: Overloaded"
        );
    }
    server.done(client);
}

#[test]
fn a_server_that_closes_inside_a_reply_is_reported() {
    let whole = outbound_bytes(
        1,
        Reply::Answer {
            position: at(1),
            body: vec![9u8; 1000].into(),
        },
    );
    // Inside the length, just before the type, inside the body, and one
    // byte short of the end.
    for cut in [1, 4, whole.len() / 2, whole.len() - 1] {
        let part = whole[..cut].to_vec();
        let (mut client, server) = connect(move |mut peer| {
            peer.message();
            peer.raw(&part);
            peer.close();
        });
        let error = client.query("get", "k", "").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}");
        assert_eq!(error.to_string(), "the connection ended inside a frame");
        assert_eq!(wire(&error), Some(&ClientError::Truncated));
        // And it stays that way.
        let error = client.recv().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}");
        assert_eq!(
            client.send(note()).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        server.done(client);
    }
}

#[test]
fn a_server_that_closes_without_a_word_is_reported() {
    let (mut client, server) = connect(|mut peer| {
        peer.message();
        peer.message();
        peer.reply(1, Reply::Signalled);
        peer.close();
    });
    client.send(note()).unwrap();
    client.send(note()).unwrap();
    assert_eq!(client.recv().unwrap().request, 1);
    for _ in 0..2 {
        let error = client.recv().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(error.to_string(), "the server closed the connection");
        assert_eq!(wire(&error), Some(&ClientError::Closed));
    }
    server.done(client);
}

#[test]
fn what_arrived_before_the_connection_ended_can_still_be_received() {
    let (mut client, server) = connect(|mut peer| {
        peer.message();
        peer.message();
        peer.reply(1, Reply::Signalled);
        peer.close();
    });
    client.send(note()).unwrap();
    // The reply to the call itself never comes.
    let error = client.signal("note", "k", "").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(client.waiting(), 1);
    assert_eq!(
        client.recv().unwrap(),
        Outbound {
            request: 1,
            reply: Reply::Signalled,
            promised: None,
        }
    );
    assert_eq!(
        client.recv().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    server.done(client);
}

#[test]
fn a_server_that_breaks_the_protocol_is_reported() {
    let mut long_pong = vec![18, 0, 0, 0, frame::PONG];
    long_pong.extend_from_slice(&[0; 17]);
    let cases: [(&str, Vec<u8>); 7] = [
        ("a frame of no length", vec![0, 0, 0, 0]),
        ("a type nobody knows", vec![1, 0, 0, 0, 9]),
        (
            "a length over every limit",
            vec![0xff, 0xff, 0xff, 0x7f, frame::OUTBOUND],
        ),
        (
            "a reply that does not decode",
            vec![2, 0, 0, 0, frame::OUTBOUND, 0xff],
        ),
        ("a pong longer than a ping may be", long_pong),
        // A code this version does not know is a goodbye all the same
        // (D303), but 0 is no code at all.
        ("a goodbye with no code", vec![2, 0, 0, 0, frame::GOAWAY, 0]),
        (
            "a goodbye whose text is not text",
            vec![3, 0, 0, 0, frame::GOAWAY, 1, 0xff],
        ),
    ];
    for (what, bytes) in cases {
        let (mut client, server) = connect(move |mut peer| {
            peer.message();
            peer.reply(1, Reply::Signalled);
            peer.raw(&bytes);
            peer.close();
        });
        client.send(note()).unwrap();
        // What was in order before it is still handed out.
        assert_eq!(client.recv().unwrap().request, 1, "{what}");
        let error = client.query("get", "k", "").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{what}: {error}");
        assert!(
            error
                .to_string()
                .starts_with("the server broke the protocol: "),
            "{what}: {error}"
        );
        assert!(
            matches!(wire(&error), Some(ClientError::Protocol(_))),
            "{what}"
        );
        let again = client.recv().unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::InvalidData, "{what}");
        assert_eq!(again.to_string(), error.to_string(), "{what}");
        server.done(client);
    }
}

#[test]
fn a_call_that_times_out_leaves_the_connection_usable() {
    let (answer_now, told) = mpsc::channel::<()>();
    let (mut client, server) = connect(move |mut peer| {
        assert_eq!(peer.message().request, 1);
        told.recv_timeout(PATIENCE)
            .expect("the test says when to answer");
        peer.reply(
            1,
            Reply::Answer {
                position: at(1),
                body: "late".into(),
            },
        );
        assert_eq!(peer.message().request, 2);
        peer.reply(2, Reply::Signalled);
        peer.expect_end();
    });
    client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let started = Instant::now();
    let error = client.query("get", "k", "").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "timed out waiting for the server");
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(wire(&error).is_none());
    assert_eq!(client.last_request(), 1);
    // Receiving times out the same way.
    assert_eq!(client.recv().unwrap_err().kind(), io::ErrorKind::TimedOut);

    // The request is still with the server, and its answer comes through
    // `recv` once it is there.
    client.set_read_timeout(None).unwrap();
    answer_now.send(()).unwrap();
    assert_eq!(
        client.recv().unwrap(),
        Outbound {
            request: 1,
            reply: Reply::Answer {
                position: at(1),
                body: "late".into(),
            },
            promised: None,
        }
    );
    assert_eq!(client.signal("note", "k", "").unwrap(), Reply::Signalled);
    server.done(client);
}

#[test]
fn a_timeout_of_zero_is_refused() {
    let (mut client, server) = connect(|mut peer| peer.expect_end());
    let zero = Some(Duration::ZERO);
    for error in [
        client.set_read_timeout(zero).unwrap_err(),
        client.set_write_timeout(zero).unwrap_err(),
        client.set_keepalive(zero).unwrap_err(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    client.set_read_timeout(None).unwrap();
    client.set_write_timeout(None).unwrap();
    client.set_keepalive(None).unwrap();
    client
        .set_write_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    // An interval too short to be meant is taken, and made longer.
    client.set_keepalive(Some(Duration::from_nanos(1))).unwrap();
    server.done(client);
}

#[test]
fn a_request_too_large_for_the_server_is_not_sent() {
    let (addr, server) = serve(|mut peer| {
        assert_eq!(peer.message(), Message::command(1, "put", "k", "small"));
        peer.reply(
            1,
            Reply::Accepted {
                position: at(1),
                body: Bytes::new(),
            },
        );
        peer.expect_end();
    });
    let config = ClientConfig {
        limits: FrameLimits {
            max_frame: 1024,
            max_blob_frame: 2048,
            ..FrameLimits::default()
        },
        ..ClientConfig::default()
    };
    let mut client = Client::from_stream(TcpStream::connect(addr).unwrap(), config).unwrap();

    let error = client.command("put", "k", vec![0u8; 4096]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .starts_with("the request cannot be sent: "),
        "{error}"
    );
    assert!(matches!(wire(&error), Some(ClientError::Request(_))));
    let error = client.store_blob(&[0u8; 4096]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(client.unsent(), 0);
    assert_eq!(client.last_request(), 0);

    // Neither took a request id or did the connection any harm.
    assert_eq!(
        client.command("put", "k", "small").unwrap(),
        Reply::Accepted {
            position: at(1),
            body: Bytes::new(),
        }
    );
    assert_eq!(client.last_request(), 1);
    server.done(client);
}

#[test]
fn replies_nobody_takes_are_held_to_a_limit_and_none_is_lost() {
    let (mut client, server) = connect(|mut peer| {
        for request in 1..=6 {
            assert_eq!(peer.message().request, request);
        }
        for request in 1..=6 {
            peer.reply(request, Reply::Signalled);
        }
        // Nothing but those six was ever sent.
        peer.expect_end();
    });
    client.set_max_queued(3);
    for _ in 0..5 {
        client.send(note()).unwrap();
    }

    // The sixth is a call. Its reply is behind five others, and only three
    // may wait.
    let error = client.signal("note", "k", "").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        error.to_string(),
        "3 replies and pushes are waiting to be received and the most allowed is 3"
    );
    assert!(wire(&error).is_none());
    assert_eq!(client.waiting(), 3);
    assert_eq!(client.last_request(), 6);

    // While the queue is full, a call does not even send.
    for error in [
        client.signal("note", "k", "").unwrap_err(),
        client.subscribe("k").unwrap_err(),
        client.store_blob(b"x").unwrap_err(),
        client.ping().map(|_| ()).unwrap_err(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }
    assert_eq!(client.last_request(), 6);
    assert_eq!(client.unsent(), 0);

    // Receiving takes the three that wait, then the rest from the
    // connection, with the reply to the call among them.
    for request in 1..=6 {
        assert_eq!(
            client.recv().unwrap(),
            Outbound {
                request,
                reply: Reply::Signalled,
                promised: None,
            }
        );
    }
    server.done(client);
}

#[test]
fn replies_nobody_takes_are_held_to_a_limit_of_bytes_as_well_and_none_is_lost() {
    const BODY: usize = 256 * 1024;
    let answer = |request: RequestId| Reply::Answer {
        position: at(request),
        body: vec![request as u8; BODY].into(),
    };
    let (mut client, server) = connect(move |mut peer| {
        for request in 1..=6 {
            assert_eq!(peer.message().request, request);
        }
        for request in 1..=6 {
            peer.reply(request, answer(request));
        }
        peer.expect_end();
    });
    // Room for many by their number, for two by their bytes.
    client.set_max_queued(100);
    client.set_max_queued_bytes(2 * BODY);
    for _ in 0..5 {
        client.send(Message::query(0, "get", "k", "")).unwrap();
    }

    // The sixth is a call, and its reply is behind five large ones.
    let error = client.query("get", "k", "").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
    assert!(wire(&error).is_none());
    assert_eq!(client.waiting(), 2);
    assert_eq!(client.last_request(), 6);

    for request in 1..=6 {
        assert_eq!(
            client.recv().unwrap(),
            Outbound {
                request,
                reply: answer(request),
                promised: None,
            }
        );
    }
    server.done(client);
}

#[test]
fn a_ping_waits_for_its_own_answer() {
    let (mut client, server) = connect(|mut peer| {
        let ClientFrame::Ping(body) = peer.frame() else {
            panic!("expected a ping");
        };
        // Answers to other pings, and a reply that happens to be on its
        // way, come first.
        peer.pong(b"");
        peer.pong(b"not this");
        peer.reply(77, Reply::Signalled);
        peer.pong(&body);
        peer.expect_end();
    });
    let took = client.ping().unwrap();
    assert!(took < PATIENCE);
    assert_eq!(client.waiting(), 1);
    assert_eq!(client.recv().unwrap().request, 77);
    server.done(client);
}

#[test]
fn a_long_wait_sends_pings_so_that_the_server_keeps_the_connection() {
    let (mut client, server) = connect(|mut peer| {
        assert_eq!(peer.message().request, 1);
        // The answer is held back until the client has shown twice that it
        // is still there.
        for _ in 0..2 {
            assert_eq!(peer.frame(), ClientFrame::Ping(Bytes::new()));
            peer.pong(b"");
        }
        peer.reply(1, Reply::Signalled);
        // A slow machine may fit another ping in before the answer is read.
        while let Some(frame) = peer.try_frame() {
            assert_eq!(frame, ClientFrame::Ping(Bytes::new()));
        }
    });
    client
        .set_keepalive(Some(Duration::from_millis(25)))
        .unwrap();
    let started = Instant::now();
    assert_eq!(client.signal("note", "k", "").unwrap(), Reply::Signalled);
    assert!(started.elapsed() >= Duration::from_millis(50));
    // The answers to those pings are nobody's business.
    assert_eq!(client.waiting(), 0);
    server.done(client);
}

#[test]
fn a_waiting_client_pings_within_a_third_of_the_idle_timeout_its_server_gives() {
    let (addr, server) = serve_as(
        |stream| {
            let (mut peer, _) = Peer::opened(stream);
            let hello = ServerHello {
                idle_timeout_ms: Some(300),
                ..ServerHello::new()
            };
            let mut out = Vec::new();
            frame::put_server_hello(&mut out, &hello).unwrap();
            peer.raw(&out);
            peer
        },
        |mut peer| {
            assert_eq!(peer.message().request, 1);
            // The answer is held back until the client has pinged twice,
            // which at the interval of 5 seconds it was given it would not
            // have done for 10.
            for _ in 0..2 {
                assert_eq!(peer.frame(), ClientFrame::Ping(Bytes::new()));
                peer.pong(b"");
            }
            peer.reply(1, Reply::Signalled);
            while let Some(frame) = peer.try_frame() {
                assert_eq!(frame, ClientFrame::Ping(Bytes::new()));
            }
        },
    );
    let mut client = Client::connect(addr).unwrap();
    client.set_keepalive(Some(Duration::from_secs(5))).unwrap();
    let started = Instant::now();
    assert_eq!(client.signal("note", "k", "").unwrap(), Reply::Signalled);
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(200), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    server.done(client);
}

#[test]
fn without_keepalive_a_waiting_client_sends_nothing() {
    let (mut client, server) = connect(|mut peer| peer.expect_end());
    client.set_keepalive(None).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    assert_eq!(client.recv().unwrap_err().kind(), io::ErrorKind::TimedOut);
    server.done(client);
}

#[test]
fn a_large_exchange_both_ways_does_not_get_stuck() {
    const COUNT: u64 = 64;
    const SIZE: usize = 512 * 1024;
    let (mut client, server) = connect(|mut peer| {
        // Answers each request as it comes, without a thought for whether
        // the client is reading: its writes simply wait, as a busy server's
        // would.
        for _ in 0..COUNT {
            let message = peer.message();
            peer.reply(
                message.request,
                Reply::Answer {
                    position: at(message.request),
                    body: message.payload,
                },
            );
        }
        peer.expect_end();
    });

    // 32 MiB go out before a single reply is taken, and as much comes back,
    // far more than the connection itself holds. The client gets through
    // by reading ahead whenever the server stops taking its requests.
    client.set_autoflush(false);
    client.set_max_read_ahead(64 * 1024 * 1024);
    let payload = Bytes::from(vec![0x5a; SIZE]);
    for _ in 0..COUNT {
        client
            .send(Message::query(0, "echo", "k", payload.clone()))
            .unwrap();
    }
    client.flush().unwrap();
    for request in 1..=COUNT {
        let outbound = client.recv().unwrap();
        assert_eq!(outbound.request, request);
        let Reply::Answer { position, body } = outbound.reply else {
            panic!("expected an answer");
        };
        assert_eq!(position, at(request));
        assert_eq!(body, payload);
    }
    server.done(client);
}

#[test]
fn a_client_that_has_to_receive_first_is_told_so_and_loses_nothing() {
    const PUSHES: u64 = 40;
    const PUSH_SIZE: usize = 8 * 1024;
    let (read_now, told) = mpsc::channel::<()>();
    let (total, counted) = mpsc::channel::<u64>();
    let (mut client, server) = connect(move |mut peer| {
        // Far more than the client reads ahead at its lowest setting.
        for n in 0..PUSHES {
            peer.reply(99, push("feed", n, vec![n as u8; PUSH_SIZE]));
        }
        // Takes no requests until the test says so.
        told.recv_timeout(PATIENCE)
            .expect("the test says when to read");
        let mut requests = 0;
        while let Some(frame) = peer.try_frame() {
            let ClientFrame::Message(message) = frame else {
                panic!("expected a message, got {frame:?}");
            };
            requests += 1;
            assert_eq!(message.request, requests);
            peer.reply(requests, Reply::Signalled);
        }
        let sent = counted
            .recv_timeout(PATIENCE)
            .expect("the test says how many it sent");
        assert_eq!(requests, sent);
    });

    client.set_max_read_ahead(0);
    let payload = Bytes::from(vec![1u8; 256 * 1024]);
    let mut sent = 0;
    let error = loop {
        assert!(sent < 400, "100 MiB went into a connection nobody reads");
        match client.send(Message::signal(0, "note", "k", payload.clone())) {
            Ok(request) => {
                sent += 1;
                assert_eq!(request, sent);
            }
            Err(error) => break error,
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
    assert!(
        error.to_string().contains("waiting to be received"),
        "{error}"
    );
    assert!(wire(&error).is_none());
    assert!(client.unsent() > 0);
    // A flush says the same for as long as nothing is received.
    assert_eq!(
        client.flush().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    // Receiving works all the while, and gets everything in order.
    for n in 0..PUSHES {
        assert_eq!(
            client.recv().unwrap(),
            Outbound {
                request: 99,
                reply: push("feed", n, vec![n as u8; PUSH_SIZE]),
                promised: None,
            }
        );
    }

    // Once the server reads again, what was queued goes out, all of it and
    // only once.
    read_now.send(()).unwrap();
    client.flush().unwrap();
    assert_eq!(client.unsent(), 0);
    for request in 1..=sent {
        assert_eq!(
            client.recv().unwrap(),
            Outbound {
                request,
                reply: Reply::Signalled,
                promised: None,
            }
        );
    }
    total.send(sent).unwrap();
    server.done(client);
}

#[test]
fn a_write_timeout_reports_a_server_that_takes_nothing() {
    let (read_now, told) = mpsc::channel::<()>();
    let (total, counted) = mpsc::channel::<u64>();
    let (mut client, server) = connect(move |mut peer| {
        told.recv_timeout(PATIENCE)
            .expect("the test says when to read");
        let mut requests = 0;
        while let Some(frame) = peer.try_frame() {
            let ClientFrame::Message(message) = frame else {
                panic!("expected a message, got {frame:?}");
            };
            requests += 1;
            assert_eq!(message.request, requests);
        }
        let sent = counted
            .recv_timeout(PATIENCE)
            .expect("the test says how many it sent");
        assert_eq!(requests, sent);
    });

    client
        .set_write_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    client.set_autoflush(false);
    let payload = Bytes::from(vec![1u8; 256 * 1024]);
    let mut sent = 0;
    // A connection that took nothing for 40 ms is not always full: the
    // kernel can still move what the server's side has room for, under one
    // segment, on a timer of its own, and then take more from the client.
    // On a busy machine that can fall within the next flush, which then
    // sends everything queued. So the client fills the connection until a
    // flush, too, times out; a few MiB fill it.
    let error = loop {
        let error = loop {
            assert!(sent < 400, "100 MiB went into a connection nobody reads");
            match client.send(Message::signal(0, "note", "k", payload.clone())) {
                Ok(_) => sent += 1,
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
        assert_eq!(error.to_string(), "timed out sending to the server");
        assert!(wire(&error).is_none());
        assert!(client.unsent() > 0);
        match client.flush() {
            Err(error) => break error,
            // The kernel took all that was queued.
            Ok(()) => assert_eq!(client.unsent(), 0),
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");

    // A call that waits is held to its own limit too, though it is the
    // sending that is stuck.
    client.set_write_timeout(None).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let started = Instant::now();
    let error = client.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert_eq!(error.to_string(), "timed out waiting for the server");
    assert!(started.elapsed() >= Duration::from_millis(60));
    client.set_read_timeout(None).unwrap();

    // The connection is as it was: once the server reads, the rest goes
    // out, all of it and only once.
    read_now.send(()).unwrap();
    client.flush().unwrap();
    assert_eq!(client.unsent(), 0);
    total.send(sent).unwrap();
    server.done(client);
}

#[test]
fn writing_to_a_server_that_has_said_goodbye_reports_the_goodbye() {
    let (finished, told) = mpsc::channel::<()>();
    let (mut client, server) = connect(move |mut peer| {
        peer.reply(5, Reply::Signalled);
        peer.goaway(RefusalCode::ShuttingDown, "going down for maintenance");
        peer.end_writing();
        // Takes nothing more, the way a server that is done does.
        told.recv_timeout(PATIENCE)
            .expect("the test says when it is finished");
    });

    // The client is only sending, so it learns of the goodbye when the
    // connection will take no more.
    let payload = Bytes::from(vec![7u8; 256 * 1024]);
    let mut sent = 0;
    let error = loop {
        assert!(sent < 400, "100 MiB went into a connection nobody reads");
        match client.send(Message::signal(0, "note", "k", payload.clone())) {
            Ok(_) => sent += 1,
            Err(error) => break error,
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    assert_eq!(
        error.to_string(),
        "the server closed the connection: ShuttingDown: going down for maintenance"
    );
    assert!(matches!(
        wire(&error),
        Some(ClientError::GoneAway {
            code: RefusalCode::ShuttingDown,
            ..
        })
    ));
    // What the server sent before it said so was kept.
    assert_eq!(
        client.recv().unwrap(),
        Outbound {
            request: 5,
            reply: Reply::Signalled,
            promised: None,
        }
    );
    assert_eq!(
        client.recv().unwrap_err().to_string(),
        "the server closed the connection: ShuttingDown: going down for maintenance"
    );
    finished.send(()).unwrap();
    server.done(client);
}

#[test]
fn finishing_lets_the_server_answer_what_it_still_holds() {
    let (mut client, server) = connect(|mut peer| {
        assert_eq!(peer.message().request, 1);
        assert_eq!(peer.message().request, 2);
        // The client has said that this is all.
        peer.expect_end();
        peer.reply(2, Reply::Signalled);
        peer.reply(1, Reply::Signalled);
    });
    client.set_autoflush(false);
    client.send(note()).unwrap();
    client.send(note()).unwrap();
    // Finishing sends what was gathered before it ends this side.
    client.finish().unwrap();
    assert_eq!(client.unsent(), 0);

    let error = client.send(note()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(
        error.to_string(),
        "this side of the connection has been finished"
    );
    assert_eq!(client.ping().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(client.last_request(), 2);
    // Finishing twice is finishing once.
    client.finish().unwrap();

    assert_eq!(client.recv().unwrap().request, 2);
    assert_eq!(client.recv().unwrap().request, 1);
    let error = client.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(error.to_string(), "the server closed the connection");
    server.done(client);
}

#[test]
fn a_reply_stream_cut_anywhere_gives_what_was_whole_and_then_an_error() {
    let first = Outbound {
        request: 1,
        reply: Reply::Answer {
            position: at(5),
            body: "first".into(),
        },
        promised: None,
    };
    let second = Outbound {
        request: 2,
        reply: Reply::Refused(Refusal::new(RefusalCode::NotFound, "no such thing")),
        promised: None,
    };
    let max = FrameLimits::default().max_outbound();
    let mut stream = Vec::new();
    frame::put_outbound(&mut stream, &first, max).unwrap();
    let end_of_first = stream.len();
    frame::put_pong(&mut stream, b"").unwrap();
    let end_of_pong = stream.len();
    frame::put_outbound(&mut stream, &second, max).unwrap();
    let end = stream.len();

    for cut in 0..=end {
        let part = stream[..cut].to_vec();
        let (mut client, server) = connect(move |mut peer| {
            peer.raw(&part);
            peer.close();
        });
        let mut got = Vec::new();
        let error = loop {
            match client.recv() {
                Ok(outbound) => got.push(outbound),
                Err(error) => break error,
            }
        };
        let mut whole = Vec::new();
        if cut >= end_of_first {
            whole.push(first.clone());
        }
        if cut >= end {
            whole.push(second.clone());
        }
        assert_eq!(got, whole, "cut at {cut}");
        let between_frames = [0, end_of_first, end_of_pong, end].contains(&cut);
        let expected = if between_frames {
            io::ErrorKind::ConnectionAborted
        } else {
            io::ErrorKind::UnexpectedEof
        };
        assert_eq!(error.kind(), expected, "cut at {cut}: {error}");
        server.done(client);
    }
}

#[test]
fn garbage_from_the_server_ends_in_an_error_and_never_hangs() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for round in 0..48 {
        let mut garbage = Vec::new();
        if round % 2 == 0 {
            // Bytes with no shape at all.
            let len = random.below(2000);
            garbage = random.bytes(len);
        } else {
            // Bytes in the shape of frames, with nonsense inside.
            for _ in 0..random.below(8) + 1 {
                let kind = match random.below(4) {
                    0 => frame::OUTBOUND,
                    1 => frame::PONG,
                    2 => frame::GOAWAY,
                    _ => random.next() as u8,
                };
                let body_len = random.below(40);
                let body = random.bytes(body_len);
                garbage.extend_from_slice(&(body.len() as u32 + 1).to_le_bytes());
                garbage.push(kind);
                garbage.extend_from_slice(&body);
            }
        }
        let (mut client, server) = connect(move |mut peer| {
            peer.raw(&garbage);
            peer.close();
        });
        let mut taken = 0;
        let error = loop {
            match client.recv() {
                Ok(_) => {
                    taken += 1;
                    assert!(taken < 100, "round {round}: more replies than bytes");
                }
                Err(error) => break error,
            }
        };
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::InvalidData
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionAborted
            ),
            "round {round}: {error}"
        );
        assert!(wire(&error).is_some(), "round {round}: {error}");
        // The error stays, whatever is asked next.
        assert_eq!(client.recv().unwrap_err().kind(), error.kind());
        assert_eq!(client.send(note()).unwrap_err().kind(), error.kind());
        server.done(client);
    }
}

#[test]
fn a_client_speaks_the_lower_of_its_version_and_the_servers() {
    let (client, server) = connect(|mut peer| peer.expect_end());
    assert_eq!(client.version(), zr_wire::VERSION);
    server.done(client);

    // A server of a later version says so, and the client speaks its own.
    let (addr, server) = serve_as(
        |stream| {
            let (mut peer, _) = Peer::opened(stream);
            let hello = ServerHello {
                version: zr_wire::VERSION + 1,
                ..ServerHello::new()
            };
            let mut out = Vec::new();
            frame::put_server_hello(&mut out, &hello).unwrap();
            peer.raw(&out);
            peer
        },
        |mut peer| peer.expect_end(),
    );
    let client = Client::connect(addr).unwrap();
    assert_eq!(client.version(), zr_wire::VERSION);
    server.done(client);
}

/// The answer to query `request` in the tests of a batch.
fn answer(request: RequestId) -> Reply {
    Reply::Answer {
        position: at(request),
        body: Bytes::from(format!("answer {request}")),
    }
}

#[test]
fn a_server_of_the_version_before_the_hello_is_sent_a_batch_as_separate_messages() {
    let (addr, server) = serve_as(Peer::older, |mut peer| {
        // One frame for each message, as that server reads them, each with
        // the credential the batch would have carried for it.
        assert_eq!(
            peer.message(),
            Message::query(1, "get", "a", "first").with_credential("token")
        );
        assert_eq!(
            peer.message(),
            Message::query(2, "get", "b", "second").with_credential("its own")
        );
        peer.reply(1, answer(1));
        peer.reply(2, answer(2));
        peer.expect_end();
    });
    let mut client = Client::connect(addr).unwrap();
    assert_eq!(client.version(), 1);
    client.set_credential("token");
    let mut batch = [
        Message::query(0, "get", "a", "first"),
        Message::query(0, "get", "b", "second").with_credential("its own"),
    ];
    client.send_batch(&mut batch).unwrap();
    assert_eq!(ids(&batch), [1, 2]);
    for request in [1, 2] {
        assert_eq!(
            client.recv().unwrap(),
            Outbound {
                request,
                reply: answer(request),
                promised: None,
            }
        );
    }
    server.done(client);
}

#[test]
fn a_server_that_does_not_answer_the_hello_is_given_up_on_in_time() {
    let (addr, server) = serve_as(
        |stream| Peer::opened(stream).0,
        |mut peer| {
            // It takes everything and says nothing until the client goes.
            while peer.try_frame().is_some() {}
        },
    );
    let limit = Duration::from_millis(150);
    let started = Instant::now();
    let error = Client::connect_timeout(&addr, limit).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    // The timeout holds connecting and the answer together.
    let took = started.elapsed();
    assert!(took >= limit, "{took:?}");
    assert!(took < limit + Duration::from_secs(10), "{took:?}");
    server.thread.join().expect("the server's script");

    // A server that says goodbye instead is not connected to either.
    let (addr, server) = serve_as(
        |stream| {
            let (mut peer, _) = Peer::opened(stream);
            peer.goaway(RefusalCode::Overloaded, "too many connections");
            peer
        },
        |peer| peer.close(),
    );
    let error = Client::connect(addr).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    assert!(
        matches!(
            wire(&error),
            Some(ClientError::GoneAway {
                code: RefusalCode::Overloaded,
                ..
            })
        ),
        "{error}"
    );
    server.thread.join().expect("the server's script");
}

#[test]
fn the_debug_form_says_where_the_connection_goes_and_no_more() {
    let (client, server) = connect(|mut peer| peer.expect_end());
    let text = format!("{client:?}");
    assert!(text.starts_with("Client {"), "{text}");
    assert!(text.contains("127.0.0.1"), "{text}");
    assert!(text.len() < 300, "{text}");
    server.done(client);
}

#[test]
fn with_reconnect_two_losses_inside_records_with_signals_lose_no_push_and_repeat_none() {
    let push = |lsn: u64, fact: Option<u32>, label: &'static str| Reply::Push {
        topic: Bytes::from_static(b"k"),
        place: match fact {
            Some(f) => Place::index(at(lsn), f),
            None => Place::whole(at(lsn)),
        },
        body: Bytes::from_static(label.as_bytes()),
    };

    // Case 1: two losses inside record P2, with a signal at P1 while connected,
    // a signal while away (not delivered), and a signal during catch-up after P3.
    let listener = {
        let _ports = ports();
        TcpListener::bind("127.0.0.1:0").unwrap()
    };
    let addr = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        // Connection 1: initial subscribe, P1 (0, 1, 2), signal at P1, P2 (0), then drop.
        let (s1, _) = listener.accept().unwrap();
        let mut p1 = Peer::new(s1);
        let sub = p1.message();
        assert_eq!(sub.kind, Kind::Subscribe);
        assert_eq!(sub.after, None);
        let id = sub.request;
        p1.reply(
            id,
            Reply::Subscribed {
                mark: Mark::whole(at(0)),
            },
        );
        p1.reply(id, push(1, Some(0), "p1-0"));
        p1.reply(id, push(1, Some(1), "p1-1"));
        p1.reply(id, push(1, Some(2), "p1-2"));
        p1.reply(id, push(1, None, "sig-1"));
        p1.reply(id, push(2, Some(0), "p2-0"));
        p1.end_writing();

        // Connection 2: resumes after (P2, 0), delivers (P2, 1), then drop.
        let (s2, _) = listener.accept().unwrap();
        drop(p1);
        let mut p2 = Peer::new(s2);
        let res1 = p2.message();
        assert_eq!(res1.kind, Kind::Subscribe);
        assert_eq!(res1.request, id);
        let want1 = Mark::index(at(2), 0);
        assert_eq!(res1.after_mark(), Some(want1));
        p2.reply(id, Reply::Subscribed { mark: want1 });
        p2.reply(id, push(2, Some(1), "p2-1"));
        p2.end_writing();

        // Connection 3: resumes after (P2, 1), delivers (P2, 2), P3 (0..2), then live signal.
        let (s3, _) = listener.accept().unwrap();
        drop(p2);
        let mut p3 = Peer::new(s3);
        let res2 = p3.message();
        assert_eq!(res2.kind, Kind::Subscribe);
        assert_eq!(res2.request, id);
        let want2 = Mark::index(at(2), 1);
        assert_eq!(res2.after_mark(), Some(want2));
        p3.reply(id, Reply::Subscribed { mark: want2 });
        p3.reply(id, push(2, Some(2), "p2-2"));
        p3.reply(id, push(3, Some(0), "p3-0"));
        p3.reply(id, push(3, Some(1), "p3-1"));
        p3.reply(id, push(3, Some(2), "p3-2"));
        p3.reply(id, push(3, None, "sig-live"));
        p3.expect_end();
    });

    let mut client = Client::connect(addr).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    let (id, first) = client.subscribe("k").unwrap();
    assert_eq!(
        first,
        Reply::Subscribed {
            mark: Mark::whole(at(0)),
        }
    );
    let mut follow = Follow::new();
    first.follow(&mut follow);

    let mut seen_resumes = Vec::new();
    let mut seen_items = Vec::new();
    while seen_items.len() < 11 {
        let out = client.recv().unwrap();
        assert_eq!(out.request, id);
        out.reply.follow(&mut follow);
        match out.reply {
            Reply::Subscribed { mark } => seen_resumes.push(mark),
            Reply::Push { body, .. } => {
                seen_items.push(String::from_utf8(body.to_vec()).unwrap());
            }
            other => panic!("unexpected reply: {other:?}"),
        }
    }
    assert_eq!(
        seen_resumes,
        vec![Mark::index(at(2), 0), Mark::index(at(2), 1)]
    );
    assert_eq!(
        seen_items,
        vec![
            "p1-0", "p1-1", "p1-2", "sig-1", "p2-0", "p2-1", "p2-2", "p3-0", "p3-1", "p3-2",
            "sig-live",
        ]
    );
    drop(client);
    thread.join().unwrap();

    // Case 2: connection cut between (P1, 2) and the signal at P1.
    let listener = {
        let _ports = ports();
        TcpListener::bind("127.0.0.1:0").unwrap()
    };
    let addr = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (s1, _) = listener.accept().unwrap();
        let mut p1 = Peer::new(s1);
        let sub = p1.message();
        let id = sub.request;
        p1.reply(
            id,
            Reply::Subscribed {
                mark: Mark::whole(at(0)),
            },
        );
        p1.reply(id, push(1, Some(0), "p1-0"));
        p1.reply(id, push(1, Some(1), "p1-1"));
        p1.reply(id, push(1, Some(2), "p1-2"));
        p1.end_writing();

        // Signal at P1 happened while away; client resumes after (P1, 2) and gets P2.
        let (s2, _) = listener.accept().unwrap();
        drop(p1);
        let mut p2 = Peer::new(s2);
        let res = p2.message();
        let want = Mark::index(at(1), 2);
        assert_eq!(res.after_mark(), Some(want));
        p2.reply(id, Reply::Subscribed { mark: want });
        p2.reply(id, push(2, Some(0), "p2-0"));
        p2.expect_end();
    });

    let mut client = Client::connect(addr).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    let (id, _) = client.subscribe("k").unwrap();
    let mut got = Vec::new();
    while got.len() < 5 {
        let out = client.recv().unwrap();
        assert_eq!(out.request, id);
        match out.reply {
            Reply::Subscribed { mark } => {
                got.push(format!("sub:{}:{:?}", mark.lsn().0, mark.fact()))
            }
            Reply::Push { body, .. } => got.push(String::from_utf8(body.to_vec()).unwrap()),
            other => panic!("unexpected reply: {other:?}"),
        }
    }
    assert_eq!(
        got,
        vec![
            "p1-0".to_string(),
            "p1-1".to_string(),
            "p1-2".to_string(),
            format!("sub:1:{:?}", Fact::index(2)),
            "p2-0".to_string(),
        ]
    );
    drop(client);
    thread.join().unwrap();
}

#[test]
fn with_reconnect_a_subscription_lost_before_its_first_push_resumes_after_its_subscribed_mark() {
    let listener = {
        let _ports = ports();
        TcpListener::bind("127.0.0.1:0").unwrap()
    };
    let addr = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (s1, _) = listener.accept().unwrap();
        let mut p1 = Peer::new(s1);
        let sub = p1.message();
        let id = sub.request;
        p1.reply(
            id,
            Reply::Subscribed {
                mark: Mark::whole(at(9)),
            },
        );
        p1.end_writing();

        let (s2, _) = listener.accept().unwrap();
        drop(p1);
        let mut p2 = Peer::new(s2);
        let res = p2.message();
        assert_eq!(res.request, id);
        assert_eq!(res.after_mark(), Some(Mark::whole(at(9))));
        p2.reply(
            id,
            Reply::Subscribed {
                mark: Mark::whole(at(9)),
            },
        );
        p2.reply(
            id,
            Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: Place::index(at(10), 0),
                body: Bytes::from_static(b"after-loss"),
            },
        );
        p2.expect_end();
    });

    let mut client = Client::connect(addr).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    let (id, first) = client.subscribe("k").unwrap();
    assert_eq!(
        first,
        Reply::Subscribed {
            mark: Mark::whole(at(9)),
        }
    );
    let resumed = client.recv().unwrap();
    assert_eq!(resumed.request, id);
    assert_eq!(
        resumed.reply,
        Reply::Subscribed {
            mark: Mark::whole(at(9)),
        }
    );
    let item = client.recv().unwrap();
    assert_eq!(item.request, id);
    assert!(matches!(
        item.reply,
        Reply::Push { place, ref body, .. }
            if place == Place::index(at(10), 0) && body == &Bytes::from_static(b"after-loss")
    ));
    drop(client);
    thread.join().unwrap();
}

#[test]
fn a_caller_that_follows_the_rule_after_a_gap_reads_the_state_and_does_not_loop() {
    let listener = {
        let _ports = ports();
        TcpListener::bind("127.0.0.1:0").unwrap()
    };
    let addr = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        let mut p = Peer::new(s);
        // 1. Initial resume reports Subscribed then immediate Lagged (no push).
        let sub1 = p.message();
        assert_eq!(sub1.kind, Kind::Subscribe);
        p.reply(
            sub1.request,
            Reply::Subscribed {
                mark: Mark::index(at(2), 0),
            },
        );
        p.reply(
            sub1.request,
            Reply::Lagged {
                topic: Bytes::from_static(b"k"),
                position: at(50),
            },
        );
        // 2. Caller reads state instead of looping on the old mark.
        let q = p.message();
        assert_eq!(q.kind, Kind::Query);
        p.reply(
            q.request,
            Reply::Answer {
                position: at(55),
                body: Bytes::from_static(b"state@55"),
            },
        );
        // 3. Caller subscribes after the state's position and receives pushes.
        let sub2 = p.message();
        assert_eq!(sub2.kind, Kind::Subscribe);
        assert_eq!(sub2.after_mark(), Some(Mark::whole(at(55))));
        p.reply(
            sub2.request,
            Reply::Subscribed {
                mark: Mark::whole(at(55)),
            },
        );
        p.reply(
            sub2.request,
            Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: Place::index(at(56), 0),
                body: Bytes::from_static(b"live"),
            },
        );
        p.expect_end();
    });

    let mut client = Client::connect(addr).unwrap();
    let mut follow = Follow::from_mark(Mark::index(at(2), 0));
    let (_, r1) = client.subscribe_after("k", Mark::index(at(2), 0)).unwrap();
    assert_eq!(r1.follow(&mut follow), None);
    let lagged = client.recv().unwrap().reply;
    assert_eq!(lagged.follow(&mut follow), Some(Next::ReadState(at(50))));

    let state_pos = match client.query("get", "k", "").unwrap() {
        Reply::Answer { position, body } => {
            assert_eq!(body, Bytes::from_static(b"state@55"));
            position
        }
        other => panic!("expected Answer, got {other:?}"),
    };
    let mut follow = Follow::from_mark(Mark::whole(state_pos));
    let (_, r2) = client.subscribe_after("k", state_pos).unwrap();
    assert_eq!(r2.follow(&mut follow), None);
    let item = client.recv().unwrap().reply;
    assert_eq!(item.follow(&mut follow), None);
    assert_eq!(follow.mark(), Some(Mark::index(at(56), 0)));
    drop(client);
    thread.join().unwrap();
}

#[test]
fn a_mixed_fleet_resume_from_an_older_node_to_a_newer_one_misses_nothing() {
    let listener = {
        let _ports = ports();
        TcpListener::bind("127.0.0.1:0").unwrap()
    };
    let addr = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        // Connection 1: older node (hello without CAP_MARKS) sends tag-7 push for P=5.
        let (s1, _) = listener.accept().unwrap();
        let (mut p1, _) = Peer::opened(s1);
        let mut hello_bytes = Vec::new();
        frame::put_server_hello(
            &mut hello_bytes,
            &ServerHello {
                capabilities: frame::CAP_NOT_LEADER,
                ..ServerHello::new()
            },
        )
        .unwrap();
        p1.raw(&hello_bytes);

        let sub = p1.message();
        let id = sub.request;
        p1.reply(
            id,
            Reply::Subscribed {
                mark: Mark::whole(at(0)),
            },
        );
        // Tag-7 push: Place::whole encodes as tag 7 on the wire; client without CAP_MARKS
        // reads Fact::UNTOLD and advances its follow mark only to (P - 1, whole) = (4, whole).
        p1.reply(
            id,
            Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: Place::whole(at(5)),
                body: Bytes::from_static(b"p5-0"),
            },
        );
        p1.end_writing();

        // Connection 2: newer node (with CAP_MARKS) receives HAS_MARK with (4, whole).
        let (s2, _) = listener.accept().unwrap();
        drop(p1);
        let mut p2 = Peer::new(s2);
        // Read the raw frame to verify HAS_MARK (bit 2 = 0x04) is on the wire.
        let raw_msg = loop {
            let mut input = &p2.buf[p2.at..p2.len];
            if let Some(frame) = p2.decoder.decode(&mut input).unwrap() {
                p2.at = p2.len - input.len();
                break frame;
            }
            p2.at = 0;
            p2.len = p2.stream.read(&mut p2.buf).unwrap();
            assert!(p2.len > 0);
        };
        assert_eq!(raw_msg.kind, frame::MESSAGE);
        assert_ne!(
            raw_msg.body[1] & 0x04,
            0,
            "expected HAS_MARK flag bit on reconnect to newer node"
        );
        let ClientFrame::Message(res) = ClientFrame::parse(raw_msg).unwrap() else {
            panic!("expected Message");
        };
        assert_eq!(res.request, id);
        assert_eq!(res.after, Some(After::Mark(Box::new(Mark::whole(at(4))))));
        p2.reply(
            id,
            Reply::Subscribed {
                mark: Mark::whole(at(4)),
            },
        );
        p2.reply(
            id,
            Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: Place::index(at(5), 0),
                body: Bytes::from_static(b"p5-0"),
            },
        );
        p2.reply(
            id,
            Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: Place::index(at(5), 1),
                body: Bytes::from_static(b"p5-1"),
            },
        );
        p2.expect_end();
    });

    let mut client = Client::connect(addr).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    let (id, _) = client.subscribe("k").unwrap();
    let first_push = client.recv().unwrap();
    assert_eq!(first_push.request, id);
    assert!(matches!(
        first_push.reply,
        Reply::Push { place, ref body, .. }
            if place.position() == at(5) && place.fact().is_untold() && body == &Bytes::from_static(b"p5-0")
    ));
    let resumed = client.recv().unwrap();
    assert_eq!(
        resumed.reply,
        Reply::Subscribed {
            mark: Mark::whole(at(4)),
        }
    );
    let replay0 = client.recv().unwrap();
    let replay1 = client.recv().unwrap();
    assert!(matches!(replay0.reply, Reply::Push { place, .. } if place == Place::index(at(5), 0)));
    assert!(matches!(replay1.reply, Reply::Push { place, .. } if place == Place::index(at(5), 1)));
    drop(client);
    thread.join().unwrap();
}

#[test]
fn carrier_only_idem_input_command_is_not_resent_across_reconnect() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zr_core::IdemDomain;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_srv = seen.clone();

    let thread = thread::spawn(move || {
        let (s1, _) = listener.accept().unwrap();
        let mut p1 = Peer::new(s1);
        let msg = p1.message();
        assert_eq!(msg.kind, Kind::Command);
        assert_eq!(msg.idem, None, "native wire never carries idem_input");
        seen_srv.fetch_add(1, Ordering::SeqCst);
        drop(p1);

        let (s2, _) = listener.accept().unwrap();
        let mut p2 = Peer::new(s2);
        // After reconnect, a follow-up query uses the new connection, proving
        // no duplicate resend of the keyless command came ahead of it.
        let q = p2.message();
        if q.kind == Kind::Command {
            seen_srv.fetch_add(1, Ordering::SeqCst);
        }
        p2.reply(
            q.request,
            Reply::Answer {
                body: Bytes::from_static(b"ok"),
                position: at(1),
            },
        );
        p2.expect_end();
    });

    let mut client = Client::connect(addr).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    let cmd = Message::command(0, "debit", "acct-1", "10")
        .with_idem_text(IdemDomain::Http, Bytes::from_static(b"order-42"));
    let res = client.call(cmd);
    let err = res.expect_err("carrier-only idem_input command must report OutcomeUnknown");
    let ce = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ClientError>())
        .expect("OutcomeUnknown carries ClientError");
    assert!(
        matches!(
            ce,
            ClientError::OutcomeUnknown {
                request: Some(_),
                ..
            }
        ),
        "expected per-request OutcomeUnknown, got {ce:?}"
    );

    let ans = client.query("balance", "acct-1", "").unwrap();
    assert!(matches!(ans, Reply::Answer { .. }));
    assert_eq!(
        seen.load(Ordering::SeqCst),
        1,
        "server must observe the command only once"
    );
    drop(client);
    thread.join().unwrap();
}
