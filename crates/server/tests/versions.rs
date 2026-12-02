//! Clients of the native protocol's versions at this server, over real
//! sockets on the loopback interface.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use bytes::Bytes;
use zero_rs_server::{Protocol, Server};
use zr_blob::MemBlobStore;
use zr_client::Client;
use zr_core::{IdemKey, RefusalCode};
use zr_gateway::{Message, Outbound, Reply, RequestId};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_wire::frame::{self, Direction, Frame, FrameDecoder, FrameLimits, HEADER_LEN};
use zr_wire::{ClientEvent, PREFACE};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Whether a client of protocol version 1 knows a refusal code: it knows
/// the twelve it was made with, and ends the connection on any other.
fn known_to_version_1(code: RefusalCode) -> bool {
    !matches!(code, RefusalCode::NotLeader | RefusalCode::Unknown)
}

/// A frame from the server read as a client of protocol version 1 reads
/// it, which is the client of zero-rs 0.2.0: it knows three frame types,
/// eleven kinds of reply and twelve refusal codes, and reads a reply to its
/// end and no further. Anything else ends its connection, so the test
/// fails on it.
fn read_as_version_1(frame: Frame) -> ClientEvent {
    let kind = frame.kind;
    let body = frame.body.clone();
    assert!(
        matches!(kind, frame::OUTBOUND | frame::PONG | frame::GOAWAY),
        "a frame of type {kind}, which version 1 does not know"
    );
    if kind == frame::OUTBOUND {
        assert!(
            (1..=11).contains(&body[0]),
            "a reply of kind {}, which version 1 does not know",
            body[0]
        );
    }
    let event = ClientEvent::parse(frame).expect("a frame version 1 reads");
    match &event {
        ClientEvent::Outbound(outbound) => {
            if let Reply::Refused(refusal) = &outbound.reply {
                assert!(known_to_version_1(refusal.code), "{refusal:?}");
            }
            let mut again = Vec::new();
            frame::put_outbound(&mut again, outbound, usize::MAX).unwrap();
            assert_eq!(
                again[HEADER_LEN..],
                body[..],
                "a reply with more in it than version 1 reads"
            );
        }
        ClientEvent::GoAway { code, .. } => assert!(known_to_version_1(*code), "{code:?}"),
        _ => {}
    }
    event
}

/// A client of protocol version 1: it sends the preface and then its
/// requests, and nothing that says what it is.
struct VersionOne {
    stream: TcpStream,
    decoder: FrameDecoder,
    buf: Vec<u8>,
    at: usize,
    len: usize,
}

impl VersionOne {
    fn connect(addr: SocketAddr) -> VersionOne {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.write_all(&PREFACE).unwrap();
        // The limits of version 1, which a reply to it keeps to.
        let limits = FrameLimits {
            max_frame: (1 << 20) + 64,
            max_blob_frame: (16 << 20) + frame::MAX_BLOB_CREDENTIAL + 64,
            ..FrameLimits::default()
        };
        VersionOne {
            stream,
            decoder: FrameDecoder::new(Direction::ToClient, limits),
            buf: vec![0; 64 * 1024],
            at: 0,
            len: 0,
        }
    }

    fn send(&mut self, message: &Message) {
        let mut out = Vec::new();
        frame::put_message(&mut out, message, usize::MAX).unwrap();
        self.stream.write_all(&out).unwrap();
    }

    fn send_frame(&mut self, out: &[u8]) {
        self.stream.write_all(out).unwrap();
    }

    /// The next thing the server sends.
    fn next(&mut self) -> ClientEvent {
        loop {
            let mut input = &self.buf[self.at..self.len];
            let frame = self
                .decoder
                .decode(&mut input)
                .expect("a frame version 1 reads");
            self.at = self.len - input.len();
            if let Some(frame) = frame {
                return read_as_version_1(frame);
            }
            self.at = 0;
            self.len = self.stream.read(&mut self.buf).expect("the server's bytes");
            assert_ne!(self.len, 0, "the server ended the connection");
        }
    }

    /// The next `n` replies and pushes, in the order they came.
    fn take(&mut self, n: usize) -> Vec<Outbound> {
        (0..n)
            .map(|_| match self.next() {
                ClientEvent::Outbound(outbound) => outbound,
                other => panic!("expected a reply, got {other:?}"),
            })
            .collect()
    }

    /// The reply to `request`, which has to come next.
    fn reply(&mut self, request: RequestId) -> Reply {
        let outbound = self.take(1).remove(0);
        assert_eq!(outbound.request, request, "{outbound:?}");
        outbound.reply
    }
}

#[test]
fn a_client_of_the_version_before_the_hello_completes_every_call_it_has() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let mut old = VersionOne::connect(server.addr(Protocol::Native).unwrap());

    // A ping, which it may send first.
    let mut out = Vec::new();
    frame::put_ping(&mut out, b"are you there").unwrap();
    old.send_frame(&out);
    assert_eq!(
        old.next(),
        ClientEvent::Pong(Bytes::from_static(b"are you there"))
    );

    // A subscription, and a command on what it watches.
    old.send(&Message::subscribe(1, "acct-1"));
    assert!(matches!(old.reply(1), Reply::Subscribed { .. }));
    let deposit = Message::command(2, "deposit", "acct-1", "40").with_idem(IdemKey(7));
    old.send(&deposit);
    let got = old.take(2);
    let accepted = got.iter().find(|o| o.request == 2).map(|o| o.reply.clone());
    assert!(matches!(accepted, Some(Reply::Accepted { .. })), "{got:?}");
    assert!(
        got.iter().any(|o| o.request == 1
            && matches!(&o.reply, Reply::Push { body, .. } if body[..] == *b"deposited 40")),
        "{got:?}"
    );

    // The same command again, with its key, is answered as the first was
    // and not applied twice.
    let mut again = deposit.clone();
    again.request = 3;
    old.send(&again);
    assert_eq!(Some(old.reply(3)), accepted);
    old.send(&Message::query(4, "balance", "acct-1", ""));
    let Reply::Answer { body, .. } = old.reply(4) else {
        panic!("no answer");
    };
    assert!(!body.is_empty());

    // A command the application turns down, and one it cannot read.
    old.send(&Message::command(5, "withdraw", "acct-1", "1000"));
    assert!(matches!(old.reply(5), Reply::Rejected { .. }));
    old.send(&Message::command(6, "no such command", "acct-1", ""));
    let Reply::Refused(refusal) = old.reply(6) else {
        panic!("not refused");
    };
    assert_eq!(refusal.code, RefusalCode::BadMessage);

    // The end of the subscription.
    old.send(&Message::unsubscribe(1, "acct-1"));
    assert_eq!(old.reply(1), Reply::Unsubscribed);

    // A blob stored and loaded.
    let mut out = Vec::new();
    frame::put_store_blob(&mut out, 7, b"", b"the contents of a blob", usize::MAX).unwrap();
    old.send_frame(&out);
    let Reply::BlobStored { blob } = old.reply(7) else {
        panic!("the blob was not stored");
    };
    let mut out = Vec::new();
    frame::put_load_blob(&mut out, 8, b"", &blob).unwrap();
    old.send_frame(&out);
    assert_eq!(
        old.reply(8),
        Reply::Blob {
            blob,
            body: Bytes::from_static(b"the contents of a blob"),
        }
    );

    // A client of this version, beside it, speaks this version.
    let client = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    assert_eq!(client.version(), zr_wire::VERSION);
    drop(client);

    // And the goodbye.
    server.shutdown();
    assert!(matches!(
        old.next(),
        ClientEvent::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        }
    ));
    runtime.shutdown();
}
