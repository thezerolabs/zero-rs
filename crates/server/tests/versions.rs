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
/// the twelve it was made with, bytes 1 to 12, and ends the connection on
/// any other.
fn known_to_version_1(code: RefusalCode) -> bool {
    (1..=12).contains(&(code as u8))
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

#[test]
fn a_v2_client_without_marks_gets_no_tag_12_or_13_under_either_durability() {
    for durability in [
        zr_runtime::Durability::Strict,
        zr_runtime::Durability::Relaxed,
    ] {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .configure(|cfg| cfg.engine.durability = durability)
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Native).unwrap();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.write_all(&PREFACE).unwrap();
        let hello = frame::ClientHello {
            version: zr_wire::VERSION,
            capabilities: frame::CAP_NOT_LEADER,
            max_frame: 1 << 20,
        }
        .encode();
        let mut ping = Vec::new();
        frame::put_ping(&mut ping, &hello).unwrap();
        stream.write_all(&ping).unwrap();

        let mut decoder = FrameDecoder::new(Direction::ToClient, FrameLimits::default());
        let mut buf = vec![0u8; 64 * 1024];
        let mut at = 0;
        let mut len = 0;
        let mut next_frame = |stream: &mut TcpStream| loop {
            let mut input = &buf[at..len];
            if let Some(frame) = decoder.decode(&mut input).unwrap() {
                at = len - input.len();
                return frame;
            }
            if at > 0 {
                buf.copy_within(at..len, 0);
                len -= at;
                at = 0;
            }
            let n = stream.read(&mut buf[len..]).unwrap();
            assert!(n > 0, "unexpected EOF");
            len += n;
        };
        assert_eq!(next_frame(&mut stream).kind, frame::HELLO);

        let send_msg = |stream: &mut TcpStream, msg: &Message| {
            let mut out = Vec::new();
            frame::put_message(&mut out, msg, usize::MAX).unwrap();
            stream.write_all(&out).unwrap();
        };
        // Sending a subscribe with HAS_MARK when CAP_MARKS was not negotiated
        // is refused Unsupported.
        let bad = Message::subscribe(1, "acct-1").with_after(zr_core::Mark::index(
            zr_core::Position {
                partition: 0,
                lsn: zr_core::Lsn(1),
            },
            0,
        ));
        send_msg(&mut stream, &bad);
        let refused_frame = next_frame(&mut stream);
        assert_eq!(refused_frame.kind, frame::OUTBOUND);
        let ClientEvent::Outbound(out) = ClientEvent::parse(refused_frame).unwrap() else {
            panic!("expected outbound");
        };
        assert!(matches!(
            out.reply,
            Reply::Refused(r) if r.code == RefusalCode::Unsupported
        ));

        // Normal subscribe + command + push must use only tags 1..=11 (no 12 or 13).
        send_msg(&mut stream, &Message::subscribe(2, "acct-1"));
        send_msg(&mut stream, &Message::command(3, "deposit", "acct-1", "15"));
        let mut saw_sub = false;
        let mut saw_push = false;
        while !(saw_sub && saw_push) {
            let frame = next_frame(&mut stream);
            let check_entry = |entry: &[u8], saw_sub: &mut bool, saw_push: &mut bool| {
                let tag = entry[0];
                assert!(
                    tag != 12 && tag != 13,
                    "unexpected tag {tag} for older client"
                );
                if tag == 5 {
                    *saw_sub = true;
                } else if tag == 7 {
                    *saw_push = true;
                }
            };
            if frame.kind == frame::OUTBOUND {
                check_entry(&frame.body, &mut saw_sub, &mut saw_push);
            } else if frame.kind == frame::OUTBOUND_BATCH {
                let batch = frame::OutboundBatch::parse(frame, &FrameLimits::default()).unwrap();
                for entry in batch {
                    let ob = entry.unwrap();
                    let mut enc = Vec::new();
                    zr_gateway::codec::encode_outbound(&ob, &mut enc);
                    check_entry(&enc, &mut saw_sub, &mut saw_push);
                }
            }
        }
        server.shutdown();
        runtime.shutdown();
    }
}

#[test]
fn a_client_against_a_server_without_marks_resumes_a_record_cut_in_two_from_its_start() {
    let listener = std::net::TcpListener::bind(local()).unwrap();
    let addr = listener.local_addr().unwrap();
    let pos = |lsn| zr_core::Position {
        partition: 0,
        lsn: zr_core::Lsn(lsn),
    };
    let read_msg = |stream: &mut TcpStream,
                    decoder: &mut FrameDecoder,
                    buf: &mut Vec<u8>,
                    at: &mut usize,
                    len: &mut usize|
     -> frame::ClientFrame {
        loop {
            let mut input = &buf[*at..*len];
            if let Some(f) = decoder.decode(&mut input).unwrap() {
                *at = *len - input.len();
                return frame::ClientFrame::parse(f).unwrap();
            }
            *at = 0;
            *len = stream.read(buf).unwrap();
            assert!(*len > 0, "unexpected EOF");
        }
    };
    let send_out = |stream: &mut TcpStream, req: u64, reply: Reply| {
        let mut out = Vec::new();
        frame::put_outbound(&mut out, &zr_gateway::Outbound::new(req, reply), usize::MAX).unwrap();
        stream.write_all(&out).unwrap();
    };
    let accept_v1 = move |listener: &std::net::TcpListener| {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(PATIENCE)).unwrap();
        s.set_nodelay(true).unwrap();
        let mut preface = [0u8; 4];
        s.read_exact(&mut preface).unwrap();
        assert_eq!(preface, PREFACE);
        let mut dec = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
        let mut buf = vec![0u8; 64 * 1024];
        let (mut at, mut len) = (0, 0);
        // Echo the hello ping as a pong, like a version-1 server before the hello.
        let frame::ClientFrame::Ping(body) =
            read_msg(&mut s, &mut dec, &mut buf, &mut at, &mut len)
        else {
            panic!("expected hello ping");
        };
        let mut pong = Vec::new();
        frame::put_pong(&mut pong, &body).unwrap();
        s.write_all(&pong).unwrap();
        (s, dec, buf, at, len)
    };

    let thread = std::thread::spawn(move || {
        // First connection: sends only the first push of record 3 as tag 7, then closes.
        let (mut s1, mut d1, mut b1, mut a1, mut l1) = accept_v1(&listener);
        let frame::ClientFrame::Message(sub) =
            read_msg(&mut s1, &mut d1, &mut b1, &mut a1, &mut l1)
        else {
            panic!("expected subscribe");
        };
        let id = sub.request;
        send_out(
            &mut s1,
            id,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(pos(0)),
            },
        );
        send_out(
            &mut s1,
            id,
            Reply::Push {
                topic: bytes::Bytes::from_static(b"k"),
                place: zr_core::Place::whole(pos(3)),
                body: bytes::Bytes::from_static(b"r3-f0"),
            },
        );
        let _ = s1.shutdown(std::net::Shutdown::Write);

        // Second connection: client must ask for Position(2) (no HAS_MARK) so record 3 replays.
        let (mut s2, mut d2, mut b2, mut a2, mut l2) = accept_v1(&listener);
        drop(s1);
        let mut sink = [0u8; 64];
        let frame::ClientFrame::Message(res) =
            read_msg(&mut s2, &mut d2, &mut b2, &mut a2, &mut l2)
        else {
            panic!("expected resumed subscribe");
        };
        assert_eq!(res.request, id);
        assert_eq!(res.after, Some(zr_gateway::After::Position(pos(2))));
        send_out(
            &mut s2,
            id,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(pos(2)),
            },
        );
        for item in [&b"r3-f0"[..], b"r3-f1", b"r3-f2"] {
            send_out(
                &mut s2,
                id,
                Reply::Push {
                    topic: bytes::Bytes::from_static(b"k"),
                    place: zr_core::Place::whole(pos(3)),
                    body: bytes::Bytes::copy_from_slice(item),
                },
            );
        }
        while matches!(s2.read(&mut sink), Ok(n) if n > 0) {}
    });

    let mut client = zr_client::Client::connect(addr).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    let (id, _) = client.subscribe("k").unwrap();
    let mut items = Vec::new();
    while items.len() < 4 {
        let out = client.recv().unwrap();
        assert_eq!(out.request, id);
        if let Reply::Push { body, .. } = out.reply {
            items.push(String::from_utf8(body.to_vec()).unwrap());
        }
    }
    assert_eq!(items, vec!["r3-f0", "r3-f0", "r3-f1", "r3-f2"]);
    drop(client);
    thread.join().unwrap();
}
