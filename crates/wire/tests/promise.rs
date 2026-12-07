//! Promises on the native wire: what a client that names the promise
//! capability may send and is sent, and what one that does not never is.

use bytes::Bytes;
use zero_rs_wire::frame::{self, CAP_AFFINE, CAP_PROMISE, CAPABILITIES, Direction, FrameDecoder};
use zero_rs_wire::{ClientCodec, ClientConfig, ClientEvent, FrameLimits, WireCarrier, WireConfig};
use zr_core::{BlobRef, Lsn, Nanos, Position, Promise, Refusal, RefusalCode};
use zr_gateway::message::Promised;
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{Carrier, Kind, Message, Outbound, Reply, RequestId, StreamId, codec};

const SECOND: Nanos = 1_000_000_000;
const S: StreamId = StreamId::SINGLE;

/// Flag bits 4 and 5 of a message: the memory point and the incarnation of
/// "after".
const PROMISE_BITS: u8 = 0x30;

/// How a client opens a connection, and what the server is set to name.
#[derive(Clone, Copy, Debug)]
struct Opening {
    /// The capabilities the server's configuration names.
    server: u32,
    /// `None` for no hello (version 1), or the hello with the capabilities
    /// the client's caller asks for.
    hello: Option<u32>,
}

/// A connection on which both sides name the promise capability.
const CAPABLE: Opening = Opening {
    server: CAPABILITIES,
    hello: Some(CAP_PROMISE),
};

/// The connections on which the promise capability is not in use: version
/// 1; version 2 with a client that does not name it; and version 2 with a
/// server that does not.
const NOT_CAPABLE: [Opening; 3] = [
    Opening {
        server: CAPABILITIES,
        hello: None,
    },
    Opening {
        server: CAPABILITIES,
        hello: Some(0),
    },
    Opening {
        server: CAPABILITIES & !CAP_PROMISE,
        hello: Some(CAP_PROMISE),
    },
];

/// A carrier on the server end of an in-memory connection, and a client
/// codec on the other.
struct Rig {
    client: MemConn,
    server: MemConn,
    carrier: WireCarrier,
    gateway: Recorder,
    codec: ClientCodec,
    now: Nanos,
    /// Decodes the frames the server sends as they are, to look at their
    /// bytes.
    raw: FrameDecoder,
}

impl Rig {
    /// A connection opened as `opening` says, with the hello answered if
    /// one was sent.
    fn open(opening: Opening) -> Rig {
        let (client, server) = MemConn::pair_single();
        let config = WireConfig {
            capabilities: opening.server,
            ..WireConfig::default()
        };
        let limits = config.limits();
        // Room for the wrapper of a reply, which a client naming the
        // capability takes.
        let wide = FrameLimits {
            max_frame: limits.max_frame + 16,
            max_blob_frame: limits.max_blob_frame + 16,
            ..limits
        };
        let mut codec = ClientCodec::asking(ClientConfig::default(), opening.hello.unwrap_or(0));
        if opening.hello.is_some() {
            codec.hello().expect("a hello goes first");
        }
        let mut rig = Rig {
            client,
            server,
            carrier: WireCarrier::new(config),
            gateway: Recorder::new(),
            codec,
            now: 1_000 * SECOND,
            raw: FrameDecoder::new(Direction::ToClient, wide),
        };
        rig.flush();
        let (replies, _) = rig.read();
        assert!(replies.is_empty(), "{opening:?}: {replies:?}");
        assert!(!rig.codec.awaiting_hello(), "{opening:?}");
        rig
    }

    /// Whether the capability is in use, as the client sees it.
    fn promises(&self) -> bool {
        self.codec.capabilities() & CAP_PROMISE != 0
    }

    /// Sends what the codec has queued and lets the carrier act on it.
    fn flush(&mut self) {
        let n = self.codec.output().len();
        self.client.write_all(S, self.codec.output());
        self.codec.advance(n);
        self.drive();
    }

    fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
    }

    /// Sends bytes as they are, as a client that writes its own frames.
    fn send_raw(&mut self, bytes: &[u8]) {
        self.client.write_all(S, bytes);
        self.drive();
    }

    /// Sends a message through the codec and returns its request id and
    /// the flags it went with.
    fn ask(&mut self, message: Message) -> (RequestId, u8) {
        let at = self.codec.output().len();
        let request = self.codec.request(message).expect("the request is queued");
        let flags = self.codec.output()[at + frame::HEADER_LEN + 1];
        self.flush();
        (request, flags)
    }

    /// Reads what the server has sent: the replies as the codec reads them,
    /// and the body of each `OUTBOUND` as it is.
    fn read(&mut self) -> (Vec<Outbound>, Vec<Vec<u8>>) {
        let (bytes, _) = self.client.read_available(S).expect("read failed");
        let mut raw = Vec::new();
        let mut input = &bytes[..];
        while let Some(got) = self.raw.decode(&mut input).expect("a bad frame") {
            assert_ne!(got.kind, frame::OUTBOUND_BATCH, "one reply at a time");
            if got.kind == frame::OUTBOUND {
                raw.push(got.body.to_vec());
            }
        }
        let mut replies = Vec::new();
        let mut input = &bytes[..];
        while let Some(event) = self.codec.receive(&mut input).expect("the codec reads it") {
            match event {
                ClientEvent::Outbound(outbound) => replies.push(outbound),
                other => panic!("not a reply: {other:?}"),
            }
        }
        (replies, raw)
    }

    /// Hands the carrier a reply and returns what the client reads of it
    /// and its bytes.
    fn answer(&mut self, outbound: Outbound) -> (Outbound, Vec<u8>) {
        self.carrier
            .deliver(&mut self.server, &mut self.gateway, outbound, self.now);
        self.drive();
        let (mut replies, mut raw) = self.read();
        assert_eq!((replies.len(), raw.len()), (1, 1), "{replies:?}");
        (replies.remove(0), raw.remove(0))
    }
}

fn position(lsn: u64) -> Position {
    Position {
        partition: 3,
        lsn: Lsn(lsn),
    }
}

/// A `MESSAGE` frame with `message` as a client that reads promises writes
/// it: flag bit 4 for the memory point, flag bit 5 and the incarnation of
/// "after".
fn promised_frame(message: &Message) -> Vec<u8> {
    let mut body = Vec::new();
    codec::encode_message_promised(message, &mut body);
    let mut out = ((body.len() + 1) as u32).to_le_bytes().to_vec();
    out.push(frame::MESSAGE);
    out.extend_from_slice(&body);
    out
}

/// The tag of a reply as it was sent, and, for a refusal, its code.
fn tag_and_code(raw: &[u8]) -> (u8, Option<u8>) {
    let tag = raw[0];
    let code = (tag == 9).then(|| {
        let (_, len) = zr_core::record::get_var(&raw[1..]).expect("a request id");
        raw[1 + len]
    });
    (tag, code)
}

/// Asks for one of each reply and has the server answer each with
/// `promised`: what was delivered, what the client read and its bytes.
fn every_reply(rig: &mut Rig, promised: Option<Promised>) -> Vec<(Outbound, Outbound, Vec<u8>)> {
    let topic = Bytes::from_static(b"room");
    let body = Bytes::from_static(b"body");
    let blob = BlobRef {
        hash: [7; 32],
        len: 4,
    };
    let mut asked: Vec<(RequestId, Reply)> = Vec::new();
    let command = |rig: &mut Rig| rig.ask(Message::command(0, "set", "k", "v")).0;
    let id = command(rig);
    asked.push((
        id,
        Reply::Accepted {
            position: position(41),
            body: body.clone(),
        },
    ));
    let id = command(rig);
    asked.push((id, Reply::Rejected { body: body.clone() }));
    let id = rig.ask(Message::query(0, "get", "k", "")).0;
    asked.push((
        id,
        Reply::Answer {
            position: position(40),
            body: body.clone(),
        },
    ));
    let id = rig.ask(Message::signal(0, "poke", "k", "")).0;
    asked.push((id, Reply::Signalled));
    let id = command(rig);
    asked.push((
        id,
        Reply::Refused(Refusal::new(RefusalCode::Overloaded, "busy")),
    ));
    let id = command(rig);
    asked.push((id, Reply::BlobStored { blob }));
    let id = command(rig);
    asked.push((
        id,
        Reply::Blob {
            blob,
            body: body.clone(),
        },
    ));
    let mut seen = Vec::new();
    let mut answer = |rig: &mut Rig, request: RequestId, reply: Reply| {
        let sent = Outbound {
            request,
            reply,
            promised,
        };
        let (got, raw) = rig.answer(sent.clone());
        seen.push((sent, got, raw));
    };
    for (request, reply) in asked {
        answer(rig, request, reply);
    }
    // A subscription, a push and its end; and one that lags.
    let sub = rig.ask(Message::subscribe(0, "room")).0;
    answer(
        rig,
        sub,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position(39)),
        },
    );
    answer(
        rig,
        sub,
        Reply::Push {
            topic: topic.clone(),
            place: zr_core::Place::whole(position(42)),
            body: body.clone(),
        },
    );
    rig.ask(Message::unsubscribe(sub, "room"));
    answer(rig, sub, Reply::Unsubscribed);
    let sub = rig.ask(Message::subscribe(0, "room")).0;
    answer(
        rig,
        sub,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position(43)),
        },
    );
    answer(
        rig,
        sub,
        Reply::Lagged {
            topic,
            position: position(44),
        },
    );
    seen
}

#[test]
fn with_the_capability_every_positioned_reply_is_wrapped_and_without_it_tags_one_to_eleven_are_unchanged()
 {
    // The server names only the capabilities this crate knows, whatever
    // its configuration says, and the capability only where it is set to.
    for (server, named) in [
        (u32::MAX, CAPABILITIES | CAP_AFFINE),
        (CAPABILITIES, CAPABILITIES),
        (CAPABILITIES & !CAP_PROMISE, CAPABILITIES & !CAP_PROMISE),
        (0, 0),
    ] {
        let rig = Rig::open(Opening {
            server,
            hello: Some(CAP_PROMISE),
        });
        let hello = rig.codec.server_hello().expect("a server hello");
        assert_eq!(hello.capabilities, named, "set to {server:#x}");
    }

    // With it: every reply that names a position is wrapped, with where its
    // partition stood or, where the reply says nothing, with incarnation 0
    // and its own position as the durable point; every other is as it was.
    let mut rig = Rig::open(CAPABLE);
    assert!(rig.promises());
    let stood = Promised {
        incarnation: 3,
        durable_through: Lsn(40),
    };
    let mut wrapped = 0;
    for promised in [Some(stood), None] {
        for (sent, got, raw) in every_reply(&mut rig, promised) {
            let mut plain = Vec::new();
            codec::encode_outbound(&sent, &mut plain);
            match sent.reply.position() {
                Some(at) => {
                    let mut want = Vec::new();
                    codec::encode_promised(&sent, &mut want);
                    assert_eq!(raw, want, "{sent:?}");
                    assert_eq!(raw[0], 14, "{sent:?}");
                    assert!(raw.len() <= plain.len() + 16, "{sent:?}");
                    let read = promised.unwrap_or(Promised {
                        incarnation: 0,
                        durable_through: at.lsn,
                    });
                    assert_eq!(got.promised, Some(read), "{sent:?}");
                    assert_eq!((got.request, &got.reply), (sent.request, &sent.reply));
                    let reached = match at.lsn > read.durable_through {
                        true => Promise::Replicated,
                        false => Promise::Durable,
                    };
                    assert_eq!(got.promise(), Some(reached), "{sent:?}");
                    wrapped += 1;
                }
                None => {
                    assert_eq!(raw, plain, "{sent:?}");
                    assert!((1..=11).contains(&raw[0]), "{sent:?}");
                    let mut expected = sent.reply.clone();
                    if !rig.codec.reads_marks()
                        && let Reply::Push { place, .. } = &mut expected
                    {
                        *place = zr_core::Place::untold(place.position());
                    }
                    assert_eq!(got, Outbound::new(sent.request, expected));
                    assert_eq!(got.promise(), None);
                }
            }
        }
    }
    // Accepted, Answer, Subscribed twice, Push and Lagged, each way.
    assert_eq!(wrapped, 2 * 6);
    assert_eq!(rig.carrier.withheld(), 0);

    // Without it, on any of the three connections, every reply has the
    // bytes it had before, whatever it carries.
    for opening in NOT_CAPABLE {
        let mut rig = Rig::open(opening);
        assert!(!rig.promises(), "{opening:?}");
        for (sent, got, raw) in every_reply(&mut rig, Some(stood)) {
            let mut plain = Vec::new();
            codec::encode_outbound(&sent, &mut plain);
            assert_eq!(raw, plain, "{opening:?}: {sent:?}");
            assert!((1..=11).contains(&raw[0]), "{opening:?}: {sent:?}");
            let mut expected = sent.reply.clone();
            if !rig.codec.reads_marks()
                && let Reply::Push { place, .. } = &mut expected
            {
                *place = zr_core::Place::untold(place.position());
            }
            assert_eq!(got, Outbound::new(sent.request, expected));
            if sent.reply.position().is_some() {
                assert_eq!(got.promise(), Some(Promise::Durable), "{opening:?}");
            }
        }
        assert_eq!(rig.carrier.withheld(), 0, "{opening:?}");
    }
}

#[test]
fn a_message_is_built_durable_and_a_request_without_the_promise_capability_is_handed_on_as_durable()
{
    let after = position(40);
    let mut replicated = Message::command(101, "set", "k", "v");
    replicated.promise = Some(Promise::Replicated);
    let mut read_at = Message::query(102, "get", "k", "").with_after(after);
    read_at.after_incarnation = Some(2);
    let built = Message::command(103, "set", "k", "v");
    assert_eq!(built.promise, Some(Promise::Durable));
    let durable = |m: &Message| {
        let mut out = m.clone();
        out.promise = Some(Promise::Durable);
        out.after_incarnation = None;
        out
    };

    // Without the capability the bits are never read, whatever the client
    // wrote: each request is handed on as durable, its "after" in the
    // current incarnation.
    for opening in NOT_CAPABLE {
        let mut rig = Rig::open(opening);
        for message in [&replicated, &read_at, &built] {
            rig.send_raw(&promised_frame(message));
        }
        let handed = rig.gateway.take();
        let want: Vec<Message> = [&replicated, &read_at, &built].map(durable).into();
        assert_eq!(handed, want, "{opening:?}");
        // A client that asked for the capability and was not given it
        // sets neither bit.
        for message in [&replicated, &read_at] {
            let (request, flags) = rig.ask(message.clone());
            assert_eq!(flags & PROMISE_BITS, 0, "{opening:?}");
            let handed = rig.gateway.take();
            assert_eq!(handed.len(), 1, "{opening:?}");
            assert_eq!(handed[0].request, request);
            assert_eq!(handed[0].promise, Some(Promise::Durable), "{opening:?}");
            assert_eq!(handed[0].after_incarnation, None, "{opening:?}");
        }
    }

    // With it, the bit is the memory point and its absence the partition's
    // own promise; the incarnation of "after" is carried.
    let mut rig = Rig::open(CAPABLE);
    for message in [&replicated, &read_at, &built] {
        rig.send_raw(&promised_frame(message));
    }
    let handed = rig.gateway.take();
    let none = |m: &Message| {
        let mut out = m.clone();
        out.promise = None;
        out
    };
    assert_eq!(
        handed,
        vec![replicated.clone(), none(&read_at), none(&built)]
    );
    let (_, flags) = rig.ask(replicated.clone());
    assert_eq!(flags & PROMISE_BITS, 0x10);
    let (_, flags) = rig.ask(read_at.clone());
    assert_eq!(flags & PROMISE_BITS, 0x20);
    let (_, flags) = rig.ask(built.clone());
    assert_eq!(flags & PROMISE_BITS, 0);
    let handed = rig.gateway.take();
    let promises: Vec<_> = handed
        .iter()
        .map(|m| (m.promise, m.after_incarnation))
        .collect();
    assert_eq!(
        promises,
        [
            (Some(Promise::Replicated), None),
            (None, Some(2)),
            (None, None)
        ]
    );

    // The two kinds pass on, and one that names too little is refused
    // alone.
    let mut wait = Message::new(Kind::WaitDurable, 0).with_after(after);
    wait.after_incarnation = Some(1);
    let boundaries = Message::new(Kind::Boundaries, 0).with_after(position(0));
    let (wait_id, _) = rig.ask(wait.clone());
    let (boundaries_id, _) = rig.ask(boundaries.clone());
    let handed = rig.gateway.take();
    let kinds: Vec<_> = handed.iter().map(|m| (m.kind, m.request)).collect();
    assert_eq!(
        kinds,
        [
            (Kind::WaitDurable, wait_id),
            (Kind::Boundaries, boundaries_id)
        ]
    );
    assert_eq!(handed[0].after_incarnation, Some(1));
    let (bad, _) = rig.ask(Message::new(Kind::WaitDurable, 0).with_after(after));
    assert!(rig.gateway.take().is_empty());
    let (replies, _) = rig.read();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].request, bad);
    assert!(
        matches!(&replies[0].reply, Reply::Refused(r) if r.code == RefusalCode::BadMessage),
        "{replies:?}"
    );
}

#[test]
fn a_connection_without_the_promise_capability_never_gets_a_new_tag_or_refusal_code() {
    let new_replies = || {
        [
            Reply::Durable {
                incarnation: 1,
                position: position(40),
            },
            Reply::Boundaries {
                boundaries: vec![(1, Lsn(40))],
            },
            Reply::Refused(Refusal::position_lost(1, Lsn(40))),
            Reply::Refused(Refusal::not_caught_up(2, 50)),
        ]
    };
    for opening in NOT_CAPABLE {
        let mut rig = Rig::open(opening);
        // The two kinds are refused as a server that does not know them
        // refuses them, and reach no one.
        let mut wait = Message::new(Kind::WaitDurable, 0).with_after(position(40));
        wait.after_incarnation = Some(1);
        let boundaries = Message::new(Kind::Boundaries, 0).with_after(position(0));
        let mut asked = Vec::new();
        for message in [wait, boundaries] {
            asked.push(rig.ask(message).0);
        }
        assert!(rig.gateway.take().is_empty(), "{opening:?}");
        let (replies, raw) = rig.read();
        let refused: Vec<_> = replies
            .iter()
            .map(|o| match &o.reply {
                Reply::Refused(r) => (o.request, r.code),
                other => panic!("{opening:?}: {other:?}"),
            })
            .collect();
        assert_eq!(
            refused,
            asked
                .iter()
                .map(|&r| (r, RefusalCode::BadMessage))
                .collect::<Vec<_>>(),
            "{opening:?}"
        );
        for raw in &raw {
            assert_eq!(tag_and_code(raw), (9, Some(RefusalCode::BadMessage as u8)));
        }

        // A reply only a client naming the capability reads is never sent:
        // each is counted and the request refused with an outcome not
        // known.
        for (i, reply) in new_replies().into_iter().enumerate() {
            let (request, _) = rig.ask(Message::command(0, "set", "k", "v"));
            let (got, raw) = rig.answer(Outbound::new(request, reply));
            assert_eq!(got.request, request);
            assert!(
                matches!(&got.reply, Reply::Refused(r) if r.code == RefusalCode::Internal),
                "{opening:?}: {got:?}"
            );
            assert_eq!(tag_and_code(&raw), (9, Some(RefusalCode::Internal as u8)));
            assert_eq!(rig.carrier.withheld(), i as u64 + 1, "{opening:?}");
        }
        // Nor is a reply wrapped, whatever it carries.
        let (request, _) = rig.ask(Message::command(0, "set", "k", "v"));
        let sent = Outbound {
            request,
            reply: Reply::Accepted {
                position: position(41),
                body: Bytes::new(),
            },
            promised: Some(Promised {
                incarnation: 1,
                durable_through: Lsn(40),
            }),
        };
        let (got, raw) = rig.answer(sent);
        assert_eq!(raw[0], 1, "{opening:?}");
        assert_eq!(got.promised, None, "{opening:?}");
        assert_eq!(rig.carrier.withheld(), 4, "{opening:?}");
    }

    // A client that names it is sent each as it is.
    let mut rig = Rig::open(CAPABLE);
    for (reply, (tag, code)) in new_replies().into_iter().zip([
        (15, None),
        (16, None),
        (9, Some(RefusalCode::PositionLost as u8)),
        (9, Some(RefusalCode::NotCaughtUp as u8)),
    ]) {
        let (request, _) = rig.ask(Message::command(0, "set", "k", "v"));
        let (got, raw) = rig.answer(Outbound::new(request, reply.clone()));
        assert_eq!(got, Outbound::new(request, reply));
        assert_eq!(tag_and_code(&raw), (tag, code));
    }
    assert_eq!(rig.carrier.withheld(), 0);
}
