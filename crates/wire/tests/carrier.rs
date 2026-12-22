//! The server side of the protocol, driven over an in-memory connection
//! with a gateway that records what it is handed.

use std::collections::BTreeSet;

use bytes::Bytes;
use zero_rs_wire::frame::{
    self, ClientHello, Direction, Frame, FrameDecoder, FrameError, HEADER_LEN, ServerHello,
};
use zero_rs_wire::{
    ABANDONED, ClientCodec, ClientConfig, ClientError, ClientEvent, FrameLimits, OutboundBatch,
    PREFACE, REFUSED_STREAM, VERSION, WireCarrier, WireConfig,
};
use zr_core::{
    BlobRef, IdemKey, Lsn, Nanos, PartitionId, Position, Refusal, RefusalCode, RoutingHash,
};
use zr_gateway::message::Promised;
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    BLOB_LOAD, BLOB_STORE, Backend, Budget, Carrier, Check, CheckCtx, Checks, CloseReason,
    ConnEvent, ConnInfo, ConnState, Connection, Gateway, Kind, Limits, Message, Outbound, Read,
    Reply, RequestId, Slot, StreamError, StreamId, StreamKind, Verdict,
};

const SECOND: Nanos = 1_000_000_000;
const S: StreamId = StreamId::SINGLE;

/// A carrier on the server end of an in-memory connection, and the client
/// end to talk to it with.
struct Rig {
    client: MemConn,
    server: MemConn,
    carrier: WireCarrier,
    gateway: Recorder,
    now: Nanos,
    /// Decodes what the server sends.
    decoder: FrameDecoder,
    /// The limits a batch from the server is held to.
    limits: FrameLimits,
    /// The type of every frame the server has sent, in order.
    kinds: Vec<u8>,
    /// The largest length field of a frame the server has sent.
    largest: usize,
    /// The server ended its side of the stream.
    ended: bool,
    /// How the server closed the connection, if it did.
    closed: Option<(u64, String)>,
}

impl Rig {
    /// A connection on which nothing has been sent yet.
    fn new(config: WireConfig) -> Rig {
        let (client, server) = MemConn::pair_single();
        let limits = config.limits();
        let decoder = FrameDecoder::new(Direction::ToClient, limits);
        Rig {
            client,
            server,
            carrier: WireCarrier::new(config),
            gateway: Recorder::new(),
            now: 1_000 * SECOND,
            decoder,
            limits,
            kinds: Vec::new(),
            largest: 0,
            ended: false,
            closed: None,
        }
    }

    /// A connection whose preface has been taken.
    fn open(config: WireConfig) -> Rig {
        let mut rig = Rig::new(config);
        rig.send(&PREFACE);
        rig
    }

    fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
    }

    /// Writes bytes from the client and lets the carrier act on them.
    fn send(&mut self, bytes: &[u8]) {
        self.client.write_all(S, bytes);
        self.drive();
    }

    fn deliver(&mut self, request: RequestId, reply: Reply) {
        let out = Outbound::new(request, reply);
        self.carrier
            .deliver(&mut self.server, &mut self.gateway, out, self.now);
    }

    /// Reads what the server has sent so far and decodes the frames it
    /// completes. Also says how many bytes there were.
    fn read_counted(&mut self) -> (Vec<ClientEvent>, usize) {
        let (bytes, end) = self.client.read_available(S).expect("read failed");
        self.ended |= end;
        let mut input = &bytes[..];
        let mut events = Vec::new();
        while let Some(got) = self.decoder.decode(&mut input).expect("a bad frame") {
            self.kinds.push(got.kind);
            self.largest = self.largest.max(1 + got.body.len());
            events_of(got, &self.limits, &mut events);
        }
        (events, bytes.len())
    }

    fn read_raw(&mut self) -> Vec<Frame> {
        let (bytes, end) = self.client.read_available(S).expect("read failed");
        self.ended |= end;
        let mut input = &bytes[..];
        let mut frames = Vec::new();
        while let Some(got) = self.decoder.decode(&mut input).expect("a bad frame") {
            frames.push(got);
        }
        frames
    }

    /// Reads and decodes what the server has sent so far.
    fn read(&mut self) -> Vec<ClientEvent> {
        self.read_counted().0
    }

    /// Reads what the server has sent, lets the carrier continue, and goes
    /// on until no more bytes come.
    fn read_all(&mut self) -> Vec<ClientEvent> {
        let mut events = Vec::new();
        loop {
            let (more, bytes) = self.read_counted();
            events.extend(more);
            self.drive();
            if bytes == 0 {
                return events;
            }
        }
    }

    /// How many requests are in flight and how many subscriptions are
    /// counted.
    fn counts(&self) -> (usize, usize) {
        (self.carrier.in_flight(), self.carrier.subscriptions())
    }

    /// How the server closed the connection, if it did: the code and the
    /// reason it gave.
    fn closed(&mut self) -> Option<(u64, String)> {
        for event in self.client.events() {
            if let ConnEvent::Closed {
                reason: CloseReason::Peer { code, reason },
            } = event
            {
                self.closed = Some((code, String::from_utf8_lossy(&reason).into_owned()));
            }
        }
        self.closed.clone()
    }

    /// Whether the server closed the connection without having sent
    /// anything that is still unread.
    fn nothing_to_read(&mut self) -> bool {
        matches!(
            self.client.read(S, &mut [0u8; 64]),
            Err(StreamError::Closed) | Ok(Read::Blocked) | Ok(Read::End)
        )
    }

    /// Answers everything the gateway holds with a refusal.
    fn refuse_everything(&mut self) {
        let mut requests: Vec<RequestId> = Vec::new();
        requests.extend(self.gateway.take().iter().map(|m| m.request));
        requests.extend(self.gateway.stored.drain(..).map(|(request, _)| request));
        requests.extend(self.gateway.loaded.drain(..).map(|(request, _)| request));
        for request in requests {
            let refusal = Refusal::new(RefusalCode::ShuttingDown, "");
            self.deliver(request, Reply::Refused(refusal));
        }
    }
}

/// Adds what a frame from the server says to `events`: the replies and
/// pushes of a batch one by one, as a client takes them.
fn events_of(got: Frame, limits: &FrameLimits, events: &mut Vec<ClientEvent>) {
    if got.kind == frame::OUTBOUND_BATCH {
        let batch = OutboundBatch::parse(got, limits).expect("a bad batch");
        for outbound in batch {
            events.push(ClientEvent::Outbound(outbound.expect("a bad entry")));
        }
    } else {
        events.push(ClientEvent::parse(got).expect("a bad body"));
    }
}

fn abandoned(why: &str) -> Option<(u64, String)> {
    Some((ABANDONED, why.to_string()))
}

fn position(lsn: u64) -> Position {
    Position {
        partition: 3,
        lsn: Lsn(lsn),
    }
}

fn command(request: RequestId) -> Message {
    Message::command(request, "set", format!("key-{request}"), "value")
}

fn query(request: RequestId) -> Message {
    Message::query(request, "get", format!("key-{request}"), "")
}

fn answer(len: usize) -> Reply {
    Reply::Answer {
        position: position(1),
        body: Bytes::from(vec![b'a'; len]),
    }
}

fn push(len: usize) -> Reply {
    Reply::Push {
        topic: Bytes::from_static(b"topic"),
        place: zr_core::Place::whole(position(2)),
        body: Bytes::from(vec![b'p'; len]),
    }
}

fn refused(code: RefusalCode, detail: &str) -> Reply {
    Reply::Refused(Refusal::new(code, detail))
}

fn message_frame(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    frame::put_message(&mut out, message, usize::MAX).unwrap();
    out
}

fn ping_frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::put_ping(&mut out, body).unwrap();
    out
}

fn outbound_frame(request: RequestId, reply: &Reply) -> Vec<u8> {
    let mut out = Vec::new();
    let outbound = Outbound {
        request,
        reply: reply.clone(),
        promised: None,
    };
    frame::put_outbound(&mut out, &outbound, usize::MAX).unwrap();
    out
}

/// A frame header that promises `len` bytes of type `kind`.
fn header(len: u32, kind: u8) -> Vec<u8> {
    let mut out = len.to_le_bytes().to_vec();
    out.push(kind);
    out
}

fn reply_event(request: RequestId, mut reply: Reply) -> ClientEvent {
    if let Reply::Push { place, .. } = &mut reply
        && place.fact().is_whole()
    {
        *place = zr_core::Place::untold(place.position());
    }
    ClientEvent::Outbound(Outbound::new(request, reply))
}

fn pong(body: &'static [u8]) -> ClientEvent {
    ClientEvent::Pong(Bytes::from_static(body))
}

/// Expects the server to have said goodbye with `code` as the last thing it
/// sent, to have ended its side of the stream and to be done. Returns the
/// events before the goodbye and its detail.
fn expect_goaway(rig: &mut Rig, code: RefusalCode) -> (Vec<ClientEvent>, String) {
    let mut events = rig.read_all();
    let Some(ClientEvent::GoAway { code: got, detail }) = events.pop() else {
        panic!("no GOAWAY at the end of {events:?}");
    };
    assert_eq!(got, code, "{detail}");
    assert!(rig.ended, "the server did not end the stream");
    assert!(rig.carrier.is_done());
    assert_eq!(rig.carrier.next_timeout(), None);
    assert_eq!(rig.closed(), None, "a GOAWAY ends the stream cleanly");
    (events, detail)
}

/// Expects the server to have closed the connection when one of its clocks
/// ran out, with a `GOAWAY` of the code `ShuttingDown` whose detail
/// contains `why`, and the stream ended cleanly. Returns the events before
/// the goodbye.
fn timed_out(rig: &mut Rig, why: &str) -> Vec<ClientEvent> {
    let (events, detail) = expect_goaway(rig, RefusalCode::ShuttingDown);
    assert!(detail.contains(why), "{detail}");
    events
}

/// A deterministic source of pseudo-random numbers.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn a_carrier_can_move_between_threads() {
    fn is_send<T: Send>() {}
    is_send::<WireCarrier>();
}

#[test]
fn every_frame_type_travels_both_ways() {
    let mut rig = Rig::new(WireConfig::default());
    let deposit = Message::command(1, "deposit", "acct-1", "100")
        .with_idem(IdemKey(7))
        .with_credential("token");
    let mut balance = Message::query(2, "balance", "acct-1", "");
    balance.after = Some(zr_gateway::After::Position(position(4)));
    let typing = Message::signal(3, "typing", "room-9", "x");
    let subscribe = Message::subscribe(4, "room-9");
    let blob = BlobRef {
        hash: [9; 32],
        len: 5,
    };

    let mut bytes = PREFACE.to_vec();
    for message in [&deposit, &balance, &typing, &subscribe] {
        bytes.extend_from_slice(&message_frame(message));
    }
    frame::put_store_blob(&mut bytes, 5, b"", b"hello", usize::MAX).unwrap();
    frame::put_load_blob(&mut bytes, 6, b"", &blob).unwrap();
    frame::put_ping(&mut bytes, b"12345678").unwrap();
    rig.send(&bytes);

    assert_eq!(
        rig.gateway.messages,
        vec![deposit, balance, typing, subscribe]
    );
    assert_eq!(rig.gateway.stored, vec![(5, Bytes::from_static(b"hello"))]);
    assert_eq!(rig.gateway.loaded, vec![(6, blob)]);
    assert_eq!(rig.carrier.in_flight(), 6);
    assert_eq!(rig.read(), vec![pong(b"12345678")]);

    let replies = vec![
        (
            1,
            Reply::Accepted {
                position: position(10),
                body: "ok".into(),
            },
        ),
        (
            2,
            Reply::Answer {
                position: position(10),
                body: "100".into(),
            },
        ),
        (3, Reply::Signalled),
        (
            4,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(position(10)),
            },
        ),
        (
            4,
            Reply::Push {
                topic: "room-9".into(),
                place: zr_core::Place::whole(position(11)),
                body: "hi".into(),
            },
        ),
        (5, Reply::BlobStored { blob }),
        (
            6,
            Reply::Blob {
                blob,
                body: "hello".into(),
            },
        ),
    ];
    for (request, reply) in &replies {
        rig.deliver(*request, reply.clone());
    }
    let expected: Vec<ClientEvent> = replies
        .into_iter()
        .map(|(request, reply)| reply_event(request, reply))
        .collect();
    assert_eq!(rig.read(), expected);
    assert_eq!(rig.carrier.in_flight(), 0);
    assert_eq!(rig.carrier.subscriptions(), 1);

    // The replies not seen yet: a rejection, the end of a subscription both
    // ways, and a refusal.
    let unsubscribe = Message::unsubscribe(4, "room-9");
    let mut bytes = message_frame(&unsubscribe);
    bytes.extend_from_slice(&message_frame(&command(7)));
    bytes.extend_from_slice(&message_frame(&Message::subscribe(8, "room-1")));
    bytes.extend_from_slice(&message_frame(&query(9)));
    rig.send(&bytes);
    assert_eq!(rig.gateway.messages[4], unsubscribe);
    let replies = vec![
        (4, Reply::Unsubscribed),
        (
            7,
            Reply::Rejected {
                body: "no funds".into(),
            },
        ),
        (
            8,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(position(12)),
            },
        ),
        (
            8,
            Reply::Lagged {
                topic: "room-1".into(),
                position: position(13),
            },
        ),
        (9, refused(RefusalCode::NotFound, "no such query")),
    ];
    for (request, reply) in &replies {
        rig.deliver(*request, reply.clone());
    }
    let expected: Vec<ClientEvent> = replies
        .into_iter()
        .map(|(request, reply)| reply_event(request, reply))
        .collect();
    assert_eq!(rig.read(), expected);
    assert_eq!(rig.carrier.in_flight(), 0);
    assert_eq!(rig.carrier.subscriptions(), 0);

    // And the goodbye.
    rig.carrier.go_away(
        &mut rig.server,
        RefusalCode::ShuttingDown,
        "restarting",
        rig.now,
    );
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::ShuttingDown);
    assert!(before.is_empty());
    assert_eq!(detail, "restarting");
}

#[test]
fn many_requests_in_one_write_are_answered_in_any_order() {
    let mut rig = Rig::open(WireConfig::default());
    let count = 600u64;
    let mut bytes = Vec::new();
    for request in 1..=count {
        bytes.extend_from_slice(&message_frame(&command(request)));
    }
    rig.send(&bytes);
    let expected: Vec<Message> = (1..=count).map(command).collect();
    assert_eq!(rig.gateway.messages, expected);
    assert_eq!(rig.carrier.in_flight(), count as usize);

    // Answer them in an order that has nothing to do with the order asked.
    let mut order: Vec<u64> = (1..=count).collect();
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for i in (1..order.len()).rev() {
        order.swap(i, rng.below(i + 1));
    }
    assert_ne!(order, (1..=count).collect::<Vec<_>>());
    for &request in &order {
        rig.deliver(
            request,
            Reply::Accepted {
                position: position(request),
                body: Bytes::from(request.to_string()),
            },
        );
    }
    let expected: Vec<ClientEvent> = order
        .iter()
        .map(|&request| {
            reply_event(
                request,
                Reply::Accepted {
                    position: position(request),
                    body: Bytes::from(request.to_string()),
                },
            )
        })
        .collect();
    assert_eq!(rig.read_all(), expected);
    assert_eq!(rig.carrier.in_flight(), 0);
    assert_eq!(rig.carrier.pending_output(), 0);
    assert!(!rig.carrier.is_done());
}

/// A stream with every kind of client frame, and a check that a carrier
/// took all of it.
fn sample_stream() -> Vec<u8> {
    let mut bytes = PREFACE.to_vec();
    bytes.extend_from_slice(&message_frame(&command(1)));
    frame::put_ping(&mut bytes, b"a").unwrap();
    frame::put_store_blob(&mut bytes, 2, b"", &[0x5a; 300], usize::MAX).unwrap();
    frame::put_load_blob(&mut bytes, 3, b"", &sample_blob()).unwrap();
    bytes.extend_from_slice(&message_frame(&query(4)));
    frame::put_ping(&mut bytes, b"").unwrap();
    bytes.extend_from_slice(&message_frame(&Message::subscribe(5, "topic")));
    bytes
}

fn sample_blob() -> BlobRef {
    BlobRef {
        hash: [0x11; 32],
        len: 300,
    }
}

fn assert_sample_taken(rig: &mut Rig, what: &str) {
    assert_eq!(
        rig.gateway.messages,
        vec![command(1), query(4), Message::subscribe(5, "topic")],
        "{what}"
    );
    assert_eq!(
        rig.gateway.stored,
        vec![(2, Bytes::from(vec![0x5a; 300]))],
        "{what}"
    );
    assert_eq!(rig.gateway.loaded, vec![(3, sample_blob())], "{what}");
    assert_eq!(rig.read(), vec![pong(b"a"), pong(b"")], "{what}");
    assert_eq!(rig.carrier.in_flight(), 5, "{what}");
    assert!(!rig.carrier.is_done(), "{what}");
}

#[test]
fn frames_split_at_any_byte_boundary_are_taken_alike() {
    let bytes = sample_stream();
    for cut in 0..=bytes.len() {
        let mut rig = Rig::new(WireConfig::default());
        rig.send(&bytes[..cut]);
        rig.send(&bytes[cut..]);
        assert_sample_taken(&mut rig, &format!("split at {cut}"));
    }
    for size in [1, 2, 3, 5, 7, 13, 100] {
        let mut rig = Rig::new(WireConfig::default());
        for piece in bytes.chunks(size) {
            rig.send(piece);
        }
        assert_sample_taken(&mut rig, &format!("pieces of {size}"));
    }
}

#[test]
fn a_frame_larger_than_the_connection_holds_arrives_in_pieces() {
    let mut rig = Rig::open(WireConfig::default());
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let mut bytes = Vec::new();
    frame::put_store_blob(&mut bytes, 1, b"", &data, usize::MAX).unwrap();
    bytes.extend_from_slice(&message_frame(&command(2)));
    let mut rest = &bytes[..];
    let mut rounds = 0;
    while !rest.is_empty() {
        let taken = rig.client.write(S, rest).unwrap();
        rest = &rest[taken..];
        rig.drive();
        rounds += 1;
        assert!(rounds < 1000, "the carrier stopped reading");
    }
    assert!(rounds > 10);
    assert_eq!(rig.gateway.stored.len(), 1);
    assert_eq!(rig.gateway.stored[0].0, 1);
    assert_eq!(&rig.gateway.stored[0].1[..], &data[..]);
    assert_eq!(rig.gateway.messages, vec![command(2)]);

    // And a large reply goes back out the same way.
    let blob = BlobRef {
        hash: [1; 32],
        len: data.len() as u64,
    };
    let reply = Reply::Blob {
        blob,
        body: Bytes::from(data),
    };
    rig.deliver(1, reply.clone());
    assert!(rig.carrier.pending_output() > 900_000);
    assert_eq!(rig.read_all(), vec![reply_event(1, reply)]);
    assert_eq!(rig.carrier.pending_output(), 0);
}

#[test]
fn the_in_flight_limit_stops_reading_and_answers_resume_it() {
    let config = WireConfig {
        max_in_flight: 2,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    // Sixty requests of about a kilobyte, far more than the carrier reads
    // in one go, and a ping at the very end.
    let requests: Vec<Message> = (1..=60)
        .map(|request| Message::command(request, "put", "key", vec![request as u8; 1000]))
        .collect();
    let mut bytes = Vec::new();
    for message in &requests {
        bytes.extend_from_slice(&message_frame(message));
    }
    frame::put_ping(&mut bytes, b"end").unwrap();
    assert!(bytes.len() > 60_000);
    rig.send(&bytes);
    assert_eq!(rig.gateway.messages, requests[..2]);
    assert_eq!(rig.carrier.in_flight(), 2);

    // Nothing more is read however often the carrier is driven: most of
    // what was written is still in the connection, which therefore has
    // little room for more.
    rig.drive();
    rig.drive();
    assert_eq!(rig.gateway.messages.len(), 2);
    let room = rig.client.write(S, &[0u8; 64 * 1024]).unwrap();
    assert!(room < 32 * 1024, "the carrier read ahead: room for {room}");
    // What was just written is not a frame, so take the connection no
    // further in this test than the requests already in it.
    assert!(rig.read().is_empty());

    // While the carrier is the one not reading, the client is not idle.
    rig.now += 3600 * SECOND;
    rig.drive();
    assert!(!rig.carrier.is_done());
    assert_eq!(rig.carrier.next_timeout(), None);

    // Each answer lets exactly one more request through, in order.
    for answered in 1..=58u64 {
        rig.deliver(answered, Reply::Signalled);
        assert_eq!(rig.gateway.messages.len(), answered as usize + 2);
        assert_eq!(rig.carrier.in_flight(), 2);
    }
    assert_eq!(rig.gateway.messages, requests);
    // The ping behind the last request is answered as soon as it is the
    // next thing to read, though two requests are still in flight.
    let replies = rig.read_all();
    assert_eq!(replies.len(), 59);
    assert_eq!(replies[57], reply_event(58, Reply::Signalled));
    assert_eq!(replies[58], pong(b"end"));
}

#[test]
fn a_ping_at_the_in_flight_limit_is_answered_unless_a_request_is_ahead_of_it() {
    let config = WireConfig {
        max_in_flight: 1,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let mut bytes = message_frame(&command(1));
    bytes.extend_from_slice(&ping_frame(b"one"));
    bytes.extend_from_slice(&message_frame(&command(2)));
    bytes.extend_from_slice(&ping_frame(b"two"));
    bytes.extend_from_slice(&message_frame(&command(3)));
    rig.send(&bytes);
    // The limit is reached, and the ping right behind it is answered all
    // the same: a client whose requests are all in flight still hears from
    // the server. The one behind the next request waits with it.
    assert_eq!(rig.gateway.messages, vec![command(1)]);
    assert_eq!(rig.read(), vec![pong(b"one")]);

    rig.deliver(1, Reply::Signalled);
    assert_eq!(rig.gateway.messages, vec![command(1), command(2)]);
    assert_eq!(
        rig.read(),
        vec![reply_event(1, Reply::Signalled), pong(b"two")]
    );

    rig.deliver(2, Reply::Signalled);
    assert_eq!(
        rig.gateway.messages,
        vec![command(1), command(2), command(3)]
    );
    assert_eq!(rig.read(), vec![reply_event(2, Reply::Signalled)]);
    rig.deliver(3, Reply::Signalled);
    assert_eq!(rig.carrier.in_flight(), 0);
}

#[test]
fn a_ping_at_the_in_flight_limit_is_answered_however_it_arrives() {
    let config = WireConfig {
        max_in_flight: 1,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config.clone());
    rig.send(&message_frame(&command(1)));
    assert_eq!(rig.counts(), (1, 0));

    // A byte at a time.
    let ping = ping_frame(b"piece by piece");
    for byte in &ping[..ping.len() - 1] {
        rig.send(&[*byte]);
        assert!(rig.read().is_empty());
    }
    rig.send(&ping[ping.len() - 1..]);
    assert_eq!(rig.read(), vec![pong(b"piece by piece")]);

    // Several at once: the empty one a keepalive sends, and the longest one
    // there may be.
    let longest = [7u8; frame::MAX_PING];
    let mut bytes = ping_frame(b"");
    bytes.extend_from_slice(&ping_frame(b"a"));
    bytes.extend_from_slice(&ping_frame(&longest));
    rig.send(&bytes);
    assert_eq!(
        rig.read(),
        vec![
            pong(b""),
            pong(b"a"),
            ClientEvent::Pong(Bytes::copy_from_slice(&longest))
        ]
    );

    // A ping behind a request the limit holds back waits for it.
    rig.send(&message_frame(&command(2)));
    rig.send(&ping_frame(b"behind"));
    assert_eq!(rig.gateway.messages, vec![command(1)]);
    assert!(rig.read().is_empty());
    rig.deliver(1, Reply::Signalled);
    assert_eq!(rig.gateway.messages, vec![command(1), command(2)]);
    assert_eq!(
        rig.read(),
        vec![reply_event(1, Reply::Signalled), pong(b"behind")]
    );
    assert!(rig.carrier.is_open());

    // The stream ends inside a ping: the client is told, as anywhere else.
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&command(1)));
    rig.send(&ping[..7]);
    rig.client.finish(S).unwrap();
    rig.drive();
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
    assert!(before.is_empty(), "{before:?}");
    assert_eq!(detail, "the stream ended inside a frame");
}

#[test]
fn past_the_in_flight_limit_the_carrier_reads_no_more_than_a_chunk_ahead_for_pings() {
    let config = WireConfig {
        max_in_flight: 1,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&command(1)));
    assert_eq!(rig.counts(), (1, 0));
    // Sixty requests of about a kilobyte behind the limit, and a ping at the
    // very end.
    let mut bytes = Vec::new();
    for request in 2..=61 {
        let message = Message::command(request, "put", "key", vec![request as u8; 1000]);
        bytes.extend_from_slice(&message_frame(&message));
    }
    bytes.extend_from_slice(&ping_frame(b"end"));
    assert!(bytes.len() > 60_000);
    rig.send(&bytes);
    rig.drive();
    rig.drive();
    // Looking for pings, the carrier read one chunk of 16 KiB, found a
    // request in front of it and read no further.
    let room = rig.client.write(S, &[0u8; 64 * 1024]).unwrap();
    let unread = bytes.len() - 16 * 1024;
    assert_eq!(room, 64 * 1024 - unread, "room for {room} bytes");
    assert!(rig.read().is_empty());
    assert_eq!(rig.gateway.messages, vec![command(1)]);
    assert!(rig.carrier.is_open());
}

#[test]
fn output_waits_for_a_small_window_and_goes_on_when_there_is_room() {
    let mut rig = Rig::open(WireConfig::default());
    let mut bytes = Vec::new();
    for request in 1..=20 {
        bytes.extend_from_slice(&message_frame(&query(request)));
    }
    rig.send(&bytes);
    assert_eq!(rig.gateway.messages.len(), 20);

    rig.client.set_window(48);
    let mut total = 0;
    for request in 1..=20 {
        rig.deliver(request, answer(100));
        total += outbound_frame(request, &answer(100)).len();
    }
    // The connection took what fits its window and the carrier kept the
    // rest.
    assert_eq!(rig.carrier.pending_output(), total - 48);
    // Driving it changes nothing until the client reads.
    rig.drive();
    rig.drive();
    assert_eq!(rig.carrier.pending_output(), total - 48);

    let mut events = Vec::new();
    let mut waiting = rig.carrier.pending_output();
    let mut rounds = 0;
    while events.len() < 20 {
        events.extend(rig.read());
        rig.drive();
        // Each time the client reads, exactly one window more goes out.
        let now_waiting = rig.carrier.pending_output();
        assert_eq!(now_waiting, waiting.saturating_sub(48));
        waiting = now_waiting;
        rounds += 1;
        assert!(rounds < 1000, "the carrier stopped writing");
    }
    let expected: Vec<ClientEvent> = (1..=20)
        .map(|request| reply_event(request, answer(100)))
        .collect();
    assert_eq!(events, expected);
    assert_eq!(rig.carrier.pending_output(), 0);
    assert_eq!(rig.carrier.in_flight(), 0);
}

#[test]
fn a_client_too_slow_for_its_pushes_is_closed() {
    let config = WireConfig {
        max_pending_output: 2000,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&Message::subscribe(1, "topic")));
    rig.client.set_window(100);
    let subscribed = Reply::Subscribed {
        mark: zr_core::Mark::whole(position(1)),
    };
    rig.deliver(1, subscribed.clone());
    let mut written = outbound_frame(1, &subscribed).len();
    let each = outbound_frame(1, &push(100)).len();

    // The client reads nothing. Pushes pile up until one of them leaves
    // more waiting than is allowed.
    let mut pushes = 0;
    loop {
        rig.deliver(1, push(100));
        pushes += 1;
        written += each;
        // The connection holds the first hundred bytes; the rest waits.
        let waiting = written - 100;
        if waiting > 2000 {
            break;
        }
        assert!(!rig.carrier.is_done(), "closed after {pushes} pushes");
        assert_eq!(rig.carrier.pending_output(), waiting);
    }
    assert!(pushes > 10);
    assert!(rig.carrier.is_done());
    assert_eq!(rig.carrier.pending_output(), 0);
    assert_eq!(rig.carrier.next_timeout(), None);
    assert_eq!(rig.closed(), abandoned("client is not reading"));
    // More pushes for the closed connection are dropped.
    rig.deliver(1, push(100));
    assert!(rig.carrier.is_done());
}

#[test]
fn replies_are_kept_however_slow_the_client_is() {
    let config = WireConfig {
        max_pending_output: 2000,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let mut bytes = Vec::new();
    for request in 1..=50 {
        bytes.extend_from_slice(&message_frame(&query(request)));
    }
    rig.send(&bytes);
    rig.client.set_window(100);
    for request in 1..=50 {
        rig.deliver(request, answer(100));
    }
    // Far more than the limit is waiting, and the connection is still open.
    assert!(rig.carrier.pending_output() > 5000);
    assert!(!rig.carrier.is_done());

    // While that much is waiting no further request is read: not even a
    // ping is answered.
    let mut more = ping_frame(b"wait");
    more.extend_from_slice(&message_frame(&query(51)));
    rig.send(&more);
    assert_eq!(rig.gateway.messages.len(), 50);

    // Once the client reads, everything arrives, in order, and reading goes
    // on.
    let mut expected: Vec<ClientEvent> = (1..=50)
        .map(|request| reply_event(request, answer(100)))
        .collect();
    expected.push(pong(b"wait"));
    assert_eq!(rig.read_all(), expected);
    assert_eq!(rig.gateway.messages.len(), 51);
    assert_eq!(rig.gateway.messages[50], query(51));
}

#[test]
fn a_push_on_top_of_waiting_replies_closes_the_connection() {
    let config = WireConfig {
        max_pending_output: 2000,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let mut bytes = message_frame(&Message::subscribe(1, "topic"));
    for request in 2..=40 {
        bytes.extend_from_slice(&message_frame(&query(request)));
    }
    rig.send(&bytes);
    rig.deliver(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position(1)),
        },
    );
    assert_eq!(rig.read().len(), 1);
    rig.client.set_window(100);
    for request in 2..=40 {
        rig.deliver(request, answer(100));
    }
    assert!(rig.carrier.pending_output() > 2000);
    assert!(!rig.carrier.is_done());
    rig.deliver(1, push(1));
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("client is not reading"));
}

#[test]
fn a_large_push_to_a_client_that_reads_is_no_reason_to_close() {
    let config = WireConfig {
        max_pending_output: 2000,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&Message::subscribe(1, "topic")));
    rig.deliver(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position(1)),
        },
    );
    // The push alone is larger than what may wait, but the connection takes
    // all of it at once, so nothing waits.
    rig.deliver(1, push(10_000));
    assert!(!rig.carrier.is_done());
    assert_eq!(rig.carrier.pending_output(), 0);
    assert_eq!(rig.read().len(), 2);
}

#[test]
fn a_ping_flood_from_a_client_that_does_not_read_is_held_back() {
    let config = WireConfig {
        max_pending_output: 1024,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let ping = ping_frame(b"0123456789abcdef");
    let batch: Vec<u8> = ping.repeat(1000);
    let mut sent = 0usize;
    let mut stalled = 0;
    for _ in 0..200 {
        let taken = rig.client.write(S, &batch).unwrap();
        // Only whole pings count as sent; cut the rest off by finishing the
        // partial one in the next round.
        sent += taken;
        rig.drive();
        // Whatever the client does, the answers waiting for it stay within
        // the limit and one pong more.
        assert!(rig.carrier.pending_output() < 1024 + ping.len());
        if taken == 0 {
            stalled += 1;
        }
        if !taken.is_multiple_of(ping.len()) {
            // Complete the ping that was cut, if the connection lets us.
            let cut = taken % ping.len();
            let rest = &ping[cut..];
            let more = rig.client.write(S, rest).unwrap();
            sent += more;
            if more < rest.len() {
                break;
            }
            rig.drive();
        }
    }
    // The carrier stopped reading, so the connection filled up and the
    // client could not write any more.
    assert!(stalled > 0 || sent < 200 * batch.len());
    assert!(rig.carrier.pending_output() >= 1024);
    assert!(!rig.carrier.is_done());

    // When the client finally reads, every whole ping is answered.
    let whole = sent / ping.len();
    let pongs = rig.read_all();
    assert_eq!(pongs.len(), whole);
    assert!(pongs.iter().all(|e| *e == pong(b"0123456789abcdef")));
    assert_eq!(rig.carrier.pending_output(), 0);
}

#[test]
fn a_connection_that_does_not_send_the_preface_in_time_is_closed() {
    let mut rig = Rig::new(WireConfig::default());
    // Before its first call the carrier does not know the time, so it asks
    // to be driven at once.
    assert_eq!(rig.carrier.next_timeout(), Some(0));
    rig.drive();
    let deadline = rig.now + 5 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    // Part of the preface does not stop the clock.
    rig.now += SECOND;
    rig.send(b"ZR");
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));
    rig.now = deadline - 1;
    rig.drive();
    assert!(!rig.carrier.is_done());

    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.carrier.next_timeout(), None);
    assert_eq!(rig.closed(), abandoned("preface timeout"));
    assert!(rig.nothing_to_read());
}

#[test]
fn the_preface_in_time_starts_the_idle_clock_instead() {
    let mut rig = Rig::new(WireConfig::default());
    rig.drive();
    rig.now += 4 * SECOND;
    rig.send(b"ZRW");
    rig.now += SECOND - 1;
    rig.send(b"1");
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 60 * SECOND));
    rig.now += 30 * SECOND;
    rig.drive();
    assert!(!rig.carrier.is_done());
}

#[test]
fn a_quiet_connection_is_closed_after_the_idle_timeout() {
    let mut rig = Rig::open(WireConfig::default());
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 60 * SECOND));

    // A ping starts the clock afresh.
    rig.now += 59 * SECOND;
    rig.send(&ping_frame(b"still here"));
    let deadline = rig.now + 60 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));
    assert_eq!(rig.read(), vec![pong(b"still here")]);

    rig.now = deadline - 1;
    rig.drive();
    assert!(!rig.carrier.is_done());
    // The client is told why, and the stream ends cleanly.
    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::ShuttingDown);
    assert!(before.is_empty(), "{before:?}");
    assert_eq!(
        detail,
        "the connection was idle: no frame came from the client for 60000 ms"
    );
}

#[test]
fn a_request_that_arrives_after_the_idle_goodbye_is_neither_taken_nor_answered() {
    let mut rig = Rig::open(WireConfig::default());
    // The connection holds less than the goodbye, so it is still closing
    // when a request and a ping come, and holds them whole.
    rig.client.set_window(32);
    rig.now += 60 * SECOND;
    rig.drive();
    assert!(!rig.carrier.is_done());
    assert!(!rig.carrier.is_open());
    let request = message_frame(&command(1));
    let ping = ping_frame(b"");
    assert!(request.len() + ping.len() <= 32);
    rig.send(&request);
    rig.send(&ping);
    assert!(rig.gateway.messages.is_empty());

    rig.client.set_window(64 * 1024);
    let before = timed_out(&mut rig, "idle");
    assert!(before.is_empty(), "{before:?}");
    assert!(rig.gateway.messages.is_empty());
    assert_eq!(rig.counts(), (0, 0));
}

#[test]
fn an_idle_goodbye_the_client_does_not_take_is_given_up_after_the_write_timeout() {
    let mut rig = Rig::open(WireConfig::default());
    rig.client.set_window(4);
    rig.now += 60 * SECOND;
    rig.drive();
    assert!(!rig.carrier.is_done());
    assert!(rig.carrier.pending_output() > 0);
    let deadline = rig.now + 30 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    rig.now = deadline - 1;
    rig.drive();
    assert!(!rig.carrier.is_done());
    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("client is not reading"));
}

#[test]
fn a_frame_that_arrives_with_the_deadline_keeps_the_connection() {
    let mut rig = Rig::open(WireConfig::default());
    rig.now += 60 * SECOND;
    rig.send(&ping_frame(b""));
    assert!(!rig.carrier.is_done());
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 60 * SECOND));
}

#[test]
fn part_of_a_frame_does_not_count_against_the_idle_timeout() {
    // With no minimum rate, which is how it was before there was one. With
    // a rate, a frame that has begun has a time of its own.
    let config = WireConfig {
        min_rate: 0,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let deadline = rig.now + 60 * SECOND;
    let frame = message_frame(&command(1));
    rig.now += 30 * SECOND;
    rig.send(&frame[..3]);
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));
    rig.now += 29 * SECOND;
    rig.send(&frame[3..frame.len() - 1]);
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));
    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    assert!(timed_out(&mut rig, "idle").is_empty());
    assert!(rig.gateway.messages.is_empty());
}

#[test]
fn the_idle_clock_stops_while_the_client_waits_for_the_server() {
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&query(1)));
    // With a request unanswered there is nothing to wait for but the
    // gateway.
    assert_eq!(rig.carrier.next_timeout(), None);
    rig.now += 3600 * SECOND;
    rig.drive();
    assert!(!rig.carrier.is_done());

    // The answer starts the clock afresh.
    rig.deliver(1, answer(10));
    let deadline = rig.now + 60 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));
    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(
        timed_out(&mut rig, "idle"),
        vec![reply_event(1, answer(10))]
    );
}

#[test]
fn a_subscriber_still_has_to_show_it_is_there() {
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&Message::subscribe(1, "topic")));
    rig.deliver(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position(1)),
        },
    );
    let deadline = rig.now + 60 * SECOND;
    // Pushes that the connection takes do not move the deadline.
    rig.now += 30 * SECOND;
    rig.deliver(1, push(10));
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));
    // A ping does.
    rig.send(&ping_frame(b""));
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 60 * SECOND));
}

#[test]
fn a_client_that_takes_no_output_is_closed_after_the_write_timeout() {
    // With no minimum rate, which is how it was before there was one.
    let config = WireConfig {
        min_rate: 0,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&query(1)));
    rig.client.set_window(10);
    rig.deliver(1, answer(1000));
    assert!(rig.carrier.pending_output() > 900);
    let deadline = rig.now + 30 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    // Taking some of it moves the deadline.
    rig.now += 20 * SECOND;
    assert_eq!(rig.client.read(S, &mut [0u8; 5]), Ok(Read::Data(5)));
    rig.drive();
    let deadline = rig.now + 30 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    rig.now = deadline - 1;
    rig.drive();
    assert!(!rig.carrier.is_done());
    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("client is not reading"));
}

#[test]
fn early_data_is_marked_as_such() {
    let config = WireConfig {
        max_in_flight: 2,
        ..WireConfig::default()
    };
    let mut rig = Rig::new(config);
    rig.client.set_early(true);
    let mut bytes = PREFACE.to_vec();
    for request in 1..=3 {
        bytes.extend_from_slice(&message_frame(&query(request)));
    }
    rig.send(&bytes);
    assert_eq!(rig.gateway.messages.len(), 2);
    assert!(rig.gateway.messages.iter().all(|m| m.early));

    // The handshake finishes. What arrives from here on is not early.
    rig.client.set_early(false);
    rig.send(&message_frame(&query(4)));
    // The third request was read as early data, and is still marked so
    // although it is handed over only now.
    rig.deliver(1, answer(1));
    rig.deliver(2, answer(1));
    let early: Vec<(RequestId, bool)> = rig
        .gateway
        .messages
        .iter()
        .map(|m| (m.request, m.early))
        .collect();
    assert_eq!(early, vec![(1, true), (2, true), (3, true), (4, false)]);
}

#[test]
fn a_blob_of_the_default_size_fits_its_frame_with_the_longest_credential() {
    let config = WireConfig::default();
    let mut client = ClientCodec::new(ClientConfig::default());
    let credential = vec![b't'; frame::MAX_BLOB_CREDENTIAL];
    let data = Bytes::from(vec![7u8; 16 << 20]);
    let mut bytes = PREFACE.to_vec();
    frame::put_store_blob(
        &mut bytes,
        1,
        &credential,
        &data,
        config.limits().max_blob_frame,
    )
    .unwrap();
    client.set_credential(Bytes::from(credential.clone()));
    client.store_blob(&data).unwrap();
    let mut rig = Rig::new(config);
    for piece in bytes.chunks(64 * 1024) {
        rig.send(piece);
    }
    assert_eq!(rig.gateway.stored, vec![(1, data)]);
    assert_eq!(rig.gateway.blob_asks[0].credential, Bytes::from(credential));
}

#[test]
fn a_blob_request_brings_its_credential_and_early_data_mark_to_the_gateway() {
    let mut rig = Rig::new(WireConfig::default());
    rig.client.set_early(true);
    let blob = BlobRef {
        hash: [9; 32],
        len: 5,
    };
    let mut bytes = PREFACE.to_vec();
    frame::put_store_blob(&mut bytes, 1, b"token-1", b"hello", usize::MAX).unwrap();
    frame::put_load_blob(&mut bytes, 2, b"token-2", &blob).unwrap();
    rig.send(&bytes);
    let asks: Vec<_> = rig
        .gateway
        .blob_asks
        .iter()
        .map(|m| {
            (
                m.request,
                m.kind,
                m.name_str().to_string(),
                m.credential.clone(),
                m.early,
            )
        })
        .collect();
    assert_eq!(
        asks,
        vec![
            (
                1,
                Kind::Command,
                BLOB_STORE.to_string(),
                Bytes::from_static(b"token-1"),
                true
            ),
            (
                2,
                Kind::Query,
                BLOB_LOAD.to_string(),
                Bytes::from_static(b"token-2"),
                true
            ),
        ]
    );
    assert_eq!(rig.gateway.stored, vec![(1, Bytes::from_static(b"hello"))]);
}

#[test]
fn anything_but_the_preface_closes_the_connection_at_once() {
    let cases: [&[u8]; 7] = [
        b"GET / HTTP/1.1\r\n\r\n",
        b"ZRW2",
        b"zrw1",
        b"Z!",
        b"\0",
        b"ZRWW1",
        b"\x16\x03\x01\x02\x00",
    ];
    for case in cases {
        let mut rig = Rig::new(WireConfig::default());
        rig.send(case);
        assert!(rig.carrier.is_done(), "{case:?}");
        assert_eq!(rig.closed(), abandoned("bad preface"), "{case:?}");
        assert!(rig.nothing_to_read(), "{case:?}");
        assert!(rig.gateway.messages.is_empty());
    }
    // A wrong byte is noticed as soon as it arrives, however the preface is
    // split.
    let mut rig = Rig::new(WireConfig::default());
    rig.send(b"Z");
    rig.send(b"R");
    assert!(!rig.carrier.is_done());
    rig.send(b"X");
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("bad preface"));
}

#[test]
fn an_oversize_frame_is_refused_from_its_header_alone() {
    let config = WireConfig {
        max_frame: 2000,
        max_blob_frame: 5000,
        ..WireConfig::default()
    };
    // A message up to four times its limit, and the first blob to store up
    // to twice its limit, is refused on its own, once its body has been
    // passed over: see
    // a_message_one_byte_over_the_frame_limit_is_refused_and_the_others_are_answered
    // and a_first_blob_to_store_up_to_twice_its_limit_is_refused_alone_and_the_connection_stays.
    let cases = [
        (header(8001, frame::MESSAGE), "over the limit of 2000"),
        (header(20001, frame::STORE_BLOB), "over the limit of 5000"),
        (header(65587, frame::LOAD_BLOB), "over the limit of 65586"),
        (header(18, frame::PING), "over the limit of 17"),
        (header(u32::MAX, frame::MESSAGE), "over the limit of 2000"),
    ];
    for (bytes, expected) in cases {
        let mut rig = Rig::open(config.clone());
        rig.send(&bytes);
        let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
        assert!(before.is_empty());
        assert!(detail.contains(expected), "{detail}");
    }
    // The largest frames allowed are still fine.
    let mut rig = Rig::open(config);
    let mut bytes = Vec::new();
    frame::put_store_blob(&mut bytes, 1, b"", &[1u8; 5000 - 11], usize::MAX).unwrap();
    let mut message = Message::command(2, "n", "k", Vec::new());
    let overhead = message_frame(&message).len() - 4;
    message.payload = Bytes::from(vec![2u8; 2000 - overhead - 1]);
    let frame = message_frame(&message);
    assert_eq!(frame.len() - 4, 2000);
    bytes.extend_from_slice(&frame);
    rig.send(&bytes);
    assert_eq!(rig.gateway.stored.len(), 1);
    assert_eq!(rig.gateway.messages, vec![message]);
    assert!(!rig.carrier.is_done());
}

#[test]
fn an_unknown_frame_type_or_a_zero_length_gets_a_goaway() {
    let cases = [
        (header(1, 0), "unknown frame type 0"),
        (header(1, 5), "unknown frame type 5"),
        (header(1, 8), "unknown frame type 8"),
        (header(9, 99), "unknown frame type 99"),
        (header(1, 127), "unknown frame type 127"),
        (vec![0, 0, 0, 0], "frame length is zero"),
    ];
    for (bytes, expected) in cases {
        let mut rig = Rig::open(WireConfig::default());
        // A good request and a ping go first, then the bad frame, then a
        // request that must not be looked at.
        let mut stream = message_frame(&command(1));
        stream.extend_from_slice(&ping_frame(b"hi"));
        stream.extend_from_slice(&bytes);
        stream.extend_from_slice(&message_frame(&command(2)));
        rig.send(&stream);
        let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
        assert_eq!(before, vec![pong(b"hi")]);
        assert_eq!(detail, expected);
        assert_eq!(rig.gateway.messages, vec![command(1)]);
        // An answer that comes after the goodbye is dropped.
        rig.deliver(1, Reply::Signalled);
        rig.drive();
        assert!(rig.read().is_empty());
    }
}

#[test]
fn a_body_that_does_not_decode_gets_a_goaway() {
    let raw = |kind: u8, body: &[u8]| {
        let mut bytes = header(body.len() as u32 + 1, kind);
        bytes.extend_from_slice(body);
        bytes
    };
    let cases = [
        (raw(frame::MESSAGE, b""), "bad MESSAGE frame"),
        (raw(frame::MESSAGE, b"\x09\x00"), "bad MESSAGE frame"),
        (raw(frame::MESSAGE, &[0xff; 40]), "bad MESSAGE frame"),
        (raw(frame::STORE_BLOB, b"1234567"), "bad STORE_BLOB frame"),
        (raw(frame::STORE_BLOB, b""), "bad STORE_BLOB frame"),
        (raw(frame::LOAD_BLOB, &[0u8; 47]), "bad LOAD_BLOB frame"),
        (raw(frame::LOAD_BLOB, b""), "bad LOAD_BLOB frame"),
    ];
    for (bytes, expected) in cases {
        let mut rig = Rig::open(WireConfig::default());
        rig.send(&bytes);
        let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
        assert!(before.is_empty());
        assert!(detail.starts_with(expected), "{detail}");
        assert!(rig.gateway.messages.is_empty());
        assert!(rig.gateway.stored.is_empty());
        assert!(rig.gateway.loaded.is_empty());
    }
}

#[test]
fn every_truncation_of_a_message_body_gets_a_goaway() {
    let mut whole = Message::command(77, "transfer", "acct-9", "amount=5")
        .with_idem(IdemKey(0xfeed))
        .with_credential("bearer");
    whole.after = Some(zr_gateway::After::Position(position(8)));
    let frame = message_frame(&whole);
    let body = &frame[HEADER_LEN..];
    for cut in 0..body.len() {
        let mut bytes = header(cut as u32 + 1, frame::MESSAGE);
        bytes.extend_from_slice(&body[..cut]);
        let mut rig = Rig::open(WireConfig::default());
        rig.send(&bytes);
        let (_, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
        assert!(
            detail.starts_with("bad MESSAGE frame"),
            "cut {cut}: {detail}"
        );
        assert!(rig.gateway.messages.is_empty(), "cut {cut}");
    }
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&frame);
    assert_eq!(rig.gateway.messages, vec![whole]);
}

#[test]
fn what_was_queued_before_a_goaway_is_sent_first() {
    let mut rig = Rig::open(WireConfig::default());
    let mut bytes = Vec::new();
    for request in 1..=5 {
        bytes.extend_from_slice(&message_frame(&query(request)));
    }
    rig.send(&bytes);
    // The client is slow, so the answers wait in the carrier.
    rig.client.set_window(16);
    for request in 1..=3 {
        rig.deliver(request, answer(200));
    }
    assert!(rig.carrier.pending_output() > 400);
    // A type below the class that may be skipped, which ends the connection.
    rig.send(&header(1, 100)[..]);
    assert!(!rig.carrier.is_done());
    // An answer after the goodbye is dropped: the goodbye stays last.
    rig.deliver(4, answer(200));

    let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
    let expected: Vec<ClientEvent> = (1..=3)
        .map(|request| reply_event(request, answer(200)))
        .collect();
    assert_eq!(before, expected);
    assert_eq!(detail, "unknown frame type 100");
}

#[test]
fn a_goodbye_the_client_does_not_take_is_given_up_after_the_write_timeout() {
    let mut rig = Rig::open(WireConfig::default());
    rig.client.set_window(4);
    rig.carrier.go_away(
        &mut rig.server,
        RefusalCode::ShuttingDown,
        "maintenance",
        rig.now,
    );
    assert!(!rig.carrier.is_done());
    assert!(rig.carrier.pending_output() > 0);
    let deadline = rig.now + 30 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    // Taking a little of it now and then does not buy more time.
    rig.now += 20 * SECOND;
    assert_eq!(rig.client.read(S, &mut [0u8; 2]), Ok(Read::Data(2)));
    rig.drive();
    assert!(!rig.carrier.is_done());
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    // Nothing is read once the carrier is closing.
    rig.client.set_window(1024);
    rig.send(&message_frame(&command(1)));
    assert!(rig.gateway.messages.is_empty());
    rig.client.set_window(4);

    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("client is not reading"));
}

#[test]
fn a_goodbye_can_be_said_before_the_preface_and_only_once() {
    let mut rig = Rig::new(WireConfig::default());
    rig.carrier
        .go_away(&mut rig.server, RefusalCode::Overloaded, "full", rig.now);
    rig.carrier
        .go_away(&mut rig.server, RefusalCode::Internal, "again", rig.now);
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::Overloaded);
    assert!(before.is_empty());
    assert_eq!(detail, "full");
    // And after the end it does nothing at all.
    rig.carrier
        .go_away(&mut rig.server, RefusalCode::Internal, "late", rig.now);
    rig.drive();
    assert!(rig.read().is_empty());
}

#[test]
fn a_refusal_from_the_gateway_goes_back_at_once() {
    let mut rig = Rig::open(WireConfig::default());
    let blob = BlobRef {
        hash: [4; 32],
        len: 1,
    };
    rig.gateway.refuse.push_back(Refusal::overloaded(250));
    rig.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::TooLarge, "blob too big"));
    rig.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Unauthorized, "who are you"));
    let mut bytes = message_frame(&command(1));
    frame::put_store_blob(&mut bytes, 2, b"", b"x", usize::MAX).unwrap();
    frame::put_load_blob(&mut bytes, 3, b"", &blob).unwrap();
    bytes.extend_from_slice(&message_frame(&command(4)));
    rig.send(&bytes);

    assert_eq!(
        rig.read(),
        vec![
            reply_event(1, Reply::Refused(Refusal::overloaded(250))),
            reply_event(2, refused(RefusalCode::TooLarge, "blob too big")),
            reply_event(3, refused(RefusalCode::Unauthorized, "who are you")),
        ]
    );
    // What was refused is not in flight; what was taken is.
    assert_eq!(rig.gateway.messages, vec![command(4)]);
    assert!(rig.gateway.stored.is_empty());
    assert!(rig.gateway.loaded.is_empty());
    assert_eq!(rig.carrier.in_flight(), 1);
}

#[test]
fn a_subscription_is_counted_apart_from_requests_in_flight() {
    let config = WireConfig {
        max_in_flight: 1,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&Message::subscribe(1, "a")));
    assert_eq!(rig.carrier.in_flight(), 1);
    assert_eq!(rig.carrier.subscriptions(), 1);

    // Once it is in place it no longer holds a request slot, however long
    // it stays open and however many pushes it brings.
    rig.deliver(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position(1)),
        },
    );
    assert_eq!(rig.carrier.in_flight(), 0);
    assert_eq!(rig.carrier.subscriptions(), 1);
    for _ in 0..10 {
        rig.deliver(1, push(10));
    }
    assert_eq!(rig.carrier.in_flight(), 0);
    rig.send(&message_frame(&query(2)));
    assert_eq!(rig.gateway.messages.len(), 2);
    assert_eq!(rig.carrier.in_flight(), 1);
    rig.deliver(2, answer(1));
    assert_eq!(rig.carrier.subscriptions(), 1);

    // The unsubscribe is a request, answered by the end of the
    // subscription.
    rig.send(&message_frame(&Message::unsubscribe(1, "a")));
    assert_eq!(rig.carrier.in_flight(), 1);
    assert_eq!(rig.carrier.subscriptions(), 1);
    rig.deliver(1, Reply::Unsubscribed);
    assert_eq!(rig.carrier.in_flight(), 0);
    assert_eq!(rig.carrier.subscriptions(), 0);
    assert_eq!(rig.read().len(), 13);
}

#[test]
fn the_ways_a_subscription_ends_are_all_accounted_for() {
    let mut rig = Rig::open(WireConfig::default());
    let subscribed = Reply::Subscribed {
        mark: zr_core::Mark::whole(position(1)),
    };
    let lagged = Reply::Lagged {
        topic: "t".into(),
        position: position(2),
    };

    // A subscribe that is refused later was never a subscription.
    rig.send(&message_frame(&Message::subscribe(1, "t")));
    rig.deliver(1, refused(RefusalCode::Forbidden, ""));
    assert_eq!(rig.counts(), (0, 0));

    // The gateway drops one for lagging: no request was waiting for that.
    rig.send(&message_frame(&Message::subscribe(2, "t")));
    rig.send(&message_frame(&query(3)));
    rig.deliver(2, subscribed.clone());
    assert_eq!(rig.counts(), (1, 1));
    rig.deliver(2, lagged.clone());
    assert_eq!(rig.counts(), (1, 0));
    rig.deliver(3, answer(1));
    assert_eq!(rig.counts(), (0, 0));

    // An unsubscribe crosses with the drop: the unsubscribe still gets its
    // own answer, and that is what frees its slot.
    rig.send(&message_frame(&Message::subscribe(4, "t")));
    rig.deliver(4, subscribed.clone());
    rig.send(&message_frame(&Message::unsubscribe(4, "t")));
    rig.deliver(4, lagged.clone());
    assert_eq!(rig.counts(), (1, 0));
    rig.deliver(4, refused(RefusalCode::NotFound, "no such subscription"));
    assert_eq!(rig.counts(), (0, 0));

    // An unsubscribe that is refused ends the subscription all the same:
    // the server refuses one it has taken only when it holds the
    // subscription no longer. A second unsubscribe finds nothing to end,
    // and its answer frees its slot.
    rig.send(&message_frame(&Message::subscribe(5, "t")));
    rig.deliver(5, subscribed.clone());
    rig.send(&message_frame(&Message::unsubscribe(5, "t")));
    rig.deliver(5, refused(RefusalCode::Stopped, ""));
    assert_eq!(rig.counts(), (0, 0));
    rig.send(&message_frame(&Message::unsubscribe(5, "t")));
    rig.deliver(5, Reply::Unsubscribed);
    assert_eq!(rig.counts(), (0, 0));

    // A subscribe refused at once by the gateway leaves no trace.
    rig.gateway.refuse.push_back(Refusal::overloaded(1));
    rig.send(&message_frame(&Message::subscribe(6, "t")));
    assert_eq!(rig.counts(), (0, 0));

    // Surplus answers never take the counts below zero.
    rig.deliver(6, Reply::Unsubscribed);
    rig.deliver(6, Reply::Signalled);
    rig.deliver(6, lagged);
    assert_eq!(rig.counts(), (0, 0));
    assert!(!rig.carrier.is_done());
}

#[test]
fn a_request_id_used_twice_does_not_lose_a_slot() {
    let mut rig = Rig::open(WireConfig::default());
    let subscribed = Reply::Subscribed {
        mark: zr_core::Mark::whole(position(1)),
    };
    // The same id is subscribed twice before either is answered. The
    // second is refused at once and takes no slot. The refusal is under the
    // id, so it ends the subscription the first is making, here and in the
    // gateway (DX11906).
    rig.send(&message_frame(&Message::subscribe(1, "t")));
    rig.send(&message_frame(&Message::subscribe(1, "t")));
    assert_eq!(bad_messages(&rig.read()), vec![1]);
    assert_eq!(rig.gateway.messages.len(), 1);
    assert_eq!(rig.gateway.dropped, vec![1]);
    assert_eq!(rig.counts(), (1, 0));
    // The first is answered all the same, which frees its slot and opens
    // nothing. A second answer frees nothing more.
    rig.deliver(1, subscribed.clone());
    assert_eq!(rig.counts(), (0, 0));
    rig.deliver(1, subscribed.clone());
    assert_eq!(rig.counts(), (0, 0));

    // A query borrows the id of an open subscription and is refused, by
    // the carrier itself: the gateway is not handed it. That ends the
    // subscription too, and takes no slot.
    rig.send(&message_frame(&Message::subscribe(2, "t")));
    rig.deliver(2, subscribed.clone());
    assert_eq!(rig.counts(), (0, 1));
    rig.read();
    rig.send(&message_frame(&query(2)));
    assert_eq!(bad_messages(&rig.read()), vec![2]);
    assert_eq!(rig.gateway.messages.len(), 2);
    assert_eq!(rig.gateway.dropped, vec![1, 2]);
    assert_eq!(rig.counts(), (0, 0));
    // The id names nothing now: a query under it is taken, and its answer
    // frees the slot it took.
    rig.send(&message_frame(&query(2)));
    assert_eq!(rig.gateway.messages.len(), 3);
    assert_eq!(rig.counts(), (1, 0));
    rig.deliver(2, answer(1));
    assert_eq!(rig.counts(), (0, 0));
}

#[test]
fn the_subscription_limit_refuses_at_once() {
    let config = WireConfig {
        max_subscriptions: 2,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let mut bytes = Vec::new();
    for request in 1..=3 {
        bytes.extend_from_slice(&message_frame(&Message::subscribe(request, "t")));
    }
    rig.send(&bytes);
    // The third never reached the gateway.
    assert_eq!(rig.gateway.messages.len(), 2);
    assert_eq!(rig.carrier.subscriptions(), 2);
    assert_eq!(rig.carrier.in_flight(), 2);
    let events = rig.read();
    assert_eq!(events.len(), 1);
    let ClientEvent::Outbound(Outbound {
        request: 3,
        reply: Reply::Refused(refusal),
        ..
    }) = &events[0]
    else {
        panic!("expected a refusal for request 3, got {events:?}");
    };
    assert_eq!(refusal.code, RefusalCode::RateLimited);
    assert!(refusal.detail.contains("2 subscriptions"), "{refusal}");

    // Other requests are not affected, and when a subscription ends there
    // is room for another.
    rig.send(&message_frame(&query(4)));
    assert_eq!(rig.gateway.messages.len(), 3);
    for request in 1..=2 {
        rig.deliver(
            request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(position(1)),
            },
        );
    }
    rig.send(&message_frame(&Message::unsubscribe(1, "t")));
    rig.deliver(1, Reply::Unsubscribed);
    rig.send(&message_frame(&Message::subscribe(5, "t")));
    assert_eq!(rig.gateway.messages.len(), 5);
    assert_eq!(rig.carrier.subscriptions(), 2);
}

#[test]
fn a_reply_too_large_for_a_frame_becomes_a_refusal() {
    let config = WireConfig {
        max_frame: 1024,
        max_blob_frame: 2048,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&query(1)));
    rig.send(&message_frame(&query(2)));
    rig.deliver(1, answer(5000));
    rig.deliver(2, answer(1500));
    let events = rig.read();
    assert_eq!(events.len(), 2);
    let ClientEvent::Outbound(Outbound {
        request: 1,
        reply: Reply::Refused(refusal),
        ..
    }) = &events[0]
    else {
        panic!("expected a refusal for request 1, got {events:?}");
    };
    assert_eq!(refusal.code, RefusalCode::TooLarge);
    assert!(
        refusal.detail.contains("over the limit of 2048"),
        "{refusal}"
    );
    // A reply may be as large as the larger of the two limits.
    assert_eq!(events[1], reply_event(2, answer(1500)));
    assert_eq!(rig.carrier.in_flight(), 0);
    assert!(!rig.carrier.is_done());
}

#[test]
fn a_refusal_with_a_huge_detail_still_gets_through_as_a_refusal() {
    let config = WireConfig {
        max_frame: 0,
        max_blob_frame: 0,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Forbidden, "x".repeat(5000)));
    rig.send(&message_frame(&query(u64::MAX)));
    let events = rig.read();
    let ClientEvent::Outbound(Outbound {
        request: u64::MAX,
        reply: Reply::Refused(refusal),
        ..
    }) = &events[0]
    else {
        panic!("expected a refusal, got {events:?}");
    };
    assert_eq!(refusal.code, RefusalCode::TooLarge);
}

#[test]
fn a_push_too_large_for_a_frame_ends_the_connection() {
    let config = WireConfig {
        max_frame: 1024,
        max_blob_frame: 1024,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&Message::subscribe(1, "topic")));
    let subscribed = Reply::Subscribed {
        mark: zr_core::Mark::whole(position(1)),
    };
    rig.deliver(1, subscribed.clone());
    rig.deliver(1, push(100));
    rig.deliver(1, push(5000));
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::TooLarge);
    assert_eq!(
        before,
        vec![reply_event(1, subscribed), reply_event(1, push(100))]
    );
    assert!(
        detail.starts_with("a push does not fit a frame"),
        "{detail}"
    );
}

#[test]
fn a_client_may_end_its_side_and_still_gets_its_answers() {
    let mut rig = Rig::open(WireConfig::default());
    let mut bytes = message_frame(&query(1));
    bytes.extend_from_slice(&message_frame(&query(2)));
    bytes.extend_from_slice(&ping_frame(b"bye"));
    rig.client.write_all(S, &bytes);
    rig.client.finish(S).unwrap();
    rig.drive();
    assert_eq!(rig.gateway.messages.len(), 2);
    assert!(!rig.carrier.is_done());
    assert_eq!(rig.read(), vec![pong(b"bye")]);
    assert!(!rig.ended);

    // Waiting for the gateway is not being idle.
    rig.now += 3600 * SECOND;
    rig.drive();
    assert!(!rig.carrier.is_done());

    rig.deliver(2, answer(3));
    assert!(!rig.carrier.is_done());
    rig.deliver(1, answer(4));
    assert!(rig.carrier.is_done());
    assert_eq!(
        rig.read(),
        vec![reply_event(2, answer(3)), reply_event(1, answer(4))]
    );
    assert!(rig.ended);
    assert_eq!(rig.closed(), None);
}

#[test]
fn a_client_that_ends_its_side_with_nothing_open_is_let_go_at_once() {
    // Before the preface, inside it, and right after it.
    for sent in [&b""[..], &b"ZR"[..], &PREFACE[..]] {
        let mut rig = Rig::new(WireConfig::default());
        rig.client.write_all(S, sent);
        rig.client.finish(S).unwrap();
        rig.drive();
        assert!(rig.carrier.is_done(), "{sent:?}");
        assert!(rig.read().is_empty());
        assert!(rig.ended, "{sent:?}");
        assert_eq!(rig.closed(), None);
    }
    // With a subscription open: the client can no longer end it, so it does
    // not keep the connection.
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&Message::subscribe(1, "topic")));
    rig.deliver(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position(1)),
        },
    );
    rig.client.finish(S).unwrap();
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.read().len(), 1);
    assert!(rig.ended);
}

#[test]
fn slow_answers_to_a_client_that_ended_its_side_are_still_sent_in_full() {
    let mut rig = Rig::open(WireConfig::default());
    rig.client.write_all(S, &message_frame(&query(1)));
    rig.client.finish(S).unwrap();
    rig.drive();
    rig.client.set_window(32);
    rig.deliver(1, answer(500));
    assert!(!rig.carrier.is_done());
    assert!(rig.carrier.pending_output() > 0);
    assert_eq!(rig.read_all(), vec![reply_event(1, answer(500))]);
    assert!(rig.carrier.is_done());
    assert!(rig.ended);
}

#[test]
fn every_truncation_of_a_valid_stream_ends_cleanly() {
    let bytes = sample_stream();
    // Where frames end, counted from the start of the stream.
    let mut boundaries = vec![PREFACE.len()];
    let mut at = PREFACE.len();
    while at < bytes.len() {
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        at += 4 + len;
        boundaries.push(at);
    }
    for cut in 0..=bytes.len() {
        let mut rig = Rig::new(WireConfig::default());
        rig.client.write_all(S, &bytes[..cut]);
        rig.drive();
        // Cut short but not ended, the stream is simply waited for.
        assert!(!rig.carrier.is_done(), "cut at {cut}");

        rig.client.finish(S).unwrap();
        rig.drive();
        rig.refuse_everything();
        let mut events = rig.read_all();
        assert!(rig.carrier.is_done(), "cut at {cut}");
        assert!(rig.ended, "cut at {cut}");
        assert_eq!(rig.closed(), None, "cut at {cut}");
        let inside_a_frame = cut > PREFACE.len() && !boundaries.contains(&cut);
        if inside_a_frame {
            assert_eq!(
                events.pop(),
                Some(ClientEvent::GoAway {
                    code: RefusalCode::BadMessage,
                    detail: "the stream ended inside a frame".into(),
                }),
                "cut at {cut}"
            );
        }
        assert!(
            events
                .iter()
                .all(|event| !matches!(event, ClientEvent::GoAway { .. })),
            "cut at {cut}: {events:?}"
        );
    }
}

#[test]
fn garbage_after_the_preface_never_panics_and_always_ends() {
    let config = WireConfig {
        max_frame: 1024,
        max_blob_frame: 2048,
        max_in_flight: 8,
        max_subscriptions: 4,
        max_pending_output: 4096,
        ..WireConfig::default()
    };
    let sample = sample_stream();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..1500 {
        let mut bytes = match round % 3 {
            // Pure noise.
            0 => (0..rng.below(300)).map(|_| rng.next() as u8).collect(),
            // A valid stream with some bytes changed.
            1 => {
                let mut bytes = sample[PREFACE.len()..].to_vec();
                for _ in 0..1 + rng.below(4) {
                    let at = rng.below(bytes.len());
                    bytes[at] = rng.next() as u8;
                }
                bytes
            }
            // Plausible headers with noise for bodies.
            _ => {
                let mut bytes = Vec::new();
                for _ in 0..1 + rng.below(6) {
                    let len = rng.below(120) as u32;
                    bytes.extend_from_slice(&len.to_le_bytes());
                    bytes.push(1 + rng.below(5) as u8);
                    bytes.extend((0..rng.below(120)).map(|_| rng.next() as u8));
                }
                bytes
            }
        };
        if round % 7 == 0 {
            bytes.truncate(rng.below(bytes.len() + 1));
        }

        let mut rig = Rig::new(config.clone());
        rig.send(&PREFACE);
        let mut rest = &bytes[..];
        while !rest.is_empty() && !rig.carrier.is_done() {
            let (piece, more) = rest.split_at(1 + rng.below(rest.len()));
            rest = more;
            rig.send(piece);
            assert!(rig.carrier.in_flight() <= 8, "round {round}");
            assert!(rig.carrier.subscriptions() <= 4, "round {round}");
            assert!(rig.carrier.pending_output() <= 4096 + 2048, "round {round}");
            if rng.below(3) == 0 {
                rig.refuse_everything();
            }
        }
        // Whatever came, once the client ends its side and the gateway has
        // answered, the carrier finishes.
        if !rig.carrier.is_done() {
            rig.client.finish(S).unwrap();
            rig.drive();
        }
        for _ in 0..4 {
            rig.refuse_everything();
            rig.read_all();
        }
        assert!(rig.carrier.is_done(), "round {round}: {bytes:?}");
        assert_eq!(rig.carrier.in_flight(), 0);
        assert_eq!(rig.carrier.pending_output(), 0);
        assert_eq!(rig.carrier.next_timeout(), None);
    }
}

#[test]
fn garbage_in_place_of_the_preface_closes_the_connection() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for round in 0..500 {
        let len = 1 + rng.below(64);
        let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if bytes.starts_with(&PREFACE) || PREFACE.starts_with(&bytes) {
            continue;
        }
        let mut rig = Rig::new(WireConfig::default());
        for piece in bytes.chunks(1 + rng.below(8)) {
            if rig.carrier.is_done() {
                break;
            }
            rig.send(piece);
        }
        assert!(rig.carrier.is_done(), "round {round}: {bytes:?}");
        assert_eq!(rig.closed(), abandoned("bad preface"));
        assert!(rig.gateway.messages.is_empty());
    }
}

#[test]
fn answers_with_no_request_to_go_with_are_harmless() {
    // Before the preface they are dropped.
    let mut rig = Rig::new(WireConfig::default());
    rig.deliver(1, answer(10));
    rig.deliver(1, push(10));
    rig.drive();
    assert!(rig.nothing_to_read());
    assert!(!rig.carrier.is_done());
    rig.send(&PREFACE);
    assert!(rig.nothing_to_read());

    // On an open connection they are passed on, and the counts stay at
    // zero.
    rig.deliver(9, answer(10));
    rig.deliver(9, Reply::Unsubscribed);
    assert_eq!(rig.read().len(), 2);
    assert_eq!(rig.carrier.in_flight(), 0);
    assert_eq!(rig.carrier.subscriptions(), 0);

    // After the end they are dropped again.
    rig.client.close(0, b"");
    rig.drive();
    assert!(rig.carrier.is_done());
    rig.deliver(1, answer(10));
    rig.drive();
    assert!(rig.carrier.is_done());
}

#[test]
fn the_client_closing_the_connection_finishes_the_carrier() {
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&query(1)));
    rig.client.set_window(8);
    rig.deliver(1, answer(100));
    assert!(rig.carrier.pending_output() > 0);
    rig.client.close(7, b"gone");
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.carrier.pending_output(), 0);
    assert_eq!(rig.carrier.in_flight(), 0);
    assert_eq!(rig.carrier.next_timeout(), None);
    // The carrier did not close it a second time.
    assert_eq!(
        rig.server.events(),
        Vec::<ConnEvent>::new(),
        "nothing more happens on a closed connection"
    );
}

#[test]
fn a_write_that_fails_gives_the_connection_up() {
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&query(1)));
    // The server's side of the stream is finished behind the carrier's
    // back, so its next write fails.
    rig.server.finish(S).unwrap();
    rig.deliver(1, answer(10));
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("write failed"));
}

#[test]
fn on_a_transport_with_many_streams_the_protocol_has_stream_zero() {
    let (mut client, mut server) = MemConn::pair_multi();
    let mut carrier = WireCarrier::new(WireConfig::default());
    let mut gateway = Recorder::new();
    let mut now = 5 * SECOND;
    // Nothing is open yet, which is no error.
    carrier.drive(&mut server, &mut gateway, now);
    assert!(!carrier.is_done());

    let stream = client.open(StreamKind::Bi).unwrap();
    assert_eq!(stream, StreamId(0));
    let mut bytes = PREFACE.to_vec();
    bytes.extend_from_slice(&ping_frame(b"q"));
    bytes.extend_from_slice(&message_frame(&command(1)));
    client.write_all(stream, &bytes);
    now += SECOND;
    carrier.drive(&mut server, &mut gateway, now);
    assert_eq!(gateway.messages, vec![command(1)]);

    // Other streams are refused, and the protocol's own stream goes on.
    let second = client.open(StreamKind::Bi).unwrap();
    let one_way = client.open(StreamKind::Uni).unwrap();
    client.write_all(second, b"ZRW1");
    client.write_all(one_way, b"ZRW1");
    client.events();
    carrier.drive(&mut server, &mut gateway, now);
    assert!(!carrier.is_done());
    let events = client.events();
    for expected in [
        ConnEvent::Stopped {
            stream: second,
            code: REFUSED_STREAM,
        },
        ConnEvent::Reset {
            stream: second,
            code: REFUSED_STREAM,
        },
        ConnEvent::Stopped {
            stream: one_way,
            code: REFUSED_STREAM,
        },
    ] {
        assert!(events.contains(&expected), "{expected:?} not in {events:?}");
    }

    let out = Outbound {
        request: 1,
        reply: Reply::Signalled,
        promised: None,
    };
    carrier.deliver(&mut server, &mut gateway, out.clone(), now);
    let (bytes, end) = client.read_available(stream).unwrap();
    assert!(!end);
    let mut decoder = FrameDecoder::new(Direction::ToClient, WireConfig::default().limits());
    let mut input = &bytes[..];
    let mut events = Vec::new();
    while let Some(frame) = decoder.decode(&mut input).unwrap() {
        events.push(ClientEvent::parse(frame).unwrap());
    }
    assert_eq!(events, vec![pong(b"q"), ClientEvent::Outbound(out)]);

    // The client abandoning the protocol's stream ends the connection.
    client.reset(stream, 3);
    carrier.drive(&mut server, &mut gateway, now);
    assert!(carrier.is_done());
    assert!(client.events().contains(&ConnEvent::Closed {
        reason: CloseReason::Peer {
            code: ABANDONED,
            reason: Bytes::from_static(b"stream abandoned by the client"),
        }
    }));
}

/// Reads what the server has sent, has the client's own codec decode it,
/// lets the carrier continue, and goes on until no more bytes come.
fn receive_all(rig: &mut Rig, codec: &mut ClientCodec) -> Vec<ClientEvent> {
    let mut events = Vec::new();
    loop {
        let (bytes, end) = rig.client.read_available(S).expect("read failed");
        rig.ended |= end;
        let mut input = &bytes[..];
        while let Some(event) = codec.receive(&mut input).expect("a bad frame") {
            events.push(event);
        }
        rig.drive();
        if bytes.is_empty() {
            return events;
        }
    }
}

#[test]
fn the_client_side_and_the_server_side_understand_each_other() {
    let mut rig = Rig::new(WireConfig::default());
    let mut codec = ClientCodec::new(ClientConfig::default());
    codec.set_credential("token");
    let blob = BlobRef {
        hash: [9; 32],
        len: 5,
    };

    // The preface and one request of every kind, as the client's codec
    // writes them, handed to the server a few bytes at a time.
    let deposit = Message::command(0, "deposit", "acct-1", "100").with_idem(IdemKey(7));
    let deposit = codec.request(deposit).unwrap();
    let balance = Message::query(0, "balance", "acct-1", "");
    let balance = codec.request(balance).unwrap();
    let typing = Message::signal(0, "typing", "room-9", "x");
    let typing = codec.request(typing).unwrap();
    let watch = codec.request(Message::subscribe(0, "room-9")).unwrap();
    let stored = codec.store_blob(b"hello").unwrap();
    let loaded = codec.load_blob(&blob).unwrap();
    codec.ping(b"12345678").unwrap();
    while !codec.output().is_empty() {
        let n = codec.output().len().min(7);
        let piece = codec.output()[..n].to_vec();
        codec.advance(n);
        rig.send(&piece);
    }

    let taken: Vec<(Kind, RequestId, &[u8])> = rig
        .gateway
        .messages
        .iter()
        .map(|message| (message.kind, message.request, &message.credential[..]))
        .collect();
    assert_eq!(
        taken,
        vec![
            (Kind::Command, deposit, &b"token"[..]),
            (Kind::Query, balance, &b"token"[..]),
            (Kind::Signal, typing, &b"token"[..]),
            (Kind::Subscribe, watch, &b"token"[..]),
        ]
    );
    assert_eq!(rig.gateway.messages[0].idem, Some(IdemKey(7)));
    assert_eq!(
        rig.gateway.stored,
        vec![(stored, Bytes::from_static(b"hello"))]
    );
    assert_eq!(rig.gateway.loaded, vec![(loaded, blob)]);
    assert_eq!(rig.counts(), (6, 1));

    // The server's answers, in another order than the requests, with a push
    // among them.
    let replies = vec![
        (
            loaded,
            Reply::Blob {
                blob,
                body: "hello".into(),
            },
        ),
        (
            watch,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(position(10)),
            },
        ),
        (typing, Reply::Signalled),
        (
            watch,
            Reply::Push {
                topic: "room-9".into(),
                place: zr_core::Place::whole(position(11)),
                body: "hi".into(),
            },
        ),
        (
            balance,
            Reply::Answer {
                position: position(10),
                body: "100".into(),
            },
        ),
        (stored, Reply::BlobStored { blob }),
        (deposit, refused(RefusalCode::Overloaded, "busy")),
    ];
    for (request, reply) in &replies {
        rig.deliver(*request, reply.clone());
    }
    let mut expected = vec![pong(b"12345678")];
    expected.extend(
        replies
            .into_iter()
            .map(|(request, reply)| reply_event(request, reply)),
    );
    assert_eq!(receive_all(&mut rig, &mut codec), expected);
    assert_eq!(rig.counts(), (0, 1));

    // The subscription is ended with the id it was made with.
    let unsubscribe = codec.request(Message::unsubscribe(watch, "room-9"));
    assert_eq!(unsubscribe, Ok(watch));
    let sent = codec.output().to_vec();
    codec.advance(sent.len());
    rig.send(&sent);
    let last = rig.gateway.messages.last().unwrap();
    assert_eq!((last.kind, last.request), (Kind::Unsubscribe, watch));
    rig.deliver(watch, Reply::Unsubscribed);
    assert_eq!(
        receive_all(&mut rig, &mut codec),
        vec![reply_event(watch, Reply::Unsubscribed)]
    );
    assert_eq!(rig.counts(), (0, 0));

    // The server says goodbye, and the client's codec knows that the
    // connection is over and why.
    let now = rig.now;
    rig.carrier.go_away(
        &mut rig.server,
        RefusalCode::ShuttingDown,
        "restarting",
        now,
    );
    let goodbye = ClientEvent::GoAway {
        code: RefusalCode::ShuttingDown,
        detail: "restarting".into(),
    };
    assert_eq!(receive_all(&mut rig, &mut codec), vec![goodbye]);
    assert!(rig.ended);
    assert!(rig.carrier.is_done());
    let over = ClientError::GoneAway {
        code: RefusalCode::ShuttingDown,
        detail: "restarting".into(),
    };
    assert_eq!(codec.end_of_stream(), over);
    assert_eq!(codec.request(command(0)), Err(over));
}

/// A client that has sent 40,000 bytes of a 50,000-byte blob, against
/// `budget`. Also returns the whole frame.
fn part_blob(budget: &Budget) -> (Rig, Vec<u8>) {
    let mut rig = Rig::open(WireConfig::default());
    rig.gateway.budget = budget.clone();
    let mut bytes = Vec::new();
    frame::put_store_blob(&mut bytes, 1, b"", &[b'b'; 50_000], usize::MAX).unwrap();
    rig.send(&bytes[..40_000]);
    (rig, bytes)
}

#[test]
fn frames_past_the_memory_budget_close_connections_until_others_end() {
    // Eight clients with blobs arriving, and room for four of them.
    let budget = Budget::new(4 * 40_000 + 1000);
    let mut rigs: Vec<(Rig, Vec<u8>)> = (0..8).map(|_| part_blob(&budget)).collect();
    for (i, (rig, _)) in rigs.iter_mut().enumerate() {
        if i < 4 {
            assert!(!rig.carrier.is_done(), "{i}");
            assert!(rig.nothing_to_read(), "{i}");
        } else {
            let (events, detail) = expect_goaway(rig, RefusalCode::Overloaded);
            assert!(events.is_empty(), "{i}: {events:?}");
            assert_eq!(detail, "the server is short of memory");
        }
    }
    assert_eq!(budget.used(), 4 * 40_000);

    // A frame that arrives whole is handed on at once, and holds nothing
    // between calls, however little room is left.
    let mut whole = Rig::open(WireConfig::default());
    whole.gateway.budget = budget.clone();
    let mut bytes = Vec::new();
    frame::put_store_blob(&mut bytes, 1, b"", &[b'w'; 2000], usize::MAX).unwrap();
    whole.send(&bytes);
    assert_eq!(whole.gateway.stored.len(), 1);
    assert_eq!(budget.used(), 4 * 40_000);

    // A frame that is complete goes to the gateway, and its part is free.
    let (rig, bytes) = &mut rigs[0];
    let rest = bytes.split_off(40_000);
    rig.send(&rest);
    assert_eq!(rig.gateway.stored.len(), 1);
    assert_eq!(budget.used(), 3 * 40_000);
    // Connections that end give back what they held, and then as many
    // parts fit as before.
    rigs.clear();
    assert_eq!(budget.used(), 0);
    let rigs: Vec<(Rig, Vec<u8>)> = (0..4).map(|_| part_blob(&budget)).collect();
    assert!(rigs.iter().all(|(rig, _)| !rig.carrier.is_done()));
    assert_eq!(budget.used(), 4 * 40_000);
}

#[test]
fn output_past_the_memory_budget_replaces_replies_with_overloaded_until_others_end() {
    // Eight clients that ask four questions each and take 100 bytes of the
    // answers, and room for four clients' worth of the rest.
    let budget = Budget::new(162_000);
    let start = |budget: &Budget| {
        let mut rig = Rig::open(WireConfig::default());
        rig.gateway.budget = budget.clone();
        let mut bytes = Vec::new();
        for request in 1..=4 {
            bytes.extend_from_slice(&message_frame(&query(request)));
        }
        rig.send(&bytes);
        rig.client.set_window(100);
        for request in 1..=4 {
            rig.deliver(request, answer(10_000));
        }
        rig
    };
    let mut rigs: Vec<Rig> = (0..8).map(|_| start(&budget)).collect();
    let mut want = Refusal::overloaded(1);
    want.detail = "the server is short of memory".to_string();
    for (i, rig) in rigs.iter_mut().enumerate() {
        assert!(!rig.carrier.is_done(), "{i}");
        assert!(rig.carrier.is_open(), "{i}");
    }
    assert_eq!(budget.refused().replies, 16);
    let held_four = budget.used();
    assert!(
        held_four > 4 * 39_000 && held_four <= 162_000,
        "{held_four}"
    );

    // Connections past the budget received Overloaded refusals instead of being closed.
    for rig in &mut rigs[4..] {
        let events = rig.read_all();
        assert_eq!(events.len(), 4);
        for (idx, event) in events.into_iter().enumerate() {
            assert_eq!(
                event,
                reply_event((idx + 1) as u64, Reply::Refused(want.clone()))
            );
        }
    }

    // A client that reads its answers gives its part back.
    assert_eq!(rigs[0].read_all().len(), 4);
    assert!(budget.used() < held_four);
    // So do clients that leave, and then as many fit as before.
    rigs.clear();
    assert_eq!(budget.used(), 0);
    let mut rigs: Vec<Rig> = (0..4).map(|_| start(&budget)).collect();
    assert!(rigs.iter().all(|rig| !rig.carrier.is_done()));
    assert_eq!(budget.refused().replies, 16);
    let held = budget.used();
    assert!(held > 4 * 39_000 && held <= 162_000, "{held}");
    for rig in &mut rigs {
        assert_eq!(rig.read_all().len(), 4);
    }
    assert_eq!(budget.used(), 0);
}

/// A `MESSAGE_BATCH` frame that carries `messages` with the shared
/// `credential`.
fn batch_frame(credential: &[u8], messages: &[Message]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::put_message_batch(&mut out, credential, messages, &FrameLimits::default()).unwrap();
    out
}

/// A `MESSAGE_BATCH` frame around `body`, whatever it holds.
fn raw_batch(body: &[u8]) -> Vec<u8> {
    let mut bytes = header(body.len() as u32 + 1, frame::MESSAGE_BATCH);
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn a_client_that_sends_no_batch_is_sent_none() {
    let mut rig = Rig::open(WireConfig::default());
    rig.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Unauthorized, "who?"));
    let mut bytes = Vec::new();
    for request in 1..=3 {
        bytes.extend_from_slice(&message_frame(&query(request)));
    }
    bytes.extend_from_slice(&message_frame(&Message::subscribe(4, "topic")));
    rig.send(&bytes);
    // Replies and a push in one turn, as a server delivers them.
    rig.deliver(
        4,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position(1)),
        },
    );
    for request in 2..=3 {
        rig.deliver(request, answer(10));
        // Each goes out as it comes, and leaves nothing for a drive to send.
        assert_ne!(rig.carrier.next_timeout(), Some(0));
    }
    rig.deliver(4, push(10));
    let events = rig.read_all();
    assert_eq!(events.len(), 5, "{events:?}");
    assert_eq!(
        events[0],
        reply_event(1, refused(RefusalCode::Unauthorized, "who?"))
    );
    assert_eq!(rig.kinds, vec![frame::OUTBOUND; 5]);
}

#[test]
fn after_a_batch_the_replies_of_one_turn_go_out_together() {
    let mut rig = Rig::open(WireConfig::default());
    let messages: Vec<Message> = (1..=3).map(query).collect();
    rig.send(&batch_frame(b"token", &messages));
    assert_eq!(rig.gateway.messages.len(), 3);
    assert_eq!(rig.counts(), (3, 0));

    // What is delivered waits for the drive the carrier asks for at once,
    // and goes out with whatever else is delivered before it.
    rig.deliver(2, answer(5));
    assert_eq!(rig.carrier.next_timeout(), Some(0));
    assert!(rig.read().is_empty());
    rig.deliver(1, answer(6));
    rig.deliver(3, refused(RefusalCode::NotFound, "no such key"));
    assert_eq!(rig.counts(), (0, 0));
    assert_eq!(rig.carrier.next_timeout(), Some(0));
    rig.drive();
    assert_ne!(rig.carrier.next_timeout(), Some(0));
    assert_eq!(
        rig.read(),
        vec![
            reply_event(2, answer(5)),
            reply_event(1, answer(6)),
            reply_event(3, refused(RefusalCode::NotFound, "no such key")),
        ]
    );
    assert_eq!(rig.kinds, vec![frame::OUTBOUND_BATCH]);

    // A reply that has its turn to itself goes out on its own, as it did
    // before batches.
    rig.send(&message_frame(&query(4)));
    rig.deliver(4, answer(7));
    rig.drive();
    assert_eq!(rig.read(), vec![reply_event(4, answer(7))]);
    assert_eq!(rig.kinds, vec![frame::OUTBOUND_BATCH, frame::OUTBOUND]);
}

#[test]
fn the_messages_of_a_batch_reach_the_gateway_in_order_with_the_shared_credential() {
    let mut rig = Rig::open(WireConfig::default());
    let own = command(2).with_credential("own");
    let messages = vec![
        command(1),
        own.clone(),
        query(3),
        Message::subscribe(4, "topic"),
    ];
    rig.send(&batch_frame(b"shared", &messages));
    assert_eq!(
        rig.gateway.messages,
        vec![
            command(1).with_credential("shared"),
            own,
            query(3).with_credential("shared"),
            Message::subscribe(4, "topic").with_credential("shared"),
        ]
    );
    assert_eq!(rig.counts(), (4, 1));
    assert!(rig.read().is_empty());
}

#[test]
fn a_message_of_a_batch_that_is_refused_is_answered_on_its_own_and_the_rest_go_on() {
    let config = WireConfig {
        max_subscriptions: 1,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    // The gateway refuses the first message it is handed, and the carrier
    // refuses the second subscription.
    rig.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Unauthorized, "who?"));
    let messages = vec![
        command(1),
        Message::subscribe(2, "a"),
        Message::subscribe(3, "b"),
        query(4),
    ];
    rig.send(&batch_frame(b"token", &messages));
    let taken: Vec<RequestId> = rig.gateway.messages.iter().map(|m| m.request).collect();
    assert_eq!(taken, vec![2, 4]);
    assert_eq!(rig.counts(), (2, 1));
    let events = rig.read();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events[0],
        reply_event(1, refused(RefusalCode::Unauthorized, "who?"))
    );
    let ClientEvent::Outbound(Outbound {
        request: 3,
        reply: Reply::Refused(refusal),
        ..
    }) = &events[1]
    else {
        panic!("{events:?}");
    };
    assert_eq!(refusal.code, RefusalCode::RateLimited);
    // The two refusals went out together.
    assert_eq!(rig.kinds, vec![frame::OUTBOUND_BATCH]);
}

/// A backend that takes every message it is handed.
#[derive(Default)]
struct Takes(Vec<Message>);

impl Backend for Takes {
    fn partition_of(&self, _: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        zr_core::IdemDeriver::NONE.derive(domain, input)
    }

    fn route(&mut self, _: u64, message: Message) -> Result<(), Refusal> {
        self.0.push(message);
        Ok(())
    }

    fn drop_subscription(&mut self, _: u64, _: RequestId, _: Bytes) {}

    fn store_blob(&mut self, _: u64, _: RequestId, _: Bytes, _: Bytes) -> Result<(), Refusal> {
        Ok(())
    }

    fn load_blob(&mut self, _: u64, _: RequestId, _: Bytes, _: BlobRef) -> Result<(), Refusal> {
        Ok(())
    }
}

#[test]
fn in_a_batch_sent_as_early_data_what_is_not_safe_to_repeat_is_refused_on_its_own() {
    let (mut client, mut server) = MemConn::pair_single();
    let mut carrier = WireCarrier::new(WireConfig::default());
    let mut gateway = Gateway::new(Takes::default(), Checks::new(), Limits::default());
    let mut state = ConnState::new(ConnInfo::memory(1));
    client.set_early(true);
    let messages = vec![
        Message::command(1, "deposit", "acct-1", "5"),
        Message::command(2, "deposit", "acct-1", "5").with_idem(IdemKey(9)),
        Message::query(3, "balance", "acct-1", ""),
        Message::signal(4, "typing", "room-1", ""),
        Message::subscribe(5, "room-1"),
    ];
    let mut bytes = PREFACE.to_vec();
    bytes.extend_from_slice(&batch_frame(b"token", &messages));
    client.write_all(S, &bytes);
    carrier.drive(&mut server, &mut gateway.conn(&mut state), SECOND);

    // What is safe to repeat went on, marked as early data.
    let taken: Vec<(RequestId, bool)> = gateway
        .backend()
        .0
        .iter()
        .map(|m| (m.request, m.early))
        .collect();
    assert_eq!(taken, vec![(2, true), (3, true), (5, true)]);
    assert_eq!(carrier.in_flight(), 3);
    // The rest was refused, each on its own.
    let (bytes, _) = client.read_available(S).unwrap();
    let mut decoder = FrameDecoder::new(Direction::ToClient, FrameLimits::default());
    let mut input = &bytes[..];
    let mut events = Vec::new();
    while let Some(got) = decoder.decode(&mut input).unwrap() {
        events_of(got, &FrameLimits::default(), &mut events);
    }
    let refused: Vec<(RequestId, RefusalCode)> = events
        .iter()
        .map(|event| match event {
            ClientEvent::Outbound(Outbound {
                request,
                reply: Reply::Refused(refusal),
                ..
            }) => (*request, refusal.code),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        refused,
        vec![(1, RefusalCode::TooEarly), (4, RefusalCode::TooEarly)]
    );
}

/// Knows a caller by its credential, and refuses one that sent none, as an
/// authentication check does. Counts the messages it is given, and notes
/// whether any was marked as early data.
#[derive(Clone, Default)]
struct Credentialed(
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
);

impl Credentialed {
    fn count(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn saw_early(&self) -> bool {
        self.1.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Check for Credentialed {
    fn name(&self) -> &'static str {
        "credentialed"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if message.early {
            self.1.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if message.credential.is_empty() {
            return Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "who are you?"));
        }
        message.principal = message.credential.clone();
        Verdict::Pass
    }

    fn credential_only(&self) -> bool {
        true
    }
}

/// A carrier in front of a gateway whose checks know callers by their
/// credentials, under a budget that counts what the carrier holds.
struct Judging {
    client: MemConn,
    server: MemConn,
    carrier: WireCarrier,
    gateway: Gateway<Takes>,
    state: ConnState,
    budget: Budget,
    check: Credentialed,
}

impl Judging {
    fn open() -> Judging {
        let (client, server) = MemConn::pair_single();
        let budget = Budget::new(1 << 30);
        let check = Credentialed::default();
        let checks = Checks::new().with(Slot::Authenticate, Box::new(check.clone()));
        let mut judging = Judging {
            client,
            server,
            carrier: WireCarrier::new(WireConfig::default()),
            gateway: Gateway::new(Takes::default(), checks, Limits::default())
                .with_budget(budget.clone()),
            state: ConnState::new(ConnInfo::memory(1)),
            budget,
            check,
        };
        judging.write(&PREFACE);
        judging
    }

    fn write(&mut self, bytes: &[u8]) {
        self.client.write_all(S, bytes);
        self.carrier.drive(
            &mut self.server,
            &mut self.gateway.conn(&mut self.state),
            SECOND,
        );
    }

    /// What the client was sent since the last read, in order.
    fn events(&mut self) -> Vec<ClientEvent> {
        let (bytes, _) = self.client.read_available(S).expect("read failed");
        let mut decoder = FrameDecoder::new(Direction::ToClient, FrameLimits::default());
        let mut input = &bytes[..];
        let mut events = Vec::new();
        while let Some(got) = decoder.decode(&mut input).expect("a bad frame") {
            events_of(got, &FrameLimits::default(), &mut events);
        }
        events
    }
}

/// A `STORE_BLOB` of 4 MiB under `credential`, and how much of it to send
/// at a time: less than the in-memory connection takes at once.
fn blob_in_pieces(credential: &[u8]) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    frame::put_store_blob(&mut bytes, 7, credential, &vec![b'x'; 4 << 20], usize::MAX).unwrap();
    (bytes, 32 << 10)
}

#[test]
fn the_caller_of_a_blob_that_arrives_in_pieces_is_judged_before_any_of_the_blob_is_kept() {
    let mut j = Judging::open();
    let (bytes, piece) = blob_in_pieces(b"");
    // None of the blob of a caller the checks refuse is kept, however
    // much of it comes.
    for part in bytes.chunks(piece) {
        j.write(part);
        assert!(j.budget.used() < 1024, "{} bytes held", j.budget.used());
    }
    // It is refused once it has all come, and nothing reached the backend.
    let refused: Vec<(RequestId, RefusalCode)> = j
        .events()
        .into_iter()
        .map(|event| match event {
            ClientEvent::Outbound(Outbound {
                request,
                reply: Reply::Refused(refusal),
                ..
            }) => (request, refusal.code),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(refused, vec![(7, RefusalCode::Unauthorized)]);
    assert_eq!(j.carrier.in_flight(), 0);
    assert_eq!(j.budget.used(), 0);
    // The connection goes on.
    j.write(&ping_frame(b"after"));
    assert_eq!(j.events(), vec![pong(b"after")]);
}

#[test]
fn the_caller_of_a_blob_that_arrives_in_pieces_is_judged_once() {
    let mut j = Judging::open();
    let (bytes, piece) = blob_in_pieces(b"alice");
    let mut parts = bytes.chunks(piece);
    j.write(parts.next().unwrap());
    // A caller the checks let through has its blob kept, and charged.
    assert!(j.budget.used() >= piece - 64);
    for part in parts {
        j.write(part);
    }
    assert_eq!(j.events(), vec![]);
    assert_eq!(j.carrier.in_flight(), 1);
    assert_eq!(j.budget.used(), 0);
    // The check that looks at the credential alone ran once for it.
    assert_eq!(j.check.count(), 1);
}

#[test]
fn a_blob_that_begins_in_early_data_is_judged_by_its_head_once_the_handshake_is_through() {
    let mut j = Judging::open();
    let (bytes, piece) = blob_in_pieces(b"alice");
    // Less than the early data a handshake takes.
    let mut parts = bytes.chunks(piece / 4);
    j.client.set_early(true);
    j.write(parts.next().unwrap());
    // The frame ends after the handshake, so it is not early data, and its
    // caller is not judged as if it were.
    assert_eq!(j.check.count(), 0);
    j.client.set_early(false);
    for part in parts {
        j.write(part);
    }
    assert_eq!(j.events(), vec![]);
    assert_eq!(j.carrier.in_flight(), 1);
    assert_eq!(j.check.count(), 1);
    assert!(!j.check.saw_early());
}

fn message_in_pieces(
    request: RequestId,
    credential: &[u8],
    payload_len: usize,
) -> (Vec<u8>, usize) {
    let msg = Message::command(request, "upload", "acct-1", vec![b'm'; payload_len])
        .with_credential(Bytes::copy_from_slice(credential));
    let mut bytes = Vec::new();
    frame::put_message(&mut bytes, &msg, usize::MAX).unwrap();
    (bytes, 16 << 10)
}

#[test]
fn the_caller_of_a_message_that_arrives_in_pieces_is_judged_before_payload_is_kept() {
    let mut j = Judging::open();
    let (bytes, piece) = message_in_pieces(11, b"", 256 << 10);
    for part in bytes.chunks(piece) {
        j.write(part);
        assert!(j.budget.used() < 1024, "{} bytes held", j.budget.used());
    }
    let refused: Vec<(RequestId, RefusalCode)> = j
        .events()
        .into_iter()
        .map(|event| match event {
            ClientEvent::Outbound(Outbound {
                request,
                reply: Reply::Refused(refusal),
                ..
            }) => (request, refusal.code),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(refused, vec![(11, RefusalCode::Unauthorized)]);
    assert_eq!(j.carrier.in_flight(), 0);
    assert_eq!(j.budget.used(), 0);
    // Stream stays aligned for subsequent frames.
    j.write(&ping_frame(b"aligned"));
    assert_eq!(j.events(), vec![pong(b"aligned")]);
    j.write(&message_frame(
        &Message::command(12, "set", "k", "v").with_credential("alice"),
    ));
    assert_eq!(j.events(), vec![]);
    assert_eq!(j.carrier.in_flight(), 1);
}

#[test]
fn the_caller_of_a_message_that_arrives_in_pieces_is_judged_once() {
    let mut j = Judging::open();
    let (bytes, piece) = message_in_pieces(13, b"alice", 256 << 10);
    let mut parts = bytes.chunks(piece);
    j.write(parts.next().unwrap());
    assert!(j.budget.used() >= piece - 64);
    for part in parts {
        j.write(part);
    }
    assert_eq!(j.events(), vec![]);
    assert_eq!(j.carrier.in_flight(), 1);
    assert_eq!(j.budget.used(), 0);
    assert_eq!(j.check.count(), 1);
}

#[test]
fn a_refused_partial_message_colliding_with_a_subscription_id_ends_the_subscription() {
    let mut j = Judging::open();
    let sub = Message::subscribe(5, "topic-a").with_credential("alice");
    j.write(&message_frame(&sub));
    assert_eq!(j.carrier.subscriptions(), 1);
    let (bytes, piece) = message_in_pieces(5, b"", 128 << 10);
    for part in bytes.chunks(piece) {
        j.write(part);
        assert!(j.budget.used() < 1024, "{} bytes held", j.budget.used());
    }
    let refused: Vec<(RequestId, RefusalCode)> = j
        .events()
        .into_iter()
        .map(|event| match event {
            ClientEvent::Outbound(Outbound {
                request,
                reply: Reply::Refused(refusal),
                ..
            }) => (request, refusal.code),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(refused, vec![(5, RefusalCode::BadMessage)]);
    assert_eq!(j.carrier.subscriptions(), 0);
}

#[test]
fn a_batch_on_its_way_and_the_replies_gathered_for_it_are_charged_to_the_budget() {
    let budget = Budget::new(1 << 20);
    let mut rig = Rig::open(WireConfig::default());
    rig.gateway.budget = budget.clone();
    let messages: Vec<Message> = (1..=50)
        .map(|request| Message::command(request, "set", format!("key-{request}"), vec![b'v'; 100]))
        .collect();
    let bytes = batch_frame(b"token", &messages);
    // Part of a batch is held, and charged, until the rest arrives.
    rig.send(&bytes[..1000]);
    assert!(rig.gateway.messages.is_empty());
    assert_eq!(budget.used(), 1000);
    rig.send(&bytes[1000..]);
    assert_eq!(rig.gateway.messages.len(), 50);
    assert_eq!(budget.used(), 0);

    // Replies gathered for the client are held, and charged, until the
    // drive sends them.
    for request in 1..=50 {
        rig.deliver(request, answer(100));
        assert_eq!(budget.used(), rig.carrier.pending_output());
    }
    assert!(rig.carrier.pending_output() > 50 * 100);
    rig.drive();
    assert_eq!(budget.used(), 0);
    assert_eq!(rig.read().len(), 50);
    assert_eq!(rig.kinds, vec![frame::OUTBOUND_BATCH]);
}

#[test]
fn a_batch_is_taken_whole_and_the_in_flight_limit_holds_back_what_follows() {
    let config = WireConfig {
        max_in_flight: 2,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let first: Vec<Message> = (1..=4).map(query).collect();
    let mut bytes = batch_frame(b"", &first);
    bytes.extend_from_slice(&message_frame(&query(5)));
    rig.send(&bytes);
    // The limit is looked at between frames: all of the batch is with the
    // gateway, and the frame behind it waits.
    assert_eq!(rig.gateway.messages.len(), 4);
    assert_eq!(rig.counts(), (4, 0));
    for request in 1..=3 {
        rig.deliver(request, answer(1));
    }
    assert_eq!(rig.counts(), (1, 0));
    rig.drive();
    assert_eq!(rig.gateway.messages.len(), 5);
    assert_eq!(rig.counts(), (2, 0));
    let replies: Vec<ClientEvent> = (1..=3)
        .map(|request| reply_event(request, answer(1)))
        .collect();
    assert_eq!(rig.read(), replies);
}

#[test]
fn a_pong_keeps_its_place_among_the_replies_gathered_after_a_batch() {
    let mut rig = Rig::open(WireConfig::default());
    for _ in 0..4 {
        rig.gateway
            .refuse
            .push_back(Refusal::new(RefusalCode::Forbidden, "no"));
    }
    let mut bytes = batch_frame(b"", &[command(1), command(2)]);
    bytes.extend_from_slice(&ping_frame(b"hi"));
    bytes.extend_from_slice(&batch_frame(b"", &[command(3), command(4)]));
    rig.send(&bytes);
    let no = |request| reply_event(request, refused(RefusalCode::Forbidden, "no"));
    assert_eq!(rig.read(), vec![no(1), no(2), pong(b"hi"), no(3), no(4)]);
    assert_eq!(
        rig.kinds,
        vec![frame::OUTBOUND_BATCH, frame::PONG, frame::OUTBOUND_BATCH]
    );
}

#[test]
fn a_batch_of_replies_is_kept_to_64_kib_and_to_the_batch_limit() {
    let mut rig = Rig::open(WireConfig::default());
    let messages: Vec<Message> = (1..=100).map(query).collect();
    rig.send(&batch_frame(b"", &messages));
    for request in 1..=100 {
        rig.deliver(request, answer(1000));
    }
    rig.drive();
    assert_eq!(rig.read_all().len(), 100);
    assert_eq!(
        rig.kinds,
        vec![frame::OUTBOUND_BATCH, frame::OUTBOUND_BATCH]
    );
    assert!(rig.largest <= 64 * 1024, "{}", rig.largest);
    assert!(rig.largest > 60 * 1024, "{}", rig.largest);

    let config = WireConfig {
        max_batch_messages: 3,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let mut bytes = batch_frame(b"", &[query(1), query(2), query(3)]);
    bytes.extend_from_slice(&batch_frame(b"", &[query(4), query(5), query(6)]));
    bytes.extend_from_slice(&message_frame(&query(7)));
    rig.send(&bytes);
    for request in 1..=7 {
        rig.deliver(request, answer(1));
    }
    rig.drive();
    let replies: Vec<ClientEvent> = (1..=7)
        .map(|request| reply_event(request, answer(1)))
        .collect();
    assert_eq!(rig.read(), replies);
    assert_eq!(
        rig.kinds,
        vec![
            frame::OUTBOUND_BATCH,
            frame::OUTBOUND_BATCH,
            frame::OUTBOUND
        ]
    );
}

#[test]
fn pushes_are_gathered_too_and_a_client_too_slow_for_them_is_still_closed() {
    let config = WireConfig {
        max_pending_output: 2000,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&batch_frame(b"", &[Message::subscribe(1, "topic")]));
    let subscribed = Reply::Subscribed {
        mark: zr_core::Mark::whole(position(1)),
    };
    rig.deliver(1, subscribed.clone());
    rig.deliver(1, push(10));
    rig.deliver(1, push(10));
    rig.drive();
    assert_eq!(
        rig.read(),
        vec![
            reply_event(1, subscribed),
            reply_event(1, push(10)),
            reply_event(1, push(10)),
        ]
    );
    assert_eq!(rig.kinds, vec![frame::OUTBOUND_BATCH]);

    // The client reads nothing more. Pushes pile up, a turn at a time,
    // until they leave more waiting than is allowed.
    rig.client.set_window(100);
    let mut pushes = 0;
    while !rig.carrier.is_done() {
        assert!(pushes < 100, "still open after {pushes} pushes");
        rig.deliver(1, push(100));
        pushes += 1;
        if pushes % 4 == 0 {
            rig.drive();
        }
    }
    assert!(pushes > 10, "closed after {pushes} pushes");
    assert_eq!(rig.carrier.pending_output(), 0);
    assert_eq!(rig.carrier.next_timeout(), None);
    assert_eq!(rig.closed(), abandoned("client is not reading"));
}

#[test]
fn a_batch_that_breaks_the_rules_gets_a_goaway_and_none_of_it_is_taken() {
    let config = WireConfig {
        max_frame: 2000,
        max_batch_frame: 5000,
        max_batch_messages: 4,
        ..WireConfig::default()
    };
    let good = batch_frame(b"token", &[command(10), command(11)]);
    let body = &good[HEADER_LEN..];
    let mut missing = body.to_vec();
    missing[0] = 3;
    let mut short = body.to_vec();
    short.pop();
    let mut trailing = body.to_vec();
    trailing.push(0);
    let five: Vec<Message> = (10..15).map(command).collect();
    let mut big = command(10);
    big.payload = Bytes::from(vec![b'x'; 2000]);
    let cases = [
        (
            raw_batch(b""),
            "shorter than a count and a credential length",
        ),
        (
            raw_batch(&[1, 0, 0]),
            "shorter than a count and a credential length",
        ),
        (raw_batch(&[0, 0, 0, 0]), "it carries nothing"),
        (
            batch_frame(b"", &five),
            "it carries 5 entries, more than the 4 allowed",
        ),
        (
            raw_batch(&[1, 0, 100, 0, b'x']),
            "shorter than its credential",
        ),
        (raw_batch(&missing), "entry 2 of 3 is missing its length"),
        (raw_batch(&short), "entry 1 of 2 is cut short"),
        (
            raw_batch(&trailing),
            "trailing bytes after the last entry: 1",
        ),
        (
            raw_batch(&[1, 0, 0, 0, 0]),
            "entry 0 is 0 bytes; an entry is 1 to 1999 bytes",
        ),
        (
            batch_frame(b"", &[big]),
            " bytes; an entry is 1 to 1999 bytes",
        ),
        (raw_batch(&[1, 0, 0, 0, 3, 0xff, 0xff, 0xff]), "message 0: "),
    ];
    for (bytes, expected) in cases {
        let mut rig = Rig::open(config.clone());
        // A good request and a ping go first, then the bad batch, then a
        // request that must not be looked at.
        let mut stream = message_frame(&command(1));
        stream.extend_from_slice(&ping_frame(b"hi"));
        stream.extend_from_slice(&bytes);
        stream.extend_from_slice(&message_frame(&command(2)));
        rig.send(&stream);
        let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
        assert_eq!(before, vec![pong(b"hi")], "{expected}");
        assert!(detail.starts_with("bad MESSAGE_BATCH frame: "), "{detail}");
        assert!(detail.contains(expected), "{detail}");
        assert_eq!(rig.gateway.messages, vec![command(1)], "{expected}");
    }

    // A batch over the frame limit is refused from its header alone, and a
    // client does not send batches of replies.
    let cases = [
        (
            header(5001, frame::MESSAGE_BATCH),
            "frame of type 6 has length 5001, over the limit of 5000",
        ),
        (header(1, frame::OUTBOUND_BATCH), "unknown frame type 7"),
    ];
    for (bytes, expected) in cases {
        let mut rig = Rig::open(config.clone());
        rig.send(&bytes);
        let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
        assert!(before.is_empty(), "{expected}");
        assert_eq!(detail, expected);
        assert!(rig.gateway.messages.is_empty(), "{expected}");
    }
}

#[test]
fn every_truncation_of_a_batch_gets_a_goaway_and_none_of_it_is_taken() {
    let mut first = command(1).with_idem(IdemKey(3)).with_credential("own");
    first.after = Some(zr_gateway::After::Position(position(8)));
    let messages = vec![first, query(2), Message::subscribe(3, "topic")];
    let whole = batch_frame(b"shared", &messages);
    let body = &whole[HEADER_LEN..];
    // A frame whose length leaves out the end of the batch.
    for cut in 0..body.len() {
        let mut rig = Rig::open(WireConfig::default());
        rig.send(&raw_batch(&body[..cut]));
        let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
        assert!(before.is_empty(), "cut {cut}");
        assert!(
            detail.starts_with("bad MESSAGE_BATCH frame"),
            "cut {cut}: {detail}"
        );
        assert!(rig.gateway.messages.is_empty(), "cut {cut}");
    }
    // A stream that ends inside the frame.
    for cut in 1..whole.len() {
        let mut rig = Rig::open(WireConfig::default());
        rig.send(&whole[..cut]);
        assert!(rig.gateway.messages.is_empty(), "cut {cut}");
        rig.client.finish(S).unwrap();
        rig.drive();
        let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
        assert!(before.is_empty(), "cut {cut}");
        assert_eq!(detail, "the stream ended inside a frame", "cut {cut}");
        assert!(rig.gateway.messages.is_empty(), "cut {cut}");
    }
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&whole);
    assert_eq!(rig.gateway.messages.len(), 3);
}

#[test]
fn a_client_codec_that_sends_batches_and_the_server_side_understand_each_other() {
    let mut rig = Rig::new(WireConfig::default());
    let mut codec = ClientCodec::new(ClientConfig::default());
    codec.set_credential("token");
    let mut first = vec![
        Message::command(0, "deposit", "acct-1", "100").with_idem(IdemKey(7)),
        Message::query(0, "balance", "acct-1", ""),
        Message::subscribe(0, "room-9"),
    ];
    codec.request_batch(&mut first).unwrap();
    let mut second = vec![Message::signal(0, "typing", "room-9", "x").with_credential("other")];
    codec.request_batch(&mut second).unwrap();
    let ids: Vec<RequestId> = first.iter().chain(&second).map(|m| m.request).collect();
    while !codec.output().is_empty() {
        let n = codec.output().len().min(7);
        let piece = codec.output()[..n].to_vec();
        codec.advance(n);
        rig.send(&piece);
    }
    let taken: Vec<(Kind, RequestId, &[u8])> = rig
        .gateway
        .messages
        .iter()
        .map(|message| (message.kind, message.request, &message.credential[..]))
        .collect();
    assert_eq!(
        taken,
        vec![
            (Kind::Command, ids[0], &b"token"[..]),
            (Kind::Query, ids[1], &b"token"[..]),
            (Kind::Subscribe, ids[2], &b"token"[..]),
            (Kind::Signal, ids[3], &b"other"[..]),
        ]
    );
    assert_eq!(rig.gateway.messages[0].idem, Some(IdemKey(7)));
    assert_eq!(rig.counts(), (4, 1));

    // The answers in another order, with a push among them, all in one
    // turn.
    let replies = vec![
        (
            ids[2],
            Reply::Subscribed {
                mark: zr_core::Mark::whole(position(10)),
            },
        ),
        (ids[3], Reply::Signalled),
        (
            ids[2],
            Reply::Push {
                topic: "room-9".into(),
                place: zr_core::Place::whole(position(11)),
                body: "hi".into(),
            },
        ),
        (
            ids[1],
            Reply::Answer {
                position: position(10),
                body: "100".into(),
            },
        ),
        (
            ids[0],
            Reply::Accepted {
                position: position(12),
                body: "ok".into(),
            },
        ),
    ];
    for (request, reply) in &replies {
        rig.deliver(*request, reply.clone());
    }
    // The owner drives the carrier once the turn's replies are delivered,
    // as `next_timeout` asks.
    assert_eq!(rig.carrier.next_timeout(), Some(0));
    rig.drive();
    let events = receive_all(&mut rig, &mut codec);
    let expected: Vec<ClientEvent> = replies
        .into_iter()
        .map(|(request, reply)| reply_event(request, reply))
        .collect();
    assert_eq!(events, expected);
    assert_eq!(codec.pending(), 0);
    assert_eq!(rig.counts(), (0, 1));
}

/// A stream with batches among other frames.
fn batch_stream() -> Vec<u8> {
    let mut bytes = PREFACE.to_vec();
    let first = [
        command(1),
        query(2).with_credential("own"),
        Message::subscribe(3, "topic"),
    ];
    bytes.extend_from_slice(&batch_frame(b"token", &first));
    frame::put_ping(&mut bytes, b"a").unwrap();
    bytes.extend_from_slice(&message_frame(&command(4)));
    bytes.extend_from_slice(&batch_frame(b"", &[query(5)]));
    let second = [
        Message::unsubscribe(3, "topic"),
        Message::subscribe(6, "other"),
        Message::signal(7, "typing", "room", "x"),
    ];
    bytes.extend_from_slice(&batch_frame(b"t", &second));
    bytes
}

/// A message to put in a batch, and the bytes of its entry.
fn some_message(rng: &mut Rng) -> Vec<u8> {
    let request = rng.below(12) as RequestId;
    let message = match rng.below(5) {
        0 => command(request),
        1 => query(request),
        2 => Message::subscribe(request, format!("topic-{}", rng.below(6))),
        3 => Message::unsubscribe(request, "topic-1"),
        _ => Message::signal(request, "typing", "room", ""),
    };
    message_frame(&message)[HEADER_LEN..].to_vec()
}

#[test]
fn garbage_in_and_around_batches_never_panics_and_always_ends() {
    let config = WireConfig {
        max_frame: 1024,
        max_blob_frame: 2048,
        max_batch_frame: 2048,
        max_batch_messages: 8,
        max_in_flight: 8,
        max_subscriptions: 4,
        max_pending_output: 4096,
        ..WireConfig::default()
    };
    let sample = batch_stream();
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..1500 {
        let mut bytes = match round % 3 {
            // A valid stream with some bytes changed.
            0 => {
                let mut bytes = sample[PREFACE.len()..].to_vec();
                for _ in 0..1 + rng.below(4) {
                    let at = rng.below(bytes.len());
                    bytes[at] = rng.next() as u8;
                }
                bytes
            }
            // Batches with a count and a credential, and noise for the
            // rest.
            1 => {
                let mut bytes = Vec::new();
                for _ in 0..1 + rng.below(4) {
                    let mut body = vec![rng.below(10) as u8, 0, rng.below(4) as u8, 0];
                    body.extend((0..rng.below(120)).map(|_| rng.next() as u8));
                    bytes.extend_from_slice(&raw_batch(&body));
                }
                bytes
            }
            // Batches laid out as they should be, mostly of messages and
            // now and then of noise.
            _ => {
                let mut bytes = Vec::new();
                for _ in 0..1 + rng.below(4) {
                    let count = 1 + rng.below(10);
                    let mut body = vec![count as u8, 0, 0, 0];
                    for _ in 0..count {
                        let entry = if rng.below(8) == 0 {
                            (0..rng.below(40)).map(|_| rng.next() as u8).collect()
                        } else {
                            some_message(&mut rng)
                        };
                        body.push(entry.len() as u8);
                        body.extend_from_slice(&entry);
                    }
                    bytes.extend_from_slice(&raw_batch(&body));
                }
                bytes
            }
        };
        if round % 7 == 0 {
            bytes.truncate(rng.below(bytes.len() + 1));
        }

        let mut rig = Rig::new(config.clone());
        rig.send(&PREFACE);
        let mut rest = &bytes[..];
        while !rest.is_empty() && !rig.carrier.is_done() {
            let (piece, more) = rest.split_at(1 + rng.below(rest.len()));
            rest = more;
            rig.send(piece);
            // A batch can take the requests in flight past the limit by all
            // but one of its messages.
            assert!(rig.carrier.in_flight() <= 8 + 7, "round {round}");
            assert!(rig.carrier.subscriptions() <= 4, "round {round}");
            assert!(rig.carrier.pending_output() <= 4096 + 2048, "round {round}");
            if rng.below(3) == 0 {
                rig.refuse_everything();
            }
        }
        // Whatever came, once the client ends its side and the gateway has
        // answered, the carrier finishes.
        if !rig.carrier.is_done() {
            rig.client.finish(S).unwrap();
            rig.drive();
        }
        for _ in 0..4 {
            rig.refuse_everything();
            rig.read_all();
        }
        assert!(rig.carrier.is_done(), "round {round}: {bytes:?}");
        assert_eq!(rig.carrier.in_flight(), 0);
        assert_eq!(rig.carrier.pending_output(), 0);
        assert_eq!(rig.carrier.next_timeout(), None);
    }
}

#[test]
fn not_leader_goes_only_to_a_client_that_said_it_reads_it() {
    let not_leader = Refusal::not_leader(Some(2), "this replica is a backup");
    // A client from before says nothing: it is told the partition stopped,
    // and the detail names the primary for a person.
    let mut older = Rig::open(WireConfig::default());
    older.send(&message_frame(&command(1)));
    older.deliver(1, Reply::Refused(not_leader.clone()));
    let stopped = Refusal::new(RefusalCode::Stopped, not_leader.to_string());
    assert_eq!(older.read(), vec![reply_event(1, Reply::Refused(stopped))]);
    assert!(not_leader.to_string().contains("replica 2"));

    // A client of the version before the hello says so with a ping first,
    // and gets the code and its hint, for requests and for subscriptions
    // that end.
    let mut newer = Rig::open(WireConfig::default());
    let mut bytes = ping_frame(frame::NOT_LEADER_PING);
    bytes.extend_from_slice(&message_frame(&command(1)));
    newer.send(&bytes);
    newer.deliver(1, Reply::Refused(not_leader.clone()));
    assert_eq!(
        newer.read(),
        vec![
            pong(b"zr1 reads 13"),
            reply_event(1, Reply::Refused(not_leader.clone())),
        ]
    );

    // A client of this version names it in its hello.
    let mut newest = Rig::new(WireConfig::default());
    let mut codec = ClientCodec::new(ClientConfig::default());
    codec.hello().unwrap();
    codec.request(command(1)).unwrap();
    newest.send(codec.output());
    newest.deliver(1, Reply::Refused(not_leader.clone()));
    // It reads batches too, so what is delivered goes out with the next
    // drive.
    newest.drive();
    let (bytes, _) = newest.client.read_available(S).unwrap();
    let mut input = &bytes[..];
    let mut events = Vec::new();
    while let Some(event) = codec.receive(&mut input).unwrap() {
        events.push(event);
    }
    assert_eq!(
        events,
        vec![reply_event(1, Reply::Refused(not_leader.clone()))]
    );
    assert_ne!(codec.capabilities() & frame::CAP_NOT_LEADER, 0);

    // Any other refusal goes to both as it is.
    let overloaded = Reply::Refused(Refusal::overloaded(5));
    older.send(&message_frame(&command(2)));
    older.deliver(2, overloaded.clone());
    assert_eq!(older.read(), vec![reply_event(2, overloaded)]);
}

/// A backend that keeps what it was told about subscriptions.
#[derive(Default)]
struct Told {
    routed: Vec<Message>,
    dropped: Vec<(RequestId, Bytes)>,
}

impl Backend for Told {
    fn partition_of(&self, _: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        zr_core::IdemDeriver::NONE.derive(domain, input)
    }

    fn route(&mut self, _: u64, message: Message) -> Result<(), Refusal> {
        self.routed.push(message);
        Ok(())
    }

    fn drop_subscription(&mut self, _: u64, request: RequestId, key: Bytes) {
        self.dropped.push((request, key));
    }

    fn store_blob(&mut self, _: u64, _: RequestId, _: Bytes, _: Bytes) -> Result<(), Refusal> {
        Ok(())
    }

    fn load_blob(&mut self, _: u64, _: RequestId, _: Bytes, _: BlobRef) -> Result<(), Refusal> {
        Ok(())
    }
}

/// A carrier in front of the gateway itself, so that a test sees what each
/// of the two counts after everything that passes between them.
struct Seam {
    client: MemConn,
    server: MemConn,
    carrier: WireCarrier,
    gateway: Gateway<Told>,
    state: ConnState,
    decoder: FrameDecoder,
}

impl Seam {
    /// A connection whose preface has been taken.
    fn open() -> Seam {
        let (client, server) = MemConn::pair_single();
        let mut seam = Seam {
            client,
            server,
            carrier: WireCarrier::new(WireConfig::default()),
            gateway: Gateway::new(Told::default(), Checks::new(), Limits::default()),
            state: ConnState::new(ConnInfo::memory(1)),
            decoder: FrameDecoder::new(Direction::ToClient, FrameLimits::default()),
        };
        seam.write(&PREFACE);
        seam
    }

    fn write(&mut self, bytes: &[u8]) {
        self.client.write_all(S, bytes);
        self.carrier.drive(
            &mut self.server,
            &mut self.gateway.conn(&mut self.state),
            SECOND,
        );
    }

    /// Sends a message from the client.
    fn send(&mut self, message: &Message) {
        self.write(&message_frame(message));
    }

    /// Passes a reply from the backend on as an edge does: through the
    /// gateway, and to the carrier if the gateway says so.
    fn reply(&mut self, request: RequestId, reply: Reply) {
        let mut out = Outbound::new(request, reply);
        if self.gateway.outgoing(&mut self.state, &mut out) {
            self.carrier.deliver(
                &mut self.server,
                &mut self.gateway.conn(&mut self.state),
                out,
                SECOND,
            );
        }
    }

    /// Passes on the notice that the server ended a subscription, as an
    /// edge does.
    fn end(&mut self, request: RequestId, refusal: Refusal) {
        if let Some(out) = self.gateway.ended(&mut self.state, request, refusal) {
            self.carrier.deliver(
                &mut self.server,
                &mut self.gateway.conn(&mut self.state),
                out,
                SECOND,
            );
        }
    }

    /// What the client was sent since the last read, in order.
    fn events(&mut self) -> Vec<ClientEvent> {
        let (bytes, _) = self.client.read_available(S).expect("read failed");
        let mut input = &bytes[..];
        let mut events = Vec::new();
        while let Some(got) = self.decoder.decode(&mut input).expect("a bad frame") {
            events_of(got, &FrameLimits::default(), &mut events);
        }
        events
    }

    /// The requests the client was refused since the last read, in order.
    /// Panics if it was sent anything else.
    fn refusals(&mut self) -> Vec<RequestId> {
        self.events()
            .into_iter()
            .map(|event| match event {
                ClientEvent::Outbound(Outbound {
                    request,
                    reply: Reply::Refused(_),
                    ..
                }) => request,
                other => panic!("expected a refusal, got {other:?}"),
            })
            .collect()
    }

    /// Requests in flight and subscriptions, as the carrier counts them.
    fn carrier(&self) -> (usize, usize) {
        (self.carrier.in_flight(), self.carrier.subscriptions())
    }

    /// Requests in flight and subscriptions, as the gateway counts them.
    fn gateway(&self) -> (usize, usize) {
        (self.state.in_flight(), self.state.subscriptions())
    }
}

fn subscribed() -> Reply {
    Reply::Subscribed {
        mark: zr_core::Mark::whole(position(1)),
    }
}

#[test]
fn a_step_down_that_ends_a_hundred_subscriptions_leaves_the_carrier_and_the_gateway_agreeing() {
    let mut seam = Seam::open();
    for request in 1..=100 {
        seam.send(&Message::subscribe(request, format!("room-{request}")));
        seam.reply(request, subscribed());
    }
    // Five queries wait for their answers, and the client has asked to end
    // ten of the subscriptions and not heard yet.
    for request in 201..=205 {
        seam.send(&query(request));
    }
    for request in 1..=10 {
        seam.send(&Message::unsubscribe(request, format!("room-{request}")));
    }
    assert_eq!(seam.gateway(), (15, 100));
    assert_eq!(seam.carrier(), (15, 100));
    // The client has read its hundred answers.
    assert!(!seam.client.read_available(S).unwrap().0.is_empty());

    // The replica steps down: every subscription ends, and no request was
    // answered by that.
    let stepped_down = Refusal::not_leader(Some(2), "this replica is a backup");
    for request in 1..=100 {
        seam.end(request, stepped_down.clone());
        assert_eq!(seam.carrier(), seam.gateway(), "after the end of {request}");
    }
    assert_eq!(seam.gateway(), (15, 10));
    // The ten unsubscribes are refused in their turn. Each refusal is the
    // one thing the client hears about its subscription.
    for request in 1..=10 {
        seam.reply(request, Reply::Refused(stepped_down.clone()));
        assert_eq!(
            seam.carrier(),
            seam.gateway(),
            "after the refusal of {request}"
        );
    }
    assert_eq!(seam.gateway(), (5, 0));
    assert_eq!(seam.carrier(), (5, 0));
    let mut told = seam.refusals();
    told.sort_unstable();
    assert_eq!(told, (1..=100).collect::<Vec<RequestId>>());

    for request in 201..=205 {
        seam.reply(request, answer(1));
    }
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    // A subscription the server ended is gone from the backend already, so
    // the backend is not asked to drop it.
    assert!(seam.gateway.backend().dropped.is_empty());
    // Every id is free again for a request that is not a subscribe, and a
    // new subscription takes a new id.
    seam.send(&Message::subscribe(206, "room-1"));
    seam.send(&query(100));
    assert_eq!(seam.gateway(), (2, 1));
    assert_eq!(seam.carrier(), (2, 1));
    assert_eq!(seam.gateway.backend().routed.len(), 100 + 5 + 10 + 2);
}

#[test]
fn a_subscription_that_ends_while_its_unsubscribe_waits_is_ended_once_in_either_order() {
    let stopped = Refusal::new(RefusalCode::Stopped, "the partition stopped");

    // The notice of the end comes first, then the refusal of the
    // unsubscribe.
    let mut seam = Seam::open();
    seam.send(&Message::subscribe(1, "t"));
    seam.reply(1, subscribed());
    seam.send(&Message::unsubscribe(1, "t"));
    seam.client.read_available(S).unwrap();
    seam.end(1, stopped.clone());
    assert_eq!(seam.carrier(), seam.gateway());
    assert_eq!(seam.refusals(), Vec::<RequestId>::new());
    seam.reply(1, Reply::Refused(stopped.clone()));
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    assert_eq!(seam.refusals(), vec![1]);

    // The refusal of the unsubscribe comes first, then the notice.
    let mut seam = Seam::open();
    seam.send(&Message::subscribe(1, "t"));
    seam.reply(1, subscribed());
    seam.send(&Message::unsubscribe(1, "t"));
    seam.client.read_available(S).unwrap();
    seam.reply(1, Reply::Refused(stopped.clone()));
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    seam.end(1, stopped.clone());
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    assert_eq!(seam.refusals(), vec![1]);

    // The subscribe itself is still on its way when the unsubscribe is
    // sent, and both are refused.
    let mut seam = Seam::open();
    seam.send(&Message::subscribe(1, "t"));
    seam.send(&Message::unsubscribe(1, "t"));
    assert_eq!(seam.gateway(), (2, 1));
    assert_eq!(seam.carrier(), (2, 1));
    seam.reply(1, Reply::Refused(stopped.clone()));
    assert_eq!(seam.gateway(), (1, 0));
    assert_eq!(seam.carrier(), (1, 0));
    seam.reply(1, Reply::Refused(stopped));
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    assert_eq!(seam.refusals(), vec![1, 1]);
    assert!(seam.gateway.backend().dropped.is_empty());
}

#[test]
fn a_request_under_the_id_of_a_subscription_is_refused_before_it_reaches_the_gateway() {
    // Each kind of request, one in a batch beside a command with an id of
    // its own, and one too large to take.
    let config = WireConfig {
        max_frame: 1024,
        ..WireConfig::default()
    };
    let under: [fn(RequestId) -> Vec<u8>; 8] = [
        |id| message_frame(&query(id)),
        |id| message_frame(&command(id)),
        |id| message_frame(&Message::signal(id, "typing", "t", "")),
        |id| message_frame(&Message::subscribe(id, "other")),
        |id| {
            let mut bytes = Vec::new();
            frame::put_store_blob(&mut bytes, id, b"", b"hello", usize::MAX).unwrap();
            bytes
        },
        |id| {
            let mut bytes = Vec::new();
            frame::put_load_blob(&mut bytes, id, b"", &sample_blob()).unwrap();
            bytes
        },
        |id| batch_frame(b"", &[query(id), command(id + 1)]),
        |id| message_frame(&Message::command(id, "n", "k", vec![1u8; 2000])),
    ];
    const BATCH: usize = 6;
    let mut rig = Rig::open(config);
    let mut client = Subscriber::default();
    let mut dropped = Vec::new();
    let mut id = 0;

    // While the subscribe waits for its answer, and once it is in place,
    // nothing else may go under its id. The refusal is under that id, which
    // the client takes to end the subscription, so it ends here and in the
    // gateway too.
    for answered in [false, true] {
        for (at, request) in under.iter().enumerate() {
            id += 10;
            rig.send(&message_frame(&Message::subscribe(id, "t")));
            client.asked(id);
            if answered {
                rig.deliver(id, subscribed());
            }
            client.take(&rig.read());
            assert_eq!(rig.gateway.take().len(), 1);
            assert_eq!(rig.counts(), (usize::from(!answered), 1));

            rig.send(&request(id));
            let events = rig.read();
            assert_eq!(bad_messages(&events), vec![id], "{at}: {events:?}");
            client.take(&events);
            assert!(client.asked.is_empty() && client.open.is_empty(), "{at}");
            assert_eq!(rig.carrier.subscriptions(), 0, "{at}");
            dropped.push(id);
            assert_eq!(rig.gateway.dropped, dropped, "{at}");
            assert!(rig.gateway.stored.is_empty() && rig.gateway.loaded.is_empty());
            // Only the command of the batch, which has an id of its own,
            // went on.
            let taken: Vec<RequestId> = rig.gateway.take().iter().map(|m| m.request).collect();
            match at {
                BATCH => {
                    assert_eq!(taken, vec![id + 1]);
                    rig.deliver(id + 1, answer(1));
                }
                _ => assert!(taken.is_empty(), "{at}: {taken:?}"),
            }
            rig.read();
            if !answered {
                // The subscribe is answered all the same, which opens nothing
                // on either side and frees its slot.
                assert_eq!(rig.counts(), (1, 0), "{at}");
                rig.deliver(id, subscribed());
                client.take(&rig.read());
                assert!(client.open.is_empty(), "{at}");
            }
            assert_eq!(rig.counts(), (0, 0), "{at}");
        }
    }

    // Its unsubscribe is the one message that may go under it. Anything
    // else sent while that waits is refused all the same, and ends the
    // subscription at once.
    id += 10;
    rig.send(&message_frame(&Message::subscribe(id, "t")));
    rig.deliver(id, subscribed());
    rig.send(&message_frame(&Message::unsubscribe(id, "t")));
    assert_eq!(rig.gateway.take().len(), 2);
    rig.read();
    assert_eq!(rig.counts(), (1, 1));
    rig.send(&message_frame(&query(id)));
    assert_eq!(bad_messages(&rig.read()), vec![id]);
    assert!(rig.gateway.take().is_empty());
    dropped.push(id);
    assert_eq!(rig.gateway.dropped, dropped);
    assert_eq!(rig.counts(), (1, 0));
    // The unsubscribe is answered as ever, and the id names nothing.
    rig.deliver(id, Reply::Unsubscribed);
    assert_eq!(rig.counts(), (0, 0));
    rig.send(&message_frame(&query(id)));
    assert_eq!(rig.gateway.take().len(), 1);
    assert_eq!(rig.counts(), (1, 0));
}

#[test]
fn a_request_under_the_id_of_a_subscription_ends_it_in_the_gateway_too() {
    let t = || Bytes::from_static(b"t");

    // Once it is in place.
    let mut seam = Seam::open();
    seam.send(&Message::subscribe(1, "t"));
    seam.reply(1, subscribed());
    seam.events();
    seam.send(&query(1));
    assert_eq!(seam.refusals(), vec![1]);
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    assert_eq!(seam.gateway.backend().dropped, vec![(1, t())]);
    // What the backend still sends for it goes nowhere.
    seam.reply(1, push(1));
    assert!(seam.events().is_empty());

    // While the subscribe is on its way.
    let mut seam = Seam::open();
    seam.send(&Message::subscribe(1, "t"));
    seam.send(&command(1));
    assert_eq!(seam.refusals(), vec![1]);
    assert_eq!(seam.gateway(), (1, 0));
    assert_eq!(seam.carrier(), (1, 0));
    assert_eq!(seam.gateway.backend().dropped, vec![(1, t())]);
    // The subscribe is answered all the same, which opens nothing.
    seam.reply(1, subscribed());
    assert_eq!(seam.events(), vec![reply_event(1, subscribed())]);
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    seam.reply(1, push(1));
    assert!(seam.events().is_empty());
}

#[test]
fn the_carrier_ends_a_subscription_on_what_the_gateway_ends_it_on() {
    let mut rig = Rig::open(WireConfig::default());

    // A refusal for an open subscription with no unsubscribe waiting is the
    // server ending it. No request is answered by that.
    rig.send(&message_frame(&Message::subscribe(1, "t")));
    rig.deliver(1, subscribed());
    rig.send(&message_frame(&query(2)));
    assert_eq!(rig.counts(), (1, 1));
    rig.deliver(1, refused(RefusalCode::Stopped, ""));
    assert_eq!(rig.counts(), (1, 0));
    rig.deliver(2, answer(1));
    assert_eq!(rig.counts(), (0, 0));

    // A refused unsubscribe is the end of its subscription: the partition
    // refuses one only when it has stopped, and then it holds none.
    rig.send(&message_frame(&Message::subscribe(3, "t")));
    rig.deliver(3, subscribed());
    rig.send(&message_frame(&Message::unsubscribe(3, "t")));
    assert_eq!(rig.counts(), (1, 1));
    rig.deliver(3, refused(RefusalCode::Stopped, ""));
    assert_eq!(rig.counts(), (0, 0));

    // An unsubscribe the gateway refuses at once ends its subscription too,
    // here and in the gateway, which tells the backend: the client takes a
    // refusal under the subscription's id to end it. A refusal that comes
    // later for the id changes nothing.
    rig.send(&message_frame(&Message::subscribe(4, "t")));
    rig.deliver(4, subscribed());
    rig.gateway.refuse.push_back(Refusal::overloaded(1));
    rig.send(&message_frame(&Message::unsubscribe(4, "t")));
    assert_eq!(rig.counts(), (0, 0));
    assert_eq!(rig.gateway.dropped, vec![4]);
    rig.deliver(4, refused(RefusalCode::Stopped, ""));
    assert_eq!(rig.counts(), (0, 0));

    // The answer to an unsubscribe ends only a subscription that has one
    // waiting, and the answer to a subscribe makes none that was not asked
    // for.
    rig.send(&message_frame(&Message::subscribe(5, "t")));
    rig.deliver(5, subscribed());
    rig.deliver(5, Reply::Unsubscribed);
    assert_eq!(rig.counts(), (0, 1));
    rig.deliver(6, subscribed());
    assert_eq!(rig.counts(), (0, 1));
    assert!(!rig.carrier.is_done());
}

/// The subscriptions a client takes to be open, as WIRE.md section 7.3
/// says it should: `Subscribed` opens one for a subscribe the client is
/// waiting on, and a refusal, `Lagged` or `Unsubscribed` under the id ends
/// it, and ends the wait for a subscribe too.
#[derive(Default)]
struct Subscriber {
    asked: BTreeSet<RequestId>,
    open: BTreeSet<RequestId>,
}

impl Subscriber {
    fn asked(&mut self, request: RequestId) {
        self.asked.insert(request);
    }

    fn take(&mut self, events: &[ClientEvent]) {
        for event in events {
            let ClientEvent::Outbound(Outbound { request, reply, .. }) = event else {
                continue;
            };
            match reply {
                Reply::Subscribed { .. } => {
                    if self.asked.remove(request) {
                        self.open.insert(*request);
                    }
                }
                Reply::Refused(_) | Reply::Lagged { .. } | Reply::Unsubscribed => {
                    self.asked.remove(request);
                    self.open.remove(request);
                }
                _ => {}
            }
        }
    }
}

#[test]
fn an_unsubscribe_over_the_frame_limit_ends_its_subscription_on_both_sides() {
    let config = WireConfig {
        max_frame: 1024,
        ..WireConfig::default()
    };
    let mut rig = Rig::new(config);
    let mut codec = ClientCodec::new(ClientConfig::default());
    let mut client = Subscriber::default();
    // One subscription in place, and one still being made.
    let open = codec.request(Message::subscribe(0, "t")).unwrap();
    let making = codec.request(Message::subscribe(0, "t")).unwrap();
    client.asked(open);
    client.asked(making);
    let sent = codec.output().to_vec();
    codec.advance(sent.len());
    rig.send(&sent);
    rig.deliver(open, subscribed());
    client.take(&receive_all(&mut rig, &mut codec));
    assert_eq!(client.open, BTreeSet::from([open]));
    assert_eq!(rig.counts(), (1, 2));

    // Each is ended with a credential far longer than a frame the server
    // takes.
    for request in [open, making] {
        let unsubscribe = Message::unsubscribe(request, "t").with_credential(vec![b'c'; 2000]);
        assert_eq!(codec.request(unsubscribe), Ok(request));
    }
    let sent = codec.output().to_vec();
    codec.advance(sent.len());
    rig.send(&sent);
    let events = receive_all(&mut rig, &mut codec);
    assert_eq!(refusal_code(&events, open), Some(RefusalCode::TooLarge));
    assert_eq!(refusal_code(&events, making), Some(RefusalCode::TooLarge));
    client.take(&events);
    // Both sides take the two to have ended, and the backend is told to let
    // them go.
    assert!(client.open.is_empty());
    assert_eq!(rig.carrier.subscriptions(), 0);
    assert_eq!(rig.gateway.dropped, vec![open, making]);

    // The subscribe still owed its answer gets it, which opens nothing on
    // either side and frees its slot.
    assert_eq!(rig.counts(), (1, 0));
    rig.deliver(making, subscribed());
    client.take(&receive_all(&mut rig, &mut codec));
    assert!(client.open.is_empty());
    assert_eq!(rig.counts(), (0, 0));
    // The id names nothing any more.
    rig.send(&message_frame(&query(open)));
    let last = rig.gateway.messages.last().unwrap();
    assert_eq!((last.kind, last.request), (Kind::Query, open));
    assert_eq!(rig.counts(), (1, 0));
    assert!(rig.carrier.is_open());
}

#[test]
fn an_unsubscribe_the_gateway_refuses_at_once_ends_its_subscription_on_both_sides() {
    let t = || Bytes::from_static(b"t");

    // Under a key that is not the subscription's.
    let mut seam = Seam::open();
    seam.send(&Message::subscribe(1, "t"));
    seam.reply(1, subscribed());
    seam.events();
    seam.send(&Message::unsubscribe(1, "not-t"));
    assert_eq!(seam.refusals(), vec![1]);
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    assert_eq!(seam.gateway.backend().dropped, vec![(1, t())]);
    // What the backend still sends for it goes nowhere.
    seam.reply(1, push(1));
    assert!(seam.events().is_empty());

    // While an unsubscribe for it waits.
    let mut seam = Seam::open();
    seam.send(&Message::subscribe(1, "t"));
    seam.reply(1, subscribed());
    seam.send(&Message::unsubscribe(1, "t"));
    seam.events();
    seam.send(&Message::unsubscribe(1, "t"));
    assert_eq!(seam.refusals(), vec![1]);
    assert_eq!(seam.gateway(), (1, 0));
    assert_eq!(seam.carrier(), (1, 0));
    assert_eq!(seam.gateway.backend().dropped, vec![(1, t())]);
    // The first is answered as ever, which frees its slot on both sides.
    seam.reply(1, Reply::Unsubscribed);
    assert_eq!(seam.events(), vec![reply_event(1, Reply::Unsubscribed)]);
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));

    // While the subscribe itself is on its way, with a credential longer
    // than the gateway takes.
    let mut seam = Seam::open();
    seam.send(&Message::subscribe(1, "t"));
    let long = vec![b'c'; Limits::default().max_credential + 1];
    seam.send(&Message::unsubscribe(1, "t").with_credential(long));
    assert_eq!(seam.refusals(), vec![1]);
    assert_eq!(seam.gateway(), (1, 0));
    assert_eq!(seam.carrier(), (1, 0));
    assert_eq!(seam.gateway.backend().dropped, vec![(1, t())]);
    // The subscribe is answered all the same, which opens nothing.
    seam.reply(1, subscribed());
    assert_eq!(seam.events(), vec![reply_event(1, subscribed())]);
    assert_eq!(seam.gateway(), (0, 0));
    assert_eq!(seam.carrier(), (0, 0));
    seam.reply(1, push(1));
    assert!(seam.events().is_empty());
}

#[test]
fn a_message_the_server_cannot_read_under_the_id_of_a_subscription_ends_it_on_both_sides() {
    let mut rig = Rig::open(WireConfig::default());
    for request in 1..=3 {
        rig.send(&message_frame(&Message::subscribe(request, "t")));
        rig.deliver(request, subscribed());
    }
    rig.read();
    assert_eq!(rig.counts(), (0, 3));
    // An unsubscribe with a flag that must be understood and is not, alone
    // and in a batch: the server cannot read it, nor tell it from the
    // unsubscribe it may be. Then a message of a kind it does not know.
    let unsubscribe = Kind::Unsubscribe as u8;
    let mut bytes = raw_frame(frame::MESSAGE, &[unsubscribe, 0x08, 1, 1, b't']);
    let entry = [unsubscribe, 0x08, 2, 1, b't'];
    let mut body = vec![1, 0, 0, 0, entry.len() as u8];
    body.extend_from_slice(&entry);
    bytes.extend_from_slice(&raw_frame(frame::MESSAGE_BATCH, &body));
    bytes.extend_from_slice(&raw_frame(frame::MESSAGE, &[9, 0, 3, 1, 2, 3]));
    rig.send(&bytes);
    // Each is refused under the id of its subscription, which the client
    // takes to end it, and it ends here and in the gateway, which tells the
    // backend.
    assert_eq!(bad_messages(&rig.read()), vec![1, 2, 3]);
    assert_eq!(rig.counts(), (0, 0));
    assert_eq!(rig.gateway.dropped, vec![1, 2, 3]);
    assert!(
        rig.gateway
            .messages
            .iter()
            .all(|m| m.kind == Kind::Subscribe)
    );
    assert!(rig.carrier.is_open());
}

#[test]
fn the_carrier_is_open_from_the_preface_until_it_begins_to_close() {
    let mut rig = Rig::new(WireConfig::default());
    assert!(!rig.carrier.is_open());
    rig.send(&PREFACE);
    assert!(rig.carrier.is_open());
    rig.send(&message_frame(&Message::subscribe(1, "t")));
    rig.deliver(1, subscribed());
    assert_eq!(rig.counts(), (0, 1));
    assert!(rig.carrier.is_open());

    // After its goodbye the carrier drops what it is handed, so what it
    // counts stands still.
    let now = rig.now;
    rig.carrier
        .go_away(&mut rig.server, RefusalCode::ShuttingDown, "bye", now);
    assert!(!rig.carrier.is_open());
    let counts = rig.counts();
    rig.deliver(1, refused(RefusalCode::Stopped, ""));
    assert_eq!(rig.counts(), counts);
    assert!(!rig.carrier.is_open());
}

/// The requests among `events` that were refused as breaking the protocol,
/// in order.
fn bad_messages(events: &[ClientEvent]) -> Vec<RequestId> {
    events
        .iter()
        .filter_map(|event| match event {
            ClientEvent::Outbound(Outbound {
                request,
                reply: Reply::Refused(refusal),
                ..
            }) if refusal.code == RefusalCode::BadMessage => Some(*request),
            _ => None,
        })
        .collect()
}

#[test]
fn a_subscribe_under_an_id_that_is_not_above_every_id_sent_is_refused_before_it_reaches_the_gateway()
 {
    let mut rig = Rig::open(WireConfig::default());
    // Requests of every kind use their ids: one alone, those of a batch, a
    // blob to store and one to load.
    let mut bytes = message_frame(&query(3));
    bytes.extend_from_slice(&batch_frame(b"", &[command(5), query(4)]));
    frame::put_store_blob(&mut bytes, 7, b"", b"hello", usize::MAX).unwrap();
    frame::put_load_blob(&mut bytes, 9, b"", &sample_blob()).unwrap();
    rig.send(&bytes);
    assert_eq!(rig.gateway.take().len(), 3);
    assert_eq!(rig.counts(), (5, 0));
    // Answered or not.
    rig.deliver(3, answer(1));
    rig.read();

    let mut bytes = Vec::new();
    for request in [0, 3, 4, 5, 6, 7, 9] {
        bytes.extend_from_slice(&message_frame(&Message::subscribe(request, "t")));
    }
    bytes.extend_from_slice(&batch_frame(b"", &[Message::subscribe(8, "t")]));
    rig.send(&bytes);
    assert_eq!(bad_messages(&rig.read()), vec![0, 3, 4, 5, 6, 7, 9, 8]);
    assert!(rig.gateway.take().is_empty());
    assert_eq!(rig.counts(), (4, 0));

    // Above them all a subscribe is taken.
    rig.send(&message_frame(&Message::subscribe(10, "t")));
    assert_eq!(rig.gateway.take().len(), 1);
    rig.deliver(10, subscribed());
    assert_eq!(rig.counts(), (4, 1));
    // Once it has ended, its id is free for any request but a subscribe,
    // and so is an id below it.
    rig.send(&message_frame(&Message::unsubscribe(10, "t")));
    rig.deliver(10, Reply::Unsubscribed);
    assert_eq!(rig.gateway.take().len(), 1);
    assert_eq!(rig.counts(), (4, 0));
    let mut bytes = message_frame(&Message::subscribe(10, "t"));
    bytes.extend_from_slice(&message_frame(&query(10)));
    bytes.extend_from_slice(&message_frame(&query(2)));
    rig.send(&bytes);
    assert_eq!(rig.gateway.take().len(), 2);
    assert_eq!(rig.counts(), (6, 0));
    rig.read();

    // A subscribe the carrier refused itself has used its id too: here one
    // past the most subscriptions the connection may hold.
    let config = WireConfig {
        max_subscriptions: 1,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    let mut bytes = message_frame(&Message::subscribe(1, "t"));
    bytes.extend_from_slice(&message_frame(&Message::subscribe(2, "u")));
    rig.send(&bytes);
    rig.deliver(1, subscribed());
    rig.send(&message_frame(&Message::unsubscribe(1, "t")));
    rig.deliver(1, Reply::Unsubscribed);
    assert_eq!(rig.counts(), (0, 0));
    rig.read();
    rig.send(&message_frame(&Message::subscribe(2, "u")));
    assert_eq!(bad_messages(&rig.read()), vec![2]);
    rig.send(&message_frame(&Message::subscribe(3, "u")));
    assert_eq!(rig.gateway.take().len(), 3);
    assert_eq!(rig.counts(), (1, 1));
}

#[test]
fn a_subscription_that_ends_while_its_unsubscribe_waits_does_not_free_its_id_for_a_subscribe() {
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&Message::subscribe(1, "t")));
    rig.deliver(1, subscribed());
    rig.send(&message_frame(&Message::unsubscribe(1, "t")));
    assert_eq!(rig.gateway.take().len(), 2);
    assert_eq!(rig.counts(), (1, 1));
    // The client was too slow for the subscription. It is over, and the
    // answer to its unsubscribe is still to come.
    rig.deliver(
        1,
        Reply::Lagged {
            topic: Bytes::from_static(b"t"),
            position: position(2),
        },
    );
    assert_eq!(rig.counts(), (1, 0));
    rig.read();
    rig.send(&message_frame(&Message::subscribe(1, "t")));
    assert_eq!(bad_messages(&rig.read()), vec![1]);
    assert!(rig.gateway.take().is_empty());
    rig.deliver(1, Reply::Unsubscribed);
    assert_eq!(rig.counts(), (0, 0));
}

/// Lets time pass until the carrier is done or `until` has come. The
/// carrier is driven whenever it asks to be, as its owner drives it, and
/// the client makes its move every `every` nanoseconds.
fn drip(rig: &mut Rig, every: Nanos, until: Nanos, mut step: impl FnMut(&mut Rig)) {
    let mut next_move = rig.now + every;
    while !rig.carrier.is_done() && rig.now <= until {
        match rig.carrier.next_timeout() {
            Some(at) if at <= next_move => {
                rig.now = rig.now.max(at);
                rig.drive();
            }
            _ => {
                rig.now = next_move;
                step(rig);
                rig.drive();
                next_move += every;
            }
        }
    }
}

#[test]
fn a_client_that_takes_a_byte_of_its_output_just_inside_the_timeout_is_closed_all_the_same() {
    let grace = WireConfig::default().write_timeout;
    // The output is the answer to a request, and then the pushes of a
    // subscription.
    for pushes in [false, true] {
        let mut rig = Rig::open(WireConfig::default());
        rig.gateway.budget = Budget::new(1 << 20);
        let before = rig.gateway.budget.used();
        if pushes {
            rig.send(&message_frame(&Message::subscribe(1, "topic")));
            rig.deliver(1, subscribed());
            assert_eq!(rig.read().len(), 1);
            rig.client.set_window(64);
            rig.deliver(1, push(4000));
        } else {
            rig.send(&message_frame(&query(1)));
            rig.client.set_window(64);
            rig.deliver(1, answer(4000));
        }
        assert!(rig.gateway.budget.used() >= before + 3000);
        let start = rig.now;
        drip(&mut rig, grace - 1, start + 2 * grace, |rig| {
            assert_eq!(rig.client.read(S, &mut [0u8; 1]), Ok(Read::Data(1)));
        });
        assert!(
            rig.now <= start + 2 * grace,
            "pushes {pushes}: still open {} seconds after the output began to wait",
            (rig.now - start) / SECOND
        );
        assert!(rig.carrier.is_done(), "pushes {pushes}");
        assert_eq!(rig.gateway.budget.used(), before, "pushes {pushes}");
    }
}

/// A client with one request answered by `len` bytes, of which the
/// connection has taken `window` and no more.
fn owed_an_answer(config: WireConfig, len: usize, window: usize) -> Rig {
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&query(1)));
    rig.client.set_window(window);
    rig.deliver(1, answer(len));
    assert!(rig.carrier.pending_output() >= len - window);
    rig
}

#[test]
fn output_the_client_takes_buys_time_only_at_the_minimum_rate() {
    let mut rig = owed_an_answer(WireConfig::default(), 1000, 10);
    let deadline = rig.now + 30 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    // Five bytes are worth five 1024ths of a second, rounded up to a whole
    // nanosecond, and not another 30 seconds.
    rig.now += 20 * SECOND;
    assert_eq!(rig.client.read(S, &mut [0u8; 5]), Ok(Read::Data(5)));
    rig.drive();
    let deadline = deadline + 4_882_813;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    rig.now = deadline - 1;
    rig.drive();
    assert!(!rig.carrier.is_done());
    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("client is not reading"));
}

#[test]
fn a_client_that_takes_its_output_at_the_minimum_rate_is_never_closed_for_being_slow() {
    let config = WireConfig::default();
    let (grace, rate) = (config.write_timeout, config.min_rate as usize);
    // An answer that takes more than three times as long to leave as output
    // may stand still.
    let mut rig = owed_an_answer(config, 100_000, rate);
    let start = rig.now;
    let mut events = Vec::new();
    while events.is_empty() {
        let (more, bytes) = rig.read_counted();
        assert!(bytes > 0 && bytes <= rate, "{bytes}");
        events.extend(more);
        rig.now += SECOND;
        // The room the client made is reported to the carrier here.
        rig.drive();
        assert!(!rig.carrier.is_done());
    }
    assert!(rig.now - start > 3 * grace);
    assert_eq!(events, vec![reply_event(1, answer(100_000))]);
    // Nothing is owed any more, and only the idle clock runs.
    assert_eq!(rig.carrier.pending_output(), 0);
    assert!(rig.carrier.next_timeout() > Some(rig.now + grace));
}

#[test]
fn a_client_that_takes_a_large_backlog_at_the_minimum_rate_is_closed_within_twice_the_write_timeout()
 {
    // 3 MB could not drain within ten minutes at 1,024 bytes a second: the
    // client has to take it faster than that.
    let config = WireConfig::default();
    let (grace, rate) = (config.write_timeout, config.min_rate as usize);
    let mut rig = Rig::open(config);
    rig.gateway.budget = Budget::new(4 << 20);
    rig.send(&message_frame(&query(1)));
    rig.client.set_window(rate);
    rig.deliver(1, answer(3_000_000));
    assert!(rig.gateway.budget.used() >= 2_900_000);
    let start = rig.now;
    while !rig.carrier.is_done() {
        assert!(
            rig.now < start + 2 * grace,
            "still open {} seconds after the output began to wait",
            (rig.now - start) / SECOND
        );
        let (_, bytes) = rig.read_counted();
        assert!(bytes <= rate, "{bytes}");
        rig.now += SECOND;
        rig.drive();
    }
    assert_eq!(rig.closed(), abandoned("client is not reading"));
    assert_eq!(rig.gateway.budget.used(), 0);
}

#[test]
fn output_taken_once_the_time_is_up_buys_no_more_of_it() {
    let config = WireConfig::default();
    let grace = config.write_timeout;
    let mut rig = owed_an_answer(config, 50_000, 10);
    // Far more bytes than the time is worth, in the turn in which it ends.
    rig.now += grace;
    rig.client.set_window(40_000);
    assert_eq!(rig.client.read(S, &mut [0u8; 10]), Ok(Read::Data(10)));
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("client is not reading"));
}

#[test]
fn with_no_minimum_rate_any_byte_of_output_taken_starts_the_time_again() {
    let config = WireConfig {
        min_rate: 0,
        ..WireConfig::default()
    };
    let grace = config.write_timeout;
    let mut rig = owed_an_answer(config, 4000, 64);
    let start = rig.now;
    drip(&mut rig, grace - 1, start + 10 * grace, |rig| {
        assert_eq!(rig.client.read(S, &mut [0u8; 1]), Ok(Read::Data(1)));
    });
    assert!(!rig.carrier.is_done());
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + grace));
    // And is closed when it takes no more.
    rig.now += grace;
    rig.drive();
    assert!(rig.carrier.is_done());
    assert_eq!(rig.closed(), abandoned("client is not reading"));
}

/// A `STORE_BLOB` frame that carries `len` bytes under `request`.
fn blob_frame(request: RequestId, len: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame::put_store_blob(&mut bytes, request, b"", &vec![b'b'; len], usize::MAX).unwrap();
    bytes
}

#[test]
fn a_blob_of_16_mib_sent_at_the_minimum_rate_arrives_whole() {
    let config = WireConfig::default();
    let rate = config.min_rate as usize;
    let mut rig = Rig::open(config);
    rig.gateway.budget = Budget::new(64 << 20);
    let before = rig.gateway.budget.used();
    let bytes = blob_frame(1, 16 << 20);
    let start = rig.now;
    for piece in bytes.chunks(rate) {
        rig.now += SECOND;
        rig.send(piece);
        assert!(
            !rig.carrier.is_done(),
            "closed {} seconds into the blob: {:?}",
            (rig.now - start) / SECOND,
            rig.closed()
        );
    }
    // Four and a half hours.
    assert!(rig.now - start > 16_000 * SECOND);
    assert_eq!(rig.gateway.stored.len(), 1);
    assert_eq!(rig.gateway.stored[0].1.len(), 16 << 20);
    assert_eq!(rig.gateway.budget.used(), before);
}

#[test]
fn a_client_that_sends_a_byte_of_a_frame_just_inside_the_timeout_is_closed_all_the_same() {
    let config = WireConfig::default();
    let grace = config.idle_timeout;
    // Just inside the time a connection may be idle, and just inside the
    // time output may stand still.
    for every in [config.idle_timeout - 1, config.write_timeout - 1] {
        let mut rig = Rig::open(config.clone());
        rig.gateway.budget = Budget::new(1 << 20);
        let before = rig.gateway.budget.used();
        let bytes = blob_frame(1, 100_000);
        rig.send(&bytes[..1000]);
        assert!(rig.gateway.budget.used() >= before + 990);
        let start = rig.now;
        let mut sent = 1000;
        drip(&mut rig, every, start + 2 * grace, |rig| {
            rig.client.write_all(S, &bytes[sent..sent + 1]);
            sent += 1;
        });
        assert!(
            rig.now <= start + 2 * grace,
            "every {every}: still open {} seconds after the frame began to arrive",
            (rig.now - start) / SECOND
        );
        assert!(rig.carrier.is_done(), "every {every}");
        assert_eq!(rig.gateway.budget.used(), before, "every {every}");
        assert!(rig.gateway.stored.is_empty(), "every {every}");
    }
}

#[test]
fn a_frame_that_arrives_a_byte_at_a_time_while_a_request_is_unanswered_is_closed_all_the_same() {
    let config = WireConfig::default();
    let grace = config.idle_timeout;
    let mut rig = Rig::open(config);
    rig.gateway.budget = Budget::new(1 << 20);
    let before = rig.gateway.budget.used();
    // The client waits for an answer, so its connection is not idle.
    rig.send(&message_frame(&query(1)));
    let bytes = blob_frame(2, 100_000);
    rig.send(&bytes[..1000]);
    assert!(rig.gateway.budget.used() >= before + 990);
    let start = rig.now;
    let mut sent = 1000;
    drip(&mut rig, grace - 1, start + 2 * grace, |rig| {
        rig.client.write_all(S, &bytes[sent..sent + 1]);
        sent += 1;
    });
    assert!(
        rig.now <= start + 2 * grace,
        "still open {} seconds after the frame began to arrive",
        (rig.now - start) / SECOND
    );
    assert!(rig.carrier.is_done());
    assert_eq!(rig.gateway.budget.used(), before);
    assert!(rig.gateway.stored.is_empty());
}

#[test]
fn a_blob_sent_below_the_minimum_rate_is_closed_and_what_it_held_is_given_back() {
    let config = WireConfig::default();
    let grace = config.idle_timeout;
    // A little under half the rate, at which a frame has twice the time it
    // may stand still.
    let slow = config.min_rate as usize / 2 - 12;
    let mut rig = Rig::open(config);
    rig.gateway.budget = Budget::new(64 << 20);
    let before = rig.gateway.budget.used();
    let bytes = blob_frame(1, 16 << 20);
    rig.send(&bytes[..slow]);
    let start = rig.now;
    let mut sent = slow;
    drip(&mut rig, SECOND, start + 2 * grace, |rig| {
        rig.client.write_all(S, &bytes[sent..sent + slow]);
        sent += slow;
    });
    assert!(
        rig.now <= start + 2 * grace,
        "still open {} seconds after the blob began to arrive",
        (rig.now - start) / SECOND
    );
    // Not much sooner either: it was given what its bytes were worth.
    assert!(rig.now > start + grace * 19 / 10);
    assert!(timed_out(&mut rig, "minimum rate").is_empty());
    assert_eq!(rig.gateway.budget.used(), before);
    assert!(rig.gateway.stored.is_empty());
}

#[test]
fn a_frame_that_has_begun_has_a_time_of_its_own_in_place_of_the_idle_clock() {
    let mut rig = Rig::open(WireConfig::default());
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 60 * SECOND));
    let frame = message_frame(&command(1));

    // The first bytes of a frame stop the idle clock, and the frame may
    // stand still for as long as the connection may be idle.
    rig.now += 30 * SECOND;
    rig.send(&frame[..3]);
    let deadline = rig.now + 60 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    // What comes of it buys time only at the minimum rate: ten bytes are
    // worth ten 1024ths of a second, rounded up to a whole nanosecond.
    rig.now += 59 * SECOND;
    rig.send(&frame[3..13]);
    let deadline = deadline + 9_765_625;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));

    rig.now = deadline - 1;
    rig.drive();
    assert!(!rig.carrier.is_done());
    rig.now = deadline;
    rig.drive();
    assert!(rig.carrier.is_done());
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::ShuttingDown);
    assert!(before.is_empty(), "{before:?}");
    assert_eq!(
        detail,
        "a frame arrived more slowly than the minimum rate of 1024 bytes a second"
    );
    assert!(rig.gateway.messages.is_empty());
}

#[test]
fn each_frame_starts_with_a_time_of_its_own_and_the_idle_clock_starts_afresh_after_it() {
    let mut rig = Rig::open(WireConfig::default());
    let ping = ping_frame(b"still here");
    rig.now += 10 * SECOND;
    rig.send(&ping[..4]);
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 60 * SECOND));

    // A frame that ends in the turn in which its time does is taken, and
    // the connection may be idle again from then.
    rig.now += 60 * SECOND;
    rig.send(&ping[4..]);
    assert!(!rig.carrier.is_done());
    assert_eq!(rig.read(), vec![pong(b"still here")]);
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 60 * SECOND));

    // The next frame is not held to what is left of the first one's time.
    rig.now += 59 * SECOND;
    rig.send(&ping[..4]);
    assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 60 * SECOND));
    rig.now += 59 * SECOND;
    rig.send(&ping[4..]);
    assert_eq!(rig.read(), vec![pong(b"still here")]);
    assert!(!rig.carrier.is_done());
}

#[test]
fn bytes_of_a_frame_that_come_once_the_time_is_up_buy_no_more_of_it() {
    let config = WireConfig::default();
    let grace = config.idle_timeout;
    let mut rig = Rig::open(config);
    let bytes = blob_frame(1, 100_000);
    rig.send(&bytes[..100]);
    // Far more bytes than the time is worth, in the turn in which it ends,
    // and still not the whole frame.
    rig.now += grace;
    rig.send(&bytes[100..40_000]);
    assert!(rig.carrier.is_done());
    assert!(timed_out(&mut rig, "minimum rate").is_empty());
    assert!(rig.gateway.stored.is_empty());
}

#[test]
fn a_frame_is_not_held_to_the_rate_while_the_carrier_does_not_read() {
    // Whether the client sends more of its frame while the carrier does
    // not read.
    for more in [false, true] {
        let config = WireConfig {
            max_pending_output: 2000,
            ..WireConfig::default()
        };
        let (idle, rate) = (config.idle_timeout, config.min_rate as usize);
        let mut rig = Rig::open(config);
        rig.send(&message_frame(&query(1)));
        let bytes = blob_frame(2, 10_000);
        rig.send(&bytes[..1000]);
        assert_eq!(rig.carrier.next_timeout(), Some(rig.now + idle));

        // More waits for the client than may, so the carrier reads no
        // further, and only the output has a deadline.
        rig.now += 10 * SECOND;
        rig.client.set_window(rate);
        rig.deliver(1, answer(100_000));
        assert_eq!(rig.carrier.next_timeout(), Some(rig.now + 30 * SECOND));
        if more {
            rig.client.write_all(S, &bytes[1000..2000]);
        }

        // The client takes its answer at the minimum rate, for longer than
        // a frame may stand still.
        let start = rig.now;
        let mut reading_again = None;
        let mut events = Vec::new();
        while events.is_empty() {
            let (answered, _) = rig.read_counted();
            events.extend(answered);
            rig.now += SECOND;
            rig.drive();
            assert!(!rig.carrier.is_done(), "more {more}: {:?}", rig.closed());
            if reading_again.is_none() && rig.carrier.pending_output() < 2000 {
                reading_again = Some(rig.now);
            }
        }
        assert!(rig.now - start > idle, "more {more}");
        assert_eq!(events, vec![reply_event(1, answer(100_000))]);

        // The frame has a time of its own from when the carrier read again,
        // whether or not anything came of it then.
        let deadline = reading_again.unwrap() + idle;
        assert!(deadline > rig.now);
        assert_eq!(rig.carrier.next_timeout(), Some(deadline), "more {more}");
        rig.client.set_window(64 * 1024);
        if more {
            rig.send(&bytes[2000..]);
            assert_eq!(rig.gateway.stored.len(), 1, "more {more}");
            assert_eq!(rig.gateway.stored[0].1.len(), 10_000);
        } else {
            rig.now = deadline;
            rig.drive();
            assert!(timed_out(&mut rig, "minimum rate").is_empty());
        }
    }
}

#[test]
fn with_no_minimum_rate_a_frame_has_no_time_of_its_own() {
    let config = WireConfig {
        min_rate: 0,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    // With a request unanswered the connection is not idle, and nothing
    // else bounds a frame.
    rig.send(&message_frame(&query(1)));
    let bytes = blob_frame(2, 10_000);
    rig.send(&bytes[..1000]);
    assert_eq!(rig.carrier.next_timeout(), None);
    rig.now += 3600 * SECOND;
    rig.drive();
    assert!(!rig.carrier.is_done());

    // Once the answer has left, the frame has to end before the connection
    // has been idle for too long, and its bytes do not move that.
    rig.deliver(1, answer(10));
    let deadline = rig.now + 60 * SECOND;
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));
    rig.now += 59 * SECOND;
    rig.send(&bytes[1000..2000]);
    assert_eq!(rig.carrier.next_timeout(), Some(deadline));
    rig.now = deadline;
    rig.drive();
    assert_eq!(
        timed_out(&mut rig, "idle"),
        vec![reply_event(1, answer(10))]
    );
}

/// A frame of type `kind` with `body`, written by hand.
fn raw_frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = header(body.len() as u32 + 1, kind);
    bytes.extend_from_slice(body);
    bytes
}

/// The code of the refusal that answers `request` among `events`.
fn refusal_code(events: &[ClientEvent], request: RequestId) -> Option<RefusalCode> {
    events.iter().find_map(|event| match event {
        ClientEvent::Outbound(Outbound {
            request: r,
            reply: Reply::Refused(refusal),
            ..
        }) if *r == request => Some(refusal.code),
        _ => None,
    })
}

#[test]
fn a_frame_of_the_class_a_receiver_may_skip_keeps_the_connection() {
    for kind in [0x80, 0x9c, 0xff] {
        let mut rig = Rig::open(WireConfig::default());
        let mut bytes = message_frame(&command(1));
        bytes.extend_from_slice(&raw_frame(kind, b"what a later version says"));
        bytes.extend_from_slice(&raw_frame(kind, b""));
        bytes.extend_from_slice(&message_frame(&command(2)));
        rig.send(&bytes);
        assert_eq!(rig.gateway.messages, vec![command(1), command(2)], "{kind}");
        assert!(rig.read().is_empty(), "{kind}");
        assert!(rig.carrier.is_open(), "{kind}");
    }
}

#[test]
fn a_message_of_a_kind_the_server_does_not_know_is_refused_alone() {
    let mut rig = Rig::open(WireConfig::default());
    let mut bytes = Vec::new();
    // Kind 9, no flags, request 7, then whatever that kind would carry.
    bytes.extend_from_slice(&raw_frame(frame::MESSAGE, &[9, 0, 7, 1, 2, 3]));
    // A command with a flag that must be understood and is not.
    bytes.extend_from_slice(&raw_frame(frame::MESSAGE, &[1, 0x08, 8, 0, 0, 0, 0]));
    bytes.extend_from_slice(&message_frame(&command(9)));
    rig.send(&bytes);
    let events = rig.read();
    assert_eq!(refusal_code(&events, 7), Some(RefusalCode::BadMessage));
    assert_eq!(refusal_code(&events, 8), Some(RefusalCode::BadMessage));
    assert_eq!(rig.gateway.messages, vec![command(9)]);
    assert!(rig.carrier.is_open());
}

#[test]
fn a_flag_a_receiver_may_skip_is_ignored_with_what_it_brings() {
    let mut rig = Rig::open(WireConfig::default());
    let mut body = Vec::new();
    zr_gateway::codec::encode_message(&command(1), &mut body);
    body[1] |= 0x10;
    body.extend_from_slice(b"a field of a later version");
    rig.send(&raw_frame(frame::MESSAGE, &body));
    assert_eq!(rig.gateway.messages, vec![command(1)]);
    assert!(rig.carrier.is_open());
}

#[test]
fn a_message_of_an_unknown_kind_in_a_batch_is_refused_and_the_rest_taken() {
    let mut rig = Rig::open(WireConfig::default());
    let mut first = Vec::new();
    zr_gateway::codec::encode_message(&command(1), &mut first);
    let unknown = [9u8, 0, 2, 5, 5];
    let mut third = Vec::new();
    zr_gateway::codec::encode_message(&command(3), &mut third);
    let mut body = vec![3, 0, 0, 0];
    for entry in [&first[..], &unknown[..], &third[..]] {
        body.push(entry.len() as u8);
        body.extend_from_slice(entry);
    }
    rig.send(&raw_frame(frame::MESSAGE_BATCH, &body));
    assert_eq!(rig.gateway.messages, vec![command(1), command(3)]);
    let events = rig.read();
    assert_eq!(refusal_code(&events, 2), Some(RefusalCode::BadMessage));
    assert!(rig.carrier.is_open());
}

#[test]
fn a_message_one_byte_over_the_frame_limit_is_refused_and_the_others_are_answered() {
    let config = WireConfig {
        max_frame: 2000,
        max_blob_frame: 5000,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&query(1)));
    let mut message = Message::command(2, "n", "k", Vec::new());
    let overhead = message_frame(&message).len() - 4;
    message.payload = Bytes::from(vec![2u8; 2000 - overhead]);
    let too_large = message_frame(&message);
    assert_eq!(too_large.len() - 4, 2001);
    let mut bytes = too_large;
    frame::put_store_blob(&mut bytes, 3, b"", &[1u8; 5000 - 10], usize::MAX).unwrap();
    bytes.extend_from_slice(&message_frame(&command(4)));
    // In pieces, as a large frame arrives.
    for piece in bytes.chunks(700) {
        rig.send(piece);
    }
    rig.deliver(1, answer(3));
    let events = rig.read();
    assert_eq!(refusal_code(&events, 2), Some(RefusalCode::TooLarge));
    assert_eq!(refusal_code(&events, 3), Some(RefusalCode::TooLarge));
    assert!(events.contains(&reply_event(1, answer(3))));
    assert_eq!(rig.gateway.messages, vec![query(1), command(4)]);
    assert!(rig.gateway.stored.is_empty());
    assert!(rig.carrier.is_open());
}

/// The limits of the tests of blobs to store that are too large.
fn blob_limits() -> WireConfig {
    WireConfig {
        max_frame: 2000,
        max_blob_frame: 5000,
        ..WireConfig::default()
    }
}

/// The goodbye's detail for a `STORE_BLOB` of `len` over the limit of 5000.
fn blob_over(len: usize) -> String {
    format!(
        "frame of type {} has length {len}, over the limit of 5000",
        frame::STORE_BLOB
    )
}

#[test]
fn a_first_blob_to_store_up_to_twice_its_limit_is_refused_alone_and_the_connection_stays() {
    let mut rig = Rig::open(blob_limits());
    // Exactly twice the limit, then a command.
    let mut bytes = blob_frame(1, 10_000 - 11);
    assert_eq!(bytes.len() - 4, 10_000);
    bytes.extend_from_slice(&message_frame(&command(2)));
    for piece in bytes.chunks(700) {
        rig.send(piece);
    }
    let events = rig.read();
    assert_eq!(refusal_code(&events, 1), Some(RefusalCode::TooLarge));
    assert_eq!(rig.gateway.messages, vec![command(2)]);
    assert!(rig.gateway.stored.is_empty());
    assert!(rig.carrier.is_open());
    // A message too large is not a blob: it is still refused alone.
    let mut message = Message::command(3, "n", "k", Vec::new());
    let overhead = message_frame(&message).len() - 4;
    message.payload = Bytes::from(vec![3u8; 2000 - overhead]);
    rig.send(&message_frame(&message));
    assert_eq!(refusal_code(&rig.read(), 3), Some(RefusalCode::TooLarge));
    assert!(rig.carrier.is_open());
}

#[test]
fn a_blob_to_store_of_more_than_twice_its_limit_ends_the_connection_at_its_header() {
    let mut rig = Rig::open(blob_limits());
    rig.send(&header(10_001, frame::STORE_BLOB));
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
    assert!(before.is_empty(), "{before:?}");
    assert_eq!(detail, blob_over(10_001));
}

#[test]
fn a_second_blob_to_store_over_its_limit_ends_the_connection_at_its_header() {
    let mut rig = Rig::open(blob_limits());
    // One byte over, refused alone; a command; then the header of a second
    // one byte over.
    let mut bytes = blob_frame(1, 5001 - 11);
    assert_eq!(bytes.len() - 4, 5001);
    bytes.extend_from_slice(&message_frame(&command(2)));
    bytes.extend_from_slice(&header(5001, frame::STORE_BLOB));
    rig.send(&bytes);
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
    assert_eq!(refusal_code(&before, 1), Some(RefusalCode::TooLarge));
    assert_eq!(detail, blob_over(5001));
    assert_eq!(rig.gateway.messages, vec![command(2)]);
}

#[test]
fn the_largest_requests_the_default_gateway_limits_allow_fit_the_default_frames() {
    let gateway = Limits::default();
    let mut message = Message::command(
        u64::MAX,
        "n".repeat(gateway.max_name),
        vec![b'k'; gateway.max_key],
        vec![b'p'; gateway.max_payload],
    )
    .with_idem(IdemKey(u128::MAX))
    .with_credential(vec![b'c'; gateway.max_credential]);
    message.after = Some(zr_gateway::After::Position(position(u64::MAX)));
    let config = WireConfig::default();
    assert!(
        message_frame(&message).len() - 4 <= config.max_frame,
        "a message of {} bytes and a frame limit of {}",
        message_frame(&message).len() - 4,
        config.max_frame
    );
    let mut blob = Vec::new();
    let credential = vec![b'c'; gateway.max_credential.min(frame::MAX_BLOB_CREDENTIAL)];
    frame::put_store_blob(
        &mut blob,
        u64::MAX,
        &credential,
        &vec![0u8; gateway.max_blob],
        usize::MAX,
    )
    .unwrap();
    assert!(blob.len() - 4 <= config.max_blob_frame);
}

#[test]
fn a_hello_from_the_client_is_answered_with_the_servers_hello() {
    let mut rig = Rig::open(WireConfig::default());
    // The hello: its mark, version 2, the two capabilities and the largest
    // frame the client takes.
    let mut hello = b"ZRHI".to_vec();
    hello.push(2);
    hello.extend_from_slice(&3u32.to_le_bytes());
    hello.extend_from_slice(&(1u32 << 20).to_le_bytes());
    rig.send(&ping_frame(&hello));
    let (bytes, _) = rig.client.read_available(S).unwrap();
    assert!(bytes.len() > HEADER_LEN + 5, "{bytes:?}");
    assert_eq!(bytes[4], 8, "the server's hello comes first: {bytes:?}");
    assert_eq!(bytes[5], 2, "and names version 2");
}

/// The ping that carries a client's hello of `version`, naming
/// `capabilities`.
fn hello_ping(version: u8, capabilities: u32) -> Vec<u8> {
    let hello = ClientHello {
        version,
        capabilities,
        max_frame: 1 << 20,
    };
    ping_frame(&hello.encode())
}

/// The server's hello, which has to be all it has sent.
fn server_hello(rig: &mut Rig) -> ServerHello {
    let (bytes, _) = rig.client.read_available(S).unwrap();
    let mut input = &bytes[..];
    let got = rig
        .decoder
        .decode(&mut input)
        .unwrap()
        .expect("a whole frame");
    assert_eq!(got.kind, frame::HELLO);
    assert!(input.is_empty(), "more than the hello: {bytes:?}");
    ServerHello::parse(&got.body).unwrap()
}

#[test]
fn the_server_speaks_the_lower_of_its_version_and_the_clients_and_says_its_limits() {
    let config = WireConfig::default();
    let limits = config.limits();
    let n = |v: usize| Some(v as u64);
    for (client, spoken) in [(1, 1), (2, 2), (3, VERSION), (255, VERSION)] {
        let mut rig = Rig::open(config.clone());
        assert_eq!(rig.carrier.version(), 1, "before the hello");
        rig.send(&hello_ping(client, u32::MAX));
        assert_eq!(
            rig.carrier.version(),
            spoken,
            "a client of version {client}"
        );
        assert_eq!(
            server_hello(&mut rig),
            ServerHello {
                version: VERSION,
                capabilities: frame::CAP_BATCHES
                    | frame::CAP_NOT_LEADER
                    | frame::CAP_PROMISE
                    | frame::CAP_MARKS
                    | frame::CAP_WITHHELD
                    | frame::CAP_MOVED
                    | frame::CAP_REPLY_ERASED,
                max_frame: n(limits.max_frame),
                max_blob_frame: n(limits.max_blob_frame),
                max_batch_frame: n(limits.max_batch_frame),
                max_batch: n(limits.max_batch),
                max_in_flight: n(config.max_in_flight),
                max_subscriptions: n(config.max_subscriptions),
                partitions: None,
                routing: None,
                idle_timeout_ms: Some(60_000),
                partition_rule: None,
                cluster_id: None,
            }
        );
    }
    // Without a hello, the connection speaks version 1.
    let mut rig = Rig::open(config);
    rig.send(&message_frame(&command(1)));
    assert_eq!(rig.carrier.version(), 1);
}

#[test]
fn the_hello_tells_the_partitions_and_the_placement_where_they_are_given() {
    let config = WireConfig {
        idle_timeout: 1_500 * 1_000_000,
        ..WireConfig::default()
    };
    let key = *b"a routing key 16";
    for (partitions, placement) in [
        (None, None),
        (Some(8), None),
        (Some(8), Some(RoutingHash::SipHash13(key))),
        (Some(1), Some(RoutingHash::Hash64)),
    ] {
        let mut rig = Rig::new(config.clone());
        let mut carrier = WireCarrier::new(config.clone());
        if let Some(partitions) = partitions {
            carrier = carrier.with_partitions(partitions);
        }
        if let Some(placement) = placement {
            carrier = carrier.with_routing_hash(placement);
        }
        rig.carrier = carrier;
        rig.send(&PREFACE);
        rig.send(&hello_ping(VERSION, 0));
        let hello = server_hello(&mut rig);
        assert_eq!(
            (
                hello.partitions,
                hello.routing,
                hello.idle_timeout_ms,
                hello.partition_rule,
                hello.cluster_id,
            ),
            (
                partitions.map(u64::from),
                placement,
                Some(1_500),
                None,
                None
            ),
        );
    }

    let mut rig = Rig::new(config.clone());
    rig.carrier = WireCarrier::new(config.clone()).with_cluster_id(0x7788_99aa_bbcc_ddee);
    rig.send(&PREFACE);
    rig.send(&hello_ping(VERSION, 0));
    assert_eq!(
        server_hello(&mut rig).cluster_id,
        Some(0x7788_99aa_bbcc_ddee)
    );

    let mut rig_zero = Rig::new(config.clone());
    rig_zero.carrier = WireCarrier::new(config.clone()).with_cluster_id(0);
    rig_zero.send(&PREFACE);
    rig_zero.send(&hello_ping(VERSION, 0));
    assert_eq!(server_hello(&mut rig_zero).cluster_id, None);

    let rule = zr_core::PartitionRule::prefix(0x1F, 2).unwrap();
    assert!(
        WireCarrier::new(config.clone())
            .with_partition_rule(zr_core::PartitionRule::Prefix {
                separator: 0x1F,
                fields: 0,
            })
            .is_err()
    );
    let mut rig = Rig::new(config.clone());
    rig.carrier = WireCarrier::new(config)
        .with_partitions(8)
        .with_routing_hash(RoutingHash::SipHash13(key))
        .with_partition_rule(rule)
        .unwrap();
    rig.send(&PREFACE);
    rig.send(&hello_ping(VERSION, 0));
    let hello = server_hello(&mut rig);
    assert_eq!(hello.partition_rule, Some(rule));
    assert_eq!(hello.effective_partition_rule(), rule);
}

#[test]
fn a_hello_is_the_first_frame_or_it_is_an_ordinary_ping() {
    let body = ClientHello {
        version: VERSION,
        capabilities: frame::CAP_BATCHES,
        max_frame: 1 << 20,
    }
    .encode();
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&command(1)));
    rig.send(&ping_frame(&body));
    assert_eq!(
        rig.read(),
        vec![ClientEvent::Pong(Bytes::copy_from_slice(&body))]
    );
    assert_eq!(rig.carrier.version(), 1);

    // A first ping that is not a hello is answered as any ping is.
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&ping_frame(b"hi"));
    rig.send(&ping_frame(&body));
    assert_eq!(
        rig.read(),
        vec![
            pong(b"hi"),
            ClientEvent::Pong(Bytes::copy_from_slice(&body))
        ]
    );
    assert_eq!(rig.carrier.version(), 1);
}

#[test]
fn replies_are_gathered_for_a_client_whose_hello_names_batches_and_for_no_other() {
    for (capabilities, gathered) in [(frame::CAP_BATCHES, true), (frame::CAP_NOT_LEADER, false)] {
        let mut rig = Rig::open(WireConfig::default());
        rig.send(&hello_ping(VERSION, capabilities));
        server_hello(&mut rig);
        // Before it sends a batch of its own.
        rig.send(&message_frame(&query(1)));
        rig.send(&message_frame(&query(2)));
        rig.deliver(1, answer(5));
        rig.deliver(2, answer(6));
        rig.drive();
        // And after.
        rig.send(&batch_frame(b"", &[query(3), query(4)]));
        rig.deliver(3, answer(7));
        rig.deliver(4, answer(8));
        rig.drive();
        let replies: Vec<ClientEvent> = (1..=4)
            .map(|r| reply_event(r, answer(4 + r as usize)))
            .collect();
        assert_eq!(rig.read(), replies);
        let expected = match gathered {
            true => vec![frame::OUTBOUND_BATCH; 2],
            false => vec![frame::OUTBOUND; 4],
        };
        assert_eq!(rig.kinds, expected, "capabilities {capabilities}");
    }
}

#[test]
fn not_leader_goes_to_a_client_whose_hello_names_it_and_to_no_other() {
    let not_leader = Refusal::not_leader(Some(2), "this replica is a backup");
    let stopped = Refusal::new(RefusalCode::Stopped, not_leader.to_string());
    for (capabilities, got) in [
        (frame::CAP_NOT_LEADER, not_leader.clone()),
        (frame::CAP_BATCHES, stopped),
        (
            0,
            Refusal::new(RefusalCode::Stopped, not_leader.to_string()),
        ),
    ] {
        let mut rig = Rig::open(WireConfig::default());
        rig.send(&hello_ping(VERSION, capabilities));
        server_hello(&mut rig);
        rig.send(&message_frame(&command(1)));
        rig.deliver(1, Reply::Refused(not_leader.clone()));
        rig.drive();
        assert_eq!(rig.read(), vec![reply_event(1, Reply::Refused(got))]);
    }
}

/// A connection to a server set to name `server`, whose client says hello
/// naming `capabilities` and taking frames of up to 4096 bytes.
fn taking_4096(server: u32, capabilities: u32) -> Rig {
    let mut rig = Rig::open(WireConfig {
        capabilities: server,
        ..WireConfig::default()
    });
    let hello = ClientHello {
        version: VERSION,
        capabilities,
        max_frame: 4096,
    };
    rig.send(&ping_frame(&hello.encode()));
    server_hello(&mut rig);
    rig
}

/// The reply to a command carried out, of `len` bytes, at position 7.
fn accepted(len: usize) -> Reply {
    Reply::Accepted {
        position: position(7),
        body: Bytes::from(vec![b'r'; len]),
    }
}

#[test]
fn a_reply_to_a_command_carried_out_that_does_not_fit_is_withheld_to_a_client_that_reads_it() {
    let mut rig = taking_4096(WireConfig::default().capabilities, frame::CAP_WITHHELD);
    for request in 1..=3 {
        rig.send(&message_frame(&command(request)));
    }
    // The reply; the same reply again, as the server answers the command
    // sent again with its key; and a reply that fits, which goes as it is.
    rig.deliver(1, accepted(5000));
    rig.deliver(2, accepted(5000));
    rig.deliver(3, accepted(100));
    let withheld = Reply::Withheld {
        position: position(7),
        len: 5000,
    };
    assert_eq!(
        rig.read(),
        vec![
            reply_event(1, withheld.clone()),
            reply_event(2, withheld),
            reply_event(3, accepted(100)),
        ]
    );
    // It is not a reply withheld for want of the promise capability.
    assert_eq!(rig.carrier.withheld(), 0);
    assert_eq!(rig.counts(), (0, 0));
    assert!(rig.carrier.is_open());
}

#[test]
fn a_reply_to_a_command_carried_out_that_does_not_fit_is_refused_as_internal_where_withheld_is_not_read()
 {
    // A client that does not name it, and a server that does not.
    let without = frame::CAP_BATCHES | frame::CAP_NOT_LEADER;
    for mut rig in [
        taking_4096(WireConfig::default().capabilities, frame::CAP_NOT_LEADER),
        taking_4096(without, frame::CAP_NOT_LEADER | frame::CAP_WITHHELD),
    ] {
        rig.send(&message_frame(&command(1)));
        rig.deliver(1, accepted(5000));
        let events = rig.read();
        assert_eq!(
            refusal_code(&events, 1),
            Some(RefusalCode::Internal),
            "{events:?}"
        );
        assert!(rig.carrier.is_open());
    }
    // A client of version 1, which says no hello.
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&command(1)));
    rig.deliver(1, accepted(frame::LEGACY_MAX_OUTBOUND));
    let events = rig.read_all();
    assert_eq!(refusal_code(&events, 1), Some(RefusalCode::Internal));
}

#[test]
fn a_withheld_reply_goes_to_a_client_that_does_not_read_it_as_internal() {
    let mut rig = taking_4096(WireConfig::default().capabilities, frame::CAP_NOT_LEADER);
    rig.send(&message_frame(&command(1)));
    rig.deliver(
        1,
        Reply::Withheld {
            position: position(7),
            len: 5000,
        },
    );
    let events = rig.read();
    assert_eq!(
        refusal_code(&events, 1),
        Some(RefusalCode::Internal),
        "{events:?}"
    );
}

#[test]
fn a_withheld_reply_is_wrapped_with_where_its_partition_stood_where_promises_are_read() {
    let server = WireConfig::default().capabilities | frame::CAP_PROMISE;
    let mut rig = taking_4096(server, frame::CAP_PROMISE | frame::CAP_WITHHELD);
    rig.send(&message_frame(&command(1)));
    let promised = Promised {
        incarnation: 2,
        durable_through: Lsn(5),
    };
    let out = Outbound {
        request: 1,
        reply: accepted(5000),
        promised: Some(promised),
    };
    rig.carrier
        .deliver(&mut rig.server, &mut rig.gateway, out, rig.now);
    assert_eq!(
        rig.read(),
        vec![ClientEvent::Outbound(Outbound {
            request: 1,
            reply: Reply::Withheld {
                position: position(7),
                len: 5000,
            },
            promised: Some(promised),
        })]
    );
}

#[test]
fn an_erased_reply_goes_to_a_client_that_reads_it_and_wraps_with_promises() {
    let mut rig = taking_4096(WireConfig::default().capabilities, frame::CAP_REPLY_ERASED);
    rig.send(&message_frame(&command(1)));
    let erased = Reply::ReplyErased {
        position: position(9),
    };
    rig.deliver(1, erased.clone());
    assert_eq!(rig.read(), vec![reply_event(1, erased.clone())]);
    assert_eq!(rig.carrier.withheld(), 0);
    assert_eq!(rig.counts(), (0, 0));
    assert!(rig.carrier.is_open());

    let server = WireConfig::default().capabilities | frame::CAP_PROMISE;
    let mut rig = taking_4096(server, frame::CAP_PROMISE | frame::CAP_REPLY_ERASED);
    rig.send(&message_frame(&command(1)));
    let promised = Promised {
        incarnation: 3,
        durable_through: Lsn(9),
    };
    let out = Outbound {
        request: 1,
        reply: erased.clone(),
        promised: Some(promised),
    };
    rig.carrier
        .deliver(&mut rig.server, &mut rig.gateway, out, rig.now);
    assert_eq!(
        rig.read(),
        vec![ClientEvent::Outbound(Outbound {
            request: 1,
            reply: erased,
            promised: Some(promised),
        })]
    );
}

#[test]
fn an_erased_reply_goes_to_a_client_that_does_not_read_it_as_internal() {
    let without = frame::CAP_BATCHES | frame::CAP_NOT_LEADER;
    for mut rig in [
        taking_4096(WireConfig::default().capabilities, frame::CAP_NOT_LEADER),
        taking_4096(without, frame::CAP_NOT_LEADER | frame::CAP_REPLY_ERASED),
    ] {
        rig.send(&message_frame(&command(1)));
        rig.deliver(
            1,
            Reply::ReplyErased {
                position: position(9),
            },
        );
        let events = rig.read();
        assert_eq!(
            refusal_code(&events, 1),
            Some(RefusalCode::Internal),
            "{events:?}"
        );
        assert_eq!(rig.carrier.withheld(), 1);
        assert!(rig.carrier.is_open());
    }
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&command(1)));
    rig.deliver(
        1,
        Reply::ReplyErased {
            position: position(9),
        },
    );
    let events = rig.read_all();
    assert_eq!(refusal_code(&events, 1), Some(RefusalCode::Internal));
    assert_eq!(rig.carrier.withheld(), 1);
}

#[test]
fn a_reply_is_held_to_the_largest_frame_the_client_takes() {
    // As its hello says.
    let mut rig = Rig::open(WireConfig::default());
    let hello = ClientHello {
        version: VERSION,
        capabilities: 0,
        max_frame: 4096,
    };
    rig.send(&ping_frame(&hello.encode()));
    server_hello(&mut rig);
    rig.send(&message_frame(&query(1)));
    rig.send(&message_frame(&query(2)));
    rig.deliver(1, answer(4096));
    rig.deliver(2, answer(3000));
    let events = rig.read();
    assert_eq!(refusal_code(&events, 1), Some(RefusalCode::TooLarge));
    assert!(events.contains(&reply_event(2, answer(3000))), "{events:?}");
    assert!(rig.largest <= 4096);

    // Without a hello, it is the largest frame of version 1.
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&message_frame(&query(1)));
    rig.send(&message_frame(&query(2)));
    rig.deliver(1, answer(frame::LEGACY_MAX_OUTBOUND));
    rig.deliver(2, answer(frame::LEGACY_MAX_OUTBOUND - 100));
    let events = rig.read_all();
    assert_eq!(refusal_code(&events, 1), Some(RefusalCode::TooLarge));
    assert!(
        events.contains(&reply_event(2, answer(frame::LEGACY_MAX_OUTBOUND - 100))),
        "the second reply"
    );
    assert!(rig.largest <= frame::LEGACY_MAX_OUTBOUND);
}

#[test]
fn a_command_that_was_carried_out_is_not_said_to_be_too_large_when_its_reply_does_not_fit() {
    let mut rig = Rig::open(WireConfig::default());
    let hello = ClientHello {
        version: VERSION,
        capabilities: 0,
        max_frame: 4096,
    };
    rig.send(&ping_frame(&hello.encode()));
    server_hello(&mut rig);
    rig.send(&message_frame(&command(1)));
    rig.send(&message_frame(&command(2)));
    rig.send(&message_frame(&command(3)));
    // The first was carried out: a refusal that says nothing was done would
    // have the caller do it again.
    rig.deliver(
        1,
        Reply::Accepted {
            position: position(1),
            body: Bytes::from(vec![7u8; 8192]),
        },
    );
    // The second was not: nothing was done, so it is too large as before.
    rig.deliver(
        2,
        Reply::Rejected {
            body: Bytes::from(vec![7u8; 8192]),
        },
    );
    rig.deliver(
        3,
        Reply::Accepted {
            position: position(2),
            body: Bytes::from_static(b"small"),
        },
    );
    let events = rig.read();
    let refusal = events
        .iter()
        .find_map(|event| match event {
            ClientEvent::Outbound(Outbound {
                request: 1,
                reply: Reply::Refused(refusal),
                ..
            }) => Some(refusal.clone()),
            _ => None,
        })
        .expect("a refusal for the first");
    assert_eq!(refusal.code, RefusalCode::Internal, "{refusal:?}");
    assert!(refusal.detail.contains("carried out"), "{refusal:?}");
    assert_eq!(refusal_code(&events, 2), Some(RefusalCode::TooLarge));
    assert!(
        events.contains(&reply_event(
            3,
            Reply::Accepted {
                position: position(2),
                body: Bytes::from_static(b"small"),
            }
        )),
        "{events:?}"
    );
    assert!(rig.largest <= 4096);
}

#[test]
fn a_message_up_to_four_times_its_limit_is_refused_alone_and_a_larger_one_ends_the_connection() {
    let config = WireConfig {
        max_frame: 2000,
        ..WireConfig::default()
    };
    let mut message = Message::command(5, "n", "k", Vec::new());
    let overhead = message_frame(&message).len() - 4;
    // A payload of 128 bytes or more takes one more byte for its length.
    message.payload = Bytes::from(vec![1u8; 4 * 2000 - overhead - 1]);
    let largest_refused = message_frame(&message);
    assert_eq!(largest_refused.len() - 4, 4 * 2000);
    let mut rig = Rig::open(config.clone());
    let mut bytes = largest_refused;
    bytes.extend_from_slice(&message_frame(&command(6)));
    rig.send(&bytes);
    let events = rig.read();
    assert_eq!(refusal_code(&events, 5), Some(RefusalCode::TooLarge));
    assert_eq!(rig.gateway.messages, vec![command(6)]);
    assert!(rig.carrier.is_open());

    message.payload = Bytes::from(vec![1u8; 4 * 2000 - overhead]);
    let mut rig = Rig::open(config.clone());
    rig.send(&message_frame(&message));
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
    assert!(before.is_empty());
    assert!(detail.contains("over the limit of 2000"), "{detail}");

    // One whose request id cannot be read ends it too.
    let mut rig = Rig::open(config);
    rig.send(&raw_frame(
        frame::MESSAGE,
        &[vec![1, 0], vec![0xff; 2100]].concat(),
    ));
    let (before, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
    assert!(before.is_empty());
    assert!(detail.contains("over the limit of 2000"), "{detail}");
}

/// The frame types each side knows.
const TO_SERVER: [u8; 6] = [
    frame::MESSAGE,
    frame::STORE_BLOB,
    frame::LOAD_BLOB,
    frame::PING,
    frame::MESSAGE_BATCH,
    frame::ATTACH,
];
const TO_CLIENT: [u8; 6] = [
    frame::OUTBOUND,
    frame::PONG,
    frame::GOAWAY,
    frame::OUTBOUND_BATCH,
    frame::HELLO,
    frame::ATTACHED,
];

type Decoded = (Vec<Frame>, Option<FrameError>);

/// Decodes `bytes` in pieces of `piece` bytes, one after another, and
/// checks that each piece is taken whole.
fn decode_in_pieces(
    direction: Direction,
    limits: FrameLimits,
    bytes: &[u8],
    piece: usize,
) -> Decoded {
    let mut decoder = FrameDecoder::new(direction, limits);
    let mut frames = Vec::new();
    for chunk in bytes.chunks(piece) {
        let mut rest = chunk;
        loop {
            match decoder.decode(&mut rest) {
                Ok(Some(frame)) => frames.push(frame),
                Ok(None) => break,
                Err(error) => return (frames, Some(error)),
            }
        }
        assert!(rest.is_empty(), "the decoder asks for more with bytes left");
    }
    (frames, None)
}

#[test]
fn a_frame_type_a_side_does_not_know_is_skipped_from_0x80_and_ends_the_connection_below() {
    let limits = FrameLimits::default();
    let mut pong = Vec::new();
    frame::put_pong(&mut pong, b"after").unwrap();
    for (direction, known, after) in [
        (Direction::ToServer, TO_SERVER, ping_frame(b"after")),
        (Direction::ToClient, TO_CLIENT, pong),
    ] {
        for kind in 0..=u8::MAX {
            if known.contains(&kind) {
                continue;
            }
            let mut bytes = raw_frame(kind, &[kind; 300]);
            bytes.extend_from_slice(&raw_frame(kind, b""));
            bytes.extend_from_slice(&after);
            let whole = decode_in_pieces(direction, limits, &bytes, bytes.len());
            for piece in [1, 2, 7, 64] {
                assert_eq!(
                    decode_in_pieces(direction, limits, &bytes, piece),
                    whole,
                    "{direction:?} {kind} in pieces of {piece}"
                );
            }
            let (frames, error) = whole;
            assert_eq!(frame::is_skippable(kind), kind >= frame::FIRST_SKIPPABLE);
            if frame::is_skippable(kind) {
                assert_eq!(error, None, "{direction:?} {kind}");
                assert_eq!(frames.len(), 3, "{direction:?} {kind}");
                assert!(
                    frames[..2]
                        .iter()
                        .all(|f| f.kind == kind && f.body.is_empty())
                );
                assert_eq!(frames[2].body, Bytes::from_static(b"after"));
            } else {
                assert!(frames.is_empty(), "{direction:?} {kind}");
                assert_eq!(error, Some(FrameError::UnknownType(kind)));
            }
        }
    }

    // A frame that may be skipped is held to the limit of an ordinary one.
    let small = FrameLimits {
        max_frame: 2000,
        ..FrameLimits::default()
    };
    for direction in [Direction::ToServer, Direction::ToClient] {
        let fits = raw_frame(0x90, &[0; 1999]);
        let (frames, error) = decode_in_pieces(direction, small, &fits, 100);
        assert_eq!((frames.len(), error), (1, None));
        let over = raw_frame(0x90, &[0; 2000]);
        let (_, error) = decode_in_pieces(direction, small, &over, 100);
        assert_eq!(
            error,
            Some(FrameError::TooLarge {
                kind: 0x90,
                len: 2001,
                max: 2000,
            })
        );
    }
}

#[test]
fn a_frame_type_the_server_or_the_client_does_not_know_is_skipped_or_ends_the_connection() {
    for kind in 0..=u8::MAX {
        if TO_SERVER.contains(&kind) {
            continue;
        }
        let mut bytes = message_frame(&command(1));
        bytes.extend_from_slice(&raw_frame(kind, &[kind; 300]));
        bytes.extend_from_slice(&message_frame(&command(2)));
        if frame::is_skippable(kind) {
            for piece in [bytes.len(), 1] {
                let mut rig = Rig::open(WireConfig::default());
                for chunk in bytes.chunks(piece) {
                    rig.send(chunk);
                }
                assert_eq!(rig.gateway.messages, vec![command(1), command(2)], "{kind}");
                assert!(rig.carrier.is_open());
            }
        } else {
            let mut rig = Rig::open(WireConfig::default());
            rig.send(&bytes);
            let (_, detail) = expect_goaway(&mut rig, RefusalCode::BadMessage);
            assert_eq!(detail, format!("unknown frame type {kind}"));
            assert_eq!(rig.gateway.messages, vec![command(1)]);
        }
    }

    for kind in 0..=u8::MAX {
        if TO_CLIENT.contains(&kind) {
            continue;
        }
        let mut bytes = outbound_frame(1, &answer(3));
        bytes.extend_from_slice(&raw_frame(kind, &[kind; 300]));
        bytes.extend_from_slice(&outbound_frame(2, &answer(4)));
        for piece in [bytes.len(), 1] {
            let mut codec = ClientCodec::new(ClientConfig::default());
            let mut events = Vec::new();
            let mut error = None;
            'all: for chunk in bytes.chunks(piece) {
                let mut rest = chunk;
                loop {
                    match codec.receive(&mut rest) {
                        Ok(Some(event)) => events.push(event),
                        Ok(None) => break,
                        Err(e) => {
                            error = Some(e);
                            break 'all;
                        }
                    }
                }
                assert!(rest.is_empty());
            }
            if frame::is_skippable(kind) {
                assert_eq!(error, None, "{kind}");
                assert_eq!(
                    events,
                    vec![reply_event(1, answer(3)), reply_event(2, answer(4))]
                );
            } else {
                assert_eq!(
                    error,
                    Some(ClientError::Protocol(FrameError::UnknownType(kind)))
                );
                assert_eq!(events, vec![reply_event(1, answer(3))]);
            }
        }
    }
}

#[test]
fn a_client_naming_not_leader_without_marks_gets_tags_5_and_7_and_mark_refused_unsupported() {
    let mut rig = Rig::open(WireConfig::default());
    let hello = frame::ClientHello {
        version: zero_rs_wire::VERSION,
        capabilities: frame::CAP_NOT_LEADER,
        max_frame: 1 << 20,
    }
    .encode();
    let mut ping = Vec::new();
    frame::put_ping(&mut ping, &hello).unwrap();
    rig.send(&ping);
    let _ = rig.read_raw();

    // Sending HAS_MARK without CAP_MARKS is refused Unsupported.
    let marked = Message::subscribe(1, "room").with_after(zr_core::Mark::index(position(5), 1));
    rig.send(&message_frame(&marked));
    let events = rig.read();
    assert_eq!(refusal_code(&events, 1), Some(RefusalCode::Unsupported));

    // A normal subscribe gets tag 5 (stripped) and an indexed push gets tag 7 (stripped).
    rig.send(&message_frame(&Message::subscribe(2, "room")));
    let _ = rig.read();
    let run = zr_core::Run {
        kind: zr_core::RunKind::Relaxed,
        id: 7,
        floor: Lsn(1),
        hash: 99,
    };
    rig.deliver(
        2,
        Reply::Subscribed {
            mark: zr_core::Mark::index(position(1), 0).with_run(run),
        },
    );
    let sub_frames = rig.read_raw();
    assert_eq!(sub_frames.len(), 1);
    assert_eq!(sub_frames[0].body[0], 5, "expected stripped tag 5");

    rig.deliver(
        2,
        Reply::Push {
            topic: Bytes::from_static(b"room"),
            place: zr_core::Place::index(position(2), 3),
            body: Bytes::from_static(b"item"),
        },
    );
    let push_frames = rig.read_raw();
    assert_eq!(push_frames.len(), 1);
    assert_eq!(push_frames[0].body[0], 7, "expected stripped tag 7");
}

#[test]
fn a_push_of_the_largest_item_with_the_highest_fact_fits_and_one_byte_more_ends_the_connection() {
    let max_frame = 4096usize;
    let mut cfg = WireConfig::default();
    cfg.max_frame = max_frame;
    cfg.max_blob_frame = max_frame;
    cfg.max_batch_frame = max_frame.max(cfg.max_batch_frame);
    let open_with_marks = || {
        let mut rig = Rig::open(cfg.clone());
        let hello = frame::ClientHello {
            version: zero_rs_wire::VERSION,
            capabilities: frame::CAP_MARKS,
            max_frame: max_frame as u32,
        }
        .encode();
        let mut ping = Vec::new();
        frame::put_ping(&mut ping, &hello).unwrap();
        rig.send(&ping);
        let _ = rig.read_raw();
        rig.send(&message_frame(&Message::subscribe(1, "k")));
        rig.deliver(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(position(0)),
            },
        );
        let _ = rig.read_raw();
        rig
    };
    // Measure overhead of tag 12 push with empty body and highest fact index.
    let probe = Outbound::new(
        1,
        Reply::Push {
            topic: Bytes::from_static(b"k"),
            place: zr_core::Place::index(position(1), zr_core::Fact::MAX_INDEX),
            body: Bytes::new(),
        },
    );
    let mut probe_buf = Vec::new();
    zr_gateway::codec::encode_outbound(&probe, &mut probe_buf);
    // Max body len where frame body + 1 (type byte) == max_frame.
    // Subtract 1 extra byte for the 2-byte varint length of the body (~4060).
    let mut fit_len = max_frame - 1 - probe_buf.len();
    loop {
        let test = Outbound::new(
            1,
            Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: zr_core::Place::index(position(1), zr_core::Fact::MAX_INDEX),
                body: Bytes::from(vec![b'x'; fit_len]),
            },
        );
        let mut enc = Vec::new();
        zr_gateway::codec::encode_outbound(&test, &mut enc);
        if enc.len() + 1 == max_frame {
            break;
        }
        fit_len -= 1;
    }

    let mut rig = open_with_marks();
    rig.deliver(
        1,
        Reply::Push {
            topic: Bytes::from_static(b"k"),
            place: zr_core::Place::index(position(1), zr_core::Fact::MAX_INDEX),
            body: Bytes::from(vec![b'x'; fit_len]),
        },
    );
    let frames = rig.read_raw();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, frame::OUTBOUND);
    assert_eq!(frames[0].body[0], 12);
    assert_eq!(frames[0].body.len() + 1, max_frame);

    // One byte more ends the connection with GOAWAY TooLarge.
    rig.deliver(
        1,
        Reply::Push {
            topic: Bytes::from_static(b"k"),
            place: zr_core::Place::index(position(1), zr_core::Fact::MAX_INDEX),
            body: Bytes::from(vec![b'x'; fit_len + 1]),
        },
    );
    let events = rig.read();
    assert!(matches!(
        events.last(),
        Some(ClientEvent::GoAway {
            code: RefusalCode::TooLarge,
            ..
        })
    ));
}

#[test]
fn not_leader_uses_all_three_wire_forms_including_in_batches_and_never_downgrades_hello() {
    let routed = Refusal::not_leader(Some(2), "backup")
        .with_partition(5)
        .with_route(
            zr_core::RefusalRoute::default()
                .with_address("node2.example:7072")
                .with_epoch(11)
                .with_view(4)
                .with_members(vec![
                    (0, "node0.example:7070".into()),
                    (2, "node2.example:7072".into()),
                ])
                .with_own(true)
                .with_count(1),
        );

    // 1. No sign: code 2 (Stopped), naming the leader address and members.
    let mut plain = Rig::open(WireConfig::default());
    plain.send(&message_frame(&command(1)));
    plain.deliver(1, Reply::Refused(routed.clone()));
    plain.drive();
    let frames = plain.read_raw();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, frame::OUTBOUND);
    assert_eq!(frames[0].body[2], 2);
    let Reply::Refused(r) = zr_gateway::codec::decode_outbound(&frames[0].body)
        .unwrap()
        .reply
    else {
        panic!("expected refusal");
    };
    assert_eq!(r.code, RefusalCode::Stopped);
    assert!(r.detail.contains("node2.example:7072"));
    assert!(r.detail.contains("0=node0.example:7070"));

    // 2. Legacy PING zr1 reads 13: strictly hint-only code 13 (no TLV block),
    // also inside OUTBOUND_BATCH when the client enabled batching via MESSAGE_BATCH.
    let mut legacy = Rig::open(WireConfig::default());
    legacy.send(&ping_frame(frame::NOT_LEADER_PING));
    let _ = legacy.read_raw(); // discard pong
    let mut batch_in = Vec::new();
    frame::put_message_batch(
        &mut batch_in,
        b"",
        &[command(1), command(2)],
        &FrameLimits::default(),
    )
    .unwrap();
    legacy.send(&batch_in);
    legacy.deliver(1, Reply::Refused(routed.clone()));
    legacy.deliver(2, Reply::Refused(routed.clone()));
    legacy.drive();
    let frames = legacy.read_raw();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, frame::OUTBOUND_BATCH);
    let body = &frames[0].body;
    let count = u16::from_le_bytes([body[0], body[1]]);
    assert_eq!(count, 2);
    let mut at = 2usize;
    for _ in 0..count {
        let (len, used) = zr_core::record::read_var(&body[at..]).unwrap();
        at += used;
        let entry = body.slice(at..at + len as usize);
        at += len as usize;
        assert!(zr_gateway::codec::decode_outbound_fields(&entry).is_err());
        let Reply::Refused(r) = zr_gateway::codec::decode_outbound_hint_only(&entry)
            .unwrap()
            .reply
        else {
            panic!("expected refusal");
        };
        assert_eq!(r.code, RefusalCode::NotLeader);
        assert_eq!(r.leader, Some(2));
        assert_eq!(r.route, None);
        assert!(r.detail.contains("node2.example:7072"));
    }
    assert_eq!(at, body.len());

    // 3. CAP_NOT_LEADER in hello: TLV field block; a subsequent legacy
    // PING zr1 reads 13 does not downgrade it back to hint-only.
    let mut modern = Rig::open(WireConfig::default());
    modern.send(&hello_ping(
        VERSION,
        frame::CAP_NOT_LEADER | frame::CAP_BATCHES,
    ));
    server_hello(&mut modern);
    modern.send(&ping_frame(frame::NOT_LEADER_PING));
    let _ = modern.read_raw(); // discard pong
    modern.send(&message_frame(&command(1)));
    modern.send(&message_frame(&command(2)));
    modern.deliver(1, Reply::Refused(routed.clone()));
    modern.deliver(2, Reply::Refused(routed.clone()));
    modern.drive();
    let frames = modern.read_raw();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, frame::OUTBOUND_BATCH);
    let body = &frames[0].body;
    let count = u16::from_le_bytes([body[0], body[1]]);
    assert_eq!(count, 2);
    let mut at = 2usize;
    for _ in 0..count {
        let (len, used) = zr_core::record::read_var(&body[at..]).unwrap();
        at += used;
        let entry = body.slice(at..at + len as usize);
        at += len as usize;
        assert!(zr_gateway::codec::decode_outbound_hint_only(&entry).is_err());
        let Reply::Refused(r) = zr_gateway::codec::decode_outbound_fields(&entry)
            .unwrap()
            .reply
        else {
            panic!("expected refusal");
        };
        assert_eq!(r, routed);
    }
    assert_eq!(at, body.len());
}

#[test]
fn moved_goes_only_to_clients_that_negotiated_cap_moved() {
    let moved = Refusal::moved(Some(12), "key moved");
    let downgraded = Refusal::new(RefusalCode::Stopped, moved.to_string());
    assert!(downgraded.detail.contains("partition 12"));

    // CAP_MOVED alone (without CAP_NOT_LEADER) still receives code 18.
    for (caps, expected_moved) in [
        (frame::CAP_MOVED, true),
        (frame::CAP_NOT_LEADER | frame::CAP_MOVED, true),
        (frame::CAP_NOT_LEADER, false),
        (0, false),
    ] {
        let mut rig = Rig::open(WireConfig::default());
        rig.send(&hello_ping(VERSION, caps));
        server_hello(&mut rig);
        rig.send(&message_frame(&command(1)));
        rig.deliver(1, Reply::Refused(moved.clone()));
        rig.drive();
        let want = if expected_moved {
            moved.clone()
        } else {
            downgraded.clone()
        };
        assert_eq!(rig.read(), vec![reply_event(1, Reply::Refused(want))]);
    }

    // Legacy PING zr1 reads 13 without CAP_MOVED also receives code 2 (Stopped).
    let mut legacy = Rig::open(WireConfig::default());
    legacy.send(&ping_frame(frame::NOT_LEADER_PING));
    let _ = legacy.read_raw();
    legacy.send(&message_frame(&command(1)));
    legacy.deliver(1, Reply::Refused(moved.clone()));
    legacy.drive();
    assert_eq!(
        legacy.read(),
        vec![reply_event(1, Reply::Refused(downgraded))]
    );
}

#[test]
fn answer_over_budget_share_is_replaced_with_overloaded_and_connection_stays_open() {
    let server = Budget::new(256 * 1024);
    let share = server.share(12 * 1024);
    let mut rig = Rig::open(WireConfig::default());
    rig.gateway.budget = share.clone();
    rig.send(&message_frame(&query(1)));
    rig.send(&message_frame(&query(2)));
    rig.client.set_window(0);
    rig.deliver(1, answer(8 * 1024));
    rig.deliver(2, answer(8 * 1024));
    assert!(!rig.carrier.is_done());
    assert!(rig.carrier.is_open());
    assert_eq!(share.refused().replies, 1);
    assert_eq!(server.refused().replies, 1);
    assert_eq!(share.refused().share, 0);

    let events = rig.read_all();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], reply_event(1, answer(8 * 1024)));
    let mut want = Refusal::overloaded(1);
    want.detail = "the server is short of memory".to_string();
    assert_eq!(events[1], reply_event(2, Reply::Refused(want)));

    // Once drained, the connection continues serving normally.
    rig.client.set_window(usize::MAX);
    rig.send(&message_frame(&query(3)));
    rig.deliver(3, answer(64));
    assert_eq!(rig.read_all(), vec![reply_event(3, answer(64))]);
    assert!(rig.carrier.is_open());
}

#[test]
fn accepted_over_budget_share_is_replaced_with_overloaded() {
    let server = Budget::new(256 * 1024);
    let share = server.share(12 * 1024);
    let mut rig = Rig::open(WireConfig::default());
    rig.gateway.budget = share.clone();
    let accepted = |len: usize| Reply::Accepted {
        position: position(1),
        body: Bytes::from(vec![b'x'; len]),
    };

    rig.send(&message_frame(&command(1)));
    rig.send(&message_frame(&command(2)));
    rig.client.set_window(0);
    rig.deliver(1, accepted(8 * 1024));
    rig.deliver(2, accepted(8 * 1024));
    assert!(rig.carrier.is_open());
    assert_eq!(share.refused().replies, 1);
    assert_eq!(server.refused().replies, 1);
    assert_eq!(share.refused().share, 0);

    let events = rig.read_all();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], reply_event(1, accepted(8 * 1024)));
    let mut want = Refusal::overloaded(1);
    want.detail = "the server is short of memory".to_string();
    assert_eq!(events[1], reply_event(2, Reply::Refused(want)));
}
