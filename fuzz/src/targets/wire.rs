//! `fuzz_wire_frame`: the framing of the native protocol, its client codec
//! and its carrier.
//!
//! The first byte picks one of four runs.
//!
//! - Frames to the server: bytes go through a frame decoder whole and in
//!   pieces, and both must give the same frames and the same error, with
//!   nothing left over when the decoder asks for more. A frame that parses
//!   as a client frame is written again with the frame writers, and what
//!   they write decodes and parses to the same thing.
//! - Frames to the client: the same through the client codec, which also
//!   reads batches. An outbound it reads, written again, reads back the
//!   same.
//! - The carrier: a client sends the preface and then frames, written from
//!   the input or raw, to a `WireCarrier` on an edge, with the checks the
//!   edge makes ([`crate::edge`]). The connection's settings are the
//!   server's, or for some inputs ones small enough to be reached.
//! - The carrier's subscriptions: the same, for a client that numbers its
//!   requests upward and goes back to the ids of its last three subscribes,
//!   with two keys ([`NarrowClient`]), so that a short input asks under the
//!   id of a subscription, subscribes under an id it has used, which the
//!   server refuses, and ends a subscription from both sides at once.
//!
//! In both runs of the carrier the counts of subscriptions are held to each
//! other whenever the connection is at rest, whatever request ids the
//! client uses: what the carrier counts, what the gateway counts, and what
//! the backend was told ([`Edge::watch_subscriptions`]).

use bytes::Bytes;
use zr_core::{BlobRef, Lsn, Nanos, RefusalCode};
use zr_gateway::{Carrier, Connection, Dispatch, Kind, Message, Outbound, Reply, StreamId};
use zr_wire::frame::{self, Direction, Frame, FrameDecoder, FrameError, FrameLimits};
use zr_wire::{ClientCodec, ClientConfig, ClientError, ClientEvent, ClientFrame, PREFACE};
use zr_wire::{WireCarrier, WireConfig};

use crate::edge::{Bounds, Edge, SECOND, Setup, Tally, write_answer as answer, write_push};
use crate::input::{Input, Script, split};
use crate::values::{self, Narrow, NarrowClient, narrow_byte, write_refusal};
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 2_000,
    per_unit: 16,
};

/// The allocations a run of the carrier's subscriptions may make, for each
/// byte of input. There a byte of input stands for a whole request, and the
/// frame it comes in, the refusal or the answer it gets and the frame that
/// goes back in are all allocated for it.
const SUBSCRIPTION_ALLOCATIONS: Linear = Linear {
    base: 2_000,
    per_unit: 16,
};

/// What one connection may cost, for each byte of input.
const BOUNDS: Bounds = Bounds {
    drives: Linear {
        base: 200,
        per_unit: 4,
    },
    sent: Linear {
        base: 4_096,
        per_unit: 64,
    },
};

/// Runs one input.
pub fn run(data: &[u8]) {
    let units = data.len() as u64;
    let (narrow, allocations) = counted(|| {
        let mut input = Input::new(data);
        // One first byte in four picks the run added last, and the others
        // pick as they did when there were three.
        let first = input.byte();
        if first % 4 == 3 {
            subscriptions(&mut input, units);
            return true;
        }
        match first % 3 {
            0 => to_server(&mut input),
            1 => to_client(&mut input),
            _ => carrier(&mut input, units),
        }
        false
    });
    if narrow {
        SUBSCRIPTION_ALLOCATIONS.check("wire subscription allocations", allocations, units);
    } else {
        ALLOCATIONS.check("wire allocations", allocations, units);
    }
}

/// Frame limits: the defaults, or small ones.
fn limits(b: u8) -> FrameLimits {
    if b & 1 == 0 {
        FrameLimits::default()
    } else {
        FrameLimits {
            max_frame: 64 + usize::from(b),
            max_blob_frame: 128 + usize::from(b),
            max_batch_frame: 256 + usize::from(b),
            max_batch: usize::from(b % 8) + 1,
        }
    }
}

type Decoded = (Vec<Frame>, Option<FrameError>);

/// Decodes the pieces one after another, as they would arrive.
fn decode_all(direction: Direction, limits: FrameLimits, pieces: &[&[u8]]) -> Decoded {
    let mut decoder = FrameDecoder::new(direction, limits);
    let mut frames = Vec::new();
    for piece in pieces {
        let mut rest = *piece;
        loop {
            match decoder.decode(&mut rest) {
                Ok(Some(frame)) => frames.push(frame),
                Ok(None) => break,
                Err(error) => return (frames, Some(error)),
            }
        }
        assert!(
            rest.is_empty(),
            "the decoder asks for more with {} bytes left",
            rest.len()
        );
    }
    (frames, None)
}

fn to_server(input: &mut Input<'_>) {
    let limits = limits(input.byte());
    let pattern = input.u64();
    let bytes = input.rest();
    let whole = decode_all(Direction::ToServer, limits, &[bytes]);
    let pieces = decode_all(Direction::ToServer, limits, &split(bytes, pattern));
    assert_eq!(whole, pieces, "frames to the server, whole and in pieces");
    for frame in whole.0 {
        let Ok(parsed) = ClientFrame::parse_with(frame, &limits) else {
            continue;
        };
        let mut out = Vec::new();
        let written = match &parsed {
            ClientFrame::Message(message) => {
                frame::put_message(&mut out, message, limits.max_frame)
            }
            ClientFrame::StoreBlob {
                request,
                credential,
                data,
            } => frame::put_store_blob(&mut out, *request, credential, data, limits.max_blob_frame),
            ClientFrame::LoadBlob {
                request,
                credential,
                blob,
            } => frame::put_load_blob(&mut out, *request, credential, blob),
            ClientFrame::Ping(body) => frame::put_ping(&mut out, body),
            ClientFrame::MessageBatch {
                credential,
                messages,
            } => frame::put_message_batch(&mut out, credential, messages, &limits),
            ClientFrame::Attach { partition } => frame::put_attach(&mut out, *partition),
        };
        if let Err(error) = written {
            panic!("{parsed:?} was read within the limits but cannot be written: {error}");
        }
        let (frames, error) = decode_all(Direction::ToServer, limits, &[&out]);
        assert_eq!(error, None, "a written frame decodes");
        assert_eq!(frames.len(), 1, "one frame was written");
        let again =
            ClientFrame::parse_with(frames[0].clone(), &limits).expect("a written frame parses");
        assert_eq!(again, parsed);
    }
}

type Received = (Vec<ClientEvent>, Option<ClientError>);

/// Gives the pieces to a client codec one after another.
fn receive_all(config: &ClientConfig, pieces: &[&[u8]]) -> Received {
    let mut codec = ClientCodec::new(config.clone());
    let mut events = Vec::new();
    for piece in pieces {
        let mut rest = *piece;
        loop {
            match codec.receive(&mut rest) {
                Ok(Some(event)) => events.push(event),
                Ok(None) => break,
                Err(error) => return (events, Some(error)),
            }
        }
        assert!(
            rest.is_empty(),
            "the codec asks for more with {} bytes left",
            rest.len()
        );
    }
    (events, None)
}

/// Appends an `OUTBOUND` frame, preserving a tag-14 promise wrapper when
/// present.
fn put_outbound_frame(out: &mut Vec<u8>, outbound: &Outbound) {
    if outbound.promised.is_some() {
        let start = out.len();
        out.extend_from_slice(&[0, 0, 0, 0, frame::OUTBOUND]);
        zr_gateway::codec::encode_promised(outbound, out);
        let len = u32::try_from(out.len() - start - 4).expect("an outbound fits a frame");
        out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    } else {
        frame::put_outbound(out, outbound, usize::MAX).expect("an outbound can be written");
    }
}

fn to_client(input: &mut Input<'_>) {
    let flags = input.byte();
    if flags & 0x80 != 0 {
        if flags & 0x01 == 0 {
            if let Ok(hello) = frame::ServerHello::parse(input.rest()) {
                let mut out = Vec::new();
                frame::put_server_hello(&mut out, &hello).expect("a parsed ServerHello encodes");
                let again = frame::ServerHello::parse(&out[frame::HEADER_LEN..])
                    .expect("an encoded ServerHello parses");
                assert_eq!(again, hello);
            }
        } else if let Ok(attached) = frame::Attached::parse(input.rest()) {
            let mut out = Vec::new();
            frame::put_attached(&mut out, &attached).expect("a parsed Attached encodes");
            let again = frame::Attached::parse(&out[frame::HEADER_LEN..])
                .expect("an encoded Attached parses");
            assert_eq!(again, attached);
        }
        return;
    }
    let config = ClientConfig {
        limits: limits(flags),
        ..ClientConfig::default()
    };
    let pattern = input.u64();
    let bytes = input.rest();
    let whole = receive_all(&config, &[bytes]);
    let pieces = receive_all(&config, &split(bytes, pattern));
    assert_eq!(whole, pieces, "frames to the client, whole and in pieces");
    for event in whole.0 {
        let ClientEvent::Outbound(outbound) = event else {
            continue;
        };
        let mut out = Vec::new();
        put_outbound_frame(&mut out, &outbound);
        let (events, error) = receive_all(&ClientConfig::default(), &[&out]);
        assert_eq!(error, None, "a written outbound reads back");
        assert_eq!(events, [ClientEvent::Outbound(outbound)]);
    }
}

/// The carrier's settings: the server's, or small ones.
fn config(input: &mut Input<'_>) -> WireConfig {
    if !input.bool() {
        return WireConfig::default();
    }
    WireConfig {
        max_frame: 64 + usize::from(input.u16()),
        max_blob_frame: 64 + usize::from(input.u16()),
        max_batch_frame: 64 + usize::from(input.u16()),
        max_batch_messages: 1 + usize::from(input.byte() % 16),
        max_in_flight: 1 + usize::from(input.byte() % 8),
        max_subscriptions: 1 + usize::from(input.byte() % 8),
        max_pending_output: 64 + usize::from(input.u16()),
        idle_timeout: 60 * SECOND,
        preface_timeout: 5 * SECOND,
        write_timeout: 30 * SECOND,
        min_rate: 1024,
        drain_time: 20 * SECOND,
        capabilities: frame::CAPABILITIES,
    }
}

/// The carrier, telling the edge after everything it does how many
/// subscriptions it counts.
struct Telling {
    carrier: WireCarrier,
    tally: Tally,
}

impl Telling {
    /// Tells the count while the carrier is open. Before the preface and
    /// after its goodbye it drops the replies it is handed, and what it
    /// counts does not follow the gateway.
    fn tell(&self) {
        let open = self.carrier.is_open();
        self.tally.tell(open.then(|| self.carrier.subscriptions()));
    }
}

impl Carrier for Telling {
    fn drive(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        self.carrier.drive(conn, gateway, now);
        self.tell();
    }

    fn deliver(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        out: Outbound,
        now: Nanos,
    ) {
        self.carrier.deliver(conn, gateway, out, now);
        self.tell();
    }

    fn next_timeout(&self) -> Option<Nanos> {
        self.carrier.next_timeout()
    }

    fn is_done(&self) -> bool {
        self.carrier.is_done()
    }

    fn shutdown(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        let said = self.carrier.shutdown(conn, gateway, now);
        self.tell();
        said
    }
}

/// An edge with a `WireCarrier` on it whose counts of subscriptions are held
/// to the gateway's and the backend's.
fn edge(name: &'static str, setup: &Setup, config: WireConfig, units: u64) -> Edge {
    let tally = Tally::new();
    let carrier = Telling {
        carrier: WireCarrier::new(config),
        tally: tally.clone(),
    };
    let mut edge = Edge::new(name, Box::new(carrier), setup, false, BOUNDS, units);
    edge.watch_subscriptions(tally);
    edge
}

fn carrier(input: &mut Input<'_>, units: u64) {
    let setup = Setup::read(input);
    let config = config(input);
    let mut edge = edge("wire", &setup, config, units);
    edge.start();
    let s = StreamId::SINGLE;
    if !input.bool() {
        edge.send(s, &PREFACE);
    }
    while !input.is_empty() {
        match input.byte() % 16 {
            op @ 0..=9 => edge.common(op, input),
            10 => {
                let mut out = Vec::new();
                let _ = frame::put_message(&mut out, &values::message(input), usize::MAX);
                edge.send(s, &out);
            }
            11 => {
                let mut out = Vec::new();
                let _ = frame::put_ping(&mut out, input.piece());
                edge.send(s, &out);
            }
            12 => {
                let mut out = Vec::new();
                let (request, credential) = (input.u64(), input.piece());
                let _ =
                    frame::put_store_blob(&mut out, request, credential, input.piece(), usize::MAX);
                edge.send(s, &out);
            }
            13 => {
                let mut out = Vec::new();
                let (request, credential) = (input.u64(), input.piece());
                let _ = frame::put_load_blob(&mut out, request, credential, &values::blob(input));
                edge.send(s, &out);
            }
            14 => {
                let credential = input.piece();
                let messages: Vec<Message> = (0..input.byte() % 8 + 1)
                    .map(|_| values::message(input))
                    .collect();
                let mut out = Vec::new();
                let _ = frame::put_message_batch(
                    &mut out,
                    credential,
                    &messages,
                    &FrameLimits::default(),
                );
                edge.send(s, &out);
            }
            _ => edge.send(s, input.piece()),
        }
    }
    edge.finish();
}

/// The step of [`subscriptions`] that sends a request from the client.
const ASK: u8 = 8;

fn subscriptions(input: &mut Input<'_>, units: u64) {
    subscribing(input, units).finish();
}

/// The run of [`subscriptions`] to the end of the input, and the edge as it
/// then is.
fn subscribing(input: &mut Input<'_>, units: u64) -> Edge {
    let setup = Setup::read(input);
    let config = config(input);
    let mut edge = edge("wire subscriptions", &setup, config, units);
    edge.start();
    let s = StreamId::SINGLE;
    edge.send(s, &PREFACE);
    let mut client = NarrowClient::default();
    while !input.is_empty() {
        match input.byte() % 12 {
            // The backend's answers, pushes and endings, the clock, the
            // client's reading and the handshake.
            op @ 0..ASK => edge.common(op, input),
            _ => {
                let mut out = Vec::new();
                let written = match client.ask(input.byte()) {
                    Narrow::Message(message) => frame::put_message(&mut out, &message, usize::MAX),
                    Narrow::Store(request) => {
                        frame::put_store_blob(&mut out, request, b"", b"blob", usize::MAX)
                    }
                    Narrow::Load(request) => frame::put_load_blob(&mut out, request, b"", &BLOB),
                };
                written.expect("a small request fits a frame");
                // The byte stood for the whole frame, so the frame is what
                // the work of the connection is held to.
                edge.allow(out.len() as u64);
                edge.send(s, &out);
            }
        }
    }
    edge
}

/// The blob a client of [`subscriptions`] asks for.
const BLOB: BlobRef = BlobRef {
    hash: [7; 32],
    len: 4,
};

/// What the carrier's tests send: a command, pings, a blob stored and one
/// loaded, a query and a subscription.
fn sample_stream() -> Vec<u8> {
    let mut bytes = Vec::new();
    let command = Message::command(1, "set", "key-1", "value");
    frame::put_message(&mut bytes, &command, usize::MAX).expect("it fits");
    frame::put_ping(&mut bytes, b"a").expect("it fits");
    frame::put_store_blob(&mut bytes, 2, b"", &[0x5a; 300], usize::MAX).expect("it fits");
    let blob = zr_core::BlobRef {
        hash: [0x11; 32],
        len: 300,
    };
    frame::put_load_blob(&mut bytes, 3, b"", &blob).expect("it fits");
    let query = Message::query(4, "get", "key-4", "");
    frame::put_message(&mut bytes, &query, usize::MAX).expect("it fits");
    frame::put_ping(&mut bytes, b"").expect("it fits");
    frame::put_message(&mut bytes, &Message::subscribe(5, "topic"), usize::MAX).expect("it fits");
    let batch = [
        Message::command(6, "set", "key-6", "value"),
        Message::query(7, "get", "key-7", ""),
    ];
    frame::put_message_batch(&mut bytes, b"token", &batch, &FrameLimits::default())
        .expect("it fits");
    bytes
}

/// What the server sends in the carrier's tests: every reply, a batch of
/// them, a pong and a goodbye.
fn sample_replies() -> Vec<u8> {
    let position = zr_core::Position {
        partition: 3,
        lsn: Lsn(1),
    };
    let replies = [
        Reply::Answer {
            position,
            body: Bytes::from_static(b"aaaa"),
        },
        Reply::Accepted {
            position,
            body: Bytes::new(),
        },
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position),
        },
        Reply::Push {
            topic: Bytes::from_static(b"topic"),
            place: zr_core::Place::index(position, 0),
            body: Bytes::from_static(b"pppp"),
        },
        Reply::Refused(zr_core::Refusal::overloaded(5)),
    ];
    let mut bytes = Vec::new();
    let outbounds: Vec<Outbound> = replies
        .into_iter()
        .enumerate()
        .map(|(i, reply)| Outbound {
            request: i as u64 + 1,
            reply,
            promised: None,
        })
        .collect();
    for outbound in &outbounds {
        frame::put_outbound(&mut bytes, outbound, usize::MAX).expect("it fits");
    }
    frame::put_outbound_batch(&mut bytes, &outbounds, &FrameLimits::default()).expect("it fits");
    // A pong, and a goodbye with a detail: written by hand, as the server
    // writes them.
    bytes.extend_from_slice(&2u32.to_le_bytes());
    bytes.extend_from_slice(&[frame::PONG, b'a']);
    bytes.extend_from_slice(&6u32.to_le_bytes());
    bytes.extend_from_slice(&[frame::GOAWAY, 1, b'b', b'y', b'e', b'!']);
    bytes
}

/// The inputs the corpus starts from, built from what the wire tests send.
pub fn seeds() -> Vec<Vec<u8>> {
    let stream = sample_stream();
    let mut seeds = vec![
        Script::new()
            .byte(0)
            .byte(0)
            .u64(0x0101_0101_0101_0101)
            .raw(&stream)
            .build(),
        Script::new()
            .byte(0)
            .byte(1)
            .u64(0x0703_0a01_0205_0004)
            .raw(&stream)
            .build(),
        Script::new()
            .byte(1)
            .byte(0)
            .u64(0x0101_0101_0101_0101)
            .raw(&sample_replies())
            .build(),
        Script::new()
            .byte(1)
            .byte(1)
            .u64(0x0002_0300_0901_0105)
            .raw(&sample_replies())
            .build(),
    ];
    // The carrier: the sample stream, answers to everything it asked, a push,
    // the clock, and the subscription ended; once with the server's settings
    // and once with small ones.
    for small in [false, true] {
        let mut script = Script::new();
        script.byte(2).byte(0);
        if small {
            script
                .byte(1)
                .u16(512)
                .u16(512)
                .u16(512)
                .byte(3)
                .byte(3)
                .byte(2)
                .u16(256);
        } else {
            script.byte(0);
        }
        script.byte(0).byte(15).piece(&stream);
        answer(&mut script, Some(Kind::Command), b"ok");
        answer(&mut script, None, b"");
        answer(&mut script, None, b"blob!");
        answer(&mut script, Some(Kind::Query), b"42");
        answer(&mut script, Some(Kind::Subscribe), b"");
        answer(&mut script, Some(Kind::Command), b"ok");
        answer(&mut script, Some(Kind::Query), b"43");
        script.byte(2).byte(0).byte(0).u16(9).piece(b"pushed");
        script.byte(4).byte(0x82);
        let mut out = Vec::new();
        frame::put_message(&mut out, &Message::unsubscribe(5, "topic"), usize::MAX)
            .expect("it fits");
        script.byte(15).piece(&out);
        answer(&mut script, Some(Kind::Unsubscribe), b"");
        seeds.push(script.build());
    }
    // Messages written from the input, a subscription that is pushed to and
    // then ended by the server, and a slow reader.
    let mut script = Script::new();
    script.byte(2).byte(0).byte(0).byte(0);
    script.byte(10);
    values::write_message(&mut script, &Message::subscribe(9, "room"));
    answer(&mut script, Some(Kind::Subscribe), b"");
    script.byte(10);
    let mut command = Message::command(10, "deposit", "acct-1", "100");
    command.idem = Some(zr_core::IdemKey(42));
    values::write_message(&mut script, &command);
    script.byte(11).piece(b"ping");
    script.byte(5);
    script.byte(2).byte(0).byte(0).u16(3).piece(b"hello");
    script.byte(5);
    script.byte(3).byte(0).byte(4).piece(b"moved").u32(0);
    answer(&mut script, Some(Kind::Command), b"done");
    seeds.push(script.build());
    seeds.extend(subscription_seeds());
    let routing_stream = sample_routing_replies();
    seeds.push(
        Script::new()
            .byte(1)
            .byte(0)
            .u64(0x0101_0101_0101_0101)
            .raw(&routing_stream)
            .build(),
    );
    seeds.push(
        Script::new()
            .byte(1)
            .byte(1)
            .u64(0x0305_0102_0704_0201)
            .raw(&routing_stream)
            .build(),
    );
    let mut attach_stream = Vec::new();
    for partition in [0, 7, u32::MAX] {
        frame::put_attach(&mut attach_stream, partition).expect("ATTACH fits");
    }
    seeds.push(
        Script::new()
            .byte(0)
            .byte(0)
            .u64(0x0102_0102_0102_0102)
            .raw(&attach_stream)
            .build(),
    );
    let mut attached_ok = Vec::new();
    frame::put_attached(
        &mut attached_ok,
        &frame::Attached::ok(7, FrameLimits::default().attached(64)),
    )
    .expect("ATTACHED fits");
    seeds.push(
        Script::new()
            .byte(1)
            .byte(0x81)
            .raw(&attached_ok[frame::HEADER_LEN..])
            .build(),
    );
    let mut attached_refused = Vec::new();
    frame::put_attached(
        &mut attached_refused,
        &frame::Attached::refused(7, RefusalCode::Overloaded),
    )
    .expect("refused ATTACHED fits");
    seeds.push(
        Script::new()
            .byte(1)
            .byte(0x81)
            .raw(&attached_refused[frame::HEADER_LEN..])
            .build(),
    );
    seeds
}

/// Framed `Moved` (code 18) and `NotLeader` (code 13, both hint-only and TLV
/// field-block forms), alone and inside an `OUTBOUND_BATCH`.
fn sample_routing_replies() -> Vec<u8> {
    let moved_none = Outbound::new(1, Reply::Refused(zr_core::Refusal::moved(None, "moved")));
    let moved_part = Outbound::new(2, Reply::Refused(zr_core::Refusal::moved(Some(7), "moved")));
    let nl_plain = Outbound::new(
        3,
        Reply::Refused(zr_core::Refusal::not_leader(Some(1), "backup")),
    );
    let nl_full = Outbound::new(
        4,
        Reply::Refused(
            zr_core::Refusal::not_leader(Some(2), "elsewhere")
                .with_partition(9)
                .with_route(
                    zr_core::RefusalRoute::default()
                        .with_address("n2:7")
                        .with_epoch(12)
                        .with_view(3)
                        .with_members(vec![(0, "n0:7".into()), (2, "n2:7".into())])
                        .with_own(true)
                        .with_count(1),
                ),
        ),
    );
    let mut bytes = Vec::new();
    for outbound in [&moved_none, &moved_part, &nl_plain, &nl_full] {
        frame::put_outbound(&mut bytes, outbound, usize::MAX).expect("it fits");
    }
    // Hint-only code 13 frame.
    let mut hint_body = Vec::new();
    zr_gateway::codec::encode_outbound_hint_only(&nl_plain, &mut hint_body);
    let hint_len = (hint_body.len() + 1) as u32;
    bytes.extend_from_slice(&hint_len.to_le_bytes());
    bytes.push(frame::OUTBOUND);
    bytes.extend_from_slice(&hint_body);
    frame::put_outbound_batch(&mut bytes, &[moved_part, nl_full], &FrameLimits::default())
        .expect("it fits");
    bytes
}

/// Starts a seed for [`subscriptions`]: the run, the server's settings or
/// small ones, and the carrier's own.
fn narrow_script(small: bool) -> Script {
    let mut script = Script::new();
    script.byte(3);
    if small {
        // A budget of 256 bytes more than the two that follow say, small
        // limits, and for the carrier three requests and two subscriptions
        // at a time.
        script.byte(3).u16(64);
        script
            .byte(1)
            .u16(512)
            .u16(512)
            .u16(512)
            .byte(3)
            .byte(2)
            .byte(1)
            .u16(512);
    } else {
        script.byte(0).byte(0);
    }
    script
}

/// Writes the step by which the client of [`subscriptions`] asks for `what`,
/// one of the constants of [`Narrow`], under a new request id if `id` is 0
/// and else under the id of its last subscribe, of the one before or of the
/// one before that, as `id` is 1, 2 or 3.
fn ask(script: &mut Script, what: u8, id: u8, other: bool) {
    script.byte(ASK).byte(narrow_byte(what, id, other));
}

/// Writes the step by which the backend refuses the first request waiting.
fn refuse(script: &mut Script, code: RefusalCode) {
    script.byte(0).byte(0).byte(7);
    write_refusal(script, code, "no", 0);
}

/// The seeds of [`subscriptions`]: what the carrier's and the gateway's
/// tests do to a subscription and its request id.
fn subscription_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for small in [false, true] {
        // A subscription, and everything else asked under its id while it
        // lasts; then its end, and a subscribe under the id again, which is
        // refused; then one under a new id with the other key, for a
        // subscription that lags, and a query under the id it leaves.
        let mut script = narrow_script(small);
        ask(&mut script, Narrow::SUBSCRIBE, 0, false);
        answer(&mut script, Some(Kind::Subscribe), b"");
        for what in [
            Narrow::QUERY,
            Narrow::COMMAND,
            Narrow::SUBSCRIBE_UNDER,
            Narrow::STORE,
            Narrow::LOAD,
        ] {
            ask(&mut script, what, 1, false);
        }
        write_push(&mut script, b"pushed");
        ask(&mut script, Narrow::UNSUBSCRIBE, 1, false);
        answer(&mut script, Some(Kind::Unsubscribe), b"");
        ask(&mut script, Narrow::SUBSCRIBE_UNDER, 1, true);
        ask(&mut script, Narrow::SUBSCRIBE, 0, true);
        answer(&mut script, Some(Kind::Subscribe), b"");
        script.byte(2).byte(0).byte(7).u16(3);
        ask(&mut script, Narrow::QUERY, 1, false);
        answer(&mut script, Some(Kind::Query), b"42");
        seeds.push(script.build());

        // Subscriptions the server ends: one with nothing waiting, one
        // while its unsubscribe waits, which is then refused, and one whose
        // unsubscribe is refused though the server had not ended it.
        let mut script = narrow_script(small);
        for _ in 0..2 {
            ask(&mut script, Narrow::SUBSCRIBE, 0, false);
            answer(&mut script, Some(Kind::Subscribe), b"");
        }
        script.byte(3).byte(0);
        write_refusal(&mut script, RefusalCode::Stopped, "stopped", 0);
        ask(&mut script, Narrow::UNSUBSCRIBE, 1, false);
        script.byte(3).byte(0);
        write_refusal(&mut script, RefusalCode::Stopped, "stopped", 0);
        refuse(&mut script, RefusalCode::Stopped);
        ask(&mut script, Narrow::SUBSCRIBE, 0, false);
        answer(&mut script, Some(Kind::Subscribe), b"");
        ask(&mut script, Narrow::UNSUBSCRIBE, 1, false);
        refuse(&mut script, RefusalCode::Stopped);
        ask(&mut script, Narrow::SUBSCRIBE, 0, true);
        answer(&mut script, Some(Kind::Subscribe), b"");
        seeds.push(script.build());
    }

    // The two ways a client had of leaving the backend with a subscription
    // the server had forgotten, both refused now: a subscribe under the id
    // of a query that waits for its answer, and one under the id of a
    // subscription that lagged while its unsubscribe waits. Then a
    // subscribe that is refused, and one that is refused at once because
    // the backend takes nothing.
    let mut script = narrow_script(false);
    ask(&mut script, Narrow::SUBSCRIBE, 0, false);
    refuse(&mut script, RefusalCode::Stopped);
    ask(&mut script, Narrow::QUERY, 1, false);
    ask(&mut script, Narrow::SUBSCRIBE_UNDER, 1, false);
    answer(&mut script, Some(Kind::Query), b"42");
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    answer(&mut script, Some(Kind::Subscribe), b"");
    ask(&mut script, Narrow::UNSUBSCRIBE, 1, true);
    script.byte(2).byte(0).byte(7).u16(3);
    ask(&mut script, Narrow::SUBSCRIBE_UNDER, 1, true);
    answer(&mut script, Some(Kind::Unsubscribe), b"");
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    refuse(&mut script, RefusalCode::Overloaded);
    script.byte(6).byte(1);
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    script.byte(6).byte(0);
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    ask(&mut script, Narrow::UNSUBSCRIBE, 1, true);
    answer(&mut script, Some(Kind::Subscribe), b"");
    answer(&mut script, Some(Kind::Unsubscribe), b"");
    seeds.push(script.build());
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client of [`subscriptions`] is of use only while the server
    /// takes a good share of its subscribes and refuses a share. Every byte
    /// it can be given is asked once here, and nothing is answered.
    #[test]
    fn the_narrow_client_has_subscribes_taken_and_subscribes_refused() {
        let mut script = narrow_script(false);
        for i in 0..=255u8 {
            // Every byte once, in an order that mixes what is asked.
            script.byte(ASK).byte(i.wrapping_mul(91).wrapping_add(7));
        }
        let data = script.build();
        let mut input = Input::new(&data);
        assert_eq!(input.byte() % 4, 3, "the first byte picks the run");
        let edge = subscribing(&mut input, data.len() as u64);
        // 64 of the 256 bytes ask for a subscription: 32 under a new id
        // whatever else they say, and 32 under the id they name, which is a
        // new one for 8 of them and for those that name a subscribe that
        // has not been made yet. The backend is given those under a new id
        // and no other.
        let taken = edge.subscribes();
        assert!((40..=52).contains(&taken), "{taken} subscribes taken");
        edge.finish();
    }

    #[test]
    fn promised_outbound_frames_round_trip() {
        let position = zr_core::Position {
            partition: 256,
            lsn: Lsn(42),
        };
        let cases = [
            Outbound {
                request: 1,
                reply: Reply::Accepted {
                    position,
                    body: Bytes::from_static(b"\x01"),
                },
                promised: Some(zr_gateway::message::Promised {
                    incarnation: 3,
                    durable_through: Lsn(0),
                }),
            },
            Outbound {
                request: 2,
                reply: Reply::Answer {
                    position,
                    body: Bytes::from_static(b"\x01"),
                },
                promised: Some(zr_gateway::message::Promised {
                    incarnation: 14,
                    durable_through: Lsn(1),
                }),
            },
        ];
        let mut stream = Vec::new();
        for outbound in cases {
            put_outbound_frame(&mut stream, &outbound);
        }
        let data = Script::new()
            .byte(1)
            .byte(0)
            .u64(0x0101_0101_0101_0101)
            .raw(&stream)
            .build();
        run(&data);
    }

    #[test]
    fn server_hello_partition_rule_frames_survive_fuzz_client_path() {
        let mut valid_whole = Vec::new();
        let mut h_whole = frame::ServerHello::new();
        h_whole.partitions = Some(8);
        h_whole.partition_rule = Some(zr_core::PartitionRule::WholeKey);
        frame::put_server_hello(&mut valid_whole, &h_whole).unwrap();

        let mut valid_prefix = Vec::new();
        let mut h_prefix = frame::ServerHello::new();
        h_prefix.partitions = Some(8);
        h_prefix.partition_rule = Some(zr_core::PartitionRule::prefix(0x1F, 2).unwrap());
        frame::put_server_hello(&mut valid_prefix, &h_prefix).unwrap();

        // Raw HELLO frames carrying invalid field 12 (fields = 0 and fields = 5).
        let mut invalid_zero = Vec::new();
        let body_zero = [zr_wire::VERSION, 0, 0, 0, 0, 12, 3, 1, 0x1F, 0];
        invalid_zero.extend_from_slice(&((1 + body_zero.len()) as u32).to_le_bytes());
        invalid_zero.push(frame::HELLO);
        invalid_zero.extend_from_slice(&body_zero);

        let mut invalid_five = Vec::new();
        let body_five = [zr_wire::VERSION, 0, 0, 0, 0, 12, 3, 1, 0x1F, 5];
        invalid_five.extend_from_slice(&((1 + body_five.len()) as u32).to_le_bytes());
        invalid_five.push(frame::HELLO);
        invalid_five.extend_from_slice(&body_five);

        for stream in [&valid_whole, &valid_prefix, &invalid_zero, &invalid_five] {
            let data = Script::new()
                .byte(1)
                .byte(0x80)
                .raw(&stream[frame::HEADER_LEN..])
                .build();
            run(&data);
            let data = Script::new()
                .byte(1)
                .byte(0)
                .u64(0x5555_5555_5555_5555)
                .raw(stream)
                .build();
            run(&data);
        }
    }

    #[test]
    fn moved_and_not_leader_tlv_frames_survive_fuzz_client_path() {
        let stream = sample_routing_replies();
        for (flags, pattern) in [(0u8, 0x0101_0101_0101_0101u64), (1, 0x5555_5555_5555_5555)] {
            let data = Script::new()
                .byte(1)
                .byte(flags)
                .u64(pattern)
                .raw(&stream)
                .build();
            run(&data);
        }
        // Raw ServerHello carrying CAP_MOVED and a malformed out-of-order code 13 TLV frame.
        let mut hello = Vec::new();
        frame::put_server_hello(&mut hello, &frame::ServerHello::new()).unwrap();
        let data = Script::new()
            .byte(1)
            .byte(0x80)
            .raw(&hello[frame::HEADER_LEN..])
            .build();
        run(&data);

        let bad_body = [9u8, 1, 13, 0, 0, 0, 0, 0, 1, 6, 4, 1, 1, 3, 1, 1];
        let mut bad_frame = Vec::new();
        bad_frame.extend_from_slice(&((1 + bad_body.len()) as u32).to_le_bytes());
        bad_frame.push(frame::OUTBOUND);
        bad_frame.extend_from_slice(&bad_body);
        let data = Script::new()
            .byte(1)
            .byte(0)
            .u64(0x0202_0202_0202_0202)
            .raw(&bad_frame)
            .build();
        run(&data);
    }

    #[test]
    fn attach_and_attached_frames_round_trip() {
        let mut to_srv = Vec::new();
        for partition in [0, 1, 127, 128, 16_384, u32::MAX] {
            frame::put_attach(&mut to_srv, partition).unwrap();
        }
        for (flags, pattern) in [(0u8, 0x0101_0101_0101_0101u64), (1, 0x0502_0103_0401_0201)] {
            let data = Script::new()
                .byte(0)
                .byte(flags)
                .u64(pattern)
                .raw(&to_srv)
                .build();
            run(&data);
        }

        // Malformed ATTACH frames (empty body, non-shortest varint, trailing byte, > u32::MAX).
        let bad_attaches: [&[u8]; 4] = [
            &[],
            &[0x80, 0x00],
            &[0x03, 0x00],
            &[0x80, 0x80, 0x80, 0x80, 0x10],
        ];
        for body in bad_attaches {
            let mut raw = Vec::new();
            raw.extend_from_slice(&((1 + body.len()) as u32).to_le_bytes());
            raw.push(frame::ATTACH);
            raw.extend_from_slice(body);
            let data = Script::new()
                .byte(0)
                .byte(0)
                .u64(0x0101_0101_0101_0101)
                .raw(&raw)
                .build();
            run(&data);
        }

        // Valid and edge-case ATTACHED bodies via mode 1 flags = 0x81.
        let mut ok_frame = Vec::new();
        frame::put_attached(
            &mut ok_frame,
            &frame::Attached::ok(42, FrameLimits::default().attached(128)),
        )
        .unwrap();
        let mut refused_frame = Vec::new();
        frame::put_attached(
            &mut refused_frame,
            &frame::Attached::refused(42, RefusalCode::NotFound),
        )
        .unwrap();
        let mut with_unknown_field = ok_frame[frame::HEADER_LEN..].to_vec();
        with_unknown_field.extend_from_slice(&[99, 2, 0xAA, 0xBB]);
        let unknown_code_body = [200u8, 7];
        let bad_attached: [&[u8]; 4] = [
            &[],
            &[0],
            &[0, 1, 1, 5, 0x01],
            &[0, 0x80, 0x80, 0x80, 0x80, 0x10],
        ];
        for body in [
            &ok_frame[frame::HEADER_LEN..],
            &refused_frame[frame::HEADER_LEN..],
            with_unknown_field.as_slice(),
            unknown_code_body.as_slice(),
        ]
        .into_iter()
        .chain(bad_attached)
        {
            let data = Script::new().byte(1).byte(0x81).raw(body).build();
            run(&data);
        }
    }
}
