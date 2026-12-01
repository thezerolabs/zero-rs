//! `fuzz_wire_frame`: the framing of the native protocol, its client codec
//! and its carrier.
//!
//! The first byte picks one of three runs.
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

use bytes::Bytes;
use zr_core::Lsn;
use zr_gateway::{Kind, Message, Outbound, Reply, StreamId};
use zr_wire::frame::{self, Direction, Frame, FrameDecoder, FrameError, FrameLimits};
use zr_wire::{ClientCodec, ClientConfig, ClientError, ClientEvent, ClientFrame, PREFACE};
use zr_wire::{WireCarrier, WireConfig};

use crate::edge::{Bounds, Edge, SECOND, Setup};
use crate::input::{Input, Script, split};
use crate::values;
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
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
    let ((), allocations) = counted(|| {
        let mut input = Input::new(data);
        match input.byte() % 3 {
            0 => to_server(&mut input),
            1 => to_client(&mut input),
            _ => carrier(&mut input, data.len() as u64),
        }
    });
    ALLOCATIONS.check("wire allocations", allocations, data.len() as u64);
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

fn to_client(input: &mut Input<'_>) {
    let config = ClientConfig {
        limits: limits(input.byte()),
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
        frame::put_outbound(&mut out, &outbound, usize::MAX).expect("an outbound can be written");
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
    }
}

fn carrier(input: &mut Input<'_>, units: u64) {
    let setup = Setup::read(input);
    let config = config(input);
    let mut edge = Edge::new(
        "wire",
        Box::new(WireCarrier::new(config)),
        &setup,
        false,
        BOUNDS,
        units,
    );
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
        Reply::Subscribed { position },
        Reply::Push {
            topic: Bytes::from_static(b"topic"),
            position,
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

/// Answers the first request waiting, as [`Edge::answer`] reads it, with a
/// body for a reply that has one.
fn answer(script: &mut Script, kind: Option<Kind>, body: &[u8]) {
    script.byte(0).byte(0).byte(0);
    match kind {
        Some(Kind::Command) => {
            script.byte(0).u16(7).piece(body);
        }
        Some(Kind::Query) => {
            script.u16(7).piece(body);
        }
        Some(Kind::Subscribe) => {
            script.u16(7);
        }
        Some(Kind::Signal | Kind::Unsubscribe) => {}
        // A blob stored, then one loaded.
        None if body.is_empty() => {
            script.u64(0x1111);
        }
        None => {
            script.piece(body);
        }
    }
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
    seeds
}
