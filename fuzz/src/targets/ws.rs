//! `fuzz_ws`: the WebSocket framing and the server end of a WebSocket.
//!
//! The first byte picks one of three runs.
//!
//! - The decoder, of either end: bytes go in whole and in pieces, and both
//!   must give the same events and the same error. It never holds more than
//!   a message and a control frame, a message is never over the limit and
//!   text is UTF-8, nothing comes after a Close, and each event, written
//!   again, reads back the same.
//! - The server end: the same bytes whole and in pieces give the same
//!   messages and the same frames back, which are only pongs and one Close,
//!   with nothing after it.
//! - A WebSocket opened over HTTP/1.1 on an edge ([`crate::edge`]), and the
//!   frames a client sends on it among answers, pushes and the clock.

use zr_gateway::{Kind, Message, StreamId};
use zr_h1::{H1Carrier, H1Config};
use zr_web::ws::{self, Decoder, MAX_CONTROL_PAYLOAD, Received, ServerSocket, WsError, WsEvent};

use crate::edge::{Bounds, Edge, Setup, write_answer, write_push};
use crate::input::{Input, Script, split};
use crate::web;
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 64,
};

/// What one connection may cost, for each byte of input.
const BOUNDS: Bounds = Bounds {
    drives: Linear {
        base: 400,
        per_unit: 8,
    },
    sent: Linear {
        base: 16_384,
        per_unit: 512,
    },
};

/// Runs one input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        let mut input = Input::new(data);
        match input.byte() % 3 {
            0 => decoder(&mut input),
            1 => server(&mut input),
            _ => socket(&mut input, data.len() as u64),
        }
    });
    ALLOCATIONS.check("ws allocations", allocations, data.len() as u64);
}

/// The largest message, from the input: up to 64 KiB, or with no limit.
fn max_message(input: &mut Input<'_>) -> usize {
    match input.u16() {
        0 => usize::MAX,
        n => usize::from(n),
    }
}

type Decoded = (Vec<WsEvent>, Option<WsError>);

/// Decodes the pieces one after another, as they would arrive.
fn decode_all(masked: bool, max: usize, pieces: &[&[u8]]) -> Decoded {
    let mut decoder = if masked {
        Decoder::server(max)
    } else {
        Decoder::client(max)
    };
    let mut events = Vec::new();
    for piece in pieces {
        let mut rest = *piece;
        loop {
            let result = decoder.decode(&mut rest);
            assert!(
                decoder.held() <= max.saturating_add(MAX_CONTROL_PAYLOAD),
                "the decoder holds {} bytes",
                decoder.held()
            );
            match result {
                Ok(Some(event)) => {
                    if let WsEvent::Close { .. } = event {
                        assert!(decoder.is_closed(), "a Close closes the decoder");
                    }
                    events.push(event);
                }
                Ok(None) => break,
                Err(error) => {
                    assert!(decoder.is_closed(), "an error closes the decoder");
                    let mut more: &[u8] = b"\x82\x80\0\0\0\0";
                    assert_eq!(decoder.decode(&mut more), Err(error), "an error stays");
                    return (events, Some(error));
                }
            }
        }
        assert!(
            rest.is_empty(),
            "the decoder asks for more with {} bytes left",
            rest.len()
        );
    }
    (events, None)
}

fn decoder(input: &mut Input<'_>) {
    let masked = input.bool();
    let max = max_message(input);
    let pattern = input.u64();
    let bytes = input.rest();
    let whole = decode_all(masked, max, &[bytes]);
    let pieces = decode_all(masked, max, &split(bytes, pattern));
    assert_eq!(whole, pieces, "frames whole and in pieces");
    let (events, _) = whole;
    if let Some(at) = events
        .iter()
        .position(|e| matches!(e, WsEvent::Close { .. }))
    {
        assert_eq!(at + 1, events.len(), "nothing comes after a Close");
    }
    let mask = masked.then_some(web::MASK);
    for event in events {
        let mut out = Vec::new();
        match &event {
            WsEvent::Message { data, binary } => {
                assert!(data.len() <= max, "a message of {} bytes", data.len());
                if !binary {
                    assert!(std::str::from_utf8(data).is_ok(), "text is UTF-8");
                }
                ws::encode_message(&mut out, data, *binary, mask);
            }
            WsEvent::Ping(payload) => ws::encode_ping(&mut out, payload, mask),
            WsEvent::Pong(payload) => ws::encode_pong(&mut out, payload, mask),
            WsEvent::Close { code, reason } => {
                if let Some(code) = code {
                    assert!(ws::is_valid_close_code(*code), "close code {code}");
                } else {
                    assert!(reason.is_empty(), "a reason without a code");
                }
                ws::encode_close(&mut out, *code, reason, mask);
            }
        }
        let (again, error) = decode_all(masked, max, &[&out]);
        assert_eq!(error, None, "{event:?} written again reads back");
        assert_eq!(again, [event]);
    }
}

type Served = (Vec<Received>, Vec<u8>);

/// Gives the pieces to the server end one after another.
fn serve_all(max: usize, pieces: &[&[u8]]) -> Served {
    let mut socket = ServerSocket::new(max);
    let mut received = Vec::new();
    let mut reply = Vec::new();
    for piece in pieces {
        let mut rest = *piece;
        while let Some(got) = socket.receive(&mut rest, &mut reply) {
            if let Received::Closed { .. } = got {
                assert!(
                    socket.is_over() && socket.close_sent(),
                    "the end is over once closed"
                );
                let mut out = Vec::new();
                assert!(
                    !socket.send(b"late", true, &mut out),
                    "nothing is sent after a Close"
                );
                socket.ping(b"late", &mut out);
                socket.close(1000, "again", &mut out);
                assert!(out.is_empty(), "nothing is written after a Close");
            }
            received.push(got);
        }
        assert!(
            rest.is_empty(),
            "the socket asks for more with {} bytes left",
            rest.len()
        );
    }
    (received, reply)
}

fn server(input: &mut Input<'_>) {
    let max = max_message(input);
    let pattern = input.u64();
    let bytes = input.rest();
    let whole = serve_all(max, &[bytes]);
    let pieces = serve_all(max, &split(bytes, pattern));
    assert_eq!(whole, pieces, "frames whole and in pieces");
    let (received, reply) = whole;
    if let Some(at) = received
        .iter()
        .position(|r| matches!(r, Received::Closed { .. }))
    {
        assert_eq!(at + 1, received.len(), "nothing comes after the end");
    }
    for got in &received {
        if let Received::Message { data, binary } = got {
            assert!(data.len() <= max, "a message of {} bytes", data.len());
            if !binary {
                assert!(std::str::from_utf8(data).is_ok(), "text is UTF-8");
            }
        }
    }
    // What the server end wrote back: pongs, and at most one Close, last.
    let (frames, error) = decode_all(false, usize::MAX, &[&reply]);
    assert_eq!(error, None, "the frames written back are well formed");
    for (i, frame) in frames.iter().enumerate() {
        match frame {
            WsEvent::Pong(_) => {}
            WsEvent::Close { .. } => assert_eq!(i + 1, frames.len(), "the Close is last"),
            other => panic!("the server end wrote {other:?}"),
        }
    }
}

fn socket(input: &mut Input<'_>, units: u64) {
    let setup = Setup::read(input);
    let small = input.bool();
    let (handler, tally) = web::handler(small);
    let carrier = H1Carrier::new(handler, H1Config::default());
    let mut edge = Edge::new("ws", Box::new(carrier), &setup, false, BOUNDS, units);
    edge.start();
    let s = StreamId::SINGLE;
    if !input.bool() {
        edge.send(s, web::UPGRADE.as_bytes());
    }
    while !input.is_empty() {
        match input.byte() % 16 {
            op @ 0..=9 => edge.common(op, input),
            10..=13 => edge.send(s, &web::ws_frames(input, Some(web::MASK))),
            14 => edge.fin(s),
            _ => edge.send(s, input.piece()),
        }
    }
    edge.finish();
    web::check_tally(&tally);
}

/// Frames a client sends: messages for the gateway, text, a ping, a message
/// in fragments with a ping among them, and a Close.
fn client_frames(mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut bytes = Vec::new();
    for message in [
        Message::subscribe(1, "room"),
        Message::command(2, "open", "k", "p"),
    ] {
        let mut encoded = Vec::new();
        zr_gateway::codec::encode_message(&message, &mut encoded);
        ws::encode_message(&mut bytes, &encoded, true, mask);
    }
    ws::encode_message(&mut bytes, "héllo".as_bytes(), false, mask);
    ws::encode_ping(&mut bytes, b"are you there", mask);
    ws::encode_frame(&mut bytes, false, ws::Opcode::Text, b"in ", mask);
    ws::encode_ping(&mut bytes, b"", mask);
    ws::encode_frame(&mut bytes, true, ws::Opcode::Continuation, b"pieces", mask);
    ws::encode_message(&mut bytes, &[0x5a; 300], true, mask);
    ws::encode_close(&mut bytes, Some(1000), "done", mask);
    bytes
}

/// The inputs the corpus starts from, built from the frames of the
/// handler's tests.
pub fn seeds() -> Vec<Vec<u8>> {
    let masked = client_frames(Some(web::MASK));
    let unmasked = client_frames(None);
    let mut seeds = vec![
        Script::new()
            .byte(0)
            .byte(1)
            .u16(0)
            .u64(0x0101_0101_0101_0101)
            .raw(&masked)
            .build(),
        Script::new()
            .byte(0)
            .byte(1)
            .u16(64)
            .u64(0x0703_0a01_0205_0004)
            .raw(&masked)
            .build(),
        Script::new()
            .byte(0)
            .byte(0)
            .u16(0)
            .u64(0x0002_0300_0901_0105)
            .raw(&unmasked)
            .build(),
        Script::new()
            .byte(1)
            .u16(0)
            .u64(0x0101_0101_0101_0101)
            .raw(&masked)
            .build(),
        Script::new()
            .byte(1)
            .u16(100)
            .u64(0x0703_0a01_0205_0004)
            .raw(&masked)
            .build(),
    ];
    // The WebSocket over HTTP/1.1: a subscription pushed to, a command, the
    // frames, and the server's answers.
    let mut script = Script::new();
    script.byte(2).byte(0).byte(0).byte(0);
    script.byte(15).piece(&masked);
    write_answer(&mut script, Some(Kind::Subscribe), b"");
    write_answer(&mut script, Some(Kind::Command), b"ok");
    write_push(&mut script, b"pushed");
    seeds.push(script.build());
    let mut script = Script::new();
    script.byte(2).byte(0).byte(1).byte(0);
    script.byte(10).byte(0);
    crate::values::write_message(&mut script, &Message::subscribe(1, "room"));
    write_answer(&mut script, Some(Kind::Subscribe), b"");
    script.byte(11).byte(2).piece(b"text that is not a message");
    script
        .byte(12)
        .byte(6)
        .byte(1)
        .byte(1)
        .u64(0x0302_0104)
        .piece(&[7; 40]);
    script
        .byte(13)
        .byte(7)
        .byte(0x88)
        .byte(0)
        .byte(0)
        .piece(&[0x03, 0xe8, b'o', b'k']);
    seeds.push(script.build());
    seeds
}
