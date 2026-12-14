//! `fuzz_h2`: HTTP/2 connections to the handler the server puts behind
//! them.
//!
//! A client speaks HTTP/2 to an `H2Carrier` with JMAP and the plain binding
//! behind it, on an edge that makes the checks of [`crate::edge`]. It sends
//! requests with any pseudo-header and field, header blocks in HEADERS and
//! CONTINUATION frames or made of any bytes, bodies in DATA frames with and
//! without padding, WebSockets over extended CONNECT, WINDOW_UPDATE,
//! RST_STREAM, SETTINGS, PING, PRIORITY and GOAWAY frames alone and in
//! floods, frames of any type, flags and length, and raw bytes, among
//! answers, pushes and the clock. The carrier's settings and the handler's
//! limits are the server's, or for some inputs ones small enough to be
//! reached. Once the connection is gone, each WebSocket that opened must have
//! been counted closed.

use zr_gateway::{Kind, Message, StreamId};
use zr_h2::{H2Carrier, H2Config, hpack};
use zr_web::ws;

use crate::edge::{Bounds, Edge, SECOND, Setup, write_answer, write_push};
use crate::input::{Input, Script, split};
use crate::web;
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 256,
};

/// What one connection may cost, for each byte of input.
const BOUNDS: Bounds = Bounds {
    drives: Linear {
        base: 400,
        per_unit: 8,
    },
    sent: Linear {
        base: 16_384,
        per_unit: 2048,
    },
};

/// The nanoseconds a run allows itself for each drive of the carrier,
/// beyond the time limit for its input's length ([`Edge::allow_time_per_drive`]):
/// ten times the 5 us a drive measured on the input whose drives make its
/// time, 2.41 s for 481,179 drives, a block of 25,271 bytes of input sent
/// through a window of one byte.
const TIME_PER_DRIVE: u64 = 50_000;

/// What a client sends first.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// Frame types (RFC 9113 section 6).
const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

// Frame flags.
const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY_FLAG: u8 = 0x20;

/// The CANCEL error code.
const CANCEL: u32 = 8;

/// Runs one input.
pub fn run(data: &[u8]) {
    let (units, allocations) = counted(|| connection(&mut Input::new(data), data.len() as u64));
    ALLOCATIONS.check("h2 allocations", allocations, units);
}

/// One frame.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The carrier's settings: the server's, or small ones.
fn config(input: &mut Input<'_>, small: bool) -> H2Config {
    if !small {
        return H2Config::default();
    }
    H2Config {
        max_concurrent_streams: 1 + u32::from(input.byte() % 8),
        initial_window_size: 1 + u32::from(input.u16()),
        connection_window_size: 65_535 + u32::from(input.u16()),
        max_header_list_size: 64 + u32::from(input.u16() % 4096),
        header_table_size: u32::from(input.u16() % 4097),
        max_header_block_size: 64 + usize::from(input.u16() % 4096),
        max_pending_output: 64 + usize::from(input.u16()),
        max_resets: 1 + u32::from(input.byte() % 16),
        reset_window: 5 * SECOND,
        max_queued_ping_acks: 1 + usize::from(input.byte() % 8),
        max_queued_settings_acks: 1 + usize::from(input.byte() % 4),
        max_empty_frames: u32::from(input.byte() % 4),
        handshake_timeout: SECOND,
        idle_timeout: 5 * SECOND,
        stream_timeout: 2 * SECOND,
        write_timeout: 3 * SECOND,
        min_rate: 1024,
        drain_time: 20 * SECOND,
        alt_svc: Some(String::from("h3=\":443\"; ma=60")),
    }
}

/// The client's end: its header compression and the streams it opened.
struct Client {
    encoder: hpack::Encoder,
    next: u32,
    opened: Vec<u32>,
}

impl Client {
    fn new(table_size: u32) -> Client {
        let mut encoder = hpack::Encoder::new();
        encoder.set_max_table_size(table_size as usize);
        Client {
            encoder,
            next: 1,
            opened: Vec::new(),
        }
    }

    /// Opens the next stream.
    fn open(&mut self) -> u32 {
        let id = self.next;
        self.next = self.next.saturating_add(2);
        if self.opened.len() == 16 {
            self.opened.remove(0);
        }
        self.opened.push(id);
        id
    }

    /// The stream of a frame: one the client opened, the connection's, the
    /// next one, or any.
    fn pick(&mut self, input: &mut Input<'_>) -> u32 {
        let b = input.byte();
        match b % 8 {
            0..=4 if !self.opened.is_empty() => self.opened[usize::from(b / 8) % self.opened.len()],
            5 => 0,
            6 => self.next,
            _ => input.u32(),
        }
    }

    /// A header block holding the fields.
    fn block(&mut self, fields: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        self.encoder.encode(
            fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
            &mut out,
        );
        out
    }
}

/// A header block in a HEADERS frame and perhaps CONTINUATION frames. A
/// byte of flags says whether it ends the stream, has padding or a
/// priority, comes in pieces and is ever ended, what it holds, and whether
/// it opens a stream or goes on any.
fn headers(client: &mut Client, input: &mut Input<'_>) -> Vec<u8> {
    let f = input.byte();
    let stream = if f & 0x80 == 0 {
        client.open()
    } else {
        client.pick(input)
    };
    let block = match (f >> 5) % 4 {
        what @ 0..=2 => {
            let fields = web::section_fields(input, what);
            client.block(&fields)
        }
        _ => input.piece().to_vec(),
    };
    let pieces = if f & 0x08 != 0 {
        split(&block, input.u64())
    } else {
        vec![&block[..]]
    };
    let (first, rest) = match pieces.split_first() {
        Some((first, rest)) => (*first, rest),
        None => (&[][..], &[][..]),
    };
    let mut flags = f & END_STREAM;
    let mut payload = Vec::new();
    let mut pad = 0;
    if f & 0x02 != 0 {
        flags |= PADDED;
        pad = input.byte();
        payload.push(pad);
    }
    if f & 0x04 != 0 {
        flags |= PRIORITY_FLAG;
        payload.extend_from_slice(&input.u32().to_be_bytes());
        payload.push(input.byte());
    }
    payload.extend_from_slice(first);
    payload.resize(payload.len() + usize::from(pad), 0);
    let ends = f & 0x10 == 0;
    if rest.is_empty() && ends {
        flags |= END_HEADERS;
    }
    let mut out = frame(HEADERS, flags, stream, &payload);
    for (i, piece) in rest.iter().enumerate() {
        let flags = if i + 1 == rest.len() && ends {
            END_HEADERS
        } else {
            0
        };
        out.extend(frame(CONTINUATION, flags, stream, piece));
    }
    out
}

/// A DATA frame holding `payload`, perhaps padded and ending its stream.
fn data(client: &mut Client, input: &mut Input<'_>, payload: &[u8]) -> Vec<u8> {
    let f = input.byte();
    let stream = client.pick(input);
    let mut flags = f & END_STREAM;
    let mut body = Vec::new();
    let pad = f >> 2;
    if f & 0x02 != 0 {
        flags |= PADDED;
        body.push(pad);
    }
    body.extend_from_slice(payload);
    if f & 0x02 != 0 {
        body.resize(body.len() + usize::from(pad), 0);
    }
    frame(DATA, flags, stream, &body)
}

/// A SETTINGS frame: an acknowledgement, perhaps with a payload it must not
/// have, or up to five settings of any identifier and value.
fn settings(input: &mut Input<'_>) -> Vec<u8> {
    let f = input.byte();
    if f & 0x80 != 0 {
        let payload = if f & 0x40 != 0 { input.piece() } else { &[] };
        return frame(SETTINGS, ACK, 0, payload);
    }
    let mut payload = Vec::new();
    for _ in 0..f % 6 {
        payload.extend_from_slice(&u16::from(input.byte() % 10).to_be_bytes());
        payload.extend_from_slice(&input.u32().to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
}

/// A PING, or its acknowledgement, perhaps of the wrong length.
fn ping(input: &mut Input<'_>) -> Vec<u8> {
    let f = input.byte();
    let payload = input.u64().to_be_bytes();
    let payload = if f & 2 == 0 {
        &payload[..]
    } else {
        &payload[..usize::from(f >> 2) % 8]
    };
    frame(PING, f & ACK, 0, payload)
}

/// Many small frames at once, of one kind: requests reset as soon as they
/// are sent, window updates, PINGs, empty DATA, empty CONTINUATION after an
/// unfinished header block, SETTINGS, PRIORITY or RST_STREAM. Returns the
/// frames and the number of requests among them.
fn flood(client: &mut Client, input: &mut Input<'_>) -> (Vec<u8>, u64) {
    let what = input.byte() % 8;
    let count = 1 + usize::from(input.byte() % 64);
    let mut out = Vec::new();
    let mut requests = 0;
    match what {
        0 => {
            let path = web::target(input);
            requests = count as u64;
            for _ in 0..count {
                let stream = client.open();
                let mut fields = web::owned(&[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "example.org"),
                ]);
                fields.push((b":path".to_vec(), path.clone()));
                let block = client.block(&fields);
                out.extend(frame(HEADERS, END_HEADERS | END_STREAM, stream, &block));
                out.extend(frame(RST_STREAM, 0, stream, &CANCEL.to_be_bytes()));
            }
        }
        1 => {
            for _ in 0..count {
                out.extend(frame(WINDOW_UPDATE, 0, 0, &1u32.to_be_bytes()));
            }
        }
        2 => {
            for i in 0..count {
                out.extend(frame(PING, 0, 0, &(i as u64).to_be_bytes()));
            }
        }
        4 => {
            let stream = client.open();
            let block = client.block(&web::owned(&[(":method", "GET")]));
            out.extend(frame(HEADERS, 0, stream, &block));
            for _ in 0..count {
                out.extend(frame(CONTINUATION, 0, stream, &[]));
            }
        }
        5 => {
            for _ in 0..count {
                out.extend(frame(SETTINGS, 0, 0, &[]));
            }
        }
        _ => {
            let stream = client.pick(input);
            for _ in 0..count {
                out.extend(match what {
                    3 => frame(DATA, 0, stream, &[]),
                    6 => frame(PRIORITY, 0, stream, &[0, 0, 0, 0, 16]),
                    _ => frame(RST_STREAM, 0, stream, &CANCEL.to_be_bytes()),
                });
            }
        }
    }
    (out, requests)
}

/// A frame of any type, flags, stream and payload, whose length may not be
/// its own.
fn raw_frame(input: &mut Input<'_>) -> Vec<u8> {
    let kind = input.byte();
    let flags = input.byte();
    let stream = input.u32();
    let payload = input.piece();
    let mut out = frame(kind, flags, stream, payload);
    if input.bool() {
        out[..3].copy_from_slice(&input.u32().to_be_bytes()[1..]);
    }
    out
}

/// Runs the connection an input describes. Returns the units of input it
/// was given: one for each byte, and one for each request of a flood.
fn connection(input: &mut Input<'_>, mut units: u64) -> u64 {
    let setup = Setup::read(input);
    let small = input.bool();
    let config = config(input, small);
    let mut client = Client::new(config.header_table_size);
    let (handler, tally) = web::handler(small);
    let carrier = H2Carrier::new(handler, config);
    let mut edge = Edge::new("h2", Box::new(carrier), &setup, false, BOUNDS, units);
    edge.allow_time_per_drive(TIME_PER_DRIVE);
    edge.start();
    let s = StreamId::SINGLE;
    if !input.bool() {
        let mut hello = PREFACE.to_vec();
        hello.extend(frame(SETTINGS, 0, 0, &[]));
        hello.extend(frame(SETTINGS, ACK, 0, &[]));
        edge.send(s, &hello);
    }
    while !input.is_empty() {
        let bytes = match input.byte() % 24 {
            op @ 0..=9 => {
                edge.common(op, input);
                continue;
            }
            10 | 11 => headers(&mut client, input),
            12 => {
                let payload = input.piece();
                data(&mut client, input, payload)
            }
            13 => {
                let payload = web::ws_frames(input, Some(web::MASK));
                data(&mut client, input, &payload)
            }
            14 => {
                let stream = client.pick(input);
                frame(WINDOW_UPDATE, 0, stream, &input.u32().to_be_bytes())
            }
            15 => {
                let stream = client.pick(input);
                let code = u32::from(input.byte() % 16);
                frame(RST_STREAM, 0, stream, &code.to_be_bytes())
            }
            16 => settings(input),
            17 => ping(input),
            18 => {
                let stream = client.pick(input);
                let on = if input.bool() { stream } else { input.u32() };
                let mut payload = on.to_be_bytes().to_vec();
                payload.push(input.byte());
                frame(PRIORITY, 0, stream, &payload)
            }
            19 => {
                let mut payload = input.u32().to_be_bytes().to_vec();
                payload.extend_from_slice(&u32::from(input.byte() % 16).to_be_bytes());
                payload.extend_from_slice(input.piece());
                frame(GOAWAY, 0, 0, &payload)
            }
            20 => {
                // Over a small window the server answers each request in
                // full before it reads the reset, as it would one sent on
                // its own, which takes a byte of input at least (D472).
                let (bytes, requests) = flood(&mut client, input);
                units += requests;
                edge.allow(requests);
                bytes
            }
            21 => raw_frame(input),
            22 => input.piece().to_vec(),
            _ => {
                edge.fin(s);
                continue;
            }
        };
        edge.send(s, &bytes);
    }
    edge.finish();
    web::check_tally(&tally);
    units
}

/// A whole conversation, after the one the carrier's own tests hold: a
/// query with padding and a priority, a command whose header block comes
/// in three frames and whose body comes in two with a PING between them
/// and trailers after, a WebSocket that subscribes, sends a command and
/// closes, a command given up half way, a frame of no known type, settings
/// of no known identifier, an event stream, a blob, a health check and a
/// GOAWAY.
fn conversation() -> Vec<u8> {
    let mut encoder = hpack::Encoder::new();
    let mut block = |fields: &[(&str, &str)]| {
        let mut out = Vec::new();
        encoder.encode(
            fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut out,
        );
        out
    };
    let request = |method, path| {
        [
            (":method", method),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ]
    };
    let settings = |values: &[(u16, u32)]| {
        let mut payload = Vec::new();
        for (id, value) in values {
            payload.extend_from_slice(&id.to_be_bytes());
            payload.extend_from_slice(&value.to_be_bytes());
        }
        frame(SETTINGS, 0, 0, &payload)
    };
    let mut bytes = PREFACE.to_vec();
    bytes.extend(settings(&[(2, 0), (4, 70_000), (6, 1 << 16)]));
    bytes.extend(frame(SETTINGS, ACK, 0, &[]));
    bytes.extend(frame(WINDOW_UPDATE, 0, 0, &(1u32 << 20).to_be_bytes()));

    let mut payload = vec![7, 0, 0, 0, 0, 15];
    payload.extend(block(&request("GET", "/q/balance?key=acct-1")));
    payload.extend([0; 7]);
    let flags = END_STREAM | END_HEADERS | PADDED | PRIORITY_FLAG;
    bytes.extend(frame(HEADERS, flags, 1, &payload));

    let mut fields = request("POST", "/c/open?key=acct-1").to_vec();
    fields.extend([
        ("content-type", "text/plain"),
        ("content-length", "11"),
        ("te", "trailers"),
    ]);
    let head = block(&fields);
    let (first, rest) = head.split_at(head.len() / 3);
    let (second, third) = rest.split_at(rest.len() / 2);
    bytes.extend(frame(HEADERS, 0, 3, first));
    bytes.extend(frame(CONTINUATION, 0, 3, second));
    bytes.extend(frame(CONTINUATION, END_HEADERS, 3, third));
    let mut padded = vec![20];
    padded.extend_from_slice(b"hello ");
    padded.extend([0; 20]);
    bytes.extend(frame(DATA, PADDED, 3, &padded));
    bytes.extend(frame(PING, 0, 0, b"pingpong"));
    bytes.extend(frame(DATA, 0, 3, b"world"));
    let trailers = block(&[("x-checksum", "0b5e")]);
    bytes.extend(frame(HEADERS, END_HEADERS | END_STREAM, 3, &trailers));

    bytes.extend(frame(PRIORITY, 0, 5, &[0, 0, 0, 0, 200]));
    bytes.extend(frame(HEADERS, END_HEADERS, 5, &block(&web::CONNECT)));
    let mut frames = Vec::new();
    for message in [
        Message::subscribe(1, "room"),
        Message::command(2, "open", "k", "p"),
    ] {
        let mut encoded = Vec::new();
        zr_gateway::codec::encode_message(&message, &mut encoded);
        ws::encode_message(&mut frames, &encoded, true, Some(web::MASK));
    }
    bytes.extend(frame(DATA, 0, 5, &frames));
    bytes.extend(frame(WINDOW_UPDATE, 0, 5, &1000u32.to_be_bytes()));
    let mut close = Vec::new();
    ws::encode_close(&mut close, Some(1000), "done", Some(web::MASK));
    bytes.extend(frame(DATA, END_STREAM, 5, &close));

    let mut fields = request("POST", "/c/open?key=acct-2").to_vec();
    fields.push(("content-length", "100"));
    bytes.extend(frame(HEADERS, END_HEADERS, 7, &block(&fields)));
    bytes.extend(frame(DATA, 0, 7, b"only this much"));
    bytes.extend(frame(RST_STREAM, 0, 7, &CANCEL.to_be_bytes()));

    bytes.extend(frame(0x5a, 0xff, 0, b"a frame of no known type"));
    bytes.extend(settings(&[(4, 65_535), (0x77, 7)]));
    let mut fields = request("GET", "/sub?key=room").to_vec();
    fields.push(("accept", "text/event-stream"));
    bytes.extend(frame(HEADERS, END_HEADERS | END_STREAM, 9, &block(&fields)));
    bytes.extend(frame(
        HEADERS,
        END_HEADERS,
        11,
        &block(&request("POST", "/blobs")),
    ));
    bytes.extend(frame(DATA, END_STREAM, 11, b"blob"));
    let health = block(&request("GET", "/healthz"));
    bytes.extend(frame(HEADERS, END_HEADERS | END_STREAM, 13, &health));
    let mut goaway = 13u32.to_be_bytes().to_vec();
    goaway.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend(frame(GOAWAY, 0, 0, &goaway));
    bytes
}

/// Answers for what the conversation asks of the backend, in the order it
/// asks.
fn answer_conversation(script: &mut Script) {
    write_answer(script, Some(Kind::Query), b"balance");
    write_answer(script, Some(Kind::Command), b"opened");
    write_answer(script, Some(Kind::Subscribe), b"");
    write_answer(script, Some(Kind::Command), b"ok");
    write_answer(script, Some(Kind::Subscribe), b"");
    write_answer(script, None, b"");
    write_push(script, b"news");
}

/// The inputs the corpus starts from: the conversation of the carrier's
/// tests, with the server's settings and small ones, and connections
/// written from the input with each kind of frame.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let mut script = Script::new();
    script.byte(0).byte(0).byte(1);
    script.byte(22).piece(&conversation());
    answer_conversation(&mut script);
    seeds.push(script.build());

    let mut script = Script::new();
    script.byte(0).byte(1);
    script
        .byte(4)
        .u16(4096)
        .u16(0)
        .u16(2048)
        .u16(64)
        .u16(4096)
        .u16(512);
    script.byte(3).byte(2).byte(1).byte(2);
    script.byte(1);
    script.byte(22).piece(&conversation());
    answer_conversation(&mut script);
    seeds.push(script.build());

    // Requests written from the input: a query, a command with a body, a
    // WebSocket with a subscription on it, and trailers in pieces.
    let mut script = Script::new();
    script.byte(0).byte(0).byte(0);
    script.byte(10).byte(0x01).byte(0).byte(0).byte(1).byte(0);
    script.byte(10).byte(0x00).byte(0).byte(1).byte(0).byte(2);
    script.byte(0x00).byte(0x0c);
    script.byte(12).piece(b"abcd").byte(0x01).byte(8);
    write_answer(&mut script, Some(Kind::Query), b"balance");
    write_answer(&mut script, Some(Kind::Command), b"opened");
    script.byte(10).byte(0x20).byte(0);
    script.byte(13).byte(0);
    crate::values::write_message(&mut script, &Message::subscribe(1, "room"));
    script.byte(0).byte(16);
    write_answer(&mut script, Some(Kind::Subscribe), b"");
    write_push(&mut script, b"pushed");
    script.byte(13).byte(3).piece(b"ping").byte(0).byte(16);
    script
        .byte(10)
        .byte(0x0a)
        .byte(0)
        .byte(1)
        .byte(0)
        .byte(0x10)
        .byte(0);
    script.u64(0x0302_0103).byte(5);
    script.byte(12).piece(b"body").byte(0).byte(24);
    script
        .byte(11)
        .byte(0xc9)
        .byte(24)
        .byte(1)
        .byte(0x00)
        .byte(0x0f);
    script.u64(0x0101_0101_0101_0101);
    seeds.push(script.build());

    // Flow control, settings, pings, priorities, floods and frames of any
    // kind.
    let mut script = Script::new();
    script.byte(0).byte(0).byte(0);
    script
        .byte(16)
        .byte(3)
        .byte(1)
        .u32(0)
        .byte(4)
        .u32(1 << 31)
        .byte(5)
        .u32(16_383);
    script.byte(16).byte(0x80);
    script.byte(14).byte(5).u32(0x7fff_ffff);
    script.byte(14).byte(5).u32(1);
    script.byte(17).byte(0).u64(42);
    script.byte(17).byte(0x0e).u64(42);
    script.byte(10).byte(0x00).byte(0).byte(0).byte(8).byte(0);
    script.byte(18).byte(0).byte(1).byte(0);
    script.byte(15).byte(0).byte(8);
    script.byte(20).byte(0).byte(31).byte(8);
    script.byte(20).byte(2).byte(63);
    script.byte(20).byte(4).byte(20);
    script
        .byte(21)
        .byte(5)
        .byte(4)
        .u32(1)
        .piece(b"pushed back")
        .byte(0);
    script
        .byte(21)
        .byte(0)
        .byte(0)
        .u32(1)
        .piece(b"")
        .byte(1)
        .u32(0x00ff_ffff);
    script.byte(19).u32(0).byte(0).piece(b"bye");
    seeds.push(script.build());

    seeds.push(long_send());
    seeds
}

/// A request with a long header block, then a frame of no known type, sent
/// at once through a window of one byte, so that the server reads them a
/// byte at a time.
fn long_send() -> Vec<u8> {
    let mut client = Client::new(4096);
    let mut fields = web::owned(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.org"),
        (":path", "/"),
    ]);
    let long: Vec<u8> = (0..6000u32).map(|i| b'a' + (i % 26) as u8).collect();
    fields.push((b"x-long".to_vec(), long));
    let mut bytes = frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        client.open(),
        &client.block(&fields),
    );
    bytes.extend(frame(0x20, 0, 0, &[0x5a; 4000]));
    let mut script = Script::new();
    script.byte(0x04).byte(0).byte(0).byte(0);
    script.byte(22).piece(&bytes);
    script.build()
}

#[cfg(test)]
mod tests {
    use super::{TIME_PER_DRIVE, connection, long_send, run};
    use crate::input::Input;
    use crate::work;

    /// Through a window of one byte each byte the server reads takes a
    /// drive, so that the time of such a run follows its drives, not the
    /// length of its input: the run allows itself time for each drive, so
    /// for one at least for each byte of the frames it sends, which are all
    /// of the input but the eight bytes that set up the connection and hold
    /// the frames as one piece.
    #[test]
    fn a_block_sent_through_a_window_of_one_byte_is_allowed_time_for_each_drive() {
        let data = long_send();
        let frames = data.len() as u64 - 8;
        let allowed = work::allowed(&data, run);
        assert_eq!(
            allowed % TIME_PER_DRIVE,
            0,
            "the run allows itself time for whole drives"
        );
        let drives = allowed / TIME_PER_DRIVE;
        assert!(
            drives >= frames,
            "{frames} bytes of frames sent through a window of one byte, and the run allowed \
             itself time for {drives} drives"
        );
    }

    /// The shape of the two slow inputs of a run of a million: a block of
    /// frames sent at once through a window of one byte. The client moved
    /// all it had yet to send for each byte written, so that 25,271 bytes
    /// of input, 481,082 bytes of frames, took 3.4 s, most of it moving
    /// 115.6 GB; the edge checks that it moves each byte once at most.
    #[test]
    fn a_block_sent_through_a_window_of_one_byte_is_moved_once_at_most() {
        let data = long_send();
        let units = connection(&mut Input::new(&data), data.len() as u64);
        assert_eq!(units, data.len() as u64);
    }

    /// Floods of requests over a window of one byte, whose requests the
    /// server answers in full before it reads their resets. Until each
    /// request of a flood counted as a byte of input, the first input here,
    /// eight bytes for a flood of 64 requests for the JMAP session, made the
    /// server send more than its bound for eight bytes, and the last, 32
    /// floods of 64 requests to open a command in 132 bytes, made it
    /// allocate more than its bound for 132 (D472).
    #[test]
    fn floods_of_requests_answered_in_full_stay_within_the_bounds() {
        run(&[0x04, 0x00, 0x00, 0x00, 0xec, 0x30, 0x3f, 0x0a]);
        for (route, floods) in [(0x0a, 8), (0x05, 8), (0x80, 32)] {
            let mut data = vec![0x04, 0x00, 0x00, 0x00];
            for _ in 0..floods {
                data.extend_from_slice(&[0xec, 0x30, 0xff, route]);
            }
            run(&data);
        }
    }
}
