//! `fuzz_h1`: HTTP/1.1 connections to the handler the server puts behind
//! them.
//!
//! A client sends requests to an `H1Carrier` with JMAP and the plain
//! binding behind it, on an edge that makes the checks of
//! [`crate::edge`]: requests written from the input with any method, target,
//! fields and body, bodies with a length or in chunks with trailers, pieces
//! of HTTP from a list strung together, WebSocket frames, raw bytes and a
//! half-close, among answers, pushes and the clock. The carrier's settings
//! and the handler's limits are the server's, or for some inputs ones small
//! enough to be reached. Once the connection is gone, each WebSocket that
//! opened must have been counted closed.

use zr_gateway::{Kind, Message, StreamId};
use zr_h1::{H1Carrier, H1Config};

use crate::edge::{Bounds, Edge, SECOND, Setup, write_advance, write_answer, write_push};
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

/// Pieces of HTTP/1.1 that requests are made of, right and wrong.
const WORDS: [&[u8]; 32] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"/",
    b"/c/open",
    b"/q/balance?key=k",
    b"/ws",
    b"/sub?key=room",
    b" HTTP/1.1",
    b" HTTP/1.0",
    b"\r\n",
    b"\r\n\r\n",
    b"\n",
    b"\r",
    b"Host: h",
    b"Host:",
    b"Content-Length: ",
    b"Transfer-Encoding: chunked",
    b"Transfer-Encoding: ",
    b"Connection: close",
    b"Expect: 100-continue",
    b"Upgrade: websocket",
    b"Connection: upgrade",
    b": ",
    b":",
    b" ",
    b"\t",
    b",",
    b";",
    b"0",
    b"5",
    b"ffffffffffffffff",
];

/// Runs one input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| connection(&mut Input::new(data), data.len() as u64));
    ALLOCATIONS.check("h1 allocations", allocations, data.len() as u64);
}

/// The carrier's settings: the server's, or small ones.
fn config(input: &mut Input<'_>, small: bool) -> H1Config {
    if !small {
        return H1Config::default();
    }
    H1Config {
        max_head_bytes: 64 + usize::from(input.u16() % 4096),
        max_headers: 1 + usize::from(input.byte() % 16),
        head_timeout: SECOND,
        body_timeout: 2 * SECOND,
        idle_timeout: 5 * SECOND,
        write_timeout: 3 * SECOND,
        max_pending_output: 64 + usize::from(input.u16()),
        alt_svc: Some(String::from("h3=\":443\"; ma=60")),
        ..H1Config::default()
    }
}

fn connection(input: &mut Input<'_>, units: u64) {
    let setup = Setup::read(input);
    let small = input.bool();
    let config = config(input, small);
    let (handler, tally) = web::handler(small);
    let carrier = H1Carrier::new(handler, config);
    let mut edge = Edge::new("h1", Box::new(carrier), &setup, false, BOUNDS, units);
    edge.start();
    let s = StreamId::SINGLE;
    while !input.is_empty() {
        match input.byte() % 16 {
            op @ 0..=9 => edge.common(op, input),
            10 | 11 => edge.send(s, &request(input)),
            12 => edge.send(s, &web::ws_frames(input, Some(web::MASK))),
            13 => {
                let mut bytes = Vec::new();
                for _ in 0..input.byte() % 16 {
                    bytes.extend_from_slice(WORDS[usize::from(input.byte()) % WORDS.len()]);
                }
                edge.send(s, &bytes);
            }
            14 => edge.fin(s),
            _ => edge.send(s, input.piece()),
        }
    }
    edge.finish();
    web::check_tally(&tally);
}

/// A request: a byte of flags, the method, the target, the fields and the
/// body.
fn request(input: &mut Input<'_>) -> Vec<u8> {
    let flags = input.byte();
    let mut out = web::method(input);
    out.push(b' ');
    out.extend(web::target(input));
    out.extend_from_slice(if flags & 1 == 0 {
        b" HTTP/1.1\r\n"
    } else {
        b" HTTP/1.0\r\n"
    });
    if flags & 2 == 0 {
        out.extend_from_slice(b"Host: example.org\r\n");
    }
    for _ in 0..input.byte() % 8 {
        let (name, value) = web::field(input);
        out.extend(name);
        out.extend_from_slice(b": ");
        out.extend(value);
        out.extend_from_slice(b"\r\n");
    }
    let body = input.piece();
    match (flags >> 2) % 4 {
        0 => out.extend_from_slice(b"\r\n"),
        1 => {
            out.extend(format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes());
            out.extend_from_slice(body);
        }
        2 => {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            for chunk in split(body, input.u64()) {
                out.extend(format!("{:x}\r\n", chunk.len()).into_bytes());
                out.extend_from_slice(chunk);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n");
            if flags & 0x10 != 0 {
                out.extend_from_slice(b"X-Checksum: 0b5e\r\n");
            }
            out.extend_from_slice(b"\r\n");
        }
        _ => {
            // A length that need not be the body's.
            out.extend(format!("Content-Length: {}\r\n\r\n", input.u16()).into_bytes());
            out.extend_from_slice(body);
        }
    }
    out
}

/// What the end-to-end tests send on one connection: one of everything,
/// without waiting for any answer.
fn session() -> Vec<u8> {
    let requests = [
        "POST /c/open?key=acct-1 HTTP/1.1\r\nHost: example.org\r\nContent-Length: 7\r\n\r\npayload",
        "GET /q/balance?key=acct-1&p=%7B%7D&after=2:9 HTTP/1.1\r\nHost: example.org\r\n\r\n",
        "POST /q/search HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n\
         3\r\nnee\r\n3\r\ndle\r\n0\r\n\r\n",
        "POST /blobs HTTP/1.1\r\nHost: example.org\r\nContent-Length: 4\r\n\r\nblob",
        "GET /sub?key=room HTTP/1.1\r\nHost: example.org\r\nAccept: text/event-stream\r\n\r\n",
    ];
    let mut bytes: Vec<u8> = requests.concat().into_bytes();
    bytes.extend_from_slice(web::UPGRADE.as_bytes());
    for message in [
        Message::subscribe(1, "room"),
        Message::command(2, "open", "k", "p"),
    ] {
        let mut encoded = Vec::new();
        zr_gateway::codec::encode_message(&message, &mut encoded);
        zr_web::ws::encode_message(&mut bytes, &encoded, true, Some(web::MASK));
    }
    zr_web::ws::encode_close(&mut bytes, Some(1000), "", Some(web::MASK));
    bytes
}

/// Requests from the carrier's own tests, sent as they are.
const REQUESTS: [&[u8]; 8] = [
    b"GET /healthz HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\nAccept: */*\r\n\r\n",
    b"POST /c/echo?key=a HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\nContent-Length: 13\r\n\r\nHello, world!",
    b"POST /q/echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nMozilla\r\n11;ext=1\r\nDeveloper Network\r\n0\r\nExpires: never\r\n\r\n",
    b"POST /c/echo HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nbody",
    b"HEAD /healthz HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    b"GET /sub?key=k HTTP/1.0\r\n\r\n",
    b"GET /healthz HTTP/1.1\r\nHost: a\r\n\r\nPOST /c/echo HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhiGET /q/x HTTP/1.1\r\nHost: a\r\n\r\n",
    b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
];

/// The inputs the corpus starts from, built from what the carrier's and the
/// handler's tests send.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // The whole session, every request answered, the event stream pushed to
    // and ended, and the WebSocket's messages answered.
    for small in [false, true] {
        let mut script = Script::new();
        script.byte(0).byte(u8::from(small));
        if small {
            script.u16(2048).byte(12).u16(1024);
        }
        script.byte(15).piece(&session());
        write_answer(&mut script, Some(Kind::Command), b"one");
        write_answer(&mut script, Some(Kind::Query), b"two");
        write_answer(&mut script, Some(Kind::Query), b"three");
        write_answer(&mut script, None, b"");
        write_answer(&mut script, Some(Kind::Subscribe), b"");
        write_push(&mut script, b"four");
        script.byte(3).byte(0).byte(4).piece(b"moved").u32(0);
        write_answer(&mut script, Some(Kind::Subscribe), b"");
        write_answer(&mut script, Some(Kind::Command), b"ok");
        write_advance(&mut script, 20);
        seeds.push(script.build());
    }
    for request in REQUESTS {
        let mut script = Script::new();
        script.byte(0).byte(0).byte(15).piece(request);
        write_answer(&mut script, Some(Kind::Command), b"done");
        write_answer(&mut script, Some(Kind::Query), b"answer");
        seeds.push(script.build());
    }
    // Requests written from the input: a command with a body, a chunked
    // query with trailers, and an upgrade followed by frames.
    let mut script = Script::new();
    script.byte(0).byte(0);
    script
        .byte(10)
        .byte(4)
        .byte(1)
        .byte(0)
        .byte(2)
        .byte(0x00)
        .byte(0x05);
    script.piece(b"{\"amount\":5}");
    script
        .byte(10)
        .byte(0x18)
        .byte(1)
        .byte(2)
        .byte(1)
        .byte(0x0d);
    script.piece(b"needle in a haystack").u64(0x0305_0102_0407);
    write_answer(&mut script, Some(Kind::Command), b"ok");
    write_answer(&mut script, Some(Kind::Query), b"found");
    script.byte(10).byte(0).byte(0).byte(5).byte(5);
    for field in [7, 8, 9, 10, 11] {
        script.byte(field);
    }
    script.piece(b"");
    script.byte(12).byte(0);
    crate::values::write_message(&mut script, &Message::subscribe(1, "room"));
    write_answer(&mut script, Some(Kind::Subscribe), b"");
    write_push(&mut script, b"pushed");
    script.byte(12).byte(3).piece(b"ping");
    script
        .byte(12)
        .byte(6)
        .byte(0)
        .byte(1)
        .u64(0x0102_0304)
        .piece(b"in pieces");
    script.byte(12).byte(5).u16(1000).byte(1).piece(b"bye");
    seeds.push(script.build());
    // Pieces of HTTP strung together, and a half-close.
    let mut script = Script::new();
    script.byte(0).byte(0);
    script.byte(13).byte(9);
    for word in [1, 4, 8, 10, 14, 10, 16, 30, 11] {
        script.byte(word);
    }
    script.byte(15).piece(b"hello");
    script.byte(14);
    seeds.push(script.build());
    seeds
}
