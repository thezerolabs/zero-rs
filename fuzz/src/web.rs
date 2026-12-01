//! What the HTTP and WebSocket targets share: the handler the server puts
//! behind each connection, the parts of requests, and the frames a client
//! sends on a WebSocket.

use std::sync::Arc;

use zr_gateway::codec::encode_message;
use zr_jmap::{JmapBinding, JmapConfig, JsonObject};
use zr_web::ws::{self, Opcode};
use zr_web::{GatewayHandler, PlainBinding, Router, WebLimits, WebTally};

use crate::edge::SECOND;
use crate::input::{Input, split};
use crate::values;

/// The mask of the frames the client sends.
pub const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

/// The key of the opening handshake in RFC 6455 section 1.3.
pub const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// The request that opens a WebSocket over HTTP/1.1, as a browser sends it.
pub const UPGRADE: &str = "GET /ws HTTP/1.1\r\nHost: example.org\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Protocol: zr.v1\r\nSec-WebSocket-Version: 13\r\n\
    Authorization: Bearer t0ken\r\n\r\n";

/// The settings of the JMAP binding: the defaults with the mail capability,
/// or for some inputs limits small enough to be reached.
pub fn jmap_config(small: bool) -> JmapConfig {
    let mut config = JmapConfig {
        state: String::from("75128aab4b1b"),
        ..JmapConfig::default()
    };
    config
        .capabilities
        .insert(String::from("urn:ietf:params:jmap:mail"), JsonObject::new());
    if small {
        config.max_size_request = 512;
        config.max_calls_in_request = 3;
        config.max_depth = 8;
    }
    config
}

/// The handler of one connection, with the bindings the server mounts, its
/// own first and then the plain one: here JMAP and the plain binding. Its
/// limits are the server's, or for some inputs ones small enough to be
/// reached. Its WebSockets are counted in the tally returned.
pub fn handler(small: bool) -> (GatewayHandler, Arc<WebTally>) {
    let router = Router::new()
        .mount(Arc::new(JmapBinding::new(jmap_config(small))))
        .mount(Arc::new(PlainBinding::default()));
    let limits = if small {
        WebLimits {
            max_body: 256,
            max_exchanges: 3,
            max_requests: 4,
            max_ws_message: 256,
            keep_alive: 5 * SECOND,
        }
    } else {
        WebLimits::default()
    };
    let tally = Arc::new(WebTally::new());
    let handler = GatewayHandler::new(Arc::new(router), limits, zr_gateway::ConnInfo::memory(1))
        .with_tally(tally.clone());
    (handler, tally)
}

/// Checks, once the handler has gone, that each WebSocket it opened was
/// counted closed once.
pub fn check_tally(tally: &WebTally) {
    assert_eq!(
        tally.opened(),
        tally.closed(),
        "each WebSocket that opened is counted closed once"
    );
}

/// A method: one of those the bindings tell apart, or any token.
pub fn method(input: &mut Input<'_>) -> Vec<u8> {
    const METHODS: [&str; 8] = [
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "PATCH",
    ];
    match METHODS.get(usize::from(input.byte() % 10)) {
        Some(method) => method.as_bytes().to_vec(),
        None => input.piece().to_vec(),
    }
}

/// A target: a route of the bindings, perhaps with more after it, or
/// anything.
pub fn target(input: &mut Input<'_>) -> Vec<u8> {
    const ROUTES: [&str; 15] = [
        "/c/open?key=acct-1",
        "/q/balance?key=acct-1&p=%7B%7D&after=2:9",
        "/q/search",
        "/s/typing?key=room",
        "/sub?key=room",
        "/ws",
        "/blobs",
        "/blobs/0101010101010101010101010101010101010101010101010101010101010101",
        "/healthz",
        "/jmap/api",
        "/jmap/session",
        "/.well-known/jmap",
        "*",
        "http://example.org/c/open?key=k",
        "/c/",
    ];
    let b = input.byte();
    match ROUTES.get(usize::from(b % 16)) {
        Some(route) => {
            let mut target = route.as_bytes().to_vec();
            if b & 0x10 != 0 {
                target.extend_from_slice(input.piece());
            }
            target
        }
        None => input.piece().to_vec(),
    }
}

/// A header field: one the bindings or the framing read, with a value they
/// know or any value, or any field at all.
pub fn field(input: &mut Input<'_>) -> (Vec<u8>, Vec<u8>) {
    const FIELDS: [(&str, &str); 16] = [
        ("content-type", "application/json"),
        ("content-type", "text/plain"),
        ("accept", "text/event-stream"),
        ("authorization", "Bearer t0ken"),
        ("idempotency-key", "k-1"),
        ("zr-key", "acct-1"),
        ("zr-position", "2:9"),
        ("upgrade", "websocket"),
        ("connection", "Upgrade"),
        ("sec-websocket-key", KEY),
        ("sec-websocket-version", "13"),
        ("sec-websocket-protocol", "zr.v1"),
        ("content-length", "4"),
        ("transfer-encoding", "chunked"),
        ("expect", "100-continue"),
        ("te", "trailers"),
    ];
    let b = input.byte();
    let (name, value) = FIELDS[usize::from(b % 16)];
    match (b >> 4) % 4 {
        0 | 1 => (name.as_bytes().to_vec(), value.as_bytes().to_vec()),
        2 => (name.as_bytes().to_vec(), input.piece().to_vec()),
        _ => (input.piece().to_vec(), input.piece().to_vec()),
    }
}

/// What a client sends on a WebSocket, masked with `mask`: a gateway
/// message, text, a ping, a pong, a Close, a message in fragments with
/// perhaps a control frame among them, or a frame of any kind with a length
/// that may not be its own.
pub fn ws_frames(input: &mut Input<'_>, mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::new();
    match input.byte() % 8 {
        0 | 1 => {
            let mut encoded = Vec::new();
            encode_message(&values::message(input), &mut encoded);
            ws::encode_message(&mut out, &encoded, true, mask);
        }
        2 => {
            let text = String::from_utf8_lossy(input.piece()).into_owned();
            ws::encode_message(&mut out, text.as_bytes(), false, mask);
        }
        3 => ws::encode_ping(&mut out, input.piece(), mask),
        4 => ws::encode_pong(&mut out, input.piece(), mask),
        5 => {
            let code = input.u16();
            let with_code = input.bool();
            let reason = String::from_utf8_lossy(input.piece()).into_owned();
            ws::encode_close(&mut out, with_code.then_some(code), &reason, mask);
        }
        6 => {
            let binary = input.bool();
            let control = input.byte();
            let pattern = input.u64();
            let data = input.piece();
            let pieces = split(data, pattern);
            let last = pieces.len().saturating_sub(1);
            for (i, piece) in pieces.iter().enumerate() {
                let opcode = match (i, binary) {
                    (0, true) => Opcode::Binary,
                    (0, false) => Opcode::Text,
                    _ => Opcode::Continuation,
                };
                ws::encode_frame(&mut out, i == last, opcode, piece, mask);
                if i == 0 && control % 4 == 1 {
                    ws::encode_ping(&mut out, b"between", mask);
                }
            }
            if pieces.is_empty() {
                ws::encode_frame(&mut out, true, Opcode::Binary, &[], mask);
            }
        }
        _ => {
            // The first byte as it comes: any fin, reserved bits and opcode.
            let first = input.byte();
            let lie = input.bool();
            // Masked as the end requires, unless the input says otherwise.
            let masked = mask.is_some() != input.bool();
            let payload = input.piece();
            out.push(first);
            let len = if lie {
                input.u64()
            } else {
                payload.len() as u64
            };
            let mask_bit = if masked { 0x80 } else { 0 };
            if len < 126 {
                out.push(mask_bit | len as u8);
            } else if len <= 0xffff {
                out.push(mask_bit | 126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(mask_bit | 127);
                out.extend_from_slice(&len.to_be_bytes());
            }
            let key = mask.unwrap_or(MASK);
            if masked {
                out.extend_from_slice(&key);
            }
            out.extend(
                payload
                    .iter()
                    .enumerate()
                    .map(|(i, b)| if masked { b ^ key[i % 4] } else { *b }),
            );
        }
    }
    out
}

/// The request that opens a WebSocket over HTTP/2 (RFC 8441) or HTTP/3
/// (RFC 9220).
pub const CONNECT: [(&str, &str); 8] = [
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":authority", "example.org"),
    (":path", "/ws"),
    ("sec-websocket-version", "13"),
    ("sec-websocket-protocol", "zr.v1"),
    ("authorization", "Bearer t0ken"),
];

/// The fields as bytes.
pub fn owned(fields: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    fields
        .iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

/// The fields of a header block of HTTP/2 or a field section of HTTP/3,
/// as `what` picks: a request, perhaps without some of its
/// pseudo-header fields, a WebSocket's extended CONNECT, or trailers; then
/// up to seven more fields.
pub fn section_fields(input: &mut Input<'_>, what: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut fields = match what {
        0 => {
            let flags = input.byte();
            let mut fields = vec![(b":method".to_vec(), method(input))];
            if flags & 1 == 0 {
                fields.extend(owned(&[(":scheme", "https")]));
            }
            if flags & 2 == 0 {
                fields.extend(owned(&[(":authority", "example.org")]));
            }
            if flags & 4 == 0 {
                fields.push((b":path".to_vec(), target(input)));
            }
            fields
        }
        1 => owned(&CONNECT),
        _ => Vec::new(),
    };
    for _ in 0..input.byte() % 8 {
        fields.push(field(input));
    }
    fields
}
