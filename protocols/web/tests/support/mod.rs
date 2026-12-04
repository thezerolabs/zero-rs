//! Shared helpers for the integration tests: a handler with a recording
//! gateway, and short ways to build requests and read what comes back.

#![allow(dead_code)]

use std::sync::Arc;

use bytes::Bytes;
use zero_rs_web::{GatewayHandler, PlainBinding, Router, WebLimits, ws};
use zr_core::{Lsn, Nanos, Position};
use zr_gateway::testing::Recorder;
use zr_gateway::{ConnInfo, Outbound, Reply, RequestId};
use zr_http::{HttpHandler, HttpOut, HttpRequest, HttpResponse, Version};

/// One second of monotonic time.
pub const SECOND: Nanos = 1_000_000_000;

/// The key of the opening handshake in RFC 6455 section 1.3.
pub const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// The value that accepts [`KEY`], from the same section.
pub const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// The mask the client frames in these tests are sent with.
pub const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

/// A handler and the gateway it talks to.
pub struct Fixture {
    /// The handler under test.
    pub handler: GatewayHandler,
    /// The gateway it is given, which records what it is asked.
    pub gateway: Recorder,
}

impl Fixture {
    /// The plain binding with the default limits.
    pub fn plain() -> Fixture {
        Fixture::with(
            Router::new().mount(Arc::new(PlainBinding::default())),
            WebLimits::default(),
        )
    }

    /// The plain binding with the given limits.
    pub fn plain_with(limits: WebLimits) -> Fixture {
        Fixture::with(
            Router::new().mount(Arc::new(PlainBinding::default())),
            limits,
        )
    }

    /// The given bindings with the given limits.
    pub fn with(router: Router, limits: WebLimits) -> Fixture {
        Fixture {
            handler: GatewayHandler::new(Arc::new(router), limits, ConnInfo::memory(1)),
            gateway: Recorder::new(),
        }
    }

    /// Hands the handler a request and returns what it wants sent.
    pub fn request(&mut self, stream: u64, request: HttpRequest) -> Vec<HttpOut> {
        let mut out = Vec::new();
        self.handler
            .request(stream, request, &mut self.gateway, &mut out);
        out
    }

    /// Hands the handler a reply from the gateway.
    pub fn reply(&mut self, request: RequestId, reply: Reply) -> Vec<HttpOut> {
        let mut out = Vec::new();
        self.handler
            .outbound(Outbound::new(request, reply), &mut self.gateway, &mut out);
        out
    }

    /// Hands the handler bytes the client sent on a tunnel.
    pub fn tunnel(&mut self, stream: u64, data: &[u8]) -> Vec<HttpOut> {
        let mut out = Vec::new();
        self.handler
            .tunnel_data(stream, data, &mut self.gateway, &mut out);
        out
    }

    /// Tells the handler the client went away from an exchange.
    pub fn closed(&mut self, stream: u64) {
        self.handler.stream_closed(stream, &mut self.gateway);
    }

    /// Tells the handler the time.
    pub fn tick(&mut self, now: Nanos) -> Vec<HttpOut> {
        let mut out = Vec::new();
        self.handler.tick(now, &mut self.gateway, &mut out);
        out
    }

    /// Whether the handler holds nothing: no exchange, no request, no timer.
    pub fn is_idle(&self) -> bool {
        self.handler.open_exchanges() == 0
            && self.handler.open_requests() == 0
            && self.handler.next_timeout().is_none()
    }
}

/// A request over HTTP/1.1.
pub fn http(method: &str, target: &str) -> HttpRequest {
    HttpRequest::new(Version::H1, method, target)
}

/// A `GET` over HTTP/1.1.
pub fn get(target: &str) -> HttpRequest {
    http("GET", target)
}

/// A `POST` over HTTP/1.1 with a body.
pub fn post(target: &str, body: &'static [u8]) -> HttpRequest {
    let mut request = http("POST", target);
    request.body = Bytes::from_static(body);
    request
}

/// A `GET /sub` for the key, the way a browser's event source sends it.
pub fn subscribe_to(key: &str) -> HttpRequest {
    with(
        get(&format!("/sub?key={key}")),
        &[("accept", "text/event-stream")],
    )
}

/// Adds header fields to a request.
pub fn with(mut request: HttpRequest, fields: &[(&'static str, &'static str)]) -> HttpRequest {
    for (name, value) in fields {
        request.headers.push(*name, *value);
    }
    request
}

/// A request to open a WebSocket on `/ws` over HTTP/1.1.
pub fn upgrade() -> HttpRequest {
    let mut request = with(
        get("/ws"),
        &[
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-key", KEY),
            ("sec-websocket-version", "13"),
            ("sec-websocket-protocol", "zr.v1"),
        ],
    );
    request.protocol = Bytes::from_static(b"websocket");
    request
}

/// An extended `CONNECT` to `/ws` over HTTP/2.
pub fn extended_connect() -> HttpRequest {
    let mut request = HttpRequest::new(Version::H2, "CONNECT", "/ws");
    request.protocol = Bytes::from_static(b"websocket");
    request.headers.push("sec-websocket-version", "13");
    request.headers.push("sec-websocket-protocol", "zr.v1");
    request
}

/// A position.
pub fn at(partition: u32, lsn: u64) -> Position {
    Position {
        partition,
        lsn: Lsn(lsn),
    }
}

/// The one whole response in `out`, which must be for `stream`.
pub fn only_response(out: Vec<HttpOut>, stream: u64) -> HttpResponse {
    match <[HttpOut; 1]>::try_from(out) {
        Ok(
            [
                HttpOut::Response {
                    stream: s,
                    response,
                },
            ],
        ) if s == stream => response,
        Ok(other) => panic!("expected one response on stream {stream}, got {other:?}"),
        Err(other) => panic!("expected one response on stream {stream}, got {other:?}"),
    }
}

/// The body of a response as text.
pub fn text(response: &HttpResponse) -> &str {
    std::str::from_utf8(&response.body).expect("a text body")
}

/// A header field of a response as text.
pub fn field<'a>(response: &'a HttpResponse, name: &str) -> Option<&'a str> {
    response.headers.get_str(name)
}

/// The bytes sent on `stream` as `Data`, joined, and whether an `End`
/// followed them. Anything else in `out` is a failure.
pub fn sent(out: &[HttpOut], stream: u64) -> (Vec<u8>, bool) {
    let mut bytes = Vec::new();
    let mut ended = false;
    for item in out {
        match item {
            HttpOut::Data { stream: s, data } if *s == stream && !ended => {
                bytes.extend_from_slice(data);
            }
            HttpOut::End { stream: s } if *s == stream && !ended => ended = true,
            other => panic!("unexpected output for stream {stream}: {other:?}"),
        }
    }
    (bytes, ended)
}

/// A masked binary message, as a client sends it.
pub fn client_binary(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ws::encode_message(&mut out, data, true, Some(MASK));
    out
}

/// A masked text message, as a client sends it.
pub fn client_text(data: &str) -> Vec<u8> {
    let mut out = Vec::new();
    ws::encode_message(&mut out, data.as_bytes(), false, Some(MASK));
    out
}

/// A masked Close frame, as a client sends it.
pub fn client_close(code: Option<u16>, reason: &str) -> Vec<u8> {
    let mut out = Vec::new();
    ws::encode_close(&mut out, code, reason, Some(MASK));
    out
}

/// Decodes the frames a server sent, the way a client would.
pub fn server_events(wire: &[u8]) -> Vec<ws::WsEvent> {
    let mut decoder = ws::Decoder::client(ws::DEFAULT_MAX_MESSAGE);
    let mut input = wire;
    let mut events = Vec::new();
    while !input.is_empty() {
        match decoder.decode(&mut input) {
            Ok(Some(event)) => events.push(event),
            Ok(None) => {}
            Err(error) => panic!("the server sent a bad frame: {error}"),
        }
    }
    events
}

/// A small deterministic generator of pseudo-random numbers.
pub struct Rng(pub u64);

impl Rng {
    /// The next number.
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `n`.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    /// `len` bytes.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 24) as u8).collect()
    }
}
