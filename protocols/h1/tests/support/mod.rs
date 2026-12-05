//! A scripted handler and a harness for driving the carrier in memory.

#![allow(dead_code)]

use bytes::Bytes;
use zero_rs_h1::{H1Carrier, H1Config};
use zr_core::{Nanos, Timestamp};
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Carrier, Charge, CloseReason, ConnEvent, Connection, Dispatch, Outbound, Read, Reply, StreamId,
};
use zr_http::{HttpHandler, HttpOut, HttpRequest, HttpResponse};

/// One second, in nanoseconds.
pub const SECOND: Nanos = 1_000_000_000;

/// The `date` field every response carries when the recorder's clock is set
/// by [`Harness::new`].
pub const DATE: &str = "date: Sun, 06 Nov 1994 08:49:37 GMT\r\n";

/// A handler whose answers depend only on the path.
#[derive(Default)]
pub struct Script {
    /// Every request handed over, with its exchange number.
    pub requests: Vec<(u64, HttpRequest)>,
    /// What the memory budget had charged when each request was handed
    /// over.
    pub charged: Vec<usize>,
    /// Every exchange reported closed.
    pub closed: Vec<u64>,
    /// Every byte received on a tunnel.
    pub tunnel: Vec<u8>,
    /// Every time `tick` was called.
    pub ticks: Vec<Nanos>,
    /// The exchange that waits for a reply through `outbound`.
    pub waiting: Option<u64>,
    /// When `tick` is next wanted.
    pub timer: Option<Nanos>,
    /// The exchange of every head looked at.
    pub heads: Vec<u64>,
    /// For each request handed over with the charge that holds its body:
    /// what the charge held, and what the budget had charged, then.
    pub handed: Vec<(usize, usize)>,
}

/// Whether a request is turned down at its head: one for a path under
/// `/private` that carries no `authorization` field.
pub fn turned_down(head: &HttpRequest) -> bool {
    head.path_str().starts_with("/private") && head.headers.get("authorization").is_none()
}

/// The answer to a request turned down at its head.
pub fn who_are_you() -> HttpResponse {
    text(401, "who are you?\n").header("www-authenticate", "Bearer")
}

fn text(status: u16, body: impl Into<Bytes>) -> HttpResponse {
    HttpResponse::new(status)
        .header("content-type", "text/plain")
        .body(body)
}

impl HttpHandler for Script {
    fn head(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        _: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        self.heads.push(stream);
        turned_down(head).then(who_are_you)
    }

    fn body_limit(&self, _stream: u64, head: &HttpRequest) -> usize {
        if head.path_str().starts_with("/small") {
            8
        } else if head.path_str().starts_with("/upload") {
            32 << 20
        } else {
            1 << 20
        }
    }

    fn request_held(
        &mut self,
        stream: u64,
        request: HttpRequest,
        charge: Charge,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        self.handed.push((charge.bytes(), gateway.budget().used()));
        drop(charge);
        self.request(stream, request, gateway, out);
    }

    fn request(
        &mut self,
        stream: u64,
        request: HttpRequest,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        self.charged.push(gateway.budget().used());
        let path = request.path_str().to_string();
        let n = request
            .query_param("n")
            .and_then(|v| String::from_utf8_lossy(&v).parse::<usize>().ok())
            .unwrap_or(0);
        let body = request.body.clone();
        self.requests.push((stream, request));
        let data = |s: &'static str| HttpOut::Data {
            stream,
            data: Bytes::from_static(s.as_bytes()),
        };
        match path.as_str() {
            "/hello" => out.push(HttpOut::Response {
                stream,
                response: text(200, "hello"),
            }),
            "/echo" | "/small" => out.push(HttpOut::Response {
                stream,
                response: text(200, body),
            }),
            // Takes a large body and answers with its length.
            "/upload" => out.push(HttpOut::Response {
                stream,
                response: text(200, body.len().to_string()),
            }),
            "/big" => out.push(HttpOut::Response {
                stream,
                response: text(200, vec![b'x'; n]),
            }),
            "/nocontent" => out.push(HttpOut::Response {
                stream,
                response: text(204, "ignored"),
            }),
            "/close" => out.push(HttpOut::Response {
                stream,
                response: text(200, "bye").header("connection", "close"),
            }),
            "/inject" => out.push(HttpOut::Response {
                stream,
                response: text(200, "ok")
                    .header("x-good", "yes")
                    .header("x-evil", "a\r\nset-cookie: stolen=1")
                    .header("content-length", "999")
                    .header("transfer-encoding", "chunked"),
            }),
            "/upgrade-required" => out.push(HttpOut::Response {
                stream,
                response: text(426, "use a WebSocket")
                    .header("upgrade", "websocket")
                    .header("connection", "Upgrade, keep-alive, bad option, close"),
            }),
            "/stream" => {
                out.push(HttpOut::Head {
                    stream,
                    response: text(200, "first;"),
                });
                out.push(data("second;"));
                out.push(data(""));
                out.push(data("third"));
                out.push(HttpOut::End { stream });
            }
            "/later" => self.waiting = Some(stream),
            "/events" => {
                self.waiting = Some(stream);
                out.push(HttpOut::Head {
                    stream,
                    response: HttpResponse::new(200).header("content-type", "text/event-stream"),
                });
            }
            "/ticker" => {
                self.waiting = Some(stream);
                self.timer = Some(0);
                out.push(HttpOut::Head {
                    stream,
                    response: text(200, ""),
                });
            }
            "/flood" => {
                out.push(HttpOut::Head {
                    stream,
                    response: text(200, ""),
                });
                out.push(HttpOut::Data {
                    stream,
                    data: Bytes::from(vec![b'f'; n]),
                });
            }
            // A streamed body that is whole at once: its head, all of it and
            // its end in one call.
            "/burst" => {
                out.push(HttpOut::Head {
                    stream,
                    response: text(200, ""),
                });
                out.push(HttpOut::Data {
                    stream,
                    data: Bytes::from(vec![b'b'; n]),
                });
                out.push(HttpOut::End { stream });
            }
            "/tunnel" => out.push(HttpOut::Tunnel {
                stream,
                response: HttpResponse::new(101)
                    .header("upgrade", "test")
                    .header("connection", "Upgrade"),
            }),
            "/reset" => out.push(HttpOut::Reset { stream }),
            "/silent-end" => out.push(HttpOut::End { stream }),
            _ => out.push(HttpOut::Response {
                stream,
                response: text(404, "no such path"),
            }),
        }
    }

    fn tunnel_data(
        &mut self,
        stream: u64,
        data: &[u8],
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        self.tunnel.extend_from_slice(data);
        if data == b"bye" {
            out.push(HttpOut::Data {
                stream,
                data: Bytes::from_static(b"closing"),
            });
            out.push(HttpOut::End { stream });
        } else if let Some(n) = data.strip_prefix(b"flood ") {
            let n = String::from_utf8_lossy(n)
                .trim()
                .parse::<usize>()
                .unwrap_or(0);
            out.push(HttpOut::Data {
                stream,
                data: Bytes::from(vec![b't'; n]),
            });
        } else if let Some(n) = data.strip_prefix(b"last ") {
            // That many bytes and the end of the tunnel in one call.
            let n = String::from_utf8_lossy(n)
                .trim()
                .parse::<usize>()
                .unwrap_or(0);
            out.push(HttpOut::Data {
                stream,
                data: Bytes::from(vec![b't'; n]),
            });
            out.push(HttpOut::End { stream });
        } else {
            out.push(HttpOut::Data {
                stream,
                data: Bytes::from(data.to_ascii_uppercase()),
            });
        }
    }

    fn stream_closed(&mut self, stream: u64, _gateway: &mut dyn Dispatch) {
        self.closed.push(stream);
        self.waiting = None;
        self.timer = None;
    }

    fn outbound(
        &mut self,
        outbound: Outbound,
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let Some(stream) = self.waiting else { return };
        match outbound.reply {
            Reply::Answer { body, .. } => {
                self.waiting = None;
                out.push(HttpOut::Response {
                    stream,
                    response: text(200, body),
                });
            }
            Reply::Push { body, .. } => out.push(HttpOut::Data { stream, data: body }),
            Reply::Lagged { .. } => {
                self.waiting = None;
                out.push(HttpOut::End { stream });
            }
            _ => {}
        }
    }

    fn tick(&mut self, now: Nanos, _gateway: &mut dyn Dispatch, out: &mut Vec<HttpOut>) {
        self.ticks.push(now);
        if let Some(stream) = self.waiting {
            if self.timer.is_some_and(|at| at != 0) {
                out.push(HttpOut::Data {
                    stream,
                    data: Bytes::from_static(b"tick;"),
                });
            }
            self.timer = Some(now + 5 * SECOND);
        } else {
            self.timer = None;
        }
    }

    fn next_timeout(&self) -> Option<Nanos> {
        self.timer
    }
}

/// How a read of everything available ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tail {
    /// The stream is open and has nothing more for now.
    Open,
    /// The other side finished cleanly.
    Finished,
    /// The connection was closed without a clean finish.
    Closed,
}

/// Reads whatever a connection has, without panicking on a closed one.
pub fn read_all(conn: &mut MemConn) -> (Vec<u8>, Tail) {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match conn.read(StreamId::SINGLE, &mut buf) {
            Ok(Read::Data(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Read::End) => return (out, Tail::Finished),
            Ok(Read::Blocked) => return (out, Tail::Open),
            Err(_) => return (out, Tail::Closed),
        }
    }
}

/// A carrier with the scripted handler on the server end of an in-memory
/// connection, and the client end to talk to it.
pub struct Harness {
    /// The client end.
    pub client: MemConn,
    /// The server end.
    pub server: MemConn,
    /// The carrier under test.
    pub carrier: H1Carrier<Script>,
    /// The gateway the carrier is given.
    pub gateway: Recorder,
    /// The current time.
    pub now: Nanos,
}

impl Harness {
    /// A harness with default limits.
    pub fn new() -> Harness {
        Harness::with(H1Config::default())
    }

    /// A harness with the given limits.
    pub fn with(config: H1Config) -> Harness {
        let (client, server) = MemConn::pair_single();
        let mut gateway = Recorder::new();
        gateway.now = Timestamp(784_111_777 * SECOND);
        let carrier = H1Carrier::new(Script::default(), config);
        Harness {
            client,
            server,
            carrier,
            gateway,
            now: 1000 * SECOND,
        }
    }

    /// Drives the carrier, and checks that it never asks to be driven again
    /// at a time that has already come.
    pub fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
        if let Some(at) = self.carrier.next_timeout() {
            assert!(
                at > self.now,
                "next_timeout {at} is not after now {}",
                self.now
            );
        }
    }

    /// Writes bytes on the client end and drives the carrier.
    pub fn send(&mut self, data: impl AsRef<[u8]>) {
        self.client.write_all(StreamId::SINGLE, data.as_ref());
        self.drive();
    }

    /// Reads what the client end has, then drives the carrier so it can use
    /// the room that made.
    pub fn recv(&mut self) -> Vec<u8> {
        self.recv_tail().0
    }

    /// Like [`Harness::recv`], also saying how the read ended.
    pub fn recv_tail(&mut self) -> (Vec<u8>, Tail) {
        let got = read_all(&mut self.client);
        self.drive();
        got
    }

    /// Reads until the carrier has nothing more to send, for responses
    /// larger than the connection's window.
    pub fn recv_until_quiet(&mut self) -> (Vec<u8>, Tail) {
        let mut all = Vec::new();
        loop {
            let (got, tail) = self.recv_tail();
            all.extend_from_slice(&got);
            if got.is_empty() || tail != Tail::Open {
                return (all, tail);
            }
        }
    }

    /// Sends a request and returns everything that comes back.
    pub fn roundtrip(&mut self, request: impl AsRef<[u8]>) -> String {
        self.send(request);
        String::from_utf8(self.recv()).expect("response is text")
    }

    /// Moves time forward and drives the carrier.
    pub fn advance(&mut self, by: Nanos) {
        self.now += by;
        self.drive();
    }

    /// Hands the carrier a reply.
    pub fn deliver(&mut self, reply: Reply) {
        let out = Outbound::new(1, reply);
        self.carrier
            .deliver(&mut self.server, &mut self.gateway, out, self.now);
    }

    /// Whether the connection was closed under the client, as the carrier
    /// does when it gives up, for this reason.
    pub fn abandoned_for(&mut self, why: &str) -> bool {
        self.client.events().iter().any(|e| {
            matches!(
                e,
                ConnEvent::Closed { reason: CloseReason::Peer { code, reason } }
                    if *code != 0 && reason[..] == *why.as_bytes()
            )
        })
    }

    /// The scripted handler.
    pub fn script(&self) -> &Script {
        self.carrier.handler()
    }

    /// The paths of the requests the handler has seen.
    pub fn paths(&self) -> Vec<String> {
        self.script()
            .requests
            .iter()
            .map(|(_, r)| r.path_str().to_string())
            .collect()
    }
}

/// A plain 200 response from the script with this body, as it appears on
/// the wire.
pub fn ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}content-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A small generator of repeatable pseudo-random numbers.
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
        (self.next() % n as u64) as usize
    }
}
