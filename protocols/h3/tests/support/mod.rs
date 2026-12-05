//! A scripted handler, a small HTTP/3 client and a harness for driving the
//! carrier in memory.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bytes::Bytes;
use zero_rs_h3::{H3Carrier, H3Config, frame, qpack, varint};
use zr_core::{Nanos, Timestamp};
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Carrier, Charge, CloseReason, ConnEvent, ConnInfo, Connection, Dispatch, Outbound, Read, Reply,
    StreamError, StreamId, StreamKind,
};
use zr_http::{HttpHandler, HttpOut, HttpRequest, HttpResponse};

/// One second, in nanoseconds.
pub const SECOND: Nanos = 1_000_000_000;

/// The `date` field every final response carries, given the time the
/// harness sets on the recorder's clock.
pub const DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

/// The bytes the carrier writes on its control stream at the start: the
/// stream type, then SETTINGS with a dynamic table capacity of zero, no
/// blocked streams, field sections of up to 64 KiB, extended CONNECT, and
/// one setting that means nothing and is there to be ignored.
pub const SERVER_PREFACE: [u8; 16] = [
    0x00, 0x04, 0x0d, 0x01, 0x00, 0x07, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x08, 0x01, 0x21, 0x00,
];

/// A body of `n` bytes in which a mistake of order or length shows.
pub fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn text(status: u16, body: impl Into<Bytes>) -> HttpResponse {
    HttpResponse::new(status)
        .header("content-type", "text/plain")
        .body(body)
}

/// A handler whose answers depend only on the path.
#[derive(Default)]
pub struct Script {
    /// Every request handed over, with its stream.
    pub requests: Vec<(u64, HttpRequest)>,
    /// Every stream reported closed, in order.
    pub closed: Vec<u64>,
    /// The bytes received on each tunnel.
    pub tunnel: BTreeMap<u64, Vec<u8>>,
    /// Every time `tick` was called.
    pub ticks: Vec<Nanos>,
    /// What to ask for when the next reply is delivered.
    pub later: Vec<HttpOut>,
    /// What to ask for at the next tick.
    pub at_tick: Vec<HttpOut>,
    /// When `tick` is next wanted.
    pub timer: Option<Nanos>,
    /// The exchanges this handler ended itself, as the first thing it asked
    /// for in one call. The carrier may not report those closed afterwards.
    pub ended: BTreeSet<u64>,
    /// The stream of every head looked at.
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

impl Script {
    /// The paths of the requests seen, in order.
    pub fn paths(&self) -> Vec<String> {
        self.requests
            .iter()
            .map(|(_, request)| request.path_str().to_string())
            .collect()
    }

    /// Whether the request on `stream` was handed over.
    fn holds(&self, stream: u64) -> bool {
        self.requests.iter().any(|(id, _)| *id == stream)
    }

    /// Notes the exchange that what was asked for in one call ends first
    /// thing, if it does. Anything asked for before that could make the
    /// carrier give the exchange up first, so only the first counts.
    fn note(&mut self, asked: &[HttpOut]) {
        let stream = match asked.first() {
            Some(HttpOut::Response { stream, .. })
            | Some(HttpOut::End { stream })
            | Some(HttpOut::Reset { stream }) => *stream,
            _ => return,
        };
        if self.holds(stream) {
            self.ended.insert(stream);
        }
    }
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
        assert!(head.body.is_empty(), "the head has no body");
        if head.path_str().starts_with("/small") {
            8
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
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let start = out.len();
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
        let respond = |response: HttpResponse| HttpOut::Response { stream, response };
        match path.as_str() {
            "/hello" => out.push(respond(text(200, "hello"))),
            "/echo" | "/small" => out.push(respond(text(200, body))),
            "/big" => out.push(respond(text(200, pattern(n)))),
            "/empty" => out.push(respond(HttpResponse::new(200))),
            "/nocontent" => out.push(respond(text(204, "ignored"))),
            "/notmodified" => out.push(respond(
                HttpResponse::new(304)
                    .header("etag", "\"v1\"")
                    .header("content-length", "5")
                    .body("never"),
            )),
            "/sized" => out.push(respond(
                HttpResponse::new(200)
                    .header("content-length", "1234")
                    .body(""),
            )),
            "/inject" => out.push(respond(
                text(200, "ok")
                    .header("x-good", "yes")
                    .header("x-evil", "a\r\nset-cookie: stolen=1")
                    .header("bad name", "x")
                    .header("content-length", "999")
                    .header("transfer-encoding", "chunked")
                    .header("connection", "close")
                    .header("set-cookie", "id=1"),
            )),
            "/dated" => out.push(respond(
                text(200, "old").header("date", "Mon, 01 Jan 2024 00:00:00 GMT"),
            )),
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
            "/later" => {}
            "/events" => out.push(HttpOut::Head {
                stream,
                response: HttpResponse::new(200).header("content-type", "text/event-stream"),
            }),
            "/flood" => {
                out.push(HttpOut::Head {
                    stream,
                    response: text(200, ""),
                });
                out.push(HttpOut::Data {
                    stream,
                    data: Bytes::from(pattern(n)),
                });
            }
            "/tunnel" => out.push(HttpOut::Tunnel {
                stream,
                response: HttpResponse::new(200).header("sec-websocket-protocol", "test"),
            }),
            "/refuse" => out.push(respond(text(403, "no tunnel here"))),
            "/reset" => out.push(HttpOut::Reset { stream }),
            "/data-first" => out.push(data("too soon")),
            "/end-first" => out.push(HttpOut::End { stream }),
            "/tunnel-a-get" => out.push(HttpOut::Tunnel {
                stream,
                response: HttpResponse::new(200),
            }),
            "/twice" => {
                out.push(respond(text(200, "once")));
                out.push(respond(text(200, "twice")));
                out.push(data("and more"));
                out.push(HttpOut::End { stream });
                out.push(HttpOut::Reset { stream });
            }
            "/head-twice" => {
                out.push(HttpOut::Head {
                    stream,
                    response: text(200, "a"),
                });
                out.push(HttpOut::Head {
                    stream,
                    response: text(200, "b"),
                });
            }
            _ => out.push(respond(text(404, "no such path"))),
        }
        self.note(&out[start..]);
    }

    fn tunnel_data(
        &mut self,
        stream: u64,
        data: &[u8],
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let start = out.len();
        self.tunnel
            .entry(stream)
            .or_default()
            .extend_from_slice(data);
        if data == b"bye" {
            out.push(HttpOut::Data {
                stream,
                data: Bytes::from_static(b"closing"),
            });
            out.push(HttpOut::End { stream });
        } else if data == b"abort" {
            out.push(HttpOut::Reset { stream });
        } else if data == b"quiet" {
        } else if let Some(n) = data.strip_prefix(b"flood ") {
            let n = String::from_utf8_lossy(n)
                .trim()
                .parse::<usize>()
                .unwrap_or(0);
            out.push(HttpOut::Data {
                stream,
                data: Bytes::from(pattern(n)),
            });
        } else {
            out.push(HttpOut::Data {
                stream,
                data: Bytes::from(data.to_ascii_uppercase()),
            });
        }
        self.note(&out[start..]);
    }

    fn stream_closed(&mut self, stream: u64, _gateway: &mut dyn Dispatch) {
        assert!(self.holds(stream), "stream {stream} was never handed over");
        assert!(
            !self.closed.contains(&stream),
            "stream {stream} was reported closed twice"
        );
        assert!(
            !self.ended.contains(&stream),
            "stream {stream} was reported closed after the handler ended it"
        );
        self.closed.push(stream);
    }

    fn outbound(
        &mut self,
        _outbound: Outbound,
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let start = out.len();
        out.append(&mut self.later);
        self.note(&out[start..]);
    }

    fn tick(&mut self, now: Nanos, _gateway: &mut dyn Dispatch, out: &mut Vec<HttpOut>) {
        self.ticks.push(now);
        self.timer = None;
        let start = out.len();
        out.append(&mut self.at_tick);
        self.note(&out[start..]);
    }

    fn next_timeout(&self) -> Option<Nanos> {
        self.timer
    }
}

/// A variable-length integer.
pub fn int(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    varint::encode(value, &mut out);
    out
}

/// A frame of any type.
pub fn frame_of(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::encode_frame(ty, payload, &mut out);
    out
}

/// A DATA frame.
pub fn data(payload: &[u8]) -> Vec<u8> {
    frame_of(frame::DATA, payload)
}

/// An encoded field section with these fields, in order.
pub fn section(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    qpack::encode_field_section(
        fields
            .iter()
            .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
        &mut out,
    );
    out
}

/// A HEADERS frame with these fields, in order.
pub fn headers(fields: &[(&str, &str)]) -> Vec<u8> {
    frame_of(frame::HEADERS, &section(fields))
}

/// The HEADERS frame of a request for `https://example.com` with this method
/// and target, followed by `extra` fields.
pub fn request(method: &str, target: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut fields = vec![
        (":method", method),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", target),
    ];
    fields.extend_from_slice(extra);
    headers(&fields)
}

/// The HEADERS frame of a GET request.
pub fn get(target: &str) -> Vec<u8> {
    request("GET", target, &[])
}

/// The HEADERS frame of an extended CONNECT request for a WebSocket.
pub fn connect(target: &str) -> Vec<u8> {
    headers(&[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", target),
        ("sec-websocket-version", "13"),
    ])
}

/// A SETTINGS frame with these identifiers and values.
pub fn settings(pairs: &[(u64, u64)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for &(id, value) in pairs {
        varint::encode(id, &mut payload);
        varint::encode(value, &mut payload);
    }
    frame_of(frame::SETTINGS, &payload)
}

/// Splits a stream into its frames: the type and payload of each. Panics if
/// the stream ends inside a frame.
pub fn frames(mut bytes: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (ty, a) = varint::decode(bytes).expect("a whole frame type");
        let (len, b) = varint::decode(&bytes[a..]).expect("a whole frame length");
        let start = a + b;
        let end = start + usize::try_from(len).unwrap();
        assert!(end <= bytes.len(), "frame {ty:#x} is cut short");
        out.push((ty, bytes[start..end].to_vec()));
        bytes = &bytes[end..];
    }
    out
}

/// Decodes a field section into text.
pub fn fields(section: &[u8]) -> Vec<(String, String)> {
    qpack::decode_field_section(section, 1 << 24)
        .expect("a valid field section")
        .into_iter()
        .map(|field| {
            (
                String::from_utf8(field.name.to_vec()).expect("a name in UTF-8"),
                String::from_utf8(field.value.to_vec()).expect("a value in UTF-8"),
            )
        })
        .collect()
}

/// A response as the client read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The status code.
    pub status: u16,
    /// The header fields after `:status`, in order.
    pub headers: Vec<(String, String)>,
    /// The payloads of the DATA frames, joined.
    pub body: Vec<u8>,
    /// The type of every frame, in order.
    pub frames: Vec<u64>,
}

impl Message {
    /// The value of the only field called `name`, if it was sent.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut found = self.headers.iter().filter(|(n, _)| n == name);
        let first = found.next();
        assert!(found.next().is_none(), "{name} was sent more than once");
        first.map(|(_, value)| value.as_str())
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8(self.body.clone()).expect("a body in UTF-8")
    }
}

/// Reads a response out of the bytes of a request stream: one HEADERS frame,
/// then DATA frames.
pub fn message(bytes: &[u8]) -> Message {
    let all = frames(bytes);
    assert!(!all.is_empty(), "nothing was sent");
    let (ty, payload) = &all[0];
    assert_eq!(*ty, frame::HEADERS, "a response starts with HEADERS");
    let mut headers = fields(payload);
    assert!(!headers.is_empty(), "a response has a status");
    let (name, status) = headers.remove(0);
    assert_eq!(name, ":status");
    assert_eq!(status.len(), 3, "a status has three digits");
    for (name, _) in &headers {
        assert!(!name.starts_with(':'), "{name} after the status");
        assert!(
            !name.bytes().any(|b| b.is_ascii_uppercase()),
            "{name} is not lowercase"
        );
    }
    let mut body = Vec::new();
    for (ty, payload) in &all[1..] {
        assert_eq!(*ty, frame::DATA, "only DATA follows the head");
        assert!(!payload.is_empty(), "an empty DATA frame was sent");
        body.extend_from_slice(payload);
    }
    Message {
        status: status.parse().expect("a numeric status"),
        headers,
        body,
        frames: all.iter().map(|(ty, _)| *ty).collect(),
    }
}

/// Checks what the client has read from a request stream, whole or not: a
/// HEADERS frame that decodes and starts with a status, then DATA frames
/// only. A frame may be cut short only if the stream was not finished.
pub fn check_response_bytes(inbox: &Inbox) {
    let mut bytes = &inbox.bytes[..];
    let mut first = true;
    while !bytes.is_empty() {
        let whole = varint::decode(bytes).and_then(|(ty, a)| {
            let (len, b) = varint::decode(&bytes[a..])?;
            let end = (a + b).checked_add(usize::try_from(len).ok()?)?;
            (end <= bytes.len()).then_some((ty, a + b, end))
        });
        let Some((ty, start, end)) = whole else {
            assert_ne!(inbox.tail, Tail::Finished, "a frame is cut short");
            return;
        };
        if first {
            assert_eq!(ty, frame::HEADERS, "a response starts with HEADERS");
            let head = fields(&bytes[start..end]);
            assert_eq!(head[0].0, ":status");
            assert_eq!(head[0].1.len(), 3);
        } else {
            assert_eq!(ty, frame::DATA, "only DATA follows the head");
            assert!(end > start, "an empty DATA frame was sent");
        }
        first = false;
        bytes = &bytes[end..];
    }
    if inbox.tail == Tail::Finished {
        assert!(!first, "a stream was finished with nothing on it");
    }
}

/// The status of the response at the start of a request stream.
pub fn status_of(bytes: &[u8]) -> u16 {
    let all = frames(bytes);
    assert_eq!(all[0].0, frame::HEADERS, "a response starts with HEADERS");
    let head = fields(&all[0].1);
    assert_eq!(head[0].0, ":status");
    head[0].1.parse().expect("a numeric status")
}

/// How far a stream has got, as the client sees it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Tail {
    /// It is open and has nothing more for now.
    #[default]
    Open,
    /// The server finished it cleanly.
    Finished,
    /// The server reset it with this code.
    Reset(u64),
    /// It cannot be read: the connection is closed, or the client stopped
    /// it.
    Gone,
}

/// What the client has read from one stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inbox {
    /// Every byte so far.
    pub bytes: Vec<u8>,
    /// How the latest read ended.
    pub tail: Tail,
}

/// An allowance that the server's request streams share for what they
/// write, as the streams of a QUIC connection share its flow control and
/// its send window. A write takes no more than is left of it. When more is
/// given, every stream that was turned away for want of it is told it may
/// write, in the order they were turned away, and the first to write takes
/// what it can.
#[derive(Default)]
pub struct Pool {
    /// The bytes the request streams may still write between them.
    pub room: usize,
    /// The streams turned away for want of room, in order.
    blocked: Vec<StreamId>,
    /// `Writable` events owed to the carrier.
    due: VecDeque<ConnEvent>,
}

/// The server end of a connection, with a [`Pool`] in front of its request
/// streams.
struct Pooled<'a> {
    conn: &'a mut MemConn,
    pool: &'a mut Pool,
}

impl Connection for Pooled<'_> {
    fn info(&self) -> &ConnInfo {
        self.conn.info()
    }

    fn is_multi_stream(&self) -> bool {
        self.conn.is_multi_stream()
    }

    fn in_early_data(&self) -> bool {
        self.conn.in_early_data()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.pool.due.pop_front().or_else(|| self.conn.poll_event())
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.conn.open(kind)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        self.conn.read(stream, buf)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        // The carrier's own one-way streams are left out of it.
        if stream.0 & 3 != 0 {
            return self.conn.write(stream, data);
        }
        let allowed = data.len().min(self.pool.room);
        let n = self.conn.write(stream, &data[..allowed])?;
        self.pool.room -= n;
        if n < data.len() && n == allowed && !self.pool.blocked.contains(&stream) {
            self.pool.blocked.push(stream);
        }
        Ok(n)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.conn.finish(stream)
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.conn.reset(stream, code);
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.conn.stop(stream, code);
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.conn.close(code, reason);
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
    pub carrier: H3Carrier<Script>,
    /// The gateway the carrier is given.
    pub gateway: Recorder,
    /// The current time.
    pub now: Nanos,
    /// Every event the client end has reported, oldest first.
    pub seen: Vec<ConnEvent>,
    /// What the client has read, by stream.
    pub inbox: BTreeMap<u64, Inbox>,
    /// The client's control stream, once opened.
    pub control: Option<StreamId>,
    /// The allowance the request streams share, if they share one.
    pub pool: Option<Pool>,
}

impl Harness {
    /// A carrier with default limits on a connection where both sides have
    /// opened their control streams and exchanged settings.
    pub fn new() -> Harness {
        Harness::with(H3Config::default())
    }

    /// Like [`Harness::new`], with the given limits.
    pub fn with(config: H3Config) -> Harness {
        Harness::ready(Harness::bare(config))
    }

    /// Like [`Harness::with`], with a carrier that holds the client to
    /// `min_rate` bytes a second.
    pub fn with_min_rate(config: H3Config, min_rate: u32) -> Harness {
        Harness::with_carrier(config, |carrier| carrier.with_min_rate(min_rate))
    }

    /// Like [`Harness::with`], with the carrier passed through `build`
    /// before it is first driven.
    pub fn with_carrier(
        config: H3Config,
        build: impl FnOnce(H3Carrier<Script>) -> H3Carrier<Script>,
    ) -> Harness {
        let mut h = Harness::bare(config.clone());
        h.carrier = build(H3Carrier::new(Script::default(), config));
        Harness::ready(h)
    }

    /// Opens the control streams of both sides on a harness that has not
    /// been driven yet, and exchanges settings.
    fn ready(mut h: Harness) -> Harness {
        h.drive();
        let control = h.open_uni(frame::stream_type::CONTROL);
        h.write(control, &settings(&[(0x06, 16_384), (0x01, 0), (0x07, 0)]));
        h.control = Some(control);
        h.open_uni(frame::stream_type::QPACK_ENCODER);
        h.open_uni(frame::stream_type::QPACK_DECODER);
        h.drive();
        // The carrier's control stream: its type, then a SETTINGS frame.
        assert_eq!(h.read(StreamId(3)).bytes[..2], [0x00, 0x04]);
        assert!(h.closed().is_none());
        h
    }

    /// A carrier that has not been driven yet, on a connection on which
    /// nothing has happened.
    pub fn bare(config: H3Config) -> Harness {
        let (client, server) = MemConn::pair_multi();
        let mut gateway = Recorder::new();
        gateway.now = Timestamp(784_111_777 * SECOND);
        Harness {
            client,
            server,
            carrier: H3Carrier::new(Script::default(), config),
            gateway,
            now: 1000 * SECOND,
            seen: Vec::new(),
            inbox: BTreeMap::new(),
            control: None,
            pool: None,
        }
    }

    /// Drives the carrier, and checks that it never asks to be driven again
    /// at a time that has already come.
    pub fn drive(&mut self) {
        match &mut self.pool {
            Some(pool) => {
                let mut conn = Pooled {
                    conn: &mut self.server,
                    pool,
                };
                self.carrier.drive(&mut conn, &mut self.gateway, self.now);
            }
            None => self
                .carrier
                .drive(&mut self.server, &mut self.gateway, self.now),
        }
        if let Some(at) = self.carrier.next_timeout() {
            assert!(
                at > self.now,
                "next_timeout {at} is not after now {}",
                self.now
            );
        }
    }

    /// Moves time forward and drives the carrier.
    pub fn advance(&mut self, by: Nanos) {
        self.now += by;
        self.drive();
    }

    /// Has the handler ask for `outs` by delivering a reply to the carrier.
    pub fn deliver(&mut self, outs: Vec<HttpOut>) {
        self.carrier.handler_mut().later = outs;
        let out = Outbound {
            request: 1,
            reply: Reply::Signalled,
            promised: None,
        };
        match &mut self.pool {
            Some(pool) => {
                let mut conn = Pooled {
                    conn: &mut self.server,
                    pool,
                };
                self.carrier
                    .deliver(&mut conn, &mut self.gateway, out, self.now);
            }
            None => self
                .carrier
                .deliver(&mut self.server, &mut self.gateway, out, self.now),
        }
    }

    /// From now on the request streams share an allowance for what they
    /// write, of `room` bytes to start with.
    pub fn pool(&mut self, room: usize) {
        self.pool = Some(Pool {
            room,
            ..Pool::default()
        });
    }

    /// Gives the request streams `bytes` more of the allowance they share,
    /// tells the streams that were turned away for want of it, and drives
    /// the carrier.
    pub fn grant(&mut self, bytes: usize) {
        let pool = self.pool.as_mut().expect("the streams share an allowance");
        pool.room += bytes;
        for stream in pool.blocked.drain(..) {
            pool.due.push_back(ConnEvent::Writable { stream });
        }
        self.drive();
    }

    /// Reads at most `n` bytes of a stream for the client, without driving
    /// the carrier. Returns how many it read.
    pub fn take(&mut self, stream: StreamId, n: usize) -> usize {
        let mut buf = vec![0u8; n];
        let mut got = 0;
        while got < n {
            match self.client.read(stream, &mut buf[got..]) {
                Ok(Read::Data(k)) if k > 0 => got += k,
                _ => break,
            }
        }
        self.inbox
            .entry(stream.0)
            .or_default()
            .bytes
            .extend_from_slice(&buf[..got]);
        got
    }

    /// Opens a one-way stream from the client and announces its type.
    pub fn open_uni(&mut self, ty: u64) -> StreamId {
        let stream = self.client.open(StreamKind::Uni).expect("a one-way stream");
        self.write(stream, &int(ty));
        stream
    }

    /// Opens a request stream from the client. The carrier is not driven.
    pub fn open(&mut self) -> StreamId {
        self.client.open(StreamKind::Bi).expect("a request stream")
    }

    /// Writes all of `data` on a stream from the client, then drives the
    /// carrier. When the stream is full the carrier is driven so that it
    /// makes room.
    pub fn write(&mut self, stream: StreamId, mut data: &[u8]) {
        let mut stalled = 0;
        while !data.is_empty() {
            let n = self.client.write(stream, data).expect("a client write");
            data = &data[n..];
            if !data.is_empty() {
                self.drive();
                stalled = if n == 0 { stalled + 1 } else { 0 };
                assert!(stalled < 3, "the carrier does not read stream {stream}");
            }
        }
        self.drive();
    }

    /// Finishes the client's side of a stream and drives the carrier.
    pub fn finish(&mut self, stream: StreamId) {
        self.client.finish(stream).expect("a client finish");
        self.drive();
    }

    /// Sends a whole request: opens a stream, writes `bytes`, finishes.
    pub fn send(&mut self, bytes: &[u8]) -> StreamId {
        let stream = self.open();
        self.write(stream, bytes);
        self.finish(stream);
        stream
    }

    /// Sends a request and reads the whole response.
    pub fn roundtrip(&mut self, bytes: &[u8]) -> Message {
        let stream = self.send(bytes);
        self.reply(stream)
    }

    /// Opens a stream and writes `bytes` without finishing it.
    pub fn begin(&mut self, bytes: &[u8]) -> StreamId {
        let stream = self.open();
        self.write(stream, bytes);
        stream
    }

    /// Reads what one stream has for the client right now, without driving
    /// the carrier. Returns how many bytes that was.
    pub fn pull(&mut self, stream: StreamId) -> usize {
        let entry = self.inbox.entry(stream.0).or_default();
        let before = entry.bytes.len();
        let mut buf = [0u8; 4096];
        loop {
            match self.client.read(stream, &mut buf) {
                Ok(Read::Data(n)) => entry.bytes.extend_from_slice(&buf[..n]),
                Ok(Read::End) => {
                    entry.tail = Tail::Finished;
                    break;
                }
                Ok(Read::Blocked) => {
                    entry.tail = Tail::Open;
                    break;
                }
                Err(StreamError::Reset(code)) => {
                    entry.tail = Tail::Reset(code);
                    break;
                }
                Err(_) => {
                    entry.tail = Tail::Gone;
                    break;
                }
            }
        }
        entry.bytes.len() - before
    }

    /// Reads a stream until the carrier has nothing more to send on it,
    /// driving the carrier each time room is made. Returns everything read
    /// from the stream so far.
    pub fn read(&mut self, stream: StreamId) -> Inbox {
        loop {
            let got = self.pull(stream);
            self.drive();
            if got == 0 || self.inbox[&stream.0].tail != Tail::Open {
                return self.inbox[&stream.0].clone();
            }
        }
    }

    /// Reads a whole response, which must have been finished cleanly.
    pub fn reply(&mut self, stream: StreamId) -> Message {
        let inbox = self.read(stream);
        assert_eq!(
            inbox.tail,
            Tail::Finished,
            "stream {stream} is not finished"
        );
        message(&inbox.bytes)
    }

    /// Every event the client end has reported so far.
    pub fn events(&mut self) -> &[ConnEvent] {
        let new = self.client.events();
        self.seen.extend(new);
        &self.seen
    }

    /// The codes with which the carrier reset a stream.
    pub fn resets(&mut self, stream: StreamId) -> Vec<u64> {
        self.events()
            .iter()
            .filter_map(|event| match event {
                ConnEvent::Reset { stream: s, code } if *s == stream => Some(*code),
                _ => None,
            })
            .collect()
    }

    /// The codes with which the carrier asked the client to stop sending on
    /// a stream.
    pub fn stops(&mut self, stream: StreamId) -> Vec<u64> {
        self.events()
            .iter()
            .filter_map(|event| match event {
                ConnEvent::Stopped { stream: s, code } if *s == stream => Some(*code),
                _ => None,
            })
            .collect()
    }

    /// The code and reason with which the carrier closed the connection, if
    /// it did.
    pub fn closed(&mut self) -> Option<(u64, String)> {
        self.events().iter().find_map(|event| match event {
            ConnEvent::Closed {
                reason: CloseReason::Peer { code, reason },
            } => Some((*code, String::from_utf8_lossy(reason).into_owned())),
            _ => None,
        })
    }

    /// Checks that the carrier closed the connection with this code, gave a
    /// reason, and is done.
    pub fn expect_connection_error(&mut self, code: u64) {
        let Some((got, reason)) = self.closed() else {
            panic!(
                "the connection is open; {} was expected",
                zero_rs_h3::error::name(code)
            );
        };
        assert_eq!(
            zero_rs_h3::error::name(got),
            zero_rs_h3::error::name(code),
            "closed with {got:#x} ({reason})"
        );
        assert_eq!(got, code);
        assert!(!reason.is_empty(), "a connection error has a reason");
        assert!(self.carrier.is_done());
        assert_eq!(self.carrier.next_timeout(), None);
        assert_eq!(self.carrier.open_requests(), 0);
        // A carrier that is done stays quiet.
        self.drive();
        assert!(self.carrier.is_done());
    }

    /// Checks that the connection is open and the carrier at work.
    pub fn expect_open(&mut self) {
        if let Some((code, reason)) = self.closed() {
            panic!("closed with {} ({reason})", zero_rs_h3::error::name(code));
        }
        assert!(!self.carrier.is_done());
    }

    /// The scripted handler.
    pub fn script(&self) -> &Script {
        self.carrier.handler()
    }
}
