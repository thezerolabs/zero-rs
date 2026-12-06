//! Graceful shutdown of the HTTP/1.1 carrier: `connection: close` on the
//! next response, completion of requests already read, refusal of unread
//! requests arriving at shutdown, and immediate close of idle connections.

mod support;

use bytes::Bytes;
use support::{DATE, Harness, Tail, ok};
use zr_core::{Lsn, Position};
use zr_gateway::{Carrier, Reply, StreamId};
use zr_http::{HttpHandler, HttpOut, HttpRequest, HttpResponse};

fn answer(body: &'static str) -> Reply {
    Reply::Answer {
        position: Position::default(),
        body: Bytes::from_static(body.as_bytes()),
    }
}

fn push(body: &'static str) -> Reply {
    Reply::Push {
        topic: Bytes::new(),
        place: zr_core::Place::whole(Position {
            partition: 0,
            lsn: Lsn(1),
        }),
        body: Bytes::from_static(body.as_bytes()),
    }
}

fn stop(h: &mut Harness) -> bool {
    h.carrier.shutdown(&mut h.server, &mut h.gateway, h.now)
}

#[test]
fn shutdown_while_handling_adds_connection_close_and_skips_pipelined_requests() {
    let mut h = Harness::new();
    h.send(
        "GET /later HTTP/1.1\r\nHost: h\r\n\r\n\
         GET /hello HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    assert_eq!(h.paths(), ["/later"]);
    assert!(stop(&mut h));
    assert!(!h.carrier.is_done());
    // Asking again changes nothing.
    assert!(stop(&mut h));

    h.deliver(answer("done"));
    let (bytes, tail) = h.recv_tail();
    let text = String::from_utf8(bytes).expect("response is text");
    assert_eq!(
        text,
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}\
             content-length: 4\r\nconnection: close\r\n\r\ndone"
        )
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    // The pipelined second request must never reach the handler.
    assert_eq!(h.paths(), ["/later"]);
}

#[test]
fn shutdown_while_reading_body_finishes_request_with_connection_close() {
    let mut h = Harness::new();
    h.send("POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhe");
    assert!(h.paths().is_empty());
    assert!(stop(&mut h));
    assert!(!h.carrier.is_done());

    h.send("llo");
    let (bytes, tail) = h.recv_tail();
    let text = String::from_utf8(bytes).expect("response is text");
    assert_eq!(
        text,
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}\
             content-length: 5\r\nconnection: close\r\n\r\nhello"
        )
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
}

#[test]
fn shutdown_while_idle_closes_immediately_without_a_response() {
    let mut h = Harness::new();
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    assert!(stop(&mut h));
    let (bytes, tail) = h.recv_tail();
    assert!(bytes.is_empty(), "unexpected bytes: {bytes:?}");
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    // Calling again once finished is harmless.
    assert!(stop(&mut h));
}

#[test]
fn shutdown_with_unread_request_refuses_with_503_and_connection_close() {
    let mut h = Harness::new();
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    // Request bytes are waiting in the connection, not yet handed to the carrier.
    h.client
        .write_all(StreamId::SINGLE, b"GET /later HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(stop(&mut h));
    let (bytes, tail) = h.recv_tail();
    let text = String::from_utf8(bytes).expect("response is text");
    assert!(
        text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{text:?}"
    );
    assert!(text.contains("\r\nretry-after: 1\r\n"), "{text:?}");
    assert!(text.contains("\r\nzr-retry-after-ms: 1000\r\n"), "{text:?}");
    assert!(text.contains("\r\nconnection: close\r\n"), "{text:?}");
    assert!(text.contains(&format!("\r\n{DATE}")), "{text:?}");
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert_eq!(h.paths(), ["/hello"]);
}

#[test]
fn shutdown_with_unread_head_request_sends_503_without_body() {
    let mut h = Harness::new();
    h.drive();
    h.client
        .write_all(StreamId::SINGLE, b"HEAD /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(stop(&mut h));
    let (bytes, tail) = h.recv_tail();
    let text = String::from_utf8(bytes).expect("response is text");
    assert!(
        text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{text:?}"
    );
    assert!(text.contains("\r\nconnection: close\r\n"), "{text:?}");
    assert!(
        text.ends_with("\r\n\r\n"),
        "HEAD 503 must have no body: {text:?}"
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert!(h.paths().is_empty());
}

#[test]
fn shutdown_while_previous_response_flushes_refuses_pipelined_next_request() {
    let mut h = Harness::new();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /hello HTTP/1.1\r\nHost: h\r\n\r\n\
          GET /later HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    assert_eq!(h.paths(), ["/hello"]);
    assert!(stop(&mut h));
    assert!(!h.carrier.is_done());

    h.client.set_window(usize::MAX);
    let (bytes, tail) = h.recv_until_quiet();
    let text = String::from_utf8(bytes).expect("responses are text");
    assert!(text.starts_with(&ok("hello")), "{text:?}");
    let rest = &text[ok("hello").len()..];
    assert!(
        rest.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{rest:?}"
    );
    assert!(rest.contains("\r\nconnection: close\r\n"), "{rest:?}");
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert_eq!(h.paths(), ["/hello"]);
}

#[test]
fn shutdown_while_streaming_finishes_stream_and_closes_without_next_request() {
    let mut h = Harness::new();
    h.send("GET /events HTTP/1.1\r\nHost: h\r\n\r\n");
    let head = String::from_utf8(h.recv()).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head:?}");
    assert!(stop(&mut h));
    assert!(!h.carrier.is_done());

    h.send("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    h.deliver(push("one\n"));
    h.deliver(Reply::Lagged {
        topic: Bytes::new(),
        position: Position::default(),
    });
    let (bytes, tail) = h.recv_tail();
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(text, "4\r\none\n\r\n0\r\n\r\n");
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert_eq!(h.paths(), ["/events"]);
}

/// A minimal handler that answers a held request with a streamed response head.
struct DelayedHead {
    waiting: Option<u64>,
}

impl HttpHandler for DelayedHead {
    fn body_limit(&self, _stream: u64, _head: &HttpRequest) -> usize {
        1 << 20
    }

    fn request(
        &mut self,
        stream: u64,
        _request: HttpRequest,
        _gateway: &mut dyn zr_gateway::Dispatch,
        _out: &mut Vec<HttpOut>,
    ) {
        self.waiting = Some(stream);
    }

    fn tunnel_data(
        &mut self,
        _stream: u64,
        _data: &[u8],
        _gateway: &mut dyn zr_gateway::Dispatch,
        _out: &mut Vec<HttpOut>,
    ) {
    }

    fn stream_closed(&mut self, _stream: u64, _gateway: &mut dyn zr_gateway::Dispatch) {
        self.waiting = None;
    }

    fn outbound(
        &mut self,
        _outbound: zr_gateway::Outbound,
        _gateway: &mut dyn zr_gateway::Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        if let Some(stream) = self.waiting.take() {
            out.push(HttpOut::Head {
                stream,
                response: HttpResponse::new(200).body(Bytes::from_static(b"hi")),
            });
            out.push(HttpOut::End { stream });
        }
    }

    fn tick(
        &mut self,
        _now: zr_core::Nanos,
        _gateway: &mut dyn zr_gateway::Dispatch,
        _out: &mut Vec<HttpOut>,
    ) {
    }

    fn next_timeout(&self) -> Option<zr_core::Nanos> {
        None
    }
}

#[test]
fn shutdown_while_handling_adds_connection_close_to_streamed_response_head() {
    let (mut client, mut server) = zr_gateway::testing::MemConn::pair_single();
    let mut gateway = zr_gateway::testing::Recorder::new();
    let mut carrier = zero_rs_h1::H1Carrier::new(
        DelayedHead { waiting: None },
        zero_rs_h1::H1Config::default(),
    );
    let now = 1000 * support::SECOND;
    client.write_all(StreamId::SINGLE, b"GET /stream HTTP/1.1\r\nHost: h\r\n\r\n");
    carrier.drive(&mut server, &mut gateway, now);
    assert!(carrier.shutdown(&mut server, &mut gateway, now));
    carrier.deliver(
        &mut server,
        &mut gateway,
        zr_gateway::Outbound::new(1, answer("")),
        now,
    );
    let (bytes, tail) = support::read_all(&mut client);
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        text.contains("\r\ntransfer-encoding: chunked\r\n"),
        "{text:?}"
    );
    assert!(text.contains("\r\nconnection: close\r\n"), "{text:?}");
    assert!(text.ends_with("2\r\nhi\r\n0\r\n\r\n"), "{text:?}");
    assert_eq!(tail, Tail::Finished);
    assert!(carrier.is_done());
}
