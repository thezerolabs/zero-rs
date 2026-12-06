//! The carrier against an in-memory connection: framing, ordering, limits,
//! timers and back-pressure.

mod support;

use bytes::Bytes;
use support::{DATE, Harness, SECOND, Tail, ok, read_all};
use zero_rs_h1::H1Config;
use zr_core::{Lsn, Position};
use zr_gateway::{Budget, Carrier, CloseReason, ConnEvent, Connection, Reply, StreamId, Transport};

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

/// Sends a request that must be turned down, and checks the answer and that
/// the connection ends after it without the handler seeing anything.
fn rejected(h: &mut Harness, request: &[u8], status: u16) -> String {
    h.send(request);
    let (bytes, tail) = h.recv_tail();
    let text = String::from_utf8(bytes).expect("response is text");
    assert!(
        text.starts_with(&format!("HTTP/1.1 {status} ")),
        "expected {status} for {:?}, got {text:?}",
        String::from_utf8_lossy(request)
    );
    assert!(text.contains("\r\nconnection: close\r\n"), "{text:?}");
    assert!(text.contains(&format!("\r\n{DATE}")), "{text:?}");
    assert_eq!(tail, Tail::Finished, "the connection ends after {status}");
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    text
}

#[test]
fn a_request_with_a_content_length_body() {
    let mut h = Harness::new();
    let got = h.roundtrip(
        "POST /echo?x=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\nhello world",
    );
    assert_eq!(got, ok("hello world"));
    let (stream, request) = &h.script().requests[0];
    assert_eq!(*stream, 1);
    assert_eq!(request.method_str(), "POST");
    assert_eq!(request.path_str(), "/echo");
    assert_eq!(&request.query[..], b"x=1");
    assert_eq!(&request.authority[..], b"example.com");
    assert_eq!(&request.scheme[..], b"http");
    assert_eq!(&request.body[..], b"hello world");
    assert_eq!(request.headers.get_str("content-length"), Some("11"));
    assert!(!request.early);
    assert!(!h.carrier.is_done());
}

#[test]
fn a_body_that_arrives_in_pieces() {
    let mut h = Harness::new();
    h.send("POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n01");
    h.send("2345");
    assert!(h.script().requests.is_empty());
    assert!(h.recv().is_empty());
    h.send("6789");
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("0123456789"));
}

#[test]
fn a_chunked_request_body_with_extensions_and_trailers() {
    let mut h = Harness::new();
    let got = h.roundtrip(
        "POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n\
         5\r\nhello\r\n1;note=x\r\n \r\n5\r\nworld\r\n0\r\nX-Checksum: abc\r\n\r\n",
    );
    assert_eq!(got, ok("hello world"));
    assert_eq!(&h.script().requests[0].1.body[..], b"hello world");
    // The connection is still good for another request.
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    let mut h = Harness::new();
    let got = h.roundtrip(
        "GET /hello HTTP/1.1\r\nHost: h\r\n\r\n\
         POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc\
         POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nde\r\n0\r\n\r\n\
         GET /missing HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    let not_found = format!(
        "HTTP/1.1 404 Not Found\r\ncontent-type: text/plain\r\n{DATE}content-length: 12\r\n\r\nno such path"
    );
    assert_eq!(
        got,
        format!("{}{}{}{}", ok("hello"), ok("abc"), ok("de"), not_found)
    );
    let streams: Vec<u64> = h.script().requests.iter().map(|(s, _)| *s).collect();
    assert_eq!(streams, vec![1, 2, 3, 4]);
}

#[test]
fn a_pipelined_request_waits_for_the_response_before_it() {
    let mut h = Harness::new();
    h.send("GET /later HTTP/1.1\r\nHost: h\r\n\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(h.paths(), vec!["/later"]);
    assert!(h.recv().is_empty());
    // More driving changes nothing: the second request stays where it is.
    h.advance(SECOND);
    assert_eq!(h.paths(), vec!["/later"]);
    // The reply releases the first response, and the second request is
    // handled without anything new arriving from the client.
    h.deliver(answer("at last"));
    assert_eq!(h.paths(), vec!["/later", "/hello"]);
    assert_eq!(
        String::from_utf8(h.recv()).unwrap(),
        format!("{}{}", ok("at last"), ok("hello"))
    );
}

#[test]
fn nothing_is_read_while_a_response_is_pending() {
    let mut h = Harness::new();
    h.send("GET /later HTTP/1.1\r\nHost: h\r\n\r\n");
    h.client.set_window(100);
    let pipelined = "GET /hello HTTP/1.1\r\nHost: h\r\n\r\n".repeat(10);
    let bytes = pipelined.as_bytes();
    let mut sent = h.client.write(StreamId::SINGLE, bytes).unwrap();
    assert_eq!(sent, 100);
    h.advance(SECOND);
    // The carrier has not taken a byte, so the client cannot send more.
    assert_eq!(h.client.write(StreamId::SINGLE, &bytes[sent..]).unwrap(), 0);
    assert_eq!(h.paths(), vec!["/later"]);

    h.deliver(answer("done"));
    let mut got = Vec::new();
    for _ in 0..1000 {
        let wrote = h.client.write(StreamId::SINGLE, &bytes[sent..]).unwrap();
        sent += wrote;
        h.drive();
        let part = h.recv();
        if wrote == 0 && part.is_empty() && sent == bytes.len() {
            break;
        }
        got.extend_from_slice(&part);
    }
    assert_eq!(
        String::from_utf8(got).unwrap(),
        format!("{}{}", ok("done"), ok("hello").repeat(10))
    );
    assert_eq!(h.paths().len(), 11);
}

#[test]
fn a_reply_for_an_exchange_that_is_over_is_dropped() {
    let mut h = Harness::new();
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    h.deliver(answer("stale"));
    assert!(h.recv().is_empty());
    assert!(!h.carrier.is_done());
}

#[test]
fn keep_alive_then_connection_close() {
    let mut h = Harness::new();
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    assert!(!h.carrier.is_done());
    h.send("GET /hello HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    let (got, tail) = h.recv_tail();
    assert_eq!(
        String::from_utf8(got).unwrap(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}content-length: 5\r\nconnection: close\r\n\r\nhello"
        )
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    // What was pipelined behind the last request is never handled.
    assert_eq!(h.paths().len(), 3);
}

#[test]
fn a_handler_can_ask_for_the_connection_to_close() {
    let mut h = Harness::new();
    h.send("GET /close HTTP/1.1\r\nHost: h\r\n\r\n");
    let (got, tail) = h.recv_tail();
    let got = String::from_utf8(got).unwrap();
    assert!(
        got.ends_with("content-length: 3\r\nconnection: close\r\n\r\nbye"),
        "{got:?}"
    );
    assert_eq!(got.matches("connection:").count(), 1);
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
}

#[test]
fn http_1_0_gets_its_response_and_then_the_end() {
    let mut h = Harness::new();
    h.send("GET /hello HTTP/1.0\r\n\r\n");
    let (got, tail) = h.recv_tail();
    assert_eq!(
        String::from_utf8(got).unwrap(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}content-length: 5\r\nconnection: close\r\n\r\nhello"
        )
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert!(h.script().requests[0].1.authority.is_empty());
}

#[test]
fn a_client_that_finishes_after_its_request_still_gets_the_response() {
    let mut h = Harness::new();
    h.client
        .write_all(StreamId::SINGLE, b"GET /later HTTP/1.1\r\nHost: h\r\n\r\n");
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    assert_eq!(h.paths(), vec!["/later"]);
    h.deliver(answer("still here"));
    let (got, tail) = h.recv_tail();
    assert_eq!(String::from_utf8(got).unwrap(), ok("still here"));
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_client_that_finishes_between_requests_ends_the_connection_quietly() {
    let mut h = Harness::new();
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    assert_eq!(h.recv_tail(), (vec![], Tail::Finished));
    assert!(h.carrier.is_done());
}

#[test]
fn head_responses_carry_no_body() {
    let mut h = Harness::new();
    let got = h
        .roundtrip("HEAD /hello HTTP/1.1\r\nHost: h\r\n\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    let head =
        format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}content-length: 5\r\n\r\n");
    assert_eq!(got, format!("{head}{}", ok("hello")));
    // A streamed response to HEAD sends its head and nothing else.
    let got = h.roundtrip(
        "HEAD /stream HTTP/1.1\r\nHost: h\r\n\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    let head = format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}\r\n");
    assert_eq!(got, format!("{head}{}", ok("hello")));
}

#[test]
fn responses_without_content_have_no_length_and_no_body() {
    let mut h = Harness::new();
    let got = h.roundtrip(
        "GET /nocontent HTTP/1.1\r\nHost: h\r\n\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    let empty = format!("HTTP/1.1 204 No Content\r\ncontent-type: text/plain\r\n{DATE}\r\n");
    assert_eq!(got, format!("{empty}{}", ok("hello")));
}

#[test]
fn expect_100_continue_is_answered_before_the_body_is_read() {
    let mut h = Harness::new();
    h.send("POST /echo HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n");
    assert_eq!(h.recv(), b"HTTP/1.1 100 Continue\r\n\r\n");
    assert!(h.script().requests.is_empty());
    h.send("body");
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("body"));

    // With a chunked body too.
    h.send("POST /echo HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n");
    assert_eq!(h.recv(), b"HTTP/1.1 100 Continue\r\n\r\n");
    h.send("1\r\nz\r\n0\r\n\r\n");
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("z"));

    // Nothing to continue with when there is no body.
    let got = h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\n\r\n");
    assert_eq!(got, ok("hello"));
}

#[test]
fn a_body_too_large_is_refused_instead_of_continued() {
    let mut h = Harness::new();
    let got = rejected(
        &mut h,
        b"POST /small HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\n",
        413,
    );
    assert!(!got.contains("100 Continue"));
    assert!(h.script().requests.is_empty());
}

#[test]
fn a_body_over_the_limit_gets_413() {
    let mut h = Harness::new();
    let got = rejected(
        &mut h,
        b"POST /small HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\n123456789",
        413,
    );
    assert!(got.starts_with("HTTP/1.1 413 Content Too Large\r\n"));
    assert!(got.ends_with("\r\n\r\nrequest body too large\n"));

    // Exactly at the limit is fine.
    let mut h = Harness::new();
    let got = h.roundtrip("POST /small HTTP/1.1\r\nHost: h\r\nContent-Length: 8\r\n\r\n12345678");
    assert_eq!(got, ok("12345678"));

    // A chunked body is refused as soon as a chunk would pass the limit.
    let mut h = Harness::new();
    rejected(
        &mut h,
        b"POST /small HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n5\r\n",
        413,
    );
    let mut h = Harness::new();
    let got = h.roundtrip(
        "POST /small HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n4\r\n5678\r\n0\r\n\r\n",
    );
    assert_eq!(got, ok("12345678"));
    assert!(h.script().closed.is_empty());
}

#[test]
fn malformed_requests_are_turned_down_and_the_connection_closed() {
    let cases: &[(&[u8], u16)] = &[
        (b"GET\r\n\r\n", 400),
        (b"GET /\r\n\r\n", 400),
        (b"GET / HTTP/1.1 extra\r\nHost: h\r\n\r\n", 400),
        (b"G@T / HTTP/1.1\r\nHost: h\r\n\r\n", 400),
        (b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x9a\x00", 400),
        (b"GET / HTTP/2.0\r\nHost: h\r\n\r\n", 505),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 505),
        (b"GET / HTTP/1.1\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n", 400),
        (b"GET nowhere HTTP/1.1\r\nHost: h\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost : h\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost: h\r\n continued: x\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost: h\r\nX: a\x00b\r\n\r\n", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3, 4\r\n\r\nabcd", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: +3\r\n\r\nabc", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: three\r\n\r\nabc", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\n", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, identity\r\n\r\n", 400),
        (b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 501),
        (b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        (b"POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 400),
        (b"POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\nabc\n0\n\n", 400),
        (b"POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcd\r\n0\r\n\r\n", 400),
        (b"POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nbad trailer\r\n\r\n", 400),
        (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 501),
        (b"GET * HTTP/1.1\r\nHost: h\r\n\r\n", 400),
    ];
    for (request, status) in cases {
        let mut h = Harness::new();
        rejected(&mut h, request, *status);
        assert!(
            h.script().requests.is_empty(),
            "{:?}",
            String::from_utf8_lossy(request)
        );
        assert!(h.script().closed.is_empty());
    }
}

#[test]
fn heads_over_the_limits_are_turned_down() {
    let config = || H1Config {
        max_head_bytes: 256,
        max_headers: 4,
        ..H1Config::default()
    };

    let mut h = Harness::with(config());
    let long = format!(
        "GET / HTTP/1.1\r\nHost: h\r\nX-Long: {}\r\n\r\n",
        "v".repeat(300)
    );
    let got = rejected(&mut h, long.as_bytes(), 431);
    assert!(got.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));

    let mut h = Harness::with(config());
    rejected(
        &mut h,
        b"GET / HTTP/1.1\r\nHost: h\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n",
        431,
    );

    let mut h = Harness::with(config());
    let long = format!("GET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "p".repeat(300));
    let got = rejected(&mut h, long.as_bytes(), 414);
    assert!(got.starts_with("HTTP/1.1 414 URI Too Long\r\n"));

    let mut h = Harness::with(config());
    rejected(&mut h, "M".repeat(300).as_bytes(), 501);

    // The limit is reached without a line ever ending: no need to wait.
    let mut h = Harness::with(config());
    h.send(format!(
        "GET / HTTP/1.1\r\nHost: h\r\nX-Long: {}",
        "v".repeat(100)
    ));
    assert!(h.recv().is_empty());
    rejected(&mut h, "v".repeat(200).as_bytes(), 431);

    // A head that fits exactly, with four fields, is accepted.
    let mut h = Harness::with(config());
    let got = h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n");
    assert_eq!(got, ok("hello"));
}

#[test]
fn an_incomplete_request_followed_by_the_end_is_an_error() {
    let mut h = Harness::new();
    h.client
        .write_all(StreamId::SINGLE, b"GET /hello HTTP/1.1\r\nHost: h\r\n");
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    let (got, tail) = h.recv_tail();
    assert!(
        String::from_utf8(got)
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request\r\n")
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());

    let mut h = Harness::new();
    h.client.write_all(
        StreamId::SINGLE,
        b"POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nab",
    );
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    let (got, tail) = h.recv_tail();
    assert!(
        String::from_utf8(got)
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request\r\n")
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done() && h.script().requests.is_empty());
}

#[test]
fn empty_lines_before_a_request_and_absolute_targets() {
    let mut h = Harness::new();
    let got = h.roundtrip("\r\n\r\n\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n\r\nGET http://other.example:8080/hello?a=b HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(got, format!("{}{}", ok("hello"), ok("hello")));
    let second = &h.script().requests[1].1;
    assert_eq!(&second.authority[..], b"other.example:8080");
    assert_eq!(
        (second.path_str(), &second.query[..]),
        ("/hello", &b"a=b"[..])
    );
}

#[test]
fn the_first_timeout_is_asked_for_at_once_and_then_follows_the_clock() {
    let mut h = Harness::new();
    assert_eq!(h.carrier.next_timeout(), Some(0));
    h.drive();
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 10 * SECOND));
    h.send("GET /he");
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 10 * SECOND));
    h.send("llo HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 60 * SECOND));
    h.send("GET /later HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(h.carrier.next_timeout(), None);
}

#[test]
fn a_connection_that_never_speaks_is_closed_quietly() {
    let mut h = Harness::new();
    h.drive();
    h.advance(10 * SECOND - 1);
    assert!(!h.carrier.is_done());
    h.advance(1);
    assert!(h.carrier.is_done());
    assert_eq!(h.recv_tail(), (vec![], Tail::Finished));
}

#[test]
fn a_head_that_takes_too_long_gets_408() {
    let mut h = Harness::new();
    h.drive();
    h.advance(5 * SECOND);
    h.send("GET /hello HTTP/1.1\r\nHost: h\r\n");
    h.advance(10 * SECOND - 1);
    assert!(h.recv().is_empty());
    h.advance(1);
    let (got, tail) = h.recv_tail();
    let got = String::from_utf8(got).unwrap();
    assert!(
        got.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
        "{got:?}"
    );
    assert!(got.contains("connection: close\r\n"));
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert!(h.script().requests.is_empty());
}

#[test]
fn a_body_that_takes_too_long_gets_408() {
    // With no minimum rate, the time is for the whole body.
    let mut h = Harness::with(H1Config {
        min_rate: 0,
        ..H1Config::default()
    });
    h.send("POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nabc");
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 30 * SECOND));
    h.advance(29 * SECOND);
    h.send("def");
    h.advance(SECOND);
    let (got, tail) = h.recv_tail();
    assert!(
        String::from_utf8(got)
            .unwrap()
            .starts_with("HTTP/1.1 408 Request Timeout\r\n")
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done() && h.script().requests.is_empty());
}

#[test]
fn an_idle_connection_is_closed_after_the_idle_timeout() {
    let mut h = Harness::new();
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    h.advance(60 * SECOND - 1);
    assert!(!h.carrier.is_done());
    // Empty lines do not count as the start of a request.
    h.send("\r\n");
    h.advance(1);
    assert!(h.carrier.is_done());
    assert_eq!(h.recv_tail(), (vec![], Tail::Finished));
}

#[test]
fn the_idle_wait_starts_when_the_response_has_left() {
    // The slowest client that is served takes fifty bytes a second.
    let mut h = Harness::with(H1Config {
        min_rate: 50,
        ..H1Config::default()
    });
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=5000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(1000);
    h.drive();
    // The client takes a little every twenty seconds: slow, never stalled.
    let mut got = 0;
    for _ in 0..4 {
        h.advance(20 * SECOND);
        got += read_all(&mut h.client).0.len();
        h.drive();
    }
    assert_eq!(got, 4000);
    assert!(!h.carrier.is_done());
    let (rest, tail) = h.recv_until_quiet();
    assert!(rest.len() > 1000 && rest.ends_with(b"xxxx"));
    assert_eq!(tail, Tail::Open);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 60 * SECOND));
    h.advance(60 * SECOND);
    assert!(h.carrier.is_done());
}

#[test]
fn no_deadline_runs_while_the_handler_has_the_request() {
    let mut h = Harness::new();
    h.send("GET /later HTTP/1.1\r\nHost: h\r\n\r\n");
    h.advance(3600 * SECOND);
    assert!(!h.carrier.is_done());
    h.deliver(answer("slow"));
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("slow"));
}

#[test]
fn a_streamed_response_is_chunked() {
    let mut h = Harness::new();
    let got = h
        .roundtrip("GET /stream HTTP/1.1\r\nHost: h\r\n\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    let streamed = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}transfer-encoding: chunked\r\n\r\n\
         6\r\nfirst;\r\n7\r\nsecond;\r\n5\r\nthird\r\n0\r\n\r\n"
    );
    assert_eq!(got, format!("{streamed}{}", ok("hello")));
}

#[test]
fn a_streamed_response_to_http_1_0_runs_to_the_end_of_the_connection() {
    let mut h = Harness::new();
    h.send("GET /stream HTTP/1.0\r\n\r\n");
    let (got, tail) = h.recv_tail();
    assert_eq!(
        String::from_utf8(got).unwrap(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}connection: close\r\n\r\nfirst;second;third"
        )
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
}

#[test]
fn a_stream_fed_by_replies_and_ended_by_one() {
    let mut h = Harness::new();
    h.send("GET /events HTTP/1.1\r\nHost: h\r\n\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n{DATE}transfer-encoding: chunked\r\n\r\n"
    );
    assert_eq!(String::from_utf8(h.recv()).unwrap(), head);
    h.deliver(push("one"));
    h.deliver(push("twelve bytes"));
    assert_eq!(h.recv(), b"3\r\none\r\nc\r\ntwelve bytes\r\n");
    assert_eq!(h.paths(), vec!["/events"]);
    h.deliver(Reply::Lagged {
        topic: Bytes::new(),
        position: Position::default(),
    });
    assert_eq!(
        String::from_utf8(h.recv()).unwrap(),
        format!("0\r\n\r\n{}", ok("hello"))
    );
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_tunnel_carries_bytes_both_ways_until_the_handler_ends_it() {
    let mut h = Harness::new();
    // Bytes behind the request that opens the tunnel belong to the tunnel.
    h.send("GET /tunnel HTTP/1.1\r\nHost: h\r\n\r\nearly");
    assert_eq!(
        String::from_utf8(h.recv()).unwrap(),
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: test\r\nconnection: Upgrade\r\n\r\nEARLY"
    );
    h.send("GET /hello HTTP/1.1\r\n\r\n");
    assert_eq!(h.recv(), b"GET /HELLO HTTP/1.1\r\n\r\n");
    assert_eq!(h.paths(), vec!["/tunnel"]);
    assert_eq!(h.carrier.next_timeout(), None);
    h.send("bye");
    assert_eq!(h.recv_tail(), (b"closing".to_vec(), Tail::Finished));
    assert!(h.carrier.is_done());
    assert_eq!(h.script().tunnel, b"earlyGET /hello HTTP/1.1\r\n\r\nbye");
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_client_that_ends_a_tunnel_is_reported_to_the_handler() {
    let mut h = Harness::new();
    h.send("GET /tunnel HTTP/1.1\r\nHost: h\r\n\r\n");
    h.send("abc");
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    assert_eq!(h.script().closed, vec![1]);
    let (got, tail) = h.recv_tail();
    assert!(got.ends_with(b"\r\n\r\nABC"));
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
}

#[test]
fn a_response_larger_than_the_window_is_written_as_room_appears() {
    let mut h = Harness::new();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=100000 HTTP/1.1\r\nHost: h\r\n\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(1000);
    h.drive();
    // The second request is not looked at while the first response waits.
    assert_eq!(h.paths(), vec!["/big"]);
    let (first, tail) = read_all(&mut h.client);
    assert_eq!((first.len(), tail), (1000, Tail::Open));
    assert_eq!(h.paths(), vec!["/big"]);
    h.drive();
    let (rest, tail) = h.recv_until_quiet();
    assert_eq!(tail, Tail::Open);
    let all = [first, rest].concat();
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}content-length: 100000\r\n\r\n"
    );
    let expected = [
        head.as_bytes(),
        &vec![b'x'; 100_000],
        ok("hello").as_bytes(),
    ]
    .concat();
    assert_eq!(all.len(), expected.len());
    assert!(all == expected);
    assert_eq!(h.paths(), vec!["/big", "/hello"]);
    assert!(!h.carrier.is_done());
}

#[test]
fn a_streamed_body_the_client_does_not_read_is_abandoned() {
    let config = H1Config {
        max_pending_output: 4096,
        ..H1Config::default()
    };
    let mut h = Harness::with(config);
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /flood?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(1000);
    h.drive();
    assert_eq!(h.script().closed, vec![1]);
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    let events = h.client.events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            ConnEvent::Closed { reason: CloseReason::Peer { code, .. } } if *code != 0
        )),
        "{events:?}"
    );
    // Replies that come later are ignored.
    h.deliver(push("late"));
    assert_eq!(h.script().closed, vec![1]);
}

#[test]
fn a_streamed_body_within_the_limit_survives_a_slow_reader() {
    let config = H1Config {
        max_pending_output: 200_000,
        ..H1Config::default()
    };
    let mut h = Harness::with(config);
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /flood?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(1000);
    h.drive();
    assert!(h.script().closed.is_empty());
    let (got, tail) = h.recv_until_quiet();
    assert_eq!(tail, Tail::Open);
    assert!(got.ends_with(&[&[b'f'; 100][..], &b"\r\n"[..]].concat()));
    assert!(got.len() > 100_000);
    assert!(!h.carrier.is_done());
}

#[test]
fn a_tunnel_the_client_does_not_read_is_abandoned() {
    let config = H1Config {
        max_pending_output: 4096,
        ..H1Config::default()
    };
    let mut h = Harness::with(config);
    h.send("GET /tunnel HTTP/1.1\r\nHost: h\r\n\r\n");
    h.recv();
    h.client.write_all(StreamId::SINGLE, b"flood 50000");
    h.client.set_window(500);
    h.drive();
    assert_eq!(h.script().closed, vec![1]);
    assert!(h.carrier.is_done());
}

#[test]
fn a_streamed_body_that_ends_with_more_waiting_than_the_bound_is_abandoned() {
    let config = H1Config {
        max_pending_output: 4096,
        ..H1Config::default()
    };
    let mut h = Harness::with(config);
    // The handler sends the head, the whole body and the end in one call.
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /burst?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(1000);
    h.drive();
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    assert!(abandoned_for(&mut h, "client is not reading"));
    // The handler had ended the exchange itself.
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_tunnel_that_ends_with_more_waiting_than_the_bound_is_abandoned() {
    let config = H1Config {
        max_pending_output: 4096,
        ..H1Config::default()
    };
    let mut h = Harness::with(config);
    h.send("GET /tunnel HTTP/1.1\r\nHost: h\r\n\r\n");
    h.recv();
    // The handler answers with its last bytes and the end of the tunnel.
    h.client.write_all(StreamId::SINGLE, b"last 50000");
    h.client.set_window(500);
    h.drive();
    assert!(h.carrier.is_done());
    assert!(abandoned_for(&mut h, "client is not reading"));
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_whole_response_is_not_counted_against_the_bound_on_pending_output() {
    let config = H1Config {
        max_pending_output: 4096,
        ..H1Config::default()
    };
    let mut h = Harness::with(config);
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(1000);
    h.drive();
    // The handler chose its size, and nothing is added to it while it
    // leaves.
    assert!(!h.carrier.is_done());
    let (got, tail) = h.recv_until_quiet();
    assert_eq!(tail, Tail::Open);
    assert!(got.len() > 100_000 && got.ends_with(&[b'x'; 1000]));
    assert!(!h.carrier.is_done());
}

#[test]
fn output_that_stalls_closes_the_connection() {
    // At fifty bytes a second, a thousand bytes are worth twenty seconds.
    let mut h = Harness::with(H1Config {
        min_rate: 50,
        ..H1Config::default()
    });
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=5000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(1000);
    h.drive();
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 30 * SECOND));
    // Progress pushes the deadline back.
    h.advance(20 * SECOND);
    let (got, _) = read_all(&mut h.client);
    assert_eq!(got.len(), 1000);
    h.drive();
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 30 * SECOND));
    h.advance(30 * SECOND - 1);
    assert!(!h.carrier.is_done());
    h.advance(1);
    assert!(h.carrier.is_done());
    // The response was already complete as far as the handler knows.
    assert!(h.script().closed.is_empty());
    let (_, tail) = read_all(&mut h.client);
    assert_eq!(tail, Tail::Closed);
}

#[test]
fn a_reset_from_the_handler_closes_the_connection() {
    for path in ["/reset", "/silent-end"] {
        let mut h = Harness::new();
        h.send(format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n"));
        assert!(h.carrier.is_done());
        assert_eq!(read_all(&mut h.client), (vec![], Tail::Closed));
        // The handler ended the exchange itself, so it is not told.
        assert!(h.script().closed.is_empty());
    }
}

#[test]
fn a_connection_that_goes_away_ends_the_open_exchange() {
    let mut h = Harness::new();
    h.send("GET /later HTTP/1.1\r\nHost: h\r\n\r\n");
    h.client.close(0, b"");
    h.drive();
    assert_eq!(h.script().closed, vec![1]);
    assert!(h.carrier.is_done());
    h.deliver(answer("too late"));
    assert_eq!(h.script().closed, vec![1]);

    // With no exchange open there is nothing to report.
    let mut h = Harness::new();
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
    h.client.close(0, b"");
    h.drive();
    assert!(h.script().closed.is_empty());
    assert!(h.carrier.is_done());

    // A request still being read was never given to the handler.
    let mut h = Harness::new();
    h.send("POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nab");
    h.client.close(7, b"gone");
    h.drive();
    assert!(h.script().closed.is_empty() && h.script().requests.is_empty());
    assert!(h.carrier.is_done());
}

#[test]
fn alt_svc_is_added_to_every_response() {
    let config = H1Config {
        alt_svc: Some("h3=\":443\"; ma=3600".into()),
        ..H1Config::default()
    };
    let mut h = Harness::with(config);
    let got = h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(
        got,
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}alt-svc: h3=\":443\"; ma=3600\r\ncontent-length: 5\r\n\r\nhello"
        )
    );
    let got = h.roundtrip("GET /stream HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(got.contains("\r\nalt-svc: h3=\":443\"; ma=3600\r\n"));
    let got = rejected(&mut h, b"BAD\r\n\r\n", 400);
    assert!(got.contains("\r\nalt-svc: h3=\":443\"; ma=3600\r\n"));
}

#[test]
fn framing_fields_from_the_handler_and_unsafe_values_are_not_sent() {
    let mut h = Harness::new();
    let got = h.roundtrip("GET /inject HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(
        got,
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nx-good: yes\r\n{DATE}content-length: 2\r\n\r\nok"
        )
    );
}

#[test]
fn connection_options_from_the_handler_share_the_carriers_field() {
    let mut h = Harness::new();
    h.send("GET /upgrade-required HTTP/1.1\r\nHost: h\r\n\r\n");
    let (got, tail) = h.recv_tail();
    assert_eq!(
        String::from_utf8(got).unwrap(),
        format!(
            "HTTP/1.1 426 Upgrade Required\r\ncontent-type: text/plain\r\nupgrade: websocket\r\n{DATE}content-length: 15\r\nconnection: Upgrade, close\r\n\r\nuse a WebSocket"
        )
    );
    assert_eq!(tail, Tail::Finished);
}

#[test]
fn early_data_and_the_scheme_come_from_the_connection() {
    let mut h = Harness::new();
    h.server.info_mut().transport = Transport::Tls;
    h.client.set_early(true);
    h.send("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    h.client.set_early(false);
    h.send("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    let requests = &h.script().requests;
    assert!(requests[0].1.early && !requests[1].1.early);
    assert_eq!(&requests[0].1.scheme[..], b"https");
}

#[test]
fn the_handler_is_ticked_when_its_time_comes() {
    let mut h = Harness::new();
    h.send("GET /ticker HTTP/1.1\r\nHost: h\r\n\r\n");
    // The handler asked for a tick at once to learn the time.
    assert_eq!(h.script().ticks, vec![h.now]);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 5 * SECOND));
    h.recv();
    h.advance(5 * SECOND - 1);
    assert_eq!(h.script().ticks.len(), 1);
    h.advance(1);
    assert_eq!(h.script().ticks.len(), 2);
    assert_eq!(h.recv(), b"5\r\ntick;\r\n");
    h.advance(5 * SECOND);
    assert_eq!(h.recv(), b"5\r\ntick;\r\n");
}

/// A connection whose request has 40,000 of its 50,000 bytes of body in,
/// against `budget`.
fn part_upload(budget: &Budget) -> Harness {
    let mut h = Harness::new();
    h.gateway.budget = budget.clone();
    h.send(
        [
            &b"POST /hello HTTP/1.1\r\nHost: h\r\ncontent-length: 50000\r\n\r\n"[..],
            &[b'x'; 40_000][..],
        ]
        .concat(),
    );
    h
}

/// Whether the connection was closed under the client, as the carrier
/// does when it gives up, for this reason.
fn abandoned_for(h: &mut Harness, why: &str) -> bool {
    h.client.events().iter().any(|e| {
        matches!(
            e,
            ConnEvent::Closed { reason: CloseReason::Peer { code, reason } }
                if *code != 0 && reason[..] == *why.as_bytes()
        )
    })
}

#[test]
fn a_body_is_handed_to_the_handler_with_the_charge_that_holds_it() {
    // The charge for the body goes to the handler with it, so its bytes are
    // not given back to the budget only to be taken again at once.
    let budget = Budget::new(1 << 20);
    let mut h = part_upload(&budget);
    h.send([b'x'; 10_000]);
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("hello"));
    assert_eq!(h.script().handed, vec![(50_000, 50_000)]);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_body_is_charged_by_the_carrier_only_until_the_handler_has_it() {
    // The handler charges the body of a request it has been handed, against
    // the same budget, for as long as the request is in hand. The carrier's
    // charge for it is gone by then, or the body would count twice.
    let budget = Budget::new(1 << 20);
    let mut h = part_upload(&budget);
    assert_eq!(budget.used(), 40_000);
    h.send([b'x'; 10_000]);
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("hello"));
    assert_eq!(h.script().charged, vec![0]);
    assert_eq!(budget.used(), 0);
}

#[test]
fn bodies_past_the_memory_budget_are_refused_until_others_end() {
    // Eight connections with bodies arriving, and room for four of them.
    let budget = Budget::new(4 * 40_000 + 1000);
    let mut harnesses: Vec<Harness> = (0..8).map(|_| part_upload(&budget)).collect();
    for (i, h) in harnesses.iter_mut().enumerate() {
        let got = String::from_utf8(h.recv()).unwrap();
        if i < 4 {
            assert_eq!(got, "", "{i}");
            assert!(!h.carrier.is_done(), "{i}");
        } else {
            assert!(got.starts_with("HTTP/1.1 503 "), "{i}: {got}");
            assert!(got.contains("connection: close\r\n"), "{i}: {got}");
            assert!(h.carrier.is_done(), "{i}");
        }
    }
    assert_eq!(budget.used(), 4 * 40_000);
    assert!(harnesses.iter().all(|h| h.script().requests.is_empty()));

    // A request that arrives whole is handed on at once, and holds nothing
    // between calls, however little room is left.
    let mut whole = Harness::new();
    whole.gateway.budget = budget.clone();
    let request = [
        &b"POST /hello HTTP/1.1\r\nHost: h\r\ncontent-length: 2000\r\n\r\n"[..],
        &[b'y'; 2000][..],
    ]
    .concat();
    assert_eq!(whole.roundtrip(request), ok("hello"));
    assert_eq!(budget.used(), 4 * 40_000);

    // A body that is complete goes to the handler, and its part is free.
    harnesses[0].send([b'x'; 10_000]);
    assert_eq!(String::from_utf8(harnesses[0].recv()).unwrap(), ok("hello"));
    assert_eq!(budget.used(), 3 * 40_000);
    // Connections that end give back what they held, and then as many
    // parts fit as before.
    harnesses.clear();
    assert_eq!(budget.used(), 0);
    let harnesses: Vec<Harness> = (0..4).map(|_| part_upload(&budget)).collect();
    assert!(harnesses.iter().all(|h| !h.carrier.is_done()));
    assert_eq!(budget.used(), 4 * 40_000);
}

#[test]
fn output_past_the_memory_budget_closes_connections_until_others_end() {
    // Eight clients that read 1000 bytes of a 40,000-byte response and no
    // more, and room for four of the rest.
    let budget = Budget::new(4 * 40_000 + 1000);
    let start = |budget: &Budget| {
        let mut h = Harness::new();
        h.gateway.budget = budget.clone();
        h.client.set_window(1000);
        h.send("GET /big?n=40000 HTTP/1.1\r\nHost: h\r\n\r\n");
        h
    };
    let mut harnesses: Vec<Harness> = (0..8).map(|_| start(&budget)).collect();
    for (i, h) in harnesses.iter_mut().enumerate() {
        assert_eq!(h.carrier.is_done(), i >= 4, "{i}");
        assert_eq!(
            abandoned_for(h, "the server is short of memory"),
            i >= 4,
            "{i}"
        );
    }
    let held = budget.used();
    assert!(held > 4 * 39_000 && held <= 4 * 40_000, "{held}");

    // A client that takes its response gives its part back.
    let (got, tail) = harnesses[0].recv_until_quiet();
    assert_eq!(tail, Tail::Open);
    assert!(got.ends_with(&[b'x'; 1000]));
    assert_eq!(budget.used(), held / 4 * 3);
    // So do clients that leave, and then as many responses fit as before.
    harnesses.clear();
    assert_eq!(budget.used(), 0);
    let harnesses: Vec<Harness> = (0..4).map(|_| start(&budget)).collect();
    assert!(harnesses.iter().all(|h| !h.carrier.is_done()));
    assert_eq!(budget.used(), held);
}
