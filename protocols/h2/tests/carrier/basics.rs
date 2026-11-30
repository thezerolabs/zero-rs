//! Requests and responses, one at a time and several at once.

use bytes::Bytes;
use zero_rs_h2::H2Config;
use zr_core::Timestamp;
use zr_http::{HttpOut, HttpResponse, Version};

use crate::script::Script;
use crate::session::{SECOND, Session, get_fields};
use crate::wire::{Event, setting};

#[test]
fn the_server_starts_with_its_settings_and_its_window() {
    let mut s = Session::start(
        H2Config::default(),
        Script::new(crate::script::Answer::Echo),
    );
    // It does not wait for the client.
    s.pump();
    assert_eq!(
        s.next(),
        Event::Settings(vec![
            (setting::MAX_CONCURRENT_STREAMS, 128),
            (setting::INITIAL_WINDOW_SIZE, 1024 * 1024),
            (setting::MAX_FRAME_SIZE, 16_384),
            (setting::MAX_HEADER_LIST_SIZE, 64 * 1024),
            (setting::ENABLE_PUSH, 0),
            (setting::ENABLE_CONNECT_PROTOCOL, 1),
        ])
    );
    assert_eq!(
        s.next(),
        Event::WindowUpdate {
            stream: 0,
            increment: 4 * 1024 * 1024 - 65_535
        }
    );
    assert!(s.events.is_empty());
    assert!(!s.is_done());
}

#[test]
fn a_get_is_handed_over_and_answered() {
    let mut s = Session::open(H2Config::default());
    s.gateway.now = Timestamp(784_111_777 * SECOND);
    s.request(
        1,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/hello/world?x=1&y=2?z"),
            ("accept", "*/*"),
            ("cookie", "a=1"),
            ("cookie", "b=2"),
        ],
        true,
    );
    let request = s.script().request(1);
    assert_eq!(request.version, Version::H2);
    assert_eq!(&request.method[..], b"GET");
    assert_eq!(&request.scheme[..], b"https");
    assert_eq!(&request.authority[..], b"example.com");
    assert_eq!(&request.path[..], b"/hello/world");
    assert_eq!(&request.query[..], b"x=1&y=2?z");
    assert!(request.protocol.is_empty());
    assert!(request.body.is_empty());
    assert!(!request.early);
    assert_eq!(request.headers.get_str("accept"), Some("*/*"));
    assert_eq!(request.headers.get_str("cookie"), Some("a=1; b=2"));
    assert_eq!(request.headers.len(), 2);

    // The echo has no body, so the header block ends the stream.
    let response = s.exchange(1);
    assert_eq!(
        response.heads,
        vec![vec![
            (":status".to_string(), "200".to_string()),
            (
                "content-type".to_string(),
                "application/octet-stream".to_string()
            ),
            ("content-length".to_string(), "0".to_string()),
            (
                "date".to_string(),
                "Sun, 06 Nov 1994 08:49:37 GMT".to_string()
            ),
        ]]
    );
    assert!(response.ended);
    assert!(response.data_frames.is_empty());
    assert_eq!(response.reset, None);
    assert!(s.events.is_empty());
    assert!(s.script().closed.is_empty());
    assert!(s.script().held().is_empty());
}

#[test]
fn a_post_carries_its_body_both_ways() {
    let mut s = Session::open(H2Config::default());
    let body: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    s.post(1, "/upload", &body);
    let request = s.script().request(1);
    assert_eq!(&request.method[..], b"POST");
    assert_eq!(&request.path[..], b"/upload");
    assert_eq!(&request.body[..], &body[..]);
    assert_eq!(request.headers.get_str("content-length"), Some("40000"));

    let response = s.exchange(1);
    assert_eq!(response.status(), 200);
    assert_eq!(response.header("content-length"), Some("40000"));
    assert_eq!(response.body, body);
    // Headers, then DATA no larger than a frame may be, the last ending
    // the stream.
    assert_eq!(response.head_frames, [1]);
    assert_eq!(response.data_frames, [16_384, 16_384, 7_232]);
    assert!(response.ended);
    assert_eq!(response.reset, None);
}

#[test]
fn a_request_without_a_body_may_end_with_an_empty_data_frame() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &get_fields("/"), false);
    assert!(s.script().requests.is_empty());
    s.upload(1, &[], true);
    assert_eq!(s.script().requests.len(), 1);
    assert_eq!(s.exchange(1).status(), 200);
}

#[test]
fn several_streams_are_answered_in_any_order() {
    let mut s = Session::open_held();
    for stream in [1, 3, 5, 7] {
        s.get(stream, &format!("/{stream}"));
    }
    assert_eq!(s.script().held(), [1, 3, 5, 7]);
    assert!(s.events.is_empty());
    for stream in [5u32, 1, 7, 3] {
        let body = format!("answer to {stream}");
        s.reply(vec![HttpOut::Response {
            stream: u64::from(stream),
            response: HttpResponse::text(200, body.clone()),
        }]);
        // Only that stream is heard from.
        let Some(Event::Headers { stream: id, .. }) = s.events.front() else {
            panic!("{:?}", s.events);
        };
        assert_eq!(*id, stream);
        let response = s.exchange(stream);
        assert_eq!(response.status(), 200);
        assert_eq!(response.body, body.as_bytes());
        assert!(response.ended);
        assert!(s.events.is_empty());
    }
    assert!(s.script().held().is_empty());
    assert!(s.script().closed.is_empty());
    s.expect_alive();
}

#[test]
fn responses_that_are_ready_together_take_turns() {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(crate::script::Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.grant(0, 1 << 20);
    s.get(1, "/a");
    s.get(3, "/b");
    let big = |byte: u8| Bytes::from(vec![byte; 50_000]);
    s.reply(vec![
        HttpOut::Response {
            stream: 1,
            response: HttpResponse::new(200).body(big(b'a')),
        },
        HttpOut::Response {
            stream: 3,
            response: HttpResponse::new(200).body(big(b'b')),
        },
    ]);
    // Neither waits for all of the other.
    let order: Vec<u32> = s
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Data { stream, .. } => Some(*stream),
            _ => None,
        })
        .collect();
    assert_eq!(order, [1, 3, 1, 3, 1, 3, 1, 3]);
    for (stream, byte) in [(1, b'a'), (3, b'b')] {
        let response = s.exchange(stream);
        assert_eq!(response.body, vec![byte; 50_000]);
        assert!(response.ended);
    }
}

#[test]
fn a_head_request_gets_the_fields_and_no_body() {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::with(|stream, request| {
            let response = match &request.path[..] {
                b"/sized" => HttpResponse::text(200, "twelve bytes"),
                b"/declared" => HttpResponse::new(200).header("content-length", "777"),
                _ => HttpResponse::new(200),
            };
            vec![HttpOut::Response { stream, response }]
        }),
        &[],
    );
    let head = |path| {
        [
            (":method", "HEAD"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ]
    };
    // The length of the body the handler gave, which is not sent.
    s.request(1, &head("/sized"), true);
    let response = s.exchange(1);
    assert_eq!(response.header("content-length"), Some("12"));
    assert!(response.ended && response.data_frames.is_empty());
    // The length the handler declared for a body it did not make.
    s.request(3, &head("/declared"), true);
    let response = s.exchange(3);
    assert_eq!(response.header("content-length"), Some("777"));
    assert!(response.ended && response.data_frames.is_empty());
    // Nothing said, nothing claimed.
    s.request(5, &head("/"), true);
    let response = s.exchange(5);
    assert_eq!(response.header("content-length"), None);
    assert!(response.ended && response.data_frames.is_empty());
}

#[test]
fn responses_that_cannot_have_content_have_none() {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::with(|stream, request| {
            let status = match &request.path[..] {
                b"/204" => 204,
                _ => 304,
            };
            vec![HttpOut::Response {
                stream,
                response: HttpResponse::text(status, "not to be sent")
                    .header("content-length", "4321"),
            }]
        }),
        &[],
    );
    s.get(1, "/204");
    let response = s.exchange(1);
    assert_eq!(response.status(), 204);
    assert_eq!(response.header("content-length"), None);
    assert!(response.ended && response.data_frames.is_empty());
    // A 304 says what the 200 would have, if the handler says it.
    s.get(3, "/304");
    let response = s.exchange(3);
    assert_eq!(response.status(), 304);
    assert_eq!(response.header("content-length"), Some("4321"));
    assert!(response.ended && response.data_frames.is_empty());
}

#[test]
fn the_carrier_writes_the_framing_fields_itself() {
    let mut s = Session::open_with(
        H2Config {
            alt_svc: Some("h3=\":443\"; ma=86400".to_string()),
            ..H2Config::default()
        },
        Script::with(|stream, request| {
            let mut response = HttpResponse::text(200, "body")
                .header("content-length", "999")
                .header("connection", "close")
                .header("keep-alive", "timeout=5")
                .header("transfer-encoding", "chunked")
                .header("upgrade", "websocket")
                .header("proxy-connection", "keep-alive")
                .header("x-split", "a\r\nb: c")
                .header("x bad", "v")
                .header(":status", "500")
                .header("x-kept", "yes");
            if &request.path[..] == b"/own" {
                response = response
                    .header("date", "Thu, 01 Jan 1970 00:00:00 GMT")
                    .header("alt-svc", "clear");
            }
            vec![HttpOut::Response { stream, response }]
        }),
        &[],
    );
    s.gateway.now = Timestamp(1_000_000_000 * SECOND + 999_999_999);
    s.get(1, "/");
    let response = s.exchange(1);
    assert_eq!(
        response.heads,
        vec![vec![
            (":status".to_string(), "200".to_string()),
            (
                "content-type".to_string(),
                "text/plain; charset=utf-8".to_string()
            ),
            ("x-kept".to_string(), "yes".to_string()),
            ("content-length".to_string(), "4".to_string()),
            (
                "date".to_string(),
                "Sun, 09 Sep 2001 01:46:40 GMT".to_string()
            ),
            ("alt-svc".to_string(), "h3=\":443\"; ma=86400".to_string()),
        ]]
    );
    assert_eq!(response.body, b"body");
    // What the handler says about the date and other services stands.
    s.get(3, "/own");
    let response = s.exchange(3);
    assert_eq!(
        response.header("date"),
        Some("Thu, 01 Jan 1970 00:00:00 GMT")
    );
    assert_eq!(response.header("alt-svc"), Some("clear"));
    assert_eq!(response.header("content-length"), Some("4"));
}

#[test]
fn a_status_that_is_not_a_final_one_becomes_500() {
    let mut s = Session::open_with(
        H2Config::default(),
        Script::with(|stream, request| {
            let status = request.path[1..]
                .iter()
                .fold(0u16, |n, digit| n * 10 + u16::from(digit - b'0'));
            vec![HttpOut::Response {
                stream,
                response: HttpResponse::new(status),
            }]
        }),
        &[],
    );
    for (stream, path, sent) in [
        (1, "/0", 500),
        (3, "/99", 500),
        (5, "/101", 500),
        (7, "/1000", 500),
        (9, "/200", 200),
        (11, "/999", 999),
        (13, "/451", 451),
    ] {
        s.get(stream, path);
        assert_eq!(s.exchange(stream).status(), sent, "{path}");
    }
}

#[test]
fn early_data_is_marked() {
    let mut s = Session::open(H2Config::default());
    s.server.set_early(true);
    s.get(1, "/early");
    assert!(s.script().request(1).early);
    // A body that ends after the handshake is no longer early.
    s.request(
        3,
        &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/late"),
        ],
        false,
    );
    s.server.set_early(false);
    s.upload(3, b"body", true);
    assert!(!s.script().request(3).early);
    s.get(5, "/later");
    assert!(!s.script().request(5).early);
}

#[test]
fn the_authority_may_come_from_host() {
    let mut s = Session::open(H2Config::default());
    s.request(
        1,
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("host", "example.org:8080"),
        ],
        true,
    );
    let request = s.script().request(1);
    assert_eq!(&request.authority[..], b"example.org:8080");
    assert_eq!(&request.scheme[..], b"http");
    assert_eq!(s.exchange(1).status(), 200);
}

#[test]
fn the_handler_is_ticked_when_its_timer_is_due() {
    let mut s = Session::open_held();
    s.get(1, "/");
    let at = s.now + 3 * SECOND;
    s.script_mut().timer = Some(at);
    s.script_mut().at_tick = vec![HttpOut::Response {
        stream: 1,
        response: HttpResponse::text(200, "ticked"),
    }];
    // The carrier asks to be driven when the handler's timer is due, and
    // not before.
    s.drive();
    assert_eq!(s.next_timeout(), Some(at));
    s.advance(SECOND);
    assert!(s.script().ticks.is_empty());
    assert!(s.events.is_empty());
    assert_eq!(s.advance_to_timeout(), 2 * SECOND);
    assert_eq!(s.script().ticks, [at]);
    assert_eq!(s.exchange(1).body, b"ticked");
}

#[test]
fn an_outbound_message_reaches_the_handler() {
    let mut s = Session::open_held();
    s.reply(Vec::new());
    s.reply(Vec::new());
    assert_eq!(s.script().delivered, 2);
    assert!(s.events.is_empty());
    // What the handler says about a stream that is not there is ignored.
    s.reply(vec![
        HttpOut::Response {
            stream: 1,
            response: HttpResponse::new(200),
        },
        HttpOut::Data {
            stream: 3,
            data: Bytes::from_static(b"x"),
        },
        HttpOut::End { stream: 5 },
        HttpOut::Reset { stream: 7 },
        HttpOut::Head {
            stream: u64::MAX,
            response: HttpResponse::new(200),
        },
        HttpOut::Tunnel {
            stream: 1 << 40,
            response: HttpResponse::new(200),
        },
    ]);
    assert!(s.events.is_empty());
    s.expect_alive();
}
