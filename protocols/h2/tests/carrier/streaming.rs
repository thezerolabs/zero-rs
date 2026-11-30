//! Responses a handler gives in pieces, and what happens when it asks for
//! something the exchange cannot do.

use bytes::Bytes;
use zero_rs_h2::H2Config;
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::Session;
use crate::wire::{Event, code, flag, kind};

fn head(stream: u64, response: HttpResponse) -> HttpOut {
    HttpOut::Head { stream, response }
}

fn data(stream: u64, bytes: &'static [u8]) -> HttpOut {
    HttpOut::Data {
        stream,
        data: Bytes::from_static(bytes),
    }
}

fn filler(stream: u64, length: usize) -> HttpOut {
    HttpOut::Data {
        stream,
        data: Bytes::from(vec![b'.'; length]),
    }
}

fn end(stream: u64) -> HttpOut {
    HttpOut::End { stream }
}

fn response(stream: u64) -> HttpOut {
    HttpOut::Response {
        stream,
        response: HttpResponse::text(200, "whole"),
    }
}

#[test]
fn a_response_may_be_given_in_pieces() {
    let mut s = Session::open_held();
    s.get(1, "/events");
    s.reply(vec![head(
        1,
        HttpResponse::new(200).header("content-type", "text/event-stream"),
    )]);
    let got = s.exchange(1);
    // Nothing is said of a length, because none is known.
    let names: Vec<&str> = got.head().iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, [":status", "content-type", "date"]);
    assert_eq!(got.head_frames, [1]);
    assert!(!got.ended && got.data_frames.is_empty());

    s.reply(vec![data(1, b"one")]);
    assert_eq!(
        s.next(),
        Event::Data {
            stream: 1,
            data: b"one".to_vec(),
            end_stream: false
        }
    );
    // A piece with nothing in it is not sent.
    s.reply(vec![data(1, b"two"), data(1, b""), data(1, b"three")]);
    let got = s.exchange(1);
    assert_eq!(got.data_frames, [3, 5]);
    assert_eq!(got.body, b"twothree");
    assert!(!got.ended);
    assert_eq!(s.script().held(), [1]);

    s.reply(vec![end(1)]);
    assert_eq!(
        s.next(),
        Event::Data {
            stream: 1,
            data: Vec::new(),
            end_stream: true
        }
    );
    assert!(s.events.is_empty());
    assert!(s.script().closed.is_empty());
    // After the end there is nothing to add.
    s.reply(vec![data(1, b"late"), end(1)]);
    assert!(s.events.is_empty());
    s.expect_alive();
}

#[test]
fn pieces_given_together_end_without_an_empty_frame() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.reply(vec![
        head(
            1,
            HttpResponse::new(200)
                .header("content-length", "8")
                .body("head"),
        ),
        data(1, b"tail"),
        end(1),
    ]);
    let got = s.exchange(1);
    // The handler's length is the only one there is, and is kept.
    assert_eq!(got.header("content-length"), Some("8"));
    assert_eq!(got.body, b"headtail");
    assert_eq!(got.data_frames, [4, 4]);
    assert!(got.ended);
    assert_eq!(
        s.wire.kinds.last(),
        Some(&(kind::DATA, flag::END_STREAM, 1, 4))
    );

    // A head and its end alone are one frame.
    s.get(3, "/");
    s.reply(vec![head(3, HttpResponse::new(200)), end(3)]);
    let got = s.exchange(3);
    assert!(got.ended && got.data_frames.is_empty());
    assert_eq!(
        (
            s.wire.kinds.last().unwrap().0,
            s.wire.kinds.last().unwrap().1
        ),
        (kind::HEADERS, flag::END_HEADERS | flag::END_STREAM)
    );
    assert!(s.events.is_empty());
    assert!(s.script().closed.is_empty());
}

#[test]
fn a_streamed_answer_that_may_have_no_content_has_none() {
    let mut s = Session::open_held();
    s.request(
        1,
        &[
            (":method", "HEAD"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        true,
    );
    s.reply(vec![
        head(
            1,
            HttpResponse::new(200)
                .header("content-length", "1000")
                .body("not sent"),
        ),
        data(1, b"not sent either"),
    ]);
    let got = s.exchange(1);
    assert_eq!(got.header("content-length"), Some("1000"));
    assert!(got.data_frames.is_empty() && !got.ended);
    s.reply(vec![end(1)]);
    let got = s.exchange(1);
    assert!(got.ended && got.body.is_empty());

    for (stream, status) in [(3, 204), (5, 304)] {
        s.get(stream, "/");
        s.reply(vec![
            head(u64::from(stream), HttpResponse::new(status).body("no")),
            data(u64::from(stream), b"no"),
            end(u64::from(stream)),
        ]);
        let got = s.exchange(stream);
        assert_eq!(got.status(), status);
        assert!(got.ended && got.data_frames.is_empty());
    }
}

#[test]
fn a_handler_may_reset_a_stream() {
    let mut s = Session::open_held();
    // Before any answer, which is a failure of the server.
    s.get(1, "/");
    s.reply(vec![HttpOut::Reset { stream: 1 }]);
    s.expect_reset(1, code::INTERNAL_ERROR);
    // In the middle of one, which cuts it short.
    s.get(3, "/");
    s.reply(vec![head(3, HttpResponse::new(200)), data(3, b"part")]);
    s.reply(vec![HttpOut::Reset { stream: 3 }]);
    let got = s.exchange(3);
    assert_eq!(got.body, b"part");
    assert!(!got.ended);
    assert_eq!(got.reset, Some(code::CANCEL));
    // With the start of one still unsent, none of it is.
    s.get(5, "/");
    s.reply(vec![
        head(5, HttpResponse::new(200)),
        data(5, b"part"),
        HttpOut::Reset { stream: 5 },
    ]);
    s.expect_reset(5, code::CANCEL);
    // The handler ended these itself, so it is not told.
    assert!(s.script().closed.is_empty());
    assert!(s.script().held().is_empty());
    assert!(s.events.is_empty());
    // A second reset has nothing left to reset.
    s.reply(vec![HttpOut::Reset { stream: 1 }]);
    assert!(s.events.is_empty());
    s.expect_alive();
}

#[test]
fn a_handler_that_asks_for_the_impossible_has_its_stream_reset() {
    let tunnel = |stream| HttpOut::Tunnel {
        stream,
        response: HttpResponse::new(200),
    };
    // What the handler asks for, and whether it still holds the exchange
    // afterwards as it sees things, so that it has to be told.
    let cases: Vec<(&str, Vec<HttpOut>, bool)> = vec![
        ("data before a head", vec![data(1, b"x")], true),
        ("an end before a head", vec![end(1)], false),
        (
            "two heads",
            vec![
                head(1, HttpResponse::new(200)),
                head(1, HttpResponse::new(200)),
            ],
            true,
        ),
        (
            "a whole response after a head",
            vec![head(1, HttpResponse::new(200)), response(1)],
            false,
        ),
        (
            "a tunnel for a request that is not CONNECT",
            vec![tunnel(1)],
            true,
        ),
        (
            "a tunnel after a head",
            vec![head(1, HttpResponse::new(200)), tunnel(1)],
            true,
        ),
    ];
    for (what, outs, told) in cases {
        let mut s = Session::open_held();
        s.get(1, "/");
        s.reply(outs);
        let got = s.exchange(1);
        assert_eq!(got.reset, Some(code::INTERNAL_ERROR), "{what}");
        assert!(got.heads.is_empty(), "{what}");
        assert_eq!(s.script().closed.len(), usize::from(told), "{what}");
        assert!(s.script().held().is_empty(), "{what}");
        assert!(s.events.is_empty(), "{what}");
        s.expect_alive();
    }
    // The same once part of the answer is on its way.
    let mut s = Session::open_held();
    s.get(1, "/");
    s.reply(vec![head(1, HttpResponse::new(200)), data(1, b"part")]);
    s.reply(vec![head(1, HttpResponse::new(200))]);
    let got = s.exchange(1);
    assert_eq!(got.body, b"part");
    assert_eq!(got.reset, Some(code::INTERNAL_ERROR));
    assert_eq!(s.script().closed, [1]);
}

#[test]
fn what_follows_a_whole_response_is_ignored() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.reply(vec![
        response(1),
        data(1, b"more"),
        end(1),
        head(1, HttpResponse::new(500)),
        response(1),
        HttpOut::Reset { stream: 1 },
    ]);
    let got = s.exchange(1);
    assert_eq!(got.heads.len(), 1);
    assert_eq!(got.body, b"whole");
    assert!(got.ended);
    assert_eq!(got.reset, None);
    assert!(s.events.is_empty());
    assert!(s.script().closed.is_empty());
}

#[test]
fn output_that_waits_for_the_client_is_bounded() {
    let mut s = Session::open_with(
        H2Config {
            max_pending_output: 10_000,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.get(1, "/");
    // A piece larger than the bound is fine while the client takes it.
    s.reply(vec![head(1, HttpResponse::new(200)), filler(1, 60_000)]);
    assert_eq!(s.exchange(1).body.len(), 60_000);
    // The client's window has room for 5,535 more, and 10,000 may wait.
    s.reply(vec![filler(1, 15_535)]);
    assert_eq!(s.exchange(1).body.len(), 5_535);
    assert!(s.script().closed.is_empty());
    // One byte more is too many.
    s.reply(vec![filler(1, 1)]);
    s.expect_reset(1, code::CANCEL);
    assert_eq!(s.script().closed, [1]);
    assert!(s.script().held().is_empty());
    // The handler may not have noticed yet.
    s.reply(vec![filler(1, 100), end(1)]);
    assert!(s.events.is_empty());
    s.expect_alive();

    // A client that takes what it is sent never meets the bound.
    s.get(3, "/");
    s.grant(0, 1 << 20);
    s.reply(vec![head(3, HttpResponse::new(200))]);
    s.events.clear();
    let mut total = 0;
    for _ in 0..40 {
        s.reply(vec![filler(3, 9_000)]);
        s.grant(3, 9_000);
        total += s.exchange(3).body.len();
    }
    s.reply(vec![end(3)]);
    total += s.exchange(3).body.len();
    assert_eq!(total, 40 * 9_000);
    assert_eq!(s.script().closed, [1]);
}

#[test]
fn a_whole_response_may_wait_however_large_it_is() {
    let mut s = Session::open_with(
        H2Config {
            max_pending_output: 10_000,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.get(1, "/");
    s.reply(vec![HttpOut::Response {
        stream: 1,
        response: HttpResponse::new(200).body(vec![7u8; 300_000]),
    }]);
    let mut got = s.exchange(1);
    assert_eq!(got.body.len(), 65_535);
    assert_eq!(got.reset, None);
    s.grant(1, 300_000);
    s.grant(0, 300_000);
    let rest = s.exchange(1);
    got.body.extend_from_slice(&rest.body);
    assert_eq!(got.body, vec![7u8; 300_000]);
    assert!(rest.ended);
}
