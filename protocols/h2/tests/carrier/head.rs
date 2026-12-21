//! A request the handler turns down at its head: the answer comes before
//! any of the body is looked at, with no `100 Continue`, then a reset that
//! asks the client to send no more, and nothing of the body is kept.

use zero_rs_h2::H2Config;

use crate::session::{Session, get_fields};
use crate::wire::{self, code};

/// The fields of a POST to `path` that declares a long body and waits to be
/// told to send it.
fn post(path: &'static str) -> [(&'static str, &'static str); 6] {
    [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", path),
        ("content-length", "1000000"),
        ("expect", "100-continue"),
    ]
}

#[test]
fn a_request_turned_down_at_its_head_is_answered_then_reset_and_its_body_is_not_kept() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &post("/private"), false);
    // What the client may send before it hears from the server.
    for _ in 0..3 {
        s.send(&wire::data(1, &[b'x'; 16_384], false));
    }
    let got = s.exchange(1);
    assert_eq!(got.heads.len(), 1, "{:?}", got.heads);
    assert_eq!(got.status(), 401);
    assert_eq!(got.header("www-authenticate"), Some("Bearer"));
    assert_eq!(got.body, b"who are you?\n");
    assert_eq!(got.reset, Some(code::NO_ERROR));
    // The stream's window is never opened again, and nothing of the body
    // was handed over or held.
    assert_eq!(s.window_updates(1), 0);
    assert_eq!(s.script().heads, vec![1]);
    assert!(s.script().requests.is_empty());
    assert_eq!(s.gateway.budget.used(), 0);
    // The connection goes on.
    s.get(3, "/");
    assert_eq!(s.exchange(3).status(), 200);
    s.expect_alive();
}

#[test]
fn a_request_let_through_at_its_head_is_told_to_continue_and_handed_over() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &post("/upload"), false);
    let interim = s.exchange(1);
    assert_eq!(interim.status(), 100);
    assert_eq!(s.script().heads, vec![1]);
}

#[test]
fn a_request_with_no_body_turned_down_at_its_head_is_answered_with_no_reset() {
    let mut s = Session::open(H2Config::default());
    s.get(1, "/private");
    let got = s.exchange(1);
    assert_eq!(got.status(), 401);
    assert_eq!(got.body, b"who are you?\n");
    // The client ended its request: there is nothing to ask it to stop.
    assert_eq!(got.reset, None);
    assert_eq!(s.script().heads, vec![1]);
    assert!(s.script().requests.is_empty());
    s.expect_alive();
}

#[test]
fn a_head_request_turned_down_at_its_head_is_answered_with_no_content() {
    let mut s = Session::open(H2Config::default());
    let mut fields = get_fields("/private");
    fields[0] = (":method", "HEAD");
    s.request(1, &fields, true);
    let got = s.exchange(1);
    assert_eq!(got.status(), 401);
    assert!(got.body.is_empty(), "{:?}", got.body);
    assert_eq!(got.reset, None);
    s.expect_alive();
}

#[test]
fn headers_only_post_is_refused_immediately_with_zero_budget_and_no_100_continue() {
    for expect_continue in [false, true] {
        let mut s = Session::open(H2Config::default());
        let mut fields = vec![
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/deny-body"),
            ("content-length", "1000"),
        ];
        if expect_continue {
            fields.push(("expect", "100-continue"));
        }
        s.request(1, &fields, false);
        let got = s.exchange(1);
        assert_eq!(
            got.heads.len(),
            1,
            "expect_continue={expect_continue}: {:?}",
            got.heads
        );
        assert_eq!(got.status(), 401);
        assert_eq!(got.reset, Some(code::NO_ERROR));
        assert_eq!(s.gateway.budget.used(), 0);
        assert_eq!(s.script().holding_bodies, vec![1]);
        assert!(s.script().requests.is_empty());
        s.expect_alive();
    }
}

#[test]
fn single_turn_whole_post_skips_holding_body() {
    let mut s = Session::open(H2Config::default());
    let block = s.block(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/upload"),
        ("content-length", "5"),
    ]);
    let mut wire_bytes = wire::headers(1, &block, false);
    wire_bytes.extend_from_slice(&wire::data(1, b"hello", true));
    s.send(&wire_bytes);
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.body, b"hello");
    assert!(
        s.script().holding_bodies.is_empty(),
        "single-turn POST must not call holding_body"
    );
    assert_eq!(s.script().requests.len(), 1);
    assert_eq!(s.gateway.budget.used(), 0);
    s.expect_alive();
}
