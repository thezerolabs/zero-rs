//! The limit on resets. A client that resets requests, refuses responses,
//! or has its streams reset for what it does wrong or leaves lying, more
//! often than the limit allows within the window, loses the connection with
//! `H3_EXCESSIVE_LOAD`. Resets the carrier makes for other reasons do not
//! count.

mod support;

use support::*;
use zero_rs_h3::error::*;
use zr_core::Nanos;
use zr_gateway::{Budget, Charge, Connection, StreamId};

/// The resets allowed by default within [`WINDOW`].
const LIMIT: usize = 1_000;

/// The time over which resets are counted by default.
const WINDOW: Nanos = 30 * SECOND;

/// Starts a request and resets it from the client: one reset that counts.
fn client_reset(h: &mut Harness) -> StreamId {
    let stream = h.begin(&request("POST", "/echo", &[]));
    h.client.reset(stream, H3_REQUEST_CANCELLED);
    h.drive();
    stream
}

/// Does `act` `n` times, checking that the connection stays open.
fn times(h: &mut Harness, n: usize, mut act: impl FnMut(&mut Harness)) {
    for done in 0..n {
        act(h);
        if let Some((code, reason)) = h.closed() {
            panic!("closed with {} ({reason}) after {done} of {n}", name(code));
        }
    }
}

/// Checks that the carrier closed the connection for too many resets.
fn expect_too_many(h: &mut Harness) {
    let Some((code, reason)) = h.closed() else {
        panic!("the connection is open; it was to be closed for too many resets");
    };
    assert_eq!(
        (name(code), reason.as_str()),
        (name(H3_EXCESSIVE_LOAD), "too many streams reset")
    );
    h.expect_connection_error(H3_EXCESSIVE_LOAD);
}

#[test]
fn a_client_that_resets_more_requests_than_the_limit_within_the_window_loses_the_connection() {
    let mut h = Harness::new();
    times(&mut h, LIMIT, |h| {
        let stream = client_reset(h);
        assert_eq!(h.resets(stream), [H3_REQUEST_REJECTED]);
    });
    let last = client_reset(&mut h);
    expect_too_many(&mut h);
    // The count is taken before the stream is reset: the connection is
    // closed in its place.
    assert!(h.resets(last).is_empty());
}

#[test]
fn refusing_responses_counts_against_the_limit_on_resets() {
    let mut h = Harness::new();
    let mut refuse = |h: &mut Harness| {
        let stream = h.send(&get("/later"));
        h.client.stop(stream, H3_REQUEST_CANCELLED);
        h.drive();
    };
    times(&mut h, LIMIT, &mut refuse);
    assert_eq!(h.script().closed.len(), LIMIT);
    refuse(&mut h);
    expect_too_many(&mut h);
}

#[test]
fn a_cancel_by_both_reset_and_stop_sending_counts_once() {
    let mut h = Harness::new();
    times(&mut h, LIMIT, |h| {
        let stream = h.begin(&request("POST", "/echo", &[]));
        h.client.reset(stream, H3_REQUEST_CANCELLED);
        h.client.stop(stream, H3_REQUEST_CANCELLED);
        h.drive();
    });
    client_reset(&mut h);
    expect_too_many(&mut h);

    // The other way round, for a request the handler holds.
    let mut h = Harness::new();
    times(&mut h, LIMIT, |h| {
        let stream = h.begin(&connect("/later"));
        h.client.stop(stream, H3_REQUEST_CANCELLED);
        h.client.reset(stream, H3_REQUEST_CANCELLED);
        h.drive();
    });
    assert_eq!(h.script().closed.len(), LIMIT);
    client_reset(&mut h);
    expect_too_many(&mut h);
}

#[test]
fn the_limit_and_the_window_can_be_set() {
    let mut h = Harness::with_carrier(Default::default(), |carrier| {
        carrier.with_reset_limit(3, SECOND)
    });
    times(&mut h, 3, |h| {
        client_reset(h);
    });
    h.advance(SECOND);
    times(&mut h, 3, |h| {
        client_reset(h);
    });
    h.advance(SECOND / 2);
    client_reset(&mut h);
    expect_too_many(&mut h);
}

#[test]
fn resets_spread_over_more_than_the_window_are_allowed() {
    let mut h = Harness::new();
    times(&mut h, LIMIT, |h| {
        client_reset(h);
    });
    h.advance(WINDOW);
    times(&mut h, LIMIT, |h| {
        client_reset(h);
    });
    h.expect_open();
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
}

#[test]
fn requests_the_client_gets_wrong_count_against_the_limit_on_resets() {
    let mut h = Harness::new();
    let mut n = 0;
    // Sends a request that is wrong, and returns its stream and the code it
    // is reset with while the connection lasts.
    let mut wrong = |h: &mut Harness| {
        n += 1;
        match n % 3 {
            // No method.
            0 => {
                let stream = h.begin(&headers(&[
                    (":scheme", "https"),
                    (":authority", "example.com"),
                    (":path", "/hello"),
                ]));
                (stream, H3_MESSAGE_ERROR)
            }
            // Ended before its header section.
            1 => {
                let stream = h.open();
                h.finish(stream);
                (stream, H3_REQUEST_INCOMPLETE)
            }
            // More content than its length says.
            _ => {
                let mut wire = request("POST", "/echo", &[("content-length", "2")]);
                wire.extend(data(b"abc"));
                (h.begin(&wire), H3_MESSAGE_ERROR)
            }
        }
    };
    times(&mut h, LIMIT, |h| {
        let (stream, code) = wrong(h);
        assert_eq!(h.resets(stream), [code]);
    });
    // The one too many closes the connection in place of its reset.
    let (last, _) = wrong(&mut h);
    expect_too_many(&mut h);
    assert!(h.resets(last).is_empty());
}

#[test]
fn output_the_client_does_not_take_in_time_counts_against_the_limit_on_resets() {
    let mut h = Harness::new();
    h.client.set_window(100);
    let lying = h.send(&get("/big?n=10000"));
    h.advance(10 * SECOND);
    times(&mut h, LIMIT, |h| {
        client_reset(h);
    });
    assert!(h.resets(lying).is_empty());
    // Its time runs out 30 seconds after it began to wait, within the
    // window of the resets.
    h.advance(20 * SECOND);
    expect_too_many(&mut h);
}

#[test]
fn streamed_output_past_the_limit_on_pending_output_counts_against_the_limit_on_resets() {
    let mut h = Harness::new();
    times(&mut h, LIMIT, |h| {
        client_reset(h);
    });
    h.client.set_window(100);
    h.send(&get("/flood?n=2000000"));
    expect_too_many(&mut h);
}

#[test]
fn output_past_the_connections_own_share_of_the_budget_counts_against_the_limit_on_resets() {
    // The server has room to spare; the connection's share of it has room
    // for one of these responses and not for two.
    let server = Budget::new(1 << 20);
    let mut h = Harness::new();
    h.gateway.budget = server.share(3_000);
    h.client.set_window(100);
    let first = h.send(&get("/big?n=2000"));
    assert!(h.resets(first).is_empty());
    times(&mut h, LIMIT, |h| {
        client_reset(h);
    });
    h.send(&get("/big?n=2000"));
    expect_too_many(&mut h);
    assert_eq!(server.refused().full, 0);
}

#[test]
fn output_that_finds_the_whole_budget_full_and_not_its_own_share_does_not_count() {
    // Another connection holds all but a little of the server's budget.
    let server = Budget::new(100_000);
    let mut other = Charge::new();
    assert!(other.hold(&server.share(100_000), 99_000));
    let mut h = Harness::new();
    h.gateway.budget = server.share(50_000);
    h.client.set_window(100);
    times(&mut h, LIMIT, |h| {
        client_reset(h);
    });
    times(&mut h, 10, |h| {
        let stream = h.send(&get("/big?n=5000"));
        assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    });
    h.expect_open();
}

#[test]
fn streams_refused_for_want_of_room_count_against_the_limit_on_resets() {
    let mut h = Harness::new();
    times(&mut h, LIMIT, |h| {
        client_reset(h);
    });
    // As many requests as may be open at once, held by the handler.
    times(&mut h, 128, |h| {
        h.send(&get("/later"));
    });
    let refused = h.begin(&get("/later"));
    expect_too_many(&mut h);
    assert!(h.resets(refused).is_empty());
}

#[test]
fn streams_refused_after_a_goaway_do_not_count() {
    let mut h = Harness::new();
    let held = h.send(&get("/later"));
    h.carrier.shutdown();
    h.drive();
    times(&mut h, LIMIT + 1, |h| {
        let stream = h.begin(&get("/hello"));
        assert_eq!(h.resets(stream), [H3_REQUEST_REJECTED]);
    });
    h.expect_open();
    assert_eq!(h.carrier.open_requests(), 1);
    assert!(h.resets(held).is_empty());
}

#[test]
fn resets_the_handler_asks_for_and_answers_of_the_carriers_own_do_not_count() {
    let mut h = Harness::new();
    // Resets the handler asks for, and the reset for a piece of a body sent
    // before its head.
    times(&mut h, LIMIT + 1, |h| {
        let stream = h.send(&get("/reset"));
        assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    });
    times(&mut h, LIMIT + 1, |h| {
        let stream = h.send(&get("/data-first"));
        assert_eq!(h.resets(stream), [H3_INTERNAL_ERROR]);
    });
    // 413 for a body longer than the handler takes, after which the client
    // resets its side, as asked.
    times(&mut h, LIMIT + 1, |h| {
        let stream = h.begin(&request("POST", "/small", &[("content-length", "100")]));
        assert_eq!(h.reply(stream).status, 413);
        h.client.reset(stream, H3_NO_ERROR);
        h.drive();
    });
    h.expect_open();
    assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
}
