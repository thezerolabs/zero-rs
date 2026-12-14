//! The minimum rate. A client that is owed a response is given a time to
//! take it in, and what it takes buys more of that time only at the rate:
//! a byte now and then buys next to none. The same holds for a request the
//! client has begun to send.

mod support;

use support::*;
use zero_rs_h3::error::*;
use zero_rs_h3::frame;
use zr_core::Nanos;
use zr_gateway::{Budget, Carrier, StreamId};

/// The time a stalled stream is given by default.
const GRACE: Nanos = 30 * SECOND;

/// Just inside that time.
const GAP: Nanos = GRACE - SECOND;

/// Runs a client that does `act` every [`GAP`], until `given_up` says the
/// server has given it up or ten times [`GRACE`] has passed. The carrier is
/// driven at every time it asks for on the way. Returns how long the server
/// took to give the client up, if it did.
fn now_and_then(
    h: &mut Harness,
    mut act: impl FnMut(&mut Harness),
    given_up: impl Fn(&mut Harness) -> bool,
) -> Option<Nanos> {
    let start = h.now;
    let mut act_at = start + GAP;
    while h.now < start + 10 * GRACE {
        h.now = match h.carrier.next_timeout() {
            Some(at) if at > h.now && at < act_at => at,
            _ => act_at,
        };
        h.drive();
        if given_up(h) {
            return Some(h.now - start);
        }
        if h.now == act_at {
            act(h);
            act_at += GAP;
            if given_up(h) {
                return Some(h.now - start);
            }
        }
    }
    None
}

/// Whether the carrier has reset `stream`.
fn reset(h: &mut Harness, stream: StreamId) -> bool {
    !h.resets(stream).is_empty()
}

/// Whether the carrier has sent anything on `stream`.
fn answered(h: &mut Harness, stream: StreamId) -> bool {
    h.pull(stream);
    !h.inbox[&stream.0].bytes.is_empty()
}

/// A harness whose gateway charges what the carrier holds to a budget of
/// its own, and that budget.
fn budgeted() -> (Harness, Budget) {
    let budget = Budget::new(4 << 20);
    let mut h = Harness::new();
    h.gateway.budget = budget.clone();
    (h, budget)
}

// Output.

#[test]
fn a_whole_response_the_client_takes_nothing_of_is_reset_when_the_time_for_a_stalled_stream_is_up()
{
    let (mut h, budget) = budgeted();
    h.client.set_window(100);
    let stream = h.send(&get("/big?n=10000"));
    assert!(budget.used() > 9_000);

    let took = now_and_then(&mut h, |_| {}, |h| reset(h, stream))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert_eq!(took, GRACE);
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(budget.used(), 0);
    assert_eq!(h.carrier.open_requests(), 0);
    assert_eq!(h.carrier.next_timeout(), None);
    h.expect_open();
}

#[test]
fn a_whole_response_given_a_byte_of_room_now_and_then_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut h, budget) = budgeted();
    h.client.set_window(100);
    let stream = h.send(&get("/big?n=10000"));
    assert!(budget.used() > 9_000);

    let a_byte = |h: &mut Harness| {
        assert_eq!(h.take(stream, 1), 1);
        h.drive();
    };
    let took = now_and_then(&mut h, a_byte, |h| reset(h, stream))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert!(h.inbox[&stream.0].bytes.len() <= 2);
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_streamed_response_given_a_byte_of_room_now_and_then_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut h, budget) = budgeted();
    h.client.set_window(100);
    let stream = h.send(&get("/flood?n=10000"));
    assert!(budget.used() > 9_000);

    let a_byte = |h: &mut Harness| {
        assert_eq!(h.take(stream, 1), 1);
        h.drive();
    };
    let took = now_and_then(&mut h, a_byte, |h| reset(h, stream))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    // The handler held the exchange, so it is told.
    assert_eq!(h.script().closed, [stream.0]);
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_tunnel_given_a_byte_of_room_now_and_then_is_reset_within_twice_the_time_for_a_stalled_stream()
{
    let (mut h, budget) = budgeted();
    h.client.set_window(100);
    let tunnel = h.begin(&connect("/tunnel"));
    h.write(tunnel, &data(b"flood 10000"));
    assert!(budget.used() > 9_000);

    // A byte of room for the tunnel's output, and a byte of the client's
    // own on the tunnel, which the handler sends back. Neither the frame
    // the client sends nor the output that is added buys time.
    let a_byte = |h: &mut Harness| {
        assert_eq!(h.take(tunnel, 1), 1);
        h.write(tunnel, &data(b"x"));
    };
    let took = now_and_then(&mut h, a_byte, |h| reset(h, tunnel))
        .expect("the tunnel is still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    assert_eq!(h.resets(tunnel), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.script().closed, [tunnel.0]);
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn an_answer_of_the_carriers_own_that_the_client_does_not_take_is_reset_when_the_time_for_a_stalled_stream_is_up()
 {
    let (mut h, budget) = budgeted();
    h.client.set_window(10);
    // Longer than the handler takes: 413 before any of the body.
    let stream = h.begin(&request("POST", "/small", &[("content-length", "100")]));
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);

    let took = now_and_then(&mut h, |_| {}, |h| reset(h, stream))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert_eq!(took, GRACE);
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert!(h.script().requests.is_empty());
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_client_that_takes_a_response_at_the_minimum_rate_is_not_cut_off() {
    let (mut h, budget) = budgeted();
    h.client.set_window(1_024);
    let stream = h.send(&get("/big?n=200000"));

    // 1,024 bytes a second, for five times the time a stalled stream is
    // given.
    for _ in 0..150 {
        h.advance(SECOND);
        assert_eq!(h.take(stream, 1_024), 1_024);
        h.drive();
    }
    assert!(h.resets(stream).is_empty());

    // And then the rest.
    h.client.set_window(64 * 1024);
    assert_eq!(h.reply(stream).body, pattern(200_000));
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_client_that_takes_a_large_response_at_the_minimum_rate_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    // 3 MB could not drain within ten minutes at 1,024 bytes a second: the
    // client has to take it faster than that.
    let (mut h, budget) = budgeted();
    h.client.set_window(1_024);
    let stream = h.send(&get("/big?n=3000000"));
    assert!(budget.used() >= 2_900_000);
    let start = h.now;
    while !reset(&mut h, stream) {
        assert!(
            h.now < start + 2 * GRACE,
            "the stream is still open after twice the time for a stalled stream"
        );
        h.advance(SECOND);
        h.take(stream, 1_024);
        h.drive();
    }
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

/// Begins an upload on a new stream of `h`: a head that declares 50,000
/// bytes of content, and 40,000 of them.
fn begin_upload(h: &mut Harness) -> StreamId {
    let mut bytes = request("POST", "/hello", &[("content-length", "50000")]);
    bytes.extend(int(frame::DATA));
    bytes.extend(int(50_000));
    bytes.extend([b'x'; 40_000]);
    h.begin(&bytes)
}

#[test]
fn an_upload_the_budget_has_no_room_for_finds_room_once_clients_that_take_their_output_at_the_minimum_rate_are_given_up()
 {
    // Two clients owed 1.5 MB each, which they take at the minimum rate,
    // hold the budget between them.
    let budget = Budget::new(3_020_000);
    let mut slow: Vec<(Harness, StreamId)> = (0..2)
        .map(|_| {
            let mut h = Harness::new();
            h.gateway.budget = budget.clone();
            h.client.set_window(1_024);
            let stream = h.send(&get("/big?n=1500000"));
            (h, stream)
        })
        .collect();
    assert!(budget.used() >= 2_990_000);

    // A further client's upload finds no room for now.
    let mut h = Harness::new();
    h.gateway.budget = budget.clone();
    let upload = begin_upload(&mut h);
    let inbox = h.read(upload);
    assert_eq!(message(&inbox.bytes).status, 503);

    // Within twice the time for a stalled stream the slow clients are given
    // up, and then an upload fits.
    let start = slow[0].0.now;
    while !slow.iter_mut().all(|(h, stream)| reset(h, *stream)) {
        assert!(
            slow[0].0.now < start + 2 * GRACE,
            "the slow clients still hold the budget after twice the time for a stalled stream"
        );
        for (h, stream) in &mut slow {
            h.advance(SECOND);
            h.take(*stream, 1_024);
            h.drive();
        }
    }
    assert_eq!(budget.used(), 0);
    let upload = begin_upload(&mut h);
    let inbox = h.read(upload);
    assert!(inbox.bytes.is_empty(), "{:?}", message(&inbox.bytes));
    assert!(budget.used() >= 40_000);
    h.expect_open();
}

#[test]
fn a_client_that_takes_a_response_at_half_the_minimum_rate_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut h, budget) = budgeted();
    h.client.set_window(512);
    let stream = h.send(&get("/big?n=200000"));

    // 512 bytes a second. Each second of it buys half a second.
    let start = h.now;
    while !reset(&mut h, stream) {
        assert!(
            h.now < start + 2 * GRACE,
            "the stream is still open after twice the time for a stalled stream"
        );
        h.take(stream, 512);
        h.advance(SECOND);
    }
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn streams_of_one_client_owe_the_minimum_rate_once_between_them() {
    let (mut h, budget) = budgeted();
    h.client.set_window(512);
    let streams: Vec<StreamId> = (0..4).map(|_| h.send(&get("/big?n=150000"))).collect();

    // The client takes 512 bytes a second of each: twice the rate in all,
    // and half of it for each stream. Four times the time a stalled stream
    // is given passes.
    for _ in 0..120 {
        h.advance(SECOND);
        for &stream in &streams {
            assert_eq!(h.take(stream, 512), 512, "stream {stream}");
        }
        h.drive();
    }
    for &stream in &streams {
        assert!(h.resets(stream).is_empty(), "stream {stream}");
    }

    // With room for the rest, every one of them is whole.
    h.client.set_window(64 * 1024);
    for &stream in &streams {
        assert_eq!(h.reply(stream).body, pattern(150_000), "stream {stream}");
    }
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_response_whose_own_window_stays_shut_is_not_kept_by_what_other_streams_send() {
    let (mut h, budget) = budgeted();
    h.client.set_window(2_048);
    let taken = h.send(&get("/big?n=200000"));
    let shut = h.send(&get("/big?n=10000"));

    // The client takes the first response at twice the rate, and none of
    // the second.
    for _ in 0..29 {
        h.advance(SECOND);
        assert_eq!(h.take(taken, 2_048), 2_048);
        h.drive();
    }
    assert!(h.resets(shut).is_empty());
    h.advance(SECOND);
    assert_eq!(h.resets(shut), [H3_REQUEST_CANCELLED]);
    assert!(h.resets(taken).is_empty());

    h.client.set_window(64 * 1024);
    assert_eq!(h.reply(taken).body, pattern(200_000));
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_stream_that_waits_behind_another_for_room_on_the_connection_is_kept_while_the_client_takes_it_at_the_rate()
 {
    let (mut h, budget) = budgeted();
    // The request streams share 2,048 bytes of room a second, and the one
    // that was turned away first is always the first to be told of more,
    // and takes it all. The client reads everything it is sent.
    h.pool(0);
    let first = h.send(&get("/big?n=200000"));
    let second = h.send(&get("/big?n=200000"));
    for _ in 0..150 {
        h.advance(SECOND);
        h.grant(2_048);
        h.pull(first);
        h.pull(second);
    }
    for stream in [first, second] {
        assert!(h.resets(stream).is_empty(), "stream {stream}");
    }
    // The first had all of it until it was whole, nearly 100 seconds in.
    assert_eq!(h.inbox[&first.0].tail, Tail::Finished);

    h.grant(1 << 20);
    for stream in [first, second] {
        assert_eq!(h.reply(stream).body, pattern(200_000), "stream {stream}");
    }
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn with_no_rate_output_given_a_byte_of_room_now_and_then_is_kept() {
    let mut h = Harness::with_min_rate(Default::default(), 0);
    h.client.set_window(100);
    let stream = h.send(&get("/big?n=10000"));

    let a_byte = |h: &mut Harness| {
        assert_eq!(h.take(stream, 1), 1);
        h.drive();
    };
    assert_eq!(now_and_then(&mut h, a_byte, |h| reset(h, stream)), None);

    h.client.set_window(64 * 1024);
    assert_eq!(h.reply(stream).body, pattern(10_000));
    h.expect_open();
}

#[test]
fn with_no_rate_output_the_client_takes_nothing_of_is_reset_when_the_time_for_a_stalled_stream_is_up()
 {
    let mut h = Harness::with_min_rate(Default::default(), 0);
    h.client.set_window(100);
    let stream = h.send(&get("/big?n=10000"));

    let took = now_and_then(&mut h, |_| {}, |h| reset(h, stream))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert_eq!(took, GRACE);
    assert_eq!(h.resets(stream), [H3_REQUEST_CANCELLED]);
    assert_eq!(h.carrier.open_requests(), 0);
    h.expect_open();
}

// Input.

#[test]
fn a_request_body_moved_a_byte_now_and_then_is_answered_408_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut h, budget) = budgeted();
    let mut wire = request("POST", "/echo", &[]);
    wire.extend(data(b"some"));
    let stream = h.begin(&wire);
    assert!(budget.used() > 0);

    let a_byte = |h: &mut Harness| h.write(stream, &data(b"x"));
    let took = now_and_then(&mut h, a_byte, |h| answered(h, stream))
        .expect("the request is still unanswered after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "answered after {took} ns");
    assert_eq!(h.reply(stream).status, 408);
    // The client is asked to send no more.
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.script().requests.is_empty());
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_request_head_moved_a_byte_now_and_then_is_answered_408_within_twice_the_time_for_a_stalled_stream()
 {
    let mut h = Harness::new();
    let pad = "p".repeat(300);
    let wire = request("GET", "/hello", &[("x-pad", pad.as_str())]);
    // The frame's type and length, then its fields a byte at a time.
    let stream = h.begin(&wire[..3]);
    let mut at = 3;
    let a_byte = |h: &mut Harness| {
        h.write(stream, &wire[at..at + 1]);
        at += 1;
    };
    let took = now_and_then(&mut h, a_byte, |h| answered(h, stream))
        .expect("the request is still unanswered after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "answered after {took} ns");
    assert_eq!(h.reply(stream).status, 408);
    assert!(h.script().requests.is_empty());
    h.expect_open();
}

#[test]
fn a_request_body_sent_at_half_the_minimum_rate_is_answered_408_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut h, budget) = budgeted();
    let stream = h.begin(&request("POST", "/echo", &[]));

    // 512 bytes a second. Each second of it buys half a second.
    let start = h.now;
    while !answered(&mut h, stream) {
        assert!(
            h.now < start + 2 * GRACE,
            "the request is still unanswered after twice the time for a stalled stream"
        );
        h.write(stream, &data(&[b'b'; 512]));
        h.advance(SECOND);
    }
    assert_eq!(h.reply(stream).status, 408);
    assert!(h.script().requests.is_empty());
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn a_request_body_of_1_mib_sent_at_the_minimum_rate_is_accepted() {
    const LENGTH: usize = 1 << 20;
    let (mut h, budget) = budgeted();
    let length = LENGTH.to_string();
    let stream = h.begin(&request(
        "POST",
        "/echo",
        &[("content-length", length.as_str())],
    ));

    // 1,024 bytes a second, for 17 minutes.
    let piece = [b'b'; 1_024];
    for sent in 1..=LENGTH / piece.len() {
        h.advance(SECOND);
        h.write(stream, &data(&piece));
        assert_eq!(h.pull(stream), 0, "answered with {sent} KiB sent");
    }
    h.finish(stream);
    let reply = h.reply(stream);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body.len(), LENGTH);
    assert_eq!(h.script().requests.len(), 1);
    assert_eq!(budget.used(), 0);
    h.expect_open();
}

#[test]
fn frames_that_carry_none_of_a_request_buy_it_no_time() {
    let mut h = Harness::new();
    let stream = h.begin(&request("POST", "/echo", &[]));
    let due = h.now + GRACE;
    assert_eq!(h.carrier.next_timeout(), Some(due));

    // A DATA frame with nothing in it, 200 bytes of a frame of a type that
    // is ignored, and the type and length of a DATA frame without its byte.
    h.advance(10 * SECOND);
    h.write(stream, &data(b""));
    h.write(stream, &frame_of(0x21, &[0; 200]));
    h.write(stream, &[0x00, 0x01]);
    assert_eq!(h.carrier.next_timeout(), Some(due));
    h.now = due - 1;
    h.drive();
    assert!(!answered(&mut h, stream));
    h.advance(1);
    assert_eq!(h.reply(stream).status, 408);

    // A byte of the body buys the thousandth of a second it is worth, and
    // the frame it comes in buys nothing.
    let stream = h.begin(&request("POST", "/echo", &[]));
    let due = h.now + GRACE;
    h.advance(10 * SECOND);
    h.write(stream, &data(b"x"));
    h.now = due;
    h.drive();
    assert!(!answered(&mut h, stream));
    h.advance(SECOND / 500);
    assert_eq!(h.reply(stream).status, 408);
    assert!(h.script().requests.is_empty());
    h.expect_open();
}
