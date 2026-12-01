//! A client that keeps its connection by moving a byte now and then.

mod support;

use support::{Harness, SECOND};
use zero_rs_h1::H1Config;
use zr_core::Nanos;
use zr_gateway::{Budget, Carrier, Connection, StreamId};

/// Plays a client that takes `bytes` of what the server has sent every
/// `gap`, and a driver that calls the carrier whenever it asks to be called,
/// as the server does. Stops when the carrier is finished or once `until`
/// has passed, and leaves the time where it stopped.
fn trickle(h: &mut Harness, bytes: usize, gap: Nanos, until: Nanos) {
    let mut byte_at = h.now + gap;
    while !h.carrier.is_done() {
        let timer = h.carrier.next_timeout().unwrap_or(Nanos::MAX);
        let next = timer.min(byte_at).max(h.now);
        if next > until {
            return;
        }
        h.now = next;
        if next == byte_at {
            byte_at += gap;
            let mut taken = vec![0u8; bytes];
            let _ = h.client.read(StreamId::SINGLE, &mut taken);
        }
        h.drive();
    }
}

/// A carrier on a new connection, under a memory budget that counts what
/// it holds.
fn budgeted(config: H1Config) -> Harness {
    let mut h = Harness::with(config);
    h.gateway.budget = Budget::new(1 << 20);
    h
}

/// The client of `h` is owed output it has left room for sixteen bytes of.
/// It takes one byte a second before that output would be given up, again
/// and again. Checks that it is given up all the same within twice the time
/// for stalled output, and that the budget is then back at `before`.
fn a_byte_now_and_then_is_given_up(h: &mut Harness, before: usize) {
    assert!(!h.carrier.is_done());
    // What waits for the client is charged.
    assert!(h.gateway.budget.used() > before);
    let grace = H1Config::default().write_timeout;
    let started = h.now;
    trickle(h, 1, grace - SECOND, started + 4 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    assert!(h.abandoned_for("client is not reading"));
    assert_eq!(h.carrier.next_timeout(), None);
    assert_eq!(h.gateway.budget.used(), before);
}

#[test]
fn a_client_that_takes_a_byte_of_a_response_now_and_then_is_given_up_within_twice_the_time_for_stalled_output()
 {
    // The wait for the next request runs out while the response is still
    // leaving, which neither closes the connection nor keeps it.
    let mut h = budgeted(H1Config {
        idle_timeout: 10 * SECOND,
        ..H1Config::default()
    });
    let before = h.gateway.budget.used();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    a_byte_now_and_then_is_given_up(&mut h, before);
    // The response was already complete as far as the handler knows.
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_client_that_takes_a_byte_of_a_last_response_now_and_then_is_given_up_within_twice_the_time_for_stalled_output()
 {
    let mut h = budgeted(H1Config::default());
    let before = h.gateway.budget.used();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=100000 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    a_byte_now_and_then_is_given_up(&mut h, before);
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_client_that_takes_a_byte_of_a_streamed_body_now_and_then_is_given_up_within_twice_the_time_for_stalled_output()
 {
    let mut h = budgeted(H1Config::default());
    let before = h.gateway.budget.used();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /flood?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    a_byte_now_and_then_is_given_up(&mut h, before);
    // The handler is told that its stream is over.
    assert_eq!(h.script().closed, vec![1]);
}

#[test]
fn a_client_that_takes_a_byte_of_a_tunnel_now_and_then_is_given_up_within_twice_the_time_for_stalled_output()
 {
    let mut h = budgeted(H1Config::default());
    let before = h.gateway.budget.used();
    h.send("GET /tunnel HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(h.recv().starts_with(b"HTTP/1.1 101 "));
    assert_eq!(h.gateway.budget.used(), before);
    h.client.write_all(StreamId::SINGLE, b"flood 100000");
    h.client.set_window(16);
    h.drive();
    a_byte_now_and_then_is_given_up(&mut h, before);
    assert_eq!(h.script().closed, vec![1]);
}
