//! A client that keeps its connection by moving a byte now and then.

mod support;

use support::*;
use zr_core::Nanos;
use zr_gateway::{Budget, Carrier, Connection, StreamId};

/// What the client does each time its turn comes.
#[derive(Copy, Clone)]
enum Step {
    /// Reads one byte of what the server has sent.
    TakeAByte,
    /// Sends one byte of mail data.
    SendAByte,
}

/// Plays a client that moves one byte every `gap` and a driver that calls
/// the carrier whenever it asks to be called, as the server does. Stops
/// when the carrier is finished or once `until` has passed, and leaves the
/// time where it stopped.
fn trickle(h: &mut Harness, step: Step, gap: Nanos, until: Nanos) {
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
            match step {
                Step::TakeAByte => {
                    let mut byte = [0u8; 1];
                    let _ = h.client.read(StreamId::SINGLE, &mut byte);
                }
                Step::SendAByte => {
                    let _ = h.client.write(StreamId::SINGLE, b"x");
                }
            }
        }
        h.drive();
    }
}

/// A carrier on a new connection, under a memory budget that counts what
/// it holds.
fn budgeted() -> Harness {
    let mut h = Harness::new(config());
    h.gateway.budget = Budget::new(1 << 20);
    h
}

#[test]
fn a_client_that_takes_a_byte_of_a_reply_now_and_then_is_given_up_within_twice_the_time_for_a_stalled_reply()
 {
    let mut h = budgeted();
    let before = h.gateway.budget.used();
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.gateway.budget.used(), before);

    // The client asks for a reply and leaves room for sixteen bytes of it.
    h.client.set_window(16);
    h.now = SECOND;
    h.write(b"EHLO client.example\r\n");
    assert!(!h.carrier.is_done());
    // The rest of the reply waits, and is charged.
    assert!(h.gateway.budget.used() > before);

    // It then takes one byte a second before the reply would be given up.
    let grace = config().write_timeout;
    let started = h.now;
    trickle(&mut h, Step::TakeAByte, grace - SECOND, started + 4 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    h.assert_closed("client is not reading");
    assert_eq!(h.gateway.budget.used(), before);
}

#[test]
fn a_client_that_sends_a_byte_of_a_message_now_and_then_is_timed_out_within_twice_the_time_for_a_command()
 {
    let mut h = budgeted();
    let before = h.gateway.budget.used();
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.say("EHLO client.example"), EHLO_REPLY);
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.write(b"Subject: slow\r\n\r\n");
    // What has arrived of the message is held, and charged.
    assert!(h.gateway.budget.used() > before);

    // The client then sends one byte a second before it would be timed
    // out, and never the end of the message.
    let grace = config().command_timeout;
    let started = h.now;
    trickle(&mut h, Step::SendAByte, grace - SECOND, started + 4 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
    // The message that was cut short is dropped, and nothing is held.
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());
    assert_eq!(h.gateway.budget.used(), before);
}
