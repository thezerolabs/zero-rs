//! A client that keeps its connection by moving a byte now and then.

mod support;

use support::*;
use zero_rs_smtp::SmtpConfig;
use zr_core::Nanos;
use zr_gateway::{Budget, Carrier, Charge, Connection, Read, StreamId};

/// What the client does each time its turn comes.
#[derive(Copy, Clone)]
enum Step {
    /// Reads this many bytes of what the server has sent.
    Take(usize),
    /// Sends this many bytes of mail data.
    Send(usize),
}

/// Plays a client that moves some bytes every `gap` and a driver that calls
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
                Step::Take(bytes) => {
                    let mut taken = vec![0u8; bytes];
                    let _ = h.client.read(StreamId::SINGLE, &mut taken);
                }
                Step::Send(bytes) => {
                    let _ = h.client.write(StreamId::SINGLE, &vec![b'x'; bytes]);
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
    trickle(&mut h, Step::Take(1), grace - SECOND, started + 4 * grace);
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
    trickle(&mut h, Step::Send(1), grace - SECOND, started + 4 * grace);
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

#[test]
fn a_client_that_sends_its_message_at_the_minimum_rate_is_never_timed_out() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    let rate = config().min_rate as usize;
    let grace = config().command_timeout;
    // An hour at exactly the rate, in lines of 512 bytes: the client is
    // always a whole command's time from being timed out.
    let line = format!("{}\r\n", "x".repeat(510));
    let each_second = line.repeat(rate / line.len());
    assert_eq!(each_second.len(), rate);
    for _ in 0..3600 {
        h.now += SECOND;
        h.write(each_second.as_bytes());
        assert_eq!(h.carrier.next_timeout(), Some(h.now + grace));
    }
    // It ends its message, and the message is taken.
    h.write(b".\r\n");
    let (content, _) = h.settle(accepted());
    assert_eq!(content.len(), 3600 * rate);
    assert_eq!(h.read(), ACCEPTED);
}

#[test]
fn a_client_that_sends_its_message_at_half_the_minimum_rate_is_timed_out_after_about_twice_the_time_for_a_command()
 {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    let rate = config().min_rate as usize;
    let grace = config().command_timeout;
    // Each second it sends what is worth half a second.
    trickle(&mut h, Step::Send(rate / 2), SECOND, 4 * grace);
    assert!(h.carrier.is_done());
    assert!(h.now > 2 * grace - 5 * SECOND, "{}", h.now / SECOND);
    assert!(h.now <= 2 * grace, "{}", h.now / SECOND);
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
    assert!(h.gateway.stored.is_empty());
}

#[test]
fn a_burst_of_mail_data_buys_no_more_than_the_time_for_a_command() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    let grace = config().command_timeout;
    h.now = 10 * SECOND;
    // A mebibyte at once is worth a quarter of an hour at the rate.
    h.write(&vec![b'x'; 1 << 20]);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + grace));
    assert_eq!(h.follow_timer(), 1);
    assert_eq!(h.now, 10 * SECOND + grace);
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

#[test]
fn a_command_that_arrives_in_pieces_buys_no_time() {
    let mut h = Harness::greeted(config());
    let grace = config().command_timeout;
    h.now = 100 * SECOND;
    h.write(b"MAIL FROM:<a@bar");
    assert_eq!(h.carrier.next_timeout(), Some(grace));
    h.now = 200 * SECOND;
    h.write(b".example");
    assert_eq!(h.carrier.next_timeout(), Some(grace));
    assert_eq!(h.follow_timer(), 1);
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

/// A carrier that asks for one byte a second, after its client has said
/// EHLO on a connection with room for sixteen bytes of the reply.
fn owed_a_reply() -> Harness {
    let mut h = Harness::started(SmtpConfig {
        min_rate: 1,
        ..config()
    });
    h.client.set_window(16);
    h.now = SECOND;
    h.write(b"EHLO client.example\r\n");
    assert!(!h.carrier.is_done());
    h
}

#[test]
fn a_client_that_takes_its_reply_at_the_minimum_rate_is_not_given_up() {
    let mut h = owed_a_reply();
    let grace = config().write_timeout;
    let mut reply = Vec::new();
    let mut byte = [0u8; 1];
    // A byte a second, for longer than three times the time a stalled
    // reply is given.
    while reply.len() < EHLO_REPLY.len() {
        h.now += SECOND;
        let read = h.client.read(StreamId::SINGLE, &mut byte);
        assert!(matches!(read, Ok(Read::Data(1))));
        reply.push(byte[0]);
        h.drive();
        assert!(!h.carrier.is_done());
    }
    assert!(h.now > 3 * grace);
    assert_eq!(reply, EHLO_REPLY.as_bytes());
    // With the reply out, the client's time for its next command runs.
    assert_eq!(h.say("NOOP"), OK);
}

#[test]
fn a_client_that_takes_its_reply_at_half_the_minimum_rate_is_given_up_after_about_twice_the_time_for_a_stalled_reply()
 {
    let mut h = owed_a_reply();
    let grace = config().write_timeout;
    let started = h.now;
    trickle(&mut h, Step::Take(1), 2 * SECOND, started + 4 * grace);
    assert!(h.carrier.is_done());
    assert!(h.now > started + 2 * grace - 5 * SECOND);
    assert!(h.now <= started + 2 * grace);
    h.assert_closed("client is not reading");
}

#[test]
fn a_client_taking_a_large_queued_reply_at_min_rate_is_abandoned_within_drain_time() {
    // SmtpCarrier pauses reading while out.pending() > 0, so at most one
    // reply sits in out. Use min_rate = 1 (as owed_a_reply does) and pipeline
    // ~8 KiB of EHLOs in one read so carry + reply keep budget.used() > 7,500
    // and drain_time = 10 s demands > 750 B/s.
    let cfg = SmtpConfig {
        min_rate: 1,
        drain_time: 10 * SECOND,
        ..config()
    };
    let (grace, rate) = (cfg.write_timeout, cfg.min_rate as usize);
    let mut h = Harness::new(cfg);
    h.gateway.budget = Budget::new(1 << 20);
    h.drive();
    assert_eq!(h.read(), GREETING);

    h.now = SECOND;
    let pipelined = b"EHLO client.example\r\n".repeat(380);
    h.client.write_all(StreamId::SINGLE, &pipelined);
    h.client.set_window(16);
    h.drive();
    assert!(
        h.gateway.budget.used() > 7_500,
        "expected carried input plus queued reply, held {}",
        h.gateway.budget.used()
    );
    let started = h.now;
    trickle(&mut h, Step::Take(rate), SECOND, started + 2 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    h.assert_closed("client is not reading");
    assert_eq!(h.gateway.budget.used(), 0);
}

#[test]
fn a_client_taking_at_min_rate_while_three_mb_is_held_is_abandoned_under_default_drain_time() {
    let cfg = SmtpConfig {
        min_rate: 1,
        ..config()
    };
    assert_eq!(cfg.drain_time, 600 * SECOND);
    let (grace, rate) = (cfg.write_timeout, cfg.min_rate as usize);
    let budget = Budget::new(4 << 20);
    let mut held = Charge::new();
    assert!(held.hold(&budget, 3_000_000));

    let mut h = Harness::new(cfg);
    h.gateway.budget = budget.clone();
    h.drive();
    assert_eq!(h.read(), GREETING);

    // With 3 MB held in the shared budget and default drain_time = 600 s,
    // Pace::rate_to_drain asks for > 5,000 B/s while the client takes min_rate.
    h.client.set_window(16);
    h.now = SECOND;
    h.write(b"EHLO client.example\r\n");
    assert!(budget.used() > 3_000_000);
    let started = h.now;
    trickle(&mut h, Step::Take(rate), SECOND, started + 2 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    h.assert_closed("client is not reading");
    assert_eq!(budget.used(), 3_000_000);
}
