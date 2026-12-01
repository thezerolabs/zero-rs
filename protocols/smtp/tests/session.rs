//! The bounds on a session: its messages, its commands, its time, its
//! errors, and how far a message may go past the size limit.

mod support;

use support::*;
use zero_rs_smtp::SmtpConfig;
use zr_core::RefusalCode;
use zr_gateway::{Budget, Carrier, Reply};

/// The reply to MAIL once the session has had all its messages.
const TOO_MANY_MESSAGES: &str =
    "421 4.7.0 mx.example Too many messages in one session, closing transmission channel\r\n";

/// The reply to the command after the last one the session may have.
const TOO_MANY_COMMANDS: &str =
    "421 4.7.0 mx.example Too many commands in one session, closing transmission channel\r\n";

/// What the client is told when the session has lasted as long as it may.
const SESSION_OVER: &str =
    "421 4.7.0 mx.example Session has lasted too long, closing transmission channel\r\n";

/// Sends a message with no content and plays the gateway accepting it.
fn deliver_one(h: &mut Harness) {
    h.envelope("a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("."), "");
    h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
}

#[test]
fn a_session_is_ended_at_the_message_after_its_last() {
    let mut h = Harness::greeted(config());
    // A hundred by default.
    for _ in 0..100 {
        deliver_one(&mut h);
    }
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), TOO_MANY_MESSAGES);
    h.assert_ended();
}

#[test]
fn a_session_is_ended_at_the_command_after_its_last() {
    // EHLO was the first of 16384 by default.
    let mut h = Harness::greeted(config());
    for _ in 1..16_384 {
        assert_eq!(h.say("NOOP"), OK);
    }
    assert_eq!(h.say("NOOP"), TOO_MANY_COMMANDS);
    h.assert_ended();
}

#[test]
fn a_session_is_ended_when_its_time_is_up() {
    let mut h = Harness::started(config());
    // Five hours by default, from the first the carrier knew of the
    // connection.
    let end = 5 * 3600 * SECOND;
    // The client keeps its session by saying NOOP inside every timeout.
    while h.now + 299 * SECOND < end {
        h.now += 299 * SECOND;
        assert_eq!(h.say("NOOP"), OK);
    }
    assert_eq!(h.carrier.next_timeout(), Some(end));
    h.now = end - 1;
    h.drive();
    assert_eq!(h.read(), "");
    h.now = end;
    h.drive();
    assert_eq!(h.read(), SESSION_OVER);
    h.assert_ended();
}

#[test]
fn a_message_that_passes_the_limit_by_the_margin_is_not_read_to_its_end() {
    let mut h = Harness::in_data(
        SmtpConfig {
            max_message_size: 1000,
            ..config()
        },
        "a@bar.example",
        &["b@foo.example"],
    );
    // Up to a mebibyte past the limit, by default, the message is read on
    // with nothing said: it may still end, and be answered there.
    h.write(&vec![b'x'; 1000 + (1 << 20)]);
    assert_eq!(h.read(), "");
    assert!(!h.carrier.is_done());
    // One byte more and it is given up, with no end in sight.
    h.write(b"x");
    assert_eq!(h.read(), TOO_BIG);
    h.assert_ended();
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn an_accepted_message_does_not_start_the_count_of_errors_again() {
    let mut h = Harness::greeted(SmtpConfig {
        max_errors: 2,
        ..config()
    });
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    deliver_one(&mut h);
    assert_eq!(h.say("FOO"), TOO_MANY_ERRORS);
    h.assert_ended();
}

#[test]
fn a_message_turned_down_at_its_end_counts_as_an_error() {
    type Outcome = fn() -> Reply;
    let outcomes: [(&str, Outcome); 3] = [
        ("refused by a check", || refused(RefusalCode::Unauthorized)),
        ("refused for want of room", || {
            refused(RefusalCode::Overloaded)
        }),
        ("rejected by the application", || rejected("no such user")),
    ];
    for (name, outcome) in outcomes {
        let mut h = Harness::greeted(SmtpConfig {
            max_errors: 1,
            ..config()
        });
        h.envelope("a@bar.example", &["b@foo.example"]);
        assert_eq!(h.say("."), "");
        h.settle(outcome());
        let turned_down = h.read();
        assert_eq!(reply_codes(&turned_down).len(), 1, "{name}");
        assert!(!h.carrier.is_done(), "{name}");

        // The second is one error more than allowed: the client is told
        // what became of the message, and then that the session is over.
        h.envelope("a@bar.example", &["b@foo.example"]);
        assert_eq!(h.say("."), "");
        h.settle(outcome());
        assert_eq!(
            h.read(),
            format!("{turned_down}{TOO_MANY_ERRORS}"),
            "{name}"
        );
        h.assert_ended();
    }
}

#[test]
fn the_most_messages_can_be_set_and_counts_the_ones_turned_down() {
    let mut h = Harness::greeted(SmtpConfig {
        max_messages: 2,
        ..config()
    });
    deliver_one(&mut h);
    h.envelope("a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("."), "");
    h.settle(rejected("no"));
    assert_eq!(h.read(), "550 5.7.1 no\r\n");
    // Anything but another message is still taken.
    assert_eq!(h.say("NOOP"), OK);
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), TOO_MANY_MESSAGES);
    h.assert_ended();
}

#[test]
fn a_limit_of_no_messages_is_taken_as_one() {
    let mut h = Harness::greeted(SmtpConfig {
        max_messages: 0,
        ..config()
    });
    deliver_one(&mut h);
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), TOO_MANY_MESSAGES);
    h.assert_ended();
}

#[test]
fn the_most_commands_can_be_set_and_counts_every_line_that_is_not_mail_data() {
    // EHLO is the first of six.
    let mut h = Harness::greeted(SmtpConfig {
        max_commands: 6,
        ..config()
    });
    // MAIL, RCPT and DATA.
    h.envelope("a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("line one\r\nline two\r\n."), "");
    h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    // One that is turned down counts as any other.
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    assert_eq!(h.say("NOOP"), OK);
    assert_eq!(h.say("QUIT"), TOO_MANY_COMMANDS);
    h.assert_ended();
}

#[test]
fn a_session_whose_time_is_up_in_the_middle_of_a_message_is_ended_there() {
    let mut h = Harness::in_data(
        SmtpConfig {
            max_session_time: 100 * SECOND,
            ..config()
        },
        "a@bar.example",
        &["b@foo.example"],
    );
    h.now = 50 * SECOND;
    h.write(b"half a mess");
    assert_eq!(h.carrier.next_timeout(), Some(100 * SECOND));
    assert_eq!(h.follow_timer(), 1);
    assert_eq!(h.read(), SESSION_OVER);
    h.assert_ended();
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn a_message_the_gateway_has_is_answered_before_the_session_is_ended() {
    let mut h = Harness::greeted(SmtpConfig {
        max_session_time: 1000 * SECOND,
        ..config()
    });
    h.envelope("a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("."), "");
    // No clock runs while the gateway has the message, and the session's
    // time runs out meanwhile.
    assert_eq!(h.carrier.next_timeout(), None);
    h.now = 2000 * SECOND;
    h.drive();
    assert!(!h.carrier.is_done());
    h.settle(accepted());
    assert_eq!(h.read(), format!("{ACCEPTED}{SESSION_OVER}"));
    h.assert_ended();
}

#[test]
fn with_no_margin_a_message_is_given_up_where_it_passes_the_limit() {
    let mut h = Harness::new(SmtpConfig {
        max_message_size: 100,
        oversize_margin: 0,
        ..config()
    });
    h.gateway.budget = Budget::new(1 << 20);
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert!(h.say("EHLO client.example").starts_with("250-"));
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.write(&[b'x'; 100]);
    assert!(!h.carrier.is_done());
    assert!(h.gateway.budget.used() >= 100);
    h.write(b"x");
    assert_eq!(h.read(), TOO_BIG);
    h.assert_ended();
    // What was held for the message is given back.
    assert_eq!(h.gateway.budget.used(), 0);
    assert!(h.gateway.stored.is_empty());
}
