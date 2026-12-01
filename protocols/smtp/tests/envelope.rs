//! The gateway's checks see the envelope before any content is taken: each
//! recipient is judged where it is named, with the sender.

mod support;

use support::*;
use zero_rs_smtp::{ENVELOPE_NAME, SmtpConfig};
use zr_core::{Refusal, RefusalCode};
use zr_gateway::Carrier;

#[test]
fn the_checks_see_the_sender_and_the_recipient_where_the_recipient_is_named() {
    let mut h = Harness::greeted(config());
    assert_eq!(h.say("MAIL FROM:<Smith@bar.example>"), SENDER_OK);
    assert!(h.gateway.judged.is_empty());
    assert_eq!(h.say("RCPT TO:<Jones@Foo.example>"), RECIPIENT_OK);
    assert_eq!(h.gateway.judged.len(), 1);
    let asked = h.gateway.judged.remove(0);
    assert_eq!(&asked.name[..], b"smtp.envelope");
    assert_eq!(ENVELOPE_NAME, "smtp.envelope");
    assert_eq!(asked.request, 0);
    assert!(asked.credential.is_empty());
    assert_eq!(&asked.key[..], b"jones@foo.example");
    assert_eq!(
        &asked.payload[..],
        br#"{"from":"Smith@bar.example","to":["Jones@Foo.example"],"helo":"client.example"}"#
    );
    // Nothing is sent on for it, and no content has been asked for.
    assert!(h.gateway.messages.is_empty());
    assert!(h.gateway.stored.is_empty());
}

#[test]
fn a_recipient_the_checks_refuse_is_turned_down_before_any_content_is_taken() {
    let mut h = Harness::greeted(config());
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    h.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::NotFound, "nobody of that name"));
    assert_eq!(
        h.say("RCPT TO:<nobody@foo.example>"),
        "550 5.1.1 No such recipient: nobody of that name\r\n"
    );
    // The message has no recipient, so its content is not asked for.
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());
    assert!(!h.carrier.is_done());
}

#[test]
fn a_refused_recipient_leaves_the_others_and_the_message_goes_to_them() {
    let mut h = Harness::greeted(config());
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
    h.gateway.refuse.push_back(refusal(RefusalCode::Forbidden));
    assert_eq!(
        h.say("RCPT TO:<c@foo.example>"),
        "550 5.7.1 Not permitted: said the gateway\r\n"
    );
    assert_eq!(h.say("RCPT TO:<d@foo.example>"), RECIPIENT_OK);
    // Each was judged by itself, the refused one too: it is not among those
    // the gateway let through.
    let judged: Vec<&[u8]> = h.gateway.judged.iter().map(|m| &m.key[..]).collect();
    assert_eq!(judged, [&b"b@foo.example"[..], &b"d@foo.example"[..]]);
    assert_eq!(h.say("DATA"), GO_AHEAD);
    assert_eq!(h.say("hello\r\n."), "");
    let (_, command) = h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    let payload = String::from_utf8(command.payload.to_vec()).unwrap();
    assert!(
        payload.contains(r#""to":["b@foo.example","d@foo.example"]"#),
        "{payload}"
    );
}

#[test]
fn a_recipient_refused_for_now_gets_a_4yz_and_one_refused_for_good_a_code_rcpt_has() {
    for (code, head) in [
        (RefusalCode::Overloaded, "452 4.3.1 "),
        (RefusalCode::RateLimited, "451 4.3.2 "),
        (RefusalCode::Internal, "451 4.3.2 "),
        (RefusalCode::NotFound, "550 5.1.1 "),
        (RefusalCode::Forbidden, "550 5.7.1 "),
        (RefusalCode::BadMessage, "550 5.7.1 "),
        (RefusalCode::TooLarge, "552 5.3.4 "),
        // With no credential in the session, the client is asked for one.
        (RefusalCode::Unauthorized, "530 5.7.0 "),
    ] {
        let mut h = Harness::greeted(config());
        assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
        h.gateway.refuse.push_back(refusal(code));
        let reply = h.say("RCPT TO:<b@foo.example>");
        assert!(reply.starts_with(head), "{code:?}: {reply:?}");
        assert!(reply.ends_with(": said the gateway\r\n"), "{reply:?}");
        // The client may name another, or the same one again.
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
        assert_eq!(h.say("DATA"), GO_AHEAD);
    }
}

#[test]
fn refused_recipients_count_as_errors_and_end_the_session_at_the_limit() {
    let mut h = Harness::greeted(SmtpConfig {
        max_errors: 2,
        ..config()
    });
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    for name in ["ann", "bob"] {
        h.gateway.refuse.push_back(refusal(RefusalCode::NotFound));
        let reply = h.say(&format!("RCPT TO:<{name}@foo.example>"));
        assert!(reply.starts_with("550 5.1.1 "), "{reply:?}");
    }
    h.gateway.refuse.push_back(refusal(RefusalCode::NotFound));
    assert_eq!(h.say("RCPT TO:<cat@foo.example>"), TOO_MANY_ERRORS);
    h.assert_ended();
    assert!(h.gateway.stored.is_empty());
}

#[test]
fn a_recipient_that_is_out_of_order_or_one_too_many_is_not_put_to_the_checks() {
    let mut h = Harness::greeted(SmtpConfig {
        max_recipients: 1,
        ..config()
    });
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("RCPT TO:<c@foo.example>"), TOO_MANY_RECIPIENTS);
    assert_eq!(h.gateway.judged.len(), 1);
}
