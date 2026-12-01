//! The gateway's checks see the envelope before any content is taken: each
//! recipient is judged where it is named, with the sender.

mod support;

use support::*;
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
