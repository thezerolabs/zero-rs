//! STARTTLS (RFC 3207), which turns a plain connection into TLS where the
//! connection can be.

mod support;

use support::*;
use zr_gateway::{Carrier, Connection, StreamId};

/// A carrier on a connection that can start TLS, whose client has been
/// greeted.
fn started() -> Harness {
    let mut h = Harness::tls_offered(config());
    h.drive();
    assert_eq!(h.read(), GREETING);
    h
}

#[test]
fn starttls_is_offered_where_the_connection_can_start_tls() {
    let mut h = started();
    assert_eq!(h.say("EHLO client.example"), EHLO_STARTTLS_REPLY);
    // Not AUTH: the connection is not encrypted yet.
    assert_eq!(h.say("AUTH PLAIN"), NOT_IMPLEMENTED);

    // A plain connection that cannot start TLS.
    let mut h = Harness::started(config());
    assert_eq!(h.say("EHLO client.example"), EHLO_REPLY);
    assert_eq!(h.say("STARTTLS"), NOT_IMPLEMENTED);

    // One that runs over TLS from the start.
    let mut h = Harness::secure(config());
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.say("EHLO client.example"), EHLO_SECURE_REPLY);
    assert_eq!(h.say("STARTTLS"), NOT_IMPLEMENTED);
}

#[test]
fn tls_starts_once_the_answer_to_starttls_is_sent() {
    let mut h = started();
    // EHLO is not needed first.
    assert_eq!(h.say("STARTTLS"), TLS_READY);
    assert!(h.server.is_starting_tls());
    assert_eq!(h.tail(), Tail::Open);
    // Once the handshake is over, the client speaks first.
    h.finish_tls();
    assert_eq!(h.read(), "");
    assert_eq!(h.say("EHLO client.example"), EHLO_SECURE_REPLY);
}

#[test]
fn commands_sent_after_starttls_in_plain_text_are_thrown_away() {
    let mut h = started();
    // In one piece, as someone between client and server would add them to
    // the client's STARTTLS (CVE-2011-0411).
    h.client.write_all(
        StreamId::SINGLE,
        b"EHLO client.example\r\n\
          STARTTLS\r\n\
          MAIL FROM:<evil@attacker.example>\r\n\
          RCPT TO:<victim@foo.example>\r\n",
    );
    h.drive();
    assert_eq!(h.read(), format!("{EHLO_STARTTLS_REPLY}{TLS_READY}"));
    h.finish_tls();
    assert_eq!(h.read(), "");
    assert_eq!(h.say("EHLO client.example"), EHLO_SECURE_REPLY);
    assert_eq!(h.say("RCPT TO:<victim@foo.example>"), BAD_SEQUENCE);
}

#[test]
fn what_follows_starttls_is_thrown_away_however_long_it_is() {
    let mut h = started();
    // Far more than the carrier reads at a time.
    let mut input = b"STARTTLS\r\n".to_vec();
    while input.len() < 40 * 1024 {
        input.extend_from_slice(b"NOOP\r\n");
    }
    h.client.write_all(StreamId::SINGLE, &input);
    h.drive();
    assert_eq!(h.read(), TLS_READY);
    h.finish_tls();
    assert_eq!(h.read(), "");
    assert_eq!(h.say("EHLO client.example"), EHLO_SECURE_REPLY);
}

#[test]
fn a_line_begun_after_starttls_is_not_finished_after_the_handshake() {
    let mut h = started();
    h.client.write_all(StreamId::SINGLE, b"STARTTLS\r\nNO");
    h.drive();
    assert_eq!(h.read(), TLS_READY);
    h.finish_tls();
    // Joined to what went before the handshake, this would be NOOP.
    assert_eq!(h.say("OP"), UNRECOGNIZED);
}

#[test]
fn once_tls_has_started_the_session_starts_again() {
    let mut h = started();
    assert_eq!(h.say("EHLO client.example"), EHLO_STARTTLS_REPLY);
    // Not in the middle of a message.
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(h.say("STARTTLS"), BAD_SEQUENCE);
    assert!(!h.server.is_starting_tls());
    assert_eq!(h.say("RSET"), OK);
    assert_eq!(h.say("STARTTLS"), TLS_READY);
    h.finish_tls();
    // What the client said before is forgotten, and it says EHLO again.
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), BAD_SEQUENCE);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
    assert_eq!(h.say("EHLO again.example"), EHLO_SECURE_REPLY);
    // TLS starts once.
    assert_eq!(h.say("STARTTLS"), BAD_SEQUENCE);
    assert_eq!(h.say("STARTTLS now"), BAD_ARGUMENTS);
    // AUTH is offered as on any encrypted connection, and the token goes
    // with the mail.
    let token = oauthbearer("smith@bar.example", "token-1");
    assert_eq!(h.say(&format!("AUTH OAUTHBEARER {token}")), AUTH_TAKEN);
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.write(b"Subject: hi\r\n\r\nhello\r\n.\r\n");
    let (_, message) = h.settle(accepted());
    assert_eq!(&message.credential[..], b"token-1");
    assert!(!message.early);
    assert_eq!(h.read(), ACCEPTED);
}

#[test]
fn starttls_takes_no_parameters() {
    let mut h = started();
    assert_eq!(h.say("EHLO client.example"), EHLO_STARTTLS_REPLY);
    assert_eq!(h.say("STARTTLS now"), BAD_ARGUMENTS);
    assert_eq!(h.say("STARTTLS "), BAD_ARGUMENTS);
    assert!(!h.server.is_starting_tls());
    assert_eq!(h.say("starttls"), TLS_READY);
    assert!(h.server.is_starting_tls());
}

#[test]
fn a_handshake_that_does_not_finish_in_time_is_given_up() {
    let mut h = started();
    assert_eq!(h.say("STARTTLS"), TLS_READY);
    // Nothing can be said in the clear any more, so the closing is left to
    // whoever runs the carrier.
    assert!(!h.shutdown());
    assert!(!h.carrier.is_done());
    // The client has as long as it has for a command.
    assert_eq!(h.carrier.next_timeout(), Some(300 * SECOND));
    h.follow_timer();
    h.assert_closed("TLS did not start in time");
}

#[test]
fn a_handshake_that_fails_ends_the_session() {
    let mut h = started();
    assert_eq!(h.say("STARTTLS"), TLS_READY);
    // A transport closes the connection when its handshake fails.
    h.client.close(0, b"");
    h.drive();
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
}
