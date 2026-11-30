//! AUTH PLAIN, which is offered on connections that run over TLS.

mod support;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use support::*;
use zero_rs_smtp::SmtpConfig;
use zr_gateway::Carrier;

/// AUTH PLAIN with `passwd` as the initial response.
fn auth(passwd: &str) -> String {
    format!("AUTH PLAIN {}", plain("", "smith@bar.example", passwd))
}

/// Sends one message and has the gateway accept it. Returns the credential
/// the gateway was handed with its content and the one on its command.
fn send(h: &mut Harness) -> (String, String) {
    h.envelope("smith@bar.example", &["jones@foo.example"]);
    assert_eq!(h.say("Subject: hi\r\n\r\nhello\r\n."), "");
    let (_, command) = h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    let ask = h.gateway.blob_asks.last().expect("no blob was asked for");
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    (text(&ask.credential), text(&command.credential))
}

#[test]
fn over_tls_auth_plain_is_announced_and_its_password_goes_with_the_mail() {
    let mut h = Harness::secure(config());
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.say("EHLO bar.example"), EHLO_SECURE_REPLY);
    assert_eq!(h.say(&auth("token-1")), AUTH_TAKEN);
    // The content is stored with the password as the credential, and its
    // command carries it too.
    let (stored, submitted) = send(&mut h);
    assert_eq!(stored, "token-1");
    assert_eq!(submitted, "token-1");
}

#[test]
fn helo_is_enough_for_auth() {
    let mut h = Harness::secure(config());
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.say("HELO bar.example"), "250 mx.example\r\n");
    assert_eq!(h.say(&auth("token-1")), AUTH_TAKEN);
    assert_eq!(send(&mut h), ("token-1".into(), "token-1".into()));
}

#[test]
fn the_response_can_follow_a_334_and_be_longer_than_a_command_line() {
    let mut h = Harness::secure_greeted(config());
    let token = "t".repeat(6000);
    assert_eq!(h.say("AUTH PLAIN"), AUTH_GO_AHEAD);
    assert_eq!(h.say(&plain("", "smith@bar.example", &token)), AUTH_TAKEN);
    assert_eq!(send(&mut h), (token.clone(), token));
}

#[test]
fn an_initial_response_can_be_longer_than_a_command_line() {
    let mut h = Harness::secure_greeted(config());
    // As long as the gateway takes by default.
    let token = "t".repeat(8 * 1024);
    let line = auth(&token);
    assert!(line.len() + 2 <= 12 * 1024);
    assert_eq!(h.say(&line), AUTH_TAKEN);
    assert_eq!(send(&mut h), (token.clone(), token));
}

#[test]
fn an_auth_line_longer_than_an_auth_exchange_needs_is_turned_down() {
    let mut h = Harness::secure_greeted(patient());
    let line = format!("AUTH PLAIN {}", "A".repeat(12 * 1024));
    assert_eq!(h.say(&line), LINE_TOO_LONG);
    assert_eq!(h.say("AUTH PLAIN"), AUTH_GO_AHEAD);
    assert_eq!(h.say(&"A".repeat(13 * 1024)), AUTH_LINE_TOO_LONG);
    // The exchange is over: the next line is a command again.
    assert_eq!(h.say("NOOP"), OK);
    // Nothing was taken.
    assert_eq!(send(&mut h), (String::new(), String::new()));
}

#[test]
fn over_tls_other_commands_keep_their_limit() {
    let mut h = Harness::secure_greeted(patient());
    // A command line of 555 bytes, counting its CRLF, is the longest taken,
    // as on any connection.
    let longest = format!("NOOP {}", "x".repeat(555 - 2 - 5));
    assert_eq!(h.say(&longest), OK);
    assert_eq!(h.say(&format!("{longest}x")), LINE_TOO_LONG);
    assert_eq!(h.say(&format!("NOOP {}", "x".repeat(600))), LINE_TOO_LONG);
    let rcpt = format!("RCPT TO:<b@foo.example> {}", "x".repeat(600));
    assert_eq!(h.say(&rcpt), LINE_TOO_LONG);
}

#[test]
fn over_tls_mail_takes_an_auth_parameter_and_ignores_it() {
    let mut h = Harness::secure_greeted(patient());
    for line in [
        "MAIL FROM:<a@bar.example> AUTH=<>",
        "MAIL FROM:<a@bar.example> auth=a+2Bb@bar.example",
        "MAIL FROM:<a@bar.example> SIZE=10 AUTH=<> BODY=8BITMIME",
    ] {
        assert_eq!(h.say(line), SENDER_OK, "{line}");
        assert_eq!(h.say("RSET"), OK);
    }
    // The parameter may make the line up to 500 bytes longer.
    let long = format!("MAIL FROM:<a@bar.example> AUTH={}", "a".repeat(600));
    assert_eq!(h.say(&long), SENDER_OK);
    assert_eq!(h.say("RSET"), OK);
    let too_long = format!("MAIL FROM:<a@bar.example> AUTH={}", "a".repeat(1100));
    assert_eq!(h.say(&too_long), LINE_TOO_LONG);
    for line in [
        "MAIL FROM:<a@bar.example> AUTH",
        "MAIL FROM:<a@bar.example> AUTH=a+2b",
        "MAIL FROM:<a@bar.example> AUTH=a+2",
        "MAIL FROM:<a@bar.example> AUTH=<> AUTH=<>",
    ] {
        assert_eq!(h.say(line), BAD_ARGUMENTS, "{line}");
    }
}

#[test]
fn a_bad_auth_is_turned_down_and_counts_as_a_mistake() {
    let encoded = |raw: &[u8]| format!("AUTH PLAIN {}", STANDARD.encode(raw));
    for (line, reply) in [
        ("AUTH".to_string(), BAD_ARGUMENTS),
        ("AUTH ".to_string(), BAD_ARGUMENTS),
        ("AUTH  PLAIN".to_string(), BAD_ARGUMENTS),
        ("AUTH PLAIN ".to_string(), BAD_ARGUMENTS),
        (format!("{} x", auth("token-1")), BAD_ARGUMENTS),
        ("AUTH LOGIN".to_string(), AUTH_UNKNOWN_MECHANISM),
        ("AUTH CRAM-MD5 abcd".to_string(), AUTH_UNKNOWN_MECHANISM),
        ("AUTH PLAIN !!!!".to_string(), AUTH_NOT_BASE64),
        // Without its padding.
        (
            "AUTH PLAIN AG1lAHRva2Vu".to_string() + "AA",
            AUTH_NOT_BASE64,
        ),
        // An empty response, then three that do not have the form PLAIN
        // asks for, then one with a NUL in the password and one that is
        // not UTF-8.
        ("AUTH PLAIN =".to_string(), AUTH_INVALID),
        (encoded(b"no nul at all"), AUTH_INVALID),
        (encoded(b"\0\0token-1"), AUTH_INVALID),
        (encoded(b"\0me\0"), AUTH_INVALID),
        (encoded(b"\0me\0to\0ken"), AUTH_INVALID),
        (encoded(b"\0me\0\xff"), AUTH_INVALID),
    ] {
        let mut h = Harness::secure_greeted(SmtpConfig {
            max_errors: 1,
            ..config()
        });
        assert_eq!(h.say(&line), reply, "{line:?}");
        assert_eq!(h.say(&line), TOO_MANY_ERRORS, "{line:?}");
        h.assert_ended();
    }
}

#[test]
fn a_client_can_give_up_on_auth_and_try_again() {
    let mut h = Harness::secure_greeted(patient());
    assert_eq!(h.say("AUTH PLAIN"), AUTH_GO_AHEAD);
    assert_eq!(h.say("*"), AUTH_CANCELLED);
    assert_eq!(h.say("NOOP"), OK);
    // A response is never taken for a command, whatever it says.
    assert_eq!(h.say("AUTH PLAIN"), AUTH_GO_AHEAD);
    assert_eq!(h.say("QUIT"), AUTH_INVALID);
    assert_eq!(h.say("AUTH PLAIN"), AUTH_GO_AHEAD);
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), AUTH_NOT_BASE64);
    // A failed AUTH takes nothing, and leaves the client free to try again.
    assert_eq!(h.say("AUTH PLAIN"), AUTH_GO_AHEAD);
    assert_eq!(
        h.say(&plain("", "smith@bar.example", "token-2")),
        AUTH_TAKEN
    );
    assert_eq!(send(&mut h), ("token-2".into(), "token-2".into()));
}

#[test]
fn auth_comes_after_hello_outside_a_message_and_only_once() {
    let mut h = Harness::secure(patient());
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.say(&auth("token-1")), BAD_SEQUENCE);
    assert_eq!(h.say("EHLO bar.example"), EHLO_SECURE_REPLY);
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(h.say(&auth("token-1")), BAD_SEQUENCE);
    assert_eq!(h.say("AUTH PLAIN"), BAD_SEQUENCE);
    assert_eq!(h.say("RSET"), OK);
    assert_eq!(h.say(&auth("token-1")), AUTH_TAKEN);
    assert_eq!(h.say(&auth("token-2")), BAD_SEQUENCE);
    assert_eq!(h.say("AUTH PLAIN"), BAD_SEQUENCE);
    assert_eq!(send(&mut h), ("token-1".into(), "token-1".into()));
}

#[test]
fn the_credential_lasts_the_session_through_rset_and_ehlo() {
    let mut h = Harness::secure_greeted(config());
    assert_eq!(h.say(&auth("token-1")), AUTH_TAKEN);
    for _ in 0..2 {
        assert_eq!(send(&mut h), ("token-1".into(), "token-1".into()));
        assert_eq!(h.say("RSET"), OK);
        assert_eq!(h.say("EHLO bar.example"), EHLO_SECURE_REPLY);
    }
    assert_eq!(h.gateway.blob_asks.len(), 2);
}

#[test]
fn a_shutdown_while_waiting_for_a_response_tells_the_client() {
    let mut h = Harness::secure_greeted(config());
    assert_eq!(h.say("AUTH PLAIN"), AUTH_GO_AHEAD);
    assert!(h.shutdown());
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();
}

#[test]
fn a_client_that_takes_too_long_to_respond_is_timed_out() {
    let mut h = Harness::secure_greeted(config());
    h.now = SECOND;
    assert_eq!(h.say("AUTH PLAIN"), AUTH_GO_AHEAD);
    assert_eq!(h.carrier.next_timeout(), Some(301 * SECOND));
    assert_eq!(h.follow_timer(), 1);
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

#[test]
fn without_tls_auth_is_not_offered_and_lines_keep_their_limit() {
    let mut h = Harness::greeted(patient());
    assert_eq!(h.say(&auth("token-1")), NOT_IMPLEMENTED);
    assert_eq!(h.say("AUTH PLAIN"), NOT_IMPLEMENTED);
    assert_eq!(h.say(&auth(&"t".repeat(600))), LINE_TOO_LONG);
    assert_eq!(
        h.say("MAIL FROM:<a@bar.example> AUTH=<>"),
        UNKNOWN_PARAMETER
    );
    assert_eq!(send(&mut h), (String::new(), String::new()));
}
