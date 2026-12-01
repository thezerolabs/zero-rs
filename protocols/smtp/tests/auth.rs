//! AUTH, which is offered on connections that run over TLS: PLAIN,
//! OAUTHBEARER and XOAUTH2.

mod support;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use support::*;
use zero_rs_smtp::{AUTH_NAME, ENVELOPE_NAME, SmtpConfig};
use zr_core::RefusalCode;
use zr_gateway::Carrier;

/// The reply to AUTH for a credential that could not be judged for now.
const AUTH_TEMPORARY: &str = "454 4.7.0 Temporary authentication failure\r\n";

/// The error for a bearer token the gateway's checks refused:
/// `{"status":"invalid_token"}` in a challenge.
const AUTH_BEARER_REFUSED: &str = "334 eyJzdGF0dXMiOiJpbnZhbGlkX3Rva2VuIn0=\r\n";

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
fn a_password_the_checks_refuse_is_answered_535_and_is_not_kept() {
    let mut h = Harness::secure_greeted(patient());
    h.gateway
        .refuse
        .push_back(refusal(RefusalCode::Unauthorized));
    assert_eq!(h.say(&auth("wrong")), AUTH_INVALID);
    // Nothing was taken, so the client may try again, and the password the
    // checks let through is the one that goes with the mail.
    assert_eq!(h.say(&auth("token-1")), AUTH_TAKEN);
    assert_eq!(send(&mut h), ("token-1".into(), "token-1".into()));
}

#[test]
fn the_checks_are_asked_about_the_credential_alone_and_then_about_each_recipient_with_it() {
    let mut h = Harness::secure_greeted(config());
    assert_eq!(h.say(&auth("token-1")), AUTH_TAKEN);
    assert_eq!(h.gateway.judged.len(), 1);
    let asked = h.gateway.judged.remove(0);
    assert_eq!(AUTH_NAME, "smtp.auth");
    assert_eq!(&asked.name[..], AUTH_NAME.as_bytes());
    assert_eq!(&asked.credential[..], b"token-1");
    assert_eq!(asked.request, 0);
    assert!(asked.key.is_empty());
    assert!(asked.payload.is_empty());
    // Nothing is sent on for it.
    assert!(h.gateway.messages.is_empty());

    assert_eq!(h.say("MAIL FROM:<smith@bar.example>"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<jones@foo.example>"), RECIPIENT_OK);
    let asked = h.gateway.judged.remove(0);
    assert_eq!(&asked.name[..], ENVELOPE_NAME.as_bytes());
    assert_eq!(&asked.credential[..], b"token-1");
    // A client that is not authorized has given a credential, so it is not
    // asked for one.
    h.gateway
        .refuse
        .push_back(refusal(RefusalCode::Unauthorized));
    assert_eq!(
        h.say("RCPT TO:<green@foo.example>"),
        "550 5.7.1 Not authorized: said the gateway\r\n"
    );
}

#[test]
fn a_credential_that_cannot_be_judged_for_now_is_answered_454() {
    for code in [
        RefusalCode::Overloaded,
        RefusalCode::RateLimited,
        RefusalCode::Internal,
        RefusalCode::ShuttingDown,
    ] {
        let mut h = Harness::secure_greeted(patient());
        h.gateway.refuse.push_back(refusal(code));
        assert_eq!(h.say(&auth("token-1")), AUTH_TEMPORARY, "{code:?}");
        // The same holds for a bearer token: no error challenge for what
        // is not the token's fault.
        h.gateway.refuse.push_back(refusal(code));
        let line = format!(
            "AUTH OAUTHBEARER {}",
            oauthbearer("smith@bar.example", "ya29.token-1")
        );
        assert_eq!(h.say(&line), AUTH_TEMPORARY, "{code:?}");
        assert_eq!(h.say(&auth("token-1")), AUTH_TAKEN, "{code:?}");
    }
}

#[test]
fn a_bearer_token_the_checks_refuse_gets_an_error_and_then_535() {
    let error = AUTH_BEARER_REFUSED.trim_start_matches("334 ").trim_end();
    let json = STANDARD.decode(error).unwrap();
    assert_eq!(json, br#"{"status":"invalid_token"}"#);
    for line in [
        format!(
            "AUTH OAUTHBEARER {}",
            oauthbearer("smith@bar.example", "ya29.stale")
        ),
        format!(
            "AUTH XOAUTH2 {}",
            xoauth2("smith@bar.example", "ya29.stale")
        ),
    ] {
        let mut h = Harness::secure_greeted(patient());
        h.gateway.refuse.push_back(refusal(RefusalCode::Forbidden));
        assert_eq!(h.say(&line), AUTH_BEARER_REFUSED, "{line}");
        // The client's next line ends the exchange.
        assert_eq!(h.say("AQ=="), AUTH_INVALID, "{line}");
        // The token was not kept: mail goes with no credential.
        assert_eq!(send(&mut h), (String::new(), String::new()), "{line}");
    }
}

#[test]
fn a_refused_credential_counts_as_a_mistake() {
    let mut h = Harness::secure_greeted(SmtpConfig {
        max_errors: 2,
        ..config()
    });
    // A password, then a bearer token whose exchange is one mistake.
    h.gateway
        .refuse
        .push_back(refusal(RefusalCode::Unauthorized));
    assert_eq!(h.say(&auth("guess-1")), AUTH_INVALID);
    h.gateway
        .refuse
        .push_back(refusal(RefusalCode::Unauthorized));
    let line = format!("AUTH XOAUTH2 {}", xoauth2("smith@bar.example", "guess-2"));
    assert_eq!(h.say(&line), AUTH_BEARER_REFUSED);
    assert_eq!(h.say(""), AUTH_INVALID);
    h.gateway
        .refuse
        .push_back(refusal(RefusalCode::Unauthorized));
    assert_eq!(h.say(&auth("guess-3")), TOO_MANY_ERRORS);
    h.assert_ended();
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

#[test]
fn oauthbearer_and_xoauth2_take_the_bearer_token_as_the_credential() {
    for line in [
        format!(
            "AUTH OAUTHBEARER {}",
            oauthbearer("smith@bar.example", "ya29.token-1")
        ),
        format!(
            "auth xoauth2 {}",
            xoauth2("smith@bar.example", "ya29.token-1")
        ),
    ] {
        let mut h = Harness::secure_greeted(config());
        assert_eq!(h.say(&line), AUTH_TAKEN, "{line}");
        let token = || String::from("ya29.token-1");
        assert_eq!(send(&mut h), (token(), token()), "{line}");
    }
}

#[test]
fn a_bearer_token_can_follow_a_334_and_be_as_long_as_a_password() {
    // As long as the gateway takes by default.
    let token = "t".repeat(8 * 1024);
    for (mechanism, response) in [
        ("OAUTHBEARER", oauthbearer("smith@bar.example", &token)),
        ("XOAUTH2", xoauth2("smith@bar.example", &token)),
    ] {
        let mut h = Harness::secure_greeted(config());
        assert_eq!(h.say(&format!("AUTH {mechanism}")), AUTH_GO_AHEAD);
        assert_eq!(h.say(&response), AUTH_TAKEN, "{mechanism}");
        assert_eq!(send(&mut h), (token.clone(), token.clone()));
        // The same as an initial response.
        let mut h = Harness::secure_greeted(config());
        let line = format!("AUTH {mechanism} {response}");
        assert!(line.len() + 2 <= 12 * 1024);
        assert_eq!(h.say(&line), AUTH_TAKEN, "{mechanism}");
        assert_eq!(send(&mut h), (token.clone(), token.clone()));
    }
}

#[test]
fn a_bearer_response_of_the_wrong_form_gets_an_error_and_then_535() {
    // The error is the least RFC 7628 asks for: its status, in JSON.
    let error = AUTH_BEARER_ERROR.trim_start_matches("334 ").trim_end();
    let json = STANDARD.decode(error).unwrap();
    assert_eq!(json, br#"{"status":"invalid_request"}"#);
    let bad = |raw: &str| STANDARD.encode(raw);
    for (mechanism, response) in [
        ("OAUTHBEARER", "=".to_string()),
        ("OAUTHBEARER", bad("\x01")),
        ("OAUTHBEARER", bad("n,,\x01\x01")),
        (
            "OAUTHBEARER",
            bad("p=tls-unique,,\x01auth=Bearer abc\x01\x01"),
        ),
        ("OAUTHBEARER", bad("n,,\x01auth=Basic YTpi\x01\x01")),
        ("OAUTHBEARER", bad("n,,\x01auth=Bearer abc\x01")),
        ("OAUTHBEARER", xoauth2("smith@bar.example", "abc")),
        ("XOAUTH2", "=".to_string()),
        ("XOAUTH2", bad("user=\x01auth=Bearer abc\x01\x01")),
        ("XOAUTH2", bad("user=smith@bar.example\x01\x01")),
        ("XOAUTH2", oauthbearer("smith@bar.example", "abc")),
    ] {
        let mut h = Harness::secure_greeted(SmtpConfig {
            max_errors: 1,
            ..config()
        });
        let line = format!("AUTH {mechanism} {response}");
        assert_eq!(h.say(&line), AUTH_BEARER_ERROR, "{line:?}");
        // The client answers with a lone ^A, or an empty line as XOAUTH2
        // clients do, and is turned down. That is one mistake.
        assert_eq!(h.say("AQ=="), AUTH_INVALID, "{line:?}");
        assert_eq!(h.say(&line), AUTH_BEARER_ERROR, "{line:?}");
        assert_eq!(h.say(""), TOO_MANY_ERRORS, "{line:?}");
        h.assert_ended();
    }
}

#[test]
fn a_bearer_exchange_ends_with_the_line_after_its_error() {
    let mut h = Harness::secure_greeted(patient());
    let token = oauthbearer("smith@bar.example", "token-3");
    // The error also follows a response given after a 334.
    assert_eq!(h.say("AUTH OAUTHBEARER"), AUTH_GO_AHEAD);
    assert_eq!(h.say("AQ=="), AUTH_BEARER_ERROR);
    // Whatever the client says next ends the exchange and is not taken,
    // not even a good response or a command.
    assert_eq!(h.say(&token), AUTH_INVALID);
    assert_eq!(h.say("AUTH XOAUTH2 ="), AUTH_BEARER_ERROR);
    assert_eq!(h.say("NOOP"), AUTH_INVALID);
    // A star gives up, and a line that is not base64 is answered as one.
    assert_eq!(h.say("AUTH XOAUTH2 ="), AUTH_BEARER_ERROR);
    assert_eq!(h.say("*"), AUTH_CANCELLED);
    assert_eq!(h.say("AUTH XOAUTH2 ="), AUTH_BEARER_ERROR);
    assert_eq!(h.say("!!!!"), AUTH_NOT_BASE64);
    // The line has the limit of any line of an AUTH exchange.
    assert_eq!(h.say("AUTH XOAUTH2 ="), AUTH_BEARER_ERROR);
    assert_eq!(h.say(&"A".repeat(13 * 1024)), AUTH_LINE_TOO_LONG);
    assert_eq!(h.say("NOOP"), OK);
    // The client is free to try again.
    assert_eq!(h.say(&format!("AUTH OAUTHBEARER {token}")), AUTH_TAKEN);
    assert_eq!(send(&mut h), ("token-3".into(), "token-3".into()));
}

#[test]
fn a_shutdown_after_a_bearer_error_tells_the_client() {
    let mut h = Harness::secure_greeted(config());
    assert_eq!(h.say("AUTH OAUTHBEARER ="), AUTH_BEARER_ERROR);
    assert!(h.shutdown());
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();
}

#[test]
fn without_tls_no_mechanism_is_offered() {
    let mut h = Harness::greeted(patient());
    for line in [
        format!(
            "AUTH OAUTHBEARER {}",
            oauthbearer("smith@bar.example", "abc")
        ),
        format!("AUTH XOAUTH2 {}", xoauth2("smith@bar.example", "abc")),
        "AUTH OAUTHBEARER".to_string(),
        "AUTH XOAUTH2".to_string(),
    ] {
        assert_eq!(h.say(&line), NOT_IMPLEMENTED, "{line}");
    }
    assert_eq!(send(&mut h), (String::new(), String::new()));
}
