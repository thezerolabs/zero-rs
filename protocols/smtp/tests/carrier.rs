//! The SMTP carrier against an in-memory connection and a gateway that
//! records.

mod support;

use bytes::Bytes;
use support::*;
use zero_rs_smtp::{COMMAND_NAME, SmtpConfig, idem_input};
use zr_core::{BlobRef, IdemDomain, Lsn, Position, RefusalCode};
use zr_gateway::testing::MemConn;
use zr_gateway::{
    Budget, Carrier, ConnEvent, Connection, IdemInput, Kind, Message, Reply, StreamId, StreamKind,
};

/// The payload of a command, parsed.
fn payload(message: &Message) -> serde_json::Value {
    serde_json::from_slice(&message.payload).expect("the payload is not JSON")
}

/// Sends `data` as mail data, as it goes over the wire, in a session of its
/// own. Returns the content the gateway is asked to store.
fn content_of(data: &[u8]) -> Bytes {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.write(data);
    assert_eq!(h.read(), "");
    let (content, _) = h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    content
}

/// Sends one message in a session of its own. Returns the command
/// submitted for it.
fn command_for(helo: &str, from: &str, to: &[&str], data: &str) -> Message {
    let mut h = Harness::started(config());
    assert_eq!(h.say(&format!("HELO {helo}")), "250 mx.example\r\n");
    h.envelope(from, to);
    h.write(data.as_bytes());
    h.write(b".\r\n");
    let (_, message) = h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    message
}

/// A carrier that has just been handed a whole message and has asked the
/// gateway to store it.
fn storing() -> Harness {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("hello\r\n."), "");
    assert_eq!(h.gateway.stored.len(), 1);
    h
}

/// A carrier whose message has been stored and submitted. Returns the
/// request of the command with it.
fn deciding() -> (Harness, u64) {
    let mut h = storing();
    h.store();
    let message = h.command();
    (h, message.request)
}

/// Replies that answer neither a request to store nor a command, and are
/// not refusals.
fn stray_replies() -> Vec<Reply> {
    let position = Position {
        partition: 0,
        lsn: Lsn(1),
    };
    let blob = blob_of(b"something else");
    vec![
        Reply::Signalled,
        Reply::Unsubscribed,
        Reply::Answer {
            position,
            body: Bytes::from_static(b"{}"),
        },
        Reply::Lagged {
            topic: Bytes::from_static(b"t"),
            position,
        },
        Reply::Blob {
            blob,
            body: Bytes::from_static(b"something else"),
        },
    ]
}

// ---------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------

#[test]
fn the_default_settings() {
    let config = SmtpConfig::default();
    assert_eq!(config.hostname, "localhost");
    assert_eq!(config.max_message_size, 16 * 1024 * 1024);
    assert_eq!(config.max_recipients, 100);
    assert_eq!(config.command_timeout, 300 * SECOND);
    assert_eq!(config.min_rate, 1024);
    assert_eq!(config.drain_time, 600 * SECOND);
    assert_eq!(config.max_command_line, 512);
    assert_eq!(config.max_data_line, 998);
    assert_eq!(config.max_errors, 10);
    assert_eq!(config.write_timeout, 30 * SECOND);
    assert_eq!(config.oversize_margin, 1024 * 1024);
    assert_eq!(config.max_messages, 100);
    assert_eq!(config.max_commands, 16_384);
    assert_eq!(config.max_session_time, 5 * 3600 * SECOND);
}

#[test]
fn a_full_session() {
    let mut h = Harness::new(config());
    // Before the first drive the carrier asks to be driven at once.
    assert_eq!(h.carrier.next_timeout(), Some(0));
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.say("EHLO bar.example"), EHLO_REPLY);
    assert_eq!(h.say("MAIL FROM:<Smith@bar.example>"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<Jones@Foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("RCPT TO:<Green@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("DATA"), GO_AHEAD);
    assert_eq!(h.say("Subject: greetings\r\n\r\nBlah blah blah\r\n."), "");

    // The content goes to the gateway to be stored, and nothing else yet.
    assert!(h.gateway.messages.is_empty());
    let (content, blob) = h.store();
    assert_eq!(content, "Subject: greetings\r\n\r\nBlah blah blah\r\n");
    assert_eq!(h.read(), "");

    // Once it is stored, one command is submitted for the message.
    let command = h.command();
    assert_eq!(command.kind, Kind::Command);
    assert_eq!(COMMAND_NAME, "smtp.message");
    assert_eq!(command.name, COMMAND_NAME);
    assert_eq!(command.key, "jones@foo.example");
    let to = [
        Bytes::from_static(b"Jones@Foo.example"),
        Bytes::from_static(b"Green@foo.example"),
    ];
    // The gateway derives the key from the message and its envelope.
    assert_eq!(command.idem, None);
    assert_eq!(
        command.idem_input,
        Some(smtp_input(&blob, b"Smith@bar.example", &to))
    );
    assert_eq!(command.after, None);
    assert!(command.credential.is_empty());
    assert!(command.principal.is_empty());
    assert!(command.tenant.is_empty());
    assert!(!command.early);
    let expected = format!(
        "{{\"from\":\"Smith@bar.example\",\
         \"to\":[\"Jones@Foo.example\",\"Green@foo.example\"],\
         \"helo\":\"bar.example\",\
         \"blob\":\"{}\",\"len\":{}}}",
        blob.hex(),
        content.len()
    );
    assert_eq!(command.payload, expected.as_bytes());
    assert_eq!(blob.hex().len(), 64);
    assert_eq!(content.len(), 38);
    assert_eq!(h.read(), "");

    // The reply to the command is the reply to the message.
    h.deliver(command.request, accepted());
    assert_eq!(h.read(), ACCEPTED);
    assert_eq!(h.say("QUIT"), BYE);
    h.assert_ended();
}

#[test]
fn helo_is_answered_without_the_extensions() {
    let mut h = Harness::started(config());
    assert_eq!(h.say("HELO bar.example"), "250 mx.example\r\n");
    h.envelope("a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("hello\r\n."), "");
    let (content, message) = h.settle(accepted());
    assert_eq!(content, "hello\r\n");
    assert_eq!(payload(&message)["helo"], "bar.example");
    assert_eq!(h.read(), ACCEPTED);
}

#[test]
fn the_client_may_name_itself_by_its_address() {
    let mut h = Harness::started(config());
    assert_eq!(h.say("EHLO [192.0.2.7]"), EHLO_REPLY);
    // Text after the name is let through and ignored.
    assert_eq!(
        h.say("HELO [IPv6:2001:db8::7] and some words"),
        "250 mx.example\r\n"
    );
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.say(".");
    let (_, message) = h.settle(accepted());
    assert_eq!(payload(&message)["helo"], "[IPv6:2001:db8::7]");
}

#[test]
fn ehlo_announces_the_size_limit() {
    let mut h = Harness::started(SmtpConfig {
        max_message_size: 1000,
        ..config()
    });
    assert_eq!(
        h.say("EHLO bar.example"),
        "250-mx.example\r\n\
         250-SIZE 1000\r\n\
         250-8BITMIME\r\n\
         250-PIPELINING\r\n\
         250 ENHANCEDSTATUSCODES\r\n"
    );
}

#[test]
fn starttls_and_auth_are_not_announced() {
    let mut h = Harness::started(config());
    let reply = h.say("EHLO bar.example").to_ascii_uppercase();
    assert!(!reply.contains("STARTTLS"));
    assert!(!reply.contains("AUTH"));
    assert_eq!(h.say("STARTTLS"), NOT_IMPLEMENTED);
    assert_eq!(h.say("AUTH PLAIN AGZvbwBiYXI="), NOT_IMPLEMENTED);
}

#[test]
fn a_name_that_cannot_stand_in_a_reply_is_replaced() {
    for name in [
        "",
        "two words",
        "bad\r\n250 name",
        "caf\u{e9}.example",
        "-x.example",
    ] {
        let mut h = Harness::new(SmtpConfig {
            hostname: name.to_string(),
            ..SmtpConfig::default()
        });
        h.drive();
        assert_eq!(
            h.read(),
            "220 localhost ESMTP Service ready\r\n",
            "{name:?}"
        );
    }
    let mut h = Harness::new(SmtpConfig {
        hostname: "[192.0.2.1]".to_string(),
        ..SmtpConfig::default()
    });
    h.drive();
    assert_eq!(h.read(), "220 [192.0.2.1] ESMTP Service ready\r\n");
    assert_eq!(h.say("HELO bar.example"), "250 [192.0.2.1]\r\n");
}

#[test]
fn several_messages_on_one_connection() {
    let mut h = Harness::greeted(config());
    for round in 0..3 {
        // Nothing is left of the message before: the next starts with MAIL.
        assert_eq!(h.say("RCPT TO:<x@foo.example>"), BAD_SEQUENCE);
        assert_eq!(h.say("DATA"), BAD_SEQUENCE);
        let to = format!("user{round}@foo.example");
        h.envelope("a@bar.example", &[&to]);
        assert_eq!(h.say(&format!("message {round}\r\n.")), "");
        let (content, message) = h.settle(accepted());
        assert_eq!(content, format!("message {round}\r\n"));
        assert_eq!(message.key, to);
        assert_eq!(payload(&message)["to"], serde_json::json!([to]));
        assert_eq!(h.read(), ACCEPTED);
    }
    assert_eq!(h.say("QUIT"), BYE);
    h.assert_ended();
}

#[test]
fn every_request_has_its_own_id() {
    let mut h = Harness::greeted(config());
    let mut requests = Vec::new();
    for _ in 0..3 {
        h.envelope("a@bar.example", &["b@foo.example"]);
        h.say(".");
        let (request, content) = h.stored();
        requests.push(request);
        let blob = blob_of(&content);
        h.deliver(request, Reply::BlobStored { blob });
        let message = h.command();
        requests.push(message.request);
        h.deliver(message.request, accepted());
        assert_eq!(h.read(), ACCEPTED);
    }
    let mut distinct = requests.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), requests.len(), "{requests:?}");
}

#[test]
fn the_null_reverse_path_is_an_empty_sender() {
    let mut h = Harness::in_data(config(), "", &["a@foo.example"]);
    h.say("bounce\r\n.");
    let (content, message) = h.settle(accepted());
    let blob = blob_of(&content);
    assert_eq!(payload(&message)["from"], "");
    let to = [Bytes::from_static(b"a@foo.example")];
    assert_eq!(message.idem, None);
    assert_eq!(message.idem_input, Some(smtp_input(&blob, b"", &to)));
}

#[test]
fn source_routes_are_dropped() {
    let mut h = Harness::in_data(
        config(),
        "@one.example,@two.example:Smith@bar.example",
        &["@three.example:Jones@Foo.example"],
    );
    h.say(".");
    let (_, message) = h.settle(accepted());
    let value = payload(&message);
    assert_eq!(value["from"], "Smith@bar.example");
    assert_eq!(value["to"], serde_json::json!(["Jones@Foo.example"]));
    assert_eq!(message.key, "jones@foo.example");
}

#[test]
fn postmaster_needs_no_domain() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["PostMaster"]);
    h.say(".");
    let (_, message) = h.settle(accepted());
    assert_eq!(payload(&message)["to"], serde_json::json!(["PostMaster"]));
    assert_eq!(message.key, "postmaster");
}

#[test]
fn the_envelope_is_passed_on_as_the_client_wrote_it() {
    let mut h = Harness::greeted(config());
    assert_eq!(
        h.say(r#"MAIL FROM:<"Joe \"Q\" \\ Smith"@Bar.Example>"#),
        SENDER_OK
    );
    assert_eq!(h.say("RCPT TO:<Jones@[IPv6:2001:DB8::1]>"), RECIPIENT_OK);
    assert_eq!(h.say("RCPT TO:<Mixed.Case@FOO.example>"), RECIPIENT_OK);
    assert_eq!(h.say("DATA"), GO_AHEAD);
    h.say(".");
    let (_, message) = h.settle(accepted());
    let value = payload(&message);
    // Letter case is kept, and what JSON cannot hold as it is is escaped.
    assert_eq!(value["from"], r#""Joe \"Q\" \\ Smith"@Bar.Example"#);
    assert_eq!(
        value["to"],
        serde_json::json!(["Jones@[IPv6:2001:DB8::1]", "Mixed.Case@FOO.example"])
    );
    assert_eq!(value["helo"], "client.example");
    // Only the routing key is in lower case.
    assert_eq!(message.key, "jones@[ipv6:2001:db8::1]");
}

#[test]
fn mail_parameters_are_checked() {
    let mut h = Harness::greeted(SmtpConfig {
        max_message_size: 1000,
        ..patient()
    });
    // A declared size over the limit is turned down before any data.
    assert_eq!(h.say("MAIL FROM:<a@bar.example> SIZE=1001"), TOO_BIG);
    assert_eq!(
        h.say("MAIL FROM:<a@bar.example> SIZE=99999999999999999999"),
        TOO_BIG
    );
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);

    assert_eq!(
        h.say("MAIL FROM:<a@bar.example> SIZE=1000 BODY=8BITMIME"),
        SENDER_OK
    );
    assert_eq!(h.say("RSET"), OK);
    assert_eq!(
        h.say("MAIL FROM:<a@bar.example> body=7bit size=0"),
        SENDER_OK
    );
    assert_eq!(h.say("RSET"), OK);

    for line in [
        "MAIL FROM:<a@bar.example> SIZE=",
        "MAIL FROM:<a@bar.example> SIZE",
        "MAIL FROM:<a@bar.example> SIZE=12x",
        "MAIL FROM:<a@bar.example> SIZE=-1",
        "MAIL FROM:<a@bar.example> SIZE=1 SIZE=2",
        "MAIL FROM:<a@bar.example> SIZE=123456789012345678901",
        "MAIL FROM:<a@bar.example> BODY=BINARYMIME",
        "MAIL FROM:<a@bar.example> BODY",
        "MAIL FROM:<a@bar.example> BODY=7BIT BODY=7BIT",
        "MAIL FROM:<a@bar.example>  SIZE=1",
        "MAIL FROM:<a@bar.example> ",
        "MAIL FROM:<a@bar.example>SIZE=1",
        "MAIL FROM:<a@bar.example> SIZE=1 ",
        "MAIL FROM:<a@bar.example> =1",
        "MAIL FROM:<a@bar.example> A=B=C",
    ] {
        assert_eq!(h.say(line), BAD_ARGUMENTS, "{line}");
    }
    for line in [
        "MAIL FROM:<a@bar.example> SMTPUTF8",
        "MAIL FROM:<a@bar.example> AUTH=<>",
        "MAIL FROM:<a@bar.example> RET=FULL ENVID=abc",
        "MAIL FROM:<a@bar.example> SIZE=10 X-UNKNOWN=1",
    ] {
        assert_eq!(h.say(line), UNKNOWN_PARAMETER, "{line}");
    }
    // None of those started a message.
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
}

#[test]
fn rcpt_takes_no_parameters() {
    let mut h = Harness::greeted(patient());
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(
        h.say("RCPT TO:<b@foo.example> NOTIFY=NEVER"),
        UNKNOWN_PARAMETER
    );
    assert_eq!(h.say("RCPT TO:<b@foo.example> ORCPT"), UNKNOWN_PARAMETER);
    assert_eq!(h.say("RCPT TO:<b@foo.example> "), BAD_ARGUMENTS);
    assert_eq!(h.say("RCPT TO:<b@foo.example>x"), BAD_ARGUMENTS);
    // None of those added a recipient.
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
}

#[test]
fn rset_drops_the_message_being_put_together() {
    let mut h = Harness::greeted(config());
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("RSET"), OK);
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
    // The name the client gave itself stays.
    h.envelope("c@bar.example", &["d@foo.example"]);
    h.say("x\r\n.");
    let (_, message) = h.settle(accepted());
    let value = payload(&message);
    assert_eq!(value["from"], "c@bar.example");
    assert_eq!(value["to"], serde_json::json!(["d@foo.example"]));
    assert_eq!(value["helo"], "client.example");
}

#[test]
fn a_second_hello_drops_the_message_being_put_together() {
    let mut h = Harness::greeted(config());
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("EHLO other.example"), EHLO_REPLY);
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
    assert_eq!(h.say("MAIL FROM:<c@bar.example>"), SENDER_OK);
    assert_eq!(h.say("HELO third.example"), "250 mx.example\r\n");
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
    h.envelope("e@bar.example", &["f@foo.example"]);
    h.say(".");
    let (_, message) = h.settle(accepted());
    let value = payload(&message);
    assert_eq!(value["from"], "e@bar.example");
    assert_eq!(value["helo"], "third.example");
}

#[test]
fn some_commands_need_no_hello() {
    let mut h = Harness::started(config());
    assert_eq!(h.say("NOOP"), OK);
    assert_eq!(h.say("NOOP with some words"), OK);
    assert_eq!(h.say("RSET"), OK);
    assert_eq!(h.say("VRFY jones"), CANNOT_VERIFY);
    assert_eq!(h.say("QUIT"), BYE);
    h.assert_ended();
}

#[test]
fn commands_are_known_in_any_letter_case() {
    let mut h = Harness::started(config());
    assert_eq!(h.say("ehlo bar.example"), EHLO_REPLY);
    assert_eq!(h.say("mail from:<a@bar.example> Size=10"), SENDER_OK);
    assert_eq!(h.say("Rcpt To:<b@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("data"), GO_AHEAD);
    h.say(".");
    h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    assert_eq!(h.say("noop"), OK);
    assert_eq!(h.say("vrfy x"), CANNOT_VERIFY);
    assert_eq!(h.say("rset"), OK);
    assert_eq!(h.say("helo bar.example"), "250 mx.example\r\n");
    assert_eq!(h.say("quit"), BYE);
    h.assert_ended();
}

// ---------------------------------------------------------------------
// Pipelining
// ---------------------------------------------------------------------

#[test]
fn commands_in_one_read_are_answered_in_order() {
    let mut h = Harness::started(config());
    h.write(
        b"EHLO bar.example\r\n\
          MAIL FROM:<a@bar.example>\r\n\
          RCPT TO:<b@foo.example>\r\n\
          RCPT TO:<>\r\n\
          RCPT TO:<c@foo.example>\r\n\
          NOOP\r\n\
          DATA\r\n",
    );
    let expected =
        format!("{EHLO_REPLY}{SENDER_OK}{RECIPIENT_OK}{BAD_RECIPIENT}{RECIPIENT_OK}{OK}{GO_AHEAD}");
    assert_eq!(h.read(), expected);
}

#[test]
fn a_whole_session_in_one_read() {
    let mut h = Harness::new(config());
    h.write(
        b"EHLO bar.example\r\n\
          MAIL FROM:<a@bar.example>\r\n\
          RCPT TO:<b@foo.example>\r\n\
          DATA\r\n\
          first\r\n\
          .\r\n\
          MAIL FROM:<c@bar.example>\r\n\
          RCPT TO:<d@foo.example>\r\n\
          DATA\r\n\
          second\r\n\
          .\r\n\
          QUIT\r\n",
    );
    // Up to the end of the first message, and no further.
    let head = format!("{GREETING}{EHLO_REPLY}{SENDER_OK}{RECIPIENT_OK}{GO_AHEAD}");
    assert_eq!(h.read(), head);
    let (content, message) = h.settle(accepted());
    assert_eq!(content, "first\r\n");
    assert_eq!(payload(&message)["from"], "a@bar.example");

    // Its reply, then the replies to the commands of the second message.
    let middle = format!("{ACCEPTED}{SENDER_OK}{RECIPIENT_OK}{GO_AHEAD}");
    assert_eq!(h.read(), middle);
    let (content, message) = h.settle(rejected("no"));
    assert_eq!(content, "second\r\n");
    assert_eq!(payload(&message)["from"], "c@bar.example");
    assert_eq!(h.read(), format!("550 5.7.1 no\r\n{BYE}"));
    h.assert_ended();
}

#[test]
fn nothing_is_read_while_the_gateway_has_a_message() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.write(b"x\r\n.\r\nNOOP\r\n");
    assert_eq!(h.read(), "");

    // What the client sends now stays in the connection, which fills up.
    h.client.set_window(16);
    let more = b"NOOP\r\nNOOP\r\nRSET\r\n";
    assert_eq!(h.client.write(StreamId::SINGLE, more), Ok(16));
    h.drive();
    assert_eq!(h.client.write(StreamId::SINGLE, &more[16..]), Ok(0));
    assert_eq!(h.read(), "");

    // The same while the command is being decided.
    h.store();
    h.drive();
    assert_eq!(h.client.write(StreamId::SINGLE, &more[16..]), Ok(0));
    assert_eq!(h.read(), "");

    // The reply to the message comes first, then those to what waited.
    h.client.set_window(64 * 1024);
    let message = h.command();
    h.deliver(message.request, accepted());
    assert_eq!(h.read(), format!("{ACCEPTED}{OK}{OK}{OK}"));
    h.write(&more[16..]);
    assert_eq!(h.read(), OK);
}

#[test]
fn nothing_after_quit_is_read() {
    let mut h = Harness::greeted(config());
    h.write(b"QUIT\r\nNOOP\r\nMAIL FROM:<a@bar.example>\r\n");
    assert_eq!(h.read(), BYE);
    h.assert_ended();
}

#[test]
fn commands_are_not_read_while_a_reply_waits_to_be_written() {
    let mut h = Harness::greeted(config());
    h.client.set_window(32);
    // Three replies of 14 bytes: two fit and the third waits.
    h.write(b"NOOP\r\nNOOP\r\nNOOP\r\n");
    // The next commands stay in the connection, which fills up.
    let more = b"NOOP\r\n".repeat(8);
    assert_eq!(h.client.write(StreamId::SINGLE, &more), Ok(32));
    h.drive();
    assert_eq!(h.client.write(StreamId::SINGLE, &more[32..]), Ok(0));
    // Once the client reads, everything is answered, in order.
    let output = h.exchange(&more[32..]);
    assert_eq!(output, OK.repeat(3 + 8));
}

#[test]
fn a_session_through_a_connection_with_little_room() {
    let session: &[u8] = b"EHLO bar.example\r\n\
        MAIL FROM:<a@bar.example>\r\n\
        RCPT TO:<b@foo.example>\r\n\
        DATA\r\n\
        one\r\n\
        ..two\r\n\
        .\r\n\
        VRFY x\r\n\
        FOO\r\n\
        QUIT\r\n";
    let expected = format!(
        "{GREETING}{EHLO_REPLY}{SENDER_OK}{RECIPIENT_OK}{GO_AHEAD}{ACCEPTED}{CANNOT_VERIFY}\
         {UNRECOGNIZED}{BYE}"
    );
    for window in [1, 2, 3, 7, 16, 100] {
        let mut h = Harness::new(config());
        h.client.set_window(window);
        assert_eq!(h.exchange(session), expected, "a window of {window}");
        assert_eq!(h.gateway.stored.len(), 0);
        h.assert_ended();
    }
}

// ---------------------------------------------------------------------
// Mail data
// ---------------------------------------------------------------------

#[test]
fn a_line_that_is_a_single_dot_ends_the_data() {
    assert_eq!(content_of(b"one\r\ntwo\r\n.\r\n"), "one\r\ntwo\r\n");
    // With nothing before it, the message is empty.
    assert_eq!(content_of(b".\r\n"), "");
    // A dot at the end of a line is not on a line of its own.
    assert_eq!(content_of(b"one.\r\n.\r\n"), "one.\r\n");
    // Nor is a dot with something after it: it is taken off, as any dot
    // that starts a line.
    assert_eq!(content_of(b"one\r\n. \r\n.\r\n"), "one\r\n \r\n");
    // Empty lines are content.
    assert_eq!(content_of(b"\r\n\r\n.\r\n"), "\r\n\r\n");
}

#[test]
fn a_dot_that_starts_a_line_is_taken_off() {
    assert_eq!(content_of(b"..\r\n.\r\n"), ".\r\n");
    assert_eq!(
        content_of(b"..two dots\r\n...three\r\n.one\r\n.\r\n"),
        ".two dots\r\n..three\r\none\r\n"
    );
    assert_eq!(content_of(b"a..b\r\n. .\r\n.\r\n"), "a..b\r\n .\r\n");
    assert_eq!(content_of(b"..\r\n..\r\n.\r\n"), ".\r\n.\r\n");
}

#[test]
fn the_end_of_the_data_may_be_split_across_reads() {
    let data = b"one\r\n..two\r\n.\r\n";
    for first in 0..=data.len() {
        for second in first..=data.len() {
            let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
            h.write(&data[..first]);
            h.write(&data[first..second]);
            h.write(&data[second..]);
            let (_, content) = h.stored();
            assert_eq!(content, "one\r\n.two\r\n", "split at {first} and {second}");
        }
    }
    // And nothing is stored before the last byte of it has arrived.
    for cut in 0..data.len() {
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        h.write(&data[..cut]);
        assert!(h.gateway.stored.is_empty(), "cut at {cut}");
        assert_eq!(h.read(), "", "cut at {cut}");
    }
}

#[test]
fn only_crlf_ends_a_line_of_data() {
    for data in [
        // RFC 5321 section 2.3.8: a CR or an LF on its own does not end a
        // line, so `LF . LF` does not end the data.
        &b"one\n.\ntwo\r\n.\r\n"[..],
        b"one\r.\rtwo\r\n.\r\n",
        // Nor does `LF . CR LF`: the dot does not start a line.
        b"one\n.\r\ntwo\r\n.\r\n",
        // Nor `CR LF . LF`: the line goes on after the dot.
        b"one\r\n.\ntwo\r\n.\r\n",
        b"one\r\n.\rtwo\r\n.\r\n",
        b"\n.\n\r\n.\r\n",
        b"one\r\r\n.\r\n",
    ] {
        // The data is read to its real end, and the message is turned down
        // there for the CR or LF on its own.
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        let (content, end) = data.split_at(data.len() - 3);
        h.write(content);
        assert_eq!(h.read(), "", "{data:?}");
        h.write(end);
        assert_eq!(h.read(), BARE_LINE_ENDING, "{data:?}");
        assert!(h.gateway.stored.is_empty(), "{data:?}");
    }
}

#[test]
fn mail_data_is_content_whatever_it_looks_like() {
    let data = b"QUIT\r\nRSET\r\nMAIL FROM:<x@y.example>\r\n\x00\xff caf\xc3\xa9\r\n";
    let mut wire = data.to_vec();
    wire.extend_from_slice(b".\r\n");
    assert_eq!(&content_of(&wire)[..], &data[..]);

    // With no limit on lines, a line may be as long as the message.
    let mut h = Harness::in_data(
        SmtpConfig {
            max_data_line: usize::MAX,
            ..config()
        },
        "a@bar.example",
        &["b@foo.example"],
    );
    let mut long = vec![b'x'; 100_000];
    long.extend_from_slice(b"\r\n");
    h.write(&long);
    h.write(b".\r\n");
    assert_eq!(h.read(), "");
    let (content, _) = h.settle(accepted());
    assert_eq!(&content[..], &long[..]);
    assert_eq!(h.read(), ACCEPTED);
}

// ---------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------

#[test]
fn unknown_commands_are_answered_500() {
    let mut h = Harness::greeted(patient());
    for line in [
        "FOO",
        "",
        " ",
        " NOOP",
        "NOOP.",
        "BDAT 5 LAST",
        "HELLO bar.example",
        "MAILFROM:<a@bar.example>",
        "X-CUSTOM value",
        "GET / HTTP/1.1",
    ] {
        assert_eq!(h.say(line), UNRECOGNIZED, "{line:?}");
    }
    assert_eq!(h.say("NOOP"), OK);
}

#[test]
fn bytes_that_are_not_printable_ascii_are_answered_500() {
    let mut h = Harness::greeted(patient());
    for line in [
        &b"NOOP\tx"[..],
        b"NOOP \x00",
        b"\x7f",
        b"QUIT\x1b",
        b"EHLO caf\xc3\xa9.example",
        b"MAIL FROM:<a@b\xfccher.example>",
        b"\xff\xfe\xfd",
    ] {
        h.write(line);
        h.write(b"\r\n");
        assert_eq!(h.read(), BAD_CHARACTER, "{line:?}");
    }
    assert_eq!(h.say("NOOP"), OK);
}

#[test]
fn only_crlf_ends_a_command_line() {
    let mut h = Harness::greeted(patient());
    // Two commands that end with LF alone are one line that has not ended.
    h.write(b"NOOP\nNOOP\n");
    assert_eq!(h.read(), "");
    // When it does end, it is a line with bytes in it that cannot be there.
    h.write(b"\r\n");
    assert_eq!(h.read(), BAD_CHARACTER);
    h.write(b"NOOP\rNOOP\r\n");
    assert_eq!(h.read(), BAD_CHARACTER);
    h.write(b"NOOP\r\r\n");
    assert_eq!(h.read(), BAD_CHARACTER);
    h.write(b"NOOP\n\r\n");
    assert_eq!(h.read(), BAD_CHARACTER);
    assert_eq!(h.say("NOOP"), OK);
}

#[test]
fn a_command_line_that_is_too_long_is_answered_500() {
    let mut h = Harness::greeted(patient());
    // 512 bytes, and 43 more for the SIZE and BODY parameters of MAIL.
    let longest = 512 + 43;
    let fits = format!("NOOP {}", "x".repeat(longest - 7));
    assert_eq!(fits.len() + 2, longest);
    assert_eq!(h.say(&fits), OK);
    let too_long = format!("NOOP {}", "x".repeat(longest - 6));
    assert_eq!(h.say(&too_long), LINE_TOO_LONG);

    // Whatever its length, it is one line and gets one reply, at its end.
    h.write(&vec![b'x'; 100_000]);
    assert_eq!(h.read(), "");
    h.write(b"\r\n");
    assert_eq!(h.read(), LINE_TOO_LONG);
    assert_eq!(h.say("NOOP"), OK);
}

#[test]
fn the_longest_command_line_can_be_set() {
    let mut h = Harness::greeted(SmtpConfig {
        max_command_line: 20,
        ..patient()
    });
    let longest = 20 + 43;
    assert_eq!(h.say(&format!("NOOP {}", "x".repeat(longest - 7))), OK);
    assert_eq!(
        h.say(&format!("NOOP {}", "x".repeat(longest - 6))),
        LINE_TOO_LONG
    );
}

#[test]
fn malformed_arguments_are_answered_501() {
    let mut h = Harness::started(patient());
    for line in [
        "EHLO",
        "EHLO ",
        "HELO",
        "EHLO not_a_name",
        "EHLO -bar.example",
        "HELO bar..example",
        "EHLO [192.0.2]",
        "EHLO  bar.example",
    ] {
        assert_eq!(h.say(line), BAD_ARGUMENTS, "{line:?}");
    }
    assert_eq!(h.say("EHLO bar.example"), EHLO_REPLY);
    for line in [
        "MAIL",
        "MAIL ",
        "MAIL FROM",
        "MAIL FROM <a@bar.example>",
        "MAIL  FROM:<a@bar.example>",
        "MAIL TO:<a@bar.example>",
        "RCPT",
        "RCPT TO",
        "RCPT FROM:<a@bar.example>",
        "DATA now",
        "DATA ",
        "RSET all",
        "RSET ",
        "QUIT now",
        "QUIT ",
        "VRFY",
        "VRFY ",
    ] {
        assert_eq!(h.say(line), BAD_ARGUMENTS, "{line:?}");
    }
    for line in [
        "MAIL FROM:",
        "MAIL FROM: <a@bar.example>",
        "MAIL FROM:a@bar.example",
        "MAIL FROM:<a@bar.example",
        "MAIL FROM:<a@>",
        "MAIL FROM:<@bar.example>",
        "MAIL FROM:<a b@bar.example>",
        "MAIL FROM:<a@bar..example>",
        "MAIL FROM:<a@bar.example.>",
        "MAIL FROM:<.a@bar.example>",
        "MAIL FROM:<a.@bar.example>",
        "MAIL FROM:<a@[192.0.2]>",
        "MAIL FROM:<Postmaster>",
        "MAIL FROM:<<a@bar.example>>",
    ] {
        assert_eq!(h.say(line), BAD_SENDER, "{line:?}");
    }
    for line in [
        "RCPT TO:",
        "RCPT TO:<>",
        "RCPT TO: <b@foo.example>",
        "RCPT TO:b@foo.example",
        "RCPT TO:<b@foo.example",
        "RCPT TO:<b>",
        "RCPT TO:<@foo.example>",
        "RCPT TO:<b@foo.example,c@foo.example>",
    ] {
        assert_eq!(h.say(line), BAD_RECIPIENT, "{line:?}");
    }
    // None of it did anything.
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
    assert_eq!(h.say("NOOP"), OK);
}

#[test]
fn commands_that_are_not_offered_are_answered_502() {
    let mut h = Harness::greeted(patient());
    for line in [
        "STARTTLS",
        "starttls",
        "AUTH PLAIN AGZvbwBiYXI=",
        "AUTH",
        "EXPN staff",
        "HELP",
        "HELP MAIL",
        "TURN",
        "SEND FROM:<a@bar.example>",
        "SOML FROM:<a@bar.example>",
        "SAML FROM:<a@bar.example>",
    ] {
        assert_eq!(h.say(line), NOT_IMPLEMENTED, "{line:?}");
    }
}

#[test]
fn commands_out_of_order_are_answered_503() {
    let mut h = Harness::started(patient());
    // Nothing of a message before HELO or EHLO.
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), BAD_SEQUENCE);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
    assert_eq!(h.say("EHLO bar.example"), EHLO_REPLY);
    // No recipient and no data before MAIL.
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    // One MAIL to a message, and no data before a recipient.
    assert_eq!(h.say("MAIL FROM:<c@bar.example>"), BAD_SEQUENCE);
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("MAIL FROM:<c@bar.example>"), BAD_SEQUENCE);
    // None of that disturbed the message.
    assert_eq!(h.say("DATA"), GO_AHEAD);
    h.say("x\r\n.");
    let (_, message) = h.settle(accepted());
    let value = payload(&message);
    assert_eq!(value["from"], "a@bar.example");
    assert_eq!(value["to"], serde_json::json!(["b@foo.example"]));
}

#[test]
fn recipients_over_the_limit_are_answered_452() {
    let mut h = Harness::greeted(SmtpConfig {
        max_recipients: 2,
        max_errors: 1,
        ..config()
    });
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<one@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("RCPT TO:<two@foo.example>"), RECIPIENT_OK);
    // However often: this is not a mistake of the client's.
    for _ in 0..20 {
        assert_eq!(h.say("RCPT TO:<three@foo.example>"), TOO_MANY_RECIPIENTS);
    }
    // The recipients before it stay.
    assert_eq!(h.say("DATA"), GO_AHEAD);
    h.say(".");
    let (_, message) = h.settle(accepted());
    assert_eq!(
        payload(&message)["to"],
        serde_json::json!(["one@foo.example", "two@foo.example"])
    );
}

#[test]
fn a_hundred_recipients_by_default() {
    let mut h = Harness::greeted(config());
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    for i in 0..100 {
        assert_eq!(
            h.say(&format!("RCPT TO:<user{i}@foo.example>")),
            RECIPIENT_OK
        );
    }
    assert_eq!(h.say("RCPT TO:<last@foo.example>"), TOO_MANY_RECIPIENTS);
    assert_eq!(h.say("DATA"), GO_AHEAD);
    h.say(".");
    let (_, message) = h.settle(accepted());
    let value = payload(&message);
    let to = value["to"].as_array().unwrap();
    assert_eq!(to.len(), 100);
    assert_eq!(to[99], "user99@foo.example");
    assert_eq!(message.key, "user0@foo.example");
}

#[test]
fn a_limit_of_no_recipients_is_taken_as_one() {
    let mut h = Harness::greeted(SmtpConfig {
        max_recipients: 0,
        max_message_size: 0,
        ..config()
    });
    assert_eq!(h.say("MAIL FROM:<a@bar.example> SIZE=1"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<one@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("RCPT TO:<two@foo.example>"), TOO_MANY_RECIPIENTS);
    assert_eq!(h.say("DATA"), GO_AHEAD);
    assert_eq!(h.say("."), "");
    h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
}

#[test]
fn too_many_errors_end_the_connection() {
    let mut h = Harness::greeted(SmtpConfig {
        max_errors: 3,
        ..config()
    });
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    assert_eq!(h.say("DATA"), BAD_SEQUENCE);
    assert_eq!(h.say("NOOP"), OK);
    assert_eq!(h.say("STARTTLS"), NOT_IMPLEMENTED);
    assert_eq!(h.say("NOOP"), OK);
    // One more than allowed.
    assert_eq!(h.say("FOO"), TOO_MANY_ERRORS);
    h.assert_ended();
}

#[test]
fn every_kind_of_mistake_counts() {
    let long = "x".repeat(600);
    for line in [
        "FOO",
        "NOOP\u{1}",
        long.as_str(),
        "DATA now",
        "MAIL FROM:<a@>",
        "RCPT TO:<>",
        "AUTH LOGIN",
        "DATA",
        "MAIL FROM:<a@bar.example> FOO=1",
    ] {
        let mut h = Harness::greeted(SmtpConfig {
            max_errors: 1,
            ..config()
        });
        let first = h.say(line);
        assert!(first.starts_with('5'), "{line:?}: {first:?}");
        assert_eq!(reply_codes(&first).len(), 1, "{line:?}");
        assert_eq!(h.say(line), TOO_MANY_ERRORS, "{line:?}");
        h.assert_ended();
    }
}

#[test]
fn with_no_mistakes_allowed_the_first_ends_the_connection() {
    let mut h = Harness::greeted(SmtpConfig {
        max_errors: 0,
        ..config()
    });
    assert_eq!(h.say("NOOP"), OK);
    assert_eq!(h.say("FOO"), TOO_MANY_ERRORS);
    h.assert_ended();
}

#[test]
fn an_accepted_message_leaves_the_count_of_errors_as_it_is() {
    let mut h = Harness::greeted(SmtpConfig {
        max_errors: 2,
        ..config()
    });
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.say(".");
    h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    // The two before the message still count: this is one too many.
    assert_eq!(h.say("FOO"), TOO_MANY_ERRORS);
    h.assert_ended();

    // A message that is turned down is an error itself: here the third,
    // so the client is told what became of it and then that it is over.
    let mut h = Harness::greeted(SmtpConfig {
        max_errors: 2,
        ..config()
    });
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.say(".");
    h.settle(rejected("no"));
    assert_eq!(h.read(), format!("550 5.7.1 no\r\n{TOO_MANY_ERRORS}"));
    h.assert_ended();
}

#[test]
fn what_is_turned_down_before_any_content_without_being_a_mistake_does_not_count() {
    let mut h = Harness::greeted(SmtpConfig {
        max_errors: 1,
        max_message_size: 10,
        max_recipients: 1,
        ..config()
    });
    for _ in 0..5 {
        assert_eq!(h.say("MAIL FROM:<a@bar.example> SIZE=11"), TOO_BIG);
        assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
        assert_eq!(h.say("RCPT TO:<c@foo.example>"), TOO_MANY_RECIPIENTS);
        assert_eq!(h.say("RSET"), OK);
    }
    assert_eq!(h.say("FOO"), UNRECOGNIZED);
    assert_eq!(h.say("FOO"), TOO_MANY_ERRORS);
    h.assert_ended();
}

#[test]
fn a_message_turned_down_at_its_end_counts_whatever_the_reason() {
    let mut h = Harness::greeted(SmtpConfig {
        max_errors: 3,
        max_message_size: 10,
        ..config()
    });
    h.envelope("a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("more than ten bytes\r\n."), TOO_BIG);
    h.envelope("a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("."), "");
    h.settle(rejected("not today"));
    assert_eq!(h.read(), "550 5.7.1 not today\r\n");
    h.envelope("a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("."), "");
    h.settle(refused(RefusalCode::Overloaded));
    assert!(h.read().starts_with("452 4.3.1 "));
    // Those were three. A fourth is one too many, whatever it is.
    assert_eq!(h.say("FOO"), TOO_MANY_ERRORS);
    h.assert_ended();
}

// ---------------------------------------------------------------------
// The size limit
// ---------------------------------------------------------------------

#[test]
fn the_content_that_has_arrived_is_charged_and_answered_452_past_the_budget() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.gateway.budget = Budget::new(1000);
    let line = format!("{}\r\n", "x".repeat(398));
    h.write(line.as_bytes());
    // What has arrived of the message is held until its end, and charged.
    assert!(h.gateway.budget.used() >= 400);
    h.write(line.as_bytes());
    assert!(h.gateway.budget.used() >= 800);
    // A third line does not fit. The content is let go, and the client is
    // told at the end of the data, when it listens.
    h.write(line.as_bytes());
    assert!(h.gateway.budget.used() < 400);
    assert_eq!(h.read(), "");
    h.write(b".\r\n");
    assert_eq!(h.read(), NO_ROOM);
    assert!(h.gateway.stored.is_empty());
    assert_eq!(h.gateway.budget.used(), 0);

    // The session goes on, and the next message that fits is taken.
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.write(line.as_bytes());
    h.write(b".\r\n");
    assert_eq!(h.read(), "");
    let (content, _) = h.settle(accepted());
    assert_eq!(content.len(), 400);
    assert_eq!(h.read(), ACCEPTED);
    assert_eq!(h.gateway.budget.used(), 0);
}

#[test]
fn the_content_is_no_longer_charged_to_the_connection_once_the_gateway_has_it_to_store() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.gateway.budget = Budget::new(1 << 20);
    let before = h.gateway.budget.used();
    let line = format!("{}\r\n", "x".repeat(510));
    for _ in 0..8 {
        h.write(line.as_bytes());
    }
    assert!(h.gateway.budget.used() >= before + 4096);
    h.write(b".\r\n");
    // The gateway has the content and has not yet said that it is stored.
    // From here it is the blob workers' queue that has to bound it.
    assert_eq!(h.gateway.stored.len(), 1);
    assert_eq!(h.read(), "");
    assert_eq!(h.gateway.budget.used(), before);
    h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    assert_eq!(h.gateway.budget.used(), before);
}

#[test]
fn a_message_over_the_limit_is_answered_552() {
    let mut h = Harness::in_data(
        SmtpConfig {
            max_message_size: 100,
            ..config()
        },
        "a@bar.example",
        &["b@foo.example"],
    );
    let line = format!("{}\r\n", "x".repeat(48));
    h.write(line.as_bytes());
    h.write(line.as_bytes());
    // That is the limit. With one more line the message is over it, and
    // nothing is said until its end has been read.
    h.write(b"y\r\n");
    assert_eq!(h.read(), "");
    h.write(line.as_bytes());
    assert_eq!(h.read(), "");
    h.write(b".\r\n");
    assert_eq!(h.read(), TOO_BIG);
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());

    // The message is gone. The next one starts with MAIL.
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.write(line.as_bytes());
    h.write(line.as_bytes());
    h.write(b".\r\n");
    let (content, _) = h.settle(accepted());
    assert_eq!(content.len(), 100);
    assert_eq!(h.read(), ACCEPTED);
}

#[test]
fn the_limit_counts_the_content_and_not_the_stuffing() {
    let limited = || {
        Harness::in_data(
            SmtpConfig {
                max_message_size: 10,
                ..config()
            },
            "a@bar.example",
            &["b@foo.example"],
        )
    };
    // Ten bytes of content in eleven on the wire, not counting the end.
    let mut h = limited();
    h.write(b"..3456789\r\n.\r\n");
    let (content, _) = h.settle(accepted());
    assert_eq!(content, ".3456789\r\n");
    assert_eq!(h.read(), ACCEPTED);

    let mut h = limited();
    h.write(b"..34567890\r\n.\r\n");
    assert_eq!(h.read(), TOO_BIG);
    assert!(h.gateway.stored.is_empty());
}

#[test]
fn a_message_far_over_the_limit_is_read_to_its_end() {
    // With a margin that no message passes.
    let mut h = Harness::in_data(
        SmtpConfig {
            max_message_size: 1000,
            oversize_margin: usize::MAX,
            ..config()
        },
        "a@bar.example",
        &["b@foo.example"],
    );
    let mut data = Vec::new();
    while data.len() < 2 * 1024 * 1024 {
        data.extend_from_slice(b"NOOP\r\n..QUIT\r\nfiller filler filler filler filler\r\n");
    }
    h.write(&data);
    assert_eq!(h.read(), "");
    h.write(b".\r\nNOOP\r\n");
    // One reply for the message, and what follows it is a command again.
    assert_eq!(h.read(), format!("{TOO_BIG}{OK}"));
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn sixteen_mebibytes_by_default() {
    let limit = 16 * 1024 * 1024;
    let line = format!("{}\r\n", "x".repeat(510));
    let exactly = line.repeat(limit / 512);
    assert_eq!(exactly.len(), limit);

    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.write(exactly.as_bytes());
    h.write(b".\r\n");
    let (_, content) = h.stored();
    assert_eq!(content.len(), limit);
    drop(content);

    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.write(exactly.as_bytes());
    h.write(b"\r\n.\r\n");
    assert_eq!(h.read(), TOO_BIG);
    assert!(h.gateway.stored.is_empty());
}

// ---------------------------------------------------------------------
// What the gateway's answers become
// ---------------------------------------------------------------------

#[test]
fn an_accepted_message_is_answered_250_with_its_position() {
    let (mut h, request) = deciding();
    let reply = Reply::Accepted {
        position: Position {
            partition: 7,
            lsn: Lsn(123_456),
        },
        body: Bytes::from_static(b"not shown\r\n"),
    };
    h.deliver(request, reply);
    assert_eq!(h.read(), "250 2.0.0 OK 7:123456\r\n");
    // The connection goes on.
    assert_eq!(h.say("NOOP"), OK);
}

#[test]
fn a_rejected_message_is_answered_550_with_the_reason() {
    let cases: [(&[u8], &str); 6] = [
        (b"mailbox full", "550 5.7.1 mailbox full\r\n"),
        (b"", "550 5.7.1 Message rejected\r\n"),
        (b"no\r\n250 2.0.0 OK", "550 5.7.1 no  250 2.0.0 OK\r\n"),
        (b"tab\there\x00\x7f", "550 5.7.1 tab here??\r\n"),
        ("d\u{e9}sol\u{e9}".as_bytes(), "550 5.7.1 d?sol?\r\n"),
        (b"{\"type\":\"spam\"}", "550 5.7.1 {\"type\":\"spam\"}\r\n"),
    ];
    for (body, reply) in cases {
        let (mut h, request) = deciding();
        let body = Bytes::copy_from_slice(body);
        h.deliver(request, Reply::Rejected { body });
        assert_eq!(h.read(), reply);
        // The message is over and the connection goes on.
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
        assert_eq!(h.say("NOOP"), OK);
    }

    // A long reason is cut to what fits in one reply line.
    let (mut h, request) = deciding();
    h.deliver(request, rejected(&"reason".repeat(1000)));
    let reply = h.read();
    assert_eq!(reply.len(), 512);
    assert_eq!(reply_lines(&reply).len(), 1);
    assert!(reply.starts_with("550 5.7.1 reasonreason"));
}

#[test]
fn a_refused_command_gets_the_reply_that_fits_the_refusal() {
    for (code, head) in REFUSALS {
        let (mut h, request) = deciding();
        h.deliver(request, refused(code));
        let reply = h.read();
        assert!(reply.starts_with(head), "{code:?}: {reply:?}");
        assert!(reply.ends_with(": said the gateway\r\n"), "{reply:?}");
        assert_eq!(reply_lines(&reply).len(), 1);
        // 4yz for what may pass, 5yz for what will not, in both codes.
        assert_eq!(reply.as_bytes()[0], reply.as_bytes()[4]);
        // The message is over and the connection goes on.
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
        assert_eq!(h.say("NOOP"), OK);
        assert!(!h.carrier.is_done());
    }
}

#[test]
fn a_command_refused_at_once_gets_the_same_reply() {
    for (code, head) in REFUSALS {
        let mut h = storing();
        let (request, content) = h.stored();
        h.gateway.refuse.push_back(refusal(code));
        let blob = blob_of(&content);
        h.deliver(request, Reply::BlobStored { blob });
        let reply = h.read();
        assert!(reply.starts_with(head), "{code:?}: {reply:?}");
        assert!(reply.ends_with(": said the gateway\r\n"), "{reply:?}");
        assert!(h.gateway.messages.is_empty());
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
        assert_eq!(h.say("NOOP"), OK);
    }
}

#[test]
fn content_that_is_refused_gets_the_same_reply() {
    for (code, head) in REFUSALS {
        let mut h = storing();
        let (request, _) = h.stored();
        h.deliver(request, refused(code));
        let reply = h.read();
        assert!(reply.starts_with(head), "{code:?}: {reply:?}");
        assert!(reply.ends_with(": said the gateway\r\n"), "{reply:?}");
        // No command is submitted for a message that was not stored.
        assert!(h.gateway.messages.is_empty());
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
        assert_eq!(h.say("NOOP"), OK);
    }
}

#[test]
fn content_refused_at_once_gets_the_same_reply() {
    for (code, head) in REFUSALS {
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        h.gateway.refuse.push_back(refusal(code));
        let reply = h.say("hello\r\n.");
        assert!(reply.starts_with(head), "{code:?}: {reply:?}");
        assert!(reply.ends_with(": said the gateway\r\n"), "{reply:?}");
        assert!(h.gateway.stored.is_empty());
        assert!(h.gateway.messages.is_empty());
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
        assert_eq!(h.say("NOOP"), OK);
    }
}

#[test]
fn a_refusal_without_details_is_a_plain_reply() {
    let (mut h, request) = deciding();
    let refusal = zr_core::Refusal::overloaded(250);
    assert!(refusal.detail.is_empty());
    h.deliver(request, Reply::Refused(refusal));
    assert_eq!(h.read(), "452 4.3.1 System overloaded, try again later\r\n");
}

#[test]
fn the_details_of_a_refusal_cannot_break_the_reply() {
    let (mut h, request) = deciding();
    let detail = "line one\r\n250 2.0.0 OK\r\n".repeat(100);
    let refusal = zr_core::Refusal::new(RefusalCode::Internal, detail);
    h.deliver(request, Reply::Refused(refusal));
    let reply = h.read();
    assert_eq!(reply_lines(&reply).len(), 1);
    assert!(reply.len() > 500 && reply.len() <= 512, "{}", reply.len());
    assert!(reply.starts_with("451 4.3.2 Local error in processing: line one  250 2.0.0 OK"));
}

#[test]
fn an_answer_that_fits_nothing_is_answered_451() {
    // To the request to store the content.
    let mut replies = stray_replies();
    replies.push(accepted());
    replies.push(rejected("no"));
    for reply in replies {
        let mut h = storing();
        let (request, _) = h.stored();
        h.deliver(request, reply.clone());
        assert_eq!(h.read(), LOCAL_ERROR, "{reply:?}");
        assert!(h.gateway.messages.is_empty());
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
        assert_eq!(h.say("NOOP"), OK);
    }
    // To the command.
    let mut replies = stray_replies();
    replies.push(Reply::BlobStored {
        blob: blob_of(b"hello\r\n"),
    });
    for reply in replies {
        let (mut h, request) = deciding();
        h.deliver(request, reply.clone());
        assert_eq!(h.read(), LOCAL_ERROR, "{reply:?}");
        assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE);
        assert_eq!(h.say("NOOP"), OK);
    }
}

#[test]
fn replies_that_were_not_asked_for_are_ignored() {
    let position = Position {
        partition: 0,
        lsn: Lsn(0),
    };
    let mut h = Harness::greeted(config());
    // Nothing is awaited.
    h.deliver(0, accepted());
    h.deliver(1, accepted());
    h.deliver(1, refused(RefusalCode::Internal));
    assert_eq!(h.read(), "");

    h.envelope("a@bar.example", &["b@foo.example"]);
    h.say("hello\r\n.");
    let (request, content) = h.stored();
    let blob = blob_of(&content);
    // Another request, and replies that end nothing.
    h.deliver(request + 1, Reply::BlobStored { blob });
    h.deliver(
        request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position),
        },
    );
    let push = Reply::Push {
        topic: Bytes::from_static(b"t"),
        place: zr_core::Place::whole(position),
        body: Bytes::new(),
    };
    h.deliver(request, push);
    assert!(h.gateway.messages.is_empty());
    assert_eq!(h.read(), "");

    h.deliver(request, Reply::BlobStored { blob });
    // That request is over: a second answer to it changes nothing.
    h.deliver(request, Reply::BlobStored { blob });
    h.deliver(request, refused(RefusalCode::Internal));
    let message = h.command();
    assert_ne!(message.request, request);
    assert_eq!(h.read(), "");

    h.deliver(message.request, accepted());
    assert_eq!(h.read(), ACCEPTED);
    h.deliver(message.request, rejected("too late"));
    h.deliver(message.request, accepted());
    assert_eq!(h.read(), "");
    assert_eq!(h.say("NOOP"), OK);
}

#[test]
fn a_message_sent_again_has_the_same_idempotency_key() {
    let to = ["b@foo.example", "c@foo.example"];
    let first = command_for("bar.example", "a@bar.example", &to, "hello\r\n");
    // From another host and on another connection: the same message.
    let again = command_for("other.example", "a@bar.example", &to, "hello\r\n");
    assert_eq!(first.idem, None);
    assert!(first.idem_input.is_some());
    assert_eq!(first.idem_input, again.idem_input);
    assert_eq!(first.key, again.key);

    // Other content, another sender, other recipients or another order of
    // them: another message.
    let others = [
        command_for("bar.example", "a@bar.example", &to, "hello!\r\n"),
        command_for("bar.example", "z@bar.example", &to, "hello\r\n"),
        command_for("bar.example", "", &to, "hello\r\n"),
        command_for("bar.example", "a@bar.example", &to[..1], "hello\r\n"),
        command_for(
            "bar.example",
            "a@bar.example",
            &["c@foo.example", "b@foo.example"],
            "hello\r\n",
        ),
        command_for("bar.example", "A@bar.example", &to, "hello\r\n"),
    ];
    for other in &others {
        assert!(other.idem_input.is_some());
        assert_ne!(first.idem_input, other.idem_input, "{:?}", other.payload);
    }
}

#[test]
fn what_the_idempotency_key_is_derived_from_is_made_as_documented() {
    let blob = BlobRef {
        hash: [7u8; 32],
        len: 5,
    };
    let to = [
        Bytes::from_static(b"b@foo.example"),
        Bytes::from_static(b"c@foo.example"),
    ];
    let mut input = Vec::new();
    input.extend_from_slice(&[7u8; 32]);
    input.extend_from_slice(&5u64.to_be_bytes());
    input.extend_from_slice(&13u32.to_be_bytes());
    input.extend_from_slice(b"a@bar.example");
    input.extend_from_slice(&13u32.to_be_bytes());
    input.extend_from_slice(b"b@foo.example");
    input.extend_from_slice(&13u32.to_be_bytes());
    input.extend_from_slice(b"c@foo.example");
    assert_eq!(idem_input(&blob, b"a@bar.example", &to), input);
    // The null reverse-path is an empty sender, still behind its length.
    let mut input = Vec::new();
    input.extend_from_slice(&[7u8; 32]);
    input.extend_from_slice(&5u64.to_be_bytes());
    input.extend_from_slice(&0u32.to_be_bytes());
    input.extend_from_slice(&13u32.to_be_bytes());
    input.extend_from_slice(b"b@foo.example");
    assert_eq!(idem_input(&blob, b"", &to[..1]), input);
}

/// What the gateway is handed to derive the key of the command for a
/// message from.
fn smtp_input(blob: &BlobRef, from: &[u8], to: &[Bytes]) -> IdemInput {
    IdemInput {
        domain: IdemDomain::Smtp,
        input: idem_input(blob, from, to),
    }
}

// ---------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------

#[test]
fn a_client_that_says_nothing_is_timed_out() {
    let mut h = Harness::new(config());
    h.now = 5 * SECOND;
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.carrier.next_timeout(), Some(305 * SECOND));
    h.now = 305 * SECOND - 1;
    h.drive();
    assert_eq!(h.read(), "");
    assert!(!h.carrier.is_done());
    h.now = 305 * SECOND;
    h.drive();
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

#[test]
fn the_time_for_a_command_starts_at_the_reply_before_it() {
    let mut h = Harness::started(config());
    h.now = 100 * SECOND;
    assert_eq!(h.say("NOOP"), OK);
    assert_eq!(h.carrier.next_timeout(), Some(400 * SECOND));
    // Part of a command does not buy more time.
    h.now = 250 * SECOND;
    h.write(b"NOO");
    assert_eq!(h.carrier.next_timeout(), Some(400 * SECOND));
    h.now = 400 * SECOND - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = 400 * SECOND;
    h.drive();
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

#[test]
fn the_time_for_a_command_can_be_set() {
    let mut h = Harness::started(SmtpConfig {
        command_timeout: 2 * SECOND,
        ..config()
    });
    assert_eq!(h.carrier.next_timeout(), Some(2 * SECOND));
    h.now = SECOND;
    assert_eq!(h.say("EHLO bar.example"), EHLO_REPLY);
    assert_eq!(h.carrier.next_timeout(), Some(3 * SECOND));
    assert_eq!(h.follow_timer(), 1);
    assert_eq!(h.now, 3 * SECOND);
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

#[test]
fn mail_data_has_to_keep_coming() {
    // With no minimum rate asked for, any mail data starts the time again.
    let unpaced = SmtpConfig {
        min_rate: 0,
        ..config()
    };
    let mut h = Harness::in_data(unpaced, "a@bar.example", &["b@foo.example"]);
    assert_eq!(h.carrier.next_timeout(), Some(300 * SECOND));
    h.now = 200 * SECOND;
    h.write(b"some of the message\r\n");
    assert_eq!(h.carrier.next_timeout(), Some(500 * SECOND));
    h.now = 450 * SECOND;
    h.write(b"x");
    assert_eq!(h.carrier.next_timeout(), Some(750 * SECOND));
    h.now = 750 * SECOND - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = 750 * SECOND;
    h.drive();
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
    // The message that was cut short is dropped.
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn no_clock_runs_while_the_gateway_has_the_message() {
    // In a session with no bound on its time: the times here are hours
    // apart.
    let endless = SmtpConfig {
        max_session_time: u64::MAX,
        ..config()
    };
    let mut h = Harness::in_data(endless, "a@bar.example", &["b@foo.example"]);
    assert_eq!(h.say("hello\r\n."), "");
    assert_eq!(h.gateway.stored.len(), 1);
    assert_eq!(h.carrier.next_timeout(), None);
    h.now = 10_000 * SECOND;
    h.drive();
    assert!(!h.carrier.is_done());
    h.store();
    assert_eq!(h.carrier.next_timeout(), None);
    h.now = 20_000 * SECOND;
    h.drive();
    assert!(!h.carrier.is_done());
    let message = h.command();
    h.deliver(message.request, accepted());
    assert_eq!(h.read(), ACCEPTED);
    // The client's time starts again with the reply.
    assert_eq!(h.carrier.next_timeout(), Some(20_300 * SECOND));
}

#[test]
fn a_reply_the_client_does_not_take_is_given_up_on() {
    let mut h = Harness::new(config());
    h.client.set_window(16);
    h.now = SECOND;
    h.drive();
    // Sixteen bytes of the greeting are out and the rest waits, for 30
    // seconds at most.
    assert_eq!(h.carrier.next_timeout(), Some(31 * SECOND));
    h.now = 31 * SECOND - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = 31 * SECOND;
    h.drive();
    h.assert_closed("client is not reading");
    assert_eq!(h.read_now(), &GREETING.as_bytes()[..16]);
}

#[test]
fn a_client_that_reads_slowly_is_given_time() {
    // With no minimum rate asked for.
    let mut h = Harness::new(SmtpConfig {
        min_rate: 0,
        ..config()
    });
    h.client.set_window(16);
    h.drive();
    assert_eq!(h.carrier.next_timeout(), Some(30 * SECOND));
    let mut read = Vec::new();

    // Each time the client takes some, the 30 seconds start again.
    h.now = 20 * SECOND;
    read.extend(h.read_now());
    h.drive();
    assert_eq!(h.carrier.next_timeout(), Some(50 * SECOND));
    h.now = 40 * SECOND;
    read.extend(h.read_now());
    h.drive();
    read.extend(h.read_now());
    assert_eq!(read, GREETING.as_bytes());

    // With the greeting out at last, the client's time to answer it starts.
    assert_eq!(h.carrier.next_timeout(), Some(340 * SECOND));
    assert_eq!(h.follow_timer(), 2);
    assert_eq!(h.now, 340 * SECOND + 30 * SECOND);
    h.assert_closed("client is not reading");
}

#[test]
fn the_timer_always_runs_out() {
    // After the greeting.
    let mut h = Harness::started(config());
    assert_eq!(h.follow_timer(), 1);
    assert!(h.carrier.is_done());

    // In the middle of a command.
    let mut h = Harness::greeted(config());
    h.write(b"MAIL FR");
    assert_eq!(h.follow_timer(), 1);
    assert!(h.carrier.is_done());

    // In the middle of a message.
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.write(b"half a mess");
    assert_eq!(h.follow_timer(), 1);
    assert!(h.carrier.is_done());

    // While the gateway has the message there is nothing to wait for.
    let mut h = storing();
    assert_eq!(h.follow_timer(), 0);
    assert!(!h.carrier.is_done());

    // With a client that reads nothing at all.
    let mut h = Harness::new(config());
    h.client.set_window(4);
    assert_eq!(h.follow_timer(), 2);
    h.assert_closed("client is not reading");
}

#[test]
fn time_at_the_end_of_its_range_does_no_harm() {
    let mut h = Harness::new(config());
    h.now = u64::MAX - 5;
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.carrier.next_timeout(), Some(u64::MAX));
    assert_eq!(h.say("NOOP"), OK);
    h.now = u64::MAX;
    h.drive();
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

// ---------------------------------------------------------------------
// The end of the connection
// ---------------------------------------------------------------------

#[test]
fn the_client_ending_its_side_ends_the_connection() {
    let mut h = Harness::greeted(config());
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    // Nothing more is said: there was no QUIT to answer.
    h.assert_ended();
}

#[test]
fn what_the_client_sent_before_ending_its_side_is_answered() {
    let mut h = Harness::greeted(config());
    h.client
        .write_all(StreamId::SINGLE, b"NOOP\r\nVRFY x\r\nNOO");
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    assert_eq!(h.read(), format!("{OK}{CANNOT_VERIFY}"));
    h.assert_ended();
}

#[test]
fn a_message_cut_off_by_the_end_of_the_stream_is_dropped() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.write(b"half a mess");
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());
    h.assert_ended();
}

#[test]
fn a_client_that_ends_its_side_after_a_message_still_gets_the_reply() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.client.write_all(StreamId::SINGLE, b"hello\r\n.\r\n");
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    assert!(!h.carrier.is_done());
    h.settle(accepted());
    assert_eq!(h.read(), ACCEPTED);
    h.assert_ended();
}

#[test]
fn the_client_closing_the_connection_finishes_the_carrier() {
    let cases: [fn() -> Harness; 5] = [
        || Harness::new(config()),
        || Harness::greeted(config()),
        || Harness::in_data(config(), "a@bar.example", &["b@foo.example"]),
        storing,
        || deciding().0,
    ];
    for case in cases {
        let mut h = case();
        h.client.close(0, b"gone");
        h.drive();
        assert!(h.carrier.is_done());
        assert_eq!(h.carrier.next_timeout(), None);
        // Whatever comes after that is ignored.
        let stored = std::mem::take(&mut h.gateway.stored);
        for request in 0..4 {
            h.deliver(request, accepted());
            h.deliver(
                request,
                Reply::BlobStored {
                    blob: blob_of(b"x"),
                },
            );
        }
        h.drive();
        assert!(h.gateway.messages.is_empty());
        assert!(h.gateway.stored.is_empty());
        drop(stored);
    }
}

#[test]
fn an_answer_for_a_client_that_has_gone_does_no_harm() {
    // The connection is closed, and the carrier has not been told yet.
    let mut h = storing();
    h.client.close(0, b"gone");
    h.store();
    let message = h.command();
    h.deliver(message.request, accepted());
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    h.drive();
    assert!(h.carrier.is_done());
}

#[test]
fn a_reset_ends_the_session() {
    // On a transport with one stream a reset closes the connection.
    let mut h = Harness::greeted(config());
    h.client.reset(StreamId::SINGLE, 9);
    h.drive();
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
}

// ---------------------------------------------------------------------
// Transports with many streams, and early data
// ---------------------------------------------------------------------

#[test]
fn on_a_transport_with_streams_the_first_one_carries_the_session() {
    let mut h = Harness::on(config(), MemConn::pair_multi());
    h.drive();
    // There is nothing to greet on yet, and the client has five minutes.
    assert_eq!(h.carrier.next_timeout(), Some(300 * SECOND));
    let stream = h.client.open(StreamKind::Bi).unwrap();
    assert_eq!(stream, StreamId::SINGLE);
    h.now = 10 * SECOND;
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.carrier.next_timeout(), Some(310 * SECOND));
    assert_eq!(h.say("EHLO bar.example"), EHLO_REPLY);

    // Other streams are turned away.
    let other = h.client.open(StreamKind::Bi).unwrap();
    let one_way = h.client.open(StreamKind::Uni).unwrap();
    h.drive();
    let events = h.client.events();
    let code = 1;
    assert!(events.contains(&ConnEvent::Stopped {
        stream: other,
        code
    }));
    assert!(events.contains(&ConnEvent::Reset {
        stream: other,
        code
    }));
    assert!(events.contains(&ConnEvent::Stopped {
        stream: one_way,
        code
    }));

    // And the session goes on.
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.say("hello\r\n.");
    let (content, _) = h.settle(accepted());
    assert_eq!(content, "hello\r\n");
    assert_eq!(h.read(), ACCEPTED);
    assert_eq!(h.say("QUIT"), BYE);
    h.assert_ended();
}

#[test]
fn a_transport_with_streams_and_no_stream_is_given_up_on() {
    let mut h = Harness::on(config(), MemConn::pair_multi());
    h.drive();
    assert_eq!(h.follow_timer(), 1);
    assert_eq!(h.now, 300 * SECOND);
    h.assert_closed("no stream opened in time");
}

#[test]
fn a_stream_the_client_abandons_ends_the_session() {
    let abandon: [fn(&mut MemConn); 2] = [
        |client| client.reset(StreamId::SINGLE, 9),
        |client| client.stop(StreamId::SINGLE, 9),
    ];
    for abandon in abandon {
        let mut h = Harness::on(config(), MemConn::pair_multi());
        h.client.open(StreamKind::Bi).unwrap();
        h.drive();
        assert_eq!(h.read(), GREETING);
        assert_eq!(h.say("EHLO bar.example"), EHLO_REPLY);
        abandon(&mut h.client);
        h.drive();
        h.assert_closed("stream abandoned by the client");
    }
}

#[test]
fn a_message_that_came_as_early_data_says_so() {
    // All of it.
    let mut h = Harness::new(config());
    h.server.set_early(true);
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert_eq!(h.say("EHLO bar.example"), EHLO_REPLY);
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.say("hello\r\n.");
    // Even if the handshake is over by the time it is submitted.
    h.server.set_early(false);
    h.store();
    assert!(h.command().early);

    // Part of it.
    let mut h = Harness::greeted(config());
    h.server.set_early(true);
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    h.server.set_early(false);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
    assert_eq!(h.say("DATA"), GO_AHEAD);
    h.say("hello\r\n.");
    h.store();
    let message = h.command();
    assert!(message.early);

    // The one after it did not.
    h.deliver(message.request, accepted());
    assert_eq!(h.read(), ACCEPTED);
    h.envelope("a@bar.example", &["b@foo.example"]);
    h.say("hello\r\n.");
    h.store();
    assert!(!h.command().early);
}

#[test]
fn a_server_that_shuts_down_says_so_and_ends_the_session() {
    let mut h = Harness::greeted(config());
    assert!(h.shutdown());
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();
    // Being told again changes nothing.
    assert!(h.shutdown());
    h.assert_ended();
}

#[test]
fn a_shutdown_before_the_greeting_is_said_in_its_place() {
    let mut h = Harness::new(config());
    assert!(h.shutdown());
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();
}

#[test]
fn a_shutdown_is_said_in_full_to_a_client_that_reads_slowly() {
    let mut h = Harness::new(config());
    h.client.set_window(16);
    h.now = 5 * SECOND;
    assert!(h.shutdown());
    // The client has the usual time to take it, and no greeting follows.
    assert!(!h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), Some(35 * SECOND));
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();

    // A client that does not take it is given up on.
    let mut h = Harness::greeted(config());
    h.client.set_window(16);
    assert!(h.shutdown());
    assert_eq!(h.follow_timer(), 1);
    assert_eq!(h.now, 30 * SECOND);
    h.assert_closed("client is not reading");
}

#[test]
fn a_shutdown_drops_what_the_client_is_in_the_middle_of() {
    // An envelope with no content yet.
    let mut h = Harness::greeted(config());
    assert_eq!(h.say("MAIL FROM:<a@bar.example>"), SENDER_OK);
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), RECIPIENT_OK);
    assert!(h.shutdown());
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();

    // Content that has not reached its end.
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.write(b"half a mess");
    assert!(h.shutdown());
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();
    assert!(h.gateway.stored.is_empty());
    assert!(h.gateway.messages.is_empty());

    // Commands that have arrived and have not been read.
    let mut h = Harness::greeted(config());
    h.client
        .write_all(StreamId::SINGLE, b"NOOP\r\nMAIL FROM:<a@bar.example>\r\n");
    assert!(h.shutdown());
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();
}

#[test]
fn a_shutdown_waits_for_the_message_the_gateway_has() {
    // While its content is being stored: the command is still submitted.
    let mut h = storing();
    assert!(h.shutdown());
    assert_eq!(h.read(), "");
    assert!(!h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    let (content, message) = h.settle(accepted());
    assert_eq!(content, "hello\r\n");
    assert_eq!(message.name, COMMAND_NAME);
    assert_eq!(h.read(), format!("{ACCEPTED}{SHUTTING_DOWN}"));
    h.assert_ended();

    // While its command is being decided.
    let (mut h, request) = deciding();
    assert!(h.shutdown());
    assert_eq!(h.read(), "");
    assert!(!h.carrier.is_done());
    h.deliver(request, rejected("no thanks"));
    assert_eq!(h.read(), format!("550 5.7.1 no thanks\r\n{SHUTTING_DOWN}"));
    h.assert_ended();

    // Whatever the answer is, the wait ends with it.
    let mut h = storing();
    assert!(h.shutdown());
    let (request, _) = h.stored();
    h.deliver(request, refused(RefusalCode::ShuttingDown));
    let output = h.read();
    assert!(output.starts_with("451 4.3.2 "), "{output}");
    assert!(output.ends_with(SHUTTING_DOWN), "{output}");
    assert_eq!(reply_codes(&output), ["451", "421"]);
    assert!(h.gateway.messages.is_empty());
    h.assert_ended();

    // And what the client sent after its message is not read.
    let mut h = storing();
    h.client.write_all(StreamId::SINGLE, b"NOOP\r\n");
    assert!(h.shutdown());
    h.settle(accepted());
    assert_eq!(h.read(), format!("{ACCEPTED}{SHUTTING_DOWN}"));
    h.assert_ended();
}

#[test]
fn a_shutdown_after_the_end_has_nothing_to_add() {
    let mut h = Harness::greeted(config());
    assert_eq!(h.say("QUIT"), BYE);
    assert!(h.shutdown());
    h.assert_ended();

    // Nor has one while the last reply is on its way.
    let mut h = Harness::greeted(config());
    h.client.set_window(16);
    h.write(b"QUIT\r\n");
    assert!(!h.carrier.is_done());
    assert!(h.shutdown());
    assert_eq!(h.read(), BYE);
    h.assert_ended();
}

#[test]
fn a_shutdown_with_no_stream_to_say_it_on_is_left_to_the_owner() {
    let mut h = Harness::on(config(), MemConn::pair_multi());
    // Before the carrier has been driven, and after.
    assert!(!h.shutdown());
    h.drive();
    assert!(!h.shutdown());
    assert!(!h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), Some(300 * SECOND));
    // Once the client has opened its stream there is.
    h.client.open(StreamKind::Bi).unwrap();
    h.drive();
    assert_eq!(h.read(), GREETING);
    assert!(h.shutdown());
    assert_eq!(h.read(), SHUTTING_DOWN);
    h.assert_ended();
}
