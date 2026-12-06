//! Truncated, split up, damaged and random input against the SMTP carrier.

mod support;

use bytes::Bytes;
use support::*;
use zero_rs_smtp::SmtpConfig;
use zr_core::{IdemKey, Lsn, Position, Refusal, RefusalCode};
use zr_gateway::testing::MemConn;
use zr_gateway::{
    Carrier, ConnEvent, ConnInfo, Connection, IdemInput, Read, Reply, RequestId, StreamError,
    StreamId, StreamKind,
};

/// A session that uses every command and holds two messages.
const SESSION: &[u8] = b"EHLO bar.example\r\n\
    NOOP\r\n\
    MAIL FROM:<Smith@bar.example> SIZE=100 BODY=8BITMIME\r\n\
    RCPT TO:<Jones@foo.example>\r\n\
    RCPT TO:<@hop.example:Green@foo.example>\r\n\
    VRFY Jones\r\n\
    DATA\r\n\
    Subject: one\r\n\
    \r\n\
    ..a line that starts with a dot\r\n\
    the end\r\n\
    .\r\n\
    RSET\r\n\
    HELO bar.example\r\n\
    MAIL FROM:<>\r\n\
    RCPT TO:<Postmaster>\r\n\
    DATA\r\n\
    .\r\n\
    FOO\r\n\
    QUIT\r\n";

/// What the server says in the course of [`SESSION`] when both messages
/// are accepted.
fn session_output() -> String {
    format!(
        "{GREETING}{EHLO_REPLY}{OK}{SENDER_OK}{RECIPIENT_OK}{RECIPIENT_OK}{CANNOT_VERIFY}\
         {GO_AHEAD}{ACCEPTED}{OK}250 mx.example\r\n{SENDER_OK}{RECIPIENT_OK}{GO_AHEAD}\
         {ACCEPTED}{UNRECOGNIZED}{BYE}"
    )
}

/// A command's idempotency key, or what one is derived from.
type Idem = (Option<IdemKey>, Option<IdemInput>);

/// What came of a session: what the server said, what it had stored, and
/// the routing key, payload, and idempotency key or what one is derived
/// from, of each command.
#[derive(Debug, Default, PartialEq)]
struct Outcome {
    output: String,
    contents: Vec<Bytes>,
    commands: Vec<(Bytes, Bytes, Idem)>,
}

/// Lets a gateway that stores and accepts everything answer, and the
/// client read, until neither has anything left to do.
fn turn(h: &mut Harness, outcome: &mut Outcome) {
    loop {
        let (contents, commands) = h.answer_all();
        let output = h.read();
        if contents.is_empty() && commands.is_empty() && output.is_empty() {
            return;
        }
        outcome.contents.extend(contents);
        for command in commands {
            assert_eq!(command.name, "smtp.message");
            outcome.commands.push((
                command.key,
                command.payload,
                (command.idem, command.idem_input),
            ));
        }
        outcome.output.push_str(&output);
    }
}

/// Runs a new carrier on input that arrives in the pieces given, with a
/// gateway that answers after each piece.
fn run<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> (Harness, Outcome) {
    let mut h = Harness::new(config());
    let mut outcome = Outcome::default();
    h.drive();
    turn(&mut h, &mut outcome);
    for piece in pieces {
        h.write(piece);
        turn(&mut h, &mut outcome);
    }
    (h, outcome)
}

/// Sends bytes from the client for as long as the connection takes them,
/// driving the carrier, whatever state either is in.
fn feed(h: &mut Harness, bytes: &[u8]) {
    let mut sent = 0;
    while sent < bytes.len() {
        match h.client.write(StreamId::SINGLE, &bytes[sent..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => sent += n,
        }
        h.drive();
    }
    h.drive();
}

/// Cuts `input` into pieces of random lengths up to `longest`.
fn pieces<'a>(rng: &mut Rng, input: &'a [u8], longest: usize) -> Vec<&'a [u8]> {
    let mut pieces = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let n = 1 + rng.below(rest.len().min(longest));
        let (piece, tail) = rest.split_at(n);
        pieces.push(piece);
        rest = tail;
    }
    pieces
}

/// A refusal code picked at random.
fn any_code(rng: &mut Rng) -> RefusalCode {
    REFUSALS[rng.below(REFUSALS.len())].0
}

/// Bytes picked at random.
fn any_bytes(rng: &mut Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.next() as u8).collect()
}

/// An answer picked at random, fitting or not, for a request of a carrier.
fn any_reply(rng: &mut Rng, content: Option<&Bytes>) -> Reply {
    let position = Position {
        partition: rng.next() as u32,
        lsn: Lsn(rng.next()),
    };
    let len = rng.below(700);
    let body = Bytes::from(any_bytes(rng, len));
    match rng.below(10) {
        0 | 1 => Reply::Accepted { position, body },
        2 => Reply::Rejected { body },
        3 => {
            let detail = String::from_utf8_lossy(&body).into_owned();
            Reply::Refused(Refusal::new(any_code(rng), detail))
        }
        4 => Reply::Signalled,
        5 => Reply::Answer { position, body },
        6 => Reply::Subscribed {
            mark: zr_core::Mark::whole(position),
        },
        7 => Reply::Push {
            topic: Bytes::from_static(b"t"),
            place: zr_core::Place::whole(position),
            body,
        },
        _ => Reply::BlobStored {
            blob: blob_of(content.unwrap_or(&body)),
        },
    }
}

/// Plays a gateway that answers at random: sometimes as it should,
/// sometimes with something that does not fit, sometimes not at all.
/// Requests it leaves unanswered are added to `open`.
fn answer_at_random(h: &mut Harness, rng: &mut Rng, open: &mut Vec<RequestId>) {
    for _ in 0..8 {
        let stored = std::mem::take(&mut h.gateway.stored);
        let messages = h.gateway.take();
        if stored.is_empty() && messages.is_empty() {
            return;
        }
        for (request, content) in stored {
            match rng.below(6) {
                0 => open.push(request),
                1 => {
                    let reply = any_reply(rng, Some(&content));
                    h.deliver(request, reply);
                    open.push(request);
                }
                _ => {
                    let blob = blob_of(&content);
                    h.deliver(request, Reply::BlobStored { blob });
                }
            }
        }
        for message in messages {
            match rng.below(6) {
                0 => open.push(message.request),
                _ => {
                    let reply = any_reply(rng, None);
                    h.deliver(message.request, reply);
                    open.push(message.request);
                }
            }
        }
    }
}

/// Brings a carrier to its end whatever state it is in: the gateway
/// refuses what it still owes an answer to, and the timers are followed.
fn wind_down(h: &mut Harness, open: &mut Vec<RequestId>, output: &mut String) {
    for round in 0.. {
        assert!(round < 10_000, "the carrier never comes to an end");
        output.push_str(&h.read());
        if h.carrier.is_done() {
            break;
        }
        let stored = std::mem::take(&mut h.gateway.stored);
        open.extend(stored.into_iter().map(|(request, _)| request));
        open.extend(h.gateway.take().into_iter().map(|m| m.request));
        for request in open.drain(..) {
            h.deliver(request, refused(RefusalCode::ShuttingDown));
        }
        output.push_str(&h.read());
        h.follow_timer();
    }
    assert_eq!(h.carrier.next_timeout(), None);
    output.push_str(&h.read());
}

/// Input made to look a little like SMTP: lines, dots, brackets and the
/// verbs, in no order.
fn near_smtp(rng: &mut Rng, len: usize) -> Vec<u8> {
    const PARTS: [&[u8]; 28] = [
        b"\r\n",
        b"\r\n",
        b"\r\n",
        b"\r",
        b"\n",
        b".",
        b"..",
        b" ",
        b"<",
        b">",
        b":",
        b"@",
        b"=",
        b"EHLO ",
        b"HELO ",
        b"MAIL FROM:",
        b"RCPT TO:",
        b"DATA",
        b"RSET",
        b"NOOP",
        b"QUIT",
        b"VRFY ",
        b"bar.example",
        b"<a@bar.example>",
        b"<b@foo.example>",
        b"SIZE=10",
        b"BODY=8BITMIME",
        b"[192.0.2.1]",
    ];
    let mut out = Vec::new();
    while out.len() < len {
        if rng.below(12) == 0 {
            out.push(rng.next() as u8);
        } else {
            out.extend_from_slice(PARTS[rng.below(PARTS.len())]);
        }
    }
    out
}

/// Whole command lines and lines of mail data in a random order, most of
/// them valid.
fn shuffled_lines(rng: &mut Rng, len: usize) -> Vec<u8> {
    const LINES: [&[u8]; 20] = [
        b"EHLO bar.example\r\n",
        b"HELO bar.example\r\n",
        b"MAIL FROM:<a@bar.example>\r\n",
        b"MAIL FROM:<> SIZE=5\r\n",
        b"MAIL FROM:<a@bar.example> SIZE=999999\r\n",
        b"RCPT TO:<b@foo.example>\r\n",
        b"RCPT TO:<Postmaster>\r\n",
        b"RCPT TO:<c@[IPv6:2001:db8::1]>\r\n",
        b"DATA\r\n",
        b"DATA\r\n",
        b".\r\n",
        b".\r\n",
        b"..\r\n",
        b"some text\r\n",
        b"RSET\r\n",
        b"NOOP\r\n",
        b"VRFY x\r\n",
        b"STARTTLS\r\n",
        b"FOO\r\n",
        b"MAIL FROM:<broken\r\n",
    ];
    let mut out = Vec::new();
    while out.len() < len {
        out.extend_from_slice(LINES[rng.below(LINES.len())]);
        if rng.below(40) == 0 {
            out.extend_from_slice(b"QUIT\r\n");
        }
    }
    out
}

// ---------------------------------------------------------------------
// Valid input, cut short and cut up
// ---------------------------------------------------------------------

#[test]
fn the_session_as_a_whole() {
    let (mut h, outcome) = run([SESSION]);
    assert_eq!(outcome.output, session_output());
    assert_eq!(
        outcome.contents,
        [
            "Subject: one\r\n\r\n.a line that starts with a dot\r\nthe end\r\n",
            ""
        ]
    );
    assert_eq!(outcome.commands.len(), 2);
    assert_eq!(outcome.commands[0].0, "jones@foo.example");
    assert_eq!(outcome.commands[1].0, "postmaster");
    assert_ne!(outcome.commands[0].2, outcome.commands[1].2);
    h.assert_ended();
}

#[test]
fn every_truncation_of_a_session_ends_cleanly_when_the_stream_ends() {
    let (_, whole) = run([SESSION]);
    for cut in 0..SESSION.len() {
        let (mut h, mut outcome) = run([&SESSION[..cut]]);
        // What has been answered so far is how the whole session starts.
        reply_lines(&outcome.output);
        assert!(
            whole.output.starts_with(&outcome.output),
            "cut at {cut}: {:?}",
            outcome.output
        );
        assert!(outcome.contents.len() <= whole.contents.len());
        assert_eq!(outcome.contents, whole.contents[..outcome.contents.len()]);
        assert_eq!(outcome.commands, whole.commands[..outcome.commands.len()]);

        // The carrier waits for the rest. When the stream ends instead, it
        // says nothing more, asks nothing more of the gateway, and ends.
        assert!(!h.carrier.is_done(), "cut at {cut}");
        assert!(h.carrier.next_timeout().is_some(), "cut at {cut}");
        let said = outcome.output.len();
        let asked = outcome.contents.len();
        h.client.finish(StreamId::SINGLE).unwrap();
        h.drive();
        turn(&mut h, &mut outcome);
        assert_eq!(outcome.output.len(), said, "cut at {cut}");
        assert_eq!(outcome.contents.len(), asked, "cut at {cut}");
        h.assert_ended();
    }
}

#[test]
fn every_truncation_of_a_session_runs_into_the_timeout() {
    let (_, whole) = run([SESSION]);
    for cut in 0..SESSION.len() {
        let (mut h, mut outcome) = run([&SESSION[..cut]]);
        let said = outcome.output.len();
        assert_eq!(h.follow_timer(), 1, "cut at {cut}");
        turn(&mut h, &mut outcome);
        assert_eq!(&outcome.output[said..], TIMED_OUT, "cut at {cut}");
        assert!(whole.output.starts_with(&outcome.output[..said]));
        h.assert_ended();
    }
}

#[test]
fn every_truncation_of_a_session_when_the_client_closes() {
    for cut in 0..=SESSION.len() {
        let mut h = Harness::new(config());
        feed(&mut h, &SESSION[..cut]);
        h.client.close(0, b"");
        // The gateway may still answer what it was asked before that.
        let mut outcome = Outcome::default();
        turn(&mut h, &mut outcome);
        h.drive();
        turn(&mut h, &mut outcome);
        assert!(h.carrier.is_done(), "cut at {cut}");
        assert_eq!(h.carrier.next_timeout(), None);
    }
}

#[test]
fn a_byte_at_a_time_gives_the_same_session() {
    let (_, whole) = run([SESSION]);
    let (mut h, outcome) = run(SESSION.chunks(1));
    assert_eq!(outcome, whole);
    h.assert_ended();
}

#[test]
fn any_split_gives_the_same_session() {
    let (_, whole) = run([SESSION]);
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..300 {
        let split = pieces(&mut rng, SESSION, 40);
        let (mut h, outcome) = run(split);
        assert_eq!(outcome, whole, "round {round}");
        h.assert_ended();
    }
}

#[test]
fn a_gateway_that_answers_late_gives_the_same_session() {
    let (_, whole) = run([SESSION]);
    // Everything the client has to say is in the connection before the
    // gateway answers anything.
    let mut h = Harness::new(config());
    feed(&mut h, SESSION);
    let mut outcome = Outcome::default();
    turn(&mut h, &mut outcome);
    assert_eq!(outcome, whole);
    h.assert_ended();
}

#[test]
fn a_session_twice_over_gives_the_same_commands() {
    // A client that sends everything again, as after a lost reply.
    let (_, first) = run([SESSION]);
    let (_, second) = run([SESSION]);
    assert_eq!(first.commands, second.commands);
    // Each carries what its key is derived from, and no key of its own.
    assert!(
        first
            .commands
            .iter()
            .all(|command| command.2.0.is_none() && command.2.1.is_some())
    );
}

// ---------------------------------------------------------------------
// Input that is not SMTP
// ---------------------------------------------------------------------

#[test]
fn random_input_never_panics_and_is_answered_in_well_formed_lines() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..600 {
        let mut h = Harness::new(SmtpConfig {
            max_message_size: 1 + rng.below(3000),
            max_recipients: 1 + rng.below(4),
            max_errors: rng.below(60),
            max_command_line: rng.below(600),
            ..config()
        });
        let len = rng.below(6000);
        let input = match round % 3 {
            0 => any_bytes(&mut rng, len),
            1 => near_smtp(&mut rng, len),
            _ => shuffled_lines(&mut rng, len),
        };
        let mut output = String::new();
        let mut open = Vec::new();
        for piece in pieces(&mut rng, &input, 400) {
            feed(&mut h, piece);
            answer_at_random(&mut h, &mut rng, &mut open);
            output.push_str(&h.read());
            if rng.below(8) == 0 {
                h.now += rng.next() % (120 * SECOND);
                h.drive();
            }
        }
        wind_down(&mut h, &mut open, &mut output);
        // Every reply is a line the client can read, whatever was sent
        // and whatever the gateway said.
        reply_lines(&output);
        assert!(output.starts_with(GREETING), "round {round}");
    }
}

#[test]
fn random_input_over_tls_never_panics_and_is_answered_in_well_formed_lines() {
    const LINES: [&[u8]; 12] = [
        b"EHLO bar.example\r\n",
        b"AUTH PLAIN\r\n",
        b"AUTH PLAIN AG1lAHRva2Vu\r\n",
        b"AUTH PLAIN =\r\n",
        b"AUTH LOGIN\r\n",
        b"AG1lAHRva2Vu\r\n",
        b"*\r\n",
        b"MAIL FROM:<a@bar.example> AUTH=<>\r\n",
        b"RCPT TO:<b@foo.example>\r\n",
        b"DATA\r\n",
        b".\r\n",
        b"RSET\r\n",
    ];
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    for round in 0..600 {
        let mut h = Harness::secure(SmtpConfig {
            max_errors: rng.below(60),
            max_command_line: rng.below(600),
            ..config()
        });
        let len = rng.below(6000);
        let mut input = Vec::new();
        while input.len() < len {
            match rng.below(5) {
                0 => {
                    let n = rng.below(40);
                    input.extend(any_bytes(&mut rng, n));
                }
                1 => input.extend(near_smtp(&mut rng, 40)),
                2 if rng.below(10) == 0 => {
                    // An AUTH exchange line longer than any is taken.
                    input.extend(std::iter::repeat_n(b'A', 13 * 1024));
                    input.extend_from_slice(b"\r\n");
                }
                _ => input.extend_from_slice(LINES[rng.below(LINES.len())]),
            }
        }
        let mut output = String::new();
        let mut open = Vec::new();
        for piece in pieces(&mut rng, &input, 400) {
            feed(&mut h, piece);
            answer_at_random(&mut h, &mut rng, &mut open);
            output.push_str(&h.read());
            if rng.below(8) == 0 {
                h.now += rng.next() % (120 * SECOND);
                h.drive();
            }
        }
        wind_down(&mut h, &mut open, &mut output);
        reply_lines(&output);
        assert!(output.starts_with(GREETING), "round {round}");
    }
}

#[test]
fn random_input_with_starttls_never_panics_and_is_answered_in_well_formed_lines() {
    const LINES: [&[u8]; 14] = [
        b"EHLO bar.example\r\n",
        b"STARTTLS\r\n",
        b"STARTTLS\r\n",
        b"STARTTLS x\r\n",
        b"AUTH OAUTHBEARER\r\n",
        b"AUTH XOAUTH2 =\r\n",
        b"AUTH PLAIN AG1lAHRva2Vu\r\n",
        b"AQ==\r\n",
        b"MAIL FROM:<a@bar.example>\r\n",
        b"RCPT TO:<b@foo.example>\r\n",
        b"DATA\r\n",
        b".\r\n",
        b"RSET\r\n",
        b"NOOP\r\n",
    ];
    let mut rng = Rng(0x9fb2_1c65_1e98_df25);
    let mut secured = 0;
    for round in 0..600 {
        let mut h = Harness::tls_offered(SmtpConfig {
            max_errors: rng.below(60),
            max_command_line: rng.below(600),
            ..config()
        });
        let len = rng.below(6000);
        let mut input = Vec::new();
        while input.len() < len {
            match rng.below(4) {
                0 => {
                    let n = rng.below(40);
                    input.extend(any_bytes(&mut rng, n));
                }
                1 => input.extend(near_smtp(&mut rng, 40)),
                _ => input.extend_from_slice(LINES[rng.below(LINES.len())]),
            }
        }
        let mut output = String::new();
        let mut open = Vec::new();
        let mut finished = false;
        for piece in pieces(&mut rng, &input, 400) {
            feed(&mut h, piece);
            // A handshake finishes sooner or later, or never.
            if h.server.is_starting_tls() && rng.below(3) != 0 {
                h.finish_tls();
                finished = true;
            }
            answer_at_random(&mut h, &mut rng, &mut open);
            output.push_str(&h.read());
            if rng.below(8) == 0 {
                h.now += rng.next() % (120 * SECOND);
                h.drive();
            }
        }
        wind_down(&mut h, &mut open, &mut output);
        reply_lines(&output);
        assert!(output.starts_with(GREETING), "round {round}");
        secured += usize::from(finished);
    }
    // Enough sessions went on over TLS for the test to mean something.
    assert!(secured >= 100, "{secured} sessions went on over TLS");
}

#[test]
fn damaged_sessions_never_panic() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for round in 0..600 {
        let mut input = SESSION.to_vec();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(input.len());
            let len = rng.below(12).min(input.len() - at);
            match rng.below(5) {
                0 => input[at] ^= 1 << rng.below(8),
                1 => {
                    input.drain(at..at + len);
                }
                2 => {
                    let extra = any_bytes(&mut rng, len);
                    input.splice(at..at, extra);
                }
                3 => {
                    let copy = input[at..at + len].to_vec();
                    input.splice(at..at, copy);
                }
                _ => input.truncate(at),
            }
            if input.is_empty() {
                break;
            }
        }
        let mut h = Harness::new(config());
        let mut outcome = Outcome::default();
        h.drive();
        for piece in pieces(&mut rng, &input, 60) {
            feed(&mut h, piece);
            turn(&mut h, &mut outcome);
        }
        turn(&mut h, &mut outcome);
        reply_lines(&outcome.output);
        assert!(outcome.output.starts_with(GREETING), "round {round}");
        // No damage this small makes a third message out of two.
        assert!(outcome.contents.len() <= 2, "round {round}");
        let mut open = Vec::new();
        wind_down(&mut h, &mut open, &mut outcome.output);
        reply_lines(&outcome.output);
    }
}

#[test]
fn whatever_the_application_says_the_reply_is_one_well_formed_line() {
    let mut rng = Rng(0xfeed_f00d_dead_beef);
    for _ in 0..400 {
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        assert_eq!(h.say("hello\r\n."), "");
        h.store();
        let request = h.command().request;
        let len = rng.below(1500);
        let body = any_bytes(&mut rng, len);
        let reply = match rng.below(3) {
            0 => Reply::Rejected {
                body: Bytes::from(body),
            },
            1 => {
                let detail = String::from_utf8_lossy(&body).into_owned();
                Reply::Refused(Refusal::new(any_code(&mut rng), detail))
            }
            _ => Reply::Accepted {
                position: Position {
                    partition: rng.next() as u32,
                    lsn: Lsn(rng.next()),
                },
                body: Bytes::from(body),
            },
        };
        h.deliver(request, reply.clone());
        let output = h.read();
        assert_eq!(reply_lines(&output).len(), 1, "{reply:?}: {output:?}");
        assert_eq!(h.say("NOOP"), OK);
    }
}

#[test]
fn a_command_line_that_never_ends_runs_into_the_timeout() {
    let mut h = Harness::greeted(config());
    for _ in 0..256 {
        h.write(&[b'A'; 4096]);
    }
    assert_eq!(h.read(), "");
    assert_eq!(h.follow_timer(), 1);
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

#[test]
fn a_flood_of_bad_commands_is_cut_short() {
    let mut h = Harness::greeted(config());
    let flood = b"FOO\r\n".repeat(10_000);
    feed(&mut h, &flood);
    let expected = format!("{}{TOO_MANY_ERRORS}", UNRECOGNIZED.repeat(10));
    assert_eq!(h.read(), expected);
    h.assert_ended();
}

#[test]
fn a_flood_of_good_commands_is_answered_as_fast_as_it_is_read() {
    // The client sends without reading. What it is owed never grows past
    // a few replies: the carrier stops reading until they are taken. The
    // session has no bound on its commands, so that all of them are taken.
    let mut h = Harness::greeted(SmtpConfig {
        max_commands: usize::MAX,
        ..config()
    });
    h.client.set_window(1024);
    let flood = b"NOOP\r\n".repeat(20_000);
    let mut sent = 0;
    for _ in 0..50 {
        sent += h.client.write(StreamId::SINGLE, &flood[sent..]).unwrap();
        h.drive();
    }
    // The connection is full both ways and nothing more is taken.
    assert_eq!(h.client.write(StreamId::SINGLE, &flood[sent..]), Ok(0));
    assert!(sent <= 4 * 1024, "{sent} bytes were read");
    assert!(!h.carrier.is_done());
    // Until the client reads.
    let output = h.exchange(&flood[sent..]);
    assert_eq!(output, OK.repeat(20_000));
}

/// A connection that does not keep its word: every read says it brought
/// data, and brings none. Everything else is the connection underneath.
struct EmptyReads<'a>(&'a mut MemConn);

impl Connection for EmptyReads<'_> {
    fn info(&self) -> &ConnInfo {
        self.0.info()
    }

    fn is_multi_stream(&self) -> bool {
        self.0.is_multi_stream()
    }

    fn in_early_data(&self) -> bool {
        self.0.in_early_data()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.0.poll_event()
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.0.open(kind)
    }

    fn read(&mut self, _stream: StreamId, _buf: &mut [u8]) -> Result<Read, StreamError> {
        Ok(Read::Data(0))
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        self.0.write(stream, data)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.0.finish(stream)
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.0.reset(stream, code)
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.0.stop(stream, code)
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.0.close(code, reason)
    }
}

#[test]
fn a_read_of_no_bytes_does_not_hold_the_carrier_up() {
    let mut h = Harness::greeted(config());
    h.client.write_all(StreamId::SINGLE, b"NOOP\r\n");
    // The connection says there is something to read and hands over
    // nothing. The carrier comes back all the same.
    h.carrier
        .drive(&mut EmptyReads(&mut h.server), &mut h.gateway, h.now);
    assert!(!h.carrier.is_done());
    assert_eq!(h.read(), "");
    // And the client's time runs out as it would on any connection.
    let deadline = h.carrier.next_timeout().expect("a deadline");
    assert_eq!(deadline, 300 * SECOND);
    h.now = deadline;
    h.carrier
        .drive(&mut EmptyReads(&mut h.server), &mut h.gateway, h.now);
    assert_eq!(h.read(), TIMED_OUT);
    h.assert_ended();
}

#[test]
fn a_shutdown_at_any_point_ends_the_session_in_the_words_of_the_protocol() {
    for cut in 0..=SESSION.len() {
        // With a gateway that has answered everything by then, and with one
        // that has not answered yet.
        for answered in [true, false] {
            let mut h = Harness::new(config());
            let mut outcome = Outcome::default();
            h.drive();
            feed(&mut h, &SESSION[..cut]);
            if answered {
                turn(&mut h, &mut outcome);
            }
            let over = h.carrier.is_done();
            assert!(h.shutdown(), "cut at {cut}");
            turn(&mut h, &mut outcome);

            let lines = reply_lines(&outcome.output);
            let last = lines.last().expect("the server said nothing");
            if over {
                // The client had ended the session itself.
                assert_eq!(cut, SESSION.len());
                assert_eq!(format!("{last}\r\n"), BYE);
            } else {
                assert_eq!(format!("{last}\r\n"), SHUTTING_DOWN, "cut at {cut}");
            }
            let told = outcome.output.matches("421 ").count();
            assert_eq!(told, usize::from(!over), "cut at {cut}");
            // A message is either answered or was never taken.
            let taken = outcome.output.matches(ACCEPTED).count();
            assert_eq!(outcome.contents.len(), taken, "cut at {cut}");
            assert_eq!(outcome.commands.len(), taken, "cut at {cut}");
            h.assert_ended();
        }
    }
}
