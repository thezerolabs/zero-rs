//! `fuzz_smtp`: SMTP sessions.
//!
//! A client speaks to an `SmtpCarrier` on an edge that makes the checks of
//! [`crate::edge`], on a connection that can start TLS, began with it, or
//! neither. It sends command lines made of the verbs and arguments of SMTP
//! with any line ending; AUTH with PLAIN, OAUTHBEARER, XOAUTH2 or another
//! mechanism and responses that are right, wrong or not base64, on the AUTH
//! line or after it; mail data with dots to unstuff; STARTTLS with more
//! commands after it in the same packet, which must be thrown away; words
//! of SMTP strung together; lines longer than any limit; and raw bytes,
//! among answers, the clock and the TLS handshake. The carrier's settings
//! are the server's, or for some inputs ones small enough to be reached.
//! Everything the server says must be well-formed reply lines.

use zr_gateway::{Kind, StreamId};
use zr_smtp::{SmtpCarrier, SmtpConfig};

use crate::edge::{Bounds, Edge, SECOND, Setup, write_answer};
use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 64,
};

/// What one connection may cost, for each byte of input.
const BOUNDS: Bounds = Bounds {
    drives: Linear {
        base: 400,
        per_unit: 8,
    },
    sent: Linear {
        base: 16_384,
        per_unit: 512,
    },
};

/// The verbs of SMTP, and some it does not have.
const VERBS: [&str; 16] = [
    "EHLO ",
    "HELO ",
    "MAIL FROM:",
    "RCPT TO:",
    "DATA",
    "RSET",
    "NOOP",
    "QUIT",
    "VRFY ",
    "EXPN ",
    "HELP",
    "STARTTLS",
    "AUTH ",
    "BDAT ",
    "LHLO ",
    "mail from:",
];

/// Arguments of the verbs: names, paths, parameters, and ones that are
/// wrong.
const ARGS: [&str; 16] = [
    "bar.example",
    "<Smith@bar.example>",
    "<Smith@bar.example> SIZE=100 BODY=8BITMIME",
    "<>",
    "<Jones@foo.example>",
    "<@hop.example:Green@foo.example>",
    "<Postmaster>",
    "<c@[IPv6:2001:db8::1]>",
    "[192.0.2.1]",
    "<a@bar.example> SIZE=999999999",
    "<a@bar.example> AUTH=<>",
    "<a@bar.example> AUTH=x+2By",
    "<\"quoted local\"@bar.example>",
    "<broken",
    "Jones",
    "",
];

/// Pieces of SMTP that lines are made of, from the carrier's own tests.
const WORDS: [&[u8]; 28] = [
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

/// Runs one input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| connection(&mut Input::new(data), data.len() as u64));
    ALLOCATIONS.check("smtp allocations", allocations, data.len() as u64);
}

/// `data` in base64.
fn base64(data: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// One of `list`, or for some inputs any bytes.
fn one_of(input: &mut Input<'_>, list: &[&str]) -> Vec<u8> {
    match list.get(usize::from(input.byte() % 20)) {
        Some(s) => s.as_bytes().to_vec(),
        None => input.piece().to_vec(),
    }
}

/// A line ending: mostly CRLF, but also a bare LF, a bare CR, or none.
fn end(input: &mut Input<'_>, out: &mut Vec<u8>) {
    out.extend_from_slice(match input.byte() % 8 {
        0..=4 => b"\r\n",
        5 => b"\n",
        6 => b"\r",
        _ => b"",
    });
}

/// A command line: a verb, an argument and an ending.
fn line(input: &mut Input<'_>) -> Vec<u8> {
    let mut out = one_of(input, &VERBS);
    out.extend(one_of(input, &ARGS));
    end(input, &mut out);
    out
}

/// The response of an AUTH exchange for a mechanism: PLAIN's, OAUTHBEARER's
/// or XOAUTH2's, well formed or not, in base64 or not.
fn response(input: &mut Input<'_>, how: u8) -> Vec<u8> {
    let user = input.piece();
    let secret = input.piece();
    let mut plain = Vec::new();
    match how % 8 {
        0 => {
            plain.push(0);
            plain.extend_from_slice(user);
            plain.push(0);
            plain.extend_from_slice(secret);
        }
        1 => {
            plain.extend_from_slice(b"n,a=");
            plain.extend_from_slice(user);
            plain.extend_from_slice(b",\x01auth=Bearer ");
            plain.extend_from_slice(secret);
            plain.extend_from_slice(b"\x01\x01");
        }
        2 => {
            plain.extend_from_slice(b"user=");
            plain.extend_from_slice(user);
            plain.extend_from_slice(b"\x01auth=Bearer ");
            plain.extend_from_slice(secret);
            plain.extend_from_slice(b"\x01\x01");
        }
        3 => {
            plain.extend_from_slice(b"p,a=");
            plain.extend_from_slice(user);
            plain.extend_from_slice(b",\x01auth=Basic ");
            plain.extend_from_slice(secret);
            plain.extend_from_slice(b"\x01\x01");
        }
        4 => plain.extend_from_slice(user),
        // Not base64: as it comes.
        5 => return user.to_vec(),
        6 => return b"*".to_vec(),
        _ => return b"=".to_vec(),
    }
    base64(&plain)
}

/// An AUTH command: a mechanism, and its response on the line, after it
/// once the server asks, or not at all.
fn auth(input: &mut Input<'_>) -> Vec<u8> {
    let how = input.byte();
    let mechanism: &[u8] = match how % 8 {
        0 | 4 => b"PLAIN",
        1 | 3 => b"OAUTHBEARER",
        2 => b"XOAUTH2",
        5 => b"LOGIN",
        6 => b"CRAM-MD5",
        _ => input.piece(),
    };
    let mut out = b"AUTH ".to_vec();
    out.extend_from_slice(mechanism);
    let response = response(input, how);
    match (how >> 3) % 3 {
        0 => {
            out.push(b' ');
            out.extend(response);
            out.extend_from_slice(b"\r\n");
        }
        1 => {
            out.extend_from_slice(b"\r\n");
            out.extend(response);
            out.extend_from_slice(b"\r\n");
        }
        _ => out.extend_from_slice(b"\r\n"),
    }
    out
}

/// Mail data: up to seven lines, some starting with dots, ended with CRLF
/// or a bare LF, then the line of one dot that ends the message unless the
/// input says otherwise.
fn mail(input: &mut Input<'_>) -> Vec<u8> {
    let f = input.byte();
    let mut out = Vec::new();
    for _ in 0..f % 8 {
        match input.byte() % 10 {
            0 => out.extend_from_slice(b"..a line that starts with a dot"),
            1 => out.extend_from_slice(b".."),
            2 => out.extend_from_slice(b"Subject: one"),
            3 => {}
            4 => out.extend_from_slice(b". not the end"),
            5 => out.extend_from_slice(b"..."),
            6 => out.extend_from_slice(b".\r"),
            7 => out.resize(out.len() + 1000, b'x'),
            _ => out.extend_from_slice(input.piece()),
        }
        out.extend_from_slice(if f & 0x40 == 0 { b"\r\n" } else { b"\n" });
    }
    if f & 0x80 == 0 {
        out.extend_from_slice(b".\r\n");
    }
    out
}

/// The carrier's settings: the server's, or small ones.
fn config(input: &mut Input<'_>, small: bool) -> SmtpConfig {
    if !small {
        return SmtpConfig::default();
    }
    let hostname = if input.bool() {
        String::from_utf8_lossy(input.piece()).into_owned()
    } else {
        String::from("mx.example")
    };
    SmtpConfig {
        hostname,
        max_message_size: usize::from(input.u16()),
        max_recipients: usize::from(input.byte() % 4),
        command_timeout: SECOND,
        max_command_line: usize::from(input.u16() % 1024),
        max_errors: usize::from(input.byte() % 4),
        write_timeout: 2 * SECOND,
        ..SmtpConfig::default()
    }
}

/// Checks that what the server said is reply lines, each well formed: a
/// code from 200 to 559, a space or a hyphen, printable text, CRLF, and no
/// more than 512 bytes in all. The last line may be cut short where the
/// connection ended.
fn check_replies(output: &[u8]) {
    let mut rest = output;
    while !rest.is_empty() {
        let end = rest.windows(2).position(|w| w == b"\r\n");
        let mut line = &rest[..end.unwrap_or(rest.len())];
        if end.is_none() {
            line = line.strip_suffix(b"\r").unwrap_or(line);
        } else {
            assert!(line.len() >= 4, "a reply line too short: {line:?}");
        }
        let at = |i: usize, ok: fn(u8) -> bool| line.get(i).is_none_or(|&b| ok(b));
        assert!(
            line.len() + 2 <= 512
                && at(0, |b| (b'2'..=b'5').contains(&b))
                && at(1, |b| (b'0'..=b'5').contains(&b))
                && at(2, |b| b.is_ascii_digit())
                && at(3, |b| b == b' ' || b == b'-')
                && line.iter().skip(4).all(|b| (0x20..=0x7e).contains(b)),
            "a malformed reply line: {:?}",
            String::from_utf8_lossy(line)
        );
        rest = match end {
            Some(end) => &rest[end + 2..],
            None => &[],
        };
    }
}

fn connection(input: &mut Input<'_>, units: u64) {
    let setup = Setup::read(input);
    let flags = input.byte();
    let carrier = SmtpCarrier::new(config(input, flags & 1 != 0));
    let mut edge = Edge::new("smtp", Box::new(carrier), &setup, false, BOUNDS, units);
    match (flags >> 1) % 4 {
        0 | 1 => edge.offer_tls(),
        2 => edge.implicit_tls(),
        _ => {}
    }
    edge.keep_received();
    edge.start();
    let s = StreamId::SINGLE;
    while !input.is_empty() {
        let bytes = match input.byte() % 20 {
            op @ 0..=9 => {
                edge.common(op, input);
                continue;
            }
            10 | 11 => line(input),
            12 => auth(input),
            13 => {
                let how = input.byte();
                let mut out = response(input, how);
                out.extend_from_slice(b"\r\n");
                out
            }
            14 => mail(input),
            15 => {
                let mut out = b"STARTTLS\r\n".to_vec();
                out.extend(line(input));
                out.extend(line(input));
                out
            }
            16 => {
                let mut out = Vec::new();
                for _ in 0..input.byte() % 16 {
                    out.extend_from_slice(WORDS[usize::from(input.byte()) % WORDS.len()]);
                }
                out
            }
            17 => input.piece().to_vec(),
            18 => {
                let mut out = vec![input.byte(); 64 * (1 + usize::from(input.byte()))];
                out.extend_from_slice(b"\r\n");
                out
            }
            _ => {
                edge.fin(s);
                continue;
            }
        };
        edge.send(s, &bytes);
    }
    check_replies(&edge.finish());
}

/// A session that uses every command and holds two messages, from the
/// carrier's own tests.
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

/// Answers for the session's two messages: each one's content stored, then
/// its command.
fn answer_session(script: &mut Script) {
    write_answer(script, None, b"");
    write_answer(script, Some(Kind::Command), b"one");
    write_answer(script, None, b"");
    write_answer(script, Some(Kind::Command), b"two");
}

/// The inputs the corpus starts from: the session of the carrier's tests
/// on each kind of connection and with small settings, AUTH with each
/// mechanism over TLS, STARTTLS with commands after it, and sessions
/// written from the input.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for flags in [0u8, 4, 6] {
        let mut script = Script::new();
        script.byte(0).byte(flags).byte(17).piece(SESSION);
        answer_session(&mut script);
        seeds.push(script.build());
    }
    let mut script = Script::new();
    script
        .byte(0)
        .byte(1)
        .byte(0)
        .u16(64)
        .byte(2)
        .u16(100)
        .byte(3);
    script.byte(17).piece(SESSION);
    answer_session(&mut script);
    seeds.push(script.build());

    let plain = base64(b"\0smith@bar.example\0token-1");
    let bearer = base64(b"n,a=smith@bar.example,\x01auth=Bearer token-2\x01\x01");
    let xoauth = base64(b"user=smith@bar.example\x01auth=Bearer token-3\x01\x01");
    for (mechanism, response, inline) in [
        ("PLAIN", &plain, true),
        ("OAUTHBEARER", &bearer, false),
        ("XOAUTH2", &xoauth, true),
    ] {
        let mut session = b"EHLO bar.example\r\nAUTH ".to_vec();
        session.extend_from_slice(mechanism.as_bytes());
        session.extend_from_slice(if inline { b" " } else { b"\r\n" });
        session.extend_from_slice(response);
        session.extend_from_slice(
            b"\r\nMAIL FROM:<smith@bar.example> AUTH=<>\r\nRCPT TO:<b@foo.example>\r\n\
              DATA\r\nhello\r\n..dot\r\n.\r\nQUIT\r\n",
        );
        let mut script = Script::new();
        script.byte(0).byte(4).byte(17).piece(&session);
        write_answer(&mut script, None, b"");
        write_answer(&mut script, Some(Kind::Command), b"sent");
        seeds.push(script.build());
    }

    // STARTTLS with a command after it in the same packet, the handshake,
    // and the session again over TLS.
    let mut script = Script::new();
    script.byte(0).byte(0);
    script
        .byte(17)
        .piece(b"EHLO bar.example\r\nSTARTTLS\r\nMAIL FROM:<evil@x.example>\r\n");
    script.byte(7);
    script.byte(17).piece(SESSION);
    answer_session(&mut script);
    seeds.push(script.build());

    // A session written from the input: lines, AUTH answered after the
    // server asks, mail data, STARTTLS with lines after it, words, a long
    // line, and the clock.
    let mut script = Script::new();
    script.byte(0).byte(4);
    script.byte(10).byte(0).byte(0).byte(0);
    script.byte(12).byte(0x09).piece(b"smith").piece(b"token-4");
    script.byte(13).byte(1).piece(b"smith").piece(b"token-4");
    script.byte(10).byte(2).byte(1).byte(0);
    script.byte(11).byte(3).byte(4).byte(0);
    script.byte(10).byte(4).byte(15).byte(0);
    script
        .byte(14)
        .byte(0x05)
        .byte(0)
        .byte(1)
        .byte(6)
        .byte(4)
        .byte(9)
        .piece(b"end");
    write_answer(&mut script, None, b"");
    write_answer(&mut script, Some(Kind::Command), b"done");
    script
        .byte(15)
        .byte(5)
        .byte(15)
        .byte(0)
        .byte(7)
        .byte(15)
        .byte(0);
    script.byte(7);
    script
        .byte(16)
        .byte(6)
        .byte(13)
        .byte(22)
        .byte(0)
        .byte(15)
        .byte(23)
        .byte(0);
    script.byte(18).byte(b'a').byte(10);
    script.byte(4).byte(0xc5);
    seeds.push(script.build());
    seeds
}
