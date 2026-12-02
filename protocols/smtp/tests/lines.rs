//! Mail data whose lines do not end with CRLF, or are too long: the message
//! is read to its end and turned down there, nothing of it is stored, and
//! the session goes on.

mod support;

use support::*;
use zero_rs_smtp::SmtpConfig;
use zr_gateway::{Budget, Carrier};

/// The line that ends a message, with the CRLF that ends the line before.
const END: &[u8] = b"\r\n.\r\n";

/// Content with a CR or an LF that is not part of a CRLF, up to where
/// [`END`] ends the message.
const BARE: [&[u8]; 14] = [
    b"one\ntwo",
    b"\n",
    b"one\n",
    b"one\r\n\ntwo",
    b".\n",
    // `LF . LF` ends nothing, and is no excuse either.
    b"one\n.\ntwo",
    b"one\r\n.\ntwo",
    b"one\n.\r\ntwo",
    b"one\rtwo",
    b"\r",
    b"one\r",
    b"one\r\rtwo",
    b"one\r.\rtwo",
    b"one\r\n.\rtwo",
];

/// `content` followed by the end of the message.
fn ended(content: &[u8]) -> Vec<u8> {
    let mut wire = content.to_vec();
    wire.extend_from_slice(END);
    wire
}

/// `n` bytes of text.
fn text(n: usize) -> Vec<u8> {
    vec![b'x'; n]
}

/// `prefix` followed by `n` bytes of text.
fn line(prefix: &[u8], n: usize) -> Vec<u8> {
    let mut line = prefix.to_vec();
    line.extend(text(n));
    line
}

/// Checks that nothing of the message was stored or submitted, and that
/// the session goes on: the message is gone, and the next one starts with
/// MAIL.
fn assert_dropped(h: &mut Harness, what: &str) {
    assert!(h.gateway.stored.is_empty(), "{what}");
    assert!(h.gateway.messages.is_empty(), "{what}");
    assert_eq!(h.say("RCPT TO:<b@foo.example>"), BAD_SEQUENCE, "{what}");
    assert_eq!(h.say("NOOP"), OK, "{what}");
}

/// Sends `wire`, the content of a message and its end, in the pieces that
/// `cuts` makes, and returns what the server said.
fn send_in_pieces(wire: &[u8], cuts: &[usize]) -> (Harness, String) {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    let mut from = 0;
    for &cut in cuts {
        h.write(&wire[from..cut]);
        from = cut;
    }
    h.write(&wire[from..]);
    let output = h.read();
    (h, output)
}

#[test]
fn a_cr_or_an_lf_on_its_own_turns_the_message_down_at_its_end() {
    for content in BARE {
        let what = format!("{content:?}");
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        h.write(content);
        // Nothing is said before the end.
        assert_eq!(h.read(), "", "{what}");
        assert!(!h.carrier.is_done(), "{what}");
        h.write(END);
        assert_eq!(h.read(), BARE_LINE_ENDING, "{what}");
        assert_dropped(&mut h, &what);
    }
}

#[test]
fn the_end_of_a_message_with_a_bare_cr_or_lf_is_found_however_it_is_split() {
    for content in BARE {
        let mut wire = ended(content);
        wire.extend_from_slice(b"NOOP\r\n");
        for first in 0..=wire.len() {
            for second in first..=wire.len() {
                let what = format!("{content:?} split at {first} and {second}");
                let (mut h, output) = send_in_pieces(&wire, &[first, second]);
                // What follows the end is a command again.
                assert_eq!(output, format!("{BARE_LINE_ENDING}{OK}"), "{what}");
                assert_dropped(&mut h, &what);
            }
        }
    }
}

#[test]
fn a_line_may_be_998_bytes_long_and_no_longer() {
    let taken = [
        (line(b"", 998), line(b"", 998)),
        (line(b"short\r\n", 998), line(b"short\r\n", 998)),
        // A dot that is taken off does not count, and one that stays does.
        (line(b".", 998), line(b"", 998)),
        (line(b"..", 997), line(b".", 997)),
        (line(b"", 0), line(b"", 0)),
    ];
    for (content, kept) in taken {
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        h.write(&ended(&content));
        assert_eq!(h.read(), "", "{} bytes", content.len());
        let (stored, _) = h.settle(accepted());
        let mut expected = kept.clone();
        expected.extend_from_slice(b"\r\n");
        assert_eq!(&stored[..], &expected[..], "{} bytes", content.len());
        assert_eq!(h.read(), ACCEPTED);
    }

    let mut middle = b"short\r\n".to_vec();
    middle.extend(text(999));
    middle.extend_from_slice(b"\r\nshort");
    let refused = [
        line(b"", 999),
        line(b"", 100_000),
        line(b"..", 998),
        line(b".", 999),
        middle,
    ];
    for content in refused {
        let what = format!("{} bytes", content.len());
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        h.write(&content);
        assert_eq!(h.read(), "", "{what}");
        assert!(!h.carrier.is_done(), "{what}");
        h.write(END);
        assert_eq!(h.read(), DATA_LINE_TOO_LONG, "{what}");
        assert_dropped(&mut h, &what);
    }
}

#[test]
fn the_limit_on_a_line_holds_however_the_data_is_split() {
    let cases: [(&[u8], usize, bool); 4] = [
        (b"", 998, true),
        (b"", 999, false),
        (b".", 998, true),
        (b"..", 998, false),
    ];
    for (prefix, n, taken) in cases {
        let content = line(prefix, n);
        let wire = ended(&content);
        let expected = if taken {
            String::new()
        } else {
            DATA_LINE_TOO_LONG.to_string()
        };
        // Every place for one cut, and every pair of places around the end
        // of the long line.
        let mut splits: Vec<Vec<usize>> = (0..=wire.len()).map(|cut| vec![cut]).collect();
        let near = wire.len() - 12;
        for first in near..=wire.len() {
            for second in first..=wire.len() {
                splits.push(vec![first, second]);
            }
        }
        for cuts in splits {
            let what = format!("{} bytes split at {cuts:?}", content.len());
            let (mut h, output) = send_in_pieces(&wire, &cuts);
            assert_eq!(output, expected, "{what}");
            if taken {
                let (stored, _) = h.settle(accepted());
                assert_eq!(stored.len(), n + 2, "{what}");
                assert_eq!(h.read(), ACCEPTED, "{what}");
            } else {
                assert_dropped(&mut h, &what);
            }
        }
    }
}

#[test]
fn a_message_turned_down_for_its_lines_counts_as_an_error() {
    for (content, reply) in [
        (b"one\ntwo".to_vec(), BARE_LINE_ENDING),
        (text(999), DATA_LINE_TOO_LONG),
    ] {
        let mut h = Harness::greeted(SmtpConfig {
            max_errors: 1,
            ..config()
        });
        assert_eq!(h.say("FOO"), UNRECOGNIZED);
        h.envelope("a@bar.example", &["b@foo.example"]);
        h.write(&ended(&content));
        // That was one error too many: the client is told what became of
        // its message, and then that the session is over.
        assert_eq!(h.read(), format!("{reply}{TOO_MANY_ERRORS}"));
        h.assert_ended();
        assert!(h.gateway.stored.is_empty());
    }
}

#[test]
fn a_message_too_large_is_too_large_whatever_its_lines() {
    let mut content = b"one\n".to_vec();
    content.extend(text(1000));
    let mut h = Harness::in_data(
        SmtpConfig {
            max_message_size: 100,
            ..config()
        },
        "a@bar.example",
        &["b@foo.example"],
    );
    h.write(&ended(&content));
    assert_eq!(h.read(), TOO_BIG);
    assert_dropped(&mut h, "too large");
}

#[test]
fn a_bare_cr_or_lf_is_what_the_client_is_told_of_before_a_long_line() {
    let mut before = b"one\n".to_vec();
    before.extend(text(1000));
    let mut after = text(1000);
    after.extend_from_slice(b"\none");
    for content in [before, after] {
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        h.write(&ended(&content));
        assert_eq!(h.read(), BARE_LINE_ENDING);
        assert_dropped(&mut h, "both");
    }
}

#[test]
fn a_message_with_bad_lines_is_turned_down_for_them_rather_than_for_want_of_room() {
    let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
    h.gateway.budget = Budget::new(1000);
    let line = format!("{}\r\n", "x".repeat(398));
    for _ in 0..3 {
        h.write(line.as_bytes());
    }
    // The third line did not fit, and the content was let go. A bare LF
    // comes after.
    assert!(h.gateway.budget.used() < 400);
    h.write(b"one\ntwo");
    h.write(END);
    assert_eq!(h.read(), BARE_LINE_ENDING);
    assert_dropped(&mut h, "no room");
}

#[test]
fn the_content_is_let_go_as_soon_as_a_line_is_found_bad() {
    let good = format!("{}\r\n", "x".repeat(510));
    let long = text(999);
    let bad_ones: [&[u8]; 3] = [b"one\ntwo", b"one\rtwo", &long];
    for bad in bad_ones {
        let what = format!("{} bytes", bad.len());
        let mut h = Harness::in_data(config(), "a@bar.example", &["b@foo.example"]);
        h.gateway.budget = Budget::new(1 << 20);
        let before = h.gateway.budget.used();
        for _ in 0..8 {
            h.write(good.as_bytes());
        }
        assert!(h.gateway.budget.used() >= before + 4096, "{what}");
        // Once the content cannot be taken, none of it is held.
        h.write(bad);
        assert_eq!(h.gateway.budget.used(), before, "{what}");
        for _ in 0..8 {
            h.write(good.as_bytes());
        }
        assert_eq!(h.gateway.budget.used(), before, "{what}");
        h.write(b".\r\n");
        assert_eq!(h.gateway.budget.used(), before, "{what}");
        assert!(h.read().starts_with("554 5.6.0 "), "{what}");
        assert_dropped(&mut h, &what);
    }
}
