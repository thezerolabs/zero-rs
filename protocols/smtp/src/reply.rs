//! The replies the server sends.
//!
//! Each is a three-digit code and, except for the greeting, the replies to
//! HELO and EHLO, the 354 and the 334, an enhanced status code (RFC 3463)
//! before the text.

use zr_core::{Position, Refusal, RefusalCode};

/// The longest reply line, counting its CRLF (RFC 5321 section 4.5.3.1.5).
const MAX_LINE: usize = 512;

/// The answer to STARTTLS. TLS starts once it has been sent (RFC 3207
/// section 4).
pub(crate) const TLS_READY: &[u8] = b"220 2.0.0 Ready to start TLS\r\n";
pub(crate) const OK: &[u8] = b"250 2.0.0 OK\r\n";
pub(crate) const SENDER_OK: &[u8] = b"250 2.1.0 OK\r\n";
pub(crate) const RECIPIENT_OK: &[u8] = b"250 2.1.5 OK\r\n";
pub(crate) const CANNOT_VERIFY: &[u8] =
    b"252 2.5.0 Cannot VRFY user, but will accept message and attempt delivery\r\n";
pub(crate) const AUTH_TAKEN: &[u8] =
    b"235 2.7.0 Credential accepted, checked with each message\r\n";
/// The request for the client's response to AUTH: a challenge with nothing
/// in it (RFC 4954 section 4).
pub(crate) const AUTH_GO_AHEAD: &[u8] = b"334 \r\n";
/// The error for an OAUTHBEARER or XOAUTH2 response of the wrong form: a
/// challenge holding `{"status":"invalid_request"}` in base64, the status
/// alone being all RFC 7628 section 3.2.2 asks for.
pub(crate) const AUTH_BEARER_ERROR: &[u8] = b"334 eyJzdGF0dXMiOiJpbnZhbGlkX3JlcXVlc3QifQ==\r\n";
/// The error for an OAUTHBEARER or XOAUTH2 token the gateway's checks
/// refused: a challenge holding `{"status":"invalid_token"}` in base64.
pub(crate) const AUTH_BEARER_REFUSED: &[u8] = b"334 eyJzdGF0dXMiOiJpbnZhbGlkX3Rva2VuIn0=\r\n";
/// The reply to AUTH when the credential could not be judged for now (RFC
/// 4954 section 6).
pub(crate) const AUTH_TEMPORARY: &[u8] = b"454 4.7.0 Temporary authentication failure\r\n";
pub(crate) const START_INPUT: &[u8] = b"354 Start mail input; end with <CRLF>.<CRLF>\r\n";
pub(crate) const LOCAL_ERROR: &[u8] =
    b"451 4.3.0 Requested action aborted: local error in processing\r\n";
pub(crate) const TOO_MANY_RECIPIENTS: &[u8] = b"452 4.5.3 Too many recipients\r\n";
/// The server's memory budget had no room for the content of a message.
pub(crate) const NO_ROOM: &[u8] = b"452 4.3.1 Insufficient system storage\r\n";
pub(crate) const UNRECOGNIZED: &[u8] = b"500 5.5.2 Syntax error, command unrecognized\r\n";
pub(crate) const BAD_CHARACTER: &[u8] = b"500 5.5.2 Syntax error, invalid character\r\n";
pub(crate) const LINE_TOO_LONG: &[u8] = b"500 5.5.2 Line too long\r\n";
pub(crate) const AUTH_LINE_TOO_LONG: &[u8] =
    b"500 5.5.6 Authentication exchange line is too long\r\n";
pub(crate) const BAD_ARGUMENTS: &[u8] = b"501 5.5.4 Syntax error in parameters or arguments\r\n";
pub(crate) const BAD_SENDER: &[u8] = b"501 5.1.7 Bad sender address syntax\r\n";
pub(crate) const BAD_RECIPIENT: &[u8] = b"501 5.1.3 Bad recipient address syntax\r\n";
pub(crate) const AUTH_NOT_BASE64: &[u8] = b"501 5.5.2 Cannot decode the response\r\n";
pub(crate) const AUTH_CANCELLED: &[u8] = b"501 5.7.0 Authentication cancelled\r\n";
pub(crate) const NOT_IMPLEMENTED: &[u8] = b"502 5.5.1 Command not implemented\r\n";
pub(crate) const BAD_SEQUENCE: &[u8] = b"503 5.5.1 Bad sequence of commands\r\n";
pub(crate) const UNKNOWN_MECHANISM: &[u8] = b"504 5.5.4 Unrecognized authentication type\r\n";
pub(crate) const AUTH_INVALID: &[u8] = b"535 5.7.8 Authentication credentials invalid\r\n";
pub(crate) const TOO_BIG: &[u8] = b"552 5.3.4 Message size exceeds fixed maximum message size\r\n";
/// A message whose content has a CR or an LF that is not part of a CRLF.
pub(crate) const BARE_LINE_ENDING: &[u8] =
    b"554 5.6.0 Message has a CR or LF that is not part of a CRLF\r\n";
/// A message whose content has a line longer than the limit.
pub(crate) const DATA_LINE_TOO_LONG: &[u8] = b"554 5.6.0 Message has a line that is too long\r\n";
pub(crate) const UNKNOWN_PARAMETER: &[u8] =
    b"555 5.5.4 MAIL FROM/RCPT TO parameters not recognized or not implemented\r\n";

/// The reply to a message the application accepted.
pub(crate) fn accepted(position: Position) -> String {
    format!("250 2.0.0 OK {}:{}\r\n", position.partition, position.lsn.0)
}

/// The reply to a message the application rejected, with the text it gave.
pub(crate) fn rejected(text: &[u8]) -> String {
    line("550 5.7.1 ", text, "Message rejected")
}

/// The reply to a message that was refused before the application saw it:
/// a 4yz for what may pass, a 5yz for what will not.
pub(crate) fn refused(refusal: &Refusal) -> String {
    let (head, label) = match refusal.code {
        RefusalCode::Overloaded => ("452 4.3.1 ", "System overloaded, try again later"),
        RefusalCode::RateLimited => ("451 4.3.2 ", "Rate limited, try again later"),
        RefusalCode::Stopped => ("451 4.3.2 ", "Not accepting messages, try again later"),
        RefusalCode::ShuttingDown => ("451 4.3.2 ", "Shutting down, try again later"),
        RefusalCode::Internal
        | RefusalCode::PositionLost
        | RefusalCode::NotCaughtUp
        | RefusalCode::Damaged => ("451 4.3.2 ", "Local error in processing"),
        RefusalCode::TooEarly => ("451 4.3.2 ", "Sent too early, try again"),
        RefusalCode::TooLarge => ("552 5.3.4 ", "Message too big for system"),
        RefusalCode::Unauthorized => ("554 5.7.1 ", "Not authorized"),
        RefusalCode::Forbidden => ("554 5.7.1 ", "Not permitted"),
        RefusalCode::BadMessage => ("554 5.7.1 ", "Message not acceptable"),
        RefusalCode::NotFound => ("554 5.7.1 ", "No such destination"),
        RefusalCode::Unsupported => ("554 5.7.1 ", "Not supported"),
        RefusalCode::NotLeader => ("451 4.3.2 ", "Not the primary, try again later"),
        RefusalCode::Unavailable => ("451 4.3.2 ", "Not available here now, try again later"),
        RefusalCode::Moved => ("451 4.3.2 ", "Key moved, try again later"),
        RefusalCode::Unknown => ("451 4.3.2 ", "Refused, try again later"),
        _ => ("451 4.3.2 ", "Refused, try again later"),
    };
    labelled(head, label, refusal)
}

/// The reply to RCPT for a recipient the gateway's checks refused. What may
/// pass gets the 4yz a refused message gets. What will not gets a 550, the
/// code RCPT has for it (RFC 5321 section 4.3.2), or a 530 where nobody is
/// allowed without a credential and the client gave none (RFC 4954 section
/// 6). `credential` says whether the session has one.
pub(crate) fn recipient_refused(refusal: &Refusal, credential: bool) -> String {
    let (head, label) = match refusal.code {
        RefusalCode::NotFound => ("550 5.1.1 ", "No such recipient"),
        RefusalCode::Unauthorized if !credential => ("530 5.7.0 ", "Authentication required"),
        RefusalCode::Unauthorized => ("550 5.7.1 ", "Not authorized"),
        RefusalCode::Forbidden => ("550 5.7.1 ", "Not permitted"),
        RefusalCode::BadMessage => ("550 5.7.1 ", "Recipient not acceptable"),
        RefusalCode::Unsupported => ("550 5.7.1 ", "Not supported"),
        _ => return refused(refusal),
    };
    labelled(head, label, refusal)
}

/// Whether what was refused may pass if the client comes again: the codes
/// [`refused`] answers with a 4yz.
pub(crate) fn may_pass(code: RefusalCode) -> bool {
    matches!(
        code,
        RefusalCode::Overloaded
            | RefusalCode::RateLimited
            | RefusalCode::Stopped
            | RefusalCode::ShuttingDown
            | RefusalCode::Internal
            | RefusalCode::TooEarly
            | RefusalCode::NotLeader
            | RefusalCode::Unavailable
            | RefusalCode::Moved
            | RefusalCode::Unknown
    )
}

/// A reply that starts with `head` and `label` and goes on with the text
/// the refusal came with, if it has one.
fn labelled(head: &str, label: &str, refusal: &Refusal) -> String {
    if refusal.detail.is_empty() {
        return format!("{head}{label}\r\n");
    }
    let head = format!("{head}{label}: ");
    line(&head, refusal.detail.as_bytes(), "")
}

/// One reply line: `head`, then `text` made safe, then CRLF. `fallback`
/// stands in for a text with nothing printable in it.
///
/// A reply line is printable ASCII and at most 512 bytes long. A tab, a CR
/// or an LF in the text becomes a space, any other control character or
/// character outside ASCII becomes a question mark, and what does not fit
/// is cut off.
fn line(head: &str, text: &[u8], fallback: &str) -> String {
    let room = MAX_LINE.saturating_sub(head.len() + 2);
    let mut safe = String::with_capacity(text.len().min(room));
    for &byte in text {
        if safe.len() == room {
            break;
        }
        match byte {
            0x20..=0x7e => safe.push(char::from(byte)),
            b'\t' | b'\r' | b'\n' => safe.push(' '),
            // The later bytes of a character outside ASCII: its first byte
            // has already become a question mark.
            0x80..=0xbf => {}
            _ => safe.push('?'),
        }
    }
    let safe = safe.trim_matches(' ');
    let text = if safe.is_empty() { fallback } else { safe };
    let mut reply = String::with_capacity(head.len() + text.len() + 2);
    reply.push_str(head);
    reply.push_str(text);
    // A head that ends in a separator has nothing to separate from.
    if text.is_empty() {
        reply.truncate(reply.trim_end_matches([' ', ':']).len());
    }
    reply.push_str("\r\n");
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::Lsn;

    /// Whether `reply` is one well-formed reply line.
    fn well_formed(reply: &str) -> bool {
        let Some(text) = reply.strip_suffix("\r\n") else {
            return false;
        };
        let bytes = text.as_bytes();
        reply.len() <= 512
            && bytes.len() >= 4
            && (b'2'..=b'5').contains(&bytes[0])
            && (b'0'..=b'5').contains(&bytes[1])
            && bytes[2].is_ascii_digit()
            && bytes[3] == b' '
            && bytes[4..].iter().all(|b| (0x20..=0x7e).contains(b))
    }

    #[test]
    fn the_fixed_replies_are_well_formed() {
        for reply in [
            TLS_READY,
            OK,
            SENDER_OK,
            RECIPIENT_OK,
            CANNOT_VERIFY,
            START_INPUT,
            LOCAL_ERROR,
            TOO_MANY_RECIPIENTS,
            UNRECOGNIZED,
            BAD_CHARACTER,
            LINE_TOO_LONG,
            BAD_ARGUMENTS,
            BAD_SENDER,
            BAD_RECIPIENT,
            NOT_IMPLEMENTED,
            BAD_SEQUENCE,
            TOO_BIG,
            BARE_LINE_ENDING,
            DATA_LINE_TOO_LONG,
            UNKNOWN_PARAMETER,
            AUTH_TAKEN,
            AUTH_GO_AHEAD,
            AUTH_BEARER_ERROR,
            AUTH_BEARER_REFUSED,
            AUTH_TEMPORARY,
            AUTH_LINE_TOO_LONG,
            AUTH_NOT_BASE64,
            AUTH_CANCELLED,
            UNKNOWN_MECHANISM,
            AUTH_INVALID,
        ] {
            let reply = std::str::from_utf8(reply).unwrap();
            assert!(well_formed(reply), "{reply:?}");
            // The enhanced status code has the class of the reply code.
            if !reply.starts_with("354") && !reply.starts_with("334") {
                let class = &reply[..1];
                assert_eq!(&reply[4..5], class, "{reply:?}");
                assert_eq!(&reply[5..6], ".", "{reply:?}");
            }
        }
    }

    #[test]
    fn accepted_gives_the_position() {
        let at = Position {
            partition: 3,
            lsn: Lsn(1042),
        };
        assert_eq!(accepted(at), "250 2.0.0 OK 3:1042\r\n");
        let last = Position {
            partition: u32::MAX,
            lsn: Lsn(u64::MAX),
        };
        assert_eq!(
            accepted(last),
            "250 2.0.0 OK 4294967295:18446744073709551615\r\n"
        );
        assert!(well_formed(&accepted(last)));
    }

    #[test]
    fn rejection_text_is_made_safe() {
        assert_eq!(rejected(b"mailbox full"), "550 5.7.1 mailbox full\r\n");
        assert_eq!(rejected(b""), "550 5.7.1 Message rejected\r\n");
        assert_eq!(rejected(b" \r\n\t "), "550 5.7.1 Message rejected\r\n");
        assert_eq!(
            rejected(b"no\r\n250 2.0.0 OK\r\n"),
            "550 5.7.1 no  250 2.0.0 OK\r\n"
        );
        assert_eq!(rejected(b"a\tb\x00c\x7fd"), "550 5.7.1 a b?c?d\r\n");
        assert_eq!(
            rejected("bo\u{ee}te pleine \u{2014} d\u{e9}sol\u{e9}".as_bytes()),
            "550 5.7.1 bo?te pleine ? d?sol?\r\n"
        );
        assert_eq!(rejected(b"\xff\xfe\x80ok"), "550 5.7.1 ??ok\r\n");
        assert_eq!(
            rejected(b"{\"error\":\"no\"}"),
            "550 5.7.1 {\"error\":\"no\"}\r\n"
        );
    }

    #[test]
    fn a_long_rejection_text_is_cut_to_fit_a_reply_line() {
        let reply = rejected(&[b'x'; 5000]);
        assert_eq!(reply.len(), 512);
        assert!(well_formed(&reply));
        let reply = rejected(&[b'\n'; 5000]);
        assert_eq!(reply, "550 5.7.1 Message rejected\r\n");
        let mut text = vec![b' '; 600];
        text.extend_from_slice(b"late");
        assert_eq!(rejected(&text), "550 5.7.1 Message rejected\r\n");
    }

    #[test]
    fn refusals_that_may_pass_get_a_4yz() {
        for (code, head) in [
            (RefusalCode::Overloaded, "452 4.3.1 "),
            (RefusalCode::RateLimited, "451 4.3.2 "),
            (RefusalCode::Stopped, "451 4.3.2 "),
            (RefusalCode::ShuttingDown, "451 4.3.2 "),
            (RefusalCode::Internal, "451 4.3.2 "),
            (RefusalCode::TooEarly, "451 4.3.2 "),
        ] {
            let reply = refused(&Refusal::new(code, ""));
            assert!(reply.starts_with(head), "{reply:?}");
            assert!(well_formed(&reply), "{reply:?}");
        }
    }

    #[test]
    fn a_refused_recipient_gets_a_code_rcpt_has_and_a_4yz_exactly_where_it_may_pass() {
        for (code, head) in [
            (RefusalCode::NotFound, "550 5.1.1 "),
            (RefusalCode::Unauthorized, "550 5.7.1 "),
            (RefusalCode::Forbidden, "550 5.7.1 "),
            (RefusalCode::BadMessage, "550 5.7.1 "),
            (RefusalCode::Unsupported, "550 5.7.1 "),
            (RefusalCode::TooLarge, "552 5.3.4 "),
            (RefusalCode::Overloaded, "452 4.3.1 "),
            (RefusalCode::RateLimited, "451 4.3.2 "),
            (RefusalCode::Stopped, "451 4.3.2 "),
            (RefusalCode::ShuttingDown, "451 4.3.2 "),
            (RefusalCode::Internal, "451 4.3.2 "),
            (RefusalCode::TooEarly, "451 4.3.2 "),
            (RefusalCode::NotLeader, "451 4.3.2 "),
            (RefusalCode::Unavailable, "451 4.3.2 "),
            (RefusalCode::Moved, "451 4.3.2 "),
            (RefusalCode::Unknown, "451 4.3.2 "),
        ] {
            let reply = recipient_refused(&Refusal::new(code, "why"), true);
            assert!(reply.starts_with(head), "{reply:?}");
            assert!(reply.ends_with(": why\r\n"), "{reply:?}");
            assert!(well_formed(&reply), "{reply:?}");
            assert_eq!(may_pass(code), reply.starts_with('4'), "{code:?}");
            // The same holds of a refused message.
            let message = refused(&Refusal::new(code, ""));
            assert_eq!(may_pass(code), message.starts_with('4'), "{code:?}");
        }
        // With no credential, a client that is not authorized is asked for
        // one.
        let reply = recipient_refused(&Refusal::new(RefusalCode::Unauthorized, ""), false);
        assert_eq!(reply, "530 5.7.0 Authentication required\r\n");
    }

    #[test]
    fn a_replica_that_is_not_the_primary_and_a_code_from_a_newer_server_get_a_4yz() {
        for code in [
            RefusalCode::NotLeader,
            RefusalCode::Unavailable,
            RefusalCode::Moved,
            RefusalCode::Unknown,
        ] {
            let reply = refused(&Refusal::new(code, ""));
            assert!(reply.starts_with("451 4.3.2 "), "{reply:?}");
            assert!(well_formed(&reply), "{reply:?}");
        }
    }

    #[test]
    fn refusals_that_will_not_pass_get_a_5yz() {
        for (code, head) in [
            (RefusalCode::TooLarge, "552 5.3.4 "),
            (RefusalCode::Unauthorized, "554 5.7.1 "),
            (RefusalCode::Forbidden, "554 5.7.1 "),
            (RefusalCode::BadMessage, "554 5.7.1 "),
            (RefusalCode::NotFound, "554 5.7.1 "),
            (RefusalCode::Unsupported, "554 5.7.1 "),
        ] {
            let reply = refused(&Refusal::new(code, ""));
            assert!(reply.starts_with(head), "{reply:?}");
            assert!(well_formed(&reply), "{reply:?}");
        }
    }

    #[test]
    fn a_refusal_carries_its_detail() {
        assert_eq!(
            refused(&Refusal::new(RefusalCode::Forbidden, "sender is blocked")),
            "554 5.7.1 Not permitted: sender is blocked\r\n"
        );
        assert_eq!(
            refused(&Refusal::overloaded(250)),
            "452 4.3.1 System overloaded, try again later\r\n"
        );
        assert_eq!(
            refused(&Refusal::new(RefusalCode::Internal, "line one\r\nline two")),
            "451 4.3.2 Local error in processing: line one  line two\r\n"
        );
        // A detail with nothing printable in it is left out.
        assert_eq!(
            refused(&Refusal::new(RefusalCode::Internal, "\r\n")),
            "451 4.3.2 Local error in processing\r\n"
        );
        let long = refused(&Refusal::new(RefusalCode::TooLarge, "x".repeat(5000)));
        assert_eq!(long.len(), 512);
        assert!(well_formed(&long));
    }
}
