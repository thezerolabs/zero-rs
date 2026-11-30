//! Command lines: the verb and its arguments (RFC 5321 section 4.1.1).

use crate::address::{self, PathKind};
use crate::auth::Mechanism;

/// A command line that was understood.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command<'a> {
    /// `HELO`, with the name the client gave itself.
    Helo(&'a [u8]),
    /// `EHLO`, with the name the client gave itself.
    Ehlo(&'a [u8]),
    /// `MAIL FROM:`.
    Mail {
        /// The sender's mailbox, empty for the null reverse-path.
        from: &'a [u8],
        /// The message size the client declared with `SIZE=`.
        size: Option<u64>,
    },
    /// `RCPT TO:`, with the recipient's mailbox.
    Rcpt(&'a [u8]),
    /// `DATA`.
    Data,
    /// `RSET`.
    Rset,
    /// `NOOP`.
    Noop,
    /// `QUIT`.
    Quit,
    /// `VRFY`.
    Vrfy,
    /// `AUTH`, with the mechanism and the initial response if the client
    /// gave one.
    Auth(Mechanism, Option<&'a [u8]>),
    /// `STARTTLS`.
    StartTls,
}

/// What a connection offers beyond the commands every connection has.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Offers {
    /// AUTH, and the AUTH parameter of MAIL.
    pub(crate) auth: bool,
    /// STARTTLS.
    pub(crate) start_tls: bool,
}

/// Why a command line was not understood.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CommandError {
    /// The line holds a byte that is not printable ASCII.
    BadCharacter,
    /// The verb is not one this server knows.
    Unknown,
    /// The verb is known and not offered.
    NotImplemented,
    /// The arguments do not have the form the command needs.
    BadArguments,
    /// The reverse-path of MAIL is malformed.
    BadSender,
    /// The forward-path of RCPT is malformed.
    BadRecipient,
    /// A MAIL or RCPT parameter this server does not have.
    UnknownParameter,
    /// AUTH with a mechanism that is not offered.
    UnknownMechanism,
}

/// Reads one command line. `line` is the line without its CRLF. `offers`
/// says what the connection offers: where it does not offer AUTH, AUTH is a
/// command that is not offered and MAIL has no AUTH parameter, and where it
/// does not offer STARTTLS, STARTTLS is not offered either.
pub(crate) fn parse(line: &[u8], offers: Offers) -> Result<Command<'_>, CommandError> {
    if !line.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(CommandError::BadCharacter);
    }
    let (verb, rest) = match line.iter().position(|&b| b == b' ') {
        Some(space) => (&line[..space], Some(&line[space + 1..])),
        None => (line, None),
    };
    let is = |name: &str| verb.eq_ignore_ascii_case(name.as_bytes());
    if is("HELO") || is("EHLO") {
        // Text after the name is allowed for and ignored, as section 4.1.1.1
        // advises.
        let name = rest.unwrap_or_default();
        let name = name.split(|&b| b == b' ').next().unwrap_or_default();
        if !address::is_host(name) {
            return Err(CommandError::BadArguments);
        }
        return Ok(if is("HELO") {
            Command::Helo(name)
        } else {
            Command::Ehlo(name)
        });
    }
    if is("MAIL") {
        let rest = strip_keyword(rest, b"FROM:").ok_or(CommandError::BadArguments)?;
        let path = address::parse_path(rest, PathKind::Reverse).ok_or(CommandError::BadSender)?;
        let size = mail_parameters(&rest[path.len..], offers.auth)?;
        return Ok(Command::Mail {
            from: path.mailbox,
            size,
        });
    }
    if is("RCPT") {
        let rest = strip_keyword(rest, b"TO:").ok_or(CommandError::BadArguments)?;
        let path =
            address::parse_path(rest, PathKind::Forward).ok_or(CommandError::BadRecipient)?;
        // No extension that gives RCPT a parameter is offered.
        if parameters(&rest[path.len..])?.next().is_some() {
            return Err(CommandError::UnknownParameter);
        }
        return Ok(Command::Rcpt(path.mailbox));
    }
    let bare = |command| match rest {
        None => Ok(command),
        Some(_) => Err(CommandError::BadArguments),
    };
    if is("DATA") {
        return bare(Command::Data);
    }
    if is("RSET") {
        return bare(Command::Rset);
    }
    if is("QUIT") {
        return bare(Command::Quit);
    }
    if is("NOOP") {
        return Ok(Command::Noop);
    }
    if is("VRFY") {
        return match rest {
            Some(argument) if !argument.is_empty() => Ok(Command::Vrfy),
            _ => Err(CommandError::BadArguments),
        };
    }
    if is("STARTTLS") && offers.start_tls {
        return bare(Command::StartTls);
    }
    if is("AUTH") && offers.auth {
        return auth(rest);
    }
    let not_offered = [
        "EXPN", "HELP", "STARTTLS", "AUTH", "SEND", "SOML", "SAML", "TURN",
    ];
    if not_offered.iter().any(|name| is(name)) {
        return Err(CommandError::NotImplemented);
    }
    Err(CommandError::Unknown)
}

/// Reads the arguments of AUTH (RFC 4954 section 4): the mechanism and, if
/// the client gave one, the initial response, with one space before each.
/// PLAIN, OAUTHBEARER and XOAUTH2 are offered.
fn auth(rest: Option<&[u8]>) -> Result<Command<'_>, CommandError> {
    let rest = rest.ok_or(CommandError::BadArguments)?;
    let (mechanism, initial) = match rest.iter().position(|&b| b == b' ') {
        Some(space) => (&rest[..space], Some(&rest[space + 1..])),
        None => (rest, None),
    };
    let bad_initial = initial.is_some_and(|initial| initial.is_empty() || initial.contains(&b' '));
    if mechanism.is_empty() || bad_initial {
        return Err(CommandError::BadArguments);
    }
    let mechanism = Mechanism::named(mechanism).ok_or(CommandError::UnknownMechanism)?;
    Ok(Command::Auth(mechanism, initial))
}

/// Whether `value` is xtext (RFC 3461 section 4): printable ASCII other than
/// `+` and `=`, and `+` followed by two upper-case hex digits.
fn is_xtext(value: &[u8]) -> bool {
    let hex = |b: &u8| b.is_ascii_digit() || (b'A'..=b'F').contains(b);
    let mut rest = value;
    while let Some((&first, tail)) = rest.split_first() {
        rest = match first {
            b'+' if tail.len() >= 2 && tail[..2].iter().all(hex) => &tail[2..],
            b'!'..=b'~' if first != b'+' && first != b'=' => tail,
            _ => return false,
        };
    }
    true
}

/// Takes `FROM:` or `TO:` off the front of a command's arguments, in any
/// mix of upper and lower case.
fn strip_keyword<'a>(rest: Option<&'a [u8]>, keyword: &[u8]) -> Option<&'a [u8]> {
    let rest = rest?;
    let head = rest.get(..keyword.len())?;
    head.eq_ignore_ascii_case(keyword)
        .then(|| &rest[keyword.len()..])
}

/// Splits a parameter into its keyword and its value, if it has one.
fn split_parameter(parameter: &[u8]) -> (&[u8], Option<&[u8]>) {
    match parameter.iter().position(|&b| b == b'=') {
        Some(equals) => (&parameter[..equals], Some(&parameter[equals + 1..])),
        None => (parameter, None),
    }
}

/// Whether a parameter has the form of RFC 5321 section 4.1.2: a keyword of
/// letters, digits and hyphens that does not start with a hyphen, and a
/// value, if there is one, that is not empty and holds no `=`.
fn well_formed(parameter: &[u8]) -> bool {
    let (keyword, value) = split_parameter(parameter);
    keyword.first().is_some_and(u8::is_ascii_alphanumeric)
        && keyword
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        && value.is_none_or(|value| !value.is_empty() && !value.contains(&b'='))
}

/// Splits what follows a path into its parameters and checks their form.
/// There must be one space before each parameter and nothing after the last.
fn parameters(tail: &[u8]) -> Result<impl Iterator<Item = (&[u8], Option<&[u8]>)>, CommandError> {
    let list = match tail.split_first() {
        None => None,
        Some((b' ', list)) => Some(list),
        Some(_) => return Err(CommandError::BadArguments),
    };
    if let Some(list) = list
        && !list.split(|&b| b == b' ').all(well_formed)
    {
        return Err(CommandError::BadArguments);
    }
    Ok(list
        .into_iter()
        .flat_map(|list| list.split(|&b| b == b' '))
        .map(split_parameter))
}

/// Reads the parameters of MAIL. `offers_auth` says whether AUTH is one.
/// Returns the declared size, if one was given.
fn mail_parameters(tail: &[u8], offers_auth: bool) -> Result<Option<u64>, CommandError> {
    let mut size = None;
    let mut body = false;
    let mut auth = false;
    for (keyword, value) in parameters(tail)? {
        if keyword.eq_ignore_ascii_case(b"SIZE") {
            let digits = value.ok_or(CommandError::BadArguments)?;
            let valid = digits.len() <= 20 && digits.iter().all(u8::is_ascii_digit);
            if !valid || size.is_some() {
                return Err(CommandError::BadArguments);
            }
            // Twenty digits can be more than fits. That is too large for any
            // limit, which is all that matters about it.
            let declared = digits.iter().fold(0u64, |n, &d| {
                n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
            });
            size = Some(declared);
        } else if keyword.eq_ignore_ascii_case(b"BODY") {
            let kind = value.ok_or(CommandError::BadArguments)?;
            let known =
                kind.eq_ignore_ascii_case(b"7BIT") || kind.eq_ignore_ascii_case(b"8BITMIME");
            if !known || body {
                return Err(CommandError::BadArguments);
            }
            body = true;
        } else if offers_auth && keyword.eq_ignore_ascii_case(b"AUTH") {
            // Who first sent the message (RFC 4954 section 5). Nothing is
            // passed on from here, so its form is checked and that is all.
            let sender = value.ok_or(CommandError::BadArguments)?;
            if !is_xtext(sender) || auth {
                return Err(CommandError::BadArguments);
            }
            auth = true;
        } else {
            return Err(CommandError::UnknownParameter);
        }
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a connection that runs over TLS offers.
    const AUTH: Offers = Offers {
        auth: true,
        start_tls: false,
    };

    /// What a plain connection that can start TLS offers.
    const TLS: Offers = Offers {
        auth: false,
        start_tls: true,
    };

    /// The command on a connection that offers neither AUTH nor STARTTLS.
    fn ok(line: &str) -> Command<'_> {
        parse(line.as_bytes(), Offers::default()).unwrap_or_else(|e| panic!("{line}: {e:?}"))
    }

    /// The error on a connection that offers neither.
    fn err(line: &str) -> CommandError {
        match parse(line.as_bytes(), Offers::default()) {
            Ok(command) => panic!("{line}: {command:?}"),
            Err(e) => e,
        }
    }

    /// The outcome on a connection that offers AUTH.
    fn with_auth(line: &str) -> Result<Command<'_>, CommandError> {
        parse(line.as_bytes(), AUTH)
    }

    #[test]
    fn hello() {
        assert_eq!(ok("EHLO client.example"), Command::Ehlo(b"client.example"));
        assert_eq!(ok("ehlo client.example"), Command::Ehlo(b"client.example"));
        assert_eq!(ok("HELO client.example"), Command::Helo(b"client.example"));
        assert_eq!(ok("HeLo [192.0.2.1]"), Command::Helo(b"[192.0.2.1]"));
        assert_eq!(
            ok("EHLO [IPv6:2001:db8::1]"),
            Command::Ehlo(b"[IPv6:2001:db8::1]")
        );
        // Text after the name is ignored.
        assert_eq!(
            ok("EHLO [192.0.2.1] my laptop"),
            Command::Ehlo(b"[192.0.2.1]")
        );
        for bad in [
            "EHLO",
            "EHLO ",
            "HELO",
            "EHLO  client.example",
            "EHLO client_one.example",
            "EHLO -client.example",
            "EHLO [1.2.3]",
            "EHLO <client.example>",
        ] {
            assert_eq!(err(bad), CommandError::BadArguments, "{bad}");
        }
    }

    #[test]
    fn mail() {
        let plain = |from: &'static str| Command::Mail {
            from: from.as_bytes(),
            size: None,
        };
        assert_eq!(ok("MAIL FROM:<a@b.example>"), plain("a@b.example"));
        assert_eq!(ok("mail from:<a@b.example>"), plain("a@b.example"));
        assert_eq!(ok("Mail From:<>"), plain(""));
        assert_eq!(
            ok("MAIL FROM:<@x.example:a@b.example>"),
            plain("a@b.example")
        );
        assert_eq!(
            ok("MAIL FROM:<A.b@B.example> BODY=8BITMIME"),
            plain("A.b@B.example")
        );
        assert_eq!(
            ok("MAIL FROM:<a@b.example> body=7bit"),
            plain("a@b.example")
        );
        assert_eq!(
            ok("MAIL FROM:<a@b.example> SIZE=1000"),
            Command::Mail {
                from: b"a@b.example",
                size: Some(1000)
            }
        );
        assert_eq!(
            ok("MAIL FROM:<> size=0 BODY=8BITMIME"),
            Command::Mail {
                from: b"",
                size: Some(0)
            }
        );
        assert_eq!(
            ok("MAIL FROM:<a@b.example> BODY=7BIT SIZE=18446744073709551615"),
            Command::Mail {
                from: b"a@b.example",
                size: Some(u64::MAX)
            }
        );
        // More than fits is as large as can be said.
        assert_eq!(
            ok("MAIL FROM:<a@b.example> SIZE=99999999999999999999"),
            Command::Mail {
                from: b"a@b.example",
                size: Some(u64::MAX)
            }
        );
    }

    #[test]
    fn mail_with_bad_arguments() {
        for bad in [
            "MAIL",
            "MAIL ",
            "MAIL FROM",
            "MAIL FROM <a@b.example>",
            "MAIL  FROM:<a@b.example>",
            "MAIL TO:<a@b.example>",
            "MAIL FROM:<a@b.example>SIZE=1",
            "MAIL FROM:<a@b.example> ",
            "MAIL FROM:<a@b.example>  SIZE=1",
            "MAIL FROM:<a@b.example> SIZE=1 ",
            "MAIL FROM:<a@b.example> SIZE=1  BODY=7BIT",
            "MAIL FROM:<a@b.example> SIZE",
            "MAIL FROM:<a@b.example> SIZE=",
            "MAIL FROM:<a@b.example> SIZE=12x",
            "MAIL FROM:<a@b.example> SIZE=-1",
            "MAIL FROM:<a@b.example> SIZE=1=2",
            "MAIL FROM:<a@b.example> SIZE=123456789012345678901",
            "MAIL FROM:<a@b.example> SIZE=1 SIZE=1",
            "MAIL FROM:<a@b.example> BODY",
            "MAIL FROM:<a@b.example> BODY=BINARYMIME",
            "MAIL FROM:<a@b.example> BODY=7BIT BODY=7BIT",
            "MAIL FROM:<a@b.example> =1",
            "MAIL FROM:<a@b.example> -X=1",
            "MAIL FROM:<a@b.example> X_Y=1",
        ] {
            assert_eq!(err(bad), CommandError::BadArguments, "{bad}");
        }
        for bad in [
            "MAIL FROM:",
            "MAIL FROM: <a@b.example>",
            "MAIL FROM:a@b.example",
            "MAIL FROM:<a@b.example",
            "MAIL FROM:<a@>",
            "MAIL FROM:<Postmaster>",
            "MAIL FROM:<a b@c.example>",
        ] {
            assert_eq!(err(bad), CommandError::BadSender, "{bad}");
        }
        for unknown in [
            "MAIL FROM:<a@b.example> SMTPUTF8",
            "MAIL FROM:<a@b.example> RET=HDRS",
            "MAIL FROM:<a@b.example> SIZE=1 ENVID=x",
            "MAIL FROM:<a@b.example> AUTH=<>",
        ] {
            assert_eq!(err(unknown), CommandError::UnknownParameter, "{unknown}");
        }
    }

    #[test]
    fn rcpt() {
        assert_eq!(ok("RCPT TO:<a@b.example>"), Command::Rcpt(b"a@b.example"));
        assert_eq!(ok("rcpt to:<a@b.example>"), Command::Rcpt(b"a@b.example"));
        assert_eq!(ok("RCPT TO:<Postmaster>"), Command::Rcpt(b"Postmaster"));
        assert_eq!(
            ok("RCPT TO:<@hosta.int,@jkl.org:userc@d.bar.org>"),
            Command::Rcpt(b"userc@d.bar.org")
        );
        assert_eq!(
            ok("RCPT TO:<\"a b\"@[192.0.2.1]>"),
            Command::Rcpt(b"\"a b\"@[192.0.2.1]")
        );
        for bad in [
            "RCPT",
            "RCPT TO",
            "RCPT TO <a@b.example>",
            "RCPT FROM:<a@b.example>",
            "RCPT TO:<a@b.example> ",
            "RCPT TO:<a@b.example>x",
            "RCPT TO:<a@b.example> =x",
        ] {
            assert_eq!(err(bad), CommandError::BadArguments, "{bad}");
        }
        for bad in [
            "RCPT TO:",
            "RCPT TO:<>",
            "RCPT TO: <a@b.example>",
            "RCPT TO:a@b.example",
            "RCPT TO:<a>",
            "RCPT TO:<a@b_c.example>",
        ] {
            assert_eq!(err(bad), CommandError::BadRecipient, "{bad}");
        }
        for unknown in [
            "RCPT TO:<a@b.example> NOTIFY=NEVER",
            "RCPT TO:<a@b.example> SIZE=1",
            "RCPT TO:<a@b.example> ORCPT=rfc822;a@b.example",
        ] {
            assert_eq!(err(unknown), CommandError::UnknownParameter, "{unknown}");
        }
    }

    #[test]
    fn commands_without_arguments() {
        assert_eq!(ok("DATA"), Command::Data);
        assert_eq!(ok("data"), Command::Data);
        assert_eq!(ok("RSET"), Command::Rset);
        assert_eq!(ok("rSeT"), Command::Rset);
        assert_eq!(ok("QUIT"), Command::Quit);
        assert_eq!(ok("quit"), Command::Quit);
        for bad in [
            "DATA ", "DATA now", "RSET ", "RSET all", "QUIT ", "QUIT now",
        ] {
            assert_eq!(err(bad), CommandError::BadArguments, "{bad}");
        }
    }

    #[test]
    fn noop_and_vrfy() {
        assert_eq!(ok("NOOP"), Command::Noop);
        assert_eq!(ok("noop"), Command::Noop);
        assert_eq!(ok("NOOP "), Command::Noop);
        assert_eq!(ok("NOOP anything at all"), Command::Noop);
        assert_eq!(ok("VRFY someone"), Command::Vrfy);
        assert_eq!(ok("vrfy <a@b.example>"), Command::Vrfy);
        assert_eq!(err("VRFY"), CommandError::BadArguments);
        assert_eq!(err("VRFY "), CommandError::BadArguments);
    }

    #[test]
    fn commands_not_offered() {
        for line in [
            "EXPN list",
            "HELP",
            "help mail",
            "STARTTLS",
            "AUTH PLAIN AGFiYwBkZWY=",
            "SEND FROM:<a@b.example>",
            "SOML FROM:<a@b.example>",
            "SAML FROM:<a@b.example>",
            "TURN",
        ] {
            assert_eq!(err(line), CommandError::NotImplemented, "{line}");
        }
    }

    #[test]
    fn auth_where_it_is_offered() {
        let plain = |initial| Ok(Command::Auth(Mechanism::Plain, initial));
        assert_eq!(with_auth("AUTH PLAIN"), plain(None));
        assert_eq!(with_auth("auth plain"), plain(None));
        assert_eq!(
            with_auth("AUTH PLAIN AGFiYwBkZWY="),
            plain(Some(b"AGFiYwBkZWY="))
        );
        assert_eq!(with_auth("AUTH PLAIN ="), plain(Some(b"=")));
        // The response is read later: here it is only a word.
        assert_eq!(with_auth("AUTH PLAIN !"), plain(Some(b"!")));
        assert_eq!(
            with_auth("AUTH OAUTHBEARER"),
            Ok(Command::Auth(Mechanism::OAuthBearer, None))
        );
        assert_eq!(
            with_auth("auth xoauth2 abc"),
            Ok(Command::Auth(Mechanism::XOAuth2, Some(b"abc")))
        );
        for line in [
            "AUTH",
            "AUTH ",
            "AUTH  PLAIN",
            "AUTH PLAIN ",
            "AUTH PLAIN a b",
        ] {
            assert_eq!(with_auth(line), Err(CommandError::BadArguments), "{line:?}");
        }
        for line in [
            "AUTH LOGIN",
            "AUTH CRAM-MD5 abc",
            "AUTH PLAINX",
            "AUTH XOAUTH abc",
            "AUTH OAUTHBEARER-PLUS abc",
        ] {
            assert_eq!(
                with_auth(line),
                Err(CommandError::UnknownMechanism),
                "{line}"
            );
        }
        // The other commands read as they do anywhere else.
        assert_eq!(with_auth("STARTTLS"), Err(CommandError::NotImplemented));
        assert_eq!(with_auth("NOOP"), Ok(Command::Noop));
    }

    #[test]
    fn mail_takes_an_auth_parameter_where_auth_is_offered() {
        let plain = Ok(Command::Mail {
            from: b"a@b.example",
            size: None,
        });
        for line in [
            "MAIL FROM:<a@b.example> AUTH=<>",
            "MAIL FROM:<a@b.example> auth=a+2Bb@b.example",
            "MAIL FROM:<a@b.example> AUTH=+2B+3D",
        ] {
            assert_eq!(with_auth(line), plain, "{line}");
        }
        assert_eq!(
            with_auth("MAIL FROM:<a@b.example> SIZE=7 AUTH=<> BODY=7BIT"),
            Ok(Command::Mail {
                from: b"a@b.example",
                size: Some(7),
            })
        );
        for line in [
            "MAIL FROM:<a@b.example> AUTH",
            "MAIL FROM:<a@b.example> AUTH=a+2b",
            "MAIL FROM:<a@b.example> AUTH=a+2",
            "MAIL FROM:<a@b.example> AUTH=a+",
            "MAIL FROM:<a@b.example> AUTH=<> AUTH=<>",
        ] {
            assert_eq!(with_auth(line), Err(CommandError::BadArguments), "{line}");
        }
        // Where AUTH is not offered, neither is the parameter.
        assert_eq!(
            err("MAIL FROM:<a@b.example> AUTH=<>"),
            CommandError::UnknownParameter
        );
        // RCPT has no parameter either way.
        assert_eq!(
            with_auth("RCPT TO:<a@b.example> AUTH=<>"),
            Err(CommandError::UnknownParameter)
        );
    }

    #[test]
    fn xtext() {
        for good in ["", "<>", "a@b.example", "+2B", "a+3Db", "!~"] {
            assert!(is_xtext(good.as_bytes()), "{good}");
        }
        for bad in ["+", "+2", "+2b", "+G0", "a=b", "a b", "caf\u{e9}"] {
            assert!(!is_xtext(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn unknown_commands() {
        for line in [
            "",
            " ",
            " EHLO client.example",
            "FOO",
            "XYZZY 1 2 3",
            "MAILFROM:<a@b.example>",
            "DATAX",
            "BDAT 10 LAST",
            "GET / HTTP/1.1",
            "EHLO.",
        ] {
            assert_eq!(err(line), CommandError::Unknown, "{line:?}");
        }
    }

    #[test]
    fn starttls_where_it_is_offered() {
        assert_eq!(parse(b"STARTTLS", TLS), Ok(Command::StartTls));
        assert_eq!(parse(b"starttls", TLS), Ok(Command::StartTls));
        // It takes no parameters (RFC 3207 section 4).
        for line in ["STARTTLS ", "STARTTLS now", "STARTTLS  "] {
            assert_eq!(
                parse(line.as_bytes(), TLS),
                Err(CommandError::BadArguments),
                "{line:?}"
            );
        }
        // Elsewhere it is a command that is not offered, and on a plain
        // connection AUTH is not offered with it.
        assert_eq!(err("STARTTLS"), CommandError::NotImplemented);
        assert_eq!(with_auth("STARTTLS"), Err(CommandError::NotImplemented));
        assert_eq!(parse(b"AUTH PLAIN", TLS), Err(CommandError::NotImplemented));
    }

    #[test]
    fn bytes_that_are_not_printable_ascii() {
        for line in [
            &b"NOOP\t"[..],
            b"EHLO client\x00.example",
            b"MAIL FROM:<a@b.example>\nRCPT TO:<c@d.example>",
            b"MAIL FROM:<a@b.example>\rRCPT TO:<c@d.example>",
            b"RCPT TO:<caf\xc3\xa9@b.example>",
            b"\xff\xfe",
            b"QUIT\x7f",
        ] {
            for offers in [Offers::default(), AUTH, TLS] {
                assert_eq!(
                    parse(line, offers),
                    Err(CommandError::BadCharacter),
                    "{line:?}"
                );
            }
        }
    }

    #[test]
    fn garbage_never_panics() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let pieces: [&[u8]; 20] = [
            b"MAIL",
            b"RCPT",
            b" ",
            b"FROM:",
            b"TO:",
            b"<",
            b">",
            b"@",
            b"a",
            b".",
            b"SIZE",
            b"=",
            b"1",
            b"BODY",
            b"7BIT",
            b"EHLO",
            b"AUTH",
            b"PLAIN",
            b"+",
            b"STARTTLS",
        ];
        for _ in 0..50_000 {
            let mut line = Vec::new();
            for _ in 0..next() % 10 {
                line.extend_from_slice(pieces[(next() % 20) as usize]);
            }
            for offers in [Offers::default(), AUTH, TLS] {
                let _ = parse(&line, offers);
            }
        }
    }
}
