//! Paths, mailboxes, domains and address literals, as RFC 5321 sections
//! 4.1.2 and 4.1.3 define them.
//!
//! Everything here works on bytes that are already known to be printable
//! ASCII, and nothing here allocates.

/// The longest local part, in bytes (RFC 5321 section 4.5.3.1.1).
const MAX_LOCAL_PART: usize = 64;

/// The longest domain name or address literal, in bytes (section
/// 4.5.3.1.2).
const MAX_DOMAIN: usize = 255;

/// The longest path, in bytes, counting its angle brackets and any source
/// route (section 4.5.3.1.3).
const MAX_PATH: usize = 256;

/// Which command a path belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathKind {
    /// The reverse-path of MAIL, which may be the null path `<>`.
    Reverse,
    /// The forward-path of RCPT, which may be `<Postmaster>` with no domain.
    Forward,
}

/// A path taken off the front of a command's arguments.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path<'a> {
    /// The mailbox as it was written, without the angle brackets and
    /// without any source route. Empty for the null path.
    pub mailbox: &'a [u8],
    /// How many bytes of the input the path took, brackets included.
    pub len: usize,
}

/// Takes a path off the front of `input`.
///
/// A path is `<`, an optional source route (`@one,@two:`), a mailbox and
/// `>`. The source route is checked and dropped. Returns `None` if `input`
/// does not start with a valid path.
pub(crate) fn parse_path(input: &[u8], kind: PathKind) -> Option<Path<'_>> {
    if input.first() != Some(&b'<') {
        return None;
    }
    let mut at = 1;
    if kind == PathKind::Reverse && input.get(at) == Some(&b'>') {
        return Some(Path {
            mailbox: &[],
            len: 2,
        });
    }
    if input.get(at) == Some(&b'@') {
        loop {
            at += 1;
            at += domain_len(&input[at..])?;
            match input.get(at)? {
                b',' if input.get(at + 1) == Some(&b'@') => at += 1,
                b':' => {
                    at += 1;
                    break;
                }
                _ => return None,
            }
        }
    }
    let start = at;
    at += local_part_len(&input[at..])?;
    if at - start > MAX_LOCAL_PART {
        return None;
    }
    let lone_postmaster = kind == PathKind::Forward
        && start == 1
        && input.get(at) == Some(&b'>')
        && input[start..at].eq_ignore_ascii_case(b"postmaster");
    if !lone_postmaster {
        if input.get(at) != Some(&b'@') {
            return None;
        }
        at += 1;
        at += host_len(&input[at..])?;
    }
    let end = at;
    if input.get(at) != Some(&b'>') {
        return None;
    }
    at += 1;
    if at > MAX_PATH {
        return None;
    }
    Some(Path {
        mailbox: &input[start..end],
        len: at,
    })
}

/// Whether `text` is a domain name or an address literal in brackets: what
/// HELO and EHLO take.
pub(crate) fn is_host(text: &[u8]) -> bool {
    host_len(text) == Some(text.len())
}

/// Whether `text` is a domain name: labels of letters, digits and hyphens,
/// each starting and ending with a letter or a digit, with dots between.
pub(crate) fn is_domain(text: &[u8]) -> bool {
    let label = |label: &[u8]| {
        label.first().is_some_and(u8::is_ascii_alphanumeric)
            && label.last().is_some_and(u8::is_ascii_alphanumeric)
            && label
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
    };
    !text.is_empty() && text.len() <= MAX_DOMAIN && text.split(|&b| b == b'.').all(label)
}

/// The length of the domain name at the front of `input`, if one is there.
fn domain_len(input: &[u8]) -> Option<usize> {
    let part_of_domain = |&b: &u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
    let len = input
        .iter()
        .position(|b| !part_of_domain(b))
        .unwrap_or(input.len());
    is_domain(&input[..len]).then_some(len)
}

/// The length of the domain name or address literal at the front of
/// `input`, if one is there.
fn host_len(input: &[u8]) -> Option<usize> {
    if input.first() != Some(&b'[') {
        return domain_len(input);
    }
    let close = input.iter().position(|&b| b == b']')?;
    let inside = &input[1..close];
    let valid = match inside.get(..5) {
        Some(tag) if tag.eq_ignore_ascii_case(b"IPv6:") => is_ipv6(&inside[5..]),
        _ => is_ipv4(inside),
    };
    (valid && close < MAX_DOMAIN).then_some(close + 1)
}

/// The length of the local part at the front of `input`, if one is there: a
/// quoted string, or atoms with dots between.
fn local_part_len(input: &[u8]) -> Option<usize> {
    if input.first() == Some(&b'"') {
        let mut at = 1;
        loop {
            match *input.get(at)? {
                b'"' => return Some(at + 1),
                b'\\' if matches!(input.get(at + 1), Some(32..=126)) => at += 2,
                32..=33 | 35..=91 | 93..=126 => at += 1,
                _ => return None,
            }
        }
    }
    let len = input
        .iter()
        .position(|&b| !(is_atext(b) || b == b'.'))
        .unwrap_or(input.len());
    let atoms = &input[..len];
    let valid = !atoms.is_empty() && atoms.split(|&b| b == b'.').all(|atom| !atom.is_empty());
    valid.then_some(len)
}

/// Whether a byte may be part of an atom (RFC 5322 section 3.2.3).
fn is_atext(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
}

/// Whether `text` is four decimal numbers of up to three digits and at most
/// 255, with dots between.
fn is_ipv4(text: &[u8]) -> bool {
    let number = |part: &[u8]| {
        (1..=3).contains(&part.len())
            && part.iter().all(u8::is_ascii_digit)
            && part.iter().fold(0u32, |n, &d| n * 10 + u32::from(d - b'0')) <= 255
    };
    text.split(|&b| b == b'.').count() == 4 && text.split(|&b| b == b'.').all(number)
}

/// Whether `text` is an IPv6 address in one of the four forms of RFC 5321
/// section 4.1.3.
fn is_ipv6(text: &[u8]) -> bool {
    let Some(gap) = text.windows(2).position(|pair| pair == b"::") else {
        // Written in full: eight groups, or six and an IPv4 address.
        return matches!(ipv6_groups(text, true), Some((8, false) | (6, true)));
    };
    let Some((before, false)) = ipv6_groups(&text[..gap], false) else {
        return false;
    };
    let Some((after, ipv4)) = ipv6_groups(&text[gap + 2..], true) else {
        return false;
    };
    // The `::` stands for at least two groups.
    before + after <= if ipv4 { 4 } else { 6 }
}

/// Counts the groups of hexadecimal digits on one side of an IPv6 address,
/// and says whether the side ends in an IPv4 address instead of a group.
/// Returns `None` if a group is malformed.
fn ipv6_groups(side: &[u8], may_end_in_ipv4: bool) -> Option<(usize, bool)> {
    if side.is_empty() {
        return Some((0, false));
    }
    let mut groups = 0;
    let mut parts = side.split(|&b| b == b':').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() && may_end_in_ipv4 && part.contains(&b'.') {
            return is_ipv4(part).then_some((groups, true));
        }
        if !(1..=4).contains(&part.len()) || !part.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        groups += 1;
    }
    Some((groups, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailbox(input: &str, kind: PathKind) -> Option<&str> {
        let path = parse_path(input.as_bytes(), kind)?;
        assert_eq!(path.len, input.len(), "{input}");
        Some(std::str::from_utf8(path.mailbox).unwrap())
    }

    fn forward(input: &str) -> Option<&str> {
        mailbox(input, PathKind::Forward)
    }

    fn reverse(input: &str) -> Option<&str> {
        mailbox(input, PathKind::Reverse)
    }

    #[test]
    fn plain_mailboxes() {
        assert_eq!(forward("<user@example.com>"), Some("user@example.com"));
        assert_eq!(reverse("<user@example.com>"), Some("user@example.com"));
        assert_eq!(forward("<Smith@Example.COM>"), Some("Smith@Example.COM"));
        assert_eq!(forward("<a.b.c@x-1.y2.z>"), Some("a.b.c@x-1.y2.z"));
        assert_eq!(
            forward("<!#$%&'*+-/=?^_`{|}~@example.com>"),
            Some("!#$%&'*+-/=?^_`{|}~@example.com")
        );
        assert_eq!(forward("<u@1.2.3>"), Some("u@1.2.3"));
        assert_eq!(forward("<u@a>"), Some("u@a"));
    }

    #[test]
    fn the_null_path_is_a_reverse_path_only() {
        assert_eq!(reverse("<>"), Some(""));
        assert_eq!(forward("<>"), None);
    }

    #[test]
    fn postmaster_alone_is_a_forward_path_only() {
        assert_eq!(forward("<Postmaster>"), Some("Postmaster"));
        assert_eq!(forward("<postMASTER>"), Some("postMASTER"));
        assert_eq!(reverse("<Postmaster>"), None);
        assert_eq!(
            forward("<Postmaster@example.com>"),
            Some("Postmaster@example.com")
        );
        assert_eq!(forward("<@a.example:Postmaster>"), None);
        assert_eq!(forward("<webmaster>"), None);
    }

    #[test]
    fn a_path_ends_at_its_bracket() {
        let path = parse_path(b"<a@b.example> SIZE=100", PathKind::Reverse).unwrap();
        assert_eq!(path.mailbox, b"a@b.example");
        assert_eq!(path.len, 13);
        let path = parse_path(b"<>BODY", PathKind::Reverse).unwrap();
        assert_eq!((path.mailbox, path.len), (&b""[..], 2));
        // A bracket inside quotes does not end it.
        let path = parse_path(b"<\"a>b\"@c.example>rest", PathKind::Forward).unwrap();
        assert_eq!(path.mailbox, b"\"a>b\"@c.example");
        assert_eq!(path.len, 17);
    }

    #[test]
    fn source_routes_are_checked_and_dropped() {
        assert_eq!(
            forward("<@hosta.int,@jkl.org:userc@d.bar.org>"),
            Some("userc@d.bar.org")
        );
        assert_eq!(reverse("<@a.example:u@b.example>"), Some("u@b.example"));
        for bad in [
            "<@:u@b.example>",
            "<@a.example u@b.example>",
            "<@a.example,:u@b.example>",
            "<@a.example,b.example:u@b.example>",
            "<@a.example,@:u@b.example>",
            "<@a_b.example:u@b.example>",
            "<@a.example:>",
            "<@a.example>",
            "<@a.example:u>",
            "<@[1.2.3.4]:u@b.example>",
        ] {
            assert_eq!(forward(bad), None, "{bad}");
        }
    }

    #[test]
    fn quoted_local_parts() {
        assert_eq!(
            forward("<\"Joe Smith\"@example.com>"),
            Some("\"Joe Smith\"@example.com")
        );
        assert_eq!(
            forward("<\"Joe\\,Smith\"@example.com>"),
            Some("\"Joe\\,Smith\"@example.com")
        );
        assert_eq!(
            forward("<\"a\\\"b\\\\c\"@example.com>"),
            Some("\"a\\\"b\\\\c\"@example.com")
        );
        assert_eq!(forward("<\"\"@example.com>"), Some("\"\"@example.com"));
        assert_eq!(forward("<\"@\"@example.com>"), Some("\"@\"@example.com"));
        for bad in [
            "<\"unterminated@example.com>",
            "<\"a\"b@example.com>",
            "<a\"b\"@example.com>",
            "<\"a\\\"@example.com>",
            "<\"a\\",
            "<\"a",
        ] {
            assert_eq!(forward(bad), None, "{bad}");
        }
    }

    #[test]
    fn malformed_paths() {
        for bad in [
            "",
            "<",
            "user@example.com",
            " <user@example.com>",
            "<user@example.com",
            "<user>",
            "<@example.com>",
            "<user@>",
            "<user@@example.com>",
            "<us er@example.com>",
            "<.user@example.com>",
            "<user.@example.com>",
            "<us..er@example.com>",
            "<user@example..com>",
            "<user@.example.com>",
            "<user@example.com.>",
            "<user@-example.com>",
            "<user@example-.com>",
            "<user@exa_mple.com>",
            "<user@example.com >",
            "<user@example,com>",
            "<us(er)@example.com>",
            "<us<er@example.com>",
            "<user@[1.2.3.4>",
            "<user@1.2.3.4]>",
            "<user@[]>",
        ] {
            assert_eq!(forward(bad), None, "{bad}");
            assert_eq!(reverse(bad), None, "{bad}");
        }
    }

    #[test]
    fn length_limits() {
        let local = "l".repeat(64);
        assert!(forward(&format!("<{local}@example.com>")).is_some());
        assert!(forward(&format!("<{local}l@example.com>")).is_none());

        // 63 + 1 + 63 + 1 + 63 + 1 + 59 = 251 bytes of domain: a path of
        // exactly 256 with a local part of two.
        let label = "d".repeat(63);
        let domain = format!("{label}.{label}.{label}.{}", "e".repeat(59));
        assert_eq!(domain.len(), 251);
        let longest = format!("<ab@{domain}>");
        assert_eq!(longest.len(), 256);
        assert!(forward(&longest).is_some());
        assert!(forward(&format!("<abc@{domain}>")).is_none());

        assert!(is_domain("d".repeat(255).as_bytes()));
        assert!(!is_domain("d".repeat(256).as_bytes()));
        assert!(forward(&format!("<a@{}>", "d".repeat(256))).is_none());
        // A source route counts towards the length of the path.
        let route = format!("<@{}:a@b.example>", "r".repeat(250));
        assert!(route.len() > 256);
        assert!(forward(&route).is_none());
    }

    #[test]
    fn domains() {
        for good in [
            "a",
            "example.com",
            "EXAMPLE.com",
            "x-1.y",
            "1.2.3.4",
            "a--b.c",
            "0",
        ] {
            assert!(is_domain(good.as_bytes()), "{good}");
            assert!(is_host(good.as_bytes()), "{good}");
        }
        for bad in [
            "",
            ".",
            "a.",
            ".a",
            "a..b",
            "-a",
            "a-",
            "a.-b",
            "a_b",
            "a b",
            "a/b",
            "[1.2.3.4]",
            "caf\u{e9}.example",
        ] {
            assert!(!is_domain(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn ipv4_literals() {
        for good in [
            "[1.2.3.4]",
            "[0.0.0.0]",
            "[255.255.255.255]",
            "[123.255.37.2]",
            "[001.02.3.004]",
        ] {
            assert!(is_host(good.as_bytes()), "{good}");
            assert!(forward(&format!("<u@{good}>")).is_some(), "{good}");
        }
        for bad in [
            "[1.2.3]",
            "[1.2.3.4.5]",
            "[256.1.1.1]",
            "[1.2.3.1234]",
            "[1.2..4]",
            "[1.2.3.]",
            "[.1.2.3]",
            "[a.b.c.d]",
            "[1.2.3.4",
            "1.2.3.4]",
            "[]",
            "[ 1.2.3.4]",
            "[1.2.3.4]x",
            "[[1.2.3.4]]",
        ] {
            assert!(!is_host(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn ipv6_literals() {
        for good in [
            "[IPv6:1:2:3:4:5:6:7:8]",
            "[ipv6:FEDC:ba98:7654:3210:FEDC:BA98:7654:3210]",
            "[IPv6:::]",
            "[IPv6:::1]",
            "[IPv6:1::]",
            "[IPv6:1::8]",
            "[IPv6:1:2:3::6:7:8]",
            "[IPv6:1:2:3:4:5:6::]",
            "[IPv6:::3:4:5:6:7:8]",
            "[IPv6:1:2:3:4:5:6:1.2.3.4]",
            "[IPv6:::1.2.3.4]",
            "[IPv6:::ffff:1.2.3.4]",
            "[IPv6:1:2::3:4:1.2.3.4]",
            "[IPv6:1:2:3:4::1.2.3.4]",
        ] {
            assert!(is_host(good.as_bytes()), "{good}");
            assert!(forward(&format!("<u@{good}>")).is_some(), "{good}");
        }
        for bad in [
            "[IPv6:]",
            "[IPv6:1:2:3:4:5:6:7]",
            "[IPv6:1:2:3:4:5:6:7:8:9]",
            "[IPv6:1:2:3:4:5:6:7::]",
            "[IPv6:::2:3:4:5:6:7:8]",
            "[IPv6:1::2::3]",
            "[IPv6::::]",
            "[IPv6:12345::]",
            "[IPv6:g::]",
            "[IPv6:1:2:3:4:5:1.2.3.4]",
            "[IPv6:1:2:3:4:5:6:7:1.2.3.4]",
            "[IPv6:1:2:3:4:5::1.2.3.4]",
            "[IPv6:1.2.3.4::]",
            "[IPv6:::1.2.3]",
            "[IPv6:::1.2.3.4:5]",
            "[IPv6:1:]",
            "[IPv6::1]",
            "[IPv7:1::]",
            "[1::]",
            "[x400:c=us]",
        ] {
            assert!(!is_host(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn garbage_never_panics() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet = b"<>@.,:[]\"\\ab1-_ IPv6";
        for _ in 0..50_000 {
            let len = (next() % 24) as usize;
            let input: Vec<u8> = (0..len)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            for kind in [PathKind::Forward, PathKind::Reverse] {
                if let Some(path) = parse_path(&input, kind) {
                    assert!(path.len <= input.len());
                    assert!(path.mailbox.len() + 2 <= path.len);
                    assert_eq!(input[path.len - 1], b'>');
                }
            }
            is_host(&input);
        }
    }
}
