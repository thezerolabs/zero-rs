//! The checks a request has to pass before it may be acted on.
//!
//! [`request_head`] turns the decoded header section of an HTTP/2 or HTTP/3
//! request into an [`HttpRequest`], or says which rule of RFC 9113 section 8
//! or RFC 9114 section 4 it breaks. A request that breaks one is malformed:
//! HTTP/2 resets its stream with PROTOCOL_ERROR and HTTP/3 with
//! H3_MESSAGE_ERROR. HTTP/1.1 writes a request another way, but the parts it
//! has in common with the other two are checked by the same functions here,
//! [`valid_authority`] and [`content_length`]. A table of inputs that
//! the three refuse or take alike, in the module `conformance` that the
//! feature of that name builds, holds them to the same answers.
//!
//! The versions differ in one place. A field value with a space or a tab at
//! either end is malformed in HTTP/2 (RFC 9113 section 8.2.1). HTTP/3 does
//! not say so, and the blanks are dropped, since they are no part of the
//! value (RFC 9110 section 5.5).

use std::fmt;

use bytes::Bytes;
use zr_http::{Headers, HttpRequest, Version};

/// The start of a request: everything but its body.
#[derive(Debug)]
pub struct Head {
    /// The request, with an empty body.
    pub request: HttpRequest,
    /// The value of `content-length`, if the request has one that applies.
    /// A `CONNECT` request has none, whatever it says.
    pub content_length: Option<u64>,
    /// Whether the method is `CONNECT`. Such a request is complete without
    /// the end of its stream, and what follows is a tunnel. It names a
    /// protocol in [`HttpRequest::protocol`] when it is an extended
    /// `CONNECT` (RFC 8441, RFC 9220), and only a host and port otherwise.
    pub connect: bool,
    /// Whether the method is `HEAD`, whose response has no body.
    pub head_method: bool,
    /// Whether the client waits for a 100 (Continue) response before it
    /// sends the body.
    pub expect_continue: bool,
}

/// A request that breaks a rule, and which one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Malformed {}

/// Whether `b` may appear in a field name or a method: a `tchar` of RFC 9110
/// section 5.6.2.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Whether `name` is a field name that HTTP/2 and HTTP/3 accept: a token
/// without uppercase letters.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| is_tchar(b) && !b.is_ascii_uppercase())
}

/// Whether every byte of `value` may be in a field value: visible
/// characters, spaces, tabs and bytes above ASCII (RFC 9110 section 5.5).
fn valid_chars(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Whether `value` has a space or a tab at either end.
fn blank_at_an_end(value: &[u8]) -> bool {
    let blank = |b: Option<&u8>| matches!(b, Some(b' ' | b'\t'));
    blank(value.first()) || blank(value.last())
}

/// Whether `value` may be a field value of `version`: its characters are
/// allowed, and in HTTP/2 there is no blank at either end.
fn valid_value(value: &[u8], version: Version) -> bool {
    valid_chars(value) && !(version == Version::H2 && blank_at_an_end(value))
}

/// `value` without the spaces and tabs around it.
fn trim(value: Bytes) -> Bytes {
    let trimmed = value.trim_ascii_start();
    let start = value.len() - trimmed.len();
    let end = start + trimmed.trim_ascii_end().len();
    if start == 0 && end == value.len() {
        value
    } else {
        value.slice(start..end)
    }
}

/// Whether a field is about one connection rather than the message, and so
/// has no place in HTTP/2 or HTTP/3 (RFC 9113 section 8.2.2, RFC 9114
/// section 4.2). `te` is judged apart.
fn is_connection_specific(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    )
}

/// Whether a field that a handler supplied may be sent in a response of
/// `version`, HTTP/2 or HTTP/3: its name is a lowercase token, its value is
/// one that a request of that version could carry, and it is not about the
/// connection.
pub fn sendable(name: &[u8], value: &[u8], version: Version) -> bool {
    valid_name(name) && valid_value(value, version) && !is_connection_specific(name)
}

/// Whether `value` has no byte that would end or confuse a request target:
/// no spaces, no control characters.
fn no_blanks(value: &[u8]) -> bool {
    value.iter().all(|&b| b > 0x20 && b != 0x7f)
}

/// Whether `b` is a URI unreserved byte (RFC 3986 section 2.3).
fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~".contains(&b)
}

/// Whether `b` is a URI sub-delimiter other than the comma (RFC 3986 section
/// 2.2). The comma is refused because it joins repeated field lines into one.
fn is_sub_delim_no_comma(b: u8) -> bool {
    b"!$&'()*+;=".contains(&b)
}

/// Whether every byte of `s` is allowed directly by `allowed` or is part of
/// a valid `pct-encoded` triplet (RFC 3986 section 2.1).
fn chars_or_escapes(s: &[u8], allowed: impl Fn(u8) -> bool) -> bool {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            let [hi, lo, ..] = &s[i + 1..] else {
                return false;
            };
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else if allowed(s[i]) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Whether `s` is an `IPv4address`: four decimal octets `0..=255` with no
/// leading zeros (RFC 3986 section 3.2.2).
fn is_ipv4(s: &[u8]) -> bool {
    let mut count = 0;
    for octet in s.split(|&b| b == b'.') {
        count += 1;
        if count > 4
            || octet.is_empty()
            || octet.len() > 3
            || !octet.iter().all(u8::is_ascii_digit)
            || (octet.len() > 1 && octet[0] == b'0')
        {
            return false;
        }
        let value = octet
            .iter()
            .fold(0u32, |acc, &d| acc * 10 + u32::from(d - b'0'));
        if value > 255 {
            return false;
        }
    }
    count == 4
}

/// Counts the 16-bit groups in one half of an IPv6 address, allowing a
/// trailing dotted-quad IPv4 address when `allow_ipv4` is set.
fn ipv6_groups(part: &[u8], allow_ipv4: bool) -> Option<usize> {
    if part.is_empty() {
        return Some(0);
    }
    let mut count = 0;
    let mut pieces = part.split(|&b| b == b':').peekable();
    while let Some(piece) = pieces.next() {
        if allow_ipv4 && pieces.peek().is_none() && piece.contains(&b'.') {
            if !is_ipv4(piece) {
                return None;
            }
            count += 2;
        } else if (1..=4).contains(&piece.len()) && piece.iter().all(u8::is_ascii_hexdigit) {
            count += 1;
        } else {
            return None;
        }
    }
    Some(count)
}

/// Whether `s` is an `IPv6address` (RFC 3986 section 3.2.2).
fn is_ipv6(s: &[u8]) -> bool {
    match s.windows(2).position(|w| w == b"::") {
        None => ipv6_groups(s, true) == Some(8),
        Some(at) => {
            let (before, after) = (&s[..at], &s[at + 2..]);
            if after.windows(2).any(|w| w == b"::") {
                return false;
            }
            matches!(
                (ipv6_groups(before, false), ipv6_groups(after, true)),
                (Some(b), Some(a)) if b + a <= 7
            )
        }
    }
}

/// Whether `s` is an `IPvFuture` literal (RFC 3986 section 3.2.2), with the
/// comma excluded because it joins repeated field lines into one.
fn is_ipv_future(s: &[u8]) -> bool {
    let Some(rest) = s.strip_prefix(b"v").or_else(|| s.strip_prefix(b"V")) else {
        return false;
    };
    let Some(dot) = rest.iter().position(|&b| b == b'.') else {
        return false;
    };
    let (hex, tail) = (&rest[..dot], &rest[dot + 1..]);
    !hex.is_empty()
        && hex.iter().all(u8::is_ascii_hexdigit)
        && !tail.is_empty()
        && tail
            .iter()
            .all(|&b| is_unreserved(b) || is_sub_delim_no_comma(b) || b == b':')
}

/// Whether `value` is `uri-host [ ":" port ]` (RFC 3986 section 3.2, RFC 9112
/// section 3.2): an IPv6 or IPvFuture literal in brackets, or a `reg-name` with
/// valid percent-escapes, followed by an optional `:digits` port. The
/// deprecated user information and commas are refused.
///
/// An empty host (including `""` and `":80"`) passes because HTTP/1.1 allows
/// an empty `Host` field (RFC 9112 section 3.2); HTTP/2, HTTP/3, and
/// absolute-form request targets reject empty hosts separately.
pub fn valid_authority(value: &[u8]) -> bool {
    if value.contains(&b',') {
        return false;
    }
    let rest = if value.first() == Some(&b'[') {
        let Some(close) = value.iter().position(|&b| b == b']') else {
            return false;
        };
        let literal = &value[1..close];
        if !is_ipv6(literal) && !is_ipv_future(literal) {
            return false;
        }
        &value[close + 1..]
    } else {
        let end = value.iter().position(|&b| b == b':').unwrap_or(value.len());
        let host = &value[..end];
        if !chars_or_escapes(host, |b| is_unreserved(b) || is_sub_delim_no_comma(b)) {
            return false;
        }
        &value[end..]
    };
    match rest {
        [] => true,
        [b':', port @ ..] => port.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// Whether `value` is a URI scheme (RFC 3986 section 3.1).
fn valid_scheme(value: &[u8]) -> bool {
    value.first().is_some_and(u8::is_ascii_alphabetic)
        && value
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
}

/// The number one `content-length` value stands for. A list of equal
/// numbers, as some senders produce by repeating the field, counts as that
/// number (RFC 9110 section 8.6). Each number is decimal digits with no sign,
/// and blanks are allowed only around the commas.
pub fn content_length(value: &[u8]) -> Result<u64, Malformed> {
    let mut length = None;
    for part in value.split(|&b| b == b',') {
        let digits = part.trim_ascii();
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(Malformed("content-length is not a number"));
        }
        let mut number = 0u64;
        for &digit in digits {
            number = number
                .checked_mul(10)
                .and_then(|n| n.checked_add(u64::from(digit - b'0')))
                .ok_or(Malformed("content-length is too large"))?;
        }
        if length.is_some_and(|other| other != number) {
            return Err(Malformed("content-length values differ"));
        }
        length = Some(number);
    }
    length.ok_or(Malformed("content-length is empty"))
}

/// Checks one field that is not a pseudo-header field, in a header or a
/// trailer section, and returns its value as the request will hold it.
fn check_field(name: &[u8], value: Bytes, version: Version) -> Result<Bytes, Malformed> {
    if !valid_name(name) {
        return Err(Malformed("invalid field name"));
    }
    if !valid_value(&value, version) {
        return Err(Malformed("invalid field value"));
    }
    if is_connection_specific(name) {
        return Err(Malformed("connection-specific field"));
    }
    let value = trim(value);
    if name == b"te" && !value.eq_ignore_ascii_case(b"trailers") {
        return Err(Malformed("te may only be trailers"));
    }
    Ok(value)
}

/// Builds the request that a header section of `version`, HTTP/2 or HTTP/3,
/// describes. Every field is taken from `fields`, whatever the outcome.
///
/// The pseudo-header fields a request needs have to be there, once each and
/// before every other field. Names are lowercase tokens. No field is about
/// the connection, and `te` says nothing but `trailers`. The authority, from
/// `:authority` or `host`, holds only what a URI allows there, and the two
/// agree if both are given. `content-length` is one number. Cookies split
/// over several fields are joined again.
pub fn request_head(
    fields: impl IntoIterator<Item = (Bytes, Bytes)>,
    version: Version,
) -> Result<Head, Malformed> {
    let mut method: Option<Bytes> = None;
    let mut scheme: Option<Bytes> = None;
    let mut authority: Option<Bytes> = None;
    let mut path: Option<Bytes> = None;
    let mut protocol: Option<Bytes> = None;
    let mut host: Option<Bytes> = None;
    let mut length: Option<u64> = None;
    let fields = fields.into_iter();
    let mut list: Vec<(Bytes, Bytes)> = Vec::with_capacity(fields.size_hint().0);
    // Where the first cookie field is in `list`, and the joined value once
    // there is more than one.
    let mut cookie_at: Option<usize> = None;
    let mut cookies: Vec<u8> = Vec::new();

    for (name, value) in fields {
        if name.first() == Some(&b':') {
            if !list.is_empty() {
                return Err(Malformed("pseudo-header field after a field"));
            }
            let slot = match &name[..] {
                b":method" => &mut method,
                b":scheme" => &mut scheme,
                b":authority" => &mut authority,
                b":path" => &mut path,
                b":protocol" => &mut protocol,
                _ => return Err(Malformed("unknown pseudo-header field")),
            };
            if slot.is_some() {
                return Err(Malformed("repeated pseudo-header field"));
            }
            if !valid_value(&value, version) {
                return Err(Malformed("invalid pseudo-header field value"));
            }
            *slot = Some(value);
            continue;
        }
        let value = check_field(&name, value, version)?;
        match &name[..] {
            b"host" => {
                if host.as_ref().is_some_and(|other| other != &value) {
                    return Err(Malformed("host values differ"));
                }
                host = Some(value.clone());
            }
            b"content-length" => {
                let number = content_length(&value)?;
                if length.is_some_and(|other| other != number) {
                    return Err(Malformed("content-length values differ"));
                }
                length = Some(number);
            }
            // Cookies may be split into several field lines to compress
            // better (RFC 9113 section 8.2.3, RFC 9114 section 4.2.1). They
            // are put back together for the application.
            b"cookie" => {
                if let Some(at) = cookie_at {
                    if cookies.is_empty() {
                        cookies.extend_from_slice(&list[at].1);
                    }
                    cookies.extend_from_slice(b"; ");
                    cookies.extend_from_slice(&value);
                    continue;
                }
                cookie_at = Some(list.len());
            }
            _ => {}
        }
        list.push((name, value));
    }
    if let Some(at) = cookie_at.filter(|_| !cookies.is_empty()) {
        list[at].1 = Bytes::from(cookies);
    }

    let method = method.ok_or(Malformed("no :method"))?;
    if method.is_empty() || !method.iter().all(|&b| is_tchar(b)) {
        return Err(Malformed("invalid :method"));
    }
    let connect = &method[..] == b"CONNECT";
    let head_method = &method[..] == b"HEAD";
    if authority
        .as_ref()
        .is_some_and(|a| a.is_empty() || !valid_authority(a))
    {
        return Err(Malformed("invalid :authority"));
    }
    if host
        .as_ref()
        .is_some_and(|h| h.is_empty() || !valid_authority(h))
    {
        return Err(Malformed("invalid host"));
    }
    if let (Some(authority), Some(host)) = (&authority, &host)
        && !authority.eq_ignore_ascii_case(host)
    {
        return Err(Malformed(":authority and host differ"));
    }

    let mut request = HttpRequest {
        version,
        method,
        scheme: Bytes::new(),
        authority: Bytes::new(),
        path: Bytes::new(),
        query: Bytes::new(),
        protocol: Bytes::new(),
        headers: Headers::new(),
        body: Bytes::new(),
        early: false,
    };
    if connect && protocol.is_none() {
        // A plain CONNECT names only the host and port to connect to
        // (RFC 9113 section 8.5, RFC 9114 section 4.4).
        if scheme.is_some() || path.is_some() {
            return Err(Malformed(":scheme or :path in a CONNECT request"));
        }
        request.authority = authority.ok_or(Malformed("no :authority in a CONNECT request"))?;
    } else {
        if let Some(protocol) = protocol {
            // Extended CONNECT (RFC 8441, RFC 9220): a CONNECT that names a
            // protocol and otherwise looks like any other request.
            if !connect {
                return Err(Malformed(":protocol without CONNECT"));
            }
            if protocol.is_empty() || !protocol.iter().all(|&b| is_tchar(b)) {
                return Err(Malformed("invalid :protocol"));
            }
            request.protocol = protocol;
        }
        let scheme = scheme.ok_or(Malformed("no :scheme"))?;
        if !valid_scheme(&scheme) {
            return Err(Malformed("invalid :scheme"));
        }
        let target = path.ok_or(Malformed("no :path"))?;
        let asterisk = &target[..] == b"*" && &request.method[..] == b"OPTIONS";
        if !(asterisk || target.first() == Some(&b'/')) || !no_blanks(&target) {
            return Err(Malformed("invalid :path"));
        }
        let http = scheme.eq_ignore_ascii_case(b"https") || scheme.eq_ignore_ascii_case(b"http");
        let authority = authority.or(host);
        if http && authority.is_none() {
            return Err(Malformed("no :authority and no host"));
        }
        request.scheme = scheme;
        request.authority = authority.unwrap_or_default();
        match target.iter().position(|&b| b == b'?') {
            Some(mark) => {
                request.path = target.slice(..mark);
                request.query = target.slice(mark + 1..);
            }
            None => request.path = target,
        }
    }
    for (name, value) in list {
        request.headers.push(name, value);
    }
    let expect_continue = request.headers.has_token("expect", "100-continue");
    Ok(Head {
        request,
        content_length: length.filter(|_| !connect),
        connect,
        head_method,
        expect_continue,
    })
}

/// Checks a trailer section of `version`, HTTP/2 or HTTP/3. Its fields are
/// not kept: every one is taken from `fields`, whatever the outcome.
pub fn check_trailers(
    fields: impl IntoIterator<Item = (Bytes, Bytes)>,
    version: Version,
) -> Result<(), Malformed> {
    let mut outcome = Ok(());
    for (name, value) in fields {
        if outcome.is_err() {
            continue;
        }
        if name.first() == Some(&b':') {
            outcome = Err(Malformed("pseudo-header field in trailers"));
        } else {
            outcome = check_field(&name, value, version).map(|_| ());
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(list: &[(&str, &str)]) -> Vec<(Bytes, Bytes)> {
        list.iter()
            .map(|(name, value)| {
                (
                    Bytes::copy_from_slice(name.as_bytes()),
                    Bytes::copy_from_slice(value.as_bytes()),
                )
            })
            .collect()
    }

    const GET: [(&str, &str); 4] = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ];

    fn with(extra: &[(&str, &str)], version: Version) -> Result<Head, Malformed> {
        let mut list = GET.to_vec();
        list.extend_from_slice(extra);
        request_head(fields(&list), version)
    }

    #[test]
    fn the_version_is_the_one_asked_for() {
        for version in [Version::H2, Version::H3] {
            let head = with(&[], version).unwrap();
            assert_eq!(head.request.version, version);
        }
    }

    #[test]
    fn blanks_at_the_ends_of_a_value_are_malformed_in_http_2_and_dropped_in_http_3() {
        for value in [" a", "a ", "\ta", "a\t", " "] {
            assert_eq!(
                with(&[("x", value)], Version::H2).unwrap_err(),
                Malformed("invalid field value"),
                "{value:?}"
            );
            let head = with(&[("x", value)], Version::H3).unwrap();
            assert_eq!(
                head.request.headers.get_str("x"),
                Some(value.trim()),
                "{value:?}"
            );
        }
        // A pseudo-header field is never trimmed. In HTTP/3 its own check
        // finds the blank.
        let mut list = GET.to_vec();
        list[0] = (":method", "GET ");
        assert_eq!(
            request_head(fields(&list), Version::H2).unwrap_err(),
            Malformed("invalid pseudo-header field value")
        );
        assert_eq!(
            request_head(fields(&list), Version::H3).unwrap_err(),
            Malformed("invalid :method")
        );
        // The trimmed value is the one that is judged.
        assert!(with(&[("te", " trailers ")], Version::H3).is_ok());
        assert!(with(&[("content-length", " 5 ")], Version::H3).is_ok());
        assert!(with(&[("host", " example.com ")], Version::H3).is_ok());
    }

    #[test]
    fn what_may_be_sent_follows_the_same_rules() {
        for version in [Version::H2, Version::H3] {
            assert!(sendable(b"content-type", b"text/plain", version));
            assert!(sendable(b"x-latin", b"caf\xe9", version));
            assert!(!sendable(b"Content-Type", b"text/plain", version));
            assert!(!sendable(b"x", b"a\r\nb", version));
            assert!(!sendable(b"connection", b"close", version));
        }
        assert!(!sendable(b"x", b" a", Version::H2));
        assert!(sendable(b"x", b" a", Version::H3));
    }

    #[test]
    fn an_authority_holds_what_a_uri_allows_there() {
        for good in [
            &b""[..],
            b":80",
            b"example.com",
            b"example.com:",
            b"EXAMPLE.com:8443",
            b"[::]",
            b"[::1]",
            b"[2001:db8::1]:443",
            b"[::ffff:192.0.2.1]:8080",
            b"[v1.fe80::a+en1]",
            b"[V1A.host:1]:443",
            b"%65xample.com",
            b"sub!$&'()*+;=.example",
        ] {
            assert!(valid_authority(good), "{good:?}");
        }
        for bad in [
            &b"h%din"[..],
            b"h%",
            b"h%2",
            b"h%2g",
            b"a:b:c",
            b"example.com:80a",
            b"example.com:80:90",
            b"a,b",
            b"[::1",
            b"[::1]x",
            b"[::1]:abc",
            b"[1:2:3:4:5:6:7]",
            b"[1::2::3]",
            b"[::01.2.3.4]",
            b"[::256.2.3.4]",
            b"[127.0.0.1]",
            b"[v.abc]",
            b"[v1.]",
            b"[v1.a,b]",
            b"[v1.a%20b]",
            b"user@example.com",
        ] {
            assert!(!valid_authority(bad), "{bad:?}");
        }
        for b in 0..=255u8 {
            // In `a<b>`, `b` sits inside a `reg-name` (except `:`, which opens a port).
            let allowed = b.is_ascii_alphanumeric() || b"-._~!$&'()*+;=".contains(&b);
            assert_eq!(valid_authority(&[b'a', b, b'b']), allowed, "{b:#x}");
        }
    }

    #[test]
    fn content_length_is_one_number() {
        assert_eq!(content_length(b"0"), Ok(0));
        assert_eq!(content_length(b"042"), Ok(42));
        assert_eq!(content_length(b"42 , 42"), Ok(42));
        assert_eq!(content_length(b"18446744073709551615"), Ok(u64::MAX));
        assert_eq!(
            content_length(b"18446744073709551616"),
            Err(Malformed("content-length is too large"))
        );
        assert_eq!(
            content_length(b"42, 43"),
            Err(Malformed("content-length values differ"))
        );
        for bad in [
            &b""[..],
            b"4 2",
            b"-1",
            b"+1",
            b"0x10",
            b"1,",
            b",1",
            b"\xd9\xa1",
        ] {
            assert_eq!(
                content_length(bad),
                Err(Malformed("content-length is not a number")),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn trailers_are_checked_to_the_end_and_taken_whole() {
        let mut list = fields(&[("x", "y"), (":path", "/"), ("Bad", "y")]);
        assert_eq!(
            check_trailers(list.drain(..), Version::H2),
            Err(Malformed("pseudo-header field in trailers"))
        );
        assert!(list.is_empty());
        assert_eq!(
            check_trailers(fields(&[("x", " y ")]), Version::H2),
            Err(Malformed("invalid field value"))
        );
        assert_eq!(check_trailers(fields(&[("x", " y ")]), Version::H3), Ok(()));
    }

    /// The table of inputs that every version refuses or takes alike, held
    /// against the checks of HTTP/2 and HTTP/3. It is built with the
    /// feature that makes it public.
    #[cfg(feature = "conformance")]
    mod alike {
        use super::*;
        use crate::conformance::{CASES, Case, Part};

        /// The request that a case of the table describes, as fields of HTTP/2
        /// or HTTP/3: once with the authority in `:authority` and, for a case
        /// about the authority, once more with it in `host` only.
        fn requests_of(case: &Case) -> Vec<Vec<(&'static str, &'static str)>> {
            let base = |authority: &'static str| {
                vec![
                    (":method", "POST"),
                    (":scheme", "https"),
                    (":authority", authority),
                    (":path", "/echo"),
                ]
            };
            match case.part {
                Part::Authority(authority) => {
                    let mut by_host = base(authority);
                    by_host.remove(2);
                    by_host.push(("host", authority));
                    vec![base(authority), by_host]
                }
                Part::Field(name, value) => {
                    let mut list = base("example.com");
                    list.push((name, value));
                    vec![list]
                }
                Part::ContentLength(values, _) => {
                    let mut list = base("example.com");
                    list.extend(values.iter().map(|value| ("content-length", *value)));
                    vec![list]
                }
            }
        }

        #[test]
        fn the_table_holds_for_http_2_and_http_3() {
            let mut wrong = Vec::new();
            for version in [Version::H2, Version::H3] {
                for case in CASES {
                    for list in requests_of(case) {
                        let outcome = request_head(fields(&list), version);
                        let right = match (&outcome, case.part) {
                            (Err(_), _) => case.refused,
                            (Ok(head), Part::ContentLength(_, length)) => {
                                !case.refused && head.content_length == Some(length as u64)
                            }
                            (Ok(_), _) => !case.refused,
                        };
                        if !right {
                            wrong.push(format!("{version:?} {list:?}: {outcome:?}"));
                        }
                    }
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }
}
