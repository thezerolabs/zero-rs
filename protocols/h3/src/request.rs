//! Turning a decoded field section into a request (RFC 9114, section 4).
//!
//! Everything here is a check the RFC asks for before a request may be
//! acted on. A request that fails one is malformed, which is a stream error
//! of type `H3_MESSAGE_ERROR`.

use bytes::Bytes;
use zr_http::{Headers, HttpRequest, Version};

use crate::qpack::Field;

/// The start of a request: everything but its body.
#[derive(Debug)]
pub(crate) struct Head {
    /// The request, with an empty body.
    pub request: HttpRequest,
    /// The value of `content-length`, if the request has one that applies.
    pub content_length: Option<u64>,
    /// Whether the method is `CONNECT`. Such a request is complete without
    /// the end of its stream, and what follows is a tunnel.
    pub connect: bool,
    /// Whether the method is `HEAD`, whose response has no body.
    pub head_method: bool,
}

/// A request that breaks a rule of RFC 9114, section 4, and which one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Malformed(pub &'static str);

/// Whether `b` may appear in a field name or a method: a `tchar` of
/// RFC 9110, section 5.6.2.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Whether `name` is a valid field name for HTTP/3: a token without
/// uppercase letters.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| is_tchar(b) && !b.is_ascii_uppercase())
}

/// Whether every byte of `value` is allowed in a field value: visible
/// characters, space, tab, and bytes above ASCII (RFC 9110, section 5.5).
fn valid_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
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
/// has no place in HTTP/3 (RFC 9114, section 4.2). `te` is judged apart.
fn is_connection_specific(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    )
}

/// Whether a field that a handler supplied may be sent in a response: its
/// name is a lowercase token, its value has no forbidden character, and it
/// is not about the connection.
pub(crate) fn sendable(name: &[u8], value: &[u8]) -> bool {
    valid_name(name) && valid_value(value) && !is_connection_specific(name)
}

/// Whether `value` has no byte that would end or confuse a request target
/// or an authority: no spaces, no control characters.
fn no_blanks(value: &[u8]) -> bool {
    value.iter().all(|&b| b > 0x20 && b != 0x7f)
}

/// Whether `value` can be the host and optional port of a request. The
/// deprecated user information is not accepted.
fn valid_authority(value: &[u8]) -> bool {
    !value.is_empty() && no_blanks(value) && !value.iter().any(|b| b"@/?#".contains(b))
}

/// Whether `value` is a URI scheme (RFC 3986, section 3.1).
fn valid_scheme(value: &[u8]) -> bool {
    value.first().is_some_and(u8::is_ascii_alphabetic)
        && value
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
}

/// The number a `content-length` value stands for. A list of equal numbers,
/// as some senders produce by repeating the field, counts as that number.
fn content_length(value: &[u8]) -> Result<u64, Malformed> {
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
/// trailer section, and returns its value without surrounding blanks.
fn check_field(name: &[u8], value: Bytes) -> Result<Bytes, Malformed> {
    if !valid_name(name) {
        return Err(Malformed("invalid field name"));
    }
    if !valid_value(&value) {
        return Err(Malformed("invalid character in a field value"));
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

/// Builds the request that a header section describes.
pub(crate) fn request_head(fields: Vec<Field>) -> Result<Head, Malformed> {
    let mut method: Option<Bytes> = None;
    let mut scheme: Option<Bytes> = None;
    let mut authority: Option<Bytes> = None;
    let mut path: Option<Bytes> = None;
    let mut protocol: Option<Bytes> = None;
    let mut host: Option<Bytes> = None;
    let mut length: Option<u64> = None;
    let mut list: Vec<(Bytes, Bytes)> = Vec::with_capacity(fields.len());
    // Where the first cookie field is in `list`, and the joined value once
    // there is more than one.
    let mut cookie_at: Option<usize> = None;
    let mut cookies: Vec<u8> = Vec::new();

    for Field { name, value } in fields {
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
            if !valid_value(&value) {
                return Err(Malformed("invalid character in a pseudo-header field"));
            }
            *slot = Some(value);
            continue;
        }
        let value = check_field(&name, value)?;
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
            // better. They are put back together for the application.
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
    if authority.as_ref().is_some_and(|a| !valid_authority(a)) {
        return Err(Malformed("invalid :authority"));
    }
    if host.as_ref().is_some_and(|h| !valid_authority(h)) {
        return Err(Malformed("invalid host"));
    }
    if let (Some(authority), Some(host)) = (&authority, &host)
        && !authority.eq_ignore_ascii_case(host)
    {
        return Err(Malformed(":authority and host differ"));
    }

    let mut request = HttpRequest {
        version: Version::H3,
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
        // A plain CONNECT names only the host and port to connect to.
        if scheme.is_some() || path.is_some() {
            return Err(Malformed(":scheme or :path in a CONNECT request"));
        }
        request.authority = authority.ok_or(Malformed("no :authority in a CONNECT request"))?;
    } else {
        if let Some(protocol) = protocol {
            // Extended CONNECT (RFC 9220): a CONNECT that names a protocol
            // and otherwise looks like any other request.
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
    let head_method = &request.method[..] == b"HEAD";
    Ok(Head {
        request,
        // A CONNECT request has no content, whatever it says.
        content_length: length.filter(|_| !connect),
        connect,
        head_method,
    })
}

/// Checks a trailer section. Its fields are not kept.
pub(crate) fn check_trailers(fields: Vec<Field>) -> Result<(), Malformed> {
    for Field { name, value } in fields {
        if name.first() == Some(&b':') {
            return Err(Malformed("pseudo-header field in trailers"));
        }
        check_field(&name, value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(list: &[(&str, &str)]) -> Vec<Field> {
        list.iter()
            .map(|(name, value)| {
                Field::new(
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

    fn with(extra: &[(&str, &str)]) -> Result<Head, Malformed> {
        let mut list = GET.to_vec();
        list.extend_from_slice(extra);
        request_head(fields(&list))
    }

    fn without(name: &str) -> Result<Head, Malformed> {
        let list: Vec<_> = GET.iter().copied().filter(|(n, _)| *n != name).collect();
        request_head(fields(&list))
    }

    #[test]
    fn a_plain_get_becomes_a_request() {
        let head = request_head(fields(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com:8443"),
            (":path", "/q/balance?key=a%2Db&x=1"),
            ("accept", "*/*"),
            ("user-agent", "test"),
        ]))
        .unwrap();
        let r = &head.request;
        assert_eq!(r.version, Version::H3);
        assert_eq!(&r.method[..], b"GET");
        assert_eq!(&r.scheme[..], b"https");
        assert_eq!(&r.authority[..], b"example.com:8443");
        assert_eq!(&r.path[..], b"/q/balance");
        assert_eq!(&r.query[..], b"key=a%2Db&x=1");
        assert!(r.protocol.is_empty() && r.body.is_empty() && !r.early);
        assert_eq!(r.headers.len(), 2);
        assert_eq!(r.headers.get_str("accept"), Some("*/*"));
        assert_eq!(r.headers.get_str("user-agent"), Some("test"));
        assert_eq!(head.content_length, None);
        assert!(!head.connect && !head.head_method);
    }

    #[test]
    fn the_query_is_split_at_the_first_question_mark() {
        let path = |target: &str| {
            let head = request_head(fields(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":authority", "h"),
                (":path", target),
            ]))
            .unwrap();
            (
                String::from_utf8(head.request.path.to_vec()).unwrap(),
                String::from_utf8(head.request.query.to_vec()).unwrap(),
            )
        };
        assert_eq!(path("/"), ("/".into(), "".into()));
        assert_eq!(path("/a?"), ("/a".into(), "".into()));
        assert_eq!(path("/a?b?c"), ("/a".into(), "b?c".into()));
        assert_eq!(path("/?x=1"), ("/".into(), "x=1".into()));
    }

    #[test]
    fn host_stands_in_for_authority_and_must_agree_with_it() {
        let head = request_head(fields(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("host", "example.org"),
        ]))
        .unwrap();
        assert_eq!(&head.request.authority[..], b"example.org");
        assert_eq!(head.request.headers.get_str("host"), Some("example.org"));
        assert!(with(&[("host", "EXAMPLE.com")]).is_ok());
        assert!(with(&[("host", "other.example")]).is_err());
        assert!(with(&[("host", "")]).is_err());
        assert!(with(&[("host", "example.com"), ("host", "example.com")]).is_ok());
        assert!(with(&[("host", "example.com"), ("host", "b.example")]).is_err());
        // Neither of the two.
        assert_eq!(
            without(":authority").unwrap_err(),
            Malformed("no :authority and no host")
        );
        // Schemes without a mandatory authority may leave both out.
        let head = request_head(fields(&[
            (":method", "GET"),
            (":scheme", "urn"),
            (":path", "/x"),
        ]))
        .unwrap();
        assert!(head.request.authority.is_empty());
    }

    #[test]
    fn the_mandatory_pseudo_header_fields_must_be_there_once() {
        assert_eq!(without(":method").unwrap_err(), Malformed("no :method"));
        assert_eq!(without(":scheme").unwrap_err(), Malformed("no :scheme"));
        assert_eq!(without(":path").unwrap_err(), Malformed("no :path"));
        for (name, value) in GET {
            let mut list = GET.to_vec();
            list.push((name, value));
            assert_eq!(
                request_head(fields(&list)).unwrap_err(),
                Malformed("repeated pseudo-header field"),
                "{name}"
            );
        }
        assert!(request_head(vec![]).is_err());
    }

    #[test]
    fn pseudo_header_fields_come_first_and_are_the_known_ones() {
        let late = request_head(fields(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            ("accept", "*/*"),
            (":path", "/"),
        ]));
        assert_eq!(
            late.unwrap_err(),
            Malformed("pseudo-header field after a field")
        );
        assert_eq!(
            with(&[("accept", "*/*"), (":status", "200")]).unwrap_err(),
            Malformed("pseudo-header field after a field")
        );
        // A response pseudo-header field has no place in a request.
        assert_eq!(
            with(&[(":status", "200")]).unwrap_err(),
            Malformed("unknown pseudo-header field")
        );
        let mut list = vec![(":status", "200")];
        list.extend_from_slice(&GET);
        assert_eq!(
            request_head(fields(&list)).unwrap_err(),
            Malformed("unknown pseudo-header field")
        );
        let mut list = vec![(":unknown", "1")];
        list.extend_from_slice(&GET);
        assert!(request_head(fields(&list)).is_err());
        // A protocol makes sense only for CONNECT.
        let mut list = vec![(":protocol", "websocket")];
        list.extend_from_slice(&GET);
        assert_eq!(
            request_head(fields(&list)).unwrap_err(),
            Malformed(":protocol without CONNECT")
        );
    }

    #[test]
    fn pseudo_header_values_are_checked() {
        let try_with = |name: &str, value: &str| {
            let list: Vec<_> = GET
                .iter()
                .map(|&(n, v)| if n == name { (n, value) } else { (n, v) })
                .collect();
            request_head(fields(&list))
        };
        assert!(try_with(":method", "").is_err());
        assert!(try_with(":method", "GE T").is_err());
        assert!(try_with(":method", "get").is_ok());
        assert!(try_with(":scheme", "").is_err());
        assert!(try_with(":scheme", "1http").is_err());
        assert!(try_with(":scheme", "ht tp").is_err());
        assert!(try_with(":authority", "").is_err());
        assert!(try_with(":authority", "user@example.com").is_err());
        assert!(try_with(":authority", "exa mple.com").is_err());
        assert!(try_with(":authority", "[::1]:443").is_ok());
        assert!(try_with(":path", "").is_err());
        assert!(try_with(":path", "index.html").is_err());
        assert!(try_with(":path", "/a b").is_err());
        assert!(try_with(":path", "/a\tb").is_err());
        assert!(try_with(":path", "*").is_err());
        assert!(try_with(":path", "/caf\u{e9}").is_ok());
        // The asterisk form belongs to OPTIONS.
        let options = request_head(fields(&[
            (":method", "OPTIONS"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "*"),
        ]))
        .unwrap();
        assert_eq!(&options.request.path[..], b"*");
    }

    #[test]
    fn field_names_must_be_lowercase_tokens() {
        assert_eq!(
            with(&[("Accept", "*/*")]).unwrap_err(),
            Malformed("invalid field name")
        );
        assert!(with(&[("x-Mixed", "1")]).is_err());
        assert!(with(&[("", "1")]).is_err());
        assert!(with(&[("x y", "1")]).is_err());
        assert!(with(&[("x:y", "1")]).is_err());
        assert!(with(&[("x\u{e9}", "1")]).is_err());
        assert!(with(&[("x-ok_1.2~!#$%&'*+^`|", "1")]).is_ok());
    }

    #[test]
    fn field_values_must_not_hold_control_characters() {
        for bad in ["a\rb", "a\nb", "a\0b", "a\u{7f}b", "a\u{1}b"] {
            assert_eq!(
                with(&[("x-a", bad)]).unwrap_err(),
                Malformed("invalid character in a field value"),
                "{bad:?}"
            );
        }
        let list = vec![
            Field::new(":method", "GET"),
            Field::new(":scheme", "https"),
            Field::new(":authority", "example.com"),
            Field::new(":path", "/"),
            Field::new("x-latin", Bytes::from_static(b"caf\xe9 \t ok")),
        ];
        let head = request_head(list).unwrap();
        assert_eq!(
            &head.request.headers.get("x-latin").unwrap()[..],
            b"caf\xe9 \t ok"
        );
        // A bad character in a pseudo-header field counts too.
        let mut list = GET.to_vec();
        list[3] = (":path", "/a\nb");
        assert!(request_head(fields(&list)).is_err());
    }

    #[test]
    fn blanks_around_a_value_are_dropped() {
        let head = with(&[("x-a", "  padded\t "), ("x-b", " "), ("x-c", "")]).unwrap();
        assert_eq!(head.request.headers.get_str("x-a"), Some("padded"));
        assert_eq!(head.request.headers.get_str("x-b"), Some(""));
        assert_eq!(head.request.headers.get_str("x-c"), Some(""));
    }

    #[test]
    fn connection_specific_fields_make_a_request_malformed() {
        for name in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
        ] {
            assert_eq!(
                with(&[(name, "x")]).unwrap_err(),
                Malformed("connection-specific field"),
                "{name}"
            );
        }
        assert!(with(&[("te", "trailers")]).is_ok());
        assert!(with(&[("te", " Trailers ")]).is_ok());
        assert_eq!(
            with(&[("te", "gzip")]).unwrap_err(),
            Malformed("te may only be trailers")
        );
        assert!(with(&[("te", "trailers, deflate")]).is_err());
        assert!(with(&[("te", "")]).is_err());
    }

    #[test]
    fn content_length_is_a_number_said_once_or_the_same_every_time() {
        let length = |value: &str| with(&[("content-length", value)]).map(|h| h.content_length);
        assert_eq!(length("0"), Ok(Some(0)));
        assert_eq!(length("42"), Ok(Some(42)));
        assert_eq!(length("042"), Ok(Some(42)));
        assert_eq!(length("42, 42"), Ok(Some(42)));
        assert_eq!(
            length("18446744073709551615"),
            Ok(Some(18_446_744_073_709_551_615))
        );
        assert!(length("18446744073709551616").is_err());
        assert!(length("42, 43").is_err());
        assert!(length("").is_err());
        assert!(length("4 2").is_err());
        assert!(length("-1").is_err());
        assert!(length("+1").is_err());
        assert!(length("1,").is_err());
        assert!(length("0x10").is_err());
        assert_eq!(
            with(&[("content-length", "5"), ("content-length", "5")])
                .unwrap()
                .content_length,
            Some(5)
        );
        assert!(with(&[("content-length", "5"), ("content-length", "6")]).is_err());
    }

    #[test]
    fn cookie_lines_are_joined() {
        let head = with(&[
            ("cookie", "a=1"),
            ("accept", "*/*"),
            ("cookie", "b=2"),
            ("cookie", "c=3"),
        ])
        .unwrap();
        let headers = &head.request.headers;
        assert_eq!(headers.len(), 2);
        assert_eq!(headers.get_str("cookie"), Some("a=1; b=2; c=3"));
        let names: Vec<&[u8]> = headers.iter().map(|(name, _)| &name[..]).collect();
        assert_eq!(names, [&b"cookie"[..], b"accept"]);
        // A single line is left as it is.
        let head = with(&[("cookie", "a=1; b=2")]).unwrap();
        assert_eq!(head.request.headers.get_str("cookie"), Some("a=1; b=2"));
    }

    #[test]
    fn head_requests_are_marked() {
        let head = request_head(fields(&[
            (":method", "HEAD"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ]))
        .unwrap();
        assert!(head.head_method && !head.connect);
    }

    #[test]
    fn an_extended_connect_names_a_protocol_and_a_target() {
        let head = request_head(fields(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/chat?room=1"),
            ("sec-websocket-version", "13"),
            ("content-length", "10"),
        ]))
        .unwrap();
        assert!(head.connect);
        assert!(head.request.wants_websocket());
        assert_eq!(&head.request.path[..], b"/chat");
        assert_eq!(&head.request.query[..], b"room=1");
        assert_eq!(&head.request.scheme[..], b"https");
        // A CONNECT request has no content to measure.
        assert_eq!(head.content_length, None);
        let missing_path = request_head(fields(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":authority", "example.com"),
        ]));
        assert_eq!(missing_path.unwrap_err(), Malformed("no :path"));
        let missing_scheme = request_head(fields(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":authority", "example.com"),
            (":path", "/"),
        ]));
        assert_eq!(missing_scheme.unwrap_err(), Malformed("no :scheme"));
        let empty = request_head(fields(&[
            (":method", "CONNECT"),
            (":protocol", ""),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ]));
        assert_eq!(empty.unwrap_err(), Malformed("invalid :protocol"));
    }

    #[test]
    fn a_plain_connect_names_only_an_authority() {
        let head = request_head(fields(&[
            (":method", "CONNECT"),
            (":authority", "example.com:443"),
        ]))
        .unwrap();
        assert!(head.connect);
        let r = &head.request;
        assert_eq!(&r.authority[..], b"example.com:443");
        assert!(r.scheme.is_empty() && r.path.is_empty() && r.protocol.is_empty());
        assert!(
            request_head(fields(&[
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":authority", "example.com:443"),
            ]))
            .is_err()
        );
        assert!(
            request_head(fields(&[
                (":method", "CONNECT"),
                (":authority", "example.com:443"),
                (":path", "/"),
            ]))
            .is_err()
        );
        assert!(request_head(fields(&[(":method", "CONNECT")])).is_err());
        // The host field cannot stand in here.
        assert!(
            request_head(fields(&[
                (":method", "CONNECT"),
                ("host", "example.com:443")
            ]))
            .is_err()
        );
    }

    #[test]
    fn only_well_formed_fields_about_the_message_are_sendable() {
        assert!(sendable(b"content-type", b"text/plain"));
        assert!(sendable(b"x-empty", b""));
        assert!(sendable(b"x-latin", b"caf\xe9"));
        assert!(!sendable(b"Content-Type", b"text/plain"));
        assert!(!sendable(b"", b"x"));
        assert!(!sendable(b":status", b"200"));
        assert!(!sendable(b"x y", b"1"));
        assert!(!sendable(b"x-a", b"a\r\nb"));
        assert!(!sendable(b"x-a", b"a\0b"));
        for name in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
        ] {
            assert!(!sendable(name.as_bytes(), b"x"), "{name}");
        }
    }

    #[test]
    fn trailers_are_fields_without_pseudo_header_fields() {
        assert_eq!(check_trailers(fields(&[("x-checksum", "abc")])), Ok(()));
        assert_eq!(check_trailers(vec![]), Ok(()));
        assert_eq!(
            check_trailers(fields(&[(":path", "/")])),
            Err(Malformed("pseudo-header field in trailers"))
        );
        assert!(check_trailers(fields(&[("X-Checksum", "abc")])).is_err());
        assert!(check_trailers(fields(&[("x-a", "a\nb")])).is_err());
        assert!(check_trailers(fields(&[("connection", "close")])).is_err());
    }
}
