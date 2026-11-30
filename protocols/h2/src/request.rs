//! Turning a decoded header block into a request (RFC 9113 section 8).
//!
//! Everything here is a check the RFC asks for before a request may be
//! acted on. A request that fails one is malformed, which is a stream error
//! of type PROTOCOL_ERROR.

use bytes::Bytes;
use zr_http::{Headers, HttpRequest, Version};

/// The start of a request: everything but its body.
#[derive(Debug)]
pub(crate) struct Head {
    /// The request, with an empty body.
    pub request: HttpRequest,
    /// The value of `content-length`, if the request has one that applies.
    pub content_length: Option<u64>,
    /// What kind of request it is.
    pub kind: Kind,
    /// Whether the client waits for a 100 response before it sends the body.
    pub expect_continue: bool,
}

/// The kinds of request the carrier tells apart.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A request with any method but the two below.
    Ordinary,
    /// A `HEAD` request, whose response has no body.
    HeadOnly,
    /// A `CONNECT` that names a protocol (RFC 8441). It is complete without
    /// the end of its stream, and what follows is a tunnel.
    Tunnel,
    /// A `CONNECT` to a host and port, which only a proxy serves.
    Proxy,
}

/// A request that breaks a rule of RFC 9113 section 8, and which one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Malformed(pub &'static str);

/// Whether `b` may appear in a field name or a method: a `tchar` of RFC 9110
/// section 5.6.2.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Whether `name` is a valid field name for HTTP/2: a token without
/// uppercase letters.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| is_tchar(b) && !b.is_ascii_uppercase())
}

/// Whether `value` may be a field value: visible characters, spaces, tabs
/// and bytes above ASCII (RFC 9110 section 5.5), with no space or tab at
/// either end (RFC 9113 section 8.2.1).
fn valid_value(value: &[u8]) -> bool {
    let blank = |b: Option<&u8>| matches!(b, Some(b' ' | b'\t'));
    value
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
        && !blank(value.first())
        && !blank(value.last())
}

/// Whether a field is about one connection rather than the message, and so
/// has no place in HTTP/2 (RFC 9113 section 8.2.2). `te` is judged apart.
fn is_connection_specific(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    )
}

/// Whether a field that a handler supplied may be sent in a response: its
/// name is a lowercase token, its value is a valid one, and it is not about
/// the connection.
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

/// Whether `value` is a URI scheme (RFC 3986 section 3.1).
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
/// trailer section.
fn check_field(name: &[u8], value: &[u8]) -> Result<(), Malformed> {
    if !valid_name(name) {
        return Err(Malformed("invalid field name"));
    }
    if !valid_value(value) {
        return Err(Malformed("invalid field value"));
    }
    if is_connection_specific(name) {
        return Err(Malformed("connection-specific field"));
    }
    if name == b"te" && !value.eq_ignore_ascii_case(b"trailers") {
        return Err(Malformed("te may only be trailers"));
    }
    Ok(())
}

/// Builds the request that a header block describes. `fields` is emptied.
pub(crate) fn request_head(fields: &mut Vec<(Bytes, Bytes)>) -> Result<Head, Malformed> {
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

    for (name, value) in fields.drain(..) {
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
                return Err(Malformed("invalid pseudo-header field value"));
            }
            *slot = Some(value);
            continue;
        }
        check_field(&name, &value)?;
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
            // better (RFC 9113 section 8.2.3). They are put back together
            // for the application.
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
        version: Version::H2,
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
    let kind;
    if connect && protocol.is_none() {
        // A plain CONNECT names only the host and port to connect to
        // (RFC 9113 section 8.5).
        if scheme.is_some() || path.is_some() {
            return Err(Malformed(":scheme or :path in a CONNECT request"));
        }
        request.authority = authority.ok_or(Malformed("no :authority in a CONNECT request"))?;
        kind = Kind::Proxy;
    } else {
        if let Some(protocol) = protocol {
            // Extended CONNECT (RFC 8441): a CONNECT that names a protocol
            // and otherwise looks like any other request.
            if !connect {
                return Err(Malformed(":protocol without CONNECT"));
            }
            if protocol.is_empty() || !protocol.iter().all(|&b| is_tchar(b)) {
                return Err(Malformed("invalid :protocol"));
            }
            request.protocol = protocol;
            kind = Kind::Tunnel;
        } else if &request.method[..] == b"HEAD" {
            kind = Kind::HeadOnly;
        } else {
            kind = Kind::Ordinary;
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
        // A CONNECT request has no content, whatever it says.
        content_length: length.filter(|_| !connect),
        kind,
        expect_continue,
    })
}

/// Checks a trailer section. Its fields are not kept. `fields` is emptied.
pub(crate) fn check_trailers(fields: &mut Vec<(Bytes, Bytes)>) -> Result<(), Malformed> {
    let mut outcome = Ok(());
    for (name, value) in fields.drain(..) {
        if outcome.is_err() {
            continue;
        }
        if name.first() == Some(&b':') {
            outcome = Err(Malformed("pseudo-header field in trailers"));
        } else {
            outcome = check_field(&name, &value);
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

    /// The basic request with more fields after it.
    fn with(extra: &[(&str, &str)]) -> Vec<(Bytes, Bytes)> {
        let mut list = fields(&GET);
        list.extend(fields(extra));
        list
    }

    fn head(list: &[(&str, &str)]) -> Head {
        request_head(&mut fields(list)).expect("a valid request")
    }

    fn error(list: &[(&str, &str)]) -> &'static str {
        let mut list = fields(list);
        let outcome = request_head(&mut list);
        assert!(list.is_empty(), "the fields are taken either way");
        outcome.expect_err("a malformed request").0
    }

    #[test]
    fn a_plain_get() {
        let head = head(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com:8443"),
            (":path", "/a/b?x=1&y=2"),
            ("accept", "*/*"),
            ("x-empty", ""),
        ]);
        let request = &head.request;
        assert_eq!(request.version, Version::H2);
        assert_eq!(&request.method[..], b"GET");
        assert_eq!(&request.scheme[..], b"https");
        assert_eq!(&request.authority[..], b"example.com:8443");
        assert_eq!(&request.path[..], b"/a/b");
        assert_eq!(&request.query[..], b"x=1&y=2");
        assert!(request.protocol.is_empty() && request.body.is_empty() && !request.early);
        assert_eq!(request.headers.len(), 2);
        assert_eq!(request.headers.get_str("accept"), Some("*/*"));
        assert_eq!(request.headers.get_str("x-empty"), Some(""));
        assert_eq!(head.kind, Kind::Ordinary);
        assert_eq!(head.content_length, None);
        assert!(!head.expect_continue);
    }

    #[test]
    fn the_target_is_split_at_the_first_question_mark() {
        let target = |path: &str| {
            let head = head(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":authority", "h"),
                (":path", path),
            ]);
            (
                String::from_utf8(head.request.path.to_vec()).unwrap(),
                String::from_utf8(head.request.query.to_vec()).unwrap(),
            )
        };
        assert_eq!(target("/"), ("/".into(), "".into()));
        assert_eq!(target("/?"), ("/".into(), "".into()));
        assert_eq!(target("/a?b?c"), ("/a".into(), "b?c".into()));
        assert_eq!(target("/a%20b?q=%3F"), ("/a%20b".into(), "q=%3F".into()));
    }

    #[test]
    fn the_authority_comes_from_the_pseudo_header_or_from_host() {
        let both = head(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "Example.com"),
            (":path", "/"),
            ("host", "example.com"),
        ]);
        assert_eq!(&both.request.authority[..], b"Example.com");
        assert_eq!(both.request.headers.get_str("host"), Some("example.com"));

        let host_only = head(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("host", "example.org"),
        ]);
        assert_eq!(&host_only.request.authority[..], b"example.org");

        assert_eq!(
            error(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a.example"),
                (":path", "/"),
                ("host", "b.example"),
            ]),
            ":authority and host differ"
        );
        assert_eq!(
            error(&[(":method", "GET"), (":scheme", "https"), (":path", "/")]),
            "no :authority and no host"
        );
        assert_eq!(
            error(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                ("host", "a"),
                ("host", "b"),
            ]),
            "host values differ"
        );
        // Another scheme may have no authority at all.
        let other = head(&[(":method", "GET"), (":scheme", "urn"), (":path", "/x")]);
        assert!(other.request.authority.is_empty());
        for bad in ["", "user@host", "a b", "a/b", "a?b", "a#b", "a\tb"] {
            let list = [
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", bad),
                (":path", "/"),
            ];
            assert_eq!(
                request_head(&mut fields(&list)).unwrap_err().0,
                "invalid :authority",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn pseudo_header_fields_are_required_known_first_and_single() {
        assert_eq!(error(&[]), "no :method");
        assert_eq!(
            error(&[(":scheme", "https"), (":authority", "h"), (":path", "/")]),
            "no :method"
        );
        assert_eq!(
            error(&[(":method", "GET"), (":authority", "h"), (":path", "/")]),
            "no :scheme"
        );
        assert_eq!(
            error(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h")
            ]),
            "no :path"
        );
        assert_eq!(
            error(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h"),
                (":path", "/"),
                (":status", "200"),
            ]),
            "unknown pseudo-header field"
        );
        assert_eq!(
            error(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "h"),
                ("accept", "*/*"),
                (":path", "/"),
            ]),
            "pseudo-header field after a field"
        );
        for repeated in [":method", ":scheme", ":authority", ":path"] {
            let mut list = fields(&GET);
            list.push((
                Bytes::copy_from_slice(repeated.as_bytes()),
                Bytes::from_static(b"x"),
            ));
            assert_eq!(
                request_head(&mut list).unwrap_err().0,
                "repeated pseudo-header field"
            );
        }
    }

    #[test]
    fn methods_schemes_and_paths_are_checked() {
        let request = |method: &'static str, scheme: &'static str, path: &'static str| {
            request_head(&mut fields(&[
                (":method", method),
                (":scheme", scheme),
                (":authority", "h"),
                (":path", path),
            ]))
            .map(|_| ())
            .map_err(|e| e.0)
        };
        assert_eq!(request("GET", "https", "/"), Ok(()));
        assert_eq!(request("PURGE", "https", "/"), Ok(()));
        assert_eq!(request("", "https", "/"), Err("invalid :method"));
        assert_eq!(request("GE T", "https", "/"), Err("invalid :method"));
        assert_eq!(request("GET/", "https", "/"), Err("invalid :method"));
        assert_eq!(request("GET", "", "/"), Err("invalid :scheme"));
        assert_eq!(request("GET", "1http", "/"), Err("invalid :scheme"));
        assert_eq!(request("GET", "ht tp", "/"), Err("invalid :scheme"));
        assert_eq!(request("GET", "coap+tcp", "/"), Ok(()));
        assert_eq!(request("GET", "https", ""), Err("invalid :path"));
        assert_eq!(request("GET", "https", "a/b"), Err("invalid :path"));
        assert_eq!(request("GET", "https", "/a b"), Err("invalid :path"));
        assert_eq!(request("GET", "https", "/a\u{a0}b"), Ok(()));
        // A control character is no part of any field value, so it is
        // caught before the value is looked at as a path.
        assert_eq!(
            request("GET", "https", "/a\x7fb"),
            Err("invalid pseudo-header field value")
        );
        assert_eq!(request("GET", "https", "*"), Err("invalid :path"));
        assert_eq!(request("OPTIONS", "https", "*"), Ok(()));
        assert_eq!(request("GET", "https", "https://h/"), Err("invalid :path"));
    }

    #[test]
    fn field_names_must_be_lowercase_tokens() {
        for name in ["Accept", "x y", "x:y", "", "x\ty", "caf\u{e9}", "x(y)"] {
            assert_eq!(
                request_head(&mut with(&[(name, "v")])).unwrap_err().0,
                "invalid field name",
                "{name:?}"
            );
        }
        assert!(request_head(&mut with(&[("x-!#$%&'*+.^_`|~0", "v")])).is_ok());
    }

    #[test]
    fn field_values_must_be_clean() {
        for value in [
            "a\r\nb", "a\nb", "a\rb", "a\0b", "a\x01b", "a\x7fb", " a", "a ", "\ta", "a\t", " ",
        ] {
            assert_eq!(
                request_head(&mut with(&[("x", value)])).unwrap_err().0,
                "invalid field value",
                "{value:?}"
            );
        }
        for value in ["", "a b", "a\tb", "caf\u{e9}", "a,b;c=\"d\""] {
            assert!(
                request_head(&mut with(&[("x", value)])).is_ok(),
                "{value:?}"
            );
        }
        let mut list = fields(&GET);
        list[3].1 = Bytes::from_static(b"/a\nb");
        assert_eq!(
            request_head(&mut list).unwrap_err().0,
            "invalid pseudo-header field value"
        );
    }

    #[test]
    fn connection_specific_fields_are_refused() {
        for name in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
        ] {
            assert_eq!(
                request_head(&mut with(&[(name, "x")])).unwrap_err().0,
                "connection-specific field"
            );
        }
        assert!(request_head(&mut with(&[("te", "trailers")])).is_ok());
        assert!(request_head(&mut with(&[("te", "Trailers")])).is_ok());
        for value in ["gzip", "trailers, deflate", ""] {
            assert_eq!(
                request_head(&mut with(&[("te", value)])).unwrap_err().0,
                "te may only be trailers"
            );
        }
    }

    #[test]
    fn content_length_is_one_number() {
        let length = |values: &[&str]| {
            let extra: Vec<(&str, &str)> = values.iter().map(|v| ("content-length", *v)).collect();
            request_head(&mut with(&extra))
                .map(|head| head.content_length)
                .map_err(|e| e.0)
        };
        assert_eq!(length(&[]), Ok(None));
        assert_eq!(length(&["0"]), Ok(Some(0)));
        assert_eq!(length(&["42"]), Ok(Some(42)));
        assert_eq!(length(&["42", "42"]), Ok(Some(42)));
        assert_eq!(length(&["42, 42"]), Ok(Some(42)));
        assert_eq!(
            length(&["18446744073709551615"]),
            Ok(Some(u64::MAX)),
            "the largest number that fits"
        );
        assert_eq!(length(&["42", "43"]), Err("content-length values differ"));
        assert_eq!(length(&["42, 43"]), Err("content-length values differ"));
        assert_eq!(length(&[""]), Err("content-length is not a number"));
        assert_eq!(length(&["4 2"]), Err("content-length is not a number"));
        assert_eq!(length(&["-1"]), Err("content-length is not a number"));
        assert_eq!(length(&["+1"]), Err("content-length is not a number"));
        assert_eq!(length(&["0x10"]), Err("content-length is not a number"));
        assert_eq!(length(&["1,"]), Err("content-length is not a number"));
        assert_eq!(
            length(&["18446744073709551616"]),
            Err("content-length is too large")
        );
    }

    #[test]
    fn cookies_are_joined() {
        let head = head(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h"),
            (":path", "/"),
            ("cookie", "a=b"),
            ("accept", "*/*"),
            ("cookie", "c=d"),
            ("cookie", "e=f"),
        ]);
        let list: Vec<(&[u8], &[u8])> = head
            .request
            .headers
            .iter()
            .map(|(n, v)| (&n[..], &v[..]))
            .collect();
        assert_eq!(
            list,
            [
                (&b"cookie"[..], &b"a=b; c=d; e=f"[..]),
                (&b"accept"[..], &b"*/*"[..])
            ]
        );
        let single = request_head(&mut with(&[("cookie", "a=b")])).unwrap();
        assert_eq!(single.request.headers.get_str("cookie"), Some("a=b"));
    }

    #[test]
    fn the_kinds_of_request() {
        let kind = |list: &[(&str, &str)]| head(list).kind;
        assert_eq!(kind(&GET), Kind::Ordinary);
        assert_eq!(
            kind(&[
                (":method", "HEAD"),
                (":scheme", "https"),
                (":authority", "h"),
                (":path", "/"),
            ]),
            Kind::HeadOnly
        );
        let tunnel = head(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "/chat?room=1"),
            (":authority", "h"),
            ("sec-websocket-version", "13"),
            ("content-length", "5"),
        ]);
        assert_eq!(tunnel.kind, Kind::Tunnel);
        assert_eq!(&tunnel.request.protocol[..], b"websocket");
        assert_eq!(&tunnel.request.path[..], b"/chat");
        assert_eq!(&tunnel.request.query[..], b"room=1");
        assert!(tunnel.request.wants_websocket());
        assert_eq!(
            tunnel.content_length, None,
            "a CONNECT request has no content"
        );

        let proxy = head(&[(":method", "CONNECT"), (":authority", "example.com:443")]);
        assert_eq!(proxy.kind, Kind::Proxy);
        assert_eq!(&proxy.request.authority[..], b"example.com:443");
        assert!(proxy.request.path.is_empty() && proxy.request.scheme.is_empty());
    }

    #[test]
    fn connect_requests_are_checked() {
        assert_eq!(
            error(&[(":method", "CONNECT")]),
            "no :authority in a CONNECT request"
        );
        assert_eq!(
            error(&[
                (":method", "CONNECT"),
                (":authority", "h:443"),
                (":path", "/")
            ]),
            ":scheme or :path in a CONNECT request"
        );
        assert_eq!(
            error(&[
                (":method", "CONNECT"),
                (":authority", "h:443"),
                (":scheme", "https")
            ]),
            ":scheme or :path in a CONNECT request"
        );
        assert_eq!(
            error(&[
                (":method", "GET"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":authority", "h"),
                (":path", "/"),
            ]),
            ":protocol without CONNECT"
        );
        assert_eq!(
            error(&[
                (":method", "CONNECT"),
                (":protocol", "web socket"),
                (":scheme", "https"),
                (":authority", "h"),
                (":path", "/"),
            ]),
            "invalid :protocol"
        );
        assert_eq!(
            error(&[
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":authority", "h"),
                (":path", "/"),
            ]),
            "no :scheme"
        );
        assert_eq!(
            error(&[
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":authority", "h"),
            ]),
            "no :path"
        );
    }

    #[test]
    fn expect_continue_is_noticed() {
        assert!(
            request_head(&mut with(&[("expect", "100-continue")]))
                .unwrap()
                .expect_continue
        );
        assert!(
            request_head(&mut with(&[("expect", "100-Continue")]))
                .unwrap()
                .expect_continue
        );
        assert!(
            !request_head(&mut with(&[("expect", "something-else")]))
                .unwrap()
                .expect_continue
        );
    }

    #[test]
    fn trailers_have_no_pseudo_header_fields() {
        let check = |list: &[(&str, &str)]| {
            let mut list = fields(list);
            let outcome = check_trailers(&mut list);
            assert!(list.is_empty());
            outcome.map_err(|e| e.0)
        };
        assert_eq!(check(&[]), Ok(()));
        assert_eq!(
            check(&[("grpc-status", "0"), ("x-checksum", "abc")]),
            Ok(())
        );
        assert_eq!(
            check(&[("x", "y"), (":path", "/"), ("Bad", "y")]),
            Err("pseudo-header field in trailers")
        );
        assert_eq!(check(&[("Bad", "y")]), Err("invalid field name"));
        assert_eq!(check(&[("x", "a\nb")]), Err("invalid field value"));
        assert_eq!(
            check(&[("connection", "close")]),
            Err("connection-specific field")
        );
    }

    #[test]
    fn response_fields_are_screened() {
        assert!(sendable(b"content-type", b"text/plain"));
        assert!(sendable(b"x-empty", b""));
        assert!(!sendable(b"Content-Type", b"text/plain"));
        assert!(!sendable(b"x y", b"v"));
        assert!(!sendable(b":status", b"200"));
        assert!(!sendable(b"x", b"a\r\nb"));
        assert!(!sendable(b"x", b" a"));
        assert!(!sendable(b"connection", b"close"));
        assert!(!sendable(b"transfer-encoding", b"chunked"));
        assert!(!sendable(b"keep-alive", b"timeout=5"));
        assert!(!sendable(b"upgrade", b"websocket"));
    }
}
