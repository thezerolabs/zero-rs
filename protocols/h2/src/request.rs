//! Turning a decoded header block into a request (RFC 9113 section 8).
//!
//! The checks are those of [`zr_hcodec::request`], which HTTP/3 shares,
//! under the rules of HTTP/2. A request that fails one is malformed, which
//! is a stream error of type PROTOCOL_ERROR.

use bytes::Bytes;
use zr_hcodec::request as checks;
use zr_http::{HttpRequest, Version};

pub(crate) use zr_hcodec::request::Malformed;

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

/// Whether a field that a handler supplied may be sent in a response: its
/// name is a lowercase token, its value is a valid one, and it is not about
/// the connection.
pub(crate) fn sendable(name: &[u8], value: &[u8]) -> bool {
    checks::sendable(name, value, Version::H2)
}

/// Builds the request that a header block describes. `fields` is emptied.
pub(crate) fn request_head(fields: &mut Vec<(Bytes, Bytes)>) -> Result<Head, Malformed> {
    let head = checks::request_head(fields.drain(..), Version::H2)?;
    let kind = if head.connect && head.request.protocol.is_empty() {
        Kind::Proxy
    } else if head.connect {
        Kind::Tunnel
    } else if head.head_method {
        Kind::HeadOnly
    } else {
        Kind::Ordinary
    };
    Ok(Head {
        request: head.request,
        content_length: head.content_length,
        kind,
        expect_continue: head.expect_continue,
    })
}

/// Checks a trailer section. Its fields are not kept. `fields` is emptied.
pub(crate) fn check_trailers(fields: &mut Vec<(Bytes, Bytes)>) -> Result<(), Malformed> {
    checks::check_trailers(fields.drain(..), Version::H2)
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
