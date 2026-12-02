//! Turning a decoded field section into a request (RFC 9114, section 4).
//!
//! The checks are those of [`zr_hcodec::request`], which HTTP/2 shares,
//! under the rules of HTTP/3. A request that fails one is malformed, which
//! is a stream error of type `H3_MESSAGE_ERROR`.

use bytes::Bytes;
use zr_hcodec::request as checks;
use zr_http::Version;

use crate::qpack::Field;

pub(crate) use zr_hcodec::request::{Head, Malformed};

/// A decoded field as a name and a value.
fn pair(field: Field) -> (Bytes, Bytes) {
    (field.name, field.value)
}

/// Whether a field that a handler supplied may be sent in a response: its
/// name is a lowercase token, its value has no forbidden character, and it
/// is not about the connection.
pub(crate) fn sendable(name: &[u8], value: &[u8]) -> bool {
    checks::sendable(name, value, Version::H3)
}

/// Builds the request that a header section describes.
pub(crate) fn request_head(fields: Vec<Field>) -> Result<Head, Malformed> {
    checks::request_head(fields.into_iter().map(pair), Version::H3)
}

/// Checks a trailer section. Its fields are not kept.
pub(crate) fn check_trailers(fields: Vec<Field>) -> Result<(), Malformed> {
    checks::check_trailers(fields.into_iter().map(pair), Version::H3)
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
                Malformed("invalid field value"),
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
