//! What a request has to be before a handler sees it, and what the carrier
//! answers on its own.

use zero_rs_h2::H2Config;

use crate::script::{Answer, Script};
use crate::session::{Session, get_fields};
use crate::wire::{self, Event, code, setting};

/// The fields of a POST to `path`, without a length.
fn post_fields(path: &str) -> [(&str, &str); 4] {
    [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", path),
    ]
}

/// Sends a request that is malformed and checks that its stream is reset,
/// that no handler sees it and that the connection is none the worse.
fn malformed(what: &str, fields: &[(&str, &str)]) {
    let mut s = Session::open(H2Config::default());
    s.request(1, fields, true);
    let got = s.exchange(1);
    assert_eq!(got.reset, Some(code::PROTOCOL_ERROR), "{what}: {got:?}");
    assert!(got.heads.is_empty(), "{what}: {got:?}");
    assert!(s.script().requests.is_empty(), "{what}");
    assert!(s.events.is_empty(), "{what}: {:?}", s.events);
    s.get(3, "/");
    assert_eq!(s.exchange(3).status(), 200, "{what}");
}

/// Sends a request and checks that it is handed over and answered.
fn well_formed(what: &str, fields: &[(&str, &str)]) -> Session {
    let mut s = Session::open(H2Config::default());
    s.request(1, fields, true);
    assert_eq!(s.script().requests.len(), 1, "{what}: {:?}", s.events);
    assert_eq!(s.exchange(1).status(), 200, "{what}");
    s
}

#[test]
fn the_pseudo_header_fields_of_a_request_are_checked() {
    let cases: &[(&str, &[(&str, &str)])] = &[
        (
            "no :method",
            &[(":scheme", "https"), (":authority", "a"), (":path", "/")],
        ),
        (
            "no :scheme",
            &[(":method", "GET"), (":authority", "a"), (":path", "/")],
        ),
        (
            "no :path",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
            ],
        ),
        (
            "an empty :path",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", ""),
            ],
        ),
        (
            "a :path that is not a path",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "index.html"),
            ],
        ),
        (
            "a :path with a space",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/a b"),
            ],
        ),
        (
            "an asterisk for a method that is not OPTIONS",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "*"),
            ],
        ),
        (
            ":method twice",
            &[
                (":method", "GET"),
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
            ],
        ),
        (
            ":scheme twice",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
            ],
        ),
        (
            ":path twice",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
                (":path", "/"),
            ],
        ),
        (
            ":authority twice",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":authority", "a"),
                (":path", "/"),
            ],
        ),
        (
            "a pseudo-header field that does not exist",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
                (":version", "2"),
            ],
        ),
        (
            "a pseudo-header field of responses",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
                (":status", "200"),
            ],
        ),
        (
            "a pseudo-header field after another field",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                ("accept", "*/*"),
                (":path", "/"),
            ],
        ),
        (
            "a method that is not a token",
            &[
                (":method", "GET /"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
            ],
        ),
        (
            "an empty method",
            &[
                (":method", ""),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
            ],
        ),
        (
            "a scheme that is not one",
            &[
                (":method", "GET"),
                (":scheme", "ht tps"),
                (":authority", "a"),
                (":path", "/"),
            ],
        ),
        (
            "an authority with user information",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "user@example.com"),
                (":path", "/"),
            ],
        ),
        (
            "an empty authority",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", ""),
                (":path", "/"),
            ],
        ),
        (
            "neither :authority nor host",
            &[(":method", "GET"), (":scheme", "https"), (":path", "/")],
        ),
        (
            ":authority and host that differ",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("host", "example.org"),
            ],
        ),
        (
            "two hosts",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                ("host", "example.com"),
                ("host", "example.org"),
            ],
        ),
        (
            ":protocol on a request that is not CONNECT",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
                (":protocol", "websocket"),
            ],
        ),
        (
            "a CONNECT with a path and no protocol",
            &[
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":authority", "a:443"),
                (":path", "/"),
            ],
        ),
        (
            "a CONNECT with nowhere to connect to",
            &[(":method", "CONNECT")],
        ),
        (
            "a control character in a pseudo-header field",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/a\r\nb"),
            ],
        ),
        ("no fields at all", &[]),
    ];
    for (what, fields) in cases {
        malformed(what, fields);
    }
}

#[test]
fn the_other_fields_of_a_request_are_checked() {
    let cases: &[(&str, &str, &str)] = &[
        ("an uppercase letter in a name", "Accept", "*/*"),
        ("a name in capitals", "ACCEPT", "*/*"),
        ("a space in a name", "x y", "v"),
        ("a colon in a name", "x:y", "v"),
        ("an empty name", "", "v"),
        ("a name that is not ASCII", "caf\u{e9}", "v"),
        ("connection", "connection", "close"),
        ("keep-alive", "keep-alive", "timeout=5"),
        ("proxy-connection", "proxy-connection", "keep-alive"),
        ("transfer-encoding", "transfer-encoding", "chunked"),
        ("upgrade", "upgrade", "websocket"),
        ("te with a coding", "te", "gzip"),
        ("te with a coding as well", "te", "trailers, deflate"),
        ("a line feed in a value", "x-v", "a\nb"),
        ("a carriage return in a value", "x-v", "a\rb"),
        ("a NUL in a value", "x-v", "a\0b"),
        ("a DEL in a value", "x-v", "a\u{7f}b"),
        ("a space before a value", "x-v", " v"),
        ("a tab after a value", "x-v", "v\t"),
        ("a length that is not a number", "content-length", "five"),
        ("a negative length", "content-length", "-1"),
        ("a length with a sign", "content-length", "+0"),
        ("an empty length", "content-length", ""),
        ("two lengths in one field", "content-length", "0, 1"),
        (
            "a length too large to count",
            "content-length",
            "18446744073709551616",
        ),
    ];
    for (what, name, value) in cases {
        let mut fields = get_fields("/").to_vec();
        fields.push((name, value));
        malformed(what, &fields);
    }
    let mut fields = get_fields("/").to_vec();
    fields.push(("content-length", "0"));
    fields.push(("content-length", "1"));
    malformed("two lengths in two fields", &fields);
}

#[test]
fn requests_that_only_look_unusual_are_accepted() {
    let cases: &[(&str, &[(&str, &str)])] = &[
        ("te: trailers", &[("te", "trailers")]),
        ("te in another case", &[("te", "Trailers")]),
        ("host that agrees", &[("host", "EXAMPLE.com")]),
        ("an empty value", &[("x-empty", "")]),
        (
            "bytes above ASCII and a tab in a value",
            &[("x-text", "caf\u{e9}\tcr\u{e8}me")],
        ),
        (
            "the same length twice",
            &[("content-length", "0"), ("content-length", "0")],
        ),
        (
            "the same length twice in one field",
            &[("content-length", "0, 0")],
        ),
        (
            "every character a name may have",
            &[("!#$%&'*+-.^_`|~09az", "v")],
        ),
    ];
    for (what, extra) in cases {
        let mut fields = get_fields("/").to_vec();
        fields.extend_from_slice(extra);
        well_formed(what, &fields);
    }
    let s = well_formed(
        "OPTIONS for the server as a whole",
        &[
            (":method", "OPTIONS"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "*"),
        ],
    );
    assert_eq!(&s.script().request(1).path[..], b"*");
    let s = well_formed(
        "a method no one has heard of",
        &[
            (":method", "BREW"),
            (":scheme", "coffee"),
            (":path", "/pot-1?milk"),
        ],
    );
    let request = s.script().request(1);
    assert_eq!(&request.method[..], b"BREW");
    assert_eq!(&request.scheme[..], b"coffee");
    assert!(request.authority.is_empty());
    assert_eq!(&request.query[..], b"milk");
    let s = well_formed(
        "pseudo-header fields in another order",
        &[
            (":path", "/?"),
            (":authority", "example.com:8443"),
            (":scheme", "https"),
            (":method", "DELETE"),
        ],
    );
    let request = s.script().request(1);
    assert_eq!(&request.path[..], b"/");
    assert!(request.query.is_empty());
    assert_eq!(&request.authority[..], b"example.com:8443");
}

#[test]
fn content_length_has_to_be_the_length_of_the_content() {
    let with_length = |length: &'static str| {
        let mut fields = post_fields("/").to_vec();
        fields.push(("content-length", length));
        fields
    };

    // A length, and no content at all.
    let mut s = Session::open(H2Config::default());
    s.request(1, &with_length("5"), true);
    s.expect_reset(1, code::PROTOCOL_ERROR);

    // Less than was said.
    s.request(3, &with_length("5"), false);
    s.send(&wire::data(3, b"abc", true));
    s.expect_reset(3, code::PROTOCOL_ERROR);

    // More than was said, which is known before the end.
    s.request(5, &with_length("5"), false);
    s.send(&wire::data(5, b"abcdef", false));
    s.expect_reset(5, code::PROTOCOL_ERROR);

    // More than was said, over several frames.
    s.request(7, &with_length("5"), false);
    s.send(&wire::data(7, b"abc", false));
    assert!(s.events.is_empty());
    s.send(&wire::data(7, b"def", true));
    s.expect_reset(7, code::PROTOCOL_ERROR);

    // Less than was said, ended by trailers.
    s.request(9, &with_length("5"), false);
    s.send(&wire::data(9, b"abc", false));
    let trailers = s.block(&[("x-checksum", "1")]);
    s.send(&wire::headers(9, &trailers, true));
    s.expect_reset(9, code::PROTOCOL_ERROR);

    // Padding is not content.
    s.request(11, &with_length("5"), false);
    s.send(&wire::padded_data(11, b"abc", 2, true));
    s.expect_reset(11, code::PROTOCOL_ERROR);
    assert!(s.script().requests.is_empty());
    assert!(s.events.is_empty());

    // Exactly what was said, in every shape.
    s.request(13, &with_length("5"), false);
    s.send(&wire::data(13, b"abcde", true));
    assert_eq!(&s.script().request(13).body[..], b"abcde");
    s.request(15, &with_length("5"), false);
    s.send(&wire::data(15, b"ab", false));
    s.send(&wire::data(15, &[], false));
    s.send(&wire::padded_data(15, b"cde", 9, false));
    s.send(&wire::data(15, &[], true));
    assert_eq!(&s.script().request(15).body[..], b"abcde");
    s.request(17, &with_length("0"), true);
    assert!(s.script().request(17).body.is_empty());
    s.request(19, &with_length("0"), false);
    s.send(&wire::data(19, &[], true));
    assert!(s.script().request(19).body.is_empty());
    s.request(21, &with_length("5, 5"), false);
    s.send(&wire::data(21, b"abcde", true));
    assert_eq!(&s.script().request(21).body[..], b"abcde");
    for stream in [13, 15, 17, 19, 21] {
        assert_eq!(s.exchange(stream).status(), 200);
    }
    assert!(s.events.is_empty());
}

#[test]
fn trailers_are_checked_and_then_dropped() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &post_fields("/trailers"), false);
    s.send(&wire::data(1, b"body", false));
    assert!(s.script().requests.is_empty());
    let trailers = s.block(&[("x-checksum", "abc"), ("x-more", "1")]);
    let (first, rest) = trailers.split_at(2);
    s.send(&wire::headers_start(1, first, true));
    s.send(&wire::continuation(1, rest, true));
    let request = s.script().request(1);
    assert_eq!(&request.body[..], b"body");
    assert_eq!(request.headers.get_str("x-checksum"), None);
    assert_eq!(request.headers.len(), 0);
    assert_eq!(s.exchange(1).body, b"body");

    // Trailers with nothing in them, after no body at all.
    s.request(3, &post_fields("/"), false);
    s.send(&wire::headers(3, &[], true));
    assert!(s.script().request(3).body.is_empty());
    assert_eq!(s.exchange(3).status(), 200);
}

#[test]
fn trailers_that_break_a_rule_reset_the_stream() {
    let cases: &[(&str, &[(&str, &str)])] = &[
        ("a pseudo-header field", &[(":path", "/")]),
        ("a response pseudo-header field", &[(":status", "200")]),
        ("a field about the connection", &[("connection", "close")]),
        ("an uppercase name", &[("X-Checksum", "1")]),
        ("a bad value", &[("x-checksum", "a\nb")]),
        ("te with a coding", &[("te", "gzip")]),
    ];
    for (what, fields) in cases {
        let mut s = Session::open(H2Config::default());
        s.request(1, &post_fields("/"), false);
        s.send(&wire::data(1, b"body", false));
        let trailers = s.block(fields);
        s.send(&wire::headers(1, &trailers, true));
        let got = s.exchange(1);
        assert_eq!(got.reset, Some(code::PROTOCOL_ERROR), "{what}");
        assert!(s.script().requests.is_empty(), "{what}");
        s.expect_alive();
    }
    // Trailers end the request. A header block in the middle of a body
    // that does not is no trailer section.
    let mut s = Session::open(H2Config::default());
    s.request(1, &post_fields("/"), false);
    let trailers = s.block(&[("x-checksum", "1")]);
    s.send(&wire::headers(1, &trailers, false));
    s.expect_reset(1, code::PROTOCOL_ERROR);
    assert!(s.script().requests.is_empty());
    s.expect_alive();
}

#[test]
fn a_plain_connect_is_answered_501() {
    let mut s = Session::open(H2Config::default());
    s.request(
        1,
        &[(":method", "CONNECT"), (":authority", "example.com:443")],
        false,
    );
    let got = s.exchange(1);
    assert_eq!(got.status(), 501);
    assert_eq!(got.body, b"CONNECT to a host is not implemented\n");
    assert_eq!(got.header("content-length"), Some("37"));
    // The response is whole and the client's side is not, so it is told
    // to stop.
    assert!(got.ended);
    assert_eq!(got.reset, Some(code::NO_ERROR));
    assert!(s.script().requests.is_empty());
    // What it sends before it hears is let pass.
    s.send(&wire::data(1, b"tunnel bytes", false));
    assert!(s.events.is_empty());
    s.expect_alive();
}

#[test]
fn a_body_larger_than_the_handler_allows_is_answered_413() {
    let mut script = Script::new(Answer::Echo);
    script.limits = vec![("/small", 10), ("/none", 0)];
    script.limit = 100_000;
    let mut s = Session::open_with(H2Config::default(), script, &[]);

    // Known from the length it declares, before any of it is sent.
    let mut fields = post_fields("/small").to_vec();
    fields.push(("content-length", "11"));
    s.request(1, &fields, false);
    let got = s.exchange(1);
    assert_eq!(got.status(), 413);
    assert_eq!(got.body, b"request body too large\n");
    assert!(got.ended);
    assert_eq!(got.reset, Some(code::NO_ERROR));
    // The body that follows anyway is let pass.
    s.send(&wire::data(1, b"0123456789a", true));
    assert!(s.events.is_empty());

    // Known only when it arrives.
    s.request(3, &post_fields("/small"), false);
    s.send(&wire::data(3, b"0123456789", false));
    assert!(s.events.is_empty());
    s.send(&wire::data(3, b"a", false));
    let got = s.exchange(3);
    assert_eq!(got.status(), 413);
    assert_eq!(got.reset, Some(code::NO_ERROR));

    // When the last frame is the one too many, both sides have ended and
    // there is nothing to stop.
    s.request(5, &post_fields("/small"), false);
    s.send(&wire::data(5, b"0123456789ab", true));
    let got = s.exchange(5);
    assert_eq!(got.status(), 413);
    assert!(got.ended);
    assert_eq!(got.reset, None);

    // No handler saw any of them.
    assert!(s.script().requests.is_empty());
    assert!(s.script().closed.is_empty());

    // A body of exactly the limit is fine, and so is none where none is
    // allowed.
    s.request(7, &post_fields("/small"), false);
    s.send(&wire::data(7, b"0123456789", true));
    assert_eq!(&s.script().request(7).body[..], b"0123456789");
    assert_eq!(s.exchange(7).status(), 200);
    s.request(9, &post_fields("/none"), true);
    assert_eq!(s.exchange(9).status(), 200);
    s.request(11, &post_fields("/none"), false);
    s.send(&wire::data(11, b"x", true));
    assert_eq!(s.exchange(11).status(), 413);
    // Other paths have the other limit.
    s.post(13, "/large", &[1; 100_000]);
    assert_eq!(s.script().request(13).body.len(), 100_000);
    s.events.clear();
    s.grant(0, 1 << 20);
    s.post(15, "/large", &[1; 100_001]);
    assert_eq!(s.exchange(15).status(), 413);
    assert_eq!(s.script().requests.len(), 3);
}

#[test]
fn a_header_list_larger_than_the_limit_is_answered_431() {
    let mut s = Session::open(H2Config {
        max_header_list_size: 1_000,
        ..H2Config::default()
    });
    let large = "x".repeat(900);
    let mut fields = get_fields("/large").to_vec();
    fields.push(("x-large", large.as_str()));
    s.request(1, &fields, true);
    let got = s.exchange(1);
    assert_eq!(got.status(), 431);
    assert_eq!(got.body, b"request header fields too large\n");
    assert!(got.ended);
    assert_eq!(got.reset, None);

    // With a body still to come, the client is told to keep it.
    let mut fields = post_fields("/large").to_vec();
    fields.push(("x-large", large.as_str()));
    s.request(3, &fields, false);
    let got = s.exchange(3);
    assert_eq!(got.status(), 431);
    assert_eq!(got.reset, Some(code::NO_ERROR));

    // An answer to HEAD has no content, this one included.
    s.request(
        5,
        &[
            (":method", "HEAD"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
            ("x-large", large.as_str()),
        ],
        true,
    );
    let got = s.exchange(5);
    assert_eq!(got.status(), 431);
    assert!(got.ended && got.data_frames.is_empty());

    // Trailers count by themselves, and are too many here.
    s.request(7, &post_fields("/"), false);
    s.send(&wire::data(7, b"body", false));
    let trailers = s.block(&[("x-large", large.as_str()), ("x-more", large.as_str())]);
    s.send(&wire::headers(7, &trailers, true));
    let got = s.exchange(7);
    assert_eq!(got.status(), 431);
    assert!(got.ended);
    assert_eq!(got.reset, None);

    assert!(s.script().requests.is_empty());
    // A list of exactly the limit is fine, and one byte more is not. Each
    // field counts for its name, its value and 32 bytes more.
    let others: usize = get_fields("/fits")
        .iter()
        .map(|(name, value)| name.len() + value.len() + 32)
        .sum();
    let fits = "x".repeat(1_000 - others - 32 - "x-large".len());
    let mut fields = get_fields("/fits").to_vec();
    fields.push(("x-large", fits.as_str()));
    s.request(9, &fields, true);
    assert_eq!(s.exchange(9).status(), 200);
    let mut fields = get_fields("/fits").to_vec();
    fields.push(("x-larger", fits.as_str()));
    s.request(11, &fields, true);
    assert_eq!(s.exchange(11).status(), 431);
    assert_eq!(s.script().requests.len(), 1);
    assert_eq!(s.wire.theirs[&setting::MAX_HEADER_LIST_SIZE], 1_000);
}

#[test]
fn a_client_that_waits_for_100_continue_gets_it() {
    let mut s = Session::open(H2Config::default());
    let mut fields = post_fields("/upload").to_vec();
    fields.push(("expect", "100-continue"));
    fields.push(("content-length", "4"));
    s.request(1, &fields, false);
    assert_eq!(
        s.next(),
        Event::Headers {
            stream: 1,
            fields: vec![(":status".to_string(), "100".to_string())],
            end_stream: false,
            frames: 1,
        }
    );
    assert!(s.events.is_empty());
    s.send(&wire::data(1, b"body", true));
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.body, b"body");

    // A request that is whole already has nothing to wait for.
    let mut fields = get_fields("/").to_vec();
    fields.push(("expect", "100-continue"));
    s.request(3, &fields, true);
    let got = s.exchange(3);
    assert_eq!(got.heads.len(), 1);
    assert_eq!(got.status(), 200);

    // A body that will not be taken is not asked for.
    s.script_mut().limit = 3;
    let mut fields = post_fields("/upload").to_vec();
    fields.push(("expect", "100-continue"));
    fields.push(("content-length", "4"));
    s.request(5, &fields, false);
    let got = s.exchange(5);
    assert_eq!(got.heads.len(), 1);
    assert_eq!(got.status(), 413);
}

#[test]
fn an_authority_holds_only_what_a_uri_allows_there() {
    // RFC 3986 section 3.2: a host is letters, digits, a few marks, percent
    // escapes and an IP literal in brackets; then a port. HTTP/1.1 refuses
    // every other byte in `host`, and the comma as well, and so does this
    // carrier.
    for bad in [
        "exa\"mple.com",
        "example.com{1}",
        "a|b.example",
        "a\\b.example",
        "a^b.example",
        "<example.com>",
        "a`b.example",
        "ex\u{e4}mple.com",
        // A comma is what joins two fields into one.
        "a.example,b.example",
    ] {
        malformed(
            bad,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", bad),
                (":path", "/"),
            ],
        );
        malformed(
            bad,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                ("host", bad),
            ],
        );
    }
    for good in [
        "example.com",
        "EXAMPLE.com:8443",
        "[2001:db8::1]:443",
        "192.0.2.1",
        "xn--exmple-cua.com",
        "a-b_c~d.example",
        "sub!$&'()*+;=.example",
        "%65xample.com",
    ] {
        well_formed(
            good,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", good),
                (":path", "/"),
            ],
        );
    }
}
