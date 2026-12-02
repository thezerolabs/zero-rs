//! The origin policy under its default. A WebSocket handshake, and a request
//! that may change state, sent by a page of another origin, are refused
//! before any binding sees them. Reads, requests that carry no origin and
//! requests from the server's own origin are let in.

mod support;

use bytes::Bytes;
use support::*;
use zr_http::{HttpOut, HttpRequest, Version};

/// The host every request here is addressed to.
const HOST: &str = "example.com";

/// A page of another site.
const FOREIGN: &str = "https://elsewhere.example";

/// `request`, addressed to [`HOST`].
fn addressed(mut request: HttpRequest) -> HttpRequest {
    request.authority = Bytes::from_static(HOST.as_bytes());
    request
}

/// `request`, addressed to [`HOST`] and sent by a page of `origin`.
fn from(request: HttpRequest, origin: &'static str) -> HttpRequest {
    with(addressed(request), &[("origin", origin)])
}

/// An extended `CONNECT` to `/ws` over `version`.
fn connect_over(version: Version) -> HttpRequest {
    let mut request = extended_connect();
    request.version = version;
    request
}

/// Checks that `out` turns stream 1 down with 403 and that nothing reached
/// the gateway.
fn expect_forbidden(f: &Fixture, out: Vec<HttpOut>) {
    let response = only_response(out, 1);
    assert_eq!(response.status, 403, "{}", text(&response));
    assert!(text(&response).starts_with("{\"error\":\"forbidden\""));
    assert!(f.gateway.messages.is_empty());
    assert!(f.gateway.stored.is_empty());
    assert!(f.is_idle());
}

/// Checks that `out` accepts a WebSocket on stream 1.
fn expect_accepted(out: Vec<HttpOut>) -> u16 {
    match <[HttpOut; 1]>::try_from(out) {
        Ok(
            [
                HttpOut::Tunnel {
                    stream: 1,
                    response,
                },
            ],
        ) => response.status,
        other => panic!("expected the WebSocket to be accepted, got {other:?}"),
    }
}

#[test]
fn a_websocket_handshake_from_another_origin_is_refused() {
    for request in [
        upgrade(),
        connect_over(Version::H2),
        connect_over(Version::H3),
    ] {
        let mut f = Fixture::plain();
        let out = f.request(1, from(request, FOREIGN));
        expect_forbidden(&f, out);
    }
}

#[test]
fn a_command_from_another_origin_is_refused() {
    let mut f = Fixture::plain();
    let out = f.request(1, from(post("/c/transfer?key=a", b"100"), FOREIGN));
    expect_forbidden(&f, out);
}

#[test]
fn every_request_that_may_change_state_is_checked() {
    for request in [
        post("/q/balance?key=a", b"ask"),
        post("/s/wake?key=a", b""),
        post("/blobs", b"content"),
        http("PUT", "/c/transfer?key=a"),
        http("DELETE", "/c/transfer?key=a"),
        http("PATCH", "/c/transfer?key=a"),
    ] {
        let mut f = Fixture::plain();
        let method = request.method_str().to_string();
        let out = f.request(1, from(request, FOREIGN));
        let response = only_response(out, 1);
        assert_eq!(response.status, 403, "{method}: {}", text(&response));
        assert!(f.gateway.messages.is_empty());
        assert!(f.gateway.stored.is_empty());
    }
}

#[test]
fn origins_that_differ_only_in_part_are_other_origins() {
    for origin in [
        // Another port.
        "https://example.com:8443",
        // A name under it, or one it is a part of.
        "https://www.example.com",
        "https://example.com.elsewhere.example",
        // A page served without TLS, which anyone on the way could have
        // written, sending to the server over TLS.
        "http://example.com",
        // A page with no origin it will name: a sandbox, a file, a redirect
        // across sites.
        "null",
        // Two origins in one field.
        "https://example.com https://elsewhere.example",
        // Not an origin at all.
        "example.com",
        "",
    ] {
        let mut f = Fixture::plain();
        let out = f.request(1, from(post("/c/transfer?key=a", b"100"), origin));
        let response = only_response(out, 1);
        assert_eq!(response.status, 403, "{origin:?}: {}", text(&response));
        assert!(f.gateway.messages.is_empty(), "{origin:?}");
    }

    // An origin field sent twice is refused even if one of them is right.
    let mut f = Fixture::plain();
    let request = with(
        from(post("/c/transfer?key=a", b"100"), "https://example.com"),
        &[("origin", FOREIGN)],
    );
    let out = f.request(1, request);
    expect_forbidden(&f, out);
}

#[test]
fn the_servers_own_origin_is_let_in() {
    for origin in [
        "https://example.com",
        "https://EXAMPLE.com",
        "https://example.com:443",
    ] {
        let mut f = Fixture::plain();
        assert_eq!(
            expect_accepted(f.request(1, from(upgrade(), origin))),
            101,
            "{origin:?}"
        );
        let mut f = Fixture::plain();
        assert_eq!(
            expect_accepted(f.request(1, from(connect_over(Version::H2), origin))),
            200,
            "{origin:?}"
        );
        let mut f = Fixture::plain();
        assert!(
            f.request(1, from(post("/c/x?key=a", b"1"), origin))
                .is_empty()
        );
        assert_eq!(f.gateway.messages.len(), 1, "{origin:?}");
    }

    // A port that is not the default has to be the same on both sides.
    let mut f = Fixture::plain();
    let mut request = from(post("/c/x?key=a", b"1"), "http://example.com:8080");
    request.authority = Bytes::from_static(b"example.com:8080");
    request.scheme = Bytes::from_static(b"http");
    assert!(f.request(1, request).is_empty());
    assert_eq!(f.gateway.messages.len(), 1);

    // The default port, named, is the same as none.
    let mut f = Fixture::plain();
    let mut request = from(post("/c/x?key=a", b"1"), "https://example.com");
    request.authority = Bytes::from_static(b"example.com:443");
    assert!(f.request(1, request).is_empty());
    assert_eq!(f.gateway.messages.len(), 1);

    // A page served over TLS may reach the server without it: a proxy that
    // ends TLS in front of the server passes requests on as plain HTTP. The
    // default port is that of each side's own scheme.
    for authority in ["example.com", "example.com:80"] {
        let mut f = Fixture::plain();
        let mut request = from(post("/c/x?key=a", b"1"), "https://example.com");
        request.authority = Bytes::from_static(authority.as_bytes());
        request.scheme = Bytes::from_static(b"http");
        assert!(f.request(1, request).is_empty(), "{authority}");
        assert_eq!(f.gateway.messages.len(), 1, "{authority}");
    }
}

#[test]
fn requests_that_carry_no_origin_are_let_in() {
    // Clients that are not browsers send none, and a browser always does on
    // the requests the policy is there for.
    let mut f = Fixture::plain();
    assert_eq!(expect_accepted(f.request(1, addressed(upgrade()))), 101);
    let mut f = Fixture::plain();
    assert!(f.request(1, addressed(post("/c/x?key=a", b"1"))).is_empty());
    assert_eq!(f.gateway.messages.len(), 1);
}

#[test]
fn reads_from_another_origin_are_let_in() {
    // A page of another origin cannot read the answer: the server grants no
    // other origin that with CORS fields.
    let mut f = Fixture::plain();
    assert!(
        f.request(1, from(get("/q/balance?key=a"), FOREIGN))
            .is_empty()
    );
    assert_eq!(f.gateway.messages.len(), 1);
    let mut f = Fixture::plain();
    let response = only_response(f.request(1, from(get("/healthz"), FOREIGN)), 1);
    assert_eq!(response.status, 200);
}
