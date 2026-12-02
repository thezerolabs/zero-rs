//! The origin policy. Under its default, a WebSocket handshake and a request
//! that may change state, sent by a page of another origin, are refused
//! before any binding sees them. Reads, requests that carry no origin and
//! requests from the server's own origin are let in. A listener can let in
//! other origins, or any, name the hosts it answers for, and require a
//! content type for commands.

mod support;

use std::sync::Arc;

use bytes::Bytes;
use support::*;
use zero_rs_web::{
    GatewayHandler, MediaType, OriginPolicy, PlainBinding, PlainConfig, Router, WebLimits,
};
use zr_gateway::ConnInfo;
use zr_gateway::testing::Recorder;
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

/// The plain binding, with its handler under `policy`.
fn under(policy: OriginPolicy) -> Fixture {
    under_with(policy, PlainConfig::default())
}

/// The plain binding with `config`, with its handler under `policy`.
fn under_with(policy: OriginPolicy, config: PlainConfig) -> Fixture {
    let router = Router::new().mount(Arc::new(PlainBinding::new(config)));
    Fixture {
        handler: GatewayHandler::new(Arc::new(router), WebLimits::default(), ConnInfo::memory(1))
            .with_policy(Arc::new(policy)),
        gateway: Recorder::new(),
    }
}

/// Whether a command, addressed to [`HOST`] from `origin`, reaches the
/// gateway under `policy`. If not, the status it was answered with.
fn command_from(policy: &OriginPolicy, origin: &'static str) -> Result<(), u16> {
    let mut f = under(policy.clone());
    let out = f.request(1, from(post("/c/x?key=a", b"1"), origin));
    if out.is_empty() && f.gateway.messages.len() == 1 {
        Ok(())
    } else {
        Err(only_response(out, 1).status)
    }
}

#[test]
fn a_listener_can_let_in_other_origins() {
    let policy = OriginPolicy::same_origin()
        .allow_origin("https://app.example")
        .and_then(|policy| policy.allow_origin("http://localhost:8080"))
        .unwrap();
    assert_eq!(command_from(&policy, "https://app.example"), Ok(()));
    assert_eq!(command_from(&policy, "https://APP.example:443"), Ok(()));
    assert_eq!(command_from(&policy, "http://localhost:8080"), Ok(()));
    assert_eq!(command_from(&policy, "https://example.com"), Ok(()));
    assert_eq!(command_from(&policy, "http://app.example"), Err(403));
    assert_eq!(command_from(&policy, "http://localhost"), Err(403));
    assert_eq!(command_from(&policy, FOREIGN), Err(403));
    assert_eq!(command_from(&policy, "null"), Err(403));

    let mut f = under(policy);
    assert_eq!(
        expect_accepted(f.request(1, from(upgrade(), "https://app.example"))),
        101
    );
}

#[test]
fn a_listener_can_let_in_any_origin() {
    let star = OriginPolicy::same_origin().allow_origin("*").unwrap();
    for policy in [OriginPolicy::any_origin(), star] {
        assert_eq!(command_from(&policy, FOREIGN), Ok(()));
        assert_eq!(command_from(&policy, "null"), Ok(()));
        let mut f = under(policy);
        assert_eq!(expect_accepted(f.request(1, from(upgrade(), FOREIGN))), 101);
    }
}

#[test]
fn a_host_the_listener_does_not_answer_for_is_misdirected() {
    let policy = OriginPolicy::same_origin()
        .allow_host("example.com")
        .and_then(|policy| policy.allow_host("api.example:8443"))
        .unwrap();
    let status = |authority: &'static str, scheme: &'static str| {
        let mut f = under(policy.clone());
        let mut request = get("/healthz");
        request.authority = Bytes::from_static(authority.as_bytes());
        request.scheme = Bytes::from_static(scheme.as_bytes());
        only_response(f.request(1, request), 1).status
    };
    // A host named with no port is answered on every port.
    assert_eq!(status("example.com", "https"), 200);
    assert_eq!(status("EXAMPLE.com:8080", "http"), 200);
    // One named with a port, only on that port.
    assert_eq!(status("api.example:8443", "https"), 200);
    assert_eq!(status("api.example", "https"), 421);
    assert_eq!(status("api.example:443", "https"), 421);
    // Any other host, or none, even for a read: a page whose own name has
    // been pointed at the server's address names its own host.
    assert_eq!(status("elsewhere.example", "https"), 421);
    assert_eq!(status("192.0.2.1", "https"), 421);
    assert_eq!(status("", "https"), 421);

    let mut f = under(policy);
    let mut request = from(post("/c/x?key=a", b"1"), "https://elsewhere.example");
    request.authority = Bytes::from_static(b"elsewhere.example");
    let response = only_response(f.request(1, request), 1);
    assert_eq!(response.status, 421);
    assert!(text(&response).starts_with("{\"error\":\"misdirected\""));
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}

#[test]
fn a_listener_can_require_a_content_type_for_commands() {
    let config = PlainConfig {
        command_content_type: Some("application/json".parse().expect("a media type")),
        ..PlainConfig::default()
    };
    let command = |fields: &[(&'static str, &'static str)]| {
        let mut f = under_with(OriginPolicy::default(), config.clone());
        let out = f.request(1, with(addressed(post("/c/x?key=a", b"{}")), fields));
        if out.is_empty() && f.gateway.messages.len() == 1 {
            Ok(())
        } else {
            let response = only_response(out, 1);
            assert!(f.gateway.messages.is_empty());
            Err((response.status, text(&response).to_string()))
        }
    };
    assert_eq!(command(&[("content-type", "application/json")]), Ok(()));
    assert_eq!(
        command(&[("content-type", "Application/JSON; charset=utf-8")]),
        Ok(())
    );
    let refused: [&[(&'static str, &'static str)]; 5] = [
        &[],
        &[("content-type", "text/plain")],
        &[("content-type", "application/x-www-form-urlencoded")],
        &[("content-type", "application/jsonx")],
        &[
            ("content-type", "application/json"),
            ("content-type", "text/plain"),
        ],
    ];
    for fields in refused {
        let Err((status, body)) = command(fields) else {
            panic!("{fields:?} was taken");
        };
        assert_eq!(status, 415, "{fields:?}");
        assert!(body.starts_with("{\"error\":\"unsupportedmediatype\""));
    }

    // Only commands: a query is sent with whatever type it likes.
    let mut f = under_with(OriginPolicy::default(), config);
    let request = with(
        addressed(post("/q/balance?key=a", b"ask")),
        &[("content-type", "text/plain")],
    );
    assert!(f.request(1, request).is_empty());
    assert_eq!(f.gateway.messages.len(), 1);

    // By default any type is taken.
    let mut f = Fixture::plain();
    let request = with(
        addressed(post("/c/x?key=a", b"1")),
        &[("content-type", "text/plain")],
    );
    assert!(f.request(1, request).is_empty());
    assert_eq!(f.gateway.messages.len(), 1);
}

#[test]
fn a_content_type_required_with_parameters_is_compared_by_its_media_type() {
    for setting in [
        "application/json; charset=utf-8",
        "Application/JSON;charset=UTF-8",
        " application/json ; q=1",
    ] {
        let config = PlainConfig {
            command_content_type: Some(setting.parse().expect("a media type")),
            ..PlainConfig::default()
        };
        let status = |sent: &'static str| {
            let mut f = under_with(OriginPolicy::default(), config.clone());
            let request = with(
                addressed(post("/c/x?key=a", b"{}")),
                &[("content-type", sent)],
            );
            let out = f.request(1, request);
            if out.is_empty() && f.gateway.messages.len() == 1 {
                None
            } else {
                Some(only_response(out, 1).status)
            }
        };
        for sent in [
            "application/json",
            "application/json; charset=utf-8",
            "APPLICATION/json;charset=latin1",
        ] {
            assert_eq!(status(sent), None, "{sent:?} under {setting:?}");
        }
        for sent in ["text/plain; charset=utf-8", "application/jsonx"] {
            assert_eq!(status(sent), Some(415), "{sent:?} under {setting:?}");
        }
    }
}

#[test]
fn a_content_type_that_is_not_a_media_type_is_refused_when_the_configuration_is_built() {
    for setting in [
        "",
        "json",
        "application/",
        "/json",
        "application/json/x",
        "application json",
        "application/js\u{f6}n",
        "*/*",
        "application/*",
        "; charset=utf-8",
    ] {
        let refused = MediaType::parse(setting).expect_err(setting);
        assert!(refused.to_string().contains("a media type"), "{refused}");
        assert!(setting.parse::<MediaType>().is_err(), "{setting:?}");
    }
    for (setting, media) in [
        ("application/json", "application/json"),
        (
            "Application/Vnd.API+JSON; ext=x",
            "application/vnd.api+json",
        ),
        ("\ttext/plain ;charset=utf-8", "text/plain"),
    ] {
        let parsed = MediaType::parse(setting).expect(setting);
        assert_eq!(parsed.as_str(), media);
        assert_eq!(parsed.to_string(), media);
    }
}
