//! How refusals and other errors are shown over HTTP.
//!
//! Every error response has the same JSON body:
//!
//! ```text
//! {"error":"overloaded","detail":"the queue is full"}
//! ```
//!
//! `error` is the name of the refusal code in lowercase, or a name of the
//! same kind for an error that is HTTP's own, such as `methodnotallowed`.
//! `detail` is text for a person.

use std::fmt::Write as _;

use zr_core::{Refusal, RefusalCode};
use zr_http::HttpResponse;

/// The HTTP status for a refusal code.
pub fn refusal_status(code: RefusalCode) -> u16 {
    match code {
        RefusalCode::Overloaded => 503,
        RefusalCode::Stopped => 503,
        RefusalCode::Unauthorized => 401,
        RefusalCode::Forbidden => 403,
        RefusalCode::TooLarge => 413,
        RefusalCode::BadMessage => 400,
        RefusalCode::TooEarly => 425,
        RefusalCode::RateLimited => 429,
        RefusalCode::NotFound => 404,
        RefusalCode::Unsupported => 501,
        RefusalCode::ShuttingDown => 503,
        RefusalCode::Internal => 500,
        RefusalCode::PositionLost | RefusalCode::NotCaughtUp | RefusalCode::Damaged => 500,
        RefusalCode::NotLeader => 503,
        RefusalCode::Unavailable => 503,
        RefusalCode::Moved => 503,
        RefusalCode::Unknown => 503,
        _ => 503,
    }
}

/// The name of a refusal code as it appears in an error body: the code's
/// name in lowercase.
pub fn refusal_name(code: RefusalCode) -> &'static str {
    match code {
        RefusalCode::Overloaded => "overloaded",
        RefusalCode::Stopped => "stopped",
        RefusalCode::Unauthorized => "unauthorized",
        RefusalCode::Forbidden => "forbidden",
        RefusalCode::TooLarge => "toolarge",
        RefusalCode::BadMessage => "badmessage",
        RefusalCode::TooEarly => "tooearly",
        RefusalCode::RateLimited => "ratelimited",
        RefusalCode::NotFound => "notfound",
        RefusalCode::Unsupported => "unsupported",
        RefusalCode::ShuttingDown => "shuttingdown",
        RefusalCode::Internal => "internal",
        RefusalCode::PositionLost => "positionlost",
        RefusalCode::NotCaughtUp => "notcaughtup",
        RefusalCode::Damaged => "damaged",
        RefusalCode::NotLeader => "notleader",
        RefusalCode::Unavailable => "unavailable",
        RefusalCode::Moved => "moved",
        RefusalCode::Unknown => "unknown",
        _ => "unknown",
    }
}

/// The response for a refusal.
///
/// | Code | Status | Extra header fields |
/// |---|---|---|
/// | `Overloaded` | 503 | `retry-after`, `zr-retry-after-ms` |
/// | `Stopped` | 503 | |
/// | `Unauthorized` | 401 | `www-authenticate: Bearer` |
/// | `Forbidden` | 403 | |
/// | `TooLarge` | 413 | |
/// | `BadMessage` | 400 | |
/// | `TooEarly` | 425 | |
/// | `RateLimited` | 429 | `retry-after` |
/// | `NotFound` | 404 | |
/// | `Unsupported` | 501 | |
/// | `ShuttingDown` | 503 | |
/// | `Internal` | 500 | |
/// | `NotLeader` | 503 | `zr-leader` |
/// | `Unavailable` | 503 | `retry-after`, `zr-retry-after-ms` |
/// | `Moved` | 503 | |
/// | `Unknown` | 503 | |
///
/// `retry-after` is the refusal's retry hint in whole seconds, rounded up
/// and at least one. `zr-retry-after-ms` is the hint itself. Any other
/// refusal that carries a hint gets both fields too. `zr-leader` is the
/// replica number of the primary, when a `NotLeader` refusal knows it
/// (D305).
pub fn refusal_response(refusal: &Refusal) -> HttpResponse {
    let mut response = error_response(
        refusal_status(refusal.code),
        refusal_name(refusal.code),
        &refusal.detail,
    );
    let hint = refusal.retry_after_ms;
    let seconds = hint.div_ceil(1000).max(1);
    match refusal.code {
        RefusalCode::Overloaded => {
            response = response
                .header("retry-after", seconds.to_string())
                .header("zr-retry-after-ms", hint.to_string());
        }
        RefusalCode::RateLimited => {
            response = response.header("retry-after", seconds.to_string());
            if hint > 0 {
                response = response.header("zr-retry-after-ms", hint.to_string());
            }
        }
        RefusalCode::Unauthorized => {
            response = response.header("www-authenticate", "Bearer");
        }
        _ if hint > 0 => {
            response = response
                .header("retry-after", seconds.to_string())
                .header("zr-retry-after-ms", hint.to_string());
        }
        _ => {}
    }
    if let (RefusalCode::NotLeader, Some(leader)) = (refusal.code, refusal.leader) {
        response = response.header("zr-leader", leader.to_string());
    }
    response
}

/// The response for a refusal on a request that sent a `~<incarnation>`
/// position suffix or called a durability endpoint (`/wait-durable` or
/// `/boundaries`).
///
/// Maps [`RefusalCode::PositionLost`] to `410 Gone` with `"incarnation"` and
/// `"boundary"` fields in the JSON body, and [`RefusalCode::NotCaughtUp`] to
/// `503 Service Unavailable` with `retry-after`, `zr-retry-after-ms`, and
/// `"incarnation"` in the JSON body. Every other code uses
/// [`refusal_response`].
pub fn promise_refusal_response(refusal: &Refusal) -> HttpResponse {
    match refusal.code {
        RefusalCode::PositionLost => {
            let mut body = String::with_capacity(64 + refusal.detail.len());
            body.push_str("{\"error\":\"positionlost\",\"detail\":");
            json_string(&mut body, &refusal.detail);
            if let Some(incarnation) = refusal.incarnation {
                let _ = write!(body, ",\"incarnation\":{incarnation}");
            }
            if let Some(boundary) = refusal.boundary {
                let _ = write!(body, ",\"boundary\":{}", boundary.0);
            }
            body.push('}');
            HttpResponse::json(410, body)
        }
        RefusalCode::NotCaughtUp => {
            let mut body = String::with_capacity(48 + refusal.detail.len());
            body.push_str("{\"error\":\"notcaughtup\",\"detail\":");
            json_string(&mut body, &refusal.detail);
            if let Some(incarnation) = refusal.incarnation {
                let _ = write!(body, ",\"incarnation\":{incarnation}");
            }
            body.push('}');
            let hint = refusal.retry_after_ms;
            let seconds = hint.div_ceil(1000).max(1);
            HttpResponse::json(503, body)
                .header("retry-after", seconds.to_string())
                .header("zr-retry-after-ms", hint.to_string())
        }
        _ => refusal_response(refusal),
    }
}

/// The response for a refusal on a request that did not send a
/// `~<incarnation>` suffix or call a durability endpoint: hides
/// [`RefusalCode::PositionLost`] and [`RefusalCode::NotCaughtUp`] behind
/// `500 internal`.
pub(crate) fn non_promise_refusal_response(refusal: &Refusal) -> HttpResponse {
    match refusal.code {
        RefusalCode::PositionLost | RefusalCode::NotCaughtUp => {
            error_response(500, "internal", &refusal.detail)
        }
        _ => refusal_response(refusal),
    }
}

/// An error response with the JSON body every error has.
pub fn error_response(status: u16, error: &str, detail: &str) -> HttpResponse {
    HttpResponse::json(status, error_body(error, detail))
}

/// The JSON body of an error: `{"error":"<error>","detail":"<detail>"}`.
pub fn error_body(error: &str, detail: &str) -> String {
    let mut body = String::with_capacity(24 + error.len() + detail.len());
    body.push_str("{\"error\":");
    json_string(&mut body, error);
    body.push_str(",\"detail\":");
    json_string(&mut body, detail);
    body.push('}');
    body
}

/// Appends `text` to `out` as a JSON string, quotes included.
pub fn json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODES: [(RefusalCode, u16, &str); 19] = [
        (RefusalCode::Overloaded, 503, "overloaded"),
        (RefusalCode::Stopped, 503, "stopped"),
        (RefusalCode::Unauthorized, 401, "unauthorized"),
        (RefusalCode::Forbidden, 403, "forbidden"),
        (RefusalCode::TooLarge, 413, "toolarge"),
        (RefusalCode::BadMessage, 400, "badmessage"),
        (RefusalCode::TooEarly, 425, "tooearly"),
        (RefusalCode::RateLimited, 429, "ratelimited"),
        (RefusalCode::NotFound, 404, "notfound"),
        (RefusalCode::Unsupported, 501, "unsupported"),
        (RefusalCode::ShuttingDown, 503, "shuttingdown"),
        (RefusalCode::Internal, 500, "internal"),
        (RefusalCode::NotLeader, 503, "notleader"),
        (RefusalCode::PositionLost, 500, "positionlost"),
        (RefusalCode::NotCaughtUp, 500, "notcaughtup"),
        (RefusalCode::Damaged, 500, "damaged"),
        (RefusalCode::Unavailable, 503, "unavailable"),
        (RefusalCode::Moved, 503, "moved"),
        (RefusalCode::Unknown, 503, "unknown"),
    ];

    #[test]
    fn every_code_has_its_status_and_name() {
        for (code, status, name) in CODES {
            assert_eq!(refusal_status(code), status);
            assert_eq!(refusal_name(code), name);
            // The name is the code's own, in lowercase.
            assert_eq!(name, format!("{code:?}").to_lowercase());
            let response = refusal_response(&Refusal::new(code, "why"));
            assert_eq!(response.status, status);
            assert_eq!(
                response.headers.get_str("content-type"),
                Some("application/json")
            );
            assert_eq!(
                std::str::from_utf8(&response.body).unwrap(),
                format!("{{\"error\":\"{name}\",\"detail\":\"why\"}}")
            );
        }
        // Every code there is has been covered.
        assert!((1..=18).chain([255]).all(|b| {
            CODES
                .iter()
                .any(|(code, ..)| RefusalCode::from_u8(b) == Some(*code))
        }));
        assert_eq!(RefusalCode::from_u8(19), None);
    }

    #[test]
    fn a_not_leader_refusal_names_the_primary_when_it_knows_it() {
        let response = refusal_response(&Refusal::not_leader(Some(2), "view change"));
        assert_eq!(response.status, 503);
        assert_eq!(response.headers.get_str("zr-leader"), Some("2"));
        assert_eq!(response.headers.get_str("retry-after"), None);
        let response = refusal_response(&Refusal::not_leader(None, "view change"));
        assert_eq!(response.status, 503);
        assert_eq!(response.headers.get_str("zr-leader"), None);
        // A hint on another code is not shown.
        let mut stopped = Refusal::new(RefusalCode::Stopped, "x");
        stopped.leader = Some(1);
        assert_eq!(
            refusal_response(&stopped).headers.get_str("zr-leader"),
            None
        );
        // A retry hint is shown as for any refusal.
        let mut hinted = Refusal::not_leader(Some(0), "");
        hinted.retry_after_ms = 1500;
        let response = refusal_response(&hinted);
        assert_eq!(response.headers.get_str("retry-after"), Some("2"));
        assert_eq!(response.headers.get_str("zr-leader"), Some("0"));
    }

    #[test]
    fn retry_hints_become_header_fields() {
        let hints = |refusal: &Refusal| {
            let response = refusal_response(refusal);
            (
                response.headers.get_str("retry-after").map(str::to_string),
                response
                    .headers
                    .get_str("zr-retry-after-ms")
                    .map(str::to_string),
            )
        };
        let both = |s: &str, ms: &str| (Some(s.to_string()), Some(ms.to_string()));
        assert_eq!(hints(&Refusal::overloaded(0)), both("1", "0"));
        assert_eq!(hints(&Refusal::overloaded(1)), both("1", "1"));
        assert_eq!(hints(&Refusal::overloaded(1000)), both("1", "1000"));
        assert_eq!(hints(&Refusal::overloaded(1001)), both("2", "1001"));
        assert_eq!(
            hints(&Refusal::overloaded(u32::MAX)),
            both("4294968", "4294967295")
        );

        let mut limited = Refusal::new(RefusalCode::RateLimited, "");
        assert_eq!(hints(&limited), (Some("1".to_string()), None));
        limited.retry_after_ms = 2500;
        assert_eq!(hints(&limited), both("3", "2500"));

        // A node that cannot serve now always gives a hint, and both fields
        // carry it.
        assert_eq!(hints(&Refusal::unavailable(1500, "")), both("2", "1500"));

        let mut closing = Refusal::new(RefusalCode::ShuttingDown, "");
        assert_eq!(hints(&closing), (None, None));
        closing.retry_after_ms = 5000;
        assert_eq!(hints(&closing), both("5", "5000"));

        let unauthorized = refusal_response(&Refusal::new(RefusalCode::Unauthorized, ""));
        assert_eq!(
            unauthorized.headers.get_str("www-authenticate"),
            Some("Bearer")
        );
        assert_eq!(unauthorized.headers.get_str("retry-after"), None);
    }

    #[test]
    fn details_are_escaped() {
        assert_eq!(error_body("x", ""), r#"{"error":"x","detail":""}"#);
        assert_eq!(
            error_body(
                "x",
                "say \"hi\"\\ \n\r\t\u{1}\u{1f}\u{7f} caf\u{e9} \u{1f600}"
            ),
            "{\"error\":\"x\",\"detail\":\"say \\\"hi\\\"\\\\ \\n\\r\\t\\u0001\\u001f\\u007f caf\u{e9} \u{1f600}\"}"
        );
        let mut out = String::new();
        json_string(&mut out, "</script>\u{2028}");
        assert_eq!(out, "\"</script>\u{2028}\"");
    }

    #[test]
    fn an_error_response_is_json() {
        let response = error_response(405, "methodnotallowed", "use POST");
        assert_eq!(response.status, 405);
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/json")
        );
        assert_eq!(
            &response.body[..],
            br#"{"error":"methodnotallowed","detail":"use POST"}"#
        );
    }
}
