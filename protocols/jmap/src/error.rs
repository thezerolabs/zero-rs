//! Errors, at the two levels the binding has them.
//!
//! A request that cannot be processed at all is answered with an HTTP error
//! and a "problem details" body (RFC 8620 section 3.6.1). A method call that
//! fails is answered inside a successful response, with an `error` method
//! response (section 3.6.2), and the calls after it go on.

use bytes::Bytes;
use zr_core::RefusalCode;
use zr_http::HttpResponse;

use crate::json::quote;

/// The problem type for a capability the server does not have.
pub(crate) const UNKNOWN_CAPABILITY: &str = "urn:ietf:params:jmap:error:unknownCapability";

/// The problem type for a request that is not JSON.
pub(crate) const NOT_JSON: &str = "urn:ietf:params:jmap:error:notJSON";

/// The problem type for JSON that is not a Request object.
pub(crate) const NOT_REQUEST: &str = "urn:ietf:params:jmap:error:notRequest";

/// The problem type for a request over one of the server's limits.
pub(crate) const LIMIT: &str = "urn:ietf:params:jmap:error:limit";

/// The problem type for an HTTP error that is not one of JMAP's own.
pub(crate) const PLAIN: &str = "about:blank";

/// The HTTP status for a refusal of a request that is not a method call: a
/// download, an upload or the Session object.
pub(crate) fn refusal_status(code: RefusalCode) -> u16 {
    match code {
        RefusalCode::Unauthorized => 401,
        RefusalCode::Forbidden => 403,
        RefusalCode::NotFound => 404,
        RefusalCode::BadMessage => 400,
        RefusalCode::TooLarge => 413,
        RefusalCode::TooEarly => 425,
        RefusalCode::RateLimited => 429,
        RefusalCode::Unsupported => 501,
        RefusalCode::Internal => 500,
        RefusalCode::PositionLost | RefusalCode::NotCaughtUp | RefusalCode::Damaged => 500,
        RefusalCode::Overloaded
        | RefusalCode::Stopped
        | RefusalCode::ShuttingDown
        | RefusalCode::NotLeader
        | RefusalCode::Unavailable
        | RefusalCode::Moved
        | RefusalCode::Unknown => 503,
        _ => 503,
    }
}

/// A problem details response: `type`, `status` and `detail`.
pub(crate) fn problem(status: u16, kind: &str, detail: &str) -> HttpResponse {
    respond(status, kind, None, detail)
}

/// The response for a request over the limit called `limit`.
pub(crate) fn over_limit(limit: &str, detail: &str) -> HttpResponse {
    respond(400, LIMIT, Some(limit), detail)
}

fn respond(status: u16, kind: &str, limit: Option<&str>, detail: &str) -> HttpResponse {
    let mut body = Vec::with_capacity(64 + kind.len() + detail.len());
    body.extend_from_slice(b"{\"type\":");
    quote(&mut body, kind);
    if let Some(limit) = limit {
        body.extend_from_slice(b",\"limit\":");
        quote(&mut body, limit);
    }
    body.extend_from_slice(b",\"status\":");
    body.extend_from_slice(status.to_string().as_bytes());
    body.extend_from_slice(b",\"detail\":");
    quote(&mut body, detail);
    body.push(b'}');
    HttpResponse::new(status)
        .header("content-type", "application/problem+json")
        .body(body)
}

/// Why a method call failed: the `type` of its `error` response and, unless
/// it is empty, the `description`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MethodError {
    pub(crate) kind: &'static str,
    pub(crate) description: String,
}

impl MethodError {
    /// An error of the given type.
    pub(crate) fn new(kind: &'static str, description: impl Into<String>) -> MethodError {
        MethodError {
            kind,
            description: description.into(),
        }
    }

    /// The error for a refusal by the gateway of a call to `method`.
    ///
    /// RFC 8620 defines `requestTooLarge` only for `/get` (section 5.1) and
    /// `/set` (section 5.3); any other method refused as too large gets
    /// `serverFail` with the refusal's detail.
    pub(crate) fn refused(method: &str, code: RefusalCode, detail: &str) -> MethodError {
        let kind = match code {
            RefusalCode::Overloaded
            | RefusalCode::Stopped
            | RefusalCode::ShuttingDown
            | RefusalCode::RateLimited
            | RefusalCode::TooEarly
            | RefusalCode::NotLeader
            | RefusalCode::Unavailable
            | RefusalCode::Moved
            | RefusalCode::Unknown => "serverUnavailable",
            RefusalCode::Unauthorized | RefusalCode::Forbidden => "forbidden",
            RefusalCode::TooLarge if method.ends_with("/get") || method.ends_with("/set") => {
                "requestTooLarge"
            }
            RefusalCode::TooLarge => "serverFail",
            RefusalCode::NotFound | RefusalCode::Unsupported => "unknownMethod",
            // The application could not decode the arguments it was given.
            RefusalCode::BadMessage => "invalidArguments",
            RefusalCode::Internal => "serverFail",
            RefusalCode::PositionLost | RefusalCode::NotCaughtUp | RefusalCode::Damaged => {
                "serverFail"
            }
            _ => "serverUnavailable",
        };
        MethodError::new(kind, detail)
    }

    /// The arguments of the `error` response.
    pub(crate) fn arguments(&self) -> Bytes {
        let mut out = Vec::with_capacity(40 + self.description.len());
        out.extend_from_slice(b"{\"type\":");
        quote(&mut out, self.kind);
        if !self.description.is_empty() {
            out.extend_from_slice(b",\"description\":");
            quote(&mut out, &self.description);
        }
        out.push(b'}');
        Bytes::from(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn body(response: &HttpResponse) -> Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn a_problem_has_a_type_a_status_and_a_detail() {
        let response = problem(400, NOT_JSON, "The request is \"not\" JSON.");
        assert_eq!(response.status, 400);
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/problem+json")
        );
        assert_eq!(
            body(&response),
            json!({
                "type": "urn:ietf:params:jmap:error:notJSON",
                "status": 400,
                "detail": "The request is \"not\" JSON.",
            })
        );
        let response = problem(405, PLAIN, "no");
        assert_eq!(response.status, 405);
        assert_eq!(
            body(&response),
            json!({"type": "about:blank", "status": 405, "detail": "no"})
        );
    }

    #[test]
    fn a_limit_problem_names_the_limit() {
        // The second example of RFC 8620 section 3.6.1.1.
        let detail = "The request is larger than the server is willing to process.";
        let response = over_limit("maxSizeRequest", detail);
        assert_eq!(response.status, 400);
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/problem+json")
        );
        assert_eq!(
            body(&response),
            json!({
                "type": "urn:ietf:params:jmap:error:limit",
                "limit": "maxSizeRequest",
                "status": 400,
                "detail": "The request is larger than the server is willing to process.",
            })
        );
    }

    #[test]
    fn a_method_error_has_a_type_and_maybe_a_description() {
        let error = MethodError::new("unknownMethod", "");
        assert_eq!(&error.arguments()[..], b"{\"type\":\"unknownMethod\"}");
        let error = MethodError::new("serverFail", "it said \"no\"\n");
        let arguments: Value = serde_json::from_slice(&error.arguments()).unwrap();
        assert_eq!(
            arguments,
            json!({"type": "serverFail", "description": "it said \"no\"\n"})
        );
    }

    #[test]
    fn a_replica_that_is_not_the_primary_is_unavailable() {
        for code in [
            RefusalCode::NotLeader,
            RefusalCode::Unavailable,
            RefusalCode::Moved,
            RefusalCode::Unknown,
        ] {
            let error = MethodError::refused("Foo/get", code, "why");
            assert_eq!(error, MethodError::new("serverUnavailable", "why"));
        }
    }

    #[test]
    fn every_refusal_has_its_error() {
        let expected = [
            (RefusalCode::Overloaded, "serverUnavailable"),
            (RefusalCode::Stopped, "serverUnavailable"),
            (RefusalCode::ShuttingDown, "serverUnavailable"),
            (RefusalCode::RateLimited, "serverUnavailable"),
            (RefusalCode::TooEarly, "serverUnavailable"),
            (RefusalCode::Unavailable, "serverUnavailable"),
            (RefusalCode::Moved, "serverUnavailable"),
            (RefusalCode::Unauthorized, "forbidden"),
            (RefusalCode::Forbidden, "forbidden"),
            (RefusalCode::TooLarge, "requestTooLarge"),
            (RefusalCode::NotFound, "unknownMethod"),
            (RefusalCode::Unsupported, "unknownMethod"),
            (RefusalCode::BadMessage, "invalidArguments"),
            (RefusalCode::Internal, "serverFail"),
            (RefusalCode::Damaged, "serverFail"),
        ];
        for (code, kind) in expected {
            let error = MethodError::refused("Foo/get", code, "why");
            assert_eq!(error, MethodError::new(kind, "why"), "{code:?}");
            let error = MethodError::refused("Foo/set", code, "why");
            assert_eq!(error, MethodError::new(kind, "why"), "{code:?}");
        }
    }

    #[test]
    fn too_large_is_request_too_large_only_for_get_and_set() {
        for method in [
            "Email/get",
            "Email/set",
            "a/b/get",
            "a/b/set",
            "/get",
            "/set",
        ] {
            assert_eq!(
                MethodError::refused(method, RefusalCode::TooLarge, "too many"),
                MethodError::new("requestTooLarge", "too many"),
                "{method}"
            );
        }
        for method in [
            "Foo/query",
            "Foo/changes",
            "Foo/queryChanges",
            "Foo/copy",
            "Foo/getAll",
            "Foo/Get",
            "Foo/Set",
            "get",
            "set",
            "",
        ] {
            assert_eq!(
                MethodError::refused(method, RefusalCode::TooLarge, "over limit"),
                MethodError::new("serverFail", "over limit"),
                "{method}"
            );
        }
    }
}
