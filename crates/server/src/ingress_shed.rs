//! Edge gateway HTTP/1.1, typed HTTP, and WebSocket overload shedding over
//! [`zr_runtime::IngressGate`].
//!
//! When ingress queue depth hits its configured hard cap
//! ([`IngressCapConfig::max_depth`]), edge threads shed excess traffic in
//! microseconds instead of buffering unboundedly and spiraling tail latency:
//!
//! * [`format_overloaded_http_response`] and [`write_overloaded_http_response`]
//!   emit a crisp `HTTP/1.1 503 Service Unavailable` wire response carrying
//!   `Retry-After` (in whole seconds, rounded up, at least `1`) and
//!   `Zr-Retry-After-Ms`.
//! * [`overloaded_refusal`] and [`overloaded_http_response`] map
//!   [`IngressOverloaded`] into the canonical [`Refusal`]
//!   (`RefusalCode::Overloaded`) and [`HttpResponse`] used across HTTP/1.1,
//!   HTTP/2, and HTTP/3.
//! * [`format_overloaded_ws_close`] and [`write_overloaded_ws_close`] emit an
//!   RFC 6455 Close frame with IANA code `1013` (`Try Again Later`) for
//!   already-upgraded WebSocket connections.

use std::io::Write as _;
use std::sync::Arc;

use zr_core::Refusal;
use zr_http::HttpResponse;
use zr_runtime::{
    IngressCapConfig, IngressGate, IngressOverloaded, IngressPermit, IngressStats,
    OwnedIngressPermit,
};
use zr_web::{SharedFrame, refusal_response, ws};

/// Human-readable detail string used in overload refusals and JSON error bodies.
pub const OVERLOADED_DETAIL: &str = "ingress queue overloaded";

/// Canonical JSON body returned on HTTP `503 Service Unavailable` shedding.
pub const OVERLOADED_JSON_BODY: &str =
    r#"{"error":"overloaded","detail":"ingress queue overloaded"}"#;

/// Pre-encoded 14-byte RFC 6455 unmasked server Close frame carrying code
/// `1013` (`TRY_AGAIN_LATER`) and reason `"overloaded"`.
const OVERLOADED_WS_CLOSE_WIRE: [u8; 14] = [
    0x80 | (ws::Opcode::Close as u8),
    12,
    (ws::close::TRY_AGAIN_LATER >> 8) as u8,
    ws::close::TRY_AGAIN_LATER as u8,
    b'o',
    b'v',
    b'e',
    b'r',
    b'l',
    b'o',
    b'a',
    b'd',
    b'e',
    b'd',
];

/// Maps an [`IngressOverloaded`] shedding event into a typed
/// [`Refusal::overloaded`] carrying `retry_after_ms` and [`OVERLOADED_DETAIL`].
pub fn overloaded_refusal(overloaded: IngressOverloaded) -> Refusal {
    let mut refusal = Refusal::overloaded(overloaded.retry_after_ms);
    refusal.detail = OVERLOADED_DETAIL.to_string();
    refusal
}

/// Builds a protocol-agnostic [`HttpResponse`] (`503` JSON with `retry-after`
/// and `zr-retry-after-ms`) for an [`IngressOverloaded`] event.
pub fn overloaded_http_response(overloaded: IngressOverloaded) -> HttpResponse {
    refusal_response(&overloaded_refusal(overloaded))
}

/// Appends a complete `HTTP/1.1 503 Service Unavailable` wire response with
/// `Retry-After` and `Zr-Retry-After-Ms` headers to `out`.
///
/// Performs zero heap allocations when `out` already has at least 256 bytes of
/// spare capacity.
pub fn write_overloaded_http_response(overloaded: IngressOverloaded, out: &mut Vec<u8>) {
    let secs = overloaded.retry_after_secs();
    let _ = write!(
        out,
        "HTTP/1.1 503 Service Unavailable\r\n\
         Retry-After: {secs}\r\n\
         Zr-Retry-After-Ms: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {OVERLOADED_JSON_BODY}",
        overloaded.retry_after_ms,
        OVERLOADED_JSON_BODY.len(),
    );
}

/// Formats a complete `HTTP/1.1 503 Service Unavailable` wire response carrying
/// `Retry-After` and `Zr-Retry-After-Ms` headers.
pub fn format_overloaded_http_response(overloaded: IngressOverloaded) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    write_overloaded_http_response(overloaded, &mut out);
    out
}

/// Appends an RFC 6455 unmasked server Close frame (`1013 Try Again Later`,
/// reason `"overloaded"`) to `out` without allocating when `out` has 14 bytes
/// of spare capacity.
pub fn write_overloaded_ws_close(_overloaded: IngressOverloaded, out: &mut Vec<u8>) {
    out.extend_from_slice(&OVERLOADED_WS_CLOSE_WIRE);
}

/// Encodes an RFC 6455 unmasked server Close frame (`1013 Try Again Later`,
/// reason `"overloaded"`) as an immutable [`SharedFrame`].
pub fn format_overloaded_ws_close(_overloaded: IngressOverloaded) -> SharedFrame {
    SharedFrame::from_raw(Arc::from(OVERLOADED_WS_CLOSE_WIRE.as_slice()))
}

/// Edge-gateway ingress admission and overload-shedding facade backed by a
/// shared lock-free [`IngressGate`].
#[derive(Clone, Debug)]
pub struct EdgeIngressShedder {
    gate: Arc<IngressGate>,
}

impl EdgeIngressShedder {
    /// Creates a new edge ingress shedder enforcing `config`.
    pub fn new(config: IngressCapConfig) -> EdgeIngressShedder {
        EdgeIngressShedder {
            gate: IngressGate::shared(config),
        }
    }

    /// Wraps an existing shared [`IngressGate`].
    pub fn from_gate(gate: Arc<IngressGate>) -> EdgeIngressShedder {
        EdgeIngressShedder { gate }
    }

    /// Returns a reference to the underlying [`IngressGate`].
    pub fn gate(&self) -> &Arc<IngressGate> {
        &self.gate
    }

    /// Returns a snapshot of current ingress depth and shedding counters.
    pub fn stats(&self) -> IngressStats {
        self.gate.stats()
    }

    /// Attempts lock-free admission, returning an explicit
    /// [`IngressOverloaded`] on cap saturation.
    pub fn admit(&self) -> Result<IngressPermit<'_>, IngressOverloaded> {
        self.gate.try_admit()
    }

    /// Attempts lock-free admission, returning an `'static + Send`
    /// [`OwnedIngressPermit`] on success or [`IngressOverloaded`] on cap
    /// saturation.
    pub fn admit_owned(&self) -> Result<OwnedIngressPermit, IngressOverloaded> {
        self.gate.try_admit_owned()
    }

    /// Attempts admission, mapping saturation directly to a typed
    /// [`Refusal::overloaded`].
    pub fn admit_or_refusal(&self) -> Result<IngressPermit<'_>, Refusal> {
        self.gate.try_admit().map_err(overloaded_refusal)
    }

    /// Attempts admission on the HTTP/1.1 fast path.
    ///
    /// On success, returns `Some(permit)` without touching `out`. On overload,
    /// clears `out`, writes a complete `HTTP/1.1 503 Service Unavailable`
    /// response with `Retry-After`, and returns `None` without allocating when
    /// `out` already has at least 256 bytes of capacity.
    pub fn admit_or_http_503(&self, out: &mut Vec<u8>) -> Option<IngressPermit<'_>> {
        match self.gate.try_admit() {
            Ok(permit) => Some(permit),
            Err(overloaded) => {
                out.clear();
                write_overloaded_http_response(overloaded, out);
                None
            }
        }
    }

    /// Attempts admission on the WebSocket fast path.
    ///
    /// On overload, clears `out`, writes an RFC 6455 `1013 Try Again Later`
    /// Close frame, and returns `None`.
    pub fn admit_or_ws_close(&self, out: &mut Vec<u8>) -> Option<IngressPermit<'_>> {
        match self.gate.try_admit() {
            Ok(permit) => Some(permit),
            Err(overloaded) => {
                out.clear();
                write_overloaded_ws_close(overloaded, out);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::RefusalCode;
    use zr_web::ws::{Decoder, WsEvent, encode_close};

    #[test]
    fn format_overloaded_http_response_contains_503_retry_after_and_json() {
        let overloaded = IngressOverloaded {
            depth: 64,
            cap: 64,
            retry_after_ms: 1500,
        };
        let wire = format_overloaded_http_response(overloaded);
        let text = std::str::from_utf8(&wire).expect("valid UTF-8 HTTP/1.1 response");
        assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(text.contains("Retry-After: 2\r\n"));
        assert!(text.contains("Zr-Retry-After-Ms: 1500\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains(&format!(
            "Content-Length: {}\r\n",
            OVERLOADED_JSON_BODY.len()
        )));
        assert!(text.contains("Connection: close\r\n\r\n"));
        assert!(text.ends_with(OVERLOADED_JSON_BODY));

        let resp = overloaded_http_response(overloaded);
        assert_eq!(resp.status, 503);
        assert_eq!(resp.headers.get_str("retry-after"), Some("2"));
        assert_eq!(resp.headers.get_str("zr-retry-after-ms"), Some("1500"));
        assert_eq!(resp.body.as_ref(), OVERLOADED_JSON_BODY.as_bytes());
    }

    #[test]
    fn overloaded_ws_close_matches_rfc6455_1013_try_again_later() {
        let overloaded = IngressOverloaded {
            depth: 10,
            cap: 10,
            retry_after_ms: 100,
        };
        let frame = format_overloaded_ws_close(overloaded);
        let mut expected = Vec::new();
        encode_close(
            &mut expected,
            Some(ws::close::TRY_AGAIN_LATER),
            "overloaded",
            None,
        );
        assert_eq!(frame.as_bytes(), expected.as_slice());

        let mut decoder = Decoder::client(1024);
        let mut slice = frame.as_bytes();
        let ev = decoder.decode(&mut slice).unwrap().unwrap();
        assert_eq!(
            ev,
            WsEvent::Close {
                code: Some(ws::close::TRY_AGAIN_LATER),
                reason: "overloaded".to_string(),
            }
        );
    }

    #[test]
    fn edge_ingress_shedder_sheds_http_and_ws_and_refusals_at_cap() {
        let shedder = EdgeIngressShedder::new(IngressCapConfig::new(2, 250));
        let p1 = shedder.admit().expect("admit 1");
        let p2 = shedder.admit().expect("admit 2");

        let mut http_buf = Vec::with_capacity(256);
        assert!(shedder.admit_or_http_503(&mut http_buf).is_none());
        let text = std::str::from_utf8(&http_buf).unwrap();
        assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(text.contains("Retry-After: 1\r\n"));

        let mut ws_buf = Vec::with_capacity(32);
        assert!(shedder.admit_or_ws_close(&mut ws_buf).is_none());
        assert_eq!(ws_buf.as_slice(), OVERLOADED_WS_CLOSE_WIRE.as_slice());

        let refusal = shedder.admit_or_refusal().expect_err("refusal at cap");
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(refusal.retry_after_ms, 250);

        drop((p1, p2));
        let st = shedder.stats();
        assert_eq!(st.depth, 0);
        assert_eq!(st.admitted_total, 2);
        assert_eq!(st.shed_total, 3);
        assert_eq!(st.completed_total, 2);
    }
}
