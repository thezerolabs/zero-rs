//! A request is checked against the listener's hosts and origins, and
//! routed to its binding, once: at its head, where the framing layer shows
//! the handler the head before the body, or else when it is whole.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use support::*;
use zero_rs_web::{GatewayHandler, Router, WebLimits, WebTally};
use zr_gateway::testing::Recorder;
use zr_gateway::{Charge, ConnInfo, Reply};
use zr_http::{HttpBinding, HttpHandler, HttpOut, HttpRequest, HttpResponse, State, Step};

/// A binding that counts how often it is asked whether it takes a request,
/// and answers each it starts on with 200.
struct Counted {
    asked: Arc<AtomicUsize>,
}

impl HttpBinding for Counted {
    fn matches(&self, _head: &HttpRequest) -> bool {
        self.asked.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn body_limit(&self, _head: &HttpRequest) -> Option<usize> {
        Some(100)
    }

    fn start(&self, _request: HttpRequest, _conn: &ConnInfo) -> Step {
        Step::Respond(HttpResponse::text(200, "ok"))
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        unreachable!()
    }
}

struct Counts {
    handler: GatewayHandler,
    gateway: Recorder,
    asked: Arc<AtomicUsize>,
    tally: Arc<WebTally>,
}

impl Counts {
    fn new() -> Counts {
        let asked = Arc::new(AtomicUsize::new(0));
        let tally = Arc::new(WebTally::new());
        let router = Router::new().mount(Arc::new(Counted {
            asked: asked.clone(),
        }));
        let handler =
            GatewayHandler::new(Arc::new(router), WebLimits::default(), ConnInfo::memory(1))
                .with_tally(tally.clone());
        Counts {
            handler,
            gateway: Recorder::new(),
            asked,
            tally,
        }
    }

    /// How often the binding was asked, and the request checked.
    fn counts(&self) -> (usize, u64) {
        (self.asked.load(Ordering::Relaxed), self.tally.checked())
    }
}

#[test]
fn a_request_shown_at_its_head_is_checked_and_routed_once() {
    let mut c = Counts::new();
    for stream in [1, 3, 5] {
        let request = post("/x", b"body");
        let mut head = request.clone();
        head.body = Default::default();
        assert_eq!(c.handler.head(stream, &head, &mut c.gateway), None);
        assert_eq!(c.handler.body_limit(stream, &head), 100);
        let mut out = Vec::new();
        c.handler
            .request_held(stream, request, Charge::new(), &mut c.gateway, &mut out);
        assert!(
            matches!(&out[..], [HttpOut::Response { response, .. }] if response.status == 200),
            "{out:?}"
        );
    }
    assert_eq!(c.counts(), (3, 3), "once each for three requests");
}

#[test]
fn a_request_turned_away_for_its_size_is_checked_and_routed_once() {
    let mut c = Counts::new();
    let head = post("/x", b"");
    assert_eq!(c.handler.head(1, &head, &mut c.gateway), None);
    assert_eq!(c.handler.body_limit(1, &head), 100);
    assert_eq!(c.handler.too_large(1, &head, 101, &mut c.gateway), None);
    c.handler.stream_closed(1, &mut c.gateway);
    assert_eq!(c.counts(), (1, 1));

    // A stream that ends after its head is forgotten: the next request on
    // that stream is checked and routed anew.
    assert_eq!(c.handler.head(3, &head, &mut c.gateway), None);
    c.handler.stream_closed(3, &mut c.gateway);
    let mut out = Vec::new();
    c.handler
        .request(3, post("/x", b"b"), &mut c.gateway, &mut out);
    assert_eq!(c.counts(), (3, 3));
}

#[test]
fn a_request_whose_head_was_not_shown_is_checked_and_routed_when_whole() {
    let mut c = Counts::new();
    let mut out = Vec::new();
    c.handler
        .request(1, post("/x", b"b"), &mut c.gateway, &mut out);
    assert!(matches!(&out[..], [HttpOut::Response { response, .. }] if response.status == 200));
    assert_eq!(c.counts(), (1, 1));
}

#[test]
fn a_request_unlike_the_head_shown_for_its_stream_is_checked_anew() {
    // A head let in on a stream, which the framing layer never follows with
    // its request or its end: a different request on that stream, from an
    // origin that may not send it, is still checked, and turned away.
    let mut c = Counts::new();
    let head = post("/x", b"");
    assert_eq!(c.handler.head(1, &head, &mut c.gateway), None);
    let other = with(post("/x", b"b"), &[("origin", "https://elsewhere.example")]);
    let mut out = Vec::new();
    c.handler.request(1, other, &mut c.gateway, &mut out);
    assert!(
        matches!(&out[..], [HttpOut::Response { response, .. }] if response.status == 403),
        "{out:?}"
    );
    assert_eq!(
        c.counts(),
        (1, 2),
        "checked again, and turned away before routing"
    );
}
