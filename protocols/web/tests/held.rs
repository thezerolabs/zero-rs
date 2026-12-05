//! What an exchange holds while it waits on the gateway, as the memory
//! budget counts it: the request's body and what the binding says its state
//! keeps, from the first step that waits until the response is queued.

mod support;

use std::sync::Arc;

use bytes::Bytes;
use support::*;
use zero_rs_web::{Router, WebLimits};
use zr_gateway::{Budget, Charge, ConnInfo, Message, Reply};
use zr_http::{HttpBinding, HttpHandler, HttpRequest, HttpResponse, State, Step};

/// A body of a thousand bytes.
static BODY: [u8; 1000] = [b'b'; 1000];

/// A binding that keeps every reply until it has as many as the path asks
/// for, then answers with how many bytes it kept, and says it holds them.
struct Keeper;

/// The replies a keeper has kept, and how many it wants.
struct Kept {
    want: usize,
    replies: Vec<Bytes>,
}

impl Kept {
    fn bytes(&self) -> usize {
        self.replies.iter().map(Bytes::len).sum()
    }
}

impl Keeper {
    fn next(kept: Kept) -> Step {
        if kept.replies.len() == kept.want {
            return Step::Respond(HttpResponse::text(200, kept.bytes().to_string()));
        }
        Step::Submit {
            message: Message::command(0, "c", "k", "do"),
            state: Box::new(kept),
        }
    }
}

impl HttpBinding for Keeper {
    fn matches(&self, _head: &HttpRequest) -> bool {
        true
    }

    fn start(&self, request: HttpRequest, _conn: &ConnInfo) -> Step {
        let want: usize = request.path_str()[1..]
            .parse()
            .expect("a number of replies");
        // `?keep=<n>`: the exchange holds a reply of n bytes from the start.
        let kept = request.query_param("keep").map(|n| {
            let n = std::str::from_utf8(&n).unwrap().parse().unwrap();
            Bytes::from(vec![b'k'; n])
        });
        let replies: Vec<Bytes> = kept.into_iter().collect();
        Keeper::next(Kept {
            want: want + replies.len(),
            replies,
        })
    }

    fn resume(&self, state: State, reply: Reply) -> Step {
        let mut kept = *state.downcast::<Kept>().expect("what a keeper kept");
        match reply {
            Reply::Answer { body, .. } => {
                kept.replies.push(body);
                Keeper::next(kept)
            }
            Reply::Refused(refusal) => Step::Respond(HttpResponse::text(
                503,
                format!("refused:{:?}:{}", refusal.code, refusal.detail),
            )),
            other => Step::Respond(HttpResponse::text(500, format!("{other:?}"))),
        }
    }

    fn held(&self, state: &State) -> usize {
        state.downcast_ref::<Kept>().map_or(0, Kept::bytes)
    }
}

/// A handler for the keeper whose connection may hold `budget` bytes.
fn keeper(budget: usize) -> Fixture {
    let mut f = Fixture::with(Router::new().mount(Arc::new(Keeper)), WebLimits::default());
    f.gateway.budget = Budget::new(budget);
    f
}

/// An answer of `len` bytes.
fn answer(len: usize) -> Reply {
    Reply::Answer {
        position: at(0, 1),
        body: Bytes::from(vec![b'a'; len]),
    }
}

/// The request id of the one message the handler has sent since the last
/// call.
fn asked(f: &mut Fixture) -> u64 {
    let sent = f.gateway.take();
    assert_eq!(sent.len(), 1, "one message is sent");
    sent[0].request
}

#[test]
fn the_body_and_what_the_binding_keeps_are_charged_until_the_response_is_queued() {
    let mut f = keeper(1 << 20);
    assert!(f.request(1, post("/3", &BODY)).is_empty());
    assert_eq!(
        f.gateway.budget.used(),
        1000,
        "the body, while the first call waits"
    );

    let first = asked(&mut f);
    assert!(f.reply(first, answer(300)).is_empty());
    assert_eq!(f.gateway.budget.used(), 1300, "and the reply kept");

    let second = asked(&mut f);
    assert!(f.reply(second, answer(200)).is_empty());
    assert_eq!(f.gateway.budget.used(), 1500);

    let third = asked(&mut f);
    let response = only_response(f.reply(third, answer(100)), 1);
    assert_eq!((response.status, text(&response)), (200, "600"));
    assert_eq!(f.gateway.budget.used(), 0, "all of it back once answered");
    assert!(f.is_idle());
}

#[test]
fn a_body_handed_over_with_its_charge_is_held_by_that_charge_and_not_taken_again() {
    // The framing layer charged the body to its own budget. The handler
    // keeps that charge, and what it holds later is added to it, so the
    // budget it was given itself is never touched.
    let mut f = keeper(1 << 20);
    let carrier = Budget::new(1 << 20);
    let mut charge = Charge::new();
    assert!(charge.hold(&carrier, BODY.len()));
    let mut out = Vec::new();
    f.handler
        .request_held(1, post("/2", &BODY), charge, &mut f.gateway, &mut out);
    assert!(out.is_empty());
    assert_eq!(carrier.used(), 1000, "the body, while the first call waits");
    assert_eq!(f.gateway.budget.used(), 0);

    let first = asked(&mut f);
    assert!(f.reply(first, answer(300)).is_empty());
    assert_eq!(carrier.used(), 1300, "and the reply kept");
    assert_eq!(f.gateway.budget.used(), 0);

    let second = asked(&mut f);
    let response = only_response(f.reply(second, answer(200)), 1);
    assert_eq!((response.status, text(&response)), (200, "500"));
    assert_eq!(carrier.used(), 0, "all of it back once answered");
    assert!(f.is_idle());
}

#[test]
fn what_an_exchange_holds_is_given_back_when_the_client_goes_away() {
    let mut f = keeper(1 << 20);
    assert!(f.request(1, post("/2", &BODY)).is_empty());
    let first = asked(&mut f);
    assert!(f.reply(first, answer(300)).is_empty());
    assert_eq!(f.gateway.budget.used(), 1300);

    f.closed(1);
    assert_eq!(f.gateway.budget.used(), 0);
    assert!(f.is_idle());
}

#[test]
fn a_step_that_does_not_fit_the_budget_is_turned_down_and_nothing_is_sent() {
    // Room left for the body and one reply, not two, in a budget that
    // could hold all three: another holder has the rest.
    let mut f = keeper(2000);
    let mut other = Charge::new();
    assert!(other.hold(&f.gateway.budget, 500));
    assert!(f.request(1, post("/3", &BODY)).is_empty());
    let first = asked(&mut f);
    assert!(f.reply(first, answer(300)).is_empty());
    let second = asked(&mut f);

    let response = only_response(f.reply(second, answer(300)), 1);
    assert_eq!(response.status, 503);
    assert_eq!(
        text(&response),
        "refused:Overloaded:the server is short of memory"
    );
    assert!(f.gateway.take().is_empty(), "the third command is not sent");
    assert_eq!(f.gateway.budget.used(), 500, "the other holder's alone");
    assert_eq!(f.gateway.budget.refused().full, 1);
    assert!(f.is_idle());
    drop(other);
    assert_eq!(f.gateway.budget.used(), 0);

    // A body larger than all the budget is turned down as too large, with
    // no time to try again after, before the binding starts on it and
    // before a request id is taken.
    let mut f = keeper(999);
    let response = only_response(f.request(1, post("/1", &BODY)), 1);
    assert_eq!(response.status, 413, "{response:?}");
    assert_eq!(response.headers.get_str("retry-after"), None);
    assert_eq!(response.headers.get_str("zr-retry-after-ms"), None);
    assert!(f.gateway.take().is_empty());
    assert_eq!(f.gateway.budget.used(), 0);
    assert!(f.is_idle());
}

#[test]
fn a_step_that_could_never_fit_the_budget_is_too_large_and_one_that_could_waits() {
    // The body and what the first step keeps make 1600 bytes. A budget of
    // that much takes them.
    let mut f = keeper(1600);
    assert!(f.request(1, post("/1?keep=600", &BODY)).is_empty());
    assert_eq!(f.gateway.budget.used(), 1600);
    let first = asked(&mut f);
    let response = only_response(f.reply(first, answer(0)), 1);
    assert_eq!((response.status, text(&response)), (200, "600"));
    assert!(f.is_idle());

    // One byte less could never hold them: the request is too large, with
    // no time to try again after, and nothing is asked of the gateway.
    let mut f = keeper(1599);
    let response = only_response(f.request(1, post("/1?keep=600", &BODY)), 1);
    assert_eq!(response.status, 413, "{response:?}");
    assert_eq!(response.headers.get_str("retry-after"), None);
    assert_eq!(response.headers.get_str("zr-retry-after-ms"), None);
    assert!(f.gateway.take().is_empty());
    assert_eq!(f.gateway.budget.used(), 0);
    assert!(f.is_idle());

    // A budget that could hold them but has not the room now: try again.
    let mut f = keeper(1600);
    let mut other = Charge::new();
    assert!(other.hold(&f.gateway.budget, 1));
    let response = only_response(f.request(1, post("/1?keep=600", &BODY)), 1);
    assert_eq!(response.status, 503, "{response:?}");
    assert_eq!(response.headers.get_str("retry-after"), Some("1"));
    assert_eq!(response.headers.get_str("zr-retry-after-ms"), Some("1000"));
    assert!(f.gateway.take().is_empty());
    assert_eq!(f.gateway.budget.used(), 1);
    assert!(f.is_idle());

    // A later step that could never fit is the binding's to answer: it may
    // have done something already.
    let mut f = keeper(1599);
    assert!(f.request(1, post("/2", &BODY)).is_empty());
    let first = asked(&mut f);
    let response = only_response(f.reply(first, answer(600)), 1);
    assert_eq!(response.status, 503);
    assert_eq!(
        text(&response),
        "refused:TooLarge:the request is larger than its connection may hold"
    );
    assert!(f.gateway.take().is_empty());
    assert_eq!(f.gateway.budget.used(), 0);
    assert!(f.is_idle());
}
