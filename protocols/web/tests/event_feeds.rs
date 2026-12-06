//! Event streams of several subscriptions through the handler: the response
//! begins once each subscribe is answered, each event's id says how far
//! each subscription has got, a refusal of any of them is the answer to the
//! request, and a stream whose subscription falls behind either says so and
//! ends, or ends for the client to resume, or subscribes again from now.

mod support;

use std::sync::Arc;

use bytes::Bytes;
use support::*;
use zero_rs_web::{GatewayHandler, Router, WebLimits};
use zr_core::{Position, Refusal, RefusalCode};
use zr_gateway::testing::Recorder;
use zr_gateway::{Budget, ConnInfo, Message, Reply};
use zr_http::{EventStream, HttpBinding, HttpOut, HttpRequest, HttpResponse, Lagging, State, Step};

/// A binding whose event stream subscribes to each key in its path, in
/// order: `/feeds/a,b@1:3` subscribes to `a` from now and to `b` after
/// position 1:3. `?resume` has it resume rather than tell when a
/// subscription falls behind, `?once` end after the first event, and
/// `?floors=0:5,1:50` rewind a subscription from now to the floor of its
/// partition.
struct Feeds;

impl HttpBinding for Feeds {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.path_str().starts_with("/feeds/")
    }

    fn start(&self, request: HttpRequest, _conn: &ConnInfo) -> Step {
        let keys = &request.path_str()["/feeds/".len()..];
        let messages = keys
            .split(',')
            .filter(|key| !key.is_empty())
            .map(|key| match key.split_once('@') {
                None => Message::subscribe(0, key.to_string()),
                Some((key, after)) => {
                    let (partition, lsn) = after.split_once(':').expect("p:l");
                    let after = at(partition.parse().unwrap(), lsn.parse().unwrap());
                    Message::subscribe(0, key.to_string()).with_after(after)
                }
            })
            .collect();
        let mut stream = EventStream::new("push");
        if request.query_param("resume").is_some() {
            stream = stream.with_lagging(Lagging::Resume);
        }
        if request.query_param("once").is_some() {
            stream = stream.once();
        }
        if let Some(floors) = request.query_param("floors") {
            let floors = std::str::from_utf8(&floors).unwrap().to_string();
            let floors = floors
                .split(',')
                .map(|floor| {
                    let (partition, lsn) = floor.split_once(':').expect("p:l");
                    at(partition.parse().unwrap(), lsn.parse().unwrap())
                })
                .collect();
            stream = stream.with_floors(floors);
        }
        Step::Events { messages, stream }
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        panic!("an event stream is not resumed")
    }
}

fn feeds() -> Fixture {
    Fixture::with(Router::new().mount(Arc::new(Feeds)), WebLimits::default())
}

fn push(key: &'static str, position: Position, body: &'static [u8]) -> Reply {
    Reply::Push {
        topic: Bytes::from_static(key.as_bytes()),
        place: zr_core::Place::whole(position),
        body: Bytes::from_static(body),
    }
}

fn lagged(key: &'static str, position: Position) -> Reply {
    Reply::Lagged {
        topic: Bytes::from_static(key.as_bytes()),
        position,
    }
}

/// The start of a streamed response, which must be the only thing in `out`.
fn head(out: Vec<HttpOut>, stream: u64) -> HttpResponse {
    match <[HttpOut; 1]>::try_from(out) {
        Ok(
            [
                HttpOut::Head {
                    stream: s,
                    response,
                },
            ],
        ) if s == stream => response,
        Ok(other) => panic!("expected the start of a stream, got {other:?}"),
        Err(other) => panic!("expected the start of a stream, got {other:?}"),
    }
}

/// What was sent on an open stream, as text, and whether it ended.
fn events(out: Vec<HttpOut>, stream: u64) -> (String, bool) {
    let (bytes, ended) = sent(&out, stream);
    (String::from_utf8(bytes).expect("events are text"), ended)
}

/// Opens `/feeds/a,b` on exchange 1 and answers both subscribes, `a` at
/// 0:4 and `b` at 1:9.
fn streaming(f: &mut Fixture, query: &str) {
    assert!(f.request(1, get(&format!("/feeds/a,b{query}"))).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(1, "a"), Message::subscribe(2, "b")]
    );
    assert!(
        f.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 4))
            }
        )
        .is_empty()
    );
    let response = head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 9)),
            },
        ),
        1,
    );
    assert_eq!(response.status, 200);
    assert_eq!(field(&response, "content-type"), Some("text/event-stream"));
    assert!(response.body.is_empty());
}

#[test]
fn the_response_of_several_subscriptions_begins_once_each_is_answered() {
    let mut f = feeds();
    streaming(&mut f, "");
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 2)
    );

    // Each event's id says where every subscription has got to.
    assert_eq!(
        events(f.reply(2, push("b", at(1, 10), b"x")), 1),
        ("id: 0:4,1:10\nevent: push\ndata: x\n\n".to_string(), false)
    );
    assert_eq!(
        events(f.reply(1, push("a", at(0, 5), b"y")), 1),
        ("id: 0:5,1:10\nevent: push\ndata: y\n\n".to_string(), false)
    );
    assert!(f.gateway.messages.is_empty());

    // A client that goes away ends every subscription of the stream.
    f.closed(1);
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "a"), Message::unsubscribe(2, "b")]
    );
    assert!(f.is_idle());
    assert!(f.reply(1, push("a", at(0, 6), b"late")).is_empty());
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn what_is_pushed_before_every_subscribe_is_answered_waits_for_the_response() {
    let mut f = feeds();
    assert!(f.request(1, get("/feeds/a,b")).is_empty());
    f.gateway.take();
    // A push answers its subscribe, but the other is still unanswered.
    assert!(f.reply(1, push("a", at(0, 5), b"early")).is_empty());
    let response = head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 9)),
            },
        ),
        1,
    );
    assert_eq!(response.status, 200);
    assert_eq!(text(&response), "id: 0:5,\nevent: push\ndata: early\n\n");
    // The confirmation that follows the push adds nothing, and does not
    // take the subscription back to where it was confirmed.
    assert!(
        f.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 4))
            }
        )
        .is_empty()
    );
    assert_eq!(
        events(f.reply(2, push("b", at(1, 10), b"z")), 1).0,
        "id: 0:5,1:10\nevent: push\ndata: z\n\n"
    );
}

#[test]
fn a_stream_that_resumes_names_where_each_subscription_was_until_it_moves() {
    let mut f = feeds();
    assert!(f.request(1, get("/feeds/a@0:7,b@1:3")).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![
            Message::subscribe(1, "a").with_after(at(0, 7)),
            Message::subscribe(2, "b").with_after(at(1, 3)),
        ]
    );
    // What `a` missed comes before `b` is answered: the id still says where
    // `b` resumes from.
    assert!(f.reply(1, push("a", at(0, 8), b"missed")).is_empty());
    let response = head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 3)),
            },
        ),
        1,
    );
    assert_eq!(
        text(&response),
        "id: 0:8,1:3\nevent: push\ndata: missed\n\n"
    );
}

#[test]
fn a_refusal_of_any_subscription_before_the_response_is_the_answer() {
    let mut f = feeds();
    assert!(f.request(1, get("/feeds/a,b")).is_empty());
    f.gateway.take();
    assert!(
        f.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 4))
            }
        )
        .is_empty()
    );
    let refusal = Refusal::new(RefusalCode::Forbidden, "not yours");
    let response = only_response(f.reply(2, Reply::Refused(refusal)), 1);
    assert_eq!(response.status, 403);
    // The subscription that was in place is ended again.
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    assert!(f.is_idle());

    // Also one refused as it is asked for: the stream does not begin, and
    // nothing more is asked.
    let mut f = feeds();
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::RateLimited, "too many"));
    let response = only_response(f.request(1, get("/feeds/a,b")), 1);
    assert_eq!(response.status, 429);
    assert!(f.gateway.take().is_empty());
    assert!(f.is_idle());
}

#[test]
fn a_stream_of_no_subscriptions_begins_at_once() {
    let mut f = feeds();
    let response = head(f.request(1, get("/feeds/")), 1);
    assert_eq!(response.status, 200);
    assert_eq!(field(&response, "content-type"), Some("text/event-stream"));
    assert!(f.gateway.messages.is_empty());
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 0)
    );
    f.closed(1);
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}

#[test]
fn once_ends_every_subscription_after_the_first_event() {
    let mut f = feeds();
    streaming(&mut f, "?once");
    assert_eq!(
        events(f.reply(2, push("b", at(1, 10), b"x")), 1),
        ("id: 0:4,1:10\nevent: push\ndata: x\n\n".to_string(), true)
    );
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "a"), Message::unsubscribe(2, "b")]
    );
    assert!(f.is_idle());
}

#[test]
fn a_stream_that_tells_says_which_fell_behind_and_ends_the_rest() {
    let mut f = feeds();
    streaming(&mut f, "");
    assert_eq!(
        events(f.reply(2, lagged("b", at(1, 50))), 1),
        ("event: lagged\ndata: 1:50\n\n".to_string(), true)
    );
    // The gateway let `b` go itself; `a` is ended.
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    assert!(f.is_idle());
}

#[test]
fn a_stream_that_resumes_ends_with_no_event_when_it_falls_behind() {
    let mut f = feeds();
    streaming(&mut f, "?resume");
    assert_eq!(
        events(f.reply(1, push("a", at(0, 5), b"y")), 1).0,
        "id: 0:5,1:9\nevent: push\ndata: y\n\n"
    );
    // The client reconnects with the id of the last event it had.
    assert_eq!(
        events(f.reply(2, lagged("b", at(1, 50))), 1),
        (String::new(), true)
    );
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    assert!(f.is_idle());
}

#[test]
fn a_subscription_that_falls_behind_as_it_resumes_is_subscribed_again_from_now() {
    let mut f = feeds();
    assert!(f.request(1, get("/feeds/a@0:7,b@1:3?resume")).is_empty());
    f.gateway.take();
    assert!(
        f.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 7))
            }
        )
        .is_empty()
    );
    head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 3)),
            },
        ),
        1,
    );

    // The log no longer holds what came after 1:3: `b` starts again from
    // now, with no event, and the stream goes on.
    assert!(f.reply(2, lagged("b", at(1, 50))).is_empty());
    assert_eq!(f.gateway.take(), vec![Message::subscribe(3, "b")]);
    assert!(
        f.reply(
            3,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 60))
            }
        )
        .is_empty()
    );
    assert_eq!(
        events(f.reply(1, push("a", at(0, 8), b"y")), 1),
        ("id: 0:8,1:60\nevent: push\ndata: y\n\n".to_string(), false)
    );
    // What was on its way under the old request goes nowhere.
    assert!(f.reply(2, push("b", at(1, 4), b"old")).is_empty());
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 2)
    );

    // Once a subscription has moved, falling behind ends the stream.
    assert_eq!(
        events(f.reply(1, lagged("a", at(0, 90))), 1),
        (String::new(), true)
    );
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(3, "b")]);
    assert!(f.is_idle());
}

#[test]
fn a_position_the_gateway_cannot_resume_after_is_subscribed_again_from_now() {
    let mut f = feeds();
    assert!(f.request(1, get("/feeds/a@7:7?resume")).is_empty());
    f.gateway.take();
    let refusal = Refusal::new(RefusalCode::BadMessage, "no such position");
    assert!(f.reply(1, Reply::Refused(refusal)).is_empty());
    assert_eq!(f.gateway.take(), vec![Message::subscribe(2, "a")]);
    let response = head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 20)),
            },
        ),
        1,
    );
    assert_eq!(&response.body[..], b"id: 0:20\n\n");
    assert_eq!(
        events(f.reply(2, push("a", at(0, 21), b"y")), 1).0,
        "id: 0:21\nevent: push\ndata: y\n\n"
    );

    // Any other refusal is the answer, and so is this one for a stream
    // that tells.
    let mut f = feeds();
    assert!(f.request(1, get("/feeds/a@0:7?resume")).is_empty());
    f.gateway.take();
    let refusal = Refusal::new(RefusalCode::Unauthorized, "who are you");
    assert_eq!(
        only_response(f.reply(1, Reply::Refused(refusal)), 1).status,
        401
    );
    assert!(f.is_idle());
    let mut f = feeds();
    assert!(f.request(1, get("/feeds/a@7:7")).is_empty());
    f.gateway.take();
    let refusal = Refusal::new(RefusalCode::BadMessage, "no such position");
    assert_eq!(
        only_response(f.reply(1, Reply::Refused(refusal)), 1).status,
        400
    );
    assert!(f.is_idle());
}

/// A push for `a` at `0:<lsn>` whose body is `<fact>-<lsn>`.
fn fact(fact: char, lsn: u64) -> Reply {
    Reply::Push {
        topic: Bytes::from_static(b"a"),
        place: zr_core::Place::whole(at(0, lsn)),
        body: Bytes::from(format!("{fact}-{lsn}")),
    }
}

/// A handler for the feeds that holds at most `cap` bytes of events before
/// a stream's response begins.
fn capped(cap: usize) -> Fixture {
    let router = Arc::new(Router::new().mount(Arc::new(Feeds)));
    Fixture {
        handler: GatewayHandler::new(router, WebLimits::default(), ConnInfo::memory(1))
            .with_max_pending_events(cap),
        gateway: Recorder::new(),
    }
}

/// The event `fact` makes while `b` has not been answered.
fn early_event(fact: char, lsn: u64) -> String {
    format!("id: 0:{lsn},\nevent: push\ndata: {fact}-{lsn}\n\n")
}

#[test]
fn what_waits_for_the_response_is_bounded_and_charged_and_the_rest_waits_in_the_log() {
    // Room for three of the events `a` catches up with while `b` is not
    // answered: each is 34 bytes.
    let cap = 3 * early_event('c', 11).len();
    assert_eq!(cap, 102);
    let mut f = capped(cap);
    f.gateway.budget = Budget::new(1 << 20);
    assert!(f.request(1, get("/feeds/a@0:10,b?resume")).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![
            Message::subscribe(1, "a").with_after(at(0, 10)),
            Message::subscribe(2, "b"),
        ]
    );

    // What `a` catches up with waits for `b`, and is charged while it does.
    for (n, lsn) in [11, 12, 13].into_iter().enumerate() {
        assert!(f.reply(1, fact('c', lsn)).is_empty());
        assert_eq!(f.gateway.budget.used(), (n + 1) * 34, "while events wait");
    }
    assert!(f.gateway.take().is_empty());

    // The next fact of the record at 0:13 does not fit: `a` is ended, to be
    // subscribed again after 0:12 once the response has begun, and what the
    // old subscription still pushes is dropped.
    assert!(f.reply(1, fact('d', 13)).is_empty());
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    for lsn in 14..200 {
        assert!(f.reply(1, fact('c', lsn)).is_empty());
        assert!(f.gateway.budget.used() <= cap, "never over the bound");
    }
    assert_eq!(f.gateway.budget.used(), cap);
    assert!(f.reply(1, Reply::Unsubscribed).is_empty());
    assert!(
        f.gateway.take().is_empty(),
        "not before the response begins"
    );

    // Once `b` is answered the response begins with what waited, and `a`
    // is subscribed again after the last record that went out whole.
    let response = head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 9)),
            },
        ),
        1,
    );
    let waited: String = [11, 12, 13].map(|lsn| early_event('c', lsn)).concat();
    assert_eq!(text(&response), waited);
    assert_eq!(f.gateway.budget.used(), 0, "nothing held once it is sent");
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(3, "a").with_after(at(0, 12))]
    );

    // Every change after that arrives, in order: the record at 0:13 again,
    // whole, then the rest.
    assert!(
        f.reply(
            3,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 12))
            }
        )
        .is_empty()
    );
    let mut sent = String::new();
    let mut expected = String::new();
    for (name, lsn) in [('c', 13), ('d', 13)]
        .into_iter()
        .chain((14..200).map(|l| ('c', l)))
    {
        let (data, ended) = events(f.reply(3, fact(name, lsn)), 1);
        assert!(!ended);
        sent.push_str(&data);
        expected.push_str(&format!(
            "id: 0:{lsn},1:9\nevent: push\ndata: {name}-{lsn}\n\n"
        ));
    }
    assert_eq!(sent, expected);
    assert_eq!(f.gateway.budget.used(), 0);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 2)
    );
    f.closed(1);
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(3, "a"), Message::unsubscribe(2, "b")]
    );
    assert!(f.is_idle());
}

#[test]
fn what_waits_for_the_response_is_given_back_when_the_client_goes_away() {
    let mut f = capped(3 * 34);
    f.gateway.budget = Budget::new(1 << 20);
    assert!(f.request(1, get("/feeds/a@0:10,b?resume")).is_empty());
    f.gateway.take();
    assert!(f.reply(1, fact('c', 11)).is_empty());
    assert!(f.reply(1, fact('c', 12)).is_empty());
    assert_eq!(f.gateway.budget.used(), 2 * 34, "while events wait");

    f.closed(1);
    assert_eq!(f.gateway.budget.used(), 0, "nothing held once it is gone");
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "a"), Message::unsubscribe(2, "b")]
    );
    assert!(f.is_idle());
}

#[test]
fn a_subscription_whose_unsubscribe_is_refused_is_let_go_and_subscribed_again_at_once() {
    let mut f = capped(34);
    assert!(f.request(1, get("/feeds/a@0:10,b?resume")).is_empty());
    f.gateway.take();
    assert!(f.reply(1, fact('c', 11)).is_empty());
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Overloaded, "full"));
    assert!(f.reply(1, fact('c', 12)).is_empty());
    assert!(f.gateway.take().is_empty(), "the unsubscribe was refused");
    // Nothing more comes under the old request.
    assert!(f.reply(1, fact('c', 13)).is_empty());
    let response = head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 9)),
            },
        ),
        1,
    );
    assert_eq!(text(&response), early_event('c', 11));
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(3, "a").with_after(at(0, 11))]
    );
    assert_eq!(
        events(f.reply(3, fact('c', 12)), 1).0,
        "id: 0:12,1:9\nevent: push\ndata: c-12\n\n"
    );
}

#[test]
fn a_stream_whose_subscription_cannot_be_made_again_ends_for_the_client_to_resume() {
    let mut f = capped(34);
    assert!(f.request(1, get("/feeds/a@0:10,b?resume")).is_empty());
    f.gateway.take();
    assert!(f.reply(1, fact('c', 11)).is_empty());
    assert!(f.reply(1, fact('c', 12)).is_empty());
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    assert!(f.reply(1, Reply::Unsubscribed).is_empty());
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Overloaded, "full"));
    let out = f.reply(
        2,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(1, 9)),
        },
    );
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(
        matches!(&out[0], HttpOut::Head { stream: 1, response } if text(response) == early_event('c', 11))
    );
    assert_eq!(out[1], HttpOut::End { stream: 1 });
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(2, "b")]);
    assert!(f.is_idle());
}

#[test]
fn a_subscription_rewound_to_a_floor_the_log_no_longer_holds_goes_on_from_now_once() {
    let mut f = feeds();
    assert!(
        f.request(1, get("/feeds/a,b?resume&floors=0:5,1:50"))
            .is_empty()
    );
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(1, "a"), Message::subscribe(2, "b")]
    );

    // `a` starts after its floor: it is ended, to be subscribed again after
    // the floor, and counts as answered; what the old subscription still
    // pushes is dropped.
    assert!(
        f.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 20))
            }
        )
        .is_empty()
    );
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    assert!(f.reply(1, push("a", at(0, 21), b"late")).is_empty());

    // `b` starts before its floor: nothing to rewind, and the response
    // begins.
    let response = head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 40)),
            },
        ),
        1,
    );
    assert!(response.body.is_empty());
    assert!(f.gateway.take().is_empty());

    // Once the old subscription has ended, `a` is subscribed after the
    // floor, as one that resumes.
    assert!(f.reply(1, Reply::Unsubscribed).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(3, "a").with_after(at(0, 5))]
    );

    // The log no longer holds what follows the floor: `a` goes on from
    // now, and is not rewound again.
    assert!(f.reply(3, lagged("a", at(0, 9))).is_empty());
    assert_eq!(f.gateway.take(), vec![Message::subscribe(4, "a")]);
    assert!(
        f.reply(
            4,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 30))
            }
        )
        .is_empty()
    );
    assert!(f.gateway.take().is_empty(), "rewound once");
    assert_eq!(
        events(f.reply(4, push("a", at(0, 31), b"x")), 1),
        ("id: 0:31,1:40\nevent: push\ndata: x\n\n".to_string(), false)
    );
    f.closed(1);
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(4, "a"), Message::unsubscribe(2, "b")]
    );
    assert!(f.is_idle());
}

#[test]
fn a_push_at_lsn_zero_that_does_not_fit_before_the_response_ends_the_stream() {
    let mut f = capped(10);
    f.gateway.budget = Budget::new(1 << 20);
    assert!(f.request(1, get("/feeds/a,b?resume")).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(1, "a"), Message::subscribe(2, "b")]
    );

    // A push at lsn 0 has no prior record to resume after: the stream ends
    // with an empty head and unsubscribes both feeds.
    let out = f.reply(1, fact('c', 0));
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(matches!(&out[0], HttpOut::Head { stream: 1, response } if response.body.is_empty()));
    assert_eq!(out[1], HttpOut::End { stream: 1 });
    assert_eq!(f.gateway.budget.used(), 0);
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "a"), Message::unsubscribe(2, "b")]
    );
    assert!(f.is_idle());
}

#[test]
fn a_push_refused_by_the_memory_budget_before_the_response_waits_in_the_log() {
    // The pending-events cap allows many events, while the connection's
    // memory budget fits only two (2 * 34 = 68 bytes).
    let mut f = capped(1 << 20);
    f.gateway.budget = Budget::new(2 * 34);
    assert!(f.request(1, get("/feeds/a@0:10,b?resume")).is_empty());
    f.gateway.take();

    assert!(f.reply(1, fact('c', 11)).is_empty());
    assert!(f.reply(1, fact('c', 12)).is_empty());
    assert_eq!(f.gateway.budget.used(), 2 * 34);

    // The third event is within the pending cap but overflows the budget:
    // `a` is paused to resume after 0:12 once the head is out.
    assert!(f.reply(1, fact('c', 13)).is_empty());
    assert_eq!(f.gateway.budget.used(), 2 * 34);
    assert!(f.gateway.budget.refused().full >= 1);
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    assert!(f.reply(1, Reply::Unsubscribed).is_empty());

    let response = head(
        f.reply(
            2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1, 9)),
            },
        ),
        1,
    );
    assert_eq!(
        text(&response),
        format!("{}{}", early_event('c', 11), early_event('c', 12))
    );
    assert_eq!(f.gateway.budget.used(), 0);
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(3, "a").with_after(at(0, 12))]
    );
    assert_eq!(
        events(f.reply(3, fact('c', 13)), 1),
        (
            "id: 0:13,1:9\nevent: push\ndata: c-13\n\n".to_string(),
            false
        )
    );
    f.closed(1);
    assert!(f.is_idle());
}
