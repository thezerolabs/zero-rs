//! Subscriptions streamed as server-sent events through the handler.

mod support;

use bytes::Bytes;
use support::*;
use zero_rs_web::WebLimits;
use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Message, Reply};
use zr_http::{HttpHandler, HttpOut, HttpResponse};

fn push(lsn: u64, body: &'static [u8]) -> Reply {
    Reply::Push {
        topic: Bytes::from_static(b"room"),
        place: zr_core::Place::whole(at(0, lsn)),
        body: Bytes::from_static(body),
    }
}

fn subscribed() -> Reply {
    Reply::Subscribed {
        mark: zr_core::Mark::whole(at(0, 4)),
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

/// What was sent on an open stream, as text.
fn events(out: Vec<HttpOut>, stream: u64) -> (String, bool) {
    let (bytes, ended) = sent(&out, stream);
    (String::from_utf8(bytes).expect("events are text"), ended)
}

/// An event stream on `stream` whose response has begun.
fn streaming(f: &mut Fixture, stream: u64, request: u64) {
    assert!(f.request(stream, subscribe_to("room")).is_empty());
    let response = head(f.reply(request, subscribed()), stream);
    assert_eq!(response.status, 200);
}

#[test]
fn a_subscription_is_streamed_as_events() {
    let mut f = Fixture::plain();
    let request = with(subscribe_to("room"), &[("authorization", "Bearer t")]);
    assert!(f.request(1, request).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(1, "room").with_credential("t")]
    );
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );

    let response = head(f.reply(1, subscribed()), 1);
    assert_eq!(response.status, 200);
    assert_eq!(field(&response, "content-type"), Some("text/event-stream"));
    assert_eq!(field(&response, "cache-control"), Some("no-store"));
    assert!(response.body.is_empty());

    assert_eq!(
        events(f.reply(1, push(5, b"hello")), 1),
        ("id: 0:5\nevent: push\ndata: hello\n\n".to_string(), false)
    );
    assert_eq!(
        events(f.reply(1, push(6, b"{\n  \"a\": 1\n}")), 1),
        (
            "id: 0:6\nevent: push\ndata: {\ndata:   \"a\": 1\ndata: }\n\n".to_string(),
            false
        )
    );
    assert_eq!(
        events(f.reply(1, push(7, b"")), 1),
        ("id: 0:7\nevent: push\ndata: \n\n".to_string(), false)
    );
    // Still open, and nothing was said to the gateway meanwhile.
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn a_client_that_reconnects_resumes_after_the_last_event_it_got() {
    let mut f = Fixture::plain();
    let request = with(subscribe_to("room"), &[("last-event-id", "0:7")]);
    assert!(f.request(1, request).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(1, "room").with_after(at(0, 7))]
    );
    let response = head(
        f.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 7)),
            },
        ),
        1,
    );
    assert_eq!(response.status, 200);
    // What it missed comes first, then what is published from now on, each
    // with its own id for the next time it reconnects.
    assert_eq!(
        events(f.reply(1, push(8, b"missed")), 1),
        ("id: 0:8\nevent: push\ndata: missed\n\n".to_string(), false)
    );
    assert_eq!(
        events(f.reply(1, push(12, b"live")), 1),
        ("id: 0:12\nevent: push\ndata: live\n\n".to_string(), false)
    );

    // An id the log no longer holds ends the stream at once.
    let mut f = Fixture::plain();
    let request = with(subscribe_to("room"), &[("last-event-id", "0:1")]);
    assert!(f.request(2, request).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(1, "room").with_after(at(0, 1))]
    );
    head(
        f.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 1)),
            },
        ),
        2,
    );
    let lagged = Reply::Lagged {
        topic: Bytes::from_static(b"room"),
        position: at(0, 40),
    };
    assert_eq!(
        events(f.reply(1, lagged), 2),
        ("event: lagged\ndata: 0:40\n\n".to_string(), true)
    );
    assert!(f.is_idle());
}

#[test]
fn a_body_that_is_not_text_is_sent_in_base64() {
    let mut f = Fixture::plain();
    streaming(&mut f, 1, 1);
    assert_eq!(
        events(f.reply(1, push(8, &[0xff, 0x00, 0x10])), 1),
        (
            "id: 0:8\nevent: push-base64\ndata: /wAQ\n\n".to_string(),
            false
        )
    );
    assert_eq!(
        events(f.reply(1, push(9, b"line\r\nline")), 1),
        (
            "id: 0:9\nevent: push-base64\ndata: bGluZQ0KbGluZQ==\n\n".to_string(),
            false
        )
    );
}

#[test]
fn a_client_that_fell_behind_is_told_and_the_stream_ends() {
    let mut f = Fixture::plain();
    streaming(&mut f, 1, 1);
    let lagged = Reply::Lagged {
        topic: Bytes::from_static(b"room"),
        position: at(0, 9),
    };
    assert_eq!(
        events(f.reply(1, lagged), 1),
        ("event: lagged\ndata: 0:9\n\n".to_string(), true)
    );
    // The gateway dropped the subscription itself: there is nothing to end.
    assert!(f.gateway.take().len() == 1);
    assert!(f.is_idle());
    assert!(f.reply(1, push(10, b"late")).is_empty());
    f.closed(1);
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn a_push_or_a_lag_can_begin_the_response() {
    let mut f = Fixture::plain();
    assert!(f.request(1, subscribe_to("room")).is_empty());
    let response = head(f.reply(1, push(5, b"first")), 1);
    assert_eq!(response.status, 200);
    assert_eq!(field(&response, "content-type"), Some("text/event-stream"));
    assert_eq!(text(&response), "id: 0:5\nevent: push\ndata: first\n\n");
    // The confirmation that follows adds nothing.
    assert!(f.reply(1, subscribed()).is_empty());
    assert_eq!(
        events(f.reply(1, push(6, b"second")), 1).0,
        "id: 0:6\nevent: push\ndata: second\n\n"
    );

    let mut f = Fixture::plain();
    assert!(f.request(1, subscribe_to("room")).is_empty());
    let lagged = Reply::Lagged {
        topic: Bytes::from_static(b"room"),
        position: at(2, 3),
    };
    let out = f.reply(1, lagged);
    assert_eq!(out.len(), 2);
    assert!(
        matches!(&out[0], HttpOut::Head { stream: 1, response } if text(response) == "event: lagged\ndata: 2:3\n\n")
    );
    assert_eq!(out[1], HttpOut::End { stream: 1 });
    assert!(f.is_idle());
}

#[test]
fn a_refusal_before_the_stream_began_is_an_ordinary_response() {
    // Known at once.
    let mut f = Fixture::plain();
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Unauthorized, "who are you"));
    let response = only_response(f.request(1, subscribe_to("room")), 1);
    assert_eq!(response.status, 401);
    assert_eq!(field(&response, "www-authenticate"), Some("Bearer"));
    assert_eq!(field(&response, "content-type"), Some("application/json"));
    assert_eq!(
        text(&response),
        "{\"error\":\"unauthorized\",\"detail\":\"who are you\"}"
    );
    assert!(f.is_idle());

    // Arriving as the reply to the subscribe.
    let mut f = Fixture::plain();
    assert!(f.request(1, subscribe_to("room")).is_empty());
    let refusal = Refusal::new(RefusalCode::Forbidden, "not yours");
    let response = only_response(f.reply(1, Reply::Refused(refusal)), 1);
    assert_eq!(response.status, 403);
    assert_eq!(
        text(&response),
        "{\"error\":\"forbidden\",\"detail\":\"not yours\"}"
    );
    assert!(f.is_idle());
    // Nothing was opened, so nothing is ended.
    assert_eq!(f.gateway.take().len(), 1);
}

#[test]
fn a_refusal_after_the_stream_began_ends_it_with_no_event() {
    // No event type tells of a refusal: the stream ends, and the client
    // that reconnects is given the refusal as the status of its request.
    let mut f = Fixture::plain();
    streaming(&mut f, 1, 1);
    let refusal = Refusal::new(RefusalCode::ShuttingDown, "bye");
    assert_eq!(
        events(f.reply(1, Reply::Refused(refusal.clone())), 1),
        (String::new(), true)
    );
    assert!(f.is_idle());

    assert!(f.request(3, subscribe_to("room")).is_empty());
    let response = only_response(f.reply(2, Reply::Refused(refusal)), 3);
    assert_eq!(response.status, 503);
    assert_eq!(
        text(&response),
        "{\"error\":\"shuttingdown\",\"detail\":\"bye\"}"
    );
    assert!(f.is_idle());
}

#[test]
fn any_other_end_of_the_subscription_ends_the_stream() {
    let mut f = Fixture::plain();
    streaming(&mut f, 1, 1);
    assert_eq!(
        events(f.reply(1, Reply::Unsubscribed), 1),
        (String::new(), true)
    );
    assert!(f.is_idle());

    // Before the response began there is still a status to say it with.
    let mut f = Fixture::plain();
    assert!(f.request(1, subscribe_to("room")).is_empty());
    let response = only_response(f.reply(1, Reply::Unsubscribed), 1);
    assert_eq!(response.status, 500);
    assert!(f.is_idle());
}

#[test]
fn a_client_that_goes_away_ends_its_subscription() {
    let mut f = Fixture::plain();
    let request = with(subscribe_to("room"), &[("authorization", "Bearer t")]);
    assert!(f.request(1, request).is_empty());
    assert!(!f.reply(1, subscribed()).is_empty());
    f.gateway.take();

    f.closed(1);
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "room").with_credential("t")]
    );
    assert!(f.is_idle());
    // What was already on its way has nowhere to go.
    assert!(f.reply(1, push(5, b"late")).is_empty());
    assert!(f.reply(1, Reply::Unsubscribed).is_empty());
    assert!(f.gateway.messages.is_empty());

    // Also when the subscription had not been confirmed yet.
    let mut f = Fixture::plain();
    assert!(f.request(1, subscribe_to("room")).is_empty());
    f.gateway.take();
    f.closed(1);
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "room")]);
    assert!(f.is_idle());
}

#[test]
fn several_event_streams_share_a_connection() {
    let mut f = Fixture::plain();
    assert!(f.request(1, subscribe_to("a")).is_empty());
    assert!(f.request(3, subscribe_to("b")).is_empty());
    assert!(f.request(5, post("/c/x", b"")).is_empty());
    let asked: Vec<(u64, Bytes)> = f
        .gateway
        .take()
        .into_iter()
        .map(|m| (m.request, m.key))
        .collect();
    assert_eq!(asked[0], (1, Bytes::from_static(b"a")));
    assert_eq!(asked[1], (2, Bytes::from_static(b"b")));

    assert_eq!(head(f.reply(2, subscribed()), 3).status, 200);
    assert_eq!(head(f.reply(1, subscribed()), 1).status, 200);
    assert_eq!(
        events(f.reply(2, push(1, b"for b")), 3).0,
        "id: 0:1\nevent: push\ndata: for b\n\n"
    );
    assert_eq!(
        events(f.reply(1, push(2, b"for a")), 1).0,
        "id: 0:2\nevent: push\ndata: for a\n\n"
    );
    assert_eq!(only_response(f.reply(3, Reply::Signalled), 5).status, 202);

    f.closed(3);
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(2, "b")]);
    assert!(f.reply(2, push(3, b"late")).is_empty());
    assert_eq!(
        events(f.reply(1, push(4, b"still a")), 1).0,
        "id: 0:4\nevent: push\ndata: still a\n\n"
    );
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );
}

#[test]
fn an_idle_stream_is_kept_alive() {
    let mut f = Fixture::plain();
    assert_eq!(f.handler.next_timeout(), None);
    assert!(f.tick(5 * SECOND).is_empty());
    assert_eq!(f.handler.next_timeout(), None);

    assert!(f.request(1, subscribe_to("room")).is_empty());
    // The handler has not been told the time yet, so it asks to be.
    assert_eq!(f.handler.next_timeout(), Some(0));
    assert!(f.tick(100 * SECOND).is_empty());
    assert_eq!(f.handler.next_timeout(), Some(115 * SECOND));

    // Nothing is sent on a stream whose response has not begun.
    assert!(f.tick(115 * SECOND).is_empty());
    assert_eq!(f.handler.next_timeout(), Some(130 * SECOND));
    assert!(!f.reply(1, subscribed()).is_empty());

    // Not before it is due.
    assert!(f.tick(129 * SECOND).is_empty());
    assert_eq!(f.handler.next_timeout(), Some(130 * SECOND));
    assert_eq!(
        events(f.tick(130 * SECOND), 1),
        (": keep-alive\n\n".to_string(), false)
    );
    assert_eq!(f.handler.next_timeout(), Some(145 * SECOND));
    // A late call counts from when it came.
    assert_eq!(
        events(f.tick(200 * SECOND), 1),
        (": keep-alive\n\n".to_string(), false)
    );
    assert_eq!(f.handler.next_timeout(), Some(215 * SECOND));

    // No stream, no timer.
    f.closed(1);
    assert_eq!(f.handler.next_timeout(), None);
    assert!(f.tick(215 * SECOND).is_empty());
    // The next stream starts the count afresh.
    streaming(&mut f, 3, 2);
    assert_eq!(f.handler.next_timeout(), Some(0));
    assert!(f.tick(300 * SECOND).is_empty());
    assert_eq!(f.handler.next_timeout(), Some(315 * SECOND));
}

#[test]
fn every_open_stream_is_kept_alive_in_order() {
    let mut f = Fixture::plain();
    streaming(&mut f, 9, 1);
    streaming(&mut f, 3, 2);
    streaming(&mut f, 5, 3);
    assert!(f.request(7, post("/c/x", b"")).is_empty());
    assert!(f.tick(SECOND).is_empty());
    let out = f.tick(16 * SECOND);
    let keep_alive = |stream| HttpOut::Data {
        stream,
        data: Bytes::from_static(b": keep-alive\n\n"),
    };
    assert_eq!(out, vec![keep_alive(3), keep_alive(5), keep_alive(9)]);

    // A stream that ended is not written to again.
    let lagged = Reply::Lagged {
        topic: Bytes::new(),
        position: at(0, 1),
    };
    assert!(events(f.reply(2, lagged), 3).1);
    assert_eq!(f.tick(31 * SECOND), vec![keep_alive(5), keep_alive(9)]);
}

#[test]
fn keep_alive_can_be_turned_off_or_set() {
    let mut f = Fixture::plain_with(WebLimits {
        keep_alive: 0,
        ..WebLimits::default()
    });
    streaming(&mut f, 1, 1);
    assert_eq!(f.handler.next_timeout(), None);
    assert!(f.tick(1000 * SECOND).is_empty());
    assert_eq!(f.handler.next_timeout(), None);

    let mut f = Fixture::plain_with(WebLimits {
        keep_alive: 2 * SECOND,
        ..WebLimits::default()
    });
    streaming(&mut f, 1, 1);
    assert!(f.tick(10 * SECOND).is_empty());
    assert_eq!(f.handler.next_timeout(), Some(12 * SECOND));
    assert_eq!(events(f.tick(12 * SECOND), 1).0, ": keep-alive\n\n");

    // Time near the end of the clock does not wrap.
    assert_eq!(events(f.tick(u64::MAX - 1), 1).0, ": keep-alive\n\n");
    assert_eq!(f.handler.next_timeout(), Some(u64::MAX));
}

#[test]
fn what_the_client_must_send_to_subscribe() {
    let mut f = Fixture::plain();
    // A key.
    let response = only_response(
        f.request(1, with(get("/sub"), &[("accept", "text/event-stream")])),
        1,
    );
    assert_eq!(response.status, 400);
    assert_eq!(
        text(&response),
        "{\"error\":\"badmessage\",\"detail\":\"a subscription needs a key\"}"
    );
    // Willingness to take an event stream.
    let response = only_response(
        f.request(
            1,
            with(get("/sub?key=k"), &[("accept", "application/json")]),
        ),
        1,
    );
    assert_eq!(response.status, 406);
    assert!(f.gateway.messages.is_empty());
    // Saying nothing about what is accepted, or anything, will do.
    assert!(f.request(1, get("/sub?key=k")).is_empty());
    assert!(
        f.request(3, with(get("/sub?key=k"), &[("accept", "*/*")]))
            .is_empty()
    );
    // The key may be empty, and may need decoding.
    assert!(f.request(5, subscribe_to("")).is_empty());
    assert!(f.request(7, subscribe_to("a%2Fb+c")).is_empty());
    let keys: Vec<Bytes> = f.gateway.take().into_iter().map(|m| m.key).collect();
    assert_eq!(keys, vec!["k", "k", "", "a/b c"]);
}
