//! The event source (RFC 8620 section 7.3), through the HTTP layer: `state`
//! events for the changes an application publishes, only of the types a
//! client asks for, pings when nothing else has been sent, and the end of
//! the stream after the first change when a client asks for that.
//!
//! The handler here has no keep-alive of its own, so that the times it asks
//! to be called at are those of the pings alone.

use std::sync::Arc;

use bytes::Bytes;
use serde_json::{Value, json};
use zero_rs_jmap::{JmapBinding, JmapConfig};
use zr_core::{Lsn, Nanos, Position, Refusal, RefusalCode};
use zr_gateway::testing::Recorder;
use zr_gateway::{ConnInfo, Kind, Message, Outbound, Reply};
use zr_http::{HttpHandler, HttpOut, HttpRequest, HttpResponse, Version};
use zr_web::{GatewayHandler, Router, WebLimits};

const SECOND: Nanos = 1_000_000_000;

/// The topic the event source subscribes to, which an application
/// publishes its StateChange objects on.
const TOPIC: &str = "jmap.state";

/// A change to two types of one account, and one type of another.
const CHANGE: &str = r#"{"@type":"StateChange","changed":{"A1":{"Email":"e7","Mailbox":"m3"},"A2":{"Mailbox":"m9"}}}"#;

/// A connection's handler for the JMAP binding, and its gateway.
struct Fixture {
    handler: GatewayHandler,
    gateway: Recorder,
}

impl Fixture {
    fn new() -> Fixture {
        let binding = Arc::new(JmapBinding::new(JmapConfig::default()));
        let router = Arc::new(Router::new().mount(binding));
        let limits = WebLimits {
            keep_alive: 0,
            ..WebLimits::default()
        };
        Fixture {
            handler: GatewayHandler::new(router, limits, ConnInfo::memory(1)),
            gateway: Recorder::new(),
        }
    }

    /// Sends a request with the method `method` for `target`, with a bearer
    /// token and the header fields in `fields`, as exchange 1.
    fn send_with(&mut self, method: &str, target: &str, fields: &[(&str, &str)]) -> Vec<HttpOut> {
        let mut request = HttpRequest::new(Version::H2, method, target);
        request.headers.push("authorization", "Bearer t0ken");
        for &(name, value) in fields {
            request.headers.push(name.to_string(), value.to_string());
        }
        let mut out = Vec::new();
        self.handler
            .request(1, request, &mut self.gateway, &mut out);
        out
    }

    fn send(&mut self, method: &str, target: &str) -> Vec<HttpOut> {
        self.send_with(method, target, &[])
    }

    /// Opens the event source with `query` and returns its subscribe, which
    /// must be to [`TOPIC`] with the bearer token, before it is answered.
    fn subscribe(&mut self, query: &str, fields: &[(&str, &str)]) -> Message {
        let out = self.send_with("GET", &format!("/jmap/eventsource/?{query}"), fields);
        assert!(
            out.is_empty(),
            "nothing is sent before the subscription is in place"
        );
        let subscribe = self.gateway.messages.pop().expect("a subscription");
        assert!(self.gateway.messages.is_empty());
        assert_eq!(subscribe.kind, Kind::Subscribe);
        assert_eq!(&subscribe.key[..], TOPIC.as_bytes());
        assert_eq!(&subscribe.credential[..], b"t0ken");
        subscribe
    }

    /// Opens the event source with `query` and answers its subscription.
    /// Returns the subscription's request id.
    fn open(&mut self, query: &str) -> u64 {
        let request = self.subscribe(query, &[]).request;
        let out = self.reply(request, Reply::Subscribed { position: at(1) });
        match out.as_slice() {
            [
                HttpOut::Head {
                    stream: 1,
                    response,
                },
            ] => {
                assert_eq!(response.status, 200);
                assert_eq!(field(response, "content-type"), Some("text/event-stream"));
            }
            _ => panic!("the head of an event stream, not {out:?}"),
        }
        request
    }

    fn reply(&mut self, request: u64, reply: Reply) -> Vec<HttpOut> {
        let mut out = Vec::new();
        let outbound = Outbound { request, reply };
        self.handler.outbound(outbound, &mut self.gateway, &mut out);
        out
    }

    /// Publishes `body` on the topic, at `lsn`.
    fn publish(&mut self, request: u64, lsn: u64, body: &str) -> Vec<HttpOut> {
        let push = Reply::Push {
            topic: Bytes::from_static(TOPIC.as_bytes()),
            position: at(lsn),
            body: Bytes::copy_from_slice(body.as_bytes()),
        };
        self.reply(request, push)
    }

    fn tick(&mut self, now: Nanos) -> Vec<HttpOut> {
        let mut out = Vec::new();
        self.handler.tick(now, &mut self.gateway, &mut out);
        out
    }
}

fn at(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn field<'a>(response: &'a HttpResponse, name: &str) -> Option<&'a str> {
    response
        .headers
        .get(name)
        .and_then(|value| std::str::from_utf8(value).ok())
}

/// The events sent on exchange 1, as (id, name, data), and whether the
/// stream ended. Comments are left out.
fn events(out: &[HttpOut]) -> (Vec<(String, String, String)>, bool) {
    let mut text = String::new();
    let mut ended = false;
    for item in out {
        match item {
            HttpOut::Data { stream: 1, data } => text.push_str(std::str::from_utf8(data).unwrap()),
            HttpOut::End { stream: 1 } => ended = true,
            other => panic!("only data and the end of exchange 1, not {other:?}"),
        }
    }
    let mut events = Vec::new();
    for block in text.split("\n\n").filter(|block| !block.is_empty()) {
        let (mut id, mut name, mut data) = (String::new(), String::new(), Vec::new());
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("id: ") {
                id = value.to_string();
            } else if let Some(value) = line.strip_prefix("event: ") {
                name = value.to_string();
            } else if let Some(value) = line.strip_prefix("data: ") {
                data.push(value);
            }
        }
        if !name.is_empty() {
            events.push((id, name, data.join("\n")));
        }
    }
    (events, ended)
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("JSON")
}

#[test]
fn a_client_that_asks_for_every_type_gets_a_state_event_after_a_change_and_pings() {
    let mut f = Fixture::new();
    let request = f.open("types=*&closeafter=no&ping=30");

    // The handler is not told the time when the stream starts, so it asks
    // to be called at once to learn it, and then when the ping is due.
    assert_eq!(f.handler.next_timeout(), Some(0));
    assert_eq!(events(&f.tick(SECOND)), (vec![], false));
    assert_eq!(f.handler.next_timeout(), Some(31 * SECOND));
    assert_eq!(events(&f.tick(30 * SECOND)), (vec![], false));
    let (sent, ended) = events(&f.tick(31 * SECOND));
    assert!(!ended);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, "ping");
    assert_eq!(json(&sent[0].2), json!({ "interval": 30 }));
    assert_eq!(f.handler.next_timeout(), Some(61 * SECOND));

    // A change, as the application published it.
    let (sent, ended) = events(&f.publish(request, 7, CHANGE));
    assert!(!ended);
    assert_eq!(
        sent,
        vec![("0:7".to_string(), "state".to_string(), CHANGE.to_string())]
    );

    // The next ping comes thirty seconds after the change, not after the
    // last ping: the handler learns when the change went out at once.
    assert_eq!(f.handler.next_timeout(), Some(0));
    assert_eq!(events(&f.tick(40 * SECOND)), (vec![], false));
    assert_eq!(f.handler.next_timeout(), Some(70 * SECOND));
    let (sent, _) = events(&f.tick(69 * SECOND));
    assert!(sent.is_empty(), "{sent:?}");
    let (sent, _) = events(&f.tick(70 * SECOND));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, "ping");
    assert!(
        f.gateway.messages.is_empty(),
        "nothing more is asked of the gateway"
    );
}

#[test]
fn only_the_types_a_client_asks_for_are_sent() {
    let mut f = Fixture::new();
    let request = f.open("types=Email,Thread&closeafter=no&ping=0");
    let (sent, _) = events(&f.publish(request, 7, CHANGE));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, "state");
    assert_eq!(
        json(&sent[0].2),
        json!({ "@type": "StateChange", "changed": { "A1": { "Email": "e7" } } })
    );

    // A change to no type asked for is not sent at all.
    let only_mailboxes = r#"{"@type":"StateChange","changed":{"A1":{"Mailbox":"m4"}}}"#;
    assert_eq!(
        events(&f.publish(request, 8, only_mailboxes)),
        (vec![], false)
    );
    // Nor is what is not a StateChange object.
    for body in [
        "not json",
        "{}",
        r#"{"@type":"Other","changed":{"A1":{"Email":"e8"}}}"#,
        r#"{"@type":"StateChange","changed":{"A1":{"Email":8}}}"#,
        r#"{"@type":"StateChange","changed":[]}"#,
    ] {
        assert_eq!(
            events(&f.publish(request, 9, body)),
            (vec![], false),
            "{body}"
        );
    }
    // Without pings, nothing asks for the handler to be called.
    assert_eq!(f.handler.next_timeout(), None);
    let (sent, _) = events(&f.tick(1000 * SECOND));
    assert!(sent.is_empty(), "{sent:?}");
}

#[test]
fn a_state_change_written_with_carriage_returns_is_still_a_state_event() {
    let mut f = Fixture::new();
    let request = f.open("types=*&closeafter=no&ping=0");
    let written =
        "{\r\n \"@type\": \"StateChange\",\r\n \"changed\": {\"A1\": {\"Email\": \"e7\"}}\r\n}";
    let (sent, _) = events(&f.publish(request, 7, written));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, "state");
    assert_eq!(json(&sent[0].2), json(written));
}

#[test]
fn a_reconnecting_client_resumes_after_the_last_event_it_had() {
    let mut f = Fixture::new();
    let subscribe = f.subscribe("types=*&closeafter=no&ping=0", &[("last-event-id", "0:6")]);
    assert_eq!(subscribe.after, Some(at(6)));

    let mut f = Fixture::new();
    let out = f.send_with(
        "GET",
        "/jmap/eventsource/?types=*&closeafter=no&ping=0",
        &[("last-event-id", "six")],
    );
    match out.as_slice() {
        [HttpOut::Response { response, .. }] => assert_eq!(response.status, 400),
        _ => panic!("one response, not {out:?}"),
    }
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn a_caller_the_checks_refuse_gets_the_refusal_and_no_stream() {
    let mut f = Fixture::new();
    let subscribe = f.subscribe("types=*&closeafter=no&ping=30", &[]);
    let refusal = Refusal {
        code: RefusalCode::Unauthorized,
        retry_after_ms: 0,
        detail: "who are you".to_string(),
        leader: None,
    };
    let out = f.reply(subscribe.request, Reply::Refused(refusal));
    match out.as_slice() {
        [
            HttpOut::Response {
                stream: 1,
                response,
            },
        ] => {
            assert_eq!(response.status, 401);
            assert!(field(response, "www-authenticate").is_some());
        }
        _ => panic!("one response, not {out:?}"),
    }
    assert_eq!(f.handler.open_exchanges(), 0);
    assert_eq!(f.handler.open_requests(), 0);
    assert_eq!(f.handler.next_timeout(), None);
}

#[test]
fn with_closeafter_state_the_stream_ends_after_the_first_state_event() {
    let mut f = Fixture::new();
    let request = f.open("types=Email&closeafter=state&ping=0");
    // A change of no type asked for is not sent and does not end the
    // stream.
    let only_mailboxes = r#"{"@type":"StateChange","changed":{"A1":{"Mailbox":"m4"}}}"#;
    assert_eq!(
        events(&f.publish(request, 6, only_mailboxes)),
        (vec![], false)
    );
    assert!(f.gateway.messages.is_empty());

    let (sent, ended) = events(&f.publish(request, 7, CHANGE));
    assert_eq!(sent.len(), 1);
    assert!(ended, "the response ends after the state event");
    // The subscription is ended too.
    let unsubscribe: Vec<Message> = f.gateway.take();
    assert_eq!(unsubscribe.len(), 1, "{unsubscribe:?}");
    assert_eq!(unsubscribe[0].kind, Kind::Unsubscribe);
    assert_eq!(&unsubscribe[0].key[..], TOPIC.as_bytes());
    assert_eq!(f.handler.open_exchanges(), 0);
    assert_eq!(f.handler.open_requests(), 0);
}

#[test]
fn a_ping_interval_is_kept_within_bounds_and_said_in_each_ping() {
    let mut f = Fixture::new();
    f.open("types=*&closeafter=no&ping=1");
    f.tick(SECOND);
    assert!(events(&f.tick(5 * SECOND)).0.is_empty());
    let (sent, _) = events(&f.tick(6 * SECOND));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(json(&sent[0].2), json!({ "interval": 5 }));

    let mut f = Fixture::new();
    f.open("types=*&closeafter=no&ping=100000");
    f.tick(SECOND);
    assert!(events(&f.tick(300 * SECOND)).0.is_empty());
    let (sent, _) = events(&f.tick(301 * SECOND));
    assert_eq!(json(&sent[0].2), json!({ "interval": 300 }));
}

#[test]
fn an_event_source_request_it_cannot_read_is_answered_400_and_asks_nothing() {
    for query in [
        "types=&closeafter=no&ping=0",
        "types=*&closeafter=maybe&ping=0",
        "types=*&closeafter=no&ping=soon",
        "types=*&closeafter=no&ping=-1",
        "types=Email,,Thread&closeafter=no&ping=0",
    ] {
        let mut f = Fixture::new();
        let out = f.send("GET", &format!("/jmap/eventsource/?{query}"));
        match out.as_slice() {
            [HttpOut::Response { response, .. }] => assert_eq!(response.status, 400, "{query}"),
            _ => panic!("{query}: one response, not {out:?}"),
        }
        assert!(f.gateway.messages.is_empty(), "{query}");
    }
    let mut f = Fixture::new();
    let out = f.send("POST", "/jmap/eventsource/?types=*&closeafter=no&ping=0");
    match out.as_slice() {
        [HttpOut::Response { response, .. }] => {
            assert_eq!(response.status, 405);
            assert_eq!(field(response, "allow"), Some("GET"));
        }
        _ => panic!("one response, not {out:?}"),
    }
}

#[test]
fn without_parameters_every_type_is_sent_and_the_stream_stays_open() {
    let mut f = Fixture::new();
    let request = f.open("");
    let (sent, ended) = events(&f.publish(request, 7, CHANGE));
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].2, CHANGE);
    assert!(!ended);
}
