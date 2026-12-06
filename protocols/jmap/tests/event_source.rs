//! The event source (RFC 8620 section 7.3), through the HTTP layer: `state`
//! events for the changes an application publishes, only of the types a
//! client asks for and of the accounts it can see, pings when nothing else
//! has been sent, and the end of the stream after the first change when a
//! client asks for that.
//!
//! The handler here has no keep-alive of its own, so that the times it asks
//! to be called at are those of the pings alone.

use std::sync::Arc;

use bytes::Bytes;
use serde_json::{Value, json};
use zero_rs_jmap::{Account, JmapBinding, JmapConfig, SESSION_QUERY};
use zr_core::{Lsn, Nanos, Position, Refusal, RefusalCode};
use zr_gateway::testing::Recorder;
use zr_gateway::{ConnInfo, Kind, Message, Outbound, Reply};
use zr_http::{HttpHandler, HttpOut, HttpRequest, HttpResponse, Version};
use zr_web::{GatewayHandler, Router, WebLimits};

const SECOND: Nanos = 1_000_000_000;

/// The accounts of the server under test, which every caller sees.
const ACCOUNTS: [&str; 2] = ["A1", "A2"];

/// A change to two types of one account, and one type of another.
const CHANGE: &str = r#"{"@type":"StateChange","changed":{"A1":{"Email":"e7","Mailbox":"m3"},"A2":{"Mailbox":"m9"}}}"#;

/// The settings of the server under test: the defaults and [`ACCOUNTS`].
fn config() -> JmapConfig {
    let mut config = JmapConfig::default();
    for id in ACCOUNTS {
        let account = Account {
            name: format!("{id}@example.com"),
            ..Account::default()
        };
        config.accounts.insert(id.to_string(), account);
    }
    config
}

/// The topic the changes of `account` are published on, which the event
/// source subscribes to for a caller that can see it.
fn topic(account: &str) -> String {
    config().account_topic(account)
}

/// A connection's handler for the JMAP binding, and its gateway.
struct Fixture {
    handler: GatewayHandler,
    gateway: Recorder,
}

impl Fixture {
    fn new() -> Fixture {
        Fixture::with(config())
    }

    /// A server that asks the application for each caller's accounts.
    fn per_caller() -> Fixture {
        Fixture::with(JmapConfig {
            session_per_caller: true,
            ..config()
        })
    }

    fn with(config: JmapConfig) -> Fixture {
        let binding = Arc::new(JmapBinding::new(config));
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

    /// Opens the event source with `query` and returns its subscribes, one
    /// to the topic of each of [`ACCOUNTS`] in order, with the bearer token,
    /// before they are answered.
    fn subscribe(&mut self, query: &str, fields: &[(&str, &str)]) -> [Message; 2] {
        let out = self.send_with("GET", &format!("/jmap/eventsource/?{query}"), fields);
        assert!(
            out.is_empty(),
            "nothing is sent before the subscriptions are in place"
        );
        let subscribes = self.gateway.take();
        let keys: Vec<&[u8]> = subscribes.iter().map(|m| &m.key[..]).collect();
        assert_eq!(keys, [topic("A1").as_bytes(), topic("A2").as_bytes()]);
        for subscribe in &subscribes {
            assert_eq!(subscribe.kind, Kind::Subscribe);
            assert_eq!(&subscribe.credential[..], b"t0ken");
        }
        <[Message; 2]>::try_from(subscribes).unwrap()
    }

    /// Opens the event source with `query` and answers its subscriptions,
    /// each at 0:1. Returns their request ids, A1's first.
    fn open(&mut self, query: &str) -> [u64; 2] {
        let [a1, a2] = self
            .subscribe(query, &[])
            .map(|subscribe| subscribe.request);
        assert!(
            self.reply(
                a1,
                Reply::Subscribed {
                    mark: zr_core::Mark::whole(at(1))
                }
            )
            .is_empty(),
            "the response waits for every subscription"
        );
        let out = self.reply(
            a2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1)),
            },
        );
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
        [a1, a2]
    }

    fn reply(&mut self, request: u64, reply: Reply) -> Vec<HttpOut> {
        let mut out = Vec::new();
        let outbound = Outbound::new(request, reply);
        self.handler.outbound(outbound, &mut self.gateway, &mut out);
        out
    }

    /// Publishes `body` to the subscription of `request`, at `lsn`.
    fn publish(&mut self, request: u64, lsn: u64, body: &str) -> Vec<HttpOut> {
        let push = Reply::Push {
            topic: Bytes::new(),
            place: zr_core::Place::whole(at(lsn)),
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
    on(0, lsn)
}

fn on(partition: u32, lsn: u64) -> Position {
    Position {
        partition,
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

/// The ids of the events in `text`, in order.
fn ids(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.strip_prefix("id: "))
        .map(str::to_string)
        .collect()
}

/// Where each account resumes, in the order of its subscribes, when a
/// client of a server with `config` reconnects with `id` as its
/// `last-event-id`.
fn resumes(config: JmapConfig, id: &str) -> Vec<Option<Position>> {
    let mut f = Fixture::with(config);
    let out = f.send_with(
        "GET",
        "/jmap/eventsource/?types=*&closeafter=no&ping=0",
        &[("last-event-id", id)],
    );
    assert!(out.is_empty(), "{out:?}");
    f.gateway
        .take()
        .iter()
        .map(|m| m.after_position())
        .collect()
}

/// As [`resumes`], for a server that asks the application for each
/// caller's accounts, and is given `accounts`.
fn resumes_per_caller(id: &str, accounts: &[&str]) -> Vec<Option<Position>> {
    let mut f = Fixture::per_caller();
    let out = f.send_with(
        "GET",
        "/jmap/eventsource/?types=*&closeafter=no&ping=0",
        &[("last-event-id", id)],
    );
    assert!(out.is_empty(), "{out:?}");
    let ask = f.gateway.take().remove(0);
    assert!(f.reply(ask.request, accounts_answer(accounts)).is_empty());
    f.gateway
        .take()
        .iter()
        .map(|m| m.after_position())
        .collect()
}

/// The id of an event of a stream of [`ACCOUNTS`] that has got to `a1` for
/// A1 and to `a2` for A2: the id of a push to A1 at `a1`, written while A2
/// is at `a2`, or before its subscribe is answered.
fn id_at(a1: Position, a2: Option<Position>) -> String {
    let mut f = Fixture::new();
    let [first, second] = f.subscribe("types=*&closeafter=no&ping=0", &[]);
    if let Some(a2) = a2 {
        assert!(
            f.reply(
                second.request,
                Reply::Subscribed {
                    mark: zr_core::Mark::whole(a2)
                }
            )
            .is_empty()
        );
    }
    let push = Reply::Push {
        topic: Bytes::new(),
        place: zr_core::Place::whole(a1),
        body: Bytes::from_static(CHANGE.as_bytes()),
    };
    let out = f.reply(first.request, push);
    let out = if a2.is_some() {
        out
    } else {
        assert!(out.is_empty());
        let position = Position {
            partition: 7,
            lsn: Lsn(7),
        };
        f.reply(
            second.request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(position),
            },
        )
    };
    let text: String = out
        .iter()
        .map(|item| match item {
            HttpOut::Head { response, .. } => String::from_utf8_lossy(&response.body).into_owned(),
            HttpOut::Data { data, .. } => String::from_utf8_lossy(data).into_owned(),
            other => panic!("{other:?}"),
        })
        .collect();
    let ids = ids(&text);
    assert_eq!(ids.len(), 1, "{text}");
    ids[0].clone()
}

#[test]
fn a_client_that_asks_for_every_type_gets_a_state_event_after_a_change_and_pings() {
    let mut f = Fixture::new();
    let [request, _] = f.open("types=*&closeafter=no&ping=30");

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

    // A change, as the application published it. Its id says where the
    // subscription of each account has got to.
    let (sent, ended) = events(&f.publish(request, 7, CHANGE));
    assert!(!ended);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!((sent[0].1.as_str(), sent[0].2.as_str()), ("state", CHANGE));
    assert_eq!(resumes(config(), &sent[0].0), [Some(at(7)), Some(at(1))]);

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
    // A ping has no id (RFC 8620 section 7.3), so a client that reconnects
    // after it still names the last change it had.
    assert_eq!(sent[0].0, "");
    assert!(
        f.gateway.messages.is_empty(),
        "nothing more is asked of the gateway"
    );
}

#[test]
fn only_the_types_a_client_asks_for_are_sent() {
    let mut f = Fixture::new();
    let [request, _] = f.open("types=Email,Thread&closeafter=no&ping=0");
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
    let [request, _] = f.open("types=*&closeafter=no&ping=0");
    let written =
        "{\r\n \"@type\": \"StateChange\",\r\n \"changed\": {\"A1\": {\"Email\": \"e7\"}}\r\n}";
    let (sent, _) = events(&f.publish(request, 7, written));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, "state");
    assert_eq!(json(&sent[0].2), json(written));
}

#[test]
fn a_reconnecting_client_resumes_after_the_last_event_it_had() {
    // Each account resumes after the position the id names for it; one it
    // names none for is subscribed with none.
    for (a1, a2) in [(at(6), None), (at(6), Some(on(1, 9)))] {
        let id = id_at(a1, a2);
        let mut f = Fixture::new();
        let [first, second] =
            f.subscribe("types=*&closeafter=no&ping=0", &[("last-event-id", &id)]);
        assert_eq!(
            (first.after_position(), second.after_position()),
            (Some(a1), a2),
            "{id}"
        );
    }
}

#[test]
fn an_event_id_it_cannot_read_is_taken_as_no_id() {
    // The stream starts from now, rather than turning the client away,
    // which an EventSource would not try again; and no account is rewound.
    let id = id_at(at(6), Some(on(1, 9)));
    let cut = &id[..id.len() - 2];
    let longer = format!("{id}A");
    let mut other = id.clone().into_bytes();
    other[0] = if other[0] == b'B' { b'C' } else { b'B' };
    let other = String::from_utf8(other).unwrap();
    for bad in [
        "six",
        "0:6",
        "A1:0:6",
        "A1:0:6,A2:1:9",
        ",",
        "",
        "AQ",
        "!!!!",
        cut,
        &longer,
        &other,
    ] {
        let mut f = Fixture::new();
        let [first, second] =
            f.subscribe("types=*&closeafter=no&ping=0", &[("last-event-id", bad)]);
        assert_eq!(
            (first.after_position(), second.after_position()),
            (None, None),
            "{bad:?}"
        );
        assert!(
            f.reply(
                first.request,
                Reply::Subscribed {
                    mark: zr_core::Mark::whole(at(20))
                }
            )
            .is_empty()
        );
        assert!(
            !f.reply(
                second.request,
                Reply::Subscribed {
                    mark: zr_core::Mark::whole(on(1, 20))
                }
            )
            .is_empty()
        );
        assert!(f.gateway.take().is_empty(), "nothing is rewound: {bad:?}");
    }
}

#[test]
fn a_caller_the_checks_refuse_gets_the_refusal_and_no_stream() {
    let mut f = Fixture::new();
    let [subscribe, other] = f.subscribe("types=*&closeafter=no&ping=30", &[]);
    let refusal = Refusal::new(RefusalCode::Unauthorized, "who are you");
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
    // The other account's subscription is ended again.
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(other.request, topic("A2")).with_credential("t0ken")]
    );
    assert_eq!(f.handler.open_exchanges(), 0);
    assert_eq!(f.handler.open_requests(), 0);
    assert_eq!(f.handler.next_timeout(), None);
}

#[test]
fn with_closeafter_state_the_stream_ends_after_the_first_state_event() {
    let mut f = Fixture::new();
    let [request, other] = f.open("types=Email&closeafter=state&ping=0");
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
    // The subscriptions are ended too.
    assert_eq!(
        f.gateway.take(),
        vec![
            Message::unsubscribe(request, topic("A1")).with_credential("t0ken"),
            Message::unsubscribe(other, topic("A2")).with_credential("t0ken"),
        ]
    );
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
        // Each parameter is required (RFC 8620 section 7.3): the URL
        // template has all three, so a client sends them.
        "",
        "closeafter=no&ping=0",
        "types=*&ping=0",
        "types=*&closeafter=no",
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
fn each_account_a_caller_can_see_has_a_topic_of_its_own() {
    // What an application records each account's changes under.
    assert_eq!(JmapConfig::default().account_topic("A1"), "jmap.state/A1");
    let config = JmapConfig {
        state_topic: "mail.changes".to_string(),
        ..JmapConfig::default()
    };
    assert_eq!(config.account_topic("x-9_Z"), "mail.changes/x-9_Z");
    assert_ne!(topic("A1"), topic("A2"));
}

#[test]
fn a_change_to_an_account_the_caller_cannot_see_is_not_sent() {
    let mut f = Fixture::new();
    let [request, _] = f.open("types=*&closeafter=no&ping=0");
    let mixed = r#"{"@type":"StateChange","changed":{"A1":{"Email":"e1"},"B7":{"Email":"x"}}}"#;
    let (sent, _) = events(&f.publish(request, 7, mixed));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        json(&sent[0].2),
        json!({ "@type": "StateChange", "changed": { "A1": { "Email": "e1" } } })
    );
    let others = r#"{"@type":"StateChange","changed":{"B7":{"Email":"x"}}}"#;
    assert_eq!(events(&f.publish(request, 8, others)), (vec![], false));
}

#[test]
fn an_event_id_reads_back_whatever_the_account_ids_hold() {
    let mut config = JmapConfig::default();
    for id in ["a:b", "c,d"] {
        config.accounts.insert(id.to_string(), Account::default());
    }
    let mut f = Fixture::with(config.clone());
    let out = f.send("GET", "/jmap/eventsource/?types=*&closeafter=no&ping=0");
    assert!(out.is_empty());
    let subscribes = f.gateway.take();
    let keys: Vec<&[u8]> = subscribes.iter().map(|m| &m.key[..]).collect();
    let topics = [config.account_topic("a:b"), config.account_topic("c,d")];
    assert_eq!(keys, [topics[0].as_bytes(), topics[1].as_bytes()]);
    assert!(
        f.reply(
            subscribes[0].request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(3))
            }
        )
        .is_empty()
    );
    assert!(
        !f.reply(
            subscribes[1].request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(4))
            }
        )
        .is_empty()
    );
    let change = r#"{"@type":"StateChange","changed":{"a:b":{"Email":"e1"}}}"#;
    let (sent, _) = events(&f.publish(subscribes[0].request, 9, change));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(resumes(config, &sent[0].0), [Some(at(9)), Some(at(4))]);
}

#[test]
fn a_stream_that_falls_behind_ends_with_no_event_for_the_client_to_resume() {
    let mut f = Fixture::new();
    let [a1, a2] = f.open("types=*&closeafter=no&ping=0");
    let (sent, _) = events(&f.publish(a1, 7, CHANGE));
    assert_eq!(resumes(config(), &sent[0].0), [Some(at(7)), Some(at(1))]);
    // RFC 8620 section 7.3 has no event for this: the stream ends, and the
    // client reconnects with the id of the last event it had.
    let lagged = Reply::Lagged {
        topic: Bytes::new(),
        position: at(40),
    };
    assert_eq!(events(&f.reply(a2, lagged)), (vec![], true));
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(a1, topic("A1")).with_credential("t0ken")]
    );
    assert_eq!(f.handler.open_exchanges(), 0);
    assert_eq!(f.handler.open_requests(), 0);
}

#[test]
fn an_account_that_cannot_resume_where_the_client_was_starts_from_now() {
    // The log no longer holds what came after the position.
    let mut f = Fixture::new();
    let [a1, a2] = f.subscribe(
        "types=*&closeafter=no&ping=0",
        &[("last-event-id", &id_at(at(6), Some(at(2))))],
    );
    assert!(
        f.reply(
            a1.request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(6))
            }
        )
        .is_empty()
    );
    assert!(
        !f.reply(
            a2.request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(2))
            }
        )
        .is_empty()
    );
    let lagged = Reply::Lagged {
        topic: Bytes::new(),
        position: at(40),
    };
    assert_eq!(events(&f.reply(a1.request, lagged)), (vec![], false));
    let again = f.gateway.take();
    assert_eq!(again.len(), 1, "{again:?}");
    assert_eq!(again[0].kind, Kind::Subscribe);
    assert_eq!(&again[0].key[..], topic("A1").as_bytes());
    assert_eq!(&again[0].credential[..], b"t0ken");
    assert_eq!(again[0].after_position(), None);
    assert!(
        f.reply(
            again[0].request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(50))
            }
        )
        .is_empty()
    );
    let (sent, ended) = events(&f.publish(a2.request, 3, CHANGE));
    assert!(!ended);
    assert_eq!(resumes(config(), &sent[0].0), [Some(at(50)), Some(at(3))]);

    // A position the gateway cannot resume after, such as one on another
    // partition than the account's topic is now.
    let mut f = Fixture::new();
    let [a1, _] = f.subscribe(
        "types=*&closeafter=no&ping=0",
        &[("last-event-id", &id_at(on(9, 6), None))],
    );
    let refusal = Refusal::new(RefusalCode::BadMessage, "no such position");
    assert!(f.reply(a1.request, Reply::Refused(refusal)).is_empty());
    let again = f.gateway.take();
    assert_eq!(again.len(), 1, "{again:?}");
    assert_eq!(&again[0].key[..], topic("A1").as_bytes());
    assert_eq!(again[0].after_position(), None);
}

/// An answer to the session query that gives the caller these accounts.
fn accounts_answer(accounts: &[&str]) -> Reply {
    let accounts: serde_json::Map<String, Value> = accounts
        .iter()
        .map(|id| (id.to_string(), json!({ "name": id })))
        .collect();
    let body = json!({ "accounts": accounts, "username": "bob" }).to_string();
    Reply::Answer {
        position: at(1),
        body: Bytes::from(body),
    }
}

/// Opens the event source of a server that asks the application for each
/// caller's accounts, and returns the session query it asks first.
fn ask_for_accounts(f: &mut Fixture, query: &str) -> Message {
    let out = f.send("GET", &format!("/jmap/eventsource/?{query}"));
    assert!(out.is_empty(), "{out:?}");
    let asked = f.gateway.take();
    assert_eq!(asked.len(), 1, "{asked:?}");
    let ask = asked.into_iter().next().unwrap();
    assert_eq!(ask.kind, Kind::Query);
    assert_eq!(ask.name_str(), SESSION_QUERY);
    assert_eq!(&ask.credential[..], b"t0ken");
    ask
}

#[test]
fn a_caller_is_subscribed_to_the_accounts_the_application_gives_it_alone() {
    let mut f = Fixture::per_caller();
    let ask = ask_for_accounts(&mut f, "types=*&closeafter=no&ping=0");
    assert!(
        f.reply(ask.request, accounts_answer(&["B1", "B2"]))
            .is_empty()
    );
    let subscribes = f.gateway.take();
    let keys: Vec<&[u8]> = subscribes.iter().map(|m| &m.key[..]).collect();
    assert_eq!(keys, [topic("B1").as_bytes(), topic("B2").as_bytes()]);
    for subscribe in &subscribes {
        assert_eq!(subscribe.kind, Kind::Subscribe);
        assert_eq!(&subscribe.credential[..], b"t0ken");
    }
    assert!(
        f.reply(
            subscribes[0].request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1))
            }
        )
        .is_empty()
    );
    assert!(
        !f.reply(
            subscribes[1].request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1))
            }
        )
        .is_empty()
    );
    // The accounts of the settings are not the caller's.
    let mixed = r#"{"@type":"StateChange","changed":{"A1":{"Email":"x"},"B2":{"Email":"e2"}}}"#;
    let (sent, _) = events(&f.publish(subscribes[1].request, 5, mixed));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        resumes_per_caller(&sent[0].0, &["B1", "B2"]),
        [Some(at(1)), Some(at(5))]
    );
    assert_eq!(
        json(&sent[0].2),
        json!({ "@type": "StateChange", "changed": { "B2": { "Email": "e2" } } })
    );
}

#[test]
fn a_caller_with_no_accounts_gets_a_stream_of_pings_alone() {
    let mut f = Fixture::per_caller();
    let ask = ask_for_accounts(&mut f, "types=*&closeafter=no&ping=30");
    let out = f.reply(ask.request, accounts_answer(&[]));
    match out.as_slice() {
        [
            HttpOut::Head {
                stream: 1,
                response,
            },
        ] => assert_eq!(response.status, 200),
        _ => panic!("the head of an event stream, not {out:?}"),
    }
    assert!(f.gateway.messages.is_empty());
    assert_eq!(f.handler.open_requests(), 0);
    assert_eq!(f.handler.next_timeout(), Some(0));
    f.tick(SECOND);
    let (sent, _) = events(&f.tick(31 * SECOND));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, "ping");
}

#[test]
fn a_caller_the_application_does_not_describe_gets_no_stream() {
    let refusal = Reply::Refused(Refusal::new(RefusalCode::Unauthorized, "who are you"));
    let rejection = Reply::Rejected {
        body: Bytes::from_static(b"no"),
    };
    let wrong = Reply::Answer {
        position: at(1),
        body: Bytes::from_static(b"[]"),
    };
    for (reply, status) in [(refusal, 401), (rejection, 403), (wrong, 500)] {
        let mut f = Fixture::per_caller();
        let ask = ask_for_accounts(&mut f, "types=*&closeafter=no&ping=0");
        let out = f.reply(ask.request, reply);
        match out.as_slice() {
            [HttpOut::Response { response, .. }] => assert_eq!(response.status, status),
            _ => panic!("one response, not {out:?}"),
        }
        assert!(f.gateway.messages.is_empty());
        assert_eq!(f.handler.open_exchanges(), 0);
    }

    // A request it cannot read asks nothing.
    let mut f = Fixture::per_caller();
    let out = f.send("GET", "/jmap/eventsource/?types=*&closeafter=maybe&ping=0");
    match out.as_slice() {
        [HttpOut::Response { response, .. }] => assert_eq!(response.status, 400),
        _ => panic!("one response, not {out:?}"),
    }
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn a_caller_of_a_server_with_no_accounts_is_judged_before_it_is_sent_pings() {
    // With no account to subscribe to, no subscription has the caller
    // judged: the query for the Session does, as for the Session resource.
    let mut f = Fixture::with(JmapConfig::default());
    let out = f.send("GET", "/jmap/eventsource/?types=*&closeafter=no&ping=30");
    match out.as_slice() {
        [
            HttpOut::Head {
                stream: 1,
                response,
            },
        ] => assert_eq!(response.status, 200),
        _ => panic!("the head of an event stream, not {out:?}"),
    }
    assert!(f.gateway.messages.is_empty(), "{:?}", f.gateway.messages);
    let [judged] = f.gateway.judged.as_slice() else {
        panic!("the caller is judged once: {:?}", f.gateway.judged);
    };
    assert_eq!(judged.kind, Kind::Query);
    assert_eq!(judged.name_str(), SESSION_QUERY);
    assert_eq!(&judged.credential[..], b"t0ken");

    let mut f = Fixture::with(JmapConfig::default());
    let refusal = Refusal::new(RefusalCode::Unauthorized, "who are you");
    f.gateway.refuse.push_back(refusal);
    let out = f.send("GET", "/jmap/eventsource/?types=*&closeafter=no&ping=30");
    match out.as_slice() {
        [HttpOut::Response { response, .. }] => assert_eq!(response.status, 401),
        _ => panic!("one response, not {out:?}"),
    }
    assert!(f.gateway.messages.is_empty());
    assert_eq!(f.handler.open_exchanges(), 0);
}

#[test]
fn a_caller_whose_accounts_the_application_does_not_give_sees_those_of_the_settings() {
    // As the Session resource is served: an application that refuses the
    // query as unsupported describes no caller's accounts, and an answer
    // that leaves them out keeps those of the settings.
    let unsupported = Reply::Refused(Refusal::new(RefusalCode::Unsupported, "no such query"));
    let left_out = Reply::Answer {
        position: at(1),
        body: Bytes::from_static(br#"{"username":"bob"}"#),
    };
    for reply in [unsupported, left_out] {
        let mut f = Fixture::per_caller();
        let ask = ask_for_accounts(&mut f, "types=*&closeafter=no&ping=0");
        let out = f.reply(ask.request, reply);
        assert!(out.is_empty(), "{out:?}");
        let subscribes = f.gateway.take();
        let keys: Vec<&[u8]> = subscribes.iter().map(|m| &m.key[..]).collect();
        assert_eq!(keys, [topic("A1").as_bytes(), topic("A2").as_bytes()]);
        for subscribe in &subscribes {
            assert_eq!(subscribe.kind, Kind::Subscribe);
            assert_eq!(&subscribe.credential[..], b"t0ken");
        }
    }
}

/// The settings of a server with `n` accounts, each with a long id.
fn many(n: usize) -> JmapConfig {
    let mut config = JmapConfig::default();
    for i in 0..n {
        let id = format!("an-account-with-a-long-id-{i:04}");
        config.accounts.insert(id, Account::default());
    }
    config
}

/// Opens the event source of a server with `config` without waiting, and
/// returns its subscribes.
fn subscribes(f: &mut Fixture, id: Option<&str>) -> Vec<Message> {
    let fields: Vec<(&str, &str)> = id.map(|id| ("last-event-id", id)).into_iter().collect();
    let out = f.send_with(
        "GET",
        "/jmap/eventsource/?types=*&closeafter=no&ping=0",
        &fields,
    );
    assert!(out.is_empty(), "{out:?}");
    f.gateway.take()
}

/// Opens the event source of [`many`] accounts, answers each subscribe at
/// the position `written` gives it, and pushes a change to the first: the
/// id of that event, and the position of each account.
fn written_id(n: usize, written: impl Fn(usize) -> Position) -> (String, Vec<Position>) {
    let mut f = Fixture::with(many(n));
    let asked = subscribes(&mut f, None);
    assert_eq!(asked.len(), n);
    let mut at: Vec<Position> = (0..n).map(&written).collect();
    for (i, subscribe) in asked.iter().enumerate().skip(1) {
        let out = f.reply(
            subscribe.request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at[i]),
            },
        );
        assert!(out.is_empty());
    }
    let first = at[0];
    // A change to the first account, which is the one pushed to.
    let change =
        r#"{"@type":"StateChange","changed":{"an-account-with-a-long-id-0000":{"Email":"e"}}}"#;
    let push = Reply::Push {
        topic: Bytes::new(),
        place: zr_core::Place::whole(first),
        body: Bytes::from_static(change.as_bytes()),
    };
    let out = f.reply(asked[0].request, push);
    let [HttpOut::Head { response, .. }] = out.as_slice() else {
        panic!("{out:?}")
    };
    let ids = ids(std::str::from_utf8(&response.body).unwrap());
    assert_eq!(ids.len(), 1);
    at[0] = first;
    (ids[0].clone(), at)
}

/// Where a client that reconnects with `id` to a server of [`many`]
/// accounts resumes each account, given that each is on the partition
/// `written` names: after the position its subscribe names, or after the
/// floor of its partition, which it is subscribed again after once its
/// first answer names the partition.
fn resumed_from(id: &str, written: &[Position]) -> Vec<Position> {
    let mut f = Fixture::with(many(written.len()));
    let asked = subscribes(&mut f, Some(id));
    assert_eq!(asked.len(), written.len());
    let mut resumed = Vec::new();
    for (subscribe, written) in asked.iter().zip(written) {
        if let Some(after) = subscribe.after_position() {
            resumed.push(after);
            continue;
        }
        // Answered from now, then rewound.
        let now = Position {
            partition: written.partition,
            lsn: Lsn(written.lsn.0 + 100),
        };
        f.reply(
            subscribe.request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(now),
            },
        );
        let ended = f.gateway.take();
        assert_eq!(ended.len(), 1, "{ended:?}");
        assert_eq!(ended[0].kind, Kind::Unsubscribe);
        assert_eq!(ended[0].request, subscribe.request);
        f.reply(subscribe.request, Reply::Unsubscribed);
        let again = f.gateway.take();
        assert_eq!(again.len(), 1, "{again:?}");
        assert_eq!(again[0].kind, Kind::Subscribe);
        assert_eq!(again[0].key, subscribe.key);
        resumed.push(again[0].after_position().expect("a floor"));
    }
    resumed
}

#[test]
fn an_event_id_of_the_most_accounts_fits_and_never_skips_a_change() {
    use zr_http::MAX_EVENT_ID;
    // Positions as a server that has run for a while has them: sixty-four
    // partitions, two to the fortieth records in, close together.
    let close = |i: usize| on((i % 64) as u32, (1 << 40) + i as u64);
    let (id, written) = written_id(1024, close);
    assert!(id.len() <= MAX_EVENT_ID, "{} bytes", id.len());
    let resumed = resumed_from(&id, &written);
    assert_eq!(resumed, written, "close together, each is named exactly");

    // Far apart: some may resume earlier, at the floor of their partition,
    // and see again what they had; none later.
    let far = |i: usize| {
        on(
            (i % 64) as u32,
            (1 << 40) + (i as u64 * 2_654_435_761) % (1 << 32),
        )
    };
    let (id, written) = written_id(1024, far);
    assert!(id.len() <= MAX_EVENT_ID, "{} bytes", id.len());
    let resumed = resumed_from(&id, &written);
    for (resumed, written) in resumed.iter().zip(&written) {
        assert_eq!(resumed.partition, written.partition);
        assert!(resumed.lsn <= written.lsn, "{resumed:?} after {written:?}");
    }
}

#[test]
fn a_caller_who_sees_more_accounts_than_one_stream_follows_is_told_so() {
    let mut f = Fixture::with(many(1025));
    let out = f.send("GET", "/jmap/eventsource/?types=*&closeafter=no&ping=0");
    assert_eq!(out.len(), 1, "{out:?}");
    let HttpOut::Response { response, .. } = &out[0] else {
        panic!("{out:?}")
    };
    assert_eq!(response.status, 400);
    let problem = json(std::str::from_utf8(&response.body).unwrap());
    assert_eq!(problem["type"], "urn:ietf:params:jmap:error:limit");
    assert_eq!(problem["limit"], "maxEventSourceAccounts");
    assert!(f.gateway.take().is_empty(), "nothing is subscribed");
    assert_eq!(f.handler.open_exchanges(), 0);

    // As many as it follows are followed.
    let mut f = Fixture::with(many(1024));
    assert_eq!(subscribes(&mut f, None).len(), 1024);
}

#[test]
fn a_stream_ends_when_who_may_see_one_of_its_accounts_changes() {
    let mut f = Fixture::per_caller();
    let ask = ask_for_accounts(&mut f, "types=*&closeafter=no&ping=0");
    assert!(
        f.reply(ask.request, accounts_answer(&["B1", "B2"]))
            .is_empty()
    );
    let asked = f.gateway.take();
    let (b1, b2) = (asked[0].request, asked[1].request);
    assert!(
        f.reply(
            b1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(1))
            }
        )
        .is_empty()
    );
    assert!(
        !f.reply(
            b2,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(2))
            }
        )
        .is_empty()
    );
    let change = r#"{"@type":"StateChange","changed":{"B1":{"Email":"e5"}}}"#;
    let (sent, _) = events(&f.publish(b1, 5, change));
    assert_eq!(sent.len(), 1);

    // The application says that who may see B1 has changed: the stream
    // ends, with an event of no data whose id counts the signal as had, and
    // every subscription of it is ended.
    let out = f.publish(b1, 6, r#"{"@type":"AccessChanged"}"#);
    let (sent, ended) = events(&out);
    assert!(ended, "{out:?}");
    assert!(sent.is_empty(), "{sent:?}");
    let [HttpOut::Data { data, .. }, HttpOut::End { .. }] = out.as_slice() else {
        panic!("{out:?}")
    };
    let text = std::str::from_utf8(data).unwrap();
    let id = ids(text);
    assert_eq!(id.len(), 1, "{text}");
    assert!(!text.contains("data:"), "{text}");
    assert_eq!(
        resumes_per_caller(&id[0], &["B1", "B2"]),
        [Some(at(6)), Some(at(2))]
    );
    let ended = f.gateway.take();
    assert_eq!(ended.len(), 2, "{ended:?}");
    assert!(ended.iter().all(|m| m.kind == Kind::Unsubscribe));
    assert_eq!(f.handler.open_exchanges(), 0);
    // Nothing more of B1 goes anywhere.
    assert!(f.publish(b1, 7, change).is_empty());

    // The client reconnects with that id and is given what the caller sees
    // now, B2 alone: B2 starts from now and is rewound to where the stream
    // had got to on its partition, so it misses nothing.
    let out = f.send_with(
        "GET",
        "/jmap/eventsource/?types=*&closeafter=no&ping=0",
        &[("last-event-id", &id[0])],
    );
    assert!(out.is_empty());
    let ask = f.gateway.take().remove(0);
    assert!(f.reply(ask.request, accounts_answer(&["B2"])).is_empty());
    let asked = f.gateway.take();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(&asked[0].key[..], topic("B2").as_bytes());
    assert_eq!(asked[0].after_position(), None);
    let out = f.reply(
        asked[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(9)),
        },
    );
    assert!(matches!(out.as_slice(), [HttpOut::Head { .. }]), "{out:?}");
    let ended = f.gateway.take();
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0].kind, Kind::Unsubscribe);
    assert!(f.reply(asked[0].request, Reply::Unsubscribed).is_empty());
    let again = f.gateway.take();
    assert_eq!(again.len(), 1, "{again:?}");
    assert_eq!(&again[0].key[..], topic("B2").as_bytes());
    assert_eq!(again[0].after_position(), Some(at(2)));
    assert!(
        f.reply(
            again[0].request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(2))
            }
        )
        .is_empty()
    );
    let b2_change = r#"{"@type":"StateChange","changed":{"B2":{"Email":"e8"}}}"#;
    let (sent, ended) = events(&f.publish(again[0].request, 8, b2_change));
    assert!(!ended);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(json(&sent[0].2)["changed"]["B2"]["Email"], "e8");
}
