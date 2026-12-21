//! WebSockets through the handler: the opening handshake, the plain
//! binding's session, request ids, subscriptions, closing, and bad input.

mod support;

use std::sync::Arc;

use bytes::Bytes;
use support::*;
use zero_rs_web::ws::{self, Opcode, WsEvent};
use zero_rs_web::{Router, WebLimits, WebTally};
use zr_core::{IdemKey, Refusal, RefusalCode};
use zr_gateway::{Budget, ConnInfo, Kind, Message, Outbound, Reply, codec};
use zr_http::{
    HttpBinding, HttpHandler, HttpOut, HttpRequest, HttpResponse, State, Step, Version, WsAction,
    WsSession,
};

/// The response that accepted a tunnel, which must be all there is in `out`.
fn accepted(out: Vec<HttpOut>, stream: u64) -> HttpResponse {
    match <[HttpOut; 1]>::try_from(out) {
        Ok(
            [
                HttpOut::Tunnel {
                    stream: s,
                    response,
                },
            ],
        ) if s == stream => response,
        Ok(other) => panic!("expected a tunnel on stream {stream}, got {other:?}"),
        Err(other) => panic!("expected a tunnel on stream {stream}, got {other:?}"),
    }
}

/// Opens a WebSocket over HTTP/1.1 whose upgrade carried a bearer token.
fn open(f: &mut Fixture, stream: u64) {
    let request = with(upgrade(), &[("authorization", "Bearer t")]);
    assert_eq!(accepted(f.request(stream, request), stream).status, 101);
}

/// Opens a WebSocket over HTTP/2.
fn open_h2(f: &mut Fixture, stream: u64) {
    assert_eq!(
        accepted(f.request(stream, extended_connect()), stream).status,
        200
    );
}

/// A gateway message as the client puts it on the wire.
fn wire(message: &Message) -> Vec<u8> {
    let mut encoded = Vec::new();
    codec::encode_message(message, &mut encoded);
    client_binary(&encoded)
}

/// The client sends a gateway message.
fn say(f: &mut Fixture, stream: u64, message: &Message) -> Vec<HttpOut> {
    f.tunnel(stream, &wire(message))
}

/// The replies and pushes the server sent on a WebSocket that stays open.
fn heard(out: &[HttpOut], stream: u64) -> Vec<Outbound> {
    let (bytes, ended) = sent(out, stream);
    assert!(!ended, "the WebSocket was closed");
    server_events(&bytes)
        .into_iter()
        .map(|event| match event {
            WsEvent::Message { data, binary: true } => {
                codec::decode_outbound(&data).expect("a reply in the gateway's encoding")
            }
            other => panic!("expected a binary message, got {other:?}"),
        })
        .collect()
}

/// The Close the server sent last, after which it must have ended the tunnel.
fn closed_with(out: &[HttpOut], stream: u64) -> (Option<u16>, String) {
    let (bytes, ended) = sent(out, stream);
    assert!(ended, "the tunnel was not ended");
    match server_events(&bytes).pop() {
        Some(WsEvent::Close { code, reason }) => (code, reason),
        other => panic!("expected a Close frame, got {other:?}"),
    }
}

fn answer(body: &'static str) -> Reply {
    Reply::Answer {
        position: at(0, 1),
        body: Bytes::from_static(body.as_bytes()),
    }
}

fn push(body: &'static str) -> Reply {
    Reply::Push {
        topic: Bytes::from_static(b"room"),
        place: zr_core::Place::whole(at(0, 2)),
        body: Bytes::from_static(body.as_bytes()),
    }
}

/// A binding whose WebSocket session does what the client's text says.
struct Scripted;

impl HttpBinding for Scripted {
    fn matches(&self, _head: &HttpRequest) -> bool {
        true
    }

    fn start(&self, _request: HttpRequest, _conn: &ConnInfo) -> Step {
        Step::WebSocket {
            session: Box::new(Script { stubborn: false }),
        }
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        Step::Respond(HttpResponse::new(500))
    }
}

struct Script {
    /// Whether a refused request is asked again at once.
    stubborn: bool,
}

fn say_text(text: impl Into<String>) -> WsAction {
    WsAction::Send {
        data: Bytes::from(text.into()),
        binary: false,
    }
}

impl WsSession for Script {
    fn subprotocol(&self) -> Option<&str> {
        None
    }

    fn on_message(&mut self, data: Bytes, binary: bool, out: &mut Vec<WsAction>) {
        let text = String::from_utf8_lossy(&data).to_string();
        match text.as_str() {
            "bye" => out.push(WsAction::Close {
                code: 4000,
                reason: "bye".to_string(),
            }),
            "bad-code" => out.push(WsAction::Close {
                code: 1005,
                reason: "unsendable".to_string(),
            }),
            "long-reason" => out.push(WsAction::Close {
                code: 1000,
                reason: "r".repeat(300),
            }),
            "invalid" => {
                out.push(WsAction::Send {
                    data: Bytes::from_static(&[0xff, 0xfe]),
                    binary: false,
                });
            }
            "stubborn" => {
                self.stubborn = true;
                out.push(WsAction::Submit(Message::query(1, "q", "k", "")));
            }
            "order" => {
                out.push(say_text("before"));
                out.push(WsAction::Submit(Message::query(1, "q", "k", "")));
                out.push(say_text("after"));
            }
            "close-then-more" => {
                out.push(WsAction::Close {
                    code: 1000,
                    reason: String::new(),
                });
                out.push(say_text("never sent"));
                out.push(WsAction::Submit(Message::query(1, "q", "k", "")));
            }
            other => out.push(WsAction::Send {
                data: Bytes::from(format!("echo {other}")),
                binary,
            }),
        }
    }

    fn on_outbound(&mut self, outbound: Outbound, out: &mut Vec<WsAction>) {
        match outbound.reply {
            Reply::Refused(_) if self.stubborn => {
                out.push(WsAction::Submit(Message::query(
                    outbound.request,
                    "q",
                    "k",
                    "",
                )));
            }
            Reply::Refused(refusal) => out.push(say_text(format!("refused {:?}", refusal.code))),
            _ => out.push(say_text(format!("reply to {}", outbound.request))),
        }
    }
}

fn scripted() -> Fixture {
    let mut f = Fixture::with(
        Router::new().mount(Arc::new(Scripted)),
        WebLimits::default(),
    );
    assert_eq!(accepted(f.request(1, upgrade()), 1).status, 101);
    f
}

/// The text messages the server sent, and the Close that ended them if any.
fn texts(out: &[HttpOut], stream: u64) -> (Vec<String>, Option<(Option<u16>, String)>) {
    let (bytes, ended) = sent(out, stream);
    let mut texts = Vec::new();
    let mut close = None;
    for event in server_events(&bytes) {
        match event {
            WsEvent::Message {
                data,
                binary: false,
            } => {
                texts.push(String::from_utf8(data.to_vec()).expect("text"));
            }
            WsEvent::Close { code, reason } => close = Some((code, reason)),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(
        ended,
        close.is_some(),
        "a Close and the end of the tunnel go together"
    );
    (texts, close)
}

#[test]
fn the_opening_handshake_over_http11() {
    let mut f = Fixture::plain();
    let response = accepted(f.request(1, upgrade()), 1);
    assert_eq!(response.status, 101);
    assert_eq!(field(&response, "upgrade"), Some("websocket"));
    assert_eq!(field(&response, "connection"), Some("Upgrade"));
    assert_eq!(field(&response, "sec-websocket-accept"), Some(ACCEPT));
    assert_eq!(field(&response, "sec-websocket-protocol"), Some("zr.v1"));
    assert_eq!(response.headers.len(), 4);
    assert!(response.body.is_empty());
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 0)
    );
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn the_opening_handshake_over_http2_and_http3() {
    for version in [Version::H2, Version::H3] {
        let mut f = Fixture::plain();
        let mut request = extended_connect();
        request.version = version;
        let response = accepted(f.request(4, request), 4);
        assert_eq!(response.status, 200);
        assert_eq!(field(&response, "sec-websocket-protocol"), Some("zr.v1"));
        assert_eq!(response.headers.len(), 1);
        assert_eq!(
            (f.handler.open_exchanges(), f.handler.open_requests()),
            (1, 0)
        );

        // The WebSocket works as it does over HTTP/1.1.
        assert!(say(&mut f, 4, &Message::query(1, "q", "k", "")).is_empty());
        assert_eq!(
            heard(&f.reply(1, answer("yes")), 4),
            vec![Outbound {
                request: 1,
                reply: answer("yes"),
                promised: None,
            }]
        );
    }
}

#[test]
fn handshakes_that_are_turned_down() {
    let mut f = Fixture::plain();

    let mut old = upgrade();
    old.headers.set("sec-websocket-version", "8");
    let response = only_response(f.request(1, old), 1);
    assert_eq!(response.status, 426);
    assert_eq!(field(&response, "sec-websocket-version"), Some("13"));
    assert_eq!(field(&response, "upgrade"), Some("websocket"));
    assert_eq!(field(&response, "connection"), Some("Upgrade"));

    let mut unversioned = upgrade();
    unversioned.headers.remove("sec-websocket-version");
    assert_eq!(only_response(f.request(1, unversioned), 1).status, 426);

    let mut keyless = upgrade();
    keyless.headers.remove("sec-websocket-key");
    let response = only_response(f.request(1, keyless), 1);
    assert_eq!(response.status, 400);
    assert!(text(&response).starts_with("{\"error\":\"badmessage\""));

    let mut bad_key = upgrade();
    bad_key.headers.set("sec-websocket-key", "too short");
    assert_eq!(only_response(f.request(1, bad_key), 1).status, 400);

    // A request that never asked for a WebSocket.
    let response = only_response(f.request(1, get("/ws")), 1);
    assert_eq!(response.status, 426);
    assert_eq!(field(&response, "upgrade"), Some("websocket"));
    let response = only_response(f.request(1, HttpRequest::new(Version::H2, "GET", "/ws")), 1);
    assert_eq!(response.status, 405);
    assert_eq!(field(&response, "allow"), Some("CONNECT"));

    // One that came as early data, which could be replayed.
    let mut early = upgrade();
    early.early = true;
    let response = only_response(f.request(1, early), 1);
    assert_eq!(response.status, 425);
    assert!(text(&response).starts_with("{\"error\":\"tooearly\""));

    // Over HTTP/2 another version is turned down without upgrade fields.
    let mut old = extended_connect();
    old.headers.set("sec-websocket-version", "8");
    let response = only_response(f.request(1, old), 1);
    assert_eq!(response.status, 400);
    assert_eq!(field(&response, "sec-websocket-version"), Some("13"));
    assert_eq!(field(&response, "upgrade"), None);

    assert!(f.is_idle());
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn an_extended_connect_for_another_protocol_is_not_implemented() {
    // RFC 9220 section 3: a protocol the server does not know is answered
    // 501, whatever path it names and whichever version carries it.
    let mut f = Fixture::plain();
    for version in [Version::H2, Version::H3] {
        for path in ["/ws", "/c/open", "/nowhere"] {
            for protocol in ["webtransport", "connect-udp", "websockets"] {
                let mut request = extended_connect();
                request.version = version;
                request.path = Bytes::from_static(path.as_bytes());
                request.protocol = Bytes::from_static(protocol.as_bytes());
                let response = only_response(f.request(1, request), 1);
                assert_eq!(response.status, 501, "{protocol} at {path}");
                assert!(text(&response).starts_with("{\"error\":\"unsupported\""));
                assert_eq!(field(&response, "allow"), None);
            }
        }
    }
    // So is a CONNECT that names no protocol: a request for a tunnel to
    // another host, which has no path.
    for (version, path) in [(Version::H2, ""), (Version::H3, ""), (Version::H2, "/ws")] {
        let mut request = HttpRequest::new(version, "CONNECT", path);
        request.authority = Bytes::from_static(b"example.com:443");
        let response = only_response(f.request(1, request), 1);
        assert_eq!(response.status, 501);
        assert!(text(&response).starts_with("{\"error\":\"unsupported\""));
    }
    // The name is matched whatever its case.
    let mut shouted = extended_connect();
    shouted.protocol = Bytes::from_static(b"WebSocket");
    assert_eq!(accepted(f.request(1, shouted), 1).status, 200);
    f.closed(1);

    assert!(f.is_idle());
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn the_subprotocol_is_confirmed_only_if_the_client_offered_it() {
    let offer = |offers: &[&'static str]| {
        let mut f = Fixture::plain();
        let mut request = upgrade();
        request.headers.remove("sec-websocket-protocol");
        for value in offers {
            request.headers.push("sec-websocket-protocol", *value);
        }
        let response = accepted(f.request(1, request), 1);
        field(&response, "sec-websocket-protocol").map(str::to_string)
    };
    assert_eq!(offer(&[]), None);
    assert_eq!(offer(&["chat"]), None);
    assert_eq!(offer(&["chat, zr.v1"]), Some("zr.v1".to_string()));
    assert_eq!(offer(&["chat", "zr.v1"]), Some("zr.v1".to_string()));
    assert_eq!(offer(&["zr.v10"]), None);

    // A session without a subprotocol confirms none, whatever is offered.
    let mut f = Fixture::with(
        Router::new().mount(Arc::new(Scripted)),
        WebLimits::default(),
    );
    let response = accepted(f.request(1, upgrade()), 1);
    assert_eq!(field(&response, "sec-websocket-protocol"), None);
}

#[test]
fn a_command_and_its_reply_cross_the_websocket() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    let command = Message::command(7, "open", "acct-1", "payload").with_idem(IdemKey(3));
    assert!(say(&mut f, 1, &command).is_empty());
    // The gateway sees a connection-wide id, and the credential of the
    // upgrade request because the message brought none.
    let mut expected = command.clone().with_credential("t");
    expected.request = 1;
    assert_eq!(f.gateway.take(), vec![expected]);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );

    let reply = Reply::Accepted {
        position: at(2, 9),
        body: Bytes::from_static(b"done"),
    };
    let out = f.reply(1, reply.clone());
    assert_eq!(heard(&out, 1), vec![Outbound::new(7, reply)]);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 0)
    );

    // A message that brings its own credential keeps it.
    let own = Message::query(8, "q", "k", "").with_credential("mine");
    assert!(say(&mut f, 1, &own).is_empty());
    assert_eq!(&f.gateway.take()[0].credential[..], b"mine");
}

#[test]
fn every_kind_of_reply_is_passed_on() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    let blob = zr_core::BlobRef {
        hash: [7; 32],
        len: 3,
    };
    let replies = [
        Reply::Accepted {
            position: at(1, 2),
            body: Bytes::from_static(b"a"),
        },
        Reply::Rejected {
            body: Bytes::from_static(b"no"),
        },
        Reply::Answer {
            position: at(1, 3),
            body: Bytes::from_static(b"b"),
        },
        Reply::Signalled,
        Reply::BlobStored { blob },
        Reply::Blob {
            blob,
            body: Bytes::from_static(b"abc"),
        },
        Reply::Refused(Refusal::new(RefusalCode::Forbidden, "not yours")),
    ];
    for (local, reply) in (100u64..).zip(replies) {
        assert!(say(&mut f, 1, &Message::command(local, "c", "k", "")).is_empty());
        let request = f.gateway.take()[0].request;
        let out = f.reply(request, reply.clone());
        assert_eq!(
            heard(&out, 1),
            vec![Outbound {
                request: local,
                reply,
                promised: None,
            }]
        );
        assert_eq!(f.handler.open_requests(), 0);
    }
}

#[test]
fn sessions_number_their_own_requests() {
    let mut f = Fixture::plain();
    open_h2(&mut f, 1);
    open_h2(&mut f, 3);
    // Both WebSockets call their first request 1.
    assert!(say(&mut f, 1, &Message::query(1, "a", "k", "")).is_empty());
    assert!(say(&mut f, 3, &Message::query(1, "b", "k", "")).is_empty());
    assert!(f.request(5, post("/c/x", b"")).is_empty());
    assert!(say(&mut f, 1, &Message::query(2, "c", "k", "")).is_empty());
    let asked: Vec<(u64, String)> = f
        .gateway
        .take()
        .iter()
        .map(|m| (m.request, m.name_str().to_string()))
        .collect();
    assert_eq!(
        asked,
        vec![
            (1, "a".to_string()),
            (2, "b".to_string()),
            (3, "x".to_string()),
            (4, "c".to_string())
        ]
    );
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (3, 4)
    );

    // Each reply goes back to its own WebSocket under that WebSocket's id.
    assert_eq!(
        heard(&f.reply(2, answer("b")), 3),
        vec![Outbound {
            request: 1,
            reply: answer("b"),
            promised: None,
        }]
    );
    assert_eq!(
        heard(&f.reply(4, answer("c")), 1),
        vec![Outbound {
            request: 2,
            reply: answer("c"),
            promised: None,
        }]
    );
    assert_eq!(
        heard(&f.reply(1, answer("a")), 1),
        vec![Outbound {
            request: 1,
            reply: answer("a"),
            promised: None,
        }]
    );
    assert_eq!(only_response(f.reply(3, Reply::Signalled), 5).status, 202);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (2, 0)
    );

    // An id whose request is over can be used again.
    assert!(say(&mut f, 3, &Message::query(1, "d", "k", "")).is_empty());
    assert_eq!(f.gateway.take()[0].request, 5);
    assert_eq!(
        heard(&f.reply(5, answer("d")), 3),
        vec![Outbound {
            request: 1,
            reply: answer("d"),
            promised: None,
        }]
    );
    // A reply that comes twice is dropped.
    assert!(f.reply(5, answer("d")).is_empty());
    assert!(f.reply(2, answer("b")).is_empty());
}

#[test]
fn a_refusal_known_at_once_reaches_the_session_at_once() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    f.gateway.refuse.push_back(Refusal::overloaded(250));
    let out = say(&mut f, 1, &Message::command(9, "c", "k", ""));
    assert_eq!(
        heard(&out, 1),
        vec![Outbound {
            request: 9,
            reply: Reply::Refused(Refusal::overloaded(250)),
            promised: None,
        }]
    );
    assert!(f.gateway.messages.is_empty());
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 0)
    );

    // Nothing was left open under that id.
    assert!(say(&mut f, 1, &Message::command(9, "c", "k", "")).is_empty());
    assert_eq!(f.gateway.take().len(), 1);
}

#[test]
fn a_subscription_over_the_websocket() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    assert!(say(&mut f, 1, &Message::subscribe(5, "room")).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(1, "room").with_credential("t")]
    );

    let subscribed = Reply::Subscribed {
        mark: zr_core::Mark::whole(at(0, 1)),
    };
    assert_eq!(
        heard(&f.reply(1, subscribed.clone()), 1),
        vec![Outbound {
            request: 5,
            reply: subscribed,
            promised: None,
        }]
    );
    for body in ["one", "two"] {
        assert_eq!(
            heard(&f.reply(1, push(body)), 1),
            vec![Outbound {
                request: 5,
                reply: Reply::Push {
                    topic: Bytes::from_static(b"room"),
                    place: zr_core::Place::untold(at(0, 2)),
                    body: Bytes::from_static(body.as_bytes()),
                },
                promised: None,
            }]
        );
    }
    assert_eq!(f.handler.open_requests(), 1);

    // The unsubscribe names the subscribe, so it travels under its id.
    assert!(say(&mut f, 1, &Message::unsubscribe(5, "room")).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "room").with_credential("t")]
    );
    assert_eq!(f.handler.open_requests(), 1);
    assert_eq!(
        heard(&f.reply(1, Reply::Unsubscribed), 1),
        vec![Outbound {
            request: 5,
            reply: Reply::Unsubscribed,
            promised: None,
        }]
    );
    assert_eq!(f.handler.open_requests(), 0);

    // It is over: closing has nothing left to end.
    let out = f.tunnel(1, &client_close(Some(1000), ""));
    assert_eq!(closed_with(&out, 1), (Some(1000), String::new()));
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}

#[test]
fn an_unsubscribe_goes_to_the_key_that_was_subscribed() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    assert!(say(&mut f, 1, &Message::subscribe(5, "room")).is_empty());
    f.gateway.take();
    assert!(say(&mut f, 1, &Message::unsubscribe(5, "another key")).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "room").with_credential("t")]
    );
}

#[test]
fn a_subscription_the_gateway_drops_is_forgotten() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    assert!(say(&mut f, 1, &Message::subscribe(5, "room")).is_empty());
    f.gateway.take();
    let lagged = Reply::Lagged {
        topic: Bytes::from_static(b"room"),
        position: at(0, 9),
    };
    assert_eq!(
        heard(&f.reply(1, lagged.clone()), 1),
        vec![Outbound {
            request: 5,
            reply: lagged,
            promised: None,
        }]
    );
    assert_eq!(f.handler.open_requests(), 0);
    f.closed(1);
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}

#[test]
fn closing_ends_every_subscription_that_is_still_open() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    assert!(say(&mut f, 1, &Message::subscribe(1, "a")).is_empty());
    assert!(
        say(
            &mut f,
            1,
            &Message::subscribe(2, "b").with_credential("own")
        )
        .is_empty()
    );
    assert!(say(&mut f, 1, &Message::command(3, "c", "k", "")).is_empty());
    assert!(say(&mut f, 1, &Message::subscribe(4, "d")).is_empty());
    // One is already being ended by the client itself.
    assert!(say(&mut f, 1, &Message::unsubscribe(4, "d")).is_empty());
    assert_eq!(f.gateway.take().len(), 5);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 4)
    );

    let out = f.tunnel(1, &client_close(Some(1001), "going away"));
    // The Close is echoed with the client's code, and the tunnel ended.
    assert_eq!(closed_with(&out, 1), (Some(1001), String::new()));
    assert_eq!(
        f.gateway.take(),
        vec![
            Message::unsubscribe(1, "a").with_credential("t"),
            Message::unsubscribe(2, "b").with_credential("own"),
        ]
    );
    assert!(f.is_idle());

    // Replies that are still on their way, and bytes the client still sends,
    // have nowhere to go.
    assert!(f.reply(3, answer("late")).is_empty());
    assert!(f.reply(1, push("late")).is_empty());
    assert!(f.reply(4, Reply::Unsubscribed).is_empty());
    assert!(
        f.tunnel(1, &wire(&Message::query(9, "q", "k", "")))
            .is_empty()
    );
    f.closed(1);
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn a_subscription_whose_unsubscribe_is_refused_is_let_go_of() {
    let mut f = Fixture::plain();
    open_h2(&mut f, 1);
    assert!(say(&mut f, 1, &Message::subscribe(1, "a")).is_empty());
    assert!(say(&mut f, 1, &Message::subscribe(2, "b")).is_empty());
    f.gateway.take();
    // The partition's queue is full when the stream goes.
    f.gateway.refuse.push_back(Refusal::overloaded(1));
    f.closed(1);
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(2, "b")]);
    assert_eq!(f.gateway.dropped, vec![1]);
    assert!(f.is_idle());
}

#[test]
fn a_client_that_vanishes_ends_its_subscriptions() {
    let mut f = Fixture::plain();
    open_h2(&mut f, 1);
    open_h2(&mut f, 3);
    assert!(say(&mut f, 1, &Message::subscribe(1, "a")).is_empty());
    assert!(say(&mut f, 3, &Message::subscribe(1, "b")).is_empty());
    assert!(say(&mut f, 1, &Message::subscribe(2, "c")).is_empty());
    f.gateway.take();

    f.closed(1);
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "a"), Message::unsubscribe(3, "c")]
    );
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );
    // The other WebSocket is untouched.
    assert_eq!(
        heard(&f.reply(2, push("b")), 3),
        vec![Outbound {
            request: 1,
            reply: Reply::Push {
                topic: Bytes::from_static(b"room"),
                place: zr_core::Place::untold(at(0, 2)),
                body: Bytes::from_static(b"b"),
            },
            promised: None,
        }]
    );
    assert!(f.reply(1, push("a")).is_empty());

    f.closed(3);
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(2, "b")]);
    assert!(f.is_idle());
}

#[test]
fn a_tally_counts_websockets_and_what_the_gateway_takes_from_them() {
    let tally = Arc::new(WebTally::new());
    let mut f = Fixture::plain();
    f.handler = f.handler.with_tally(tally.clone());
    let counts = |t: &WebTally| (t.opened(), t.closed(), t.open(), t.requests());

    open_h2(&mut f, 1);
    open_h2(&mut f, 3);
    open_h2(&mut f, 5);
    assert_eq!(counts(&tally), (3, 0, 3, 0));

    assert!(say(&mut f, 1, &Message::subscribe(1, "a")).is_empty());
    assert!(say(&mut f, 1, &Message::command(2, "c", "k", "")).is_empty());
    assert!(say(&mut f, 3, &Message::subscribe(1, "b")).is_empty());
    // What the gateway refuses is not counted.
    f.gateway.refuse.push_back(Refusal::overloaded(250));
    let refused = say(&mut f, 3, &Message::command(2, "c", "k", ""));
    assert_eq!(heard(&refused, 3).len(), 1);
    assert_eq!(f.gateway.take().len(), 3);
    assert_eq!(counts(&tally), (3, 0, 3, 3));

    // The unsubscribe sent for a WebSocket that ends is counted as its own.
    let out = f.tunnel(1, &client_close(Some(1000), ""));
    assert_eq!(closed_with(&out, 1), (Some(1000), String::new()));
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    assert_eq!(counts(&tally), (3, 1, 2, 4));

    // A WebSocket whose stream goes has ended too. Its unsubscribe is
    // refused, so it is let go of, and not counted.
    f.gateway.refuse.push_back(Refusal::overloaded(1));
    f.closed(3);
    assert!(f.gateway.take().is_empty());
    assert_eq!(f.gateway.dropped, vec![3]);
    assert_eq!(counts(&tally), (3, 2, 1, 4));

    // The last one goes with the handler, when its connection does.
    drop(f);
    assert_eq!(counts(&tally), (3, 3, 0, 4));
}

#[test]
fn a_panicking_ws_session_still_increments_closed_tally() {
    use zr_http::{HttpBinding, HttpRequest, Step, WsAction, WsSession};

    struct PanicSession;
    impl WsSession for PanicSession {
        fn subprotocol(&self) -> Option<&str> {
            None
        }
        fn on_message(&mut self, _data: Bytes, _binary: bool, _out: &mut Vec<WsAction>) {
            panic!("session boom");
        }
        fn on_outbound(&mut self, _outbound: zr_gateway::Outbound, _out: &mut Vec<WsAction>) {}
    }

    struct PanicBinding;
    impl HttpBinding for PanicBinding {
        fn matches(&self, _head: &HttpRequest) -> bool {
            true
        }
        fn start(&self, _request: HttpRequest, _conn: &ConnInfo) -> Step {
            Step::WebSocket {
                session: Box::new(PanicSession),
            }
        }
        fn resume(&self, _state: zr_http::State, _reply: Reply) -> Step {
            unreachable!()
        }
    }

    let tally = Arc::new(WebTally::new());
    let mut f = Fixture::with(
        Router::new().mount(Arc::new(PanicBinding)),
        WebLimits::default(),
    );
    f.handler = f.handler.with_tally(tally.clone());
    open_h2(&mut f, 1);
    assert_eq!((tally.opened(), tally.closed(), tally.open()), (1, 0, 1));

    let msg = client_binary(b"trigger");
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        f.tunnel(1, &msg);
    }));
    assert!(panicked.is_err());
    assert_eq!((tally.opened(), tally.closed(), tally.open()), (1, 1, 0));
}

#[test]
fn a_text_message_closes_the_websocket_with_1003() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    assert!(say(&mut f, 1, &Message::subscribe(1, "a")).is_empty());
    f.gateway.take();
    let out = f.tunnel(1, &client_text("{\"kind\":\"command\"}"));
    assert_eq!(
        closed_with(&out, 1),
        (Some(1003), "messages must be binary".to_string())
    );
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "a").with_credential("t")]
    );
    assert!(f.is_idle());
}

#[test]
fn a_message_that_cannot_be_decoded_closes_the_websocket_with_1007() {
    for garbage in [
        &b""[..],
        b"\x00",
        b"\x09\x00\x01",
        b"\x01\x00",
        b"\xff\xff\xff\xff\xff",
    ] {
        let mut f = Fixture::plain();
        open(&mut f, 1);
        let out = f.tunnel(1, &client_binary(garbage));
        let (code, reason) = closed_with(&out, 1);
        assert_eq!(code, Some(1007), "{garbage:?}");
        assert!(reason.starts_with("not a gateway message"), "{reason}");
        assert!(f.gateway.messages.is_empty());
        assert!(f.is_idle());
    }
    // What follows a message that closed the WebSocket is not looked at.
    let mut f = Fixture::plain();
    open(&mut f, 1);
    let mut bytes = client_binary(b"\x00");
    bytes.extend_from_slice(&wire(&Message::query(1, "q", "k", "")));
    assert_eq!(closed_with(&f.tunnel(1, &bytes), 1).0, Some(1007));
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn pings_are_answered_and_fragments_joined_however_the_bytes_arrive() {
    let command = Message::command(7, "open", "acct-1", "a payload of some length");
    let mut encoded = Vec::new();
    codec::encode_message(&command, &mut encoded);
    let mut bytes = Vec::new();
    ws::encode_frame(&mut bytes, false, Opcode::Binary, &encoded[..3], Some(MASK));
    ws::encode_ping(&mut bytes, b"are you there", Some(MASK));
    ws::encode_frame(
        &mut bytes,
        false,
        Opcode::Continuation,
        &encoded[3..10],
        Some(MASK),
    );
    ws::encode_frame(
        &mut bytes,
        true,
        Opcode::Continuation,
        &encoded[10..],
        Some(MASK),
    );
    ws::encode_pong(&mut bytes, b"unasked", Some(MASK));

    let check = |pieces: Vec<&[u8]>| {
        let mut f = Fixture::plain();
        open(&mut f, 1);
        let mut out = Vec::new();
        for piece in pieces {
            out.extend(f.tunnel(1, piece));
        }
        let (sent, ended) = sent(&out, 1);
        assert!(!ended);
        assert_eq!(
            server_events(&sent),
            vec![WsEvent::Pong(Bytes::from_static(b"are you there"))]
        );
        let mut expected = command.clone().with_credential("t");
        expected.request = 1;
        assert_eq!(f.gateway.take(), vec![expected]);
    };
    check(vec![&bytes[..]]);
    for cut in 1..bytes.len() {
        check(vec![&bytes[..cut], &bytes[cut..]]);
    }
    check(bytes.chunks(1).collect());
    check(bytes.chunks(7).collect());
}

#[test]
fn a_message_that_arrives_in_parts_is_charged_until_it_is_whole() {
    let mut f = Fixture::plain();
    f.gateway.budget = Budget::new(1000);
    open(&mut f, 1);
    let mut first = Vec::new();
    ws::encode_frame(&mut first, false, Opcode::Binary, &[7; 600], Some(MASK));
    assert!(f.tunnel(1, &first).is_empty());
    // The part the server holds until the rest comes is charged.
    assert_eq!(f.gateway.budget.used(), 600);

    // With a second part the message would not fit: the WebSocket is
    // closed, as one whose client should try again later, and what it
    // held is let go.
    let mut second = Vec::new();
    ws::encode_frame(
        &mut second,
        false,
        Opcode::Continuation,
        &[7; 600],
        Some(MASK),
    );
    let out = f.tunnel(1, &second);
    assert_eq!(closed_with(&out, 1).0, Some(ws::close::TRY_AGAIN_LATER));
    assert_eq!(f.gateway.budget.used(), 0);
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn a_whole_message_holds_nothing_once_it_is_handed_on() {
    let mut f = Fixture::plain();
    f.gateway.budget = Budget::new(1000);
    open(&mut f, 1);
    let command = Message::command(7, "open", "acct-1", "a payload");
    let wire = wire(&command);
    let (head, tail) = wire.split_at(wire.len() / 2);
    assert!(f.tunnel(1, head).is_empty());
    assert!(f.gateway.budget.used() > 0);
    assert!(f.tunnel(1, tail).is_empty());
    assert_eq!(f.gateway.budget.used(), 0);
    assert_eq!(f.gateway.take().len(), 1);
    // The charge goes when the WebSocket does.
    assert!(f.tunnel(1, head).is_empty());
    assert!(f.gateway.budget.used() > 0);
    f.closed(1);
    assert_eq!(f.gateway.budget.used(), 0);
}

#[test]
fn several_messages_in_one_read_are_all_handled() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    let mut bytes = Vec::new();
    for local in 1..=5 {
        bytes.extend_from_slice(&wire(&Message::query(local, "q", "k", "")));
    }
    // The gateway turns down the second and the fourth on the spot. The
    // recording gateway refuses whatever comes next, so the read is split
    // where each refusal has to fall.
    let one = bytes.len() / 5;
    assert!(f.tunnel(1, &bytes[..one]).is_empty());
    f.gateway.refuse.push_back(Refusal::overloaded(5));
    let out = f.tunnel(1, &bytes[one..3 * one]);
    assert_eq!(
        heard(&out, 1),
        vec![Outbound {
            request: 2,
            reply: Reply::Refused(Refusal::overloaded(5)),
            promised: None,
        }]
    );
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Stopped, "not now"));
    let out = f.tunnel(1, &bytes[3 * one..]);
    assert_eq!(
        heard(&out, 1),
        vec![Outbound {
            request: 4,
            reply: Reply::Refused(Refusal::new(RefusalCode::Stopped, "not now")),
            promised: None,
        }]
    );
    // The others went through, each under an id of the connection's own.
    let asked: Vec<u64> = f.gateway.take().iter().map(|m| m.request).collect();
    assert_eq!(asked.len(), 3);
    assert!(asked.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(f.handler.open_requests(), 3);

    // Five in a single read, none refused.
    let mut f = Fixture::plain();
    open(&mut f, 1);
    assert!(f.tunnel(1, &bytes).is_empty());
    let asked: Vec<u64> = f.gateway.take().iter().map(|m| m.request).collect();
    assert_eq!(asked, vec![1, 2, 3, 4, 5]);
    assert_eq!(f.handler.open_requests(), 5);
}

#[test]
fn a_frame_that_breaks_the_protocol_closes_the_websocket() {
    let unmasked = {
        let mut bytes = Vec::new();
        ws::encode_message(&mut bytes, b"x", true, None);
        bytes
    };
    let reserved = {
        let mut bytes = client_binary(b"x");
        bytes[0] |= 0x40;
        bytes
    };
    let unknown = {
        let mut bytes = client_binary(b"x");
        bytes[0] = 0x83;
        bytes
    };
    let stray = {
        let mut bytes = Vec::new();
        ws::encode_frame(&mut bytes, true, Opcode::Continuation, b"x", Some(MASK));
        bytes
    };
    let long_ping = {
        let mut bytes = Vec::new();
        ws::encode_frame(&mut bytes, true, Opcode::Ping, &[0; 126], Some(MASK));
        bytes
    };
    for bytes in [unmasked, reserved, unknown, stray, long_ping] {
        let mut f = Fixture::plain();
        open(&mut f, 1);
        assert!(say(&mut f, 1, &Message::subscribe(1, "a")).is_empty());
        f.gateway.take();
        let out = f.tunnel(1, &bytes);
        assert_eq!(closed_with(&out, 1).0, Some(1002), "{bytes:02x?}");
        assert_eq!(
            f.gateway.take(),
            vec![Message::unsubscribe(1, "a").with_credential("t")]
        );
        assert!(f.is_idle());
    }

    // Text that is not UTF-8.
    let mut f = Fixture::plain();
    open(&mut f, 1);
    let mut bytes = Vec::new();
    ws::encode_frame(&mut bytes, true, Opcode::Text, &[0xff], Some(MASK));
    assert_eq!(closed_with(&f.tunnel(1, &bytes), 1).0, Some(1007));
}

#[test]
fn a_message_over_the_limit_closes_the_websocket_with_1009() {
    let limits = WebLimits {
        max_ws_message: 64,
        ..WebLimits::default()
    };
    let mut f = Fixture::plain_with(limits);
    open(&mut f, 1);
    assert!(say(&mut f, 1, &Message::command(1, "c", "k", vec![0u8; 20])).is_empty());
    assert_eq!(f.gateway.take().len(), 1);
    let out = say(&mut f, 1, &Message::command(2, "c", "k", vec![0u8; 80]));
    assert_eq!(closed_with(&out, 1).0, Some(1009));
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());

    // The limit is on the whole message, not on a frame.
    let mut f = Fixture::plain_with(WebLimits {
        max_ws_message: 64,
        ..WebLimits::default()
    });
    open(&mut f, 1);
    let mut bytes = Vec::new();
    ws::encode_frame(&mut bytes, false, Opcode::Binary, &[0; 40], Some(MASK));
    assert!(f.tunnel(1, &bytes).is_empty());
    bytes.clear();
    ws::encode_frame(
        &mut bytes,
        false,
        Opcode::Continuation,
        &[0; 40],
        Some(MASK),
    );
    assert_eq!(closed_with(&f.tunnel(1, &bytes), 1).0, Some(1009));
}

#[test]
fn an_unsubscribe_must_name_an_open_subscription() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    let not_found = |request| Outbound {
        request,
        reply: Reply::Refused(Refusal::new(
            RefusalCode::NotFound,
            "no subscription is open with this request id",
        )),
        promised: None,
    };
    // Nothing is open under the id.
    assert_eq!(
        heard(&say(&mut f, 1, &Message::unsubscribe(9, "room")), 1),
        vec![not_found(9)]
    );
    // What is open under the id is not a subscription.
    assert!(say(&mut f, 1, &Message::command(3, "c", "k", "")).is_empty());
    assert_eq!(
        heard(&say(&mut f, 1, &Message::unsubscribe(3, "k")), 1),
        vec![not_found(3)]
    );
    assert_eq!(f.gateway.take().len(), 1);
    assert_eq!(f.handler.open_requests(), 1);

    // An unsubscribe the gateway refuses at once leaves the subscription
    // open, to be ended when the WebSocket closes.
    assert!(say(&mut f, 1, &Message::subscribe(5, "room")).is_empty());
    f.gateway.take();
    f.gateway.refuse.push_back(Refusal::overloaded(1));
    let out = say(&mut f, 1, &Message::unsubscribe(5, "room"));
    assert_eq!(
        heard(&out, 1),
        vec![Outbound {
            request: 5,
            reply: Reply::Refused(Refusal::overloaded(1)),
            promised: None,
        }]
    );
    f.closed(1);
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(2, "room").with_credential("t")]
    );
}

#[test]
fn a_request_id_cannot_be_open_twice() {
    let mut f = Fixture::plain();
    open(&mut f, 1);
    assert!(say(&mut f, 1, &Message::query(1, "first", "k", "")).is_empty());
    let out = say(&mut f, 1, &Message::query(1, "second", "k", ""));
    let refusal = Refusal::new(
        RefusalCode::BadMessage,
        "a request with this id is still open",
    );
    assert_eq!(
        heard(&out, 1),
        vec![Outbound {
            request: 1,
            reply: Reply::Refused(refusal),
            promised: None,
        }]
    );
    let asked = f.gateway.take();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].name_str(), "first");
    // The first is still waiting, and still answered.
    assert_eq!(
        heard(&f.reply(1, answer("first")), 1),
        vec![Outbound {
            request: 1,
            reply: answer("first"),
            promised: None,
        }]
    );
}

#[test]
fn the_request_table_bounds_what_websockets_can_open() {
    let limits = WebLimits {
        max_requests: 2,
        ..WebLimits::default()
    };
    let mut f = Fixture::plain_with(limits);
    open_h2(&mut f, 1);
    open_h2(&mut f, 3);
    assert!(say(&mut f, 1, &Message::subscribe(1, "a")).is_empty());
    assert!(say(&mut f, 3, &Message::query(1, "q", "k", "")).is_empty());
    let out = say(&mut f, 1, &Message::query(2, "q", "k", ""));
    let [
        Outbound {
            request: 2,
            reply: Reply::Refused(refusal),
            ..
        },
    ] = &heard(&out, 1)[..]
    else {
        panic!("expected a refusal");
    };
    assert_eq!(
        (refusal.code, refusal.retry_after_ms),
        (RefusalCode::Overloaded, 1000)
    );
    assert_eq!(f.gateway.take().len(), 2);

    // A reply makes room.
    assert_eq!(heard(&f.reply(2, answer("x")), 3).len(), 1);
    assert!(say(&mut f, 1, &Message::query(2, "q", "k", "")).is_empty());
    assert_eq!(f.gateway.take().len(), 1);
}

#[test]
fn an_idle_websocket_is_pinged() {
    let mut f = Fixture::plain();
    assert_eq!(f.handler.next_timeout(), None);
    open_h2(&mut f, 1);
    open_h2(&mut f, 3);
    assert_eq!(f.handler.next_timeout(), Some(0));
    assert!(f.tick(50 * SECOND).is_empty());
    assert_eq!(f.handler.next_timeout(), Some(65 * SECOND));
    assert!(f.tick(64 * SECOND).is_empty());

    let out = f.tick(65 * SECOND);
    assert_eq!(out.len(), 2);
    for (item, stream) in out.iter().zip([1, 3]) {
        let (bytes, ended) = sent(std::slice::from_ref(item), stream);
        assert!(!ended);
        assert_eq!(server_events(&bytes), vec![WsEvent::Ping(Bytes::new())]);
    }
    // The client's answer is taken without a word.
    let mut pong = Vec::new();
    ws::encode_pong(&mut pong, b"", Some(MASK));
    assert!(f.tunnel(1, &pong).is_empty());

    assert!(
        closed_with(&f.tunnel(1, &client_close(None, "")), 1)
            .0
            .is_none()
    );
    assert_eq!(f.tick(80 * SECOND).len(), 1);
    f.closed(3);
    assert_eq!(f.handler.next_timeout(), None);
    assert!(f.tick(95 * SECOND).is_empty());
}

#[test]
fn a_websocket_that_sends_nothing_for_two_keep_alives_after_a_ping_is_closed() {
    let mut f = Fixture::plain();
    open_h2(&mut f, 1);
    open_h2(&mut f, 3);
    assert!(say(&mut f, 1, &Message::subscribe(1, "a")).is_empty());
    f.gateway.take();
    assert!(f.tick(0).is_empty());

    // Both are pinged, and only the one on stream 3 answers.
    assert_eq!(f.tick(15 * SECOND).len(), 2);
    let mut pong = Vec::new();
    ws::encode_pong(&mut pong, b"", Some(MASK));
    assert!(f.tunnel(3, &pong).is_empty());

    // One keep-alive later the first is still waited for, and pinged again.
    assert_eq!(f.tick(30 * SECOND).len(), 2);

    // Two keep-alives after the ping it never answered, it is closed and its
    // subscription ended. The other is pinged as before.
    let out = f.tick(45 * SECOND);
    let on = |stream: u64| -> Vec<HttpOut> {
        out.iter()
            .filter(|item| match item {
                HttpOut::Data { stream: s, .. } | HttpOut::End { stream: s } => *s == stream,
                _ => true,
            })
            .cloned()
            .collect()
    };
    assert_eq!(
        closed_with(&on(1), 1),
        (
            Some(ws::close::GOING_AWAY),
            "no answer to a ping".to_string()
        )
    );
    let (bytes, ended) = sent(&on(3), 3);
    assert!(!ended);
    assert_eq!(server_events(&bytes), vec![WsEvent::Ping(Bytes::new())]);
    assert_eq!(f.gateway.take(), vec![Message::unsubscribe(1, "a")]);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 0)
    );

    // The other has sent nothing since its ping at 30 seconds, so it goes
    // the same way, and then nothing is left to wake for.
    assert_eq!(
        closed_with(&f.tick(60 * SECOND), 3).0,
        Some(ws::close::GOING_AWAY)
    );
    assert_eq!(f.handler.next_timeout(), None);
    assert!(f.is_idle());
}

#[test]
fn anything_the_client_sends_answers_a_ping() {
    let mut pong = Vec::new();
    ws::encode_pong(&mut pong, b"", Some(MASK));
    // A message far longer than what arrives of it in the test.
    let long = client_text(&"x".repeat(1000));
    for kind in ["a pong", "a message", "a piece of a frame"] {
        let mut f = scripted();
        assert!(f.tick(0).is_empty());
        for k in 1..=10 {
            let (bytes, ended) = sent(&f.tick(k * 15 * SECOND), 1);
            assert!(!ended, "{kind}: closed after {k} keep-alives");
            assert_eq!(
                server_events(&bytes),
                vec![WsEvent::Ping(Bytes::new())],
                "{kind}"
            );
            let piece = (k as usize - 1) * 10..k as usize * 10;
            let answer = match kind {
                "a pong" => pong.clone(),
                "a message" => client_text("still here"),
                _ => long[piece].to_vec(),
            };
            f.tunnel(1, &answer);
        }
    }
}

#[test]
fn with_no_keep_alive_a_silent_websocket_is_neither_pinged_nor_closed() {
    let mut f = Fixture::plain_with(WebLimits {
        keep_alive: 0,
        ..WebLimits::default()
    });
    open_h2(&mut f, 1);
    assert_eq!(f.handler.next_timeout(), None);
    assert!(f.tick(3600 * SECOND).is_empty());
    assert_eq!(f.handler.open_exchanges(), 1);
}

#[test]
fn a_session_can_send_text_and_close() {
    let mut f = scripted();
    assert_eq!(
        texts(&f.tunnel(1, &client_text("hello")), 1),
        (vec!["echo hello".to_string()], None)
    );
    // A binary message is echoed as binary.
    let (bytes, _) = sent(&f.tunnel(1, &client_binary(b"raw")), 1);
    assert_eq!(
        server_events(&bytes),
        vec![WsEvent::Message {
            data: Bytes::from_static(b"echo raw"),
            binary: true
        }]
    );
    let out = f.tunnel(1, &client_text("bye"));
    assert_eq!(
        texts(&out, 1),
        (vec![], Some((Some(4000), "bye".to_string())))
    );
    assert!(f.is_idle());
    // The client's Close in return is not waited for, and is ignored.
    assert!(f.tunnel(1, &client_close(Some(4000), "bye")).is_empty());
}

#[test]
fn what_a_session_asks_for_after_closing_is_not_done() {
    let mut f = scripted();
    let out = f.tunnel(1, &client_text("close-then-more"));
    assert_eq!(texts(&out, 1), (vec![], Some((Some(1000), String::new()))));
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}

#[test]
fn close_frames_from_a_session_are_made_fit_to_send() {
    // A code that may not travel is left out, with its reason.
    let mut f = scripted();
    assert_eq!(
        texts(&f.tunnel(1, &client_text("bad-code")), 1).1,
        Some((None, String::new()))
    );
    // A reason that is too long for a control frame is cut.
    let mut f = scripted();
    let (_, close) = texts(&f.tunnel(1, &client_text("long-reason")), 1);
    assert_eq!(close, Some((Some(1000), "r".repeat(123))));
}

#[test]
fn text_from_a_session_must_be_text() {
    let mut f = scripted();
    let out = f.tunnel(1, &client_text("invalid"));
    let (said, close) = texts(&out, 1);
    assert!(said.is_empty());
    assert_eq!(close.map(|(code, _)| code), Some(Some(1011)));
    assert!(f.is_idle());
}

#[test]
fn a_refusal_is_heard_before_what_the_session_asked_for_next() {
    let mut f = scripted();
    f.gateway.refuse.push_back(Refusal::overloaded(1));
    let out = f.tunnel(1, &client_text("order"));
    let expected = vec![
        "before".to_string(),
        "refused Overloaded".to_string(),
        "after".to_string(),
    ];
    assert_eq!(texts(&out, 1), (expected, None));

    // Without a refusal the reply comes later.
    let out = f.tunnel(1, &client_text("order"));
    assert_eq!(
        texts(&out, 1),
        (vec!["before".to_string(), "after".to_string()], None)
    );
    assert_eq!(
        texts(&f.reply(2, answer("x")), 1),
        (vec!["reply to 1".to_string()], None)
    );
}

#[test]
fn a_session_that_never_gives_up_is_closed() {
    let mut f = scripted();
    f.gateway
        .refuse
        .extend((0..5000).map(|_| Refusal::overloaded(1)));
    let out = f.tunnel(1, &client_text("stubborn"));
    let (said, close) = texts(&out, 1);
    assert!(said.is_empty());
    assert_eq!(
        close,
        Some((Some(1011), "too many refused requests".to_string()))
    );
    assert_eq!(f.gateway.refuse.len(), 5000 - 1025);
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());

    // One that gets through in the end is left to.
    let mut f = scripted();
    f.gateway
        .refuse
        .extend((0..1000).map(|_| Refusal::overloaded(1)));
    assert!(f.tunnel(1, &client_text("stubborn")).is_empty());
    assert_eq!(f.gateway.take(), vec![Message::query(1001, "q", "k", "")]);
    assert_eq!(
        texts(&f.reply(1001, answer("x")), 1),
        (vec!["reply to 1".to_string()], None)
    );
}

#[test]
fn bytes_for_something_that_is_not_a_websocket_are_ignored() {
    let mut f = Fixture::plain();
    assert!(f.tunnel(1, &client_binary(b"x")).is_empty());
    assert!(f.request(1, post("/c/x", b"")).is_empty());
    assert!(f.request(3, subscribe_to("k")).is_empty());
    assert!(f.tunnel(1, &client_binary(b"x")).is_empty());
    assert!(f.tunnel(3, &client_close(Some(1000), "")).is_empty());
    assert!(f.tunnel(1, &[]).is_empty());
    // Both exchanges are still there, and still answered.
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (2, 2)
    );
    assert_eq!(only_response(f.reply(1, Reply::Signalled), 1).status, 202);
}

#[test]
fn every_truncation_of_a_conversation_is_safe() {
    let mut conversation = Vec::new();
    conversation.extend_from_slice(&wire(&Message::subscribe(1, "room")));
    ws::encode_ping(&mut conversation, b"ping", Some(MASK));
    conversation.extend_from_slice(&wire(&Message::command(
        2,
        "open",
        "acct-1",
        vec![7u8; 200],
    )));
    let mut query = Vec::new();
    codec::encode_message(&Message::query(3, "q", "k", "ask"), &mut query);
    ws::encode_frame(
        &mut conversation,
        false,
        Opcode::Binary,
        &query[..2],
        Some(MASK),
    );
    ws::encode_frame(
        &mut conversation,
        true,
        Opcode::Continuation,
        &query[2..],
        Some(MASK),
    );
    conversation.extend_from_slice(&wire(&Message::unsubscribe(1, "room")));
    conversation.extend_from_slice(&client_close(Some(1000), "done"));

    for cut in 0..=conversation.len() {
        // The client stops after `cut` bytes.
        let mut whole = Fixture::plain();
        open(&mut whole, 1);
        let out = whole.tunnel(1, &conversation[..cut]);
        let (_, ended) = sent(&out, 1);
        assert_eq!(ended, cut == conversation.len(), "cut at {cut}");

        // The same bytes one at a time come to the same thing.
        let mut pieces = Fixture::plain();
        open(&mut pieces, 1);
        let mut dribbled = Vec::new();
        for byte in &conversation[..cut] {
            dribbled.extend(pieces.tunnel(1, std::slice::from_ref(byte)));
        }
        assert_eq!(sent(&dribbled, 1), sent(&out, 1), "cut at {cut}");
        assert_eq!(
            pieces.gateway.messages, whole.gateway.messages,
            "cut at {cut}"
        );

        // Then the client goes away, and nothing is left behind.
        whole.closed(1);
        assert!(whole.is_idle(), "cut at {cut}");
        let ends = whole
            .gateway
            .messages
            .iter()
            .filter(|m| m.kind == Kind::Unsubscribe)
            .count();
        let subscribed = whole
            .gateway
            .messages
            .iter()
            .any(|m| m.kind == Kind::Subscribe);
        assert_eq!(ends, usize::from(subscribed), "cut at {cut}");
    }

    // The whole conversation, for the record.
    let mut f = Fixture::plain();
    open(&mut f, 1);
    let out = f.tunnel(1, &conversation);
    let (bytes, ended) = sent(&out, 1);
    assert!(ended);
    assert_eq!(
        server_events(&bytes),
        vec![
            WsEvent::Pong(Bytes::from_static(b"ping")),
            WsEvent::Close {
                code: Some(1000),
                reason: String::new()
            },
        ]
    );
    let kinds: Vec<(Kind, u64)> = f
        .gateway
        .take()
        .iter()
        .map(|m| (m.kind, m.request))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (Kind::Subscribe, 1),
            (Kind::Command, 2),
            (Kind::Query, 3),
            (Kind::Unsubscribe, 1)
        ]
    );
    assert!(f.is_idle());
}

#[test]
fn garbage_on_a_tunnel_never_panics_and_always_ends_cleanly() {
    let mut rng = Rng(0x5eed_1234_abcd_ef01);
    for round in 0..3000 {
        let mut f = Fixture::plain();
        open(&mut f, 1);
        let mut out = Vec::new();
        let pieces = 1 + rng.below(6);
        for _ in 0..pieces {
            let len = rng.below(40);
            let mut piece = rng.bytes(len);
            // Now and then make the start look like a frame a client could
            // send, so that more than the first two bytes are looked at.
            if round % 3 == 0 && piece.len() >= 2 {
                piece[0] = [0x82, 0x02, 0x80, 0x81, 0x89, 0x8a, 0x88, 0x00][rng.below(8)];
                piece[1] |= 0x80;
            }
            out.extend(f.tunnel(1, &piece));
        }
        // Whatever was sent is frames a client can read, and nothing follows
        // the end of the tunnel.
        let (bytes, ended) = sent(&out, 1);
        let events = server_events(&bytes);
        if ended {
            assert!(
                matches!(events.last(), Some(WsEvent::Close { .. })),
                "round {round}"
            );
            assert!(f.is_idle(), "round {round}");
        }
        f.closed(1);
        assert!(f.is_idle(), "round {round}");
        assert!(f.tunnel(1, &[0x82, 0x80, 0, 0, 0, 0]).is_empty());
    }
}

#[test]
fn damaged_conversations_never_panic() {
    let mut conversation = Vec::new();
    conversation.extend_from_slice(&wire(&Message::subscribe(1, "room")));
    conversation.extend_from_slice(&wire(&Message::command(2, "open", "acct-1", "payload")));
    ws::encode_ping(&mut conversation, b"ping", Some(MASK));
    conversation.extend_from_slice(&wire(&Message::unsubscribe(1, "room")));
    conversation.extend_from_slice(&wire(&Message::query(3, "q", "k", "")));

    let mut rng = Rng(0x0dd_ba11_5eed);
    for round in 0..4000 {
        let mut bytes = conversation.clone();
        for _ in 0..1 + rng.below(3) {
            let at = rng.below(bytes.len());
            match rng.below(3) {
                0 => bytes[at] = rng.next() as u8,
                1 => {
                    bytes.remove(at);
                }
                _ => bytes.insert(at, rng.next() as u8),
            }
        }
        let mut f = Fixture::plain();
        open(&mut f, 1);
        // Some gateways are busy.
        if round % 4 == 0 {
            f.gateway.refuse.push_back(Refusal::overloaded(1));
        }
        let mut out = Vec::new();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let take = (1 + rng.below(30)).min(rest.len());
            out.extend(f.tunnel(1, &rest[..take]));
            rest = &rest[take..];
        }
        // Replies for whatever got through, wanted or not.
        for request in 1..=4 {
            out.extend(f.reply(request, answer("x")));
        }
        let (sent, ended) = sent(&out, 1);
        server_events(&sent);
        if !ended {
            f.closed(1);
        }
        assert!(f.is_idle(), "round {round}");
    }
}

#[test]
fn not_leader_crosses_the_websocket_only_to_a_client_that_offered_zr_v2() {
    let not_leader = Refusal::not_leader(Some(2), "this replica is a backup");
    let mut seen = Vec::new();
    for offer in ["zr.v1", "zr.v2, zr.v1"] {
        let mut f = Fixture::plain();
        let mut request = upgrade();
        request.headers.remove("sec-websocket-protocol");
        request.headers.push("sec-websocket-protocol", offer);
        let response = accepted(f.request(1, request), 1);
        assert_eq!(response.status, 101);
        let confirmed = field(&response, "sec-websocket-protocol").map(str::to_string);

        assert!(say(&mut f, 1, &Message::command(7, "open", "acct-1", "")).is_empty());
        assert_eq!(f.gateway.take().len(), 1);
        let out = f.reply(1, Reply::Refused(not_leader.clone()));
        seen.push((confirmed, heard(&out, 1)));
    }
    // A client from before is told the partition stopped, and the detail
    // names the primary for a person.
    let stopped = Refusal::new(RefusalCode::Stopped, not_leader.to_string());
    assert!(stopped.detail.contains("replica 2"));
    assert_eq!(
        seen,
        vec![
            (
                Some("zr.v1".to_string()),
                vec![Outbound {
                    request: 7,
                    reply: Reply::Refused(stopped),
                    promised: None,
                }]
            ),
            (
                Some("zr.v2".to_string()),
                vec![Outbound {
                    request: 7,
                    reply: Reply::Refused(not_leader),
                    promised: None,
                }]
            ),
        ]
    );
}

#[test]
fn a_zr_v3_session_gets_numbered_pushes_and_older_ones_do_not() {
    let run = zr_core::Run {
        kind: zr_core::RunKind::Strict,
        id: 11,
        floor: zr_core::Lsn(3),
        hash: 55,
    };
    let sub_reply = Reply::Subscribed {
        mark: zr_core::Mark::index(at(0, 5), 1).with_run(run),
    };
    let push_reply = Reply::Push {
        topic: Bytes::from_static(b"room"),
        place: zr_core::Place::index(at(0, 6), 2),
        body: Bytes::from_static(b"item"),
    };
    let not_leader = Refusal::not_leader(Some(3), "elsewhere");

    let raw_tags = |out: &[HttpOut], stream: u64| -> Vec<u8> {
        let (bytes, ended) = sent(out, stream);
        assert!(!ended);
        server_events(&bytes)
            .into_iter()
            .map(|ev| match ev {
                WsEvent::Message { data, binary: true } => data[0],
                other => panic!("expected binary message, got {other:?}"),
            })
            .collect()
    };

    for (offer, want_proto, want_sub_tag, want_push_tag, keeps_not_leader) in [
        ("zr.v1", "zr.v1", 5u8, 7u8, false),
        ("zr.v2, zr.v1", "zr.v2", 5, 7, true),
        ("zr.v3, zr.v2, zr.v1", "zr.v3", 13, 12, true),
    ] {
        let mut f = Fixture::plain();
        let mut req = upgrade();
        req.headers.remove("sec-websocket-protocol");
        req.headers.push("sec-websocket-protocol", offer);
        let resp = accepted(f.request(1, req), 1);
        assert_eq!(field(&resp, "sec-websocket-protocol"), Some(want_proto));

        assert!(say(&mut f, 1, &Message::subscribe(1, "room")).is_empty());
        let _ = f.gateway.take();
        let sub_out = f.reply(1, sub_reply.clone());
        assert_eq!(raw_tags(&sub_out, 1), vec![want_sub_tag], "{offer}");
        let push_out = f.reply(1, push_reply.clone());
        assert_eq!(raw_tags(&push_out, 1), vec![want_push_tag], "{offer}");

        if want_proto == "zr.v3" {
            assert_eq!(
                heard(&push_out, 1)[0].reply,
                push_reply,
                "zr.v3 preserves fact index"
            );
            assert_eq!(
                heard(&sub_out, 1)[0].reply,
                sub_reply,
                "zr.v3 preserves mark and run"
            );
        } else {
            // Tag 7 decodes to Fact::UNTOLD so a zr.v2 -> zr.v3 client resumes at (P - 1, whole).
            let mut follow = zr_core::Follow::new();
            heard(&sub_out, 1)[0].reply.follow(&mut follow);
            heard(&push_out, 1)[0].reply.follow(&mut follow);
            assert_eq!(
                follow.mark(),
                Some(zr_core::Mark::whole(at(0, 5))),
                "{offer}"
            );
        }

        // Verify NotLeader capability strip is independent of marks.
        assert!(say(&mut f, 1, &Message::command(2, "set", "k", "")).is_empty());
        let _ = f.gateway.take();
        let ref_out = f.reply(2, Reply::Refused(not_leader.clone()));
        let want_code = if keeps_not_leader {
            RefusalCode::NotLeader
        } else {
            RefusalCode::Stopped
        };
        assert!(
            matches!(&heard(&ref_out, 1)[0].reply, Reply::Refused(r) if r.code == want_code),
            "{offer}"
        );
    }

    // Resume twin: a client that read tag 7 on zr.v2 (Follow -> (5, whole)) reconnects
    // on zr.v3 sending HAS_MARK (5, whole), replaying record 6 from its start.
    let mut f = Fixture::plain();
    let mut req = upgrade();
    req.headers.remove("sec-websocket-protocol");
    req.headers.push("sec-websocket-protocol", "zr.v3");
    let _ = accepted(f.request(1, req), 1);
    let resume = Message::subscribe(1, "room").with_after(zr_core::Mark::whole(at(0, 5)));
    assert!(say(&mut f, 1, &resume).is_empty());
    let submitted = f.gateway.take();
    assert_eq!(submitted.len(), 1);
    assert_eq!(
        submitted[0].after_mark(),
        Some(zr_core::Mark::whole(at(0, 5)))
    );
}

#[test]
fn a_zr_v2_session_that_sends_a_mark_is_refused_unsupported() {
    for offer in ["zr.v1", "zr.v2"] {
        let mut f = Fixture::plain();
        let mut req = upgrade();
        req.headers.remove("sec-websocket-protocol");
        req.headers.push("sec-websocket-protocol", offer);
        let resp = accepted(f.request(1, req), 1);
        assert_eq!(field(&resp, "sec-websocket-protocol"), Some(offer));

        let marked = Message::subscribe(9, "room").with_after(zr_core::Mark::index(at(0, 4), 1));
        let out = say(&mut f, 1, &marked);
        assert!(
            f.gateway.take().is_empty(),
            "marked subscribe on {offer} must not reach gateway"
        );
        let replies = heard(&out, 1);
        assert_eq!(replies.len(), 1, "{offer}");
        assert_eq!(replies[0].request, 9, "{offer}");
        assert!(
            matches!(&replies[0].reply, Reply::Refused(r) if r.code == RefusalCode::Unsupported),
            "{offer}: {replies:?}"
        );
    }
}

#[test]
fn plain_binding_matches_sec_websocket_protocol_case_sensitively() {
    let not_leader = Refusal::not_leader(Some(3), "elsewhere");
    let sub_reply = Reply::Subscribed {
        mark: zr_core::Mark::index(at(0, 5), 1),
    };
    let push_reply = Reply::Push {
        topic: Bytes::from_static(b"room"),
        place: zr_core::Place::index(at(0, 6), 2),
        body: Bytes::from_static(b"item"),
    };

    for (offer, expected_header) in [("ZR.V3", None), ("zr.v1, ZR.V3", Some("zr.v1"))] {
        let mut f = Fixture::plain();
        let mut req = upgrade();
        req.headers.remove("sec-websocket-protocol");
        req.headers.push("sec-websocket-protocol", offer);
        let resp = accepted(f.request(1, req), 1);
        assert_eq!(resp.status, 101);
        assert_eq!(
            field(&resp, "sec-websocket-protocol"),
            expected_header,
            "{offer}"
        );

        // Session must speak zr.v1: legacy tags (5 and 7) and NotLeader -> Stopped.
        assert!(say(&mut f, 1, &Message::subscribe(1, "room")).is_empty());
        let _ = f.gateway.take();
        let sub_out = f.reply(1, sub_reply.clone());
        let push_out = f.reply(1, push_reply.clone());
        let tags: Vec<u8> = [sub_out, push_out]
            .into_iter()
            .flat_map(|out| {
                let (bytes, ended) = sent(&out, 1);
                assert!(!ended);
                server_events(&bytes).into_iter().map(|ev| match ev {
                    WsEvent::Message { data, binary: true } => data[0],
                    other => panic!("expected binary message, got {other:?}"),
                })
            })
            .collect();
        assert_eq!(tags, vec![5, 7], "{offer}");

        assert!(say(&mut f, 1, &Message::command(2, "set", "k", "")).is_empty());
        let _ = f.gateway.take();
        let ref_out = f.reply(2, Reply::Refused(not_leader.clone()));
        assert!(
            matches!(&heard(&ref_out, 1)[0].reply, Reply::Refused(r) if r.code == RefusalCode::Stopped),
            "{offer}"
        );
    }
}

#[test]
fn gateway_websocket_subscribers_on_one_key_share_a_single_encoded_shared_frame_allocation() {
    use zero_rs_web::{
        GatewayHandler, PlainBinding, reset_shared_push_fanout_stats, shared_push_fanout_stats,
    };
    use zr_core::{BlobRef, IdemDomain, Mark, PartitionId, Place};
    use zr_gateway::{Backend, Checks, ConnState, Gateway, Limits, RequestId};

    #[derive(Default)]
    struct BroadcastBackend {
        subs: Vec<(u64, RequestId, Bytes)>,
    }

    impl Backend for BroadcastBackend {
        fn partition_of(&self, _key: &[u8]) -> PartitionId {
            0
        }

        fn derive_idem(&self, _domain: IdemDomain, _input: &[u8]) -> IdemKey {
            IdemKey(1)
        }

        fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
            if message.kind == Kind::Subscribe {
                self.subs.push((conn, message.request, message.key));
            }
            Ok(())
        }

        fn drop_subscription(&mut self, conn: u64, request: RequestId, _key: Bytes) {
            self.subs.retain(|&(c, r, _)| (c, r) != (conn, request));
        }

        fn store_blob(
            &mut self,
            _conn: u64,
            _request: RequestId,
            _tenant: Bytes,
            _data: Bytes,
        ) -> Result<(), Refusal> {
            Ok(())
        }

        fn load_blob(
            &mut self,
            _conn: u64,
            _request: RequestId,
            _tenant: Bytes,
            _blob: BlobRef,
        ) -> Result<(), Refusal> {
            Ok(())
        }
    }

    let mut gateway = Gateway::new(
        BroadcastBackend::default(),
        Checks::new(),
        Limits::default(),
    );
    let router = Arc::new(Router::new().mount(Arc::new(PlainBinding::default())));

    let subscriber_count = 8usize;
    let mut conns: Vec<(ConnState, GatewayHandler)> = (0..subscriber_count)
        .map(|i| {
            let info = ConnInfo::memory((i + 1) as u64);
            let handler =
                GatewayHandler::new(Arc::clone(&router), WebLimits::default(), info.clone());
            (ConnState::new(info), handler)
        })
        .collect();

    // Open 8 WebSocket connections through the real Gateway and subscribe each
    // to `"ticker"` under local request id `1`.
    for (state, handler) in &mut conns {
        let mut req = upgrade();
        req.headers.remove("sec-websocket-protocol");
        req.headers.push("sec-websocket-protocol", "zr.v3");
        let mut out = Vec::new();
        {
            let mut dispatch = gateway.conn(state);
            handler.request(1, req, &mut dispatch, &mut out);
        }
        assert_eq!(accepted(out, 1).status, 101);

        let sub_wire = wire(&Message::subscribe(1, "ticker"));
        let mut sub_out = Vec::new();
        {
            let mut dispatch = gateway.conn(state);
            handler.tunnel_data(1, &sub_wire, &mut dispatch, &mut sub_out);
        }
        assert!(sub_out.is_empty());
    }
    assert_eq!(gateway.backend().subs.len(), subscriber_count);

    // Confirm each subscription via `Gateway::outgoing`.
    let registered = gateway.backend().subs.clone();
    for &(conn_id, gw_req, _) in &registered {
        let idx = (conn_id - 1) as usize;
        let (state, handler) = &mut conns[idx];
        let mut sub_reply = Outbound::new(
            gw_req,
            Reply::Subscribed {
                mark: Mark::whole(at(0, 10)),
            },
        );
        assert!(gateway.outgoing(state, &mut sub_reply));
        let mut out = Vec::new();
        let mut dispatch = gateway.conn(state);
        handler.outbound(sub_reply, &mut dispatch, &mut out);
        assert_eq!(heard(&out, 1).len(), 1);
    }

    // Reset thread-local fan-out stats, then publish ONE record to `"ticker"`
    // and deliver it through `Gateway::outgoing` -> `GatewayHandler::outbound`
    // across all 8 WebSocket connections.
    reset_shared_push_fanout_stats();
    let published_topic = Bytes::from_static(b"ticker");
    let published_body = Bytes::from_static(b"{\"price\":42195,\"seq\":11}");
    let published_place = Place::index(at(0, 11), 0);

    let mut delivered_frames: Vec<Bytes> = Vec::with_capacity(subscriber_count);
    for &(conn_id, gw_req, _) in &registered {
        let idx = (conn_id - 1) as usize;
        let (state, handler) = &mut conns[idx];
        let mut push_out = Outbound::new(
            gw_req,
            Reply::Push {
                topic: published_topic.clone(),
                place: published_place,
                body: published_body.clone(),
            },
        );
        assert!(gateway.outgoing(state, &mut push_out));
        let mut out = Vec::new();
        let mut dispatch = gateway.conn(state);
        handler.outbound(push_out, &mut dispatch, &mut out);
        assert_eq!(out.len(), 1, "subscriber {conn_id} must emit one frame");
        match out.pop().unwrap() {
            HttpOut::Data { stream: 1, data } => delivered_frames.push(data),
            other => panic!("expected HttpOut::Data on stream 1, got {other:?}"),
        }
    }

    let (encodes, reuses) = shared_push_fanout_stats();
    assert_eq!(
        encodes, 1,
        "published record must be serialized and framed into SharedFrame exactly once"
    );
    assert_eq!(
        reuses,
        (subscriber_count - 1) as u64,
        "remaining subscribers must reuse the SharedFrame without re-encoding"
    );

    let first_ptr = delivered_frames[0].as_ptr();
    let first_len = delivered_frames[0].len();
    for (idx, frame_bytes) in delivered_frames.iter().enumerate() {
        assert_eq!(
            frame_bytes.as_ptr(),
            first_ptr,
            "subscriber {idx} must share the exact same SharedFrame backing allocation"
        );
        assert_eq!(frame_bytes.len(), first_len);
        let events = server_events(frame_bytes);
        assert_eq!(events.len(), 1);
        match &events[0] {
            WsEvent::Message { data, binary: true } => {
                let decoded = codec::decode_outbound(data).expect("valid gateway push");
                assert_eq!(decoded.request, 1);
                assert_eq!(
                    decoded.reply,
                    Reply::Push {
                        topic: published_topic.clone(),
                        place: published_place,
                        body: published_body.clone(),
                    }
                );
            }
            other => panic!("expected binary push message, got {other:?}"),
        }
    }
}
