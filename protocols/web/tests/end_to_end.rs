//! The whole path in memory: HTTP/1.1 text from a client, the messages the
//! gateway is given, the replies it sends back, and the bytes the client
//! reads.

mod support;

use std::sync::Arc;

use bytes::Bytes;
use support::{ACCEPT, KEY, MASK, Rng, SECOND, at, client_binary, client_close, server_events};
use zero_rs_web::ws::{self, WsEvent};
use zero_rs_web::{GatewayHandler, PlainBinding, Router, WebLimits};
use zr_core::{BlobRef, IdemKey, Nanos, Refusal, RefusalCode, Timestamp};
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Carrier, Connection, Kind, Message, Outbound, Read, Reply, RequestId, StreamId, codec,
};
use zr_h1::{H1Carrier, H1Config};

/// The `date` field of every response, from the wall clock of the gateway.
const DATE: &str = "date: Sun, 06 Nov 1994 08:49:37 GMT\r\n";

/// How a read of everything available ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Tail {
    /// The connection is open and has nothing more for now.
    Open,
    /// The server finished cleanly.
    Finished,
    /// The connection was closed without a clean finish.
    Closed,
}

/// The HTTP/1.1 carrier with the gateway handler and the plain binding on
/// the server end of an in-memory connection, and the client end.
struct Server {
    client: MemConn,
    server: MemConn,
    carrier: H1Carrier<GatewayHandler>,
    gateway: Recorder,
    now: Nanos,
}

impl Server {
    fn new() -> Server {
        Server::with(WebLimits::default(), H1Config::default())
    }

    fn with(limits: WebLimits, config: H1Config) -> Server {
        let (client, server) = MemConn::pair_single();
        let mut gateway = Recorder::new();
        gateway.now = Timestamp(784_111_777 * SECOND);
        let router = Router::new().mount(Arc::new(PlainBinding::default()));
        let handler = GatewayHandler::new(Arc::new(router), limits, server.info().clone());
        Server {
            client,
            server,
            carrier: H1Carrier::new(handler, config),
            gateway,
            now: 1000 * SECOND,
        }
    }

    /// Drives the carrier, and checks that it never asks to be driven again
    /// at a time that has already come.
    fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
        if let Some(at) = self.carrier.next_timeout() {
            assert!(
                at > self.now,
                "next_timeout {at} is not after now {}",
                self.now
            );
        }
    }

    /// The client writes, and the carrier is driven.
    fn send(&mut self, data: impl AsRef<[u8]>) {
        self.client.write_all(StreamId::SINGLE, data.as_ref());
        self.drive();
    }

    /// Everything the client can read now, and how the read ended.
    fn recv(&mut self) -> (Vec<u8>, Tail) {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        let tail = loop {
            match self.client.read(StreamId::SINGLE, &mut buf) {
                Ok(Read::Data(n)) => out.extend_from_slice(&buf[..n]),
                Ok(Read::End) => break Tail::Finished,
                Ok(Read::Blocked) => break Tail::Open,
                Err(_) => break Tail::Closed,
            }
        };
        self.drive();
        (out, tail)
    }

    /// Everything the client can read now, as text, on a connection that
    /// stays open.
    fn text(&mut self) -> String {
        let (bytes, tail) = self.recv();
        assert_eq!(tail, Tail::Open);
        String::from_utf8(bytes).expect("the response is text")
    }

    /// The gateway answers.
    fn reply(&mut self, request: RequestId, reply: Reply) {
        let out = Outbound::new(request, reply);
        self.carrier
            .deliver(&mut self.server, &mut self.gateway, out, self.now);
    }

    /// Time passes.
    fn advance(&mut self, by: Nanos) {
        self.now += by;
        self.drive();
    }

    fn handler(&self) -> &GatewayHandler {
        self.carrier.handler()
    }
}

/// The request that opens a WebSocket, as a browser sends it.
fn upgrade_request() -> String {
    format!(
        "GET /ws HTTP/1.1\r\nHost: example.org\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Protocol: zr.v1\r\n\
         Sec-WebSocket-Version: 13\r\nAuthorization: Bearer t0ken\r\n\r\n"
    )
}

/// The response that accepts it.
fn switching_protocols() -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
         sec-websocket-accept: {ACCEPT}\r\nsec-websocket-protocol: zr.v1\r\n\r\n"
    )
}

/// A reply as the server puts it on a WebSocket.
fn reply_frame(request: RequestId, reply: Reply) -> Vec<u8> {
    let mut encoded = Vec::new();
    codec::encode_outbound(&Outbound::new(request, reply), &mut encoded);
    let mut frame = Vec::new();
    ws::encode_message(&mut frame, &encoded, true, None);
    frame
}

/// A gateway message as the client puts it on a WebSocket.
fn message_frame(message: &Message) -> Vec<u8> {
    let mut encoded = Vec::new();
    codec::encode_message(message, &mut encoded);
    client_binary(&encoded)
}

#[test]
fn a_command() {
    let mut s = Server::new();
    s.send(
        "POST /c/open?key=acct-1 HTTP/1.1\r\nHost: example.org\r\n\
         Authorization: Bearer s3cret\r\n\
         Idempotency-Key: 000000000000000000000000000000aa\r\n\
         Content-Length: 7\r\n\r\npayload",
    );
    let expected = Message::command(1, "open", "acct-1", "payload")
        .with_credential("s3cret")
        .with_idem(IdemKey(0xaa));
    assert_eq!(s.gateway.take(), vec![expected]);
    // Nothing is said until the gateway has answered.
    assert_eq!(s.text(), "");

    s.reply(
        1,
        Reply::Accepted {
            position: at(2, 9),
            body: Bytes::from_static(b"done"),
        },
    );
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\nzr-position: 2:9\r\n\
             {DATE}content-length: 4\r\n\r\ndone"
        )
    );
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );
    assert!(!s.carrier.is_done());

    // The application turns the next one down.
    s.send("POST /c/open HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(s.gateway.take(), vec![Message::command(2, "open", "", "")]);
    s.reply(
        2,
        Reply::Rejected {
            body: Bytes::from_static(b"no funds"),
        },
    );
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 422 Unprocessable Content\r\ncontent-type: application/octet-stream\r\n\
             {DATE}content-length: 8\r\n\r\nno funds"
        )
    );
}

#[test]
fn a_query() {
    let mut s = Server::new();
    s.send("GET /q/balance?key=acct-1&p=%7B%7D&after=2:9 HTTP/1.1\r\nHost: example.org\r\n\r\n");
    let mut expected = Message::query(1, "balance", "acct-1", "{}");
    expected.after = Some(zr_gateway::After::Position(at(2, 9)));
    assert_eq!(s.gateway.take(), vec![expected]);
    s.reply(
        1,
        Reply::Answer {
            position: at(2, 11),
            body: Bytes::from_static(b"17.50"),
        },
    );
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\nzr-position: 2:11\r\n\
             {DATE}content-length: 5\r\n\r\n17.50"
        )
    );

    // By POST on the same connection, with the body in chunks.
    s.send(
        "POST /q/search HTTP/1.1\r\nHost: example.org\r\nZR-Key: index-4\r\n\
         Transfer-Encoding: chunked\r\n\r\n3\r\nnee\r\n3\r\ndle\r\n0\r\n\r\n",
    );
    assert_eq!(
        s.gateway.take(),
        vec![Message::query(2, "search", "index-4", "needle")]
    );
    s.reply(
        2,
        Reply::Answer {
            position: at(0, 1),
            body: Bytes::new(),
        },
    );
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\nzr-position: 0:1\r\n\
             {DATE}content-length: 0\r\n\r\n"
        )
    );

    // A query by HEAD is answered without its body.
    s.send("HEAD /q/balance HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert_eq!(s.gateway.take(), vec![Message::query(3, "balance", "", "")]);
    s.reply(
        3,
        Reply::Answer {
            position: at(0, 2),
            body: Bytes::from_static(b"17.50"),
        },
    );
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\nzr-position: 0:2\r\n\
             {DATE}content-length: 5\r\n\r\n"
        )
    );
}

#[test]
fn a_signal_and_a_health_check() {
    let mut s = Server::new();
    s.send(
        "POST /s/typing?key=room-9 HTTP/1.1\r\nHost: example.org\r\nContent-Length: 3\r\n\r\nann",
    );
    assert_eq!(
        s.gateway.take(),
        vec![Message::signal(1, "typing", "room-9", "ann")]
    );
    s.reply(1, Reply::Signalled);
    assert_eq!(
        s.text(),
        format!("HTTP/1.1 202 Accepted\r\n{DATE}content-length: 0\r\n\r\n")
    );

    s.send("GET /healthz HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain; charset=utf-8\r\n\
             {DATE}content-length: 2\r\n\r\nok"
        )
    );
    assert!(s.gateway.messages.is_empty());
}

#[test]
fn a_refusal() {
    let mut s = Server::new();
    // Arriving as the reply.
    s.send("POST /c/open HTTP/1.1\r\nHost: example.org\r\nContent-Length: 1\r\n\r\nx");
    assert_eq!(s.gateway.take().len(), 1);
    let refusal = Refusal {
        code: RefusalCode::Overloaded,
        retry_after_ms: 2500,
        detail: "busy".into(),
        leader: None,
        incarnation: None,
        boundary: None,
    };
    s.reply(1, Reply::Refused(refusal));
    let body = "{\"error\":\"overloaded\",\"detail\":\"busy\"}";
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\n\
             retry-after: 3\r\nzr-retry-after-ms: 2500\r\n{DATE}content-length: {}\r\n\r\n{body}",
            body.len()
        )
    );

    // Known the moment the message is offered: no reply is waited for.
    s.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Unauthorized, "who are \"you\"?"));
    s.send("GET /q/balance HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert!(s.gateway.messages.is_empty());
    let body = "{\"error\":\"unauthorized\",\"detail\":\"who are \\\"you\\\"?\"}";
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\n\
             www-authenticate: Bearer\r\n{DATE}content-length: {}\r\n\r\n{body}",
            body.len()
        )
    );

    // The connection is as good as before.
    s.send("POST /c/open HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(s.gateway.take(), vec![Message::command(3, "open", "", "")]);
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (1, 1)
    );
}

#[test]
fn what_no_binding_knows_is_answered_without_the_gateway() {
    let mut s = Server::new();
    let body = "{\"error\":\"notfound\",\"detail\":\"no such resource\"}";
    s.send("GET /nothing HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\n\
             {DATE}content-length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    let body = "{\"error\":\"methodnotallowed\",\"detail\":\"the method is not allowed here\"}";
    s.send("DELETE /c/open HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 405 Method Not Allowed\r\ncontent-type: application/json\r\nallow: POST\r\n\
             {DATE}content-length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    assert!(s.gateway.messages.is_empty());
}

#[test]
fn a_subscription_with_two_pushes() {
    let mut s = Server::new();
    s.send(
        "GET /sub?key=room HTTP/1.1\r\nHost: example.org\r\nAccept: text/event-stream\r\n\
         Authorization: Bearer t0ken\r\n\r\n",
    );
    assert_eq!(
        s.gateway.take(),
        vec![Message::subscribe(1, "room").with_credential("t0ken")]
    );
    assert_eq!(s.text(), "");

    s.reply(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(0, 4)),
        },
    );
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-store\r\n\
             {DATE}transfer-encoding: chunked\r\n\r\n9\r\nid: 0:4\n\n\r\n"
        )
    );

    let push = |lsn, body: &'static [u8]| Reply::Push {
        topic: Bytes::from_static(b"room"),
        place: zr_core::Place::whole(at(0, lsn)),
        body: Bytes::from_static(body),
    };
    // Each event is one chunk.
    s.reply(1, push(5, b"hello"));
    assert_eq!(s.text(), "21\r\nid: 0:5\nevent: push\ndata: hello\n\n\r\n");
    s.reply(1, push(6, &[0xff, 0x00, 0x10]));
    assert_eq!(
        s.text(),
        "27\r\nid: 0:6\nevent: push-base64\ndata: /wAQ\n\n\r\n"
    );

    // Quiet for a while: a comment keeps the connection alive.
    s.advance(14 * SECOND);
    assert_eq!(s.text(), "");
    s.advance(SECOND);
    assert_eq!(s.text(), "e\r\n: keep-alive\n\n\r\n");
    s.advance(15 * SECOND);
    assert_eq!(s.text(), "e\r\n: keep-alive\n\n\r\n");

    // The client falls behind: it is told, and the response ends.
    s.reply(
        1,
        Reply::Lagged {
            topic: Bytes::from_static(b"room"),
            position: at(0, 9),
        },
    );
    assert_eq!(s.text(), "19\r\nevent: lagged\ndata: 0:9\n\n\r\n0\r\n\r\n");
    assert!(s.gateway.messages.is_empty());
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );

    // The connection goes on to the next request.
    s.send("GET /healthz HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert!(s.text().starts_with("HTTP/1.1 200 OK\r\n"));
}

#[test]
fn a_client_that_leaves_an_event_stream_ends_its_subscription() {
    let mut s = Server::new();
    s.send("GET /sub?key=room HTTP/1.1\r\nHost: example.org\r\nAccept: text/event-stream\r\n\r\n");
    s.reply(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(0, 4)),
        },
    );
    assert!(s.text().starts_with("HTTP/1.1 200 OK\r\n"));
    s.gateway.take();

    s.client.close(0, b"");
    s.drive();
    assert_eq!(s.gateway.take(), vec![Message::unsubscribe(1, "room")]);
    assert!(s.carrier.is_done());
    assert_eq!(s.carrier.next_timeout(), None);
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );

    // A push that was on its way is dropped without a word.
    let late = Reply::Push {
        topic: Bytes::from_static(b"room"),
        place: zr_core::Place::whole(at(0, 5)),
        body: Bytes::from_static(b"late"),
    };
    s.reply(1, late);
    assert!(s.gateway.messages.is_empty());
}

#[test]
fn a_subscription_that_is_refused_is_an_ordinary_error() {
    let mut s = Server::new();
    s.send("GET /sub?key=room HTTP/1.1\r\nHost: example.org\r\nAccept: text/event-stream\r\n\r\n");
    s.reply(
        1,
        Reply::Refused(Refusal::new(RefusalCode::Forbidden, "not yours")),
    );
    let body = "{\"error\":\"forbidden\",\"detail\":\"not yours\"}";
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\n\
             {DATE}content-length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    assert_eq!(s.carrier.handler().open_exchanges(), 0);
}

#[test]
fn a_websocket_with_a_command_and_its_reply() {
    let mut s = Server::new();
    s.send(upgrade_request());
    assert_eq!(s.text(), switching_protocols());
    assert!(s.gateway.messages.is_empty());

    // A command in a masked binary frame, numbered by the client.
    let command = Message::command(7, "open", "acct-1", "payload").with_idem(IdemKey(3));
    let frame = message_frame(&command);
    assert_eq!(frame[0], 0x82);
    assert_eq!(frame[1] & 0x80, 0x80);
    s.send(&frame);
    let mut expected = command.clone().with_credential("t0ken");
    expected.request = 1;
    assert_eq!(s.gateway.take(), vec![expected]);
    assert_eq!(s.recv(), (Vec::new(), Tail::Open));

    // Its reply in an unmasked binary frame, under the client's number.
    let reply = Reply::Accepted {
        position: at(2, 9),
        body: Bytes::from_static(b"done"),
    };
    s.reply(1, reply.clone());
    let (bytes, tail) = s.recv();
    assert_eq!(tail, Tail::Open);
    assert_eq!(bytes, reply_frame(7, reply.clone()));
    assert_eq!(bytes[0], 0x82);
    assert_eq!(usize::from(bytes[1]), bytes.len() - 2);
    let [WsEvent::Message { data, binary: true }] = &server_events(&bytes)[..] else {
        panic!("expected one binary message");
    };
    assert_eq!(codec::decode_outbound(data), Ok(Outbound::new(7, reply)));

    // A subscription and a push.
    s.send(message_frame(&Message::subscribe(8, "room")));
    assert_eq!(
        s.gateway.take(),
        vec![Message::subscribe(2, "room").with_credential("t0ken")]
    );
    let push = Reply::Push {
        topic: Bytes::from_static(b"room"),
        place: zr_core::Place::whole(at(0, 5)),
        body: Bytes::from_static(b"hello"),
    };
    s.reply(2, push.clone());
    assert_eq!(s.recv(), (reply_frame(8, push), Tail::Open));

    // A ping is answered.
    let mut ping = Vec::new();
    ws::encode_ping(&mut ping, b"alive?", Some(MASK));
    s.send(&ping);
    let mut pong = Vec::new();
    ws::encode_pong(&mut pong, b"alive?", None);
    assert_eq!(s.recv(), (pong, Tail::Open));

    // Nothing for a while: the server pings.
    s.advance(15 * SECOND);
    assert_eq!(s.recv(), (vec![0x89, 0x00], Tail::Open));

    // The client closes: the Close is echoed, the subscription ended, and
    // the connection finished.
    s.send(client_close(Some(1000), "bye"));
    assert_eq!(
        s.gateway.take(),
        vec![Message::unsubscribe(2, "room").with_credential("t0ken")]
    );
    assert_eq!(s.recv(), (vec![0x88, 0x02, 0x03, 0xe8], Tail::Finished));
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );
    assert!(s.carrier.is_done());
}

#[test]
fn a_websocket_whose_client_vanishes_ends_its_subscriptions() {
    let mut s = Server::new();
    s.send(upgrade_request());
    assert_eq!(s.text(), switching_protocols());
    s.send(message_frame(&Message::subscribe(1, "a")));
    s.send(message_frame(&Message::subscribe(2, "b")));
    s.send(message_frame(&Message::query(3, "q", "k", "")));
    assert_eq!(s.gateway.take().len(), 3);

    s.client.close(0, b"");
    s.drive();
    let ended: Vec<(Kind, RequestId, Bytes)> = s
        .gateway
        .take()
        .into_iter()
        .map(|m| (m.kind, m.request, m.key))
        .collect();
    assert_eq!(
        ended,
        vec![
            (Kind::Unsubscribe, 1, Bytes::from_static(b"a")),
            (Kind::Unsubscribe, 2, Bytes::from_static(b"b")),
        ]
    );
    assert!(s.carrier.is_done());
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );
}

#[test]
fn a_websocket_whose_client_answers_no_ping_is_closed_and_its_subscriptions_ended() {
    let mut s = Server::new();
    s.send(upgrade_request());
    assert_eq!(s.text(), switching_protocols());
    s.send(message_frame(&Message::subscribe(1, "a")));
    s.send(message_frame(&Message::subscribe(2, "b")));
    assert_eq!(s.gateway.take().len(), 2);
    let start = s.now;

    // The client's end has gone without a word: the connection stays open,
    // and nothing the server sends is answered. Each keep-alive brings a
    // ping until the server gives up on the WebSocket.
    let (bytes, tail) = loop {
        s.advance(15 * SECOND);
        let (bytes, tail) = s.recv();
        if tail != Tail::Open || bytes != [0x89, 0x00] {
            break (bytes, tail);
        }
        assert!(
            s.now - start <= 20 * 15 * SECOND,
            "still open {} seconds after the first ping, which was never answered",
            (s.now - start - 15 * SECOND) / SECOND
        );
    };
    // The first ping went out one keep-alive after the last thing the client
    // sent; two keep-alives later the WebSocket is closed.
    assert_eq!(s.now - start, 45 * SECOND);
    assert_eq!(tail, Tail::Finished);
    match server_events(&bytes).as_slice() {
        [WsEvent::Close { code, .. }] => assert_eq!(*code, Some(ws::close::GOING_AWAY)),
        other => panic!("expected a Close frame, got {other:?}"),
    }
    let ended: Vec<(Kind, RequestId, Bytes)> = s
        .gateway
        .take()
        .into_iter()
        .map(|m| (m.kind, m.request, m.key))
        .collect();
    assert_eq!(
        ended,
        vec![
            (Kind::Unsubscribe, 1, Bytes::from_static(b"a")),
            (Kind::Unsubscribe, 2, Bytes::from_static(b"b")),
        ]
    );
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );
    assert!(s.carrier.is_done());
}

#[test]
fn a_websocket_message_that_is_not_a_gateway_message_closes_it() {
    let mut s = Server::new();
    s.send(upgrade_request());
    assert_eq!(s.text(), switching_protocols());
    let mut text = Vec::new();
    ws::encode_message(&mut text, b"hello", false, Some(MASK));
    s.send(&text);
    let (bytes, tail) = s.recv();
    assert_eq!(tail, Tail::Finished);
    assert_eq!(
        server_events(&bytes),
        vec![WsEvent::Close {
            code: Some(1003),
            reason: "messages must be binary".to_string()
        }]
    );
    assert!(s.carrier.is_done());
}

#[test]
fn an_upgrade_the_server_cannot_do_is_told_what_it_can() {
    let mut s = Server::new();
    s.send(upgrade_request().replace("Sec-WebSocket-Version: 13", "Sec-WebSocket-Version: 8"));
    let text = s.text();
    let (head, body) = text.split_once("\r\n\r\n").expect("a head and a body");
    assert_eq!(
        head,
        format!(
            "HTTP/1.1 426 Upgrade Required\r\ncontent-type: application/json\r\n\
             upgrade: websocket\r\nsec-websocket-version: 13\r\n\
             {DATE}content-length: {}\r\nconnection: Upgrade",
            body.len()
        )
    );
    assert!(body.starts_with("{\"error\":\"upgraderequired\""));

    // The connection is still an HTTP connection.
    s.send("GET /healthz HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert!(s.text().ends_with("\r\n\r\nok"));

    // An ordinary request to the WebSocket's address is told the same.
    s.send("GET /ws HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert!(s.text().starts_with("HTTP/1.1 426 Upgrade Required\r\n"));
}

#[test]
fn pipelined_requests_wait_their_turn() {
    let mut s = Server::new();
    s.send(
        "POST /c/first HTTP/1.1\r\nHost: example.org\r\nContent-Length: 1\r\n\r\na\
         GET /healthz HTTP/1.1\r\nHost: example.org\r\n\r\n\
         POST /c/second HTTP/1.1\r\nHost: example.org\r\nContent-Length: 1\r\n\r\nb",
    );
    // Only the first has been looked at.
    assert_eq!(
        s.gateway.take(),
        vec![Message::command(1, "first", "", "a")]
    );
    assert_eq!(s.text(), "");

    s.reply(
        1,
        Reply::Accepted {
            position: at(0, 1),
            body: Bytes::from_static(b"one"),
        },
    );
    // Its response, the health check behind it, and the second command is
    // on its way to the gateway.
    let text = s.text();
    let health = text
        .find("\r\n\r\nok")
        .expect("the health check is answered");
    let first = text
        .find("\r\n\r\none")
        .expect("the first command is answered");
    assert!(first < health);
    assert_eq!(text.matches("HTTP/1.1 200 OK").count(), 2);
    assert_eq!(
        s.gateway.take(),
        vec![Message::command(2, "second", "", "b")]
    );

    s.reply(
        2,
        Reply::Accepted {
            position: at(0, 2),
            body: Bytes::from_static(b"two"),
        },
    );
    assert!(s.text().ends_with("\r\n\r\ntwo"));
}

#[test]
fn a_blob_may_be_larger_than_any_other_body() {
    let mut s = Server::new();
    // More than an ordinary body may be, declared up front.
    let size = (1 << 20) + 4096;
    s.send(format!(
        "POST /blobs HTTP/1.1\r\nHost: example.org\r\nContent-Length: {size}\r\n\r\n"
    ));
    let content: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut rest = &content[..];
    while !rest.is_empty() {
        let n = s
            .client
            .write(StreamId::SINGLE, rest)
            .expect("the connection is open");
        rest = &rest[n..];
        s.drive();
    }
    assert_eq!(s.gateway.stored.len(), 1);
    assert_eq!(s.gateway.stored[0].0, 1);
    assert_eq!(&s.gateway.stored[0].1[..], &content[..]);

    let blob = BlobRef {
        hash: [0xab; 32],
        len: size as u64,
    };
    s.reply(1, Reply::BlobStored { blob });
    let id = format!("{}-{size}", "ab".repeat(32));
    let body = format!(
        "{{\"blob\":\"{}\",\"len\":{size},\"id\":\"{id}\"}}",
        "ab".repeat(32)
    );
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 201 Created\r\ncontent-type: application/json\r\nlocation: /blobs/{id}\r\n\
             {DATE}content-length: {}\r\n\r\n{body}",
            body.len()
        )
    );

    // And read back.
    s.send(format!(
        "GET /blobs/{id} HTTP/1.1\r\nHost: example.org\r\n\r\n"
    ));
    assert_eq!(s.gateway.loaded, vec![(2, blob)]);
    s.reply(
        2,
        Reply::Blob {
            blob,
            body: Bytes::from_static(b"the bytes"),
        },
    );
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\n\
             {DATE}content-length: 9\r\n\r\nthe bytes"
        )
    );

    // A command of that size is turned away before its body is read.
    s.send(format!(
        "POST /c/open HTTP/1.1\r\nHost: example.org\r\nContent-Length: {size}\r\n\r\n"
    ));
    let (bytes, tail) = s.recv();
    assert!(String::from_utf8_lossy(&bytes).starts_with("HTTP/1.1 413 Content Too Large\r\n"));
    assert_eq!(tail, Tail::Finished);
    assert!(s.gateway.messages.is_empty());
}

#[test]
fn early_data_is_marked_and_cannot_open_a_websocket() {
    let mut s = Server::new();
    s.server.set_early(true);
    s.send("POST /c/open HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n");
    let messages = s.gateway.take();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].early);
    assert!(!messages[0].safe_to_repeat());
    // The gateway decides what may run early; here it says no.
    s.reply(
        1,
        Reply::Refused(Refusal::new(
            RefusalCode::TooEarly,
            "wait for the handshake",
        )),
    );
    assert!(s.text().starts_with("HTTP/1.1 425 Too Early\r\n"));

    s.send(upgrade_request());
    let text = s.text();
    assert!(text.starts_with("HTTP/1.1 425 Too Early\r\n"), "{text}");
    assert_eq!(s.handler().open_exchanges(), 0);

    // Once the handshake is over, the same requests are ordinary.
    s.server.set_early(false);
    s.send("POST /c/open HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n");
    assert!(!s.gateway.take()[0].early);
    s.reply(2, Reply::Signalled);
    assert!(s.text().starts_with("HTTP/1.1 202 Accepted\r\n"));
    s.send(upgrade_request());
    assert_eq!(s.text(), switching_protocols());
}

#[test]
fn the_alternative_service_is_advertised_on_ordinary_responses() {
    let config = H1Config {
        alt_svc: Some("h3=\":443\"; ma=3600".to_string()),
        ..H1Config::default()
    };
    let mut s = Server::with(WebLimits::default(), config);
    s.send("GET /healthz HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert_eq!(
        s.text(),
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain; charset=utf-8\r\n\
             {DATE}alt-svc: h3=\":443\"; ma=3600\r\ncontent-length: 2\r\n\r\nok"
        )
    );
}

#[test]
fn a_slow_reader_of_events_is_dropped_and_its_subscription_ended() {
    let config = H1Config {
        max_pending_output: 4096,
        ..H1Config::default()
    };
    let mut s = Server::with(WebLimits::default(), config);
    s.send("GET /sub?key=room HTTP/1.1\r\nHost: example.org\r\nAccept: text/event-stream\r\n\r\n");
    s.reply(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(0, 0)),
        },
    );
    assert!(s.text().starts_with("HTTP/1.1 200 OK\r\n"));
    s.gateway.take();

    // The client stops reading while pushes keep coming.
    s.server.set_window(256);
    let body = Bytes::from(vec![b'x'; 1000]);
    let mut pushes = 0;
    while !s.carrier.is_done() {
        pushes += 1;
        assert!(pushes < 100, "the carrier never gave up on the reader");
        let push = Reply::Push {
            topic: Bytes::new(),
            place: zr_core::Place::whole(at(0, pushes)),
            body: body.clone(),
        };
        s.reply(1, push);
    }
    assert_eq!(s.gateway.take(), vec![Message::unsubscribe(1, "room")]);
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );
}

#[test]
fn a_slow_reader_of_a_websocket_is_dropped_and_its_subscriptions_ended() {
    let config = H1Config {
        max_pending_output: 4096,
        ..H1Config::default()
    };
    let mut s = Server::with(WebLimits::default(), config);
    s.send(upgrade_request());
    assert_eq!(s.text(), switching_protocols());
    s.send(message_frame(&Message::subscribe(1, "room")));
    s.send(message_frame(&Message::query(2, "q", "k", "")));
    assert_eq!(s.gateway.take().len(), 2);

    // The client stops reading while pushes keep coming.
    s.server.set_window(256);
    let body = Bytes::from(vec![b'x'; 1000]);
    let mut pushes = 0;
    while !s.carrier.is_done() {
        pushes += 1;
        assert!(pushes < 100, "the carrier never gave up on the reader");
        let push = Reply::Push {
            topic: Bytes::new(),
            place: zr_core::Place::whole(at(0, pushes)),
            body: body.clone(),
        };
        s.reply(1, push);
    }
    assert_eq!(
        s.gateway.take(),
        vec![Message::unsubscribe(1, "room").with_credential("t0ken")]
    );
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );
    // The answer to the query has nowhere to go.
    s.reply(
        2,
        Reply::Answer {
            position: at(0, 1),
            body: Bytes::new(),
        },
    );
    assert!(s.gateway.messages.is_empty());
}

/// A client that does one of everything on one connection, without waiting
/// for any answer before it sends the next thing.
fn session() -> Vec<u8> {
    let requests = [
        "POST /c/open?key=acct-1 HTTP/1.1\r\nHost: example.org\r\nContent-Length: 7\r\n\r\npayload",
        "GET /q/balance?key=acct-1&p=%7B%7D&after=2:9 HTTP/1.1\r\nHost: example.org\r\n\r\n",
        "POST /q/search HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n\
         3\r\nnee\r\n3\r\ndle\r\n0\r\n\r\n",
        "POST /blobs HTTP/1.1\r\nHost: example.org\r\nContent-Length: 4\r\n\r\nblob",
        "GET /sub?key=room HTTP/1.1\r\nHost: example.org\r\nAccept: text/event-stream\r\n\r\n",
    ];
    let mut bytes: Vec<u8> = requests.concat().into_bytes();
    bytes.extend_from_slice(upgrade_request().as_bytes());
    bytes.extend_from_slice(&message_frame(&Message::subscribe(1, "room")));
    bytes.extend_from_slice(&message_frame(&Message::command(2, "open", "k", "p")));
    bytes.extend_from_slice(&client_close(Some(1000), ""));
    bytes
}

#[test]
fn a_whole_session_on_one_connection() {
    let mut s = Server::new();
    s.send(session());
    let mut read = Vec::new();
    let mut answer = |s: &mut Server, request: RequestId, reply: Reply| {
        s.reply(request, reply);
        let (bytes, tail) = s.recv();
        read.extend_from_slice(&bytes);
        tail
    };
    let position = at(0, 1);

    assert_eq!(
        s.gateway.take(),
        vec![Message::command(1, "open", "acct-1", "payload")]
    );
    let accepted = Reply::Accepted {
        position,
        body: Bytes::from_static(b"one"),
    };
    assert_eq!(answer(&mut s, 1, accepted), Tail::Open);

    let asked = s.gateway.take();
    assert_eq!(
        (asked.len(), asked[0].kind, asked[0].request),
        (1, Kind::Query, 2)
    );
    let answered = Reply::Answer {
        position,
        body: Bytes::from_static(b"two"),
    };
    assert_eq!(answer(&mut s, 2, answered), Tail::Open);

    assert_eq!(
        s.gateway.take(),
        vec![Message::query(3, "search", "", "needle")]
    );
    let answered = Reply::Answer {
        position,
        body: Bytes::from_static(b"three"),
    };
    assert_eq!(answer(&mut s, 3, answered), Tail::Open);

    assert_eq!(
        std::mem::take(&mut s.gateway.stored),
        vec![(4, Bytes::from_static(b"blob"))]
    );
    let stored = Reply::BlobStored {
        blob: BlobRef {
            hash: [1; 32],
            len: 4,
        },
    };
    assert_eq!(answer(&mut s, 4, stored), Tail::Open);

    assert_eq!(s.gateway.take(), vec![Message::subscribe(5, "room")]);
    assert_eq!(
        answer(
            &mut s,
            5,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(position)
            }
        ),
        Tail::Open
    );
    let push = Reply::Push {
        topic: Bytes::new(),
        place: zr_core::Place::whole(position),
        body: Bytes::from_static(b"four"),
    };
    assert_eq!(answer(&mut s, 5, push), Tail::Open);
    // The event stream ends, and what the client sent behind it is read:
    // the upgrade, both messages and the Close, which ends the connection.
    let lagged = Reply::Lagged {
        topic: Bytes::new(),
        position,
    };
    assert_eq!(answer(&mut s, 5, lagged), Tail::Finished);

    let asked: Vec<(Kind, RequestId)> = s
        .gateway
        .take()
        .iter()
        .map(|m| (m.kind, m.request))
        .collect();
    assert_eq!(
        asked,
        vec![
            (Kind::Subscribe, 6),
            (Kind::Command, 7),
            (Kind::Unsubscribe, 6)
        ]
    );
    assert!(s.carrier.is_done());
    assert_eq!(
        (s.handler().open_exchanges(), s.handler().open_requests()),
        (0, 0)
    );

    // What the client read, in the order it asked.
    let text = String::from_utf8_lossy(&read).to_string();
    let found: Vec<usize> = [
        "\r\n\r\none",
        "\r\n\r\ntwo",
        "\r\n\r\nthree",
        "HTTP/1.1 201 Created\r\n",
        "content-type: text/event-stream\r\n",
        "data: four\n\n",
        "event: lagged\n",
        "\r\n0\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n",
    ]
    .iter()
    .map(|part| {
        text.find(part)
            .unwrap_or_else(|| panic!("{part:?} is missing from {text:?}"))
    })
    .collect();
    assert!(found.windows(2).all(|pair| pair[0] < pair[1]), "{found:?}");
    // It ends with the echo of the client's Close.
    assert!(read.ends_with(&[0x88, 0x02, 0x03, 0xe8]));
}

/// Answers everything the gateway has been asked the way an application
/// would, until nothing more is asked, and returns what the client read
/// meanwhile and how its last read ended.
fn serve(s: &mut Server) -> (Vec<u8>, Tail) {
    let (mut read, mut tail) = s.recv();
    loop {
        let messages = s.gateway.take();
        let stored = std::mem::take(&mut s.gateway.stored);
        if messages.is_empty() && stored.is_empty() {
            return (read, tail);
        }
        let position = at(0, 1);
        for message in messages {
            let request = message.request;
            match message.kind {
                Kind::Command => {
                    let body = Bytes::from_static(b"done");
                    s.reply(request, Reply::Accepted { position, body });
                }
                Kind::Query => {
                    let body = Bytes::from_static(b"answer");
                    s.reply(request, Reply::Answer { position, body });
                }
                Kind::Signal => s.reply(request, Reply::Signalled),
                // A subscription is confirmed and then lost, so that the
                // client's next request gets its turn.
                Kind::Subscribe => {
                    s.reply(
                        request,
                        Reply::Subscribed {
                            mark: zr_core::Mark::whole(position),
                        },
                    );
                    let topic = Bytes::new();
                    s.reply(request, Reply::Lagged { topic, position });
                }
                Kind::Unsubscribe => s.reply(request, Reply::Unsubscribed),
                Kind::WaitDurable | Kind::Boundaries => unreachable!("not sent over HTTP"),
            }
        }
        for (request, data) in stored {
            let blob = BlobRef {
                hash: [1; 32],
                len: data.len() as u64,
            };
            s.reply(request, Reply::BlobStored { blob });
        }
        let (more, end) = s.recv();
        read.extend_from_slice(&more);
        tail = end;
    }
}

#[test]
fn every_truncation_of_a_session_is_safe() {
    let bytes = session();
    let mut before: Vec<u8> = Vec::new();
    for cut in 0..=bytes.len() {
        let mut s = Server::new();
        s.send(&bytes[..cut]);
        let (read, tail) = serve(&mut s);
        let whole = cut == bytes.len();
        if whole {
            // The client's Close ends the WebSocket there and then: the
            // replies it did not wait for are not sent after it.
            let switched = b"sec-websocket-protocol: zr.v1\r\n\r\n";
            let http = before
                .windows(switched.len())
                .position(|window| window == switched)
                .expect("the WebSocket was opened")
                + switched.len();
            assert_eq!(read[..http], before[..http]);
            assert_eq!(read[http..], [0x88, 0x02, 0x03, 0xe8]);
            assert_eq!(
                String::from_utf8_lossy(&read).matches("HTTP/1.1 ").count(),
                6
            );
        } else {
            // Sending more never changes what was already answered.
            assert!(
                read.starts_with(&before),
                "cut at {cut}: {:?} does not begin with {:?}",
                String::from_utf8_lossy(&read),
                String::from_utf8_lossy(&before)
            );
            before = read;
        }
        // Only the whole session ends the connection.
        assert_eq!(tail == Tail::Finished, whole, "cut at {cut}");
        assert_eq!(s.carrier.is_done(), whole, "cut at {cut}");

        // The client goes away wherever it had got to.
        s.client.close(0, b"");
        s.drive();
        assert!(s.carrier.is_done(), "cut at {cut}");
        assert_eq!(s.carrier.next_timeout(), None, "cut at {cut}");
        assert_eq!(
            (s.handler().open_exchanges(), s.handler().open_requests()),
            (0, 0),
            "cut at {cut}"
        );
    }
    // One byte short of the client's Close, everything had been answered:
    // five responses, the upgrade, and three replies on the WebSocket.
    let text = String::from_utf8_lossy(&before).to_string();
    assert_eq!(text.matches("HTTP/1.1 ").count(), 6, "{text:?}");
    let frames = &before[text.find("zr.v1\r\n\r\n").expect("the upgrade") + 9..];
    assert_eq!(server_events(frames).len(), 3);
}

#[test]
fn damaged_sessions_never_panic_and_leave_nothing_behind() {
    let bytes = session();

    let replies = |n: u64| match n % 7 {
        0 => Reply::Accepted {
            position: at(0, n),
            body: Bytes::from_static(b"ok"),
        },
        1 => Reply::Answer {
            position: at(0, n),
            body: Bytes::from_static(b"answer"),
        },
        2 => Reply::Subscribed {
            mark: zr_core::Mark::whole(at(0, n)),
        },
        3 => Reply::Push {
            topic: Bytes::new(),
            place: zr_core::Place::whole(at(0, n)),
            body: Bytes::from_static(b"p"),
        },
        4 => Reply::Lagged {
            topic: Bytes::new(),
            position: at(0, n),
        },
        5 => Reply::BlobStored {
            blob: BlobRef {
                hash: [1; 32],
                len: 4,
            },
        },
        _ => Reply::Refused(Refusal::overloaded(10)),
    };

    let mut rng = Rng(0x00c0_ffee_1234_5678);
    for round in 0..1500u64 {
        let mut damaged = bytes.clone();
        // Every third round is the session as it is.
        if round % 3 != 0 {
            for _ in 0..1 + rng.below(3) {
                let at = rng.below(damaged.len());
                match rng.below(4) {
                    0 => damaged[at] = rng.next() as u8,
                    1 => {
                        damaged.remove(at);
                    }
                    2 => damaged.insert(at, rng.next() as u8),
                    _ => damaged.truncate(at.max(1)),
                }
            }
        }
        let mut s = Server::new();
        let mut rest = &damaged[..];
        let mut steps = 0;
        while !rest.is_empty() && !s.carrier.is_done() {
            steps += 1;
            assert!(steps < 10_000, "round {round} does not end");
            let take = (1 + rng.below(120)).min(rest.len());
            match s.client.write(StreamId::SINGLE, &rest[..take]) {
                Ok(n) => rest = &rest[n..],
                Err(_) => break,
            }
            s.drive();
            // The gateway answers whatever it was asked, in some way.
            for message in s.gateway.take() {
                s.reply(message.request, replies(rng.next()));
            }
            for (request, _) in std::mem::take(&mut s.gateway.stored) {
                s.reply(request, replies(rng.next()));
            }
            let _ = s.recv();
            s.now += rng.below(3) as u64 * SECOND;
        }
        // The client goes away, whatever state that leaves things in.
        s.client.close(0, b"");
        s.drive();
        assert!(s.carrier.is_done(), "round {round}");
        assert_eq!(s.carrier.next_timeout(), None, "round {round}");
        assert_eq!(
            (s.handler().open_exchanges(), s.handler().open_requests()),
            (0, 0),
            "round {round}"
        );
    }
}
