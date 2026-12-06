//! The handler and the plain binding against a recording gateway: every
//! route, every reply and every refusal, the step loop, and the limits.

mod support;

use std::sync::Arc;

use bytes::Bytes;
use support::*;
use zero_rs_web::{Router, WebLimits};
use zr_core::{BlobRef, IdemKey, Refusal, RefusalCode};
use zr_gateway::{BLOB_LOAD, BLOB_STORE, ConnInfo, Kind, Message, Reply};
use zr_http::{
    EventStream, HttpBinding, HttpHandler, HttpRequest, HttpResponse, State, Step, Version,
};

const REFUSALS: [(RefusalCode, u16, &str); 12] = [
    (RefusalCode::Overloaded, 503, "overloaded"),
    (RefusalCode::Stopped, 503, "stopped"),
    (RefusalCode::Unauthorized, 401, "unauthorized"),
    (RefusalCode::Forbidden, 403, "forbidden"),
    (RefusalCode::TooLarge, 413, "toolarge"),
    (RefusalCode::BadMessage, 400, "badmessage"),
    (RefusalCode::TooEarly, 425, "tooearly"),
    (RefusalCode::RateLimited, 429, "ratelimited"),
    (RefusalCode::NotFound, 404, "notfound"),
    (RefusalCode::Unsupported, 501, "unsupported"),
    (RefusalCode::ShuttingDown, 503, "shuttingdown"),
    (RefusalCode::Internal, 500, "internal"),
];

const BLOB: BlobRef = BlobRef {
    hash: [0xc4; 32],
    len: 12,
};

fn blob_id() -> String {
    format!("{}-12", "c4".repeat(32))
}

/// A binding that runs the calls named in the path one after another, the
/// way a batch protocol does, and answers with what each one came to.
struct Batch;

/// What a batch has left to do and what it has done.
struct Progress {
    left: Vec<String>,
    done: Vec<String>,
}

impl Batch {
    fn next(mut progress: Progress) -> Step {
        let Some(call) = progress.left.pop() else {
            return Step::Respond(HttpResponse::text(200, progress.done.join(",")));
        };
        let state: State = Box::new(progress);
        match call.as_str() {
            "query" => Step::Submit {
                message: Message::query(0, "q", "k", "ask"),
                state,
            },
            "command" => Step::Submit {
                message: Message::command(0, "c", "k", "do"),
                state,
            },
            "judge" => Step::Judge {
                message: Message::query(0, "zr.judge", "", "").with_credential("t0ken"),
                state,
            },
            "store" => Step::StoreBlob {
                data: Bytes::from_static(b"blob content"),
                credential: Bytes::new(),
                state,
            },
            "load" => Step::LoadBlob {
                blob: BLOB,
                credential: Bytes::new(),
                state,
            },
            "subscribe" => Step::Submit {
                message: Message::subscribe(0, "k").with_credential("t"),
                state,
            },
            "events" => Step::Events {
                messages: vec![Message::subscribe(0, "k")],
                stream: EventStream::new("push"),
            },
            "bad-events" => Step::Events {
                messages: vec![Message::query(0, "q", "k", "")],
                stream: EventStream::new("push"),
            },
            other => Step::Respond(HttpResponse::text(500, format!("unknown call {other}"))),
        }
    }
}

impl HttpBinding for Batch {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.path_str().starts_with("/batch/")
    }

    fn start(&self, request: HttpRequest, _conn: &ConnInfo) -> Step {
        let calls = &request.path_str()["/batch/".len()..];
        let left = calls.split(',').rev().map(str::to_string).collect();
        Batch::next(Progress {
            left,
            done: Vec::new(),
        })
    }

    fn resume(&self, state: State, reply: Reply) -> Step {
        let mut progress = *state.downcast::<Progress>().expect("the state of a batch");
        progress.done.push(match reply {
            Reply::Answer { .. } => "answer".to_string(),
            Reply::Accepted { .. } => "accepted".to_string(),
            Reply::BlobStored { .. } => "stored".to_string(),
            Reply::Blob { .. } => "blob".to_string(),
            Reply::Subscribed { .. } => "subscribed".to_string(),
            Reply::Refused(refusal) => format!("refused:{:?}", refusal.code),
            other => format!("{other:?}"),
        });
        Batch::next(progress)
    }
}

fn batch() -> Fixture {
    Fixture::with(Router::new().mount(Arc::new(Batch)), WebLimits::default())
}

/// A binding that asks again every time it is refused.
struct Stubborn;

impl HttpBinding for Stubborn {
    fn matches(&self, _head: &HttpRequest) -> bool {
        true
    }

    fn start(&self, _request: HttpRequest, _conn: &ConnInfo) -> Step {
        Step::Submit {
            message: Message::query(0, "q", "k", ""),
            state: Box::new(0u32),
        }
    }

    fn resume(&self, state: State, reply: Reply) -> Step {
        let tries = *state.downcast::<u32>().expect("a count of tries");
        match reply {
            Reply::Refused(_) => Step::Submit {
                message: Message::query(0, "q", "k", ""),
                state: Box::new(tries + 1),
            },
            _ => Step::Respond(HttpResponse::text(200, format!("after {tries} refusals"))),
        }
    }
}

/// A binding that answers with what it was told about the connection, and
/// names no body limit.
struct Whoami(&'static str);

impl HttpBinding for Whoami {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.path_str().starts_with(self.0)
    }

    fn start(&self, request: HttpRequest, conn: &ConnInfo) -> Step {
        let body = format!(
            "{} sees {} on connection {}",
            self.0,
            request.path_str(),
            conn.id
        );
        Step::Respond(HttpResponse::text(200, body))
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        Step::Respond(HttpResponse::new(500))
    }
}

#[test]
fn a_command_goes_to_the_gateway_and_its_reply_comes_back() {
    let mut f = Fixture::plain();
    let request = with(
        post("/c/open?key=acct-1", b"{\"owner\":\"ann\"}"),
        &[
            ("authorization", "Bearer s3cret"),
            ("idempotency-key", "000000000000000000000000000000aa"),
        ],
    );
    assert!(f.request(1, request).is_empty());
    let expected = Message::command(1, "open", "acct-1", &b"{\"owner\":\"ann\"}"[..])
        .with_credential("s3cret")
        .with_idem(IdemKey(0xaa));
    assert_eq!(f.gateway.take(), vec![expected]);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );
    assert_eq!(f.handler.next_timeout(), None);

    let reply = Reply::Accepted {
        position: at(2, 9),
        body: Bytes::from_static(b"opened"),
    };
    let response = only_response(f.reply(1, reply), 1);
    assert_eq!(response.status, 200);
    assert_eq!(field(&response, "zr-position"), Some("2:9"));
    assert_eq!(
        field(&response, "content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(text(&response), "opened");
    assert!(f.is_idle());
}

#[test]
fn a_command_the_application_turns_down_is_unprocessable() {
    let mut f = Fixture::plain();
    assert!(f.request(1, post("/c/open", b"x")).is_empty());
    let reply = Reply::Rejected {
        body: Bytes::from_static(b"insufficient funds"),
    };
    let response = only_response(f.reply(1, reply), 1);
    assert_eq!(response.status, 422);
    assert_eq!(text(&response), "insufficient funds");
    assert_eq!(field(&response, "zr-position"), None);
    assert!(f.is_idle());
}

#[test]
fn a_query_by_get_and_by_post() {
    let mut f = Fixture::plain();
    assert!(
        f.request(1, get("/q/balance?key=acct-1&p=%7B%7D&after=3:42"))
            .is_empty()
    );
    let mut expected = Message::query(1, "balance", "acct-1", "{}");
    expected.after = Some(zr_gateway::After::Position(at(3, 42)));
    assert_eq!(f.gateway.take(), vec![expected]);
    let reply = Reply::Answer {
        position: at(3, 50),
        body: Bytes::from_static(b"17"),
    };
    let response = only_response(f.reply(1, reply), 1);
    assert_eq!((response.status, text(&response)), (200, "17"));
    assert_eq!(field(&response, "zr-position"), Some("3:50"));

    let request = with(post("/q/search", b"needle"), &[("zr-key", "index-4")]);
    assert!(f.request(3, request).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::query(2, "search", "index-4", "needle")]
    );
    let reply = Reply::Answer {
        position: at(0, 1),
        body: Bytes::new(),
    };
    let response = only_response(f.reply(2, reply), 3);
    assert_eq!((response.status, text(&response)), (200, ""));
    assert!(f.is_idle());

    assert_eq!(
        only_response(f.request(5, get("/q/x?after=nonsense")), 5).status,
        400
    );
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn a_signal_is_accepted_when_it_has_been_passed_on() {
    let mut f = Fixture::plain();
    assert!(
        f.request(1, post("/s/typing?key=room-9", b"ann"))
            .is_empty()
    );
    assert_eq!(
        f.gateway.take(),
        vec![Message::signal(1, "typing", "room-9", "ann")]
    );
    let response = only_response(f.reply(1, Reply::Signalled), 1);
    assert_eq!(response.status, 202);
    assert!(response.body.is_empty());
    assert!(f.is_idle());
}

#[test]
fn a_blob_request_carries_its_bearer_credential_and_early_data_mark() {
    let mut f = Fixture::plain();
    let mut store = with(
        post("/blobs", b"blob content"),
        &[("authorization", "Bearer s3cret")],
    );
    store.early = true;
    assert!(f.request(1, store).is_empty());
    let load = with(
        get(&format!("/blobs/{}", blob_id())),
        &[("authorization", "Bearer other")],
    );
    assert!(f.request(3, load).is_empty());
    let asks: Vec<_> = f
        .gateway
        .blob_asks
        .iter()
        .map(|m| {
            (
                m.kind,
                m.name_str().to_string(),
                m.credential.clone(),
                m.early,
            )
        })
        .collect();
    assert_eq!(
        asks,
        vec![
            (
                Kind::Command,
                BLOB_STORE.to_string(),
                Bytes::from_static(b"s3cret"),
                true
            ),
            (
                Kind::Query,
                BLOB_LOAD.to_string(),
                Bytes::from_static(b"other"),
                false
            ),
        ]
    );
}

#[test]
fn a_blob_is_stored_and_read_back() {
    let mut f = Fixture::plain();
    assert!(f.request(1, post("/blobs", b"blob content")).is_empty());
    assert_eq!(
        f.gateway.stored,
        vec![(1, Bytes::from_static(b"blob content"))]
    );
    let created = only_response(f.reply(1, Reply::BlobStored { blob: BLOB }), 1);
    assert_eq!(created.status, 201);
    assert_eq!(field(&created, "content-type"), Some("application/json"));
    assert_eq!(
        text(&created),
        format!(
            "{{\"blob\":\"{}\",\"len\":12,\"id\":\"{}\"}}",
            "c4".repeat(32),
            blob_id()
        )
    );
    assert_eq!(
        field(&created, "location"),
        Some(format!("/blobs/{}", blob_id()).as_str())
    );

    assert!(
        f.request(3, get(&format!("/blobs/{}", blob_id())))
            .is_empty()
    );
    assert_eq!(f.gateway.loaded, vec![(2, BLOB)]);
    let reply = Reply::Blob {
        blob: BLOB,
        body: Bytes::from_static(b"blob content"),
    };
    let loaded = only_response(f.reply(2, reply), 3);
    assert_eq!((loaded.status, text(&loaded)), (200, "blob content"));
    assert_eq!(
        field(&loaded, "content-type"),
        Some("application/octet-stream")
    );
    assert!(f.is_idle());
    assert!(f.gateway.messages.is_empty());

    let missing = Refusal::new(RefusalCode::NotFound, "no such blob");
    assert!(
        f.request(5, get(&format!("/blobs/{}", blob_id())))
            .is_empty()
    );
    assert_eq!(
        only_response(f.reply(3, Reply::Refused(missing)), 5).status,
        404
    );
    assert_eq!(
        only_response(f.request(7, get("/blobs/short-1")), 7).status,
        400
    );
}

#[test]
fn health_needs_no_gateway() {
    let mut f = Fixture::plain();
    let response = only_response(f.request(1, get("/healthz")), 1);
    assert_eq!((response.status, text(&response)), (200, "ok"));
    assert_eq!(
        field(&response, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}

#[test]
fn every_refusal_that_arrives_as_a_reply_has_its_response() {
    for (code, status, name) in REFUSALS {
        let mut f = Fixture::plain();
        assert!(f.request(1, post("/c/x", b"")).is_empty());
        let refusal = Refusal {
            code,
            retry_after_ms: 2500,
            detail: "say \"why\"\n".to_string(),
            leader: None,
            incarnation: None,
            boundary: None,
        };
        let response = only_response(f.reply(1, Reply::Refused(refusal)), 1);
        assert_eq!(response.status, status, "{code:?}");
        assert_eq!(field(&response, "content-type"), Some("application/json"));
        assert_eq!(
            text(&response),
            format!("{{\"error\":\"{name}\",\"detail\":\"say \\\"why\\\"\\n\"}}")
        );
        let unauthorized = code == RefusalCode::Unauthorized;
        assert_eq!(
            field(&response, "www-authenticate"),
            unauthorized.then_some("Bearer")
        );
        assert_eq!(
            field(&response, "retry-after"),
            (!unauthorized).then_some("3")
        );
        assert_eq!(
            field(&response, "zr-retry-after-ms"),
            (!unauthorized).then_some("2500")
        );
        assert!(f.is_idle());
    }
}

#[test]
fn a_refusal_without_a_hint_says_when_to_retry_only_where_it_must() {
    for (code, _, _) in REFUSALS {
        let mut f = Fixture::plain();
        assert!(f.request(1, get("/q/x")).is_empty());
        let response = only_response(f.reply(1, Reply::Refused(Refusal::new(code, ""))), 1);
        let (retry, millis) = match code {
            RefusalCode::Overloaded => (Some("1"), Some("0")),
            RefusalCode::RateLimited => (Some("1"), None),
            _ => (None, None),
        };
        assert_eq!(field(&response, "retry-after"), retry, "{code:?}");
        assert_eq!(field(&response, "zr-retry-after-ms"), millis, "{code:?}");
    }
}

#[test]
fn every_refusal_known_at_once_has_its_response() {
    let blob = format!("/blobs/{}", blob_id());
    for (code, status, name) in REFUSALS {
        let routes = [
            post("/c/x", b"p"),
            get("/q/x"),
            post("/q/x", b"p"),
            post("/s/x", b""),
            post("/blobs", b"data"),
            get(&blob),
        ];
        for request in routes {
            let mut f = Fixture::plain();
            f.gateway.refuse.push_back(Refusal::new(code, "no"));
            let what = format!(
                "{code:?} for {} {}",
                request.method_str(),
                request.path_str()
            );
            let response = only_response(f.request(1, request), 1);
            assert_eq!(response.status, status, "{what}");
            assert_eq!(
                text(&response),
                format!("{{\"error\":\"{name}\",\"detail\":\"no\"}}")
            );
            assert!(f.gateway.refuse.is_empty(), "{what}");
            assert!(f.gateway.messages.is_empty());
            assert!(f.gateway.stored.is_empty() && f.gateway.loaded.is_empty());
            assert!(f.is_idle(), "{what}");
        }
    }
}

#[test]
fn a_request_no_binding_handles_is_not_found() {
    let not_found = "{\"error\":\"notfound\",\"detail\":\"no such resource\"}";
    let mut f = Fixture::with(Router::new(), WebLimits::default());
    let response = only_response(f.request(1, get("/healthz")), 1);
    assert_eq!((response.status, text(&response)), (404, not_found));
    assert_eq!(field(&response, "content-type"), Some("application/json"));

    let mut f = Fixture::plain();
    for target in [
        "/",
        "/nothing",
        "/c",
        "/healthz/",
        "/sub/x",
        "/C/open",
        "/blob",
    ] {
        let response = only_response(f.request(1, post(target, b"x")), 1);
        assert_eq!(
            (response.status, text(&response)),
            (404, not_found),
            "{target}"
        );
    }
    // A name is needed.
    assert_eq!(only_response(f.request(1, post("/c/", b"")), 1).status, 404);
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}

#[test]
fn a_wrong_method_is_told_which_are_right() {
    let mut f = Fixture::plain();
    for (method, target, allow) in [
        ("GET", "/c/open", "POST"),
        ("DELETE", "/q/balance", "GET, HEAD, POST"),
        ("PUT", "/s/typing", "POST"),
        ("POST", "/sub?key=k", "GET"),
        ("POST", "/ws", "GET"),
        ("GET", "/blobs", "POST"),
        ("DELETE", "/blobs/abc", "GET, HEAD"),
        ("POST", "/healthz", "GET, HEAD"),
    ] {
        let response = only_response(f.request(1, http(method, target)), 1);
        assert_eq!(response.status, 405, "{method} {target}");
        assert_eq!(field(&response, "allow"), Some(allow), "{method} {target}");
        assert!(text(&response).starts_with("{\"error\":\"methodnotallowed\""));
    }
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}

#[test]
fn head_is_accepted_where_get_is() {
    let mut f = Fixture::plain();
    assert_eq!(
        only_response(f.request(1, http("HEAD", "/healthz")), 1).status,
        200
    );
    assert!(f.request(3, http("HEAD", "/q/balance?p=x")).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::query(1, "balance", "", "x")]
    );
    assert!(
        f.request(5, http("HEAD", &format!("/blobs/{}", blob_id())))
            .is_empty()
    );
    assert_eq!(f.gateway.loaded, vec![(2, BLOB)]);
}

#[test]
fn body_limits_come_from_the_binding_or_else_the_handler() {
    let f = Fixture::plain();
    assert_eq!(f.handler.body_limit(1, &post("/blobs", b"")), 16 << 20);
    assert_eq!(f.handler.body_limit(1, &post("/c/x", b"")), 1 << 20);
    assert_eq!(f.handler.body_limit(1, &post("/q/x", b"")), 1 << 20);

    let limits = WebLimits {
        max_body: 77,
        ..WebLimits::default()
    };
    // A request no binding handles.
    let f = Fixture::plain_with(limits.clone());
    assert_eq!(f.handler.body_limit(1, &post("/elsewhere", b"")), 77);
    assert_eq!(f.handler.body_limit(1, &post("/c/x", b"")), 1 << 20);
    // A binding that names no limit.
    let f = Fixture::with(Router::new().mount(Arc::new(Whoami("/"))), limits);
    assert_eq!(f.handler.body_limit(1, &post("/anything", b"")), 77);
}

#[test]
fn the_first_binding_that_matches_gets_the_request_and_the_connection() {
    let router = Router::new()
        .mount(Arc::new(Whoami("/a/b")))
        .mount(Arc::new(Whoami("/a")))
        .mount(Arc::new(zero_rs_web::PlainBinding::default()));
    let mut f = Fixture::with(router, WebLimits::default());
    let seen = |f: &mut Fixture, target: &str| {
        let response = only_response(f.request(1, get(target)), 1);
        (response.status, text(&response).to_string())
    };
    assert_eq!(
        seen(&mut f, "/a/b/c"),
        (200, "/a/b sees /a/b/c on connection 1".to_string())
    );
    assert_eq!(
        seen(&mut f, "/a/x"),
        (200, "/a sees /a/x on connection 1".to_string())
    );
    assert_eq!(seen(&mut f, "/healthz"), (200, "ok".to_string()));
    assert_eq!(seen(&mut f, "/b").0, 404);
}

#[test]
fn request_ids_are_the_connections_and_replies_find_their_exchange() {
    let mut f = Fixture::plain();
    for (stream, name) in [(1, "one"), (3, "two"), (5, "three")] {
        assert!(
            f.request(stream, post(&format!("/c/{name}"), b""))
                .is_empty()
        );
    }
    let ids: Vec<(u64, String)> = f
        .gateway
        .take()
        .iter()
        .map(|m| (m.request, m.name_str().to_string()))
        .collect();
    assert_eq!(
        ids,
        vec![
            (1, "one".to_string()),
            (2, "two".to_string()),
            (3, "three".to_string())
        ]
    );
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (3, 3)
    );

    let accepted = |body: &'static str| Reply::Accepted {
        position: at(0, 1),
        body: Bytes::from_static(body.as_bytes()),
    };
    assert_eq!(
        text(&only_response(f.reply(2, accepted("for two")), 3)),
        "for two"
    );
    assert_eq!(
        text(&only_response(f.reply(3, accepted("for three")), 5)),
        "for three"
    );
    assert_eq!(
        text(&only_response(f.reply(1, accepted("for one")), 1)),
        "for one"
    );
    assert!(f.is_idle());

    // Ids are not used again.
    assert!(f.request(7, post("/c/four", b"")).is_empty());
    assert_eq!(f.gateway.take()[0].request, 4);
}

#[test]
fn the_handler_is_the_same_under_every_http_version() {
    for version in [Version::H1, Version::H2, Version::H3] {
        let mut f = Fixture::plain();
        let mut request = HttpRequest::new(version, "POST", "/c/open?key=k");
        request.body = Bytes::from_static(b"p");
        assert!(f.request(4, request).is_empty());
        assert_eq!(
            f.gateway.take(),
            vec![Message::command(1, "open", "k", "p")]
        );
        let reply = Reply::Accepted {
            position: at(1, 1),
            body: Bytes::new(),
        };
        assert_eq!(only_response(f.reply(1, reply), 4).status, 200);
    }
}

#[test]
fn replies_nobody_waits_for_are_dropped() {
    let mut f = Fixture::plain();
    let reply = || Reply::Accepted {
        position: at(0, 1),
        body: Bytes::new(),
    };
    // Never asked.
    assert!(f.reply(1, reply()).is_empty());
    assert!(f.reply(u64::MAX, reply()).is_empty());
    // Answered twice.
    assert!(f.request(1, post("/c/x", b"")).is_empty());
    assert_eq!(only_response(f.reply(1, reply()), 1).status, 200);
    assert!(f.reply(1, reply()).is_empty());
    // The client went away first.
    assert!(f.request(3, post("/c/x", b"")).is_empty());
    f.closed(3);
    assert!(f.is_idle());
    assert!(f.reply(2, reply()).is_empty());
    // Going away twice, or from nothing, is nothing.
    f.closed(3);
    f.closed(99);
    assert_eq!(f.gateway.take().len(), 2);
    assert!(f.is_idle());
}

#[test]
fn a_stream_used_again_replaces_the_exchange_that_had_it() {
    let mut f = Fixture::plain();
    assert!(f.request(1, post("/c/first", b"")).is_empty());
    assert!(f.request(1, post("/c/second", b"")).is_empty());
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );
    assert!(f.reply(1, Reply::Signalled).is_empty());
    assert_eq!(only_response(f.reply(2, Reply::Signalled), 1).status, 202);
    assert!(f.is_idle());
}

#[test]
fn early_data_marks_every_message_of_the_exchange() {
    let mut f = Fixture::plain();
    let mut early = post("/c/x", b"");
    early.early = true;
    assert!(f.request(1, early).is_empty());
    assert!(f.request(3, post("/c/x", b"")).is_empty());
    let marks: Vec<bool> = f.gateway.take().iter().map(|m| m.early).collect();
    assert_eq!(marks, vec![true, false]);

    // Every step of an exchange that takes several.
    let mut f = batch();
    let mut early = get("/batch/query,command,query");
    early.early = true;
    assert!(f.request(1, early).is_empty());
    assert!(
        f.reply(
            1,
            Reply::Answer {
                position: at(0, 0),
                body: Bytes::new()
            }
        )
        .is_empty()
    );
    assert!(
        f.reply(
            2,
            Reply::Accepted {
                position: at(0, 1),
                body: Bytes::new()
            }
        )
        .is_empty()
    );
    let messages = f.gateway.take();
    assert_eq!(messages.len(), 3);
    assert!(messages.iter().all(|m| m.early));

    // The subscribe behind an event stream.
    let mut f = Fixture::plain();
    let mut early = subscribe_to("k");
    early.early = true;
    assert!(f.request(1, early).is_empty());
    assert!(f.gateway.take()[0].early);
}

#[test]
fn a_message_judged_takes_no_request_id_and_the_exchange_goes_on_at_once() {
    // Let through: the binding is told at once and goes on to its query,
    // which takes the first request id.
    let mut f = batch();
    assert!(f.request(1, get("/batch/judge,query")).is_empty());
    let judged = std::mem::take(&mut f.gateway.judged);
    assert_eq!(judged.len(), 1);
    assert_eq!(judged[0].name_str(), "zr.judge");
    assert_eq!(&judged[0].credential[..], b"t0ken");
    assert!(!judged[0].early);
    assert_eq!(f.gateway.take(), vec![Message::query(1, "q", "k", "ask")]);
    assert_eq!(f.handler.open_requests(), 1);
    let answer = Reply::Answer {
        position: at(0, 0),
        body: Bytes::new(),
    };
    let response = only_response(f.reply(1, answer), 1);
    assert_eq!(text(&response), "Signalled,answer");

    // Refused: the binding is told at once, and nothing is kept.
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Unauthorized, "who?"));
    let response = only_response(f.request(3, get("/batch/judge")), 3);
    assert_eq!(text(&response), "refused:Unauthorized");
    assert!(f.gateway.judged.is_empty());
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (0, 0)
    );

    // A request that came as early data is judged with the mark on, for a
    // check to see; judging it is not refusing it.
    let mut early = get("/batch/judge");
    early.early = true;
    let response = only_response(f.request(5, early), 5);
    assert_eq!(text(&response), "Signalled");
    assert!(f.gateway.judged[0].early);
}

#[test]
fn a_binding_can_take_several_steps() {
    let mut f = batch();
    assert!(
        f.request(1, get("/batch/query,command,store,load"))
            .is_empty()
    );
    assert_eq!(f.gateway.take(), vec![Message::query(1, "q", "k", "ask")]);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );

    assert!(
        f.reply(
            1,
            Reply::Answer {
                position: at(0, 0),
                body: Bytes::new()
            }
        )
        .is_empty()
    );
    assert_eq!(f.gateway.take(), vec![Message::command(2, "c", "k", "do")]);
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );

    assert!(
        f.reply(
            2,
            Reply::Accepted {
                position: at(0, 1),
                body: Bytes::new()
            }
        )
        .is_empty()
    );
    assert_eq!(
        f.gateway.stored,
        vec![(3, Bytes::from_static(b"blob content"))]
    );

    // A reply to a step that is over changes nothing.
    assert!(
        f.reply(
            1,
            Reply::Answer {
                position: at(0, 0),
                body: Bytes::new()
            }
        )
        .is_empty()
    );
    assert!(
        f.reply(2, Reply::Rejected { body: Bytes::new() })
            .is_empty()
    );

    assert!(f.reply(3, Reply::BlobStored { blob: BLOB }).is_empty());
    assert_eq!(f.gateway.loaded, vec![(4, BLOB)]);

    let reply = Reply::Blob {
        blob: BLOB,
        body: Bytes::from_static(b"blob content"),
    };
    let response = only_response(f.reply(4, reply), 1);
    assert_eq!(
        (response.status, text(&response)),
        (200, "answer,accepted,stored,blob")
    );
    assert!(f.is_idle());
}

#[test]
fn a_refusal_known_at_once_resumes_the_binding_at_once() {
    let mut f = batch();
    f.gateway.refuse.push_back(Refusal::overloaded(10));
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::Stopped, ""));
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::TooLarge, ""));
    // The query, the command and the first store are refused on the spot;
    // the second store is taken.
    assert!(
        f.request(1, get("/batch/query,command,store,store,load,query"))
            .is_empty()
    );
    assert!(f.gateway.messages.is_empty());
    assert_eq!(
        f.gateway.stored,
        vec![(4, Bytes::from_static(b"blob content"))]
    );
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (1, 1)
    );

    // The load is refused at once as well, and the last query is taken.
    f.gateway
        .refuse
        .push_back(Refusal::new(RefusalCode::NotFound, ""));
    assert!(f.reply(4, Reply::BlobStored { blob: BLOB }).is_empty());
    assert!(f.gateway.loaded.is_empty());
    assert_eq!(f.gateway.take(), vec![Message::query(6, "q", "k", "ask")]);

    let response = only_response(
        f.reply(
            6,
            Reply::Answer {
                position: at(0, 0),
                body: Bytes::new(),
            },
        ),
        1,
    );
    assert_eq!(
        text(&response),
        "refused:Overloaded,refused:Stopped,refused:TooLarge,stored,refused:NotFound,answer"
    );
    assert!(f.is_idle());
}

#[test]
fn every_step_can_be_refused_at_once() {
    let mut f = batch();
    for _ in 0..3 {
        f.gateway
            .refuse
            .push_back(Refusal::new(RefusalCode::ShuttingDown, ""));
    }
    let response = only_response(f.request(1, get("/batch/command,store,load")), 1);
    assert_eq!(
        text(&response),
        "refused:ShuttingDown,refused:ShuttingDown,refused:ShuttingDown"
    );
    assert!(f.is_idle());
}

#[test]
fn a_binding_that_never_gives_up_is_stopped() {
    let stubborn = || {
        Fixture::with(
            Router::new().mount(Arc::new(Stubborn)),
            WebLimits::default(),
        )
    };

    let mut f = stubborn();
    f.gateway
        .refuse
        .extend((0..5000).map(|_| Refusal::overloaded(1)));
    let response = only_response(f.request(1, get("/")), 1);
    assert_eq!(response.status, 500);
    assert_eq!(
        text(&response),
        "{\"error\":\"internal\",\"detail\":\"the request was given up after too many refusals in a row\"}"
    );
    assert_eq!(f.gateway.refuse.len(), 5000 - 1024);
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());

    // A binding that gets through in the end is left to.
    let mut f = stubborn();
    f.gateway
        .refuse
        .extend((0..1000).map(|_| Refusal::overloaded(1)));
    assert!(f.request(1, get("/")).is_empty());
    assert_eq!(f.gateway.take(), vec![Message::query(1001, "q", "k", "")]);
    let reply = Reply::Answer {
        position: at(0, 0),
        body: Bytes::new(),
    };
    assert_eq!(
        text(&only_response(f.reply(1001, reply), 1)),
        "after 1000 refusals"
    );
    assert!(f.is_idle());
}

#[test]
fn the_exchange_table_is_bounded() {
    let limits = WebLimits {
        max_exchanges: 2,
        ..WebLimits::default()
    };
    let mut f = Fixture::plain_with(limits);
    assert!(f.request(1, post("/c/x", b"")).is_empty());
    assert!(f.request(3, post("/c/x", b"")).is_empty());

    let refused = only_response(f.request(5, post("/c/x", b"")), 5);
    assert_eq!(refused.status, 503);
    assert_eq!(
        text(&refused),
        "{\"error\":\"overloaded\",\"detail\":\"too many requests are open on this connection\"}"
    );
    assert_eq!(field(&refused, "retry-after"), Some("1"));
    assert_eq!(field(&refused, "zr-retry-after-ms"), Some("1000"));
    assert_eq!(
        only_response(f.request(7, post("/blobs", b"x")), 7).status,
        503
    );
    assert_eq!(
        only_response(f.request(9, subscribe_to("k")), 9).status,
        503
    );
    assert_eq!(only_response(f.request(11, upgrade()), 11).status, 503);
    assert_eq!(f.gateway.messages.len(), 2);
    assert!(f.gateway.stored.is_empty());
    assert_eq!(
        (f.handler.open_exchanges(), f.handler.open_requests()),
        (2, 2)
    );

    // What needs no place in the table is still answered.
    assert_eq!(
        only_response(f.request(13, get("/healthz")), 13).status,
        200
    );
    assert_eq!(
        only_response(f.request(15, get("/nothing")), 15).status,
        404
    );

    // A reply makes room.
    assert_eq!(only_response(f.reply(1, Reply::Signalled), 1).status, 202);
    assert!(f.request(17, post("/c/x", b"")).is_empty());
    assert_eq!(f.gateway.messages.len(), 3);
}

#[test]
fn the_request_table_is_bounded() {
    let limits = WebLimits {
        max_requests: 1,
        ..WebLimits::default()
    };
    let mut f = Fixture::plain_with(limits);
    assert!(f.request(1, subscribe_to("k")).is_empty());
    assert_eq!(
        only_response(f.request(3, post("/c/x", b"")), 3).status,
        503
    );
    assert_eq!(
        only_response(f.request(5, subscribe_to("j")), 5).status,
        503
    );
    assert_eq!(f.gateway.messages.len(), 1);
    // The client of the event stream goes away, and there is room again.
    f.closed(1);
    assert!(f.request(7, post("/c/x", b"")).is_empty());
    assert_eq!(f.handler.open_requests(), 1);
}

#[test]
fn a_subscription_opened_by_an_ordinary_step_is_ended_again() {
    let push = || Reply::Push {
        topic: Bytes::from_static(b"k"),
        place: zr_core::Place::whole(at(0, 2)),
        body: Bytes::new(),
    };

    let mut f = batch();
    assert!(f.request(1, get("/batch/subscribe")).is_empty());
    assert_eq!(
        f.gateway.take(),
        vec![Message::subscribe(1, "k").with_credential("t")]
    );
    let response = only_response(
        f.reply(
            1,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(0, 1)),
            },
        ),
        1,
    );
    assert_eq!(text(&response), "subscribed");
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "k").with_credential("t")]
    );
    // What the subscription still pushes has nowhere to go.
    assert!(f.reply(1, push()).is_empty());
    assert!(f.reply(1, Reply::Unsubscribed).is_empty());
    assert!(f.is_idle());

    // The client leaves while the subscribe is on its way.
    let mut f = batch();
    assert!(f.request(1, get("/batch/subscribe")).is_empty());
    f.gateway.take();
    f.closed(1);
    assert_eq!(
        f.gateway.take(),
        vec![Message::unsubscribe(1, "k").with_credential("t")]
    );
    assert!(f.is_idle());

    // A subscribe that is refused opened nothing.
    let mut f = batch();
    assert!(f.request(1, get("/batch/subscribe")).is_empty());
    f.gateway.take();
    let refusal = Refusal::new(RefusalCode::Forbidden, "");
    let response = only_response(f.reply(1, Reply::Refused(refusal)), 1);
    assert_eq!(text(&response), "refused:Forbidden");
    assert!(f.gateway.messages.is_empty());
}

#[test]
fn a_later_step_can_open_an_event_stream() {
    let mut f = batch();
    assert!(f.request(1, get("/batch/query,events")).is_empty());
    assert!(
        f.reply(
            1,
            Reply::Answer {
                position: at(0, 0),
                body: Bytes::new()
            }
        )
        .is_empty()
    );
    assert_eq!(f.gateway.take()[1], Message::subscribe(2, "k"));
    assert_eq!(f.handler.next_timeout(), Some(0));
    let out = f.reply(
        2,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(0, 0)),
        },
    );
    assert!(
        matches!(&out[..], [zr_http::HttpOut::Head { stream: 1, response }] if response.status == 200)
    );
}

#[test]
fn an_event_stream_needs_a_subscription() {
    let mut f = batch();
    let response = only_response(f.request(1, get("/batch/bad-events")), 1);
    assert_eq!(response.status, 500);
    assert_eq!(
        text(&response),
        "{\"error\":\"internal\",\"detail\":\"an event stream needs a subscription\"}"
    );
    assert!(f.gateway.messages.is_empty());
    assert!(f.is_idle());
}
