//! Tests of the HTTP promise binding: `zr-promise`, `zr-point`, response
//! headers (`zr-promise`, `zr-durable-through`), `~<incarnation>` suffixes on
//! positions and SSE ids, `/wait-durable`, `/boundaries`, refusal scoping, and
//! WebSocket unchanged durability.

mod support;

use std::sync::Arc;

use bytes::Bytes;
use zero_rs_web::{
    EventIds, GatewayHandler, ParsedId, PlainBinding, PlainConfig, Router, WebLimits,
    parse_mark_with_incarnation, parse_position_with_incarnation, refusal_status, sse,
    ws::{WsEvent, close},
};
use zr_core::{Lsn, Mark, Place, Promise, Refusal, RefusalCode, Run, RunKind};
use zr_gateway::message::Promised;
use zr_gateway::{After, ConnInfo, Kind, Message, Outbound, Reply, VerifiedName, codec};
use zr_http::{HttpHandler, HttpOut};

use support::{
    Fixture, at, client_binary, field, get, http, only_response, post, sent, server_events,
    subscribe_to, text, upgrade, with,
};

fn reply_promised(
    fixture: &mut Fixture,
    request: u64,
    reply: Reply,
    incarnation: u32,
    durable_through: u64,
) -> Vec<HttpOut> {
    let mut out = Vec::new();
    fixture.handler.outbound(
        Outbound {
            request,
            reply,
            promised: Some(Promised {
                incarnation,
                durable_through: Lsn(durable_through),
            }),
        },
        &mut fixture.gateway,
        &mut out,
    );
    out
}

fn sample_run() -> Run {
    Run {
        kind: RunKind::ViewStrict,
        id: 7,
        floor: Lsn(3),
        hash: 0x0102_0304_0506_0708,
    }
}

fn refusal_with(
    code: RefusalCode,
    retry_after_ms: u32,
    incarnation: Option<u32>,
    boundary: Option<Lsn>,
    detail: &str,
) -> Refusal {
    let mut refusal = Refusal::new(code, detail);
    refusal.retry_after_ms = retry_after_ms;
    refusal.incarnation = incarnation;
    refusal.boundary = boundary;
    refusal
}

#[test]
fn an_http_id_without_the_incarnation_suffix_is_read_in_the_current_incarnation_and_the_suffix_composes_with_numbered_push_ids()
 {
    let run = sample_run();
    let mut run_buf = [0u8; sse::MAX_RUN_TAG_LEN];
    let run_len = sse::encode_run_tag(run, &mut run_buf);
    let run_tag = std::str::from_utf8(&run_buf[..run_len]).unwrap();

    // Unadorned position and mark leave incarnation as None (current incarnation).
    assert_eq!(
        parse_position_with_incarnation(b"2:9"),
        Some((at(2, 9), None))
    );
    assert_eq!(
        parse_position_with_incarnation(b"2:9~4"),
        Some((at(2, 9), Some(4)))
    );

    let full_id = format!("0:6:2{run_tag}~4");
    assert_eq!(
        parse_mark_with_incarnation(full_id.as_bytes()),
        Some((
            ParsedId::Mark(Mark::new(Place::index(at(0, 6), 2), Some(run))),
            Some(4),
        ))
    );
    let plain_id = format!("0:6:2{run_tag}");
    assert_eq!(
        parse_mark_with_incarnation(plain_id.as_bytes()),
        Some((
            ParsedId::Mark(Mark::new(Place::index(at(0, 6), 2), Some(run))),
            None,
        ))
    );
    assert_eq!(
        parse_mark_with_incarnation(b"0:7!"),
        Some((ParsedId::Terminal(at(0, 7)), None))
    );

    // Invalid suffixes and terminal ids carrying a suffix are refused.
    for bad in [
        &b"0:5~"[..],
        b"0:5~-1",
        b"0:5~+1",
        b"0:5~abc",
        b"0:5~1~2",
        b"0:5~4294967296",
        b"0:7!~4",
        b"~1",
    ] {
        assert_eq!(parse_position_with_incarnation(bad), None, "{bad:?}");
        assert_eq!(parse_mark_with_incarnation(bad), None, "{bad:?}");
    }

    // SSE stream with `zr-point: memory` places `~<incarnation>` LAST, after `:<fact>` and `@<run>`.
    let mut f = Fixture::plain();
    let req = with(subscribe_to("room"), &[("zr-point", "memory")]);
    assert!(f.request(1, req).is_empty());
    let sub = f.gateway.take().pop().unwrap();
    assert_eq!(sub.kind, Kind::Subscribe);
    assert_eq!(sub.promise, Some(Promise::Replicated));
    assert_eq!(sub.after_incarnation, None);

    let out = reply_promised(
        &mut f,
        sub.request,
        Reply::Subscribed {
            mark: Mark::new(Place::whole(at(0, 5)), Some(run)),
        },
        4,
        3,
    );
    let [
        HttpOut::Head {
            stream: 1,
            response,
        },
    ] = out.as_slice()
    else {
        panic!("expected SSE head, got {out:?}");
    };
    assert_eq!(field(response, "zr-promise"), Some("replicated"));
    assert_eq!(field(response, "zr-durable-through"), Some("0:3"));
    assert_eq!(text(response), format!("id: 0:5{run_tag}~4\n\n"));

    let out = reply_promised(
        &mut f,
        sub.request,
        Reply::Push {
            topic: Bytes::from_static(b"room"),
            place: Place::index(at(0, 6), 2),
            body: Bytes::from_static(b"hello"),
        },
        4,
        3,
    );
    let (data, ended) = sent(&out, 1);
    assert!(!ended);
    assert_eq!(
        std::str::from_utf8(&data).unwrap(),
        format!("id: 0:6:2{run_tag}~4\nevent: push\ndata: hello\n\n")
    );

    let out = reply_promised(
        &mut f,
        sub.request,
        Reply::Push {
            topic: Bytes::from_static(b"room"),
            place: Place::whole(at(0, 7)),
            body: Bytes::from_static(b"sig"),
        },
        4,
        7,
    );
    let (data, ended) = sent(&out, 1);
    assert!(!ended);
    assert_eq!(
        std::str::from_utf8(&data).unwrap(),
        format!("id: 0:7{run_tag}~4\nevent: push\ndata: sig\n\n")
    );
    f.closed(1);
    let _ = f.gateway.take();

    // Round-trip `0:6:2@<run>~4` via `last-event-id` and unadorned `0:6:2@<run>`.
    let mut resume_req = subscribe_to("room");
    resume_req.headers.push("last-event-id", full_id);
    assert!(f.request(2, resume_req).is_empty());
    let resumed = f.gateway.take().pop().unwrap();
    assert_eq!(resumed.after_incarnation, Some(4));
    assert_eq!(
        resumed.after,
        Some(After::Mark(Box::new(Mark::new(
            Place::index(at(0, 6), 2),
            Some(run),
        ))))
    );
    f.closed(2);
    let _ = f.gateway.take();

    let mut plain_req = subscribe_to("room");
    plain_req.headers.push("last-event-id", plain_id);
    assert!(f.request(3, plain_req).is_empty());
    let resumed_plain = f.gateway.take().pop().unwrap();
    assert_eq!(resumed_plain.after_incarnation, None);
    f.closed(3);
    let _ = f.gateway.take();

    // Terminal gap id stays `<partition>:<lsn>!` without `~<incarnation>`, even with `zr-point: memory`.
    let req = with(subscribe_to("room"), &[("zr-point", "memory")]);
    assert!(f.request(4, req).is_empty());
    let sub4 = f.gateway.take().pop().unwrap();
    let _ = reply_promised(
        &mut f,
        sub4.request,
        Reply::Subscribed {
            mark: Mark::new(Place::whole(at(0, 5)), Some(run)),
        },
        4,
        5,
    );
    let lag = reply_promised(
        &mut f,
        sub4.request,
        Reply::Lagged {
            topic: Bytes::from_static(b"room"),
            position: at(0, 9),
        },
        4,
        9,
    );
    let (data, ended) = sent(&lag, 4);
    assert!(ended);
    assert_eq!(
        std::str::from_utf8(&data).unwrap(),
        "id: 0:9!\nevent: lagged\ndata: 0:9\n\n"
    );

    // Reconnecting with `0:9!` returns 204; `0:9!~4` returns 400.
    let done = only_response(
        f.request(5, with(subscribe_to("room"), &[("last-event-id", "0:9!")])),
        5,
    );
    assert_eq!(done.status, 204);
    let bad = only_response(
        f.request(
            6,
            with(subscribe_to("room"), &[("last-event-id", "0:9!~4")]),
        ),
        6,
    );
    assert_eq!(bad.status, 400);

    // Compatible event ids still place `~<incarnation>` last when `zr-point` is sent.
    let compat_binding = PlainBinding::new(PlainConfig {
        event_ids: EventIds::Compatible,
        ..PlainConfig::default()
    });
    let mut fc = Fixture::with(
        Router::new().mount(Arc::new(compat_binding)),
        WebLimits::default(),
    );
    assert!(
        fc.request(1, with(subscribe_to("room"), &[("zr-point", "memory")]))
            .is_empty()
    );
    let sub_c = fc.gateway.take().pop().unwrap();
    let out = reply_promised(
        &mut fc,
        sub_c.request,
        Reply::Subscribed {
            mark: Mark::whole(at(0, 5)),
        },
        2,
        5,
    );
    let [
        HttpOut::Head {
            stream: 1,
            response,
        },
    ] = out.as_slice()
    else {
        panic!("expected head");
    };
    assert_eq!(text(response), "id: 0:5~2\n\n");
    assert_eq!(field(response, "zr-promise"), Some("durable"));
    assert_eq!(field(response, "zr-durable-through"), Some("0:5"));
}

#[test]
fn a_gateway_request_without_zr_promise_is_handed_on_as_an_explicit_durable_promise() {
    let mut f = Fixture::plain();

    // Command without `zr-promise` passes `Some(Promise::Durable)`, never `None`.
    assert!(f.request(1, post("/c/open", b"a")).is_empty());
    let cmd = f.gateway.take().pop().unwrap();
    assert_eq!(cmd.promise, Some(Promise::Durable));
    let resp = only_response(
        reply_promised(
            &mut f,
            cmd.request,
            Reply::Accepted {
                position: at(0, 5),
                body: Bytes::from_static(b"ok"),
            },
            2,
            5,
        ),
        1,
    );
    assert_eq!(resp.status, 200);
    assert_eq!(field(&resp, "zr-position"), Some("0:5"));
    assert_eq!(field(&resp, "zr-promise"), None);
    assert_eq!(field(&resp, "zr-durable-through"), None);

    // Query and subscribe without `zr-point` also pass `Some(Promise::Durable)`.
    assert!(f.request(2, get("/q/bal?after=0:5")).is_empty());
    let q = f.gateway.take().pop().unwrap();
    assert_eq!(q.promise, Some(Promise::Durable));
    assert_eq!(q.after_incarnation, None);
    let resp = only_response(
        reply_promised(
            &mut f,
            q.request,
            Reply::Answer {
                position: at(0, 5),
                body: Bytes::from_static(b"10"),
            },
            2,
            5,
        ),
        2,
    );
    assert_eq!(field(&resp, "zr-position"), Some("0:5"));
    assert_eq!(field(&resp, "zr-promise"), None);
    assert_eq!(field(&resp, "zr-durable-through"), None);

    assert!(f.request(3, subscribe_to("k")).is_empty());
    let sub = f.gateway.take().pop().unwrap();
    assert_eq!(sub.promise, Some(Promise::Durable));
    f.closed(3);
    let _ = f.gateway.take();

    // Command with `zr-promise: replicated` -> `Some(Promise::Replicated)` and promise headers.
    assert!(
        f.request(
            4,
            with(post("/c/open", b"b"), &[("zr-promise", "replicated")])
        )
        .is_empty()
    );
    let cmd_r = f.gateway.take().pop().unwrap();
    assert_eq!(cmd_r.promise, Some(Promise::Replicated));
    let resp = only_response(
        reply_promised(
            &mut f,
            cmd_r.request,
            Reply::Accepted {
                position: at(0, 5),
                body: Bytes::from_static(b"ok"),
            },
            2,
            3,
        ),
        4,
    );
    assert_eq!(field(&resp, "zr-promise"), Some("replicated"));
    assert_eq!(field(&resp, "zr-durable-through"), Some("0:3"));
    assert_eq!(field(&resp, "zr-position"), Some("0:5~2"));

    // Command asking for `replicated` whose answer already reached durability reports `durable`.
    assert!(
        f.request(
            5,
            with(post("/c/open", b"c"), &[("zr-promise", "replicated")])
        )
        .is_empty()
    );
    let cmd_r2 = f.gateway.take().pop().unwrap();
    let resp = only_response(
        reply_promised(
            &mut f,
            cmd_r2.request,
            Reply::Accepted {
                position: at(0, 6),
                body: Bytes::from_static(b"ok"),
            },
            2,
            6,
        ),
        5,
    );
    assert_eq!(field(&resp, "zr-promise"), Some("durable"));
    assert_eq!(field(&resp, "zr-durable-through"), Some("0:6"));
    assert_eq!(field(&resp, "zr-position"), Some("0:6~2"));

    // Explicit `zr-promise: DURABLE` (case-insensitive) sends `Some(Durable)` with suffix headers.
    assert!(
        f.request(
            6,
            with(post("/c/open", b"d"), &[("zr-promise", " DURABLE ")])
        )
        .is_empty()
    );
    let cmd_d = f.gateway.take().pop().unwrap();
    assert_eq!(cmd_d.promise, Some(Promise::Durable));
    let resp = only_response(
        f.reply(
            cmd_d.request,
            Reply::Accepted {
                position: at(0, 7),
                body: Bytes::from_static(b"ok"),
            },
        ),
        6,
    );
    assert_eq!(field(&resp, "zr-promise"), Some("durable"));
    assert_eq!(field(&resp, "zr-durable-through"), Some("0:7"));
    assert_eq!(field(&resp, "zr-position"), Some("0:7~0"));

    // Query with `zr-point: memory` and `after=0:7~2`.
    assert!(
        f.request(
            7,
            with(get("/q/bal?after=0:7~2"), &[("zr-point", "memory")])
        )
        .is_empty()
    );
    let q_mem = f.gateway.take().pop().unwrap();
    assert_eq!(q_mem.promise, Some(Promise::Replicated));
    assert_eq!(q_mem.after_incarnation, Some(2));
    let resp = only_response(
        reply_promised(
            &mut f,
            q_mem.request,
            Reply::Answer {
                position: at(0, 8),
                body: Bytes::from_static(b"42"),
            },
            2,
            7,
        ),
        7,
    );
    assert_eq!(field(&resp, "zr-promise"), Some("replicated"));
    assert_eq!(field(&resp, "zr-durable-through"), Some("0:7"));
    assert_eq!(field(&resp, "zr-position"), Some("0:8~2"));

    // Invalid, duplicate, or misplaced headers return 400.
    for (stream, req) in [
        (10, with(post("/c/open", b""), &[("zr-promise", "maybe")])),
        (
            11,
            with(
                post("/c/open", b""),
                &[("zr-promise", "durable"), ("zr-promise", "durable")],
            ),
        ),
        (12, with(post("/c/open", b""), &[("zr-point", "memory")])),
        (13, with(get("/q/bal"), &[("zr-point", "fast")])),
        (
            14,
            with(
                get("/q/bal"),
                &[("zr-point", "memory"), ("zr-point", "durable")],
            ),
        ),
        (15, with(get("/q/bal"), &[("zr-promise", "replicated")])),
        (16, with(subscribe_to("k"), &[("zr-promise", "durable")])),
        (17, with(subscribe_to("k"), &[("zr-point", "bogus")])),
    ] {
        let resp = only_response(f.request(stream, req), stream);
        assert_eq!(resp.status, 400, "stream {stream}: {resp:?}");
    }
    assert!(f.gateway.take().is_empty());
}

#[test]
fn wait_durable_and_boundaries_http_routes() {
    let mut f = Fixture::plain();

    // GET /wait-durable?position=2:9~1&key=acct-1
    let req = with(
        get("/wait-durable?position=2:9~1&key=acct-1"),
        &[("authorization", "Bearer tok")],
    );
    assert!(f.request(1, req).is_empty());
    let msg = f.gateway.take().pop().unwrap();
    assert_eq!(msg.kind, Kind::WaitDurable);
    assert_eq!(msg.after_position(), Some(at(2, 9)));
    assert_eq!(msg.after_incarnation, Some(1));
    assert_eq!(msg.key.as_ref(), b"acct-1");
    assert_eq!(msg.credential.as_ref(), b"tok");
    let resp = only_response(
        f.reply(
            msg.request,
            Reply::Durable {
                incarnation: 1,
                position: at(2, 9),
            },
        ),
        1,
    );
    assert_eq!(resp.status, 200);
    assert_eq!(field(&resp, "zr-position"), Some("2:9~1"));
    assert_eq!(field(&resp, "zr-promise"), Some("durable"));
    assert_eq!(field(&resp, "zr-durable-through"), Some("2:9"));
    assert_eq!(text(&resp), r#"{"incarnation":1,"position":"2:9~1"}"#);

    // HEAD is accepted; POST is 405; missing/unsuffixed position is 400.
    assert!(
        f.request(2, http("HEAD", "/wait-durable?position=0:1~0"))
            .is_empty()
    );
    let _ = f.gateway.take();
    f.closed(2);
    let mna = only_response(f.request(3, post("/wait-durable?position=0:1~0", b"")), 3);
    assert_eq!(mna.status, 405);
    assert_eq!(field(&mna, "allow"), Some("GET, HEAD"));
    assert_eq!(
        only_response(f.request(4, get("/wait-durable")), 4).status,
        400
    );
    assert_eq!(
        only_response(f.request(5, get("/wait-durable?position=0:1")), 5).status,
        400
    );

    // GET /boundaries defaults to partition 0 and since = None.
    assert!(f.request(6, get("/boundaries")).is_empty());
    let b1 = f.gateway.take().pop().unwrap();
    assert_eq!(b1.kind, Kind::Boundaries);
    assert_eq!(b1.after_position(), Some(at(0, 0)));
    assert_eq!(b1.after_incarnation, None);
    let resp = only_response(
        f.reply(b1.request, Reply::Boundaries { boundaries: vec![] }),
        6,
    );
    assert_eq!(resp.status, 200);
    assert_eq!(text(&resp), r#"{"boundaries":[]}"#);

    // GET /boundaries?partition=2&since=0&key=acct-1
    assert!(
        f.request(7, get("/boundaries?partition=2&since=0&key=acct-1"))
            .is_empty()
    );
    let b2 = f.gateway.take().pop().unwrap();
    assert_eq!(b2.after_position(), Some(at(2, 0)));
    assert_eq!(b2.after_incarnation, Some(0));
    assert_eq!(b2.key.as_ref(), b"acct-1");
    let resp = only_response(
        f.reply(
            b2.request,
            Reply::Boundaries {
                boundaries: vec![(1, Lsn(42)), (2, Lsn(99))],
            },
        ),
        7,
    );
    assert_eq!(resp.status, 200);
    assert_eq!(
        text(&resp),
        r#"{"boundaries":[{"incarnation":1,"boundary":42},{"incarnation":2,"boundary":99}]}"#
    );

    // Bad params / disallowed methods.
    assert_eq!(
        only_response(f.request(8, get("/boundaries?partition=bad")), 8).status,
        400
    );
    assert_eq!(
        only_response(f.request(9, get("/boundaries?since=bad")), 9).status,
        400
    );
    let mna_b = only_response(f.request(10, post("/boundaries", b"")), 10);
    assert_eq!(mna_b.status, 405);
    assert_eq!(field(&mna_b, "allow"), Some("GET, HEAD"));

    // Malformed authorization guard applies on both routes when client identity is verified.
    let mut conn = ConnInfo::memory(1);
    conn.verified_name = Some(Arc::new(VerifiedName::Dns("client.example".to_string())));
    let mut handler = GatewayHandler::new(
        Arc::new(Router::new().mount(Arc::new(PlainBinding::default()))),
        WebLimits::default(),
        conn,
    );
    let mut rec = zr_gateway::testing::Recorder::new();
    for (stream, target) in [(1, "/wait-durable?position=0:1~0"), (2, "/boundaries")] {
        let mut out = Vec::new();
        handler.request(
            stream,
            with(get(target), &[("authorization", "Basic xyz")]),
            &mut rec,
            &mut out,
        );
        let resp = only_response(out, stream);
        assert_eq!(resp.status, 401);
        assert_eq!(field(&resp, "www-authenticate"), Some("Bearer"));
    }
    assert!(rec.take().is_empty());
}

#[test]
fn position_lost_and_not_caught_up_are_only_returned_for_suffixed_or_durability_requests() {
    assert_eq!(refusal_status(RefusalCode::PositionLost), 500);
    assert_eq!(refusal_status(RefusalCode::NotCaughtUp), 500);

    let mut f = Fixture::plain();
    let lost = refusal_with(RefusalCode::PositionLost, 0, Some(1), Some(Lsn(4)), "lost");
    let behind = refusal_with(RefusalCode::NotCaughtUp, 1500, Some(2), None, "behind");

    // Query WITH `~<incarnation>` gets 410 / 503 with fields.
    assert!(f.request(1, get("/q/bal?after=0:9~1")).is_empty());
    let req1 = f.gateway.take().pop().unwrap().request;
    let r1 = only_response(f.reply(req1, Reply::Refused(lost.clone())), 1);
    assert_eq!(r1.status, 410);
    assert_eq!(
        text(&r1),
        r#"{"error":"positionlost","detail":"lost","incarnation":1,"boundary":4}"#
    );

    assert!(f.request(2, get("/q/bal?after=0:9~5")).is_empty());
    let req2 = f.gateway.take().pop().unwrap().request;
    let r2 = only_response(f.reply(req2, Reply::Refused(behind.clone())), 2);
    assert_eq!(r2.status, 503);
    assert_eq!(field(&r2, "retry-after"), Some("2"));
    assert_eq!(field(&r2, "zr-retry-after-ms"), Some("1500"));
    assert_eq!(
        text(&r2),
        r#"{"error":"notcaughtup","detail":"behind","incarnation":2}"#
    );

    // Query WITHOUT `~<incarnation>` never receives PositionLost / NotCaughtUp (500 internal).
    assert!(f.request(3, get("/q/bal?after=0:9")).is_empty());
    let req3 = f.gateway.take().pop().unwrap().request;
    let r3 = only_response(f.reply(req3, Reply::Refused(lost.clone())), 3);
    assert_eq!(r3.status, 500);
    assert_eq!(text(&r3), r#"{"error":"internal","detail":"lost"}"#);

    assert!(f.request(4, get("/q/bal?after=0:9")).is_empty());
    let req4 = f.gateway.take().pop().unwrap().request;
    let r4 = only_response(f.reply(req4, Reply::Refused(behind.clone())), 4);
    assert_eq!(r4.status, 500);
    assert_eq!(text(&r4), r#"{"error":"internal","detail":"behind"}"#);

    // Subscribe WITH `~<incarnation>` gets 410 / 503; WITHOUT gets 500 internal.
    assert!(
        f.request(5, with(subscribe_to("k"), &[("last-event-id", "0:9~1")]))
            .is_empty()
    );
    let req5 = f.gateway.take().pop().unwrap().request;
    assert_eq!(
        only_response(f.reply(req5, Reply::Refused(lost.clone())), 5).status,
        410
    );

    assert!(
        f.request(6, with(subscribe_to("k"), &[("last-event-id", "0:9~5")]))
            .is_empty()
    );
    let req6 = f.gateway.take().pop().unwrap().request;
    let r6 = only_response(f.reply(req6, Reply::Refused(behind.clone())), 6);
    assert_eq!(r6.status, 503);
    assert_eq!(field(&r6, "zr-retry-after-ms"), Some("1500"));

    assert!(
        f.request(7, with(subscribe_to("k"), &[("last-event-id", "0:9")]))
            .is_empty()
    );
    let req7 = f.gateway.take().pop().unwrap().request;
    let r7 = only_response(f.reply(req7, Reply::Refused(lost.clone())), 7);
    assert_eq!(r7.status, 500);
    assert_eq!(text(&r7), r#"{"error":"internal","detail":"lost"}"#);

    // /wait-durable gets 410 and 503.
    assert!(f.request(8, get("/wait-durable?position=0:9~1")).is_empty());
    let req8 = f.gateway.take().pop().unwrap().request;
    assert_eq!(
        only_response(f.reply(req8, Reply::Refused(lost)), 8).status,
        410
    );
    assert!(f.request(9, get("/wait-durable?position=0:9~5")).is_empty());
    let req9 = f.gateway.take().pop().unwrap().request;
    assert_eq!(
        only_response(f.reply(req9, Reply::Refused(behind)), 9).status,
        503
    );
}

#[test]
fn websocket_requests_always_reach_gateway_durable_and_replies_stay_unwrapped() {
    let mut f = Fixture::plain();
    let mut open = upgrade();
    open.headers.set("sec-websocket-protocol", "zr.v3");
    let out = f.request(1, open);
    assert!(matches!(
        out.as_slice(),
        [HttpOut::Tunnel { stream: 1, .. }]
    ));

    // Encode a command with promise = Replicated (flag bit 4) and after_incarnation (flag bit 5).
    let mut asked = Message::command(11, "open", "k", "x").with_after(at(0, 3));
    asked.promise = Some(Promise::Replicated);
    asked.after_incarnation = Some(1);
    let mut wire = Vec::new();
    codec::encode_message_promised(&asked, &mut wire);

    assert!(f.tunnel(1, &client_binary(&wire)).is_empty());
    let seen = f.gateway.take().pop().unwrap();
    assert_eq!(seen.kind, Kind::Command);
    assert_eq!(seen.promise, Some(Promise::Durable));
    assert_eq!(seen.after_incarnation, None);

    // Even if the backend attaches `Promised`, WebSocket encodes replies unwrapped.
    let out = reply_promised(
        &mut f,
        seen.request,
        Reply::Accepted {
            position: at(0, 4),
            body: Bytes::from_static(b"ok"),
        },
        2,
        1,
    );
    let (bytes, ended) = sent(&out, 1);
    assert!(!ended);
    let events = server_events(&bytes);
    let [WsEvent::Message { data, binary: true }] = events.as_slice() else {
        panic!("expected binary reply, got {events:?}");
    };
    let decoded = codec::decode_outbound(data).expect("valid outbound");
    assert_eq!(decoded.request, 11);
    assert_eq!(decoded.promised, None);

    // Sending Kind::WaitDurable over WebSocket closes with INVALID_PAYLOAD (1007).
    let mut wait = Message::new(Kind::WaitDurable, 12).with_after(at(0, 4));
    wait.after_incarnation = Some(0);
    let mut bad_wire = Vec::new();
    codec::encode_message_promised(&wait, &mut bad_wire);
    let out = f.tunnel(1, &client_binary(&bad_wire));
    let (bytes, ended) = sent(&out, 1);
    assert!(ended);
    let events = server_events(&bytes);
    assert!(matches!(
        events.as_slice(),
        [WsEvent::Close {
            code: Some(code),
            ..
        }] if *code == close::INVALID_PAYLOAD
    ));
}

#[test]
fn misplaced_promise_and_point_headers_are_rejected_on_all_other_routes() {
    let mut f = Fixture::plain();
    let blob_path = format!("/blobs/{}-0", "0".repeat(64));
    let mut stream = 1u64;
    for header in [
        ("zr-promise", "durable"),
        ("zr-promise", "bogus"),
        ("zr-point", "memory"),
        ("zr-point", "bogus"),
    ] {
        for req in [
            with(post("/s/ping", b"hi"), &[header]),
            with(get("/wait-durable?position=0:1~0"), &[header]),
            with(get("/boundaries"), &[header]),
            with(post("/blobs", b"data"), &[header]),
            with(get(&blob_path), &[header]),
            with(get("/healthz"), &[header]),
            with(upgrade(), &[header]),
        ] {
            let resp = only_response(f.request(stream, req), stream);
            assert_eq!(resp.status, 400, "stream {stream} ({header:?}): {resp:?}");
            stream += 1;
        }
    }
    // Disallowed method still takes precedence and reports 405 with allow.
    let mna = only_response(
        f.request(stream, with(get("/s/ping"), &[("zr-promise", "durable")])),
        stream,
    );
    assert_eq!(mna.status, 405);
    assert_eq!(field(&mna, "allow"), Some("POST"));
    assert!(f.gateway.take().is_empty());
}
