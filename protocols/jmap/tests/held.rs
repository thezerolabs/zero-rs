//! What a JMAP request holds while its calls wait on the engine, and what
//! of it the memory budget sees.

use std::sync::Arc;

use bytes::Bytes;
use serde_json::Value;
use zero_rs_jmap::{CORE_CAPABILITY, JmapBinding, JmapConfig, SESSION_PATH};
use zr_core::{Lsn, Position};
use zr_gateway::testing::Recorder;
use zr_gateway::{Budget, Charge, ConnInfo, Outbound, Reply};
use zr_http::{HttpBinding, HttpOut, Step};
use zr_http::{HttpHandler, HttpRequest, Version};
use zr_web::{GatewayHandler, Router, WebLimits};

#[test]
fn a_request_of_sixteen_calls_that_waits_on_the_engine_is_counted_by_the_budget() {
    let binding = Arc::new(JmapBinding::new(JmapConfig::default()));
    let router = Arc::new(Router::new().mount(binding));
    let mut handler = GatewayHandler::new(router, WebLimits::default(), ConnInfo::memory(1));
    let mut gateway = Recorder::new();
    gateway.budget = Budget::new(1 << 30);
    // Sixteen calls, each with arguments of 64 KiB.
    let padding = "x".repeat(64 * 1024);
    let calls: Vec<String> = (0..16)
        .map(|i| format!(r#"["Foo/set",{{"accountId":"A1","pad":"{padding}"}},"c{i}"]"#))
        .collect();
    let body = format!(
        r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[{}]}}"#,
        calls.join(",")
    );
    let mut request = HttpRequest::new(Version::H2, "POST", "/jmap/api");
    request.headers.push("content-type", "application/json");
    request.body = Bytes::from(body);
    let body_len = request.body.len();
    let mut out = Vec::new();
    handler.request(1, request, &mut gateway, &mut out);
    // The engine answers fifteen calls, each with 64 KiB, and not the last.
    let answer = Bytes::from(format!(r#"{{"pad":"{padding}"}}"#));
    let at = Position {
        partition: 0,
        lsn: Lsn(1),
    };
    let mut replies = 0;
    for _ in 0..15 {
        let message = gateway.messages.pop().expect("a call waits on the engine");
        let reply = Reply::Accepted {
            position: at,
            body: answer.clone(),
        };
        replies += answer.len();
        let outbound = Outbound::new(message.request, reply);
        handler.outbound(outbound, &mut gateway, &mut out);
    }
    assert_eq!(gateway.messages.len(), 1, "the last call waits");
    assert!(out.is_empty(), "nothing is answered yet");
    let used = gateway.budget.used();
    assert!(
        used >= body_len + replies,
        "the budget counts {used} bytes while the request holds {body_len} of body and \
         {replies} of replies"
    );
}

/// A request of `calls` calls to `Foo/set`, with ids `c0` onwards.
fn api(calls: usize) -> HttpRequest {
    let calls: Vec<String> = (0..calls)
        .map(|i| format!(r#"["Foo/set",{{"accountId":"A1"}},"c{i}"]"#))
        .collect();
    let body = format!(
        r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[{}]}}"#,
        calls.join(",")
    );
    let mut request = HttpRequest::new(Version::H2, "POST", "/jmap/api");
    request.headers.push("content-type", "application/json");
    request.body = Bytes::from(body);
    request
}

/// A handler for JMAP whose connection may hold `budget` bytes.
fn handler(budget: usize) -> (GatewayHandler, Recorder) {
    let binding = Arc::new(JmapBinding::new(JmapConfig::default()));
    let router = Arc::new(Router::new().mount(binding));
    let handler = GatewayHandler::new(router, WebLimits::default(), ConnInfo::memory(1));
    let mut gateway = Recorder::new();
    gateway.budget = Budget::new(budget);
    (handler, gateway)
}

/// Answers the call that waits on the engine with `body`.
fn answer(handler: &mut GatewayHandler, gateway: &mut Recorder, body: &Bytes) -> Vec<HttpOut> {
    let message = gateway.messages.pop().expect("a call waits on the engine");
    let reply = Reply::Answer {
        position: Position {
            partition: 0,
            lsn: Lsn(1),
        },
        body: body.clone(),
    };
    let mut out = Vec::new();
    let outbound = Outbound::new(message.request, reply);
    handler.outbound(outbound, gateway, &mut out);
    out
}

/// The body of the one response in `out`.
fn response(out: &[HttpOut]) -> (u16, String) {
    match out {
        [HttpOut::Response { response, .. }] => (
            response.status,
            String::from_utf8_lossy(&response.body).into_owned(),
        ),
        _ => panic!("one response, not {out:?}"),
    }
}

#[test]
fn what_an_exchange_says_it_holds_is_each_reply_it_keeps_whole() {
    let binding = JmapBinding::new(JmapConfig::default());
    // The caller is judged at the head, and the request's first step is
    // its first call.
    let Step::Submit { state, .. } = binding.start(api(2), &ConnInfo::memory(1)) else {
        panic!("the first call goes to the engine");
    };
    // The body is for the HTTP layer to count, and the arguments of each
    // call are a part of it; the name and id of each call that is still to
    // be answered are not.
    let call = "Foo/set".len() + "c0".len();
    assert_eq!(binding.held(&state), 2 * call);

    // The response is a part of the reply, so all of the reply stays, the
    // white space around its object too.
    let reply = Bytes::from_static(b"  {\"ok\":true}  \n");
    let at = Position {
        partition: 0,
        lsn: Lsn(1),
    };
    let answer = Reply::Answer {
        position: at,
        body: reply.clone(),
    };
    let Step::Submit { state, .. } = binding.resume(state, answer) else {
        panic!("the second call goes to the engine");
    };
    let first = reply.len() + call;
    assert_eq!(binding.held(&state), first + call);

    // A reply that is not an object is not kept: the error in its place is.
    let answer = Reply::Answer {
        position: at,
        body: Bytes::from(vec![b'x'; 4096]),
    };
    let Step::Respond(response) = binding.resume(state, answer) else {
        panic!("the request is answered");
    };
    let text = String::from_utf8_lossy(&response.body).into_owned();
    assert!(text.contains(r#"["error",{"type":"serverFail""#), "{text}");
}

#[test]
fn once_the_response_is_queued_the_budget_has_all_of_it_back() {
    let (mut handler, mut gateway) = handler(1 << 30);
    let request = api(3);
    let body_len = request.body.len();
    let mut out = Vec::new();
    handler.request(1, request, &mut gateway, &mut out);
    // The name and id of each call still to be answered.
    let call = "Foo/set".len() + "c0".len();
    assert_eq!(gateway.budget.used(), body_len + 3 * call);
    let reply = Bytes::from_static(b"{\"done\":true}");
    assert!(answer(&mut handler, &mut gateway, &reply).is_empty());
    assert!(answer(&mut handler, &mut gateway, &reply).is_empty());
    let kept = 2 * (reply.len() + call);
    assert_eq!(gateway.budget.used(), body_len + kept + call);
    let (status, _) = response(&answer(&mut handler, &mut gateway, &reply));
    assert_eq!(status, 200);
    assert_eq!(gateway.budget.used(), 0);
}

#[test]
fn calls_the_budget_has_no_room_for_are_answered_server_unavailable() {
    let request = api(3);
    let body_len = request.body.len();
    let reply = Bytes::from(format!(r#"{{"pad":"{}"}}"#, "x".repeat(1000)));
    let one = reply.len() + "Foo/set".len() + "c0".len();
    // Room left for the body and one reply, not two, in a share that could
    // hold all three: another holder has the rest.
    let (mut handler, mut gateway) = handler(body_len + 3 * one);
    let mut other = Charge::new();
    assert!(other.hold(&gateway.budget, one + one / 2));
    let mut out = Vec::new();
    handler.request(1, request, &mut gateway, &mut out);
    assert!(answer(&mut handler, &mut gateway, &reply).is_empty());
    let (status, text) = response(&answer(&mut handler, &mut gateway, &reply));
    assert!(gateway.messages.is_empty(), "the third call is not made");
    assert_eq!(status, 200);
    // The calls that were made are reported, so a client knows which of its
    // commands were carried out.
    assert!(text.contains(r#"["Foo/set",{"pad""#), "{text}");
    assert!(
        text.contains(r#""c1"],["error",{"type":"serverUnavailable""#),
        "{text}"
    );
    assert!(text.contains("the server is short of memory"), "{text}");
    assert_eq!(
        gateway.budget.used(),
        one + one / 2,
        "the other holder's alone"
    );
    drop(other);
    assert_eq!(gateway.budget.used(), 0);
}

/// Asserts that `response` is the RFC 8620 `limit` problem naming
/// `maxSizeRequest` (status 400) with no retry headers.
fn assert_max_size_request_limit(response: &zr_http::HttpResponse) {
    assert_eq!(response.status, 400, "{response:?}");
    assert_eq!(
        response.headers.get_str("content-type"),
        Some("application/problem+json"),
        "{response:?}"
    );
    assert_eq!(response.headers.get_str("retry-after"), None);
    assert_eq!(response.headers.get_str("zr-retry-after-ms"), None);
    let body: Value = serde_json::from_slice(&response.body).expect("problem JSON");
    assert_eq!(body["type"], "urn:ietf:params:jmap:error:limit", "{body}");
    assert_eq!(body["limit"], "maxSizeRequest", "{body}");
    assert_eq!(body["status"], 400, "{body}");
    assert!(body["detail"].is_string(), "{body}");
}

#[test]
fn a_later_call_that_could_never_fit_the_share_is_answered_server_fail() {
    for method in ["Foo/set", "Foo/get", "Foo/query"] {
        let calls: Vec<String> = (0..3)
            .map(|i| format!(r#"["{method}",{{"accountId":"A1"}},"c{i}"]"#))
            .collect();
        let body = format!(
            r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[{}]}}"#,
            calls.join(",")
        );
        let mut request = HttpRequest::new(Version::H2, "POST", "/jmap/api");
        request.headers.push("content-type", "application/json");
        request.body = Bytes::from(body);
        let body_len = request.body.len();
        let reply = Bytes::from(format!(r#"{{"pad":"{}"}}"#, "x".repeat(1000)));
        let one = reply.len() + method.len() + "c0".len();
        // A whole share with room for the body and one reply, not two: the
        // third call could never be made, so it is answered serverFail even
        // for /get and /set, not requestTooLarge.
        let (mut handler, mut gateway) = handler(body_len + one + one / 2);
        let mut out = Vec::new();
        handler.request(1, request, &mut gateway, &mut out);
        assert!(answer(&mut handler, &mut gateway, &reply).is_empty());
        let (status, text) = response(&answer(&mut handler, &mut gateway, &reply));
        assert!(gateway.messages.is_empty(), "the third call is not made");
        assert_eq!(status, 200);
        assert!(text.contains(&format!(r#"["{method}",{{"pad""#)), "{text}");
        assert!(
            text.contains(r#""c1"],["error",{"type":"serverFail""#),
            "{method}: {text}"
        );
        assert!(
            text.contains("the request is larger than its connection may hold"),
            "{method}: {text}"
        );
        assert_eq!(gateway.budget.used(), 0);
    }
}

/// The one response in `out`, whole.
fn whole(out: &[HttpOut]) -> &zr_http::HttpResponse {
    match out {
        [HttpOut::Response { response, .. }] => response,
        _ => panic!("one response, not {out:?}"),
    }
}

#[test]
fn a_request_whose_body_finds_no_room_is_answered_503_as_a_whole_with_a_retry() {
    let request = api(3);
    let body_len = request.body.len();
    // Room for the body twice over, of which something else holds all but
    // half of it.
    let (mut handler, mut gateway) = handler(2 * body_len);
    let mut other = Charge::new();
    assert!(other.hold(&gateway.budget, body_len + body_len / 2));
    let mut out = Vec::new();
    handler.request(1, request, &mut gateway, &mut out);
    assert!(gateway.messages.is_empty(), "no call is made");
    let response = whole(&out);
    assert_eq!(response.status, 503, "{response:?}");
    assert_eq!(response.headers.get_str("retry-after"), Some("1"));
    assert_eq!(response.headers.get_str("zr-retry-after-ms"), Some("1000"));
    assert_eq!(gateway.budget.used(), other.bytes());
}

#[test]
fn a_request_whose_body_is_larger_than_all_the_budget_is_answered_limit_as_a_whole() {
    let request = api(3);
    let body_len = request.body.len();
    let (mut handler, mut gateway) = handler(body_len - 1);
    let mut out = Vec::new();
    handler.request(1, request, &mut gateway, &mut out);
    assert!(gateway.messages.is_empty(), "no call is made");
    assert_max_size_request_limit(whole(&out));
    assert_eq!(gateway.budget.used(), 0);
}

#[test]
fn a_request_whose_calls_could_never_fit_the_share_is_too_large_and_one_that_could_waits() {
    // What the first call holds: the body and what the exchange keeps.
    let binding = JmapBinding::new(JmapConfig::default());
    let Step::Submit { state, .. } = binding.start(api(4), &ConnInfo::memory(1)) else {
        panic!("the first call is submitted");
    };
    let need = api(4).body.len() + binding.held(&state);
    assert!(binding.held(&state) > 0);

    // A share of exactly that much takes it.
    let (mut h, mut g) = handler(need);
    let mut out = Vec::new();
    h.request(1, api(4), &mut g, &mut out);
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(g.messages.len(), 1, "the first call waits");
    assert_eq!(g.budget.used(), need);

    // One byte less could never hold it: limit problem naming maxSizeRequest,
    // with no time to try again.
    let (mut h, mut g) = handler(need - 1);
    let mut out = Vec::new();
    h.request(1, api(4), &mut g, &mut out);
    assert_max_size_request_limit(whole(&out));
    assert!(g.messages.is_empty());
    assert_eq!(g.budget.used(), 0);

    // A share that could hold it but has not the room now: 503, and a
    // second to wait.
    let (mut h, mut g) = handler(need);
    let mut other = Charge::new();
    assert!(other.hold(&g.budget, 1));
    let mut out = Vec::new();
    h.request(1, api(4), &mut g, &mut out);
    let (status, _) = response(&out);
    assert_eq!(status, 503, "{out:?}");
    let HttpOut::Response {
        response: whole, ..
    } = &out[0]
    else {
        unreachable!()
    };
    assert_eq!(whole.headers.get_str("retry-after"), Some("1"));
    assert!(g.messages.is_empty());
    assert_eq!(g.budget.used(), 1);
}

/// Builds a `POST /jmap/api` request for `method` with a padded argument so
/// that its body length is exactly `len` bytes.
fn padded_request(method: &str, len: usize) -> HttpRequest {
    let prefix = format!(
        r#"{{"using":["{CORE_CAPABILITY}"],"methodCalls":[["{method}",{{"accountId":"A1","pad":""#
    );
    let suffix = r#""},"c0"]]}"#;
    let pad = len
        .checked_sub(prefix.len() + suffix.len())
        .expect("len fits envelope");
    let body = format!("{prefix}{}{suffix}", "x".repeat(pad));
    assert_eq!(body.len(), len);
    let mut request = HttpRequest::new(Version::H2, "POST", "/jmap/api");
    request.headers.push("content-type", "application/json");
    request.body = Bytes::from(body);
    request
}

#[test]
fn session_advertises_max_size_request_within_share_and_exact_size_fits() {
    let share = 10_000;
    let (mut h, mut g) = handler(share);
    let mut out = Vec::new();
    h.request(
        1,
        HttpRequest::new(Version::H2, "GET", SESSION_PATH),
        &mut g,
        &mut out,
    );
    let session_resp = whole(&out);
    assert_eq!(session_resp.status, 200);
    let session: Value = serde_json::from_slice(&session_resp.body).unwrap();
    let advertised = session["capabilities"][CORE_CAPABILITY]["maxSizeRequest"]
        .as_u64()
        .unwrap() as usize;
    assert!(
        advertised > 0 && advertised <= share,
        "advertised={advertised}"
    );

    // A normal request of exactly the advertised size fits and matches
    // the advertised session state.
    let mut out = Vec::new();
    h.request(3, padded_request("Foo/get", advertised), &mut g, &mut out);
    assert!(out.is_empty(), "the call is submitted: {out:?}");
    let (status, text) = response(&answer(&mut h, &mut g, &Bytes::from_static(b"{}")));
    assert_eq!(status, 200);
    let reply: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(reply["sessionState"], session["state"]);

    // Even a request of the exact advertised size whose method name takes
    // almost the whole body fits alongside its body.
    let empty = format!(
        r#"{{"using":["{CORE_CAPABILITY}"],"methodCalls":[["",{{"accountId":"A1"}},"c0"]]}}"#
    );
    let pad_name = "m".repeat(advertised - empty.len());
    let body = format!(
        r#"{{"using":["{CORE_CAPABILITY}"],"methodCalls":[["{pad_name}",{{"accountId":"A1"}},"c0"]]}}"#
    );
    assert_eq!(body.len(), advertised);
    let mut request = HttpRequest::new(Version::H2, "POST", "/jmap/api");
    request.headers.push("content-type", "application/json");
    request.body = Bytes::from(body);
    let mut out = Vec::new();
    h.request(5, request, &mut g, &mut out);
    assert!(out.is_empty(), "the long-name call is submitted: {out:?}");
    let (status, _) = response(&answer(&mut h, &mut g, &Bytes::from_static(b"{}")));
    assert_eq!(status, 200);
    assert_eq!(g.budget.used(), 0);
}

#[test]
fn session_advertises_max_size_request_within_least_share_when_shares_vary() {
    let least = 4_000;
    let large = 40_000;
    for per_caller in [false, true] {
        let config = JmapConfig {
            session_per_caller: per_caller,
            ..JmapConfig::default()
        };
        let router = Arc::new(Router::new().mount(Arc::new(JmapBinding::new(config))));
        // This connection currently has a large share, while another
        // connection under load or for another tenant may get only `least`.
        let mut big =
            GatewayHandler::new(router.clone(), WebLimits::default(), ConnInfo::memory(1))
                .with_min_share(least);
        let mut big_gw = Recorder::new();
        big_gw.budget = Budget::new(large);
        let mut out = Vec::new();
        big.request(
            1,
            HttpRequest::new(Version::H2, "GET", SESSION_PATH),
            &mut big_gw,
            &mut out,
        );
        if per_caller {
            out = answer(
                &mut big,
                &mut big_gw,
                &Bytes::from_static(br#"{"username":"alice"}"#),
            );
        }
        let session: Value = serde_json::from_slice(&whole(&out).body).unwrap();
        let advertised = session["capabilities"][CORE_CAPABILITY]["maxSizeRequest"]
            .as_u64()
            .unwrap() as usize;
        assert!(
            advertised > 0 && advertised <= least,
            "per_caller={per_caller} advertised={advertised}"
        );

        // Sending a request of the advertised size on a connection whose
        // share is only `least` succeeds and carries the same sessionState.
        let mut small = GatewayHandler::new(router, WebLimits::default(), ConnInfo::memory(2))
            .with_min_share(least);
        let mut small_gw = Recorder::new();
        small_gw.budget = Budget::new(least);
        let mut out = Vec::new();
        small.request(
            1,
            padded_request("Foo/get", advertised),
            &mut small_gw,
            &mut out,
        );
        assert!(out.is_empty(), "fits least share: {out:?}");
        let (status, text) = response(&answer(
            &mut small,
            &mut small_gw,
            &Bytes::from_static(b"{}"),
        ));
        assert_eq!(status, 200);
        let reply: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(reply["sessionState"], session["state"]);
    }
}

#[test]
fn with_min_share_keeps_the_smallest_share_given() {
    let binding = JmapBinding::new(JmapConfig::default())
        .with_min_share(20_000)
        .with_min_share(40_000);
    let Step::Judge { state, .. } = binding.start(
        HttpRequest::new(Version::H2, "GET", SESSION_PATH),
        &ConnInfo::memory(1),
    ) else {
        panic!("judges session");
    };
    let Step::Respond(resp) = binding.resume(state, Reply::Signalled) else {
        panic!("responds with session");
    };
    let session: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        session["capabilities"][CORE_CAPABILITY]["maxSizeRequest"],
        10_000
    );
}

#[test]
fn chunked_jmap_api_and_upload_reject_before_buffering_and_count_token_auth_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zero_rs_jmap::{API_PATH, REQUEST_NAME};
    use zr_core::{IdemDomain, IdemKey, PartitionId, Refusal, RefusalCode};
    use zr_gateway::{
        BLOB_STORE, Backend, Check, CheckCtx, Checks, ConnInfo, Gateway, Limits, Message, Slot,
        Verdict,
    };

    struct NoopBackend;
    impl Backend for NoopBackend {
        fn partition_of(&self, _key: &[u8]) -> PartitionId {
            0
        }
        fn derive_idem(&self, _domain: IdemDomain, _input: &[u8]) -> IdemKey {
            IdemKey(0)
        }
        fn route(&mut self, _conn: u64, _msg: Message) -> Result<(), Refusal> {
            Ok(())
        }
        fn store_blob(
            &mut self,
            _conn: u64,
            _req: u64,
            _tenant: Bytes,
            _data: Bytes,
        ) -> Result<(), Refusal> {
            Ok(())
        }
        fn load_blob(
            &mut self,
            _conn: u64,
            _req: u64,
            _tenant: Bytes,
            _blob: zr_core::BlobRef,
        ) -> Result<(), Refusal> {
            Ok(())
        }
        fn drop_subscription(&mut self, _conn: u64, _req: u64, _key: Bytes) {}
    }

    struct CountingTokenAuth {
        calls: Arc<AtomicUsize>,
        failures: Arc<AtomicUsize>,
    }
    impl Check for CountingTokenAuth {
        fn name(&self) -> &'static str {
            "counting-token-auth"
        }
        fn credential_only(&self) -> bool {
            true
        }
        fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if message.credential.as_ref() == b"good" {
                message.principal = Bytes::from_static(b"alice");
                Verdict::Pass
            } else {
                self.failures.fetch_add(1, Ordering::Relaxed);
                Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "bad token"))
            }
        }
    }

    struct AccountAuthz;
    impl Check for AccountAuthz {
        fn name(&self) -> &'static str {
            "account-authz"
        }
        fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
            if message.name_str() == BLOB_STORE && message.key.as_ref() == b"acct-denied" {
                return Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "wrong account"));
            }
            Verdict::Pass
        }
    }

    let make_gateway = |calls: Arc<AtomicUsize>, failures: Arc<AtomicUsize>| {
        let checks = Checks::new()
            .with(
                Slot::Authenticate,
                Box::new(CountingTokenAuth { calls, failures }),
            )
            .with(Slot::Authorize, Box::new(AccountAuthz));
        Gateway::new(NoopBackend, checks, Limits::default())
    };
    let make_handler = || {
        let binding = Arc::new(JmapBinding::new(JmapConfig::default()));
        let router = Arc::new(Router::new().mount(binding));
        GatewayHandler::new(router, WebLimits::default(), ConnInfo::memory(1))
    };

    // 1. Bad token on POST /jmap/api: refused 401 in head() with exactly 1 auth failure.
    let (calls, failures) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut gw = make_gateway(calls.clone(), failures.clone());
    let mut state = zr_gateway::ConnState::new(ConnInfo::memory(1));
    let mut h = make_handler();
    let mut bad_api = HttpRequest::new(Version::H2, "POST", API_PATH);
    bad_api.headers.push("authorization", "Bearer bad");
    let resp = h
        .head(1, &bad_api, &mut gw.conn(&mut state))
        .expect("401 at head");
    assert_eq!(resp.status, 401);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(failures.load(Ordering::Relaxed), 1);

    // 2. Valid token on POST /jmap/api: head() judges REQUEST_NAME once; holding_body() skips re-judging.
    let (calls, failures) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut gw = make_gateway(calls.clone(), failures.clone());
    let mut state = zr_gateway::ConnState::new(ConnInfo::memory(2));
    let mut h = make_handler();
    let mut good_api = HttpRequest::new(Version::H2, "POST", API_PATH);
    good_api.headers.push("authorization", "Bearer good");
    assert!(h.head(1, &good_api, &mut gw.conn(&mut state)).is_none());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(
        h.holding_body(1, &good_api, &mut gw.conn(&mut state))
            .is_none()
    );
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "holding_body must not re-judge identical REQUEST_NAME head"
    );
    assert_eq!(failures.load(Ordering::Relaxed), 0);
    let _ = REQUEST_NAME;

    // 3. Valid token on POST /jmap/upload/acct-denied/: head() passes, holding_body() refuses 403 on BLOB_STORE + account key.
    let (calls, failures) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut gw = make_gateway(calls.clone(), failures.clone());
    let mut state = zr_gateway::ConnState::new(ConnInfo::memory(3));
    let mut h = make_handler();
    let mut denied_upload = HttpRequest::new(Version::H2, "POST", "/jmap/upload/acct-denied/");
    denied_upload.headers.push("authorization", "Bearer good");
    assert!(
        h.head(3, &denied_upload, &mut gw.conn(&mut state))
            .is_none()
    );
    let refused_upload = h
        .holding_body(3, &denied_upload, &mut gw.conn(&mut state))
        .expect("403 before buffering upload body");
    assert_eq!(refused_upload.status, 403);
    assert_eq!(failures.load(Ordering::Relaxed), 0);

    // 4. Early-data POST /jmap/upload/acct-ok/: rejected 425 in head() before body buffering.
    let (calls, failures) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut gw = make_gateway(calls.clone(), failures.clone());
    let mut state = zr_gateway::ConnState::new(ConnInfo::memory(4));
    let mut h = make_handler();
    let mut early_upload = HttpRequest::new(Version::H2, "POST", "/jmap/upload/acct-ok/");
    early_upload.headers.push("authorization", "Bearer good");
    early_upload.early = true;
    let resp = h
        .head(5, &early_upload, &mut gw.conn(&mut state))
        .expect("425 at head for 0-RTT upload");
    assert_eq!(resp.status, 425);
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    // 5. Valid upload on allowed account passes holding_body() and reuses credential check on StoreBlob.
    let (calls, failures) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut gw = make_gateway(calls.clone(), failures.clone());
    let mut state = zr_gateway::ConnState::new(ConnInfo::memory(5));
    let mut h = make_handler();
    let mut ok_upload = HttpRequest::new(Version::H2, "POST", "/jmap/upload/acct-ok/");
    ok_upload.headers.push("authorization", "Bearer good");
    assert!(h.head(7, &ok_upload, &mut gw.conn(&mut state)).is_none());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(
        h.holding_body(7, &ok_upload, &mut gw.conn(&mut state))
            .is_none()
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    ok_upload.body = Bytes::from_static(b"payload");
    let mut out = Vec::new();
    h.request_held(
        7,
        ok_upload,
        Charge::new(),
        &mut gw.conn(&mut state),
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(
        calls.load(Ordering::Relaxed),
        2,
        "StoreBlob reuses SharedCredential from holding_body"
    );
    assert_eq!(failures.load(Ordering::Relaxed), 0);

    // 6. Calling holding_body() directly on /jmap/api without head() refuses 401.
    let (calls, failures) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut gw = make_gateway(calls.clone(), failures.clone());
    let mut state = zr_gateway::ConnState::new(ConnInfo::memory(6));
    let mut h = make_handler();
    let mut unauth_api = HttpRequest::new(Version::H2, "POST", API_PATH);
    unauth_api.headers.push("authorization", "Bearer bad");
    let resp = h
        .holding_body(9, &unauth_api, &mut gw.conn(&mut state))
        .expect("401 directly from holding_body");
    assert_eq!(resp.status, 401);
    assert_eq!(failures.load(Ordering::Relaxed), 1);
}
