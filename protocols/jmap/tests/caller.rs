//! The Session object made for each caller: judged by the gateway's checks,
//! with the accounts the application gives the caller.

mod support;

use serde_json::{Value, json};
use support::*;
use zero_rs_jmap::{JmapBinding, JmapConfig, SESSION_PATH, SESSION_QUERY, WELL_KNOWN_PATH};
use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Kind, Reply};
use zr_http::HttpRequest;

/// The server under test, which asks the application for each caller's
/// accounts.
fn per_caller() -> JmapBinding {
    JmapBinding::new(JmapConfig {
        session_per_caller: true,
        username: "nobody".to_string(),
        ..config()
    })
}

/// A request for the Session resource with a bearer token.
fn with_token(method: &str, path: &str, token: &str) -> HttpRequest {
    let mut request = request(method, path);
    request
        .headers
        .push("authorization", format!("Bearer {token}"));
    request
}

/// The accounts of one caller, as an application gives them.
fn ada() -> Value {
    json!({
        "accounts": {
            "A7": {
                "name": "ada@example.com",
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {MAIL: {}},
            },
        },
        "primaryAccounts": {MAIL: "A7"},
        "username": "ada@example.com",
    })
}

#[test]
fn by_default_each_caller_is_judged_before_it_is_served_the_session() {
    let binding = binding();
    for request in [
        request("GET", SESSION_PATH),
        request("HEAD", WELL_KNOWN_PATH),
        with_token("GET", SESSION_PATH, "t0ken"),
    ] {
        let outcome = exchange_judged(
            &binding,
            request,
            |_| Err(Refusal::new(RefusalCode::Unauthorized, "who are you?")),
            |message| panic!("the application is not asked: {message:?}"),
        );
        assert!(outcome.messages.is_empty());
        assert_eq!(outcome.judged.len(), 1);
        assert_eq!(outcome.judged[0].name_str(), SESSION_QUERY);
        let response = &outcome.response;
        assert_eq!(response.status, 401);
        assert_eq!(response.headers.get_str("www-authenticate"), Some("Bearer"));
    }
    // A caller the checks let through is served the Session that is the
    // same for everyone, and the application is not asked.
    let outcome = exchange(&binding, request("GET", SESSION_PATH), |message| {
        panic!("the application is not asked: {message:?}")
    });
    assert!(outcome.messages.is_empty());
    assert_eq!(outcome.judged.len(), 1);
    assert!(outcome.judged[0].credential.is_empty());
    assert_eq!(outcome.response.status, 200);
    assert!(outcome.json()["apiUrl"].is_string());
}

#[test]
fn by_default_a_plain_codec_error_for_the_session_query_does_not_refuse_the_session() {
    // An application that answers the query with a plain codec error, as
    // one that does not know its name may, is not asked by default: the
    // caller the checks let through gets the Session.
    let binding = binding();
    for request in [
        request("GET", SESSION_PATH),
        with_token("GET", WELL_KNOWN_PATH, "t0ken"),
    ] {
        let outcome = exchange(&binding, request, |_| {
            refused(RefusalCode::BadMessage, "no query named jmap.session")
        });
        assert!(outcome.messages.is_empty());
        assert_eq!(outcome.response.status, 200, "{:?}", outcome.response);
        assert_eq!(outcome.json()["state"], STATE);
    }
}

#[test]
fn by_default_a_caller_the_checks_refuse_gets_what_the_refusal_calls_for() {
    let binding = binding();
    for (code, status) in [
        (RefusalCode::Unauthorized, 401),
        (RefusalCode::Forbidden, 403),
        (RefusalCode::TooEarly, 425),
        (RefusalCode::RateLimited, 429),
        (RefusalCode::Overloaded, 503),
        (RefusalCode::Internal, 500),
    ] {
        let outcome = exchange_judged(
            &binding,
            with_token("GET", SESSION_PATH, "t"),
            |_| Err(Refusal::new(code, "no")),
            |message| panic!("the application is not asked: {message:?}"),
        );
        let response = &outcome.response;
        assert_eq!(response.status, status, "{code:?}");
        assert_eq!(problem(response)["detail"], "no");
        let challenge = response.headers.get_str("www-authenticate");
        assert_eq!(challenge.is_some(), status == 401, "{code:?}");
        // The judgement is of the caller, with its token and its mark.
        let judged = &outcome.judged[0];
        assert_eq!(judged.kind, Kind::Query);
        assert_eq!(&judged.credential[..], b"t");
        assert!(!judged.early);
    }
    // A wait the checks ask for is passed on.
    let mut busy = Refusal::new(RefusalCode::Overloaded, "busy");
    busy.retry_after_ms = 1500;
    let outcome = exchange_judged(
        &binding,
        with_token("GET", SESSION_PATH, "t"),
        |_| Err(busy.clone()),
        |message| panic!("the application is not asked: {message:?}"),
    );
    assert_eq!(outcome.response.headers.get_str("retry-after"), Some("2"));
}

#[test]
fn with_the_application_asked_for_each_caller_its_answer_is_used() {
    // The setting turned on: the caller is judged as the query sent to the
    // application, and not apart from it.
    let outcome = exchange_judged(
        &per_caller(),
        with_token("GET", SESSION_PATH, "t0ken"),
        |message| panic!("judged apart from the query: {message:?}"),
        |_| answered(ada().to_string()),
    );
    assert!(outcome.judged.is_empty());
    assert_eq!(outcome.messages.len(), 1);
    assert_eq!(outcome.messages[0].name_str(), SESSION_QUERY);
    assert_eq!(outcome.response.status, 200);
    let session = outcome.json();
    assert_eq!(session["username"], "ada@example.com");
    assert_eq!(session["accounts"], ada()["accounts"]);
}

#[test]
fn with_the_setting_off_the_session_is_served_to_anyone() {
    let binding = JmapBinding::new(JmapConfig {
        session_per_caller: false,
        ..config()
    });
    let response = respond(&binding, request("GET", SESSION_PATH));
    assert_eq!(response.status, 200);
    assert!(json(&response)["apiUrl"].is_string());
}

#[test]
fn a_caller_without_a_token_is_judged_and_asked_for_one() {
    let binding = per_caller();
    for path in [WELL_KNOWN_PATH, SESSION_PATH] {
        for method in ["GET", "HEAD"] {
            let mut requests = vec![request(method, path)];
            let mut basic = request(method, path);
            basic.headers.push("authorization", "Basic dXNlcjpwYXNz");
            requests.push(basic);
            requests.push(with_token(method, path, ""));
            for request in requests {
                // The gateway is asked, with no credential, and refuses.
                let outcome = exchange(&binding, request, |_| {
                    refused(RefusalCode::Unauthorized, "no credential")
                });
                assert_eq!(outcome.messages.len(), 1);
                assert!(outcome.messages[0].credential.is_empty());
                let response = &outcome.response;
                assert_eq!(response.status, 401);
                assert_eq!(response.headers.get_str("www-authenticate"), Some("Bearer"));
                problem(response);
            }
        }
    }
}

#[test]
fn a_caller_with_a_token_gets_the_accounts_the_application_gives_it() {
    let outcome = exchange(
        &per_caller(),
        with_token("GET", SESSION_PATH, "t0ken"),
        |_| answered(ada().to_string()),
    );
    assert_eq!(outcome.messages.len(), 1);
    let asked = &outcome.messages[0];
    assert_eq!(asked.kind, Kind::Query);
    assert_eq!(asked.name_str(), SESSION_QUERY);
    assert_eq!(&asked.credential[..], b"t0ken");
    // The token is the credential and nothing else: it is not the key.
    assert!(asked.key.is_empty());
    assert_eq!(&asked.payload[..], b"{}");
    assert_eq!(asked.idem, None);

    let response = &outcome.response;
    assert_eq!(response.status, 200);
    assert_eq!(
        response.headers.get_str("cache-control"),
        Some("no-cache, no-store, must-revalidate")
    );
    let session = json(response);
    let ada = ada();
    assert_eq!(session["accounts"], ada["accounts"]);
    assert_eq!(session["primaryAccounts"], ada["primaryAccounts"]);
    assert_eq!(session["username"], "ada@example.com");
    // The rest is the server's.
    let everyone = json(&shared_session(&binding(), request("GET", SESSION_PATH)));
    for name in [
        "capabilities",
        "apiUrl",
        "downloadUrl",
        "uploadUrl",
        "eventSourceUrl",
        "state",
    ] {
        assert_eq!(session[name], everyone[name], "{name}");
    }
    assert_eq!(session["state"], STATE);
}

#[test]
fn what_the_application_leaves_out_is_what_the_settings_say() {
    let binding = per_caller();
    let outcome = exchange(&binding, with_token("GET", SESSION_PATH, "t"), |_| {
        answered(r#"{"username":"ada"}"#)
    });
    let session = outcome.json();
    assert_eq!(session["username"], "ada");
    assert_eq!(session["accounts"], json!({}));
    assert_eq!(session["primaryAccounts"], json!({}));
}

#[test]
fn the_application_cannot_change_the_rest_of_the_session() {
    let binding = per_caller();
    let answer = json!({
        "username": "ada",
        "apiUrl": "https://elsewhere.example/api",
        "state": "mine",
        "capabilities": {},
    });
    let outcome = exchange(&binding, with_token("GET", SESSION_PATH, "t"), |_| {
        answered(answer.to_string())
    });
    let session = outcome.json();
    assert_eq!(session["username"], "ada");
    assert_eq!(session["apiUrl"], "/jmap/api");
    assert_eq!(session["state"], STATE);
    assert!(session["capabilities"][CORE].is_object());
}

#[test]
fn an_answer_of_the_wrong_shape_is_a_failure_of_the_server() {
    let binding = per_caller();
    for answer in [
        "",
        "[]",
        "null",
        r#"{"username":5}"#,
        r#"{"accounts":[]}"#,
        r#"{"accounts":{"A1":"ada"}}"#,
        r#"{"primaryAccounts":{"urn:x":7}}"#,
        r#"{"primaryAccounts":"A1"}"#,
        "{",
    ] {
        let outcome = exchange(&binding, with_token("GET", SESSION_PATH, "t"), |_| {
            answered(answer)
        });
        assert_eq!(outcome.response.status, 500, "{answer}");
        problem(&outcome.response);
    }
}

#[test]
fn a_refused_or_rejected_caller_gets_an_http_error() {
    let binding = per_caller();
    for (reply, status) in [
        (refused(RefusalCode::Unauthorized, "no"), 401),
        (refused(RefusalCode::Forbidden, "no"), 403),
        (refused(RefusalCode::TooEarly, "no"), 425),
        (refused(RefusalCode::RateLimited, "no"), 429),
        (refused(RefusalCode::Overloaded, "no"), 503),
        (refused(RefusalCode::NotLeader, "no"), 503),
        (refused(RefusalCode::Internal, "no"), 500),
        (rejected("no"), 403),
    ] {
        let outcome = exchange(&binding, with_token("GET", SESSION_PATH, "t"), |_| {
            reply.clone()
        });
        let response = &outcome.response;
        assert_eq!(response.status, status, "{reply:?}");
        assert_eq!(problem(response)["detail"], "no");
        let challenge = response.headers.get_str("www-authenticate");
        assert_eq!(challenge.is_some(), status == 401, "{reply:?}");
    }
    // A wait that the gateway asks for is passed on.
    let mut busy = Refusal::new(RefusalCode::Overloaded, "busy");
    busy.retry_after_ms = 1500;
    let outcome = exchange(&binding, with_token("GET", SESSION_PATH, "t"), |_| {
        Reply::Refused(busy.clone())
    });
    assert_eq!(outcome.response.headers.get_str("retry-after"), Some("2"));
}

#[test]
fn only_get_and_head_ask_the_application() {
    let binding = per_caller();
    for method in ["POST", "PUT", "DELETE"] {
        let response = respond(&binding, with_token(method, SESSION_PATH, "t"));
        assert_eq!(response.status, 405);
        assert_eq!(response.headers.get_str("allow"), Some("GET, HEAD"));
    }
}

#[test]
fn an_application_that_answers_the_session_query_with_another_error_has_the_session_refused() {
    // The server turns a plain codec error, for a name the application does
    // not know, into a refusal as a bad message, as it turns
    // `CodecError::unsupported()` into one as unsupported. Only a server
    // that asks the application for each caller sees it.
    let binding = JmapBinding::new(JmapConfig {
        session_per_caller: true,
        ..config()
    });
    for request in [
        request("GET", SESSION_PATH),
        with_token("GET", WELL_KNOWN_PATH, "t0ken"),
    ] {
        let outcome = exchange(&binding, request, |_| {
            refused(RefusalCode::BadMessage, "unknown query")
        });
        assert_eq!(outcome.messages.len(), 1);
        assert_eq!(outcome.messages[0].name_str(), SESSION_QUERY);
        assert_eq!(outcome.response.status, 400);
        assert_eq!(problem(&outcome.response)["detail"], "unknown query");
    }
    // With the setting off, as it is by default, the same application is
    // not asked, and the request gets the Session that is the same for
    // everyone.
    let off = JmapBinding::new(JmapConfig {
        session_per_caller: false,
        ..config()
    });
    let outcome = exchange(&off, request("GET", SESSION_PATH), |_| {
        refused(RefusalCode::BadMessage, "unknown query")
    });
    assert!(outcome.messages.is_empty());
    assert_eq!(outcome.response.status, 200);
    let shared = shared_session(&binding, request("GET", SESSION_PATH));
    assert_eq!(shared.status, 200);
    assert_eq!(outcome.json(), json(&shared));
}
