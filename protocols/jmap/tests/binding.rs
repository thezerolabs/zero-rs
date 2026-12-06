//! The binding from the outside: the Session resource, the API endpoint
//! with the examples of RFC 8620, and every error at both levels.

mod support;

use bytes::Bytes;
use serde_json::{Value, json};
use support::*;
use zero_rs_jmap::{
    API_PATH, Account, CORE_CAPABILITY, EVENT_SOURCE_PATH, JmapBinding, JmapConfig, JsonObject,
    MethodKind, SESSION_PATH, WELL_KNOWN_PATH,
};
use zr_core::RefusalCode;
use zr_gateway::{ConnInfo, Kind, Message, Reply};
use zr_http::{HttpBinding, Step};

/// The type and the description of an `error` method response.
fn error_of(response: &Value) -> (String, Option<String>) {
    assert_eq!(response[0], "error", "{response}");
    let kind = response[1]["type"].as_str().expect("an error has a type");
    let description = response[1]["description"].as_str().map(str::to_string);
    (kind.to_string(), description)
}

/// The type of an `error` method response.
fn kind_of(response: &Value) -> String {
    error_of(response).0
}

fn text(bytes: &Bytes) -> &str {
    std::str::from_utf8(bytes).expect("text")
}

// The Session resource.

#[test]
fn the_session_resource_is_served_at_both_paths() {
    let binding = binding();
    let mut bodies = Vec::new();
    for path in [WELL_KNOWN_PATH, SESSION_PATH] {
        let response = shared_session(&binding, request("GET", path));
        assert_eq!(response.status, 200);
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/json")
        );
        assert_eq!(
            response.headers.get_str("cache-control"),
            Some("no-cache, no-store, must-revalidate")
        );
        bodies.push(json(&response));
    }
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(
        bodies[0],
        json!({
            "capabilities": {
                "urn:ietf:params:jmap:core": {
                    "maxSizeUpload": 50000000,
                    "maxConcurrentUpload": 4,
                    "maxSizeRequest": 10000000,
                    "maxConcurrentRequests": 4,
                    "maxCallsInRequest": 16,
                    "maxObjectsInGet": 500,
                    "maxObjectsInSet": 500,
                    "collationAlgorithms": [],
                },
                "urn:ietf:params:jmap:mail": {},
            },
            "accounts": {},
            "primaryAccounts": {},
            "username": "",
            "apiUrl": "/jmap/api",
            "downloadUrl": "/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
            "uploadUrl": "/jmap/upload/{accountId}/",
            "eventSourceUrl":
                "/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}",
            "state": "75128aab4b1b",
        })
    );
    assert_eq!(WELL_KNOWN_PATH, "/.well-known/jmap");
    assert_eq!(SESSION_PATH, "/jmap/session");
    assert_eq!(API_PATH, "/jmap/api");
    assert_eq!(CORE_CAPABILITY, "urn:ietf:params:jmap:core");
}

#[test]
fn the_session_says_what_the_settings_say() {
    let mut config = JmapConfig {
        username: "john@example.com".to_string(),
        base_url: "https://jmap.example.com".to_string(),
        max_size_request: 2_000_000,
        max_calls_in_request: 32,
        collation_algorithms: vec!["i;ascii-casemap".to_string()],
        ..JmapConfig::default()
    };
    let mut details = JsonObject::new();
    details.insert("maxFoosFinangled".to_string(), json!(42));
    config
        .capabilities
        .insert("https://example.com/apis/foobar".to_string(), details);
    let mut account = Account {
        name: "john@example.com".to_string(),
        is_personal: true,
        is_read_only: false,
        ..Account::default()
    };
    account
        .account_capabilities
        .insert(MAIL.to_string(), JsonObject::new());
    config.accounts.insert("A13824".to_string(), account);
    config
        .primary_accounts
        .insert(MAIL.to_string(), "A13824".to_string());

    let binding = JmapBinding::new(config);
    let session = json(&shared_session(&binding, request("GET", WELL_KNOWN_PATH)));
    let core = &session["capabilities"][CORE];
    assert_eq!(core["maxSizeRequest"], 2_000_000);
    assert_eq!(core["maxCallsInRequest"], 32);
    assert_eq!(core["collationAlgorithms"], json!(["i;ascii-casemap"]));
    assert_eq!(
        session["capabilities"]["https://example.com/apis/foobar"],
        json!({"maxFoosFinangled": 42})
    );
    assert_eq!(
        session["accounts"],
        json!({
            "A13824": {
                "name": "john@example.com",
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {"urn:ietf:params:jmap:mail": {}},
            }
        })
    );
    assert_eq!(
        session["primaryAccounts"],
        json!({"urn:ietf:params:jmap:mail": "A13824"})
    );
    assert_eq!(session["username"], "john@example.com");
    assert_eq!(session["apiUrl"], "https://jmap.example.com/jmap/api");
    assert_eq!(
        session["uploadUrl"],
        "https://jmap.example.com/jmap/upload/{accountId}/"
    );
    // With no state in the settings, one is made.
    let state = session["state"].as_str().unwrap();
    assert!(!state.is_empty());

    // The same settings give the same session, state and all.
    let again = JmapBinding::new(JmapConfig {
        username: "jane@example.com".to_string(),
        ..JmapConfig::default()
    });
    let first = json(&shared_session(&again, request("GET", SESSION_PATH)));
    let second = json(&shared_session(
        &again.clone(),
        request("GET", SESSION_PATH),
    ));
    assert_eq!(first, second);
    assert_ne!(first["state"], session["state"]);
}

#[test]
fn every_response_carries_the_state_of_the_session() {
    for config in [config(), JmapConfig::default()] {
        let binding = JmapBinding::new(config);
        let session = json(&shared_session(&binding, request("GET", SESSION_PATH)));
        let outcome = exchange(&binding, calls("[]"), |_| unreachable!());
        assert_eq!(outcome.json()["sessionState"], session["state"]);
    }
}

#[test]
fn the_session_resource_is_read_with_get_or_head() {
    let binding = binding();
    for path in [WELL_KNOWN_PATH, SESSION_PATH] {
        let get = shared_session(&binding, request("GET", path));
        // The body of the answer to HEAD is dropped by the HTTP layer.
        let head = shared_session(&binding, request("HEAD", path));
        assert_eq!(head, get);
        for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get", ""] {
            let response = respond(&binding, request(method, path));
            assert_eq!(response.status, 405, "{method}");
            assert_eq!(response.headers.get_str("allow"), Some("GET, HEAD"));
            assert_eq!(problem(&response)["type"], "about:blank");
        }
    }
}

#[test]
fn the_api_endpoint_takes_post_only() {
    let binding = binding();
    for method in [
        "GET", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS", "post", "",
    ] {
        let mut request = calls(r#"[["Foo/get",{"accountId":"A1"},"c1"]]"#);
        request.method = Bytes::copy_from_slice(method.as_bytes());
        let response = respond(&binding, request);
        assert_eq!(response.status, 405, "{method}");
        assert_eq!(response.headers.get_str("allow"), Some("POST"));
        assert_eq!(problem(&response)["type"], "about:blank");
    }
}

#[test]
fn the_binding_takes_its_paths_and_no_others() {
    let binding = binding();
    for path in [
        WELL_KNOWN_PATH,
        SESSION_PATH,
        API_PATH,
        EVENT_SOURCE_PATH,
        "/jmap/upload/A1/",
        "/jmap/upload/x",
        "/jmap/upload/",
        "/jmap/download/A1/b1/name",
        "/jmap/download/",
    ] {
        for method in ["GET", "POST", "HEAD", "DELETE", "OPTIONS"] {
            assert!(binding.matches(&request(method, path)), "{method} {path}");
        }
        // The query is no part of the path.
        let with_query = format!("{path}?a=b");
        assert!(binding.matches(&request("GET", &with_query)));
    }
    for path in [
        "",
        "/",
        "/jmap",
        "/jmap/",
        "/jmap/api/",
        "/jmap/api/x",
        "/jmap/API",
        "/jmap/session/",
        "/.well-known/jmap/",
        "/.well-known",
        "/.well-known/JMAP",
        "/x/jmap/api",
        "jmap/api",
        "/jmap/download",
        "/jmap/upload",
        "/jmap/eventsource",
        "/jmap/eventsource/x",
        "/x/jmap/upload/A1/",
        "/jmap%2Fapi",
    ] {
        assert!(!binding.matches(&request("GET", path)), "{path}");
        assert!(!binding.matches(&request("POST", path)), "{path}");
        // Asked all the same, the binding has nothing there.
        let response = respond(&binding, request("POST", path));
        assert_eq!(response.status, 404, "{path}");
        assert_eq!(problem(&response)["type"], "about:blank");
    }
}

#[test]
fn the_body_limit_is_the_size_limit_of_a_request() {
    let binding = binding();
    assert_eq!(
        binding.body_limit(&request("POST", API_PATH)),
        Some(10_000_000)
    );
    assert_eq!(binding.body_limit(&request("GET", SESSION_PATH)), Some(0));
    assert_eq!(
        binding.body_limit(&request("GET", WELL_KNOWN_PATH)),
        Some(0)
    );
    assert_eq!(binding.body_limit(&request("POST", "/elsewhere")), None);
    // An upload may be as large as maxSizeUpload; the other paths take no
    // body.
    assert_eq!(
        binding.body_limit(&request("POST", "/jmap/upload/A1/")),
        Some(50_000_000)
    );
    assert_eq!(
        binding.body_limit(&request("GET", "/jmap/download/A1/b/n")),
        Some(0)
    );
    assert_eq!(
        binding.body_limit(&request("GET", EVENT_SOURCE_PATH)),
        Some(0)
    );

    let small = JmapBinding::new(JmapConfig {
        max_size_request: 1234,
        max_size_upload: 99,
        ..JmapConfig::default()
    });
    assert_eq!(small.body_limit(&request("POST", API_PATH)), Some(1234));
    assert_eq!(
        small.body_limit(&request("POST", "/jmap/upload/A1/")),
        Some(99)
    );
}

// The envelope.

#[test]
fn the_example_request_of_the_specification() {
    // RFC 8620 section 3.3.1, as it stands there. Its calls name no
    // account, so none of them can be routed: each has its response all
    // the same, in order and under its own id.
    let body = r#"{
      "using": [ "urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail" ],
      "methodCalls": [
        [ "method1", {
          "arg1": "arg1data",
          "arg2": "arg2data"
        }, "c1" ],
        [ "method2", {
          "arg1": "arg1data"
        }, "c2" ],
        [ "method3", {}, "c3" ]
      ]
    }"#;
    let response = respond(&binding(), post(body));
    assert_eq!(response.status, 200);
    let invalid = json!({
        "type": "invalidArguments",
        "description": "accountId is missing or not a string",
    });
    assert_eq!(
        json(&response),
        json!({
            "methodResponses": [
                ["error", invalid, "c1"],
                ["error", invalid, "c2"],
                ["error", invalid, "c3"],
            ],
            "sessionState": "75128aab4b1b",
        })
    );
}

#[test]
fn the_example_response_of_the_specification() {
    // The request of RFC 8620 section 3.3.1 with an account in each call,
    // answered as in section 3.4.1. There, method2 has a second response,
    // which is more than one reply can carry here.
    let body = r#"{
      "using": [ "urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail" ],
      "methodCalls": [
        [ "method1", {
          "accountId": "A1",
          "arg1": "arg1data",
          "arg2": "arg2data"
        }, "c1" ],
        [ "method2", {
          "accountId": "A1",
          "arg1": "arg1data"
        }, "c2" ],
        [ "method3", {"accountId": "A1"}, "c3" ]
      ]
    }"#;
    let outcome = exchange(&binding(), post(body), |message| match message.name_str() {
        "method1" => accepted(r#"{"arg1": 3, "arg2": "foo"}"#),
        "method2" => accepted(r#"{"isBlah": true}"#),
        _ => refused(RefusalCode::NotFound, ""),
    });
    assert_eq!(outcome.response.status, 200);
    assert_eq!(
        outcome.response.headers.get_str("content-type"),
        Some("application/json")
    );
    assert_eq!(
        outcome.json(),
        json!({
            "methodResponses": [
                [ "method1", {
                    "arg1": 3,
                    "arg2": "foo"
                }, "c1" ],
                [ "method2", {
                    "isBlah": true
                }, "c2" ],
                [ "error", {
                    "type":"unknownMethod"
                }, "c3" ]
            ],
            "sessionState": "75128aab4b1b"
        })
    );
    let names: Vec<&str> = outcome.messages.iter().map(Message::name_str).collect();
    assert_eq!(names, ["method1", "method2", "method3"]);
    assert_eq!(
        outcome.payload(0),
        json!({"accountId": "A1", "arg1": "arg1data", "arg2": "arg2data"})
    );
}

#[test]
fn core_echo_is_answered_by_the_binding() {
    // RFC 8620 section 4.1.
    let body = r#"{
      "using": [ "urn:ietf:params:jmap:core" ],
      "methodCalls": [[ "Core/echo", {
        "hello": true,
        "high": 5
      }, "b3ff" ]]
    }"#;
    let response = respond(&binding(), post(body));
    assert_eq!(response.status, 200);
    assert_eq!(
        json(&response),
        json!({
            "methodResponses": [[ "Core/echo", {
                "hello": true,
                "high": 5
            }, "b3ff" ]],
            "sessionState": "75128aab4b1b"
        })
    );
    // The arguments come back as they were written, not as some other
    // text that means the same.
    let response = respond(
        &binding(),
        calls(r#"[["Core/echo",{ "n" : 1.0, "big":12345678901234567890123, "e":1E2 },"c"]]"#),
    );
    let expected = concat!(
        r#"{"methodResponses":[["Core/echo",{ "n" : 1.0, "big":12345678901234567890123, "e":1E2 },"c"]],"#,
        r#""sessionState":"75128aab4b1b"}"#
    );
    assert_eq!(text(&response.body), expected);
}

#[test]
fn a_request_without_calls_has_a_response_without_responses() {
    let response = respond(&binding(), post(r#"{"using":[],"methodCalls":[]}"#));
    assert_eq!(response.status, 200);
    assert_eq!(
        text(&response.body),
        r#"{"methodResponses":[],"sessionState":"75128aab4b1b"}"#
    );
}

#[test]
fn members_the_binding_does_not_know_are_ignored() {
    let body = r#"{
        "extension": {"using": 5, "methodCalls": "none"},
        "using": ["urn:ietf:params:jmap:core"],
        "more": [1, [2, [3]]],
        "methodCalls": [["Core/echo", {"a": 1}, "c1"]],
        "last": null
    }"#;
    let response = respond(&binding(), post(body));
    assert_eq!(
        json(&response)["methodResponses"],
        json!([["Core/echo", {"a": 1}, "c1"]])
    );
}

#[test]
fn created_ids_come_back_when_they_were_sent() {
    let body = r#"{
        "using": ["urn:ietf:params:jmap:core"],
        "methodCalls": [["Core/echo", {}, "c1"]],
        "createdIds": { "k1" : "id-1", "k2":"id-2" }
    }"#;
    let response = respond(&binding(), post(body));
    assert_eq!(
        json(&response),
        json!({
            "methodResponses": [["Core/echo", {}, "c1"]],
            "createdIds": {"k1": "id-1", "k2": "id-2"},
            "sessionState": "75128aab4b1b",
        })
    );
    // An empty map is still a map that was sent.
    let body = r#"{"createdIds":{},"using":[],"methodCalls":[]}"#;
    let response = respond(&binding(), post(body));
    assert_eq!(
        text(&response.body),
        r#"{"methodResponses":[],"createdIds":{},"sessionState":"75128aab4b1b"}"#
    );
    // Without it in the request there is none in the response.
    let response = respond(&binding(), calls("[]"));
    assert_eq!(json(&response).get("createdIds"), None);
}

#[test]
fn names_and_ids_are_written_back_as_json_strings() {
    let body = "{\"using\":[],\"methodCalls\":[\
                [\"Core/echo\",{},\"quote \\\" slash \\\\ line \\n tab \\t nul \\u0000 e \\u00e9\"],\
                [\"Me\\\"thod\\n\",{\"accountId\":\"A1\"},\"\"],\
                [\"\",{\"accountId\":\"A1\"},\"c3\"]]}";
    let outcome = exchange(&binding(), post(body), |_| accepted("{}"));
    assert_eq!(
        outcome.json()["methodResponses"],
        json!([
            [
                "Core/echo",
                {},
                "quote \" slash \\ line \n tab \t nul \u{0} e \u{e9}"
            ],
            ["Me\"thod\n", {}, ""],
            ["", {}, "c3"],
        ])
    );
    assert_eq!(outcome.messages[0].name_str(), "Me\"thod\n");
    assert_eq!(outcome.messages[1].name_str(), "");
}

// From a method call to a gateway message.

#[test]
fn a_method_call_becomes_one_gateway_message() {
    let mut request =
        calls(r#"[["Email/set",{ "accountId" : "A1", "create": {"k": {"n": 1.50}} },"c1"]]"#);
    request.headers.push("authorization", "Bearer secret.token");
    let outcome = exchange(&binding(), request, |_| {
        accepted(r#"{"created":{"k":{"id":"e1"}}}"#)
    });
    assert_eq!(outcome.messages.len(), 1);
    let message = &outcome.messages[0];
    assert_eq!(message.kind, Kind::Command);
    assert_eq!(message.name_str(), "Email/set");
    assert_eq!(&message.key[..], b"A1");
    // The arguments are the client's own bytes.
    assert_eq!(
        text(&message.payload),
        r#"{ "accountId" : "A1", "create": {"k": {"n": 1.50}} }"#
    );
    assert_eq!(&message.credential[..], b"secret.token");
    assert_eq!(message.idem, None);
    assert_eq!(message.after, None);
    assert!(!message.early);
    assert!(message.principal.is_empty());
    assert!(message.tenant.is_empty());
    assert_eq!(
        outcome.responses(),
        [json!(["Email/set", {"created": {"k": {"id": "e1"}}}, "c1"])]
    );
}

#[test]
fn methods_that_only_read_are_queries() {
    let body = r#"[
        ["Email/get", {"accountId": "A1"}, "a"],
        ["Email/query", {"accountId": "A1"}, "b"],
        ["Email/changes", {"accountId": "A1"}, "c"],
        ["Email/queryChanges", {"accountId": "A1"}, "d"],
        ["Email/set", {"accountId": "A1"}, "e"],
        ["Email/copy", {"accountId": "A1"}, "f"],
        ["Email/import", {"accountId": "A1"}, "g"],
        ["Email/parse", {"accountId": "A1"}, "h"],
        ["SearchSnippet/get", {"accountId": "A1"}, "i"],
        ["Email/getting", {"accountId": "A1"}, "j"]
    ]"#;
    let outcome = exchange(&binding(), calls(body), |message| match message.kind {
        Kind::Query => answered("{}"),
        _ => accepted("{}"),
    });
    let kinds: Vec<Kind> = outcome.messages.iter().map(|m| m.kind).collect();
    use Kind::{Command, Query};
    assert_eq!(
        kinds,
        [
            Query, Query, Query, Query, Command, Command, Command, Command, Query, Command
        ]
    );
    assert_eq!(outcome.responses().len(), 10);
}

#[test]
fn the_settings_can_say_what_kind_a_method_is() {
    let mut config = config();
    config
        .methods
        .insert("Email/parse".to_string(), MethodKind::Query);
    config
        .methods
        .insert("Counter/get".to_string(), MethodKind::Command);
    let binding = JmapBinding::new(config);
    let body = r#"[
        ["Email/parse", {"accountId": "A1"}, "a"],
        ["Counter/get", {"accountId": "A1"}, "b"],
        ["Email/get", {"accountId": "A1"}, "c"],
        ["Email/set", {"accountId": "A1"}, "d"]
    ]"#;
    let outcome = exchange(&binding, calls(body), |_| accepted("{}"));
    let kinds: Vec<Kind> = outcome.messages.iter().map(|m| m.kind).collect();
    assert_eq!(
        kinds,
        [Kind::Query, Kind::Command, Kind::Query, Kind::Command]
    );
}

#[test]
fn the_account_is_the_routing_key() {
    let body = "[[\"Foo/get\",{\"accountId\":\"A13824\"},\"a\"],\
                [\"Foo/get\",{\"ids\":null,\"accountId\":\"user/7 \\\"x\\\"\"},\"b\"],\
                [\"Foo/get\",{\"accountId\":\"\"},\"c\"],\
                [\"Foo/get\",{\"accountId\":\"\\u00e9\"},\"d\"]]";
    let outcome = exchange(&binding(), calls(body), |_| answered("{}"));
    let keys: Vec<&[u8]> = outcome.messages.iter().map(|m| &m.key[..]).collect();
    assert_eq!(
        keys,
        [&b"A13824"[..], b"user/7 \"x\"", b"", "\u{e9}".as_bytes()]
    );
}

#[test]
fn a_call_without_an_account_is_an_invalid_argument() {
    let body = r#"[
        ["Foo/get", {}, "a"],
        ["Foo/get", {"accountId": null}, "b"],
        ["Foo/get", {"accountId": 5}, "c"],
        ["Foo/get", {"accountId": ["A1"]}, "d"],
        ["Foo/get", {"accountId": {"id": "A1"}}, "e"],
        ["Foo/get", {"accountid": "A1"}, "f"],
        ["Foo/get", {"filter": {"accountId": "A1"}}, "g"],
        ["Foo/set", {"accountId": true}, "h"],
        ["Foo/get", {"accountId": "A1"}, "i"]
    ]"#;
    let outcome = exchange(&binding(), calls(body), |_| answered("{}"));
    let responses = outcome.responses();
    assert_eq!(responses.len(), 9);
    for (response, id) in responses
        .iter()
        .zip(["a", "b", "c", "d", "e", "f", "g", "h"])
    {
        assert_eq!(response[2], id);
        assert_eq!(
            error_of(response),
            (
                "invalidArguments".to_string(),
                Some("accountId is missing or not a string".to_string())
            )
        );
    }
    // Only the last call reached the application.
    assert_eq!(responses[8], json!(["Foo/get", {}, "i"]));
    assert_eq!(outcome.messages.len(), 1);
}

#[test]
fn the_bearer_token_is_the_credential_of_every_call() {
    let credential = |header: Option<&'static str>| {
        let mut request =
            calls(r#"[["Foo/get",{"accountId":"A1"},"a"],["Foo/set",{"accountId":"A1"},"b"]]"#);
        if let Some(value) = header {
            request.headers.push("authorization", value);
        }
        let outcome = exchange(&binding(), request, |_| accepted("{}"));
        assert_eq!(outcome.messages.len(), 2);
        assert_eq!(
            outcome.messages[0].credential,
            outcome.messages[1].credential
        );
        outcome.messages[0].credential.clone()
    };
    assert_eq!(&credential(Some("Bearer abc.def"))[..], b"abc.def");
    assert_eq!(&credential(Some("bearer   abc  "))[..], b"abc");
    assert_eq!(&credential(Some("Basic dXNlcjpwYXNz"))[..], b"");
    assert_eq!(&credential(Some("Bearer"))[..], b"");
    assert_eq!(&credential(None)[..], b"");
}

#[test]
fn a_request_in_early_data_makes_no_call() {
    let mut request =
        calls(r#"[["Foo/get",{"accountId":"A1"},"a"],["Foo/set",{"accountId":"A1"},"b"]]"#);
    request.early = true;
    // Nothing reaches the gateway: the request as a whole waits for the
    // handshake.
    let response = respond(&binding(), request);
    assert_eq!(response.status, 425);
    assert_eq!(problem(&response)["type"], "about:blank");
}

// One call at a time.

#[test]
fn three_calls_are_made_one_at_a_time_and_in_order() {
    let binding = binding();
    let body = r##"{
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [
            ["Mailbox/query", {"accountId": "A1", "filter": {"role": "inbox"}}, "q"],
            ["Mailbox/get", {
                "accountId": "A1",
                "#ids": {"resultOf": "q", "name": "Mailbox/query", "path": "/ids"}
            }, "g"],
            ["Mailbox/set", {
                "accountId": "A2",
                "update": {"mb1": {"name": "In"}}
            }, "s"]
        ]
    }"##;

    // The first call goes out, and nothing else is known of the others.
    let step = start(&binding, post(body), &ConnInfo::memory(7));
    let Step::Submit { message, state } = step else {
        panic!("the first call should go to the gateway");
    };
    assert_eq!(message.kind, Kind::Query);
    assert_eq!(message.name_str(), "Mailbox/query");
    assert_eq!(&message.key[..], b"A1");
    assert_eq!(message.request, 0);
    assert_eq!(
        serde_json::from_slice::<Value>(&message.payload).unwrap(),
        json!({"accountId": "A1", "filter": {"role": "inbox"}})
    );

    // Its answer is what the second call is made from.
    let step = binding.resume(state, answered(r#"{"accountId":"A1","ids":["mb1","mb2"]}"#));
    let Step::Submit { message, state } = step else {
        panic!("the second call should go to the gateway");
    };
    assert_eq!(message.kind, Kind::Query);
    assert_eq!(message.name_str(), "Mailbox/get");
    assert_eq!(&message.key[..], b"A1");
    assert_eq!(
        serde_json::from_slice::<Value>(&message.payload).unwrap(),
        json!({"accountId": "A1", "ids": ["mb1", "mb2"]})
    );

    // The gateway refuses the second. The third is made all the same.
    let step = binding.resume(state, refused(RefusalCode::Overloaded, "the queue is full"));
    let Step::Submit { message, state } = step else {
        panic!("the third call should go to the gateway");
    };
    assert_eq!(message.kind, Kind::Command);
    assert_eq!(message.name_str(), "Mailbox/set");
    assert_eq!(&message.key[..], b"A2");

    // With the last reply the response is whole.
    let step = binding.resume(
        state,
        accepted(r#"{"accountId":"A2","updated":{"mb1":null}}"#),
    );
    let Step::Respond(response) = step else {
        panic!("the exchange should be over");
    };
    assert_eq!(response.status, 200);
    assert_eq!(
        json(&response),
        json!({
            "methodResponses": [
                ["Mailbox/query", {"accountId": "A1", "ids": ["mb1", "mb2"]}, "q"],
                ["error", {
                    "type": "serverUnavailable",
                    "description": "the queue is full"
                }, "g"],
                ["Mailbox/set", {"accountId": "A2", "updated": {"mb1": null}}, "s"],
            ],
            "sessionState": "75128aab4b1b",
        })
    );
}

#[test]
fn exchanges_do_not_touch_each_other() {
    // One binding, two requests whose steps are taken in turns.
    let binding = binding();
    let conn = ConnInfo::memory(1);
    let first = calls(r#"[["A/get",{"accountId":"1"},"a1"],["A/set",{"accountId":"1"},"a2"]]"#);
    let second = calls(r#"[["B/get",{"accountId":"2"},"b1"],["B/set",{"accountId":"2"},"b2"]]"#);
    let Step::Submit { state: one, .. } = start(&binding, first, &conn) else {
        panic!("a call should go out");
    };
    let Step::Submit { state: two, .. } = start(&binding, second, &conn) else {
        panic!("a call should go out");
    };
    let Step::Submit {
        message,
        state: two,
    } = binding.resume(two, answered(r#"{"n":21}"#))
    else {
        panic!("a call should go out");
    };
    assert_eq!(message.name_str(), "B/set");
    let Step::Submit {
        message,
        state: one,
    } = binding.resume(one, answered(r#"{"n":11}"#))
    else {
        panic!("a call should go out");
    };
    assert_eq!(message.name_str(), "A/set");
    let Step::Respond(first) = binding.resume(one, accepted(r#"{"n":12}"#)) else {
        panic!("the exchange should be over");
    };
    let Step::Respond(second) = binding.resume(two, accepted(r#"{"n":22}"#)) else {
        panic!("the exchange should be over");
    };
    assert_eq!(
        json(&first)["methodResponses"],
        json!([["A/get", {"n": 11}, "a1"], ["A/set", {"n": 12}, "a2"]])
    );
    assert_eq!(
        json(&second)["methodResponses"],
        json!([["B/get", {"n": 21}, "b1"], ["B/set", {"n": 22}, "b2"]])
    );
}

#[test]
fn a_state_that_is_not_the_bindings_is_answered_500() {
    let binding = binding();
    for state in [
        Box::new(5u32) as zr_http::State,
        Box::new(String::from("state")),
        Box::new(()),
    ] {
        let Step::Respond(response) = binding.resume(state, accepted("{}")) else {
            panic!("there is nothing to go on with");
        };
        assert_eq!(response.status, 500);
        assert_eq!(problem(&response)["type"], "about:blank");
    }
}

// Request-level errors.

#[test]
fn a_caller_the_checks_refuse_is_answered_401_before_its_body_is_read() {
    let binding = binding();
    let mut request = request("POST", API_PATH);
    request.headers.push("authorization", "Bearer n0t-ours");
    request.headers.push("content-type", "text/plain");
    request.body = Bytes::from_static(b"not json");
    let mut judged = Vec::new();
    let outcome = exchange_judged(
        &binding,
        request,
        |message| {
            judged.push(message.clone());
            Err(zr_core::Refusal::new(
                RefusalCode::Unauthorized,
                "unknown token",
            ))
        },
        |message| panic!("no call is made for a caller refused: {message:?}"),
    );
    let response = &outcome.response;
    assert_eq!(response.status, 401, "{response:?}");
    assert_eq!(response.headers.get_str("www-authenticate"), Some("Bearer"));
    assert_eq!(problem(response)["detail"], "unknown token");
    // The gateway judged the token alone: a query with no key and no
    // payload, which goes nowhere.
    assert_eq!(judged.len(), 1);
    assert_eq!(judged[0].kind, Kind::Query);
    assert_eq!(judged[0].name_str(), "zr.jmap.request");
    assert_eq!(&judged[0].credential[..], b"n0t-ours");
    assert!(judged[0].key.is_empty());
    assert!(judged[0].payload.is_empty());
    assert!(outcome.messages.is_empty());
}

#[test]
fn a_request_that_is_not_json() {
    let binding = binding();
    let deep = format!(
        r#"{{"using":[],"methodCalls":[],"x":{}{}}}"#,
        "[".repeat(64),
        "]".repeat(64)
    );
    let bodies: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b" ".to_vec(),
        b"not json".to_vec(),
        b"{".to_vec(),
        br#"{"using":[],"methodCalls":[]"#.to_vec(),
        br#"{"using":[],"methodCalls":[],}"#.to_vec(),
        br#"{"using":[],"methodCalls":[]} extra"#.to_vec(),
        br#"{"using":[],"methodCalls":[]}{}"#.to_vec(),
        br#"{'using':[],'methodCalls':[]}"#.to_vec(),
        br#"{"using":[],"methodCalls":[["Core/echo",{"n":01},"c"]]}"#.to_vec(),
        br#"{"using":[],"methodCalls":[["Core/echo",{"n":NaN},"c"]]}"#.to_vec(),
        br#"{"using":[],"methodCalls":[["Core/echo",{"n":1e999},"c"]]}"#.to_vec(),
        b"{\"using\":[],\"methodCalls\":[[\"Core/echo\",{\"s\":\"a\tb\"},\"c\"]]}".to_vec(),
        b"{\"using\":[],\"methodCalls\":[[\"Core/echo\",{\"s\":\"\\ud800\"},\"c\"]]}".to_vec(),
        b"{\"using\":[],\"methodCalls\":[[\"Core/echo\",{\"s\":\"\\q\"},\"c\"]]}".to_vec(),
        // Not UTF-8.
        b"{\"using\":[],\"methodCalls\":[[\"Core/echo\",{\"s\":\"\xff\"},\"c\"]]}".to_vec(),
        b"\xff\xfe{\x00}\x00".to_vec(),
        // A byte order mark.
        b"\xef\xbb\xbf{\"using\":[],\"methodCalls\":[]}".to_vec(),
        // A member name twice in one object, which I-JSON does not allow.
        br#"{"using":[],"methodCalls":[],"using":[]}"#.to_vec(),
        br#"{"using":[],"methodCalls":[["Core/echo",{"a":1,"a":2},"c"]]}"#.to_vec(),
        br#"{"using":[],"methodCalls":[["Core/echo",{"a":{"b":[{"c":1,"c":1}]}},"c"]]}"#.to_vec(),
        // Nested deeper than the binding reads.
        deep.into_bytes(),
    ];
    for body in bodies {
        let shown = String::from_utf8_lossy(&body).into_owned();
        let response = respond(&binding, post(body));
        assert_eq!(jmap_problem(&response), "notJSON", "{shown}");
    }
}

#[test]
fn a_request_that_says_it_is_not_json() {
    let binding = binding();
    let body = r#"{"using":[],"methodCalls":[]}"#;
    let with = |content_type: Option<&'static str>| {
        let mut request = post(body);
        request.headers.remove("content-type");
        if let Some(value) = content_type {
            request.headers.push("content-type", value);
        }
        respond(&binding, request)
    };
    for content_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "application/json-seq",
        "application/problem+json",
        "text/json",
        "",
    ] {
        let response = with(Some(content_type));
        assert_eq!(jmap_problem(&response), "notJSON", "{content_type}");
        assert_eq!(
            problem(&response)["detail"],
            "The content type of the request is not application/json."
        );
    }
    for content_type in [
        "application/json",
        "application/json; charset=utf-8",
        "application/json;charset=UTF-8",
        "Application/JSON",
    ] {
        assert_eq!(with(Some(content_type)).status, 200, "{content_type}");
    }
    // A request that does not say what it is is not read.
    assert_eq!(jmap_problem(&with(None)), "notJSON");
}

#[test]
fn a_request_that_does_not_say_it_is_json_makes_no_call() {
    let binding = binding();
    let body =
        format!(r#"{{"using":["{CORE}"],"methodCalls":[["Foo/get",{{"accountId":"A1"}},"c0"]]}}"#);
    let with = |content_type: Option<&'static str>| {
        let mut request = post(body.clone());
        request.headers.remove("content-type");
        if let Some(value) = content_type {
            request.headers.push("content-type", value);
        }
        exchange(&binding, request, |_| answered(r#"{"list":[]}"#))
    };
    for content_type in [
        None,
        Some(""),
        Some("text/plain"),
        Some("application/jsonx"),
        Some("application/json-patch+json"),
    ] {
        let outcome = with(content_type);
        assert!(outcome.messages.is_empty(), "{content_type:?}");
        assert_eq!(outcome.response.status, 400, "{content_type:?}");
        assert_eq!(jmap_problem(&outcome.response), "notJSON");
    }
    for content_type in [
        "application/json",
        "APPLICATION/JSON",
        "application/json; charset=utf-8",
        "Application/Json;Charset=UTF-8",
    ] {
        let outcome = with(Some(content_type));
        assert_eq!(outcome.messages.len(), 1, "{content_type}");
        assert_eq!(outcome.response.status, 200, "{content_type}");
    }
}

#[test]
fn json_that_is_not_a_request() {
    let binding = binding();
    for body in [
        "null",
        "true",
        "42",
        "\"request\"",
        "[]",
        "{}",
        r#"[{"using":[],"methodCalls":[]}]"#,
        r#"{"using":[]}"#,
        r#"{"methodCalls":[]}"#,
        r#"{"using":"urn:ietf:params:jmap:core","methodCalls":[]}"#,
        r#"{"using":[1],"methodCalls":[]}"#,
        r#"{"using":null,"methodCalls":[]}"#,
        r#"{"using":[],"methodCalls":{}}"#,
        r#"{"using":[],"methodCalls":null}"#,
        r#"{"using":[],"methodCalls":["Core/echo"]}"#,
        r#"{"using":[],"methodCalls":[["Core/echo"]]}"#,
        r#"{"using":[],"methodCalls":[["Core/echo",{}]]}"#,
        r#"{"using":[],"methodCalls":[["Core/echo",{},"c","more"]]}"#,
        r#"{"using":[],"methodCalls":[["Core/echo",[],"c"]]}"#,
        r#"{"using":[],"methodCalls":[["Core/echo",null,"c"]]}"#,
        r#"{"using":[],"methodCalls":[["Core/echo","{}","c"]]}"#,
        r#"{"using":[],"methodCalls":[[5,{},"c"]]}"#,
        r#"{"using":[],"methodCalls":[["Core/echo",{},5]]}"#,
        r#"{"using":[],"methodCalls":[["Core/echo",{},null]]}"#,
        r#"{"using":[],"methodCalls":[{"name":"Core/echo","arguments":{},"id":"c"}]}"#,
        r#"{"using":[],"methodCalls":[],"createdIds":[]}"#,
        r#"{"using":[],"methodCalls":[],"createdIds":null}"#,
        r#"{"using":[],"methodCalls":[],"createdIds":{"k":1}}"#,
        // A good call does not make up for a bad one after it.
        r#"{"using":[],"methodCalls":[["Core/echo",{},"c"],["Core/echo",{}]]}"#,
    ] {
        let response = respond(&binding, post(body));
        assert_eq!(jmap_problem(&response), "notRequest", "{body}");
    }
    // The detail says where, in words that are the server's own.
    let response = respond(
        &binding,
        post("{\"using\":[],\n\"methodCalls\":[[\"a secret name\",5,\"c\"]]}"),
    );
    let detail = problem(&response)["detail"].as_str().unwrap().to_string();
    assert!(detail.contains("line 2"), "{detail}");
    assert!(!detail.contains("secret"), "{detail}");
}

#[test]
fn a_capability_the_server_does_not_have() {
    // The first example of RFC 8620 section 3.6.1.1.
    let body = r#"{
        "using": ["urn:ietf:params:jmap:core", "https://example.com/apis/foobar"],
        "methodCalls": [["Foo/get", {"accountId": "A1"}, "c1"]]
    }"#;
    let response = respond(&binding(), post(body));
    assert_eq!(response.status, 400);
    assert_eq!(response.headers.get_str("content-type"), Some(PROBLEM));
    assert_eq!(
        json(&response),
        json!({
            "type": "urn:ietf:params:jmap:error:unknownCapability",
            "status": 400,
            "detail": "The Request object used capability \
                       'https://example.com/apis/foobar', which is not supported \
                       by this server."
        })
    );

    let using = |using: &str| {
        let body = format!(r#"{{"using":{using},"methodCalls":[]}}"#);
        respond(&binding(), post(body))
    };
    // The capabilities of the server, in any order and any number of times.
    for known in [
        "[]".to_string(),
        format!(r#"["{CORE}"]"#),
        format!(r#"["{MAIL}"]"#),
        format!(r#"["{MAIL}","{CORE}","{MAIL}"]"#),
    ] {
        assert_eq!(using(&known).status, 200, "{known}");
    }
    // Any other, and the first of them is the one named.
    let response = using(&format!(
        r#"["{CORE}","urn:ietf:params:jmap:contacts","urn:ietf:params:jmap:calendars"]"#
    ));
    assert_eq!(jmap_problem(&response), "unknownCapability");
    assert_eq!(
        problem(&response)["detail"],
        "The Request object used capability 'urn:ietf:params:jmap:contacts', which is not \
         supported by this server."
    );
    for unknown in [
        r#"[""]"#,
        r#"["URN:IETF:PARAMS:JMAP:CORE"]"#,
        r#"["urn:ietf:params:jmap:core "]"#,
        r#"["urn:ietf:params:jmap:mail:extra"]"#,
    ] {
        assert_eq!(
            jmap_problem(&using(unknown)),
            "unknownCapability",
            "{unknown}"
        );
    }
    // A name of any length makes an answer of a moderate one.
    let long = format!(r#"["{}"]"#, "x".repeat(100_000));
    let response = using(&long);
    assert_eq!(jmap_problem(&response), "unknownCapability");
    assert!(response.body.len() < 1000, "{}", response.body.len());
}

#[test]
fn a_request_larger_than_the_server_takes() {
    // The second example of RFC 8620 section 3.6.1.1.
    let binding = JmapBinding::new(JmapConfig {
        max_size_request: 200,
        ..config()
    });
    let call = r#"["Core/echo",{"padding":"0123456789012345678901234567890123456789"},"c"]"#;
    let fits = format!(r#"{{"using":[],"methodCalls":[{call},{call}]}}"#);
    assert!(fits.len() <= 200, "{}", fits.len());
    assert_eq!(respond(&binding, post(fits.clone())).status, 200);

    let exact = format!("{fits}{}", " ".repeat(200 - fits.len()));
    assert_eq!(respond(&binding, post(exact.clone())).status, 200);

    let over = format!("{exact} ");
    let response = respond(&binding, post(over));
    assert_eq!(response.status, 400);
    assert_eq!(response.headers.get_str("content-type"), Some(PROBLEM));
    assert_eq!(
        json(&response),
        json!({
            "type": "urn:ietf:params:jmap:error:limit",
            "limit": "maxSizeRequest",
            "status": 400,
            "detail": "The request is larger than the server is willing to \
                       process."
        })
    );
    // The size is looked at before anything else is.
    let response = respond(&binding, post(vec![0xff; 201]));
    assert_eq!(jmap_problem(&response), "limit");
    assert_eq!(problem(&response)["limit"], "maxSizeRequest");
}

#[test]
fn a_request_with_more_calls_than_the_server_takes() {
    let request = |count: usize| {
        let all = vec![r#"["Foo/get",{"accountId":"A1"},"c"]"#; count].join(",");
        calls(&format!("[{all}]"))
    };
    // The default is sixteen.
    let outcome = exchange(&binding(), request(16), |_| answered("{}"));
    assert_eq!(outcome.responses().len(), 16);
    assert_eq!(outcome.messages.len(), 16);

    for count in [17, 18, 1000] {
        let response = respond(&binding(), request(count));
        assert_eq!(jmap_problem(&response), "limit", "{count}");
        assert_eq!(
            json(&response),
            json!({
                "type": "urn:ietf:params:jmap:error:limit",
                "limit": "maxCallsInRequest",
                "status": 400,
                "detail": "The request has more method calls than the server is willing to \
                           process."
            })
        );
    }

    let binding = JmapBinding::new(JmapConfig {
        max_calls_in_request: 2,
        ..config()
    });
    assert_eq!(
        exchange(&binding, request(2), |_| answered("{}"))
            .messages
            .len(),
        2
    );
    assert_eq!(jmap_problem(&respond(&binding, request(3))), "limit");
    // Calls the binding answers by itself count like any other.
    let echoes = calls(r#"[["Core/echo",{},"a"],["Core/echo",{},"b"],["Core/echo",{},"c"]]"#);
    assert_eq!(jmap_problem(&respond(&binding, echoes)), "limit");
}

#[test]
fn nothing_of_a_request_is_done_when_any_of_it_is_wrong() {
    // The first call is good. The request is turned down as a whole.
    let good = r#"["Foo/set",{"accountId":"A1"},"c1"]"#;
    let binding = binding();
    for body in [
        format!(r#"{{"using":[],"methodCalls":[{good},["Foo/set",{{}}]]}}"#),
        format!(r#"{{"using":[],"methodCalls":[{good}],"x":}}"#),
        format!(r#"{{"using":["urn:example:none"],"methodCalls":[{good}]}}"#),
        format!(r#"{{"using":[],"methodCalls":[{good}],"createdIds":5}}"#),
        format!(
            r#"{{"using":[],"methodCalls":[{}]}}"#,
            vec![good; 17].join(",")
        ),
    ] {
        let response = respond(&binding, post(body));
        assert_eq!(response.status, 400);
    }
}

// Method-level errors.

#[test]
fn every_refusal_has_its_error() {
    let body = r#"[
        ["Foo/set", {"accountId": "A1"}, "first"],
        ["Foo/get", {"accountId": "A1"}, "second"]
    ]"#;
    for (code, kind) in REFUSALS {
        // Refused with words, and then without.
        let mut detail = Some("the reason it gave");
        let outcome = exchange(&binding(), calls(body), |_| {
            refused(code, detail.take().unwrap_or(""))
        });
        assert_eq!(outcome.messages.len(), 2, "{code:?}");
        let responses = outcome.responses();
        assert_eq!(
            responses[0],
            json!(["error", {"type": kind, "description": "the reason it gave"}, "first"]),
            "{code:?}"
        );
        assert_eq!(
            responses[1],
            json!(["error", {"type": kind}, "second"]),
            "{code:?}"
        );
    }
}

#[test]
fn too_large_is_request_too_large_only_for_get_and_set() {
    let body = r#"[
        ["Foo/get", {"accountId": "A1"}, "c0"],
        ["Foo/set", {"accountId": "A1"}, "c1"],
        ["Foo/query", {"accountId": "A1"}, "c2"],
        ["Foo/changes", {"accountId": "A1"}, "c3"],
        ["Foo/queryChanges", {"accountId": "A1"}, "c4"],
        ["Foo/copy", {"accountId": "A1"}, "c5"]
    ]"#;
    let outcome = exchange(&binding(), calls(body), |_| {
        refused(RefusalCode::TooLarge, "too many items")
    });
    assert_eq!(outcome.messages.len(), 6);
    assert_eq!(
        outcome.responses(),
        vec![
            json!(["error", {"type": "requestTooLarge", "description": "too many items"}, "c0"]),
            json!(["error", {"type": "requestTooLarge", "description": "too many items"}, "c1"]),
            json!(["error", {"type": "serverFail", "description": "too many items"}, "c2"]),
            json!(["error", {"type": "serverFail", "description": "too many items"}, "c3"]),
            json!(["error", {"type": "serverFail", "description": "too many items"}, "c4"]),
            json!(["error", {"type": "serverFail", "description": "too many items"}, "c5"]),
        ]
    );
}

#[test]
fn a_rejection_with_a_type_is_the_error() {
    let body = r#"[["Foo/set", {"accountId": "A1"}, "c1"]]"#;
    for rejection in [
        r#"{"type":"accountNotFound"}"#,
        r#"{"type":"stateMismatch","description":"the state is 7 now"}"#,
        r#" { "type" : "invalidArguments" , "arguments" : ["ids", "filter"] } "#,
        r#"{"properties":["name"],"type":"invalidProperties"}"#,
        r#"{"type":"anErrorOfTheApplicationsOwn","nested":{"type":5}}"#,
    ] {
        let outcome = exchange(&binding(), calls(body), |_| rejected(rejection));
        let expected: Value = serde_json::from_str(rejection).unwrap();
        assert_eq!(
            outcome.responses(),
            [json!(["error", expected, "c1"])],
            "{rejection}"
        );
    }
}

#[test]
fn any_other_rejection_is_an_invalid_argument() {
    let body = r#"[["Foo/set", {"accountId": "A1"}, "c1"]]"#;
    let cases: [(&[u8], Option<&str>); 9] = [
        (b"the name is taken", Some("the name is taken")),
        (b"", None),
        (b"{\"reason\":\"no\"}", Some("{\"reason\":\"no\"}")),
        (b"{\"type\":404}", Some("{\"type\":404}")),
        (b"{\"type\":null}", Some("{\"type\":null}")),
        (b"[{\"type\":\"x\"}]", Some("[{\"type\":\"x\"}]")),
        (b"\"accountNotFound\"", Some("\"accountNotFound\"")),
        (b"{\"type\":\"cut short\"", Some("{\"type\":\"cut short\"")),
        (b"bad \xff byte", Some("bad \u{fffd} byte")),
    ];
    for (rejection, description) in cases {
        let outcome = exchange(&binding(), calls(body), |_| {
            rejected(Bytes::copy_from_slice(rejection))
        });
        let responses = outcome.responses();
        assert_eq!(responses.len(), 1);
        assert_eq!(
            error_of(&responses[0]),
            (
                "invalidArguments".to_string(),
                description.map(str::to_string)
            ),
            "{:?}",
            String::from_utf8_lossy(rejection)
        );
    }
}

#[test]
fn an_answer_that_is_not_a_json_object_is_a_failure_of_the_server() {
    let body =
        r#"[["Foo/set", {"accountId": "A1"}, "c1"], ["Foo/get", {"accountId": "A1"}, "c2"]]"#;
    for answer in [
        &b""[..],
        b"null",
        b"[]",
        b"[{\"list\":[]}]",
        b"\"ok\"",
        b"17",
        b"ok",
        b"{\"list\":[}",
        b"{\"list\":[]} trailing",
        b"{\"list\":[]}{}",
        b"{\"list\":\"\xff\"}",
    ] {
        let outcome = exchange(&binding(), calls(body), |message| {
            let answer = Bytes::copy_from_slice(answer);
            match message.kind {
                Kind::Query => answered(answer),
                _ => accepted(answer),
            }
        });
        let responses = outcome.responses();
        assert_eq!(responses.len(), 2);
        for (response, id) in responses.iter().zip(["c1", "c2"]) {
            assert_eq!(response[2], id);
            assert_eq!(
                error_of(response),
                (
                    "serverFail".to_string(),
                    Some(
                        "the application answered with something other than a JSON object"
                            .to_string()
                    )
                ),
                "{:?}",
                String::from_utf8_lossy(answer)
            );
        }
    }
}

#[test]
fn a_reply_that_answers_no_call_is_a_failure_of_the_server() {
    let body = r#"[["Foo/set", {"accountId": "A1"}, "c1"], ["Core/echo", {"after": true}, "c2"]]"#;
    let replies = [
        Reply::Signalled,
        Reply::Unsubscribed,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position()),
        },
        Reply::Push {
            topic: Bytes::from_static(b"topic"),
            place: zr_core::Place::whole(position()),
            body: Bytes::from_static(b"{}"),
        },
        Reply::Lagged {
            topic: Bytes::from_static(b"topic"),
            position: position(),
        },
    ];
    for reply in replies {
        let outcome = exchange(&binding(), calls(body), |_| reply.clone());
        let responses = outcome.responses();
        assert_eq!(kind_of(&responses[0]), "serverFail");
        assert_eq!(responses[1], json!(["Core/echo", {"after": true}, "c2"]));
    }
}

#[test]
fn an_error_does_not_stop_the_calls_after_it() {
    let body = r##"[
        ["Foo/set", {"accountId": "A1"}, "c1"],
        ["Foo/get", {}, "c2"],
        ["Foo/get", {"accountId": "A1", "#ids": {"resultOf": "none", "name": "x", "path": "/"}}, "c3"],
        ["Foo/get", {"accountId": "A1", "ids": [], "#ids": {"resultOf": "c1", "name": "x", "path": "/"}}, "c4"],
        ["Foo/query", {"accountId": "A1"}, "c5"],
        ["Foo/changes", {"accountId": "A1"}, "c6"],
        ["Foo/copy", {"accountId": "A1"}, "c7"],
        ["Core/echo", {"still": "here"}, "c8"],
        ["Foo/get", {"accountId": "A1"}, "c9"]
    ]"##;
    let outcome = exchange(&binding(), calls(body), |message| {
        match message.name_str() {
            "Foo/set" => rejected(r#"{"type":"accountReadOnly"}"#),
            "Foo/query" => refused(RefusalCode::Forbidden, ""),
            "Foo/changes" => answered("not json"),
            "Foo/copy" => rejected("no"),
            _ => answered(r#"{"list":[]}"#),
        }
    });
    let responses = outcome.responses();
    let kinds: Vec<String> = responses[..7].iter().map(kind_of).collect();
    assert_eq!(
        kinds,
        [
            "accountReadOnly",
            "invalidArguments",
            "invalidResultReference",
            "invalidArguments",
            "forbidden",
            "serverFail",
            "invalidArguments",
        ]
    );
    assert_eq!(responses[7], json!(["Core/echo", {"still": "here"}, "c8"]));
    assert_eq!(responses[8], json!(["Foo/get", {"list": []}, "c9"]));
    let ids: Vec<&str> = responses.iter().map(|r| r[2].as_str().unwrap()).collect();
    assert_eq!(ids, ["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9"]);
    // The calls the binding answered by itself never reached the gateway.
    let names: Vec<&str> = outcome.messages.iter().map(Message::name_str).collect();
    assert_eq!(
        names,
        ["Foo/set", "Foo/query", "Foo/changes", "Foo/copy", "Foo/get"]
    );
}

// Result references.

#[test]
fn the_first_result_reference_example_of_the_specification() {
    // RFC 8620 section 3.7.
    let body = r##"{
      "using": [ "urn:ietf:params:jmap:core" ],
      "methodCalls": [[ "Foo/changes", {
          "accountId": "A1",
          "sinceState": "abcdef"
      }, "t0" ],
      [ "Foo/get", {
          "accountId": "A1",
          "#ids": {
              "resultOf": "t0",
              "name": "Foo/changes",
              "path": "/created"
          }
      }, "t1" ]]
    }"##;
    let changes = r#"{
        "accountId": "A1",
        "oldState": "abcdef",
        "newState": "123456",
        "hasMoreChanges": false,
        "created": [ "f1", "f4" ],
        "updated": [],
        "destroyed": []
    }"#;
    let outcome = exchange(&binding(), post(body), |message| match message.name_str() {
        "Foo/changes" => answered(changes),
        _ => answered(r#"{"accountId":"A1","state":"123456","list":[],"notFound":[]}"#),
    });
    assert_eq!(outcome.messages.len(), 2);
    assert_eq!(
        outcome.payload(0),
        json!({"accountId": "A1", "sinceState": "abcdef"})
    );
    // "The JMAP server now continues to process the Foo/get call as though
    // the arguments were:"
    assert_eq!(
        outcome.payload(1),
        json!({
            "accountId": "A1",
            "ids": [ "f1", "f4" ]
        })
    );
    let responses = outcome.responses();
    assert_eq!(responses[0][0], "Foo/changes");
    assert_eq!(responses[0][1]["created"], json!(["f1", "f4"]));
    assert_eq!(responses[1][0], "Foo/get");
    assert_eq!(responses[1][2], "t1");
}

#[test]
fn the_second_result_reference_example_of_the_specification() {
    // RFC 8620 section 3.7: "fetch the from/date/subject for every Email
    // in the first 10 Threads in the inbox".
    let body = r##"{
      "using": [ "urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail" ],
      "methodCalls": [[ "Email/query", {
        "accountId": "A1",
        "filter": { "inMailbox": "id_of_inbox" },
        "sort": [{ "property": "receivedAt", "isAscending": false }],
        "collapseThreads": true,
        "position": 0,
        "limit": 10,
        "calculateTotal": true
      }, "t0" ],
      [ "Email/get", {
        "accountId": "A1",
        "#ids": {
          "resultOf": "t0",
          "name": "Email/query",
          "path": "/ids"
        },
        "properties": [ "threadId" ]
      }, "t1" ],
      [ "Thread/get", {
        "accountId": "A1",
        "#ids": {
          "resultOf": "t1",
          "name": "Email/get",
          "path": "/list/*/threadId"
        }
      }, "t2" ],
      [ "Email/get", {
        "accountId": "A1",
        "#ids": {
          "resultOf": "t2",
          "name": "Thread/get",
          "path": "/list/*/emailIds"
        },
        "properties": [ "from", "receivedAt", "subject" ]
      }, "t3" ]]
    }"##;
    let answers = [
        r#"{
           "accountId": "A1",
           "queryState": "abcdefg",
           "canCalculateChanges": true,
           "position": 0,
           "total": 101,
           "ids": [ "msg1023", "msg223", "msg110", "msg93", "msg91",
               "msg38", "msg36", "msg33", "msg11", "msg1" ]
        }"#,
        r#"{
           "accountId": "A1",
           "state": "123456",
           "list": [{
               "id": "msg1023",
               "threadId": "trd194"
           }, {
               "id": "msg223",
               "threadId": "trd114"
           }],
           "notFound": []
        }"#,
        r#"{
           "accountId": "A1",
           "state": "123456",
           "list": [{
               "id": "trd194",
               "emailIds": [ "msg1020", "msg1021", "msg1023" ]
           }, {
               "id": "trd114",
               "emailIds": [ "msg201", "msg223" ]
           }],
           "notFound": []
        }"#,
        r#"{"accountId": "A1", "state": "123456", "list": [], "notFound": []}"#,
    ];
    let mut next = answers.iter();
    let outcome = exchange(&binding(), post(body), |_| {
        answered(*next.next().expect("four calls"))
    });
    assert_eq!(outcome.messages.len(), 4);
    let names: Vec<&str> = outcome.messages.iter().map(Message::name_str).collect();
    assert_eq!(
        names,
        ["Email/query", "Email/get", "Thread/get", "Email/get"]
    );
    assert!(outcome.messages.iter().all(|m| m.kind == Kind::Query));
    assert!(outcome.messages.iter().all(|m| &m.key[..] == b"A1"));

    assert_eq!(
        outcome.payload(1),
        json!({
            "accountId": "A1",
            "ids": [ "msg1023", "msg223", "msg110", "msg93", "msg91",
                "msg38", "msg36", "msg33", "msg11", "msg1" ],
            "properties": [ "threadId" ]
        })
    );
    assert_eq!(
        outcome.payload(2),
        json!({
            "accountId": "A1",
            "ids": [ "trd194", "trd114" ]
        })
    );
    // The star maps over the threads, and their arrays of ids are joined
    // into one.
    assert_eq!(
        outcome.payload(3),
        json!({
            "accountId": "A1",
            "ids": [ "msg1020", "msg1021", "msg1023", "msg201", "msg223" ],
            "properties": [ "from", "receivedAt", "subject" ]
        })
    );
    let responses = outcome.responses();
    let ids: Vec<&str> = responses.iter().map(|r| r[2].as_str().unwrap()).collect();
    assert_eq!(ids, ["t0", "t1", "t2", "t3"]);
    for (response, answer) in responses.iter().zip(answers) {
        let answer: Value = serde_json::from_str(answer).unwrap();
        assert_eq!(response[1], answer);
    }
}

#[test]
fn a_reference_that_does_not_resolve_fails_its_call_alone() {
    let reference = |reference: &str| {
        let body = format!(
            r##"[
                ["Foo/query", {{"accountId": "A1"}}, "q"],
                ["Foo/get", {{"accountId": "A1", "#ids": {reference}}}, "g"],
                ["Core/echo", {{"after": true}}, "e"]
            ]"##
        );
        let outcome = exchange(&binding(), calls(&body), |message| {
            assert_eq!(message.name_str(), "Foo/query", "a failed call was made");
            answered(r#"{"ids": ["a", "b"], "total": 2}"#)
        });
        let responses = outcome.responses();
        assert_eq!(responses.len(), 3);
        assert_eq!(responses[2], json!(["Core/echo", {"after": true}, "e"]));
        assert_eq!(responses[1][2], "g");
        error_of(&responses[1])
    };
    let cases = [
        // No call with that id.
        r#"{"resultOf": "nope", "name": "Foo/query", "path": "/ids"}"#,
        // The call itself, and the one after it.
        r#"{"resultOf": "g", "name": "Foo/get", "path": "/ids"}"#,
        r#"{"resultOf": "e", "name": "Core/echo", "path": "/after"}"#,
        // Another name than the response has.
        r#"{"resultOf": "q", "name": "Foo/get", "path": "/ids"}"#,
        r#"{"resultOf": "q", "name": "foo/query", "path": "/ids"}"#,
        // A path that leads nowhere.
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/list"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/ids/2"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/ids/-"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/ids/01"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/total/0"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/total/*"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/ids/*/id"}"#,
        // A path that is no JSON Pointer.
        r#"{"resultOf": "q", "name": "Foo/query", "path": "ids"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/ids~"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": "/~2"}"#,
        // No ResultReference at all.
        r#"{"resultOf": "q", "name": "Foo/query"}"#,
        r#"{"resultOf": "q", "path": "/ids"}"#,
        r#"{"name": "Foo/query", "path": "/ids"}"#,
        r#"{"resultOf": 1, "name": "Foo/query", "path": "/ids"}"#,
        r#"{"resultOf": "q", "name": "Foo/query", "path": null}"#,
        r#"["q", "Foo/query", "/ids"]"#,
        r#""/ids""#,
        "null",
        "{}",
    ];
    for case in cases {
        let (kind, description) = reference(case);
        assert_eq!(kind, "invalidResultReference", "{case}");
        let description = description.expect("a description");
        assert!(description.starts_with("#ids: "), "{description}");
    }
    // The same call with a reference that does resolve.
    let body = r##"[
        ["Foo/query", {"accountId": "A1"}, "q"],
        ["Foo/get", {"accountId": "A1", "#ids": {"resultOf": "q", "name": "Foo/query", "path": "/ids"}}, "g"]
    ]"##;
    let outcome = exchange(&binding(), calls(body), |_| {
        answered(r#"{"ids": ["a", "b"]}"#)
    });
    assert_eq!(
        outcome.payload(1),
        json!({"accountId": "A1", "ids": ["a", "b"]})
    );
}

#[test]
fn a_reference_to_a_call_that_failed_does_not_resolve() {
    let body = r##"[
        ["Foo/query", {"accountId": "A1"}, "q"],
        ["Foo/get", {"accountId": "A1", "#ids": {"resultOf": "q", "name": "Foo/query", "path": "/ids"}}, "g"],
        ["Foo/get", {"accountId": "A1", "#ids": {"resultOf": "g", "name": "Foo/get", "path": "/list/*/id"}}, "h"]
    ]"##;
    let outcome = exchange(&binding(), calls(body), |_| {
        refused(RefusalCode::Overloaded, "")
    });
    // Only the first call reached the gateway.
    assert_eq!(outcome.messages.len(), 1);
    let responses = outcome.responses();
    let kinds: Vec<String> = responses.iter().map(kind_of).collect();
    assert_eq!(
        kinds,
        [
            "serverUnavailable",
            "invalidResultReference",
            "invalidResultReference"
        ]
    );
}

#[test]
fn an_argument_given_both_ways_is_an_invalid_argument() {
    let body = r##"[
        ["Foo/query", {"accountId": "A1"}, "q"],
        ["Foo/get", {
            "accountId": "A1",
            "ids": ["x"],
            "#ids": {"resultOf": "q", "name": "Foo/query", "path": "/ids"}
        }, "g1"],
        ["Foo/get", {
            "#ids": {"resultOf": "q", "name": "Foo/query", "path": "/ids"},
            "accountId": "A1",
            "ids": null
        }, "g2"],
        ["Foo/get", {
            "accountId": "A1",
            "#accountId": {"resultOf": "nowhere", "name": "x", "path": "y"}
        }, "g3"]
    ]"##;
    let outcome = exchange(&binding(), calls(body), |_| answered(r#"{"ids": ["a"]}"#));
    assert_eq!(outcome.messages.len(), 1);
    let responses = outcome.responses();
    assert_eq!(
        error_of(&responses[1]),
        (
            "invalidArguments".to_string(),
            Some("ids is given both as ids and as #ids".to_string())
        )
    );
    assert_eq!(kind_of(&responses[2]), "invalidArguments");
    assert_eq!(
        error_of(&responses[3]),
        (
            "invalidArguments".to_string(),
            Some("accountId is given both as accountId and as #accountId".to_string())
        )
    );
}

#[test]
fn references_reach_into_what_the_binding_answered_itself() {
    let body = r##"[
        ["Core/echo", {"account": "A7", "rows": [{"id": "r1", "tags": ["a", "b"]}, {"id": "r2", "tags": []}, {"id": "r3", "tags": ["c"]}]}, "e"],
        ["Foo/get", {
            "#accountId": {"resultOf": "e", "name": "Core/echo", "path": "/account"},
            "#ids": {"resultOf": "e", "name": "Core/echo", "path": "/rows/*/id"},
            "#tags": {"resultOf": "e", "name": "Core/echo", "path": "/rows/*/tags"},
            "#first": {"resultOf": "e", "name": "Core/echo", "path": "/rows/0"},
            "#all": {"resultOf": "e", "name": "Core/echo", "path": ""}
        }, "g"],
        ["Core/echo", {"#copy": {"resultOf": "g", "name": "Foo/get", "path": "/list/*"}}, "e2"]
    ]"##;
    let outcome = exchange(&binding(), calls(body), |_| {
        answered(r#"{"list": [[1, 2], 3, [[4]]]}"#)
    });
    assert_eq!(outcome.messages.len(), 1);
    // The account came out of the reference, and routes the call.
    assert_eq!(&outcome.messages[0].key[..], b"A7");
    let rows = json!([
        {"id": "r1", "tags": ["a", "b"]},
        {"id": "r2", "tags": []},
        {"id": "r3", "tags": ["c"]},
    ]);
    assert_eq!(
        outcome.payload(0),
        json!({
            "accountId": "A7",
            "ids": ["r1", "r2", "r3"],
            "tags": ["a", "b", "c"],
            "first": {"id": "r1", "tags": ["a", "b"]},
            "all": {"account": "A7", "rows": rows},
        })
    );
    let responses = outcome.responses();
    assert_eq!(
        responses[2],
        json!(["Core/echo", {"copy": [1, 2, 3, [4]]}, "e2"])
    );
}

#[test]
fn the_first_of_two_calls_with_one_id_is_the_one_referred_to() {
    let body = r##"[
        ["Core/echo", {"v": "first"}, "same"],
        ["Core/echo", {"v": "second"}, "same"],
        ["Core/echo", {"#v": {"resultOf": "same", "name": "Core/echo", "path": "/v"}}, "r"]
    ]"##;
    let response = respond(&binding(), calls(body));
    assert_eq!(
        json(&response)["methodResponses"][2],
        json!(["Core/echo", {"v": "first"}, "r"])
    );
}

#[test]
fn result_references_have_an_allowance_for_the_whole_request() {
    // Each call asks for the whole response before it twice over, so what
    // the calls would hold doubles from one to the next.
    let binding = JmapBinding::new(JmapConfig {
        max_size_request: 20_000,
        max_calls_in_request: 64,
        ..config()
    });
    let mut all = vec![format!(
        r#"["Core/echo",{{"v":"{}"}},"c0"]"#,
        "x".repeat(1000)
    )];
    for n in 1..40 {
        let before = n - 1;
        all.push(format!(
            r##"["Core/echo",{{"#a":{{"resultOf":"c{before}","name":"Core/echo","path":""}},"#b":{{"resultOf":"c{before}","name":"Core/echo","path":""}}}},"c{n}"]"##
        ));
    }
    let request = calls(&format!("[{}]", all.join(",")));
    assert!(request.body.len() <= 20_000, "{}", request.body.len());
    let response = respond(&binding, request);
    assert_eq!(response.status, 200);
    // Unchecked, the last response alone would be far beyond any memory.
    assert!(response.body.len() < 100_000, "{}", response.body.len());
    let body = json(&response);
    let responses = body["methodResponses"].as_array().unwrap();
    assert_eq!(responses.len(), 40);
    let failed: Vec<usize> = (0..40).filter(|&n| responses[n][0] == "error").collect();
    assert!(!failed.is_empty());
    // Once the allowance is spent, every call that needs more fails: the
    // ones that refer to a call that failed for that reason alone.
    let first = failed[0];
    assert!((2..=6).contains(&first), "{first}");
    assert_eq!(failed, (first..40).collect::<Vec<_>>());
    let (kind, description) = error_of(&responses[first]);
    assert_eq!(kind, "invalidResultReference");
    let description = description.unwrap();
    assert!(
        description.contains("more than the server allows"),
        "{description}"
    );
}

#[test]
fn what_references_bring_in_is_checked_like_what_the_client_sent() {
    // An answer nested as deep as answers may be, wrapped once more by the
    // call that refers to it.
    let deep = format!(r#"{{"v":{}{}}}"#, "[".repeat(123), "]".repeat(123));
    let body = r##"[
        ["Foo/get", {"accountId": "A1"}, "g"],
        ["Core/echo", {"#v": {"resultOf": "g", "name": "Foo/get", "path": "/v"}}, "fits"],
        ["Core/echo", {"w": {"#v": {"resultOf": "g", "name": "Foo/get", "path": "/v"}}}, "plain"],
        ["Core/echo", {"#v": {"resultOf": "g", "name": "Foo/get", "path": ""}}, "deeper"]
    ]"##;
    let outcome = exchange(&binding(), calls(body), |_| answered(deep.clone()));
    let responses = outcome.responses();
    assert_eq!(responses[0][0], "Foo/get");
    assert_eq!(responses[1][0], "Core/echo");
    // Only the arguments themselves are looked through for references.
    assert_eq!(responses[2][1]["w"]["#v"]["resultOf"], "g");
    assert_eq!(
        error_of(&responses[3]),
        (
            "invalidResultReference".to_string(),
            Some("the arguments nest too deeply once their references are resolved".to_string())
        )
    );
}

// Limits.

#[test]
fn nesting_is_read_as_deep_as_the_settings_say_and_no_deeper() {
    // An echo whose argument is `depth` arrays deep is a request of
    // `depth` + 4 levels.
    let request = |depth: usize| {
        calls(&format!(
            r#"[["Core/echo",{{"v":{}1{}}},"c"]]"#,
            "[".repeat(depth),
            "]".repeat(depth)
        ))
    };
    let with_depth = |max_depth: usize| {
        JmapBinding::new(JmapConfig {
            max_depth,
            ..config()
        })
    };
    // The default is 64.
    assert_eq!(respond(&binding(), request(60)).status, 200);
    assert_eq!(jmap_problem(&respond(&binding(), request(61))), "notJSON");

    let shallow = with_depth(6);
    assert_eq!(respond(&shallow, request(2)).status, 200);
    let response = respond(&shallow, request(3));
    assert_eq!(jmap_problem(&response), "notJSON");
    let detail = problem(&response)["detail"].as_str().unwrap().to_string();
    assert!(detail.contains("nested too deeply"), "{detail}");

    // Less than a method call needs is taken as what it needs, and more
    // than the parser reads as what it reads.
    for small in [0, 1, 3, 4] {
        let binding = with_depth(small);
        assert_eq!(respond(&binding, request(0)).status, 200, "{small}");
        assert_eq!(jmap_problem(&respond(&binding, request(1))), "notJSON");
    }
    for large in [127, 128, 1000, usize::MAX] {
        let binding = with_depth(large);
        assert_eq!(respond(&binding, request(123)).status, 200, "{large}");
        assert_eq!(jmap_problem(&respond(&binding, request(124))), "notJSON");
    }
}

#[test]
fn a_request_as_large_as_the_server_takes_is_processed() {
    let binding = JmapBinding::new(JmapConfig {
        max_size_request: 100_000,
        ..config()
    });
    let head = r#"{"using":[],"methodCalls":[["Foo/set",{"accountId":"A1","data":""#;
    let tail = r#""},"c1"]]}"#;
    let filler = "d".repeat(100_000 - head.len() - tail.len());
    let body = format!("{head}{filler}{tail}");
    assert_eq!(body.len(), 100_000);
    let outcome = exchange(&binding, post(body.clone()), |_| accepted("{}"));
    assert_eq!(outcome.responses(), [json!(["Foo/set", {}, "c1"])]);
    assert_eq!(outcome.messages[0].payload.len(), body.len() - 46);

    let response = respond(&binding, post(format!("{body} ")));
    assert_eq!(jmap_problem(&response), "limit");
}
