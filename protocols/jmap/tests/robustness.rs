//! Broken and hostile input: requests cut short, garbage, damage, nesting
//! without end, and an application that answers anything at all. Whatever
//! comes in, what goes out is a Response object or a problem, and nothing
//! panics on the way.

mod support;

use bytes::Bytes;
use serde_json::{Map, Value, json};
use support::*;
use zero_rs_jmap::{API_PATH, JmapBinding, JmapConfig, SESSION_PATH};
use zr_core::{RefusalCode, hash64};
use zr_gateway::{Kind, Message, Reply};
use zr_http::HttpBinding;

/// A request with a bit of everything: queries and a command, result
/// references with and without a star, a call the binding answers itself,
/// text beyond ASCII, escapes, and `createdIds`.
const SAMPLE: &str = r##"{
  "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
  "methodCalls": [
    ["Email/query", {"accountId": "A1", "filter": {"inMailbox": "inbox"}, "limit": 10}, "t0"],
    ["Email/get", {
      "accountId": "A1",
      "#ids": {"resultOf": "t0", "name": "Email/query", "path": "/ids"},
      "properties": ["threadId"]
    }, "t1"],
    ["Thread/get", {
      "accountId": "A1",
      "#ids": {"resultOf": "t1", "name": "Email/get", "path": "/list/*/threadId"}
    }, "t2"],
    ["Core/echo", {"text": "café \"quoted\" \\ \n", "numbers": [0, -1.5e3, 12345678901234567890]}, "t3"],
    ["Email/set", {"accountId": "A1", "update": {"msg1": {"keywords/$seen": true}}}, "t4"]
  ],
  "createdIds": {"k1": "id1"}
}"##;

/// The application behind [`SAMPLE`].
fn sample_answer(message: &Message) -> Reply {
    match message.name_str() {
        "Email/query" => answered(r#"{"accountId":"A1","ids":["msg1","msg2"]}"#),
        "Email/get" => answered(
            r#"{"accountId":"A1","list":[{"id":"msg1","threadId":"trd1"},{"id":"msg2","threadId":"trd2"}],"notFound":[]}"#,
        ),
        "Thread/get" => answered(
            r#"{"accountId":"A1","list":[{"id":"trd1","emailIds":["msg1"]},{"id":"trd2","emailIds":["msg2"]}]}"#,
        ),
        "Email/set" => accepted(r#"{"accountId":"A1","updated":{"msg1":null}}"#),
        _ => refused(RefusalCode::NotFound, ""),
    }
}

/// Looks an outcome over, whatever it is: it must be a Response object or
/// one of JMAP's problems, with the gateway handed nothing it should not
/// have been. Gives the number of method responses.
fn well_formed(outcome: &Outcome) -> usize {
    match outcome.response.status {
        200 => {
            let responses = outcome.responses();
            assert!(outcome.messages.len() <= responses.len());
            for message in &outcome.messages {
                assert!(matches!(message.kind, Kind::Command | Kind::Query));
                let payload: Value =
                    serde_json::from_slice(&message.payload).expect("a payload is JSON");
                let account = payload["accountId"].as_str().expect("an account");
                assert_eq!(&message.key[..], account.as_bytes());
            }
            responses.len()
        }
        400 => {
            let kind = jmap_problem(&outcome.response);
            assert!(
                matches!(
                    kind.as_str(),
                    "notJSON" | "notRequest" | "unknownCapability" | "limit"
                ),
                "{kind}"
            );
            assert!(
                outcome.messages.is_empty(),
                "a call of a bad request was made"
            );
            0
        }
        status => panic!("status {status}: {:?}", outcome.response),
    }
}

#[test]
fn the_sample_request_as_a_whole() {
    let binding = binding();
    let outcome = exchange(&binding, post(SAMPLE), sample_answer);
    assert_eq!(well_formed(&outcome), 5);
    let body = outcome.json();
    let names: Vec<&str> = body["methodResponses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|response| response[0].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "Email/query",
            "Email/get",
            "Thread/get",
            "Core/echo",
            "Email/set"
        ]
    );
    assert_eq!(body["createdIds"], json!({"k1": "id1"}));
    assert_eq!(outcome.payload(1)["ids"], json!(["msg1", "msg2"]));
    assert_eq!(outcome.payload(2)["ids"], json!(["trd1", "trd2"]));
    assert_eq!(
        body["methodResponses"][3][1]["text"],
        "caf\u{e9} \"quoted\" \\ \n"
    );
    // The same request again gets the same response: nothing is kept.
    let again = exchange(&binding, post(SAMPLE), sample_answer);
    assert_eq!(again.response, outcome.response);
    assert_eq!(again.messages, outcome.messages);
}

#[test]
fn every_truncation_of_a_request_is_turned_down_whole() {
    let binding = binding();
    let whole = SAMPLE.as_bytes();
    for len in 0..whole.len() {
        // `respond` fails the test if a call of the request is made.
        let response = respond(&binding, post(whole[..len].to_vec()));
        assert_eq!(jmap_problem(&response), "notJSON", "cut at {len}");
    }
    // And the same for a request that is one line with nothing to spare.
    let compact: Value = serde_json::from_str(SAMPLE).unwrap();
    let compact = compact.to_string();
    for len in 0..compact.len() {
        let response = respond(&binding, post(compact.as_bytes()[..len].to_vec()));
        assert_eq!(jmap_problem(&response), "notJSON", "cut at {len}");
    }
    let outcome = exchange(&binding, post(compact), sample_answer);
    assert_eq!(well_formed(&outcome), 5);
}

#[test]
fn every_truncation_of_an_answer_fails_its_call_alone() {
    let binding = binding();
    let request = || {
        calls(
            r##"[
            ["Foo/get", {"accountId": "A1"}, "a"],
            ["Core/echo", {"#seen": {"resultOf": "a", "name": "Foo/get", "path": "/list/*/id"}}, "b"],
            ["Core/echo", {"last": true}, "c"]
        ]"##,
        )
    };
    let answer = "{\"accountId\":\"A1\",\"list\":[{\"id\":\"caf\u{e9}\"},{\"id\":\"x\\ny\"}],\"n\":[1,2.5e3]}";
    for len in 0..=answer.len() {
        let cut = Bytes::copy_from_slice(&answer.as_bytes()[..len]);
        let outcome = exchange(&binding, request(), |_| answered(cut.clone()));
        assert_eq!(well_formed(&outcome), 3, "cut at {len}");
        let responses = outcome.responses();
        assert_eq!(responses[2], json!(["Core/echo", {"last": true}, "c"]));
        if len == answer.len() {
            assert_eq!(responses[0][0], "Foo/get");
            assert_eq!(
                responses[1],
                json!(["Core/echo", {"seen": ["caf\u{e9}", "x\ny"]}, "b"])
            );
        } else {
            assert_eq!(responses[0][0], "error", "cut at {len}");
            assert_eq!(responses[0][1]["type"], "serverFail");
            // The call that refers to the failed one fails with it.
            assert_eq!(responses[1][1]["type"], "invalidResultReference");
        }
    }

    // A rejection that is cut short is no longer the error it stated.
    let rejection = "{\"description\":\"it is 7 now\",\"type\":\"stateMismatch\"}";
    for len in 0..=rejection.len() {
        let cut = Bytes::copy_from_slice(&rejection.as_bytes()[..len]);
        let outcome = exchange(&binding, request(), |_| rejected(cut.clone()));
        assert_eq!(well_formed(&outcome), 3, "cut at {len}");
        let responses = outcome.responses();
        assert_eq!(responses[0][0], "error");
        let expected = if len == rejection.len() {
            "stateMismatch"
        } else {
            "invalidArguments"
        };
        assert_eq!(responses[0][1]["type"], expected, "cut at {len}");
    }
}

/// An application that says whatever comes to mind.
fn any_reply(rng: &mut Rng) -> Reply {
    const BODIES: [&str; 14] = [
        "{}",
        r#"{"accountId":"A1","ids":["a","b","c"],"list":[{"id":"a","threadId":"t"},{"id":"b"}]}"#,
        r#"{"list":[[1,[2]],[],{"ids":[3]}],"ids":[[["deep"]]],"total":2}"#,
        r#" { "type" : "stateMismatch" } "#,
        r#"{"type":5}"#,
        "[]",
        "null",
        "\"text\"",
        "12",
        "",
        "{\"cut\":",
        "plain words",
        "{\"a\":1}{\"b\":2}",
        "{\"\":{\"\":[{\"\":0}]},\"a/b\":{\"m~n\":[\"*\"]},\"*\":[1,2]}",
    ];
    let body = match rng.below(16) {
        0 => Bytes::from(rng.bytes(24)),
        1 => {
            let depth = rng.below(300);
            Bytes::from(format!(
                r#"{{"deep":{}{}}}"#,
                "[".repeat(depth),
                "]".repeat(depth)
            ))
        }
        other => Bytes::from_static(BODIES[other % BODIES.len()].as_bytes()),
    };
    match rng.below(8) {
        0..=2 => accepted(body),
        3 | 4 => answered(body),
        5 => rejected(body),
        6 => {
            let (code, _) = REFUSALS[rng.below(REFUSALS.len())];
            let detail = String::from_utf8_lossy(&body).into_owned();
            refused(code, &detail)
        }
        _ => match rng.below(4) {
            0 => Reply::Signalled,
            1 => Reply::Unsubscribed,
            2 => Reply::Subscribed {
                mark: zr_core::Mark::whole(position()),
            },
            _ => Reply::Lagged {
                topic: body,
                position: position(),
            },
        },
    }
}

#[test]
fn whatever_the_application_says_the_response_is_well_formed() {
    let binding = binding();
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    for round in 0..3000 {
        let outcome = exchange(&binding, post(SAMPLE), |_| any_reply(&mut rng));
        assert_eq!(well_formed(&outcome), 5, "round {round}");
        let responses = outcome.responses();
        let ids: Vec<&str> = responses.iter().map(|r| r[2].as_str().unwrap()).collect();
        assert_eq!(ids, ["t0", "t1", "t2", "t3", "t4"], "round {round}");
        // The echo needs no application, so nothing can go wrong with it.
        assert_eq!(responses[3][0], "Core/echo", "round {round}");
    }
}

#[test]
fn random_bytes_never_panic() {
    let binding = binding();
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..4000 {
        let len = rng.below(300);
        let body = rng.bytes(len);
        let outcome = exchange(&binding, post(body), |_| any_reply(&mut rng));
        assert_eq!(well_formed(&outcome), 0, "round {round}");
    }
}

#[test]
fn random_json_like_text_never_panics() {
    const PIECES: [&str; 40] = [
        "{",
        "}",
        "[",
        "]",
        "[[",
        "]]",
        ",",
        ":",
        " ",
        "\n",
        "\"using\"",
        "\"methodCalls\"",
        "\"createdIds\"",
        "\"urn:ietf:params:jmap:core\"",
        "\"urn:ietf:params:jmap:mail\"",
        "\"Core/echo\"",
        "\"Foo/get\"",
        "\"Foo/set\"",
        "\"accountId\"",
        "\"A1\"",
        "\"#ids\"",
        "\"ids\"",
        "\"resultOf\"",
        "\"name\"",
        "\"path\"",
        "\"c1\"",
        "\"/ids/*\"",
        "\"/list/0\"",
        "\"\"",
        "null",
        "true",
        "0",
        "-1.5e3",
        "1e999",
        "\"\\n\"",
        "\"\\ud800\"",
        "\"\\u0041\"",
        "{}",
        "[]",
        "\"",
    ];
    let binding = binding();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut answered = 0;
    for round in 0..6000 {
        let mut body = Vec::new();
        // Often the start of something that could be a request.
        if rng.one_in(2) {
            body.extend_from_slice(br#"{"using":[],"methodCalls":[["#);
        }
        for _ in 0..rng.below(40) {
            if rng.one_in(20) {
                body.push(rng.next() as u8);
            } else {
                body.extend_from_slice(PIECES[rng.below(PIECES.len())].as_bytes());
            }
        }
        let outcome = exchange(&binding, post(body), |_| any_reply(&mut rng));
        if well_formed(&outcome) > 0 {
            answered += 1;
        }
        assert!(
            outcome.response.status == 200 || outcome.response.status == 400,
            "round {round}"
        );
    }
    // Random text is next to never a request; it only has to be survived.
    assert!(answered < 6000);
}

/// A request with something done to it.
fn damaged(rng: &mut Rng, whole: &[u8]) -> Vec<u8> {
    const SPLINTERS: [&[u8]; 16] = [
        b"{",
        b"}",
        b"[",
        b"]",
        b"\"",
        b",",
        b":",
        b"#",
        b"\\",
        b"*",
        b"/",
        b"~",
        b"null",
        b"\"accountId\"",
        b"\xff",
        b"\x00",
    ];
    let mut body = whole.to_vec();
    for _ in 0..1 + rng.below(3) {
        if body.is_empty() {
            break;
        }
        let at = rng.below(body.len());
        let len = rng.below(12).min(body.len() - at);
        match rng.below(6) {
            // A byte becomes another.
            0 => body[at] = rng.next() as u8,
            // A piece goes missing.
            1 => {
                body.drain(at..at + len);
            }
            // A piece appears twice.
            2 => {
                let piece = body[at..at + len].to_vec();
                body.splice(at..at, piece);
            }
            // Something that matters to JSON lands in the middle.
            3 | 4 => {
                let splinter = SPLINTERS[rng.below(SPLINTERS.len())];
                body.splice(at..at, splinter.iter().copied());
            }
            // The end is lost.
            _ => body.truncate(at),
        }
    }
    body
}

#[test]
fn damaged_requests_never_panic() {
    let binding = binding();
    let compact: Value = serde_json::from_str(SAMPLE).unwrap();
    let compact = compact.to_string();
    let mut rng = Rng(0xd6e8_feb8_6659_fd93);
    let (mut processed, mut turned_down) = (0, 0);
    for round in 0..6000 {
        let whole = if round % 2 == 0 { SAMPLE } else { &compact };
        let body = damaged(&mut rng, whole.as_bytes());
        let honest = rng.one_in(2);
        let outcome = exchange(&binding, post(body), |message| {
            if honest {
                sample_answer(message)
            } else {
                any_reply(&mut rng)
            }
        });
        if well_formed(&outcome) > 0 {
            processed += 1;
        } else {
            turned_down += 1;
        }
    }
    // Damage that leaves a request a request is rare but happens, and it
    // must be lived with just the same.
    assert!(processed > 50, "{processed}");
    assert!(turned_down > 3000, "{turned_down}");
}

#[test]
fn nesting_without_end_is_turned_down_and_not_followed() {
    let binding = binding();
    let depth = 200_000;
    let arrays = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let objects = format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
    let mixed = format!("{}{}", "[{\"a\":".repeat(depth / 2), "}]".repeat(depth / 2));
    let open_arrays = "[".repeat(depth);
    let open_objects = "{\"a\":".repeat(depth);
    for deep in [&arrays, &objects, &mixed, &open_arrays, &open_objects] {
        let bodies = [
            deep.to_string(),
            format!(r#"{{"using":[],"methodCalls":[["Core/echo",{{"v":{deep}}},"c"]]}}"#),
            format!(r#"{{"using":[],"methodCalls":[["Core/echo",{deep},"c"]]}}"#),
            format!(r#"{{"using":[],"methodCalls":{deep}}}"#),
            format!(r#"{{"using":{deep},"methodCalls":[]}}"#),
            format!(r#"{{"using":[],"methodCalls":[],"createdIds":{deep}}}"#),
            format!(r#"{{"using":[],"methodCalls":[],"unknown":{deep}}}"#),
            format!(r#"{{"unknown":{deep},"using":[],"methodCalls":[]}}"#),
        ];
        for body in bodies {
            let response = respond(&binding, post(body));
            assert_eq!(jmap_problem(&response), "notJSON");
        }
    }
}

#[test]
fn an_application_that_nests_without_end_fails_its_call() {
    let binding = binding();
    let depth = 200_000;
    let request = || {
        calls(
            r##"[
            ["Foo/get", {"accountId": "A1"}, "a"],
            ["Core/echo", {"#v": {"resultOf": "a", "name": "Foo/get", "path": "/v"}}, "b"]
        ]"##,
        )
    };
    let answers = [
        format!(r#"{{"v":{}{}}}"#, "[".repeat(depth), "]".repeat(depth)),
        format!(
            r#"{{"v":{}1{}}}"#,
            "{\"v\":".repeat(depth),
            "}".repeat(depth)
        ),
        format!(r#"{{"v":{}"#, "[".repeat(depth)),
    ];
    for answer in answers {
        for reply in [
            accepted(answer.clone()),
            answered(answer.clone()),
            rejected(answer.clone()),
        ] {
            let rejection = matches!(reply, Reply::Rejected { .. });
            let outcome = exchange(&binding, request(), |_| reply.clone());
            assert_eq!(well_formed(&outcome), 2);
            let responses = outcome.responses();
            let expected = if rejection {
                "invalidArguments"
            } else {
                "serverFail"
            };
            assert_eq!(responses[0][1]["type"], expected);
            assert_eq!(responses[1][1]["type"], "invalidResultReference");
        }
    }
}

#[test]
fn paths_without_end_lead_nowhere() {
    let binding = binding();
    let stars = "/*".repeat(100_000);
    let names = "/v".repeat(100_000);
    let zeros = "/0".repeat(100_000);
    let tildes = "~".repeat(100_000);
    let escapes = format!("/{}", "~0~1".repeat(50_000));
    for path in [&stars, &names, &zeros, &tildes, &escapes] {
        let body = format!(
            r##"[
            ["Foo/get", {{"accountId": "A1"}}, "a"],
            ["Core/echo", {{"#v": {{"resultOf": "a", "name": "Foo/get", "path": "{path}"}}}}, "b"]
        ]"##
        );
        let outcome = exchange(&binding, calls(&body), |_| {
            answered(r#"{"v":{"v":[[{"v":[[0]]}],[[]]]}}"#)
        });
        assert_eq!(well_formed(&outcome), 2);
        let responses = outcome.responses();
        assert_eq!(responses[0][0], "Foo/get");
        assert_eq!(responses[1][1]["type"], "invalidResultReference");
    }
}

#[test]
fn odd_http_requests_are_answered() {
    let binding = binding();
    // A path and a method that are not text.
    let mut odd = request("POST", API_PATH);
    odd.path = Bytes::from_static(b"/jmap/\xffapi");
    assert!(!binding.matches(&odd));
    assert_eq!(respond(&binding, odd).status, 404);
    let mut odd = post(r#"{"using":[],"methodCalls":[]}"#);
    odd.method = Bytes::from_static(b"P\xffST");
    assert_eq!(respond(&binding, odd).status, 405);
    let mut odd = request("GET", SESSION_PATH);
    odd.method = Bytes::from_static(b"\x00");
    assert_eq!(respond(&binding, odd).status, 405);

    // Header fields that are not text.
    let mut odd = post(r#"{"using":[],"methodCalls":[]}"#);
    odd.headers
        .set("content-type", &b"application/json\xff"[..]);
    assert_eq!(jmap_problem(&respond(&binding, odd)), "notJSON");
    let mut odd = calls(r#"[["Foo/get",{"accountId":"A1"},"c"]]"#);
    odd.headers
        .push("authorization", &b"Bearer \xff\x00\xfe"[..]);
    let outcome = exchange(&binding, odd, |_| answered("{}"));
    assert_eq!(&outcome.messages[0].credential[..], b"\xff\x00\xfe");

    // A session request with a body, and with a query.
    let mut odd = request("GET", "/jmap/session?x=1&y=%ff");
    odd.body = Bytes::from_static(b"\xff\xff\xff");
    assert_eq!(shared_session(&binding, odd).status, 200);
}

// Made-up requests, checked against the words of the specification.

/// Member names of made-up objects: plain ones, and ones that need care in
/// a JSON Pointer.
const MEMBERS: [&str; 10] = [
    "accountId",
    "ids",
    "list",
    "a",
    "b",
    "0",
    "",
    "*",
    "a/b",
    "m~n",
];

/// The same names as the reference tokens of a path, and tokens for arrays.
const TOKENS: [&str; 16] = [
    "accountId",
    "ids",
    "list",
    "a",
    "b",
    "0",
    "",
    "*",
    "a~1b",
    "m~0n",
    "*",
    "*",
    "1",
    "2",
    "-",
    "01",
];

fn any_value(rng: &mut Rng, depth: usize) -> Value {
    let kinds = if depth == 0 { 4 } else { 7 };
    match rng.below(kinds) {
        0 => Value::Null,
        1 => json!(rng.below(1000)),
        2 => json!(rng.pick(&["A1", "A2", "x", "", "a/b", "*"])),
        3 => json!(rng.one_in(2)),
        4 | 5 => {
            let len = rng.below(4);
            Value::Array((0..len).map(|_| any_value(rng, depth - 1)).collect())
        }
        _ => any_object(rng, depth - 1),
    }
}

fn any_object(rng: &mut Rng, depth: usize) -> Value {
    let mut members = Map::new();
    for _ in 0..rng.below(5) {
        members.insert(rng.pick(&MEMBERS).to_string(), any_value(rng, depth));
    }
    Value::Object(members)
}

fn any_path(rng: &mut Rng) -> String {
    if rng.one_in(12) {
        return rng
            .pick(&["ids", "a/b", "/~", "/a~2", " /ids", "#/ids"])
            .to_string();
    }
    let mut path = String::new();
    for _ in 0..rng.below(5) {
        path.push('/');
        path.push_str(rng.pick(&TOKENS));
    }
    path
}

/// One call of a made-up request.
struct Planned {
    name: String,
    arguments: Value,
    id: String,
}

/// A made-up request: calls of which many refer to the calls before them,
/// some rightly and some not.
fn any_plan(rng: &mut Rng) -> Vec<Planned> {
    let mut plan: Vec<Planned> = Vec::new();
    for index in 0..1 + rng.below(8) {
        let name = rng.pick(&["Core/echo", "Core/echo", "Foo/get", "Foo/set", "Bar/query"]);
        let mut arguments = Map::new();
        if name != "Core/echo" && !rng.one_in(8) {
            arguments.insert("accountId".to_string(), json!(rng.pick(&["A1", "A2"])));
        }
        for _ in 0..rng.below(4) {
            let member = rng.pick(&MEMBERS);
            let earlier = (!plan.is_empty()).then(|| &plan[rng.below(plan.len())]);
            match (rng.below(10), earlier) {
                // A reference to a call before this one, mostly a sound one.
                (0..=5, Some(earlier)) => {
                    let result_of = if rng.one_in(10) { "c9" } else { &earlier.id };
                    let wanted = match rng.below(10) {
                        0 => "error",
                        1 => "Foo/get",
                        _ => &earlier.name,
                    };
                    let reference = json!({
                        "resultOf": result_of,
                        "name": wanted,
                        "path": any_path(rng),
                    });
                    arguments.insert(format!("#{member}"), reference);
                    // Now and then the same argument is given plainly too.
                    if rng.one_in(12) {
                        arguments.insert(member.to_string(), any_value(rng, 1));
                    }
                }
                // Something under a reference's name that is no reference.
                (6, _) => {
                    let broken = match rng.below(4) {
                        0 => json!(5),
                        1 => json!({"resultOf": "c0", "name": "Core/echo"}),
                        2 => json!({"resultOf": 0, "name": "Core/echo", "path": ""}),
                        _ => json!(["c0", "Core/echo", ""]),
                    };
                    arguments.insert(format!("#{member}"), broken);
                }
                _ => {
                    arguments.insert(member.to_string(), any_value(rng, 3));
                }
            }
        }
        // Mostly an id of its own, sometimes that of the call before.
        let id = match plan.last() {
            Some(last) if rng.one_in(8) => last.id.clone(),
            _ => format!("c{index}"),
        };
        plan.push(Planned {
            name: name.to_string(),
            arguments: Value::Object(arguments),
            id,
        });
    }
    plan
}

/// What the application says to a call. It depends on nothing but the
/// call, so that the test can know it too.
enum Said {
    Object(Value),
    NotAnObject(&'static str),
    Error(Value),
    Words(&'static str),
    Refusal(RefusalCode, &'static str),
}

fn said(name: &str, arguments: &Value) -> Said {
    let mut rng = Rng(hash64(format!("{name} {arguments}").as_bytes()) | 1);
    match rng.below(12) {
        0 => Said::NotAnObject(rng.pick(&["[1,2]", "null", "", "{\"a\":"])),
        1 => Said::Error(json!({"type": "stateMismatch", "list": [1, [2, 3]]})),
        2 => Said::Words("no such thing"),
        3 => {
            let (code, kind) = REFUSALS[rng.below(REFUSALS.len())];
            let kind = if code == RefusalCode::TooLarge
                && !name.ends_with("/get")
                && !name.ends_with("/set")
            {
                "serverFail"
            } else {
                kind
            };
            Said::Refusal(code, kind)
        }
        _ => Said::Object(any_object(&mut rng, 3)),
    }
}

impl Said {
    fn reply(&self, kind: Kind) -> Reply {
        match self {
            Said::Object(value) if kind == Kind::Query => answered(value.to_string()),
            Said::Object(value) => accepted(format!(" {value:#}\n")),
            Said::NotAnObject(text) => answered(*text),
            Said::Error(value) => rejected(value.to_string()),
            Said::Words(text) => rejected(*text),
            Said::Refusal(code, _) => refused(*code, "refused"),
        }
    }
}

/// What a JSON Pointer with stars selects in a value, by the words of RFC
/// 6901 section 4 and RFC 8620 section 3.7.
fn pointed(document: &Value, path: &str) -> Option<Value> {
    if path.is_empty() {
        return Some(document.clone());
    }
    let rest = path.strip_prefix('/')?;
    let (token, rest) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let mut name = String::new();
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        match c {
            '~' => match chars.next()? {
                '0' => name.push('~'),
                '1' => name.push('/'),
                _ => return None,
            },
            c => name.push(c),
        }
    }
    match document {
        Value::Object(members) => pointed(members.get(&name)?, rest),
        Value::Array(items) if name == "*" => {
            let mut all = Vec::new();
            for item in items {
                match pointed(item, rest)? {
                    Value::Array(found) => all.extend(found),
                    found => all.push(found),
                }
            }
            Some(Value::Array(all))
        }
        Value::Array(items) => {
            let digits = !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit());
            if !digits || (name.len() > 1 && name.starts_with('0')) {
                return None;
            }
            pointed(items.get(name.parse::<usize>().ok()?)?, rest)
        }
        _ => None,
    }
}

/// Whether every tilde of a path starts an escape. A path where one does
/// not is no JSON Pointer, wherever in it the fault lies.
fn escapes_are_sound(path: &str) -> bool {
    let mut chars = path.chars();
    while let Some(c) = chars.next() {
        if c == '~' && !matches!(chars.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

/// The arguments of a call as the specification has them once references
/// are resolved against the responses before it, or the type of the error.
fn resolved(arguments: &Value, earlier: &[Value]) -> Result<Value, &'static str> {
    const UNRESOLVED: &str = "invalidResultReference";
    let members = arguments.as_object().expect("arguments are an object");
    let mut referenced = members.keys().filter_map(|name| name.strip_prefix('#'));
    if referenced.any(|name| members.contains_key(name)) {
        return Err("invalidArguments");
    }
    let mut out = Map::new();
    for (name, value) in members {
        let Some(real) = name.strip_prefix('#') else {
            out.insert(name.clone(), value.clone());
            continue;
        };
        let reference = value.as_object().ok_or(UNRESOLVED)?;
        let part = |member: &str| reference.get(member).and_then(Value::as_str);
        let result_of = part("resultOf").ok_or(UNRESOLVED)?;
        let wanted = part("name").ok_or(UNRESOLVED)?;
        let path = part("path").ok_or(UNRESOLVED)?;
        let response = earlier.iter().find(|response| response[2] == result_of);
        let response = response.ok_or(UNRESOLVED)?;
        if response[0] != wanted || !escapes_are_sound(path) {
            return Err(UNRESOLVED);
        }
        out.insert(
            real.to_string(),
            pointed(&response[1], path).ok_or(UNRESOLVED)?,
        );
    }
    Ok(Value::Object(out))
}

#[test]
fn made_up_requests_are_answered_as_the_specification_says() {
    let binding = binding();
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let (mut made, mut echoed, mut unresolved, mut clashes, mut failed) = (0, 0, 0, 0, 0);
    for round in 0..4000 {
        let plan = any_plan(&mut rng);
        let invocations: Vec<Value> = plan
            .iter()
            .map(|call| json!([call.name, call.arguments, call.id]))
            .collect();
        let request = json!({"using": [CORE], "methodCalls": invocations});
        // On one line, or spread out: how a request is written must not
        // matter.
        let body = if round % 2 == 0 {
            request.to_string()
        } else {
            format!("{request:#}")
        };
        let outcome = exchange(&binding, post(body.clone()), |message| {
            let arguments: Value = serde_json::from_slice(&message.payload).unwrap();
            said(message.name_str(), &arguments).reply(message.kind)
        });
        assert_eq!(well_formed(&outcome), plan.len(), "round {round}: {body}");
        let responses = outcome.responses();
        let mut messages = outcome.messages.iter();

        for (index, call) in plan.iter().enumerate() {
            let response = &responses[index];
            let context = format!("round {round}, call {index}: {body}\ngot {response}");
            assert_eq!(response[2], call.id.as_str(), "{context}");
            let error = |kind: &str| {
                assert_eq!(response[0], "error", "{context}");
                assert_eq!(response[1]["type"], kind, "{context}");
            };
            let arguments = match resolved(&call.arguments, &responses[..index]) {
                Ok(arguments) => arguments,
                Err(kind) => {
                    error(kind);
                    if kind == "invalidArguments" {
                        clashes += 1;
                    } else {
                        unresolved += 1;
                    }
                    continue;
                }
            };
            if call.name == "Core/echo" {
                assert_eq!(response[0], "Core/echo", "{context}");
                assert_eq!(response[1], arguments, "{context}");
                echoed += 1;
                continue;
            }
            let Some(account) = arguments.get("accountId").and_then(Value::as_str) else {
                error("invalidArguments");
                continue;
            };
            // The call was made, with what the references resolved to.
            let message = messages.next().expect(&context);
            assert_eq!(message.name_str(), call.name, "{context}");
            assert_eq!(&message.key[..], account.as_bytes(), "{context}");
            let payload: Value = serde_json::from_slice(&message.payload).unwrap();
            assert_eq!(payload, arguments, "{context}");
            made += 1;
            match said(&call.name, &arguments) {
                Said::Object(value) => {
                    assert_eq!(response[0], call.name.as_str(), "{context}");
                    assert_eq!(response[1], value, "{context}");
                }
                Said::NotAnObject(_) => error("serverFail"),
                Said::Error(value) => {
                    assert_eq!(response[0], "error", "{context}");
                    assert_eq!(response[1], value, "{context}");
                }
                Said::Words(text) => {
                    error("invalidArguments");
                    assert_eq!(response[1]["description"], text, "{context}");
                }
                Said::Refusal(_, kind) => {
                    error(kind);
                    failed += 1;
                }
            }
        }
        assert!(messages.next().is_none(), "round {round}: a call too many");
    }
    // The made-up requests went down every one of these roads.
    for count in [made, echoed, unresolved, clashes, failed] {
        assert!(
            count > 100,
            "{made} {echoed} {unresolved} {clashes} {failed}"
        );
    }
}

#[test]
fn a_request_cannot_make_the_server_copy_without_end() {
    // Calls that each refer to the response before them many times over,
    // against an application whose answers are large.
    let binding = JmapBinding::new(JmapConfig {
        max_size_request: 50_000,
        max_calls_in_request: 64,
        ..config()
    });
    let large = format!(
        r#"{{"list":[{}]}}"#,
        vec![r#"{"id":"0123456789","tags":["a","b","c","d"]}"#; 400].join(",")
    );
    let mut all = vec![r#"["Foo/get",{"accountId":"A1"},"c0"]"#.to_string()];
    for n in 1..64 {
        let mut arguments = String::new();
        for (member, path) in [
            ("a", ""),
            ("b", "/list"),
            ("c", "/list/*/tags"),
            ("d", "/list/*"),
            ("e", "/a/list/*/id"),
        ] {
            arguments.push_str(&format!(
                r##""#{member}":{{"resultOf":"c{}","name":"{}","path":"{path}"}},"##,
                n - 1,
                if n == 1 { "Foo/get" } else { "Core/echo" },
            ));
        }
        all.push(format!(r#"["Core/echo",{{{arguments}"n":{n}}},"c{n}"]"#));
    }
    let request = calls(&format!("[{}]", all.join(",")));
    assert!(request.body.len() <= 50_000, "{}", request.body.len());
    let outcome = exchange(&binding, request, |_| answered(large.clone()));
    assert_eq!(well_formed(&outcome), 64);
    // The application's answer, and at most the allowance on top of it.
    let most = large.len() + 50_000 + 64 * 200;
    assert!(
        outcome.response.body.len() <= most,
        "{} > {most}",
        outcome.response.body.len()
    );
    let responses = outcome.responses();
    assert_eq!(responses[0][0], "Foo/get");
    assert!(responses[1..].iter().any(|response| {
        response[1]["description"]
            .as_str()
            .is_some_and(|text| text.contains("more than the server allows"))
    }));
    assert_eq!(responses[63][1]["type"], "invalidResultReference");
}
