//! Sending a request again: the id a client gives a request, the keys its
//! commands get from it, and early data.

mod support;

use std::collections::HashMap;

use serde_json::json;
use support::*;
use zero_rs_jmap::JmapBinding;
use zr_core::IdemKey;
use zr_gateway::{Kind, Message, Reply};
use zr_http::HttpRequest;

/// A request of five calls: three commands, a query and an echo.
const FIVE: &str = r#"[
    ["Foo/set",{"accountId":"A1","n":1},"c0"],
    ["Foo/get",{"accountId":"A1"},"c1"],
    ["Foo/set",{"accountId":"A1","n":2},"c2"],
    ["Core/echo",{"hello":true},"c3"],
    ["Foo/set",{"accountId":"A2","n":3},"c4"]
]"#;

/// The request of five calls, with `id` as its request id if there is one.
fn five(id: Option<&str>) -> HttpRequest {
    let mut request = calls(FIVE);
    if let Some(id) = id {
        request.headers.push("idempotency-key", id.to_string());
    }
    request
}

/// The keys the calls of a request were given, in order.
fn keys(binding: &JmapBinding, request: HttpRequest) -> Vec<(String, Option<IdemKey>)> {
    let outcome = exchange(binding, request, |message| match message.kind {
        Kind::Query => answered("{}"),
        _ => accepted("{}"),
    });
    let messages = outcome.messages.iter();
    messages
        .map(|message| (message.name_str().to_string(), message.idem))
        .collect()
}

#[test]
fn a_request_with_an_id_gives_each_command_a_key_of_its_own() {
    let made = keys(&binding(), five(Some("request-1")));
    let names: Vec<&str> = made.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["Foo/set", "Foo/get", "Foo/set", "Foo/set"]);
    // A query is safe to repeat as it is, and gets no key.
    assert_eq!(made[1].1, None);
    let commands = [made[0].1, made[2].1, made[3].1];
    assert!(commands.iter().all(Option::is_some), "{made:?}");
    assert_ne!(commands[0], commands[1]);
    assert_ne!(commands[0], commands[2]);
    assert_ne!(commands[1], commands[2]);
}

#[test]
fn the_keys_follow_the_id_and_the_place_of_each_call() {
    let first = keys(&binding(), five(Some("request-1")));
    // Another binding, as after a restart, gives the same keys.
    assert_eq!(keys(&binding(), five(Some("request-1"))), first);
    let other = keys(&binding(), five(Some("request-2")));
    for (a, b) in first.iter().zip(&other) {
        if a.1.is_some() {
            assert_ne!(a.1, b.1);
        }
    }
    // An id of 32 hex digits is not taken as a key: each call still has
    // one of its own.
    let hex = keys(&binding(), five(Some("0123456789abcdef0123456789abcdef")));
    assert_ne!(
        hex[0].1,
        Some(IdemKey(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef))
    );
    assert_ne!(hex[0].1, hex[2].1);
}

#[test]
fn a_request_without_an_id_gives_no_command_a_key() {
    for request in [five(None), five(Some("")), five(Some("   "))] {
        let made = keys(&binding(), request);
        assert!(made.iter().all(|(_, idem)| idem.is_none()), "{made:?}");
    }
}

/// An application with a table of what it has done, as the engine keeps:
/// a command with a key it has seen gets the reply it got the first time.
#[derive(Default)]
struct Application {
    done: HashMap<(IdemKey, Vec<u8>), Reply>,
    /// How many times each command was carried out, by name, key and
    /// arguments.
    made: HashMap<(String, Vec<u8>, Vec<u8>), usize>,
    counter: u64,
}

impl Application {
    fn answer(&mut self, message: &Message) -> Reply {
        if message.kind == Kind::Query {
            return answered(r#"{"list":[]}"#);
        }
        if let Some(idem) = message.idem
            && let Some(reply) = self.done.get(&(idem, message.key.to_vec()))
        {
            return reply.clone();
        }
        let what = (
            message.name_str().to_string(),
            message.key.to_vec(),
            message.payload.to_vec(),
        );
        *self.made.entry(what).or_default() += 1;
        self.counter += 1;
        let reply = accepted(format!(r#"{{"made":{}}}"#, self.counter));
        if let Some(idem) = message.idem {
            self.done
                .insert((idem, message.key.to_vec()), reply.clone());
        }
        reply
    }
}

#[test]
fn a_request_sent_again_with_its_id_makes_each_of_its_commands_once() {
    let binding = binding();
    let mut application = Application::default();
    let first = exchange(&binding, five(Some("request-1")), |m| application.answer(m));
    let again = exchange(&binding, five(Some("request-1")), |m| application.answer(m));
    assert_eq!(application.made.len(), 3);
    assert!(
        application.made.values().all(|&n| n == 1),
        "{:?}",
        application.made
    );
    // The client is told the same as the first time.
    assert_eq!(first.responses(), again.responses());
    assert_eq!(first.responses()[4], json!(["Foo/set", {"made": 3}, "c4"]));
}

#[test]
fn a_request_sent_again_without_an_id_makes_its_commands_again() {
    let binding = binding();
    let mut application = Application::default();
    exchange(&binding, five(None), |m| application.answer(m));
    exchange(&binding, five(None), |m| application.answer(m));
    assert_eq!(application.made.len(), 3);
    assert!(application.made.values().all(|&n| n == 2));
}

#[test]
fn a_request_in_early_data_is_answered_425_and_makes_no_call() {
    let only_queries = calls(r#"[["Foo/get",{"accountId":"A1"},"a"]]"#);
    for mut request in [five(None), five(Some("request-1")), only_queries] {
        request.early = true;
        let response = respond(&binding(), request);
        assert_eq!(response.status, 425);
        let body = problem(&response);
        assert_eq!(body["type"], "about:blank");
    }
}

#[test]
fn a_caller_that_sends_the_id_of_another_callers_request_gets_nothing_of_its() {
    let binding = binding();
    let mut application = Application::default();
    let from = |token: &str| {
        let mut request = five(Some("request-1"));
        request
            .headers
            .push("authorization", format!("Bearer {token}"));
        request
    };
    let ada = exchange(&binding, from("ada's"), |m| application.answer(m));
    // Another caller, on the same accounts, sends a request with the same
    // id. Its commands are made, and it is told about its own.
    let bob = exchange(&binding, from("bob's"), |m| application.answer(m));
    assert!(
        application.made.values().all(|&n| n == 2),
        "{:?}",
        application.made
    );
    assert_ne!(ada.responses(), bob.responses());
    // And the first caller's request sent again is still made once, and
    // told what it was told the first time.
    let again = exchange(&binding, from("ada's"), |m| application.answer(m));
    assert!(application.made.values().all(|&n| n == 2));
    assert_eq!(again.responses(), ada.responses());
}
