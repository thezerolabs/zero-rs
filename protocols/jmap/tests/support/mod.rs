//! What the tests of the binding share: requests to send it, a gateway that
//! answers from a script, and ways to read what comes back.

#![allow(dead_code)]

use bytes::Bytes;
use serde_json::Value;
use zero_rs_jmap::{JmapBinding, JmapConfig, JsonObject, SESSION_QUERY};
use zr_core::{Lsn, Position, Refusal, RefusalCode};
use zr_gateway::{ConnInfo, Message, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, Step, Version};

/// The core capability.
pub const CORE: &str = "urn:ietf:params:jmap:core";

/// A capability the server under test has besides the core one.
pub const MAIL: &str = "urn:ietf:params:jmap:mail";

/// The state of the session of the server under test.
pub const STATE: &str = "75128aab4b1b";

/// The media type of a problem details body.
pub const PROBLEM: &str = "application/problem+json";

/// Every way the gateway can refuse, with the error a method call gets.
pub const REFUSALS: [(RefusalCode, &str); 12] = [
    (RefusalCode::Overloaded, "serverUnavailable"),
    (RefusalCode::Stopped, "serverUnavailable"),
    (RefusalCode::ShuttingDown, "serverUnavailable"),
    (RefusalCode::RateLimited, "serverUnavailable"),
    (RefusalCode::TooEarly, "serverUnavailable"),
    (RefusalCode::Unauthorized, "forbidden"),
    (RefusalCode::Forbidden, "forbidden"),
    (RefusalCode::TooLarge, "requestTooLarge"),
    (RefusalCode::NotFound, "unknownMethod"),
    (RefusalCode::Unsupported, "unknownMethod"),
    (RefusalCode::BadMessage, "invalidArguments"),
    (RefusalCode::Internal, "serverFail"),
];

/// The settings of the server under test: the defaults, the mail capability
/// and a state that is known.
pub fn config() -> JmapConfig {
    let mut config = JmapConfig {
        state: STATE.to_string(),
        ..JmapConfig::default()
    };
    config
        .capabilities
        .insert(MAIL.to_string(), JsonObject::new());
    config
}

/// The server under test.
pub fn binding() -> JmapBinding {
    JmapBinding::new(config())
}

/// A request with a method and a target and nothing else.
pub fn request(method: &str, target: &str) -> HttpRequest {
    HttpRequest::new(Version::H2, method, target)
}

/// A `POST` of `body` to the API endpoint, as JSON.
pub fn post(body: impl Into<Bytes>) -> HttpRequest {
    let mut request = request("POST", "/jmap/api");
    request.headers.push("content-type", "application/json");
    request.body = body.into();
    request
}

/// A Request object that uses the core capability and makes `calls`, the
/// text of a JSON array of method calls.
pub fn calls(calls: &str) -> HttpRequest {
    post(format!(r#"{{"using":["{CORE}"],"methodCalls":{calls}}}"#))
}

/// How an exchange ended: the response, the messages the gateway was
/// handed on the way, in order, and those its checks were given to judge.
pub struct Outcome {
    /// The response.
    pub response: HttpResponse,
    /// What the gateway was handed.
    pub messages: Vec<Message>,
    /// What the gateway's checks judged, which went no further.
    pub judged: Vec<Message>,
}

impl Outcome {
    /// The body of the response, which must be JSON.
    pub fn json(&self) -> Value {
        json(&self.response)
    }

    /// The method responses of a Response object, after a look at the
    /// envelope around them.
    pub fn responses(&self) -> Vec<Value> {
        assert_eq!(self.response.status, 200, "{:?}", self.response);
        assert_eq!(
            self.response.headers.get_str("content-type"),
            Some("application/json")
        );
        let body = self.json();
        assert!(body["sessionState"].is_string(), "{body}");
        let responses = body["methodResponses"]
            .as_array()
            .expect("methodResponses is an array")
            .clone();
        for response in &responses {
            let parts = response.as_array().expect("a method response is an array");
            assert_eq!(parts.len(), 3, "{response}");
            assert!(parts[0].is_string(), "{response}");
            assert!(parts[1].is_object(), "{response}");
            assert!(parts[2].is_string(), "{response}");
        }
        responses
    }

    /// The payload of the message at `index`, which must be JSON.
    pub fn payload(&self, index: usize) -> Value {
        serde_json::from_slice(&self.messages[index].payload).expect("a payload is JSON")
    }
}

/// Runs an exchange to its end. `answer` plays the gateway and the
/// application behind it: it is shown each message and gives the reply.
/// The gateway's checks let through every message they are given to judge.
pub fn exchange(
    binding: &JmapBinding,
    request: HttpRequest,
    answer: impl FnMut(&Message) -> Reply,
) -> Outcome {
    exchange_judged(binding, request, |_| Ok(()), answer)
}

/// Runs an exchange to its end as [`exchange`] does, with `judge` playing
/// the gateway's checks where the binding asks for a message to be judged
/// before it goes on: it is shown the message, and lets it through or
/// refuses it.
pub fn exchange_judged(
    binding: &JmapBinding,
    request: HttpRequest,
    mut judge: impl FnMut(&Message) -> Result<(), Refusal>,
    mut answer: impl FnMut(&Message) -> Reply,
) -> Outcome {
    let mut messages = Vec::new();
    let mut judged = Vec::new();
    let conn = ConnInfo::memory(1);
    // The head first, with none of the body, as the HTTP layer shows it.
    let head = HttpRequest {
        body: Bytes::new(),
        ..request.clone()
    };
    match binding.head(&head, &conn) {
        Ok(None) => {}
        Err(response) => {
            return Outcome {
                response,
                messages,
                judged,
            };
        }
        Ok(Some(message)) => {
            let verdict = judge(&message);
            judged.push(message);
            if let Err(refusal) = verdict {
                let response = binding
                    .refused(&head, &refusal)
                    .expect("the binding answers a refusal at the head itself");
                return Outcome {
                    response,
                    messages,
                    judged,
                };
            }
        }
    }
    let mut step = binding.start(request, &conn);
    loop {
        match step {
            Step::Respond(response) => {
                return Outcome {
                    response,
                    messages,
                    judged,
                };
            }
            Step::Submit { message, state } => {
                let reply = answer(&message);
                messages.push(message);
                step = binding.resume(state, reply);
            }
            Step::Judge { message, state } => {
                let reply = match judge(&message) {
                    Ok(()) => Reply::Signalled,
                    Err(refusal) => Reply::Refused(refusal),
                };
                judged.push(message);
                step = binding.resume(state, reply);
            }
            _ => panic!("a JMAP exchange only responds, submits and judges"),
        }
    }
}

/// Starts an exchange the way a handler does, with the gateway's checks
/// letting through what they are given to judge, at the head and after:
/// the first step that is not a judgement. An answer at the head is that
/// step.
pub fn start(binding: &JmapBinding, request: HttpRequest, conn: &ConnInfo) -> Step {
    let head = HttpRequest {
        body: Bytes::new(),
        ..request.clone()
    };
    if let Err(response) = binding.head(&head, conn) {
        return Step::Respond(response);
    }
    let mut step = binding.start(request, conn);
    while let Step::Judge { state, .. } = step {
        step = binding.resume(state, Reply::Signalled);
    }
    step
}

/// Runs an exchange that must end without a message to the gateway.
pub fn respond(binding: &JmapBinding, request: HttpRequest) -> HttpResponse {
    let outcome = exchange(binding, request, |message| {
        panic!("nothing should reach the gateway, but this did: {message:?}")
    });
    outcome.response
}

/// Runs a request for the Session resource that is served the Session that
/// is the same for everyone: on a server that does not ask the application,
/// as by default, each caller the gateway's checks let through is; on one
/// that asks, each caller of an application that does not describe its
/// callers' accounts is. The gateway must be asked once, to judge or to
/// send on the query for the Session.
pub fn shared_session(binding: &JmapBinding, request: HttpRequest) -> HttpResponse {
    let outcome = exchange(binding, request, |_| {
        refused(RefusalCode::Unsupported, "no such query")
    });
    let asked: Vec<&Message> = outcome.judged.iter().chain(&outcome.messages).collect();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].name_str(), SESSION_QUERY);
    outcome.response
}

/// The body of a response, which must be JSON.
pub fn json(response: &HttpResponse) -> Value {
    match serde_json::from_slice(&response.body) {
        Ok(value) => value,
        Err(error) => panic!(
            "the body is not JSON ({error}): {}",
            String::from_utf8_lossy(&response.body)
        ),
    }
}

/// The body of a problem details response, after a look at what every such
/// response must have.
pub fn problem(response: &HttpResponse) -> Value {
    assert_eq!(
        response.headers.get_str("content-type"),
        Some(PROBLEM),
        "{response:?}"
    );
    let body = json(response);
    assert_eq!(body["status"], response.status, "{body}");
    assert!(body["type"].is_string(), "{body}");
    assert!(body["detail"].is_string(), "{body}");
    body
}

/// The type of the JMAP problem a request was answered with: the part
/// after `urn:ietf:params:jmap:error:`. The status must be 400.
pub fn jmap_problem(response: &HttpResponse) -> String {
    assert_eq!(response.status, 400, "{response:?}");
    let body = problem(response);
    let kind = body["type"].as_str().expect("a type");
    kind.strip_prefix("urn:ietf:params:jmap:error:")
        .unwrap_or_else(|| panic!("not a JMAP problem: {kind}"))
        .to_string()
}

/// A position for replies that carry one.
pub fn position() -> Position {
    Position {
        partition: 2,
        lsn: Lsn(41),
    }
}

/// The reply to a command the application accepted.
pub fn accepted(body: impl Into<Bytes>) -> Reply {
    Reply::Accepted {
        position: position(),
        body: body.into(),
    }
}

/// The reply to a query the application answered.
pub fn answered(body: impl Into<Bytes>) -> Reply {
    Reply::Answer {
        position: position(),
        body: body.into(),
    }
}

/// The reply to a command the application turned down.
pub fn rejected(body: impl Into<Bytes>) -> Reply {
    Reply::Rejected { body: body.into() }
}

/// A refusal by the gateway.
pub fn refused(code: RefusalCode, detail: &str) -> Reply {
    Reply::Refused(Refusal::new(code, detail))
}

/// Numbers that look random and are the same on every run.
pub struct Rng(pub u64);

impl Rng {
    /// The next number.
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `bound`, which must not be zero.
    pub fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    /// True once in `n` times.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    /// One of `items`.
    pub fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }

    /// `len` bytes of any value.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}
