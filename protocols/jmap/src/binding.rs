//! The binding: the Session resource and the API endpoint.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::vec;

use bytes::Bytes;
use zr_gateway::{ConnInfo, Kind, Message, Reply};
use zr_http::{Headers, HttpBinding, HttpRequest, HttpResponse, State, Step};

use crate::config::{CORE_CAPABILITY, JmapConfig, MethodKind};
use crate::error::{self, MethodError};
use crate::json::{self, ARGUMENTS_CEILING, DEPTH_CEILING};
use crate::reference::{self, Response};
use crate::request::{self, Call};
use crate::session;

/// The path where a client looks for the Session resource by itself (RFC
/// 8620 section 2.2).
pub const WELL_KNOWN_PATH: &str = "/.well-known/jmap";

/// A second path of the Session resource.
pub const SESSION_PATH: &str = "/jmap/session";

/// The path of the API endpoint: where requests are posted.
pub const API_PATH: &str = "/jmap/api";

/// The method the binding answers by itself (RFC 8620 section 4).
const ECHO: &str = "Core/echo";

/// The endings of the names of methods that only read.
const QUERY_ENDINGS: [&str; 4] = ["/get", "/query", "/changes", "/queryChanges"];

/// The nesting of the smallest request that holds a method call.
const LEAST_DEPTH: usize = 4;

/// How much of what the JSON parser says about a bad request is passed on.
const FAULT_SHOWN: usize = 200;

/// JMAP over HTTP (RFC 8620): the Session resource and the API endpoint.
///
/// `GET` on [`WELL_KNOWN_PATH`] or [`SESSION_PATH`] is answered with the
/// Session object. `POST` on [`API_PATH`] carries a Request object: its
/// method calls are made one after the other, each as one gateway message,
/// and the answers come back together as one Response object.
///
/// The binding keeps nothing between requests and nothing per connection, so
/// one value serves every connection.
#[derive(Clone, Debug)]
pub struct JmapBinding {
    /// The Session object, as it is served.
    session: Bytes,
    /// The `state` of the Session object.
    state: String,
    /// The capabilities a request may name in `using`.
    capabilities: BTreeSet<String>,
    /// Methods whose kind is set rather than read off their name.
    methods: BTreeMap<String, MethodKind>,
    max_size_request: usize,
    max_calls_in_request: usize,
    max_depth: usize,
}

/// What an exchange remembers from one method call to the next.
struct Exchange {
    /// The calls still to make, in order.
    calls: vec::IntoIter<Call>,
    /// The name and the id of the call the gateway has been handed.
    waiting: Option<(String, String)>,
    /// The responses so far, in order.
    responses: Vec<Response>,
    /// `createdIds` of the request, to give back.
    created_ids: Option<Bytes>,
    /// The bearer token of the request.
    credential: Bytes,
    /// Whether the request arrived as early data.
    early: bool,
    /// What the result references of the request may still read, in bytes.
    budget: usize,
}

impl Exchange {
    /// Records that the call with the id `id` failed.
    fn fail(&mut self, id: String, error: &MethodError) {
        self.responses.push(failure(id, error));
    }
}

/// The response to a method call that failed.
fn failure(id: String, error: &MethodError) -> Response {
    Response {
        name: "error".to_string(),
        arguments: error.arguments(),
        id,
    }
}

impl JmapBinding {
    /// A binding with the given settings.
    pub fn new(config: JmapConfig) -> JmapBinding {
        let (session, state) = session::build(&config, API_PATH);
        let mut capabilities: BTreeSet<String> = config.capabilities.into_keys().collect();
        capabilities.insert(CORE_CAPABILITY.to_string());
        JmapBinding {
            session: Bytes::from(session),
            state,
            capabilities,
            methods: config.methods,
            max_size_request: config.max_size_request,
            max_calls_in_request: config.max_calls_in_request,
            max_depth: config.max_depth.clamp(LEAST_DEPTH, DEPTH_CEILING),
        }
    }

    /// Answers a request for the Session resource.
    fn session(&self, method: &str) -> HttpResponse {
        match method {
            "GET" | "HEAD" => HttpResponse::json(200, self.session.clone())
                .header("cache-control", "no-cache, no-store, must-revalidate"),
            _ => not_allowed("GET, HEAD"),
        }
    }

    /// Starts on a request to the API endpoint.
    fn api(&self, http: HttpRequest) -> Step {
        let body = &http.body;
        if body.len() > self.max_size_request {
            let detail = "The request is larger than the server is willing to process.";
            return Step::Respond(error::over_limit("maxSizeRequest", detail));
        }
        let not_json = |detail: &str| Step::Respond(error::problem(400, error::NOT_JSON, detail));
        if !says_json(&http.headers) {
            return not_json("The content type of the request is not application/json.");
        }
        let Ok(text) = std::str::from_utf8(body) else {
            return not_json("The request is not UTF-8 text.");
        };
        if let Err(fault) = json::check(text, self.max_depth, true) {
            let fault = fault.to_string();
            let fault = json::clip(&fault, FAULT_SHOWN);
            return not_json(&format!("The request did not parse as I-JSON: {fault}."));
        }
        let keep = self.max_calls_in_request;
        let request = match request::read(body, text, &self.capabilities, keep) {
            Ok(request) => request,
            Err(mismatch) => {
                let detail = format!(
                    "The request parsed as JSON but did not match the type signature of the \
                     Request object, at line {} column {}.",
                    mismatch.line, mismatch.column
                );
                return Step::Respond(error::problem(400, error::NOT_REQUEST, &detail));
            }
        };
        if let Some(capability) = &request.unknown {
            let detail = format!(
                "The Request object used capability '{capability}', which is not supported by \
                 this server."
            );
            return Step::Respond(error::problem(400, error::UNKNOWN_CAPABILITY, &detail));
        }
        if request.count > self.max_calls_in_request {
            let detail = "The request has more method calls than the server is willing to process.";
            return Step::Respond(error::over_limit("maxCallsInRequest", detail));
        }
        let exchange = Exchange {
            responses: Vec::with_capacity(request.calls.len()),
            calls: request.calls.into_iter(),
            waiting: None,
            created_ids: request.created_ids,
            credential: bearer_token(&http.headers),
            early: http.early,
            budget: self.max_size_request,
        };
        self.run(Box::new(exchange))
    }

    /// Makes the calls that are left, up to the first that needs the gateway.
    fn run(&self, mut exchange: Box<Exchange>) -> Step {
        while let Some(call) = exchange.calls.next() {
            let resolved =
                reference::resolve(&call.arguments, &exchange.responses, &mut exchange.budget);
            let arguments = match resolved {
                Ok(arguments) => arguments,
                Err(error) => {
                    exchange.fail(call.id, &error);
                    continue;
                }
            };
            if call.name == ECHO {
                exchange.responses.push(Response {
                    name: call.name,
                    arguments,
                    id: call.id,
                });
                continue;
            }
            let Some(account) = account_id(&arguments) else {
                let error =
                    MethodError::new("invalidArguments", "accountId is missing or not a string");
                exchange.fail(call.id, &error);
                continue;
            };
            let mut message = Message::new(self.kind_of(&call.name), 0);
            message.name = Bytes::copy_from_slice(call.name.as_bytes());
            message.key = account;
            message.payload = arguments;
            message.credential = exchange.credential.clone();
            message.early = exchange.early;
            exchange.waiting = Some((call.name, call.id));
            return Step::Submit {
                message,
                state: exchange,
            };
        }
        Step::Respond(self.respond(&exchange))
    }

    /// How a method reaches the application.
    fn kind_of(&self, method: &str) -> Kind {
        let kind = self.methods.get(method).copied().unwrap_or_else(|| {
            if QUERY_ENDINGS.iter().any(|ending| method.ends_with(ending)) {
                MethodKind::Query
            } else {
                MethodKind::Command
            }
        });
        match kind {
            MethodKind::Command => Kind::Command,
            MethodKind::Query => Kind::Query,
        }
    }

    /// The Response object (RFC 8620 section 3.4) of an exchange whose calls
    /// have all been made.
    fn respond(&self, exchange: &Exchange) -> HttpResponse {
        let responses = &exchange.responses;
        let size = responses
            .iter()
            .fold(96 + self.state.len(), |size, response| {
                size + response.name.len() + response.arguments.len() + response.id.len() + 16
            });
        let mut body = Vec::with_capacity(size);
        body.extend_from_slice(b"{\"methodResponses\":[");
        for (index, response) in responses.iter().enumerate() {
            if index > 0 {
                body.push(b',');
            }
            body.push(b'[');
            json::quote(&mut body, &response.name);
            body.push(b',');
            body.extend_from_slice(&response.arguments);
            body.push(b',');
            json::quote(&mut body, &response.id);
            body.push(b']');
        }
        body.push(b']');
        if let Some(ids) = &exchange.created_ids {
            body.extend_from_slice(b",\"createdIds\":");
            body.extend_from_slice(ids);
        }
        body.extend_from_slice(b",\"sessionState\":");
        json::quote(&mut body, &self.state);
        body.push(b'}');
        HttpResponse::json(200, body)
    }
}

impl HttpBinding for JmapBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        matches!(head.path_str(), WELL_KNOWN_PATH | SESSION_PATH | API_PATH)
    }

    fn body_limit(&self, head: &HttpRequest) -> Option<usize> {
        match head.path_str() {
            API_PATH => Some(self.max_size_request),
            WELL_KNOWN_PATH | SESSION_PATH => Some(0),
            _ => None,
        }
    }

    fn start(&self, request: HttpRequest, _conn: &ConnInfo) -> Step {
        match request.path_str() {
            WELL_KNOWN_PATH | SESSION_PATH => Step::Respond(self.session(request.method_str())),
            API_PATH if request.method_str() == "POST" => self.api(request),
            API_PATH => Step::Respond(not_allowed("POST")),
            _ => {
                let detail = "There is no JMAP resource at this path.";
                Step::Respond(error::problem(404, error::PLAIN, detail))
            }
        }
    }

    fn resume(&self, state: State, reply: Reply) -> Step {
        let lost = || {
            let detail = "The server lost track of the request.";
            Step::Respond(error::problem(500, error::PLAIN, detail))
        };
        let Ok(mut exchange) = state.downcast::<Exchange>() else {
            return lost();
        };
        let Some((name, id)) = exchange.waiting.take() else {
            return lost();
        };
        exchange.responses.push(method_response(name, id, reply));
        self.run(exchange)
    }
}

/// The answer to a request with a method the resource does not have.
fn not_allowed(allow: &'static str) -> HttpResponse {
    let detail = "The resource does not have this method.";
    error::problem(405, error::PLAIN, detail).header("allow", allow)
}

/// Whether the request says that its body is JSON, or does not say what it
/// is. Parameters of the media type, such as a charset, are not looked at.
fn says_json(headers: &Headers) -> bool {
    let Some(value) = headers.get("content-type") else {
        return true;
    };
    let media_type = value.split(|&byte| byte == b';').next().unwrap_or_default();
    media_type
        .trim_ascii()
        .eq_ignore_ascii_case(b"application/json")
}

/// The token of an `authorization: Bearer <token>` header field. Empty if
/// there is no such field or it uses another scheme.
fn bearer_token(headers: &Headers) -> Bytes {
    let Some(value) = headers.get("authorization") else {
        return Bytes::new();
    };
    let trimmed = value.trim_ascii();
    let Some(space) = trimmed.iter().position(|&byte| byte == b' ') else {
        return Bytes::new();
    };
    if !trimmed[..space].eq_ignore_ascii_case(b"bearer") {
        return Bytes::new();
    }
    value.slice_ref(trimmed[space..].trim_ascii_start())
}

/// The `accountId` of the arguments of a call, if it is there and a string.
fn account_id(arguments: &Bytes) -> Option<Bytes> {
    let text = std::str::from_utf8(arguments).ok()?;
    let id = json::string(json::member(text, "accountId")?)?;
    Some(match id {
        Cow::Borrowed(id) => json::share(arguments, id),
        Cow::Owned(id) => Bytes::from(id),
    })
}

/// The body of a reply, if it is the text of one JSON object that nests no
/// deeper than the arguments of a response may: without the space around
/// it, and sharing the memory of the reply.
fn object_of(body: &Bytes) -> Option<Bytes> {
    let text = std::str::from_utf8(body).ok()?;
    json::check(text, ARGUMENTS_CEILING, false).ok()?;
    // What passed is one value with nothing but JSON's white space around.
    let value = text.trim_matches([' ', '\t', '\n', '\r']);
    json::is_object(value).then(|| json::share(body, value))
}

/// The method response that a reply to the call `name` with the id `id`
/// stands for.
fn method_response(name: String, id: String, reply: Reply) -> Response {
    let error = match reply {
        Reply::Accepted { body, .. } | Reply::Answer { body, .. } => match object_of(&body) {
            Some(arguments) => {
                return Response {
                    name,
                    arguments,
                    id,
                };
            }
            None => MethodError::new(
                "serverFail",
                "the application answered with something other than a JSON object",
            ),
        },
        Reply::Rejected { body } => {
            let stated = object_of(&body).filter(|arguments| {
                let kind = std::str::from_utf8(arguments)
                    .ok()
                    .and_then(|text| json::member(text, "type"));
                kind.and_then(json::string).is_some()
            });
            match stated {
                // The application's own error, as it stated it.
                Some(arguments) => {
                    return Response {
                        name: "error".to_string(),
                        arguments,
                        id,
                    };
                }
                None => MethodError::new("invalidArguments", String::from_utf8_lossy(&body)),
            }
        }
        Reply::Refused(refusal) => MethodError::refused(refusal.code, &refusal.detail),
        _ => MethodError::new(
            "serverFail",
            "the application gave a reply that answers no method call",
        ),
    };
    failure(id, &error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{Lsn, Position, Refusal, RefusalCode};

    fn headers(name: &'static str, value: &'static str) -> Headers {
        let mut headers = Headers::new();
        headers.push(name, value);
        headers
    }

    #[test]
    fn bearer_tokens() {
        let token = |value: &'static str| bearer_token(&headers("authorization", value));
        assert_eq!(&token("Bearer abc.def")[..], b"abc.def");
        assert_eq!(&token("bearer abc")[..], b"abc");
        assert_eq!(&token("BEARER    abc  ")[..], b"abc");
        assert_eq!(&token("Bearer a b")[..], b"a b");
        assert_eq!(&token("Bearer")[..], b"");
        assert_eq!(&token("Bearer ")[..], b"");
        assert_eq!(&token("Basic dXNlcjpwYXNz")[..], b"");
        assert_eq!(&token("Bearertoken")[..], b"");
        assert_eq!(&token("")[..], b"");
        assert_eq!(&bearer_token(&Headers::new())[..], b"");
    }

    #[test]
    fn content_types() {
        let json = |value: &'static str| says_json(&headers("content-type", value));
        assert!(says_json(&Headers::new()));
        assert!(json("application/json"));
        assert!(json("Application/JSON"));
        assert!(json("application/json; charset=utf-8"));
        assert!(json("application/json;charset=UTF-8"));
        assert!(json("  application/json  ; q=1; charset=utf-8"));
        assert!(!json(""));
        assert!(!json("text/plain"));
        assert!(!json("application/jsonp"));
        assert!(!json("application/problem+json"));
        assert!(!json("text/json"));
        assert!(!json("json"));
        assert!(!json("; application/json"));
        assert!(!json("application/x-www-form-urlencoded"));
    }

    #[test]
    fn the_kind_of_a_method_is_read_off_its_name() {
        let binding = JmapBinding::new(JmapConfig::default());
        for query in [
            "Email/get",
            "Email/query",
            "Email/changes",
            "Email/queryChanges",
            "Thread/get",
            "a/b/get",
            "/get",
        ] {
            assert_eq!(binding.kind_of(query), Kind::Query, "{query}");
        }
        for command in [
            "Email/set",
            "Email/copy",
            "Email/import",
            "Blob/copy",
            "Email/Get",
            "Email/get ",
            "Email/getAll",
            "Emailget",
            "get",
            "query",
            "Email/querychanges",
            "",
        ] {
            assert_eq!(binding.kind_of(command), Kind::Command, "{command}");
        }
    }

    #[test]
    fn the_settings_can_say_what_kind_a_method_is() {
        let mut config = JmapConfig::default();
        config
            .methods
            .insert("Email/parse".to_string(), MethodKind::Query);
        config
            .methods
            .insert("Counter/get".to_string(), MethodKind::Command);
        let binding = JmapBinding::new(config);
        assert_eq!(binding.kind_of("Email/parse"), Kind::Query);
        assert_eq!(binding.kind_of("Counter/get"), Kind::Command);
        assert_eq!(binding.kind_of("Email/get"), Kind::Query);
        assert_eq!(binding.kind_of("Email/set"), Kind::Command);
    }

    #[test]
    fn the_depth_of_a_request_is_kept_within_bounds() {
        let depth = |max_depth: usize| {
            let config = JmapConfig {
                max_depth,
                ..JmapConfig::default()
            };
            JmapBinding::new(config).max_depth
        };
        assert_eq!(depth(0), 4);
        assert_eq!(depth(3), 4);
        assert_eq!(depth(4), 4);
        assert_eq!(depth(64), 64);
        assert_eq!(depth(127), 127);
        assert_eq!(depth(128), 127);
        assert_eq!(depth(usize::MAX), 127);
    }

    #[test]
    fn the_account_is_the_string_in_the_arguments() {
        let account =
            |arguments: &'static str| account_id(&Bytes::from_static(arguments.as_bytes()));
        assert_eq!(
            account(r#"{"accountId":"A1"}"#).as_deref(),
            Some(&b"A1"[..])
        );
        assert_eq!(
            account(r#"{ "ids": null, "accountId" : "u/1 2" }"#).as_deref(),
            Some(&b"u/1 2"[..])
        );
        assert_eq!(account(r#"{"accountId":""}"#).as_deref(), Some(&b""[..]));
        assert_eq!(
            account("{\"accountId\":\"a\\n\\\"b\"}").as_deref(),
            Some(&b"a\n\"b"[..])
        );
        assert_eq!(account("{}"), None);
        assert_eq!(account(r#"{"accountid":"A1"}"#), None);
        assert_eq!(account(r#"{"accountId":null}"#), None);
        assert_eq!(account(r#"{"accountId":5}"#), None);
        assert_eq!(account(r#"{"accountId":["A1"]}"#), None);
        assert_eq!(account(r#"{"accountId":{"id":"A1"}}"#), None);
        assert_eq!(account(r#"{"x":{"accountId":"A1"}}"#), None);
        // A plain id is a piece of the arguments, not a copy.
        let arguments = Bytes::from_static(br#"{"accountId":"A1"}"#);
        let id = account_id(&arguments).unwrap();
        assert_eq!(id.as_ptr(), arguments[14..].as_ptr());
    }

    #[test]
    fn only_one_json_object_is_the_body_of_an_answer() {
        let object = |body: &'static [u8]| object_of(&Bytes::from_static(body));
        assert_eq!(object(b"{}").as_deref(), Some(&b"{}"[..]));
        assert_eq!(
            object(b" \r\n\t{\"a\": [1, 2]} \n").as_deref(),
            Some(&b"{\"a\": [1, 2]}"[..])
        );
        for body in [
            &b""[..],
            b" ",
            b"null",
            b"[]",
            b"[{}]",
            b"\"{}\"",
            b"5",
            b"true",
            b"{",
            b"{}{}",
            b"{} x",
            b"{\"a\":}",
            b"{\"a\":\"\xff\"}",
            b"\xef\xbb\xbf{}",
            b"{\"a\":\"\\ud800\"}",
            b"ok",
        ] {
            assert_eq!(object(body), None, "{:?}", String::from_utf8_lossy(body));
        }
        // With the envelope of a response around it, an answer may nest as
        // deep as the parser reads, and no deeper.
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(123), "]".repeat(123));
        assert!(object_of(&Bytes::from(deep)).is_some());
        let deeper = format!("{{\"a\":{}{}}}", "[".repeat(124), "]".repeat(124));
        assert!(object_of(&Bytes::from(deeper)).is_none());
    }

    fn at() -> Position {
        Position {
            partition: 3,
            lsn: Lsn(77),
        }
    }

    fn response_to(reply: Reply) -> (String, String, String) {
        let response = method_response("Foo/set".to_string(), "c1".to_string(), reply);
        let arguments = String::from_utf8(response.arguments.to_vec()).unwrap();
        (response.name, arguments, response.id)
    }

    fn error_of(reply: Reply) -> String {
        let (name, arguments, id) = response_to(reply);
        assert_eq!(name, "error");
        assert_eq!(id, "c1");
        arguments
    }

    #[test]
    fn answers_become_method_responses() {
        let body = Bytes::from_static(b" {\"created\": {\"k\": {\"id\": \"f1\"}}}\n");
        for reply in [
            Reply::Accepted {
                position: at(),
                body: body.clone(),
            },
            Reply::Answer {
                position: at(),
                body: body.clone(),
            },
        ] {
            let (name, arguments, id) = response_to(reply);
            assert_eq!(name, "Foo/set");
            assert_eq!(arguments, "{\"created\": {\"k\": {\"id\": \"f1\"}}}");
            assert_eq!(id, "c1");
        }
    }

    #[test]
    fn an_answer_that_is_no_object_is_a_failure_of_the_server() {
        let expected = "{\"type\":\"serverFail\",\"description\":\"the application answered with \
                        something other than a JSON object\"}";
        for body in [&b""[..], b"[1]", b"\"done\"", b"{\"a\":", b"\xff\xfe"] {
            let body = Bytes::from_static(body);
            let accepted = Reply::Accepted {
                position: at(),
                body: body.clone(),
            };
            assert_eq!(error_of(accepted), expected);
            let answer = Reply::Answer {
                position: at(),
                body,
            };
            assert_eq!(error_of(answer), expected);
        }
    }

    #[test]
    fn a_rejection_with_a_type_is_the_error_itself() {
        let body = Bytes::from_static(b"{\"type\": \"accountNotFound\", \"extra\": [1]}");
        assert_eq!(
            error_of(Reply::Rejected { body }),
            "{\"type\": \"accountNotFound\", \"extra\": [1]}"
        );
        let body = Bytes::from_static(b"\n{\"description\":\"gone\",\"type\":\"stateMismatch\"}\n");
        assert_eq!(
            error_of(Reply::Rejected { body }),
            "{\"description\":\"gone\",\"type\":\"stateMismatch\"}"
        );
    }

    #[test]
    fn any_other_rejection_is_an_invalid_argument_with_its_text() {
        let rejected = |body: &'static [u8]| {
            let body = Bytes::from_static(body);
            error_of(Reply::Rejected { body })
        };
        assert_eq!(
            rejected(b"the name is taken"),
            "{\"type\":\"invalidArguments\",\"description\":\"the name is taken\"}"
        );
        assert_eq!(rejected(b""), "{\"type\":\"invalidArguments\"}");
        // An object needs a type that is a string to be an error by itself.
        assert_eq!(
            rejected(b"{\"reason\":\"no\"}"),
            "{\"type\":\"invalidArguments\",\"description\":\"{\\\"reason\\\":\\\"no\\\"}\"}"
        );
        assert_eq!(
            rejected(b"{\"type\":7}"),
            "{\"type\":\"invalidArguments\",\"description\":\"{\\\"type\\\":7}\"}"
        );
        assert_eq!(
            rejected(b"[\"type\"]"),
            "{\"type\":\"invalidArguments\",\"description\":\"[\\\"type\\\"]\"}"
        );
        // Whatever the bytes, the description is a JSON string.
        let odd = rejected(b"line one\nline \"two\"\t\x01\xff");
        let odd: serde_json::Value = serde_json::from_str(&odd).unwrap();
        assert_eq!(odd["type"], "invalidArguments");
        assert_eq!(odd["description"], "line one\nline \"two\"\t\u{1}\u{fffd}");
    }

    #[test]
    fn refusals_become_errors_of_the_method() {
        let refused =
            |code: RefusalCode, detail: &str| error_of(Reply::Refused(Refusal::new(code, detail)));
        assert_eq!(
            refused(RefusalCode::Overloaded, "the queue is full"),
            "{\"type\":\"serverUnavailable\",\"description\":\"the queue is full\"}"
        );
        assert_eq!(
            refused(RefusalCode::Unauthorized, ""),
            "{\"type\":\"forbidden\"}"
        );
        assert_eq!(
            refused(RefusalCode::TooLarge, "the payload is over the limit"),
            "{\"type\":\"requestTooLarge\",\"description\":\"the payload is over the limit\"}"
        );
        assert_eq!(
            refused(RefusalCode::NotFound, ""),
            "{\"type\":\"unknownMethod\"}"
        );
        assert_eq!(
            refused(RefusalCode::Internal, "it broke"),
            "{\"type\":\"serverFail\",\"description\":\"it broke\"}"
        );
    }

    #[test]
    fn replies_that_answer_no_call_are_failures_of_the_server() {
        let expected = "{\"type\":\"serverFail\",\"description\":\"the application gave a reply \
                        that answers no method call\"}";
        let replies = [
            Reply::Signalled,
            Reply::Subscribed { position: at() },
            Reply::Unsubscribed,
            Reply::Push {
                topic: Bytes::from_static(b"t"),
                position: at(),
                body: Bytes::from_static(b"{}"),
            },
            Reply::Lagged {
                topic: Bytes::from_static(b"t"),
                position: at(),
            },
        ];
        for reply in replies {
            assert_eq!(error_of(reply), expected);
        }
    }
}
