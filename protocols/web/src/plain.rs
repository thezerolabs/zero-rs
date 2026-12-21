//! The plain binding: the default meaning of HTTP requests.
//!
//! | Request | Meaning |
//! |---|---|
//! | `POST /c/{name}` | A command. The body is the payload. |
//! | `GET /q/{name}` | A query. The payload is the `p` query parameter. |
//! | `POST /q/{name}` | A query. The body is the payload. |
//! | `POST /s/{name}` | A signal. The body is the payload. |
//! | `GET /sub?key=K` | A subscription to `K`, as server-sent events. |
//! | `GET /ws` | A WebSocket that speaks [`SUBPROTOCOL`]. |
//! | `POST /blobs` | Stores the body as a blob. |
//! | `GET /blobs/{id}` | The content of a blob. |
//! | `GET /wait-durable` | Waits until `position=<partition>:<lsn>~<incarnation>` is durable. |
//! | `GET /boundaries` | Lists closed incarnation boundaries for a partition. |
//! | `GET /healthz` | 200 `ok`. |
//!
//! `{name}` is everything after the prefix, percent-decoded, so a name may
//! contain slashes. `HEAD` is accepted wherever `GET` is, except for `/sub`
//! and `/ws`. Over HTTP/2 and HTTP/3 the WebSocket is opened with an
//! extended `CONNECT` to `/ws`.
//!
//! Only a `POST` of a command, a query or a signal, and `POST /blobs`, read a
//! body. Any other request of the binding's that comes with one is answered
//! 413. Before a body that arrives in pieces is kept, the gateway's checks
//! that say who the caller is and whether it may send it judge the caller
//! by the message the head makes (see [`HttpBinding::head_caller`]): one
//! they refuse is answered at once, and none of its body is kept.
//!
//! A command may be required to name one media type in its `content-type`,
//! with [`PlainConfig::command_content_type`]; one that names another, or
//! none, is answered 415. By default any is taken.
//!
//! What a request carries besides its payload:
//!
//! * the routing key, in the `key` query parameter or else the `zr-key`
//!   header field;
//! * a credential, in `authorization: Bearer <token>`;
//! * for a command, an idempotency key in `idempotency-key`: a value of
//!   exactly 32 hex digits is the key itself, most significant digit first,
//!   and the gateway derives the key of any other value, trimmed, with the
//!   deployment's routing seed (see [`IdemDomain::Http`]);
//! * for a query, `after=<partition>:<lsn>`, to be answered only once that
//!   position has been applied;
//! * for a subscription, `after=<partition>:<lsn>[:<fact>][@<run>]`, or a
//!   `last-event-id` header field with the id of the last event received, to
//!   get first every item published for the key after that mark, read from the
//!   log. When both are there, `last-event-id` is the one used: a client
//!   that reconnects sends it with the newest id it has. A terminal id
//!   `<partition>:<lsn>!` is answered `204 No Content`.
//!
//! Replies become responses like this:
//!
//! | Reply | Response |
//! |---|---|
//! | `Accepted` | 200 with the body, and `zr-position: <partition>:<lsn>` |
//! | `Rejected` | 422 with the body |
//! | `Answer` | 200 with the body, and `zr-position` |
//! | `Signalled` | 202 |
//! | `BlobStored` | 201 with `{"blob":"<64 hex>","len":N,"id":"<64 hex>-N"}` |
//! | `Blob` | 200 with the bytes |
//! | `Durable` | 200 JSON `{"incarnation":I,"position":"P:L~I"}` with `zr-position`, `zr-promise`, `zr-durable-through` |
//! | `Boundaries` | 200 JSON `{"boundaries":[{"incarnation":I,"boundary":L},...]}` |
//! | `Refused` | see [`crate::error::refusal_response`] (or [`promise_refusal_response`] when a `~<incarnation>` suffix or durability endpoint was used) |
//!
//! Over the WebSocket each binary message from the client is one gateway
//! message in the encoding of [`zr_gateway::codec::decode_message`], and each
//! reply or push is sent as one binary message in the encoding of
//! [`zr_gateway::codec::encode_outbound`]. A text message closes the
//! WebSocket with code 1003, one that cannot be decoded with code 1007.
//!
//! A client that reads every refusal code this version sends, code 13,
//! `NotLeader`, among them, offers [`SUBPROTOCOL_V2`] before [`SUBPROTOCOL`];
//! one that also reads numbered pushes and resume marks (tags 12 and 13, flag
//! bit 2) offers [`SUBPROTOCOL_V3`] first. The server confirms the newest one
//! offered, replaces `NotLeader` with `Stopped` when `zr.v2` or `zr.v3` was
//! not negotiated, strips tags 12 and 13 to 7 and 5 when `zr.v3` was not
//! negotiated, and refuses any mark sent on a non-`zr.v3` session with
//! `Unsupported`.

use std::fmt::{self, Write as _};
use std::str::FromStr;

use bytes::Bytes;
use zr_core::{
    BlobRef, Fact, IdemDomain, Lsn, Mark, Place, Position, Promise, Refusal, RefusalCode,
};
use zr_gateway::{After, ConnInfo, Kind, Message, Outbound, Reply, codec};
pub use zr_http::EventIds;
use zr_http::{
    EventStream, Headers, HttpBinding, HttpRequest, HttpResponse, State, Step, WsAction, WsSession,
    percent_decode,
};

use crate::error::{error_response, non_promise_refusal_response, promise_refusal_response};
use crate::handler::upgrade_required;
use crate::policy::PolicyError;
use crate::sse::{self, position_text};
use crate::ws::close;

/// The WebSocket subprotocol of the plain binding: gateway messages in their
/// binary form, one to a WebSocket message.
pub const SUBPROTOCOL: &str = "zr.v1";

/// Whether `Sec-WebSocket-Protocol` lists `token` using exact, case-sensitive
/// matching (RFC 6455 §4.2.2), matching the confirmation check in `handler`.
fn has_subprotocol(headers: &Headers, token: &str) -> bool {
    headers.get_all("sec-websocket-protocol").any(|v| {
        v.split(|&b| b == b',')
            .any(|t| t.trim_ascii() == token.as_bytes())
    })
}

/// The name of the event each push of a subscription is sent as.
const PUSH: &str = "push";

/// [`SUBPROTOCOL`], and every refusal code this version sends: a client
/// that offers it reads code 13, `NotLeader`, and its hint (D360).
pub const SUBPROTOCOL_V2: &str = "zr.v2";

/// [`SUBPROTOCOL_V2`], plus numbered pushes and resume marks (tags 12 and 13,
/// and message flag bit 2).
pub const SUBPROTOCOL_V3: &str = "zr.v3";

/// What [`parse_mark`] reads from a `Last-Event-ID` header or subscription
/// `after` parameter.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ParsedId {
    /// A resume mark (`<partition>:<lsn>[:<fact>][@<run>]`).
    Mark(Mark),
    /// A terminal gap id (`<partition>:<lsn>!`), answered `204 No Content`.
    Terminal(Position),
}

/// Settings of the plain binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainConfig {
    /// The largest body accepted, in bytes, on every route but `/blobs`.
    pub max_body: usize,
    /// The largest body accepted on `POST /blobs`, in bytes.
    pub max_blob: usize,
    /// The `content-type` of the bodies the application answers with.
    pub content_type: String,
    /// The media type a `POST /c/{name}` must be sent with, if any: a
    /// command sent with another, or with none, is answered 415. A page of
    /// another origin cannot send a request with a type other than
    /// `text/plain`, `application/x-www-form-urlencoded` or
    /// `multipart/form-data` without the browser asking the server first,
    /// so requiring any other type keeps such pages out even where the
    /// origin policy lets them in. Only the media type is compared, without
    /// regard to case: parameters, `; charset=utf-8`, are left out of the
    /// setting and of what a client sends.
    pub command_content_type: Option<MediaType>,
    /// How event ids on `GET /sub` are written: full marks by default, or
    /// whole-record compatible ids during upgrade and rollback windows.
    pub event_ids: EventIds,
}

/// A media type, `type/subtype`, without its parameters and in lowercase:
/// what [`PlainConfig::command_content_type`] requires a command to be sent
/// as.
///
/// ```
/// use zero_rs_web::MediaType;
///
/// let json = MediaType::parse("Application/JSON; charset=utf-8")?;
/// assert_eq!(json.as_str(), "application/json");
/// assert!(MediaType::parse("json").is_err());
/// # Ok::<(), zero_rs_web::PolicyError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaType(String);

impl MediaType {
    /// The media type that `value` names, its parameters left out. A value
    /// is refused unless its type and its subtype are each a token (RFC 9110
    /// section 8.3.1), and also when either is the wildcard `*`, which no
    /// request is sent as.
    pub fn parse(value: &str) -> Result<MediaType, PolicyError> {
        let media = value
            .split(';')
            .next()
            .unwrap_or_default()
            .trim_matches([' ', '\t']);
        let valid = media.split_once('/').is_some_and(|(kind, subtype)| {
            is_token(kind) && is_token(subtype) && kind != "*" && subtype != "*"
        });
        if valid {
            Ok(MediaType(media.to_ascii_lowercase()))
        } else {
            Err(PolicyError::media_type(value))
        }
    }

    /// The media type, in lowercase.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for MediaType {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<MediaType, PolicyError> {
        MediaType::parse(value)
    }
}

impl fmt::Display for MediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether `text` is a token of RFC 9110 section 5.6.2.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

impl Default for PlainConfig {
    /// 1 MiB bodies, 16 MiB blobs, `application/octet-stream`, and commands
    /// sent with any content type.
    fn default() -> PlainConfig {
        PlainConfig {
            max_body: 1024 * 1024,
            max_blob: 16 * 1024 * 1024,
            content_type: "application/octet-stream".to_string(),
            command_content_type: None,
            event_ids: EventIds::Marks,
        }
    }
}

/// The default meaning of HTTP requests: paths for commands, queries,
/// signals, subscriptions, a WebSocket and blobs. The module documentation
/// has the whole table.
#[derive(Clone, Debug)]
pub struct PlainBinding {
    max_body: usize,
    max_blob: usize,
    content_type: Bytes,
    command_content_type: Option<MediaType>,
    event_ids: EventIds,
}

impl PlainBinding {
    /// A plain binding with the given settings.
    pub fn new(config: PlainConfig) -> PlainBinding {
        PlainBinding {
            max_body: config.max_body,
            max_blob: config.max_blob,
            content_type: Bytes::from(config.content_type),
            command_content_type: config.command_content_type,
            event_ids: config.event_ids,
        }
    }

    /// Whether a command was sent with the media type it must be, if there
    /// is one. If not, the 415 to answer it with.
    fn check_command_type(&self, request: &HttpRequest) -> Result<(), HttpResponse> {
        let Some(required) = &self.command_content_type else {
            return Ok(());
        };
        let mut types = request.headers.get_all("content-type");
        let sent = match (types.next(), types.next()) {
            (Some(sent), None) => sent.split(|&b| b == b';').next().unwrap_or_default(),
            _ => b"",
        };
        if sent
            .trim_ascii()
            .eq_ignore_ascii_case(required.as_str().as_bytes())
        {
            Ok(())
        } else {
            let detail = format!("a command is sent as {required}");
            Err(error_response(415, "unsupportedmediatype", &detail))
        }
    }

    /// A response that carries a body from the application.
    fn with_body(&self, status: u16, body: Bytes) -> HttpResponse {
        let mut response = HttpResponse::new(status).body(body);
        response.headers.push(
            Bytes::from_static(b"content-type"),
            self.content_type.clone(),
        );
        response
    }

    /// The response for a reply.
    fn response(&self, reply: Reply, allow_promise_refusal: bool) -> HttpResponse {
        match reply {
            Reply::Accepted { position, body } | Reply::Answer { position, body } => self
                .with_body(200, body)
                .header("zr-position", position_text(position)),
            Reply::Rejected { body } => self.with_body(422, body),
            Reply::Signalled => HttpResponse::new(202),
            Reply::BlobStored { blob } => {
                let id = blob_id(&blob);
                let body = format!(
                    "{{\"blob\":\"{}\",\"len\":{},\"id\":\"{}\"}}",
                    blob.hex(),
                    blob.len,
                    id
                );
                HttpResponse::json(201, body).header("location", format!("/blobs/{id}"))
            }
            Reply::Blob { body, .. } => HttpResponse::new(200)
                .header("content-type", "application/octet-stream")
                .body(body),
            Reply::Durable {
                incarnation,
                position,
            } => {
                let pos_text = format!("{}:{}~{incarnation}", position.partition, position.lsn.0);
                let body = format!("{{\"incarnation\":{incarnation},\"position\":\"{pos_text}\"}}");
                HttpResponse::json(200, body)
                    .header("zr-position", pos_text)
                    .header("zr-promise", "durable")
                    .header("zr-durable-through", position_text(position))
            }
            Reply::Boundaries { boundaries } => {
                let mut body = String::with_capacity(
                    18usize.saturating_add(boundaries.len().saturating_mul(34)),
                );
                body.push_str("{\"boundaries\":[");
                for (idx, (incarnation, boundary)) in boundaries.iter().enumerate() {
                    if idx > 0 {
                        body.push(',');
                    }
                    let _ = write!(
                        body,
                        "{{\"incarnation\":{incarnation},\"boundary\":{}}}",
                        boundary.0
                    );
                }
                body.push_str("]}");
                HttpResponse::json(200, body)
            }
            Reply::Refused(refusal) if allow_promise_refusal => promise_refusal_response(&refusal),
            Reply::Refused(refusal) => non_promise_refusal_response(&refusal),
            Reply::ReplyErased { .. } => {
                error_response(500, "internal", "the stored reply was erased")
            }
            Reply::Subscribed { .. }
            | Reply::Unsubscribed
            | Reply::Push { .. }
            | Reply::Lagged { .. }
            | Reply::Withheld { .. } => {
                error_response(500, "internal", "the reply does not fit the request")
            }
            _ => error_response(500, "internal", "the reply does not fit the request"),
        }
    }
}

impl Default for PlainBinding {
    fn default() -> PlainBinding {
        PlainBinding::new(PlainConfig::default())
    }
}

/// What a path names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Route<'a> {
    /// `/c/{name}`, with the name as it is in the path.
    Command(&'a [u8]),
    /// `/q/{name}`.
    Query(&'a [u8]),
    /// `/s/{name}`.
    Signal(&'a [u8]),
    /// `/sub`.
    Subscribe,
    /// `/ws`.
    Socket,
    /// `/blobs`.
    Blobs,
    /// `/blobs/{id}`, with the id as it is in the path.
    Blob(&'a [u8]),
    /// `/wait-durable`.
    WaitDurable,
    /// `/boundaries`.
    Boundaries,
    /// `/healthz`.
    Health,
}

impl<'a> Route<'a> {
    fn of(path: &'a [u8]) -> Option<Route<'a>> {
        if let Some(name) = path.strip_prefix(b"/c/") {
            return Some(Route::Command(name));
        }
        if let Some(name) = path.strip_prefix(b"/q/") {
            return Some(Route::Query(name));
        }
        if let Some(name) = path.strip_prefix(b"/s/") {
            return Some(Route::Signal(name));
        }
        if let Some(id) = path.strip_prefix(b"/blobs/") {
            return Some(Route::Blob(id));
        }
        match path {
            b"/sub" => Some(Route::Subscribe),
            b"/ws" => Some(Route::Socket),
            b"/blobs" => Some(Route::Blobs),
            b"/wait-durable" => Some(Route::WaitDurable),
            b"/boundaries" => Some(Route::Boundaries),
            b"/healthz" => Some(Route::Health),
            _ => None,
        }
    }
}

impl HttpBinding for PlainBinding {
    /// Whether the path is one of the plain binding's. A path it does not
    /// know is left for the bindings mounted after it.
    fn matches(&self, head: &HttpRequest) -> bool {
        Route::of(&head.path).is_some()
    }

    /// [`PlainConfig::max_blob`] for `POST /blobs`, [`PlainConfig::max_body`]
    /// for a `POST` of a command, a query or a signal, and nothing for any
    /// other request of the binding's: none of them reads a body, so none is
    /// kept for them, and one that comes is answered 413.
    fn body_limit(&self, head: &HttpRequest) -> Option<usize> {
        let post = head.method.as_ref() == b"POST";
        Some(match Route::of(&head.path) {
            Some(Route::Blobs) if post => self.max_blob,
            Some(Route::Command(_) | Route::Query(_) | Route::Signal(_)) if post => self.max_body,
            Some(_) => 0,
            None => self.max_body,
        })
    }

    /// The caller of a `POST` whose body the binding reads, as the head
    /// shows it: the message the request sends, with no payload yet, or for
    /// `POST /blobs` the request to store a blob. A name the request cannot
    /// have is answered once the body is whole; its caller is judged all the
    /// same, by a message with no name.
    fn head_caller(&self, head: &HttpRequest, _conn: &ConnInfo) -> Option<Message> {
        if head.method.as_ref() != b"POST" {
            return None;
        }
        let (kind, name) = match Route::of(&head.path)? {
            Route::Command(name) => (Kind::Command, name),
            Route::Query(name) => (Kind::Query, name),
            Route::Signal(name) => (Kind::Signal, name),
            Route::Blobs => {
                return Some(Message::store_blob(0).with_credential(bearer_token(&head.headers)));
            }
            _ => return None,
        };
        Some(
            message(kind, name, head).unwrap_or_else(|_| {
                Message::new(kind, 0).with_credential(bearer_token(&head.headers))
            }),
        )
    }

    fn start(&self, request: HttpRequest, conn: &ConnInfo) -> Step {
        let Some(route) = Route::of(&request.path) else {
            return Step::Respond(error_response(404, "notfound", "no such resource"));
        };
        if !matches!(route, Route::Health)
            && conn.verified_name.is_some()
            && has_malformed_authorization(&request.headers)
        {
            return Step::Respond(
                error_response(401, "unauthorized", "invalid credential")
                    .header("www-authenticate", "Bearer"),
            );
        }
        let method = request.method_str();
        let reading = matches!(method, "GET" | "HEAD");
        let outcome = match route {
            Route::Command(name) => match method {
                "POST" => self
                    .check_command_type(&request)
                    .and_then(|()| {
                        if request.headers.get("zr-point").is_some() {
                            return Err(bad_request(
                                "zr-point applies only to queries and subscriptions",
                            ));
                        }
                        let promise = parse_promise_header(&request.headers)?;
                        let mut message = message(Kind::Command, name, &request)?;
                        // Explicit Durable when the header is absent, never None.
                        message.promise = Some(promise.unwrap_or(Promise::Durable));
                        Ok(message)
                    })
                    .map(|message| {
                        let idem = request
                            .headers
                            .get("idempotency-key")
                            .map(|value| value.slice_ref(value.trim_ascii()))
                            .filter(|value| !value.is_empty());
                        submit(match idem {
                            Some(value) => message.with_idem_text(IdemDomain::Http, value),
                            None => message,
                        })
                    }),
                _ => Err(not_allowed("POST")),
            },
            Route::Query(name) => match method {
                "GET" | "HEAD" | "POST" => {
                    if request.headers.get("zr-promise").is_some() {
                        Err(bad_request("zr-promise applies only to commands"))
                    } else {
                        parse_point_header(&request.headers).and_then(|point| {
                            message(Kind::Query, name, &request).and_then(|mut message| {
                                message.promise = Some(point.unwrap_or(Promise::Durable));
                                if reading {
                                    message.payload = match request.query_param("p") {
                                        Some(payload) => Bytes::from(payload.into_owned()),
                                        None => Bytes::new(),
                                    };
                                }
                                if let Some(after) = request.query_param("after") {
                                    let Some((position, incarnation)) =
                                        parse_position_with_incarnation(&after)
                                    else {
                                        return Err(bad_request("after must be <partition>:<lsn>"));
                                    };
                                    message.after = Some(zr_gateway::After::Position(position));
                                    message.after_incarnation = incarnation;
                                }
                                Ok(submit(message))
                            })
                        })
                    }
                }
                _ => Err(not_allowed("GET, HEAD, POST")),
            },
            Route::Signal(name) => match method {
                "POST" => reject_promise_headers(&request.headers)
                    .and_then(|()| message(Kind::Signal, name, &request))
                    .map(submit),
                _ => Err(not_allowed("POST")),
            },
            Route::Subscribe => match method {
                "GET" => subscribe(&request).map(|message| Step::Events {
                    messages: vec![message],
                    stream: EventStream::new(PUSH).with_event_ids(self.event_ids),
                }),
                _ => Err(not_allowed("GET")),
            },
            Route::Socket => match method {
                "GET" | "CONNECT" if request.wants_websocket() => {
                    reject_promise_headers(&request.headers).map(|()| {
                        let credential = bearer_token(&request.headers);
                        let reads_marks = has_subprotocol(&request.headers, SUBPROTOCOL_V3);
                        let reads_not_leader =
                            reads_marks || has_subprotocol(&request.headers, SUBPROTOCOL_V2);
                        Step::WebSocket {
                            session: Box::new(PlainSession {
                                credential,
                                reads_not_leader,
                                reads_marks,
                            }),
                        }
                    })
                }
                "GET" | "CONNECT" => Err(upgrade_required(request.version)),
                _ => Err(not_allowed("GET")),
            },
            Route::Blobs => match method {
                "POST" => reject_promise_headers(&request.headers).map(|()| Step::StoreBlob {
                    data: request.body.clone(),
                    credential: bearer_token(&request.headers),
                    state: Box::new(()),
                }),
                _ => Err(not_allowed("POST")),
            },
            Route::Blob(id) if reading => {
                reject_promise_headers(&request.headers).and_then(|()| match parse_blob_id(id) {
                    Some(blob) => Ok(Step::LoadBlob {
                        blob,
                        credential: bearer_token(&request.headers),
                        state: Box::new(()),
                    }),
                    None => Err(bad_request(
                        "a blob id is 64 hex digits, a hyphen and a length",
                    )),
                })
            }
            Route::Blob(_) => Err(not_allowed("GET, HEAD")),
            Route::WaitDurable if reading => reject_promise_headers(&request.headers)
                .and_then(|()| wait_durable(&request))
                .map(submit),
            Route::WaitDurable => Err(not_allowed("GET, HEAD")),
            Route::Boundaries if reading => reject_promise_headers(&request.headers)
                .and_then(|()| boundaries(&request))
                .map(submit),
            Route::Boundaries => Err(not_allowed("GET, HEAD")),
            Route::Health if reading => reject_promise_headers(&request.headers)
                .map(|()| Step::Respond(HttpResponse::text(200, "ok"))),
            Route::Health => Err(not_allowed("GET, HEAD")),
        };
        outcome.unwrap_or_else(Step::Respond)
    }

    fn resume(&self, state: State, reply: Reply) -> Step {
        Step::Respond(self.response(reply, state.is::<AllowPromiseRefusal>()))
    }
}

/// Zero-sized step marker for requests permitted to receive `PositionLost` and
/// `NotCaughtUp` refusals (those carrying a `~<incarnation>` suffix or calling
/// `/wait-durable` or `/boundaries`).
struct AllowPromiseRefusal;

/// The step that submits a message without allocating heap state.
fn submit(message: Message) -> Step {
    let allow_promise_refusal = message.after_incarnation.is_some()
        || matches!(message.kind, Kind::WaitDurable | Kind::Boundaries);
    let state: State = if allow_promise_refusal {
        Box::new(AllowPromiseRefusal)
    } else {
        Box::new(())
    };
    Step::Submit { message, state }
}

/// Rejects `zr-promise` and `zr-point` on routes that accept neither header.
fn reject_promise_headers(headers: &Headers) -> Result<(), HttpResponse> {
    if headers.get("zr-promise").is_some() {
        return Err(bad_request("zr-promise applies only to commands"));
    }
    if headers.get("zr-point").is_some() {
        return Err(bad_request(
            "zr-point applies only to queries and subscriptions",
        ));
    }
    Ok(())
}

/// Parses an optional `zr-promise: replicated | durable` request header.
fn parse_promise_header(headers: &Headers) -> Result<Option<Promise>, HttpResponse> {
    let mut values = headers.get_all("zr-promise");
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(bad_request("zr-promise may appear only once"));
    }
    let trimmed = first.trim_ascii();
    if trimmed.eq_ignore_ascii_case(b"replicated") {
        Ok(Some(Promise::Replicated))
    } else if trimmed.eq_ignore_ascii_case(b"durable") {
        Ok(Some(Promise::Durable))
    } else {
        Err(bad_request("zr-promise must be replicated or durable"))
    }
}

/// Parses an optional `zr-point: memory | durable` request header.
fn parse_point_header(headers: &Headers) -> Result<Option<Promise>, HttpResponse> {
    let mut values = headers.get_all("zr-point");
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(bad_request("zr-point may appear only once"));
    }
    let trimmed = first.trim_ascii();
    if trimmed.eq_ignore_ascii_case(b"memory") {
        Ok(Some(Promise::Replicated))
    } else if trimmed.eq_ignore_ascii_case(b"durable") {
        Ok(Some(Promise::Durable))
    } else {
        Err(bad_request("zr-point must be memory or durable"))
    }
}

/// Builds a `Kind::WaitDurable` message for `GET /wait-durable`.
fn wait_durable(request: &HttpRequest) -> Result<Message, HttpResponse> {
    let Some(raw) = request.query_param("position") else {
        return Err(bad_request(
            "position must be <partition>:<lsn>~<incarnation>",
        ));
    };
    let Some((position, Some(incarnation))) = parse_position_with_incarnation(&raw) else {
        return Err(bad_request(
            "position must be <partition>:<lsn>~<incarnation>",
        ));
    };
    let mut message = Message::new(Kind::WaitDurable, 0).with_after(position);
    message.after_incarnation = Some(incarnation);
    message.key = routing_key(request).unwrap_or_default();
    message.credential = bearer_token(&request.headers);
    Ok(message)
}

/// Builds a `Kind::Boundaries` message for `GET /boundaries`.
fn boundaries(request: &HttpRequest) -> Result<Message, HttpResponse> {
    let partition = match request.query_param("partition") {
        Some(raw) => parse_decimal(&raw)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| bad_request("partition must be a decimal integer"))?,
        None => 0,
    };
    let since = match request.query_param("since") {
        Some(raw) => Some(
            parse_decimal(&raw)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| bad_request("since must be a decimal integer"))?,
        ),
        None => None,
    };
    let mut message = Message::new(Kind::Boundaries, 0).with_after(Position {
        partition,
        lsn: Lsn::ZERO,
    });
    message.after_incarnation = since;
    message.key = routing_key(request).unwrap_or_default();
    message.credential = bearer_token(&request.headers);
    Ok(message)
}

/// The response for a method the route does not have.
fn not_allowed(allow: &'static str) -> HttpResponse {
    error_response(405, "methodnotallowed", "the method is not allowed here").header("allow", allow)
}

/// The response for a request that cannot be understood.
fn bad_request(detail: &str) -> HttpResponse {
    error_response(400, "badmessage", detail)
}

/// The gateway message for a command, query or signal: its name, key,
/// payload and credential.
fn message(kind: Kind, name: &[u8], request: &HttpRequest) -> Result<Message, HttpResponse> {
    let name = percent_decode(name, false);
    if name.is_empty() {
        return Err(error_response(404, "notfound", "no such resource"));
    }
    if std::str::from_utf8(&name).is_err() {
        return Err(bad_request("the name is not UTF-8"));
    }
    let mut message = Message::new(kind, 0);
    message.name = Bytes::from(name.into_owned());
    message.key = routing_key(request).unwrap_or_default();
    message.payload = request.body.clone();
    message.credential = bearer_token(&request.headers);
    Ok(message)
}

/// The subscribe message for `GET /sub`.
fn subscribe(request: &HttpRequest) -> Result<Message, HttpResponse> {
    if !accepts_event_stream(&request.headers) {
        let detail = "this resource is an event stream: accept text/event-stream";
        return Err(error_response(406, "notacceptable", detail));
    }
    if request.headers.get("zr-promise").is_some() {
        return Err(bad_request("zr-promise applies only to commands"));
    }
    let point = parse_point_header(&request.headers)?;
    let Some(key) = routing_key(request) else {
        return Err(bad_request("a subscription needs a key"));
    };
    let mut message = Message::subscribe(0, key).with_credential(bearer_token(&request.headers));
    message.promise = Some(point.unwrap_or(Promise::Durable));
    if let Some((mark, incarnation)) = resume_after(request)? {
        message.after = Some(if mark.fact().is_whole() && mark.run.is_none() {
            After::Position(mark.position())
        } else {
            After::Mark(Box::new(mark))
        });
        message.after_incarnation = incarnation;
    }
    Ok(message)
}

/// The mark and optional incarnation a subscription catches up from, if it asks
/// for one: the id in `last-event-id`, or else the `after` query parameter.
///
/// A client that reconnects sends the id of the last event it got in
/// `last-event-id`, along with the address it first opened, `after` and
/// all. The id is the newer of the two, so it wins. A terminal id
/// `<partition>:<lsn>!` ends the stream with `204 No Content`.
fn resume_after(request: &HttpRequest) -> Result<Option<(Mark, Option<u32>)>, HttpResponse> {
    if let Some(id) = request.headers.get("last-event-id") {
        return match parse_mark_with_incarnation(id.trim_ascii()) {
            Some((ParsedId::Mark(mark), incarnation)) => Ok(Some((mark, incarnation))),
            Some((ParsedId::Terminal(_), _)) => Err(HttpResponse::new(204)),
            None => Err(bad_request(
                "last-event-id must be the id of an event: <partition>:<lsn>[:<fact>][@<run>]",
            )),
        };
    }
    match request.query_param("after") {
        Some(after) => match parse_mark_with_incarnation(&after) {
            Some((ParsedId::Mark(mark), incarnation)) => Ok(Some((mark, incarnation))),
            Some((ParsedId::Terminal(_), _)) => Err(HttpResponse::new(204)),
            None => Err(bad_request("after must be <partition>:<lsn>")),
        },
        None => Ok(None),
    }
}

/// The routing key of a request: the `key` query parameter, or else the
/// `zr-key` header field.
fn routing_key(request: &HttpRequest) -> Option<Bytes> {
    match request.query_param("key") {
        Some(key) => Some(Bytes::from(key.into_owned())),
        None => request.headers.get("zr-key").cloned(),
    }
}

/// Whether the client takes an event stream: it says so, or says nothing
/// about what it accepts.
fn accepts_event_stream(headers: &Headers) -> bool {
    let mut any = false;
    for value in headers.get_all("accept") {
        any = true;
        for range in value.split(|&b| b == b',') {
            let media = range
                .split(|&b| b == b';')
                .next()
                .unwrap_or_default()
                .trim_ascii();
            if [&b"text/event-stream"[..], b"text/*", b"*/*"]
                .iter()
                .any(|accepted| media.eq_ignore_ascii_case(accepted))
            {
                return true;
            }
        }
    }
    !any
}

/// The token of an `authorization: Bearer <token>` header field. Empty if
/// there is no such field or it uses another scheme.
pub fn bearer_token(headers: &Headers) -> Bytes {
    let Some(value) = headers.get("authorization") else {
        return Bytes::new();
    };
    let trimmed = value.trim_ascii();
    let Some(space) = trimmed.iter().position(|&b| b == b' ') else {
        return Bytes::new();
    };
    if !trimmed[..space].eq_ignore_ascii_case(b"bearer") {
        return Bytes::new();
    }
    value.slice_ref(trimmed[space..].trim_ascii_start())
}

/// Whether the request carries one or more `authorization` headers that do not
/// form a single non-empty `Bearer <token>` credential.
fn has_malformed_authorization(headers: &Headers) -> bool {
    let mut all = headers.get_all("authorization");
    let Some(first) = all.next() else {
        return false;
    };
    if all.next().is_some() {
        return true;
    }
    let trimmed = first.trim_ascii();
    let Some(space) = trimmed.iter().position(|&b| b == b' ') else {
        return true;
    };
    !trimmed[..space].eq_ignore_ascii_case(b"bearer")
        || trimmed[space..].trim_ascii_start().is_empty()
}

/// Splits an optional trailing `~<incarnation>` suffix from `text`.
///
/// Returns `None` if `text` carries an empty, non-decimal, overflowing, or
/// repeated `~` suffix, or attaches a suffix to a terminal gap id (`!`).
pub fn strip_incarnation(text: &[u8]) -> Option<(&[u8], Option<u32>)> {
    let Some(tilde) = text.iter().rposition(|&b| b == b'~') else {
        return Some((text, None));
    };
    let left = &text[..tilde];
    if left.contains(&b'~') || left.ends_with(b"!") {
        return None;
    }
    let incarnation = u32::try_from(parse_decimal(&text[tilde + 1..])?).ok()?;
    Some((left, Some(incarnation)))
}

/// Reads a position written as `<partition>:<lsn>[~<incarnation>]`, stripping
/// the incarnation suffix first when present.
pub fn parse_position_with_incarnation(text: &[u8]) -> Option<(Position, Option<u32>)> {
    let (body, incarnation) = strip_incarnation(text)?;
    Some((parse_position(body)?, incarnation))
}

/// Reads an event id written as
/// `<partition>:<lsn>[:<fact>][@<run>][~<incarnation>]`, or a terminal gap id
/// `<partition>:<lsn>!`, stripping any `~<incarnation>` suffix first.
pub fn parse_mark_with_incarnation(text: &[u8]) -> Option<(ParsedId, Option<u32>)> {
    let (body, incarnation) = strip_incarnation(text)?;
    let parsed = parse_mark(body)?;
    if matches!(parsed, ParsedId::Terminal(_)) && incarnation.is_some() {
        return None;
    }
    Some((parsed, incarnation))
}

/// Reads a position written as `<partition>:<lsn>`, both in decimal.
pub fn parse_position(text: &[u8]) -> Option<Position> {
    let colon = text.iter().position(|&b| b == b':')?;
    let partition = parse_decimal(&text[..colon])?;
    let lsn = parse_decimal(&text[colon + 1..])?;
    Some(Position {
        partition: u32::try_from(partition).ok()?,
        lsn: Lsn(lsn),
    })
}

/// Reads an event id written as `<partition>:<lsn>[:<fact>][@<run>]`, or a
/// terminal gap id written as `<partition>:<lsn>!`.
pub fn parse_mark(text: &[u8]) -> Option<ParsedId> {
    if let Some(body) = text.strip_suffix(b"!") {
        return parse_position(body).map(ParsedId::Terminal);
    }
    let (left, run) = match text.iter().position(|&b| b == b'@') {
        Some(at) => (&text[..at], Some(sse::decode_run_text(&text[at + 1..])?)),
        None => (text, None),
    };
    let first = left.iter().position(|&b| b == b':')?;
    let partition = u32::try_from(parse_decimal(&left[..first])?).ok()?;
    let rest = &left[first + 1..];
    let place = match rest.iter().position(|&b| b == b':') {
        Some(second) => {
            let lsn = Lsn(parse_decimal(&rest[..second])?);
            let fact = u32::try_from(parse_decimal(&rest[second + 1..])?).ok()?;
            if fact > Fact::MAX_INDEX {
                return None;
            }
            Place::index(Position { partition, lsn }, fact)
        }
        None => {
            let lsn = Lsn(parse_decimal(rest)?);
            Place::whole(Position { partition, lsn })
        }
    };
    Some(ParsedId::Mark(Mark::new(place, run)))
}

/// The id of a blob as the plain binding writes it: 64 hex digits, a hyphen
/// and the length in decimal.
pub fn blob_id(blob: &BlobRef) -> String {
    format!("{}-{}", blob.hex(), blob.len)
}

/// Reads a blob id written by [`blob_id`].
pub fn parse_blob_id(id: &[u8]) -> Option<BlobRef> {
    if id.len() < 66 || id[64] != b'-' {
        return None;
    }
    let hex = std::str::from_utf8(&id[..64]).ok()?;
    let len = parse_decimal(&id[65..])?;
    BlobRef::from_hex(hex, len)
}

/// Reads a decimal number of one to twenty digits that fits in 64 bits.
fn parse_decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || digits.len() > 20 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    digits.iter().try_fold(0u64, |n, &b| {
        n.checked_mul(10)?.checked_add((b - b'0') as u64)
    })
}

/// The WebSocket session of the plain binding.
struct PlainSession {
    /// The bearer token of the request that opened the WebSocket: the
    /// credential of every message that carries none of its own.
    credential: Bytes,
    /// The client offered [`SUBPROTOCOL_V2`] or [`SUBPROTOCOL_V3`]: it reads
    /// every refusal code.
    reads_not_leader: bool,
    /// The client offered [`SUBPROTOCOL_V3`]: it reads tags 12 and 13 and may
    /// send message flag bit 2 (`HAS_MARK`).
    reads_marks: bool,
}

impl WsSession for PlainSession {
    fn subprotocol(&self) -> Option<&str> {
        Some(if self.reads_marks {
            SUBPROTOCOL_V3
        } else if self.reads_not_leader {
            SUBPROTOCOL_V2
        } else {
            SUBPROTOCOL
        })
    }

    fn on_message(&mut self, data: Bytes, binary: bool, out: &mut Vec<WsAction>) {
        if !binary {
            out.push(WsAction::Close {
                code: close::UNSUPPORTED_DATA,
                reason: "messages must be binary".to_string(),
            });
            return;
        }
        match codec::decode_message(&data) {
            Ok(mut message) => {
                if !self.reads_marks && message.after.as_ref().is_some_and(After::is_mark) {
                    let refusal = Refusal::new(
                        RefusalCode::Unsupported,
                        "resume marks require WebSocket subprotocol zr.v3",
                    );
                    self.on_outbound(Outbound::new(message.request, Reply::Refused(refusal)), out);
                    return;
                }
                if message.credential.is_empty() {
                    message.credential = self.credential.clone();
                }
                out.push(WsAction::Submit(message));
            }
            Err(error) => out.push(WsAction::Close {
                code: close::INVALID_PAYLOAD,
                reason: format!("not a gateway message: {error}"),
            }),
        }
    }

    fn on_outbound(&mut self, outbound: Outbound, out: &mut Vec<WsAction>) {
        if outbound.promised.is_none()
            && let Reply::Push {
                ref topic,
                place,
                ref body,
            } = outbound.reply
        {
            let effective_place = if !self.reads_marks && place.fact().as_index().is_some() {
                zr_core::Place::whole(place.position())
            } else {
                place
            };
            let req = outbound.request;
            let reads_marks = self.reads_marks;
            if crate::shared_frame::try_emit_shared_push(
                req,
                reads_marks,
                effective_place,
                topic,
                body,
                |scratch| {
                    let pushed = Outbound::new(
                        req,
                        Reply::Push {
                            topic: topic.clone(),
                            place: effective_place,
                            body: body.clone(),
                        },
                    );
                    codec::encode_outbound_hint_only(&pushed, scratch);
                },
            ) {
                return;
            }
        }
        // WebSocket subprotocols zr.v1..zr.v3 do not negotiate CAP_REPLY_ERASED,
        // so downgrade ReplyErased to Internal (code 12) matching wire clients
        // without the capability.
        let outbound = match outbound.reply {
            Reply::ReplyErased { .. } => Outbound::new(
                outbound.request,
                Reply::Refused(Refusal::new(
                    RefusalCode::Internal,
                    "the stored reply was erased",
                )),
            ),
            _ => outbound,
        };
        let older = if self.reads_not_leader {
            codec::without_moved(&outbound)
        } else {
            codec::for_older_client(&outbound)
        };
        let current = older.as_ref().unwrap_or(&outbound);
        let stripped = match self.reads_marks {
            true => None,
            false => codec::without_marks(current),
        };
        let mut data = Vec::new();
        codec::encode_outbound_hint_only(stripped.as_ref().unwrap_or(current), &mut data);
        out.push(WsAction::Send {
            data: data.into(),
            binary: true,
        });
    }
}

#[cfg(test)]
mod tests {
    use zr_core::{IdemKey, Refusal, RefusalCode};
    use zr_gateway::IdemInput;
    use zr_http::Version;

    use super::*;

    fn request(method: &str, target: &str) -> HttpRequest {
        HttpRequest::new(Version::H1, method, target)
    }

    fn with(mut request: HttpRequest, fields: &[(&'static str, &'static str)]) -> HttpRequest {
        for (name, value) in fields {
            request.headers.push(*name, *value);
        }
        request
    }

    fn start(request: HttpRequest) -> Step {
        PlainBinding::default().start(request, &ConnInfo::memory(1))
    }

    fn submitted(request: HttpRequest) -> Message {
        match start(request) {
            Step::Submit { message, .. } => message,
            other => panic!("expected a message, got {}", describe(&other)),
        }
    }

    fn responded(request: HttpRequest) -> HttpResponse {
        match start(request) {
            Step::Respond(response) => response,
            other => panic!("expected a response, got {}", describe(&other)),
        }
    }

    fn describe(step: &Step) -> String {
        match step {
            Step::Respond(response) => format!("a {} response", response.status),
            Step::Submit { message, .. } => format!("{:?}", message.kind),
            Step::Judge { .. } => "a message to judge".to_string(),
            Step::StoreBlob { .. } => "a blob to store".to_string(),
            Step::LoadBlob { .. } => "a blob to load".to_string(),
            Step::Events { .. } => "an event stream".to_string(),
            Step::WebSocket { .. } => "a WebSocket".to_string(),
        }
    }

    fn body_text(response: &HttpResponse) -> &str {
        std::str::from_utf8(&response.body).unwrap()
    }

    #[test]
    fn paths_and_what_they_name() {
        assert_eq!(Route::of(b"/c/open"), Some(Route::Command(b"open")));
        assert_eq!(Route::of(b"/c/a/b"), Some(Route::Command(b"a/b")));
        assert_eq!(Route::of(b"/c/"), Some(Route::Command(b"")));
        assert_eq!(Route::of(b"/q/balance"), Some(Route::Query(b"balance")));
        assert_eq!(Route::of(b"/s/typing"), Some(Route::Signal(b"typing")));
        assert_eq!(Route::of(b"/sub"), Some(Route::Subscribe));
        assert_eq!(Route::of(b"/ws"), Some(Route::Socket));
        assert_eq!(Route::of(b"/blobs"), Some(Route::Blobs));
        assert_eq!(Route::of(b"/blobs/abc"), Some(Route::Blob(b"abc")));
        assert_eq!(Route::of(b"/healthz"), Some(Route::Health));
        for path in [
            "",
            "/",
            "/c",
            "/q",
            "/s",
            "/sub/",
            "/ws/",
            "/healthz/",
            "/x",
            "c/open",
            "/C/open",
        ] {
            assert_eq!(Route::of(path.as_bytes()), None, "{path}");
            assert!(!PlainBinding::default().matches(&request("GET", path)));
            assert_eq!(responded(request("GET", path)).status, 404);
        }
        assert!(PlainBinding::default().matches(&request("DELETE", "/c/open")));
    }

    #[test]
    fn a_command() {
        let mut post = with(
            request("POST", "/c/open?key=acct-1"),
            &[
                ("authorization", "Bearer s3cret"),
                ("idempotency-key", "retry-1"),
                ("zr-key", "ignored"),
            ],
        );
        post.body = Bytes::from_static(b"{\"owner\":\"ann\"}");
        let message = submitted(post);
        assert_eq!(message.kind, Kind::Command);
        assert_eq!(message.name_str(), "open");
        assert_eq!(&message.key[..], b"acct-1");
        assert_eq!(&message.payload[..], b"{\"owner\":\"ann\"}");
        assert_eq!(&message.credential[..], b"s3cret");
        // A value that is not 32 hex digits is handed to the gateway, which
        // derives the key.
        assert_eq!(message.idem, None);
        assert_eq!(
            message.idem_input,
            Some(IdemInput {
                domain: IdemDomain::Http,
                input: Bytes::from_static(b"retry-1"),
            })
        );
        assert_eq!(message.after, None);
        assert!(!message.early);
    }

    #[test]
    fn where_the_routing_key_comes_from() {
        let key = |request: HttpRequest| submitted(request).key;
        assert_eq!(&key(request("POST", "/c/x"))[..], b"");
        assert_eq!(
            &key(with(request("POST", "/c/x"), &[("zr-key", "from header")]))[..],
            b"from header"
        );
        assert_eq!(
            &key(with(
                request("POST", "/c/x?key=a%20b+c"),
                &[("zr-key", "h")]
            ))[..],
            b"a b c"
        );
        assert_eq!(
            &key(with(request("POST", "/c/x?key="), &[("zr-key", "h")]))[..],
            b""
        );
        assert_eq!(
            &key(request("POST", "/c/x?other=1&key=%00%ff"))[..],
            [0x00, 0xff]
        );
    }

    #[test]
    fn names_are_decoded_and_must_be_text() {
        assert_eq!(
            submitted(request("POST", "/c/orders/create")).name_str(),
            "orders/create"
        );
        assert_eq!(
            submitted(request("POST", "/c/a%20b%2Fc")).name_str(),
            "a b/c"
        );
        assert_eq!(submitted(request("POST", "/c/a+b")).name_str(), "a+b");
        assert_eq!(responded(request("POST", "/c/")).status, 404);
        assert_eq!(responded(request("POST", "/c/%ff")).status, 400);
        assert_eq!(responded(request("GET", "/q/")).status, 404);
        assert_eq!(responded(request("POST", "/s/%c3")).status, 400);
    }

    #[test]
    fn idempotency_keys() {
        let sent = |value: &'static str| {
            let message = submitted(with(request("POST", "/c/x"), &[("idempotency-key", value)]));
            (message.idem, message.idem_input)
        };
        // Exactly 32 hex digits, in either case, are the key itself.
        assert_eq!(
            sent("000000000000000000000000000000ff"),
            (Some(IdemKey(0xff)), None)
        );
        assert_eq!(
            sent("0123456789abcdefFEDCBA9876543210"),
            (Some(IdemKey(0x0123456789abcdef_fedcba9876543210)), None)
        );
        assert_eq!(
            sent("ffffffffffffffffffffffffffffffff"),
            (Some(IdemKey(u128::MAX)), None)
        );
        // Anything else is handed to the gateway, which derives the key:
        // 31 or 33 hex digits, 32 characters that are not all hex, a UUID.
        let derived = |input: &'static str| {
            let input = IdemInput {
                domain: IdemDomain::Http,
                input: Bytes::from_static(input.as_bytes()),
            };
            (None::<IdemKey>, Some(input))
        };
        for value in [
            "order-42",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "gggggggggggggggggggggggggggggggg",
            "01234567-89ab-cdef-0123-456789abcdef",
        ] {
            assert_eq!(sent(value), derived(value), "{value}");
        }
        assert_eq!(sent("  padded  "), derived("padded"));
        assert_eq!(sent(""), (None, None));
        assert_eq!(sent("   "), (None, None));
        let bare = submitted(request("POST", "/c/x"));
        assert_eq!((bare.idem, bare.idem_input), (None, None));
        // Only a command has one.
        let signal = submitted(with(request("POST", "/s/x"), &[("idempotency-key", "k")]));
        assert_eq!((signal.idem, signal.idem_input), (None, None));
    }

    #[test]
    fn bearer_tokens() {
        let token = |value: &'static str| {
            let mut headers = Headers::new();
            headers.push("authorization", value);
            bearer_token(&headers)
        };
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
    fn a_query_by_get() {
        let get = with(
            request(
                "GET",
                "/q/balance?key=acct-1&p=%7B%22a%22%3A1%7D&after=3:42",
            ),
            &[("authorization", "Bearer t")],
        );
        let message = submitted(get);
        assert_eq!(message.kind, Kind::Query);
        assert_eq!(message.name_str(), "balance");
        assert_eq!(&message.key[..], b"acct-1");
        assert_eq!(&message.payload[..], b"{\"a\":1}");
        assert_eq!(
            message.after_position(),
            Some(Position {
                partition: 3,
                lsn: Lsn(42)
            })
        );
        assert_eq!(&message.credential[..], b"t");
        assert_eq!(message.idem, None);

        let bare = submitted(request("GET", "/q/balance"));
        assert!(bare.payload.is_empty() && bare.key.is_empty() && bare.after.is_none());
        assert_eq!(
            submitted(request("HEAD", "/q/balance?p=x")).kind,
            Kind::Query
        );
        // The body of a GET is not the payload.
        let mut odd = request("GET", "/q/balance?p=from+query");
        odd.body = Bytes::from_static(b"from body");
        assert_eq!(&submitted(odd).payload[..], b"from query");
    }

    #[test]
    fn a_query_by_post() {
        let mut post = request("POST", "/q/search?p=ignored&after=0:7");
        post.body = Bytes::from_static(b"the body");
        let message = submitted(post);
        assert_eq!(message.kind, Kind::Query);
        assert_eq!(&message.payload[..], b"the body");
        assert_eq!(
            message.after_position(),
            Some(Position {
                partition: 0,
                lsn: Lsn(7)
            })
        );
    }

    #[test]
    fn a_malformed_after_is_a_bad_request() {
        for after in [
            "",
            "1",
            ":",
            "1:",
            ":2",
            "a:b",
            "1:2:3",
            "-1:2",
            "1:-2",
            "+1:2",
            "1: 2",
            "4294967296:1",
            "1:18446744073709551616",
            "1:999999999999999999999",
            "0x1:2",
        ] {
            let response = responded(request("GET", &format!("/q/x?after={after}")));
            assert_eq!(response.status, 400, "{after:?}");
            assert_eq!(
                body_text(&response),
                "{\"error\":\"badmessage\",\"detail\":\"after must be <partition>:<lsn>\"}"
            );
        }
        let edge = submitted(request("GET", "/q/x?after=4294967295:18446744073709551615"));
        assert_eq!(
            edge.after_position(),
            Some(Position {
                partition: u32::MAX,
                lsn: Lsn(u64::MAX)
            })
        );
        assert_eq!(
            parse_position(b"007:0042"),
            Some(Position {
                partition: 7,
                lsn: Lsn(42)
            })
        );
    }

    #[test]
    fn a_signal() {
        let mut post = request("POST", "/s/typing?key=room-9");
        post.body = Bytes::from_static(b"ann");
        let message = submitted(post);
        assert_eq!(message.kind, Kind::Signal);
        assert_eq!(message.name_str(), "typing");
        assert_eq!(&message.key[..], b"room-9");
        assert_eq!(&message.payload[..], b"ann");
    }

    #[test]
    fn a_subscription() {
        let get = with(
            request("GET", "/sub?key=room-9"),
            &[
                ("accept", "text/event-stream"),
                ("authorization", "Bearer t"),
            ],
        );
        let Step::Events { messages, stream } = start(get) else {
            panic!("expected an event stream");
        };
        assert_eq!(
            messages,
            vec![Message::subscribe(0, "room-9").with_credential("t")]
        );
        // Each push is sent as it is, as an event called `push`, for as
        // long as the client stays.
        assert_eq!(stream.name, "push");
        assert!(stream.ping.is_none() && stream.filter.is_none() && !stream.once);

        let by_header = with(request("GET", "/sub"), &[("zr-key", "k")]);
        assert!(matches!(start(by_header), Step::Events { messages, .. }
                if messages.len() == 1 && &messages[0].key[..] == b"k"));
        assert_eq!(responded(request("GET", "/sub")).status, 400);
        let wrong = with(
            request("GET", "/sub?key=k"),
            &[("accept", "application/json")],
        );
        let response = responded(wrong);
        assert_eq!(response.status, 406);
        assert!(body_text(&response).starts_with("{\"error\":\"notacceptable\""));
    }

    #[test]
    fn a_subscription_resumes_after_the_last_event_id_or_else_after_the_parameter() {
        let events = |request: HttpRequest| match start(request) {
            Step::Events { messages, .. } => match <[Message; 1]>::try_from(messages) {
                Ok([message]) => message,
                Err(messages) => panic!("expected one subscription, got {}", messages.len()),
            },
            other => panic!("expected an event stream, got {}", describe(&other)),
        };
        let at = |partition, lsn| Position {
            partition,
            lsn: Lsn(lsn),
        };

        let message = events(request("GET", "/sub?key=room-9&after=3:42"));
        assert_eq!(
            message,
            Message::subscribe(0, "room-9").with_after(at(3, 42))
        );

        // A browser that reconnects sends the address it opened, and the id of
        // the last event it got, which is newer.
        let reconnect = with(
            request("GET", "/sub?key=room-9&after=3:42"),
            &[("last-event-id", "3:57")],
        );
        assert_eq!(events(reconnect).after_position(), Some(at(3, 57)));
        let reconnect = with(
            request("GET", "/sub?key=room-9"),
            &[("last-event-id", " 0:7 ")],
        );
        assert_eq!(events(reconnect).after_position(), Some(at(0, 7)));
        assert_eq!(events(request("GET", "/sub?key=room-9")).after, None);

        for id in ["", "7", "x:1", "1:2:3:4", "1:-2", "1:2@", "1:2:3!"] {
            let response = responded(with(
                request("GET", "/sub?key=room-9&after=3:42"),
                &[("last-event-id", id)],
            ));
            assert_eq!(response.status, 400, "{id:?}");
            assert_eq!(
                body_text(&response),
                "{\"error\":\"badmessage\",\"detail\":\"last-event-id must be the id of an event: <partition>:<lsn>[:<fact>][@<run>]\"}"
            );
        }
        for after in ["", "7", "x:1"] {
            let response = responded(request("GET", &format!("/sub?key=room-9&after={after}")));
            assert_eq!(response.status, 400, "{after:?}");
            assert_eq!(
                body_text(&response),
                "{\"error\":\"badmessage\",\"detail\":\"after must be <partition>:<lsn>\"}"
            );
        }
    }

    #[test]
    fn what_counts_as_accepting_an_event_stream() {
        let accepts = |values: &[&'static str]| {
            let mut headers = Headers::new();
            for value in values {
                headers.push("accept", *value);
            }
            accepts_event_stream(&headers)
        };
        assert!(accepts(&[]));
        assert!(accepts(&["text/event-stream"]));
        assert!(accepts(&["Text/Event-Stream; q=0.9"]));
        assert!(accepts(&["application/json, text/event-stream"]));
        assert!(accepts(&["application/json", "text/*"]));
        assert!(accepts(&["*/*"]));
        assert!(!accepts(&["application/json"]));
        assert!(!accepts(&["text/html, application/xml;q=0.9"]));
        assert!(!accepts(&[""]));
        assert!(!accepts(&["text/event-streams"]));
    }

    #[test]
    fn a_websocket() {
        let mut get = with(request("GET", "/ws"), &[("authorization", "Bearer t")]);
        get.protocol = Bytes::from_static(b"websocket");
        let Step::WebSocket { session } = start(get) else {
            panic!("expected a WebSocket");
        };
        assert_eq!(session.subprotocol(), Some("zr.v1"));

        let mut connect = HttpRequest::new(Version::H3, "CONNECT", "/ws");
        connect.protocol = Bytes::from_static(b"websocket");
        assert!(matches!(start(connect), Step::WebSocket { .. }));

        let response = responded(request("GET", "/ws"));
        assert_eq!(response, upgrade_required(Version::H1));
        assert_eq!(response.status, 426);
        let response = responded(HttpRequest::new(Version::H2, "GET", "/ws"));
        assert_eq!(response.status, 405);
        assert_eq!(response.headers.get_str("allow"), Some("CONNECT"));
    }

    #[test]
    fn the_session_turns_binary_messages_into_gateway_messages() {
        let mut session = PlainSession {
            credential: Bytes::from_static(b"upgrade-token"),
            reads_not_leader: false,
            reads_marks: false,
        };
        let mut out = Vec::new();

        let command = Message::command(7, "open", "acct-1", "payload").with_idem(IdemKey(9));
        let mut wire = Vec::new();
        codec::encode_message(&command, &mut wire);
        session.on_message(Bytes::from(wire), true, &mut out);
        assert_eq!(
            out,
            vec![WsAction::Submit(
                command.clone().with_credential("upgrade-token")
            )]
        );

        // A message with a credential of its own keeps it.
        out.clear();
        let own = command.with_credential("own-token");
        let mut wire = Vec::new();
        codec::encode_message(&own, &mut wire);
        session.on_message(Bytes::from(wire), true, &mut out);
        assert_eq!(out, vec![WsAction::Submit(own)]);
    }

    #[test]
    fn the_session_closes_on_text_and_on_what_it_cannot_decode() {
        let mut session = PlainSession {
            credential: Bytes::new(),
            reads_not_leader: false,
            reads_marks: false,
        };
        let mut out = Vec::new();
        session.on_message(Bytes::from_static(b"hello"), false, &mut out);
        assert!(matches!(&out[..], [WsAction::Close { code: 1003, .. }]));

        for garbage in [
            &b""[..],
            b"\x00",
            b"\xff\xff\xff\xff",
            b"\x01",
            b"\x01\x00\x07\xff\xff\xff\xff\xff\xff",
        ] {
            out.clear();
            session.on_message(Bytes::copy_from_slice(garbage), true, &mut out);
            assert!(
                matches!(&out[..], [WsAction::Close { code: 1007, .. }]),
                "{garbage:?}"
            );
        }
    }

    #[test]
    fn the_session_sends_replies_as_binary_messages() {
        let mut session = PlainSession {
            credential: Bytes::new(),
            reads_not_leader: false,
            reads_marks: false,
        };
        let outbound = Outbound {
            request: 7,
            reply: Reply::Accepted {
                position: Position {
                    partition: 1,
                    lsn: Lsn(5),
                },
                body: Bytes::from_static(b"done"),
            },
            promised: None,
        };
        let mut out = Vec::new();
        session.on_outbound(outbound.clone(), &mut out);
        let [WsAction::Send { data, binary: true }] = &out[..] else {
            panic!("expected one binary message");
        };
        assert_eq!(codec::decode_outbound(data).unwrap(), outbound);
    }

    #[test]
    fn blobs() {
        let mut post = request("POST", "/blobs");
        post.body = Bytes::from_static(b"content");
        assert!(matches!(start(post), Step::StoreBlob { data, .. } if &data[..] == b"content"));

        let blob = BlobRef {
            hash: [0xab; 32],
            len: 1234,
        };
        let id = blob_id(&blob);
        assert_eq!(id, format!("{}-1234", "ab".repeat(32)));
        for method in ["GET", "HEAD"] {
            let step = start(request(method, &format!("/blobs/{id}")));
            assert!(matches!(step, Step::LoadBlob { blob: got, .. } if got == blob));
        }
        assert_eq!(responded(request("GET", "/blobs/nonsense")).status, 400);
    }

    #[test]
    fn blob_ids() {
        let hex = "0123456789abcdef".repeat(4);
        let blob = parse_blob_id(format!("{hex}-0").as_bytes()).unwrap();
        assert_eq!((blob.hex(), blob.len), (hex.clone(), 0));
        let blob = parse_blob_id(format!("{hex}-18446744073709551615").as_bytes()).unwrap();
        assert_eq!(blob.len, u64::MAX);
        assert_eq!(parse_blob_id(blob_id(&blob).as_bytes()), Some(blob));
        for id in [
            String::new(),
            hex.clone(),
            format!("{hex}-"),
            format!("{hex}-x"),
            format!("{hex}--1"),
            format!("{hex}-+1"),
            format!("{hex}-1 "),
            format!("{hex}-18446744073709551616"),
            format!("{hex}-123456789012345678901"),
            format!("{hex}:12"),
            format!("{}-12", &hex[1..]),
            format!("{hex}0-12"),
            format!("{}g-12", &hex[1..]),
            format!("{}\u{e9}-12", &hex[2..]),
        ] {
            assert_eq!(parse_blob_id(id.as_bytes()), None, "{id:?}");
        }
    }

    #[test]
    fn every_cut_and_every_damaged_byte_of_an_id_or_a_position_is_safe() {
        let id = format!("{}-123456", "9f".repeat(32));
        let position = "4294967295:18446744073709551615";
        for text in [id.as_str(), position] {
            let bytes = text.as_bytes();
            for cut in 0..=bytes.len() {
                let _ = parse_blob_id(&bytes[..cut]);
                let _ = parse_blob_id(&bytes[cut..]);
                let _ = parse_position(&bytes[..cut]);
                let _ = parse_position(&bytes[cut..]);
            }
            for at in 0..bytes.len() {
                for byte in [0x00, b'-', b':', b'0', b'g', b' ', 0x80, 0xff] {
                    let mut damaged = bytes.to_vec();
                    damaged[at] = byte;
                    let _ = parse_blob_id(&damaged);
                    let _ = parse_position(&damaged);
                }
            }
        }
        // What parses is what was written.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..2000 {
            let len = (state >> 58) as usize + 60;
            let noise: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    b"0123456789abcdef-:x"[(state % 19) as usize]
                })
                .collect();
            if let Some(blob) = parse_blob_id(&noise) {
                assert_eq!(parse_blob_id(blob_id(&blob).as_bytes()), Some(blob));
            }
            if let Some(position) = parse_position(&noise) {
                assert_eq!(
                    parse_position(position_text(position).as_bytes()),
                    Some(position)
                );
            }
        }
    }

    #[test]
    fn health() {
        for method in ["GET", "HEAD"] {
            let response = responded(request(method, "/healthz"));
            assert_eq!(response.status, 200);
            assert_eq!(&response.body[..], b"ok");
        }
    }

    #[test]
    fn a_wrong_method_is_told_which_are_right() {
        for (method, target, allow) in [
            ("GET", "/c/x", "POST"),
            ("PUT", "/c/x", "POST"),
            ("DELETE", "/q/x", "GET, HEAD, POST"),
            ("GET", "/s/x", "POST"),
            ("POST", "/sub?key=k", "GET"),
            ("HEAD", "/sub?key=k", "GET"),
            ("POST", "/ws", "GET"),
            ("HEAD", "/ws", "GET"),
            ("GET", "/blobs", "POST"),
            ("POST", "/blobs/abc", "GET, HEAD"),
            ("POST", "/healthz", "GET, HEAD"),
            ("", "/healthz", "GET, HEAD"),
        ] {
            let response = responded(request(method, target));
            assert_eq!(response.status, 405, "{method} {target}");
            assert_eq!(
                response.headers.get_str("allow"),
                Some(allow),
                "{method} {target}"
            );
            assert_eq!(
                body_text(&response),
                "{\"error\":\"methodnotallowed\",\"detail\":\"the method is not allowed here\"}"
            );
        }
    }

    #[test]
    fn the_caller_of_a_post_that_reads_a_body_is_judged_by_its_head() {
        let binding = PlainBinding::default();
        let conn = ConnInfo::memory(1);
        let bearer = [("authorization", "Bearer alice")];
        let blob = binding
            .head_caller(&with(request("POST", "/blobs"), &bearer), &conn)
            .unwrap();
        assert_eq!(blob.kind, Kind::Command);
        assert_eq!(&blob.name[..], zr_gateway::BLOB_STORE.as_bytes());
        assert_eq!(&blob.credential[..], b"alice");
        let command = binding
            .head_caller(&with(request("POST", "/c/pay?key=k1"), &bearer), &conn)
            .unwrap();
        assert_eq!(command.kind, Kind::Command);
        assert_eq!(
            (&command.name[..], &command.key[..]),
            (&b"pay"[..], &b"k1"[..])
        );
        assert_eq!(&command.credential[..], b"alice");
        assert!(command.payload.is_empty());
        for (path, kind) in [("/q/x", Kind::Query), ("/s/x", Kind::Signal)] {
            let message = binding.head_caller(&request("POST", path), &conn).unwrap();
            assert_eq!(message.kind, kind, "{path}");
            assert!(message.credential.is_empty(), "{path}");
        }
        // A name the request cannot have still leaves a caller to judge.
        let nameless = binding
            .head_caller(&with(request("POST", "/c/"), &bearer), &conn)
            .unwrap();
        assert!(nameless.name.is_empty());
        assert_eq!(&nameless.credential[..], b"alice");
        // A request that reads no body has nothing to judge before it.
        for (method, path) in [("GET", "/q/x"), ("GET", "/healthz"), ("POST", "/blobs/abc")] {
            assert!(
                binding.head_caller(&request(method, path), &conn).is_none(),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn body_limits() {
        let binding = PlainBinding::default();
        assert_eq!(
            binding.body_limit(&request("POST", "/blobs")),
            Some(16 << 20)
        );
        assert_eq!(binding.body_limit(&request("POST", "/c/x")), Some(1 << 20));
        assert_eq!(binding.body_limit(&request("POST", "/q/x")), Some(1 << 20));
        assert_eq!(binding.body_limit(&request("POST", "/s/x")), Some(1 << 20));
        // A request that reads no body is kept none.
        for (method, path) in [
            ("POST", "/blobs/abc"),
            ("GET", "/q/x"),
            ("GET", "/c/x"),
            ("PUT", "/blobs"),
            ("GET", "/healthz"),
            ("POST", "/healthz"),
            ("GET", "/sub"),
        ] {
            assert_eq!(
                binding.body_limit(&request(method, path)),
                Some(0),
                "{method} {path}"
            );
        }
        assert_eq!(
            binding.body_limit(&request("POST", "/elsewhere")),
            Some(1 << 20)
        );
        let config = PlainConfig {
            max_body: 10,
            max_blob: 20,
            ..PlainConfig::default()
        };
        let binding = PlainBinding::new(config);
        assert_eq!(binding.body_limit(&request("POST", "/blobs")), Some(20));
        assert_eq!(binding.body_limit(&request("POST", "/q/x")), Some(10));
    }

    #[test]
    fn replies_become_responses() {
        let binding = PlainBinding::default();
        let respond = |reply: Reply| match binding.resume(Box::new(()), reply) {
            Step::Respond(response) => response,
            other => panic!("expected a response, got {}", describe(&other)),
        };
        let at = Position {
            partition: 2,
            lsn: Lsn(77),
        };
        let body = Bytes::from_static(b"\x00binary\xff");

        let response = respond(Reply::Accepted {
            position: at,
            body: body.clone(),
        });
        assert_eq!(response.status, 200);
        assert_eq!(response.headers.get_str("zr-position"), Some("2:77"));
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(response.body, body);

        let response = respond(Reply::Answer {
            position: at,
            body: body.clone(),
        });
        assert_eq!(response.status, 200);
        assert_eq!(response.headers.get_str("zr-position"), Some("2:77"));
        assert_eq!(response.body, body);

        let response = respond(Reply::Rejected { body: body.clone() });
        assert_eq!(response.status, 422);
        assert_eq!(response.headers.get("zr-position"), None);
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(response.body, body);

        let response = respond(Reply::Signalled);
        assert_eq!(
            (response.status, response.body.len(), response.headers.len()),
            (202, 0, 0)
        );

        let blob = BlobRef {
            hash: [0x5a; 32],
            len: 9,
        };
        let hex = "5a".repeat(32);
        let response = respond(Reply::BlobStored { blob });
        assert_eq!(response.status, 201);
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/json")
        );
        assert_eq!(
            response.headers.get_str("location"),
            Some(format!("/blobs/{hex}-9").as_str())
        );
        assert_eq!(
            body_text(&response),
            format!("{{\"blob\":\"{hex}\",\"len\":9,\"id\":\"{hex}-9\"}}")
        );

        let response = respond(Reply::Blob {
            blob,
            body: body.clone(),
        });
        assert_eq!(response.status, 200);
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(response.body, body);

        let response = respond(Reply::Refused(Refusal::new(
            RefusalCode::Forbidden,
            "not yours",
        )));
        assert_eq!(response.status, 403);
        assert_eq!(
            body_text(&response),
            "{\"error\":\"forbidden\",\"detail\":\"not yours\"}"
        );

        for reply in [
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at),
            },
            Reply::Unsubscribed,
            Reply::Push {
                topic: Bytes::new(),
                place: zr_core::Place::whole(at),
                body: Bytes::new(),
            },
            Reply::Lagged {
                topic: Bytes::new(),
                position: at,
            },
        ] {
            assert_eq!(respond(reply).status, 500);
        }
    }

    #[test]
    fn the_content_type_is_the_configured_one() {
        let config = PlainConfig {
            content_type: "application/json".to_string(),
            ..PlainConfig::default()
        };
        let binding = PlainBinding::new(config);
        let reply = Reply::Rejected {
            body: Bytes::from_static(b"{}"),
        };
        let Step::Respond(response) = binding.resume(Box::new(()), reply) else {
            panic!("expected a response");
        };
        assert_eq!(
            response.headers.get_str("content-type"),
            Some("application/json")
        );
    }

    #[test]
    fn websocket_uses_hint_only_not_leader_and_downgrades_moved() {
        let routed = Outbound::new(
            1,
            Reply::Refused(
                Refusal::not_leader(Some(2), "elsewhere")
                    .with_partition(5)
                    .with_leader_address("node2.example:7072"),
            ),
        );
        let moved = Outbound::new(2, Reply::Refused(Refusal::moved(Some(9), "key moved")));

        // zr.v1 (!reads_not_leader): both NotLeader and Moved become Stopped (code 2).
        let mut v1 = PlainSession {
            credential: Bytes::new(),
            reads_not_leader: false,
            reads_marks: false,
        };
        let mut actions = Vec::new();
        v1.on_outbound(routed.clone(), &mut actions);
        v1.on_outbound(moved.clone(), &mut actions);
        assert_eq!(actions.len(), 2);
        let WsAction::Send {
            data: d1,
            binary: true,
        } = &actions[0]
        else {
            panic!("expected binary send");
        };
        let WsAction::Send {
            data: d2,
            binary: true,
        } = &actions[1]
        else {
            panic!("expected binary send");
        };
        let Reply::Refused(r1) = codec::decode_outbound(d1).unwrap().reply else {
            panic!("expected refusal");
        };
        let Reply::Refused(r2) = codec::decode_outbound(d2).unwrap().reply else {
            panic!("expected refusal");
        };
        assert_eq!(r1.code, RefusalCode::Stopped);
        assert!(r1.detail.contains("node2.example:7072"));
        assert_eq!(r2.code, RefusalCode::Stopped);
        assert!(r2.detail.contains("partition 9"));

        // zr.v2 and zr.v3 (reads_not_leader): code 13 is strictly hint-only, and
        // Moved still downgrades to Stopped (code 2) with partition in detail.
        for reads_marks in [false, true] {
            let mut sess = PlainSession {
                credential: Bytes::new(),
                reads_not_leader: true,
                reads_marks,
            };
            let mut out = Vec::new();
            sess.on_outbound(routed.clone(), &mut out);
            sess.on_outbound(moved.clone(), &mut out);
            let WsAction::Send {
                data: nl,
                binary: true,
            } = &out[0]
            else {
                panic!("expected binary send");
            };
            let WsAction::Send {
                data: mv,
                binary: true,
            } = &out[1]
            else {
                panic!("expected binary send");
            };
            assert!(codec::decode_outbound_fields(nl).is_err());
            let Reply::Refused(nr) = codec::decode_outbound_hint_only(nl).unwrap().reply else {
                panic!("expected refusal");
            };
            assert_eq!(nr.code, RefusalCode::NotLeader);
            assert_eq!(nr.leader, Some(2));
            assert_eq!(nr.partition, None);
            assert_eq!(nr.route, None);
            assert!(nr.detail.contains("node2.example:7072"));
            assert!(nr.detail.contains("partition 5"));

            let Reply::Refused(mr) = codec::decode_outbound(mv).unwrap().reply else {
                panic!("expected refusal");
            };
            assert_eq!(mr.code, RefusalCode::Stopped);
            assert!(mr.detail.contains("partition 9"));
        }
    }

    #[test]
    fn the_default_settings() {
        let config = PlainConfig::default();
        assert_eq!(config.max_body, 1 << 20);
        assert_eq!(config.max_blob, 16 << 20);
        assert_eq!(config.content_type, "application/octet-stream");
    }
}
