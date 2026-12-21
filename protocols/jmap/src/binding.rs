//! The binding: the Session resource, the API endpoint, the upload and
//! download of blobs, and the event source.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::vec;

use bytes::Bytes;
use serde_json::Value;
use zr_core::{BlobRef, IdemDomain, Refusal, RefusalCode};
use zr_gateway::{ConnInfo, Kind, Message, Reply};
use zr_http::{Headers, HttpBinding, HttpRequest, HttpResponse, State, Step, percent_decode};

use crate::config::{CORE_CAPABILITY, JmapConfig, JsonObject, MethodKind};
use crate::error::{self, MethodError};
use crate::events;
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

/// Where blobs are uploaded: a `POST` to this path followed by the account
/// id and a slash.
pub const UPLOAD_PATH: &str = "/jmap/upload/";

/// Where blobs are downloaded: a `GET` of this path followed by the account
/// id, the blob id and a file name, with slashes between them.
pub const DOWNLOAD_PATH: &str = "/jmap/download/";

/// The path of the event source: a `GET` of it with the parameters `types`,
/// `closeafter` and `ping` is answered with `state` events of the accounts
/// the caller can see for as long as the client stays, or 501 when
/// [`JmapConfig::state_topic`] is empty.
pub const EVENT_SOURCE_PATH: &str = "/jmap/eventsource/";

/// The name of the query by which the gateway's checks judge each request for
/// the Session resource, and which asks the application for the caller's
/// accounts when [`JmapConfig::session_per_caller`] is set: for the Session
/// resource and for the event source alike.
pub const SESSION_QUERY: &str = "jmap.session";

/// The name of the message the gateway's checks judge for each request to
/// the API endpoint, and each upload, at its head, before any of its body is
/// read or its length is held against a limit, and for a request with a
/// body where none is taken, before it is told so: a query with the
/// request's bearer token as its credential, no key and no payload, which is
/// never sent on. A check that judges by name sees one of these per request, as
/// well as one message per method call or the blob stored.
pub const REQUEST_NAME: &str = "zr.jmap.request";

/// The header field that carries the id a client gives a request.
const REQUEST_ID: &str = "idempotency-key";

/// The media type of bytes whose type nobody stated.
const OCTETS: &str = "application/octet-stream";

/// How long a client may keep what it downloaded: a blob never changes.
const BLOB_CACHING: &str = "private, immutable, max-age=31536000";

/// The method the binding answers by itself (RFC 8620 section 4).
const ECHO: &str = "Core/echo";

/// The endings of the names of methods that only read.
const QUERY_ENDINGS: [&str; 4] = ["/get", "/query", "/changes", "/queryChanges"];

/// The nesting of the smallest request that holds a method call.
const LEAST_DEPTH: usize = 4;

/// How much of what the JSON parser says about a bad request is passed on.
const FAULT_SHOWN: usize = 200;

/// JMAP over HTTP (RFC 8620): the Session resource, the API endpoint, and
/// the upload and download of blobs.
///
/// `GET` on [`WELL_KNOWN_PATH`] or [`SESSION_PATH`] is answered with the
/// Session object. `POST` on [`API_PATH`] carries a Request object: its
/// method calls are made one after the other, each as one gateway message,
/// and the answers come back together as one Response object. A `POST`
/// under [`UPLOAD_PATH`] stores its body as a blob, and a `GET` under
/// [`DOWNLOAD_PATH`] loads one.
///
/// The binding keeps nothing between requests and nothing per connection, so
/// one value serves every connection.
#[derive(Clone, Debug)]
pub struct JmapBinding {
    /// The Session object, as it is served.
    session: Bytes,
    /// The Session object as members, when the application is asked for
    /// each caller's accounts.
    per_caller: Option<JsonObject>,
    /// The `state` of the Session object.
    state: String,
    /// Whether `state` came from `JmapConfig::state` rather than the hash
    /// of the Session object.
    fixed_state: bool,
    /// The capabilities a request may name in `using`.
    capabilities: BTreeSet<String>,
    /// Methods whose kind is set rather than read off their name.
    methods: BTreeMap<String, MethodKind>,
    max_size_request: usize,
    /// The `maxSizeRequest` advertised in `session`: `max_size_request`, or
    /// less when capped to a guaranteed least connection share.
    advertised_max_size_request: usize,
    max_calls_in_request: usize,
    max_depth: usize,
    max_size_upload: usize,
    /// Where the topics of the event source begin; empty for none.
    state_topic: String,
    /// The ids of the accounts of the settings, in order.
    accounts: Vec<String>,
}

/// How a Response object begins.
const METHOD_RESPONSES: &[u8] = b"{\"methodResponses\":[";

/// What comes before the `createdIds` of a Response object.
const CREATED_IDS: &[u8] = b",\"createdIds\":";

/// What comes before the `sessionState` of a Response object.
const SESSION_STATE: &[u8] = b",\"sessionState\":";

/// What an exchange remembers from one method call to the next.
struct Exchange {
    /// The calls still to make, in order.
    calls: vec::IntoIter<Call>,
    /// The place in the request of the next call: 0 for the first.
    place: u64,
    /// The name and the id of the call the gateway has been handed.
    waiting: Option<(String, String)>,
    /// The responses so far, in order.
    responses: Vec<Response>,
    /// `createdIds` of the request, to give back.
    created_ids: Option<Bytes>,
    /// The bearer token of the request.
    credential: Bytes,
    /// The id the client gave the request, if it gave one.
    request_id: Option<Bytes>,
    /// What the result references of the request may still read, in bytes.
    budget: usize,
    /// Override for `sessionState` when a connection's share lowers the
    /// advertised `maxSizeRequest` below the binding's prebuilt Session.
    session_state: Option<String>,
    /// The bytes the responses hold: of each, its name and its id, and the
    /// whole of the reply its arguments are a part of, which stays in memory
    /// as long as a part does, or else the arguments' own bytes. The request
    /// body, which the arguments of calls not resolved anew are parts of, is
    /// for the HTTP layer to count; the names and ids of the calls still to
    /// be answered, which are not, [`Exchange::holds`] counts.
    held: usize,
}

/// What a request other than one to the API endpoint waits for.
enum Ask {
    /// The caller's part of the Session object.
    Session {
        /// A lower `maxSizeRequest` for the connection's guaranteed least
        /// share, if smaller than the prebuilt Session's.
        max_size_request: Option<usize>,
    },
    /// A blob to be stored for an upload.
    Upload {
        /// The account the URL names.
        account: String,
        /// The media type of the upload.
        media_type: String,
    },
    /// A blob to be loaded for a download.
    Download {
        /// The account the URL names.
        account: String,
        /// The media type the client asked for.
        media_type: String,
        /// The file name the URL names.
        name: String,
    },
    /// The caller's accounts, for the event source to subscribe to.
    Events {
        /// What the client asked the event source for.
        asked: events::Asked,
        /// The bearer token of the request.
        credential: Bytes,
    },
}

impl Exchange {
    /// What the exchange holds beyond the request body: the bytes its
    /// responses hold, and the name and id of each call still to be
    /// answered, which are copies rather than parts of the body.
    fn holds(&self) -> usize {
        let call = |name: &String, id: &String| name.len() + id.len();
        let waiting = self.waiting.as_ref().map_or(0, |(name, id)| call(name, id));
        let calls: usize = self
            .calls
            .as_slice()
            .iter()
            .map(|c| call(&c.name, &c.id))
            .sum();
        self.held + waiting + calls
    }

    /// Records that the call with the id `id` failed.
    fn fail(&mut self, id: String, error: &MethodError) {
        let response = failure(id, error);
        let arguments = response.arguments.len();
        self.keep(response, arguments);
    }

    /// Keeps a response whose arguments hold `arguments` bytes, and counts
    /// what it holds.
    fn keep(&mut self, response: Response, arguments: usize) {
        self.held += arguments + response.name.len() + response.id.len();
        self.responses.push(response);
    }
}

/// Whether `part` is a part of the memory of `whole`, and so keeps it.
fn part_of(whole: &Bytes, part: &Bytes) -> bool {
    let start = whole.as_ptr() as usize;
    let at = part.as_ptr() as usize;
    !part.is_empty() && at >= start && at + part.len() <= start + whole.len()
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
        let fixed_state = !config.state.is_empty();
        let (session, state) = session::build(&config, API_PATH);
        let per_caller = config
            .session_per_caller
            .then(|| match serde_json::from_str(&session) {
                Ok(Value::Object(object)) => object,
                _ => JsonObject::new(),
            });
        let mut capabilities: BTreeSet<String> = config.capabilities.into_keys().collect();
        capabilities.insert(CORE_CAPABILITY.to_string());
        JmapBinding {
            session: Bytes::from(session),
            per_caller,
            state,
            fixed_state,
            capabilities,
            methods: config.methods,
            max_size_request: config.max_size_request,
            advertised_max_size_request: config.max_size_request,
            max_calls_in_request: config.max_calls_in_request,
            max_depth: config.max_depth.clamp(LEAST_DEPTH, DEPTH_CEILING),
            max_size_upload: usize::try_from(config.max_size_upload).unwrap_or(usize::MAX),
            state_topic: config.state_topic,
            accounts: config.accounts.into_keys().collect(),
        }
    }

    /// Caps the `maxSizeRequest` advertised in the Session object so that a
    /// request up to the advertised size fits within a connection memory
    /// share of `share` bytes alongside every call's method name and call
    /// id. Calling this more than once keeps the smallest share given.
    pub fn with_min_share(mut self, share: usize) -> JmapBinding {
        let capped = advertised_for(self.advertised_max_size_request, share);
        if capped < self.advertised_max_size_request {
            let (session, state) =
                session::with_max_size_request(&self.session, capped, self.fixed_state);
            if self.per_caller.is_some() {
                self.per_caller = match serde_json::from_str(&session) {
                    Ok(Value::Object(object)) => Some(object),
                    _ => Some(JsonObject::new()),
                };
            }
            self.session = Bytes::from(session);
            self.state = state;
            self.advertised_max_size_request = capped;
        }
        self
    }

    /// A lower `maxSizeRequest` to advertise when `share` narrows it below
    /// the prebuilt Session's value, or `None` when the prebuilt Session
    /// already fits.
    fn capped_max(&self, share: Option<usize>) -> Option<usize> {
        let capped = advertised_for(self.advertised_max_size_request, share?);
        (capped < self.advertised_max_size_request).then_some(capped)
    }

    /// The shared Session JSON bytes, rewritten with `max_size_request`
    /// when a connection's least share is lower than the prebuilt one.
    fn session_bytes(&self, max_size_request: Option<usize>) -> Bytes {
        match max_size_request {
            Some(max) => {
                let (session, _) =
                    session::with_max_size_request(&self.session, max, self.fixed_state);
                Bytes::from(session)
            }
            None => self.session.clone(),
        }
    }

    /// Where a request goes, from its head alone: what [`HttpBinding::head`]
    /// and [`HttpBinding::start`] both go by, so that they cannot differ. A
    /// request the head alone settles is answered.
    fn route(&self, head: &HttpRequest) -> Route {
        let path = head.path_str();
        let method = head.method_str();
        match path {
            WELL_KNOWN_PATH | SESSION_PATH => Route::Session,
            API_PATH if method == "POST" => Route::Api,
            API_PATH => Route::Respond(not_allowed("POST")),
            EVENT_SOURCE_PATH if self.state_topic.is_empty() => {
                let detail = "This server has no event source. Changes are found with the \
                              /changes methods.";
                Route::Respond(error::problem(501, error::PLAIN, detail))
            }
            EVENT_SOURCE_PATH if method == "GET" => Route::Events,
            EVENT_SOURCE_PATH => Route::Respond(not_allowed("GET")),
            _ if path.starts_with(UPLOAD_PATH) => {
                if upload_account(path).is_none() {
                    Route::Respond(no_resource())
                } else if method != "POST" {
                    Route::Respond(not_allowed("POST"))
                } else {
                    Route::Upload
                }
            }
            _ if path.starts_with(DOWNLOAD_PATH) => Route::Download,
            _ => Route::Respond(no_resource()),
        }
    }

    /// Starts on a request for the Session resource. The gateway's checks
    /// judge the caller, with the bearer token if there is one, or without,
    /// since they may know it by its connection: by the query alone, or,
    /// when the application is asked for each caller's accounts, on the way
    /// to the application.
    fn session(&self, request: &HttpRequest, max_size_request: Option<usize>) -> Step {
        let method = request.method_str();
        if method != "GET" && method != "HEAD" {
            return Step::Respond(not_allowed("GET, HEAD"));
        }
        let message = session_query(request, bearer_token(&request.headers));
        let state = Box::new(Ask::Session { max_size_request });
        if self.per_caller.is_none() {
            return Step::Judge { message, state };
        }
        Step::Submit { message, state }
    }

    /// Starts on a request for the event source: it subscribes to the
    /// topic of each account the caller can see, which, when the
    /// application is asked for each caller's accounts, are those its
    /// answer to [`SESSION_QUERY`] gives. The gateway's checks judge the
    /// caller by each subscription; where there is none to make, by the
    /// query for the Session, as for the Session resource. A request it
    /// cannot read is answered 400 and asks nothing.
    fn events(&self, request: &HttpRequest) -> Step {
        let asked = match events::asked(request) {
            Ok(asked) => asked,
            Err(detail) => return Step::Respond(error::problem(400, error::PLAIN, detail)),
        };
        let credential = bearer_token(&request.headers);
        let per_caller = self.per_caller.is_some();
        if !per_caller && !self.accounts.is_empty() {
            return events::open(asked, self.accounts.clone(), &self.state_topic, &credential);
        }
        let message = session_query(request, credential.clone());
        let state = Box::new(Ask::Events { asked, credential });
        if per_caller {
            Step::Submit { message, state }
        } else {
            Step::Judge { message, state }
        }
    }

    /// Opens the event source for a caller who was judged, or whose
    /// accounts the application was asked for, from the reply: as the
    /// Session resource would be served, the accounts the application
    /// gives, or those of the settings where it gives none or the query is
    /// refused as unsupported.
    fn caller_events(&self, asked: events::Asked, credential: Bytes, reply: Reply) -> Step {
        let accounts = match reply {
            Reply::Refused(refusal) if refusal.code == RefusalCode::Unsupported => {
                self.accounts.clone()
            }
            Reply::Refused(refusal) => return Step::Respond(refused(&refusal)),
            // A caller the checks let through, where the application is
            // not asked.
            Reply::Signalled if self.per_caller.is_none() => self.accounts.clone(),
            Reply::Answer { body, .. } => match caller_part(&body) {
                Some(part) => match part.get("accounts") {
                    Some(Value::Object(accounts)) => accounts.keys().cloned().collect(),
                    _ => self.accounts.clone(),
                },
                None => return Step::Respond(not_described()),
            },
            Reply::Rejected { body } => return Step::Respond(rejected(&body)),
            _ => return Step::Respond(no_answer()),
        };
        events::open(asked, accounts, &self.state_topic, &credential)
    }

    /// The Session object for a caller, from the application's answer to
    /// [`SESSION_QUERY`].
    fn caller_session(&self, reply: Reply, max_size_request: Option<usize>) -> HttpResponse {
        let Some(base) = &self.per_caller else {
            return lost();
        };
        match reply {
            Reply::Answer { body, .. } => match caller_part(&body) {
                Some(part) => {
                    let mut session = match max_size_request {
                        Some(max) => {
                            let (text, _) = session::with_max_size_request(
                                &self.session,
                                max,
                                self.fixed_state,
                            );
                            match serde_json::from_str(&text) {
                                Ok(Value::Object(object)) => object,
                                _ => base.clone(),
                            }
                        }
                        None => base.clone(),
                    };
                    session.extend(part);
                    session_response(Bytes::from(Value::Object(session).to_string()))
                }
                None => not_described(),
            },
            Reply::Rejected { body } => rejected(&body),
            _ => no_answer(),
        }
    }

    /// Starts on an upload: the body is stored as a blob.
    fn upload(&self, request: HttpRequest) -> Step {
        let Some(account) = upload_account(request.path_str()) else {
            return not_found();
        };
        if request.body.len() > self.max_size_upload {
            let detail = "The upload is larger than the server is willing to store.";
            return Step::Respond(error::over_limit("maxSizeUpload", detail));
        }
        let media_type = request.headers.get("content-type");
        let media_type = media_type.and_then(|value| media_type_of(value));
        let ask = Ask::Upload {
            account,
            media_type: media_type.unwrap_or(OCTETS).to_string(),
        };
        Step::StoreBlob {
            credential: bearer_token(&request.headers),
            data: request.body,
            state: Box::new(ask),
        }
    }

    /// Starts on a download: the blob the URL names is loaded.
    fn download(&self, request: &HttpRequest) -> Step {
        let Some((account, blob, name)) = download_target(request.path_str()) else {
            return not_found();
        };
        let method = request.method_str();
        if method != "GET" && method != "HEAD" {
            return Step::Respond(not_allowed("GET, HEAD"));
        }
        let accept = request.query_param("accept");
        let media_type = accept.as_deref().and_then(media_type_of);
        let ask = Ask::Download {
            account,
            media_type: media_type.unwrap_or(OCTETS).to_string(),
            name,
        };
        Step::LoadBlob {
            blob,
            credential: bearer_token(&request.headers),
            state: Box::new(ask),
        }
    }

    /// Ends a request that waited for something other than a method call.
    fn finish(&self, ask: Ask, reply: Reply) -> HttpResponse {
        if let Reply::Refused(refusal) = &reply {
            // An application that does not describe its callers' accounts
            // has every caller the checks let through served the Session
            // that is the same for everyone; so does a check that refuses
            // the caller as unsupported.
            if let Ask::Session { max_size_request } = ask
                && refusal.code == RefusalCode::Unsupported
            {
                return session_response(self.session_bytes(max_size_request));
            }
            return refused(refusal);
        }
        match (ask, reply) {
            // A caller the checks let through, where the application is not
            // asked.
            (Ask::Session { max_size_request }, Reply::Signalled) if self.per_caller.is_none() => {
                session_response(self.session_bytes(max_size_request))
            }
            (Ask::Session { max_size_request }, reply) => {
                self.caller_session(reply, max_size_request)
            }
            (
                Ask::Upload {
                    account,
                    media_type,
                },
                Reply::BlobStored { blob },
            ) => {
                let mut body = Vec::with_capacity(160 + account.len() + media_type.len());
                body.extend_from_slice(b"{\"accountId\":");
                json::quote(&mut body, &account);
                body.extend_from_slice(b",\"blobId\":");
                json::quote(&mut body, &blob_id(&blob));
                body.extend_from_slice(b",\"type\":");
                json::quote(&mut body, &media_type);
                body.extend_from_slice(b",\"size\":");
                body.extend_from_slice(blob.len.to_string().as_bytes());
                body.push(b'}');
                HttpResponse::json(201, body)
            }
            (
                Ask::Download {
                    media_type, name, ..
                },
                Reply::Blob { body, .. },
            ) => HttpResponse::new(200)
                .header("content-type", media_type)
                .header("content-disposition", disposition(&name))
                .header("cache-control", BLOB_CACHING)
                .body(body),
            _ => {
                let detail = "The server gave a reply that does not answer the request.";
                error::problem(500, error::PLAIN, detail)
            }
        }
    }

    /// What to make of the head of a request to the API endpoint: unless it
    /// came as early data, its caller is judged by the gateway's checks,
    /// with its bearer token, before any of its body is read, so that a
    /// caller they refuse learns nothing about how its body would have been
    /// read, its length included.
    fn api_head(head: &HttpRequest) -> Result<Option<Message>, HttpResponse> {
        if head.early {
            return Err(too_early());
        }
        Ok(Some(head_message(head)))
    }

    /// Reads a request to the API endpoint, whose caller the checks let
    /// through at its head, and makes its calls.
    fn api(&self, http: HttpRequest, max_size_request: Option<usize>) -> Step {
        if http.early {
            return Step::Respond(too_early());
        }
        let body = &http.body;
        if body.len() > self.max_size_request {
            return Step::Respond(over_max_size_request());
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
        let session_state = max_size_request
            .filter(|_| !self.fixed_state)
            .map(|max| session::with_max_size_request(&self.session, max, false).1);
        let exchange = Exchange {
            responses: Vec::with_capacity(request.calls.len()),
            calls: request.calls.into_iter(),
            place: 0,
            waiting: None,
            created_ids: request.created_ids,
            credential: bearer_token(&http.headers),
            request_id: request_id(&http.headers),
            budget: self.max_size_request,
            session_state,
            held: 0,
        };
        self.run(Box::new(exchange))
    }

    /// Makes the calls that are left, up to the first that needs the gateway.
    fn run(&self, mut exchange: Box<Exchange>) -> Step {
        while let Some(call) = exchange.calls.next() {
            let place = exchange.place;
            exchange.place += 1;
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
                // Arguments that are the call's own are a part of the body.
                let own = if part_of(&call.arguments, &arguments) {
                    0
                } else {
                    arguments.len()
                };
                let response = Response {
                    name: call.name,
                    arguments,
                    id: call.id,
                };
                exchange.keep(response, own);
                continue;
            }
            let Some(account) = account_id(&arguments) else {
                let error =
                    MethodError::new("invalidArguments", "accountId is missing or not a string");
                exchange.fail(call.id, &error);
                continue;
            };
            let kind = self.kind_of(&call.name);
            let mut message = Message::new(kind, 0);
            message.name = Bytes::copy_from_slice(call.name.as_bytes());
            message.key = account;
            message.payload = arguments;
            message.credential = exchange.credential.clone();
            if kind == Kind::Command
                && let Some(id) = &exchange.request_id
            {
                message = message.with_idem_input(IdemDomain::Jmap, idem_input(id, place));
            }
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
        HttpResponse::json(200, self.response_body(exchange))
    }

    /// The text of the Response object of `exchange`, written into a buffer
    /// made with the room it needs, so that it never grows and each reply
    /// is copied into it once.
    fn response_body(&self, exchange: &Exchange) -> Vec<u8> {
        let mut body = Vec::with_capacity(self.response_len(exchange));
        body.extend_from_slice(METHOD_RESPONSES);
        for (index, response) in exchange.responses.iter().enumerate() {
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
            body.extend_from_slice(CREATED_IDS);
            body.extend_from_slice(ids);
        }
        body.extend_from_slice(SESSION_STATE);
        json::quote(&mut body, self.state_of(exchange));
        body.push(b'}');
        body
    }

    /// The `sessionState` to write into `exchange`'s Response object.
    fn state_of<'a>(&'a self, exchange: &'a Exchange) -> &'a str {
        exchange.session_state.as_deref().unwrap_or(&self.state)
    }

    /// The length of what `response_body` writes, to the byte.
    fn response_len(&self, exchange: &Exchange) -> usize {
        let responses = &exchange.responses;
        // Each response is `[name,arguments,id]`, with a comma before all
        // but the first.
        let each = responses.iter().fold(0, |len, response| {
            len + 4
                + json::quoted_len(&response.name)
                + response.arguments.len()
                + json::quoted_len(&response.id)
        });
        let ids = exchange
            .created_ids
            .as_ref()
            .map_or(0, |ids| CREATED_IDS.len() + ids.len());
        METHOD_RESPONSES.len()
            + each
            + responses.len().saturating_sub(1)
            + 1
            + ids
            + SESSION_STATE.len()
            + json::quoted_len(self.state_of(exchange))
            + 1
    }
}

impl HttpBinding for JmapBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        let path = head.path_str();
        matches!(
            path,
            WELL_KNOWN_PATH | SESSION_PATH | API_PATH | EVENT_SOURCE_PATH
        ) || path.starts_with(UPLOAD_PATH)
            || path.starts_with(DOWNLOAD_PATH)
    }

    fn body_limit(&self, head: &HttpRequest) -> Option<usize> {
        let path = head.path_str();
        match path {
            API_PATH => Some(self.max_size_request),
            WELL_KNOWN_PATH | SESSION_PATH | EVENT_SOURCE_PATH => Some(0),
            _ if path.starts_with(UPLOAD_PATH) => Some(self.max_size_upload),
            _ if path.starts_with(DOWNLOAD_PATH) => Some(0),
            _ => None,
        }
    }

    fn head(&self, head: &HttpRequest, conn: &ConnInfo) -> Result<Option<Message>, HttpResponse> {
        if conn.verified_name.is_some() && has_malformed_authorization(&head.headers) {
            return Err(refused(&Refusal::new(
                RefusalCode::Unauthorized,
                "invalid credential",
            )));
        }
        match self.route(head) {
            Route::Respond(response) => Err(response),
            Route::Api => Self::api_head(head),
            Route::Upload => {
                if head.early {
                    return Err(too_early());
                }
                Ok(Some(head_message(head)))
            }
            Route::Session | Route::Events | Route::Download => Ok(None),
        }
    }

    fn head_caller(&self, head: &HttpRequest, conn: &ConnInfo) -> Option<Message> {
        if head.early
            || (conn.verified_name.is_some() && has_malformed_authorization(&head.headers))
        {
            return None;
        }
        match self.route(head) {
            Route::Api => Some(head_message(head)),
            Route::Upload => {
                let account = upload_account(head.path_str())?;
                let mut msg = Message::store_blob(0).with_credential(bearer_token(&head.headers));
                msg.key = Bytes::copy_from_slice(account.as_bytes());
                msg.early = head.early;
                Some(msg)
            }
            _ => None,
        }
    }

    /// A request for the Session resource, the event source or a download
    /// with a body, which they do not take: the caller is judged as at the
    /// head of a request to the API endpoint, so that one the checks refuse
    /// is answered 401 rather than told of the limit. The API endpoint and
    /// uploads judged the caller at the head already.
    fn too_large(&self, head: &HttpRequest) -> Option<Message> {
        match self.route(head) {
            Route::Session | Route::Events | Route::Download => Some(head_message(head)),
            _ => None,
        }
    }

    fn refused(&self, _head: &HttpRequest, refusal: &Refusal) -> Option<HttpResponse> {
        Some(refused(refusal))
    }

    fn with_share(&self, share: usize) -> Option<Arc<dyn HttpBinding>> {
        self.capped_max(Some(share))
            .map(|_| Arc::new(self.clone().with_min_share(share)) as Arc<dyn HttpBinding>)
    }

    fn over_share(&self, head: &HttpRequest) -> Option<HttpResponse> {
        matches!(self.route(head), Route::Api).then(over_max_size_request)
    }

    fn start(&self, request: HttpRequest, conn: &ConnInfo) -> Step {
        self.start_in(request, conn, None)
    }

    fn start_in(&self, request: HttpRequest, conn: &ConnInfo, share: Option<usize>) -> Step {
        if conn.verified_name.is_some() && has_malformed_authorization(&request.headers) {
            return Step::Respond(refused(&Refusal::new(
                RefusalCode::Unauthorized,
                "invalid credential",
            )));
        }
        let capped = self.capped_max(share);
        match self.route(&request) {
            Route::Respond(response) => Step::Respond(response),
            Route::Session => self.session(&request, capped),
            Route::Api => self.api(request, capped),
            Route::Events => self.events(&request),
            Route::Upload => self.upload(request),
            Route::Download => self.download(&request),
        }
    }

    fn resume(&self, state: State, reply: Reply) -> Step {
        let state = match state.downcast::<Exchange>() {
            Ok(mut exchange) => {
                let Some((name, id)) = exchange.waiting.take() else {
                    return Step::Respond(lost());
                };
                let body = match &reply {
                    Reply::Accepted { body, .. }
                    | Reply::Answer { body, .. }
                    | Reply::Rejected { body } => body.clone(),
                    _ => Bytes::new(),
                };
                let response = method_response(name, id, reply);
                let arguments = if part_of(&body, &response.arguments) {
                    body.len()
                } else {
                    response.arguments.len()
                };
                exchange.keep(response, arguments);
                return self.run(exchange);
            }
            Err(state) => state,
        };
        match state.downcast::<Ask>() {
            Ok(ask) => match *ask {
                Ask::Events { asked, credential } => self.caller_events(asked, credential, reply),
                ask => Step::Respond(self.finish(ask, reply)),
            },
            Err(_) => Step::Respond(lost()),
        }
    }

    fn resume_over_share(&self, state: State, refusal: Refusal) -> Step {
        let state = match state.downcast::<Exchange>() {
            Ok(mut exchange) => {
                let Some((_, id)) = exchange.waiting.take() else {
                    return Step::Respond(lost());
                };
                exchange.fail(id, &MethodError::new("serverFail", &refusal.detail));
                return self.run(exchange);
            }
            Err(state) => state,
        };
        self.resume(state, Reply::Refused(refusal))
    }

    /// What a request to the API endpoint holds while a call waits on the
    /// engine: its responses so far, and the name and id of each call still
    /// to be answered. Nothing else the binding waits with keeps more than a
    /// few names.
    fn held(&self, state: &State) -> usize {
        state.downcast_ref::<Exchange>().map_or(0, Exchange::holds)
    }

    fn blob_key(&self, state: &State) -> Bytes {
        match state.downcast_ref::<Ask>() {
            Some(Ask::Upload { account, .. } | Ask::Download { account, .. }) => {
                Bytes::copy_from_slice(account.as_bytes())
            }
            _ => Bytes::new(),
        }
    }
}

/// The largest `maxSizeRequest` advertised for a connection whose guaranteed
/// least memory share is `share` bytes. Every call's method name and call id
/// are held beside the request body, and unescaping JSON never lengthens
/// UTF-8, so their total stays strictly below the body length; half the share
/// leaves room for both together.
fn advertised_for(limit: usize, share: usize) -> usize {
    limit.min(share / 2)
}

/// The request-level RFC 8620 `limit` problem naming `maxSizeRequest`.
fn over_max_size_request() -> HttpResponse {
    let detail = "The request is larger than the server is willing to process.";
    error::over_limit("maxSizeRequest", detail)
}

/// The answer to a request to the API endpoint that arrived as early data.
/// A request may hold commands, and which of them could be sent again
/// safely is not known before it is read: none is made.
fn too_early() -> HttpResponse {
    let detail = "The request arrived as early data. Send it again once the handshake is \
                  complete.";
    error::problem(425, error::PLAIN, detail)
}

/// The answer to a request for which the application described the
/// caller's accounts with something it should not have.
fn not_described() -> HttpResponse {
    let detail = "The application described the caller's accounts with something other than \
                  a JSON object of accounts, primaryAccounts and username.";
    error::problem(500, error::PLAIN, detail)
}

/// The answer to a request for which the application rejected the query
/// for the caller's accounts, with what it said.
fn rejected(body: &[u8]) -> HttpResponse {
    let text = String::from_utf8_lossy(body);
    error::problem(403, error::PLAIN, json::clip(&text, FAULT_SHOWN))
}

/// The answer to a request for which the application gave a reply that is
/// no answer to the query for the caller's accounts.
fn no_answer() -> HttpResponse {
    let detail = "The application gave a reply that is no answer to a query.";
    error::problem(500, error::PLAIN, detail)
}

/// The query for the caller's accounts that a request for the Session
/// resource or the event source asks, with `credential`.
fn session_query(request: &HttpRequest, credential: Bytes) -> Message {
    let mut message = Message::new(Kind::Query, 0);
    message.name = Bytes::from_static(SESSION_QUERY.as_bytes());
    message.payload = Bytes::from_static(b"{}");
    message.credential = credential;
    message.early = request.early;
    message
}

/// The answer to a request the binding lost track of.
fn lost() -> HttpResponse {
    let detail = "The server lost track of the request.";
    error::problem(500, error::PLAIN, detail)
}

/// The answer to a request for a path where the binding has nothing.
fn not_found() -> Step {
    Step::Respond(no_resource())
}

/// The answer to a request for a path where there is no JMAP resource.
fn no_resource() -> HttpResponse {
    let detail = "There is no JMAP resource at this path.";
    error::problem(404, error::PLAIN, detail)
}

/// Where a request goes, from its head alone: see [`JmapBinding::route`].
enum Route {
    /// The Session resource.
    Session,
    /// The API endpoint, with `POST`.
    Api,
    /// The event source, with `GET`, where there is one.
    Events,
    /// An upload to an account, with `POST`.
    Upload,
    /// A download.
    Download,
    /// Settled by the head: this is the answer.
    Respond(HttpResponse),
}

/// The message by which the gateway's checks judge the caller of a request
/// with a body: one to the API endpoint or an upload at its head, and one
/// where no body is taken once its body shows itself. A query named
/// [`REQUEST_NAME`] with the request's bearer token as its credential, no
/// key and no payload, which is never sent on.
fn head_message(head: &HttpRequest) -> Message {
    let mut message = Message::new(Kind::Query, 0);
    message.name = Bytes::from_static(REQUEST_NAME.as_bytes());
    message.credential = bearer_token(&head.headers);
    message
}

/// The answer to a request with a method the resource does not have.
fn not_allowed(allow: &'static str) -> HttpResponse {
    let detail = "The resource does not have this method.";
    error::problem(405, error::PLAIN, detail).header("allow", allow)
}

/// The answer to a request without a credential where one is needed.
fn unauthorized(detail: &str) -> HttpResponse {
    error::problem(401, error::PLAIN, detail).header("www-authenticate", "Bearer")
}

/// The answer to a request that the gateway refused.
fn refused(refusal: &Refusal) -> HttpResponse {
    let status = error::refusal_status(refusal.code);
    if status == 401 {
        return unauthorized(&refusal.detail);
    }
    let response = error::problem(status, error::PLAIN, &refusal.detail);
    match refusal.retry_after_ms {
        0 => response,
        ms => response
            .header("retry-after", ms.div_ceil(1000).to_string())
            .header("zr-retry-after-ms", ms.to_string()),
    }
}

/// The Session object as it is served.
fn session_response(body: Bytes) -> HttpResponse {
    HttpResponse::json(200, body).header("cache-control", "no-cache, no-store, must-revalidate")
}

/// The members of the application's answer to [`SESSION_QUERY`] that take
/// the place of those the settings give: `accounts`, an object of objects;
/// `primaryAccounts`, an object of strings; and `username`, a string. Other
/// members are not used. `None` if the answer is not a JSON object or one of
/// the three has another type.
fn caller_part(body: &[u8]) -> Option<JsonObject> {
    let Ok(Value::Object(answer)) = serde_json::from_slice(body) else {
        return None;
    };
    let mut part = JsonObject::new();
    for (name, value) in answer {
        let fits = match name.as_str() {
            "accounts" => value
                .as_object()
                .is_some_and(|accounts| accounts.values().all(Value::is_object)),
            "primaryAccounts" => value
                .as_object()
                .is_some_and(|primary| primary.values().all(Value::is_string)),
            "username" => value.is_string(),
            _ => continue,
        };
        if !fits {
            return None;
        }
        part.insert(name, value);
    }
    Some(part)
}

/// The id a client gave a request in the `idempotency-key` header field,
/// without the space around it. `None` if there is none or it is empty.
fn request_id(headers: &Headers) -> Option<Bytes> {
    let value = headers.get(REQUEST_ID)?;
    let id = value.trim_ascii();
    (!id.is_empty()).then(|| value.slice_ref(id))
}

/// What the gateway derives the idempotency key of the call at `place` in a
/// request with the id `id` from: the place as eight big-endian bytes, and
/// then the id. Each call of a request has its own, and the same request
/// sent again gives its calls the same keys.
fn idem_input(id: &[u8], place: u64) -> Bytes {
    let mut input = Vec::with_capacity(8 + id.len());
    input.extend_from_slice(&place.to_be_bytes());
    input.extend_from_slice(id);
    Bytes::from(input)
}

/// The account of an upload URL: what follows [`UPLOAD_PATH`], without one
/// slash at its end, percent-decoded. `None` if it is empty, holds a slash
/// or is not UTF-8.
fn upload_account(path: &str) -> Option<String> {
    let rest = path.strip_prefix(UPLOAD_PATH)?;
    let segment = rest.strip_suffix('/').unwrap_or(rest);
    if segment.is_empty() || segment.contains('/') {
        return None;
    }
    let account = String::from_utf8(percent_decode(segment.as_bytes(), false).into_owned()).ok()?;
    (!account.is_empty()).then_some(account)
}

/// The percent-decoded account, the blob, and the file name of a download URL:
/// an account, a blob id and a name after [`DOWNLOAD_PATH`]. `None` if there
/// are not three parts, the account is empty or not UTF-8, or the blob id is
/// not one this binding writes.
fn download_target(path: &str) -> Option<(String, BlobRef, String)> {
    let rest = path.strip_prefix(DOWNLOAD_PATH)?;
    let mut parts = rest.split('/');
    let (account, id, name) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || account.is_empty() {
        return None;
    }
    let account = String::from_utf8(percent_decode(account.as_bytes(), false).into_owned()).ok()?;
    if account.is_empty() {
        return None;
    }
    let blob = parse_blob_id(id.as_bytes())?;
    let name = String::from_utf8_lossy(&percent_decode(name.as_bytes(), false)).into_owned();
    Some((account, blob, name))
}

/// The id of a blob, as uploads report it and download URLs carry it: the
/// 64 hex digits of its hash, a hyphen and its length.
fn blob_id(blob: &BlobRef) -> String {
    format!("{}-{}", blob.hex(), blob.len)
}

/// Reads a blob id written by [`blob_id`].
fn parse_blob_id(id: &[u8]) -> Option<BlobRef> {
    if id.len() < 66 || id.len() > 85 || id[64] != b'-' {
        return None;
    }
    let digits = &id[65..];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let len = std::str::from_utf8(digits).ok()?.parse().ok()?;
    BlobRef::from_hex(std::str::from_utf8(&id[..64]).ok()?, len)
}

/// A media type that may be written in a header field as it is: printable
/// ASCII with a slash before any parameter, at most 255 bytes.
fn media_type_of(value: &[u8]) -> Option<&str> {
    let value = value.trim_ascii();
    let printable = value.iter().all(|&byte| (b' '..=b'~').contains(&byte));
    if value.is_empty() || value.len() > 255 || !printable {
        return None;
    }
    let text = std::str::from_utf8(value).ok()?;
    let essence = text.split(';').next().unwrap_or_default().trim();
    let (kind, subtype) = essence.split_once('/')?;
    let token = |part: &str| !part.is_empty() && !part.contains([' ', '/']);
    (token(kind) && token(subtype)).then_some(text)
}

/// The `content-disposition` of a download named `name`: an attachment,
/// with the name in the form of RFC 8187.
fn disposition(name: &str) -> String {
    let mut out = String::from("attachment");
    if name.is_empty() {
        return out;
    }
    out.push_str("; filename*=UTF-8''");
    for &byte in name.as_bytes() {
        let plain = byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&byte);
        if plain {
            out.push(char::from(byte));
        } else {
            // Writing to a String does not fail.
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Whether the request says that its body is JSON. One that does not say
/// what it is does not. Parameters of the media type, such as a charset,
/// are not looked at.
fn says_json(headers: &Headers) -> bool {
    let Some(value) = headers.get("content-type") else {
        return false;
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
    let Some(space) = trimmed.iter().position(|&byte| byte == b' ') else {
        return true;
    };
    !trimmed[..space].eq_ignore_ascii_case(b"bearer")
        || trimmed[space..].trim_ascii_start().is_empty()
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
        Reply::Refused(refusal) => MethodError::refused(&name, refusal.code, &refusal.detail),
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
    fn a_reply_is_copied_once_into_a_response_written_into_the_room_it_needs() {
        let binding = JmapBinding::new(JmapConfig::default());
        // A reply is kept as a part of itself, not copied.
        let reply = Bytes::from_static(b" {\"ok\":true} ");
        let at = Position {
            partition: 0,
            lsn: Lsn(1),
        };
        let answer = Reply::Answer {
            position: at,
            body: reply.clone(),
        };
        let kept = method_response("Foo/get".into(), "c\u{1}\"0".into(), answer);
        assert!(part_of(&reply, &kept.arguments));
        // Names and ids that need escaping, and createdIds, take room of
        // their own.
        let error = MethodError::new("serverFail", "a \"quoted\"\n detail");
        let ids: Vec<String> = (0..64).map(|i| format!(r#""k{i}":"id\n{i}""#)).collect();
        let exchange = Exchange {
            calls: Vec::new().into_iter(),
            place: 2,
            waiting: None,
            responses: vec![kept, failure("\u{0}\t\u{1f}".into(), &error)],
            created_ids: Some(Bytes::from(format!("{{{}}}", ids.join(",")))),
            credential: Bytes::new(),
            request_id: None,
            budget: 0,
            session_state: None,
            held: 0,
        };
        // The buffer is made with the room the response needs and never
        // grows, so each reply is copied into it once and only once.
        let body = binding.response_body(&exchange);
        assert_eq!(body.len(), binding.response_len(&exchange));
        let value: Value = serde_json::from_slice(&body).expect("a Response object");
        assert_eq!(value["methodResponses"][0][2], "c\u{1}\"0");
        assert_eq!(value["createdIds"]["k63"], "id\n63");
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
    fn request_ids() {
        let id = |value: &'static str| request_id(&headers("idempotency-key", value));
        assert_eq!(id("abc").as_deref(), Some(&b"abc"[..]));
        assert_eq!(id("  a b \t").as_deref(), Some(&b"a b"[..]));
        assert_eq!(id(""), None);
        assert_eq!(id(" \t "), None);
        assert_eq!(request_id(&Headers::new()), None);
        // Each place has its own key, and so has each id.
        let inputs: BTreeSet<Bytes> = (0..64u64)
            .flat_map(|place| [idem_input(b"a", place), idem_input(b"b", place)])
            .collect();
        assert_eq!(inputs.len(), 128);
        assert_eq!(idem_input(b"a", 3), idem_input(b"a", 3));
        assert_eq!(idem_input(b"ab", 3), b"\0\0\0\0\0\0\0\x03ab"[..]);
    }

    #[test]
    fn blob_ids() {
        let hex = "0123456789abcdef".repeat(4);
        let blob = parse_blob_id(format!("{hex}-0").as_bytes()).unwrap();
        assert_eq!((blob.hex(), blob.len), (hex.clone(), 0));
        let most = parse_blob_id(format!("{hex}-18446744073709551615").as_bytes()).unwrap();
        assert_eq!(most.len, u64::MAX);
        assert_eq!(parse_blob_id(blob_id(&most).as_bytes()), Some(most));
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
        ] {
            assert_eq!(parse_blob_id(id.as_bytes()), None, "{id}");
        }
    }

    #[test]
    fn upload_and_download_urls() {
        assert_eq!(upload_account("/jmap/upload/A1/").as_deref(), Some("A1"));
        assert_eq!(upload_account("/jmap/upload/A1").as_deref(), Some("A1"));
        assert_eq!(
            upload_account("/jmap/upload/a%20b/").as_deref(),
            Some("a b")
        );
        for path in [
            "/jmap/upload/",
            "/jmap/upload//",
            "/jmap/upload/A1//",
            "/jmap/upload/A1/x",
            "/jmap/upload/%ff/",
            "/jmap/upload/%00/x",
            "/jmap/uploadA1/",
        ] {
            assert_eq!(upload_account(path), None, "{path}");
        }
        let hex = "ab".repeat(32);
        let (account, blob, name) =
            download_target(&format!("/jmap/download/A%2F1/{hex}-3/a%2Fb.txt")).unwrap();
        assert_eq!(account, "A/1");
        assert_eq!((blob.hex(), blob.len), (hex.clone(), 3));
        assert_eq!(name, "a/b.txt");
        let (account, _, name) = download_target(&format!("/jmap/download/A1/{hex}-3/")).unwrap();
        assert_eq!(account, "A1");
        assert_eq!(name, "");
        for path in [
            format!("/jmap/download//{hex}-3/n"),
            format!("/jmap/download/%ff/{hex}-3/n"),
            format!("/jmap/download/A1/{hex}-3"),
            format!("/jmap/download/A1/{hex}-3/n/m"),
            format!("/jmap/download/A1/{hex}/n"),
            "/jmap/download/".to_string(),
        ] {
            assert!(download_target(&path).is_none(), "{path}");
        }
    }

    #[test]
    fn media_types() {
        let media = |value: &'static str| media_type_of(value.as_bytes());
        assert_eq!(media("image/png"), Some("image/png"));
        assert_eq!(
            media(" text/plain; charset=utf-8 "),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            media("application/vnd.a+json"),
            Some("application/vnd.a+json")
        );
        for value in [
            "",
            "png",
            "/png",
            "image/",
            "image/png/x",
            "ima ge/png",
            "text/plain\r\nx-evil: 1",
            "text/plain\u{e9}",
            "; image/png",
        ] {
            assert_eq!(media(value), None, "{value:?}");
        }
        assert_eq!(media_type_of(&[b'a'; 300]), None);
    }

    #[test]
    fn dispositions() {
        assert_eq!(disposition(""), "attachment");
        assert_eq!(
            disposition("the report.pdf"),
            "attachment; filename*=UTF-8''the%20report.pdf"
        );
        assert_eq!(
            disposition("\"x\";\r\n\u{e9}.txt"),
            "attachment; filename*=UTF-8''%22x%22%3B%0D%0A%C3%A9.txt"
        );
    }

    #[test]
    fn content_types() {
        let json = |value: &'static str| says_json(&headers("content-type", value));
        assert!(!says_json(&Headers::new()));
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
        let query = method_response(
            "Foo/query".to_string(),
            "c1".to_string(),
            Reply::Refused(Refusal::new(
                RefusalCode::TooLarge,
                "the payload is over the limit",
            )),
        );
        assert_eq!(query.name, "error");
        assert_eq!(
            String::from_utf8(query.arguments.to_vec()).unwrap(),
            "{\"type\":\"serverFail\",\"description\":\"the payload is over the limit\"}"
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
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at()),
            },
            Reply::Unsubscribed,
            Reply::Push {
                topic: Bytes::from_static(b"t"),
                place: zr_core::Place::whole(at()),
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
