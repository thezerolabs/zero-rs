//! The request handler: runs bindings against the gateway.
//!
//! A [`GatewayHandler`] belongs to one connection. A framing layer hands it
//! each complete request; it finds the binding for the request in the
//! [`Router`], asks the binding what to do, and does it:
//!
//! * a response is sent;
//! * a message, or a blob to store or load, goes to the gateway, and the
//!   binding is asked again when the reply arrives, or at once if the
//!   gateway refuses;
//! * a subscription is streamed as server-sent events, as the binding's
//!   [`EventStream`] says: each push under the event name it gives, or as
//!   its filter makes it, or not at all, with its pings when nothing else
//!   has been sent for a while, and to the end of the response after the
//!   first event if it asks for that;
//! * a WebSocket is accepted and its session run.
//!
//! Some requests never reach a binding: one for a path no binding handles
//! is answered 404; a `CONNECT` that does not ask for a WebSocket, whether it
//! names another protocol or none, is answered 501; and one that the
//! listener's [`OriginPolicy`] does not let in is answered 403, or 421 for a
//! host the listener does not answer for.
//!
//! The handler owns the connection's gateway request ids. Every message it
//! submits gets the next id from one counter, whichever exchange it belongs
//! to, and a table says where the replies to each open id go. A WebSocket
//! session numbers its own requests; the handler maps those numbers to
//! connection-wide ids on the way in and back again on the way out, so any
//! number of WebSockets and ordinary requests can share one HTTP/2 or HTTP/3
//! connection.
//!
//! Both tables are bounded by [`WebLimits`]. A reply for an id or an exchange
//! the handler has forgotten is dropped without a word.
//!
//! An exchange that waits on the gateway holds memory: the request's body,
//! and what the binding keeps for the response still to come, which it
//! states through [`HttpBinding::held`]. The handler charges both to the
//! connection's share of the memory budget from the first step that waits
//! until the response is queued, the exchange is abandoned or the client
//! goes away, and asks again before each step that waits, since what is
//! kept grows with each reply. A step the budget has no room for is not
//! carried out. Where it is the first, nothing has been done yet, and the
//! request is answered as a whole: as the binding gives via
//! [`HttpBinding::over_share`] or else 413 where the share could never hold
//! it, and otherwise 503 with a second to wait. A later step is the
//! binding's to answer, as it does when the gateway turns a step down: via
//! [`HttpBinding::resume_over_share`] where the share could never hold it,
//! and otherwise refused as overloaded.
//! The events an event stream is pushed before its response begins are
//! held to [`GatewayHandler::with_max_pending_events`] and charged the same
//! way.
//!
//! A request whose head the framing layer shows first is checked against
//! the origin policy and routed there, once: the binding found for it is
//! kept for that stream until the request arrives whole, and used for it
//! if the request is the one the head was, by a fingerprint of all of it
//! but its body under a key of the handler's own. Anything else is checked
//! and routed anew.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use zr_core::{Lsn, Nanos, Place, Position, Promise, Refusal, RefusalCode};
use zr_gateway::message::Promised;
use zr_gateway::{
    Budget, Charge, ConnInfo, Dispatch, Kind, Message, Outbound, Reply, RequestId, SharedCredential,
};
use zr_http::{
    EventStream, Filtered, HttpBinding, HttpHandler, HttpOut, HttpRequest, HttpResponse, Lagging,
    MAX_EVENT_ID, State, Step, Version, WsAction, WsSession, count_too_large, event_id,
};

use crate::error::{
    error_response, non_promise_refusal_response, promise_refusal_response, refusal_name,
    refusal_response,
};
use crate::policy::OriginPolicy;
use crate::router::Router;
use crate::sse;
use crate::ws::{self, Received, ServerSocket};

const SECOND: Nanos = 1_000_000_000;

/// How many times in a row the gateway may refuse the steps of one exchange,
/// or the requests one WebSocket message leads to, before the handler gives
/// up on a binding or session that keeps asking.
const MAX_REFUSALS: usize = 1024;

/// The reason a WebSocket is closed with, and what a step is told, when the
/// server's memory budget has no room for what it holds.
const SHORT_OF_MEMORY: &str = "the server is short of memory";

/// What a step is told when the body of its request is larger than all the
/// memory its connection may hold.
const TOO_LARGE_FOR_SHARE: &str = "the request is larger than its connection may hold";

/// The reason a WebSocket is closed with when its client has sent nothing
/// since a ping that is two keep-alives old.
const NO_ANSWER: &str = "no answer to a ping";

/// Limits and settings of one connection's handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebLimits {
    /// The largest request body accepted, in bytes, where the binding names
    /// no limit of its own, and for a request no binding handles.
    pub max_body: usize,
    /// The most exchanges that may be open at once: requests waiting for the
    /// gateway, event streams and WebSockets. While the table is full a
    /// further one is answered 503.
    pub max_exchanges: usize,
    /// The most gateway requests that may be open at once on the connection:
    /// one for each waiting request and event stream, and one for each
    /// request and subscription a WebSocket has open. While the table is
    /// full a further one is refused as overloaded.
    pub max_requests: usize,
    /// The largest WebSocket message accepted from a client, in bytes. A
    /// larger one closes the WebSocket with code 1009.
    pub max_ws_message: usize,
    /// How often an event stream is sent a comment and a WebSocket a ping,
    /// so that an idle one is not taken for a dead one and a dead one is
    /// noticed. A WebSocket whose client sends nothing, not even a pong, for
    /// twice this long after a ping is closed with code 1001 and its
    /// subscriptions are ended. Zero turns both off. The pings a binding
    /// asks an event stream to send are sent either way.
    pub keep_alive: Nanos,
}

impl Default for WebLimits {
    /// A 1 MiB body, 1024 open exchanges, 4096 open gateway requests, 1 MiB
    /// WebSocket messages and a keep-alive every 15 seconds.
    fn default() -> WebLimits {
        WebLimits {
            max_body: 1024 * 1024,
            max_exchanges: 1024,
            max_requests: 4096,
            max_ws_message: ws::DEFAULT_MAX_MESSAGE,
            keep_alive: 15 * SECOND,
        }
    }
}

/// The most an event stream holds of the events pushed before its response
/// begins, in bytes, unless [`GatewayHandler::with_max_pending_events`]
/// says otherwise: a quarter of what a carrier holds unsent.
const MAX_PENDING_EVENTS: usize = 256 * 1024;

/// The response to a request for a WebSocket resource that did not ask to
/// open a WebSocket.
///
/// Over HTTP/1.1 that is 426 with `upgrade: websocket`. HTTP/2 and HTTP/3
/// have no upgrade, so there it is 405 with `allow: CONNECT`.
pub fn upgrade_required(version: Version) -> HttpResponse {
    if version == Version::H1 {
        error_response(426, "upgraderequired", "this resource is a WebSocket")
            .header("upgrade", "websocket")
            .header("connection", "Upgrade")
    } else {
        error_response(
            405,
            "methodnotallowed",
            "this resource is a WebSocket: open it with an extended CONNECT",
        )
        .header("allow", "CONNECT")
    }
}

/// Where the replies to one open gateway request go.
#[derive(Copy, Clone, Debug)]
struct Route {
    /// The exchange that opened the request.
    stream: u64,
    /// The id a WebSocket session knows the request by. Unused otherwise.
    local: RequestId,
}

/// What an exchange remembers of the request that began it.
struct Origin {
    /// The HTTP version it arrived over.
    version: Version,
    /// Its HTTP method.
    method: Bytes,
    /// Its path.
    path: Bytes,
    /// Whether it arrived as early data.
    early: bool,
    /// The fields of a WebSocket opening handshake, if it asked for one.
    handshake: Option<Handshake>,
    /// The length of its body.
    body: usize,
    /// What the exchange has charged to the memory budget: the body and
    /// what the binding holds, while a step waits on the gateway.
    charge: Charge,
    /// Whether a step has waited on the gateway: after that, a step the
    /// budget cannot hold is the binding's to answer.
    waited: bool,
    /// Whether the request sent `zr-promise` or `zr-point`, asking for
    /// `zr-promise`, `zr-durable-through`, and `~<incarnation>` suffixes in the
    /// response.
    wants_promise: bool,
    /// What the gateway's checks decided of the caller at the head, if they
    /// judged it there, for what the request sends (see
    /// [`Dispatch::judge_head`]).
    head: Option<SharedCredential>,
}

/// The fields of a WebSocket opening handshake.
struct Handshake {
    /// Whether the client named version 13. `None` if it named no version.
    version_13: Option<bool>,
    /// The `sec-websocket-key`, if there is exactly one and it is valid.
    key: Option<String>,
    /// The values of the `sec-websocket-protocol` fields.
    protocols: Vec<Bytes>,
}

impl Origin {
    fn of(request: &HttpRequest) -> Origin {
        let handshake = request.wants_websocket().then(|| {
            let mut versions = request.headers.get_all("sec-websocket-version");
            let version_13 = match (versions.next(), versions.next()) {
                (None, _) => None,
                (Some(version), None) => Some(version.trim_ascii() == b"13"),
                (Some(_), Some(_)) => Some(false),
            };
            let mut keys = request.headers.get_all("sec-websocket-key");
            let key = match (keys.next(), keys.next()) {
                (Some(key), None) => std::str::from_utf8(key)
                    .ok()
                    .map(str::trim)
                    .filter(|key| ws::is_valid_key(key))
                    .map(str::to_string),
                _ => None,
            };
            let protocols = request
                .headers
                .get_all("sec-websocket-protocol")
                .cloned()
                .collect();
            Handshake {
                version_13,
                key,
                protocols,
            }
        });
        let wants_promise = request.headers.get("zr-promise").is_some()
            || request.headers.get("zr-point").is_some();
        Origin {
            version: request.version,
            method: request.method.clone(),
            path: request.path.clone(),
            early: request.early,
            handshake,
            body: request.body.len(),
            charge: Charge::new(),
            waited: false,
            wants_promise,
            head: None,
        }
    }
}

/// Attaches `zr-promise`, `zr-durable-through`, and a trailing `~<incarnation>`
/// on `zr-position` when a request asked for promise metadata.
fn apply_promise_headers(
    response: &mut HttpResponse,
    position: Position,
    promised: Option<Promised>,
) {
    let incarnation = promised.map_or(0, |p| p.incarnation);
    let durable_through = promised.map_or(position.lsn, |p| p.durable_through);
    let reached = if position.lsn > durable_through {
        "replicated"
    } else {
        "durable"
    };
    response.headers.set("zr-promise", reached);
    response.headers.set(
        "zr-durable-through",
        format!("{}:{}", position.partition, durable_through.0),
    );
    if let Some(existing) = response.headers.get("zr-position").cloned()
        && !existing.contains(&b'~')
    {
        let mut updated = Vec::with_capacity(existing.len() + 11);
        updated.extend_from_slice(&existing);
        sse::write_incarnation_suffix(incarnation, &mut updated);
        response.headers.set("zr-position", updated);
    }
}

/// Formats a refusal for an event stream according to whether any of its
/// opening subscribe messages carried a `~<incarnation>` suffix.
fn event_refusal(refusal: &Refusal, allow_promise_refusal: bool) -> HttpResponse {
    if allow_promise_refusal {
        promise_refusal_response(refusal)
    } else {
        non_promise_refusal_response(refusal)
    }
}

/// Decides a WebSocket opening handshake: the response that accepts the
/// tunnel, or the response that turns the request down.
fn accept(origin: &Origin, subprotocol: Option<&str>) -> Result<HttpResponse, HttpResponse> {
    let h1 = origin.version == Version::H1;
    let Some(handshake) = &origin.handshake else {
        return Err(upgrade_required(origin.version));
    };
    if origin.early {
        // Nothing says which of the frames that follow were early data too,
        // so the client is asked to come back when the handshake is done.
        return Err(error_response(
            425,
            "tooearly",
            "a WebSocket cannot be opened in early data",
        ));
    }
    // RFC 8441 leaves the version field in place for HTTP/2, but clients
    // that leave it out there are let in; over HTTP/1.1 it is required.
    if !handshake.version_13.unwrap_or(!h1) {
        let detail = "only version 13 of the WebSocket protocol is supported";
        let response = if h1 {
            error_response(426, "upgraderequired", detail)
                .header("upgrade", "websocket")
                .header("connection", "Upgrade")
        } else {
            error_response(400, "badmessage", detail)
        };
        return Err(response.header("sec-websocket-version", "13"));
    }
    let mut response = if h1 {
        let Some(key) = &handshake.key else {
            return Err(error_response(
                400,
                "badmessage",
                "sec-websocket-key must be one 16-byte value in base64",
            ));
        };
        HttpResponse::new(101)
            .header("upgrade", "websocket")
            .header("connection", "Upgrade")
            .header("sec-websocket-accept", ws::accept_key(key))
    } else {
        HttpResponse::new(200)
    };
    if let Some(name) = subprotocol {
        let offered = handshake
            .protocols
            .iter()
            .flat_map(|value| value.split(|&b| b == b','))
            .any(|offer| offer.trim_ascii() == name.as_bytes());
        if offered {
            response = response.header("sec-websocket-protocol", name.to_string());
        }
    }
    Ok(response)
}

/// A subscription the handler has to end when its exchange goes away.
struct Subscription {
    /// The key subscribed to.
    key: Bytes,
    /// The credential the subscribe carried, sent again with the
    /// unsubscribe.
    credential: Bytes,
    /// Whether an unsubscribe is already on its way.
    ending: bool,
}

impl Subscription {
    fn of(message: &Message) -> Subscription {
        Subscription {
            key: message.key.clone(),
            credential: message.credential.clone(),
            ending: false,
        }
    }

    /// The message that ends the subscription opened with `request`.
    fn end(&self, request: RequestId) -> Message {
        Message::unsubscribe(request, self.key.clone()).with_credential(self.credential.clone())
    }
}

/// Ends a subscription nobody waits on any more, because its exchange has
/// gone. If the unsubscribe is refused, as when the partition's queue is
/// full, the subscription is let go of without an answer instead, so it does
/// not live on until the connection closes. Returns whether the gateway took
/// the unsubscribe.
fn end_subscription(
    gateway: &mut dyn Dispatch,
    subscription: &Subscription,
    request: RequestId,
) -> bool {
    if gateway.submit(subscription.end(request)).is_err() {
        gateway.drop_subscription(request);
        return false;
    }
    true
}

/// Whether an event id may be sent: one that is empty or too long is not.
fn sendable(id: &[u8]) -> bool {
    !id.is_empty() && id.len() <= MAX_EVENT_ID
}

/// The floor `floors` names for `partition`, if any.
fn floor_of(floors: &[Position], partition: u32) -> Option<Position> {
    floors
        .binary_search_by_key(&partition, |floor| floor.partition)
        .ok()
        .map(|at| floors[at])
}

/// An exchange that is waiting for the reply to a step of its binding.
struct Call {
    binding: Arc<dyn HttpBinding>,
    state: State,
    /// The gateway request the reply will carry.
    request: RequestId,
    origin: Origin,
    /// Set if the step submitted a subscribe, so that a subscription the
    /// binding has no way to keep is ended again.
    subscription: Option<Subscription>,
}

/// One subscription of an event stream.
struct Feed {
    /// The gateway request of its subscribe. `None` while it waits to be
    /// made again.
    request: Option<RequestId>,
    subscription: Subscription,
    /// Whether its subscribe has been answered.
    answered: bool,
    /// Whether it asked to resume after a position and nothing has been
    /// pushed for it since.
    resuming: bool,
    /// Whether the gateway holds it, so that the stream has to end it: not
    /// once it has fallen behind or been refused, which end it there.
    held: bool,
    /// Whether it starts from now and is to be rewound to the floor of its
    /// partition, once its first answer says which partition that is.
    floor: bool,
    /// The gateway request it had before, whose unsubscribe is on its way:
    /// what still comes for it is dropped, and once it has ended the
    /// subscription may be made again.
    ending: Option<RequestId>,
    /// Where it is to be made again after, if it is.
    again: Option<Again>,
    /// Whether at least one push has been delivered since the last
    /// `Subscribed`, for attaching terminal ids to immediate `lagged` events.
    pushed: bool,
    /// Pre-encoded `@<run>` suffix from the last `Subscribed`, copied onto
    /// every event id on an unfiltered single-subscription stream.
    run_tag: [u8; sse::MAX_RUN_TAG_LEN],
    /// Valid prefix length in `run_tag`.
    run_tag_len: u8,
    /// Read point requested when the feed was opened, preserved on resubscribe.
    promise: Option<Promise>,
    /// Last incarnation observed for this feed when promise tracking is active.
    incarnation: Option<u32>,
}

/// A subscription of an event stream that is to be made again after a
/// position, under a new gateway request, once the one it had has ended.
#[derive(Clone, Copy, Debug)]
struct Again {
    /// The position it resumes after.
    after: Position,
    /// Whether it was rewound to a floor: it is made again as soon as it
    /// may be, as one that resumes. Otherwise it waits for the response to
    /// begin.
    rewind: bool,
}

/// What a reply for an event stream came to.
struct Settled {
    /// Whether an event other than a ping goes out, after which the
    /// stream's next ping is counted from now.
    fresh: bool,
    /// Whether the stream ends.
    over: bool,
    /// The answer to the request, if the stream ends before its response
    /// has begun.
    failure: Option<HttpResponse>,
}

/// Subscriptions streamed as one response of server-sent events.
struct Events {
    /// The stream of the exchange.
    exchange: u64,
    /// The subscriptions, in the order the binding gave them.
    feeds: Vec<Feed>,
    /// How far each subscription has got, beside `feeds`: the position its
    /// subscribe was answered with, then that of each push.
    at: Vec<Option<Position>>,
    /// How many subscribes have not been answered. The response begins
    /// once none is left, or as the stream ends.
    waiting: usize,
    /// Whether the response has begun.
    started: bool,
    /// The events written before the response began, which go out with
    /// its head: at most [`GatewayHandler::with_max_pending_events`] bytes.
    pending: Vec<u8>,
    /// What `pending` has charged to the memory budget.
    charge: Charge,
    /// What the binding asked the stream to send.
    stream: EventStream,
    /// When the next ping is due, for a stream that pings. `None` until
    /// `tick` has told the time since the response began or since the last
    /// event that was not a ping went out.
    ping_at: Option<Nanos>,
    /// Whether the opening request carried `zr-promise` or `zr-point`.
    wants_promise: bool,
    /// Whether any opening subscribe message carried `after_incarnation`.
    allow_promise_refusal: bool,
    /// Position and promise wrapper captured before the SSE head is flushed.
    head_promise: Option<(Position, Option<Promised>)>,
}

impl Events {
    /// Counts the subscribe of subscription `index` answered, if it was
    /// not yet.
    fn answered(&mut self, index: usize) {
        let feed = &mut self.feeds[index];
        if !feed.answered {
            feed.answered = true;
            self.waiting -= 1;
        }
    }

    /// Whether the stream pings once it has begun.
    fn pings(&self) -> bool {
        self.started && self.stream.ping.is_some()
    }
}

/// An open WebSocket.
struct Socket {
    socket: ServerSocket,
    /// What the socket holds of a message that has not all arrived,
    /// charged to the server's memory budget (D213, D242).
    charge: Charge,
    session: Box<dyn WsSession>,
    /// The gateway request behind each request the session has open, by the
    /// session's own id.
    open: BTreeMap<RequestId, RequestId>,
    /// The subscriptions the session has open, by gateway request.
    subscriptions: BTreeMap<RequestId, Subscription>,
    /// When the first ping went out that the client has sent nothing
    /// since. `None` while it has been heard from since the last ping.
    unanswered: Option<Nanos>,
    /// Shared tally incremented when this socket drops, so a panic while the
    /// exchange is temporarily removed from `exchanges` still accounts for
    /// closing it.
    tally: Option<Arc<WebTally>>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Some(tally) = &self.tally {
            WebTally::add(&tally.closed, 1);
        }
    }
}

/// One open exchange.
enum Exchange {
    Call(Box<Call>),
    Events(Box<Events>),
    Socket(Box<Socket>),
}

/// Charges the memory budget for what an exchange holds while the step
/// whose state is `state` waits on the gateway: the request's body and what
/// the binding says the state keeps. When that does not fit, the charge is
/// left as it was and the step is refused, as [`hold`] says.
fn charge(
    binding: &dyn HttpBinding,
    state: &State,
    origin: &mut Origin,
    gateway: &dyn Dispatch,
) -> Result<(), Refusal> {
    let bytes = origin.body.saturating_add(binding.held(state));
    hold(origin, bytes, gateway)
}

/// Makes what an exchange has charged to the memory budget `bytes`. When
/// that does not fit, the charge is left as it was, and the refusal is as
/// too large, with no time to try again after, where `bytes` is more than
/// all the budget allows (of a connection's share, its ceiling), which no
/// wait would make room for; and otherwise as overloaded, to be tried again
/// in a second.
fn hold(origin: &mut Origin, bytes: usize, gateway: &dyn Dispatch) -> Result<(), Refusal> {
    let budget = gateway.budget();
    if origin.charge.hold(budget, bytes) {
        Ok(())
    } else if budget.limit().is_some_and(|limit| bytes > limit) {
        Err(Refusal::new(RefusalCode::TooLarge, TOO_LARGE_FOR_SHARE))
    } else {
        let mut refusal = Refusal::overloaded(1000);
        refusal.detail = SHORT_OF_MEMORY.to_string();
        Err(refusal)
    }
}

/// The answer to a request refused as a whole before any step has waited:
/// [`HttpBinding::over_share`] when the refusal is for exceeding the whole
/// share, else [`HttpBinding::refused`] or the HTTP layer's own.
fn whole_refused_for(
    binding: &dyn HttpBinding,
    head: &HttpRequest,
    refusal: &Refusal,
) -> HttpResponse {
    if refusal.code == RefusalCode::TooLarge
        && let Some(response) = binding.over_share(head)
    {
        return response;
    }
    binding
        .refused(head, refusal)
        .unwrap_or_else(|| refusal_response(refusal))
}

/// The answer to a request whose first step the memory budget cannot hold,
/// as its binding gives it or else the HTTP layer's own. The request is the
/// binding's by then, so the head it is shown carries its version, method,
/// path and whether it was early data.
fn whole_refused(binding: &dyn HttpBinding, origin: &Origin, refusal: &Refusal) -> HttpResponse {
    let mut head = HttpRequest::new(origin.version, "", "");
    head.method = origin.method.clone();
    head.path = origin.path.clone();
    head.early = origin.early;
    whole_refused_for(binding, &head, refusal)
}

/// The refusal for a full table.
fn too_many() -> Refusal {
    let mut refusal = Refusal::overloaded(1000);
    refusal.detail = "too many requests are open on this connection".to_string();
    refusal
}

/// What the WebSockets of the handlers that share it have done, for
/// whoever reports on them, such as a server's metrics (D453).
///
/// A handler counts into a tally only once it has been given one, with
/// [`GatewayHandler::with_tally`]. Each count is exact, but they are kept
/// apart, so two read one after the other may be from different moments.
#[derive(Debug, Default)]
pub struct WebTally {
    opened: AtomicU64,
    closed: AtomicU64,
    requests: AtomicU64,
    checked: AtomicU64,
}

impl WebTally {
    /// A tally with nothing counted.
    pub fn new() -> WebTally {
        WebTally::default()
    }

    /// WebSockets opened.
    pub fn opened(&self) -> u64 {
        self.opened.load(Ordering::Relaxed)
    }

    /// WebSockets that have ended: closed by either end, or gone with their
    /// stream or their connection.
    pub fn closed(&self) -> u64 {
        self.closed.load(Ordering::Relaxed)
    }

    /// WebSockets open now.
    pub fn open(&self) -> u64 {
        self.opened().saturating_sub(self.closed())
    }

    /// Messages the gateway took from WebSocket sessions, and the
    /// unsubscribes it took for the subscriptions a WebSocket still held
    /// when it ended. What the gateway refused is not counted.
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// Requests checked against the hosts and origins the listener lets
    /// in.
    pub fn checked(&self) -> u64 {
        self.checked.load(Ordering::Relaxed)
    }

    fn add(count: &AtomicU64, n: u64) {
        if n > 0 {
            count.fetch_add(n, Ordering::Relaxed);
        }
    }
}

/// Handles the HTTP requests of one connection by running bindings against
/// the gateway.
///
/// It works unchanged under HTTP/1.1, HTTP/2 and HTTP/3: the framing layer
/// is the only thing that differs.
pub struct GatewayHandler {
    router: Arc<Router>,
    limits: WebLimits,
    conn: ConnInfo,
    /// The last gateway request id handed out.
    last_request: RequestId,
    /// Where the replies to each open gateway request go.
    requests: BTreeMap<RequestId, Route>,
    /// The open exchanges, by stream.
    exchanges: BTreeMap<u64, Exchange>,
    /// How many of the open exchanges are event streams or WebSockets.
    long_lived: usize,
    /// When the next keep-alive is due. `None` until `tick` has been told
    /// the time since the first long-lived exchange opened.
    keep_alive_at: Option<Nanos>,
    /// No later than when the next ping of an event stream is due: zero
    /// when `tick` must learn the time for a stream, `None` when no stream
    /// pings. A stream that goes away can leave it early, which costs a
    /// call of `tick` and nothing else; it is never late.
    ping_at: Option<Nanos>,
    /// Where its WebSockets are counted, if anywhere.
    tally: Option<Arc<WebTally>>,
    /// The listener's origin policy. `None` for the default.
    policy: Option<Arc<OriginPolicy>>,
    /// Where the events of a push are written before they are copied out,
    /// kept from one push to the next so that a push allocates only the
    /// buffer its events go out in.
    scratch: Vec<u8>,
    /// Where the id of an event is written, kept the same way.
    ids: Vec<u8>,
    /// Where a stream's filter writes the data of an event anew, kept the
    /// same way.
    filtered: Vec<u8>,
    /// The most an event stream holds of the events pushed before its
    /// response begins, in bytes.
    max_pending_events: usize,
    /// The guaranteed least memory share a connection may receive, when
    /// connection shares vary by tenant or by load.
    min_share: Option<usize>,
    /// The binding found for each request whose head has been let in and
    /// whose body has not arrived yet, by stream, with the fingerprint of
    /// that head. At most [`WebLimits::max_exchanges`] of them.
    admitted: BTreeMap<u64, Admitted>,
    /// The key of the handler's fingerprints, its own.
    key: u64,
}

/// A request whose head was let in, and the binding found for it.
struct Admitted {
    binding: Arc<dyn HttpBinding>,
    /// The fingerprint of its head.
    print: u64,
    /// What the gateway's checks decided of its caller, if they judged it
    /// before its body was kept.
    head: Option<SharedCredential>,
    /// `(kind, name, key)` already judged by `gateway.judge` in `head()`, so
    /// `holding_body()` can skip re-judging the exact same head message.
    head_judged: Option<(Kind, Bytes, Bytes)>,
}

/// A fingerprint of all of `request` but its body, under `key`: two
/// requests that differ anywhere else get the same one only by chance, and
/// one that knows nothing of `key` cannot make them. It reads eight bytes
/// at a step and allocates nothing.
fn fingerprint(key: u64, request: &HttpRequest) -> u64 {
    let mut h = Mix(key);
    h.word(
        match request.version {
            Version::H1 => 1,
            Version::H2 => 2,
            Version::H3 => 3,
        } | (u64::from(request.early) << 8),
    );
    for part in [
        &request.method,
        &request.scheme,
        &request.authority,
        &request.path,
        &request.query,
        &request.protocol,
    ] {
        h.bytes(part);
    }
    h.word(request.headers.len() as u64);
    for (name, value) in request.headers.iter() {
        h.bytes(name);
        h.bytes(value);
    }
    h.finish()
}

/// The state of a [`fingerprint`].
struct Mix(u64);

impl Mix {
    /// Takes in one word: a step that is one to one for each state.
    fn word(&mut self, word: u64) {
        self.0 = (self.0 ^ word)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(31);
    }

    /// Takes in `bytes`, after their length, so that where one part ends
    /// and the next begins counts.
    fn bytes(&mut self, bytes: &[u8]) {
        self.word(bytes.len() as u64);
        let (words, rest) = bytes.as_chunks::<8>();
        for word in words {
            self.word(u64::from_le_bytes(*word));
        }
        if !rest.is_empty() {
            let mut eight = [0u8; 8];
            eight[..rest.len()].copy_from_slice(rest);
            self.word(u64::from_le_bytes(eight));
        }
    }

    fn finish(self) -> u64 {
        let h = self.0;
        (h ^ (h >> 29)).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ (h >> 32)
    }
}

/// The origin policy of a handler that was given none.
static SAME_ORIGIN: OriginPolicy = OriginPolicy::same_origin();

impl GatewayHandler {
    /// A handler for one connection, under the default origin policy,
    /// [`OriginPolicy::same_origin`].
    ///
    /// `conn` describes the connection; bindings are shown it with each
    /// request.
    pub fn new(router: Arc<Router>, limits: WebLimits, conn: ConnInfo) -> GatewayHandler {
        GatewayHandler {
            router,
            limits,
            conn,
            last_request: 0,
            requests: BTreeMap::new(),
            exchanges: BTreeMap::new(),
            long_lived: 0,
            keep_alive_at: None,
            ping_at: None,
            tally: None,
            policy: None,
            scratch: Vec::new(),
            ids: Vec::new(),
            filtered: Vec::new(),
            max_pending_events: MAX_PENDING_EVENTS,
            min_share: None,
            admitted: BTreeMap::new(),
            key: RandomState::new().hash_one(0x7a72_u64),
        }
    }

    /// Counts what the handler's WebSockets do in `tally`, from now on.
    pub fn with_tally(mut self, tally: Arc<WebTally>) -> GatewayHandler {
        self.tally = Some(tally);
        self
    }

    /// Checks the requests that follow against `policy`: the listener's,
    /// shared by its connections.
    pub fn with_policy(mut self, policy: Arc<OriginPolicy>) -> GatewayHandler {
        self.policy = Some(policy);
        self
    }

    /// Holds at most `bytes` of the events an event stream is pushed before
    /// its response begins, which are also charged to the memory budget;
    /// 256 KiB unless set. A subscription whose next push does not fit is
    /// ended and subscribed again after what was sent once the response has
    /// begun, so what it has still to catch up on waits in the log, not
    /// here.
    pub fn with_max_pending_events(mut self, bytes: usize) -> GatewayHandler {
        self.max_pending_events = bytes;
        self
    }

    /// Sets the guaranteed least share of the memory budget, in bytes, that
    /// a connection may receive when shares vary by tenant or by load.
    /// Bindings that advertise a request size limit stay within the lesser
    /// of this value and the connection's own budget limit.
    pub fn with_min_share(mut self, bytes: usize) -> GatewayHandler {
        self.min_share = Some(bytes);
        self
    }

    /// The guaranteed least share for a request against `budget`.
    fn least_share(&self, budget: &Budget) -> Option<usize> {
        match (self.min_share, budget.limit()) {
            (Some(min), Some(limit)) => Some(min.min(limit)),
            (Some(min), None) => Some(min),
            (None, limit) => limit,
        }
    }

    /// The origin policy requests are checked against.
    fn policy(&self) -> &OriginPolicy {
        self.policy.as_deref().unwrap_or(&SAME_ORIGIN)
    }

    /// Adds `n` to one of the tally's counts, if there is a tally.
    fn add_to_tally(&self, count: impl FnOnce(&WebTally) -> &AtomicU64, n: u64) {
        if let Some(tally) = &self.tally {
            WebTally::add(count(tally), n);
        }
    }

    /// The number of open exchanges: requests waiting for the gateway, event
    /// streams and WebSockets.
    pub fn open_exchanges(&self) -> usize {
        self.exchanges.len()
    }

    /// The number of gateway requests that are open on the connection.
    pub fn open_requests(&self) -> usize {
        self.requests.len()
    }

    /// The next gateway request id.
    fn next_request(&mut self) -> RequestId {
        loop {
            self.last_request = self.last_request.wrapping_add(1);
            if !self.requests.contains_key(&self.last_request) {
                return self.last_request;
            }
        }
    }

    /// Takes a gateway request id for an exchange that is about to wait on
    /// the gateway, if both tables have room.
    fn reserve(&mut self, stream: u64) -> Result<RequestId, Refusal> {
        if self.exchanges.len() >= self.limits.max_exchanges
            || self.requests.len() >= self.limits.max_requests
        {
            return Err(too_many());
        }
        let request = self.next_request();
        self.requests.insert(request, Route { stream, local: 0 });
        Ok(request)
    }

    fn remove_request(&mut self, request: RequestId) {
        self.requests.remove(&request);
        if self.requests.is_empty() {
            self.requests = BTreeMap::new();
        }
    }

    fn reclaim_exchanges_if_empty(&mut self) {
        if self.exchanges.is_empty() {
            self.exchanges = BTreeMap::new();
        }
    }

    fn remove_exchange(&mut self, stream: u64) -> Option<Exchange> {
        let removed = self.exchanges.remove(&stream);
        self.reclaim_exchanges_if_empty();
        removed
    }

    fn remove_admitted(&mut self, stream: u64) -> Option<Admitted> {
        let removed = self.admitted.remove(&stream);
        if self.admitted.is_empty() {
            self.admitted = BTreeMap::new();
        }
        removed
    }

    /// Counts one more event stream or WebSocket.
    fn long_lived_opened(&mut self) {
        self.long_lived += 1;
    }

    /// Counts one event stream or WebSocket less.
    fn long_lived_closed(&mut self) {
        self.long_lived = self.long_lived.saturating_sub(1);
        if self.long_lived == 0 {
            self.keep_alive_at = None;
            self.ping_at = None;
        }
    }

    /// Carries out a step of an exchange, and the steps that follow it for
    /// as long as each is over at once: the gateway refuses it, or judges
    /// it.
    fn advance(
        &mut self,
        stream: u64,
        binding: Arc<dyn HttpBinding>,
        mut step: Step,
        mut origin: Origin,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        for _ in 0..MAX_REFUSALS {
            let (state, asked) = match step {
                Step::Respond(response) => {
                    out.push(HttpOut::Response { stream, response });
                    return;
                }
                Step::Events {
                    messages,
                    stream: events,
                } => {
                    self.open_events(stream, messages, events, &origin, gateway, out);
                    return;
                }
                Step::WebSocket { session } => {
                    self.open_socket(stream, session, &origin, out);
                    return;
                }
                Step::Submit { mut message, state } => {
                    let held = charge(&*binding, &state, &mut origin, gateway);
                    if let Err(refusal) = held {
                        if !origin.waited {
                            out.push(HttpOut::Response {
                                stream,
                                response: whole_refused(&*binding, &origin, &refusal),
                            });
                            return;
                        }
                        if refusal.code == RefusalCode::TooLarge {
                            step = binding.resume_over_share(state, refusal);
                            continue;
                        }
                        step = binding.resume(state, Reply::Refused(refusal));
                        continue;
                    }
                    let asked = self.reserve(stream).and_then(|request| {
                        message.request = request;
                        message.early |= origin.early;
                        let subscription =
                            (message.kind == Kind::Subscribe).then(|| Subscription::of(&message));
                        let submitted = match origin.head.as_mut() {
                            Some(head) => gateway.submit_shared(message, head),
                            None => gateway.submit(message),
                        };
                        match submitted {
                            Ok(()) => Ok((request, subscription)),
                            Err(refusal) => {
                                self.remove_request(request);
                                Err(refusal)
                            }
                        }
                    });
                    (state, asked)
                }
                Step::Judge { mut message, state } => {
                    // Judged at once: no request id, nothing kept.
                    message.early |= origin.early;
                    let reply = match gateway.judge(message) {
                        Ok(()) => Reply::Signalled,
                        Err(refusal) => Reply::Refused(refusal),
                    };
                    step = binding.resume(state, reply);
                    continue;
                }
                Step::StoreBlob {
                    data,
                    credential,
                    state,
                } => {
                    let held = charge(&*binding, &state, &mut origin, gateway);
                    if let Err(refusal) = held {
                        if !origin.waited {
                            out.push(HttpOut::Response {
                                stream,
                                response: whole_refused(&*binding, &origin, &refusal),
                            });
                            return;
                        }
                        if refusal.code == RefusalCode::TooLarge {
                            step = binding.resume_over_share(state, refusal);
                            continue;
                        }
                        step = binding.resume(state, Reply::Refused(refusal));
                        continue;
                    }
                    let asked = self.reserve(stream).and_then(|request| {
                        let mut ask = Message::store_blob(request).with_credential(credential);
                        ask.key = binding.blob_key(&state);
                        ask.early = origin.early;
                        let stored = match origin.head.as_mut() {
                            Some(head) => gateway.store_blob_shared(ask, data, head),
                            None => gateway.store_blob(ask, data),
                        };
                        match stored {
                            Ok(()) => Ok((request, None)),
                            Err(refusal) => {
                                self.remove_request(request);
                                Err(refusal)
                            }
                        }
                    });
                    (state, asked)
                }
                Step::LoadBlob {
                    blob,
                    credential,
                    state,
                } => {
                    let held = charge(&*binding, &state, &mut origin, gateway);
                    if let Err(refusal) = held {
                        if !origin.waited {
                            out.push(HttpOut::Response {
                                stream,
                                response: whole_refused(&*binding, &origin, &refusal),
                            });
                            return;
                        }
                        if refusal.code == RefusalCode::TooLarge {
                            step = binding.resume_over_share(state, refusal);
                            continue;
                        }
                        step = binding.resume(state, Reply::Refused(refusal));
                        continue;
                    }
                    let asked = self.reserve(stream).and_then(|request| {
                        let mut ask = Message::load_blob(request).with_credential(credential);
                        ask.key = binding.blob_key(&state);
                        ask.early = origin.early;
                        match gateway.load_blob(ask, blob) {
                            Ok(()) => Ok((request, None)),
                            Err(refusal) => {
                                self.remove_request(request);
                                Err(refusal)
                            }
                        }
                    });
                    (state, asked)
                }
            };
            match asked {
                Ok((request, subscription)) => {
                    origin.waited = true;
                    let call = Call {
                        binding,
                        state,
                        request,
                        origin,
                        subscription,
                    };
                    self.exchanges
                        .insert(stream, Exchange::Call(Box::new(call)));
                    return;
                }
                Err(refusal) => step = binding.resume(state, Reply::Refused(refusal)),
            }
        }
        let response = error_response(
            500,
            "internal",
            "the request was given up after too many refusals in a row",
        );
        out.push(HttpOut::Response { stream, response });
    }

    /// Opens the subscription behind an event stream.
    fn open_events(
        &mut self,
        stream: u64,
        messages: Vec<Message>,
        events: EventStream,
        origin: &Origin,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        if messages
            .iter()
            .any(|message| message.kind != Kind::Subscribe)
        {
            let detail = "an event stream needs a subscription";
            let response = error_response(500, "internal", detail);
            out.push(HttpOut::Response { stream, response });
            return;
        }
        let allow_promise_refusal = messages
            .iter()
            .any(|message| message.after_incarnation.is_some());
        let mut feeds = Vec::with_capacity(messages.len());
        // Where each subscription starts: after the position it resumes
        // after, if it does, until a push says otherwise.
        let mut at = Vec::with_capacity(messages.len());
        let mut refused = None;
        let floors = !events.floors.is_empty();
        for mut message in messages {
            let asked = self.reserve(stream).and_then(|request| {
                message.request = request;
                message.early |= origin.early;
                let after = message.after_position();
                let promise = message.promise;
                let incarnation = message.after_incarnation;
                let subscription = Subscription::of(&message);
                match gateway.submit(message) {
                    Ok(()) => Ok((
                        Feed {
                            request: Some(request),
                            subscription,
                            answered: false,
                            resuming: after.is_some(),
                            held: true,
                            floor: floors && after.is_none(),
                            ending: None,
                            again: None,
                            pushed: false,
                            run_tag: [0u8; sse::MAX_RUN_TAG_LEN],
                            run_tag_len: 0,
                            promise,
                            incarnation,
                        },
                        after,
                    )),
                    Err(refusal) => {
                        self.requests.remove(&request);
                        Err(refusal)
                    }
                }
            });
            match asked {
                Ok((feed, after)) => {
                    feeds.push(feed);
                    at.push(after);
                }
                Err(refusal) => {
                    refused = Some(refusal);
                    break;
                }
            }
        }
        if let Some(refusal) = refused {
            // The subscriptions opened so far are ended again: the request
            // is answered with the refusal.
            self.end_feeds(&feeds, gateway);
            out.push(HttpOut::Response {
                stream,
                response: event_refusal(&refusal, allow_promise_refusal),
            });
            return;
        }
        let waiting = feeds.len();
        let mut events = Events {
            exchange: stream,
            at,
            feeds,
            waiting,
            started: false,
            pending: Vec::new(),
            charge: Charge::new(),
            stream: events,
            ping_at: None,
            wants_promise: origin.wants_promise,
            allow_promise_refusal,
            head_promise: None,
        };
        if waiting == 0 {
            // Nothing to wait for: the stream begins, and only pings.
            events.started = true;
            out.push(HttpOut::Head {
                stream,
                response: sse::response_head(),
            });
            if events.pings() {
                self.ping_at = Some(0);
            }
        }
        self.exchanges
            .insert(stream, Exchange::Events(Box::new(events)));
        self.long_lived_opened();
    }

    /// Forgets the gateway requests of an event stream's subscriptions and
    /// ends those the gateway still holds.
    fn end_feeds(&mut self, feeds: &[Feed], gateway: &mut dyn Dispatch) {
        for feed in feeds {
            if let Some(ending) = feed.ending {
                self.remove_request(ending);
            }
            let Some(request) = feed.request else {
                continue;
            };
            self.remove_request(request);
            if feed.held {
                end_subscription(gateway, &feed.subscription, request);
            }
        }
    }

    /// Subscribes an event stream's subscription again from now on, under a
    /// new gateway request: one that fell behind, or whose position was
    /// refused, as it resumed. A refusal leaves it with no request.
    fn subscribe_again(
        &mut self,
        stream: u64,
        feed: &mut Feed,
        gateway: &mut dyn Dispatch,
    ) -> Result<(), Refusal> {
        self.resubscribe(stream, feed, None, None, gateway)?;
        feed.resuming = false;
        Ok(())
    }

    /// Subscribes an event stream's subscription again under a new gateway
    /// request, after `after` or from now on. A refusal leaves it with no
    /// request.
    fn resubscribe(
        &mut self,
        stream: u64,
        feed: &mut Feed,
        after: Option<Position>,
        after_incarnation: Option<u32>,
        gateway: &mut dyn Dispatch,
    ) -> Result<(), Refusal> {
        if let Some(request) = feed.request.take() {
            self.remove_request(request);
        }
        let request = self.reserve(stream)?;
        let mut message = Message::subscribe(request, feed.subscription.key.clone())
            .with_credential(feed.subscription.credential.clone());
        message.after = after.map(zr_gateway::After::Position);
        message.after_incarnation = after.and(after_incarnation);
        message.promise = feed.promise;
        if let Err(refusal) = gateway.submit(message) {
            self.requests.remove(&request);
            return Err(refusal);
        }
        feed.request = Some(request);
        feed.held = true;
        Ok(())
    }

    /// Ends subscription `index` of an event stream for now, to be made
    /// again after `after`: at once if it is rewound to a floor, else once
    /// the response has begun, and either way not before the gateway has
    /// ended it, so that it never holds two subscriptions of the stream at
    /// once. If the unsubscribe is refused the subscription is let go of
    /// there and then. An error is the refusal of a subscription that could
    /// be made again at once.
    fn pause(
        &mut self,
        events: &mut Events,
        index: usize,
        again: Again,
        gateway: &mut dyn Dispatch,
    ) -> Result<(), Refusal> {
        let feed = &mut events.feeds[index];
        if let Some(request) = feed.request.take() {
            if feed.held && end_subscription(gateway, &feed.subscription, request) {
                feed.ending = Some(request);
            } else {
                self.remove_request(request);
            }
        }
        feed.held = false;
        feed.again = Some(again);
        events.at[index] = Some(again.after);
        self.again(events, index, gateway)
    }

    /// Makes subscription `index` of an event stream again, if it waits to
    /// be and may be now. An error is the refusal.
    fn again(
        &mut self,
        events: &mut Events,
        index: usize,
        gateway: &mut dyn Dispatch,
    ) -> Result<(), Refusal> {
        let (stream, started) = (events.exchange, events.started);
        let feed = &mut events.feeds[index];
        let Some(again) = feed
            .again
            .filter(|again| feed.ending.is_none() && (again.rewind || started))
        else {
            return Ok(());
        };
        feed.again = None;
        let after_incarnation = (!again.rewind).then_some(feed.incarnation).flatten();
        self.resubscribe(stream, feed, Some(again.after), after_incarnation, gateway)?;
        feed.resuming = again.rewind;
        Ok(())
    }

    /// Rewinds subscription `index` of an event stream to the floor of its
    /// partition, if it is to be rewound and `position`, its first answer,
    /// is past that floor. Returns whether it was. An error is the refusal
    /// of a subscription that could be made again at once.
    fn rewind(
        &mut self,
        events: &mut Events,
        index: usize,
        position: Position,
        gateway: &mut dyn Dispatch,
    ) -> Result<bool, Refusal> {
        if !std::mem::take(&mut events.feeds[index].floor) {
            return Ok(false);
        }
        let Some(floor) = floor_of(&events.stream.floors, position.partition)
            .filter(|floor| floor.lsn < position.lsn)
        else {
            return Ok(false);
        };
        let again = Again {
            after: floor,
            rewind: true,
        };
        self.pause(events, index, again, gateway)?;
        Ok(true)
    }

    /// Answers a WebSocket opening handshake and, if it is accepted, starts
    /// the tunnel.
    fn open_socket(
        &mut self,
        stream: u64,
        session: Box<dyn WsSession>,
        origin: &Origin,
        out: &mut Vec<HttpOut>,
    ) {
        let response = match accept(origin, session.subprotocol()) {
            Ok(response) => response,
            Err(response) => {
                out.push(HttpOut::Response { stream, response });
                return;
            }
        };
        if self.exchanges.len() >= self.limits.max_exchanges {
            out.push(HttpOut::Response {
                stream,
                response: refusal_response(&too_many()),
            });
            return;
        }
        out.push(HttpOut::Tunnel { stream, response });
        let socket = Socket {
            socket: ServerSocket::new(self.limits.max_ws_message),
            charge: Charge::new(),
            session,
            open: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            unanswered: None,
            tally: self.tally.clone(),
        };
        self.add_to_tally(|t| &t.opened, 1);
        self.exchanges
            .insert(stream, Exchange::Socket(Box::new(socket)));
        self.long_lived_opened();
    }

    /// Gives a waiting exchange the reply to its last step.
    fn call_reply(
        &mut self,
        stream: u64,
        call: Box<Call>,
        outbound: Outbound,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let Outbound {
            request,
            reply,
            promised,
        } = outbound;
        self.remove_request(request);
        if call.request != request {
            self.exchanges.insert(stream, Exchange::Call(call));
            return;
        }
        let Call {
            binding,
            state,
            origin,
            subscription,
            ..
        } = *call;
        if let Some(subscription) = subscription.filter(|_| !reply.is_final()) {
            // A step that is answered once cannot keep a subscription open.
            end_subscription(gateway, &subscription, request);
        }
        let reply_pos = reply.position();
        let mut step = binding.resume(state, reply);
        if origin.wants_promise
            && let Some(pos) = reply_pos
            && let Step::Respond(response) = &mut step
        {
            apply_promise_headers(response, pos, promised);
        }
        self.advance(stream, binding, step, origin, gateway, out);
    }

    /// Turns a reply for one subscription of an event stream into events.
    fn events_reply(
        &mut self,
        stream: u64,
        mut events: Box<Events>,
        outbound: Outbound,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let Outbound {
            request,
            reply,
            promised,
        } = outbound;
        // The events this reply makes, written into the handler's buffer,
        // which is kept from one push to the next.
        let mut data = std::mem::take(&mut self.scratch);
        data.clear();
        if let Some(index) = events
            .feeds
            .iter()
            .position(|feed| feed.ending == Some(request))
        {
            // A reply for the request a subscription had before it was
            // ended for now. Only its end counts: the subscription may be
            // made again.
            let mut over = false;
            if matches!(
                reply,
                Reply::Unsubscribed | Reply::Lagged { .. } | Reply::Refused(_)
            ) {
                self.remove_request(request);
                events.feeds[index].ending = None;
                over = self.again(&mut events, index, gateway).is_err();
            }
            let settled = Settled {
                fresh: false,
                over,
                failure: None,
            };
            self.settle_events(events, data, settled, gateway, out);
            return;
        }
        let Some(index) = events
            .feeds
            .iter()
            .position(|feed| feed.request == Some(request))
        else {
            self.scratch = data;
            self.exchanges.insert(stream, Exchange::Events(events));
            return;
        };
        // Whether an event other than a ping goes out, after which the
        // stream's next ping is counted from now.
        let mut fresh = false;
        // Whether the stream ends, and the answer to the request if it ends
        // before its response has begun.
        let mut over = false;
        let mut failure = None;
        let plain_marks = events.stream.filter.is_none() && events.feeds.len() == 1;
        match reply {
            Reply::Subscribed { mark } => {
                let position = mark.position();
                events.answered(index);
                if events.wants_promise && !events.started {
                    events.head_promise = Some((position, promised));
                }
                {
                    let feed = &mut events.feeds[index];
                    if events.wants_promise {
                        feed.incarnation = Some(promised.map_or(0, |p| p.incarnation));
                    } else if events.allow_promise_refusal
                        && let Some(p) = promised
                    {
                        feed.incarnation = Some(p.incarnation);
                    }
                    if !events.started {
                        feed.pushed = false;
                    }
                    feed.run_tag_len = match mark.run {
                        Some(run) if plain_marks => {
                            sse::encode_run_tag(run, &mut feed.run_tag) as u8
                        }
                        _ => 0,
                    };
                }
                match self.rewind(&mut events, index, position, gateway) {
                    // A subscription that resumes, or was pushed to
                    // already, has got as far as it says.
                    Ok(false) => {
                        events.at[index].get_or_insert(position);
                        if plain_marks && !events.started {
                            let mut id = std::mem::take(&mut self.ids);
                            id.clear();
                            let feed = &events.feeds[index];
                            let run_tag = &feed.run_tag[..usize::from(feed.run_tag_len)];
                            sse::write_place_id(
                                mark.place,
                                run_tag,
                                events.stream.event_ids,
                                &mut id,
                            );
                            if events.wants_promise {
                                sse::write_incarnation_suffix(
                                    feed.incarnation.unwrap_or(0),
                                    &mut id,
                                );
                            }
                            if sendable(&id) {
                                sse::id_only(&mut data, &id);
                            }
                            self.ids = id;
                        }
                    }
                    Ok(true) => {}
                    Err(_) => over = true,
                }
            }
            Reply::Push { place, body, .. } => {
                let position = place.position();
                // A push can come before the subscribe's answer, and
                // answers it as well. One past the floor a subscription is
                // rewound to comes again from there.
                events.answered(index);
                if events.wants_promise {
                    if !events.started {
                        events.head_promise = Some((position, promised));
                    }
                    events.feeds[index].incarnation = Some(promised.map_or(0, |p| p.incarnation));
                } else if events.allow_promise_refusal
                    && let Some(p) = promised
                {
                    events.feeds[index].incarnation = Some(p.incarnation);
                }
                match self.rewind(&mut events, index, position, gateway) {
                    Ok(false) => {
                        (fresh, over) =
                            self.push(&mut events, index, place, &body, &mut data, gateway);
                    }
                    Ok(true) => {}
                    Err(_) => over = true,
                }
            }
            Reply::Lagged { position, .. } => {
                // The gateway has let the subscription go.
                let feed = &mut events.feeds[index];
                let pushed = feed.pushed;
                feed.held = false;
                feed.floor = false;
                match events.stream.lagging {
                    Lagging::Resume if feed.resuming => {
                        // It fell behind as it caught up: it goes on from
                        // now, and a stream that has not begun waits for it
                        // again.
                        events.at[index] = None;
                        match self.subscribe_again(stream, feed, gateway) {
                            Ok(()) if !events.started && feed.answered => {
                                feed.answered = false;
                                events.waiting += 1;
                            }
                            Ok(()) => {}
                            Err(refusal) => {
                                over = true;
                                failure =
                                    Some(event_refusal(&refusal, events.allow_promise_refusal));
                            }
                        }
                    }
                    Lagging::Resume => over = true,
                    _ => {
                        if plain_marks && !pushed {
                            sse::lagged_terminal(&mut data, position);
                        } else {
                            sse::lagged(&mut data, position);
                        }
                        over = true;
                    }
                }
            }
            Reply::Refused(refusal) => {
                let feed = &mut events.feeds[index];
                feed.held = false;
                feed.floor = false;
                let again = events.stream.lagging == Lagging::Resume
                    && feed.resuming
                    && refusal.code == RefusalCode::BadMessage;
                let refusal = if again {
                    // A position it cannot resume after: it goes on from
                    // now, and its subscribe is still to be answered.
                    events.at[index] = None;
                    self.subscribe_again(stream, feed, gateway).err()
                } else {
                    Some(refusal)
                };
                if let Some(refusal) = refusal {
                    // No event tells of a refusal: a stream that has begun
                    // ends, and the client that reconnects is given the
                    // refusal as the status of its request.
                    events.answered(index);
                    over = true;
                    failure = Some(event_refusal(&refusal, events.allow_promise_refusal));
                }
            }
            _ => {
                events.feeds[index].held = false;
                over = true;
                let detail = "the subscription ended before it began";
                failure = Some(error_response(500, "internal", detail));
            }
        }
        let settled = Settled {
            fresh,
            over,
            failure,
        };
        self.settle_events(events, data, settled, gateway, out);
    }

    /// Writes the events for a push of subscription `index` of an event
    /// stream at `position` into `data`. Returns whether an event other
    /// than a ping was written, and whether the stream ends.
    ///
    /// Before the response begins, an event that would take what the stream
    /// holds past [`GatewayHandler::with_max_pending_events`], or past what
    /// the memory budget has room for, is not written: the subscription is
    /// ended for now, to be made again after the record before the push once
    /// the response has begun, and what it has still to catch up on waits in
    /// the log.
    fn push(
        &mut self,
        events: &mut Events,
        index: usize,
        place: Place,
        body: &[u8],
        data: &mut Vec<u8>,
        gateway: &mut dyn Dispatch,
    ) -> (bool, bool) {
        let position = place.position();
        events.at[index] = Some(position);
        events.feeds[index].resuming = false;
        events.feeds[index].pushed = true;
        let mut filtered = std::mem::take(&mut self.filtered);
        filtered.clear();
        let mut id = std::mem::take(&mut self.ids);
        id.clear();
        let sent = match &events.stream.filter {
            Some(filter) => filter.data(body, &mut filtered),
            None => Filtered::Send(body),
        };
        let written = match sent {
            Filtered::Skip => None,
            Filtered::Send(sent) => {
                match &events.stream.filter {
                    Some(filter) => filter.id(&events.at, &mut id),
                    None if events.feeds.len() == 1 => {
                        let feed = &events.feeds[index];
                        let run_tag = &feed.run_tag[..usize::from(feed.run_tag_len)];
                        sse::write_place_id(place, run_tag, events.stream.event_ids, &mut id);
                        if events.wants_promise {
                            sse::write_incarnation_suffix(feed.incarnation.unwrap_or(0), &mut id);
                        }
                    }
                    None => event_id(&events.at, &mut id),
                }
                if sendable(&id) {
                    sse::push_with_id(data, &id, &events.stream.name, sent);
                } else {
                    sse::push_without_id(data, &events.stream.name, sent);
                }
                Some(events.stream.once)
            }
            Filtered::End => {
                if let Some(filter) = &events.stream.filter {
                    filter.end_id(&events.at, &mut id);
                }
                // An id the client cannot be given is sent empty, so that
                // it reconnects with none rather than meet the push again.
                if !sendable(&id) {
                    id.clear();
                }
                sse::id_only(data, &id);
                Some(true)
            }
        };
        self.filtered = filtered;
        self.ids = id;
        let Some(ends) = written else {
            return (false, false);
        };
        if events.started || ends {
            return (true, ends);
        }
        let held = events.pending.len() + data.len();
        if held <= self.max_pending_events && events.charge.hold(gateway.budget(), held) {
            return (true, false);
        }
        data.clear();
        // The items of the push's record that went out already go again:
        // a subscription resumes only after a whole record.
        let Some(lsn) = position.lsn.0.checked_sub(1) else {
            return (false, true);
        };
        let again = Again {
            after: Position {
                partition: position.partition,
                lsn: Lsn(lsn),
            },
            rewind: false,
        };
        let over = self.pause(events, index, again, gateway).is_err();
        (false, over)
    }

    /// Sends what a reply for an event stream made and keeps the stream or,
    /// if it is `over`, lets go of it. Before the response begins, events
    /// wait for it, and it begins once no subscribe is left unanswered or
    /// as the stream ends; a `failure` is then the answer to the request.
    /// As it begins, the subscriptions ended for now are made again, and
    /// the stream ends if one cannot be.
    fn settle_events(
        &mut self,
        mut events: Box<Events>,
        data: Vec<u8>,
        settled: Settled,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let stream = events.exchange;
        let Settled {
            mut fresh,
            mut over,
            failure,
        } = settled;
        match failure {
            // Nothing has been sent yet, so the failure can still be an
            // ordinary response.
            Some(response) if !events.started => {
                out.push(HttpOut::Response { stream, response });
            }
            _ => {
                if events.started {
                    if !data.is_empty() {
                        out.push(HttpOut::Data {
                            stream,
                            data: Bytes::copy_from_slice(&data),
                        });
                    }
                } else {
                    events.pending.extend_from_slice(&data);
                    if events.waiting == 0 || over {
                        events.started = true;
                        fresh = true;
                        let body = std::mem::take(&mut events.pending);
                        events.charge.shrink(0);
                        let mut response = sse::response_head().body(body);
                        if events.wants_promise
                            && let Some((position, promised)) = events.head_promise
                        {
                            apply_promise_headers(&mut response, position, promised);
                        }
                        out.push(HttpOut::Head { stream, response });
                        for index in 0..events.feeds.len() {
                            if over {
                                break;
                            }
                            over = self.again(&mut events, index, gateway).is_err();
                        }
                    }
                }
                if over {
                    out.push(HttpOut::End { stream });
                }
            }
        }
        self.scratch = data;
        if over {
            self.end_feeds(&events.feeds, gateway);
            self.long_lived_closed();
        } else {
            if fresh && events.pings() {
                events.ping_at = None;
                self.ping_at = Some(0);
            }
            self.exchanges.insert(stream, Exchange::Events(events));
        }
    }

    /// Gives a WebSocket session a reply or a push for one of its requests.
    #[allow(clippy::too_many_arguments)]
    fn socket_reply(
        &mut self,
        stream: u64,
        mut socket: Box<Socket>,
        request: RequestId,
        local: RequestId,
        reply: Reply,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        if reply.is_final() {
            self.remove_request(request);
            socket.open.remove(&local);
            if socket.open.is_empty() {
                socket.open = BTreeMap::new();
            }
            socket.subscriptions.remove(&request);
            if socket.subscriptions.is_empty() {
                socket.subscriptions = BTreeMap::new();
            }
        }
        let mut actions = Vec::new();
        let (_, shared_frame) = if !socket.socket.close_sent() {
            crate::shared_frame::with_shared_push_slot(|| {
                socket.session.on_outbound(
                    Outbound {
                        request: local,
                        reply,
                        promised: None,
                    },
                    &mut actions,
                );
            })
        } else {
            socket.session.on_outbound(
                Outbound {
                    request: local,
                    reply,
                    promised: None,
                },
                &mut actions,
            );
            ((), None)
        };
        if let Some(frame) = shared_frame
            && actions.is_empty()
        {
            out.push(HttpOut::Data {
                stream,
                data: Bytes::from_owner(frame),
            });
            self.exchanges.insert(stream, Exchange::Socket(socket));
            return;
        }
        let mut frames = Vec::new();
        let closed = self.perform(stream, &mut socket, actions, gateway, &mut frames);
        self.settle_socket(stream, socket, frames, closed, gateway, out);
        self.reclaim_exchanges_if_empty();
    }

    /// Carries out what a WebSocket session asked for. Frames for the client
    /// are appended to `frames`. Returns true if the WebSocket was closed.
    fn perform(
        &mut self,
        stream: u64,
        socket: &mut Socket,
        actions: Vec<WsAction>,
        gateway: &mut dyn Dispatch,
        frames: &mut Vec<u8>,
    ) -> bool {
        let mut queue: VecDeque<WsAction> = actions.into();
        let mut answers = Vec::new();
        let mut refusals = 0;
        while let Some(action) = queue.pop_front() {
            match action {
                WsAction::Send { data, binary } => {
                    if !binary && std::str::from_utf8(&data).is_err() {
                        let reason = "the server produced text that is not UTF-8";
                        socket
                            .socket
                            .close(ws::close::INTERNAL_ERROR, reason, frames);
                        return true;
                    }
                    socket.socket.send(&data, binary, frames);
                }
                WsAction::Close { code, reason } => {
                    socket.socket.close(code, &reason, frames);
                    return true;
                }
                WsAction::Submit(message) => {
                    let local = message.request;
                    let Err(refusal) = self.submit_for(stream, socket, message, gateway) else {
                        continue;
                    };
                    if refusal.code == RefusalCode::Overloaded
                        && refusal.detail == "ingress queue overloaded"
                    {
                        socket
                            .socket
                            .close(ws::close::TRY_AGAIN_LATER, "overloaded", frames);
                        return true;
                    }
                    refusals += 1;
                    if refusals > MAX_REFUSALS {
                        let reason = "too many refused requests";
                        socket
                            .socket
                            .close(ws::close::INTERNAL_ERROR, reason, frames);
                        return true;
                    }
                    // The session hears of the refusal at once, and what it
                    // asks for in return is done before anything else.
                    let refused = Outbound {
                        request: local,
                        reply: Reply::Refused(refusal),
                        promised: None,
                    };
                    socket.session.on_outbound(refused, &mut answers);
                    for answer in answers.drain(..).rev() {
                        queue.push_front(answer);
                    }
                }
            }
        }
        false
    }

    /// Hands a WebSocket session's message to the gateway under a
    /// connection-wide request id. An error is the refusal the session is to
    /// be given at once.
    fn submit_for(
        &mut self,
        stream: u64,
        socket: &mut Socket,
        mut message: Message,
        gateway: &mut dyn Dispatch,
    ) -> Result<(), Refusal> {
        let local = message.request;
        if message.kind == Kind::Unsubscribe {
            // An unsubscribe names the subscribe it ends, so it travels
            // under that subscribe's id, and to the key that was subscribed.
            let found = socket.open.get(&local).and_then(|request| {
                socket
                    .subscriptions
                    .get_mut(request)
                    .map(|subscription| (*request, subscription))
            });
            let Some((request, subscription)) = found else {
                let detail = "no subscription is open with this request id";
                return Err(Refusal::new(RefusalCode::NotFound, detail));
            };
            message.request = request;
            message.key = subscription.key.clone();
            gateway.submit(message)?;
            subscription.ending = true;
            self.add_to_tally(|t| &t.requests, 1);
            return Ok(());
        }
        if socket.open.contains_key(&local) {
            let detail = "a request with this id is still open";
            return Err(Refusal::new(RefusalCode::BadMessage, detail));
        }
        if self.requests.len() >= self.limits.max_requests {
            return Err(too_many());
        }
        let request = self.next_request();
        message.request = request;
        let subscription = (message.kind == Kind::Subscribe).then(|| Subscription::of(&message));
        gateway.submit(message)?;
        self.add_to_tally(|t| &t.requests, 1);
        self.requests.insert(request, Route { stream, local });
        socket.open.insert(local, request);
        if let Some(subscription) = subscription {
            socket.subscriptions.insert(request, subscription);
        }
        Ok(())
    }

    /// Sends what a turn of a WebSocket produced, then keeps the WebSocket
    /// or, if it was closed, lets go of it.
    fn settle_socket(
        &mut self,
        stream: u64,
        socket: Box<Socket>,
        frames: Vec<u8>,
        closed: bool,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        if !frames.is_empty() {
            out.push(HttpOut::Data {
                stream,
                data: frames.into(),
            });
        }
        if closed {
            out.push(HttpOut::End { stream });
            self.release_socket(&socket, gateway);
        } else {
            self.exchanges.insert(stream, Exchange::Socket(socket));
        }
    }

    /// Sends the pings of the event streams that are due, counts the next
    /// ping of each stream that has just begun or sent an event from now,
    /// and notes when the first of them is due.
    fn ping(&mut self, now: Nanos, out: &mut Vec<HttpOut>) {
        let mut next: Option<Nanos> = None;
        for (&stream, exchange) in self.exchanges.iter_mut() {
            let Exchange::Events(events) = exchange else {
                continue;
            };
            let Some(ping) = events.stream.ping.as_ref().filter(|_| events.started) else {
                continue;
            };
            // A shorter interval than a second is taken as a second, so
            // that a stream cannot keep the connection busy with pings.
            let every = ping.every.max(SECOND);
            let at = match events.ping_at {
                Some(at) if now < at => at,
                Some(_) => {
                    let mut data = Vec::new();
                    sse::event(&mut data, None, &ping.name, &ping.data);
                    out.push(HttpOut::Data {
                        stream,
                        data: data.into(),
                    });
                    now.saturating_add(every)
                }
                None => now.saturating_add(every),
            };
            events.ping_at = Some(at);
            next = Some(next.map_or(at, |next| next.min(at)));
        }
        self.ping_at = next;
    }

    /// Forgets a WebSocket's open requests and ends its subscriptions.
    fn release_socket(&mut self, socket: &Socket, gateway: &mut dyn Dispatch) {
        let mut ended = 0;
        for (request, subscription) in &socket.subscriptions {
            if !subscription.ending && end_subscription(gateway, subscription, *request) {
                ended += 1;
            }
        }
        for request in socket.open.values() {
            self.remove_request(*request);
        }
        self.long_lived_closed();
        self.add_to_tally(|t| &t.requests, ended);
    }

    /// Takes a complete request, whose body `charge` may already hold, as
    /// the framing layer handed it over with the charge for it.
    fn take_request(
        &mut self,
        stream: u64,
        request: HttpRequest,
        charge: Charge,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        // The binding found for the request's head, if this is the request
        // whose head was let in on the stream, and what the checks decided
        // of its caller there.
        let (admitted, head) = match self.admitted(stream, &request) {
            Some(Admitted { binding, head, .. }) => (Some(binding), head),
            None => (None, None),
        };
        // A stream names one exchange. If a framing layer uses a name again,
        // the exchange that had it is over.
        if self.exchanges.contains_key(&stream) {
            self.stream_closed(stream, gateway);
        }
        let binding = match admitted {
            Some(binding) => binding,
            None => match self.admit(&request) {
                Ok(binding) => binding,
                Err(response) => {
                    out.push(HttpOut::Response { stream, response });
                    return;
                }
            },
        };
        // The body is held from here on, for as long as the request is in
        // hand, by the charge the framing layer handed over with it where
        // there is one. A request whose body cannot be held is turned away
        // as a whole, before the binding starts on it.
        let mut origin = Origin::of(&request);
        origin.charge = charge;
        origin.head = head;
        let body = origin.body;
        if body > 0
            && let Err(refusal) = hold(&mut origin, body, gateway)
        {
            let response = whole_refused_for(&*binding, &request, &refusal);
            out.push(HttpOut::Response { stream, response });
            return;
        }
        let step = binding.start_in(request, &self.conn, self.least_share(gateway.budget()));
        self.advance(stream, binding, step, origin, gateway, out);
    }

    /// Checks a request against the origin policy and finds its binding:
    /// the binding, or the answer that turns the request away. A `CONNECT`
    /// that does not ask for a WebSocket, a host the listener does not
    /// answer for, a page of an origin it does not let in and a path no
    /// binding serves are turned away before any binding sees the request.
    fn admit(&self, request: &HttpRequest) -> Result<Arc<dyn HttpBinding>, HttpResponse> {
        let connect = request.method.as_ref() == b"CONNECT" || !request.protocol.is_empty();
        if connect && !request.wants_websocket() {
            // A CONNECT to another host, or an extended CONNECT for a
            // protocol other than WebSocket. No binding can serve either, so
            // both are turned away here, with the status RFC 9220 section 3
            // asks for.
            return Err(error_response(
                501,
                refusal_name(RefusalCode::Unsupported),
                "CONNECT can open only a WebSocket here",
            ));
        }
        self.add_to_tally(|t| &t.checked, 1);
        self.policy().check(request)?;
        self.router
            .route(request)
            .cloned()
            .ok_or_else(|| error_response(404, "notfound", "no such resource"))
    }

    /// Takes what was kept of the head let in on `stream`, if `request` is
    /// that head's request: one whose fingerprint differs is checked and
    /// routed anew.
    fn admitted(&mut self, stream: u64, request: &HttpRequest) -> Option<Admitted> {
        let admitted = self.remove_admitted(stream)?;
        (admitted.print == fingerprint(self.key, request)).then_some(admitted)
    }

    /// The binding found for the head let in on `stream`, if `head` is that
    /// head, without taking it.
    fn admitted_for(&self, stream: u64, head: &HttpRequest) -> Option<&Arc<dyn HttpBinding>> {
        self.admitted
            .get(&stream)
            .filter(|admitted| admitted.print == fingerprint(self.key, head))
            .map(|admitted| &admitted.binding)
    }
}

impl HttpHandler for GatewayHandler {
    /// Turns a request away at its head, before any of its body is read,
    /// for what the head alone decides: a host or an origin the listener
    /// does not let in, a path no binding serves, and whatever the binding
    /// makes of the head, which may have the gateway's checks judge the
    /// caller. A `CONNECT` is left to `request`.
    ///
    /// A head let in is checked and routed once: the binding found for it
    /// is kept for its stream until the request arrives whole, and used for
    /// it then if the request is the one the head was.
    fn head(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        gateway: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        self.remove_admitted(stream);
        if head.method.as_ref() == b"CONNECT" || !head.protocol.is_empty() {
            return None;
        }
        let binding = match self.admit(head) {
            Ok(binding) => binding,
            Err(response) => return Some(response),
        };
        let mut head_judged = None;
        let judged = match binding.head(head, &self.conn) {
            Ok(None) => None,
            Err(response) => Some(response),
            Ok(Some(mut message)) => {
                message.early |= head.early;
                let judged_key = (message.kind, message.name.clone(), message.key.clone());
                match gateway.judge(message) {
                    Ok(()) => {
                        head_judged = Some(judged_key);
                        None
                    }
                    Err(refusal) => Some(
                        binding
                            .refused(head, &refusal)
                            .unwrap_or_else(|| refusal_response(&refusal)),
                    ),
                }
            }
        };
        if judged.is_none() && self.admitted.len() < self.limits.max_exchanges {
            let print = fingerprint(self.key, head);
            self.admitted.insert(
                stream,
                Admitted {
                    binding,
                    print,
                    head: None,
                    head_judged,
                },
            );
        }
        judged
    }

    fn too_large(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        bytes: u64,
        gateway: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        let binding = match self.admitted(stream, head) {
            Some(admitted) => admitted.binding,
            None => self.router.route(head)?.clone(),
        };
        if let Some(mut message) = binding.too_large(head) {
            message.early |= head.early;
            if let Err(refusal) = gateway.judge(message) {
                return Some(
                    binding
                        .refused(head, &refusal)
                        .unwrap_or_else(|| refusal_response(&refusal)),
                );
            }
        }
        let budget = gateway.budget();
        if budget.limit().is_some_and(|share| bytes > share as u64)
            && let Some(response) = binding.over_share(head)
        {
            count_too_large(budget, bytes);
            return Some(response);
        }
        None
    }

    /// Has the gateway's checks judge the caller of a request by its head,
    /// with the message the binding gives for it, before its body is kept:
    /// see [`HttpBinding::head_caller`]. A caller they refuse gets the
    /// binding's answer for the refusal. What they decided of a caller they
    /// let through is kept with the head, and handed back with what the
    /// request sends, so that the checks that look at its credential alone
    /// judge it once.
    fn holding_body(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        gateway: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        let print = fingerprint(self.key, head);
        let (binding, already_judged) = match self
            .admitted
            .get(&stream)
            .filter(|admitted| admitted.print == print)
        {
            Some(admitted) => (admitted.binding.clone(), admitted.head_judged.as_ref()),
            None => (self.router.route(head)?.clone(), None),
        };
        let mut message = binding.head_caller(head, &self.conn)?;
        message.early |= head.early;
        if let Some((kind, name, key)) = already_judged
            && *kind == message.kind
            && *name == message.name
            && *key == message.key
        {
            return None;
        }
        match gateway.judge_head(message) {
            Ok(decided) => {
                if let Some(admitted) = self
                    .admitted
                    .get_mut(&stream)
                    .filter(|admitted| admitted.print == print)
                {
                    admitted.head = Some(decided);
                }
                None
            }
            Err(refusal) => Some(
                binding
                    .refused(head, &refusal)
                    .unwrap_or_else(|| refusal_response(&refusal)),
            ),
        }
    }

    fn body_limit(&self, stream: u64, head: &HttpRequest) -> usize {
        self.admitted_for(stream, head)
            .or_else(|| self.router.route(head))
            .and_then(|binding| binding.body_limit(head))
            .unwrap_or(self.limits.max_body)
    }

    fn request(
        &mut self,
        stream: u64,
        request: HttpRequest,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        self.take_request(stream, request, Charge::new(), gateway, out);
    }

    fn request_held(
        &mut self,
        stream: u64,
        request: HttpRequest,
        charge: Charge,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        self.take_request(stream, request, charge, gateway, out);
    }

    fn tunnel_data(
        &mut self,
        stream: u64,
        data: &[u8],
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let mut socket = match self.exchanges.remove(&stream) {
            Some(Exchange::Socket(socket)) => socket,
            Some(other) => {
                self.exchanges.insert(stream, other);
                return;
            }
            None => return,
        };
        // Any byte from the client shows that it is there, a pong or not:
        // one that is in the middle of a long frame cannot put a pong in
        // before the frame ends.
        if !data.is_empty() {
            socket.unanswered = None;
        }
        let mut input = data;
        let mut frames = Vec::new();
        let mut closed = false;
        while !closed && !input.is_empty() {
            match socket.socket.receive(&mut input, &mut frames) {
                None => break,
                Some(Received::Message { data, binary }) => {
                    let mut actions = Vec::new();
                    socket.session.on_message(data, binary, &mut actions);
                    closed = self.perform(stream, &mut socket, actions, gateway, &mut frames);
                }
                Some(Received::Closed { .. }) => closed = true,
            }
        }
        // What is left of a message that has not all arrived is held until
        // the next read, as input, which leaves the budget's reserve free.
        // If the budget has no room for it, the client is told to try again
        // later.
        if !closed
            && !socket
                .charge
                .hold_input(gateway.budget(), socket.socket.held())
        {
            socket
                .socket
                .close(ws::close::TRY_AGAIN_LATER, SHORT_OF_MEMORY, &mut frames);
            closed = true;
        }
        self.settle_socket(stream, socket, frames, closed, gateway, out);
        self.reclaim_exchanges_if_empty();
    }

    fn stream_closed(&mut self, stream: u64, gateway: &mut dyn Dispatch) {
        self.remove_admitted(stream);
        match self.remove_exchange(stream) {
            None => {}
            Some(Exchange::Call(call)) => {
                self.remove_request(call.request);
                if let Some(subscription) = &call.subscription {
                    end_subscription(gateway, subscription, call.request);
                }
            }
            Some(Exchange::Events(events)) => {
                self.end_feeds(&events.feeds, gateway);
                self.long_lived_closed();
            }
            Some(Exchange::Socket(socket)) => self.release_socket(&socket, gateway),
        }
    }

    fn outbound(&mut self, outbound: Outbound, gateway: &mut dyn Dispatch, out: &mut Vec<HttpOut>) {
        let request = outbound.request;
        let Some(route) = self.requests.get(&request).copied() else {
            return;
        };
        let stream = route.stream;
        match self.exchanges.remove(&stream) {
            None => {
                self.remove_request(request);
            }
            Some(Exchange::Call(call)) => {
                self.call_reply(stream, call, outbound, gateway, out);
            }
            Some(Exchange::Events(events)) => {
                self.events_reply(stream, events, outbound, gateway, out);
            }
            Some(Exchange::Socket(socket)) => {
                self.socket_reply(
                    stream,
                    socket,
                    request,
                    route.local,
                    outbound.reply,
                    gateway,
                    out,
                );
            }
        }
        self.reclaim_exchanges_if_empty();
    }

    fn tick(&mut self, now: Nanos, gateway: &mut dyn Dispatch, out: &mut Vec<HttpOut>) {
        if self.long_lived == 0 {
            self.keep_alive_at = None;
            self.ping_at = None;
            return;
        }
        if self.ping_at.is_some_and(|at| now >= at) {
            self.ping(now, out);
        }
        if self.limits.keep_alive == 0 {
            self.keep_alive_at = None;
            return;
        }
        if let Some(at) = self.keep_alive_at {
            if now < at {
                return;
            }
            // A ping is given two keep-alives to be answered, so the second
            // ping after it is never sent: the WebSocket is closed instead.
            // Both land on a keep-alive, so no other wake-up is needed.
            let patience = self.limits.keep_alive.saturating_mul(2);
            let mut silent = Vec::new();
            for (&stream, exchange) in self.exchanges.iter_mut() {
                match exchange {
                    Exchange::Events(events) if events.started => {
                        let data = Bytes::from_static(sse::KEEP_ALIVE);
                        out.push(HttpOut::Data { stream, data });
                    }
                    Exchange::Socket(socket) => {
                        match socket.unanswered {
                            Some(since) if now.saturating_sub(since) >= patience => {
                                silent.push(stream);
                                continue;
                            }
                            Some(_) => {}
                            None => socket.unanswered = Some(now),
                        }
                        let mut frame = Vec::new();
                        socket.socket.ping(b"", &mut frame);
                        if !frame.is_empty() {
                            out.push(HttpOut::Data {
                                stream,
                                data: frame.into(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            for stream in silent {
                if let Some(Exchange::Socket(mut socket)) = self.remove_exchange(stream) {
                    let mut frames = Vec::new();
                    socket
                        .socket
                        .close(ws::close::GOING_AWAY, NO_ANSWER, &mut frames);
                    self.settle_socket(stream, socket, frames, true, gateway, out);
                }
            }
            if self.long_lived == 0 {
                return;
            }
        }
        // The first call only learns the time: the handler is not told it
        // when an exchange opens.
        self.keep_alive_at = Some(now.saturating_add(self.limits.keep_alive));
    }

    fn next_timeout(&self) -> Option<Nanos> {
        if self.long_lived == 0 {
            return None;
        }
        // Zero asks for a call as soon as possible, to learn the time.
        let keep_alive = (self.limits.keep_alive != 0).then(|| self.keep_alive_at.unwrap_or(0));
        match (keep_alive, self.ping_at) {
            (Some(keep_alive), Some(ping)) => Some(keep_alive.min(ping)),
            (keep_alive, ping) => keep_alive.or(ping),
        }
    }
}

impl fmt::Debug for GatewayHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayHandler")
            .field("conn", &self.conn.id)
            .field("exchanges", &self.exchanges.len())
            .field("requests", &self.requests.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upgrade(version: Version, fields: &[(&'static str, &'static str)]) -> Origin {
        let mut request = HttpRequest::new(version, "GET", "/ws");
        request.protocol = Bytes::from_static(b"websocket");
        for (name, value) in fields {
            request.headers.push(*name, *value);
        }
        Origin::of(&request)
    }

    const KEY: (&str, &str) = ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
    const V13: (&str, &str) = ("sec-websocket-version", "13");

    fn status(result: &Result<HttpResponse, HttpResponse>) -> (bool, u16) {
        match result {
            Ok(response) => (true, response.status),
            Err(response) => (false, response.status),
        }
    }

    #[test]
    fn the_opening_handshake_of_rfc_6455_section_1_3() {
        let origin = upgrade(
            Version::H1,
            &[KEY, V13, ("sec-websocket-protocol", "chat, superchat")],
        );
        let response = accept(&origin, Some("chat")).unwrap();
        assert_eq!(response.status, 101);
        assert_eq!(response.headers.get_str("upgrade"), Some("websocket"));
        assert_eq!(response.headers.get_str("connection"), Some("Upgrade"));
        assert_eq!(
            response.headers.get_str("sec-websocket-accept"),
            Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );
        assert_eq!(
            response.headers.get_str("sec-websocket-protocol"),
            Some("chat")
        );
        assert!(response.body.is_empty());
    }

    #[test]
    fn a_subprotocol_is_confirmed_only_if_it_was_offered() {
        let named = |fields: &[(&'static str, &'static str)], name: Option<&str>| {
            let response = accept(&upgrade(Version::H1, fields), name).unwrap();
            response
                .headers
                .get_str("sec-websocket-protocol")
                .map(str::to_string)
        };
        let offer = ("sec-websocket-protocol", "a,zr.v1 ,  b");
        assert_eq!(
            named(&[KEY, V13, offer], Some("zr.v1")),
            Some("zr.v1".to_string())
        );
        assert_eq!(named(&[KEY, V13, offer], Some("b")), Some("b".to_string()));
        assert_eq!(named(&[KEY, V13, offer], Some("zr")), None);
        assert_eq!(named(&[KEY, V13, offer], None), None);
        assert_eq!(named(&[KEY, V13], Some("zr.v1")), None);
        // Offers may come in several fields.
        let two = [
            KEY,
            V13,
            ("sec-websocket-protocol", "a"),
            ("sec-websocket-protocol", "zr.v1"),
        ];
        assert_eq!(named(&two, Some("zr.v1")), Some("zr.v1".to_string()));
    }

    #[test]
    fn the_version_must_be_13() {
        for fields in [
            vec![KEY],
            vec![KEY, ("sec-websocket-version", "8")],
            vec![KEY, ("sec-websocket-version", "13, 8")],
            vec![KEY, V13, V13],
            vec![KEY, ("sec-websocket-version", "")],
        ] {
            let response = accept(&upgrade(Version::H1, &fields), None).unwrap_err();
            assert_eq!(response.status, 426, "{fields:?}");
            assert_eq!(
                response.headers.get_str("sec-websocket-version"),
                Some("13")
            );
            assert_eq!(response.headers.get_str("upgrade"), Some("websocket"));
            assert_eq!(response.headers.get_str("connection"), Some("Upgrade"));
        }
        let padded = upgrade(Version::H1, &[KEY, ("sec-websocket-version", " 13 ")]);
        assert_eq!(status(&accept(&padded, None)), (true, 101));
    }

    #[test]
    fn the_key_must_be_one_valid_value() {
        for fields in [
            vec![V13],
            vec![V13, ("sec-websocket-key", "")],
            vec![V13, ("sec-websocket-key", "c2hvcnQ=")],
            vec![V13, ("sec-websocket-key", "not base64 at all!!!!!!!")],
            vec![V13, KEY, KEY],
        ] {
            let response = accept(&upgrade(Version::H1, &fields), None).unwrap_err();
            assert_eq!(response.status, 400, "{fields:?}");
        }
    }

    #[test]
    fn over_http2_and_http3_the_answer_is_200_without_a_key() {
        for version in [Version::H2, Version::H3] {
            let mut origin = upgrade(version, &[V13, ("sec-websocket-protocol", "zr.v1")]);
            let response = accept(&origin, Some("zr.v1")).unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.headers.len(), 1);
            assert_eq!(
                response.headers.get_str("sec-websocket-protocol"),
                Some("zr.v1")
            );

            // A key is neither needed nor used, and a missing version is let
            // pass.
            assert_eq!(status(&accept(&upgrade(version, &[]), None)), (true, 200));
            assert_eq!(
                status(&accept(&upgrade(version, &[KEY]), None)),
                (true, 200)
            );

            let old = upgrade(version, &[("sec-websocket-version", "8")]);
            let response = accept(&old, None).unwrap_err();
            assert_eq!(response.status, 400);
            assert_eq!(
                response.headers.get_str("sec-websocket-version"),
                Some("13")
            );
            assert_eq!(response.headers.get("upgrade"), None);
            assert_eq!(response.headers.get("connection"), None);

            origin.early = true;
            assert_eq!(status(&accept(&origin, None)), (false, 425));
        }
    }

    #[test]
    fn a_request_that_did_not_ask_for_a_websocket_is_told_how() {
        let plain = Origin::of(&HttpRequest::new(Version::H1, "GET", "/ws"));
        let response = accept(&plain, None).unwrap_err();
        assert_eq!(response, upgrade_required(Version::H1));
        assert_eq!(response.status, 426);
        assert_eq!(response.headers.get_str("upgrade"), Some("websocket"));
        assert_eq!(response.headers.get_str("connection"), Some("Upgrade"));

        let plain = Origin::of(&HttpRequest::new(Version::H2, "GET", "/ws"));
        let response = accept(&plain, None).unwrap_err();
        assert_eq!(response.status, 405);
        assert_eq!(response.headers.get_str("allow"), Some("CONNECT"));
        assert_eq!(response.headers.get("upgrade"), None);
    }

    #[test]
    fn an_upgrade_in_early_data_is_asked_to_come_back() {
        let mut origin = upgrade(Version::H1, &[KEY, V13]);
        origin.early = true;
        assert_eq!(status(&accept(&origin, None)), (false, 425));
    }

    #[test]
    fn the_default_limits() {
        let limits = WebLimits::default();
        assert_eq!(limits.max_body, 1 << 20);
        assert_eq!(limits.max_exchanges, 1024);
        assert_eq!(limits.max_requests, 4096);
        assert_eq!(limits.max_ws_message, 1 << 20);
        assert_eq!(limits.keep_alive, 15 * SECOND);
    }

    #[test]
    fn an_event_stream_holds_256_kib_before_its_response_unless_told_otherwise() {
        let router = Arc::new(Router::new());
        let handler = GatewayHandler::new(router, WebLimits::default(), ConnInfo::memory(7));
        assert_eq!(handler.max_pending_events, 256 << 10);
        assert_eq!(handler.with_max_pending_events(34).max_pending_events, 34);
    }

    #[test]
    fn request_ids_skip_those_still_open() {
        let router = Arc::new(Router::new());
        let mut handler = GatewayHandler::new(router, WebLimits::default(), ConnInfo::memory(7));
        assert_eq!(handler.next_request(), 1);
        assert_eq!(handler.next_request(), 2);
        handler.last_request = u64::MAX - 1;
        handler.requests.insert(
            u64::MAX,
            Route {
                stream: 1,
                local: 0,
            },
        );
        handler.requests.insert(
            0,
            Route {
                stream: 1,
                local: 0,
            },
        );
        handler.requests.insert(
            1,
            Route {
                stream: 1,
                local: 0,
            },
        );
        assert_eq!(handler.next_request(), 2);
        assert_eq!(handler.open_requests(), 3);
        assert_eq!(handler.open_exchanges(), 0);
        assert_eq!(
            format!("{handler:?}"),
            "GatewayHandler { conn: 7, exchanges: 0, requests: 3 }"
        );
    }
}
