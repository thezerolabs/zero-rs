//! Bindings: what an HTTP request means.
//!
//! A binding turns a request into gateway messages and their replies into a
//! response. The plain binding maps paths onto commands, queries, signals
//! and subscriptions; the JMAP binding maps one request onto a sequence of
//! method calls. A product can add its own.
//!
//! A binding holds no connection state and is shared by every connection, so
//! what an exchange needs to remember travels in the `state` of each step.

use std::any::Any;
use std::borrow::Cow;
use std::sync::Arc;

use bytes::Bytes;
use zr_core::{BlobRef, Nanos, Position, Refusal};
use zr_gateway::{ConnInfo, Message, Outbound, Reply};

use crate::model::{HttpRequest, HttpResponse};

/// What a binding carries from one step of an exchange to the next.
pub type State = Box<dyn Any + Send>;

/// The next thing to do in an exchange.
pub enum Step {
    /// Send this response. The exchange is over.
    Respond(HttpResponse),
    /// Hand a message to the gateway, then call [`HttpBinding::resume`] with
    /// its reply. The handler chooses the message's request id.
    Submit {
        /// The message.
        message: Message,
        /// Handed back to `resume`.
        state: State,
    },
    /// Have the gateway's checks judge a message that is not sent on, then
    /// call `resume` with [`Reply::Signalled`] if they let it through or a
    /// refusal if not. Nothing is queued, no reply is waited for and no
    /// request id is taken: the step is over before the handler goes on.
    /// The size limits and every check run as for a message sent; the
    /// early-data rule does not, though the message is marked early if the
    /// request was, so that a check may see it.
    Judge {
        /// The message: a check sees its name, its credential and its mark.
        message: Message,
        /// Handed back to `resume`.
        state: State,
    },
    /// Store a blob, then call `resume` with [`Reply::BlobStored`] or a
    /// refusal.
    StoreBlob {
        /// The content.
        data: Bytes,
        /// The credential the request presented, for the gateway's checks.
        credential: Bytes,
        /// Handed back to `resume`.
        state: State,
    },
    /// Load a blob, then call `resume` with [`Reply::Blob`] or a refusal.
    LoadBlob {
        /// The blob.
        blob: BlobRef,
        /// The credential the request presented, for the gateway's checks.
        credential: Bytes,
        /// Handed back to `resume`.
        state: State,
    },
    /// Open the subscriptions in `messages` and stream what they push as
    /// one response of server-sent events, as `stream` says, until the
    /// client goes away. The response begins once every subscribe has been
    /// answered, so that a refusal of any of them is the answer to the
    /// request; with no subscriptions, it begins at once.
    Events {
        /// Subscribe messages, each for a key of its own.
        messages: Vec<Message>,
        /// What each push is sent as, and when else the stream sends
        /// something.
        stream: EventStream,
    },
    /// Accept a WebSocket and let `session` run it.
    WebSocket {
        /// The session.
        session: Box<dyn WsSession>,
    },
}

/// How event ids of an unfiltered single-subscription event stream are written.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum EventIds {
    /// Full marks (`<partition>:<lsn>[:<fact>][@<run>]`), with an opening
    /// id-only block and a terminal `<partition>:<lsn>!` on an immediate gap.
    #[default]
    Marks,
    /// Whole-record ids (`<partition>:<lsn>`, where an indexed push names
    /// `lsn - 1`, saturating at 0, and without a run part) for upgrade and
    /// rollback windows. Terminal ids stay `<partition>:<lsn>!`.
    Compatible,
}

/// How subscriptions are streamed as server-sent events.
///
/// Each push is sent as one event. Its id says how far each subscription
/// of the stream has got, so that a client that reconnects can say where
/// it got to in `last-event-id`: [`EventFilter::id`] writes it, by default
/// as `<partition>:<lsn>[:<fact>][@<run>]` for a single subscription (or
/// `<partition>:<lsn>` under [`EventIds::Compatible`]), and as [`event_id`]
/// for a stream of more than one. Its data is the push's body, or
/// what [`filter`](EventStream::filter) makes of it. Data that is not
/// UTF-8 text without carriage returns is sent in base64, in an event whose
/// name has `-base64` after [`name`](EventStream::name).
#[non_exhaustive]
pub struct EventStream {
    /// The name of the event each push is sent as.
    pub name: Cow<'static, str>,
    /// The event sent whenever this long has passed with no other event
    /// sent, if any.
    pub ping: Option<Ping>,
    /// What each push is sent as. Without one, the body as it is.
    pub filter: Option<Box<dyn EventFilter>>,
    /// Whether the stream ends after the first event that is not a ping:
    /// the subscriptions are ended and the response with it.
    pub once: bool,
    /// What the stream does when a subscription falls behind.
    pub lagging: Lagging,
    /// Positions to rewind to, at most one for each partition, sorted by
    /// partition: a subscription whose subscribe names no position, and so
    /// starts from now, is subscribed again after the floor of its
    /// partition once its first answer says which partition that is, if
    /// the floor is before that answer. Empty for none.
    pub floors: Vec<Position>,
    /// How event ids are formatted on an unfiltered single-subscription stream.
    pub event_ids: EventIds,
}

impl EventStream {
    /// A stream that sends each push's body as an event called `name`, with
    /// no pings, for as long as the client stays.
    pub fn new(name: impl Into<Cow<'static, str>>) -> EventStream {
        EventStream {
            name: name.into(),
            ping: None,
            filter: None,
            once: false,
            lagging: Lagging::Tell,
            floors: Vec::new(),
            event_ids: EventIds::Marks,
        }
    }

    /// Sets how event ids are written on an unfiltered single-subscription
    /// stream.
    pub fn with_event_ids(mut self, event_ids: EventIds) -> EventStream {
        self.event_ids = event_ids;
        self
    }

    /// Sends `ping` whenever its interval passes with no other event sent.
    pub fn with_ping(mut self, ping: Ping) -> EventStream {
        self.ping = Some(ping);
        self
    }

    /// Sends what `filter` makes of each push in place of its body.
    pub fn with_filter(mut self, filter: Box<dyn EventFilter>) -> EventStream {
        self.filter = Some(filter);
        self
    }

    /// Ends the stream after its first event that is not a ping.
    pub fn once(mut self) -> EventStream {
        self.once = true;
        self
    }

    /// Does what `lagging` says when a subscription falls behind.
    pub fn with_lagging(mut self, lagging: Lagging) -> EventStream {
        self.lagging = lagging;
        self
    }

    /// Rewinds each subscription that starts from now to the floor of its
    /// partition in `floors`, as [`floors`](EventStream::floors) says.
    pub fn with_floors(mut self, mut floors: Vec<Position>) -> EventStream {
        floors.sort_unstable_by_key(|floor| floor.partition);
        floors.dedup_by_key(|floor| floor.partition);
        self.floors = floors;
        self
    }
}

impl std::fmt::Debug for EventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStream")
            .field("name", &self.name)
            .field("ping", &self.ping)
            .field("filter", &self.filter.is_some())
            .field("once", &self.once)
            .field("lagging", &self.lagging)
            .field("floors", &self.floors)
            .finish()
    }
}

/// An event an event stream sends when it has sent nothing else for a
/// while, so that a client can tell a quiet stream from a dead one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ping {
    /// How long the stream may be silent, in nanoseconds; above zero.
    pub every: Nanos,
    /// The name of the event.
    pub name: Cow<'static, str>,
    /// Its data, which must be UTF-8 text without carriage returns.
    pub data: Bytes,
}

/// What an event stream does when one of its subscriptions falls behind:
/// when its subscriber reads too slowly for what is published, or when it
/// asked to resume after a position the log no longer holds what came
/// after.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Lagging {
    /// Sends an event called `lagged`, whose data is the first position
    /// that can be read again, `<partition>:<lsn>`, and ends the stream.
    #[default]
    Tell,
    /// Ends the stream with no event, so that a client that reconnects
    /// resumes after the id of the last event it had. A subscription that
    /// falls behind as it resumes, before anything has been pushed for it,
    /// or whose position the gateway refuses as one it cannot resume
    /// after, is subscribed again from now on instead, as if the client
    /// had named no position for it: what was published in between is not
    /// sent.
    Resume,
}

/// The longest event id an event stream sends, in bytes. A client sends the
/// id of the last event it had back in `last-event-id` when it reconnects,
/// so an id must fit the smallest limit on a request's head, HTTP/1.1's,
/// with room to spare for the rest of the head. An event whose id would be
/// longer is sent without one, and the client keeps the id it had.
pub const MAX_EVENT_ID: usize = 6144;

/// What an event stream does with one push, as its [`EventFilter`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filtered<'a> {
    /// Sends an event with this data.
    Send(&'a [u8]),
    /// Sends nothing for it.
    Skip,
    /// Ends the stream: the push says the stream must not go on, as when
    /// what the caller may see has changed and the client has to ask
    /// again. The stream sends an event with no data whose id, from
    /// [`EventFilter::end_id`], counts the push as had, so that a client
    /// that reconnects resumes after it, and ends. Where that id is empty
    /// or too long to send, the event's id is empty, and the client
    /// reconnects with none rather than meet the push again.
    End,
}

/// Decides what each push of an event stream is sent as.
pub trait EventFilter: Send {
    /// What is sent for `body`: an event whose data is `body` itself or
    /// what the filter wrote to `out`, nothing, or the end of the stream.
    /// `out` is empty when the filter is called, and is kept from one push
    /// to the next, so that a filter that writes the data anew need not
    /// allocate.
    fn data<'a>(&self, body: &'a [u8], out: &'a mut Vec<u8>) -> Filtered<'a>;

    /// Writes the id of an event to `out` from `at`: the position each
    /// subscription of the stream has got to, in the order of the step's
    /// messages, or `None` for one that has not been answered yet. Each
    /// subscriber has had everything published for its key up to its
    /// position. The id must hold no line end and no NUL; one that is
    /// empty or longer than [`MAX_EVENT_ID`] is not sent.
    ///
    /// The default writes what [`event_id`] does.
    fn id(&self, at: &[Option<Position>], out: &mut Vec<u8>) {
        event_id(at, out);
    }

    /// Writes the id of the event that ends the stream, for a push
    /// [`EventFilter::data`] said ends it, to `out` from `at`, as
    /// [`EventFilter::id`] does. An id that would bring a client that
    /// reconnects with it back before the push must not be written: one
    /// that is empty or too long to send leaves the client with no id.
    ///
    /// The default writes what [`EventFilter::id`] does.
    fn end_id(&self, at: &[Option<Position>], out: &mut Vec<u8>) {
        self.id(at, out);
    }
}

/// Writes the id of an event of a stream whose subscriptions have got to
/// `at`: each position as `<partition>:<lsn>`, in order, with nothing for
/// one that has none, joined by commas. For one subscription, its position.
pub fn event_id(at: &[Option<Position>], out: &mut Vec<u8>) {
    for (index, position) in at.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        if let Some(position) = position {
            position_text(*position, out);
        }
    }
}

/// Writes `position` as `<partition>:<lsn>`.
pub fn position_text(position: Position, out: &mut Vec<u8>) {
    decimal(u64::from(position.partition), out);
    out.push(b':');
    decimal(position.lsn.0, out);
}

/// Writes `n` in decimal.
fn decimal(n: u64, out: &mut Vec<u8>) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    let mut n = n;
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

/// Gives HTTP requests their meaning.
pub trait HttpBinding: Send + Sync + 'static {
    /// Whether this binding handles the request. Bindings are asked in the
    /// order they were mounted; the first to say yes gets the request.
    fn matches(&self, head: &HttpRequest) -> bool;

    /// The largest body this binding accepts for the request, or `None` for
    /// the server's default.
    fn body_limit(&self, _head: &HttpRequest) -> Option<usize> {
        None
    }

    /// What to make of a request's head, before any of its body is read:
    ///
    /// * `Err(response)`: answer at once; none of the body is read.
    /// * `Ok(Some(message))`: have the gateway's checks judge the caller by
    ///   `message` first, as [`Step::Judge`] does. A caller they refuse gets
    ///   [`HttpBinding::refused`]'s answer, and none of the body is read;
    ///   one they let through goes on as for `Ok(None)`.
    /// * `Ok(None)`: read the body, within the binding's limit, and start on
    ///   the request once it is whole.
    ///
    /// `head` has an empty body, and says whether it came as early data.
    /// The HTTP layer asks for every request the binding takes but a
    /// `CONNECT`, before the limit on its body is applied and before a
    /// client that waits is told to send the body, so a caller turned away
    /// here learns nothing of how its body would have been read. A request
    /// let through goes on to [`HttpBinding::start`] once its body is whole;
    /// what was judged here need not be judged again there.
    ///
    /// The default reads the body.
    fn head(&self, _head: &HttpRequest, _conn: &ConnInfo) -> Result<Option<Message>, HttpResponse> {
        Ok(None)
    }

    /// The message by which the gateway's checks judge the caller of a
    /// request, by its head alone, before its body is kept while the rest
    /// of it arrives, where [`HttpBinding::head`] gave none. It is judged
    /// by [`Dispatch::judge_head`](zr_gateway::Dispatch::judge_head): the
    /// size limits and the checks that say who the caller is and whether it
    /// may send it, but no rate limit or custom check, which judge the
    /// messages the request sends once it is whole. A caller they refuse
    /// gets [`HttpBinding::refused`]'s answer, and none of the body is
    /// kept. A request whose body arrives with its head is not judged
    /// here. `None` keeps the body unjudged, within the binding's limit.
    /// `head` has an empty body.
    ///
    /// Any custom binding that accepts request bodies should implement this
    /// method so unauthorized callers are rejected before request bodies are
    /// buffered or `100 Continue` is sent, and should return `Some(0)` from
    /// [`HttpBinding::body_limit`] on bodyless routes.
    ///
    /// The default is `None`.
    fn head_caller(&self, _head: &HttpRequest, _conn: &ConnInfo) -> Option<Message> {
        None
    }

    /// The message by which the gateway's checks judge the caller of a
    /// request whose body is larger than the limit on it, before it is told
    /// so, where [`HttpBinding::head`] gave none: so that a caller they
    /// refuse learns nothing of the limit, and is answered as
    /// [`HttpBinding::refused`] says. `None` tells every caller of the
    /// limit. `head` has an empty body.
    ///
    /// The default is `None`.
    fn too_large(&self, _head: &HttpRequest) -> Option<Message> {
        None
    }

    /// The answer to a request turned away as a whole before its first
    /// step: one whose caller the gateway's checks refused at its head, for
    /// a message [`HttpBinding::head`] gave, or before it was told its body
    /// is too large, for one [`HttpBinding::too_large`] gave; or one whose
    /// body the memory budget cannot hold. `None` gives the HTTP layer's own
    /// answer for the refusal.
    ///
    /// The default is `None`.
    fn refused(&self, _head: &HttpRequest, _refusal: &Refusal) -> Option<HttpResponse> {
        None
    }

    /// Adapts this binding for a server whose guaranteed least connection
    /// share of the memory budget is `share` bytes, when the binding
    /// advertises a request size limit tied to it. `None` leaves the
    /// binding as it is.
    ///
    /// The default is `None`.
    fn with_share(&self, _share: usize) -> Option<Arc<dyn HttpBinding>> {
        None
    }

    /// The answer to a request known before any of its steps runs to be
    /// larger than its connection's whole share of the memory budget: its
    /// body alone (declared at the head, while arriving, or handed over
    /// whole), or its body together with what its first step holds. `None`
    /// falls back to [`HttpBinding::refused`] or the HTTP layer's own 413.
    ///
    /// `head` carries at least the request's version, method, path and
    /// early-data flag, with an empty body.
    ///
    /// The default is `None`.
    fn over_share(&self, _head: &HttpRequest) -> Option<HttpResponse> {
        None
    }

    /// Starts an exchange.
    fn start(&self, request: HttpRequest, conn: &ConnInfo) -> Step;

    /// Starts an exchange on a connection whose guaranteed least share of
    /// the memory budget is `share` bytes, or `None` when the budget has no
    /// limit. Bindings that advertise a request size limit stay within
    /// `share` so that requests up to what they advertise are not refused
    /// for their size.
    ///
    /// The default calls [`HttpBinding::start`].
    fn start_in(&self, request: HttpRequest, conn: &ConnInfo, share: Option<usize>) -> Step {
        let _ = share;
        self.start(request, conn)
    }

    /// Continues an exchange with the reply to what its last step asked for.
    fn resume(&self, state: State, reply: Reply) -> Step;

    /// Continues an exchange whose next step, after an earlier step has
    /// already waited on the gateway, could never fit its connection's
    /// whole share of the memory budget.
    ///
    /// The default calls [`HttpBinding::resume`] with
    /// `Reply::Refused(refusal)`.
    fn resume_over_share(&self, state: State, refusal: Refusal) -> Step {
        self.resume(state, Reply::Refused(refusal))
    }

    /// The bytes `state` holds beyond the request's body, such as replies
    /// kept for a response still to come, while the exchange waits on the
    /// gateway.
    ///
    /// The HTTP layer asks before each step that waits, and charges the
    /// body and these bytes together to the connection's share of the
    /// memory budget until the response is queued or the client goes away.
    /// A step whose charge does not fit is not carried out: `resume` is
    /// called with a refusal as overloaded in its place, as for a step the
    /// gateway turns down. The body is counted whether or not the state
    /// keeps it, so it is left out here.
    ///
    /// The default, nothing, is for a state that keeps nothing that grows
    /// with what the client sent or the application answered.
    fn held(&self, _state: &State) -> usize {
        0
    }

    /// The key placed on the gateway check message ([`Message::key`]) for a
    /// [`Step::StoreBlob`] or [`Step::LoadBlob`] step carrying `state`.
    ///
    /// The default is empty.
    fn blob_key(&self, _state: &State) -> Bytes {
        Bytes::new()
    }
}

/// What a WebSocket session asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "an action lives for one call; boxing the message would allocate for every one sent"
)]
pub enum WsAction {
    /// Hand a message to the gateway. Its request id is the session's own;
    /// replies and pushes come back to [`WsSession::on_outbound`] with it.
    Submit(Message),
    /// Send a message to the client.
    Send {
        /// The content.
        data: Bytes,
        /// Whether to send it as binary or as text.
        binary: bool,
    },
    /// Close the WebSocket.
    Close {
        /// The WebSocket close code.
        code: u16,
        /// A short reason.
        reason: String,
    },
}

/// Runs one WebSocket: gives the client's messages their meaning and turns
/// replies and pushes into messages for the client.
pub trait WsSession: Send {
    /// The subprotocol to confirm in the handshake, if any.
    fn subprotocol(&self) -> Option<&str>;

    /// The client sent a complete message.
    fn on_message(&mut self, data: Bytes, binary: bool, out: &mut Vec<WsAction>);

    /// A reply or a push arrived for a message this session submitted. A
    /// refusal known at once, such as a full queue, arrives the same way.
    fn on_outbound(&mut self, outbound: Outbound, out: &mut Vec<WsAction>);
}
