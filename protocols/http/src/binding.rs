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

use bytes::Bytes;
use zr_core::BlobRef;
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
    /// Open the subscription in `message` and stream what it pushes as
    /// server-sent events until the client goes away.
    Events {
        /// A subscribe message.
        message: Message,
    },
    /// Accept a WebSocket and let `session` run it.
    WebSocket {
        /// The session.
        session: Box<dyn WsSession>,
    },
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

    /// Starts an exchange.
    fn start(&self, request: HttpRequest, conn: &ConnInfo) -> Step;

    /// Continues an exchange with the reply to what its last step asked for.
    fn resume(&self, state: State, reply: Reply) -> Step;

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
