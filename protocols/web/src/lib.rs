//! HTTP on the gateway: the request handler, WebSocket, server-sent events
//! and the plain binding.
//!
//! The framing crates for HTTP/1.1, HTTP/2 and HTTP/3 each turn bytes into
//! [`zr_http::HttpRequest`]s and hand them to a [`zr_http::HttpHandler`].
//! This crate is that handler, and what it needs:
//!
//! * [`GatewayHandler`] runs one connection's requests. It finds the binding
//!   for a request in a [`Router`], submits what the binding asks for to the
//!   gateway, and turns the replies into responses, event streams and
//!   WebSocket messages.
//! * [`PlainBinding`] is the default meaning of requests: `POST /c/{name}`
//!   is a command, `GET /q/{name}` a query, `GET /sub?key=K` a subscription,
//!   `GET /ws` a WebSocket, and so on. Products mount their own bindings
//!   beside it.
//! * [`ws`] is the WebSocket protocol (RFC 6455): frames, messages, and the
//!   opening handshake's key.
//! * [`sse`] is the text format of server-sent events.
//! * [`error`] says how refusals are shown over HTTP, for every binding to
//!   use.
//!
//! Nothing here does I/O or reads a clock. Time arrives through
//! `HttpHandler::tick`, and everything that is kept has a limit:
//! [`WebLimits`] for the handler, [`PlainConfig`] for the plain binding.
//!
//! # Wiring
//!
//! ```
//! use std::sync::Arc;
//! use zero_rs_web::{GatewayHandler, PlainBinding, PlainConfig, Router, WebLimits};
//! use zr_gateway::ConnInfo;
//!
//! // Once, at start-up.
//! let router = Arc::new(Router::new().mount(Arc::new(PlainBinding::new(PlainConfig::default()))));
//!
//! // For each connection, whichever HTTP version it speaks.
//! let conn = ConnInfo::memory(1);
//! let handler = GatewayHandler::new(router.clone(), WebLimits::default(), conn);
//! # let _ = handler;
//! ```
//!
//! # Choices worth knowing
//!
//! * A request that arrived as early data marks every message its binding
//!   submits as early, whatever the binding set.
//! * A WebSocket cannot be opened in early data: the request is answered 425
//!   and the client comes back once the handshake is done.
//! * Over HTTP/1.1 a WebSocket request must name version 13 and carry a
//!   valid key. Over HTTP/2 and HTTP/3 there is no key, and a request that
//!   names no version is let in.
//! * A `CONNECT` that does not ask for a WebSocket is answered 501 before
//!   any binding sees it: nothing here can serve another protocol, or a
//!   tunnel to another host.
//! * A WebSocket handshake, or a request whose method may change state,
//!   that a page of another origin sent is answered 403 before any binding
//!   sees it. That is the default [`OriginPolicy`]; a listener can let in
//!   more origins, or any, with [`GatewayHandler::with_policy`], and can
//!   name the hosts it answers for. A request that names no origin is let
//!   in.
//! * When a WebSocket is closed from this end, the Close frame is followed
//!   by the end of the tunnel at once, without waiting for the client's
//!   Close in return.
//! * A WebSocket is pinged every [`WebLimits::keep_alive`], and one whose
//!   client sends nothing for two of those after a ping is closed with code
//!   1001 and its subscriptions ended, so that a client that vanished
//!   without a word does not keep them. Anything the client sends counts as
//!   an answer, not only a pong: a client in the middle of a long frame
//!   cannot put a pong in before the frame ends.
//! * An event stream ends after a `lagged` event, or after a `refused`
//!   event if the gateway ends the subscription with a refusal.
//! * A subscription resumes from `Last-Event-ID`, which a browser sends on
//!   its own when it reconnects: what was published after that event's mark
//!   (`<partition>:<lsn>[:<fact>][@<run>]`) comes first, read from the log,
//!   then the live items. The stream begins with an id-only block carrying the
//!   `Subscribed` mark, so a stream lost before its first event still resumes
//!   after it. A `lagged` event with no push since `Subscribed` carries a
//!   terminal id `<partition>:<lsn>!`, and a request presenting that id is
//!   answered 204 No Content so `EventSource` stops instead of looping; the
//!   client reads the state again and opens a new event source after its
//!   position. [`PlainConfig::event_ids`] switches to whole-record compatible
//!   ids (`<partition>:<lsn>`) during upgrade and rollback windows.
//! * Until the handler has been told the time once, `next_timeout` answers
//!   zero, which asks the framing layer to call `tick` as soon as it can.
//! * Tables are ordered maps, so that what the handler sends does not depend
//!   on anything but what it was given.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod handler;
pub mod plain;
pub mod policy;
pub mod router;
pub mod shared_frame;
pub mod sse;
pub mod ws;

pub use error::{
    error_response, promise_refusal_response, refusal_name, refusal_response, refusal_status,
};
pub use handler::{GatewayHandler, WebLimits, WebTally, upgrade_required};
pub use plain::{
    EventIds, MediaType, ParsedId, PlainBinding, PlainConfig, parse_mark,
    parse_mark_with_incarnation, parse_position_with_incarnation, strip_incarnation,
};
pub use policy::{OriginPolicy, PolicyError};
pub use router::Router;
pub use shared_frame::{
    BroadcastSink, FanoutReport, KtlsDirectSink, ScratchEncryptor, ScratchTlsRecipient,
    SharedFrame, SinkOutcome, SinkStatus, fanout_shared_frame, fanout_shared_frame_tls_fallback,
    fanout_shared_frame_with_scratch, flush_shared_sinks, flush_tls_recipients_tls_fallback,
    flush_tls_recipients_with_scratch,
};
#[doc(hidden)]
pub use shared_frame::{reset_shared_push_fanout_stats, shared_push_fanout_stats};
