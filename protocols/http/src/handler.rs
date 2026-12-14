//! The line between HTTP framing and what is done with a request.
//!
//! A framing layer (HTTP/1.1, HTTP/2 or HTTP/3) owns the bytes: it parses
//! requests off a connection and writes responses onto it. An
//! [`HttpHandler`] owns the meaning: it is told about each complete request
//! and says what to send. The handler never sees which version is in use
//! beyond the `version` field of the request.
//!
//! Each connection has its own handler. `stream` identifies one exchange on
//! that connection: the stream id over HTTP/2 and HTTP/3, a counter over
//! HTTP/1.1.

use bytes::Bytes;
use zr_core::Nanos;
use zr_gateway::{Budget, Charge, Dispatch, Outbound};

use crate::model::{HttpRequest, HttpResponse};

/// What a handler asks the framing layer to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpOut {
    /// A whole response. The exchange ends after it.
    Response {
        /// The exchange.
        stream: u64,
        /// What to send.
        response: HttpResponse,
    },
    /// The start of a response whose body follows in pieces: `Data`, then
    /// `End`. The body of `response` is sent as the first piece. Used for
    /// server-sent events.
    Head {
        /// The exchange.
        stream: u64,
        /// The status and header fields.
        response: HttpResponse,
    },
    /// Accepts a tunnel on the exchange, as a WebSocket needs. `response` is
    /// sent as given: a 101 with the upgrade fields over HTTP/1.1, a 200 to
    /// an extended `CONNECT` over HTTP/2 and HTTP/3. From then on the bytes
    /// the client sends arrive through [`HttpHandler::tunnel_data`], and
    /// `Data` sends bytes back.
    Tunnel {
        /// The exchange.
        stream: u64,
        /// The response that accepts the tunnel.
        response: HttpResponse,
    },
    /// More bytes for an open body or tunnel.
    Data {
        /// The exchange.
        stream: u64,
        /// The bytes.
        data: Bytes,
    },
    /// The clean end of an open body or tunnel.
    End {
        /// The exchange.
        stream: u64,
    },
    /// Abandon the exchange. Over HTTP/1.1 this closes the connection.
    Reset {
        /// The exchange.
        stream: u64,
    },
}

/// Decides what to do with the requests of one connection.
///
/// Like everything on an edge core, a handler must not block or do I/O.
///
/// A framing layer keeps a bounded amount of unsent output for each open
/// body or tunnel. If the client stops reading and that bound is reached, the
/// framing layer abandons the exchange and calls
/// [`HttpHandler::stream_closed`], so a subscription behind it is dropped
/// rather than buffered without limit.
pub trait HttpHandler: Send {
    /// The largest body accepted for a request with this head, in bytes. The
    /// framing layer answers anything larger without calling `request`:
    /// with 413, or as [`HttpHandler::too_large`] says. Where it is 0, a
    /// client that expects `100 Continue` is never sent one. `head` has an
    /// empty body. It is asked once [`HttpHandler::head`] has let the
    /// request through, under the same `stream`.
    fn body_limit(&self, stream: u64, head: &HttpRequest) -> usize;

    /// The head of a request arrived, and none of its body has been looked
    /// at: `head` has an empty body, and says whether it came as early data.
    /// An answer turns the request down at once. The framing layer sends
    /// it, sends no `100 Continue`, reads no more of the body than it has
    /// already read with the head, and never calls `request` for it: over
    /// HTTP/1.1 it closes the connection after the answer if a body may
    /// follow; over HTTP/2 it resets the stream with `NO_ERROR`, and over
    /// HTTP/3 it asks the client to stop sending, once the answer is on its
    /// way. `None` lets the request go on, to the limit on its body and to
    /// `request` once it is whole. The framing layer calls this for every
    /// request but a `CONNECT`, and before anything else it does with the
    /// head but check its form, so the answer here comes first.
    ///
    /// The default lets every request go on.
    fn head(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        gateway: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        let _ = (stream, head, gateway);
        None
    }

    /// The body of a request let through at its head is larger than the
    /// limit on it: `bytes` (the length the head declares, or what has
    /// arrived of it) is more than the framing layer takes. An answer takes
    /// the place of the 413 the framing layer would send, and goes out as an
    /// answer from [`HttpHandler::head`] does, with no more of the body
    /// read: a caller the gateway's checks refuse is told so rather than
    /// told of a limit (with nothing counted on the budget), and a binding
    /// may give its own answer when `bytes` is larger than the connection's
    /// whole share of the memory budget (counting the refusal with
    /// [`count_too_large`]). `None` lets the framing layer count the refusal
    /// and send 413. `head` has an empty body.
    ///
    /// The default lets the 413 go out.
    fn too_large(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        bytes: u64,
        gateway: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        let _ = (stream, head, bytes, gateway);
        None
    }

    /// The body of a request let through at its head is to be kept while
    /// the rest of it arrives: none of it has been charged to the memory
    /// budget yet, and a client that waits for `100 Continue` has not been
    /// sent one. An answer turns the request down as one from
    /// [`HttpHandler::head`] does, with none of the body kept and no more
    /// of it read. `None` lets the body be kept. It is asked at most once
    /// for a request, and not for one whose body arrives with its head or
    /// whose head the handler judged already; so a caller the gateway's
    /// checks refuse holds no body, while a request that comes whole is
    /// judged once, when it is sent on. `head` has an empty body.
    ///
    /// The default lets every body be kept.
    fn holding_body(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        gateway: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        let _ = (stream, head, gateway);
        None
    }

    /// A complete request arrived.
    fn request(
        &mut self,
        stream: u64,
        request: HttpRequest,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    );

    /// A complete request arrived, with `charge`, which holds its body
    /// against the budget the framing layer charged it to: the charge is
    /// handed over rather than given back for the handler to take again.
    /// It holds no more than the body's length. The handler keeps it for
    /// as long as it holds the body, and may make it hold more.
    ///
    /// A framing layer that holds nothing else of the exchange's budget
    /// when the body is whole calls this; one that does calls `request`
    /// instead. The default lets the charge go and calls `request`.
    fn request_held(
        &mut self,
        stream: u64,
        request: HttpRequest,
        charge: Charge,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        drop(charge);
        self.request(stream, request, gateway, out);
    }

    /// The client sent bytes on an exchange that is a tunnel.
    fn tunnel_data(
        &mut self,
        stream: u64,
        data: &[u8],
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    );

    /// An exchange ended before the handler ended it: the client reset or
    /// closed it, the connection went away, or the framing layer abandoned
    /// it. The handler forgets the exchange and ends any subscription behind
    /// it. Nothing more may be sent for `stream`.
    fn stream_closed(&mut self, stream: u64, gateway: &mut dyn Dispatch);

    /// A reply or a push arrived from the gateway for a request this handler
    /// submitted.
    fn outbound(&mut self, outbound: Outbound, gateway: &mut dyn Dispatch, out: &mut Vec<HttpOut>);

    /// Does time-based work, such as keep-alive pings. Called when the time
    /// from `next_timeout` has come.
    fn tick(&mut self, now: Nanos, gateway: &mut dyn Dispatch, out: &mut Vec<HttpOut>);

    /// When `tick` next needs calling, if at all.
    fn next_timeout(&self) -> Option<Nanos>;
}

/// Hands `request`, whose body has arrived in full, to `handler` on
/// `stream`, with `charge` made to hold the body: the bytes a framing layer
/// charged for the body go over with it rather than back to the budget, to
/// be taken again at once. Where the budget has no room for the part of the
/// body not charged yet, or there is no body, the charge is let go and the
/// request is handed over alone, for the handler to charge as it can.
pub fn hand_over<H: HttpHandler + ?Sized>(
    handler: &mut H,
    stream: u64,
    request: HttpRequest,
    mut charge: Charge,
    gateway: &mut dyn Dispatch,
    out: &mut Vec<HttpOut>,
) {
    let body = request.body.len();
    if body > 0 && charge.hold(gateway.budget(), body) {
        handler.request_held(stream, request, charge, gateway, out);
    } else {
        drop(charge);
        handler.request(stream, request, gateway, out);
    }
}

/// The limit on a request body: the handler's `limit`, and no more than all
/// of `budget`, which for a connection's share is its ceiling. A larger body
/// could never be held, however long the client waited, so a framing layer
/// answers it 413 as it does a body over the handler's limit.
pub fn body_limit_within(limit: usize, budget: &Budget) -> usize {
    budget.limit().map_or(limit, |most| limit.min(most))
}

/// Counts a request body of `bytes` turned away as too large in `budget`'s
/// refusals ([`Budget::refused`]) when it is larger than all of `budget`, as
/// a charge for it would have been: so a share's refusals show requests
/// turned away for their size as well as for want of room. Nothing is held.
pub fn count_too_large(budget: &Budget, bytes: u64) {
    let Some(most) = budget.limit() else {
        return;
    };
    if bytes > most as u64 {
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        let refused = !Charge::new().hold(budget, bytes);
        debug_assert!(refused, "a charge larger than its budget was held");
    }
}
