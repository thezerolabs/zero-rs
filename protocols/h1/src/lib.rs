//! The HTTP/1.1 carrier.
//!
//! [`H1Carrier`] speaks HTTP/1.1 (and answers HTTP/1.0) on a single-stream
//! connection. It owns the bytes: it parses requests, hands each complete
//! [`HttpRequest`](zr_http::HttpRequest) to an
//! [`HttpHandler`](zr_http::HttpHandler), and writes what the handler asks
//! for. It holds no meaning of its own.
//!
//! # How it behaves
//!
//! * One exchange at a time, in order. While a response is pending, or while
//!   an earlier response has not been fully handed to the connection, nothing
//!   more is read. Pipelined requests wait in the transport, which is the
//!   back-pressure. The one exception is a response that streams: then up
//!   to a request head's worth is read and held, so that a client that ends
//!   its side is noticed. That ends the exchange, the handler is told the
//!   stream closed, and the connection closes once what is queued is sent.
//! * Request bodies are framed by `Content-Length` or by the chunked transfer
//!   coding. Trailers are checked and discarded. The limit for each body
//!   comes from the handler; a larger body is answered 413, or as the
//!   handler, asked first, answers it instead, and the connection closes
//!   after the answer.
//! * Framing that could be read two ways is refused (RFC 9112 section 6.3):
//!   `Content-Length` together with `Transfer-Encoding`, differing or
//!   malformed `Content-Length` values, a `Transfer-Encoding` that does not
//!   end in `chunked`, and `Transfer-Encoding` in an HTTP/1.0 request.
//! * The `Host` field, and the authority of a target in absolute form, hold
//!   only what a URI allows there (RFC 3986 section 3.2), without the
//!   comma. That check and the one of a `Content-Length` value are those of
//!   `zr_hcodec::request`, which HTTP/2 and HTTP/3 use too, so the three
//!   refuse the same inputs.
//! * A request the carrier turns down gets 400, 408, 413, 414, 431, 501,
//!   503 or 505 and the connection is closed after the response.
//! * Every buffer is bounded and every wait has a deadline. A client that
//!   stops reading a streamed body or a tunnel is cut off once
//!   [`H1Config::max_pending_output`] bytes are waiting, whether or not the
//!   handler has ended the stream or the tunnel since. A whole response is
//!   not counted against that bound: the handler chose its size.
//! * Output that waits is held to a minimum rate, in every phase and for a
//!   whole response too. It is given [`H1Config::write_timeout`], and what
//!   the connection takes buys only the time it is worth at
//!   [`H1Config::min_rate`], or at the rate that would drain all the
//!   connection holds within [`H1Config::drain_time`] where that is more.
//!   A client that keeps to the rate is never cut off; one that takes
//!   nothing, or a byte now and then, has its connection closed. The wait for the next request starts only once the
//!   last response has left.
//! * A request that is arriving is held to the same rate. A body is given
//!   [`H1Config::body_timeout`] and a head [`H1Config::head_timeout`], and
//!   what arrives buys only the time it is worth at the rate: a body that
//!   keeps to it is given the time it needs, whatever its size, and one
//!   that falls behind is answered 408. Of a chunked body only the content
//!   counts, so its framing and its trailers buy no time.
//! * What a connection holds when the carrier returns, the part of a request
//!   body that has arrived and output the client has not taken, is charged
//!   to the server's budget that [`Dispatch`](zr_gateway::Dispatch) gives.
//!   When there is no room, a request whose body is arriving is answered
//!   503, with `retry-after: 1` and `zr-retry-after-ms: 1000`, and otherwise
//!   the connection is given up. A request that arrives whole and a response
//!   that is written at once are never charged. The limit on a body is never
//!   more than all of that budget (a connection's share, as a server gives
//!   it): a larger body could never be held, so it is answered 413, as soon
//!   as its declared length says so.
//!
//! # Choices worth knowing
//!
//! * Time is never read. Until the first call to `drive`, `next_timeout`
//!   returns `Some(0)`, which asks the owner to call `drive` at once so the
//!   first deadline can be set from the time it passes in.
//! * A clean close is `finish` on the stream followed by `is_done()`; the
//!   owner flushes and drops the connection. The carrier does not linger to
//!   read what a client is still sending after an error response (RFC 9112
//!   section 9.6 describes that as a job for the side that owns the socket).
//!   An abrupt close (`HttpOut::Reset`, a client that stopped reading) uses
//!   `Connection::close` with a non-zero code.
//! * `CONNECT` is answered 501: this is an origin server, and HTTP/1.1 has no
//!   extended `CONNECT`.
//! * Any HTTP version other than 1.0 and 1.1 is answered 505.
//! * A response to an HTTP/1.0 request closes the connection. A streamed
//!   response to an HTTP/1.0 request is not chunked; its end is the close.
//! * Unknown expectations in `Expect` are ignored. Only `100-continue` is
//!   acted on: a request whose body is still to come is sent a 100 response,
//!   unless the handler takes no body for it, whose body is then answered
//!   without being asked for.
//! * Framing fields belong to the carrier. `content-length`,
//!   `transfer-encoding` and `keep-alive` fields from a handler are left out
//!   and the carrier writes its own. Of a handler's `connection` field,
//!   `close` ends the connection after the response, `keep-alive` is dropped,
//!   and any other option, such as the `Upgrade` that goes with a 426, is
//!   sent in the one `connection` field the carrier writes. The response
//!   that opens a tunnel is the exception: it is written as given.
//! * Header fields a handler supplies with an invalid name, or with a
//!   carriage return, line feed or NUL in the value, are left out of the
//!   response rather than sent.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod carrier;
mod config;
mod parse;

pub use carrier::H1Carrier;
pub use config::H1Config;
