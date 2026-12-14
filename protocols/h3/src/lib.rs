//! The HTTP/3 carrier.
//!
//! [`H3Carrier`] speaks HTTP/3 (RFC 9114) for a server, on a connection that
//! has streams, which in production is a QUIC connection. It owns the bytes:
//! it reads requests off the client's streams, hands each complete
//! [`HttpRequest`](zr_http::HttpRequest) to an
//! [`HttpHandler`](zr_http::HttpHandler), and writes what the handler asks
//! for. It holds no meaning of its own, does no I/O and reads no clock.
//!
//! The parts it is made of are public, for whoever has to speak the protocol
//! from the other side, as the tests of this crate do: [`varint`] for QUIC's
//! variable-length integers, [`frame`] for frame headers and SETTINGS,
//! [`qpack`] for field compression and [`error`] for the error codes.
//!
//! # How it behaves
//!
//! * At the first `drive` the carrier opens its control stream and sends
//!   SETTINGS: a QPACK dynamic table of capacity zero, no blocked streams,
//!   the largest field section it accepts
//!   ([`H3Config::max_field_section_size`]), extended `CONNECT` enabled, and
//!   one setting without a meaning, as RFC 9114 section 7.2.4.1 asks. If the
//!   client does not allow the stream yet, or the stream does not take all
//!   of it, the rest follows at a later call. Requests are served meanwhile.
//! * It opens no QPACK encoder stream and no QPACK decoder stream. It never
//!   refers to a dynamic table and allows the client none, so there would be
//!   nothing to send on either (RFC 9204, section 4.2).
//! * The client's one-way streams are told apart by the type they start
//!   with. Its control stream and its two QPACK streams may each exist once
//!   and have to stay open. A push stream from a client is a connection
//!   error. A stream of any other type is not an error: the client is asked
//!   to stop sending on it, with `H3_STREAM_CREATION_ERROR`, and the
//!   connection goes on.
//! * On the client's control stream SETTINGS comes first and only once.
//!   GOAWAY and MAX_PUSH_ID are checked and noted, CANCEL_PUSH is an error
//!   because nothing is ever pushed, and frames of unknown types are
//!   skipped. On its QPACK streams, setting the table capacity to zero and
//!   cancelling a stream are accepted; every other instruction needs a
//!   dynamic table and is an error.
//! * A request is a HEADERS frame, any number of DATA frames, perhaps a
//!   HEADERS frame of trailers, and the end of the stream. Frames of unknown
//!   types are skipped wherever they come. Frames in another order, frames
//!   that belong on the control stream and frame types that only HTTP/2 has
//!   are connection errors of type `H3_FRAME_UNEXPECTED`. A stream that ends
//!   inside a frame is one of type `H3_FRAME_ERROR`.
//! * Before a handler sees a request it is checked as RFC 9114 section 4
//!   asks: the pseudo-header fields a request needs are there, once each
//!   and before every other field; field names are lowercase tokens; no
//!   field is about the connection, and `te` says nothing but `trailers`;
//!   the authority holds only what a URI allows there (RFC 3986 section
//!   3.2), without the comma, and `host` agrees with `:authority`;
//!   `content-length` is the length of the content. The checks are those of
//!   `zr_hcodec::request`, which HTTP/2 shares and HTTP/1.1 shares in part,
//!   so the three refuse the same inputs. A request that fails is
//!   malformed: its stream is reset with
//!   `H3_MESSAGE_ERROR` and the connection goes on. `cookie` fields that
//!   were split to compress better are joined again. Trailers are checked
//!   and discarded.
//! * A request is handed over when all of it has arrived, with `early` set
//!   if the connection says its bytes may still be early data. The limit for
//!   each body comes from the handler; a larger body is answered 413, or as
//!   the handler, asked first, answers it instead. A field section larger
//!   than the limit is answered 431. A request that does not arrive at the
//!   minimum rate is answered 408: it is given
//!   [`H3Config::request_idle_timeout`] to start with, and the content of
//!   its field sections and DATA frames buys more of that time at the rate
//!   set with [`H3Carrier::with_min_rate`], 1,024 bytes a second unless
//!   set otherwise. The handler sees none of these three.
//! * A `CONNECT` request is handed over as soon as its header section is
//!   in, with `protocol` set if it names one (RFC 9220). If the handler
//!   answers `HttpOut::Tunnel`, DATA frames carry the bytes of the tunnel
//!   both ways from then on. Until the handler has answered, the stream is
//!   not read.
//! * A response is written as the handler gives it: whole
//!   (`HttpOut::Response`), or as a head followed by pieces and an end
//!   (`HttpOut::Head`, `HttpOut::Data`, `HttpOut::End`). `HttpOut::Reset`
//!   resets the stream with `H3_REQUEST_CANCELLED` and asks the client to
//!   stop sending on it.
//! * What the connection does not take at once waits, and goes out when the
//!   stream is writable again. For a streamed body or a tunnel no more than
//!   [`H3Config::max_pending_output`] bytes may wait: a client that reads
//!   more slowly than that has its stream reset, and the handler is told
//!   through `stream_closed`.
//! * Output that waits, whole responses and the carrier's own answers
//!   included, is held to the same minimum rate as a request: it is given
//!   [`H3Config::request_idle_timeout`], and what the connection writes on
//!   request streams buys more at the rate. Where what the connection holds
//!   could not drain at that rate within [`H3Config::drain_time`], output is
//!   owed at the rate that would drain it in that time: the more it holds,
//!   the faster the client has to take it. Output that runs out of time has
//!   its stream reset with `H3_REQUEST_CANCELLED`, and the handler is told
//!   through `stream_closed`.
//! * What a stream holds when the carrier stops reading or writing it, the
//!   part of a header section that has arrived, the head of a request whose
//!   content is still arriving, counted by
//!   [`HttpRequest::head_bytes`](zr_http::HttpRequest::head_bytes), that
//!   content, what was read for a tunnel the handler has not accepted and
//!   output the connection has not taken, is charged to the server's budget
//!   that [`Dispatch`](zr_gateway::Dispatch) gives. When there is no room, a
//!   request that is still arriving is answered 503, with `retry-after: 1`
//!   and `zr-retry-after-ms: 1000`, and any other exchange has its stream
//!   reset with `H3_REQUEST_CANCELLED`. A request that arrives whole and a
//!   response the connection takes at once are never charged. The limit on
//!   a request's content is never more than all of that budget (a
//!   connection's share, as a server gives it): larger content could never
//!   be held, so it is answered 413, as soon as its declared length says so.
//! * No more than [`H3Config::max_request_streams`] request streams are
//!   open at once, and no more than [`H3Config::max_partial_requests`] of
//!   them may hold a request that is still arriving. A stream beyond either
//!   is refused with `H3_REQUEST_REJECTED`, which tells the client it may
//!   send the request again.
//! * A connection error closes the connection with the code RFC 9114
//!   section 8.1 or RFC 9204 section 6 gives it. However a connection ends,
//!   the handler is told through `stream_closed` about every exchange it
//!   still holds, and `is_done()` turns true.
//! * [`H3Carrier::shutdown`] starts a graceful shutdown: a GOAWAY frame
//!   names the first request stream that will not be served, later streams
//!   are refused with `H3_REQUEST_REJECTED`, the exchanges that are open are
//!   carried through, and then the connection is closed with `H3_NO_ERROR`.
//!
//! # What the connection has to provide
//!
//! * Streams. On a transport without them the carrier closes the connection
//!   at once with `H3_INTERNAL_ERROR`. Negotiating the protocol name `h3`
//!   in the handshake is the transport's job; the carrier does not look at
//!   it.
//! * Room for the client to open at least three one-way streams, as RFC
//!   9114 section 6.2 requires of every endpoint, and better a few more:
//!   clients open streams of reserved types to test that they are refused
//!   politely. The carrier itself opens one one-way stream.
//! * A limit on the client's two-way streams, best set to
//!   [`H3Config::max_request_streams`]. The carrier refuses what goes beyond
//!   its own limit, but only the transport can keep a client from trying.
//! * The client's streams announced in the order of their ids, each kind by
//!   itself, which is the order QUIC opens them in. An event for a stream
//!   below the highest one seen is taken to be about a stream the carrier
//!   is done with.
//! * On `close`, delivery of what `write` and `finish` have accepted before
//!   the connection goes away, at least when the code is `H3_NO_ERROR`. At
//!   the end of a shutdown the carrier finishes the last response and
//!   closes the connection in the same call, so a transport that drops
//!   unsent data on `close` would cut that response short.
//! * An idle timeout of its own. The carrier keeps a timer only for
//!   requests that are still arriving and for output that waits.
//! * If it accepts early data: session tickets that do not outlive a
//!   lowering of [`H3Config::max_field_section_size`]. A client sends early
//!   requests under the settings it remembers, and RFC 9114 section 7.2.4.2
//!   forbids a server to accept early data and then announce a lower limit.
//!
//! # Choices worth knowing
//!
//! * Time is never read. Until the first call to `drive`, and again after
//!   [`H3Carrier::shutdown`], `next_timeout` returns `Some(0)`, which asks
//!   the owner to call `drive` at once.
//! * `stream_closed` is called at most once for an exchange, only for one
//!   the handler was given, and never after the handler ended it itself
//!   with `HttpOut::Response`, `HttpOut::End` or `HttpOut::Reset`. What a
//!   handler says about an exchange it does not hold is ignored.
//! * A handler that asks for something out of order, such as data before a
//!   head or a tunnel for a request that is not a `CONNECT`, has that
//!   stream reset with `H3_INTERNAL_ERROR` and is told through
//!   `stream_closed`.
//! * A field section that cannot be decoded closes the connection with
//!   `QPACK_DECOMPRESSION_FAILED`, and so does one that refers to the
//!   dynamic table, which has no entries. The exception is a number too
//!   large to represent, which RFC 9204 section 7.4 makes an error of its
//!   stream alone.
//! * 431, 413 and 408 are complete responses of the carrier's own, with
//!   `content-length: 0`. The client is asked to stop sending the rest of
//!   the request with `H3_NO_ERROR`, since the response is no error.
//! * Framing fields belong to the carrier. A whole response gets the
//!   `content-length` of its body, whatever the handler said. The
//!   exceptions: a 304, and an answer to `HEAD` that was given no body, keep
//!   the handler's value, and a 1xx, a 204 and a 2xx answer to `CONNECT`
//!   have none. A streamed response keeps the handler's value. Fields about
//!   the connection, and fields with an invalid name or value, are left out
//!   rather than sent. Names are sent in lowercase.
//! * A final response gets a `date` field from `Dispatch::wall()` unless
//!   the handler supplied one.
//! * A client that resets a request stream before its request is complete
//!   gets the stream reset with `H3_REQUEST_REJECTED`, and the handler
//!   never hears of it. A client that resets a tunnel gets it reset with
//!   `H3_REQUEST_CANCELLED`. A client that asks the carrier to stop sending
//!   a response gets the stream reset with the code it gave. In the last
//!   two cases the handler is told through `stream_closed` if it holds the
//!   exchange.
//! * Streams the client brings to an end early are counted: its own resets
//!   and STOP_SENDING frames, the resets for what it gets wrong, for output
//!   it leaves lying or lets grow past what may wait for it, and for
//!   streams it opens past the limits. More than 1,000 within 30 seconds,
//!   or what [`H3Carrier::with_reset_limit`] sets, close the connection with
//!   `H3_EXCESSIVE_LOAD`. A stream is counted once, however many of these
//!   it meets. Resets a handler asks for or brings on, the carrier's own
//!   complete answers and streams refused after a GOAWAY are not counted.
//! * When a client ends its side of a tunnel the exchange is over: the
//!   handler is told through `stream_closed`, what it had already sent is
//!   written, and the stream is finished.
//! * A whole response is not counted against
//!   [`H3Config::max_pending_output`]: the handler chose its size. It waits
//!   for as long as the client takes it at the rate output is owed at.
//! * The client's `SETTINGS_MAX_FIELD_SECTION_SIZE` is recorded, and can be
//!   read with [`H3Carrier::peer_settings`], but responses are not measured
//!   against it.
//! * A request with `expect: 100-continue` is sent 100 (Continue) by the
//!   carrier, once its header section has been taken and the stream has
//!   nothing more to read with none of the content there yet, so that a
//!   client that waits for it sends its body. A request that arrived whole,
//!   one refused at its head (413 for a `content-length` past the handler's
//!   limit), one for which the handler takes no body, whose body is answered
//!   without being asked for, and a `CONNECT` are not. The handler interface
//!   has no call for other interim (1xx) responses, and none are sent.
//! * No server push, no dynamic table, no prioritisation (PRIORITY_UPDATE
//!   frames are skipped as unknown: priorities are hints a server may
//!   ignore), and no datagrams.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod carrier;
mod config;
mod control;
pub mod error;
pub mod frame;
pub mod qpack;
mod request;
pub mod varint;

pub use carrier::H3Carrier;
pub use config::H3Config;
