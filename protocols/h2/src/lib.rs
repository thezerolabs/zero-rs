//! The HTTP/2 carrier.
//!
//! [`H2Carrier`] speaks HTTP/2 (RFC 9113) for a server on a single-stream
//! connection, which in production is a TLS or TCP connection. It owns the
//! bytes: it reads frames, hands each complete
//! [`HttpRequest`](zr_http::HttpRequest) to an
//! [`HttpHandler`](zr_http::HttpHandler), and writes what the handler asks
//! for. It holds no meaning of its own, does no I/O and reads no clock.
//!
//! Header compression is in [`hpack`], which is public for whoever has to
//! speak the protocol from the other side, as the tests of this crate do.
//!
//! # How it behaves
//!
//! * At the first `drive` the carrier sends its SETTINGS: the stream limit,
//!   the stream window, a frame size of 16,384, the header list limit, no
//!   push, and extended `CONNECT` enabled (RFC 8441). A WINDOW_UPDATE raises
//!   the connection window to [`H2Config::connection_window_size`]. The
//!   client has to send the connection preface and then a SETTINGS frame,
//!   within [`H2Config::handshake_timeout`].
//! * Every frame is checked as RFC 9113 section 6 asks, and what is wrong is
//!   answered as section 5.4 asks: with RST_STREAM when one stream is at
//!   fault and the connection can go on, and otherwise with GOAWAY, after
//!   which the connection ends once the GOAWAY is written. PRIORITY frames
//!   and the priority fields of HEADERS are read and not acted on. Frames of
//!   unknown types are ignored.
//! * A request is a header block, any number of DATA frames and perhaps a
//!   block of trailers. It is checked as section 8 asks before a handler
//!   sees it: the pseudo-header fields a request needs are there, once each
//!   and before every other field; names are lowercase; no field is about
//!   the connection, and `te` says nothing but `trailers`; the authority
//!   holds only what a URI allows there (RFC 3986 section 3.2), without the
//!   comma; `content-length` is the length of the content. The checks are
//!   those of `zr_hcodec::request`, which HTTP/3 shares and HTTP/1.1 shares
//!   in part, so the three refuse the same inputs. A request that fails is
//!   malformed: its stream is reset with PROTOCOL_ERROR. Trailers are
//!   checked and discarded.
//! * A request is handed over when all of it has arrived, with `early` set
//!   if the connection says its bytes may still be early data. The limit for
//!   each body comes from the handler; a larger body is answered 413, or as
//!   the handler, asked first, answers it instead. A header list larger
//!   than the limit is answered 431, and a request that stops arriving is
//!   answered 408; the handler sees neither of these two.
//! * A `CONNECT` request with `:protocol` is handed over as soon as its
//!   header block has arrived, with `protocol` set. If the handler answers
//!   `HttpOut::Tunnel`, DATA frames carry the tunnel's bytes both ways from
//!   then on. Bytes the client sends before the handler has answered are
//!   held, up to one stream window of them. A `CONNECT` without `:protocol`
//!   is answered 501.
//! * Flow control is kept in both directions. Room on a stream is given back
//!   as its body is taken, and room on the connection as soon as DATA
//!   arrives, padding included in both. Nothing is sent beyond the client's
//!   windows: what cannot go yet waits on its stream, and the streams that
//!   can send take turns, one frame each.
//! * Every buffer is bounded and every wait has a deadline. A streamed body
//!   or tunnel with more than [`H2Config::max_pending_output`] bytes waiting
//!   is reset and the handler is told through `stream_closed`. A stream that
//!   the client leaves waiting for [`H2Config::stream_timeout`] is reset,
//!   output the connection does not take for [`H2Config::write_timeout`]
//!   closes it, and a connection with no stream for
//!   [`H2Config::idle_timeout`] is shut down. A client that takes the data
//!   of its responses, or the connection's output, more slowly than
//!   [`H2Config::min_rate`], or sends a request body more slowly than
//!   that, is treated as one that moves none: bytes that move push a
//!   deadline on only by the time they are worth at that rate, and a frame
//!   that carries none of a response or a body pushes on none. Output is
//!   owed at a higher rate where what the connection holds could not drain
//!   at the minimum rate within [`H2Config::drain_time`]: the more it
//!   holds, the faster the client has to take it.
//! * What a stream holds for the client is charged to the server's budget
//!   that [`Dispatch`](zr_gateway::Dispatch) gives: the head of a request
//!   whose body is still to come, from its header block on, counted by
//!   [`HttpRequest::head_bytes`](zr_http::HttpRequest::head_bytes), the part
//!   of the body that has arrived and tunnel data the handler has not
//!   taken, as each DATA frame comes, and output, after each attempt to send
//!   it. The one header block a connection may have arriving at a time, of
//!   at most [`H2Config::max_header_block_size`], is not charged. When
//!   there is no room, a request whose body is arriving is answered 503,
//!   with `retry-after: 1` and `zr-retry-after-ms: 1000`, and a stream whose
//!   output or tunnel data does not fit is reset with CANCEL. The limit on a
//!   body is never more than all of that budget (a connection's share, as a
//!   server gives it): a larger body could never be held, so it is answered
//!   413, as soon as its declared length says so.
//!   A body that comes whole in the DATA frame that ends its stream, and
//!   output that is sent at once, are never charged.
//! * Clients that are out to waste the server's work are cut off with
//!   ENHANCE_YOUR_CALM: too many stream resets in a window of time, too
//!   many SETTINGS frames in that time, a header block that grows too large
//!   or takes too long across CONTINUATION frames, too many frames in a row
//!   with nothing in them, and PING or SETTINGS frames sent faster than
//!   their acknowledgements are read.
//! * [`H2Carrier::shutdown`], a GOAWAY from the client and the idle timeout
//!   all end the connection in order: GOAWAY names the last stream that was
//!   taken on, the streams that are open are finished, later ones are
//!   ignored, and then the stream is finished and `is_done()` is true. The
//!   `shutdown` of the `Carrier` trait does the same and writes the first
//!   GOAWAY before it returns.
//! * A shutdown of the server's with streams open sends two GOAWAY frames
//!   (RFC 9113 section 6.8). The first names the highest stream id there
//!   can be and has a PING behind it; requests the client sent before it
//!   heard are still served. The second names the last stream taken on,
//!   and goes when the client answers the PING, when it sends a GOAWAY of
//!   its own, or [`H2Config::handshake_timeout`] after the first if it does
//!   neither. The connection ends once the second has gone and the streams
//!   are finished. With nothing open, one GOAWAY is sent and the connection
//!   ends.
//!
//! # What the connection has to provide
//!
//! * One stream, `StreamId::SINGLE`, that carries HTTP/2 from its first
//!   byte. Choosing the protocol, by the name `h2` in the TLS handshake or
//!   by the look of the first bytes, is the owner's job. Bytes that do not
//!   begin with the client's connection preface are answered with a GOAWAY.
//! * The events its contract promises. The carrier reads at the first
//!   `drive`, and after a read that found nothing it reads again only when
//!   `ConnEvent::Readable` is reported. After a `write` that took less than
//!   it was offered, it writes again only when `ConnEvent::Writable` is
//!   reported.
//! * A call to `drive` whenever the connection has events and whenever
//!   `next_timeout` is due. The time it asks for can change with every call.
//! * On `finish`, delivery of what `write` has accepted. The carrier ends a
//!   connection by writing its last frames, a GOAWAY among them if there was
//!   an error, and finishing the stream in the same call.
//!
//! # Choices worth knowing
//!
//! * Time is never read. Until the first call to `drive`, `next_timeout`
//!   returns `Some(0)`, which asks the owner to call `drive` at once so the
//!   first deadline can be set from the time it passes in. It does the same
//!   after [`H2Carrier::shutdown`], so that the GOAWAY is sent.
//! * No frame larger than 16,384 bytes is accepted or sent, whatever the
//!   client allows. A larger frame from the client is a connection error of
//!   type FRAME_SIZE_ERROR for every frame type.
//! * A malformed request is reset, not answered 400, as RFC 9113 section
//!   8.1.1 allows. A stream that is refused or malformed is not counted in
//!   the last stream id that GOAWAY names.
//! * A response that is complete before its request is ends the stream with
//!   RST_STREAM(NO_ERROR) after the response, as section 8.1 describes. This
//!   is what happens after a 413, a 431 and a 408.
//! * The stream window that is advertised applies once the client has
//!   acknowledged the SETTINGS frame. Until then streams are held to the
//!   65,535 bytes the protocol starts with.
//! * Response header blocks are compressed with the static table and
//!   Huffman coding only. Nothing is added to the dynamic table, so nothing
//!   a response says can be recovered by probing the compression. A table
//!   size update is sent when the client's SETTINGS_HEADER_TABLE_SIZE asks
//!   for one.
//! * Framing fields belong to the carrier. A handler's `content-length` is
//!   replaced by the length of the body, except in answer to `HEAD`, with a
//!   304, and on a response whose body is streamed, where the handler's
//!   value is the only one there is. Fields that may not be sent over HTTP/2
//!   (connection-specific fields, names that are not lowercase tokens,
//!   values with a carriage return, line feed or NUL) are left out rather
//!   than sent. `date` is added unless the handler gave one, and `alt-svc`
//!   if [`H2Config::alt_svc`] is set.
//! * `Expect: 100-continue` on a request whose body is still to come is
//!   answered with a 100 response, unless the handler takes no body for it,
//!   whose body is then answered without being asked for.
//! * The end of the client's side of the connection ends the connection:
//!   every open exchange is closed, what is already in frames is written,
//!   and the stream is finished. The carrier does not linger to read what a
//!   client is still sending after a GOAWAY; that is for the side that owns
//!   the socket.
//! * An orderly shutdown has no time limit of its own, beyond the wait for
//!   the answer to its PING. A stream that a handler holds open, such as a
//!   tunnel, keeps a draining connection open until the owner drops it.
//! * The bound on pending output is looked at after an attempt to send, so a
//!   piece larger than the bound is fine if the client's windows take enough
//!   of it at once.
//! * A SETTINGS frame costs one walk over the open streams at most, however
//!   many SETTINGS_INITIAL_WINDOW_SIZE it holds, and none when no value in
//!   it differs from the one in force. The last of them is the one applied.
//!   Each is still checked in its place: one that would take a stream
//!   window past the largest there is ends the connection, whatever follows
//!   it in the frame.
//! * A reset counts against [`H2Config::max_resets`] when the client brings
//!   it on. By a frame it sends: the client's own reset of an open stream, a
//!   reset that answers its mistake, and the reset of an extended `CONNECT`
//!   that the handler has not answered, whether the client ended it or sent
//!   bytes ahead of the answer that the connection's own share of the
//!   server's budget had no room to keep. And by leaving what it asked for:
//!   a response that it did not take in time, streamed output that outgrew
//!   what may wait for it, and output that the connection's own share had
//!   no room for. Resets the carrier makes for other reasons do not count: a
//!   handler's `HttpOut::Reset`, the reset for something a handler asks
//!   that the exchange does not allow, output or early tunnel bytes that
//!   found the server's budget full while the connection kept to its share,
//!   and the reset after a complete response to a request that is still
//!   arriving.
//! * Whether output has room is judged by what a stream would hold, not by
//!   how fast its client reads: a response a handler gives whole is charged
//!   whole, so one larger than the connection's share is reset and counted
//!   against the client however fast it is. A larger response is for a
//!   handler to stream.
//! * Which budget was full, the carrier reads from the one that
//!   [`Dispatch`](zr_gateway::Dispatch) gives it: it takes that one for its
//!   connection's share, as a server gives it. Where one budget is given to
//!   the carriers of many connections with no share for each, output that
//!   finds it full, and early tunnel bytes that do, are counted against the
//!   client they were for, whoever filled it.
//! * Resets and SETTINGS frames are each counted over the
//!   [`H2Config::reset_window`] that ends at the one being counted, so there
//!   is no edge at which a count starts again. The count is kept in eight
//!   slices of that length, not as a time for each event. Never more than
//!   the limit pass in seven eighths of it, and a client that keeps to the
//!   limit in every stretch of it is never closed. In between, up to one
//!   short of twice the limit can pass in one stretch of it, as two bursts
//!   with seven eighths of it between them.
//! * Something a handler asks for that the state of the exchange does not
//!   allow, such as a second response, resets the stream with
//!   INTERNAL_ERROR. Output for a stream the handler no longer holds is
//!   ignored.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod carrier;
mod config;
mod frame;
pub mod hpack;
mod request;

pub use carrier::H2Carrier;
pub use config::H2Config;
