//! Limits and settings of the HTTP/1.1 carrier.

use zr_core::Nanos;

const SECOND: Nanos = 1_000_000_000;

/// Limits and settings for one HTTP/1.1 connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H1Config {
    /// The largest request head accepted, in bytes: the request line and the
    /// header fields, up to and including the empty line. A larger head is
    /// answered 431, or 414 if the request line alone does not fit. The same
    /// limit applies to the trailer section of a chunked body.
    pub max_head_bytes: usize,
    /// The most header fields accepted in a request head, and in a trailer
    /// section. More are answered 431.
    pub max_headers: usize,
    /// How long a client may take to send a complete request head, counted
    /// from its first byte. A head that is still incomplete then is answered
    /// 408. It is also how long a new connection may stay silent before it
    /// is closed.
    pub head_timeout: Nanos,
    /// How long a client may take to send a complete request body, counted
    /// from the end of the head. A body that is still incomplete then is
    /// answered 408.
    pub body_timeout: Nanos,
    /// How long a connection may sit between requests with nothing arriving
    /// before it is closed.
    pub idle_timeout: Nanos,
    /// How long output may wait without the connection taking any of it
    /// before the connection is closed. What the connection takes buys only
    /// the time it is worth at [`min_rate`](H1Config::min_rate), and never
    /// more than this long from when it was taken.
    pub write_timeout: Nanos,
    /// The slowest a client may take what waits for it, in bytes a second,
    /// once it has used up the [`write_timeout`](H1Config::write_timeout) it
    /// starts with: a whole response, a streamed body and a tunnel alike.
    /// Bytes that the connection takes push the deadline on by the time
    /// they are worth at this rate, so a client that keeps to it is never
    /// cut off, and one that takes a byte now and then is cut off about as
    /// soon as one that takes none (DX11750). Zero asks for no rate: any
    /// byte then starts the time again.
    pub min_rate: u32,
    /// The most output, in bytes, that may wait for a streamed body or a
    /// tunnel. When a client reads so slowly that more than this is waiting,
    /// the exchange is abandoned and the connection closed. The bound holds
    /// until that output has left, also once the handler has ended the
    /// stream or the tunnel. A whole response is not counted: the handler
    /// chose its size and nothing is added to it while it leaves (DX11751).
    pub max_pending_output: usize,
    /// If set, sent as an `alt-svc` header field with every response, which
    /// is how clients learn that HTTP/3 is available. For example
    /// `h3=":443"; ma=86400`.
    pub alt_svc: Option<String>,
}

impl Default for H1Config {
    /// A 16 KiB head, 64 header fields, 10 seconds for a head, 30 seconds for
    /// a body, 60 seconds idle, 30 seconds for stalled output, 1 KiB a
    /// second at the least, 1 MiB of pending output and no `alt-svc`.
    fn default() -> H1Config {
        H1Config {
            max_head_bytes: 16 * 1024,
            max_headers: 64,
            head_timeout: 10 * SECOND,
            body_timeout: 30 * SECOND,
            idle_timeout: 60 * SECOND,
            write_timeout: 30 * SECOND,
            min_rate: 1024,
            max_pending_output: 1024 * 1024,
            alt_svc: None,
        }
    }
}
