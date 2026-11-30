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
    /// before the connection is closed.
    pub write_timeout: Nanos,
    /// The most output, in bytes, that may wait for a streamed body or a
    /// tunnel. When a client reads so slowly that more than this is waiting,
    /// the exchange is abandoned and the connection closed.
    pub max_pending_output: usize,
    /// If set, sent as an `alt-svc` header field with every response, which
    /// is how clients learn that HTTP/3 is available. For example
    /// `h3=":443"; ma=86400`.
    pub alt_svc: Option<String>,
}

impl Default for H1Config {
    /// A 16 KiB head, 64 header fields, 10 seconds for a head, 30 seconds for
    /// a body, 60 seconds idle, 30 seconds for stalled output, 1 MiB of
    /// pending output and no `alt-svc`.
    fn default() -> H1Config {
        H1Config {
            max_head_bytes: 16 * 1024,
            max_headers: 64,
            head_timeout: 10 * SECOND,
            body_timeout: 30 * SECOND,
            idle_timeout: 60 * SECOND,
            write_timeout: 30 * SECOND,
            max_pending_output: 1024 * 1024,
            alt_svc: None,
        }
    }
}
