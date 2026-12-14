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
    /// How long a client may take over a request head, counted from its
    /// first byte. What arrives of the head buys only the time it is worth
    /// at [`min_rate`](H1Config::min_rate), and never more than this long
    /// from when it came; a head is small, so that is little. A head that
    /// is still incomplete when the time is up is answered 408. It is also
    /// how long a new connection may stay silent before it is closed.
    pub head_timeout: Nanos,
    /// How long a request body may stand still, counted from the end of the
    /// head. What arrives of the body buys the time it is worth at
    /// [`min_rate`](H1Config::min_rate), and never more than this long from
    /// when it came: a body that keeps to the rate is given the time it
    /// needs, whatever its size, and one that falls behind is answered 408
    /// (DX11753). With no minimum rate it is how long the whole body may
    /// take.
    pub body_timeout: Nanos,
    /// How long a connection may sit between requests with nothing arriving
    /// before it is closed.
    pub idle_timeout: Nanos,
    /// How long output may wait without the connection taking any of it
    /// before the connection is closed. What the connection takes buys only
    /// the time it is worth at [`min_rate`](H1Config::min_rate), or at the
    /// higher rate [`drain_time`](H1Config::drain_time) asks of a connection
    /// that holds more, and never more than this long from when it was
    /// taken.
    pub write_timeout: Nanos,
    /// The slowest a client may be, in bytes a second, once it has used up
    /// the time it starts with: [`write_timeout`](H1Config::write_timeout)
    /// to take what waits for it, a whole response, a streamed body and a
    /// tunnel alike; [`body_timeout`](H1Config::body_timeout) to send a
    /// request body; [`head_timeout`](H1Config::head_timeout) to send a
    /// request head. Bytes that move push the deadline on by the time they
    /// are worth at this rate, so a client that keeps to it is never cut
    /// off, and one that moves a byte now and then is cut off about as soon
    /// as one that moves none (DX11750, DX11753). Of a chunked body only
    /// its content counts, not its framing. For output the rate is raised
    /// for a connection that holds more than it drains within
    /// [`drain_time`](H1Config::drain_time).
    ///
    /// Zero asks for no rate, and then the times are what they were before
    /// there was one: any byte the connection takes starts the time for
    /// output again, and a head and a body each have their time as a whole.
    pub min_rate: u32,
    /// The time in which what the connection holds for its client must be
    /// able to drain at the client's pace, in nanoseconds. Output waits only
    /// for a client that takes it at least at the rate that would drain all
    /// the connection holds in this time, counted as its share of the
    /// server's budget counts it, or at [`min_rate`](H1Config::min_rate)
    /// where that is more ([`Pace::rate_to_drain`](zr_gateway::Pace::rate_to_drain)).
    /// So a client that holds a large response at the minimum rate is given
    /// up after about [`write_timeout`](H1Config::write_timeout), not after
    /// the response's length at that rate. At the default, a client owed
    /// 16 MiB has to take about 28 KB a second of it at first, and one owed
    /// less than 600 KiB only the minimum rate. Zero asks for nothing beyond
    /// the minimum rate.
    pub drain_time: Nanos,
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
    /// a body that stands still, 60 seconds idle, 30 seconds for stalled
    /// output, 1 KiB a second at the least, ten minutes for what the
    /// connection holds to drain, 1 MiB of pending output and no `alt-svc`.
    fn default() -> H1Config {
        H1Config {
            max_head_bytes: 16 * 1024,
            max_headers: 64,
            head_timeout: 10 * SECOND,
            body_timeout: 30 * SECOND,
            idle_timeout: 60 * SECOND,
            write_timeout: 30 * SECOND,
            min_rate: 1024,
            drain_time: 600 * SECOND,
            max_pending_output: 1024 * 1024,
            alt_svc: None,
        }
    }
}
