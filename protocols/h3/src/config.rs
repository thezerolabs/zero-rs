//! Limits and settings of the HTTP/3 carrier.

use zr_core::Nanos;

const SECOND: Nanos = 1_000_000_000;

/// Limits and settings for one HTTP/3 connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H3Config {
    /// The largest field section accepted, in bytes, counted as RFC 9114
    /// counts it: the length of every name and value plus 32 for each field.
    /// It is announced to the client as `SETTINGS_MAX_FIELD_SECTION_SIZE`
    /// and applies to header and trailer sections alike. A larger one is
    /// answered 431. No HEADERS frame longer than this is read either.
    pub max_field_section_size: usize,
    /// The most output, in bytes, that may wait for one streamed body or one
    /// tunnel. When a client reads so slowly that more than this is waiting,
    /// the stream is reset and the handler is told the exchange is closed.
    /// A whole response handed over in one piece is not counted.
    pub max_pending_output: usize,
    /// How many request streams may be open at once. One more is refused
    /// with `H3_REQUEST_REJECTED`, which tells the client that it may send
    /// the request again. The transport's own limit on two-way streams
    /// should be no higher than this.
    ///
    /// A stream refused for this limit counts against the limit on resets
    /// ([`H3Carrier::with_reset_limit`](crate::H3Carrier::with_reset_limit)),
    /// which is fair only while a client cannot meet this limit by keeping
    /// to the transport's: nothing tells an HTTP/3 client of this one. With
    /// the transport's limit higher, a client that opens all the streams it
    /// is allowed has each refusal counted, and with them its retries.
    pub max_request_streams: usize,
    /// How many of the open request streams may hold a request that has not
    /// arrived in full. While that many do, a new stream is refused with
    /// `H3_REQUEST_REJECTED`.
    ///
    /// A stream refused for this limit counts against the limit on resets
    /// too, and nothing tells a client of it either: set below
    /// `max_request_streams`, it can count a client that keeps to every
    /// limit it was told of.
    pub max_partial_requests: usize,
    /// How long a request that is still arriving, or output that waits for
    /// the client, may go with nothing moving at the minimum rate. When that
    /// long has passed a request is answered 408 and output is given up. A
    /// time too far ahead to count, such as `Nanos::MAX`, means no limit.
    pub request_idle_timeout: Nanos,
    /// The time in which what the connection holds for its client must be
    /// able to drain at the client's pace, in nanoseconds. Output waits only
    /// for a client that takes it at least at the rate that would drain all
    /// the connection holds in this time, counted as its share of the
    /// server's budget counts it, or at the minimum rate where that is more
    /// ([`Pace::rate_to_drain`](zr_gateway::Pace::rate_to_drain)). So a
    /// client that holds a large backlog at the minimum rate is given up
    /// after about [`request_idle_timeout`](H3Config::request_idle_timeout),
    /// not after the backlog's length at that rate. At the default, a client
    /// owed 16 MiB has to take about 28 KB a second of it at first, and one
    /// owed less than 600 KiB only the minimum rate. Zero asks for nothing
    /// beyond the minimum rate.
    pub drain_time: Nanos,
}

impl Default for H3Config {
    /// Field sections of 64 KiB, 1 MiB of pending output, 128 request
    /// streams, all of which may hold a partial request, 30 seconds for a
    /// request to make progress and ten minutes for what the connection
    /// holds to drain.
    fn default() -> H3Config {
        H3Config {
            max_field_section_size: 64 * 1024,
            max_pending_output: 1024 * 1024,
            max_request_streams: 128,
            max_partial_requests: 128,
            request_idle_timeout: 30 * SECOND,
            drain_time: 600 * SECOND,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let config = H3Config::default();
        assert_eq!(config.max_field_section_size, 65_536);
        assert_eq!(config.max_pending_output, 1_048_576);
        assert_eq!(config.max_request_streams, 128);
        assert_eq!(config.max_partial_requests, 128);
        assert_eq!(config.request_idle_timeout, 30_000_000_000);
        assert_eq!(config.drain_time, 600_000_000_000);
    }
}
