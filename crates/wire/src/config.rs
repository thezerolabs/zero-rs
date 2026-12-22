//! Limits and settings of the native protocol's carrier.

use zr_core::Nanos;

use crate::frame::{
    CAPABILITIES, DEFAULT_MAX_BATCH, DEFAULT_MAX_BATCH_FRAME, DEFAULT_MAX_BLOB_FRAME,
    DEFAULT_MAX_FRAME, FrameLimits, MAX_BATCH,
};

const SECOND: Nanos = 1_000_000_000;

/// The smallest value a frame limit is taken to have. A refusal always fits
/// a frame of this size, so the carrier can always answer.
pub(crate) const MIN_FRAME_LIMIT: usize = 1024;

/// Limits and settings for one connection that speaks the native protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireConfig {
    /// The largest `MESSAGE` frame accepted, as the value of its length
    /// field: the type byte and the encoded message. A larger frame, up to
    /// four times as large, is discarded and its request refused with the
    /// code `TooLarge`; a larger one still ends the connection with a
    /// `GOAWAY`. Never taken to be less than 1024.
    ///
    /// A server holds it to the gateway's limits when it starts: the
    /// largest message they allow must fit.
    pub max_frame: usize,
    /// The largest `STORE_BLOB` frame accepted, as the value of its length
    /// field: the type byte, the request id, the credential with its length
    /// and the blob. The first larger frame on a connection, up to twice as
    /// large, is discarded and its request refused with the code
    /// `TooLarge`; a larger one, or a second, ends the connection with a
    /// `GOAWAY`. Never taken to be less than 1024.
    ///
    /// The larger of this and `max_frame` is also the largest `OUTBOUND`
    /// frame the carrier sends, unless the client takes less: what it said
    /// in its hello, or, with no hello, what a client of zero-rs 0.2 takes.
    /// A reply that would need a larger one is replaced by a refusal with
    /// the code `TooLarge`, unless it is the reply to a command carried
    /// out: that is replaced by the reply `Withheld` for a client that
    /// named [`CAP_WITHHELD`](crate::frame::CAP_WITHHELD), and by a refusal
    /// with the code `Internal` for any other.
    pub max_blob_frame: usize,
    /// The largest `MESSAGE_BATCH` frame accepted, as the value of its
    /// length field. A larger frame ends the connection with a `GOAWAY`.
    /// Never taken to be less than 1024.
    ///
    /// It is also the most an `OUTBOUND_BATCH` from the carrier may be,
    /// though the carrier gathers no more than 64 KiB in one (D258).
    pub max_batch_frame: usize,
    /// The most messages a `MESSAGE_BATCH` may carry. A batch with more, or
    /// with none, ends the connection with a `GOAWAY`. Never taken to be
    /// less than 1, or more than 65,535, the most a batch's count can say.
    ///
    /// It is also the most replies and pushes the carrier gathers in one
    /// `OUTBOUND_BATCH`, up to 4096 (D258).
    pub max_batch_messages: usize,
    /// The most requests that may be with the gateway at once. When that
    /// many are waiting for their replies, the carrier stops reading the
    /// connection until one is answered, which holds the client back. Never
    /// taken to be less than 1.
    ///
    /// The carrier looks between frames, and hands the gateway every message
    /// of a batch, so a batch can take the count past this by up to
    /// [`max_batch_messages`](Self::max_batch_messages) less one. The
    /// gateway's own limit still holds for each message (D260).
    pub max_in_flight: usize,
    /// The most subscriptions the connection may have open or be asking for.
    /// A subscribe beyond that is refused with the code `RateLimited` and
    /// never reaches the gateway.
    pub max_subscriptions: usize,
    /// The most output, in bytes, that may wait for the connection to take
    /// it. While that much is waiting the carrier reads no more requests. A
    /// reply to a request that fits the connection's memory budget
    /// ([`Budget::admit_reply`](zr_gateway::Budget::admit_reply)) is queued
    /// all the same; one that does not fit is replaced by an `Overloaded`
    /// refusal (`"the server is short of memory"`) while keeping the
    /// connection open. If a push leaves more than this waiting, the client
    /// is taken to be too slow for its subscriptions and the connection is
    /// closed. Never taken to be less than 1.
    pub max_pending_output: usize,
    /// How long the connection may go without a complete frame from the
    /// client before it is closed. A client with nothing to say sends a
    /// `PING` now and then. Time the client spends waiting for the server
    /// does not count: while a request is unanswered or output is waiting to
    /// be sent the clock is stopped, and it starts afresh afterwards.
    ///
    /// Nor does the time a frame takes to arrive. A frame that has begun is
    /// held to [`WireConfig::min_rate`] instead, whatever else the
    /// connection waits for: it may stand still for this long, and the
    /// bytes that come of it buy time only at that rate, and never more
    /// than this much. So a frame of any size that keeps to the rate is
    /// given the time it needs, and the clock starts afresh when it has
    /// ended (DX11802). With no minimum rate a frame that is arriving does
    /// not stop the clock: it has to end before the clock runs out
    /// (DX11803).
    pub idle_timeout: Nanos,
    /// How long a new connection may take to send the preface before it is
    /// closed.
    pub preface_timeout: Nanos,
    /// How long output that waits for the client may stand still before
    /// the connection is closed. What the client takes buys time only at
    /// [`WireConfig::min_rate`], or at the higher rate
    /// [`WireConfig::drain_time`] asks of a connection that holds more, and
    /// never more than this much (DX11800).
    /// It is also the longest a connection is kept open to send what was
    /// queued ahead of a `GOAWAY`, at whatever rate the client takes it.
    pub write_timeout: Nanos,
    /// The fewest bytes a second a client may move while it owes bytes:
    /// while output waits for it, and while a frame of its own is still
    /// arriving. A client that keeps to it is never closed for being slow.
    /// One below it is closed after about `grace / (1 - rate / min_rate)`,
    /// and one that moves a byte now and then after about `grace`, where
    /// `grace` is `write_timeout` for output and `idle_timeout` for a
    /// frame. Zero asks for no rate: any byte the client takes then starts
    /// `write_timeout` again, and a frame has no time of its own (DX11801,
    /// DX11803). For output the rate is raised for a connection that holds
    /// more than it drains within [`WireConfig::drain_time`].
    pub min_rate: u32,
    /// The time in which what the connection holds for its client must be
    /// able to drain at the client's pace, in nanoseconds. Output waits only
    /// for a client that takes it at least at the rate that would drain all
    /// the connection holds in this time, counted as its share of the
    /// server's budget counts it, or at [`WireConfig::min_rate`] where that
    /// is more ([`Pace::rate_to_drain`](zr_gateway::Pace::rate_to_drain)).
    /// So a client that holds a large backlog at the minimum rate is given
    /// up after about [`WireConfig::write_timeout`], not after the
    /// backlog's length at that rate. At the default, a client owed 4 MiB
    /// has to take about 7 KB a second of it at first, and one owed less
    /// than 600 KiB only the minimum rate. Zero asks for nothing beyond the
    /// minimum rate.
    pub drain_time: Nanos,
    /// The capabilities the server names in its hello, of those this crate
    /// knows: [`CAPABILITIES`] and [`CAP_AFFINE`](crate::frame::CAP_AFFINE).
    /// A bit it does not know is not named. A capability is in use where the
    /// client names it too.
    pub capabilities: u32,
}

impl Default for WireConfig {
    /// Frames of 1 MiB plus 16 KiB, blob frames of 64 MiB plus 65,599
    /// bytes (room for the longest credential), which hold what the
    /// gateway's default limits allow, batch frames of 4 MiB plus 64 bytes
    /// with at most 4096 messages,
    /// 1024 requests in flight, 1024 subscriptions, 4 MiB of pending output,
    /// 60 seconds idle, 5 seconds for the preface, 30 seconds for stalled
    /// output, a minimum rate of 1024 bytes a second and ten minutes for
    /// what the connection holds to drain.
    fn default() -> WireConfig {
        WireConfig {
            max_frame: DEFAULT_MAX_FRAME,
            max_blob_frame: DEFAULT_MAX_BLOB_FRAME,
            max_batch_frame: DEFAULT_MAX_BATCH_FRAME,
            max_batch_messages: DEFAULT_MAX_BATCH,
            max_in_flight: 1024,
            max_subscriptions: 1024,
            max_pending_output: 4 * 1024 * 1024,
            idle_timeout: 60 * SECOND,
            preface_timeout: 5 * SECOND,
            write_timeout: 30 * SECOND,
            min_rate: 1024,
            drain_time: 600 * SECOND,
            capabilities: CAPABILITIES,
        }
    }
}

impl WireConfig {
    /// The frame limits these settings give, with the floors applied.
    pub fn limits(&self) -> FrameLimits {
        FrameLimits {
            max_frame: self.max_frame.max(MIN_FRAME_LIMIT),
            max_blob_frame: self.max_blob_frame.max(MIN_FRAME_LIMIT),
            max_batch_frame: self.max_batch_frame.max(MIN_FRAME_LIMIT),
            max_batch: self.max_batch_messages.clamp(1, MAX_BATCH),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_as_documented() {
        let config = WireConfig::default();
        assert_eq!(config.max_frame, 1024 * 1024 + 16 * 1024);
        assert_eq!(config.max_blob_frame, 64 * 1024 * 1024 + 65_599);
        assert_eq!(config.max_batch_frame, 4 * 1024 * 1024 + 64);
        assert_eq!(config.max_batch_messages, 4096);
        assert_eq!(config.max_in_flight, 1024);
        assert_eq!(config.max_subscriptions, 1024);
        assert_eq!(config.max_pending_output, 4 * 1024 * 1024);
        assert_eq!(config.idle_timeout, 60_000_000_000);
        assert_eq!(config.preface_timeout, 5_000_000_000);
        assert_eq!(config.write_timeout, 30_000_000_000);
        assert_eq!(config.min_rate, 1024);
        assert_eq!(config.drain_time, 600_000_000_000);
        assert_eq!(config.capabilities, CAPABILITIES);
        assert_eq!(config.limits(), FrameLimits::default());
    }

    #[test]
    fn frame_limits_have_a_floor() {
        let config = WireConfig {
            max_frame: 0,
            max_blob_frame: 10,
            ..WireConfig::default()
        };
        assert_eq!(
            config.limits(),
            FrameLimits {
                max_frame: 1024,
                max_blob_frame: 1024,
                max_batch_frame: DEFAULT_MAX_BATCH_FRAME,
                max_batch: DEFAULT_MAX_BATCH,
            }
        );
    }

    #[test]
    fn batch_limits_have_a_floor_and_a_ceiling() {
        let config = WireConfig {
            max_batch_frame: 3,
            max_batch_messages: 0,
            ..WireConfig::default()
        };
        let limits = config.limits();
        assert_eq!((limits.max_batch_frame, limits.max_batch), (1024, 1));
        let config = WireConfig {
            max_batch_messages: 100_000,
            ..WireConfig::default()
        };
        assert_eq!(config.limits().max_batch, 65_535);
    }
}
