//! Limits and settings of the HTTP/2 carrier.

use zr_core::Nanos;

const SECOND: Nanos = 1_000_000_000;

/// Limits and settings for one HTTP/2 connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H2Config {
    /// The most streams a client may have open at once, advertised as
    /// SETTINGS_MAX_CONCURRENT_STREAMS. A stream beyond it is refused with
    /// REFUSED_STREAM, which tells the client the request was not acted on
    /// and may be sent again.
    pub max_concurrent_streams: u32,
    /// How many bytes of request body or tunnel data a client may send on
    /// one stream before it has to wait for the carrier to take them,
    /// advertised as SETTINGS_INITIAL_WINDOW_SIZE. At most 2^31 - 1; a
    /// larger value is taken as that.
    pub initial_window_size: u32,
    /// How many bytes of body a client may have in flight on the whole
    /// connection. The protocol starts every connection at 65,535 and has no
    /// way to go lower, so a smaller value is taken as that; a larger one is
    /// granted with a WINDOW_UPDATE at the start. At most 2^31 - 1.
    pub connection_window_size: u32,
    /// The largest request header list accepted, advertised as
    /// SETTINGS_MAX_HEADER_LIST_SIZE. It counts the length of every name and
    /// value plus 32 bytes for each field. A request above it is answered
    /// 431.
    pub max_header_list_size: u32,
    /// The size of the table the client's header compression may use,
    /// advertised as SETTINGS_HEADER_TABLE_SIZE. This much memory is held
    /// for each connection.
    pub header_table_size: u32,
    /// The most bytes one compressed header block may take, across its
    /// HEADERS frame and every CONTINUATION frame. A longer block is a
    /// connection error. A block cannot be skipped, because every block
    /// changes the state of the compression, so this is what stops a client
    /// from sending CONTINUATION frames without end.
    pub max_header_block_size: usize,
    /// The most output, in bytes, that may wait on one stream for a streamed
    /// body or a tunnel. When a client reads so slowly that more than this
    /// is waiting, the stream is reset and the handler is told through
    /// `stream_closed`.
    pub max_pending_output: usize,
    /// How many streams may be reset within [`H2Config::reset_window`]
    /// before the connection is closed with ENHANCE_YOUR_CALM. Counted are
    /// the resets that the client brings on. By a frame it sends: its own
    /// reset of a stream that is open, the reset of a stream because the
    /// client broke a rule or went over a limit, and the reset of an
    /// extended CONNECT that the handler has not answered, when the client
    /// ends it or sends bytes ahead of the answer that the connection's own
    /// share of the server's budget has no room to keep (DX11859). And by
    /// leaving what it asked for: the reset of a response that it did not
    /// take in time, of streamed output that outgrew
    /// [`H2Config::max_pending_output`], and of output that the connection's
    /// own share had no room for (DX11861, DX11862). Not counted are the
    /// resets a handler asks for or brings on by asking for what the
    /// exchange does not allow, the reset of output or early tunnel bytes
    /// that found the server's budget full while the connection kept to its
    /// share, and the reset that follows a complete response to a request
    /// still arriving. This is the defence against the rapid
    /// reset attack.
    ///
    /// A client that is only slow is counted with the rest. No more
    /// responses than [`H2Config::max_concurrent_streams`] can run out of
    /// time within one [`H2Config::stream_timeout`]. So where
    /// [`H2Config::reset_window`] is no longer than that timeout and the
    /// limit is well above that number, as the defaults have it, responses
    /// left lying do not reach the limit. With a limit near that number or
    /// below, or a window several times the timeout, a client that keeps
    /// leaving its responses lying loses the connection. Output that
    /// outgrows [`H2Config::max_pending_output`] or the connection's share
    /// is reset when it does, with no time to wait out first: a client that
    /// asks for more than it takes can reach the limit that way whatever
    /// the timeout is.
    ///
    /// The same number is the most SETTINGS frames a client may send within
    /// [`H2Config::reset_window`], acknowledgements that answer nothing among
    /// them. They are counted by themselves, apart from the resets, and the
    /// two that the start of a connection asks of a client are not counted:
    /// its first SETTINGS frame and its acknowledgement of the carrier's.
    /// One more closes the connection with ENHANCE_YOUR_CALM (DX11858).
    pub max_resets: u32,
    /// The length of time over which resets are counted, and SETTINGS
    /// frames. It ends at the one being counted, so there is no edge at
    /// which a count starts again. The count is kept in eight slices of
    /// this length, not as a time for each event, and what that gives is
    /// this: never more than [`H2Config::max_resets`] pass in seven eighths
    /// of this length, and a client that keeps to the limit in every
    /// stretch of this length is never closed for it. In between, up to one
    /// short of twice the limit can pass in one stretch of this length, as
    /// two bursts with seven eighths of it between them (DX11860).
    pub reset_window: Nanos,
    /// The most PING acknowledgements that may wait to be written. A client
    /// that sends PING frames faster than it reads the answers reaches this
    /// and the connection is closed with ENHANCE_YOUR_CALM.
    pub max_queued_ping_acks: usize,
    /// The most SETTINGS acknowledgements that may wait to be written,
    /// treated as [`H2Config::max_queued_ping_acks`] is.
    pub max_queued_settings_acks: usize,
    /// How many frames with nothing in them may arrive in a row: DATA
    /// frames without data that do not end their stream, and HEADERS or
    /// CONTINUATION frames without a header block fragment that do not end
    /// their block. One more closes the connection with ENHANCE_YOUR_CALM.
    pub max_empty_frames: u32,
    /// How long a client may take to send the connection preface and its
    /// first SETTINGS frame. It is also how long a shutdown waits for the
    /// answer to the PING behind its first GOAWAY before it sends the
    /// second.
    pub handshake_timeout: Nanos,
    /// How long a connection may stay open with no stream on it. After that
    /// it is shut down with GOAWAY.
    pub idle_timeout: Nanos,
    /// How long a stream may wait for the client: for the next part of a
    /// request that is still arriving, or to take a response that is ready
    /// to go. A request that stalls is answered 408; a response that stalls
    /// is reset. The time for a request body starts when its header block
    /// has arrived, and the time for a response when the stream first holds
    /// output. What the client sends of the one, or takes of the other,
    /// buys more of it only at [`min_rate`](H2Config::min_rate), never more
    /// than this long from when it moved. A header block that is not
    /// completed within this time closes the connection, since nothing else
    /// can be read until it is.
    pub stream_timeout: Nanos,
    /// How long output may wait for the connection to take it before the
    /// connection is closed. What the connection takes buys more of this
    /// time only at [`min_rate`](H2Config::min_rate), never more than this
    /// long from when it was taken.
    pub write_timeout: Nanos,
    /// The slowest a client may be at taking what is held for it, and at
    /// sending a request body it has begun, in bytes a second, once it has
    /// used up the time it starts with:
    /// [`stream_timeout`](H2Config::stream_timeout) for the response on a
    /// stream, a whole one, a streamed one and a tunnel alike, and for a
    /// request body, and [`write_timeout`](H2Config::write_timeout) for the
    /// frames that wait for the connection. Bytes that move push a deadline
    /// on by the time they are worth at this rate, so a client that keeps
    /// to it is never cut off, whatever the size of what it takes or sends,
    /// and one that moves a byte now and then is cut off about as soon as
    /// one that moves none (DX11850).
    ///
    /// For a request body it is the content of the stream's own DATA frames
    /// that counts, and their padding does not (DX11856).
    ///
    /// For a stream it is the content of DATA frames that counts, and what
    /// any stream of the connection sends counts for every stream that was
    /// free to send then: the streams share the window of the connection by
    /// turns, so a client that takes many responses at once owes the rate
    /// once, not once for each. What goes while a stream's own flow-control
    /// window is shut does not count for that stream, so a response whose
    /// window stays shut is cut off whatever the others do. The rate is
    /// therefore owed by the connection: a client that takes this much data
    /// in all can keep the output of its other streams waiting, by opening
    /// their windows only as its turn comes, as far as the limit on streams
    /// and the connection's share of the server's budget allow. While a
    /// stream waits for the connection to take frames that are already
    /// made, the time for those frames is the one that runs. A
    /// WINDOW_UPDATE, a PING or a SETTINGS frame moves no deadline: only
    /// the bytes it lets through do.
    ///
    /// Zero asks for no rate, and then any byte that moves starts the time
    /// again, as it did before there was a rate.
    pub min_rate: u32,
    /// The time in which what the connection holds for its client must be
    /// able to drain at the client's pace, in nanoseconds. Output waits only
    /// for a client that takes it at least at the rate that would drain all
    /// the connection holds in this time, counted as its share of the
    /// server's budget counts it, or at [`min_rate`](H2Config::min_rate)
    /// where that is more ([`Pace::rate_to_drain`](zr_gateway::Pace::rate_to_drain)).
    /// So a client that holds a large backlog at the minimum rate is given
    /// up after about [`stream_timeout`](H2Config::stream_timeout), not
    /// after the backlog's length at that rate. At the default, a client
    /// owed 16 MiB has to take about 28 KB a second of it at first, and one
    /// owed less than 600 KiB only the minimum rate. Zero asks for nothing
    /// beyond the minimum rate.
    pub drain_time: Nanos,
    /// If set, sent as an `alt-svc` header field with every response, which
    /// is how clients learn that HTTP/3 is available. For example
    /// `h3=":443"; ma=86400`.
    pub alt_svc: Option<String>,
}

impl Default for H2Config {
    /// 128 concurrent streams, a 1 MiB stream window, a 4 MiB connection
    /// window, a 64 KiB header list, a 4,096 byte compression table, 64 KiB
    /// for a compressed header block, 1 MiB of pending output for each
    /// stream, 1,000 resets in 30 seconds, 128 queued PING and 32 queued
    /// SETTINGS acknowledgements, 16 empty frames in a row, 10 seconds for
    /// the handshake, 60 seconds idle, 30 seconds for a stalled stream, 30
    /// seconds for stalled output, a minimum rate of 1,024 bytes a second,
    /// ten minutes for what the connection holds to drain and no
    /// `alt-svc`.
    fn default() -> H2Config {
        H2Config {
            max_concurrent_streams: 128,
            initial_window_size: 1024 * 1024,
            connection_window_size: 4 * 1024 * 1024,
            max_header_list_size: 64 * 1024,
            header_table_size: 4096,
            max_header_block_size: 64 * 1024,
            max_pending_output: 1024 * 1024,
            max_resets: 1000,
            reset_window: 30 * SECOND,
            max_queued_ping_acks: 128,
            max_queued_settings_acks: 32,
            max_empty_frames: 16,
            handshake_timeout: 10 * SECOND,
            idle_timeout: 60 * SECOND,
            stream_timeout: 30 * SECOND,
            write_timeout: 30 * SECOND,
            min_rate: 1024,
            drain_time: 600 * SECOND,
            alt_svc: None,
        }
    }
}
