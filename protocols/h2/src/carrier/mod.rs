//! The connection state machine.
//!
//! The carrier is split by what it deals with: [`input`] reads the preface
//! and frames, [`requests`] turns header blocks and DATA into requests,
//! [`output`] sends what the handler asks for, and [`timer`] holds the
//! deadlines. What a client may do only so often is counted with
//! [`SlidingCount`]. This file has the state they share and the ways a
//! stream or the connection ends.

mod input;
mod output;
mod requests;
mod timer;

use std::collections::{BTreeMap, VecDeque};

use bytes::{Bytes, BytesMut};
use zr_core::Nanos;
use zr_gateway::{Carrier, Charge, ConnEvent, Connection, Dispatch, Outbound, Pace, StreamId};
use zr_http::{HttpHandler, HttpOut, HttpRequest, hand_over};

use crate::config::H2Config;
use crate::frame::{self, DEFAULT_WINDOW, MAX_FRAME_SIZE, MAX_WINDOW, error, setting};
use crate::hpack::{self, DEFAULT_TABLE_SIZE};
use crate::request::Kind;

use zr_hcodec::SlidingCount;

/// How much is read from the connection at a time.
const READ_CHUNK: usize = 16 * 1024;

/// Stream output is put into frames only while less than this much output
/// waits for the connection, so that a stream that is reset or outrun by
/// another does not sit behind megabytes that are already framed.
const OUT_HIGH_WATER: usize = 64 * 1024;

/// Nothing is read while this much output waits for the connection. Most
/// frames a client sends make the carrier send something, so a client that
/// does not read is not read from either.
const READ_GATE: usize = 256 * 1024;

/// How many closed streams are remembered, with how they closed. What is
/// right to do with a late frame depends on it.
const CLOSED_MEMORY: usize = 256;

/// The code given to `Connection::close` when the connection is given up
/// rather than ended cleanly.
const ABANDONED: u64 = 1;

/// Why a request is answered 503 when the server's budget for what
/// connections hold has no room for its body.
const SHORT_OF_MEMORY: &str = "the server is short of memory";

/// The highest stream id there can be, which the first GOAWAY of a shutdown
/// names.
const LAST_STREAM_ID: u32 = 0x7fff_ffff;

/// The payload of the PING sent behind the first GOAWAY of a shutdown. Its
/// answer says that the client has seen that GOAWAY.
const DRAIN_PING: [u8; 8] = *b"shutdown";

/// What the carrier is doing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting for the client's preface, or holding part of it.
    Preface,
    /// The preface has arrived. The next frame must be the client's
    /// SETTINGS.
    Settings,
    /// Serving requests.
    Open,
    /// The server is stopping with streams open. A GOAWAY that names the
    /// highest stream id there can be has been sent, with a PING behind it.
    /// Requests the client sent before it heard are still taken on. The
    /// GOAWAY that names the last of them follows the answer to the PING, a
    /// GOAWAY from the client, or `drain_deadline`.
    Announced,
    /// The GOAWAY that names the last stream taken on has been sent. The
    /// streams that are open are finished and new ones are discarded.
    Draining,
    /// Nothing more is read. The connection ends once the output is written.
    Closing,
    /// Finished.
    Done,
}

/// What is done with what the client sends on a stream.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Recv {
    /// DATA is the body of a request.
    Body,
    /// DATA is tunnel data.
    Tunnel,
    /// What arrives is thrown away: the request has been answered or given
    /// up.
    Discard,
    /// The client has ended its side.
    Ended,
}

/// How far the response on a stream has got.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Sending {
    /// Nothing has been asked for yet.
    Nothing,
    /// The head of a response has been queued and its body follows in
    /// pieces.
    Body,
    /// The stream is a tunnel.
    Tunnel,
    /// Everything the stream will carry has been queued.
    Ended,
}

/// Where a stream waits for its turn to send.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Turn {
    /// Nowhere: it has nothing to send, or it waits for its own window.
    None,
    /// In the queue of streams that can send.
    Ready,
    /// Among the streams that wait for the connection window.
    Stalled,
}

/// How a stream that is no longer open came to be closed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Closed {
    /// The carrier reset it. The client may not know yet, so what arrives
    /// for it is discarded.
    ByUs,
    /// The client reset it.
    ByPeer,
    /// Both sides ended it.
    Ended,
}

/// A request whose body is still arriving.
struct Incoming {
    request: HttpRequest,
    body: BytesMut,
    /// The most the body may hold.
    limit: usize,
    /// The length the client declared, if it declared one.
    expected: Option<u64>,
    /// How much has arrived.
    received: u64,
    /// Whether the handler has been asked if the body may be kept
    /// ([`HttpHandler::holding_body`](zr_http::HttpHandler::holding_body)).
    judged: bool,
    /// Whether the client asked for `100 Continue` and a body is accepted.
    expect_continue: bool,
}

/// A response head that waits to be sent. It is compressed only when it is
/// sent, because header blocks must reach the client in the order they were
/// compressed.
struct PendingHead {
    fields: Vec<(Bytes, Bytes)>,
    /// A 100 response: the real one follows.
    interim: bool,
}

/// One request and its response.
struct Stream {
    recv: Recv,
    sending: Sending,
    kind: Kind,
    /// The handler has the request and has not ended the exchange.
    active: bool,
    /// The response may not carry content, so pieces of a body are dropped.
    bodiless: bool,
    /// The request, while its body arrives.
    incoming: Option<Box<Incoming>>,
    /// Tunnel data that arrived before the handler accepted the tunnel.
    held: BytesMut,
    /// How many more bytes the client may send. Negative after the window
    /// was made smaller.
    recv_window: i64,
    /// Bytes taken off the stream whose room has not been given back yet.
    recv_credit: u32,
    /// How many more bytes may be sent to the client. Negative after the
    /// client made its window smaller.
    send_window: i64,
    head: Option<PendingHead>,
    /// Data that waits to be sent, after `head`.
    queue: VecDeque<Bytes>,
    /// The number of bytes in `queue`.
    queued: usize,
    /// The stream ends after what is queued.
    end: bool,
    turn: Turn,
    /// The wait for the client, and when it runs out: for more of a request
    /// that is arriving, or for the client to take the output the stream
    /// holds. The wait for output starts when the stream first holds some
    /// and is not started again while it holds any: only the content of
    /// DATA frames moves it, at the minimum rate (DX11850).
    pace: Option<Pace>,
    /// How much DATA the connection had sent in all when the stream was
    /// last looked at. What it has sent since counts for a stream that
    /// waits for the connection and not for a window of its own.
    mark: u64,
    /// When the first byte of the request's opening HEADERS frame arrived.
    started: Nanos,
    /// What is taken from the server's budget for what the stream holds.
    charge: Charge,
}

impl Stream {
    fn new(send_window: i64, recv_window: i64, started: Nanos) -> Stream {
        Stream {
            recv: Recv::Body,
            sending: Sending::Nothing,
            kind: Kind::Ordinary,
            active: false,
            bodiless: false,
            incoming: None,
            held: BytesMut::new(),
            recv_window,
            recv_credit: 0,
            send_window,
            head: None,
            queue: VecDeque::new(),
            queued: 0,
            end: false,
            turn: Turn::None,
            pace: None,
            mark: 0,
            started,
            charge: Charge::new(),
        }
    }

    /// The bytes the stream holds for the client: the head of a request
    /// kept while its body arrives and the part of the body that has, tunnel
    /// data the handler has not taken yet, and output that waits to be
    /// sent.
    fn holds_with_body(&self, extra: usize) -> usize {
        let request = self.incoming.as_ref().map_or(0, |incoming| {
            incoming
                .request
                .head_bytes()
                .max(incoming.body.len().saturating_add(extra))
        });
        request + self.held.len() + self.queued
    }

    fn holds(&self) -> usize {
        self.holds_with_body(0)
    }

    /// Whether anything waits to be sent.
    fn has_output(&self) -> bool {
        self.head.is_some() || !self.queue.is_empty() || self.end
    }

    /// Whether the stream is waiting for the client: for more of a request,
    /// or for room to send.
    fn waiting(&self) -> bool {
        self.recv == Recv::Body || self.has_output()
    }

    /// Whether the next thing the stream has to send is data that its own
    /// flow-control window has no room for. A response head and the end of
    /// a stream need no window.
    fn waits_for_its_window(&self) -> bool {
        self.head.is_none() && !self.queue.is_empty() && self.send_window <= 0
    }

    /// Counts for the stream the DATA that the connection has sent since
    /// the stream was last looked at, `sent` being all it has sent and `at`
    /// when it last sent any. The stream's own is part of it. The wait for
    /// the client moves on by what those bytes are worth at `min_rate`, and
    /// not at all once it has run out.
    fn credit(&mut self, sent: u64, at: Nanos, now: Nanos, min_rate: u32, grace: Nanos) {
        let moved = usize::try_from(sent - self.mark).unwrap_or(usize::MAX);
        self.mark = sent;
        if let Some(pace) = &mut self.pace
            && !pace.expired(now)
        {
            let kept = *pace;
            pace.moved(at, moved, min_rate, grace);
            if pace.deadline() < kept.deadline() {
                // The wait was the connection's, taken over while the
                // stream waited behind frames the connection had not taken,
                // and it ends later than these bytes would have it end.
                // Bytes never bring the end of a wait nearer.
                *pace = kept;
            }
        }
    }

    /// Stops taking what the client sends on the stream: from here on it is
    /// thrown away.
    fn discard_input(&mut self) {
        if self.recv != Recv::Ended {
            self.recv = Recv::Discard;
        }
        self.incoming = None;
        self.held = BytesMut::new();
    }
}

/// What to do with a header block once all of it has arrived.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Action {
    /// It opens a stream: it is a request.
    Request,
    /// It ends a request: it is a trailer section.
    Trailers,
    /// Nothing, beyond keeping the compression state in step.
    Discard,
    /// Turn the stream away: too many are open.
    Refuse,
    /// Reset the stream with this code.
    Reset(u32),
}

/// A header block that is arriving in more than one frame.
struct Block {
    stream: u32,
    end_stream: bool,
    action: Action,
    fragment: Vec<u8>,
    deadline: Nanos,
    started: Nanos,
}

/// HTTP/2 on one connection.
///
/// It reads frames off a single-stream [`Connection`], hands each complete
/// request to the [`HttpHandler`] it was built with, and sends what the
/// handler asks for. See the [crate documentation](crate) for its rules.
pub struct H2Carrier<H: HttpHandler> {
    handler: H,
    config: H2Config,
    phase: Phase,
    /// The time of the call that is being served.
    now: Nanos,
    /// `drive` has been called at least once.
    started: bool,
    /// `shutdown` was called and has not been acted on yet.
    stopping: bool,

    /// Bytes read that do not make a whole frame yet.
    inbuf: Vec<u8>,
    /// When the first byte currently sitting in `inbuf` arrived.
    inbuf_at: Option<Nanos>,
    /// When the first byte of the frame being handled arrived.
    frame_at: Nanos,
    /// The stream may have bytes: it has not said `Blocked` since the last
    /// `Readable`.
    readable: bool,
    /// Whether what was read last may have arrived as early data.
    early: bool,
    /// How much of the preface has arrived.
    preface_seen: usize,
    /// The header block that is arriving, if one is.
    block: Option<Block>,
    decoder: hpack::Decoder,
    /// The fields of the block decoded last, kept for its allocation.
    fields: Vec<(Bytes, Bytes)>,
    /// A buffer for the next header block that arrives in pieces.
    spare: Vec<u8>,

    /// Frames the connection has not taken yet.
    out: Vec<u8>,
    /// How much of `out` the connection has taken.
    out_pos: usize,
    /// A write was cut short and no `Writable` has followed yet.
    write_blocked: bool,
    /// How many bytes the connection has taken in all.
    written: u64,
    /// Where each acknowledgement in `out` ends, counted as `written` is,
    /// and whether it answers a PING rather than a SETTINGS frame.
    acks: VecDeque<(u64, bool)>,
    /// Where each completed response in `out` ends (counted as `written` is),
    /// paired with when its request's first byte arrived.
    done_frames: VecDeque<(u64, Nanos)>,
    ping_acks: usize,
    settings_acks: usize,
    encoder: hpack::Encoder,
    /// A buffer for a compressed header block.
    block_out: Vec<u8>,

    streams: BTreeMap<u32, Stream>,
    /// Streams that have something to send, in the order of their turns.
    ready: VecDeque<u32>,
    /// Streams with data to send that wait for the connection window.
    stalled: Vec<u32>,
    /// Tunnels accepted while data for them was being held.
    held: Vec<u32>,
    /// Streams that had more output waiting than is allowed when they were
    /// last given some. They are looked at again after an attempt to send.
    over: Vec<u32>,
    /// Streams that held more than their charge covers when they were last
    /// given output. They are charged after an attempt to send.
    uncharged: Vec<u32>,
    /// Streams opened with `!end_stream` whose head caller has not been
    /// judged yet; settled when reading pauses so single-turn requests with
    /// `DATA(END_STREAM)` in the same turn are judged only once.
    unjudged: Vec<u32>,
    /// The streams closed last, oldest first.
    closed: VecDeque<(u32, Closed)>,
    /// Ranges of odd stream ids skipped when a higher stream id opened
    /// (RFC 9113 section 5.1.1), oldest first, capped at `CLOSED_MEMORY`.
    skipped: VecDeque<(u32, u32)>,
    /// The highest stream id the client has used.
    highest_seen: u32,
    /// The highest stream id that was taken on.
    last_handled: u32,
    /// The last stream id named in the GOAWAY that was sent.
    goaway: Option<u32>,

    /// The client's SETTINGS_INITIAL_WINDOW_SIZE.
    peer_window: u32,
    /// How much may still be sent on the connection.
    send_window: i64,
    /// How many bytes of DATA have been sent on the connection in all, and
    /// when the last of them were. Streams that wait for the connection
    /// measure by it what the client has taken meanwhile.
    data_sent: u64,
    data_at: Nanos,
    /// How much the client may still send on the connection.
    recv_window: i64,
    /// Bytes received whose room has not been given back yet.
    recv_credit: u32,
    /// The stream window the client works with: the protocol's until it
    /// acknowledges our SETTINGS, the configured one after.
    local_window: u32,
    settings_acked: bool,

    /// The stream resets that the client caused, counted over the
    /// `reset_window` that ends now.
    resets: SlidingCount,
    /// The SETTINGS frames counted over the same length of time: every one
    /// but the two that the start of a connection asks of a client.
    settings_seen: SlidingCount,
    /// How many times a stream has been visited by a walk that a SETTINGS
    /// frame set off, for the test that counts them.
    #[cfg(test)]
    walked: u64,
    /// Frames with nothing in them since the last one with something.
    empty_frames: u32,
    /// When the preface and the first SETTINGS must have arrived.
    handshake_deadline: Option<Nanos>,
    /// When a connection without streams is shut down.
    idle_deadline: Option<Nanos>,
    /// When the GOAWAY that names the last stream taken on is sent, if the
    /// client has not answered the PING of a shutdown by then.
    drain_deadline: Option<Nanos>,
    /// The wait for the connection to take the output that is in frames,
    /// and when it is given up on. Only bytes that the connection takes
    /// move it, at the minimum rate.
    stall: Option<Pace>,
    /// The rate output is owed at, in bytes a second: the minimum rate, or
    /// more where what the connection holds could not drain at it within
    /// [`H2Config::drain_time`]. Set as each round of sending begins.
    out_rate: u32,
    /// No stream's deadline is earlier than this.
    scan_at: Option<Nanos>,

    scratch: Vec<HttpOut>,
    /// The last `date` value formatted, and the second it is for.
    date: Option<(u64, Bytes)>,
}

impl<H: HttpHandler> H2Carrier<H> {
    /// A carrier for a new connection, with `handler` deciding what each
    /// request means.
    pub fn new(handler: H, config: H2Config) -> H2Carrier<H> {
        let mut config = config;
        config.initial_window_size = config.initial_window_size.clamp(1, MAX_WINDOW as u32);
        config.connection_window_size = config
            .connection_window_size
            .clamp(DEFAULT_WINDOW, MAX_WINDOW as u32);
        // A deadline of now would ask to be driven again at once, for ever.
        config.reset_window = config.reset_window.max(1);
        config.handshake_timeout = config.handshake_timeout.max(1);
        config.idle_timeout = config.idle_timeout.max(1);
        config.stream_timeout = config.stream_timeout.max(1);
        config.write_timeout = config.write_timeout.max(1);
        let decoder = hpack::Decoder::new(DEFAULT_TABLE_SIZE, config.max_header_list_size as usize);
        let out_rate = config.min_rate;
        H2Carrier {
            handler,
            config,
            phase: Phase::Preface,
            now: 0,
            started: false,
            stopping: false,
            inbuf: Vec::new(),
            inbuf_at: None,
            frame_at: 0,
            readable: true,
            early: false,
            preface_seen: 0,
            block: None,
            decoder,
            fields: Vec::new(),
            spare: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
            write_blocked: false,
            written: 0,
            acks: VecDeque::new(),
            done_frames: VecDeque::new(),
            ping_acks: 0,
            settings_acks: 0,
            encoder: hpack::Encoder::new(),
            block_out: Vec::new(),
            streams: BTreeMap::new(),
            ready: VecDeque::new(),
            stalled: Vec::new(),
            held: Vec::new(),
            over: Vec::new(),
            uncharged: Vec::new(),
            unjudged: Vec::new(),
            closed: VecDeque::new(),
            skipped: VecDeque::new(),
            highest_seen: 0,
            last_handled: 0,
            goaway: None,
            peer_window: DEFAULT_WINDOW,
            send_window: i64::from(DEFAULT_WINDOW),
            data_sent: 0,
            data_at: 0,
            recv_window: i64::from(DEFAULT_WINDOW),
            recv_credit: 0,
            local_window: DEFAULT_WINDOW,
            settings_acked: false,
            resets: SlidingCount::default(),
            settings_seen: SlidingCount::default(),
            #[cfg(test)]
            walked: 0,
            empty_frames: 0,
            handshake_deadline: None,
            idle_deadline: None,
            drain_deadline: None,
            stall: None,
            out_rate,
            scan_at: None,
            scratch: Vec::new(),
            date: None,
        }
    }

    /// The handler.
    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// The handler, to change.
    pub fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    /// Asks the carrier to stop: it sends GOAWAY naming the last stream it
    /// took on, finishes the streams that are open, and then reports
    /// [`Carrier::is_done`]. Streams the client opens from then on are not
    /// served, and the client is free to send them again elsewhere.
    ///
    /// With streams open, the client is told in two steps (RFC 9113 section
    /// 6.8): first a GOAWAY that names the highest stream id there can be,
    /// with a PING behind it, and then, once the client has answered the
    /// PING, or after [`H2Config::handshake_timeout`] if it does not, or at
    /// once if it sends a GOAWAY of its own, the GOAWAY that names the last
    /// stream taken on. Requests the client sent before it heard the first
    /// are served. The connection ends when the second has been sent and the
    /// streams are finished.
    ///
    /// Nothing is sent by this call itself. `next_timeout` asks for `drive`
    /// to be called at once, and `drive` does the rest.
    pub fn shutdown(&mut self) {
        if matches!(self.phase, Phase::Preface | Phase::Settings | Phase::Open) {
            self.stopping = true;
        }
    }

    /// Queues the server's side of the start of a connection (RFC 9113
    /// section 3.4) and starts the wait for the client's.
    fn start(&mut self, now: Nanos) {
        self.started = true;
        self.handshake_deadline = Some(now.saturating_add(self.config.handshake_timeout));
        let mut settings = vec![
            (
                setting::MAX_CONCURRENT_STREAMS,
                self.config.max_concurrent_streams,
            ),
            (
                setting::INITIAL_WINDOW_SIZE,
                self.config.initial_window_size,
            ),
            (setting::MAX_FRAME_SIZE, MAX_FRAME_SIZE as u32),
            (
                setting::MAX_HEADER_LIST_SIZE,
                self.config.max_header_list_size,
            ),
            (setting::ENABLE_PUSH, 0),
            (setting::ENABLE_CONNECT_PROTOCOL, 1),
        ];
        if self.config.header_table_size as usize != DEFAULT_TABLE_SIZE {
            settings.push((setting::HEADER_TABLE_SIZE, self.config.header_table_size));
        }
        frame::put_settings(&mut self.out, &settings);
        let extra = self.config.connection_window_size - DEFAULT_WINDOW;
        if extra > 0 {
            frame::put_window_update(&mut self.out, 0, extra);
            self.recv_window += i64::from(extra);
        }
    }

    /// Whether frames are still being read and acted on.
    fn reading(&self) -> bool {
        matches!(
            self.phase,
            Phase::Preface | Phase::Settings | Phase::Open | Phase::Announced | Phase::Draining
        )
    }

    /// Whether the client has not used a stream id yet. Even ids are the
    /// server's to open, and this server opens none.
    fn is_idle(&self, id: u32) -> bool {
        id.is_multiple_of(2) || id > self.highest_seen
    }

    /// Whether a stream was opened after the GOAWAY that was sent, and so is
    /// not served.
    fn after_goaway(&self, id: u32) -> bool {
        self.goaway.is_some_and(|last| id > last)
    }

    /// Whether `id` lies in a range of odd stream ids skipped when a higher
    /// stream id opened (RFC 9113 section 5.1.1).
    fn was_skipped(&self, id: u32) -> bool {
        self.skipped
            .binary_search_by(|&(lo, hi)| {
                if id < lo {
                    std::cmp::Ordering::Greater
                } else if id > hi {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// How a stream that is not open was closed, if that is remembered.
    fn closed_how(&self, id: u32) -> Option<Closed> {
        self.closed
            .iter()
            .rev()
            .find(|(other, _)| *other == id)
            .map(|(_, how)| *how)
    }

    /// Remembers how a stream closed. A stream that was already remembered
    /// is remembered the new way.
    fn remember(&mut self, id: u32, how: Closed) {
        if let Some(entry) = self.closed.iter_mut().find(|(other, _)| *other == id) {
            entry.1 = how;
            return;
        }
        if self.closed.len() >= CLOSED_MEMORY {
            self.closed.pop_front();
        }
        self.closed.push_back((id, how));
    }

    /// Takes a stream out of the table and remembers how it closed.
    fn forget(&mut self, id: u32, how: Closed) -> Option<Stream> {
        let stream = self.streams.remove(&id)?;
        match stream.turn {
            Turn::Ready => self.ready.retain(|&other| other != id),
            Turn::Stalled => self.stalled.retain(|&other| other != id),
            Turn::None => {}
        }
        self.remember(id, how);
        if self.streams.is_empty() && self.phase == Phase::Open {
            self.idle_deadline = Some(self.now.saturating_add(self.config.idle_timeout));
        }
        Some(stream)
    }

    /// Closes a stream that is open, and tells the handler if it still has
    /// the exchange.
    fn close_stream(&mut self, id: u32, how: Closed, gateway: &mut dyn Dispatch) {
        if let Some(stream) = self.forget(id, how)
            && stream.active
        {
            self.handler.stream_closed(u64::from(id), gateway);
        }
    }

    /// Resets a stream that is open, for a reason that is the handler's or
    /// the server's: nothing the client did or left undone set it off. The
    /// reset does not count against the limit on resets.
    fn reset_stream(&mut self, id: u32, code: u32, gateway: &mut dyn Dispatch) {
        if self.streams.contains_key(&id) {
            frame::put_rst_stream(&mut self.out, id, code);
            self.close_stream(id, Closed::ByUs, gateway);
        }
    }

    /// Resets a stream that is open because of something the client did
    /// that broke no rule and still leaves the carrier nothing else to do.
    /// It sent a frame: the end of a tunnel that the handler has not
    /// answered, or bytes for such a tunnel that its connection's own share
    /// of the server's budget has no room to keep (DX11859, DX11862). Or it
    /// left output lying that it had asked for: a response it did not take
    /// in time, streamed output past what may wait on a stream, or output
    /// past the connection's own share of the server's budget (DX11861,
    /// DX11862). The client had the exchange dropped, as
    /// surely as with a reset of its own, so the reset counts against the
    /// limit on resets.
    fn reset_for_client(&mut self, id: u32, code: u32, gateway: &mut dyn Dispatch) {
        if self.count_reset(gateway) {
            self.reset_stream(id, code, gateway);
        }
    }

    /// Answers a stream error (RFC 9113 section 5.4.2): something the
    /// client did that is wrong for one stream. The stream is reset, and the
    /// reset counts against the limit on resets.
    fn stream_error(&mut self, id: u32, code: u32, gateway: &mut dyn Dispatch) {
        if !self.count_reset(gateway) {
            return;
        }
        frame::put_rst_stream(&mut self.out, id, code);
        if self.streams.contains_key(&id) {
            self.close_stream(id, Closed::ByUs, gateway);
        } else {
            self.remember(id, Closed::ByUs);
        }
    }

    /// Counts a stream reset that the client caused. Returns false, having
    /// ended the connection, if that is one too many for the `reset_window`
    /// that ends now. This is what stops a client from opening and
    /// resetting streams as fast as it can send.
    fn count_reset(&mut self, gateway: &mut dyn Dispatch) -> bool {
        let resets = self.resets.count(self.now, self.config.reset_window);
        if resets > self.config.max_resets {
            self.connection_error(error::ENHANCE_YOUR_CALM, "too many streams reset", gateway);
            return false;
        }
        true
    }

    /// Counts a SETTINGS frame that the start of the connection did not ask
    /// for. Returns false, having ended the connection, if that is one too
    /// many for the `reset_window` that ends now. The length of time and
    /// the limit are those of the resets, and the count is the SETTINGS
    /// frames' own. This is what stops a client from sending SETTINGS frames
    /// as fast as it can read the answers.
    fn count_settings(&mut self, gateway: &mut dyn Dispatch) -> bool {
        let seen = self.settings_seen.count(self.now, self.config.reset_window);
        if seen > self.config.max_resets {
            self.connection_error(
                error::ENHANCE_YOUR_CALM,
                "too many SETTINGS frames",
                gateway,
            );
            return false;
        }
        true
    }

    /// Answers a connection error (RFC 9113 section 5.4.1): every exchange
    /// is over, GOAWAY says why, and the connection ends once that is
    /// written.
    fn connection_error(&mut self, code: u32, why: &'static str, gateway: &mut dyn Dispatch) {
        if !self.reading() {
            return;
        }
        self.drop_streams(gateway);
        frame::put_goaway(&mut self.out, self.last_handled, code, why.as_bytes());
        self.close_after_output();
    }

    /// Starts the orderly end the server asked for. With streams open the
    /// client is told first that the connection is going, with a GOAWAY that
    /// names the highest stream id there can be and a PING, so that what it
    /// sent before it heard is still taken on; the GOAWAY that names the
    /// last stream taken on follows (section 6.8). With none, that GOAWAY
    /// goes at once.
    fn announce_shutdown(&mut self) {
        self.stopping = false;
        if self.phase != Phase::Open || self.streams.is_empty() {
            self.begin_shutdown();
            return;
        }
        frame::put_goaway(&mut self.out, LAST_STREAM_ID, error::NO_ERROR, b"");
        frame::put_ping(&mut self.out, &DRAIN_PING);
        self.phase = Phase::Announced;
        self.handshake_deadline = None;
        self.idle_deadline = None;
        self.drain_deadline = Some(self.now.saturating_add(self.config.handshake_timeout));
    }

    /// Starts an orderly end, or takes the one announced to its second
    /// step: GOAWAY naming the last stream taken on, then the streams that
    /// are open are finished.
    fn begin_shutdown(&mut self) {
        self.stopping = false;
        if !matches!(
            self.phase,
            Phase::Preface | Phase::Settings | Phase::Open | Phase::Announced
        ) {
            return;
        }
        self.drain_deadline = None;
        frame::put_goaway(&mut self.out, self.last_handled, error::NO_ERROR, b"");
        self.goaway = Some(self.last_handled);
        if self.streams.is_empty() {
            self.close_after_output();
        } else {
            self.phase = Phase::Draining;
            self.handshake_deadline = None;
            self.idle_deadline = None;
        }
    }

    /// Stops reading. The connection ends once the output is written.
    fn close_after_output(&mut self) {
        self.phase = Phase::Closing;
        self.inbuf = Vec::new();
        self.inbuf_at = None;
        self.block = None;
        self.handshake_deadline = None;
        self.idle_deadline = None;
        self.drain_deadline = None;
        self.scan_at = None;
    }

    /// Tells the handler that every exchange it still has is over, and
    /// forgets all streams.
    fn drop_streams(&mut self, gateway: &mut dyn Dispatch) {
        let streams = std::mem::take(&mut self.streams);
        for (id, stream) in streams {
            if stream.active {
                self.handler.stream_closed(u64::from(id), gateway);
            }
        }
        self.ready.clear();
        self.stalled.clear();
        self.held.clear();
        self.over.clear();
        self.uncharged.clear();
        self.unjudged.clear();
        self.scan_at = None;
    }

    /// Gives the connection up: tells the handler, and closes without
    /// sending what is queued.
    fn give_up(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, why: &[u8]) {
        self.drop_streams(gateway);
        conn.close(ABANDONED, why);
        self.finished();
    }

    /// Enters the final state and lets go of every buffer.
    fn finished(&mut self) {
        self.phase = Phase::Done;
        self.stopping = false;
        self.inbuf = Vec::new();
        self.inbuf_at = None;
        self.block = None;
        self.fields = Vec::new();
        self.spare = Vec::new();
        self.out = Vec::new();
        self.out_pos = 0;
        self.block_out = Vec::new();
        self.acks = VecDeque::new();
        self.done_frames = VecDeque::new();
        self.streams = BTreeMap::new();
        self.ready = VecDeque::new();
        self.stalled = Vec::new();
        self.held = Vec::new();
        self.over = Vec::new();
        self.uncharged = Vec::new();
        self.unjudged = Vec::new();
        self.closed = VecDeque::new();
        self.handshake_deadline = None;
        self.idle_deadline = None;
        self.drain_deadline = None;
        self.stall = None;
        self.scan_at = None;
    }

    /// Does everything that can be done now: sends, reads, and acts on what
    /// it read.
    fn advance(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch) {
        // The reads of one turn share a buffer, made at the first of them,
        // so it is zeroed once a turn rather than once a read: the last read
        // of a turn mostly finds nothing (D214).
        let mut buf = None;
        loop {
            if self.phase == Phase::Done {
                return;
            }
            if !self.send(conn, gateway) {
                self.give_up(conn, gateway, b"write failed");
                return;
            }
            if self.enforce_output_limits(gateway) {
                // Something was queued in answer. Send it.
                continue;
            }
            if self.phase == Phase::Draining && self.streams.is_empty() {
                self.close_after_output();
            }
            if self.phase == Phase::Closing {
                if self.backlog() == 0 {
                    // An error here means the connection is already gone.
                    let _ = conn.finish(StreamId::SINGLE);
                    self.finished();
                }
                return;
            }
            if !self.readable || self.backlog() >= READ_GATE {
                if self.settle_unjudged(gateway) {
                    continue;
                }
                return;
            }
            #[allow(
                clippy::unnecessary_lazy_evaluations,
                reason = "made eagerly, the buffer would be zeroed at every read"
            )]
            let buf = buf.get_or_insert_with(|| [0; READ_CHUNK]);
            match conn.read(StreamId::SINGLE, buf) {
                Ok(zr_gateway::Read::Data(n)) if n > 0 => {
                    self.early = conn.in_early_data();
                    self.receive(&buf[..n.min(READ_CHUNK)], gateway);
                }
                Ok(zr_gateway::Read::Data(_)) | Ok(zr_gateway::Read::Blocked) => {
                    self.readable = false;
                    if self.settle_unjudged(gateway) {
                        continue;
                    }
                    return;
                }
                Ok(zr_gateway::Read::End) => {
                    // The client has stopped sending, which for HTTP/2 means
                    // it has left. What is already in frames is still
                    // offered to the connection; nothing more is made.
                    self.drop_streams(gateway);
                    self.close_after_output();
                }
                Err(_) => {
                    self.give_up(conn, gateway, b"read failed");
                    return;
                }
            }
        }
    }

    /// Hands a request, or the first of a tunnel, to the handler and does
    /// what it asks.
    fn dispatch(
        &mut self,
        id: u32,
        request: HttpRequest,
        charge: Charge,
        gateway: &mut dyn Dispatch,
    ) {
        let mut outs = std::mem::take(&mut self.scratch);
        hand_over(
            &mut self.handler,
            u64::from(id),
            request,
            charge,
            gateway,
            &mut outs,
        );
        self.apply(&mut outs, gateway);
        self.scratch = outs;
    }
}

impl<H: HttpHandler> Carrier for H2Carrier<H> {
    fn drive(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase == Phase::Done {
            return;
        }
        self.now = now;
        if !self.started {
            self.start(now);
        }
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Readable { .. } => self.readable = true,
                ConnEvent::Writable { .. } => self.write_blocked = false,
                ConnEvent::Closed { .. } => {
                    self.drop_streams(gateway);
                    self.finished();
                    return;
                }
                ConnEvent::Reset { .. } | ConnEvent::Stopped { .. } => {
                    self.give_up(conn, gateway, b"stream abandoned by the client");
                    return;
                }
                ConnEvent::Connected | ConnEvent::Opened { .. } => {}
            }
        }
        if self.stopping {
            self.announce_shutdown();
        }
        // A second round only if handling what arrived made the handler want
        // a tick at once.
        for _ in 0..2 {
            self.tick(gateway);
            // What has arrived is acted on before any deadline is, so that a
            // client is not timed out for bytes that were already here.
            self.advance(conn, gateway);
            self.expire(conn, gateway);
            self.advance(conn, gateway);
            if self.phase == Phase::Done || !self.handler.next_timeout().is_some_and(|at| at <= now)
            {
                break;
            }
        }
    }

    fn deliver(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        out: Outbound,
        now: Nanos,
    ) {
        if self.phase == Phase::Done {
            return;
        }
        self.now = now;
        if !self.started {
            self.start(now);
        }
        let mut outs = std::mem::take(&mut self.scratch);
        self.handler.outbound(out, gateway, &mut outs);
        self.apply(&mut outs, gateway);
        self.scratch = outs;
        self.advance(conn, gateway);
    }

    fn next_timeout(&self) -> Option<Nanos> {
        if self.phase == Phase::Done {
            return None;
        }
        if !self.started || self.stopping {
            // Ask to be driven at once: to learn the time, or to act on
            // `shutdown`.
            return Some(0);
        }
        [
            self.handshake_deadline,
            self.idle_deadline,
            self.drain_deadline,
            self.stall.map(|pace| pace.deadline()),
            self.scan_at,
            self.block.as_ref().map(|block| block.deadline),
            self.handler.next_timeout(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Sends the first GOAWAY now, carries the open streams through and then
    /// ends the connection; see [`H2Carrier::shutdown`].
    fn shutdown(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        H2Carrier::shutdown(self);
        self.drive(conn, gateway, now);
        true
    }
}
