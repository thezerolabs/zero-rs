//! The connection state machine.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bytes::{Buf, Bytes};
use zr_core::Nanos;
use zr_gateway::{
    Budget, Carrier, Charge, ConnEvent, Connection, Dispatch, Outbound, Pace, Read, StreamError,
    StreamId, StreamKind,
};
use zr_hcodec::SlidingCount;
use zr_hcodec::date::{DATE_LEN, http_date};
use zr_http::{
    Headers, HttpHandler, HttpOut, HttpResponse, body_limit_within, count_too_large, hand_over,
};

use crate::config::H3Config;
use crate::control::ControlStream;
use crate::error::{
    ConnectionError, H3_CLOSED_CRITICAL_STREAM, H3_EXCESSIVE_LOAD, H3_FRAME_ERROR,
    H3_FRAME_UNEXPECTED, H3_INTERNAL_ERROR, H3_MESSAGE_ERROR, H3_NO_ERROR, H3_REQUEST_CANCELLED,
    H3_REQUEST_INCOMPLETE, H3_REQUEST_REJECTED, H3_STREAM_CREATION_ERROR,
    QPACK_DECODER_STREAM_ERROR, QPACK_DECOMPRESSION_FAILED, QPACK_ENCODER_STREAM_ERROR,
};
use crate::frame::{self, FrameHeaderReader, Settings, stream_type};
use crate::qpack::{self, DecodeError, DecoderStream, EncoderStream};
use crate::request::{self, Head};
use crate::varint::{self, VarIntReader};

/// How much is read from a stream at a time.
const READ_CHUNK: usize = 16 * 1024;

/// Bodies and pieces up to this size are copied behind the frame header
/// that precedes them, so that they reach the connection in one write.
/// Larger ones are queued as they are, without a copy.
const COALESCE: usize = 4 * 1024;

/// How many of the client's one-way streams may be open at once without
/// having said what they are. A client needs three one-way streams in all.
const MAX_UNTYPED_STREAMS: usize = 16;

/// The slowest a client may be, in bytes a second, unless
/// [`H3Carrier::with_min_rate`] says otherwise.
const DEFAULT_MIN_RATE: u32 = 1024;

/// How many resets a client may bring on within [`DEFAULT_RESET_WINDOW`],
/// unless [`H3Carrier::with_reset_limit`] says otherwise.
const DEFAULT_MAX_RESETS: u32 = 1000;

/// The time over which resets are counted, unless
/// [`H3Carrier::with_reset_limit`] says otherwise: 30 seconds.
const DEFAULT_RESET_WINDOW: Nanos = 30_000_000_000;

/// Whether `budget` has no room of its own for `more` bytes, whatever a
/// budget it is a share of has. A carrier is given its connection's share
/// of the server's budget, and what is charged to a share is what its own
/// connection holds: where this is true, the connection is over its share
/// by what it holds itself, and where a charge was refused and this is
/// false, the room was short in the server's budget as a whole.
fn full_by_itself(budget: &Budget, more: usize) -> bool {
    budget
        .limit()
        .is_some_and(|limit| budget.used().saturating_add(more) > limit)
}

/// Where a request stream is in what the client sends on it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Recv {
    /// The header section has not arrived in full.
    Head,
    /// The header section is in. Content or a trailer section may follow.
    Content,
    /// The trailer section is in. Only the end of the stream may follow.
    Trailers,
    /// A `CONNECT` request is with the handler, which has not answered yet.
    /// Nothing is read until it does.
    Held,
    /// The stream is a tunnel.
    Tunnel,
    /// Nothing more is read: the client finished, or was asked to stop.
    Closed,
}

/// Where the reader of a request stream is within a frame.
#[derive(Copy, Clone, Debug)]
enum Frame {
    /// Between frames, or inside a frame header.
    Header,
    /// Inside the payload of a HEADERS frame.
    Fields { left: usize },
    /// Inside the payload of a DATA frame.
    Data { left: u64 },
    /// Inside the payload of a frame that is ignored.
    Skip { left: u64 },
}

/// What has been said in answer on a request stream.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Send {
    /// Nothing yet.
    Idle,
    /// The start of a response whose body follows in pieces.
    Streaming,
    /// The response that accepts a tunnel.
    Tunnel,
    /// All of it. The stream is finished as soon as it has been written.
    Closing,
}

/// What the reader of a request stream came upon.
enum Step<'a> {
    /// The input ran out.
    More,
    /// A whole HEADERS frame has been collected.
    Fields,
    /// Part of the payload of a DATA frame.
    Data(&'a [u8]),
    /// A HEADERS frame is longer than this endpoint accepts.
    TooLarge,
    /// The client broke a rule that ends the connection.
    Error(ConnectionError),
}

/// How the `content-length` of a response is decided.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Length {
    /// Whatever the handler said, if anything.
    Keep,
    /// None, even if the handler gave one.
    Omit,
    /// This many bytes, whatever the handler said.
    Set(usize),
}

/// One request stream and the exchange on it.
struct Exchange {
    recv: Recv,
    reader: FrameHeaderReader,
    frame: Frame,
    /// The payload of the HEADERS frame being received.
    block: Vec<u8>,
    /// The request, from its header section until it is handed over.
    head: Option<Head>,
    /// The content received so far.
    body: Vec<u8>,
    /// The most content the handler accepts for this request.
    body_limit: usize,
    /// What was read from the stream behind a `CONNECT` request before the
    /// handler answered it. At most one read.
    held: Vec<u8>,
    /// The wait for the client: while the request is still arriving, for
    /// the rest of it; after that, while output waits for the client to
    /// take it, for room. It runs out unless bytes move at the minimum rate.
    pace: Option<Pace>,
    /// What the connection had written on request streams when the wait for
    /// output was last moved on.
    mark: u64,
    /// The bytes of field sections and of content read from the stream
    /// since the wait for the request was last moved on. Frame headers and
    /// frames that are ignored are not among them.
    moved: usize,
    /// The handler was given the request and neither side has told the
    /// other since that the exchange is over.
    live: bool,
    /// The request is a `CONNECT`.
    connect: bool,
    /// The request is a `HEAD`.
    head_method: bool,
    /// The response has no content, so pieces of a body are not sent.
    bodiless: bool,
    /// A 100 (Continue) has been sent for the request.
    continued: bool,
    /// The handler has been asked whether the request's content may be
    /// kept while the rest of it arrives
    /// ([`HttpHandler::holding_body`](zr_http::HttpHandler::holding_body)).
    judged: bool,
    send: Send,
    /// Output the connection has not taken yet.
    out: VecDeque<Bytes>,
    /// The number of bytes in `out`.
    pending: usize,
    /// When the first byte arrived on this request stream.
    started: Option<Nanos>,
    /// What is taken from the server's budget for what the stream holds.
    charge: Charge,
}

impl Exchange {
    /// A stream on which nothing has arrived yet.
    fn new(pace: Option<Pace>) -> Exchange {
        Exchange {
            recv: Recv::Head,
            reader: FrameHeaderReader::new(),
            frame: Frame::Header,
            block: Vec::new(),
            head: None,
            body: Vec::new(),
            body_limit: 0,
            held: Vec::new(),
            pace,
            mark: 0,
            moved: 0,
            live: false,
            connect: false,
            head_method: false,
            bodiless: false,
            continued: false,
            judged: false,
            send: Send::Idle,
            out: VecDeque::new(),
            pending: 0,
            started: None,
            charge: Charge::new(),
        }
    }

    /// The bytes the stream holds for the client: the part of a HEADERS
    /// frame that has arrived, the head of a request kept while its body
    /// arrives, the content of a request that is still arriving, what was
    /// read for a tunnel the handler has not accepted yet, and output the
    /// connection has not taken.
    fn holds(&self) -> usize {
        let head = self
            .head
            .as_ref()
            .map_or(0, |head| head.request.head_bytes());
        self.block.len() + head.max(self.body.len()) + self.held.len() + self.pending
    }

    /// Whether the request is still arriving.
    fn is_partial(&self) -> bool {
        matches!(self.recv, Recv::Head | Recv::Content | Recv::Trailers)
    }

    /// Whether the stream is read when it has bytes.
    fn is_read(&self) -> bool {
        !matches!(self.recv, Recv::Held | Recv::Closed)
    }

    /// Drops everything kept for a request that will not be handed over.
    fn forget_request(&mut self) {
        self.block = Vec::new();
        self.head = None;
        self.body = Vec::new();
        self.held = Vec::new();
    }

    /// Adds output: `head`, followed by `body`.
    fn queue(&mut self, mut head: Vec<u8>, body: Bytes) {
        self.pending += head.len() + body.len();
        if body.len() <= COALESCE {
            head.extend_from_slice(&body);
            if !head.is_empty() {
                self.out.push_back(head.into());
            }
        } else {
            if !head.is_empty() {
                self.out.push_back(head.into());
            }
            self.out.push_back(body);
        }
    }

    /// Reads frames from the front of `input` until there is something to
    /// act on, and moves `input` past what was read.
    ///
    /// `max_block` is the longest HEADERS frame accepted.
    fn advance<'a>(&mut self, input: &mut &'a [u8], max_block: usize) -> Step<'a> {
        loop {
            let bytes: &'a [u8] = input;
            match self.frame {
                Frame::Header => {
                    let Some(header) = self.reader.feed(input) else {
                        return Step::More;
                    };
                    match header.ty {
                        frame::DATA => {
                            if !matches!(self.recv, Recv::Content | Recv::Tunnel) {
                                return Step::Error(ConnectionError::new(
                                    H3_FRAME_UNEXPECTED,
                                    "DATA frame out of place",
                                ));
                            }
                            if header.len > 0 {
                                self.frame = Frame::Data { left: header.len };
                            }
                        }
                        frame::HEADERS => {
                            if !matches!(self.recv, Recv::Head | Recv::Content) {
                                return Step::Error(ConnectionError::new(
                                    H3_FRAME_UNEXPECTED,
                                    "HEADERS frame out of place",
                                ));
                            }
                            if header.len > max_block as u64 {
                                return Step::TooLarge;
                            }
                            self.block.clear();
                            if header.len == 0 {
                                return Step::Fields;
                            }
                            self.frame = Frame::Fields {
                                left: header.len as usize,
                            };
                        }
                        frame::CANCEL_PUSH
                        | frame::SETTINGS
                        | frame::PUSH_PROMISE
                        | frame::GOAWAY
                        | frame::MAX_PUSH_ID => {
                            return Step::Error(ConnectionError::new(
                                H3_FRAME_UNEXPECTED,
                                "frame not allowed on a request stream",
                            ));
                        }
                        ty if frame::is_reserved(ty) => {
                            return Step::Error(ConnectionError::new(
                                H3_FRAME_UNEXPECTED,
                                "HTTP/2 frame type",
                            ));
                        }
                        // Frames of types this endpoint does not know are
                        // ignored, wherever they appear.
                        _ => {
                            if header.len > 0 {
                                self.frame = Frame::Skip { left: header.len };
                            }
                        }
                    }
                }
                Frame::Fields { left } => {
                    if bytes.is_empty() {
                        return Step::More;
                    }
                    let take = left.min(bytes.len());
                    self.block.extend_from_slice(&bytes[..take]);
                    self.moved += take;
                    *input = &bytes[take..];
                    if take < left {
                        self.frame = Frame::Fields { left: left - take };
                        return Step::More;
                    }
                    self.frame = Frame::Header;
                    return Step::Fields;
                }
                Frame::Data { left } => {
                    if bytes.is_empty() {
                        return Step::More;
                    }
                    let take = left.min(bytes.len() as u64) as usize;
                    *input = &bytes[take..];
                    self.moved += take;
                    self.frame = if take as u64 == left {
                        Frame::Header
                    } else {
                        Frame::Data {
                            left: left - take as u64,
                        }
                    };
                    return Step::Data(&bytes[..take]);
                }
                Frame::Skip { left } => {
                    let take = left.min(bytes.len() as u64) as usize;
                    *input = &bytes[take..];
                    if (take as u64) < left {
                        self.frame = Frame::Skip {
                            left: left - take as u64,
                        };
                        return Step::More;
                    }
                    self.frame = Frame::Header;
                }
            }
        }
    }
}

/// One of the client's one-way streams.
enum Uni {
    /// Its type has not arrived in full.
    Untyped(VarIntReader),
    /// The control stream.
    Control(ControlStream),
    /// The QPACK encoder stream.
    Encoder(EncoderStream),
    /// The QPACK decoder stream.
    Decoder(DecoderStream),
}

/// HTTP/3 on one connection, for a server.
///
/// It reads requests off the streams of a multi-stream [`Connection`], hands
/// each to the [`HttpHandler`] it was built with, and writes what the
/// handler asks for. See the [crate documentation](crate) for its rules.
pub struct H3Carrier<H: HttpHandler> {
    handler: H,
    config: H3Config,
    /// The slowest a client may be at sending a request or taking output,
    /// in bytes a second. Zero asks for no rate.
    min_rate: u32,
    /// The bytes written on request streams since the connection began.
    written: u64,
    /// How many resets the client may bring on within `reset_window`.
    max_resets: u32,
    /// The time over which resets are counted, at least a nanosecond.
    reset_window: Nanos,
    /// The resets the client brought on, over the `reset_window` that ends
    /// now.
    resets: SlidingCount,
    /// The time of the latest call.
    now: Nanos,
    /// `drive` has been called at least once.
    started: bool,
    /// There is something to do that no event will announce.
    wake: bool,
    /// The connection is over.
    done: bool,
    /// This side's control stream, once it could be opened.
    control: Option<StreamId>,
    /// What is still to be written to it.
    control_out: Vec<u8>,
    /// The stream id sent in GOAWAY: requests from it on are refused.
    goaway: Option<u64>,
    /// The client's one-way streams that are open.
    uni: BTreeMap<u64, Uni>,
    /// The lowest id of a one-way stream the client has not opened yet.
    next_uni: u64,
    peer_control: Option<u64>,
    peer_encoder: Option<u64>,
    peer_decoder: Option<u64>,
    peer_settings: Option<Settings>,
    peer_goaway: Option<u64>,
    /// The request streams that are open.
    requests: BTreeMap<u64, Exchange>,
    /// How many of them hold a request that is still arriving.
    partial: usize,
    /// When the wait of each exchange that has one runs out, earliest
    /// first, with its stream.
    deadlines: BTreeSet<(Nanos, u64)>,
    /// The lowest id of a request stream the client has not opened yet.
    next_request: u64,
    /// Tunnels whose streams are to be read without waiting for an event.
    resume: VecDeque<u64>,
    /// What the handler asked for and has not been done yet.
    outs: Vec<HttpOut>,
    /// The last `date` value formatted, and the second it is for.
    date: Option<(u64, [u8; DATE_LEN])>,
}

/// Initializes the stack read buffer on first stream read so event-less or
/// write-only pumps do not zero `READ_CHUNK` bytes.
fn lazy_read_buf(slot: &mut Option<[u8; READ_CHUNK]>) -> &mut [u8; READ_CHUNK] {
    #[allow(
        clippy::unnecessary_lazy_evaluations,
        reason = "made eagerly, the buffer would be zeroed even when no stream is read"
    )]
    slot.get_or_insert_with(|| [0u8; READ_CHUNK])
}

/// Formats and caches the HTTP `date` field value for the current wall second.
fn cached_date(slot: &mut Option<(u64, [u8; DATE_LEN])>, gateway: &dyn Dispatch) -> [u8; DATE_LEN] {
    let secs = gateway.wall().0 / 1_000_000_000;
    match *slot {
        Some((at, date)) if at == secs => date,
        _ => {
            let date = http_date(secs);
            *slot = Some((secs, date));
            date
        }
    }
}

/// Moves a request stream on to `recv`, and keeps `partial`, the count of
/// requests still arriving, in step.
fn set_recv(x: &mut Exchange, partial: &mut usize, recv: Recv) {
    let was = x.is_partial();
    x.recv = recv;
    match (was, x.is_partial()) {
        (true, false) => *partial -= 1,
        (false, true) => *partial += 1,
        _ => {}
    }
}

/// Replaces the wait of the exchange on stream `id`, and keeps `deadlines`
/// in step.
fn set_pace(x: &mut Exchange, id: u64, deadlines: &mut BTreeSet<(Nanos, u64)>, pace: Option<Pace>) {
    let was = x.pace.map(|pace| pace.deadline());
    let will = pace.map(|pace| pace.deadline());
    x.pace = pace;
    if was == will {
        return;
    }
    if let Some(at) = was {
        deadlines.remove(&(at, id));
    }
    if let Some(at) = will {
        deadlines.insert((at, id));
    }
}

/// A wait that starts `now` and runs out `grace` later unless bytes move,
/// or none if that time is too far to count.
fn start_pace(now: Nanos, grace: Nanos) -> Option<Pace> {
    now.checked_add(grace).map(|_| Pace::start(now, grace))
}

impl<H: HttpHandler> H3Carrier<H> {
    /// A carrier for a new connection, with `handler` deciding what each
    /// request means.
    pub fn new(handler: H, config: H3Config) -> H3Carrier<H> {
        // The control stream starts with its type and the settings. The
        // dynamic table is never used, so both of its settings are zero.
        let mut control_out = Vec::with_capacity(32);
        varint::encode(stream_type::CONTROL, &mut control_out);
        Settings {
            qpack_max_table_capacity: 0,
            max_field_section_size: Some(config.max_field_section_size as u64),
            qpack_blocked_streams: 0,
            enable_connect_protocol: true,
        }
        .encode_frame(&mut control_out);
        H3Carrier {
            handler,
            config,
            min_rate: DEFAULT_MIN_RATE,
            written: 0,
            max_resets: DEFAULT_MAX_RESETS,
            reset_window: DEFAULT_RESET_WINDOW,
            resets: SlidingCount::default(),
            now: 0,
            started: false,
            wake: true,
            done: false,
            control: None,
            control_out,
            goaway: None,
            uni: BTreeMap::new(),
            next_uni: 2,
            peer_control: None,
            peer_encoder: None,
            peer_decoder: None,
            peer_settings: None,
            peer_goaway: None,
            requests: BTreeMap::new(),
            partial: 0,
            deadlines: BTreeSet::new(),
            next_request: 0,
            resume: VecDeque::new(),
            outs: Vec::new(),
            date: None,
        }
    }

    /// Sets the slowest a client may be, in bytes a second: at sending a
    /// request, and at taking the output of an exchange. 1,024 unless this
    /// is called.
    ///
    /// A request that is still arriving, and output that waits for the
    /// client to take it, are each given
    /// [`request_idle_timeout`](H3Config::request_idle_timeout) to start
    /// with, and what moves buys more of that time only at this rate,
    /// never more than the timeout at once. So a client that moves a byte
    /// now and then runs out of time about as soon as one that moves none.
    /// A request that runs out of time is answered 408; output that does is
    /// given up, and the stream reset with `H3_REQUEST_CANCELLED`.
    ///
    /// What counts for a request is the content of its field sections and
    /// of its DATA frames, not the frames that carry them. What counts for
    /// output is every byte the connection writes on request streams: an
    /// exchange whose output waits is credited with all of it, whichever
    /// stream it was for, each time it writes anything of its own and each
    /// time the connection says it has room. So the rate is owed once by
    /// the client, not once by each stream, and output whose stream the
    /// client never gives room is given up when its time runs out.
    ///
    /// Zero asks for no rate: any byte read from a request then gives it the
    /// whole timeout again, and any byte written does the same for output.
    pub fn with_min_rate(mut self, min_rate: u32) -> H3Carrier<H> {
        self.min_rate = min_rate;
        self
    }

    /// Sets how many request streams the client may bring to an end early
    /// within `window` nanoseconds, before the connection is closed with
    /// `H3_EXCESSIVE_LOAD`. 1,000 within 30 seconds unless this is called.
    /// A window of zero is taken as one nanosecond.
    ///
    /// Counted is every stream the client gives up on, or has reset for
    /// what it does: its own reset of a request that is still arriving or of
    /// a tunnel, its STOP_SENDING for a response, the reset of a request
    /// that breaks the rules (`H3_MESSAGE_ERROR`, `H3_REQUEST_INCOMPLETE`,
    /// `QPACK_DECOMPRESSION_FAILED`), of output it did not take in time, of
    /// streamed output that outgrew [`H3Config::max_pending_output`], of
    /// output or tunnel bytes its connection's own share of the server's
    /// budget had no room for, and of a stream opened past
    /// [`H3Config::max_request_streams`] or
    /// [`H3Config::max_partial_requests`]. A client that does each of
    /// these once is counted once for that stream. The count is taken
    /// before the stream is reset: one too many closes the connection in
    /// its place. This is the defence against the rapid reset attack.
    ///
    /// Not counted: resets the handler asks for or brings on, the carrier's
    /// own complete answers (408, 413, 431, 503), streams refused after a
    /// GOAWAY, and output that found the server's budget full while its
    /// connection kept to its share.
    ///
    /// The count is over the `window` that ends at the reset being counted,
    /// kept in eight slices of it: never more than `max_resets` pass in
    /// seven eighths of it, and a client that keeps to the limit in every
    /// stretch of it is never closed.
    pub fn with_reset_limit(mut self, max_resets: u32, window: Nanos) -> H3Carrier<H> {
        self.max_resets = max_resets;
        self.reset_window = window.max(1);
        self
    }

    /// The handler.
    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// The handler, to change.
    pub fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    /// The settings the client announced, once its SETTINGS frame has
    /// arrived.
    pub fn peer_settings(&self) -> Option<&Settings> {
        self.peer_settings.as_ref()
    }

    /// The push id of the client's latest GOAWAY frame, if it sent one. A
    /// client sends GOAWAY when it is about to stop making requests.
    pub fn peer_goaway(&self) -> Option<u64> {
        self.peer_goaway
    }

    /// The number of request streams that are open.
    pub fn open_requests(&self) -> usize {
        self.requests.len()
    }

    /// Whether [`H3Carrier::shutdown`] has been called.
    pub fn is_shutting_down(&self) -> bool {
        self.goaway.is_some()
    }

    /// Starts a graceful shutdown.
    ///
    /// The client is sent a GOAWAY frame naming the first request stream
    /// that will not be served. Requests on that stream and later ones are
    /// refused with `H3_REQUEST_REJECTED`; the exchanges already open are
    /// carried through. When the last of them is over the connection is
    /// closed with `H3_NO_ERROR` and [`Carrier::is_done`] turns true.
    ///
    /// Nothing is written here. Call [`Carrier::drive`] afterwards;
    /// [`Carrier::next_timeout`] asks for that.
    pub fn shutdown(&mut self) {
        if self.done || self.goaway.is_some() {
            return;
        }
        let id = self.next_request;
        let mut payload = Vec::with_capacity(8);
        varint::encode(id, &mut payload);
        frame::encode_frame(frame::GOAWAY, &payload, &mut self.control_out);
        self.goaway = Some(id);
        self.wake = true;
    }

    /// Everything one call to `drive` does.
    fn run(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> Result<(), ConnectionError> {
        if !self.started {
            self.started = true;
            if !conn.is_multi_stream() {
                return Err(ConnectionError::new(
                    H3_INTERNAL_ERROR,
                    "HTTP/3 needs a transport with streams",
                ));
            }
        }
        self.flush_control(conn)?;
        self.pump(conn, gateway, true)?;
        if !self.done {
            self.expire(conn, gateway, now);
            self.pump(conn, gateway, true)?;
        }
        self.settle(conn, gateway)
    }

    /// Does what the handler asked for, reads the streams that were waiting
    /// for the handler and, if `events` is set, handles every event the
    /// connection has.
    fn pump(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        events: bool,
    ) -> Result<(), ConnectionError> {
        let mut buf: Option<[u8; READ_CHUNK]> = None;
        while !self.done {
            self.apply_outs(conn, gateway);
            if let Some(id) = self.resume.pop_front() {
                self.read_request(conn, gateway, id, &mut buf)?;
                continue;
            }
            if !events {
                break;
            }
            let Some(event) = conn.poll_event() else {
                break;
            };
            self.event(conn, gateway, event, &mut buf)?;
        }
        Ok(())
    }

    /// Writes what is left for the control stream and, when a shutdown has
    /// nothing more to wait for, closes the connection.
    fn settle(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
    ) -> Result<(), ConnectionError> {
        if self.done {
            return Ok(());
        }
        self.flush_control(conn)?;
        if self.goaway.is_some() && self.requests.is_empty() {
            conn.close(H3_NO_ERROR, b"");
            self.teardown(gateway);
        }
        Ok(())
    }

    /// Handles one event of the connection.
    fn event(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        event: ConnEvent,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> Result<(), ConnectionError> {
        match event {
            ConnEvent::Connected => {}
            ConnEvent::Opened { stream, .. } | ConnEvent::Readable { stream } => {
                // The two lowest bits of a stream id say who opened it and
                // whether it is one-way.
                match stream.0 & 3 {
                    0 => {
                        self.accept_request(conn, gateway, stream.0);
                        self.read_request(conn, gateway, stream.0, buf)?;
                    }
                    2 => {
                        self.accept_uni(stream.0)?;
                        self.read_uni(conn, stream.0, buf)?;
                    }
                    // This side reads nothing on the streams it opened.
                    _ => {}
                }
            }
            ConnEvent::Writable { stream } => {
                if self.control == Some(stream) {
                    self.flush_control(conn)?;
                } else {
                    self.write_out(conn, gateway, stream.0, true);
                }
            }
            ConnEvent::Reset { stream, .. } => match stream.0 & 3 {
                0 => self.peer_reset(conn, gateway, stream.0),
                2 => self.uni_closed(stream.0)?,
                _ => {}
            },
            ConnEvent::Stopped { stream, code } => {
                if self.control == Some(stream) {
                    return Err(ConnectionError::new(
                        H3_CLOSED_CRITICAL_STREAM,
                        "control stream stopped",
                    ));
                }
                // The client does not want the rest of a response.
                self.abandon_for_client(conn, gateway, stream.0, code);
            }
            ConnEvent::Closed { .. } => self.teardown(gateway),
        }
        Ok(())
    }

    /// Opens this side's control stream if that is still to be done, and
    /// writes what is waiting for it.
    fn flush_control(&mut self, conn: &mut dyn Connection) -> Result<(), ConnectionError> {
        if self.control_out.is_empty() {
            return Ok(());
        }
        let stream = match self.control {
            Some(stream) => stream,
            None => match conn.open(StreamKind::Uni) {
                Ok(stream) => {
                    self.control = Some(stream);
                    stream
                }
                // The client does not allow a stream yet, or the connection
                // is closing. The next call tries again.
                Err(_) => return Ok(()),
            },
        };
        match conn.write(stream, &self.control_out) {
            Ok(n) => {
                self.control_out.drain(..n.min(self.control_out.len()));
                Ok(())
            }
            Err(StreamError::Stopped(_)) => Err(ConnectionError::new(
                H3_CLOSED_CRITICAL_STREAM,
                "control stream stopped",
            )),
            // The connection is closing; an event says so.
            Err(_) => Ok(()),
        }
    }

    /// Starts keeping track of a request stream the client opened, unless
    /// it is known already or has to be refused.
    fn accept_request(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, id: u64) {
        if id < self.next_request {
            return;
        }
        self.next_request = id.saturating_add(4);
        let over = self.requests.len() >= self.config.max_request_streams
            || self.partial >= self.config.max_partial_requests;
        if self.goaway.is_some() || over {
            // A stream past the limits is the client's doing; one that
            // crossed the GOAWAY on its way is not.
            if self.goaway.is_none() && !self.count_reset(conn, gateway) {
                return;
            }
            // Nothing of the request was looked at, so the client may send
            // it again, here or on another connection.
            conn.reset(StreamId(id), H3_REQUEST_REJECTED);
            conn.stop(StreamId(id), H3_REQUEST_REJECTED);
            return;
        }
        let pace = start_pace(self.now, self.config.request_idle_timeout);
        if let Some(pace) = pace {
            self.deadlines.insert((pace.deadline(), id));
        }
        self.requests.insert(id, Exchange::new(pace));
        self.partial += 1;
    }

    /// Reads a request stream until it has nothing more, or until what is
    /// on it has to wait for the handler.
    fn read_request(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> Result<(), ConnectionError> {
        // First what was read before the handler accepted the tunnel.
        let held = match self.requests.get_mut(&id) {
            Some(x) if x.recv != Recv::Held => std::mem::take(&mut x.held),
            _ => Vec::new(),
        };
        if !held.is_empty() {
            self.request_bytes(conn, gateway, id, &held)?;
        }
        loop {
            let Some(x) = self.requests.get_mut(&id) else {
                return Ok(());
            };
            if !x.is_read() {
                break;
            }
            let scratch = lazy_read_buf(buf);
            match conn.read(StreamId(id), scratch) {
                // A read never reports zero bytes. If one did, going round
                // again would never end.
                Ok(Read::Blocked) | Ok(Read::Data(0)) => break,
                Ok(Read::Data(n)) => {
                    x.started.get_or_insert(self.now);
                    let n = n.min(scratch.len());
                    self.request_bytes(conn, gateway, id, &scratch[..n])?;
                    self.input_moved(id, n);
                }
                Ok(Read::End) => {
                    x.started.get_or_insert(self.now);
                    return self.request_end(conn, gateway, id);
                }
                Err(StreamError::Reset(_)) => {
                    self.peer_reset(conn, gateway, id);
                    return Ok(());
                }
                // The connection is closing; an event says so.
                Err(StreamError::Closed) => return Ok(()),
                Err(_) => {
                    self.abandon(conn, gateway, id, H3_INTERNAL_ERROR);
                    return Ok(());
                }
            }
        }
        self.judge_if_kept(conn, gateway, id);
        self.continue_if_waiting(conn, gateway, id);
        self.charge_input(conn, gateway, id);
        Ok(())
    }

    /// Asks the handler, once for a request, whether its content may be
    /// kept, when the stream has nothing more to read and the content is
    /// still arriving: before any of it is charged to the budget, and
    /// before a client that waits is sent 100 (Continue). A request it
    /// turns down is answered, the client asked to stop sending, and what
    /// was read of it let go. A request that arrived whole is not asked
    /// about.
    fn judge_if_kept(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, id: u64) {
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        if x.judged || !matches!(x.recv, Recv::Content | Recv::Trailers) {
            return;
        }
        let Some(head) = x.head.as_ref() else {
            return;
        };
        x.judged = true;
        let head_only = x.head_method;
        if let Some(response) = self.handler.holding_body(id, &head.request, gateway) {
            self.answer_and_stop(conn, gateway, id, response, head_only);
        }
    }

    /// Sends 100 (Continue) on a request stream whose client asked for it
    /// with `expect: 100-continue` and may be waiting for it: one whose
    /// header section has been taken and none of whose content has arrived
    /// by the time the stream has nothing more to read (RFC 9110, section
    /// 10.1.1). It is sent once, and not at all for a request that arrived
    /// whole, one that was refused at its head, one to which the handler
    /// takes no body, whose body is answered without being asked for, or a
    /// `CONNECT`.
    fn continue_if_waiting(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
    ) {
        let waiting = self.requests.get(&id).is_some_and(|x| {
            x.recv == Recv::Content
                && !x.continued
                && x.body.is_empty()
                && x.body_limit > 0
                && x.head.as_ref().is_some_and(|head| head.expect_continue)
        });
        if !waiting {
            return;
        }
        let date = self.date(gateway);
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        x.continued = true;
        let mut head = Vec::with_capacity(16);
        encode_response(100, &Headers::new(), Length::Omit, &date, &mut head);
        x.queue(head, Bytes::new());
        self.flush(conn, gateway, id);
    }

    /// Moves the wait for a request that is still arriving on by what was
    /// just read for it, `read` bytes in all: by the content of its field
    /// sections and DATA frames at the minimum rate, or, with no rate, by
    /// any byte. Bytes that come after the wait has run out buy nothing.
    fn input_moved(&mut self, id: u64, read: usize) {
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        let moved = std::mem::take(&mut x.moved);
        if !x.is_partial() {
            return;
        }
        let Some(mut pace) = x.pace else {
            return;
        };
        if pace.expired(self.now) {
            return;
        }
        let bytes = if self.min_rate == 0 { read } else { moved };
        let grace = self.config.request_idle_timeout;
        pace.moved(self.now, bytes, self.min_rate, grace);
        set_pace(x, id, &mut self.deadlines, Some(pace));
    }

    /// Charges the server's budget for what a request stream holds until
    /// more arrives: the part of a header section that has arrived, the
    /// head of a request whose content is still arriving, that content, and
    /// what was read for a tunnel the handler has not accepted. It is
    /// charged as input, which leaves the budget's reserve free. A request
    /// that does not fit is answered 503, with a second to wait before it is
    /// sent again: its content is within the budget's limit, which caps the
    /// limit on bodies, so a wait may make room for it. A tunnel is given
    /// up.
    fn charge_input(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, id: u64) {
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        let holds = x.holds();
        if x.charge.hold_input(gateway.budget(), holds) {
            return;
        }
        if x.is_partial() {
            let mut headers = Headers::new();
            headers.push("retry-after", "1");
            headers.push("zr-retry-after-ms", "1000");
            self.refuse_with(conn, gateway, id, 503, headers);
        } else {
            let more = holds.saturating_sub(x.charge.bytes());
            self.abandon_for_budget(conn, gateway, id, more);
        }
    }

    /// Takes bytes that arrived on a request stream.
    fn request_bytes(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        mut data: &[u8],
    ) -> Result<(), ConnectionError> {
        let max_block = self.config.max_field_section_size;
        loop {
            // The stream is looked up each time round: what the handler
            // asks for can change it, or end it.
            let Some(x) = self.requests.get_mut(&id) else {
                return Ok(());
            };
            match x.recv {
                Recv::Closed => return Ok(()),
                Recv::Held => {
                    x.held.extend_from_slice(data);
                    return Ok(());
                }
                _ => {}
            }
            match x.advance(&mut data, max_block) {
                Step::More => return Ok(()),
                Step::Fields => self.fields(conn, gateway, id)?,
                Step::Data(bytes) => self.content(conn, gateway, id, bytes),
                Step::TooLarge => self.refuse(conn, gateway, id, 431),
                Step::Error(error) => return Err(error),
            }
        }
    }

    /// Takes the HEADERS frame a request stream has collected: the header
    /// section of the request, or its trailer section.
    fn fields(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
    ) -> Result<(), ConnectionError> {
        let max_size = self.config.max_field_section_size;
        let Some(x) = self.requests.get_mut(&id) else {
            return Ok(());
        };
        let block = std::mem::take(&mut x.block);
        let trailers = x.recv == Recv::Content;
        let fields = match qpack::decode_field_section(&block, max_size) {
            Ok(fields) => fields,
            Err(DecodeError::TooLarge) => {
                self.refuse(conn, gateway, id, 431);
                return Ok(());
            }
            // A number too large to decode is the one decoding failure
            // that concerns only its stream (RFC 9204, section 7.4).
            Err(DecodeError::IntegerOverflow) => {
                self.abandon_for_client(conn, gateway, id, QPACK_DECOMPRESSION_FAILED);
                return Ok(());
            }
            Err(_) => {
                return Err(ConnectionError::new(
                    QPACK_DECOMPRESSION_FAILED,
                    "field section cannot be decoded",
                ));
            }
        };
        if trailers {
            // Trailers are checked and then dropped.
            match request::check_trailers(fields) {
                Ok(()) => set_recv(x, &mut self.partial, Recv::Trailers),
                Err(_) => self.abandon_for_client(conn, gateway, id, H3_MESSAGE_ERROR),
            }
            return Ok(());
        }
        let head = match request::request_head(fields) {
            Ok(head) => head,
            Err(_) => {
                self.abandon_for_client(conn, gateway, id, H3_MESSAGE_ERROR);
                return Ok(());
            }
        };
        if head.connect {
            // A CONNECT request is complete with its header section. What
            // follows on the stream belongs to the tunnel, if the handler
            // accepts one.
            set_recv(x, &mut self.partial, Recv::Held);
            x.connect = true;
            x.live = true;
            set_pace(x, id, &mut self.deadlines, None);
            let mut request = head.request;
            request.early = conn.in_early_data();
            self.handler.request(id, request, gateway, &mut self.outs);
            self.apply_outs(conn, gateway);
            return Ok(());
        }
        // The handler may turn the request down at its head. Its answer is
        // sent, and the client is asked to stop sending the rest.
        let mut head = head;
        head.request.early = conn.in_early_data();
        if let Some(response) = self.handler.head(id, &head.request, gateway) {
            self.answer_and_stop(conn, gateway, id, response, head.head_method);
            return Ok(());
        }
        let body_limit =
            body_limit_within(self.handler.body_limit(id, &head.request), gateway.budget());
        if let Some(length) = head.content_length.filter(|&n| n > body_limit as u64) {
            match self.handler.too_large(id, &head.request, length, gateway) {
                Some(response) => {
                    self.answer_and_stop(conn, gateway, id, response, head.head_method);
                }
                None => {
                    count_too_large(gateway.budget(), length);
                    self.refuse(conn, gateway, id, 413);
                }
            }
            return Ok(());
        }
        x.body_limit = body_limit;
        x.head_method = head.head_method;
        x.head = Some(head);
        set_recv(x, &mut self.partial, Recv::Content);
        Ok(())
    }

    /// Takes part of the payload of a DATA frame.
    fn content(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        data: &[u8],
    ) {
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        match x.recv {
            Recv::Content => {
                let total = x.body.len() + data.len();
                let declared = x.head.as_ref().and_then(|head| head.content_length);
                if total > x.body_limit {
                    let head_only = x.head_method;
                    let answer = match x.head.as_ref() {
                        Some(head) => {
                            self.handler
                                .too_large(id, &head.request, total as u64, gateway)
                        }
                        None => None,
                    };
                    match answer {
                        Some(response) => {
                            self.answer_and_stop(conn, gateway, id, response, head_only);
                        }
                        None => {
                            count_too_large(gateway.budget(), total as u64);
                            self.refuse(conn, gateway, id, 413);
                        }
                    }
                } else if declared.is_some_and(|n| total as u64 > n) {
                    self.abandon_for_client(conn, gateway, id, H3_MESSAGE_ERROR);
                } else {
                    x.body.extend_from_slice(data);
                }
            }
            Recv::Tunnel => {
                self.handler.tunnel_data(id, data, gateway, &mut self.outs);
                self.apply_outs(conn, gateway);
            }
            _ => {}
        }
    }

    /// The client finished its side of a request stream.
    fn request_end(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
    ) -> Result<(), ConnectionError> {
        let Some(x) = self.requests.get_mut(&id) else {
            return Ok(());
        };
        if x.reader.is_partial() || !matches!(x.frame, Frame::Header) {
            return Err(ConnectionError::new(
                H3_FRAME_ERROR,
                "stream ended inside a frame",
            ));
        }
        if x.is_partial() {
            // The wait for the request is over. Output of a tunnel keeps
            // its own.
            set_pace(x, id, &mut self.deadlines, None);
        }
        let was = x.recv;
        set_recv(x, &mut self.partial, Recv::Closed);
        match was {
            // Not even a header section: there is nothing to answer.
            Recv::Head => self.abandon_for_client(conn, gateway, id, H3_REQUEST_INCOMPLETE),
            Recv::Content | Recv::Trailers => {
                let Some(head) = x.head.take() else {
                    self.abandon(conn, gateway, id, H3_INTERNAL_ERROR);
                    return Ok(());
                };
                let body = std::mem::take(&mut x.body);
                // The content goes to the handler now, so the stream holds
                // it no more: its charge goes with the content, unless the
                // stream keeps charging output of its own.
                let mut charge = if x.holds() == 0 {
                    std::mem::take(&mut x.charge)
                } else {
                    x.charge.shrink(x.holds());
                    Charge::new()
                };
                // The head was charged while the content arrived; what goes
                // with the content is the charge for the content alone.
                charge.shrink(body.len());
                if head.content_length.is_some_and(|n| n != body.len() as u64) {
                    self.abandon_for_client(conn, gateway, id, H3_MESSAGE_ERROR);
                    return Ok(());
                }
                x.live = true;
                let mut request = head.request;
                request.body = Bytes::from(body);
                request.early = conn.in_early_data();
                hand_over(
                    &mut self.handler,
                    id,
                    request,
                    charge,
                    gateway,
                    &mut self.outs,
                );
                self.apply_outs(conn, gateway);
            }
            Recv::Tunnel => {
                // The client closed its side of the tunnel. The handler is
                // told, and this side is closed too once everything the
                // handler sent has been written.
                x.send = Send::Closing;
                if std::mem::replace(&mut x.live, false) {
                    self.handler.stream_closed(id, gateway);
                }
                self.flush(conn, gateway, id);
            }
            Recv::Held | Recv::Closed => {}
        }
        Ok(())
    }

    /// The client abandoned its side of a request stream.
    fn peer_reset(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, id: u64) {
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        if x.recv == Recv::Closed {
            // This is how a client answers being asked to stop sending. The
            // response goes on.
            return;
        }
        // If the handler never saw the request, nothing was done with it.
        let code = if x.is_partial() {
            H3_REQUEST_REJECTED
        } else {
            H3_REQUEST_CANCELLED
        };
        set_recv(x, &mut self.partial, Recv::Closed);
        self.abandon_for_client(conn, gateway, id, code);
    }

    /// Starts keeping track of a one-way stream the client opened, unless
    /// it is known already.
    fn accept_uni(&mut self, id: u64) -> Result<(), ConnectionError> {
        if id < self.next_uni {
            return Ok(());
        }
        self.next_uni = id.saturating_add(4);
        let untyped = self
            .uni
            .values()
            .filter(|stream| matches!(stream, Uni::Untyped(_)))
            .count();
        if untyped >= MAX_UNTYPED_STREAMS {
            return Err(ConnectionError::new(
                H3_EXCESSIVE_LOAD,
                "too many streams without a type",
            ));
        }
        self.uni.insert(id, Uni::Untyped(VarIntReader::new()));
        Ok(())
    }

    /// Reads one of the client's one-way streams until it has nothing more.
    fn read_uni(
        &mut self,
        conn: &mut dyn Connection,
        id: u64,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> Result<(), ConnectionError> {
        while self.uni.contains_key(&id) {
            let scratch = lazy_read_buf(buf);
            match conn.read(StreamId(id), scratch) {
                Ok(Read::End) | Err(StreamError::Reset(_)) => return self.uni_closed(id),
                Ok(Read::Blocked) | Ok(Read::Data(0)) | Err(_) => break,
                Ok(Read::Data(n)) => {
                    let n = n.min(scratch.len());
                    self.uni_bytes(conn, id, &scratch[..n])?;
                }
            }
        }
        Ok(())
    }

    /// Takes bytes that arrived on one of the client's one-way streams.
    fn uni_bytes(
        &mut self,
        conn: &mut dyn Connection,
        id: u64,
        mut data: &[u8],
    ) -> Result<(), ConnectionError> {
        let Some(stream) = self.uni.get_mut(&id) else {
            return Ok(());
        };
        if let Uni::Untyped(reader) = stream {
            let Some(ty) = reader.feed(&mut data) else {
                return Ok(());
            };
            let (slot, typed) = match ty {
                stream_type::CONTROL => {
                    (&mut self.peer_control, Uni::Control(ControlStream::new()))
                }
                stream_type::QPACK_ENCODER => {
                    (&mut self.peer_encoder, Uni::Encoder(EncoderStream::new()))
                }
                stream_type::QPACK_DECODER => {
                    (&mut self.peer_decoder, Uni::Decoder(DecoderStream::new()))
                }
                stream_type::PUSH => {
                    return Err(ConnectionError::new(
                        H3_STREAM_CREATION_ERROR,
                        "push stream from a client",
                    ));
                }
                // A stream of a type this endpoint does not know is not an
                // error. It is not read.
                _ => {
                    self.uni.remove(&id);
                    conn.stop(StreamId(id), H3_STREAM_CREATION_ERROR);
                    return Ok(());
                }
            };
            if slot.replace(id).is_some() {
                return Err(ConnectionError::new(
                    H3_STREAM_CREATION_ERROR,
                    "second stream of a type that allows one",
                ));
            }
            *stream = typed;
        }
        match stream {
            Uni::Control(control) => {
                let result = control.feed(data);
                self.peer_settings = control.settings().copied();
                self.peer_goaway = control.goaway();
                result
            }
            Uni::Encoder(encoder) => encoder.feed(data).map_err(|_| {
                ConnectionError::new(
                    QPACK_ENCODER_STREAM_ERROR,
                    "encoder instruction for a dynamic table of no capacity",
                )
            }),
            Uni::Decoder(decoder) => decoder.feed(data).map_err(|_| {
                ConnectionError::new(
                    QPACK_DECODER_STREAM_ERROR,
                    "decoder instruction for a dynamic table that was never used",
                )
            }),
            Uni::Untyped(_) => Ok(()),
        }
    }

    /// The client finished or abandoned one of its one-way streams.
    fn uni_closed(&mut self, id: u64) -> Result<(), ConnectionError> {
        match self.uni.remove(&id) {
            // A stream may end before it has said what it is.
            None | Some(Uni::Untyped(_)) => Ok(()),
            Some(_) => Err(ConnectionError::new(
                H3_CLOSED_CRITICAL_STREAM,
                "critical stream closed",
            )),
        }
    }

    /// Does everything the handler asked for.
    fn apply_outs(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch) {
        if self.outs.is_empty() {
            return;
        }
        let mut outs = std::mem::take(&mut self.outs);
        for out in outs.drain(..) {
            if !self.done {
                self.apply(conn, gateway, out);
            }
        }
        // Nothing done above asks the handler for more, so the list is
        // still empty and its allocation can be used again.
        if self.outs.is_empty() {
            self.outs = outs;
        }
    }

    /// Does one thing the handler asked for.
    fn apply(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, out: HttpOut) {
        let (HttpOut::Response { stream: id, .. }
        | HttpOut::Head { stream: id, .. }
        | HttpOut::Tunnel { stream: id, .. }
        | HttpOut::Data { stream: id, .. }
        | HttpOut::End { stream: id }
        | HttpOut::Reset { stream: id }) = out;
        // What is said about an exchange the handler does not hold is
        // ignored: the exchange is over, or was never handed out.
        let Some(x) = self.requests.get_mut(&id).filter(|x| x.live) else {
            return;
        };
        let stream = StreamId(id);
        match out {
            HttpOut::Response { response, .. } => {
                x.live = false;
                if x.send != Send::Idle {
                    self.abandon(conn, gateway, id, H3_INTERNAL_ERROR);
                    return;
                }
                let date = cached_date(&mut self.date, gateway);
                let status = response.status;
                let bodiless = x.head_method || never_has_content(status);
                let length = if has_no_length(status, x.connect) {
                    Length::Omit
                } else if status == 304 || (x.head_method && response.body.is_empty()) {
                    // What a GET would have sent is for the handler to say.
                    Length::Keep
                } else {
                    Length::Set(response.body.len())
                };
                let mut head = Vec::with_capacity(128);
                encode_response(status, &response.headers, length, &date, &mut head);
                let body = if bodiless {
                    Bytes::new()
                } else {
                    response.body
                };
                if !body.is_empty() {
                    frame::encode_header(frame::DATA, body.len() as u64, &mut head);
                }
                x.queue(head, body);
                x.send = Send::Closing;
                if x.recv != Recv::Closed {
                    // A CONNECT request that is not given a tunnel.
                    conn.stop(stream, H3_NO_ERROR);
                    set_recv(x, &mut self.partial, Recv::Closed);
                    x.held = Vec::new();
                }
                self.flush(conn, gateway, id);
            }
            HttpOut::Head { response, .. } => {
                if x.send != Send::Idle {
                    self.abandon(conn, gateway, id, H3_INTERNAL_ERROR);
                    return;
                }
                let date = cached_date(&mut self.date, gateway);
                let status = response.status;
                let length = if has_no_length(status, x.connect) {
                    Length::Omit
                } else {
                    Length::Keep
                };
                let mut head = Vec::with_capacity(128);
                encode_response(status, &response.headers, length, &date, &mut head);
                x.queue(head, Bytes::new());
                x.send = Send::Streaming;
                x.bodiless = x.head_method || never_has_content(status);
                if x.recv != Recv::Closed {
                    conn.stop(stream, H3_NO_ERROR);
                    set_recv(x, &mut self.partial, Recv::Closed);
                    x.held = Vec::new();
                }
                self.send_data(conn, gateway, id, response.body);
            }
            HttpOut::Tunnel { response, .. } => {
                // Only a CONNECT request leaves its stream open for a
                // tunnel.
                if x.send != Send::Idle || x.recv != Recv::Held {
                    self.abandon(conn, gateway, id, H3_INTERNAL_ERROR);
                    return;
                }
                let date = cached_date(&mut self.date, gateway);
                let status = response.status;
                let length = if has_no_length(status, true) {
                    Length::Omit
                } else {
                    Length::Keep
                };
                let mut head = Vec::with_capacity(128);
                encode_response(status, &response.headers, length, &date, &mut head);
                x.queue(head, Bytes::new());
                x.send = Send::Tunnel;
                set_recv(x, &mut self.partial, Recv::Tunnel);
                // The stream may hold bytes that no event will announce
                // again.
                self.resume.push_back(id);
                self.flush(conn, gateway, id);
            }
            HttpOut::Data { data, .. } => {
                if !matches!(x.send, Send::Streaming | Send::Tunnel) {
                    self.abandon(conn, gateway, id, H3_INTERNAL_ERROR);
                    return;
                }
                self.send_data(conn, gateway, id, data);
            }
            HttpOut::End { .. } => {
                x.live = false;
                if !matches!(x.send, Send::Streaming | Send::Tunnel) {
                    self.abandon(conn, gateway, id, H3_INTERNAL_ERROR);
                    return;
                }
                x.send = Send::Closing;
                if x.recv != Recv::Closed {
                    // The client may still be sending into the tunnel.
                    conn.stop(stream, H3_NO_ERROR);
                    set_recv(x, &mut self.partial, Recv::Closed);
                }
                self.flush(conn, gateway, id);
            }
            HttpOut::Reset { .. } => {
                x.live = false;
                self.abandon(conn, gateway, id, H3_REQUEST_CANCELLED);
            }
        }
    }

    /// Sends a piece of a streamed body, or bytes of a tunnel, as a DATA
    /// frame. Gives the exchange up if the client has let too much pile up.
    fn send_data(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        data: Bytes,
    ) {
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        if !data.is_empty() && !x.bodiless {
            let mut header = Vec::with_capacity(8 + data.len().min(COALESCE));
            frame::encode_header(frame::DATA, data.len() as u64, &mut header);
            x.queue(header, data);
        }
        self.flush(conn, gateway, id);
        let limit = self.config.max_pending_output;
        if self.requests.get(&id).is_some_and(|x| x.pending > limit) {
            self.abandon_for_client(conn, gateway, id, H3_REQUEST_CANCELLED);
        }
    }

    /// Writes as much of an exchange's output as the stream takes, and
    /// finishes the stream when that was all of it. What the stream does not
    /// take is charged to the server's budget, and if it does not fit, the
    /// exchange is given up.
    fn flush(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, id: u64) {
        self.write_out(conn, gateway, id, false);
    }

    /// [`H3Carrier::flush`], with `told` set when the connection said the
    /// stream has room.
    ///
    /// Output the stream does not take in full waits for the client, and
    /// the wait is moved on by what the connection wrote on request streams
    /// since it was last moved, whenever this stream writes anything or is
    /// told it has room. The wait is dropped when nothing is left to write.
    /// While the request is still arriving, the wait is the request's, and
    /// output leaves it alone.
    fn write_out(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        told: bool,
    ) {
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        let stream = StreamId(id);
        let mut failed = None;
        let mut wrote = 0;
        let mut full = false;
        while let Some(front) = x.out.front_mut() {
            match conn.write(stream, front) {
                Ok(n) => {
                    let n = n.min(front.len());
                    x.pending -= n;
                    wrote += n;
                    if n < front.len() {
                        // The stream is full. A `Writable` event follows.
                        front.advance(n);
                        full = true;
                        break;
                    }
                    x.out.pop_front();
                }
                // The connection is closing; an event says so.
                Err(StreamError::Closed) => break,
                // The client does not want the rest of the response.
                Err(StreamError::Stopped(code)) => {
                    failed = Some((code, true));
                    break;
                }
                Err(_) => {
                    failed = Some((H3_INTERNAL_ERROR, false));
                    break;
                }
            }
        }
        self.written = self.written.saturating_add(wrote as u64);
        if let Some((code, by_client)) = failed {
            if by_client {
                self.abandon_for_client(conn, gateway, id, code);
            } else {
                self.abandon(conn, gateway, id, code);
            }
            return;
        }
        if !x.is_partial() {
            let pace = if x.out.is_empty() {
                None
            } else if let Some(mut pace) = x.pace {
                if (wrote > 0 || told) && !pace.expired(self.now) {
                    let moved = self.written - x.mark;
                    let grace = self.config.request_idle_timeout;
                    // The more the connection holds, the faster its client
                    // has to take it: what it holds must be able to drain
                    // within the drain time.
                    let rate = Pace::rate_to_drain(
                        self.min_rate,
                        gateway.budget().used(),
                        self.config.drain_time,
                    );
                    pace.moved(self.now, moved as usize, rate, grace);
                    x.mark = self.written;
                }
                Some(pace)
            } else {
                x.mark = self.written;
                start_pace(self.now, self.config.request_idle_timeout)
            };
            set_pace(x, id, &mut self.deadlines, pace);
        }
        if full {
            let holds = x.holds();
            if !x.charge.hold(gateway.budget(), holds) {
                let more = holds.saturating_sub(x.charge.bytes());
                self.abandon_for_budget(conn, gateway, id, more);
            }
            return;
        }
        if !x.out.is_empty() {
            // The connection is closing.
            return;
        }
        x.charge.shrink(x.holds());
        if x.send != Send::Closing {
            return;
        }
        let reading = x.recv != Recv::Closed;
        let started = x.started.take();
        match conn.finish(stream) {
            Ok(()) => {
                if let Some(started) = started {
                    gateway.request_finished(started);
                }
            }
            Err(StreamError::Stopped(code)) => {
                // The client does not want the end of the response either.
                if !self.count_reset(conn, gateway) {
                    return;
                }
                conn.reset(stream, code);
            }
            Err(_) => {}
        }
        if reading {
            conn.stop(stream, H3_NO_ERROR);
        }
        self.remove_request(id);
    }

    /// Answers a request the handler is not given with a response of the
    /// carrier's own, and stops reading the request.
    fn refuse(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        status: u16,
    ) {
        self.refuse_with(conn, gateway, id, status, Headers::new());
    }

    /// Answers a request with `status`, `headers` and no content, as
    /// [`H3Carrier::refuse`] does.
    fn refuse_with(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        status: u16,
        headers: Headers,
    ) {
        let mut response = HttpResponse::new(status);
        response.headers = headers;
        self.answer_and_stop(conn, gateway, id, response, false);
    }

    /// Answers a request with `response`, asks the client to stop sending
    /// the request, and forgets what was read of it. The answer to a HEAD
    /// request (`head_only`) says the length of the content a GET would
    /// have been sent, and sends none of it.
    fn answer_and_stop(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        response: HttpResponse,
        head_only: bool,
    ) {
        let HttpResponse {
            status,
            headers,
            body,
        } = response;
        let length = Length::Set(body.len());
        let body = if head_only { Bytes::new() } else { body };
        let date = self.date(gateway);
        let Some(x) = self.requests.get_mut(&id) else {
            return;
        };
        if x.recv != Recv::Closed {
            // The rest of the request is of no use. This is not an error:
            // the response that follows is complete.
            conn.stop(StreamId(id), H3_NO_ERROR);
            set_recv(x, &mut self.partial, Recv::Closed);
        }
        set_pace(x, id, &mut self.deadlines, None);
        x.forget_request();
        let mut head = Vec::with_capacity(64);
        encode_response(status, &headers, length, &date, &mut head);
        if !body.is_empty() {
            frame::encode_header(frame::DATA, body.len() as u64, &mut head);
        }
        x.queue(head, body);
        x.send = Send::Closing;
        self.flush(conn, gateway, id);
    }

    /// Takes a request stream out of the table, and out of the count and the
    /// deadlines kept beside it.
    fn remove_request(&mut self, id: u64) -> Option<Exchange> {
        let x = self.requests.remove(&id)?;
        if x.is_partial() {
            self.partial -= 1;
        }
        if let Some(pace) = x.pace {
            self.deadlines.remove(&(pace.deadline(), id));
        }
        Some(x)
    }

    /// Gives up an exchange: resets the stream, asks the client to stop
    /// sending on it, and tells the handler if it holds the exchange.
    fn abandon(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        code: u64,
    ) {
        let Some(x) = self.remove_request(id) else {
            return;
        };
        conn.reset(StreamId(id), code);
        if x.recv != Recv::Closed {
            conn.stop(StreamId(id), code);
        }
        if x.live {
            self.handler.stream_closed(id, gateway);
        }
    }

    /// Counts a reset the client brought on. Returns false, having closed
    /// the connection, if that is one too many for the window that ends
    /// now. This is what stops a client from opening and cancelling
    /// requests as fast as it can send.
    fn count_reset(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch) -> bool {
        if self.resets.count(self.now, self.reset_window) <= self.max_resets {
            return true;
        }
        let error = ConnectionError::new(H3_EXCESSIVE_LOAD, "too many streams reset");
        self.fail(conn, gateway, error);
        false
    }

    /// [`H3Carrier::abandon`], for an exchange the client brought to an end:
    /// the reset counts against the limit, and one too many closes the
    /// connection in its place. An exchange already given up is not
    /// counted again.
    fn abandon_for_client(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        code: u64,
    ) {
        if self.requests.contains_key(&id) && self.count_reset(conn, gateway) {
            self.abandon(conn, gateway, id, code);
        }
    }

    /// Gives up an exchange for which the server's budget had no room for
    /// `more` bytes. The reset counts against the limit when the room that
    /// is short is the connection's own share, and not when the budget as
    /// a whole is full.
    fn abandon_for_budget(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        id: u64,
        more: usize,
    ) {
        if full_by_itself(gateway.budget(), more) {
            self.abandon_for_client(conn, gateway, id, H3_REQUEST_CANCELLED);
        } else {
            self.abandon(conn, gateway, id, H3_REQUEST_CANCELLED);
        }
    }

    /// Does what has come due: answers 408 to requests that stopped
    /// arriving, gives up output the client stopped taking, and lets the
    /// handler do its timed work.
    fn expire(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        while let Some(&(at, id)) = self.deadlines.first() {
            if at > now {
                break;
            }
            self.deadlines.pop_first();
            let Some(x) = self.requests.get_mut(&id) else {
                continue;
            };
            x.pace = None;
            if x.is_partial() {
                self.refuse(conn, gateway, id, 408);
            } else {
                self.abandon_for_client(conn, gateway, id, H3_REQUEST_CANCELLED);
            }
        }
        if !self.done && self.handler.next_timeout().is_some_and(|at| at <= now) {
            self.handler.tick(now, gateway, &mut self.outs);
            self.apply_outs(conn, gateway);
        }
    }

    /// The value of the `date` field for a response sent now.
    fn date(&mut self, gateway: &dyn Dispatch) -> [u8; DATE_LEN] {
        cached_date(&mut self.date, gateway)
    }

    /// Closes the connection because the client broke the protocol.
    fn fail(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        error: ConnectionError,
    ) {
        if !self.done {
            conn.close(error.code, error.reason.as_bytes());
            self.teardown(gateway);
        }
    }

    /// Checks, in builds with debug assertions, that the count of requests
    /// still arriving and the deadlines agree with the requests themselves.
    fn check_books(&self) {
        debug_assert_eq!(
            self.partial,
            self.requests.values().filter(|x| x.is_partial()).count()
        );
        debug_assert!(self.deadlines.iter().all(|&(at, id)| {
            self.requests
                .get(&id)
                .and_then(|x| x.pace)
                .is_some_and(|pace| pace.deadline() == at)
        }));
        debug_assert_eq!(
            self.deadlines.len(),
            self.requests.values().filter(|x| x.pace.is_some()).count()
        );
    }

    /// Forgets everything about a connection that is over, and tells the
    /// handler about each exchange it still holds.
    fn teardown(&mut self, gateway: &mut dyn Dispatch) {
        self.done = true;
        self.wake = false;
        self.partial = 0;
        self.deadlines.clear();
        for (id, x) in std::mem::take(&mut self.requests) {
            if x.live {
                self.handler.stream_closed(id, gateway);
            }
        }
        self.uni.clear();
        self.resume.clear();
        self.outs.clear();
        self.control_out.clear();
    }
}

impl<H: HttpHandler> Carrier for H3Carrier<H> {
    fn drive(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        self.now = now;
        self.wake = false;
        if self.done {
            // Nothing that happens now matters.
            while conn.poll_event().is_some() {}
            return;
        }
        if let Err(error) = self.run(conn, gateway, now) {
            self.fail(conn, gateway, error);
        }
        self.check_books();
    }

    fn deliver(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        out: Outbound,
        now: Nanos,
    ) {
        self.now = now;
        if self.done {
            return;
        }
        self.handler.outbound(out, gateway, &mut self.outs);
        let mut result = self.pump(conn, gateway, false);
        if result.is_ok() {
            result = self.settle(conn, gateway);
        }
        if let Err(error) = result {
            self.fail(conn, gateway, error);
        }
        self.check_books();
    }

    fn next_timeout(&self) -> Option<Nanos> {
        if self.done {
            return None;
        }
        if self.wake {
            // A time that has always passed: `drive` is wanted at once.
            return Some(0);
        }
        let first = self.deadlines.first().map(|&(at, _)| at);
        first.into_iter().chain(self.handler.next_timeout()).min()
    }

    fn is_done(&self) -> bool {
        self.done
    }

    /// Sends GOAWAY, carries the open exchanges through and then closes; see
    /// [`H3Carrier::shutdown`].
    fn shutdown(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        H3Carrier::shutdown(self);
        self.drive(conn, gateway, now);
        true
    }
}

/// Whether a response with this status never has content (RFC 9110,
/// section 6.4.1).
fn never_has_content(status: u16) -> bool {
    status < 200 || status == 204 || status == 304
}

/// Whether a response must go without a `content-length` field: one with a
/// 1xx or 204 status, and a 2xx response to a `CONNECT` request (RFC 9110,
/// section 8.6).
fn has_no_length(status: u16, connect: bool) -> bool {
    status < 200 || status == 204 || (connect && (200..300).contains(&status))
}

/// Appends a HEADERS frame with the header section of a response to `out`.
///
/// Fields that HTTP/3 cannot carry are left out: those about the connection,
/// and those whose name or value is not valid. A `date` field is added
/// unless the handler supplied one.
fn encode_response(
    status: u16,
    headers: &Headers,
    length: Length,
    date: &[u8; DATE_LEN],
    out: &mut Vec<u8>,
) {
    let status = if (100..=999).contains(&status) {
        status
    } else {
        500
    };
    let mut section = Vec::with_capacity(96);
    qpack::encode_prefix(&mut section);
    let code = [
        b'0' + (status / 100) as u8,
        b'0' + (status / 10 % 10) as u8,
        b'0' + (status % 10) as u8,
    ];
    qpack::encode_field(b":status", &code, &mut section);
    let mut has_date = false;
    let mut lowered = Vec::new();
    for (name, value) in headers.iter() {
        let name: &[u8] = if name.iter().any(u8::is_ascii_uppercase) {
            lowered.clear();
            lowered.extend(name.iter().map(u8::to_ascii_lowercase));
            &lowered
        } else {
            name
        };
        if !request::sendable(name, value) {
            continue;
        }
        if name == b"content-length" && length != Length::Keep {
            continue;
        }
        has_date |= name == b"date";
        qpack::encode_field(name, value, &mut section);
    }
    if let Length::Set(n) = length {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut n = n;
        loop {
            at -= 1;
            digits[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        qpack::encode_field(b"content-length", &digits[at..], &mut section);
    }
    // An origin server with a clock dates its final responses (RFC 9110,
    // section 6.6.1).
    if !has_date && status >= 200 {
        qpack::encode_field(b"date", date, &mut section);
    }
    frame::encode_frame(frame::HEADERS, &section, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qpack::{Field, decode_field_section};

    const DATE: &[u8; DATE_LEN] = b"Sun, 06 Nov 1994 08:49:37 GMT";

    /// Encodes a response head and decodes it again.
    fn head(status: u16, headers: &[(&str, &str)], length: Length) -> Vec<(String, String)> {
        let mut list = Headers::new();
        for (name, value) in headers {
            list.set(name, value.as_bytes().to_vec());
        }
        let mut wire = Vec::new();
        encode_response(status, &list, length, DATE, &mut wire);
        let (ty, taken) = varint::decode(&wire).unwrap();
        assert_eq!(ty, frame::HEADERS);
        let (len, more) = varint::decode(&wire[taken..]).unwrap();
        let section = &wire[taken + more..];
        assert_eq!(len as usize, section.len());
        decode_field_section(section, 1 << 20)
            .unwrap()
            .into_iter()
            .map(|Field { name, value }| {
                (
                    String::from_utf8(name.to_vec()).unwrap(),
                    String::from_utf8(value.to_vec()).unwrap(),
                )
            })
            .collect()
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn a_response_head_starts_with_the_status_and_ends_with_the_date() {
        assert_eq!(
            head(200, &[("content-type", "text/plain")], Length::Set(1234567)),
            pairs(&[
                (":status", "200"),
                ("content-type", "text/plain"),
                ("content-length", "1234567"),
                ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ])
        );
        assert_eq!(
            head(404, &[], Length::Set(0)),
            pairs(&[
                (":status", "404"),
                ("content-length", "0"),
                ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ])
        );
    }

    #[test]
    fn the_length_is_set_kept_or_left_out_as_asked() {
        let given = [("content-length", "99"), ("x-a", "1")];
        let lengths = |length| -> Vec<String> {
            head(200, &given, length)
                .into_iter()
                .filter(|(name, _)| name == "content-length")
                .map(|(_, value)| value)
                .collect()
        };
        assert_eq!(lengths(Length::Keep), ["99"]);
        assert_eq!(lengths(Length::Set(5)), ["5"]);
        assert!(lengths(Length::Omit).is_empty());
        assert_eq!(
            head(200, &[], Length::Set(usize::MAX))[1].1,
            usize::MAX.to_string()
        );
    }

    #[test]
    fn a_date_from_the_handler_is_kept_and_interim_responses_get_none() {
        assert_eq!(
            head(
                200,
                &[("date", "Mon, 01 Jan 2024 00:00:00 GMT")],
                Length::Omit
            ),
            pairs(&[
                (":status", "200"),
                ("date", "Mon, 01 Jan 2024 00:00:00 GMT")
            ])
        );
        assert_eq!(head(103, &[], Length::Omit), pairs(&[(":status", "103")]));
    }

    #[test]
    fn fields_http3_cannot_carry_are_left_out() {
        let sent = head(
            200,
            &[
                ("connection", "close"),
                ("keep-alive", "timeout=5"),
                ("transfer-encoding", "chunked"),
                ("upgrade", "websocket"),
                ("proxy-connection", "keep-alive"),
                ("x-bad value", "1"),
                ("x-split", "a\r\nb: c"),
                (":path", "/"),
                ("X-Upper", "kept"),
                ("x-ok", "yes"),
            ],
            Length::Omit,
        );
        assert_eq!(
            sent,
            pairs(&[
                (":status", "200"),
                ("x-upper", "kept"),
                ("x-ok", "yes"),
                ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ])
        );
    }

    #[test]
    fn a_status_that_cannot_be_written_becomes_500() {
        assert_eq!(head(0, &[], Length::Omit)[0].1, "500");
        assert_eq!(head(99, &[], Length::Omit)[0].1, "500");
        assert_eq!(head(1000, &[], Length::Omit)[0].1, "500");
        assert_eq!(head(999, &[], Length::Omit)[0].1, "999");
        assert_eq!(head(100, &[], Length::Omit)[0].1, "100");
    }

    #[test]
    fn statuses_without_content_or_length_are_the_ones_http_names() {
        for status in [100, 101, 103, 199, 204, 304] {
            assert!(never_has_content(status), "{status}");
        }
        for status in [200, 201, 205, 206, 301, 400, 404, 500] {
            assert!(!never_has_content(status), "{status}");
        }
        assert!(has_no_length(100, false));
        assert!(has_no_length(204, false));
        assert!(!has_no_length(304, false));
        assert!(!has_no_length(200, false));
        assert!(has_no_length(200, true));
        assert!(has_no_length(299, true));
        assert!(!has_no_length(403, true));
    }

    #[test]
    fn the_frame_reader_of_a_request_stream_keeps_frames_in_order() {
        let mut wire = Vec::new();
        frame::encode_frame(0x21, b"ignored", &mut wire);
        frame::encode_frame(frame::HEADERS, b"head", &mut wire);
        frame::encode_frame(frame::DATA, b"body", &mut wire);
        frame::encode_frame(frame::DATA, b"", &mut wire);
        frame::encode_frame(frame::HEADERS, b"trailers", &mut wire);
        // Whole, and one byte at a time.
        for chunk in [wire.len(), 1] {
            let mut x = Exchange::new(None);
            let mut seen = Vec::new();
            for piece in wire.chunks(chunk) {
                let mut input = piece;
                loop {
                    match x.advance(&mut input, 64) {
                        Step::More => break,
                        Step::Fields => {
                            seen.push(format!("fields {}", String::from_utf8_lossy(&x.block)));
                            x.recv = if x.recv == Recv::Head {
                                Recv::Content
                            } else {
                                Recv::Trailers
                            };
                        }
                        Step::Data(bytes) => {
                            seen.push(format!("data {}", String::from_utf8_lossy(bytes)));
                        }
                        Step::TooLarge => seen.push("too large".into()),
                        Step::Error(error) => seen.push(format!("error {:#x}", error.code)),
                    }
                }
                assert!(input.is_empty());
            }
            let text = seen
                .join(", ")
                .replace("data b, data o, data d, data y", "data body");
            assert_eq!(text, "fields head, data body, fields trailers");
            assert!(matches!(x.frame, Frame::Header) && !x.reader.is_partial());
        }
    }

    #[test]
    fn frames_out_of_place_are_named_by_the_reader() {
        let step = |recv: Recv, ty: u64, len: u64| {
            let mut wire = Vec::new();
            frame::encode_header(ty, len, &mut wire);
            let mut x = Exchange::new(None);
            x.recv = recv;
            let mut input = &wire[..];
            match x.advance(&mut input, 64) {
                Step::More => "more",
                Step::Fields => "fields",
                Step::Data(_) => "data",
                Step::TooLarge => "too large",
                Step::Error(error) => crate::error::name(error.code),
            }
        };
        assert_eq!(step(Recv::Head, frame::DATA, 1), "H3_FRAME_UNEXPECTED");
        assert_eq!(step(Recv::Trailers, frame::DATA, 1), "H3_FRAME_UNEXPECTED");
        assert_eq!(
            step(Recv::Trailers, frame::HEADERS, 1),
            "H3_FRAME_UNEXPECTED"
        );
        assert_eq!(step(Recv::Tunnel, frame::HEADERS, 1), "H3_FRAME_UNEXPECTED");
        assert_eq!(step(Recv::Content, frame::DATA, 1), "more");
        assert_eq!(step(Recv::Tunnel, frame::DATA, 1), "more");
        assert_eq!(step(Recv::Head, frame::HEADERS, 64), "more");
        assert_eq!(step(Recv::Head, frame::HEADERS, 65), "too large");
        assert_eq!(step(Recv::Head, frame::HEADERS, 0), "fields");
        for ty in [
            frame::CANCEL_PUSH,
            frame::SETTINGS,
            frame::PUSH_PROMISE,
            frame::GOAWAY,
            frame::MAX_PUSH_ID,
            0x02,
            0x06,
            0x08,
            0x09,
        ] {
            for recv in [Recv::Head, Recv::Content, Recv::Trailers, Recv::Tunnel] {
                assert_eq!(step(recv, ty, 0), "H3_FRAME_UNEXPECTED", "{ty:#x}");
            }
        }
        // Unknown types are skipped everywhere.
        for recv in [Recv::Head, Recv::Content, Recv::Trailers, Recv::Tunnel] {
            assert_eq!(step(recv, 0x21, 0), "more");
            assert_eq!(step(recv, 0x0f_0700, 1 << 40), "more");
        }
    }

    #[test]
    fn lazy_read_buf_initializes_once_and_reuses_without_rezeroing() {
        let mut slot = None;
        let first = lazy_read_buf(&mut slot);
        assert_eq!(first.len(), READ_CHUNK);
        assert_eq!(first[0], 0);
        first[0] = 0x5a;
        let second = lazy_read_buf(&mut slot);
        assert_eq!(second[0], 0x5a);
    }
}
