//! The server side of the native protocol: a carrier for one connection.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use zr_core::{
    Nanos, PartitionId, PartitionRule, Place, PlacementKeyError, Refusal, RefusalCode, RoutingHash,
};
use zr_gateway::carrier::AttachedLimits;
use zr_gateway::{
    After, Budget, Carrier, Charge, ConnEvent, Connection, Dispatch, Kind, Message, Outbound, Pace,
    Read, Reply, RequestId, SharedCredential, StreamError, StreamId, StreamKind, Transport, codec,
};

use crate::PREFACE;
use crate::config::WireConfig;
use crate::frame::{
    self, Attached, ClientFrame, ClientHello, Direction, Frame, FrameDecoder, FrameError,
    FrameLimits, Item, Received, ServerHello, Taken,
};

/// The code the carrier gives to [`Connection::close`] when it gives a
/// connection up rather than ending it cleanly: after a bad preface, a
/// timeout, a client that does not read, or a failed read or write.
pub const ABANDONED: u64 = 1;

/// The code the carrier gives to [`Connection::stop`] and
/// [`Connection::reset`] for a stream the protocol has no use for.
pub const REFUSED_STREAM: u64 = 2;

/// The stream that carries the protocol: the only stream of a single-stream
/// connection, and the first two-way stream a client opens on any other.
const STREAM: StreamId = StreamId::SINGLE;

/// How many bytes are read from the connection at a time.
const READ_CHUNK: usize = 16 * 1024;

/// The most room the output buffer keeps once it has been emptied. One that
/// has grown past it is given back whole: a connection that waits holds
/// next to nothing, whatever it once sent, and one whose replies fit in it
/// allocates nothing from one to the next (DX14101).
const KEEP_OUTPUT: usize = 1024;

/// The most stamp entries kept in the overflow queues once emptied.
const KEEP_STAMPS: usize = 64;

/// The most an `OUTBOUND_BATCH` the carrier gathers may be, as the value of
/// its length field, unless the batch frame limit is lower.
const BATCH_BYTES: usize = frame::CAP_BATCHES_BYTES;

/// The most replies and pushes the carrier gathers in one `OUTBOUND_BATCH`,
/// unless the limit on a batch's messages is lower.
const BATCH_ENTRIES: usize = frame::CAP_BATCHES_ENTRIES;

/// Why a connection is closed when the server's budget for what
/// connections hold has no room for what it holds.
const SHORT_OF_MEMORY: &str = "the server is short of memory";

/// Why requests and connections are ended during graceful shutdown.
const SHUTTING_DOWN: &str = "the server is shutting down";

/// Nanoseconds in a millisecond, for the times a goodbye names.
const MILLISECOND: Nanos = 1_000_000;

/// The decoder of a connection's frames: one that refuses a request that is
/// too large alone, up to a point, and treats frame type 9 (`ATTACH`) as
/// unknown until [`CAP_AFFINE`](frame::CAP_AFFINE) is negotiated.
fn decoder(limits: FrameLimits) -> FrameDecoder {
    FrameDecoder::new(Direction::ToServer, limits)
        .taking_oversize()
        .with_attach(false)
}

/// How far along the connection is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    /// The preface has not arrived in full.
    Preface,
    /// Frames flow both ways.
    Open,
    /// Shutting down with requests still in flight. New requests are refused
    /// with `ShuttingDown`; once every in-flight request has been answered, a
    /// `GOAWAY` is queued as the final frame and the carrier enters `Closing`.
    Draining,
    /// A `GOAWAY` is queued. Nothing more is read. When the queue has been
    /// sent, the stream is ended.
    Closing,
    /// Finished.
    Done,
}

/// The last frame queued, while what follows it may still be gathered into
/// it: from `start` up to `end` in the output buffer, and not offered to the
/// connection yet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Joinable {
    start: usize,
    end: usize,
}

/// What the bytes a carrier has kept unread begin with, when it is held back
/// by the requests in flight and takes only pings.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ahead {
    /// A whole ping, of this many bytes.
    Ping(usize),
    /// This many bytes, of a ping or of a frame header, and not all of it.
    Part(usize),
    /// A frame that is not a ping, or not one that may be taken.
    Other,
}

/// What the gateway's checks made of the caller of a `STORE_BLOB` or
/// `MESSAGE` frame that is arriving, judged by the fields at its front before
/// its body or payload is kept.
#[derive(Debug)]
enum FrameHead {
    /// Let through: what they decided, to hand back with the frame.
    Judged(SharedCredential),
    /// A `STORE_BLOB` refused: the rest of the frame is passed over as it
    /// arrives, and the request is answered with this once it has all come.
    BlobRefused(RequestId, Refusal),
    /// A `MESSAGE` refused: the rest of the frame is passed over as it
    /// arrives, and the request is answered with this once it has all come.
    MessageRefused(RequestId, Refusal),
    /// The frame front was malformed, unknown, or an `Unsubscribe`: skip head
    /// judgment for this frame and let full-frame decoding handle it.
    Skip,
}

/// A subscription the carrier keeps count of.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Sub {
    /// `Subscribed` has been delivered. Until then the subscribe message is
    /// with the gateway and counts as a request that has not been answered.
    open: bool,
    /// An unsubscribe for it is with the gateway and has not been answered.
    ending: bool,
}

/// The server side of the native protocol on one connection.
///
/// The carrier checks the preface, turns frames into gateway messages and
/// blob requests, and turns what the gateway delivers into frames. It does
/// no I/O and reads no clock: the connection and the time are handed to it.
///
/// What it holds is bounded. It reads no further than one frame, or one
/// read of 16 KiB, ahead of what it has handed to the gateway. While
/// [`WireConfig::max_in_flight`] requests are unanswered it takes no more of
/// them and answers only the pings at the front of what it has not taken
/// (DX11907). It stops reading while [`WireConfig::max_pending_output`]
/// bytes are waiting to be sent, and it closes a connection whose client
/// does not keep up with its subscriptions.
/// What it holds when it returns, part of a frame that is arriving and
/// output the client has not taken, is charged to the server's budget that
/// [`Dispatch`] gives, the frame as input, which leaves the budget's
/// reserve free ([`Charge::hold_input`]). When that has no room, the client is told
/// `Overloaded` and the connection closes. Before the body of a `STORE_BLOB`
/// or the payload of a `MESSAGE` that arrives in pieces is kept, the gateway's
/// checks judge its caller by the fields at its front
/// ([`Dispatch::judge_head`]): the rest of a frame whose caller they refuse
/// is read and thrown away, and its request refused when the frame ends. A
/// `MESSAGE_BATCH` is judged whole-frame per D263/D619 because its shared
/// credential may be empty with per-entry overrides and each entry carries its
/// own `RequestId`.
///
/// How long it holds these is bounded too. Output that waits for the
/// client may stand still for [`WireConfig::write_timeout`], and a frame
/// that has begun to arrive for [`WireConfig::idle_timeout`]. Bytes that
/// move buy time only at [`WireConfig::min_rate`]: a client that moves a
/// byte now and then is closed all the same, and one that keeps to the
/// rate is given the time a frame or a reply of any size needs (DX11800,
/// DX11802). Output is owed faster by a connection that holds more than
/// the minimum rate drains within [`WireConfig::drain_time`]. A client
/// that is idle for [`WireConfig::idle_timeout`], or whose frame falls
/// behind the rate, is told so with a `GOAWAY` of the code `ShuttingDown`,
/// and the connection closes as any closing one does (DX11901, DX11902). A client that does not take its output is given up
/// without one, since it would not take that either.
///
/// On a transport with many streams the protocol runs on stream 0, the first
/// two-way stream the client opens, and every other stream is refused.
///
/// # The hello
///
/// A client's hello ([`ClientHello`]), in the first frame after the
/// preface, is answered with the server's ([`ServerHello`]): the version
/// and capabilities of this crate and the limits of the connection. The
/// connection then speaks the lower of the two versions, and a capability
/// is in use when both named it. A client that sends no hello speaks
/// version 1 and names no capabilities; it is sent nothing it cannot read
/// ([`version`](WireCarrier::version)).
///
/// # What it does not know
///
/// A frame of a type of the class a receiver may skip is skipped. A message
/// of a kind, or with a flag that must be understood, that this version
/// does not know is refused with the code `BadMessage`, alone or in a
/// batch, if its request id can be read. A `MESSAGE` longer than its
/// limit, up to [`frame::OVERSIZE_FACTOR`] times it, and the first
/// `STORE_BLOB` on the connection longer than its limit, up to
/// [`frame::BLOB_OVERSIZE_FACTOR`] times it, are discarded as they arrive
/// and refused with the code `TooLarge`. Anything else that is not the
/// protocol ends the connection with a `GOAWAY`.
///
/// # Batches
///
/// The messages of a `MESSAGE_BATCH` are handed to the gateway one by one,
/// with the batch's shared credential (see [`Dispatch::submit_shared`]), and
/// each is answered on its own. To a client that named
/// [`frame::CAP_BATCHES`] in its hello, or that sent no hello and has sent a
/// batch, the carrier gathers what it has into `OUTBOUND_BATCH` frames, of
/// up to 64 KiB and 4096 replies and pushes. To give replies delivered one
/// after another the chance to go together, a delivery to such a client
/// does not send at once: [`Carrier::next_timeout`] asks to be driven
/// straight away, and the drive sends. Any other client is sent `OUTBOUND`
/// frames as they come.
pub struct WireCarrier {
    config: WireConfig,
    limits: FrameLimits,
    max_in_flight: usize,
    max_pending: usize,
    /// The largest `OUTBOUND` frame the client is sent, as its length field.
    max_out: usize,
    /// The most an `OUTBOUND_BATCH` may be, as its length field, and how many
    /// replies and pushes it may hold.
    batch_bytes: usize,
    batch_entries: usize,
    /// The client reads `OUTBOUND_BATCH`.
    batching: bool,
    /// Which wire form of refusal code 13 (`NotLeader`) this connection uses
    /// (D360).
    not_leader: codec::NotLeaderForm,
    /// Both sides named [`CAP_MOVED`](frame::CAP_MOVED): refusal code 18
    /// (`Moved`) is sent instead of downgrading to code 2 (`Stopped`).
    reads_moved: bool,
    /// Both sides named [`CAP_MARKS`](frame::CAP_MARKS): pushes carry their
    /// fact index (tag 12), subscriptions carry their mark (tag 13), and
    /// subscribes may send a mark (flag bit 2).
    reads_marks: bool,
    /// Both sides named [`CAP_WITHHELD`](frame::CAP_WITHHELD): the reply
    /// to a command carried out that does not fit a frame the client
    /// takes is sent as the reply `Withheld`.
    reads_withheld: bool,
    /// Both sides named [`CAP_REPLY_ERASED`](frame::CAP_REPLY_ERASED): a
    /// repeated command whose stored reply was cryptographically erased is
    /// sent as the reply `ReplyErased` (tag 18) instead of `Internal` (code 12).
    reads_reply_erased: bool,
    /// Both sides named [`CAP_PROMISE`](frame::CAP_PROMISE): a message's
    /// promise is read from it, and a reply that names a position is sent
    /// wrapped with where its partition stood.
    promises: bool,
    /// Both sides named [`CAP_AFFINE`](frame::CAP_AFFINE): frame type 9
    /// (`ATTACH` / `ATTACHED`) is understood on this connection.
    reads_affine: bool,
    /// The client has already sent an `ATTACH` frame; any subsequent `ATTACH`
    /// is refused with `BadMessage` while keeping the connection open.
    attach_seen: bool,
    /// An `ATTACH` frame was accepted by [`Dispatch::attach`] and the carrier
    /// is holding all further input until [`Carrier::finish_attach`] runs.
    attach_pending: Option<PartitionId>,
    /// The partition this connection is attached to after adoption succeeded.
    attached: Option<PartitionId>,
    /// How many replies were not sent as they were because the client
    /// cannot read them: see [`WireCarrier::withheld`].
    withheld: u64,
    /// The version the connection speaks.
    version: u8,
    /// The client sent a hello.
    hello: bool,
    /// What the hello tells of how keys are placed and which formatted fleet
    /// the server belongs to: the number of partitions, the placement and
    /// partition rule where the listener tells them, and the non-zero
    /// `cluster_id` once formatted.
    partitions: Option<u32>,
    routing_hash: Option<RoutingHash>,
    partition_rule: Option<PartitionRule>,
    cluster_id: Option<u64>,
    /// No frame has arrived since the preface: the next may be a hello.
    first_frame: bool,
    /// The frame that what is queued next may be gathered into.
    joinable: Option<Joinable>,
    phase: Phase,
    /// Whether the carrier has been called yet, which is when it first
    /// learns the time.
    started: bool,
    /// How many bytes of the preface have arrived.
    preface_have: usize,
    decoder: FrameDecoder,
    /// The stream may hold bytes that have not been read.
    readable: bool,
    /// The client has ended its side of the stream.
    peer_end: bool,
    /// Input that was read while reading had to stop, from `kept_from` on.
    kept: Vec<u8>,
    kept_from: usize,
    /// When the bytes currently in `kept` were first read from the connection.
    kept_at: Option<Nanos>,
    /// Whether the kept input may have arrived as early data.
    kept_early: bool,
    /// When the first byte of the frame currently in `decoder` was read.
    frame_at: Option<Nanos>,
    /// What the checks made of the caller of the `STORE_BLOB` or `MESSAGE`
    /// currently in `decoder`, once they have judged it at its front.
    frame_head: Option<FrameHead>,
    /// Output the connection has not taken yet, from `sent` on.
    out: Vec<u8>,
    sent: usize,
    /// Bytes passed to `conn.write` since `out` was last empty.
    written: u64,
    /// Arrival times of in-flight requests, with a single-slot inline fast path.
    one_flight: Option<(RequestId, Nanos)>,
    more_flight: VecDeque<(RequestId, Nanos)>,
    /// Output byte watermarks (`written` offset after the reply's last byte)
    /// and request start times for answers queued in `out`.
    one_out: Option<(u64, Nanos)>,
    more_out: VecDeque<(u64, Nanos)>,
    /// The connection took less than it was offered and has not yet said
    /// that it can take more.
    write_blocked: bool,
    /// Requests that are with the gateway and have not been answered.
    in_flight: usize,
    subs: BTreeMap<RequestId, Sub>,
    /// The highest request id the client has sent, whatever became of the
    /// request: see [`WireCarrier::sent`].
    highest: Option<RequestId>,
    preface_at: Option<Nanos>,
    idle_at: Option<Nanos>,
    /// The pace of output the client has not taken, while there is any.
    /// Only bytes it takes move it on, and only at the minimum rate
    /// (DX11800).
    stall: Option<Pace>,
    /// The pace of a frame that has begun to arrive and has not ended,
    /// while the carrier reads. It runs in place of the idle clock, and is
    /// held to the same rate (DX11802).
    arriving: Option<Pace>,
    closing_at: Option<Nanos>,
    /// What is taken from the server's budget for the output the
    /// connection holds.
    charge: Charge,
    /// What is taken from it, as input, for the part of a frame that is
    /// arriving.
    input: Charge,
}

impl WireCarrier {
    /// A carrier for a new connection, held to `config`.
    pub fn new(config: WireConfig) -> WireCarrier {
        let limits = config.limits();
        WireCarrier {
            limits,
            max_in_flight: config.max_in_flight.max(1),
            max_pending: config.max_pending_output.max(1),
            // A client that sends no hello may be one of zero-rs 0.2, which
            // takes no longer frame with its default settings.
            max_out: limits.max_outbound().min(frame::LEGACY_MAX_OUTBOUND),
            batch_bytes: BATCH_BYTES.min(limits.max_batch_frame),
            batch_entries: BATCH_ENTRIES.min(limits.max_batch),
            batching: false,
            not_leader: codec::NotLeaderForm::Stopped,
            reads_moved: false,
            reads_marks: false,
            reads_withheld: false,
            reads_reply_erased: false,
            promises: false,
            reads_affine: false,
            attach_seen: false,
            attach_pending: None,
            attached: None,
            withheld: 0,
            version: 1,
            hello: false,
            partitions: None,
            routing_hash: None,
            partition_rule: None,
            cluster_id: None,
            first_frame: true,
            joinable: None,
            config,
            phase: Phase::Preface,
            started: false,
            preface_have: 0,
            decoder: decoder(limits),
            readable: false,
            peer_end: false,
            kept: Vec::new(),
            kept_from: 0,
            kept_at: None,
            kept_early: false,
            frame_at: None,
            frame_head: None,
            out: Vec::new(),
            sent: 0,
            written: 0,
            one_flight: None,
            more_flight: VecDeque::new(),
            one_out: None,
            more_out: VecDeque::new(),
            write_blocked: false,
            in_flight: 0,
            subs: BTreeMap::new(),
            highest: None,
            preface_at: None,
            idle_at: None,
            stall: None,
            arriving: None,
            closing_at: None,
            charge: Charge::new(),
            input: Charge::new(),
        }
    }

    /// Tells the client, in the hello, the number of partitions keys are
    /// placed on. A server tells it on every native connection.
    pub fn with_partitions(mut self, partitions: u32) -> WireCarrier {
        self.partitions = Some(partitions);
        self
    }

    /// Tells the client, in the hello, how keys are placed on the
    /// partitions, so that it can tell which partition a key is in. Only a
    /// listener the operator allows tells it: whoever has it can choose keys
    /// that land on one partition.
    pub fn with_routing_hash(mut self, hash: RoutingHash) -> WireCarrier {
        self.routing_hash = Some(hash);
        self
    }

    /// Tells the client, in the hello, the [`PartitionRule`] that extracts a
    /// placement key from each routing key before hashing. Sent alongside
    /// [`with_routing_hash`](Self::with_routing_hash) on listeners that tell
    /// routing. Refuses invalid prefix field counts.
    pub fn with_partition_rule(
        mut self,
        rule: PartitionRule,
    ) -> Result<WireCarrier, PlacementKeyError> {
        rule.validate()?;
        self.partition_rule = Some(rule);
        Ok(self)
    }

    /// Tells the client, in the hello, the non-zero `cluster_id` of the
    /// formatted replication fleet this server belongs to. Passing `0` leaves
    /// `cluster_id` unset (unformatted).
    pub fn with_cluster_id(mut self, cluster_id: u64) -> WireCarrier {
        self.cluster_id = (cluster_id != 0).then_some(cluster_id);
        self
    }

    /// How many requests are with the gateway and have not been answered.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// The version of the protocol the connection speaks: the lower of
    /// [`VERSION`](crate::VERSION) and the client's, or 1 while the client has sent
    /// no hello.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// How many subscriptions the connection has open or is asking for.
    pub fn subscriptions(&self) -> usize {
        self.subs.len()
    }

    /// How many replies the connection was handed that its client cannot
    /// read, each sent as a refusal with the code `Internal` in its place:
    /// a reply of a tag, or a refusal of a code, that only a client naming
    /// [`CAP_PROMISE`](frame::CAP_PROMISE) is sent, the reply `Withheld`,
    /// which only a client naming [`CAP_WITHHELD`](frame::CAP_WITHHELD) is
    /// sent, or the reply `ReplyErased`, which only a client naming
    /// [`CAP_REPLY_ERASED`](frame::CAP_REPLY_ERASED) is sent. The carrier's
    /// own `Withheld`, sent in place of a reply that does not fit, is not
    /// counted.
    pub fn withheld(&self) -> u64 {
        self.withheld
    }

    /// Whether the carrier takes new requests: the preface has arrived and it
    /// has not begun to drain or close. Outside `Open` and `Draining`, replies
    /// handed to it are dropped.
    pub fn is_open(&self) -> bool {
        self.phase == Phase::Open
    }

    /// How many bytes of output are waiting for the connection to take them.
    pub fn pending_output(&self) -> usize {
        self.out.len() - self.sent
    }

    /// Whether both sides negotiated [`CAP_AFFINE`](frame::CAP_AFFINE).
    pub fn reads_affine(&self) -> bool {
        self.reads_affine
    }

    /// The partition this connection is attached to, once adoption succeeded.
    pub fn attached_partition(&self) -> Option<PartitionId> {
        self.attached
    }

    /// The inbound frame limits currently enforced on this connection.
    pub fn limits(&self) -> &FrameLimits {
        &self.limits
    }

    /// Starts closing the connection from the server's side, for example
    /// when the server shuts down.
    ///
    /// A `GOAWAY` with `code` and `detail` is queued behind what is already
    /// waiting to be sent. Nothing more is read, and replies delivered from
    /// now on are dropped. When the queue has been sent, or
    /// [`WireConfig::write_timeout`] has passed, the carrier is done.
    pub fn go_away(
        &mut self,
        conn: &mut dyn Connection,
        code: RefusalCode,
        detail: &str,
        now: Nanos,
    ) {
        self.go_away_with(conn, None, code, detail, now);
    }

    fn go_away_with(
        &mut self,
        conn: &mut dyn Connection,
        gateway: Option<&mut dyn Dispatch>,
        code: RefusalCode,
        detail: &str,
        now: Nanos,
    ) {
        if self.phase == Phase::Done {
            return;
        }
        self.start(conn, now);
        self.begin_closing(code, detail, now);
        self.send(conn, gateway, now);
    }

    /// Notes the time of the first call and what kind of transport this is.
    fn start(&mut self, conn: &mut dyn Connection, now: Nanos) {
        if self.started {
            return;
        }
        self.started = true;
        self.preface_at = Some(now.saturating_add(self.config.preface_timeout));
        // The one stream of a single-stream connection is open from the
        // start and may already hold bytes. On other transports the stream
        // does not exist until the client opens it.
        self.readable = !conn.is_multi_stream();
    }

    /// Whether frames are still being read.
    fn reading(&self) -> bool {
        matches!(self.phase, Phase::Preface | Phase::Open | Phase::Draining)
    }

    /// Whether reading has to wait: for a pending partition attach hand-over,
    /// for the gateway to answer, or for the client to take what is queued for
    /// it. While draining, no new request is added to `in_flight`, so only
    /// queued output holds reading back.
    fn held(&self) -> bool {
        self.attach_pending.is_some()
            || (self.phase == Phase::Open && self.in_flight >= self.max_in_flight)
            || self.pending_output() >= self.max_pending
    }

    /// Does everything that can be done now: sends, reads, and hands frames
    /// to the gateway.
    fn pump(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        // The reads of one turn share a buffer, made at the first of them.
        // Zeroing it costs more than copying a small request, and the last
        // read of a turn mostly finds nothing.
        let mut buf = None;
        while self.send(conn, Some(gateway), now) && self.take_input(conn, gateway, now, &mut buf) {
        }
        self.charge_held(conn, gateway, now);
        self.settle(conn, gateway, now);
    }

    /// The bytes the connection holds for the client: part of a frame that
    /// is arriving, and output the client has not taken.
    fn holds(&self) -> usize {
        self.decoder.buffered() + self.pending_output()
    }

    /// Charges the server's budget for what the connection holds until the
    /// client acts again. If that does not fit, the client is told
    /// `Overloaded` and the connection starts closing, which lets go of the
    /// frame that is arriving. If what is left to send still does not fit,
    /// the connection is given up.
    fn charge_held(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        self.judge_frame_head(conn, gateway);
        if self.phase == Phase::Done || self.charge_fits(gateway.budget()) {
            return;
        }
        self.begin_closing(RefusalCode::Overloaded, SHORT_OF_MEMORY, now);
        self.send(conn, Some(gateway), now);
        if self.phase != Phase::Done && !self.charge_fits(gateway.budget()) {
            self.abandon(conn, SHORT_OF_MEMORY.as_bytes());
        }
    }

    /// Makes the charges what the connection holds now: its output, and
    /// as input the part of a frame that is arriving. Returns whether both
    /// fit.
    fn charge_fits(&mut self, budget: &Budget) -> bool {
        let (output, arriving) = (self.pending_output(), self.decoder.buffered());
        // What either has let go of goes back first, for the other to take.
        self.charge.shrink(output);
        self.input.shrink(arriving);
        self.charge.hold(budget, output) && self.input.hold_input(budget, arriving)
    }

    /// Has the gateway's checks judge the caller of a `STORE_BLOB` or
    /// `MESSAGE` whose body or payload is to be kept while the rest of it
    /// arrives, by the fields at its front, before its body or payload is kept
    /// (see [`Dispatch::judge_head`]). Once for a frame, at the end of the
    /// first turn by which the fields through its credential have arrived. A
    /// caller they refuse has what has arrived let go and the rest passed over
    /// as it comes, and its request is refused once the frame has ended. What
    /// they decided of a caller they let through goes with the frame via
    /// `store_blob_shared` or `submit_shared`, so checks of its credential
    /// alone judge it once. A frame that arrives in one turn is judged once,
    /// when it is taken.
    ///
    /// `MESSAGE_BATCH` remains whole-frame per D263/D619 because its shared
    /// credential may be empty with per-entry overrides and each entry carries
    /// its own `RequestId`.
    ///
    /// While the connection is in early data its frames are not judged at
    /// their heads: a frame is early data only if it ends in it, as it is
    /// judged whole, and what early data holds is bounded by the handshake.
    /// A frame that ends after the handshake is judged at the end of the
    /// first turn after it.
    fn judge_frame_head(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch) {
        if self.frame_head.is_some()
            || !matches!(self.phase, Phase::Open | Phase::Draining)
            || conn.in_early_data()
        {
            return;
        }
        let Some((kind, body)) = self.decoder.arriving() else {
            return;
        };
        match kind {
            frame::STORE_BLOB => {
                let Some((request, credential)) = frame::store_blob_head(body) else {
                    return;
                };
                let ask = Message::store_blob(request)
                    .with_credential(Bytes::copy_from_slice(credential));
                self.frame_head = Some(match gateway.judge_head(ask) {
                    Ok(decided) => FrameHead::Judged(decided),
                    Err(refusal) => {
                        self.decoder.pass_over();
                        FrameHead::BlobRefused(request, refusal)
                    }
                });
            }
            frame::MESSAGE => {
                let ask = match codec::decode_message_head(body, self.promises) {
                    codec::MessageHead::NeedMore => return,
                    codec::MessageHead::Skip => {
                        self.frame_head = Some(FrameHead::Skip);
                        return;
                    }
                    codec::MessageHead::Ready(ask) => ask,
                };
                let request = ask.request;
                self.frame_head = Some(match gateway.judge_head(ask) {
                    Ok(decided) => FrameHead::Judged(decided),
                    Err(refusal) => {
                        self.decoder.pass_over();
                        FrameHead::MessageRefused(request, refusal)
                    }
                });
            }
            _ => {}
        }
    }

    /// Sends what is queued, and ends the stream if the carrier is closing
    /// and nothing is left. Returns whether frames are still being read.
    fn send(
        &mut self,
        conn: &mut dyn Connection,
        gateway: Option<&mut dyn Dispatch>,
        now: Nanos,
    ) -> bool {
        if self.phase == Phase::Done {
            return false;
        }
        if self.flush(conn, gateway, now).is_err() {
            self.abandon(conn, b"write failed");
            return false;
        }
        if self.phase == Phase::Closing {
            if self.pending_output() == 0 {
                self.end(conn);
            }
            return false;
        }
        true
    }

    /// Offers queued output to the connection. An error means the stream can
    /// no longer be written to.
    fn flush(
        &mut self,
        conn: &mut dyn Connection,
        gateway: Option<&mut dyn Dispatch>,
        now: Nanos,
    ) -> Result<(), StreamError> {
        // What is offered may be taken in part, and what is left moves, so
        // nothing queued from here on is gathered into it.
        self.joinable = None;
        // The more the connection holds, the faster its client has to take
        // it: what it holds must be able to drain within the drain time.
        // Without the gateway, as when the server says goodbye, what the
        // carrier holds stands for it.
        let held = gateway
            .as_deref()
            .map_or_else(|| self.holds(), |gateway| gateway.budget().used());
        let rate = Pace::rate_to_drain(self.config.min_rate, held, self.config.drain_time);
        let mut moved = 0;
        if !self.write_blocked && self.sent < self.out.len() {
            let offered = self.out.len() - self.sent;
            moved = conn.write(STREAM, &self.out[self.sent..])?.min(offered);
            self.sent += moved;
            self.written = self.written.saturating_add(moved as u64);
            self.write_blocked = moved < offered;
        }
        if self.sent == self.out.len() {
            self.drain_out_done(true, gateway);
            self.written = 0;
            if self.out.capacity() > KEEP_OUTPUT {
                // The whole block goes back, for the next buffer that
                // grows to take as it is. Shrunk in place it would leave
                // its first bytes in use at the head of the hole.
                self.out = Vec::new();
            } else {
                self.out.clear();
            }
            self.sent = 0;
            self.stall = None;
        } else {
            if moved > 0 {
                self.drain_out_done(false, gateway);
            }
            if self.sent >= self.out.len() - self.sent {
                // What was sent is at least as much as what is left, so
                // moving the rest to the front costs no more than sending
                // did.
                self.out.drain(..self.sent);
                self.sent = 0;
            }
            let grace = self.config.write_timeout;
            match &mut self.stall {
                // Bytes taken once the time has run out buy no more of it:
                // the carrier sends before it looks at its deadlines.
                Some(pace) if pace.expired(now) => {}
                Some(pace) => pace.moved(now, moved, rate, grace),
                None => self.stall = Some(Pace::start(now, grace)),
            }
        }
        Ok(())
    }

    /// Handles one piece of input: what was kept back earlier, or else what
    /// the connection holds, read into `buf`, which is made if it is not
    /// there yet. Returns whether anything happened, in which case it is
    /// worth sending and trying again.
    ///
    /// Held back by the requests in flight alone, the carrier still answers
    /// the pings at the front of what the client sent, so that a client
    /// whose requests are all in flight hears from the server (DX11907). To
    /// find them it reads ahead no further than one chunk of `READ_CHUNK`
    /// bytes, which it keeps, and stops at the first frame that is not a
    /// ping: a ping behind a request waits for it.
    fn take_input(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> bool {
        if self.peer_end || gateway.input_paused() {
            return false;
        }
        let pings_only = self.held();
        if pings_only && !self.takes_pings() {
            return false;
        }
        // How much may be read: a chunk, less what is kept of a ping that
        // has begun.
        let mut room = READ_CHUNK;
        if self.kept_from < self.kept.len() {
            if pings_only {
                match self.kept_ahead() {
                    Ahead::Ping(len) => {
                        self.take_kept_ping(len, gateway, now);
                        return true;
                    }
                    Ahead::Other => return false,
                    Ahead::Part(have) => room = READ_CHUNK - have,
                }
            } else {
                let kept = std::mem::take(&mut self.kept);
                let from = self.kept_from;
                let read_at = self.kept_at.unwrap_or(now);
                let used = self.ingest(&kept[from..], self.kept_early, read_at, conn, gateway, now);
                if from + used < kept.len() && self.reading() {
                    self.kept = kept;
                    self.kept_from = from + used;
                    self.kept_at = Some(read_at);
                } else {
                    self.kept_from = 0;
                    self.kept_at = None;
                }
                return true;
            }
        }
        if !self.readable {
            return false;
        }
        let buf = buf.get_or_insert_with(|| [0; READ_CHUNK]);
        match conn.read(STREAM, &mut buf[..room]) {
            Ok(Read::Data(n)) if n > 0 => {
                let n = n.min(room);
                let early = conn.in_early_data();
                let used = match pings_only {
                    true => 0,
                    false => self.ingest(&buf[..n], early, now, conn, gateway, now),
                };
                if used < n && self.reading() {
                    self.keep(&buf[used..n], early, now);
                }
                true
            }
            Ok(Read::Data(_)) | Ok(Read::Blocked) => {
                self.readable = false;
                false
            }
            Ok(Read::End) => {
                self.readable = false;
                self.peer_end = true;
                self.on_end(conn, now);
                true
            }
            Err(_) => {
                self.abandon(conn, b"read failed");
                false
            }
        }
    }

    /// Whether the carrier, held back by the requests in flight, reads on to
    /// answer pings: it does while the connection is open, the client takes
    /// its output, and no frame has begun to arrive.
    fn takes_pings(&self) -> bool {
        self.attach_pending.is_none()
            && self.phase == Phase::Open
            && self.pending_output() < self.max_pending
            && !self.decoder.is_mid_frame()
    }

    /// What the bytes kept unread begin with, for a carrier that takes only
    /// pings.
    fn kept_ahead(&self) -> Ahead {
        let ahead = &self.kept[self.kept_from..];
        let Some(&[a, b, c, d, kind]) = ahead.first_chunk::<{ frame::HEADER_LEN }>() else {
            return Ahead::Part(ahead.len());
        };
        // The length field counts the type byte and the body.
        let len = u32::from_le_bytes([a, b, c, d]) as usize;
        if kind != frame::PING || len == 0 || len > 1 + frame::MAX_PING {
            return Ahead::Other;
        }
        let whole = frame::HEADER_LEN - 1 + len;
        match ahead.len() >= whole {
            true => Ahead::Ping(whole),
            false => Ahead::Part(ahead.len()),
        }
    }

    /// Answers the ping of `len` bytes at the front of what is kept.
    fn take_kept_ping(&mut self, len: usize, gateway: &mut dyn Dispatch, now: Nanos) {
        let from = self.kept_from;
        let ping = Frame {
            kind: frame::PING,
            body: Bytes::copy_from_slice(&self.kept[from + frame::HEADER_LEN..from + len]),
        };
        self.kept_from += len;
        if self.kept_from == self.kept.len() {
            self.kept.clear();
            self.kept_from = 0;
            self.kept_at = None;
        }
        gateway.frame_decoded(len - (frame::HEADER_LEN - 1));
        self.on_frame(ping, self.kept_early, false, now, gateway, now);
    }

    /// Keeps bytes that were read and not taken, behind what is kept
    /// already. `early` says whether they may be early data, and the bytes
    /// kept are taken to be if any of them may be.
    fn keep(&mut self, bytes: &[u8], early: bool, now: Nanos) {
        if self.kept_from < self.kept.len() {
            self.kept.drain(..self.kept_from);
            self.kept_early |= early;
            self.kept_at.get_or_insert(now);
        } else {
            self.kept.clear();
            self.kept_early = early;
            self.kept_at = Some(now);
        }
        self.kept_from = 0;
        self.kept.extend_from_slice(bytes);
    }

    /// Works through `data`, which was read at `read_at` while `early` said
    /// whether it may be early data. Returns how many bytes were used. Fewer
    /// than all are used only when reading has to wait.
    fn ingest(
        &mut self,
        data: &[u8],
        early: bool,
        read_at: Nanos,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> usize {
        let mut input = data;
        while !input.is_empty() {
            match self.phase {
                Phase::Preface => {
                    let want = &PREFACE[self.preface_have..];
                    let n = want.len().min(input.len());
                    if input[..n] != want[..n] {
                        self.abandon(conn, b"bad preface");
                        break;
                    }
                    self.preface_have += n;
                    input = &input[n..];
                    if self.preface_have == PREFACE.len() {
                        self.phase = Phase::Open;
                        self.preface_at = None;
                    }
                }
                Phase::Open | Phase::Draining => {
                    if self.held() || gateway.input_paused() {
                        break;
                    }
                    let offered = input.len();
                    match self.decoder.decode_item(&mut input) {
                        Ok(Some(item)) => {
                            let started = self.frame_at.take().unwrap_or(read_at);
                            // The next frame starts with a time of its own.
                            self.arriving = None;
                            let wire_len = match &item {
                                Item::Frame(frame) => 1 + frame.body.len(),
                                Item::Oversize { len, .. } | Item::PassedOver { len } => *len,
                            };
                            gateway.frame_decoded(wire_len);
                            let non_tcp =
                                conn.is_multi_stream() || conn.info().transport == Transport::Quic;
                            match item {
                                Item::Frame(frame) => {
                                    self.on_frame(frame, early, non_tcp, started, gateway, now)
                                }
                                Item::Oversize {
                                    kind,
                                    len,
                                    max,
                                    head,
                                } => self.on_oversize(kind, len, max, &head, started, gateway, now),
                                Item::PassedOver { .. } => self.on_passed_over(started, gateway),
                            }
                            // What was made of a frame's caller is for that
                            // frame alone.
                            self.frame_head = None;
                        }
                        Ok(None) => {
                            let moved = offered - input.len();
                            if moved > 0 && self.frame_at.is_none() {
                                self.frame_at = Some(read_at);
                            }
                            self.note_arriving(moved, now);
                        }
                        Err(error) => {
                            self.frame_at = None;
                            self.fail(&error, now);
                        }
                    }
                }
                Phase::Closing | Phase::Done => break,
            }
        }
        data.len() - input.len()
    }

    /// Keeps the pace of the frame that is arriving, after `moved` bytes of
    /// it have come and it has not ended. With no minimum rate there is no
    /// such pace: the frame has to end before the connection has been idle
    /// for too long, as before there was a rate (DX11803).
    fn note_arriving(&mut self, moved: usize, now: Nanos) {
        if self.config.min_rate == 0 {
            return;
        }
        let grace = self.config.idle_timeout;
        match &mut self.arriving {
            // Bytes that come once the time has run out buy no more of it:
            // the carrier reads before it looks at its deadlines.
            Some(pace) if pace.expired(now) => {}
            Some(pace) => pace.moved(now, moved, self.config.min_rate, grace),
            None => self.arriving = Some(Pace::start(now, grace)),
        }
    }

    /// Acts on one frame from the client.
    fn on_frame(
        &mut self,
        frame: Frame,
        early: bool,
        non_tcp: bool,
        started: Nanos,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        // A frame starts the idle clock afresh: see `settle`.
        self.idle_at = None;
        let first = std::mem::replace(&mut self.first_frame, false);
        if frame::is_skippable(frame.kind) {
            // Of a type this version does not know, and may skip.
            return;
        }
        // A batch is decoded whole before any of it is taken, so a batch
        // that breaks the protocol is not taken in part (D257). Only a
        // message of a kind or with a flag this version does not know is
        // refused alone.
        let frame = match frame::receive(frame, &self.limits, self.promises) {
            Ok(Received::Frame(frame)) => frame,
            Ok(Received::Message(message)) => {
                let mut shared = match self.frame_head.take() {
                    Some(FrameHead::Judged(decided)) => Some(decided),
                    _ => None,
                };
                self.take(message, early, shared.as_mut(), started, gateway);
                return;
            }
            Ok(Received::Batch {
                credential,
                messages,
            }) => {
                // A client that sent no hello reads batches from now on
                // (D256). One that sent a hello said whether it reads them.
                if !self.hello {
                    self.batching = true;
                }
                let mut shared = SharedCredential::new(credential);
                for message in messages {
                    self.take(message, early, Some(&mut shared), started, gateway);
                }
                return;
            }
            Err(error) => {
                self.fail(&error, now);
                return;
            }
        };
        match frame {
            // `receive` returns these as their own.
            ClientFrame::Message(_) | ClientFrame::MessageBatch { .. } => {}
            ClientFrame::StoreBlob {
                request,
                credential,
                data,
            } => {
                self.sent(request);
                if self.phase == Phase::Draining {
                    self.refuse(
                        request,
                        Refusal::new(RefusalCode::ShuttingDown, SHUTTING_DOWN),
                        started,
                        gateway.budget(),
                    );
                    return;
                }
                if self.refuse_id_in_use(request, started, gateway) {
                    return;
                }
                if self.limits.max_blob_frame == 0 {
                    self.refuse(
                        request,
                        Refusal::new(
                            RefusalCode::Unsupported,
                            "blob frames are not allowed on an attached connection",
                        ),
                        started,
                        gateway.budget(),
                    );
                    return;
                }
                let mut ask = Message::store_blob(request).with_credential(credential);
                ask.early = early;
                let stored = match self.frame_head.take() {
                    Some(FrameHead::Judged(mut decided)) => {
                        gateway.store_blob_shared(ask, data, &mut decided)
                    }
                    _ => gateway.store_blob(ask, data),
                };
                match stored {
                    Ok(()) => {
                        self.in_flight += 1;
                        self.note_in_flight(request, started);
                    }
                    Err(refusal) => self.refuse(request, refusal, started, gateway.budget()),
                }
            }
            ClientFrame::LoadBlob {
                request,
                credential,
                blob,
            } => {
                self.sent(request);
                if self.phase == Phase::Draining {
                    self.refuse(
                        request,
                        Refusal::new(RefusalCode::ShuttingDown, SHUTTING_DOWN),
                        started,
                        gateway.budget(),
                    );
                    return;
                }
                if self.refuse_id_in_use(request, started, gateway) {
                    return;
                }
                if self.limits.max_blob_frame == 0 {
                    self.refuse(
                        request,
                        Refusal::new(
                            RefusalCode::Unsupported,
                            "blob frames are not allowed on an attached connection",
                        ),
                        started,
                        gateway.budget(),
                    );
                    return;
                }
                let mut ask = Message::load_blob(request).with_credential(credential);
                ask.early = early;
                match gateway.load_blob(ask, blob) {
                    Ok(()) => {
                        self.in_flight += 1;
                        self.note_in_flight(request, started);
                    }
                    Err(refusal) => self.refuse(request, refusal, started, gateway.budget()),
                }
            }
            ClientFrame::Ping(body) => {
                if first && let Some(hello) = ClientHello::parse(&body) {
                    self.on_hello(hello, gateway);
                    return;
                }
                if body[..] == *frame::NOT_LEADER_PING
                    && self.not_leader == codec::NotLeaderForm::Stopped
                {
                    // As a client said before there was a hello: hint-only
                    // code 13, taken until 1.0 without downgrading a hello
                    // that already negotiated CAP_NOT_LEADER.
                    self.not_leader = codec::NotLeaderForm::HintOnly;
                }
                // A ping's body is never longer than a pong's may be.
                let _ = frame::put_pong(&mut self.out, &body);
            }
            ClientFrame::Attach { partition } => {
                if !self.reads_affine {
                    self.fail(&FrameError::UnknownType(frame::ATTACH), now);
                    return;
                }
                if self.phase == Phase::Draining {
                    self.queue_attached(&Attached::refused(partition, RefusalCode::ShuttingDown));
                    return;
                }
                if self.attach_seen
                    || self.attached.is_some()
                    || self.attach_pending.is_some()
                    || self.highest.is_some()
                    || self.in_flight > 0
                    || !self.subs.is_empty()
                {
                    self.queue_attached(&Attached::refused(partition, RefusalCode::BadMessage));
                    return;
                }
                self.attach_seen = true;
                if non_tcp {
                    self.queue_attached(&Attached::refused(partition, RefusalCode::Unsupported));
                    return;
                }
                match gateway.attach(partition) {
                    Ok(()) => {
                        self.attach_pending = Some(partition);
                    }
                    Err(refusal) => {
                        self.queue_attached(&Attached::refused(partition, refusal.code));
                    }
                }
            }
        }
    }

    /// Queues an `ATTACHED` frame, closing any open outbound batch span first.
    fn queue_attached(&mut self, attached: &Attached) {
        self.joinable = None;
        let _ = frame::put_attached(&mut self.out, attached);
    }

    /// Takes a client's hello and answers it with the server's.
    fn on_hello(&mut self, hello: ClientHello, gateway: &dyn Dispatch) {
        // The server names what it is set to, of what this crate knows, plus
        // `CAP_AFFINE` when the dispatch explicitly enables attaching.
        let mut named = self.config.capabilities & frame::KNOWN_CAPABILITIES;
        if gateway.supports_attach() {
            named |= frame::CAP_AFFINE;
        }
        let both = hello.capabilities & named;
        self.hello = true;
        self.version = hello.version.min(crate::VERSION);
        self.batching = both & frame::CAP_BATCHES != 0;
        self.not_leader = if both & frame::CAP_NOT_LEADER != 0 {
            codec::NotLeaderForm::FieldBlock
        } else {
            codec::NotLeaderForm::Stopped
        };
        self.reads_moved = both & frame::CAP_MOVED != 0;
        self.reads_marks = both & frame::CAP_MARKS != 0;
        self.reads_withheld = both & frame::CAP_WITHHELD != 0;
        self.reads_reply_erased = both & frame::CAP_REPLY_ERASED != 0;
        self.promises = both & frame::CAP_PROMISE != 0;
        self.reads_affine = both & frame::CAP_AFFINE != 0;
        self.decoder.set_allow_attach(self.reads_affine);
        // The client takes no longer frame than it said, and every frame
        // limit is at least the floor, which a refusal always fits. Where
        // replies are wrapped, each may be longer by the wrapper.
        let takes = (hello.max_frame as usize).max(crate::config::MIN_FRAME_LIMIT);
        let extra = if self.promises {
            frame::PROMISED_EXTRA
        } else {
            0
        };
        self.max_out = (self.limits.max_outbound() + extra).min(takes);
        let limit = |n: usize| Some(n as u64);
        let ours = ServerHello {
            max_frame: limit(self.limits.max_frame),
            max_blob_frame: limit(self.limits.max_blob_frame),
            max_batch_frame: limit(self.limits.max_batch_frame),
            max_batch: limit(self.limits.max_batch),
            max_in_flight: limit(self.max_in_flight),
            max_subscriptions: limit(self.config.max_subscriptions),
            partitions: self
                .partitions
                .or_else(|| gateway.partitions())
                .map(u64::from),
            routing: self.routing_hash,
            idle_timeout_ms: Some(self.config.idle_timeout / MILLISECOND),
            partition_rule: self.partition_rule,
            cluster_id: self.cluster_id,
            capabilities: named,
            ..ServerHello::new()
        };
        // Nine fields of at most 12 bytes each, a placement of at most 19,
        // and a partition rule of at most 5 fit the largest hello.
        let _ = frame::put_server_hello(&mut self.out, &ours);
    }

    /// Takes a message, or refuses one this version cannot read.
    fn take(
        &mut self,
        message: Taken,
        early: bool,
        shared: Option<&mut SharedCredential>,
        started: Nanos,
        gateway: &mut dyn Dispatch,
    ) {
        match message {
            Ok(message) => self.take_message(message, early, shared, started, gateway),
            Err(request) => {
                // As for any request, its id is noted. Under the id of a
                // subscription it may be the unsubscribe, which the carrier
                // cannot tell, and the refusal ends the subscription.
                self.sent(request);
                let refusal = Refusal::new(
                    RefusalCode::BadMessage,
                    "the message is of a kind, or carries a flag, that this server does not know",
                );
                self.refuse_ending(request, refusal, started, gateway);
            }
        }
    }

    /// Refuses a `MESSAGE` or a `STORE_BLOB` of `len` bytes, over its limit
    /// of `max`, that was discarded as it arrived. `head` is the start of
    /// its body. If its request id cannot be read from that, the connection
    /// ends as it did before such frames were refused alone. A refusal under
    /// the id of a subscription ends it.
    #[allow(clippy::too_many_arguments)]
    fn on_oversize(
        &mut self,
        kind: u8,
        len: usize,
        max: usize,
        head: &[u8],
        started: Nanos,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        self.idle_at = None;
        self.first_frame = false;
        let request = match kind {
            frame::MESSAGE => match head {
                [kind, _, rest @ ..] => zr_core::record::get_var(rest)
                    .map(|(request, _)| (request, *kind == Kind::Unsubscribe as u8)),
                _ => None,
            },
            // A valid `STORE_BLOB` carries at least type (1) + request id (8) + credential length (2).
            _ if len < 11 => None,
            _ => head
                .first_chunk::<8>()
                .map(|id| (u64::from_le_bytes(*id), false)),
        };
        let Some((request, unsubscribe)) = request else {
            self.fail(&FrameError::TooLarge { kind, len, max }, now);
            return;
        };
        self.sent(request);
        let refusal = if kind == frame::STORE_BLOB && max == 0 {
            if self.phase == Phase::Draining {
                Refusal::new(RefusalCode::ShuttingDown, SHUTTING_DOWN)
            } else {
                Refusal::new(
                    RefusalCode::Unsupported,
                    "blob frames are not allowed on an attached connection",
                )
            }
        } else {
            let detail = format!("the request is {len} bytes, over the limit of {max}");
            Refusal::new(RefusalCode::TooLarge, detail)
        };
        if unsubscribe {
            self.refuse_ending(request, refusal, started, gateway);
        } else if !self.refuse_id_in_use(request, started, gateway) {
            self.refuse(request, refusal, started, gateway.budget());
        }
    }

    /// Answers a `STORE_BLOB` or `MESSAGE` whose caller the checks refused at
    /// its front, now that the rest of it has been passed over.
    fn on_passed_over(&mut self, started: Nanos, gateway: &mut dyn Dispatch) {
        self.idle_at = None;
        self.first_frame = false;
        let (request, refusal) = match self.frame_head.take() {
            Some(FrameHead::BlobRefused(request, refusal))
            | Some(FrameHead::MessageRefused(request, refusal)) => (request, refusal),
            _ => return,
        };
        self.sent(request);
        if !self.refuse_id_in_use(request, started, gateway) {
            self.refuse(request, refusal, started, gateway.budget());
        }
    }

    /// Hands one message to the gateway, with the shared credential of the
    /// batch it came in if it came in one, and answers it if it is refused:
    /// a message of a batch is taken as if it had come alone (D263).
    /// `early` says whether it may have arrived as early data.
    fn take_message(
        &mut self,
        mut message: Message,
        early: bool,
        shared: Option<&mut SharedCredential>,
        started: Nanos,
        gateway: &mut dyn Dispatch,
    ) {
        message.early = early;
        let request = message.request;
        let kind = message.kind;
        let new_id = self.sent(request);
        if self.phase == Phase::Draining {
            self.refuse(
                request,
                Refusal::new(RefusalCode::ShuttingDown, SHUTTING_DOWN),
                started,
                gateway.budget(),
            );
            return;
        }
        if kind != Kind::Unsubscribe && self.refuse_id_in_use(request, started, gateway) {
            return;
        }
        if !self.reads_marks && message.after.as_ref().is_some_and(After::is_mark) {
            let refusal = Refusal::new(
                RefusalCode::Unsupported,
                "subscribe marks require the marks capability",
            );
            self.refuse_ending(request, refusal, started, gateway);
            return;
        }
        if self.promises
            && let Err(error) = codec::check_promised(&message)
        {
            // It was read whole, so it is refused alone. A refusal of an
            // unsubscribe ends its subscription.
            let refusal = Refusal::new(RefusalCode::BadMessage, error.0);
            self.refuse_ending(request, refusal, started, gateway);
            return;
        }
        if kind == Kind::Subscribe && !new_id {
            let refusal = Refusal::new(
                RefusalCode::BadMessage,
                "the request id of a subscribe must be greater than every request id sent before it",
            );
            self.refuse(request, refusal, started, gateway.budget());
            return;
        }
        if kind == Kind::Subscribe && self.subs.len() >= self.config.max_subscriptions {
            let detail = format!(
                "the connection already has {} subscriptions, the most allowed",
                self.subs.len()
            );
            self.refuse(
                request,
                Refusal::new(RefusalCode::RateLimited, detail),
                started,
                gateway.budget(),
            );
            return;
        }
        let taken = match shared {
            Some(shared) => gateway.submit_shared(message, shared),
            None => gateway.submit(message),
        };
        match taken {
            Ok(()) => {
                self.in_flight += 1;
                self.note_in_flight(request, started);
                match kind {
                    Kind::Subscribe => {
                        let sub = Sub {
                            open: false,
                            ending: false,
                        };
                        self.subs.insert(request, sub);
                    }
                    Kind::Unsubscribe => {
                        if let Some(sub) = self.subs.get_mut(&request) {
                            sub.ending = true;
                        }
                    }
                    _ => {}
                }
            }
            Err(refusal) if kind == Kind::Unsubscribe => {
                self.refuse_ending(request, refusal, started, gateway);
            }
            Err(refusal) => self.refuse(request, refusal, started, gateway.budget()),
        }
    }

    /// Refuses a request, and ends the subscription under its id if the
    /// carrier counts one. A client takes any refusal under the id of a
    /// subscription to end it (WIRE.md section 7.3), as the gateway does
    /// with those it passes on (DX11004). The carrier makes them here: for
    /// an unsubscribe the gateway refused at once or that is too large to
    /// take, a message it cannot read, which may be the unsubscribe, and
    /// any other request sent under the id. The subscription ends here and
    /// in the gateway, which tells the backend, so that the client and the
    /// server agree that it has ended (DX11906).
    fn refuse_ending(
        &mut self,
        request: RequestId,
        refusal: Refusal,
        started: Nanos,
        gateway: &mut dyn Dispatch,
    ) {
        if self.subs.remove(&request).is_some() {
            gateway.drop_subscription(request);
        }
        self.refuse(request, refusal, started, gateway.budget());
    }

    /// Refuses a request sent under the id of a subscription the carrier
    /// counts, and says whether it did. Until a subscription has ended its
    /// id names it: what the gateway delivers under that id is taken to be
    /// about the subscription. Only its unsubscribe may be sent under it
    /// (DX11001). The refusal goes under that id, so it ends the
    /// subscription (DX11906).
    fn refuse_id_in_use(
        &mut self,
        request: RequestId,
        started: Nanos,
        gateway: &mut dyn Dispatch,
    ) -> bool {
        if !self.subs.contains_key(&request) {
            return false;
        }
        let refusal = Refusal::new(
            RefusalCode::BadMessage,
            "this request id is already in use for a subscription",
        );
        self.refuse_ending(request, refusal, started, gateway);
        true
    }

    /// Notes the id of a request the client has sent, and says whether it is
    /// above every id the client sent before. A subscribe is taken only
    /// under such an id: under one that has been used, the answer to the
    /// earlier request could still come and would be taken to be about the
    /// subscription. The gateway holds the connection to the same rule, and
    /// the carrier refuses first so that the two count the same requests
    /// (DX11013).
    fn sent(&mut self, request: RequestId) -> bool {
        let new = self.highest.is_none_or(|highest| request > highest);
        if new {
            self.highest = Some(request);
        }
        new
    }

    /// Queues the answer to a request the gateway would not take.
    fn refuse(&mut self, request: RequestId, refusal: Refusal, started: Nanos, budget: &Budget) {
        self.queue(
            &Outbound {
                request,
                reply: Reply::Refused(refusal),
                promised: None,
            },
            budget,
        );
        self.note_out_done(started);
    }

    /// Queues a reply as a frame. A reply too large for a frame goes out in
    /// another form, since the client is waiting for an answer: the refusal
    /// `TooLarge`, which says nothing was done, for anything but a command
    /// that was carried out; for one that was, the reply `Withheld`, which
    /// says so, to a client that reads it, and the refusal `Internal`,
    /// whose outcome is not known, to any other, so that no client takes it
    /// to be safe to send again.
    ///
    /// For request replies that do not mutate `self.subs`, checks `budget`
    /// with [`Budget::admit_reply`] after shrinking any already-flushed bytes
    /// and replaces replies that do not fit with `Overloaded`
    /// (`SHORT_OF_MEMORY`) while keeping the connection open.
    fn queue(&mut self, outbound: &Outbound, budget: &Budget) {
        // A client is never sent a tag or a refusal code it did not say it
        // reads.
        let withheld = self.withhold(outbound);
        let outbound = withheld.as_ref().unwrap_or(outbound);
        // A client that has not said it reads every refusal code this
        // version sends is sent what a client from before reads (D360).
        let older = match &outbound.reply {
            Reply::Refused(r) if r.code == RefusalCode::Moved => {
                if self.reads_moved {
                    None
                } else {
                    codec::without_moved(outbound)
                }
            }
            _ if self.not_leader == codec::NotLeaderForm::Stopped => {
                codec::for_older_client(outbound)
            }
            _ => None,
        };
        let outbound = older.as_ref().unwrap_or(outbound);
        let stripped = match self.reads_marks {
            true => None,
            false => codec::without_marks(outbound),
        };
        let outbound = stripped.as_ref().unwrap_or(outbound);
        let check_budget = matches!(
            outbound.reply,
            Reply::Accepted { .. }
                | Reply::Rejected { .. }
                | Reply::Answer { .. }
                | Reply::Signalled
                | Reply::BlobStored { .. }
                | Reply::Blob { .. }
                | Reply::Durable { .. }
                | Reply::Boundaries { .. }
                | Reply::Withheld { .. }
                | Reply::ReplyErased { .. }
        );
        let hint_only = self.not_leader == codec::NotLeaderForm::HintOnly;
        let max = self.max_out;
        let at = self.out.len();
        let held_before = at - self.sent;
        if check_budget {
            self.charge.shrink(held_before);
            self.input.shrink(self.decoder.buffered());
        }
        if let Err(error) =
            frame::put_outbound_as(&mut self.out, outbound, max, self.promises, hint_only)
        {
            let replaced = match &outbound.reply {
                Reply::Accepted { position, body } if self.reads_withheld => Outbound {
                    request: outbound.request,
                    reply: Reply::Withheld {
                        position: *position,
                        len: body.len() as u64,
                    },
                    promised: outbound.promised,
                },
                Reply::Accepted { .. } => Outbound::new(
                    outbound.request,
                    Reply::Refused(Refusal::new(
                        RefusalCode::Internal,
                        format!(
                            "the command was carried out, but its reply does not fit a frame \
                             the client takes: {error}"
                        ),
                    )),
                ),
                _ => Outbound::new(
                    outbound.request,
                    Reply::Refused(Refusal::new(
                        RefusalCode::TooLarge,
                        format!("the reply does not fit a frame: {error}"),
                    )),
                ),
            };
            // This always fits: a frame limit is never below what a refusal
            // of this size, or the reply `Withheld` with where its partition
            // stood, needs.
            let _ = frame::put_outbound_as(&mut self.out, &replaced, max, self.promises, false);
        } else if check_budget {
            let added = self.out.len() - at;
            let uncharged_before = held_before.saturating_sub(self.charge.bytes());
            let needed = uncharged_before.saturating_add(added);
            if !budget.admit_reply(needed) {
                self.out.truncate(at);
                let mut refusal = Refusal::overloaded(1);
                refusal.detail = SHORT_OF_MEMORY.to_string();
                let replaced = Outbound::new(outbound.request, Reply::Refused(refusal));
                let _ = frame::put_outbound_as(&mut self.out, &replaced, max, self.promises, false);
            }
        }
        self.join(at);
    }

    /// The refusal sent in place of a reply the client did not say it
    /// reads, counted, or `None` for any other reply: one that only a
    /// client naming [`CAP_PROMISE`](frame::CAP_PROMISE) reads, the reply
    /// `Withheld`, which only a client naming
    /// [`CAP_WITHHELD`](frame::CAP_WITHHELD) reads, or the reply
    /// `ReplyErased`, which only a client naming
    /// [`CAP_REPLY_ERASED`](frame::CAP_REPLY_ERASED) reads. Its outcome is
    /// given as not known: the request may have been carried out.
    fn withhold(&mut self, outbound: &Outbound) -> Option<Outbound> {
        let unreadable = match &outbound.reply {
            Reply::Durable { .. } | Reply::Boundaries { .. } => !self.promises,
            Reply::Refused(refusal) => {
                !self.promises
                    && matches!(
                        refusal.code,
                        RefusalCode::PositionLost | RefusalCode::NotCaughtUp
                    )
            }
            Reply::Withheld { .. } => !self.reads_withheld,
            Reply::ReplyErased { .. } => !self.reads_reply_erased,
            _ => false,
        };
        if !unreadable {
            return None;
        }
        self.withheld += 1;
        let refusal = Refusal::new(
            RefusalCode::Internal,
            "the server answered in a form this client did not say it reads",
        );
        Some(Outbound::new(outbound.request, Reply::Refused(refusal)))
    }

    /// For a client that reads batches: gathers the `OUTBOUND` frame just
    /// queued at `at` into the frame queued before it, if that is right
    /// before it, not offered to the connection yet, and has room. Otherwise
    /// the new frame is the one the next may be gathered into (D264).
    fn join(&mut self, at: usize) {
        if !self.batching || at >= self.out.len() {
            return;
        }
        if let Some(Joinable { start, end }) = self.joinable
            && end == at
            && frame::join_outbound(
                &mut self.out,
                start,
                at,
                self.batch_bytes,
                self.batch_entries,
            )
        {
            let batch_start = self.written.saturating_add((start - self.sent) as u64);
            let batch_end = self
                .written
                .saturating_add((self.out.len() - self.sent) as u64);
            self.bump_out_done(batch_start, batch_end);
            self.joinable = Some(Joinable {
                start,
                end: self.out.len(),
            });
            return;
        }
        self.joinable = Some(Joinable {
            start: at,
            end: self.out.len(),
        });
    }

    fn note_in_flight(&mut self, request: RequestId, started: Nanos) {
        if self.one_flight.is_none() && self.more_flight.is_empty() {
            self.one_flight = Some((request, started));
        } else {
            if let Some(first) = self.one_flight.take() {
                self.more_flight.push_back(first);
            }
            self.more_flight.push_back((request, started));
        }
    }

    fn take_in_flight(&mut self, request: RequestId) -> Option<Nanos> {
        if let Some((id, started)) = self.one_flight
            && id == request
        {
            self.one_flight = None;
            return Some(started);
        }
        let pos = self.more_flight.iter().position(|&(id, _)| id == request)?;
        let (_, started) = self.more_flight.remove(pos)?;
        if self.more_flight.is_empty() && self.more_flight.capacity() > KEEP_STAMPS {
            self.more_flight = VecDeque::new();
        }
        Some(started)
    }

    fn note_out_done(&mut self, started: Nanos) {
        let end = self
            .written
            .saturating_add((self.out.len() - self.sent) as u64);
        if self.one_out.is_none() && self.more_out.is_empty() {
            self.one_out = Some((end, started));
        } else {
            if let Some(first) = self.one_out.take() {
                self.more_out.push_back(first);
            }
            self.more_out.push_back((end, started));
        }
    }

    fn bump_out_done(&mut self, batch_start: u64, batch_end: u64) {
        if let Some((end, _)) = &mut self.one_out {
            if *end > batch_start {
                *end = batch_end;
            }
            return;
        }
        for (end, _) in self.more_out.iter_mut().rev() {
            if *end > batch_start {
                *end = batch_end;
            } else {
                break;
            }
        }
    }

    fn drain_out_done(&mut self, all: bool, mut gateway: Option<&mut dyn Dispatch>) {
        if let Some((end, started)) = self.one_out {
            if all || end <= self.written {
                self.one_out = None;
                if let Some(gateway) = gateway {
                    gateway.request_finished(started);
                }
            }
            return;
        }
        while let Some(&(end, started)) = self.more_out.front() {
            if !all && end > self.written {
                break;
            }
            self.more_out.pop_front();
            if let Some(gateway) = &mut gateway {
                gateway.request_finished(started);
            }
        }
        if self.more_out.is_empty() && self.more_out.capacity() > KEEP_STAMPS {
            self.more_out = VecDeque::new();
        }
    }

    /// Keeps count of requests and subscriptions as a reply goes out, and
    /// reports whether the reply answers a tracked in-flight request.
    ///
    /// A subscription ends here on what ends it in the gateway, so that the
    /// two count the same (DX11002).
    fn account(&mut self, outbound: &Outbound) -> bool {
        let request = outbound.request;
        match &outbound.reply {
            Reply::Push { .. } => false,
            Reply::Subscribed { .. } => {
                // The subscribe has been answered. From here on it counts as
                // a subscription and no longer as a request. An answer that
                // finds no subscribe waiting makes no subscription: the
                // gateway holds none for it either.
                self.release();
                if let Some(sub) = self.subs.get_mut(&request) {
                    sub.open = true;
                }
                true
            }
            Reply::Unsubscribed => {
                // The answer to an unsubscribe, and the end of the
                // subscription it was sent for. If that subscription ended
                // first, the answer finds none, or a later one under the
                // same id, which it leaves alone.
                if self.subs.get(&request).is_some_and(|sub| sub.ending) {
                    self.subs.remove(&request);
                }
                self.release();
                true
            }
            Reply::Lagged { .. } => {
                // The gateway dropped the subscription. No request asked
                // for that, so none is answered, unless the subscribe itself
                // was still waiting.
                if self.subs.remove(&request).is_some_and(|sub| !sub.open) {
                    self.release();
                    true
                } else {
                    false
                }
            }
            Reply::Refused(_) => {
                // A refusal under the id of a subscription ends it: the
                // subscribe was refused, or its unsubscribe was, which the
                // server does only when it holds the subscription no longer
                // (DX11003). For an open subscription with no unsubscribe
                // waiting the carrier knows of no request the refusal could
                // answer: the server ended the subscription, and no slot is
                // freed.
                let ended_by_server = matches!(
                    self.subs.remove(&request),
                    Some(Sub {
                        open: true,
                        ending: false,
                    })
                );
                if !ended_by_server {
                    self.release();
                    true
                } else {
                    false
                }
            }
            Reply::Accepted { .. }
            | Reply::Rejected { .. }
            | Reply::Answer { .. }
            | Reply::Signalled
            | Reply::BlobStored { .. }
            | Reply::Blob { .. }
            | Reply::Durable { .. }
            | Reply::Boundaries { .. }
            | Reply::Withheld { .. }
            | Reply::ReplyErased { .. } => {
                self.release();
                true
            }
            _ => {
                self.release();
                true
            }
        }
    }

    /// One request has been answered.
    fn release(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// The client ended its side of the stream.
    fn on_end(&mut self, conn: &mut dyn Connection, now: Nanos) {
        match self.phase {
            // The client left before it asked for anything.
            Phase::Preface => self.end(conn),
            // What is kept unread then is part of a ping, or of a frame
            // header, that a carrier held back by the requests in flight
            // read to answer pings.
            Phase::Open if self.decoder.is_mid_frame() || self.kept_from < self.kept.len() => {
                self.begin_closing(
                    RefusalCode::BadMessage,
                    "the stream ended inside a frame",
                    now,
                );
            }
            // Otherwise the client has no more to ask. What it asked is
            // answered first: see `settle`.
            _ => {}
        }
    }

    /// Looks at where things stand once nothing more can be sent or read.
    fn settle(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase == Phase::Draining {
            self.arriving = None;
            self.idle_at = None;
            if self.in_flight == 0 {
                self.begin_closing(RefusalCode::ShuttingDown, SHUTTING_DOWN, now);
                self.send(conn, Some(gateway), now);
            }
            return;
        }
        if self.phase != Phase::Open {
            return;
        }
        // A frame that has begun owes its rest, and is held to the minimum
        // rate for it, but only while the carrier reads. While reading
        // waits, for the gateway or for the client to take its output, the
        // rest of the frame is not being taken, so no time is held against
        // it, and it starts with a time of its own when reading goes on
        // (DX11802).
        let paused = gateway.input_paused();
        let arriving = self.config.min_rate != 0 && self.decoder.is_mid_frame();
        if !arriving || self.held() || paused {
            self.arriving = None;
        } else if self.arriving.is_none() {
            self.arriving = Some(Pace::start(now, self.config.idle_timeout));
        }
        if self.in_flight > 0
            || self.pending_output() > 0
            || self.attach_pending.is_some()
            || (paused && (self.kept_from < self.kept.len() || self.readable))
        {
            // The client is waiting for the server, not the other way
            // round, so this time is not held against it. It may also be
            // the carrier that takes no more requests, with the client's
            // frames waiting unread behind the pings it has answered.
            self.idle_at = None;
        } else if self.peer_end {
            // The client has no more to ask and everything has been
            // answered.
            self.end(conn);
        } else if arriving {
            // The client is not idle: its frame has a deadline of its own.
            self.idle_at = None;
        } else if self.idle_at.is_none() {
            self.idle_at = Some(now.saturating_add(self.config.idle_timeout));
        }
    }

    /// Acts on the deadlines that have passed.
    ///
    /// A client that let its own clock run out, idle or sending a frame
    /// too slowly, is told so with a `GOAWAY` and closed as any closing
    /// connection is. The others are given up without a word: a peer that
    /// has not sent the preface has not shown that it reads the protocol,
    /// and a client that has not taken its output would not take a goodbye
    /// queued behind it either (DX11901, DX11902, DX11903).
    fn expire(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        let due = |at: Option<Nanos>| at.is_some_and(|at| at <= now);
        let why: &[u8] = match self.phase {
            Phase::Done => return,
            _ if self.stall.is_some_and(|pace| pace.expired(now)) => b"client is not reading",
            Phase::Closing if due(self.closing_at) => b"client is not reading",
            Phase::Preface if due(self.preface_at) => b"preface timeout",
            Phase::Open if self.arriving.is_some_and(|pace| pace.expired(now)) => {
                let detail = format!(
                    "a frame arrived more slowly than the minimum rate of {} bytes a second",
                    self.config.min_rate
                );
                return self.time_up(conn, gateway, &detail, now);
            }
            Phase::Open if due(self.idle_at) => {
                let detail = format!(
                    "the connection was idle: no frame came from the client for {} ms",
                    self.config.idle_timeout / MILLISECOND
                );
                return self.time_up(conn, gateway, &detail, now);
            }
            _ => return,
        };
        self.abandon(conn, why);
    }

    /// Closes the connection of a client that let one of its clocks run
    /// out: a `GOAWAY` of the code `ShuttingDown` that says which, behind
    /// what is queued. What arrives from then on is not read, and replies
    /// are dropped, as for any goodbye.
    fn time_up(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        detail: &str,
        now: Nanos,
    ) {
        self.begin_closing(RefusalCode::ShuttingDown, detail, now);
        // Sends the goodbye, and gives back what the frame that was
        // arriving held.
        self.pump(conn, gateway, now);
    }

    /// A protocol error: tells the client and starts closing.
    fn fail(&mut self, error: &FrameError, now: Nanos) {
        self.begin_closing(RefusalCode::BadMessage, &error.to_string(), now);
    }

    /// Queues a `GOAWAY` and stops reading.
    fn begin_closing(&mut self, code: RefusalCode, detail: &str, now: Nanos) {
        if !self.reading() {
            return;
        }
        frame::put_goaway(&mut self.out, code, detail);
        self.joinable = None;
        self.phase = Phase::Closing;
        self.attach_pending = None;
        self.closing_at = Some(now.saturating_add(self.config.write_timeout));
        self.preface_at = None;
        self.idle_at = None;
        self.arriving = None;
        self.kept = Vec::new();
        self.kept_from = 0;
        self.kept_at = None;
        self.frame_at = None;
        self.frame_head = None;
        self.one_flight = None;
        self.more_flight.clear();
        self.decoder = decoder(self.limits);
    }

    /// Ends the connection cleanly: everything queued has been handed over,
    /// so this side of the stream is finished and the owner can let go.
    fn end(&mut self, conn: &mut dyn Connection) {
        // An error here means the connection is already gone.
        let _ = conn.finish(STREAM);
        self.finished();
    }

    /// Gives the connection up without sending what is queued.
    fn abandon(&mut self, conn: &mut dyn Connection, why: &[u8]) {
        conn.close(ABANDONED, why);
        self.finished();
    }

    /// Enters the final state and lets go of every buffer.
    fn finished(&mut self) {
        self.phase = Phase::Done;
        self.attach_pending = None;
        self.charge.shrink(0);
        self.input.shrink(0);
        self.out = Vec::new();
        self.sent = 0;
        self.written = 0;
        self.kept = Vec::new();
        self.kept_from = 0;
        self.kept_at = None;
        self.frame_at = None;
        self.frame_head = None;
        self.one_flight = None;
        self.more_flight = VecDeque::new();
        self.one_out = None;
        self.more_out = VecDeque::new();
        self.decoder = decoder(self.limits);
        self.subs = BTreeMap::new();
        self.in_flight = 0;
        self.joinable = None;
        self.preface_at = None;
        self.idle_at = None;
        self.stall = None;
        self.arriving = None;
        self.closing_at = None;
    }
    /// Processes queued transport events. Returns false if the connection ended.
    fn poll_events(&mut self, conn: &mut dyn Connection) -> bool {
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Readable { stream } if stream == STREAM => self.readable = true,
                ConnEvent::Writable { stream } if stream == STREAM => self.write_blocked = false,
                ConnEvent::Reset { stream, .. } | ConnEvent::Stopped { stream, .. }
                    if stream == STREAM =>
                {
                    self.abandon(conn, b"stream abandoned by the client");
                    return false;
                }
                ConnEvent::Closed { .. } => {
                    self.finished();
                    return false;
                }
                ConnEvent::Opened { stream, kind }
                    if stream != STREAM && conn.is_multi_stream() =>
                {
                    conn.stop(stream, REFUSED_STREAM);
                    if kind == StreamKind::Bi {
                        conn.reset(stream, REFUSED_STREAM);
                    }
                }
                // The protocol's own stream being opened, the end of the
                // handshake, and anything on a stream that was refused.
                _ => {}
            }
        }
        true
    }
}

impl Carrier for WireCarrier {
    fn drive(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase == Phase::Done {
            return;
        }
        self.start(conn, now);
        if !self.poll_events(conn) {
            return;
        }
        self.pump(conn, gateway, now);
        self.expire(conn, gateway, now);
    }

    fn deliver(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        mut out: Outbound,
        now: Nanos,
    ) {
        // Before the preface there is no request to answer, and nothing
        // follows a `GOAWAY`.
        if !matches!(self.phase, Phase::Open | Phase::Draining) {
            return;
        }
        let answered = self.account(&out);
        let started = answered.then(|| self.take_in_flight(out.request)).flatten();
        let push = matches!(out.reply, Reply::Push { .. });
        if push {
            if !self.reads_marks
                && let Reply::Push { place, .. } = &mut out.reply
                && place.fact().as_index().is_some()
            {
                *place = Place::whole(place.position());
            }
            let max = self.max_out;
            let at = self.out.len();
            match frame::put_outbound_as(&mut self.out, &out, max, self.promises, false) {
                Ok(()) => self.join(at),
                Err(error) => {
                    // A push that cannot be sent leaves a gap in a
                    // subscription that the client could not see. The
                    // connection ends rather than hide it.
                    let detail = format!("a push does not fit a frame: {error}");
                    self.begin_closing(RefusalCode::TooLarge, &detail, now);
                }
            }
        } else {
            self.queue(&out, gateway.budget());
            if let Some(started) = started {
                self.note_out_done(started);
            }
        }
        if self.phase == Phase::Draining && self.in_flight == 0 {
            self.begin_closing(RefusalCode::ShuttingDown, SHUTTING_DOWN, now);
        }
        if self.joinable.is_some()
            && matches!(self.phase, Phase::Open | Phase::Draining)
            && self.pending_output() <= self.max_pending
        {
            // More may be delivered before the owner drives the carrier,
            // which `next_timeout` asks for at once, and it goes out with
            // this. What is queued is held, so it is charged (D259,
            // D264).
            self.charge_held(conn, gateway, now);
            return;
        }
        self.pump(conn, gateway, now);
        if push
            && matches!(self.phase, Phase::Open | Phase::Draining)
            && self.pending_output() > self.max_pending
        {
            self.abandon(conn, b"client is not reading");
        }
    }

    fn next_timeout(&self) -> Option<Nanos> {
        if self.phase == Phase::Done {
            return None;
        }
        if !self.started || self.joinable.is_some() {
            // Ask to be driven at once: to learn the time, or to send what
            // has been gathered for the client.
            return Some(0);
        }
        let stall = self.stall.map(|pace| pace.deadline());
        let arriving = self.arriving.map(|pace| pace.deadline());
        [
            self.preface_at,
            self.idle_at,
            stall,
            arriving,
            self.closing_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Begins a graceful drain. With nothing in flight, queues `GOAWAY` with
    /// `ShuttingDown` immediately. With requests in flight, stops submitting
    /// new ones, refuses any that arrive with `ShuttingDown`, delivers every
    /// in-flight reply, and sends `GOAWAY` as the final frame once `in_flight`
    /// reaches zero.
    fn shutdown(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        match self.phase {
            Phase::Done | Phase::Closing | Phase::Draining => {}
            Phase::Preface => {
                self.go_away_with(
                    conn,
                    Some(gateway),
                    RefusalCode::ShuttingDown,
                    SHUTTING_DOWN,
                    now,
                );
            }
            Phase::Open if self.in_flight == 0 => {
                self.go_away_with(
                    conn,
                    Some(gateway),
                    RefusalCode::ShuttingDown,
                    SHUTTING_DOWN,
                    now,
                );
            }
            Phase::Open => {
                self.phase = Phase::Draining;
                self.idle_at = None;
                self.arriving = None;
                if self.poll_events(conn) {
                    self.pump(conn, gateway, now);
                }
            }
        }
        true
    }

    fn pending_attach(&self) -> Option<PartitionId> {
        self.attach_pending
    }

    fn finish_attach(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        outcome: Result<AttachedLimits, RefusalCode>,
        now: Nanos,
    ) {
        let Some(partition) = self.attach_pending.take() else {
            return;
        };
        if !matches!(self.phase, Phase::Open | Phase::Draining) {
            return;
        }
        self.start(conn, now);
        match outcome {
            Ok(requested) => {
                let next = self.limits.intersect_attached(requested);
                self.limits = next;
                self.decoder.set_limits(next);
                self.attached = Some(partition);
                self.queue_attached(&Attached::ok(partition, next));
            }
            Err(code) => {
                self.queue_attached(&Attached::refused(partition, code));
            }
        }
        if !self.poll_events(conn) {
            return;
        }
        self.pump(conn, gateway, now);
        self.expire(conn, gateway, now);
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use zr_core::{Lsn, Position};
    use zr_gateway::testing::{MemConn, Recorder};

    use super::*;

    const NOW: Nanos = 1_000_000_000_000;

    /// A carrier whose preface has arrived, on the server end of a
    /// connection in memory, with the client end and a gateway.
    fn open() -> (WireCarrier, MemConn, MemConn, Recorder) {
        let (mut client, mut server) = MemConn::pair_single();
        let mut carrier = WireCarrier::new(WireConfig::default());
        let mut gateway = Recorder::new();
        client.write_all(STREAM, &PREFACE);
        carrier.drive(&mut server, &mut gateway, NOW);
        assert!(carrier.is_open());
        (carrier, client, server, gateway)
    }

    fn answer(request: RequestId, len: usize) -> Outbound {
        Outbound {
            request,
            reply: Reply::Answer {
                position: Position {
                    partition: 3,
                    lsn: Lsn(1),
                },
                body: Bytes::from(vec![b'a'; len]),
            },
            promised: None,
        }
    }

    #[test]
    fn output_the_client_has_taken_leaves_nothing_behind_whatever_its_size() {
        // On both sides of 64 KiB, and well under it.
        for size in [2_000, 60_000, 65_000, 65_536, 300_000] {
            let (mut carrier, mut client, mut server, mut gateway) = open();
            carrier.deliver(&mut server, &mut gateway, answer(1, size), NOW);
            let mut read = 0;
            for _ in 0..64 {
                read += client.read_available(STREAM).expect("read failed").0.len();
                carrier.drive(&mut server, &mut gateway, NOW);
                if carrier.pending_output() == 0 {
                    break;
                }
            }
            read += client.read_available(STREAM).expect("read failed").0.len();
            assert!(read > size, "{read} of {size}");
            assert_eq!(carrier.pending_output(), 0);
            assert_eq!(carrier.out.capacity(), 0, "after {size} bytes");
        }
    }

    #[test]
    fn small_replies_keep_the_output_buffer_from_one_to_the_next() {
        let (mut carrier, mut client, mut server, mut gateway) = open();
        carrier.deliver(&mut server, &mut gateway, answer(1, 300), NOW);
        assert_eq!(carrier.pending_output(), 0);
        let kept = carrier.out.capacity();
        assert!((300..=1024).contains(&kept), "{kept}");
        for request in 2..100 {
            carrier.deliver(&mut server, &mut gateway, answer(request, 300), NOW);
            assert_eq!(carrier.pending_output(), 0);
            assert_eq!(carrier.out.capacity(), kept);
            client.read_available(STREAM).expect("read failed");
            carrier.drive(&mut server, &mut gateway, NOW);
            assert_eq!(carrier.out.capacity(), kept);
        }
    }

    #[test]
    fn request_finished_tracks_first_byte_and_waits_for_output_flush() {
        let (mut carrier, mut client, mut server, mut gateway) = open();
        let mut msg_frame = Vec::new();
        frame::put_message(
            &mut msg_frame,
            &Message::query(7, "balance", "acct", Bytes::new()),
            4096,
        )
        .unwrap();
        let split = 3;

        // First bytes arrive at NOW + 10; remainder arrives at NOW + 50.
        client.write_all(STREAM, &msg_frame[..split]);
        carrier.drive(&mut server, &mut gateway, NOW + 10);
        assert!(gateway.messages.is_empty());
        assert!(gateway.finished.is_empty());

        client.write_all(STREAM, &msg_frame[split..]);
        carrier.drive(&mut server, &mut gateway, NOW + 50);
        assert_eq!(gateway.messages.len(), 1);
        assert!(gateway.finished.is_empty());

        // Deliver a reply larger than MemConn's buffer so write backpressure defers completion.
        carrier.deliver(&mut server, &mut gateway, answer(7, 128 * 1024), NOW + 80);
        assert!(carrier.pending_output() > 0);
        assert!(gateway.finished.is_empty());

        // An unsolicited Push does not emit a finished request stamp.
        let push = Outbound {
            request: 99,
            reply: Reply::Push {
                topic: Bytes::from_static(b"acct"),
                place: zr_core::Place::whole(Position {
                    partition: 0,
                    lsn: Lsn(1),
                }),
                body: Bytes::from_static(b"hi"),
            },
            promised: None,
        };
        carrier.deliver(&mut server, &mut gateway, push, NOW + 90);

        for step in 0..64 {
            let _ = client.read_available(STREAM).expect("read failed");
            carrier.drive(&mut server, &mut gateway, NOW + 100 + step);
            if carrier.pending_output() == 0 {
                break;
            }
        }
        assert_eq!(carrier.pending_output(), 0);
        assert_eq!(gateway.finished, [NOW + 10]);
    }
}
