//! Registered buffers, their postings, and the one value that owns every
//! verbs object of the node.
//!
//! # Buffers and postings
//!
//! Each slot, one traffic lane of one peer, has receive buffers and send
//! buffers of [`FRAGMENT`] bytes, in two regions: the receive buffers' with
//! local write, the send buffers' with no access at all. Every request names
//! one posting of one buffer in its `wr_id` ([`WorkId`]): the generation of
//! the queue pair it was posted to, the slot, and the buffer. Each buffer is
//! in one [`State`]: `Free`, `Posted` to one pair of one generation, or
//! `Lent` while a [`Filled`] loan reads it. Only `Free` buffers are posted.
//!
//! Completions are taken only through [`Owner::poll`], which polls the
//! provider itself, so each one the buffers settle was returned by
//! `poll_cq`, once. A completion is believed only when it names a buffer's
//! current posting:
//! a pair of that generation still exists in the slot, the completion's
//! queue pair number is that pair's, and the buffer is `Posted` to it.
//! Anything else is stale: counted in [`Stats::stale_completions`] and
//! dropped, never lent, and it ends nothing.
//!
//! - A successful receive on a pair that still takes posts lends its buffer
//!   ([`Outcome::Filled`]). The loan ends with [`Filled::repost`], which
//!   posts the buffer again only to the posting's own pair while that pair
//!   still takes posts, and otherwise frees it; or by dropping the loan,
//!   which frees it.
//! - Any other completion of a receive buffer's posting frees the buffer:
//!   a flush, an error, or a receive polled after the pair was closed.
//! - A send queue completes in order, so a SEND's completion frees every
//!   SEND before it on the same pair and generation, and only those.
//!
//! A post that fails keeps posted every request the binding counts posted:
//! those before the one the provider named as failed, or all of them when it
//! named none of the chain. A buffer the device may hold is never taken for
//! free: it waits for its completion, or its pair's destroy, as a posted one
//! does. A SEND counted posted by a failed post also closes its pair, as
//! [`Owner::close`] does: the device may hold that SEND or not, and a send
//! queue's completions are matched by their order, so nothing may be posted
//! behind it. Its poster hands the pair over, as after any close.
//!
//! # The drain
//!
//! A pair is drained before it is destroyed:
//!
//! 1. [`Owner::close`]: nothing more is posted to the pair but its two
//!    markers. The receive marker is posted behind every receive, the last
//!    post on its queue, and the pair is moved to the error state, so that
//!    every request on it completes as a flush, in order. The marker goes
//!    before the move, not after it: rxe's provider posts a receive without
//!    a call into the kernel, which flushes a receive queue when the move
//!    asks it to, so a receive posted after the move may never complete
//!    there. A SEND that reaches the marker before the move ends it in
//!    error, which is its completion all the same.
//! 2. [`Owner::hand_over`]: the pair's poster hands it over by posting the
//!    SEND marker through the owner, the last post on the send queue. If
//!    the move to the error state failed, no marker is posted, since it would
//!    leave as a real SEND, and the call is the hand-over all the same. If
//!    the marker's post fails, the pair is marked as its poster's done.
//! 3. [`Owner::drain`] destroys the pair once all three hold: it has been
//!    handed over; both markers' completions are in, or [`BOUND`] has passed
//!    since the hand-over, or a failure took that wait away (the move to the
//!    error state, or a marker's post); and none of its buffers is lent.
//!    The markers prove; they free nothing: a buffer still posted to the
//!    pair at its destroy is counted past the bound, receive and send apart
//!    ([`Stats::past_bound_recv`], [`Stats::past_bound_send`]), and is
//!    `Free` once the destroy has returned. A send buffer there may be one of
//!    the SENDs that asked for no completion and completed before the error,
//!    and is no fault; a receive buffer there means a flush was lost.
//!
//! Dropping the owner runs the same steps for every pair, the owner handing
//! each over itself, as no poster is left by then, and waits for them at
//! most [`BOUND`].
//!
//! # The geometry
//!
//! A pair's receive queue is made for `R` + 1 requests and its send queue
//! for `B` + 9 ([`Shape::depths`]): `B` data SENDs, 8 others (credit-only
//! fragments, probes and answers, posted with [`Owner::post_small`]), and one
//! place that only the drain's marker uses. The completion queue holds two
//! generations of every pair of every peer ([`cq_entries`]); each slot
//! reserves its room there when it is made ([`Owner::add_slot`]), and a new
//! pair is made only within it ([`Owner::create_pair`]). A pair destroyed at
//! its bound may leave completions queued; they keep their room until they
//! are polled or a poll empties the queue (it takes fewer than it asks for),
//! so that the queue never overflows, which would put it, and every pair on
//! it, in error. A provider that drops a destroyed pair's completions from
//! the queue leaves them to the next such poll.
//!
//! # The self-test
//!
//! [`self_test`] connects two pairs of one device to each other and passes
//! one SEND each way of each size class, inline with an immediate value,
//! 4 KiB and 32 KiB, reading the bytes back through the loan as the data
//! path does. It runs once for each process, before any session.
//!
//! # Locked memory
//!
//! Registered pages count against `RLIMIT_MEMLOCK` unless the process holds
//! `CAP_IPC_LOCK`. [`check_memlock`] says whether the limit
//! ([`memlock_limit_kib`]) covers a number of peers, with both numbers in
//! the reason when it does not.

use core::fmt;
use core::slice;
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use super::verbs::{
    Access, Change, Completion, Depths, Failed, Kept, PostFailed, RecvRequest, Refused, Registered,
    Route, SendRequest, Verbs,
};

/// The bytes of one buffer: one fragment.
pub const FRAGMENT: u32 = 32 * 1024;

/// The buffer field of the drain's receive marker, which carries no buffer.
pub const RECV_MARKER: u16 = 0xFFFF;

/// The buffer field of a SEND whose bytes go inline and that holds no
/// buffer ([`Owner::post_small`]).
pub const NO_BUFFER: u16 = 0xFFFE;

/// The buffer field of the drain's SEND marker, which carries no buffer.
/// The two markers are told apart by their numbers, since an error
/// completion's opcode is not valid.
pub const SEND_MARKER: u16 = 0xFFFD;

/// SENDs other than data that a pair's send queue has room for.
pub const OTHER_SENDS: u32 = 8;

/// A SEND asks for a completion at least this often, and every SEND does
/// once fewer than this many send buffers are free.
pub const SIGNAL_EVERY: u32 = 8;

/// Locked memory allowed for the provider's own queues for each peer, in
/// KiB.
pub const PROVIDER_KIB: u64 = 64;

/// How long a pair waits for its markers after its poster's hand-over
/// before it is destroyed without them.
pub const BOUND: Duration = Duration::from_secs(1);

/// The pause between polls while the owner's drop waits for its pairs.
const POLL_PAUSE: Duration = Duration::from_millis(1);

/// The transport timer of every pair, as the library numbers it:
/// 4.096 µs × 2^10, about 4 ms.
pub const TIMEOUT: u8 = 10;

/// Retries after the transport timer runs out, before a request completes
/// in error.
pub const RETRY_COUNT: u8 = 4;

/// Retries while the peer has no receive posted: 7, without end. Credits
/// keep a SEND from going out without a receive at the peer, so this is
/// reached only by a peer that has stopped, which the drain's bound covers.
pub const RNR_RETRY: u8 = 7;

/// The wait the peer is asked to make before it retries a SEND that found
/// no receive, as the library numbers it: 1, 0.01 ms.
pub const MIN_RNR_TIMER: u8 = 1;

/// The buffers of one slot, and so the depths of its pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// Receive buffers, `R`.
    pub recv: u16,
    /// Send buffers, `B`.
    pub send: u16,
    /// Bytes a SEND may carry inline.
    pub inline: u32,
}

impl Shape {
    /// The three traffic lanes of a peer: protocol, control and bulk.
    pub const LANES: [Self; 3] = [
        Self {
            recv: 36,
            send: 32,
            inline: 64,
        },
        Self {
            recv: 12,
            send: 8,
            inline: 64,
        },
        Self {
            recv: 36,
            send: 32,
            inline: 64,
        },
    ];

    /// The depths a pair of this slot is made with: `R` + 1 receives and
    /// `B` + 9 SENDs, one place on each for the drain's marker.
    pub fn depths(self) -> Depths {
        Depths {
            send: u32::from(self.send) + OTHER_SENDS + 1,
            recv: u32::from(self.recv) + 1,
            inline: self.inline,
        }
    }

    /// Requests one pair of this slot can hold at once.
    pub fn requests(self) -> u32 {
        let depths = self.depths();
        depths.send + depths.recv
    }

    /// The bytes of the slot's buffers.
    pub fn buffer_bytes(self) -> u64 {
        (u64::from(self.recv) + u64::from(self.send)) * u64::from(FRAGMENT)
    }

    /// How many buffers, receive and send.
    fn buffers(self) -> usize {
        usize::from(self.recv) + usize::from(self.send)
    }
}

/// Entries of the node's completion queue for `max_peers`: two generations
/// of every pair of each peer's three lanes, 372 a peer.
pub fn cq_entries(max_peers: u16) -> u32 {
    let per_peer: u32 = Shape::LANES.iter().map(|shape| shape.requests()).sum();
    2 * per_peer * u32::from(max_peers)
}

/// Locked memory the buffers of `peers` need, with the provider's
/// allowance, in KiB.
pub fn memlock_needed_kib(peers: u32) -> u64 {
    let buffers: u64 = Shape::LANES.iter().map(|shape| shape.buffer_bytes()).sum();
    u64::from(peers) * (buffers / 1024 + PROVIDER_KIB)
}

/// Whether a limit on locked memory (`None`: no limit) covers the buffers
/// of `peers`; when it does not, the reason names both numbers.
pub fn check_memlock(peers: u32, limit_kib: Option<u64>) -> Result<(), String> {
    let needed = memlock_needed_kib(peers);
    match limit_kib {
        Some(limit) if limit < needed => Err(format!(
            "memlock limit {} KiB; RDMA needs {} KiB for {peers} {}",
            thousands(limit),
            thousands(needed),
            if peers == 1 { "peer" } else { "peers" }
        )),
        _ => Ok(()),
    }
}

/// The process's limit on locked memory in KiB, or `None` when nothing
/// limits it: the limit is unlimited, or the process holds `CAP_IPC_LOCK`.
pub fn memlock_limit_kib() -> io::Result<Option<u64>> {
    let limits = fs::read_to_string("/proc/self/limits")?;
    let status = fs::read_to_string("/proc/self/status")?;
    parse_memlock(&limits, &status).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no locked memory limit in /proc/self/limits",
        )
    })
}

/// The soft limit on locked memory from `/proc/self/limits`, unless
/// `/proc/self/status` shows `CAP_IPC_LOCK` (bit 14) effective.
fn parse_memlock(limits: &str, status: &str) -> Option<Option<u64>> {
    const CAP_IPC_LOCK: u32 = 14;
    let effective = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|bits| u64::from_str_radix(bits.trim(), 16).ok())
        .unwrap_or(0);
    if effective & (1 << CAP_IPC_LOCK) != 0 {
        return Some(None);
    }
    let soft = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max locked memory"))?
        .split_whitespace()
        .next()?;
    if soft == "unlimited" {
        return Some(None);
    }
    soft.parse::<u64>().ok().map(|bytes| Some(bytes / 1024))
}

/// `n` with a comma between each group of three digits.
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// What a request's `wr_id` names: one posting of one buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkId {
    /// The generation of the pair it was posted to.
    pub generation: u32,
    /// The slot of that pair.
    pub slot: u16,
    /// The buffer: a receive buffer's index, then the send buffers', or
    /// [`RECV_MARKER`], [`SEND_MARKER`] or [`NO_BUFFER`].
    pub buffer: u16,
}

impl WorkId {
    /// The `wr_id`: generation (32 bits), slot (16), buffer (16).
    pub fn pack(self) -> u64 {
        (u64::from(self.generation) << 32) | (u64::from(self.slot) << 16) | u64::from(self.buffer)
    }

    /// The parts of a `wr_id`.
    pub fn unpack(wr_id: u64) -> Self {
        Self {
            generation: (wr_id >> 32) as u32,
            slot: (wr_id >> 16) as u16,
            buffer: wr_id as u16,
        }
    }
}

/// One pair of one slot: its generation and its queue pair number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Posting {
    /// The slot.
    pub slot: u16,
    /// The generation of the pair in the slot, from 1.
    pub generation: u32,
    /// The pair's number.
    pub qp_num: u32,
}

/// What a buffer is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Neither posted nor lent: the only state from which it is posted.
    Free,
    /// Posted to this pair: the device may write (receive) or read (send)
    /// it until a completion of this posting is polled or the pair is
    /// destroyed.
    Posted(Posting),
    /// A receive buffer whose bytes are lent ([`Filled`]).
    Lent(Posting),
    /// Posted to, or lent from, a pair that was not destroyed: out of use
    /// for the life of the process.
    HeldOut,
}

/// Counts of what the buffers refused and what failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Completions that named no current posting, dropped.
    pub stale_completions: u64,
    /// Posts that failed. The requests the binding counts posted stay
    /// posted; a SEND among them closes its pair.
    pub post_failed: u64,
    /// Moves of a pair to the error state that failed: the pair was
    /// destroyed without its markers.
    pub drain_failed: u64,
    /// Posts of a marker that failed.
    pub marker_post_failed: u64,
    /// Receive buffers still posted to a pair at its destroy: each means a
    /// flush that never came.
    pub past_bound_recv: u64,
    /// Send buffers still posted to a pair at its destroy: SENDs that asked
    /// for no completion and that none covered; up to 7 a slot is no fault.
    pub past_bound_send: u64,
    /// Destroys of a queue pair that failed.
    pub destroy_failed: u64,
    /// Deregistrations that failed.
    pub dereg_failed: u64,
    /// Objects and buffers kept out of use for the life of the process.
    pub held_out: u64,
}

/// A SEND posted and not yet covered by a completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sent {
    buffer: u16,
    signaled: bool,
}

/// One queue pair of a slot.
struct Pair<V: Verbs> {
    qp: V::Qp,
    posting: Posting,
    /// Whether requests other than the drain's markers may be posted.
    open: bool,
    /// SENDs posted and not yet covered by a completion, in order.
    sends: VecDeque<Sent>,
    /// SENDs posted since the last that asked for a completion.
    since_signal: u32,
    /// Its drain, from its close on.
    drain: Drain,
}

/// Where a closed pair's drain has got to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Drain {
    /// The move to the error state failed: no SEND marker is posted, and the
    /// pair waits for nothing but its hand-over.
    error_failed: bool,
    /// The receive marker's post failed: the same.
    marker_failed: bool,
    /// The SEND marker's post failed: its poster is done all the same.
    poster_done: bool,
    /// Where each marker has got to.
    recv_marker: Mark,
    send_marker: Mark,
    /// The hand-over, when it came.
    handed_over: Option<Instant>,
}

/// Where a marker has got to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mark {
    #[default]
    Unposted,
    Posted,
    /// Its completion is in.
    In,
}

impl Drain {
    /// Whether the pair waits for its markers no longer than the hand-over.
    fn at_once(&self) -> bool {
        self.error_failed || self.marker_failed || self.poster_done
    }

    /// Whether both markers' completions are in.
    fn proven(&self) -> bool {
        self.recv_marker == Mark::In && self.send_marker == Mark::In
    }
}

/// A pair destroyed before its drain was proven, whose completions may
/// still be in the queue: they hold room there until they are polled or a
/// poll empties the queue.
#[derive(Clone, Copy, Debug)]
struct Gone {
    generation: u32,
    qp_num: u32,
    /// Its completions that may still be queued: its receives and SENDs
    /// outstanding at the destroy, and its markers posted and not yet in.
    left: u32,
    /// How many polls had emptied the queue at the destroy.
    epoch: u64,
}

/// One traffic lane of one peer: its pairs and its buffers. The pairs are
/// declared first, so that they are dropped before the regions they post
/// to, whatever ends the slot, an unwinding panic included.
struct Slot<V: Verbs> {
    /// The pairs that hold requests, the newest last.
    pairs: Vec<Pair<V>>,
    /// Pairs destroyed whose completions may still be queued.
    gone: Vec<Gone>,
    shape: Shape,
    recv: Option<V::Region>,
    send: Option<V::Region>,
    /// The receive buffers' states, then the send buffers'.
    states: Vec<State>,
    /// The send buffers that are `Free`: a SEND takes the last.
    free: Vec<u16>,
    /// The last generation made.
    made: u32,
    /// A destroy failed: the slot makes no more pairs
    /// ([`Refused::DeadSlot`]).
    dead: bool,
}

impl<V: Verbs> Slot<V> {
    /// The newest pair, while it takes posts.
    fn open_pair(&self) -> Option<&Pair<V>> {
        self.pairs.last().filter(|pair| pair.open)
    }

    /// Marks a send buffer `Free`, and gives it back to the free list.
    fn free_send(&mut self, buffer: u16) {
        self.states[usize::from(buffer)] = State::Free;
        self.free.push(buffer);
    }

    /// Frees every buffer still posted to `posting`, as after its pair's
    /// destroy has returned; how many receive and send buffers.
    fn free_posted(&mut self, posting: Posting) -> (u64, u64) {
        let recv = self.shape.recv;
        let mut freed = (0, 0);
        for buffer in 0..recv + self.shape.send {
            if self.states[usize::from(buffer)] != State::Posted(posting) {
                continue;
            }
            if buffer < recv {
                self.states[usize::from(buffer)] = State::Free;
                freed.0 += 1;
            } else {
                self.free_send(buffer);
                freed.1 += 1;
            }
        }
        freed
    }

    /// How many of the completions of the pair at `at` may still come: its
    /// receives and SENDs outstanding, and its markers posted and not in.
    /// None once its drain is proven, as each queue completes in order and
    /// both markers, last on their queues, are in.
    fn outstanding(&self, at: usize) -> u32 {
        let pair = &self.pairs[at];
        if pair.drain.proven() {
            return 0;
        }
        let posting = pair.posting;
        let receives = self.states[..usize::from(self.shape.recv)]
            .iter()
            .filter(|state| **state == State::Posted(posting))
            .count();
        let markers = u32::from(pair.drain.recv_marker == Mark::Posted)
            + u32::from(pair.drain.send_marker == Mark::Posted);
        // Both counts are below the queues' depths, which are `u32`.
        receives as u32 + pair.sends.len() as u32 + markers
    }
}

/// What a completion came to.
pub enum Outcome<'o, V: Verbs> {
    /// A receive buffer's bytes, lent.
    Filled(Filled<'o, V>),
    /// It freed this many buffers.
    Freed(usize),
    /// A marker of a closed pair came in.
    Marker,
    /// It named no current posting, and was dropped.
    Stale,
}

impl<V: Verbs> fmt::Debug for Outcome<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Filled(filled) => write!(f, "Filled({} bytes)", filled.len),
            Self::Freed(count) => write!(f, "Freed({count})"),
            Self::Marker => f.write_str("Marker"),
            Self::Stale => f.write_str("Stale"),
        }
    }
}

/// What `settle` decided, before anything is borrowed for a loan.
enum Settled {
    Lend {
        slot: u16,
        buffer: u16,
        posting: Posting,
    },
    Freed(usize),
    Marker,
    Stale,
}

/// What a call of [`Owner::drain`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Drained {
    /// Pairs destroyed, or whose destroy was tried and failed.
    pub destroyed: u32,
    /// Closed pairs still waiting.
    pub waiting: u32,
    /// The earliest time a waiting pair's bound passes, if one waits on it.
    pub next: Option<Instant>,
}

/// Objects kept for the life of the process because something they hold
/// could not be destroyed. Held here rather than forgotten, so that what
/// they hold stays reachable.
static KEPT: Mutex<Vec<Box<dyn core::any::Any + Send>>> = Mutex::new(Vec::new());

fn keep_forever<T: Send + 'static>(value: T) {
    KEPT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(Box::new(value));
}

/// The one value that owns every verbs object of the node: the context,
/// the protection domain, the completion channel and queue, and each slot's
/// buffers and queue pairs. Dropping it tears them down in order: queue
/// pairs, completion queue, channel, regions (each mapping unmapped only
/// after its region is deregistered), protection domain, context.
pub struct Owner<V: Verbs> {
    verbs: V,
    slots: Vec<Slot<V>>,
    cq: Option<V::Cq>,
    channel: Option<V::Channel>,
    pd: Option<V::Pd>,
    context: Option<V::Context>,
    stats: Stats,
    /// The completion queue's entries, and those of them reserved for the
    /// slots: room for two generations of each.
    entries: u32,
    reserved: u32,
    /// How many polls of the provider emptied the queue, taking fewer
    /// completions than they asked for: after such a poll, nothing of a pair
    /// destroyed before it is left in the queue.
    empties: u64,
    /// Completions polled and not yet settled: `batch[taken..polled]`.
    batch: [Completion; BATCH],
    taken: usize,
    polled: usize,
}

/// Completions polled from the provider at once.
const BATCH: usize = 16;

/// Receives posted in one call by [`Owner::post_receives`]: as many as the
/// binding chains in one call to the provider.
const RECEIVES: usize = 8;

impl<V: Verbs> Owner<V> {
    /// Opens `device` and makes the node's protection domain, completion
    /// channel and completion queue, sized for `max_peers`.
    pub fn open(verbs: V, device: &str, max_peers: u16) -> Result<Self, Refused> {
        let context = verbs.open(device)?;
        let pd = verbs.alloc_pd(&context)?;
        let channel = verbs.create_channel(&context)?;
        let entries = cq_entries(max_peers);
        let cq = verbs.create_cq(&context, &channel, entries)?;
        Ok(Self {
            verbs,
            slots: Vec::new(),
            cq: Some(cq),
            channel: Some(channel),
            pd: Some(pd),
            context: Some(context),
            stats: Stats::default(),
            entries,
            reserved: 0,
            empties: 0,
            batch: [Completion::EMPTY; BATCH],
            taken: 0,
            polled: 0,
        })
    }

    /// The binding.
    pub fn verbs(&self) -> &V {
        &self.verbs
    }

    /// The context.
    pub fn context(&self) -> &V::Context {
        self.context
            .as_ref()
            .expect("the context lives as long as its owner")
    }

    /// The completion queue.
    pub fn cq(&self) -> &V::Cq {
        self.cq
            .as_ref()
            .expect("the completion queue lives as long as its owner")
    }

    /// The completion channel.
    pub fn channel(&self) -> &V::Channel {
        self.channel
            .as_ref()
            .expect("the channel lives as long as its owner")
    }

    /// What has been counted.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Makes a slot: its buffers in two regions, all `Free`, and room in
    /// the completion queue for two generations of its pairs. Returns its
    /// number. Refused with [`Refused::BadShape`] for a shape without
    /// receive or send buffers or with as many as the reserved numbers, with
    /// [`Refused::NoSlot`] past the last slot number, and with
    /// [`Refused::NoRoom`] when the queue, sized for `max_peers` peers of
    /// [`Shape::LANES`], has no room left for it.
    pub fn add_slot(&mut self, shape: Shape) -> Result<u16, Refused> {
        if shape.recv == 0 || shape.send == 0 || shape.buffers() >= usize::from(SEND_MARKER) {
            return Err(Refused::BadShape {
                recv: shape.recv,
                send: shape.send,
                most: u32::from(SEND_MARKER) - 1,
            });
        }
        let slot = u16::try_from(self.slots.len())
            .ok()
            .filter(|slot| *slot < u16::MAX)
            .ok_or(Refused::NoSlot { most: u16::MAX })?;
        let needed = 2 * shape.requests();
        let left = self.entries - self.reserved;
        if needed > left {
            return Err(Refused::NoRoom { needed, left });
        }
        let fragment = FRAGMENT as usize;
        let pd = self
            .pd
            .as_ref()
            .expect("the protection domain lives as long as its owner");
        let register = |count: u16, access| {
            let memory = self.verbs.memory(usize::from(count) * fragment)?;
            self.verbs
                .register(pd, memory, access)
                .map_err(|(_memory, failed)| failed)
        };
        let recv = register(shape.recv, Access::LocalWrite)?;
        let send = register(shape.send, Access::Read)?;
        self.reserved += needed;
        self.slots.push(Slot {
            pairs: Vec::with_capacity(2),
            gone: Vec::with_capacity(2),
            shape,
            recv: Some(recv),
            send: Some(send),
            states: vec![State::Free; shape.buffers()],
            // Taken from the end: the first send buffer first.
            free: (shape.recv..shape.recv + shape.send).rev().collect(),
            made: 0,
            dead: false,
        });
        Ok(slot)
    }

    /// The state of a buffer of a slot: receive buffers first, then send
    /// buffers.
    pub fn state(&self, slot: u16, buffer: u16) -> State {
        self.slots[usize::from(slot)].states[usize::from(buffer)]
    }

    /// The whole of a receive buffer while it is `Free`: what the device
    /// last wrote there. `None` for a send buffer, or a receive buffer that
    /// is posted, lent or held out. It lets a check of a device see that a
    /// pair's destroy ends the device's writes to its buffers.
    pub fn free_receive(&self, slot: u16, buffer: u16) -> Option<&[u8]> {
        let entry = &self.slots[usize::from(slot)];
        if buffer >= entry.shape.recv || entry.states[usize::from(buffer)] != State::Free {
            return None;
        }
        let region = entry.recv.as_ref()?;
        let offset = usize::from(buffer) * FRAGMENT as usize;
        let at = region.memory().at(offset, FRAGMENT);
        // SAFETY: `at` has checked that the `FRAGMENT` bytes lie inside the
        // region's memory, which stays mapped while the region lives; the
        // region is the slot's, held by this owner, which this slice
        // borrows. Every byte is initialized: the memory was zeroed when it
        // was made. The buffer is `Free`, so the device does not write it:
        // it was never posted, or its last posting ended with its own
        // completion, returned by the provider's `poll_cq`, whose read
        // barrier orders the device's writes before the completion is read,
        // or with its pair's destroy, after which the device writes none of
        // that pair's receive buffers. Posting it again takes the owner
        // mutably, which waits for this borrow to end.
        Some(unsafe { slice::from_raw_parts(at.as_ptr(), FRAGMENT as usize) })
    }

    /// Makes the slot's next pair, of the next generation, which takes
    /// posts. The slot's previous pair must have been closed. Refused with
    /// [`Refused::DeadSlot`] once a destroy of one of its pairs has failed,
    /// with [`Refused::SlotBusy`] while it holds an open pair or two closed
    /// ones, with [`Refused::NoGeneration`] once it has made the pair of its
    /// last generation, and with [`Refused::NoRoom`] while the completions
    /// that a pair destroyed at its bound may still have queued leave too
    /// little of the slot's room in the completion queue: until a poll
    /// empties the queue, or they are polled.
    pub fn create_pair(&mut self, slot: u16) -> Result<Posting, Refused> {
        let pd = self
            .pd
            .as_ref()
            .expect("the protection domain lives as long as its owner");
        let cq = self
            .cq
            .as_ref()
            .expect("the completion queue lives as long as its owner");
        let entry = &mut self.slots[usize::from(slot)];
        if entry.dead {
            return Err(Refused::DeadSlot { slot });
        }
        // The completion queue has room for two generations of each slot:
        // the one that takes posts and one being drained.
        let open = entry.open_pair().map(|pair| pair.posting.generation);
        if open.is_some() || entry.pairs.len() >= 2 {
            let closed = entry.pairs.iter().filter(|pair| !pair.open).count() as u32;
            return Err(Refused::SlotBusy { slot, open, closed });
        }
        let generation = entry.made.checked_add(1).ok_or(Refused::NoGeneration {
            slot,
            last: entry.made,
        })?;
        // The slot's room is two generations' requests; each pair it holds
        // takes one, and a pair destroyed at its bound what it may still
        // have queued. A pair's completions never outnumber its requests.
        let empties = self.empties;
        entry
            .gone
            .retain(|gone| gone.left > 0 && gone.epoch >= empties);
        let requests = entry.shape.requests();
        let queued: u32 = entry.gone.iter().map(|gone| gone.left).sum();
        let held = requests * entry.pairs.len() as u32 + queued;
        let left = (2 * requests).saturating_sub(held);
        if requests > left {
            return Err(Refused::NoRoom {
                needed: requests,
                left,
            });
        }
        let qp = self.verbs.create_qp(pd, cq, entry.shape.depths())?;
        entry.made = generation;
        let posting = Posting {
            slot,
            generation,
            qp_num: self.verbs.qp_num(&qp),
        };
        // Room for every SEND the pair may hold, so that no post grows it.
        let sends = usize::from(entry.shape.send) + OTHER_SENDS as usize;
        entry.pairs.push(Pair {
            qp,
            posting,
            open: true,
            sends: VecDeque::with_capacity(sends),
            since_signal: 0,
            drain: Drain::default(),
        });
        Ok(posting)
    }

    /// The slot's newest pair, while it takes posts.
    pub fn open_qp(&self, slot: u16) -> Option<&V::Qp> {
        self.slots[usize::from(slot)]
            .open_pair()
            .map(|pair| &pair.qp)
    }

    /// Moves the slot's newest pair through INIT and ready to receive to
    /// ready to send, connected to `peer` on `port`, its own first packet
    /// number `psn`. Refused with `EPIPE` when the newest pair does not take
    /// posts.
    pub fn connect(&self, slot: u16, port: u8, psn: u32, peer: Peer) -> Result<(), Failed> {
        let qp = self
            .open_qp(slot)
            .ok_or(Failed::new("ibv_modify_qp", libc::EPIPE))?;
        self.verbs.modify(qp, &Change::Init { port })?;
        self.verbs.modify(
            qp,
            &Change::ReadyToReceive {
                port,
                remote_qp: peer.qp_num,
                remote_psn: peer.psn,
                mtu: peer.mtu,
                route: peer.route,
                min_rnr_timer: MIN_RNR_TIMER,
            },
        )?;
        self.verbs.modify(
            qp,
            &Change::ReadyToSend {
                psn,
                timeout: TIMEOUT,
                retry_count: RETRY_COUNT,
                rnr_retry: RNR_RETRY,
            },
        )
    }

    /// Posts every `Free` receive buffer of the slot to its newest pair,
    /// while that pair takes posts, eight to a call and with nothing
    /// allocated. Returns how many were posted. On a failure those the
    /// binding counts posted stay posted, the rest stay `Free`, and the
    /// failure counts every request posted by the earlier calls too.
    pub fn post_receives(&mut self, slot: u16) -> Result<usize, PostFailed> {
        let entry = &mut self.slots[usize::from(slot)];
        let Some(pair) = entry.pairs.last().filter(|pair| pair.open) else {
            return Ok(0);
        };
        let posting = pair.posting;
        let region = entry
            .recv
            .as_ref()
            .expect("a slot's regions live while it has pairs");
        // A chunk at a time, on the stack: the buffers found `Free`, then
        // their requests, posted in one call.
        let mut posted = 0;
        let mut next = 0;
        loop {
            let mut buffers = [0; RECEIVES];
            let mut count = 0;
            while count < RECEIVES && next < entry.shape.recv {
                if entry.states[usize::from(next)] == State::Free {
                    buffers[count] = next;
                    count += 1;
                }
                next += 1;
            }
            if count == 0 {
                return Ok(posted);
            }
            let mut requests = [RecvRequest::marker(0); RECEIVES];
            for (request, &buffer) in requests.iter_mut().zip(&buffers[..count]) {
                *request = receive_request(region, posting, buffer);
            }
            let result = self.verbs.post_recv(&pair.qp, &requests[..count]);
            let reached = match result {
                Ok(()) => count,
                Err(failed) => failed.posted,
            };
            for &buffer in &buffers[..reached] {
                entry.states[usize::from(buffer)] = State::Posted(posting);
            }
            posted += reached;
            if let Err(failed) = result {
                self.stats.post_failed += 1;
                return Err(PostFailed {
                    posted,
                    failed: failed.failed,
                });
            }
        }
    }

    /// A `Free` send buffer of the slot to write a SEND into, while its
    /// newest pair takes posts and has room for a data SEND.
    pub fn writer(&mut self, slot: u16) -> Option<Writing<'_, V>> {
        let entry = &self.slots[usize::from(slot)];
        let pair = entry.open_pair()?;
        let room = usize::from(entry.shape.send) + OTHER_SENDS as usize;
        if pair.sends.len() >= room {
            return None;
        }
        let buffer = *entry.free.last()?;
        super::step(1);
        Some(Writing {
            owner: self,
            slot,
            buffer,
        })
    }

    /// Posts a SEND of `bytes` inline, holding no buffer: a credit-only
    /// fragment, a probe or an answer. Refused with `EAGAIN` when the pair
    /// has no room for it and with `EMSGSIZE` when it is longer than the
    /// pair's inline bytes; nothing is posted when the newest pair does not
    /// take posts (`EPIPE`). A failure that the provider may have taken the
    /// SEND with (`posted` is 1) closes the pair ([`Owner::close`]), as for
    /// [`Writing::post`].
    pub fn post_small(
        &mut self,
        slot: u16,
        bytes: &[u8],
        immediate: Option<u32>,
    ) -> Result<(), PostFailed> {
        let refused = |errno| PostFailed {
            posted: 0,
            failed: Failed::new("ibv_post_send", errno),
        };
        let entry = &mut self.slots[usize::from(slot)];
        let free = entry.free.len();
        let shape = entry.shape;
        let Some(pair) = entry.pairs.last_mut().filter(|pair| pair.open) else {
            return Err(refused(libc::EPIPE));
        };
        if bytes.len() > shape.inline as usize {
            return Err(refused(libc::EMSGSIZE));
        }
        if pair.sends.len() >= usize::from(shape.send) + OTHER_SENDS as usize {
            return Err(refused(libc::EAGAIN));
        }
        let signaled = signal(pair, free);
        let id = WorkId {
            generation: pair.posting.generation,
            slot,
            buffer: NO_BUFFER,
        };
        let request = SendRequest::inline(id.pack(), bytes, immediate, signaled);
        let result = self.verbs.post_send(&pair.qp, &[request]);
        if reached(&result) {
            pair.sends.push_back(Sent {
                buffer: NO_BUFFER,
                signaled,
            });
        }
        if let Err(failed) = &result {
            self.stats.post_failed += 1;
            // As for a SEND from a buffer: nothing behind it.
            if failed.posted > 0 {
                self.close(slot);
            }
        }
        result
    }

    /// Takes the next completion from the node's queue, polling the
    /// provider when none is held, and settles it: lends a receive buffer's
    /// bytes, frees buffers, or drops it as stale. `None` when the queue is
    /// empty.
    pub fn poll(&mut self) -> Result<Option<(Completion, Outcome<'_, V>)>, Failed> {
        if self.taken == self.polled {
            let cq = self
                .cq
                .as_ref()
                .expect("the completion queue lives as long as its owner");
            self.polled = self.verbs.poll(cq, &mut self.batch)?;
            self.taken = 0;
            // A poll that takes fewer than it asks for leaves the queue
            // empty: what it took is out of the queue, and settled from the
            // batch.
            if self.polled < BATCH {
                self.empties += 1;
            }
        }
        if self.taken == self.polled {
            return Ok(None);
        }
        let completion = self.batch[self.taken];
        self.taken += 1;
        Ok(Some((completion, self.complete(&completion))))
    }

    /// Settles one completion: only for completions `poll_cq` returned, so
    /// only [`Owner::poll`] and the tests' fakes call it.
    pub(crate) fn complete(&mut self, completion: &Completion) -> Outcome<'_, V> {
        match self.settle(completion) {
            Settled::Lend {
                slot,
                buffer,
                posting,
            } => Outcome::Filled(Filled {
                owner: self,
                slot,
                buffer,
                posting,
                len: completion.byte_len(),
                immediate: completion.immediate(),
                ended: false,
            }),
            Settled::Freed(count) => Outcome::Freed(count),
            Settled::Marker => Outcome::Marker,
            Settled::Stale => {
                self.stats.stale_completions += 1;
                Outcome::Stale
            }
        }
    }

    fn settle(&mut self, completion: &Completion) -> Settled {
        let id = WorkId::unpack(completion.wr_id());
        let Some(entry) = self.slots.get_mut(usize::from(id.slot)) else {
            return Settled::Stale;
        };
        let Slot {
            shape,
            states,
            free,
            pairs,
            gone,
            ..
        } = entry;
        let Some(pair) = pairs
            .iter_mut()
            .find(|pair| pair.posting.generation == id.generation)
        else {
            // One fewer of a destroyed pair's completions may be queued.
            if let Some(gone) = gone
                .iter_mut()
                .find(|gone| gone.generation == id.generation && gone.qp_num == completion.qp_num())
            {
                gone.left = gone.left.saturating_sub(1);
            }
            return Settled::Stale;
        };
        if pair.posting.qp_num != completion.qp_num() {
            return Settled::Stale;
        }
        let posting = pair.posting;
        if id.buffer == RECV_MARKER || id.buffer == SEND_MARKER {
            // A marker's completion: the last post on its queue is done.
            let mark = if id.buffer == RECV_MARKER {
                &mut pair.drain.recv_marker
            } else {
                &mut pair.drain.send_marker
            };
            if *mark != Mark::Posted {
                return Settled::Stale;
            }
            *mark = Mark::In;
            return Settled::Marker;
        }
        if id.buffer < shape.recv {
            let state = &mut states[usize::from(id.buffer)];
            if *state != State::Posted(posting) {
                return Settled::Stale;
            }
            if completion.is_success() && completion.byte_len() > FRAGMENT {
                // The device is done with the buffer, but its bytes are not
                // believed.
                *state = State::Free;
                return Settled::Stale;
            }
            if completion.is_success() && pair.open {
                *state = State::Lent(posting);
                return Settled::Lend {
                    slot: id.slot,
                    buffer: id.buffer,
                    posting,
                };
            }
            *state = State::Free;
            return Settled::Freed(1);
        }
        let is_send = id.buffer == NO_BUFFER || id.buffer - shape.recv < shape.send;
        if !is_send {
            return Settled::Stale;
        }
        // A send queue completes in order: a successful completion is the
        // first SEND still outstanding that asked for one, and one in error
        // is the first outstanding SEND of its buffer. Every SEND before it
        // has completed.
        let at = if completion.is_success() {
            pair.sends.iter().position(|sent| sent.signaled)
        } else {
            pair.sends.iter().position(|sent| sent.buffer == id.buffer)
        };
        let Some(at) = at.filter(|&at| pair.sends[at].buffer == id.buffer) else {
            return Settled::Stale;
        };
        let mut freed = 0;
        for sent in pair.sends.drain(..=at) {
            if sent.buffer == NO_BUFFER {
                continue;
            }
            let state = &mut states[usize::from(sent.buffer)];
            if *state == State::Posted(posting) {
                *state = State::Free;
                free.push(sent.buffer);
                freed += 1;
            }
        }
        Settled::Freed(freed)
    }

    /// Ends a loan: posts the buffer again to its own pair while that pair
    /// is the slot's newest and takes posts, and otherwise frees it. Returns
    /// whether it was posted.
    fn end_loan(
        &mut self,
        slot: u16,
        buffer: u16,
        posting: Posting,
        post: bool,
    ) -> Result<bool, PostFailed> {
        let entry = &mut self.slots[usize::from(slot)];
        let index = usize::from(buffer);
        debug_assert_eq!(entry.states[index], State::Lent(posting));
        entry.states[index] = State::Free;
        let Some(pair) = entry
            .open_pair()
            .filter(|pair| post && pair.posting == posting)
        else {
            return Ok(false);
        };
        let region = entry
            .recv
            .as_ref()
            .expect("a slot's regions live while it has pairs");
        let request = receive_request(region, posting, buffer);
        let result = self.verbs.post_recv(&pair.qp, &[request]);
        if reached(&result) {
            entry.states[index] = State::Posted(posting);
        }
        match result {
            Ok(()) => Ok(true),
            Err(failed) => {
                self.stats.post_failed += 1;
                Err(failed)
            }
        }
    }

    /// Closes the slot's newest pair, while it takes posts: from now on
    /// nothing is posted to it but its markers, and its receive completions
    /// free their buffers. Posts the receive marker behind every receive,
    /// then moves the pair to the error state (see the module's "The
    /// drain"). A failure of either is counted ([`Stats::marker_post_failed`],
    /// [`Stats::drain_failed`]), and the pair then waits for its hand-over
    /// only. Returns the posting closed.
    pub fn close(&mut self, slot: u16) -> Option<Posting> {
        let pair = self.slots[usize::from(slot)]
            .pairs
            .last_mut()
            .filter(|pair| pair.open)?;
        pair.open = false;
        let posting = pair.posting;
        let id = WorkId {
            generation: posting.generation,
            slot,
            buffer: RECV_MARKER,
        };
        let result = self
            .verbs
            .post_recv(&pair.qp, &[RecvRequest::marker(id.pack())]);
        if reached(&result) {
            pair.drain.recv_marker = Mark::Posted;
        } else {
            pair.drain.marker_failed = true;
        }
        if result.is_err() {
            self.stats.marker_post_failed += 1;
        }
        if self.verbs.modify(&pair.qp, &Change::Error).is_err() {
            pair.drain.error_failed = true;
            self.stats.drain_failed += 1;
        }
        Some(posting)
    }

    /// The hand-over of the slot's pair of `generation` by its poster, its
    /// last act on the pair: posts the SEND marker, the last post on the
    /// send queue. If the pair's move to the error state failed, nothing is
    /// posted and the call is the hand-over all the same. If the marker's
    /// post fails, the pair is marked as its poster's done, and the failure
    /// is returned and counted ([`Stats::marker_post_failed`]). The bound
    /// counts from `now`. A pair still open is closed first; a second
    /// hand-over, or one of a pair no longer held, does nothing.
    pub fn hand_over(
        &mut self,
        slot: u16,
        generation: u32,
        now: Instant,
    ) -> Result<(), PostFailed> {
        let Some(at) = self.slots[usize::from(slot)]
            .pairs
            .iter()
            .position(|pair| pair.posting.generation == generation)
        else {
            return Ok(());
        };
        if self.slots[usize::from(slot)].pairs[at].open {
            self.close(slot);
        }
        let pair = &mut self.slots[usize::from(slot)].pairs[at];
        if pair.drain.handed_over.is_some() {
            return Ok(());
        }
        pair.drain.handed_over = Some(now);
        if pair.drain.error_failed {
            return Ok(());
        }
        let id = WorkId {
            generation,
            slot,
            buffer: SEND_MARKER,
        };
        let result = self
            .verbs
            .post_send(&pair.qp, &[SendRequest::marker(id.pack())]);
        if reached(&result) {
            pair.drain.send_marker = Mark::Posted;
        } else {
            pair.drain.poster_done = true;
        }
        if result.is_err() {
            self.stats.marker_post_failed += 1;
        }
        result
    }

    /// Destroys every closed pair that may be destroyed at `now` (see the
    /// module's "The drain"), and says what still waits. Buffers still
    /// posted to a pair destroyed are counted past the bound, and are
    /// `Free` once its destroy has returned.
    pub fn drain(&mut self, now: Instant) -> Drained {
        let mut drained = Drained::default();
        for slot in 0..self.slots.len() {
            let mut at = 0;
            while let Some(pair) = self.slots[slot].pairs.get(at) {
                if pair.open {
                    at += 1;
                    continue;
                }
                let posting = pair.posting;
                let lent = self.slots[slot].states.contains(&State::Lent(posting));
                let bound = pair
                    .drain
                    .handed_over
                    .map(|handed| handed.checked_add(BOUND).unwrap_or(handed));
                let due = match bound {
                    Some(bound) if !lent => {
                        pair.drain.proven() || pair.drain.at_once() || now >= bound
                    }
                    _ => false,
                };
                if !due {
                    drained.waiting += 1;
                    if let Some(bound) = bound.filter(|_| !lent) {
                        drained.next = Some(drained.next.map_or(bound, |next| next.min(bound)));
                    }
                    at += 1;
                    continue;
                }
                drained.destroyed += 1;
                if let Ok((recv, send)) = self.destroy_pair(posting.slot, posting.generation) {
                    self.stats.past_bound_recv += recv;
                    self.stats.past_bound_send += send;
                }
            }
        }
        drained
    }

    /// Destroys the closed pair of `generation` of the slot. Once the
    /// destroy has returned, its buffers still posted are `Free`; if it
    /// fails, they are held out for the life of the process and the slot is
    /// never used again. Returns how many receive and send buffers were
    /// still posted.
    fn destroy_pair(&mut self, slot: u16, generation: u32) -> Result<(u64, u64), Kept> {
        let entry = &mut self.slots[usize::from(slot)];
        let at = entry
            .pairs
            .iter()
            .position(|pair| pair.posting.generation == generation && !pair.open)
            .expect("only a closed pair of the slot is destroyed");
        let left = entry.outstanding(at);
        let pair = entry.pairs.remove(at);
        let posting = pair.posting;
        match self.verbs.destroy_qp(pair.qp) {
            Ok(()) => {
                // No completion of the pair is made after its destroy has
                // returned, but those made before may still be queued.
                if left > 0 {
                    entry.gone.push(Gone {
                        generation,
                        qp_num: posting.qp_num,
                        left,
                        epoch: self.empties,
                    });
                }
                Ok(entry.free_posted(posting))
            }
            Err(kept) => {
                self.stats.destroy_failed += 1;
                entry.dead = true;
                for state in &mut entry.states {
                    if *state == State::Posted(posting) {
                        *state = State::HeldOut;
                        self.stats.held_out += 1;
                    }
                }
                Err(kept)
            }
        }
    }

    /// Tears everything down in order, once, and says what was counted.
    pub fn stop(mut self) -> Stats {
        self.teardown();
        self.stats
    }

    fn teardown(&mut self) {
        if self.context.is_none() {
            return;
        }
        // 1. The queue pairs: each closed, its receive marker posted and it
        // moved to the error state; handed over by the owner itself, as no
        // poster is left (the posters are joined before the owner is
        // dropped); drained within the bound; destroyed.
        let now = Instant::now();
        for slot in 0..self.slots.len() {
            let slot = slot as u16;
            self.close(slot);
            let generations: Vec<u32> = self.slots[usize::from(slot)]
                .pairs
                .iter()
                .map(|pair| pair.posting.generation)
                .collect();
            for generation in generations {
                let _ = self.hand_over(slot, generation, now);
            }
        }
        loop {
            // Each completion is settled; a buffer lent here is freed when
            // its loan is dropped, at once.
            while let Ok(Some(_)) = self.poll() {}
            let drained = self.drain(Instant::now());
            let Some(next) = drained.next.filter(|_| drained.waiting > 0) else {
                break;
            };
            thread::sleep(
                next.saturating_duration_since(Instant::now())
                    .min(POLL_PAUSE),
            );
        }
        // A pair left holds a lent buffer, which only a loan that was
        // forgotten leaves behind at this point, since each loan borrows the
        // owner. It is not destroyed: it is kept, with its slot.
        for entry in &mut self.slots {
            for pair in entry.pairs.drain(..) {
                entry.dead = true;
                let posting = pair.posting;
                for state in &mut entry.states {
                    if *state == State::Posted(posting) || *state == State::Lent(posting) {
                        *state = State::HeldOut;
                        self.stats.held_out += 1;
                    }
                }
                self.stats.held_out += 1;
                keep_forever(pair.qp);
            }
        }
        // 2. The completion queue; 3. the channel.
        if let Some(cq) = self.cq.take() {
            self.keep_if_failed(self.verbs.destroy_cq(cq));
        }
        if let Some(channel) = self.channel.take() {
            self.keep_if_failed(self.verbs.destroy_channel(channel));
        }
        // 4. The regions, and 5. each mapping only after its region is
        // deregistered: the memory comes back only from a deregistration
        // that succeeded, and is unmapped when it is dropped here. A slot
        // whose pair was kept keeps its regions, mapped, for good.
        for entry in &mut self.slots {
            for region in [entry.recv.take(), entry.send.take()].into_iter().flatten() {
                if entry.dead {
                    self.stats.held_out += 1;
                    keep_forever(region);
                    continue;
                }
                match self.verbs.deregister(region) {
                    Ok(memory) => drop(memory),
                    Err(_) => {
                        self.stats.dereg_failed += 1;
                        self.stats.held_out += 1;
                    }
                }
            }
        }
        // 6. The protection domain; 7. the context.
        if let Some(pd) = self.pd.take() {
            self.keep_if_failed(self.verbs.dealloc_pd(pd));
        }
        if let Some(context) = self.context.take() {
            self.keep_if_failed(self.verbs.close(context));
        }
    }

    fn keep_if_failed(&mut self, result: Result<(), Kept>) {
        if result.is_err() {
            self.stats.held_out += 1;
        }
    }
}

impl<V: Verbs> Drop for Owner<V> {
    fn drop(&mut self) {
        self.teardown();
    }
}

impl<V: Verbs> fmt::Debug for Owner<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Owner")
            .field("slots", &self.slots.len())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// The receive request for `buffer` of `region` in `posting`.
fn receive_request<R: Registered>(region: &R, posting: Posting, buffer: u16) -> RecvRequest<'_> {
    let id = WorkId {
        generation: posting.generation,
        slot: posting.slot,
        buffer,
    };
    RecvRequest::buffer(
        id.pack(),
        region,
        usize::from(buffer) * FRAGMENT as usize,
        FRAGMENT,
    )
}

/// Whether a post may have reached the device: it succeeded, or it failed
/// with requests counted posted. The binding counts a request posted unless
/// the provider named it, or one before it, as the one that failed; one the
/// device may hold keeps its buffer posted until its completion or its
/// pair's destroy, and a marker it may hold is waited for.
fn reached(result: &Result<(), PostFailed>) -> bool {
    match result {
        Ok(()) => true,
        Err(failed) => failed.posted > 0,
    }
}

/// Whether the next SEND on `pair` asks for a completion: every
/// [`SIGNAL_EVERY`]th, and every one once fewer than that many send buffers
/// are free.
fn signal<V: Verbs>(pair: &mut Pair<V>, free: usize) -> bool {
    pair.since_signal += 1;
    let signaled = pair.since_signal >= SIGNAL_EVERY || free < SIGNAL_EVERY as usize;
    if signaled {
        pair.since_signal = 0;
    }
    signaled
}

/// A receive buffer's bytes, lent until the loan ends: by [`Filled::repost`],
/// or by dropping it, which frees the buffer. The loan borrows the owner, so
/// nothing is posted while it lives.
///
/// ```no_run
/// use zero_rs_io::rdma::buffers::{Outcome, Owner};
/// use zero_rs_io::rdma::verbs::LibVerbs;
///
/// fn read_then_repost(owner: &mut Owner<LibVerbs>) {
///     if let Ok(Some((_, Outcome::Filled(filled)))) = owner.poll() {
///         let first = filled.bytes().first().copied();
///         let _ = filled.repost();
///         assert!(first.is_some());
///     }
/// }
/// ```
///
/// Reading the bytes after the repost does not compile: `repost` consumes
/// the loan, and the slice borrows it.
///
/// ```compile_fail,E0505
/// use zero_rs_io::rdma::buffers::{Outcome, Owner};
/// use zero_rs_io::rdma::verbs::LibVerbs;
///
/// fn read_after_repost(owner: &mut Owner<LibVerbs>) {
///     if let Ok(Some((_, Outcome::Filled(filled)))) = owner.poll() {
///         let bytes = filled.bytes();
///         let _ = filled.repost();
///         assert!(bytes.first().is_some());
///     }
/// }
/// ```
pub struct Filled<'o, V: Verbs> {
    owner: &'o mut Owner<V>,
    slot: u16,
    buffer: u16,
    posting: Posting,
    len: u32,
    immediate: Option<u32>,
    ended: bool,
}

impl<V: Verbs> Filled<'_, V> {
    /// The bytes the SEND carried.
    pub fn bytes(&self) -> &[u8] {
        let entry = &self.owner.slots[usize::from(self.slot)];
        let region = entry
            .recv
            .as_ref()
            .expect("a slot's regions live while it has pairs");
        let offset = usize::from(self.buffer) * FRAGMENT as usize;
        let at = region.memory().at(offset, self.len);
        // SAFETY: `at` has checked that the `len` bytes lie inside the
        // region's memory, which stays mapped while the region lives; the
        // region is the slot's, and this loan borrows the owner that holds
        // it, so neither goes while the slice lives. Every byte is
        // initialized: the memory was zeroed when it was made. The NIC
        // writes this buffer only while it is posted. This completion names
        // the buffer's current posting and was returned by the provider's
        // `poll_cq`, whose own read barrier orders the device's writes to
        // the buffer before the completion is read; a Rust fence would order
        // nothing the device does. The buffer is not posted again until this
        // loan ends.
        unsafe { slice::from_raw_parts(at.as_ptr(), self.len as usize) }
    }

    /// The immediate value the SEND carried.
    pub fn immediate(&self) -> Option<u32> {
        self.immediate
    }

    /// The posting the bytes came in on.
    pub fn posting(&self) -> Posting {
        self.posting
    }

    /// Ends the loan and posts the buffer again, to its own pair, while that
    /// pair takes posts; otherwise frees it and posts nothing. Returns
    /// whether it was posted.
    pub fn repost(mut self) -> Result<bool, PostFailed> {
        self.ended = true;
        self.owner
            .end_loan(self.slot, self.buffer, self.posting, true)
    }
}

impl<V: Verbs> Drop for Filled<'_, V> {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self
                .owner
                .end_loan(self.slot, self.buffer, self.posting, false);
        }
    }
}

/// A `Free` send buffer, to write a SEND into and post. Dropped without
/// [`Writing::post`], the buffer stays `Free`.
pub struct Writing<'o, V: Verbs> {
    owner: &'o mut Owner<V>,
    slot: u16,
    buffer: u16,
}

impl<V: Verbs> Writing<'_, V> {
    /// The buffer's bytes, all [`FRAGMENT`] of them.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let entry = &self.owner.slots[usize::from(self.slot)];
        let region = entry
            .send
            .as_ref()
            .expect("a slot's regions live while it has pairs");
        let offset = usize::from(self.buffer - entry.shape.recv) * FRAGMENT as usize;
        let at = region.memory().at(offset, FRAGMENT);
        // SAFETY: `at` has checked that the bytes lie inside the region's
        // memory, which stays mapped while the region lives, and this value
        // borrows the owner that holds the region. Every byte is
        // initialized: the memory was zeroed when it was made, and only
        // bytes are written to it since. The buffer is `Free`: it
        // is not posted, so the device neither reads nor writes it, and no
        // other slice of it exists, since a slice of a buffer is made only
        // through a value that borrows the owner mutably.
        unsafe { slice::from_raw_parts_mut(at.as_ptr(), FRAGMENT as usize) }
    }

    /// Posts the first `len` bytes as a SEND, with an immediate value if
    /// given, to the slot's newest pair. On a failure the buffer stays
    /// `Free` if the provider did not take the request; if it may have
    /// (`posted` is 1), the buffer stays posted until its completion or its
    /// pair's destroy, as the device may still read it, and the pair is
    /// closed ([`Owner::close`]): its poster hands it over.
    pub fn post(self, len: u32, immediate: Option<u32>) -> Result<(), PostFailed> {
        assert!(len <= FRAGMENT, "a SEND fits its buffer");
        let owner = self.owner;
        let entry = &mut owner.slots[usize::from(self.slot)];
        let free = entry.free.len() - 1;
        let shape = entry.shape;
        let region = entry
            .send
            .as_ref()
            .expect("a slot's regions live while it has pairs");
        let pair = entry
            .pairs
            .last_mut()
            .filter(|pair| pair.open)
            .expect("a writer is given only while the newest pair takes posts");
        let signaled = signal(pair, free);
        let id = WorkId {
            generation: pair.posting.generation,
            slot: self.slot,
            buffer: self.buffer,
        };
        let offset = usize::from(self.buffer - shape.recv) * FRAGMENT as usize;
        let request = SendRequest::buffer(
            id.pack(),
            region,
            offset,
            len,
            immediate,
            signaled,
            len <= shape.inline,
        );
        let result = owner.verbs.post_send(&pair.qp, &[request]);
        if reached(&result) {
            pair.sends.push_back(Sent {
                buffer: self.buffer,
                signaled,
            });
            entry.states[usize::from(self.buffer)] = State::Posted(pair.posting);
            let taken = entry.free.pop();
            super::step(1);
            debug_assert_eq!(taken, Some(self.buffer), "the buffer the writer gave");
        }
        if let Err(failed) = &result {
            owner.stats.post_failed += 1;
            // The device may hold the SEND or not, and a send queue's
            // completions are matched by their order: nothing may be posted
            // behind it.
            if failed.posted > 0 {
                owner.close(self.slot);
            }
        }
        result
    }
}

/// The pair a pair connects to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Its number.
    pub qp_num: u32,
    /// Its first packet number.
    pub psn: u32,
    /// The path's MTU, as the library numbers it (`IBV_MTU_*`).
    pub mtu: u32,
    /// Where it is.
    pub route: Route,
}

/// Why the self-test failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelfTestFailed {
    /// The device, an object or a slot could not be made.
    Refused(Refused),
    /// The port is not active; its state.
    PortNotActive(u32),
    /// A call failed: a move of a pair, a post or a poll.
    Failed(Failed),
    /// A request completed in error: its status and the vendor's code.
    Completion {
        /// The status.
        status: u32,
        /// The vendor's code.
        vendor_err: u32,
    },
    /// The bytes or the immediate value that arrived are not those sent:
    /// the SEND's length.
    Mismatch(u32),
    /// Not everything arrived in the time allowed.
    TimedOut,
}

impl fmt::Display for SelfTestFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refused) => write!(f, "self-test: {refused}"),
            Self::PortNotActive(state) => {
                write!(f, "self-test: the port is not active (state {state})")
            }
            Self::Failed(failed) => write!(f, "self-test: {failed}"),
            Self::Completion { status, vendor_err } => write!(
                f,
                "self-test: a request completed in error (status {status}, vendor code {vendor_err:#x})"
            ),
            Self::Mismatch(len) => write!(f, "self-test: a SEND of {len} bytes arrived changed"),
            Self::TimedOut => f.write_str("self-test: not everything arrived in time"),
        }
    }
}

impl std::error::Error for SelfTestFailed {}

impl From<Refused> for SelfTestFailed {
    fn from(refused: Refused) -> Self {
        Self::Refused(refused)
    }
}

impl From<Failed> for SelfTestFailed {
    fn from(failed: Failed) -> Self {
        Self::Failed(failed)
    }
}

impl From<PostFailed> for SelfTestFailed {
    fn from(failed: PostFailed) -> Self {
        Self::Failed(failed.failed)
    }
}

/// The self-test's slots: room for its three SENDs and receives a side.
const SELF_TEST_SHAPE: Shape = Shape {
    recv: 4,
    send: 4,
    inline: 64,
};

/// The self-test's SENDs from each side, in order: their lengths, and the
/// immediate value of the first, which goes inline.
const SELF_TEST_SENDS: [u32; 3] = [48, 4096, FRAGMENT];
const SELF_TEST_IMMEDIATE: u32 = 0x5E1F_7E57;

/// The first packet numbers of the self-test's two pairs.
const SELF_TEST_PSN: [u32; 2] = [0x00_1001, 0x00_2002];

/// The bytes side `side` sends in a SEND of `len` bytes: each side's and
/// each length's differ.
fn self_test_byte(side: usize, len: u32, at: usize) -> u8 {
    (at.wrapping_mul(31) ^ (side * 0x55) ^ len as usize) as u8
}

/// The loopback self-test on `port` of `device`: two pairs, each of its own
/// slot, connected to each other through `route`, this port's own address;
/// from each side, in order, a SEND of 48 bytes inline with an immediate
/// value, one of 4 KiB and one of 32 KiB, each checked byte for byte through
/// the loan at the other side, all within `within`. Everything it made is
/// torn down before it returns.
pub fn self_test<V: Verbs>(
    verbs: V,
    device: &str,
    port: u8,
    route: Route,
    within: Duration,
) -> Result<(), SelfTestFailed> {
    let mut owner = Owner::open(verbs, device, 1)?;
    let facts = owner.verbs.query_port(owner.context(), port)?;
    if !facts.active() {
        return Err(SelfTestFailed::PortNotActive(facts.state));
    }
    let slots = [
        owner.add_slot(SELF_TEST_SHAPE)?,
        owner.add_slot(SELF_TEST_SHAPE)?,
    ];
    let pairs = [owner.create_pair(slots[0])?, owner.create_pair(slots[1])?];
    for side in 0..2 {
        let other = pairs[1 - side];
        let peer = Peer {
            qp_num: other.qp_num,
            psn: SELF_TEST_PSN[1 - side],
            mtu: facts.active_mtu,
            route,
        };
        owner.connect(slots[side], port, SELF_TEST_PSN[side], peer)?;
        owner.post_receives(slots[side])?;
    }
    for (side, &slot) in slots.iter().enumerate() {
        for (index, &len) in SELF_TEST_SENDS.iter().enumerate() {
            if index == 0 {
                let bytes: Vec<u8> = (0..len as usize)
                    .map(|at| self_test_byte(side, len, at))
                    .collect();
                owner.post_small(slot, &bytes, Some(SELF_TEST_IMMEDIATE))?;
                continue;
            }
            let mut writing = owner
                .writer(slot)
                .ok_or(Failed::new("ibv_post_send", libc::EAGAIN))?;
            for (at, byte) in writing.bytes_mut()[..len as usize].iter_mut().enumerate() {
                *byte = self_test_byte(side, len, at);
            }
            writing.post(len, None)?;
        }
    }
    // Each side receives the other's SENDs in order.
    let mut received = [0usize; 2];
    let deadline = Instant::now() + within;
    while received != [SELF_TEST_SENDS.len(); 2] {
        let Some((completion, outcome)) = owner.poll()? else {
            if Instant::now() >= deadline {
                return Err(SelfTestFailed::TimedOut);
            }
            thread::sleep(Duration::from_micros(100));
            continue;
        };
        if !completion.is_success() {
            return Err(SelfTestFailed::Completion {
                status: completion.status(),
                vendor_err: completion.vendor_err(),
            });
        }
        let Outcome::Filled(filled) = outcome else {
            continue;
        };
        let side = usize::from(filled.posting().slot == slots[1]);
        let from = 1 - side;
        let index = received[side];
        let Some(&len) = SELF_TEST_SENDS.get(index) else {
            return Err(SelfTestFailed::Mismatch(filled.bytes().len() as u32));
        };
        let immediate = (index == 0).then_some(SELF_TEST_IMMEDIATE);
        let bytes = filled.bytes();
        let same = bytes.len() == len as usize
            && filled.immediate() == immediate
            && bytes
                .iter()
                .enumerate()
                .all(|(at, &byte)| byte == self_test_byte(from, len, at));
        if !same {
            return Err(SelfTestFailed::Mismatch(len));
        }
        received[side] += 1;
    }
    owner.stop();
    Ok(())
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use core::ptr::{self, NonNull};
    use std::collections::VecDeque;
    use std::os::fd::RawFd;
    use std::panic::{self, AssertUnwindSafe};
    use std::rc::Rc;

    use std::time::{Duration, Instant};

    use super::super::steps;
    use super::super::sys::{
        IBV_MTU_1024, IBV_PORT_ACTIVE, IBV_WC_LOC_LEN_ERR, IBV_WC_SUCCESS, IBV_WC_WR_FLUSH_ERR,
    };
    use super::super::verbs::{
        Access, AsyncEvent, Change, Completion, Depths, DeviceFacts, Failed, Gid, Kept, LinkLayer,
        Memory, PortFacts, PostFailed, QpFacts, RecvRequest, Refused, Registered, Route,
        SendRequest, Verbs, sealed,
    };
    use super::{
        BOUND, Drained, FRAGMENT, NO_BUFFER, OTHER_SENDS, Outcome, Owner, Peer, Posting,
        RECV_MARKER, SEND_MARKER, SelfTestFailed, Shape, Slot, State, WorkId, check_memlock,
        cq_entries, memlock_needed_kib, parse_memlock, self_test,
    };

    /// `IBV_PORT_DOWN`, the state of a port with no link.
    const IBV_PORT_DOWN: u32 = 1;

    /// A request the fake device holds: its identity, and its bytes, if
    /// any, by the pointer the request carried.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Held {
        pub(crate) wr_id: u64,
        pub(crate) at: Option<(NonNull<u8>, u32)>,
        pub(crate) signaled: bool,
    }

    #[derive(Debug, Default)]
    pub(crate) struct FakeQp {
        pub(crate) depths: Option<Depths>,
        pub(crate) recv: VecDeque<Held>,
        pub(crate) send: VecDeque<Held>,
        pub(crate) recv_marker: bool,
        pub(crate) send_marker: bool,
        pub(crate) destroyed: bool,
        /// The peer's pair, once ready to receive from it.
        pub(crate) peer: Option<u32>,
        /// Ready to send: a SEND goes at once to the peer's oldest receive.
        pub(crate) ready: bool,
        /// In the error state: what it holds, and what is posted to it from
        /// now on, completes as a flush at the next poll.
        pub(crate) error: bool,
    }

    /// Faults a test asks of the fake.
    #[derive(Debug, Default)]
    pub(crate) struct Faults {
        /// A post of receives fails at the request that would make the
        /// pair hold this many receives.
        pub(crate) recv_fails_at: Option<usize>,
        /// A post of SENDs fails at this request of the call.
        pub(crate) send_fails_at: Option<usize>,
        /// The move to the error state fails.
        pub(crate) error_fails: bool,
        /// The receive marker's post fails.
        pub(crate) recv_marker_fails: bool,
        /// The SEND marker's post fails.
        pub(crate) send_marker_fails: bool,
        /// The flushes of a pair in the error state never come.
        pub(crate) lose_flushes: bool,
        /// The flushes of this many of a pair's first receives never come.
        pub(crate) lose_recv_flushes: usize,
        /// `ibv_destroy_qp` fails.
        pub(crate) destroy_fails: bool,
        /// `ibv_dereg_mr` fails.
        pub(crate) dereg_fails: bool,
        /// A SEND between connected pairs arrives with its first byte
        /// changed.
        pub(crate) corrupt: bool,
        /// A SEND between connected pairs never arrives.
        pub(crate) lose_sends: bool,
        /// The port is down.
        pub(crate) port_down: bool,
        /// The next post holds every request it is given, then fails as one
        /// whose `bad_wr` is outside the chain: all of them counted posted.
        pub(crate) post_unknown: bool,
        /// The next post holds none of the requests it is given, and fails
        /// as one whose `bad_wr` is outside the chain: all of them counted
        /// posted all the same.
        pub(crate) post_lost: bool,
        /// At a pair's move to the error state, the oldest SEND that its
        /// peer holds arrives first, in the pair's oldest receive.
        pub(crate) arrive_at_error: bool,
        /// The move to the error state panics.
        pub(crate) panic_at_error: bool,
    }

    /// The status a SEND completes with when it reaches a receive with no
    /// room: `IBV_WC_REM_INV_REQ_ERR`.
    const REM_INV_REQ_ERR: u32 = 9;

    thread_local! {
        /// The fake's pairs and regions, by kind, in the order dropped.
        static DROPPED: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    fn dropped() -> Vec<&'static str> {
        DROPPED.take()
    }

    fn record_drop(what: &'static str) {
        let _ = DROPPED.try_with(|dropped| dropped.borrow_mut().push(what));
    }

    #[derive(Default)]
    pub(crate) struct World {
        pub(crate) qps: Vec<FakeQp>,
        pub(crate) completions: VecDeque<Completion>,
        pub(crate) cq_entries: u32,
        pub(crate) faults: Faults,
        pub(crate) regions: u32,
        pub(crate) deregistered: u32,
        /// Regions whose deregistration failed, still holding their memory.
        pub(crate) kept: Vec<FakeRegion>,
        /// Objects whose destroy was refused because another still used
        /// them, by call.
        pub(crate) in_use: Vec<&'static str>,
        /// Every call, in order, by name.
        pub(crate) calls: Vec<&'static str>,
    }

    /// The fake seam: it grants exactly the depths asked for, refuses a
    /// post beyond them as a provider does, flushes what a pair in the error
    /// state holds, refuses to destroy an object another still uses, and
    /// stops the test on a post after a queue's marker or after its pair's
    /// destroy.
    #[derive(Clone, Default)]
    pub(crate) struct Fake(pub(crate) Rc<RefCell<World>>);

    impl sealed::Sealed for Fake {}

    #[derive(Debug)]
    pub(crate) struct Object;

    pub(crate) struct FakeRegion {
        memory: Option<Memory>,
        lkey: u32,
    }

    impl Registered for FakeRegion {
        fn memory(&self) -> &Memory {
            self.memory
                .as_ref()
                .expect("a region holds its memory until it is deregistered")
        }

        fn lkey(&self) -> u32 {
            self.lkey
        }
    }

    impl Drop for FakeRegion {
        fn drop(&mut self) {
            record_drop("region");
        }
    }

    #[derive(Debug)]
    pub(crate) struct Pair(u32);

    impl Drop for Pair {
        fn drop(&mut self) {
            record_drop("pair");
        }
    }

    fn failed(call: &'static str) -> Failed {
        Failed::new(call, libc::EIO)
    }

    impl Fake {
        pub(crate) fn world(&self) -> core::cell::RefMut<'_, World> {
            self.0.borrow_mut()
        }

        fn qp(&self, number: u32) -> core::cell::RefMut<'_, FakeQp> {
            core::cell::RefMut::map(self.0.borrow_mut(), |world| {
                &mut world.qps[number as usize - 1]
            })
        }

        /// The device receives `bytes` into the oldest receive posted to
        /// pair `number`, and completes it.
        pub(crate) fn receive(&self, number: u32, bytes: &[u8]) {
            let held = self
                .qp(number)
                .recv
                .pop_front()
                .expect("a receive is posted");
            let (at, len) = held.at.expect("a receive with a buffer");
            assert!(bytes.len() <= len as usize);
            // SAFETY: `at` is where a receive request posted to this pair
            // named `len` bytes of a region that stays registered while the
            // request is held; the buffers neither read nor write a buffer
            // while it is posted, as the device may write it then.
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), at.as_ptr(), bytes.len()) };
            let len = bytes.len() as u32;
            self.world().completions.push_back(Completion::new(
                held.wr_id,
                IBV_WC_SUCCESS,
                number,
                true,
                len,
                None,
            ));
        }

        /// The device completes the oldest `count` SENDs of pair `number`;
        /// those that asked for a completion give one.
        pub(crate) fn complete_sends(&self, number: u32, count: usize) {
            for _ in 0..count {
                let held = self.qp(number).send.pop_front().expect("a SEND is posted");
                if held.signaled {
                    self.world().completions.push_back(Completion::new(
                        held.wr_id,
                        IBV_WC_SUCCESS,
                        number,
                        false,
                        0,
                        None,
                    ));
                }
            }
        }

        /// A SEND from pair `from` arrives in the oldest receive posted to
        /// pair `to`, both completing at once.
        fn deliver(&self, from: u32, to: u32, request: &SendRequest<'_>) {
            let span = request.span().expect("a SEND with bytes");
            let held = self
                .qp(to)
                .recv
                .pop_front()
                .expect("a receive posted at the peer");
            let (at, room) = held.at.expect("a receive with a buffer");
            assert!(span.len <= room, "a SEND that fits the receive");
            // SAFETY: `span.at` names `span.len` bytes that stay valid for
            // this call, by the request's borrow: a send buffer of a region
            // the owner holds, or the caller's bytes of an inline SEND. `at`
            // names `room` bytes of a receive buffer posted at the peer, which
            // the buffers neither read nor write while it is posted. One is a
            // receive buffer and the other is not, so they do not overlap.
            unsafe { ptr::copy_nonoverlapping(span.at.as_ptr(), at.as_ptr(), span.len as usize) };
            if self.world().faults.corrupt && span.len > 0 {
                // SAFETY: as above; the first of the bytes just written.
                unsafe { *at.as_ptr() ^= 1 };
            }
            let mut world = self.world();
            world.completions.push_back(Completion::new(
                held.wr_id,
                IBV_WC_SUCCESS,
                to,
                true,
                span.len,
                request.immediate(),
            ));
            if request.signaled() {
                world.completions.push_back(Completion::new(
                    request.wr_id(),
                    IBV_WC_SUCCESS,
                    from,
                    false,
                    0,
                    None,
                ));
            }
        }

        pub(crate) fn held(&self, number: u32) -> (usize, usize) {
            let qp = self.qp(number);
            (qp.recv.len(), qp.send.len())
        }

        /// Destroys `what` unless a pair is not destroyed, or `used` says an
        /// object it holds was kept.
        fn destroy(&self, what: &'static str, used: impl Fn(&World) -> bool) -> Result<(), Kept> {
            let mut world = self.world();
            world.calls.push(what);
            if world.qps.iter().any(|qp| !qp.destroyed) || used(&world) {
                world.in_use.push(what);
                return Err(Kept::InUse);
            }
            Ok(())
        }
    }

    impl World {
        /// Moves what every pair in the error state holds to the completion
        /// queue as flushes, receives first, each queue in order.
        fn flush(&mut self) {
            if self.faults.lose_flushes {
                return;
            }
            let lose = self.faults.lose_recv_flushes;
            let mut flushed = Vec::new();
            for (at, qp) in self.qps.iter_mut().enumerate() {
                if !qp.error || qp.destroyed {
                    continue;
                }
                let number = at as u32 + 1;
                let lost = lose.min(qp.recv.len());
                let recv = qp.recv.drain(..).skip(lost).map(|held| (held, true));
                let send = qp.send.drain(..).map(|held| (held, false));
                flushed.extend(recv.chain(send).map(|(held, receive)| {
                    Completion::new(held.wr_id, IBV_WC_WR_FLUSH_ERR, number, receive, 0, None)
                }));
            }
            self.completions.extend(flushed);
        }

        fn kept(&self, call: &str) -> bool {
            self.in_use.contains(&call)
        }

        /// The oldest SEND that a pair connected to pair `to` holds arrives
        /// first, in `to`'s oldest receive: the receive marker, which has no
        /// room for it. The receive completes with `IBV_WC_LOC_LEN_ERR`, the
        /// SEND with a remote error, and the sender goes to the error state.
        fn arrive_at_marker(&mut self, to: u32) {
            let Some(from) = self
                .qps
                .iter()
                .position(|qp| qp.peer == Some(to) && !qp.send.is_empty())
            else {
                return;
            };
            let Some(received) = self.qps[to as usize - 1].recv.pop_front() else {
                return;
            };
            assert!(received.at.is_none(), "the receive marker comes first");
            let sent = self.qps[from].send.pop_front().expect("a SEND held");
            let sender = &mut self.qps[from];
            sender.ready = false;
            sender.error = true;
            self.completions.push_back(Completion::new(
                received.wr_id,
                IBV_WC_LOC_LEN_ERR,
                to,
                true,
                0,
                None,
            ));
            self.completions.push_back(Completion::new(
                sent.wr_id,
                REM_INV_REQ_ERR,
                from as u32 + 1,
                false,
                0,
                None,
            ));
        }
    }

    impl Verbs for Fake {
        type Context = Object;
        type Pd = Object;
        type Region = FakeRegion;
        type Channel = Object;
        type Cq = Object;
        type Qp = Pair;

        fn device_names(&self) -> Result<Vec<String>, Refused> {
            Ok(vec!["fake0".to_owned()])
        }

        fn open(&self, _: &str) -> Result<Object, Refused> {
            self.world().calls.push("open");
            Ok(Object)
        }

        fn device_name<'c>(&self, _: &'c Object) -> &'c str {
            "fake0"
        }

        fn query_device(&self, _: &Object) -> Result<DeviceFacts, Failed> {
            Err(failed("ibv_query_device"))
        }

        fn query_port(&self, _: &Object, _: u8) -> Result<PortFacts, Failed> {
            let down = self.world().faults.port_down;
            Ok(PortFacts {
                state: if down { IBV_PORT_DOWN } else { IBV_PORT_ACTIVE },
                active_mtu: IBV_MTU_1024,
                lid: 1,
                link_layer: LinkLayer::InfiniBand,
                gid_table_len: 0,
            })
        }

        fn gids(&self, _: &Object, _: u8) -> Result<Vec<Gid>, Failed> {
            Ok(Vec::new())
        }

        fn async_fd(&self, _: &Object) -> RawFd {
            -1
        }

        fn take_async_event(&self, _: &Object) -> Result<Option<AsyncEvent>, Failed> {
            Ok(None)
        }

        fn alloc_pd(&self, _: &Object) -> Result<Object, Failed> {
            self.world().calls.push("alloc_pd");
            Ok(Object)
        }

        fn memory(&self, len: usize) -> Result<Memory, Failed> {
            Ok(Memory::heap(len))
        }

        fn register(
            &self,
            _: &Object,
            memory: Memory,
            _: Access,
        ) -> Result<FakeRegion, (Memory, Failed)> {
            let mut world = self.world();
            world.calls.push("register");
            world.regions += 1;
            Ok(FakeRegion {
                memory: Some(memory),
                lkey: world.regions,
            })
        }

        fn create_channel(&self, _: &Object) -> Result<Object, Failed> {
            self.world().calls.push("create_channel");
            Ok(Object)
        }

        fn channel_fd(&self, _: &Object) -> RawFd {
            -1
        }

        fn create_cq(&self, _: &Object, _: &Object, entries: u32) -> Result<Object, Refused> {
            let mut world = self.world();
            world.calls.push("create_cq");
            world.cq_entries = entries;
            Ok(Object)
        }

        fn create_qp(&self, _: &Object, _: &Object, depths: Depths) -> Result<Pair, Refused> {
            let mut world = self.world();
            world.calls.push("create_qp");
            world.qps.push(FakeQp {
                depths: Some(depths),
                ..FakeQp::default()
            });
            Ok(Pair(world.qps.len() as u32))
        }

        fn qp_num(&self, qp: &Pair) -> u32 {
            qp.0
        }

        fn modify(&self, qp: &Pair, change: &Change) -> Result<(), Failed> {
            if matches!(change, Change::Error) {
                let mut world = self.world();
                world.calls.push("to_error");
                if world.faults.panic_at_error {
                    drop(world);
                    panic!("the fake panics at the move to the error state");
                }
                if world.faults.error_fails {
                    return Err(failed("ibv_modify_qp"));
                }
                if world.faults.arrive_at_error {
                    world.arrive_at_marker(qp.0);
                }
            }
            let mut fake = self.qp(qp.0);
            match *change {
                Change::ReadyToReceive { remote_qp, .. } => fake.peer = Some(remote_qp),
                Change::ReadyToSend { .. } => fake.ready = true,
                Change::Error => {
                    fake.ready = false;
                    fake.error = true;
                }
                Change::Init { .. } => {}
            }
            Ok(())
        }

        fn query_qp(&self, _: &Pair) -> Result<QpFacts, Failed> {
            Err(failed("ibv_query_qp"))
        }

        fn post_recv(&self, qp: &Pair, requests: &[RecvRequest<'_>]) -> Result<(), PostFailed> {
            let (fails_at, marker_fails, unknown, lost) = {
                let faults = &mut self.world().faults;
                (
                    faults.recv_fails_at,
                    faults.recv_marker_fails,
                    core::mem::take(&mut faults.post_unknown),
                    core::mem::take(&mut faults.post_lost),
                )
            };
            if requests.iter().any(|request| request.span().is_none()) {
                self.world().calls.push("recv_marker");
            }
            if lost {
                return Err(PostFailed {
                    posted: requests.len(),
                    failed: Failed::new("ibv_post_recv", libc::ENOMEM),
                });
            }
            let mut fake = self.qp(qp.0);
            assert!(!fake.destroyed, "a receive posted after the destroy");
            for (index, request) in requests.iter().enumerate() {
                assert!(!fake.recv_marker, "a receive posted after the marker");
                let marker = request.span().is_none();
                let room = fake.depths.expect("made").recv as usize;
                let full = fake.recv.len() == room;
                if fails_at == Some(fake.recv.len()) || full || (marker && marker_fails) {
                    return Err(PostFailed {
                        posted: index,
                        failed: Failed::new("ibv_post_recv", libc::ENOMEM),
                    });
                }
                fake.recv_marker = marker;
                fake.recv.push_back(Held {
                    wr_id: request.wr_id(),
                    at: request.span().map(|span| (span.at, span.len)),
                    signaled: true,
                });
            }
            if unknown {
                return Err(PostFailed {
                    posted: requests.len(),
                    failed: Failed::new("ibv_post_recv", libc::ENOMEM),
                });
            }
            Ok(())
        }

        fn post_send(&self, qp: &Pair, requests: &[SendRequest<'_>]) -> Result<(), PostFailed> {
            let (fails_at, marker_fails, lose_sends, unknown, lost) = {
                let faults = &mut self.world().faults;
                (
                    faults.send_fails_at,
                    faults.send_marker_fails,
                    faults.lose_sends,
                    core::mem::take(&mut faults.post_unknown),
                    core::mem::take(&mut faults.post_lost),
                )
            };
            if requests.iter().any(|request| request.span().is_none()) {
                self.world().calls.push("send_marker");
            }
            if lost {
                return Err(PostFailed {
                    posted: requests.len(),
                    failed: Failed::new("ibv_post_send", libc::ENOMEM),
                });
            }
            for (index, request) in requests.iter().enumerate() {
                let peer = {
                    let mut fake = self.qp(qp.0);
                    assert!(!fake.destroyed, "a SEND posted after the destroy");
                    assert!(!fake.send_marker, "a SEND posted after the marker");
                    let marker = request.span().is_none();
                    let room = fake.depths.expect("made").send as usize;
                    if fails_at == Some(index)
                        || fake.send.len() == room
                        || (marker && marker_fails)
                    {
                        return Err(PostFailed {
                            posted: index,
                            failed: Failed::new("ibv_post_send", libc::ENOMEM),
                        });
                    }
                    fake.send_marker = marker;
                    let goes = fake.ready && !marker && !lose_sends;
                    let peer = fake.peer.filter(|_| goes);
                    if peer.is_none() {
                        fake.send.push_back(Held {
                            wr_id: request.wr_id(),
                            at: request.span().map(|span| (span.at, span.len)),
                            signaled: request.signaled(),
                        });
                    }
                    peer
                };
                if let Some(peer) = peer {
                    self.deliver(qp.0, peer, request);
                }
            }
            if unknown {
                return Err(PostFailed {
                    posted: requests.len(),
                    failed: Failed::new("ibv_post_send", libc::ENOMEM),
                });
            }
            Ok(())
        }

        fn poll(&self, _: &Object, out: &mut [Completion]) -> Result<usize, Failed> {
            let mut world = self.world();
            world.flush();
            let mut count = 0;
            while count < out.len() {
                let Some(completion) = world.completions.pop_front() else {
                    break;
                };
                out[count] = completion;
                count += 1;
            }
            Ok(count)
        }

        fn arm(&self, _: &Object) -> Result<(), Failed> {
            Ok(())
        }

        fn take_cq_event(&self, _: &Object) -> Result<bool, Refused> {
            Ok(false)
        }

        fn destroy_qp(&self, qp: Pair) -> Result<(), Kept> {
            self.world().calls.push("destroy_qp");
            if self.world().faults.destroy_fails {
                return Err(Kept::Failed(failed("ibv_destroy_qp")));
            }
            let mut fake = self.qp(qp.0);
            fake.destroyed = true;
            fake.recv.clear();
            fake.send.clear();
            Ok(())
        }

        fn destroy_cq(&self, _: Object) -> Result<(), Kept> {
            self.destroy("destroy_cq", |_| false)
        }

        fn destroy_channel(&self, _: Object) -> Result<(), Kept> {
            self.destroy("destroy_channel", |world| world.kept("destroy_cq"))
        }

        fn deregister(&self, mut region: FakeRegion) -> Result<Memory, Kept> {
            let mut world = self.world();
            world.calls.push("deregister");
            if world.faults.dereg_fails {
                world.kept.push(region);
                return Err(Kept::Failed(failed("ibv_dereg_mr")));
            }
            world.deregistered += 1;
            Ok(region.memory.take().expect("deregistered once"))
        }

        fn dealloc_pd(&self, _: Object) -> Result<(), Kept> {
            self.destroy("dealloc_pd", |world| {
                world.regions > world.deregistered || world.kept("destroy_cq")
            })
        }

        fn close(&self, _: Object) -> Result<(), Kept> {
            self.destroy("close", |world| {
                ["destroy_cq", "destroy_channel", "dealloc_pd"]
                    .iter()
                    .any(|call| world.kept(call))
            })
        }
    }

    /// A small slot, so that tests can fill it.
    pub(crate) const SMALL: Shape = Shape {
        recv: 4,
        send: 3,
        inline: 64,
    };

    pub(crate) fn owner(shape: Shape) -> (Fake, Owner<Fake>, u16) {
        let fake = Fake::default();
        let mut owner = Owner::open(fake.clone(), "fake0", 2).expect("opens");
        let slot = owner.add_slot(shape).expect("a slot");
        (fake, owner, slot)
    }

    /// What [`settle_all`] counted.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Settles {
        pub(crate) filled: usize,
        pub(crate) freed: usize,
        pub(crate) markers: usize,
        pub(crate) stale: usize,
    }

    pub(crate) const fn settles(
        filled: usize,
        freed: usize,
        markers: usize,
        stale: usize,
    ) -> Settles {
        Settles {
            filled,
            freed,
            markers,
            stale,
        }
    }

    /// Polls every completion the fake holds, settling each, and counts
    /// the outcomes; a lent buffer's loan is ended by dropping it.
    pub(crate) fn settle_all(owner: &mut Owner<Fake>) -> Settles {
        let mut counts = Settles::default();
        while let Some((_, outcome)) = owner.poll().expect("polls") {
            match outcome {
                Outcome::Filled(_) => counts.filled += 1,
                Outcome::Freed(freed) => counts.freed += freed,
                Outcome::Marker => counts.markers += 1,
                Outcome::Stale => counts.stale += 1,
            }
        }
        counts
    }

    /// The pair of `posting` handed over at `now`, its completions settled,
    /// and the pairs drained at `now`.
    fn hand_over_and_drain(
        owner: &mut Owner<Fake>,
        posting: Posting,
        now: Instant,
    ) -> (Settles, Drained) {
        assert_eq!(
            owner.hand_over(posting.slot, posting.generation, now),
            Ok(())
        );
        let settles = settle_all(owner);
        (settles, owner.drain(now))
    }

    const DESTROYED: Drained = Drained {
        destroyed: 1,
        waiting: 0,
        next: None,
    };

    fn calls(fake: &Fake, call: &str) -> usize {
        fake.world()
            .calls
            .iter()
            .filter(|made| **made == call)
            .count()
    }

    fn next(owner: &mut Owner<Fake>) -> Completion {
        let mut out = [Completion::EMPTY; 1];
        let count = owner.verbs().poll(owner.cq(), &mut out).expect("polls");
        assert_eq!(count, 1, "a completion is there");
        out[0]
    }

    fn recv_completion(posting: Posting, buffer: u16, status: u32, qp_num: u32) -> Completion {
        let id = WorkId {
            generation: posting.generation,
            slot: posting.slot,
            buffer,
        };
        Completion::new(id.pack(), status, qp_num, true, 8, None)
    }

    #[test]
    fn a_request_names_its_generation_slot_and_buffer() {
        let id = WorkId {
            generation: 0x8000_0001,
            slot: 0x0203,
            buffer: 0x0405,
        };
        assert_eq!(id.pack(), 0x8000_0001_0203_0405);
        assert_eq!(WorkId::unpack(id.pack()), id);
        let marker = WorkId {
            generation: 7,
            slot: 1,
            buffer: RECV_MARKER,
        };
        assert_eq!(WorkId::unpack(marker.pack()).buffer, 0xFFFF);
        assert_eq!((NO_BUFFER, SEND_MARKER), (0xFFFE, 0xFFFD));
    }

    #[test]
    fn the_completion_queue_holds_two_generations_of_max_peers() {
        assert_eq!(cq_entries(1), 372);
        assert_eq!(cq_entries(14), 5_208);
        let depths: Vec<(u32, u32)> = Shape::LANES
            .iter()
            .map(|shape| (shape.depths().recv, shape.depths().send))
            .collect();
        assert_eq!(depths, [(37, 41), (13, 17), (37, 41)]);
        let (fake, mut owner, slot) = owner(SMALL);
        assert_eq!(fake.world().cq_entries, 2 * 372);
        // Two generations of a slot at most: a third waits for a destroy.
        let first = owner.create_pair(slot).expect("a pair");
        let busy = owner.create_pair(slot);
        assert_eq!(
            busy,
            Err(Refused::SlotBusy {
                slot,
                open: Some(1),
                closed: 0
            }),
            "not beside an open pair"
        );
        assert_eq!(
            busy.expect_err("refused").to_string(),
            "slot 0's pair of generation 1 is open, and is closed before the next is made"
        );
        owner.close(slot);
        let second = owner
            .create_pair(slot)
            .expect("a second while the first drains");
        owner.close(slot);
        let busy = owner.create_pair(slot);
        assert_eq!(
            busy,
            Err(Refused::SlotBusy {
                slot,
                open: None,
                closed: 2
            }),
            "no third"
        );
        assert_eq!(
            busy.expect_err("refused").to_string(),
            "slot 0 holds 2 closed pairs, the most the completion queue has room for while they \
             drain"
        );
        let now = Instant::now();
        let (_, drained) = hand_over_and_drain(&mut owner, first, now);
        assert_eq!((drained.destroyed, drained.waiting), (1, 1));
        let (_, drained) = hand_over_and_drain(&mut owner, second, now);
        assert_eq!(drained, DESTROYED);
        assert!(owner.create_pair(slot).is_ok());
    }

    #[test]
    fn the_memory_lock_check_names_both_numbers() {
        assert_eq!(memlock_needed_kib(1), 5_056);
        assert_eq!(
            check_memlock(2, Some(8_192)),
            Err("memlock limit 8,192 KiB; RDMA needs 10,112 KiB for 2 peers".to_owned())
        );
        assert_eq!(
            check_memlock(1, Some(5_055)),
            Err("memlock limit 5,055 KiB; RDMA needs 5,056 KiB for 1 peer".to_owned())
        );
        assert_eq!(check_memlock(2, Some(10_112)), Ok(()));
        assert_eq!(check_memlock(14, None), Ok(()));

        let limits = "Limit                     Soft Limit           Hard Limit           Units     \n\
                      Max locked memory         8388608              8388608              bytes     \n";
        let no_caps = "Name:\tx\nCapEff:\t0000000000000000\n";
        let ipc_lock = "Name:\tx\nCapEff:\t0000000000004000\n";
        assert_eq!(parse_memlock(limits, no_caps), Some(Some(8_192)));
        assert_eq!(
            parse_memlock(limits, ipc_lock),
            Some(None),
            "CAP_IPC_LOCK lifts it"
        );
        let unlimited =
            "Max locked memory         unlimited            unlimited            bytes\n";
        assert_eq!(parse_memlock(unlimited, no_caps), Some(None));
        assert_eq!(parse_memlock("", no_caps), None);
    }

    #[test]
    fn a_buffer_is_never_posted_while_it_is_read() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        fake.receive(pair.qp_num, b"first");
        let completion = next(&mut owner);
        let Outcome::Filled(filled) = owner.complete(&completion) else {
            panic!("a receive on a live pair is lent");
        };
        assert_eq!(filled.bytes(), b"first");
        assert_eq!(filled.posting(), pair);
        let buffer = WorkId::unpack(completion.wr_id()).buffer;
        assert_eq!(filled.repost(), Ok(true));
        assert_eq!(owner.state(slot, buffer), State::Posted(pair));
        assert_eq!(fake.held(pair.qp_num), (4, 0), "posted again, at the back");
        // The device writes the three ahead of it, then it again.
        for bytes in [&b"second"[..], b"third", b"fourth"] {
            fake.receive(pair.qp_num, bytes);
            let completion = next(&mut owner);
            let Outcome::Filled(filled) = owner.complete(&completion) else {
                panic!("lent");
            };
            assert_eq!(filled.bytes(), bytes);
            assert_eq!(filled.repost(), Ok(true));
        }
        fake.receive(pair.qp_num, b"fifth");
        let completion = next(&mut owner);
        assert_eq!(WorkId::unpack(completion.wr_id()).buffer, buffer);
        let Outcome::Filled(filled) = owner.complete(&completion) else {
            panic!("lent");
        };
        assert_eq!(filled.bytes(), b"fifth");
        assert_eq!(owner_state_while_lent(&filled), State::Lent(pair));
        drop(filled);
        assert_eq!(
            owner.state(slot, buffer),
            State::Free,
            "a loan dropped frees its buffer"
        );
        assert_eq!(fake.held(pair.qp_num), (3, 0));
    }

    #[test]
    fn a_marker_is_believed_once_and_only_after_its_post() {
        let (_fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        let marker = |buffer| recv_completion(pair, buffer, IBV_WC_WR_FLUSH_ERR, pair.qp_num);
        for buffer in [RECV_MARKER, SEND_MARKER] {
            assert!(
                matches!(owner.complete(&marker(buffer)), Outcome::Stale),
                "not posted"
            );
        }
        owner.close(slot);
        assert!(matches!(
            owner.complete(&marker(RECV_MARKER)),
            Outcome::Marker
        ));
        assert!(
            matches!(owner.complete(&marker(RECV_MARKER)), Outcome::Stale),
            "once"
        );
        assert!(
            matches!(owner.complete(&marker(SEND_MARKER)), Outcome::Stale),
            "the SEND marker is not posted before the hand-over"
        );
        assert_eq!(
            owner.hand_over(slot, pair.generation, Instant::now()),
            Ok(())
        );
        assert!(matches!(
            owner.complete(&marker(SEND_MARKER)),
            Outcome::Marker
        ));
        assert_eq!(owner.stats().stale_completions, 4);
    }

    #[test]
    fn a_receive_buffer_is_read_only_while_it_is_free() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(
            owner.free_receive(slot, 0).map(<[u8]>::len),
            Some(FRAGMENT as usize),
            "never posted"
        );
        assert_eq!(owner.post_receives(slot), Ok(4));
        assert_eq!(owner.free_receive(slot, 0), None, "posted");
        fake.receive(pair.qp_num, b"kept");
        let completion = next(&mut owner);
        let buffer = WorkId::unpack(completion.wr_id()).buffer;
        drop(owner.complete(&completion));
        let bytes = owner
            .free_receive(slot, buffer)
            .expect("free once its loan ended");
        assert_eq!(&bytes[..4], b"kept");
        assert_eq!(owner.free_receive(slot, SMALL.recv), None, "a send buffer");
    }

    fn owner_state_while_lent(filled: &super::Filled<'_, Fake>) -> State {
        filled.owner.slots[usize::from(filled.slot)].states[usize::from(filled.buffer)]
    }

    /// Two generations of one slot: the first, with its buffers posted,
    /// closed, drained and destroyed; then a second made.
    fn two_generations() -> (Fake, Owner<Fake>, u16, Posting, Posting) {
        let (fake, mut owner, slot) = owner(SMALL);
        let old = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        assert_eq!(owner.close(slot), Some(old));
        let now = Instant::now();
        let (settled, drained) = hand_over_and_drain(&mut owner, old, now);
        assert_eq!(settled, settles(0, 4, 2, 0), "four flushes, two markers");
        assert_eq!(drained, DESTROYED);
        let new = owner.create_pair(slot).expect("a second pair");
        (fake, owner, slot, old, new)
    }

    #[test]
    fn a_new_posting_takes_every_buffer_at_once_after_a_drain() {
        let (fake, mut owner, slot, old, new) = two_generations();
        assert_eq!(new.generation, old.generation + 1);
        assert_ne!(new.qp_num, old.qp_num);
        assert_eq!(
            owner.post_receives(slot),
            Ok(4),
            "every buffer is free at once"
        );
        for buffer in 0..4 {
            assert_eq!(owner.state(slot, buffer), State::Posted(new));
        }
        assert_eq!(fake.held(new.qp_num), (4, 0));
    }

    #[test]
    fn a_completion_of_a_stale_generation_is_dropped() {
        let (_fake, mut owner, slot, old, new) = two_generations();
        assert_eq!(owner.post_receives(slot), Ok(4));
        // The old generation's identity, on the new pair's number.
        let stale = recv_completion(old, 0, IBV_WC_SUCCESS, new.qp_num);
        assert!(matches!(owner.complete(&stale), Outcome::Stale));
        assert_eq!(owner.state(slot, 0), State::Posted(new));
        assert_eq!(owner.stats().stale_completions, 1);
    }

    #[test]
    fn a_completion_on_another_pairs_number_is_dropped() {
        let (_fake, mut owner, slot, old, new) = two_generations();
        assert_eq!(owner.post_receives(slot), Ok(4));
        for qp_num in [old.qp_num, 99] {
            let wrong = recv_completion(new, 1, IBV_WC_SUCCESS, qp_num);
            assert!(matches!(owner.complete(&wrong), Outcome::Stale));
        }
        assert_eq!(owner.state(slot, 1), State::Posted(new));
        assert_eq!(owner.stats().stale_completions, 2);
    }

    #[test]
    fn a_late_flush_of_an_old_pair_ends_nothing() {
        let (_fake, mut owner, slot, old, new) = two_generations();
        assert_eq!(owner.post_receives(slot), Ok(4));
        let late = recv_completion(old, 2, IBV_WC_WR_FLUSH_ERR, old.qp_num);
        assert!(matches!(owner.complete(&late), Outcome::Stale));
        assert_eq!(
            owner.state(slot, 2),
            State::Posted(new),
            "still posted to the new pair"
        );
        // A flush of the buffer's own posting frees it.
        let own = recv_completion(new, 2, IBV_WC_WR_FLUSH_ERR, new.qp_num);
        assert!(matches!(owner.complete(&own), Outcome::Freed(1)));
        assert_eq!(owner.state(slot, 2), State::Free);
        assert!(matches!(owner.complete(&own), Outcome::Stale), "once only");
    }

    #[test]
    fn a_send_completion_of_an_old_generation_frees_nothing() {
        let (fake, mut owner, slot) = owner(SMALL);
        let old = owner.create_pair(slot).expect("a pair");
        let mut writing = owner.writer(slot).expect("a free send buffer");
        writing.bytes_mut()[..5].copy_from_slice(b"hello");
        assert_eq!(writing.post(5, None), Ok(()));
        let first_send = SMALL.recv;
        assert_eq!(owner.state(slot, first_send), State::Posted(old));
        owner.close(slot);
        let (settled, drained) = hand_over_and_drain(&mut owner, old, Instant::now());
        assert_eq!(settled, settles(0, 1, 2, 0), "its flush frees it");
        assert_eq!(drained, DESTROYED);
        let new = owner.create_pair(slot).expect("a second pair");
        let mut writing = owner.writer(slot).expect("free again after the destroy");
        writing.bytes_mut()[0] = 1;
        assert_eq!(writing.post(1, None), Ok(()));
        assert_eq!(owner.state(slot, first_send), State::Posted(new));
        let id = WorkId {
            generation: old.generation,
            slot,
            buffer: first_send,
        };
        let late = Completion::new(id.pack(), IBV_WC_SUCCESS, old.qp_num, false, 0, None);
        assert!(matches!(owner.complete(&late), Outcome::Stale));
        assert_eq!(owner.state(slot, first_send), State::Posted(new));
        // Its own completion frees it.
        fake.complete_sends(new.qp_num, 1);
        assert_eq!(settle_all(&mut owner), settles(0, 1, 0, 0));
        assert_eq!(owner.state(slot, first_send), State::Free);
    }

    #[test]
    fn a_send_completion_frees_every_send_before_it_on_its_pair() {
        let shape = Shape {
            recv: 1,
            send: 12,
            inline: 64,
        };
        let (fake, mut owner, slot) = owner(shape);
        let pair = owner.create_pair(slot).expect("a pair");
        // With twelve buffers, the first four SENDs ask no completion; then
        // fewer than eight are free and each asks one.
        for _ in 0..6 {
            let writing = owner.writer(slot).expect("free");
            assert_eq!(writing.post(100, None), Ok(()));
        }
        let signaled: Vec<bool> = fake
            .qp(pair.qp_num)
            .send
            .iter()
            .map(|held| held.signaled)
            .collect();
        assert_eq!(signaled, [false, false, false, false, true, true]);
        fake.complete_sends(pair.qp_num, 5);
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 5, 0, 0),
            "one completion frees five"
        );
        let posted = (1..13)
            .filter(|&buffer| owner.state(slot, buffer) == State::Posted(pair))
            .count();
        assert_eq!(posted, 1);
        // SENDs that hold no buffer are covered in order too: two of them,
        // then four data SENDs, of which the fourth asks for a completion.
        for _ in 0..2 {
            assert_eq!(owner.post_small(slot, &[7; 32], Some(1)), Ok(()));
        }
        assert_eq!(
            owner
                .post_small(slot, &[0; 65], None)
                .map_err(|f| f.failed.errno()),
            Err(libc::EMSGSIZE)
        );
        for _ in 0..4 {
            let writing = owner.writer(slot).expect("free");
            assert_eq!(writing.post(100, None), Ok(()));
        }
        let signaled: Vec<bool> = fake
            .qp(pair.qp_num)
            .send
            .iter()
            .map(|held| held.signaled)
            .collect();
        assert_eq!(signaled, [true, false, false, false, false, false, true]);
        fake.complete_sends(pair.qp_num, 7);
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 5, 0, 0),
            "two completions free five"
        );
        assert!((1..13).all(|buffer| owner.state(slot, buffer) == State::Free));
        assert_eq!(fake.held(pair.qp_num), (0, 0));
    }

    #[test]
    fn a_receive_longer_than_its_buffer_is_not_believed() {
        let (_fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        let id = WorkId {
            generation: pair.generation,
            slot,
            buffer: 3,
        };
        let long = Completion::new(
            id.pack(),
            IBV_WC_SUCCESS,
            pair.qp_num,
            true,
            FRAGMENT + 1,
            None,
        );
        assert!(matches!(owner.complete(&long), Outcome::Stale));
        assert_eq!(
            owner.state(slot, 3),
            State::Free,
            "the device is done with it"
        );
        assert_eq!(owner.stats().stale_completions, 1);
    }

    #[test]
    fn a_receive_after_the_close_frees_its_buffer_and_lends_nothing() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        fake.receive(pair.qp_num, b"late");
        owner.close(slot);
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 4, 1, 0),
            "the late receive and three flushes free their buffers; the receive marker"
        );
        assert!((0..4).all(|buffer| owner.state(slot, buffer) == State::Free));
    }

    #[test]
    fn a_post_after_the_close_is_never_made() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        fake.receive(pair.qp_num, b"lent");
        let completion = next(&mut owner);
        let Outcome::Filled(filled) = owner.complete(&completion) else {
            panic!("lent");
        };
        filled.owner.close(slot);
        // The fake stops the test on a post after a marker; none is made.
        assert_eq!(filled.repost(), Ok(false), "freed, not posted");
        assert_eq!(owner.post_receives(slot), Ok(0));
        assert!(owner.writer(slot).is_none());
        assert_eq!(
            owner
                .post_small(slot, b"x", None)
                .map_err(|f| f.failed.errno()),
            Err(libc::EPIPE)
        );
        let now = Instant::now();
        assert_eq!(owner.hand_over(slot, pair.generation, now), Ok(()));
        assert_eq!(
            owner.hand_over(slot, pair.generation, now),
            Ok(()),
            "a second hand-over posts nothing"
        );
        assert_eq!(owner.close(slot), None, "a second close does nothing");
        assert_eq!(calls(&fake, "to_error"), 1);
        assert_eq!(calls(&fake, "recv_marker"), 1);
        assert_eq!(calls(&fake, "send_marker"), 1);
        assert_eq!(
            fake.held(pair.qp_num),
            (4, 1),
            "three receives and the receive marker; the SEND marker"
        );
    }

    #[test]
    fn a_loan_ended_after_the_close_frees_the_buffer() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        fake.receive(pair.qp_num, b"lent");
        let completion = next(&mut owner);
        let buffer = WorkId::unpack(completion.wr_id()).buffer;
        let Outcome::Filled(filled) = owner.complete(&completion) else {
            panic!("lent");
        };
        assert_eq!(filled.bytes(), b"lent");
        filled.owner.close(slot);
        let posts_before = fake.held(pair.qp_num);
        assert_eq!(filled.repost(), Ok(false), "freed, not posted");
        assert_eq!(owner.state(slot, buffer), State::Free);
        assert_eq!(fake.held(pair.qp_num), posts_before);
    }

    #[test]
    fn a_failed_post_frees_only_what_was_not_posted() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        fake.world().faults.recv_fails_at = Some(2);
        let failed = owner.post_receives(slot).expect_err("fails at the third");
        assert_eq!(failed.posted, 2);
        let states: Vec<State> = (0..4).map(|buffer| owner.state(slot, buffer)).collect();
        assert_eq!(
            states,
            [
                State::Posted(pair),
                State::Posted(pair),
                State::Free,
                State::Free
            ]
        );
        assert_eq!(owner.stats().post_failed, 1);
        fake.world().faults.send_fails_at = Some(0);
        let writing = owner.writer(slot).expect("free");
        assert!(writing.post(10, None).is_err());
        assert_eq!(owner.state(slot, SMALL.recv), State::Free);
        assert_eq!(owner.stats().post_failed, 2);
    }

    #[test]
    fn a_post_of_receives_that_fails_after_its_first_eight_keeps_them_posted() {
        let shape = Shape { recv: 12, ..SMALL };
        let (fake, mut owner, slot) = owner(shape);
        let pair = owner.create_pair(slot).expect("a pair");
        fake.world().faults.recv_fails_at = Some(10);
        let failed = owner
            .post_receives(slot)
            .expect_err("fails at the eleventh");
        assert_eq!(
            failed.posted, 10,
            "eight in the first call, two in the next"
        );
        for buffer in 0..shape.recv {
            let state = if buffer < 10 {
                State::Posted(pair)
            } else {
                State::Free
            };
            assert_eq!(owner.state(slot, buffer), state, "buffer {buffer}");
        }
        assert_eq!(owner.stats().post_failed, 1);
        fake.world().faults.recv_fails_at = None;
        assert_eq!(owner.post_receives(slot), Ok(2), "the rest");
        assert_eq!(fake.held(pair.qp_num), (12, 0));
    }

    #[test]
    fn the_teardown_runs_in_order_and_frees_what_was_posted() {
        let (fake, mut owner, slot) = owner(SMALL);
        let _pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        let stats = owner.stop();
        assert_eq!(stats.held_out, 0);
        assert_eq!(
            (stats.past_bound_recv, stats.past_bound_send),
            (0, 0),
            "every receive flushed before the destroy"
        );
        let world = fake.world();
        let order: Vec<&str> = world
            .calls
            .iter()
            .copied()
            .filter(|call| {
                !matches!(
                    *call,
                    "open" | "alloc_pd" | "create_channel" | "create_cq" | "register" | "create_qp"
                )
            })
            .collect();
        assert_eq!(
            order,
            [
                "recv_marker",
                "to_error",
                "send_marker",
                "destroy_qp",
                "destroy_cq",
                "destroy_channel",
                "deregister",
                "deregister",
                "dealloc_pd",
                "close"
            ]
        );
        assert_eq!(world.deregistered, 2);
    }

    #[test]
    fn a_receive_marker_fits_with_every_buffer_posted() {
        // The fake grants exactly the depths asked for, where a device such
        // as rxe rounds them up, and refuses a post beyond them.
        for shape in Shape::LANES.into_iter().chain([SMALL]) {
            let (fake, mut owner, slot) = owner(shape);
            let pair = owner.create_pair(slot).expect("a pair");
            assert_eq!(fake.qp(pair.qp_num).depths, Some(shape.depths()));
            assert_eq!(owner.post_receives(slot), Ok(usize::from(shape.recv)));
            assert_eq!(owner.close(slot), Some(pair));
            assert_eq!(owner.stats().marker_post_failed, 0);
            let depth = shape.depths().recv as usize;
            assert_eq!(fake.held(pair.qp_num), (depth, 0), "the queue is full");
        }
    }

    #[test]
    fn a_send_marker_fits_with_every_data_slot_used() {
        for shape in Shape::LANES.into_iter().chain([SMALL]) {
            let (fake, mut owner, slot) = owner(shape);
            let pair = owner.create_pair(slot).expect("a pair");
            assert_eq!(fake.qp(pair.qp_num).depths, Some(shape.depths()));
            for _ in 0..shape.send {
                let writing = owner.writer(slot).expect("a free send buffer");
                assert_eq!(writing.post(8, None), Ok(()));
            }
            for _ in 0..8 {
                assert_eq!(owner.post_small(slot, b"small", None), Ok(()));
            }
            assert_eq!(
                owner
                    .post_small(slot, b"one more", None)
                    .map_err(|f| f.failed.errno()),
                Err(libc::EAGAIN),
                "eight SENDs besides the buffers' at most"
            );
            owner.close(slot);
            assert_eq!(
                owner.hand_over(slot, pair.generation, Instant::now()),
                Ok(())
            );
            assert_eq!(owner.stats().marker_post_failed, 0);
            let depth = shape.depths().send as usize;
            assert_eq!(depth, usize::from(shape.send) + 8 + 1);
            assert_eq!(fake.held(pair.qp_num), (1, depth), "the queue is full");
        }
    }

    #[test]
    fn a_lent_buffer_holds_off_the_destroy() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        fake.receive(pair.qp_num, b"lent");
        let completion = next(&mut owner);
        let Outcome::Filled(filled) = owner.complete(&completion) else {
            panic!("lent");
        };
        let now = Instant::now();
        filled.owner.close(slot);
        assert_eq!(filled.owner.hand_over(slot, pair.generation, now), Ok(()));
        let mut markers = 0;
        while let Some((_, outcome)) = filled.owner.poll().expect("polls") {
            markers += usize::from(matches!(outcome, Outcome::Marker));
        }
        assert_eq!(markers, 2, "both markers in");
        let waiting = Drained {
            destroyed: 0,
            waiting: 1,
            next: None,
        };
        assert_eq!(filled.owner.drain(now), waiting);
        assert_eq!(
            filled.owner.drain(now + 10 * BOUND),
            waiting,
            "not even past the bound"
        );
        assert_eq!(calls(&fake, "destroy_qp"), 0);
        drop(filled);
        assert_eq!(owner.drain(now), DESTROYED, "once the loan ends");
        assert_eq!(owner.stats().past_bound_recv, 0);
    }

    #[test]
    fn a_loan_never_ended_keeps_its_pair_and_slot() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        fake.receive(pair.qp_num, b"forgotten");
        let completion = next(&mut owner);
        let Outcome::Filled(filled) = owner.complete(&completion) else {
            panic!("lent");
        };
        core::mem::forget(filled);
        let stats = owner.stop();
        assert_eq!(
            calls(&fake, "destroy_qp"),
            0,
            "never destroyed under a loan"
        );
        assert_eq!(calls(&fake, "deregister"), 0, "its regions stay registered");
        // The lent buffer, the pair, and the two regions; then the objects
        // that the pair still uses.
        assert_eq!(stats.held_out, 1 + 1 + 2 + 4);
        assert_eq!(
            fake.world().in_use,
            ["destroy_cq", "destroy_channel", "dealloc_pd", "close"]
        );
    }

    #[test]
    fn no_pair_is_destroyed_before_its_poster_falls_back() {
        let not_handed_over = Drained {
            destroyed: 0,
            waiting: 1,
            next: None,
        };
        let later = Instant::now() + 10 * BOUND;

        {
            // Clean: both markers would be in, but the poster has not handed
            // the pair over.
            let (fake, mut owner, slot) = owner(SMALL);
            let pair = owner.create_pair(slot).expect("a pair");
            assert_eq!(owner.post_receives(slot), Ok(4));
            owner.close(slot);
            assert_eq!(settle_all(&mut owner), settles(0, 4, 1, 0));
            assert_eq!(owner.drain(later), not_handed_over);
            assert_eq!(calls(&fake, "destroy_qp"), 0);
            let (settled, drained) = hand_over_and_drain(&mut owner, pair, Instant::now());
            assert_eq!(settled, settles(0, 0, 1, 0));
            assert_eq!(drained, DESTROYED);
        }
        {
            // The bound: it counts from the hand-over, not from the close.
            let (fake, mut owner, slot) = owner(SMALL);
            fake.world().faults.lose_flushes = true;
            let pair = owner.create_pair(slot).expect("a pair");
            owner.close(slot);
            assert_eq!(owner.drain(later), not_handed_over);
            let handed = Instant::now();
            assert_eq!(owner.hand_over(slot, pair.generation, handed), Ok(()));
            assert_eq!(owner.drain(handed + BOUND / 2).destroyed, 0);
            assert_eq!(owner.drain(handed + BOUND), DESTROYED);
        }
        {
            // A failed receive marker: no wait for markers, but still for the
            // poster.
            let (fake, mut owner, slot) = owner(SMALL);
            fake.world().faults.recv_marker_fails = true;
            let pair = owner.create_pair(slot).expect("a pair");
            owner.close(slot);
            assert_eq!(owner.drain(later), not_handed_over);
            let now = Instant::now();
            assert_eq!(owner.hand_over(slot, pair.generation, now), Ok(()));
            assert_eq!(owner.drain(now), DESTROYED);
        }
        {
            // Stop: the owner hands the pair over itself, before its destroy.
            let (fake, mut owner, slot) = owner(SMALL);
            let _pair = owner.create_pair(slot).expect("a pair");
            owner.close(slot);
            let _ = owner.stop();
            let order: Vec<&str> = fake
                .world()
                .calls
                .iter()
                .copied()
                .filter(|call| matches!(*call, "send_marker" | "destroy_qp"))
                .collect();
            assert_eq!(order, ["send_marker", "destroy_qp"]);
        }
    }

    #[test]
    fn a_buffer_posted_at_the_marker_takes_the_bound_path() {
        {
            // A receive whose flush never came.
            let (fake, mut owner, slot) = owner(SMALL);
            fake.world().faults.lose_recv_flushes = 1;
            let pair = owner.create_pair(slot).expect("a pair");
            assert_eq!(owner.post_receives(slot), Ok(4));
            owner.close(slot);
            let (settled, drained) = hand_over_and_drain(&mut owner, pair, Instant::now());
            assert_eq!(settled, settles(0, 3, 2, 0));
            assert_eq!(drained, DESTROYED);
            assert_eq!(owner.stats().past_bound_recv, 1);
            assert_eq!(owner.state(slot, 0), State::Free, "free once destroyed");
        }
        {
            // SENDs that asked for no completion and arrived: the device is
            // done with them, and no completion says so.
            let shape = Shape::LANES[0];
            let fake = Fake::default();
            let mut owner = Owner::open(fake.clone(), "fake0", 2).expect("opens");
            let slots = [
                owner.add_slot(shape).expect("a slot"),
                owner.add_slot(shape).expect("a slot"),
            ];
            let pairs = slots.map(|slot| owner.create_pair(slot).expect("a pair"));
            for (at, slot) in slots.into_iter().enumerate() {
                let peer = Peer {
                    qp_num: pairs[1 - at].qp_num,
                    psn: 1,
                    mtu: IBV_MTU_1024,
                    route: Route::Lid(1),
                };
                assert_eq!(owner.connect(slot, 1, 1, peer), Ok(()));
            }
            assert_eq!(owner.post_receives(slots[1]), Ok(usize::from(shape.recv)));
            for _ in 0..3 {
                let writing = owner.writer(slots[0]).expect("free");
                assert_eq!(writing.post(8, None), Ok(()));
            }
            assert_eq!(fake.held(pairs[0].qp_num), (0, 0), "all three arrived");
            assert_eq!(settle_all(&mut owner).filled, 3);
            owner.close(slots[0]);
            let (settled, drained) = hand_over_and_drain(&mut owner, pairs[0], Instant::now());
            assert_eq!(settled, settles(0, 0, 2, 0));
            assert_eq!(drained, DESTROYED);
            assert_eq!(
                (owner.stats().past_bound_recv, owner.stats().past_bound_send),
                (0, 3)
            );
            let first_send = shape.recv;
            assert!(
                (first_send..first_send + 3)
                    .all(|buffer| owner.state(slots[0], buffer) == State::Free)
            );
        }
    }

    #[test]
    fn a_failed_move_to_error_takes_the_bound_path() {
        let (fake, mut owner, slot) = owner(SMALL);
        fake.world().faults.error_fails = true;
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        assert_eq!(owner.close(slot), Some(pair));
        assert_eq!(owner.stats().drain_failed, 1);
        assert_eq!(calls(&fake, "recv_marker"), 1, "posted before the move");
        let now = Instant::now();
        assert_eq!(
            owner.drain(now + 10 * BOUND).destroyed,
            0,
            "still the poster's"
        );
        assert_eq!(owner.hand_over(slot, pair.generation, now), Ok(()));
        assert_eq!(
            calls(&fake, "send_marker"),
            0,
            "it would leave as a real SEND"
        );
        assert_eq!(owner.drain(now), DESTROYED, "at once after the hand-over");
        assert_eq!(owner.stats().past_bound_recv, 4);
        assert!((0..4).all(|buffer| owner.state(slot, buffer) == State::Free));
    }

    #[test]
    fn a_failed_marker_post_takes_the_bound_path_after_the_poster() {
        {
            // The SEND marker's post fails: the hand-over says so, and counts.
            let (fake, mut owner, slot) = owner(SMALL);
            fake.world().faults.send_marker_fails = true;
            fake.world().faults.lose_flushes = true;
            let pair = owner.create_pair(slot).expect("a pair");
            assert_eq!(owner.post_receives(slot), Ok(4));
            owner.close(slot);
            let now = Instant::now();
            let failed = owner
                .hand_over(slot, pair.generation, now)
                .expect_err("the marker's post fails");
            assert_eq!(failed.posted, 0);
            assert_eq!(owner.stats().marker_post_failed, 1);
            assert_eq!(owner.drain(now), DESTROYED, "at once after the hand-over");
            assert_eq!(owner.stats().past_bound_recv, 4);
        }
        {
            // The receive marker's post fails at the close.
            let (fake, mut owner, slot) = owner(SMALL);
            fake.world().faults.recv_marker_fails = true;
            fake.world().faults.lose_flushes = true;
            let pair = owner.create_pair(slot).expect("a pair");
            owner.close(slot);
            assert_eq!(owner.stats().marker_post_failed, 1);
            let now = Instant::now();
            assert_eq!(
                owner.drain(now + 10 * BOUND).destroyed,
                0,
                "the poster first"
            );
            assert_eq!(owner.hand_over(slot, pair.generation, now), Ok(()));
            assert_eq!(owner.drain(now), DESTROYED);
        }
    }

    #[test]
    fn a_failed_destroy_keeps_its_buffers_out_of_use() {
        let (fake, mut owner, slot) = owner(SMALL);
        fake.world().faults.destroy_fails = true;
        fake.world().faults.lose_flushes = true;
        let pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        owner.close(slot);
        let now = Instant::now();
        assert_eq!(owner.hand_over(slot, pair.generation, now), Ok(()));
        assert_eq!(owner.drain(now + BOUND), DESTROYED, "tried");
        let stats = owner.stats();
        assert_eq!((stats.destroy_failed, stats.held_out), (1, 4));
        assert_eq!(stats.past_bound_recv, 0, "held out, not freed");
        assert!((0..4).all(|buffer| owner.state(slot, buffer) == State::HeldOut));
        let dead = owner.create_pair(slot);
        assert_eq!(
            dead,
            Err(Refused::DeadSlot { slot }),
            "the slot is not used again"
        );
        assert_eq!(
            dead.expect_err("refused").to_string(),
            "slot 0 makes no more pairs: a destroy of one of its pairs failed, and its buffers \
             are kept out of use"
        );
        assert_eq!(owner.post_receives(slot), Ok(0));
        let stats = owner.stop();
        assert_eq!(calls(&fake, "deregister"), 0, "its regions stay registered");
        // The four buffers, the two regions; then the objects the pair
        // still uses.
        assert_eq!(stats.held_out, 4 + 2 + 4);
        assert_eq!(
            fake.world().in_use,
            ["destroy_cq", "destroy_channel", "dealloc_pd", "close"]
        );
    }

    #[test]
    fn a_failed_deregistration_leaves_the_mapping() {
        let (fake, mut owner, slot) = owner(SMALL);
        fake.world().faults.dereg_fails = true;
        let _pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        let stats = owner.stop();
        assert_eq!((stats.dereg_failed, stats.held_out), (2, 2 + 2));
        let world = fake.world();
        assert_eq!(world.kept.len(), 2, "each region kept with its memory");
        assert_eq!(world.deregistered, 0);
        assert_eq!(world.in_use, ["dealloc_pd", "close"]);
    }

    #[test]
    fn a_drain_that_never_completes_ends_a_second_after_the_hand_over() {
        {
            let (fake, mut owner, slot) = owner(SMALL);
            fake.world().faults.lose_flushes = true;
            let pair = owner.create_pair(slot).expect("a pair");
            assert_eq!(owner.post_receives(slot), Ok(4));
            owner.close(slot);
            let handed = Instant::now();
            assert_eq!(owner.hand_over(slot, pair.generation, handed), Ok(()));
            assert_eq!(settle_all(&mut owner), Settles::default());
            let bound = handed + BOUND;
            let waiting = Drained {
                destroyed: 0,
                waiting: 1,
                next: Some(bound),
            };
            assert_eq!(owner.drain(handed), waiting);
            assert_eq!(owner.drain(bound - Duration::from_nanos(1)), waiting);
            assert_eq!(owner.drain(bound), DESTROYED);
            assert_eq!(owner.stats().past_bound_recv, 4);
            assert!((0..4).all(|buffer| owner.state(slot, buffer) == State::Free));
        }
        {
            // The owner's own drain at its stop ends at the bound too.
            let (fake, mut owner, slot) = owner(SMALL);
            fake.world().faults.lose_flushes = true;
            let _pair = owner.create_pair(slot).expect("a pair");
            assert_eq!(owner.post_receives(slot), Ok(4));
            let started = Instant::now();
            let stats = owner.stop();
            let took = started.elapsed();
            assert!(took >= BOUND, "waited for the bound: {took:?}");
            assert!(took < 5 * BOUND, "and not much past it: {took:?}");
            assert_eq!(stats.past_bound_recv, 4);
            assert_eq!(calls(&fake, "destroy_qp"), 1);
        }
    }

    #[test]
    fn the_self_test_passes_over_a_loopback() {
        let fake = Fake::default();
        let within = Duration::from_secs(1);
        assert_eq!(
            self_test(fake.clone(), "fake0", 1, Route::Lid(1), within),
            Ok(())
        );
        let world = fake.world();
        assert_eq!(world.qps.len(), 2);
        assert!(world.qps.iter().all(|qp| qp.destroyed));
        assert_eq!((world.regions, world.deregistered), (4, 4));
    }

    #[test]
    fn the_self_test_fails_on_bytes_that_arrive_changed() {
        let fake = Fake::default();
        fake.world().faults.corrupt = true;
        let within = Duration::from_secs(1);
        assert_eq!(
            self_test(fake.clone(), "fake0", 1, Route::Lid(1), within),
            Err(SelfTestFailed::Mismatch(48))
        );
        assert_eq!(fake.world().deregistered, 4, "torn down all the same");
    }

    #[test]
    fn the_self_test_fails_on_a_port_that_is_down() {
        let fake = Fake::default();
        fake.world().faults.port_down = true;
        let within = Duration::from_secs(1);
        assert_eq!(
            self_test(fake, "fake0", 1, Route::Lid(1), within),
            Err(SelfTestFailed::PortNotActive(IBV_PORT_DOWN))
        );
    }

    #[test]
    fn the_self_test_ends_in_time_when_nothing_arrives() {
        let fake = Fake::default();
        fake.world().faults.lose_sends = true;
        let within = Duration::from_millis(20);
        assert_eq!(
            self_test(fake, "fake0", 1, Route::Lid(1), within),
            Err(SelfTestFailed::TimedOut)
        );
    }

    #[test]
    fn a_post_that_fails_outside_its_chain_keeps_what_it_may_have_posted() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        let unknown = || fake.world().faults.post_unknown = true;

        // A receive posted again at the end of its loan.
        assert_eq!(owner.post_receives(slot), Ok(4));
        fake.receive(pair.qp_num, b"lent");
        let completion = next(&mut owner);
        let buffer = WorkId::unpack(completion.wr_id()).buffer;
        let Outcome::Filled(filled) = owner.complete(&completion) else {
            panic!("lent");
        };
        unknown();
        assert!(filled.repost().is_err());
        assert_eq!(owner.state(slot, buffer), State::Posted(pair));

        // Both markers: each is believed, and the drain waits for them.
        unknown();
        assert_eq!(owner.close(slot), Some(pair));
        unknown();
        let now = Instant::now();
        assert!(owner.hand_over(slot, pair.generation, now).is_err());
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 4, 2, 0),
            "four flushes and both markers"
        );
        assert_eq!(owner.drain(now), DESTROYED, "proven, before the bound");
        let stats = owner.stats();
        assert_eq!((stats.post_failed, stats.marker_post_failed), (1, 2));
        assert_eq!((stats.past_bound_recv, stats.stale_completions), (0, 0));
    }

    #[test]
    fn a_send_whose_failed_post_may_have_queued_it_closes_its_pair() {
        let (fake, mut owner, slot) = owner(SMALL);
        let first_send = SMALL.recv;
        let now = Instant::now();
        let posted = |result: Result<(), PostFailed>| result.map_err(|failed| failed.posted);

        // A SEND from a buffer that the provider took and failed: the buffer
        // stays posted, nothing more is posted to the pair, and the SEND's
        // flush is its own.
        let first = owner.create_pair(slot).expect("a pair");
        fake.world().faults.post_unknown = true;
        let writing = owner.writer(slot).expect("a free send buffer");
        assert_eq!(posted(writing.post(8, None)), Err(1));
        assert_eq!(
            owner.state(slot, first_send),
            State::Posted(first),
            "the device may hold it"
        );
        assert!(owner.writer(slot).is_none(), "the pair takes no more posts");
        assert_eq!(
            owner
                .post_small(slot, b"small", None)
                .map_err(|failed| failed.failed.errno()),
            Err(libc::EPIPE)
        );
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 1, 1, 0),
            "the receive marker, and the SEND's own flush"
        );
        assert_eq!(owner.state(slot, first_send), State::Free);
        assert_eq!(owner.hand_over(slot, first.generation, now), Ok(()));
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 0, 1, 0),
            "the SEND marker"
        );
        assert_eq!(owner.drain(now), DESTROYED, "proven, before the bound");

        // A SEND inline that the provider took and failed: the same, and its
        // flush is its own, not stale.
        let second = owner.create_pair(slot).expect("a second pair");
        fake.world().faults.post_unknown = true;
        assert_eq!(posted(owner.post_small(slot, b"small", None)), Err(1));
        assert!(owner.writer(slot).is_none(), "the pair takes no more posts");
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 0, 1, 0),
            "the receive marker, and the SEND's own flush"
        );
        assert_eq!(owner.hand_over(slot, second.generation, now), Ok(()));
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 0, 1, 0),
            "the SEND marker"
        );
        assert_eq!(owner.drain(now), DESTROYED, "proven, before the bound");

        // A SEND from a buffer that the provider failed and never took: the
        // pair is closed all the same, its drain is proven without the SEND,
        // and the buffer stays posted until the destroy, which frees it.
        let third = owner.create_pair(slot).expect("a third pair");
        fake.world().faults.post_lost = true;
        let writing = owner.writer(slot).expect("a free send buffer");
        assert_eq!(posted(writing.post(8, None)), Err(1));
        assert_eq!(owner.state(slot, first_send), State::Posted(third));
        assert!(owner.writer(slot).is_none(), "the pair takes no more posts");
        assert_eq!(owner.hand_over(slot, third.generation, now), Ok(()));
        assert_eq!(settle_all(&mut owner), settles(0, 0, 2, 0), "both markers");
        assert_eq!(owner.drain(now), DESTROYED, "proven, before the bound");
        assert_eq!(owner.state(slot, first_send), State::Free);
        let stats = owner.stats();
        assert_eq!(
            (
                stats.post_failed,
                stats.past_bound_send,
                stats.stale_completions
            ),
            (3, 1, 0)
        );
    }

    #[test]
    fn a_destroyed_pairs_queued_completions_hold_off_a_new_generation() {
        let (fake, mut owner, slot) = owner(SMALL);
        let first = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        owner.close(slot);
        // The move to the error state flushed the receives and the marker
        // into the queue, where they stay unpolled; the SEND marker is lost
        // with the pair.
        fake.world().flush();
        let now = Instant::now();
        assert_eq!(owner.hand_over(slot, first.generation, now), Ok(()));
        assert_eq!(owner.drain(now + BOUND), DESTROYED, "at the bound");

        // Up to six of its completions may be queued: four receives and two
        // markers. A second generation fits beside them, not a third.
        let second = owner
            .create_pair(slot)
            .expect("a generation beside what is queued");
        assert_eq!(owner.close(slot), Some(second));
        let requests = SMALL.requests();
        assert_eq!(
            owner.create_pair(slot),
            Err(Refused::NoRoom {
                needed: requests,
                left: 2 * requests - requests - 6,
            })
        );
        assert_eq!(
            owner
                .create_pair(slot)
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("the completion queue has room for 11 more entries, and this needs 17")
        );
        // Once a poll has emptied the queue, nothing of the first is left.
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 0, 1, 5),
            "the first's five, stale; the second's receive marker"
        );
        let third = owner.create_pair(slot).expect("room again");
        assert_eq!(third.generation, 3);
    }

    #[test]
    fn a_destroyed_pairs_completions_once_all_polled_hold_nothing() {
        let (fake, mut owner, slot) = owner(SMALL);
        let first = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        let writing = owner.writer(slot).expect("a free send buffer");
        assert_eq!(writing.post(8, None), Ok(()));
        owner.close(slot);
        let now = Instant::now();
        assert_eq!(owner.hand_over(slot, first.generation, now), Ok(()));
        // All seven of its requests are flushed into the queue (four
        // receives, a SEND and both markers), and the pair is destroyed at
        // its bound before any of them is polled.
        fake.world().flush();
        assert_eq!(owner.drain(now + BOUND), DESTROYED, "at the bound");
        let second = owner
            .create_pair(slot)
            .expect("a generation beside what is queued");
        assert_eq!(owner.close(slot), Some(second));
        // Each completion is taken one at a time, so that no poll empties the
        // queue before the last, and
        // each one taken gives back its room.
        let requests = SMALL.requests();
        for left in (0..7).rev() {
            let completion = next(&mut owner);
            assert_eq!(completion.qp_num(), first.qp_num);
            assert!(matches!(owner.complete(&completion), Outcome::Stale));
            if left > 0 {
                assert_eq!(
                    owner.create_pair(slot),
                    Err(Refused::NoRoom {
                        needed: requests,
                        left: requests - left,
                    }),
                    "{left} still queued"
                );
            }
        }
        let third = owner
            .create_pair(slot)
            .expect("nothing of the first is left in the queue");
        assert_eq!(third.generation, 3);
    }

    #[test]
    fn a_poll_that_takes_fewer_completions_than_it_asks_for_frees_a_destroyed_pairs_room() {
        let (fake, mut owner, slot) = owner(SMALL);
        let first = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        owner.close(slot);
        fake.world().flush();
        let now = Instant::now();
        assert_eq!(owner.hand_over(slot, first.generation, now), Ok(()));
        assert_eq!(owner.drain(now + BOUND), DESTROYED, "at the bound");
        let second = owner
            .create_pair(slot)
            .expect("a generation beside what is queued");
        assert_eq!(owner.close(slot), Some(second));
        assert!(matches!(
            owner.create_pair(slot),
            Err(Refused::NoRoom { .. })
        ));
        // One poll takes the queue's six completions into the owner's batch,
        // fewer than the batch holds: the queue is empty, and the room the
        // destroyed pair held is free while five of them are yet to be
        // settled.
        let polled = owner
            .poll()
            .expect("polls")
            .map(|(completion, _)| completion.qp_num());
        assert_eq!(polled, Some(first.qp_num));
        let third = owner.create_pair(slot).expect("room again");
        assert_eq!(third.generation, 3);
        assert_eq!(
            settle_all(&mut owner),
            settles(0, 0, 1, 4),
            "the first's four left, stale; the second's receive marker"
        );
    }

    #[test]
    fn a_poll_that_emptied_the_queue_before_a_destroy_frees_none_of_the_destroyed_pairs_room() {
        let (fake, mut owner, slot) = owner(SMALL);
        let first = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        // A poll that finds the queue empty, before the close: the fake's
        // poll flushes a pair in the error state first.
        assert!(owner.poll().expect("polls").is_none(), "nothing completed");
        owner.close(slot);
        fake.world().flush();
        let now = Instant::now();
        assert_eq!(owner.hand_over(slot, first.generation, now), Ok(()));
        assert_eq!(owner.drain(now + BOUND), DESTROYED, "at the bound");
        // Its six completions are still queued, and no poll has run since
        // the destroy: their room is held.
        let second = owner
            .create_pair(slot)
            .expect("a generation beside what is queued");
        assert_eq!(owner.close(slot), Some(second));
        let requests = SMALL.requests();
        assert_eq!(
            owner.create_pair(slot),
            Err(Refused::NoRoom {
                needed: requests,
                left: 2 * requests - requests - 6,
            })
        );
    }

    #[test]
    fn a_pairs_sends_at_full_depth_fit_the_room_made_for_them_with_the_pair() {
        let (_fake, mut owner, slot) = owner(SMALL);
        owner.create_pair(slot).expect("a pair");
        let sends = |owner: &Owner<Fake>| {
            let pair = &owner.slots[usize::from(slot)].pairs[0];
            (pair.sends.len(), pair.sends.capacity())
        };
        let (_, made) = sends(&owner);
        for _ in 0..SMALL.send {
            let writing = owner.writer(slot).expect("a free send buffer");
            assert_eq!(writing.post(8, None), Ok(()));
        }
        let refused = loop {
            if let Err(refused) = owner.post_small(slot, b"small", None) {
                break refused;
            }
        };
        assert_eq!(refused.failed.errno(), libc::EAGAIN, "{refused:?}");
        assert!(owner.writer(slot).is_none(), "no room for another SEND");
        assert_eq!(
            sends(&owner),
            (usize::from(SMALL.send) + OTHER_SENDS as usize, made),
            "every SEND the pair takes, and nothing grown"
        );
    }

    #[test]
    fn a_send_buffer_freed_by_its_completion_is_taken_again() {
        let (fake, mut owner, slot) = owner(SMALL);
        let pair = owner.create_pair(slot).expect("a pair");
        for _ in 0..SMALL.send {
            let writing = owner.writer(slot).expect("a free send buffer");
            assert_eq!(writing.post(8, None), Ok(()));
        }
        assert!(owner.writer(slot).is_none(), "every send buffer is posted");
        fake.complete_sends(pair.qp_num, 1);
        assert_eq!(settle_all(&mut owner), settles(0, 1, 0, 0));
        let writing = owner.writer(slot).expect("the buffer its completion freed");
        assert_eq!(writing.buffer, SMALL.recv);
    }

    #[test]
    fn a_slot_the_completion_queue_has_no_room_for_is_refused() {
        let mut one_peer = Owner::open(Fake::default(), "fake0", 1).expect("opens");
        for shape in Shape::LANES {
            one_peer.add_slot(shape).expect("a lane of the one peer");
        }
        assert_eq!(
            one_peer.add_slot(SMALL),
            Err(Refused::NoRoom {
                needed: 2 * SMALL.requests(),
                left: 0,
            })
        );
    }

    #[test]
    fn a_slot_past_the_last_slot_number_is_refused_with_the_most_an_owner_holds() {
        let (_fake, mut owner, first) = owner(SMALL);
        assert_eq!(first, 0);
        // Slots with no regions stand in for the others: the numbers run
        // out before the completion queue's room is asked about.
        let filler = || Slot {
            pairs: Vec::new(),
            gone: Vec::new(),
            shape: SMALL,
            recv: None,
            send: None,
            states: Vec::new(),
            free: Vec::new(),
            made: 0,
            dead: false,
        };
        owner.slots.resize_with(usize::from(u16::MAX) - 1, filler);
        assert_eq!(owner.add_slot(SMALL), Ok(u16::MAX - 1), "the last number");
        let refused = owner.add_slot(SMALL);
        assert_eq!(refused, Err(Refused::NoSlot { most: u16::MAX }));
        assert_eq!(
            refused.expect_err("refused").to_string(),
            "an owner holds at most 65535 slots, and this one has them all"
        );
        assert_eq!(owner.slots.len(), usize::from(u16::MAX));
        // The stand-ins go before the teardown, which reaches each slot by
        // its index: under Miri each index borrows the whole table, so a
        // walk of 65,535 slots would take hours. The two slots with regions
        // stay, and are torn down.
        owner.slots.drain(1..usize::from(u16::MAX - 1));
        assert_eq!(owner.slots.len(), 2);
    }

    #[test]
    fn a_slot_that_made_the_pair_of_its_last_generation_makes_no_more() {
        let (_fake, mut owner, slot) = owner(SMALL);
        owner.slots[usize::from(slot)].made = u32::MAX - 1;
        let last = owner.create_pair(slot).expect("the last generation's pair");
        assert_eq!(last.generation, u32::MAX);
        owner.close(slot);
        let refused = owner.create_pair(slot);
        assert_eq!(
            refused,
            Err(Refused::NoGeneration {
                slot,
                last: u32::MAX
            })
        );
        assert_eq!(
            refused.expect_err("refused").to_string(),
            "slot 0 has made the pair of its last generation, 4294967295"
        );
    }

    #[test]
    fn a_shape_a_slot_cannot_have_is_refused_with_what_was_wrong_with_it() {
        let (_fake, mut owner, _) = owner(SMALL);
        let most = u32::from(SEND_MARKER) - 1;
        let refused: Vec<_> = [
            Shape { recv: 0, ..SMALL },
            Shape { send: 0, ..SMALL },
            Shape {
                recv: 0x8000,
                send: 0x7FFD,
                inline: 64,
            },
        ]
        .into_iter()
        .map(|shape| owner.add_slot(shape))
        .collect();
        assert_eq!(
            refused,
            [
                Err(Refused::BadShape {
                    recv: 0,
                    send: 3,
                    most,
                }),
                Err(Refused::BadShape {
                    recv: 4,
                    send: 0,
                    most,
                }),
                Err(Refused::BadShape {
                    recv: 0x8000,
                    send: 0x7FFD,
                    most,
                }),
            ]
        );
        let said: Vec<_> = refused
            .iter()
            .filter_map(|refused| refused.as_ref().err().map(ToString::to_string))
            .collect();
        assert_eq!(
            said,
            [
                "a slot needs a receive buffer, and this shape has none",
                "a slot needs a send buffer, and this shape has none",
                "a slot holds at most 65532 buffers, and this shape has 65533",
            ]
        );
        assert_eq!(
            owner.add_slot(SMALL),
            Ok(1),
            "a refused shape takes no slot"
        );
    }

    #[test]
    fn a_panic_in_the_teardown_drops_the_pairs_before_their_regions() {
        let (fake, mut owner, slot) = owner(SMALL);
        let _pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        fake.world().faults.panic_at_error = true;
        dropped();
        let unwound = panic::catch_unwind(AssertUnwindSafe(move || drop(owner)));
        assert!(unwound.is_err(), "the teardown panicked");
        assert_eq!(dropped(), ["pair", "region", "region"]);
    }

    #[test]
    fn a_send_takes_its_buffer_in_steps_that_do_not_grow_with_the_slot() {
        let steps_of = |send| {
            let shape = Shape {
                recv: 1,
                send,
                inline: 64,
            };
            let (_fake, mut owner, slot) = owner(shape);
            owner.create_pair(slot).expect("a pair");
            for _ in 0..2 {
                let writing = owner.writer(slot).expect("a free send buffer");
                assert_eq!(writing.post(8, None), Ok(()));
            }
            steps();
            let writing = owner.writer(slot).expect("a free send buffer");
            assert_eq!(writing.post(8, None), Ok(()));
            assert_eq!(owner.post_small(slot, b"small", None), Ok(()));
            steps()
        };
        let (few, many) = (steps_of(3), steps_of(300));
        assert_eq!(few, many, "{few} steps with 3 buffers, {many} with 300");
        assert!(few <= 2, "{few} steps");
    }

    #[test]
    fn a_send_that_reaches_the_receive_marker_first_ends_it_all_the_same() {
        let fake = Fake::default();
        let mut owner = Owner::open(fake.clone(), "fake0", 2).expect("opens");
        let slots = [
            owner.add_slot(SMALL).expect("a slot"),
            owner.add_slot(SMALL).expect("a slot"),
        ];
        let pairs = slots.map(|slot| owner.create_pair(slot).expect("a pair"));
        for (at, slot) in slots.into_iter().enumerate() {
            let peer = Peer {
                qp_num: pairs[1 - at].qp_num,
                psn: 1,
                mtu: IBV_MTU_1024,
                route: Route::Lid(1),
            };
            assert_eq!(owner.connect(slot, 1, 1, peer), Ok(()));
        }
        // A SEND on its way from the first pair; the second posts no
        // receive, and closes: its receive marker is posted, and the SEND
        // reaches it before the move to the error state.
        fake.world().faults.lose_sends = true;
        let writing = owner.writer(slots[0]).expect("a free send buffer");
        assert_eq!(writing.post(8, None), Ok(()));
        fake.world().faults.arrive_at_error = true;
        assert_eq!(owner.close(slots[1]), Some(pairs[1]));
        fake.world().faults.arrive_at_error = false;
        let mut marker = None;
        let mut freed = None;
        while let Some((completion, outcome)) = owner.poll().expect("polls") {
            match outcome {
                Outcome::Marker => marker = Some(completion.status()),
                Outcome::Freed(count) => freed = Some((completion.status(), count)),
                other => panic!("{completion:?}: {other:?}"),
            }
        }
        assert_eq!(
            marker,
            Some(IBV_WC_LOC_LEN_ERR),
            "the marker ends in error, its completion all the same"
        );
        assert_eq!(freed, Some((REM_INV_REQ_ERR, 1)), "the SEND fails");
        assert_eq!(owner.state(slots[0], SMALL.recv), State::Free);
        let now = Instant::now();
        let (settled, drained) = hand_over_and_drain(&mut owner, pairs[1], now);
        assert_eq!(settled, settles(0, 0, 1, 0), "the SEND marker");
        assert_eq!(drained, DESTROYED, "proven, before the bound");
        assert_eq!(owner.stats().stale_completions, 0);
    }
}
