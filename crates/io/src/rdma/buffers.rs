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
//! # The geometry
//!
//! A pair's receive queue is made for `R` + 1 requests and its send queue
//! for `B` + 9 ([`Shape::depths`]): `B` data SENDs, 8 others (credit-only
//! fragments, probes and answers, posted with [`Owner::post_small`]), and one
//! place that only the drain's marker uses. The completion queue holds two
//! generations of every pair of every peer ([`cq_entries`]).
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

/// The buffer field of the drain's markers, which carry no buffer.
pub const MARKER: u16 = 0xFFFF;

/// The buffer field of a SEND whose bytes go inline and that holds no
/// buffer ([`Owner::post_small`]).
pub const NO_BUFFER: u16 = 0xFFFE;

/// SENDs other than data that a pair's send queue has room for.
pub const OTHER_SENDS: u32 = 8;

/// A SEND asks for a completion at least this often, and every SEND does
/// once fewer than this many send buffers are free.
pub const SIGNAL_EVERY: u32 = 8;

/// Locked memory allowed for the provider's own queues for each peer, in
/// KiB.
pub const PROVIDER_KIB: u64 = 64;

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
    /// [`MARKER`] or [`NO_BUFFER`].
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
    /// Posted to a pair whose destroy failed: out of use for the life of
    /// the process.
    HeldOut,
}

/// Counts of what the buffers refused and what failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Completions that named no current posting, dropped.
    pub stale_completions: u64,
    /// Posts that failed; their requests from the failed one on were not
    /// posted.
    pub post_failed: u64,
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
}

/// One traffic lane of one peer: its buffers and its pairs.
struct Slot<V: Verbs> {
    shape: Shape,
    recv: Option<V::Region>,
    send: Option<V::Region>,
    /// The receive buffers' states, then the send buffers'.
    states: Vec<State>,
    /// The last generation made.
    made: u32,
    /// The pairs that hold requests, the newest last.
    pairs: Vec<Pair<V>>,
    /// A destroy failed: the slot is never used again.
    dead: bool,
}

impl<V: Verbs> Slot<V> {
    /// The newest pair, while it takes posts.
    fn open_pair(&self) -> Option<&Pair<V>> {
        self.pairs.last().filter(|pair| pair.open)
    }

    fn free_sends(&self) -> usize {
        self.states[usize::from(self.shape.recv)..]
            .iter()
            .filter(|state| **state == State::Free)
            .count()
    }

    /// Frees every buffer still posted to `posting`, as after its pair's
    /// destroy has returned; how many receive and send buffers.
    fn free_posted(&mut self, posting: Posting) -> (u64, u64) {
        let recv = usize::from(self.shape.recv);
        let mut freed = (0, 0);
        for (index, state) in self.states.iter_mut().enumerate() {
            if *state == State::Posted(posting) {
                *state = State::Free;
                if index < recv {
                    freed.0 += 1;
                } else {
                    freed.1 += 1;
                }
            }
        }
        freed
    }
}

/// What a completion came to.
pub enum Outcome<'o, V: Verbs> {
    /// A receive buffer's bytes, lent.
    Filled(Filled<'o, V>),
    /// It freed this many buffers.
    Freed(usize),
    /// It named no current posting, and was dropped.
    Stale,
}

impl<V: Verbs> fmt::Debug for Outcome<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Filled(filled) => write!(f, "Filled({} bytes)", filled.len),
            Self::Freed(count) => write!(f, "Freed({count})"),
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
    Stale,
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
    /// Completions polled and not yet settled: `batch[taken..polled]`.
    batch: [Completion; BATCH],
    taken: usize,
    polled: usize,
}

/// Completions polled from the provider at once.
const BATCH: usize = 16;

impl<V: Verbs> Owner<V> {
    /// Opens `device` and makes the node's protection domain, completion
    /// channel and completion queue, sized for `max_peers`.
    pub fn open(verbs: V, device: &str, max_peers: u16) -> Result<Self, Refused> {
        let context = verbs.open(device)?;
        let pd = verbs.alloc_pd(&context)?;
        let channel = verbs.create_channel(&context)?;
        let cq = verbs.create_cq(&context, &channel, cq_entries(max_peers))?;
        Ok(Self {
            verbs,
            slots: Vec::new(),
            cq: Some(cq),
            channel: Some(channel),
            pd: Some(pd),
            context: Some(context),
            stats: Stats::default(),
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

    /// Makes a slot: its buffers in two regions, all `Free`. Returns its
    /// number.
    pub fn add_slot(&mut self, shape: Shape) -> Result<u16, Refused> {
        let slot = u16::try_from(self.slots.len())
            .ok()
            .filter(|slot| *slot < u16::MAX)
            .ok_or(Refused::Failed(Failed::new("a slot", libc::ENOSPC)))?;
        assert!(
            shape.recv > 0 && shape.send > 0 && shape.buffers() < usize::from(NO_BUFFER),
            "a slot has receive and send buffers, fewer than the reserved numbers"
        );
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
        self.slots.push(Slot {
            shape,
            recv: Some(recv),
            send: Some(send),
            states: vec![State::Free; shape.buffers()],
            made: 0,
            pairs: Vec::new(),
            dead: false,
        });
        Ok(slot)
    }

    /// The state of a buffer of a slot: receive buffers first, then send
    /// buffers.
    pub fn state(&self, slot: u16, buffer: u16) -> State {
        self.slots[usize::from(slot)].states[usize::from(buffer)]
    }

    /// Makes the slot's next pair, of the next generation, which takes
    /// posts. The slot's previous pair must have been closed.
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
            return Err(Refused::Failed(Failed::new("a pair", libc::EIO)));
        }
        if entry.open_pair().is_some() {
            return Err(Refused::Failed(Failed::new("a pair", libc::EBUSY)));
        }
        let generation = entry
            .made
            .checked_add(1)
            .ok_or(Refused::Failed(Failed::new("a pair", libc::ENOSPC)))?;
        let qp = self.verbs.create_qp(pd, cq, entry.shape.depths())?;
        entry.made = generation;
        let posting = Posting {
            slot,
            generation,
            qp_num: self.verbs.qp_num(&qp),
        };
        entry.pairs.push(Pair {
            qp,
            posting,
            open: true,
            sends: VecDeque::new(),
            since_signal: 0,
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
    /// while that pair takes posts. Returns how many were posted. On a
    /// failure those before the failed request stay posted and the rest
    /// stay `Free`.
    pub fn post_receives(&mut self, slot: u16) -> Result<usize, PostFailed> {
        let entry = &mut self.slots[usize::from(slot)];
        let Some(pair) = entry.open_pair() else {
            return Ok(0);
        };
        let posting = pair.posting;
        let region = entry
            .recv
            .as_ref()
            .expect("a slot's regions live while it has pairs");
        let free: Vec<u16> = (0..entry.shape.recv)
            .filter(|&buffer| entry.states[usize::from(buffer)] == State::Free)
            .collect();
        let requests: Vec<RecvRequest<'_>> = free
            .iter()
            .map(|&buffer| receive_request(region, posting, buffer))
            .collect();
        let result = self.verbs.post_recv(&pair.qp, &requests);
        drop(requests);
        let posted = match result {
            Ok(()) => free.len(),
            Err(failed) => failed.posted,
        };
        for &buffer in &free[..posted] {
            entry.states[usize::from(buffer)] = State::Posted(posting);
        }
        match result {
            Ok(()) => Ok(posted),
            Err(failed) => {
                self.stats.post_failed += 1;
                Err(failed)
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
        let first = entry.shape.recv;
        let buffer = (first..first + entry.shape.send)
            .find(|&buffer| entry.states[usize::from(buffer)] == State::Free)?;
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
    /// take posts (`EPIPE`).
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
        let free = entry.free_sends();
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
        match self.verbs.post_send(&pair.qp, &[request]) {
            Ok(()) => {
                pair.sends.push_back(Sent {
                    buffer: NO_BUFFER,
                    signaled,
                });
                Ok(())
            }
            Err(failed) => {
                self.stats.post_failed += 1;
                Err(failed)
            }
        }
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
            pairs,
            ..
        } = entry;
        let Some(pair) = pairs
            .iter_mut()
            .find(|pair| pair.posting.generation == id.generation)
        else {
            return Settled::Stale;
        };
        if pair.posting.qp_num != completion.qp_num() {
            return Settled::Stale;
        }
        let posting = pair.posting;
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
        match self.verbs.post_recv(&pair.qp, &[request]) {
            Ok(()) => {
                entry.states[index] = State::Posted(posting);
                Ok(true)
            }
            Err(failed) => {
                self.stats.post_failed += 1;
                Err(failed)
            }
        }
    }

    /// Closes the slot's newest pair: from now on nothing more is posted to
    /// it, and its receive completions free their buffers.
    pub fn close(&mut self, slot: u16) {
        if let Some(pair) = self.slots[usize::from(slot)].pairs.last_mut() {
            pair.open = false;
        }
    }

    /// Destroys the closed pair of `generation` of the slot. Once the
    /// destroy has returned, its buffers still posted are `Free`; if it
    /// fails, they are held out for the life of the process and the slot is
    /// never used again. Returns how many receive and send buffers were
    /// still posted.
    pub fn destroy_pair(&mut self, slot: u16, generation: u32) -> Result<(u64, u64), Kept> {
        let entry = &mut self.slots[usize::from(slot)];
        let at = entry
            .pairs
            .iter()
            .position(|pair| pair.posting.generation == generation && !pair.open)
            .expect("only a closed pair of the slot is destroyed");
        let pair = entry.pairs.remove(at);
        let posting = pair.posting;
        match self.verbs.destroy_qp(pair.qp) {
            Ok(()) => Ok(entry.free_posted(posting)),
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
        let Some(context) = self.context.take() else {
            return;
        };
        // 1. The queue pairs.
        for slot in 0..self.slots.len() {
            let generations: Vec<u32> = self.slots[slot]
                .pairs
                .iter()
                .map(|pair| pair.posting.generation)
                .collect();
            let slot = slot as u16;
            for generation in generations {
                self.close_generation(slot, generation);
                let _ = self.destroy_pair(slot, generation);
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
        self.keep_if_failed(self.verbs.close(context));
    }

    fn close_generation(&mut self, slot: u16, generation: u32) {
        if let Some(pair) = self.slots[usize::from(slot)]
            .pairs
            .iter_mut()
            .find(|pair| pair.posting.generation == generation)
        {
            pair.open = false;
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
        // it, so neither goes while the slice lives. The NIC writes this
        // buffer only while it is posted. This completion names the buffer's
        // current posting and was returned by the provider's `poll_cq`,
        // whose own read barrier orders the device's writes to the buffer
        // before the completion is read; a Rust fence would order nothing
        // the device does. The buffer is not posted again until this loan
        // ends.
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
        // borrows the owner that holds the region. The buffer is `Free`: it
        // is not posted, so the device neither reads nor writes it, and no
        // other slice of it exists, since a slice of a buffer is made only
        // through a value that borrows the owner mutably.
        unsafe { slice::from_raw_parts_mut(at.as_ptr(), FRAGMENT as usize) }
    }

    /// Posts the first `len` bytes as a SEND, with an immediate value if
    /// given, to the slot's newest pair. On failure the buffer stays `Free`.
    pub fn post(self, len: u32, immediate: Option<u32>) -> Result<(), PostFailed> {
        assert!(len <= FRAGMENT, "a SEND fits its buffer");
        let owner = self.owner;
        let entry = &mut owner.slots[usize::from(self.slot)];
        let free = entry.free_sends() - 1;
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
        match owner.verbs.post_send(&pair.qp, &[request]) {
            Ok(()) => {
                pair.sends.push_back(Sent {
                    buffer: self.buffer,
                    signaled,
                });
                entry.states[usize::from(self.buffer)] = State::Posted(pair.posting);
                Ok(())
            }
            Err(failed) => {
                owner.stats.post_failed += 1;
                Err(failed)
            }
        }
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
    use std::rc::Rc;

    use std::time::Duration;

    use super::super::sys::{IBV_MTU_1024, IBV_PORT_ACTIVE, IBV_WC_SUCCESS, IBV_WC_WR_FLUSH_ERR};

    /// `IBV_PORT_DOWN`, the state of a port with no link.
    const IBV_PORT_DOWN: u32 = 1;
    use super::super::verbs::{
        Access, AsyncEvent, Change, Completion, Depths, DeviceFacts, Failed, Gid, Kept, LinkLayer,
        Memory, PortFacts, PostFailed, QpFacts, RecvRequest, Refused, Registered, Route,
        SendRequest, Verbs, sealed,
    };
    use super::{
        FRAGMENT, MARKER, NO_BUFFER, Outcome, Owner, Posting, SelfTestFailed, Shape, State, WorkId,
        check_memlock, cq_entries, memlock_needed_kib, parse_memlock, self_test,
    };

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
    }

    /// Faults a test asks of the fake.
    #[derive(Debug, Default)]
    pub(crate) struct Faults {
        /// A post of receives fails at this request of the call.
        pub(crate) recv_fails_at: Option<usize>,
        /// A post of SENDs fails at this request of the call.
        pub(crate) send_fails_at: Option<usize>,
        /// The move to the error state fails.
        pub(crate) error_fails: bool,
        /// A marker's post fails.
        pub(crate) marker_fails: bool,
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
        /// Every call, in order, by name.
        pub(crate) calls: Vec<&'static str>,
    }

    /// The fake seam: it grants exactly the depths asked for, refuses a
    /// post beyond them as a provider does, and stops the test on a post
    /// after a queue's marker or after its pair's destroy.
    #[derive(Clone, Default)]
    pub(crate) struct Fake(pub(crate) Rc<RefCell<World>>);

    impl sealed::Sealed for Fake {}

    #[derive(Debug)]
    pub(crate) struct Object;

    pub(crate) struct FakeRegion {
        memory: Memory,
        lkey: u32,
    }

    impl Registered for FakeRegion {
        fn memory(&self) -> &Memory {
            &self.memory
        }

        fn lkey(&self) -> u32 {
            self.lkey
        }
    }

    #[derive(Debug)]
    pub(crate) struct Pair(u32);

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
                memory,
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
            if matches!(change, Change::Error) && self.world().faults.error_fails {
                return Err(failed("ibv_modify_qp"));
            }
            let mut fake = self.qp(qp.0);
            match *change {
                Change::ReadyToReceive { remote_qp, .. } => fake.peer = Some(remote_qp),
                Change::ReadyToSend { .. } => fake.ready = true,
                Change::Error => fake.ready = false,
                Change::Init { .. } => {}
            }
            Ok(())
        }

        fn query_qp(&self, _: &Pair) -> Result<QpFacts, Failed> {
            Err(failed("ibv_query_qp"))
        }

        fn post_recv(&self, qp: &Pair, requests: &[RecvRequest<'_>]) -> Result<(), PostFailed> {
            let fails_at = self.world().faults.recv_fails_at;
            let marker_fails = self.world().faults.marker_fails;
            let mut fake = self.qp(qp.0);
            assert!(!fake.destroyed, "a receive posted after the destroy");
            for (index, request) in requests.iter().enumerate() {
                assert!(!fake.recv_marker, "a receive posted after the marker");
                let marker = request.span().is_none();
                let room = fake.depths.expect("made").recv as usize;
                if fails_at == Some(index) || fake.recv.len() == room || (marker && marker_fails) {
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
            Ok(())
        }

        fn post_send(&self, qp: &Pair, requests: &[SendRequest<'_>]) -> Result<(), PostFailed> {
            let (fails_at, marker_fails, lose_sends) = {
                let faults = &self.world().faults;
                (faults.send_fails_at, faults.marker_fails, faults.lose_sends)
            };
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
            Ok(())
        }

        fn poll(&self, _: &Object, out: &mut [Completion]) -> Result<usize, Failed> {
            let mut world = self.world();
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
            self.world().calls.push("destroy_cq");
            Ok(())
        }

        fn destroy_channel(&self, _: Object) -> Result<(), Kept> {
            self.world().calls.push("destroy_channel");
            Ok(())
        }

        fn deregister(&self, region: FakeRegion) -> Result<Memory, Kept> {
            let mut world = self.world();
            world.calls.push("deregister");
            if world.faults.dereg_fails {
                world.kept.push(region);
                return Err(Kept::Failed(failed("ibv_dereg_mr")));
            }
            world.deregistered += 1;
            Ok(region.memory)
        }

        fn dealloc_pd(&self, _: Object) -> Result<(), Kept> {
            self.world().calls.push("dealloc_pd");
            Ok(())
        }

        fn close(&self, _: Object) -> Result<(), Kept> {
            self.world().calls.push("close");
            Ok(())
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

    /// Polls every completion the fake holds, settling each; how many of
    /// each outcome, lent buffers' loans ended by dropping.
    pub(crate) fn settle_all(owner: &mut Owner<Fake>) -> (usize, usize, usize) {
        let mut counts = (0, 0, 0);
        while let Some((_, outcome)) = owner.poll().expect("polls") {
            match outcome {
                Outcome::Filled(_) => counts.0 += 1,
                Outcome::Freed(freed) => counts.1 += freed,
                Outcome::Stale => counts.2 += 1,
            }
        }
        counts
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
            buffer: MARKER,
        };
        assert_eq!(WorkId::unpack(marker.pack()).buffer, 0xFFFF);
        assert_eq!(NO_BUFFER, 0xFFFE);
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
        let (fake, owner, _) = owner(SMALL);
        assert_eq!(fake.world().cq_entries, 2 * 372);
        drop(owner);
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

    fn owner_state_while_lent(filled: &super::Filled<'_, Fake>) -> State {
        filled.owner.slots[usize::from(filled.slot)].states[usize::from(filled.buffer)]
    }

    /// Two generations of one slot: the first closed, destroyed with its
    /// buffers posted, then a second made and posted.
    fn two_generations() -> (Fake, Owner<Fake>, u16, Posting, Posting) {
        let (fake, mut owner, slot) = owner(SMALL);
        let old = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        owner.close(slot);
        assert_eq!(owner.destroy_pair(slot, old.generation), Ok((4, 0)));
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
        assert_eq!(owner.destroy_pair(slot, old.generation), Ok((0, 1)));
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
        assert_eq!(settle_all(&mut owner), (0, 1, 0));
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
            (0, 5, 0),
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
            (0, 5, 0),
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
        assert_eq!(settle_all(&mut owner), (0, 1, 0));
        assert_eq!(
            owner.post_receives(slot),
            Ok(0),
            "nothing is posted to a closed pair"
        );
        assert!(owner.writer(slot).is_none());
        assert_eq!(
            owner
                .post_small(slot, b"x", None)
                .map_err(|f| f.failed.errno()),
            Err(libc::EPIPE)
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
        let posts_before = fake.held(pair.qp_num);
        filled.owner.close(slot);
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
    fn the_teardown_runs_in_order_and_frees_what_was_posted() {
        let (fake, mut owner, slot) = owner(SMALL);
        let _pair = owner.create_pair(slot).expect("a pair");
        assert_eq!(owner.post_receives(slot), Ok(4));
        let stats = owner.stop();
        assert_eq!(stats.held_out, 0);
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
}
