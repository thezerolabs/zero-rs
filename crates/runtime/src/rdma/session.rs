//! RDMA sessions, credits, atomic hand-over state machine, receive lock,
//! single-poster lane sender over three class queues, and completion poller.
//!
//! # Hand-over state word
//!
//! Each session owns one atomic state word ([`SessionState`]) that moves only
//! forward through compare-and-swap transitions:
//!
//! `SettingUp -> Up -> Closed -> Resend | TimedOut -> Done`, and
//! `SettingUp -> Closed`.
//!
//! # Single placer and single poster
//!
//! For each peer, one [`PeerSender`] consumes all three [`ClassQueues`]
//! (`Protocol`, `Control`, `Bulk`), owns each lane's [`Transport`], writes
//! `Switch` directly after that lane's last TCP message, and posts every SEND
//! on every lane's queue pair (data, credit-only, probe, and probe answer)
//! using that lane's single monotonic `SendCounter`.
//!
//! # Single list membership
//!
//! A message taken from a class queue enters `pending` while zero of its bytes
//! have been posted. The moment its first byte is packed and posted into a
//! fragment, it leaves `pending`, takes its sequential message number, and
//! enters `resend`. A partially posted message is tracked only by an offset
//! inside the tail of `resend` and never enters `held` on fallback.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError, Weak};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_base::Rng;
use zr_io::rdma::buffers::{
    MIN_RNR_TIMER, Outcome, Owner, Posting, RETRY_COUNT, RNR_RETRY, Shape, State as BufferState,
    WorkId,
};
use zr_io::rdma::frame::{
    AAD_LEN, CREDIT_MASK, Cursor, EPOCH_FRAGMENTS, FrameError, Lane, MESSAGE_LEN_PREFIX, Parsed,
    Reader, Refused as SealRefused, SEALED_OVERHEAD, Seal, TAG_LEN, Writer, max_payload,
    min_fragment_len, sender_of,
};
use zr_io::rdma::verbs::{About, AsyncEvent, Change, LinkLayer, Route, Verbs};

use super::control::{
    AcceptFrame, ControlError, ControlFrame, Decoded, LaneEndpoint, MAX_PING_PAYLOAD, NODE_FRAME,
    NoReason, OfferFrame, PROBE_PAYLOAD_LEN, PSN_MASK, ProbePayload, Sealing, message_lane,
    message_partition,
};
use super::select::{
    Backoff, CREDIT_STALL_TIMEOUT, Cause, GUARD_SAMPLES, GuardMeasurement, HANDOVER_BOUND,
    PeerState, PeerStats, REPEAT_INTERVAL, RdmaConfig, RdmaCounters, RdmaMode, RdmaStats,
    SETUP_TIMEOUT, choose_timeout,
};
use super::wait::{Wake, drain_async_events};
use crate::links::{Inbound, KeyPlacement};

/// Maximum completions settled per poll batch by [`Node::poll_batch`].
pub const POLL_BATCH: usize = 16;

/// Constant-time byte-slice comparison used for setup probe validation.
#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// True when `owner`'s currently open queue pair at `posting.slot` matches
/// `posting.qp_num`, preventing cross-generation close or post races.
#[inline]
fn owner_matches_posting<V: Verbs>(owner: &Owner<V>, posting: Posting) -> bool {
    owner
        .open_qp(posting.slot)
        .is_some_and(|qp| owner.verbs().qp_num(qp) == posting.qp_num)
}

/// Rolls back partially created setup queue pairs by calling both `close` and
/// `hand_over` so `Owner::drain` can reclaim the slots without blocking.
fn rollback_pairs<V: Verbs>(owner: &mut Owner<V>, postings: &[Posting], now: Instant) {
    for &posting in postings {
        if owner_matches_posting(owner, posting) {
            let _ = owner.close(posting.slot);
        }
        let _ = owner.hand_over(posting.slot, posting.generation, now);
    }
}

/// Default maximum bytes gathered into one TCP write batch.
pub const DEFAULT_GATHER: usize = 256 * 1024;

/// Default peer message size limit (4 MiB).
pub const DEFAULT_MAX_MESSAGE: usize = 4 << 20;

/// Direction of a one-way peer TCP connection and RDMA stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Outbound connection dialled by this node (carries our SENDs).
    Out,
    /// Inbound connection accepted from the peer (carries peer's SENDs).
    In,
}

/// Parameters identifying one derived RDMA fragment sealing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyParams {
    /// Group cluster identifier.
    pub cluster_id: u64,
    /// Replica sending fragments under this key.
    pub sender: u16,
    /// Replica receiving fragments under this key.
    pub receiver: u16,
    /// Remote peer replica identifier.
    pub peer: u16,
    /// Stream direction relative to this node.
    pub direction: Direction,
    /// Traffic lane of the queue pair.
    pub lane: Lane,
    /// 64-bit random session identifier.
    pub session_id: u64,
    /// 128-bit random offerer nonce.
    pub nonce_a: [u8; 16],
    /// 128-bit random acceptor nonce.
    pub nonce_b: [u8; 16],
    /// Key epoch (`send_number / epoch_len`).
    pub epoch: u64,
}

/// Seam providing TLS-exported, connection-bound RDMA fragment seals without
/// coupling the runtime to a cryptographic implementation.
pub trait RdmaKeys: Send + Sync + 'static {
    /// Current generation of the underlying secure connection for `(peer, dir)`,
    /// or `None` if no key-bearing connection is open.
    fn generation(&self, peer: u16, dir: Direction) -> Option<u64>;

    /// Derives a [`Seal`] for `params` if the connection's generation still
    /// equals `generation`.
    fn seal_for(&self, params: KeyParams, generation: u64) -> Option<Box<dyn Seal + Send>>;
}

/// Concrete wrapper allowing `&mut BoxedSeal` to coerce directly to `&mut dyn Seal`.
struct BoxedSeal(Box<dyn Seal + Send>);

impl Seal for BoxedSeal {
    fn seal(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) {
        self.0.seal(number, aad, payload, tag);
    }

    fn open(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), SealRefused> {
        self.0.open(number, aad, payload, tag)
    }
}

/// Epoch-rotating seal cache for one `(session, lane, direction)`.
struct EpochSeal {
    keys: Arc<dyn RdmaKeys>,
    base: KeyParams,
    generation: u64,
    epoch_len: u64,
    current_epoch: Option<u64>,
    current: Option<BoxedSeal>,
}

impl EpochSeal {
    fn new(keys: Arc<dyn RdmaKeys>, base: KeyParams, generation: u64, epoch_len: u64) -> Self {
        Self {
            keys,
            base,
            generation,
            epoch_len: epoch_len.max(1),
            current_epoch: None,
            current: None,
        }
    }

    fn for_send(&mut self, send_number: u64) -> Option<&mut dyn Seal> {
        let epoch = send_number / self.epoch_len;
        if self.current_epoch != Some(epoch) {
            let mut params = self.base;
            params.epoch = epoch;
            let derived = self.keys.seal_for(params, self.generation)?;
            self.current = Some(BoxedSeal(derived));
            self.current_epoch = Some(epoch);
        }
        self.current.as_mut().map(|s| s as &mut dyn Seal)
    }
}

/// Source of random identifiers, nonces, and starting packet numbers.
#[derive(Debug)]
pub enum Entropy {
    /// Operating system randomness via `getrandom`.
    System,
    /// Deterministic seeded generator for reproducible tests.
    Seeded(Mutex<Rng>),
}

impl Entropy {
    /// Deterministic generator seeded with `seed`.
    pub fn seeded(seed: u64) -> Self {
        Self::Seeded(Mutex::new(Rng::new(seed)))
    }

    /// Fills `dst` with random bytes.
    pub fn fill(&self, dst: &mut [u8]) -> io::Result<()> {
        match self {
            Self::System => getrandom::fill(dst).map_err(io::Error::other),
            Self::Seeded(rng) => {
                let mut guard = lock_unpoisoned(rng);
                for chunk in dst.chunks_mut(8) {
                    let word = guard.next_u64().to_le_bytes();
                    chunk.copy_from_slice(&word[..chunk.len()]);
                }
                Ok(())
            }
        }
    }

    fn next_u64(&self) -> io::Result<u64> {
        let mut buf = [0u8; 8];
        self.fill(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn next_nonce(&self) -> io::Result<[u8; 16]> {
        let mut buf = [0u8; 16];
        self.fill(&mut buf)?;
        Ok(buf)
    }

    fn next_psn(&self) -> io::Result<u32> {
        let mut buf = [0u8; 4];
        self.fill(&mut buf)?;
        Ok(u32::from_le_bytes(buf) & PSN_MASK)
    }
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Shared atomic counters aggregated into [`RdmaCounters`].
#[derive(Debug)]
pub struct AtomicCounters {
    rdma_sent: AtomicU64,
    rdma_received: AtomicU64,
    rdma_switches: AtomicU64,
    rdma_fallbacks: AtomicU64,
    rdma_resent: AtomicU64,
    rdma_lost: AtomicU64,
    rdma_required_unmet: AtomicU64,
    stale_switches: AtomicU64,
    dropped_switches: AtomicU64,
    late_downs: AtomicU64,
    unknown_sub_kinds: AtomicU64,
    panics: AtomicU64,
    accept_unknown_session: AtomicU64,
    probe_missing_nonce: AtomicU64,
    new_offers: AtomicU64,
    stale_versions: AtomicU64,
    dropped_queue_full: AtomicU64,
    by_cause: [AtomicU64; Cause::COUNT],
}

impl AtomicCounters {
    /// Creates zeroed counters.
    pub fn new() -> Self {
        Self {
            rdma_sent: AtomicU64::new(0),
            rdma_received: AtomicU64::new(0),
            rdma_switches: AtomicU64::new(0),
            rdma_fallbacks: AtomicU64::new(0),
            rdma_resent: AtomicU64::new(0),
            rdma_lost: AtomicU64::new(0),
            rdma_required_unmet: AtomicU64::new(0),
            stale_switches: AtomicU64::new(0),
            dropped_switches: AtomicU64::new(0),
            late_downs: AtomicU64::new(0),
            unknown_sub_kinds: AtomicU64::new(0),
            panics: AtomicU64::new(0),
            accept_unknown_session: AtomicU64::new(0),
            probe_missing_nonce: AtomicU64::new(0),
            new_offers: AtomicU64::new(0),
            stale_versions: AtomicU64::new(0),
            dropped_queue_full: AtomicU64::new(0),
            by_cause: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Increments the count for `cause`.
    #[inline]
    pub fn note_cause(&self, cause: Cause) {
        self.by_cause[cause.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// Reads a snapshot of all counters, setting `rdma_peers` from caller state.
    pub fn snapshot(&self, rdma_peers: u64) -> RdmaCounters {
        let mut by_cause = [0u64; Cause::COUNT];
        for (dst, src) in by_cause.iter_mut().zip(&self.by_cause) {
            *dst = src.load(Ordering::Relaxed);
        }
        RdmaCounters {
            rdma_peers,
            rdma_sent: self.rdma_sent.load(Ordering::Relaxed),
            rdma_received: self.rdma_received.load(Ordering::Relaxed),
            rdma_switches: self.rdma_switches.load(Ordering::Relaxed),
            rdma_fallbacks: self.rdma_fallbacks.load(Ordering::Relaxed),
            rdma_resent: self.rdma_resent.load(Ordering::Relaxed),
            rdma_lost: self.rdma_lost.load(Ordering::Relaxed),
            rdma_required_unmet: self.rdma_required_unmet.load(Ordering::Relaxed),
            stale_switches: self.stale_switches.load(Ordering::Relaxed),
            dropped_switches: self.dropped_switches.load(Ordering::Relaxed),
            late_downs: self.late_downs.load(Ordering::Relaxed),
            unknown_sub_kinds: self.unknown_sub_kinds.load(Ordering::Relaxed),
            panics: self.panics.load(Ordering::Relaxed),
            accept_unknown_session: self.accept_unknown_session.load(Ordering::Relaxed),
            probe_missing_nonce: self.probe_missing_nonce.load(Ordering::Relaxed),
            new_offers: self.new_offers.load(Ordering::Relaxed),
            stale_versions: self.stale_versions.load(Ordering::Relaxed),
            dropped_queue_full: self.dropped_queue_full.load(Ordering::Relaxed),
            by_cause,
            ..RdmaCounters::default()
        }
    }
}

impl Default for AtomicCounters {
    fn default() -> Self {
        Self::new()
    }
}

/// Forward-only lifecycle state of one RDMA session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HandoverState {
    /// Exchanging control frames, proving both directions, and running guard.
    SettingUp = 0,
    /// Guard approved; lanes may switch to and carry traffic over RDMA.
    Up = 1,
    /// Receiving side closed with final counts; waiting for peer `Down` or timeout.
    Closed = 2,
    /// Peer's first `Down` won; sender writes resend blocks and held lists once.
    Resend = 3,
    /// Hand-over bound elapsed or peer restarted; sender drops resend lists once.
    TimedOut = 4,
    /// Every lane is back on TCP and all pairs have been handed over.
    Done = 5,
}

const WORD_SETTING_UP: u8 = 0;
const WORD_UP: u8 = 1;
const WORD_CLOSED: u8 = 2;
const WORD_RESEND: u8 = 3;
const WORD_TIMED_OUT: u8 = 4;
const WORD_TIMED_OUT_UNKNOWN: u8 = 5;
const WORD_DONE_RESEND: u8 = 6;
const WORD_DONE_TIMED_OUT: u8 = 7;
const WORD_DONE_TIMED_OUT_UNKNOWN: u8 = 8;

impl HandoverState {
    #[inline]
    const fn from_u8(raw: u8) -> Self {
        match raw {
            WORD_SETTING_UP => Self::SettingUp,
            WORD_UP => Self::Up,
            WORD_CLOSED => Self::Closed,
            WORD_RESEND => Self::Resend,
            WORD_TIMED_OUT | WORD_TIMED_OUT_UNKNOWN => Self::TimedOut,
            _ => Self::Done,
        }
    }
}

/// Why [`SessionState::begin_resend`] did not transition into [`HandoverState::Resend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResendError {
    /// Session had not been moved to [`HandoverState::Closed`] first.
    NotClosed,
    /// An earlier `Down` already won the transition into [`HandoverState::Resend`].
    AlreadyResending,
    /// The hand-over had already transitioned to [`HandoverState::TimedOut`] or [`HandoverState::Done`].
    TimedOut,
}

/// Atomic compare-and-swap hand-over state word for one session.
///
/// The single `AtomicU8` word also distinguishes how `TimedOut` and `Done`
/// were reached so concurrent callers observe every outcome linearizably
/// without a secondary flag race.
#[derive(Debug)]
pub struct SessionState {
    word: AtomicU8,
    peer_delivered: OnceLock<[u64; 3]>,
}

impl SessionState {
    /// Creates a new state word in [`HandoverState::SettingUp`].
    pub const fn new() -> Self {
        Self {
            word: AtomicU8::new(WORD_SETTING_UP),
            peer_delivered: OnceLock::new(),
        }
    }

    /// Reads the current state with `Acquire` ordering.
    #[inline]
    pub fn load(&self) -> HandoverState {
        HandoverState::from_u8(self.word.load(Ordering::Acquire))
    }

    /// True while non-marker requests may be posted (`SettingUp` or `Up`).
    #[inline]
    pub fn takes_posts(&self) -> bool {
        matches!(self.word.load(Ordering::Acquire), WORD_SETTING_UP | WORD_UP)
    }

    /// True once the session is [`HandoverState::Closed`] or later.
    #[inline]
    pub fn is_closed_or_later(&self) -> bool {
        self.word.load(Ordering::Acquire) >= WORD_CLOSED
    }

    /// Moves `SettingUp -> Up`. Returns `true` if this call performed the move.
    pub fn promote_up(&self) -> bool {
        self.word
            .compare_exchange(
                WORD_SETTING_UP,
                WORD_UP,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Moves `SettingUp | Up -> Closed`. Returns `true` if this call closed it.
    pub fn close(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if cur >= WORD_CLOSED {
                return false;
            }
            match self
                .word
                .compare_exchange(cur, WORD_CLOSED, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Publishes `delivered` and attempts `Closed -> Resend` with one
    /// compare-and-swap.
    ///
    /// Exactly one of `begin_resend` and [`Self::begin_timeout`] can win per
    /// session. Repeated `Down` frames return [`ResendError::AlreadyResending`];
    /// a `Down` arriving after a timeout returns [`ResendError::TimedOut`].
    pub fn begin_resend(&self, delivered: [u64; 3]) -> Result<(), ResendError> {
        match self.word.load(Ordering::Acquire) {
            WORD_SETTING_UP | WORD_UP => return Err(ResendError::NotClosed),
            WORD_RESEND | WORD_DONE_RESEND => return Err(ResendError::AlreadyResending),
            WORD_CLOSED => {}
            _ => return Err(ResendError::TimedOut),
        }
        if self.peer_delivered.set(delivered).is_err() {
            let mut cur = self.word.load(Ordering::Acquire);
            for _ in 0..64 {
                if cur != WORD_CLOSED {
                    break;
                }
                core::hint::spin_loop();
                cur = self.word.load(Ordering::Acquire);
            }
            return match cur {
                WORD_TIMED_OUT
                | WORD_TIMED_OUT_UNKNOWN
                | WORD_DONE_TIMED_OUT
                | WORD_DONE_TIMED_OUT_UNKNOWN => Err(ResendError::TimedOut),
                _ => Err(ResendError::AlreadyResending),
            };
        }
        match self.word.compare_exchange(
            WORD_CLOSED,
            WORD_RESEND,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(actual) => match actual {
                WORD_SETTING_UP | WORD_UP => Err(ResendError::NotClosed),
                WORD_RESEND | WORD_DONE_RESEND | WORD_CLOSED => Err(ResendError::AlreadyResending),
                _ => Err(ResendError::TimedOut),
            },
        }
    }

    /// Attempts `Closed -> TimedOut` with one compare-and-swap. Set
    /// `peer_unknown = true` when triggered by a restarted peer's unknown
    /// `Down` reply.
    pub fn begin_timeout(&self, peer_unknown: bool) -> Result<(), HandoverState> {
        let next = if peer_unknown {
            WORD_TIMED_OUT_UNKNOWN
        } else {
            WORD_TIMED_OUT
        };
        self.word
            .compare_exchange(WORD_CLOSED, next, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(HandoverState::from_u8)
    }

    /// Moves `Resend | TimedOut -> Done`. Returns `true` if this call finished it.
    pub fn mark_done(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = match cur {
                WORD_RESEND => WORD_DONE_RESEND,
                WORD_TIMED_OUT => WORD_DONE_TIMED_OUT,
                WORD_TIMED_OUT_UNKNOWN => WORD_DONE_TIMED_OUT_UNKNOWN,
                _ => return false,
            };
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Final delivered counts received in the peer's winning `Down`, if
    /// [`HandoverState::Resend`] won.
    pub fn peer_delivered(&self) -> Option<[u64; 3]> {
        match self.word.load(Ordering::Acquire) {
            WORD_RESEND | WORD_DONE_RESEND => self.peer_delivered.get().copied(),
            _ => None,
        }
    }

    /// Whether [`HandoverState::TimedOut`] was caused by a peer replying
    /// `unknown` to `Down`.
    #[inline]
    pub fn is_peer_unknown(&self) -> bool {
        matches!(
            self.word.load(Ordering::Acquire),
            WORD_TIMED_OUT_UNKNOWN | WORD_DONE_TIMED_OUT_UNKNOWN
        )
    }
}

impl Default for SessionState {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-peer atomic request bitmask signalling the lane sender.
#[derive(Debug)]
pub struct AskWord {
    word: AtomicU32,
    wake: Arc<Wake>,
}

impl AskWord {
    /// Bit mask asking the sender to fall back all three lanes.
    pub const FALL_BACK_ALL: u32 = 0b111 << 3;
    /// Bit asking the sender to run a session's resend once state is `Resend`.
    pub const RESEND: u32 = 1 << 6;
    /// Bit notifying the sender that the hand-over timed out (`TimedOut`).
    pub const TIMED_OUT: u32 = 1 << 7;
    /// Bit notifying the sender that outbound TCP control frames are queued.
    pub const CONTROL_TCP: u32 = 1 << 17;

    /// Bit asking the sender to switch `lane` to RDMA.
    #[inline]
    pub const fn switch_bit(lane: Lane) -> u32 {
        1u32 << lane.index()
    }

    /// Bit asking the sender to fall back `lane`.
    #[inline]
    pub const fn fall_back_bit(lane: Lane) -> u32 {
        1u32 << (3 + lane.index())
    }

    /// Bit asking the sender to post a credit-only fragment on `lane`.
    #[inline]
    pub const fn credit_bit(lane: Lane) -> u32 {
        1u32 << (8 + lane.index())
    }

    /// Bit asking the sender to post a probe fragment on `lane`.
    #[inline]
    pub const fn probe_bit(lane: Lane) -> u32 {
        1u32 << (11 + lane.index())
    }

    /// Bit asking the sender to post a probe-answer fragment on `lane`.
    #[inline]
    pub const fn probe_answer_bit(lane: Lane) -> u32 {
        1u32 << (14 + lane.index())
    }

    /// Creates a new zeroed request word paired with `wake`.
    pub fn new(wake: Arc<Wake>) -> Self {
        Self {
            word: AtomicU32::new(0),
            wake,
        }
    }

    /// Sets `bits` with `Release` ordering and rings the sender's wake-up.
    #[inline]
    pub fn set(&self, bits: u32) {
        self.word.fetch_or(bits, Ordering::Release);
        self.wake.ring();
    }

    /// Reads the current bits with a single `Acquire` load (no read-modify-write).
    #[inline]
    pub fn peek(&self) -> u32 {
        self.word.load(Ordering::Acquire)
    }

    /// Returns and clears every pending bit in a single `swap(0, AcqRel)` when
    /// non-zero; returns `0` after a single `Acquire` load on the quiet path.
    #[inline]
    pub fn take(&self) -> u32 {
        if self.word.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.word.swap(0, Ordering::AcqRel)
    }

    /// Returns the attached wake-up handle.
    #[inline]
    pub fn wake(&self) -> &Arc<Wake> {
        &self.wake
    }
}

/// Active transport owned exclusively by [`PeerSender`] for one traffic lane.
///
/// For any given session `s`, a lane moves strictly forward:
/// `Tcp -> Rdma(s) -> Holding(s) -> Tcp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Transport {
    /// Messages go directly over the peer's TCP connection.
    #[default]
    Tcp,
    /// Messages are posted onto session `s`'s queue pair for this lane.
    Rdma(u64),
    /// Session `s` closed; holding unposted messages until `s`'s resend block
    /// and held list finish writing over TCP.
    Holding(u64),
}

/// Outcome of closing a session's receiving side under its receive lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseResult {
    /// `true` if this call performed the transition to closed.
    pub first: bool,
    /// Exact final count of messages delivered per lane before the close.
    pub delivered: [u64; 3],
}

/// Receive-side state protected by a session's single receive lock.
#[derive(Debug)]
struct RecvInner {
    closed: bool,
    delivered: [u64; 3],
    close_cause: Option<Cause>,
    closed_at: Option<Instant>,
}

/// Outcome of delivering a batch of reassembled messages for one session under
/// a single acquisition of its receive lock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchDelivery {
    /// Receive buffers whose messages were all delivered per lane.
    pub credits: [u32; 3],
    /// Messages handed to [`Inbound::deliver`] per lane.
    pub delivered: [u64; 3],
    /// True if the session was already closed (or its receive lock poisoned).
    pub was_closed: bool,
}

/// Shared synchronization handle for one RDMA session.
#[derive(Debug)]
pub struct SessionHandle {
    /// 64-bit random session identifier.
    pub session_id: u64,
    /// Local replica identifier.
    pub local: u16,
    /// Remote peer replica identifier.
    pub peer: u16,
    /// Group cluster identifier.
    pub cluster_id: u64,
    /// Peer protocol version agreed on the outbound dialled TCP connection.
    pub v_out: u16,
    /// Peer protocol version agreed on the inbound accepted TCP connection.
    pub v_in: u16,
    /// Fixed session sealing decision (set once on construction or on `Accept`).
    sealed: OnceLock<bool>,
    /// True when `local < peer` (this node sent `Offer`).
    pub is_offerer: bool,
    /// 128-bit offerer nonce (`n_A`).
    pub nonce_a: [u8; 16],
    nonce_b: OnceLock<[u8; 16]>,
    /// Buffer postings `[Protocol, Control, Bulk]`.
    pub postings: [Posting; 3],
    /// Buffer geometry `[Protocol, Control, Bulk]`.
    pub shapes: [Shape; 3],
    /// Outbound TLS key generation captured once sealing is determined.
    key_gen_out: OnceLock<u64>,
    /// Inbound TLS key generation captured once sealing is determined.
    key_gen_in: OnceLock<u64>,
    /// Instant when this session was created.
    pub started_at: Instant,
    /// Atomic forward-only hand-over state word.
    pub state: SessionState,
    gates: [AtomicBool; 3],
    /// Versioned `(mask, my_gen)` entry inside [`PeerGates`], packing `(gen << 3) | open_bits`.
    peer_open_mask: OnceLock<(Arc<AtomicU64>, u64)>,
    gate_credit_owed: [AtomicBool; 3],
    reportable_credits: [AtomicU64; 3],
    last_sent_credits: [AtomicU64; 3],
    /// `(seq << 30) | (raw_30_bit_credits)` published on every verified fragment.
    peer_credits_packed: [AtomicU64; 3],
    /// Incremented on every verified `CreditOnly` fragment received on `lane`.
    credit_only_seq: [AtomicU64; 3],
    probe_out: [OnceLock<ProbePayload>; 3],
    probe_answer_out: [OnceLock<ProbePayload>; 3],
    probe_answered: [AtomicBool; 3],
    recv_lock: Mutex<RecvInner>,
    recv_lock_count: AtomicU64,
}

/// Construction parameters for [`SessionHandle::new`].
#[derive(Clone, Copy, Debug)]
pub struct SessionSpec {
    /// 64-bit random session identifier.
    pub session_id: u64,
    /// Local replica identifier.
    pub local: u16,
    /// Remote peer replica identifier.
    pub peer: u16,
    /// Group cluster identifier.
    pub cluster_id: u64,
    /// Outbound TCP connection protocol version.
    pub v_out: u16,
    /// Inbound TCP connection protocol version.
    pub v_in: u16,
    /// Fixed session sealing mode.
    pub sealed: bool,
    /// True when this node sent `Offer`.
    pub is_offerer: bool,
    /// Offerer nonce (`n_A`).
    pub nonce_a: [u8; 16],
    /// Optional acceptor nonce (`n_B`), known immediately on the acceptor.
    pub nonce_b: Option<[u8; 16]>,
    /// Active queue pair postings for the three lanes.
    pub postings: [Posting; 3],
    /// Buffer geometry for the three lanes.
    pub shapes: [Shape; 3],
    /// Outbound key generation when sealed.
    pub key_gen_out: Option<u64>,
    /// Inbound key generation when sealed.
    pub key_gen_in: Option<u64>,
    /// Creation timestamp.
    pub started_at: Instant,
}

impl SessionHandle {
    /// Creates a new session handle in [`HandoverState::SettingUp`] with all
    /// lane gates closed and zero delivered counts.
    pub fn new(spec: SessionSpec) -> Self {
        Self::build(spec, Some(spec.sealed))
    }

    /// Creates an offerer session handle whose sealing mode remains pending
    /// until `Accept` fixes it via [`Self::set_sealed`].
    fn new_pending_seal(spec: SessionSpec) -> Self {
        Self::build(spec, None)
    }

    fn build(spec: SessionSpec, fixed_sealed: Option<bool>) -> Self {
        let sealed = OnceLock::new();
        if let Some(flag) = fixed_sealed {
            let _ = sealed.set(flag);
        }
        let nonce_b = OnceLock::new();
        if let Some(nb) = spec.nonce_b {
            let _ = nonce_b.set(nb);
        }
        let key_gen_out = OnceLock::new();
        if let Some(g) = spec.key_gen_out {
            let _ = key_gen_out.set(g);
        }
        let key_gen_in = OnceLock::new();
        if let Some(g) = spec.key_gen_in {
            let _ = key_gen_in.set(g);
        }
        Self {
            session_id: spec.session_id,
            local: spec.local,
            peer: spec.peer,
            cluster_id: spec.cluster_id,
            v_out: spec.v_out,
            v_in: spec.v_in,
            sealed,
            is_offerer: spec.is_offerer,
            nonce_a: spec.nonce_a,
            nonce_b,
            postings: spec.postings,
            shapes: spec.shapes,
            key_gen_out,
            key_gen_in,
            started_at: spec.started_at,
            state: SessionState::new(),
            gates: [
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
            ],
            peer_open_mask: OnceLock::new(),
            gate_credit_owed: [
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
            ],
            reportable_credits: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            last_sent_credits: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            peer_credits_packed: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            credit_only_seq: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            probe_out: [OnceLock::new(), OnceLock::new(), OnceLock::new()],
            probe_answer_out: [OnceLock::new(), OnceLock::new(), OnceLock::new()],
            probe_answered: [
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
            ],
            recv_lock: Mutex::new(RecvInner {
                closed: false,
                delivered: [0; 3],
                close_cause: None,
                closed_at: None,
            }),
            recv_lock_count: AtomicU64::new(0),
        }
    }

    /// Fixed session sealing decision; defaults to `true` (fail-closed) while
    /// an offerer's `Able` offer is still awaiting `Accept`.
    #[inline]
    pub fn is_sealed(&self) -> bool {
        self.sealed.get().copied().unwrap_or(true)
    }

    /// Fixes the session's sealing decision once (returns `false` if already
    /// set to a different value).
    pub fn set_sealed(&self, sealed: bool) -> bool {
        match self.sealed.get() {
            Some(&existing) => existing == sealed,
            None => self.sealed.set(sealed).is_ok() || self.sealed.get() == Some(&sealed),
        }
    }

    /// Recorded outbound TLS key generation, if any.
    #[inline]
    pub fn key_gen_out(&self) -> Option<u64> {
        self.key_gen_out.get().copied()
    }

    /// Recorded inbound TLS key generation, if any.
    #[inline]
    pub fn key_gen_in(&self) -> Option<u64> {
        self.key_gen_in.get().copied()
    }

    /// Records outbound and inbound TLS key generations once, or verifies that
    /// already-recorded generations match `(out, in_dir)`.
    pub fn set_or_check_key_gens(&self, out: u64, in_dir: u64) -> bool {
        let ok_out = match self.key_gen_out.get() {
            Some(&prev) => prev == out,
            None => self.key_gen_out.set(out).is_ok() || self.key_gen_out.get() == Some(&out),
        };
        let ok_in = match self.key_gen_in.get() {
            Some(&prev) => prev == in_dir,
            None => self.key_gen_in.set(in_dir).is_ok() || self.key_gen_in.get() == Some(&in_dir),
        };
        ok_out && ok_in
    }

    fn attach_open_mask(&self, mask: Arc<AtomicU64>, my_gen: u64) {
        let guard = self.lock_recv();
        let _ = self.peer_open_mask.set((mask, my_gen));
        if guard.closed || self.state.is_closed_or_later() {
            return;
        }
        let mut bits = 0u64;
        for lane in Lane::ALL {
            if self.gates[lane.index()].load(Ordering::Acquire) {
                bits |= 1u64 << lane.index();
            }
        }
        if bits != 0 {
            self.set_open_mask_bits(bits);
        }
    }

    fn set_open_mask_bits(&self, bits: u64) {
        let masked = bits & 0b111;
        if let Some((slot, my_gen)) = self.peer_open_mask.get() {
            let mut cur = slot.load(Ordering::Acquire);
            while (cur >> 3) == *my_gen {
                let next = cur | masked;
                if next == cur {
                    break;
                }
                match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    fn clear_open_mask(&self) {
        if let Some((slot, my_gen)) = self.peer_open_mask.get() {
            let cleared = *my_gen << 3;
            let mut cur = slot.load(Ordering::Acquire);
            while (cur >> 3) == *my_gen {
                if cur == cleared {
                    break;
                }
                match slot.compare_exchange_weak(cur, cleared, Ordering::AcqRel, Ordering::Acquire)
                {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    /// Low 32 bits of the session identifier placed in RDMA fragment headers.
    #[inline]
    pub const fn session_low(&self) -> u32 {
        self.session_id as u32
    }

    /// Sets `nonce_b` once (called by the offerer upon accepting `Accept`).
    pub fn set_nonce_b(&self, nonce: [u8; 16]) -> bool {
        self.nonce_b.set(nonce).is_ok()
    }

    /// Returns `nonce_b` once known.
    #[inline]
    pub fn nonce_b(&self) -> Option<[u8; 16]> {
        self.nonce_b.get().copied()
    }

    /// Reads whether `lane`'s peer setup probe has been verified and answered (`Acquire`).
    #[inline]
    pub fn is_probe_answered(&self, lane: Lane) -> bool {
        self.probe_answered[lane.index()].load(Ordering::Acquire)
    }

    /// Reads whether `lane`'s receive gate is currently open (`Acquire`).
    #[inline]
    pub fn is_gate_open(&self, lane: Lane) -> bool {
        self.gates[lane.index()].load(Ordering::Acquire)
    }

    /// Total times this session's receive lock has been acquired.
    #[inline]
    pub fn recv_lock_acquisitions(&self) -> u64 {
        self.recv_lock_count.load(Ordering::Relaxed)
    }

    /// Acquires the receive lock. If a prior holder panicked and poisoned the
    /// mutex, marks the session closed immediately so nothing further delivers.
    fn lock_recv(&self) -> MutexGuard<'_, RecvInner> {
        self.recv_lock_count.fetch_add(1, Ordering::Relaxed);
        match self.recv_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                let mut had_open = false;
                for gate in &self.gates {
                    had_open |= gate.swap(false, Ordering::Release);
                }
                if had_open {
                    self.clear_open_mask();
                }
                guard.closed = true;
                let _ = self.state.close();
                guard
            }
        }
    }

    /// Opens `lane`'s receive gate under the receive lock only when
    /// `is_current` is true and the session is not closed.
    ///
    /// Returns `Some(newly_opened)` on success, or `None` if refused (caller
    /// counts `stale_switches`).
    pub fn open_gate(&self, lane: Lane, is_current: bool) -> Option<bool> {
        let guard = self.lock_recv();
        if !is_current || guard.closed || self.state.is_closed_or_later() {
            return None;
        }
        let idx = lane.index();
        let was_open = self.gates[idx].swap(true, Ordering::Release);
        self.set_open_mask_bits(1u64 << idx);
        if !was_open {
            self.gate_credit_owed[idx].store(true, Ordering::Release);
        }
        Some(!was_open)
    }

    /// Closes the receiving side under the receive lock, moving the session
    /// state to `Closed`, closing every lane's gate, and returning the exact
    /// final delivered counts.
    ///
    /// Finalization is tracked via `closed_at` rather than `closed` alone so
    /// the first `close` after a poisoned receive lock still records
    /// `close_cause`, `closed_at`, and `first: true` for the hand-over timer.
    pub fn close(&self, cause: Cause, now: Instant) -> CloseResult {
        let mut guard = self.lock_recv();
        if guard.closed_at.is_some() {
            return CloseResult {
                first: false,
                delivered: guard.delivered,
            };
        }
        guard.closed = true;
        guard.close_cause = Some(cause);
        guard.closed_at = Some(now);
        let _ = self.state.close();
        for gate in &self.gates {
            gate.store(false, Ordering::Release);
        }
        self.clear_open_mask();
        CloseResult {
            first: true,
            delivered: guard.delivered,
        }
    }

    /// Timestamp when the session was closed, if closed.
    pub fn closed_at(&self) -> Option<Instant> {
        self.lock_recv().closed_at
    }

    /// Recorded close cause, if closed.
    pub fn close_cause(&self) -> Option<Cause> {
        self.lock_recv().close_cause
    }

    /// Snapshot of delivered counts taken under the receive lock.
    pub fn delivered_counts(&self) -> [u64; 3] {
        self.lock_recv().delivered
    }

    /// Fast-path check for a TCP partition message arriving on `lane`:
    /// performs a single `Acquire` load of `lane`'s gate and acquires the
    /// receive lock ONLY when the gate is open.
    pub fn close_if_gate_open(&self, lane: Lane, now: Instant) -> Option<CloseResult> {
        if !self.gates[lane.index()].load(Ordering::Acquire) {
            return None;
        }
        Some(self.close(Cause::TcpMessageWhileOpen, now))
    }

    /// Delivers all ready messages for this session under **one** acquisition
    /// of its receive lock, incrementing each lane's delivered count together
    /// with each `inbound.deliver(v_in, msg)` call.
    ///
    /// Messages whose lane gate is closed are left untouched in `per_lane`.
    pub fn deliver_batch(
        &self,
        inbound: &dyn Inbound,
        per_lane: &mut [VecDeque<PendingFragment>; 3],
    ) -> BatchDelivery {
        let mut out = BatchDelivery::default();
        let mut guard = self.lock_recv();
        if guard.closed {
            out.was_closed = true;
            for queue in per_lane {
                queue.clear();
            }
            return out;
        }
        for lane in Lane::ALL {
            let idx = lane.index();
            if per_lane[idx].is_empty() {
                continue;
            }
            if !self.gates[idx].load(Ordering::Acquire) {
                continue;
            }
            while let Some(frag) = per_lane[idx].pop_front() {
                for msg in frag.messages {
                    inbound.deliver(self.v_in, Bytes::from(msg));
                    guard.delivered[idx] = guard.delivered[idx].saturating_add(1);
                    out.delivered[idx] = out.delivered[idx].saturating_add(1);
                }
                out.credits[idx] = out.credits[idx].saturating_add(frag.buffer_credits);
            }
        }
        out
    }

    /// Advances cumulative reportable receive buffer credits for `lane`.
    /// Must be called only AFTER every message that ended in those buffers has
    /// been delivered under the receive lock.
    #[inline]
    pub fn add_reportable_credits(&self, lane: Lane, count: u32) -> u64 {
        if count == 0 {
            return self.reportable_credits[lane.index()].load(Ordering::Acquire);
        }
        self.reportable_credits[lane.index()]
            .fetch_add(u64::from(count), Ordering::Release)
            .saturating_add(u64::from(count))
    }

    /// Current cumulative reportable credits for `lane`.
    #[inline]
    pub fn reportable_credits(&self, lane: Lane) -> u64 {
        self.reportable_credits[lane.index()].load(Ordering::Acquire)
    }

    /// Records that the lane poster has transmitted `credits` on `lane`.
    #[inline]
    pub fn note_sent_credits(&self, lane: Lane, credits: u64) {
        self.last_sent_credits[lane.index()].store(credits, Ordering::Release);
    }

    /// How many delivered receive buffers on `lane` have not yet been reported.
    #[inline]
    pub fn unreported_credits(&self, lane: Lane) -> u64 {
        let idx = lane.index();
        self.reportable_credits[idx]
            .load(Ordering::Acquire)
            .saturating_sub(self.last_sent_credits[idx].load(Ordering::Acquire))
    }

    /// Publishes an authenticated peer credit count from a completed receive.
    #[inline]
    pub fn publish_peer_credits(&self, lane: Lane, credits_30: u32, is_credit_only: bool) {
        let idx = lane.index();
        let prev = self.peer_credits_packed[idx].load(Ordering::Relaxed);
        let next_seq = (prev >> 30).wrapping_add(1);
        let packed = (next_seq << 30) | u64::from(credits_30 & CREDIT_MASK);
        self.peer_credits_packed[idx].store(packed, Ordering::Release);
        if is_credit_only {
            self.credit_only_seq[idx].fetch_add(1, Ordering::Release);
        }
    }

    /// Stores the outgoing probe payload before setting the lane's probe ask bit.
    pub fn set_probe_out(&self, lane: Lane, payload: ProbePayload) {
        let _ = self.probe_out[lane.index()].set(payload);
    }

    /// Stores the outgoing probe-answer payload before setting the ask bit.
    pub fn set_probe_answer_out(&self, lane: Lane, payload: ProbePayload) {
        let _ = self.probe_answer_out[lane.index()].set(payload);
    }

    /// Poisons the receive lock on purpose to verify poison-as-closed handling
    /// in tests.
    #[cfg(test)]
    pub fn poison_recv_lock_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.recv_lock.lock().unwrap();
            panic!("intentional test poison");
        }));
    }
}

/// Completed messages belonging to one verified receive buffer (or a held
/// non-data buffer credit queued behind gated data fragments).
#[derive(Clone, Debug, Default)]
pub struct PendingFragment {
    /// Verified complete messages ending in this buffer, in stream order.
    pub messages: Vec<Vec<u8>>,
    /// Number of receive buffers covered once these messages are delivered.
    pub buffer_credits: u32,
}

/// Mask covering the 61-bit non-zero generation stored in bits `63..3` of each
/// [`PeerGates`] open-gate word.
const GATE_GEN_MASK: u64 = u64::MAX >> 3;

/// Shared lookup table mapping peer replica numbers to their active session's
/// handle and versioned lock-free open-gate bitmask (`(gen << 3) | open_bits`)
/// for the TCP reader's gate check.
#[derive(Debug)]
pub struct PeerGates {
    has_any_open: AtomicBool,
    open_masks: Vec<Arc<AtomicU64>>,
    slots: Vec<Mutex<Option<Arc<SessionHandle>>>>,
    active_ids: Vec<AtomicU64>,
}

impl PeerGates {
    /// Creates a gate table sized for `num_replicas` peers (`0..num_replicas`).
    pub fn new(num_replicas: usize) -> Self {
        Self {
            has_any_open: AtomicBool::new(false),
            open_masks: (0..num_replicas)
                .map(|_| Arc::new(AtomicU64::new(0)))
                .collect(),
            slots: (0..num_replicas).map(|_| Mutex::new(None)).collect(),
            active_ids: (0..num_replicas).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    /// Number of peer slots supported by this gate table (`0..len`).
    #[inline]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the gate table holds zero peer slots.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Lock-free single-load check reporting whether `peer`'s `lane` receive
    /// gate is currently open.
    #[inline]
    pub fn is_lane_open(&self, peer: u16, lane: Lane) -> bool {
        let Some(mask) = self.open_masks.get(usize::from(peer)) else {
            return false;
        };
        mask.load(Ordering::Acquire) & (1u64 << lane.index()) != 0
    }

    /// Installs `session` as the current session for `peer`, advancing the
    /// slot's generation so any stale handle can no longer modify open bits.
    pub fn set(&self, peer: u16, session: Option<Arc<SessionHandle>>) {
        let idx = usize::from(peer);
        let Some(slot) = self.slots.get(idx) else {
            return;
        };
        let id = session.as_ref().map_or(0, |s| s.session_id.max(1));
        let next_gen = {
            let mut slot_guard = lock_unpoisoned(slot);
            let prev = self.open_masks[idx].load(Ordering::Relaxed) >> 3;
            let raw = prev.wrapping_add(1) & GATE_GEN_MASK;
            let next = if raw == 0 { 1 } else { raw };
            self.open_masks[idx].store(next << 3, Ordering::Release);
            if let Some(ref s) = session {
                *slot_guard = Some(Arc::clone(s));
                self.active_ids[idx].store(id, Ordering::Release);
                self.has_any_open.store(true, Ordering::Release);
            } else {
                self.active_ids[idx].store(0, Ordering::Release);
                *slot_guard = None;
            }
            next
        };
        if let Some(s) = session {
            s.attach_open_mask(Arc::clone(&self.open_masks[idx]), next_gen);
        }
    }

    /// Reads the current session for `peer`, taking no lock when no session is
    /// installed for `peer`.
    #[inline]
    pub fn get(&self, peer: u16) -> Option<Arc<SessionHandle>> {
        if !self.has_any_open.load(Ordering::Acquire) {
            return None;
        }
        let idx = usize::from(peer);
        let active = self.active_ids.get(idx)?.load(Ordering::Acquire);
        if active == 0 {
            return None;
        }
        lock_unpoisoned(&self.slots[idx]).clone()
    }
}

/// Callback invoked when a TCP partition message closes an open RDMA session.
pub type TcpCloseHook = Arc<dyn Fn(u16, u64, [u64; 3]) + Send + Sync>;

/// Wrapper around [`Inbound`] that closes a peer's RDMA receiving side under
/// its receive lock if a TCP partition message arrives on a lane whose RDMA
/// gate is open, and forwards every method of [`Inbound`] unchanged.
pub struct InboundWrap {
    inner: Arc<dyn Inbound>,
    gates: Arc<PeerGates>,
    on_close: TcpCloseHook,
}

impl InboundWrap {
    /// Wraps `inner`, checking `gates` on every partition message and invoking
    /// `on_close(peer, session_id, final_delivered)` whenever a message closes
    /// an active session.
    pub fn new(inner: Arc<dyn Inbound>, gates: Arc<PeerGates>, on_close: TcpCloseHook) -> Self {
        Self {
            inner,
            gates,
            on_close,
        }
    }
    fn check_tcp_open_gate(&self, message: &Bytes) {
        if let Some(peer) = sender_of(message) {
            let lane = message_lane(message);
            if self.gates.is_lane_open(peer, lane)
                && let Some(session) = self.gates.get(peer)
                && let Some(closed) = session.close_if_gate_open(lane, Instant::now())
                && closed.first
            {
                (self.on_close)(peer, session.session_id, closed.delivered);
            }
        }
    }
}

impl Inbound for InboundWrap {
    fn deliver(&self, version: u16, message: Bytes) {
        self.check_tcp_open_gate(&message);
        self.inner.deliver(version, message);
    }

    fn deliver_deferred(&self, version: u16, message: Bytes) -> Option<u32> {
        self.check_tcp_open_gate(&message);
        self.inner.deliver_deferred(version, message)
    }

    fn wake_batch(&self, targets: &[u32]) {
        self.inner.wake_batch(targets);
    }

    fn placement(&self) -> KeyPlacement {
        self.inner.placement()
    }

    fn peer_refused(&self, why: String) {
        self.inner.peer_refused(why);
    }
}

/// One queued outbound peer message waiting in a class queue, pending list,
/// held list, or resend block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedMessage {
    /// Peer protocol version at which `bytes` was encoded.
    pub version: u16,
    /// Encoded partition message bytes (without the 4-byte TCP length prefix).
    pub bytes: Bytes,
    /// Instant the message was enqueued, used for class-floor aging.
    pub enqueued_at: Instant,
}

/// Per-class message, byte, and service-floor limits matching the three TCP
/// traffic classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassLimits {
    /// Maximum messages in the protocol class queue (and pending list).
    pub protocol_messages: usize,
    /// Maximum total bytes in the protocol class queue (and pending list).
    pub protocol_bytes: usize,
    /// Maximum messages in the control class queue (and pending list).
    pub control_messages: usize,
    /// Maximum total bytes in the control class queue (and pending list).
    pub control_bytes: usize,
    /// Maximum messages in the bulk class queue (and pending list).
    pub bulk_messages: usize,
    /// Maximum total bytes in the bulk class queue (and pending list).
    pub bulk_bytes: usize,
    /// Control per-turn byte floor served once waiting at least `floor_wait`.
    pub control_floor_bytes: usize,
    /// Bulk per-turn byte floor served once waiting at least `floor_wait`.
    pub bulk_floor_bytes: usize,
    /// Wait duration before control and bulk floors trigger ahead of protocol.
    pub floor_wait: Duration,
}

impl Default for ClassLimits {
    fn default() -> Self {
        Self {
            protocol_messages: 4_096,
            protocol_bytes: 64 * 1024 * 1024,
            control_messages: 2_048,
            control_bytes: 8 * 1024 * 1024,
            bulk_messages: 2_048,
            bulk_bytes: 32 * 1024 * 1024,
            control_floor_bytes: 64 * 1024,
            bulk_floor_bytes: 4 * 1024 * 1024,
            floor_wait: Duration::from_millis(50),
        }
    }
}

impl ClassLimits {
    /// Maximum messages allowed for `lane`.
    #[inline]
    pub const fn max_messages(self, lane: Lane) -> usize {
        match lane {
            Lane::Protocol => self.protocol_messages,
            Lane::Control => self.control_messages,
            Lane::Bulk => self.bulk_messages,
        }
    }

    /// Maximum bytes allowed for `lane`.
    #[inline]
    pub const fn max_bytes(self, lane: Lane) -> usize {
        match lane {
            Lane::Protocol => self.protocol_bytes,
            Lane::Control => self.control_bytes,
            Lane::Bulk => self.bulk_bytes,
        }
    }

    /// Per-turn byte floor for `lane` (`usize::MAX` for protocol).
    #[inline]
    pub const fn turn_bytes(self, lane: Lane) -> usize {
        match lane {
            Lane::Protocol => usize::MAX,
            Lane::Control => self.control_floor_bytes,
            Lane::Bulk => self.bulk_floor_bytes,
        }
    }
}

#[derive(Default)]
struct FifoQueue {
    items: VecDeque<QueuedMessage>,
    bytes: usize,
}

#[derive(Default)]
struct BulkPartitionQueue {
    by_partition: BTreeMap<u32, VecDeque<QueuedMessage>>,
    order: VecDeque<u32>,
    len: usize,
    bytes: usize,
}

impl BulkPartitionQueue {
    fn push(&mut self, msg: QueuedMessage, max_msgs: usize, max_bytes: usize) -> bool {
        let Some(new_bytes) = self.bytes.checked_add(msg.bytes.len()) else {
            return false;
        };
        if self.len >= max_msgs || new_bytes > max_bytes {
            return false;
        }
        let partition = message_partition(&msg.bytes);
        let entry = self.by_partition.entry(partition).or_default();
        if entry.is_empty() {
            self.order.push_back(partition);
        }
        entry.push_back(msg);
        self.len += 1;
        self.bytes = new_bytes;
        true
    }

    fn pop(&mut self) -> Option<QueuedMessage> {
        while let Some(partition) = self.order.pop_front() {
            if let Some(queue) = self.by_partition.get_mut(&partition)
                && let Some(msg) = queue.pop_front()
            {
                if !queue.is_empty() {
                    self.order.push_back(partition);
                }
                self.len = self.len.saturating_sub(1);
                self.bytes = self.bytes.saturating_sub(msg.bytes.len());
                return Some(msg);
            }
        }
        None
    }

    fn pop_if_fits(&mut self, max_len: usize) -> Option<QueuedMessage> {
        while let Some(&partition) = self.order.front() {
            let Some(queue) = self.by_partition.get_mut(&partition) else {
                self.order.pop_front();
                continue;
            };
            let Some(front) = queue.front() else {
                self.order.pop_front();
                continue;
            };
            if front.bytes.len() > max_len {
                return None;
            }
            self.order.pop_front();
            let msg = queue.pop_front()?;
            if !queue.is_empty() {
                self.order.push_back(partition);
            }
            self.len = self.len.saturating_sub(1);
            self.bytes = self.bytes.saturating_sub(msg.bytes.len());
            return Some(msg);
        }
        None
    }

    fn oldest_enqueued(&self) -> Option<Instant> {
        self.by_partition
            .values()
            .filter_map(|q| q.front().map(|m| m.enqueued_at))
            .min()
    }
}

/// Three bounded multi-producer single-consumer class queues for one peer:
/// protocol (FIFO, message- and byte-bounded), control (FIFO, message- and
/// byte-bounded), and bulk (round-robin by partition, message- and
/// byte-bounded).
pub struct ClassQueues {
    limits: ClassLimits,
    protocol: Mutex<FifoQueue>,
    control: Mutex<FifoQueue>,
    bulk: Mutex<BulkPartitionQueue>,
    counts: [AtomicUsize; 3],
    dropped: [AtomicU64; 3],
    closed: AtomicBool,
    wake: Arc<Wake>,
    counters: Arc<AtomicCounters>,
}

impl ClassQueues {
    /// Creates bounded class queues notifying `wake` on every accepted send.
    pub fn new(limits: ClassLimits, wake: Arc<Wake>, counters: Arc<AtomicCounters>) -> Self {
        Self {
            limits,
            protocol: Mutex::new(FifoQueue::default()),
            control: Mutex::new(FifoQueue::default()),
            bulk: Mutex::new(BulkPartitionQueue::default()),
            counts: [
                AtomicUsize::new(0),
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            ],
            dropped: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            closed: AtomicBool::new(false),
            wake,
            counters,
        }
    }

    /// Marks the queues closed so future [`Self::try_send`] calls refuse and
    /// wakes the peer sender thread immediately.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _p = lock_unpoisoned(&self.protocol);
        drop(_p);
        let _c = lock_unpoisoned(&self.control);
        drop(_c);
        let _b = lock_unpoisoned(&self.bulk);
        drop(_b);
        self.wake.ring();
    }

    /// Returns whether [`Self::close`] has been called.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Shared message-free wake-up signal attached to these queues.
    #[inline]
    pub fn wake(&self) -> &Arc<Wake> {
        &self.wake
    }

    /// Enqueues `message` in its tag's class queue without blocking. Returns
    /// `false` and increments the class's drop count when full or closed.
    pub fn try_send(&self, version: u16, message: Bytes, now: Instant) -> bool {
        let lane = message_lane(&message);
        let idx = lane.index();
        let item = QueuedMessage {
            version,
            bytes: message,
            enqueued_at: now,
        };
        let accepted = match lane {
            Lane::Protocol => {
                let mut q = lock_unpoisoned(&self.protocol);
                let next_bytes = q.bytes.checked_add(item.bytes.len());
                if self.closed.load(Ordering::Acquire)
                    || q.items.len() >= self.limits.protocol_messages
                    || next_bytes.is_none_or(|b| b > self.limits.protocol_bytes)
                {
                    false
                } else {
                    q.bytes = next_bytes.unwrap_or(q.bytes);
                    q.items.push_back(item);
                    self.counts[idx].store(q.items.len(), Ordering::Release);
                    true
                }
            }
            Lane::Control => {
                let mut q = lock_unpoisoned(&self.control);
                let next_bytes = q.bytes.checked_add(item.bytes.len());
                if self.closed.load(Ordering::Acquire)
                    || q.items.len() >= self.limits.control_messages
                    || next_bytes.is_none_or(|b| b > self.limits.control_bytes)
                {
                    false
                } else {
                    q.bytes = next_bytes.unwrap_or(q.bytes);
                    q.items.push_back(item);
                    self.counts[idx].store(q.items.len(), Ordering::Release);
                    true
                }
            }
            Lane::Bulk => {
                let mut q = lock_unpoisoned(&self.bulk);
                if self.closed.load(Ordering::Acquire) {
                    false
                } else if q.push(item, self.limits.bulk_messages, self.limits.bulk_bytes) {
                    self.counts[idx].store(q.len, Ordering::Release);
                    true
                } else {
                    false
                }
            }
        };
        if accepted {
            self.wake.ring();
            true
        } else {
            self.dropped[idx].fetch_add(1, Ordering::Relaxed);
            self.counters
                .dropped_queue_full
                .fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Removes the next message from `lane`'s queue (`Bulk` pops round-robin
    /// by partition).
    pub fn pop(&self, lane: Lane) -> Option<QueuedMessage> {
        let idx = lane.index();
        if self.counts[idx].load(Ordering::Acquire) == 0 {
            return None;
        }
        let msg = match lane {
            Lane::Protocol => {
                let mut q = lock_unpoisoned(&self.protocol);
                let item = q.items.pop_front()?;
                q.bytes = q.bytes.saturating_sub(item.bytes.len());
                self.counts[idx].store(q.items.len(), Ordering::Release);
                item
            }
            Lane::Control => {
                let mut q = lock_unpoisoned(&self.control);
                let item = q.items.pop_front()?;
                q.bytes = q.bytes.saturating_sub(item.bytes.len());
                self.counts[idx].store(q.items.len(), Ordering::Release);
                item
            }
            Lane::Bulk => {
                let mut q = lock_unpoisoned(&self.bulk);
                let item = q.pop()?;
                self.counts[idx].store(q.len, Ordering::Release);
                item
            }
        };
        Some(msg)
    }

    /// Removes the next message from `lane`'s queue only if its payload fits
    /// within `max_len` bytes, leaving larger messages in the queue.
    pub fn pop_if_fits(&self, lane: Lane, max_len: usize) -> Option<QueuedMessage> {
        let idx = lane.index();
        if self.counts[idx].load(Ordering::Acquire) == 0 {
            return None;
        }
        let msg = match lane {
            Lane::Protocol => {
                let mut q = lock_unpoisoned(&self.protocol);
                if q.items.front()?.bytes.len() > max_len {
                    return None;
                }
                let item = q.items.pop_front()?;
                q.bytes = q.bytes.saturating_sub(item.bytes.len());
                self.counts[idx].store(q.items.len(), Ordering::Release);
                item
            }
            Lane::Control => {
                let mut q = lock_unpoisoned(&self.control);
                if q.items.front()?.bytes.len() > max_len {
                    return None;
                }
                let item = q.items.pop_front()?;
                q.bytes = q.bytes.saturating_sub(item.bytes.len());
                self.counts[idx].store(q.items.len(), Ordering::Release);
                item
            }
            Lane::Bulk => {
                let mut q = lock_unpoisoned(&self.bulk);
                let item = q.pop_if_fits(max_len)?;
                self.counts[idx].store(q.len, Ordering::Release);
                item
            }
        };
        Some(msg)
    }

    /// Lock-free emptiness query readable by producers and the sender.
    #[inline]
    pub fn is_empty(&self, lane: Lane) -> bool {
        self.counts[lane.index()].load(Ordering::Acquire) == 0
    }

    /// Lock-free emptiness query across all three traffic classes.
    #[inline]
    pub fn is_all_empty(&self) -> bool {
        self.counts[0].load(Ordering::Acquire) == 0
            && self.counts[1].load(Ordering::Acquire) == 0
            && self.counts[2].load(Ordering::Acquire) == 0
    }

    /// Current message count in `lane`'s queue.
    #[inline]
    pub fn len(&self, lane: Lane) -> usize {
        self.counts[lane.index()].load(Ordering::Acquire)
    }

    /// Current buffered payload bytes in `lane`'s queue.
    pub fn bytes(&self, lane: Lane) -> usize {
        match lane {
            Lane::Protocol => lock_unpoisoned(&self.protocol).bytes,
            Lane::Control => lock_unpoisoned(&self.control).bytes,
            Lane::Bulk => lock_unpoisoned(&self.bulk).bytes,
        }
    }

    /// Number of messages dropped because `lane`'s queue was full.
    #[inline]
    pub fn dropped(&self, lane: Lane) -> u64 {
        self.dropped[lane.index()].load(Ordering::Relaxed)
    }

    /// Oldest waiting message age in `lane`, if non-empty.
    pub fn oldest_age(&self, lane: Lane, now: Instant) -> Option<Duration> {
        let oldest = match lane {
            Lane::Protocol => lock_unpoisoned(&self.protocol)
                .items
                .front()
                .map(|m| m.enqueued_at),
            Lane::Control => lock_unpoisoned(&self.control)
                .items
                .front()
                .map(|m| m.enqueued_at),
            Lane::Bulk => lock_unpoisoned(&self.bulk).oldest_enqueued(),
        }?;
        Some(now.saturating_duration_since(oldest))
    }

    /// Configured class limits.
    #[inline]
    pub const fn limits(&self) -> ClassLimits {
        self.limits
    }
}

/// One decoded frame from a modelled peer TCP byte stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireItem {
    /// A partition message (bit 31 clear, non-zero length).
    Message(Bytes),
    /// A keep-alive frame of length 0.
    KeepAlive,
    /// A decoded kind-5 RDMA control frame.
    Control(ControlFrame),
    /// A kind-5 control frame with an unknown sub-kind byte, skipped.
    UnknownControlSubKind(u8),
    /// A node-level frame of another kind (or skipped by an older node).
    SkippedNodeFrame,
}

/// Appends one partition message framed with its 4-byte little-endian length
/// prefix to `out`. Returns `false` without modifying `out` when `message`
/// reaches or exceeds bit 31 ([`NODE_FRAME`]).
pub fn encode_tcp_message(out: &mut Vec<u8>, message: &[u8]) -> bool {
    if message.len() >= NODE_FRAME as usize {
        return false;
    }
    let len = message.len() as u32;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(message);
    true
}

/// Parses a gathered TCP wire buffer into partition messages and control frames.
///
/// When `understands_rdma` is `false`, models an older peer that skips every
/// bit-31 node-level frame by its length without decoding it. When `true`,
/// node-level frames of other kinds are skipped while malformed kind-5 frames
/// return an error.
pub fn parse_tcp_wire(
    mut bytes: &[u8],
    max_message: usize,
    understands_rdma: bool,
) -> Result<Vec<WireItem>, &'static str> {
    let mut items = Vec::new();
    while !bytes.is_empty() {
        let Some((head, rest)) = bytes.split_at_checked(4) else {
            return Err("truncated TCP frame length");
        };
        let word = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let len = (word & !NODE_FRAME) as usize;
        if len > max_message {
            return Err("TCP frame exceeds max_message");
        }
        let Some((body, tail)) = rest.split_at_checked(len) else {
            return Err("truncated TCP frame body");
        };
        if word & NODE_FRAME != 0 {
            if !understands_rdma {
                items.push(WireItem::SkippedNodeFrame);
            } else {
                match ControlFrame::decode_frame(body) {
                    Ok(Decoded::Frame(frame)) => items.push(WireItem::Control(frame)),
                    Ok(Decoded::UnknownSubKind(sub)) => {
                        items.push(WireItem::UnknownControlSubKind(sub));
                    }
                    Err(ControlError::WrongKind(_)) => items.push(WireItem::SkippedNodeFrame),
                    Err(_) => return Err("invalid kind-5 RDMA control frame"),
                }
            }
        } else if len == 0 {
            items.push(WireItem::KeepAlive);
        } else {
            items.push(WireItem::Message(Bytes::copy_from_slice(body)));
        }
        bytes = tail;
    }
    Ok(items)
}

/// Gathered TCP output written by one call to [`PeerSender::step`].
#[derive(Clone, Debug, Default)]
pub struct TcpWriteBatch {
    /// Raw wire bytes framed identically to `TcpLinks`.
    pub bytes: Vec<u8>,
    /// Number of partition messages included in `bytes` (new and resent).
    pub messages: u64,
    /// Subset of `messages` drawn from RDMA fallback resend blocks (already
    /// counted in `rdma_sent`).
    pub resent_messages: u64,
    /// Number of control frames included in `bytes`.
    pub controls: u64,
}

impl TcpWriteBatch {
    /// Clears the batch while retaining its allocated buffer capacity.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.messages = 0;
        self.resent_messages = 0;
        self.controls = 0;
    }

    /// True when no bytes were written.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn push_control(&mut self, frame: &ControlFrame) {
        if frame.try_encode_wire(&mut self.bytes).is_ok() {
            self.controls = self.controls.saturating_add(1);
        }
    }

    fn push_message(&mut self, msg: &[u8]) {
        if encode_tcp_message(&mut self.bytes, msg) {
            self.messages = self.messages.saturating_add(1);
        }
    }
}

/// Shared coordinator-to-sender channel for one peer.
pub struct PeerShared {
    peer: u16,
    ask: Arc<AskWord>,
    queues: Arc<ClassQueues>,
    current: Mutex<Option<Arc<SessionHandle>>>,
    current_id: AtomicU64,
    switch_targets: [Mutex<Option<Arc<SessionHandle>>>; 3],
    outbound_control: Mutex<VecDeque<ControlFrame>>,
    close_requests: Mutex<VecDeque<(u64, Cause)>>,
    last_done_id: AtomicU64,
    counters: Arc<AtomicCounters>,
}

impl PeerShared {
    /// Creates shared state for `peer`.
    pub fn new(
        peer: u16,
        limits: ClassLimits,
        wake: Arc<Wake>,
        counters: Arc<AtomicCounters>,
    ) -> Self {
        let queues = Arc::new(ClassQueues::new(limits, wake, Arc::clone(&counters)));
        Self::with_queues(peer, queues, counters)
    }

    /// Creates shared state for `peer` reusing existing bounded class `queues`
    /// and their wake-up signal so TCP-only peers attach to RDMA without
    /// swapping queues.
    pub fn with_queues(peer: u16, queues: Arc<ClassQueues>, counters: Arc<AtomicCounters>) -> Self {
        let ask = Arc::new(AskWord::new(Arc::clone(queues.wake())));
        Self {
            peer,
            ask,
            queues,
            current: Mutex::new(None),
            current_id: AtomicU64::new(0),
            switch_targets: [Mutex::new(None), Mutex::new(None), Mutex::new(None)],
            outbound_control: Mutex::new(VecDeque::new()),
            close_requests: Mutex::new(VecDeque::new()),
            last_done_id: AtomicU64::new(0),
            counters,
        }
    }

    /// Peer replica identifier.
    #[inline]
    pub const fn peer(&self) -> u16 {
        self.peer
    }

    /// Peer's atomic request bitmask.
    #[inline]
    pub fn ask(&self) -> &Arc<AskWord> {
        &self.ask
    }

    /// Peer's three bounded TCP/RDMA class queues.
    #[inline]
    pub fn queues(&self) -> &Arc<ClassQueues> {
        &self.queues
    }

    /// Installs `session` as the peer's current session.
    pub fn set_current(&self, session: Option<Arc<SessionHandle>>) {
        let id = session.as_ref().map_or(0, |s| s.session_id);
        *lock_unpoisoned(&self.current) = session;
        self.current_id.store(id, Ordering::Release);
    }

    /// Returns the peer's current session, if any.
    pub fn current_session(&self) -> Option<Arc<SessionHandle>> {
        if self.current_id.load(Ordering::Acquire) == 0 {
            return None;
        }
        lock_unpoisoned(&self.current).clone()
    }

    /// Whether `session_id` names this peer's current session.
    #[inline]
    pub fn is_current(&self, session_id: u64) -> bool {
        session_id != 0 && self.current_id.load(Ordering::Acquire) == session_id
    }

    /// Stores `session` as the switch target for `lane`, sets its switch bit
    /// in `ask`, and rings the sender's wake-up.
    pub fn request_switch(&self, lane: Lane, session: Arc<SessionHandle>) {
        *lock_unpoisoned(&self.switch_targets[lane.index()]) = Some(session);
        self.ask.set(AskWord::switch_bit(lane));
    }

    fn take_switch_target(&self, lane: Lane) -> Option<Arc<SessionHandle>> {
        lock_unpoisoned(&self.switch_targets[lane.index()]).take()
    }

    /// Queues a kind-5 control frame to be written strictly on this peer's
    /// dialled outbound TCP connection, and rings the sender.
    ///
    /// Bounded at `MAX_OUTBOUND_CONTROL` (`64`) frames so a hostile kind-5
    /// flood cannot grow memory without limit: best-effort frames (`Ping`,
    /// `Pong`, `No`, `Offer`, `Accept`) are dropped when full, while critical
    /// lifecycle frames (`Down`, `Switch`) deduplicate identical entries and
    /// evict the oldest non-critical frame first.
    pub fn queue_control(&self, frame: ControlFrame) {
        const MAX_OUTBOUND_CONTROL: usize = 64;
        fn is_critical(f: &ControlFrame) -> bool {
            matches!(f, ControlFrame::Down { .. } | ControlFrame::Switch { .. })
        }

        let mut q = lock_unpoisoned(&self.outbound_control);
        if q.len() >= MAX_OUTBOUND_CONTROL {
            if !is_critical(&frame) {
                return;
            }
            if q.contains(&frame) {
                drop(q);
                self.ask.set(AskWord::CONTROL_TCP);
                return;
            }
            if let Some(pos) = q.iter().position(|f| !is_critical(f)) {
                q.remove(pos);
            } else {
                q.pop_front();
            }
        }
        q.push_back(frame);
        drop(q);
        self.ask.set(AskWord::CONTROL_TCP);
    }

    /// Whether at least one outbound kind-5 control frame is queued.
    pub fn has_outbound_control(&self) -> bool {
        !lock_unpoisoned(&self.outbound_control).is_empty()
    }

    /// Drains all queued outbound TCP control frames into `out`.
    pub fn drain_control(&self, out: &mut Vec<ControlFrame>) {
        let mut q = lock_unpoisoned(&self.outbound_control);
        out.extend(q.drain(..));
    }

    pub(crate) fn note_close_request(&self, session_id: u64, cause: Cause) {
        lock_unpoisoned(&self.close_requests).push_back((session_id, cause));
    }

    fn drain_close_requests(&self, out: &mut Vec<(u64, Cause)>) {
        let mut q = lock_unpoisoned(&self.close_requests);
        out.extend(q.drain(..));
    }

    fn mark_session_done(&self, session_id: u64) {
        self.last_done_id.store(session_id, Ordering::Release);
    }

    /// Most recent session identifier marked [`HandoverState::Done`] by the sender.
    #[inline]
    pub fn last_done_id(&self) -> u64 {
        self.last_done_id.load(Ordering::Acquire)
    }

    /// Shared node counters.
    #[inline]
    pub fn counters(&self) -> &Arc<AtomicCounters> {
        &self.counters
    }
}

/// Maximum inline SEND byte size staged on the stack by [`DirectLanePoster`].
const DIRECT_INLINE_MAX: usize = 512;

/// Outcome of attempting a non-blocking direct RDMA SEND from a caller thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectPostOutcome {
    /// All messages were posted directly on the lane (or recorded in `resend`
    /// on a post failure and must **not** be re-queued).
    Accepted,
    /// Either the per-lane lock `S(L)` or the buffer owner lock was busy.
    Contended,
    /// Ordering, credit window, batch size, version, or buffer availability
    /// requires handing the messages to the peer's class queue.
    Queued,
    /// The lane is not on an active, postable RDMA session (or was disarmed).
    Fallback,
}

/// One message whose first byte has been posted onto an RDMA lane.
#[derive(Clone, Debug)]
struct ResentEntry {
    seq: u64,
    version: u16,
    bytes: Bytes,
    enqueued_at: Instant,
    /// SEND number of the fragment carrying this message's final byte, or
    /// `None` while the message is still posted in part (or failed mid-post).
    last_send: Option<u64>,
    /// Whether this message was already counted in `counters.rdma_sent`.
    counted_sent: bool,
}

/// Snapshot of a closed session's fallback queues while its lanes drain over TCP.
struct HoldingState {
    session: Arc<SessionHandle>,
    prepared: bool,
    resend: [VecDeque<ResentEntry>; 3],
    resend_block: [VecDeque<(QueuedMessage, bool)>; 3],
    held: [VecDeque<QueuedMessage>; 3],
    handed_over: [bool; 3],
}

impl HoldingState {
    fn new(session: Arc<SessionHandle>) -> Self {
        Self {
            session,
            prepared: false,
            resend: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            resend_block: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            held: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            handed_over: [false; 3],
        }
    }
}

/// Closes `session` and its queue pairs without holding any per-lane lock `S(L)`,
/// queuing `Down` once and asking the peer sender to fall back.
fn fail_session_unlocked<V: Verbs>(
    owner_lock: &Arc<Mutex<Owner<V>>>,
    shared: &PeerShared,
    session: &SessionHandle,
    cause: Cause,
    now: Instant,
) {
    let closed = session.close(cause, now);
    {
        let mut owner = lock_unpoisoned(owner_lock);
        for lane in Lane::ALL {
            let posting = session.postings[lane.index()];
            if owner_matches_posting(&owner, posting) {
                let _ = owner.close(posting.slot);
            }
        }
    }
    if closed.first {
        shared.counters.note_cause(cause);
        shared.queue_control(ControlFrame::Down {
            session_id: session.session_id,
            unknown: false,
            delivered: closed.delivered,
        });
        shared.note_close_request(session.session_id, cause);
    }
    shared.ask.set(AskWord::FALL_BACK_ALL);
}

/// Acquires per-lane lock `S(L)`. If a prior holder panicked and poisoned the
/// mutex, clears poison, releases `S(L)`, closes any active session outside
/// `S(L)`, and re-acquires cleanly.
fn lock_lane<'a, V: Verbs>(
    lane_lock: &'a Mutex<LaneSendState>,
    owner_lock: &Arc<Mutex<Owner<V>>>,
    shared: &PeerShared,
    now: Instant,
) -> MutexGuard<'a, LaneSendState> {
    match lane_lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            lane_lock.clear_poison();
            let session = guard.active_session.take();
            guard.partial = None;
            guard.sender_holding = false;
            drop(guard);
            if let Some(session) = session {
                fail_session_unlocked(owner_lock, shared, &session, Cause::Panic, now);
            }
            lane_lock.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }
}

/// Tracks the single posting thread on one lane's queue pairs (O(1) memory).
#[derive(Default)]
struct PosterAudit {
    thread: Option<ThreadId>,
    multi_thread: bool,
    posts: u64,
}

impl PosterAudit {
    fn record(&mut self) {
        let here = std::thread::current().id();
        match self.thread {
            None => self.thread = Some(here),
            Some(prev) if prev != here => self.multi_thread = true,
            Some(_) => {}
        }
        self.posts = self.posts.saturating_add(1);
    }
}

/// Per-lane sender state guarded by per-lane lock `S(L)`.
///
/// Lock order: `W` (TCP write slot) -> `S(L)` -> `Q(L)` or `O` (`Owner`).
/// At most one `S(L)` is held at a time. Callers drop `S(L)` before closing a
/// session (`R`).
struct LaneSendState {
    lane: Lane,
    transport: Transport,
    active_session: Option<Arc<SessionHandle>>,
    deferred_switch: Option<Arc<SessionHandle>>,
    /// True while the peer sender holds unposted data for this lane outside `pending`.
    sender_holding: bool,
    /// Messages taken from the class queue with zero bytes posted.
    pending: VecDeque<QueuedMessage>,
    pending_bytes: usize,
    /// Messages with at least one byte posted on the active session.
    resend: VecDeque<ResentEntry>,
    /// Byte offset inside the wire framing of `resend.back()` when posted in part.
    partial: Option<usize>,
    /// `(session_id, posting.generation)` owning `writer` and `seal`.
    writer_key: Option<(u64, u32)>,
    writer: Option<Writer>,
    seal: Option<EpochSeal>,
    next_seq: u64,
    total_sends_posted: u64,
    last_credit_packed: u64,
    last_credit_30: u32,
    peer_credits_unwrapped: u64,
    last_sent_credits: u64,
    switch_credit_only_seq: u64,
    /// SEND number of the first `Data` fragment posted after switching to RDMA.
    first_data_send_after_switch: Option<u64>,
    switch_repeat_at: Option<Instant>,
    stalled_since: Option<Instant>,
    handed_over: Option<(u64, u32)>,
    pending_probe: bool,
    pending_probe_answer: bool,
    pending_credit: bool,
    max_outstanding: u64,
    credit_only_posted: u64,
    direct_scratch: Vec<Bytes>,
    audit: PosterAudit,
}

impl LaneSendState {
    fn new(lane: Lane) -> Self {
        Self {
            lane,
            transport: Transport::Tcp,
            active_session: None,
            deferred_switch: None,
            sender_holding: false,
            pending: VecDeque::new(),
            pending_bytes: 0,
            resend: VecDeque::new(),
            partial: None,
            writer_key: None,
            writer: None,
            seal: None,
            next_seq: 0,
            total_sends_posted: 0,
            last_credit_packed: 0,
            last_credit_30: 0,
            peer_credits_unwrapped: 0,
            last_sent_credits: 0,
            switch_credit_only_seq: 0,
            first_data_send_after_switch: None,
            switch_repeat_at: None,
            stalled_since: None,
            handed_over: None,
            pending_probe: false,
            pending_probe_answer: false,
            pending_credit: false,
            max_outstanding: 0,
            credit_only_posted: 0,
            direct_scratch: Vec::new(),
            audit: PosterAudit::default(),
        }
    }

    #[inline]
    fn outstanding(&self) -> u64 {
        self.total_sends_posted
            .saturating_sub(self.peer_credits_unwrapped)
    }

    #[inline]
    fn is_handed_over(&self, session: &SessionHandle) -> bool {
        let posting = session.postings[self.lane.index()];
        self.handed_over == Some((session.session_id, posting.generation))
    }

    fn reset_session_fields(&mut self) {
        self.writer_key = None;
        self.writer = None;
        self.seal = None;
        self.next_seq = 0;
        self.total_sends_posted = 0;
        self.last_credit_packed = 0;
        self.last_credit_30 = 0;
        self.peer_credits_unwrapped = 0;
        self.last_sent_credits = 0;
        self.switch_credit_only_seq = 0;
        self.first_data_send_after_switch = None;
        self.switch_repeat_at = None;
        self.stalled_since = None;
        self.pending_probe = false;
        self.pending_probe_answer = false;
        self.pending_credit = false;
        self.partial = None;
    }

    fn pending_is_full(&self, limits: ClassLimits) -> bool {
        self.pending.len() >= limits.max_messages(self.lane)
            || self.pending_bytes >= limits.max_bytes(self.lane)
    }

    fn pending_room_bytes(&self, limits: ClassLimits) -> usize {
        if self.pending.is_empty() {
            usize::MAX
        } else {
            limits
                .max_bytes(self.lane)
                .saturating_sub(self.pending_bytes)
        }
    }

    fn push_pending(&mut self, msg: QueuedMessage) {
        self.pending_bytes = self.pending_bytes.saturating_add(msg.bytes.len());
        self.pending.push_back(msg);
    }

    fn pop_pending(&mut self) -> Option<QueuedMessage> {
        let msg = self.pending.pop_front()?;
        self.pending_bytes = self.pending_bytes.saturating_sub(msg.bytes.len());
        Some(msg)
    }

    fn ensure_writer(
        &mut self,
        session: &SessionHandle,
        keys: Option<&Arc<dyn RdmaKeys>>,
        epoch_len: u64,
    ) -> Result<(), ()> {
        let idx = self.lane.index();
        let key = (session.session_id, session.postings[idx].generation);
        if self.writer_key == Some(key) {
            return Ok(());
        }
        let sealed = session.is_sealed();
        let seal = if sealed {
            let keys = keys.ok_or(())?;
            let key_gen = session.key_gen_out().ok_or(())?;
            let nonce_b = session.nonce_b().ok_or(())?;
            let base = KeyParams {
                cluster_id: session.cluster_id,
                sender: session.local,
                receiver: session.peer,
                peer: session.peer,
                direction: Direction::Out,
                lane: self.lane,
                session_id: session.session_id,
                nonce_a: session.nonce_a,
                nonce_b,
                epoch: 0,
            };
            Some(EpochSeal::new(Arc::clone(keys), base, key_gen, epoch_len))
        } else {
            None
        };
        let keep_probe = self.pending_probe;
        let keep_answer = self.pending_probe_answer;
        let keep_credit = self.pending_credit;
        self.reset_session_fields();
        self.pending_probe = keep_probe;
        self.pending_probe_answer = keep_answer;
        self.pending_credit = keep_credit;
        self.writer_key = Some(key);
        self.writer = Some(Writer::new(session.session_low(), self.lane, sealed));
        self.seal = seal;
        Ok(())
    }

    fn refresh_peer_credits(&mut self, session: &SessionHandle) -> Result<bool, Cause> {
        let idx = self.lane.index();
        let packed = session.peer_credits_packed[idx].load(Ordering::Acquire);
        if packed == self.last_credit_packed {
            return Ok(false);
        }
        let reported_30 = (packed as u32) & CREDIT_MASK;
        let delta = reported_30.wrapping_sub(self.last_credit_30) & CREDIT_MASK;
        let new_total = self
            .peer_credits_unwrapped
            .checked_add(u64::from(delta))
            .ok_or(Cause::CheckFailed)?;
        if new_total > self.total_sends_posted {
            return Err(Cause::CheckFailed);
        }
        self.last_credit_packed = packed;
        self.last_credit_30 = reported_30;
        let moved = new_total > self.peer_credits_unwrapped;
        self.peer_credits_unwrapped = new_total;
        while let Some(front) = self.resend.front() {
            match front.last_send {
                Some(last_send) if self.peer_credits_unwrapped > last_send => {
                    self.resend.pop_front();
                }
                _ => break,
            }
        }
        if self.transport == Transport::Rdma(session.session_id) {
            let co_seq = session.credit_only_seq[idx].load(Ordering::Acquire);
            let data_acked = self
                .first_data_send_after_switch
                .is_some_and(|first| self.peer_credits_unwrapped > first);
            if co_seq != self.switch_credit_only_seq || data_acked {
                self.switch_repeat_at = None;
            }
        }
        Ok(moved)
    }

    fn post_probe_kind<V: Verbs>(
        &mut self,
        owner_lock: &Arc<Mutex<Owner<V>>>,
        session: &SessionHandle,
        keys: Option<&Arc<dyn RdmaKeys>>,
        epoch_len: u64,
        payload: &[u8; PROBE_PAYLOAD_LEN],
        is_answer: bool,
    ) -> Result<bool, Cause> {
        if self.ensure_writer(session, keys, epoch_len).is_err() {
            return Err(Cause::KeysChanged);
        }
        let idx = self.lane.index();
        let posting = session.postings[idx];
        let shape = session.shapes[idx];
        if self.outstanding() >= u64::from(shape.recv) {
            return Ok(false);
        }
        let needed = min_fragment_len(session.is_sealed()) + PROBE_PAYLOAD_LEN;
        let credits = session.reportable_credits(self.lane);
        let credits_30 = (credits as u32) & CREDIT_MASK;

        let mut owner = lock_unpoisoned(owner_lock);
        if !session.state.takes_posts() || !owner_matches_posting(&owner, posting) {
            return Ok(false);
        }
        if needed <= shape.inline as usize {
            let mut stack_buf = [0u8; SEALED_OVERHEAD + PROBE_PAYLOAD_LEN];
            let Some(writer) = self.writer.as_mut() else {
                return Err(Cause::CheckFailed);
            };
            let Some(next_num) = writer.next_send() else {
                return Err(Cause::CheckFailed);
            };
            let seal = match self.seal.as_mut() {
                Some(es) => Some(es.for_send(next_num).ok_or(Cause::KeysChanged)?),
                None => None,
            };
            let written = if is_answer {
                writer.write_probe_answer(payload, credits_30, &mut stack_buf[..needed], seal)
            } else {
                writer.write_probe(payload, credits_30, &mut stack_buf[..needed], seal)
            }
            .map_err(|_| Cause::CheckFailed)?;
            self.audit.record();
            let res = owner.post_small(
                posting.slot,
                &stack_buf[..written.len as usize],
                Some(written.immediate),
            );
            if writer.record_post(res).is_err() {
                return Err(Cause::PostFailed);
            }
            self.total_sends_posted = self.total_sends_posted.saturating_add(1);
            self.last_sent_credits = credits;
            session.note_sent_credits(self.lane, credits);
            return Ok(true);
        }

        let Some(mut writing) = owner.writer(posting.slot) else {
            return Ok(false);
        };
        let Some(writer) = self.writer.as_mut() else {
            return Err(Cause::CheckFailed);
        };
        let Some(next_num) = writer.next_send() else {
            return Err(Cause::CheckFailed);
        };
        let seal = match self.seal.as_mut() {
            Some(es) => Some(es.for_send(next_num).ok_or(Cause::KeysChanged)?),
            None => None,
        };
        let written = if is_answer {
            writer.write_probe_answer(payload, credits_30, writing.bytes_mut(), seal)
        } else {
            writer.write_probe(payload, credits_30, writing.bytes_mut(), seal)
        }
        .map_err(|_| Cause::CheckFailed)?;
        self.audit.record();
        if writer
            .record_post(writing.post(written.len, Some(written.immediate)))
            .is_err()
        {
            return Err(Cause::PostFailed);
        }
        self.total_sends_posted = self.total_sends_posted.saturating_add(1);
        self.last_sent_credits = credits;
        session.note_sent_credits(self.lane, credits);
        Ok(true)
    }

    fn post_credit_only<V: Verbs>(
        &mut self,
        owner_lock: &Arc<Mutex<Owner<V>>>,
        session: &SessionHandle,
        keys: Option<&Arc<dyn RdmaKeys>>,
        epoch_len: u64,
    ) -> Result<bool, Cause> {
        if self.ensure_writer(session, keys, epoch_len).is_err() {
            return Err(Cause::KeysChanged);
        }
        let idx = self.lane.index();
        let posting = session.postings[idx];
        let shape = session.shapes[idx];
        if self.outstanding() >= u64::from(shape.recv) {
            return Ok(false);
        }
        let needed = min_fragment_len(session.is_sealed());
        let credits = session.reportable_credits(self.lane);
        let credits_30 = (credits as u32) & CREDIT_MASK;

        let mut owner = lock_unpoisoned(owner_lock);
        if !session.state.takes_posts() || !owner_matches_posting(&owner, posting) {
            return Ok(false);
        }
        if needed <= shape.inline as usize {
            let mut stack_buf = [0u8; SEALED_OVERHEAD];
            let Some(writer) = self.writer.as_mut() else {
                return Err(Cause::CheckFailed);
            };
            let Some(next_num) = writer.next_send() else {
                return Err(Cause::CheckFailed);
            };
            let seal = match self.seal.as_mut() {
                Some(es) => Some(es.for_send(next_num).ok_or(Cause::KeysChanged)?),
                None => None,
            };
            let written = writer
                .write_credit_only(&mut stack_buf[..needed], credits_30, seal)
                .map_err(|_| Cause::CheckFailed)?;
            self.audit.record();
            let res = owner.post_small(
                posting.slot,
                &stack_buf[..written.len as usize],
                Some(written.immediate),
            );
            if writer.record_post(res).is_err() {
                return Err(Cause::PostFailed);
            }
            self.total_sends_posted = self.total_sends_posted.saturating_add(1);
            self.last_sent_credits = credits;
            session.note_sent_credits(self.lane, credits);
            self.credit_only_posted = self.credit_only_posted.saturating_add(1);
            return Ok(true);
        }

        let Some(mut writing) = owner.writer(posting.slot) else {
            return Ok(false);
        };
        let Some(writer) = self.writer.as_mut() else {
            return Err(Cause::CheckFailed);
        };
        let Some(next_num) = writer.next_send() else {
            return Err(Cause::CheckFailed);
        };
        let seal = match self.seal.as_mut() {
            Some(es) => Some(es.for_send(next_num).ok_or(Cause::KeysChanged)?),
            None => None,
        };
        let written = writer
            .write_credit_only(writing.bytes_mut(), credits_30, seal)
            .map_err(|_| Cause::CheckFailed)?;
        self.audit.record();
        if writer
            .record_post(writing.post(written.len, Some(written.immediate)))
            .is_err()
        {
            return Err(Cause::PostFailed);
        }
        self.total_sends_posted = self.total_sends_posted.saturating_add(1);
        self.last_sent_credits = credits;
        session.note_sent_credits(self.lane, credits);
        self.credit_only_posted = self.credit_only_posted.saturating_add(1);
        Ok(true)
    }

    fn post_one_data_fragment<V: Verbs>(
        &mut self,
        owner_lock: &Arc<Mutex<Owner<V>>>,
        shared: &PeerShared,
        session: &SessionHandle,
        pack_scratch: &mut Vec<Bytes>,
    ) -> Result<bool, Cause> {
        let idx = self.lane.index();
        let posting = session.postings[idx];
        let payload_cap = max_payload(session.is_sealed());
        let credits = session.reportable_credits(self.lane);
        let credits_30 = (credits as u32) & CREDIT_MASK;

        let mut owner = lock_unpoisoned(owner_lock);
        if !session.state.takes_posts() || !owner_matches_posting(&owner, posting) {
            return Ok(false);
        }
        let Some(mut writing) = owner.writer(posting.slot) else {
            return Ok(false);
        };

        pack_scratch.clear();
        let had_partial = self.partial.is_some();
        let mut planned_bytes = 0usize;
        if let Some(off) = self.partial {
            let Some(tail) = self.resend.back() else {
                return Err(Cause::CheckFailed);
            };
            let rem = (MESSAGE_LEN_PREFIX + tail.bytes.len()).saturating_sub(off);
            pack_scratch.push(tail.bytes.clone());
            planned_bytes = planned_bytes.saturating_add(rem);
        }
        for msg in &self.pending {
            if planned_bytes >= payload_cap {
                break;
            }
            pack_scratch.push(msg.bytes.clone());
            planned_bytes = planned_bytes
                .saturating_add(MESSAGE_LEN_PREFIX)
                .saturating_add(msg.bytes.len());
        }
        if pack_scratch.is_empty() {
            return Ok(false);
        }

        let mut cursor = Cursor {
            message: 0,
            offset: self.partial.unwrap_or(0),
        };
        let Some(writer) = self.writer.as_mut() else {
            pack_scratch.clear();
            return Err(Cause::CheckFailed);
        };
        let Some(next_num) = writer.next_send() else {
            pack_scratch.clear();
            return Err(Cause::CheckFailed);
        };
        let seal = match self.seal.as_mut() {
            Some(es) => match es.for_send(next_num) {
                Some(s) => Some(s),
                None => {
                    pack_scratch.clear();
                    return Err(Cause::KeysChanged);
                }
            },
            None => None,
        };
        let written = match writer.write_data(
            pack_scratch,
            &mut cursor,
            writing.bytes_mut(),
            credits_30,
            seal,
        ) {
            Ok(w) => w,
            Err(_) => {
                pack_scratch.clear();
                return Err(Cause::CheckFailed);
            }
        };
        pack_scratch.clear();

        self.audit.record();
        let post_result = writer.record_post(writing.post(written.len, Some(written.immediate)));
        let send_num = written.send_number;
        let post_ok = post_result.is_ok();

        // Single-list invariant: every message with >= 1 byte packed enters `resend`
        // and leaves `pending` immediately, whether the post succeeded or failed.
        let touched_total = if cursor.offset > 0 {
            cursor.message + 1
        } else {
            cursor.message
        };
        let finished_count = cursor.message;
        let start_from_pending = usize::from(had_partial);
        if had_partial
            && finished_count >= 1
            && post_ok
            && let Some(tail) = self.resend.back_mut()
        {
            tail.last_send = Some(send_num);
        }
        let mut newly_started = 0u64;
        for scratch_idx in start_from_pending..touched_total {
            if let Some(msg) = self.pop_pending() {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.saturating_add(1);
                let finished = scratch_idx < finished_count;
                self.resend.push_back(ResentEntry {
                    seq,
                    version: msg.version,
                    bytes: msg.bytes,
                    enqueued_at: msg.enqueued_at,
                    last_send: (finished && post_ok).then_some(send_num),
                    counted_sent: post_ok,
                });
                newly_started = newly_started.saturating_add(1);
            }
        }

        if !post_ok {
            self.partial = None;
            return Err(Cause::PostFailed);
        }

        self.partial = (cursor.offset > 0).then_some(cursor.offset);
        self.first_data_send_after_switch.get_or_insert(send_num);
        self.total_sends_posted = self.total_sends_posted.saturating_add(1);
        let out = self.outstanding();
        if out > self.max_outstanding {
            self.max_outstanding = out;
        }
        self.last_sent_credits = credits;
        session.note_sent_credits(self.lane, credits);
        if newly_started > 0 {
            shared
                .counters
                .rdma_sent
                .fetch_add(newly_started, Ordering::Relaxed);
        }
        Ok(true)
    }
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// Non-blocking direct RDMA poster handle for one peer lane (`S(L)`).
///
/// Holds only a [`Weak`] reference to the buffer owner so `Node::stop` can
/// reclaim exclusive ownership once all [`PeerSender`] instances exit and
/// every poster is disarmed.
pub struct DirectLanePoster<V: Verbs> {
    lane: Lane,
    lane_state: Arc<Mutex<LaneSendState>>,
    shared: Arc<PeerShared>,
    owner: Weak<Mutex<Owner<V>>>,
    disarmed: AtomicBool,
    in_flight: AtomicUsize,
}

impl<V: Verbs> DirectLanePoster<V> {
    /// Attempts to post `messages` (all belonging to `self.lane`) directly as a
    /// single RDMA SEND.
    ///
    /// On the normal path this never blocks the caller thread (both `S(L)` and
    /// the buffer owner lock are acquired strictly via `try_lock`). On rare
    /// terminal session errors (poisoned lock, invalid credit jump, exhausted
    /// seal key generation, or a failed verbs post), `S(L)` and `O` are dropped
    /// first and the session is closed immediately via `fail_session_unlocked`
    /// (which briefly acquires `R` and `O` to emit `Down` and move queue pairs
    /// into the error state).
    pub fn try_post(&self, messages: &[(u16, Bytes)], now: Instant) -> DirectPostOutcome {
        if messages.is_empty() {
            return DirectPostOutcome::Accepted;
        }
        // Dekker pair with `disarm()`: declare in-flight BEFORE reading
        // `disarmed`, and keep `_in_flight` as the outermost local so every
        // upgraded `Arc<Mutex<Owner<V>>>` (including on error/unwind paths)
        // drops strictly before `in_flight` returns to 0.
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        let _in_flight = InFlightGuard(&self.in_flight);
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.disarmed.load(Ordering::Acquire) {
            return DirectPostOutcome::Fallback;
        }
        let mut l = match self.lane_state.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return DirectPostOutcome::Contended,
            Err(TryLockError::Poisoned(poisoned)) => {
                let mut guard = poisoned.into_inner();
                self.lane_state.clear_poison();
                let session = guard.active_session.take();
                guard.partial = None;
                guard.sender_holding = false;
                drop(guard);
                if let (Some(session), Some(owner_arc)) = (session, self.owner.upgrade()) {
                    fail_session_unlocked(&owner_arc, &self.shared, &session, Cause::Panic, now);
                }
                return DirectPostOutcome::Fallback;
            }
        };
        if self.disarmed.load(Ordering::Acquire) {
            return DirectPostOutcome::Fallback;
        }
        let Transport::Rdma(sid) = l.transport else {
            return DirectPostOutcome::Fallback;
        };
        let Some(session) = l
            .active_session
            .as_ref()
            .filter(|s| s.session_id == sid)
            .cloned()
        else {
            return DirectPostOutcome::Fallback;
        };
        let idx = self.lane.index();
        let posting = session.postings[idx];
        if !session.state.takes_posts() || l.is_handed_over(&session) {
            return DirectPostOutcome::Fallback;
        }
        // Strict FIFO & partial-message interlock (`S(L)`): refuse direct post whenever
        // `T` holds an unposted message, a partial multi-fragment tail is in flight, or
        // the class queue is non-empty.
        if l.sender_holding
            || !l.pending.is_empty()
            || l.partial.is_some()
            || !self.shared.queues.is_empty(self.lane)
        {
            return DirectPostOutcome::Queued;
        }

        let cap = max_payload(session.is_sealed());
        let mut total_payload = 0usize;
        for (version, bytes) in messages {
            if *version != session.v_out || bytes.is_empty() {
                return DirectPostOutcome::Queued;
            }
            let Some(next) = total_payload
                .checked_add(MESSAGE_LEN_PREFIX)
                .and_then(|n| n.checked_add(bytes.len()))
            else {
                return DirectPostOutcome::Queued;
            };
            if next > cap {
                return DirectPostOutcome::Queued;
            }
            total_payload = next;
        }

        match l.refresh_peer_credits(&session) {
            Ok(true) => l.stalled_since = None,
            Ok(false) => {}
            Err(cause) => {
                drop(l);
                if let Some(owner_arc) = self.owner.upgrade() {
                    fail_session_unlocked(&owner_arc, &self.shared, &session, cause, now);
                }
                return DirectPostOutcome::Fallback;
            }
        }
        let b = u64::from(session.shapes[idx].send);
        if l.outstanding() >= b || l.writer_key != Some((sid, posting.generation)) {
            return DirectPostOutcome::Queued;
        }

        let Some(owner_arc) = self.owner.upgrade() else {
            return DirectPostOutcome::Fallback;
        };
        let mut owner = match owner_arc.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return DirectPostOutcome::Contended,
            Err(TryLockError::Poisoned(_)) => {
                drop(l);
                fail_session_unlocked(&owner_arc, &self.shared, &session, Cause::Panic, now);
                return DirectPostOutcome::Fallback;
            }
        };
        if !session.state.takes_posts() || !owner_matches_posting(&owner, posting) {
            return DirectPostOutcome::Fallback;
        }

        let shape = session.shapes[idx];
        let needed = min_fragment_len(session.is_sealed()) + total_payload;
        let credits = session.reportable_credits(self.lane);
        let credits_30 = (credits as u32) & CREDIT_MASK;
        let mut cursor = Cursor {
            message: 0,
            offset: 0,
        };
        let inline_cap = (shape.inline as usize).min(DIRECT_INLINE_MAX);
        let lane_mut = &mut *l;
        let msg_slice: &[Bytes] = if messages.len() == 1 {
            core::slice::from_ref(&messages[0].1)
        } else {
            lane_mut.direct_scratch.clear();
            for (_, bytes) in messages {
                lane_mut.direct_scratch.push(bytes.clone());
            }
            lane_mut.direct_scratch.as_slice()
        };

        let post_outcome: Result<(u64, bool), Cause> = if needed <= inline_cap {
            let mut stack_buf = [0u8; DIRECT_INLINE_MAX];
            (|| {
                let writer = lane_mut.writer.as_mut().ok_or(Cause::CheckFailed)?;
                let next_num = writer.next_send().ok_or(Cause::CheckFailed)?;
                let seal = match lane_mut.seal.as_mut() {
                    Some(es) => Some(es.for_send(next_num).ok_or(Cause::KeysChanged)?),
                    None => None,
                };
                let written = writer
                    .write_data(
                        msg_slice,
                        &mut cursor,
                        &mut stack_buf[..needed],
                        credits_30,
                        seal,
                    )
                    .map_err(|_| Cause::CheckFailed)?;
                lane_mut.audit.record();
                let res = owner.post_small(
                    posting.slot,
                    &stack_buf[..written.len as usize],
                    Some(written.immediate),
                );
                let ok = writer.record_post(res).is_ok();
                Ok((written.send_number, ok))
            })()
        } else {
            let Some(mut writing) = owner.writer(posting.slot) else {
                lane_mut.direct_scratch.clear();
                return DirectPostOutcome::Queued;
            };
            (|| {
                let writer = lane_mut.writer.as_mut().ok_or(Cause::CheckFailed)?;
                let next_num = writer.next_send().ok_or(Cause::CheckFailed)?;
                let seal = match lane_mut.seal.as_mut() {
                    Some(es) => Some(es.for_send(next_num).ok_or(Cause::KeysChanged)?),
                    None => None,
                };
                let written = writer
                    .write_data(
                        msg_slice,
                        &mut cursor,
                        writing.bytes_mut(),
                        credits_30,
                        seal,
                    )
                    .map_err(|_| Cause::CheckFailed)?;
                lane_mut.audit.record();
                let ok = writer
                    .record_post(writing.post(written.len, Some(written.immediate)))
                    .is_ok();
                Ok((written.send_number, ok))
            })()
        };
        lane_mut.direct_scratch.clear();

        let (send_num, post_ok) = match post_outcome {
            Ok(pair) => pair,
            Err(cause) => {
                drop(owner);
                drop(l);
                fail_session_unlocked(&owner_arc, &self.shared, &session, cause, now);
                return DirectPostOutcome::Fallback;
            }
        };

        for (version, bytes) in messages {
            let seq = lane_mut.next_seq;
            lane_mut.next_seq = lane_mut.next_seq.saturating_add(1);
            lane_mut.resend.push_back(ResentEntry {
                seq,
                version: *version,
                bytes: bytes.clone(),
                enqueued_at: now,
                last_send: post_ok.then_some(send_num),
                counted_sent: post_ok,
            });
        }

        if !post_ok {
            drop(owner);
            drop(l);
            fail_session_unlocked(&owner_arc, &self.shared, &session, Cause::PostFailed, now);
            return DirectPostOutcome::Accepted;
        }

        lane_mut
            .first_data_send_after_switch
            .get_or_insert(send_num);
        lane_mut.total_sends_posted = lane_mut.total_sends_posted.saturating_add(1);
        let out = lane_mut.outstanding();
        if out > lane_mut.max_outstanding {
            lane_mut.max_outstanding = out;
        }
        lane_mut.last_sent_credits = credits;
        lane_mut.pending_credit = false;
        session.note_sent_credits(self.lane, credits);
        self.shared
            .counters
            .rdma_sent
            .fetch_add(messages.len() as u64, Ordering::Relaxed);
        DirectPostOutcome::Accepted
    }

    /// Disarms this poster, clears `active_session` under `S(L)`, and waits
    /// until every in-flight [`Self::try_post`] call (including error paths)
    /// has dropped its upgraded buffer-owner reference before `Node::stop` runs.
    pub fn disarm(&self) {
        self.disarmed.store(true, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);
        {
            let mut guard = lock_unpoisoned(&self.lane_state);
            guard.active_session = None;
        }
        while self.in_flight.load(Ordering::Acquire) != 0 {
            std::thread::yield_now();
        }
    }
}

/// Model of one peer's dedicated sender thread (`T`): sole consumer of all
/// three [`ClassQueues`], sole writer of each lane's [`Transport`], writer of
/// `Switch` on TCP, and coordinator of RDMA SEND posting (sharing per-lane lock
/// `S(L)` only with non-blocking [`DirectLanePoster`] calls).
pub struct PeerSender<V: Verbs> {
    shared: Arc<PeerShared>,
    owner: Arc<Mutex<Owner<V>>>,
    lanes: [Arc<Mutex<LaneSendState>>; 3],
    active_session: Option<Arc<SessionHandle>>,
    holdings: VecDeque<HoldingState>,
    tcp_version: u16,
    tcp_connected: bool,
    gather_limit: usize,
    per_turn_cap: Option<usize>,
    keys: Option<Arc<dyn RdmaKeys>>,
    epoch_len: u64,
    pack_scratch: Vec<Bytes>,
    control_scratch: Vec<ControlFrame>,
    /// Count of `Switch` frames written (including repeats) per lane.
    switches_written: [u64; 3],
    /// Count of sessions whose resend block preparation executed.
    resend_runs: u64,
    /// Earliest turn each non-protocol lane (`0` = control, `1` = bulk) was
    /// left unserved on TCP while holding eligible traffic behind
    /// higher-priority frames.
    tcp_starved_since: [Option<Instant>; 2],
}

impl<V: Verbs> PeerSender<V> {
    /// Creates a sender for `shared`, posting SENDs through `owner`.
    pub fn new(
        shared: Arc<PeerShared>,
        owner: Arc<Mutex<Owner<V>>>,
        tcp_version: u16,
        keys: Option<Arc<dyn RdmaKeys>>,
        epoch_len: u64,
    ) -> Self {
        Self {
            shared,
            owner,
            lanes: [
                Arc::new(Mutex::new(LaneSendState::new(Lane::Protocol))),
                Arc::new(Mutex::new(LaneSendState::new(Lane::Control))),
                Arc::new(Mutex::new(LaneSendState::new(Lane::Bulk))),
            ],
            active_session: None,
            holdings: VecDeque::new(),
            tcp_version,
            tcp_connected: true,
            gather_limit: DEFAULT_GATHER,
            per_turn_cap: None,
            keys,
            epoch_len: epoch_len.max(1),
            pack_scratch: Vec::with_capacity(64),
            control_scratch: Vec::with_capacity(8),
            switches_written: [0; 3],
            resend_runs: 0,
            tcp_starved_since: [None; 2],
        }
    }

    /// Creates a non-blocking [`DirectLanePoster`] handle sharing `lane`'s lock `S(L)`.
    pub fn lane_poster(&self, lane: Lane) -> DirectLanePoster<V> {
        DirectLanePoster {
            lane,
            lane_state: Arc::clone(&self.lanes[lane.index()]),
            shared: Arc::clone(&self.shared),
            owner: Arc::downgrade(&self.owner),
            disarmed: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
        }
    }

    /// Sets the `sender_holding` interlock flag on `lane` for direct-post
    /// ordering tests.
    pub fn set_sender_holding(&self, lane: Lane, holding: bool) {
        lock_unpoisoned(&self.lanes[lane.index()]).sender_holding = holding;
    }

    /// Encodes each lane's current transport as `0` (TCP), `1` (RDMA), or `2` (Holding).
    pub fn transports_u8(&self) -> [u8; 3] {
        std::array::from_fn(|i| match lock_unpoisoned(&self.lanes[i]).transport {
            Transport::Tcp => 0,
            Transport::Rdma(_) => 1,
            Transport::Holding(_) => 2,
        })
    }

    /// Shared peer state handle.
    #[inline]
    pub fn shared(&self) -> &Arc<PeerShared> {
        &self.shared
    }

    /// Updates the outbound TCP connection's state and negotiated version.
    pub fn set_tcp_connection(&mut self, connected: bool, version: u16) {
        self.tcp_connected = connected;
        self.tcp_version = version;
        if !connected {
            self.tcp_starved_since = [None; 2];
        }
    }

    /// Sets the maximum bytes gathered per TCP write batch.
    pub fn set_gather_limit(&mut self, bytes: usize) {
        self.gather_limit = bytes.max(1);
    }

    /// Sets an optional per-class turn byte cap for multi-turn resend tests.
    pub fn set_per_turn_cap(&mut self, bytes: Option<usize>) {
        self.per_turn_cap = bytes.map(|b| b.max(1));
    }

    /// Current transport of `lane`.
    #[inline]
    pub fn transport(&self, lane: Lane) -> Transport {
        lock_unpoisoned(&self.lanes[lane.index()]).transport
    }

    /// Current `outstanding` SEND count on `lane`.
    #[inline]
    pub fn outstanding(&self, lane: Lane) -> u64 {
        lock_unpoisoned(&self.lanes[lane.index()]).outstanding()
    }

    /// Highest `outstanding` SEND count observed on `lane`.
    #[inline]
    pub fn max_outstanding(&self, lane: Lane) -> u64 {
        lock_unpoisoned(&self.lanes[lane.index()]).max_outstanding
    }

    /// Number of `CreditOnly` fragments posted on `lane`.
    #[inline]
    pub fn credit_only_posted(&self, lane: Lane) -> u64 {
        lock_unpoisoned(&self.lanes[lane.index()]).credit_only_posted
    }

    /// Number of `Switch` frames written on TCP for `lane` (including repeats).
    #[inline]
    pub fn switches_written(&self, lane: Lane) -> u64 {
        self.switches_written[lane.index()]
    }

    /// Number of times a session's resend block was prepared.
    #[inline]
    pub const fn resend_runs(&self) -> u64 {
        self.resend_runs
    }

    fn holding_for(&self, sid: u64) -> Option<&HoldingState> {
        self.holdings
            .iter()
            .rev()
            .find(|h| h.session.session_id == sid)
    }

    fn holding_for_mut(&mut self, sid: u64) -> Option<&mut HoldingState> {
        self.holdings
            .iter_mut()
            .rev()
            .find(|h| h.session.session_id == sid)
    }

    fn holding_for_session_mut(&mut self, session: &SessionHandle) -> Option<&mut HoldingState> {
        let key = (session.session_id, session.postings[0].generation);
        self.holdings
            .iter_mut()
            .find(|h| (h.session.session_id, h.session.postings[0].generation) == key)
    }

    /// Current number of unposted messages sitting in `lane`'s held list.
    pub fn held_len(&self, lane: Lane) -> usize {
        let idx = lane.index();
        self.holdings.iter().map(|h| h.held[idx].len()).sum()
    }

    /// Current number of messages sitting in `lane`'s active or holding resend list.
    pub fn resend_len(&self, lane: Lane) -> usize {
        let idx = lane.index();
        let active = lock_unpoisoned(&self.lanes[idx]).resend.len();
        let held: usize = self.holdings.iter().map(|h| h.resend[idx].len()).sum();
        active + held
    }

    /// Current number of messages queued in `lane`'s prepared TCP resend block.
    pub fn resend_block_len(&self, lane: Lane) -> usize {
        let idx = lane.index();
        self.holdings
            .iter()
            .map(|h| h.resend_block[idx].len())
            .sum()
    }

    /// True if `lane` currently has a partially posted message offset.
    #[inline]
    pub fn has_partial(&self, lane: Lane) -> bool {
        lock_unpoisoned(&self.lanes[lane.index()]).partial.is_some()
    }

    /// Whether the active writer on `lane` is closed (e.g. after a failed post).
    pub fn is_writer_closed(&self, lane: Lane) -> bool {
        lock_unpoisoned(&self.lanes[lane.index()])
            .writer
            .as_ref()
            .is_some_and(Writer::is_closed)
    }

    /// Next SEND number on `lane`, if a writer is attached and open.
    pub fn next_send_number(&self, lane: Lane) -> Option<u64> {
        lock_unpoisoned(&self.lanes[lane.index()])
            .writer
            .as_ref()
            .and_then(Writer::next_send)
    }

    /// Returns `(single_thread_id, total_posts, violated)` for `lane`.
    pub fn poster_audit(&self, lane: Lane) -> (Option<ThreadId>, u64, bool) {
        let guard = lock_unpoisoned(&self.lanes[lane.index()]);
        (
            guard.audit.thread,
            guard.audit.posts,
            guard.audit.multi_thread,
        )
    }

    /// Hands over every active, current, or holding session slot before the
    /// sender thread exits so the node poller can reclaim the buffer owner.
    pub fn hand_over_on_exit(&mut self, now: Instant) {
        if let Some(session) = self.active_session.clone() {
            self.hand_over_all_lanes(&session, now);
        }
        if let Some(session) = self.shared.current_session() {
            self.hand_over_all_lanes(&session, now);
        }
        let len = self.holdings.len();
        for i in 0..len {
            let session = Arc::clone(&self.holdings[i].session);
            self.hand_over_all_lanes(&session, now);
        }
        for lane in Lane::ALL {
            let mut l = lock_unpoisoned(&self.lanes[lane.index()]);
            l.active_session = None;
            l.transport = Transport::Tcp;
        }
        self.active_session = None;
    }

    /// Sleep predicate: `true` if the sender currently has at least one action
    /// or message it is permitted to take without blocking or spinning idly.
    pub fn can_take_now(&self, now: Instant) -> bool {
        if self.shared.ask.peek() != 0 || (self.tcp_connected && self.shared.has_outbound_control())
        {
            return true;
        }
        let limits = self.shared.queues.limits();
        for lane in Lane::ALL {
            let idx = lane.index();
            let l = lock_unpoisoned(&self.lanes[idx]);
            match l.transport {
                Transport::Tcp => {
                    if l.deferred_switch.is_some()
                        || (self.tcp_connected && !self.shared.queues.is_empty(lane))
                    {
                        return true;
                    }
                    if let Some(cur) = self.shared.current_session()
                        && cur.state.takes_posts()
                    {
                        let packed = cur.peer_credits_packed[idx].load(Ordering::Acquire);
                        if (l.pending_probe || l.pending_probe_answer || l.pending_credit)
                            && (l.outstanding() < u64::from(cur.shapes[idx].recv)
                                || packed != l.last_credit_packed)
                        {
                            return true;
                        }
                    }
                }
                Transport::Rdma(_) => {
                    if l.switch_repeat_at.is_some_and(|at| now >= at) {
                        return true;
                    }
                    if let Some(session) = &self.active_session {
                        let recv = u64::from(session.shapes[idx].recv);
                        if (l.pending_probe || l.pending_probe_answer || l.pending_credit)
                            && l.outstanding() < recv
                        {
                            return true;
                        }
                        let b = u64::from(session.shapes[idx].send);
                        let has_work = l.partial.is_some()
                            || !l.pending.is_empty()
                            || (!l.pending_is_full(limits) && !self.shared.queues.is_empty(lane));
                        if has_work && l.outstanding() < b {
                            return true;
                        }
                        if session.state.is_closed_or_later() {
                            return true;
                        }
                        let packed = session.peer_credits_packed[idx].load(Ordering::Acquire);
                        if packed != l.last_credit_packed {
                            return true;
                        }
                    }
                }
                Transport::Holding(sid) => {
                    drop(l);
                    if let Some(h) = self.holding_for(sid) {
                        if h.prepared && self.tcp_connected {
                            return true;
                        }
                        if !h.prepared
                            && (matches!(
                                h.session.state.load(),
                                HandoverState::Resend | HandoverState::TimedOut
                            ) || (h.session.state.load() == HandoverState::Closed
                                && h.session.closed_at().is_some_and(|at| {
                                    now.saturating_duration_since(at) >= HANDOVER_BOUND
                                })))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Reads and clears `ask` with a single swap, acting in the binding order
    /// (switch, fall back, resend, timed out, then single-poster non-data posts)
    /// without pulling partition messages from the class queues.
    pub fn apply_ask_only(&mut self, now: Instant, batch: &mut TcpWriteBatch) {
        self.drain_outbound_control(batch);
        let bits = self.shared.ask.take();
        self.process_ask_bits(bits, now, batch, true);
    }

    /// Runs the TCP and transport-transition half of one sender pass (meant to
    /// execute under TCP write slot lock `W`, so every mutation of `transport`
    /// respects `W -> S(L)` without doing RDMA posts while holding `W`).
    pub fn step_tcp_and_transitions(&mut self, now: Instant, batch: &mut TcpWriteBatch) {
        batch.clear();
        self.drain_outbound_control(batch);
        let bits = self.shared.ask.take();
        self.process_ask_bits(bits, now, batch, false);
        self.expire_overdue_holdings(now);
        self.emit_switch_repeats(now, batch);
        if self.tcp_connected {
            self.drive_tcp_turns(now, batch);
        }
        self.finish_holding_if_complete(now, batch);
        self.drain_outbound_control(batch);
    }

    /// Runs the RDMA posting half of one sender pass outside TCP write lock `W`.
    ///
    /// Returns `true` if a session closed or failed during posting and the
    /// caller should run [`Self::step_tcp_and_transitions`] under `W` to move
    /// lanes into `Holding` and emit `Down` immediately.
    pub fn step_rdma_posts(&mut self, now: Instant) -> bool {
        let mut needs_sync = false;
        if let Some(session) = self.shared.current_session()
            && session.state.takes_posts()
            && self.post_pending_control_sends(&session, now, false)
        {
            needs_sync = true;
        }
        if self.drive_rdma_lanes(now, None) {
            needs_sync = true;
        }
        needs_sync
    }

    /// Runs one complete sender pass: drains outbound control frames, acts on
    /// `ask` in binding order, repeats unacknowledged `Switch` frames every
    /// 20 ms, posts data and credit-only fragments on RDMA lanes, and gathers
    /// TCP messages (resend blocks, held lists, then class queues) respecting
    /// class priorities and floors.
    pub fn step(&mut self, now: Instant, batch: &mut TcpWriteBatch) {
        batch.clear();
        self.drain_outbound_control(batch);
        let bits = self.shared.ask.take();
        self.process_ask_bits(bits, now, batch, true);
        self.expire_overdue_holdings(now);
        self.emit_switch_repeats(now, batch);
        let _ = self.drive_rdma_lanes(now, Some(batch));
        if self.tcp_connected {
            self.drive_tcp_turns(now, batch);
        }
        self.finish_holding_if_complete(now, batch);
        // Drain any Down frame produced by a post failure or credit stall in this pass.
        self.drain_outbound_control(batch);
    }

    fn drain_outbound_control(&mut self, batch: &mut TcpWriteBatch) {
        if !self.tcp_connected {
            return;
        }
        self.control_scratch.clear();
        self.shared.drain_control(&mut self.control_scratch);
        for frame in self.control_scratch.drain(..) {
            batch.push_control(&frame);
        }
    }

    fn process_ask_bits(
        &mut self,
        bits: u32,
        now: Instant,
        batch: &mut TcpWriteBatch,
        post_control_now: bool,
    ) {
        // 1. Switch (binding first): only when target is current and state == Up.
        for lane in Lane::ALL {
            let idx = lane.index();
            if bits & AskWord::switch_bit(lane) != 0 {
                if let Some(target) = self.shared.take_switch_target(lane) {
                    self.try_switch_lane(lane, target, now, batch);
                } else if let Some(cur) = self.shared.current_session() {
                    self.try_switch_lane(lane, cur, now, batch);
                } else {
                    self.shared
                        .counters
                        .dropped_switches
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else {
                let deferred = {
                    let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                    if l.transport == Transport::Tcp {
                        l.deferred_switch.take()
                    } else {
                        None
                    }
                };
                if let Some(deferred) = deferred {
                    self.try_switch_lane(lane, deferred, now, batch);
                }
            }
        }

        // 2. Fall back (binding second): handle closed active or current sessions.
        let active_closed = self
            .active_session
            .as_ref()
            .filter(|s| s.state.is_closed_or_later())
            .cloned();
        if let Some(session) = active_closed {
            self.fall_back_session(&session, now);
        }
        let current_closed = self
            .shared
            .current_session()
            .filter(|s| s.state.is_closed_or_later());
        if let Some(session) = current_closed {
            self.fall_back_session(&session, now);
        }
        if bits & AskWord::FALL_BACK_ALL != 0 {
            let len = self.holdings.len();
            for i in 0..len {
                let h_session = Arc::clone(&self.holdings[i].session);
                self.hand_over_all_lanes(&h_session, now);
            }
        }

        // 3. Resend (binding third): run once per session when state == Resend.
        let want_resend = bits & AskWord::RESEND != 0
            || self
                .holdings
                .iter()
                .any(|h| !h.prepared && h.session.state.load() == HandoverState::Resend);
        if want_resend {
            self.prepare_resend_if_ready(now);
        }

        // 4. Timed out (binding fourth): drop resend lists once per session when state == TimedOut.
        let want_timeout = bits & AskWord::TIMED_OUT != 0
            || self
                .holdings
                .iter()
                .any(|h| !h.prepared && h.session.state.load() == HandoverState::TimedOut);
        if want_timeout {
            self.prepare_timeout_if_ready(now);
        }

        // Release any Holding lanes that became empty and apply deferred switches.
        self.finish_holding_if_complete(now, batch);

        // 5. Non-data SEND requests (binding fifth): probes, answers, gate-open credits.
        for lane in Lane::ALL {
            let idx = lane.index();
            let set_probe = bits & AskWord::probe_bit(lane) != 0;
            let set_answer = bits & AskWord::probe_answer_bit(lane) != 0;
            let set_credit = bits & AskWord::credit_bit(lane) != 0;
            if set_probe || set_answer || set_credit {
                let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                if set_probe {
                    l.pending_probe = true;
                }
                if set_answer {
                    l.pending_probe_answer = true;
                }
                if set_credit {
                    l.pending_credit = true;
                }
            }
        }
        if post_control_now
            && let Some(session) = self.shared.current_session()
            && session.state.takes_posts()
        {
            let _ = self.post_pending_control_sends(&session, now, true);
        }
    }

    fn try_switch_lane(
        &mut self,
        lane: Lane,
        target: Arc<SessionHandle>,
        now: Instant,
        batch: &mut TcpWriteBatch,
    ) {
        if target.state.load() != HandoverState::Up || !self.shared.is_current(target.session_id) {
            self.shared
                .counters
                .dropped_switches
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let idx = lane.index();
        let keys = self.keys.as_ref();
        let epoch_len = self.epoch_len;
        enum SwitchAction {
            None,
            Switched,
            FailKeys,
            DropSwitch,
        }
        let action = {
            let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
            match l.transport {
                Transport::Tcp => {
                    if !self.tcp_connected {
                        l.deferred_switch = Some(target);
                        return;
                    }
                    if l.ensure_writer(&target, keys, epoch_len).is_err() {
                        SwitchAction::FailKeys
                    } else {
                        l.switch_credit_only_seq =
                            target.credit_only_seq[idx].load(Ordering::Acquire);
                        l.first_data_send_after_switch = None;
                        l.transport = Transport::Rdma(target.session_id);
                        l.active_session = Some(Arc::clone(&target));
                        l.switch_repeat_at = Some(now.checked_add(REPEAT_INTERVAL).unwrap_or(now));
                        SwitchAction::Switched
                    }
                }
                Transport::Holding(old_id) if old_id != target.session_id => {
                    l.deferred_switch = Some(Arc::clone(&target));
                    SwitchAction::None
                }
                Transport::Holding(_) => SwitchAction::DropSwitch,
                Transport::Rdma(cur_id) if cur_id == target.session_id => SwitchAction::None,
                Transport::Rdma(_) => {
                    l.deferred_switch = Some(Arc::clone(&target));
                    SwitchAction::None
                }
            }
        };
        match action {
            SwitchAction::None => {}
            SwitchAction::DropSwitch => {
                self.shared
                    .counters
                    .dropped_switches
                    .fetch_add(1, Ordering::Relaxed);
            }
            SwitchAction::FailKeys => {
                self.fail_session_from_sender(&target, Cause::KeysChanged, now);
            }
            SwitchAction::Switched => {
                batch.push_control(&ControlFrame::Switch {
                    session_id: target.session_id,
                    lane,
                });
                self.switches_written[idx] = self.switches_written[idx].saturating_add(1);
                self.active_session = Some(target);
                self.shared
                    .counters
                    .rdma_switches
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn is_handed_over(&self, lane: Lane, session: &SessionHandle) -> bool {
        lock_unpoisoned(&self.lanes[lane.index()]).is_handed_over(session)
    }

    fn hand_over_lane(&mut self, lane: Lane, session: &SessionHandle, now: Instant) {
        let idx = lane.index();
        let posting = session.postings[idx];
        let already =
            lock_lane(&self.lanes[idx], &self.owner, &self.shared, now).is_handed_over(session);
        if already {
            if let Some(h) = self.holding_for_session_mut(session) {
                h.handed_over[idx] = true;
            }
            return;
        }
        {
            let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
            if !l.is_handed_over(session) {
                let mut owner = lock_unpoisoned(&self.owner);
                let _ = owner.hand_over(posting.slot, posting.generation, now);
                drop(owner);
                l.handed_over = Some((session.session_id, posting.generation));
            }
        }
        if let Some(h) = self.holding_for_session_mut(session) {
            h.handed_over[idx] = true;
        }
    }

    fn hand_over_all_lanes(&mut self, session: &SessionHandle, now: Instant) {
        for lane in Lane::ALL {
            self.hand_over_lane(lane, session, now);
        }
    }

    fn fall_back_session(&mut self, session: &Arc<SessionHandle>, now: Instant) {
        let sid = session.session_id;
        let gen0 = session.postings[0].generation;
        let mut any_rdma = false;
        for lane in Lane::ALL {
            if lock_unpoisoned(&self.lanes[lane.index()]).transport == Transport::Rdma(sid) {
                any_rdma = true;
            }
        }
        let has_holding = self
            .holdings
            .iter()
            .any(|h| h.session.session_id == sid && h.session.postings[0].generation == gen0);
        let need_holding = any_rdma
            || has_holding
            || !Lane::ALL
                .iter()
                .all(|&lane| self.is_handed_over(lane, session));

        if !need_holding {
            if self
                .active_session
                .as_ref()
                .is_some_and(|a| a.session_id == sid && a.postings[0].generation == gen0)
            {
                self.active_session = None;
            }
            return;
        }

        if !has_holding {
            let mut h = HoldingState::new(Arc::clone(session));
            for lane in Lane::ALL {
                if self.is_handed_over(lane, session) {
                    h.handed_over[lane.index()] = true;
                }
            }
            self.holdings.push_back(h);
            if any_rdma {
                self.shared
                    .counters
                    .rdma_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        for lane in Lane::ALL {
            let idx = lane.index();
            let posting = session.postings[idx];
            let moved = {
                let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                let moved = if l.transport == Transport::Rdma(sid) {
                    l.transport = Transport::Holding(sid);
                    l.active_session = None;
                    l.switch_repeat_at = None;
                    l.stalled_since = None;
                    l.partial = None;
                    // Messages already in `resend` (including any posted in part) stay in
                    // `resend`; ONLY messages in `pending` (zero bytes posted) become `held`.
                    let moved_pending = core::mem::take(&mut l.pending);
                    l.pending_bytes = 0;
                    let moved_resend = core::mem::take(&mut l.resend);
                    Some((moved_pending, moved_resend))
                } else {
                    if l.active_session
                        .as_ref()
                        .is_some_and(|s| s.session_id == sid && s.postings[0].generation == gen0)
                    {
                        l.active_session = None;
                    }
                    None
                };
                if l.writer_key == Some((sid, posting.generation)) {
                    l.reset_session_fields();
                }
                moved
            };
            if let Some((moved_pending, moved_resend)) = moved
                && let Some(h) = self.holding_for_session_mut(session)
            {
                h.held[idx].extend(moved_pending);
                h.resend[idx].extend(moved_resend);
            }
            self.hand_over_lane(lane, session, now);
        }

        if self
            .active_session
            .as_ref()
            .is_some_and(|a| a.session_id == sid && a.postings[0].generation == gen0)
        {
            self.active_session = None;
        }
    }

    fn prepare_resend_if_ready(&mut self, now: Instant) {
        let mut total_resent = 0u64;
        for h in &mut self.holdings {
            if h.prepared || h.session.state.load() != HandoverState::Resend {
                continue;
            }
            let Some(delivered) = h.session.state.peer_delivered() else {
                continue;
            };
            let sid = h.session.session_id;
            for lane in Lane::ALL {
                let idx = lane.index();
                let d = delivered[idx];
                while let Some(entry) = h.resend[idx].pop_front() {
                    if entry.seq >= d {
                        h.resend_block[idx].push_back((
                            QueuedMessage {
                                version: entry.version,
                                bytes: entry.bytes,
                                enqueued_at: entry.enqueued_at,
                            },
                            entry.counted_sent,
                        ));
                        total_resent = total_resent.saturating_add(1);
                    }
                }
                if h.resend_block[idx].is_empty() && h.held[idx].is_empty() {
                    let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                    if l.transport == Transport::Holding(sid) {
                        l.transport = Transport::Tcp;
                    }
                }
            }
            h.prepared = true;
            self.resend_runs = self.resend_runs.saturating_add(1);
        }
        if total_resent > 0 {
            self.shared
                .counters
                .rdma_resent
                .fetch_add(total_resent, Ordering::Relaxed);
        }
    }

    fn prepare_timeout_if_ready(&mut self, now: Instant) {
        let mut total_lost = 0u64;
        for h in &mut self.holdings {
            if h.prepared || h.session.state.load() != HandoverState::TimedOut {
                continue;
            }
            let sid = h.session.session_id;
            for lane in Lane::ALL {
                let idx = lane.index();
                total_lost = total_lost.saturating_add(h.resend[idx].len() as u64);
                h.resend[idx].clear();
                if h.held[idx].is_empty() {
                    let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                    if l.transport == Transport::Holding(sid) {
                        l.transport = Transport::Tcp;
                    }
                }
            }
            h.prepared = true;
        }
        if total_lost > 0 {
            self.shared
                .counters
                .rdma_lost
                .fetch_add(total_lost, Ordering::Relaxed);
        }
    }

    fn expire_overdue_holdings(&mut self, now: Instant) {
        let mut timed_out = false;
        for h in &self.holdings {
            if !h.prepared
                && h.session.state.load() == HandoverState::Closed
                && h.session
                    .closed_at()
                    .is_some_and(|at| now.saturating_duration_since(at) >= HANDOVER_BOUND)
            {
                let _ = h.session.state.begin_timeout(false);
                if h.session.state.load() == HandoverState::TimedOut {
                    timed_out = true;
                }
            }
        }
        if timed_out {
            self.prepare_timeout_if_ready(now);
        }
    }

    fn finish_holding_if_complete(&mut self, now: Instant, batch: &mut TcpWriteBatch) {
        let mut i = 0usize;
        while i < self.holdings.len() {
            let sid = self.holdings[i].session.session_id;
            let all_tcp = Lane::ALL.iter().all(|&l| {
                lock_unpoisoned(&self.lanes[l.index()]).transport != Transport::Holding(sid)
            });
            let empty_queues = Lane::ALL.iter().all(|&l| {
                let idx = l.index();
                self.holdings[i].resend_block[idx].is_empty()
                    && self.holdings[i].held[idx].is_empty()
            });
            if self.holdings[i].prepared
                && self.holdings[i].handed_over == [true; 3]
                && all_tcp
                && empty_queues
            {
                if let Some(h) = self.holdings.remove(i) {
                    let _ = h.session.state.mark_done();
                }
                self.shared.mark_session_done(sid);
            } else {
                i += 1;
            }
        }
        for lane in Lane::ALL {
            let idx = lane.index();
            let deferred = {
                let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                if l.transport == Transport::Tcp {
                    l.deferred_switch.take()
                } else {
                    None
                }
            };
            if let Some(deferred) = deferred {
                self.try_switch_lane(lane, deferred, now, batch);
            }
        }
    }

    fn emit_switch_repeats(&mut self, now: Instant, batch: &mut TcpWriteBatch) {
        if !self.tcp_connected {
            return;
        }
        let Some(session) = self.active_session.clone() else {
            return;
        };
        if session.state.load() != HandoverState::Up {
            return;
        }
        for lane in Lane::ALL {
            let idx = lane.index();
            let outcome: Result<bool, Cause> = {
                let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                if l.transport != Transport::Rdma(session.session_id) {
                    Ok(false)
                } else if let Err(cause) = l.refresh_peer_credits(&session) {
                    Err(cause)
                } else {
                    let co_seq = session.credit_only_seq[idx].load(Ordering::Acquire);
                    let data_acked = l
                        .first_data_send_after_switch
                        .is_some_and(|first| l.peer_credits_unwrapped > first);
                    if co_seq != l.switch_credit_only_seq || data_acked {
                        l.switch_repeat_at = None;
                        Ok(false)
                    } else if let Some(due) = l.switch_repeat_at
                        && now >= due
                    {
                        l.switch_repeat_at = Some(now.checked_add(REPEAT_INTERVAL).unwrap_or(now));
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                }
            };
            match outcome {
                Ok(true) => {
                    batch.push_control(&ControlFrame::Switch {
                        session_id: session.session_id,
                        lane,
                    });
                    self.switches_written[idx] = self.switches_written[idx].saturating_add(1);
                }
                Ok(false) => {}
                Err(cause) => {
                    self.fail_session_from_sender(&session, cause, now);
                    return;
                }
            }
        }
    }

    fn post_pending_control_sends(
        &mut self,
        session: &Arc<SessionHandle>,
        now: Instant,
        fall_back_inline: bool,
    ) -> bool {
        let keys = self.keys.as_ref();
        let epoch_len = self.epoch_len;
        for lane in Lane::ALL {
            let idx = lane.index();
            if !session.state.takes_posts() {
                return true;
            }
            let failed: Option<Cause> = {
                let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                if l.is_handed_over(session) {
                    return false;
                }
                if let Err(cause) = l.refresh_peer_credits(session) {
                    Some(cause)
                } else {
                    let mut err = None;
                    if l.pending_probe
                        && let Some(&payload) = session.probe_out[idx].get()
                    {
                        match l.post_probe_kind(
                            &self.owner,
                            session,
                            keys,
                            epoch_len,
                            &payload.encode(),
                            false,
                        ) {
                            Ok(true) => l.pending_probe = false,
                            Ok(false) => {}
                            Err(cause) => err = Some(cause),
                        }
                    }
                    if err.is_none()
                        && l.pending_probe_answer
                        && let Some(&payload) = session.probe_answer_out[idx].get()
                    {
                        match l.post_probe_kind(
                            &self.owner,
                            session,
                            keys,
                            epoch_len,
                            &payload.encode(),
                            true,
                        ) {
                            Ok(true) => l.pending_probe_answer = false,
                            Ok(false) => {}
                            Err(cause) => err = Some(cause),
                        }
                    }
                    if err.is_none() {
                        let half = u64::from(session.shapes[idx].send / 2).max(1);
                        let gate_owed = session.gate_credit_owed[idx].load(Ordering::Acquire);
                        let asymmetric_half = l.transport != Transport::Rdma(session.session_id)
                            && l.pending_credit
                            && session
                                .reportable_credits(lane)
                                .saturating_sub(l.last_sent_credits)
                                >= half;
                        if gate_owed || asymmetric_half {
                            match l.post_credit_only(&self.owner, session, keys, epoch_len) {
                                Ok(true) => {
                                    session.gate_credit_owed[idx].store(false, Ordering::Release);
                                    l.pending_credit = false;
                                }
                                Ok(false) => {}
                                Err(cause) => err = Some(cause),
                            }
                        }
                    }
                    err
                }
            };
            if let Some(cause) = failed {
                if fall_back_inline {
                    self.fail_session_from_sender(session, cause, now);
                } else {
                    fail_session_unlocked(&self.owner, &self.shared, session, cause, now);
                }
                return true;
            }
        }
        false
    }

    fn drive_rdma_lanes(&mut self, now: Instant, batch: Option<&mut TcpWriteBatch>) -> bool {
        let Some(session) = self.active_session.clone() else {
            return false;
        };
        let limits = self.shared.queues.limits();
        let keys = self.keys.as_ref();
        let epoch_len = self.epoch_len;
        enum LaneStep {
            Ok,
            Closed,
            Fail(Cause),
        }
        for lane in Lane::ALL {
            let idx = lane.index();
            let outcome = {
                let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                if l.transport != Transport::Rdma(session.session_id) {
                    LaneStep::Ok
                } else if !session.state.takes_posts() || l.is_handed_over(&session) {
                    LaneStep::Closed
                } else {
                    match l.refresh_peer_credits(&session) {
                        Err(cause) => LaneStep::Fail(cause),
                        Ok(moved) => {
                            if moved {
                                l.stalled_since = None;
                            }
                            // Pull from Q(L) into pending while strictly inside the class bound.
                            while !l.pending_is_full(limits) {
                                let room = l.pending_room_bytes(limits);
                                let Some(msg) = self.shared.queues.pop_if_fits(lane, room) else {
                                    break;
                                };
                                if msg.version != session.v_out {
                                    self.shared
                                        .counters
                                        .stale_versions
                                        .fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                if msg.bytes.is_empty() {
                                    continue;
                                }
                                l.push_pending(msg);
                            }

                            let b = u64::from(session.shapes[idx].send);
                            let mut posted_any_data = false;
                            let mut step_err = None;
                            while (l.partial.is_some() || !l.pending.is_empty())
                                && l.outstanding() < b
                            {
                                match l.post_one_data_fragment(
                                    &self.owner,
                                    &self.shared,
                                    &session,
                                    &mut self.pack_scratch,
                                ) {
                                    Ok(true) => posted_any_data = true,
                                    Ok(false) => break,
                                    Err(cause) => {
                                        step_err = Some(cause);
                                        break;
                                    }
                                }
                            }
                            if let Some(cause) = step_err {
                                LaneStep::Fail(cause)
                            } else {
                                let waiting_for_credit = (l.partial.is_some()
                                    || !l.pending.is_empty()
                                    || !self.shared.queues.is_empty(lane))
                                    && l.outstanding() >= b;
                                if waiting_for_credit {
                                    match l.stalled_since {
                                        None => l.stalled_since = Some(now),
                                        Some(since)
                                            if now.saturating_duration_since(since)
                                                >= CREDIT_STALL_TIMEOUT =>
                                        {
                                            step_err = Some(Cause::CreditStall);
                                        }
                                        Some(_) => {}
                                    }
                                } else {
                                    l.stalled_since = None;
                                }
                                if let Some(cause) = step_err {
                                    LaneStep::Fail(cause)
                                } else {
                                    // Return credits in halves when no data fragment piggybacked them.
                                    let reportable = session.reportable_credits(lane);
                                    let unreported = reportable.saturating_sub(l.last_sent_credits);
                                    let half = (b / 2).max(1);
                                    let gate_owed =
                                        session.gate_credit_owed[idx].load(Ordering::Acquire);
                                    if gate_owed || (!posted_any_data && unreported >= half) {
                                        match l.post_credit_only(
                                            &self.owner,
                                            &session,
                                            keys,
                                            epoch_len,
                                        ) {
                                            Ok(true) => {
                                                session.gate_credit_owed[idx]
                                                    .store(false, Ordering::Release);
                                                l.pending_credit = false;
                                                LaneStep::Ok
                                            }
                                            Ok(false) => LaneStep::Ok,
                                            Err(cause) => LaneStep::Fail(cause),
                                        }
                                    } else {
                                        if posted_any_data || unreported < half {
                                            l.pending_credit = false;
                                        }
                                        LaneStep::Ok
                                    }
                                }
                            }
                        }
                    }
                }
            };
            match outcome {
                LaneStep::Ok => {}
                LaneStep::Closed => {
                    if batch.is_some() {
                        self.fall_back_session(&session, now);
                    }
                    return true;
                }
                LaneStep::Fail(cause) => {
                    if let Some(b) = batch {
                        self.fail_session_from_sender(&session, cause, now);
                        self.finish_holding_if_complete(now, b);
                    } else {
                        fail_session_unlocked(&self.owner, &self.shared, &session, cause, now);
                    }
                    return true;
                }
            }
        }
        false
    }

    fn fail_session_from_sender(
        &mut self,
        session: &Arc<SessionHandle>,
        cause: Cause,
        now: Instant,
    ) {
        fail_session_unlocked(&self.owner, &self.shared, session, cause, now);
        self.fall_back_session(session, now);
    }

    fn oldest_tcp_age(&self, lane: Lane, now: Instant) -> Option<Duration> {
        let idx = lane.index();
        match lock_unpoisoned(&self.lanes[idx]).transport {
            Transport::Tcp => self.shared.queues.oldest_age(lane, now),
            Transport::Holding(sid) => {
                let h = self.holding_for(sid)?;
                if !h.prepared {
                    return None;
                }
                let oldest = h.resend_block[idx]
                    .front()
                    .map(|(m, _)| m)
                    .or_else(|| h.held[idx].front())
                    .map(|m| m.enqueued_at)?;
                Some(now.saturating_duration_since(oldest))
            }
            Transport::Rdma(_) => None,
        }
    }

    fn has_tcp_backlog(&self, lane: Lane) -> bool {
        let idx = lane.index();
        match lock_unpoisoned(&self.lanes[idx]).transport {
            Transport::Tcp => !self.shared.queues.is_empty(lane),
            Transport::Holding(sid) => self.holding_for(sid).is_some_and(|h| {
                h.prepared && (!h.resend_block[idx].is_empty() || !h.held[idx].is_empty())
            }),
            Transport::Rdma(_) => false,
        }
    }

    fn drive_tcp_turns(&mut self, now: Instant, batch: &mut TcpWriteBatch) {
        let limits = self.shared.queues.limits();
        let ctrl_due = self.tcp_starved_since[0]
            .is_some_and(|since| now.saturating_duration_since(since) >= limits.floor_wait)
            && self
                .oldest_tcp_age(Lane::Control, now)
                .is_some_and(|age| age >= limits.floor_wait);
        let bulk_due = self.tcp_starved_since[1]
            .is_some_and(|since| now.saturating_duration_since(since) >= limits.floor_wait)
            && self
                .oldest_tcp_age(Lane::Bulk, now)
                .is_some_and(|age| age >= limits.floor_wait);

        // Serve starvation-gated floors first (control, then bulk), then protocol, then remaining.
        let mut schedule: [(Lane, usize); 5] = [(Lane::Protocol, 0); 5];
        let mut count = 0usize;
        let cap_for = |lane: Lane| -> usize {
            let base = limits.turn_bytes(lane);
            self.per_turn_cap.map_or(base, |cap| base.min(cap))
        };
        if ctrl_due {
            schedule[count] = (Lane::Control, cap_for(Lane::Control));
            count += 1;
        }
        if bulk_due {
            schedule[count] = (Lane::Bulk, cap_for(Lane::Bulk));
            count += 1;
        }
        schedule[count] = (Lane::Protocol, cap_for(Lane::Protocol));
        count += 1;
        if !ctrl_due {
            schedule[count] = (Lane::Control, cap_for(Lane::Control));
            count += 1;
        }
        if !bulk_due {
            schedule[count] = (Lane::Bulk, cap_for(Lane::Bulk));
            count += 1;
        }

        let (mut served_ctrl, mut served_bulk) = (false, false);
        for &(lane, turn_budget) in &schedule[..count] {
            if batch.bytes.len() >= self.gather_limit {
                break;
            }
            if self.write_lane_turn(lane, turn_budget, now, batch) {
                match lane {
                    Lane::Control => served_ctrl = true,
                    Lane::Bulk => served_bulk = true,
                    Lane::Protocol => {}
                }
            }
        }
        if served_ctrl || !self.has_tcp_backlog(Lane::Control) {
            self.tcp_starved_since[0] = None;
        } else {
            self.tcp_starved_since[0].get_or_insert(now);
        }
        if served_bulk || !self.has_tcp_backlog(Lane::Bulk) {
            self.tcp_starved_since[1] = None;
        } else {
            self.tcp_starved_since[1].get_or_insert(now);
        }
    }

    fn write_lane_turn(
        &mut self,
        lane: Lane,
        turn_budget: usize,
        now: Instant,
        batch: &mut TcpWriteBatch,
    ) -> bool {
        let idx = lane.index();
        let mut class_bytes = 0usize;
        let mut served = false;
        loop {
            if class_bytes >= turn_budget && class_bytes > 0 {
                break;
            }
            if batch.bytes.len() >= self.gather_limit && !batch.is_empty() {
                break;
            }
            let tr = lock_unpoisoned(&self.lanes[idx]).transport;
            match tr {
                Transport::Rdma(_) => break,
                Transport::Holding(sid) => {
                    let (next_msg, already_counted) = match self.holding_for_mut(sid) {
                        Some(h) if h.prepared => {
                            if let Some((msg, counted)) = h.resend_block[idx].pop_front() {
                                (Some(msg), counted)
                            } else {
                                (h.held[idx].pop_front(), false)
                            }
                        }
                        _ => break,
                    };
                    if let Some(msg) = next_msg {
                        served = true;
                        if msg.version != self.tcp_version {
                            self.shared
                                .counters
                                .stale_versions
                                .fetch_add(1, Ordering::Relaxed);
                        } else {
                            let framed = 4 + msg.bytes.len();
                            batch.push_message(&msg.bytes);
                            if already_counted {
                                batch.resent_messages = batch.resent_messages.saturating_add(1);
                            }
                            class_bytes = class_bytes.saturating_add(framed);
                        }
                    }
                    let done = self
                        .holding_for(sid)
                        .is_none_or(|h| h.resend_block[idx].is_empty() && h.held[idx].is_empty());
                    if done {
                        // Only leave Holding once the last byte of resend_block and held is written.
                        let deferred = {
                            let mut l = lock_lane(&self.lanes[idx], &self.owner, &self.shared, now);
                            l.transport = Transport::Tcp;
                            l.deferred_switch.take()
                        };
                        if let Some(deferred) = deferred {
                            self.try_switch_lane(lane, deferred, now, batch);
                            if lock_unpoisoned(&self.lanes[idx]).transport != Transport::Tcp {
                                break;
                            }
                        }
                    }
                }
                Transport::Tcp => {
                    let Some(msg) = self.shared.queues.pop(lane) else {
                        break;
                    };
                    served = true;
                    if msg.version != self.tcp_version {
                        self.shared
                            .counters
                            .stale_versions
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let framed = 4 + msg.bytes.len();
                    batch.push_message(&msg.bytes);
                    class_bytes = class_bytes.saturating_add(framed);
                }
            }
        }
        served
    }
}

/// Configuration for creating a [`Node`] completion poller and session manager.
pub struct NodeConfig {
    /// Local replica identifier.
    pub local: u16,
    /// Group cluster identifier.
    pub cluster_id: u64,
    /// Total number of replicas (`0..num_replicas`).
    pub num_replicas: usize,
    /// RDMA mode, trusted-fabric flag, software allowance, and poll policy.
    pub rdma: RdmaConfig,
    /// Device name to open.
    pub device: String,
    /// Active port number on `device` (1-based).
    pub port: u8,
    /// Link layer of `port`.
    pub link_layer: LinkLayer,
    /// Active MTU code of `port` (`1..=5`).
    pub active_mtu: u8,
    /// Local identifier (for InfiniBand).
    pub lid: u16,
    /// Local GID (for RoCE or InfiniBand).
    pub gid: [u8; 16],
    /// Local GID table index for RoCE routing.
    pub sgid_index: u8,
    /// Whether `device` is classified as a software device.
    pub device_software: bool,
    /// Smallest election timeout across carried partitions.
    pub smallest_election_timeout: Duration,
    /// Maximum allowed partition message length (`< 2^31`).
    pub max_message: usize,
    /// Buffer geometry per traffic lane (defaults to [`Shape::LANES`]).
    pub shapes: [Shape; 3],
    /// Per-class queue limits (defaults to [`ClassLimits::default`]).
    pub class_limits: ClassLimits,
    /// Local sealing declaration (`Required`, `Able`, or `Unable`).
    pub sealing: Sealing,
    /// Optional TLS-exported key source.
    pub keys: Option<Arc<dyn RdmaKeys>>,
    /// Number of SENDs per key epoch (defaults to [`EPOCH_FRAGMENTS`]).
    pub epoch_len: u64,
    /// When `true`, offerer automatically emits `Ping { go: true }` and switches
    /// once both directions pass the probe exchange.
    pub auto_go_after_probe: bool,
    /// Randomness source for session ids, nonces, and starting PSNs.
    pub entropy: Entropy,
}

impl NodeConfig {
    /// Builds a configuration with standard defaults for `local` on `device`.
    pub fn with_defaults(
        local: u16,
        cluster_id: u64,
        num_replicas: usize,
        device: impl Into<String>,
    ) -> Self {
        Self {
            local,
            cluster_id,
            num_replicas,
            // Auto, not the links' default (Off, D591): the layer replaces this
            // with the link's own RdmaConfig, and a session built by hand is
            // one that is meant to take offers.
            rdma: RdmaConfig {
                mode: RdmaMode::Auto,
                ..RdmaConfig::default()
            },
            device: device.into(),
            port: 1,
            link_layer: LinkLayer::InfiniBand,
            active_mtu: 5,
            lid: local.saturating_add(1),
            gid: [0; 16],
            sgid_index: 0,
            device_software: false,
            smallest_election_timeout: Duration::from_millis(500),
            max_message: DEFAULT_MAX_MESSAGE,
            shapes: Shape::LANES,
            class_limits: ClassLimits::default(),
            sealing: Sealing::Unable,
            keys: None,
            epoch_len: EPOCH_FRAGMENTS,
            auto_go_after_probe: true,
            entropy: Entropy::System,
        }
    }
}

struct RxLane {
    reader: Reader,
    seal: Option<EpochSeal>,
    gated: VecDeque<PendingFragment>,
    gated_data_frags: usize,
    probe_answered: bool,
    own_probe_proven: bool,
    /// Set if a peer `Switch` arrived before this lane's `Probe` passed validation.
    pending_switch: bool,
}

impl RxLane {
    fn new(
        session: &SessionHandle,
        lane: Lane,
        max_message: usize,
        seal: Option<EpochSeal>,
    ) -> Self {
        Self {
            reader: Reader::new(
                session.session_low(),
                lane,
                session.is_sealed(),
                session.peer,
                max_message,
            ),
            seal,
            gated: VecDeque::new(),
            gated_data_frags: 0,
            probe_answered: false,
            own_probe_proven: false,
            pending_switch: false,
        }
    }
}

struct PeerRx {
    session: Arc<SessionHandle>,
    lanes: [RxLane; 3],
    acceptor_sent_probes: bool,
    offerer_sent_go: bool,
    acceptor_got_go: bool,
    peer_down_received: bool,
    down_repeat: Option<([u64; 3], Instant)>,
    up_since: Option<Instant>,
}

impl PeerRx {
    fn all_peer_probes_answered(&self) -> bool {
        self.lanes.iter().all(|l| l.probe_answered)
    }

    fn all_own_probes_proven(&self) -> bool {
        self.lanes.iter().all(|l| l.own_probe_proven)
    }
}

struct PeerEntry {
    peer: u16,
    slots: [u16; 3],
    shared: Arc<PeerShared>,
    is_member: bool,
    dead: bool,
    out_up: bool,
    out_version: u16,
    in_up: bool,
    in_version: u16,
    backoff: Backoff,
    active: Option<PeerRx>,
    /// Recently closed session awaiting `Down` / timeout / sender `Done`.
    closing: Option<PeerRx>,
    /// New `Offer` deferred while an older session finishes closing/draining.
    pending_offer: Option<OfferFrame>,
    /// Last session id offered by this node (for rejecting unknown `Accept`s).
    offered_id: Option<u64>,
    /// Starting PSNs advertised in the current `Offer`.
    offered_psns: [u32; 3],
    last_cause: Option<Cause>,
    last_reason: Option<String>,
    guard: Option<GuardMeasurement>,
    guard_pongs: Vec<u32>,
    guard_probe_answers: u64,
}

impl PeerEntry {
    fn state_snapshot(&self, mode: RdmaMode, now: Instant) -> PeerState {
        if let Some(rx) = &self.active {
            match rx.session.state.load() {
                HandoverState::Up => return PeerState::Rdma,
                HandoverState::SettingUp => return PeerState::SettingUp,
                _ => {}
            }
        }
        if mode == RdmaMode::On && (self.dead || self.last_cause.is_some()) {
            return PeerState::RequiredOnTcp;
        }
        if !self.backoff.ready(now) {
            return PeerState::BackingOff;
        }
        PeerState::Tcp
    }
}

enum ProbeEvent {
    ReceivedProbe {
        peer: u16,
        session_id: u64,
        lane: Lane,
        credits: u32,
        payload: Vec<u8>,
    },
    ReceivedAnswer {
        peer: u16,
        session_id: u64,
        lane: Lane,
        credits: u32,
        payload: Vec<u8>,
    },
}

/// Node-level RDMA session coordinator and completion poller (`zr-rdma`).
pub struct Node<V: Verbs> {
    cfg: NodeConfig,
    timeout_code: u8,
    owner: Arc<Mutex<Owner<V>>>,
    inbound: Arc<dyn Inbound>,
    counters: Arc<AtomicCounters>,
    peer_gates: Arc<PeerGates>,
    peers: BTreeMap<u16, PeerEntry>,
    slot_map: Vec<(u16, Lane)>,
    prev_destroy_failed: u64,
    stopped: Arc<AtomicBool>,
    /// Reusable scratch lists to avoid steady-state control-loop allocations.
    dirty_peers: Vec<u16>,
    probe_events: Vec<ProbeEvent>,
    close_queue: Vec<(u16, u64, Cause)>,
    sender_closes: Vec<(u64, Cause)>,
    async_events: Vec<AsyncEvent>,
    peer_ids_scratch: Vec<u16>,
    stale_keys_scratch: Vec<u16>,
    unavailable: Option<String>,
}

impl<V: Verbs> Node<V> {
    /// Opens the verbs device, allocates a completion queue sized for two
    /// generations of `max_peers`, and initializes the node coordinator.
    pub fn open(
        verbs: V,
        cfg: NodeConfig,
        inbound: Arc<dyn Inbound>,
        max_peers: u16,
    ) -> Result<Self, String> {
        let timeout_code = choose_timeout(cfg.smallest_election_timeout).map_err(str::to_owned)?;
        let owner = Owner::open(verbs, &cfg.device, max_peers).map_err(|e| e.to_string())?;
        let gates = Arc::new(PeerGates::new(cfg.num_replicas));
        Ok(Self {
            cfg,
            timeout_code,
            owner: Arc::new(Mutex::new(owner)),
            inbound,
            counters: Arc::new(AtomicCounters::new()),
            peer_gates: gates,
            peers: BTreeMap::new(),
            slot_map: Vec::new(),
            prev_destroy_failed: 0,
            stopped: Arc::new(AtomicBool::new(false)),
            dirty_peers: Vec::with_capacity(8),
            probe_events: Vec::with_capacity(8),
            close_queue: Vec::with_capacity(8),
            sender_closes: Vec::with_capacity(8),
            async_events: Vec::with_capacity(4),
            peer_ids_scratch: Vec::with_capacity(8),
            stale_keys_scratch: Vec::with_capacity(8),
            unavailable: None,
        })
    }

    /// Registers a peer replica using a caller-supplied [`PeerShared`] (so
    /// `TcpLinks` can share the peer's three [`ClassQueues`] directly),
    /// allocating its three lane buffer slots on first registration and
    /// returning its dedicated [`PeerSender`].
    pub fn add_peer_with_shared(
        &mut self,
        shared: Arc<PeerShared>,
        tcp_version: u16,
    ) -> Result<PeerSender<V>, String> {
        let peer = shared.peer();
        if peer == self.cfg.local {
            return Err("cannot add local node as peer".to_owned());
        }
        if usize::from(peer) >= self.peer_gates.len() {
            return Err(format!(
                "peer {peer} exceeds RDMA gate table capacity {}",
                self.peer_gates.len()
            ));
        }
        if let Some(existing) = self.peers.get(&peer) {
            if existing.dead {
                return Err(format!("peer {peer} RDMA slot is permanently disabled"));
            }
            if existing.active.is_some() {
                let _ = self.close_active(peer, Cause::MembershipRemoved, Instant::now());
            }
            self.peer_gates.set(peer, None);
        }
        let (slots, existing_closing) = if let Some(existing) = self.peers.remove(&peer) {
            (existing.slots, existing.closing)
        } else {
            let mut allocated = [0u16; 3];
            let mut owner = lock_unpoisoned(&self.owner);
            for lane in Lane::ALL {
                let slot = owner
                    .add_slot(self.cfg.shapes[lane.index()])
                    .map_err(|e| e.to_string())?;
                allocated[lane.index()] = slot;
                while self.slot_map.len() <= usize::from(slot) {
                    self.slot_map.push((0, Lane::Protocol));
                }
                self.slot_map[usize::from(slot)] = (peer, lane);
            }
            (allocated, None)
        };
        let sender = PeerSender::new(
            Arc::clone(&shared),
            Arc::clone(&self.owner),
            tcp_version,
            self.cfg.keys.clone(),
            self.cfg.epoch_len,
        );
        self.peers.insert(
            peer,
            PeerEntry {
                peer,
                slots,
                shared,
                is_member: true,
                dead: false,
                out_up: false,
                out_version: tcp_version,
                in_up: false,
                in_version: tcp_version,
                backoff: Backoff::new(),
                active: None,
                closing: existing_closing,
                pending_offer: None,
                offered_id: None,
                offered_psns: [0; 3],
                last_cause: None,
                last_reason: None,
                guard: None,
                guard_pongs: Vec::new(),
                guard_probe_answers: 0,
            },
        );
        Ok(sender)
    }

    /// Registers a peer replica, allocating its three lane buffer slots and
    /// returning its shared handle and dedicated [`PeerSender`].
    pub fn add_peer(
        &mut self,
        peer: u16,
        tcp_version: u16,
        wake: Arc<Wake>,
    ) -> Result<(Arc<PeerShared>, PeerSender<V>), String> {
        let shared = Arc::new(PeerShared::new(
            peer,
            self.cfg.class_limits,
            wake,
            Arc::clone(&self.counters),
        ));
        let sender = self.add_peer_with_shared(Arc::clone(&shared), tcp_version)?;
        Ok((shared, sender))
    }

    /// Shared buffer owner handle (for tests inspecting queue pair state/stats).
    #[inline]
    pub fn owner(&self) -> &Arc<Mutex<Owner<V>>> {
        &self.owner
    }

    /// Shared atomic counters.
    #[inline]
    pub fn counters(&self) -> &Arc<AtomicCounters> {
        &self.counters
    }

    /// Shared gate lookup table used by [`InboundWrap`].
    #[inline]
    pub fn peer_gates(&self) -> &Arc<PeerGates> {
        &self.peer_gates
    }

    /// Builds an [`InboundWrap`] tied to this node's peer gates that queues
    /// `Down` and triggers `FALL_BACK_ALL` when a TCP partition message closes
    /// an open RDMA session.
    pub fn wrap_inbound(&self, inner: Arc<dyn Inbound>) -> InboundWrap {
        let mut map = BTreeMap::new();
        for (&peer, entry) in &self.peers {
            map.insert(peer, Arc::clone(&entry.shared));
        }
        let shared_peers = Arc::new(map);
        let counters = Arc::clone(&self.counters);
        let hook: TcpCloseHook = Arc::new(move |peer, session_id, delivered| {
            counters.note_cause(Cause::TcpMessageWhileOpen);
            if let Some(shared) = shared_peers.get(&peer) {
                shared.queue_control(ControlFrame::Down {
                    session_id,
                    unknown: false,
                    delivered,
                });
                shared.note_close_request(session_id, Cause::TcpMessageWhileOpen);
                shared.ask.set(AskWord::FALL_BACK_ALL);
            }
        });
        InboundWrap::new(inner, Arc::clone(&self.peer_gates), hook)
    }

    /// Records the outbound TCP connection state and agreed protocol version.
    pub fn set_tcp_out(&mut self, peer: u16, up: bool, version: u16, now: Instant) {
        let should_close = if let Some(entry) = self.peers.get_mut(&peer) {
            let was_up = entry.out_up;
            entry.out_up = up;
            entry.out_version = version;
            if up && !was_up {
                entry.backoff.on_tcp_reconnect();
            }
            !up && entry.active.is_some()
        } else {
            false
        };
        if should_close {
            self.close_active(peer, Cause::TcpClosed, now);
        }
    }

    /// Records the inbound TCP connection state and agreed protocol version.
    pub fn set_tcp_in(&mut self, peer: u16, up: bool, version: u16, now: Instant) {
        let should_close = if let Some(entry) = self.peers.get_mut(&peer) {
            let was_up = entry.in_up;
            entry.in_up = up;
            entry.in_version = version;
            if up && !was_up {
                entry.backoff.on_tcp_reconnect();
            }
            !up && entry.active.is_some()
        } else {
            false
        };
        if should_close {
            self.close_active(peer, Cause::TcpClosed, now);
        }
    }

    /// Removes `peer` from active membership, ending any active session and
    /// preventing further offers.
    pub fn remove_peer(&mut self, peer: u16, now: Instant) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.is_member = false;
            entry.pending_offer = None;
        }
        self.close_active(peer, Cause::MembershipRemoved, now);
        self.peer_gates.set(peer, None);
    }

    /// Returns the active session handle for `peer`, if any.
    pub fn active_session(&self, peer: u16) -> Option<Arc<SessionHandle>> {
        self.peers
            .get(&peer)
            .and_then(|e| e.active.as_ref().map(|rx| Arc::clone(&rx.session)))
    }

    /// Returns the closing session handle for `peer`, if any.
    pub fn closing_session(&self, peer: u16) -> Option<Arc<SessionHandle>> {
        self.peers
            .get(&peer)
            .and_then(|e| e.closing.as_ref().map(|rx| Arc::clone(&rx.session)))
    }

    /// Returns received timing guard `Pong` sequence numbers for `peer`.
    pub fn guard_pongs(&self, peer: u16) -> &[u32] {
        self.peers
            .get(&peer)
            .map_or(&[], |e| e.guard_pongs.as_slice())
    }

    /// Sets the latest latency guard measurement for `peer` and sends either
    /// `"go"` (`Ping { go: true }`) or `"stay"` (`No { SlowerThanTcp }`) when
    /// this node is the offerer. Returns `true` if an outcome was emitted.
    pub fn apply_guard_outcome(
        &mut self,
        peer: u16,
        measurement: GuardMeasurement,
        now: Instant,
    ) -> bool {
        let (is_offerer, sid, go) = match self.peers.get_mut(&peer) {
            Some(entry) => {
                entry.guard = Some(measurement);
                let Some(rx) = entry.active.as_ref() else {
                    return false;
                };
                if !rx.session.is_offerer
                    || rx.offerer_sent_go
                    || rx.session.state.load() != HandoverState::SettingUp
                {
                    return false;
                }
                let go = measurement.passed || self.cfg.rdma.mode == RdmaMode::On;
                if go && (!rx.all_own_probes_proven() || !rx.all_peer_probes_answered()) {
                    return false;
                }
                (true, rx.session.session_id, go)
            }
            None => return false,
        };
        if !is_offerer {
            return false;
        }
        if go {
            self.offerer_announce_go(peer, now)
        } else {
            if let Some(entry) = self.peers.get_mut(&peer) {
                entry.last_reason = Some(measurement.slower_reason(peer));
                entry.shared.queue_control(ControlFrame::No {
                    session_id: sid,
                    reason: NoReason::SlowerThanTcp,
                });
            }
            self.close_active(peer, Cause::SlowerThanTcp, now);
            true
        }
    }

    /// Records `measurement` for `peer` and promotes the session unconditionally
    /// when this node is the offerer and all setup probes have succeeded.
    /// Returns `true` if `"go"` (`Ping { go: true }`) was emitted.
    ///
    /// Used when an operator explicitly opts into a software RDMA device under
    /// `RdmaMode::Auto`, where the latency guard measurement is still collected
    /// and exposed in [`PeerStats::guard`] without rejecting the software path.
    pub fn force_guard_go(
        &mut self,
        peer: u16,
        measurement: GuardMeasurement,
        now: Instant,
    ) -> bool {
        let ready = match self.peers.get_mut(&peer) {
            Some(entry) => {
                entry.guard = Some(measurement);
                entry.active.as_ref().is_some_and(|rx| {
                    rx.session.is_offerer
                        && !rx.offerer_sent_go
                        && rx.session.state.load() == HandoverState::SettingUp
                        && rx.all_own_probes_proven()
                        && rx.all_peer_probes_answered()
                })
            }
            None => false,
        };
        if ready {
            self.offerer_announce_go(peer, now)
        } else {
            false
        }
    }

    /// Fills `out` with `(peer, session_id)` for every offerer session whose
    /// setup probes have all succeeded and that is awaiting the latency guard.
    pub fn guard_ready_peers(&self, out: &mut Vec<(u16, u64)>) {
        out.clear();
        for (&peer, entry) in &self.peers {
            if let Some(rx) = &entry.active
                && rx.session.is_offerer
                && !rx.offerer_sent_go
                && rx.session.state.load() == HandoverState::SettingUp
                && rx.all_own_probes_proven()
                && rx.all_peer_probes_answered()
            {
                out.push((peer, rx.session.session_id));
            }
        }
    }

    /// Verified `ProbeAnswer` count received on `Lane::Protocol` for `peer`'s
    /// active `SettingUp` session matching `session_id`, or `None` if ended.
    pub fn guard_probe_answers(&self, peer: u16, session_id: u64) -> Option<u64> {
        let entry = self.peers.get(&peer)?;
        let rx = entry.active.as_ref()?;
        if rx.session.session_id == session_id
            && rx.session.state.load() == HandoverState::SettingUp
        {
            Some(entry.guard_probe_answers)
        } else {
            None
        }
    }

    /// Asks `peer`'s sender thread to post one `Probe` on `Lane::Protocol` for
    /// the setup latency guard.
    pub fn send_guard_probe(&self, peer: u16, session_id: u64) -> bool {
        let Some(entry) = self.peers.get(&peer) else {
            return false;
        };
        let Some(rx) = entry.active.as_ref() else {
            return false;
        };
        if rx.session.session_id != session_id || !rx.session.state.takes_posts() {
            return false;
        }
        entry.shared.ask.set(AskWord::probe_bit(Lane::Protocol));
        true
    }

    /// Queues one TCP `Ping { go: false }` carrying `payload_len` zero bytes
    /// for the setup latency guard.
    pub fn send_guard_ping(
        &self,
        peer: u16,
        session_id: u64,
        seq: u32,
        payload_len: usize,
    ) -> bool {
        if payload_len > MAX_PING_PAYLOAD {
            return false;
        }
        let Some(entry) = self.peers.get(&peer) else {
            return false;
        };
        let Some(rx) = entry.active.as_ref() else {
            return false;
        };
        if rx.session.session_id != session_id
            || rx.session.state.load() != HandoverState::SettingUp
        {
            return false;
        }
        entry.shared.queue_control(ControlFrame::Ping {
            session_id,
            seq,
            go: false,
            payload: vec![0u8; payload_len],
        });
        true
    }

    /// Returns whether any peer currently has a session setting up or closing
    /// (excluding closing sessions whose hand-over has already reached `Done`).
    pub fn has_setting_up_or_closing(&self) -> bool {
        self.peers.values().any(|entry| {
            entry
                .closing
                .as_ref()
                .is_some_and(|rx| rx.session.state.load() != HandoverState::Done)
                || entry
                    .active
                    .as_ref()
                    .is_some_and(|rx| rx.session.state.load() != HandoverState::Up)
        })
    }

    /// Returns whether any peer currently has an active RDMA session (`Up`).
    pub fn has_live_rdma(&self) -> bool {
        self.peers.values().any(|entry| {
            entry
                .active
                .as_ref()
                .is_some_and(|rx| rx.session.state.load() == HandoverState::Up)
        })
    }

    /// Number of peers whose active RDMA session is currently `Up`.
    pub fn rdma_peer_count(&self) -> u64 {
        self.peers
            .values()
            .filter(|entry| {
                entry
                    .active
                    .as_ref()
                    .is_some_and(|rx| rx.session.state.load() == HandoverState::Up)
            })
            .count() as u64
    }

    /// Moves `peer`'s open queue pair on `lane` directly into the verbs error
    /// state so completion-queue flush/error handling drives fallback (used by
    /// device and stand-in fault-injection tests).
    pub fn fail_lane_qp(&mut self, peer: u16, lane: Lane) -> bool {
        let Some(entry) = self.peers.get(&peer) else {
            return false;
        };
        let Some(rx) = entry.active.as_ref() else {
            return false;
        };
        let posting = rx.session.postings[lane.index()];
        let owner = lock_unpoisoned(&self.owner);
        if !owner_matches_posting(&owner, posting) {
            return false;
        }
        let Some(qp) = owner.open_qp(posting.slot) else {
            return false;
        };
        owner.verbs().modify(qp, &Change::Error).is_ok()
    }

    /// Returns the chosen queue pair transport timer code.
    #[inline]
    pub const fn timeout_code(&self) -> u8 {
        self.timeout_code
    }

    /// Attempts to initiate an `Offer` to `peer` (only when `local < peer`).
    /// Returns the offered `session_id` if an `Offer` was queued.
    pub fn try_offer(&mut self, peer: u16, now: Instant) -> Option<u64> {
        self.try_offer_with_id(peer, None, now)
    }

    /// Initiates an `Offer` using an explicit `session_id` (or random when
    /// `None`), allowing tests to verify fresh-nonce uniqueness even on a
    /// repeated session identifier.
    pub fn try_offer_with_id(
        &mut self,
        peer: u16,
        forced_id: Option<u64>,
        now: Instant,
    ) -> Option<u64> {
        if self.stopped.load(Ordering::Acquire)
            || self.cfg.rdma.mode == RdmaMode::Off
            || self.cfg.local >= peer
        {
            return None;
        }
        let (slots, v_out, v_in, key_out, key_in) = {
            let entry = self.peers.get(&peer)?;
            if !entry.is_member
                || entry.dead
                || !entry.out_up
                || !entry.in_up
                || !entry.backoff.ready(now)
                || entry.active.is_some()
            {
                return None;
            }
            if let Some(closing) = &entry.closing
                && closing.session.state.load() != HandoverState::Done
            {
                return None;
            }
            if !self.slots_all_free(entry.slots) {
                return None;
            }
            let slots = entry.slots;
            let v_out = entry.out_version;
            let v_in = entry.in_version;
            let already_cannot_seal = entry.last_cause == Some(Cause::CannotSeal);
            let Some((ko, ki)) = self.key_generations(peer) else {
                if self.cfg.sealing == Sealing::Required && !already_cannot_seal {
                    self.counters.note_cause(Cause::CannotSeal);
                    self.record_peer_reason(
                        peer,
                        Cause::CannotSeal,
                        "no keys to seal with".to_owned(),
                    );
                }
                return None;
            };
            (slots, v_out, v_in, ko, ki)
        };

        let raw_id = match forced_id {
            Some(id) if id != 0 => id,
            _ => self.cfg.entropy.next_u64().ok()?,
        };
        let session_id = if raw_id == 0 { 1 } else { raw_id };
        let nonce_a = self.cfg.entropy.next_nonce().ok()?;
        let psns = [
            self.cfg.entropy.next_psn().ok()?,
            self.cfg.entropy.next_psn().ok()?,
            self.cfg.entropy.next_psn().ok()?,
        ];

        let postings = self.create_and_init_pairs(slots, now)?;
        let lanes = [
            LaneEndpoint {
                qp_num: postings[0].qp_num,
                psn: psns[0],
            },
            LaneEndpoint {
                qp_num: postings[1].qp_num,
                psn: psns[1],
            },
            LaneEndpoint {
                qp_num: postings[2].qp_num,
                psn: psns[2],
            },
        ];
        // When `Sealing::Able`, leave `sealed` unset until `Accept` fixes it
        // in place on this single `SessionHandle` (failing closed while pending).
        let spec = SessionSpec {
            session_id,
            local: self.cfg.local,
            peer,
            cluster_id: self.cfg.cluster_id,
            v_out,
            v_in,
            sealed: self.cfg.sealing == Sealing::Required,
            is_offerer: true,
            nonce_a,
            nonce_b: None,
            postings,
            shapes: self.cfg.shapes,
            key_gen_out: key_out,
            key_gen_in: key_in,
            started_at: now,
        };
        let session = Arc::new(if self.cfg.sealing == Sealing::Able {
            SessionHandle::new_pending_seal(spec)
        } else {
            SessionHandle::new(spec)
        });
        let rx = PeerRx {
            lanes: [
                RxLane::new(&session, Lane::Protocol, self.cfg.max_message, None),
                RxLane::new(&session, Lane::Control, self.cfg.max_message, None),
                RxLane::new(&session, Lane::Bulk, self.cfg.max_message, None),
            ],
            session: Arc::clone(&session),
            acceptor_sent_probes: false,
            offerer_sent_go: false,
            acceptor_got_go: false,
            peer_down_received: false,
            down_repeat: None,
            up_since: None,
        };
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.closing = None;
            entry.guard_pongs.clear();
            entry.guard_probe_answers = 0;
            entry.offered_id = Some(session_id);
            entry.offered_psns = psns;
            entry.shared.set_current(Some(Arc::clone(&session)));
            self.peer_gates.set(peer, Some(session));
            entry.active = Some(rx);
            entry.shared.queue_control(ControlFrame::Offer(OfferFrame {
                session_id,
                link_layer: self.cfg.link_layer,
                gid: self.cfg.gid,
                lid: self.cfg.lid,
                active_mtu: self.cfg.active_mtu,
                lanes,
                sealing: self.cfg.sealing,
                software: self.cfg.device_software,
                nonce_a,
            }));
            Some(session_id)
        } else {
            let mut owner = lock_unpoisoned(&self.owner);
            rollback_pairs(&mut owner, &postings, now);
            None
        }
    }

    fn key_generations(&self, peer: u16) -> Option<(Option<u64>, Option<u64>)> {
        match (&self.cfg.keys, self.cfg.sealing) {
            (Some(keys), Sealing::Required) => {
                let ko = keys.generation(peer, Direction::Out)?;
                let ki = keys.generation(peer, Direction::In)?;
                Some((Some(ko), Some(ki)))
            }
            (Some(keys), Sealing::Able) => {
                let ko = keys.generation(peer, Direction::Out);
                let ki = keys.generation(peer, Direction::In);
                Some((ko, ki))
            }
            (None, Sealing::Required) => None,
            _ => Some((None, None)),
        }
    }

    fn slots_all_free(&self, slots: [u16; 3]) -> bool {
        let owner = lock_unpoisoned(&self.owner);
        for lane in Lane::ALL {
            let slot = slots[lane.index()];
            let shape = self.cfg.shapes[lane.index()];
            let total = shape.recv.saturating_add(shape.send);
            for buf in 0..total {
                if owner.state(slot, buf) != BufferState::Free {
                    return false;
                }
            }
        }
        true
    }

    fn create_and_init_pairs(&self, slots: [u16; 3], now: Instant) -> Option<[Posting; 3]> {
        let mut owner = lock_unpoisoned(&self.owner);
        let mut postings = [Posting {
            slot: 0,
            generation: 0,
            qp_num: 0,
        }; 3];
        for (created, lane) in Lane::ALL.into_iter().enumerate() {
            let idx = lane.index();
            let slot = slots[idx];
            let Ok(posting) = owner.create_pair(slot) else {
                rollback_pairs(&mut owner, &postings[..created], now);
                return None;
            };
            postings[idx] = posting;
            let init_ok = owner.open_qp(slot).is_some_and(|qp| {
                owner
                    .verbs()
                    .modify(
                        qp,
                        &Change::Init {
                            port: self.cfg.port,
                        },
                    )
                    .is_ok()
            });
            if !init_ok || owner.post_receives(slot).is_err() {
                rollback_pairs(&mut owner, &postings[..=created], now);
                return None;
            }
        }
        Some(postings)
    }

    fn connect_pairs_rtr_rts(
        &self,
        slots: [u16; 3],
        local_psns: [u32; 3],
        remote_lanes: [LaneEndpoint; 3],
        remote_mtu: u8,
        remote_lid: u16,
        remote_gid: [u8; 16],
    ) -> bool {
        let path_mtu = u32::from(self.cfg.active_mtu.min(remote_mtu));
        let route = match self.cfg.link_layer {
            LinkLayer::Ethernet => Route::Gid {
                gid: remote_gid,
                sgid_index: self.cfg.sgid_index,
            },
            LinkLayer::InfiniBand | LinkLayer::Unspecified => Route::Lid(remote_lid),
        };
        let owner = lock_unpoisoned(&self.owner);
        for lane in Lane::ALL {
            let idx = lane.index();
            let Some(qp) = owner.open_qp(slots[idx]) else {
                return false;
            };
            let rtr = Change::ReadyToReceive {
                port: self.cfg.port,
                remote_qp: remote_lanes[idx].qp_num,
                remote_psn: remote_lanes[idx].psn & PSN_MASK,
                mtu: path_mtu,
                route,
                min_rnr_timer: MIN_RNR_TIMER,
            };
            let rts = Change::ReadyToSend {
                psn: local_psns[idx] & PSN_MASK,
                timeout: self.timeout_code,
                retry_count: RETRY_COUNT,
                rnr_retry: RNR_RETRY,
            };
            if owner.verbs().modify(qp, &rtr).is_err() || owner.verbs().modify(qp, &rts).is_err() {
                return false;
            }
        }
        true
    }

    /// Handles a decoded kind-5 control frame received on a proven peer
    /// connection after its opening hello.
    pub fn on_decoded_control(&mut self, from_peer: u16, decoded: Decoded, now: Instant) {
        match decoded {
            Decoded::UnknownSubKind(_) => {
                self.counters
                    .unknown_sub_kinds
                    .fetch_add(1, Ordering::Relaxed);
            }
            Decoded::Frame(frame) => self.on_control_frame(from_peer, frame, now),
        }
    }

    /// Handles one kind-5 [`ControlFrame`] received from `from_peer`.
    pub fn on_control_frame(&mut self, from_peer: u16, frame: ControlFrame, now: Instant) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        match frame {
            ControlFrame::Offer(offer) => self.handle_offer(from_peer, offer, now),
            ControlFrame::Accept(accept) => self.handle_accept(from_peer, accept, now),
            ControlFrame::No { session_id, reason } => {
                self.handle_no(from_peer, session_id, reason, now);
            }
            ControlFrame::Switch { session_id, lane } => {
                self.handle_switch(from_peer, session_id, lane);
            }
            ControlFrame::Down {
                session_id,
                unknown,
                delivered,
            } => {
                self.handle_down(from_peer, session_id, unknown, delivered, now);
            }
            ControlFrame::Ping {
                session_id,
                seq,
                go,
                payload,
            } => {
                self.handle_ping(from_peer, session_id, seq, go, payload, now);
            }
            ControlFrame::Pong {
                session_id,
                seq,
                payload,
            } => {
                if payload.len() > MAX_PING_PAYLOAD || seq >= (GUARD_SAMPLES * 2) as u32 {
                    return;
                }
                if let Some(entry) = self.peers.get_mut(&from_peer)
                    && entry.active.as_ref().is_some_and(|rx| {
                        rx.session.session_id == session_id
                            && rx.session.state.load() == HandoverState::SettingUp
                    })
                    && entry.guard_pongs.len() < GUARD_SAMPLES * 2
                    && !entry.guard_pongs.contains(&seq)
                {
                    entry.guard_pongs.push(seq);
                }
            }
        }
    }

    fn handle_offer(&mut self, from_peer: u16, offer: OfferFrame, now: Instant) {
        if self.cfg.local <= from_peer || offer.session_id == 0 {
            return;
        }
        let Some(entry) = self.peers.get(&from_peer) else {
            return;
        };
        if !entry.is_member {
            return;
        }
        if self.cfg.rdma.mode == RdmaMode::Off {
            entry.shared.queue_control(ControlFrame::No {
                session_id: offer.session_id,
                reason: NoReason::Off,
            });
            return;
        }
        if entry.dead {
            entry.shared.queue_control(ControlFrame::No {
                session_id: offer.session_id,
                reason: NoReason::NoDevice,
            });
            return;
        }
        // Ignore a repeated Offer naming the session already active or being set up.
        if let Some(active) = &entry.active {
            if active.session.session_id == offer.session_id {
                return;
            }
            // A new session id while one is up or setting up ends the old session FIRST.
            self.counters.new_offers.fetch_add(1, Ordering::Relaxed);
            self.close_active(from_peer, Cause::NewOffer, now);
        }
        self.answer_offer(from_peer, offer, now);
    }

    fn answer_offer(&mut self, from_peer: u16, offer: OfferFrame, now: Instant) {
        let Some(entry) = self.peers.get(&from_peer) else {
            return;
        };
        if !entry.is_member || entry.dead {
            return;
        }
        if offer.link_layer != self.cfg.link_layer {
            entry.shared.queue_control(ControlFrame::No {
                session_id: offer.session_id,
                reason: NoReason::NotOnThisNetwork,
            });
            self.counters.note_cause(Cause::NotOnThisNetwork);
            self.record_peer_reason(
                from_peer,
                Cause::NotOnThisNetwork,
                "peer RDMA link layer differs from local port".to_owned(),
            );
            return;
        }
        if offer.software && !self.cfg.rdma.software && self.cfg.rdma.mode == RdmaMode::Auto {
            entry.shared.queue_control(ControlFrame::No {
                session_id: offer.session_id,
                reason: NoReason::SoftwareDeviceNotAccepted,
            });
            self.record_peer_reason(
                from_peer,
                Cause::SoftwareDeviceOnly,
                "peer offered a software RDMA device".to_owned(),
            );
            return;
        }
        let sealed = match Sealing::negotiate(self.cfg.sealing, offer.sealing) {
            Ok(sealed) => sealed,
            Err(reason) => {
                entry.shared.queue_control(ControlFrame::No {
                    session_id: offer.session_id,
                    reason,
                });
                self.counters.note_cause(Cause::CannotSeal);
                self.record_peer_reason(from_peer, Cause::CannotSeal, reason.to_string());
                return;
            }
        };
        let (key_out, key_in) = if sealed {
            let Some(keys) = &self.cfg.keys else {
                entry.shared.queue_control(ControlFrame::No {
                    session_id: offer.session_id,
                    reason: NoReason::CannotSeal,
                });
                self.counters.note_cause(Cause::CannotSeal);
                self.record_peer_reason(
                    from_peer,
                    Cause::CannotSeal,
                    "no keys to seal with".to_owned(),
                );
                return;
            };
            let (Some(ko), Some(ki)) = (
                keys.generation(from_peer, Direction::Out),
                keys.generation(from_peer, Direction::In),
            ) else {
                entry.shared.queue_control(ControlFrame::No {
                    session_id: offer.session_id,
                    reason: NoReason::CannotSeal,
                });
                self.counters.note_cause(Cause::CannotSeal);
                self.record_peer_reason(
                    from_peer,
                    Cause::CannotSeal,
                    "no keys to seal with".to_owned(),
                );
                return;
            };
            (Some(ko), Some(ki))
        } else {
            (None, None)
        };

        let slots = entry.slots;
        let v_out = entry.out_version;
        let v_in = entry.in_version;
        let closing_busy = entry
            .closing
            .as_ref()
            .is_some_and(|c| c.session.state.load() != HandoverState::Done);
        if closing_busy || !self.slots_all_free(slots) {
            // Defer until the previous session finishes hand-over (`Done`) and frees its buffers.
            if let Some(entry_mut) = self.peers.get_mut(&from_peer) {
                entry_mut.pending_offer = Some(offer);
            }
            return;
        }
        let Some(postings) = self.create_and_init_pairs(slots, now) else {
            if let Some(entry_mut) = self.peers.get_mut(&from_peer) {
                entry_mut.pending_offer = Some(offer);
            }
            return;
        };
        let (Ok(nonce_b), Ok(p0), Ok(p1), Ok(p2)) = (
            self.cfg.entropy.next_nonce(),
            self.cfg.entropy.next_psn(),
            self.cfg.entropy.next_psn(),
            self.cfg.entropy.next_psn(),
        ) else {
            let mut owner = lock_unpoisoned(&self.owner);
            rollback_pairs(&mut owner, &postings, now);
            return;
        };
        let psns = [p0, p1, p2];
        if !self.connect_pairs_rtr_rts(
            slots,
            psns,
            offer.lanes,
            offer.active_mtu,
            offer.lid,
            offer.gid,
        ) {
            let mut owner = lock_unpoisoned(&self.owner);
            rollback_pairs(&mut owner, &postings, now);
            return;
        }

        let session = Arc::new(SessionHandle::new(SessionSpec {
            session_id: offer.session_id,
            local: self.cfg.local,
            peer: from_peer,
            cluster_id: self.cfg.cluster_id,
            v_out,
            v_in,
            sealed,
            is_offerer: false,
            nonce_a: offer.nonce_a,
            nonce_b: Some(nonce_b),
            postings,
            shapes: self.cfg.shapes,
            key_gen_out: key_out,
            key_gen_in: key_in,
            started_at: now,
        }));
        let rx_lanes = std::array::from_fn(|i| {
            let lane = Lane::ALL[i];
            let seal = self.make_in_seal(&session, lane, offer.nonce_a, nonce_b);
            RxLane::new(&session, lane, self.cfg.max_message, seal)
        });
        let rx = PeerRx {
            session: Arc::clone(&session),
            lanes: rx_lanes,
            acceptor_sent_probes: false,
            offerer_sent_go: false,
            acceptor_got_go: false,
            peer_down_received: false,
            down_repeat: None,
            up_since: None,
        };
        let accept_lanes = [
            LaneEndpoint {
                qp_num: postings[0].qp_num,
                psn: psns[0],
            },
            LaneEndpoint {
                qp_num: postings[1].qp_num,
                psn: psns[1],
            },
            LaneEndpoint {
                qp_num: postings[2].qp_num,
                psn: psns[2],
            },
        ];
        if let Some(entry_mut) = self.peers.get_mut(&from_peer) {
            entry_mut.pending_offer = None;
            entry_mut.guard_pongs.clear();
            entry_mut.guard_probe_answers = 0;
            entry_mut.shared.set_current(Some(Arc::clone(&session)));
            self.peer_gates.set(from_peer, Some(session));
            entry_mut.active = Some(rx);
            // Sent strictly on the connection this node dialled to `from_peer`.
            entry_mut
                .shared
                .queue_control(ControlFrame::Accept(AcceptFrame {
                    session_id: offer.session_id,
                    link_layer: self.cfg.link_layer,
                    gid: self.cfg.gid,
                    lid: self.cfg.lid,
                    active_mtu: self.cfg.active_mtu,
                    lanes: accept_lanes,
                    sealed,
                    nonce_b,
                }));
        } else {
            let mut owner = lock_unpoisoned(&self.owner);
            rollback_pairs(&mut owner, &postings, now);
        }
    }

    fn make_in_seal(
        &self,
        session: &SessionHandle,
        lane: Lane,
        nonce_a: [u8; 16],
        nonce_b: [u8; 16],
    ) -> Option<EpochSeal> {
        if !session.is_sealed() {
            return None;
        }
        let keys = self.cfg.keys.as_ref()?;
        let key_gen = session.key_gen_in()?;
        let base = KeyParams {
            cluster_id: session.cluster_id,
            sender: session.peer,
            receiver: session.local,
            peer: session.peer,
            direction: Direction::In,
            lane,
            session_id: session.session_id,
            nonce_a,
            nonce_b,
            epoch: 0,
        };
        Some(EpochSeal::new(
            Arc::clone(keys),
            base,
            key_gen,
            self.cfg.epoch_len,
        ))
    }

    fn handle_accept(&mut self, from_peer: u16, accept: AcceptFrame, now: Instant) {
        if self.cfg.local >= from_peer {
            self.counters
                .accept_unknown_session
                .fetch_add(1, Ordering::Relaxed);
            self.counters.note_cause(Cause::AcceptUnknownSession);
            return;
        }
        let Some(entry) = self.peers.get(&from_peer) else {
            self.counters
                .accept_unknown_session
                .fetch_add(1, Ordering::Relaxed);
            self.counters.note_cause(Cause::AcceptUnknownSession);
            return;
        };
        let Some(active) = &entry.active else {
            self.counters
                .accept_unknown_session
                .fetch_add(1, Ordering::Relaxed);
            self.counters.note_cause(Cause::AcceptUnknownSession);
            return;
        };
        if entry.offered_id != Some(accept.session_id)
            || active.session.session_id != accept.session_id
        {
            self.counters
                .accept_unknown_session
                .fetch_add(1, Ordering::Relaxed);
            self.counters.note_cause(Cause::AcceptUnknownSession);
            return;
        }
        // Ignore Accept for a session that has already closed or already recorded nonce_b.
        if active.session.state.is_closed_or_later() || active.session.nonce_b().is_some() {
            return;
        }
        if accept.link_layer != self.cfg.link_layer {
            self.close_active(from_peer, Cause::NotOnThisNetwork, now);
            return;
        }
        // Verify peer did not downgrade Required sealing or request sealing when Unable.
        let valid_seal = match self.cfg.sealing {
            Sealing::Required => accept.sealed,
            Sealing::Unable => !accept.sealed,
            Sealing::Able => true,
        };
        if !valid_seal {
            self.close_active(from_peer, Cause::CannotSeal, now);
            return;
        }
        let session = Arc::clone(&active.session);
        if accept.sealed {
            let Some(keys) = &self.cfg.keys else {
                self.close_active(from_peer, Cause::CannotSeal, now);
                return;
            };
            let (Some(ko), Some(ki)) = (
                keys.generation(from_peer, Direction::Out),
                keys.generation(from_peer, Direction::In),
            ) else {
                self.close_active(from_peer, Cause::CannotSeal, now);
                return;
            };
            if !session.set_or_check_key_gens(ko, ki) {
                self.close_active(from_peer, Cause::KeysChanged, now);
                return;
            }
        }

        let slots = entry.slots;
        let nonce_a = session.nonce_a;
        let psns = entry.offered_psns;
        if !self.connect_pairs_rtr_rts(
            slots,
            psns,
            accept.lanes,
            accept.active_mtu,
            accept.lid,
            accept.gid,
        ) {
            self.close_active(from_peer, Cause::QueuePairError, now);
            return;
        }

        // Fix negotiated `sealed` and `nonce_b` in place on the single `SessionHandle`
        // so a concurrently closed session can never be resurrected by a fresh handle.
        if session.state.is_closed_or_later() {
            return;
        }
        if !session.set_sealed(accept.sealed) {
            self.close_active(from_peer, Cause::SealingMismatch, now);
            return;
        }
        let _ = session.set_nonce_b(accept.nonce_b);
        let rx_lanes = std::array::from_fn(|i| {
            let lane = Lane::ALL[i];
            let seal = self.make_in_seal(&session, lane, nonce_a, accept.nonce_b);
            RxLane::new(&session, lane, self.cfg.max_message, seal)
        });
        let probe = ProbePayload {
            nonce_a,
            nonce_b: accept.nonce_b,
            cluster_id: self.cfg.cluster_id,
            sender: self.cfg.local,
            receiver: from_peer,
        };
        let mut ask_bits = 0u32;
        for lane in Lane::ALL {
            session.set_probe_out(lane, probe);
            ask_bits |= AskWord::probe_bit(lane);
        }
        if let Some(entry_mut) = self.peers.get_mut(&from_peer)
            && let Some(active_mut) = entry_mut.active.as_mut()
            && active_mut.session.session_id == accept.session_id
            && !active_mut.session.state.is_closed_or_later()
        {
            active_mut.lanes = rx_lanes;
            entry_mut.shared.ask.set(ask_bits);
        }
    }

    fn handle_no(&mut self, from_peer: u16, session_id: u64, reason: NoReason, now: Instant) {
        let matches = self.peers.get(&from_peer).is_some_and(|e| {
            e.active
                .as_ref()
                .is_some_and(|rx| rx.session.session_id == session_id)
        });
        if !matches {
            return;
        }
        let cause = Cause::from_no_reason(reason);
        self.record_peer_reason(from_peer, cause, reason.to_string());
        self.close_active(from_peer, cause, now);
        if reason == NoReason::Off
            && let Some(entry) = self.peers.get_mut(&from_peer)
        {
            entry.backoff.on_peer_off(now);
        }
    }

    fn handle_switch(&mut self, from_peer: u16, session_id: u64, lane: Lane) {
        let Some(entry) = self.peers.get_mut(&from_peer) else {
            self.counters.stale_switches.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let is_current = entry.shared.is_current(session_id);
        let Some(rx) = entry
            .active
            .as_mut()
            .filter(|rx| rx.session.session_id == session_id)
        else {
            self.counters.stale_switches.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if !is_current || rx.session.state.is_closed_or_later() {
            self.counters.stale_switches.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Defer gate opening and credit reporting until the peer's probe carrying
        // the dialled Accept nonce has passed validation on this lane.
        let idx = lane.index();
        if !rx.lanes[idx].probe_answered {
            rx.lanes[idx].pending_switch = true;
            return;
        }
        match rx.session.open_gate(lane, is_current) {
            Some(true) => {
                // Ask the lane's single poster for one credit-only fragment so
                // the peer stops repeating Switch even on an idle lane.
                entry.shared.ask.set(AskWord::credit_bit(lane));
            }
            Some(false) => {
                // Repeat Switch for an already-open current session: idempotent.
            }
            None => {
                self.counters.stale_switches.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn handle_down(
        &mut self,
        from_peer: u16,
        session_id: u64,
        unknown: bool,
        delivered: [u64; 3],
        now: Instant,
    ) {
        let in_active = self.peers.get(&from_peer).is_some_and(|e| {
            e.active
                .as_ref()
                .is_some_and(|rx| rx.session.session_id == session_id)
        });
        if in_active {
            let cause = if unknown {
                Cause::PeerRestarted
            } else {
                Cause::PeerDown
            };
            self.close_active(from_peer, cause, now);
        }

        let Some(entry) = self.peers.get_mut(&from_peer) else {
            return;
        };
        let Some(closing) = entry
            .closing
            .as_mut()
            .filter(|rx| rx.session.session_id == session_id)
        else {
            // Peer asked about a session we no longer remember (e.g. after restart).
            if !unknown {
                entry.shared.queue_control(ControlFrame::Down {
                    session_id,
                    unknown: true,
                    delivered: [0; 3],
                });
            }
            return;
        };

        closing.peer_down_received = true;
        closing.down_repeat = None;

        if unknown {
            match closing.session.state.begin_timeout(true) {
                Ok(()) => {
                    self.counters.note_cause(Cause::PeerRestarted);
                    entry.shared.ask.set(AskWord::TIMED_OUT);
                }
                Err(HandoverState::TimedOut | HandoverState::Done)
                    if !closing.session.state.is_peer_unknown() =>
                {
                    self.counters.late_downs.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {}
            }
            return;
        }

        match closing.session.state.begin_resend(delivered) {
            Ok(()) => {
                entry.shared.ask.set(AskWord::RESEND);
            }
            Err(ResendError::AlreadyResending) => {
                // Repeat Down: ignored; resend runs at most once per session.
            }
            Err(ResendError::TimedOut) => {
                // Late Down after 100 ms hand-over timeout: resends nothing.
                self.counters.late_downs.fetch_add(1, Ordering::Relaxed);
            }
            Err(ResendError::NotClosed) => {}
        }
    }

    fn handle_ping(
        &mut self,
        from_peer: u16,
        session_id: u64,
        seq: u32,
        go: bool,
        payload: Vec<u8>,
        now: Instant,
    ) {
        if payload.len() > MAX_PING_PAYLOAD {
            return;
        }
        let should_promote = {
            let Some(entry) = self.peers.get_mut(&from_peer) else {
                return;
            };
            let Some(rx) = entry.active.as_mut().filter(|rx| {
                rx.session.session_id == session_id
                    && rx.session.state.load() == HandoverState::SettingUp
            }) else {
                return;
            };
            if go {
                if !rx.session.is_offerer {
                    rx.acceptor_got_go = true;
                    rx.all_own_probes_proven() && rx.all_peer_probes_answered()
                } else {
                    false
                }
            } else {
                entry.shared.queue_control(ControlFrame::Pong {
                    session_id,
                    seq,
                    payload,
                });
                false
            }
        };
        if should_promote {
            self.promote_session_up(from_peer, now);
        }
    }

    fn offerer_announce_go(&mut self, peer: u16, now: Instant) -> bool {
        let announced = match self.peers.get_mut(&peer) {
            Some(entry) => {
                let Some(rx) = entry.active.as_mut() else {
                    return false;
                };
                if rx.offerer_sent_go {
                    return false;
                }
                rx.offerer_sent_go = true;
                entry.shared.queue_control(ControlFrame::Ping {
                    session_id: rx.session.session_id,
                    seq: 0,
                    go: true,
                    payload: Vec::new(),
                });
                true
            }
            None => false,
        };
        if announced {
            self.promote_session_up(peer, now);
        }
        announced
    }

    fn promote_session_up(&mut self, peer: u16, now: Instant) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(rx) = entry.active.as_mut() else {
            return;
        };
        if !rx.session.state.promote_up() {
            return;
        }
        rx.up_since = Some(now);
        entry.last_cause = None;
        entry.last_reason = None;
        for lane in Lane::ALL {
            entry.shared.request_switch(lane, Arc::clone(&rx.session));
        }
    }

    /// Closes the active session of `peer` (if any) under its receive lock,
    /// moves its queue pairs to the error state with receive markers, queues
    /// `Down` with the final counts, and asks `peer`'s sender to fall back.
    pub fn close_active(&mut self, peer: u16, cause: Cause, now: Instant) -> Option<CloseResult> {
        let entry = self.peers.get_mut(&peer)?;
        let mut rx = entry.active.take()?;
        let closed = rx.session.close(cause, now);
        self.peer_gates.set(peer, None);
        entry.guard_pongs.clear();
        entry.guard_probe_answers = 0;
        if let Some(up_since) = rx.up_since {
            entry
                .backoff
                .on_session_uptime(now.saturating_duration_since(up_since));
        }
        {
            let mut owner = lock_unpoisoned(&self.owner);
            for lane in Lane::ALL {
                let posting = rx.session.postings[lane.index()];
                if owner_matches_posting(&owner, posting) {
                    let _ = owner.close(posting.slot);
                }
            }
        }
        if closed.first {
            self.counters.note_cause(cause);
            entry.shared.queue_control(ControlFrame::Down {
                session_id: rx.session.session_id,
                unknown: false,
                delivered: closed.delivered,
            });
        }
        entry.shared.ask.set(AskWord::FALL_BACK_ALL);
        if !matches!(
            cause,
            Cause::Stopped | Cause::MembershipRemoved | Cause::NewOffer
        ) {
            entry.backoff.on_failure(now);
        }
        if self.cfg.rdma.mode == RdmaMode::On && !matches!(cause, Cause::Stopped) {
            self.counters
                .rdma_required_unmet
                .fetch_add(1, Ordering::Relaxed);
        }
        entry.last_cause = Some(cause);
        if entry.last_reason.is_none() {
            entry.last_reason = Some(cause.to_string());
        }
        for lane in &mut rx.lanes {
            lane.reader.end();
            lane.gated.clear();
            lane.gated_data_frags = 0;
        }
        rx.down_repeat = Some((
            closed.delivered,
            now.checked_add(REPEAT_INTERVAL).unwrap_or(now),
        ));
        entry.closing = Some(rx);
        Some(closed)
    }

    fn record_peer_reason(&mut self, peer: u16, cause: Cause, reason: String) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.last_cause = Some(cause);
            entry.last_reason = Some(reason);
        }
    }

    /// Polls up to [`POLL_BATCH`] completions from the shared completion queue,
    /// verifies headers/seals, delivers each session's completed messages under
    /// **one** acquisition of that session's receive lock, advances reportable
    /// credits only after delivery, handles probes, checks async events and key
    /// generations, and drains closed queue pairs.
    ///
    /// Returns the number of completions polled from the provider.
    pub fn poll_batch(&mut self, now: Instant) -> usize {
        if self.stopped.load(Ordering::Acquire) {
            return 0;
        }
        self.sync_sender_closes(now);
        self.dirty_peers.clear();
        self.probe_events.clear();
        self.close_queue.clear();
        self.async_events.clear();

        let mut polled_count = 0usize;
        {
            let mut owner = lock_unpoisoned(&self.owner);
            let peers = &mut self.peers;
            let slot_map = &self.slot_map;
            let dirty_peers = &mut self.dirty_peers;
            let probe_events = &mut self.probe_events;
            let close_queue = &mut self.close_queue;
            let async_events = &mut self.async_events;
            for _ in 0..POLL_BATCH {
                let next = owner.poll();
                let Ok(Some((completion, outcome))) = next else {
                    break;
                };
                polled_count += 1;
                match outcome {
                    Outcome::Filled(filled) => {
                        let posting = filled.posting();
                        let immediate = filled.immediate();
                        let Some(&(peer, lane)) = slot_map.get(usize::from(posting.slot)) else {
                            drop(filled);
                            continue;
                        };
                        if close_queue.iter().any(|&(p, _, _)| p == peer) {
                            drop(filled);
                            continue;
                        }
                        let parsed = read_filled_fragment(
                            peers,
                            peer,
                            lane,
                            posting,
                            filled.bytes(),
                            immediate,
                        );
                        let should_repost = matches!(parsed, ReadAction::Keep(_));
                        let repost_res = if should_repost {
                            filled.repost()
                        } else {
                            drop(filled);
                            Ok(false)
                        };
                        if repost_res.is_err() {
                            if let Some(sid) = peers
                                .get(&peer)
                                .and_then(|e| e.active.as_ref().map(|r| r.session.session_id))
                            {
                                close_queue.push((peer, sid, Cause::PostFailed));
                            }
                            continue;
                        }
                        if let ReadAction::Keep(effect) = parsed {
                            let mut scratch = PollScratch {
                                dirty_peers,
                                probe_events,
                                close_queue,
                            };
                            record_parsed_effect(peers, peer, lane, effect, &mut scratch);
                        } else if let ReadAction::Close(sid, cause) = parsed {
                            close_queue.push((peer, sid, cause));
                        }
                    }
                    Outcome::Freed(_) => {
                        if !completion.is_success() {
                            let id = WorkId::unpack(completion.wr_id());
                            if let Some(&(peer, lane)) = slot_map.get(usize::from(id.slot))
                                && !close_queue.iter().any(|&(p, _, _)| p == peer)
                                && let Some(rx) = peers.get(&peer).and_then(|e| e.active.as_ref())
                                && rx.session.postings[lane.index()].generation == id.generation
                                && (!completion.is_flush() || rx.session.state.takes_posts())
                            {
                                close_queue.push((
                                    peer,
                                    rx.session.session_id,
                                    Cause::QueuePairError,
                                ));
                            }
                        }
                    }
                    Outcome::Marker | Outcome::Stale => {}
                }
            }
            let _ = drain_async_events(owner.verbs(), owner.context(), |ev| {
                async_events.push(ev);
            });
        }

        // Apply queued session closes FIRST so no fragment from a peer with an
        // error or invalid frame in this batch is delivered afterwards.
        let mut closes = core::mem::take(&mut self.close_queue);
        for (peer, sid, cause) in closes.drain(..) {
            let matches = self.peers.get(&peer).is_some_and(|e| {
                e.active
                    .as_ref()
                    .is_some_and(|rx| rx.session.session_id == sid)
            });
            if matches {
                self.close_active(peer, cause, now);
            }
        }
        self.close_queue = closes;

        // Process async events before delivering so failing QPs/ports close first.
        let mut events = core::mem::take(&mut self.async_events);
        for ev in events.drain(..) {
            self.handle_async_event(ev, now);
        }
        self.async_events = events;

        // Process setup probe and probe-answer events.
        let mut probes = core::mem::take(&mut self.probe_events);
        for ev in probes.drain(..) {
            self.process_probe_event(ev, now);
        }
        self.probe_events = probes;

        // Also flush any peer that already had gated fragments whose gate just opened.
        for (&peer, entry) in &self.peers {
            if let Some(rx) = &entry.active
                && Lane::ALL.iter().any(|&lane| {
                    let idx = lane.index();
                    !rx.lanes[idx].gated.is_empty() && rx.session.is_gate_open(lane)
                })
                && !self.dirty_peers.contains(&peer)
            {
                self.dirty_peers.push(peer);
            }
        }

        // Deliver all ready messages ONCE per session under its receive lock.
        let mut dirty = core::mem::take(&mut self.dirty_peers);
        for peer in dirty.drain(..) {
            self.deliver_session_batch(peer);
        }
        self.dirty_peers = dirty;

        self.check_key_generations(now);
        self.drain_pairs(now);
        polled_count
    }

    fn deliver_session_batch(&mut self, peer: u16) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(rx) = entry.active.as_mut() else {
            return;
        };
        let has_ready = Lane::ALL.iter().any(|&lane| {
            let idx = lane.index();
            !rx.lanes[idx].gated.is_empty() && rx.session.is_gate_open(lane)
        });
        if !has_ready {
            return;
        }
        let mut queues: [VecDeque<PendingFragment>; 3] = [
            core::mem::take(&mut rx.lanes[0].gated),
            core::mem::take(&mut rx.lanes[1].gated),
            core::mem::take(&mut rx.lanes[2].gated),
        ];
        let delivered = rx.session.deliver_batch(&*self.inbound, &mut queues);
        for lane in Lane::ALL {
            let idx = lane.index();
            rx.lanes[idx].gated = core::mem::take(&mut queues[idx]);
            if rx.lanes[idx].gated.is_empty() {
                rx.lanes[idx].gated_data_frags = 0;
            }
            if delivered.delivered[idx] > 0 {
                self.counters
                    .rdma_received
                    .fetch_add(delivered.delivered[idx], Ordering::Relaxed);
            }
            if !delivered.was_closed && delivered.credits[idx] > 0 {
                rx.session
                    .add_reportable_credits(lane, delivered.credits[idx]);
                let half = u64::from(rx.session.shapes[idx].send / 2).max(1);
                if rx.session.unreported_credits(lane) >= half {
                    entry.shared.ask.set(AskWord::credit_bit(lane));
                }
            }
        }
    }

    fn process_probe_event(&mut self, event: ProbeEvent, now: Instant) {
        match event {
            ProbeEvent::ReceivedProbe {
                peer,
                session_id,
                lane,
                credits,
                payload,
            } => {
                let mut promote_offerer = false;
                let mut promote_acceptor = false;
                let mut bad_probe = false;
                if let Some(entry) = self.peers.get_mut(&peer)
                    && let Some(rx) = entry.active.as_mut()
                    && rx.session.session_id == session_id
                {
                    let expected_bytes = rx.session.nonce_b().map(|nonce_b| {
                        ProbePayload {
                            nonce_a: rx.session.nonce_a,
                            nonce_b,
                            cluster_id: rx.session.cluster_id,
                            sender: peer,
                            receiver: rx.session.local,
                        }
                        .encode()
                    });
                    let matches = expected_bytes
                        .as_ref()
                        .is_some_and(|exp| ct_eq(&payload, exp));
                    if !matches {
                        bad_probe = true;
                    } else if let Some(nb) = rx.session.nonce_b() {
                        rx.session.publish_peer_credits(lane, credits, false);
                        let answer = ProbePayload {
                            nonce_a: rx.session.nonce_a,
                            nonce_b: nb,
                            cluster_id: rx.session.cluster_id,
                            sender: rx.session.local,
                            receiver: peer,
                        };
                        rx.session.set_probe_answer_out(lane, answer);
                        let mut bits = AskWord::probe_answer_bit(lane);
                        let idx = lane.index();
                        rx.lanes[idx].probe_answered = true;
                        rx.session.probe_answered[idx].store(true, Ordering::Release);
                        if core::mem::take(&mut rx.lanes[idx].pending_switch)
                            && rx
                                .session
                                .open_gate(lane, entry.shared.is_current(session_id))
                                == Some(true)
                        {
                            bits |= AskWord::credit_bit(lane);
                        }
                        // Acceptor sends its own probes only after answering all 3 lanes.
                        if !rx.session.is_offerer
                            && !rx.acceptor_sent_probes
                            && rx.all_peer_probes_answered()
                        {
                            rx.acceptor_sent_probes = true;
                            for l in Lane::ALL {
                                rx.session.set_probe_out(l, answer);
                                bits |= AskWord::probe_bit(l);
                            }
                        }
                        if rx.session.is_offerer
                            && self.cfg.auto_go_after_probe
                            && !rx.offerer_sent_go
                            && rx.all_own_probes_proven()
                            && rx.all_peer_probes_answered()
                        {
                            promote_offerer = true;
                        }
                        if !rx.session.is_offerer
                            && rx.acceptor_got_go
                            && rx.all_own_probes_proven()
                            && rx.all_peer_probes_answered()
                        {
                            promote_acceptor = true;
                        }
                        account_non_data_credit(entry, lane);
                        entry.shared.ask.set(bits);
                    }
                }
                if bad_probe {
                    self.counters
                        .probe_missing_nonce
                        .fetch_add(1, Ordering::Relaxed);
                    self.close_active(peer, Cause::ProbeMissingAcceptNonce, now);
                } else if promote_offerer {
                    self.offerer_announce_go(peer, now);
                } else if promote_acceptor {
                    self.promote_session_up(peer, now);
                }
            }
            ProbeEvent::ReceivedAnswer {
                peer,
                session_id,
                lane,
                credits,
                payload,
            } => {
                let mut promote_offerer = false;
                let mut promote_acceptor = false;
                let mut bad_probe = false;
                if let Some(entry) = self.peers.get_mut(&peer)
                    && let Some(rx) = entry.active.as_mut()
                    && rx.session.session_id == session_id
                {
                    let expected_bytes = rx.session.nonce_b().map(|nonce_b| {
                        ProbePayload {
                            nonce_a: rx.session.nonce_a,
                            nonce_b,
                            cluster_id: rx.session.cluster_id,
                            sender: peer,
                            receiver: rx.session.local,
                        }
                        .encode()
                    });
                    let matches = expected_bytes
                        .as_ref()
                        .is_some_and(|exp| ct_eq(&payload, exp));
                    if !matches {
                        bad_probe = true;
                    } else {
                        rx.session.publish_peer_credits(lane, credits, false);
                        rx.lanes[lane.index()].own_probe_proven = true;
                        if lane == Lane::Protocol {
                            entry.guard_probe_answers = entry.guard_probe_answers.saturating_add(1);
                        }
                        if rx.session.is_offerer
                            && self.cfg.auto_go_after_probe
                            && !rx.offerer_sent_go
                            && rx.all_own_probes_proven()
                            && rx.all_peer_probes_answered()
                        {
                            promote_offerer = true;
                        }
                        if !rx.session.is_offerer
                            && rx.acceptor_got_go
                            && rx.all_own_probes_proven()
                            && rx.all_peer_probes_answered()
                        {
                            promote_acceptor = true;
                        }
                        account_non_data_credit(entry, lane);
                        entry.shared.ask.wake().ring();
                    }
                }
                if bad_probe {
                    self.counters
                        .probe_missing_nonce
                        .fetch_add(1, Ordering::Relaxed);
                    self.close_active(peer, Cause::ProbeFailed, now);
                } else if promote_offerer {
                    self.offerer_announce_go(peer, now);
                } else if promote_acceptor {
                    self.promote_session_up(peer, now);
                }
            }
        }
    }

    fn handle_async_event(&mut self, event: AsyncEvent, now: Instant) {
        match event.about {
            About::QueuePair(qp_num) => {
                let victim = self.peers.iter().find_map(|(&peer, entry)| {
                    let rx = entry.active.as_ref()?;
                    rx.session
                        .postings
                        .iter()
                        .any(|p| p.qp_num == qp_num)
                        .then_some(peer)
                });
                if let Some(peer) = victim {
                    self.close_active(peer, Cause::AsyncEvent, now);
                }
            }
            About::CompletionQueue | About::Port(_) | About::Device => {
                let mut all = core::mem::take(&mut self.peer_ids_scratch);
                all.clear();
                all.extend(self.peers.keys().copied());
                for peer in all.drain(..) {
                    self.close_active(peer, Cause::AsyncEvent, now);
                }
                self.peer_ids_scratch = all;
            }
        }
    }

    fn sync_sender_closes(&mut self, now: Instant) {
        let mut peers = core::mem::take(&mut self.peer_ids_scratch);
        peers.clear();
        peers.extend(self.peers.keys().copied());
        for peer in peers.drain(..) {
            let mut pending = core::mem::take(&mut self.sender_closes);
            pending.clear();
            if let Some(entry) = self.peers.get(&peer) {
                entry.shared.drain_close_requests(&mut pending);
            }
            for (sid, cause) in pending.drain(..) {
                let matches = self.peers.get(&peer).is_some_and(|e| {
                    e.active
                        .as_ref()
                        .is_some_and(|rx| rx.session.session_id == sid)
                });
                if matches {
                    self.close_active(peer, cause, now);
                }
            }
            self.sender_closes = pending;
        }
        self.peer_ids_scratch = peers;
    }

    fn check_key_generations(&mut self, now: Instant) {
        let Some(keys) = self.cfg.keys.clone() else {
            return;
        };
        let mut stale = core::mem::take(&mut self.stale_keys_scratch);
        stale.clear();
        for (&peer, entry) in &self.peers {
            let Some(rx) = &entry.active else {
                continue;
            };
            if rx.session.sealed.get() != Some(&true) {
                continue;
            }
            let Some(expected_out) = rx.session.key_gen_out() else {
                continue;
            };
            let Some(expected_in) = rx.session.key_gen_in() else {
                continue;
            };
            let ok_out = keys.generation(peer, Direction::Out) == Some(expected_out);
            let ok_in = keys.generation(peer, Direction::In) == Some(expected_in);
            if !ok_out || !ok_in {
                stale.push(peer);
            }
        }
        for peer in stale.drain(..) {
            self.close_active(peer, Cause::KeysChanged, now);
        }
        self.stale_keys_scratch = stale;
    }

    /// Runs time-based checks: setup timeout (2 s), hand-over timeout (100 ms),
    /// `Down` repeats (20 ms), TLS key-generation rotation, deferred `Offer`
    /// answers, new `Offer` attempts, and closed queue pair drains.
    pub fn tick(&mut self, now: Instant) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        self.sync_sender_closes(now);
        self.check_key_generations(now);
        self.drain_pairs(now);

        let mut peer_ids = core::mem::take(&mut self.peer_ids_scratch);
        peer_ids.clear();
        peer_ids.extend(self.peers.keys().copied());
        for peer in peer_ids.drain(..) {
            // 1. Setup timeout (2 s).
            let setup_expired = self.peers.get(&peer).is_some_and(|e| {
                e.active.as_ref().is_some_and(|rx| {
                    rx.session.state.load() == HandoverState::SettingUp
                        && now.saturating_duration_since(rx.session.started_at) >= SETUP_TIMEOUT
                })
            });
            if setup_expired {
                self.close_active(peer, Cause::SetupTimedOut, now);
            }

            // 2. Hand-over timeout (100 ms) and 20 ms Down repeat.
            if let Some(entry) = self.peers.get_mut(&peer)
                && let Some(closing) = entry.closing.as_mut()
            {
                let st = closing.session.state.load();
                if st == HandoverState::Closed {
                    if let Some(closed_at) = closing.session.closed_at()
                        && now.saturating_duration_since(closed_at) >= HANDOVER_BOUND
                    {
                        if closing.session.state.begin_timeout(false).is_ok() {
                            closing.down_repeat = None;
                            if closing.up_since.is_some() {
                                self.counters.note_cause(Cause::LostInHandOver);
                            }
                            entry.shared.ask.set(AskWord::TIMED_OUT);
                        }
                    } else if let Some((delivered, due)) = closing.down_repeat
                        && !closing.peer_down_received
                        && now >= due
                    {
                        entry.shared.queue_control(ControlFrame::Down {
                            session_id: closing.session.session_id,
                            unknown: false,
                            delivered,
                        });
                        closing.down_repeat =
                            Some((delivered, now.checked_add(REPEAT_INTERVAL).unwrap_or(now)));
                    }
                } else {
                    closing.down_repeat = None;
                }
            }

            // 3. Deferred Offer from a new session id once old session is Done and drained.
            let pending = self
                .peers
                .get_mut(&peer)
                .filter(|e| e.active.is_none())
                .and_then(|e| e.pending_offer.take());
            if let Some(offer) = pending {
                self.answer_offer(peer, offer, now);
            }

            // 4. Lower-numbered replica initiates Offer when ready.
            let _ = self.try_offer(peer, now);
        }
        self.peer_ids_scratch = peer_ids;
    }

    /// Runs `Owner::drain(now)` and permanently marks any peer whose queue pair
    /// failed to destroy.
    pub fn drain_pairs(&mut self, now: Instant) {
        let destroy_failed = {
            let mut owner = lock_unpoisoned(&self.owner);
            let _ = owner.drain(now);
            owner.stats().destroy_failed
        };
        if destroy_failed > self.prev_destroy_failed {
            self.prev_destroy_failed = destroy_failed;
            let owner = lock_unpoisoned(&self.owner);
            for entry in self.peers.values_mut() {
                let held_out = entry.slots.iter().enumerate().any(|(i, &slot)| {
                    let shape = self.cfg.shapes[i];
                    (0..shape.recv + shape.send)
                        .any(|b| owner.state(slot, b) == BufferState::HeldOut)
                });
                if held_out && !entry.dead {
                    entry.dead = true;
                    entry.last_cause = Some(Cause::DestroyFailed);
                    entry.last_reason =
                        Some("queue pair destroy failed; peer stays on TCP".to_owned());
                    self.counters.note_cause(Cause::DestroyFailed);
                }
            }
        }
    }

    /// Invoked from the poller's top-level unwind guard when a panic occurs:
    /// closes every active session on the node cleanly, completes any closing
    /// hand-overs into `TimedOut` so sender lanes resume over TCP without
    /// waiting on a stopped poller, and increments `panics`.
    pub fn on_panic_end_all(&mut self, now: Instant) {
        self.counters.panics.fetch_add(1, Ordering::Relaxed);
        let peer_ids: Vec<u16> = self.peers.keys().copied().collect();
        for peer in peer_ids {
            let _ = self.close_active(peer, Cause::Panic, now);
            if let Some(entry) = self.peers.get_mut(&peer)
                && let Some(closing) = entry.closing.as_mut()
                && closing.session.state.load() == HandoverState::Closed
                && closing.session.state.begin_timeout(false).is_ok()
            {
                closing.down_repeat = None;
                entry.shared.ask.set(AskWord::TIMED_OUT);
            }
        }
    }

    /// Runs `f(self)` inside [`super::wait::run_guarded`]; if `f` panics, ends
    /// every active session on the node cleanly, increments `panics`, and
    /// returns `false`.
    pub fn run_step_guarded(&mut self, now: Instant, f: impl FnOnce(&mut Self)) -> bool {
        let ok = super::wait::run_guarded(|| f(&mut *self), || {});
        if !ok {
            self.on_panic_end_all(now);
        }
        ok
    }

    /// Snapshot of node and per-peer RDMA state and counters.
    pub fn stats(&self, now: Instant) -> RdmaStats {
        let mut peers = Vec::with_capacity(self.peers.len());
        let mut rdma_peers = 0u64;
        for entry in self.peers.values() {
            let state = entry.state_snapshot(self.cfg.rdma.mode, now);
            if state == PeerState::Rdma {
                rdma_peers += 1;
            }
            peers.push(PeerStats {
                peer: entry.peer,
                state,
                last_reason: entry.last_reason.clone(),
                last_cause: entry.last_cause,
                guard: entry.guard,
            });
        }
        let mut counters = self.counters.snapshot(rdma_peers);
        let buf_stats = lock_unpoisoned(&self.owner).stats();
        counters.apply_buffer_stats(buf_stats);
        RdmaStats {
            unavailable: self.unavailable.clone(),
            peers,
            counters,
        }
    }

    /// Stops every session cleanly, clears gate references, and tears down the
    /// underlying [`Owner`] once all [`PeerSender`] clones have been dropped.
    ///
    /// Callers must drop or join all peer senders before calling `stop` so
    /// every poster has finished and `Owner::stop` runs in one teardown order.
    pub fn stop(mut self, now: Instant) -> RdmaCounters {
        self.stopped.store(true, Ordering::SeqCst);
        let peer_ids: Vec<u16> = self.peers.keys().copied().collect();
        for peer in peer_ids {
            let _ = self.close_active(peer, Cause::Stopped, now);
            self.peer_gates.set(peer, None);
        }
        self.peers.clear();
        let mut counters = self.counters.snapshot(0);
        match Arc::try_unwrap(self.owner) {
            Ok(mutex) => {
                let owner = mutex.into_inner().unwrap_or_else(PoisonError::into_inner);
                let buf_stats = owner.stop();
                counters.apply_buffer_stats(buf_stats);
            }
            Err(shared) => {
                let buf_stats = lock_unpoisoned(&shared).stats();
                counters.apply_buffer_stats(buf_stats);
            }
        }
        counters
    }
}

enum ReadAction {
    Ignore,
    Keep(Parsed),
    Close(u64, Cause),
}

struct PollScratch<'a> {
    dirty_peers: &'a mut Vec<u16>,
    probe_events: &'a mut Vec<ProbeEvent>,
    close_queue: &'a mut Vec<(u16, u64, Cause)>,
}

fn read_filled_fragment(
    peers: &mut BTreeMap<u16, PeerEntry>,
    peer: u16,
    lane: Lane,
    posting: Posting,
    bytes: &[u8],
    immediate: Option<u32>,
) -> ReadAction {
    let Some(entry) = peers.get_mut(&peer) else {
        return ReadAction::Ignore;
    };
    let Some(rx) = entry.active.as_mut() else {
        return ReadAction::Ignore;
    };
    let idx = lane.index();
    if rx.session.postings[idx] != posting || rx.session.state.is_closed_or_later() {
        return ReadAction::Ignore;
    }
    let sid = rx.session.session_id;
    let rl = &mut rx.lanes[idx];
    let Some(expected) = rl.reader.next_send() else {
        return ReadAction::Close(sid, Cause::CheckFailed);
    };
    let seal = match rl.seal.as_mut() {
        Some(es) => match es.for_send(expected) {
            Some(s) => Some(s),
            None => return ReadAction::Close(sid, Cause::KeysChanged),
        },
        None => None,
    };
    match rl.reader.read(bytes, immediate, seal) {
        Ok(parsed) => ReadAction::Keep(parsed),
        Err(FrameError::SealedFlagMismatch { .. }) => {
            ReadAction::Close(sid, Cause::SealingMismatch)
        }
        Err(FrameError::SealRefused) => ReadAction::Close(sid, Cause::SealFailed),
        Err(_) => ReadAction::Close(sid, Cause::CheckFailed),
    }
}

fn record_parsed_effect(
    peers: &mut BTreeMap<u16, PeerEntry>,
    peer: u16,
    lane: Lane,
    parsed: Parsed,
    scratch: &mut PollScratch<'_>,
) {
    let Some(entry) = peers.get_mut(&peer) else {
        return;
    };
    let Some(rx) = entry.active.as_mut() else {
        return;
    };
    let idx = lane.index();
    let sid = rx.session.session_id;
    let b = usize::from(rx.session.shapes[idx].send);
    let credits = parsed.credits();

    match parsed {
        Parsed::Data { messages, .. } => {
            if !rx.lanes[idx].probe_answered {
                entry
                    .shared
                    .counters
                    .probe_missing_nonce
                    .fetch_add(1, Ordering::Relaxed);
                scratch
                    .close_queue
                    .push((peer, sid, Cause::ProbeMissingAcceptNonce));
                return;
            }
            rx.session.publish_peer_credits(lane, credits, false);
            entry.shared.ask.wake().ring();
            let rl = &mut rx.lanes[idx];
            if !rx.session.is_gate_open(lane) {
                if rl.gated_data_frags >= b {
                    scratch.close_queue.push((peer, sid, Cause::CheckFailed));
                    return;
                }
                rl.gated_data_frags += 1;
            }
            rl.gated.push_back(PendingFragment {
                messages,
                buffer_credits: 1,
            });
            if !scratch.dirty_peers.contains(&peer) {
                scratch.dirty_peers.push(peer);
            }
        }
        Parsed::CreditOnly { .. } => {
            if !rx.lanes[idx].probe_answered {
                entry
                    .shared
                    .counters
                    .probe_missing_nonce
                    .fetch_add(1, Ordering::Relaxed);
                scratch
                    .close_queue
                    .push((peer, sid, Cause::ProbeMissingAcceptNonce));
                return;
            }
            rx.session.publish_peer_credits(lane, credits, true);
            entry.shared.ask.wake().ring();
            account_non_data_credit(entry, lane);
        }
        Parsed::Probe { payload, .. } => {
            // Credits and credit-return accounting run only after constant-time
            // validation succeeds inside `process_probe_event`.
            scratch.probe_events.push(ProbeEvent::ReceivedProbe {
                peer,
                session_id: sid,
                lane,
                credits,
                payload,
            });
        }
        Parsed::ProbeAnswer { payload, .. } => {
            scratch.probe_events.push(ProbeEvent::ReceivedAnswer {
                peer,
                session_id: sid,
                lane,
                credits,
                payload,
            });
        }
    }
}

fn account_non_data_credit(entry: &mut PeerEntry, lane: Lane) {
    let Some(rx) = entry.active.as_mut() else {
        return;
    };
    let idx = lane.index();
    if !rx.lanes[idx].gated.is_empty() {
        // Keep cumulative credit count strictly behind any undelivered gated data.
        rx.lanes[idx].gated.push_back(PendingFragment {
            messages: Vec::new(),
            buffer_credits: 1,
        });
    } else {
        rx.session.add_reportable_credits(lane, 1);
        let half = u64::from(rx.session.shapes[idx].send / 2).max(1);
        if rx.session.unreported_credits(lane) >= half {
            entry.shared.ask.set(AskWord::credit_bit(lane));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CountInbound(AtomicU64);

    impl Inbound for CountInbound {
        fn deliver(&self, _version: u16, _message: Bytes) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn dummy_handle() -> SessionHandle {
        let postings = [
            Posting {
                slot: 0,
                generation: 1,
                qp_num: 10,
            },
            Posting {
                slot: 1,
                generation: 1,
                qp_num: 11,
            },
            Posting {
                slot: 2,
                generation: 1,
                qp_num: 12,
            },
        ];
        SessionHandle::new(SessionSpec {
            session_id: 42,
            local: 0,
            peer: 1,
            cluster_id: 7,
            v_out: 1,
            v_in: 1,
            sealed: false,
            is_offerer: true,
            nonce_a: [1u8; 16],
            nonce_b: Some([2u8; 16]),
            postings,
            shapes: Shape::LANES,
            key_gen_out: None,
            key_gen_in: None,
            started_at: Instant::now(),
        })
    }

    #[test]
    fn poisoned_receive_lock_reads_as_closed() {
        let handle = dummy_handle();
        assert!(handle.state.promote_up());
        for lane in Lane::ALL {
            assert_eq!(handle.open_gate(lane, true), Some(true));
            assert!(handle.is_gate_open(lane));
        }

        handle.poison_recv_lock_for_test();

        assert_eq!(handle.open_gate(Lane::Control, true), None);
        assert!(handle.state.is_closed_or_later());
        for lane in Lane::ALL {
            assert!(!handle.is_gate_open(lane), "lane {lane:?} gate cleared");
        }

        let inbound = CountInbound(AtomicU64::new(0));
        let mut per_lane = [VecDeque::new(), VecDeque::new(), VecDeque::new()];
        per_lane[Lane::Protocol.index()].push_back(PendingFragment {
            messages: vec![vec![1u8; 20]],
            buffer_credits: 1,
        });
        let batch = handle.deliver_batch(&inbound, &mut per_lane);
        assert!(batch.was_closed);
        assert_eq!(batch.delivered, [0, 0, 0]);
        assert_eq!(inbound.0.load(Ordering::Relaxed), 0);
        assert!(per_lane[Lane::Protocol.index()].is_empty());

        // First `close` after poisoning still records `closed_at`, `close_cause`, and `first: true`
        // so the 100 ms hand-over timeout remains active.
        let now = Instant::now();
        let first = handle.close(Cause::Panic, now);
        assert!(first.first);
        assert_eq!(first.delivered, [0, 0, 0]);
        assert_eq!(handle.closed_at(), Some(now));
        assert_eq!(handle.close_cause(), Some(Cause::Panic));
        let second = handle.close(Cause::PeerDown, now + Duration::from_millis(5));
        assert!(!second.first);
        assert_eq!(handle.closed_at(), Some(now));
        assert_eq!(handle.close_cause(), Some(Cause::Panic));
    }

    #[test]
    fn poisoned_receive_lock_records_close_time_and_times_out() {
        let gates = PeerGates::new(2);
        let handle = Arc::new(dummy_handle());
        gates.set(1, Some(Arc::clone(&handle)));
        assert!(handle.state.promote_up());
        assert_eq!(handle.open_gate(Lane::Protocol, true), Some(true));
        assert!(gates.is_lane_open(1, Lane::Protocol));

        handle.poison_recv_lock_for_test();
        // Touching the lock clears both session gates and PeerGates open bitmask.
        assert_eq!(handle.open_gate(Lane::Protocol, true), None);
        assert!(!gates.is_lane_open(1, Lane::Protocol));
        assert!(handle.closed_at().is_none());

        let t0 = Instant::now();
        let res = handle.close(Cause::Panic, t0);
        assert!(res.first);
        let closed_at = handle.closed_at().expect("closed_at set after poison");
        assert!((t0 + HANDOVER_BOUND).saturating_duration_since(closed_at) >= HANDOVER_BOUND);
        assert_eq!(handle.state.begin_timeout(false), Ok(()));
        assert_eq!(handle.state.load(), HandoverState::TimedOut);
    }

    #[test]
    fn stale_session_close_poison_or_open_leaves_new_peer_gates_intact() {
        let gates = PeerGates::new(2);

        // Install first handle, open Protocol only.
        let first = Arc::new(dummy_handle());
        gates.set(1, Some(Arc::clone(&first)));
        assert!(first.state.promote_up());
        assert_eq!(first.open_gate(Lane::Protocol, true), Some(true));
        assert!(gates.is_lane_open(1, Lane::Protocol));

        // Replace peer 1 with a second handle, open Protocol and Bulk (leave Control closed).
        let second = Arc::new(dummy_handle());
        gates.set(1, Some(Arc::clone(&second)));
        assert!(!gates.is_lane_open(1, Lane::Protocol));
        assert!(second.state.promote_up());
        assert_eq!(second.open_gate(Lane::Protocol, true), Some(true));
        assert_eq!(second.open_gate(Lane::Bulk, true), Some(true));

        // Stale `open_gate` and `close` on the superseded handle must not touch `second`'s bits.
        assert_eq!(first.open_gate(Lane::Control, true), Some(true));
        assert!(!gates.is_lane_open(1, Lane::Control));
        let _ = first.close(Cause::PeerDown, Instant::now());
        assert!(gates.is_lane_open(1, Lane::Protocol));
        assert!(!gates.is_lane_open(1, Lane::Control));
        assert!(gates.is_lane_open(1, Lane::Bulk));

        // Replace with a third handle (pre-opened before install) and poison stale `second`.
        let third = Arc::new(dummy_handle());
        assert!(third.state.promote_up());
        assert_eq!(third.open_gate(Lane::Control, true), Some(true));
        gates.set(1, Some(Arc::clone(&third)));
        assert!(!gates.is_lane_open(1, Lane::Protocol));
        assert!(gates.is_lane_open(1, Lane::Control));
        assert!(!gates.is_lane_open(1, Lane::Bulk));

        second.poison_recv_lock_for_test();
        assert_eq!(second.open_gate(Lane::Protocol, true), None);
        let _ = second.close(Cause::Panic, Instant::now());
        assert!(!gates.is_lane_open(1, Lane::Protocol));
        assert!(gates.is_lane_open(1, Lane::Control));
        assert!(!gates.is_lane_open(1, Lane::Bulk));
        for lane in Lane::ALL {
            assert!(!second.is_gate_open(lane));
        }

        // Clearing the slot zeroes all bits even while `third` remains open locally.
        gates.set(1, None);
        for lane in Lane::ALL {
            assert!(!gates.is_lane_open(1, lane));
        }
    }

    #[test]
    fn session_state_word_is_strictly_forward_only() {
        // Resend path preserves peer_delivered across mark_done and refuses repeats or timeout.
        let s = SessionState::new();
        assert_eq!(s.load(), HandoverState::SettingUp);
        assert!(s.takes_posts());
        assert_eq!(s.begin_resend([1, 2, 3]), Err(ResendError::NotClosed));
        assert!(s.begin_timeout(false).is_err());
        assert!(!s.mark_done());

        assert!(s.promote_up());
        assert!(!s.promote_up());
        assert!(s.takes_posts());
        assert!(s.close());
        assert!(!s.close());
        assert!(!s.takes_posts());
        assert!(s.is_closed_or_later());
        assert!(!s.promote_up());

        assert_eq!(s.begin_resend([4, 5, 6]), Ok(()));
        assert_eq!(s.load(), HandoverState::Resend);
        assert_eq!(s.peer_delivered(), Some([4, 5, 6]));
        assert_eq!(
            s.begin_resend([7, 8, 9]),
            Err(ResendError::AlreadyResending)
        );
        assert_eq!(s.begin_timeout(false), Err(HandoverState::Resend));
        assert!(s.mark_done());
        assert!(!s.mark_done());
        assert_eq!(s.load(), HandoverState::Done);
        assert_eq!(s.peer_delivered(), Some([4, 5, 6]));
        assert!(!s.is_peer_unknown());
        assert_eq!(
            s.begin_resend([4, 5, 6]),
            Err(ResendError::AlreadyResending)
        );

        // Timeout (unknown peer) path preserves peer_unknown across mark_done and reports TimedOut.
        let t = SessionState::new();
        assert!(t.close());
        assert_eq!(t.begin_timeout(true), Ok(()));
        assert_eq!(t.load(), HandoverState::TimedOut);
        assert!(t.is_peer_unknown());
        assert_eq!(t.peer_delivered(), None);
        assert_eq!(t.begin_resend([1, 0, 0]), Err(ResendError::TimedOut));
        assert!(t.mark_done());
        assert_eq!(t.load(), HandoverState::Done);
        assert!(t.is_peer_unknown());
        assert_eq!(t.peer_delivered(), None);
        assert_eq!(t.begin_resend([1, 0, 0]), Err(ResendError::TimedOut));
    }

    #[test]
    fn drive_tcp_turns_never_starves_protocol_behind_aged_bulk_and_grants_floors_under_protocol_flood()
     {
        use zr_io::rdma::stand_in::Fabric;

        const PROTO_TAG: u8 = 3; // Commit (Lane::Protocol)
        const CTRL_TAG: u8 = 8; // Headers (Lane::Control)
        const BULK_TAG: u8 = 13; // InstallSnap (Lane::Bulk)

        let make_frame = |tag: u8, len: usize| -> Bytes {
            let mut raw = vec![0u8; len.max(16)];
            raw[0] = tag;
            Bytes::from(raw)
        };
        let lanes_in_batch = |batch: &TcpWriteBatch| -> Vec<Lane> {
            parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, true)
                .expect("parse TCP wire batch")
                .into_iter()
                .filter_map(|item| match item {
                    WireItem::Message(bytes) => Some(message_lane(&bytes)),
                    _ => None,
                })
                .collect()
        };

        let fabric = Fabric::new(77);
        let cfg = NodeConfig::with_defaults(0, 7, 2, "sim0");
        let inbound = Arc::new(CountInbound(AtomicU64::new(0)));
        let mut node = Node::open(fabric.stand_in(), cfg, inbound, 4).expect("open node");
        let (shared, mut sender) = node
            .add_peer(1, 1, Arc::new(Wake::new()))
            .expect("add peer");
        sender.set_tcp_connection(true, 1);

        let floor_wait = shared.queues().limits().floor_wait;
        let t0 = Instant::now();

        // 1. Aged 1 MiB bulk backlog on a slow TCP link must never starve protocol
        //    heartbeats: bulk is actively served every turn, so `tcp_starved_since`
        //    stays `None` and protocol always runs ahead of bulk.
        for _ in 0..8 {
            assert!(
                shared
                    .queues()
                    .try_send(1, make_frame(BULK_TAG, 1 << 20), t0)
            );
        }
        let mut batch = TcpWriteBatch::default();
        for turn in 0..6u64 {
            let now = t0 + floor_wait + Duration::from_millis(10 + turn * 20);
            assert!(shared.queues().try_send(1, make_frame(PROTO_TAG, 32), now));
            sender.step_tcp_and_transitions(now, &mut batch);
            let lanes = lanes_in_batch(&batch);
            assert!(
                !lanes.is_empty(),
                "turn {turn} must emit protocol and bulk traffic"
            );
            assert_eq!(
                lanes[0],
                Lane::Protocol,
                "aged bulk starved protocol on turn {turn}: {lanes:?}"
            );
            assert!(
                lanes.contains(&Lane::Bulk),
                "bulk should still make progress alongside small protocol frame on turn {turn}"
            );
        }
        // Drain remaining 2 bulk chunks.
        for turn in 0..2u64 {
            let now = t0 + floor_wait + Duration::from_millis(200 + turn * 20);
            sender.step_tcp_and_transitions(now, &mut batch);
            assert_eq!(lanes_in_batch(&batch), vec![Lane::Bulk]);
        }

        // 2. Sustained protocol flood (>= gather_limit per turn) actually starves
        //    control and bulk; after `floor_wait` without service both receive
        //    their rescue floor ahead of protocol, then cooldown resets immediately.
        let t1 = t0 + Duration::from_secs(1);
        assert!(shared.queues().try_send(1, make_frame(CTRL_TAG, 128), t1));
        assert!(shared.queues().try_send(1, make_frame(BULK_TAG, 128), t1));
        for _ in 0..64 {
            assert!(
                shared
                    .queues()
                    .try_send(1, make_frame(PROTO_TAG, 32 * 1024), t1)
            );
        }

        // Turn 1 (t1): protocol fills the gather budget; starvation clock starts.
        sender.step_tcp_and_transitions(t1, &mut batch);
        let turn1 = lanes_in_batch(&batch);
        assert!(!turn1.is_empty());
        assert!(turn1.iter().all(|&l| l == Lane::Protocol), "{turn1:?}");

        // Turn 2 (t1 + floor_wait / 2): still below floor_wait -> protocol only.
        let t2 = t1 + floor_wait / 2;
        sender.step_tcp_and_transitions(t2, &mut batch);
        let turn2 = lanes_in_batch(&batch);
        assert!(!turn2.is_empty());
        assert!(turn2.iter().all(|&l| l == Lane::Protocol), "{turn2:?}");

        // Turn 3 (t1 + floor_wait): starved >= floor_wait -> control & bulk rescue floors fire first.
        let t3 = t1 + floor_wait;
        sender.step_tcp_and_transitions(t3, &mut batch);
        let turn3 = lanes_in_batch(&batch);
        assert!(turn3.len() >= 2, "{turn3:?}");
        assert_eq!(turn3[0], Lane::Control, "{turn3:?}");
        assert_eq!(turn3[1], Lane::Bulk, "{turn3:?}");

        // Turn 4 (t3 + 1 ms): fresh aged control/bulk must wait a new floor_wait
        // after Turn 3 serviced them -> back to protocol priority immediately.
        assert!(shared.queues().try_send(1, make_frame(CTRL_TAG, 128), t1));
        assert!(shared.queues().try_send(1, make_frame(BULK_TAG, 128), t1));
        let t4 = t3 + Duration::from_millis(1);
        sender.step_tcp_and_transitions(t4, &mut batch);
        let turn4 = lanes_in_batch(&batch);
        assert!(!turn4.is_empty());
        assert!(turn4.iter().all(|&l| l == Lane::Protocol), "{turn4:?}");

        // 3. Disconnecting TCP clears starvation timers so reconnect serves protocol first.
        assert_eq!(sender.tcp_starved_since, [Some(t4), Some(t4)]);
        sender.set_tcp_connection(false, 1);
        assert_eq!(sender.tcp_starved_since, [None, None]);
        sender.set_tcp_connection(true, 1);
        let t5 = t4 + floor_wait + Duration::from_millis(10);
        sender.step_tcp_and_transitions(t5, &mut batch);
        let turn5 = lanes_in_batch(&batch);
        assert!(!turn5.is_empty());
        assert!(turn5.iter().all(|&l| l == Lane::Protocol), "{turn5:?}");

        drop(sender);
        drop(shared);
        let _ = node.stop(t5);
    }
}
