//! Causal command metadata, non-blocking plaintext [`WalObserver`] tap, and
//! resumable catch-up readers.
//!
//! # Hot-path non-blocking guarantee
//!
//! A partition commits records into a fixed-capacity ring
//! ([`BoundedObserverTap`] or the lock-free SPSC pair returned by
//! [`observer_channel`]). Pushing a committed delta is strictly O(1) and never
//! blocks or applies backpressure to WAL appends or VSR consensus. When a
//! stalled observer allows the ring to fill, excess notifications are dropped
//! immediately and the first missed cursor is latched so the observer receives
//! [`ObserverEvent::ObserverLagged`] on its next poll and can resynchronize
//! cleanly through [`ObserverCatchUp`] / [`StateCatchUpReader`].

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use zr_base::{HlcTimestamp, NamespaceId, spsc};
use zr_core::record::RecordView;
use zr_core::{
    App, CodecCtx, CodecError, DecodeOutcome, KeyRange, LogError, LogReader, Lsn, PartitionId,
    Position, StateVersion, StoreError, TableId,
};
use zr_wal::{
    CausalEnvelope, ENVELOPE_SCHEMA_VER, EnvelopeDecodeError, decode_enveloped_record,
    has_envelope_magic,
};

/// Maximum number of recent per-LSN causal envelopes retained in memory on an
/// [`Engine`](crate::Engine) when causal commands are submitted.
pub(crate) const MAX_ENVELOPE_HISTORY: usize = 4096;

/// Optional causal metadata attached to a command submitted to
/// [`Engine`](crate::Engine).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CommandMeta {
    /// Causal envelope describing schema version, namespace, HLC timestamp,
    /// origin identity, sequence, idempotency key, and causal base cursor.
    pub envelope: CausalEnvelope,
}

impl CommandMeta {
    /// Wraps `envelope` as command metadata.
    pub const fn new(envelope: CausalEnvelope) -> CommandMeta {
        CommandMeta { envelope }
    }
}

impl From<CausalEnvelope> for CommandMeta {
    fn from(envelope: CausalEnvelope) -> CommandMeta {
        CommandMeta { envelope }
    }
}

/// Wrapper pairing an application command with its [`CausalEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalCommand<C> {
    /// Causal envelope attached to `command`.
    pub envelope: CausalEnvelope,
    /// Application command payload.
    pub command: C,
}

impl<C> CausalCommand<C> {
    /// Pairs `envelope` with `command`.
    pub const fn new(envelope: CausalEnvelope, command: C) -> CausalCommand<C> {
        CausalCommand { envelope, command }
    }

    /// Returns the [`CommandMeta`] extracted from this causal command.
    pub const fn meta(&self) -> CommandMeta {
        CommandMeta {
            envelope: self.envelope,
        }
    }
}

/// Bounded in-memory index mapping committed LSNs to their attached
/// [`CausalEnvelope`]s, allocated lazily only when causal commands are used.
#[derive(Default)]
pub(crate) struct EnvelopeHistory {
    order: VecDeque<Lsn>,
    by_lsn: HashMap<Lsn, CausalEnvelope>,
}

impl EnvelopeHistory {
    pub(crate) fn insert(&mut self, lsn: Lsn, envelope: CausalEnvelope) {
        if self.by_lsn.insert(lsn, envelope).is_none() {
            self.order.push_back(lsn);
            while self.order.len() > MAX_ENVELOPE_HISTORY {
                if let Some(oldest) = self.order.pop_front() {
                    self.by_lsn.remove(&oldest);
                }
            }
        }
    }

    pub(crate) fn get(&self, lsn: Lsn) -> Option<CausalEnvelope> {
        self.by_lsn.get(&lsn).copied()
    }
}

/// Plaintext committed WAL delta delivered to a [`WalObserver`] once durable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedDelta {
    /// Partition that committed this record.
    pub partition: PartitionId,
    /// Committed log sequence number (cursor) of this record within
    /// [`Self::partition`].
    pub cursor: u64,
    /// Namespace that owns this committed record.
    pub namespace_id: NamespaceId,
    /// Hybrid Logical Clock timestamp associated with the committed record.
    pub hlc_ts: HlcTimestamp,
    /// Routing key of the committed record.
    pub key: Bytes,
    /// Plaintext encoded facts committed in this record, in order.
    pub facts: Vec<Bytes>,
    /// Plaintext record payload bytes.
    pub payload: Bytes,
    /// Schema version of the causal envelope or record.
    pub schema_ver: u16,
    /// Full [`CausalEnvelope`] attached to the command, if supplied.
    pub envelope: Option<CausalEnvelope>,
}

impl CommittedDelta {
    /// Returns [`Self::cursor`] wrapped as an [`Lsn`].
    #[inline]
    pub const fn lsn(&self) -> Lsn {
        Lsn(self.cursor)
    }

    /// Returns `(partition, cursor)` wrapped as a [`Position`].
    #[inline]
    pub const fn position(&self) -> Position {
        Position {
            partition: self.partition,
            lsn: Lsn(self.cursor),
        }
    }
}

/// Event delivered to a [`WalObserver`] or polled from a bounded tap.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "Delta is the hot-path variant; boxing would heap-allocate on every committed WAL record"
)]
#[non_exhaustive]
pub enum ObserverEvent {
    /// A committed plaintext delta in ascending per-partition cursor order.
    Delta(CommittedDelta),
    /// One or more committed deltas for `partition` were dropped because the
    /// bounded observer ring filled while the observer lagged. The observer
    /// must catch `partition` up from `missed_from_cursor` through at least
    /// `current_cursor`.
    ObserverLagged {
        /// Partition whose live notifications lagged.
        partition: PartitionId,
        /// First committed cursor whose live notification was dropped for
        /// `partition`.
        missed_from_cursor: u64,
        /// Highest committed cursor observed for `partition` when lag was
        /// reported.
        current_cursor: u64,
    },
    /// Missed WAL records for `partition` starting at `missed_from_cursor`
    /// were already released before catch-up could read them. The downstream
    /// consumer should resynchronize its materialized state (for example via
    /// the partition's [`StateVersion`] at `state_cursor`, when `Some`) before
    /// applying subsequent deltas.
    ResyncRequired {
        /// Partition whose missed log range is no longer retained.
        partition: PartitionId,
        /// First cursor the observer needed that was already released.
        missed_from_cursor: u64,
        /// Earliest cursor still retained in the partition's WAL.
        first_available_cursor: u64,
        /// Committed cursor of the attached [`StateVersion`], when available.
        state_cursor: Option<u64>,
    },
}

/// Non-blocking observer of committed plaintext WAL deltas.
///
/// Implementations must return quickly without blocking the partition hot
/// path. Slow or asynchronous consumers should attach a
/// [`BoundedObserverTap`] and drain it from a separate worker or poll loop.
pub trait WalObserver: Send + Sync {
    /// Handles a committed delta or lag notification.
    fn on_event(&self, event: ObserverEvent);

    /// Fast-path overflow check invoked before constructing or decrypting a
    /// [`CommittedDelta`] on the partition thread.
    ///
    /// When the observer is a full or lag-latched bounded ring (such as
    /// [`BoundedObserverTap`]), it records the dropped `(partition, cursor)`
    /// immediately and returns `true` so the partition thread skips all fact
    /// vector allocation and decryption work for dropped records. Defaults to
    /// `false`.
    fn try_drop_if_full(&self, _partition: PartitionId, _cursor: u64) -> bool {
        false
    }
}

/// Snapshot of counters and lag status for a [`BoundedObserverTap`] or
/// observer SPSC channel.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ObserverTapStats {
    /// Total deltas accepted into the bounded ring.
    pub enqueued: u64,
    /// Total deltas delivered to the consumer.
    pub delivered: u64,
    /// Total deltas dropped because the ring was full or lag was latched.
    pub dropped: u64,
    /// Total [`ObserverEvent::ObserverLagged`] notices delivered.
    pub lag_events: u64,
    /// Number of deltas currently queued in the ring.
    pub queued: usize,
    /// Fixed capacity of the ring in deltas.
    pub capacity: usize,
    /// Whether the tap currently has an unreported lag range latched.
    pub lagged: bool,
    /// First missed cursor currently latched, if any.
    pub missed_from_cursor: Option<u64>,
    /// Highest committed cursor observed by the producer.
    pub latest_cursor: u64,
}

#[derive(Default)]
struct PartitionTapState {
    missed_from_cursor: Option<u64>,
    latest_cursor: u64,
    buffered: usize,
}

struct RingInner {
    ring: VecDeque<CommittedDelta>,
    capacity: usize,
    partitions: BTreeMap<PartitionId, PartitionTapState>,
    lagged_queue: VecDeque<PartitionId>,
    last_polled_lag: bool,
    enqueued: u64,
    delivered: u64,
    dropped: u64,
    lag_events: u64,
}

impl RingInner {
    fn take_ready_lag(&mut self) -> Option<ObserverEvent> {
        let idx = self.lagged_queue.iter().position(|p| {
            self.partitions
                .get(p)
                .is_some_and(|st| st.buffered == 0 && st.missed_from_cursor.is_some())
        })?;
        let partition = self.lagged_queue.remove(idx)?;
        let st = self.partitions.get_mut(&partition)?;
        let missed_from_cursor = st.missed_from_cursor.take()?;
        let current_cursor = st.latest_cursor.max(missed_from_cursor);
        self.lag_events = self.lag_events.saturating_add(1);
        Some(ObserverEvent::ObserverLagged {
            partition,
            missed_from_cursor,
            current_cursor,
        })
    }

    fn pop_ring_delta(&mut self) -> Option<ObserverEvent> {
        let delta = self.ring.pop_front()?;
        if let Some(st) = self.partitions.get_mut(&delta.partition) {
            st.buffered = st.buffered.saturating_sub(1);
        }
        self.delivered = self.delivered.saturating_add(1);
        Some(ObserverEvent::Delta(delta))
    }
}

/// Non-blocking, fixed-capacity ring tap implementing [`WalObserver`].
///
/// On commit, the hot partition calls [`WalObserver::on_event`] (or
/// [`BoundedObserverTap::push_delta`]) in O(1) without ever blocking on a slow
/// or stalled consumer. When full, excess deltas are dropped immediately,
/// `missed_from_cursor` is latched per partition, and subsequent live pushes
/// for that lagged partition stay dropped until the consumer drains that
/// partition's contiguous buffered prefix and receives
/// [`ObserverEvent::ObserverLagged`] — guaranteeing zero unannounced gaps per
/// partition while allowing non-lagged partitions to continue enqueuing as
/// ring space frees, with zero backpressure on WAL/VSR commits.
pub struct BoundedObserverTap {
    inner: Mutex<RingInner>,
}

impl BoundedObserverTap {
    /// Creates a bounded tap holding at most `capacity` deltas (minimum `1`).
    pub fn new(capacity: usize) -> BoundedObserverTap {
        let cap = capacity.max(1);
        BoundedObserverTap {
            inner: Mutex::new(RingInner {
                ring: VecDeque::with_capacity(cap),
                capacity: cap,
                partitions: BTreeMap::new(),
                lagged_queue: VecDeque::new(),
                last_polled_lag: false,
                enqueued: 0,
                delivered: 0,
                dropped: 0,
                lag_events: 0,
            }),
        }
    }

    /// Pushes `delta` into the bounded ring in O(1) without blocking on any
    /// consumer work. Returns `true` if queued, or `false` if dropped due to
    /// ring capacity or an active lag latch on `delta.partition`.
    pub fn push_delta(&self, delta: CommittedDelta) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let ring_full = inner.ring.len() >= inner.capacity;
        let partition = delta.partition;
        let cursor = delta.cursor;
        let already_lagged = {
            let st = inner.partitions.entry(partition).or_default();
            st.latest_cursor = st.latest_cursor.max(cursor);
            if st.missed_from_cursor.is_some() {
                true
            } else if ring_full {
                st.missed_from_cursor = Some(cursor);
                false
            } else {
                st.buffered += 1;
                false
            }
        };
        if already_lagged {
            inner.dropped = inner.dropped.saturating_add(1);
            return false;
        }
        if ring_full {
            inner.lagged_queue.push_back(partition);
            inner.dropped = inner.dropped.saturating_add(1);
            return false;
        }
        inner.ring.push_back(delta);
        inner.enqueued = inner.enqueued.saturating_add(1);
        true
    }

    /// Polls the next [`ObserverEvent`] without blocking.
    ///
    /// For any partition, drains all of its contiguous buffered deltas strictly
    /// before emitting its [`ObserverEvent::ObserverLagged`] notice, while
    /// alternating ready lag notices with buffered deltas from other partitions
    /// so neither live drainage nor lag recovery can starve.
    pub fn poll(&self) -> Option<ObserverEvent> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.ring.is_empty() {
            inner.last_polled_lag = false;
            return inner.take_ready_lag();
        }
        if !inner.last_polled_lag
            && let Some(lag) = inner.take_ready_lag()
        {
            inner.last_polled_lag = true;
            return Some(lag);
        }
        inner.last_polled_lag = false;
        inner.pop_ring_delta()
    }

    /// Drains up to `max` available events into `out`, returning how many were
    /// appended.
    pub fn drain(&self, max: usize, out: &mut Vec<ObserverEvent>) -> usize {
        let mut count = 0;
        while count < max {
            let Some(ev) = self.poll() else {
                break;
            };
            out.push(ev);
            count += 1;
        }
        count
    }

    /// Fixed ring capacity in deltas.
    pub fn capacity(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .capacity
    }

    /// Number of deltas currently buffered in the ring.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ring
            .len()
    }

    /// Returns `true` when no deltas are buffered and no lag notice is pending.
    pub fn is_empty(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.ring.is_empty() && inner.lagged_queue.is_empty()
    }

    /// Returns `true` when lag is currently latched for at least one partition.
    pub fn is_lagged(&self) -> bool {
        !self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lagged_queue
            .is_empty()
    }

    /// Returns `true` when lag is currently latched for `partition`.
    pub fn is_partition_lagged(&self, partition: PartitionId) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .partitions
            .get(&partition)
            .is_some_and(|st| st.missed_from_cursor.is_some())
    }

    /// Returns the highest committed cursor observed so far for `partition`, or
    /// `0` if no event for `partition` has been observed yet.
    pub fn partition_latest_cursor(&self, partition: PartitionId) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .partitions
            .get(&partition)
            .map_or(0, |st| st.latest_cursor)
    }

    /// Returns a snapshot of ring counters and lag state.
    pub fn stats(&self) -> ObserverTapStats {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let missed_from_cursor = inner
            .partitions
            .values()
            .filter_map(|st| st.missed_from_cursor)
            .min();
        let latest_cursor = inner
            .partitions
            .values()
            .map(|st| st.latest_cursor)
            .max()
            .unwrap_or(0);
        ObserverTapStats {
            enqueued: inner.enqueued,
            delivered: inner.delivered,
            dropped: inner.dropped,
            lag_events: inner.lag_events,
            queued: inner.ring.len(),
            capacity: inner.capacity,
            lagged: !inner.lagged_queue.is_empty(),
            missed_from_cursor,
            latest_cursor,
        }
    }
}

impl WalObserver for BoundedObserverTap {
    fn on_event(&self, event: ObserverEvent) {
        match event {
            ObserverEvent::Delta(delta) => {
                let _ = self.push_delta(delta);
            }
            ObserverEvent::ObserverLagged {
                partition,
                missed_from_cursor,
                current_cursor,
            } => {
                let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let was_lagged = {
                    let st = inner.partitions.entry(partition).or_default();
                    st.latest_cursor = st.latest_cursor.max(current_cursor);
                    let had_lag = st.missed_from_cursor.is_some();
                    st.missed_from_cursor = Some(match st.missed_from_cursor {
                        Some(prev) => prev.min(missed_from_cursor),
                        None => missed_from_cursor,
                    });
                    had_lag
                };
                if !was_lagged {
                    inner.lagged_queue.push_back(partition);
                }
            }
            ObserverEvent::ResyncRequired { .. } => {}
        }
    }

    fn try_drop_if_full(&self, partition: PartitionId, cursor: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let ring_full = inner.ring.len() >= inner.capacity;
        let already_lagged = inner
            .partitions
            .get(&partition)
            .is_some_and(|st| st.missed_from_cursor.is_some());
        if !already_lagged && !ring_full {
            return false;
        }
        let newly_lagged = {
            let st = inner.partitions.entry(partition).or_default();
            st.latest_cursor = st.latest_cursor.max(cursor);
            if st.missed_from_cursor.is_none() {
                st.missed_from_cursor = Some(cursor);
                true
            } else {
                false
            }
        };
        if newly_lagged {
            inner.lagged_queue.push_back(partition);
        }
        inner.dropped = inner.dropped.saturating_add(1);
        true
    }
}

/// Shared lock-free atomic counters and lag latch backing an SPSC observer
/// channel built on [`zr_base::spsc`].
struct SpscShared {
    capacity: usize,
    /// `0` when no lag is latched; otherwise the first dropped cursor (`>= 1`).
    lagged_from: AtomicU64,
    lagged_partition: AtomicU32,
    latest_cursor: AtomicU64,
    enqueued: AtomicU64,
    delivered: AtomicU64,
    dropped: AtomicU64,
    lag_events: AtomicU64,
}

impl SpscShared {
    fn snapshot(&self, queued: usize) -> ObserverTapStats {
        let missed = self.lagged_from.load(Ordering::Acquire);
        ObserverTapStats {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            delivered: self.delivered.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            lag_events: self.lag_events.load(Ordering::Relaxed),
            queued,
            capacity: self.capacity,
            lagged: missed != 0,
            missed_from_cursor: (missed != 0).then_some(missed),
            latest_cursor: self.latest_cursor.load(Ordering::Acquire),
        }
    }
}

/// Lock-free single-producer handle backed by [`zr_base::spsc::Producer`].
pub struct ObserverSender {
    tx: spsc::Producer<CommittedDelta>,
    shared: Arc<SpscShared>,
}

/// Lock-free single-consumer handle backed by [`zr_base::spsc::Consumer`].
pub struct ObserverReceiver {
    rx: spsc::Consumer<CommittedDelta>,
    shared: Arc<SpscShared>,
    /// Highest `current_cursor` already covered per partition by a reported
    /// [`ObserverEvent::ObserverLagged`], preventing duplicate live delivery
    /// across the lock-free reset boundary.
    last_lag_end: BTreeMap<PartitionId, u64>,
}

/// Creates a lock-free bounded SPSC observer channel backed by
/// [`zr_base::spsc::channel`]. The effective capacity is rounded up to a power
/// of two (at least 2).
pub fn observer_channel(capacity: usize) -> (ObserverSender, ObserverReceiver) {
    let (tx, rx) = spsc::channel::<CommittedDelta>(capacity);
    let cap = tx.capacity();
    let shared = Arc::new(SpscShared {
        capacity: cap,
        lagged_from: AtomicU64::new(0),
        lagged_partition: AtomicU32::new(0),
        latest_cursor: AtomicU64::new(0),
        enqueued: AtomicU64::new(0),
        delivered: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
        lag_events: AtomicU64::new(0),
    });
    (
        ObserverSender {
            tx,
            shared: Arc::clone(&shared),
        },
        ObserverReceiver {
            rx,
            shared,
            last_lag_end: BTreeMap::new(),
        },
    )
}

impl ObserverSender {
    /// Pushes `delta` into the lock-free SPSC ring without blocking.
    ///
    /// Returns `true` when queued, or `false` when dropped because the ring is
    /// full or lag is currently latched.
    pub fn push(&mut self, delta: CommittedDelta) -> bool {
        let cursor = delta.cursor.max(1);
        let partition = delta.partition;
        self.shared
            .latest_cursor
            .fetch_max(cursor, Ordering::SeqCst);
        if self.shared.lagged_from.load(Ordering::SeqCst) != 0 {
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        match self.tx.push(delta) {
            Ok(()) => {
                self.shared.enqueued.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(_) => {
                self.shared
                    .lagged_partition
                    .store(partition, Ordering::SeqCst);
                self.shared.lagged_from.store(cursor, Ordering::SeqCst);
                self.shared.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Ring capacity in deltas.
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    /// Returns `true` when the receiver has been dropped.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Returns a snapshot of channel counters.
    pub fn stats(&self) -> ObserverTapStats {
        self.shared.snapshot(self.tx.len())
    }
}

impl ObserverReceiver {
    /// Polls the next [`ObserverEvent`] from the lock-free SPSC channel.
    pub fn poll(&mut self) -> Option<ObserverEvent> {
        while let Some(delta) = self.rx.pop() {
            let last_end = self
                .last_lag_end
                .get(&delta.partition)
                .copied()
                .unwrap_or(0);
            if delta.cursor <= last_end {
                continue;
            }
            self.shared.delivered.fetch_add(1, Ordering::Relaxed);
            return Some(ObserverEvent::Delta(delta));
        }
        let missed = self.shared.lagged_from.load(Ordering::SeqCst);
        if missed == 0 {
            return None;
        }
        // Drain any items published before the producer latched `lagged_from`.
        while let Some(delta) = self.rx.pop() {
            let last_end = self
                .last_lag_end
                .get(&delta.partition)
                .copied()
                .unwrap_or(0);
            if delta.cursor <= last_end {
                continue;
            }
            self.shared.delivered.fetch_add(1, Ordering::Relaxed);
            return Some(ObserverEvent::Delta(delta));
        }
        let partition = self.shared.lagged_partition.load(Ordering::SeqCst);
        // Clear the latch before reading `latest_cursor` under `SeqCst` so no
        // dropped cursor can escape the reported `[missed, current]` range.
        self.shared.lagged_from.store(0, Ordering::SeqCst);
        let current_cursor = self.shared.latest_cursor.load(Ordering::SeqCst).max(missed);
        let entry = self.last_lag_end.entry(partition).or_insert(0);
        *entry = (*entry).max(current_cursor);
        self.shared.lag_events.fetch_add(1, Ordering::Relaxed);
        Some(ObserverEvent::ObserverLagged {
            partition,
            missed_from_cursor: missed,
            current_cursor,
        })
    }

    /// Drains up to `max` available events into `out`.
    pub fn drain(&mut self, max: usize, out: &mut Vec<ObserverEvent>) -> usize {
        let mut count = 0;
        while count < max {
            let Some(ev) = self.poll() else {
                break;
            };
            out.push(ev);
            count += 1;
        }
        count
    }

    /// Returns `true` when the sender has been dropped.
    pub fn is_closed(&self) -> bool {
        self.rx.is_closed()
    }

    /// Returns a snapshot of channel counters.
    pub fn stats(&self) -> ObserverTapStats {
        let enq = self.shared.enqueued.load(Ordering::Relaxed);
        let del = self.shared.delivered.load(Ordering::Relaxed);
        self.shared.snapshot(enq.saturating_sub(del) as usize)
    }
}

/// Failure during observer catch-up replay or state-version fallback.
#[derive(Debug)]
pub enum CatchUpError {
    /// Underlying WAL reader error.
    Log(LogError),
    /// Record payload decoding error.
    Decode(CodecError),
    /// Causal envelope framing error.
    Envelope(EnvelopeDecodeError),
    /// Optional decryption callback failed.
    Decrypt(String),
    /// The requested cursor has already been released from the log and must be
    /// bootstrapped from a committed state snapshot / `StateVersion`.
    OutOfRange {
        /// First cursor requested by the lagged observer.
        requested: u64,
        /// Earliest cursor still retained in the log.
        first_available: u64,
    },
    /// Error reading from an attached [`StateVersion`].
    State(StoreError),
}

impl fmt::Display for CatchUpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatchUpError::Log(e) => write!(f, "observer catch-up log error: {e}"),
            CatchUpError::Decode(e) => write!(f, "observer catch-up record decode error: {e}"),
            CatchUpError::Envelope(e) => write!(f, "observer catch-up envelope error: {e}"),
            CatchUpError::Decrypt(msg) => write!(f, "observer catch-up decryption error: {msg}"),
            CatchUpError::OutOfRange {
                requested,
                first_available,
            } => write!(
                f,
                "observer catch-up cursor {requested} is below earliest retained cursor {first_available}"
            ),
            CatchUpError::State(e) => write!(f, "observer catch-up state error: {e}"),
        }
    }
}

impl std::error::Error for CatchUpError {}

impl From<LogError> for CatchUpError {
    fn from(err: LogError) -> CatchUpError {
        CatchUpError::Log(err)
    }
}

impl From<CodecError> for CatchUpError {
    fn from(err: CodecError) -> CatchUpError {
        CatchUpError::Decode(err)
    }
}

impl From<EnvelopeDecodeError> for CatchUpError {
    fn from(err: EnvelopeDecodeError) -> CatchUpError {
        CatchUpError::Envelope(err)
    }
}

impl From<StoreError> for CatchUpError {
    fn from(err: StoreError) -> CatchUpError {
        CatchUpError::State(err)
    }
}

/// Outcome returned by [`PayloadDecryptor::decrypt_outcome`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptOutcome {
    /// Decrypted plaintext bytes.
    Plaintext(Vec<u8>),
    /// Cryptographically erased fact or record (`ZRE1` marker or destroyed
    /// scope key) to skip during catch-up without error.
    Erased,
}

/// Optional decryption hook invoked by [`StateCatchUpReader`] when reading
/// encrypted key-scoped payloads during catch-up.
pub trait PayloadDecryptor: Send + Sync {
    /// Decrypts `ciphertext` for `(cursor, namespace_id, key)` into plaintext
    /// bytes.
    fn decrypt(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String>;

    /// Decrypts `ciphertext` into [`DecryptOutcome::Plaintext`], or returns
    /// [`DecryptOutcome::Erased`] when `ciphertext` begins with the `ZRE1`
    /// in-place erasure magic (or when overridden by a key-store-aware
    /// decryptor for a tombstoned scope key).
    fn decrypt_outcome(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<DecryptOutcome, String> {
        if ciphertext.starts_with(b"ZRE1") {
            return Ok(DecryptOutcome::Erased);
        }
        self.decrypt(cursor, namespace_id, key, ciphertext)
            .map(DecryptOutcome::Plaintext)
    }
}

impl<F> PayloadDecryptor for F
where
    F: Fn(u64, NamespaceId, &[u8], &[u8]) -> Result<Vec<u8>, String> + Send + Sync,
{
    fn decrypt(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        (self)(cursor, namespace_id, key, ciphertext)
    }
}

/// Pass-through decryptor that returns bytes unchanged.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoopDecryptor;

impl PayloadDecryptor for NoopDecryptor {
    fn decrypt(
        &self,
        _cursor: u64,
        _namespace_id: NamespaceId,
        _key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        Ok(ciphertext.to_vec())
    }
}

/// Internal adapter invoking [`App::open_fact_bytes`] so applications wrapped
/// in `zero-rs-seal::Sealed` emit plaintext observer deltas on both live and
/// catch-up paths without introducing an upward dependency on `zero-rs-seal`.
#[doc(hidden)]
pub struct AppFactDecryptor<A: App> {
    app: Arc<A>,
    partition: PartitionId,
}

impl<A: App> AppFactDecryptor<A> {
    /// Creates a fact decryptor backed by `app` for `partition`.
    pub fn new(app: Arc<A>, partition: PartitionId) -> AppFactDecryptor<A> {
        AppFactDecryptor { app, partition }
    }
}

impl<A: App> PayloadDecryptor for AppFactDecryptor<A> {
    fn decrypt(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        match self.decrypt_outcome(cursor, namespace_id, key, ciphertext)? {
            DecryptOutcome::Plaintext(plain) => Ok(plain),
            DecryptOutcome::Erased => Err("fact was cryptographically erased".to_string()),
        }
    }

    fn decrypt_outcome(
        &self,
        cursor: u64,
        _namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<DecryptOutcome, String> {
        if ciphertext.starts_with(b"ZRE1") {
            return Ok(DecryptOutcome::Erased);
        }
        let ctx = CodecCtx::new(
            self.partition,
            key,
            Position {
                partition: self.partition,
                lsn: Lsn(cursor),
            },
        );
        match self.app.open_fact_bytes(ciphertext, &ctx) {
            Ok(DecodeOutcome::Value(plain)) => Ok(DecryptOutcome::Plaintext(plain)),
            Ok(DecodeOutcome::Erased { .. }) => Ok(DecryptOutcome::Erased),
            Ok(_) => Err("unsupported decode outcome".to_string()),
            Err(err) => Err(err.to_string()),
        }
    }
}

/// One resumable page of committed deltas returned by
/// [`ObserverCatchUp::read_batch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatchUpBatch {
    /// Plaintext committed deltas in strict ascending cursor order.
    pub deltas: Vec<CommittedDelta>,
    /// Next cursor to pass into the subsequent [`ObserverCatchUp::read_batch`]
    /// call.
    pub next_cursor: u64,
    /// Latest committed cursor visible to the catch-up reader.
    pub committed_cursor: u64,
    /// `true` once `next_cursor > committed_cursor`.
    pub caught_up: bool,
}

/// Resumable, cursor-range catch-up reader for lagged [`WalObserver`]s.
pub trait ObserverCatchUp {
    /// Reads up to `max_records` committed deltas starting at `from_cursor`
    /// (inclusive) and stopping at `through_cursor` (inclusive) when `Some`.
    fn read_batch(
        &mut self,
        from_cursor: u64,
        through_cursor: Option<u64>,
        max_records: usize,
    ) -> Result<CatchUpBatch, CatchUpError>;

    /// Highest committed cursor currently readable.
    fn committed_cursor(&self) -> u64;

    /// Earliest cursor still retained in the log, if known.
    fn first_available_cursor(&self) -> Option<u64> {
        None
    }

    /// Latest committed [`StateVersion`] snapshot available for range
    /// bootstrap when catch-up falls behind log retention, if any.
    fn state_version(&self) -> Option<Arc<dyn StateVersion>> {
        None
    }

    /// Committed cursor of [`Self::state_version`], if any.
    fn state_position(&self) -> Option<u64> {
        self.state_version().map(|v| v.position().0)
    }
}

type StateVersionProvider = dyn Fn() -> Option<Arc<dyn StateVersion>> + Send + Sync;

/// Resumable catch-up reader backed by a committed [`LogReader`], optional
/// `zr-state` [`StateVersion`] snapshot for range bootstrap, and optional
/// [`PayloadDecryptor`] for encrypted key scopes.
pub struct StateCatchUpReader {
    log_reader: Box<dyn LogReader>,
    state_version: Option<Arc<dyn StateVersion>>,
    state_version_fn: Option<Arc<StateVersionProvider>>,
    decryptor: Option<Arc<dyn PayloadDecryptor>>,
    default_namespace: NamespaceId,
    partition: PartitionId,
    node_id: u64,
    explicit_node_id: bool,
}

impl StateCatchUpReader {
    /// Constructs a catch-up reader over `log_reader` (defaulting to partition
    /// `0`).
    pub fn new(log_reader: Box<dyn LogReader>) -> StateCatchUpReader {
        StateCatchUpReader {
            log_reader,
            state_version: None,
            state_version_fn: None,
            decryptor: None,
            default_namespace: NamespaceId::DEFAULT,
            partition: 0,
            node_id: 0,
            explicit_node_id: false,
        }
    }

    /// Sets the [`PartitionId`] tagged onto every [`CommittedDelta`] recovered
    /// by this reader (and used as the default HLC tie-breaker unless
    /// [`Self::with_node_id`] was called explicitly).
    pub fn with_partition(mut self, partition: PartitionId) -> StateCatchUpReader {
        self.partition = partition;
        if !self.explicit_node_id {
            self.node_id = u64::from(partition);
        }
        self
    }

    /// Returns the [`PartitionId`] associated with this catch-up reader.
    pub const fn partition(&self) -> PartitionId {
        self.partition
    }

    /// Attaches a committed [`StateVersion`] (from `zr-state`) for range
    /// bootstrap when a lagged observer falls behind log retention.
    pub fn with_state_version(mut self, version: Arc<dyn StateVersion>) -> StateCatchUpReader {
        self.state_version = Some(version);
        self
    }

    /// Attaches a dynamic provider returning the partition's latest published
    /// [`StateVersion`] when catch-up falls behind log retention.
    pub fn with_state_version_fn<F>(mut self, provider: F) -> StateCatchUpReader
    where
        F: Fn() -> Option<Arc<dyn StateVersion>> + Send + Sync + 'static,
    {
        self.state_version_fn = Some(Arc::new(provider));
        self
    }

    /// Returns the latest attached or dynamically provided [`StateVersion`], if
    /// any.
    pub fn latest_state_version(&self) -> Option<Arc<dyn StateVersion>> {
        self.state_version_fn
            .as_ref()
            .and_then(|f| f())
            .or_else(|| self.state_version.clone())
    }

    /// Attaches a [`PayloadDecryptor`] invoked on committed facts and scanned
    /// state values during catch-up.
    pub fn with_decryptor(mut self, decryptor: Arc<dyn PayloadDecryptor>) -> StateCatchUpReader {
        self.decryptor = Some(decryptor);
        self
    }

    /// Sets the default [`NamespaceId`] assigned to legacy records without a
    /// [`CausalEnvelope`].
    pub fn with_default_namespace(mut self, namespace_id: NamespaceId) -> StateCatchUpReader {
        self.default_namespace = namespace_id;
        self
    }

    /// Sets the fallback node identifier used when synthesizing an
    /// [`HlcTimestamp`] for legacy records without a [`CausalEnvelope`].
    pub fn with_node_id(mut self, node_id: u64) -> StateCatchUpReader {
        self.node_id = node_id;
        self.explicit_node_id = true;
        self
    }

    /// Returns the committed position of the attached [`StateVersion`], if any.
    pub fn state_position(&self) -> Option<Lsn> {
        self.latest_state_version().map(|v| v.position())
    }

    /// Scans up to `limit` key/value pairs from `table` in the attached
    /// [`StateVersion`] over `range`, applying the optional
    /// [`PayloadDecryptor`] to each value. Returns `(entries, complete)`.
    pub fn scan_state_range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
    ) -> Result<(Vec<(Bytes, Bytes)>, bool), CatchUpError> {
        let Some(version) = self.latest_state_version() else {
            return Err(CatchUpError::State(StoreError::NotFound));
        };
        let cursor = version.position().0;
        let ns = self.default_namespace;
        let decryptor = self.decryptor.as_ref();
        let mut entries = Vec::new();
        let mut decrypt_err: Option<String> = None;
        let complete = version.range(table, range, limit, &mut |k, v| {
            if decrypt_err.is_some() {
                return;
            }
            let value = match decryptor {
                Some(dec) => match dec.decrypt_outcome(cursor, ns, k, v) {
                    Ok(DecryptOutcome::Plaintext(plain)) => Bytes::from(plain),
                    Ok(DecryptOutcome::Erased) => return,
                    Err(e) => {
                        decrypt_err = Some(e);
                        return;
                    }
                },
                None => Bytes::copy_from_slice(v),
            };
            entries.push((Bytes::copy_from_slice(k), value));
        })?;
        if let Some(err) = decrypt_err {
            return Err(CatchUpError::Decrypt(err));
        }
        Ok((entries, complete))
    }
}

impl ObserverCatchUp for StateCatchUpReader {
    fn read_batch(
        &mut self,
        from_cursor: u64,
        through_cursor: Option<u64>,
        max_records: usize,
    ) -> Result<CatchUpBatch, CatchUpError> {
        let committed_cursor = self.log_reader.last().0;
        let start = from_cursor.max(1);
        if max_records == 0 {
            return Ok(CatchUpBatch {
                deltas: Vec::new(),
                next_cursor: start,
                committed_cursor,
                caught_up: start > committed_cursor,
            });
        }
        if let Some(first) = self.log_reader.first()
            && committed_cursor >= first.0
            && start < first.0
        {
            return Err(CatchUpError::OutOfRange {
                requested: start,
                first_available: first.0,
            });
        }
        let limit_cursor = through_cursor.map_or(committed_cursor, |t| t.min(committed_cursor));
        if start > limit_cursor {
            return Ok(CatchUpBatch {
                deltas: Vec::new(),
                next_cursor: start,
                committed_cursor,
                caught_up: start > committed_cursor,
            });
        }
        let want = ((limit_cursor - start) + 1).min(max_records as u64) as usize;
        let mut deltas = Vec::with_capacity(want.min(256));
        let mut last_seen = start.saturating_sub(1);
        let mut visit_err: Option<(u64, CatchUpError)> = None;
        let default_ns = self.default_namespace;
        let partition = self.partition;
        let node_id = self.node_id;
        let decryptor = self.decryptor.as_ref();

        let read_res = self.log_reader.read(Lsn(start), want, &mut |lsn, raw| {
            if lsn.0 > limit_cursor {
                return Ok(());
            }
            match build_committed_delta(
                lsn,
                partition,
                default_ns,
                node_id,
                Bytes::copy_from_slice(raw),
                None,
                decryptor.map(Arc::as_ref),
            ) {
                Ok(Some(delta)) => {
                    deltas.push(delta);
                    last_seen = lsn.0;
                    Ok(())
                }
                Ok(None) => {
                    last_seen = lsn.0;
                    Ok(())
                }
                Err(err) => {
                    let detail = err.to_string();
                    visit_err = Some((lsn.0, err));
                    Err(LogError::Corrupt { lsn, detail })
                }
            }
        });

        if let Some((err_lsn, err)) = visit_err {
            if !deltas.is_empty() || last_seen >= start {
                // Deliver valid records read ahead of `err_lsn` first; the next
                // page starts directly at `err_lsn`.
                return Ok(CatchUpBatch {
                    deltas,
                    next_cursor: err_lsn,
                    committed_cursor,
                    caught_up: false,
                });
            }
            return Err(err);
        }
        let next_lsn = match read_res {
            Ok(lsn) => lsn,
            Err(LogError::OutOfRange(_)) => {
                return Err(CatchUpError::OutOfRange {
                    requested: start,
                    first_available: self.log_reader.first().map_or(start + 1, |l| l.0),
                });
            }
            Err(e) => return Err(CatchUpError::Log(e)),
        };
        let next_cursor = if deltas.is_empty() {
            next_lsn.0.max(start)
        } else {
            last_seen.saturating_add(1)
        };
        Ok(CatchUpBatch {
            deltas,
            next_cursor,
            committed_cursor,
            caught_up: next_cursor > committed_cursor,
        })
    }

    fn committed_cursor(&self) -> u64 {
        self.log_reader.last().0
    }

    fn first_available_cursor(&self) -> Option<u64> {
        self.log_reader.first().map(|l| l.0)
    }

    fn state_version(&self) -> Option<Arc<dyn StateVersion>> {
        self.latest_state_version()
    }
}

/// Resumes reading from `from_cursor` through `through_cursor` (or the reader's
/// committed head) in pages of `page_size`, invoking `on_delta` for every
/// recovered [`CommittedDelta`]. Returns the next unread cursor.
pub fn catch_up_all(
    reader: &mut dyn ObserverCatchUp,
    from_cursor: u64,
    through_cursor: Option<u64>,
    page_size: usize,
    mut on_delta: impl FnMut(CommittedDelta),
) -> Result<u64, CatchUpError> {
    let page = page_size.max(1);
    let mut cursor = from_cursor.max(1);
    loop {
        let batch = reader.read_batch(cursor, through_cursor, page)?;
        let empty = batch.deltas.is_empty();
        for delta in batch.deltas {
            on_delta(delta);
        }
        let advanced = batch.next_cursor > cursor;
        cursor = batch.next_cursor;
        let reached_target = through_cursor.is_some_and(|t| cursor > t);
        if batch.caught_up || reached_target || (empty && !advanced) {
            return Ok(cursor);
        }
    }
}

/// Returns `true` when `view` is an observable command or fired-timer record
/// (excluding group, system, incarnation, and empty idle-stamp records).
#[inline]
pub(crate) fn is_observable_record_view(view: &RecordView<'_>) -> bool {
    if view.body.is_some() || view.system.is_some() || view.incarnation.is_some() {
        return false;
    }
    !(view.idem.is_none()
        && view.timer.is_none()
        && view.key.is_empty()
        && view.reply.is_empty()
        && view.fact_count() == 0)
}

#[inline]
pub(crate) fn is_observable_record_bytes(raw_record: &[u8], pre_enveloped: bool) -> bool {
    let inner = if !pre_enveloped && has_envelope_magic(raw_record) {
        match decode_enveloped_record(raw_record) {
            Ok((_, rest)) => rest,
            Err(_) => return false,
        }
    } else {
        raw_record
    };
    RecordView::parse(inner).is_ok_and(|view| is_observable_record_view(&view))
}

fn concat_fact_bytes(facts: &[Bytes]) -> Bytes {
    if facts.len() == 1 {
        facts[0].clone()
    } else if facts.is_empty() {
        Bytes::new()
    } else {
        let total: usize = facts.iter().map(Bytes::len).sum();
        let mut buf = Vec::with_capacity(total);
        for f in facts {
            buf.extend_from_slice(f);
        }
        Bytes::from(buf)
    }
}

/// Shared delta builder used identically by both live partition commits and
/// [`StateCatchUpReader`] so record filtering, fact decryption, `payload`
/// formatting, and fallback [`HlcTimestamp`] synthesis never diverge.
pub(crate) fn build_committed_delta(
    lsn: Lsn,
    partition: PartitionId,
    default_namespace: NamespaceId,
    fallback_node_id: u64,
    raw_record: Bytes,
    pre_envelope: Option<CausalEnvelope>,
    decryptor: Option<&dyn PayloadDecryptor>,
) -> Result<Option<CommittedDelta>, CatchUpError> {
    let (envelope, inner_bytes) = if pre_envelope.is_some() {
        (pre_envelope, raw_record)
    } else if has_envelope_magic(&raw_record) {
        let (env, rest) = decode_enveloped_record(&raw_record)?;
        (Some(env), raw_record.slice_ref(rest))
    } else {
        (None, raw_record)
    };
    let view = RecordView::parse(&inner_bytes)?;
    if !is_observable_record_view(&view) {
        return Ok(None);
    }
    let namespace_id = envelope.map_or(default_namespace, |e| e.namespace_id);
    let hlc_ts = envelope.map_or_else(
        || HlcTimestamp::new(view.at.0 / 1_000, 0, fallback_node_id),
        |e| e.hlc_ts,
    );
    let schema_ver = envelope.map_or(ENVELOPE_SCHEMA_VER, |e| e.schema_ver);
    let fact_count = view.fact_count() as usize;
    let mut facts = if fact_count == 0 {
        Vec::new()
    } else {
        Vec::with_capacity(fact_count)
    };
    let mut saw_erased = false;
    for raw_fact in view.facts() {
        match decryptor {
            Some(dec) => match dec.decrypt_outcome(lsn.0, namespace_id, view.key, raw_fact) {
                Ok(DecryptOutcome::Plaintext(p)) => facts.push(Bytes::from(p)),
                Ok(DecryptOutcome::Erased) => {
                    saw_erased = true;
                }
                Err(msg) => return Err(CatchUpError::Decrypt(msg)),
            },
            None => {
                if raw_fact.starts_with(b"ZRE1") {
                    saw_erased = true;
                } else {
                    facts.push(inner_bytes.slice_ref(raw_fact));
                }
            }
        }
    }
    if saw_erased && facts.is_empty() {
        return Ok(None);
    }
    let payload = if decryptor.is_some() || saw_erased {
        concat_fact_bytes(&facts)
    } else {
        inner_bytes.clone()
    };
    let key = inner_bytes.slice_ref(view.key);
    Ok(Some(CommittedDelta {
        partition,
        cursor: lsn.0,
        namespace_id,
        hlc_ts,
        key,
        facts,
        payload,
        schema_ver,
        envelope,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_delta_part(partition: PartitionId, cursor: u64) -> CommittedDelta {
        CommittedDelta {
            partition,
            cursor,
            namespace_id: NamespaceId::new(1),
            hlc_ts: HlcTimestamp::new(1_000 + cursor, 0, u64::from(partition)),
            key: Bytes::from(format!("p{partition}-k-{cursor}")),
            facts: vec![Bytes::from(format!("f-{cursor}"))],
            payload: Bytes::from(format!("p-{cursor}")),
            schema_ver: ENVELOPE_SCHEMA_VER,
            envelope: None,
        }
    }

    fn mk_delta(cursor: u64) -> CommittedDelta {
        mk_delta_part(0, cursor)
    }

    #[test]
    fn bounded_tap_drops_without_blocking_and_reports_exact_lag_cursor() {
        let tap = BoundedObserverTap::new(4);
        for c in 1..=10u64 {
            let queued = tap.push_delta(mk_delta(c));
            assert_eq!(queued, c <= 4);
        }
        let stats = tap.stats();
        assert_eq!(stats.enqueued, 4);
        assert_eq!(stats.dropped, 6);
        assert!(stats.lagged);
        assert_eq!(stats.missed_from_cursor, Some(5));
        assert_eq!(stats.latest_cursor, 10);

        // Buffered contiguous prefix arrives first, then ObserverLagged(5..=10).
        for expected in 1..=4u64 {
            match tap.poll() {
                Some(ObserverEvent::Delta(d)) => {
                    assert_eq!(d.partition, 0);
                    assert_eq!(d.cursor, expected);
                }
                other => panic!("expected Delta({expected}), got {other:?}"),
            }
        }
        assert_eq!(
            tap.poll(),
            Some(ObserverEvent::ObserverLagged {
                partition: 0,
                missed_from_cursor: 5,
                current_cursor: 10,
            })
        );
        assert_eq!(tap.poll(), None);
        // Once lag notice is delivered, live streaming resumes cleanly.
        assert!(tap.push_delta(mk_delta(11)));
        match tap.poll() {
            Some(ObserverEvent::Delta(d)) => assert_eq!(d.cursor, 11),
            other => panic!("expected Delta(11), got {other:?}"),
        }
    }

    #[test]
    fn bounded_tap_scopes_lag_latch_per_partition_without_blocking_healthy_partitions() {
        let tap = BoundedObserverTap::new(4);
        assert!(tap.push_delta(mk_delta_part(0, 1)));
        assert!(tap.push_delta(mk_delta_part(0, 2)));
        assert!(tap.push_delta(mk_delta_part(1, 1)));
        assert!(tap.push_delta(mk_delta_part(1, 2)));
        // Partition 0 overflows; partition 1 is not lagged.
        assert!(!tap.push_delta(mk_delta_part(0, 3)));
        assert!(tap.is_partition_lagged(0));
        assert!(!tap.is_partition_lagged(1));
        assert_eq!(tap.partition_latest_cursor(0), 3);
        assert_eq!(tap.partition_latest_cursor(1), 2);

        // Popping one item frees space: partition 0 stays latched until its
        // buffered prefix drains and ObserverLagged(0) is polled, while
        // partition 1 can enqueue immediately!
        assert_eq!(tap.poll(), Some(ObserverEvent::Delta(mk_delta_part(0, 1))));
        assert!(!tap.push_delta(mk_delta_part(0, 4)));
        assert!(tap.push_delta(mk_delta_part(1, 3)));

        // Popping partition 0's remaining buffered item (cursor 2) allows
        // ObserverLagged(0, 3..=4) to emit immediately ahead of partition 1's
        // buffered items, unlatching partition 0.
        assert_eq!(tap.poll(), Some(ObserverEvent::Delta(mk_delta_part(0, 2))));
        assert_eq!(
            tap.poll(),
            Some(ObserverEvent::ObserverLagged {
                partition: 0,
                missed_from_cursor: 3,
                current_cursor: 4,
            })
        );
        assert!(!tap.is_partition_lagged(0));
        assert!(tap.push_delta(mk_delta_part(0, 5)));

        let mut rest = Vec::new();
        tap.drain(16, &mut rest);
        assert_eq!(
            rest,
            vec![
                ObserverEvent::Delta(mk_delta_part(1, 1)),
                ObserverEvent::Delta(mk_delta_part(1, 2)),
                ObserverEvent::Delta(mk_delta_part(1, 3)),
                ObserverEvent::Delta(mk_delta_part(0, 5)),
            ]
        );
    }

    #[test]
    fn lock_free_spsc_channel_latches_lag_without_gaps() {
        let (mut tx, mut rx) = observer_channel(4);
        for c in 1..=12u64 {
            let _ = tx.push(mk_delta_part(3, c));
        }
        let mut seen = Vec::new();
        let mut lag = None;
        while let Some(ev) = rx.poll() {
            match ev {
                ObserverEvent::Delta(d) => seen.push((d.partition, d.cursor)),
                ObserverEvent::ObserverLagged {
                    partition,
                    missed_from_cursor,
                    current_cursor,
                } => lag = Some((partition, missed_from_cursor, current_cursor)),
                ObserverEvent::ResyncRequired { .. } => {}
            }
        }
        assert_eq!(seen, vec![(3, 1), (3, 2), (3, 3), (3, 4)]);
        assert_eq!(lag, Some((3, 5, 12)));
        assert!(tx.push(mk_delta_part(3, 13)));
        assert!(
            matches!(rx.poll(), Some(ObserverEvent::Delta(d)) if d.partition == 3 && d.cursor == 13)
        );
    }
}
