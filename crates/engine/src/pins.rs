//! Pinning: keeping every blob a committed fact names, and knowing how far
//! a sweep of staged blobs may go. [`BlobPins`] sets out the rule.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_base::CachePadded;
use zr_core::{
    App, BlobPin, BlobRef, BlobStore, CodecCtx, CodecError, DecodeOutcome, LogError, LogReader,
    Lsn, PartitionId, PartitionRule, Position, Timestamp,
};

use crate::error::EngineError;
use crate::follow::{Follower, read_records};

/// How many missing blobs [`BlobPins`] remembers, the latest ones.
pub const RECENT_MISSING: usize = 16;

/// A blob a committed fact names that the store did not hold when the fact
/// was pinned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingBlob {
    /// The partition the record is in.
    pub partition: PartitionId,
    /// The record's position.
    pub lsn: Lsn,
    /// The blob.
    pub blob: BlobRef,
}

/// One partition's floor and horizon.
struct Floor {
    /// The position the partition's next record gets.
    next: AtomicU64,
    /// The time the partition stamps its next records with, or later.
    at: AtomicU64,
    /// Every record of the partition stamped before this time has had its
    /// blobs pinned.
    horizon: AtomicU64,
    /// Whether this node currently holds this partition (`false` once retired
    /// or while unheld so an inactive partition does not freeze sweeps).
    active: AtomicBool,
}

impl Default for Floor {
    fn default() -> Self {
        Self {
            next: AtomicU64::new(0),
            at: AtomicU64::new(0),
            horizon: AtomicU64::new(0),
            active: AtomicBool::new(true),
        }
    }
}

/// What the partitions, their pin followers and the sweep share: each
/// partition's floor and horizon, and counts of the blobs pinned and found
/// missing.
///
/// When the application says which blobs its facts name
/// ([`App::TRACKS_BLOBS`]) and the blob store stages, an upload is kept only
/// until an expiry. A [`BlobPinFollower`] for each partition reads the
/// committed records behind the partition core and pins the blobs their
/// facts name, so they are kept for good. A sweep then removes the staged
/// blobs that expired unpinned.
///
/// # How far a sweep may go
///
/// A sweep must never remove a blob a committed fact still needs. The rule:
/// a fact may name a staged blob only if its record is stamped at or before
/// the blob's expiry, and only if it is decided after the blob was stored.
/// A sweep removes a staged blob only if its expiry is before the
/// [horizon](BlobPins::horizon), a time such that, in every partition,
/// every record stamped before it has had its blobs pinned.
///
/// Each partition publishes a floor at every turn, once it has set its
/// time: the position its next record gets, and the time it stamps records
/// with, which never goes back. Every record from that position on is
/// stamped at that time or later. Once the follower has pinned every record
/// before the position, every record stamped before the time has been
/// pinned, and the partition's horizon is raised to the time. The horizon
/// of all of them is the lowest.
///
/// A fact that keeps the rule and names a blob that expired before the
/// horizon was decided before the floor's time, so it is in a record the
/// follower pinned before the sweep. A record that may never become
/// durable, as in a partition that has stopped, holds its partition's
/// horizon, and so every sweep, where it is: after a restart it may be in
/// the log.
///
/// The horizon is kept in memory and starts again from zero at every
/// start. The time a sweep removed blobs before is kept by the store
/// ([`BlobStore::swept`]); a runtime stamps records no earlier than it after
/// a start, so that a fact stamped at or before the expiry of a blob that
/// was swept cannot be decided any more, whatever the clock says.
///
/// Records released from the log that no pin follower read, as when
/// uploads were not staged for a while, may name blobs still staged. A
/// follower that finds its checkpoint before the first record the log
/// holds keeps every staged blob for good before it starts
/// ([`BlobPinFollower::new`]).
///
/// A fact that names a blob the store does not hold, because it was swept
/// or never stored, is counted and remembered as a [`MissingBlob`]; it does
/// not stop the follower.
pub struct BlobPins {
    floors: Box<[CachePadded<Floor>]>,
    pinned: AtomicU64,
    missing: AtomicU64,
    recent: Mutex<VecDeque<MissingBlob>>,
}

impl BlobPins {
    /// For `partitions` partitions, each with a horizon of zero.
    pub fn new(partitions: u32) -> BlobPins {
        BlobPins {
            floors: (0..partitions)
                .map(|_| CachePadded::new(Floor::default()))
                .collect(),
            pinned: AtomicU64::new(0),
            missing: AtomicU64::new(0),
            recent: Mutex::new(VecDeque::new()),
        }
    }

    fn floor_of(&self, partition: PartitionId) -> &Floor {
        &self.floors[partition as usize]
    }

    /// Publishes a partition's floor: `next` is the position its next
    /// record gets, and `at` its time, which every record from `next` on is
    /// stamped with or later. Called by the partition, from one thread,
    /// with neither ever going back.
    pub fn publish(&self, partition: PartitionId, next: Lsn, at: Timestamp) {
        let floor = self.floor_of(partition);
        // The position goes first and the time second, and a reader takes
        // them in the other order. A reader that sees a time sees the
        // position published with it or a later one, and every record from
        // a later position is stamped later still.
        floor.next.store(next.0, Ordering::Release);
        floor.at.store(at.0, Ordering::Release);
    }

    /// A floor of the partition: a position and a time such that every
    /// record from the position on is stamped at the time or later.
    pub fn floor(&self, partition: PartitionId) -> (Lsn, Timestamp) {
        let floor = self.floor_of(partition);
        let at = floor.at.load(Ordering::Acquire);
        let next = floor.next.load(Ordering::Acquire);
        (Lsn(next), Timestamp(at))
    }

    /// Raises the partition's horizon to `to`, once every record stamped
    /// before it has had its blobs pinned. A horizon never goes back.
    pub fn raise(&self, partition: PartitionId, to: Timestamp) {
        self.floor_of(partition)
            .horizon
            .fetch_max(to.0, Ordering::AcqRel);
    }

    /// Marks whether `partition` is currently active on this node.
    ///
    /// A retired or unheld partition marked inactive is excluded from
    /// [`BlobPins::horizon`] so it cannot freeze staged-blob sweeps for the
    /// node's remaining partitions. Re-activating an inactive partition resets
    /// its horizon to zero before marking it active so sweeps wait until its
    /// pin follower catches up again.
    pub fn set_active(&self, partition: PartitionId, active: bool) {
        if let Some(floor) = self.floors.get(partition as usize) {
            if active {
                if !floor.active.load(Ordering::Acquire) {
                    floor.horizon.store(0, Ordering::Release);
                    floor.active.store(true, Ordering::Release);
                }
            } else {
                floor.active.store(false, Ordering::Release);
            }
        }
    }

    /// Returns whether `partition` currently participates in
    /// [`BlobPins::horizon`].
    pub fn is_active(&self, partition: PartitionId) -> bool {
        self.floors
            .get(partition as usize)
            .is_some_and(|floor| floor.active.load(Ordering::Acquire))
    }

    /// The horizon of every active partition: in each, every record stamped
    /// before it has had its blobs pinned. A sweep may remove the staged
    /// blobs that expired before it. Returns zero if no partition is active.
    pub fn horizon(&self) -> Timestamp {
        Timestamp(
            self.floors
                .iter()
                .filter(|floor| floor.active.load(Ordering::Acquire))
                .map(|floor| floor.horizon.load(Ordering::Acquire))
                .min()
                .unwrap_or(0),
        )
    }

    /// The latest time any partition has published: no partition stamps
    /// its records much later than this, nor than the clock, in the near
    /// future. Expiries are counted from it.
    pub fn latest(&self) -> Timestamp {
        Timestamp(
            self.floors
                .iter()
                .map(|floor| floor.at.load(Ordering::Acquire))
                .max()
                .unwrap_or(0),
        )
    }

    /// How many staged blobs the followers have pinned since the start.
    pub fn pinned(&self) -> u64 {
        self.pinned.load(Ordering::Relaxed)
    }

    /// How many times since the start a committed fact has named a blob
    /// the store did not hold. A fact read again after a restart counts
    /// again.
    pub fn missing(&self) -> u64 {
        self.missing.load(Ordering::Relaxed)
    }

    /// The latest missing blobs, up to [`RECENT_MISSING`], oldest first.
    pub fn recent_missing(&self) -> Vec<MissingBlob> {
        self.recent().iter().copied().collect()
    }

    fn recent(&self) -> MutexGuard<'_, VecDeque<MissingBlob>> {
        self.recent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn note_missing(&self, missing: MissingBlob) {
        self.missing.fetch_add(1, Ordering::Relaxed);
        let mut recent = self.recent();
        if recent.len() == RECENT_MISSING {
            recent.pop_front();
        }
        recent.push_back(missing);
    }
}

/// A blob store handle that the pin followers of one thread share.
pub type SharedBlobStore = Arc<Mutex<Box<dyn BlobStore>>>;

fn lock(store: &SharedBlobStore) -> MutexGuard<'_, Box<dyn BlobStore>> {
    store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Canonical deterministic map key for a [`BlobRef`].
type BlobKey = ([u8; 32], u64);

fn blob_key(blob: &BlobRef) -> BlobKey {
    (blob.hash, blob.len)
}

struct WantEntry {
    blob: BlobRef,
    /// Whether a copier check round is currently in flight (`drain_unsubmitted`
    /// dispatched this blob and neither `mark_fetched`, `mark_absent`, nor
    /// `requeue` has ended it yet).
    in_flight: bool,
    /// Partitions already waiting when the currently in-flight round was
    /// drained; only these partitions may receive `Absent` from that round.
    submitted_waiters: BTreeSet<PartitionId>,
    /// Partitions waiting for a future round (new or late-joining waiters).
    late_waiters: BTreeSet<PartitionId>,
    /// Partitions whose submitted round ended in `mark_absent` and that have
    /// not yet consumed `WantOutcome::Absent`.
    absent_for: BTreeSet<PartitionId>,
    /// Partitions waiting to re-check and release after `mark_fetched`.
    fetched_for: BTreeSet<PartitionId>,
}

impl WantEntry {
    fn has_waiters(&self) -> bool {
        !self.submitted_waiters.is_empty()
            || !self.late_waiters.is_empty()
            || !self.absent_for.is_empty()
            || !self.fetched_for.is_empty()
    }

    fn remove_partition(&mut self, partition: PartitionId) {
        self.submitted_waiters.remove(&partition);
        self.late_waiters.remove(&partition);
        self.absent_for.remove(&partition);
        self.fetched_for.remove(&partition);
    }
}

#[derive(Default)]
struct SyncTargets {
    pending: BTreeMap<PartitionId, Lsn>,
    required: BTreeMap<PartitionId, Lsn>,
}

/// Outcome of consulting [`Wanted`] for a blob missing from the local store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WantOutcome {
    /// Still being fetched or checked across the group's peers.
    Pending,
    /// Confirmed absent by a quorum of whole replicas.
    Absent,
    /// The bounded wanted table is full; keep waiting without advancing.
    Full,
}

/// Bounded sans-IO coordination set shared between group [`BlobPinFollower`]s
/// and the peer blob copier.
///
/// Does no I/O and reads no clock.
pub struct Wanted {
    cap: usize,
    track_sync: bool,
    entries: Mutex<BTreeMap<BlobKey, WantEntry>>,
    count: AtomicUsize,
    dirty: AtomicBool,
    resolved: AtomicBool,
    pins: Box<[AtomicU64]>,
    sync: Mutex<SyncTargets>,
}

impl Wanted {
    /// Creates a bounded table for `partitions` partitions holding at most
    /// `cap` distinct wanted blobs. Set `track_sync` to `true` for groups with
    /// peers (`replicas > 1`) and `false` for single-replica groups.
    pub fn new(partitions: u32, cap: usize, track_sync: bool) -> Wanted {
        Wanted {
            cap: cap.max(1),
            track_sync,
            entries: Mutex::new(BTreeMap::new()),
            count: AtomicUsize::new(0),
            dirty: AtomicBool::new(false),
            resolved: AtomicBool::new(false),
            pins: (0..partitions).map(|_| AtomicU64::new(0)).collect(),
            sync: Mutex::new(SyncTargets::default()),
        }
    }

    /// Whether skipped pin checkpoints require persisting `sync-<partition>.lsn`
    /// and running wholeness sync against peers.
    pub fn tracks_sync(&self) -> bool {
        self.track_sync
    }

    /// Maximum distinct blobs held at once.
    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// Number of distinct blobs pin followers are currently waiting on.
    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    /// Whether no blob is currently awaited.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of partitions tracked.
    pub fn partitions(&self) -> u32 {
        self.pins.len() as u32
    }

    /// Whether unsubmitted blob requests or new wholeness sync targets are
    /// waiting for the copier.
    pub fn has_news(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    /// Clears and returns whether any wanted blob transitioned to `Fetched` or
    /// `Absent` since the last check.
    pub fn take_resolved(&self) -> bool {
        self.resolved.swap(false, Ordering::AcqRel)
    }

    /// Advances the durable pin progress reported for `partition`.
    pub fn set_pin(&self, partition: PartitionId, upto: Lsn) {
        if let Some(slot) = self.pins.get(partition as usize) {
            slot.fetch_max(upto.0, Ordering::AcqRel);
        }
    }

    /// Latest pin progress reported for `partition`.
    pub fn pin(&self, partition: PartitionId) -> Lsn {
        self.pins
            .get(partition as usize)
            .map_or(Lsn::ZERO, |slot| Lsn(slot.load(Ordering::Acquire)))
    }

    fn recount(&self, entries: &BTreeMap<BlobKey, WantEntry>) {
        let active = entries.values().filter(|entry| entry.has_waiters()).count();
        self.count.store(active, Ordering::Release);
    }

    /// Registers a blob missing locally on `partition`, returning whether it
    /// is still pending, already confirmed absent by a whole quorum for a
    /// check round submitted after this partition began waiting, or deferred
    /// because the table is full.
    pub fn request(&self, partition: PartitionId, blob: BlobRef) -> WantOutcome {
        let key = blob_key(&blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key) {
            if entry.absent_for.remove(&partition) {
                if !entry.in_flight && !entry.has_waiters() {
                    entries.remove(&key);
                }
                self.recount(&entries);
                return WantOutcome::Absent;
            }
            if entry.submitted_waiters.contains(&partition)
                || entry.late_waiters.contains(&partition)
            {
                return WantOutcome::Pending;
            }
            // Either `partition` arrived after the current round was submitted,
            // another partition has not yet consumed an earlier `Absent`, or a
            // previously fetched body disappeared before pinning. Queue a fresh
            // check round for `partition` without inheriting an earlier `Absent`.
            entry.fetched_for.remove(&partition);
            entry.late_waiters.insert(partition);
            if !entry.in_flight {
                self.dirty.store(true, Ordering::Release);
            }
            self.recount(&entries);
            return WantOutcome::Pending;
        }
        if entries.len() >= self.cap {
            return WantOutcome::Full;
        }
        let mut late_waiters = BTreeSet::new();
        late_waiters.insert(partition);
        entries.insert(
            key,
            WantEntry {
                blob,
                in_flight: false,
                submitted_waiters: BTreeSet::new(),
                late_waiters,
                absent_for: BTreeSet::new(),
                fetched_for: BTreeSet::new(),
            },
        );
        self.recount(&entries);
        self.dirty.store(true, Ordering::Release);
        WantOutcome::Pending
    }

    /// Removes `partition`'s wait on `blob` once the local store holds it.
    pub fn release(&self, partition: PartitionId, blob: &BlobRef) {
        if self.count.load(Ordering::Acquire) == 0 {
            return;
        }
        let key = blob_key(blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key) {
            entry.remove_partition(partition);
            if !entry.in_flight && !entry.has_waiters() {
                entries.remove(&key);
            }
            self.recount(&entries);
        }
    }

    /// Removes all waits belonging to `partition` (for example after a peer
    /// snapshot moves the partition's checkpoint forward).
    pub fn clear_partition(&self, partition: PartitionId) {
        if self.count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.retain(|_, entry| {
            entry.remove_partition(partition);
            entry.in_flight || entry.has_waiters()
        });
        self.recount(&entries);
    }

    /// Moves every unsubmitted blob that has no round already in flight into
    /// `out` and moves its pending partitions into the submitted set for that
    /// round.
    pub fn drain_unsubmitted(&self, out: &mut Vec<BlobRef>) {
        self.dirty.swap(false, Ordering::AcqRel);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in entries.values_mut() {
            if !entry.in_flight && !entry.late_waiters.is_empty() {
                entry.in_flight = true;
                entry.submitted_waiters.append(&mut entry.late_waiters);
                out.push(entry.blob);
            }
        }
    }

    /// Moves every unsubmitted blob that has no round already in flight into
    /// `out` together with the partitions waiting on it, and moves those
    /// partitions into the submitted set for that round.
    pub fn drain_unsubmitted_with_partitions(&self, out: &mut Vec<(BlobRef, Vec<PartitionId>)>) {
        self.dirty.swap(false, Ordering::AcqRel);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in entries.values_mut() {
            if !entry.in_flight && !entry.late_waiters.is_empty() {
                let partitions: Vec<PartitionId> = entry.late_waiters.iter().copied().collect();
                entry.in_flight = true;
                entry.submitted_waiters.append(&mut entry.late_waiters);
                out.push((entry.blob, partitions));
            }
        }
    }

    /// Marks `blob` unsubmitted again when the copier temporarily lacked room
    /// to accept it.
    pub fn requeue(&self, blob: &BlobRef) {
        let key = blob_key(blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key)
            && entry.in_flight
        {
            entry.in_flight = false;
            entry.late_waiters.append(&mut entry.submitted_waiters);
            if !entry.late_waiters.is_empty() {
                self.dirty.store(true, Ordering::Release);
            } else if !entry.has_waiters() {
                entries.remove(&key);
            }
            self.recount(&entries);
        }
    }

    /// Moves `partition` out of the in-flight submitted set for `blob` back
    /// into `late_waiters` when `partition`'s copier temporarily lacked room,
    /// clearing `in_flight` once no submitted partition remains.
    pub fn requeue_partition(&self, partition: PartitionId, blob: &BlobRef) {
        let key = blob_key(blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key)
            && entry.in_flight
        {
            if entry.submitted_waiters.remove(&partition) {
                entry.late_waiters.insert(partition);
            }
            if entry.submitted_waiters.is_empty() {
                entry.in_flight = false;
                if !entry.late_waiters.is_empty() {
                    self.dirty.store(true, Ordering::Release);
                } else if !entry.has_waiters() {
                    entries.remove(&key);
                }
            }
            self.recount(&entries);
        }
    }

    /// Records that the copier made `blob` durable locally.
    pub fn mark_fetched(&self, blob: &BlobRef) {
        let key = blob_key(blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key) {
            entry.in_flight = false;
            entry.fetched_for.append(&mut entry.submitted_waiters);
            entry.fetched_for.append(&mut entry.late_waiters);
            entry.fetched_for.append(&mut entry.absent_for);
            if !entry.has_waiters() {
                entries.remove(&key);
            } else {
                self.resolved.store(true, Ordering::Release);
            }
            self.recount(&entries);
        }
    }

    /// Records that a quorum of whole replicas confirmed `blob` absent.
    ///
    /// Delivers `Absent` solely to the partitions that were already waiting
    /// when the in-flight round was submitted. Any partition that joined later
    /// stays queued and triggers a fresh check round.
    pub fn mark_absent(&self, blob: &BlobRef) {
        let key = blob_key(blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key)
            && entry.in_flight
        {
            entry.in_flight = false;
            let newly_absent = !entry.submitted_waiters.is_empty();
            entry.absent_for.append(&mut entry.submitted_waiters);
            if newly_absent {
                self.resolved.store(true, Ordering::Release);
            }
            if !entry.late_waiters.is_empty() {
                self.dirty.store(true, Ordering::Release);
            }
            if !entry.has_waiters() {
                entries.remove(&key);
            }
            self.recount(&entries);
        }
    }

    /// Records that `partition`'s copier confirmed `blob` absent on that
    /// partition's quorum, leaving any other submitted partition's in-flight
    /// check undisturbed until every submitted partition finishes.
    pub fn mark_absent_for(&self, partition: PartitionId, blob: &BlobRef) {
        let key = blob_key(blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key)
            && entry.in_flight
        {
            if entry.submitted_waiters.remove(&partition) {
                entry.absent_for.insert(partition);
                self.resolved.store(true, Ordering::Release);
            }
            if entry.submitted_waiters.is_empty() {
                entry.in_flight = false;
                if !entry.late_waiters.is_empty() {
                    self.dirty.store(true, Ordering::Release);
                }
                if !entry.has_waiters() {
                    entries.remove(&key);
                }
            }
            self.recount(&entries);
        }
    }

    /// Records a startup `sync-<partition>.lsn` position already passed to the
    /// copier's initial `NotWhole` state.
    pub fn record_initial_sync(&self, partition: PartitionId, upto: Lsn) {
        let mut sync = self
            .sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = sync.required.entry(partition).or_insert(Lsn::ZERO);
        if upto > *slot {
            *slot = upto;
        }
    }

    /// Clears any initial or pending sync target recorded for `partition` when
    /// a sole voting member has no peers to synchronize against.
    pub fn clear_initial_sync(&self, partition: PartitionId) {
        let mut sync = self
            .sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sync.required.remove(&partition);
        sync.pending.remove(&partition);
    }

    /// Records a new wholeness sync target raised after a live peer snapshot
    /// skipped records on `partition`.
    pub fn raise_sync(&self, partition: PartitionId, upto: Lsn) {
        let mut sync = self
            .sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let req = sync.required.entry(partition).or_insert(Lsn::ZERO);
        if upto > *req {
            *req = upto;
        }
        let pend = sync.pending.entry(partition).or_insert(Lsn::ZERO);
        if upto > *pend {
            *pend = upto;
        }
        self.dirty.store(true, Ordering::Release);
    }

    /// Takes any pending wholeness sync targets to pass to
    /// `enter_not_whole`, ordered by partition id.
    pub fn take_pending_sync(&self) -> Vec<(u32, u64)> {
        let mut sync = self
            .sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut sync.pending)
            .into_iter()
            .map(|(p, lsn)| (p, lsn.0))
            .collect()
    }

    /// Returns whether any pending sync target has not yet been taken by the
    /// copier.
    pub fn has_pending_sync(&self) -> bool {
        !self
            .sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending
            .is_empty()
    }

    /// Removes and returns every durable sync target whose required position is
    /// still at or below the matching `covered` target and has no pending
    /// update waiting.
    pub fn take_clearable_sync(&self, covered: &BTreeMap<PartitionId, Lsn>) -> Vec<PartitionId> {
        let mut sync = self
            .sync
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut clear = Vec::new();
        for (&partition, &req) in &sync.required {
            if sync.pending.contains_key(&partition) {
                continue;
            }
            if covered.get(&partition).is_some_and(|&cov| cov >= req) {
                clear.push(partition);
            }
        }
        for &partition in &clear {
            sync.required.remove(&partition);
        }
        clear
    }
}

struct GroupPins {
    wanted: Arc<Wanted>,
    /// Optional lock serializing `sync-<partition>.lsn` writes against clears
    /// in the copier thread.
    sync_io: Option<Arc<Mutex<()>>>,
    /// Single record currently blocked on missing blobs, with the distinct
    /// blobs of that record already confirmed absent by a whole quorum.
    blocked: Option<(Lsn, BTreeSet<BlobKey>)>,
    /// Records gathered in the current step: `(lsn, stamp, blob_start, blob_end)`.
    records: Vec<(Lsn, Timestamp, usize, usize)>,
}

/// Pins the blobs the committed facts of one partition name, and raises the
/// partition's horizon as it goes. [`BlobPins`] says how far that lets a
/// sweep go.
///
/// Its checkpoint is the position up to which every named blob has been
/// pinned, kept by the blob store ([`BlobStore::pinned`]). The log is
/// released no further than the checkpoint, and a restart pins again from
/// there. Pinning a blob twice changes nothing, so reading records again is
/// safe.
pub struct BlobPinFollower<A: App> {
    app: Arc<A>,
    partition: PartitionId,
    partition_rule: PartitionRule,
    store: SharedBlobStore,
    reader: Box<dyn LogReader>,
    pins: Arc<BlobPins>,
    /// Present in replication group mode: stalls before records with missing
    /// blobs until peers supply them or a whole quorum confirms absence, and
    /// raises the horizon from committed record stamps.
    group: Option<GroupPins>,
    /// When `true` without peer replication (for example a group-shared blob
    /// store), raises the partition's horizon from committed record stamps
    /// directly so backups need no engine.
    commit_horizon: bool,
    /// Stamp of the last record gathered in single-node/shared-store mode.
    last_stamp: Option<Timestamp>,
    /// How far every named blob has been pinned.
    at: Lsn,
    /// The checkpoint in the store.
    saved: Lsn,
    /// The floor the horizon is raised to once `at` reaches it.
    floor: Option<(Lsn, Timestamp)>,
    /// The most records read in one step.
    max: usize,
    /// A step stops reading at the end of the record that brings its blobs
    /// to this many.
    max_blobs: usize,
    /// How far `at` may run ahead of the checkpoint before it is saved.
    slack: u64,
    named: Vec<BlobRef>,
    blobs: Vec<BlobRef>,
    blob_keys: Vec<Vec<u8>>,
    lsns: Vec<Lsn>,
    erased_keys: Vec<Vec<u8>>,
    found: Vec<BlobPin>,
}

impl<A: App> BlobPinFollower<A> {
    /// A follower for `partition` that resumes from the store's checkpoint.
    /// `first` is the first record the log still holds.
    ///
    /// Call it before the partition writes anything. A checkpoint beyond
    /// the end of the log, which a log cut short when it opened leaves, is
    /// brought back to the end, and one before the first record the log
    /// holds is brought forward to it; either is saved at once. The records
    /// that will take the positions a cut-off checkpoint covered are then
    /// pinned.
    ///
    /// Records released before the checkpoint were released while nothing
    /// pinned them: while uploads were not staged, or by a version that
    /// does not stage. Blobs stored then were kept for good, but one staged
    /// before may be named by one of those records and was never pinned.
    /// So every staged blob is kept for good before the checkpoint is
    /// brought forward.
    pub fn new(
        app: Arc<A>,
        partition: PartitionId,
        store: SharedBlobStore,
        reader: Box<dyn LogReader>,
        pins: Arc<BlobPins>,
        first: Lsn,
    ) -> Result<BlobPinFollower<A>, EngineError> {
        let saved = lock(&store).pinned(partition)?;
        let start = saved.min(reader.last()).max(Lsn(first.0.saturating_sub(1)));
        if start > saved {
            lock(&store).keep_staged()?;
        }
        if start != saved {
            lock(&store).save_pinned(partition, start)?;
        }
        Ok(BlobPinFollower {
            app,
            partition,
            partition_rule: PartitionRule::WholeKey,
            store,
            reader,
            pins,
            group: None,
            commit_horizon: false,
            last_stamp: None,
            at: start,
            saved: start,
            floor: None,
            max: 1024,
            max_blobs: 4096,
            slack: 4096,
            named: Vec::new(),
            blobs: Vec::new(),
            blob_keys: Vec::new(),
            lsns: Vec::new(),
            erased_keys: Vec::new(),
            found: Vec::new(),
        })
    }

    /// A follower for `partition` running in replication group mode.
    ///
    /// When the saved pin checkpoint is behind `first - 1` (records were
    /// skipped by a release or snapshot), keeps all staged blobs, writes
    /// `sync-<partition>.lsn` durably when `wanted.tracks_sync()` is true, and
    /// then advances `pinned-<partition>.lsn`. Returns the follower together
    /// with whether records were skipped (`start > saved`).
    pub fn new_group(
        app: Arc<A>,
        partition: PartitionId,
        store: SharedBlobStore,
        reader: Box<dyn LogReader>,
        pins: Arc<BlobPins>,
        wanted: Arc<Wanted>,
        first: Lsn,
    ) -> Result<(BlobPinFollower<A>, bool), EngineError> {
        let saved = lock(&store).pinned(partition)?;
        let start = saved.min(reader.last()).max(Lsn(first.0.saturating_sub(1)));
        let skipped = start > saved;
        if skipped {
            let mut guard = lock(&store);
            guard.keep_staged()?;
            if wanted.tracks_sync() {
                let target = match guard.sync_mark(partition)? {
                    Some(existing) => start.max(existing),
                    None => start,
                };
                guard.save_sync_mark(partition, target)?;
                wanted.record_initial_sync(partition, target);
            }
        }
        if start != saved {
            lock(&store).save_pinned(partition, start)?;
        }
        wanted.set_pin(partition, start);
        Ok((
            BlobPinFollower {
                app,
                partition,
                partition_rule: PartitionRule::WholeKey,
                store,
                reader,
                pins,
                group: Some(GroupPins {
                    wanted,
                    sync_io: None,
                    blocked: None,
                    records: Vec::new(),
                }),
                commit_horizon: true,
                last_stamp: None,
                at: start,
                saved: start,
                floor: None,
                max: 1024,
                max_blobs: 4096,
                slack: 4096,
                named: Vec::new(),
                blobs: Vec::new(),
                blob_keys: Vec::new(),
                lsns: Vec::new(),
                erased_keys: Vec::new(),
                found: Vec::new(),
            },
            skipped,
        ))
    }

    /// Attaches a lock that serializes `sync-<partition>.lsn` writes in this
    /// follower against removals in the peer copier thread.
    pub fn with_sync_io(mut self, sync_io: Arc<Mutex<()>>) -> Self {
        if let Some(group) = &mut self.group {
            group.sync_io = Some(sync_io);
        }
        self
    }

    /// Sets the partition's [`PartitionRule`] used to extract placement keys
    /// for recording placement-keyed blob pins and releasing them on erasure.
    pub fn with_partition_rule(mut self, rule: PartitionRule) -> Self {
        self.partition_rule = rule;
        self
    }

    /// Raises the partition's horizon from the timestamp of each committed
    /// record pinned (and publishes it as the partition floor), for group
    /// replicas using a shared blob store where backups run no engine.
    pub fn with_commit_horizon(mut self) -> Self {
        self.commit_horizon = true;
        self
    }

    /// How far every named blob has been pinned, saved or not.
    pub fn pinned_to(&self) -> Lsn {
        self.at
    }

    /// Changes the most records and blobs one step takes, and how far the
    /// follower may run ahead of its saved checkpoint.
    pub fn set_limits(&mut self, max: usize, max_blobs: usize, slack: u64) {
        self.max = max.max(1);
        self.max_blobs = max_blobs.max(1);
        self.slack = slack;
    }

    /// Gathers the blobs named by the records from `from`, a whole record
    /// at a time, and returns the last record gathered.
    fn gather(&mut self, from: Lsn) -> Result<Option<Lsn>, EngineError> {
        self.blobs.clear();
        self.blob_keys.clear();
        self.lsns.clear();
        self.erased_keys.clear();
        self.last_stamp = None;
        if let Some(group) = &mut self.group {
            group.records.clear();
        }
        let app = &self.app;
        let partition = self.partition;
        let rule = self.partition_rule;
        let named = &mut self.named;
        let blobs = &mut self.blobs;
        let blob_keys = &mut self.blob_keys;
        let lsns = &mut self.lsns;
        let erased_keys = &mut self.erased_keys;
        let mut records = self.group.as_mut().map(|g| &mut g.records);
        let max_blobs = self.max_blobs;
        let mut last = None;
        let mut last_stamp = None;
        read_records(self.reader.as_mut(), from, self.max, |lsn, payload| {
            // Stop gathering once a blob bound is reached OR immediately after
            // a record that carries an erasure fact, so the erasure's pin
            // release runs before any later record.
            if blobs.len() >= max_blobs || !erased_keys.is_empty() {
                return Ok(());
            }
            let (_, view) = crate::observer::parse_log_record(payload)
                .map_err(|error| EngineError::Record { lsn, error })?;
            let start = blobs.len();
            let mut rec_pk: Option<&[u8]> = None;
            let codec_ctx = CodecCtx::new(partition, view.key, Position { partition, lsn });
            let fact_count = view.fact_count();
            for (idx, bytes) in view.facts().enumerate() {
                let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
                let fact = match app
                    .decode_fact(bytes, &fact_ctx)
                    .map_err(|error| EngineError::Record { lsn, error })?
                {
                    DecodeOutcome::Value(fact) => fact,
                    DecodeOutcome::Erased { by } => {
                        if by.partition != partition || by.lsn <= lsn {
                            return Err(EngineError::Record {
                                lsn,
                                error: CodecError::new(format!(
                                    "invalid erasure position: fact at partition {partition} lsn {} cannot be erased by partition {} lsn {}",
                                    lsn.0, by.partition, by.lsn.0
                                )),
                            });
                        }
                        continue;
                    }
                    _ => {
                        return Err(EngineError::Record {
                            lsn,
                            error: CodecError::new("unsupported decode outcome"),
                        });
                    }
                };
                if let Some(erased_pk) = app.erases(&fact) {
                    erased_keys.push(erased_pk.to_vec());
                }
                named.clear();
                app.blob_refs(&fact, named);
                if !named.is_empty() {
                    let pk = match rec_pk {
                        Some(pk) => pk,
                        None => {
                            let computed = if view.system.is_some() || view.incarnation.is_some() {
                                b"".as_slice()
                            } else {
                                rule.placement_key(view.key)
                                    .map_err(|e| EngineError::Record {
                                        lsn,
                                        error: CodecError::new(e.to_string()),
                                    })?
                            };
                            rec_pk = Some(computed);
                            computed
                        }
                    };
                    for blob in named.drain(..) {
                        blobs.push(blob);
                        blob_keys.push(pk.to_vec());
                        lsns.push(lsn);
                    }
                }
            }
            if let Some(recs) = records.as_deref_mut() {
                recs.push((lsn, view.at, start, blobs.len()));
            }
            last = Some(lsn);
            last_stamp = Some(view.at);
            Ok(())
        })?;
        self.last_stamp = last_stamp;
        Ok(last)
    }

    /// The time an erasure whose record is stamped `stamp` releases its
    /// blobs at: the later of the stamp and the latest time any partition
    /// has published. A blob whose last pin it releases is held at least
    /// until then, so that a sweep leaves it until every fact decided
    /// before the release that may name it has been pinned.
    fn release_time(&self, stamp: Timestamp) -> Timestamp {
        stamp.max(self.pins.latest())
    }

    /// Pins every gathered blob with its record's placement key in one batched
    /// [`BlobStore::pin_batch_for_keys`] call per follower step, grouping
    /// contiguous blobs that share the same placement key.
    fn pin_gathered(&mut self) -> Result<(), EngineError> {
        const STACK_GROUPS: usize = 128;
        self.found.clear();
        if self.blobs.is_empty() {
            return Ok(());
        }
        let mut stack: [(&[u8], &[BlobRef]); STACK_GROUPS] = [(&[], &[]); STACK_GROUPS];
        let mut stack_len = 0usize;
        let mut overflow: Vec<(&[u8], &[BlobRef])> = Vec::new();
        let mut start = 0usize;
        while start < self.blobs.len() {
            let pk = self.blob_keys[start].as_slice();
            let mut end = start + 1;
            while end < self.blobs.len() && self.blob_keys[end].as_slice() == pk {
                end += 1;
            }
            let entry = (pk, &self.blobs[start..end]);
            if !overflow.is_empty() {
                overflow.push(entry);
            } else if stack_len < STACK_GROUPS {
                stack[stack_len] = entry;
                stack_len += 1;
            } else {
                overflow.reserve(stack_len + 16);
                overflow.extend_from_slice(&stack[..stack_len]);
                overflow.push(entry);
            }
            start = end;
        }
        let groups = if overflow.is_empty() {
            &stack[..stack_len]
        } else {
            &overflow
        };
        let mut store = lock(&self.store);
        store.pin_batch_for_keys(self.partition, groups, &mut self.found)?;
        Ok(())
    }

    /// Advances the group pin checkpoint past records removed by a peer
    /// snapshot install, persisting `sync-<partition>.lsn` before updating
    /// `pinned-<partition>.lsn`.
    fn skip_to(&mut self, skipped_to: Lsn) -> Result<(), EngineError> {
        let Some(group) = &mut self.group else {
            return Ok(());
        };
        let sync_io = group.sync_io.clone();
        let wanted = group.wanted.clone();
        {
            let _io = sync_io
                .as_ref()
                .map(|m| m.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
            let mut store = lock(&self.store);
            store.keep_staged()?;
            if wanted.tracks_sync() {
                store.save_sync_mark(self.partition, skipped_to)?;
                wanted.raise_sync(self.partition, skipped_to);
            }
            store.save_pinned(self.partition, skipped_to)?;
        }
        self.at = skipped_to;
        self.saved = skipped_to;
        group.blocked = None;
        wanted.clear_partition(self.partition);
        wanted.set_pin(self.partition, self.at);
        Ok(())
    }

    fn step_group(&mut self) -> Result<bool, EngineError> {
        if let Some(first) = self.reader.first()
            && first > self.at.next()
        {
            self.skip_to(Lsn(first.0 - 1))?;
            return Ok(true);
        }
        let gathered = match self.gather(self.at.next()) {
            Ok(last) => last,
            Err(EngineError::Log(LogError::OutOfRange(_))) => {
                if let Some(first) = self.reader.first()
                    && first > self.at.next()
                {
                    self.skip_to(Lsn(first.0 - 1))?;
                    return Ok(true);
                }
                return Ok(false);
            }
            Err(err) => return Err(err),
        };
        if gathered.is_none() {
            if self.at.0 - self.saved.0 >= self.slack.max(1) {
                lock(&self.store).save_pinned(self.partition, self.at)?;
                self.saved = self.at;
            }
            return Ok(false);
        }
        if !self.blobs.is_empty() {
            self.pin_gathered()?;
            for found in &self.found {
                if *found == BlobPin::Pinned {
                    self.pins.pinned.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let mut advanced_to: Option<(Lsn, Timestamp)> = None;
        let partition = self.partition;
        if let Some(group) = &mut self.group {
            for &(lsn, stamp, start, end) in &group.records {
                let mut confirmed = match group.blocked.take() {
                    Some((blocked_lsn, set)) if blocked_lsn == lsn => set,
                    _ => BTreeSet::new(),
                };
                let mut record_blocked = false;
                for idx in start..end {
                    let blob = self.blobs[idx];
                    match self.found[idx] {
                        BlobPin::Pinned | BlobPin::Kept => {
                            group.wanted.release(partition, &blob);
                        }
                        BlobPin::Missing => {
                            let key = blob_key(&blob);
                            if confirmed.contains(&key) {
                                continue;
                            }
                            match group.wanted.request(partition, blob) {
                                WantOutcome::Absent => {
                                    confirmed.insert(key);
                                }
                                WantOutcome::Pending | WantOutcome::Full => {
                                    record_blocked = true;
                                }
                            }
                        }
                    }
                }
                if record_blocked {
                    group.blocked = Some((lsn, confirmed));
                    break;
                }
                for idx in start..end {
                    if self.found[idx] == BlobPin::Missing {
                        self.pins.note_missing(MissingBlob {
                            partition,
                            lsn,
                            blob: self.blobs[idx],
                        });
                    }
                }
                advanced_to = Some((lsn, stamp));
            }
        }
        if let Some((last_lsn, last_stamp)) = advanced_to {
            let erased_here = !self.erased_keys.is_empty() && Some(last_lsn) == gathered;
            if erased_here {
                let at = self.release_time(last_stamp);
                let mut store = lock(&self.store);
                for pk in &self.erased_keys {
                    store.release_placement_key_at(self.partition, pk, at)?;
                }
            }
            self.at = last_lsn;
            // In a group each replica raises its horizon from the committed
            // record stamp it just pinned and publishes that stamp as its floor
            // so backups need no engine.
            self.pins
                .publish(self.partition, last_lsn.next(), last_stamp);
            self.pins.raise(self.partition, last_stamp);
            if let Some(group) = &self.group {
                group.wanted.set_pin(self.partition, self.at);
            }
            if erased_here || self.at.0 - self.saved.0 >= self.slack.max(1) {
                lock(&self.store).save_pinned(self.partition, self.at)?;
                self.saved = self.at;
            }
            return Ok(true);
        }
        Ok(false)
    }
}

impl<A: App> Follower for BlobPinFollower<A> {
    fn name(&self) -> &str {
        "blob pins"
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        if self.group.is_some() {
            return self.step_group();
        }
        let floor = *self
            .floor
            .get_or_insert_with(|| self.pins.floor(self.partition));
        let last = self.gather(self.at.next())?;
        if let Some(last) = last {
            if !self.blobs.is_empty() {
                self.pin_gathered()?;
                for ((blob, lsn), found) in self.blobs.iter().zip(&self.lsns).zip(&self.found) {
                    match found {
                        BlobPin::Pinned => {
                            self.pins.pinned.fetch_add(1, Ordering::Relaxed);
                        }
                        BlobPin::Kept => {}
                        BlobPin::Missing => self.pins.note_missing(MissingBlob {
                            partition: self.partition,
                            lsn: *lsn,
                            blob: *blob,
                        }),
                    }
                }
            }
            if !self.erased_keys.is_empty() {
                let at = self.release_time(self.last_stamp.unwrap_or(Timestamp(0)));
                let mut store = lock(&self.store);
                for pk in &self.erased_keys {
                    store.release_placement_key_at(self.partition, pk, at)?;
                }
            }
            self.at = last;
        }
        if self.commit_horizon {
            if let Some(stamp) = self.last_stamp {
                self.pins.publish(self.partition, self.at.next(), stamp);
                self.pins.raise(self.partition, stamp);
            }
        } else {
            let (next, at) = floor;
            if self.at.next() >= next {
                self.pins.raise(self.partition, at);
                self.floor = None;
            }
        }
        // Pins are durable when `pin` returns, so the checkpoint is only
        // what a restart starts from and how far the log may be released.
        // It is saved immediately after an erasure release (so a restart does
        // not re-pin pre-erasure blobs after releasing) or once it has fallen
        // far enough behind.
        if (last.is_some() && !self.erased_keys.is_empty())
            || self.at.0 - self.saved.0 >= self.slack.max(1)
        {
            lock(&self.store).save_pinned(self.partition, self.at)?;
            self.saved = self.at;
        }
        Ok(last.is_some())
    }

    fn settled(&self) -> Lsn {
        self.saved
    }

    fn lag_from(&self) -> Lsn {
        self.at
    }

    fn log_last(&self) -> Option<Lsn> {
        Some(self.reader.last())
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        self.reader.held_bytes(from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(byte: u8) -> BlobRef {
        BlobRef {
            hash: [byte; 32],
            len: byte as u64,
        }
    }

    #[test]
    fn the_horizon_is_the_lowest_of_the_partitions_and_never_goes_back() {
        let pins = BlobPins::new(3);
        assert_eq!(pins.horizon(), Timestamp(0));
        pins.raise(0, Timestamp(50));
        pins.raise(1, Timestamp(30));
        assert_eq!(
            pins.horizon(),
            Timestamp(0),
            "partition 2 has pinned nothing"
        );
        pins.raise(2, Timestamp(40));
        assert_eq!(pins.horizon(), Timestamp(30));
        pins.raise(1, Timestamp(10));
        assert_eq!(pins.horizon(), Timestamp(30), "a horizon never goes back");
        pins.raise(1, Timestamp(60));
        assert_eq!(pins.horizon(), Timestamp(40));
    }

    #[test]
    fn a_floor_is_what_was_published_and_the_latest_is_the_highest_time() {
        let pins = BlobPins::new(2);
        assert_eq!(pins.floor(1), (Lsn(0), Timestamp(0)));
        assert_eq!(pins.latest(), Timestamp(0));
        pins.publish(0, Lsn(5), Timestamp(100));
        pins.publish(1, Lsn(9), Timestamp(70));
        assert_eq!(pins.floor(0), (Lsn(5), Timestamp(100)));
        assert_eq!(pins.floor(1), (Lsn(9), Timestamp(70)));
        assert_eq!(pins.latest(), Timestamp(100));
    }

    #[test]
    fn only_the_latest_missing_blobs_are_remembered_but_all_are_counted() {
        let pins = BlobPins::new(1);
        for at in 0..RECENT_MISSING as u64 + 3 {
            pins.note_missing(MissingBlob {
                partition: 0,
                lsn: Lsn(at + 1),
                blob: blob(at as u8),
            });
        }
        assert_eq!(pins.missing(), RECENT_MISSING as u64 + 3);
        let recent = pins.recent_missing();
        assert_eq!(recent.len(), RECENT_MISSING);
        assert_eq!(recent[0].lsn, Lsn(4));
        assert_eq!(
            recent[RECENT_MISSING - 1].lsn,
            Lsn(RECENT_MISSING as u64 + 3)
        );
    }

    #[test]
    fn wanted_enforces_bound_and_ignores_stale_absent_for_unsubmitted_request() {
        let wanted = Wanted::new(2, 2, true);
        let b1 = blob(1);
        let b2 = blob(2);
        let b3 = blob(3);

        assert_eq!(wanted.request(0, b1), WantOutcome::Pending);
        assert_eq!(wanted.request(0, b2), WantOutcome::Pending);
        assert_eq!(wanted.request(0, b3), WantOutcome::Full);
        assert_eq!(wanted.len(), 2);

        // Late Absent arriving before b1 was drained/submitted must not poison it.
        wanted.mark_absent(&b1);
        assert_eq!(wanted.request(0, b1), WantOutcome::Pending);

        let mut drained = Vec::new();
        wanted.drain_unsubmitted(&mut drained);
        assert_eq!(drained.len(), 2);

        // Once submitted, Absent resolves b1 cleanly and release frees capacity.
        wanted.mark_absent(&b1);
        assert_eq!(wanted.request(0, b1), WantOutcome::Absent);
        wanted.release(0, &b1);
        assert_eq!(wanted.len(), 1);
        assert_eq!(wanted.request(1, b3), WantOutcome::Pending);
        wanted.mark_fetched(&b2);
        wanted.release(0, &b2);
        wanted.release(1, &b3);
        assert!(wanted.is_empty());
    }

    #[test]
    fn wanted_does_not_leak_stale_absent_before_prior_partition_drains() {
        let wanted = Wanted::new(2, 4, true);
        let b1 = blob(7);

        // Partition 0 submits round 1 and receives Absent, not yet consumed.
        assert_eq!(wanted.request(0, b1), WantOutcome::Pending);
        let mut drained = Vec::new();
        wanted.drain_unsubmitted(&mut drained);
        assert_eq!(drained, vec![b1]);
        wanted.mark_absent(&b1);
        assert!(wanted.take_resolved());

        // Partition 1 joins while partition 0 still has an unconsumed Absent:
        // partition 1 must trigger a fresh submission instead of seeing Absent.
        assert_eq!(wanted.request(1, b1), WantOutcome::Pending);
        assert!(wanted.has_news());
        drained.clear();
        wanted.drain_unsubmitted(&mut drained);
        assert_eq!(drained, vec![b1]);

        // Partition 0 still drains its round-1 Absent; partition 1 stays Pending.
        assert_eq!(wanted.request(0, b1), WantOutcome::Absent);
        assert_eq!(wanted.request(1, b1), WantOutcome::Pending);
        assert_eq!(wanted.len(), 1);

        // Round 2 finds the body present (uploaded before partition 1 committed).
        wanted.mark_fetched(&b1);
        assert!(wanted.take_resolved());
        wanted.release(1, &b1);
        assert!(wanted.is_empty());

        // Same scenario when round 2 also concludes Absent: partition 1 sees
        // Absent only after its own submitted round finishes.
        assert_eq!(wanted.request(0, b1), WantOutcome::Pending);
        drained.clear();
        wanted.drain_unsubmitted(&mut drained);
        wanted.mark_absent(&b1);
        assert_eq!(wanted.request(1, b1), WantOutcome::Pending);
        assert!(wanted.has_news());
        drained.clear();
        wanted.drain_unsubmitted(&mut drained);
        assert_eq!(drained, vec![b1]);
        assert_eq!(wanted.request(0, b1), WantOutcome::Absent);
        assert_eq!(wanted.request(1, b1), WantOutcome::Pending);
        wanted.mark_absent(&b1);
        assert_eq!(wanted.request(1, b1), WantOutcome::Absent);
        assert!(wanted.is_empty());
    }

    #[test]
    fn wanted_does_not_leak_absent_to_late_joiner_after_drain_unsubmitted() {
        let wanted = Wanted::new(2, 4, true);
        let b1 = blob(9);

        assert_eq!(wanted.request(0, b1), WantOutcome::Pending);
        let mut drained = Vec::new();
        wanted.drain_unsubmitted(&mut drained);
        assert_eq!(drained, vec![b1]);

        // Partition 1 joins while round 1 is already in flight.
        assert_eq!(wanted.request(1, b1), WantOutcome::Pending);
        drained.clear();
        wanted.drain_unsubmitted(&mut drained);
        assert!(drained.is_empty());

        // Round 1 finishes Absent: only partition 0 may observe Absent;
        // partition 1 stays Pending and marks dirty for round 2.
        wanted.mark_absent(&b1);
        assert!(wanted.take_resolved());
        assert!(wanted.has_news());
        assert_eq!(wanted.request(1, b1), WantOutcome::Pending);
        assert_eq!(wanted.request(0, b1), WantOutcome::Absent);

        // Round 2 is dispatched for partition 1 and resolves it cleanly.
        drained.clear();
        wanted.drain_unsubmitted(&mut drained);
        assert_eq!(drained, vec![b1]);
        wanted.mark_absent(&b1);
        assert_eq!(wanted.request(1, b1), WantOutcome::Absent);
        assert!(wanted.is_empty());
    }

    #[test]
    fn wanted_holds_in_flight_slot_across_clear_partition_for_fresh_round() {
        let wanted = Wanted::new(2, 4, true);
        let b1 = blob(11);

        assert_eq!(wanted.request(0, b1), WantOutcome::Pending);
        let mut drained = Vec::new();
        wanted.drain_unsubmitted(&mut drained);
        assert_eq!(drained, vec![b1]);

        // Partition 0 skips via snapshot while round 1 is still in flight.
        wanted.clear_partition(0);
        assert!(wanted.is_empty());

        // Partition 1 requests the same blob before round 1 completes: waits
        // until round 1 ends, ignores round 1's Absent, and launches round 2.
        assert_eq!(wanted.request(1, b1), WantOutcome::Pending);
        assert_eq!(wanted.len(), 1);
        drained.clear();
        wanted.drain_unsubmitted(&mut drained);
        assert!(drained.is_empty());

        wanted.mark_absent(&b1);
        assert!(!wanted.take_resolved());
        assert!(wanted.has_news());
        assert_eq!(wanted.request(1, b1), WantOutcome::Pending);

        drained.clear();
        wanted.drain_unsubmitted(&mut drained);
        assert_eq!(drained, vec![b1]);
        wanted.mark_absent(&b1);
        assert!(wanted.take_resolved());
        assert_eq!(wanted.request(1, b1), WantOutcome::Absent);
        assert!(wanted.is_empty());
    }

    #[test]
    fn retired_partition_does_not_freeze_blob_pin_horizon_and_rejoin_resets_it() {
        let pins = BlobPins::new(2);
        assert!(pins.is_active(0));
        assert!(pins.is_active(1));
        assert_eq!(pins.horizon(), Timestamp(0));

        pins.raise(0, Timestamp(100));
        pins.raise(1, Timestamp(40));
        assert_eq!(pins.horizon(), Timestamp(40));

        // Retiring partition 1 excludes it from the minimum horizon so
        // staged-blob sweeps for partition 0 continue advancing.
        pins.set_active(1, false);
        assert!(!pins.is_active(1));
        assert_eq!(pins.horizon(), Timestamp(100));

        // If all partitions become inactive, horizon fails closed to zero.
        pins.set_active(0, false);
        assert_eq!(pins.horizon(), Timestamp(0));

        // Re-activating partition 0 resets its horizon to zero until its pin
        // follower advances it again.
        pins.set_active(0, true);
        assert!(pins.is_active(0));
        assert_eq!(pins.horizon(), Timestamp(0));
        pins.raise(0, Timestamp(150));
        assert_eq!(pins.horizon(), Timestamp(150));

        // Re-activating partition 1 resets its prior horizon (40) to zero.
        pins.set_active(1, true);
        assert_eq!(pins.horizon(), Timestamp(0));
        pins.raise(1, Timestamp(120));
        assert_eq!(pins.horizon(), Timestamp(120));
    }
}
