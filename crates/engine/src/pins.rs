//! Pinning: keeping every blob a committed fact names, and knowing how far
//! a sweep of staged blobs may go. [`BlobPins`] sets out the rule.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_base::CachePadded;
use zr_core::record::RecordView;
use zr_core::{App, BlobPin, BlobRef, BlobStore, LogError, LogReader, Lsn, PartitionId, Timestamp};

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
#[derive(Default)]
struct Floor {
    /// The position the partition's next record gets.
    next: AtomicU64,
    /// The time the partition stamps its next records with, or later.
    at: AtomicU64,
    /// Every record of the partition stamped before this time has had its
    /// blobs pinned.
    horizon: AtomicU64,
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

    /// The horizon of every partition: in each, every record stamped
    /// before it has had its blobs pinned. A sweep may remove the staged
    /// blobs that expired before it.
    pub fn horizon(&self) -> Timestamp {
        Timestamp(
            self.floors
                .iter()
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WantState {
    Pending { submitted: bool },
    Fetched,
    Absent,
}

struct WantEntry {
    blob: BlobRef,
    state: WantState,
    waiters: BTreeSet<PartitionId>,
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

    /// Registers a blob missing locally on `partition`, returning whether it
    /// is still pending, already confirmed absent by a whole quorum, or
    /// deferred because the table is full.
    pub fn request(&self, partition: PartitionId, blob: BlobRef) -> WantOutcome {
        let key = blob_key(&blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key) {
            match entry.state {
                WantState::Absent => {
                    entry.waiters.remove(&partition);
                    if entry.waiters.is_empty() {
                        entries.remove(&key);
                        self.count.store(entries.len(), Ordering::Release);
                    }
                    return WantOutcome::Absent;
                }
                WantState::Fetched => {
                    // The copier reported it present earlier, yet pinning just
                    // found it absent (for example a late upload swept before
                    // pin ran). Re-ask the copier cleanly.
                    entry.waiters.insert(partition);
                    entry.state = WantState::Pending { submitted: false };
                    self.dirty.store(true, Ordering::Release);
                    return WantOutcome::Pending;
                }
                WantState::Pending { .. } => {
                    entry.waiters.insert(partition);
                    return WantOutcome::Pending;
                }
            }
        }
        if entries.len() >= self.cap {
            return WantOutcome::Full;
        }
        let mut waiters = BTreeSet::new();
        waiters.insert(partition);
        entries.insert(
            key,
            WantEntry {
                blob,
                state: WantState::Pending { submitted: false },
                waiters,
            },
        );
        self.count.store(entries.len(), Ordering::Release);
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
            entry.waiters.remove(&partition);
            if entry.waiters.is_empty() {
                entries.remove(&key);
                self.count.store(entries.len(), Ordering::Release);
            }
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
            entry.waiters.remove(&partition);
            !entry.waiters.is_empty()
        });
        self.count.store(entries.len(), Ordering::Release);
    }

    /// Moves every unsubmitted blob into `out` and marks it submitted to the
    /// copier.
    pub fn drain_unsubmitted(&self, out: &mut Vec<BlobRef>) {
        self.dirty.store(false, Ordering::AcqRel);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in entries.values_mut() {
            if matches!(entry.state, WantState::Pending { submitted: false }) {
                entry.state = WantState::Pending { submitted: true };
                out.push(entry.blob);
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
            && matches!(entry.state, WantState::Pending { submitted: true })
        {
            entry.state = WantState::Pending { submitted: false };
            self.dirty.store(true, Ordering::Release);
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
            entry.state = WantState::Fetched;
            self.resolved.store(true, Ordering::Release);
        }
    }

    /// Records that a quorum of whole replicas confirmed `blob` absent.
    ///
    /// Ignores entries whose current wait has not yet been submitted so a late
    /// `Absent` from an earlier waiter cannot resolve a newer request.
    pub fn mark_absent(&self, blob: &BlobRef) {
        let key = blob_key(blob);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(&key)
            && matches!(entry.state, WantState::Pending { submitted: true })
        {
            entry.state = WantState::Absent;
            self.resolved.store(true, Ordering::Release);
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
    lsns: Vec<Lsn>,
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
            lsns: Vec::new(),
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
                guard.save_sync_mark(partition, start)?;
                wanted.record_initial_sync(partition, start);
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
                lsns: Vec::new(),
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
        self.lsns.clear();
        self.last_stamp = None;
        if let Some(group) = &mut self.group {
            group.records.clear();
        }
        let app = &self.app;
        let named = &mut self.named;
        let blobs = &mut self.blobs;
        let lsns = &mut self.lsns;
        let mut records = self.group.as_mut().map(|g| &mut g.records);
        let max_blobs = self.max_blobs;
        let mut last = None;
        let mut last_stamp = None;
        read_records(self.reader.as_mut(), from, self.max, |lsn, payload| {
            if blobs.len() >= max_blobs {
                return Ok(());
            }
            let view =
                RecordView::parse(payload).map_err(|error| EngineError::Record { lsn, error })?;
            let start = blobs.len();
            for bytes in view.facts() {
                let fact = app
                    .decode_fact(bytes)
                    .map_err(|error| EngineError::Record { lsn, error })?;
                named.clear();
                app.blob_refs(&fact, named);
                for blob in named.drain(..) {
                    blobs.push(blob);
                    lsns.push(lsn);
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
            self.found.clear();
            lock(&self.store).pin(&self.blobs, &mut self.found)?;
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
            if self.at.0 - self.saved.0 >= self.slack.max(1) {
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
                self.found.clear();
                lock(&self.store).pin(&self.blobs, &mut self.found)?;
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
        // It is saved once it has fallen far enough behind.
        if self.at.0 - self.saved.0 >= self.slack.max(1) {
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
}
