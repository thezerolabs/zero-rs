//! Followers: everything that reads the log behind the partition core.
//!
//! A follower runs on another thread and only ever sees durable records,
//! because that is all a log reader gives out. There are three here: a
//! replica that rebuilds the partition's state to take snapshots, a view
//! follower that feeds a projection into a view store, and a sink follower
//! that delivers records downstream. The fourth, which pins the blobs facts
//! name, is in its own module.
//!
//! Each does a bounded amount of work per step and reports how far it has
//! got, so one thread can run several in turn and the log can be released up
//! to the slowest of them.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use zr_core::{
    App, CodecCtx, CodecError, Committed, DecodeOutcome, LogError, LogReader, Lsn, Nanos,
    PartitionId, Position, Projection, Refusal, Sink, SinkEvent, SnapshotStore, StoreError,
    Submitted, ViewBatch, ViewRead, ViewReader, ViewStore,
};
use zr_io::Dir;

use crate::error::EngineError;
use crate::part::Core;

/// Something that follows the log.
pub trait Follower: Send {
    /// A name for logs and metrics.
    fn name(&self) -> &str;

    /// Does a bounded amount of work. Returns whether it did any.
    ///
    /// After an error the follower has kept its place and the step can be
    /// tried again.
    fn step(&mut self) -> Result<bool, EngineError>;

    /// The last position this follower will never need to read again. The
    /// log may be released up to here as far as this follower is concerned.
    fn settled(&self) -> Lsn;

    /// The position from which lag behind the end of the log is measured.
    ///
    /// Defaults to [`Follower::settled`]. A follower whose durable release
    /// point stays behind what it has already applied (such as the snapshot
    /// replica, which holds the log from the snapshot before the newest, or
    /// a view that skips empty checkpoints while nothing is in flight)
    /// returns how far it has progressed instead.
    fn lag_from(&self) -> Lsn {
        self.settled()
    }

    /// The last durable position visible to this follower's reader, or
    /// `None` if unavailable.
    fn log_last(&self) -> Option<Lsn> {
        None
    }

    /// The bytes of log storage holding durable records at or after `from`,
    /// from this follower's reader, or `None` if unavailable.
    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        let _ = from;
        None
    }

    /// Marks a follower whose lag passed its configured byte cap so that it
    /// stops holding the log back and reports failure until rebuilt or
    /// dropped.
    ///
    /// Followers without a lag cap ignore this.
    fn cut(&mut self) {}

    /// Whether this follower was cut by [`Follower::cut`] and no longer
    /// holds the log back.
    fn is_cut(&self) -> bool {
        false
    }

    /// Tells this follower the newest durable snapshot position on this node
    /// for its partition ([`Lsn::ZERO`] when none is available).
    fn set_snapshot(&mut self, lsn: Lsn) {
        let _ = lsn;
    }

    /// Whether the follower driver may skip stepping this follower and omit
    /// it from error retry wake-ups until its state, driver time, or log
    /// start changes.
    ///
    /// Defaults to [`Follower::is_cut`].
    fn is_dormant(&self) -> bool {
        self.is_cut()
    }

    /// If this follower is permanently out of service for this run (for
    /// example a disk view marked damaged or started behind the start of the
    /// log), returns the text explaining why.
    ///
    /// Drivers skip out-of-service followers without counting them as failed,
    /// exclude their own [`Follower::settled`] position from log release, and
    /// report the text in health. The default returns `None`.
    fn out_of_service(&self) -> Option<String> {
        None
    }

    /// The checkpoint position of this follower's newest complete backup that
    /// pins the log up to the runtime's configured pin bound, or `None` when
    /// none exists.
    ///
    /// Still reported while [`Follower::out_of_service`] is `Some` so an
    /// existing backup keeps pinning the log until superseded or dropped. The
    /// default returns `None`.
    fn pin(&self) -> Option<Lsn> {
        None
    }

    /// Cumulative durable count of damage marks removed offline from this
    /// follower's store after a clean whole-view check.
    ///
    /// The default returns `0`.
    fn marks_cleared(&self) -> u64 {
        0
    }

    /// How long until a paused leader-only follower next polls
    /// [`Sink::position`], if a poll is scheduled and not yet due.
    fn poll_in(&self) -> Option<Duration> {
        None
    }

    /// Whether work this follower handed over is still on its way, such as
    /// a write of its view in flight: a later step takes it in, whether or
    /// not the log grows. A step that only finds such work unfinished did
    /// nothing, and says so. The thread that runs the follower waits for it
    /// with [`Follower::wait`] when it has nothing else to do.
    ///
    /// The default is false.
    fn in_flight(&self) -> bool {
        false
    }

    /// Waits, for `timeout` at most, until the work in flight may have
    /// landed, and is woken sooner by whatever wakes the thread when it
    /// rests. It may return early, and says nothing of the outcome: the next
    /// step takes it in. Called only on the thread that steps the follower.
    ///
    /// The default returns at once: nothing is in flight.
    fn wait(&mut self, timeout: Duration) {
        let _ = timeout;
    }
}

/// Runs `visit` over up to `max` records from `from`, carrying an engine
/// error out through the log's visitor. Returns the position after the
/// last record visited.
///
/// A read that the log fails after `visit` took records returns where it
/// got to, as a read that ended there would. The caller keeps what it
/// took, and its next read starts where the log failed and meets the
/// failure with nothing before it, so a follower takes every record before
/// damage in the log and stops at the damage, not at the start of the read
/// that met it. The log visits a record whole or not at all, and the
/// wal's reader visits the records of a batch only once the whole batch
/// has passed its checks. An error of `visit` fails the read whatever it
/// took before: `visit` may hold part of the record it failed on.
pub(crate) fn read_records(
    reader: &mut dyn LogReader,
    from: Lsn,
    max: usize,
    mut visit: impl FnMut(Lsn, &[u8]) -> Result<(), EngineError>,
) -> Result<Lsn, EngineError> {
    let mut failed = None;
    let mut reached = from;
    let read = reader.read(from, max, &mut |lsn, payload| match visit(lsn, payload) {
        Ok(()) => {
            reached = lsn.next();
            Ok(())
        }
        Err(e) => {
            let detail = e.to_string();
            failed = Some(e);
            Err(LogError::Corrupt { lsn, detail })
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    match read {
        Ok(next) => Ok(next),
        Err(_) if reached > from => Ok(reached),
        Err(e) => Err(e.into()),
    }
}

/// The largest snapshot buffer a replica keeps for its next snapshot. A
/// larger one is released once its snapshot is saved: kept, it would hold
/// another copy of the partition's state, up to twice its size, for as long
/// as the follower runs, and allocating it again costs little beside
/// serialising and syncing that many bytes.
const KEEP_BUF: usize = 1 << 20;

/// A second copy of a partition's state, kept up to date from the log on a
/// follower thread and saved as a snapshot every so often.
///
/// The partition core never stops for a snapshot: this copy is the one that
/// is serialised.
pub struct Replica<A: App> {
    core: Core<A>,
    reader: Box<dyn LogReader>,
    store: Box<dyn SnapshotStore>,
    every: u64,
    max: usize,
    /// The position of the newest snapshot saved or restored from.
    newest: Lsn,
    /// The position the log is kept from: that of the last snapshot before
    /// the newest one that the store read back whole when it was asked
    /// ([`SnapshotStore::check`]).
    older: Lsn,
    /// What the store answered when it was asked whether the snapshot at
    /// `newest` reads back whole, once it has been asked. The next save
    /// moves `older` up to `newest` only if it does.
    whole: Option<bool>,
    /// Kept for the next snapshot while it holds at most [`KEEP_BUF`]
    /// bytes.
    buf: Vec<u8>,
    unsupported: bool,
    /// Whether the system records the copy applies are kept
    /// ([`Replica::watch_system`]).
    watching: bool,
    /// Whether the copy started afresh since the system records were last
    /// taken ([`Replica::take_system`]).
    rebuilt: bool,
    /// Number of stale local snapshots or checkpoints discarded because their
    /// `(incarnation, applied)` position fell past a closed incarnation
    /// boundary.
    discarded_snapshots: u64,
    /// Optional companion directory and spill threshold for persisting
    /// `pending_erasures.bin` beside each saved snapshot.
    pending_dir: Option<(Arc<dyn Dir>, usize)>,
    /// When `true`, `pending_erasures.bin` is only written once at least one
    /// pending erasure exists or an existing companion file must be updated.
    lazy_pending_dir: bool,
}

impl<A: App> Replica<A> {
    /// A replica starting from `core`, which must hold what the partition
    /// was opened from: a restored snapshot, or an empty partition.
    ///
    /// A snapshot is saved once `every` records have been applied since the
    /// last one, and a replica that is behind does not read past that point
    /// before it has tried to save it. Zero means never, except through
    /// [`Replica::save`].
    pub fn new(
        core: Core<A>,
        reader: Box<dyn LogReader>,
        store: Box<dyn SnapshotStore>,
        every: u64,
    ) -> Replica<A> {
        let at = core.applied();
        Replica {
            core,
            reader,
            store,
            every,
            max: 1024,
            newest: at,
            // Where the snapshot before this one was taken is not known
            // here, so nothing is released until this replica has saved a
            // snapshot of its own.
            older: Lsn::ZERO,
            whole: None,
            buf: Vec::new(),
            unsupported: false,
            watching: false,
            rebuilt: false,
            discarded_snapshots: 0,
            pending_dir: None,
            lazy_pending_dir: false,
        }
    }

    /// Configures a directory and spill threshold for atomically persisting
    /// `pending_erasures.bin` beside every checkpoint saved by [`Replica::save`]
    /// and reloading it on [`Replica::rebuild`].
    pub fn with_pending_dir(
        mut self,
        dir: Arc<dyn Dir>,
        spill_threshold_bytes: usize,
    ) -> Replica<A> {
        self.core
            .set_pending_dir(Arc::clone(&dir), spill_threshold_bytes);
        self.pending_dir = Some((dir, spill_threshold_bytes));
        self.lazy_pending_dir = false;
        self
    }

    /// Like [`Replica::with_pending_dir`], except `pending_erasures.bin` is
    /// written only when pending erasures are non-empty or a companion file
    /// already exists in `dir`.
    #[doc(hidden)]
    pub fn with_lazy_pending_dir(
        mut self,
        dir: Arc<dyn Dir>,
        spill_threshold_bytes: usize,
    ) -> Replica<A> {
        self.core
            .set_pending_dir(Arc::clone(&dir), spill_threshold_bytes);
        self.pending_dir = Some((dir, spill_threshold_bytes));
        self.lazy_pending_dir = true;
        self
    }

    /// Configures whether encountering a [`zr_core::DecodeOutcome::Erased`]
    /// fact during replay halts cleanly before advancing `applied` and records
    /// [`Replica::erased_barrier`] so a live group member installs a peer
    /// snapshot `>= q` (Rule 6).
    pub fn set_stop_on_erased_fact(&mut self, stop: bool) {
        self.core.set_stop_on_erased_fact(stop);
    }

    /// Minimum peer snapshot LSN `q` required when replay halted on an erased
    /// pre-`q` fact under [`Replica::set_stop_on_erased_fact`].
    pub fn erased_barrier(&self) -> Option<Lsn> {
        self.core.erased_barrier()
    }

    /// Keeps, from now on, each system record the copy applies, to be taken
    /// with [`Replica::take_system`]. What it held before is in
    /// [`Replica::core`].
    pub fn watch_system(&mut self) {
        self.watching = true;
        self.core.watch_system();
    }

    /// The system records the copy applied since the last call, in the
    /// order of the log, after [`Replica::watch_system`]; and whether the
    /// copy started afresh since ([`Replica::rebuild`]), when what its
    /// system table holds ([`Replica::core`]) replaces whatever was taken
    /// before, and the records follow it.
    pub fn take_system(&mut self) -> (bool, Vec<crate::system::SystemApplied>) {
        (std::mem::take(&mut self.rebuilt), self.core.take_system())
    }

    /// The copy of the partition.
    pub fn core(&self) -> &Core<A> {
        &self.core
    }

    /// The position of the newest snapshot.
    pub fn newest(&self) -> Lsn {
        self.newest
    }

    /// The position of the fallback snapshot before [`Replica::newest`], or
    /// `Lsn::ZERO` when at most one snapshot exists.
    pub fn older(&self) -> Lsn {
        self.older
    }

    /// The oldest log position this replica could still need to replay from
    /// its retained checkpoints (`older` once two snapshots exist, otherwise
    /// `newest`, or `Lsn::ZERO` when no snapshot exists).
    pub fn replay_floor(&self) -> Lsn {
        if self.older > Lsn::ZERO {
            self.older
        } else {
            self.newest
        }
    }

    /// Whether the application turned out not to support snapshots. Such a
    /// replica does nothing useful and can be dropped.
    pub fn is_unsupported(&self) -> bool {
        self.unsupported
    }

    /// The number of stale snapshots discarded by
    /// [`Replica::discard_if_past_boundary`].
    pub fn discarded_snapshots(&self) -> u64 {
        self.discarded_snapshots
    }

    /// Checks this standby's applied state against `chosen_boundaries`
    /// `(j, H_j, T)`. If this standby stands past a closed incarnation's kept
    /// boundary or carries a divergent closed boundary, resets its in-memory
    /// core to empty (ready to be seeded again from the current leader's
    /// snapshot or log), increments [`Replica::discarded_snapshots`], and
    /// returns the [`Refusal`] (`PositionLost`) describing the discarded
    /// incarnation and kept boundary.
    pub fn discard_if_past_boundary(
        &mut self,
        chosen_boundaries: &[(u32, Lsn, u64)],
    ) -> Option<Refusal> {
        let refusal = self.core.check_snapshot_against(chosen_boundaries).err()?;
        self.core = self.core.emptied();
        if self.watching {
            self.core.watch_system();
        }
        self.rebuilt = true;
        self.newest = Lsn::ZERO;
        self.older = Lsn::ZERO;
        self.whole = None;
        self.discarded_snapshots = self.discarded_snapshots.saturating_add(1);
        Some(refusal)
    }

    /// Whether the application panicked while it applied a record to the
    /// copy ([`Core::is_poisoned`]). Such a copy is not stepped, saved or
    /// copied from again: [`Replica::rebuild`] starts it afresh.
    pub fn is_poisoned(&self) -> bool {
        self.core.is_poisoned()
    }

    /// Restores a copy from a snapshot taken at `lsn`, reusing this copy's
    /// table store when `lsn` is past it so reader memory accounting stays
    /// exact across a peer snapshot install.
    ///
    /// **Not stable.**
    #[doc(hidden)]
    pub fn restore_core(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<Core<A>, EngineError> {
        self.core.restore_replacing(lsn, bytes)
    }

    /// Starts the copy afresh from the newest snapshot in its store, or from
    /// an empty partition if the store has none, and lets it read the log on
    /// from there. For a copy that is poisoned: what a restart would do with
    /// it, without the restart (DX11211). On an error the copy is as it was.
    pub fn rebuild(&mut self) -> Result<(), EngineError> {
        let mut core = match self.store.latest()? {
            Some((lsn, bytes)) => self.core.restored(lsn, &bytes)?,
            None => self.core.emptied(),
        };
        if let Some((dir, threshold)) = &self.pending_dir {
            let should_load = !self.lazy_pending_dir
                || dir
                    .exists(crate::erasure::PENDING_ERASURES_FILE)
                    .map_err(|e| EngineError::Store(StoreError::Io(e)))?;
            if should_load {
                core.load_pending_erasures(Arc::clone(dir), *threshold)?;
            } else {
                core.set_pending_dir(Arc::clone(dir), *threshold);
            }
        }
        self.core = core;
        if self.watching {
            self.core.watch_system();
            self.rebuilt = true;
        }
        self.newest = self.core.applied();
        self.whole = None;
        if self.older >= self.newest {
            // The snapshot it starts from is not the one it knew as its
            // newest, so where the one before it was taken is not known
            // either. Nothing is released until it has saved one itself.
            self.older = Lsn::ZERO;
        }
        Ok(())
    }

    /// Saves a snapshot of the copy as it stands. Returns false if there is
    /// nothing new to save or the application does not support snapshots.
    /// A poisoned copy ([`Replica::is_poisoned`]) is never saved.
    ///
    /// The snapshot that was the newest until now becomes the one the log
    /// is kept from, so the store reads it back first
    /// ([`SnapshotStore::check`]), once for each snapshot, on the thread
    /// that calls this. If it no longer reads back whole, the new snapshot
    /// is saved all the same, and the log stays kept from where it was: from
    /// the last snapshot that did read back. If the store cannot tell,
    /// nothing is saved and that error is returned; the next call asks
    /// again (DX11704).
    pub fn save(&mut self) -> Result<bool, EngineError> {
        if self.core.is_poisoned() {
            return Err(EngineError::Poisoned);
        }
        if self.unsupported || self.core.applied() == self.newest {
            return Ok(false);
        }
        let taken = self.core.snapshot(&mut self.buf);
        if !taken {
            if self.buf.capacity() > KEEP_BUF {
                self.buf = Vec::new();
            }
            self.unsupported = true;
            return Ok(false);
        }
        // The check comes before staging pending erasures or saving the
        // snapshot: a snapshot that fails it no longer counts in its store,
        // which would otherwise remove the one before it to make room for the
        // new one, and an error here must leave any prior pending-erasures
        // companion file untouched.
        let whole = match self.newest_is_whole() {
            Ok(whole) => whole,
            Err(err) => {
                if self.buf.capacity() > KEEP_BUF {
                    self.buf = Vec::new();
                }
                return Err(err.into());
            }
        };
        let should_persist_pending = match &self.pending_dir {
            Some((dir, _)) => {
                if !self.lazy_pending_dir || !self.core.pending_erasures().is_empty() {
                    true
                } else {
                    match dir.exists(crate::erasure::PENDING_ERASURES_FILE) {
                        Ok(exists) => exists,
                        Err(err) => {
                            if self.buf.capacity() > KEEP_BUF {
                                self.buf = Vec::new();
                            }
                            return Err(EngineError::Store(StoreError::Io(err)));
                        }
                    }
                }
            }
            None => false,
        };
        let staged_count = if should_persist_pending && let Some((dir, _)) = &self.pending_dir {
            match self.core.stage_pending_erasures(&**dir) {
                Ok(count) => Some(count),
                Err(err) => {
                    if self.buf.capacity() > KEEP_BUF {
                        self.buf = Vec::new();
                    }
                    return Err(err);
                }
            }
        } else {
            None
        };
        let saved = self.store.save(self.core.applied(), &self.buf);
        if self.buf.capacity() > KEEP_BUF {
            self.buf = Vec::new();
        }
        if let Err(err) = saved {
            if should_persist_pending && let Some((dir, _)) = &self.pending_dir {
                crate::erasure::PendingErasures::discard_staged_companion(&**dir);
            }
            return Err(err.into());
        }
        if let (Some((dir, _)), Some(count)) = (&self.pending_dir, staged_count) {
            self.core.commit_pending_erasures(&**dir, count)?;
        }
        // Only now, with the new snapshot durable, does the log's start
        // move: until then the one at `older` is still the one to fall back
        // on.
        if whole {
            self.older = self.newest;
        }
        self.newest = self.core.applied();
        self.whole = None;
        if self.core.last_erasure_lsn() > self.older {
            let _ = self.settle_newest()?;
        }
        Ok(true)
    }

    /// Whether the snapshot at `newest` reads back whole. The store is asked
    /// once: a save that failed and is tried again does not read the
    /// snapshot a second time.
    fn newest_is_whole(&mut self) -> Result<bool, StoreError> {
        if let Some(whole) = self.whole {
            return Ok(whole);
        }
        // A copy that started from an empty partition has no snapshot yet,
        // and nothing is released up to the start of the log.
        let whole = self.newest == Lsn::ZERO || self.store.check(self.newest)?;
        self.whole = Some(whole);
        Ok(whole)
    }

    /// Tells the replica that the snapshot before the one it started from,
    /// taken at `older`, is kept too, so that the log up to it can be let go
    /// before this replica has saved a snapshot of its own.
    ///
    /// The store reads that snapshot back first ([`SnapshotStore::check`]).
    /// Returns whether the replica took it: false for one that no longer
    /// reads back whole, and for a position at or past the newest snapshot,
    /// which is ignored and not read. On an error nothing has changed.
    pub fn set_older(&mut self, older: Lsn) -> Result<bool, EngineError> {
        if older >= self.newest || !self.store.check(older)? {
            return Ok(false);
        }
        self.older = older;
        Ok(true)
    }

    /// Verifies that the newest durable snapshot reads back whole via
    /// [`SnapshotStore::check`] and advances [`settled`](Follower::settled) to
    /// `newest` so a post-erasure checkpoint can immediately advance the
    /// partition's replay floor past `q` even on an idle partition.
    pub fn settle_newest(&mut self) -> Result<bool, EngineError> {
        if self.newest == Lsn::ZERO || self.older >= self.newest {
            return Ok(false);
        }
        if !self.newest_is_whole()? {
            return Ok(false);
        }
        self.older = self.newest;
        Ok(true)
    }

    /// Whether `every` records have been applied since the newest snapshot.
    fn due(&self) -> bool {
        self.every > 0 && !self.unsupported && self.core.applied().0 - self.newest.0 >= self.every
    }

    /// The most records one step reads: no further than the position where
    /// the next snapshot falls due. However far behind the log it is, the
    /// replica saves a snapshot every `every` records, so the log it keeps
    /// behind its newest two snapshots holds no more than two stretches of
    /// `every` records. A replica whose save failed there reads on: it
    /// follows the log whether or not its snapshots can be saved.
    fn limit(&self) -> usize {
        if self.every == 0 || self.unsupported {
            return self.max;
        }
        let left = self
            .newest
            .0
            .saturating_add(self.every)
            .saturating_sub(self.core.applied().0);
        match usize::try_from(left) {
            Ok(0) | Err(_) => self.max,
            Ok(left) => left.min(self.max),
        }
    }

    /// The position of the first record the log still holds, if its reader
    /// can tell.
    pub fn first(&self) -> Option<Lsn> {
        self.reader.first()
    }

    /// The last durable position visible to this replica's reader.
    pub fn last(&self) -> Lsn {
        self.reader.last()
    }

    /// Lets the log drop what neither this replica nor a follower settled at
    /// `others` still needs.
    ///
    /// The log is kept from the snapshot before the newest one, so that if
    /// the newest turns out to be damaged the one before it can still be
    /// brought up to date. If that one did not read back whole when it was
    /// checked, the log is kept from the last one that did.
    pub fn release(&mut self, others: Lsn) -> Result<(), EngineError> {
        let upto = self.older.min(others);
        if upto > Lsn::ZERO {
            self.reader.release_before(upto.next())?;
        }
        Ok(())
    }
}

impl<A: App> Follower for Replica<A> {
    fn name(&self) -> &str {
        "snapshots"
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        if self.core.erased_barrier().is_some() {
            return Ok(false);
        }
        let from = self.core.applied().next();
        let limit = self.limit();
        let core = &mut self.core;
        let mut failed = None;
        let mut stopped = false;
        let mut reached = from;
        let read = self.reader.read(from, limit, &mut |lsn, payload| match core
            .apply_record(lsn, payload)
        {
            Ok(()) => {
                if core.erased_barrier().is_some() {
                    stopped = true;
                    Err(LogError::Stopped)
                } else {
                    reached = lsn.next();
                    Ok(())
                }
            }
            Err(e) => {
                let detail = e.to_string();
                failed = Some(e);
                Err(LogError::Corrupt { lsn, detail })
            }
        });
        if let Some(e) = failed {
            return Err(e);
        }
        let next = if stopped {
            reached
        } else {
            match read {
                Ok(next) => next,
                Err(_) if reached > from => reached,
                Err(e) => return Err(e.into()),
            }
        };
        let mut progress = next != from;
        if self.due() || (!self.unsupported && self.core.last_erasure_lsn() > self.newest) {
            progress |= self.save()?;
        }
        Ok(progress)
    }

    fn settled(&self) -> Lsn {
        self.older
    }

    fn lag_from(&self) -> Lsn {
        self.core.applied()
    }

    fn log_last(&self) -> Option<Lsn> {
        Some(self.reader.last())
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        self.reader.held_bytes(from)
    }
}

/// A view store shared between the follower that writes it and the callers
/// that read it.
///
/// The follower commits to the store under a lock. Reads go through the
/// store's [`ViewStore::reader`] when it has one, so they do not wait for
/// the follower's writes and syncs. A store without one is read under the
/// follower's lock.
#[derive(Clone)]
pub struct SharedView {
    store: Arc<Mutex<Box<dyn ViewStore>>>,
    reader: Option<Arc<dyn ViewReader>>,
}

impl SharedView {
    /// Shares `store` between its follower and its readers.
    pub fn new(store: Box<dyn ViewStore>) -> SharedView {
        let reader = store.reader();
        SharedView {
            store: Arc::new(Mutex::new(store)),
            reader,
        }
    }
}

fn lock(view: &SharedView) -> MutexGuard<'_, Box<dyn ViewStore>> {
    view.store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Feeds a projection from the log into a view store.
///
/// The view's checkpoint is written in the same write as the changes it
/// covers, so after a crash the follower resumes exactly where the view
/// left off: no fact's changes are committed twice, and none is skipped.
///
/// Each fact is projected once, unless something fails, something else
/// commits to the view, or the store does not count its commits. A step
/// that fails, by a read of the log or of the view, an error of the
/// projection or a commit, or that panics, keeps none of its changes, and
/// the next step projects again the records it was given; a follower made
/// anew, after a restart, projects every fact after the view's checkpoint.
/// What else commits to the view, the follower sees through the store's
/// count of commits ([`ViewStore::commit_count`]), as set out below. A
/// store that gives no count shows none of it, so it needs this follower
/// as its only writer; and over such a store a record the bound of a step
/// leaves out is projected again in the next step, since nothing shows
/// that the view is still as the step left it.
///
/// The changes of many facts go to the store in one batch. They count in
/// the order of the facts: a key that one fact removes and a later fact
/// puts back is kept.
///
/// The projection is given each fact through [`Projection::project_read`],
/// with the view as it stands after every fact before it: the changes of
/// the facts before it in its record and those the step has gathered from
/// the records before, over the store as committed. A read that fails
/// fails the step as an error of the log does, whether or not the
/// projection passed the error on: the step's changes are dropped, the
/// follower keeps its place, and the next step is given the same records.
///
/// A step reads the store's count of commits as it begins, and hands its
/// batch over only if the count is still that one
/// ([`ViewStore::submit_if_count`]), which the store compares under its
/// commit's own lock. If something else committed to the view in between,
/// the step's changes may rest on what the view no longer holds: the step
/// hands nothing over, drops the record it left out at the bound, if any,
/// and returns, and the follower begins again from the store's checkpoint,
/// over the view as it then is, once its batches in flight are durable.
/// What else commits between two steps, the next step reads.
///
/// A step hands its batch over without waiting for it to be durable
/// ([`ViewStore::submit`]): a store that writes in the background takes
/// it and writes it while the follower goes on. The batches taken and not
/// yet durable are in flight. The follower's checkpoint
/// ([`Follower::settled`]) moves only once the store says a batch is
/// durable and applied ([`ViewStore::poll_durable`]), and the next step
/// reads the view as the batches in flight leave it: the follower keeps a
/// copy of each, sorted by key, and a read looks in them, the newest
/// first, before the store. A store that is durable as soon as it takes a
/// batch costs no copy: until the follower sees a batch stay in flight
/// past the step that handed it over, it copies none, and a step that
/// finds an uncopied batch still in flight waits for it. A store that is
/// full gives the batch back ([`Submitted::Full`]): the follower holds it,
/// reads no more of the log, and hands it over again at the same count.
/// A storage failure stops the store, and the follower goes back to what
/// is durable: the batches in flight are dropped, and the records they
/// held are projected again once the store can be written again.
///
/// A step takes at most 1,024 records, whose changes come to at most
/// 4 MiB and at most 2,048 puts and removals, and a record whose changes
/// alone pass either goes in a step of its own. A record that would take a
/// step past either is left to the next step. That step takes the changes
/// the record was projected to as they are, since they were made against
/// the view the step before handed over, if the count it begins with is
/// the one the follower's last batch taken left: the count that batch was
/// taken at, and one more for the batch itself. If the count moved,
/// something else committed to the view in between, whatever its
/// checkpoint says; and if the store gives no count, nothing shows that
/// nothing did. Either way the step projects the record again, against the
/// view as it then is. A step's checkpoint is the last record it took.
///
/// A follower far behind the log, by 16,384 records or more past the step
/// it hands over, tells the store it is catching up
/// ([`ViewStore::set_catching_up`]), once it copies the batches it hands
/// over: a store that writes in the background may then hold them back and
/// write them in fewer, larger groups, each with one sync. It tells the
/// store it is not once fewer than 1,024 records are left past its step,
/// once a step finds nothing to read, and before a step waits for its
/// batches in flight to be durable, so that the batches held back go out.
pub struct ViewFollower<A: App> {
    app: Arc<A>,
    partition: PartitionId,
    name: String,
    projection: Box<dyn Projection<A>>,
    store: SharedView,
    reader: Box<dyn LogReader>,
    /// How far the projection has read.
    at: Lsn,
    /// The checkpoint in the store that is durable, as far as the follower
    /// has handed it over: never past `at`.
    stored: Lsn,
    /// The store's count of commits as this follower's last batch taken
    /// left it, one more than the count that batch was taken at, or as it
    /// was when the follower was made if no batch has been taken since:
    /// none if the store does not count them. After a step whose batch was
    /// not taken it is left as it was, and no record is held.
    commits: Option<u64>,
    /// The changes of one fact.
    fact: ViewBatch,
    /// The changes of the record being projected, in the order the facts
    /// asked for them: a value to put, or none to remove the key. They join
    /// `changes` once the record is taken. Between steps they are those of
    /// the record in `held`, if any.
    record: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// The record the last step left out at the bound, the bytes of its
    /// changes and how many there are, which wait in `record`: the next
    /// step takes them as they are, without projecting the record again,
    /// if the store's count of commits is still `commits` as that step
    /// begins.
    held: Option<(Lsn, usize, usize)>,
    /// The last change to each key in the records taken so far: a value to
    /// put, or none to remove the key.
    changes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// The batches the store has taken and not yet said are durable, the
    /// oldest first.
    flights: VecDeque<Flight>,
    /// The batch the store gave back, full, if any: it is handed over again
    /// before anything more is read.
    refused: Option<Refused>,
    /// Copies of batches no longer in flight, kept for their room.
    spare: Vec<Flight>,
    /// Whether the batches handed over are copied: once a batch has stayed
    /// in flight past the step that handed it over.
    copy: bool,
    /// Whether something else committed to the view while batches of this
    /// follower were in flight: once they are durable, the follower begins
    /// again from the store's checkpoint.
    draining: bool,
    /// The most records a step takes.
    max: usize,
    /// The most bytes of changes a step takes. They are counted as the
    /// facts ask for them, as the map view counts a batch: 8 bytes and the
    /// key and the value for a put, 4 bytes and the key for a removal, and
    /// a key changed twice counts twice, so the batch the store is given is
    /// no larger. A record that would take a step past this is left to the
    /// next step, unless it is the step's first: a record whose changes
    /// alone pass this is handed over all the same, in a step of its own.
    max_bytes: usize,
    /// The most puts and removals a step takes, counted as `max_bytes`
    /// counts bytes. It bounds the work of the store for one batch: a store
    /// applies a batch whole, after its write.
    max_changes: usize,
    /// The most records the next step takes, the record carried over from
    /// the last step among them: `max`, or, after a step that stopped at
    /// `max_bytes` or `max_changes`, twice the records that step took, since
    /// a step passes over the records it reads past the bound and the next
    /// reads them again. It doubles after each step that does not stop at
    /// the bound, back up to `max`.
    limit: usize,
    /// How far the projection may run ahead of the stored checkpoint when
    /// the records it reads change nothing in the view.
    slack: u64,
    /// What the store was last told of whether this follower is catching
    /// up: none until it is first told, so that what another follower told
    /// the same store is not taken for this one's.
    catching_up: Option<bool>,
    /// Remaining owed background maintenance bytes returned by the last
    /// `ViewStore::step` call, reset to `0` when a batch is taken.
    last_owed: u64,
}

/// How many records past a step a view follower must find in the log to
/// tell its store it is catching up.
const FAR_BEHIND: u64 = 16_384;

/// A batch the store has taken and not yet said is durable, as the steps
/// after it read it: its changes, sorted by key, in one buffer.
#[derive(Default)]
struct Flight {
    /// The checkpoint it was handed over with.
    checkpoint: Lsn,
    /// Whether its changes were copied. A batch that is not is never read:
    /// a step waits until it is durable.
    copied: bool,
    /// Each key and its value, one after another.
    bytes: Vec<u8>,
    /// For each change, in key order: where its key begins in `bytes`,
    /// where it ends and its value begins, and where the value ends, or
    /// none for a removal.
    index: Vec<(usize, usize, Option<usize>)>,
}

impl Flight {
    /// Empties it, for a batch handed over at `checkpoint`.
    fn reset(&mut self, checkpoint: Lsn, copied: bool) {
        self.checkpoint = checkpoint;
        self.copied = copied;
        self.bytes.clear();
        self.index.clear();
    }

    /// Adds a change to a key after every key it holds.
    fn push(&mut self, key: &[u8], change: Option<&[u8]>) {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(key);
        let key_end = self.bytes.len();
        let end = change.map(|value| {
            self.bytes.extend_from_slice(value);
            self.bytes.len()
        });
        self.index.push((start, key_end, end));
    }

    /// The change to `key`, if the batch makes one: a value to put, or none
    /// for a removal.
    fn get(&self, key: &[u8]) -> Option<Option<&[u8]>> {
        let at = self
            .index
            .binary_search_by(|&(start, key_end, _)| self.bytes[start..key_end].cmp(key))
            .ok()?;
        let (_, key_end, end) = self.index[at];
        Some(end.map(|end| &self.bytes[key_end..end]))
    }
}

/// A batch the store gave back, to be handed over again.
struct Refused {
    batch: ViewBatch,
    flight: Flight,
    /// The count of commits it is to be taken at, if the store counts.
    count: Option<u64>,
}

/// What became of a batch handed over at a count of commits.
enum Handed {
    Taken,
    Full(ViewBatch),
    /// The count had moved: nothing was taken.
    Moved,
}

impl<A: App> ViewFollower<A> {
    /// A follower that resumes from the store's checkpoint.
    pub fn new(
        app: Arc<A>,
        partition: PartitionId,
        projection: Box<dyn Projection<A>>,
        store: SharedView,
        reader: Box<dyn LogReader>,
    ) -> ViewFollower<A> {
        let (at, commits) = {
            let store = lock(&store);
            (store.checkpoint(), store.commit_count())
        };
        let name = projection.name().to_string();
        ViewFollower {
            app,
            partition,
            name,
            projection,
            store,
            reader,
            at,
            stored: at,
            commits,
            fact: ViewBatch::new(),
            record: Vec::new(),
            held: None,
            changes: BTreeMap::new(),
            flights: VecDeque::new(),
            refused: None,
            spare: Vec::new(),
            copy: false,
            draining: false,
            max: 1024,
            max_bytes: 4 << 20,
            max_changes: 2048,
            limit: 1024,
            slack: 4096,
            catching_up: None,
            last_owed: 0,
        }
    }

    /// Tells the store whether this follower is catching up, unless it was
    /// last told so. A failure stopped the store: the follower goes back to
    /// what is durable (see [`ViewFollower::fall_back`]).
    fn catch_up(&mut self, on: bool) -> Result<(), EngineError> {
        if self.catching_up == Some(on) {
            return Ok(());
        }
        let told = lock(&self.store).set_catching_up(on);
        if let Err(e) = told {
            self.fall_back();
            return Err(e.into());
        }
        self.catching_up = Some(on);
        Ok(())
    }

    /// The view store, for reading.
    pub fn view(&self) -> SharedView {
        self.store.clone()
    }

    /// The reason this view is out of service (its durable damage mark or
    /// start-behind text), or `None` while the view can serve.
    pub fn out_of_service(&self) -> Option<String> {
        lock(&self.store).damage()
    }

    /// Serves any pending owner-thread request on the underlying store (such
    /// as an online backup queued via a handle) when no batch is in flight,
    /// passing a closure over this follower's log reader for the batch anchor.
    fn serve_store(&mut self) -> Result<(), EngineError> {
        if !self.flights.is_empty() || self.refused.is_some() {
            return Ok(());
        }
        let reader = self.reader.as_mut();
        lock(&self.store).serve(&mut |pos| reader.anchor(pos).ok().flatten())?;
        Ok(())
    }

    /// Runs one bounded background maintenance slice on the store when no
    /// batch is in flight, reporting whether owed work remains and moved.
    fn step_store(&mut self) -> Result<bool, EngineError> {
        if self.in_flight() {
            return Ok(false);
        }
        let prev_owed = self.last_owed;
        let stepped = lock(&self.store).step();
        let owed = match stepped {
            Ok(owed) => owed,
            Err(e) => {
                self.fall_back();
                return Err(e.into());
            }
        };
        self.last_owed = owed;
        Ok(owed > 0 && owed != prev_owed)
    }

    /// Takes in what the store has made durable: the batches in flight it
    /// covers are let go, and the stored checkpoint moves up to it. Returns
    /// whether the stored checkpoint moved. A failure goes back to what is
    /// durable (see [`ViewFollower::fall_back`]).
    fn collect(&mut self) -> Result<bool, EngineError> {
        if self.flights.is_empty() && self.refused.is_none() {
            return Ok(false);
        }
        let polled = lock(&self.store).poll_durable();
        let durable = match polled {
            Ok(durable) => durable,
            Err(e) => {
                self.fall_back();
                return Err(e.into());
            }
        };
        while self
            .flights
            .front()
            .is_some_and(|flight| flight.checkpoint <= durable)
        {
            let flight = self.flights.pop_front().expect("looked at");
            self.spare.push(flight);
        }
        // What else commits to the view can take the store's checkpoint
        // past what this follower has read; the follower's own stays at
        // what it handed over.
        let stored = durable.min(self.at).max(self.stored);
        let moved = stored != self.stored;
        self.stored = stored;
        Ok(moved)
    }

    /// The store failed and stopped, and what it held and had not made
    /// durable is lost: the follower goes back to what is durable, and
    /// projects again the records after it. With nothing in flight, it
    /// keeps its place, as after any failed step.
    fn fall_back(&mut self) {
        let lost = !self.flights.is_empty() || self.refused.is_some();
        while let Some(flight) = self.flights.pop_front() {
            self.spare.push(flight);
        }
        if let Some(refused) = self.refused.take() {
            self.spare.push(refused.flight);
        }
        self.changes.clear();
        self.record.clear();
        self.held = None;
        self.draining = false;
        self.last_owed = 0;
        if lost {
            self.at = self.stored;
        }
    }

    /// Takes in what a store that is durable as soon as it takes a batch
    /// has made so, after a batch was taken; and copies the batches after
    /// it if it was not copied and stays in flight.
    fn taken(&mut self, flight: Flight) -> Result<(), EngineError> {
        self.flights.push_back(flight);
        self.collect()?;
        if self.flights.back().is_some_and(|flight| !flight.copied) {
            // The store writes in the background: the batches after this
            // one are copied, so that the steps after them can read them.
            self.copy = true;
        }
        Ok(())
    }

    /// Hands `batch` over at `count`, if the store counts its commits.
    fn hand_over(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: Option<u64>,
    ) -> Result<Handed, EngineError> {
        let handed = {
            let mut store = lock(&self.store);
            match count {
                Some(count) => store.submit_if_count(batch, checkpoint, count),
                None => store.submit(batch, checkpoint).map(Some),
            }
        };
        match handed {
            Ok(Some(Submitted::Taken)) => {
                // The batch was taken at the count the step began with, and
                // raised it by one. The count is not read again: a read now
                // could take in a commit made by something else since, and
                // the next step would take it for this follower's.
                self.commits = count.and_then(|count| count.checked_add(1));
                self.last_owed = 0;
                Ok(Handed::Taken)
            }
            Ok(Some(Submitted::Full(batch))) => Ok(Handed::Full(batch)),
            Ok(None) => Ok(Handed::Moved),
            Err(e) => {
                self.fall_back();
                Err(e.into())
            }
        }
    }
}

impl<A: App> Follower for ViewFollower<A> {
    fn name(&self) -> &str {
        &self.name
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        // Whether batches of this follower were in flight as the step began:
        // a count that moved since the last was taken is then another's.
        let had = !self.flights.is_empty() || self.refused.is_some();
        let progress = self.collect()?;
        if let Some(refused) = self.refused.take() {
            let checkpoint = refused.flight.checkpoint;
            match self.hand_over(refused.batch, checkpoint, refused.count)? {
                Handed::Taken => {
                    self.taken(refused.flight)?;
                    self.serve_store()?;
                    return Ok(true);
                }
                Handed::Full(batch) => {
                    self.refused = Some(Refused {
                        batch,
                        flight: refused.flight,
                        count: refused.count,
                    });
                    return Ok(progress);
                }
                Handed::Moved => {
                    self.spare.push(refused.flight);
                    self.draining = true;
                }
            }
        }
        // The store's count of commits as the step begins, before anything
        // is projected: the step's batch is taken only if the count is still
        // this one, so the step never writes over a commit it did not see.
        let begun = lock(&self.store).commit_count();
        if had && begun != self.commits {
            self.draining = true;
        }
        if self.draining {
            // Something else committed to the view while batches of this
            // follower were in flight. Once they are durable, the follower
            // begins again from the store's checkpoint, over the view as it
            // then is. Until then nothing is held back for it.
            if !self.flights.is_empty() {
                self.catch_up(false)?;
                return Ok(progress);
            }
            let at = lock(&self.store).checkpoint();
            self.draining = false;
            self.held = None;
            self.record.clear();
            self.at = at;
            self.stored = at;
            self.serve_store()?;
            return Ok(true);
        }
        if self.flights.front().is_some_and(|flight| !flight.copied) {
            // A batch that was not copied cannot be read: the step waits
            // until it is durable, and nothing is held back for it.
            self.catch_up(false)?;
            return Ok(progress);
        }
        self.changes.clear();
        let mut gathered = 0usize;
        let mut counted = 0usize;
        let mut taken = 0usize;
        let mut last_taken = self.at;
        if let Some((lsn, asked, many)) = self.held.take() {
            // The record the last step left out was projected against the
            // view as that step left it: the store as committed, under the
            // batches in flight and the changes of the records the step
            // took, which it then handed over. Its changes still hold if
            // nothing else has committed to the view since. Only this
            // follower commits through its `SharedView`, but whoever holds
            // the store itself, or another handle on what it keeps, can
            // commit to it too, at any checkpoint, this follower's own
            // included. Every commit, and every batch taken, raises the
            // store's count of commits by one, so if the count is the one
            // this follower's last batch taken left, nothing else has
            // committed. If it moved, or the store does not count its
            // commits, the record is projected again against the view as
            // it now is.
            if lsn == self.at.next() && begun.is_some() && begun == self.commits {
                for (key, change) in self.record.drain(..) {
                    self.changes.insert(key, change);
                }
                gathered = asked;
                counted = many;
                taken = 1;
                last_taken = lsn;
            }
            self.record.clear();
        }
        let from = last_taken.next();
        let app = &self.app;
        let partition = self.partition;
        let projection = &mut self.projection;
        let one = &mut self.fact;
        let record = &mut self.record;
        let changes = &mut self.changes;
        let flights = &self.flights;
        let store = &self.store;
        let max_bytes = self.max_bytes;
        let max_changes = self.max_changes;
        let mut full = gathered >= max_bytes || counted >= max_changes;
        let mut hold = None;
        // A record carried over counts among the records the step takes.
        let room = self.limit.saturating_sub(taken);
        let read = if full || room == 0 {
            Ok(from)
        } else {
            read_records(self.reader.as_mut(), from, room, |lsn, payload| {
                // Records read past the bound are passed over, and the next
                // step reads them again.
                if full {
                    return Ok(());
                }
                let (_, view) = crate::observer::parse_log_record(payload)
                    .map_err(|error| EngineError::Record { lsn, error })?;
                // The record's changes are held apart until it is known to fit.
                record.clear();
                let mut asked = 0usize;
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
                    // A batch applies its removals after its puts, so each
                    // fact's changes are gathered on their own and laid over
                    // those of the facts before it.
                    one.clear();
                    let step = StepRead {
                        record: record.as_slice(),
                        changes: &*changes,
                        flights,
                        store,
                        failed: RefCell::new(None),
                    };
                    let done = projection.project_read(&step, lsn, view.at, view.key, &fact, one);
                    // A read that failed fails the step even when the
                    // projection let the error go: its changes may rest on a
                    // value it was never given.
                    if let Some(e) = step.failed.into_inner() {
                        return Err(e.into());
                    }
                    done?;
                    for (key, value) in one.puts.drain(..) {
                        asked = asked.saturating_add(8 + key.len() + value.len());
                        record.push((key, Some(value)));
                    }
                    for key in one.deletes.drain(..) {
                        asked = asked.saturating_add(4 + key.len());
                        record.push((key, None));
                    }
                }
                let many = record.len();
                // A record that would take the step past a bound is left to
                // the next step, unless it is the first: then it goes alone.
                // Its changes wait in `record` for the next step.
                if taken > 0
                    && (gathered.saturating_add(asked) > max_bytes
                        || counted.saturating_add(many) > max_changes)
                {
                    hold = Some((lsn, asked, many));
                    full = true;
                    return Ok(());
                }
                gathered = gathered.saturating_add(asked);
                counted = counted.saturating_add(many);
                for (key, change) in record.drain(..) {
                    changes.insert(key, change);
                }
                taken += 1;
                last_taken = lsn;
                full = gathered >= max_bytes || counted >= max_changes;
                Ok(())
            })
        };
        let next = match read {
            Ok(next) => next,
            Err(e) => {
                self.changes.clear();
                // The step takes nothing; what is held back goes out.
                self.catch_up(false)?;
                return Err(e);
            }
        };
        if taken == 0 && next == from {
            // Caught up: what is held back goes out, any owed background
            // maintenance advances a slice, and any pending online backup
            // request is served even when no new records arrived.
            self.catch_up(false)?;
            let stepped_more = self.step_store()?;
            self.serve_store()?;
            return Ok(progress || stepped_more);
        }
        // A step that stopped at the bound read records it did not take.
        let last = if full { last_taken } else { Lsn(next.0 - 1) };
        // The records left in the log past this step.
        let behind = self.reader.last().0.saturating_sub(last.0);
        // Records that change nothing in the view need no write of their
        // own, but the stored checkpoint must not fall far behind, or the
        // log could never be released.
        if !self.changes.is_empty() || last.0 - self.stored.0 >= self.slack {
            let mut batch = ViewBatch::new();
            let mut flight = self.spare.pop().unwrap_or_default();
            flight.reset(last, self.copy);
            for (key, change) in std::mem::take(&mut self.changes) {
                if self.copy {
                    flight.push(&key, change.as_deref());
                }
                match change {
                    Some(value) => batch.puts.push((key, value)),
                    None => batch.deletes.push(key),
                }
            }
            if self.copy && behind >= FAR_BEHIND {
                self.catch_up(true)?;
            }
            match self.hand_over(batch, last, begun)? {
                Handed::Taken => {
                    self.at = last;
                    self.held = hold;
                    self.taken(flight)?;
                }
                Handed::Full(batch) => {
                    self.refused = Some(Refused {
                        batch,
                        flight,
                        count: begun,
                    });
                }
                Handed::Moved => {
                    // Something else committed to the view while the step
                    // worked, so its changes, and those of the record it
                    // left out, may rest on what the view no longer holds.
                    // Nothing was taken. The follower does the work again
                    // from the store's checkpoint, over the view as it then
                    // is, once its batches in flight are durable; this step
                    // returns, as a step does a bounded amount of work.
                    self.spare.push(flight);
                    self.record.clear();
                    if self.flights.is_empty() {
                        let at = lock(&self.store).checkpoint();
                        self.at = at;
                        self.stored = at;
                    } else {
                        self.draining = true;
                    }
                    self.catch_up(false)?;
                    self.serve_store()?;
                    return Ok(true);
                }
            }
        }
        self.at = last;
        // Only now, with the step's changes handed over, may the record it
        // left out be taken as it was projected.
        self.held = hold;
        let limit = if full { taken } else { self.limit };
        self.limit = limit.saturating_mul(2).min(self.max);
        // Nearly caught up: what is held back goes out. A batch the store
        // gave back stays as it is: the store sent what it held then.
        if self.refused.is_none() && behind < self.max as u64 {
            self.catch_up(false)?;
        }
        if !full && taken < self.limit && !self.in_flight() {
            let _ = self.step_store()?;
        }
        self.serve_store()?;
        Ok(true)
    }

    fn settled(&self) -> Lsn {
        self.stored
    }

    fn lag_from(&self) -> Lsn {
        if self.in_flight() {
            self.stored
        } else {
            self.at
        }
    }

    fn log_last(&self) -> Option<Lsn> {
        Some(self.reader.last())
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        self.reader.held_bytes(from)
    }

    fn is_dormant(&self) -> bool {
        ViewFollower::out_of_service(self).is_some()
    }

    fn out_of_service(&self) -> Option<String> {
        ViewFollower::out_of_service(self)
    }

    fn pin(&self) -> Option<Lsn> {
        lock(&self.store).pin()
    }

    fn marks_cleared(&self) -> u64 {
        lock(&self.store).marks_cleared()
    }

    fn in_flight(&self) -> bool {
        !self.flights.is_empty() || self.refused.is_some()
    }

    fn wait(&mut self, timeout: Duration) {
        if self.in_flight() {
            lock(&self.store).wait_durable(timeout);
        }
    }
}

/// The view as a projection reads it in a step of its follower: the changes
/// of the facts before in the same record, over those the step has taken
/// from the records before, over the batches in flight, the newest first,
/// over the store as committed. It is made on the stack for each fact, and
/// costs nothing until it is read.
struct StepRead<'a> {
    /// The changes of the record so far, in order: the last for a key wins.
    record: &'a [(Vec<u8>, Option<Vec<u8>>)],
    changes: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    flights: &'a VecDeque<Flight>,
    store: &'a SharedView,
    /// The first error a read of the store met. It fails the step.
    failed: RefCell<Option<StoreError>>,
}

impl ViewRead for StepRead<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        // A change the step holds is newer than anything handed over, and a
        // batch in flight newer than the store: a put gives its value, and a
        // removal says that the key is not there. The record's own changes
        // are searched from the newest.
        if let Some((_, change)) = self.record.iter().rev().find(|(k, _)| k.as_slice() == key) {
            return Ok(change.clone());
        }
        if let Some(change) = self.changes.get(key) {
            return Ok(change.clone());
        }
        for flight in self.flights.iter().rev() {
            if let Some(change) = flight.get(key) {
                return Ok(change.map(<[u8]>::to_vec));
            }
        }
        view_get(self.store, key).map_err(|e| {
            let told = same_error(&e);
            self.failed.borrow_mut().get_or_insert(e);
            told
        })
    }
}

/// An error that says what `e` says, for a projection to be given while
/// its follower keeps `e` itself.
fn same_error(e: &StoreError) -> StoreError {
    match e {
        StoreError::Io(e) => StoreError::Io(std::io::Error::new(e.kind(), e.to_string())),
        StoreError::Corrupt(detail) => StoreError::Corrupt(detail.clone()),
        StoreError::NotFound => StoreError::NotFound,
        StoreError::Invalid(detail) => StoreError::Invalid(detail.clone()),
        StoreError::Full(detail) => StoreError::Full(detail.clone()),
        StoreError::NotHeld(partition) => StoreError::NotHeld(*partition),
        other => StoreError::Invalid(other.to_string()),
    }
}

/// Lock-free handle shared between a partition's driver and its leader-only
/// [`SinkFollower`]s.
///
/// Holds two atomics: the view this replica currently leads (`0` when not
/// leading) and the driver's monotonic time in nanoseconds. Partition role
/// changes update the view; the follower loop updates the time so idle
/// partitions can sleep and simulated runs stay deterministic.
#[derive(Clone, Debug)]
pub struct SinkLead(Arc<LeadState>);

#[derive(Debug)]
struct LeadState {
    view: AtomicU64,
    now: AtomicU64,
}

impl Default for SinkLead {
    fn default() -> SinkLead {
        SinkLead::new()
    }
}

impl SinkLead {
    /// A handle that starts paused (`view == 0`) at time zero.
    pub fn new() -> SinkLead {
        SinkLead::leading(0)
    }

    /// A handle that starts leading `view` (`0` for paused) at time zero.
    pub fn leading(view: u64) -> SinkLead {
        SinkLead(Arc::new(LeadState {
            view: AtomicU64::new(view),
            now: AtomicU64::new(0),
        }))
    }

    /// Sets the view this replica currently leads (`0` when not leading).
    pub fn set_view(&self, view: u64) {
        self.0.view.store(view, Ordering::Release);
    }

    /// The view this replica currently leads, or `0` when not leading.
    pub fn view(&self) -> u64 {
        self.0.view.load(Ordering::Acquire)
    }

    /// Advances the driver's monotonic time to at least `now` nanoseconds.
    /// Time never moves backwards.
    pub fn set_now(&self, now: Nanos) {
        if now > self.0.now.load(Ordering::Relaxed) {
            self.0.now.fetch_max(now, Ordering::Release);
        }
    }

    /// The driver's monotonic time in nanoseconds.
    pub fn now(&self) -> Nanos {
        self.0.now.load(Ordering::Acquire)
    }
}

struct Lead {
    handle: SinkLead,
    poll: Nanos,
    /// Last non-zero view in which this follower read `Sink::position` and
    /// took ownership of delivery, or `0` when paused.
    seen_view: u64,
    /// Driver timestamp of the last paused `Sink::position` poll, or the
    /// timestamp when leadership dropped.
    last_poll: Option<Nanos>,
    /// Error from the last paused `Sink::position` poll, held until the next
    /// poll interval succeeds or this replica leads again.
    poll_error: Option<String>,
}

impl Lead {
    fn poll_due(&self, now: Nanos) -> bool {
        match self.last_poll {
            None => true,
            Some(last) => now.saturating_sub(last) >= self.poll,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
enum ReseedState {
    #[default]
    None,
    /// `SinkEvent::ReseedRequired` returned `Ok(())` with `snapshot`.
    Waiting { snapshot: Lsn },
    /// `SinkEvent::ReseedRequired` returned `Err(_)`; stay dormant until a
    /// new leader view takes over.
    Refused,
}

/// Delivers records from the log to a sink.
///
/// Delivery is at least once. The sink says where it had got to, records
/// after that are delivered in order, and a batch that fails is delivered
/// again. Every record is delivered, including one with no facts, so that
/// the sink's position keeps up with the log.
pub struct SinkFollower {
    partition: PartitionId,
    name: String,
    sink: Box<dyn Sink>,
    reader: Box<dyn LogReader>,
    at: Option<Lsn>,
    max: usize,
    max_bytes: usize,
    buf: Vec<u8>,
    ends: Vec<(Lsn, usize)>,
    cut: bool,
    snapshot: Lsn,
    reseed: ReseedState,
    reseed_error: Option<String>,
    lead: Option<Lead>,
}

impl SinkFollower {
    /// A follower that resumes from the position the sink reports.
    pub fn new(
        partition: PartitionId,
        sink: Box<dyn Sink>,
        reader: Box<dyn LogReader>,
    ) -> SinkFollower {
        let name = sink.name().to_string();
        SinkFollower {
            partition,
            name,
            sink,
            reader,
            at: None,
            max: 512,
            max_bytes: 4 << 20,
            buf: Vec::new(),
            ends: Vec::new(),
            cut: false,
            snapshot: Lsn::ZERO,
            reseed: ReseedState::None,
            reseed_error: None,
            lead: None,
        }
    }

    /// Seeds the known delivered position returned by the sink at startup so
    /// lag and log-release checks reflect it before the first step runs.
    pub fn starting_at(mut self, at: Lsn) -> SinkFollower {
        self.at = Some(at);
        self
    }

    /// Seeds the newest durable snapshot position reported in
    /// [`SinkEvent::ReseedRequired`].
    pub fn with_snapshot(mut self, lsn: Lsn) -> SinkFollower {
        self.snapshot = lsn;
        self
    }

    /// Updates the newest durable snapshot position reported in
    /// [`SinkEvent::ReseedRequired`].
    pub fn set_snapshot(&mut self, lsn: Lsn) {
        self.snapshot = lsn;
    }

    /// Runs this follower in leader-only mode using `lead`.
    ///
    /// While `lead.view()` is `0`, nothing is delivered and no reseed event is
    /// raised; every `poll` of `lead.now()`, [`Sink::position`] is queried to
    /// advance the follower's settled position. When `lead.view()` changes to
    /// a non-zero view this follower did not hold, it forgets its cached
    /// cursor, re-reads [`Sink::position`], and resumes at the record after it.
    pub fn leader_only(mut self, lead: SinkLead, poll: Duration) -> SinkFollower {
        let poll = u64::try_from(poll.as_nanos()).unwrap_or(u64::MAX);
        self.lead = Some(Lead {
            handle: lead,
            poll,
            seen_view: 0,
            last_poll: None,
            poll_error: None,
        });
        self
    }

    /// Marks this follower as already having delivered
    /// [`SinkEvent::ReseedRequired`] with `snapshot` (for example at startup),
    /// so subsequent steps poll [`Sink::position`] without repeating the event
    /// unless the log releases past `snapshot`.
    pub fn awaiting_reseed(mut self, snapshot: Lsn) -> SinkFollower {
        self.reseed = ReseedState::Waiting { snapshot };
        self.reseed_error = None;
        self
    }

    /// Cuts this sink after its lag passed its cap so it stops holding the log
    /// back until it reseeds past the log's first retained position.
    pub fn cut(&mut self) {
        self.cut = true;
    }

    /// Whether this follower is currently cut from holding the log back.
    pub fn is_cut(&self) -> bool {
        self.cut
    }

    fn raise_reseed(&mut self, held: Lsn, first: Lsn) -> Result<bool, EngineError> {
        let snapshot = self.snapshot;
        let event = SinkEvent::ReseedRequired {
            partition: self.partition,
            held,
            first,
            snapshot,
        };
        match self.sink.event(&event) {
            Ok(()) => {
                self.reseed = ReseedState::Waiting { snapshot };
                self.reseed_error = None;
                Err(EngineError::Sink(format!(
                    "sink {} awaiting reseed from position {held} (log starts at {first}, \
                     snapshot {snapshot})",
                    self.name
                )))
            }
            Err(e) => {
                let msg = e.to_string();
                self.reseed = ReseedState::Refused;
                self.reseed_error = Some(msg.clone());
                Err(EngineError::Sink(msg))
            }
        }
    }
}

impl Follower for SinkFollower {
    fn name(&self) -> &str {
        &self.name
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        let mut recovered = false;
        let mut polled_on_promote = false;
        if let Some(lead) = &mut self.lead {
            let view = lead.handle.view();
            let now = lead.handle.now();
            if view == 0 {
                if lead.seen_view != 0 {
                    lead.seen_view = 0;
                    lead.last_poll = Some(now);
                    lead.poll_error = None;
                    return Ok(false);
                }
                if !lead.poll_due(now) {
                    return match &lead.poll_error {
                        Some(msg) => Err(EngineError::Sink(msg.clone())),
                        None => Ok(false),
                    };
                }
                lead.last_poll = Some(now);
                return match self.sink.position(self.partition) {
                    Ok(pos) => {
                        lead.poll_error = None;
                        let prev = self.at.unwrap_or(Lsn::ZERO);
                        let next = self.at.map_or(pos, |cur| cur.max(pos));
                        self.at = Some(next);
                        if self.reader.first().is_none_or(|first| next.next() >= first) {
                            if self.cut && next >= self.reader.last() {
                                self.cut = false;
                            }
                            if !self.cut && self.reseed != ReseedState::None {
                                self.reseed = ReseedState::None;
                                self.reseed_error = None;
                            }
                        }
                        Ok(next > prev)
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        lead.poll_error = Some(msg.clone());
                        Err(EngineError::Sink(msg))
                    }
                };
            }
            if view != lead.seen_view {
                let pos = self
                    .sink
                    .position(self.partition)
                    .map_err(|e| EngineError::Sink(e.to_string()))?;
                lead.seen_view = view;
                lead.last_poll = None;
                lead.poll_error = None;
                self.at = Some(pos);
                if self.reseed == ReseedState::Refused {
                    self.reseed = ReseedState::None;
                    self.reseed_error = None;
                }
                if self.reader.first().is_none_or(|first| pos.next() >= first)
                    && (self.reseed != ReseedState::None || self.cut)
                {
                    self.reseed = ReseedState::None;
                    self.reseed_error = None;
                    self.cut = false;
                    recovered = true;
                }
                polled_on_promote = true;
            }
        }

        if self.reseed == ReseedState::Refused {
            let msg = self.reseed_error.clone().unwrap_or_else(|| {
                format!(
                    "sink {} refused reseed at position {}",
                    self.name,
                    self.settled()
                )
            });
            return Err(EngineError::Sink(msg));
        }

        if let ReseedState::Waiting { snapshot: notified } = self.reseed {
            let pos = if polled_on_promote {
                self.at.unwrap_or(Lsn::ZERO)
            } else {
                let pos = self
                    .sink
                    .position(self.partition)
                    .map_err(|e| EngineError::Sink(e.to_string()))?;
                self.at = Some(pos);
                pos
            };
            if let Some(first) = self.reader.first()
                && pos.next() < first
            {
                let stale = self.snapshot > notified
                    && ((notified > Lsn::ZERO && notified.next() < first)
                        || (notified == Lsn::ZERO && self.snapshot.next() >= first));
                if stale {
                    return self.raise_reseed(pos, first);
                }
                return Err(EngineError::Sink(format!(
                    "sink {} awaiting reseed from position {pos} (log starts at {first})",
                    self.name
                )));
            }
            self.reseed = ReseedState::None;
            self.reseed_error = None;
            self.cut = false;
            recovered = true;
        }

        let at = match self.at {
            Some(at) => at,
            None => {
                let pos = self
                    .sink
                    .position(self.partition)
                    .map_err(|e| EngineError::Sink(e.to_string()))?;
                self.at = Some(pos);
                if self.cut
                    && pos > Lsn::ZERO
                    && self.reader.first().is_none_or(|first| pos.next() >= first)
                {
                    self.cut = false;
                    recovered = true;
                }
                pos
            }
        };

        let from = at.next();
        if let Some(first) = self.reader.first()
            && from < first
        {
            return self.raise_reseed(at, first);
        }
        if self.cut {
            return Err(EngineError::Sink(format!(
                "sink {} stopped holding the log at position {}: lag exceeded cap; rebuild or \
                 drop it",
                self.name, at
            )));
        }

        self.buf.clear();
        self.ends.clear();
        let buf = &mut self.buf;
        let ends = &mut self.ends;
        let max_bytes = self.max_bytes;
        // The reader's slices are only good inside the visit, so a batch is
        // copied out before it is delivered.
        let mut full = false;
        let next = match read_records(self.reader.as_mut(), from, self.max, |lsn, payload| {
            if full {
                return Ok(());
            }
            buf.extend_from_slice(payload);
            ends.push((lsn, buf.len()));
            full = buf.len() >= max_bytes;
            Ok(())
        }) {
            Ok(next) => next,
            Err(EngineError::Log(LogError::OutOfRange(_))) => {
                if let Some(first) = self.reader.first()
                    && from < first
                {
                    return self.raise_reseed(at, first);
                }
                return Err(EngineError::Log(LogError::OutOfRange(from)));
            }
            Err(e) => return Err(e),
        };
        if next == from || self.ends.is_empty() {
            return Ok(recovered);
        }
        let mut batch = Vec::with_capacity(self.ends.len());
        let mut start = 0;
        for &(lsn, end) in &self.ends {
            let (_, view) = crate::observer::parse_log_record(&self.buf[start..end])
                .map_err(|error| EngineError::Record { lsn, error })?;
            batch.push(Committed::new(
                self.partition,
                lsn,
                view.at,
                view.key,
                view.facts().collect(),
            ));
            start = end;
        }
        let last = self.ends[self.ends.len() - 1].0;
        self.sink
            .deliver(&batch)
            .map_err(|e| EngineError::Sink(e.to_string()))?;
        self.at = Some(last);
        Ok(true)
    }

    fn settled(&self) -> Lsn {
        self.at.unwrap_or(Lsn::ZERO)
    }

    fn log_last(&self) -> Option<Lsn> {
        Some(self.reader.last())
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        self.reader.held_bytes(from)
    }

    fn cut(&mut self) {
        SinkFollower::cut(self);
    }

    fn is_cut(&self) -> bool {
        SinkFollower::is_cut(self)
    }

    fn set_snapshot(&mut self, lsn: Lsn) {
        SinkFollower::set_snapshot(self, lsn);
    }

    fn is_dormant(&self) -> bool {
        if let Some(lead) = &self.lead {
            let view = lead.handle.view();
            if view == 0 {
                return lead.seen_view == 0 && !lead.poll_due(lead.handle.now());
            }
            if view != lead.seen_view {
                return false;
            }
        }
        match self.reseed {
            ReseedState::Refused => true,
            ReseedState::Waiting { .. } => false,
            ReseedState::None => {
                if !self.cut {
                    return false;
                }
                let from = self.settled().next();
                !self.reader.first().is_some_and(|first| from < first)
            }
        }
    }

    fn poll_in(&self) -> Option<Duration> {
        let lead = self.lead.as_ref()?;
        if lead.handle.view() != 0 || lead.seen_view != 0 {
            return None;
        }
        let last = lead.last_poll?;
        let elapsed = lead.handle.now().saturating_sub(last);
        let left = lead.poll.saturating_sub(elapsed);
        (left > 0).then(|| Duration::from_nanos(left))
    }
}

/// Reads a value from a shared view.
pub fn view_get(view: &SharedView, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
    match &view.reader {
        Some(reader) => reader.get(key),
        None => lock(view).get(key),
    }
}

/// Visits the entries of a shared view whose keys start with `prefix`, in
/// key order, until `visit` returns false.
///
/// With a store that has a reader ([`ViewStore::reader`]), this is the
/// reader's scan ([`ViewReader::scan`]): with the stores of this
/// workspace, the follower does not wait for `visit`, and `visit` may read
/// the same view. With a store that has none, the scan runs under the
/// follower's lock of the store: the follower waits for `visit` to finish
/// before it can commit its next batch, so `visit` should be quick, and it
/// must not read the same view.
pub fn view_scan(
    view: &SharedView,
    prefix: &[u8],
    visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
) -> Result<(), StoreError> {
    match &view.reader {
        Some(reader) => reader.scan(prefix, visit),
        None => lock(view).scan(prefix, visit),
    }
}

/// The checkpoint of a shared view: the position up to which facts have been
/// projected into it.
pub fn view_checkpoint(view: &SharedView) -> Lsn {
    match &view.reader {
        Some(reader) => reader.checkpoint(),
        None => lock(view).checkpoint(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A log of `last` records, damaged at `damaged`. A read visits each
    /// record before the damage whole, then fails at it, as a log's reader
    /// does at a batch that fails its checksum.
    struct Damaged {
        last: u64,
        damaged: u64,
    }

    impl LogReader for Damaged {
        fn last(&self) -> Lsn {
            Lsn(self.last)
        }

        fn read(
            &mut self,
            from: Lsn,
            max: usize,
            visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
        ) -> Result<Lsn, LogError> {
            let mut at = from.0;
            while at <= self.last && at - from.0 < max as u64 {
                if at == self.damaged {
                    return Err(LogError::Corrupt {
                        lsn: Lsn(at),
                        detail: "batch header fails its checksum".into(),
                    });
                }
                visit(Lsn(at), &at.to_le_bytes())?;
                at += 1;
            }
            Ok(Lsn(at))
        }

        fn release_before(&mut self, _: Lsn) -> Result<(), LogError> {
            Ok(())
        }
    }

    /// Where the damage a read met is.
    fn damage_of(read: Result<Lsn, EngineError>) -> Lsn {
        match read {
            Err(EngineError::Log(LogError::Corrupt { lsn, .. })) => lsn,
            other => panic!("expected the damage, got {other:?}"),
        }
    }

    #[test]
    fn a_read_that_meets_damage_keeps_the_records_before_it_and_the_next_read_meets_it() {
        let mut log = Damaged {
            last: 40,
            damaged: 17,
        };
        let mut taken = Vec::new();
        let read = read_records(&mut log, Lsn(1), 100, |lsn, _| {
            taken.push(lsn.0);
            Ok(())
        });
        assert!(matches!(read, Ok(Lsn(17))), "{read:?}");
        assert_eq!(taken, (1..17).collect::<Vec<u64>>());
        // The next read starts at the damage: it takes nothing, and fails.
        taken.clear();
        let read = read_records(&mut log, Lsn(17), 100, |lsn, _| {
            taken.push(lsn.0);
            Ok(())
        });
        assert_eq!(damage_of(read), Lsn(17));
        assert!(taken.is_empty());
    }

    #[test]
    fn a_read_that_ends_before_the_damage_is_an_ordinary_read() {
        let mut log = Damaged {
            last: 40,
            damaged: 17,
        };
        let read = read_records(&mut log, Lsn(1), 16, |_, _| Ok(()));
        assert!(matches!(read, Ok(Lsn(17))), "{read:?}");
        let read = read_records(&mut log, Lsn(1), 10, |_, _| Ok(()));
        assert!(matches!(read, Ok(Lsn(11))), "{read:?}");
    }

    #[test]
    fn a_failure_of_the_visitor_fails_the_read_whatever_it_took_before() {
        let mut log = Damaged {
            last: 40,
            damaged: 17,
        };
        let mut taken = Vec::new();
        let read = read_records(&mut log, Lsn(1), 100, |lsn, _| {
            if lsn == Lsn(10) {
                return Err(EngineError::Store(StoreError::Invalid("half taken".into())));
            }
            taken.push(lsn.0);
            Ok(())
        });
        // The visitor may hold part of the record it failed on, so its
        // error is the read's, and no position comes back.
        assert!(
            matches!(&read, Err(EngineError::Store(StoreError::Invalid(why))) if why == "half taken"),
            "{read:?}"
        );
        assert_eq!(taken, (1..10).collect::<Vec<u64>>());
    }
}
