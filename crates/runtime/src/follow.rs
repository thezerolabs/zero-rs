//! Follower threads: snapshots, views, sinks and subscriptions catching up,
//! all reading the log behind the partition cores.
//!
//! Everything a follower thread runs for a partition is guarded: an
//! application, a projection, a sink or a store that panics ends neither
//! the thread nor the other followers it runs. What the panic said is
//! written where `Runtime::health` reads it, and what follows depends on
//! what panicked (DX11211 to DX11215):
//!
//! - a view, a sink or the blob pins kept their place, and are given the
//!   same records again after a wait;
//! - the copy that snapshots are taken from starts again from its newest
//!   snapshot, on a single node, and takes its replica out of its group, in
//!   a group;
//! - subscriptions catching up are ended as lagged, and every unsubscribe
//!   that waited on them is answered.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, OnceLock, mpsc as std_mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zr_cluster::{SnapDone, SnapInstallOutcome};
use zr_core::{
    App, CodecError, LogAnchor, LogError, LogReader, Lsn, PartitionId, PartitionRule, Projection,
    StateStore, StoreError, Submitted, Timestamp, ViewBatch, ViewRead, ViewReader, ViewStore,
};
use zr_engine::{
    CatchUpFollower, Core, EngineError, Follower, IdemStoreFactory, Replica, SharedView, SinkLead,
    TimerStoreFactory, ViewFollower,
};
use zr_io::Dir;
use zr_state::DiskStore;
use zr_state::damage::RepairDisposition;
use zr_state::levels::PlannedPiece;
use zr_state::listing::Piece;
use zr_state::merge::{
    BackgroundStep, RATE_WINDOW_NS, RateWindowSample, ThreadTimeSplit, effective_device_rate,
};
use zr_state::reader::default_export_bytes;
use zr_state::run::RunError;
use zr_state::transfer::{InstallCleanup, ReceiverError};
use zr_store::MemViewStore;

use crate::admin::MembershipError;

use crate::catchup::deliver;
use crate::config::RuntimeConfig;
use crate::error::RuntimeError;
use crate::events::{EventKind, EventLevel};
use crate::group::{self, StandbyStart};
use crate::load::{
    CHECKPOINTS, DiskTablesLink, FollowerTables, SharedDeviceState, StateScrubNotice,
};
use crate::partition::panic_text;
use crate::request::Stamped;
use crate::scrub::Paced;
use crate::shared::{Shared, later};
use crate::stats::{FollowerKind, FollowerLag};
use crate::system::{SystemEvent, set_of};
use crate::transfer::{PartitionTransferHandle, TransferDriverError};
use crate::watch;

/// How long a follower that failed waits before it tries again.
const RETRY: Duration = Duration::from_millis(100);

/// How long a follower that panicked waits before it is tried again. The
/// wait doubles with every panic that follows before the follower has got
/// past where it was, up to [`PANIC_RETRY_MAX`]: one that panics at the
/// same record every time is then tried, and reported by the panic hook,
/// once a minute and not ten times a second.
const PANIC_RETRY: Duration = Duration::from_millis(100);

/// The longest a follower that panicked waits before it is tried again.
const PANIC_RETRY_MAX: Duration = Duration::from_secs(60);

/// What health calls the copy that snapshots are taken from.
const SNAPSHOTS: &str = "snapshots";

/// What health calls the subscriptions of a partition that catch up.
const CATCH_UP: &str = "catch-up";

/// What health calls the follower thread's own work for a partition, as
/// opposed to the step of one follower.
const THREAD: &str = "follower thread";

/// What health calls the scrub of a partition's log.
const SCRUB: &str = "scrub";
/// The name health gives the feed of system records.
const SYSTEM: &str = "system records";
/// Why a partition 0 of a group without a standby feeds no system records.
const NO_STANDBY: &str = "partition 0 has no standby (snapshots are off, or the application \
     takes none), so this node never holds a fresh copy of the system records: token checks \
     that wait for one are refused";

/// Reader returned by [`OutOfServiceView`]: reports the checkpoint captured at
/// startup and refuses every read by name.
struct RefusingViewReader {
    checkpoint: Lsn,
    reason: String,
}

impl ViewReader for RefusingViewReader {
    fn checkpoint(&self) -> Lsn {
        self.checkpoint
    }

    fn get(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }

    fn scan(
        &self,
        _prefix: &[u8],
        _visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }
}

/// Stand-in store for a disk-backed view found behind the start of the log at
/// startup: keeps its checkpoint, backup pin, and offline marks-cleared count
/// while refusing every read and write by name, just like a marked view.
struct OutOfServiceView {
    checkpoint: Lsn,
    pin: Option<Lsn>,
    marks_cleared: u64,
    reason: String,
}

impl ViewStore for OutOfServiceView {
    fn checkpoint(&self) -> Lsn {
        self.checkpoint
    }

    fn commit(&mut self, _batch: &ViewBatch, _checkpoint: Lsn) -> Result<(), StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }

    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }

    fn set_catching_up(&mut self, _catching_up: bool) -> Result<(), StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }

    fn get(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }

    fn scan(
        &self,
        _prefix: &[u8],
        _visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        Some(Arc::new(RefusingViewReader {
            checkpoint: self.checkpoint,
            reason: self.reason.clone(),
        }))
    }

    fn damage(&self) -> Option<String> {
        Some(self.reason.clone())
    }

    fn pin(&self) -> Option<Lsn> {
        self.pin
    }

    fn marks_cleared(&self) -> u64 {
        self.marks_cleared
    }

    fn isolates_behind(&self) -> bool {
        true
    }

    fn serve(
        &mut self,
        _anchor: &mut dyn FnMut(Lsn) -> Option<LogAnchor>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }

    fn step(&mut self) -> Result<u64, StoreError> {
        Err(StoreError::Corrupt(self.reason.clone()))
    }
}

/// Startup state accumulated while opening each partition's registered views.
#[derive(Default)]
pub(crate) struct OpenedViewsStart {
    /// Initial `"out of service: ..."` entries populated into `Health::followers`
    /// before any partition or follower thread takes its first step.
    pub(crate) follower_errors: Vec<(PartitionId, String, String)>,
    /// Initial count of views opened out of service (marked damaged or behind).
    pub(crate) views_out_of_service: u64,
    /// Per-view durable offline marks-cleared counts (`> 0`).
    pub(crate) view_marks_cleared: Vec<(PartitionId, String, u64)>,
    /// Count of partitions that host at least one pin-capable view.
    pub(crate) pin_capable_partitions: u64,
}

impl OpenedViewsStart {
    /// Returns a non-fatal startup warning if configured backup pins across
    /// partitions with pin-capable views could exceed available free device
    /// space.
    pub(crate) fn pin_space_warning(
        &self,
        view_pin_bytes: u64,
        free_bytes: Option<u64>,
    ) -> Option<String> {
        if view_pin_bytes == 0 || self.pin_capable_partitions == 0 {
            return None;
        }
        let avail = free_bytes?;
        let total = u128::from(view_pin_bytes) * u128::from(self.pin_capable_partitions);
        if total <= u128::from(avail) {
            return None;
        }
        Some(format!(
            "configured view backup pins ({view_pin_bytes} bytes/partition x {} partition(s) = \
             {total} bytes) exceed available device free space ({avail} bytes); lower \
             view_pin_bytes or add space (the pin refuses no append; the device is the bound)",
            self.pin_capable_partitions
        ))
    }
}

/// Point-in-time key-value snapshot used to seed a view store during an online
/// rebuild after a peer snapshot skipped past the view or a damage mark took
/// the view out of service.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ViewSeed {
    pub(crate) checkpoint: Lsn,
    pub(crate) entries: Vec<(Vec<u8>, Vec<u8>)>,
}

const REBUILD_CHUNK_OPS: usize = 512;
const REBUILD_CHUNK_BYTES: usize = 1 << 20;

fn commit_seed_to_store(
    store: &mut dyn ViewStore,
    seed: &ViewSeed,
    clear_existing: bool,
) -> Result<(), StoreError> {
    let mut deletes: Vec<Vec<u8>> = Vec::new();
    let mut puts: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if clear_existing {
        let mut existing: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        store.scan(b"", &mut |k, v| {
            existing.insert(k.to_vec(), v.to_vec());
            true
        })?;
        let mut want: BTreeMap<&[u8], &[u8]> = BTreeMap::new();
        for (k, v) in &seed.entries {
            want.insert(k.as_slice(), v.as_slice());
        }
        for k in existing.keys() {
            if !want.contains_key(k.as_slice()) {
                deletes.push(k.clone());
            }
        }
        for (k, v) in want {
            if existing.get(k).map(Vec::as_slice) != Some(v) {
                puts.push((k.to_vec(), v.to_vec()));
            }
        }
    } else {
        puts.clone_from(&seed.entries);
    }

    let cur_cp = store.checkpoint();
    let mut batches: Vec<ViewBatch> = Vec::new();
    let mut cur = ViewBatch::new();
    let mut cur_ops = 0usize;
    let mut cur_bytes = 0usize;
    for key in deletes {
        let bytes = key.len();
        if cur_ops > 0
            && (cur_ops >= REBUILD_CHUNK_OPS
                || cur_bytes.saturating_add(bytes) > REBUILD_CHUNK_BYTES)
        {
            batches.push(std::mem::take(&mut cur));
            cur_ops = 0;
            cur_bytes = 0;
        }
        cur.delete(key);
        cur_ops += 1;
        cur_bytes = cur_bytes.saturating_add(bytes);
    }
    for (key, val) in puts {
        let bytes = key.len().saturating_add(val.len());
        if cur_ops > 0
            && (cur_ops >= REBUILD_CHUNK_OPS
                || cur_bytes.saturating_add(bytes) > REBUILD_CHUNK_BYTES)
        {
            batches.push(std::mem::take(&mut cur));
            cur_ops = 0;
            cur_bytes = 0;
        }
        cur.put(key, val);
        cur_ops += 1;
        cur_bytes = cur_bytes.saturating_add(bytes);
    }
    if !cur.is_empty() {
        batches.push(cur);
    }
    if batches.is_empty() {
        if seed.checkpoint > cur_cp {
            store.commit(&ViewBatch::new(), seed.checkpoint)?;
        }
        return Ok(());
    }
    let last_idx = batches.len() - 1;
    for (idx, batch) in batches.iter().enumerate() {
        let cp = if idx == last_idx {
            seed.checkpoint
        } else {
            cur_cp
        };
        store.commit(batch, cp)?;
    }
    Ok(())
}

/// Shared indirection cell wrapping a partition's [`ViewStore`] so online view
/// rebuilds can atomically seed or swap the backing store without invalidating
/// existing [`SharedView`] / [`crate::View`] handles.
pub(crate) struct RebuildableViewCell {
    /// Reader/seeder gate ensuring multi-page reader scans never straddle an
    /// online view rebuild swap or observe intermediate chunked seed commits.
    /// Normal follower commits do not acquire this lock.
    swap_gate: std::sync::RwLock<()>,
    store: Mutex<Box<dyn ViewStore>>,
    reader: Mutex<Option<Arc<dyn ViewReader>>>,
    /// Whether the underlying store persists state on durable storage
    /// (`ViewStore::is_durable()`). Durable views are never silently downgraded
    /// to a volatile [`MemViewStore`].
    is_durable: bool,
    /// Whether this view is currently marked out of service on its follower thread.
    out_of_service: AtomicBool,
    /// Explicit refusal reason installed when the view is marked out of service
    /// at runtime or when an online seed/rebuild fails mid-way.
    forced_refusal: std::sync::RwLock<Option<String>>,
    /// Set while chunked in-place seeding runs so concurrent readers never
    /// observe half-seeded state at the old checkpoint.
    seeding: AtomicBool,
}

struct SeedingGuard<'a>(&'a AtomicBool);

impl Drop for SeedingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl RebuildableViewCell {
    pub(crate) fn new(store: Box<dyn ViewStore>) -> Arc<Self> {
        let is_durable = store.is_durable();
        let reader = store.reader();
        Arc::new(Self {
            swap_gate: std::sync::RwLock::new(()),
            store: Mutex::new(store),
            reader: Mutex::new(reader),
            is_durable,
            out_of_service: AtomicBool::new(false),
            forced_refusal: std::sync::RwLock::new(None),
            seeding: AtomicBool::new(false),
        })
    }

    pub(crate) fn set_out_of_service(&self, out_of_service: bool) {
        self.out_of_service.store(out_of_service, Ordering::Release);
        if !out_of_service {
            *self
                .forced_refusal
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        }
    }

    pub(crate) fn set_forced_refusal(&self, reason: Option<String>) {
        *self
            .forced_refusal
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = reason;
    }

    pub(crate) fn forced_refusal(&self) -> Option<String> {
        self.forced_refusal
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn is_out_of_service(&self) -> bool {
        self.out_of_service.load(Ordering::Acquire)
    }

    pub(crate) fn is_seeding(&self) -> bool {
        self.seeding.load(Ordering::Acquire)
    }

    fn lock_swap_read(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.swap_gate
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_swap_write(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.swap_gate
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_store(&self) -> std::sync::MutexGuard<'_, Box<dyn ViewStore>> {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_reader(&self) -> std::sync::MutexGuard<'_, Option<Arc<dyn ViewReader>>> {
        self.reader
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Like [`Self::scan_atomic`], passing the point-in-time checkpoint to each
    /// visitor call so callers can stream pages directly from the scan loop.
    #[allow(clippy::type_complexity)]
    pub(crate) fn scan_atomic_with_checkpoint(
        &self,
        min_checkpoint: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8], &[u8]) -> bool,
    ) -> Result<Option<Lsn>, StoreError> {
        let _swap = self.lock_swap_read();
        if let Some(reason) = self.forced_refusal() {
            return Err(StoreError::Corrupt(reason));
        }
        if self.is_out_of_service() || self.is_seeding() {
            return Err(StoreError::Corrupt("view is out of service".to_string()));
        }
        let store = self.lock_store();
        if self.is_out_of_service() || self.is_seeding() {
            return Err(StoreError::Corrupt("view is out of service".to_string()));
        }
        if let Some(reason) = store.damage() {
            return Err(StoreError::Corrupt(reason));
        }
        let checkpoint = store.checkpoint();
        if checkpoint < min_checkpoint {
            return Ok(None);
        }
        store.scan(b"", &mut |k, v| visit(checkpoint, k, v))?;
        Ok(Some(checkpoint))
    }

    /// Applies `seed` onto the backing store.
    ///
    /// * Memory-backed views build and populate a fresh [`MemViewStore`] off-lock
    ///   and swap both store and reader atomically so concurrent readers never
    ///   observe half-deleted or half-seeded state.
    /// * Durable views (`is_durable() == true`, including `FileViewStore` and
    ///   `DiskViewStore`) are never downgraded to volatile memory: stores that
    ///   support [`ViewStore::replace_all`] write a single crash-atomic
    ///   generation while `swap_gate` drains any active multi-page reader scan,
    ///   and any mid-seed failure leaves the view marked out of service.
    pub(crate) fn apply_seed(&self, seed: &ViewSeed) -> Result<(), StoreError> {
        if self.is_durable {
            let _swap = self.lock_swap_write();
            let mut store = self.lock_store();
            if let Some(reason) = store.damage() {
                return Err(StoreError::Corrupt(format!(
                    "cannot rebuild damaged or out-of-service disk-backed view in memory \
                     ({reason}); restore from an offline view backup"
                )));
            }
            let cur = store.checkpoint();
            if seed.checkpoint < cur {
                return Err(StoreError::Invalid(format!(
                    "cannot rewind disk-backed view checkpoint from {cur} to {} online",
                    seed.checkpoint
                )));
            }
            let outcome = match store.replace_all(&seed.entries, seed.checkpoint) {
                Ok(true) => Ok(()),
                Ok(false) => {
                    self.seeding.store(true, Ordering::Release);
                    let _guard = SeedingGuard(&self.seeding);
                    commit_seed_to_store(&mut **store, seed, true)
                }
                Err(err) => Err(err),
            };
            if let Err(err) = outcome {
                let reason = format!("view is out of service after failed seed: {err}");
                self.out_of_service.store(true, Ordering::Release);
                self.set_forced_refusal(Some(reason));
                return Err(err);
            }
            let new_reader = store.reader();
            *self.lock_reader() = new_reader;
            self.set_forced_refusal(None);
            return Ok(());
        }
        let mut fresh = MemViewStore::new();
        commit_seed_to_store(&mut fresh, seed, false)?;
        let new_reader = fresh.reader();
        let _swap = self.lock_swap_write();
        let mut store = self.lock_store();
        let mut reader = self.lock_reader();
        *store = Box::new(fresh);
        *reader = new_reader;
        self.set_forced_refusal(None);
        Ok(())
    }
}

struct RebuildableViewReader {
    cell: Arc<RebuildableViewCell>,
}

impl ViewReader for RebuildableViewReader {
    fn checkpoint(&self) -> Lsn {
        let _swap = self.cell.lock_swap_read();
        let reader = self.cell.lock_reader().clone();
        match reader {
            Some(r) => r.checkpoint(),
            None => self.cell.lock_store().checkpoint(),
        }
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let _swap = self.cell.lock_swap_read();
        if let Some(reason) = self.cell.forced_refusal() {
            return Err(StoreError::Corrupt(reason));
        }
        if self.cell.is_seeding() {
            return Err(StoreError::Corrupt("view rebuild in progress".to_string()));
        }
        if self.cell.is_out_of_service() {
            return Err(StoreError::Corrupt("view is out of service".to_string()));
        }
        let reader = self.cell.lock_reader().clone();
        let res = match reader {
            Some(r) => r.get(key),
            None => self.cell.lock_store().get(key),
        };
        if res.is_ok() && self.cell.is_out_of_service() {
            return Err(StoreError::Corrupt("view is out of service".to_string()));
        }
        res
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        let _swap = self.cell.lock_swap_read();
        if let Some(reason) = self.cell.forced_refusal() {
            return Err(StoreError::Corrupt(reason));
        }
        if self.cell.is_seeding() {
            return Err(StoreError::Corrupt("view rebuild in progress".to_string()));
        }
        if self.cell.is_out_of_service() {
            return Err(StoreError::Corrupt("view is out of service".to_string()));
        }
        let reader = self.cell.lock_reader().clone();
        let res = match reader {
            Some(r) => r.scan(prefix, visit),
            None => self.cell.lock_store().scan(prefix, visit),
        };
        if res.is_ok() && self.cell.is_out_of_service() {
            return Err(StoreError::Corrupt("view is out of service".to_string()));
        }
        res
    }
}

struct RebuildableViewStore {
    cell: Arc<RebuildableViewCell>,
}

impl ViewStore for RebuildableViewStore {
    fn checkpoint(&self) -> Lsn {
        self.cell.lock_store().checkpoint()
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        self.cell.lock_store().commit(batch, checkpoint)
    }

    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        self.cell.lock_store().submit(batch, checkpoint)
    }

    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        self.cell.lock_store().poll_durable()
    }

    fn wait_durable(&mut self, timeout: Duration) {
        self.cell.lock_store().wait_durable(timeout)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.cell.lock_store().get(key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.cell.lock_store().scan(prefix, visit)
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        Some(Arc::new(RebuildableViewReader {
            cell: self.cell.clone(),
        }))
    }

    fn commit_count(&self) -> Option<u64> {
        self.cell.lock_store().commit_count()
    }

    fn commit_if_count(
        &mut self,
        batch: &ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<bool, StoreError> {
        self.cell
            .lock_store()
            .commit_if_count(batch, checkpoint, count)
    }

    fn submit_if_count(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<Option<Submitted>, StoreError> {
        self.cell
            .lock_store()
            .submit_if_count(batch, checkpoint, count)
    }

    fn set_catching_up(&mut self, catching_up: bool) -> Result<(), StoreError> {
        self.cell.lock_store().set_catching_up(catching_up)
    }

    fn damage(&self) -> Option<String> {
        self.cell.lock_store().damage()
    }

    fn pin(&self) -> Option<Lsn> {
        self.cell.lock_store().pin()
    }

    fn marks_cleared(&self) -> u64 {
        self.cell.lock_store().marks_cleared()
    }

    fn isolates_behind(&self) -> bool {
        self.cell.lock_store().isolates_behind()
    }

    fn is_durable(&self) -> bool {
        self.cell.is_durable
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        self.cell.lock_store().replace_all(entries, checkpoint)
    }

    fn serve(
        &mut self,
        anchor: &mut dyn FnMut(Lsn) -> Option<LogAnchor>,
    ) -> Result<(), StoreError> {
        self.cell.lock_store().serve(anchor)
    }

    fn step(&mut self) -> Result<u64, StoreError> {
        if let Some(reason) = self.cell.forced_refusal() {
            return Err(StoreError::Corrupt(reason));
        }
        self.cell.lock_store().step()
    }
}

/// Cloneable projection handle allowing a rebuilt [`ViewFollower`] to reuse
/// the partition's original [`Projection`] instance without requiring
/// `MakeView` to be `Send`.
pub(crate) struct SharedProjection<A: App> {
    name: String,
    inner: Arc<Mutex<Box<dyn Projection<A>>>>,
}

impl<A: App> Clone for SharedProjection<A> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            inner: self.inner.clone(),
        }
    }
}

impl<A: App> SharedProjection<A> {
    pub(crate) fn new(projection: Box<dyn Projection<A>>) -> Self {
        let name = projection.name().to_string();
        Self {
            name,
            inner: Arc::new(Mutex::new(projection)),
        }
    }
}

impl<A: App> Projection<A> for SharedProjection<A> {
    fn name(&self) -> &str {
        &self.name
    }

    fn project(
        &mut self,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        fact: &A::Fact,
        out: &mut ViewBatch,
    ) {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .project(lsn, at, key, fact, out);
    }

    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        fact: &A::Fact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .project_read(view, lsn, at, key, fact, out)
    }
}

/// Per-view metadata kept on [`PartFollowers`] so an out-of-service or skipped
/// view can be reseeded and restarted online.
pub(crate) struct ViewMeta<A: App> {
    at: usize,
    name: String,
    projection: SharedProjection<A>,
    cell: Arc<RebuildableViewCell>,
    shared_view: SharedView,
    open_reader: Box<dyn Fn() -> Result<Box<dyn LogReader>, EngineError> + Send>,
}

impl<A: App> ViewMeta<A> {
    pub(crate) fn new(
        name: String,
        projection: SharedProjection<A>,
        cell: Arc<RebuildableViewCell>,
        shared_view: SharedView,
        open_reader: Box<dyn Fn() -> Result<Box<dyn LogReader>, EngineError> + Send>,
    ) -> Self {
        Self {
            at: 0,
            name,
            projection,
            cell,
            shared_view,
            open_reader,
        }
    }
}

/// Inspects a freshly opened view store at startup before the first step.
///
/// * Reads `marks_cleared()` and `pin()` for health and startup free-space checks.
/// * A store with `damage()` goes directly out of service without checking `Behind`.
/// * When `last` is `Some(last)` (single-node partitions), refuses a checkpoint `at > last`
///   with [`EngineError::Snapshot`].
/// * An unmarked disk view (`isolates_behind()`) or a lag-capped view whose
///   checkpoint is behind `first` goes out of service wrapped in
///   [`OutOfServiceView`] instead of failing startup.
/// * Any other view behind `first` fails startup with [`RuntimeError::Behind`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_view(
    partition: PartitionId,
    name: &str,
    store: Box<dyn ViewStore>,
    first: Lsn,
    last: Option<Lsn>,
    capped: bool,
    start: &mut OpenedViewsStart,
    part_has_pin_capable: &mut bool,
) -> Result<(SharedView, Arc<RebuildableViewCell>, bool), RuntimeError> {
    let cleared = store.marks_cleared();
    if cleared > 0 {
        start
            .view_marks_cleared
            .push((partition, name.to_string(), cleared));
    }
    let pin = store.pin();
    let isolates = store.isolates_behind();
    if isolates || pin.is_some() {
        *part_has_pin_capable = true;
    }
    if let Some(mark_text) = store.damage() {
        start.views_out_of_service = start.views_out_of_service.saturating_add(1);
        start.follower_errors.push((
            partition,
            name.to_string(),
            format!("out of service: {mark_text}"),
        ));
        let cell = RebuildableViewCell::new(store);
        cell.set_forced_refusal(Some(mark_text));
        cell.set_out_of_service(true);
        let shared = SharedView::new(Box::new(RebuildableViewStore { cell: cell.clone() }));
        return Ok((shared, cell, true));
    }
    let at = store.checkpoint();
    if let Some(last) = last
        && at > last
    {
        return Err(RuntimeError::Partition {
            partition,
            error: EngineError::Snapshot(format!(
                "view {name:?} checkpoint was taken at {at}, but the log ends at {last}"
            )),
        });
    }
    if at.next() < first {
        if isolates || capped {
            let reason = format!(
                "view {name:?} of partition {partition} is at position {at}, behind the start of \
                 the log at position {first}; restore from a backup or peer, or drop the view"
            );
            // Drop the inner store now so any online backup handle fails
            // immediately instead of blocking behind an unstepped follower.
            drop(store);
            let wrapped: Box<dyn ViewStore> = Box::new(OutOfServiceView {
                checkpoint: at,
                pin,
                marks_cleared: cleared,
                reason: reason.clone(),
            });
            start.views_out_of_service = start.views_out_of_service.saturating_add(1);
            start.follower_errors.push((
                partition,
                name.to_string(),
                format!("out of service: {reason}"),
            ));
            let cell = RebuildableViewCell::new(wrapped);
            cell.set_forced_refusal(Some(reason));
            cell.set_out_of_service(true);
            let shared = SharedView::new(Box::new(RebuildableViewStore { cell: cell.clone() }));
            return Ok((shared, cell, true));
        }
        crate::runtime::reaches(partition, "view", name, at, first)?;
    }
    let cell = RebuildableViewCell::new(store);
    let shared = SharedView::new(Box::new(RebuildableViewStore { cell: cell.clone() }));
    Ok((shared, cell, false))
}

/// Parses `<first:020>.frame` batch filenames written by a replica's batch store.
fn parse_batch_frame(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".frame")?;
    (stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit()))
        .then(|| stem.parse::<u64>().ok())
        .flatten()
}

/// Reads exactly `buf.len()` bytes from `file` starting at `offset`, looping
/// across short reads until filled or EOF/error.
fn read_exact_at(file: &dyn zr_io::File, offset: u64, buf: &mut [u8]) -> bool {
    let mut read = 0usize;
    while read < buf.len() {
        match file.read_at(offset.saturating_add(read as u64), &mut buf[read..]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => read += n,
        }
    }
    true
}

/// Last log snapshot for which a standing backup pin was confirmed within its
/// byte and replication-group batch bounds.
#[derive(Clone, Copy, PartialEq, Eq)]
struct CheckedPin {
    pin: Lsn,
    first: Lsn,
    log_last: Option<Lsn>,
    inbox_batches: u64,
}

/// Replication-group batch cap applied to view backup pins so a pin never
/// consumes the `2 * snapshot_every` batch headroom reserved for snapshots.
pub(crate) struct GroupPinCap {
    pub(crate) limit: u64,
    pub(crate) log_dir: Arc<dyn Dir>,
}

impl GroupPinCap {
    /// Counts replica batches holding records at or after `from`, supporting
    /// both per-batch `.frame` directories and segmented `.rseg` + `park/`
    /// directories.
    fn held_batches(&self, from: Lsn) -> Option<u64> {
        let names = self.log_dir.list().ok()?;
        let mut segs: Vec<(u64, &str)> = Vec::new();
        let mut frames: Vec<u64> = Vec::new();
        for name in &names {
            if let Some(seq) = zr_store::segments::segment_of(name) {
                segs.push((seq, name.as_str()));
            } else if let Some(first) = parse_batch_frame(name) {
                frames.push(first);
            }
        }
        let park_dir = match self.log_dir.open_subdir(zr_store::segments::PARK_DIR) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => None,
            Err(_) => return None,
        };
        if segs.is_empty() && park_dir.is_none() {
            return Some(count_frame_dir(&*self.log_dir, &frames, from));
        }

        let mut batches: BTreeMap<u64, u64> = BTreeMap::new();
        if !segs.is_empty() {
            segs.sort_unstable_by_key(|&(seq, _)| seq);
            if let Some((layout, seg_units, seg_bytes)) =
                discover_segment_layout(&*self.log_dir, &segs)?
            {
                let mut scans = Vec::with_capacity(segs.len());
                for &(seq, name) in &segs {
                    let file = match self.log_dir.open(name) {
                        Ok(f) => f,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(_) => return None,
                    };
                    let len = match file.len() {
                        Ok(n) => n.min(seg_bytes),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(_) => return None,
                    };
                    let scan = zr_wal::segments::scan_segment(
                        layout,
                        seg_units,
                        seq,
                        len,
                        u64::MAX,
                        |at, dst| {
                            if !read_exact_at(&*file, at, dst) {
                                return Err(());
                            }
                            Ok(())
                        },
                    )
                    .ok()?;
                    scans.push(scan);
                }
                let empty = scans.iter().take_while(|s| s.units == 0).count();
                scans.drain(..empty);
                if !scans.is_empty() {
                    if let Ok(classed) = zr_wal::segments::class_log_with(
                        layout,
                        seg_units,
                        &scans,
                        &zr_wal::segments::Anchor::default(),
                    ) {
                        for kept in classed.batches {
                            let last = kept.header.map_or(u64::MAX, |h| h.last().0);
                            batches.insert(kept.first, last);
                        }
                    } else {
                        for scan in &scans {
                            for item in &scan.items {
                                match &item.kind {
                                    zr_wal::segments::ItemKind::Frame { header, .. } => {
                                        batches.insert(header.first.0, header.last().0);
                                    }
                                    zr_wal::segments::ItemKind::Mark(mark) => {
                                        for copy in &mark.copies {
                                            batches
                                                .entry(copy.header.first.0)
                                                .or_insert(copy.header.last().0);
                                        }
                                    }
                                    zr_wal::segments::ItemKind::Zero
                                    | zr_wal::segments::ItemKind::Other => {}
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(park) = park_dir {
            let park_names = match park.list() {
                Ok(list) => list,
                Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(_) => return None,
            };
            let park_frames: Vec<u64> = park_names
                .iter()
                .filter_map(|name| parse_batch_frame(name))
                .collect();
            merge_frame_dir(&*park, &park_frames, from, &mut batches);
        }
        if !frames.is_empty() {
            merge_frame_dir(&*self.log_dir, &frames, from, &mut batches);
        }
        Some(
            batches
                .iter()
                .filter(|&(&first, &last)| first >= from.0 || last >= from.0)
                .count() as u64,
        )
    }
}

/// Counts `.frame` batch files in `dir` holding records at or after `from`.
fn count_frame_dir(dir: &dyn Dir, frames: &[u64], from: Lsn) -> u64 {
    let mut after: u64 = 0;
    let mut straddle: Option<u64> = None;
    for &first in frames {
        if first >= from.0 {
            after = after.saturating_add(1);
        } else {
            straddle = Some(straddle.map_or(first, |prev| prev.max(first)));
        }
    }
    if let Some(first) = straddle
        && frame_last_lsn(dir, first).is_some_and(|last| last >= from.0)
    {
        after = after.saturating_add(1);
    }
    after
}

/// Merges `.frame` batch files from `dir` into `batches` (`first -> last`),
/// skipping frames whose exact span is already known from segments.
fn merge_frame_dir(dir: &dyn Dir, frames: &[u64], from: Lsn, batches: &mut BTreeMap<u64, u64>) {
    let mut straddle: Option<u64> = None;
    for &first in frames {
        if first >= from.0 {
            batches.entry(first).or_insert(first);
        } else if !batches.get(&first).is_some_and(|&last| last != u64::MAX) {
            straddle = Some(straddle.map_or(first, |prev| prev.max(first)));
        }
    }
    if let Some(first) = straddle
        && let Some(last) = frame_last_lsn(dir, first)
    {
        batches.insert(first, last);
    }
}

/// Reads the header of `<first:020>.frame` in `dir` and returns its last LSN.
fn frame_last_lsn(dir: &dyn Dir, first: u64) -> Option<u64> {
    let fname = format!("{first:020}.frame");
    let file = dir.open(&fname).ok()?;
    let mut head = [0u8; zr_wal::batch::BATCH_HEADER];
    if !read_exact_at(&*file, zr_store::batches::BATCH_AT, &mut head) {
        return None;
    }
    let (header, _) = zr_wal::batch::decode_replica_batch_header_mark(&head).ok()?;
    Some(header.last().0)
}

/// Discovers `(layout, segment_units, segment_bytes)` read-only from the first
/// headed `.rseg` file in `segs`. Returns `Some(None)` if all files are blank
/// or removed, and `None` on transient I/O errors.
fn discover_segment_layout(
    dir: &dyn Dir,
    segs: &[(u64, &str)],
) -> Option<Option<(zr_wal::segments::Layout, u32, u64)>> {
    const SEG_HEADER_BYTES: usize = 64;
    for &(seq, name) in segs {
        let file = match dir.open(name) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let len = match file.len() {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        if len < SEG_HEADER_BYTES as u64 {
            continue;
        }
        let mut head = [0u8; SEG_HEADER_BYTES];
        if !read_exact_at(&*file, 0, &mut head) || head.iter().all(|&b| b == 0) {
            continue;
        }
        let Some((hdr, unit, secret)) = zr_wal::segments::ReplicaSegment::inspect(&head) else {
            continue;
        };
        if hdr.seq != seq || len < u64::from(unit) || !hdr.size.is_multiple_of(u64::from(unit)) {
            continue;
        }
        let Some(layout) = zr_wal::segments::Layout::new(unit, secret) else {
            continue;
        };
        let Ok(seg_units) = u32::try_from(hdr.size / u64::from(unit)) else {
            continue;
        };
        if seg_units < zr_wal::segments::MIN_SEGMENT_UNITS {
            continue;
        }
        let mut first_unit = vec![0u8; unit as usize];
        if !read_exact_at(&*file, 0, &mut first_unit) {
            continue;
        }
        if zr_wal::segments::ReplicaSegment::decode(&first_unit, layout)
            .is_some_and(|decoded| decoded.seq == seq)
        {
            return Some(Some((layout, seg_units, hdr.size)));
        }
    }
    Some(None)
}

/// Runs `work`, and returns what a panic in it said.
fn guarded<R>(work: impl FnOnce() -> R) -> Result<R, String> {
    catch_unwind(AssertUnwindSafe(work)).map_err(|payload| panic_text(&*payload))
}

/// Published lag state for one follower, updated on the follower thread and
/// read by health and partition statistics without touching the partition
/// thread.
struct FollowerSlot {
    kind: FollowerKind,
    name: String,
    leader_only: bool,
    active: AtomicBool,
    position: AtomicU64,
    last_progress: AtomicU64,
    behind_since: AtomicU64,
    cut: AtomicBool,
}

impl FollowerSlot {
    fn new(
        kind: FollowerKind,
        name: String,
        leader_only: bool,
        pos: Lsn,
        log_last: Lsn,
        now_stamp: u64,
    ) -> Self {
        let behind = if log_last > pos { now_stamp } else { 0 };
        FollowerSlot {
            kind,
            name,
            leader_only,
            active: AtomicBool::new(true),
            position: AtomicU64::new(pos.0),
            last_progress: AtomicU64::new(now_stamp),
            behind_since: AtomicU64::new(behind),
            cut: AtomicBool::new(false),
        }
    }

    fn observe(&self, pos: Lsn, log_last: Lsn, now_stamp: u64) {
        self.position.store(pos.0, Ordering::Release);
        if log_last > pos {
            let _ = self.behind_since.compare_exchange(
                0,
                now_stamp,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        } else {
            fence(Ordering::SeqCst);
            self.behind_since.store(0, Ordering::Relaxed);
        }
    }

    fn record(&self, pos: Lsn, log_last: Lsn, progressed: bool, now_stamp: u64) {
        self.position.store(pos.0, Ordering::Release);
        if progressed {
            self.last_progress.store(now_stamp, Ordering::Relaxed);
            fence(Ordering::SeqCst);
            self.behind_since.store(
                if log_last > pos { now_stamp } else { 0 },
                Ordering::Relaxed,
            );
        } else if log_last > pos {
            let _ = self.behind_since.compare_exchange(
                0,
                now_stamp,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        } else {
            fence(Ordering::SeqCst);
            self.behind_since.store(0, Ordering::Relaxed);
        }
    }

    fn deactivate(&self) {
        self.active.store(false, Ordering::Relaxed);
    }

    fn activate(&self, pos: Lsn, log_last: Lsn, now_stamp: u64) {
        self.active.store(true, Ordering::Relaxed);
        self.cut.store(false, Ordering::Relaxed);
        self.record(pos, log_last, true, now_stamp);
    }

    fn set_cut(&self, cut: bool) {
        self.cut.store(cut, Ordering::Relaxed);
    }
}

/// Published lag state for every follower of one partition.
pub(crate) struct FollowerLagTable {
    partition: PartitionId,
    slow_after: Duration,
    can_measure_bytes: bool,
    reader: Mutex<Box<dyn LogReader>>,
    slots: Vec<FollowerSlot>,
    retention_warnings: Mutex<Vec<String>>,
}

impl FollowerLagTable {
    /// Whether this partition's log reader reports held bytes.
    pub(crate) fn can_measure_bytes(&self) -> bool {
        self.can_measure_bytes
    }

    /// Replaces the current non-fatal log retention warnings for this partition.
    pub(crate) fn set_retention_warnings(&self, warnings: Vec<String>) {
        *self
            .retention_warnings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = warnings;
    }

    /// Returns a snapshot of this partition's active log retention warnings.
    pub(crate) fn retention_warnings(&self) -> Vec<String> {
        self.retention_warnings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns `(reader.last(), held_bytes(from))` under the lag reader lock.
    pub(crate) fn held_bytes(&self, from: Lsn) -> (Lsn, Option<u64>) {
        let reader = self
            .reader
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let last = reader.last();
        let bytes = if !self.can_measure_bytes {
            None
        } else if from > last {
            Some(0)
        } else {
            reader.held_bytes(from)
        };
        (last, bytes)
    }

    /// Marks every slot inactive when a partition's followers are given up so
    /// snapshots stop reporting stale active follower lag.
    pub(crate) fn deactivate_all(&self) {
        for slot in &self.slots {
            slot.deactivate();
        }
        self.set_retention_warnings(Vec::new());
    }

    /// Evaluates view and non-leader-only sink liveness against `commit` and
    /// whether the replica is currently healing (`healing`), returning
    /// `(views_live, skipped_views, sinks_live)`.
    pub(crate) fn views_and_sinks_state(
        &self,
        commit: Lsn,
        healing: bool,
    ) -> (bool, Vec<String>, bool) {
        let first = self
            .reader
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .first()
            .unwrap_or(Lsn(1));
        let mut views_live = true;
        let mut skipped_views = Vec::new();
        let mut sinks_live = true;
        for slot in &self.slots {
            let active = slot.active.load(Ordering::Relaxed);
            let cut = slot.cut.load(Ordering::Relaxed);
            let pos = Lsn(slot.position.load(Ordering::Acquire));
            match slot.kind {
                FollowerKind::View => {
                    let skipped = !active || pos.next() < first;
                    if skipped && !healing {
                        skipped_views.push(slot.name.clone());
                    }
                    if healing || skipped || cut || pos < commit {
                        views_live = false;
                    }
                }
                FollowerKind::Sink if !slot.leader_only => {
                    if healing || !active || cut || pos.next() < first || pos < commit {
                        sinks_live = false;
                    }
                }
                FollowerKind::Snapshot | FollowerKind::BlobPins | FollowerKind::Sink => {}
            }
        }
        (views_live, skipped_views, sinks_live)
    }

    /// Reads lag for every active follower as of `now`.
    pub(crate) fn snapshot(&self, now: Instant) -> Vec<FollowerLag> {
        let now_stamp = watch::stamp(now);
        let reader = self
            .reader
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let durable = reader.last();
        let mut out = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            if !slot.active.load(Ordering::Relaxed) {
                continue;
            }
            let pos = Lsn(slot.position.load(Ordering::Acquire));
            let records = durable.0.saturating_sub(pos.0);
            let bytes = if !self.can_measure_bytes {
                None
            } else if records == 0 {
                Some(0)
            } else {
                reader.held_bytes(pos.next())
            };
            let last_stamp = slot.last_progress.load(Ordering::Relaxed);
            let since_progress = if last_stamp == 0 {
                Duration::ZERO
            } else {
                watch::since(last_stamp, now)
            };
            let slow = if records == 0 || self.slow_after.is_zero() {
                false
            } else {
                let mut behind = slot.behind_since.load(Ordering::Relaxed);
                if behind == 0 {
                    // Stamp the first moment we observe the follower behind
                    // while the follower thread has not yet reported it (for
                    // example, when blocked inside another follower's step).
                    match slot.behind_since.compare_exchange(
                        0,
                        now_stamp,
                        Ordering::SeqCst,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            if slot.position.load(Ordering::Acquire) != pos.0 {
                                let _ = slot.behind_since.compare_exchange(
                                    now_stamp,
                                    0,
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                );
                                behind = 0;
                            } else {
                                behind = now_stamp;
                            }
                        }
                        Err(actual) => behind = actual,
                    }
                }
                behind != 0 && watch::since(behind, now) >= self.slow_after
            };
            let cut = slot.cut.load(Ordering::Relaxed);
            out.push(FollowerLag {
                partition: self.partition,
                kind: slot.kind,
                follower: slot.name.clone(),
                records,
                bytes,
                since_progress,
                slow,
                cut,
            });
        }
        out
    }
}

/// When a follower that failed or panicked is tried again.
///
/// Ordinary errors wait [`RETRY`] on that follower alone without affecting
/// other followers of the partition. Panics double their wait from
/// [`PANIC_RETRY`] up to [`PANIC_RETRY_MAX`] until the follower gets past
/// where it last panicked.
#[derive(Clone, Copy, Default)]
struct Backoff {
    /// How many times it has panicked without getting past `mark` since.
    panics: u32,
    /// Where it was when it last panicked.
    mark: Lsn,
    error_until: Option<Instant>,
    panic_until: Option<Instant>,
}

impl Backoff {
    /// Whether it still waits at `now`.
    fn waits(&self, now: Instant) -> bool {
        self.error_until.is_some_and(|until| now < until)
            || self.panic_until.is_some_and(|until| now < until)
    }

    /// When it may run next, if it is waiting at `now`.
    fn due(&self, now: Instant) -> Option<Instant> {
        let ready = match (self.error_until, self.panic_until) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        ready.filter(|&until| until > now)
    }

    /// It returned an error at `now`.
    fn failed(&mut self, now: Instant) {
        self.error_until = Some(now + RETRY);
    }

    /// Drops an error retry wait (leaving any panic back-off in place).
    fn clear_error(&mut self) {
        self.error_until = None;
    }

    /// It panicked at `now`, having got to `at`.
    fn panicked(&mut self, now: Instant, at: Lsn) {
        let wait = PANIC_RETRY
            .saturating_mul(1 << self.panics.min(16))
            .min(PANIC_RETRY_MAX);
        self.panics = self.panics.saturating_add(1);
        self.mark = at;
        self.error_until = None;
        self.panic_until = Some(now + wait);
    }

    /// A step went well and left it at `at`. Only once it is past where it
    /// last panicked does the next panic count as a first one again: a
    /// follower that starts over, gets as far as before and panics there
    /// again has not got anywhere.
    fn got_to(&mut self, at: Lsn) {
        self.error_until = None;
        self.panic_until = None;
        if self.panics > 0 && at > self.mark {
            *self = Backoff::default();
        }
    }
}

/// Maximum durable log records applied per disk-standby follower round.
const DISK_APPLY_BATCH: usize = 64;

/// Maximum flush/merge steps executed when sealing a checkpoint at shutdown.
const DISK_SHUTDOWN_STEPS: usize = 4_096;

/// Current wall-clock timestamp in milliseconds since the Unix epoch.
fn wall_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Single-node standby driver backing an application's tables with a
/// [`DiskStore`] instead of an in-memory snapshot copy.
pub(crate) struct DiskStandby<A: App> {
    partition: PartitionId,
    core: Core<A>,
    store: DiskStore,
    reader: Box<dyn LogReader>,
    explicit_export_bytes: Option<u64>,
    idem_entries: usize,
    idem_bytes: usize,
    legacy_max: Option<u64>,
    last_sealed_boundary: u64,
    newest_sealed_lsn: Lsn,
    dirty_version: bool,
    last_window_ns: u64,
    window_bytes_moved: u64,
    window_io_ns: u64,
    window_peak_runs_owed: u64,
    window_refused_base: u64,
    window_log_bytes: u64,
    window_log_since_ns: u64,
    window_bg_occurred: bool,
    window_scrub_active: bool,
    small_buf: Vec<u8>,
    had_transient_note: bool,
    had_sticky_note: bool,
    last_free_refresh_ns: u64,
    stalled_piece_free: Option<u64>,
    dispatched_pieces: BTreeMap<Piece, PlannedPiece>,
    withheld_pieces: Vec<(PlannedPiece, Instant)>,
    device: Option<Arc<SharedDeviceState>>,
    partition_rule: PartitionRule,
    timer_factory: Option<TimerStoreFactory>,
    idem_factory: Option<IdemStoreFactory>,
    need_peer_snapshot: bool,
    l0_hard: u64,
    pending_seal_notes: BTreeMap<u64, SealNote>,
    transfer: Option<Arc<PartitionTransferHandle>>,
    is_group: bool,
}

type SealNote = (Lsn, Timestamp, Vec<(u32, Lsn, u64)>, (u64, bool));

impl<A: App> Drop for DiskStandby<A> {
    fn drop(&mut self) {
        if let Some(dev) = &self.device {
            dev.remove_partition(self.partition);
        }
    }
}

impl<A: App> DiskStandby<A> {
    /// Creates a disk-backed standby starting from an already-opened and
    /// WAL-replayed `(core, store)` pair.
    pub(crate) fn new(
        partition: PartitionId,
        core: Core<A>,
        store: DiskStore,
        reader: Box<dyn LogReader>,
        cfg: &RuntimeConfig,
        start_ns: u64,
    ) -> DiskStandby<A> {
        let (last_sealed_boundary, newest_sealed_lsn) = store
            .levels()
            .kept_seals()
            .last()
            .map_or((0, Lsn::ZERO), |seal| (seal.boundary, Lsn(seal.position)));
        let refused_base = store.admission().refused_total();
        DiskStandby {
            partition,
            core,
            store,
            reader,
            explicit_export_bytes: cfg.export_bytes,
            idem_entries: cfg.engine.idem_entries,
            idem_bytes: cfg.engine.idem_bytes,
            legacy_max: cfg.engine.effective_idem_legacy_max_records(),
            last_sealed_boundary,
            newest_sealed_lsn,
            dirty_version: false,
            last_window_ns: start_ns,
            window_bytes_moved: 0,
            window_io_ns: 0,
            window_peak_runs_owed: 0,
            window_refused_base: refused_base,
            window_log_bytes: 0,
            window_log_since_ns: start_ns,
            window_bg_occurred: false,
            window_scrub_active: false,
            small_buf: Vec::new(),
            had_transient_note: false,
            had_sticky_note: false,
            last_free_refresh_ns: start_ns,
            stalled_piece_free: None,
            dispatched_pieces: BTreeMap::new(),
            withheld_pieces: Vec::new(),
            device: None,
            partition_rule: PartitionRule::default(),
            timer_factory: None,
            idem_factory: None,
            need_peer_snapshot: false,
            l0_hard: cfg.disk_state.as_ref().map_or(16, |d| d.l0_hard),
            pending_seal_notes: BTreeMap::new(),
            transfer: None,
            is_group: false,
        }
    }

    /// Configures group-mode metadata, factories, transfer handle, and D376
    /// peer-repair gating on this disk standby.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn configure_group(
        &mut self,
        partition_rule: PartitionRule,
        timer_factory: Option<TimerStoreFactory>,
        idem_factory: Option<IdemStoreFactory>,
        need_peer_snapshot: bool,
        transfer: Option<Arc<PartitionTransferHandle>>,
    ) {
        self.partition_rule = partition_rule;
        self.timer_factory = timer_factory;
        self.idem_factory = idem_factory;
        self.need_peer_snapshot = need_peer_snapshot;
        self.transfer = transfer;
        self.is_group = true;
    }

    pub(crate) fn need_peer_snapshot(&self) -> bool {
        self.need_peer_snapshot
    }

    pub(crate) fn core(&self) -> &Core<A> {
        &self.core
    }

    pub(crate) fn store_mut(&mut self) -> &mut DiskStore {
        &mut self.store
    }

    pub(crate) fn clear_dirty_version(&mut self) {
        self.dirty_version = false;
    }

    pub(crate) fn apply_batch_for_copy(&mut self) -> (bool, Option<String>, Option<LogError>) {
        self.apply_batch(DISK_APPLY_BATCH)
    }

    fn pieces_busy(&self) -> bool {
        !self.dispatched_pieces.is_empty()
            || !self.withheld_pieces.is_empty()
            || self.store.pending_piece_count() > 0
    }

    fn dispatch_merge_pieces(&mut self, link: &DiskTablesLink) -> Result<bool, StoreError> {
        let pieces = self.store.take_dispatchable_pieces()?;
        if pieces.is_empty() {
            return Ok(false);
        }
        for p in &pieces {
            self.dispatched_pieces.insert(p.id, p.clone());
        }
        link.device.enqueue_merge_pieces(self.partition, pieces);
        Ok(true)
    }

    fn refresh_disk_space_guard(
        &mut self,
        link: &DiskTablesLink,
        tables: &FollowerTables<A>,
        now_ns: u64,
        force: bool,
    ) {
        const FREE_SPACE_REFRESH_NS: u64 = 100_000_000;
        if !force
            && !self.had_transient_note
            && !self.store.merges_stalled()
            && now_ns.saturating_sub(self.last_free_refresh_ns) < FREE_SPACE_REFRESH_NS
        {
            return;
        }
        self.last_free_refresh_ns = now_ns;
        let free_opt = self.store.refresh_disk_free_bytes();
        let reserve = self.store.disk_account(1).log_reserve_bytes;
        if self.store.merges_stalled() {
            let can_resume = match (free_opt, self.store.next_piece_required_bytes()) {
                (_, None) => true,
                (None, Some(_)) => true,
                (Some(free), Some(need)) => {
                    free.checked_sub(need).is_some_and(|rem| rem >= reserve)
                        || self.stalled_piece_free.is_some_and(|prev| free > prev)
                }
            };
            if can_resume {
                self.store.set_merges_stalled(false);
                self.stalled_piece_free = None;
            }
        }
        if let Some(free) = free_opt
            && let Some(need) = self.store.next_piece_required_bytes()
            && !free.checked_sub(need).is_some_and(|rem| rem >= reserve)
        {
            // Release expired transfer/view/export pins and sweep any newly unpinned runs.
            let _ = self.store.transfer_pins().expire_stale(now_ns);
            let _ = link.view_pool.enforce(now_ns);
            self.store.set_reader_pins(tables.collect_disk_pins());
            let _ = self.store.reclaim_unpinned();
        }
    }

    pub(crate) fn applied(&self) -> Lsn {
        self.core.applied()
    }

    fn last(&self) -> Lsn {
        self.reader.last()
    }

    fn first(&self) -> Option<Lsn> {
        self.reader.first()
    }

    fn newest_sealed_position(&self) -> Lsn {
        self.newest_sealed_lsn
    }

    pub(crate) fn duplicate_core(&mut self) -> Result<Core<A>, String> {
        if !self.core.snapshot_kernel(&mut self.small_buf) {
            return Err("application does not support kernel snapshots".to_string());
        }
        let mut copy = Core::restore_with_aux_factories(
            self.core.app().clone(),
            self.partition,
            self.idem_entries,
            self.idem_bytes,
            self.core.applied(),
            &self.small_buf,
            self.timer_factory.clone(),
            self.idem_factory.clone(),
        )
        .map_err(|e| e.to_string())?;
        copy.set_partition_rule(self.partition_rule);
        copy.set_idem_legacy_max_records(self.legacy_max);
        Ok(copy)
    }

    fn sync_view_pool(&mut self, link: &DiskTablesLink, tables: &FollowerTables<A>, now_ns: u64) {
        let pid = u64::from(self.partition);
        let live_ids: BTreeSet<_> = self
            .store
            .levels()
            .installed()
            .file_ids()
            .into_iter()
            .collect();
        link.view_pool.update_live_files(pid, live_ids);
        if self.explicit_export_bytes.is_none() {
            link.view_pool
                .set_partition_export_bytes(pid, default_export_bytes(self.store.live_run_bytes()));
        }
        let _ = link.device.sync_view_pool(&link.view_pool);
        let _ = link.view_pool.enforce(now_ns);
        self.store.set_reader_pins(tables.collect_disk_pins());
        if let Some(pstats) = link.view_pool.partition_stats(pid) {
            self.store.set_reader_health_counts(
                pstats.views_made_exports,
                pstats.views_revoked_for_budget,
            );
        }
    }

    fn apply_batch(&mut self, max: usize) -> (bool, Option<String>, Option<LogError>) {
        let from = self.core.applied().next();
        if self.store.must_wait() || from > self.reader.last() {
            return (false, None, None);
        }
        let DiskStandby {
            core,
            store,
            reader,
            small_buf,
            pending_seal_notes,
            ..
        } = self;
        let mut applied_any = false;
        let mut paused_backpressure = false;
        let mut read_bytes = 0u64;
        let mut fatal: Option<String> = None;
        let read_res = reader.read(from, max, &mut |lsn, payload| {
            let Some(writer) = store.record(lsn) else {
                let detail = "disk state store refused record".to_string();
                fatal = Some(
                    EngineError::Record {
                        lsn,
                        error: CodecError::new(detail.clone()),
                    }
                    .to_string(),
                );
                return Err(LogError::Corrupt { lsn, detail });
            };
            if let Err(err) = core.apply_record_to(lsn, payload, writer) {
                let detail = err.to_string();
                fatal = Some(detail.clone());
                return Err(LogError::Corrupt { lsn, detail });
            }
            let plen = payload.len() as u64;
            store.record_log_write(plen);
            read_bytes = read_bytes.saturating_add(plen);
            let will_cp = store.will_freeze_checkpoint();
            let small = if will_cp {
                if !core.snapshot_kernel(small_buf) {
                    let detail = "application does not support kernel snapshots".to_string();
                    fatal = Some(detail.clone());
                    return Err(LogError::Corrupt { lsn, detail });
                }
                small_buf.clone()
            } else {
                Vec::new()
            };
            if let Some(boundary) = store.end_record(small)
                && will_cp
            {
                let rof = core.read_only_fence();
                pending_seal_notes.insert(
                    boundary,
                    (
                        lsn,
                        core.at(),
                        core.incarnations().to_vec(),
                        (rof.current_epoch(), rof.is_fenced()),
                    ),
                );
            }
            applied_any = true;
            if store.must_wait() {
                // Stop reading further records immediately once frozen tables or
                // runs owed reach the admission cap so flushes run before more
                // memtables pile up.
                paused_backpressure = true;
                return Err(LogError::Corrupt {
                    lsn,
                    detail: String::new(),
                });
            }
            Ok(())
        });
        if applied_any {
            self.dirty_version = true;
            self.window_log_bytes = self.window_log_bytes.saturating_add(read_bytes);
            self.window_bytes_moved = self.window_bytes_moved.saturating_add(read_bytes);
        }
        let log_err = if fatal.is_some() || paused_backpressure {
            None
        } else {
            read_res.err()
        };
        (applied_any, fatal, log_err)
    }

    fn step_rate_and_background(&mut self, link: &DiskTablesLink, now_ns: u64) -> bool {
        if self.device.is_none() {
            self.device = Some(Arc::clone(&link.device));
        }
        link.device.publish_partition_state(
            self.partition,
            self.store.frozen_count() > 0,
            self.pieces_busy(),
            self.window_log_bytes,
            self.window_log_since_ns,
        );
        let mut bg_progress = false;
        // Elect the lowest active partition on the shared device to step
        // background device measurement and serialize `state-device/{measure,device}.tmp`.
        if link.device.is_measure_driver(self.partition) {
            let mut canonical = link.device.lock_io();
            let activity = link.device.take_device_activity(now_ns);
            SharedDeviceState::reconcile(
                &mut canonical,
                self.store.rate_monitor_mut().record_mut(),
            );
            let step = {
                let mut scrub_guard = link.device.lock_scrubber();
                let scrubber = scrub_guard.as_mut().map(|s| &mut s.scrubber);
                self.store
                    .step_background_measure(wall_now_ms(), activity, scrubber, None)
            };
            SharedDeviceState::reconcile(
                &mut canonical,
                self.store.rate_monitor_mut().record_mut(),
            );
            match step {
                Ok(BackgroundStep::Running { .. }) => {
                    link.device.set_bg_active(true);
                    self.window_bg_occurred = true;
                    bg_progress = true;
                }
                Ok(BackgroundStep::Completed { .. }) => {
                    link.device.set_bg_active(false);
                    self.window_bg_occurred = true;
                    // Update the shared pool and merge pool with `min(B, L)`, not raw lifted `B`.
                    let eff = effective_device_rate(&canonical);
                    let _ = link.view_pool.update_device_rate(eff);
                    drop(canonical);
                    link.device.sync_merge_pool_rate(eff);
                }
                Ok(BackgroundStep::Abandoned { .. }) => {
                    link.device.set_bg_active(false);
                    self.window_bg_occurred = true;
                }
                Ok(
                    BackgroundStep::Idle
                    | BackgroundStep::WaitingForQuiet
                    | BackgroundStep::CapReached { .. },
                )
                | Err(_) => {
                    link.device.set_bg_active(false);
                }
            }
        } else if link.device.is_bg_active() {
            self.window_bg_occurred = true;
        }
        self.window_peak_runs_owed = self.window_peak_runs_owed.max(self.store.runs_owed());
        let elapsed = now_ns.saturating_sub(self.last_window_ns);
        if elapsed >= RATE_WINDOW_NS {
            let loader_read_bytes = link.take_loader_read_bytes();
            let refused_now = self.store.admission().refused_total();
            let bg_now = link.device.is_bg_active();
            // Inline per-partition standbys do not own merge-pool threads, so they lack a
            // real thread-time split and whole-device read/read-back totals. Leave `thread_time`
            // empty (`VoidNoThreadTime`) and do not persist `L` from inline samples (#303).
            let sample = RateWindowSample {
                end_ns: now_ns,
                wall_ms: wall_now_ms(),
                duration_ns: elapsed,
                bytes_moved: self.window_bytes_moved.saturating_add(loader_read_bytes),
                loader_read_bytes,
                scrub_active: self.window_scrub_active,
                hold_occurred: false,
                background_run_occurred: self.window_bg_occurred || bg_now,
                backlogged: self.window_peak_runs_owed > 2,
                runs_owed: self.window_peak_runs_owed,
                commands_refused: refused_now.saturating_sub(self.window_refused_base),
                thread_time: ThreadTimeSplit::default(),
                piece_waiting_ns: 0,
            };
            let _ = self.store.rate_monitor_mut().record_window(sample);
            let mut canonical = link.device.lock_io();
            SharedDeviceState::reconcile(
                &mut canonical,
                self.store.rate_monitor_mut().record_mut(),
            );
            let eff = effective_device_rate(&canonical);
            let _ = link.view_pool.update_device_rate(eff);
            drop(canonical);
            link.device.sync_merge_pool_rate(eff);
            let _ = self.window_io_ns;
            self.last_window_ns = now_ns;
            self.window_bytes_moved = 0;
            self.window_io_ns = 0;
            self.window_peak_runs_owed = self.store.runs_owed();
            self.window_refused_base = refused_now;
            self.window_log_bytes = 0;
            self.window_log_since_ns = now_ns;
            self.window_bg_occurred = bg_now;
            self.window_scrub_active = false;
            link.device.publish_partition_state(
                self.partition,
                self.store.frozen_count() > 0,
                self.pieces_busy(),
                0,
                now_ns,
            );
        }
        bg_progress
    }
}

/// The followers of one partition.
pub(crate) struct PartFollowers<A: App> {
    pub(crate) partition: PartitionId,
    pub(crate) replica: Option<Replica<A>>,
    /// Disk-backed single-node standby driving flushes, merges, checkpoints,
    /// and shared reader view-pool enforcement when `disk_state` is enabled.
    pub(crate) disk_standby: Option<DiskStandby<A>>,
    /// Views, sinks and blob pins.
    pub(crate) others: Vec<Box<dyn Follower>>,
    /// Kind of each entry in `others`.
    kinds: Vec<FollowerKind>,
    /// Whether each entry in `others` is a `SinkMode::LeaderOnly` sink.
    leader_only: Vec<bool>,
    /// Optional lag byte cap for each entry in `others` (sinks and views).
    caps: Vec<Option<u64>>,
    /// Health note recorded when an entry in `others` was cut at its cap.
    cut_notes: Vec<Option<String>>,
    /// Whether each entry in `others` has already been transitioned out of
    /// service (counted once in `Shared::views_out_of_service` and skipped).
    out_of_service: Vec<bool>,
    /// Highest backup pin position permanently dropped for each entry in `others`.
    dropped_pins: Vec<Option<Lsn>>,
    /// Last log snapshot for which each entry's standing backup pin passed its
    /// byte and batch bounds, avoiding redundant scans on idle rounds.
    checked_pins: Vec<Option<CheckedPin>>,
    /// Replication-group batch cap for view backup pins (`max_batches - 2 * snapshot_every`).
    pub(crate) group_pin_cap: Option<GroupPinCap>,
    /// Optional directory handle queried for `free_bytes()` when computing
    /// non-fatal log retention warnings.
    pub(crate) log_free_dir: Option<Arc<dyn Dir>>,
    /// Configured `ReplicaConfig::max_batches` in group mode for non-fatal log
    /// retention warnings.
    pub(crate) max_batches: Option<u64>,
    /// Last set of retention warnings published to `self.lag`.
    last_retention_warnings: Vec<String>,
    /// Cached `(checked_at, free_bytes)` sample to avoid querying statfs on every round.
    last_free_sample: Option<(Instant, Option<u64>)>,
    /// Shared lag table read by `health()` and `stats_snapshot()`.
    lag: Option<Arc<FollowerLagTable>>,
    /// Index of `replica` in `lag.slots`, if present.
    replica_slot: Option<usize>,
    /// Index of each entry in `others` inside `lag.slots`.
    other_slots: Vec<usize>,
    /// How far the log has been released.
    pub(crate) released: Lsn,
    /// For a partition of a group: how its standby starts again once its
    /// replica installed a snapshot from a peer.
    pub(crate) restart: Option<StandbyStart<A>>,
    /// The position of the last snapshot installed from a peer that the
    /// standby started again from.
    restarted: Lsn,
    /// Last installed peer snapshot position whose standby restart returned an
    /// error, so retry back-off still throttles repeated disk failures while a
    /// freshly installed snapshot immediately bypasses a stale log-release wait.
    restart_failed: Lsn,
    /// Generation of committed incarnation boundaries last checked against the
    /// standby and its snapshot directory.
    pub(crate) boundaries_gen: u64,
    /// Subscriptions catching up. They do not hold the log back: one whose
    /// history is released before it is read lags (D275).
    catch_up: CatchUpFollower<Stamped<A>>,
    /// While health holds a note of damage that a catch-up met: the highest
    /// position of the damage it noted since the note was put up.
    damage_at: Option<Lsn>,
    /// Edges given an item of a catch-up, to wake.
    touched: Vec<u32>,
    /// When the copy that snapshots are taken from is tried again after a
    /// failure or panic.
    replica_wait: Backoff,
    /// The same for each of `others`.
    waits: Vec<Backoff>,
    /// When the partition's round is tried again after a panic that no
    /// follower's own guard caught.
    broken: Backoff,
    /// Whether the standby of a partition of a group was given up after the
    /// application panicked in it. Its replica leaves the group, and nobody
    /// is handed a copy of it.
    left: bool,
    /// The scrub of the partition's log, if it has one and the scrub is on.
    pub(crate) scrub: Option<Paced>,
    /// For an application with tables: the ends of the queues to the
    /// partition, and when its standby last published a version.
    pub(crate) tables: Option<FollowerTables<A>>,
    /// Partition 0 of a group: the taker of the feed of system records the
    /// standby last handed the whole set to, 0 for none.
    fed: u64,
    /// Whether health was told that partition 0 of a group has no standby
    /// to feed the system records from.
    unfed: bool,
    /// Shared leadership and clock handle for leader-only sinks on this
    /// partition, when any are configured in a replication group.
    pub(crate) sink_lead: Option<SinkLead>,
    /// Newest verified durable snapshot position found when this partition
    /// opened, retained in case snapshots are disabled during this run.
    pub(crate) initial_snapshot: Lsn,
    /// Per-view metadata kept so an out-of-service or skipped view can be
    /// reseeded and restarted online.
    view_meta: Vec<ViewMeta<A>>,
    /// Per-view cells kept for all views (including single-node views without
    /// `view_meta`) so isolating a view at runtime also refuses direct reads.
    view_cells: Vec<(usize, Arc<RebuildableViewCell>)>,
    /// Single-node per-partition cryptographic erasure gate and dedicated log
    /// reader, present when `Builder::erase_key_store` is configured on a
    /// single-node runtime.
    pub(crate) erasure_gate: Option<(crate::erasure::RuntimeErasureGate, Box<dyn LogReader>)>,
    /// Observer cursor pins dropped after passing `observer_pin_bytes` or log
    /// retention, keyed by pin slot id.
    dropped_observer_pins: BTreeMap<u64, Lsn>,
}

impl<A: App> PartFollowers<A> {
    pub(crate) fn new(
        partition: PartitionId,
        catch_up: CatchUpFollower<Stamped<A>>,
    ) -> PartFollowers<A> {
        PartFollowers {
            partition,
            replica: None,
            disk_standby: None,
            others: Vec::new(),
            kinds: Vec::new(),
            leader_only: Vec::new(),
            caps: Vec::new(),
            cut_notes: Vec::new(),
            out_of_service: Vec::new(),
            dropped_pins: Vec::new(),
            checked_pins: Vec::new(),
            group_pin_cap: None,
            log_free_dir: None,
            max_batches: None,
            last_retention_warnings: Vec::new(),
            last_free_sample: None,
            lag: None,
            replica_slot: None,
            other_slots: Vec::new(),
            released: Lsn::ZERO,
            restart: None,
            restarted: Lsn::ZERO,
            restart_failed: Lsn::ZERO,
            boundaries_gen: 0,
            catch_up,
            damage_at: None,
            touched: Vec::new(),
            replica_wait: Backoff::default(),
            waits: Vec::new(),
            broken: Backoff::default(),
            left: false,
            scrub: None,
            tables: None,
            fed: 0,
            unfed: false,
            sink_lead: None,
            initial_snapshot: Lsn::ZERO,
            view_meta: Vec::new(),
            view_cells: Vec::new(),
            erasure_gate: None,
            dropped_observer_pins: BTreeMap::new(),
        }
    }

    /// Registers a view, sink or blob pin follower along with its kind and
    /// optional byte cap (sinks only).
    pub(crate) fn push_other(
        &mut self,
        kind: FollowerKind,
        follower: Box<dyn Follower>,
        cap: Option<u64>,
        leader_only: bool,
    ) {
        self.others.push(follower);
        self.kinds.push(kind);
        self.leader_only.push(leader_only);
        self.caps.push(cap);
        self.cut_notes.push(None);
        self.out_of_service.push(false);
        self.dropped_pins.push(None);
        self.checked_pins.push(None);
        self.waits.push(Backoff::default());
    }

    /// Registers a view follower, marking it already out of service when
    /// startup found a damage mark or isolated a behind disk or capped view.
    pub(crate) fn push_view(
        &mut self,
        follower: Box<dyn Follower>,
        cell: Arc<RebuildableViewCell>,
        cap: Option<u64>,
        out_of_service: bool,
        meta: Option<ViewMeta<A>>,
    ) {
        let at = self.others.len();
        self.others.push(follower);
        self.kinds.push(FollowerKind::View);
        self.leader_only.push(false);
        self.caps.push(cap);
        self.cut_notes.push(None);
        self.out_of_service.push(out_of_service);
        self.dropped_pins.push(None);
        self.checked_pins.push(None);
        self.waits.push(Backoff::default());
        self.view_cells.push((at, cell));
        if let Some(mut meta) = meta {
            meta.at = at;
            self.view_meta.push(meta);
        }
    }

    /// Reseeds view `name` with `seed`, constructs a fresh [`ViewFollower`]
    /// from its projection and log reader, clears any out-of-service state or
    /// follower health error, and advances the rebuilt follower to catch up
    /// with the local committed log.
    fn rebuild_view(
        &mut self,
        shared: &Shared<A>,
        name: &str,
        seed: ViewSeed,
    ) -> Result<Lsn, MembershipError> {
        let meta_idx = self
            .view_meta
            .iter()
            .position(|m| m.name == name)
            .ok_or_else(|| {
                MembershipError::Invalid(format!(
                    "no view named {name:?} on partition {}",
                    self.partition
                ))
            })?;
        let at = self.view_meta[meta_idx].at;
        let projection = self.view_meta[meta_idx].projection.clone();
        let cell = self.view_meta[meta_idx].cell.clone();
        let shared_view = self.view_meta[meta_idx].shared_view.clone();
        let reader = (self.view_meta[meta_idx].open_reader)().map_err(|err| {
            MembershipError::Failed(format!(
                "failed to open log reader while rebuilding view {name:?} on partition {}: {err}",
                self.partition
            ))
        })?;
        if let Err(err) = cell.apply_seed(&seed) {
            let reason = format!(
                "failed to seed view {name:?} on partition {}: {err}",
                self.partition
            );
            self.mark_out_of_service(shared, at, reason.clone());
            return Err(MembershipError::Failed(reason));
        }
        let mut rebuilt = ViewFollower::new(
            shared.app.clone(),
            self.partition,
            Box::new(projection),
            shared_view,
            reader,
        );
        // Catch up immediately against any batches already committed past `seed.checkpoint`.
        for _ in 0..64 {
            match guarded(|| rebuilt.step()) {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => break,
                Ok(Err(err)) => {
                    let reason = format!(
                        "rebuilt view {name:?} on partition {} failed during catch-up: {err}",
                        self.partition
                    );
                    self.mark_out_of_service(shared, at, reason.clone());
                    return Err(MembershipError::Failed(reason));
                }
                Err(panic_text) => {
                    let reason = format!(
                        "rebuilt view {name:?} on partition {} panicked during catch-up: \
                         {panic_text}",
                        self.partition
                    );
                    self.mark_out_of_service(shared, at, reason.clone());
                    return Err(MembershipError::Failed(reason));
                }
            }
        }
        let cp = rebuilt.settled();
        let log_last = rebuilt.log_last().unwrap_or(cp);
        self.others[at] = Box::new(rebuilt);
        if self.out_of_service.len() <= at {
            self.out_of_service.resize(at + 1, false);
        }
        if self.out_of_service[at] {
            self.out_of_service[at] = false;
            let _ =
                shared
                    .views_out_of_service
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        Some(n.saturating_sub(1))
                    });
        }
        cell.set_out_of_service(false);
        if let Some(wait) = self.waits.get_mut(at) {
            *wait = Backoff::default();
        }
        if let Some(cut_note) = self.cut_notes.get_mut(at) {
            *cut_note = None;
        }
        if let Some(pin) = self.dropped_pins.get_mut(at) {
            *pin = None;
        }
        if let Some(checked) = self.checked_pins.get_mut(at) {
            *checked = None;
        }
        if let Some(slot) = self.other_slot(at) {
            slot.activate(cp, log_last, watch::stamp(Instant::now()));
        }
        self.set_note(shared, name, None);
        Ok(cp)
    }

    /// Builds and attaches the shared lag table once every follower of this
    /// partition has been added.
    pub(crate) fn init_lag(
        &mut self,
        reader: Box<dyn LogReader>,
        slow_after: Duration,
        now: Instant,
    ) -> Arc<FollowerLagTable> {
        let now_stamp = watch::stamp(now);
        let log_last = reader.last();
        let can_measure_bytes = reader.held_bytes(Lsn(u64::MAX)).is_some();
        let has_standby = self.replica.is_some() || self.disk_standby.is_some();
        let mut slots = Vec::with_capacity(usize::from(has_standby) + self.others.len());
        self.replica_slot = if let Some(replica) = &self.replica {
            let index = slots.len();
            slots.push(FollowerSlot::new(
                FollowerKind::Snapshot,
                SNAPSHOTS.to_string(),
                false,
                replica.lag_from(),
                log_last,
                now_stamp,
            ));
            Some(index)
        } else if let Some(ds) = &self.disk_standby {
            let index = slots.len();
            slots.push(FollowerSlot::new(
                FollowerKind::Snapshot,
                SNAPSHOTS.to_string(),
                false,
                ds.applied(),
                log_last,
                now_stamp,
            ));
            Some(index)
        } else {
            None
        };
        self.other_slots.clear();
        for (at, follower) in self.others.iter().enumerate() {
            let kind = self.kinds.get(at).copied().unwrap_or(FollowerKind::Sink);
            let leader_only = self.leader_only.get(at).copied().unwrap_or(false);
            let index = slots.len();
            let slot = FollowerSlot::new(
                kind,
                follower.name().to_string(),
                leader_only,
                follower.lag_from(),
                log_last,
                now_stamp,
            );
            if self.out_of_service.get(at).copied().unwrap_or(false) {
                slot.set_cut(true);
                slot.deactivate();
            }
            slots.push(slot);
            self.other_slots.push(index);
        }
        let table = Arc::new(FollowerLagTable {
            partition: self.partition,
            slow_after,
            can_measure_bytes,
            reader: Mutex::new(reader),
            slots,
            retention_warnings: Mutex::new(Vec::new()),
        });
        self.lag = Some(table.clone());
        table
    }

    fn replica_slot(&self) -> Option<&FollowerSlot> {
        let index = self.replica_slot?;
        self.lag.as_ref()?.slots.get(index)
    }

    fn other_slot(&self, at: usize) -> Option<&FollowerSlot> {
        let &index = self.other_slots.get(at)?;
        self.lag.as_ref()?.slots.get(index)
    }

    /// Records current lag positions before stepping any follower so that if
    /// one follower blocks inside its step, every waiting follower's stall
    /// clock has already started.
    fn observe_all(&self, now: Instant) {
        let Some(table) = &self.lag else {
            return;
        };
        let now_stamp = watch::stamp(now);
        if let Some(index) = self.replica_slot
            && let Some(slot) = table.slots.get(index)
        {
            if let Some(replica) = &self.replica {
                slot.observe(replica.lag_from(), replica.last(), now_stamp);
            } else if let Some(ds) = &self.disk_standby {
                slot.observe(ds.applied(), ds.last(), now_stamp);
            }
        }
        for (at, follower) in self.others.iter().enumerate() {
            if self.out_of_service.get(at).copied().unwrap_or(false) {
                continue;
            }
            if let Some(&index) = self.other_slots.get(at)
                && let Some(slot) = table.slots.get(index)
            {
                let pos = follower.lag_from();
                let log_last = follower.log_last().unwrap_or(pos);
                slot.observe(pos, log_last, now_stamp);
            }
        }
    }

    /// Clears ordinary error back-offs once when shutdown begins so a
    /// follower that hit a transient error just before shutdown gets one
    /// final drain attempt. Dormant followers and panic back-offs stay in
    /// place.
    fn clear_error_waits(&mut self) {
        self.replica_wait.clear_error();
        for (at, wait) in self.waits.iter_mut().enumerate() {
            if !self.others.get(at).is_some_and(|f| f.is_dormant()) {
                wait.clear_error();
            }
        }
    }

    /// Earliest pending retry or backup poll deadline among this partition's
    /// followers.
    fn retry_due(&self, now: Instant) -> Option<Instant> {
        self.broken
            .due(now)
            .into_iter()
            .chain(self.replica_wait.due(now))
            .chain(
                self.waits
                    .iter()
                    .enumerate()
                    .filter(|(at, _)| !self.others.get(*at).is_some_and(|f| f.is_dormant()))
                    .filter_map(|(_, wait)| wait.due(now)),
            )
            .chain(
                self.others
                    .iter()
                    .filter_map(|f| f.poll_in().map(|wait| later(now, wait))),
            )
            .min()
    }

    /// Newest durable snapshot position known for this partition.
    fn newest_snapshot(&self, shared: &Shared<A>) -> Lsn {
        let mut newest = self.initial_snapshot;
        if let Some(replica) = &self.replica {
            newest = newest.max(replica.newest());
        }
        if let Some(ds) = &self.disk_standby {
            newest = newest.max(ds.newest_sealed_position());
        }
        if let Some(inbox) = shared.parts[self.partition as usize].group.get() {
            newest = newest.max(inbox.installed());
        }
        newest
    }

    /// Whether it has followers that look at the log on their own, as
    /// opposed to only catching subscriptions up when asked to.
    fn has_followers(&self) -> bool {
        self.replica.is_some()
            || self.disk_standby.is_some()
            || !self.others.is_empty()
            || self.erasure_gate.is_some()
    }

    fn has_completed_disk_pieces(&self) -> bool {
        self.tables
            .as_ref()
            .and_then(|t| t.disk_link())
            .is_some_and(|link| link.has_completed_pieces())
    }

    /// One bounded round of catching subscriptions up: takes the parts the
    /// partition has handed over, hands their items to the subscribers, and
    /// reports the parts that are over. Returns whether anything happened.
    fn catch_up(&mut self, shared: &Shared<A>) -> bool {
        let link = &shared.parts[self.partition as usize].catch_up;
        let mut progress = false;
        for part in link.take_parts() {
            self.catch_up.add(part);
            progress = true;
        }
        if self.catch_up.is_empty() {
            return progress;
        }
        let touched = &mut self.touched;
        let catch_up = &mut self.catch_up;
        let stepped = guarded(|| {
            catch_up.step(&*shared.app, &mut |token, key, position, body| {
                deliver(shared, token, key, position, body, touched)
            })
        });
        match stepped {
            Ok(moved) => {
                progress |= moved;
                // A subscription whose history the log cannot read back
                // ended with that damage. The entry stays until the log no
                // longer holds where the damage is, or another replaces
                // it: a later catch-up that reads elsewhere says nothing of
                // it.
                if let Some((at, damage)) = self.catch_up.take_damage() {
                    self.damage_at = Some(self.damage_at.map_or(at, |was| was.max(at)));
                    self.set_note(shared, CATCH_UP, Some(damage));
                    self.damage_passed(shared);
                }
            }
            Err(text) => {
                // The application panicked while it published what was read,
                // or an edge did while it took an item. What is held for the
                // parts cannot be trusted, so every one of them ends here:
                // its subscriber is told that it lagged, and an unsubscribe
                // that waits on it is answered (DX11212). Nothing tries them
                // again, so health keeps the entry.
                self.catch_up.abandon();
                self.damage_at = None;
                self.set_note(shared, CATCH_UP, Some(format!("panicked: {text}")));
                progress = true;
            }
        }
        for edge in self.touched.drain(..) {
            if let Some(port) = shared.edge(edge) {
                port.wake();
            }
        }
        self.report(shared);
        progress
    }

    /// Reports the parts that are over to the partition, and wakes it.
    fn report(&mut self, shared: &Shared<A>) {
        let part = &shared.parts[self.partition as usize];
        let mut reported = false;
        while let Some(report) = self.catch_up.take_done() {
            part.catch_up.report(report);
            reported = true;
        }
        let mismatches = self.catch_up.take_publish_topic_mismatches();
        if mismatches > 0 {
            part.catch_up.add_mismatches(mismatches);
            reported = true;
        }
        if reported {
            part.wake();
        }
    }

    /// Ends every part of a catch-up the partition has handed over, as
    /// lagged, while its followers wait after a panic: nobody is left
    /// waiting for a thread that does not read for it.
    fn drop_catch_ups(&mut self, shared: &Shared<A>) {
        let dropped = guarded(|| {
            let link = &shared.parts[self.partition as usize].catch_up;
            for part in link.take_parts() {
                self.catch_up.add(part);
            }
            self.catch_up.abandon();
            self.report(shared);
        });
        if let Err(text) = dropped {
            let reason = format!("panicked: {text}");
            self.set_note(shared, THREAD, Some(reason.clone()));
            shared.emit_event(
                EventLevel::Error,
                Some(self.partition),
                EventKind::ComponentStopped {
                    component: "follower",
                    id: Some(self.partition),
                    reason: &reason,
                },
            );
        }
    }

    /// Writes what is wrong with the follower `name` where health reads it,
    /// in place of what was there for it, or clears it.
    fn set_note(&self, shared: &Shared<A>, name: &str, error: Option<String>) {
        let mut errors = shared
            .follower_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        errors
            .retain(|(partition, follower, _)| !(*partition == self.partition && follower == name));
        if let Some(error) = error {
            errors.push((self.partition, name.to_string(), error));
        }
    }

    fn note(&self, shared: &Shared<A>, name: &str, result: &Result<bool, EngineError>) {
        self.set_note(shared, name, result.as_ref().err().map(|e| e.to_string()));
    }

    /// Writes or clears the dropped-pin health line for view `name` on this
    /// partition.
    fn set_pin_note(&self, shared: &Shared<A>, name: &str, note: Option<String>) {
        let mut notes = shared
            .view_pin_notes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        notes
            .retain(|(partition, follower, _)| !(*partition == self.partition && follower == name));
        if let Some(note) = note {
            notes.push((self.partition, name.to_string(), note));
        }
    }

    /// Places `self.others[at]` permanently out of service for this run,
    /// counting it once in `Shared::views_out_of_service`, clearing retry
    /// back-off, deactivating its lag slot, and publishing `"out of service:"`
    /// plus `reason` in health.
    fn mark_out_of_service(&mut self, shared: &Shared<A>, at: usize, reason: String) {
        if self.out_of_service.len() <= at {
            self.out_of_service.resize(at + 1, false);
        }
        let already = self.out_of_service[at];
        self.out_of_service[at] = true;
        if let Some((_, cell)) = self.view_cells.iter().find(|(idx, _)| *idx == at) {
            cell.set_out_of_service(true);
            cell.set_forced_refusal(Some(reason.clone()));
        } else if let Some(meta) = self.view_meta.iter().find(|m| m.at == at) {
            meta.cell.set_out_of_service(true);
            meta.cell.set_forced_refusal(Some(reason.clone()));
        }
        if let Some(wait) = self.waits.get_mut(at) {
            *wait = Backoff::default();
        }
        if let Some(cut_note) = self.cut_notes.get_mut(at) {
            *cut_note = None;
        }
        if let Some(slot) = self.other_slot(at) {
            slot.set_cut(true);
            slot.deactivate();
        }
        let name = self.others[at].name().to_string();
        self.set_note(shared, &name, Some(format!("out of service: {reason}")));
        if !already {
            shared.views_out_of_service.fetch_add(1, Ordering::Release);
            shared.emit_event(
                EventLevel::Error,
                Some(self.partition),
                EventKind::ViewOutOfService {
                    view: &name,
                    reason: &reason,
                },
            );
        }
    }

    /// Starts the standby of a partition of a group again from the newest
    /// snapshot on its disk once its replica installed one from a peer: the
    /// log may now start past where the standby got to (D379). Returns
    /// whether it did.
    fn restart(&mut self, shared: &Shared<A>) -> Result<bool, EngineError> {
        let part = &shared.parts[self.partition as usize];
        let (Some(begin), Some(inbox)) = (&self.restart, part.group.get()) else {
            return Ok(false);
        };
        let installed = inbox.installed();
        if installed <= self.restarted {
            return Ok(false);
        }
        let standby = begin.restart(&mut self.replica)?;
        if let (Some(tables), Some(version)) = (&mut self.tables, standby.core().tables_version()) {
            // Restoring published the store at the installed snapshot's
            // position and cleared its dirty flag: stage that version so the
            // loader slot and readers move up without waiting for new writes.
            tables.note_version(version);
        }
        let base = Lsn(begin.first().0.saturating_sub(1));
        let new_newest = standby.newest();
        if new_newest > Lsn::ZERO && new_newest >= base {
            let core = standby.core();
            let rof = core.read_only_fence();
            inbox.installed_with_fence(
                new_newest,
                core.at(),
                core.incarnations().to_vec(),
                (rof.current_epoch(), rof.is_fenced()),
            );
            self.restarted = installed;
            part.wake();
        } else if base > Lsn::ZERO && new_newest < base {
            inbox.reset_newest(Lsn::ZERO, true);
            self.restarted = Lsn::ZERO;
            self.restart_failed = Lsn::ZERO;
            part.wake();
        } else {
            self.restarted = installed;
        }
        inbox.set_standby_applied(standby.lag_from());
        self.replica = Some(standby);
        // The new standby watches nothing yet: the feed is handed the
        // whole set again.
        self.fed = 0;
        Ok(true)
    }

    /// Checks the standby copy and its on-disk snapshots against committed
    /// incarnation boundaries published by the replica thread, pruning and
    /// discarding any snapshot past a closed boundary and resetting the
    /// replica's snapshot horizon so it seeds again from a peer if needed.
    fn sync_boundaries(&mut self, shared: &Shared<A>) -> Result<bool, EngineError> {
        let part = &shared.parts[self.partition as usize];
        let Some(inbox) = part.group.get() else {
            return Ok(false);
        };
        if let Some(ds) = &mut self.disk_standby {
            let generation = inbox.boundaries_gen();
            if generation == self.boundaries_gen {
                return Ok(false);
            }
            let chosen = inbox.boundaries();
            if chosen.is_empty() {
                self.boundaries_gen = generation;
                return Ok(false);
            }
            if ds.core.check_snapshot_against(&chosen).is_ok() {
                self.boundaries_gen = generation;
                return Ok(false);
            }
            inbox.note_snapshot_discarded();
            ds.pending_seal_notes.clear();
            ds.need_peer_snapshot = true;
            inbox.reset_newest(Lsn::ZERO, true);
            if ds.newest_sealed_lsn > Lsn::ZERO {
                inbox.request_erasure_snapshot_at(ds.newest_sealed_lsn);
            }
            part.wake();
            self.boundaries_gen = generation;
            return Ok(true);
        }
        let Some(begin) = &self.restart else {
            return Ok(false);
        };
        let generation = inbox.boundaries_gen();
        if generation == self.boundaries_gen {
            return Ok(false);
        }
        let chosen = inbox.boundaries();
        if chosen.is_empty() {
            self.boundaries_gen = generation;
            return Ok(false);
        }
        let pruned = begin.prune_stale_snapshots(&chosen)?;
        let mem_refusal = self
            .replica
            .as_mut()
            .and_then(|standby| standby.discard_if_past_boundary(&chosen));
        if pruned.is_empty() && mem_refusal.is_none() {
            self.boundaries_gen = generation;
            return Ok(false);
        }
        let discards = if pruned.is_empty() { 1 } else { pruned.len() };
        for _ in 0..discards {
            inbox.note_snapshot_discarded();
        }
        let base = Lsn(begin.first().0.saturating_sub(1));
        inbox.reset_newest(Lsn::ZERO, false);
        part.wake();
        let standby = begin.restart(&mut self.replica)?;
        if let (Some(tables), Some(version)) = (&mut self.tables, standby.core().tables_version()) {
            tables.note_version(version);
        }
        let new_newest = standby.newest();
        let need_peer = base > Lsn::ZERO && new_newest < base;
        inbox.reset_newest(new_newest, need_peer);
        if new_newest > Lsn::ZERO {
            let core = standby.core();
            let rof = core.read_only_fence();
            inbox.installed_with_fence(
                new_newest,
                core.at(),
                core.incarnations().to_vec(),
                (rof.current_epoch(), rof.is_fenced()),
            );
        }
        inbox.set_standby_applied(standby.lag_from());
        self.initial_snapshot = new_newest;
        self.restarted = self.restarted.min(new_newest);
        self.restart_failed = self.restart_failed.min(new_newest);
        self.replica = Some(standby);
        self.boundaries_gen = generation;
        self.fed = 0;
        part.wake();
        Ok(true)
    }

    /// The application panicked in the copy that snapshots are taken from:
    /// while it applied a record, took a snapshot or was restored from one.
    fn replica_panicked(&mut self, shared: &Shared<A>, now: Instant, text: String) {
        let part = &shared.parts[self.partition as usize];
        if let Some(inbox) = part.group.get() {
            // In a group the copy is the standby, which the next primary's
            // engine is copied from. Nothing is built on what a panic left
            // of it: the replica leaves its group, which goes on with the
            // others, as it does when the application panics on the
            // partition's own thread (D356, DX11211).
            self.replica = None;
            self.restart = None;
            self.left = true;
            if let Some(slot) = self.replica_slot() {
                slot.deactivate();
            }
            inbox.standby_failed(format!("the application panicked in the standby: {text}"));
            part.wake();
            return;
        }
        // On a single node the copy is only ever saved. A copy that holds
        // half a record is never saved (DX11210); it starts again from its
        // newest snapshot at the next try, as it would after a restart
        // (DX11211).
        let (at, log_last) = self
            .replica
            .as_ref()
            .map_or((Lsn::ZERO, Lsn::ZERO), |replica| {
                (replica.lag_from(), replica.last())
            });
        self.replica_wait.panicked(now, at);
        if let Some(slot) = self.replica_slot() {
            slot.record(at, log_last, false, watch::stamp(now));
        }
        self.set_note(shared, SNAPSHOTS, Some(format!("panicked: {text}")));
    }

    /// One bounded round of work for the copy that snapshots are taken
    /// from. Returns whether it got further.
    fn step_replica(&mut self, shared: &Shared<A>, now: Instant) -> bool {
        if self.replica_wait.waits(now) {
            return false;
        }
        let Some(replica) = &mut self.replica else {
            return false;
        };
        let group_inbox = shared.parts[self.partition as usize].group.get();
        let before = replica.lag_from();
        if let Some(inbox) = group_inbox {
            inbox.set_standby_applied(before);
            let min_snap = inbox.erasure_snapshot_at();
            if min_snap > before {
                return false;
            }
            if let Some(q) = replica.erased_barrier()
                && q > before
            {
                inbox.request_erasure_snapshot_at(q);
                shared.parts[self.partition as usize].wake();
                return false;
            }
        }
        let stepped = guarded(|| {
            if replica.is_poisoned() {
                replica.rebuild()?;
            }
            replica.step()
        });
        let result = match stepped {
            Ok(result) => result,
            Err(text) => {
                self.replica_panicked(shared, Instant::now(), text);
                return false;
            }
        };
        let unsupported = replica.is_unsupported();
        let at = replica.lag_from();
        if let Some(inbox) = group_inbox {
            inbox.set_standby_applied(at);
            if let Some(q) = replica.erased_barrier()
                && q > at
            {
                inbox.request_erasure_snapshot_at(q);
                shared.parts[self.partition as usize].wake();
            }
        }
        let log_last = replica.last();
        let done_at = Instant::now();
        self.note(shared, SNAPSHOTS, &result);
        if unsupported {
            // The application takes no snapshots. Its partitions replay
            // their whole log when they open, and the log is kept.
            if let Some(inbox) = group_inbox {
                inbox.set_has_standby(false);
            }
            self.replica = None;
            if let Some(slot) = self.replica_slot() {
                slot.deactivate();
            }
            return false;
        }
        match result {
            Ok(moved) => {
                self.replica_wait.got_to(at);
                if let Some(slot) = self.replica_slot() {
                    slot.record(at, log_last, moved || at > before, watch::stamp(done_at));
                }
                moved
            }
            Err(_) => {
                self.replica_wait.failed(done_at);
                if let Some(slot) = self.replica_slot() {
                    slot.record(at, log_last, at > before, watch::stamp(done_at));
                }
                false
            }
        }
    }

    /// Stops the disk-backed store and its partition on an unrecoverable
    /// write, sync, read-back, damage, or apply failure until reopened.
    fn latch_disk_stop(&mut self, shared: &Shared<A>, reason: String) {
        let part = &shared.parts[self.partition as usize];
        // Latch the store, engine gate, and WAL halt BEFORE publishing health
        // so no caller observing `stopped` can race a new WAL append.
        if let Some(ds) = &mut self.disk_standby {
            ds.store.mark_stopped(reason.clone());
        }
        if let Some(link) = self.tables.as_ref().and_then(FollowerTables::disk_link) {
            if link.device.is_measure_driver(self.partition) {
                link.device.set_bg_active(false);
            }
            link.clear_scrub_pins();
            link.device.remove_partition(self.partition);
            link.set_stopped(reason.clone());
        }
        if let Some(halt) = part.halt.get() {
            halt.halt();
        }
        if let Some(ds) = &self.disk_standby
            && let Some(link) = self.tables.as_ref().and_then(FollowerTables::disk_link)
        {
            link.set_health(ds.store.health());
        }
        if let Some(inbox) = part.group.get() {
            inbox.standby_failed(reason.clone());
        } else {
            part.report_stop(reason.clone());
        }
        part.wake();
        self.set_note(shared, SNAPSHOTS, Some(reason));
    }

    /// One bounded round for a single-node disk-backed standby: drains
    /// loader-reported damage, steps pinned prefetch, runs flushes/merges,
    /// applies durable log records, enforces the shared reader view pool,
    /// tracks 60-second device-rate windows and optional background rate
    /// measurement, and publishes fresh and checkpoint versions.
    fn step_disk_standby(&mut self, shared: &Shared<A>, now: Instant) -> bool {
        let Some(disk_link) = self.tables.as_ref().and_then(|t| t.disk_link().cloned()) else {
            return false;
        };
        let waits = self.replica_wait.waits(now);
        let now_ns = shared.clock.now();
        let view_dir_dyn: Arc<dyn Dir> = disk_link.view_dir.clone();

        let mut progress = false;
        let mut already_stopped = false;
        let mut stop_reason: Option<String> = None;
        let mut note_update: Option<Option<String>> = None;
        let mut transient_fail = false;
        let mut made_clean_progress = false;
        let mut sealed_new = false;
        let mut needs_peer_repair = false;
        let mut newest_sealed_for_repair = Lsn::ZERO;
        let mut sealed_note: Option<SealNote> = None;
        let mut installed_report: Option<(
            u64,
            zr_cluster::SnapId,
            SnapInstallOutcome,
            Option<SealNote>,
        )> = None;
        let group_inbox = shared.parts[self.partition as usize].group.get();
        let pending_cancel = group_inbox.is_some_and(|i| i.take_snap_cancel());
        let pending_install = group_inbox.and_then(|i| i.take_snap_install());
        let admission_bounded = shared.parts[self.partition as usize]
            .leads
            .load(Ordering::Relaxed);
        let (before, after, log_last);

        {
            let (Some(ds), Some(tables)) = (&mut self.disk_standby, &mut self.tables) else {
                return false;
            };
            before = ds.applied();

            if ds.store.is_stopped() {
                // Discard queued loader damage once the store is already stopped
                // so `handle_damage` never mutates files after fail-stop.
                let _ = disk_link.take_damage();
                let _ = disk_link.take_damage_dropped();
                let _ = disk_link.take_scrub_notices();
                let _ = disk_link.take_completed_pieces();
                ds.dispatched_pieces.clear();
                already_stopped = true;
                ds.sync_view_pool(&disk_link, tables, now_ns);
                progress |= tables.housekeep();
            } else {
                for notice in disk_link.take_scrub_notices() {
                    match notice {
                        StateScrubNotice::Repaired {
                            file,
                            blocks,
                            bytes_written,
                        } => {
                            ds.store.record_scrub_repair(file, &blocks, bytes_written);
                            progress = true;
                            made_clean_progress = true;
                            if ds.had_sticky_note && ds.store.damage_tracker().marks().is_empty() {
                                ds.had_sticky_note = false;
                                note_update = Some(None);
                            }
                        }
                        StateScrubNotice::Fatal(reason) => {
                            stop_reason = Some(reason);
                            break;
                        }
                    }
                }
                let dropped = disk_link.take_damage_dropped();
                if dropped > 0 && !ds.had_sticky_note {
                    ds.had_transient_note = true;
                    note_update = Some(Some(format!(
                        "dropped {dropped} damaged-range notification(s) while repair queue was full"
                    )));
                }
                let damages = disk_link.take_damage();
                if !damages.is_empty() {
                    let pinned = tables.collect_disk_pins();
                    let retained = ds.store.levels().retained_files(&pinned);
                    for dmg in damages {
                        // Ignore stale damage notifications for files already
                        // unlinked outside the retained/pinned set.
                        if !retained.contains(&dmg.file) {
                            continue;
                        }
                        match ds.store.handle_damage(&dmg) {
                            Ok(RepairDisposition::Repaired { .. }) => {
                                progress = true;
                                made_clean_progress = true;
                                if ds.had_sticky_note
                                    && ds.store.damage_tracker().marks().is_empty()
                                {
                                    ds.had_sticky_note = false;
                                    note_update = Some(None);
                                }
                            }
                            Ok(RepairDisposition::NeedsPeer { file, reason, .. }) => {
                                ds.had_sticky_note = true;
                                ds.had_transient_note = false;
                                needs_peer_repair = true;
                                newest_sealed_for_repair = ds.newest_sealed_lsn;
                                note_update = Some(Some(format!(
                                    "run file {file} requires peer repair: {reason}"
                                )));
                            }
                            Ok(RepairDisposition::Unrecoverable { file, reason, .. }) => {
                                stop_reason =
                                    Some(format!("unrecoverable run file {file}: {reason}"));
                                break;
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::StorageFull => {
                                transient_fail = true;
                                if !ds.had_sticky_note {
                                    ds.had_transient_note = true;
                                    note_update = Some(Some(format!(
                                        "damage repair deferred (disk full): {err}"
                                    )));
                                }
                            }
                            Err(err) => {
                                stop_reason = Some(format!("damage repair failed: {err}"));
                                break;
                            }
                        }
                    }
                }

                if stop_reason.is_none() {
                    match ds.store.step_prefetch(now_ns) {
                        Ok(zr_state::disk::PrefetchStep::Loaded { blocks_loaded, .. })
                            if blocks_loaded > 0 =>
                        {
                            ds.dirty_version = true;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            if !ds.had_sticky_note && note_update.is_none() {
                                ds.had_transient_note = true;
                                note_update =
                                    Some(Some(format!("pinned cache read-ahead warning: {err}")));
                            }
                        }
                    }
                    ds.store.set_reader_pins(tables.collect_disk_pins());
                    ds.refresh_disk_space_guard(&disk_link, tables, now_ns, false);

                    if !waits {
                        let reclaim_guard = shared.release_hold.try_enter();
                        if let Err(err) = ds.store.set_reclaim_held(reclaim_guard.is_none()) {
                            stop_reason = Some(format!("disk state store failed: {err}"));
                        } else {
                            if ds.device.is_none() {
                                ds.device = Some(Arc::clone(&disk_link.device));
                            }
                            for (piece_id, piece_res) in disk_link.take_completed_pieces() {
                                let planned = ds.dispatched_pieces.remove(&piece_id);
                                let merge_id =
                                    planned.as_ref().and_then(|p| p.merge_seq().map(|(m, _)| m));
                                match piece_res {
                                    Ok(output) => {
                                        let written = output.stats.bytes_written;
                                        ds.store.record_piece_written(written);
                                        ds.window_bytes_moved =
                                            ds.window_bytes_moved.saturating_add(written);
                                        match ds.store.apply_piece_output(output) {
                                            Ok(_) => {
                                                let merge_lowest = merge_id.map(|mid| {
                                                    (
                                                        mid,
                                                        ds.store
                                                            .levels()
                                                            .lowest_uninstalled_seq(mid),
                                                    )
                                                });
                                                disk_link.device.update_merge_partition_state(
                                                    ds.partition,
                                                    merge_lowest,
                                                    ds.store.levels().held_bytes(),
                                                );
                                                ds.refresh_disk_space_guard(
                                                    &disk_link, tables, now_ns, true,
                                                );
                                                progress = true;
                                                made_clean_progress = true;
                                                ds.dirty_version = true;
                                            }
                                            Err(err) => {
                                                stop_reason =
                                                    Some(format!("disk state store failed: {err}"));
                                                break;
                                            }
                                        }
                                    }
                                    Err(RunError::Full(err)) => {
                                        if let Some(p) = planned {
                                            ds.store.requeue_piece_on_full(p);
                                        }
                                        let merge_lowest = merge_id.map(|mid| {
                                            (mid, ds.store.levels().lowest_uninstalled_seq(mid))
                                        });
                                        disk_link.device.update_merge_partition_state(
                                            ds.partition,
                                            merge_lowest,
                                            ds.store.levels().held_bytes(),
                                        );
                                        transient_fail = true;
                                        ds.store.set_merges_stalled(true);
                                        ds.stalled_piece_free = ds.store.disk_free_bytes();
                                        ds.refresh_disk_space_guard(
                                            &disk_link, tables, now_ns, true,
                                        );
                                        if !ds.had_sticky_note {
                                            ds.had_transient_note = true;
                                            note_update = Some(Some(err.to_string()));
                                        }
                                    }
                                    Err(RunError::Io(ref io_err))
                                        if ds.store.sealing().is_some()
                                            && io_err.kind()
                                                == std::io::ErrorKind::PermissionDenied =>
                                    {
                                        if let Some(p) = planned {
                                            ds.withheld_pieces
                                                .push((p, now + Duration::from_millis(50)));
                                        }
                                        let merge_lowest = merge_id.map(|mid| {
                                            (mid, ds.store.levels().lowest_uninstalled_seq(mid))
                                        });
                                        disk_link.device.update_merge_partition_state(
                                            ds.partition,
                                            merge_lowest,
                                            ds.store.levels().held_bytes(),
                                        );
                                        if !ds.had_sticky_note {
                                            ds.had_transient_note = true;
                                            note_update = Some(Some(io_err.to_string()));
                                        }
                                    }
                                    Err(err) => {
                                        let store_err = ds.store.fail_piece_error(err);
                                        stop_reason =
                                            Some(format!("disk state store failed: {store_err}"));
                                        break;
                                    }
                                }
                            }
                            if stop_reason.is_none() {
                                let will_flush = ds.store.frozen_count() > 0;
                                let will_piece = false;
                                let uses_read_back = !ds.store.health().read_back_through_cache;
                                let _flush_hold =
                                    will_flush.then(|| disk_link.device.hold_merge_flush());
                                if will_flush {
                                    disk_link.device.begin_partition_store_step(
                                        ds.partition,
                                        true,
                                        will_piece,
                                        uses_read_back,
                                    );
                                }
                                let t0 = shared.clock.now();
                                let w0 = ds.store.store_bytes_written();
                                let step_res = ds.store.step();
                                let t1 = shared.clock.now();
                                let w1 = ds.store.store_bytes_written();
                                if will_flush {
                                    let did_work = matches!(step_res, Ok(true));
                                    disk_link.device.end_partition_store_step(
                                        ds.partition,
                                        ds.store.frozen_count() > 0,
                                        ds.pieces_busy(),
                                        did_work && will_flush,
                                        false,
                                        did_work && uses_read_back,
                                    );
                                }
                                ds.window_io_ns =
                                    ds.window_io_ns.saturating_add(t1.saturating_sub(t0));
                                ds.window_bytes_moved =
                                    ds.window_bytes_moved.saturating_add(w1.saturating_sub(w0));
                                match step_res {
                                    Ok(did_work) => {
                                        if did_work {
                                            ds.refresh_disk_space_guard(
                                                &disk_link, tables, now_ns, true,
                                            );
                                            progress = true;
                                            made_clean_progress = true;
                                            ds.dirty_version = true;
                                        }
                                    }
                                    Err(StoreError::Full(msg)) => {
                                        transient_fail = true;
                                        ds.refresh_disk_space_guard(
                                            &disk_link, tables, now_ns, true,
                                        );
                                        if !ds.had_sticky_note {
                                            ds.had_transient_note = true;
                                            note_update = Some(Some(msg));
                                        }
                                    }
                                    Err(StoreError::Io(ref io_err))
                                        if ds.store.sealing().is_some()
                                            && io_err.kind()
                                                == std::io::ErrorKind::PermissionDenied =>
                                    {
                                        transient_fail = true;
                                        if !ds.had_sticky_note {
                                            ds.had_transient_note = true;
                                            note_update = Some(Some(io_err.to_string()));
                                        }
                                    }
                                    Err(err) => {
                                        stop_reason =
                                            Some(format!("disk state store failed: {err}"));
                                    }
                                }
                            }
                            if !ds.withheld_pieces.is_empty() {
                                let mut remaining = Vec::with_capacity(ds.withheld_pieces.len());
                                for (piece, retry_at) in ds.withheld_pieces.drain(..) {
                                    if now >= retry_at {
                                        ds.store.requeue_piece_on_full(piece);
                                    } else {
                                        remaining.push((piece, retry_at));
                                    }
                                }
                                ds.withheld_pieces = remaining;
                            }
                            if stop_reason.is_none() && !ds.store.merges_stalled() {
                                match ds.dispatch_merge_pieces(&disk_link) {
                                    Ok(dispatched) => {
                                        if dispatched {
                                            progress = true;
                                            made_clean_progress = true;
                                        }
                                    }
                                    Err(StoreError::Full(msg)) => {
                                        transient_fail = true;
                                        ds.store.set_merges_stalled(true);
                                        ds.stalled_piece_free = ds.store.disk_free_bytes();
                                        ds.refresh_disk_space_guard(
                                            &disk_link, tables, now_ns, true,
                                        );
                                        if !ds.had_sticky_note {
                                            ds.had_transient_note = true;
                                            note_update = Some(Some(msg));
                                        }
                                    }
                                    Err(err) => {
                                        stop_reason =
                                            Some(format!("disk state store failed: {err}"));
                                    }
                                }
                            }
                        }
                        drop(reclaim_guard);
                    }
                }

                if stop_reason.is_none()
                    && pending_cancel
                    && let Some(ref xfer) = ds.transfer
                {
                    let _ = xfer.cancel_receive(&mut ds.store);
                    progress = true;
                }

                if stop_reason.is_none()
                    && let Some((req_id, id)) = pending_install
                    && let Some(ref xfer) = ds.transfer
                {
                    ds.store.set_reader_pins(tables.collect_disk_pins());
                    match xfer.install_received(
                        &mut ds.store,
                        shared.clock.as_ref(),
                        InstallCleanup::PruneSuperseded,
                    ) {
                        Ok(outcome) => {
                            let new_pos = Lsn(outcome.position);
                            match Core::restore_with_aux_factories(
                                ds.core.app().clone(),
                                ds.partition,
                                ds.idem_entries,
                                ds.idem_bytes,
                                new_pos,
                                &outcome.small,
                                ds.timer_factory.clone(),
                                ds.idem_factory.clone(),
                            ) {
                                Ok(mut new_core) => {
                                    new_core.set_partition_rule(ds.partition_rule);
                                    new_core.set_idem_legacy_max_records(ds.legacy_max);
                                    let rof = new_core.read_only_fence();
                                    let meta = (
                                        new_pos,
                                        new_core.at(),
                                        new_core.incarnations().to_vec(),
                                        (rof.current_epoch(), rof.is_fenced()),
                                    );
                                    ds.core = new_core;
                                    ds.dispatched_pieces.clear();
                                    ds.withheld_pieces.clear();
                                    ds.pending_seal_notes.clear();
                                    ds.last_sealed_boundary = outcome.boundary;
                                    ds.newest_sealed_lsn = new_pos;
                                    ds.need_peer_snapshot = false;
                                    ds.dirty_version = false;
                                    if ds.had_sticky_note
                                        && ds.store.damage_tracker().marks().is_empty()
                                    {
                                        ds.had_sticky_note = false;
                                        note_update = Some(None);
                                    }
                                    let fresh_ver = Arc::new(
                                        ds.store.disk_version().with_dir(view_dir_dyn.clone()),
                                    );
                                    tables.slot_or_note_disk(fresh_ver);
                                    let cp_ver = Arc::new(
                                        ds.store
                                            .checkpoint_version()
                                            .with_dir(view_dir_dyn.clone()),
                                    );
                                    tables.note_disk_checkpoint(cp_ver);
                                    ds.store.refresh_incoming_pins();
                                    progress = true;
                                    made_clean_progress = true;
                                    installed_report =
                                        Some((req_id, id, SnapInstallOutcome::Done, Some(meta)));
                                }
                                Err(err) => {
                                    stop_reason =
                                        Some(format!("disk checkpoint core restore failed: {err}"));
                                    installed_report =
                                        Some((req_id, id, SnapInstallOutcome::Failed, None));
                                }
                            }
                        }
                        Err(TransferDriverError::Receiver(
                            ReceiverError::FileVerificationFailed { retry_offset, .. }
                            | ReceiverError::UntrustedCheckpoint { retry_offset, .. },
                        )) => {
                            installed_report = Some((
                                req_id,
                                id,
                                SnapInstallOutcome::Rewind {
                                    next_offset: retry_offset,
                                },
                                None,
                            ));
                        }
                        Err(TransferDriverError::Receiver(
                            ReceiverError::StorageFull(_) | ReceiverError::InsufficientDiskRoom(_),
                        ))
                        | Err(TransferDriverError::NoActiveReceiver) => {
                            installed_report =
                                Some((req_id, id, SnapInstallOutcome::Refused, None));
                        }
                        Err(err) => {
                            stop_reason = Some(format!("disk checkpoint install failed: {err}"));
                            installed_report = Some((req_id, id, SnapInstallOutcome::Failed, None));
                        }
                    }
                }

                if stop_reason.is_none() && !waits && !ds.need_peer_snapshot {
                    let (applied_any, fatal, log_err) = ds.apply_batch(DISK_APPLY_BATCH);
                    if applied_any {
                        progress = true;
                        made_clean_progress = true;
                    }
                    if let Some(detail) = fatal {
                        stop_reason = Some(format!("disk standby apply failed: {detail}"));
                    } else if let Some(err) = log_err
                        && !applied_any
                    {
                        transient_fail = true;
                        if !ds.had_sticky_note {
                            ds.had_transient_note = true;
                            note_update = Some(Some(err.to_string()));
                        }
                    }
                }

                if let Some(seal) = ds.store.levels().kept_seals().last()
                    && seal.boundary > ds.last_sealed_boundary
                {
                    let boundary = seal.boundary;
                    let seal_pos = seal.position;
                    ds.last_sealed_boundary = boundary;
                    ds.newest_sealed_lsn = Lsn(seal_pos);
                    sealed_new = true;
                    if let Some(ref xfer) = ds.transfer
                        && let Some(hash) = ds.store.checkpoint_manager().ring().get(boundary)
                    {
                        let _ = xfer.on_local_seal(boundary, hash);
                    }
                    sealed_note = ds.pending_seal_notes.remove(&boundary);
                    ds.pending_seal_notes.retain(|&b, _| b > boundary);
                    if sealed_note.is_none() && Lsn(seal_pos) == ds.core.applied() {
                        let rof = ds.core.read_only_fence();
                        sealed_note = Some((
                            Lsn(seal_pos),
                            ds.core.at(),
                            ds.core.incarnations().to_vec(),
                            (rof.current_epoch(), rof.is_fenced()),
                        ));
                    }
                    let cp_ver =
                        Arc::new(ds.store.checkpoint_version().with_dir(view_dir_dyn.clone()));
                    tables.note_disk_checkpoint(cp_ver);
                }

                if stop_reason.is_none()
                    && let Some(ref xfer) = ds.transfer
                {
                    if made_clean_progress || sealed_new || installed_report.is_some() {
                        xfer.sync_store_position(&ds.store);
                    }
                    xfer.step_housekeeping(&mut ds.store, now_ns, admission_bounded, ds.l0_hard);
                }

                if stop_reason.is_none()
                    && (made_clean_progress || sealed_new)
                    && !transient_fail
                    && note_update.is_none()
                    && ds.had_transient_note
                    && !ds.had_sticky_note
                {
                    ds.had_transient_note = false;
                    note_update = Some(None);
                }

                ds.sync_view_pool(&disk_link, tables, now_ns);

                if stop_reason.is_none() {
                    progress |= ds.step_rate_and_background(&disk_link, now_ns);
                    if !ds.is_group {
                        let applied = ds.applied();
                        let dir_copy = view_dir_dyn.clone();
                        progress |= tables.answer_disk_copy(shared, applied, || {
                            let _ = ds.store.publish();
                            ds.dirty_version = false;
                            let copy = ds.duplicate_core()?;
                            let ver = Arc::new(ds.store.disk_version().with_dir(dir_copy));
                            Ok((copy, ver))
                        });
                    }
                    let wanted = ds.store.wanted() || ds.dirty_version;
                    let dir_pub = view_dir_dyn;
                    progress |= tables.step_disk(shared, now, wanted, || {
                        if ds.store.publish().is_some() || ds.dirty_version {
                            ds.dirty_version = false;
                            Some(Arc::new(ds.store.disk_version().with_dir(dir_pub.clone())))
                        } else {
                            None
                        }
                    });
                    if ds.store.has_step_work()
                        || disk_link.has_completed_pieces()
                        || (!ds.store.merges_stalled() && ds.store.pending_piece_count() > 0)
                    {
                        progress |= !transient_fail && !waits;
                    }
                } else {
                    progress |= tables.housekeep();
                }
            }

            // When stopping fatally, `latch_disk_stop` publishes `stopped` health
            // strictly after `mark_stopped`, `link.set_stopped`, and `halt.halt()`.
            if stop_reason.is_none() {
                if made_clean_progress || sealed_new {
                    let oldest_kept = ds
                        .store
                        .levels()
                        .kept_seals()
                        .first()
                        .map_or(0, |s| s.boundary);
                    disk_link.update_scrub_target(
                        ds.store.scrub_target(u64::from(ds.partition)),
                        oldest_kept,
                    );
                }
                disk_link.set_guard_counters(
                    ds.store.full_flush_refusals(),
                    ds.store.full_piece_refusals(),
                    ds.store.merges_stalled(),
                );
                disk_link.set_health(ds.store.health());
            }
            after = ds.applied();
            log_last = ds.last();
        }

        let done_at = Instant::now();
        if let Some(inbox) = group_inbox {
            let part = &shared.parts[self.partition as usize];
            let mut wake_part = false;
            if let Some((req_id, id, outcome, inst_meta)) = installed_report {
                if let Some((pos, time, incs, rof)) = inst_meta {
                    inbox.installed_with_fence(pos, time, incs, rof);
                    inbox.set_standby_applied(pos);
                }
                inbox.push_snap_done(SnapDone::Installed {
                    req_id,
                    id,
                    outcome,
                });
                wake_part = true;
            }
            if after != before {
                inbox.set_standby_applied(after);
            }
            if let Some((lsn, time, incs, rof)) = sealed_note {
                inbox.saved_with_fence(lsn, time, incs, rof);
                wake_part = true;
            }
            if needs_peer_repair {
                let is_backup = !part.leads.load(Ordering::Acquire);
                inbox.reset_newest(Lsn::ZERO, is_backup);
                if is_backup && newest_sealed_for_repair > Lsn::ZERO {
                    inbox.request_erasure_snapshot_at(newest_sealed_for_repair);
                }
                wake_part = true;
            }
            if wake_part {
                part.wake();
            }
        }
        if already_stopped {
            if let Some(note) = note_update {
                self.set_note(shared, SNAPSHOTS, note);
            }
            if let Some(slot) = self.replica_slot() {
                slot.record(after, log_last, false, watch::stamp(done_at));
            }
            return progress;
        }
        if let Some(reason) = stop_reason {
            self.latch_disk_stop(shared, reason);
            if let Some(slot) = self.replica_slot() {
                slot.record(after, log_last, after > before, watch::stamp(done_at));
            }
            return false;
        }
        if let Some(note) = note_update {
            self.set_note(shared, SNAPSHOTS, note);
        }
        if transient_fail {
            self.replica_wait.failed(done_at);
        } else if progress || after > before {
            self.replica_wait.got_to(after);
        }
        if let Some(slot) = self.replica_slot() {
            slot.record(
                after,
                log_last,
                progress || after > before,
                watch::stamp(done_at),
            );
        }
        progress
    }

    /// Whether a shutdown left this thread running. Once the call it was
    /// held in has returned, it does no more for the partition: it steps
    /// no follower, releases none of the log, and takes no snapshot.
    fn left_at_shutdown(&self, shared: &Shared<A>) -> bool {
        shared.parts[self.partition as usize].are_followers_left()
    }

    /// One bounded round of work for every follower of the partition.
    /// Returns whether any of them got further.
    fn step(&mut self, shared: &Shared<A>, now: Instant) -> bool {
        if self.left_at_shutdown(shared) {
            return false;
        }
        self.observe_all(now);
        let mut progress = false;
        if self.disk_standby.is_some() {
            match guarded(|| self.step_disk_standby(shared, now)) {
                Ok(moved) => progress |= moved,
                Err(text) => self.latch_disk_stop(shared, format!("panicked: {text}")),
            }
        } else {
            let has_new_install = shared.parts[self.partition as usize]
                .group
                .get()
                .is_some_and(|inbox| {
                    let inst = inbox.installed();
                    inst > self.restarted && inst > self.restart_failed
                });
            let mut replica_ok = has_new_install || !self.replica_wait.waits(now);
            if replica_ok {
                match guarded(|| self.restart(shared)) {
                    Ok(Ok(started)) => {
                        if started {
                            progress = true;
                            self.restart_failed = Lsn::ZERO;
                            self.set_note(shared, SNAPSHOTS, None);
                            if let Some(replica) = &self.replica {
                                let at = replica.lag_from();
                                let log_last = replica.last();
                                self.replica_wait.got_to(at);
                                if let Some(slot) = self.replica_slot() {
                                    slot.record(at, log_last, true, watch::stamp(Instant::now()));
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        if let Some(inbox) = shared.parts[self.partition as usize].group.get() {
                            self.restart_failed = inbox.installed();
                        }
                        self.note(shared, SNAPSHOTS, &Err(e));
                        self.replica_wait.failed(Instant::now());
                        replica_ok = false;
                    }
                    Err(text) => {
                        self.replica_panicked(shared, Instant::now(), text);
                        replica_ok = false;
                    }
                }
            }
            if replica_ok {
                match guarded(|| self.sync_boundaries(shared)) {
                    Ok(Ok(synced)) => {
                        if synced {
                            progress = true;
                            if let Some(replica) = &self.replica {
                                let at = replica.lag_from();
                                let log_last = replica.last();
                                self.replica_wait.got_to(at);
                                if let Some(slot) = self.replica_slot() {
                                    slot.record(at, log_last, true, watch::stamp(Instant::now()));
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        self.note(shared, SNAPSHOTS, &Err(e));
                        self.replica_wait.failed(Instant::now());
                        replica_ok = false;
                    }
                    Err(text) => {
                        self.replica_panicked(shared, Instant::now(), text);
                        replica_ok = false;
                    }
                }
            }
            if replica_ok {
                progress |= self.step_replica(shared, now);
                if self.partition == 0 && shared.parts[0].group.get().is_some() {
                    progress |= self.feed_system(shared);
                }
                if let Some(tables) = &mut self.tables {
                    if let Some(replica) = &self.replica {
                        // The versions the standby publishes, and the copy the engine
                        // asks for after a breach.
                        let (moved, note) = tables.step(shared, replica, now);
                        progress |= moved;
                        if let Some(note) = note {
                            self.set_note(shared, CHECKPOINTS, note);
                        }
                    } else {
                        progress |= tables.housekeep();
                    }
                }
                if let (Some(replica), Some(inbox)) = (
                    &self.replica,
                    shared.parts[self.partition as usize].group.get(),
                ) && replica.newest() > inbox.newest()
                    && self
                        .restart
                        .as_ref()
                        .is_none_or(|b| replica.newest().next() >= b.first())
                {
                    let core = replica.core();
                    let rof = core.read_only_fence();
                    if inbox.saved_with_fence(
                        replica.newest(),
                        core.at(),
                        core.incarnations().to_vec(),
                        (rof.current_epoch(), rof.is_fenced()),
                    ) {
                        // A partition of a group learns of the snapshot, which lets its
                        // log go and which it can send a peer (D366).
                        shared.parts[self.partition as usize].wake();
                    }
                }
            } else if let Some(tables) = &mut self.tables {
                progress |= tables.housekeep();
            }
        }
        if let Some((gate, reader)) = self.erasure_gate.as_mut() {
            let durable_commit = reader.last();
            gate.scan_with_reader(
                reader.as_mut(),
                durable_commit,
                &*shared.app,
                shared.placement.rule(),
            );
            let low_water = if let Some(ds) = &self.disk_standby {
                let floor = ds.store.floor();
                if floor > 0 {
                    Lsn(floor).next()
                } else {
                    Lsn::ZERO
                }
            } else if let Some(replica) = &self.replica {
                let settled = replica.settled();
                if settled > Lsn::ZERO {
                    settled.next()
                } else {
                    Lsn::ZERO
                }
            } else {
                Lsn::ZERO
            };
            gate.step(durable_commit, low_water, &*shared.clock);
        }
        if self.waits.len() != self.others.len() {
            self.waits.resize(self.others.len(), Backoff::default());
        }
        if self.cut_notes.len() != self.others.len() {
            self.cut_notes.resize(self.others.len(), None);
        }
        if self.out_of_service.len() != self.others.len() {
            self.out_of_service.resize(self.others.len(), false);
        }
        if self.dropped_pins.len() != self.others.len() {
            self.dropped_pins.resize(self.others.len(), None);
        }
        let newest_snapshot = self.newest_snapshot(shared);
        for at in 0..self.others.len() {
            if self.left_at_shutdown(shared) {
                break;
            }
            if self.out_of_service[at] {
                continue;
            }
            if let Some(reason) = self.others[at].out_of_service() {
                self.mark_out_of_service(shared, at, reason);
                continue;
            }
            if self.others[at].is_dormant() || self.waits[at].waits(now) {
                continue;
            }
            let before = self.others[at].lag_from();
            let follower = &mut self.others[at];
            follower.set_snapshot(newest_snapshot);
            let stepped = guarded(|| follower.step());
            if let Some(reason) = follower.out_of_service() {
                if let Ok(Ok(moved)) = stepped {
                    progress |= moved;
                }
                self.mark_out_of_service(shared, at, reason);
                continue;
            }
            let name = follower.name().to_string();
            let settled = follower.settled();
            let after = follower.lag_from();
            let log_last = follower.log_last().unwrap_or(after);
            let is_cut = follower.is_cut();
            let done_at = Instant::now();
            match stepped {
                Ok(result) => match result {
                    Ok(moved) => {
                        if !is_cut {
                            if self.cut_notes[at].take().is_some()
                                && let Some(slot) = self.other_slot(at)
                            {
                                slot.set_cut(false);
                            }
                            self.note(shared, &name, &Ok(moved));
                        } else if let Some(cut_note) = self.cut_notes[at].clone() {
                            self.set_note(shared, &name, Some(cut_note));
                        }
                        progress |= moved;
                        self.waits[at].got_to(settled);
                        if let Some(slot) = self.other_slot(at) {
                            slot.record(
                                after,
                                log_last,
                                moved || after > before,
                                watch::stamp(done_at),
                            );
                        }
                    }
                    Err(err) => {
                        if let EngineError::Log(LogError::OutOfRange(pos)) = &err
                            && self.view_meta.iter().any(|m| m.at == at)
                        {
                            let first = self.log_first();
                            if *pos < first {
                                self.mark_out_of_service(
                                    shared,
                                    at,
                                    format!("the log now starts at {first}, past {pos}"),
                                );
                                continue;
                            }
                        }
                        if !is_cut
                            && self.cut_notes[at].take().is_some()
                            && let Some(slot) = self.other_slot(at)
                        {
                            slot.set_cut(false);
                        }
                        if is_cut && let Some(cut_note) = self.cut_notes[at].clone() {
                            self.set_note(shared, &name, Some(cut_note));
                        } else {
                            self.note(shared, &name, &Err(err));
                        }
                        self.waits[at].failed(done_at);
                        if let Some(slot) = self.other_slot(at) {
                            slot.record(after, log_last, after > before, watch::stamp(done_at));
                        }
                    }
                },
                Err(text) => {
                    // A view, a sink or the blob pins: it kept its place,
                    // as after an error, and is given the same records
                    // again once it has waited (DX11213).
                    if !is_cut
                        && self.cut_notes[at].take().is_some()
                        && let Some(slot) = self.other_slot(at)
                    {
                        slot.set_cut(false);
                    }
                    self.waits[at].panicked(done_at, settled);
                    self.set_note(shared, &name, Some(format!("panicked: {text}")));
                    if let Some(slot) = self.other_slot(at) {
                        slot.record(after, log_last, after > before, watch::stamp(done_at));
                    }
                }
            }
        }
        self.check_caps(shared);
        self.check_retention_warnings(shared, now);
        self.release(shared);
        progress
    }

    /// Partition 0 of a group: hands the feed of system records what the
    /// standby applied, which is what the group committed, in order: the
    /// whole set first, and again after the standby started over; then
    /// tells where the standby got to, which with the time the replica
    /// last confirmed says until when the copy is fresh ([`crate::system`]).
    /// A single node's feed is its partition's own.
    fn feed_system(&mut self, shared: &Shared<A>) -> bool {
        let system = &shared.system;
        let Some(generation) = system.feeding() else {
            if self.fed != 0
                && let Some(replica) = &mut self.replica
            {
                // Nobody takes them: what was kept for the last taker goes.
                let _ = replica.take_system();
            }
            return false;
        };
        let Some(replica) = &mut self.replica else {
            if !self.unfed {
                self.unfed = true;
                self.set_note(shared, SYSTEM, Some(NO_STANDBY.to_string()));
            }
            return false;
        };
        let mut moved = false;
        if generation != self.fed {
            replica.watch_system();
            let _ = replica.take_system();
            system.push(
                generation,
                set_of(replica.core().system(), replica.core().applied()),
            );
            self.fed = generation;
            moved = true;
        } else {
            let (rebuilt, applied) = replica.take_system();
            if rebuilt {
                // The set holds what the records applied since hold.
                system.push(
                    generation,
                    set_of(replica.core().system(), replica.core().applied()),
                );
                moved = true;
            } else {
                for applied in applied {
                    system.push(generation, SystemEvent::Applied(applied));
                    moved = true;
                }
            }
        }
        system.standby_at(replica.core().applied());
        moved
    }

    /// Cuts any sink or isolates any view whose held bytes in the log have
    /// passed its configured lag cap so it stops holding the log back and is
    /// reported failing at once, even while waiting on its retry timer.
    fn check_caps(&mut self, shared: &Shared<A>) {
        if self.left_at_shutdown(shared) {
            return;
        }
        for at in 0..self.others.len() {
            if self.out_of_service.get(at).copied().unwrap_or(false) {
                continue;
            }
            let Some(cap) = self.caps.get(at).copied().flatten() else {
                continue;
            };
            let is_view = self.kinds.get(at).copied() == Some(FollowerKind::View);
            let follower = &mut self.others[at];
            if follower.is_cut() {
                continue;
            }
            let settled = follower.settled();
            let from = settled.next();
            if follower.log_last().is_some_and(|last| from > last) {
                continue;
            }
            let Some(held) = follower.held_bytes(from) else {
                continue;
            };
            if held > cap {
                if is_view {
                    self.mark_out_of_service(
                        shared,
                        at,
                        format!(
                            "lagged past view lag cap ({held} > {cap} bytes) at position \
                             {settled}; rebuild the view"
                        ),
                    );
                } else {
                    follower.cut();
                    let name = follower.name().to_string();
                    let msg = format!(
                        "lagged past max_follower_lag_bytes ({held} > {cap} bytes) at position \
                         {settled}; stopped holding the log"
                    );
                    if self.cut_notes.len() <= at {
                        self.cut_notes.resize(at + 1, None);
                    }
                    self.cut_notes[at] = Some(msg.clone());
                    if let Some(slot) = self.other_slot(at) {
                        slot.set_cut(true);
                    }
                    self.set_note(shared, &name, Some(msg));
                }
            }
        }
    }

    fn sampled_free_bytes(&mut self, now: Instant) -> Option<u64> {
        const SAMPLE_EVERY: Duration = Duration::from_millis(250);
        if let Some((at, val)) = self.last_free_sample
            && now.saturating_duration_since(at) < SAMPLE_EVERY
        {
            return val;
        }
        let val = self.log_free_dir.as_ref().and_then(|dir| dir.free_bytes());
        self.last_free_sample = Some((now, val));
        val
    }

    /// Evaluates non-fatal log retention warnings (`>= 50%` of lag cap,
    /// `max_batches` in group mode, or filesystem `free_bytes`) for active
    /// followers and clears them automatically once lag drops.
    fn check_retention_warnings(&mut self, shared: &Shared<A>, now: Instant) {
        if self.left_at_shutdown(shared) {
            return;
        }
        let mut warnings: Vec<String> = Vec::new();
        let inbox_batches = self.max_batches.and_then(|limit| {
            let count = shared.parts[self.partition as usize]
                .group
                .get()
                .map_or(0, |inbox| inbox.log_batches());
            (limit > 0 && count >= limit.div_ceil(2)).then_some((count, limit))
        });
        let mut need_free_check = false;
        let mut free_bytes: Option<u64> = None;

        for at in 0..self.others.len() {
            if self.out_of_service.get(at).copied().unwrap_or(false) {
                continue;
            }
            let (name, held) = {
                let follower = &self.others[at];
                if follower.is_cut() || follower.is_dormant() {
                    continue;
                }
                let settled = follower.settled();
                let from = settled.next();
                if follower.log_last().is_some_and(|last| from > last) {
                    continue;
                }
                (follower.name().to_string(), follower.held_bytes(from))
            };
            if let (Some(cap), Some(held_bytes)) = (self.caps.get(at).copied().flatten(), held)
                && held_bytes >= cap.div_ceil(2)
            {
                warnings.push(format!(
                    "{name}: held log bytes ({held_bytes}) reached >= 50% of lag cap ({cap} bytes)"
                ));
            }
            if let Some((count, limit)) = inbox_batches {
                warnings.push(format!(
                    "{name}: replica log holds {count} batches (>= 50% of max_batches {limit})"
                ));
            }
            if let Some(held_bytes) = held
                && held_bytes > 0
                && self.log_free_dir.is_some()
            {
                if !need_free_check {
                    need_free_check = true;
                    free_bytes = self.sampled_free_bytes(now);
                }
                if let Some(free) = free_bytes
                    && held_bytes >= free.div_ceil(2)
                {
                    warnings.push(format!(
                        "{name}: held log bytes ({held_bytes}) reached >= 50% of free disk space \
                         ({free} bytes)"
                    ));
                }
            }
        }
        if let Some(replica) = &self.replica {
            let from = replica.settled().next();
            if from <= replica.last()
                && let Some((count, limit)) = inbox_batches
            {
                warnings.push(format!(
                    "{SNAPSHOTS}: replica log holds {count} batches (>= 50% of max_batches {limit})"
                ));
            }
        }
        if warnings != self.last_retention_warnings {
            if let Some(table) = &self.lag {
                table.set_retention_warnings(warnings.clone());
            }
            self.last_retention_warnings = warnings;
        }
    }

    /// Evaluates every view's newest backup pin against `first`,
    /// `RuntimeConfig::view_pin_bytes`, and (in a replication group)
    /// `max_batches - 2 * snapshot_every`.
    ///
    /// A pin that passes its bound is dropped permanently (until superseded by
    /// a newer backup at a higher position), counted in `view_pins_dropped`,
    /// and recorded in `view_pin_notes`. Returns the smallest standing pin, or
    /// `Lsn(u64::MAX)` when no pin stands.
    fn eval_view_pins(&mut self, shared: &Shared<A>, first: Lsn) -> Lsn {
        if self.dropped_pins.len() != self.others.len() {
            self.dropped_pins.resize(self.others.len(), None);
        }
        if self.checked_pins.len() != self.others.len() {
            self.checked_pins.resize(self.others.len(), None);
        }
        let limit_bytes = shared.cfg.view_pin_bytes;
        let inbox_batches = shared.parts[self.partition as usize]
            .group
            .get()
            .map_or(0, |inbox| inbox.log_batches());
        let mut min_pin = Lsn(u64::MAX);
        for at in 0..self.others.len() {
            let Some(pin) = self.others[at].pin() else {
                self.checked_pins[at] = None;
                continue;
            };
            if self.dropped_pins[at].is_some_and(|dropped| pin <= dropped) {
                self.checked_pins[at] = None;
                continue;
            }
            if limit_bytes == 0 {
                self.checked_pins[at] = None;
                continue;
            }
            if self.dropped_pins[at].is_some() {
                // A newer complete backup supersedes the earlier dropped pin note.
                self.dropped_pins[at] = None;
                self.checked_pins[at] = None;
                let name = self.others[at].name().to_string();
                self.set_pin_note(shared, &name, None);
            }
            let log_last = self.others[at].log_last();
            let key = CheckedPin {
                pin,
                first,
                log_last,
                inbox_batches,
            };
            if self.checked_pins[at] == Some(key) {
                min_pin = min_pin.min(pin);
                continue;
            }
            let from = Lsn(pin.0.saturating_add(1));
            let mut drop_why: Option<String> = None;
            let mut cacheable = true;
            if from < first {
                drop_why = Some(format!("the log now starts at {first}, past {from}"));
            } else if !log_last.is_some_and(|last| from > last) {
                match self.others[at].held_bytes(from) {
                    Some(held) if held > limit_bytes => {
                        drop_why = Some(format!(
                            "held log bytes ({held}) passed view_pin_bytes ({limit_bytes})"
                        ));
                    }
                    Some(_) => {}
                    None => {
                        // Do not cache when held_bytes failed transiently on a
                        // reader that supports measuring bytes.
                        if self.lag.as_ref().is_some_and(|l| l.can_measure_bytes()) {
                            cacheable = false;
                        }
                    }
                }
                if drop_why.is_none()
                    && let Some(cap) = &self.group_pin_cap
                    && inbox_batches > cap.limit
                {
                    match cap.held_batches(from) {
                        Some(batches) if batches > cap.limit => {
                            drop_why = Some(format!(
                                "held replica batches ({batches}) passed group pin cap ({})",
                                cap.limit
                            ));
                        }
                        Some(_) => {}
                        None => cacheable = false,
                    }
                }
            }
            if let Some(why) = drop_why {
                self.dropped_pins[at] = Some(pin);
                self.checked_pins[at] = None;
                shared.view_pins_dropped.fetch_add(1, Ordering::Relaxed);
                let name = self.others[at].name().to_string();
                self.set_pin_note(
                    shared,
                    &name,
                    Some(format!("backup at {pin} no longer pins the log: {why}")),
                );
            } else {
                if cacheable {
                    self.checked_pins[at] = Some(key);
                }
                min_pin = min_pin.min(pin);
            }
        }
        min_pin
    }

    /// Evaluates active registered observer cursor pins against `first` and
    /// `RuntimeConfig::observer_pin_bytes`, recording any dropped observer pin
    /// in `view_pins_dropped` and `view_pin_notes` under `"observer"`.
    fn eval_observer_pins(&mut self, shared: &Shared<A>, first: Lsn) -> Lsn {
        let active: Vec<(u64, Lsn)> = {
            let mut pins = shared.parts[self.partition as usize]
                .observer_pins
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut out = Vec::with_capacity(pins.len());
            pins.retain(|weak| match weak.upgrade() {
                Some(slot) => {
                    out.push((slot.id(), Lsn(slot.cursor())));
                    true
                }
                None => false,
            });
            out
        };
        let had_dropped = !self.dropped_observer_pins.is_empty();
        self.dropped_observer_pins
            .retain(|id, _| active.iter().any(|(aid, _)| aid == id));
        if active.is_empty() {
            if had_dropped {
                self.set_pin_note(shared, "observer", None);
            }
            return Lsn(u64::MAX);
        }
        let limit_bytes = shared.cfg.observer_pin_bytes;
        if limit_bytes == 0 {
            if had_dropped && self.dropped_observer_pins.is_empty() {
                self.set_pin_note(shared, "observer", None);
            }
            return Lsn(u64::MAX);
        }
        let mut min_pin = Lsn(u64::MAX);
        let mut cleared_any = had_dropped && self.dropped_observer_pins.is_empty();
        for (id, pin) in active {
            if self
                .dropped_observer_pins
                .get(&id)
                .is_some_and(|&dropped| pin <= dropped)
            {
                continue;
            }
            if self.dropped_observer_pins.remove(&id).is_some() {
                cleared_any = true;
            }
            let from = Lsn(pin.0.saturating_add(1));
            let mut drop_why: Option<String> = None;
            if from < first {
                drop_why = Some(format!("the log now starts at {first}, past {from}"));
            } else if let Some(lag) = &self.lag {
                let (last, held_opt) = lag.held_bytes(from);
                if from <= last
                    && let Some(held) = held_opt
                    && held > limit_bytes
                {
                    drop_why = Some(format!(
                        "held log bytes ({held}) passed observer_pin_bytes ({limit_bytes})"
                    ));
                }
            }
            if let Some(why) = drop_why {
                self.dropped_observer_pins.insert(id, pin);
                shared.view_pins_dropped.fetch_add(1, Ordering::Relaxed);
                self.set_pin_note(
                    shared,
                    "observer",
                    Some(format!("observer at {pin} no longer pins the log: {why}")),
                );
            } else {
                min_pin = min_pin.min(pin);
            }
        }
        if cleared_any && self.dropped_observer_pins.is_empty() {
            self.set_pin_note(shared, "observer", None);
        }
        min_pin
    }

    fn log_first(&self) -> Lsn {
        self.restart
            .as_ref()
            .map(StandbyStart::first)
            .or_else(|| self.replica.as_ref().and_then(Replica::first))
            .or_else(|| self.disk_standby.as_ref().and_then(DiskStandby::first))
            .unwrap_or(Lsn::ZERO)
    }

    /// Lets the log drop what no follower needs any more.
    fn release(&mut self, shared: &Shared<A>) {
        if self.left_at_shutdown(shared) {
            return;
        }
        // A view or sink that the log no longer reaches back to (after a
        // peer snapshot or a lag-cap cut released past it), a sink cut at its
        // lag cap, or an out-of-service view's own `settled()` position holds
        // nothing back; a standing backup pin holds whether the view is in
        // service or not.
        let first = self.log_first();
        let min_pin = self
            .eval_view_pins(shared, first)
            .min(self.eval_observer_pins(shared, first));
        let out_of_service = &self.out_of_service;
        let others = self
            .others
            .iter()
            .enumerate()
            .filter(|(at, f)| !out_of_service.get(*at).copied().unwrap_or(false) && !f.is_cut())
            .map(|(_, f)| f.settled())
            .filter(|at| at.next() >= first)
            .min()
            .unwrap_or(Lsn(u64::MAX))
            .min(min_pin);
        if let Some(ds) = &mut self.disk_standby {
            let floor = Lsn(ds.store.floor());
            let upto = floor.min(others);
            if upto <= self.released {
                return;
            }
            let Some(_release_guard) = shared.release_hold.try_enter() else {
                return;
            };
            let result = ds
                .reader
                .release_before(upto.next())
                .map(|()| true)
                .map_err(EngineError::from);
            if self.left_at_shutdown(shared) {
                return;
            }
            self.note(shared, "log release", &result);
            if result.is_ok() {
                self.released = upto;
                self.damage_passed(shared);
                if shared.parts[self.partition as usize].group.get().is_some() {
                    shared.parts[self.partition as usize].wake();
                }
            }
            return;
        }
        let Some(replica) = &mut self.replica else {
            return;
        };
        let upto = replica.settled().min(others);
        if upto <= self.released {
            return;
        }
        let Some(_release_guard) = shared.release_hold.try_enter() else {
            return;
        };
        let result = replica.release(others).map(|()| true);
        if self.left_at_shutdown(shared) {
            // A release that the halt ended is not told of: health says
            // already that the thread was left.
            return;
        }
        self.note(shared, "log release", &result);
        if result.is_ok() {
            self.released = upto;
            self.damage_passed(shared);
            if shared.parts[self.partition as usize].group.get().is_some() {
                shared.parts[self.partition as usize].wake();
            }
        }
    }

    /// Takes down the note of damage a catch-up met once the log no longer
    /// holds the position of any damage it noted: what a catch-up could
    /// meet there is gone, and a resume from before it lags instead. Only
    /// a release moves where the log starts. The position kept is where
    /// the damage was met; for a batch that runs past where the next
    /// segment starts it is that start, so the note goes once the segment
    /// after the damaged one goes too.
    fn damage_passed(&mut self, shared: &Shared<A>) {
        if let Some(at) = self.damage_at
            && self.catch_up.first().is_some_and(|first| first > at)
        {
            self.damage_at = None;
            self.set_note(shared, CATCH_UP, None);
        }
    }

    /// Everything the thread does for the partition in one turn. Returns
    /// whether anything got further.
    fn round(&mut self, shared: &Shared<A>, now: Instant, stopping: bool) -> bool {
        // A follower that failed and waits to try again holds up no
        // subscriber.
        let mut progress = self.catch_up(shared);
        if self.left_at_shutdown(shared) {
            return progress;
        }
        if !self.left {
            if self.disk_standby.is_none() && !self.replica_wait.waits(now) {
                match guarded(|| self.sync_boundaries(shared)) {
                    Ok(Ok(synced)) => {
                        if synced {
                            progress = true;
                            if let Some(replica) = &self.replica {
                                let at = replica.lag_from();
                                let log_last = replica.last();
                                self.replica_wait.got_to(at);
                                if let Some(slot) = self.replica_slot() {
                                    slot.record(at, log_last, true, watch::stamp(Instant::now()));
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        self.note(shared, SNAPSHOTS, &Err(e));
                        self.replica_wait.failed(Instant::now());
                    }
                    Err(text) => {
                        self.replica_panicked(shared, Instant::now(), text);
                    }
                }
            }
            // A partition of a group that is to build its engine waits for
            // a copy of the standby.
            let partition = self.partition;
            let standby = self.replica.as_mut();
            let disk_standby = self.disk_standby.as_mut();
            let tables = self.tables.as_mut();
            match guarded(|| group::answer_copy(shared, partition, standby, disk_standby, tables)) {
                Ok(moved) => progress |= moved,
                Err(text) => self.replica_panicked(shared, now, text),
            }
        }
        progress |= self.step(shared, now);
        // Last, so that the followers' work never waits for a step of it.
        // It is not counted as progress: the thread sleeps until it is due.
        self.scrub(shared, stopping);
        progress
    }

    /// A step of the scrub of the partition's log, if one is due. A scrub
    /// that panics is given up, and health says so. The step is timed from
    /// when it begins, not from when the round did, so that the time it is
    /// paid for is not cut short.
    fn scrub(&mut self, shared: &Shared<A>, stopping: bool) {
        if stopping {
            return;
        }
        if self
            .tables
            .as_ref()
            .and_then(FollowerTables::disk_link)
            .is_some_and(|link| link.device.is_bg_active())
        {
            return;
        }
        let now = Instant::now();
        if let Some(link) = self
            .tables
            .as_ref()
            .and_then(FollowerTables::disk_link)
            .cloned()
            && link.device.is_measure_driver(self.partition)
        {
            let _reclaim_guard = shared.release_hold.try_enter();
            if _reclaim_guard.is_some()
                && link.device.step_state_scrub(now)
                && let Some(ds) = &mut self.disk_standby
            {
                ds.window_scrub_active = true;
            }
        }
        let is_due = self.scrub.as_ref().is_some_and(|scrub| scrub.due() <= now);
        if is_due && let Some(ds) = &mut self.disk_standby {
            ds.window_scrub_active = true;
        }
        let Some(scrub) = self.scrub.as_mut() else {
            return;
        };
        let counts = &shared.parts[self.partition as usize].scrub;
        if let Err(text) = guarded(|| scrub.run(now, counts)) {
            self.scrub = None;
            self.set_note(shared, SCRUB, Some(format!("panicked: {text}")));
        }
    }

    /// When the scrub's next step is due, if it has one.
    fn scrub_due(&self) -> Option<Instant> {
        let log_due = self.scrub.as_ref().map(Paced::due);
        let state_due = self
            .tables
            .as_ref()
            .and_then(FollowerTables::disk_link)
            .filter(|link| link.device.is_measure_driver(self.partition))
            .and_then(|link| link.device.state_scrub_due());
        match (log_due, state_due) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// The round panicked where no follower's own guard caught it. The
    /// partition's followers wait before they are tried again, and what the
    /// thread held for subscriptions catching up is let go (DX11215).
    fn broke(&mut self, shared: &Shared<A>, now: Instant, text: String) {
        self.broken.panicked(now, Lsn::ZERO);
        self.set_note(shared, THREAD, Some(format!("panicked: {text}")));
        self.drop_catch_ups(shared);
    }

    /// The last thing a follower does: a snapshot of where it has got to, so
    /// that the next start has little to replay. A thread a shutdown left
    /// running takes none.
    fn finish(&mut self, shared: &Shared<A>) {
        if !shared.cfg.snapshot_on_shutdown || self.left_at_shutdown(shared) {
            return;
        }
        let mut disk_stop_reason: Option<String> = None;
        let mut disk_full_note: Option<String> = None;
        let part_idx = self.partition as usize;
        if let (Some(tables), Some(ds)) = (&self.tables, &mut self.disk_standby)
            && let Some(disk_link) = tables.disk_link().cloned()
            && !ds.store.is_stopped()
            && !ds.core.is_poisoned()
        {
            let deadline = later(Instant::now(), shared.cfg.shutdown_grace);
            let mut steps = 0usize;
            let mut froze_final = false;
            while !shared.parts[part_idx].are_followers_left()
                && Instant::now() < deadline
                && steps < DISK_SHUTDOWN_STEPS
            {
                if ds.core.applied() < ds.reader.last() && !ds.store.must_wait() {
                    let (applied_any, fatal, log_err) = ds.apply_batch(DISK_APPLY_BATCH);
                    if let Some(detail) = fatal {
                        disk_stop_reason = Some(format!("disk standby apply failed: {detail}"));
                        break;
                    }
                    if let Some(err) = log_err {
                        disk_full_note = Some(err.to_string());
                        break;
                    }
                    if applied_any {
                        continue;
                    }
                }
                if ds.store.has_step_work() {
                    steps += 1;
                    // Refresh live reader, loader, and published snapshot pins
                    // before checkpoint seal reclamation can unlink obsolete runs.
                    ds.store.set_reader_pins(tables.collect_disk_pins());
                    let reclaim_guard = shared.release_hold.try_enter();
                    if let Err(err) = ds.store.set_reclaim_held(reclaim_guard.is_none()) {
                        drop(reclaim_guard);
                        disk_stop_reason = Some(format!("disk state store failed: {err}"));
                        break;
                    }
                    let step_res = ds.store.step();
                    drop(reclaim_guard);
                    match step_res {
                        Ok(true) => {
                            if let Some(seal) = ds.store.levels().kept_seals().last()
                                && seal.boundary > ds.last_sealed_boundary
                            {
                                ds.last_sealed_boundary = seal.boundary;
                                ds.newest_sealed_lsn = Lsn(seal.position);
                            }
                            continue;
                        }
                        Ok(false) => break,
                        Err(StoreError::Full(msg)) => {
                            disk_full_note = Some(msg);
                            break;
                        }
                        Err(err) => {
                            disk_stop_reason = Some(format!("disk state store failed: {err}"));
                            break;
                        }
                    }
                }
                if !froze_final && ds.core.applied() > ds.newest_sealed_lsn {
                    if !ds.core.snapshot_kernel(&mut ds.small_buf) {
                        disk_stop_reason =
                            Some("application does not support kernel snapshots".to_string());
                        break;
                    }
                    let _ = ds.store.freeze_boundary(true, ds.small_buf.clone());
                    froze_final = true;
                    continue;
                }
                break;
            }
            if let Some(seal) = ds.store.levels().kept_seals().last()
                && seal.boundary > ds.last_sealed_boundary
            {
                ds.last_sealed_boundary = seal.boundary;
                ds.newest_sealed_lsn = Lsn(seal.position);
            }
            if disk_stop_reason.is_none() {
                disk_link.set_health(ds.store.health());
            }
        }
        if let Some(reason) = disk_stop_reason {
            self.latch_disk_stop(shared, reason);
        } else if let Some(note) = disk_full_note {
            self.set_note(shared, SNAPSHOTS, Some(note));
        }
        // A copy that the application panicked in is not saved: the next
        // start replays from the snapshot before.
        if let Some(replica) = &mut self.replica
            && !replica.is_poisoned()
        {
            match guarded(|| replica.save()) {
                Ok(result) => {
                    if matches!(result, Ok(true))
                        && let Some(inbox) = shared.parts[self.partition as usize].group.get()
                    {
                        let core = replica.core();
                        inbox.saved_with_note(
                            replica.newest(),
                            core.at(),
                            core.incarnations().to_vec(),
                        );
                    }
                    self.note(shared, SNAPSHOTS, &result);
                }
                Err(text) => self.set_note(shared, SNAPSHOTS, Some(format!("panicked: {text}"))),
            }
        }
        self.release(shared);
    }
}

/// A rest in a follower whose write is in flight that returned sooner than
/// this did nothing to wait: the store cannot wait for its write.
const QUICK: Duration = Duration::from_micros(1);

/// Rests the thread for `timeout` at most, in the first follower whose write
/// is in flight among those the next round steps, until its write may have
/// landed: the store that writes it wakes the thread when it does. Returns
/// false, having not rested, if no such follower is found.
///
/// `quick` says whether the last rest in a follower returned at once, and
/// the round after it did nothing: then the thread does not rest in a
/// follower again, as it would spin, but sleeps for the idle time at most,
/// as it does when idle, and is woken as it is then.
fn rest_in_flight<A: App>(
    parts: &mut [PartFollowers<A>],
    shared: &Shared<A>,
    now: Instant,
    timeout: Duration,
    quick: &mut bool,
) -> bool {
    for part in parts.iter_mut() {
        if part.left_at_shutdown(shared) || part.broken.waits(now) {
            continue;
        }
        let waits = &part.waits;
        let oos = &part.out_of_service;
        let Some(at) = part.others.iter().enumerate().position(|(at, follower)| {
            !oos.get(at).copied().unwrap_or(false)
                && !waits.get(at).is_some_and(|wait| wait.waits(now))
                && follower.in_flight()
        }) else {
            continue;
        };
        if std::mem::take(quick) {
            std::thread::park_timeout(timeout.min(shared.cfg.follower_idle));
            return true;
        }
        let follower = &mut part.others[at];
        let began = Instant::now();
        let waited = guarded(|| follower.wait(timeout));
        *quick = began.elapsed() < QUICK;
        if let Err(text) = waited {
            // As a step that panics: the follower keeps its place, and is
            // stepped again once it has waited.
            let settled = follower.settled();
            let name = follower.name().to_string();
            if part.waits.len() <= at {
                part.waits.resize(at + 1, Backoff::default());
            }
            part.waits[at].panicked(now, settled);
            part.set_note(shared, &name, Some(format!("panicked: {text}")));
        }
        return true;
    }
    *quick = false;
    false
}

/// Removes per-partition health notes when a partition's followers are given up
/// so repeated live restarts do not accumulate stale entries.
fn clear_partition_notes<A: App>(shared: &Shared<A>, partition: PartitionId) {
    shared
        .follower_errors
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|(p, _, _)| *p != partition);
    shared
        .view_pin_notes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|(p, _, _)| *p != partition);
}

enum FollowerCmd<A: App> {
    Take {
        part: Box<PartFollowers<A>>,
        reply: std_mpsc::SyncSender<Result<(), Box<PartFollowers<A>>>>,
    },
    GiveUp {
        partition: PartitionId,
        reply: std_mpsc::SyncSender<bool>,
    },
    RebuildView {
        partition: PartitionId,
        name: String,
        seed: ViewSeed,
        reply: std_mpsc::SyncSender<Result<Lsn, MembershipError>>,
    },
}

struct FollowerPending<A: App> {
    queue: VecDeque<FollowerCmd<A>>,
    closed: bool,
}

/// Control inbox letting a live replication group hand a partition's followers
/// to its fixed follower thread and take them back without restarting the
/// thread.
pub(crate) struct FollowerInbox<A: App> {
    thread: OnceLock<std::thread::Thread>,
    has_cmd: AtomicBool,
    pending: Mutex<FollowerPending<A>>,
}

impl<A: App> FollowerInbox<A> {
    /// Creates an empty, open inbox for one follower thread.
    pub(crate) fn new() -> FollowerInbox<A> {
        FollowerInbox {
            thread: OnceLock::new(),
            has_cmd: AtomicBool::new(false),
            pending: Mutex::new(FollowerPending {
                queue: VecDeque::new(),
                closed: false,
            }),
        }
    }

    /// Records the follower thread handle so requests can unpark it even before
    /// its loop records itself.
    pub(crate) fn set_thread(&self, thread: std::thread::Thread) {
        let _ = self.thread.set(thread);
    }

    fn wake(&self) {
        fence(Ordering::SeqCst);
        if let Some(thread) = self.thread.get() {
            thread.unpark();
        }
    }

    fn has_pending(&self) -> bool {
        self.has_cmd.load(Ordering::Acquire)
    }

    /// Hands `part` to the follower thread and waits until the thread adopts it
    /// (and sets `catch_up.follower` once). Unparks the follower thread.
    pub(crate) fn take(&self, part: PartFollowers<A>) -> Result<(), String> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if pending.closed {
                return Err("the follower thread has stopped".to_string());
            }
            pending.queue.push_back(FollowerCmd::Take {
                part: Box::new(part),
                reply: tx,
            });
            self.has_cmd.store(true, Ordering::Release);
        }
        self.wake();
        match rx.recv() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(returned)) => Err(format!(
                "the follower thread could not take partition {}",
                returned.partition
            )),
            Err(_) => Err("the follower thread stopped before taking the partition".to_string()),
        }
    }

    /// Removes `partition` from the follower thread, drops its followers and
    /// readers on that thread, and waits until that drop finishes. Returns
    /// whether the partition was held. Unparks the follower thread.
    pub(crate) fn give_up(&self, partition: PartitionId) -> bool {
        let (tx, rx) = std_mpsc::sync_channel(1);
        {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if pending.closed {
                return false;
            }
            pending.queue.push_back(FollowerCmd::GiveUp {
                partition,
                reply: tx,
            });
            self.has_cmd.store(true, Ordering::Release);
        }
        self.wake();
        rx.recv().unwrap_or(false)
    }

    /// Reseeds and restarts view `name` on `partition`'s follower thread using
    /// `seed`, returning the checkpoint reached after catch-up.
    pub(crate) fn rebuild_view(
        &self,
        partition: PartitionId,
        name: String,
        seed: ViewSeed,
    ) -> Result<Lsn, MembershipError> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if pending.closed {
                return Err(MembershipError::ShuttingDown);
            }
            pending.queue.push_back(FollowerCmd::RebuildView {
                partition,
                name,
                seed,
                reply: tx,
            });
            self.has_cmd.store(true, Ordering::Release);
        }
        self.wake();
        rx.recv().map_err(|_| MembershipError::ShuttingDown)?
    }

    fn drain(&self, shared: &Shared<A>, parts: &mut Vec<PartFollowers<A>>, stopping: bool) -> bool {
        if !self.has_cmd.load(Ordering::Acquire) {
            return false;
        }
        let cmds = {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.has_cmd.store(false, Ordering::Release);
            std::mem::take(&mut pending.queue)
        };
        if cmds.is_empty() {
            return false;
        }
        for cmd in cmds {
            match cmd {
                FollowerCmd::Take { part, reply } => {
                    let pid = part.partition;
                    if stopping || parts.iter().any(|existing| existing.partition == pid) {
                        let _ = reply.send(Err(part));
                    } else {
                        let _ = shared.parts[pid as usize]
                            .catch_up
                            .follower
                            .set(std::thread::current());
                        if let Some(link) = part.tables.as_ref().and_then(|t| t.disk_link()) {
                            link.set_follower_thread(std::thread::current());
                        }
                        parts.push(*part);
                        let _ = reply.send(Ok(()));
                    }
                }
                FollowerCmd::GiveUp { partition, reply } => {
                    if let Some(at) = parts.iter().position(|p| p.partition == partition) {
                        let mut removed = parts.remove(at);
                        removed.drop_catch_ups(shared);
                        if let Some(lag) = &removed.lag {
                            lag.deactivate_all();
                        }
                        shared.parts[partition as usize].set_follower_lag(None);
                        clear_partition_notes(shared, partition);
                        // Drop every log reader, standby, view and sink on the
                        // follower thread before acknowledging the give-up.
                        drop(removed);
                        let _ = reply.send(true);
                    } else {
                        let _ = reply.send(false);
                    }
                }
                FollowerCmd::RebuildView {
                    partition,
                    name,
                    seed,
                    reply,
                } => {
                    let res = if stopping {
                        Err(MembershipError::ShuttingDown)
                    } else if let Some(part) = parts.iter_mut().find(|p| p.partition == partition) {
                        part.rebuild_view(shared, &name, seed)
                    } else {
                        Err(MembershipError::NotHeld(partition))
                    };
                    let _ = reply.send(res);
                }
            }
        }
        true
    }

    pub(crate) fn close(&self) {
        let dropped = {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pending.closed = true;
            self.has_cmd.store(false, Ordering::Release);
            std::mem::take(&mut pending.queue)
        };
        drop(dropped);
    }
}

struct CloseInboxOnDrop<'a, A: App>(&'a FollowerInbox<A>);

impl<A: App> Drop for CloseInboxOnDrop<'_, A> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// The body of a follower thread.
pub(crate) fn run<A: App>(shared: Arc<Shared<A>>, parts: Vec<PartFollowers<A>>) {
    run_inner(shared, parts, None);
}

/// The body of a follower thread that accepts live partition take and give-up
/// requests through `inbox`.
pub(crate) fn run_with_inbox<A: App>(
    shared: Arc<Shared<A>>,
    parts: Vec<PartFollowers<A>>,
    inbox: Arc<FollowerInbox<A>>,
) {
    inbox.set_thread(std::thread::current());
    run_inner(shared, parts, Some(inbox));
}

fn run_inner<A: App>(
    shared: Arc<Shared<A>>,
    mut parts: Vec<PartFollowers<A>>,
    inbox: Option<Arc<FollowerInbox<A>>>,
) {
    let _close_guard = inbox.as_deref().map(CloseInboxOnDrop);
    for part in &parts {
        let _ = shared.parts[part.partition as usize]
            .catch_up
            .follower
            .set(std::thread::current());
        if let Some(link) = part.tables.as_ref().and_then(|t| t.disk_link()) {
            link.set_follower_thread(std::thread::current());
        }
    }
    let mut deadline = None;
    let mut was_stopping = false;
    // Whether the last rest in a follower whose write is in flight returned
    // at once, and nothing has got further since.
    let mut quick = false;
    loop {
        let stopping = shared.workers_stop.load(Ordering::SeqCst);
        if let Some(inbox) = inbox.as_deref()
            && inbox.drain(&shared, &mut parts, stopping)
        {
            quick = false;
        }
        if stopping && !was_stopping {
            was_stopping = true;
            for part in &mut parts {
                part.clear_error_waits();
            }
        }
        let now = Instant::now();
        let clock_now = parts
            .iter()
            .any(|part| part.sink_lead.is_some())
            .then(|| shared.clock.now());
        if let Some(t) = clock_now {
            for part in &parts {
                if let Some(lead) = &part.sink_lead {
                    lead.set_now(t);
                }
            }
        }
        let mut progress = false;
        for part in &mut parts {
            if part.broken.waits(now) {
                part.drop_catch_ups(&shared);
                // The scrub has a guard of its own, and goes on.
                part.scrub(&shared, stopping);
                continue;
            }
            match guarded(|| part.round(&shared, now, stopping)) {
                Ok(moved) => progress |= moved,
                Err(text) => part.broke(&shared, now, text),
            }
        }
        if progress {
            quick = false;
        }
        if let Some(group_blobs) = shared.blobs.as_ref().and_then(|b| b.group.as_ref())
            && group_blobs.has_follower_news()
        {
            group_blobs.wake();
        }
        if stopping {
            // The partitions have left. Read what they wrote last, but do
            // not hold the shutdown up for long: for the grace at most, and
            // never past the time the shutdown set before it told the
            // followers to stop, the end of its grace, a second before it
            // stops waiting for them.
            let deadline = *deadline.get_or_insert_with(|| {
                let own = later(now, shared.cfg.shutdown_grace);
                shared.followers_by.get().map_or(own, |by| own.min(*by))
            });
            // The clock is read again: a round can be long, and the one
            // after it would end past the deadline.
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            // A follower whose write is in flight has not got as far as it
            // has read: the shutdown waits for the write to land, or for
            // the deadline.
            if !progress && !rest_in_flight(&mut parts, &shared, now, deadline - now, &mut quick) {
                break;
            }
            continue;
        }
        if !progress {
            let looking = parts
                .iter()
                .any(|part| part.has_followers() || !part.catch_up.is_empty());
            // The sleep ends when a scrub's next step is due, if not before.
            // A version of the tables or a follower retry due before the idle
            // sleep ends shortens it too.
            let now = Instant::now();
            if parts.iter().any(|part| part.sink_lead.is_some()) {
                let t = shared.clock.now();
                for part in &parts {
                    if let Some(lead) = &part.sink_lead {
                        lead.set_now(t);
                    }
                }
            }
            let scrub = parts
                .iter()
                .filter_map(PartFollowers::scrub_due)
                .min()
                .map(|due| due.saturating_duration_since(now));
            let tables = parts
                .iter()
                .filter_map(|part| part.tables.as_ref()?.due())
                .min()
                .map(|due| due.saturating_duration_since(now));
            let retries = parts
                .iter()
                .filter_map(|part| part.retry_due(now))
                .min()
                .map(|due| due.saturating_duration_since(now));
            let idle = shared.cfg.follower_idle;
            let due = scrub.into_iter().chain(tables).chain(retries).min();
            let sleep = match (looking || tables.is_some(), due) {
                (true, due) => Some(due.map_or(idle, |due| due.min(idle))),
                (false, Some(due)) => Some(due),
                // Nothing reads the log until a partition hands over a part
                // of a catch-up or a live take/give-up request arrives, and
                // either unparks this thread when it does.
                (false, None) => None,
            };
            // Pairs with `FollowerInbox::wake` so a take or give-up queued
            // right before parking is never missed.
            fence(Ordering::SeqCst);
            if inbox.as_deref().is_some_and(FollowerInbox::has_pending)
                || shared.workers_stop.load(Ordering::SeqCst)
                || parts.iter().any(PartFollowers::has_completed_disk_pieces)
            {
                continue;
            }
            // A follower whose write is in flight is woken by the write as
            // it lands, so the thread rests there for as long as it would
            // sleep, and is woken by whichever comes first: the write, or
            // what wakes it when it sleeps.
            let rested = sleep
                .is_some_and(|sleep| rest_in_flight(&mut parts, &shared, now, sleep, &mut quick));
            if !rested {
                match sleep {
                    Some(sleep) => std::thread::park_timeout(sleep),
                    None => std::thread::park(),
                }
            }
        }
    }
    if let Some(inbox) = inbox.as_deref() {
        inbox.close();
    }
    for part in &mut parts {
        if let Err(text) = guarded(|| part.finish(&shared)) {
            part.set_note(&shared, THREAD, Some(format!("panicked: {text}")));
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn follower_inbox_close_unblocks_waiters_and_rejects_new_requests() {
        let inbox: FollowerInbox<zr_testkit::ledger::Ledger> = FollowerInbox::new();
        inbox.close();
        let part = PartFollowers::new(0, CatchUpFollower::new(Vec::new()));
        assert!(inbox.take(part).is_err());
        assert!(!inbox.give_up(0));

        // Closing while a caller waits for `take` unblocks it instead of hanging.
        let inbox = Arc::new(FollowerInbox::<zr_testkit::ledger::Ledger>::new());
        let waiter_inbox = inbox.clone();
        let waiter = std::thread::spawn(move || {
            let part = PartFollowers::new(1, CatchUpFollower::new(Vec::new()));
            waiter_inbox.take(part)
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !inbox.has_pending() {
            assert!(Instant::now() < deadline, "take request was not queued");
            std::thread::sleep(Duration::from_millis(1));
        }
        inbox.close();
        assert!(waiter.join().unwrap().is_err());
    }

    #[test]
    fn group_pin_cap_counts_batch_store_straddling_and_incarnation_frames() {
        use bytes::Bytes;
        use zr_cluster::{DiskDone, DiskOp, encode_incarnation_entry_batch};
        use zr_core::record::IncarnationBody;
        use zr_core::{Records, Timestamp};
        use zr_io::{SimClock, SimDisk};
        use zr_store::batches::BatchStore;
        use zr_wal::encode_batch;

        let disk = SimDisk::new(71, SimClock::new(0));
        BatchStore::format(&*disk.dir("log"), disk.dir("meta"), 9, 0).expect("format");
        let (mut store, _, _) = BatchStore::boot(disk.dir("log"), disk.dir("meta")).expect("boot");

        let mut r1 = Records::new();
        r1.push(b"a1");
        r1.push(b"a2");
        let mut f1 = Vec::new();
        let h1 = encode_batch(&mut f1, Lsn(1), 1, 0, &r1);

        let mut f2 = Vec::new();
        let h2 = encode_incarnation_entry_batch(
            &mut f2,
            3,
            2,
            h1,
            Timestamp(10),
            IncarnationBody {
                incarnation: 1,
                boundary: Lsn(2),
                hash: h1,
                decided_at: 100,
            },
        )
        .expect("encode incarnation");

        let mut r3 = Records::new();
        r3.push(b"b4");
        r3.push(b"b5");
        let mut f3 = Vec::new();
        let _h3 = encode_batch(&mut f3, Lsn(4), 2, h2, &r3);

        for (first, frame) in [(1, f1), (3, f2), (4, f3)] {
            assert_eq!(
                store.run(DiskOp::Append {
                    first,
                    frame: Bytes::from(frame),
                }),
                DiskDone::Done
            );
        }

        let cap = GroupPinCap {
            limit: 10,
            log_dir: disk.dir("log"),
        };
        assert_eq!(cap.held_batches(Lsn(1)), Some(3));
        assert_eq!(cap.held_batches(Lsn(2)), Some(3)); // straddles batch 1..=2
        assert_eq!(cap.held_batches(Lsn(3)), Some(2)); // starts at incarnation batch 3
        assert_eq!(cap.held_batches(Lsn(4)), Some(1)); // past incarnation batch 3
        assert_eq!(cap.held_batches(Lsn(5)), Some(1)); // straddles batch 4..=5
        assert_eq!(cap.held_batches(Lsn(6)), Some(0));
    }

    #[test]
    fn group_pin_cap_counts_segment_store_across_segments_and_park() {
        use bytes::Bytes;
        use zr_cluster::{DiskDone, DiskOp, encode_incarnation_entry_batch};
        use zr_core::record::IncarnationBody;
        use zr_core::{Records, Timestamp};
        use zr_io::{SimClock, SimDisk};
        use zr_store::batches::BatchStore;
        use zr_store::segments::{PARK_DIR, SegmentStore, Shape};
        use zr_wal::{LogSecret, encode_batch};

        let disk = SimDisk::new(72, SimClock::new(0));
        let shape = Shape::new(4096, 16, LogSecret::new(0x5ec2_e700_0000_0048), 9).expect("shape");
        SegmentStore::format(&*disk.dir("log"), disk.dir("meta"), 9, 0).expect("format");
        let (mut store, _, _) =
            SegmentStore::boot(disk.dir("log"), disk.dir("meta"), shape).expect("boot");

        let mut parent = 0u64;
        let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
        // 8 two-record plain batches (LSNs 1..=16) plus 1 incarnation entry
        // batch (LSN 17) force rotation across at least 2 segments.
        for i in 0u64..8 {
            let first = 1 + i * 2;
            let mut recs = Records::new();
            recs.push(b"rec-a");
            recs.push(b"rec-b");
            let mut frame = Vec::new();
            parent = encode_batch(&mut frame, Lsn(first), 1, parent, &recs);
            assert_eq!(
                store.run(DiskOp::Append {
                    first,
                    frame: Bytes::from(frame.clone()),
                }),
                DiskDone::Done
            );
            frames.push((first, frame));
        }
        let mut inc_frame = Vec::new();
        parent = encode_incarnation_entry_batch(
            &mut inc_frame,
            17,
            2,
            parent,
            Timestamp(100),
            IncarnationBody {
                incarnation: 1,
                boundary: Lsn(16),
                hash: parent,
                decided_at: 1_700_000_000_000,
            },
        )
        .expect("encode incarnation");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 17,
                frame: Bytes::from(inc_frame.clone()),
            }),
            DiskDone::Done
        );
        frames.push((17, inc_frame));

        let seg_count = disk
            .dir("log")
            .list()
            .expect("list log")
            .iter()
            .filter(|name| zr_store::segments::segment_of(name).is_some())
            .count();
        assert!(
            seg_count >= 2,
            "expected multi-segment rotation, got {seg_count}"
        );

        // Write a duplicate of incarnation batch 17 AND a park-only tail batch
        // 18..=19 into `park/` so we verify deduplication, incarnation marks,
        // and park-only straddling.
        let mut tail_recs = Records::new();
        tail_recs.push(b"park-a");
        tail_recs.push(b"park-b");
        let mut tail_frame = Vec::new();
        let _ = encode_batch(&mut tail_frame, Lsn(18), 2, parent, &tail_recs);
        let park_dir = disk.dir("log").subdir(PARK_DIR).expect("park subdir");
        let park_meta = disk.dir("park-meta");
        BatchStore::format(&*park_dir, park_meta.clone(), 9, 0).expect("format park");
        let (mut park_store, _, _) = BatchStore::boot(park_dir, park_meta).expect("boot park");
        for (first, frame) in [(17u64, frames[8].1.clone()), (18u64, tail_frame)] {
            assert_eq!(
                park_store.run(DiskOp::Append {
                    first,
                    frame: Bytes::from(frame),
                }),
                DiskDone::Done
            );
        }

        let cap = GroupPinCap {
            limit: 4,
            log_dir: disk.dir("log"),
        };
        assert_eq!(cap.held_batches(Lsn(1)), Some(10)); // 9 in segments + 1 unique in park
        assert_eq!(cap.held_batches(Lsn(2)), Some(10)); // straddles batch 1..=2
        assert_eq!(cap.held_batches(Lsn(3)), Some(9)); // batch 1..=2 below from
        assert_eq!(cap.held_batches(Lsn(16)), Some(3)); // straddles 15..=16, plus inc 17, plus 18..=19
        assert_eq!(cap.held_batches(Lsn(17)), Some(2)); // inc 17 (deduped) + 18..=19
        assert_eq!(cap.held_batches(Lsn(18)), Some(1)); // park-only 18..=19
        assert_eq!(cap.held_batches(Lsn(19)), Some(1)); // straddles park-only 18..=19
        assert_eq!(cap.held_batches(Lsn(20)), Some(0));
    }
}
