//! Device-wide reader view pool and per-partition hard-linked export budgets.
//!
//! One [`ViewPool`] governs all partitions sharing a store device. It accounts
//! for distinct retired run files (files referenced by an open fresh or
//! checkpoint view that no current installed run list names any more) against
//! `view_pool_bytes`, which defaults to `14.0 GiB` per `GB/s` of `min(B, L)`
//! (`30 s` at the merge write pace [`default_view_pool_bytes`]).
//!
//! When total retired pool bytes pass `view_pool_bytes`, enforcement runs in
//! two ordered age classes:
//! 1. Views older than their partition's `view_hold` (default 30 s from when
//!    the hold was opened) give way first.
//! 2. Only when no view past `view_hold` remains holding retired bytes do
//!    younger views give way.
//!
//! Within the chosen age class, the partition furthest past its fair share
//! (`view_pool_bytes / active_partitions_with_views_open`, compared with signed
//! excess so partitions within their share still order cleanly) yields its
//! oldest view. Giving way converts that view into a hard-linked export inside
//! the partition's `exports` subdirectory counted against its `export_bytes`
//! budget while preserving the view's original deadline (`view_hold` or
//! `scan_hold`). If `export_bytes` cannot fit the additional retired bytes (or
//! hard linking fails), the view is revoked with
//! [`ExpiredReason::Budget`](super::ExpiredReason::Budget).
//!
//! Explicit exports (`checkpoint_view(true)`) are refused at their start with
//! [`ReadError::ExportFull`] when `export_bytes` cannot take them, and a view
//! that gives way never displaces any existing export.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering as AtomOrd};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use zr_core::Nanos;
use zr_io::Dir;

use crate::format::FileId;
use crate::merge::default_view_pool_bytes;

use super::disk_view::ExportAwareDir;
use super::{ReadError, Readers, Shared};

/// Name of the flat subdirectory under each partition directory holding
/// hard-linked export run files.
pub const EXPORT_SUBDIR: &str = "exports";

/// Default maximum hold duration for a fresh view (30 seconds).
pub const DEFAULT_VIEW_HOLD: Duration = Duration::from_secs(30);

/// Default maximum hold duration for a checkpoint scan view (10 minutes).
pub const DEFAULT_SCAN_HOLD: Duration = Duration::from_secs(600);

/// Default maximum hold duration for an explicit export (1 hour).
pub const DEFAULT_EXPORT_HOLD: Duration = Duration::from_secs(3_600);

/// Upper bound on eviction steps inside a single [`ViewPool::enforce`] call so
/// concurrent readers creating new views cannot spin enforcement forever.
const MAX_ENFORCE_STEPS: usize = 65_536;

/// Default per-partition `export_bytes` budget: one tenth of the store size `V`.
pub const fn default_export_bytes(store_bytes: u64) -> u64 {
    store_bytes / 10
}

/// Removes any leftover hard-linked files inside `dir/exports` after a restart.
///
/// Safe to call during startup recovery because no in-memory view or export
/// lease survives a process restart. Returns the number of links removed.
pub fn cleanup_export_dir(dir: &dyn Dir) -> io::Result<usize> {
    let Some(exp) = dir.open_subdir(EXPORT_SUBDIR)? else {
        return Ok(0);
    };
    let names = exp.list()?;
    let mut removed = 0usize;
    for name in names {
        match exp.remove(&name) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    if removed > 0 {
        exp.sync()?;
    }
    Ok(removed)
}

/// Internal gate consulted by [`Reader::checkpoint_view`](super::Reader::checkpoint_view)
/// when creating an explicit export on a partition attached to a [`ViewPool`].
pub(crate) trait ExportGate: Send + Sync + 'static {
    fn acquire_explicit(&self, files: &[(FileId, u64)]) -> Result<ExportLease, ReadError>;
}

struct LinkEntry {
    len: u64,
    refs: usize,
}

struct ExportTable {
    limit_bytes: u64,
    live_files: BTreeSet<FileId>,
    links: BTreeMap<FileId, LinkEntry>,
    active_explicit: usize,
    active_promoted: usize,
}

impl ExportTable {
    fn new(limit_bytes: u64) -> ExportTable {
        ExportTable {
            limit_bytes,
            live_files: BTreeSet::new(),
            links: BTreeMap::new(),
            active_explicit: 0,
            active_promoted: 0,
        }
    }

    fn retired_used_bytes(&self) -> u64 {
        let mut total = 0u64;
        for (id, entry) in &self.links {
            if !self.live_files.contains(id) {
                total = total.saturating_add(entry.len);
            }
        }
        total
    }

    fn additional_retired_bytes(&self, files: &[(FileId, u64)]) -> u64 {
        let mut seen = BTreeSet::new();
        let mut add = 0u64;
        for &(id, len) in files {
            if seen.insert(id) && !self.live_files.contains(&id) && !self.links.contains_key(&id) {
                add = add.saturating_add(len);
            }
        }
        add
    }
}

struct PartitionExports {
    primary: Arc<dyn Dir>,
    exports_slot: Arc<OnceLock<Arc<dyn Dir>>>,
    table: Mutex<ExportTable>,
    views_made_exports: AtomicU64,
    views_revoked_for_budget: AtomicU64,
    explicit_exports_refused: AtomicU64,
}

impl PartitionExports {
    fn new(primary: Arc<dyn Dir>, export_bytes: u64) -> Arc<PartitionExports> {
        Arc::new(PartitionExports {
            primary,
            exports_slot: Arc::new(OnceLock::new()),
            table: Mutex::new(ExportTable::new(export_bytes)),
            views_made_exports: AtomicU64::new(0),
            views_revoked_for_budget: AtomicU64::new(0),
            explicit_exports_refused: AtomicU64::new(0),
        })
    }

    fn ensure_exports_dir(&self) -> io::Result<Arc<dyn Dir>> {
        if let Some(dir) = self.exports_slot.get() {
            return Ok(dir.clone());
        }
        let created = self.primary.subdir(EXPORT_SUBDIR)?;
        self.primary.sync()?;
        let _ = self.exports_slot.set(created.clone());
        Ok(self.exports_slot.get().cloned().unwrap_or(created))
    }

    fn link_files(
        self: &Arc<Self>,
        files: &[(FileId, u64)],
        explicit: bool,
    ) -> Result<ExportLease, ReadError> {
        // Deduplicate requested files in deterministic FileId order.
        let mut unique: BTreeMap<FileId, u64> = BTreeMap::new();
        for &(id, len) in files {
            unique.entry(id).or_insert(len);
        }
        let unique_vec: Vec<(FileId, u64)> = unique.into_iter().collect();

        let mut guard = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let used = guard.retired_used_bytes();
        let limit = guard.limit_bytes;
        let add_retired = guard.additional_retired_bytes(&unique_vec);

        if explicit {
            let has_files = !unique_vec.is_empty();
            let remaining = limit.saturating_sub(used);
            let smallest_unlinked = unique_vec
                .iter()
                .filter(|(id, _)| !guard.links.contains_key(id))
                .map(|&(_, len)| len)
                .min();
            let fits_retired = used
                .checked_add(add_retired)
                .is_some_and(|sum| sum <= limit);
            let fits_one_file = smallest_unlinked.is_none_or(|min_len| min_len <= remaining);
            let full =
                has_files && (limit == 0 || used >= limit || !fits_retired || !fits_one_file);
            if full {
                drop(guard);
                self.explicit_exports_refused.fetch_add(1, AtomOrd::Relaxed);
                return Err(ReadError::ExportFull);
            }
        } else {
            let fits = used
                .checked_add(add_retired)
                .is_some_and(|sum| sum <= limit);
            if !fits {
                return Err(ReadError::ExportFull);
            }
        }

        // Determine which files do not yet have a hard link inside `exports/`.
        let need_link: Vec<(FileId, String)> = unique_vec
            .iter()
            .filter(|(id, _)| !guard.links.contains_key(id))
            .map(|(id, _)| (*id, id.file_name()))
            .collect();

        if !need_link.is_empty() {
            let exp_dir = self
                .ensure_exports_dir()
                .map_err(|err| ReadError::Failed(err.to_string()))?;
            let mut linked_now: Vec<String> = Vec::with_capacity(need_link.len());
            for (_, name) in &need_link {
                match self.primary.link_into(name, EXPORT_SUBDIR, name) {
                    Ok(()) => linked_now.push(name.clone()),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        // `self.table` is held and `id` is absent from `guard.links`, so
                        // any existing file in `exports/` is a stale orphan inode. Remove
                        // it once and relink the current primary inode.
                        if let Err(rm_err) = exp_dir.remove(name)
                            && rm_err.kind() != io::ErrorKind::NotFound
                        {
                            for rollback in linked_now {
                                let _ = exp_dir.remove(&rollback);
                            }
                            return Err(ReadError::Failed(rm_err.to_string()));
                        }
                        match self.primary.link_into(name, EXPORT_SUBDIR, name) {
                            Ok(()) => linked_now.push(name.clone()),
                            Err(relink_err) => {
                                for rollback in linked_now {
                                    let _ = exp_dir.remove(&rollback);
                                }
                                return Err(ReadError::Failed(relink_err.to_string()));
                            }
                        }
                    }
                    Err(err) => {
                        for rollback in linked_now {
                            let _ = exp_dir.remove(&rollback);
                        }
                        return Err(ReadError::Failed(err.to_string()));
                    }
                }
            }
            if !linked_now.is_empty()
                && let Err(err) = exp_dir.sync()
            {
                for rollback in linked_now {
                    let _ = exp_dir.remove(&rollback);
                }
                return Err(ReadError::Failed(err.to_string()));
            }
        }

        let mut held_ids = Vec::with_capacity(unique_vec.len());
        for (id, len) in unique_vec {
            let entry = guard.links.entry(id).or_insert(LinkEntry { len, refs: 0 });
            entry.refs += 1;
            held_ids.push(id);
        }
        if explicit {
            guard.active_explicit += 1;
        } else {
            guard.active_promoted += 1;
        }
        drop(guard);

        Ok(ExportLease {
            owner: Arc::clone(self),
            files: held_ids,
            explicit,
            released: false,
        })
    }

    /// Releases one lease's file references. When a file's count reaches zero,
    /// performs synchronous `exp_dir.remove` and `exp_dir.sync()` under
    /// `self.table`, so export expiry housekeeping (`ViewPool::enforce`,
    /// `Readers::housekeep`, or dropping the last `View`) should run off the
    /// partition command thread.
    fn release_lease(&self, files: &[FileId], explicit: bool) {
        // Keep `self.table` locked across `exp_dir.remove` so a concurrent
        // `link_files` for the same `FileId` cannot race and have its newly
        // created hard link unlinked underneath it.
        let mut guard = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if explicit {
            guard.active_explicit = guard.active_explicit.saturating_sub(1);
        } else {
            guard.active_promoted = guard.active_promoted.saturating_sub(1);
        }
        let mut to_unlink: Vec<String> = Vec::new();
        for &id in files {
            if let Some(entry) = guard.links.get_mut(&id) {
                entry.refs = entry.refs.saturating_sub(1);
                if entry.refs == 0 {
                    guard.links.remove(&id);
                    to_unlink.push(id.file_name());
                }
            }
        }
        if !to_unlink.is_empty()
            && let Some(exp_dir) = self.exports_slot.get()
        {
            let mut removed_any = false;
            for name in to_unlink {
                if exp_dir.remove(&name).is_ok() {
                    removed_any = true;
                }
            }
            if removed_any {
                let _ = exp_dir.sync();
            }
        }
    }
}

struct ArcExportGate(Arc<PartitionExports>);

impl ExportGate for ArcExportGate {
    fn acquire_explicit(&self, files: &[(FileId, u64)]) -> Result<ExportLease, ReadError> {
        self.0.link_files(files, true)
    }
}

/// RAII lease keeping a view's hard links alive inside `exports/` until the
/// hold finishes handing its version back (after the last in-flight call exits).
pub struct ExportLease {
    owner: Arc<PartitionExports>,
    files: Vec<FileId>,
    explicit: bool,
    released: bool,
}

impl ExportLease {
    /// Number of distinct run files pinned by this lease inside `exports/`.
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Whether this lease belongs to an explicit export (`checkpoint_view(true)`).
    pub fn is_explicit(&self) -> bool {
        self.explicit
    }
}

impl Drop for ExportLease {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.owner.release_lease(&self.files, self.explicit);
        }
    }
}

/// Per-partition view pool and export health snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartitionPoolStats {
    /// Registered partition identifier.
    pub partition_id: u64,
    /// Open non-exported views currently counted in the shared device pool.
    pub active_pooled_views: usize,
    /// Open explicit exports (`checkpoint_view(true)`).
    pub active_explicit_exports: usize,
    /// Open views converted into exports when giving way to the shared pool.
    pub active_promoted_exports: usize,
    /// Distinct retired bytes held in the shared pool by this partition.
    pub pool_bytes_used: u64,
    /// Distinct retired bytes held under this partition's `export_bytes` budget.
    pub export_bytes_used: u64,
    /// Configured `export_bytes` budget for this partition.
    pub export_bytes_limit: u64,
    /// Cumulative views of this partition converted into hard-linked exports.
    pub views_made_exports: u64,
    /// Cumulative views of this partition revoked because a budget was full.
    pub views_revoked_for_budget: u64,
    /// Cumulative explicit export requests refused at start due to `export_bytes`.
    pub explicit_exports_refused: u64,
}

/// Device-wide view pool statistics snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ViewPoolStats {
    /// Active `view_pool_bytes` ceiling for this device.
    pub limit_bytes: u64,
    /// Sum of distinct retired pool bytes across all registered partitions.
    pub used_bytes: u64,
    /// Peak post-enforcement retired pool bytes observed against `limit_bytes`.
    pub peak_used_bytes: u64,
    /// Peak pre-enforcement retired pool bytes observed across all checks.
    pub peak_observed_bytes: u64,
    /// Number of partitions currently holding at least one open pooled view.
    pub active_partitions: usize,
    /// Current per-partition fair share (`limit_bytes / active_partitions`, or
    /// `limit_bytes` when no partition holds an open pooled view).
    pub fair_share_bytes: u64,
    /// Total views converted into exports across all partitions on this device.
    pub views_made_exports: u64,
    /// Total views revoked for budget across all partitions on this device.
    pub views_revoked_for_budget: u64,
    /// Total explicit exports refused across all partitions on this device.
    pub explicit_exports_refused: u64,
}

/// Summary returned by one [`ViewPool::enforce`] pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnforceOutcome {
    /// Views converted into hard-linked exports in this pass.
    pub views_made_exports: usize,
    /// Views revoked for budget in this pass.
    pub views_revoked_for_budget: usize,
    /// Total retired pool bytes remaining after enforcement.
    pub used_bytes_after: u64,
    /// Peak post-enforcement retired pool bytes observed so far.
    pub peak_used_bytes: u64,
}

#[derive(Clone)]
struct RegisteredPartition {
    shared: Arc<Shared>,
    exports: Arc<PartitionExports>,
    view_hold_ns: Nanos,
}

struct PoolState {
    limit_bytes: u64,
    explicit_override: Option<u64>,
    peak_used_bytes: u64,
    peak_observed_bytes: u64,
    partitions: BTreeMap<u64, RegisteredPartition>,
}

struct CandidateHold {
    slot: usize,
    generation: u64,
    opened: Nanos,
    position: u64,
    files: Vec<(FileId, u64)>,
    old: bool,
    has_retired: bool,
}

struct PartitionSnapshot {
    partition_id: u64,
    reg: RegisteredPartition,
    pooled_bytes: u64,
    holds: Vec<CandidateHold>,
}

/// Shared device-wide view pool layered above per-partition [`Readers`].
///
/// Expiry and promotion perform hard-link creation, unlinking, and directory
/// syncs on the `exports` subdirectory, so call [`ViewPool::enforce`] from a
/// background or reader-housekeeping thread rather than the partition command
/// thread.
#[derive(Clone)]
pub struct ViewPool {
    inner: Arc<Mutex<PoolState>>,
}

impl ViewPool {
    /// Creates a pool with an explicit fixed byte ceiling `limit_bytes`.
    pub fn new(limit_bytes: u64) -> ViewPool {
        ViewPool {
            inner: Arc::new(Mutex::new(PoolState {
                limit_bytes,
                explicit_override: Some(limit_bytes),
                peak_used_bytes: 0,
                peak_observed_bytes: 0,
                partitions: BTreeMap::new(),
            })),
        }
    }

    /// Creates a pool sized from `effective_rate_bps` (`min(B, L)`), defaulting
    /// to [`default_view_pool_bytes`] (`14.0 GiB` per `GB/s`) unless
    /// `explicit_limit` is `Some`.
    pub fn for_device_rate(effective_rate_bps: u64, explicit_limit: Option<u64>) -> ViewPool {
        let limit_bytes =
            explicit_limit.unwrap_or_else(|| default_view_pool_bytes(effective_rate_bps));
        ViewPool {
            inner: Arc::new(Mutex::new(PoolState {
                limit_bytes,
                explicit_override: explicit_limit,
                peak_used_bytes: 0,
                peak_observed_bytes: 0,
                partitions: BTreeMap::new(),
            })),
        }
    }

    /// Current `view_pool_bytes` ceiling.
    pub fn limit_bytes(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .limit_bytes
    }

    /// Sets an explicit `view_pool_bytes` ceiling (overriding automatic device
    /// rate scaling).
    pub fn set_limit_bytes(&self, limit_bytes: u64) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        st.limit_bytes = limit_bytes;
        st.explicit_override = Some(limit_bytes);
    }

    /// Updates `view_pool_bytes` from a new `effective_rate_bps` (`min(B, L)`),
    /// such as when sustained lowering moves `L` down or a background run lifts
    /// provisional `B`. Returns the active limit after the update.
    pub fn update_device_rate(&self, effective_rate_bps: u64) -> u64 {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if st.explicit_override.is_none() {
            st.limit_bytes = default_view_pool_bytes(effective_rate_bps);
        }
        st.limit_bytes
    }

    /// Registers a partition's [`Readers`] and directory with this device pool,
    /// returning an [`ExportAwareDir`] that transparently reads hard-linked
    /// export files from `exports/` once a view is promoted or exported.
    pub fn register_partition(
        &self,
        partition_id: u64,
        dir: Arc<dyn Dir>,
        export_bytes: u64,
        readers: &Readers,
    ) -> Arc<ExportAwareDir> {
        let exports = PartitionExports::new(Arc::clone(&dir), export_bytes);
        let view_dir = Arc::new(ExportAwareDir::new(dir, Arc::clone(&exports.exports_slot)));
        let gate: Arc<dyn ExportGate> = Arc::new(ArcExportGate(Arc::clone(&exports)));
        readers.attach_export_gate(gate);

        let reg = RegisteredPartition {
            shared: readers.shared_handle(),
            exports,
            view_hold_ns: readers.view_hold_ns(),
        };
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        st.partitions.insert(partition_id, reg);
        view_dir
    }

    /// Removes `partition_id` from this pool. Existing holds remain governed by
    /// their own [`Readers`].
    pub fn unregister_partition(&self, partition_id: u64) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        st.partitions.remove(&partition_id);
    }

    /// Updates the per-partition `export_bytes` limit (for example as store
    /// size `V` changes or an operator overrides it).
    pub fn set_partition_export_bytes(&self, partition_id: u64, export_bytes: u64) {
        let reg = {
            let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            st.partitions.get(&partition_id).cloned()
        };
        if let Some(reg) = reg {
            reg.exports
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .limit_bytes = export_bytes;
        }
    }

    /// Replaces the set of currently installed live [`FileId`]s for
    /// `partition_id`. Any file held by an open view or export outside this set
    /// counts as retired bytes against `view_pool_bytes` or `export_bytes`.
    pub fn update_live_files(&self, partition_id: u64, live_files: BTreeSet<FileId>) {
        let reg = {
            let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            st.partitions.get(&partition_id).cloned()
        };
        if let Some(reg) = reg {
            reg.exports
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .live_files = live_files;
        }
    }

    /// Collects all [`FileId`]s held by **non-exported** pooled holds of
    /// `partition_id` whose versions have not yet been handed back — including
    /// revoked holds that still have reader calls in flight — so checkpoint
    /// reclamation never unlinks a file underneath a running read. Files held
    /// only by exports are protected by hard links inside `exports/` and are
    /// intentionally excluded.
    pub fn pinned_files(&self, partition_id: u64) -> BTreeSet<FileId> {
        let reg = {
            let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            st.partitions.get(&partition_id).cloned()
        };
        let Some(reg) = reg else {
            return BTreeSet::new();
        };
        let mut pinned = BTreeSet::new();
        reg.shared.pinned_pooled_files(&mut pinned);
        pinned
    }

    /// Runs time expiration on every registered partition, then enforces
    /// `view_pool_bytes` by converting or revoking views in strict age-class
    /// and fair-share order. Never blocks on an in-flight reader call.
    pub fn enforce(&self, now: Nanos) -> EnforceOutcome {
        let mut outcome = EnforceOutcome::default();
        let regs = self.snapshot_regs();

        // First let each partition's housekeeping expire overdue holds (whose
        // ExportLeases drop synchronously when no call is in flight) and retire
        // any unreferenced idle holds so active readers never pay for them.
        for (_, reg) in &regs {
            reg.shared.force_housekeep_time(now);
            reg.shared.retire_idle();
        }

        for _ in 0..MAX_ENFORCE_STEPS {
            let limit_bytes = self.limit_bytes();
            let snaps = collect_snapshots(&regs, now);
            let total_used: u64 = snaps
                .iter()
                .fold(0u64, |acc, s| acc.saturating_add(s.pooled_bytes));
            {
                let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                st.peak_observed_bytes = st.peak_observed_bytes.max(total_used);
            }
            if total_used <= limit_bytes {
                let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                st.peak_used_bytes = st.peak_used_bytes.max(total_used);
                outcome.used_bytes_after = total_used;
                outcome.peak_used_bytes = st.peak_used_bytes;
                return outcome;
            }

            let active_parts = snaps.iter().filter(|s| !s.holds.is_empty()).count() as u64;
            let Some(fair_share) = limit_bytes.checked_div(active_parts) else {
                break;
            };

            let Some((part_idx, hold_idx)) = pick_victim(&snaps, fair_share) else {
                break;
            };
            let victim_part = &snaps[part_idx];
            let victim_hold = &victim_part.holds[hold_idx];

            // Try to turn the oldest victim view into a hard-linked export under
            // its partition's `export_bytes` budget while keeping its original
            // deadline unchanged. Never displace any existing export.
            match victim_part
                .reg
                .exports
                .link_files(&victim_hold.files, false)
            {
                Ok(lease) => {
                    match victim_part.reg.shared.promote_slot_to_export(
                        victim_hold.slot,
                        victim_hold.generation,
                        lease,
                    ) {
                        Ok(()) => {
                            victim_part
                                .reg
                                .exports
                                .views_made_exports
                                .fetch_add(1, AtomOrd::Relaxed);
                            outcome.views_made_exports += 1;
                        }
                        Err(returned) => {
                            drop(returned);
                        }
                    }
                }
                Err(_) => {
                    if victim_part
                        .reg
                        .shared
                        .revoke_slot_for_budget(victim_hold.slot, victim_hold.generation)
                    {
                        victim_part
                            .reg
                            .exports
                            .views_revoked_for_budget
                            .fetch_add(1, AtomOrd::Relaxed);
                        outcome.views_revoked_for_budget += 1;
                    }
                }
            }
        }

        let final_snaps = collect_snapshots(&regs, now);
        let final_used: u64 = final_snaps
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.pooled_bytes));
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        st.peak_used_bytes = st.peak_used_bytes.max(final_used);
        outcome.used_bytes_after = final_used;
        outcome.peak_used_bytes = st.peak_used_bytes;
        outcome
    }

    /// Returns a point-in-time health snapshot for one registered partition.
    pub fn partition_stats(&self, partition_id: u64) -> Option<PartitionPoolStats> {
        let reg = {
            let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            st.partitions.get(&partition_id).cloned()
        }?;
        let holds = reg.shared.live_pooled_holds();
        let (export_used, export_limit, active_explicit, active_promoted, pool_used) = {
            let guard = reg
                .exports
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut pooled_distinct: BTreeMap<FileId, u64> = BTreeMap::new();
            for h in &holds {
                for &(id, len) in &h.files {
                    if !guard.live_files.contains(&id) && !guard.links.contains_key(&id) {
                        pooled_distinct.entry(id).or_insert(len);
                    }
                }
            }
            let p_used = pooled_distinct
                .values()
                .fold(0u64, |acc, &v| acc.saturating_add(v));
            (
                guard.retired_used_bytes(),
                guard.limit_bytes,
                guard.active_explicit,
                guard.active_promoted,
                p_used,
            )
        };
        let reader_revoked = reg.shared.revoked_budget_count();
        let pool_revoked = reg.exports.views_revoked_for_budget.load(AtomOrd::Relaxed);
        Some(PartitionPoolStats {
            partition_id,
            active_pooled_views: holds.len(),
            active_explicit_exports: active_explicit,
            active_promoted_exports: active_promoted,
            pool_bytes_used: pool_used,
            export_bytes_used: export_used,
            export_bytes_limit: export_limit,
            views_made_exports: reg.exports.views_made_exports.load(AtomOrd::Relaxed),
            views_revoked_for_budget: reader_revoked.max(pool_revoked),
            explicit_exports_refused: reg.exports.explicit_exports_refused.load(AtomOrd::Relaxed),
        })
    }

    /// Returns a point-in-time snapshot of the whole device pool.
    pub fn stats(&self) -> ViewPoolStats {
        let (limit_bytes, peak_used_bytes, peak_observed_bytes, regs) = {
            let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            (
                st.limit_bytes,
                st.peak_used_bytes,
                st.peak_observed_bytes,
                st.partitions
                    .iter()
                    .map(|(&id, r)| (id, r.clone()))
                    .collect::<Vec<_>>(),
            )
        };
        let mut used_bytes = 0u64;
        let mut active_partitions = 0usize;
        let mut views_made_exports = 0u64;
        let mut views_revoked_for_budget = 0u64;
        let mut explicit_exports_refused = 0u64;

        for (_, reg) in &regs {
            let holds = reg.shared.live_pooled_holds();
            if !holds.is_empty() {
                active_partitions += 1;
            }
            let guard = reg
                .exports
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut distinct: BTreeMap<FileId, u64> = BTreeMap::new();
            for h in &holds {
                for &(id, len) in &h.files {
                    if !guard.live_files.contains(&id) && !guard.links.contains_key(&id) {
                        distinct.entry(id).or_insert(len);
                    }
                }
            }
            drop(guard);
            for len in distinct.into_values() {
                used_bytes = used_bytes.saturating_add(len);
            }
            views_made_exports = views_made_exports
                .saturating_add(reg.exports.views_made_exports.load(AtomOrd::Relaxed));
            let r_rev = reg.shared.revoked_budget_count();
            let p_rev = reg.exports.views_revoked_for_budget.load(AtomOrd::Relaxed);
            views_revoked_for_budget = views_revoked_for_budget.saturating_add(r_rev.max(p_rev));
            explicit_exports_refused = explicit_exports_refused
                .saturating_add(reg.exports.explicit_exports_refused.load(AtomOrd::Relaxed));
        }

        let fair_share_bytes = limit_bytes
            .checked_div(active_partitions as u64)
            .unwrap_or(limit_bytes);

        ViewPoolStats {
            limit_bytes,
            used_bytes,
            peak_used_bytes,
            peak_observed_bytes,
            active_partitions,
            fair_share_bytes,
            views_made_exports,
            views_revoked_for_budget,
            explicit_exports_refused,
        }
    }

    fn snapshot_regs(&self) -> Vec<(u64, RegisteredPartition)> {
        let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        st.partitions
            .iter()
            .map(|(&id, r)| (id, r.clone()))
            .collect()
    }
}

fn collect_snapshots(regs: &[(u64, RegisteredPartition)], now: Nanos) -> Vec<PartitionSnapshot> {
    let mut out = Vec::with_capacity(regs.len());
    for (pid, reg) in regs {
        let raw_holds = reg.shared.live_pooled_holds();
        let guard = reg
            .exports
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut distinct_retired: BTreeMap<FileId, u64> = BTreeMap::new();
        let mut holds = Vec::with_capacity(raw_holds.len());
        for h in raw_holds {
            let mut has_retired = false;
            for &(id, len) in &h.files {
                if !guard.live_files.contains(&id) && !guard.links.contains_key(&id) {
                    distinct_retired.entry(id).or_insert(len);
                    has_retired = true;
                }
            }
            let age = now.saturating_sub(h.opened);
            holds.push(CandidateHold {
                slot: h.slot,
                generation: h.generation,
                opened: h.opened,
                position: h.position,
                files: h.files,
                old: age >= reg.view_hold_ns,
                has_retired,
            });
        }
        drop(guard);
        let pooled_bytes = distinct_retired
            .values()
            .fold(0u64, |acc, &v| acc.saturating_add(v));
        out.push(PartitionSnapshot {
            partition_id: *pid,
            reg: reg.clone(),
            pooled_bytes,
            holds,
        });
    }
    out
}

/// Selects `(partition_index, hold_index)` to give way next:
/// 1. Prefer views older than `view_hold` (`old == true`) holding retired bytes.
/// 2. Among partitions with a candidate in that age class, pick the partition
///    with the largest signed excess `pooled_bytes - fair_share`.
/// 3. Within that partition, pick its oldest candidate hold in that age class.
fn pick_victim(snaps: &[PartitionSnapshot], fair_share: u64) -> Option<(usize, usize)> {
    let want_old = snaps
        .iter()
        .any(|s| s.holds.iter().any(|h| h.old && h.has_retired));

    struct VictimPick {
        excess: i128,
        opened: Nanos,
        position: u64,
        partition_id: u64,
        part_idx: usize,
        hold_idx: usize,
    }

    let mut best: Option<VictimPick> = None;
    for (p_idx, snap) in snaps.iter().enumerate() {
        let oldest = snap
            .holds
            .iter()
            .enumerate()
            .filter(|(_, h)| h.has_retired && (!want_old || h.old))
            .min_by_key(|(_, h)| (h.opened, h.position, h.generation, h.slot));
        let Some((h_idx, hold)) = oldest else {
            continue;
        };
        let excess = i128::from(snap.pooled_bytes) - i128::from(fair_share);
        let take = best.as_ref().is_none_or(|b| {
            excess > b.excess
                || (excess == b.excess
                    && (hold.opened, hold.position, snap.partition_id)
                        < (b.opened, b.position, b.partition_id))
        });
        if take {
            best = Some(VictimPick {
                excess,
                opened: hold.opened,
                position: hold.position,
                partition_id: snap.partition_id,
                part_idx: p_idx,
                hold_idx: h_idx,
            });
        }
    }
    best.map(|b| (b.part_idx, b.hold_idx))
}
