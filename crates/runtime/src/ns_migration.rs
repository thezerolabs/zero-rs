//! Sans-IO, thread-per-core live namespace migration orchestrator and
//! write/timer fencing coordinator.
//!
//! [`NamespacePartition`] wires [`ClusterWriteFence`]
//! ([`zr_cluster::NamespaceFenceTable`] + [`zr_cluster::ReadOnlyFence`]),
//! [`DiskTimerWheel`], [`TtlIdempotencyStore`], [`DroppedNamespaces`], and
//! `zr-state`'s per-namespace snapshot export, atomic import, drop, and
//! compaction space reclamation helpers into a deterministic partition
//! coordinator.
//!
//! * Client commands, namespace mutations, and background durable timer commits
//!   are all hard-gated by [`zr_cluster::ReadOnlyFence`] (`fence_read_only(epoch)`)
//!   and [`zr_cluster::NamespaceFenceTable`] (`freeze_namespace` returning
//!   [`MovedOrFrozen`]).
//! * [`NamespacePartition::tick_timers`] refuses all timer commits with
//!   [`FencedReadOnly`] when the cluster-wide read-only fence is active, and
//!   uses [`DiskTimerWheel::drain_due_filtered`] to skip frozen or dropped
//!   namespaces without blocking active namespaces.
//! * [`migrate_namespace`], [`begin_namespace_migration`], and
//!   [`cutover_namespace_migration`] coordinate complete online and cutover
//!   migrations (`freeze_namespace` -> export snapshot + final WAL delta ->
//!   `import_namespace` on target -> `drop_namespace` on source -> compact).

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::ops::Bound;

use zr_base::{HlcClock, HlcDriftError, HlcTimestamp, KeyScopeId, NamespaceId};
use zr_cluster::{
    ClusterWriteFence, DEFAULT_DELTA_MAX_CLOCK_DRIFT_US, FenceEpochError, FencedReadOnly,
    MovedOrFrozen, NamespaceFenceError, NamespaceLifecycleState, ReadOnlyFence, WriteFenceRefusal,
};
use zr_core::{KeyRange, Lsn, Refusal, StateStore, StoreError, TableId};
use zr_io::Dir;
use zr_state::format::{FileId, Settings};
use zr_state::idem_store::{IdemHit, TtlIdemConfig, TtlIdempotencyStore};
use zr_state::ns_migration::{
    DropNamespaceReport, DroppedNamespaces, NamespaceExportConfig, NamespaceImportReport,
    NamespaceMigrationError, NamespaceSnapshot, NamespaceSnapshotHeader, SealedReclaimReport,
    WalDeltaEntry, WalDeltaOp, decode_ns_index_key, drop_namespace, encode_ns_data_key,
    encode_ns_data_tombstone_key, encode_ns_index_key, export_namespace_snapshot,
    import_namespace_snapshot, ns_index_prefix, reclaim_dropped_sealed_runs,
    seal_namespace_key_scopes,
};
use zr_state::prefix_index::PrefixKey;
use zr_state::sealed_block::{
    BlockScope, BlockSealError, BlockSealer, SealedRunError, SealedRunImage,
};
use zr_state::timer_wheel::{
    DiskTimerWheel, DrainReport, TimerBudgetConfig, TimerRecord, TimerWheelConfig,
};
use zr_wal::CausalEnvelope;

const META_RO_FENCE_KEY: &[u8] = b"__zr_ns_meta__:ro_fence";
const META_NS_STATE_PREFIX: &[u8] = b"__zr_ns_meta__:ns_state:";
const META_FORMAT_VERSION: u8 = 1;
const META_NS_TAG_FROZEN: u8 = 1;
const META_NS_TAG_DROPPED: u8 = 2;

fn encode_ro_fence_meta(ro: &ReadOnlyFence) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0] = META_FORMAT_VERSION;
    out[1..9].copy_from_slice(&ro.current_epoch().to_be_bytes());
    out[9] = u8::from(ro.is_fenced());
    out
}

fn decode_ro_fence_meta(bytes: &[u8]) -> Option<(u64, bool)> {
    if bytes.len() != 10 || bytes[0] != META_FORMAT_VERSION {
        return None;
    }
    let epoch = u64::from_be_bytes(bytes[1..9].try_into().ok()?);
    let fenced = bytes[9] != 0;
    Some((epoch, fenced))
}

fn encode_ns_state_key(namespace_id: NamespaceId) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..META_NS_STATE_PREFIX.len()].copy_from_slice(META_NS_STATE_PREFIX);
    key[META_NS_STATE_PREFIX.len()..].copy_from_slice(&namespace_id.to_be_bytes());
    key
}

fn encode_ns_state_meta(tag: u8, lsn: u64, hint: Option<&str>) -> Vec<u8> {
    let hint_bytes = hint.map_or(&[][..], str::as_bytes);
    let mut out = Vec::with_capacity(15 + hint_bytes.len());
    out.push(META_FORMAT_VERSION);
    out.push(tag);
    out.extend_from_slice(&lsn.to_be_bytes());
    if hint.is_some() {
        out.push(1);
        out.extend_from_slice(&(hint_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(hint_bytes);
    } else {
        out.push(0);
    }
    out
}

fn decode_ns_state_meta(bytes: &[u8]) -> Option<(u8, u64, Option<String>)> {
    if bytes.len() < 11 || bytes[0] != META_FORMAT_VERSION {
        return None;
    }
    let tag = bytes[1];
    if tag != META_NS_TAG_FROZEN && tag != META_NS_TAG_DROPPED {
        return None;
    }
    let lsn = u64::from_be_bytes(bytes[2..10].try_into().ok()?);
    let hint = match bytes[10] {
        0 if bytes.len() == 11 => None,
        1 if bytes.len() >= 15 => {
            let len = u32::from_be_bytes(bytes[11..15].try_into().ok()?) as usize;
            if bytes.len() != 15 + len {
                return None;
            }
            Some(std::str::from_utf8(&bytes[15..]).ok()?.to_owned())
        }
        _ => return None,
    };
    Some((tag, lsn, hint))
}

fn recover_persisted_fences<S: StateStore>(
    store: &S,
    data_table: TableId,
    initial_epoch: u64,
    fence: &mut ClusterWriteFence,
    dropped: &mut DroppedNamespaces,
) {
    let version = store.version();
    let mut ro_buf = Vec::new();
    if let Ok(true) = version.get(data_table, META_RO_FENCE_KEY, &mut ro_buf)
        && let Some((persisted_epoch, is_fenced)) = decode_ro_fence_meta(&ro_buf)
    {
        *fence.read_only_mut() = ReadOnlyFence::from_persisted(persisted_epoch, is_fenced);
        if initial_epoch > persisted_epoch {
            let _ = fence.read_only_mut().advance_epoch(initial_epoch);
        }
    }

    let mut hi_buf = Vec::new();
    let hi_bound = if PrefixKey::exclusive_upper_bound(META_NS_STATE_PREFIX, &mut hi_buf) {
        Bound::Excluded(hi_buf.as_slice())
    } else {
        Bound::Unbounded
    };
    let _ = version.range(
        data_table,
        KeyRange::new(Bound::Included(META_NS_STATE_PREFIX), hi_bound),
        usize::MAX,
        &mut |k, v| {
            let expected_len = META_NS_STATE_PREFIX.len() + NamespaceId::ENCODED_LEN;
            if k.len() != expected_len || !k.starts_with(META_NS_STATE_PREFIX) {
                return;
            }
            let Some(ns) = NamespaceId::from_slice(&k[META_NS_STATE_PREFIX.len()..]) else {
                return;
            };
            let Some((tag, lsn, hint)) = decode_ns_state_meta(v) else {
                return;
            };
            match tag {
                META_NS_TAG_FROZEN => {
                    let _ = fence.namespaces_mut().freeze_namespace(ns, lsn, hint);
                }
                META_NS_TAG_DROPPED => {
                    fence.namespaces_mut().mark_dropped_with_hint(ns, lsn, hint);
                    dropped.mark_dropped(ns, lsn);
                }
                _ => {}
            }
        },
    );
}

/// Configuration for a sans-IO [`NamespacePartition`] coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespacePartitionConfig {
    /// `zr-state` table identifier holding namespace key-scope data (`ns:<ns><scope><key>`).
    pub data_table: TableId,
    /// `zr-state` table identifier holding namespace secondary indexes (`idx:<ns><suffix>`).
    pub index_table: TableId,
    /// Configuration for the partition's [`DiskTimerWheel`].
    pub timer_wheel: TimerWheelConfig,
    /// Configuration for the partition's [`TtlIdempotencyStore`].
    pub idem: TtlIdemConfig,
    /// Initial monotonic cluster epoch tracked by [`zr_cluster::ReadOnlyFence`].
    pub initial_epoch: u64,
    /// Node tie-breaker identifier for the partition's [`HlcClock`].
    pub hlc_node_id: u64,
}

/// Result of a fenced, optionally idempotent write on [`NamespacePartition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteOutcome {
    /// Logical commit sequence number (or the original LSN when deduplicated).
    pub lsn: u64,
    /// `true` when deduplicated via [`TtlIdempotencyStore`].
    pub duplicate: bool,
    /// Cached or newly produced reply bytes.
    pub reply: Vec<u8>,
}

/// Post-import step at which [`migrate_namespace`],
/// [`cutover_namespace_migration`], or [`finish_post_import_migration`]
/// stopped after `target` had already imported the namespace state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PostImportStage {
    /// Materializing or writing Layer-1 sealed runs on `target` failed.
    TargetSeal,
    /// Dropping `namespace_id` on `source` failed.
    SourceDrop,
    /// Reclaiming dropped `.srun` files on `source` failed after `source` had
    /// already dropped `namespace_id`.
    SourceReclaim,
}

/// Partial migration state returned in [`PartitionMigrationError::PostImport`]
/// when a step after `target.import_namespace` fails.
///
/// While `drop_report` is `None` (`source` still holds `namespace_id` in
/// [`NamespaceLifecycleState::Frozen`]), `target` is also held in
/// [`NamespaceLifecycleState::Frozen`] so two partitions never serve writes for
/// the same namespace concurrently. Call [`finish_post_import_migration`] to
/// retry the remaining post-import steps forward (making `target` the sole
/// `Active` owner), or [`rollback_post_import_migration`] to drop the imported
/// copy on `target` and unfreeze `source` (making `source` the sole `Active`
/// owner).
#[derive(Debug)]
#[non_exhaustive]
pub struct PostImportFailure {
    /// Migrating namespace identifier.
    pub namespace_id: NamespaceId,
    /// Source LSN at which `namespace_id` was frozen for cutover.
    pub freeze_lsn: u64,
    /// Exported snapshot header imported onto `target`.
    pub snapshot_header: NamespaceSnapshotHeader,
    /// Completed target import and WAL delta replay summary.
    pub import_report: NamespaceImportReport,
    /// Completed source drop report when `stage == PostImportStage::SourceReclaim`,
    /// or `None` when `source` has not yet dropped `namespace_id`.
    pub drop_report: Option<DropNamespaceReport>,
    /// File names of any Layer-1 sealed runs already materialized on `target`.
    pub target_sealed_runs: Vec<String>,
    /// Post-import step that failed.
    pub stage: PostImportStage,
    /// Underlying error raised by `stage`.
    pub cause: Box<PartitionMigrationError>,
}

/// Errors produced by [`NamespacePartition`] operations or live migration workflows.
#[derive(Debug)]
#[non_exhaustive]
pub enum PartitionMigrationError {
    /// Refused by the cluster-wide read-only fence or per-namespace freeze/drop fence.
    Fence(WriteFenceRefusal),
    /// Rejected by an invalid per-namespace lifecycle transition.
    Lifecycle(NamespaceFenceError),
    /// Rejected by a stale read-only fence epoch.
    Epoch(FenceEpochError),
    /// Per-namespace snapshot export, verification, import, or compaction error.
    Migration(NamespaceMigrationError),
    /// Underlying `zr-state` store failure.
    Store(StoreError),
    /// Underlying directory or file I/O failure.
    Io(io::Error),
    /// A snapshot to import was stamped further ahead of the local wall time
    /// than [`NamespacePartition::with_max_clock_drift_us`] allows. Nothing
    /// was imported, and the partition's clock did not move.
    ClockDrift(HlcDriftError),
    /// Cutover cannot guarantee completeness of the post-export WAL delta
    /// because `source` either restarted since exporting `snapshot`
    /// (`retained_after_lsn == None`) or truncated its buffered `wal_tail`
    /// past `cutover_lsn` (`retained_after_lsn == Some(upto_lsn)`).
    ///
    /// Nothing was imported onto `target`, and `source` keeps ownership of
    /// `namespace_id`; callers must start a fresh [`begin_namespace_migration`]
    /// export (or run [`migrate_namespace`]).
    WalTailGap {
        /// Namespace whose two-phase cutover was refused.
        namespace_id: NamespaceId,
        /// Snapshot `cutover_lsn` whose post-export delta had to be covered from `cutover_lsn + 1`.
        cutover_lsn: u64,
        /// Highest LSN truncated from `source`'s `wal_tail` (`Some(lsn)` with `lsn > cutover_lsn`),
        /// or `None` when `source` has no record of exporting `snapshot` in its current run
        /// (for example after a process restart).
        retained_after_lsn: Option<u64>,
    },
    /// Target import succeeded, but a subsequent post-import step (`TargetSeal`,
    /// `SourceDrop`, or `SourceReclaim`) failed.
    ///
    /// Use [`finish_post_import_migration`] to complete the remaining steps or
    /// [`rollback_post_import_migration`] (when `drop_report.is_none()`) to
    /// undo the target import and restore `source` as sole active owner.
    PostImport(Box<PostImportFailure>),
}

impl PartitionMigrationError {
    /// Converts fence and epoch rejections into a canonical [`zr_core::Refusal`],
    /// returning `None` for storage or integrity errors.
    pub fn to_refusal(&self) -> Option<Refusal> {
        match self {
            PartitionMigrationError::Fence(err) => Some(err.to_refusal()),
            PartitionMigrationError::Epoch(err) => Some(err.to_refusal()),
            PartitionMigrationError::Lifecycle(_)
            | PartitionMigrationError::Migration(_)
            | PartitionMigrationError::Store(_)
            | PartitionMigrationError::Io(_)
            | PartitionMigrationError::ClockDrift(_)
            | PartitionMigrationError::WalTailGap { .. }
            | PartitionMigrationError::PostImport(_) => None,
        }
    }
}

impl fmt::Display for PartitionMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PartitionMigrationError::Fence(e) => write!(f, "{e}"),
            PartitionMigrationError::Lifecycle(e) => write!(f, "{e}"),
            PartitionMigrationError::Epoch(e) => write!(f, "{e}"),
            PartitionMigrationError::Migration(e) => write!(f, "{e}"),
            PartitionMigrationError::Store(e) => write!(f, "{e}"),
            PartitionMigrationError::Io(e) => write!(f, "{e}"),
            PartitionMigrationError::ClockDrift(e) => {
                write!(f, "{e} (NamespacePartition::with_max_clock_drift_us)")
            }
            PartitionMigrationError::WalTailGap {
                namespace_id,
                cutover_lsn,
                retained_after_lsn: Some(truncated_lsn),
            } => write!(
                f,
                "cutover WAL tail gap for namespace {namespace_id}: snapshot cutover_lsn={cutover_lsn}, but wal_tail was truncated through lsn={truncated_lsn}"
            ),
            PartitionMigrationError::WalTailGap {
                namespace_id,
                cutover_lsn,
                retained_after_lsn: None,
            } => write!(
                f,
                "cutover WAL tail gap for namespace {namespace_id}: source has no in-memory WAL history from snapshot cutover_lsn={cutover_lsn} (source restarted or did not export this snapshot)"
            ),
            PartitionMigrationError::PostImport(failure) => write!(
                f,
                "post-import migration failure at {:?} for namespace {}: {}",
                failure.stage, failure.namespace_id, failure.cause
            ),
        }
    }
}

impl std::error::Error for PartitionMigrationError {}

impl From<WriteFenceRefusal> for PartitionMigrationError {
    fn from(err: WriteFenceRefusal) -> Self {
        Self::Fence(err)
    }
}

impl From<FencedReadOnly> for PartitionMigrationError {
    fn from(err: FencedReadOnly) -> Self {
        Self::Fence(WriteFenceRefusal::ReadOnly(err))
    }
}

impl From<MovedOrFrozen> for PartitionMigrationError {
    fn from(err: MovedOrFrozen) -> Self {
        Self::Fence(WriteFenceRefusal::Namespace(err))
    }
}

impl From<NamespaceFenceError> for PartitionMigrationError {
    fn from(err: NamespaceFenceError) -> Self {
        Self::Lifecycle(err)
    }
}

impl From<FenceEpochError> for PartitionMigrationError {
    fn from(err: FenceEpochError) -> Self {
        Self::Epoch(err)
    }
}

impl From<NamespaceMigrationError> for PartitionMigrationError {
    fn from(err: NamespaceMigrationError) -> Self {
        Self::Migration(err)
    }
}

impl From<StoreError> for PartitionMigrationError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<io::Error> for PartitionMigrationError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Converts a [`CausalEnvelope`] and [`WalDeltaOp`] into a [`WalDeltaEntry`]
/// suitable for idempotent cutover replay.
///
/// An all-zero `envelope.idempotency_key` is treated as `None` (no caller
/// idempotency key).
pub fn wal_delta_from_envelope(
    lsn: u64,
    envelope: &CausalEnvelope,
    reply: Vec<u8>,
    idem_ttl_ms: Option<u64>,
    op: WalDeltaOp,
) -> WalDeltaEntry {
    let idempotency_key =
        (envelope.idempotency_key != [0u8; 32]).then_some(envelope.idempotency_key);
    WalDeltaEntry {
        lsn,
        namespace_id: envelope.namespace_id,
        hlc_ts: envelope.hlc_ts,
        idempotency_key,
        reply,
        idem_ttl_ms,
        op,
    }
}

/// Thread-per-core, sans-IO partition coordinator combining namespace fencing,
/// cluster-wide read-only epoch fencing, durable timers, TTL idempotency,
/// multi-scope sealed runs, and live namespace migration.
pub struct NamespacePartition<S: StateStore> {
    config: NamespacePartitionConfig,
    fence: ClusterWriteFence,
    store: S,
    timers: DiskTimerWheel,
    idem: TtlIdempotencyStore,
    dropped: DroppedNamespaces,
    hlc: HlcClock,
    max_clock_drift_us: u64,
    logical_lsn: u64,
    wal_tail_truncated_lsn: u64,
    wal_tail: Vec<WalDeltaEntry>,
    exported_snapshots: BTreeSet<(NamespaceId, u64, HlcTimestamp)>,
    sealed_runs: Vec<(String, SealedRunImage)>,
}

impl<S: StateStore> NamespacePartition<S> {
    /// Creates a new partition coordinator owning `store`, automatically
    /// recovering any persisted read-only fence state, per-namespace
    /// `Frozen`/`Dropped` ownership metadata, [`DroppedNamespaces`] compaction
    /// tombstones, and TTL idempotency records when `store` already holds
    /// committed state.
    pub fn new(config: NamespacePartitionConfig, store: S) -> Self {
        let initial_lsn = store.position().0;
        let mut idem = TtlIdempotencyStore::new(config.idem);
        let mut fence = ClusterWriteFence::with_epoch(config.initial_epoch);
        let mut dropped = DroppedNamespaces::new();
        recover_persisted_fences(
            &store,
            config.data_table,
            config.initial_epoch,
            &mut fence,
            &mut dropped,
        );
        if initial_lsn > 0 {
            let _ = idem.recover(&store, 0);
        }
        Self {
            fence,
            timers: DiskTimerWheel::new(config.timer_wheel),
            idem,
            dropped,
            hlc: HlcClock::new(config.hlc_node_id),
            max_clock_drift_us: DEFAULT_DELTA_MAX_CLOCK_DRIFT_US,
            logical_lsn: initial_lsn,
            wal_tail_truncated_lsn: initial_lsn,
            wal_tail: Vec::new(),
            exported_snapshots: BTreeSet::new(),
            sealed_runs: Vec::new(),
            config,
            store,
        }
    }

    /// Sets how far ahead of the local wall time the timestamp of a snapshot
    /// may be for [`Self::import_namespace`] to take it, in microseconds
    /// (default [`DEFAULT_DELTA_MAX_CLOCK_DRIFT_US`], five minutes).
    ///
    /// The source partition stamps a snapshot with its own clock. One
    /// stamped further ahead is refused with
    /// [`PartitionMigrationError::ClockDrift`] before anything is imported,
    /// so a source whose clock runs ahead does not move this partition's
    /// clock. A stamp in the past is never refused. `u64::MAX` sets no
    /// bound.
    #[must_use]
    pub fn with_max_clock_drift_us(mut self, max_clock_drift_us: u64) -> Self {
        self.max_clock_drift_us = max_clock_drift_us;
        self
    }

    /// The bound [`Self::with_max_clock_drift_us`] sets, in microseconds.
    #[inline]
    pub const fn max_clock_drift_us(&self) -> u64 {
        self.max_clock_drift_us
    }

    /// Active coordinator configuration.
    #[inline]
    pub const fn config(&self) -> NamespacePartitionConfig {
        self.config
    }

    /// Current highest committed logical LSN on this partition.
    #[inline]
    pub fn current_lsn(&self) -> u64 {
        self.logical_lsn.max(self.store.position().0)
    }

    /// Read-only access to the underlying [`ClusterWriteFence`].
    #[inline]
    pub const fn fence(&self) -> &ClusterWriteFence {
        &self.fence
    }

    /// Mutable access to the underlying [`ClusterWriteFence`].
    #[inline]
    pub fn fence_mut(&mut self) -> &mut ClusterWriteFence {
        &mut self.fence
    }

    /// Read-only access to the backing [`StateStore`].
    #[inline]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Mutable access to the backing [`StateStore`].
    #[inline]
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Read-only access to the partition's [`DiskTimerWheel`].
    #[inline]
    pub const fn timers(&self) -> &DiskTimerWheel {
        &self.timers
    }

    /// Mutable access to the partition's [`DiskTimerWheel`].
    #[inline]
    pub fn timers_mut(&mut self) -> &mut DiskTimerWheel {
        &mut self.timers
    }

    /// Read-only access to the partition's [`TtlIdempotencyStore`].
    #[inline]
    pub const fn idem(&self) -> &TtlIdempotencyStore {
        &self.idem
    }

    /// Mutable access to the partition's [`TtlIdempotencyStore`].
    #[inline]
    pub fn idem_mut(&mut self) -> &mut TtlIdempotencyStore {
        &mut self.idem
    }

    /// Simultaneous mutable access to `(store, timers, idem)` for callers
    /// invoking low-level `zr-state` migration primitives directly.
    #[inline]
    pub fn parts_mut(&mut self) -> (&mut S, &mut DiskTimerWheel, &mut TtlIdempotencyStore) {
        (&mut self.store, &mut self.timers, &mut self.idem)
    }

    /// Consumes this partition coordinator and returns the underlying [`StateStore`].
    #[inline]
    pub fn into_store(self) -> S {
        self.store
    }

    /// Read-only access to the partition's [`DroppedNamespaces`] compaction filter.
    #[inline]
    pub const fn dropped_namespaces(&self) -> &DroppedNamespaces {
        &self.dropped
    }

    /// Read-only slice of tracked `(file_name, SealedRunImage)` entries.
    #[inline]
    pub fn sealed_runs(&self) -> &[(String, SealedRunImage)] {
        &self.sealed_runs
    }

    /// Hard-fences ALL write paths on this partition (client commands, namespace
    /// mutations, and background durable timer commits) into read-only mode at
    /// monotonic `epoch`, persisting the fence durably into `store`.
    pub fn fence_read_only(&mut self, epoch: u64) -> Result<u64, FenceEpochError> {
        let out = self.fence.fence_read_only(epoch)?;
        let lsn = self.alloc_lsn();
        let _ = self.persist_ro_fence_at(lsn);
        Ok(out)
    }

    /// Hard-fences ALL write paths on this partition at monotonic `epoch` and
    /// propagates any underlying [`StateStore`] persistence failure (rolling back
    /// the in-memory transition on store error).
    pub fn fence_read_only_durable(&mut self, epoch: u64) -> Result<u64, PartitionMigrationError> {
        let prev = self.fence.read_only().clone();
        let prev_lsn = self.logical_lsn;
        let out = self.fence.fence_read_only(epoch)?;
        let lsn = self.alloc_lsn();
        if let Err(err) = self.persist_ro_fence_at(lsn) {
            *self.fence.read_only_mut() = prev;
            self.logical_lsn = prev_lsn;
            return Err(err.into());
        }
        Ok(out)
    }

    /// Clears the cluster-wide read-only fence at a strictly higher `new_epoch`,
    /// persisting the new epoch durably into `store`.
    pub fn unfence_read_only(&mut self, new_epoch: u64) -> Result<u64, FenceEpochError> {
        let prev = self.fence.read_only().clone();
        let prev_lsn = self.logical_lsn;
        let out = self.fence.unfence(new_epoch)?;
        let lsn = self.alloc_lsn();
        if self.persist_ro_fence_at(lsn).is_err() {
            *self.fence.read_only_mut() = prev;
            self.logical_lsn = prev_lsn;
        }
        Ok(out)
    }

    /// Clears the cluster-wide read-only fence at a strictly higher `new_epoch`
    /// and propagates any [`StateStore`] persistence failure without opening writes.
    pub fn unfence_read_only_durable(
        &mut self,
        new_epoch: u64,
    ) -> Result<u64, PartitionMigrationError> {
        let prev = self.fence.read_only().clone();
        let prev_lsn = self.logical_lsn;
        let out = self.fence.unfence(new_epoch)?;
        let lsn = self.alloc_lsn();
        if let Err(err) = self.persist_ro_fence_at(lsn) {
            *self.fence.read_only_mut() = prev;
            self.logical_lsn = prev_lsn;
            return Err(err.into());
        }
        Ok(out)
    }

    /// Freezes `namespace_id` at a durable store LSN so subsequent writes
    /// and timer commits for `namespace_id` fail with [`MovedOrFrozen`] across
    /// crashes and restarts while all other namespaces remain active.
    pub fn freeze_namespace(
        &mut self,
        namespace_id: NamespaceId,
        target_hint: Option<String>,
    ) -> Result<u64, NamespaceFenceError> {
        let prev_lsn = self.logical_lsn;
        let freeze_lsn = self.alloc_lsn();
        if let Err(err) = self
            .fence
            .freeze_namespace(namespace_id, freeze_lsn, target_hint.clone())
        {
            self.logical_lsn = prev_lsn;
            return Err(err);
        }
        let _ = self.persist_ns_state_at(
            freeze_lsn,
            namespace_id,
            Some((META_NS_TAG_FROZEN, freeze_lsn, target_hint.as_deref())),
        );
        Ok(freeze_lsn)
    }

    /// Freezes `namespace_id` durably in `store`, rolling back the in-memory
    /// freeze and returning any [`StateStore`] persistence error if the freeze
    /// record cannot be durably committed.
    pub fn freeze_namespace_durable(
        &mut self,
        namespace_id: NamespaceId,
        target_hint: Option<String>,
    ) -> Result<u64, PartitionMigrationError> {
        let prev_lsn = self.logical_lsn;
        let freeze_lsn = self.alloc_lsn();
        if let Err(err) = self
            .fence
            .freeze_namespace(namespace_id, freeze_lsn, target_hint.clone())
        {
            self.logical_lsn = prev_lsn;
            return Err(err.into());
        }
        if let Err(err) = self.persist_ns_state_at(
            freeze_lsn,
            namespace_id,
            Some((META_NS_TAG_FROZEN, freeze_lsn, target_hint.as_deref())),
        ) {
            let _ = self.fence.unfreeze_namespace(namespace_id);
            self.logical_lsn = prev_lsn;
            return Err(err.into());
        }
        Ok(freeze_lsn)
    }

    /// Unfreezes `namespace_id` back to [`NamespaceLifecycleState::Active`],
    /// durably clearing its persisted freeze state.
    pub fn unfreeze_namespace(
        &mut self,
        namespace_id: NamespaceId,
    ) -> Result<(), NamespaceFenceError> {
        let prev_frozen = match self.fence.namespace_state(namespace_id) {
            NamespaceLifecycleState::Frozen {
                freeze_lsn,
                target_hint,
            } => Some((freeze_lsn, target_hint)),
            NamespaceLifecycleState::Active | NamespaceLifecycleState::Dropped => None,
        };
        self.fence.unfreeze_namespace(namespace_id)?;
        let prev_lsn = self.logical_lsn;
        let lsn = self.alloc_lsn();
        if self.persist_ns_state_at(lsn, namespace_id, None).is_err() {
            if let Some((flsn, hint)) = prev_frozen {
                let _ = self.fence.freeze_namespace(namespace_id, flsn, hint);
            }
            self.logical_lsn = prev_lsn;
        }
        Ok(())
    }

    /// Unfreezes `namespace_id` durably in `store`, propagating any
    /// [`StateStore`] error without reopening writes in memory.
    pub fn unfreeze_namespace_durable(
        &mut self,
        namespace_id: NamespaceId,
    ) -> Result<(), PartitionMigrationError> {
        let prev_frozen = match self.fence.namespace_state(namespace_id) {
            NamespaceLifecycleState::Frozen {
                freeze_lsn,
                target_hint,
            } => Some((freeze_lsn, target_hint)),
            NamespaceLifecycleState::Active | NamespaceLifecycleState::Dropped => None,
        };
        self.fence.unfreeze_namespace(namespace_id)?;
        let prev_lsn = self.logical_lsn;
        let lsn = self.alloc_lsn();
        if let Err(err) = self.persist_ns_state_at(lsn, namespace_id, None) {
            if let Some((flsn, hint)) = prev_frozen {
                let _ = self.fence.freeze_namespace(namespace_id, flsn, hint);
            }
            self.logical_lsn = prev_lsn;
            return Err(err.into());
        }
        Ok(())
    }

    /// Registers a sealed run image for its owning namespace (gated by write fences).
    pub fn register_sealed_run(
        &mut self,
        file_name: String,
        image: SealedRunImage,
    ) -> Result<(), PartitionMigrationError> {
        self.fence
            .check_namespace_mutation(image.scope.namespace_id)?;
        self.sealed_runs.push((file_name, image));
        Ok(())
    }

    /// Writes `(namespace_id, key_scope, key) -> value` into `data_table`,
    /// enforcing both cluster-wide read-only and per-namespace freeze/drop
    /// fences plus optional TTL idempotency deduplication.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit namespace, key scope, key, value, idempotency key, reply, and timestamp"
    )]
    pub fn put_data(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key: &[u8],
        value: &[u8],
        idempotency_key: Option<[u8; 32]>,
        reply: &[u8],
        now_ms: u64,
    ) -> Result<WriteOutcome, PartitionMigrationError> {
        self.fence.check_client_command(namespace_id)?;

        if let Some(key_32) = idempotency_key
            && let Some(hit) = self
                .idem
                .get(&mut self.store, namespace_id, key_32, now_ms)?
        {
            return Ok(WriteOutcome {
                lsn: hit.lsn.0,
                duplicate: true,
                reply: hit.reply,
            });
        }

        let lsn = self.alloc_lsn();
        let hlc_ts = self.hlc.tick(now_ms.saturating_mul(1_000));
        let full_key = encode_ns_data_key(namespace_id, key_scope, key);
        let tomb_key = encode_ns_data_tombstone_key(namespace_id, key_scope, key);
        let Some(writer) = self.store.record_durable(Lsn(lsn)) else {
            return Err(StoreError::Invalid("state store refused put_data record".into()).into());
        };
        writer.delete(self.config.data_table, &tomb_key);
        writer.put(self.config.data_table, &full_key, value);
        self.store.commit_durable()?;

        if let Some(key_32) = idempotency_key {
            self.idem.record(
                &mut self.store,
                namespace_id,
                key_32,
                Lsn(lsn),
                reply,
                now_ms,
            )?;
            self.logical_lsn = self.logical_lsn.max(self.store.position().0);
        }

        self.wal_tail.push(WalDeltaEntry {
            lsn,
            namespace_id,
            hlc_ts,
            idempotency_key,
            reply: reply.to_vec(),
            idem_ttl_ms: None,
            op: WalDeltaOp::PutData {
                table: self.config.data_table,
                key_scope,
                key: key.to_vec(),
                value: value.to_vec(),
            },
        });

        Ok(WriteOutcome {
            lsn,
            duplicate: false,
            reply: reply.to_vec(),
        })
    }

    /// Deletes `(namespace_id, key_scope, key)` from `data_table`, enforcing
    /// all write fences and optional idempotency deduplication.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit namespace, key scope, key, idempotency key, reply, and timestamp"
    )]
    pub fn delete_data(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key: &[u8],
        idempotency_key: Option<[u8; 32]>,
        reply: &[u8],
        now_ms: u64,
    ) -> Result<WriteOutcome, PartitionMigrationError> {
        self.fence.check_client_command(namespace_id)?;

        if let Some(key_32) = idempotency_key
            && let Some(hit) = self
                .idem
                .get(&mut self.store, namespace_id, key_32, now_ms)?
        {
            return Ok(WriteOutcome {
                lsn: hit.lsn.0,
                duplicate: true,
                reply: hit.reply,
            });
        }

        let lsn = self.alloc_lsn();
        let hlc_ts = self.hlc.tick(now_ms.saturating_mul(1_000));
        let full_key = encode_ns_data_key(namespace_id, key_scope, key);
        let tomb_key = encode_ns_data_tombstone_key(namespace_id, key_scope, key);
        let Some(writer) = self.store.record_durable(Lsn(lsn)) else {
            return Err(
                StoreError::Invalid("state store refused delete_data record".into()).into(),
            );
        };
        writer.delete(self.config.data_table, &full_key);
        writer.put(self.config.data_table, &tomb_key, &[]);
        self.store.commit_durable()?;

        if let Some(key_32) = idempotency_key {
            self.idem.record(
                &mut self.store,
                namespace_id,
                key_32,
                Lsn(lsn),
                reply,
                now_ms,
            )?;
            self.logical_lsn = self.logical_lsn.max(self.store.position().0);
        }

        self.wal_tail.push(WalDeltaEntry {
            lsn,
            namespace_id,
            hlc_ts,
            idempotency_key,
            reply: reply.to_vec(),
            idem_ttl_ms: None,
            op: WalDeltaOp::DeleteData {
                table: self.config.data_table,
                key_scope,
                key: key.to_vec(),
            },
        });

        Ok(WriteOutcome {
            lsn,
            duplicate: false,
            reply: reply.to_vec(),
        })
    }

    /// Writes secondary index entry `idx:<namespace_id><suffix> -> value`,
    /// enforcing all write fences and optional idempotency deduplication.
    pub fn put_index(
        &mut self,
        namespace_id: NamespaceId,
        suffix: &[u8],
        value: &[u8],
        idempotency_key: Option<[u8; 32]>,
        reply: &[u8],
        now_ms: u64,
    ) -> Result<WriteOutcome, PartitionMigrationError> {
        self.fence.check_namespace_mutation(namespace_id)?;

        if let Some(key_32) = idempotency_key
            && let Some(hit) = self
                .idem
                .get(&mut self.store, namespace_id, key_32, now_ms)?
        {
            return Ok(WriteOutcome {
                lsn: hit.lsn.0,
                duplicate: true,
                reply: hit.reply,
            });
        }

        let lsn = self.alloc_lsn();
        let hlc_ts = self.hlc.tick(now_ms.saturating_mul(1_000));
        let full_key = encode_ns_index_key(namespace_id, suffix);
        let Some(writer) = self.store.record_durable(Lsn(lsn)) else {
            return Err(StoreError::Invalid("state store refused put_index record".into()).into());
        };
        writer.put(self.config.index_table, &full_key, value);
        self.store.commit_durable()?;

        if let Some(key_32) = idempotency_key {
            self.idem.record(
                &mut self.store,
                namespace_id,
                key_32,
                Lsn(lsn),
                reply,
                now_ms,
            )?;
            self.logical_lsn = self.logical_lsn.max(self.store.position().0);
        }

        self.wal_tail.push(WalDeltaEntry {
            lsn,
            namespace_id,
            hlc_ts,
            idempotency_key,
            reply: reply.to_vec(),
            idem_ttl_ms: None,
            op: WalDeltaOp::PutIndex {
                table: self.config.index_table,
                key: full_key,
                value: value.to_vec(),
            },
        });

        Ok(WriteOutcome {
            lsn,
            duplicate: false,
            reply: reply.to_vec(),
        })
    }

    /// Deletes secondary index entry `idx:<namespace_id><suffix>`, enforcing all
    /// write fences.
    pub fn delete_index(
        &mut self,
        namespace_id: NamespaceId,
        suffix: &[u8],
        now_ms: u64,
    ) -> Result<u64, PartitionMigrationError> {
        self.fence.check_namespace_mutation(namespace_id)?;

        let lsn = self.alloc_lsn();
        let hlc_ts = self.hlc.tick(now_ms.saturating_mul(1_000));
        let full_key = encode_ns_index_key(namespace_id, suffix);
        let Some(writer) = self.store.record_durable(Lsn(lsn)) else {
            return Err(
                StoreError::Invalid("state store refused delete_index record".into()).into(),
            );
        };
        writer.delete(self.config.index_table, &full_key);
        self.store.commit_durable()?;

        self.wal_tail.push(WalDeltaEntry {
            lsn,
            namespace_id,
            hlc_ts,
            idempotency_key: None,
            reply: Vec::new(),
            idem_ttl_ms: None,
            op: WalDeltaOp::DeleteIndex {
                table: self.config.index_table,
                key: full_key,
            },
        });
        Ok(lsn)
    }

    /// Durably schedules a timer on this partition, enforcing all write fences
    /// and cross-namespace timer ownership isolation.
    pub fn schedule_timer(
        &mut self,
        record: TimerRecord,
        now_ms: u64,
    ) -> Result<u64, PartitionMigrationError> {
        self.fence.check_namespace_mutation(record.namespace_id)?;

        if let Err(owner) =
            self.timers
                .schedule_for_namespace(&mut self.store, now_ms, record.clone())?
        {
            return Err(NamespaceMigrationError::NamespaceMismatch {
                expected: record.namespace_id,
                found: owner,
            }
            .into());
        }
        let hlc_ts = self.hlc.tick(now_ms.saturating_mul(1_000));
        let lsn = self.sync_lsn_after_store_write();

        self.wal_tail.push(WalDeltaEntry {
            lsn,
            namespace_id: record.namespace_id,
            hlc_ts,
            idempotency_key: None,
            reply: Vec::new(),
            idem_ttl_ms: None,
            op: WalDeltaOp::ScheduleTimer(record),
        });
        Ok(lsn)
    }

    /// Durably cancels `timer_id` belonging to `namespace_id`, enforcing all
    /// write fences and cross-namespace timer ownership isolation.
    pub fn cancel_timer(
        &mut self,
        namespace_id: NamespaceId,
        timer_id: u64,
        now_ms: u64,
    ) -> Result<bool, PartitionMigrationError> {
        self.fence.check_namespace_mutation(namespace_id)?;

        let existed = self
            .timers
            .cancel_for_namespace(&mut self.store, namespace_id, timer_id)?;
        if existed {
            let hlc_ts = self.hlc.tick(now_ms.saturating_mul(1_000));
            let lsn = self.sync_lsn_after_store_write();
            self.wal_tail.push(WalDeltaEntry {
                lsn,
                namespace_id,
                hlc_ts,
                idempotency_key: None,
                reply: Vec::new(),
                idem_ttl_ms: None,
                op: WalDeltaOp::CancelTimer { timer_id },
            });
        }
        Ok(existed)
    }

    /// Drains due background durable timers while enforcing BOTH:
    ///
    /// 1. Cluster-wide [`zr_cluster::ReadOnlyFence`]: when fenced read-only,
    ///    hard-refuses with [`FencedReadOnly`] without firing any timer or
    ///    mutating any state;
    /// 2. Per-namespace [`zr_cluster::NamespaceFenceTable`]: skips any timer
    ///    whose namespace is `Frozen` or `Dropped` without deleting it or
    ///    blocking active namespaces.
    ///
    /// Every fired timer records a corresponding [`WalDeltaOp::CancelTimer`]
    /// delta so concurrent online namespace migrations maintain exact-once
    /// timer firing across source and target cells.
    pub fn tick_timers<C, F>(
        &mut self,
        now_ms: u64,
        clock_us_fn: C,
        budget: TimerBudgetConfig,
        mut on_fire: F,
    ) -> Result<DrainReport, PartitionMigrationError>
    where
        C: FnMut() -> u64,
        F: FnMut(&TimerRecord),
    {
        if let Err(err) = self.fence.read_only_mut().check_timer_commit() {
            return Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
                err,
            )));
        }

        let namespaces = self.fence.namespaces();
        let mut fired_records: Vec<(NamespaceId, u64)> = Vec::new();
        let report = self.timers.drain_due_filtered(
            &mut self.store,
            now_ms,
            clock_us_fn,
            budget,
            |ns| namespaces.can_fire_timer(ns),
            |rec| {
                fired_records.push((rec.namespace_id, rec.timer_id));
                on_fire(rec);
            },
        )?;

        if !fired_records.is_empty() {
            let lsn = self.sync_lsn_after_store_write();
            for (namespace_id, timer_id) in fired_records {
                let hlc_ts = self.hlc.tick(now_ms.saturating_mul(1_000));
                self.wal_tail.push(WalDeltaEntry {
                    lsn,
                    namespace_id,
                    hlc_ts,
                    idempotency_key: None,
                    reply: Vec::new(),
                    idem_ttl_ms: None,
                    op: WalDeltaOp::CancelTimer { timer_id },
                });
            }
        }

        Ok(report)
    }

    /// Reads `(namespace_id, key_scope, key)` from `data_table`.
    ///
    /// Reads remain allowed even when the cluster-wide read-only fence is active
    /// and while `namespace_id` is frozen.
    pub fn get_data(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, PartitionMigrationError> {
        self.fence.check_read(namespace_id)?;
        let full_key = encode_ns_data_key(namespace_id, key_scope, key);
        let mut out = Vec::new();
        let found = self
            .store
            .version()
            .get(self.config.data_table, &full_key, &mut out)?;
        Ok(found.then_some(out))
    }

    /// Scans secondary index entries belonging to `namespace_id` whose index
    /// suffix begins with `subprefix`.
    ///
    /// Reads remain allowed even while fenced read-only or frozen.
    #[allow(
        clippy::type_complexity,
        reason = "returns owned key/value byte pairs directly without introducing a one-off alias"
    )]
    pub fn scan_index(
        &self,
        namespace_id: NamespaceId,
        subprefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, PartitionMigrationError> {
        self.fence.check_read(namespace_id)?;
        let lo = encode_ns_index_key(namespace_id, subprefix);
        let mut hi_buf = Vec::new();
        let hi_bound = if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
            Bound::Excluded(hi_buf.as_slice())
        } else {
            Bound::Unbounded
        };
        let mut rows = Vec::new();
        let _ = self.store.version().range(
            self.config.index_table,
            KeyRange::new(Bound::Included(lo.as_slice()), hi_bound),
            usize::MAX,
            &mut |k, v| {
                if let Some((kns, _)) = decode_ns_index_key(k)
                    && kns == namespace_id
                {
                    rows.push((k.to_vec(), v.to_vec()));
                }
            },
        )?;
        Ok(rows)
    }

    /// Read-only idempotency lookup (allowed even while fenced read-only).
    pub fn peek_idempotency(
        &self,
        namespace_id: NamespaceId,
        key_32: [u8; 32],
        now_ms: u64,
    ) -> Result<Option<IdemHit>, PartitionMigrationError> {
        self.fence.check_read(namespace_id)?;
        Ok(self.idem.peek(&self.store, namespace_id, key_32, now_ms)?)
    }

    /// Lists live durable timers belonging to `namespace_id` (allowed even while
    /// fenced read-only).
    pub fn list_timers(
        &self,
        namespace_id: NamespaceId,
        limit: usize,
    ) -> Result<Vec<TimerRecord>, PartitionMigrationError> {
        self.fence.check_read(namespace_id)?;
        Ok(self
            .timers
            .list_by_namespace(&self.store, namespace_id, limit)?)
    }

    /// Returns all buffered WAL delta entries for `namespace_id` with `lsn > after_lsn`.
    pub fn wal_delta_after(&self, namespace_id: NamespaceId, after_lsn: u64) -> Vec<WalDeltaEntry> {
        self.wal_tail
            .iter()
            .filter(|e| e.namespace_id == namespace_id && e.lsn > after_lsn)
            .cloned()
            .collect()
    }

    /// Highest LSN through which [`Self::truncate_wal_tail_up_to`] has trimmed
    /// `wal_tail` (or the initial store position on open).
    ///
    /// `wal_tail` retains every post-open mutation strictly above this LSN.
    #[inline]
    pub const fn wal_tail_truncated_lsn(&self) -> u64 {
        self.wal_tail_truncated_lsn
    }

    /// Truncates buffered WAL delta tail entries with `lsn <= upto_lsn` and
    /// advances [`Self::wal_tail_truncated_lsn`].
    pub fn truncate_wal_tail_up_to(&mut self, upto_lsn: u64) {
        self.wal_tail.retain(|e| e.lsn > upto_lsn);
        self.wal_tail_truncated_lsn = self.wal_tail_truncated_lsn.max(upto_lsn);
    }

    /// Exports a filtered per-[`NamespaceId`] snapshot from this partition
    /// without touching, decrypting, or blocking any other namespace.
    ///
    /// Because export is a pure read, it stays permitted even while the
    /// cluster-wide read-only fence is active.
    ///
    /// A registered sealed run whose name, as [`Self::seal_namespace_runs`]
    /// names its files, says another scope than the one read from the run,
    /// when either is of `namespace_id`, refuses the export with
    /// [`BlockSealError::ScopeMismatch`]: a whole run file of another scope
    /// under the same id would otherwise leave the rows of the run it
    /// replaced out of the snapshot.
    pub fn export_namespace(
        &mut self,
        namespace_id: NamespaceId,
        now_ms: u64,
        sealer: Option<&dyn BlockSealer>,
    ) -> Result<NamespaceSnapshot, PartitionMigrationError> {
        self.fence.check_read(namespace_id)?;
        // The scope of a run is read from its file; only its name says which
        // scope the file is to hold. A run of another scope under the name
        // would be exported as its own scope's, and the rows of the run it
        // replaced left out without an error.
        for (name, image) in &self.sealed_runs {
            if let Some(named) = sealed_run_scope(name)
                && named != image.scope
                && (named.namespace_id == namespace_id || image.scope.namespace_id == namespace_id)
            {
                return Err(PartitionMigrationError::Migration(
                    NamespaceMigrationError::SealedRun(SealedRunError::Seal(
                        BlockSealError::ScopeMismatch {
                            expected: named,
                            found: image.scope,
                        },
                    )),
                ));
            }
        }
        let cutover_lsn = self.current_lsn();
        let hlc_ts = self.hlc.tick(now_ms.saturating_mul(1_000));
        let sealed_refs: Vec<&SealedRunImage> =
            self.sealed_runs.iter().rev().map(|(_, img)| img).collect();
        let cfg = NamespaceExportConfig {
            data_table: Some(self.config.data_table),
            index_table: Some(self.config.index_table),
            sealed_runs: &sealed_refs,
            sealer,
            index_memtables: &[],
            now_ms,
            cutover_lsn,
            hlc_ts,
        };
        let snapshot =
            export_namespace_snapshot(namespace_id, &self.store, &self.timers, &self.idem, &cfg)?;
        self.exported_snapshots.insert((
            namespace_id,
            snapshot.header.cutover_lsn,
            snapshot.header.hlc_ts,
        ));
        Ok(snapshot)
    }

    /// Imports a validated per-[`NamespaceId`] snapshot and replays its final
    /// cutover `wal_delta` idempotently onto this partition.
    ///
    /// Hard-refused with [`FencedReadOnly`] if this partition is fenced read-only.
    /// Refused with [`PartitionMigrationError::ClockDrift`], before anything is
    /// imported, if the snapshot is stamped further ahead of `now_ms` than
    /// [`Self::with_max_clock_drift_us`] allows.
    pub fn import_namespace(
        &mut self,
        namespace_id: NamespaceId,
        snapshot: &NamespaceSnapshot,
        wal_delta: &[WalDeltaEntry],
        now_ms: u64,
    ) -> Result<NamespaceImportReport, PartitionMigrationError> {
        self.fence.read_only_mut().check_namespace_mutation()?;
        // The stamp comes from the source partition's clock, which may be
        // another node's: it is bounded before anything is imported.
        let now_us = now_ms.saturating_mul(1_000);
        let stamp = snapshot.header.hlc_ts;
        if stamp.physical_us > now_us.saturating_add(self.max_clock_drift_us) {
            return Err(PartitionMigrationError::ClockDrift(HlcDriftError {
                remote_us: stamp.physical_us,
                local_us: now_us,
                max_drift_us: self.max_clock_drift_us,
            }));
        }

        let report = import_namespace_snapshot(
            namespace_id,
            &snapshot.header,
            &snapshot.chunks,
            wal_delta,
            &mut self.store,
            &mut self.timers,
            &mut self.idem,
            now_ms,
        )?;
        self.logical_lsn = self
            .logical_lsn
            .max(self.store.position().0)
            .max(report.highest_lsn);
        if !self.fence.namespaces().is_active(namespace_id)
            || self.has_persisted_ns_state(namespace_id)?
        {
            let clear_lsn = self.alloc_lsn();
            self.persist_ns_state_at(clear_lsn, namespace_id, None)?;
        }
        self.fence.namespaces_mut().reactivate(namespace_id);
        self.dropped.unmark(namespace_id);
        let _ = self.hlc.observe_unbounded(now_us, stamp);
        Ok(report)
    }

    /// Marks `namespace_id` as permanently [`NamespaceLifecycleState::Dropped`],
    /// tombstones it in [`DroppedNamespaces`], and purges its live data ranges,
    /// secondary index ranges, durable timers, and idempotency records.
    pub fn drop_namespace(
        &mut self,
        namespace_id: NamespaceId,
        target_hint: Option<String>,
    ) -> Result<DropNamespaceReport, PartitionMigrationError> {
        self.fence.read_only_mut().check_namespace_mutation()?;
        let effective_hint = target_hint.or_else(|| {
            self.fence
                .namespaces()
                .check_write(namespace_id)
                .err()
                .and_then(|e| e.target_hint)
        });
        let prev_lsn = self.logical_lsn;
        let drop_lsn = self.alloc_lsn();
        if let Err(err) = self.persist_ns_state_at(
            drop_lsn,
            namespace_id,
            Some((META_NS_TAG_DROPPED, drop_lsn, effective_hint.as_deref())),
        ) {
            self.logical_lsn = prev_lsn;
            return Err(err.into());
        }
        self.fence
            .mark_dropped_with_hint(namespace_id, drop_lsn, effective_hint);

        let report = drop_namespace(
            namespace_id,
            drop_lsn,
            &mut self.dropped,
            &mut self.store,
            Some(self.config.data_table),
            Some(self.config.index_table),
            &mut self.timers,
            &mut self.idem,
        )?;
        self.logical_lsn = self.logical_lsn.max(self.store.position().0);
        self.wal_tail.retain(|e| e.namespace_id != namespace_id);
        self.exported_snapshots
            .retain(|&(ns, _, _)| ns != namespace_id);
        Ok(report)
    }

    /// Physically removes and unlinks all sealed run files belonging to
    /// namespaces recorded in [`DroppedNamespaces`], leaving every active
    /// namespace's sealed runs untouched.
    ///
    /// Hard-refused with [`FencedReadOnly`] if this partition is fenced read-only.
    pub fn compact_dropped_sealed_runs(
        &mut self,
        dir: Option<&dyn Dir>,
    ) -> Result<SealedReclaimReport, PartitionMigrationError> {
        self.fence.read_only_mut().check_namespace_mutation()?;
        Ok(reclaim_dropped_sealed_runs(
            &mut self.sealed_runs,
            &self.dropped,
            dir,
        )?)
    }

    /// Seals all live key-scope entries for `namespace_id` into Layer-1
    /// [`SealedRunImage`] files under `sealer`, optionally persisting each file
    /// into `dir` and registering it in this partition's sealed-run inventory.
    pub fn seal_namespace_runs(
        &mut self,
        namespace_id: NamespaceId,
        settings: &Settings,
        sealer: &(impl BlockSealer + ?Sized),
        dir: Option<&dyn Dir>,
        boundary: u64,
    ) -> Result<Vec<String>, PartitionMigrationError> {
        self.fence.check_namespace_mutation(namespace_id)?;
        let pos = self.current_lsn();
        let mut idx = 0u32;
        let images = seal_namespace_key_scopes(
            namespace_id,
            self.config.data_table,
            &self.store,
            settings,
            sealer,
            |_scope| {
                let file_id = FileId::new(boundary.max(1), 0, idx)?;
                idx += 1;
                Ok(file_id)
            },
            pos,
        )?;

        let mut staged = Vec::with_capacity(images.len());
        let mut names: Vec<String> = Vec::with_capacity(images.len());
        for image in images {
            let name = sealed_run_name(image.scope, image.id);
            if let Some(d) = dir
                && let Err(err) = image.write_to_dir(d, &name)
            {
                for written in &names {
                    let _ = d.remove(written.as_str());
                }
                return Err(NamespaceMigrationError::from(err).into());
            }
            names.push(name.clone());
            staged.push((name, image));
        }
        self.sealed_runs.extend(staged);
        Ok(names)
    }

    /// Counts secondary index entries belonging to `namespace_id`.
    pub fn index_count(&self, namespace_id: NamespaceId) -> Result<usize, PartitionMigrationError> {
        self.fence.check_read(namespace_id)?;
        let lo = ns_index_prefix(namespace_id);
        let mut hi_buf = Vec::new();
        let hi_bound = if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
            Bound::Excluded(hi_buf.as_slice())
        } else {
            Bound::Unbounded
        };
        let mut count = 0usize;
        let _ = self.store.version().range(
            self.config.index_table,
            KeyRange::new(Bound::Included(lo.as_slice()), hi_bound),
            usize::MAX,
            &mut |k, _| {
                if decode_ns_index_key(k).is_some_and(|(kns, _)| kns == namespace_id) {
                    count += 1;
                }
            },
        )?;
        Ok(count)
    }

    fn persist_ro_fence_at(&mut self, lsn: u64) -> Result<(), StoreError> {
        let encoded = encode_ro_fence_meta(self.fence.read_only());
        let Some(writer) = self.store.record_durable(Lsn(lsn)) else {
            return Err(StoreError::Invalid(
                "state store refused read-only fence record".into(),
            ));
        };
        writer.put(self.config.data_table, META_RO_FENCE_KEY, &encoded);
        self.store.commit_durable()
    }

    fn persist_ns_state_at(
        &mut self,
        lsn: u64,
        namespace_id: NamespaceId,
        entry: Option<(u8, u64, Option<&str>)>,
    ) -> Result<(), StoreError> {
        let key = encode_ns_state_key(namespace_id);
        let Some(writer) = self.store.record_durable(Lsn(lsn)) else {
            return Err(StoreError::Invalid(
                "state store refused namespace fence state record".into(),
            ));
        };
        match entry {
            Some((tag, state_lsn, hint)) => {
                let encoded = encode_ns_state_meta(tag, state_lsn, hint);
                writer.put(self.config.data_table, &key, &encoded);
            }
            None => {
                writer.delete(self.config.data_table, &key);
            }
        }
        self.store.commit_durable()
    }

    fn has_persisted_ns_state(&self, namespace_id: NamespaceId) -> Result<bool, StoreError> {
        let key = encode_ns_state_key(namespace_id);
        let mut scratch = Vec::new();
        self.store
            .version()
            .get(self.config.data_table, &key, &mut scratch)
    }

    fn alloc_lsn(&mut self) -> u64 {
        let next = self
            .logical_lsn
            .max(self.store.position().0)
            .saturating_add(1);
        self.logical_lsn = next;
        next
    }

    fn sync_lsn_after_store_write(&mut self) -> u64 {
        let cur = self.store.position().0;
        self.logical_lsn = self.logical_lsn.saturating_add(1).max(cur);
        self.logical_lsn
    }
}

/// Options governing [`migrate_namespace`] and [`cutover_namespace_migration`].
pub struct NamespaceMigrationOptions<'a> {
    /// Optional target cluster/endpoint hint returned in [`MovedOrFrozen`]
    /// refusals during the freeze cutover window and after drop.
    pub target_hint: Option<String>,
    /// Current logical wall time in milliseconds.
    pub now_ms: u64,
    /// Optional block sealer used to open sealed runs on the source partition.
    pub source_sealer: Option<&'a dyn BlockSealer>,
    /// Optional source directory whose dropped-namespace `.srun` files are
    /// unlinked during compaction space reclamation.
    pub source_dir: Option<&'a dyn Dir>,
    /// Optional block sealer used to materialize fresh Layer-1 sealed runs on
    /// the target partition after import.
    pub target_sealer: Option<&'a dyn BlockSealer>,
    /// Run layout settings used when `target_sealer` is provided.
    pub target_seal_settings: Option<&'a Settings>,
    /// Optional target directory where freshly sealed target `.srun` files are
    /// written atomically.
    pub target_dir: Option<&'a dyn Dir>,
    /// Boundary identifier (`>= 1`) assigned to any freshly sealed target runs.
    pub target_run_boundary: u64,
}

/// Complete report returned by [`migrate_namespace`] or
/// [`cutover_namespace_migration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceMigrationReport {
    /// Migrated namespace identifier.
    pub namespace_id: NamespaceId,
    /// Source LSN at which writes to `namespace_id` were frozen for cutover.
    pub freeze_lsn: u64,
    /// Header of the exported per-namespace snapshot.
    pub snapshot_header: NamespaceSnapshotHeader,
    /// Target import and idempotent WAL delta replay summary.
    pub import_report: NamespaceImportReport,
    /// Source drop summary.
    pub drop_report: DropNamespaceReport,
    /// Source sealed-run compaction reclamation summary.
    pub reclaim_report: SealedReclaimReport,
    /// File names of any Layer-1 sealed runs materialized on the target cell.
    pub target_sealed_runs: Vec<String>,
}

/// Phase 1 of online live migration: exports a consistent per-namespace
/// [`NamespaceSnapshot`] while `namespace_id` and all neighboring namespaces
/// continue accepting live traffic on `source`.
pub fn begin_namespace_migration<Src: StateStore>(
    source: &mut NamespacePartition<Src>,
    namespace_id: NamespaceId,
    now_ms: u64,
    source_sealer: Option<&dyn BlockSealer>,
) -> Result<NamespaceSnapshot, PartitionMigrationError> {
    source.export_namespace(namespace_id, now_ms, source_sealer)
}

/// Phase 2 of online live migration: ensures `namespace_id` is frozen on
/// `source`, gathers the final cutover WAL delta (`lsn > snapshot.header.cutover_lsn`),
/// imports the snapshot + delta idempotently onto `target`, optionally seals
/// imported key scopes on `target`, drops `namespace_id` on `source`, and
/// physically reclaims dropped sealed run files on `source`.
///
/// If `source` restarted since exporting `snapshot` or truncated its in-memory
/// `wal_tail` past `snapshot.header.cutover_lsn`, cutover refuses with
/// [`PartitionMigrationError::WalTailGap`] before freezing or importing
/// anything so post-export writes are never silently lost. If importing onto
/// `target` fails and this call initiated the freeze, `source` is cleanly
/// rolled back via [`NamespacePartition::unfreeze_namespace`].
pub fn cutover_namespace_migration<Src: StateStore, Dst: StateStore>(
    source: &mut NamespacePartition<Src>,
    target: &mut NamespacePartition<Dst>,
    namespace_id: NamespaceId,
    snapshot: &NamespaceSnapshot,
    extra_wal_delta: &[WalDeltaEntry],
    opts: &NamespaceMigrationOptions<'_>,
) -> Result<NamespaceMigrationReport, PartitionMigrationError> {
    if matches!(
        source.fence().namespace_state(namespace_id),
        NamespaceLifecycleState::Dropped
    ) {
        return Err(NamespaceFenceError::AlreadyDropped { namespace_id }.into());
    }
    if snapshot.header.namespace_id != namespace_id {
        return Err(NamespaceMigrationError::NamespaceMismatch {
            expected: namespace_id,
            found: snapshot.header.namespace_id,
        }
        .into());
    }
    if !source.exported_snapshots.contains(&(
        namespace_id,
        snapshot.header.cutover_lsn,
        snapshot.header.hlc_ts,
    )) {
        return Err(PartitionMigrationError::WalTailGap {
            namespace_id,
            cutover_lsn: snapshot.header.cutover_lsn,
            retained_after_lsn: None,
        });
    }
    if source.wal_tail_truncated_lsn > snapshot.header.cutover_lsn {
        return Err(PartitionMigrationError::WalTailGap {
            namespace_id,
            cutover_lsn: snapshot.header.cutover_lsn,
            retained_after_lsn: Some(source.wal_tail_truncated_lsn),
        });
    }

    let (freeze_lsn, froze_here) = match source.fence().namespace_state(namespace_id) {
        NamespaceLifecycleState::Frozen { freeze_lsn, .. } => (freeze_lsn, false),
        NamespaceLifecycleState::Active => {
            let lsn = source.freeze_namespace_durable(namespace_id, opts.target_hint.clone())?;
            (lsn, true)
        }
        NamespaceLifecycleState::Dropped => {
            return Err(NamespaceFenceError::AlreadyDropped { namespace_id }.into());
        }
    };

    let mut delta = Vec::with_capacity(extra_wal_delta.len() + source.wal_tail.len());
    delta.extend_from_slice(extra_wal_delta);
    delta.extend(source.wal_delta_after(namespace_id, snapshot.header.cutover_lsn));

    let target_pos_before = target.store.position();
    let import_report = match target.import_namespace(namespace_id, snapshot, &delta, opts.now_ms) {
        Ok(rep) => rep,
        Err(err) => {
            let store_fault = matches!(
                err,
                PartitionMigrationError::Migration(NamespaceMigrationError::Store(_))
                    | PartitionMigrationError::Store(_)
            );
            if target.store.position() == target_pos_before && !store_fault {
                if froze_here {
                    let _ = source.unfreeze_namespace(namespace_id);
                }
            } else {
                let _ = target.freeze_namespace(namespace_id, None);
            }
            return Err(err);
        }
    };

    complete_post_import(
        source,
        target,
        namespace_id,
        freeze_lsn,
        snapshot.header.clone(),
        import_report,
        None,
        Vec::new(),
        PostImportStage::TargetSeal,
        opts,
    )
}

/// Executes a complete single-call migration workflow for `namespace_id`:
///
/// 1. `freeze_namespace` on `source` (`Active -> Frozen`),
/// 2. `export_namespace_snapshot` on `source` at `freeze_lsn`,
/// 3. `import_namespace_snapshot` on `target` (plus optional Layer-1 sealing),
/// 4. `drop_namespace` on `source` (`Frozen -> Dropped`), and
/// 5. Compaction space reclamation of dropped sealed runs on `source`.
///
/// Any failure before target import completes automatically rolls back the
/// freeze on `source` via `unfreeze_namespace`. Any failure after target import
/// completes freezes `target` while `source` remains undropped (so two
/// partitions are never concurrently `Active`) and returns
/// [`PartitionMigrationError::PostImport`], which callers can either complete
/// via [`finish_post_import_migration`] or undo via
/// [`rollback_post_import_migration`].
pub fn migrate_namespace<Src: StateStore, Dst: StateStore>(
    source: &mut NamespacePartition<Src>,
    target: &mut NamespacePartition<Dst>,
    namespace_id: NamespaceId,
    opts: &NamespaceMigrationOptions<'_>,
) -> Result<NamespaceMigrationReport, PartitionMigrationError> {
    let (freeze_lsn, froze_here) = match source.fence().namespace_state(namespace_id) {
        NamespaceLifecycleState::Frozen { freeze_lsn, .. } => (freeze_lsn, false),
        NamespaceLifecycleState::Active => (
            source.freeze_namespace_durable(namespace_id, opts.target_hint.clone())?,
            true,
        ),
        NamespaceLifecycleState::Dropped => {
            return Err(NamespaceFenceError::AlreadyDropped { namespace_id }.into());
        }
    };
    let snapshot = match source.export_namespace(namespace_id, opts.now_ms, opts.source_sealer) {
        Ok(snap) => snap,
        Err(err) => {
            if froze_here {
                let _ = source.unfreeze_namespace(namespace_id);
            }
            return Err(err);
        }
    };

    let target_pos_before = target.store.position();
    let import_report = match target.import_namespace(namespace_id, &snapshot, &[], opts.now_ms) {
        Ok(rep) => rep,
        Err(err) => {
            let store_fault = matches!(
                err,
                PartitionMigrationError::Migration(NamespaceMigrationError::Store(_))
                    | PartitionMigrationError::Store(_)
            );
            if target.store.position() == target_pos_before && !store_fault {
                if froze_here {
                    let _ = source.unfreeze_namespace(namespace_id);
                }
            } else {
                let _ = target.freeze_namespace(namespace_id, None);
            }
            return Err(err);
        }
    };

    complete_post_import(
        source,
        target,
        namespace_id,
        freeze_lsn,
        snapshot.header,
        import_report,
        None,
        Vec::new(),
        PostImportStage::TargetSeal,
        opts,
    )
}

/// Retries and completes the remaining post-import steps of a migration that
/// previously returned [`PartitionMigrationError::PostImport`], leaving
/// `target` as the sole [`NamespaceLifecycleState::Active`] owner and `source`
/// [`NamespaceLifecycleState::Dropped`].
pub fn finish_post_import_migration<Src: StateStore, Dst: StateStore>(
    source: &mut NamespacePartition<Src>,
    target: &mut NamespacePartition<Dst>,
    failure: PostImportFailure,
    opts: &NamespaceMigrationOptions<'_>,
) -> Result<NamespaceMigrationReport, PartitionMigrationError> {
    complete_post_import(
        source,
        target,
        failure.namespace_id,
        failure.freeze_lsn,
        failure.snapshot_header,
        failure.import_report,
        failure.drop_report,
        failure.target_sealed_runs,
        failure.stage,
        opts,
    )
}

/// Undoes a partially completed migration returned in
/// [`PartitionMigrationError::PostImport`] by dropping and compacting the
/// imported copy on `target` and unfreezing `source` back to
/// [`NamespaceLifecycleState::Active`].
///
/// Refuses with [`NamespaceFenceError::AlreadyDropped`] if `source` has already
/// dropped `namespace_id` (`failure.drop_report.is_some()`), so the sole
/// surviving copy on `target` can never be accidentally destroyed.
pub fn rollback_post_import_migration<Src: StateStore, Dst: StateStore>(
    source: &mut NamespacePartition<Src>,
    target: &mut NamespacePartition<Dst>,
    failure: &PostImportFailure,
    target_dir: Option<&dyn Dir>,
) -> Result<(), PartitionMigrationError> {
    let namespace_id = failure.namespace_id;
    if failure.drop_report.is_some()
        || matches!(
            source.fence().namespace_state(namespace_id),
            NamespaceLifecycleState::Dropped
        )
    {
        return Err(NamespaceFenceError::AlreadyDropped { namespace_id }.into());
    }
    target.fence.read_only_mut().check_namespace_mutation()?;

    if !matches!(
        target.fence().namespace_state(namespace_id),
        NamespaceLifecycleState::Dropped
    ) {
        let _ = target.drop_namespace(namespace_id, None)?;
    }
    let _ = target.compact_dropped_sealed_runs(target_dir)?;

    if matches!(
        source.fence().namespace_state(namespace_id),
        NamespaceLifecycleState::Frozen { .. }
    ) {
        source.unfreeze_namespace_durable(namespace_id)?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal post-import state machine shared by migrate, cutover, and finish recovery"
)]
fn complete_post_import<Src: StateStore, Dst: StateStore>(
    source: &mut NamespacePartition<Src>,
    target: &mut NamespacePartition<Dst>,
    namespace_id: NamespaceId,
    freeze_lsn: u64,
    snapshot_header: NamespaceSnapshotHeader,
    import_report: NamespaceImportReport,
    mut drop_report: Option<DropNamespaceReport>,
    mut target_sealed_runs: Vec<String>,
    start_stage: PostImportStage,
    opts: &NamespaceMigrationOptions<'_>,
) -> Result<NamespaceMigrationReport, PartitionMigrationError> {
    if matches!(start_stage, PostImportStage::TargetSeal)
        && let (Some(sealer), Some(settings)) = (opts.target_sealer, opts.target_seal_settings)
    {
        if matches!(
            target.fence().namespace_state(namespace_id),
            NamespaceLifecycleState::Frozen { .. }
        ) && let Err(err) = target.unfreeze_namespace_durable(namespace_id)
        {
            return Err(PartitionMigrationError::PostImport(Box::new(
                PostImportFailure {
                    namespace_id,
                    freeze_lsn,
                    snapshot_header,
                    import_report,
                    drop_report: None,
                    target_sealed_runs: Vec::new(),
                    stage: PostImportStage::TargetSeal,
                    cause: Box::new(err),
                },
            )));
        }
        match target.seal_namespace_runs(
            namespace_id,
            settings,
            sealer,
            opts.target_dir,
            opts.target_run_boundary,
        ) {
            Ok(names) => target_sealed_runs = names,
            Err(err) => {
                if !matches!(
                    source.fence().namespace_state(namespace_id),
                    NamespaceLifecycleState::Dropped
                ) {
                    let _ = target.freeze_namespace(namespace_id, None);
                }
                return Err(PartitionMigrationError::PostImport(Box::new(
                    PostImportFailure {
                        namespace_id,
                        freeze_lsn,
                        snapshot_header,
                        import_report,
                        drop_report: None,
                        target_sealed_runs: Vec::new(),
                        stage: PostImportStage::TargetSeal,
                        cause: Box::new(err),
                    },
                )));
            }
        }
    }

    let completed_drop = match drop_report.take() {
        Some(done) => done,
        None => match source.drop_namespace(namespace_id, opts.target_hint.clone()) {
            Ok(done) => {
                if matches!(
                    target.fence().namespace_state(namespace_id),
                    NamespaceLifecycleState::Frozen { .. }
                ) {
                    target.unfreeze_namespace_durable(namespace_id)?;
                }
                done
            }
            Err(err) => {
                if !matches!(
                    source.fence().namespace_state(namespace_id),
                    NamespaceLifecycleState::Dropped
                ) {
                    let _ = target.freeze_namespace(namespace_id, None);
                }
                return Err(PartitionMigrationError::PostImport(Box::new(
                    PostImportFailure {
                        namespace_id,
                        freeze_lsn,
                        snapshot_header,
                        import_report,
                        drop_report: None,
                        target_sealed_runs,
                        stage: PostImportStage::SourceDrop,
                        cause: Box::new(err),
                    },
                )));
            }
        },
    };

    let reclaim_report = match source.compact_dropped_sealed_runs(opts.source_dir) {
        Ok(rep) => rep,
        Err(err) => {
            return Err(PartitionMigrationError::PostImport(Box::new(
                PostImportFailure {
                    namespace_id,
                    freeze_lsn,
                    snapshot_header,
                    import_report,
                    drop_report: Some(completed_drop),
                    target_sealed_runs,
                    stage: PostImportStage::SourceReclaim,
                    cause: Box::new(err),
                },
            )));
        }
    };

    Ok(NamespaceMigrationReport {
        namespace_id,
        freeze_lsn,
        snapshot_header,
        import_report,
        drop_report: completed_drop,
        reclaim_report,
        target_sealed_runs,
    })
}

/// The inventory name of the sealed run `id` of `scope`, as
/// [`NamespacePartition::seal_namespace_runs`] names its files:
/// `ns_<namespace>_scope_<key scope>_<id>.srun`, in hexadecimal digits.
fn sealed_run_name(scope: BlockScope, id: FileId) -> String {
    format!(
        "ns_{:032x}_scope_{:032x}_{:016x}.srun",
        scope.namespace_id.get(),
        scope.key_scope.get(),
        id.get()
    )
}

/// The scope an inventory name made by [`sealed_run_name`] says its run
/// holds; `None` for a name made otherwise.
fn sealed_run_scope(name: &str) -> Option<BlockScope> {
    let rest = name.strip_prefix("ns_")?.strip_suffix(".srun")?;
    let (namespace, rest) = rest.split_once("_scope_")?;
    let (key_scope, id) = rest.split_once('_')?;
    let hex = |digits: &str, len: usize| {
        (digits.len() == len && digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u128::from_str_radix(digits, 16).ok())
            .flatten()
    };
    hex(id, 16)?;
    Some(BlockScope::new(
        NamespaceId::new(hex(namespace, 32)?),
        KeyScopeId::new(hex(key_scope, 32)?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::TableSpec;
    use zr_state::MemStore;
    use zr_state::block::Op;
    use zr_state::format::TableSettings;
    use zr_state::idem_store::{IDEM_TABLE_ID, idem_table_spec};
    use zr_state::ns_migration::{NamespaceSnapshotChunk, encode_ns_internal_key};
    use zr_state::run::{RunBuilder, RunSpec};
    use zr_state::sealed_block::{
        BlockContext, BlockScope, BlockSealError, BlockSealHeader, SEALED_BLOCK_OVERHEAD,
        SEALED_NONCE_LEN, SEALED_TAG_LEN,
    };
    use zr_state::timer_wheel::{TIMER_TABLE_ID, timer_table_spec};

    const DATA_TABLE: TableId = TableId(1);
    const IDX_TABLE: TableId = TableId(2);

    fn make_partition(node_id: u64) -> NamespacePartition<MemStore> {
        let store = MemStore::new(&[
            TableSpec::records(DATA_TABLE, "data").filter_bits(10),
            TableSpec::records(IDX_TABLE, "idx").filter_bits(10),
            timer_table_spec(TIMER_TABLE_ID),
            idem_table_spec(IDEM_TABLE_ID),
        ]);
        NamespacePartition::new(
            NamespacePartitionConfig {
                data_table: DATA_TABLE,
                index_table: IDX_TABLE,
                timer_wheel: TimerWheelConfig::default(),
                idem: TtlIdemConfig::default(),
                initial_epoch: 1,
                hlc_node_id: node_id,
            },
            store,
        )
    }

    #[test]
    fn migrate_namespace_moves_state_and_fences_source() {
        let mut src = make_partition(1);
        let mut dst = make_partition(2);

        let ns_move = NamespaceId::new(1);
        let ns_stay = NamespaceId::new(2);
        let scope = KeyScopeId::new(10);

        src.put_data(
            ns_move,
            scope,
            b"acct",
            b"100",
            Some([7u8; 32]),
            b"ok",
            1_000,
        )
        .unwrap();
        src.put_index(ns_move, b"by_name:alice", b"acct", None, b"", 1_000)
            .unwrap();
        src.schedule_timer(
            TimerRecord::new(5_000, 1, ns_move, b"acct".to_vec(), b"fire".to_vec()),
            1_000,
        )
        .unwrap();

        src.put_data(ns_stay, scope, b"stay", b"keep", None, b"", 1_000)
            .unwrap();

        let opts = NamespaceMigrationOptions {
            target_hint: Some("cell-b:7070".to_string()),
            now_ms: 1_500,
            source_sealer: None,
            source_dir: None,
            target_sealer: None,
            target_seal_settings: None,
            target_dir: None,
            target_run_boundary: 1,
        };
        let report = migrate_namespace(&mut src, &mut dst, ns_move, &opts).unwrap();
        assert_eq!(report.import_report.records_loaded, 1);
        assert_eq!(report.import_report.indexes_loaded, 1);
        assert_eq!(report.import_report.timers_loaded, 1);
        assert_eq!(report.import_report.idem_loaded, 1);

        // Source rejects further writes to migrated namespace with MovedOrFrozen,
        // while staying namespace remains active.
        assert!(matches!(
            src.put_data(ns_move, scope, b"acct", b"200", None, b"", 2_000),
            Err(PartitionMigrationError::Fence(
                WriteFenceRefusal::Namespace(MovedOrFrozen { .. })
            ))
        ));
        assert!(
            src.put_data(ns_stay, scope, b"stay2", b"ok", None, b"", 2_000)
                .is_ok()
        );

        // Target holds all migrated data, index, idempotency, and timer.
        assert_eq!(
            dst.get_data(ns_move, scope, b"acct").unwrap().as_deref(),
            Some(b"100".as_slice())
        );
        assert_eq!(dst.scan_index(ns_move, b"by_name:").unwrap().len(), 1);
        let dup = dst
            .put_data(
                ns_move,
                scope,
                b"acct",
                b"999",
                Some([7u8; 32]),
                b"new",
                2_000,
            )
            .unwrap();
        assert!(dup.duplicate);
        assert_eq!(dup.reply, b"ok");
        assert_eq!(
            dst.get_data(ns_move, scope, b"acct").unwrap().as_deref(),
            Some(b"100".as_slice())
        );

        let mut fired = Vec::new();
        let drain = dst
            .tick_timers(
                5_000,
                || 0,
                TimerBudgetConfig::default(),
                |r| fired.push(r.timer_id),
            )
            .unwrap();
        assert_eq!(drain.fired, 1);
        assert_eq!(fired, vec![1]);
    }

    #[test]
    fn fence_read_only_blocks_writes_and_timers_but_allows_reads() {
        let mut cell = make_partition(1);
        let ns = NamespaceId::new(1);
        let scope = KeyScopeId::new(1);

        cell.put_data(ns, scope, b"k", b"v1", None, b"", 1_000)
            .unwrap();
        cell.schedule_timer(
            TimerRecord::new(2_000, 99, ns, b"k".to_vec(), b"p".to_vec()),
            1_000,
        )
        .unwrap();

        assert_eq!(cell.fence_read_only(5), Ok(5));
        assert!(matches!(
            cell.put_data(ns, scope, b"k", b"v2", None, b"", 2_500),
            Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
                FencedReadOnly { fenced_epoch: 5 }
            )))
        ));
        let mut fired = 0usize;
        assert!(matches!(
            cell.tick_timers(2_500, || 0, TimerBudgetConfig::default(), |_| fired += 1),
            Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
                FencedReadOnly { fenced_epoch: 5 }
            )))
        ));
        assert_eq!(fired, 0);
        assert_eq!(cell.list_timers(ns, 10).unwrap().len(), 1);
        assert_eq!(
            cell.get_data(ns, scope, b"k").unwrap().as_deref(),
            Some(b"v1".as_slice())
        );
    }

    struct TestSealer;

    impl BlockSealer for TestSealer {
        fn seal_block(
            &self,
            scope: BlockScope,
            _context: BlockContext,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, BlockSealError> {
            let hdr = BlockSealHeader::new(scope.namespace_id, scope.key_scope, 1, 1);
            let mut out = Vec::with_capacity(SEALED_BLOCK_OVERHEAD + plaintext.len());
            out.extend_from_slice(&hdr.encode_framed());
            out.extend_from_slice(&[0x11u8; SEALED_NONCE_LEN]);
            for &b in plaintext {
                out.push(b ^ 0x5A);
            }
            out.extend_from_slice(&[0xA5u8; SEALED_TAG_LEN]);
            Ok(out)
        }

        fn open_block(
            &self,
            _context: BlockContext,
            sealed: &[u8],
            out: &mut [u8],
        ) -> Result<BlockSealHeader, BlockSealError> {
            if sealed.len() < SEALED_BLOCK_OVERHEAD {
                return Err(BlockSealError::CorruptFrame("too short"));
            }
            let (hdr, rest) = BlockSealHeader::decode_framed(sealed)?;
            let ct_len = rest.len() - SEALED_NONCE_LEN - SEALED_TAG_LEN;
            if out.len() != ct_len {
                return Err(BlockSealError::BufferLength {
                    expected: ct_len,
                    actual: out.len(),
                });
            }
            let ct = &rest[SEALED_NONCE_LEN..SEALED_NONCE_LEN + ct_len];
            for (dst, &src) in out.iter_mut().zip(ct.iter()) {
                *dst = src ^ 0x5A;
            }
            Ok(hdr)
        }

        fn needs_reencrypt(&self, _header: &BlockSealHeader) -> bool {
            false
        }

        fn active_gen(&self, _scope: BlockScope) -> Result<u32, BlockSealError> {
            Ok(1)
        }
    }

    fn build_sealed_run(
        ns: NamespaceId,
        scope: KeyScopeId,
        file_boundary: u64,
        key: &[u8],
        value: &[u8],
        sealer: &TestSealer,
    ) -> SealedRunImage {
        let settings = Settings {
            block_size: 4096,
            tables: vec![TableSettings::records(DATA_TABLE.0)],
            ..Settings::default()
        };
        let spec = RunSpec {
            id: FileId::new(file_boundary, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: file_boundary,
            last_position: file_boundary,
            inputs: Vec::new(),
        };
        let mut builder = RunBuilder::with_capacity(spec, &settings, 16 * 1024);
        let ikey = encode_ns_internal_key(DATA_TABLE, ns, scope, key);
        builder.add(Op::Put, &ikey, value).unwrap();
        builder
            .finish_sealed(BlockScope::new(ns, scope), sealer)
            .unwrap()
    }

    #[test]
    fn a_namespace_export_refuses_a_sealed_run_whose_name_says_another_scope() {
        let sealer = TestSealer;
        let ns_a = NamespaceId::new(1);
        let ns_b = NamespaceId::new(2);
        let scope = KeyScopeId::new(7);
        // The runs of every namespace are numbered from 0: the same id.
        let run_a = build_sealed_run(ns_a, scope, 5, b"a-key", b"a-value", &sealer);
        let run_b = build_sealed_run(ns_b, scope, 5, b"b-key", b"b-value", &sealer);
        assert_eq!(run_a.id, run_b.id);
        let name_a = sealed_run_name(run_a.scope, run_a.id);
        assert_eq!(sealed_run_scope(&name_a), Some(run_a.scope));

        // B's whole run file found under A's name.
        let mut cell = make_partition(1);
        cell.register_sealed_run(name_a.clone(), run_b.clone())
            .unwrap();
        let refused = cell.export_namespace(ns_a, 1_000, Some(&sealer));
        assert!(
            matches!(
                refused,
                Err(PartitionMigrationError::Migration(
                    NamespaceMigrationError::SealedRun(SealedRunError::Seal(
                        BlockSealError::ScopeMismatch { expected, found }
                    ))
                )) if expected == run_a.scope && found == run_b.scope
            ),
            "{refused:?}"
        );
        // And B's export refuses it too: the run is not the one its name says.
        assert!(cell.export_namespace(ns_b, 1_000, Some(&sealer)).is_err());

        // A's own run under its name exports its rows.
        let mut cell = make_partition(1);
        cell.register_sealed_run(name_a, run_a).unwrap();
        let snapshot = cell.export_namespace(ns_a, 1_000, Some(&sealer)).unwrap();
        let rows: Vec<(&[u8], &[u8])> = snapshot
            .chunks
            .iter()
            .filter_map(|chunk| match chunk {
                NamespaceSnapshotChunk::KeyScopeData { key, value, .. } => {
                    Some((key.as_slice(), value.as_slice()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(rows, vec![(&b"a-key"[..], &b"a-value"[..])]);
        // A name made otherwise says nothing of the scope.
        assert_eq!(sealed_run_scope("a-run.srun"), None);
    }

    #[test]
    fn cancel_and_schedule_timer_enforce_cross_namespace_ownership() {
        let mut cell = make_partition(1);
        let ns_a = NamespaceId::new(1);
        let ns_b = NamespaceId::new(2);

        cell.schedule_timer(
            TimerRecord::new(2_000, 7, ns_b, b"k".to_vec(), b"p-b".to_vec()),
            1_000,
        )
        .unwrap();

        // ns_a must not cancel or clobber ns_b's timer 7.
        assert!(!cell.cancel_timer(ns_a, 7, 1_100).unwrap());
        assert!(cell.wal_delta_after(ns_a, 0).is_empty());
        assert!(matches!(
            cell.schedule_timer(
                TimerRecord::new(3_000, 7, ns_a, b"k".to_vec(), b"p-a".to_vec()),
                1_100,
            ),
            Err(PartitionMigrationError::Migration(
                NamespaceMigrationError::NamespaceMismatch { expected, found }
            )) if expected == ns_a && found == ns_b
        ));
        assert_eq!(cell.list_timers(ns_b, 10).unwrap().len(), 1);
        assert_eq!(cell.list_timers(ns_b, 10).unwrap()[0].payload, b"p-b");

        // ns_b can cancel its own timer cleanly.
        assert!(cell.cancel_timer(ns_b, 7, 1_200).unwrap());
        assert!(cell.list_timers(ns_b, 10).unwrap().is_empty());
    }

    #[test]
    fn timer_deltas_after_high_lsn_import_advance_monotonically_above_cutover() {
        let mut src = make_partition(1);
        let mut dst = make_partition(2);
        let ns = NamespaceId::new(42);
        let scope = KeyScopeId::new(1);

        // Advance source LSN far ahead of fresh target's `store.position()`.
        for i in 0..20u64 {
            src.put_data(
                ns,
                scope,
                format!("k-{i}").as_bytes(),
                b"val",
                None,
                b"",
                1_000 + i,
            )
            .unwrap();
        }
        src.schedule_timer(
            TimerRecord::new(2_000, 1, ns, b"t1".to_vec(), b"p1".to_vec()),
            1_050,
        )
        .unwrap();

        let snap1 = src.export_namespace(ns, 1_100, None).unwrap();
        assert!(snap1.header.cutover_lsn >= 21);

        dst.import_namespace(ns, &snap1, &[], 1_100).unwrap();
        let cutover2 = dst
            .export_namespace(ns, 1_200, None)
            .unwrap()
            .header
            .cutover_lsn;
        assert_eq!(cutover2, dst.current_lsn());

        // Timer mutations on `dst` after importing from a higher-LSN source must
        // all receive strictly increasing LSNs > `cutover2`.
        let lsn_sched = dst
            .schedule_timer(
                TimerRecord::new(3_000, 2, ns, b"t2".to_vec(), b"p2".to_vec()),
                1_300,
            )
            .unwrap();
        let drain = dst
            .tick_timers(2_000, || 0, TimerBudgetConfig::default(), |_| {})
            .unwrap();
        assert_eq!(drain.fired, 1);
        let cancelled = dst.cancel_timer(ns, 2, 2_100).unwrap();
        assert!(cancelled);

        let deltas = dst.wal_delta_after(ns, cutover2);
        assert_eq!(deltas.len(), 3);
        assert_eq!(deltas[0].lsn, lsn_sched);
        assert!(deltas[0].lsn > cutover2);
        assert!(deltas[1].lsn > deltas[0].lsn);
        assert!(deltas[2].lsn > deltas[1].lsn);
        assert!(matches!(deltas[0].op, WalDeltaOp::ScheduleTimer(_)));
        assert!(matches!(
            deltas[1].op,
            WalDeltaOp::CancelTimer { timer_id: 1 }
        ));
        assert!(matches!(
            deltas[2].op,
            WalDeltaOp::CancelTimer { timer_id: 2 }
        ));
    }

    #[test]
    fn export_namespace_prefers_newer_sealed_runs_over_older_ones() {
        let mut cell = make_partition(1);
        let ns = NamespaceId::new(7);
        let scope = KeyScopeId::new(3);
        let sealer = TestSealer;

        // Register older run ("v1") first, then newer run ("v2") second.
        let older = build_sealed_run(ns, scope, 1, b"acct", b"v1-old", &sealer);
        let newer = build_sealed_run(ns, scope, 2, b"acct", b"v2-new", &sealer);
        cell.register_sealed_run("run-1.srun".into(), older)
            .unwrap();
        cell.register_sealed_run("run-2.srun".into(), newer)
            .unwrap();

        let snap = cell.export_namespace(ns, 1_000, Some(&sealer)).unwrap();
        let data_values: Vec<(&[u8], &[u8])> = snap
            .chunks
            .iter()
            .filter_map(|c| match c {
                NamespaceSnapshotChunk::KeyScopeData { key, value, .. } => {
                    Some((key.as_slice(), value.as_slice()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            data_values,
            vec![(b"acct".as_slice(), b"v2-new".as_slice())]
        );
    }

    #[test]
    fn compact_dropped_sealed_runs_is_gated_by_read_only_fence() {
        let mut cell = make_partition(1);
        let ns = NamespaceId::new(8);
        let scope = KeyScopeId::new(4);
        let sealer = TestSealer;

        let img = build_sealed_run(ns, scope, 1, b"k", b"v", &sealer);
        cell.register_sealed_run("drop-me.srun".into(), img)
            .unwrap();
        cell.drop_namespace(ns, None).unwrap();

        // Hard read-only fence must refuse destructive sealed-run compaction/unlinks.
        assert_eq!(cell.fence_read_only(5), Ok(5));
        assert!(matches!(
            cell.compact_dropped_sealed_runs(None),
            Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
                FencedReadOnly { fenced_epoch: 5 }
            )))
        ));
        assert_eq!(cell.sealed_runs().len(), 1);

        // After unfencing at a higher epoch, compaction reclaims the dropped run.
        assert_eq!(cell.unfence_read_only(6), Ok(6));
        let reclaim = cell.compact_dropped_sealed_runs(None).unwrap();
        assert_eq!(reclaim.runs_removed, 1);
        assert!(cell.sealed_runs().is_empty());
    }

    #[test]
    fn an_import_stamped_far_ahead_is_refused_and_leaves_the_target_as_it_was() {
        const NOW_MS: u64 = 1_700_000_000_000;
        const DAY_MS: u64 = 24 * 3_600 * 1_000;
        let mut src = make_partition(1);
        let mut dst = make_partition(2);
        let ns = NamespaceId::new(1);
        let scope = KeyScopeId::new(10);
        src.put_data(ns, scope, b"acct", b"100", None, b"", NOW_MS)
            .unwrap();
        dst.put_data(
            NamespaceId::new(2),
            scope,
            b"other",
            b"1",
            None,
            b"",
            NOW_MS,
        )
        .unwrap();

        // The source's clock runs a day ahead of the target's.
        let snapshot = src.export_namespace(ns, NOW_MS + DAY_MS, None).unwrap();
        let before = dst.hlc.last();
        let result = dst.import_namespace(ns, &snapshot, &[], NOW_MS);
        assert!(result.is_err(), "the import must be refused");
        let Err(PartitionMigrationError::ClockDrift(drift)) = result else {
            panic!("refused for its stamp");
        };
        assert_eq!(drift.max_drift_us, DEFAULT_DELTA_MAX_CLOCK_DRIFT_US);
        assert_eq!(dst.hlc.last(), before);
        assert_eq!(dst.get_data(ns, scope, b"acct").unwrap(), None);

        // A cutover from that snapshot fails the same way and leaves the
        // source taking writes again.
        let opts = NamespaceMigrationOptions {
            target_hint: None,
            now_ms: NOW_MS,
            source_sealer: None,
            source_dir: None,
            target_sealer: None,
            target_seal_settings: None,
            target_dir: None,
            target_run_boundary: 1,
        };
        let result = cutover_namespace_migration(&mut src, &mut dst, ns, &snapshot, &[], &opts);
        assert!(matches!(
            result,
            Err(PartitionMigrationError::ClockDrift(_))
        ));
        assert_eq!(
            src.fence().namespace_state(ns),
            NamespaceLifecycleState::Active
        );
        assert_eq!(dst.hlc.last(), before);

        // Within the bound, or with the bound raised, the snapshot is taken.
        let mut dst = make_partition(2).with_max_clock_drift_us(2 * DAY_MS * 1_000);
        assert_eq!(dst.max_clock_drift_us(), 2 * DAY_MS * 1_000);
        dst.import_namespace(ns, &snapshot, &[], NOW_MS).unwrap();
        assert_eq!(
            dst.get_data(ns, scope, b"acct").unwrap().as_deref(),
            Some(b"100".as_slice())
        );
        let mut near = make_partition(4);
        near.put_data(ns, scope, b"acct", b"100", None, b"", NOW_MS)
            .unwrap();
        let in_bound = near.export_namespace(ns, NOW_MS + 1_000, None).unwrap();
        let mut dst = make_partition(3);
        dst.import_namespace(ns, &in_bound, &[], NOW_MS).unwrap();
    }

    #[test]
    fn namespace_partition_restart_preserves_fewer_than_ram_capacity_idempotency_entries() {
        let store = MemStore::new(&[
            TableSpec::records(DATA_TABLE, "data").filter_bits(10),
            TableSpec::records(IDX_TABLE, "idx").filter_bits(10),
            timer_table_spec(TIMER_TABLE_ID),
            idem_table_spec(IDEM_TABLE_ID),
        ]);
        let cfg = NamespacePartitionConfig {
            data_table: DATA_TABLE,
            index_table: IDX_TABLE,
            timer_wheel: TimerWheelConfig::default(),
            idem: TtlIdemConfig {
                table: IDEM_TABLE_ID,
                ram_capacity: 8,
                ttl_ms: 10_000,
                bloom_partitions: 4,
                bloom_slice_counters: 128,
            },
            initial_epoch: 1,
            hlc_node_id: 1,
        };

        let ns = NamespaceId::new(42);
        let scope = KeyScopeId::new(1);
        let mut part = NamespacePartition::new(cfg, store);
        let mut recorded = Vec::new();
        for i in 0..3u8 {
            let mut idem_key = [0u8; 32];
            idem_key[0] = i + 1;
            let reply = format!("reply-{i}").into_bytes();
            let out = part
                .put_data(
                    ns,
                    scope,
                    format!("k-{i}").as_bytes(),
                    b"v1",
                    Some(idem_key),
                    &reply,
                    1_000,
                )
                .unwrap();
            assert!(!out.duplicate);
            recorded.push((idem_key, out.lsn, reply));
        }

        // Rebuild `NamespacePartition` over the same persisted store without calling `recover` manually.
        let persisted = part.into_store();
        let mut restarted = NamespacePartition::new(cfg, persisted);

        for (i, (idem_key, orig_lsn, expected_reply)) in recorded.iter().enumerate() {
            let (store_ref, _, idem_ref) = restarted.parts_mut();
            let hit = idem_ref
                .get(store_ref, ns, *idem_key, 1_500)
                .unwrap()
                .expect("unspilled entry must survive restart");
            assert_eq!(hit.lsn, Lsn(*orig_lsn));
            assert_eq!(&hit.reply, expected_reply);

            let retry = restarted
                .put_data(
                    ns,
                    scope,
                    format!("k-{i}").as_bytes(),
                    b"overwritten-if-reexecuted",
                    Some(*idem_key),
                    b"wrong-reply",
                    1_500,
                )
                .unwrap();
            assert!(retry.duplicate);
            assert_eq!(retry.lsn, *orig_lsn);
            assert_eq!(&retry.reply, expected_reply);
            assert_eq!(
                restarted
                    .get_data(ns, scope, format!("k-{i}").as_bytes())
                    .unwrap()
                    .as_deref(),
                Some(b"v1".as_slice())
            );
        }
    }

    #[test]
    fn namespace_partition_rerecorded_spilled_key_after_restart_survives_next_spill_eviction_until_ttl()
     {
        let store = MemStore::new(&[
            TableSpec::records(DATA_TABLE, "data").filter_bits(10),
            TableSpec::records(IDX_TABLE, "idx").filter_bits(10),
            timer_table_spec(TIMER_TABLE_ID),
            idem_table_spec(IDEM_TABLE_ID),
        ]);
        let cfg = NamespacePartitionConfig {
            data_table: DATA_TABLE,
            index_table: IDX_TABLE,
            timer_wheel: TimerWheelConfig::default(),
            idem: TtlIdemConfig {
                table: IDEM_TABLE_ID,
                ram_capacity: 2,
                ttl_ms: 1_000,
                bloom_partitions: 4,
                bloom_slice_counters: 128,
            },
            initial_epoch: 1,
            hlc_node_id: 1,
        };

        let ns = NamespaceId::new(7);
        let scope = KeyScopeId::new(3);
        let mut part = NamespacePartition::new(cfg, store);
        let k_spilled = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let k3 = [0x33u8; 32];

        // Record `k_spilled`, then `k2` and `k3` (`ram_capacity == 2`), forcing `k_spilled` into spillover.
        part.put_data(ns, scope, b"a", b"v0", Some(k_spilled), b"old-reply", 100)
            .unwrap();
        part.put_data(ns, scope, b"b", b"v0", Some(k2), b"r2", 110)
            .unwrap();
        part.put_data(ns, scope, b"c", b"v0", Some(k3), b"r3", 120)
            .unwrap();
        assert_eq!(part.idem().spilled_count(), 1);

        // Restart over the persisted store.
        let persisted = part.into_store();
        let mut restarted = NamespacePartition::new(cfg, persisted);

        // After `k_spilled`'s initial TTL (100 + 1_000 = 1_100), re-record `k_spilled` at t = 1_500
        // (expires at 2_500), then insert two new keys so another spill occurs AND `k_spilled` itself
        // is evicted from the RAM ring into spillover.
        let rerecorded = restarted
            .put_data(
                ns,
                scope,
                b"a",
                b"v-new",
                Some(k_spilled),
                b"new-reply",
                1_500,
            )
            .unwrap();
        assert!(!rerecorded.duplicate);
        restarted
            .put_data(ns, scope, b"d", b"v1", Some([0x44u8; 32]), b"r4", 1_510)
            .unwrap();
        restarted
            .put_data(ns, scope, b"e", b"v1", Some([0x55u8; 32]), b"r5", 1_520)
            .unwrap();

        // `k_spilled` was evicted from RAM to spillover, and `get()` must still return the new entry
        // until its new TTL (`2_500`).
        {
            let (store_ref, _, idem_ref) = restarted.parts_mut();
            let hit = idem_ref
                .get(store_ref, ns, k_spilled, 2_400)
                .unwrap()
                .expect("re-recorded key must stay visible after post-restart eviction until TTL");
            assert!(hit.from_spillover);
            assert_eq!(hit.lsn, Lsn(rerecorded.lsn));
            assert_eq!(hit.reply, b"new-reply");
        }
        let dup = restarted
            .put_data(ns, scope, b"a", b"v-bad", Some(k_spilled), b"bad", 2_450)
            .unwrap();
        assert!(dup.duplicate);
        assert_eq!(dup.reply, b"new-reply");

        // Past `2_500`, `get()` expires cleanly to `None`.
        let (store_ref, _, idem_ref) = restarted.parts_mut();
        assert!(
            idem_ref
                .get(store_ref, ns, k_spilled, 2_600)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn export_and_repeated_migration_omit_keys_deleted_after_sealing() {
        use zr_state::prefix_index::PrefixMemTable;

        let sealer = TestSealer;
        let settings = Settings {
            block_size: 4096,
            tables: vec![TableSettings::records(DATA_TABLE.0)],
            ..Settings::default()
        };
        let ns = NamespaceId::new(343);
        let scope = KeyScopeId::new(5);

        // 1. Direct `put -> seal -> delete -> export`: deleted key yields zero chunks.
        let mut p1 = make_partition(1);
        p1.put_data(ns, scope, b"keep", b"v-keep", None, b"", 1_000)
            .unwrap();
        p1.put_data(ns, scope, b"deleted", b"v-gone", None, b"", 1_010)
            .unwrap();
        p1.put_index(ns, b"email:gone", b"deleted", None, b"", 1_015)
            .unwrap();
        p1.put_index(ns, b"email:keep", b"keep", None, b"", 1_016)
            .unwrap();
        let sealed_names = p1
            .seal_namespace_runs(ns, &settings, &sealer, None, 1)
            .unwrap();
        assert_eq!(sealed_names.len(), 1);

        p1.delete_data(ns, scope, b"deleted", None, b"", 1_020)
            .unwrap();
        assert_eq!(p1.get_data(ns, scope, b"deleted").unwrap(), None);

        let snap = p1.export_namespace(ns, 1_030, Some(&sealer)).unwrap();
        let exported_keys: Vec<(&[u8], &[u8])> = snap
            .chunks
            .iter()
            .filter_map(|c| match c {
                NamespaceSnapshotChunk::KeyScopeData { key, value, .. } => {
                    Some((key.as_slice(), value.as_slice()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(exported_keys, vec![(&b"keep"[..], &b"v-keep"[..])]);

        // Also verify `index_memtables` Delete overlay removes an older store index row.
        let mut mem_idx = PrefixMemTable::new();
        mem_idx.delete(IDX_TABLE, &encode_ns_index_key(ns, b"email:gone"));
        let (store_ref, timers_ref, idem_ref) = p1.parts_mut();
        let mem_snap = export_namespace_snapshot(
            ns,
            store_ref,
            timers_ref,
            idem_ref,
            &NamespaceExportConfig {
                data_table: Some(DATA_TABLE),
                index_table: Some(IDX_TABLE),
                sealed_runs: &[],
                sealer: Some(&sealer),
                index_memtables: &[&mem_idx],
                now_ms: 1_040,
                cutover_lsn: 100,
                hlc_ts: zr_base::HlcTimestamp::new(1_040_000, 0, 1),
            },
        )
        .unwrap();
        let idx_keys: Vec<&[u8]> = mem_snap
            .chunks
            .iter()
            .filter_map(|c| match c {
                NamespaceSnapshotChunk::SecondaryIndexEntry { key, .. } => Some(key.as_slice()),
                _ => None,
            })
            .collect();
        assert_eq!(
            idx_keys,
            vec![encode_ns_index_key(ns, b"email:keep").as_slice()]
        );

        // 2. `migrate_namespace` with target sealing, delete on target, and a second migration.
        let mut src = make_partition(10);
        let mut mid = make_partition(20);
        let mut dst = make_partition(30);
        src.put_data(ns, scope, b"k-keep", b"val-keep", None, b"", 2_000)
            .unwrap();
        src.put_data(ns, scope, b"k-erase", b"val-erase", None, b"", 2_010)
            .unwrap();

        let opts1 = NamespaceMigrationOptions {
            target_hint: Some("mid".into()),
            now_ms: 2_100,
            source_sealer: Some(&sealer),
            source_dir: None,
            target_sealer: Some(&sealer),
            target_seal_settings: Some(&settings),
            target_dir: None,
            target_run_boundary: 1,
        };
        let rep1 = migrate_namespace(&mut src, &mut mid, ns, &opts1).unwrap();
        assert_eq!(rep1.target_sealed_runs.len(), 1);
        assert_eq!(
            mid.get_data(ns, scope, b"k-erase").unwrap().as_deref(),
            Some(b"val-erase".as_slice())
        );

        // Delete `k-erase` on `mid` after `mid` sealed its imported runs, then migrate `mid -> dst`.
        mid.delete_data(ns, scope, b"k-erase", None, b"", 2_200)
            .unwrap();
        assert_eq!(mid.get_data(ns, scope, b"k-erase").unwrap(), None);

        let opts2 = NamespaceMigrationOptions {
            target_hint: Some("dst".into()),
            now_ms: 2_300,
            source_sealer: Some(&sealer),
            source_dir: None,
            target_sealer: Some(&sealer),
            target_seal_settings: Some(&settings),
            target_dir: None,
            target_run_boundary: 2,
        };
        let _rep2 = migrate_namespace(&mut mid, &mut dst, ns, &opts2).unwrap();
        assert_eq!(
            dst.get_data(ns, scope, b"k-erase").unwrap(),
            None,
            "key deleted after target sealing must not reappear on subsequent migration"
        );
        assert_eq!(
            dst.get_data(ns, scope, b"k-keep").unwrap().as_deref(),
            Some(b"val-keep".as_slice())
        );
    }

    #[test]
    fn cutover_refuses_when_wal_tail_is_truncated_past_cutover_lsn_and_preserves_writes() {
        let ns = NamespaceId::new(2_751);
        let scope = KeyScopeId::new(1);

        // Truncating up to `cutover_lsn` keeps `(cutover_lsn + 1)..` intact and succeeds.
        let mut src_ok = make_partition(1);
        let mut dst_ok = make_partition(2);
        src_ok
            .put_data(ns, scope, b"k-init", b"v0", None, b"", 1_000)
            .unwrap();
        let snap_ok = begin_namespace_migration(&mut src_ok, ns, 1_010, None).unwrap();
        src_ok
            .put_data(ns, scope, b"k-live", b"v1", None, b"", 1_020)
            .unwrap();
        src_ok.truncate_wal_tail_up_to(snap_ok.header.cutover_lsn);
        assert_eq!(src_ok.wal_tail_truncated_lsn(), snap_ok.header.cutover_lsn);
        let opts = NamespaceMigrationOptions {
            target_hint: Some("dst".into()),
            now_ms: 1_030,
            source_sealer: None,
            source_dir: None,
            target_sealer: None,
            target_seal_settings: None,
            target_dir: None,
            target_run_boundary: 1,
        };
        cutover_namespace_migration(&mut src_ok, &mut dst_ok, ns, &snap_ok, &[], &opts).unwrap();
        assert_eq!(
            dst_ok.get_data(ns, scope, b"k-live").unwrap().as_deref(),
            Some(b"v1".as_slice())
        );

        // Truncating past `cutover_lsn` drops post-export delta entries and MUST refuse cutover.
        let mut src = make_partition(1);
        let mut dst = make_partition(2);
        src.put_data(ns, scope, b"k-init", b"v0", None, b"", 1_000)
            .unwrap();
        let snap = begin_namespace_migration(&mut src, ns, 1_010, None).unwrap();
        let post_write = src
            .put_data(
                ns,
                scope,
                b"k-after-export",
                b"must-not-lose",
                None,
                b"",
                1_020,
            )
            .unwrap();
        assert!(post_write.lsn > snap.header.cutover_lsn);

        src.truncate_wal_tail_up_to(post_write.lsn);
        let err = cutover_namespace_migration(&mut src, &mut dst, ns, &snap, &[], &opts)
            .expect_err("truncation past cutover_lsn must fail cutover");
        assert!(
            matches!(
                err,
                PartitionMigrationError::WalTailGap {
                    namespace_id,
                    cutover_lsn,
                    retained_after_lsn: Some(truncated_lsn),
                } if namespace_id == ns
                    && cutover_lsn == snap.header.cutover_lsn
                    && truncated_lsn == post_write.lsn
            ),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            src.fence().namespace_state(ns),
            NamespaceLifecycleState::Active,
            "source must remain Active and retain all writes"
        );
        assert_eq!(
            src.get_data(ns, scope, b"k-after-export")
                .unwrap()
                .as_deref(),
            Some(b"must-not-lose".as_slice())
        );
        assert_eq!(dst.get_data(ns, scope, b"k-init").unwrap(), None);

        // Re-running a fresh export + cutover moves every write cleanly.
        let fresh_snap = begin_namespace_migration(&mut src, ns, 1_040, None).unwrap();
        cutover_namespace_migration(&mut src, &mut dst, ns, &fresh_snap, &[], &opts).unwrap();
        assert_eq!(
            dst.get_data(ns, scope, b"k-after-export")
                .unwrap()
                .as_deref(),
            Some(b"must-not-lose".as_slice())
        );
    }

    #[test]
    fn cutover_refuses_when_source_restarted_after_export_and_preserves_writes() {
        let ns = NamespaceId::new(2_752);
        let scope = KeyScopeId::new(1);
        let mut src = make_partition(1);
        let cfg = src.config();
        let mut dst = make_partition(2);

        src.put_data(ns, scope, b"k-init", b"v0", None, b"", 1_000)
            .unwrap();
        let snap = begin_namespace_migration(&mut src, ns, 1_010, None).unwrap();
        src.put_data(ns, scope, b"k-between", b"v-between", None, b"", 1_020)
            .unwrap();

        // Simulate a source restart over the persisted store (`wal_tail` is emptied).
        let mut restarted_src = NamespacePartition::new(cfg, src.into_store());
        restarted_src
            .put_data(ns, scope, b"k-after-restart", b"v-after", None, b"", 1_030)
            .unwrap();

        let opts = NamespaceMigrationOptions {
            target_hint: Some("dst".into()),
            now_ms: 1_040,
            source_sealer: None,
            source_dir: None,
            target_sealer: None,
            target_seal_settings: None,
            target_dir: None,
            target_run_boundary: 1,
        };
        let err = cutover_namespace_migration(&mut restarted_src, &mut dst, ns, &snap, &[], &opts)
            .expect_err("source restart between begin and cutover must fail cutover");
        assert!(
            matches!(
                err,
                PartitionMigrationError::WalTailGap {
                    namespace_id,
                    cutover_lsn,
                    retained_after_lsn: None,
                } if namespace_id == ns && cutover_lsn == snap.header.cutover_lsn
            ),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            restarted_src.fence().namespace_state(ns),
            NamespaceLifecycleState::Active
        );
        assert_eq!(
            restarted_src
                .get_data(ns, scope, b"k-between")
                .unwrap()
                .as_deref(),
            Some(b"v-between".as_slice())
        );
        assert_eq!(
            restarted_src
                .get_data(ns, scope, b"k-after-restart")
                .unwrap()
                .as_deref(),
            Some(b"v-after".as_slice())
        );
        assert_eq!(dst.get_data(ns, scope, b"k-init").unwrap(), None);

        // A fresh export from the restarted source followed by cutover succeeds without data loss.
        let fresh_snap = begin_namespace_migration(&mut restarted_src, ns, 1_050, None).unwrap();
        cutover_namespace_migration(&mut restarted_src, &mut dst, ns, &fresh_snap, &[], &opts)
            .unwrap();
        assert_eq!(
            dst.get_data(ns, scope, b"k-between").unwrap().as_deref(),
            Some(b"v-between".as_slice())
        );
        assert_eq!(
            dst.get_data(ns, scope, b"k-after-restart")
                .unwrap()
                .as_deref(),
            Some(b"v-after".as_slice())
        );
    }

    #[test]
    fn post_import_seal_and_drop_failures_prevent_dual_owners_and_support_rollback_or_finish() {
        use zr_io::{SimClock, SimDisk};

        let sealer = TestSealer;
        let settings = Settings {
            block_size: 4096,
            tables: vec![TableSettings::records(DATA_TABLE.0)],
            ..Settings::default()
        };
        let ns = NamespaceId::new(306);
        let scope_a = KeyScopeId::new(1);
        let scope_b = KeyScopeId::new(2);

        // Case 1: `migrate_namespace` fails writing target `.srun` files (disk full on 2nd scope),
        // caller rolls back onto `source` (sole Active owner), and a retry after freeing disk succeeds.
        {
            let disk = SimDisk::new(3_061, SimClock::new(0));
            let src_dir = disk.dir("src_sruns");
            let dst_dir = disk.dir("dst_sruns");

            let mut src = make_partition(1);
            let mut dst = make_partition(2);
            src.put_data(ns, scope_a, b"ka", b"va", Some([1u8; 32]), b"ra", 1_000)
                .unwrap();
            src.put_data(ns, scope_b, b"kb", b"vb", None, b"", 1_005)
                .unwrap();
            src.put_index(ns, b"idx:a", b"ka", None, b"", 1_006)
                .unwrap();
            src.schedule_timer(
                TimerRecord::new(5_000, 11, ns, b"ka".to_vec(), b"t1".to_vec()),
                1_007,
            )
            .unwrap();
            src.seal_namespace_runs(ns, &settings, &sealer, Some(&*src_dir), 1)
                .unwrap();
            assert_eq!(src_dir.list().unwrap().len(), 2);

            // Fail writing into `dst_sruns` on the second `.srun` file (`set_room(Some(0))` fails all;
            // here `set_room(Some(0))` ensures target sealing fails right after `import_namespace`!).
            disk.set_room(Some(0));

            let opts = NamespaceMigrationOptions {
                target_hint: Some("cell-b".into()),
                now_ms: 1_100,
                source_sealer: Some(&sealer),
                source_dir: Some(&*src_dir),
                target_sealer: Some(&sealer),
                target_seal_settings: Some(&settings),
                target_dir: Some(&*dst_dir),
                target_run_boundary: 2,
            };
            let err = migrate_namespace(&mut src, &mut dst, ns, &opts)
                .expect_err("target seal failure must surface PostImport");
            let PartitionMigrationError::PostImport(failure) = err else {
                panic!("expected PostImport error, got {err:?}");
            };
            assert_eq!(failure.stage, PostImportStage::TargetSeal);
            assert!(failure.drop_report.is_none());
            assert!(dst.sealed_runs().is_empty());
            assert!(dst_dir.list().unwrap().is_empty());

            // Neither partition is Active while the partial move is unresolved (no split-brain!).
            assert!(matches!(
                src.fence().namespace_state(ns),
                NamespaceLifecycleState::Frozen { .. }
            ));
            assert!(matches!(
                dst.fence().namespace_state(ns),
                NamespaceLifecycleState::Frozen { .. }
            ));

            // Undo the move: `src` becomes the sole Active owner, `dst` is Dropped and empty.
            disk.set_room(None);
            rollback_post_import_migration(&mut src, &mut dst, &failure, Some(&*dst_dir)).unwrap();
            assert_eq!(
                src.fence().namespace_state(ns),
                NamespaceLifecycleState::Active
            );
            assert!(matches!(
                dst.fence().namespace_state(ns),
                NamespaceLifecycleState::Dropped
            ));
            assert_eq!(
                src.get_data(ns, scope_a, b"ka").unwrap().as_deref(),
                Some(b"va".as_slice())
            );
            assert_eq!(
                src.get_data(ns, scope_b, b"kb").unwrap().as_deref(),
                Some(b"vb".as_slice())
            );
            assert!(
                src.put_data(ns, scope_a, b"ka2", b"va2", None, b"", 1_150)
                    .is_ok()
            );
            assert!(
                dst.put_data(ns, scope_a, b"bad", b"bad", None, b"", 1_150)
                    .is_err()
            );

            // Re-running `migrate_namespace` now succeeds cleanly onto `dst`.
            let rep = migrate_namespace(&mut src, &mut dst, ns, &opts).unwrap();
            assert_eq!(rep.target_sealed_runs.len(), 2);
            assert_eq!(
                dst.fence().namespace_state(ns),
                NamespaceLifecycleState::Active
            );
            assert!(matches!(
                src.fence().namespace_state(ns),
                NamespaceLifecycleState::Dropped
            ));
            assert_eq!(
                dst.get_data(ns, scope_a, b"ka2").unwrap().as_deref(),
                Some(b"va2".as_slice())
            );
        }

        // Case 2: `cutover_namespace_migration` fails mid-sealing (second `.srun` write fails),
        // cleans up the first `.srun`, and `finish_post_import_migration` completes forward
        // leaving `dst` as sole Active owner and `src` Dropped.
        {
            let disk = SimDisk::new(3_062, SimClock::new(0));
            let src_dir = disk.dir("src_sruns");
            let dst_dir = disk.dir("dst_sruns");

            let mut src = make_partition(10);
            let mut dst = make_partition(20);
            src.put_data(ns, scope_a, b"k1", b"v1", None, b"", 2_000)
                .unwrap();
            src.put_data(ns, scope_b, b"k2", b"v2", None, b"", 2_005)
                .unwrap();
            src.seal_namespace_runs(ns, &settings, &sealer, Some(&*src_dir), 1)
                .unwrap();

            let snap = begin_namespace_migration(&mut src, ns, 2_010, Some(&sealer)).unwrap();
            src.put_data(ns, scope_a, b"k-delta", b"v-delta", None, b"", 2_020)
                .unwrap();

            // Leave room for the first `.srun` file only so the second `.srun` write fails
            // and exercises atomic partial `.srun` cleanup.
            let one_srun_file_bytes = disk
                .read_file("src_sruns", &src.sealed_runs()[0].0)
                .unwrap()
                .len() as u64;
            disk.set_room(Some(one_srun_file_bytes + 16));

            let opts = NamespaceMigrationOptions {
                target_hint: Some("cell-b".into()),
                now_ms: 2_030,
                source_sealer: Some(&sealer),
                source_dir: Some(&*src_dir),
                target_sealer: Some(&sealer),
                target_seal_settings: Some(&settings),
                target_dir: Some(&*dst_dir),
                target_run_boundary: 3,
            };
            let err = cutover_namespace_migration(&mut src, &mut dst, ns, &snap, &[], &opts)
                .expect_err("second sealed-run write failure must fail target sealing");
            let PartitionMigrationError::PostImport(failure) = err else {
                panic!("expected PostImport error, got {err:?}");
            };
            assert_eq!(failure.stage, PostImportStage::TargetSeal);
            assert!(
                dst_dir.list().unwrap().is_empty(),
                "partially written target .srun files must be cleaned up on seal failure"
            );
            assert!(dst.sealed_runs().is_empty());
            assert!(matches!(
                src.fence().namespace_state(ns),
                NamespaceLifecycleState::Frozen { .. }
            ));
            assert!(matches!(
                dst.fence().namespace_state(ns),
                NamespaceLifecycleState::Frozen { .. }
            ));

            // Restore room and finish forward: `dst` becomes sole Active owner and `src` is Dropped.
            disk.set_room(None);
            let rep = finish_post_import_migration(&mut src, &mut dst, *failure, &opts).unwrap();
            assert_eq!(rep.target_sealed_runs.len(), 2);
            assert_eq!(dst_dir.list().unwrap().len(), 2);
            assert!(src_dir.list().unwrap().is_empty());
            assert_eq!(
                dst.fence().namespace_state(ns),
                NamespaceLifecycleState::Active
            );
            assert!(matches!(
                src.fence().namespace_state(ns),
                NamespaceLifecycleState::Dropped
            ));
            assert_eq!(
                dst.get_data(ns, scope_a, b"k-delta").unwrap().as_deref(),
                Some(b"v-delta".as_slice())
            );
        }

        // Case 3: `SourceReclaim` failure after `source` already dropped `ns`:
        // `target` is already sole Active owner, rollback refuses with `AlreadyDropped`,
        // and `finish_post_import_migration` retries source `.srun` reclamation cleanly.
        {
            let disk = SimDisk::new(3_063, SimClock::new(0));
            let src_dir = disk.dir("src_sruns");
            let mut src = make_partition(30);
            let mut dst = make_partition(40);
            src.put_data(ns, scope_a, b"kr", b"vr", None, b"", 3_000)
                .unwrap();
            src.seal_namespace_runs(ns, &settings, &sealer, Some(&*src_dir), 1)
                .unwrap();
            assert_eq!(src_dir.list().unwrap().len(), 1);

            disk.fail_next_removes_in("src_sruns", 1);
            let opts = NamespaceMigrationOptions {
                target_hint: Some("cell-b".into()),
                now_ms: 3_100,
                source_sealer: Some(&sealer),
                source_dir: Some(&*src_dir),
                target_sealer: None,
                target_seal_settings: None,
                target_dir: None,
                target_run_boundary: 1,
            };
            let err = migrate_namespace(&mut src, &mut dst, ns, &opts)
                .expect_err("source .srun unlink failure must surface PostImport(SourceReclaim)");
            let PartitionMigrationError::PostImport(failure) = err else {
                panic!("expected PostImport error, got {err:?}");
            };
            assert_eq!(failure.stage, PostImportStage::SourceReclaim);
            assert!(failure.drop_report.is_some());
            assert_eq!(
                dst.fence().namespace_state(ns),
                NamespaceLifecycleState::Active
            );
            assert!(matches!(
                src.fence().namespace_state(ns),
                NamespaceLifecycleState::Dropped
            ));
            assert!(matches!(
                rollback_post_import_migration(&mut src, &mut dst, &failure, None),
                Err(PartitionMigrationError::Lifecycle(
                    NamespaceFenceError::AlreadyDropped { namespace_id }
                )) if namespace_id == ns
            ));

            let rep = finish_post_import_migration(&mut src, &mut dst, *failure, &opts).unwrap();
            assert_eq!(rep.reclaim_report.runs_removed, 1);
            assert!(src_dir.list().unwrap().is_empty());
        }
    }
}
