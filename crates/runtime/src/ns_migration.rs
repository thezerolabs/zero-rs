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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::ops::Bound;
use std::thread;
use std::time::{Duration, Instant};

use zr_base::{HlcClock, HlcDriftError, HlcTimestamp, KeyScopeId, NamespaceId, crc32c};
use zr_cluster::{
    ClusterWriteFence, DEFAULT_DELTA_MAX_CLOCK_DRIFT_US, FenceEpochError, FencedReadOnly,
    MovedOrFrozen, NamespaceFenceError, NamespaceFenceTable, NamespaceLifecycleState,
    ReadOnlyFence, WriteFenceRefusal,
};
use zr_core::{
    Admit, App, ApplyCtx, BlobRef, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey,
    KeyRange, Lsn, PartitionId, Position, Publish, QueryCtx, ReadSet, Refusal, RefusalCode,
    SnapshotCtx, StateRead, StateStore, StoreError, TableId, TableSpec, Timer, TimerOps, TimerPlan,
    Timestamp, hash64, limits as state_limits,
};
use zr_engine::Outcome;

use crate::edge::Origin;
use crate::runtime::Handle;
use zr_io::Dir;
use zr_state::format::{FileId, Settings};
use zr_state::idem_store::{IdemHit, TtlIdemConfig, TtlIdempotencyStore};
use zr_state::ns_migration::{
    DropNamespaceReport, DroppedNamespaces, NamespaceExportConfig, NamespaceImportOptions,
    NamespaceImportReport, NamespaceMigrationError, NamespaceSnapshot, NamespaceSnapshotChunk,
    NamespaceSnapshotHeader, SealedReclaimReport, WalDeltaEntry, WalDeltaOp, decode_ns_index_key,
    drop_namespace, encode_ns_data_key, encode_ns_data_tombstone_key, encode_ns_index_key,
    export_namespace_snapshot, import_namespace_snapshot, import_namespace_snapshot_stream,
    ns_index_prefix, reclaim_dropped_sealed_runs, seal_namespace_key_scopes,
    verify_namespace_snapshot,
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
const META_NS_TAG_IMPORTING: u8 = 3;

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
    if tag != META_NS_TAG_FROZEN && tag != META_NS_TAG_DROPPED && tag != META_NS_TAG_IMPORTING {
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
    importing: &mut BTreeSet<NamespaceId>,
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
                META_NS_TAG_IMPORTING => {
                    let _ = fence.namespaces_mut().freeze_namespace(ns, lsn, hint);
                    importing.insert(ns);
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
    importing: BTreeSet<NamespaceId>,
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
        let mut importing = BTreeSet::new();
        recover_persisted_fences(
            &store,
            config.data_table,
            config.initial_epoch,
            &mut fence,
            &mut dropped,
            &mut importing,
        );
        let mut timers = DiskTimerWheel::new(config.timer_wheel);
        if initial_lsn > 0 {
            let _ = idem.recover(&store, 0);
            if timers.refresh_importing_namespaces(&store).is_ok() {
                for &ns in timers.importing_namespaces() {
                    importing.insert(ns);
                    if fence.namespaces().is_active(ns) {
                        let _ = fence
                            .namespaces_mut()
                            .freeze_namespace(ns, initial_lsn, None);
                    }
                }
            }
        }
        Self {
            fence,
            timers,
            idem,
            dropped,
            importing,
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
        let importing = &self.importing;
        let mut fired_records: Vec<(NamespaceId, u64)> = Vec::new();
        let report = self.timers.drain_due_filtered(
            &mut self.store,
            now_ms,
            clock_us_fn,
            budget,
            |ns| !importing.contains(&ns) && namespaces.can_fire_timer(ns),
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

    /// Returns `true` when `namespace_id` currently has an incomplete import
    /// and must remain invisible to reads, exports, and timer commits.
    #[inline]
    pub fn is_importing(&self, namespace_id: NamespaceId) -> bool {
        self.importing.contains(&namespace_id)
    }

    fn check_visible_read(&self, namespace_id: NamespaceId) -> Result<(), PartitionMigrationError> {
        if self.importing.contains(&namespace_id) {
            return Err(MovedOrFrozen::new(namespace_id, 0, None).into());
        }
        self.fence.check_read(namespace_id)?;
        Ok(())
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
        self.check_visible_read(namespace_id)?;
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
        self.check_visible_read(namespace_id)?;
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
        self.check_visible_read(namespace_id)?;
        Ok(self.idem.peek(&self.store, namespace_id, key_32, now_ms)?)
    }

    /// Lists live durable timers belonging to `namespace_id` (allowed even while
    /// fenced read-only). Returns an empty list while an import is in progress.
    pub fn list_timers(
        &self,
        namespace_id: NamespaceId,
        limit: usize,
    ) -> Result<Vec<TimerRecord>, PartitionMigrationError> {
        if self.importing.contains(&namespace_id) {
            return Ok(Vec::new());
        }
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
        if self.importing.contains(&namespace_id) {
            return Err(PartitionMigrationError::Migration(
                NamespaceMigrationError::ImportInProgress { namespace_id },
            ));
        }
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

        // Pre-validate snapshot integrity and timer ownership before persisting
        // `META_NS_TAG_IMPORTING` so invalid inputs leave `store.position()` untouched.
        verify_namespace_snapshot(namespace_id, &snapshot.header, &snapshot.chunks)?;
        for chunk in &snapshot.chunks[..snapshot.chunks.len() - 1] {
            if let NamespaceSnapshotChunk::DurableTimer { record } = chunk
                && let Some((_, owner)) = self.timers.lookup_owner(&self.store, record.timer_id)?
                && owner != namespace_id
            {
                return Err(NamespaceMigrationError::NamespaceMismatch {
                    expected: namespace_id,
                    found: owner,
                }
                .into());
            }
        }
        for entry in wal_delta {
            if entry.namespace_id != namespace_id {
                return Err(NamespaceMigrationError::NamespaceMismatch {
                    expected: namespace_id,
                    found: entry.namespace_id,
                }
                .into());
            }
            match &entry.op {
                WalDeltaOp::ScheduleTimer(rec) => {
                    if rec.namespace_id != namespace_id {
                        return Err(NamespaceMigrationError::NamespaceMismatch {
                            expected: namespace_id,
                            found: rec.namespace_id,
                        }
                        .into());
                    }
                    if entry.lsn > snapshot.header.cutover_lsn
                        && let Some((_, owner)) =
                            self.timers.lookup_owner(&self.store, rec.timer_id)?
                        && owner != namespace_id
                    {
                        return Err(NamespaceMigrationError::NamespaceMismatch {
                            expected: namespace_id,
                            found: owner,
                        }
                        .into());
                    }
                    let mut scratch_timer = Vec::new();
                    rec.encode_into(&mut scratch_timer)?;
                }
                WalDeltaOp::PutIndex { key, .. } | WalDeltaOp::DeleteIndex { key, .. } => {
                    match decode_ns_index_key(key) {
                        Some((kns, _)) if kns == namespace_id => {}
                        Some((kns, _)) => {
                            return Err(NamespaceMigrationError::NamespaceMismatch {
                                expected: namespace_id,
                                found: kns,
                            }
                            .into());
                        }
                        None => return Err(NamespaceMigrationError::InvalidIndexKey.into()),
                    }
                }
                WalDeltaOp::PutData { .. }
                | WalDeltaOp::DeleteData { .. }
                | WalDeltaOp::CancelTimer { .. } => {}
            }
        }

        let prev_state = self.fence.namespace_state(namespace_id);
        let mark_lsn = self.alloc_lsn();
        self.persist_ns_state_at(
            mark_lsn,
            namespace_id,
            Some((META_NS_TAG_IMPORTING, mark_lsn, None)),
        )?;
        self.importing.insert(namespace_id);
        if self.fence.namespaces().is_active(namespace_id) {
            let _ = self
                .fence
                .namespaces_mut()
                .freeze_namespace(namespace_id, mark_lsn, None);
        }

        let report = match import_namespace_snapshot(
            namespace_id,
            &snapshot.header,
            &snapshot.chunks,
            wal_delta,
            &mut self.store,
            &mut self.timers,
            &mut self.idem,
            now_ms,
        ) {
            Ok(rep) => rep,
            Err(err) => {
                // Clear `META_NS_TAG_IMPORTING` only when `zr-state` cleanly rolled
                // back and cleared its own importing marker.
                if matches!(
                    self.timers
                        .is_namespace_importing(&self.store, namespace_id),
                    Ok(false)
                ) {
                    let restore_entry = match &prev_state {
                        NamespaceLifecycleState::Active => None,
                        NamespaceLifecycleState::Frozen {
                            freeze_lsn,
                            target_hint,
                        } => Some((META_NS_TAG_FROZEN, *freeze_lsn, target_hint.as_deref())),
                        NamespaceLifecycleState::Dropped => {
                            Some((META_NS_TAG_DROPPED, mark_lsn, None))
                        }
                    };
                    let restore_lsn = self.alloc_lsn();
                    if self
                        .persist_ns_state_at(restore_lsn, namespace_id, restore_entry)
                        .is_ok()
                    {
                        self.importing.remove(&namespace_id);
                        match prev_state {
                            NamespaceLifecycleState::Active => {
                                self.fence.namespaces_mut().reactivate(namespace_id);
                            }
                            NamespaceLifecycleState::Frozen {
                                freeze_lsn,
                                target_hint,
                            } => {
                                self.fence.namespaces_mut().reactivate(namespace_id);
                                let _ = self.fence.namespaces_mut().freeze_namespace(
                                    namespace_id,
                                    freeze_lsn,
                                    target_hint,
                                );
                            }
                            NamespaceLifecycleState::Dropped => {
                                self.fence.namespaces_mut().mark_dropped_with_hint(
                                    namespace_id,
                                    mark_lsn,
                                    None,
                                );
                            }
                        }
                    }
                }
                return Err(err.into());
            }
        };
        self.logical_lsn = self
            .logical_lsn
            .max(self.store.position().0)
            .max(report.highest_lsn);
        let clear_lsn = self.alloc_lsn();
        self.persist_ns_state_at(clear_lsn, namespace_id, None)?;
        self.importing.remove(&namespace_id);
        self.fence.namespaces_mut().reactivate(namespace_id);
        self.dropped.unmark(namespace_id);
        let _ = self.hlc.observe_unbounded(now_us, stamp);
        Ok(report)
    }

    /// Streaming bounded-batch variant of [`Self::import_namespace`] that keeps
    /// `namespace_id` fenced and invisible behind `META_NS_TAG_IMPORTING` until
    /// the stream trailer verifies and delta replay finishes.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit namespace, header, chunk iterator, delta, timestamp, and import options"
    )]
    pub fn import_namespace_stream<I>(
        &mut self,
        namespace_id: NamespaceId,
        header: &NamespaceSnapshotHeader,
        chunks: I,
        wal_delta: &[WalDeltaEntry],
        now_ms: u64,
        options: NamespaceImportOptions,
    ) -> Result<NamespaceImportReport, PartitionMigrationError>
    where
        I: IntoIterator<Item = Result<NamespaceSnapshotChunk, NamespaceMigrationError>>,
    {
        self.fence.read_only_mut().check_namespace_mutation()?;
        let now_us = now_ms.saturating_mul(1_000);
        let stamp = header.hlc_ts;
        if stamp.physical_us > now_us.saturating_add(self.max_clock_drift_us) {
            return Err(PartitionMigrationError::ClockDrift(HlcDriftError {
                remote_us: stamp.physical_us,
                local_us: now_us,
                max_drift_us: self.max_clock_drift_us,
            }));
        }

        let prev_state = self.fence.namespace_state(namespace_id);
        let mark_lsn = self.alloc_lsn();
        self.persist_ns_state_at(
            mark_lsn,
            namespace_id,
            Some((META_NS_TAG_IMPORTING, mark_lsn, None)),
        )?;
        self.importing.insert(namespace_id);
        if self.fence.namespaces().is_active(namespace_id) {
            let _ = self
                .fence
                .namespaces_mut()
                .freeze_namespace(namespace_id, mark_lsn, None);
        }

        let report = match import_namespace_snapshot_stream(
            namespace_id,
            header,
            chunks,
            wal_delta,
            &mut self.store,
            &mut self.timers,
            &mut self.idem,
            now_ms,
            options,
        ) {
            Ok(rep) => rep,
            Err(err) => {
                if matches!(
                    self.timers
                        .is_namespace_importing(&self.store, namespace_id),
                    Ok(false)
                ) {
                    let restore_entry = match &prev_state {
                        NamespaceLifecycleState::Active => None,
                        NamespaceLifecycleState::Frozen {
                            freeze_lsn,
                            target_hint,
                        } => Some((META_NS_TAG_FROZEN, *freeze_lsn, target_hint.as_deref())),
                        NamespaceLifecycleState::Dropped => {
                            Some((META_NS_TAG_DROPPED, mark_lsn, None))
                        }
                    };
                    let restore_lsn = self.alloc_lsn();
                    if self
                        .persist_ns_state_at(restore_lsn, namespace_id, restore_entry)
                        .is_ok()
                    {
                        self.importing.remove(&namespace_id);
                        match prev_state {
                            NamespaceLifecycleState::Active => {
                                self.fence.namespaces_mut().reactivate(namespace_id);
                            }
                            NamespaceLifecycleState::Frozen {
                                freeze_lsn,
                                target_hint,
                            } => {
                                self.fence.namespaces_mut().reactivate(namespace_id);
                                let _ = self.fence.namespaces_mut().freeze_namespace(
                                    namespace_id,
                                    freeze_lsn,
                                    target_hint,
                                );
                            }
                            NamespaceLifecycleState::Dropped => {
                                self.fence.namespaces_mut().mark_dropped_with_hint(
                                    namespace_id,
                                    mark_lsn,
                                    None,
                                );
                            }
                        }
                    }
                }
                return Err(err.into());
            }
        };
        self.logical_lsn = self
            .logical_lsn
            .max(self.store.position().0)
            .max(report.highest_lsn);
        let clear_lsn = self.alloc_lsn();
        self.persist_ns_state_at(clear_lsn, namespace_id, None)?;
        self.importing.remove(&namespace_id);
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
        self.importing.remove(&namespace_id);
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
        self.check_visible_read(namespace_id)?;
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

// ============================================================================
// Replicated Engine & Runtime VSR Namespace Migration (`#311`)
// ============================================================================

const RUNTIME_NS_IMAGE_MAGIC: [u8; 8] = *b"ZRNSIMG1";
const RUNTIME_NS_IMAGE_VERSION: u32 = 1;

const RUNTIME_NS_SNAP_MAGIC: [u8; 8] = *b"ZRNS0001";
const RUNTIME_NS_SNAP_VERSION: u32 = 1;

const RUNTIME_NS_FACT_MAGIC: [u8; 4] = *b"ZRNF";
const RUNTIME_NS_REPLY_MAGIC: [u8; 4] = *b"ZRNR";

/// Defines how an [`App`] maps per-[`NamespaceId`] ownership onto [`Engine`](zr_engine::Engine)
/// routing keys, in-memory [`App::State`], [`App::tables`], and durable [`Timer`]s so
/// [`NamespaceMigrating`] can execute `freeze`, `export`, `import`, and `drop` as replicated
/// commands and linearizable queries of a partition's VSR group.
pub trait NamespaceStateSlice: App {
    /// Maps a command or query routing `key` (and optional `tenant`) to its owning [`NamespaceId`].
    fn namespace_for_key(&self, key: &[u8], tenant: &[u8]) -> NamespaceId;

    /// Maps a durable [`Timer`] to its owning [`NamespaceId`].
    fn namespace_for_timer(&self, timer: &Timer) -> NamespaceId {
        self.namespace_for_key(&timer.key, b"")
    }

    /// Serializes the in-memory [`App::State`] slice owned by `namespace_id` into `out`.
    fn export_namespace_state(
        &self,
        state: &Self::State,
        namespace_id: NamespaceId,
        out: &mut Vec<u8>,
    );

    /// Validates an exported `app_state` byte slice before committing a replicated
    /// `ImportNamespace` record, without mutating partition state.
    fn validate_namespace_state(
        &self,
        namespace_id: NamespaceId,
        bytes: &[u8],
    ) -> Result<(), CodecError>;

    /// Atomically installs a validated `app_state` slice for `namespace_id` into `state`.
    fn import_namespace_state(
        &self,
        state: &mut Self::State,
        namespace_id: NamespaceId,
        bytes: &[u8],
    ) -> Result<(), CodecError>;

    /// Removes all in-memory [`App::State`] entries owned by `namespace_id` from `state`.
    fn drop_namespace_state(&self, state: &mut Self::State, namespace_id: NamespaceId);

    /// Optional `(TableId, key_prefix)` prefixes owned by `namespace_id` in [`App::tables`].
    ///
    /// Every declared prefix is automatically scanned during `ExportNamespace`, written during
    /// `ImportNamespace`, and range-deleted during `DropNamespace`.
    fn namespace_table_prefixes(&self, _namespace_id: NamespaceId) -> Vec<(TableId, Vec<u8>)> {
        Vec::new()
    }
}

/// One exported `(table, key, value)` row inside a [`RuntimeNamespaceImage`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuntimeNamespaceTableRow {
    ///Owning kernel table identifier.
    pub table: TableId,
    /// Full encoded table key.
    pub key: Vec<u8>,
    /// Encoded table value bytes.
    pub value: Vec<u8>,
}

impl RuntimeNamespaceTableRow {
    /// Creates an exported table row entry.
    #[must_use]
    pub fn new(table: TableId, key: Vec<u8>, value: Vec<u8>) -> Self {
        Self { table, key, value }
    }
}

/// CRC-32C-verified per-[`NamespaceId`] state, table, and pending-timer image (`ZRNSIMG1`)
/// exported from a frozen source VSR partition and replicated onto a target VSR partition.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuntimeNamespaceImage {
    /// Migrating namespace identifier.
    pub namespace_id: NamespaceId,
    /// Source partition identifier from which the image was exported.
    pub source_partition: PartitionId,
    /// Source partition log position at which the frozen export was read.
    pub cutover_lsn: Lsn,
    /// Serialized [`App::State`] slice produced by [`NamespaceStateSlice::export_namespace_state`].
    pub app_state: Vec<u8>,
    /// Exported [`App::tables`] rows belonging to `namespace_id`.
    pub table_rows: Vec<RuntimeNamespaceTableRow>,
    /// Unfired durable [`Timer`]s belonging to `namespace_id` held at freeze time.
    pub timers: Vec<Timer>,
}

impl RuntimeNamespaceImage {
    /// Constructs a [`RuntimeNamespaceImage`].
    #[must_use]
    pub fn new(
        namespace_id: NamespaceId,
        source_partition: PartitionId,
        cutover_lsn: Lsn,
        app_state: Vec<u8>,
        table_rows: Vec<RuntimeNamespaceTableRow>,
        timers: Vec<Timer>,
    ) -> Self {
        Self {
            namespace_id,
            source_partition,
            cutover_lsn,
            app_state,
            table_rows,
            timers,
        }
    }

    /// Encodes this image into a CRC-32C-authenticated `ZRNSIMG1` envelope.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.app_state.len());
        out.extend_from_slice(&RUNTIME_NS_IMAGE_MAGIC);
        out.extend_from_slice(&RUNTIME_NS_IMAGE_VERSION.to_le_bytes());
        out.extend_from_slice(&self.namespace_id.to_be_bytes());
        out.extend_from_slice(&self.source_partition.to_le_bytes());
        out.extend_from_slice(&self.cutover_lsn.0.to_le_bytes());
        put_bytes(&mut out, &self.app_state);
        out.extend_from_slice(&(self.table_rows.len() as u32).to_le_bytes());
        for row in &self.table_rows {
            out.extend_from_slice(&row.table.0.to_le_bytes());
            put_bytes(&mut out, &row.key);
            put_bytes(&mut out, &row.value);
        }
        out.extend_from_slice(&(self.timers.len() as u32).to_le_bytes());
        for timer in &self.timers {
            encode_timer(&mut out, timer);
        }
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decodes and verifies a CRC-32C-authenticated `ZRNSIMG1` envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() < 8 + 4 + 16 + 4 + 8 + 4 + 4 + 4 + 4 {
            return Err(CodecError::new("RuntimeNamespaceImage truncated"));
        }
        if bytes[..8] != RUNTIME_NS_IMAGE_MAGIC {
            return Err(CodecError::new("RuntimeNamespaceImage magic mismatch"));
        }
        let body = &bytes[..bytes.len() - 4];
        let expected_crc = u32::from_le_bytes(
            bytes[bytes.len() - 4..]
                .try_into()
                .map_err(|_| CodecError::new("RuntimeNamespaceImage crc slice"))?,
        );
        if crc32c(body) != expected_crc {
            return Err(CodecError::new("RuntimeNamespaceImage checksum mismatch"));
        }
        let mut cur = &body[8..];
        let version = take_u32(&mut cur)?;
        if version != RUNTIME_NS_IMAGE_VERSION {
            return Err(CodecError::new(format!(
                "unsupported RuntimeNamespaceImage version {version}"
            )));
        }
        let namespace_id = take_namespace_id(&mut cur)?;
        let source_partition = take_u32(&mut cur)?;
        let cutover_lsn = Lsn(take_u64(&mut cur)?);
        let app_state = take_bytes(&mut cur)?;
        let row_count = take_u32(&mut cur)? as usize;
        let mut table_rows = Vec::with_capacity(row_count.min(4096));
        for _ in 0..row_count {
            let table = TableId(take_u16(&mut cur)?);
            let key = take_bytes(&mut cur)?;
            let value = take_bytes(&mut cur)?;
            table_rows.push(RuntimeNamespaceTableRow { table, key, value });
        }
        let timer_count = take_u32(&mut cur)? as usize;
        let mut timers = Vec::with_capacity(timer_count.min(4096));
        for _ in 0..timer_count {
            timers.push(decode_timer(&mut cur)?);
        }
        if !cur.is_empty() {
            return Err(CodecError::new("RuntimeNamespaceImage trailing bytes"));
        }
        Ok(Self {
            namespace_id,
            source_partition,
            cutover_lsn,
            app_state,
            table_rows,
            timers,
        })
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn put_opt_str(out: &mut Vec<u8>, val: Option<&str>) {
    match val {
        Some(s) => {
            out.push(1);
            put_bytes(out, s.as_bytes());
        }
        None => out.push(0),
    }
}

fn take_u8(cur: &mut &[u8]) -> Result<u8, CodecError> {
    let (&b, rest) = cur
        .split_first()
        .ok_or_else(|| CodecError::new("unexpected EOF reading u8"))?;
    *cur = rest;
    Ok(b)
}

fn take_u16(cur: &mut &[u8]) -> Result<u16, CodecError> {
    if cur.len() < 2 {
        return Err(CodecError::new("unexpected EOF reading u16"));
    }
    let v = u16::from_le_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Ok(v)
}

fn take_u32(cur: &mut &[u8]) -> Result<u32, CodecError> {
    if cur.len() < 4 {
        return Err(CodecError::new("unexpected EOF reading u32"));
    }
    let v = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(v)
}

fn take_u64(cur: &mut &[u8]) -> Result<u64, CodecError> {
    if cur.len() < 8 {
        return Err(CodecError::new("unexpected EOF reading u64"));
    }
    let v = u64::from_le_bytes([
        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
    ]);
    *cur = &cur[8..];
    Ok(v)
}

fn take_namespace_id(cur: &mut &[u8]) -> Result<NamespaceId, CodecError> {
    if cur.len() < 16 {
        return Err(CodecError::new("unexpected EOF reading NamespaceId"));
    }
    let ns = NamespaceId::from_slice(&cur[..16])
        .ok_or_else(|| CodecError::new("invalid NamespaceId slice"))?;
    *cur = &cur[16..];
    Ok(ns)
}

fn take_bytes(cur: &mut &[u8]) -> Result<Vec<u8>, CodecError> {
    let len = take_u32(cur)? as usize;
    if cur.len() < len {
        return Err(CodecError::new("unexpected EOF reading byte slice"));
    }
    let out = cur[..len].to_vec();
    *cur = &cur[len..];
    Ok(out)
}

fn take_opt_string(cur: &mut &[u8]) -> Result<Option<String>, CodecError> {
    match take_u8(cur)? {
        0 => Ok(None),
        1 => {
            let raw = take_bytes(cur)?;
            let s = std::str::from_utf8(&raw)
                .map_err(|_| CodecError::new("invalid UTF-8 in optional string"))?;
            Ok(Some(s.to_owned()))
        }
        other => Err(CodecError::new(format!("invalid option tag {other}"))),
    }
}

fn encode_timer(out: &mut Vec<u8>, timer: &Timer) {
    out.extend_from_slice(&timer.id.to_le_bytes());
    out.extend_from_slice(&timer.due.0.to_le_bytes());
    put_bytes(out, &timer.key);
    put_bytes(out, &timer.payload);
}

fn decode_timer(cur: &mut &[u8]) -> Result<Timer, CodecError> {
    let id = take_u64(cur)?;
    let due = Timestamp(take_u64(cur)?);
    let key = take_bytes(cur)?;
    let payload = take_bytes(cur)?;
    Ok(Timer::new(id, due, key, payload))
}

/// Commands accepted by a [`NamespaceMigrating`] partition state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeMigrationCommand<C> {
    /// Application command gated by the partition's replicated [`NamespaceFenceTable`].
    App(C),
    /// Internal wrapper emitted by [`App::on_timer`] when a due timer fires on an active namespace.
    TimerFired {
        /// Identifier of the due timer consumed by `Engine`.
        timer_id: u64,
        /// Inner command produced by [`App::on_timer`].
        command: C,
    },
    /// Internal wrapper emitted by [`App::on_timer`] when the inner application drops a due timer.
    TimerDropped {
        /// Identifier of the due timer consumed by `Engine`.
        timer_id: u64,
    },
    /// Replicated VSR command freezing `namespace_id` for quiesced export and cutover.
    FreezeNamespace {
        /// Target namespace to freeze.
        namespace_id: NamespaceId,
        /// Optional destination hint attached to [`MovedOrFrozen`] / [`RefusalCode::Moved`].
        target_hint: Option<String>,
    },
    /// Replicated VSR command rolling back a frozen namespace to [`NamespaceLifecycleState::Active`].
    UnfreezeNamespace {
        /// Frozen namespace to reactivate.
        namespace_id: NamespaceId,
    },
    /// Replicated VSR command atomically installing an exported [`RuntimeNamespaceImage`].
    ImportNamespace {
        /// Exported per-namespace state, table rows, and pending timers.
        image: RuntimeNamespaceImage,
    },
    /// Replicated VSR command dropping a frozen namespace and deleting its state and table rows.
    DropNamespace {
        /// Frozen namespace to drop after target import succeeds.
        namespace_id: NamespaceId,
        /// Optional destination hint retained for subsequent [`MovedOrFrozen`] refusals.
        target_hint: Option<String>,
    },
}

/// Linearizable queries accepted by a [`NamespaceMigrating`] partition state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeMigrationQuery<Q> {
    /// Application query gated by [`NamespaceFenceTable::check_read`].
    App(Q),
    /// Returns the replicated [`NamespaceLifecycleState`] of `namespace_id`.
    NamespaceStatus {
        /// Namespace to inspect.
        namespace_id: NamespaceId,
    },
    /// Exports a quiesced [`RuntimeNamespaceImage`] for a frozen `namespace_id`.
    ExportNamespace {
        /// Frozen namespace to export.
        namespace_id: NamespaceId,
    },
}

/// Replicated WAL facts committed by [`NamespaceMigrating`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeMigrationFact<F> {
    /// Inner application fact.
    App(F),
    /// Records that `Engine` consumed due timer `timer_id`.
    TimerConsumed {
        /// Fired or dropped timer identifier.
        timer_id: u64,
    },
    /// Replicated `Active -> Frozen` transition parking any unfired timers for `namespace_id`.
    NamespaceFrozen {
        /// Frozen namespace identifier.
        namespace_id: NamespaceId,
        /// Committed freeze log sequence number.
        freeze_lsn: Lsn,
        /// Optional destination cluster or endpoint hint.
        target_hint: Option<String>,
        /// Unfired durable timers parked out of `Engine` while frozen.
        held_timers: Vec<Timer>,
    },
    /// Replicated `Frozen -> Active` rollback restoring parked timers.
    NamespaceUnfrozen {
        /// Unfrozen namespace identifier.
        namespace_id: NamespaceId,
        /// Parked durable timers re-armed on rollback.
        restore_timers: Vec<Timer>,
    },
    /// Replicated atomic namespace import on the target partition.
    NamespaceImported {
        /// Validated namespace image installed at this LSN.
        image: RuntimeNamespaceImage,
    },
    /// Replicated `Frozen -> Dropped` transition on the source partition.
    NamespaceDropped {
        /// Dropped namespace identifier.
        namespace_id: NamespaceId,
        /// Committed drop log sequence number.
        drop_lsn: Lsn,
        /// Optional destination cluster or endpoint hint retained for [`MovedOrFrozen`].
        target_hint: Option<String>,
    },
}

/// Replies produced by [`NamespaceMigrating`] commands.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeMigrationReply<R> {
    /// Inner application command reply.
    App(R),
    /// Acknowledgement of an internal timer consumption record.
    TimerHandled {
        /// Consumed timer identifier.
        timer_id: u64,
    },
    /// Confirmation that `namespace_id` is durably frozen at `freeze_lsn`.
    Frozen {
        /// Frozen namespace identifier.
        namespace_id: NamespaceId,
        /// Source log sequence number at which writes and timers were frozen.
        freeze_lsn: Lsn,
        /// Destination hint recorded on the freeze entry.
        target_hint: Option<String>,
    },
    /// Confirmation that `namespace_id` returned to [`NamespaceLifecycleState::Active`].
    Unfrozen {
        /// Reactivated namespace identifier.
        namespace_id: NamespaceId,
    },
    /// Confirmation that `namespace_id` was durably imported onto the target partition.
    Imported {
        /// Imported namespace identifier.
        namespace_id: NamespaceId,
        /// Target partition LSN at which the import committed.
        import_lsn: Lsn,
        /// Number of [`App::tables`] rows installed.
        table_rows: usize,
        /// Number of durable [`Timer`]s armed on the target partition.
        timers: usize,
    },
    /// Confirmation that `namespace_id` was durably dropped from the source partition.
    Dropped {
        /// Dropped namespace identifier.
        namespace_id: NamespaceId,
        /// Source partition LSN at which the drop committed.
        drop_lsn: Lsn,
    },
}

/// Query answers produced by [`NamespaceMigrating`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeMigrationAnswer<A> {
    /// Inner application query answer.
    App(A),
    /// Returned when an application query targets a [`NamespaceLifecycleState::Dropped`] namespace.
    Moved(MovedOrFrozen),
    /// Current replicated [`NamespaceLifecycleState`] of `namespace_id`.
    Status {
        /// Inspected namespace identifier.
        namespace_id: NamespaceId,
        /// Replicated lifecycle state.
        state: NamespaceLifecycleState,
    },
    /// Quiesced per-namespace export image.
    Exported(RuntimeNamespaceImage),
    /// Lifecycle error refusing `ExportNamespace` (for example when not frozen).
    ExportRefused(NamespaceFenceError),
}

/// Command rejections produced by [`NamespaceMigrating`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeMigrationRejection<E> {
    /// Inner application rejection.
    App(E),
    /// Command refused because `namespace_id` is frozen or has moved (`RefusalCode::Moved`).
    MovedOrFrozen(MovedOrFrozen),
    /// Invalid namespace lifecycle transition.
    Fence(NamespaceFenceError),
    /// Validation failure on an `ImportNamespace` image or per-record table limit.
    InvalidImage(String),
}

impl<E> RuntimeMigrationRejection<E> {
    /// Converts a [`MovedOrFrozen`] rejection into a canonical [`Refusal`] with
    /// [`RefusalCode::Moved`] and any destination `target_hint`, returning `None` for
    /// application or lifecycle rejections.
    #[must_use]
    pub fn to_refusal(&self) -> Option<Refusal> {
        match self {
            RuntimeMigrationRejection::MovedOrFrozen(moved) => Some(moved.to_refusal()),
            RuntimeMigrationRejection::App(_)
            | RuntimeMigrationRejection::Fence(_)
            | RuntimeMigrationRejection::InvalidImage(_) => None,
        }
    }
}

/// Replicated partition state maintained by [`NamespaceMigrating`].
#[derive(Clone, Debug)]
pub struct NamespaceMigratingState<S> {
    app: S,
    fences: NamespaceFenceTable,
    active_timers: BTreeMap<u64, Timer>,
    frozen_timers: BTreeMap<NamespaceId, Vec<Timer>>,
    imported_cuts: BTreeMap<NamespaceId, (PartitionId, Lsn)>,
}

impl<S> NamespaceMigratingState<S> {
    /// Borrows the inner application's partition state.
    pub fn app(&self) -> &S {
        &self.app
    }

    /// Borrows the replicated [`NamespaceFenceTable`].
    pub fn fences(&self) -> &NamespaceFenceTable {
        &self.fences
    }

    /// Number of currently armed durable timers tracked on active namespaces.
    #[must_use]
    pub fn active_timer_count(&self) -> usize {
        self.active_timers.len()
    }

    /// Parked durable timers held for a currently frozen `namespace_id`.
    #[must_use]
    pub fn frozen_timers(&self, namespace_id: NamespaceId) -> &[Timer] {
        self.frozen_timers
            .get(&namespace_id)
            .map_or(&[], Vec::as_slice)
    }
}

struct TrackingTimerOps<'a> {
    inner: &'a mut dyn TimerOps,
    tracked: &'a mut BTreeMap<u64, Timer>,
}

impl TimerOps for TrackingTimerOps<'_> {
    fn set(&mut self, timer: Timer) {
        self.tracked.insert(timer.id, timer.clone());
        self.inner.set(timer);
    }

    fn cancel(&mut self, id: u64) -> bool {
        self.tracked.remove(&id);
        self.inner.cancel(id)
    }
}

/// [`App`] wrapper integrating [`NamespaceFenceTable`] and quiesced per-[`NamespaceId`]
/// `freeze`, `export`, `import`, and `drop` directly into [`Engine`](zr_engine::Engine) and
/// replicated VSR [`Runtime`](crate::Runtime) partition groups.
#[derive(Clone, Debug)]
pub struct NamespaceMigrating<A> {
    inner: A,
}

impl<A> NamespaceMigrating<A> {
    /// Wraps `inner` with replicated VSR namespace fencing and live migration commands.
    #[must_use]
    pub const fn new(inner: A) -> Self {
        Self { inner }
    }

    /// Borrows the wrapped application.
    pub const fn inner(&self) -> &A {
        &self.inner
    }

    /// Unwraps and returns the inner application.
    #[must_use]
    pub fn into_inner(self) -> A {
        self.inner
    }
}

impl<A: NamespaceStateSlice> NamespaceMigrating<A> {
    fn collect_namespace_tables(
        &self,
        namespace_id: NamespaceId,
        store: &dyn StateRead,
    ) -> Result<Vec<RuntimeNamespaceTableRow>, zr_core::NotLoaded> {
        let prefixes = self.inner.namespace_table_prefixes(namespace_id);
        let mut rows = Vec::new();
        for (table, prefix) in prefixes {
            let mut hi_buf = Vec::new();
            let has_hi = PrefixKey::exclusive_upper_bound(&prefix, &mut hi_buf);
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let start = match cursor.as_deref() {
                    Some(last) => Bound::Excluded(last),
                    None => Bound::Included(prefix.as_slice()),
                };
                let end = if has_hi {
                    Bound::Excluded(hi_buf.as_slice())
                } else {
                    Bound::Unbounded
                };
                let mut last_seen: Option<Vec<u8>> = None;
                let done = store.range(
                    table,
                    KeyRange::new(start, end),
                    state_limits::RANGE_RECORDS,
                    &mut |k, v| {
                        if k.starts_with(&prefix) {
                            last_seen = Some(k.to_vec());
                            rows.push(RuntimeNamespaceTableRow {
                                table,
                                key: k.to_vec(),
                                value: v.to_vec(),
                            });
                        }
                    },
                )?;
                if done {
                    break;
                }
                match last_seen {
                    Some(last) => cursor = Some(last),
                    None => break,
                }
            }
        }
        Ok(rows)
    }
}

impl<A: NamespaceStateSlice> App for NamespaceMigrating<A> {
    type Command = RuntimeMigrationCommand<A::Command>;
    type Query = RuntimeMigrationQuery<A::Query>;
    type Fact = RuntimeMigrationFact<A::Fact>;
    type Reply = RuntimeMigrationReply<A::Reply>;
    type Answer = RuntimeMigrationAnswer<A::Answer>;
    type Rejection = RuntimeMigrationRejection<A::Rejection>;
    type State = NamespaceMigratingState<A::State>;

    const TRACKS_BLOBS: bool = A::TRACKS_BLOBS;

    fn init(&self, partition: PartitionId) -> Self::State {
        NamespaceMigratingState {
            app: self.inner.init(partition),
            fences: NamespaceFenceTable::new(),
            active_timers: BTreeMap::new(),
            frozen_timers: BTreeMap::new(),
            imported_cuts: BTreeMap::new(),
        }
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        match command {
            RuntimeMigrationCommand::App(cmd) => {
                let ns = self.inner.namespace_for_key(ctx.key, ctx.tenant);
                if let Err(moved) = state.fences.check_write(ns) {
                    return Err(RuntimeMigrationRejection::MovedOrFrozen(moved));
                }
                let mut inner_facts = Vec::new();
                match self.inner.decide(&state.app, cmd, ctx, &mut inner_facts) {
                    Ok(reply) => {
                        facts.extend(inner_facts.into_iter().map(RuntimeMigrationFact::App));
                        Ok(RuntimeMigrationReply::App(reply))
                    }
                    Err(rej) => Err(RuntimeMigrationRejection::App(rej)),
                }
            }
            RuntimeMigrationCommand::TimerFired { timer_id, command } => {
                let ns = self.inner.namespace_for_key(ctx.key, ctx.tenant);
                facts.push(RuntimeMigrationFact::TimerConsumed {
                    timer_id: *timer_id,
                });
                if state.fences.is_active(ns) {
                    let mut inner_facts = Vec::new();
                    if self
                        .inner
                        .decide(&state.app, command, ctx, &mut inner_facts)
                        .is_ok()
                    {
                        facts.extend(inner_facts.into_iter().map(RuntimeMigrationFact::App));
                    }
                }
                Ok(RuntimeMigrationReply::TimerHandled {
                    timer_id: *timer_id,
                })
            }
            RuntimeMigrationCommand::TimerDropped { timer_id } => {
                facts.push(RuntimeMigrationFact::TimerConsumed {
                    timer_id: *timer_id,
                });
                Ok(RuntimeMigrationReply::TimerHandled {
                    timer_id: *timer_id,
                })
            }
            RuntimeMigrationCommand::FreezeNamespace {
                namespace_id,
                target_hint,
            } => match state.fences.state(*namespace_id) {
                NamespaceLifecycleState::Dropped => Err(RuntimeMigrationRejection::Fence(
                    NamespaceFenceError::AlreadyDropped {
                        namespace_id: *namespace_id,
                    },
                )),
                NamespaceLifecycleState::Frozen {
                    freeze_lsn,
                    target_hint: existing_hint,
                } => {
                    if &existing_hint == target_hint {
                        Ok(RuntimeMigrationReply::Frozen {
                            namespace_id: *namespace_id,
                            freeze_lsn: Lsn(freeze_lsn),
                            target_hint: existing_hint,
                        })
                    } else {
                        Err(RuntimeMigrationRejection::Fence(
                            NamespaceFenceError::AlreadyFrozen {
                                namespace_id: *namespace_id,
                                freeze_lsn,
                            },
                        ))
                    }
                }
                NamespaceLifecycleState::Active => {
                    let held_timers: Vec<Timer> = state
                        .active_timers
                        .values()
                        .filter(|t| self.inner.namespace_for_timer(t) == *namespace_id)
                        .cloned()
                        .collect();
                    facts.push(RuntimeMigrationFact::NamespaceFrozen {
                        namespace_id: *namespace_id,
                        freeze_lsn: ctx.lsn,
                        target_hint: target_hint.clone(),
                        held_timers,
                    });
                    Ok(RuntimeMigrationReply::Frozen {
                        namespace_id: *namespace_id,
                        freeze_lsn: ctx.lsn,
                        target_hint: target_hint.clone(),
                    })
                }
            },
            RuntimeMigrationCommand::UnfreezeNamespace { namespace_id } => {
                match state.fences.state(*namespace_id) {
                    NamespaceLifecycleState::Frozen { .. } => {
                        let restore_timers = state
                            .frozen_timers
                            .get(namespace_id)
                            .cloned()
                            .unwrap_or_default();
                        facts.push(RuntimeMigrationFact::NamespaceUnfrozen {
                            namespace_id: *namespace_id,
                            restore_timers,
                        });
                        Ok(RuntimeMigrationReply::Unfrozen {
                            namespace_id: *namespace_id,
                        })
                    }
                    NamespaceLifecycleState::Dropped => Err(RuntimeMigrationRejection::Fence(
                        NamespaceFenceError::AlreadyDropped {
                            namespace_id: *namespace_id,
                        },
                    )),
                    NamespaceLifecycleState::Active => Err(RuntimeMigrationRejection::Fence(
                        NamespaceFenceError::NotFrozen {
                            namespace_id: *namespace_id,
                        },
                    )),
                }
            }
            RuntimeMigrationCommand::ImportNamespace { image } => {
                let ns = image.namespace_id;
                if state.fences.is_active(ns)
                    && state.imported_cuts.get(&ns)
                        == Some(&(image.source_partition, image.cutover_lsn))
                {
                    return Ok(RuntimeMigrationReply::Imported {
                        namespace_id: ns,
                        import_lsn: ctx.lsn,
                        table_rows: image.table_rows.len(),
                        timers: image.timers.len(),
                    });
                }
                if let NamespaceLifecycleState::Frozen { freeze_lsn, .. } = state.fences.state(ns) {
                    return Err(RuntimeMigrationRejection::Fence(
                        NamespaceFenceError::AlreadyFrozen {
                            namespace_id: ns,
                            freeze_lsn,
                        },
                    ));
                }
                if image.table_rows.len() > state_limits::RECORD_ENTRIES {
                    return Err(RuntimeMigrationRejection::InvalidImage(format!(
                        "import table row count {} exceeds RECORD_ENTRIES ({})",
                        image.table_rows.len(),
                        state_limits::RECORD_ENTRIES
                    )));
                }
                let mut total_kv_bytes = 0usize;
                for row in &image.table_rows {
                    if row.key.len() > state_limits::KEY_BYTES
                        || row.value.len() > state_limits::VALUE_BYTES
                    {
                        return Err(RuntimeMigrationRejection::InvalidImage(
                            "import table row exceeds key or value size limit".into(),
                        ));
                    }
                    total_kv_bytes = total_kv_bytes
                        .saturating_add(row.key.len())
                        .saturating_add(row.value.len());
                }
                if total_kv_bytes > state_limits::RECORD_BYTES {
                    return Err(RuntimeMigrationRejection::InvalidImage(format!(
                        "import table bytes {total_kv_bytes} exceeds RECORD_BYTES ({})",
                        state_limits::RECORD_BYTES
                    )));
                }
                self.inner
                    .validate_namespace_state(ns, &image.app_state)
                    .map_err(|e| RuntimeMigrationRejection::InvalidImage(e.to_string()))?;
                facts.push(RuntimeMigrationFact::NamespaceImported {
                    image: image.clone(),
                });
                Ok(RuntimeMigrationReply::Imported {
                    namespace_id: ns,
                    import_lsn: ctx.lsn,
                    table_rows: image.table_rows.len(),
                    timers: image.timers.len(),
                })
            }
            RuntimeMigrationCommand::DropNamespace {
                namespace_id,
                target_hint,
            } => match state.fences.state(*namespace_id) {
                NamespaceLifecycleState::Dropped => Ok(RuntimeMigrationReply::Dropped {
                    namespace_id: *namespace_id,
                    drop_lsn: ctx.lsn,
                }),
                NamespaceLifecycleState::Active => Err(RuntimeMigrationRejection::Fence(
                    NamespaceFenceError::NotFrozen {
                        namespace_id: *namespace_id,
                    },
                )),
                NamespaceLifecycleState::Frozen { .. } => {
                    let prefixes = self.inner.namespace_table_prefixes(*namespace_id);
                    if prefixes.len() > state_limits::RECORD_RANGE_DELETIONS {
                        return Err(RuntimeMigrationRejection::InvalidImage(format!(
                            "drop table prefix count {} exceeds RECORD_RANGE_DELETIONS ({})",
                            prefixes.len(),
                            state_limits::RECORD_RANGE_DELETIONS
                        )));
                    }
                    facts.push(RuntimeMigrationFact::NamespaceDropped {
                        namespace_id: *namespace_id,
                        drop_lsn: ctx.lsn,
                        target_hint: target_hint.clone(),
                    });
                    Ok(RuntimeMigrationReply::Dropped {
                        namespace_id: *namespace_id,
                        drop_lsn: ctx.lsn,
                    })
                }
            },
        }
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            RuntimeMigrationFact::App(inner_fact) => {
                let mut tracking = TrackingTimerOps {
                    inner: ctx.timers,
                    tracked: &mut state.active_timers,
                };
                let mut sub_ends = Vec::new();
                {
                    let mut inner_ctx =
                        ApplyCtx::new(ctx.lsn, ctx.at, ctx.key, ctx.replay, &mut tracking)
                            .with_store(ctx.store)
                            .with_subscription_ends(&mut sub_ends);
                    self.inner.apply(&mut state.app, inner_fact, &mut inner_ctx);
                }
                for end in sub_ends {
                    match end.caller {
                        Some(caller) => {
                            ctx.end_subscriptions_for(&end.placement_key, &caller, end.refusal);
                        }
                        None => {
                            ctx.end_subscriptions(&end.placement_key, end.refusal);
                        }
                    }
                }
            }
            RuntimeMigrationFact::TimerConsumed { timer_id } => {
                state.active_timers.remove(timer_id);
            }
            RuntimeMigrationFact::NamespaceFrozen {
                namespace_id,
                freeze_lsn,
                target_hint,
                held_timers,
            } => {
                for timer in held_timers {
                    state.active_timers.remove(&timer.id);
                    let _ = ctx.timers.cancel(timer.id);
                }
                state
                    .frozen_timers
                    .insert(*namespace_id, held_timers.clone());
                let _ =
                    state
                        .fences
                        .freeze_namespace(*namespace_id, freeze_lsn.0, target_hint.clone());
            }
            RuntimeMigrationFact::NamespaceUnfrozen {
                namespace_id,
                restore_timers,
            } => {
                let _ = state.fences.unfreeze_namespace(*namespace_id);
                state.frozen_timers.remove(namespace_id);
                for timer in restore_timers {
                    state.active_timers.insert(timer.id, timer.clone());
                    ctx.timers.set(timer.clone());
                }
            }
            RuntimeMigrationFact::NamespaceImported { image } => {
                let ns = image.namespace_id;
                state.fences.reactivate(ns);
                state.frozen_timers.remove(&ns);
                self.inner.drop_namespace_state(&mut state.app, ns);
                self.inner
                    .import_namespace_state(&mut state.app, ns, &image.app_state)
                    .expect("ImportNamespace app_state validated in decide");
                for row in &image.table_rows {
                    ctx.store.put(row.table, &row.key, &row.value);
                }
                for timer in &image.timers {
                    state.active_timers.insert(timer.id, timer.clone());
                    ctx.timers.set(timer.clone());
                }
                state
                    .imported_cuts
                    .insert(ns, (image.source_partition, image.cutover_lsn));
            }
            RuntimeMigrationFact::NamespaceDropped {
                namespace_id,
                drop_lsn,
                target_hint,
            } => {
                self.inner
                    .drop_namespace_state(&mut state.app, *namespace_id);
                for (table, prefix) in self.inner.namespace_table_prefixes(*namespace_id) {
                    let mut hi_buf = Vec::new();
                    if PrefixKey::exclusive_upper_bound(&prefix, &mut hi_buf) {
                        ctx.store.delete_range(table, &prefix, &hi_buf);
                    }
                }
                state.frozen_timers.remove(namespace_id);
                state
                    .active_timers
                    .retain(|_, t| self.inner.namespace_for_timer(t) != *namespace_id);
                state
                    .fences
                    .mark_dropped_with_hint(*namespace_id, drop_lsn.0, target_hint.clone());
                state.imported_cuts.remove(namespace_id);
            }
        }
    }

    fn query(&self, state: &Self::State, query: &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer {
        match query {
            RuntimeMigrationQuery::App(q) => {
                let ns = self.inner.namespace_for_key(ctx.key, ctx.tenant);
                if let Err(moved) = state.fences.check_read(ns) {
                    return RuntimeMigrationAnswer::Moved(moved);
                }
                RuntimeMigrationAnswer::App(self.inner.query(&state.app, q, ctx))
            }
            RuntimeMigrationQuery::NamespaceStatus { namespace_id } => {
                RuntimeMigrationAnswer::Status {
                    namespace_id: *namespace_id,
                    state: state.fences.state(*namespace_id),
                }
            }
            RuntimeMigrationQuery::ExportNamespace { namespace_id } => {
                if state.fences.is_dropped(*namespace_id) {
                    return RuntimeMigrationAnswer::ExportRefused(
                        NamespaceFenceError::AlreadyDropped {
                            namespace_id: *namespace_id,
                        },
                    );
                }
                if !state.fences.is_frozen(*namespace_id) {
                    return RuntimeMigrationAnswer::ExportRefused(NamespaceFenceError::NotFrozen {
                        namespace_id: *namespace_id,
                    });
                }
                let Ok(table_rows) = self.collect_namespace_tables(*namespace_id, ctx.store) else {
                    // `ctx.store` recorded a `NotLoaded` miss; `Engine` discards this return
                    // value, loads the missing table range, and re-runs `query`.
                    return RuntimeMigrationAnswer::Status {
                        namespace_id: *namespace_id,
                        state: state.fences.state(*namespace_id),
                    };
                };
                let mut app_state = Vec::new();
                self.inner
                    .export_namespace_state(&state.app, *namespace_id, &mut app_state);
                let timers = state
                    .frozen_timers
                    .get(namespace_id)
                    .cloned()
                    .unwrap_or_default();
                RuntimeMigrationAnswer::Exported(RuntimeNamespaceImage::new(
                    *namespace_id,
                    ctx.partition,
                    ctx.lsn,
                    app_state,
                    table_rows,
                    timers,
                ))
            }
        }
    }

    fn publish(&self, key: &[u8], fact: &Self::Fact, out: &mut Publish<'_>) {
        if let RuntimeMigrationFact::App(inner) = fact {
            self.inner.publish(key, inner, out);
        }
    }

    fn on_timer(&self, state: &Self::State, timer: &Timer) -> Option<Self::Command> {
        let ns = self.inner.namespace_for_timer(timer);
        if !state.fences.is_active(ns) {
            return None;
        }
        match self.inner.on_timer(&state.app, timer) {
            Some(command) => Some(RuntimeMigrationCommand::TimerFired {
                timer_id: timer.id,
                command,
            }),
            None => Some(RuntimeMigrationCommand::TimerDropped { timer_id: timer.id }),
        }
    }

    fn route_key(&self, placement_key: &[u8]) -> Option<PartitionId> {
        self.inner.route_key(placement_key)
    }

    fn admit(
        &self,
        state: &Self::State,
        key: &[u8],
        caller: &[u8],
        after: Option<Lsn>,
        store: &dyn StateRead,
    ) -> Admit {
        let ns = self.inner.namespace_for_key(key, b"");
        if let Err(moved) = state.fences.check_read(ns) {
            return Admit::Refuse(moved.to_refusal());
        }
        self.inner.admit(&state.app, key, caller, after, store)
    }

    fn blob_refs(&self, fact: &Self::Fact, out: &mut Vec<BlobRef>) {
        if let RuntimeMigrationFact::App(inner) = fact {
            self.inner.blob_refs(inner, out);
        }
    }

    fn has_sealed_facts(&self) -> bool {
        self.inner.has_sealed_facts()
    }

    fn open_fact_bytes(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        if bytes.len() < 5 || bytes[..4] != RUNTIME_NS_FACT_MAGIC {
            return Err(CodecError::new("RuntimeMigrationFact magic mismatch"));
        }
        if bytes[4] == 0 {
            self.inner.open_fact_bytes(&bytes[5..], ctx)
        } else {
            Ok(DecodeOutcome::Value(bytes.to_vec()))
        }
    }

    fn encode_fact(&self, fact: &Self::Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&RUNTIME_NS_FACT_MAGIC);
        match fact {
            RuntimeMigrationFact::App(inner) => {
                out.push(0);
                self.inner.encode_fact(inner, ctx, out);
            }
            RuntimeMigrationFact::TimerConsumed { timer_id } => {
                out.push(1);
                out.extend_from_slice(&timer_id.to_le_bytes());
            }
            RuntimeMigrationFact::NamespaceFrozen {
                namespace_id,
                freeze_lsn,
                target_hint,
                held_timers,
            } => {
                out.push(2);
                out.extend_from_slice(&namespace_id.to_be_bytes());
                out.extend_from_slice(&freeze_lsn.0.to_le_bytes());
                put_opt_str(out, target_hint.as_deref());
                out.extend_from_slice(&(held_timers.len() as u32).to_le_bytes());
                for timer in held_timers {
                    encode_timer(out, timer);
                }
            }
            RuntimeMigrationFact::NamespaceUnfrozen {
                namespace_id,
                restore_timers,
            } => {
                out.push(3);
                out.extend_from_slice(&namespace_id.to_be_bytes());
                out.extend_from_slice(&(restore_timers.len() as u32).to_le_bytes());
                for timer in restore_timers {
                    encode_timer(out, timer);
                }
            }
            RuntimeMigrationFact::NamespaceImported { image } => {
                out.push(4);
                let encoded = image.encode();
                put_bytes(out, &encoded);
            }
            RuntimeMigrationFact::NamespaceDropped {
                namespace_id,
                drop_lsn,
                target_hint,
            } => {
                out.push(5);
                out.extend_from_slice(&namespace_id.to_be_bytes());
                out.extend_from_slice(&drop_lsn.0.to_le_bytes());
                put_opt_str(out, target_hint.as_deref());
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        if bytes.len() < 5 || bytes[..4] != RUNTIME_NS_FACT_MAGIC {
            return Err(CodecError::new("RuntimeMigrationFact magic mismatch"));
        }
        let tag = bytes[4];
        let mut cur = &bytes[5..];
        match tag {
            0 => Ok(self
                .inner
                .decode_fact(cur, ctx)?
                .map(RuntimeMigrationFact::App)),
            1 => {
                let timer_id = take_u64(&mut cur)?;
                if !cur.is_empty() {
                    return Err(CodecError::new("trailing bytes in TimerConsumed fact"));
                }
                Ok(DecodeOutcome::Value(RuntimeMigrationFact::TimerConsumed {
                    timer_id,
                }))
            }
            2 => {
                let namespace_id = take_namespace_id(&mut cur)?;
                let freeze_lsn = Lsn(take_u64(&mut cur)?);
                let target_hint = take_opt_string(&mut cur)?;
                let count = take_u32(&mut cur)? as usize;
                let mut held_timers = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    held_timers.push(decode_timer(&mut cur)?);
                }
                if !cur.is_empty() {
                    return Err(CodecError::new("trailing bytes in NamespaceFrozen fact"));
                }
                Ok(DecodeOutcome::Value(
                    RuntimeMigrationFact::NamespaceFrozen {
                        namespace_id,
                        freeze_lsn,
                        target_hint,
                        held_timers,
                    },
                ))
            }
            3 => {
                let namespace_id = take_namespace_id(&mut cur)?;
                let count = take_u32(&mut cur)? as usize;
                let mut restore_timers = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    restore_timers.push(decode_timer(&mut cur)?);
                }
                if !cur.is_empty() {
                    return Err(CodecError::new("trailing bytes in NamespaceUnfrozen fact"));
                }
                Ok(DecodeOutcome::Value(
                    RuntimeMigrationFact::NamespaceUnfrozen {
                        namespace_id,
                        restore_timers,
                    },
                ))
            }
            4 => {
                let raw = take_bytes(&mut cur)?;
                if !cur.is_empty() {
                    return Err(CodecError::new("trailing bytes in NamespaceImported fact"));
                }
                let image = RuntimeNamespaceImage::decode(&raw)?;
                Ok(DecodeOutcome::Value(
                    RuntimeMigrationFact::NamespaceImported { image },
                ))
            }
            5 => {
                let namespace_id = take_namespace_id(&mut cur)?;
                let drop_lsn = Lsn(take_u64(&mut cur)?);
                let target_hint = take_opt_string(&mut cur)?;
                if !cur.is_empty() {
                    return Err(CodecError::new("trailing bytes in NamespaceDropped fact"));
                }
                Ok(DecodeOutcome::Value(
                    RuntimeMigrationFact::NamespaceDropped {
                        namespace_id,
                        drop_lsn,
                        target_hint,
                    },
                ))
            }
            other => Err(CodecError::new(format!(
                "unknown RuntimeMigrationFact tag {other}"
            ))),
        }
    }

    fn encode_reply(&self, reply: &Self::Reply, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&RUNTIME_NS_REPLY_MAGIC);
        match reply {
            RuntimeMigrationReply::App(inner) => {
                out.push(0);
                self.inner.encode_reply(inner, ctx, out);
            }
            RuntimeMigrationReply::TimerHandled { timer_id } => {
                out.push(1);
                out.extend_from_slice(&timer_id.to_le_bytes());
            }
            RuntimeMigrationReply::Frozen {
                namespace_id,
                freeze_lsn,
                target_hint,
            } => {
                out.push(2);
                out.extend_from_slice(&namespace_id.to_be_bytes());
                out.extend_from_slice(&freeze_lsn.0.to_le_bytes());
                put_opt_str(out, target_hint.as_deref());
            }
            RuntimeMigrationReply::Unfrozen { namespace_id } => {
                out.push(3);
                out.extend_from_slice(&namespace_id.to_be_bytes());
            }
            RuntimeMigrationReply::Imported {
                namespace_id,
                import_lsn,
                table_rows,
                timers,
            } => {
                out.push(4);
                out.extend_from_slice(&namespace_id.to_be_bytes());
                out.extend_from_slice(&import_lsn.0.to_le_bytes());
                out.extend_from_slice(&(*table_rows as u32).to_le_bytes());
                out.extend_from_slice(&(*timers as u32).to_le_bytes());
            }
            RuntimeMigrationReply::Dropped {
                namespace_id,
                drop_lsn,
            } => {
                out.push(5);
                out.extend_from_slice(&namespace_id.to_be_bytes());
                out.extend_from_slice(&drop_lsn.0.to_le_bytes());
            }
        }
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        if bytes.len() < 5 || bytes[..4] != RUNTIME_NS_REPLY_MAGIC {
            return Err(CodecError::new("RuntimeMigrationReply magic mismatch"));
        }
        let tag = bytes[4];
        let mut cur = &bytes[5..];
        match tag {
            0 => Ok(self
                .inner
                .decode_reply(cur, ctx)?
                .map(RuntimeMigrationReply::App)),
            1 => {
                let timer_id = take_u64(&mut cur)?;
                Ok(DecodeOutcome::Value(RuntimeMigrationReply::TimerHandled {
                    timer_id,
                }))
            }
            2 => {
                let namespace_id = take_namespace_id(&mut cur)?;
                let freeze_lsn = Lsn(take_u64(&mut cur)?);
                let target_hint = take_opt_string(&mut cur)?;
                Ok(DecodeOutcome::Value(RuntimeMigrationReply::Frozen {
                    namespace_id,
                    freeze_lsn,
                    target_hint,
                }))
            }
            3 => {
                let namespace_id = take_namespace_id(&mut cur)?;
                Ok(DecodeOutcome::Value(RuntimeMigrationReply::Unfrozen {
                    namespace_id,
                }))
            }
            4 => {
                let namespace_id = take_namespace_id(&mut cur)?;
                let import_lsn = Lsn(take_u64(&mut cur)?);
                let table_rows = take_u32(&mut cur)? as usize;
                let timers = take_u32(&mut cur)? as usize;
                Ok(DecodeOutcome::Value(RuntimeMigrationReply::Imported {
                    namespace_id,
                    import_lsn,
                    table_rows,
                    timers,
                }))
            }
            5 => {
                let namespace_id = take_namespace_id(&mut cur)?;
                let drop_lsn = Lsn(take_u64(&mut cur)?);
                Ok(DecodeOutcome::Value(RuntimeMigrationReply::Dropped {
                    namespace_id,
                    drop_lsn,
                }))
            }
            other => Err(CodecError::new(format!(
                "unknown RuntimeMigrationReply tag {other}"
            ))),
        }
    }

    fn snapshot(&self, state: &Self::State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        let mut inner_bytes = Vec::new();
        if !self.inner.snapshot(&state.app, ctx, &mut inner_bytes) {
            out.clear();
            return false;
        }
        out.clear();
        out.extend_from_slice(&RUNTIME_NS_SNAP_MAGIC);
        out.extend_from_slice(&RUNTIME_NS_SNAP_VERSION.to_le_bytes());

        let frozen = state.fences.frozen_namespaces();
        out.extend_from_slice(&(frozen.len() as u32).to_le_bytes());
        for (ns, freeze_lsn, hint) in &frozen {
            out.extend_from_slice(&ns.to_be_bytes());
            out.extend_from_slice(&freeze_lsn.to_le_bytes());
            put_opt_str(out, hint.as_deref());
        }

        let dropped = state.fences.dropped_namespaces();
        out.extend_from_slice(&(dropped.len() as u32).to_le_bytes());
        for ns in &dropped {
            let info = state
                .fences
                .check_write(*ns)
                .err()
                .unwrap_or_else(|| MovedOrFrozen::new(*ns, 0, None));
            out.extend_from_slice(&ns.to_be_bytes());
            out.extend_from_slice(&info.freeze_lsn.to_le_bytes());
            put_opt_str(out, info.target_hint.as_deref());
        }

        out.extend_from_slice(&(state.active_timers.len() as u32).to_le_bytes());
        for timer in state.active_timers.values() {
            encode_timer(out, timer);
        }

        out.extend_from_slice(&(state.frozen_timers.len() as u32).to_le_bytes());
        for (ns, timers) in &state.frozen_timers {
            out.extend_from_slice(&ns.to_be_bytes());
            out.extend_from_slice(&(timers.len() as u32).to_le_bytes());
            for timer in timers {
                encode_timer(out, timer);
            }
        }

        out.extend_from_slice(&(state.imported_cuts.len() as u32).to_le_bytes());
        for (ns, (part, lsn)) in &state.imported_cuts {
            out.extend_from_slice(&ns.to_be_bytes());
            out.extend_from_slice(&part.to_le_bytes());
            out.extend_from_slice(&lsn.0.to_le_bytes());
        }

        put_bytes(out, &inner_bytes);
        let crc = crc32c(out);
        out.extend_from_slice(&crc.to_le_bytes());
        true
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        if bytes.len() < 8 + 4 + 20 + 4 {
            return Err(CodecError::new("NamespaceMigrating snapshot truncated"));
        }
        if bytes[..8] != RUNTIME_NS_SNAP_MAGIC {
            return Err(CodecError::new(
                "NamespaceMigrating snapshot magic mismatch",
            ));
        }
        let body = &bytes[..bytes.len() - 4];
        let expected_crc = u32::from_le_bytes(
            bytes[bytes.len() - 4..]
                .try_into()
                .map_err(|_| CodecError::new("NamespaceMigrating snapshot crc"))?,
        );
        if crc32c(body) != expected_crc {
            return Err(CodecError::new(
                "NamespaceMigrating snapshot checksum mismatch",
            ));
        }
        let mut cur = &body[8..];
        let version = take_u32(&mut cur)?;
        if version != RUNTIME_NS_SNAP_VERSION {
            return Err(CodecError::new(format!(
                "unsupported NamespaceMigrating snapshot version {version}"
            )));
        }
        let mut fences = NamespaceFenceTable::new();
        let frozen_len = take_u32(&mut cur)? as usize;
        for _ in 0..frozen_len {
            let ns = take_namespace_id(&mut cur)?;
            let freeze_lsn = take_u64(&mut cur)?;
            let hint = take_opt_string(&mut cur)?;
            let _ = fences.freeze_namespace(ns, freeze_lsn, hint);
        }
        let dropped_len = take_u32(&mut cur)? as usize;
        for _ in 0..dropped_len {
            let ns = take_namespace_id(&mut cur)?;
            let drop_lsn = take_u64(&mut cur)?;
            let hint = take_opt_string(&mut cur)?;
            fences.mark_dropped_with_hint(ns, drop_lsn, hint);
        }
        let active_len = take_u32(&mut cur)? as usize;
        let mut active_timers = BTreeMap::new();
        for _ in 0..active_len {
            let t = decode_timer(&mut cur)?;
            active_timers.insert(t.id, t);
        }
        let frozen_timers_len = take_u32(&mut cur)? as usize;
        let mut frozen_timers = BTreeMap::new();
        for _ in 0..frozen_timers_len {
            let ns = take_namespace_id(&mut cur)?;
            let count = take_u32(&mut cur)? as usize;
            let mut list = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                list.push(decode_timer(&mut cur)?);
            }
            frozen_timers.insert(ns, list);
        }
        let imported_len = take_u32(&mut cur)? as usize;
        let mut imported_cuts = BTreeMap::new();
        for _ in 0..imported_len {
            let ns = take_namespace_id(&mut cur)?;
            let part = take_u32(&mut cur)?;
            let lsn = Lsn(take_u64(&mut cur)?);
            imported_cuts.insert(ns, (part, lsn));
        }
        let inner_bytes = take_bytes(&mut cur)?;
        if !cur.is_empty() {
            return Err(CodecError::new(
                "trailing bytes in NamespaceMigrating snapshot",
            ));
        }
        let app = self.inner.restore(&inner_bytes, ctx)?;
        Ok(NamespaceMigratingState {
            app,
            fences,
            active_timers,
            frozen_timers,
            imported_cuts,
        })
    }

    fn erases<'a>(&self, fact: &'a Self::Fact) -> Option<&'a [u8]> {
        match fact {
            RuntimeMigrationFact::App(inner) => self.inner.erases(inner),
            _ => None,
        }
    }

    fn tables(&self) -> &[TableSpec] {
        self.inner.tables()
    }

    fn prefetch(&self, command: &Self::Command, key: &[u8], reads: &mut ReadSet) {
        match command {
            RuntimeMigrationCommand::App(cmd)
            | RuntimeMigrationCommand::TimerFired { command: cmd, .. } => {
                self.inner.prefetch(cmd, key, reads);
            }
            _ => {}
        }
    }

    fn prefetch_query(&self, query: &Self::Query, key: &[u8], reads: &mut ReadSet) {
        match query {
            RuntimeMigrationQuery::App(q) => self.inner.prefetch_query(q, key, reads),
            RuntimeMigrationQuery::ExportNamespace { namespace_id } => {
                for (table, prefix) in self.inner.namespace_table_prefixes(*namespace_id) {
                    let mut hi_buf = Vec::new();
                    let end = if PrefixKey::exclusive_upper_bound(&prefix, &mut hi_buf) {
                        Bound::Excluded(hi_buf.as_slice())
                    } else {
                        Bound::Unbounded
                    };
                    reads.range(table, KeyRange::new(Bound::Included(&prefix), end));
                }
            }
            RuntimeMigrationQuery::NamespaceStatus { .. } => {}
        }
    }

    fn prefetch_admit(&self, key: &[u8], caller: &[u8], reads: &mut ReadSet) {
        self.inner.prefetch_admit(key, caller, reads);
    }

    fn apply_reads(&self, fact: &Self::Fact, reads: &mut ReadSet) {
        if let RuntimeMigrationFact::App(inner) = fact {
            self.inner.apply_reads(inner, reads);
        }
    }

    fn apply_timers(&self, fact: &Self::Fact, key: &[u8], timers: &mut TimerPlan) {
        match fact {
            RuntimeMigrationFact::App(inner) => self.inner.apply_timers(inner, key, timers),
            RuntimeMigrationFact::NamespaceFrozen { held_timers, .. } => {
                for timer in held_timers {
                    timers.cancel(timer.id);
                }
            }
            RuntimeMigrationFact::NamespaceUnfrozen { restore_timers, .. } => {
                for timer in restore_timers {
                    timers.set(timer.id, timer.key.len(), timer.payload.len());
                }
            }
            RuntimeMigrationFact::NamespaceImported { image } => {
                for timer in &image.timers {
                    timers.set(timer.id, timer.key.len(), timer.payload.len());
                }
            }
            RuntimeMigrationFact::TimerConsumed { .. }
            | RuntimeMigrationFact::NamespaceDropped { .. } => {}
        }
    }
}

/// Summary of a completed replicated VSR [`migrate_runtime_namespace`] cutover.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuntimeNamespaceMigrationReport {
    /// Migrated namespace identifier.
    pub namespace_id: NamespaceId,
    /// Source VSR partition identifier.
    pub source_partition: PartitionId,
    /// Committed source LSN at which `FreezeNamespace` took effect.
    pub freeze_lsn: Lsn,
    /// Committed source LSN at which `ExportNamespace` read the quiesced image.
    pub export_lsn: Lsn,
    /// Target VSR partition identifier.
    pub target_partition: PartitionId,
    /// Committed target LSN at which `ImportNamespace` installed the image.
    pub import_lsn: Lsn,
    /// Committed source LSN at which `DropNamespace` completed cutover.
    pub drop_lsn: Lsn,
    /// Number of [`App::tables`] rows migrated onto the target VSR group.
    pub table_rows: usize,
    /// Number of unfired durable [`Timer`]s migrated onto the target VSR group.
    pub timers: usize,
}

/// Errors returned by replicated VSR runtime namespace migration helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeNamespaceMigrationError {
    /// Source or target [`Handle`] slice was empty.
    NoHandles,
    /// Timed out retrying across VSR leader elections, crashes, or message loss.
    TimedOut {
        /// Migration stage that timed out (`"freeze"`, `"export"`, `"import"`, `"drop"`, `"unfreeze"`).
        stage: &'static str,
        /// Last refusal observed before timeout, if any.
        last_refusal: Option<Refusal>,
    },
    /// Non-retryable [`Refusal`] returned by a partition (for example `ReadOnlyFence`).
    Refused {
        /// Migration stage that was refused.
        stage: &'static str,
        /// Underlying refusal.
        refusal: Refusal,
    },
    /// Invalid namespace lifecycle transition.
    Fence {
        /// Migration stage that failed a lifecycle check.
        stage: &'static str,
        /// Lifecycle error.
        error: NamespaceFenceError,
    },
    /// `ImportNamespace` or `DropNamespace` rejected the namespace image.
    InvalidImage(String),
    /// Unexpected reply or answer variant.
    Protocol(&'static str),
}

impl fmt::Display for RuntimeNamespaceMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeNamespaceMigrationError::NoHandles => {
                f.write_str("no runtime handles supplied for VSR namespace migration")
            }
            RuntimeNamespaceMigrationError::TimedOut {
                stage,
                last_refusal,
            } => write!(
                f,
                "runtime VSR namespace migration timed out at stage {stage:?} (last_refusal={last_refusal:?})"
            ),
            RuntimeNamespaceMigrationError::Refused { stage, refusal } => write!(
                f,
                "runtime VSR namespace migration refused at stage {stage:?}: {refusal}"
            ),
            RuntimeNamespaceMigrationError::Fence { stage, error } => write!(
                f,
                "runtime VSR namespace migration fence error at stage {stage:?}: {error}"
            ),
            RuntimeNamespaceMigrationError::InvalidImage(why) => {
                write!(f, "invalid runtime namespace migration image: {why}")
            }
            RuntimeNamespaceMigrationError::Protocol(why) => {
                write!(f, "unexpected runtime namespace migration outcome: {why}")
            }
        }
    }
}

impl std::error::Error for RuntimeNamespaceMigrationError {}

fn is_retryable_vsr_refusal(code: RefusalCode) -> bool {
    matches!(
        code,
        RefusalCode::NotLeader
            | RefusalCode::Overloaded
            | RefusalCode::Stopped
            | RefusalCode::ShuttingDown
            | RefusalCode::NotCaughtUp
    )
}

fn derive_migration_idem(nonce: u64, namespace_id: NamespaceId, step_tag: u64) -> IdemKey {
    let mut buf = [0u8; 33];
    buf[..8].copy_from_slice(&nonce.to_le_bytes());
    buf[8..24].copy_from_slice(&namespace_id.to_be_bytes());
    buf[24..32].copy_from_slice(&step_tag.to_le_bytes());
    buf[32] = 1;
    let lo = u128::from(hash64(&buf));
    buf[32] = 2;
    let hi = u128::from(hash64(&buf));
    IdemKey((hi << 64) | lo)
}

fn submit_replicated_migration_cmd<A: NamespaceStateSlice>(
    nodes: &[Handle<NamespaceMigrating<A>>],
    routing_key: &[u8],
    idem: IdemKey,
    make_command: impl Fn() -> RuntimeMigrationCommand<A::Command>,
    stage: &'static str,
    timeout: Duration,
) -> Result<(Position, RuntimeMigrationReply<A::Reply>), RuntimeNamespaceMigrationError> {
    if nodes.is_empty() {
        return Err(RuntimeNamespaceMigrationError::NoHandles);
    }
    let deadline = Instant::now() + timeout;
    let mut at = 0usize;
    let mut followed_hint = false;
    loop {
        let out = nodes[at]
            .command_from(
                Origin::key(routing_key.to_vec()),
                Some(idem),
                make_command(),
            )
            .wait();
        match out {
            Outcome::Accepted {
                position, reply, ..
            } => return Ok((position, reply)),
            Outcome::Rejected(RuntimeMigrationRejection::Fence(error)) => {
                return Err(RuntimeNamespaceMigrationError::Fence { stage, error });
            }
            Outcome::Rejected(RuntimeMigrationRejection::InvalidImage(why)) => {
                return Err(RuntimeNamespaceMigrationError::InvalidImage(why));
            }
            Outcome::Rejected(RuntimeMigrationRejection::MovedOrFrozen(moved)) => {
                return Err(RuntimeNamespaceMigrationError::Refused {
                    stage,
                    refusal: moved.to_refusal(),
                });
            }
            Outcome::Rejected(RuntimeMigrationRejection::App(_)) => {
                return Err(RuntimeNamespaceMigrationError::Protocol(
                    "unexpected inner App rejection for migration control command",
                ));
            }
            Outcome::Refused(refusal) if is_retryable_vsr_refusal(refusal.code) => {
                if !followed_hint
                    && refusal.code == RefusalCode::NotLeader
                    && let Some(leader) = refusal.leader
                    && usize::from(leader) < nodes.len()
                    && usize::from(leader) != at
                {
                    at = usize::from(leader);
                    followed_hint = true;
                } else {
                    at = (at + 1) % nodes.len();
                    followed_hint = false;
                }
                if Instant::now() >= deadline {
                    return Err(RuntimeNamespaceMigrationError::TimedOut {
                        stage,
                        last_refusal: Some(refusal),
                    });
                }
            }
            Outcome::Refused(refusal) => {
                return Err(RuntimeNamespaceMigrationError::Refused { stage, refusal });
            }
            Outcome::Answer { .. } => {
                return Err(RuntimeNamespaceMigrationError::Protocol(
                    "unexpected Answer outcome for migration command",
                ));
            }
            _ => {
                return Err(RuntimeNamespaceMigrationError::Protocol(
                    "unexpected Outcome variant for migration command",
                ));
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// Commits a replicated `FreezeNamespace` command across the VSR partition group in `nodes`.
pub fn freeze_runtime_namespace<A: NamespaceStateSlice>(
    nodes: &[Handle<NamespaceMigrating<A>>],
    routing_key: &[u8],
    namespace_id: NamespaceId,
    target_hint: Option<String>,
    idem: IdemKey,
    timeout: Duration,
) -> Result<(PartitionId, Lsn), RuntimeNamespaceMigrationError> {
    let (pos, reply) = submit_replicated_migration_cmd(
        nodes,
        routing_key,
        idem,
        || RuntimeMigrationCommand::FreezeNamespace {
            namespace_id,
            target_hint: target_hint.clone(),
        },
        "freeze",
        timeout,
    )?;
    match reply {
        RuntimeMigrationReply::Frozen { freeze_lsn, .. } => Ok((pos.partition, freeze_lsn)),
        _ => Err(RuntimeNamespaceMigrationError::Protocol(
            "expected Frozen reply",
        )),
    }
}

/// Commits a replicated `UnfreezeNamespace` rollback command across the VSR partition group in `nodes`.
pub fn unfreeze_runtime_namespace<A: NamespaceStateSlice>(
    nodes: &[Handle<NamespaceMigrating<A>>],
    routing_key: &[u8],
    namespace_id: NamespaceId,
    idem: IdemKey,
    timeout: Duration,
) -> Result<PartitionId, RuntimeNamespaceMigrationError> {
    let (pos, reply) = submit_replicated_migration_cmd(
        nodes,
        routing_key,
        idem,
        || RuntimeMigrationCommand::UnfreezeNamespace { namespace_id },
        "unfreeze",
        timeout,
    )?;
    match reply {
        RuntimeMigrationReply::Unfrozen { .. } => Ok(pos.partition),
        _ => Err(RuntimeNamespaceMigrationError::Protocol(
            "expected Unfrozen reply",
        )),
    }
}

/// Reads a linearizable [`RuntimeNamespaceImage`] at or after `(source_partition, min_lsn)`
/// from a frozen VSR partition group in `nodes`.
pub fn export_runtime_namespace<A: NamespaceStateSlice>(
    nodes: &[Handle<NamespaceMigrating<A>>],
    routing_key: &[u8],
    namespace_id: NamespaceId,
    source_partition: PartitionId,
    min_lsn: Lsn,
    timeout: Duration,
) -> Result<RuntimeNamespaceImage, RuntimeNamespaceMigrationError> {
    if nodes.is_empty() {
        return Err(RuntimeNamespaceMigrationError::NoHandles);
    }
    let deadline = Instant::now() + timeout;
    let mut at = 0usize;
    let mut followed_hint = false;
    let after = Position {
        partition: source_partition,
        lsn: min_lsn,
    };
    loop {
        let out = nodes[at]
            .query_after(
                routing_key.to_vec(),
                after,
                RuntimeMigrationQuery::ExportNamespace { namespace_id },
            )
            .wait();
        match out {
            Outcome::Answer {
                answer: RuntimeMigrationAnswer::Exported(image),
                ..
            } => return Ok(image),
            Outcome::Answer {
                answer: RuntimeMigrationAnswer::ExportRefused(error),
                ..
            } => {
                return Err(RuntimeNamespaceMigrationError::Fence {
                    stage: "export",
                    error,
                });
            }
            Outcome::Answer { .. } => {
                return Err(RuntimeNamespaceMigrationError::Protocol(
                    "expected Exported answer",
                ));
            }
            Outcome::Refused(refusal)
                if is_retryable_vsr_refusal(refusal.code)
                    || refusal.code == RefusalCode::BadMessage =>
            {
                // Note: `query_after` returns `BadMessage` ("no such position") on a newly
                // promoted primary whose engine is still catching up to `min_lsn`.
                if !followed_hint
                    && refusal.code == RefusalCode::NotLeader
                    && let Some(leader) = refusal.leader
                    && usize::from(leader) < nodes.len()
                    && usize::from(leader) != at
                {
                    at = usize::from(leader);
                    followed_hint = true;
                } else {
                    at = (at + 1) % nodes.len();
                    followed_hint = false;
                }
                if Instant::now() >= deadline {
                    return Err(RuntimeNamespaceMigrationError::TimedOut {
                        stage: "export",
                        last_refusal: Some(refusal),
                    });
                }
            }
            Outcome::Refused(refusal) => {
                return Err(RuntimeNamespaceMigrationError::Refused {
                    stage: "export",
                    refusal,
                });
            }
            Outcome::Accepted { .. } | Outcome::Rejected(_) => {
                return Err(RuntimeNamespaceMigrationError::Protocol(
                    "unexpected command outcome for export query",
                ));
            }
            _ => {
                return Err(RuntimeNamespaceMigrationError::Protocol(
                    "unexpected Outcome variant for export query",
                ));
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// Commits a replicated `ImportNamespace` command installing `image` onto the target VSR group.
pub fn import_runtime_namespace<A: NamespaceStateSlice>(
    nodes: &[Handle<NamespaceMigrating<A>>],
    routing_key: &[u8],
    image: RuntimeNamespaceImage,
    idem: IdemKey,
    timeout: Duration,
) -> Result<(PartitionId, Lsn), RuntimeNamespaceMigrationError> {
    let (pos, reply) = submit_replicated_migration_cmd(
        nodes,
        routing_key,
        idem,
        || RuntimeMigrationCommand::ImportNamespace {
            image: image.clone(),
        },
        "import",
        timeout,
    )?;
    match reply {
        RuntimeMigrationReply::Imported { import_lsn, .. } => Ok((pos.partition, import_lsn)),
        _ => Err(RuntimeNamespaceMigrationError::Protocol(
            "expected Imported reply",
        )),
    }
}

/// Commits a replicated `DropNamespace` command on the source VSR group after target import.
pub fn drop_runtime_namespace<A: NamespaceStateSlice>(
    nodes: &[Handle<NamespaceMigrating<A>>],
    routing_key: &[u8],
    namespace_id: NamespaceId,
    target_hint: Option<String>,
    idem: IdemKey,
    timeout: Duration,
) -> Result<(PartitionId, Lsn), RuntimeNamespaceMigrationError> {
    let (pos, reply) = submit_replicated_migration_cmd(
        nodes,
        routing_key,
        idem,
        || RuntimeMigrationCommand::DropNamespace {
            namespace_id,
            target_hint: target_hint.clone(),
        },
        "drop",
        timeout,
    )?;
    match reply {
        RuntimeMigrationReply::Dropped { drop_lsn, .. } => Ok((pos.partition, drop_lsn)),
        _ => Err(RuntimeNamespaceMigrationError::Protocol(
            "expected Dropped reply",
        )),
    }
}

/// Executes a complete fault-tolerant per-[`NamespaceId`] live migration between two VSR
/// [`Runtime`](crate::Runtime) partition groups (`FreezeNamespace` on source -> linearizable
/// `ExportNamespace` -> `ImportNamespace` on target -> `DropNamespace` on source), using
/// deterministic [`IdemKey`]s and retrying automatically across crashes, leader failovers, and
/// message loss.
pub fn migrate_runtime_namespace<A: NamespaceStateSlice>(
    source_nodes: &[Handle<NamespaceMigrating<A>>],
    target_nodes: &[Handle<NamespaceMigrating<A>>],
    routing_key: &[u8],
    namespace_id: NamespaceId,
    target_hint: Option<String>,
    migration_nonce: u64,
    timeout: Duration,
) -> Result<RuntimeNamespaceMigrationReport, RuntimeNamespaceMigrationError> {
    let freeze_idem = derive_migration_idem(migration_nonce, namespace_id, 1);
    let import_idem = derive_migration_idem(migration_nonce, namespace_id, 2);
    let drop_idem = derive_migration_idem(migration_nonce, namespace_id, 3);

    let (source_partition, freeze_lsn) = freeze_runtime_namespace(
        source_nodes,
        routing_key,
        namespace_id,
        target_hint.clone(),
        freeze_idem,
        timeout,
    )?;

    let image = export_runtime_namespace(
        source_nodes,
        routing_key,
        namespace_id,
        source_partition,
        freeze_lsn,
        timeout,
    )?;
    let export_lsn = image.cutover_lsn;
    let table_rows = image.table_rows.len();
    let timers = image.timers.len();

    // Round-trip through the CRC-32C `ZRNSIMG1` wire envelope before crossing VSR groups.
    let wire_bytes = image.encode();
    let verified_image = RuntimeNamespaceImage::decode(&wire_bytes)
        .map_err(|e| RuntimeNamespaceMigrationError::InvalidImage(e.to_string()))?;

    let (target_partition, import_lsn) = import_runtime_namespace(
        target_nodes,
        routing_key,
        verified_image,
        import_idem,
        timeout,
    )?;

    let (_drop_part, drop_lsn) = drop_runtime_namespace(
        source_nodes,
        routing_key,
        namespace_id,
        target_hint,
        drop_idem,
        timeout,
    )?;

    Ok(RuntimeNamespaceMigrationReport {
        namespace_id,
        source_partition,
        freeze_lsn,
        export_lsn,
        target_partition,
        import_lsn,
        drop_lsn,
        table_rows,
        timers,
    })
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
                ..TtlIdemConfig::default()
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
                ..TtlIdemConfig::default()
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

    #[test]
    fn compact_dropped_sealed_runs_handles_partial_remove_open_exists_and_sync_faults() {
        use std::sync::{Arc, Mutex};
        use zr_io::{DirLock, File, Pending};

        #[derive(Default)]
        struct FaultState {
            files: BTreeMap<String, Vec<u8>>,
            fail_exists: Option<String>,
            fail_open: Option<String>,
            fail_remove: Option<String>,
            fail_sync: bool,
            syncs: usize,
        }

        struct FaultDir(Arc<Mutex<FaultState>>);
        struct FaultFile(u64);

        impl File for FaultFile {
            fn len(&self) -> io::Result<u64> {
                Ok(self.0)
            }
            fn read_at(&self, _: u64, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn sync(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn set_len(&mut self, _: u64) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn begin_write_sync(&mut self, _: u64, _: zr_io::IoBuf) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
                None
            }
            fn wait_write_sync(&mut self, _: Duration) {}
            fn write_unit(&self) -> usize {
                1
            }
        }

        impl Dir for FaultDir {
            fn list(&self) -> io::Result<Vec<String>> {
                Ok(self.0.lock().unwrap().files.keys().cloned().collect())
            }
            fn exists(&self, name: &str) -> io::Result<bool> {
                let st = self.0.lock().unwrap();
                if st.fail_exists.as_deref() == Some(name) {
                    return Err(io::Error::other("exists fault"));
                }
                Ok(st.files.contains_key(name))
            }
            fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
                let st = self.0.lock().unwrap();
                if st.fail_open.as_deref() == Some(name) {
                    return Err(io::Error::other("open fault"));
                }
                let data = st
                    .files
                    .get(name)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                Ok(Box::new(FaultFile(data.len() as u64)))
            }
            fn create(&self, _: &str) -> io::Result<Box<dyn File>> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn remove(&self, name: &str) -> io::Result<()> {
                let mut st = self.0.lock().unwrap();
                if st.fail_remove.as_deref() == Some(name) {
                    return Err(io::Error::other("remove fault"));
                }
                st.files
                    .remove(name)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                Ok(())
            }
            fn rename(&self, _: &str, _: &str) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn sync(&self) -> io::Result<()> {
                let mut st = self.0.lock().unwrap();
                st.syncs += 1;
                if st.fail_sync {
                    return Err(io::Error::other("sync fault"));
                }
                Ok(())
            }
            fn begin_sync(&self) -> Box<dyn Pending> {
                Box::new(zr_io::Ready(Some(self.sync())))
            }
            fn subdir(&self, _: &str) -> io::Result<Arc<dyn Dir>> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn begin_prepare(&self, _: &str, _: u64) -> Box<dyn Pending> {
                Box::new(zr_io::Ready(Some(Err(io::Error::from(
                    io::ErrorKind::Unsupported,
                )))))
            }
            fn lock(&self, _: &str) -> io::Result<Option<DirLock>> {
                Ok(None)
            }
            fn lock_anywhere(&self, _: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
                Ok((None, None))
            }
            fn write_unit(&self) -> usize {
                1
            }
        }

        let dummy_img = |id: u64, ns: NamespaceId, size: usize| SealedRunImage {
            id: FileId::new(id, 0, 0).unwrap(),
            scope: BlockScope::new(ns, KeyScopeId::new(1)),
            plain_block_size: 4096,
            parity: zr_state::format::Parity::OneInSixteen,
            total_blocks: 1,
            header: zr_state::sealed_block::BlockSealHeader::new(ns, KeyScopeId::new(1), 1, 1),
            bytes: vec![0u8; size],
        };

        let make_part = || {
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
                idem: TtlIdemConfig::default(),
                initial_epoch: 1,
                hlc_node_id: 1,
            };
            NamespacePartition::new(cfg, store)
        };

        let ns_keep = NamespaceId::new(1);
        let ns_drop = NamespaceId::new(2);

        // Partial remove failure + retry
        let mut part = make_part();
        part.register_sealed_run("keep.srun".into(), dummy_img(1, ns_keep, 16))
            .unwrap();
        part.register_sealed_run("drop1.srun".into(), dummy_img(2, ns_drop, 24))
            .unwrap();
        part.register_sealed_run("drop2.srun".into(), dummy_img(3, ns_drop, 32))
            .unwrap();
        part.drop_namespace(ns_drop, None).unwrap();

        let state = Arc::new(Mutex::new(FaultState::default()));
        {
            let mut st = state.lock().unwrap();
            st.files.insert("keep.srun".into(), vec![0u8; 16]);
            st.files.insert("drop1.srun".into(), vec![0u8; 24]);
            st.files.insert("drop2.srun".into(), vec![0u8; 32]);
            st.fail_remove = Some("drop2.srun".into());
        }
        let dir = FaultDir(Arc::clone(&state));
        assert!(part.compact_dropped_sealed_runs(Some(&dir)).is_err());
        assert_eq!(state.lock().unwrap().syncs, 1);
        assert_eq!(
            part.sealed_runs()
                .iter()
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>(),
            vec!["keep.srun", "drop2.srun"]
        );

        state.lock().unwrap().fail_remove = None;
        let rep = part.compact_dropped_sealed_runs(Some(&dir)).unwrap();
        assert_eq!(rep.runs_removed, 1);
        assert_eq!(rep.runs_kept, 1);
        assert_eq!(part.sealed_runs().len(), 1);
        assert_eq!(part.sealed_runs()[0].0, "keep.srun");

        // Final sync failure
        let mut part2 = make_part();
        part2
            .register_sealed_run("d.srun".into(), dummy_img(4, ns_drop, 20))
            .unwrap();
        part2
            .register_sealed_run("k.srun".into(), dummy_img(5, ns_keep, 20))
            .unwrap();
        part2.drop_namespace(ns_drop, None).unwrap();
        let state2 = Arc::new(Mutex::new(FaultState::default()));
        {
            let mut st = state2.lock().unwrap();
            st.files.insert("d.srun".into(), vec![0u8; 20]);
            st.files.insert("k.srun".into(), vec![0u8; 20]);
            st.fail_sync = true;
        }
        let dir2 = FaultDir(Arc::clone(&state2));
        assert!(part2.compact_dropped_sealed_runs(Some(&dir2)).is_err());
        assert_eq!(state2.lock().unwrap().syncs, 1);
        assert_eq!(part2.sealed_runs().len(), 1);
        assert_eq!(part2.sealed_runs()[0].0, "k.srun");

        // Open / exists failure
        for fail_open in [true, false] {
            let mut part3 = make_part();
            part3
                .register_sealed_run("d1.srun".into(), dummy_img(6, ns_drop, 12))
                .unwrap();
            part3
                .register_sealed_run("d2.srun".into(), dummy_img(7, ns_drop, 18))
                .unwrap();
            part3.drop_namespace(ns_drop, None).unwrap();
            let state3 = Arc::new(Mutex::new(FaultState::default()));
            {
                let mut st = state3.lock().unwrap();
                st.files.insert("d1.srun".into(), vec![0u8; 12]);
                st.files.insert("d2.srun".into(), vec![0u8; 18]);
                if fail_open {
                    st.fail_open = Some("d2.srun".into());
                } else {
                    st.fail_exists = Some("d2.srun".into());
                }
            }
            let dir3 = FaultDir(Arc::clone(&state3));
            assert!(part3.compact_dropped_sealed_runs(Some(&dir3)).is_err());
            assert_eq!(state3.lock().unwrap().syncs, 1);
            assert_eq!(part3.sealed_runs().len(), 1);
            assert_eq!(part3.sealed_runs()[0].0, "d2.srun");
        }
    }
}
