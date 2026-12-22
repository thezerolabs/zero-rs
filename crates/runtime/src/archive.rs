//! Per-partition runtime archive follower, quota policy, peer repair, and
//! periodic scrub scheduler.
//!
//! [`PartitionArchive`] drives [`zr_archive::Archive`] off the partition's
//! command thread so archiving adds zero allocations or wakes to command
//! execution. It enforces:
//!
//! - **Durable-commit gating:** committed records are archived strictly at or
//!   below the durable majority commit point (`durable_commit`), never past it
//!   under memory acknowledgements.
//! - **Log truncation floor:** [`PartitionArchive::log_floor`] tracks the last
//!   closed archive segment's `last_lsn`, and
//!   [`PartitionArchive::clamp_release_before`] keeps log truncation from
//!   releasing any record that is not yet in a closed segment.
//! - **Local quota & role policy:** below 80% of `archive_local_max` health is
//!   [`ArchiveFollowerHealth::Healthy`]; at 80% it is
//!   [`ArchiveFollowerHealth::Degraded`] with cause [`ARCHIVE_CAUSE`]
//!   (`"archive"`); at 95% it is [`ArchiveFollowerHealth::Full`]. A
//!   [`ArchiveRole::Primary`] at 95% refuses new commands with
//!   `RefusalCode::Overloaded` (cause `"archive"`), while an
//!   [`ArchiveRole::Backup`] reports its own health and holds its log without
//!   triggering primary refusal. Neither role triggers an automatic primary
//!   step-down; [`PartitionArchive::is_archive_full_for_leader_pref`] exposes
//!   the full-archive mark so leader preference ranks full-archive nodes last.
//! - **Second-copy verification & eviction:** closed segments leave local disk
//!   only after read-back digest verification against a [`SecondCopy`] and
//!   durable manifest persistence.
//! - **Peer repair & 7-day scrub:** periodic verification scrubs detect
//!   damaged segments and unfilled gap spans, fetch replacements in bounded
//!   chunks over peer tags [`Body::ARCHIVE_SEG_REQUEST_TAG`] (control class)
//!   and [`Body::ARCHIVE_SEG_REPLY_TAG`] (bulk class), fall back across peers
//!   on unknown-tag/missing/corrupt replies, and fall back to [`SecondCopy`]
//!   when peers are exhausted.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use zr_archive::{
    Archive, ArchiveError, ArchiveHead, ArchiveHealth, ArchiveQuota, DamageKind, Digest,
    GENESIS_DIGEST, MIN_SEGMENT_LEN, SecondCopy, SecondCopyKey, SegmentMeta, VerifyReport,
};
pub use zr_archive::{ArchiveConfig, CutPolicy};
use zr_cluster::{Body, Message};
use zr_core::{LogError, LogReader, Lsn, PartitionId, Refusal, Timestamp};
use zr_io::Dir;

/// Cause label reported in degraded/full archive health entries and
/// `Overloaded` command refusals.
pub const ARCHIVE_CAUSE: &str = "archive";

/// Default interval between full archive verification scrubs (7 days).
pub const DEFAULT_ARCHIVE_SCRUB_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Default chunk payload size requested per peer archive segment reply (1 MiB,
/// well below the peer link frame and bulk queue bounds).
pub const DEFAULT_ARCHIVE_CHUNK_BYTES: u32 = 1024 * 1024;

/// Maximum chunk payload size accepted in [`ArchiveFollowerConfig::peer_chunk_bytes`]
/// (2 MiB, keeping every reply under default link frame limits).
pub const MAX_ARCHIVE_CHUNK_BYTES: u32 = 2 * 1024 * 1024;

/// Default maximum closed segment size accepted from an untrusted peer repair
/// reply (256 MiB).
pub const MAX_REPAIR_SEGMENT_BYTES: u64 = 256 * 1024 * 1024;

/// Builds a [`Refusal`] with `RefusalCode::Overloaded` and cause [`ARCHIVE_CAUSE`].
pub fn archive_overloaded_refusal(retry_after_ms: u32) -> Refusal {
    let mut refusal = Refusal::overloaded(retry_after_ms);
    refusal.detail = ARCHIVE_CAUSE.to_owned();
    refusal
}

/// Role of the local replica hosting a [`PartitionArchive`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ArchiveRole {
    /// Current primary replica of the partition.
    Primary,
    /// Backup or learner replica of the partition.
    Backup,
}

/// Peer-envelope metadata stamped onto outgoing archive repair requests and
/// replies.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArchivePeerContext {
    /// Cluster identifier.
    pub cluster_id: u64,
    /// Local replica node number.
    pub local_node: u16,
    /// Current membership epoch.
    pub epoch: u32,
    /// Local replica stint in `epoch`.
    pub stint: u64,
    /// Current consensus view.
    pub view: u64,
}

/// Configuration for a partition's runtime [`PartitionArchive`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArchiveFollowerConfig {
    /// Underlying immutable archive configuration (partition, incarnation,
    /// deterministic cut policy, and `archive_local_max`).
    pub archive: ArchiveConfig,
    /// Initial replica role (`Primary` or `Backup`).
    pub role: ArchiveRole,
    /// Interval between full verification scrubs (default: 7 days).
    pub scrub_interval: Duration,
    /// Chunk size requested per `ArchiveSegRequest` (default: 1 MiB).
    pub peer_chunk_bytes: u32,
    /// Upper bound on total segment size accepted from a peer repair reply
    /// (default: 256 MiB).
    pub max_repair_segment_bytes: u64,
    /// When `true`, [`PartitionArchive::maintain_second_copy`] evicts the
    /// oldest remote-verified local segments whenever usage reaches 80% until
    /// usage returns below 80%.
    pub auto_evict_below_degraded: bool,
    /// When `true`, automatic periodic background scrubs verify evicted
    /// remote-only objects against `SecondCopy` in addition to the manifest
    /// page chain and local `.zra` files (default: `false`, so 7-day periodic
    /// scrubs verify local segments and the full `mpage-*.zrm` chain without
    /// re-downloading evicted remote history; explicit on-demand
    /// `Runtime::archive_scrub_now` still verifies `SecondCopy` when present).
    pub scrub_remote: bool,
}

impl ArchiveFollowerConfig {
    /// Builds a configuration with default 7-day scrub interval, 1 MiB peer
    /// chunk size, 256 MiB repair segment cap, automatic eviction at 80%, and
    /// local-only periodic scrubs (`scrub_remote = false`).
    pub fn new(archive: ArchiveConfig, role: ArchiveRole) -> Self {
        ArchiveFollowerConfig {
            archive,
            role,
            scrub_interval: DEFAULT_ARCHIVE_SCRUB_INTERVAL,
            peer_chunk_bytes: DEFAULT_ARCHIVE_CHUNK_BYTES,
            max_repair_segment_bytes: MAX_REPAIR_SEGMENT_BYTES,
            auto_evict_below_degraded: true,
            scrub_remote: false,
        }
    }

    /// Overrides the periodic verification scrub interval.
    pub fn with_scrub_interval(mut self, interval: Duration) -> Self {
        self.scrub_interval = interval;
        self
    }

    /// Overrides the chunk size requested per peer archive segment transfer.
    pub fn with_peer_chunk_bytes(mut self, bytes: u32) -> Self {
        self.peer_chunk_bytes = bytes;
        self
    }

    /// Overrides the maximum closed segment size accepted from peer replies.
    pub fn with_max_repair_segment_bytes(mut self, bytes: u64) -> Self {
        self.max_repair_segment_bytes = bytes;
        self
    }

    /// Sets whether [`PartitionArchive::maintain_second_copy`] automatically
    /// evicts oldest verified-remote segments while health is degraded or full.
    pub fn with_auto_evict_below_degraded(mut self, enable: bool) -> Self {
        self.auto_evict_below_degraded = enable;
        self
    }

    /// Sets whether automatic periodic background scrubs download and verify
    /// evicted remote-only segments from `SecondCopy` (default: `false`).
    pub fn with_scrub_remote(mut self, enable: bool) -> Self {
        self.scrub_remote = enable;
        self
    }

    /// Validates every configuration field before opening the archive.
    pub fn validate(&self) -> Result<(), ArchiveError> {
        self.archive.validate()?;
        if self.scrub_interval.is_zero() {
            return Err(ArchiveError::Config(
                "archive scrub_interval must be non-zero".into(),
            ));
        }
        if self.peer_chunk_bytes == 0 || self.peer_chunk_bytes > MAX_ARCHIVE_CHUNK_BYTES {
            return Err(ArchiveError::Config(format!(
                "archive peer_chunk_bytes ({}) must be in 1..={MAX_ARCHIVE_CHUNK_BYTES}",
                self.peer_chunk_bytes
            )));
        }
        if self.max_repair_segment_bytes < MIN_SEGMENT_LEN as u64 {
            return Err(ArchiveError::Config(format!(
                "archive max_repair_segment_bytes ({}) must be at least {MIN_SEGMENT_LEN}",
                self.max_repair_segment_bytes
            )));
        }
        Ok(())
    }
}

/// Health state of a partition's runtime archive follower.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArchiveFollowerHealth {
    /// Local archive usage is strictly below 80% of `archive_local_max` and
    /// no I/O error has latched the archive stopped.
    Healthy,
    /// Local archive usage is in `[80%, 95%)` of `archive_local_max`.
    Degraded {
        /// Health cause label (`"archive"`).
        cause: &'static str,
        /// Current local quota snapshot.
        quota: ArchiveQuota,
    },
    /// Local archive usage is at least 95% of `archive_local_max`.
    Full {
        /// Health cause label (`"archive"`).
        cause: &'static str,
        /// Current local quota snapshot.
        quota: ArchiveQuota,
    },
    /// Archiving or background segment repair is stalled (for example, a
    /// non-transient log reader error or pending gap/segment repairs that
    /// remained unhealed after exhausting candidate peers and any configured
    /// second copy).
    Stalled {
        /// Health cause label (`"archive"`).
        cause: &'static str,
        /// Human-readable stall description.
        reason: String,
    },
    /// An unrecoverable write, sync, rename, or remove failure latched the
    /// archive stopped.
    Stopped {
        /// Health cause label (`"archive"`).
        cause: &'static str,
        /// Latched failure reason.
        reason: String,
    },
}

impl ArchiveFollowerHealth {
    /// Returns `true` when the archive is healthy (`< 80%` and running).
    pub fn is_ok(&self) -> bool {
        matches!(self, ArchiveFollowerHealth::Healthy)
    }

    /// Returns `true` when usage is degraded (`[80%, 95%)`).
    pub fn is_degraded(&self) -> bool {
        matches!(self, ArchiveFollowerHealth::Degraded { .. })
    }

    /// Returns `true` when usage is full (`>= 95%`).
    pub fn is_full(&self) -> bool {
        matches!(self, ArchiveFollowerHealth::Full { .. })
    }

    /// Returns `true` when log polling or background repair is stalled.
    pub fn is_stalled(&self) -> bool {
        matches!(self, ArchiveFollowerHealth::Stalled { .. })
    }

    /// Returns `true` when latched stopped on an I/O failure.
    pub fn is_stopped(&self) -> bool {
        matches!(self, ArchiveFollowerHealth::Stopped { .. })
    }

    /// Returns `Some("archive")` when degraded, full, stalled, or stopped, and
    /// `None` when healthy.
    pub fn cause(&self) -> Option<&'static str> {
        match self {
            ArchiveFollowerHealth::Healthy => None,
            ArchiveFollowerHealth::Degraded { cause, .. }
            | ArchiveFollowerHealth::Full { cause, .. }
            | ArchiveFollowerHealth::Stalled { cause, .. }
            | ArchiveFollowerHealth::Stopped { cause, .. } => Some(cause),
        }
    }
}

/// Monotonic operational counters for one [`PartitionArchive`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArchiveFollowerStats {
    /// Committed records appended into the archive.
    pub records_archived: u64,
    /// Closed segments durably committed to `manifest.zrm`.
    pub segments_closed: u64,
    /// Closed segments uploaded to and read-back verified in a second copy.
    pub segments_uploaded: u64,
    /// Closed segments evicted locally after durable remote verification.
    pub segments_evicted: u64,
    /// Full archive verification scrub passes completed.
    pub scrub_passes: u64,
    /// Total damaged or unfilled spans observed across scrub passes.
    pub scrub_damage_found: u64,
    /// Segments verified and installed from a peer repair reply.
    pub repairs_from_peer: u64,
    /// Segments verified and installed from a second copy fallback.
    pub repairs_from_second_copy: u64,
    /// Peer `ArchiveSegRequest` messages answered with `found = true`.
    pub peer_requests_served: u64,
    /// Peer `ArchiveSegRequest` messages answered with `found = false`.
    pub peer_requests_missed: u64,
    /// Peer fallback transitions triggered after a peer did not recognize the
    /// archive protocol tags.
    pub peer_unknown_tag_fallbacks: u64,
    /// Total encoded bytes of closed local `.zra` segments currently retained
    /// on local disk (`ArchiveQuota::local_bytes`).
    pub local_bytes: u64,
    /// Configured local byte bound (`archive_local_max`,
    /// `ArchiveQuota::max_bytes`) against which degraded (`80%`) and primary
    /// `Overloaded` (`95%`) thresholds are evaluated.
    pub local_max_bytes: u64,
    /// Non-latching errors encountered while polling durable commits from the
    /// partition log or reconciling the log floor.
    pub poll_errors: u64,
    /// Non-latching errors encountered during second-copy upload, verification,
    /// or eviction maintenance.
    pub second_copy_errors: u64,
    /// Scrub passes that encountered I/O errors or unrepairable damage
    /// (`BrokenChain`, `Lost`).
    pub scrub_errors: u64,
    /// Number of durable committed records not yet persisted in closed archive
    /// segments (`durable_commit - manifest.highest_lsn`).
    pub commit_lag: u64,
}

/// One damaged segment or unfilled gap span queued for peer or second-copy
/// repair.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerFetchTarget {
    /// Inclusive first LSN of the damaged segment or gap span.
    pub first_lsn: Lsn,
    /// Inclusive last LSN of the damaged segment or gap span.
    pub last_lsn: Lsn,
    /// Expected SHA-256 digest of the segment (or the right-edge digest of an
    /// anchored gap span), when known.
    pub expected_digest: Option<Digest>,
    /// `true` when refilling a manifest [`zr_archive::GapSpan`], `false` when
    /// repairing an existing manifest segment entry.
    pub is_gap: bool,
}

/// Outcome of handling one incoming [`Body::ArchiveSegReply`] message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerFetchOutcome {
    /// The message did not match the active peer fetch and was ignored.
    Ignored,
    /// One valid chunk was accepted; more chunks remain for this segment.
    InProgress {
        /// Peer supplying the segment.
        peer: u16,
        /// Bytes received so far.
        received: u64,
        /// Announced total segment length in bytes.
        total_len: u64,
    },
    /// The complete segment was verified end to end and durably installed.
    Installed {
        /// Peer that supplied the segment.
        peer: u16,
        /// Durable manifest metadata of the installed segment.
        meta: SegmentMeta,
    },
    /// The queried peer replied `found = false`; the requester will try the
    /// next peer or fall back to a second copy.
    PeerMissing {
        /// Peer that lacked the segment.
        peer: u16,
        /// Target being fetched.
        target: PeerFetchTarget,
    },
    /// The queried peer sent an inconsistent, oversized, or cryptographically
    /// invalid reply; no disk state was mutated and the requester will try the
    /// next peer or fall back to a second copy.
    PeerRejected {
        /// Peer whose reply was rejected.
        peer: u16,
        /// Target being fetched.
        target: PeerFetchTarget,
        /// Human-readable rejection reason.
        reason: String,
    },
}

/// Result of one verification scrub pass run by [`PartitionArchive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveScrubOutcome {
    /// Full verification report returned by [`Archive::verify_archive`].
    pub report: VerifyReport,
    /// Number of newly queued repair targets discovered during this scrub.
    pub queued_repairs: usize,
}

#[derive(Clone, Debug)]
struct ActivePeerFetch {
    cluster_id: u64,
    target: PeerFetchTarget,
    peer: u16,
    tried_peers: Vec<u16>,
    probe_left_on_peer: bool,
    resolved_first_lsn: Option<Lsn>,
    total_len: Option<u64>,
    digest: Option<Digest>,
    buffer: Vec<u8>,
}

impl ActivePeerFetch {
    fn new(cluster_id: u64, target: PeerFetchTarget, peer: u16) -> Self {
        ActivePeerFetch {
            cluster_id,
            target,
            peer,
            tried_peers: Vec::new(),
            probe_left_on_peer: false,
            resolved_first_lsn: None,
            total_len: None,
            digest: None,
            buffer: Vec::new(),
        }
    }

    fn mark_peer_failed(&mut self, peer: u16) {
        if !self.tried_peers.contains(&peer) {
            self.tried_peers.push(peer);
        }
        self.probe_left_on_peer = false;
        self.resolved_first_lsn = None;
        self.total_len = None;
        self.digest = None;
        self.buffer = Vec::new();
    }

    fn expected_probe_lsn(&self) -> Lsn {
        if let Some(resolved) = self.resolved_first_lsn {
            resolved
        } else if self.target.is_gap && !self.probe_left_on_peer {
            self.target.last_lsn
        } else {
            self.target.first_lsn
        }
    }
}

/// Default maximum number of verified segments retained in a repair cache.
pub(crate) const DEFAULT_SERVED_CACHE_ENTRIES: usize = 8;
/// Default byte budget for verified segments retained in a repair cache (256 MiB,
/// holding 4 default 64 MiB segments across concurrent repairs).
pub(crate) const DEFAULT_SERVED_CACHE_BYTES: u64 = 256 * 1024 * 1024;

fn cache_budget_for(max_repair_segment_bytes: u64) -> u64 {
    max_repair_segment_bytes
        .saturating_mul(4)
        .min(DEFAULT_SERVED_CACHE_BYTES)
        .max(max_repair_segment_bytes)
}

struct ServedSegmentEntry {
    partition: PartitionId,
    first_lsn: Lsn,
    digest: Digest,
    bytes: Bytes,
}

/// Byte- and entry-bounded LRU cache of SHA-256-verified archive segments
/// shared across all partitions mounted on the archive worker.
pub(crate) struct ServedSegmentCache {
    entries: VecDeque<ServedSegmentEntry>, // back = MRU, front = LRU
    total_bytes: u64,
    max_entries: usize,
    max_bytes: u64,
}

impl ServedSegmentCache {
    pub(crate) fn new(max_entries: usize, max_bytes: u64) -> Self {
        Self {
            entries: VecDeque::new(),
            total_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn ensure_budget(&mut self, min_max_bytes: u64) {
        if self.max_bytes < min_max_bytes {
            self.max_bytes = min_max_bytes;
        }
    }

    fn get(
        &mut self,
        partition: PartitionId,
        first_lsn: Lsn,
        digest: Digest,
        byte_len: u64,
    ) -> Option<Bytes> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.partition == partition && e.first_lsn == first_lsn)?;
        let matches = {
            let e = &self.entries[pos];
            e.digest == digest && (e.bytes.len() as u64) == byte_len
        };
        let entry = self.entries.remove(pos)?;
        if matches {
            let bytes = entry.bytes.clone();
            self.entries.push_back(entry);
            Some(bytes)
        } else {
            self.total_bytes = self.total_bytes.saturating_sub(entry.bytes.len() as u64);
            None
        }
    }

    fn insert(&mut self, partition: PartitionId, first_lsn: Lsn, digest: Digest, bytes: Bytes) {
        self.invalidate_segment(partition, first_lsn);
        let len = bytes.len() as u64;
        if self.max_entries == 0 || len > self.max_bytes {
            return;
        }
        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(len) > self.max_bytes
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.bytes.len() as u64);
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.push_back(ServedSegmentEntry {
            partition,
            first_lsn,
            digest,
            bytes,
        });
    }

    fn invalidate_segment(&mut self, partition: PartitionId, first_lsn: Lsn) {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.partition == partition && e.first_lsn == first_lsn)
            && let Some(removed) = self.entries.remove(pos)
        {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len() as u64);
        }
    }

    pub(crate) fn invalidate_partition(&mut self, partition: PartitionId) {
        let mut retained = VecDeque::with_capacity(self.entries.len());
        let mut total = 0u64;
        while let Some(entry) = self.entries.pop_front() {
            if entry.partition != partition {
                total = total.saturating_add(entry.bytes.len() as u64);
                retained.push_back(entry);
            }
        }
        self.entries = retained;
        self.total_bytes = total;
    }
}

/// Per-partition runtime archive follower wrapping [`zr_archive::Archive`].
pub struct PartitionArchive {
    archive: Archive,
    config: ArchiveFollowerConfig,
    durable_commit: Lsn,
    next_scrub_at_ns: Option<u64>,
    unverified_cursor: Lsn,
    evict_cursor: Lsn,
    repair_queue: VecDeque<PeerFetchTarget>,
    active_fetch: Option<ActivePeerFetch>,
    served_cache: Arc<Mutex<ServedSegmentCache>>,
    poll_stall: Option<String>,
    poll_stall_is_gap: bool,
    repair_stall: Option<String>,
    second_copy_stall: Option<String>,
    scrub_stall: Option<String>,
    stats: ArchiveFollowerStats,
}

impl PartitionArchive {
    /// Opens or creates the partition's archive directory without scheduling a
    /// scrub clock timestamp yet (the first [`maybe_scrub`](Self::maybe_scrub)
    /// call arms the interval from its `now_ns`).
    pub fn open(dir: Arc<dyn Dir>, config: ArchiveFollowerConfig) -> Result<Self, ArchiveError> {
        Self::open_inner(dir, config, None)
    }

    /// Opens or creates the partition's archive directory and arms the first
    /// verification scrub at `now_ns + config.scrub_interval`.
    pub fn open_at(
        dir: Arc<dyn Dir>,
        config: ArchiveFollowerConfig,
        now_ns: u64,
    ) -> Result<Self, ArchiveError> {
        let interval_ns = duration_to_u64_ns(config.scrub_interval);
        Self::open_inner(dir, config, Some(now_ns.saturating_add(interval_ns)))
    }

    fn open_inner(
        dir: Arc<dyn Dir>,
        config: ArchiveFollowerConfig,
        next_scrub_at_ns: Option<u64>,
    ) -> Result<Self, ArchiveError> {
        config.validate()?;
        let archive = Archive::open(dir, config.archive)?;
        let durable_commit = archive.manifest().highest_lsn();
        let cache_budget = cache_budget_for(config.max_repair_segment_bytes);
        let mut this = PartitionArchive {
            archive,
            config,
            durable_commit,
            next_scrub_at_ns,
            unverified_cursor: Lsn(1),
            evict_cursor: Lsn(1),
            repair_queue: VecDeque::new(),
            active_fetch: None,
            served_cache: Arc::new(Mutex::new(ServedSegmentCache::new(
                DEFAULT_SERVED_CACHE_ENTRIES,
                cache_budget,
            ))),
            poll_stall: None,
            poll_stall_is_gap: false,
            repair_stall: None,
            second_copy_stall: None,
            scrub_stall: None,
            stats: ArchiveFollowerStats::default(),
        };
        this.sync_gaps_to_repair_queue();
        Ok(this)
    }

    /// Attaches a node-wide shared [`ServedSegmentCache`], raising its byte
    /// budget when this partition allows larger repair segments.
    pub(crate) fn set_shared_served_cache(&mut self, cache: Arc<Mutex<ServedSegmentCache>>) {
        cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ensure_budget(cache_budget_for(self.config.max_repair_segment_bytes));
        self.served_cache = cache;
    }

    fn invalidate_cached_segment(&self, first_lsn: Lsn) {
        let partition = self.archive.manifest().partition;
        self.served_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invalidate_segment(partition, first_lsn);
    }

    fn invalidate_partition_cache(&self) {
        let partition = self.archive.manifest().partition;
        self.served_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invalidate_partition(partition);
    }

    /// Updates the local replica's role (for example, on view change).
    pub fn set_role(&mut self, role: ArchiveRole) {
        self.config.role = role;
    }

    /// Returns the local replica's current [`ArchiveRole`].
    pub fn role(&self) -> ArchiveRole {
        self.config.role
    }

    /// Returns the active [`ArchiveFollowerConfig`].
    pub fn config(&self) -> &ArchiveFollowerConfig {
        &self.config
    }

    /// Returns a shared reference to the underlying [`Archive`].
    pub fn archive(&self) -> &Archive {
        &self.archive
    }

    /// Returns the monotonic follower counters and live local quota figures.
    pub fn stats(&self) -> ArchiveFollowerStats {
        let quota = self.archive.quota();
        let commit_lag = self
            .durable_commit
            .0
            .saturating_sub(self.archive.manifest().highest_lsn().0);
        ArchiveFollowerStats {
            local_bytes: quota.local_bytes,
            local_max_bytes: quota.max_bytes,
            commit_lag,
            ..self.stats
        }
    }

    /// Monotonically advances the durable majority commit point observed by
    /// this archive follower.
    ///
    /// Under memory acknowledgements, records above `durable_commit` are never
    /// archived until a majority holds them durably.
    pub fn advance_durable_commit(&mut self, durable_commit: Lsn) {
        if durable_commit > self.durable_commit {
            self.durable_commit = durable_commit;
        }
    }

    /// Returns the highest durable majority commit position observed so far.
    pub fn durable_commit(&self) -> Lsn {
        self.durable_commit
    }

    /// Appends one committed record iff `lsn <= self.durable_commit`.
    ///
    /// Returns `Ok(false)` without touching disk or allocating when `lsn` is
    /// still above the durable commit point (for example, acknowledged only in
    /// replicated memory).
    pub fn append_if_durable(
        &mut self,
        lsn: Lsn,
        timestamp: Timestamp,
        payload: &[u8],
    ) -> Result<bool, ArchiveError> {
        if let Some(reason) = self.archive.stop_reason() {
            return Err(ArchiveError::Stopped(reason.to_owned()));
        }
        if lsn > self.durable_commit {
            return Ok(false);
        }
        let closed = self.archive.append(lsn, timestamp, payload)?;
        self.poll_stall = None;
        self.poll_stall_is_gap = false;
        self.stats.records_archived = self.stats.records_archived.saturating_add(1);
        self.stats.segments_closed = self.stats.segments_closed.saturating_add(closed as u64);
        Ok(true)
    }

    /// Reconciles the archive against the partition log's current earliest
    /// retained position `log_first` (`reader.first()`), discarding any
    /// incomplete open `.part` staging segment and queueing any newly recorded
    /// or extended trailing [`zr_archive::GapSpan`] for peer repair.
    pub fn reconcile_log_first(&mut self, log_first: Lsn) -> Result<bool, ArchiveError> {
        let changed = match self.archive.reconcile_log_first(log_first) {
            Ok(changed) => changed,
            Err(err) => {
                self.stats.poll_errors = self.stats.poll_errors.saturating_add(1);
                if !self.archive.is_stopped() {
                    self.poll_stall = Some(err.to_string());
                    self.poll_stall_is_gap = false;
                }
                return Err(err);
            }
        };
        self.poll_stall = None;
        self.poll_stall_is_gap = false;
        if changed {
            self.durable_commit = self
                .durable_commit
                .max(self.archive.manifest().highest_lsn());
            self.sync_gaps_to_repair_queue();
        }
        Ok(changed)
    }

    /// Polls up to `max_records` durable records from `reader`, never advancing
    /// past `durable_commit`, and appends them into the archive using each
    /// record's [`zr_core::record::RecordView::at`] timestamp.
    ///
    /// If the partition log has already released records ahead of the archive
    /// (`reader.first() > expected_next_lsn` or [`LogError::OutOfRange`]), the
    /// skipped span is reconciled into a repairable [`zr_archive::GapSpan`]
    /// rather than stalling on a permanent out-of-range error. While a trailing
    /// gap with unknown `end_digest` awaits right-edge peer backfill, polling
    /// pauses (`Ok(0)`) so new segments never diverge from quorum cut and
    /// SHA-256 chain boundaries.
    ///
    /// Intended to run on a background follower step off the partition command
    /// thread so archiving adds zero allocations or wakes to command handling.
    pub fn poll_from_log<R: LogReader + ?Sized>(
        &mut self,
        reader: &mut R,
        durable_commit: Lsn,
        max_records: usize,
    ) -> Result<usize, ArchiveError> {
        self.advance_durable_commit(durable_commit);
        if let Some(reason) = self.archive.stop_reason() {
            return Err(ArchiveError::Stopped(reason.to_owned()));
        }
        if max_records == 0 {
            return Ok(0);
        }
        let Some(mut from) = self.archive.expected_next_lsn() else {
            return Ok(0);
        };
        if let Some(first) = reader.first()
            && first > from
        {
            self.reconcile_log_first(first)?;
            let Some(next_from) = self.archive.expected_next_lsn() else {
                return Ok(0);
            };
            from = next_from;
        }
        if self.archive.open_record_count() == 0
            && self.archive.manifest().has_trailing_unknown_gap()
        {
            if from <= self.durable_commit {
                self.poll_stall = Some(format!(
                    "trailing gap with unknown end digest blocks archiving at {from} (durable commit {})",
                    self.durable_commit
                ));
                self.poll_stall_is_gap = true;
            }
            return Ok(0);
        }
        if self.poll_stall_is_gap {
            self.poll_stall = None;
            self.poll_stall_is_gap = false;
        }
        let limit = self.durable_commit.min(reader.last());
        if from > limit {
            return Ok(0);
        }
        let available = limit.0.saturating_sub(from.0).saturating_add(1);
        let want = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(max_records);
        if want == 0 {
            return Ok(0);
        }

        let mut archived = 0usize;
        let mut first_err: Option<ArchiveError> = None;
        let archive = &mut self.archive;
        let stats = &mut self.stats;

        let read_res = reader.read(from, want, &mut |lsn, payload| {
            if lsn > limit {
                return Ok(());
            }
            let (_, view) = match zr_wal::parse_enveloped_record_view(payload) {
                Ok(v) => v,
                Err(err) => {
                    first_err = Some(ArchiveError::Corrupt(format!(
                        "corrupt log record at {lsn}: {err}"
                    )));
                    return Err(LogError::Stopped);
                }
            };
            match archive.append(lsn, view.at, payload) {
                Ok(closed) => {
                    archived += 1;
                    stats.records_archived = stats.records_archived.saturating_add(1);
                    stats.segments_closed = stats.segments_closed.saturating_add(closed as u64);
                    Ok(())
                }
                Err(err) => {
                    first_err = Some(err);
                    Err(LogError::Stopped)
                }
            }
        });

        if archived > 0 {
            self.poll_stall = None;
            self.poll_stall_is_gap = false;
        }
        if let Some(err) = first_err {
            self.stats.poll_errors = self.stats.poll_errors.saturating_add(1);
            if !self.archive.is_stopped() {
                self.poll_stall = Some(err.to_string());
                self.poll_stall_is_gap = false;
            }
            return Err(err);
        }
        if let Err(log_err) = read_res {
            if let LogError::OutOfRange(at) = log_err {
                let cur = self.archive.expected_next_lsn().unwrap_or(at);
                let next_first = reader
                    .first()
                    .unwrap_or_else(|| at.next())
                    .max(at.next())
                    .max(cur.next());
                self.reconcile_log_first(next_first)?;
                return Ok(archived);
            }
            let err = map_log_error(log_err);
            if !self.archive.is_stopped()
                && !matches!(&err, ArchiveError::Io(io_err) if io_err.kind() == io::ErrorKind::WouldBlock)
            {
                self.stats.poll_errors = self.stats.poll_errors.saturating_add(1);
                self.poll_stall = Some(err.to_string());
                self.poll_stall_is_gap = false;
            }
            return Err(err);
        }
        Ok(archived)
    }

    /// Explicitly closes and durably persists any open staging `.part` segment.
    pub fn flush_segment(&mut self) -> Result<Option<SegmentMeta>, ArchiveError> {
        let closed = self.archive.flush_segment()?;
        if closed.is_some() {
            self.stats.segments_closed = self.stats.segments_closed.saturating_add(1);
        }
        Ok(closed)
    }

    /// Returns the last [`Lsn`] covered by the newest **closed** archive
    /// segment, or `None` while no segment has been closed yet.
    ///
    /// Unclosed staging `.part` records never advance `log_floor`.
    pub fn log_floor(&self) -> Option<Lsn> {
        let floor = self.archive.log_floor();
        if floor == Lsn::ZERO {
            None
        } else {
            Some(floor)
        }
    }

    /// Returns the highest `release_before` LSN the partition log may release
    /// without dropping any unarchived record (`Lsn::ZERO` while no segment is
    /// closed, or `last_closed.last_lsn + 1` once a segment is closed).
    pub fn release_before_limit(&self) -> Lsn {
        match self.log_floor() {
            None => Lsn::ZERO,
            Some(floor) => Lsn(floor.0.saturating_add(1)),
        }
    }

    /// Clamps a candidate log `release_before` position so the WAL/segment
    /// store never releases records not yet durably closed in the archive.
    pub fn clamp_release_before(&self, candidate_release_before: Lsn) -> Lsn {
        candidate_release_before.min(self.release_before_limit())
    }

    /// Returns the current [`ArchiveFollowerHealth`].
    pub fn health(&self) -> ArchiveFollowerHealth {
        if let Some(reason) = self.archive.stop_reason() {
            return ArchiveFollowerHealth::Stopped {
                cause: ARCHIVE_CAUSE,
                reason: reason.to_owned(),
            };
        }
        let quota = self.archive.quota();
        if quota.health() == ArchiveHealth::Full {
            return ArchiveFollowerHealth::Full {
                cause: ARCHIVE_CAUSE,
                quota,
            };
        }
        if let Some(reason) = self
            .poll_stall
            .as_ref()
            .or(self.repair_stall.as_ref())
            .or(self.second_copy_stall.as_ref())
            .or(self.scrub_stall.as_ref())
        {
            return ArchiveFollowerHealth::Stalled {
                cause: ARCHIVE_CAUSE,
                reason: reason.clone(),
            };
        }
        match quota.health() {
            ArchiveHealth::Ok => ArchiveFollowerHealth::Healthy,
            ArchiveHealth::Degraded => ArchiveFollowerHealth::Degraded {
                cause: ARCHIVE_CAUSE,
                quota,
            },
            ArchiveHealth::Full => ArchiveFollowerHealth::Full {
                cause: ARCHIVE_CAUSE,
                quota,
            },
        }
    }

    /// Formats a `(partition, follower, error)` tuple suitable for
    /// [`crate::Health::followers`] whenever the archive is degraded, full,
    /// stalled, or stopped, and `None` when healthy.
    pub fn health_follower_entry(&self) -> Option<(PartitionId, String, String)> {
        let partition = self.archive.manifest().partition;
        match self.health() {
            ArchiveFollowerHealth::Healthy => None,
            ArchiveFollowerHealth::Degraded { cause, quota } => Some((
                partition,
                cause.to_owned(),
                format!(
                    "degraded: local archive at {}% ({} / {} bytes)",
                    quota.used_percent_floor(),
                    quota.local_bytes,
                    quota.max_bytes
                ),
            )),
            ArchiveFollowerHealth::Full { cause, quota } => Some((
                partition,
                cause.to_owned(),
                format!(
                    "full: local archive at {}% ({} / {} bytes)",
                    quota.used_percent_floor(),
                    quota.local_bytes,
                    quota.max_bytes
                ),
            )),
            ArchiveFollowerHealth::Stalled { cause, reason } => {
                Some((partition, cause.to_owned(), format!("stalled: {reason}")))
            }
            ArchiveFollowerHealth::Stopped { cause, reason } => {
                Some((partition, cause.to_owned(), format!("stopped: {reason}")))
            }
        }
    }

    /// Returns `true` when this node should refuse new commands with
    /// `RefusalCode::Overloaded` (cause `"archive"`).
    ///
    /// Only a [`ArchiveRole::Primary`] whose local archive has reached 95% of
    /// `archive_local_max` or has latched stopped after a disk failure returns
    /// `true`. A [`ArchiveRole::Backup`] never triggers primary command
    /// refusal directly; it reports degraded/full/stopped in its own health
    /// and holds its log floor.
    pub fn should_refuse_overloaded(&self) -> bool {
        self.config.role == ArchiveRole::Primary && self.is_archive_full_for_leader_pref()
    }

    /// Returns `Some(Refusal)` (`RefusalCode::Overloaded`, `detail = "archive"`)
    /// when [`should_refuse_overloaded`](Self::should_refuse_overloaded) is
    /// `true`, and `None` otherwise.
    pub fn overloaded_refusal(&self, retry_after_ms: u32) -> Option<Refusal> {
        self.should_refuse_overloaded()
            .then(|| archive_overloaded_refusal(retry_after_ms))
    }

    /// Returns `true` when this node's local archive is at or above 95% of
    /// `archive_local_max` or has latched stopped after a disk failure,
    /// signalling placement leader preference to rank this node last when
    /// electing a leader.
    ///
    /// Setting this mark never triggers an automatic primary step-down.
    pub fn is_archive_full_for_leader_pref(&self) -> bool {
        self.archive.is_stopped() || self.archive.health().blocks_primary_writes()
    }

    /// Returns the total encoded bytes of closed local `.zra` segments.
    pub fn local_bytes(&self) -> u64 {
        self.archive.local_bytes()
    }

    /// Returns the current [`ArchiveQuota`] snapshot.
    pub fn quota(&self) -> ArchiveQuota {
        self.archive.quota()
    }

    /// Returns `true` iff there are zero unfilled gaps and every closed
    /// segment is present locally or verified in a second copy.
    pub fn is_whole(&self) -> bool {
        self.archive.is_whole()
    }

    /// Returns `true` if a prior disk failure latched the archive stopped.
    pub fn is_stopped(&self) -> bool {
        self.archive.is_stopped()
    }

    /// Returns the latched stop reason if stopped.
    pub fn stop_reason(&self) -> Option<&str> {
        self.archive.stop_reason()
    }

    /// Returns the current [`ArchiveHead`].
    pub fn head(&self) -> ArchiveHead {
        self.archive.head()
    }

    /// Uploads every local closed segment not yet marked `verified_remote` to
    /// `remote`, reads each segment back whole to verify its SHA-256 digest,
    /// and durably persists `FLAG_VERIFIED_REMOTE` in `manifest.zrm`.
    ///
    /// If an individual local segment is corrupt or missing on disk, it is
    /// enqueued for peer/second-copy repair and subsequent healthy segments
    /// continue uploading so one damaged segment cannot block uploading newer
    /// segments. The first observed error is returned after finishing the pass
    /// (unless the archive latches stopped, which returns immediately).
    pub fn sync_second_copy<S: SecondCopy + ?Sized>(
        &mut self,
        remote: &S,
    ) -> Result<usize, ArchiveError> {
        let highest = self.archive.manifest().highest_lsn();
        if self.unverified_cursor > highest {
            return Ok(0);
        }
        let mut pending = Vec::new();
        self.archive
            .visit_segments_from(self.unverified_cursor, |seg| {
                if seg.local && !seg.verified_remote {
                    pending.push(seg);
                }
                Ok(true)
            })?;
        let after_highest = highest.0.checked_add(1).map_or(Lsn(u64::MAX), Lsn);
        if pending.is_empty() {
            self.unverified_cursor = after_highest;
            return Ok(0);
        }
        let mut uploaded = 0usize;
        let mut first_err: Option<ArchiveError> = None;
        let mut earliest_remaining: Option<Lsn> = None;
        for meta in pending {
            match self.archive.copy_and_verify(meta.first_lsn, remote) {
                Ok(_) => {
                    uploaded += 1;
                    self.stats.segments_uploaded = self.stats.segments_uploaded.saturating_add(1);
                    self.evict_cursor = self.evict_cursor.min(meta.first_lsn);
                    if earliest_remaining.is_none() {
                        self.unverified_cursor =
                            meta.last_lsn.0.checked_add(1).map_or(Lsn(u64::MAX), Lsn);
                    }
                }
                Err(err) => {
                    if self.archive.is_stopped() {
                        return Err(err);
                    }
                    let is_local_damage = match &err {
                        ArchiveError::NotFound(_) => true,
                        ArchiveError::Io(io_err) if io_err.kind() == io::ErrorKind::NotFound => {
                            true
                        }
                        ArchiveError::DigestMismatch { .. } | ArchiveError::Corrupt(_) => {
                            self.archive.read_segment_bytes(meta.first_lsn).is_err()
                        }
                        _ => false,
                    };
                    if is_local_damage {
                        self.invalidate_cached_segment(meta.first_lsn);
                        self.enqueue_target(PeerFetchTarget {
                            first_lsn: meta.first_lsn,
                            last_lsn: meta.last_lsn,
                            expected_digest: Some(meta.digest),
                            is_gap: false,
                        });
                        if earliest_remaining.is_none() {
                            earliest_remaining = Some(meta.first_lsn);
                        }
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        continue;
                    }
                    self.unverified_cursor = earliest_remaining.unwrap_or(meta.first_lsn);
                    return Err(err);
                }
            }
        }
        self.unverified_cursor = earliest_remaining.unwrap_or(after_highest);
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(uploaded)
    }

    /// Evicts the oldest local closed segment that has already been read-back
    /// verified in a second copy (`local && verified_remote`), persisting the
    /// manifest update before deleting the local `.zra` file.
    pub fn evict_oldest_verified(&mut self) -> Result<Option<(Lsn, u64)>, ArchiveError> {
        let highest = self.archive.manifest().highest_lsn();
        if self.evict_cursor > highest {
            return Ok(None);
        }
        let mut candidate: Option<SegmentMeta> = None;
        let mut first_unverified_local: Option<Lsn> = None;
        self.archive.visit_segments_from(self.evict_cursor, |seg| {
            if seg.local && seg.verified_remote {
                candidate = Some(seg);
                return Ok(false);
            }
            if seg.local && first_unverified_local.is_none() {
                first_unverified_local = Some(seg.first_lsn);
            }
            Ok(true)
        })?;
        let Some(meta) = candidate else {
            let after_highest = highest.0.checked_add(1).map_or(Lsn(u64::MAX), Lsn);
            self.evict_cursor = first_unverified_local.unwrap_or(after_highest);
            return Ok(None);
        };
        let first_lsn = meta.first_lsn;
        let freed = self.archive.evict_local(first_lsn)?;
        let after_evicted = meta.last_lsn.0.checked_add(1).map_or(Lsn(u64::MAX), Lsn);
        self.evict_cursor = first_unverified_local.unwrap_or(after_evicted);
        self.invalidate_cached_segment(first_lsn);
        self.stats.segments_evicted = self.stats.segments_evicted.saturating_add(1);
        Ok(Some((first_lsn, freed)))
    }

    /// Evicts oldest verified-remote local segments until local usage drops
    /// strictly below 80% ([`ArchiveHealth::Ok`]) or no verified-remote local
    /// segments remain. Returns total local bytes freed.
    pub fn evict_verified_until_healthy(&mut self) -> Result<u64, ArchiveError> {
        let mut freed_total = 0u64;
        while self.archive.health() != ArchiveHealth::Ok {
            let Some((_, freed)) = self.evict_oldest_verified()? else {
                break;
            };
            freed_total = freed_total.saturating_add(freed);
        }
        Ok(freed_total)
    }

    /// Uploads and verifies all pending closed segments to `remote` and, if
    /// [`ArchiveFollowerConfig::auto_evict_below_degraded`] is enabled and
    /// local usage is at or above 80%, evicts oldest verified-remote segments
    /// until local usage returns below 80%.
    ///
    /// Even when [`sync_second_copy`](Self::sync_second_copy) returns a
    /// non-stopped error (such as a corrupt older local segment or a transient
    /// remote outage), eviction still runs for already verified-remote
    /// segments so local quota pressure can clear before surfacing the error.
    ///
    /// Returns `(segments_uploaded, local_bytes_evicted)`.
    pub fn maintain_second_copy<S: SecondCopy + ?Sized>(
        &mut self,
        remote: &S,
    ) -> Result<(usize, u64), ArchiveError> {
        let (uploaded, sync_err) = match self.sync_second_copy(remote) {
            Ok(n) => (n, None),
            Err(err) => {
                if self.archive.is_stopped() {
                    self.stats.second_copy_errors = self.stats.second_copy_errors.saturating_add(1);
                    return Err(err);
                }
                (0, Some(err))
            }
        };
        let evicted = if self.config.auto_evict_below_degraded
            && self.archive.health() != ArchiveHealth::Ok
            && !self.archive.is_stopped()
        {
            match self.evict_verified_until_healthy() {
                Ok(n) => n,
                Err(err) => {
                    self.stats.second_copy_errors = self.stats.second_copy_errors.saturating_add(1);
                    if !self.archive.is_stopped() {
                        self.second_copy_stall =
                            Some(format!("second copy maintenance failed: {err}"));
                    }
                    return Err(err);
                }
            }
        } else {
            0
        };
        if let Some(err) = sync_err {
            self.stats.second_copy_errors = self.stats.second_copy_errors.saturating_add(1);
            if !self.archive.is_stopped() {
                self.second_copy_stall = Some(format!("second copy maintenance failed: {err}"));
            }
            return Err(err);
        }
        self.second_copy_stall = None;
        Ok((uploaded, evicted))
    }

    /// Records a skipped `[first_lsn, last_lsn]` span after installing a peer
    /// checkpoint past the archive's head, queueing the gap for peer refetch.
    ///
    /// Pass `end_digest: Some(digest)` of the segment ending at `last_lsn`
    /// when supplied by the peer so newly appended records continue the exact
    /// same SHA-256 chain immediately and reverse-order backfill is
    /// cryptographically anchored back to genesis.
    pub fn record_installed_gap(
        &mut self,
        first_lsn: Lsn,
        last_lsn: Lsn,
        end_digest: Option<Digest>,
    ) -> Result<(), ArchiveError> {
        let mut effective_first = first_lsn;
        if self.archive.open_record_count() > 0
            && self.archive.expected_next_lsn() == Some(first_lsn)
            && first_lsn != Lsn::ZERO
            && last_lsn >= first_lsn
            && end_digest != Some(GENESIS_DIGEST)
            && let Some(open_first) = self.archive.discard_open_segment()?
        {
            effective_first = open_first;
        }
        self.archive
            .record_gap_with_head(effective_first, last_lsn, end_digest)?;
        self.poll_stall = None;
        self.poll_stall_is_gap = false;
        self.durable_commit = self
            .durable_commit
            .max(self.archive.manifest().highest_lsn());
        self.sync_gaps_to_repair_queue();
        Ok(())
    }

    /// Synchronizes all unfilled [`zr_archive::GapSpan`] entries from the
    /// manifest into the repair queue, dropping any stale gap entries that
    /// have already been filled.
    pub fn sync_gaps_to_repair_queue(&mut self) {
        let _ = self.sync_gaps_counting();
    }

    fn sync_gaps_counting(&mut self) -> usize {
        let manifest = self.archive.manifest();
        let gaps: Vec<PeerFetchTarget> = manifest
            .gaps
            .iter()
            .map(|gap| {
                let expected_digest = if gap.end_digest != GENESIS_DIGEST {
                    Some(gap.end_digest)
                } else {
                    gap.last_lsn
                        .0
                        .checked_add(1)
                        .and_then(|next_lsn| {
                            manifest
                                .segments
                                .binary_search_by_key(&Lsn(next_lsn), |s| s.first_lsn)
                                .ok()
                        })
                        .map(|idx| manifest.segments[idx].prev_digest)
                        .filter(|&d| d != GENESIS_DIGEST)
                };
                PeerFetchTarget {
                    first_lsn: gap.first_lsn,
                    last_lsn: gap.last_lsn,
                    expected_digest,
                    is_gap: true,
                }
            })
            .collect();

        // Remove stale gap entries from the queue that no longer exist in the manifest.
        self.repair_queue.retain(|t| !t.is_gap || gaps.contains(t));
        if let Some(active) = &self.active_fetch
            && active.target.is_gap
            && !gaps.contains(&active.target)
        {
            self.active_fetch = None;
        }

        let mut added = 0usize;
        for target in gaps {
            if self.enqueue_target(target) {
                added += 1;
            }
        }
        if !self.has_pending_repairs() {
            self.repair_stall = None;
        }
        if self.poll_stall_is_gap && !self.archive.manifest().has_trailing_unknown_gap() {
            self.poll_stall = None;
            self.poll_stall_is_gap = false;
        }
        added
    }

    /// Returns the monotonic timestamp (in nanoseconds) at which the next
    /// periodic verification scrub is scheduled, if armed.
    pub fn next_scrub_at_ns(&self) -> Option<u64> {
        self.next_scrub_at_ns
    }

    /// Returns `true` when the periodic verification scrub is due at `now_ns`.
    pub fn scrub_due(&self, now_ns: u64) -> bool {
        self.next_scrub_at_ns.is_some_and(|due| now_ns >= due)
    }

    /// Runs a verification scrub if due at `now_ns`.
    ///
    /// If the scrub schedule was not armed at open, the first call arms it to
    /// `now_ns + config.scrub_interval` and returns `None`.
    pub fn maybe_scrub<S: SecondCopy + ?Sized>(
        &mut self,
        now_ns: u64,
        remote: Option<&S>,
    ) -> Option<ArchiveScrubOutcome> {
        let interval_ns = duration_to_u64_ns(self.config.scrub_interval);
        let Some(due_ns) = self.next_scrub_at_ns else {
            self.next_scrub_at_ns = Some(now_ns.saturating_add(interval_ns));
            return None;
        };
        if now_ns < due_ns {
            return None;
        }
        Some(self.run_scrub_now(now_ns, remote))
    }

    /// Immediately runs a full verification scrub over the archive, queues any
    /// damaged segments or unfilled gap spans for repair, and advances the
    /// next scrub deadline to `now_ns + config.scrub_interval`.
    pub fn run_scrub_now<S: SecondCopy + ?Sized>(
        &mut self,
        now_ns: u64,
        remote: Option<&S>,
    ) -> ArchiveScrubOutcome {
        let interval_ns = duration_to_u64_ns(self.config.scrub_interval);
        self.next_scrub_at_ns = Some(now_ns.saturating_add(interval_ns));
        self.invalidate_partition_cache();

        let report = self.archive.verify_archive(remote);
        self.stats.scrub_passes = self.stats.scrub_passes.saturating_add(1);
        self.stats.scrub_damage_found = self
            .stats
            .scrub_damage_found
            .saturating_add(report.damage.len() as u64);
        if let Some(err_span) = report.damage.iter().find(|span| {
            matches!(
                span.kind,
                DamageKind::IoError | DamageKind::BrokenChain | DamageKind::Lost
            )
        }) {
            self.stats.scrub_errors = self.stats.scrub_errors.saturating_add(1);
            if !self.archive.is_stopped() {
                self.scrub_stall = Some(format!(
                    "archive scrub failed: {} ({}..={})",
                    err_span.detail, err_span.first_lsn, err_span.last_lsn
                ));
            }
        } else {
            self.scrub_stall = None;
        }

        let mut queued_repairs = self.sync_gaps_counting();

        let repairable: Vec<PeerFetchTarget> = report
            .damage
            .iter()
            .filter_map(|span| match span.kind {
                DamageKind::MissingLocal
                | DamageKind::DigestMismatch
                | DamageKind::Corrupt
                | DamageKind::IoError
                | DamageKind::MissingRemote
                | DamageKind::RemoteMismatch => self
                    .archive
                    .find_segment_meta(span.first_lsn)
                    .ok()
                    .map(|meta| PeerFetchTarget {
                        first_lsn: meta.first_lsn,
                        last_lsn: meta.last_lsn,
                        expected_digest: Some(meta.digest),
                        is_gap: false,
                    }),
                // Gaps are already synced via `sync_gaps_counting`;
                // unrecoverable or broken-chain spans stay in the report.
                _ => None,
            })
            .collect();

        for target in repairable {
            if self.enqueue_target(target) {
                queued_repairs += 1;
            }
        }
        ArchiveScrubOutcome {
            report,
            queued_repairs,
        }
    }

    /// Returns the number of damaged segments or unfilled gap spans currently
    /// waiting for repair (including any active peer fetch).
    pub fn pending_repairs(&self) -> usize {
        usize::from(self.active_fetch.is_some()) + self.repair_queue.len()
    }

    /// Returns `true` when at least one damaged segment or gap span is queued
    /// for repair.
    pub fn has_pending_repairs(&self) -> bool {
        self.pending_repairs() > 0
    }

    /// Returns `true` when pending repairs exist and every candidate peer in
    /// `peers` (other than `local_node`) has already failed for the active
    /// target (or `peers` contains no eligible peer).
    pub fn peers_exhausted(&self, peers: &[u16], local_node: u16) -> bool {
        if !self.has_pending_repairs() {
            return false;
        }
        match &self.active_fetch {
            Some(active) => !peers
                .iter()
                .any(|&p| p != local_node && !active.tried_peers.contains(&p)),
            None => !peers.iter().any(|&p| p != local_node),
        }
    }

    /// Answers an incoming [`Body::ArchiveSegRequest`] from a peer using only
    /// local closed `.zra` files.
    ///
    /// Returns `None` if `request` is not an `ArchiveSegRequest` for this
    /// partition and cluster. Otherwise reads and verifies the local closed
    /// segment (matching either `first_lsn` directly or the closed segment
    /// containing `first_lsn` for reverse-order gap backfill) and returns a
    /// [`Body::ArchiveSegReply`] with `found = true` and a bounded chunk, or
    /// `found = false` when missing, evicted, corrupt, or out of range.
    pub fn handle_peer_request(
        &mut self,
        request: &Message,
        ctx: ArchivePeerContext,
    ) -> Option<Message> {
        self.handle_peer_request_with_remote::<NoSecondCopy>(request, ctx, None)
    }

    /// Answers an incoming [`Body::ArchiveSegRequest`] from a peer, falling
    /// back to `remote` when a matching closed segment has already been
    /// verified and evicted from local disk (`!local && verified_remote`).
    pub fn handle_peer_request_with_remote<S: SecondCopy + ?Sized>(
        &mut self,
        request: &Message,
        ctx: ArchivePeerContext,
        remote: Option<&S>,
    ) -> Option<Message> {
        let Body::ArchiveSegRequest {
            first_lsn,
            incarnation,
            offset,
            max_bytes,
            digest,
        } = request.body
        else {
            return None;
        };
        let partition = self.archive.manifest().partition;
        let expected_incarnation = self.archive.manifest().incarnation;
        if request.cluster_id != ctx.cluster_id
            || request.partition != partition
            || first_lsn == 0
            || max_bytes == 0
        {
            return None;
        }

        let absent = |stats: &mut ArchiveFollowerStats| {
            stats.peer_requests_missed = stats.peer_requests_missed.saturating_add(1);
            Message::in_epoch(
                ctx.cluster_id,
                partition,
                ctx.local_node,
                ctx.epoch,
                ctx.stint,
                ctx.view,
                Body::ArchiveSegReply {
                    first_lsn,
                    incarnation,
                    total_len: 0,
                    offset: 0,
                    digest: GENESIS_DIGEST,
                    found: false,
                    chunk: Bytes::new(),
                },
            )
        };

        if incarnation != expected_incarnation {
            return Some(absent(&mut self.stats));
        }

        let Some(meta) = self.find_segment_for_request(Lsn(first_lsn), digest, remote.is_some())
        else {
            return Some(absent(&mut self.stats));
        };

        // Serve from the bounded LRU verified cache when this segment matches
        // its manifest digest and length; otherwise read from local disk (or
        // verified SecondCopy when evicted) and verify full SHA-256 once before caching.
        let cached = self
            .served_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(partition, meta.first_lsn, meta.digest, meta.byte_len);
        let bytes: Bytes = if let Some(cached_bytes) = cached {
            cached_bytes
        } else {
            let raw = if meta.local {
                let Ok(raw) = self.archive.read_segment_bytes(meta.first_lsn) else {
                    self.invalidate_cached_segment(meta.first_lsn);
                    return Some(absent(&mut self.stats));
                };
                raw
            } else {
                let Some(store) = remote else {
                    return Some(absent(&mut self.stats));
                };
                let key = SecondCopyKey {
                    partition,
                    first_lsn: meta.first_lsn,
                    digest: meta.digest,
                };
                let Ok(raw) = store.get_bounded(&key, meta.byte_len) else {
                    self.invalidate_cached_segment(meta.first_lsn);
                    return Some(absent(&mut self.stats));
                };
                let Ok(verified) = zr_archive::verify_segment_bytes(
                    &raw,
                    Some(partition),
                    Some(expected_incarnation),
                ) else {
                    self.invalidate_cached_segment(meta.first_lsn);
                    return Some(absent(&mut self.stats));
                };
                if !meta.matches_verified(&verified) {
                    self.invalidate_cached_segment(meta.first_lsn);
                    return Some(absent(&mut self.stats));
                }
                raw
            };
            let loaded = Bytes::from(raw);
            if (loaded.len() as u64) <= self.config.max_repair_segment_bytes {
                self.served_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(partition, meta.first_lsn, meta.digest, loaded.clone());
            } else {
                self.invalidate_cached_segment(meta.first_lsn);
            }
            loaded
        };
        let Ok(start) = usize::try_from(offset) else {
            return Some(absent(&mut self.stats));
        };
        if start >= bytes.len() {
            return Some(absent(&mut self.stats));
        }
        let chunk_cap = max_bytes.min(self.config.peer_chunk_bytes) as usize;
        let remaining = bytes.len() - start;
        let take = chunk_cap.min(remaining);
        if take == 0 {
            return Some(absent(&mut self.stats));
        }

        let chunk = bytes.slice(start..start + take);
        let total_len = bytes.len() as u64;
        self.stats.peer_requests_served = self.stats.peer_requests_served.saturating_add(1);

        Some(Message::in_epoch(
            ctx.cluster_id,
            partition,
            ctx.local_node,
            ctx.epoch,
            ctx.stint,
            ctx.view,
            Body::ArchiveSegReply {
                first_lsn: meta.first_lsn.0,
                incarnation: expected_incarnation,
                total_len,
                offset,
                digest: meta.digest,
                found: true,
                chunk,
            },
        ))
    }

    /// Produces the next `(peer, ArchiveSegRequest)` to send for the current
    /// repair target, or `None` when no repairs are pending or all candidate
    /// peers have been tried for the active target.
    pub fn next_peer_request(
        &mut self,
        peers: &[u16],
        ctx: ArchivePeerContext,
    ) -> Option<(u16, Message)> {
        if self.archive.is_stopped() {
            return None;
        }
        if self.active_fetch.is_none() && self.repair_queue.is_empty() {
            self.sync_gaps_to_repair_queue();
        }

        if self.active_fetch.is_none() {
            let next_peer = peers.iter().copied().find(|&p| p != ctx.local_node)?;
            let target = self.repair_queue.pop_front()?;
            self.active_fetch = Some(ActivePeerFetch::new(ctx.cluster_id, target, next_peer));
        } else if let Some(active) = self.active_fetch.as_mut()
            && (active.tried_peers.contains(&active.peer) || !peers.contains(&active.peer))
        {
            if !peers.contains(&active.peer) {
                let departed = active.peer;
                active.mark_peer_failed(departed);
            }
            let next_peer = peers
                .iter()
                .copied()
                .find(|&p| p != ctx.local_node && !active.tried_peers.contains(&p))?;
            active.peer = next_peer;
            active.cluster_id = ctx.cluster_id;
        }

        let active = self.active_fetch.as_ref()?;
        let manifest = self.archive.manifest();
        let request_lsn = if let Some(first) = active.resolved_first_lsn {
            first.0
        } else if active.target.is_gap && !active.probe_left_on_peer {
            // Probe the right edge first so anchored gaps backfill in reverse
            // order and trailing unknown gaps immediately discover and anchor
            // (or straddle) the peer's covering segment.
            active.target.last_lsn.0
        } else {
            active.target.first_lsn.0
        };
        let digest = active
            .digest
            .or(active.target.expected_digest)
            .unwrap_or(GENESIS_DIGEST);

        let body = Body::ArchiveSegRequest {
            first_lsn: request_lsn,
            incarnation: manifest.incarnation,
            offset: active.buffer.len() as u64,
            max_bytes: self.config.peer_chunk_bytes,
            digest,
        };
        let message = Message::in_epoch(
            ctx.cluster_id,
            manifest.partition,
            ctx.local_node,
            ctx.epoch,
            ctx.stint,
            ctx.view,
            body,
        );
        Some((active.peer, message))
    }

    /// Records that `peer` does not know the archive peer protocol tags (for
    /// example, dropped the request with `DecodeError::UnknownTag`) so the
    /// requester immediately falls back to another peer or [`SecondCopy`].
    pub fn on_peer_unknown_tag(&mut self, peer: u16) {
        self.stats.peer_unknown_tag_fallbacks =
            self.stats.peer_unknown_tag_fallbacks.saturating_add(1);
        if let Some(active) = self.active_fetch.as_mut()
            && active.peer == peer
        {
            active.mark_peer_failed(peer);
        }
    }

    /// Records that an in-flight request to `peer` timed out or the peer link
    /// dropped, rotating to the next candidate peer.
    pub fn on_peer_timeout(&mut self, peer: u16) {
        if let Some(active) = self.active_fetch.as_mut()
            && active.peer == peer
        {
            active.mark_peer_failed(peer);
        }
    }

    /// Clears failed-peer tracking on the active fetch and rotates it to the
    /// back of the repair queue so an unrepairable target cannot starve later
    /// damaged segments or gap spans.
    pub fn reset_peer_retries(&mut self) {
        if let Some(active) = self.active_fetch.take()
            && !self.repair_queue.contains(&active.target)
        {
            self.repair_queue.push_back(active.target);
        }
        if self.has_pending_repairs() {
            self.note_repair_cycle_exhausted();
        } else {
            self.repair_stall = None;
        }
    }

    /// Processes an incoming [`Body::ArchiveSegReply`] from a peer, appending
    /// verified chunks until the complete segment is assembled and installed
    /// through [`Archive::install_repaired_segment`].
    ///
    /// Invalid, out-of-bounds, oversized, or cryptographically mismatched peer
    /// replies are rejected cleanly as [`PeerFetchOutcome::PeerRejected`]
    /// without mutating local disk or latching the archive stopped. Only a
    /// local disk I/O error during installation returns `Err`.
    pub fn handle_peer_reply(&mut self, reply: &Message) -> Result<PeerFetchOutcome, ArchiveError> {
        if let Some(reason) = self.archive.stop_reason() {
            self.active_fetch = None;
            return Err(ArchiveError::Stopped(reason.to_owned()));
        }
        let Body::ArchiveSegReply {
            first_lsn,
            incarnation,
            total_len,
            offset,
            digest,
            found,
            ref chunk,
        } = reply.body
        else {
            return Ok(PeerFetchOutcome::Ignored);
        };
        let expected_partition = self.archive.manifest().partition;
        let expected_incarnation = self.archive.manifest().incarnation;
        if reply.partition != expected_partition {
            return Ok(PeerFetchOutcome::Ignored);
        }
        let Some(active) = self.active_fetch.as_mut() else {
            return Ok(PeerFetchOutcome::Ignored);
        };
        if reply.cluster_id != active.cluster_id || reply.from != active.peer {
            return Ok(PeerFetchOutcome::Ignored);
        }
        let peer = active.peer;
        let target = active.target;
        let seg_first = Lsn(first_lsn);

        if !found {
            if incarnation != expected_incarnation || seg_first != active.expected_probe_lsn() {
                return Ok(PeerFetchOutcome::Ignored);
            }
            if target.is_gap
                && target.expected_digest.is_none()
                && !active.probe_left_on_peer
                && active.resolved_first_lsn.is_none()
                && target.first_lsn < target.last_lsn
            {
                // The peer's tail segment covering `target.last_lsn` may still
                // be an open `.part` staging file; fall back to probing from
                // `target.first_lsn` on the same peer without failing it.
                active.probe_left_on_peer = true;
                return Ok(PeerFetchOutcome::PeerMissing { peer, target });
            }
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerMissing { peer, target });
        }

        if incarnation != expected_incarnation {
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerRejected {
                peer,
                target,
                reason: format!(
                    "reply incarnation {incarnation} != archive incarnation {expected_incarnation}"
                ),
            });
        }

        if let Some(resolved) = active.resolved_first_lsn {
            if seg_first != resolved {
                active.mark_peer_failed(peer);
                return Ok(PeerFetchOutcome::PeerRejected {
                    peer,
                    target,
                    reason: format!("reply first_lsn {seg_first} != resolved {resolved}"),
                });
            }
        } else if target.is_gap {
            if seg_first < target.first_lsn || seg_first > target.last_lsn {
                active.mark_peer_failed(peer);
                return Ok(PeerFetchOutcome::PeerRejected {
                    peer,
                    target,
                    reason: format!(
                        "reply first_lsn {seg_first} outside gap {}..={}",
                        target.first_lsn, target.last_lsn
                    ),
                });
            }
        } else if seg_first != target.first_lsn {
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerRejected {
                peer,
                target,
                reason: format!("reply first_lsn {seg_first} != target {}", target.first_lsn),
            });
        }

        if total_len < MIN_SEGMENT_LEN as u64 || total_len > self.config.max_repair_segment_bytes {
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerRejected {
                peer,
                target,
                reason: format!(
                    "reply total_len {total_len} outside allowed range {MIN_SEGMENT_LEN}..={}",
                    self.config.max_repair_segment_bytes
                ),
            });
        }
        if let Some(prev_len) = active.total_len
            && prev_len != total_len
        {
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerRejected {
                peer,
                target,
                reason: format!("reply total_len changed from {prev_len} to {total_len}"),
            });
        }
        if let Some(expected_d) = target.expected_digest
            && digest != expected_d
        {
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerRejected {
                peer,
                target,
                reason: "reply digest does not match expected segment digest".into(),
            });
        }
        if let Some(prev_d) = active.digest
            && prev_d != digest
        {
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerRejected {
                peer,
                target,
                reason: "reply digest changed mid-transfer".into(),
            });
        }

        let expected_offset = active.buffer.len() as u64;
        if offset != expected_offset {
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerRejected {
                peer,
                target,
                reason: format!("unexpected chunk offset {offset}, expected {expected_offset}"),
            });
        }
        if chunk.is_empty()
            || offset
                .checked_add(chunk.len() as u64)
                .is_none_or(|end| end > total_len)
        {
            active.mark_peer_failed(peer);
            return Ok(PeerFetchOutcome::PeerRejected {
                peer,
                target,
                reason: "reply chunk out of bounds for segment".into(),
            });
        }

        active.resolved_first_lsn = Some(seg_first);
        active.total_len = Some(total_len);
        active.digest = Some(digest);
        active.buffer.extend_from_slice(chunk);

        let received = active.buffer.len() as u64;
        if received < total_len {
            return Ok(PeerFetchOutcome::InProgress {
                peer,
                received,
                total_len,
            });
        }

        let candidate = std::mem::take(&mut active.buffer);
        let install_digest = target.expected_digest.or(active.digest);
        match self
            .archive
            .install_repaired_segment(&candidate, install_digest)
        {
            Ok(meta) => {
                self.active_fetch = None;
                self.repair_stall = None;
                self.durable_commit = self.durable_commit.max(meta.last_lsn);
                self.note_repaired_segment_for_cursors(&meta);
                self.invalidate_cached_segment(meta.first_lsn);
                self.stats.repairs_from_peer = self.stats.repairs_from_peer.saturating_add(1);
                self.sync_gaps_to_repair_queue();
                Ok(PeerFetchOutcome::Installed { peer, meta })
            }
            Err(err) => {
                if self.archive.is_stopped() {
                    self.active_fetch = None;
                    return Err(err);
                }
                if let Some(active) = self.active_fetch.as_mut() {
                    active.mark_peer_failed(peer);
                }
                Ok(PeerFetchOutcome::PeerRejected {
                    peer,
                    target,
                    reason: err.to_string(),
                })
            }
        }
    }

    /// Attempts to repair pending targets (starting with any active peer fetch
    /// whose peers were exhausted, followed by queued targets) from `remote`.
    ///
    /// Because [`SecondCopyKey`] addresses segments by `(partition, first_lsn,
    /// digest)`, single-segment repairs and single-segment anchored gaps resolve
    /// directly from `remote`; multi-segment gaps whose rightmost segment starts
    /// after `gap.first_lsn` are backfilled segment-by-segment from peers via
    /// covering-LSN `ArchiveSegRequest` (or restored externally) and remain
    /// queued when absent in `remote`.
    ///
    /// If the active peer fetch cannot be repaired from `remote`, it is rotated
    /// to the back of the repair queue so subsequent repairable targets are
    /// never starved. Only a local disk I/O error latches the archive stopped
    /// and returns `Err`.
    pub fn repair_pending_from_second_copy<S: SecondCopy + ?Sized>(
        &mut self,
        remote: &S,
    ) -> Result<usize, ArchiveError> {
        if let Some(reason) = self.archive.stop_reason() {
            return Err(ArchiveError::Stopped(reason.to_owned()));
        }
        let partition = self.archive.manifest().partition;
        let mut repaired = 0usize;
        let mut rotated_active: Option<PeerFetchTarget> = None;

        if let Some(active) = self.active_fetch.take() {
            let target = active.target;
            let mut installed = false;
            if let Some(digest) = target.expected_digest {
                let key = SecondCopyKey {
                    partition,
                    first_lsn: target.first_lsn,
                    digest,
                };
                let max_bytes = if !target.is_gap
                    && let Ok(meta) = self.archive.find_segment_meta(target.first_lsn)
                    && meta.digest == digest
                {
                    meta.byte_len
                } else {
                    self.config.max_repair_segment_bytes
                };
                if let Ok(bytes) = remote.get_bounded(&key, max_bytes) {
                    match self.archive.install_repaired_segment(&bytes, Some(digest)) {
                        Ok(meta) => {
                            installed = true;
                            self.note_repaired_segment_for_cursors(&meta);
                            self.invalidate_cached_segment(meta.first_lsn);
                            repaired += 1;
                            self.stats.repairs_from_second_copy =
                                self.stats.repairs_from_second_copy.saturating_add(1);
                        }
                        Err(err) if self.archive.is_stopped() => return Err(err),
                        Err(_) => {}
                    }
                }
            }
            if !installed {
                rotated_active = Some(target);
            }
        }

        let mut remaining = VecDeque::with_capacity(
            self.repair_queue
                .len()
                .saturating_add(usize::from(rotated_active.is_some())),
        );
        while let Some(target) = self.repair_queue.pop_front() {
            let mut installed = false;
            if let Some(digest) = target.expected_digest {
                let key = SecondCopyKey {
                    partition,
                    first_lsn: target.first_lsn,
                    digest,
                };
                let max_bytes = if !target.is_gap
                    && let Ok(meta) = self.archive.find_segment_meta(target.first_lsn)
                    && meta.digest == digest
                {
                    meta.byte_len
                } else {
                    self.config.max_repair_segment_bytes
                };
                if let Ok(bytes) = remote.get_bounded(&key, max_bytes) {
                    match self.archive.install_repaired_segment(&bytes, Some(digest)) {
                        Ok(meta) => {
                            installed = true;
                            self.note_repaired_segment_for_cursors(&meta);
                            self.invalidate_cached_segment(meta.first_lsn);
                            repaired += 1;
                            self.stats.repairs_from_second_copy =
                                self.stats.repairs_from_second_copy.saturating_add(1);
                        }
                        Err(err) if self.archive.is_stopped() => {
                            remaining.push_back(target);
                            if let Some(rotated) = rotated_active
                                && !remaining.contains(&rotated)
                            {
                                remaining.push_back(rotated);
                            }
                            self.repair_queue.extend(remaining);
                            return Err(err);
                        }
                        Err(_) => {}
                    }
                }
            }
            if !installed {
                remaining.push_back(target);
            }
        }
        if let Some(rotated) = rotated_active
            && !remaining.contains(&rotated)
        {
            remaining.push_back(rotated);
        }
        self.repair_queue = remaining;
        if repaired > 0 {
            self.repair_stall = None;
            self.durable_commit = self
                .durable_commit
                .max(self.archive.manifest().highest_lsn());
            self.sync_gaps_to_repair_queue();
        } else if self.has_pending_repairs() {
            self.note_repair_cycle_exhausted();
        } else {
            self.repair_stall = None;
        }
        Ok(repaired)
    }

    fn note_repair_cycle_exhausted(&mut self) {
        let next = self
            .active_fetch
            .as_ref()
            .map(|a| a.target)
            .or_else(|| self.repair_queue.front().copied());
        if let Some(target) = next {
            self.repair_stall = Some(format!(
                "{} archive repair target(s) pending after exhausting peers (next {}..={})",
                self.pending_repairs(),
                target.first_lsn,
                target.last_lsn
            ));
        }
    }

    fn note_repaired_segment_for_cursors(&mut self, meta: &SegmentMeta) {
        if meta.local && !meta.verified_remote {
            self.unverified_cursor = self.unverified_cursor.min(meta.first_lsn);
        }
        if meta.local && meta.verified_remote {
            self.evict_cursor = self.evict_cursor.min(meta.first_lsn);
        }
    }

    fn enqueue_target(&mut self, target: PeerFetchTarget) -> bool {
        if self
            .active_fetch
            .as_ref()
            .is_some_and(|active| active.target == target)
        {
            return false;
        }
        if self.repair_queue.contains(&target) {
            return false;
        }
        self.repair_queue.push_back(target);
        true
    }

    fn find_segment_for_request(
        &self,
        target_lsn: Lsn,
        req_digest: Digest,
        allow_remote: bool,
    ) -> Option<SegmentMeta> {
        let meta = self.archive.find_segment_containing(target_lsn).ok()??;
        if !meta.local && !(allow_remote && meta.verified_remote) {
            return None;
        }
        if req_digest != GENESIS_DIGEST && meta.digest != req_digest {
            return None;
        }
        Some(meta)
    }
}

enum NoSecondCopy {}

impl SecondCopy for NoSecondCopy {
    fn put(&self, _key: &SecondCopyKey, _bytes: &[u8]) -> Result<(), ArchiveError> {
        match *self {}
    }

    fn get(&self, _key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
        match *self {}
    }

    fn exists(&self, _key: &SecondCopyKey) -> Result<bool, ArchiveError> {
        match *self {}
    }

    fn list(&self, _partition: PartitionId) -> Result<Vec<SecondCopyKey>, ArchiveError> {
        match *self {}
    }

    fn put_manifest(&self, _partition: PartitionId, _bytes: &[u8]) -> Result<(), ArchiveError> {
        match *self {}
    }

    fn get_manifest(&self, _partition: PartitionId) -> Result<Option<Vec<u8>>, ArchiveError> {
        match *self {}
    }
}

fn duration_to_u64_ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn map_log_error(err: LogError) -> ArchiveError {
    match err {
        LogError::Io(e) => ArchiveError::from_io(e),
        LogError::Corrupt { lsn, detail } => {
            ArchiveError::Corrupt(format!("log corrupt at {lsn}: {detail}"))
        }
        LogError::Stopped => ArchiveError::Stopped("log reader stopped".into()),
        LogError::Busy => {
            ArchiveError::Io(io::Error::new(io::ErrorKind::WouldBlock, "log reader busy"))
        }
        LogError::OutOfRange(lsn) => {
            ArchiveError::Corrupt(format!("log position {lsn} out of range before archive"))
        }
        LogError::SteppedDown { view, .. } => {
            ArchiveError::Stopped(format!("replica stepped down in view {view}"))
        }
        other => ArchiveError::Stopped(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn served_segment_cache_evicts_lru_on_byte_cap_and_targets_invalidations() {
        let mut cache = ServedSegmentCache::new(8, 10);
        let d1 = [1u8; 32];
        let d2 = [2u8; 32];
        let d3 = [3u8; 32];

        cache.insert(0, Lsn(1), d1, Bytes::from_static(b"12345"));
        cache.insert(1, Lsn(1), d2, Bytes::from_static(b"abcde"));
        assert_eq!(cache.total_bytes, 10);
        // Touch partition 0 so partition 1 becomes LRU.
        assert_eq!(
            cache.get(0, Lsn(1), d1, 5),
            Some(Bytes::from_static(b"12345"))
        );
        // Inserting a 3rd 5-byte segment evicts partition 1 (LRU), keeping partition 0.
        cache.insert(2, Lsn(1), d3, Bytes::from_static(b"vwxyz"));
        assert_eq!(cache.total_bytes, 10);
        assert!(cache.get(1, Lsn(1), d2, 5).is_none());
        assert_eq!(
            cache.get(0, Lsn(1), d1, 5),
            Some(Bytes::from_static(b"12345"))
        );
        assert_eq!(
            cache.get(2, Lsn(1), d3, 5),
            Some(Bytes::from_static(b"vwxyz"))
        );
        // Targeted invalidation removes only the named segment.
        cache.invalidate_segment(0, Lsn(1));
        assert!(cache.get(0, Lsn(1), d1, 5).is_none());
        assert_eq!(
            cache.get(2, Lsn(1), d3, 5),
            Some(Bytes::from_static(b"vwxyz"))
        );
        // Oversized segments are never inserted.
        cache.insert(3, Lsn(1), d3, Bytes::from_static(b"01234567890"));
        assert!(cache.get(3, Lsn(1), d3, 11).is_none());
        assert_eq!(cache.total_bytes, 5);
    }
}
