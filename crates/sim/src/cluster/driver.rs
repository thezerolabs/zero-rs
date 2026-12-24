//! Deterministic simulation adapter driving the shipped `crates/runtime`
//! member driver (`MemberDriver`), phased disk queue/worker (`ReplicaDiskQueue`
//! / `ReplicaDiskWorker`), store boot/format (`boot_partition_store` /
//! `format_partition_with_area` / `boot_scan_replica_records`), release gate
//! (`ReleaseGate`), group standby (`GroupStandby`), and per-partition blob hub
//! (`PartitionBlobHub`) over [`SimNet`], [`SimDisk`], and [`SimClock`].
//!
//! A seeded discrete-event scheduler interleaves node restarts, `ReleaseHold`
//! expiry, network deliveries (with seeded jitter), disk worker phases, disk
//! report delivery delays (`0..=80us`), standby copy/step turns, and
//! `MemberDriver` turns/ticks.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zr_base::Rng;
use zr_base::crc::crc32c;
use zr_blob::{BlobConfig as StoreBlobConfig, FileBlobStore, verify_blobs};
use zr_cluster::{
    AddressUse, AreaMark, BlobBody, BlobConfig as CopierBlobConfig, BlobCopier, BlobDone,
    BlobMembers, BlobMessage, BlobName, BlobOp, BlobOpId, BlobOutput, BlobRead,
    BlobStat as ClusterBlobStat, BlobWholeQuestion, Body, Bounded, ChangeAccepted, ChangeError,
    ChangeKind, Config, DEFAULT_CHANGE_HOLD, DiskDone, EntryBody, GroupArea, GroupRecord,
    IncarnationChange, MAX_REPLICAS, Member as ClusterMember, MemberChange, MemberRole, Members,
    MemoryStats, Message, OpenReader, QueryMode, ReadOnlyFence, ReadPoint, Replica, Role,
    TransferError, TransferStatus, Versions, draw_stint,
};
use zr_core::record::RecordView;
use zr_core::{
    App, BlobRef, BlobStat, BlobStore, IdemKey, Lsn, Nanos, PartitionRule, Refusal, RefusalCode,
    RoutingSeed, StoreError, Timestamp,
};
use zr_engine::{
    BlobPinFollower, BlobPins, Caller, Core, EngineConfig, Follower, Member, Outcome,
    SharedBlobStore, Wanted,
};
use zr_io::{Clock, Faults, SimClock, SimDisk};
use zr_runtime::{
    ActiveMembers, BootedStore, GroupConfig, GroupPartitionMetrics, GroupStandby, GroupTimeNote,
    Inbound, MemberDriver, MemberStepSink, PartitionBlobHub, PartitionBlobOutputs,
    PartitionBlobStartInput, PeerLinks, ReleaseGate, ReleaseHold, ReplicaDirs, ReplicaDiskQueue,
    ReplicaDiskStep, ReplicaDiskTrace, ReplicaDiskWorker, SnapshotNote, apply_partition_blob_start,
    boot_partition_store, boot_scan_replica_records, format_partition_with_area,
    send_retired_peer_notice,
};
use zr_store::segments::{PartKind, segment_file, segment_of};
use zr_testkit::Ledger;
use zr_testkit::inbox::{Command as InboxCommand, Inbox, Query as InboxQuery};
use zr_testkit::ledger::{Command as LedgerCommand, Query as LedgerQuery};
use zr_wal::batch::{
    BatchMark, batch_records, check_replica_batch_mark, decode_replica_batch_header_mark,
};

use super::blobs::{BlobChunkDamage, BlobWorldConfig, CLUSTER_BLOB_DIR};
use super::history::{ClusterRule, ClusterViolation, expected_change_result};
use super::store::{
    CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR, Held, LogStore, batch_of, batches_on,
    frames_on, parts_on,
};
use super::{ClusterConfig, MS, PARTITION, SIM_CLUSTER};
use crate::history::Rule;
use crate::net::{NetFaults, SimNet};

/// Default bounded peer inbox capacity matching the runtime's bounded queue.
const DEFAULT_PEER_INBOX_CAP: usize = 4096;
/// Default bounded disk queue capacity matching the runtime's bounded queue.
const DEFAULT_DISK_QUEUE_CAP: usize = 256;
/// Base Unix timestamp in milliseconds for simulated wall clocks.
const WALL_BASE_NS: u64 = 1_700_000_000_000 * MS;
/// First wire tag belonging to [`BlobMessage`] frames (`64..=72`).
const BLOB_TAG_MIN: u8 = 64;
/// Upper bound on simulated disk report delivery delay (`80us`).
const DISK_REPORT_MAX_DELAY_NS: Nanos = 80_000;
/// Number of snapshots retained by each simulated standby.
const KEEP_SNAPSHOTS: usize = 2;

/// Extra chaos counters tracked separately from the frozen
/// [`ShippedClusterReport`] value struct.
#[doc(hidden)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShippedChaosStats {
    /// Simultaneous majority (or all-node) crashes injected.
    pub majority_crashes: u64,
    /// Two-sided network partitions injected.
    pub two_sided_partitions: u64,
    /// Transient write/sync/dir-sync faults injected on faulty slots.
    pub disk_faults_injected: u64,
    /// `ReleaseHold` guards acquired and audited for log-file safety.
    pub release_holds: u64,
    /// `1` when this seed ran on `LogStore::Segments` / `SegmentsWith`.
    pub segment_seeds: u64,
    /// `1` when this seed ran on `LogStore::Batches`.
    pub batch_seeds: u64,
}

/// Configuration for a [`ShippedClusterWorld`] simulation.
#[derive(Clone, Debug)]
pub struct ShippedClusterConfig {
    /// Deterministic seed governing every random choice.
    pub seed: u64,
    /// Initial number of voting formation replicas (`1`, `3`, `5`, ...).
    pub replicas: u16,
    /// Additional spare node numbers in the node pool available to join via
    /// `Add` or `Replace` membership changes.
    pub spares: Vec<u16>,
    /// Log storage layout (`Batches` or `Segments`).
    pub store: LogStore,
    /// Network fault model for [`SimNet`].
    pub net: NetFaults,
    /// Unsynced-write crash fault model for [`SimDisk`].
    pub disk: Faults,
    /// Simulated per-phase disk latency bounds `(min, max)`.
    pub disk_latency: (Nanos, Nanos),
    /// Maximum per-node monotonic clock drift in parts per million.
    pub max_drift_ppm: u64,
    /// Maximum initial wall-clock offset across nodes.
    pub max_offset: Nanos,
    /// Records applied between standby snapshots (`u64::MAX` disables snapshots).
    pub snapshot_every: u64,
    /// Bounded peer inbox depth on `MemberDriver`.
    pub peer_inbox_cap: usize,
    /// Bounded FIFO disk queue depth on `ReplicaDiskQueue`.
    pub disk_queue_cap: usize,
    /// Optional consensus configuration hook applied to every node.
    pub tune: fn(&mut Config),
}

fn default_store_for_seed(seed: u64) -> LogStore {
    if std::env::var_os("ZR_SIM_STORE").is_some() {
        LogStore::from_env(seed)
    } else if seed.is_multiple_of(2) {
        LogStore::Batches
    } else {
        LogStore::segments(seed)
    }
}

impl ShippedClusterConfig {
    /// Builds a default addressed configuration alternating `LogStore::Batches`
    /// (even seeds) and `LogStore::segments(seed)` (odd seeds) when
    /// `ZR_SIM_STORE` is unset, varying `Faults` and `NetFaults` per seed.
    pub fn new(seed: u64, replicas: u16, spares: &[u16]) -> Self {
        let mut rng = Rng::new(seed ^ 0x51a9_d1a7_c0de_0001);
        let net_drop_den = rng.range(40, 120);
        let net_dup_den = rng.range(60, 200);
        let net_hold_den = rng.range(15, 40);
        let max_hold_ms = rng.range(10, 40);
        let net = NetFaults {
            latency: (50_000, rng.range(1_000_000, 3_000_000)),
            drop: (1, net_drop_den),
            duplicate: (1, net_dup_den),
            hold: (1, net_hold_den),
            max_hold: max_hold_ms * MS,
        };
        let disk = Faults {
            crash_keep: (1, rng.range(2, 5)),
            crash_tear: (1, rng.range(2, 5)),
            crash_scramble: (1, rng.range(2, 4)),
            ..Faults::default()
        };
        Self {
            seed,
            replicas,
            spares: spares.to_vec(),
            store: default_store_for_seed(seed),
            net,
            disk,
            disk_latency: (10_000, 150_000),
            max_drift_ppm: 50_000,
            max_offset: 2_000 * MS,
            snapshot_every: rng.range(12, 48),
            peer_inbox_cap: DEFAULT_PEER_INBOX_CAP,
            disk_queue_cap: DEFAULT_DISK_QUEUE_CAP,
            tune: default_tune,
        }
    }

    /// Builds a calm, low-latency configuration with zero packet loss and zero
    /// clock drift for directed tests.
    pub fn calm(seed: u64, replicas: u16, spares: &[u16]) -> Self {
        Self {
            seed,
            replicas,
            spares: spares.to_vec(),
            store: LogStore::Batches,
            net: NetFaults {
                latency: (200_000, 600_000),
                ..NetFaults::none()
            },
            disk: calm_disk_faults(),
            disk_latency: (5_000, 20_000),
            max_drift_ppm: 0,
            max_offset: 0,
            snapshot_every: 24,
            peer_inbox_cap: DEFAULT_PEER_INBOX_CAP,
            disk_queue_cap: DEFAULT_DISK_QUEUE_CAP,
            tune: default_tune,
        }
    }
}

fn default_tune(cfg: &mut Config) {
    cfg.heartbeat = 25 * MS;
    cfg.election_timeout = 180 * MS;
    cfg.request_timeout = 60 * MS;
    cfg.scrub_interval = 10 * MS;
}

fn lease_tune(cfg: &mut Config) {
    default_tune(cfg);
    cfg.query_mode = QueryMode::Lease;
    cfg.lease_duration = 120 * MS;
    cfg.max_clock_drift = 20 * MS;
}

/// Fault and workload schedule for [`run_shipped_cluster`] and
/// [`run_shipped_blobs`].
#[derive(Clone, Debug)]
pub struct ShippedClusterPlan {
    /// Total chaos steps to run before calming down and settling.
    pub steps: u64,
    /// Simulated time advanced per step.
    pub step_ns: Nanos,
    /// Probability `(num, den)` of issuing an idempotent client write per step.
    pub write_chance: (u64, u64),
    /// Probability `(num, den)` of issuing a client query per step.
    pub query_chance: (u64, u64),
    /// Probability `(num, den)` of crashing a replica (power loss) per step.
    pub crash_chance: (u64, u64),
    /// Probability `(num, den)` of cutting or healing links per step.
    pub partition_chance: (u64, u64),
    /// Probability `(num, den)` of damaging a batch on a faulty replica per step.
    pub corrupt_chance: (u64, u64),
    /// Probability `(num, den)` of driving an `Add`, `Replace`, or `Remove`
    /// membership change per step.
    pub change_chance: (u64, u64),
    /// Probability `(num, den)` of triggering a leadership transfer per step.
    pub transfer_chance: (u64, u64),
    /// Probability `(num, den)` of corrupting an in-flight blob chunk frame.
    pub blob_chunk_damage_chance: (u64, u64),
    /// Maximum simulated time allowed to settle once faults stop.
    pub settle_budget: Nanos,
}

impl Default for ShippedClusterPlan {
    fn default() -> Self {
        Self::chaos(240)
    }
}

impl ShippedClusterPlan {
    /// Balanced chaos plan exercising crashes, partitions, torn writes, batch
    /// and segment corruption, membership changes (`Add`/`Replace`/`Remove`),
    /// and leadership transfers through the shipped driver.
    pub fn chaos(steps: u64) -> Self {
        Self {
            steps,
            step_ns: 15 * MS,
            write_chance: (3, 4),
            query_chance: (1, 3),
            crash_chance: (1, 24),
            partition_chance: (1, 18),
            corrupt_chance: (1, 30),
            change_chance: (1, 16),
            transfer_chance: (1, 28),
            blob_chunk_damage_chance: (1, 16),
            settle_budget: 25_000 * MS,
        }
    }
}

/// Deterministic summary of a [`ShippedClusterWorld`] run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShippedClusterReport {
    /// Seed that produced this run.
    pub seed: u64,
    /// Number of simulation steps executed.
    pub steps: u64,
    /// Total `Output::Committed` notifications observed across replicas.
    pub commits: u64,
    /// Highest committed membership epoch observed.
    pub max_epoch: u32,
    /// Highest view number observed.
    pub max_view: u64,
    /// Client commands acknowledged `Outcome::Accepted`.
    pub accepted: u64,
    /// Client commands rejected by the application.
    pub rejected: u64,
    /// Client requests refused (including `NotLeader`).
    pub refused: u64,
    /// `NotLeader` refusals verified to carry a valid committed-record route.
    pub not_leader_routed: u64,
    /// Encoded peer frames sent through [`PeerLinks::send`] / `send_batch`.
    pub messages_sent: u64,
    /// Peer frames delivered from [`SimNet`] into `MemberDriver` or
    /// `PartitionBlobHub`.
    pub messages_delivered: u64,
    /// Total disk operations queued through `MemberDiskSink`.
    pub disk_ops: u64,
    /// Simulated node crashes injected.
    pub crashes: u64,
    /// Simulated node restarts performed.
    pub restarts: u64,
    /// Network partition cuts injected.
    pub partitions: u64,
    /// Membership changes (`Add`, `Replace`, `Remove`) completed durably.
    pub changes_completed: u64,
    /// Standby snapshots persisted durably.
    pub snapshots_saved: u64,
    /// Blobs uploaded to quorum through `PartitionBlobHub`.
    pub blobs_uploaded: u64,
    /// Cross-node blob loads verified intact.
    pub blobs_loaded: u64,
    /// In-flight blob chunks intentionally corrupted and recovered.
    pub blob_chunks_damaged: u64,
    /// Highest aggregated `replay_low_water` published by any primary.
    pub max_replay_low_water: Lsn,
    /// Settled log head across all surviving active members.
    pub settled_head: Lsn,
    /// Settled chain hash at `settled_head`.
    pub settled_hash: u64,
    /// Rule violations detected; empty means the run passed cleanly.
    pub violations: Vec<ClusterViolation>,
}

impl ShippedClusterReport {
    /// Returns `true` when zero invariant violations were recorded.
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

/// [`PeerLinks`] implementation forwarding every outbound message from
/// [`MemberDriver::after`] (and [`send_retired_peer_notice`]) into [`SimNet`].
struct SimPeerLinks {
    outbox: Mutex<Vec<(u16, u16, Bytes)>>,
    versions: Mutex<Vec<u16>>,
    stopped: AtomicBool,
}

impl SimPeerLinks {
    fn new(max_node: u16) -> Self {
        let len = usize::from(max_node)
            .saturating_add(1)
            .max(usize::from(MAX_REPLICAS));
        Self {
            outbox: Mutex::new(Vec::new()),
            versions: Mutex::new(vec![Versions::RELEASED.highest(); len]),
            stopped: AtomicBool::new(false),
        }
    }

    fn drain_outbox(&self) -> Vec<(u16, u16, Bytes)> {
        let mut guard = self
            .outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }

    fn reset_for_restart(&self) {
        self.stopped.store(false, Ordering::Release);
        let mut guard = self
            .outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }
}

impl PeerLinks for SimPeerLinks {
    fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if self.stopped.load(Ordering::Acquire) {
            return false;
        }
        let mut guard = self
            .outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push((to, version, message));
        true
    }

    fn send_batch(&self, to: u16, messages: &[(u16, Bytes)]) -> usize {
        if self.stopped.load(Ordering::Acquire) {
            return 0;
        }
        let mut guard = self
            .outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.reserve(messages.len());
        for (version, msg) in messages {
            guard.push((to, *version, msg.clone()));
        }
        messages.len()
    }

    fn versions(&self, into: &mut [u16]) {
        let guard = self
            .versions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let default_v = Versions::RELEASED.highest();
        for (idx, slot) in into.iter_mut().enumerate() {
            *slot = guard.get(idx).copied().unwrap_or(default_v);
        }
    }

    fn version(&self, node: u16) -> u16 {
        let guard = self
            .versions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let default_v = Versions::RELEASED.highest();
        guard.get(usize::from(node)).copied().unwrap_or(default_v)
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }
}

/// Recorded events emitted by [`MemberDriver`] during one step, applied to
/// world invariants and [`PartitionBlobHub`] immediately after each turn.
#[derive(Default)]
struct StepEvents {
    commits: Vec<(Lsn, bool)>,
    roles: Vec<(u32, u64, Role)>,
    members: Vec<(MemberRole, u64, u64, GroupRecord, Bytes)>,
    proposed: Vec<(u32, Option<Members>)>,
    retired: Option<GroupArea>,
    installed: Option<Lsn>,
    blob_roles: Vec<(Role, u64, bool)>,
    blob_questions: Vec<Option<BlobWholeQuestion>>,
    replay_low_water: Option<Lsn>,
    sends_sent: u64,
    disk_given: u64,
    boundaries: Option<Vec<(u32, Lsn, u64)>>,
    incarnation_changes: Vec<IncarnationChange>,
    leads: Option<bool>,
    time_note: Option<GroupTimeNote>,
    read_only_fence: Option<ReadOnlyFence>,
    active_members: Option<ActiveMembers>,
    metrics: Option<GroupPartitionMetrics>,
    memory_stats: Option<MemoryStats>,
    asked_core: Option<Lsn>,
    canceled_ask_core: bool,
    engine_left: bool,
}

struct SimStepSink {
    wants_blobs: bool,
    local_standby_pos: Lsn,
    events: StepEvents,
}

impl SimStepSink {
    fn new(wants_blobs: bool, local_standby_pos: Lsn) -> Self {
        Self {
            wants_blobs,
            local_standby_pos,
            events: StepEvents::default(),
        }
    }
}

impl MemberStepSink for SimStepSink {
    fn wants_blob_sync(&self) -> bool {
        self.wants_blobs
    }

    fn on_disk_given(&mut self, _woke: bool) {
        self.events.disk_given += 1;
    }

    fn on_sends_flushed(&mut self, sent: u64, _unsent: u64) {
        self.events.sends_sent += sent;
    }

    fn on_installed(&mut self, lsn: Lsn) {
        self.events.installed = Some(self.events.installed.map_or(lsn, |cur| cur.max(lsn)));
    }

    fn on_committed(&mut self, lsn: Lsn, is_primary: bool) {
        self.events.commits.push((lsn, is_primary));
    }

    fn on_role(&mut self, epoch: u32, view: u64, role: Role) {
        self.events.roles.push((epoch, view, role));
    }

    fn on_members(
        &mut self,
        role: MemberRole,
        stint: u64,
        view: u64,
        record: GroupRecord,
        record_bytes: Bytes,
    ) {
        self.events
            .members
            .push((role, stint, view, record, record_bytes));
    }

    fn on_proposed(&mut self, epoch: u32, proposed: Option<Members>) {
        self.events.proposed.push((epoch, proposed));
    }

    fn on_retired(&mut self, area: GroupArea) {
        self.events.retired = Some(area);
    }

    fn on_blob_role(&mut self, role: Role, fence_view: u64, loading_open_entry: bool) {
        self.events
            .blob_roles
            .push((role, fence_view, loading_open_entry));
    }

    fn on_blob_whole_question(&mut self, question: Option<BlobWholeQuestion>) {
        self.events.blob_questions.push(question);
    }

    fn on_replay_low_water(&mut self, lsn: Lsn) {
        self.events.replay_low_water = Some(lsn);
    }

    fn local_standby_pos(&self) -> Lsn {
        self.local_standby_pos
    }

    fn on_ask_core(&mut self, at: Lsn) {
        self.events.asked_core = Some(at);
    }

    fn on_cancel_ask_core(&mut self) {
        self.events.canceled_ask_core = true;
    }

    fn on_engine_left(&mut self) {
        self.events.engine_left = true;
    }

    fn on_time_note(&mut self, note: GroupTimeNote) {
        self.events.time_note = Some(note);
    }

    fn on_read_only_fence(&mut self, fence: ReadOnlyFence) {
        self.events.read_only_fence = Some(fence);
    }

    fn on_boundaries(&mut self, boundaries: Vec<(u32, Lsn, u64)>) {
        self.events.boundaries = Some(boundaries);
    }

    fn on_incarnation_changes(&mut self, changes: &[IncarnationChange]) {
        self.events.incarnation_changes.extend_from_slice(changes);
    }

    fn on_leads(&mut self, is_primary: bool) {
        self.events.leads = Some(is_primary);
    }

    fn on_active_members(&mut self, active: ActiveMembers) {
        self.events.active_members = Some(active);
    }

    fn on_metrics(&mut self, metrics: GroupPartitionMetrics) {
        self.events.metrics = Some(metrics);
    }

    fn on_memory_stats(&mut self, stats: MemoryStats) {
        self.events.memory_stats = Some(stats);
    }
}

/// Per-node blob subsystem wired directly to shipped [`PartitionBlobHub`].
struct NodeBlobs<A: App> {
    hub: PartitionBlobHub,
    store: SharedBlobStore,
    pins: Arc<BlobPins>,
    wanted: Arc<Wanted>,
    pin_follower: Option<BlobPinFollower<A>>,
    synced_targets: BTreeMap<u32, Lsn>,
    pending_ops: VecDeque<(BlobOpId, BlobOp)>,
    joined_dirty: bool,
    next_tick: Nanos,
    next_sweep: Nanos,
    swept: Timestamp,
}

/// Relied superblock state for `ClusterRule::NoOlderVote` and
/// `ClusterRule::SuperblockKept`.
#[derive(Copy, Clone, Debug)]
struct ReliedSb {
    generation: u64,
    epoch: u32,
    view: u64,
    voted_view: u64,
    recovering: bool,
}

/// Running replica state on one node slot.
struct RunningNode<A: App> {
    driver: MemberDriver<A, u64, ()>,
    disk_queue: ReplicaDiskQueue,
    worker: ReplicaDiskWorker,
    open: OpenReader,
    standby: GroupStandby<A>,
    blobs: Option<NodeBlobs<A>>,
    last_installed: Lsn,
    last_replay_floor_keep: Nanos,
    last_commit_seen: u64,
    last_record_captured: u64,
    last_drained_epoch: u32,
    boundaries: Vec<(u32, Lsn, u64)>,
    boundaries_gen: u64,
    need_peer_snapshot: bool,
    /// Discrete event timestamps (global simulated clock).
    disk_due: Option<Nanos>,
    disk_reports: VecDeque<(Nanos, DiskDone)>,
    standby_due: Nanos,
    driver_due: Nanos,
    blob_due: Nanos,
    plant_early_disk_ack: bool,
    plant_ignore_release_hold: bool,
}

impl<A: App> RunningNode<A> {
    fn local_standby_pos(&self) -> Lsn {
        self.standby
            .applied()
            .max(self.last_installed)
            .max(self.standby.newest())
    }
}

/// State of one node in the simulated pool.
struct NodeSlot<A: App> {
    node_id: u16,
    disk: SimDisk,
    clock: SimClock,
    drift_ppm: i64,
    links: SimPeerLinks,
    running: Option<RunningNode<A>>,
    retired: Option<GroupArea>,
    /// True once formatted (formation member or joined learner); false for an
    /// unused spare.
    formatted: bool,
    /// When a crashed node is scheduled to restart (if down).
    restart_at: Option<Nanos>,
    /// Earliest time this node may restart (used to respect `QueryMode::Lease`).
    earliest_restart: Nanos,
    /// Superblock / Cut / OneEntry oracle state across restarts.
    sb_relied: Option<ReliedSb>,
    sb_damaged: bool,
    last_durable_epoch: Option<u32>,
    r4_write_in_flight: Option<u32>,
    cut_off: BTreeSet<u64>,
    in_doubt: BTreeSet<u64>,
    on_disk: BTreeSet<u64>,
    plant_early_disk_ack: bool,
    plant_ignore_release_hold: bool,
}

impl<A: App> NodeSlot<A> {
    fn is_up(&self) -> bool {
        self.running.is_some()
    }
}

/// Snapshot of protected log files captured when a `ReleaseHold` is acquired.
struct HeldFilesSnapshot {
    files_by_slot: BTreeMap<usize, (u64, BTreeSet<String>)>,
    cut_or_removed_slots: BTreeSet<usize>,
}

/// Recorded superblock observation for R9 checking (`ClusterRule::Members`).
#[derive(Copy, Clone, Debug)]
struct ObservedSb {
    node_id: u16,
    epoch: u32,
    recovering: bool,
    commit: u64,
    base: u64,
}

/// Tracked in-flight client request for end-to-end outcome verification.
#[derive(Clone, Debug)]
struct PendingReq {
    slot: usize,
    submitted_on_primary: bool,
    idem: Option<IdemKey>,
    kind: ReqKind,
}

#[derive(Clone, Debug)]
struct AcceptedDeposit {
    lsn: Lsn,
    balance: Option<u64>,
}

#[derive(Clone, Debug)]
struct TrackedDeposit {
    key: Vec<u8>,
    amount: u64,
    in_flight: usize,
    ever_timed_out_or_dropped: bool,
    accepted: Option<AcceptedDeposit>,
}

#[derive(Clone, Debug)]
struct CompletedQuery {
    token: u64,
    key: Vec<u8>,
    position: Lsn,
    got: Option<u64>,
    invoked_seq: u64,
    answered_seq: u64,
}

#[derive(Clone, Debug)]
enum ReqKind {
    LedgerDeposit {
        key: Vec<u8>,
        amount: u64,
    },
    LedgerQuery {
        key: Vec<u8>,
        min_lsn: Lsn,
        invoked_seq: u64,
    },
    InboxDeliver {
        mailbox: Vec<u8>,
        blob: BlobRef,
    },
    InboxQuery,
    AppCommand,
    AppQuery,
}

/// Pending upload tracked for Rule R1 and end-to-end blob integrity checks.
#[derive(Clone, Debug)]
struct PendingUpload {
    node_slot: usize,
}

/// Pending cross-node blob load tracked for integrity checks.
#[derive(Clone, Debug)]
struct PendingLoad;

/// Deterministic simulated cluster driving the shipped `crates/runtime`
/// `MemberDriver`, `ReplicaDiskQueue`, `ReplicaDiskWorker`, `GroupStandby`,
/// `ReleaseGate`, and `PartitionBlobHub` over [`SimNet`], [`SimDisk`], and
/// [`SimClock`].
pub struct ShippedClusterWorld<A: App> {
    app: Arc<A>,
    cfg: ShippedClusterConfig,
    blob_cfg: Option<BlobWorldConfig>,
    rng: Rng,
    now: Nanos,
    net: SimNet,
    nodes: Vec<NodeSlot<A>>,
    node_to_slot: BTreeMap<u16, usize>,
    faulty_slots: BTreeSet<usize>,
    /// Slots on which batch/segment corruption has been injected during this run.
    corrupted_slots: BTreeSet<usize>,
    /// Global committed `(lsn -> chain_hash)` agreement oracle.
    committed_hashes: BTreeMap<u64, u64>,
    /// Global committed `(lsn -> raw record payload)` captured before log
    /// release prunes batch files.
    committed_records: BTreeMap<u64, Vec<u8>>,
    /// Highest-epoch durably written group record for [`ClusterRule::QuorumHeld`].
    durable_active_record: GroupRecord,
    /// Ground-truth durable batches per `(node_id, stint)` (`first -> chain_hash`).
    durable_held: BTreeMap<(u16, u64), BTreeMap<u64, u64>>,
    /// Highest durable snapshot/release base `(base_lsn, base_chain_hash)` per
    /// `(node_id, stint)`.
    durable_bases: BTreeMap<(u16, u64), (u64, u64)>,
    /// Committed batches checked by [`ClusterRule::QuorumHeld`] (`last -> (first, hash)`).
    committed_batches: BTreeMap<u64, (u64, u64)>,
    /// `(epoch, last)` pairs already reported for [`ClusterRule::QuorumHeld`].
    quorum_violated: BTreeSet<(u32, u64)>,
    /// Global `(epoch, view) -> primary_node` uniqueness oracle.
    primaries: BTreeMap<(u32, u64), u16>,
    /// Global `epoch -> GroupRecord` agreement oracle.
    epoch_records: BTreeMap<u32, GroupRecord>,
    /// Authorized membership changes keyed by `(target_epoch, kind)` for `Invented`.
    allowed_changes: BTreeMap<u32, Vec<(ChangeKind, MemberChange)>>,
    /// `(node_id, epoch)` R4 entries already entered across restarts (`OneEntry`).
    r4_entries_seen: BTreeSet<(u16, u32)>,
    /// Observed superblocks for R9 checking (`ClusterRule::Members`).
    observed_superblocks: Vec<ObservedSb>,
    /// Cumulative `replica.counters().anomalies` saved before crash/retire.
    accumulated_anomalies: u64,
    /// Active `ReleaseHold` guard and protected files snapshot, if any.
    release_gate: Arc<ReleaseGate>,
    active_release_hold: Option<(ReleaseHold, Nanos, HeldFilesSnapshot)>,
    /// Scheduled auto-heal time for the active partition, if any.
    partition_heal_at: Option<Nanos>,
    /// Per-idempotency-key lifecycle tracking for exact ledger replay.
    tracked_deposits: BTreeMap<u128, TrackedDeposit>,
    /// Highest position among drained `Outcome::Accepted` acknowledgements.
    max_accepted_lsn: Lsn,
    /// Monotonic event sequence counter for query invocation ordering.
    next_event_seq: u64,
    /// Completed `LedgerQuery::Balance` answers verified against replay.
    completed_queries: Vec<CompletedQuery>,
    /// Planted defect toggle causing the next balance query with `min_lsn > 0`
    /// to report a stale position `min_lsn - 1`.
    plant_stale_query: bool,
    /// Accepted idempotent blob deliveries (`Inbox` mode).
    accepted_blobs: BTreeMap<u128, (Vec<u8>, BlobRef)>,
    /// Ground-truth bytes of every uploaded blob (`BlobRef -> Bytes`).
    blob_bodies: BTreeMap<([u8; 32], u64), Bytes>,
    /// Completed uploads (`upload_id -> Result<BlobRef, Refusal>`).
    upload_results: BTreeMap<u64, Result<BlobRef, Refusal>>,
    /// Active in-flight uploads (`upload_id -> PendingUpload`).
    pending_uploads: BTreeMap<u64, PendingUpload>,
    /// Active in-flight remote loads (`load_id -> PendingLoad`).
    pending_loads: BTreeMap<u64, PendingLoad>,
    /// Completed remote loads (`load_id -> Result<Bytes, Refusal>`).
    load_results: BTreeMap<u64, Result<Bytes, Refusal>>,
    /// In-flight client requests (`token -> PendingReq`).
    pending_reqs: BTreeMap<u64, PendingReq>,
    /// Completed client outcomes (`token -> Outcome<A>`).
    outcomes: BTreeMap<u64, Outcome<A>>,
    next_token: u64,
    next_upload_id: u64,
    next_load_id: u64,
    blob_chunk_damage_chance: (u64, u64),
    blob_chunk_damage_mode: BlobChunkDamage,
    report: ShippedClusterReport,
    chaos: ShippedChaosStats,
}

impl ShippedClusterWorld<Ledger> {
    /// Creates a deterministic simulated cluster serving [`Ledger`] through
    /// the shipped `MemberDriver`.
    pub fn new_ledger(cfg: ShippedClusterConfig) -> Self {
        Self::new_inner(Arc::new(Ledger), cfg, None)
    }

    /// Submits an idempotent [`LedgerCommand::Deposit`] to `slot`, returning
    /// its tracking token.
    pub fn submit_deposit(
        &mut self,
        slot: usize,
        key: &[u8],
        idem: IdemKey,
        amount: u64,
    ) -> Option<u64> {
        let token = self.alloc_token();
        let node = self.nodes.get_mut(slot)?;
        let running = node.running.as_mut()?;
        let submitted_on_primary = running.driver.replica().role() == Role::Primary;
        let caller = Caller::key(key);
        running.driver.member_mut().command(
            token,
            &caller,
            Some(idem),
            LedgerCommand::Deposit(amount),
        );
        let entry = self
            .tracked_deposits
            .entry(idem.0)
            .or_insert_with(|| TrackedDeposit {
                key: key.to_vec(),
                amount,
                in_flight: 0,
                ever_timed_out_or_dropped: false,
                accepted: None,
            });
        entry.in_flight += 1;
        self.pending_reqs.insert(
            token,
            PendingReq {
                slot,
                submitted_on_primary,
                idem: Some(idem),
                kind: ReqKind::LedgerDeposit {
                    key: key.to_vec(),
                    amount,
                },
            },
        );
        self.drive_node_after(slot);
        Some(token)
    }

    /// Plants a second real deposit application onto `slot` using an untracked
    /// idempotency key so the ledger applies an extra `amount` to `key`.
    #[doc(hidden)]
    pub fn plant_untracked_deposit(&mut self, slot: usize, key: &[u8], amount: u64) -> Option<u64> {
        let token = self.alloc_token();
        let node = self.nodes.get_mut(slot)?;
        let running = node.running.as_mut()?;
        let caller = Caller::key(key);
        let idem = IdemKey(0xd00b_1e00_0000_0000_u128.saturating_add(u128::from(token)));
        running.driver.member_mut().command(
            token,
            &caller,
            Some(idem),
            LedgerCommand::Deposit(amount),
        );
        self.drive_node_after(slot);
        Some(token)
    }

    /// Plants a defect where the next balance query answered with
    /// `min_lsn > 0` reports a stale position `min_lsn - 1`.
    #[doc(hidden)]
    pub fn set_plant_stale_query(&mut self, on: bool) {
        self.plant_stale_query = on;
    }

    /// Submits a [`LedgerQuery::Balance`] query to `slot`, returning its
    /// tracking token.
    pub fn submit_balance_query(&mut self, slot: usize, key: &[u8]) -> Option<u64> {
        let token = self.alloc_token();
        let min_lsn = self.max_accepted_lsn;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        let invoked_seq = self.next_event_seq;
        let node = self.nodes.get_mut(slot)?;
        let clock_now = node.clock.now();
        let running = node.running.as_mut()?;
        let submitted_on_primary = running.driver.replica().role() == Role::Primary;
        let caller = Caller::key(key);
        let (replica, member, out) = running.driver.parts_mut();
        member.query(
            replica,
            clock_now,
            token,
            &caller,
            None,
            LedgerQuery::Balance,
            out,
        );
        self.pending_reqs.insert(
            token,
            PendingReq {
                slot,
                submitted_on_primary,
                idem: None,
                kind: ReqKind::LedgerQuery {
                    key: key.to_vec(),
                    min_lsn,
                    invoked_seq,
                },
            },
        );
        self.drive_node_after(slot);
        Some(token)
    }

    /// Checks every [`ClusterRule`] plus exact per-`IdemKey` replay of the
    /// committed log, balance query linearizability/values, and final
    /// [`Ledger`] state consistency across all surviving voting members.
    pub fn check_ledger(&mut self) -> ShippedClusterReport {
        self.check_common();
        let settled_head = self.report.settled_head;

        let mut all_keys: BTreeSet<Vec<u8>> = self
            .tracked_deposits
            .values()
            .map(|td| td.key.clone())
            .collect();
        for q in &self.completed_queries {
            all_keys.insert(q.key.clone());
        }

        let mut errs: Vec<(ClusterRule, String)> = Vec::new();
        // Full real-time monotonicity across completed queries.
        for (i, q1) in self.completed_queries.iter().enumerate() {
            for q2 in &self.completed_queries[i + 1..] {
                if q2.invoked_seq > q1.answered_seq && q2.position < q1.position {
                    errs.push((
                        ClusterRule::Linearizable,
                        format!(
                            "query {} (invoked={}, pos={}) preceded query {} (answered={}, pos={})",
                            q2.token,
                            q2.invoked_seq,
                            q2.position,
                            q1.token,
                            q1.answered_seq,
                            q1.position
                        ),
                    ));
                }
            }
        }
        let mut queries_by_pos: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for (idx, q) in self.completed_queries.iter().enumerate() {
            if q.position.0 > settled_head.0 {
                errs.push((
                    ClusterRule::Engine(Rule::Answers),
                    format!(
                        "query {} answered at position {} past settled head {settled_head}",
                        q.token, q.position
                    ),
                ));
            } else {
                queries_by_pos.entry(q.position.0).or_default().push(idx);
            }
        }

        let engine_cfg = EngineConfig {
            partition: PARTITION,
            ..EngineConfig::default()
        };
        let mut core = Core::new(
            Arc::clone(&self.app),
            PARTITION,
            engine_cfg.idem_entries,
            engine_cfg.idem_bytes,
        );
        let mut idem_occurrences: BTreeMap<u128, Vec<(u64, u64)>> = BTreeMap::new();

        if let Some(indices) = queries_by_pos.remove(&0) {
            for idx in indices {
                let q = &self.completed_queries[idx];
                let want = core.state().balance(&q.key);
                if q.got != Some(want) {
                    errs.push((
                        ClusterRule::Engine(Rule::Answers),
                        format!(
                            "query {} for {:?} answered {:?} at position 0, replayed balance is {want}",
                            q.token, q.key, q.got
                        ),
                    ));
                }
            }
        }

        for lsn in 1..=settled_head.0 {
            let Some(raw) = self.committed_records.get(&lsn) else {
                errs.push((
                    ClusterRule::Engine(Rule::Lost),
                    format!("committed record at lsn {lsn} missing from captured log"),
                ));
                break;
            };
            if let Err(e) = core.apply_record(Lsn(lsn), raw) {
                errs.push((
                    ClusterRule::Engine(Rule::Diverged),
                    format!("committed log failed to replay at lsn {lsn}: {e}"),
                ));
                break;
            }
            match zr_wal::parse_enveloped_record_view(raw) {
                Ok((_, view)) if view.body.is_none() && view.incarnation.is_none() => {
                    all_keys.insert(view.key.to_vec());
                    match view.idem {
                        Some(idem) => {
                            if !self.tracked_deposits.contains_key(&idem.0) {
                                errs.push((
                                    ClusterRule::Engine(Rule::Invented),
                                    format!(
                                        "committed log contains unknown idempotency key {} at lsn {lsn}",
                                        idem.0
                                    ),
                                ));
                            }
                            let bal_after = core.state().balance(view.key);
                            let occ = idem_occurrences.entry(idem.0).or_default();
                            if let Some((prev_lsn, _)) = occ.first() {
                                errs.push((
                                    ClusterRule::Engine(Rule::Duplicate),
                                    format!(
                                        "idempotency key {} appeared at both lsn {prev_lsn} and lsn {lsn}",
                                        idem.0
                                    ),
                                ));
                            }
                            occ.push((lsn, bal_after));
                        }
                        None => {
                            errs.push((
                                ClusterRule::Engine(Rule::Invented),
                                format!(
                                    "committed log contains unexpected unkeyed ledger record at lsn {lsn}"
                                ),
                            ));
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    errs.push((
                        ClusterRule::Engine(Rule::Invented),
                        format!("committed record at lsn {lsn} failed to parse: {e}"),
                    ));
                }
            }
            if let Some(indices) = queries_by_pos.remove(&lsn) {
                for idx in indices {
                    let q = &self.completed_queries[idx];
                    let want = core.state().balance(&q.key);
                    if q.got != Some(want) {
                        errs.push((
                            ClusterRule::Engine(Rule::Answers),
                            format!(
                                "query {} for {:?} answered {:?} at position {lsn}, replayed balance is {want}",
                                q.token, q.key, q.got
                            ),
                        ));
                    }
                }
            }
        }

        // Exact per-IdemKey classification against replayed log occurrences.
        for (&idem, td) in &self.tracked_deposits {
            let occ = idem_occurrences
                .get(&idem)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if let Some(acc) = &td.accepted {
                let acc_bal = acc.balance;
                match occ {
                    [] => errs.push((
                        ClusterRule::Engine(Rule::Lost),
                        format!(
                            "accepted deposit idem={idem} (key={:?}, amount={}) at {} missing from settled log",
                            td.key, td.amount, acc.lsn
                        ),
                    )),
                    [(lsn, bal)] => {
                        if *lsn != acc.lsn.0 {
                            errs.push((
                                ClusterRule::Engine(Rule::Lost),
                                format!(
                                    "accepted deposit idem={idem} reported lsn {}, found at lsn {lsn}",
                                    acc.lsn
                                ),
                            ));
                        }
                        if acc_bal != Some(*bal) {
                            errs.push((
                                ClusterRule::Engine(Rule::Answers),
                                format!(
                                    "accepted deposit idem={idem} reported balance {acc_bal:?}, replayed balance at lsn {lsn} is {bal}"
                                ),
                            ));
                        }
                    }
                    many => errs.push((
                        ClusterRule::Engine(Rule::Duplicate),
                        format!(
                            "accepted deposit idem={idem} appeared {} times in settled log: {many:?}",
                            many.len()
                        ),
                    )),
                }
            } else if td.in_flight == 0 && !td.ever_timed_out_or_dropped {
                if !occ.is_empty() {
                    errs.push((
                        ClusterRule::Engine(Rule::Invented),
                        format!(
                            "refused deposit idem={idem} (key={:?}, amount={}) appeared in settled log: {occ:?}",
                            td.key, td.amount
                        ),
                    ));
                }
            } else if occ.len() > 1 {
                errs.push((
                    ClusterRule::Engine(Rule::Duplicate),
                    format!(
                        "unknown deposit idem={idem} appeared {} times in settled log: {occ:?}",
                        occ.len()
                    ),
                ));
            }
        }

        let expected_balances: BTreeMap<Vec<u8>, u64> = all_keys
            .into_iter()
            .map(|k| {
                let b = core.state().balance(&k);
                (k, b)
            })
            .collect();

        let active_slots: Vec<usize> = self
            .active_record()
            .map(|rec| {
                rec.members
                    .iter()
                    .filter_map(|m| self.node_to_slot.get(&m.node).copied())
                    .collect()
            })
            .unwrap_or_default();
        for slot in active_slots {
            let node_id = self.nodes[slot].node_id;
            if let Some(running) = self.nodes[slot].running.as_ref()
                && running.driver.replica().member_role() == MemberRole::Member
                && let Some(standby_core) = running.standby.core()
            {
                let state = standby_core.state();
                for (key, &want) in &expected_balances {
                    let got = state.balance(key);
                    if got != want {
                        errs.push((
                            ClusterRule::Engine(Rule::Diverged),
                            format!(
                                "node {node_id} standby balance for {key:?} is {got}, replayed log has {want}"
                            ),
                        ));
                    }
                }
                if let Some(engine) = running.driver.member().engine() {
                    for (key, &want) in &expected_balances {
                        let got = engine.state().balance(key);
                        if got != want {
                            errs.push((
                                ClusterRule::Engine(Rule::Diverged),
                                format!(
                                    "node {node_id} primary engine balance for {key:?} is {got}, replayed log has {want}"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        for (rule, detail) in errs {
            self.broke(rule, detail);
        }
        self.report.clone()
    }
}

impl ShippedClusterWorld<Inbox> {
    /// Creates a deterministic simulated cluster serving [`Inbox`] with
    /// replicated blobs driven by shipped `MemberDriver` and shipped
    /// `PartitionBlobHub` on every node's [`SimDisk`].
    pub fn new_blobs(cfg: ShippedClusterConfig, blob_cfg: BlobWorldConfig) -> Self {
        Self::new_inner(Arc::new(Inbox), cfg, Some(blob_cfg))
    }

    /// Submits an idempotent [`InboxCommand::Deliver`] referencing `blob` to
    /// `slot`, returning its tracking token.
    pub fn submit_deliver(
        &mut self,
        slot: usize,
        mailbox: &[u8],
        idem: IdemKey,
        blob: BlobRef,
    ) -> Option<u64> {
        let token = self.alloc_token();
        let node = self.nodes.get_mut(slot)?;
        let running = node.running.as_mut()?;
        let submitted_on_primary = running.driver.replica().role() == Role::Primary;
        let caller = Caller::key(mailbox);
        running.driver.member_mut().command(
            token,
            &caller,
            Some(idem),
            InboxCommand::Deliver(blob),
        );
        self.pending_reqs.insert(
            token,
            PendingReq {
                slot,
                submitted_on_primary,
                idem: Some(idem),
                kind: ReqKind::InboxDeliver {
                    mailbox: mailbox.to_vec(),
                    blob,
                },
            },
        );
        self.drive_node_after(slot);
        Some(token)
    }

    /// Submits an [`InboxQuery::Count`] query to `slot`.
    pub fn submit_inbox_query(&mut self, slot: usize, mailbox: &[u8]) -> Option<u64> {
        let token = self.alloc_token();
        let node = self.nodes.get_mut(slot)?;
        let clock_now = node.clock.now();
        let running = node.running.as_mut()?;
        let submitted_on_primary = running.driver.replica().role() == Role::Primary;
        let caller = Caller::key(mailbox);
        let (replica, member, out) = running.driver.parts_mut();
        member.query(
            replica,
            clock_now,
            token,
            &caller,
            None,
            InboxQuery::Count,
            out,
        );
        self.pending_reqs.insert(
            token,
            PendingReq {
                slot,
                submitted_on_primary,
                idem: None,
                kind: ReqKind::InboxQuery,
            },
        );
        self.drive_node_after(slot);
        Some(token)
    }

    /// Stages `data` into `slot`'s local [`FileBlobStore`] and submits a
    /// quorum replication offer to `slot`'s shipped `PartitionBlobHub`.
    pub fn store_blob(&mut self, slot: usize, data: Bytes) -> Result<u64, Refusal> {
        let Some(blob_cfg) = self.blob_cfg.clone() else {
            return Err(Refusal::new(
                RefusalCode::Unsupported,
                "blob replication is not enabled",
            ));
        };
        let upload_id = self.next_upload_id;
        self.next_upload_id += 1;

        let (clock_now, wall_now) = {
            let Some(node) = self.nodes.get(slot) else {
                return Err(Refusal::not_leader(None, "unknown node slot"));
            };
            (node.clock.now(), node.clock.wall())
        };
        let expires = if blob_cfg.staging {
            wall_now.0.saturating_add(blob_cfg.blob_ttl).max(1)
        } else {
            0
        };

        let (blob, sha256, mut out) = {
            let Some(running) = self.nodes[slot].running.as_mut() else {
                return Err(Refusal::not_leader(None, "node is down"));
            };
            let Some(blobs) = running.blobs.as_mut() else {
                return Err(Refusal::new(
                    RefusalCode::Unsupported,
                    "node has no blob store",
                ));
            };
            let (blob, sha256) = {
                let mut store = blobs
                    .store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let wid = store.begin().map_err(|e| {
                    Refusal::new(RefusalCode::Unavailable, format!("blob begin: {e}"))
                })?;
                if let Err(e) = store.write(wid, &data) {
                    store.abort(wid);
                    return Err(Refusal::new(
                        RefusalCode::Unavailable,
                        format!("blob write: {e}"),
                    ));
                }
                let blob = if expires != 0 {
                    store.finish_staged(wid, Timestamp(expires))
                } else {
                    store.finish(wid)
                }
                .map_err(|e| Refusal::new(RefusalCode::Unavailable, format!("blob finish: {e}")))?;
                let stat = store
                    .stat(&blob)
                    .map_err(|e| Refusal::new(RefusalCode::Unavailable, format!("blob stat: {e}")))?
                    .ok_or_else(|| {
                        Refusal::new(RefusalCode::Unavailable, "missing freshly stored blob")
                    })?;
                (blob, stat.sha256)
            };
            let mut out = PartitionBlobOutputs::default();
            blobs.hub.submit_offer(
                clock_now, PARTITION, upload_id, blob, sha256, expires, &mut out,
            )?;
            (blob, sha256, out)
        };
        let _ = sha256;
        self.pending_uploads
            .insert(upload_id, PendingUpload { node_slot: slot });
        self.blob_bodies.insert((blob.hash, blob.len), data);
        self.dispatch_blob_outputs(slot, &mut out);
        Ok(upload_id)
    }

    /// Takes the finished upload result for `upload_id`, if complete.
    pub fn take_blob_stored(&mut self, upload_id: u64) -> Option<Result<BlobRef, Refusal>> {
        self.upload_results.remove(&upload_id)
    }

    /// Requests `blob` on `slot`, reading locally if held or fetching from
    /// peers through `slot`'s shipped `PartitionBlobHub`.
    pub fn load_blob(&mut self, slot: usize, blob: BlobRef) -> Result<u64, Refusal> {
        let load_id = self.next_load_id;
        self.next_load_id += 1;
        let clock_now = self
            .nodes
            .get(slot)
            .ok_or_else(|| Refusal::not_leader(None, "unknown node slot"))?
            .clock
            .now();
        let mut out = PartitionBlobOutputs::default();
        let local_bytes = {
            let Some(running) = self.nodes[slot].running.as_mut() else {
                return Err(Refusal::not_leader(None, "node is down"));
            };
            let Some(blobs) = running.blobs.as_mut() else {
                return Err(Refusal::new(
                    RefusalCode::Unsupported,
                    "node has no blob store",
                ));
            };
            let maybe_local = {
                let mut store = blobs
                    .store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match try_read_whole_blob(&**store, &blob) {
                    Ok(Some(bytes)) => Ok(Some(bytes)),
                    Ok(None) => Ok(None),
                    Err(StoreError::Corrupt(_)) => {
                        let expires = match store.quarantine(&blob) {
                            Ok(Some(Some(exp))) => exp.0.max(1),
                            Ok(Some(None)) | Ok(None) => 0,
                            Err(e) => {
                                return Err(Refusal::new(
                                    RefusalCode::Unavailable,
                                    format!("blob quarantine: {e}"),
                                ));
                            }
                        };
                        Err(expires)
                    }
                    Err(e) => {
                        return Err(Refusal::new(
                            RefusalCode::Unavailable,
                            format!("blob read: {e}"),
                        ));
                    }
                }
            };
            match maybe_local {
                Ok(Some(bytes)) => Some(bytes),
                Ok(None) => {
                    blobs
                        .hub
                        .submit_load(clock_now, PARTITION, load_id, blob, &mut out)?;
                    None
                }
                Err(expires) => {
                    blobs.joined_dirty = true;
                    blobs
                        .hub
                        .note_corrupt(clock_now, Some(PARTITION), blob, expires, &mut out);
                    blobs
                        .hub
                        .submit_load(clock_now, PARTITION, load_id, blob, &mut out)?;
                    None
                }
            }
        };
        if let Some(bytes) = local_bytes {
            self.report.blobs_loaded += 1;
            self.load_results.insert(load_id, Ok(bytes));
        } else {
            self.pending_loads.insert(load_id, PendingLoad);
            self.dispatch_blob_outputs(slot, &mut out);
        }
        Ok(load_id)
    }

    /// Takes the completed load result for `load_id`, if available.
    pub fn take_blob_loaded(&mut self, load_id: u64) -> Option<Result<Bytes, Refusal>> {
        self.load_results.remove(&load_id)
    }

    /// Configures wire chunk corruption probability and mode for blob transfers.
    pub fn damage_blob_chunks(&mut self, chance: (u64, u64), mode: BlobChunkDamage) {
        self.blob_chunk_damage_chance = chance;
        self.blob_chunk_damage_mode = mode;
    }

    /// Checks every [`ClusterRule`], verifies every surviving replica's
    /// [`FileBlobStore`] with [`verify_blobs`], and verifies that every
    /// committed [`Inbox`] blob reads back byte-for-byte intact on every
    /// surviving whole voting member.
    pub fn check_blobs(&mut self) -> ShippedClusterReport {
        self.check_common();
        let mut expected_mailboxes: BTreeMap<Vec<u8>, BTreeSet<([u8; 32], u64)>> = BTreeMap::new();
        let mut committed_refs: BTreeSet<([u8; 32], u64)> = BTreeSet::new();
        for (mailbox, blob) in self.accepted_blobs.values() {
            expected_mailboxes
                .entry(mailbox.clone())
                .or_default()
                .insert((blob.hash, blob.len));
            committed_refs.insert((blob.hash, blob.len));
        }
        let active_slots: Vec<usize> = self
            .active_record()
            .map(|rec| {
                rec.members
                    .iter()
                    .filter_map(|m| self.node_to_slot.get(&m.node).copied())
                    .collect()
            })
            .unwrap_or_default();
        let mut reference_mailboxes: Option<BTreeMap<Vec<u8>, Vec<BlobRef>>> = None;
        for &slot in &active_slots {
            let Some(running) = self.nodes[slot].running.as_ref() else {
                continue;
            };
            if running.driver.replica().member_role() != MemberRole::Member {
                continue;
            }
            let Some(core) = running.standby.core() else {
                continue;
            };
            for blobs in core.state().mailboxes.values() {
                for b in blobs {
                    committed_refs.insert((b.hash, b.len));
                }
            }
            let mb = &core.state().mailboxes;
            match &reference_mailboxes {
                None => reference_mailboxes = Some(mb.clone()),
                Some(ref_mb) if ref_mb != mb => {
                    self.broke(
                        ClusterRule::Engine(Rule::Diverged),
                        format!(
                            "node {} Inbox standby mailboxes diverged from peer",
                            self.nodes[slot].node_id
                        ),
                    );
                }
                Some(_) => {}
            }
        }
        for slot in active_slots {
            let mut errs = Vec::new();
            let node_id = self.nodes[slot].node_id;
            if let Some(running) = self.nodes[slot].running.as_ref()
                && running.driver.replica().member_role() == MemberRole::Member
                && let Some(core) = running.standby.core()
            {
                let dir = self.nodes[slot].disk.dir(CLUSTER_BLOB_DIR);
                match verify_blobs(&*dir, false) {
                    Ok(report) => {
                        if !report.is_clean() {
                            errs.push((
                                ClusterRule::Blobs,
                                format!(
                                    "node {node_id} verify_blobs reported findings: {:?}",
                                    report.findings
                                ),
                            ));
                        }
                    }
                    Err(err) => {
                        errs.push((
                            ClusterRule::Blobs,
                            format!("node {node_id} verify_blobs failed: {err}"),
                        ));
                    }
                }
                let state = core.state();
                for (mailbox, want_blobs) in &expected_mailboxes {
                    let got_set: BTreeSet<([u8; 32], u64)> = state
                        .mailboxes
                        .get(mailbox)
                        .into_iter()
                        .flatten()
                        .map(|b| (b.hash, b.len))
                        .collect();
                    for key in want_blobs {
                        if !got_set.contains(key) {
                            errs.push((
                                ClusterRule::Engine(Rule::Lost),
                                format!(
                                    "node {node_id} standby missing committed blob {key:?} in mailbox {mailbox:?}"
                                ),
                            ));
                        }
                    }
                }
                if let Some(blobs) = running.blobs.as_ref() {
                    if !blobs.hub.all_active_whole() {
                        errs.push((
                            ClusterRule::Blobs,
                            format!("node {node_id} blob hub not whole after settling"),
                        ));
                    }
                    let store = blobs
                        .store
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for &(hash, len) in &committed_refs {
                        let bref = BlobRef { hash, len };
                        match read_whole_blob(&**store, &bref) {
                            Some(got) => {
                                if let Some(expected) = self.blob_bodies.get(&(hash, len))
                                    && got != *expected
                                {
                                    errs.push((
                                        ClusterRule::Blobs,
                                        format!(
                                            "node {node_id} blob {bref:?} content mismatch ({} vs {} bytes)",
                                            got.len(),
                                            expected.len()
                                        ),
                                    ));
                                }
                            }
                            None => {
                                errs.push((
                                    ClusterRule::Blobs,
                                    format!(
                                        "node {node_id} missing committed blob {bref:?} after settling"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            for (rule, detail) in errs {
                self.broke(rule, detail);
            }
        }
        self.report.clone()
    }
}

impl<A: App> ShippedClusterWorld<A> {
    /// Creates a deterministic simulated cluster serving an arbitrary [`App`]
    /// through the shipped `MemberDriver`.
    pub fn with_app(app: A, cfg: ShippedClusterConfig) -> Self {
        Self::new_inner(Arc::new(app), cfg, None)
    }

    /// Submits an application command to `slot`, returning its tracking token.
    pub fn submit_command(
        &mut self,
        slot: usize,
        key: &[u8],
        idem: Option<IdemKey>,
        command: A::Command,
    ) -> Option<u64> {
        let token = self.alloc_token();
        let node = self.nodes.get_mut(slot)?;
        let running = node.running.as_mut()?;
        let submitted_on_primary = running.driver.replica().role() == Role::Primary;
        let caller = Caller::key(key);
        running
            .driver
            .member_mut()
            .command(token, &caller, idem, command);
        self.pending_reqs.insert(
            token,
            PendingReq {
                slot,
                submitted_on_primary,
                idem,
                kind: ReqKind::AppCommand,
            },
        );
        self.drive_node_after(slot);
        Some(token)
    }

    /// Submits an application query to `slot`, returning its tracking token.
    pub fn submit_query(&mut self, slot: usize, key: &[u8], query: A::Query) -> Option<u64> {
        let token = self.alloc_token();
        let node = self.nodes.get_mut(slot)?;
        let clock_now = node.clock.now();
        let running = node.running.as_mut()?;
        let submitted_on_primary = running.driver.replica().role() == Role::Primary;
        let caller = Caller::key(key);
        let (replica, member, out) = running.driver.parts_mut();
        member.query(replica, clock_now, token, &caller, None, query, out);
        self.pending_reqs.insert(
            token,
            PendingReq {
                slot,
                submitted_on_primary,
                idem: None,
                kind: ReqKind::AppQuery,
            },
        );
        self.drive_node_after(slot);
        Some(token)
    }

    /// Borrows `slot`'s standby application state, if running.
    pub fn standby_state(&self, slot: usize) -> Option<&A::State> {
        self.nodes
            .get(slot)?
            .running
            .as_ref()
            .and_then(|r| r.standby.core())
            .map(Core::state)
    }

    /// Returns `slot`'s committed [`ReadOnlyFence`] state, if running.
    pub fn replica_fence(&self, slot: usize) -> Option<&ReadOnlyFence> {
        self.replica(slot).map(Replica::read_only_fence)
    }

    /// Submits a cluster-wide read-only write fence at `fence_epoch` on `slot`.
    pub fn fence_read_only(&mut self, slot: usize, fence_epoch: u64) -> Result<Lsn, Refusal> {
        let Some(node) = self.nodes.get_mut(slot) else {
            return Err(Refusal::not_leader(None, "unknown node slot"));
        };
        let Some(running) = node.running.as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "node is down"));
        };
        let (replica, member, out) = running.driver.parts_mut();
        let res = member.fence_read_only(replica, fence_epoch, out);
        self.drive_node_after(slot);
        res
    }

    /// Submits a cluster-wide unfence at strictly higher `new_epoch` on `slot`.
    pub fn unfence_read_only(&mut self, slot: usize, new_epoch: u64) -> Result<Lsn, Refusal> {
        let Some(node) = self.nodes.get_mut(slot) else {
            return Err(Refusal::not_leader(None, "unknown node slot"));
        };
        let Some(running) = node.running.as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "node is down"));
        };
        let (replica, member, out) = running.driver.parts_mut();
        let res = member.unfence_read_only(replica, new_epoch, out);
        self.drive_node_after(slot);
        res
    }

    /// Enables or disables the planted early-disk-ack defect on `slot`'s
    /// shipped [`ReplicaDiskWorker`].
    #[doc(hidden)]
    pub fn set_plant_early_disk_ack(&mut self, slot: usize, on: bool) {
        if let Some(node) = self.nodes.get_mut(slot) {
            node.plant_early_disk_ack = on;
            if let Some(running) = node.running.as_mut() {
                running.plant_early_disk_ack = on;
                running.worker.set_plant_early_ack(on);
            }
        }
    }

    /// Enables or disables the planted `ReleaseHold`-bypass defect on `slot`'s
    /// shipped [`ReplicaDiskWorker`].
    #[doc(hidden)]
    pub fn set_plant_ignore_release_hold(&mut self, slot: usize, on: bool) {
        if let Some(node) = self.nodes.get_mut(slot) {
            node.plant_ignore_release_hold = on;
            if let Some(running) = node.running.as_mut() {
                running.plant_ignore_release_hold = on;
                running.worker.set_plant_ignore_release_hold(on);
            }
        }
    }

    /// Acquires a [`ReleaseHold`] against the shared runtime [`ReleaseGate`].
    #[doc(hidden)]
    pub fn acquire_release_hold(&self) -> ReleaseHold {
        ReleaseGate::acquire(self.release_gate.clone())
    }

    /// Acquires an audited [`ReleaseHold`] tracked by `active_release_hold` so
    /// [`Self::drop_release_hold_audited`] checks that no protected log file was
    /// removed while the hold was active.
    #[doc(hidden)]
    pub fn acquire_release_hold_audited(&mut self) -> bool {
        self.acquire_release_hold_with_deadline(u64::MAX)
    }

    /// Audits the active [`ReleaseHold`] snapshot (emitting
    /// [`ClusterRule::Durability`] if a protected file vanished) and drops the
    /// hold, waking any deferred disk releases.
    #[doc(hidden)]
    pub fn drop_release_hold_audited(&mut self) {
        if self.active_release_hold.is_some() {
            self.drop_release_hold_and_wake();
        }
    }

    /// Returns extra chaos counters collected during this run.
    #[doc(hidden)]
    pub fn chaos_stats(&self) -> ShippedChaosStats {
        self.chaos.clone()
    }

    /// Crashes `slot` (dropping all in-memory state and unsynced writes) and
    /// immediately boots it again from its [`SimDisk`].
    pub fn restart_node(&mut self, slot: usize) {
        if slot >= self.nodes.len() {
            return;
        }
        self.record_node_anomalies(slot);
        if self.nodes[slot].running.is_some() {
            self.nodes[slot].links.stop();
            self.nodes[slot].running = None;
            self.drop_pending_for_slot(slot);
            self.nodes[slot].disk.crash();
            if let Some((_, _, ref mut snap)) = self.active_release_hold {
                snap.cut_or_removed_slots.insert(slot);
            }
            self.net.drop_in_flight_for(slot as u16);
            self.report.crashes += 1;
        }
        self.nodes[slot].restart_at = None;
        self.boot_node(slot, true);
    }

    /// Crashes every active member simultaneously, restarts them all, settles
    /// the group, and checks [`ClusterRule::Durability`].
    #[doc(hidden)]
    pub fn crash_all_and_restart(&mut self) {
        let min_delay = self.min_restart_delay();
        let active: Vec<usize> = self
            .active_record()
            .map(|rec| {
                rec.members
                    .iter()
                    .filter_map(|m| self.slot_of(m.node))
                    .collect()
            })
            .unwrap_or_else(|| (0..self.nodes.len()).collect());
        if active.is_empty() {
            return;
        }
        for &slot in &active {
            if self.nodes[slot].is_up() {
                self.crash(slot, min_delay);
            }
        }
        self.chaos.majority_crashes += 1;
        if min_delay > 0 {
            self.advance(min_delay);
        }
        for &slot in &active {
            if self.nodes[slot].formatted
                && self.nodes[slot].running.is_none()
                && self.nodes[slot].retired.is_none()
            {
                self.nodes[slot].restart_at = None;
                self.boot_node(slot, true);
            }
        }
        if !self.settle(15_000 * MS) {
            let why = self
                .settle_blocker()
                .unwrap_or_else(|| "unknown".to_string());
            self.broke(
                ClusterRule::Liveness,
                format!("cluster did not settle after crash_all_and_restart ({why})"),
            );
            return;
        }
        self.verify_durability_after_full_restart(&active);
    }

    fn verify_durability_after_full_restart(&mut self, active: &[usize]) {
        let mut errs = Vec::new();
        for &slot in active {
            let node_id = self.nodes[slot].node_id;
            let Some(running) = self.nodes[slot].running.as_ref() else {
                continue;
            };
            let r = running.driver.replica();
            let base = r.base().0;
            let head = r.head().0;
            for (&lsn, &hash) in &self.committed_hashes {
                if lsn <= base {
                    continue;
                }
                if lsn > head {
                    errs.push(format!(
                        "node {node_id} head {head} lost committed lsn {lsn} after full power loss"
                    ));
                    break;
                }
                if let Some(got) = r.chain_hash_at(Lsn(lsn))
                    && got != hash
                {
                    errs.push(format!(
                        "node {node_id} lsn {lsn} hash {got:#x} != committed {hash:#x} after full power loss"
                    ));
                }
            }
            for (&idem, td) in &self.tracked_deposits {
                if let Some(acc) = &td.accepted
                    && acc.lsn.0 > base
                    && acc.lsn.0 > head
                {
                    errs.push(format!(
                        "node {node_id} lost accepted deposit idem={idem} at {} after full power loss",
                        acc.lsn
                    ));
                }
            }
        }
        for detail in errs {
            self.broke(ClusterRule::Durability, detail);
        }
    }

    fn group_config_for(&self, node_id: u16) -> GroupConfig {
        let mut gcfg = GroupConfig::new(SIM_CLUSTER, node_id, self.cfg.replicas, RoutingSeed::NONE);
        match self.cfg.store {
            LogStore::Batches => {
                gcfg = gcfg.with_batch_files();
            }
            LogStore::Segments(shape) | LogStore::SegmentsWith { shape, .. } => {
                let (reuse, group) = self.cfg.store.segment_options().unwrap_or((0, false));
                gcfg = gcfg
                    .with_segment_shape(shape)
                    .with_reuse_segments(reuse)
                    .with_group_appends(group)
                    .with_data_sync_writes(true);
            }
        }
        gcfg
    }

    fn replica_dirs_for(disk: &SimDisk) -> ReplicaDirs {
        ReplicaDirs {
            log: disk.dir(CLUSTER_LOG_DIR),
            meta: disk.dir(CLUSTER_META_DIR),
            snapshots: Some(disk.dir(CLUSTER_SNAP_DIR)),
            keep_snapshots: KEEP_SNAPSHOTS,
        }
    }

    fn min_restart_delay(&self) -> Nanos {
        let probe = self.replica_config(0);
        if probe.query_mode == QueryMode::Lease {
            probe.lease_duration.saturating_add(10 * MS)
        } else {
            0
        }
    }

    fn record_node_anomalies(&mut self, slot: usize) {
        if let Some(running) = self.nodes.get(slot).and_then(|n| n.running.as_ref()) {
            self.accumulated_anomalies = self
                .accumulated_anomalies
                .saturating_add(running.driver.replica().counters().anomalies);
        }
    }

    fn new_inner(
        app: Arc<A>,
        cfg: ShippedClusterConfig,
        blob_cfg: Option<BlobWorldConfig>,
    ) -> Self {
        let mut rng = Rng::new(cfg.seed ^ 0x4d65_6d44_7269_7665);
        let mut node_ids: Vec<u16> = (0..cfg.replicas).collect();
        for &spare in &cfg.spares {
            if !node_ids.contains(&spare) {
                node_ids.push(spare);
            }
        }
        let max_node = node_ids.iter().copied().max().unwrap_or(0);
        let pool_len = node_ids.len();
        let mut node_to_slot = BTreeMap::new();
        for (slot, &nid) in node_ids.iter().enumerate() {
            node_to_slot.insert(nid, slot);
        }

        let formation_members = Members::from_vec(
            (0..cfg.replicas)
                .map(|n| ClusterConfig::member_for(n, 0))
                .collect(),
        )
        .unwrap_or_else(|_| Members::formation(cfg.replicas.max(1)).expect("valid formation"));
        let formation_record = GroupRecord::formation(formation_members);

        let mut chaos = ShippedChaosStats::default();
        if cfg.store.shape().is_some() {
            chaos.segment_seeds = 1;
        } else {
            chaos.batch_seeds = 1;
        }

        let mut nodes = Vec::with_capacity(pool_len);
        for (slot, &node_id) in node_ids.iter().enumerate() {
            let offset = if cfg.max_offset > 0 {
                rng.below(cfg.max_offset)
            } else {
                0
            };
            let drift_ppm = if cfg.max_drift_ppm > 0 {
                (rng.below(cfg.max_drift_ppm.saturating_mul(2).saturating_add(1)) as i64)
                    - (cfg.max_drift_ppm as i64)
            } else {
                0
            };
            let clock = SimClock::new(WALL_BASE_NS.saturating_add(offset));
            let disk = SimDisk::new(rng.next_u64(), clock.clone());
            disk.set_faults(cfg.disk.clone());
            let links = SimPeerLinks::new(max_node);
            let is_initial = slot < usize::from(cfg.replicas);
            nodes.push(NodeSlot {
                node_id,
                disk,
                clock,
                drift_ppm,
                links,
                running: None,
                retired: None,
                formatted: is_initial,
                restart_at: None,
                earliest_restart: 0,
                sb_relied: None,
                sb_damaged: false,
                last_durable_epoch: None,
                r4_write_in_flight: None,
                cut_off: BTreeSet::new(),
                in_doubt: BTreeSet::new(),
                on_disk: BTreeSet::new(),
                plant_early_disk_ack: false,
                plant_ignore_release_hold: false,
            });
        }

        let faults_budget = usize::from(cfg.replicas.saturating_sub(1)) / 2;
        let mut faulty_slots = BTreeSet::new();
        let mut candidates: Vec<usize> = (0..usize::from(cfg.replicas)).collect();
        while faulty_slots.len() < faults_budget && !candidates.is_empty() {
            let pick = rng.below(candidates.len() as u64) as usize;
            faulty_slots.insert(candidates.swap_remove(pick));
        }

        let net = SimNet::new(rng.next_u64(), pool_len, cfg.net.clone());
        let mut epoch_records = BTreeMap::new();
        epoch_records.insert(0, formation_record.clone());

        let report = ShippedClusterReport {
            seed: cfg.seed,
            ..ShippedClusterReport::default()
        };

        let mut world = Self {
            app,
            cfg,
            blob_cfg,
            rng,
            now: 0,
            net,
            nodes,
            node_to_slot,
            faulty_slots,
            corrupted_slots: BTreeSet::new(),
            committed_hashes: BTreeMap::new(),
            committed_records: BTreeMap::new(),
            durable_active_record: formation_record.clone(),
            durable_held: BTreeMap::new(),
            durable_bases: BTreeMap::new(),
            committed_batches: BTreeMap::new(),
            quorum_violated: BTreeSet::new(),
            primaries: BTreeMap::new(),
            epoch_records,
            allowed_changes: BTreeMap::new(),
            r4_entries_seen: BTreeSet::new(),
            observed_superblocks: Vec::new(),
            accumulated_anomalies: 0,
            release_gate: ReleaseGate::new(),
            active_release_hold: None,
            partition_heal_at: None,
            tracked_deposits: BTreeMap::new(),
            max_accepted_lsn: Lsn::ZERO,
            next_event_seq: 0,
            completed_queries: Vec::new(),
            plant_stale_query: false,
            accepted_blobs: BTreeMap::new(),
            blob_bodies: BTreeMap::new(),
            upload_results: BTreeMap::new(),
            pending_uploads: BTreeMap::new(),
            pending_loads: BTreeMap::new(),
            load_results: BTreeMap::new(),
            pending_reqs: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            next_token: 1,
            next_upload_id: 1,
            next_load_id: 1,
            blob_chunk_damage_chance: (0, 1),
            blob_chunk_damage_mode: BlobChunkDamage::Mixed,
            report,
            chaos,
        };
        let initial_count = usize::from(world.cfg.replicas);
        for slot in 0..initial_count {
            let node_id = world.nodes[slot].node_id;
            let area = GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: node_id,
                stint: 0,
                record: formation_record.clone(),
            };
            let gcfg = world.group_config_for(node_id);
            let dirs = Self::replica_dirs_for(&world.nodes[slot].disk);
            if let Err(err) = format_partition_with_area(PARTITION, &gcfg, &dirs, &area) {
                world.broke(
                    ClusterRule::Boot,
                    format!("node {node_id} format_partition_with_area failed: {err}"),
                );
            }
            world.boot_node(slot, false);
        }
        world
    }

    /// Current global simulated monotonic time.
    pub fn now(&self) -> Nanos {
        self.now
    }

    /// Number of nodes in the pool (initial formation members plus spares).
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Node number held at `slot`.
    pub fn node_id(&self, slot: usize) -> u16 {
        self.nodes[slot].node_id
    }

    /// Pool slot index for `node_id`, if present.
    pub fn slot_of(&self, node_id: u16) -> Option<usize> {
        self.node_to_slot.get(&node_id).copied()
    }

    /// Slot index of a currently running primary voting member, if any.
    pub fn primary(&self) -> Option<usize> {
        self.nodes.iter().position(|n| {
            n.running.as_ref().is_some_and(|r| {
                r.driver.replica().role() == Role::Primary
                    && r.driver.replica().member_role() == MemberRole::Member
            })
        })
    }

    /// Returns the highest committed [`GroupRecord`] observed across running
    /// voting members.
    pub fn active_record(&self) -> Option<GroupRecord> {
        self.nodes
            .iter()
            .filter_map(|n| n.running.as_ref())
            .filter(|r| r.driver.replica().member_role() == MemberRole::Member)
            .map(|r| r.driver.replica().group_record().clone())
            .max_by_key(|rec| rec.epoch)
    }

    /// Borrows the running [`Replica`] at `slot`, if up.
    pub fn replica(&self, slot: usize) -> Option<&Replica> {
        self.nodes
            .get(slot)
            .and_then(|n| n.running.as_ref())
            .map(|r| r.driver.replica())
    }

    /// Returns whether `slot` has retired its partition.
    pub fn is_retired(&self, slot: usize) -> bool {
        self.nodes.get(slot).is_some_and(|n| n.retired.is_some())
    }

    /// Returns whether `slot`'s active blob copier(s) are currently whole.
    pub fn blob_whole(&self, slot: usize) -> bool {
        self.nodes
            .get(slot)
            .and_then(|n| n.running.as_ref())
            .and_then(|r| r.blobs.as_ref())
            .is_some_and(|b| b.hub.all_active_whole())
    }

    /// Returns whether `slot`'s blob store has persisted `joined.mark`.
    pub fn blob_joined(&self, slot: usize) -> bool {
        self.nodes
            .get(slot)
            .and_then(|n| n.running.as_ref())
            .and_then(|r| r.blobs.as_ref())
            .is_some_and(|b| {
                b.store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .joined()
                    .unwrap_or(false)
            })
    }

    /// Takes a completed client [`Outcome`] for `token`, if available.
    pub fn take_outcome(&mut self, token: u64) -> Option<Outcome<A>> {
        self.outcomes.remove(&token)
    }

    /// Returns the current report snapshot (including any violations seen so far).
    pub fn report(&self) -> ShippedClusterReport {
        self.report.clone()
    }

    /// Returns recorded rule violations so far.
    pub fn violations(&self) -> &[ClusterViolation] {
        &self.report.violations
    }

    fn alloc_token(&mut self) -> u64 {
        let t = self.next_token;
        self.next_token += 1;
        t
    }

    fn broke(&mut self, rule: ClusterRule, detail: String) {
        if self.report.violations.len() < 64 {
            self.report
                .violations
                .push(ClusterViolation { rule, detail });
        }
    }

    fn replica_config(&self, node_id: u16) -> Config {
        let mut cfg = Config::new(
            SIM_CLUSTER,
            PARTITION,
            node_id,
            self.cfg.replicas,
            self.cfg.seed ^ u64::from(node_id).wrapping_mul(0x9e37_79b9),
        );
        if let Some(max) = self.cfg.store.max_batch_bytes() {
            cfg.max_batch_bytes = cfg.max_batch_bytes.min(max);
        }
        cfg.replicates_blobs = self.blob_cfg.is_some();
        if usize::from(node_id) < usize::from(self.cfg.replicas) {
            cfg.members = self
                .epoch_records
                .get(&0)
                .map(|r| r.members.as_slice().to_vec());
        }
        (self.cfg.tune)(&mut cfg);
        cfg
    }

    fn blob_store_config(&self) -> StoreBlobConfig {
        let mut sc = StoreBlobConfig::default();
        if let Some(bc) = self.blob_cfg.as_ref() {
            sc.max_blob = bc.max_blob;
            sc.max_staged = bc.max_staged;
            sc.max_staged_bytes = bc.max_staged_bytes;
        }
        sc
    }

    fn copier_config(&self, node_id: u16, seed: u64) -> CopierBlobConfig {
        let mut c = CopierBlobConfig::new(SIM_CLUSTER, node_id, seed);
        if let Some(bc) = self.blob_cfg.as_ref() {
            c.chunk = bc.chunk;
            c.window = bc.window;
            c.incoming = bc.incoming;
            c.retry = bc.retry;
            c.pause = bc.pause;
            c.offer_timeout = bc.offer_timeout;
            c.load_timeout = bc.load_timeout;
            c.offers = bc.offers;
            c.wanted = bc.wanted;
            c.loads = bc.loads;
        }
        c
    }

    fn disk_phase_latency(&mut self) -> Nanos {
        let lo = self.cfg.disk_latency.0.max(1);
        let hi = self.cfg.disk_latency.1.max(lo);
        self.rng.range(lo, hi)
    }

    fn boot_node(&mut self, slot: usize, is_restart: bool) {
        if !self.nodes[slot].formatted {
            return;
        }
        let node_id = self.nodes[slot].node_id;
        let copier_seed = self.rng.next_u64();
        let disk = self.nodes[slot].disk.clone();
        let clock_now = self.nodes[slot].clock.now();
        let gcfg = self.group_config_for(node_id);
        let dirs = Self::replica_dirs_for(&disk);
        let snap_dir = disk.dir(CLUSTER_SNAP_DIR);
        let log_dir = dirs.log.clone();

        let active = match boot_partition_store(
            PARTITION,
            &gcfg,
            &dirs,
            self.cfg.snapshot_every,
            false,
            false,
        ) {
            Ok(BootedStore::Active(active)) => *active,
            Ok(BootedStore::Retired { area, .. }) => {
                self.nodes[slot].retired = Some(area);
                self.nodes[slot].running = None;
                self.drop_pending_for_slot(slot);
                return;
            }
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("simulated write failure")
                    || msg.contains("simulated sync failure")
                    || msg.contains("simulated directory sync failure")
                {
                    self.nodes[slot].running = None;
                    self.drop_pending_for_slot(slot);
                    self.nodes[slot].restart_at =
                        Some(self.now.saturating_add(self.min_restart_delay()));
                    return;
                }
                self.broke(
                    ClusterRule::Boot,
                    format!("node {node_id} boot_partition_store failed: {err}"),
                );
                return;
            }
        };

        let got_gen = active.store.superblock_generation();
        let boot_sb = active.boot.superblock;
        let boot_area = active.boot_area.clone();
        let boot_batches_firsts: BTreeSet<u64> =
            active.boot.batches.iter().map(|b| b.first).collect();
        let has_batches = active.has_batches;
        let durable_epoch = active.durable_epoch;
        let open = active.store.raw_opener(log_dir);
        let mut worker =
            ReplicaDiskWorker::new(active.store, boot_area.as_ref().map(GroupArea::to_arc));
        worker.set_track_oracle(true);
        worker.prepare_spare();
        worker.set_plant_early_ack(self.nodes[slot].plant_early_disk_ack);
        worker.set_plant_ignore_release_hold(self.nodes[slot].plant_ignore_release_hold);

        let rcfg = self.replica_config(node_id);
        let mut out = Vec::new();
        let mut replica = match Replica::new_with_incarnations(
            rcfg,
            active.boot,
            &active.boot_incarnations,
            clock_now,
            &mut out,
        ) {
            Ok(r) => r,
            Err(err) => {
                self.broke(
                    ClusterRule::Boot,
                    format!("node {node_id} replica boot failed: {err}"),
                );
                return;
            }
        };
        let base = replica.base();
        let point = ReadPoint::new();
        point.set_first(base.next());
        point.set(replica.readable());
        boot_scan_replica_records(&mut replica, &open, base, &mut out);

        // Audit `TrustedLog`, `SuperblockKept`, `NoOlderVote`, `OneEntry`, `Cut`.
        let s = disk.stats();
        let meta = disk.stats_in(CLUSTER_META_DIR);
        let lied = s.lost_writes + s.misdirected_writes + s.failed_dir_syncs > 0;
        let damaged = self.nodes[slot].sb_damaged || meta.rotted_bits > 0 || s.lost_dirs > 0;
        let untrusted = boot_sb.is_none() || replica.counters().distrusted_logs > 0;
        if replica.counters().distrusted_logs > 0 {
            if !lied {
                self.broke(
                    ClusterRule::TrustedLog,
                    format!("node {node_id} distrusted its log at boot with zero disk lies"),
                );
            }
            self.nodes[slot].sb_relied = None;
        }
        let boot_epoch = boot_area.as_ref().map_or(0, |a| a.record.epoch);
        let in_flight_r4 = self.nodes[slot].r4_write_in_flight.take();
        match boot_sb {
            None => {
                if got_gen == 0
                    && let Some(relied) = self.nodes[slot].sb_relied
                    && !damaged
                    && !lied
                {
                    self.broke(
                        ClusterRule::SuperblockKept,
                        format!(
                            "node {node_id} lost superblock trust after generation {} without damage or disk lie",
                            relied.generation
                        ),
                    );
                }
                self.nodes[slot].sb_relied = None;
                self.nodes[slot].last_durable_epoch = boot_area.as_ref().map(|a| a.record.epoch);
            }
            Some(_) if untrusted => {
                self.nodes[slot].sb_relied = None;
                self.nodes[slot].last_durable_epoch = boot_area.as_ref().map(|a| a.record.epoch);
            }
            Some(sb) => {
                let mut no_older_vote_msg: Vec<String> = Vec::new();
                if let Some(relied) = self.nodes[slot].sb_relied.as_mut() {
                    if !lied {
                        let newer_recovery =
                            !relied.recovering && sb.recovering && got_gen > relied.generation;
                        if !newer_recovery && (boot_epoch, sb.view) < (relied.epoch, relied.view) {
                            no_older_vote_msg.push(format!(
                                "node {node_id} opened epoch {boot_epoch} view {} < relied epoch {} view {}",
                                sb.view, relied.epoch, relied.view
                            ));
                        }
                        if !newer_recovery
                            && (boot_epoch, sb.voted_view) < (relied.epoch, relied.voted_view)
                        {
                            no_older_vote_msg.push(format!(
                                "node {node_id} opened epoch {boot_epoch} voted_view {} < relied epoch {} voted_view {}",
                                sb.voted_view, relied.epoch, relied.voted_view
                            ));
                        }
                        if relied.recovering && !sb.recovering && got_gen <= relied.generation {
                            no_older_vote_msg.push(format!(
                                "node {node_id} cleared recovering flag at gen {got_gen} <= relied {}",
                                relied.generation
                            ));
                        }
                    }
                    if relied.recovering && sb.recovering && got_gen > relied.generation {
                        relied.generation = got_gen;
                    }
                }
                for msg in no_older_vote_msg {
                    self.broke(ClusterRule::NoOlderVote, msg);
                }
                let prev_epoch = self.nodes[slot].last_durable_epoch;
                self.observed_superblocks.push(ObservedSb {
                    node_id,
                    epoch: boot_epoch,
                    recovering: sb.recovering,
                    commit: sb.commit_lsn.0,
                    base: sb.base.0,
                });
                if let Some(area) = &boot_area
                    && area.role == MemberRole::Member
                    && !sb.recovering
                    && area.record.epoch > 0
                    && area.mark == AreaMark::None
                    && prev_epoch.is_none_or(|prev| prev < area.record.epoch)
                    && in_flight_r4 == Some(area.record.epoch)
                    && !self.r4_entries_seen.insert((node_id, area.record.epoch))
                {
                    self.broke(
                        ClusterRule::OneEntry,
                        format!(
                            "node {node_id} entered epoch {} via R4 adoption more than once",
                            area.record.epoch
                        ),
                    );
                }
                self.nodes[slot].last_durable_epoch = Some(boot_epoch);
            }
        }
        let lied_cut = s.lost_writes + s.misdirected_writes > 0;
        if !self.nodes[slot].cut_off.is_empty()
            && !lied_cut
            && let Some(&back) = boot_batches_firsts
                .iter()
                .find(|first| self.nodes[slot].cut_off.contains(first))
        {
            self.broke(
                ClusterRule::Cut,
                format!("node {node_id} resurrected cut batch {back} with no write since"),
            );
        }
        self.nodes[slot].on_disk = boot_batches_firsts;
        let doubt = std::mem::take(&mut self.nodes[slot].in_doubt);
        if !lied_cut {
            let gone: Vec<u64> = doubt
                .into_iter()
                .filter(|at| !self.nodes[slot].on_disk.contains(at))
                .collect();
            self.nodes[slot].cut_off.extend(gone);
        }

        let engine_cfg = EngineConfig {
            partition: PARTITION,
            ..EngineConfig::default()
        };
        let standby = match GroupStandby::open(
            Arc::clone(&self.app),
            PARTITION,
            PartitionRule::WholeKey,
            &engine_cfg,
            self.cfg.snapshot_every,
            snap_dir,
            KEEP_SNAPSHOTS,
            open.clone(),
            point.clone(),
        ) {
            Ok(sb) => sb,
            Err(err) => {
                self.broke(
                    ClusterRule::Engine(Rule::Fallback),
                    format!("node {node_id} GroupStandby::open failed: {err}"),
                );
                return;
            }
        };
        let newest = standby.newest();
        if base > Lsn::ZERO && newest == Lsn::ZERO {
            // Normal only when peer snapshot is needed; ensure `need_peer_snapshot` is set.
        }
        let initial_note = standby.initial_note();
        let member = Member::new(engine_cfg, point.clone(), open.clone());

        let mut init_blob_out = PartitionBlobOutputs::default();
        let blobs = if let Some(bc) = self.blob_cfg.as_ref() {
            match FileBlobStore::open(disk.dir(CLUSTER_BLOB_DIR), self.blob_store_config()) {
                Ok(file_store) => {
                    let swept = file_store.swept().unwrap_or(Timestamp(0));
                    let existing_sync = match file_store.sync_mark(PARTITION) {
                        Ok(m) => m,
                        Err(err) => {
                            self.broke(
                                ClusterRule::Blobs,
                                format!("node {node_id} sync_mark read failed: {err}"),
                            );
                            return;
                        }
                    };
                    let joined = match file_store.joined() {
                        Ok(j) => j,
                        Err(err) => {
                            self.broke(
                                ClusterRule::Blobs,
                                format!("node {node_id} joined.mark read failed: {err}"),
                            );
                            return;
                        }
                    };
                    let shared_store: SharedBlobStore = Arc::new(Mutex::new(Box::new(file_store)));
                    let pins = Arc::new(BlobPins::new(1));
                    let wanted = Arc::new(Wanted::new(1, bc.wanted, true));
                    let first = replica.base().next();
                    let mut pin_skipped = false;
                    let pin_follower = if bc.staging {
                        open().ok().and_then(|r| {
                            let bounded = Box::new(Bounded::new(r, point.clone()));
                            BlobPinFollower::new_group(
                                Arc::clone(&self.app),
                                PARTITION,
                                Arc::clone(&shared_store),
                                bounded,
                                Arc::clone(&pins),
                                Arc::clone(&wanted),
                                first,
                            )
                            .ok()
                            .map(|(mut f, skipped)| {
                                pin_skipped = skipped;
                                f.set_limits(256, 4096, bc.pin_slack);
                                f
                            })
                        })
                    } else {
                        None
                    };
                    let mut hub = PartitionBlobHub::new(SIM_CLUSTER, node_id, bc.retry);
                    let members = BlobMembers::from_members(&replica.group_record().members)
                        .unwrap_or_else(|_| {
                            BlobMembers::single([node_id]).expect("single blob member")
                        });
                    let start_pin = if bc.staging {
                        pin_follower
                            .as_ref()
                            .map_or(Lsn(first.0.saturating_sub(1)), |f| f.pinned_to())
                    } else {
                        Lsn(first.0.saturating_sub(1))
                    };
                    let has_data = has_batches
                        || replica.base() > Lsn::ZERO
                        || replica.readable() > Lsn::ZERO
                        || replica.head() > Lsn::ZERO
                        || newest > Lsn::ZERO;
                    let start_input = PartitionBlobStartInput {
                        partition: PARTITION,
                        member_role: replica.member_role(),
                        member_count: replica.member_list().len(),
                        joined,
                        is_new_group: !is_restart,
                        has_data,
                        staging: bc.staging,
                        start_pin,
                        skipped: pin_skipped,
                        existing_sync,
                    };
                    let decision = {
                        let mut guard = shared_store
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let res = apply_partition_blob_start(
                            start_input,
                            Some(&mut **guard),
                            Some(wanted.as_ref()),
                        );
                        if let Ok(ref d) = res
                            && start_input.member_role != MemberRole::Retired
                            && d.sync_target.is_none()
                            && !joined
                            && let Err(err) = guard.mark_joined()
                        {
                            drop(guard);
                            self.broke(
                                ClusterRule::Blobs,
                                format!("node {node_id} mark_joined failed: {err}"),
                            );
                            return;
                        }
                        match res {
                            Ok(d) => d,
                            Err(err) => {
                                drop(guard);
                                self.broke(
                                    ClusterRule::Blobs,
                                    format!("node {node_id} blob start decision failed: {err}"),
                                );
                                return;
                            }
                        }
                    };
                    let mut synced_targets = BTreeMap::new();
                    if let Some(target) = decision.sync_target {
                        synced_targets.insert(PARTITION, target);
                    }
                    let joined_dirty = decision.sync_target.is_some();
                    let start = decision.start;
                    let copier_cfg = self.copier_config(node_id, copier_seed);
                    if let Ok(copier) = BlobCopier::new(copier_cfg, PARTITION, members, start) {
                        hub.add_partition(
                            PARTITION,
                            copier,
                            replica.group_record().to_bytes(),
                            replica.group_record().first_view,
                            Some(&pins),
                        );
                        let _ = hub.set_members(
                            clock_now,
                            PARTITION,
                            replica.group_record(),
                            replica.group_record().to_bytes(),
                            replica.member_role(),
                            replica.stint(),
                            replica.fence_view(),
                            &mut init_blob_out,
                        );
                        hub.set_role(
                            clock_now,
                            PARTITION,
                            replica.role(),
                            replica.fence_view(),
                            replica.is_loading_open_entry(),
                            &mut init_blob_out,
                        );
                    }
                    Some(NodeBlobs {
                        hub,
                        store: shared_store,
                        pins,
                        wanted,
                        pin_follower,
                        synced_targets,
                        pending_ops: VecDeque::new(),
                        next_tick: clock_now.saturating_add(bc.retry),
                        next_sweep: clock_now.saturating_add(bc.sweep_every),
                        swept,
                        joined_dirty,
                    })
                }
                Err(err) => {
                    self.broke(
                        ClusterRule::Blobs,
                        format!("node {node_id} blob store open failed: {err}"),
                    );
                    None
                }
            }
        } else {
            None
        };

        let boot_stint = replica.stint();
        let boot_base = replica.base().0;
        let boot_base_hash = (boot_base > 0)
            .then(|| replica.hash_at(replica.base()))
            .flatten()
            .filter(|&h| h != 0);
        let boot_record = replica.group_record().clone();
        let boot_boundaries = replica.committed_boundaries();
        let last_commit_seen = replica.commit().0;
        let last_record_captured = boot_base;
        let tick_every = (replica.config().heartbeat / 2).max(5 * MS);
        let mut driver = MemberDriver::new(
            replica,
            member,
            out,
            tick_every,
            clock_now,
            durable_epoch,
            self.cfg.peer_inbox_cap,
        );
        let wants_blobs = self.blob_cfg.is_some();
        if let Some(note) = initial_note {
            let mut note_sink = SimStepSink::new(wants_blobs, standby.applied());
            driver.apply_note(note, &mut note_sink);
        }
        let disk_queue = ReplicaDiskQueue::new(self.cfg.disk_queue_cap);
        let init_standby_due = self.now.saturating_add(self.rng.range(200_000, 1_500_000));
        let init_driver_due = self.now.saturating_add(self.rng.range(100_000, 1_000_000));
        let init_blob_due = self.now.saturating_add(self.rng.range(200_000, 2_000_000));
        let plant_early = self.nodes[slot].plant_early_disk_ack;
        let plant_ignore = self.nodes[slot].plant_ignore_release_hold;
        let need_peer_snapshot = standby.applied() < base;
        self.nodes[slot].links.reset_for_restart();
        self.nodes[slot].running = Some(RunningNode {
            driver,
            disk_queue,
            worker,
            open,
            standby,
            blobs,
            last_installed: Lsn::ZERO,
            last_replay_floor_keep: clock_now,
            last_commit_seen,
            last_record_captured,
            last_drained_epoch: boot_record.epoch,
            boundaries: boot_boundaries,
            boundaries_gen: 0,
            need_peer_snapshot,
            disk_due: None,
            disk_reports: VecDeque::new(),
            standby_due: init_standby_due,
            driver_due: init_driver_due,
            blob_due: init_blob_due,
            plant_early_disk_ack: plant_early,
            plant_ignore_release_hold: plant_ignore,
        });
        if let Some(bh) = boot_base_hash {
            self.note_base(node_id, boot_stint, boot_base, bh);
        }
        let initial_held = self.nodes[slot]
            .running
            .as_mut()
            .map(|r| r.worker.store_mut().take_held())
            .unwrap_or_default();
        for h in initial_held {
            self.note_held(node_id, boot_stint, h);
        }
        self.advance_durable_active_record(boot_record);
        if is_restart {
            self.report.restarts += 1;
        }
        let mut sink = SimStepSink::new(
            wants_blobs,
            self.nodes[slot]
                .running
                .as_ref()
                .map_or(Lsn::ZERO, RunningNode::local_standby_pos),
        );
        if let Some(node) = self.nodes.get_mut(slot)
            && let Some(running) = node.running.as_mut()
        {
            running
                .driver
                .start(&node.clock, &node.links, &mut running.disk_queue, &mut sink);
        }
        self.wake_disk_if_pending(slot);
        self.finish_node_events(slot, sink.events);
        if !init_blob_out.copier_outputs.is_empty()
            || !init_blob_out.epoch_notices.is_empty()
            || !init_blob_out.whole_reports.is_empty()
        {
            self.dispatch_blob_outputs(slot, &mut init_blob_out);
        }
    }

    fn wake_disk_if_pending(&mut self, slot: usize) {
        let should_wake = self
            .nodes
            .get(slot)
            .and_then(|n| n.running.as_ref())
            .is_some_and(|r| {
                r.disk_due.is_none()
                    && (r.worker.is_busy()
                        || r.disk_queue.has_work()
                        || (r.worker.has_deferred_release() && !self.release_gate.is_held()))
            });
        if should_wake {
            let lat = self.disk_phase_latency();
            if let Some(running) = self.nodes[slot].running.as_mut() {
                running.disk_due = Some(self.now.saturating_add(lat));
            }
        }
    }

    fn note_held(&mut self, node_id: u16, stint: u64, h: Held) {
        let held = self.durable_held.entry((node_id, stint)).or_default();
        match h {
            Held::Durable { first, hash } => {
                held.insert(first, hash);
            }
            Held::Writing { first, hash } => {
                if held.get(&first) != Some(&hash) {
                    held.remove(&first);
                }
            }
            Held::Above { after } => {
                let _ = held.split_off(&(after + 1));
            }
            Held::Between { first, last } => {
                held.retain(|at, _| !(first..=last).contains(at));
            }
            Held::Below { .. } => {}
        }
    }

    fn note_base(&mut self, node_id: u16, stint: u64, base: u64, base_hash: u64) {
        if base == 0 || base_hash == 0 {
            return;
        }
        if let Some(&committed) = self.committed_hashes.get(&base)
            && committed != base_hash
        {
            self.broke(
                ClusterRule::Agreement,
                format!(
                    "node {node_id} durable base {base} reports hash {base_hash:#x}, committed hash is {committed:#x}"
                ),
            );
            return;
        }
        let key = (node_id, stint);
        match self.durable_bases.get(&key).copied() {
            Some((prev_base, prev_hash)) if base == prev_base => {
                if prev_hash != base_hash {
                    self.broke(
                        ClusterRule::Agreement,
                        format!(
                            "node {node_id} durable base {base} changed hash from {prev_hash:#x} to {base_hash:#x}"
                        ),
                    );
                }
            }
            Some((prev_base, _)) if base < prev_base => {}
            _ => {
                self.durable_bases.insert(key, (base, base_hash));
            }
        }
    }

    fn count_holders(&self, members: &Members, first: u64, last: u64, hash: u64) -> usize {
        members
            .iter()
            .filter(|m| {
                let key = (m.node, m.stint);
                let has_batch = self
                    .durable_held
                    .get(&key)
                    .is_some_and(|h| h.get(&first) == Some(&hash));
                let has_base = self.durable_bases.get(&key).is_some_and(|&(b, bh)| {
                    b >= last && self.committed_hashes.get(&b).is_none_or(|&ch| ch == bh)
                });
                has_batch || has_base
            })
            .count()
    }

    fn check_own_write_up_to(&mut self, slot: usize, upto: u64, context: &str) {
        let Some((node_id, stint, base, checks)) = self
            .nodes
            .get(slot)
            .and_then(|n| n.running.as_ref())
            .map(|r| {
                let rep = r.driver.replica();
                let base = rep.base().0;
                let checks: Vec<(u64, u64, u64)> = rep
                    .batches()
                    .filter(|b| b.first.0 > base && b.first.0 <= upto)
                    .filter_map(|b| b.hash.map(|h| (b.first.0, b.last.0, h)))
                    .collect();
                (self.nodes[slot].node_id, rep.stint(), base, checks)
            })
        else {
            return;
        };
        let key = (node_id, stint);
        let has_base_covering = |last: u64| {
            self.durable_bases
                .get(&key)
                .is_some_and(|&(b, _)| b >= last)
                || base >= last
        };
        let mut bad = Vec::new();
        for (first, last, hash) in checks {
            if has_base_covering(last) {
                continue;
            }
            let held_ok = self
                .durable_held
                .get(&key)
                .is_some_and(|h| h.get(&first) == Some(&hash));
            if !held_ok {
                bad.push((first, last, hash));
            }
        }
        for (first, last, hash) in bad {
            self.broke(
                ClusterRule::OwnWrite,
                format!(
                    "node {node_id} {context} up to {upto} before batch {first}..={last} ({hash:#x}) became durable"
                ),
            );
        }
    }

    fn check_committed_quorum(&mut self, first: u64, last: u64, hash: u64, reporter: u16) {
        self.committed_batches.entry(last).or_insert((first, hash));
        let epoch = self.durable_active_record.epoch;
        let need = self.durable_active_record.members.quorum();
        let have = self.count_holders(&self.durable_active_record.members, first, last, hash);
        if have < need && self.quorum_violated.insert((epoch, last)) {
            self.broke(
                ClusterRule::QuorumHeld,
                format!(
                    "node {reporter} committed batch {first}..={last} ({hash:#x}) held durably by only {have}/{need} members in epoch {epoch}"
                ),
            );
        }
    }

    fn check_all_committed_quorum(&mut self, active: &GroupRecord) {
        let need = active.members.quorum();
        let batches: Vec<(u64, u64, u64)> = self
            .committed_batches
            .iter()
            .map(|(&last, &(first, hash))| (first, last, hash))
            .collect();
        for (first, last, hash) in batches {
            let have = self.count_holders(&active.members, first, last, hash);
            if have < need && self.quorum_violated.insert((active.epoch, last)) {
                self.broke(
                    ClusterRule::QuorumHeld,
                    format!(
                        "on epoch {} adoption, committed batch {first}..={last} ({hash:#x}) is held durably by only {have}/{need} members",
                        active.epoch
                    ),
                );
            }
        }
    }

    fn advance_durable_active_record(&mut self, record: GroupRecord) {
        if record.epoch > self.durable_active_record.epoch {
            self.check_all_committed_quorum(&record);
            self.durable_active_record = record;
        }
    }

    fn apply_disk_trace(&mut self, slot: usize, trace: &mut ReplicaDiskTrace) {
        let node_id = self.nodes[slot].node_id;
        let stint = match self.nodes[slot].running.as_ref() {
            Some(r) => r.driver.replica().stint(),
            None => return,
        };
        for h in trace.held.drain(..) {
            self.note_held(node_id, stint, h);
        }
        for (first, last) in trace.wrote_ranges.drain(..) {
            self.nodes[slot]
                .cut_off
                .retain(|&at| !(first..=last).contains(&at));
        }
        for (after, ok) in trace.cuts.drain(..) {
            if let Some((_, _, ref mut snap)) = self.active_release_hold {
                snap.cut_or_removed_slots.insert(slot);
            }
            if ok {
                let gone: Vec<u64> = self.nodes[slot]
                    .on_disk
                    .iter()
                    .copied()
                    .filter(|&at| at > after)
                    .collect();
                self.nodes[slot].cut_off.extend(gone);
                self.nodes[slot].on_disk.retain(|&at| at <= after);
            } else if self.cfg.store == LogStore::Batches {
                let maybe: Vec<u64> = self.nodes[slot]
                    .on_disk
                    .iter()
                    .copied()
                    .filter(|&at| at > after)
                    .collect();
                self.nodes[slot].in_doubt.extend(maybe);
            }
        }
        for (first, last, ok) in trace.removes.drain(..) {
            if let Some((_, _, ref mut snap)) = self.active_release_hold {
                snap.cut_or_removed_slots.insert(slot);
            }
            if ok {
                let gone: Vec<u64> = self.nodes[slot]
                    .on_disk
                    .iter()
                    .copied()
                    .filter(|&at| (first..=last).contains(&at))
                    .collect();
                self.nodes[slot].cut_off.extend(gone);
                self.nodes[slot]
                    .on_disk
                    .retain(|&at| !(first..=last).contains(&at));
            } else if self.cfg.store == LogStore::Batches {
                let maybe: Vec<u64> = self.nodes[slot]
                    .on_disk
                    .iter()
                    .copied()
                    .filter(|&at| (first..=last).contains(&at))
                    .collect();
                self.nodes[slot].in_doubt.extend(maybe);
            }
        }
        if let Some((state, generation, wrote_area)) = trace.sb_answered.take() {
            let area = trace
                .sb_area
                .take()
                .and_then(|bytes| GroupArea::decode(&bytes).ok());
            let epoch = area.as_ref().map_or_else(
                || self.nodes[slot].last_durable_epoch.unwrap_or(0),
                |a| a.record.epoch,
            );
            let prev = self.nodes[slot].sb_relied;
            if prev.is_none_or(|p| generation >= p.generation) {
                self.nodes[slot].sb_relied = Some(ReliedSb {
                    generation,
                    epoch,
                    view: state.view,
                    voted_view: state.voted_view,
                    recovering: state.recovering,
                });
            }
            if state.base.0 > 0 && state.base_chain_hash != 0 {
                self.note_base(node_id, stint, state.base.0, state.base_chain_hash);
            }
            if wrote_area && let Some(area) = area {
                let prev_ep = self.nodes[slot].last_durable_epoch;
                if area.role == MemberRole::Member
                    && area.record.epoch > 0
                    && area.mark == AreaMark::None
                    && prev_ep.is_some_and(|p| p < area.record.epoch)
                {
                    self.nodes[slot].r4_write_in_flight = Some(area.record.epoch);
                    if !self.r4_entries_seen.insert((node_id, area.record.epoch)) {
                        self.broke(
                            ClusterRule::OneEntry,
                            format!(
                                "node {node_id} wrote R4 adoption for epoch {} more than once",
                                area.record.epoch
                            ),
                        );
                    }
                }
                self.nodes[slot].last_durable_epoch = Some(area.record.epoch);
                self.advance_durable_active_record(area.record);
            }
        }
        if !trace.completed.is_empty() {
            let mut prev_due = self.nodes[slot]
                .running
                .as_ref()
                .and_then(|r| r.disk_reports.back().map(|(d, _)| *d))
                .unwrap_or(self.now);
            let reports: Vec<DiskDone> = std::mem::take(&mut trace.completed);
            for done in reports {
                let jitter = self.rng.below(DISK_REPORT_MAX_DELAY_NS.saturating_add(1));
                let due = self.now.saturating_add(jitter).max(prev_due);
                prev_due = due;
                if let Some(running) = self.nodes[slot].running.as_mut() {
                    running.disk_reports.push_back((due, done));
                }
            }
        }
    }

    fn drive_node_after(&mut self, slot: usize) {
        let wants_blobs = self.blob_cfg.is_some();
        let standby_pos = self.nodes[slot]
            .running
            .as_ref()
            .map_or(Lsn::ZERO, RunningNode::local_standby_pos);
        let mut sink = SimStepSink::new(wants_blobs, standby_pos);
        {
            let node = &mut self.nodes[slot];
            let Some(running) = node.running.as_mut() else {
                return;
            };
            running
                .driver
                .after(&node.clock, &node.links, &mut running.disk_queue, &mut sink);
        }
        self.wake_disk_if_pending(slot);
        self.finish_node_events(slot, sink.events);
    }

    fn finish_node_events(&mut self, slot: usize, mut events: StepEvents) {
        self.report.messages_sent += events.sends_sent;
        self.report.disk_ops += events.disk_given;
        self.flush_links_to_net(slot);

        let node_id = self.nodes[slot].node_id;
        let clock_now = self.nodes[slot].clock.now();

        if let Some(boundaries) = events.boundaries.take()
            && let Some(running) = self.nodes[slot].running.as_mut()
        {
            running.boundaries = boundaries;
            running.boundaries_gen = running.boundaries_gen.saturating_add(1);
        }

        // Check `DiskModeUnchanged` on current replica state.
        if let Some(running) = self.nodes[slot].running.as_ref() {
            let r = running.driver.replica();
            if !r.config().memory_acks.is_on() && r.commit_mem() > r.commit() {
                self.broke(
                    ClusterRule::DiskModeUnchanged,
                    format!(
                        "node {node_id} with memory_acks off had commit_mem {} > commit {}",
                        r.commit_mem(),
                        r.commit()
                    ),
                );
            }
        }

        // Check `OnePrimary` and full `Counted` on every role transition.
        for (epoch, view, role) in events.roles {
            if view > self.report.max_view {
                self.report.max_view = view;
            }
            let counted_role = self.nodes[slot].running.as_ref().map(|running| {
                let r = running.driver.replica();
                (r.member_role(), r.stint())
            });
            if let Some((member_role, stint)) = counted_role {
                if matches!(role, Role::Primary | Role::ViewChange)
                    && member_role != MemberRole::Member
                {
                    self.broke(
                        ClusterRule::Counted,
                        format!(
                            "non-member node {node_id} ({member_role:?}) reported {role:?} at ({epoch}, {view})"
                        ),
                    );
                }
                if role == Role::Primary {
                    let counted_primary_err = self.epoch_records.get(&epoch).and_then(|rec| {
                        let expected_node = rec.members.primary_of(view);
                        if expected_node != node_id {
                            return Some(format!(
                                "node {node_id} reported Primary at ({epoch}, {view}), epoch record assigns node {expected_node}"
                            ));
                        }
                        if let Some(m) = rec.members.iter().find(|m| m.node == node_id)
                            && m.stint != stint
                        {
                            return Some(format!(
                                "node {node_id} stint {stint} != listed stint {} at epoch {epoch}",
                                m.stint
                            ));
                        }
                        None
                    });
                    if let Some(msg) = counted_primary_err {
                        self.broke(ClusterRule::Counted, msg);
                    }
                }
            }
            if role == Role::Primary {
                match self.primaries.get(&(epoch, view)).copied() {
                    Some(prev) if prev != node_id => {
                        self.broke(
                            ClusterRule::OnePrimary,
                            format!(
                                "two primaries at epoch {epoch} view {view}: node {prev} and node {node_id}"
                            ),
                        );
                    }
                    _ => {
                        self.primaries.insert((epoch, view), node_id);
                    }
                }
            }
        }

        // Check `Agreement`, `OwnWrite` (primary self-count), and `QuorumHeld`.
        for (lsn, was_primary) in events.commits {
            self.report.commits += 1;
            let check_own = self.nodes[slot].running.as_ref().is_some_and(|r| {
                let rep = r.driver.replica();
                (was_primary || rep.role() == Role::Primary)
                    && rep.member_list().len() > 1
                    && rep.held() >= lsn
            });
            if check_own {
                self.check_own_write_up_to(slot, lsn.0, "committed");
            }
            let disk = self.nodes[slot].disk.clone();
            let commit_info = self.nodes[slot].running.as_mut().map(|r| {
                let rep = r.driver.replica();
                let hash = rep.chain_hash_at(lsn);
                let prev_seen = r.last_commit_seen;
                let base = rep.base().0;
                let mut batches = Vec::new();
                let mut scanned_to = lsn.0;
                let mut cur = lsn.0;
                while cur > prev_seen && cur > base {
                    let Some(b) = rep.batch_holding(Lsn(cur)) else {
                        scanned_to = cur.saturating_sub(1);
                        break;
                    };
                    if b.intact
                        && let Some(bh) = b.hash
                    {
                        batches.push((b.first.0, b.last.0, bh));
                    } else {
                        scanned_to = b.first.0.saturating_sub(1);
                    }
                    cur = b.first.0.saturating_sub(1);
                }
                r.last_commit_seen = r.last_commit_seen.max(scanned_to);
                let mut captured: Vec<(u64, Vec<u8>)> = Vec::new();
                let capture_to = lsn.0.min(rep.readable().0);
                let mut from = r
                    .last_record_captured
                    .saturating_add(1)
                    .max(base.saturating_add(1));
                if from <= capture_to
                    && let Ok(mut reader) = disk.undisturbed(|| (r.open)())
                {
                    let mut furthest = r.last_record_captured;
                    disk.undisturbed(|| {
                        while from <= capture_to {
                            let want = (capture_to - from + 1).min(1024) as usize;
                            let res = reader.read(Lsn(from), want, &mut |rec_lsn, payload| {
                                if rec_lsn.0 <= capture_to {
                                    captured.push((rec_lsn.0, payload.to_vec()));
                                    furthest = furthest.max(rec_lsn.0);
                                }
                                Ok(())
                            });
                            match res {
                                Ok(next) if next.0 > from => from = next.0,
                                _ => break,
                            }
                        }
                    });
                    r.last_record_captured = furthest;
                }
                (hash, batches, captured)
            });
            if let Some((hash, batches, captured)) = commit_info {
                for (rec_lsn, payload) in captured {
                    match self.committed_records.get(&rec_lsn) {
                        Some(prev) if prev.as_slice() != payload.as_slice() => {
                            self.broke(
                                ClusterRule::Agreement,
                                format!(
                                    "node {node_id} committed divergent record bytes at lsn {rec_lsn}"
                                ),
                            );
                        }
                        Some(_) => {}
                        None => {
                            self.committed_records.insert(rec_lsn, payload);
                        }
                    }
                }
                if let Some(h) = hash {
                    match self.committed_hashes.get(&lsn.0).copied() {
                        Some(prev) if prev != h => {
                            self.broke(
                                ClusterRule::Agreement,
                                format!(
                                    "node {node_id} committed hash {h:#x} at lsn {lsn}, previous {prev:#x}"
                                ),
                            );
                        }
                        _ => {
                            self.committed_hashes.insert(lsn.0, h);
                        }
                    }
                }
                for (first, last, bh) in batches.into_iter().rev() {
                    match self.committed_hashes.get(&last).copied() {
                        Some(prev) if prev != bh => {
                            self.broke(
                                ClusterRule::Agreement,
                                format!(
                                    "node {node_id} committed batch end {last} hash {bh:#x}, previous {prev:#x}"
                                ),
                            );
                        }
                        _ => {
                            self.committed_hashes.insert(last, bh);
                        }
                    }
                    self.check_committed_quorum(first, last, bh, node_id);
                }
            }
        }

        // Check `Members` agreement and forward to shipped `PartitionBlobHub`.
        let mut blob_out = PartitionBlobOutputs::default();
        let mut remaining_blob_roles = Vec::with_capacity(events.blob_roles.len());
        for (role, fence_view, loading_open_entry) in events.blob_roles {
            if role != Role::Primary {
                if let Some(running) = self.nodes[slot].running.as_mut()
                    && let Some(blobs) = running.blobs.as_mut()
                {
                    blobs.hub.set_role(
                        clock_now,
                        PARTITION,
                        role,
                        fence_view,
                        loading_open_entry,
                        &mut blob_out,
                    );
                }
            } else {
                remaining_blob_roles.push((role, fence_view, loading_open_entry));
            }
        }
        events.blob_roles = remaining_blob_roles;

        for (role, stint, view, record, record_bytes) in events.members {
            if record.epoch > self.report.max_epoch {
                self.report.max_epoch = record.epoch;
            }
            match self.epoch_records.get(&record.epoch) {
                Some(prev) if prev != &record => {
                    self.broke(
                        ClusterRule::Members,
                        format!(
                            "node {node_id} adopted divergent epoch-{} record",
                            record.epoch
                        ),
                    );
                }
                _ => {
                    self.epoch_records.insert(record.epoch, record.clone());
                }
            }
            if let Some(running) = self.nodes[slot].running.as_mut()
                && let Some(blobs) = running.blobs.as_mut()
            {
                let _ = blobs.hub.set_members(
                    clock_now,
                    PARTITION,
                    &record,
                    record_bytes,
                    role,
                    stint,
                    view,
                    &mut blob_out,
                );
            }
        }
        for (epoch, proposed) in events.proposed {
            if let Some(running) = self.nodes[slot].running.as_mut()
                && let Some(blobs) = running.blobs.as_mut()
            {
                let _ = blobs.hub.set_proposed(
                    clock_now,
                    PARTITION,
                    epoch,
                    proposed.as_ref(),
                    &mut blob_out,
                );
            }
        }
        for (role, fence_view, loading_open_entry) in events.blob_roles {
            if let Some(running) = self.nodes[slot].running.as_mut()
                && let Some(blobs) = running.blobs.as_mut()
            {
                blobs.hub.set_role(
                    clock_now,
                    PARTITION,
                    role,
                    fence_view,
                    loading_open_entry,
                    &mut blob_out,
                );
            }
        }
        for question in events.blob_questions {
            if let Some(running) = self.nodes[slot].running.as_mut()
                && let Some(blobs) = running.blobs.as_mut()
            {
                blobs.hub.sync_whole_question(
                    clock_now,
                    PARTITION,
                    question.as_ref(),
                    &mut blob_out,
                );
            }
        }
        if let Some(lw) = events.replay_low_water
            && lw > self.report.max_replay_low_water
        {
            self.report.max_replay_low_water = lw;
        }
        if let Some(installed) = events.installed
            && let Some(running) = self.nodes[slot].running.as_mut()
        {
            running.last_installed = running.last_installed.max(installed);
        }
        if !blob_out.copier_outputs.is_empty()
            || !blob_out.epoch_notices.is_empty()
            || !blob_out.whole_reports.is_empty()
        {
            self.dispatch_blob_outputs(slot, &mut blob_out);
        }

        self.drain_member_outcomes(slot);

        // Handle autonomous retirement emitted by shipped `MemberDriver`.
        if let Some(area) = events.retired {
            self.record_node_anomalies(slot);
            let mut retire_out = PartitionBlobOutputs::default();
            if let Some(running) = self.nodes[slot].running.as_mut()
                && let Some(blobs) = running.blobs.as_mut()
            {
                blobs
                    .hub
                    .set_retired(PARTITION, area.clone(), Some(&blobs.pins), &mut retire_out);
            }
            if !retire_out.copier_outputs.is_empty()
                || !retire_out.epoch_notices.is_empty()
                || !retire_out.whole_reports.is_empty()
            {
                self.dispatch_blob_outputs(slot, &mut retire_out);
            }
            self.nodes[slot].retired = Some(area);
            self.nodes[slot].running = None;
            self.drop_pending_for_slot(slot);
            return;
        }

        // Wake standby soon if primary requested a core copy.
        if events.asked_core.is_some()
            && let Some(running) = self.nodes[slot].running.as_mut()
        {
            running.standby_due = running.standby_due.min(self.now.saturating_add(50_000));
        }
    }

    fn flush_links_to_net(&mut self, from_slot: usize) {
        let frames = self.nodes[from_slot].links.drain_outbox();
        let from_u16 = from_slot as u16;
        let mem_on = self.nodes[from_slot]
            .running
            .as_ref()
            .is_some_and(|r| r.driver.replica().config().memory_acks.is_on());
        let mut own_write_checks = Vec::new();
        let mut mode_errs = Vec::new();
        for (to_node, version, bytes) in frames {
            if bytes.first().is_some_and(|&tag| tag < BLOB_TAG_MIN)
                && let Ok(msg) = Message::decode_at(version, &bytes)
            {
                match &msg.body {
                    Body::Prepare { want, .. } if !mem_on && *want > 0 => {
                        mode_errs.push(format!(
                            "node {} with memory_acks off sent Prepare with want={want}",
                            self.nodes[from_slot].node_id
                        ));
                    }
                    Body::PrepareOk { head, memory, .. } => {
                        if !mem_on && *memory > *head {
                            mode_errs.push(format!(
                                "node {} with memory_acks off sent PrepareOk memory={memory} > head={head}",
                                self.nodes[from_slot].node_id
                            ));
                        }
                        own_write_checks.push(*head);
                    }
                    _ => {}
                }
            }
            if let Some(&to_slot) = self.node_to_slot.get(&to_node) {
                self.net
                    .send(self.now, from_u16, to_slot as u16, version, bytes);
            }
        }
        for detail in mode_errs {
            self.broke(ClusterRule::DiskModeUnchanged, detail);
        }
        for head in own_write_checks {
            self.check_own_write_up_to(from_slot, head, "sent PrepareOk");
        }
    }

    fn drop_pending_for_slot(&mut self, slot: usize) {
        let dropped: Vec<u64> = self
            .pending_reqs
            .iter()
            .filter_map(|(&tok, req)| (req.slot == slot).then_some(tok))
            .collect();
        for tok in dropped {
            if let Some(req) = self.pending_reqs.remove(&tok)
                && let Some(idem) = req.idem
                && matches!(req.kind, ReqKind::LedgerDeposit { .. })
                && let Some(td) = self.tracked_deposits.get_mut(&idem.0)
            {
                td.in_flight = td.in_flight.saturating_sub(1);
                td.ever_timed_out_or_dropped = true;
            }
        }
    }

    fn drain_member_outcomes(&mut self, slot: usize) {
        let mut drained = Vec::new();
        let Some((committed_record, min_epoch, commit_now)) =
            self.nodes[slot].running.as_mut().map(|running| {
                let record = running.driver.replica().group_record().clone();
                let min_epoch = running.last_drained_epoch;
                let commit_now = running.driver.replica().commit();
                while let Some((token, outcome)) = running.driver.member_mut().next_outcome() {
                    drained.push((token, outcome));
                }
                running.last_drained_epoch = record.epoch;
                (record, min_epoch, commit_now)
            })
        else {
            return;
        };
        for (token, outcome) in drained {
            let req = self.pending_reqs.remove(&token);
            match &outcome {
                Outcome::Accepted {
                    position, reply, ..
                } => {
                    self.report.accepted += 1;
                    self.next_event_seq = self.next_event_seq.saturating_add(1);
                    if position.lsn > commit_now {
                        self.broke(
                            ClusterRule::Engine(Rule::Early),
                            format!(
                                "node {} accepted token {token} at {} ahead of commit {commit_now}",
                                self.nodes[slot].node_id, position.lsn
                            ),
                        );
                        self.broke(
                            ClusterRule::NothingPastDurable,
                            format!(
                                "node {} acknowledged command token {token} at {} past durable {commit_now}",
                                self.nodes[slot].node_id, position.lsn
                            ),
                        );
                    }
                    if position.lsn > self.max_accepted_lsn {
                        self.max_accepted_lsn = position.lsn;
                    }
                    if let Some(req) = &req
                        && let Some(idem) = req.idem
                    {
                        match &req.kind {
                            ReqKind::LedgerDeposit { key, amount } => {
                                let bal = (reply as &dyn std::any::Any)
                                    .downcast_ref::<zr_testkit::ledger::Balance>()
                                    .map(|b| b.0);
                                let td = self.tracked_deposits.entry(idem.0).or_insert_with(|| {
                                    TrackedDeposit {
                                        key: key.clone(),
                                        amount: *amount,
                                        in_flight: 0,
                                        ever_timed_out_or_dropped: false,
                                        accepted: None,
                                    }
                                });
                                td.in_flight = td.in_flight.saturating_sub(1);
                                let dup_err = match &td.accepted {
                                    Some(prev) => {
                                        if prev.lsn != position.lsn || prev.balance != bal {
                                            Some(format!(
                                                "deposit idem={} accepted twice with different results: ({}, {:?}) vs ({}, {bal:?})",
                                                idem.0, prev.lsn, prev.balance, position.lsn
                                            ))
                                        } else {
                                            None
                                        }
                                    }
                                    None => {
                                        td.accepted = Some(AcceptedDeposit {
                                            lsn: position.lsn,
                                            balance: bal,
                                        });
                                        None
                                    }
                                };
                                if let Some(msg) = dup_err {
                                    self.broke(ClusterRule::Engine(Rule::Duplicate), msg);
                                }
                            }
                            ReqKind::InboxDeliver { mailbox, blob } => {
                                self.accepted_blobs
                                    .entry(idem.0)
                                    .or_insert_with(|| (mailbox.clone(), *blob));
                            }
                            _ => {}
                        }
                    }
                }
                Outcome::Answer { position, answer } => {
                    self.next_event_seq = self.next_event_seq.saturating_add(1);
                    let answered_seq = self.next_event_seq;
                    if let Some(req) = &req
                        && let ReqKind::LedgerQuery {
                            key,
                            min_lsn,
                            invoked_seq,
                        } = &req.kind
                    {
                        let mut pos_lsn = position.lsn;
                        if self.plant_stale_query && *min_lsn > Lsn::ZERO {
                            self.plant_stale_query = false;
                            pos_lsn = Lsn(min_lsn.0 - 1);
                        }
                        if pos_lsn > commit_now {
                            self.broke(
                                ClusterRule::Engine(Rule::Early),
                                format!(
                                    "node {} answered query {token} at {pos_lsn} ahead of commit {commit_now}",
                                    self.nodes[slot].node_id
                                ),
                            );
                            self.broke(
                                ClusterRule::NothingPastDurable,
                                format!(
                                    "node {} answered query {token} at {pos_lsn} past durable {commit_now}",
                                    self.nodes[slot].node_id
                                ),
                            );
                        }
                        if pos_lsn < *min_lsn {
                            self.broke(
                                ClusterRule::Linearizable,
                                format!(
                                    "node {} answered query {token} for {key:?} at {pos_lsn}, behind acknowledged {min_lsn}",
                                    self.nodes[slot].node_id
                                ),
                            );
                        }
                        let got = (answer as &dyn std::any::Any)
                            .downcast_ref::<zr_testkit::ledger::Answer>()
                            .map(|a| a.0);
                        self.completed_queries.push(CompletedQuery {
                            token,
                            key: key.clone(),
                            position: pos_lsn,
                            got,
                            invoked_seq: *invoked_seq,
                            answered_seq,
                        });
                    }
                }
                Outcome::Rejected(_) => {
                    self.report.rejected += 1;
                    if let Some(req) = &req
                        && let Some(idem) = req.idem
                        && matches!(req.kind, ReqKind::LedgerDeposit { .. })
                        && let Some(td) = self.tracked_deposits.get_mut(&idem.0)
                    {
                        td.in_flight = td.in_flight.saturating_sub(1);
                    }
                }
                Outcome::Refused(refusal) => {
                    self.report.refused += 1;
                    if let Some(req) = &req
                        && let Some(idem) = req.idem
                        && matches!(req.kind, ReqKind::LedgerDeposit { .. })
                        && let Some(td) = self.tracked_deposits.get_mut(&idem.0)
                    {
                        td.in_flight = td.in_flight.saturating_sub(1);
                        if req.submitted_on_primary && refusal.code != RefusalCode::Overloaded {
                            td.ever_timed_out_or_dropped = true;
                        }
                    }
                    if refusal.code == RefusalCode::NotLeader {
                        self.verify_not_leader_route(slot, refusal, min_epoch, &committed_record);
                    }
                }
                Outcome::Ended { refusal, .. } if refusal.code == RefusalCode::NotLeader => {
                    self.verify_not_leader_route(slot, refusal, min_epoch, &committed_record);
                }
                _ => {}
            }
            self.outcomes.insert(token, outcome);
        }
    }

    fn verify_not_leader_route(
        &mut self,
        slot: usize,
        refusal: &Refusal,
        min_epoch: u32,
        current_record: &GroupRecord,
    ) {
        if refusal.partition != Some(PARTITION) {
            self.broke(
                ClusterRule::Members,
                format!(
                    "node {} NotLeader refusal missing partition {PARTITION}: {refusal:?}",
                    self.nodes[slot].node_id
                ),
            );
            return;
        }
        let Some(route) = refusal.route.as_deref() else {
            return;
        };
        let Some(route_epoch_u64) = route.epoch else {
            self.broke(
                ClusterRule::Members,
                format!(
                    "node {} NotLeader route missing committed epoch: {refusal:?}",
                    self.nodes[slot].node_id
                ),
            );
            return;
        };
        let Ok(route_epoch) = u32::try_from(route_epoch_u64) else {
            self.broke(
                ClusterRule::Members,
                format!(
                    "node {} NotLeader route epoch {route_epoch_u64} out of range",
                    self.nodes[slot].node_id
                ),
            );
            return;
        };
        if route_epoch < min_epoch || route_epoch > current_record.epoch {
            self.broke(
                ClusterRule::Members,
                format!(
                    "node {} NotLeader route epoch {route_epoch} outside replica committed epoch window {min_epoch}..={}",
                    self.nodes[slot].node_id, current_record.epoch
                ),
            );
            return;
        }
        let Some(record) = (if route_epoch == current_record.epoch {
            Some(current_record.clone())
        } else {
            self.epoch_records.get(&route_epoch).cloned()
        }) else {
            self.broke(
                ClusterRule::Members,
                format!(
                    "node {} NotLeader route epoch {route_epoch} does not name a committed record",
                    self.nodes[slot].node_id
                ),
            );
            return;
        };
        if let Some(addr) = route.address.as_deref() {
            let valid = refusal
                .leader
                .is_some_and(|l| record.members.address_of(l, AddressUse::Client) == Some(addr));
            if !valid {
                self.broke(
                    ClusterRule::Members,
                    format!(
                        "node {} NotLeader leader address {addr:?} does not match committed epoch-{route_epoch} record (leader={:?}, detail={:?}, route_view={:?})",
                        self.nodes[slot].node_id, refusal.leader, refusal.detail, route.view
                    ),
                );
                return;
            }
        } else if let Some(leader) = refusal.leader
            && !route.members.is_empty()
            && record
                .members
                .address_of(leader, AddressUse::Client)
                .is_some_and(|a| !a.is_empty())
        {
            self.broke(
                ClusterRule::Members,
                format!(
                    "node {} NotLeader refusal named leader {leader} without committed address in epoch {route_epoch}",
                    self.nodes[slot].node_id
                ),
            );
            return;
        }
        if !route.members.is_empty() && route.members.len() != record.members.len() {
            self.broke(
                ClusterRule::Members,
                format!(
                    "node {} NotLeader route member count {} disagrees with committed epoch-{route_epoch} count {}",
                    self.nodes[slot].node_id,
                    route.members.len(),
                    record.members.len()
                ),
            );
            return;
        }
        for (member_node, addr) in &route.members {
            if !addr.is_empty()
                && record.members.address_of(*member_node, AddressUse::Client)
                    != Some(addr.as_str())
            {
                self.broke(
                    ClusterRule::Members,
                    format!(
                        "node {} NotLeader member ({member_node}, {addr:?}) disagrees with committed epoch-{route_epoch} record",
                        self.nodes[slot].node_id
                    ),
                );
                return;
            }
        }
        self.report.not_leader_routed += 1;
    }

    fn step_disk_worker(&mut self, slot: usize) {
        let mut trace = ReplicaDiskTrace::default();
        let meta = self.nodes[slot].disk.dir(CLUSTER_META_DIR);
        let step = {
            let Some(running) = self.nodes[slot].running.as_mut() else {
                return;
            };
            running.worker.step_with_queue(
                &mut running.disk_queue,
                &self.release_gate,
                Some(&*meta),
                &mut trace,
            )
        };
        self.apply_disk_trace(slot, &mut trace);
        let lat = match step {
            ReplicaDiskStep::Idle => None,
            ReplicaDiskStep::Waiting => Some(self.rng.range(20_000, 150_000)),
            ReplicaDiskStep::Progress | ReplicaDiskStep::Done => Some(self.disk_phase_latency()),
        };
        if let Some(running) = self.nodes[slot].running.as_mut() {
            running.disk_due = lat.map(|d| self.now.saturating_add(d));
        }
        if lat.is_none() {
            self.wake_disk_if_pending(slot);
        }
    }

    fn step_standby_and_promote(&mut self, slot: usize) {
        let wants_blobs = self.blob_cfg.is_some();
        let mut saved_snapshot = false;
        let mut need_after = false;
        let mut notes: Vec<SnapshotNote> = Vec::new();
        let mut pin_lsn: Option<Lsn> = None;
        let mut new_wanted = Vec::new();
        let mut sync_pins = Vec::new();
        let mut copied_err: Option<String> = None;
        let mut copied_events: Option<StepEvents> = None;
        let pin_slack = self.blob_cfg.as_ref().map_or(0, |bc| bc.pin_slack);
        {
            let node = &mut self.nodes[slot];
            let Some(running) = node.running.as_mut() else {
                return;
            };
            let installed = running.last_installed;
            if let Ok((started, need_peer, note)) = running.standby.sync_installed(installed) {
                if started {
                    running.need_peer_snapshot = need_peer;
                }
                if let Some(n) = note {
                    notes.push(n);
                    need_after = true;
                }
            }
            if running.boundaries_gen > 0
                && let Ok((changed, need_peer, note)) = running
                    .standby
                    .sync_boundaries(&running.boundaries, running.boundaries_gen)
                && changed
            {
                running.need_peer_snapshot = need_peer;
                if let Some(n) = note {
                    notes.push(n);
                    need_after = true;
                }
            }
            if !notes.is_empty() {
                let mut note_sink = SimStepSink::new(wants_blobs, running.local_standby_pos());
                for note in notes.drain(..) {
                    running.driver.apply_note(note, &mut note_sink);
                }
            }
            if let Ok((saved, note, need_peer)) = running.standby.step_batch(32) {
                running.need_peer_snapshot = need_peer;
                if saved {
                    saved_snapshot = true;
                }
                if let Some(n) = note {
                    let mut note_sink = SimStepSink::new(wants_blobs, running.local_standby_pos());
                    running.driver.apply_note(n, &mut note_sink);
                }
            }
            let _ = running.standby.release(Lsn(u64::MAX));

            if let Some(blobs) = running.blobs.as_mut() {
                let mut rebuild_pf = false;
                if let Some(pf) = blobs.pin_follower.as_mut() {
                    for _ in 0..32 {
                        match pf.step() {
                            Ok(true) => {}
                            Ok(false) => break,
                            Err(_) => {
                                rebuild_pf = true;
                                break;
                            }
                        }
                    }
                    pin_lsn = Some(pf.pinned_to());
                }
                if rebuild_pf && let Ok(r) = (running.open)() {
                    let point = running.driver.member().point().clone();
                    let bounded = Box::new(Bounded::new(r, point));
                    let first = running.driver.replica().base().next();
                    if let Ok((mut f, skipped)) = BlobPinFollower::new_group(
                        Arc::clone(&self.app),
                        PARTITION,
                        Arc::clone(&blobs.store),
                        bounded,
                        Arc::clone(&blobs.pins),
                        Arc::clone(&blobs.wanted),
                        first,
                    ) {
                        f.set_limits(256, 4096, pin_slack);
                        pin_lsn = Some(f.pinned_to());
                        if skipped {
                            sync_pins.push((PARTITION, f.pinned_to().0));
                        }
                        blobs.pin_follower = Some(f);
                    }
                }
                blobs.wanted.drain_unsubmitted(&mut new_wanted);
                sync_pins.extend(blobs.wanted.take_pending_sync());
            }

            if let Some(at) = running.driver.asked_core()
                && let Some(copied) = running.standby.answer_copy(at, &running.boundaries, 16)
            {
                let app = Arc::clone(&self.app);
                let mut sink = SimStepSink::new(wants_blobs, running.local_standby_pos());
                let res = running.driver.copied(
                    &node.clock,
                    copied,
                    (),
                    || Some(Core::new(app, PARTITION, 4096, 1 << 20)),
                    &node.links,
                    &mut running.disk_queue,
                    &mut sink,
                );
                if let Err(why) = res {
                    copied_err = Some(why);
                }
                copied_events = Some(sink.events);
            }
        }
        if let Some(why) = copied_err {
            self.broke(
                ClusterRule::Engine(Rule::Fallback),
                format!(
                    "node {} standby copy failed: {why}",
                    self.nodes[slot].node_id
                ),
            );
        }
        if let Some(ev) = copied_events {
            self.wake_disk_if_pending(slot);
            self.finish_node_events(slot, ev);
        }
        if saved_snapshot {
            self.report.snapshots_saved += 1;
        }
        if pin_lsn.is_some() || !new_wanted.is_empty() || !sync_pins.is_empty() {
            let mut out = PartitionBlobOutputs::default();
            let clock_now = self.nodes[slot].clock.now();
            if let Some(running) = self.nodes[slot].running.as_mut()
                && let Some(blobs) = running.blobs.as_mut()
            {
                if let Some(lsn) = pin_lsn {
                    let _ = blobs.hub.set_pin(PARTITION, lsn);
                }
                for (p, lsn) in sync_pins {
                    let slot_target = blobs.synced_targets.entry(p).or_insert(Lsn::ZERO);
                    if Lsn(lsn) > *slot_target {
                        *slot_target = Lsn(lsn);
                    }
                    let _ = blobs
                        .hub
                        .enter_not_whole(p, clock_now, vec![(p, lsn)], &mut out);
                }
                for bref in new_wanted {
                    if let Err(refusal) =
                        blobs.hub.submit_want(clock_now, PARTITION, bref, &mut out)
                    {
                        if refusal.code == RefusalCode::Overloaded {
                            blobs.wanted.requeue_partition(PARTITION, &bref);
                        } else {
                            blobs.wanted.mark_absent_for(PARTITION, &bref);
                        }
                    }
                }
            }
            if !out.copier_outputs.is_empty()
                || !out.epoch_notices.is_empty()
                || !out.whole_reports.is_empty()
            {
                self.dispatch_blob_outputs(slot, &mut out);
            }
        }
        let need_peer = self.nodes[slot]
            .running
            .as_ref()
            .is_some_and(|r| r.need_peer_snapshot);
        let do_keep = saved_snapshot
            || self.nodes[slot].running.as_ref().is_some_and(|r| {
                let now = self.nodes[slot].clock.now();
                now >= r.last_replay_floor_keep + 20 * MS
                    || (need_peer && now > r.last_replay_floor_keep)
            });
        if do_keep {
            let standby_pos = self.nodes[slot]
                .running
                .as_ref()
                .map_or(Lsn::ZERO, RunningNode::local_standby_pos);
            let mut sink = SimStepSink::new(wants_blobs, standby_pos);
            let gate_held = self.release_gate.is_held();
            {
                let node = &mut self.nodes[slot];
                if let Some(running) = node.running.as_mut() {
                    let release_allowed =
                        (!gate_held || running.plant_ignore_release_hold) && !need_peer;
                    running.last_replay_floor_keep = node.clock.now();
                    let newest = running.standby.newest();
                    running.driver.keep(
                        &node.clock,
                        newest,
                        None,
                        need_peer,
                        release_allowed,
                        &node.links,
                        &mut running.disk_queue,
                        &mut sink,
                    );
                }
            }
            self.wake_disk_if_pending(slot);
            self.finish_node_events(slot, sink.events);
        }
        if need_after {
            self.drive_node_after(slot);
        }
    }

    fn dispatch_blob_outputs(&mut self, slot: usize, out: &mut PartitionBlobOutputs) {
        let copier_outputs = std::mem::take(&mut out.copier_outputs);
        let epoch_notices = std::mem::take(&mut out.epoch_notices);
        let whole_reports = std::mem::take(&mut out.whole_reports);

        let from_u16 = slot as u16;
        for (to_node, notice) in epoch_notices {
            if let Some(&to_slot) = self.node_to_slot.get(&to_node) {
                let mut bytes = Vec::new();
                let v = Versions::RELEASED.highest();
                if notice.encode_at(v, &mut bytes).is_ok() {
                    self.report.messages_sent += 1;
                    self.net
                        .send(self.now, from_u16, to_slot as u16, v, Bytes::from(bytes));
                }
            }
        }

        let mut need_replica_after = false;
        let clock_now = self.nodes[slot].clock.now();
        for report in whole_reports {
            if let Some(running) = self.nodes[slot].running.as_mut() {
                let (replica, replica_out) = running.driver.replica_and_out_mut();
                if replica.note_blob_whole(
                    clock_now,
                    report.epoch,
                    report.view,
                    report.node,
                    report.stint,
                    report.nonce,
                    replica_out,
                ) {
                    need_replica_after = true;
                }
            }
        }

        for (_partition, item) in copier_outputs {
            match item {
                BlobOutput::Send { to, mut message } => {
                    if let Some(&to_slot) = self.node_to_slot.get(&to) {
                        if matches!(message.body, BlobBody::Chunk { .. })
                            && self.chance(self.blob_chunk_damage_chance)
                        {
                            self.corrupt_chunk(&mut message);
                        }
                        let mut bytes = Vec::new();
                        message.encode(&mut bytes);
                        self.report.messages_sent += 1;
                        self.net.send(
                            self.now,
                            from_u16,
                            to_slot as u16,
                            Versions::RELEASED.highest(),
                            Bytes::from(bytes),
                        );
                    }
                }
                BlobOutput::Store { id, op } => {
                    if let Some(running) = self.nodes[slot].running.as_mut()
                        && let Some(blobs) = running.blobs.as_mut()
                    {
                        blobs.pending_ops.push_back((id, op));
                    }
                }
                BlobOutput::Held {
                    id,
                    blob,
                    expires: _,
                } => {
                    self.report.blobs_uploaded += 1;
                    if let Some(up) = self.pending_uploads.remove(&id) {
                        self.check_blob_quorum_r1(up.node_slot, &blob);
                    }
                    self.upload_results.insert(id, Ok(blob));
                }
                BlobOutput::TimedOut { id, refusal, .. } => {
                    self.pending_uploads.remove(&id);
                    self.upload_results.insert(id, Err(refusal));
                }
                BlobOutput::Fetched { blob, .. } => {
                    if let Some(running) = self.nodes[slot].running.as_ref()
                        && let Some(blobs) = running.blobs.as_ref()
                    {
                        blobs.wanted.mark_fetched(&blob);
                    }
                }
                BlobOutput::Absent { blob } => {
                    if let Some(running) = self.nodes[slot].running.as_ref()
                        && let Some(blobs) = running.blobs.as_ref()
                    {
                        blobs.wanted.mark_absent_for(PARTITION, &blob);
                    }
                }
                BlobOutput::LoadReady { id, blob, .. } => {
                    self.pending_loads.remove(&id);
                    let bytes = self.nodes[slot]
                        .running
                        .as_ref()
                        .and_then(|r| r.blobs.as_ref())
                        .and_then(|b| {
                            let store = b
                                .store
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            read_whole_blob(&**store, &blob)
                        });
                    match bytes {
                        Some(data) => {
                            self.report.blobs_loaded += 1;
                            if let Some(expected) = self.blob_bodies.get(&(blob.hash, blob.len))
                                && data != *expected
                            {
                                self.broke(
                                    ClusterRule::Blobs,
                                    format!(
                                        "node {} loaded corrupted blob {blob:?}",
                                        self.nodes[slot].node_id
                                    ),
                                );
                            }
                            self.load_results.insert(id, Ok(data));
                        }
                        None => {
                            self.broke(
                                ClusterRule::Blobs,
                                format!(
                                    "node {} reported LoadReady for {blob:?} but store could not read it",
                                    self.nodes[slot].node_id
                                ),
                            );
                            self.load_results.insert(
                                id,
                                Err(Refusal::new(
                                    RefusalCode::NotFound,
                                    "missing after LoadReady",
                                )),
                            );
                        }
                    }
                }
                BlobOutput::LoadFailed { id, refusal, .. } => {
                    self.pending_loads.remove(&id);
                    self.load_results.insert(id, Err(refusal));
                }
                BlobOutput::Whole => {
                    if let Some(running) = self.nodes[slot].running.as_mut()
                        && let Some(blobs) = running.blobs.as_mut()
                    {
                        let clearable = blobs.wanted.take_clearable_sync(&blobs.synced_targets);
                        let mut store = blobs
                            .store
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        for p in clearable {
                            let _ = store.clear_sync_mark(p);
                            blobs.synced_targets.remove(&p);
                        }
                        if !blobs.hub.any_active_repairing()
                            && blobs.synced_targets.is_empty()
                            && !blobs.wanted.has_pending_sync()
                        {
                            let _ = store.mark_joined();
                            blobs.joined_dirty = false;
                        }
                    }
                }
                BlobOutput::ScopeMismatch { .. } | BlobOutput::Stopped => {}
                BlobOutput::EpochNotice { .. } | BlobOutput::WholeReported { .. } => {}
            }
        }

        if let Some(running) = self.nodes[slot].running.as_mut()
            && let Some(blobs) = running.blobs.as_mut()
            && blobs.joined_dirty
            && blobs.hub.all_active_whole()
            && !blobs.hub.any_active_repairing()
            && blobs.synced_targets.is_empty()
            && !blobs.wanted.has_pending_sync()
        {
            let mut store = blobs
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if store.mark_joined().is_ok() {
                blobs.joined_dirty = false;
            }
        }

        if need_replica_after {
            self.drive_node_after(slot);
        }
    }

    fn corrupt_chunk(&mut self, msg: &mut BlobMessage) {
        let BlobBody::Chunk { chunk, crc, .. } = &mut msg.body else {
            return;
        };
        if chunk.is_empty() {
            return;
        }
        let mut mutated = chunk.to_vec();
        let idx = self.rng.below(mutated.len() as u64) as usize;
        mutated[idx] ^= 0x5a;
        let recompute_crc = match self.blob_chunk_damage_mode {
            BlobChunkDamage::BadCrc => false,
            BlobChunkDamage::BadSha256 => true,
            BlobChunkDamage::Mixed => self.rng.below(2) == 1,
        };
        if recompute_crc {
            *crc = crc32c(&mutated);
        }
        *chunk = Bytes::from(mutated);
        self.report.blob_chunks_damaged += 1;
    }

    fn check_blob_quorum_r1(&mut self, origin_slot: usize, blob: &BlobRef) {
        let Some(record) = self.nodes[origin_slot]
            .running
            .as_ref()
            .map(|r| r.driver.replica().group_record().clone())
        else {
            return;
        };
        let quorum = record.members.quorum();
        let mut held = 0usize;
        for m in record.members.iter() {
            let Some(&s) = self.node_to_slot.get(&m.node) else {
                continue;
            };
            let has_copy = if let Some(running) = self.nodes[s].running.as_ref()
                && let Some(blobs) = running.blobs.as_ref()
            {
                let store = blobs
                    .store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                store.stat(blob).ok().flatten().is_some()
            } else {
                disk_holds_durable_blob(&self.nodes[s].disk, blob)
            };
            if has_copy {
                held += 1;
            }
        }
        if held < quorum {
            self.broke(
                ClusterRule::Blobs,
                format!(
                    "blob {blob:?} acknowledged Held at epoch {} with only {held}/{quorum} copies durable",
                    record.epoch
                ),
            );
        }
    }

    fn run_node_blobs(&mut self, slot: usize) {
        let clock_now = self.nodes[slot].clock.now();
        let mut out = PartitionBlobOutputs::default();
        let mut did_work = false;
        {
            let Some(running) = self.nodes[slot].running.as_mut() else {
                return;
            };
            let Some(blobs) = running.blobs.as_mut() else {
                return;
            };
            for _ in 0..32 {
                let Some((op_id, op)) = blobs.pending_ops.pop_front() else {
                    break;
                };
                let done = {
                    let mut store = blobs
                        .store
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    exec_blob_op(&mut **store, op)
                };
                if matches!(done, BlobDone::Corrupt { .. }) {
                    blobs.joined_dirty = true;
                }
                blobs
                    .hub
                    .store_done(clock_now, PARTITION, op_id, done, &mut out);
                did_work = true;
            }
            if let Some(bc) = self.blob_cfg.as_ref() {
                if clock_now >= blobs.next_tick {
                    blobs.next_tick = clock_now.saturating_add(bc.retry);
                    blobs.hub.tick(clock_now, &mut out);
                    did_work = true;
                }
                if bc.staging && clock_now >= blobs.next_sweep {
                    blobs.next_sweep = clock_now.saturating_add(bc.sweep_every);
                    let horizon = blobs.pins.horizon();
                    if horizon > blobs.swept {
                        let mut store = blobs
                            .store
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let _ = store.sweep(horizon, 64);
                        blobs.swept = horizon;
                    }
                }
            }
        }
        if did_work
            && (!out.copier_outputs.is_empty()
                || !out.epoch_notices.is_empty()
                || !out.whole_reports.is_empty()
                || self.nodes[slot]
                    .running
                    .as_ref()
                    .and_then(|r| r.blobs.as_ref())
                    .is_some_and(|b| b.joined_dirty))
        {
            self.dispatch_blob_outputs(slot, &mut out);
        }
    }

    fn audit_release_hold_snapshot(&mut self) {
        let Some((_, _, ref snap)) = self.active_release_hold else {
            return;
        };
        let mut errs = Vec::new();
        for (&slot, &(_commit_floor, ref names)) in &snap.files_by_slot {
            if snap.cut_or_removed_slots.contains(&slot) {
                continue;
            }
            let now_names: BTreeSet<String> = self.nodes[slot]
                .disk
                .current_names(CLUSTER_LOG_DIR)
                .into_iter()
                .collect();
            for name in names {
                if !now_names.contains(name) {
                    errs.push(format!(
                        "protected log file {name} on node {} removed while ReleaseHold was active",
                        self.nodes[slot].node_id
                    ));
                }
            }
        }
        for detail in errs {
            self.broke(ClusterRule::Durability, detail);
        }
    }

    fn acquire_release_hold_with_deadline(&mut self, until: Nanos) -> bool {
        if self.active_release_hold.is_some() {
            return false;
        }
        if self
            .nodes
            .iter()
            .any(|n| n.running.as_ref().is_some_and(|r| r.worker.is_releasing()))
        {
            return false;
        }
        let hold = ReleaseGate::acquire(self.release_gate.clone());
        let mut files_by_slot = BTreeMap::new();
        for (slot, node) in self.nodes.iter().enumerate() {
            if let Some(running) = node.running.as_ref() {
                let commit_floor = running.driver.replica().commit().0;
                let committed_seqs: BTreeSet<u64> = match self.cfg.store {
                    LogStore::Batches => BTreeSet::new(),
                    LogStore::Segments(_) | LogStore::SegmentsWith { .. } => running
                        .worker
                        .store()
                        .committed_segment_seqs(commit_floor)
                        .into_iter()
                        .collect(),
                };
                let files: BTreeSet<String> = node
                    .disk
                    .current_names(CLUSTER_LOG_DIR)
                    .into_iter()
                    .filter(|name| match self.cfg.store {
                        LogStore::Batches => batch_of(name).is_some_and(|f| f <= commit_floor),
                        LogStore::Segments(_) | LogStore::SegmentsWith { .. } => {
                            segment_of(name).is_some_and(|seq| committed_seqs.contains(&seq))
                        }
                    })
                    .collect();
                files_by_slot.insert(slot, (commit_floor, files));
            }
        }
        self.active_release_hold = Some((
            hold,
            until,
            HeldFilesSnapshot {
                files_by_slot,
                cut_or_removed_slots: BTreeSet::new(),
            },
        ));
        self.chaos.release_holds += 1;
        true
    }

    fn begin_random_release_hold(&mut self) {
        let until = self.now.saturating_add(self.rng.range(40 * MS, 180 * MS));
        let _ = self.acquire_release_hold_with_deadline(until);
    }

    fn drop_release_hold_and_wake(&mut self) {
        self.audit_release_hold_snapshot();
        self.active_release_hold = None;
        for slot in 0..self.nodes.len() {
            self.wake_disk_if_pending(slot);
        }
    }

    fn advance_clocks_to(&mut self, next: Nanos) {
        let step = next.saturating_sub(self.now);
        self.now = next;
        if step == 0 {
            return;
        }
        for node in &mut self.nodes {
            let scaled = scale_clock(step, node.drift_ppm);
            node.clock.advance(scaled);
        }
    }

    fn earliest_event(&self, end: Nanos) -> Nanos {
        let mut next = end;
        if let Some(heal_at) = self.partition_heal_at {
            next = next.min(heal_at);
        }
        if let Some((_, until, _)) = &self.active_release_hold {
            next = next.min(*until);
        }
        if let Some(net_due) = self.net.next_due() {
            next = next.min(net_due);
        }
        for node in &self.nodes {
            if let Some(at) = node.restart_at {
                next = next.min(at);
            }
            if let Some(running) = node.running.as_ref() {
                if let Some(d) = running.disk_due {
                    next = next.min(d);
                }
                if let Some(&(r_due, _)) = running.disk_reports.front() {
                    next = next.min(r_due);
                }
                next = next.min(running.standby_due);
                next = next.min(running.driver_due);
                if running.blobs.is_some() {
                    next = next.min(running.blob_due);
                }
            }
        }
        next.max(self.now)
    }

    /// Advances global simulated time by `dt` using a seeded discrete-event
    /// scheduler interleaving restarts, release-hold expiry, partition heals,
    /// network deliveries, disk worker phases, delayed disk reports, standby
    /// copy/step turns, `MemberDriver` turns/ticks, and `PartitionBlobHub`.
    pub fn advance(&mut self, dt: Nanos) {
        let end = self.now.saturating_add(dt);
        while self.now < end {
            let next = self.earliest_event(end);
            self.advance_clocks_to(next);

            // 1. Heal partition if scheduled hold elapsed.
            if self.partition_heal_at.is_some_and(|at| self.now >= at) {
                self.partition_heal_at = None;
                self.net.heal();
            }

            // 2. Audit and drop expired `ReleaseHold`.
            if self
                .active_release_hold
                .as_ref()
                .is_some_and(|(_, until, _)| self.now >= *until)
            {
                self.drop_release_hold_and_wake();
            }

            // 3. Restart any crashed nodes whose restart timer elapsed.
            for slot in 0..self.nodes.len() {
                if self.nodes[slot].restart_at.is_some_and(|at| self.now >= at) {
                    self.nodes[slot].restart_at = None;
                    self.boot_node(slot, true);
                }
            }

            // 4. Deliver every due network frame from SimNet.
            while let Some((_from, to_slot, version, bytes)) = self.net.take_due(self.now) {
                self.report.messages_delivered += 1;
                let slot = usize::from(to_slot);
                if slot >= self.nodes.len() {
                    continue;
                }
                let is_blob = bytes
                    .first()
                    .copied()
                    .is_some_and(|tag| tag >= BLOB_TAG_MIN);
                if is_blob {
                    if let Ok(msg) = BlobMessage::decode(&bytes) {
                        let mut out = PartitionBlobOutputs::default();
                        let clock_now = self.nodes[slot].clock.now();
                        if let Some(running) = self.nodes[slot].running.as_mut()
                            && let Some(blobs) = running.blobs.as_mut()
                        {
                            blobs.hub.deliver_peer(clock_now, msg, &mut out);
                            running.blob_due =
                                running.blob_due.min(self.now.saturating_add(50_000));
                        } else if let Some(area) = self.nodes[slot].retired.as_ref()
                            && let Some(notice) =
                                zr_cluster::retired_blob_notice(SIM_CLUSTER, PARTITION, area, &msg)
                        {
                            out.epoch_notices.push((msg.from, notice));
                        }
                        if !out.copier_outputs.is_empty()
                            || !out.epoch_notices.is_empty()
                            || !out.whole_reports.is_empty()
                        {
                            self.dispatch_blob_outputs(slot, &mut out);
                        }
                    }
                    continue;
                }
                match Message::decode_at(version, &bytes) {
                    Ok(msg) => {
                        if let Some(running) = self.nodes[slot].running.as_mut() {
                            let _ = running.driver.push_peer(version, msg);
                            let jitter = self.rng.range(10_000, 120_000);
                            running.driver_due =
                                running.driver_due.min(self.now.saturating_add(jitter));
                        } else if let Some(area) = self.nodes[slot].retired.clone() {
                            let _ = send_retired_peer_notice(
                                &self.nodes[slot].links,
                                SIM_CLUSTER,
                                PARTITION,
                                &area,
                                &msg,
                            );
                            self.flush_links_to_net(slot);
                        }
                    }
                    Err(err) => {
                        self.broke(
                            ClusterRule::Anomaly,
                            format!(
                                "node {} failed to decode peer message at v{version}: {err:?}",
                                self.nodes[slot].node_id
                            ),
                        );
                    }
                }
            }

            // 5. Run due per-node disk phases, delayed disk reports, driver turns,
            // standby turns, and blob turns in seeded slot order.
            let count = self.nodes.len();
            let start_slot = self.rng.below(count.max(1) as u64) as usize;
            for offset in 0..count {
                let slot = (start_slot + offset) % count;
                if self.nodes[slot].running.is_none() {
                    continue;
                }
                let disk_ready = self.nodes[slot]
                    .running
                    .as_ref()
                    .and_then(|r| r.disk_due)
                    .is_some_and(|due| self.now >= due);
                if disk_ready {
                    self.step_disk_worker(slot);
                }
                let mut delivered_any_disk = false;
                while self.nodes[slot]
                    .running
                    .as_ref()
                    .and_then(|r| r.disk_reports.front())
                    .is_some_and(|(due, _)| self.now >= *due)
                {
                    if let Some(running) = self.nodes[slot].running.as_mut()
                        && let Some((_, done)) = running.disk_reports.pop_front()
                    {
                        running.driver.push_disk_done(done);
                        delivered_any_disk = true;
                    }
                }
                if delivered_any_disk && let Some(running) = self.nodes[slot].running.as_mut() {
                    let jitter = self.rng.range(5_000, 80_000);
                    running.driver_due = running.driver_due.min(self.now.saturating_add(jitter));
                }

                let driver_ready = self.nodes[slot]
                    .running
                    .as_ref()
                    .is_some_and(|r| self.now >= r.driver_due);
                if driver_ready {
                    let wants_blobs = self.blob_cfg.is_some();
                    let standby_pos = self.nodes[slot]
                        .running
                        .as_ref()
                        .map_or(Lsn::ZERO, RunningNode::local_standby_pos);
                    let mut sink = SimStepSink::new(wants_blobs, standby_pos);
                    let stepped = {
                        let node = &mut self.nodes[slot];
                        let Some(running) = node.running.as_mut() else {
                            continue;
                        };
                        let tick_gap = self.rng.range(1_000_000, 5_000_000);
                        let next_tick_at = running.driver.next_tick();
                        let next_due = self.now.saturating_add(tick_gap);
                        running.driver_due = if next_tick_at > node.clock.now() {
                            next_due.min(
                                self.now
                                    .saturating_add((next_tick_at - node.clock.now()).max(1)),
                            )
                        } else {
                            self.now.saturating_add(500_000)
                        };
                        running.driver.step(
                            &node.clock,
                            &node.links,
                            &mut running.disk_queue,
                            &mut sink,
                        )
                    };
                    self.wake_disk_if_pending(slot);
                    if stepped
                        || !sink.events.commits.is_empty()
                        || sink.events.retired.is_some()
                        || sink.events.sends_sent > 0
                        || sink.events.disk_given > 0
                    {
                        self.finish_node_events(slot, sink.events);
                    }
                    if let Some(running) = self.nodes[slot].running.as_ref()
                        && !running.disk_queue.is_overflowed_or_halted()
                        && !running.worker.store().stopped()
                    {
                        let pipeline_len = running.disk_queue.len()
                            + running.worker.in_flight_len()
                            + running.worker.carry_len()
                            + running.disk_reports.len();
                        if running.driver.pending_disk_len() != pipeline_len {
                            self.broke(
                                ClusterRule::OwnWrite,
                                format!(
                                    "node {} FIFO disk pairing drifted: driver pending={} vs pipeline={} (q={} w={} c={} r={})",
                                    self.nodes[slot].node_id,
                                    running.driver.pending_disk_len(),
                                    pipeline_len,
                                    running.disk_queue.len(),
                                    running.worker.in_flight_len(),
                                    running.worker.carry_len(),
                                    running.disk_reports.len(),
                                ),
                            );
                        }
                    }
                }

                let standby_ready = self.nodes[slot]
                    .running
                    .as_ref()
                    .is_some_and(|r| self.now >= r.standby_due);
                if standby_ready {
                    let gap = self.rng.range(2_000_000, 7_000_000);
                    if let Some(running) = self.nodes[slot].running.as_mut() {
                        running.standby_due = self.now.saturating_add(gap);
                    }
                    self.step_standby_and_promote(slot);
                }

                let blob_ready = self.nodes[slot]
                    .running
                    .as_ref()
                    .is_some_and(|r| r.blobs.is_some() && self.now >= r.blob_due);
                if blob_ready {
                    let gap = self.rng.range(2_000_000, 6_000_000);
                    if let Some(running) = self.nodes[slot].running.as_mut() {
                        running.blob_due = self.now.saturating_add(gap);
                    }
                    self.run_node_blobs(slot);
                }

                // Restart a node whose replica stopped after an injected disk fault.
                let disk_stopped = self.nodes[slot].running.as_ref().is_some_and(|r| {
                    r.worker.store().stopped() || r.driver.replica().role() == Role::Stopped
                });
                if disk_stopped && self.nodes[slot].restart_at.is_none() {
                    let delay = self.min_restart_delay().max(80 * MS);
                    self.crash(slot, delay);
                }
            }
        }
    }

    /// Crashes `slot` (dropping all in-memory state and unsynced writes on its
    /// [`SimDisk`]) and schedules restart after `restart_delay` (respecting
    /// `QueryMode::Lease` minimum downtime).
    pub fn crash(&mut self, slot: usize, restart_delay: Nanos) {
        if slot >= self.nodes.len() || self.nodes[slot].running.is_none() {
            return;
        }
        self.record_node_anomalies(slot);
        let delay = restart_delay.max(self.min_restart_delay());
        self.nodes[slot].links.stop();
        self.nodes[slot].running = None;
        self.drop_pending_for_slot(slot);
        self.nodes[slot].disk.crash();
        if let Some((_, _, ref mut snap)) = self.active_release_hold {
            snap.cut_or_removed_slots.insert(slot);
        }
        self.net.drop_in_flight_for(slot as u16);
        let at = self.now.saturating_add(delay);
        self.nodes[slot].restart_at = Some(at);
        self.nodes[slot].earliest_restart = at;
        self.report.crashes += 1;
    }

    /// Cuts or restores the directional link between `from_slot` and `to_slot`.
    pub fn cut(&mut self, from_slot: usize, to_slot: usize, cut: bool) {
        if from_slot < self.nodes.len() && to_slot < self.nodes.len() {
            self.net.set_cut(from_slot as u16, to_slot as u16, cut);
            if cut {
                self.report.partitions += 1;
            }
        }
    }

    /// Isolates or reconnects `slot` from all peers.
    pub fn isolate(&mut self, slot: usize, cut: bool) {
        for other in 0..self.nodes.len() {
            if other != slot {
                self.net.set_cut(slot as u16, other as u16, cut);
                self.net.set_cut(other as u16, slot as u16, cut);
            }
        }
        if cut {
            self.report.partitions += 1;
        }
    }

    /// Injects one of five network partition modes (isolate, two-sided
    /// partition, one-way cut, deaf node, or mute node) held for a duration in
    /// `hold_range`.
    #[doc(hidden)]
    pub fn partition_random(&mut self, hold_range: (Nanos, Nanos)) {
        let n = self.nodes.len();
        if n < 2 {
            return;
        }
        self.net.heal();
        let mode = self.rng.below(5);
        match mode {
            // 0: isolate a single node
            0 => {
                let victim = self.rng.below(n as u64) as usize;
                self.isolate(victim, true);
            }
            // 1: two-sided partition dividing the pool into two non-empty sides
            1 => {
                let mut left = BTreeSet::new();
                for s in 0..n {
                    if self.rng.below(2) == 0 {
                        left.insert(s);
                    }
                }
                if left.is_empty() {
                    left.insert(self.rng.below(n as u64) as usize);
                } else if left.len() == n {
                    let drop_s = self.rng.below(n as u64) as usize;
                    left.remove(&drop_s);
                }
                for a in 0..n {
                    for b in 0..n {
                        if left.contains(&a) != left.contains(&b) {
                            self.net.set_cut(a as u16, b as u16, true);
                        }
                    }
                }
                self.report.partitions += 1;
                self.chaos.two_sided_partitions += 1;
            }
            // 2: one-way cut
            2 => {
                let a = self.rng.below(n as u64) as usize;
                let mut b = self.rng.below((n - 1) as u64) as usize;
                if b >= a {
                    b += 1;
                }
                self.net.set_cut(a as u16, b as u16, true);
                self.report.partitions += 1;
            }
            // 3: deaf node (inbound cut)
            3 => {
                let victim = self.rng.below(n as u64) as usize;
                for other in 0..n {
                    if other != victim {
                        self.net.set_cut(other as u16, victim as u16, true);
                    }
                }
                self.report.partitions += 1;
            }
            // 4: mute node (outbound cut)
            _ => {
                let victim = self.rng.below(n as u64) as usize;
                for other in 0..n {
                    if other != victim {
                        self.net.set_cut(victim as u16, other as u16, true);
                    }
                }
                self.report.partitions += 1;
            }
        }
        let lo = hold_range.0.max(1);
        let hi = hold_range.1.max(lo);
        self.partition_heal_at = Some(self.now.saturating_add(self.rng.range(lo, hi)));
    }

    /// Heals every network partition.
    pub fn heal_links(&mut self) {
        self.partition_heal_at = None;
        self.net.heal();
    }

    /// Injects one transient write, sync, or directory-sync error on `slot`'s
    /// log directory.
    fn fail_disk_random(&mut self, slot: usize) {
        if slot >= self.nodes.len() {
            return;
        }
        match self.rng.below(3) {
            0 => self.nodes[slot]
                .disk
                .fail_next_writes_in(CLUSTER_LOG_DIR, 1),
            1 => self.nodes[slot].disk.fail_next_syncs_in(CLUSTER_LOG_DIR, 1),
            _ => self.nodes[slot]
                .disk
                .fail_next_dir_syncs_in(CLUSTER_LOG_DIR, 1),
        }
        self.chaos.disk_faults_injected += 1;
    }

    /// Corrupts one byte of a durable batch file or segment frame/mark on
    /// `slot`'s [`SimDisk`] (only called on faulty slots within the `f` fault
    /// budget).
    pub fn corrupt_random_batch(&mut self, slot: usize) -> bool {
        if slot >= self.nodes.len() {
            return false;
        }
        let disk = self.nodes[slot].disk.clone();
        match self.cfg.store {
            LogStore::Batches => {
                let files = disk.durable_names(CLUSTER_LOG_DIR);
                let batch_names: Vec<String> = files
                    .into_iter()
                    .filter(|name| batch_of(name).is_some())
                    .collect();
                if batch_names.is_empty() {
                    return false;
                }
                let pick = &batch_names[self.rng.below(batch_names.len() as u64) as usize];
                let Some(bytes) = disk.read_file(CLUSTER_LOG_DIR, pick) else {
                    return false;
                };
                if bytes.is_empty() {
                    return false;
                }
                let off = self.rng.below(bytes.len() as u64);
                let damaged = disk.corrupt(CLUSTER_LOG_DIR, pick, off, 0x3c);
                if damaged {
                    self.corrupted_slots.insert(slot);
                }
                damaged
            }
            LogStore::Segments(shape) | LogStore::SegmentsWith { shape, .. } => {
                let parts = disk.undisturbed(|| parts_on(&disk, shape));
                let mut targets: Vec<(u64, u64, u64)> = Vec::new();
                for (seq, list) in parts {
                    for p in list {
                        if p.len > 0
                            && matches!(
                                p.kind,
                                PartKind::Mark
                                    | PartKind::HeaderCopy { .. }
                                    | PartKind::FrameHeader { .. }
                                    | PartKind::Body { .. }
                            )
                        {
                            targets.push((seq, p.at, p.len));
                        }
                    }
                }
                if targets.is_empty() {
                    let frames = disk.undisturbed(|| frames_on(&disk, shape));
                    for f in frames {
                        if f.end > f.at {
                            targets.push((f.seq, f.at, f.end - f.at));
                        }
                    }
                }
                if targets.is_empty() {
                    return false;
                }
                let (seq, at, len) = targets[self.rng.below(targets.len() as u64) as usize];
                let off = at.saturating_add(self.rng.below(len));
                let damaged = disk.corrupt(CLUSTER_LOG_DIR, &segment_file(seq), off, 0x3c);
                if damaged {
                    self.corrupted_slots.insert(slot);
                }
                damaged
            }
        }
    }

    fn cleanup_failed_learner(&mut self, node_id: u16) {
        let Some(&slot) = self.node_to_slot.get(&node_id) else {
            return;
        };
        self.record_node_anomalies(slot);
        self.nodes[slot].links.stop();
        self.nodes[slot].running = None;
        self.drop_pending_for_slot(slot);
        self.nodes[slot].retired = None;
        self.nodes[slot].formatted = false;
        self.nodes[slot].restart_at = None;
        self.corrupted_slots.remove(&slot);
        self.net.drop_in_flight_for(slot as u16);
        let disk = self.nodes[slot].disk.clone();
        disk.undisturbed(|| {
            disk.wipe(CLUSTER_LOG_DIR);
            disk.wipe(CLUSTER_META_DIR);
            disk.wipe(CLUSTER_SNAP_DIR);
            disk.wipe(CLUSTER_BLOB_DIR);
        });
    }

    /// Joins unused spare `node_id` as a learner of the current group,
    /// returning its newly drawn non-zero stint and validated [`ClusterMember`].
    pub fn join_learner(&mut self, node_id: u16) -> Result<ClusterMember, &'static str> {
        let Some(&slot) = self.node_to_slot.get(&node_id) else {
            return Err("unknown node id");
        };
        if self.nodes[slot].formatted || self.nodes[slot].running.is_some() {
            return Err("node slot is already formatted or running");
        }
        let record = self
            .active_record()
            .ok_or("no active group record available")?;
        if record.members.contains_node(node_id) {
            return Err("node is already a member");
        }
        let stint = draw_stint(&mut self.rng);
        let area = GroupArea::new_learner(node_id, stint, record)?;
        let gcfg = self.group_config_for(node_id);
        let dirs = Self::replica_dirs_for(&self.nodes[slot].disk);
        format_partition_with_area(PARTITION, &gcfg, &dirs, &area)
            .map_err(|_| "failed to format learner superblock")?;
        self.nodes[slot].formatted = true;
        self.nodes[slot].retired = None;
        self.boot_node(slot, false);
        Ok(ClusterConfig::member_for(node_id, stint))
    }

    /// Proposes a single-step [`MemberChange`] on the current primary.
    pub fn propose_change(&mut self, change: MemberChange) -> Result<ChangeAccepted, ChangeError> {
        let primary = self
            .primary()
            .ok_or(ChangeError::NotPrimary { leader: None })?;
        let clock_now = self.nodes[primary].clock.now();
        let (res, next_epoch) = {
            let running = self.nodes[primary]
                .running
                .as_mut()
                .ok_or(ChangeError::NotPrimary { leader: None })?;
            let (replica, out) = running.driver.replica_and_out_mut();
            let next_epoch = replica.group_record().epoch.saturating_add(1);
            (
                replica.change(clock_now, change.clone(), DEFAULT_CHANGE_HOLD, out),
                next_epoch,
            )
        };
        if matches!(res, Ok(ChangeAccepted::UnderWay)) {
            let kind = match &change {
                MemberChange::Add(_) => ChangeKind::Add,
                MemberChange::Remove { .. } => ChangeKind::Remove,
                MemberChange::Replace { .. } => ChangeKind::Replace,
                MemberChange::NewAddress { .. } => ChangeKind::NewAddress,
            };
            self.allowed_changes
                .entry(next_epoch)
                .or_default()
                .push((kind, change));
            self.drive_node_after(primary);
        } else if matches!(res, Ok(ChangeAccepted::Done)) {
            self.drive_node_after(primary);
        }
        res
    }

    /// Initiates a leadership transfer from the current primary to `target_node`.
    pub fn transfer_leadership(
        &mut self,
        target_node: u16,
    ) -> Result<TransferStatus, TransferError> {
        let primary = self.primary().ok_or(TransferError::NotPrimary)?;
        let clock_now = self.nodes[primary].clock.now();
        let res = {
            let running = self.nodes[primary]
                .running
                .as_mut()
                .ok_or(TransferError::NotPrimary)?;
            let (replica, out) = running.driver.replica_and_out_mut();
            replica.transfer_leadership(target_node, clock_now, out)
        };
        if res.is_ok() {
            self.drive_node_after(primary);
        }
        res
    }

    /// Waits up to `within` for every current voting member to reach durable
    /// `target_epoch`.
    pub fn wait_epoch(&mut self, target_epoch: u32, within: Nanos) -> bool {
        let deadline = self.now.saturating_add(within);
        while self.now < deadline {
            if let Some(rec) = self.active_record()
                && rec.epoch >= target_epoch
            {
                let all_durable = rec.members.iter().all(|m| {
                    self.node_to_slot.get(&m.node).is_some_and(|&s| {
                        self.nodes[s].running.as_ref().is_some_and(|r| {
                            r.driver.replica().epoch() >= target_epoch
                                && r.driver.durable_epoch().is_some_and(|d| d >= target_epoch)
                        })
                    })
                });
                if all_durable {
                    self.report.changes_completed += 1;
                    return true;
                }
            }
            self.advance(20 * MS);
        }
        false
    }

    /// Stops all fault injection, drops any active release hold, restarts all
    /// down formatted nodes, heals all network cuts, and advances until all
    /// active voting members agree on `(epoch, commit, head, chain_hash)` and
    /// standbys/blobs catch up.
    pub fn settle(&mut self, within: Nanos) -> bool {
        self.net.set_faults(NetFaults {
            latency: (200_000, 500_000),
            ..NetFaults::none()
        });
        self.heal_links();
        if self.active_release_hold.is_some() {
            self.drop_release_hold_and_wake();
        }
        self.blob_chunk_damage_chance = (0, 1);
        let mut max_earliest = self.now;
        for slot in 0..self.nodes.len() {
            self.nodes[slot].disk.set_faults(calm_disk_faults());
            self.nodes[slot]
                .disk
                .fail_next_writes_in(CLUSTER_LOG_DIR, 0);
            self.nodes[slot].disk.fail_next_syncs_in(CLUSTER_LOG_DIR, 0);
            self.nodes[slot]
                .disk
                .fail_next_dir_syncs_in(CLUSTER_LOG_DIR, 0);
            let stopped = self.nodes[slot].running.as_ref().is_some_and(|r| {
                r.driver.replica().role() == Role::Stopped || r.worker.store().stopped()
            });
            if stopped {
                self.record_node_anomalies(slot);
                self.nodes[slot].running = None;
                self.drop_pending_for_slot(slot);
                self.nodes[slot].earliest_restart =
                    self.now.saturating_add(self.min_restart_delay());
            }
            if self.nodes[slot].formatted
                && self.nodes[slot].running.is_none()
                && self.nodes[slot].retired.is_none()
            {
                let er = self.nodes[slot].earliest_restart;
                if er > self.now {
                    self.nodes[slot].restart_at = Some(er);
                    max_earliest = max_earliest.max(er);
                } else {
                    self.nodes[slot].restart_at = None;
                    self.boot_node(slot, true);
                }
            }
        }
        let deadline = self
            .now
            .saturating_add(within)
            .max(max_earliest.saturating_add(within));
        while self.now < deadline {
            self.advance(25 * MS);
            if self.is_settled() {
                return true;
            }
        }
        false
    }

    fn is_settled(&self) -> bool {
        self.settle_blocker().is_none()
    }

    /// Returns a human-readable reason why the cluster has not yet settled, or
    /// `None` once every active voting member has converged cleanly.
    pub fn settle_blocker(&self) -> Option<String> {
        let Some(rec) = self.active_record() else {
            return Some("no active group record".to_string());
        };
        let mut target_head: Option<Lsn> = None;
        let mut target_hash: Option<Option<u64>> = None;
        let mut has_primary = false;
        for m in rec.members.iter() {
            let Some(&slot) = self.node_to_slot.get(&m.node) else {
                return Some(format!("node {} missing from pool", m.node));
            };
            let Some(running) = self.nodes[slot].running.as_ref() else {
                return Some(format!("node {} is down", m.node));
            };
            let r = running.driver.replica();
            if r.epoch() != rec.epoch
                || r.member_role() != MemberRole::Member
                || r.role() == Role::ViewChange
                || r.role() == Role::Recovering
                || r.role() == Role::Stopped
            {
                return Some(format!(
                    "node {} ep={} want={} member_role={:?} role={:?}",
                    m.node,
                    r.epoch(),
                    rec.epoch,
                    r.member_role(),
                    r.role()
                ));
            }
            if r.members().open_entry.is_some() {
                return Some(format!("node {} still has open_entry", m.node));
            }
            if r.role() == Role::Primary {
                has_primary = true;
            }
            if !r.settled() || r.faulty() > 0 {
                return Some(format!(
                    "node {} settled={} faulty={}",
                    m.node,
                    r.settled(),
                    r.faulty()
                ));
            }
            if r.head() != r.commit() || r.readable() != r.commit() {
                return Some(format!(
                    "node {} head={} commit={} readable={}",
                    m.node,
                    r.head(),
                    r.commit(),
                    r.readable()
                ));
            }
            if running.standby.applied() != r.commit() {
                return Some(format!(
                    "node {} standby applied={} != commit={}",
                    m.node,
                    running.standby.applied(),
                    r.commit()
                ));
            }
            if let Some(blobs) = running.blobs.as_ref() {
                if !blobs.hub.all_active_whole() || !blobs.wanted.is_empty() {
                    return Some(format!(
                        "node {} blob whole={} wanted_empty={}",
                        m.node,
                        blobs.hub.all_active_whole(),
                        blobs.wanted.is_empty()
                    ));
                }
                if !blobs.pending_ops.is_empty() {
                    return Some(format!(
                        "node {} has {} pending blob store ops",
                        m.node,
                        blobs.pending_ops.len()
                    ));
                }
                if let Some(copier) = blobs.hub.copier(PARTITION)
                    && (copier.open_wants() > 0
                        || copier.repairing() > 0
                        || copier.active_transfers() > 0
                        || copier.open_offers() > 0
                        || copier.open_loads() > 0
                        || copier.taking() > 0)
                {
                    return Some(format!(
                        "node {} blob copier active (offers={} wants={} loads={} xfers={} taking={})",
                        m.node,
                        copier.open_offers(),
                        copier.open_wants(),
                        copier.open_loads(),
                        copier.active_transfers(),
                        copier.taking()
                    ));
                }
                if let Some(pf) = blobs.pin_follower.as_ref()
                    && pf.pinned_to() != r.commit()
                {
                    return Some(format!(
                        "node {} pin_follower pinned_to={} != commit={}",
                        m.node,
                        pf.pinned_to(),
                        r.commit()
                    ));
                }
            }
            let h = r.chain_hash_at(r.head());
            match target_head {
                None => {
                    target_head = Some(r.head());
                    target_hash = Some(h);
                }
                Some(want_head) => {
                    if r.head() != want_head || Some(h) != target_hash {
                        return Some(format!(
                            "node {} head={}/{:?} != target={}/{:?}",
                            m.node,
                            r.head(),
                            h,
                            want_head,
                            target_hash
                        ));
                    }
                }
            }
            let base = r.base().0;
            let on_disk = self.nodes[slot]
                .disk
                .undisturbed(|| batches_on(&self.nodes[slot].disk, self.cfg.store));
            for (first, res) in on_disk {
                if first <= base {
                    continue;
                }
                let Ok(frame) = res else {
                    return Some(format!("node {} unreadable batch {first}", m.node));
                };
                if check_replica_batch_mark(&frame).is_err() {
                    return Some(format!("node {} damaged batch {first}", m.node));
                }
            }
        }
        if !has_primary {
            return Some("no primary among active members".to_string());
        }
        None
    }

    fn check_common(&mut self) {
        if self.active_release_hold.is_some() {
            self.drop_release_hold_and_wake();
        }
        let Some(rec) = self.active_record() else {
            self.broke(
                ClusterRule::Liveness,
                "no active group record after settle".into(),
            );
            return;
        };
        let mut settled_head = Lsn::ZERO;
        let mut settled_hash = 0u64;
        let mut agreed_batches: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut total_anomalies = self.accumulated_anomalies;

        for m in rec.members.iter() {
            let Some(&slot) = self.node_to_slot.get(&m.node) else {
                self.broke(
                    ClusterRule::Liveness,
                    format!("active member node {} missing from node pool", m.node),
                );
                continue;
            };
            let Some((anomalies, epoch, head, commit, readable, commit_hash, base, eng_stopped)) =
                self.nodes[slot].running.as_ref().map(|running| {
                    let r = running.driver.replica();
                    let commit = r.commit();
                    let eng_stopped = !running.worker.store().stopped()
                        && running
                            .driver
                            .member()
                            .engine()
                            .is_some_and(|e| e.is_stopped());
                    (
                        r.counters().anomalies,
                        r.epoch(),
                        r.head(),
                        commit,
                        r.readable(),
                        r.chain_hash_at(commit).unwrap_or(0),
                        r.base().0,
                        eng_stopped,
                    )
                })
            else {
                self.broke(
                    ClusterRule::Liveness,
                    format!("active member node {} is not running after settle", m.node),
                );
                continue;
            };
            total_anomalies = total_anomalies.saturating_add(anomalies);
            if eng_stopped {
                self.broke(
                    ClusterRule::Engine(Rule::Stopped),
                    format!(
                        "node {} primary engine stopped while disk store stayed healthy",
                        m.node
                    ),
                );
            }
            if epoch != rec.epoch {
                self.broke(
                    ClusterRule::Members,
                    format!(
                        "node {} stuck at epoch {epoch}, expected {}",
                        m.node, rec.epoch
                    ),
                );
            }
            if head != commit || readable != commit {
                self.broke(
                    ClusterRule::Liveness,
                    format!(
                        "node {} unsettled: head={head} commit={commit} readable={readable}",
                        m.node
                    ),
                );
            }
            settled_head = commit;
            settled_hash = commit_hash;

            let on_disk = self.nodes[slot]
                .disk
                .undisturbed(|| batches_on(&self.nodes[slot].disk, self.cfg.store));
            let mut map = BTreeMap::new();
            for (first, res) in on_disk {
                if first <= base {
                    continue;
                }
                match res {
                    Ok(bytes) => {
                        if let Err(err) = check_replica_batch_mark(&bytes) {
                            self.broke(
                                ClusterRule::Recovery,
                                format!(
                                    "node {} damaged batch at {first} after settle: {err}",
                                    m.node
                                ),
                            );
                        } else {
                            map.insert(first, bytes);
                        }
                    }
                    Err(err) => {
                        self.broke(
                            ClusterRule::Recovery,
                            format!(
                                "node {} damaged batch at {first} after settle: {err}",
                                m.node
                            ),
                        );
                    }
                }
            }
            for (first, bytes) in map {
                match agreed_batches.entry(first) {
                    std::collections::btree_map::Entry::Occupied(entry) => {
                        if entry.get() != &bytes {
                            self.broke(
                                ClusterRule::Agreement,
                                format!("node {} batch at {first} differs from peer bytes", m.node),
                            );
                        }
                    }
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(bytes);
                    }
                }
            }
        }
        if total_anomalies > 0 {
            self.broke(
                ClusterRule::Anomaly,
                format!("group accumulated {total_anomalies} protocol anomalies"),
            );
        }

        // Check `Stretch`, `Members` (R9), and `Invented` membership changes
        // over the agreed retained settled log.
        let mut min_view = 0u64;
        let mut group_entries: Vec<(u64, u32)> = Vec::new();
        for (&first, bytes) in &agreed_batches {
            if let Ok((hdr, mark)) = decode_replica_batch_header_mark(bytes) {
                if hdr.view < min_view {
                    self.broke(
                        ClusterRule::Stretch,
                        format!(
                            "settled batch at {first} has view {} below preceding entry first_view {min_view}",
                            hdr.view
                        ),
                    );
                }
                if mark == BatchMark::Group
                    && let Some(raw_rec) = batch_records(bytes).next()
                    && let Ok(rv) = RecordView::parse(raw_rec)
                    && let Some(body_bytes) = rv.body
                    && let Ok(entry) = EntryBody::decode(body_bytes)
                {
                    if entry.first_view <= hdr.view {
                        self.broke(
                            ClusterRule::Stretch,
                            format!(
                                "group entry at {first} names first_view {} <= batch view {}",
                                entry.first_view, hdr.view
                            ),
                        );
                    }
                    min_view = min_view.max(entry.first_view);
                    group_entries.push((first, entry.epoch));
                    if let Some(allowed) = self.allowed_changes.get(&entry.epoch) {
                        let prev_ep = entry.epoch.saturating_sub(1);
                        let matched = if let Some(prev_rec) = self.epoch_records.get(&prev_ep) {
                            allowed.iter().any(|(kind, change)| {
                                expected_change_result(&prev_rec.members, change).is_some_and(
                                    |(ek, em)| {
                                        ek == *kind && ek == entry.kind && em == entry.members
                                    },
                                )
                            })
                        } else {
                            true
                        };
                        if !matched {
                            self.broke(
                                    ClusterRule::Invented,
                                    format!(
                                        "settled group entry epoch {} ({:?}) does not match any proposed change",
                                        entry.epoch, entry.kind
                                    ),
                                );
                        }
                    } else {
                        self.broke(
                            ClusterRule::Invented,
                            format!(
                                "settled group entry epoch {} at {first} had no authorized change",
                                entry.epoch
                            ),
                        );
                    }
                }
            }
        }
        for sb in self.observed_superblocks.clone() {
            for &(entry_first, entry_epoch) in &group_entries {
                if sb.epoch < entry_epoch {
                    if !sb.recovering && sb.commit >= entry_first {
                        self.broke(
                            ClusterRule::Members,
                            format!(
                                "node {} superblock epoch {} committed {}>={entry_first} past uncovered epoch {entry_epoch}",
                                sb.node_id, sb.epoch, sb.commit
                            ),
                        );
                    }
                    if sb.base >= entry_first {
                        self.broke(
                            ClusterRule::Members,
                            format!(
                                "node {} superblock epoch {} anchored base {}>={entry_first} past uncovered epoch {entry_epoch}",
                                sb.node_id, sb.epoch, sb.base
                            ),
                        );
                    }
                }
            }
        }

        let base_checks: Vec<((u16, u64), (u64, u64))> =
            self.durable_bases.iter().map(|(&k, &v)| (k, v)).collect();
        for ((node_id, _stint), (b, bh)) in base_checks {
            if let Some(&ch) = self.committed_hashes.get(&b)
                && ch != bh
            {
                self.broke(
                    ClusterRule::Agreement,
                    format!(
                        "node {node_id} durable base {b} has hash {bh:#x}, committed hash is {ch:#x}"
                    ),
                );
            }
        }
        self.check_all_committed_quorum(&rec);
        self.report.settled_head = settled_head;
        self.report.settled_hash = settled_hash;
    }

    fn chance(&mut self, (num, den): (u64, u64)) -> bool {
        num > 0 && den > 0 && self.rng.below(den) < num
    }

    fn available_spare(&self) -> Option<u16> {
        self.nodes
            .iter()
            .find(|n| !n.formatted && n.running.is_none() && n.retired.is_none())
            .map(|n| n.node_id)
    }

    fn try_random_change(&mut self) {
        let Some(rec) = self.active_record() else {
            return;
        };
        let Some(primary) = self.primary() else {
            return;
        };
        if self.nodes[primary].running.as_ref().is_some_and(|r| {
            let info = r.driver.replica().members();
            info.pending.is_some() || info.open_entry.is_some()
        }) {
            return;
        }
        let len = rec.members.len();
        let spare = self.available_spare();
        let action = self.rng.below(3);
        match action {
            0 if len < 5 && spare.is_some() => {
                if let Some(new_node) = spare
                    && let Ok(member) = self.join_learner(new_node)
                    && self.propose_change(MemberChange::Add(member)).is_err()
                {
                    self.cleanup_failed_learner(new_node);
                }
            }
            1 if len >= 3 && spare.is_some() => {
                if let Some(new_node) = spare {
                    let pick = self.rng.below(len as u64) as usize;
                    let old = &rec.members.as_slice()[pick];
                    if let Ok(member) = self.join_learner(new_node)
                        && self
                            .propose_change(MemberChange::Replace {
                                old_node: old.node,
                                old_stint: old.stint,
                                new: member,
                            })
                            .is_err()
                    {
                        self.cleanup_failed_learner(new_node);
                    }
                }
            }
            2 if len > 3 => {
                let new_f = (len - 2) / 2;
                let safe_candidates: Vec<(u16, u64)> = rec
                    .members
                    .as_slice()
                    .iter()
                    .filter(|cand| {
                        let remaining_corrupted = rec
                            .members
                            .iter()
                            .filter(|m| m.node != cand.node)
                            .filter_map(|m| self.node_to_slot.get(&m.node))
                            .filter(|s| self.corrupted_slots.contains(s))
                            .count();
                        remaining_corrupted <= new_f
                    })
                    .map(|m| (m.node, m.stint))
                    .collect();
                if !safe_candidates.is_empty() {
                    let pick = self.rng.below(safe_candidates.len() as u64) as usize;
                    let (old_node, old_stint) = safe_candidates[pick];
                    let _ = self.propose_change(MemberChange::Remove {
                        node: old_node,
                        stint: old_stint,
                    });
                }
            }
            _ => {}
        }
    }
}

impl ShippedClusterWorld<Ledger> {
    /// Drives a complete chaos simulation in `query_mode` and returns
    /// `(report, [majority_crashes, two_sided_partitions, release_holds, disk_faults_injected])`.
    #[doc(hidden)]
    pub fn run_mode_chaos(
        seed: u64,
        plan: &ShippedClusterPlan,
        query_mode: QueryMode,
    ) -> (ShippedClusterReport, [u64; 4]) {
        let (report, stats) = run_shipped_cluster_mode(seed, plan, query_mode);
        (
            report,
            [
                stats.majority_crashes,
                stats.two_sided_partitions,
                stats.release_holds,
                stats.disk_faults_injected,
            ],
        )
    }
}

impl ShippedClusterWorld<Inbox> {
    /// Drives a complete blob chaos simulation and returns
    /// `(report, [majority_crashes, two_sided_partitions])`.
    #[doc(hidden)]
    pub fn run_blobs_chaos(
        seed: u64,
        plan: &ShippedClusterPlan,
    ) -> (ShippedClusterReport, [u64; 2]) {
        let (report, stats) = run_shipped_blobs_detailed(seed, plan);
        (report, [stats.majority_crashes, stats.two_sided_partitions])
    }
}

/// Drives a complete deterministic chaos simulation of the shipped `group.rs`
/// member driver serving [`Ledger`] under [`QueryMode::Quorum`].
pub fn run_shipped_cluster(seed: u64, plan: &ShippedClusterPlan) -> ShippedClusterReport {
    run_shipped_cluster_mode(seed, plan, QueryMode::Quorum).0
}

/// Drives a complete deterministic chaos simulation of the shipped runtime
/// glue serving [`Ledger`] in `query_mode` (`Quorum` or `Lease`), returning
/// both the frozen [`ShippedClusterReport`] and [`ShippedChaosStats`].
#[doc(hidden)]
pub fn run_shipped_cluster_mode(
    seed: u64,
    plan: &ShippedClusterPlan,
    query_mode: QueryMode,
) -> (ShippedClusterReport, ShippedChaosStats) {
    let mut cfg = ShippedClusterConfig::new(seed, 3, &[3, 4, 5]);
    if query_mode == QueryMode::Lease {
        cfg.tune = lease_tune;
    }
    let mut world = ShippedClusterWorld::new_ledger(cfg);
    let keys: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
    let mut next_idem = 1u128;
    let majority_crash_chance = (1u64, 45u64);
    let fail_disk_chance = (1u64, 40u64);
    let release_hold_chance = (1u64, 30u64);

    world.advance(120 * MS);

    for step in 0..plan.steps {
        world.report.steps = step + 1;

        if world.chance(plan.write_chance) {
            let active_slots: Vec<usize> = (0..world.node_count())
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            if !active_slots.is_empty() {
                let target = if world.rng.below(4) == 0 {
                    active_slots[world.rng.below(active_slots.len() as u64) as usize]
                } else {
                    world.primary().unwrap_or(active_slots[0])
                };
                let key = keys[world.rng.below(keys.len() as u64) as usize];
                let amount = world.rng.range(1, 20);
                let idem = IdemKey(next_idem);
                next_idem += 1;
                let _ = world.submit_deposit(target, key, idem, amount);
            }
        }

        if world.chance(plan.query_chance)
            && let Some(primary) = world.primary()
        {
            let key = keys[world.rng.below(keys.len() as u64) as usize];
            let _ = world.submit_balance_query(primary, key);
        }

        if world.chance(majority_crash_chance)
            && let Some(rec) = world.active_record()
        {
            let mut up_members: Vec<usize> = rec
                .members
                .iter()
                .filter_map(|m| world.slot_of(m.node))
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            let q = rec.members.quorum();
            if up_members.len() >= q {
                let count = world.rng.range(q as u64, up_members.len() as u64) as usize;
                for _ in 0..count {
                    let pick = world.rng.below(up_members.len() as u64) as usize;
                    let victim = up_members.swap_remove(pick);
                    let delay = world.rng.range(130 * MS, 280 * MS);
                    world.crash(victim, delay);
                }
                world.chaos.majority_crashes += 1;
            }
        } else if world.chance(plan.crash_chance)
            && let Some(rec) = world.active_record()
        {
            let up_members: Vec<usize> = rec
                .members
                .iter()
                .filter_map(|m| world.slot_of(m.node))
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            if !up_members.is_empty() {
                let victim = up_members[world.rng.below(up_members.len() as u64) as usize];
                let delay = world.rng.range(130 * MS, 280 * MS);
                world.crash(victim, delay);
            }
        }

        if world.chance(plan.partition_chance) {
            if world.net.partitioned() {
                world.heal_links();
            } else {
                world.partition_random((120 * MS, 420 * MS));
            }
        }

        if world.chance(release_hold_chance) {
            world.begin_random_release_hold();
        }

        if world.chance(plan.corrupt_chance)
            && let Some(rec) = world.active_record()
        {
            let live_f = rec.members.len().saturating_sub(1) / 2;
            if live_f > 0 {
                let active_slots: Vec<usize> = rec
                    .members
                    .iter()
                    .filter_map(|m| world.slot_of(m.node))
                    .collect();
                let active_corrupted: Vec<usize> = active_slots
                    .iter()
                    .copied()
                    .filter(|s| world.corrupted_slots.contains(s))
                    .collect();
                let pool: Vec<usize> = if active_corrupted.len() >= live_f {
                    if active_corrupted.len() == live_f {
                        active_corrupted
                    } else {
                        Vec::new()
                    }
                } else {
                    let mut eligible: Vec<usize> = active_slots
                        .iter()
                        .copied()
                        .filter(|s| world.faulty_slots.contains(s))
                        .collect();
                    if eligible.is_empty() {
                        eligible = active_slots;
                    }
                    eligible
                };
                if !pool.is_empty() {
                    let victim = pool[world.rng.below(pool.len() as u64) as usize];
                    let _ = world.corrupt_random_batch(victim);
                }
            }
        }

        if world.chance(fail_disk_chance)
            && let Some(rec) = world.active_record()
        {
            let live_f = rec.members.len().saturating_sub(1) / 2;
            if live_f > 0 {
                let candidates: Vec<usize> = rec
                    .members
                    .iter()
                    .filter_map(|m| world.slot_of(m.node))
                    .filter(|s| world.faulty_slots.contains(s) && world.nodes[*s].is_up())
                    .take(live_f)
                    .collect();
                if !candidates.is_empty() {
                    let victim = candidates[world.rng.below(candidates.len() as u64) as usize];
                    world.fail_disk_random(victim);
                }
            }
        }

        if world.chance(plan.change_chance) {
            world.try_random_change();
        }

        if world.chance(plan.transfer_chance)
            && let Some(rec) = world.active_record()
            && let Some(primary) = world.primary()
        {
            let primary_node = world.node_id(primary);
            let others: Vec<u16> = rec
                .members
                .iter()
                .map(|m| m.node)
                .filter(|&n| n != primary_node)
                .collect();
            if !others.is_empty() {
                let target = others[world.rng.below(others.len() as u64) as usize];
                let _ = world.transfer_leadership(target);
            }
        }

        world.advance(plan.step_ns);
    }

    if !world.settle(plan.settle_budget) {
        let why = world
            .settle_blocker()
            .unwrap_or_else(|| "unknown".to_string());
        world.broke(
            ClusterRule::Liveness,
            format!(
                "shipped cluster seed {seed} did not settle within {} ms ({why})",
                plan.settle_budget / MS
            ),
        );
    } else {
        world.crash_all_and_restart();
    }
    let report = world.check_ledger();
    (report, world.chaos_stats())
}

/// Drives a complete deterministic acceptance run of replicated blobs across
/// online membership changes (`Add`, `Replace`, `Remove`), crashes, partitions,
/// and wire chunk corruption through the shipped runtime glue and
/// `PartitionBlobHub`.
pub fn run_shipped_blobs(seed: u64, plan: &ShippedClusterPlan) -> ShippedClusterReport {
    run_shipped_blobs_detailed(seed, plan).0
}

/// Detailed variant of [`run_shipped_blobs`] also returning
/// [`ShippedChaosStats`].
#[doc(hidden)]
pub fn run_shipped_blobs_detailed(
    seed: u64,
    plan: &ShippedClusterPlan,
) -> (ShippedClusterReport, ShippedChaosStats) {
    let mut cfg = ShippedClusterConfig::new(seed, 3, &[3, 4, 5]);
    cfg.snapshot_every = u64::MAX;
    let blob_cfg = BlobWorldConfig {
        chunk: 2048,
        blob_ttl: 30_000 * MS,
        sweep_every: 1_000 * MS,
        retry: 20 * MS,
        pause: 80 * MS,
        offer_timeout: 2_000 * MS,
        load_timeout: 2_000 * MS,
        pin_slack: 1,
        ..BlobWorldConfig::default()
    };
    let mut world = ShippedClusterWorld::new_blobs(cfg, blob_cfg);
    world.damage_blob_chunks(plan.blob_chunk_damage_chance, BlobChunkDamage::Mixed);

    let mailboxes: [&[u8]; 3] = [b"inbox-a", b"inbox-b", b"inbox-c"];
    let mut next_idem = 1u128;
    let mut inflight_uploads: Vec<(u64, &[u8])> = Vec::new();
    let mut delivered_blobs: Vec<BlobRef> = Vec::new();
    let majority_crash_chance = (1u64, 50u64);

    world.advance(120 * MS);

    for step in 0..plan.steps {
        world.report.steps = step + 1;

        let mut still = Vec::new();
        for (up_id, mbox) in inflight_uploads.drain(..) {
            match world.take_blob_stored(up_id) {
                Some(Ok(bref)) => {
                    if let Some(primary) = world.primary() {
                        let idem = IdemKey(next_idem);
                        next_idem += 1;
                        let _ = world.submit_deliver(primary, mbox, idem, bref);
                        delivered_blobs.push(bref);
                    }
                }
                Some(Err(_)) => {}
                None => still.push((up_id, mbox)),
            }
        }
        inflight_uploads = still;

        if inflight_uploads.len() < 4
            && world.chance(plan.write_chance)
            && let Some(primary) = world.primary()
        {
            let len = world.rng.range(512, 5120) as usize;
            let tag = (step as u8).wrapping_mul(37).wrapping_add(1);
            let body = make_blob_body(tag, len);
            let mbox = mailboxes[world.rng.below(mailboxes.len() as u64) as usize];
            if let Ok(up_id) = world.store_blob(primary, body) {
                inflight_uploads.push((up_id, mbox));
            }
        }

        if !delivered_blobs.is_empty() && world.chance(plan.query_chance) {
            let up_slots: Vec<usize> = (0..world.node_count())
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            if !up_slots.is_empty() {
                let s = up_slots[world.rng.below(up_slots.len() as u64) as usize];
                let bref = delivered_blobs[world.rng.below(delivered_blobs.len() as u64) as usize];
                let _ = world.load_blob(s, bref);
            }
        }

        if world.chance(majority_crash_chance)
            && let Some(rec) = world.active_record()
        {
            let mut up_members: Vec<usize> = rec
                .members
                .iter()
                .filter_map(|m| world.slot_of(m.node))
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            let q = rec.members.quorum();
            if up_members.len() >= q {
                let count = world.rng.range(q as u64, up_members.len() as u64) as usize;
                for _ in 0..count {
                    let pick = world.rng.below(up_members.len() as u64) as usize;
                    let victim = up_members.swap_remove(pick);
                    let delay = world.rng.range(100 * MS, 240 * MS);
                    world.crash(victim, delay);
                }
                world.chaos.majority_crashes += 1;
            }
        } else if world.chance(plan.crash_chance)
            && let Some(rec) = world.active_record()
        {
            let up_members: Vec<usize> = rec
                .members
                .iter()
                .filter_map(|m| world.slot_of(m.node))
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            if !up_members.is_empty() {
                let victim = up_members[world.rng.below(up_members.len() as u64) as usize];
                let delay = world.rng.range(80 * MS, 240 * MS);
                world.crash(victim, delay);
            }
        }

        if world.chance(plan.partition_chance) {
            if world.net.partitioned() {
                world.heal_links();
            } else {
                world.partition_random((120 * MS, 420 * MS));
            }
        }

        if world.chance(plan.change_chance) {
            world.try_random_change();
        }

        world.advance(plan.step_ns);
    }

    if !world.settle(plan.settle_budget) {
        let why = world
            .settle_blocker()
            .unwrap_or_else(|| "unknown".to_string());
        world.broke(
            ClusterRule::Liveness,
            format!(
                "shipped blob cluster seed {seed} did not settle within {} ms ({why})",
                plan.settle_budget / MS
            ),
        );
    } else {
        world.crash_all_and_restart();
    }
    let report = world.check_blobs();
    (report, world.chaos_stats())
}

fn make_blob_body(tag: u8, len: usize) -> Bytes {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(tag.wrapping_add((i as u8).wrapping_mul(29)) ^ ((i >> 8) as u8));
    }
    Bytes::from(out)
}

fn scale_clock(dt: Nanos, drift_ppm: i64) -> Nanos {
    let scaled = (i128::from(dt) * i128::from(1_000_000i64 + drift_ppm)) / 1_000_000i128;
    u64::try_from(scaled.max(1)).unwrap_or(u64::MAX)
}

fn try_read_whole_blob(store: &dyn BlobStore, blob: &BlobRef) -> Result<Option<Bytes>, StoreError> {
    let Ok(len) = usize::try_from(blob.len) else {
        return Err(StoreError::Invalid("blob length exceeds usize".to_string()));
    };
    let mut buf = vec![0u8; len];
    let mut at = 0usize;
    while at < len {
        match store.read(blob, at as u64, &mut buf[at..]) {
            Ok(0) => {
                return Err(StoreError::Corrupt(
                    "blob ended before declared length".to_string(),
                ));
            }
            Ok(n) => at += n,
            Err(StoreError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    Ok(Some(Bytes::from(buf)))
}

fn read_whole_blob(store: &dyn BlobStore, blob: &BlobRef) -> Option<Bytes> {
    try_read_whole_blob(store, blob).ok().flatten()
}

fn quarantine_driver_blob_op(store: &mut dyn BlobStore, blob: &BlobRef) -> BlobDone {
    match store.quarantine(blob) {
        Ok(Some(Some(exp))) => BlobDone::Corrupt {
            expires: exp.0.max(1),
        },
        Ok(Some(None)) | Ok(None) => BlobDone::Corrupt { expires: 0 },
        Err(_) => BlobDone::Failed,
    }
}

fn exec_blob_op(store: &mut dyn BlobStore, op: BlobOp) -> BlobDone {
    match op {
        BlobOp::Stat { blob } => match store.stat(&blob) {
            Ok(st) => BlobDone::Stat(st.map(|s| ClusterBlobStat {
                sha256: s.sha256,
                expires: s.staged.map_or(0, |t| t.0.max(1)),
            })),
            Err(StoreError::Corrupt(_)) => quarantine_driver_blob_op(store, &blob),
            Err(_) => BlobDone::Failed,
        },
        BlobOp::ReadRaw { blob, offset, len } => match store.stat(&blob) {
            Ok(None) => BlobDone::ReadRaw(None),
            Ok(Some(st)) => {
                let want = blob.len.saturating_sub(offset).min(len as u64) as usize;
                let mut buf = vec![0u8; want];
                let mut at = 0usize;
                while at < want {
                    match store.read_raw(&blob, offset + at as u64, &mut buf[at..]) {
                        Ok(0) => return quarantine_driver_blob_op(store, &blob),
                        Ok(n) => at += n,
                        Err(StoreError::NotFound) => return BlobDone::ReadRaw(None),
                        Err(StoreError::Corrupt(_)) => {
                            return quarantine_driver_blob_op(store, &blob);
                        }
                        Err(_) => return BlobDone::Failed,
                    }
                }
                BlobDone::ReadRaw(Some(BlobRead {
                    stat: ClusterBlobStat {
                        sha256: st.sha256,
                        expires: s_expires(st),
                    },
                    data: Bytes::from(buf),
                }))
            }
            Err(StoreError::Corrupt(_)) => quarantine_driver_blob_op(store, &blob),
            Err(_) => BlobDone::Failed,
        },
        BlobOp::Begin => match store.begin() {
            Ok(id) => BlobDone::Begun(id),
            Err(StoreError::Full(_) | StoreError::Invalid(_)) => BlobDone::Full,
            Err(_) => BlobDone::Failed,
        },
        BlobOp::Write { id, data } => match store.write(id, &data) {
            Ok(()) => BlobDone::Done,
            Err(_) => BlobDone::Failed,
        },
        BlobOp::FinishCopy {
            id,
            blob,
            sha256,
            expires,
        } => {
            let exp = (expires != 0).then_some(Timestamp(expires));
            match store.finish_copy(id, blob, sha256, exp) {
                Ok(eff) => BlobDone::Finished {
                    expires: eff.map_or(0, |t| t.0.max(1)),
                },
                Err(StoreError::Invalid(_)) => BlobDone::Mismatch,
                Err(StoreError::Full(_)) => BlobDone::Full,
                Err(_) => BlobDone::Failed,
            }
        }
        BlobOp::Restage {
            blob,
            expected_sha256,
            expires,
        } => {
            let exp = (expires != 0).then_some(Timestamp(expires));
            match store.restage(&blob, expected_sha256, exp) {
                Ok(st) => BlobDone::Stat(st.map(|s| ClusterBlobStat {
                    sha256: s.sha256,
                    expires: s.staged.map_or(0, |t| t.0.max(1)),
                })),
                Err(StoreError::Invalid(_)) => BlobDone::Mismatch,
                Err(StoreError::Full(_)) => BlobDone::Full,
                Err(StoreError::Corrupt(_)) => quarantine_driver_blob_op(store, &blob),
                Err(_) => BlobDone::Failed,
            }
        }
        BlobOp::Abort { id } => {
            store.abort(id);
            BlobDone::Done
        }
        BlobOp::Names { after, max } => {
            let mut listed = Vec::with_capacity(max.min(256));
            match store.names(after.as_ref(), max, &mut listed) {
                Ok(end) => BlobDone::Names {
                    entries: listed
                        .into_iter()
                        .map(|(blob, staged)| BlobName {
                            blob,
                            expires: staged.map_or(0, |t| t.0.max(1)),
                        })
                        .collect(),
                    end,
                },
                Err(_) => BlobDone::Failed,
            }
        }
        _ => BlobDone::Failed,
    }
}

fn calm_disk_faults() -> Faults {
    Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        crash_scramble: (0, 1),
        ..Faults::default()
    }
}

fn disk_holds_durable_blob(disk: &SimDisk, blob: &BlobRef) -> bool {
    let suffix = format!("{}-{}.blob", blob.hex(), blob.len);
    let shard = format!("{CLUSTER_BLOB_DIR}/{:02x}", blob.hash[0]);
    if disk
        .durable_names(&shard)
        .iter()
        .any(|name| name == &suffix)
    {
        return true;
    }
    let staged_suffix = format!("-{suffix}");
    disk.durable_names(CLUSTER_BLOB_DIR)
        .iter()
        .any(|name| name.starts_with("staged-") && name.ends_with(&staged_suffix))
}

fn s_expires(st: BlobStat) -> u64 {
    st.staged.map_or(0, |t| t.0.max(1))
}
