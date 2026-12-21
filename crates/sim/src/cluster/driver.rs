//! Deterministic simulation adapter driving the shipped `crates/runtime`
//! member driver (`MemberDriver`) and per-partition blob hub
//! (`PartitionBlobHub`) over [`SimNet`], [`SimDisk`], and [`SimClock`].
//!
//! Unlike the standalone protocol harness in the parent module, every node
//! here runs the exact shipped `group.rs` driver step loop: FIFO disk-report
//! pairing, peer-version negotiation, gathered [`PeerLinks::send_batch`]
//! sending, snapshot retention and `replay_low_water` floor propagation,
//! membership/retirement output dispatch, stateless retired-node notices
//! (`send_retired_peer_notice`), and `PartitionBlobHub` control routing.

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
    BlobStat as ClusterBlobStat, BlobWholeQuestion, Bounded, ChangeAccepted, ChangeError, Config,
    DEFAULT_CHANGE_HOLD, DiskDone, DiskOp, GroupArea, GroupRecord, MAX_REPLICAS,
    Member as ClusterMember, MemberChange, MemberRole, Members, Message, OpenReader, ReadOnlyFence,
    ReadPoint, Replica, Role, TransferError, TransferStatus, Versions, draw_stint,
};
use zr_core::{
    App, BlobRef, BlobStat, BlobStore, IdemKey, Lsn, Nanos, Refusal, RefusalCode, StoreError,
    Timestamp,
};
use zr_engine::{
    BlobPinFollower, BlobPins, Caller, Core, EngineConfig, Follower, Member, Outcome,
    Replica as Standby, SharedBlobStore, Wanted,
};
use zr_io::{Clock, Faults, SimClock, SimDisk};
use zr_runtime::{
    Inbound, MemberDiskSink, MemberDriver, MemberStepSink, PartitionBlobHub, PartitionBlobOutputs,
    PartitionBlobStartInput, PeerLinks, apply_partition_blob_start, send_retired_peer_notice,
};
use zr_testkit::Ledger;
use zr_testkit::inbox::{Command as InboxCommand, Inbox, Query as InboxQuery};
use zr_testkit::ledger::{Command as LedgerCommand, Query as LedgerQuery};
use zr_wal::SuperblockState;
use zr_wal::batch::check_replica_batch_mark;

use super::blobs::{BlobChunkDamage, BlobWorldConfig, CLUSTER_BLOB_DIR};
use super::history::{ClusterRule, ClusterViolation};
use super::store::{
    CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR, Held, LogStore, ReplicaStore, batches_on,
};
use super::{ClusterConfig, MS, PARTITION, SIM_CLUSTER};
use crate::history::Rule;
use crate::net::{NetFaults, SimNet};
use crate::snapshots::SnapshotFiles;

/// Default bounded peer inbox capacity matching the runtime's bounded queue.
const DEFAULT_PEER_INBOX_CAP: usize = 4096;
/// Default bounded disk queue capacity matching the runtime's bounded queue.
const DEFAULT_DISK_QUEUE_CAP: usize = 256;
/// Base Unix timestamp in milliseconds for simulated wall clocks.
const WALL_BASE_NS: u64 = 1_700_000_000_000 * MS;
/// First wire tag belonging to [`BlobMessage`] frames (`64..=72`).
const BLOB_TAG_MIN: u8 = 64;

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
    /// Bounded FIFO disk queue depth on `SimDiskSink`.
    pub disk_queue_cap: usize,
    /// Optional consensus configuration hook applied to every node.
    pub tune: fn(&mut Config),
}

impl ShippedClusterConfig {
    /// Builds a default addressed 3-replica (plus `spares`) configuration using
    /// `LogStore::from_env(seed)` and mild network/disk faults.
    pub fn new(seed: u64, replicas: u16, spares: &[u16]) -> Self {
        let mut rng = Rng::new(seed ^ 0x51a9_d1a7_c0de_0001);
        Self {
            seed,
            replicas,
            spares: spares.to_vec(),
            store: LogStore::from_env(seed),
            net: NetFaults::default(),
            disk: Faults::default(),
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
        Self::chaos(180)
    }
}

impl ShippedClusterPlan {
    /// Balanced chaos plan exercising crashes, partitions, torn writes, batch
    /// corruption, membership changes (`Add`/`Replace`/`Remove`), and leadership
    /// transfers through the shipped driver.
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
            settle_budget: 20_000 * MS,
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

/// [`MemberDiskSink`] adapter feeding [`ReplicaStore`] on [`SimDisk`] in strict
/// FIFO order with bounded queue capacity.
struct SimDiskSink<'a> {
    store: &'a mut ReplicaStore,
    now: Nanos,
    cap: usize,
    in_flight: &'a mut VecDeque<Option<u64>>,
    overflowed: &'a mut bool,
    disk_ops: &'a mut u64,
}

impl MemberDiskSink for SimDiskSink<'_> {
    fn give(&mut self, op: DiskOp) -> Option<bool> {
        self.give_with_wire_versions(op, None)
    }

    fn give_with_wire_versions(
        &mut self,
        op: DiskOp,
        wire_versions: Option<zr_wal::SuperblockWireVersions>,
    ) -> Option<bool> {
        if *self.overflowed || self.store.stopped() {
            return None;
        }
        if self.in_flight.len() >= self.cap {
            *self.overflowed = true;
            return None;
        }
        let write_first = match &op {
            DiskOp::Append { first, .. }
            | DiskOp::Replace { first, .. }
            | DiskOp::Overwrite { first, .. } => Some(*first),
            _ => None,
        };
        self.in_flight.push_back(write_first);
        *self.disk_ops += 1;
        self.store
            .give_with_wire_versions(op, wire_versions, self.now);
        Some(false)
    }
}

/// Recorded events emitted by [`MemberDriver`] during one step, applied to
/// world invariants and [`PartitionBlobHub`] immediately after each turn.
#[derive(Default)]
struct StepEvents {
    commits: Vec<Lsn>,
    roles: Vec<(u32, u64, Role)>,
    members: Vec<(MemberRole, u64, u64, GroupRecord, Bytes)>,
    proposed: Vec<(u32, Option<Members>)>,
    retired: Option<GroupArea>,
    installed: Option<Lsn>,
    blob_roles: Vec<(Role, u64, bool)>,
    blob_questions: Vec<Option<BlobWholeQuestion>>,
    replay_low_water: Option<Lsn>,
    sends_sent: u64,
}

struct SimStepSink {
    wants_blobs: bool,
    events: StepEvents,
}

impl SimStepSink {
    fn new(wants_blobs: bool) -> Self {
        Self {
            wants_blobs,
            events: StepEvents::default(),
        }
    }
}

impl MemberStepSink for SimStepSink {
    fn wants_blob_sync(&self) -> bool {
        self.wants_blobs
    }

    fn on_sends_flushed(&mut self, sent: u64, _unsent: u64) {
        self.events.sends_sent += sent;
    }

    fn on_installed(&mut self, lsn: Lsn) {
        self.events.installed = Some(self.events.installed.map_or(lsn, |cur| cur.max(lsn)));
    }

    fn on_committed(&mut self, lsn: Lsn, _is_primary: bool) {
        self.events.commits.push(lsn);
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

/// Running replica state on one node slot.
struct RunningNode<A: App> {
    driver: MemberDriver<A, u64, ()>,
    store: ReplicaStore,
    open: OpenReader,
    standby: Standby<A>,
    snapshots: SnapshotFiles,
    in_flight_disk: VecDeque<Option<u64>>,
    disk_overflowed: bool,
    blobs: Option<NodeBlobs<A>>,
    last_installed: Lsn,
    restarted_installed: Lsn,
    installed_seen: u64,
    last_replay_floor_keep: Nanos,
    last_commit_seen: u64,
    last_record_captured: u64,
    last_drained_epoch: u32,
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
}

impl<A: App> NodeSlot<A> {
    fn is_up(&self) -> bool {
        self.running.is_some()
    }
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
        #[allow(dead_code, reason = "kept for linearizability diagnostics")]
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
/// `MemberDriver` and `PartitionBlobHub` over [`SimNet`], [`SimDisk`], and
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
    /// Slots on which batch corruption has been injected during this run.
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
            {
                let state = running.standby.core().state();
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
            for blobs in running.standby.core().state().mailboxes.values() {
                for b in blobs {
                    committed_refs.insert((b.hash, b.len));
                }
            }
            let mb = &running.standby.core().state().mailboxes;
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
            {
                // Verify on-disk blob store structural integrity.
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
                // Verify Inbox standby state contains every delivered blob.
                let state = running.standby.core().state();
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
                // Verify every committed blob body is held intact in this member's blob store.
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
            .map(|r| r.standby.core().state())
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

    /// Crashes `slot` (dropping all in-memory state and unsynced writes) and
    /// immediately boots it again from its [`SimDisk`].
    pub fn restart_node(&mut self, slot: usize) {
        if slot >= self.nodes.len() {
            return;
        }
        if self.nodes[slot].running.is_some() {
            self.nodes[slot].links.stop();
            self.nodes[slot].running = None;
            self.nodes[slot].disk.crash();
            self.net.drop_in_flight_for(slot as u16);
            self.report.crashes += 1;
        }
        self.nodes[slot].restart_at = None;
        self.boot_node(slot, true);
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
            if is_initial {
                let area = GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    node: node_id,
                    stint: 0,
                    record: formation_record.clone(),
                };
                let sb = fresh_superblock(SIM_CLUSTER, PARTITION);
                let _ = ReplicaStore::format_with_area(&disk, cfg.store, &sb, &area.to_arc());
            }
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
            durable_active_record: formation_record,
            durable_held: BTreeMap::new(),
            durable_bases: BTreeMap::new(),
            committed_batches: BTreeMap::new(),
            quorum_violated: BTreeSet::new(),
            primaries: BTreeMap::new(),
            epoch_records,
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
        };
        let initial_count = usize::from(world.cfg.replicas);
        for slot in 0..initial_count {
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

    fn boot_node(&mut self, slot: usize, is_restart: bool) {
        if !self.nodes[slot].formatted {
            return;
        }
        let node_id = self.nodes[slot].node_id;
        let store_seed = self.rng.next_u64();
        let copier_seed = self.rng.next_u64();
        let disk = self.nodes[slot].disk.clone();
        let clock_now = self.nodes[slot].clock.now();
        let (store, boot, _boot_stats) =
            match ReplicaStore::boot(&disk, self.cfg.store, store_seed, self.cfg.disk_latency) {
                Ok(v) => v,
                Err(err) => {
                    self.broke(
                        ClusterRule::Boot,
                        format!("node {node_id} store boot failed: {err}"),
                    );
                    return;
                }
            };
        let boot_incarnations = store.boot_incarnations().to_vec();
        let durable_epoch = boot
            .area
            .as_deref()
            .and_then(|bytes| GroupArea::decode(bytes).ok())
            .map(|a| a.record.epoch)
            .or_else(|| boot.superblock.as_ref().map(|_| 0));
        if let Some(bytes) = boot.area.as_deref()
            && let Ok(area) = GroupArea::decode(bytes)
            && area.role == MemberRole::Retired
        {
            self.nodes[slot].retired = Some(area);
            self.nodes[slot].running = None;
            self.drop_pending_for_slot(slot);
            return;
        }
        let rcfg = self.replica_config(node_id);
        let mut out = Vec::new();
        let mut replica = match Replica::new_with_incarnations(
            rcfg,
            boot,
            &boot_incarnations,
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
        let mut has_batches = false;
        for (first, frame_res) in disk.undisturbed(|| batches_on(&disk, self.cfg.store)) {
            has_batches = true;
            if first > replica.base().0
                && first <= replica.head().0
                && let Ok(frame) = frame_res
            {
                replica.note_boot_batch(first, &frame, &mut out);
            }
        }

        let open = store.opener();
        let point = ReadPoint::new();
        point.set_first(replica.base().next());
        point.set(replica.readable());

        let snapshots = SnapshotFiles::new(disk.clone(), CLUSTER_SNAP_DIR.to_string());
        let mut snap_store = match snapshots.open() {
            Ok(s) => s,
            Err(err) => {
                self.broke(
                    ClusterRule::Boot,
                    format!("node {node_id} snapshot store open failed: {err}"),
                );
                return;
            }
        };
        let reader = match open() {
            Ok(r) => Box::new(Bounded::new(r, point.clone())),
            Err(err) => {
                self.broke(
                    ClusterRule::Boot,
                    format!("node {node_id} reader open failed: {err}"),
                );
                return;
            }
        };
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
        if let Ok(Some((lsn, bytes))) = snap_store.latest()
            && let Ok(restored) = Core::restore(
                Arc::clone(&self.app),
                PARTITION,
                engine_cfg.idem_entries,
                engine_cfg.idem_bytes,
                lsn,
                &bytes,
            )
        {
            core = restored;
        }
        let standby = Standby::new(core, reader, snap_store, self.cfg.snapshot_every);
        let newest = standby.newest();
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
        if standby.core().applied() > Lsn::ZERO {
            driver.note_time(
                standby.core().applied(),
                standby.core().at(),
                standby.core().incarnations(),
            );
        }
        let initial_installed = driver.replica().counters().installed;
        self.nodes[slot].links.reset_for_restart();
        self.nodes[slot].running = Some(RunningNode {
            driver,
            store,
            open,
            standby,
            snapshots,
            in_flight_disk: VecDeque::new(),
            disk_overflowed: false,
            blobs,
            last_installed: Lsn::ZERO,
            restarted_installed: Lsn::ZERO,
            installed_seen: initial_installed,
            last_replay_floor_keep: clock_now,
            last_commit_seen,
            last_record_captured,
            last_drained_epoch: boot_record.epoch,
        });
        if let Some(bh) = boot_base_hash {
            self.note_base(node_id, boot_stint, boot_base, bh);
        }
        self.drain_store_durability(slot);
        self.advance_durable_active_record(boot_record);
        if is_restart {
            self.report.restarts += 1;
        }
        // Run shipped boot pass (GroupPart::serve startup sequence).
        let wants_blobs = self.blob_cfg.is_some();
        let mut sink = SimStepSink::new(wants_blobs);
        {
            let node = &mut self.nodes[slot];
            let disk_cap = self.cfg.disk_queue_cap;
            if let Some(running) = node.running.as_mut() {
                let mut disk_sink = SimDiskSink {
                    store: &mut running.store,
                    now: node.clock.now(),
                    cap: disk_cap,
                    in_flight: &mut running.in_flight_disk,
                    overflowed: &mut running.disk_overflowed,
                    disk_ops: &mut self.report.disk_ops,
                };
                running
                    .driver
                    .start(&node.clock, &node.links, &mut disk_sink, &mut sink);
            }
        }
        self.drain_store_durability(slot);
        self.finish_node_events(slot, sink.events);
        if !init_blob_out.copier_outputs.is_empty()
            || !init_blob_out.epoch_notices.is_empty()
            || !init_blob_out.whole_reports.is_empty()
        {
            self.dispatch_blob_outputs(slot, &mut init_blob_out);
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

    fn drain_store_durability(&mut self, slot: usize) {
        let node_id = self.nodes[slot].node_id;
        let extracted = self.nodes[slot].running.as_mut().map(|r| {
            let stint = r.driver.replica().stint();
            let held = r.store.take_held();
            let sb = r.store.take_sb_answered();
            let area = if sb.is_some() && r.store.last_sb_wrote_area() {
                r.store
                    .superblock_area()
                    .and_then(|bytes| GroupArea::decode(bytes).ok())
            } else {
                None
            };
            (stint, held, sb, area)
        });
        let Some((stint, held, sb, area)) = extracted else {
            return;
        };
        for h in held {
            self.note_held(node_id, stint, h);
        }
        if let Some((state, _gen)) = sb
            && state.base.0 > 0
            && state.base_chain_hash != 0
        {
            self.note_base(node_id, stint, state.base.0, state.base_chain_hash);
        }
        if let Some(area) = area {
            self.advance_durable_active_record(area.record);
        }
    }

    fn drive_node_after(&mut self, slot: usize) {
        let wants_blobs = self.blob_cfg.is_some();
        let mut sink = SimStepSink::new(wants_blobs);
        {
            let node = &mut self.nodes[slot];
            let Some(running) = node.running.as_mut() else {
                return;
            };
            let mut disk_sink = SimDiskSink {
                store: &mut running.store,
                now: node.clock.now(),
                cap: self.cfg.disk_queue_cap,
                in_flight: &mut running.in_flight_disk,
                overflowed: &mut running.disk_overflowed,
                disk_ops: &mut self.report.disk_ops,
            };
            running
                .driver
                .after(&node.clock, &node.links, &mut disk_sink, &mut sink);
        }
        self.drain_store_durability(slot);
        self.finish_node_events(slot, sink.events);
    }

    fn finish_node_events(&mut self, slot: usize, mut events: StepEvents) {
        self.report.messages_sent += events.sends_sent;
        self.flush_links_to_net(slot);

        let node_id = self.nodes[slot].node_id;
        let clock_now = self.nodes[slot].clock.now();

        // Check `OnePrimary` and `Counted` on every role transition.
        for (epoch, view, role) in events.roles {
            if view > self.report.max_view {
                self.report.max_view = view;
            }
            if role == Role::Primary {
                if let Some(running) = self.nodes[slot].running.as_ref() {
                    let r = running.driver.replica();
                    if r.member_role() != MemberRole::Member {
                        self.broke(
                            ClusterRule::Counted,
                            format!(
                                "non-member node {node_id} reported Primary at ({epoch}, {view})"
                            ),
                        );
                    }
                }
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

        // Check `Agreement` and `QuorumHeld` on every commit notification, and
        // capture newly committed record bytes before log release prunes them.
        for lsn in events.commits {
            self.report.commits += 1;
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
        // If stepping down out of Primary, apply role loss to the blob hub
        // before processing any member or proposed-set updates.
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

        // Drain member outcomes and verify committed-record `NotLeader` routes.
        self.drain_member_outcomes(slot);

        // Handle autonomous retirement emitted by shipped `MemberDriver`.
        if let Some(area) = events.retired {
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

        // Promote engine when primary's standby reaches head (matching GroupPart::want_core).
        self.maybe_step_standby_and_promote(slot);
    }

    fn flush_links_to_net(&mut self, from_slot: usize) {
        let frames = self.nodes[from_slot].links.drain_outbox();
        let from_u16 = from_slot as u16;
        for (to_node, version, bytes) in frames {
            if let Some(&to_slot) = self.node_to_slot.get(&to_node) {
                self.net
                    .send(self.now, from_u16, to_slot as u16, version, bytes);
            }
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
                    if let Some(req) = &req
                        && let ReqKind::LedgerQuery { key, min_lsn, .. } = &req.kind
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

    fn maybe_step_standby_and_promote(&mut self, slot: usize) {
        let mut need_after = false;
        let mut saved_snapshot = false;
        let mut need_peer_snapshot = false;
        let mut pin_lsn: Option<Lsn> = None;
        let mut new_wanted = Vec::new();
        let mut sync_pins = Vec::new();
        let engine_cfg = EngineConfig {
            partition: PARTITION,
            ..EngineConfig::default()
        };
        let pin_slack = self.blob_cfg.as_ref().map_or(0, |bc| bc.pin_slack);
        {
            let node = &mut self.nodes[slot];
            let Some(running) = node.running.as_mut() else {
                return;
            };
            let base = running.driver.replica().base();
            let rep_snapshot = running.driver.replica().snapshot();
            let applied = running.standby.core().applied();
            let needs_snap_flag = running.driver.replica().needs_snapshot();
            // If a peer snapshot was installed (even if the standby had already
            // folded past that LSN without saving a snapshot) or log base moved
            // past the standby, re-open local snapshots, restore `Standby`, and
            // deliver `note_time`.
            let installed_count = running.driver.replica().counters().installed;
            let new_install = installed_count > running.installed_seen
                || running.last_installed > running.restarted_installed;
            if !needs_snap_flag
                && (applied < base
                    || new_install
                    || rep_snapshot > applied
                    || rep_snapshot > running.standby.newest())
                && let Ok(mut snap_store) = running.snapshots.open()
                && let Ok(Some((lsn, bytes))) = snap_store.latest()
                && lsn >= base
                && (lsn > applied || new_install || lsn > running.standby.newest())
                && let Ok(core) = Core::restore(
                    Arc::clone(&self.app),
                    PARTITION,
                    engine_cfg.idem_entries,
                    engine_cfg.idem_bytes,
                    lsn,
                    &bytes,
                )
                && let Ok(r) = (running.open)()
            {
                let point = running.driver.member().point().clone();
                let reader = Box::new(Bounded::new(r, point));
                running.standby = Standby::new(core, reader, snap_store, self.cfg.snapshot_every);
                running.installed_seen = installed_count;
                running.restarted_installed = running.last_installed;
                let c = running.standby.core();
                let f = c.read_only_fence().clone();
                running
                    .driver
                    .note_time(c.applied(), c.at(), c.incarnations());
                let (rep, rep_out) = running.driver.replica_and_out_mut();
                rep.restore_read_only_fence(f.current_epoch(), f.is_fenced(), rep_out);
                need_after = true;
            }
            if running.standby.core().applied() < base {
                need_peer_snapshot = true;
            } else {
                let prev_newest = running.standby.newest();
                for _ in 0..32 {
                    match running.standby.step() {
                        Ok(true) => {}
                        Ok(false) | Err(_) => break,
                    }
                }
                if running.standby.newest() > prev_newest {
                    saved_snapshot = true;
                    let core = running.standby.core();
                    running
                        .driver
                        .note_time(core.applied(), core.at(), core.incarnations());
                }
                let _ = running.standby.release(Lsn(u64::MAX));
            }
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
            // Promote primary engine once standby matches replica head.
            let wants = running.driver.member().wants_core(running.driver.replica());
            if let Some(head) = wants
                && running.standby.core().applied() == head
                && let Ok(dup) = running.standby.core().duplicate()
            {
                let core = dup
                    .unwrap_or_else(|| Core::new(Arc::clone(&self.app), PARTITION, 4096, 1 << 20));
                let (replica, member, _out) = running.driver.parts_mut();
                if matches!(member.promote(replica, core, ()), Ok(true)) {
                    need_after = true;
                }
            }
        }
        if saved_snapshot {
            self.report.snapshots_saved += 1;
        }
        // Forward blob pins, pending wholeness syncs, and newly wanted blobs.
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
        // Run shipped `MemberDriver::keep` periodically, on snapshot save, or
        // once per tick when a peer replacement snapshot is needed.
        let do_keep = saved_snapshot
            || self.nodes[slot].running.as_ref().is_some_and(|r| {
                let now = self.nodes[slot].clock.now();
                now >= r.last_replay_floor_keep + 20 * MS
                    || (need_peer_snapshot && now > r.last_replay_floor_keep)
            });
        if do_keep {
            let wants_blobs = self.blob_cfg.is_some();
            let mut sink = SimStepSink::new(wants_blobs);
            {
                let node = &mut self.nodes[slot];
                if let Some(running) = node.running.as_mut() {
                    running.last_replay_floor_keep = node.clock.now();
                    let newest = running.standby.newest();
                    let mut disk_sink = SimDiskSink {
                        store: &mut running.store,
                        now: node.clock.now(),
                        cap: self.cfg.disk_queue_cap,
                        in_flight: &mut running.in_flight_disk,
                        overflowed: &mut running.disk_overflowed,
                        disk_ops: &mut self.report.disk_ops,
                    };
                    running.driver.keep(
                        &node.clock,
                        newest,
                        None,
                        need_peer_snapshot,
                        !need_peer_snapshot,
                        &node.links,
                        &mut disk_sink,
                        &mut sink,
                    );
                }
            }
            self.drain_store_durability(slot);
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

    /// Advances global simulated time by `dt`, processing every scheduled disk
    /// completion, network delivery, node restart, shipped `MemberDriver::step`,
    /// and `PartitionBlobHub` tick in deterministic timestamp order.
    pub fn advance(&mut self, dt: Nanos) {
        let end = self.now.saturating_add(dt);
        let slice = 5 * MS;
        while self.now < end {
            let next = self.now.saturating_add(slice).min(end);
            let step = next - self.now;
            self.now = next;
            for node in &mut self.nodes {
                let scaled = scale_clock(step, node.drift_ppm);
                node.clock.advance(scaled);
            }

            // 1. Restart any crashed nodes whose restart timer elapsed.
            for slot in 0..self.nodes.len() {
                if self.nodes[slot].restart_at.is_some_and(|at| self.now >= at) {
                    self.nodes[slot].restart_at = None;
                    self.boot_node(slot, true);
                }
            }

            // 2. Deliver every due network frame from SimNet.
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

            // 3. Advance every running node's SimDisk ReplicaStore and shipped MemberDriver.
            for slot in 0..self.nodes.len() {
                if self.nodes[slot].running.is_none() {
                    continue;
                }
                let clock_now = self.nodes[slot].clock.now();
                let mut completed = Vec::new();
                loop {
                    let next_done = self.nodes[slot]
                        .running
                        .as_mut()
                        .and_then(|r| r.store.advance(clock_now));
                    let Some(done) = next_done else {
                        break;
                    };
                    if let Some(running) = self.nodes[slot].running.as_mut() {
                        if matches!(done, DiskDone::Failed) {
                            running.in_flight_disk.clear();
                        } else {
                            running.in_flight_disk.pop_front();
                        }
                    }
                    self.drain_store_durability(slot);
                    completed.push(done);
                }
                if let Some(running) = self.nodes[slot].running.as_mut() {
                    for done in completed {
                        running.driver.push_disk_done(done);
                    }
                }

                let wants_blobs = self.blob_cfg.is_some();
                let mut sink = SimStepSink::new(wants_blobs);
                let stepped = {
                    let node = &mut self.nodes[slot];
                    let Some(running) = node.running.as_mut() else {
                        continue;
                    };
                    let mut disk_sink = SimDiskSink {
                        store: &mut running.store,
                        now: node.clock.now(),
                        cap: self.cfg.disk_queue_cap,
                        in_flight: &mut running.in_flight_disk,
                        overflowed: &mut running.disk_overflowed,
                        disk_ops: &mut self.report.disk_ops,
                    };
                    running
                        .driver
                        .step(&node.clock, &node.links, &mut disk_sink, &mut sink)
                };
                self.drain_store_durability(slot);
                if stepped || !sink.events.commits.is_empty() || sink.events.retired.is_some() {
                    self.finish_node_events(slot, sink.events);
                } else {
                    self.maybe_step_standby_and_promote(slot);
                }
                if let Some(running) = self.nodes[slot].running.as_ref()
                    && !running.disk_overflowed
                    && !running.store.stopped()
                    && running.driver.pending_disk_len() != running.in_flight_disk.len()
                {
                    self.broke(
                        ClusterRule::OwnWrite,
                        format!(
                            "node {} FIFO disk pairing drifted: driver pending={} vs store in_flight={}",
                            self.nodes[slot].node_id,
                            running.driver.pending_disk_len(),
                            running.in_flight_disk.len()
                        ),
                    );
                }
                self.run_node_blobs(slot);
            }
        }
    }

    /// Crashes `slot` (dropping all in-memory state and unsynced writes on its
    /// [`SimDisk`]) and schedules restart after `restart_delay`.
    pub fn crash(&mut self, slot: usize, restart_delay: Nanos) {
        if slot >= self.nodes.len() || self.nodes[slot].running.is_none() {
            return;
        }
        self.nodes[slot].links.stop();
        self.nodes[slot].running = None;
        self.drop_pending_for_slot(slot);
        self.nodes[slot].disk.crash();
        self.net.drop_in_flight_for(slot as u16);
        self.nodes[slot].restart_at = Some(self.now.saturating_add(restart_delay));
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

    /// Heals every network partition.
    pub fn heal_links(&mut self) {
        self.net.heal();
    }

    /// Corrupts one byte of a batch on `slot`'s [`SimDisk`] (only called on
    /// faulty slots within the `f` fault budget).
    pub fn corrupt_random_batch(&mut self, slot: usize) -> bool {
        if slot >= self.nodes.len() || self.cfg.store != LogStore::Batches {
            return false;
        }
        let disk = self.nodes[slot].disk.clone();
        let files = disk.durable_names(CLUSTER_LOG_DIR);
        let batch_names: Vec<String> = files
            .into_iter()
            .filter(|name| super::store::batch_of(name).is_some())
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

    fn cleanup_failed_learner(&mut self, node_id: u16) {
        let Some(&slot) = self.node_to_slot.get(&node_id) else {
            return;
        };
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
        let first_view = record.first_view;
        let area = GroupArea::new_learner(node_id, stint, record)?;
        let mut sb = fresh_superblock(SIM_CLUSTER, PARTITION);
        sb.view = first_view;
        sb.voted_view = first_view;
        ReplicaStore::format_with_area(&self.nodes[slot].disk, self.cfg.store, &sb, &area.to_arc())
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
        let res = {
            let running = self.nodes[primary]
                .running
                .as_mut()
                .ok_or(ChangeError::NotPrimary { leader: None })?;
            let (replica, out) = running.driver.replica_and_out_mut();
            replica.change(clock_now, change, DEFAULT_CHANGE_HOLD, out)
        };
        if res.is_ok() {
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

    /// Stops all fault injection, restarts all down formatted nodes, heals all
    /// network cuts, and advances until all active voting members agree on
    /// `(epoch, commit, head, chain_hash)` and standbys/blobs catch up.
    pub fn settle(&mut self, within: Nanos) -> bool {
        self.net.set_faults(NetFaults {
            latency: (200_000, 500_000),
            ..NetFaults::none()
        });
        self.net.heal();
        self.blob_chunk_damage_chance = (0, 1);
        for slot in 0..self.nodes.len() {
            self.nodes[slot].disk.set_faults(calm_disk_faults());
            let stopped = self.nodes[slot]
                .running
                .as_ref()
                .is_some_and(|r| r.driver.replica().role() == Role::Stopped);
            if stopped {
                self.nodes[slot].running = None;
                self.drop_pending_for_slot(slot);
            }
            if self.nodes[slot].formatted
                && self.nodes[slot].running.is_none()
                && self.nodes[slot].retired.is_none()
            {
                self.nodes[slot].restart_at = None;
                self.boot_node(slot, true);
            }
        }
        let deadline = self.now.saturating_add(within);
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
            if running.standby.core().applied() != r.commit() {
                return Some(format!(
                    "node {} standby applied={} != commit={}",
                    m.node,
                    running.standby.core().applied(),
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
            // Wait until scrub repair has healed every retained on-disk batch.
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

        for m in rec.members.iter() {
            let Some(&slot) = self.node_to_slot.get(&m.node) else {
                self.broke(
                    ClusterRule::Liveness,
                    format!("active member node {} missing from node pool", m.node),
                );
                continue;
            };
            let Some((anomalies, epoch, head, commit, readable, commit_hash, base)) =
                self.nodes[slot].running.as_ref().map(|running| {
                    let r = running.driver.replica();
                    let commit = r.commit();
                    (
                        r.counters().anomalies,
                        r.epoch(),
                        r.head(),
                        commit,
                        r.readable(),
                        r.chain_hash_at(commit).unwrap_or(0),
                        r.base().0,
                    )
                })
            else {
                self.broke(
                    ClusterRule::Liveness,
                    format!("active member node {} is not running after settle", m.node),
                );
                continue;
            };
            if anomalies > 0 {
                self.broke(
                    ClusterRule::Anomaly,
                    format!("node {} recorded {anomalies} protocol anomalies", m.node),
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

            // Check on-disk log recovery and byte-for-byte agreement for all
            // retained batches (`first > r.base()`), skipping released batches.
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
        // Avoid overlapping changes while one is already in flight.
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
            // Add a spare when below 5 members.
            0 if len < 5 && spare.is_some() => {
                if let Some(new_node) = spare
                    && let Ok(member) = self.join_learner(new_node)
                    && self.propose_change(MemberChange::Add(member)).is_err()
                {
                    self.cleanup_failed_learner(new_node);
                }
            }
            // Replace a non-sole member with a spare.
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
            // Remove a member when group size > 3, keeping remaining damaged
            // members within the post-shrink `f = (len - 2) / 2` fault budget.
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

/// Drives a complete deterministic chaos simulation of the shipped `group.rs`
/// member driver serving [`Ledger`] across crashes, network partitions, torn
/// writes, batch damage, snapshots, leadership transfers, and online membership
/// changes (`Add` / `Replace` / `Remove`).
pub fn run_shipped_cluster(seed: u64, plan: &ShippedClusterPlan) -> ShippedClusterReport {
    let cfg = ShippedClusterConfig::new(seed, 3, &[3, 4, 5]);
    let mut world = ShippedClusterWorld::new_ledger(cfg);
    let keys: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
    let mut next_idem = 1u128;

    // Let initial primary establish before chaos begins.
    world.advance(120 * MS);

    for step in 0..plan.steps {
        world.report.steps = step + 1;

        // Offer an idempotent deposit (sometimes hitting a backup to test NotLeader RefusalRoute!).
        if world.chance(plan.write_chance) {
            let active_slots: Vec<usize> = (0..world.node_count())
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            if !active_slots.is_empty() {
                let target = if world.rng.below(4) == 0 {
                    // Deliberately send 25% of writes to a random up node (often a backup!).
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

        // Offer a balance query.
        if world.chance(plan.query_chance)
            && let Some(primary) = world.primary()
        {
            let key = keys[world.rng.below(keys.len() as u64) as usize];
            let _ = world.submit_balance_query(primary, key);
        }

        // Crash at most one node while keeping a quorum of the active list up.
        if world.chance(plan.crash_chance)
            && let Some(rec) = world.active_record()
        {
            let up_members: Vec<usize> = rec
                .members
                .iter()
                .filter_map(|m| world.slot_of(m.node))
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            if up_members.len() > rec.members.quorum() {
                let victim = up_members[world.rng.below(up_members.len() as u64) as usize];
                let delay = world.rng.range(80 * MS, 260 * MS);
                world.crash(victim, delay);
            }
        }

        // Inject or heal network partitions.
        if world.chance(plan.partition_chance) {
            if world.net.partitioned() {
                world.heal_links();
            } else {
                let victim = world.rng.below(world.node_count() as u64) as usize;
                world.isolate(victim, true);
            }
        }

        // Corrupt a batch on an active member within the live `f = (n - 1) / 2` fault budget.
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

        // Drive membership changes (`Add` / `Replace` / `Remove`).
        if world.chance(plan.change_chance) {
            world.try_random_change();
        }

        // Drive leadership transfers.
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
    }
    world.check_ledger()
}

/// Drives a complete deterministic acceptance run of replicated blobs across
/// online membership changes (`Add`, `Replace`, `Remove`), crashes, partitions,
/// and wire chunk corruption through the shipped `group.rs` `MemberDriver`
/// and shipped `blob.rs` `PartitionBlobHub`.
pub fn run_shipped_blobs(seed: u64, plan: &ShippedClusterPlan) -> ShippedClusterReport {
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

    world.advance(120 * MS);

    for step in 0..plan.steps {
        world.report.steps = step + 1;

        // Harvest completed uploads and commit them to the Inbox app.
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

        // Upload a fresh multi-chunk blob on the primary.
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

        // Cross-node blob load check from a random running member.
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

        // Inject crashes (preserving quorum), partitions, and membership changes.
        if world.chance(plan.crash_chance)
            && let Some(rec) = world.active_record()
        {
            let up_members: Vec<usize> = rec
                .members
                .iter()
                .filter_map(|m| world.slot_of(m.node))
                .filter(|&s| world.nodes[s].is_up())
                .collect();
            if up_members.len() > rec.members.quorum() {
                let victim = up_members[world.rng.below(up_members.len() as u64) as usize];
                let delay = world.rng.range(80 * MS, 240 * MS);
                world.crash(victim, delay);
            }
        }

        if world.chance(plan.partition_chance) {
            if world.net.partitioned() {
                world.heal_links();
            } else {
                let victim = world.rng.below(world.node_count() as u64) as usize;
                world.isolate(victim, true);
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
    }
    world.check_blobs()
}

fn make_blob_body(tag: u8, len: usize) -> Bytes {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(tag.wrapping_add((i as u8).wrapping_mul(29)) ^ ((i >> 8) as u8));
    }
    Bytes::from(out)
}

fn fresh_superblock(cluster_id: u64, partition: u32) -> SuperblockState {
    SuperblockState {
        cluster_id,
        partition,
        view: 0,
        voted_view: 0,
        commit_lsn: Lsn::ZERO,
        commit_chain_hash: 0,
        base: Lsn::ZERO,
        base_chain_hash: 0,
        recovering: false,
        exposed: false,
        q_rec: 0,
        incarnation: 0,
        incarnation_at: 0,
        read_only_fence: Default::default(),
    }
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
