//! Multi-partition fleet simulator: nodes holding multiple replicated
//! partition groups over one simulated disk and network identity each,
//! sharing a placement [`Table`], exchanging node-level placement gossip,
//! serving clients routed through [`Routes`], and driven by an operator
//! running [`MoveStep`] moves from random choices or [`plan`].
//!
//! Every node holds replicas only for the partitions placed on it (never for
//! unheld partitions), keeps one node-level crash, stall, and network-cut
//! domain affecting all partitions it hosts simultaneously, and persists its
//! fleet block (`fleet.block` / `fleet.block.1`) and placement table in
//! `fleet.hints` across restarts.
//!
//! [`FleetWorld::check`] enforces the seven fleet rules ([`FleetRule::NonHolder`],
//! [`FleetRule::TableOrder`], [`FleetRule::Corrected`], [`FleetRule::MoveLimit`],
//! [`FleetRule::Routes`], [`FleetRule::Forgotten`], and [`FleetRule::Returned`])
//! alongside single-partition [`FleetRule::Agreement`] and [`FleetRule::Liveness`].

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::fmt;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use zr_base::Rng;
use zr_client::move_state::{
    CombineMoveParams, ObservedActiveSlot, ObservedLearnerMove, ObservedMemberAddr,
    ObservedMemberEntry, ObservedPendingChange, ObservedSlotSnapshot, SnapshotCombineDefect,
    choose_transfer_target, combine_move_snapshots_with_defect, move_cuts_sharing_graph,
};
use zr_cluster::{
    AddressUse, AreaMark, Body, Boot, ChangeAccepted, ChangeError, Config, DiskDone, DiskOp,
    GroupArea, GroupRecord, JoinDecision, Member as ClusterMember, MemberAddress, MemberChange,
    MemberRole, Members as ClusterMembers, Message, NO_NODE, Output, Replica, Role, TransferError,
    check_join, draw_stint, quorum, retired_notice,
};
use zr_core::placement::{
    Address as PlacementAddress, Change as MoveChange, Entry as PlacementEntry, JoinAnswer,
    Learner, Lists, MAX_HOPS, Marks, Member as PlacementMember, Merged, MoveStep, NodeEntry,
    NodeId, Route, Routes, Source, Step as MoveAction, Table, Target, USE_ADMIN, USE_CLIENT,
    USE_PEER, plan, preferred_leaders, ring,
};
use zr_core::record::put_group_record;
use zr_core::{
    LogError, Lsn, Nanos, PartitionRule, Records, Refusal, RefusalCode, RefusalRoute, RoutingSeed,
    SnapshotStore, Timestamp,
};
use zr_engine::Member as EngineMember;
use zr_gateway::codec::{decode_outbound, encode_outbound};
use zr_gateway::{Outbound, Reply};
use zr_io::{Faults, SimClock, SimDisk};
use zr_runtime::fleet::{
    FLEET_HINTS_NAME, FleetBlock, FleetHintStats, FleetMember, FleetOpen, format_fleet_block,
    open_fleet_block, save_fleet_hints,
};
use zr_runtime::gossip::{
    GossipConfig, GossipDropReason, GossipOutbound, GossipStats, PlacementGossip,
};
use zr_runtime::{
    ActiveMembers, AdminCommand, AdminCommandStatus, AdminNodeSnapshot, AdminOutcome,
    ExpectedChange, ForgetResult, JoinResult, KEPT_ADMIN_OUTCOMES, LearnerMove, LearnerMoveInfo,
    MAX_ADMIN_QUEUE, MembershipError, NodePartitionRole, PartitionMembers, PartitionSlotState,
    RebuildViewResult, check_forget_quorum, forget_target_record, read_learner_move,
    record_to_placement_entry, remove_learner_move, retired_refusal_with_gossip,
    write_learner_move,
};
use zr_store::FileSnapshotStore;
use zr_store::batches::{
    BATCH_AT, BatchStore, Held, Pending as BatchPending, batch_file, batch_of,
};
use zr_wal::batch::{BatchMark, batch_header_hash_for, batch_records, check_replica_batch_mark};
use zr_wal::{StoreKind, Superblock, SuperblockState};

use super::SIM_CLUSTER;
use crate::net::{NetFaults, SimNet};

/// Cluster identifier shared by every node in a simulated fleet.
pub const FLEET_CLUSTER: u64 = SIM_CLUSTER;

/// Default maximum concurrent learners accepted by one node.
pub const DEFAULT_MAX_MOVES: usize = 2;

/// Default interval between periodic placement digest exchanges in simulated time.
pub const DEFAULT_TABLE_INTERVAL: Nanos = 100 * MS;

const MS: Nanos = 1_000_000;
const INBOX_CAP: usize = 1 << 13;
const TRANSCRIPT_CAP: usize = 400;
const NODE_META_DIR: &str = "node_meta";
const COUNTER_MAGIC: [u8; 4] = *b"CNTR";
const COUNTER_SNAP_MAGIC: [u8; 4] = *b"CSNP";
const COUNTER_VIEW_NAME: &str = "counter";
const FOLLOWER_BATCHES_PER_TICK: usize = 4;
const ADMIN_RPC_TIMEOUT: Nanos = 120 * MS;
const ADMIN_POLL_INTERVAL: Nanos = 5 * MS;
const LINK_PROTOCOL_VERSION: u16 = 2;

/// How a simulated multi-partition fleet is configured.
#[derive(Clone, Debug)]
pub struct FleetConfig {
    /// Seed controlling every deterministic random choice.
    pub seed: u64,
    /// Total number of nodes in the fleet (`0..nodes`).
    pub nodes: u16,
    /// Number of partitions in the fleet (`0..partitions`).
    pub partitions: u32,
    /// Initial replication factor per partition on the formation ring.
    pub replicas: usize,
    /// Optional subset of nodes receiving initial ring placement. Nodes in
    /// `0..nodes` omitted here start empty (holding zero partitions) and learn
    /// placement through feeder links.
    pub placement_nodes: Option<Vec<u16>>,
    /// Network latency and fault profile shared by consensus and gossip links.
    pub net: NetFaults,
    /// Disk crash and I/O fault profile applied to each node's single disk.
    pub disk: Faults,
    /// Minimum and maximum simulated latency for each disk operation phase.
    pub disk_latency: (Nanos, Nanos),
    /// Maximum per-node clock drift in parts per million.
    pub max_drift_ppm: u64,
    /// Maximum initial clock offset between nodes.
    pub max_offset: Nanos,
    /// Maximum concurrent learners allowed on any single node.
    pub max_moves: usize,
    /// Periodic placement digest interval (`table_interval`).
    pub table_interval: Nanos,
    /// Number of simulated clients routing through [`Routes`].
    pub client_count: usize,
}

fn calm_disk_faults() -> Faults {
    Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        crash_scramble: (0, 1),
        ..Faults::default()
    }
}

impl FleetConfig {
    /// Builds a fleet configuration with `nodes` nodes, `partitions`
    /// partitions, and `replicas` replicas per partition on the default
    /// network and disk fault profiles.
    pub fn new(seed: u64, nodes: u16, partitions: u32, replicas: usize) -> FleetConfig {
        FleetConfig {
            seed,
            nodes,
            partitions,
            replicas,
            placement_nodes: None,
            net: NetFaults::default(),
            disk: Faults::default(),
            disk_latency: (10_000, 150_000),
            max_drift_ppm: 100_000,
            max_offset: 5_000 * MS,
            max_moves: DEFAULT_MAX_MOVES,
            table_interval: DEFAULT_TABLE_INTERVAL,
            client_count: 3,
        }
    }

    /// Five-node fleet with eight partitions on ring sets of three.
    pub fn five_by_eight(seed: u64) -> FleetConfig {
        Self::new(seed, 5, 8, 3)
    }

    /// Seven-node fleet with seven partitions on ring sets of three.
    pub fn seven_by_seven(seed: u64) -> FleetConfig {
        Self::new(seed, 7, 7, 3)
    }

    /// Calm fleet configuration with no random network drops, no disk faults,
    /// and synchronized clocks, suited for directed fault tests.
    pub fn calm(seed: u64, nodes: u16, partitions: u32, replicas: usize) -> FleetConfig {
        FleetConfig {
            seed,
            nodes,
            partitions,
            replicas,
            placement_nodes: None,
            net: NetFaults::none(),
            disk: calm_disk_faults(),
            disk_latency: (10_000, 50_000),
            max_drift_ppm: 0,
            max_offset: 0,
            max_moves: DEFAULT_MAX_MOVES,
            table_interval: DEFAULT_TABLE_INTERVAL,
            client_count: 3,
        }
    }
}

/// What a chaotic fleet run exercises across its steps.
#[derive(Clone, Debug)]
pub struct FleetPlan {
    /// Number of simulation steps in the chaos phase.
    pub steps: u64,
    /// Simulated time elapsed per step.
    pub step_dt: Nanos,
    /// Per-step probability `(num, den)` to issue a routed client counter write.
    pub client_write: (u64, u64),
    /// Per-step probability `(num, den)` to start a new partition move.
    pub move_start: (u64, u64),
    /// Probability `(num, den)` that a started move is selected by [`plan`]
    /// rather than a random valid move.
    pub use_planner: (u64, u64),
    /// Per-step probability `(num, den)` to launch a second concurrent operator
    /// move targeting a partition that already has a move in flight.
    pub dual_operator: (u64, u64),
    /// Per-step probability `(num, den)` to cancel an active move (both before
    /// and after commit).
    pub cancel_move: (u64, u64),
    /// Per-step probability `(num, den)` to crash a node (affecting all
    /// partitions hosted on that node simultaneously).
    pub crash_node: (u64, u64),
    /// Per-step probability `(num, den)` to wipe a node's disk within the
    /// per-partition fault budget when no uncommitted membership change is open.
    pub lose_disk: (u64, u64),
    /// Per-step probability `(num, den)` to stall a node temporarily.
    pub stall_node: (u64, u64),
    /// Per-step probability `(num, den)` to inject a network partition or
    /// lasting asymmetric cut.
    pub cut_link: (u64, u64),
    /// Per-step probability `(num, den)` to restart a removed replica with its
    /// saved pre-move disk.
    pub return_removed: (u64, u64),
    /// Per-step probability `(num, den)` to plant a wrong placement entry.
    pub plant_wrong_entry: (u64, u64),
    /// Per-step probability `(num, den)` to crash and restart the entire fleet
    /// while keeping persisted `fleet.hints` files.
    pub whole_fleet_restart: (u64, u64),
    /// Per-step probability `(num, den)` to run [`preferred_leaders`] and
    /// initiate a leadership spread transfer.
    pub leader_spread: (u64, u64),
    /// Per-message probability `(num, den)` to corrupt a node-level gossip
    /// frame in flight so the receiver CRC check drops it.
    pub gossip_corrupt: (u64, u64),
    /// Maximum simulated time allowed for final settling after faults stop.
    pub settle_within: Nanos,
}

impl Default for FleetPlan {
    fn default() -> FleetPlan {
        FleetPlan {
            steps: 360,
            step_dt: 10 * MS,
            client_write: (1, 3),
            move_start: (1, 20),
            use_planner: (1, 2),
            dual_operator: (1, 18),
            cancel_move: (1, 45),
            crash_node: (1, 30),
            lose_disk: (1, 90),
            stall_node: (1, 40),
            cut_link: (1, 25),
            return_removed: (1, 35),
            plant_wrong_entry: (1, 30),
            whole_fleet_restart: (1, 140),
            leader_spread: (1, 40),
            gossip_corrupt: (1, 60),
            settle_within: 30_000 * MS,
        }
    }
}

impl FleetPlan {
    /// A fault-free plan that only issues client commands and settles.
    pub fn calm(steps: u64) -> FleetPlan {
        FleetPlan {
            steps,
            step_dt: 10 * MS,
            client_write: (1, 3),
            move_start: (0, 1),
            use_planner: (0, 1),
            dual_operator: (0, 1),
            cancel_move: (0, 1),
            crash_node: (0, 1),
            lose_disk: (0, 1),
            stall_node: (0, 1),
            cut_link: (0, 1),
            return_removed: (0, 1),
            plant_wrong_entry: (0, 1),
            whole_fleet_restart: (0, 1),
            leader_spread: (0, 1),
            gossip_corrupt: (0, 1),
            settle_within: 20_000 * MS,
        }
    }
}

/// A rule verified across a multi-partition simulated fleet.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum FleetRule {
    /// A node holding no replica of partition `p` answers client requests for
    /// `p` only with `NotLeader` (code 13) or `Stopped` (code 2 for legacy
    /// clients), never processes commands for `p`, and acts on no group
    /// message for `p` except by sending a retired notice or dropping it.
    NonHolder,
    /// A node's placement entry for `p` never decreases in
    /// `(count, epoch, view, hash, bytes)` while the node runs; every
    /// non-planted entry at epoch `k` matches the committed record at `k`;
    /// only `p`'s primary in normal status raises `count` after its read is
    /// ready; and only a member in normal status writes an own entry.
    TableOrder,
    /// Once `p`'s primary is in normal status in one view and the fleet graph
    /// is connected, planted wrong entries (below `u64::MAX`) are healed on
    /// every node to the group's committed record within bounded gossip
    /// intervals; no replica ever adopts a planted entry into its core; and a
    /// deposed primary never raises a count.
    Corrected,
    /// No node holds more learners than `max_moves`; no partition has two
    /// registered changes at once; a join for another move's learner is
    /// refused; and no move hijacks or drops another move's learner or change.
    MoveLimit,
    /// Once settled with no faults for one digest interval, a client given any
    /// single node (including an empty node) reaches `p`'s primary within 1
    /// hop (within 2 hops after a move) and never exceeds `MAX_HOPS`; with a
    /// planted wrong entry, a client's call fails at most once before
    /// following a holder's own answer.
    Routes,
    /// A retired replica's data is deleted only after a majority of the next
    /// epoch's member list has durably adopted that epoch, and its retired
    /// superblock tombstone stays intact.
    Forgotten,
    /// A replica whose `(node, stint)` is not in the active committed record
    /// is never counted in any quorum and never answers a client except with
    /// `NotLeader`.
    Returned,
    /// Core per-partition consensus safety: at most one primary per
    /// `(epoch, view)`, committed chain hashes agree across all replicas,
    /// every committed batch is held durably by a quorum of the active epoch
    /// list by `(node, stint)`, no acknowledged client command is lost, and
    /// the exact committed counter sum equals the acknowledged sum.
    Agreement,
    /// Once faults stop and each partition has a healthy quorum, the fleet
    /// settles, completes open client commands, and converges placement tables
    /// within the allotted time.
    Liveness,
}

/// One broken fleet rule and its diagnostic detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetViolation {
    /// Which rule broke.
    pub rule: FleetRule,
    /// Partition involved, when applicable.
    pub partition: Option<u32>,
    /// Node involved, when applicable.
    pub node: Option<u16>,
    /// Human-readable description of what broke the rule.
    pub detail: String,
}

impl fmt::Display for FleetViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.rule)?;
        if let Some(p) = self.partition {
            write!(f, " [p={p}]")?;
        }
        if let Some(n) = self.node {
            write!(f, " [node={n}]")?;
        }
        write!(f, ": {}", self.detail)
    }
}

/// Summary of a failed fleet simulation run.
#[derive(Clone, Debug)]
pub struct FleetFailure {
    /// Seed that produced the failure.
    pub seed: u64,
    /// Every violation recorded during the run and final check.
    pub violations: Vec<FleetViolation>,
    /// Recent transcript lines leading up to the failure.
    pub tail: String,
}

impl FleetFailure {
    /// Whether this failure broke `rule`.
    pub fn breaks(&self, rule: FleetRule) -> bool {
        self.violations.iter().any(|v| v.rule == rule)
    }
}

impl fmt::Display for FleetFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "fleet seed {} broke {} rule(s):",
            self.seed,
            self.violations.len()
        )?;
        for v in &self.violations {
            writeln!(f, "  {v}")?;
        }
        if !self.tail.is_empty() {
            writeln!(f, "--- recent transcript ---")?;
            write!(f, "{}", self.tail)?;
        }
        Ok(())
    }
}

impl std::error::Error for FleetFailure {}

/// Deterministic summary counters and final digest of a passing fleet run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FleetReport {
    /// Seed of the run.
    pub seed: u64,
    /// Chaos steps executed.
    pub steps: u64,
    /// Final simulated clock value.
    pub sim_time: Nanos,
    /// Deterministic FNV-1a digest of simulation trace events.
    pub trace_hash: u64,
    /// Client counter commands uniquely acknowledged.
    pub commands_acked: u64,
    /// Client counter commands deduplicated on retry.
    pub commands_duplicate: u64,
    /// Total counter sum committed across all partitions' logs.
    pub committed_sum: u64,
    /// Total counter sum acknowledged to clients.
    pub expected_sum: u64,
    /// Partition moves started by the operator.
    pub moves_started: u64,
    /// Partition moves completed through `Step::Done`.
    pub moves_completed: u64,
    /// Partition moves cancelled.
    pub moves_cancelled: u64,
    /// Partition moves stopped before completion.
    pub moves_stopped: u64,
    /// Concurrent dual-operator move races launched.
    pub dual_operator_races: u64,
    /// Learner joins refused due to `max_moves`.
    pub joins_refused_overloaded: u64,
    /// Learner joins refused because a learner for another move occupied the slot.
    pub joins_refused_other_record: u64,
    /// Node-level crashes injected.
    pub node_crashes: u64,
    /// Node-level lost-disk faults injected.
    pub lost_disks: u64,
    /// Node-level stalls injected.
    pub node_stalls: u64,
    /// Asymmetric or symmetric link cuts injected.
    pub asymmetric_cuts: u64,
    /// Removed replicas restarted with their saved pre-move disks.
    pub removed_returns: u64,
    /// Wrong placement entries planted.
    pub wrong_entries_planted: u64,
    /// Primary read-confirmed corrections published.
    pub wrong_entries_corrected: u64,
    /// Entries encountered at the `u64::MAX` count limit.
    pub at_limit_seen: u64,
    /// Whole-fleet restarts preserving `fleet.hints` files.
    pub whole_fleet_restarts: u64,
    /// Node-level gossip push messages sent.
    pub gossip_pushes: u64,
    /// Node-level gossip digest messages sent.
    pub gossip_digests: u64,
    /// Node-level gossip diff messages sent.
    pub gossip_diffs: u64,
    /// Corrupted gossip frames dropped by CRC verification.
    pub gossip_crc_errors: u64,
    /// Total client routing hops across all requests.
    pub client_hops: u64,
    /// Maximum routing hops observed on any single client attempt.
    pub client_max_hops_seen: u32,
    /// Retired replicas whose log data was forgotten after durable majority adoption.
    pub retired_forgotten: u64,
    /// Stateless retired epoch notices sent.
    pub retired_notices_sent: u64,
    /// Leadership spread transfers initiated.
    pub leader_transfers: u64,
    /// Settled epoch of each partition at check time.
    pub final_epochs: Vec<u32>,
}

/// Kind of wrong placement entry planted into a node's table or hint file.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WrongEntryKind {
    /// Epoch higher than committed, with the real member list.
    WrongEpoch,
    /// Epoch higher than committed, naming bogus members that do not hold `p`.
    WrongRecord,
    /// Higher correction count than the group's current count, with bogus members.
    HighCount(u64),
    /// Equal `(count, epoch, view)` to the current entry, with differing contents
    /// whose hash outranks the real entry.
    EqualRankConflict,
    /// Entry carrying the largest count `u64::MAX` (cannot be passed; counted).
    AtLimit,
}

/// Deliberate implementation defects injected by negative tests to prove each
/// [`FleetRule`] detects violations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FleetDefect {
    /// A non-holder accepts and executes a client command instead of refusing
    /// with `NotLeader`.
    NonHolderAcceptsClient,
    /// A non-holder replies to a group consensus message with a non-`Epoch`
    /// peer message instead of dropping it.
    NonHolderActsOnGroupMessage,
    /// A running node overwrites a higher placement entry with a lower-ranked
    /// formation entry without restarting.
    TableOrderDowngrade,
    /// A non-primary or unconfirmed primary raises the placement correction
    /// count without waiting for `ReadReady`.
    TableOrderUnconfirmedCountRaise,
    /// Primaries suppress `Table::correct` after `ReadReady`, leaving planted
    /// wrong entries unhealed.
    SuppressPrimaryCorrection,
    /// Target nodes bypass `max_moves` when accepting learner joins.
    BypassMaxMoves,
    /// An operator drops another move's learner despite mismatched move record.
    DropOtherMoveLearner,
    /// Non-holders return a bogus leader hint in `NotLeader` refusals even
    /// after tables have settled.
    CorruptNotLeaderHint,
    /// A retired replica deletes its log data before a majority of the next
    /// epoch's members have durably adopted the new epoch.
    ForgetBeforeMajority,
    /// The operator's published durable-epoch snapshot reports a node's
    /// in-memory epoch before its superblock write finishes, allowing forget
    /// to pass `check_forget_quorum` early under disk latency.
    OperatorForgetCountsMemoryEpoch,
    /// Forgetting a retired replica wipes its superblock tombstone directory
    /// instead of preserving it.
    ForgetWipesTombstone,
    /// A returned old-stint replica answers a client command instead of
    /// refusing with `NotLeader`.
    ReturnedReplicaAnswersClient,
    /// Snapshot combination ignores member `view` and `durable_log_view` checks
    /// in `durable_view_members`, allowing `MoveStep::cancel` or `give_up` to
    /// drop a learner without a true durable-view quorum.
    CombineAcceptsStaleViewSnapshot,
}

/// Result of a single client route probe against the fleet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteProbeResult {
    /// Primary node reached, if any.
    pub reached: Option<u16>,
    /// Number of hops (refusals or failures followed) before reaching the target.
    pub hops: u32,
    /// Refusal codes observed along the path.
    pub refusals: Vec<RefusalCode>,
    /// Nodes contacted in order during the probe.
    pub visited: Vec<u16>,
}

// ---------------------------------------------------------------------------
// Deterministic address & conversion helpers
// ---------------------------------------------------------------------------

fn peer_addr_at(node: u16, addr_gen: u8) -> String {
    format!(
        "127.0.{addr_gen}.1:{}",
        10_000u16.saturating_add(node % 15_000)
    )
}

fn client_addr_at(node: u16, addr_gen: u8) -> String {
    format!(
        "127.0.{addr_gen}.1:{}",
        25_000u16.saturating_add(node % 15_000)
    )
}

fn admin_addr_at(node: u16, addr_gen: u8) -> String {
    format!(
        "127.0.{addr_gen}.1:{}",
        40_000u16.saturating_add(node % 15_000)
    )
}

fn parse_addr_gen(addr: &str) -> Option<u8> {
    let rest = addr.strip_prefix("127.0.")?;
    let (gen_str, _) = rest.split_once(".1:")?;
    gen_str.parse().ok()
}

fn cluster_addresses_at(node: u16, addr_gen: u8) -> Vec<MemberAddress> {
    vec![
        MemberAddress::new(AddressUse::Peer, peer_addr_at(node, addr_gen))
            .expect("valid peer address"),
        MemberAddress::new(AddressUse::Client, client_addr_at(node, addr_gen))
            .expect("valid client address"),
        MemberAddress::new(AddressUse::Admin, admin_addr_at(node, addr_gen))
            .expect("valid admin address"),
    ]
}

fn cluster_member_at(node: u16, stint: u64, addr_gen: u8) -> ClusterMember {
    ClusterMember {
        node,
        stint,
        addresses: cluster_addresses_at(node, addr_gen),
    }
}

fn addr_use_str(use_kind: AddressUse) -> &'static str {
    match use_kind {
        AddressUse::Peer => "peer",
        AddressUse::Client => "client",
        AddressUse::Admin => "admin",
    }
}

fn placement_members_from_cluster(members: &ClusterMembers) -> Vec<PlacementMember> {
    members
        .iter()
        .map(|m| {
            let addrs: Vec<PlacementAddress> = if m.addresses.is_empty() {
                vec![
                    PlacementAddress::new(USE_PEER, &peer_addr_at(m.node, 0)).expect("valid addr"),
                    PlacementAddress::new(USE_CLIENT, &client_addr_at(m.node, 0))
                        .expect("valid addr"),
                    PlacementAddress::new(USE_ADMIN, &admin_addr_at(m.node, 0))
                        .expect("valid addr"),
                ]
            } else {
                m.addresses
                    .iter()
                    .map(|a| PlacementAddress::new(a.use_kind.byte(), &a.address).expect("valid"))
                    .collect()
            };
            PlacementMember::new(m.node, m.stint, addrs).expect("valid placement member")
        })
        .collect()
}

fn entry_from_record(
    partition: u32,
    count: u64,
    record: &GroupRecord,
    view: Option<u64>,
    leader: Option<u16>,
) -> PlacementEntry {
    PlacementEntry::new(
        partition,
        count,
        u64::from(record.epoch),
        view,
        leader,
        placement_members_from_cluster(&record.members),
    )
    .expect("valid placement entry from group record")
}

fn entry_matches_record(entry: &PlacementEntry, record: &GroupRecord) -> bool {
    if entry.epoch() != u64::from(record.epoch) {
        return false;
    }
    let em = entry.members();
    let rm = record.members.as_slice();
    if em.len() != rm.len() {
        return false;
    }
    for (e, r) in em.iter().zip(rm.iter()) {
        if e.node() != r.node || e.stint() != r.stint {
            return false;
        }
    }
    true
}

fn encode_counter_payload(idem_key: u64, delta: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&COUNTER_MAGIC);
    out.extend_from_slice(&idem_key.to_le_bytes());
    out.extend_from_slice(&delta.to_le_bytes());
    out
}

fn decode_counter_payload(rec: &[u8]) -> Option<(u64, u64)> {
    if rec.len() != 20 || rec[..4] != COUNTER_MAGIC {
        return None;
    }
    let idem = u64::from_le_bytes(rec[4..12].try_into().ok()?);
    let delta = u64::from_le_bytes(rec[12..20].try_into().ok()?);
    Some((idem, delta))
}

fn encode_counter_snap(lsn: u64, sum: u64, idem: &BTreeSet<u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(28 + idem.len() * 8);
    out.extend_from_slice(&COUNTER_SNAP_MAGIC);
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(&sum.to_le_bytes());
    out.extend_from_slice(&(idem.len() as u64).to_le_bytes());
    for &k in idem {
        out.extend_from_slice(&k.to_le_bytes());
    }
    out
}

fn decode_counter_snap(bytes: &[u8]) -> Option<(u64, u64, BTreeSet<u64>)> {
    if bytes.len() < 28 || bytes[..4] != COUNTER_SNAP_MAGIC {
        return None;
    }
    let lsn = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
    let sum = u64::from_le_bytes(bytes[12..20].try_into().ok()?);
    let count = u64::from_le_bytes(bytes[20..28].try_into().ok()?) as usize;
    let rest = bytes.get(28..)?;
    if rest.len() != count.checked_mul(8)? {
        return None;
    }
    let mut idem = BTreeSet::new();
    for chunk in rest.as_chunks::<8>().0 {
        idem.insert(u64::from_le_bytes(*chunk));
    }
    Some((lsn, sum, idem))
}

fn roundtrip_refusal_wire(refusal: Refusal) -> Refusal {
    let outbound = Outbound {
        request: 1,
        reply: Reply::Refused(refusal),
        promised: None,
    };
    let mut buf = Vec::new();
    encode_outbound(&outbound, &mut buf);
    let decoded = decode_outbound(&Bytes::from(buf))
        .expect("encoded refusal must decode cleanly through zr_gateway::codec");
    match decoded.reply {
        Reply::Refused(r) => r,
        other => panic!("expected Refused reply after gateway codec round-trip, got {other:?}"),
    }
}

fn map_member_change(change: &MemberChange) -> Option<MoveChange> {
    match change {
        MemberChange::Replace {
            old_node,
            old_stint,
            new,
        } => Some(MoveChange::Replace {
            from: (*old_node, *old_stint),
            to: (new.node, new.stint),
        }),
        MemberChange::Add(new) => Some(MoveChange::Add {
            node: new.node,
            stint: new.stint,
        }),
        MemberChange::Remove { node, stint } => Some(MoveChange::Remove {
            node: *node,
            stint: *stint,
        }),
        MemberChange::NewAddress { .. } => None,
    }
}

// ---------------------------------------------------------------------------
// Per-partition store on a shared node-level SimDisk + fleet metadata dir
// ---------------------------------------------------------------------------

fn part_log_dir(p: u32) -> String {
    format!("p{p}_log")
}

fn part_meta_dir(p: u32) -> String {
    format!("p{p}_meta")
}

fn part_snap_dir(p: u32) -> String {
    format!("p{p}_snap")
}

fn to_io_err(err: LogError) -> io::Error {
    match err {
        LogError::Io(e) => e,
        LogError::Corrupt { detail, .. } => io::Error::new(io::ErrorKind::InvalidData, detail),
        other => io::Error::other(other.to_string()),
    }
}

fn format_part_with_area(
    disk: &SimDisk,
    partition: u32,
    state: &SuperblockState,
    area: &[u8],
) -> io::Result<()> {
    let log = disk.dir(&part_log_dir(partition));
    let meta = disk.dir(&part_meta_dir(partition));
    let mut sb = Superblock::format(meta, state, StoreKind::BatchFiles).map_err(to_io_err)?;
    if !area.is_empty() {
        sb.begin_write(state, Some(area)).map_err(to_io_err)?;
        while sb.write_step().map_err(to_io_err)?.is_none() {}
    }
    log.sync()
}

fn read_area_from_meta_files(meta_files: &BTreeMap<String, Vec<u8>>) -> Option<GroupArea> {
    if meta_files.is_empty() {
        return None;
    }
    // Inspect on a throwaway scratch disk so `Superblock::open_with_area`
    // (which repairs mismatched copies / marks on open) NEVER mutates a live
    // node's `SimDisk` underneath a running `BatchStore`.
    let scratch = SimDisk::new(0, SimClock::new(0));
    restore_dir_files(&scratch, "meta", meta_files);
    let sb = Superblock::open_with_area(scratch.dir("meta")).ok()?;
    if !sb.trusted() {
        return None;
    }
    let area_bytes = sb.area();
    if area_bytes.is_empty() {
        return None;
    }
    GroupArea::decode(area_bytes).ok()
}

fn read_tombstone_area(disk: &SimDisk, partition: u32) -> Option<GroupArea> {
    let meta_files = snapshot_dir_files(disk, &part_meta_dir(partition));
    read_area_from_meta_files(&meta_files)
}

/// Snapshot of a partition's raw files on a node's disk so a removed replica
/// can later be restarted with its pre-move disk state.
#[derive(Clone)]
struct SavedPartitionDisk {
    epoch: u32,
    log_files: BTreeMap<String, Vec<u8>>,
    meta_files: BTreeMap<String, Vec<u8>>,
    snap_files: BTreeMap<String, Vec<u8>>,
}

fn snapshot_dir_files(disk: &SimDisk, dir_name: &str) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    disk.undisturbed(|| {
        let dir = disk.dir(dir_name);
        if let Ok(mut names) = dir.list() {
            names.sort();
            for name in names {
                if let Some(bytes) = disk.read_file(dir_name, &name) {
                    out.insert(name, bytes);
                }
            }
        }
    });
    out
}

fn restore_dir_files(disk: &SimDisk, dir_name: &str, files: &BTreeMap<String, Vec<u8>>) {
    disk.undisturbed(|| {
        disk.wipe(dir_name);
        let dir = disk.dir(dir_name);
        for (name, bytes) in files {
            if let Ok(mut f) = dir.create(name) {
                let _ = f.write_at(0, bytes);
                let _ = f.sync();
            }
        }
        let _ = dir.sync();
    });
}

/// Asynchronous phased [`BatchStore`] wrapper for one partition inside a
/// node's shared [`SimDisk`].
struct PartStore {
    store: Box<BatchStore>,
    pending: Option<BatchPending>,
    disk: SimDisk,
    rng: Rng,
    latency: (Nanos, Nanos),
    queue: VecDeque<DiskOp>,
    due: Option<Nanos>,
    answer: Option<DiskDone>,
    sb_writing: Option<(SuperblockState, Option<Arc<[u8]>>)>,
    sb_answered: Option<(SuperblockState, Option<Arc<[u8]>>)>,
    failed_told: bool,
}

impl PartStore {
    fn boot(
        disk: &SimDisk,
        partition: u32,
        seed: u64,
        latency: (Nanos, Nanos),
    ) -> io::Result<(PartStore, Boot)> {
        let log = disk.dir(&part_log_dir(partition));
        let meta = disk.dir(&part_meta_dir(partition));
        let snap = disk.dir(&part_snap_dir(partition));
        let (mut store, boot, _stats) = BatchStore::boot(log, meta)?;
        store.keep_snapshots(snap)?;
        store.track_held();
        Ok((
            PartStore {
                store: Box::new(store),
                pending: None,
                disk: disk.clone(),
                rng: Rng::new(seed),
                latency,
                queue: VecDeque::new(),
                due: None,
                answer: None,
                sb_writing: None,
                sb_answered: None,
                failed_told: false,
            },
            boot,
        ))
    }

    fn give(&mut self, op: DiskOp, now: Nanos) {
        if self.failed_told {
            return;
        }
        self.queue.push_back(op);
        if self.due.is_none() {
            self.start_next(now);
        }
    }

    fn due(&self) -> Option<Nanos> {
        self.due
    }

    fn has_pending_ops(&self) -> bool {
        self.due.is_some() || !self.queue.is_empty()
    }

    fn take_held(&mut self) -> Vec<Held> {
        self.store.take_held()
    }

    fn take_sb_answered(&mut self) -> Option<(SuperblockState, Option<Arc<[u8]>>)> {
        self.sb_answered.take()
    }

    fn delay(&mut self) -> Nanos {
        let lo = self.latency.0.max(1);
        self.rng.range(lo, self.latency.1.max(lo))
    }

    fn start_next(&mut self, now: Nanos) {
        let Some(op) = self.queue.pop_front() else {
            return;
        };
        self.sb_writing = match &op {
            DiskOp::Superblock(state) => Some((*state, None)),
            DiskOp::SuperblockWithArea(state, area) => Some((*state, Some(area.clone()))),
            _ => None,
        };
        self.disk.clock().advance_to(now);
        let before = self.disk.stats().stalled_nanos;
        let pending = self.store.begin(op);
        let stalled = self.disk.stats().stalled_nanos - before;
        self.pending = Some(pending);
        self.due = Some(now + stalled + self.delay());
    }

    fn advance(&mut self, now: Nanos) -> Option<DiskDone> {
        self.due?;
        let done = match self.answer.take() {
            Some(d) => d,
            None => {
                self.disk.clock().advance_to(now);
                let before = self.disk.stats().stalled_nanos;
                let stepped = self.pending.as_mut().map(|p| self.store.step(p));
                let stalled = self.disk.stats().stalled_nanos - before;
                match stepped.flatten() {
                    None => {
                        self.due = Some(now + stalled + self.delay());
                        return None;
                    }
                    Some(done) if stalled > 0 => {
                        self.answer = Some(done);
                        self.due = Some(now + stalled);
                        return None;
                    }
                    Some(done) => done,
                }
            }
        };
        self.pending = None;
        self.due = None;
        self.sb_answered = match (self.sb_writing.take(), &done) {
            (Some((state, area)), DiskDone::Done) => Some((state, area)),
            _ => None,
        };
        if done == DiskDone::Failed {
            self.failed_told = true;
            self.queue.clear();
        } else {
            self.start_next(now);
        }
        Some(done)
    }
}

// ---------------------------------------------------------------------------
// Internal per-node, per-partition, operator, client, and oracle state
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct PendingCorrection {
    read_id: u64,
    epoch: u32,
    view: u64,
    target_hash: u64,
    deposed_at_start: bool,
}

#[derive(Clone, Copy, Debug)]
enum ClientOutcome {
    Accepted,
    Refused(RefusalCode),
}

#[derive(Clone, Copy, Debug)]
struct LearnerDropEvent {
    partition: u32,
    target: u16,
    dropped_record: Option<(NodeId, u64)>,
    requested_record: Option<(NodeId, u64)>,
}

#[derive(Clone, Debug, Default)]
struct PartitionFollowerSim {
    view_applied_lsn: u64,
    view_counter_sum: u64,
    view_seen_idem: BTreeSet<u64>,
    view_skipped: bool,
    sink_applied_lsn: u64,
    sink_counter_sum: u64,
    sink_seen_idem: BTreeSet<u64>,
    views_live: bool,
    sinks_live: bool,
}

#[derive(Clone, Debug)]
struct PendingForgetRpc {
    cmd_id: u64,
    forget_id: u64,
    partition: u32,
    area: GroupArea,
    expected: BTreeSet<u16>,
    snaps: Vec<PartitionMembers>,
    deadline: Nanos,
}

#[derive(Clone, Debug)]
struct PendingRebuildRpc {
    cmd_id: u64,
    rebuild_id: u64,
    partition: u32,
    name: String,
    candidates: VecDeque<u16>,
    awaiting_peer: Option<u16>,
    deadline: Nanos,
}

#[derive(Clone, Debug, Default)]
struct AdminQueueSim {
    next_cmd_id: u64,
    queue: VecDeque<(u64, AdminCommand)>,
    outcomes: BTreeMap<u64, AdminCommandStatus>,
    order: VecDeque<u64>,
    in_flight_forget: Option<PendingForgetRpc>,
    in_flight_rebuild: Option<PendingRebuildRpc>,
}

impl AdminQueueSim {
    fn clear(&mut self) {
        self.queue.clear();
        self.outcomes.clear();
        self.order.clear();
        self.in_flight_forget = None;
        self.in_flight_rebuild = None;
    }

    fn enqueue(&mut self, cmd: AdminCommand) -> Result<u64, MembershipError> {
        if self.queue.len() >= MAX_ADMIN_QUEUE {
            return Err(MembershipError::Overloaded(
                "admin command queue full".to_string(),
            ));
        }
        self.next_cmd_id = self.next_cmd_id.saturating_add(1).max(1);
        let id = self.next_cmd_id;
        self.queue.push_back((id, cmd));
        self.outcomes.insert(id, AdminCommandStatus::Pending);
        Ok(id)
    }

    fn finish(&mut self, cmd_id: u64, status: AdminCommandStatus) {
        self.outcomes.insert(cmd_id, status);
        self.order.push_back(cmd_id);
        while self.order.len() > KEPT_ADMIN_OUTCOMES {
            if let Some(evicted) = self.order.pop_front() {
                self.outcomes.remove(&evicted);
            }
        }
    }

    fn status(&self, cmd_id: u64) -> AdminCommandStatus {
        if let Some(st) = self.outcomes.get(&cmd_id) {
            st.clone()
        } else if cmd_id == 0 || cmd_id > self.next_cmd_id {
            AdminCommandStatus::Unknown
        } else {
            AdminCommandStatus::Gone
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum AdminRpcErr {
    Overloaded,
}

#[derive(Clone, Debug)]
enum AdminPayload {
    GetMembersReq {
        req_id: u64,
        op_id: u64,
        partition: u32,
    },
    GetMembersResp {
        req_id: u64,
        op_id: u64,
        from: u16,
        result: Result<PartitionMembers, AdminRpcErr>,
    },
    SubmitReq {
        req_id: u64,
        op_id: u64,
        cmd: AdminCommand,
    },
    SubmitResp {
        req_id: u64,
        op_id: u64,
        result: Result<u64, AdminRpcErr>,
    },
    PollReq {
        req_id: u64,
        op_id: u64,
        cmd_id: u64,
    },
    PollResp {
        req_id: u64,
        op_id: u64,
        cmd_id: u64,
        result: Result<AdminCommandStatus, AdminRpcErr>,
    },
    PeerGetMembersReq {
        forget_id: u64,
        partition: u32,
    },
    PeerGetMembersResp {
        forget_id: u64,
        from: u16,
        snap: Option<PartitionMembers>,
    },
    ViewSnapReq {
        rebuild_id: u64,
        partition: u32,
        #[allow(dead_code)]
        name: String,
    },
    ViewSnapResp {
        rebuild_id: u64,
        snap: Option<(u64, u64, BTreeSet<u64>)>,
    },
}

#[derive(Clone, Debug)]
struct AdminEnvelope {
    deliver_at: Nanos,
    seq: u64,
    from: Option<u16>,
    to: Option<u16>,
    payload: AdminPayload,
}

impl PartialEq for AdminEnvelope {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at == other.deliver_at && self.seq == other.seq
    }
}

impl Eq for AdminEnvelope {}

impl PartialOrd for AdminEnvelope {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AdminEnvelope {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_at, self.seq).cmp(&(other.deliver_at, other.seq))
    }
}

enum PartHost {
    Running {
        replica: Box<Replica>,
        store: Box<PartStore>,
        follower: PartitionFollowerSim,
        stint: u64,
        last_durable_epoch: Option<u32>,
        pending_hand_out: Option<(u32, u64, Bytes)>,
        correction_read: Option<PendingCorrection>,
        last_correction_start: Option<Nanos>,
    },
    Tombstone {
        area: GroupArea,
        forgotten: bool,
    },
}

struct NodeState {
    id: u16,
    addr_gen: u8,
    disk: SimDisk,
    clock_base: (Nanos, i128),
    drift_ppm: i64,
    down: bool,
    restart_at: Option<Nanos>,
    stalled_until: Option<Nanos>,
    inbox: VecDeque<(u16, u16, Bytes)>,
    /// Partitions hosted on this node (active members, learners, or retired
    /// tombstones). Partitions not placed on this node have no entry here.
    partitions: BTreeMap<u32, PartHost>,
    /// Per-partition snapshots published by this node for async admin reads
    /// and remote forget-quorum checks.
    published: BTreeMap<u32, PartitionMembers>,
    /// Node-level published snapshot matching `GET /admin/node`.
    published_node: AdminNodeSnapshot,
    /// Per-node asynchronous administration command queue.
    admin: AdminQueueSim,
    /// Active learners hosted on this node with their move records.
    learners: BTreeMap<u32, Learner>,
    /// Shipped placement gossip coordinator and placement [`Table`].
    gossip: PlacementGossip,
    /// Last entry observed per partition while running (cleared on restart)
    /// for enforcing [`FleetRule::TableOrder`] monotonicity.
    last_table_entry: BTreeMap<u32, PlacementEntry>,
    next_gossip_tick_at: Nanos,
    prev_gossip_at_limit: u64,
    prev_gossip_stats: GossipStats,
    /// Peers currently subscribed to receive pushes from this node as a feeder
    /// (for empty nodes holding zero partitions).
    feed_subscribers: BTreeSet<u16>,
    /// Single feeder peer chosen by `gossip.pick_feeder` when this node holds
    /// zero partitions.
    feeder_peer: Option<u16>,
    node_version: u64,
    node_counter: u64,
    damaged: bool,
}

struct PartitionOracle {
    id: u32,
    formation_members: Vec<ClusterMember>,
    committed_records: BTreeMap<u32, GroupRecord>,
    active_record: GroupRecord,
    primaries: BTreeMap<(u32, u64), u16>,
    committed_hashes: BTreeMap<u64, u64>,
    durable_held: BTreeMap<(u16, u64), BTreeMap<u64, u64>>,
    durable_base: BTreeMap<(u16, u64), u64>,
    batch_frames: BTreeMap<u64, Bytes>,
    applied_to: u64,
    applied_batches: BTreeMap<u64, u64>,
    quorum_checked_to: u64,
    quorum_checked_ranges: BTreeMap<u64, u64>,
    seen_idem: BTreeSet<u64>,
    committed_sum: u64,
    expected_idem: BTreeMap<u64, u64>,
    max_count_seen: u64,
    /// Registered change for `MoveLimit` ownership auditing.
    registered_owner: Option<MoveChange>,
    /// Last operator-initiated leadership transfer timestamp on this partition.
    last_transfer_at: Nanos,
}

impl PartitionOracle {
    fn new(id: u32, formation_nodes: &[u16]) -> PartitionOracle {
        let formation_members: Vec<ClusterMember> = formation_nodes
            .iter()
            .map(|&n| cluster_member_at(n, 0, 0))
            .collect();
        let members = ClusterMembers::from_vec(formation_members.clone()).expect("valid members");
        let rec = GroupRecord::formation(members);
        let mut committed_records = BTreeMap::new();
        committed_records.insert(0, rec.clone());
        PartitionOracle {
            id,
            formation_members,
            committed_records,
            active_record: rec,
            primaries: BTreeMap::new(),
            committed_hashes: BTreeMap::new(),
            durable_held: BTreeMap::new(),
            durable_base: BTreeMap::new(),
            batch_frames: BTreeMap::new(),
            applied_to: 0,
            applied_batches: BTreeMap::new(),
            quorum_checked_to: 0,
            quorum_checked_ranges: BTreeMap::new(),
            seen_idem: BTreeSet::new(),
            committed_sum: 0,
            expected_idem: BTreeMap::new(),
            max_count_seen: 0,
            registered_owner: None,
            last_transfer_at: 0,
        }
    }

    fn note_held(&mut self, node: u16, stint: u64, h: Held) {
        let entry = self.durable_held.entry((node, stint)).or_default();
        match h {
            Held::Durable { first, hash } => {
                entry.insert(first, hash);
            }
            Held::Writing { first, .. } => {
                entry.remove(&first);
            }
            Held::Above { after } => {
                entry.retain(|&first, _| first <= after);
            }
            Held::Below { upto } => {
                entry.retain(|&first, _| first > upto);
                let base = self.durable_base.entry((node, stint)).or_default();
                *base = (*base).max(upto);
            }
            Held::Between { first, last } => {
                entry.retain(|&f, _| f < first || f > last);
            }
        }
    }

    fn holds_durable(&self, node: u16, stint: u64, first: u64, last: u64, hash: u64) -> bool {
        if self
            .durable_base
            .get(&(node, stint))
            .is_some_and(|&b| b >= last)
        {
            return true;
        }
        self.durable_held
            .get(&(node, stint))
            .and_then(|m| m.get(&first))
            .is_some_and(|&h| h == hash)
    }
}

#[derive(Clone, Debug)]
struct PlantedWrong {
    partition: u32,
    hash: u64,
    count: u64,
    t0_view: Option<(Nanos, u32, u64)>,
    healed: bool,
    at_limit: bool,
}

#[derive(Clone, Debug)]
enum OperatorTask {
    Replace {
        step: MoveStep,
        rebuilt_views: BTreeSet<String>,
    },
    AddMember {
        partition: u32,
        to: u16,
        to_stint: Option<u64>,
        keep_learner: bool,
        rebuilt_views: BTreeSet<String>,
    },
    RemoveMember {
        partition: u32,
        from: u16,
        from_stint: u64,
        keep: bool,
    },
    RotateAddress {
        partition: u32,
        node: u16,
        stint: u64,
        new_gen: u8,
    },
}

impl OperatorTask {
    fn partition(&self) -> u32 {
        match self {
            OperatorTask::Replace { step, .. } => step.partition(),
            OperatorTask::AddMember { partition, .. }
            | OperatorTask::RemoveMember { partition, .. }
            | OperatorTask::RotateAddress { partition, .. } => *partition,
        }
    }

    fn source_node(&self) -> Option<u16> {
        match self {
            OperatorTask::Replace { step, .. } => Some(step.from()),
            OperatorTask::RemoveMember { from, .. } => Some(*from),
            OperatorTask::AddMember { .. } | OperatorTask::RotateAddress { .. } => None,
        }
    }

    fn to_node(&self) -> Option<u16> {
        match self {
            OperatorTask::Replace { step, .. } => Some(step.to()),
            OperatorTask::AddMember { to, .. } => Some(*to),
            OperatorTask::RemoveMember { .. } | OperatorTask::RotateAddress { .. } => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum OpActionKind {
    Join,
    Change,
    DropChange,
    DropLearner,
    Transfer,
    Forget,
    RebuildView,
}

#[derive(Clone, Debug)]
enum OpPhase {
    Idle {
        next_poll_at: Nanos,
    },
    FetchPrimary {
        req_ids: BTreeMap<u64, u16>,
        snaps: BTreeMap<u16, PartitionMembers>,
        deadline: Nanos,
    },
    FetchTargetAndPeers {
        primary_node: u16,
        primary_snap: PartitionMembers,
        req_ids: BTreeMap<u64, u16>,
        snaps: BTreeMap<u16, PartitionMembers>,
        deadline: Nanos,
    },
    CombineAndDispatch {
        primary_node: u16,
        primary_snap: PartitionMembers,
        snaps: BTreeMap<u16, PartitionMembers>,
    },
    AwaitSubmit {
        target: u16,
        req_id: u64,
        action: OpActionKind,
        deadline: Nanos,
    },
    AwaitCmd {
        target: u16,
        cmd_id: u64,
        req_id: Option<u64>,
        action: OpActionKind,
        next_poll_at: Nanos,
        deadline: Nanos,
    },
}

#[derive(Clone, Debug)]
struct OperatorMove {
    id: u64,
    task: OperatorTask,
    phase: OpPhase,
    started_at: Nanos,
    cancelling: bool,
    cancel_refused: bool,
    wait_other_since: Option<Nanos>,
    last_leader_admin: Option<String>,
}

#[derive(Clone, Debug)]
struct PendingClientCmd {
    partition: u32,
    idem_key: u64,
    delta: u64,
    in_flight: Option<(u16, Lsn, u64, String)>,
    next_try_at: Nanos,
}

struct SimClient {
    routes: Routes,
    legacy: bool,
    pending: Option<PendingClientCmd>,
}

/// Deterministic multi-partition fleet simulator.
pub struct FleetWorld {
    cfg: FleetConfig,
    rng: Rng,
    now: Nanos,
    net: SimNet,
    admin_wire: BinaryHeap<Reverse<AdminEnvelope>>,
    next_admin_seq: u64,
    next_admin_req_id: u64,
    next_forget_id: u64,
    next_rebuild_id: u64,
    nodes: Vec<NodeState>,
    partitions: Vec<PartitionOracle>,
    clients: Vec<SimClient>,
    active_moves: Vec<OperatorMove>,
    saved_pre_move: BTreeMap<(u16, u32), SavedPartitionDisk>,
    /// Probability `(num, den)` of simulating a crash between persisting
    /// `learner.move` and formatting the learner superblock in
    /// `join_learner_for_move`.
    mid_join_crash: (u64, u64),
    planted_wrongs: Vec<PlantedWrong>,
    planted_hashes: BTreeSet<u64>,
    planted_entries: Vec<PlacementEntry>,
    learner_drops: Vec<LearnerDropEvent>,
    /// Every `(partition, target, stint, active_epoch_at_drop)` removed via
    /// `DropPartition`, audited in `check()` so no committed member is wiped.
    dropped_learners: Vec<(u32, u16, u64, u32)>,
    used_stints: BTreeSet<u64>,
    next_move_id: u64,
    next_read_id: u64,
    next_idem_key: u64,
    gossip_corrupt: (u64, u64),
    defect: Option<FleetDefect>,
    violations: Vec<FleetViolation>,
    transcript: VecDeque<String>,
    out: Vec<Output>,
    encoded: Vec<u8>,
    report: FleetReport,
    trace_hash: u64,
    /// Retired records that have already been forgotten `(node, partition) -> retired_epoch`.
    forgotten_tombstones: BTreeMap<(u16, u32), u32>,
    /// Whether `calm_down` has been called (no random network drops).
    calmed: bool,
}

impl FleetWorld {
    /// Creates a new deterministic fleet placed with [`ring`].
    ///
    /// Each node formats only the partitions placed on it, seeds its
    /// placement [`Table`] from formation placement, and boots its partition
    /// replicas on its single node-level [`SimDisk`].
    pub fn new(cfg: FleetConfig) -> FleetWorld {
        assert!(
            cfg.nodes >= 1 && cfg.nodes < NO_NODE,
            "fleet nodes must be in 1..65535"
        );
        assert!(cfg.partitions >= 1, "fleet must have at least 1 partition");
        let placement_ids: Vec<u16> = match &cfg.placement_nodes {
            Some(ids) => {
                assert!(
                    ids.len() >= cfg.replicas,
                    "placement_nodes ({}) must be >= replicas ({})",
                    ids.len(),
                    cfg.replicas
                );
                ids.clone()
            }
            None => (0..cfg.nodes).collect(),
        };
        let ring_lists = ring(&placement_ids, cfg.partitions, cfg.replicas)
            .expect("valid ring placement parameters");
        let mut rng = Rng::new(cfg.seed);

        let partitions: Vec<PartitionOracle> = ring_lists
            .iter()
            .enumerate()
            .map(|(p, list)| PartitionOracle::new(p as u32, list))
            .collect();

        let formation: Vec<Vec<FleetMember>> = ring_lists
            .iter()
            .map(|list| {
                list.iter()
                    .map(|&id| {
                        FleetMember::new(
                            id,
                            peer_addr_at(id, 0),
                            Some(client_addr_at(id, 0)),
                            Some(admin_addr_at(id, 0)),
                        )
                        .expect("valid fleet member")
                    })
                    .collect()
            })
            .collect();
        let gossip_cfg = GossipConfig {
            table_interval_ns: cfg.table_interval,
            hint_flush_interval_ns: cfg.table_interval.saturating_mul(3),
            ..GossipConfig::default()
        };

        let drift = cfg.max_drift_ppm.min(900_000) as i64;
        let mut nodes = Vec::with_capacity(usize::from(cfg.nodes));
        for node_id in 0..cfg.nodes {
            let disk = SimDisk::new(rng.next_u64(), SimClock::new(0));
            disk.set_faults(calm_disk_faults());

            let fleet_block = FleetBlock {
                generation: 1,
                cluster_id: FLEET_CLUSTER,
                node_id,
                partitions: cfg.partitions,
                routing_seed: RoutingSeed::NONE,
                partition_rule: PartitionRule::WholeKey,
                formatted_at_ms: 0,
                formation: formation.clone(),
            };
            format_fleet_block(&*disk.dir(NODE_META_DIR), &fleet_block)
                .expect("formatting fleet block succeeds");
            let gossip = PlacementGossip::from_fleet(
                node_id,
                &fleet_block,
                Vec::new(),
                None,
                None,
                gossip_cfg,
            )
            .expect("initial PlacementGossip succeeds");

            for po in &partitions {
                if po.active_record.members.contains_node(node_id) {
                    let area = GroupArea {
                        role: MemberRole::Member,
                        mark: AreaMark::None,
                        node: node_id,
                        stint: 0,
                        record: po.active_record.clone(),
                    };
                    let sb_state = SuperblockState {
                        cluster_id: FLEET_CLUSTER,
                        partition: po.id,
                        ..SuperblockState::default()
                    };
                    format_part_with_area(&disk, po.id, &sb_state, &area.to_arc())
                        .expect("formatting initial formation partition succeeds");
                }
            }
            disk.set_faults(cfg.disk.clone());

            let offset = if cfg.max_offset == 0 {
                0
            } else {
                rng.below(cfg.max_offset + 1)
            };
            let drift_ppm = if drift == 0 {
                0
            } else {
                rng.range(0, 2 * drift as u64) as i64 - drift
            };
            let stagger = if cfg.table_interval > 0 {
                rng.below(cfg.table_interval)
            } else {
                0
            };
            let prev_gossip_stats = gossip.stats();
            nodes.push(NodeState {
                id: node_id,
                addr_gen: 0,
                disk,
                clock_base: (0, i128::from(offset)),
                drift_ppm,
                down: false,
                restart_at: None,
                stalled_until: None,
                inbox: VecDeque::new(),
                partitions: BTreeMap::new(),
                published: BTreeMap::new(),
                published_node: AdminNodeSnapshot {
                    node: node_id,
                    cluster_id: FLEET_CLUSTER,
                    partitions: Vec::new(),
                },
                admin: AdminQueueSim::default(),
                learners: BTreeMap::new(),
                gossip,
                last_table_entry: BTreeMap::new(),
                next_gossip_tick_at: stagger.max(MS),
                prev_gossip_at_limit: 0,
                prev_gossip_stats,
                feed_subscribers: BTreeSet::new(),
                feeder_peer: None,
                node_version: 0,
                node_counter: 0,
                damaged: false,
            });
        }

        let net = SimNet::new(rng.next_u64(), usize::from(cfg.nodes), cfg.net.clone());

        let mut clients = Vec::with_capacity(cfg.client_count);
        for c in 0..cfg.client_count {
            // Give each client a single distinct seed node (including empty
            // nodes if present) to exercise single-seed routing.
            let seed_node = (c as u16) % cfg.nodes;
            let routes = Routes::new(cfg.partitions, vec![client_addr_at(seed_node, 0)]);
            clients.push(SimClient {
                routes,
                legacy: false,
                pending: None,
            });
        }

        let report = FleetReport {
            seed: cfg.seed,
            ..FleetReport::default()
        };

        let mut world = FleetWorld {
            cfg,
            rng,
            now: 0,
            net,
            admin_wire: BinaryHeap::new(),
            next_admin_seq: 1,
            next_admin_req_id: 1,
            next_forget_id: 1,
            next_rebuild_id: 1,
            nodes,
            partitions,
            clients,
            active_moves: Vec::new(),
            saved_pre_move: BTreeMap::new(),
            mid_join_crash: (0, 1),
            planted_wrongs: Vec::new(),
            planted_hashes: BTreeSet::new(),
            planted_entries: Vec::new(),
            learner_drops: Vec::new(),
            dropped_learners: Vec::new(),
            used_stints: BTreeSet::new(),
            next_move_id: 1,
            next_read_id: 1,
            next_idem_key: 1,
            gossip_corrupt: (0, 1),
            defect: None,
            violations: Vec::new(),
            transcript: VecDeque::new(),
            out: Vec::new(),
            encoded: Vec::new(),
            report,
            trace_hash: 0xcbf2_9ce4_8422_2325,
            forgotten_tombstones: BTreeMap::new(),
            calmed: false,
        };

        let node_count = world.nodes.len() as u16;
        for n in 0..node_count {
            world.boot_node(n);
        }
        world.refresh_all_feeders();
        let now = world.now;
        for n in 0..node_count {
            let stagger = if world.cfg.table_interval > 0 {
                world.rng.below(world.cfg.table_interval)
            } else {
                0
            };
            world.nodes[usize::from(n)].next_gossip_tick_at = now.saturating_add(stagger.max(MS));
            world.emit_link_up_digests(n, now);
        }
        world
    }

    // -----------------------------------------------------------------------
    // Inspection & configuration helpers
    // -----------------------------------------------------------------------

    /// Current simulated time in nanoseconds.
    pub fn now(&self) -> Nanos {
        self.now
    }

    /// Fleet configuration.
    pub fn config(&self) -> &FleetConfig {
        &self.cfg
    }

    /// Violations recorded so far.
    pub fn violations(&self) -> &[FleetViolation] {
        &self.violations
    }

    /// Snapshot of cumulative counters and final epochs.
    pub fn report(&self) -> FleetReport {
        let mut r = self.report.clone();
        r.sim_time = self.now;
        r.trace_hash = self.trace_hash;
        r.committed_sum = self.committed_sum();
        r.expected_sum = self.expected_sum();
        r.final_epochs = self
            .partitions
            .iter()
            .map(|p| p.active_record.epoch)
            .collect();
        r
    }

    /// Recent transcript lines, oldest first.
    pub fn tail(&self, lines: usize) -> String {
        let skip = self.transcript.len().saturating_sub(lines);
        let mut out = String::new();
        for line in self.transcript.iter().skip(skip) {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    /// Placement table held by `node`.
    pub fn table(&self, node: u16) -> &Table {
        self.nodes[usize::from(node)].gossip.table()
    }

    /// Current address generation of `node`.
    pub fn node_addr_gen(&self, node: u16) -> u8 {
        self.nodes[usize::from(node)].addr_gen
    }

    /// Current peer-link address of `node`.
    pub fn node_peer_addr(&self, node: u16) -> String {
        peer_addr_at(node, self.nodes[usize::from(node)].addr_gen)
    }

    /// Current client-facing address of `node`.
    pub fn node_client_addr(&self, node: u16) -> String {
        client_addr_at(node, self.nodes[usize::from(node)].addr_gen)
    }

    /// Current administration address of `node`.
    pub fn node_admin_addr(&self, node: u16) -> String {
        admin_addr_at(node, self.nodes[usize::from(node)].addr_gen)
    }

    /// Latest published membership snapshot for `partition` on `node`.
    pub fn node_published(&self, node: u16, partition: u32) -> Option<&PartitionMembers> {
        self.nodes[usize::from(node)].published.get(&partition)
    }

    /// Latest published node-level snapshot on `node` (`GET /admin/node`).
    pub fn node_published_node(&self, node: u16) -> &AdminNodeSnapshot {
        &self.nodes[usize::from(node)].published_node
    }

    /// Whether `node`'s D380 view follower for `partition` is currently marked skipped.
    pub fn node_view_skipped(&self, node: u16, partition: u32) -> bool {
        matches!(
            self.nodes[usize::from(node)].partitions.get(&partition),
            Some(PartHost::Running { follower, .. }) if follower.view_skipped
        )
    }

    fn resolve_client_addr(&self, addr: &str) -> Option<u16> {
        self.nodes
            .iter()
            .find(|n| client_addr_at(n.id, n.addr_gen) == addr)
            .map(|n| n.id)
    }

    fn resolve_admin_addr(&self, addr: &str) -> Option<u16> {
        self.nodes
            .iter()
            .find(|n| admin_addr_at(n.id, n.addr_gen) == addr)
            .map(|n| n.id)
    }

    /// Highest committed group record observed for `partition`.
    pub fn active_record(&self, partition: u32) -> &GroupRecord {
        &self.partitions[partition as usize].active_record
    }

    /// Current active normal-status primary for `partition`, if one is up.
    pub fn primary_node(&self, partition: u32) -> Option<u16> {
        let active_epoch = self.partitions[partition as usize].active_record.epoch;
        let mut best: Option<(u32, u64, u16)> = None;
        for node in &self.nodes {
            if node.down || node.stalled_until.is_some() {
                continue;
            }
            if let Some(PartHost::Running { replica, .. }) = node.partitions.get(&partition)
                && replica.role() == Role::Primary
                && replica.member_role() == MemberRole::Member
                && replica.epoch() >= active_epoch
                && !replica.is_crossing()
            {
                let key = (replica.epoch(), replica.view(), node.id);
                if best.is_none_or(|b| (key.0, key.1) > (b.0, b.1)) {
                    best = Some(key);
                }
            }
        }
        best.map(|(_, _, id)| id)
    }

    /// Whether `node` currently hosts a running replica (member or learner) of
    /// `partition`.
    pub fn node_holds(&self, node: u16, partition: u32) -> bool {
        matches!(
            self.nodes[usize::from(node)].partitions.get(&partition),
            Some(PartHost::Running { .. })
        )
    }

    /// Whether `node` currently hosts a retired tombstone for `partition`.
    pub fn node_has_tombstone(&self, node: u16, partition: u32) -> bool {
        matches!(
            self.nodes[usize::from(node)].partitions.get(&partition),
            Some(PartHost::Tombstone { .. })
        )
    }

    /// Active learners currently hosted on `node`.
    pub fn node_learners(&self, node: u16) -> &BTreeMap<u32, Learner> {
        &self.nodes[usize::from(node)].learners
    }

    /// Number of running partitions hosted on `node` (0 for an empty node).
    pub fn node_partition_count(&self, node: u16) -> usize {
        self.nodes[usize::from(node)]
            .partitions
            .values()
            .filter(|h| matches!(h, PartHost::Running { .. }))
            .count()
    }

    /// Sum of all deduplicated counter increments committed across all partitions.
    pub fn committed_sum(&self) -> u64 {
        self.partitions.iter().map(|p| p.committed_sum).sum()
    }

    /// Sum of all uniquely acknowledged client counter increments.
    pub fn expected_sum(&self) -> u64 {
        self.partitions
            .iter()
            .flat_map(|p| p.expected_idem.values())
            .copied()
            .sum()
    }

    /// Arms a deliberate defect for negative testing of a [`FleetRule`].
    pub fn set_defect(&mut self, defect: FleetDefect) {
        self.defect = Some(defect);
        if defect == FleetDefect::OperatorForgetCountsMemoryEpoch {
            for node_id in 0..self.cfg.nodes {
                let parts: Vec<u32> = self.nodes[usize::from(node_id)]
                    .partitions
                    .keys()
                    .copied()
                    .collect();
                for p in parts {
                    self.publish_slot(node_id, p);
                }
            }
        }
    }

    fn publish_node_snapshot(&mut self, node_id: u16) {
        let idx = usize::from(node_id);
        let partitions = self.nodes[idx]
            .partitions
            .iter()
            .map(|(&partition, host)| {
                let role = match host {
                    PartHost::Tombstone { .. } => "retired",
                    PartHost::Running { replica, .. } => match replica.member_role() {
                        MemberRole::Member => "member",
                        MemberRole::Learner => "learner",
                        MemberRole::Retired => "retired",
                    },
                };
                NodePartitionRole { partition, role }
            })
            .collect();
        self.nodes[idx].published_node = AdminNodeSnapshot {
            node: node_id,
            cluster_id: FLEET_CLUSTER,
            partitions,
        };
    }

    fn publish_slot(&mut self, node_id: u16, partition: u32) {
        let idx = usize::from(node_id);
        let addr_gen = self.nodes[idx].addr_gen;
        let defect_mem_epoch = self.defect == Some(FleetDefect::OperatorForgetCountsMemoryEpoch);
        let learner_move = self.nodes[idx]
            .learners
            .get(&partition)
            .map(|l| LearnerMoveInfo {
                move_for: LearnerMove {
                    replace: l.record(),
                },
                joined_at_ms: 0,
            });
        let state = match self.nodes[idx].partitions.get(&partition) {
            None => None,
            Some(PartHost::Tombstone { area, forgotten }) => Some(PartitionSlotState::Retired {
                stint: area.stint,
                record: area.record.clone(),
                durable_epoch: area.record.epoch,
                forgotten: *forgotten,
            }),
            Some(PartHost::Running {
                replica,
                follower,
                last_durable_epoch,
                ..
            }) => {
                let info = replica.members();
                let durable_epoch = if defect_mem_epoch {
                    Some(info.record.epoch)
                } else {
                    *last_durable_epoch
                };
                let leader = replica.leader();
                let leader_admin = leader.and_then(|l| {
                    info.record
                        .members
                        .address_of(l, AddressUse::Admin)
                        .map(str::to_owned)
                });
                let skipped_views = if follower.view_skipped {
                    vec![COUNTER_VIEW_NAME.to_string()]
                } else {
                    Vec::new()
                };
                Some(PartitionSlotState::Active(Box::new(ActiveMembers {
                    info,
                    durable_epoch,
                    consensus_role: replica.role(),
                    view: replica.view(),
                    leader,
                    leader_admin,
                    learner_move,
                    commit: replica.commit().0,
                    readable: replica.readable().0,
                    held: replica.held().0,
                    addresses: cluster_addresses_at(node_id, addr_gen),
                    views_live: follower.views_live,
                    skipped_views,
                    sinks_live: follower.sinks_live,
                })))
            }
        };
        match state {
            Some(state) => {
                self.nodes[idx].published.insert(
                    partition,
                    PartitionMembers {
                        partition,
                        cluster_id: FLEET_CLUSTER,
                        node: node_id,
                        state,
                    },
                );
            }
            None => {
                self.nodes[idx].published.remove(&partition);
            }
        }
        self.publish_node_snapshot(node_id);
    }

    /// Clears any armed test defect.
    pub fn clear_defect(&mut self) {
        self.defect = None;
    }

    /// Sets the probability `(num, den)` that a node-level gossip frame is
    /// corrupted in flight so CRC verification rejects it.
    pub fn set_gossip_corrupt_chance(&mut self, chance: (u64, u64)) {
        self.gossip_corrupt = chance;
    }

    /// Number of operator moves currently active.
    pub fn active_move_count(&self) -> usize {
        self.active_moves.len()
    }

    /// Sets client `client_idx` to legacy mode (receives code 2 `Stopped`
    /// instead of code 13 `NotLeader` from non-holders).
    pub fn set_client_legacy(&mut self, client_idx: usize, legacy: bool) {
        if let Some(c) = self.clients.get_mut(client_idx) {
            c.legacy = legacy;
        }
    }

    fn mix(&mut self, value: u64) {
        self.trace_hash ^= value;
        self.trace_hash = self.trace_hash.wrapping_mul(0x0000_0100_0000_01b3);
    }

    fn note(&mut self, make: impl FnOnce() -> String) {
        let line = format!("[{:>8} ms] {}", self.now / MS, make());
        if self.transcript.len() >= TRANSCRIPT_CAP {
            self.transcript.pop_front();
        }
        self.transcript.push_back(line);
    }

    fn broke(
        &mut self,
        rule: FleetRule,
        partition: Option<u32>,
        node: Option<u16>,
        detail: impl Into<String>,
    ) {
        let detail = detail.into();
        self.note(|| format!("VIOLATION {rule:?} (p={partition:?}, n={node:?}): {detail}"));
        self.violations.push(FleetViolation {
            rule,
            partition,
            node,
            detail,
        });
    }

    fn local(&self, node: u16, t: Nanos) -> Nanos {
        let n = &self.nodes[usize::from(node)];
        let (t0, at) = n.clock_base;
        let dt = i128::from(t.saturating_sub(t0));
        let local = at + dt + dt * i128::from(n.drift_ppm) / 1_000_000;
        local.clamp(0, i128::from(Nanos::MAX)) as Nanos
    }

    fn next_stint(&mut self) -> u64 {
        loop {
            let s = draw_stint(&mut self.rng);
            if s != 0 && self.used_stints.insert(s) {
                return s;
            }
        }
    }

    fn replica_config(&self, node_id: u16, partition: u32, is_formation: bool) -> Config {
        let formation = &self.partitions[partition as usize].formation_members;
        let replicas = if is_formation {
            formation.len() as u16
        } else {
            1
        };
        let seed = self
            .cfg
            .seed
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add((u64::from(partition) << 16) | u64::from(node_id));
        let mut c = Config::new(FLEET_CLUSTER, partition, node_id, replicas, seed);
        if is_formation {
            c.members = Some(formation.clone());
        }
        c.heartbeat = 10 * MS;
        c.election_timeout = 100 * MS;
        c.request_timeout = 20 * MS;
        c.scrub_interval = 0;
        c.max_batches = 4096;
        c.trim_after = 0;
        c
    }

    // -----------------------------------------------------------------------
    // Node lifecycle (boot, crash, stall, wake, whole-fleet restart)
    // -----------------------------------------------------------------------

    fn boot_node(&mut self, node_id: u16) {
        let idx = usize::from(node_id);
        let now = self.now;
        let local_now = self.local(node_id, now);
        let wall = local_now / MS;
        self.nodes[idx].down = false;
        self.nodes[idx].restart_at = None;
        self.nodes[idx].stalled_until = None;
        self.nodes[idx].inbox.clear();
        self.nodes[idx].partitions.clear();
        self.nodes[idx].published.clear();
        self.nodes[idx].published_node.partitions.clear();
        self.nodes[idx].admin.clear();
        self.nodes[idx].learners.clear();
        self.nodes[idx].last_table_entry.clear();

        // Scan node's disk for partition meta directories that exist and boot
        // ONLY the partitions physically present on this node. Stage booted
        // state first so any transient disk fault aborts the boot cleanly and
        // retries the whole node instead of dropping a partition permanently.
        struct StagedBoot {
            partition: u32,
            host: PartHost,
            stint: u64,
            held_items: Vec<Held>,
            learner: Option<Learner>,
            boot_out: Vec<Output>,
        }
        let part_count = self.cfg.partitions;
        let mut staged_tombs: Vec<(u32, PartHost)> = Vec::new();
        let mut staged_running: Vec<StagedBoot> = Vec::new();
        let mut boot_failed = false;
        for p in 0..part_count {
            let meta_dir = part_meta_dir(p);
            let (has_sb, has_move) = self.nodes[idx].disk.undisturbed(|| {
                let d = self.nodes[idx].disk.dir(&meta_dir);
                match d.list() {
                    Ok(names) => (
                        names
                            .iter()
                            .any(|n| n == "superblock" || n == "superblock.1"),
                        names
                            .iter()
                            .any(|n| n == "learner.move" || n == "learner.move.tmp"),
                    ),
                    Err(_) => (false, false),
                }
            });
            if !has_sb {
                if has_move {
                    let meta = self.nodes[idx].disk.dir(&meta_dir);
                    if remove_learner_move(&*meta).is_err() {
                        boot_failed = true;
                        break;
                    }
                }
                continue;
            }
            // Check if this is a forgotten tombstone (retired superblock with
            // empty log directory).
            let log_dir = part_log_dir(p);
            let log_empty = self.nodes[idx].disk.undisturbed(|| {
                let d = self.nodes[idx].disk.dir(&log_dir);
                !d.list()
                    .is_ok_and(|names| names.iter().any(|n| batch_of(n).is_some()))
            });
            if let Some(area) = read_tombstone_area(&self.nodes[idx].disk, p)
                && area.role == MemberRole::Retired
                && log_empty
            {
                if has_move {
                    let meta = self.nodes[idx].disk.dir(&meta_dir);
                    let _ = remove_learner_move(&*meta);
                }
                let forgotten = self.forgotten_tombstones.contains_key(&(node_id, p));
                staged_tombs.push((p, PartHost::Tombstone { area, forgotten }));
                continue;
            }

            let store_seed = self.rng.next_u64();
            let latency = self.cfg.disk_latency;
            let Ok((mut store, boot)) =
                PartStore::boot(&self.nodes[idx].disk, p, store_seed, latency)
            else {
                boot_failed = true;
                break;
            };
            let boot_area = boot
                .area
                .as_deref()
                .and_then(|bytes| GroupArea::decode(bytes).ok());
            let is_formation = self.partitions[p as usize]
                .formation_members
                .iter()
                .any(|m| m.node == node_id)
                && boot_area.as_ref().is_none_or(|a| a.stint == 0);
            let rcfg = self.replica_config(node_id, p, is_formation);
            let mut boot_out = Vec::new();
            let Ok(mut replica) = Replica::new(rcfg, boot, local_now, &mut boot_out) else {
                boot_failed = true;
                break;
            };
            replica.set_wall(wall);
            for peer in 0..self.cfg.nodes {
                if peer != node_id {
                    replica.set_peer_version(peer, LINK_PROTOCOL_VERSION);
                }
            }
            let stint = replica.stint();
            let durable_epoch = boot_area.as_ref().map(|a| a.record.epoch).or(Some(0));
            let held_items = store.take_held();
            let learner = if replica.member_role() == MemberRole::Learner {
                let meta = self.nodes[idx].disk.dir(&meta_dir);
                let rec = match read_learner_move(&*meta) {
                    Ok(Some((move_stint, info))) if move_stint == stint => info.move_for.replace,
                    Ok(_) => None,
                    Err(_) => {
                        boot_failed = true;
                        break;
                    }
                };
                Some(Learner::new(stint, rec))
            } else {
                if has_move {
                    let meta = self.nodes[idx].disk.dir(&meta_dir);
                    let _ = remove_learner_move(&*meta);
                }
                None
            };
            let mut follower = PartitionFollowerSim::default();
            if replica.base().0 > 0
                && let Some((snap_lsn, sum, idem)) = self.load_counter_snapshot(node_id, p)
            {
                follower.sink_applied_lsn = snap_lsn;
                follower.sink_counter_sum = sum;
                follower.sink_seen_idem = idem;
            }
            let host = PartHost::Running {
                replica: Box::new(replica),
                store: Box::new(store),
                follower,
                stint,
                last_durable_epoch: durable_epoch,
                pending_hand_out: None,
                correction_read: None,
                last_correction_start: None,
            };
            staged_running.push(StagedBoot {
                partition: p,
                host,
                stint,
                held_items,
                learner,
                boot_out,
            });
        }

        if boot_failed {
            self.nodes[idx].partitions.clear();
            self.nodes[idx].published.clear();
            self.nodes[idx].learners.clear();
            self.nodes[idx].inbox.clear();
            self.nodes[idx].down = true;
            let retry = self.rng.range(10 * MS, 40 * MS);
            self.nodes[idx].restart_at = Some(now.saturating_add(retry));
            self.note(|| {
                format!(
                    "node {node_id}: boot deferred after transient disk fault, retrying in {} ms",
                    retry / MS
                )
            });
            return;
        }

        for (p, host) in staged_tombs {
            self.nodes[idx].partitions.insert(p, host);
            self.publish_slot(node_id, p);
        }
        let mut booted_parts = Vec::with_capacity(staged_running.len());
        let mut pending_outs = Vec::with_capacity(staged_running.len());
        for s in staged_running {
            let p = s.partition;
            for h in s.held_items {
                self.partitions[p as usize].note_held(node_id, s.stint, h);
            }
            if let Some(l) = s.learner {
                self.nodes[idx].learners.insert(p, l);
            }
            self.nodes[idx].partitions.insert(p, s.host);
            self.publish_slot(node_id, p);
            booted_parts.push(p);
            pending_outs.push((p, s.boot_out));
        }

        // Seed per-node PlacementGossip from fleet.block, fleet.hints, and own
        // committed member records (`Own > Hint > Formation`).
        let meta_dir = self.nodes[idx].disk.dir(NODE_META_DIR);
        let fleet_block = match open_fleet_block(&*meta_dir).expect("open fleet block") {
            FleetOpen::Formatted { block, .. } => block,
            FleetOpen::Unformatted => panic!("node {node_id} missing fleet.block"),
        };
        let own_addrs = cluster_addresses_at(node_id, self.nodes[idx].addr_gen);
        let own_entries: Vec<PlacementEntry> = self.nodes[idx]
            .partitions
            .iter()
            .filter_map(|(&p, host)| {
                let PartHost::Running { replica, .. } = host else {
                    return None;
                };
                if replica.member_role() != MemberRole::Member {
                    return None;
                }
                let is_normal = matches!(replica.role(), Role::Primary | Role::Backup)
                    && !replica.is_healing()
                    && !replica.is_crossing()
                    && replica.is_anchored();
                let leader = if is_normal { replica.leader() } else { None };
                record_to_placement_entry(
                    p,
                    replica.group_record(),
                    replica.view(),
                    leader,
                    node_id,
                    &own_addrs,
                    |peer| Some(self.node_peer_addr(peer)),
                )
            })
            .collect();
        let gossip_cfg = GossipConfig {
            table_interval_ns: self.cfg.table_interval,
            hint_flush_interval_ns: self.cfg.table_interval.saturating_mul(3),
            ..GossipConfig::default()
        };
        let hint_stats = FleetHintStats::new();
        let gossip = PlacementGossip::from_fleet(
            node_id,
            &fleet_block,
            own_entries,
            Some(&*meta_dir),
            Some(&hint_stats),
            gossip_cfg,
        )
        .expect("PlacementGossip::from_fleet succeeds");
        let prev_stats = gossip.stats();
        self.nodes[idx].gossip = gossip;
        self.nodes[idx].prev_gossip_stats = prev_stats;
        self.nodes[idx].prev_gossip_at_limit = prev_stats
            .entries_at_limit
            .saturating_add(prev_stats.entries_dropped_count_limit);
        self.record_table_snapshot(node_id);

        for (p, boot_out) in pending_outs {
            self.out = boot_out;
            self.carry_out(node_id, p, now);
        }

        // Check Forgotten tombstone preservation across restarts.
        let expected_tombs: Vec<(u32, u32)> = self
            .forgotten_tombstones
            .iter()
            .filter(|&(&(n, _), _)| n == node_id)
            .map(|(&(_, p), &ep)| (p, ep))
            .collect();
        for (p, retired_ep) in expected_tombs {
            let preserved = match self.nodes[idx].partitions.get(&p) {
                Some(PartHost::Tombstone { area, .. })
                    if area.role == MemberRole::Retired && area.record.epoch >= retired_ep =>
                {
                    true
                }
                Some(PartHost::Running { replica, .. })
                    if replica.member_role() == MemberRole::Learner
                        || replica.epoch() > retired_ep =>
                {
                    true
                }
                _ => false,
            };
            if !preserved {
                self.broke(
                    FleetRule::Forgotten,
                    Some(p),
                    Some(node_id),
                    format!(
                        "forgotten retired partition {p} on node {node_id} lost its retired superblock tombstone (epoch {retired_ep}) across restart"
                    ),
                );
            }
        }

        self.refresh_feeders_for(node_id);
        let init_peers = self.gossip_peers_of(node_id);
        let next_ver = self.nodes[idx].node_version.max(
            self.nodes[idx]
                .gossip
                .own_version_offered()
                .saturating_add(1),
        );
        self.nodes[idx].node_version = next_ver;
        self.nodes[idx].node_counter = self.nodes[idx].node_counter.saturating_add(1);
        if let Ok(ne) = NodeEntry::new(
            node_id,
            self.nodes[idx].node_version,
            self.nodes[idx].node_counter,
            false,
            true,
            Vec::new(),
        ) {
            let (_, outbound) = self.nodes[idx].gossip.note_own_node(ne, false, &init_peers);
            self.sync_gossip_stats(node_id);
            self.send_gossip_outbound(node_id, outbound, now);
        }
        // Send link-up digests immediately on boot to repair from peers/feeders.
        self.emit_link_up_digests(node_id, now);
        self.nodes[idx].next_gossip_tick_at = now.saturating_add(self.cfg.table_interval);
        self.clear_recovered_damaged_nodes();
        self.mix(0xb007 ^ (u64::from(node_id) << 16) ^ (booted_parts.len() as u64));
    }

    /// Crashes `node` (its single disk and all partitions hosted on it go down
    /// simultaneously). The node stays down until [`Self::restart_node`] or
    /// its scheduled restart fires.
    pub fn crash_node(&mut self, node: u16) {
        let idx = usize::from(node);
        if self.nodes[idx].down {
            return;
        }
        self.nodes[idx].down = true;
        self.nodes[idx].stalled_until = None;
        self.nodes[idx].inbox.clear();
        self.nodes[idx].partitions.clear();
        self.nodes[idx].published.clear();
        self.nodes[idx].published_node.partitions.clear();
        self.nodes[idx].admin.clear();
        self.nodes[idx].learners.clear();
        self.nodes[idx].disk.crash();
        self.net.drop_in_flight_for(node);
        self.report.node_crashes += 1;
        // Fail any client commands currently waiting on this crashed node.
        let addr = self.node_client_addr(node);
        let now = self.now;
        for c in &mut self.clients {
            if let Some(cmd) = c.pending.as_mut()
                && let Some((target, _, _, _)) = cmd.in_flight
                && target == node
            {
                c.routes.failed(cmd.partition, Some(node), &addr);
                cmd.in_flight = None;
                cmd.next_try_at = now + 5 * MS;
            }
        }
        self.mix(0xDEAD ^ (u64::from(node) << 8));
        self.note(|| format!("node {node}: crashed (all hosted partitions down)"));
    }

    /// Restarts a crashed node immediately, loading its partition superblocks,
    /// `fleet.block`, and persisted `fleet.hints`.
    pub fn restart_node(&mut self, node: u16) {
        if !self.nodes[usize::from(node)].down {
            return;
        }
        self.boot_node(node);
        self.note(|| format!("node {node}: restarted"));
    }

    /// Schedules a down node to restart after `after` nanoseconds.
    pub fn restart_node_after(&mut self, node: u16, after: Nanos) {
        self.nodes[usize::from(node)].restart_at = Some(self.now.saturating_add(after));
    }

    /// Flushes `node`'s current placement table to `fleet.hints` on its disk.
    pub fn flush_hints(&mut self, node: u16) {
        let idx = usize::from(node);
        if self.nodes[idx].down {
            return;
        }
        let meta_dir = self.nodes[idx].disk.dir(NODE_META_DIR);
        let _ = self.nodes[idx].gossip.flush_hints_now(&*meta_dir, self.now);
        self.sync_gossip_stats(node);
    }

    /// Flushes every running node's placement table to its `fleet.hints` file.
    pub fn flush_all_hints(&mut self) {
        for n in 0..self.cfg.nodes {
            self.flush_hints(n);
        }
    }

    /// Crashes and immediately restarts every node in the fleet while keeping
    /// their persisted `fleet.hints` files intact. Only dirty placement tables
    /// (`gossip.is_dirty()`) are flushed before crashing so poisoned hint-only
    /// files stay intact across the restart.
    pub fn crash_and_restart_all_keeping_hints(&mut self) {
        for n in 0..self.cfg.nodes {
            let idx = usize::from(n);
            if !self.nodes[idx].down && self.nodes[idx].gossip.is_dirty() {
                self.flush_hints(n);
            }
        }
        for n in 0..self.cfg.nodes {
            self.crash_node(n);
        }
        for n in 0..self.cfg.nodes {
            self.restart_node(n);
        }
        self.refresh_all_feeders();
        let now = self.now;
        for n in 0..self.cfg.nodes {
            self.emit_link_up_digests(n, now);
        }
        self.report.whole_fleet_restarts += 1;
        self.note(|| format!("whole fleet restarted keeping {FLEET_HINTS_NAME} files"));
    }

    /// Temporarily stalls `node` for `duration`, buffering arriving messages
    /// and halting all partitions hosted on it simultaneously.
    pub fn stall_node(&mut self, node: u16, duration: Nanos) {
        let idx = usize::from(node);
        if self.nodes[idx].down {
            return;
        }
        self.nodes[idx].stalled_until = Some(self.now.saturating_add(duration.max(1)));
        self.report.node_stalls += 1;
        self.mix(0x57A1 ^ (u64::from(node) << 8));
        self.note(|| format!("node {node}: stalled for {} ms", duration / MS));
    }

    /// Ends any active stall on `node`, delivering buffered messages.
    pub fn wake_node(&mut self, node: u16) {
        let idx = usize::from(node);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_none() {
            return;
        }
        self.nodes[idx].stalled_until = None;
        let now = self.now;
        let inbox = std::mem::take(&mut self.nodes[idx].inbox);
        for (from, ver, bytes) in inbox {
            self.receive_wire(from, node, ver, &bytes, now);
        }
        self.note(|| format!("node {node}: woke from stall"));
    }

    /// Cuts or restores the directed network link `from -> to` (affecting both
    /// consensus messages and placement gossip).
    pub fn cut(&mut self, from: u16, to: u16, cut: bool) {
        let was_cut = self.net.is_cut(from, to);
        self.net.set_cut(from, to, cut);
        if cut && !was_cut {
            self.report.asymmetric_cuts += 1;
            self.note(|| format!("link {from} -> {to} cut"));
        } else if !cut && was_cut {
            // Link healed: emit immediate link-up digests via PlacementGossip.
            let now = self.now;
            if !self.nodes[usize::from(from)].down
                && self.nodes[usize::from(from)].stalled_until.is_none()
            {
                let out = self.nodes[usize::from(from)].gossip.on_link_up(to);
                self.sync_gossip_stats(from);
                self.send_gossip_outbound(from, vec![out], now);
            }
            if !self.nodes[usize::from(to)].down
                && self.nodes[usize::from(to)].stalled_until.is_none()
            {
                let out = self.nodes[usize::from(to)].gossip.on_link_up(from);
                self.sync_gossip_stats(to);
                self.send_gossip_outbound(to, vec![out], now);
            }
            self.note(|| format!("link {from} -> {to} healed"));
        }
    }

    /// Cuts or restores every link to and from `node`.
    pub fn isolate_node(&mut self, node: u16, cut: bool) {
        for other in 0..self.cfg.nodes {
            if other != node {
                self.cut(node, other, cut);
                self.cut(other, node, cut);
            }
        }
    }

    /// Heals every network link in the fleet and sends link-up digests.
    pub fn heal_links(&mut self) {
        let was_part = self.net.partitioned();
        self.net.heal();
        if was_part {
            let now = self.now;
            for n in 0..self.cfg.nodes {
                if !self.nodes[usize::from(n)].down
                    && self.nodes[usize::from(n)].stalled_until.is_none()
                {
                    self.emit_link_up_digests(n, now);
                }
            }
        }
    }

    /// Saves a snapshot of `node`'s disk files for `partition` before a move
    /// removes it, enabling [`Self::return_removed_with_old_disk`].
    pub fn snapshot_pre_move_disk(&mut self, node: u16, partition: u32) {
        let disk = &self.nodes[usize::from(node)].disk;
        let meta_files = snapshot_dir_files(disk, &part_meta_dir(partition));
        let epoch = read_area_from_meta_files(&meta_files).map_or(0, |a| a.record.epoch);
        let snap = SavedPartitionDisk {
            epoch,
            log_files: snapshot_dir_files(disk, &part_log_dir(partition)),
            meta_files,
            snap_files: snapshot_dir_files(disk, &part_snap_dir(partition)),
        };
        if !snap.meta_files.is_empty() {
            self.saved_pre_move.insert((node, partition), snap);
        }
    }

    /// Crashes `node`, restores its saved pre-move disk files for `partition`,
    /// and restarts `node` so it returns believing it is still a member of the
    /// old epoch. Returns `true` if a saved pre-move disk was restored.
    pub fn return_removed_with_old_disk(&mut self, node: u16, partition: u32) -> bool {
        // Only restore when `node` is NOT currently an active member or active
        // learner of `partition` (including while `node` is temporarily crashed
        // or targeted by an in-flight move).
        if self.partitions[partition as usize]
            .active_record
            .members
            .contains_node(node)
            || self.nodes[usize::from(node)]
                .learners
                .contains_key(&partition)
            || self
                .active_moves
                .iter()
                .any(|m| m.task.partition() == partition && m.task.to_node() == Some(node))
            || read_tombstone_area(&self.nodes[usize::from(node)].disk, partition)
                .is_some_and(|a| a.role == MemberRole::Learner)
        {
            return false;
        }
        let Some(snap) = self.saved_pre_move.get(&(node, partition)).cloned() else {
            return false;
        };
        // Restoring a removed node's pre-move disk rewinds that single node's
        // durable superblock back to `snap.epoch`. To model a valid single-node
        // stale-disk return rather than a quorum-rollback split brain, require
        // a quorum of `snap.epoch`'s OTHER members to have already durably
        // advanced past `(snap.epoch, old_stint)`.
        if let Some(old_rec) = self.partitions[partition as usize]
            .committed_records
            .get(&snap.epoch)
        {
            let need = quorum(old_rec.members.len());
            let past_other = old_rec
                .members
                .iter()
                .filter(|m| m.node != node)
                .filter(|m| {
                    let n = &self.nodes[usize::from(m.node)];
                    if !n.down {
                        match n.partitions.get(&partition) {
                            None => false,
                            Some(PartHost::Tombstone { area, .. }) => {
                                area.record.epoch > snap.epoch || area.stint != m.stint
                            }
                            Some(PartHost::Running {
                                last_durable_epoch,
                                stint,
                                ..
                            }) => {
                                last_durable_epoch.is_some_and(|ep| ep > snap.epoch)
                                    || *stint != m.stint
                            }
                        }
                    } else {
                        read_tombstone_area(&n.disk, partition)
                            .is_some_and(|a| a.record.epoch > snap.epoch || a.stint != m.stint)
                    }
                })
                .count();
            if past_other < need {
                return false;
            }
        }
        self.crash_node(node);
        let disk = &self.nodes[usize::from(node)].disk;
        restore_dir_files(disk, &part_log_dir(partition), &snap.log_files);
        restore_dir_files(disk, &part_meta_dir(partition), &snap.meta_files);
        restore_dir_files(disk, &part_snap_dir(partition), &snap.snap_files);
        self.forgotten_tombstones.remove(&(node, partition));
        self.restart_node(node);
        self.report.removed_returns += 1;
        self.note(|| {
            format!("node {node}: returned for partition {partition} with old pre-move disk")
        });
        true
    }

    // -----------------------------------------------------------------------
    // Network framing & message delivery (consensus + node-level gossip)
    // -----------------------------------------------------------------------

    fn observe_consensus_wire_send(&mut self, from: u16, message: &Message) {
        let p = message.partition;
        if p >= self.cfg.partitions {
            return;
        }
        let idx = usize::from(from);
        if idx >= self.nodes.len() {
            return;
        }
        // A non-holder (no replica, no tombstone) must emit no group message
        // at all; a forgotten tombstone may emit only stateless `Body::Epoch`
        // notices; a still-running `MemberRole::Retired` replica (before
        // `Forget`) may emit only `Body::Epoch` notices and passive read-only
        // log/snapshot replies, never any voting, probing, repair-requesting,
        // or consensus-participation frame.
        let is_retired_passive = matches!(
            message.body,
            Body::Epoch { .. }
                | Body::Headers { .. }
                | Body::Repair { .. }
                | Body::InstallSnap { .. }
        );
        let violation = match self.nodes[idx].partitions.get(&p) {
            None => Some(format!(
                "non-holder node {from} emitted group message {:?} for partition {p}",
                message.body
            )),
            Some(PartHost::Tombstone { .. }) if !matches!(message.body, Body::Epoch { .. }) => {
                Some(format!(
                    "tombstone node {from} emitted non-Epoch group message {:?} for partition {p}",
                    message.body
                ))
            }
            Some(PartHost::Running { replica, .. })
                if replica.member_role() == MemberRole::Retired && !is_retired_passive =>
            {
                Some(format!(
                    "retired node {from} emitted active consensus message {:?} for partition {p}",
                    message.body
                ))
            }
            _ => None,
        };
        if let Some(detail) = violation {
            self.broke(FleetRule::NonHolder, Some(p), Some(from), detail);
        }
    }

    fn send_consensus_wire_unchecked(
        &mut self,
        from: u16,
        to: u16,
        t: Nanos,
        message: &Message,
    ) -> bool {
        if usize::from(to) >= self.nodes.len() || to == NO_NODE {
            return false;
        }
        self.encoded.clear();
        if message
            .encode_at(LINK_PROTOCOL_VERSION, &mut self.encoded)
            .is_err()
        {
            return false;
        }
        let bytes = Bytes::copy_from_slice(&self.encoded);
        self.net.send(t, from, to, LINK_PROTOCOL_VERSION, bytes);
        true
    }

    fn send_consensus_wire(&mut self, from: u16, to: u16, t: Nanos, message: &Message) -> bool {
        self.observe_consensus_wire_send(from, message);
        self.send_consensus_wire_unchecked(from, to, t, message)
    }

    fn sync_gossip_stats(&mut self, node_id: u16) {
        let n = &mut self.nodes[usize::from(node_id)];
        let cur = n.gossip.stats();
        let prev = n.prev_gossip_stats;
        self.report.gossip_pushes += cur.pushes_sent.saturating_sub(prev.pushes_sent);
        self.report.gossip_digests += cur.digests_sent.saturating_sub(prev.digests_sent);
        self.report.gossip_diffs += cur.diffs_sent.saturating_sub(prev.diffs_sent);
        let cur_at_limit = cur
            .entries_at_limit
            .saturating_add(cur.entries_dropped_count_limit);
        self.report.at_limit_seen += cur_at_limit.saturating_sub(n.prev_gossip_at_limit);
        n.prev_gossip_at_limit = cur_at_limit;
        n.prev_gossip_stats = cur;
    }

    fn send_gossip_message(&mut self, from: u16, to: u16, t: Nanos, msg: &Message) -> bool {
        if usize::from(to) >= self.nodes.len() || to == from || to == NO_NODE {
            return false;
        }
        self.encoded.clear();
        if msg
            .encode_at(LINK_PROTOCOL_VERSION, &mut self.encoded)
            .is_err()
        {
            return false;
        }
        if self
            .rng
            .chance(self.gossip_corrupt.0, self.gossip_corrupt.1)
            && !self.encoded.is_empty()
        {
            if self.rng.chance(1, 2) && self.encoded.len() > 2 {
                let cut = self.rng.range(1, (self.encoded.len() - 1) as u64) as usize;
                self.encoded.truncate(cut);
            } else {
                self.encoded[0] ^= 0x80;
            }
        }
        let bytes = Bytes::copy_from_slice(&self.encoded);
        self.net.send(t, from, to, LINK_PROTOCOL_VERSION, bytes);
        true
    }

    fn send_gossip_outbound(&mut self, from: u16, outbound: Vec<GossipOutbound>, t: Nanos) {
        for item in outbound {
            let _ = self.send_gossip_message(from, item.to, t, &item.message);
        }
    }

    fn emit_link_up_digests(&mut self, node_id: u16, t: Nanos) {
        let idx = usize::from(node_id);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
            return;
        }
        let peers = self.gossip_peers_of(node_id);
        let mut outbound = Vec::with_capacity(peers.len());
        for peer in peers {
            outbound.push(self.nodes[idx].gossip.on_link_up(peer));
        }
        self.sync_gossip_stats(node_id);
        self.send_gossip_outbound(node_id, outbound, t);
    }

    /// Directly sends a raw consensus [`Message`] from `from` to `to` over the
    /// simulated network (useful in directed tests of [`FleetRule::NonHolder`]
    /// and [`FleetRule::Returned`]).
    pub fn send_raw_group_message_to(&mut self, from: u16, to: u16, message: &Message) {
        let _ = self.send_consensus_wire_unchecked(from, to, self.now, message);
    }

    fn deliver_net(&mut self, t: Nanos, from: u16, to: u16, version: u16, bytes: Bytes) {
        let idx = usize::from(to);
        if self.nodes[idx].down {
            return;
        }
        if self.nodes[idx].stalled_until.is_some() {
            if self.nodes[idx].inbox.len() < INBOX_CAP {
                self.nodes[idx].inbox.push_back((from, version, bytes));
            }
            return;
        }
        self.receive_wire(from, to, version, &bytes, t);
    }

    fn receive_wire(&mut self, from: u16, to: u16, version: u16, bytes: &Bytes, t: Nanos) {
        let Ok(msg) = Message::decode_at(version, bytes) else {
            self.report.gossip_crc_errors += 1;
            self.mix(0xc4c0 ^ u64::from(to));
            return;
        };
        if matches!(
            msg.body,
            Body::GossipPush { .. } | Body::GossipDigest { .. } | Body::GossipDiff { .. }
        ) {
            if msg.cluster_id != FLEET_CLUSTER || msg.from == to || msg.from == NO_NODE {
                return;
            }
            if matches!(msg.body, Body::GossipDigest { .. })
                && usize::from(msg.from) < self.nodes.len()
                && self.node_partition_count(msg.from) == 0
            {
                self.nodes[usize::from(to)]
                    .feed_subscribers
                    .insert(msg.from);
            }
            let local_now = self.local(to, t);
            let peers = self.gossip_peers_of(to);
            let outcome = self.nodes[usize::from(to)]
                .gossip
                .handle_peer_message(&msg, local_now, &peers);
            if matches!(outcome.rejected, Some(GossipDropReason::Malformed(_))) {
                self.report.gossip_crc_errors += 1;
                self.mix(0xc4c0 ^ u64::from(to));
            }
            self.sync_gossip_stats(to);
            let idx = usize::from(to);
            for &p in &outcome.adopted_partitions {
                let before = self.nodes[idx].last_table_entry.get(&p).cloned();
                if let Some(after) = self.nodes[idx]
                    .gossip
                    .table()
                    .get(p)
                    .map(|s| s.entry().clone())
                {
                    self.verify_table_transition(to, p, before.as_ref(), &after, false, false);
                }
            }
            self.send_gossip_outbound(to, outcome.outbound, t);
            let mut touched: BTreeSet<u32> = outcome.adopted_partitions.into_iter().collect();
            touched.extend(
                self.nodes[usize::from(to)]
                    .gossip
                    .offered_disagreement_partitions(),
            );
            for p in touched {
                if self.nodes[usize::from(to)].partitions.contains_key(&p) {
                    self.publish_own_entry(to, p, t);
                }
            }
            return;
        }
        if msg.cluster_id != FLEET_CLUSTER {
            return;
        }
        let p = msg.partition;
        if p >= self.cfg.partitions {
            return;
        }
        let idx = usize::from(to);

        // Non-holder / tombstone handling (audited independently by
        // `observe_consensus_wire_send` whenever any node transmits).
        enum RecvHost {
            Missing,
            Tombstone(GroupArea),
            Running,
        }
        let recv_host = match self.nodes[idx].partitions.get(&p) {
            None => RecvHost::Missing,
            Some(PartHost::Tombstone { area, .. }) => RecvHost::Tombstone(area.clone()),
            Some(PartHost::Running { .. }) => RecvHost::Running,
        };
        match recv_host {
            RecvHost::Missing => {
                if self.defect == Some(FleetDefect::NonHolderActsOnGroupMessage) {
                    let bogus = Message::in_epoch(
                        FLEET_CLUSTER,
                        p,
                        to,
                        msg.epoch,
                        0,
                        msg.view,
                        Body::StartViewChange,
                    );
                    let _ = self.send_consensus_wire(to, from, t, &bogus);
                }
                return;
            }
            RecvHost::Tombstone(area) => {
                if let Some(reply) = retired_notice(FLEET_CLUSTER, p, &area, &msg)
                    && self.send_consensus_wire(to, msg.from, t, &reply)
                {
                    self.report.retired_notices_sent += 1;
                }
                return;
            }
            RecvHost::Running => {}
        }

        let local_now = self.local(to, t);
        let wall = local_now / MS;
        // Check for wrong-stint same-epoch message on an active member (Returned).
        let wrong_same_epoch_stint = matches!(
            self.nodes[idx].partitions.get(&p),
            Some(PartHost::Running { replica, .. })
                if replica.role() != Role::Stopped
                    && !replica.is_idle()
                    && msg.from != to
                    && msg.from != NO_NODE
                    && msg.epoch == replica.epoch()
                    && !matches!(msg.body, Body::Epoch { .. })
                    && replica
                        .member_list()
                        .position_of_node(msg.from)
                        .is_some_and(|pos| replica.member_list().stint(pos) != msg.stint)
        );
        let before_mm = match self.nodes[idx].partitions.get(&p) {
            Some(PartHost::Running { replica, .. }) => replica.counters().stint_mismatches,
            _ => 0,
        };
        let was_crossing = match self.nodes[idx].partitions.get(&p) {
            Some(PartHost::Running { replica, .. }) => replica.is_crossing(),
            _ => false,
        };

        self.out.clear();
        let mut stint_bad = false;
        if let Some(PartHost::Running { replica, .. }) = self.nodes[idx].partitions.get_mut(&p) {
            replica.set_peer_version(from, version);
            replica.set_wall(wall);
            replica.receive(local_now, msg, &mut self.out);
            if wrong_same_epoch_stint {
                let after_mm = replica.counters().stint_mismatches;
                let bad_out = self.out.iter().any(|o| {
                    !matches!(
                        o,
                        Output::Send { message, .. } if matches!(message.body, Body::Epoch { .. })
                    )
                });
                stint_bad = bad_out
                    || (!was_crossing && after_mm == before_mm)
                    || (was_crossing && !self.out.is_empty() && after_mm == before_mm);
            }
        }
        if stint_bad {
            self.broke(
                FleetRule::Returned,
                Some(p),
                Some(to),
                format!("node {to} acted on a same-epoch message from wrong-stint node {from}"),
            );
        }
        self.carry_out(to, p, t);
    }

    // -----------------------------------------------------------------------
    // Disk stepping & Replica Output handling
    // -----------------------------------------------------------------------

    fn disk_step(&mut self, node_id: u16, partition: u32, t: Nanos) {
        let idx = usize::from(node_id);
        let (done, held_items, sb_ans, stint) = match self.nodes[idx].partitions.get_mut(&partition)
        {
            Some(PartHost::Running { store, stint, .. }) => {
                let done = store.advance(t);
                let held = store.take_held();
                let sb = store.take_sb_answered();
                (done, held, sb, *stint)
            }
            _ => return,
        };
        for h in held_items {
            self.partitions[partition as usize].note_held(node_id, stint, h);
        }
        let Some(done) = done else {
            return;
        };
        if let Some((_state, area_opt)) = sb_ans {
            if let Some(area_bytes) = area_opt
                && let Ok(area) = GroupArea::decode(&area_bytes)
            {
                self.record_committed_group_record(partition, node_id, &area.record);
                if let Some(PartHost::Running {
                    last_durable_epoch, ..
                }) = self.nodes[idx].partitions.get_mut(&partition)
                {
                    *last_durable_epoch = Some(area.record.epoch);
                }
                if area.role == MemberRole::Member {
                    // Promoted learner is no longer a learner.
                    let meta = self.nodes[idx].disk.dir(&part_meta_dir(partition));
                    let _ = remove_learner_move(&*meta);
                    self.nodes[idx].learners.remove(&partition);
                    self.refresh_feeders_for(node_id);
                }
            } else if let Some(PartHost::Running {
                last_durable_epoch, ..
            }) = self.nodes[idx].partitions.get_mut(&partition)
                && last_durable_epoch.is_none()
            {
                *last_durable_epoch = Some(0);
            }
            self.publish_slot(node_id, partition);
        }
        let local_now = self.local(node_id, t);
        let wall = local_now / MS;
        self.out.clear();
        if let Some(PartHost::Running { replica, .. }) =
            self.nodes[idx].partitions.get_mut(&partition)
        {
            replica.set_wall(wall);
            replica.disk_done(local_now, done, &mut self.out);
        }
        self.carry_out(node_id, partition, t);
        self.publish_slot(node_id, partition);
        self.try_submit_hand_out(node_id, partition, t);
    }

    fn carry_out(&mut self, node_id: u16, partition: u32, t: Nanos) {
        let idx = usize::from(node_id);
        let mut out = std::mem::take(&mut self.out);
        let mut should_publish_own = false;
        let mut should_publish_slot = false;
        let mut became_primary = false;
        let mut correction_ready: Option<(u64, Lsn)> = None;

        for o in out.drain(..) {
            match o {
                Output::Send { to, message } => {
                    let _ = self.send_consensus_wire(node_id, to, t, &message);
                }
                Output::Disk(op) => {
                    if let DiskOp::Append { frame, .. }
                    | DiskOp::Replace { frame, .. }
                    | DiskOp::Overwrite { frame, .. } = &op
                        && let Ok((header, mark)) = check_replica_batch_mark(frame)
                    {
                        self.partitions[partition as usize]
                            .batch_frames
                            .insert(batch_header_hash_for(&header, mark), frame.clone());
                    }
                    if let Some(PartHost::Running { store, .. }) =
                        self.nodes[idx].partitions.get_mut(&partition)
                    {
                        store.give(op, t);
                        let held = store.take_held();
                        let stint = match self.nodes[idx].partitions.get(&partition) {
                            Some(PartHost::Running { stint, .. }) => *stint,
                            _ => 0,
                        };
                        for h in held {
                            self.partitions[partition as usize].note_held(node_id, stint, h);
                        }
                    }
                }
                Output::Committed { lsn } => {
                    should_publish_slot = true;
                    self.mix((u64::from(partition) << 32) ^ (lsn.0 << 8) ^ u64::from(node_id));
                    self.on_committed(node_id, partition, lsn);
                }
                Output::ReadReady { id, lsn } => {
                    correction_ready = Some((id, lsn));
                }
                Output::ReadFailed { id, .. } => {
                    if let Some(PartHost::Running {
                        correction_read, ..
                    }) = self.nodes[idx].partitions.get_mut(&partition)
                        && correction_read.is_some_and(|c| c.read_id == id)
                    {
                        *correction_read = None;
                    }
                }
                Output::Role { epoch, view, role } => {
                    should_publish_slot = true;
                    self.mix(
                        0x401E
                            ^ (u64::from(partition) << 24)
                            ^ (view << 4)
                            ^ role as u64
                            ^ u64::from(node_id),
                    );
                    let mut non_member_primary: Option<(MemberRole, u64)> = None;
                    if let Some(PartHost::Running {
                        pending_hand_out,
                        correction_read,
                        replica,
                        ..
                    }) = self.nodes[idx].partitions.get_mut(&partition)
                    {
                        *pending_hand_out = None;
                        *correction_read = None;
                        if role == Role::Primary {
                            if replica.member_role() != MemberRole::Member {
                                non_member_primary = Some((replica.member_role(), replica.stint()));
                            }
                            became_primary = true;
                        }
                    }
                    if let Some((mr, stint)) = non_member_primary {
                        self.broke(
                            FleetRule::Returned,
                            Some(partition),
                            Some(node_id),
                            format!(
                                "non-member role {mr:?} (stint {stint}) reported Primary in ({epoch}, {view})"
                            ),
                        );
                    }
                    if role == Role::Primary {
                        let prev = self.partitions[partition as usize]
                            .primaries
                            .get(&(epoch, view))
                            .copied();
                        if let Some(prev) = prev {
                            if prev != node_id {
                                self.broke(
                                    FleetRule::Agreement,
                                    Some(partition),
                                    Some(node_id),
                                    format!(
                                        "two primaries for ({epoch}, {view}): node {prev} and node {node_id}"
                                    ),
                                );
                            }
                        } else {
                            self.partitions[partition as usize]
                                .primaries
                                .insert((epoch, view), node_id);
                        }
                    }
                    if matches!(role, Role::Primary | Role::Backup) {
                        should_publish_own = true;
                    }
                    if role == Role::Stopped {
                        // Schedule automatic restart after storage stop.
                        let delay = self.rng.range(2 * MS, 25 * MS);
                        self.nodes[idx].restart_at = Some(t + delay);
                    }
                }
                Output::Members {
                    epoch,
                    role,
                    record,
                } => {
                    should_publish_slot = true;
                    if let Ok(rec) = GroupRecord::decode(&record) {
                        self.record_committed_group_record(partition, node_id, &rec);
                        if let Some(addr) = rec.members.address_of(node_id, AddressUse::Client)
                            && let Some(new_gen) = parse_addr_gen(addr)
                            && new_gen != self.nodes[idx].addr_gen
                        {
                            self.nodes[idx].addr_gen = new_gen;
                            let other_parts: Vec<u32> =
                                self.nodes[idx].partitions.keys().copied().collect();
                            for op in other_parts {
                                self.publish_slot(node_id, op);
                            }
                            self.note(|| {
                                format!(
                                    "node {node_id}: rotated listener addresses to gen {new_gen}"
                                )
                            });
                        }
                    }
                    if role == MemberRole::Member {
                        let meta = self.nodes[idx].disk.dir(&part_meta_dir(partition));
                        let _ = remove_learner_move(&*meta);
                        self.nodes[idx].learners.remove(&partition);
                        self.refresh_feeders_for(node_id);
                        should_publish_own = true;
                    }
                    self.note(|| {
                        format!("node {node_id} p={partition}: members epoch {epoch} role {role:?}")
                    });
                }
                Output::Proposed { .. } => {
                    should_publish_slot = true;
                }
                Output::HandOut { epoch, body } => {
                    let local_now = self.local(node_id, t);
                    let view = match self.nodes[idx].partitions.get(&partition) {
                        Some(PartHost::Running { replica, .. }) => replica.view(),
                        _ => 0,
                    };
                    let mut rec = Vec::with_capacity(body.len() + 12);
                    if put_group_record(&mut rec, Timestamp(local_now), &body).is_ok()
                        && let Some(PartHost::Running {
                            pending_hand_out, ..
                        }) = self.nodes[idx].partitions.get_mut(&partition)
                    {
                        *pending_hand_out = Some((epoch, view, Bytes::from(rec)));
                    }
                }
                Output::Retired { epoch, record } => {
                    should_publish_slot = true;
                    if let Ok(rec) = GroupRecord::decode(&record) {
                        self.record_committed_group_record(partition, node_id, &rec);
                    }
                    let meta = self.nodes[idx].disk.dir(&part_meta_dir(partition));
                    let _ = remove_learner_move(&*meta);
                    self.nodes[idx].learners.remove(&partition);
                    let mut held = self.nodes[idx].gossip.held_partitions().clone();
                    held.remove(&partition);
                    self.nodes[idx].gossip.set_held_partitions(held);
                    self.note(|| format!("node {node_id} p={partition}: retired at epoch {epoch}"));
                }
                Output::Installed { lsn } => {
                    should_publish_slot = true;
                    // Seed sink state from the installed counter snapshot while
                    // leaving `view_applied_lsn` untouched so D380 detects
                    // `base_lsn > view_applied_lsn + 1` and marks the view skipped.
                    if let Some((snap_lsn, sum, idem)) =
                        self.load_counter_snapshot(node_id, partition)
                        && let Some(PartHost::Running { follower, .. }) =
                            self.nodes[idx].partitions.get_mut(&partition)
                    {
                        follower.sink_applied_lsn = snap_lsn.max(lsn.0);
                        follower.sink_counter_sum = sum;
                        follower.sink_seen_idem = idem;
                    }
                }
            }
        }
        if self.out.is_empty() {
            self.out = out;
        }
        if should_publish_slot {
            self.publish_slot(node_id, partition);
        }
        if let Some((read_id, _lsn)) = correction_ready {
            self.on_correction_read_ready(node_id, partition, read_id, t);
        }
        if should_publish_own {
            self.publish_own_entry(node_id, partition, t);
        }
        if became_primary {
            self.maybe_start_correction_read(node_id, partition, t);
        }
        self.try_submit_hand_out(node_id, partition, t);
    }

    fn try_submit_hand_out(&mut self, node_id: u16, partition: u32, t: Nanos) {
        let idx = usize::from(node_id);
        let pending = match self.nodes[idx].partitions.get_mut(&partition) {
            Some(PartHost::Running {
                pending_hand_out, ..
            }) => pending_hand_out.take(),
            _ => None,
        };
        let Some((epoch, view, rec)) = pending else {
            return;
        };
        let submit_res = match self.nodes[idx].partitions.get_mut(&partition) {
            Some(PartHost::Running { replica, .. })
                if replica.role() == Role::Primary
                    && replica.epoch() == epoch
                    && replica.view() == view =>
            {
                self.out.clear();
                Some(replica.submit_change(&rec, &mut self.out))
            }
            _ => None,
        };
        match submit_res {
            Some(Ok(_lsn)) => {
                self.carry_out(node_id, partition, t);
            }
            Some(Err(refusal)) if refusal.code == RefusalCode::Overloaded => {
                if let Some(PartHost::Running {
                    pending_hand_out, ..
                }) = self.nodes[idx].partitions.get_mut(&partition)
                {
                    *pending_hand_out = Some((epoch, view, rec));
                }
            }
            Some(Err(refusal)) => {
                self.out.clear();
                if let Some(PartHost::Running { replica, .. }) =
                    self.nodes[idx].partitions.get_mut(&partition)
                {
                    replica.change_refused(refusal.detail, &mut self.out);
                }
                self.carry_out(node_id, partition, t);
            }
            None => {}
        }
    }

    fn record_committed_group_record(
        &mut self,
        partition: u32,
        node_id: u16,
        record: &GroupRecord,
    ) {
        // Core isolation check: no replica may ever adopt a planted wrong record
        // into consensus state. Compare directly via `entry_matches_record` against
        // all planted entries that did not match a genuinely committed record.
        let adopted_planted = self
            .planted_entries
            .iter()
            .any(|pe| pe.partition() == partition && entry_matches_record(pe, record));
        if adopted_planted {
            self.broke(
                FleetRule::Corrected,
                Some(partition),
                Some(node_id),
                format!(
                    "node {node_id} adopted a planted wrong record at epoch {}",
                    record.epoch
                ),
            );
        }
        let conflict = self.partitions[partition as usize]
            .committed_records
            .get(&record.epoch)
            .is_some_and(|prev| prev != record);
        if conflict {
            self.broke(
                FleetRule::Agreement,
                Some(partition),
                Some(node_id),
                format!(
                    "conflicting group records for epoch {} on node {node_id}",
                    record.epoch
                ),
            );
        } else {
            self.partitions[partition as usize]
                .committed_records
                .entry(record.epoch)
                .or_insert_with(|| record.clone());
        }
        let po = &mut self.partitions[partition as usize];
        if record.epoch > po.active_record.epoch {
            po.active_record = record.clone();
            po.registered_owner = None;
        }
    }

    fn on_committed(&mut self, node_id: u16, partition: u32, lsn: Lsn) {
        let idx = usize::from(node_id);
        let floor = self.partitions[partition as usize]
            .applied_to
            .min(self.partitions[partition as usize].quorum_checked_to);
        let (batches, commit_hash, rep_epoch, rep_stint, rep_record) =
            match self.nodes[idx].partitions.get(&partition) {
                Some(PartHost::Running { replica, .. }) => {
                    let mut list = Vec::new();
                    let mut cur = lsn.0;
                    let base = replica.base().0;
                    while cur > base && cur > floor {
                        let Some(b) = replica.batch_holding(Lsn(cur)) else {
                            break;
                        };
                        if b.intact
                            && let Some(h) = b.hash
                        {
                            list.push((b.first.0, b.last.0, h));
                        }
                        cur = b.first.0.saturating_sub(1);
                    }
                    list.reverse();
                    (
                        list,
                        replica.hash_at(lsn),
                        replica.epoch(),
                        replica.stint(),
                        replica.group_record().clone(),
                    )
                }
                _ => return,
            };

        let mut agreement_errs: Vec<String> = Vec::new();

        // Agreement check at commit point.
        if let Some(h) = commit_hash {
            let po = &mut self.partitions[partition as usize];
            if let Some(&prev) = po.committed_hashes.get(&lsn.0) {
                if prev != h {
                    agreement_errs.push(format!(
                        "committed hash mismatch at lsn {}: {prev:#x} vs {h:#x}",
                        lsn.0
                    ));
                }
            } else {
                po.committed_hashes.insert(lsn.0, h);
            }
        }

        // QuorumHeld (checked against the reporting replica's epoch record by
        // exact `(node, stint)`) and contiguous counter application.
        let epoch_record = self.partitions[partition as usize]
            .committed_records
            .get(&rep_epoch)
            .cloned()
            .unwrap_or(rep_record);
        let need = quorum(epoch_record.members.len());
        let in_epoch_record = epoch_record
            .members
            .position_of(node_id, rep_stint)
            .is_some();

        let mut duplicate_count = 0u64;
        {
            let po = &mut self.partitions[partition as usize];
            for &(first, last, hash) in &batches {
                if let Some(&prev) = po.committed_hashes.get(&last) {
                    if prev != hash {
                        agreement_errs.push(format!(
                            "batch hash mismatch at {last}: {prev:#x} vs {hash:#x}"
                        ));
                    }
                } else {
                    po.committed_hashes.insert(last, hash);
                }
                if in_epoch_record
                    && last > po.quorum_checked_to
                    && !po.quorum_checked_ranges.contains_key(&first)
                {
                    let held_by_epoch = epoch_record
                        .members
                        .iter()
                        .filter(|m| po.holds_durable(m.node, m.stint, first, last, hash))
                        .count();
                    if held_by_epoch < need {
                        agreement_errs.push(format!(
                            "committed batch {first}..={last} (epoch {rep_epoch}) held durably by only {held_by_epoch}/{need} epoch members"
                        ));
                    }
                    po.quorum_checked_ranges.insert(first, last);
                    while let Some(&next_last) =
                        po.quorum_checked_ranges.get(&(po.quorum_checked_to + 1))
                    {
                        po.quorum_checked_ranges.remove(&(po.quorum_checked_to + 1));
                        po.quorum_checked_to = next_last;
                    }
                }
                if last > po.applied_to
                    && !po.applied_batches.contains_key(&first)
                    && let Some(frame) = po.batch_frames.get(&hash).cloned()
                {
                    for rec in batch_records(&frame) {
                        if let Some((idem, delta)) = decode_counter_payload(rec) {
                            if po.seen_idem.insert(idem) {
                                po.committed_sum = po.committed_sum.saturating_add(delta);
                            } else {
                                duplicate_count += 1;
                            }
                        }
                    }
                    po.applied_batches.insert(first, last);
                    while let Some(&next_last) = po.applied_batches.get(&(po.applied_to + 1)) {
                        po.applied_batches.remove(&(po.applied_to + 1));
                        po.applied_to = next_last;
                    }
                }
            }
        }
        self.report.commands_duplicate += duplicate_count;
        for detail in agreement_errs {
            self.broke(FleetRule::Agreement, Some(partition), Some(node_id), detail);
        }

        // Acknowledge any client command waiting on `(node_id, lsn, hash)`.
        let mut acked_cmds = Vec::new();
        for (ci, client) in self.clients.iter().enumerate() {
            if let Some(cmd) = client.pending.as_ref()
                && cmd.partition == partition
                && let Some((target, wait_lsn, wait_hash, ref addr)) = cmd.in_flight
                && target == node_id
                && lsn >= wait_lsn
            {
                let matches_hash = match self.nodes[idx].partitions.get(&partition) {
                    Some(PartHost::Running { replica, .. }) => {
                        replica.hash_at(wait_lsn) == Some(wait_hash)
                    }
                    _ => false,
                };
                if matches_hash {
                    acked_cmds.push((ci, cmd.idem_key, cmd.delta, addr.clone()));
                }
            }
        }
        for (ci, idem_key, delta, addr) in acked_cmds {
            self.observe_client_response(node_id, partition, ClientOutcome::Accepted);
            self.clients[ci]
                .routes
                .answered(partition, Some(node_id), &addr);
            self.clients[ci].pending = None;
            let po = &mut self.partitions[partition as usize];
            if po.expected_idem.insert(idem_key, delta).is_none() {
                self.report.commands_acked += 1;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Placement table, own-writes, primary correction, and node-level gossip
    // -----------------------------------------------------------------------

    fn record_table_snapshot(&mut self, node_id: u16) {
        let idx = usize::from(node_id);
        let mut snap = BTreeMap::new();
        for p in 0..self.cfg.partitions {
            if let Some(slot) = self.nodes[idx].gossip.table().get(p) {
                snap.insert(p, slot.entry().clone());
            }
        }
        self.nodes[idx].last_table_entry = snap;
    }

    fn verify_table_transition(
        &mut self,
        node_id: u16,
        partition: u32,
        before: Option<&PlacementEntry>,
        after: &PlacementEntry,
        is_planted: bool,
        confirmed_primary_raise: bool,
    ) {
        // 1. Monotonicity while running (TableOrder).
        if let Some(prev) = before
            && after < prev
        {
            self.broke(
                FleetRule::TableOrder,
                Some(partition),
                Some(node_id),
                format!(
                    "table entry decreased while running: ({}, {}, {:?}) -> ({}, {}, {:?})",
                    prev.count(),
                    prev.epoch(),
                    prev.view(),
                    after.count(),
                    after.epoch(),
                    after.view()
                ),
            );
        }
        let is_known_planted = is_planted || self.planted_hashes.contains(&after.hash());
        if !is_known_planted {
            // 2. Non-planted entry at epoch k must match the committed record at k.
            let ep = u32::try_from(after.epoch()).ok();
            let valid_record = ep.is_some_and(|k| {
                self.partitions[partition as usize]
                    .committed_records
                    .get(&k)
                    .is_some_and(|rec| entry_matches_record(after, rec))
            });
            if !valid_record {
                self.broke(
                    FleetRule::TableOrder,
                    Some(partition),
                    Some(node_id),
                    format!(
                        "non-planted table entry for epoch {} does not match committed record",
                        after.epoch()
                    ),
                );
            }
            // 3. Only confirmed primary in normal status may raise count past max_count_seen.
            let max_seen = self.partitions[partition as usize].max_count_seen;
            if after.count() > max_seen && !confirmed_primary_raise {
                self.broke(
                    FleetRule::TableOrder,
                    Some(partition),
                    Some(node_id),
                    format!(
                        "count rose from {max_seen} to {} without confirmed primary ReadReady",
                        after.count()
                    ),
                );
            }
        }
        self.nodes[usize::from(node_id)]
            .last_table_entry
            .insert(partition, after.clone());
    }

    /// Independent periodic auditor verifying [`FleetRule::TableOrder`] across
    /// every running node's live placement table (monotonicity against
    /// `last_table_entry`, committed-record authenticity, and count bounds).
    fn audit_table_invariants(&mut self) {
        let node_count = self.cfg.nodes;
        let part_count = self.cfg.partitions;
        let mut violations: Vec<(u32, u16, String)> = Vec::new();
        for n in 0..node_count {
            let idx = usize::from(n);
            if self.nodes[idx].down {
                continue;
            }
            for p in 0..part_count {
                let cur = self.nodes[idx]
                    .gossip
                    .table()
                    .get(p)
                    .map(|s| s.entry().clone());
                let prev = self.nodes[idx].last_table_entry.get(&p).cloned();
                match (prev, cur) {
                    (Some(prev_e), Some(cur_e)) => {
                        if cur_e < prev_e {
                            violations.push((
                                p,
                                n,
                                format!(
                                    "table entry decreased while running: ({}, {}, {:?}) -> ({}, {}, {:?})",
                                    prev_e.count(),
                                    prev_e.epoch(),
                                    prev_e.view(),
                                    cur_e.count(),
                                    cur_e.epoch(),
                                    cur_e.view()
                                ),
                            ));
                        } else if cur_e > prev_e {
                            self.nodes[idx].last_table_entry.insert(p, cur_e.clone());
                        }
                        if !self.planted_hashes.contains(&cur_e.hash()) {
                            let ep = u32::try_from(cur_e.epoch()).ok();
                            let valid_record = ep.is_some_and(|k| {
                                self.partitions[p as usize]
                                    .committed_records
                                    .get(&k)
                                    .is_some_and(|rec| entry_matches_record(&cur_e, rec))
                            });
                            if !valid_record {
                                violations.push((
                                    p,
                                    n,
                                    format!(
                                        "non-planted table entry for epoch {} does not match committed record",
                                        cur_e.epoch()
                                    ),
                                ));
                            }
                            let max_seen = self.partitions[p as usize].max_count_seen;
                            if cur_e.count() > max_seen {
                                violations.push((
                                    p,
                                    n,
                                    format!(
                                        "table entry count {} exceeds max confirmed/planted count {max_seen}",
                                        cur_e.count()
                                    ),
                                ));
                            }
                        }
                    }
                    (Some(prev_e), None) => {
                        violations.push((
                            p,
                            n,
                            format!(
                                "table entry vanished while running (previously epoch {}, count {})",
                                prev_e.epoch(),
                                prev_e.count()
                            ),
                        ));
                    }
                    (None, Some(cur_e)) => {
                        self.nodes[idx].last_table_entry.insert(p, cur_e);
                    }
                    (None, None) => {}
                }
            }
        }
        for (p, n, detail) in violations {
            self.broke(FleetRule::TableOrder, Some(p), Some(n), detail);
        }
    }

    fn own_entry_if_normal(&self, node_id: u16, partition: u32) -> Option<PlacementEntry> {
        let idx = usize::from(node_id);
        let host = self.nodes[idx].partitions.get(&partition)?;
        let PartHost::Running { replica, .. } = host else {
            return None;
        };
        if replica.member_role() != MemberRole::Member
            || !matches!(replica.role(), Role::Primary | Role::Backup)
            || replica.is_healing()
            || replica.is_crossing()
            || !replica.is_anchored()
        {
            return None;
        }
        let leader = replica.leader()?;
        let own_addrs = cluster_addresses_at(node_id, self.nodes[idx].addr_gen);
        record_to_placement_entry(
            partition,
            replica.group_record(),
            replica.view(),
            Some(leader),
            node_id,
            &own_addrs,
            |peer| Some(self.node_peer_addr(peer)),
        )
    }

    fn publish_own_entry(&mut self, node_id: u16, partition: u32, t: Nanos) {
        let Some(own) = self.own_entry_if_normal(node_id, partition) else {
            return;
        };
        let idx = usize::from(node_id);
        let peers = self.gossip_peers_of(node_id);
        let before = self.nodes[idx]
            .gossip
            .table()
            .get(partition)
            .map(|s| s.entry().clone());
        let res = self.nodes[idx].gossip.note_own_partition(own, &peers);
        self.sync_gossip_stats(node_id);
        if let Ok((merged, outbound)) = res {
            if merged == Merged::Adopted
                && let Some(after) = self.nodes[idx]
                    .gossip
                    .table()
                    .get(partition)
                    .map(|s| s.entry().clone())
            {
                self.verify_table_transition(
                    node_id,
                    partition,
                    before.as_ref(),
                    &after,
                    false,
                    false,
                );
            }
            self.send_gossip_outbound(node_id, outbound, t);
        }
        // Level trigger: if this node is primary and slot or offered entry still disagrees, arm check.
        self.maybe_start_correction_read(node_id, partition, t);
    }

    fn maybe_start_correction_read(&mut self, node_id: u16, partition: u32, t: Nanos) {
        let idx = usize::from(node_id);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
            return;
        }
        let Some(own) = self.own_entry_if_normal(node_id, partition) else {
            return;
        };
        let Some(target_hash) = self.nodes[idx].gossip.disagreement_hash(&own) else {
            return;
        };
        // Check AtLimit (u64::MAX cannot be passed; count defect and do nothing).
        if self.nodes[idx]
            .gossip
            .table()
            .get(partition)
            .is_some_and(|s| s.entry().count() == u64::MAX)
        {
            self.report.at_limit_seen += 1;
            return;
        }

        // Planted defect: raise count immediately without waiting for ReadReady.
        if self.defect == Some(FleetDefect::TableOrderUnconfirmedCountRaise) {
            let peers = self.gossip_peers_of(node_id);
            let before = self.nodes[idx]
                .gossip
                .table()
                .get(partition)
                .map(|s| s.entry().clone());
            let res = self.nodes[idx].gossip.correct_own_partition(own, &peers);
            self.sync_gossip_stats(node_id);
            if let Ok((Merged::Adopted, outbound)) = res {
                if let Some(after) = self.nodes[idx]
                    .gossip
                    .table()
                    .get(partition)
                    .map(|s| s.entry().clone())
                {
                    self.verify_table_transition(
                        node_id,
                        partition,
                        before.as_ref(),
                        &after,
                        false,
                        false,
                    );
                }
                self.send_gossip_outbound(node_id, outbound, t);
            }
            return;
        }

        let (is_primary, can_start, epoch, view) = match self.nodes[idx].partitions.get(&partition)
        {
            Some(PartHost::Running {
                replica,
                correction_read,
                last_correction_start,
                ..
            }) => {
                let primary = replica.role() == Role::Primary
                    && replica.member_role() == MemberRole::Member
                    && replica.leader() == Some(node_id)
                    && !replica.is_crossing()
                    && !replica.is_healing()
                    && replica.is_anchored();
                let rate_ok = last_correction_start
                    .is_none_or(|prev| t >= prev.saturating_add(self.cfg.table_interval));
                (
                    primary,
                    correction_read.is_none() && rate_ok,
                    replica.epoch(),
                    replica.view(),
                )
            }
            _ => return,
        };
        if !is_primary || !can_start {
            return;
        }
        let po = &self.partitions[partition as usize];
        let deposed_at_start = po.active_record.epoch > epoch
            || po
                .primaries
                .keys()
                .any(|&(ep, v)| ep > epoch || (ep == epoch && v > view));
        let read_id = self.next_read_id;
        self.next_read_id += 1;
        let local_now = self.local(node_id, t);
        let wall = local_now / MS;
        self.out.clear();
        let accepted = match self.nodes[idx].partitions.get_mut(&partition) {
            Some(PartHost::Running {
                replica,
                correction_read,
                last_correction_start,
                ..
            }) => {
                replica.set_wall(wall);
                *last_correction_start = Some(t);
                if replica.read(local_now, read_id, &mut self.out).is_ok() {
                    *correction_read = Some(PendingCorrection {
                        read_id,
                        epoch,
                        view,
                        target_hash,
                        deposed_at_start,
                    });
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        if accepted {
            self.carry_out(node_id, partition, t);
        }
    }

    fn on_correction_read_ready(&mut self, node_id: u16, partition: u32, read_id: u64, t: Nanos) {
        let idx = usize::from(node_id);
        let pending = match self.nodes[idx].partitions.get_mut(&partition) {
            Some(PartHost::Running {
                correction_read,
                replica,
                ..
            }) => {
                let matched = correction_read.filter(|c| c.read_id == read_id);
                if let Some(c) = matched {
                    *correction_read = None;
                    let still_valid = replica.role() == Role::Primary
                        && replica.member_role() == MemberRole::Member
                        && replica.epoch() == c.epoch
                        && replica.view() == c.view
                        && !replica.is_crossing()
                        && replica.members().open_entry.is_none();
                    still_valid.then_some(c)
                } else {
                    None
                }
            }
            _ => None,
        };
        let Some(c) = pending else {
            return;
        };
        if self.defect == Some(FleetDefect::SuppressPrimaryCorrection) {
            return;
        }
        // Check deposed-primary invariant: a read started after a higher
        // (epoch, view) already existed can never complete ReadReady under
        // quorum intersection. (A read started *before* depose whose quorum
        // reply was generated before depose and delayed across a node stall
        // legitimately linearizes before depose; any newer primary adopts the
        // raised count via `Table::write_own`.)
        if c.deposed_at_start {
            self.broke(
                FleetRule::Corrected,
                Some(partition),
                Some(node_id),
                format!(
                    "deposed primary node {node_id} at ({}, {}) started read after depose and received ReadReady",
                    c.epoch, c.view
                ),
            );
            return;
        }
        let Some(own) = self.own_entry_if_normal(node_id, partition) else {
            return;
        };
        // Only correct the exact disagreeing entry that armed this read; if a
        // newer entry already replaced the slot/offer in the meantime, do not
        // raise count over it using an earlier read barrier.
        if self.nodes[idx].gossip.disagreement_hash(&own) != Some(c.target_hash) {
            return;
        }
        let peers = self.gossip_peers_of(node_id);
        let before = self.nodes[idx]
            .gossip
            .table()
            .get(partition)
            .map(|s| s.entry().clone());
        let res = self.nodes[idx].gossip.correct_own_partition(own, &peers);
        self.sync_gossip_stats(node_id);
        match res {
            Ok((Merged::Adopted, outbound)) => {
                if let Some(after) = self.nodes[idx]
                    .gossip
                    .table()
                    .get(partition)
                    .map(|s| s.entry().clone())
                {
                    let po = &mut self.partitions[partition as usize];
                    po.max_count_seen = po.max_count_seen.max(after.count());
                    self.verify_table_transition(
                        node_id,
                        partition,
                        before.as_ref(),
                        &after,
                        false,
                        true,
                    );
                    self.report.wrong_entries_corrected += 1;
                    self.mix(0xC044 ^ (u64::from(partition) << 16) ^ after.count());
                    self.note(|| {
                        format!(
                            "node {node_id} p={partition}: primary confirmed ReadReady, raised count to {}",
                            after.count()
                        )
                    });
                }
                self.send_gossip_outbound(node_id, outbound, t);
            }
            Ok((Merged::AtLimit, _)) => {
                self.report.at_limit_seen += 1;
            }
            _ => {}
        }
    }

    fn refresh_feeders_single(&mut self, node_id: u16) {
        let idx = usize::from(node_id);
        let holds_any = !self.nodes[idx].gossip.held_partitions().is_empty();
        // Remove previous feeder subscription made by `node_id`.
        if let Some(old) = self.nodes[idx].feeder_peer.take()
            && usize::from(old) < self.nodes.len()
        {
            self.nodes[usize::from(old)]
                .feed_subscribers
                .remove(&node_id);
        }
        if holds_any {
            return;
        }
        // Empty node: pick one deterministic feeder peer via PlacementGossip.
        let mut candidates: Vec<u16> = (0..self.cfg.nodes)
            .filter(|&other| {
                other != node_id
                    && !self.nodes[usize::from(other)]
                        .gossip
                        .held_partitions()
                        .is_empty()
            })
            .collect();
        if candidates.is_empty() {
            candidates = (0..self.cfg.nodes).filter(|&o| o != node_id).collect();
        }
        if let Some(feeder) = self.nodes[idx].gossip.pick_feeder(&candidates) {
            self.nodes[usize::from(feeder)]
                .feed_subscribers
                .insert(node_id);
            self.nodes[idx].feeder_peer = Some(feeder);
        }
    }

    fn refresh_feeders_for(&mut self, node_id: u16) {
        self.refresh_feeders_single(node_id);
        let idx = usize::from(node_id);
        if self.nodes[idx].gossip.held_partitions().is_empty() {
            // Re-wire any empty nodes that were subscribed to `node_id` now
            // that `node_id` holds zero partitions itself.
            let displaced: Vec<u16> = std::mem::take(&mut self.nodes[idx].feed_subscribers)
                .into_iter()
                .collect();
            for sub in displaced {
                self.refresh_feeders_single(sub);
            }
        }
    }

    fn refresh_all_feeders(&mut self) {
        for n in 0..self.cfg.nodes {
            self.refresh_feeders_single(n);
        }
    }

    fn gossip_peers_of(&self, node_id: u16) -> Vec<u16> {
        let idx = usize::from(node_id);
        let mut peers = BTreeSet::new();
        // 1. Sharing-graph peers across every partition held by this node.
        for (&p, host) in &self.nodes[idx].partitions {
            if let PartHost::Running { replica, .. } = host {
                for m in replica.member_list().iter() {
                    if m.node != node_id && usize::from(m.node) < self.nodes.len() {
                        peers.insert(m.node);
                    }
                }
                if let Some(slot) = self.nodes[idx].gossip.table().get(p) {
                    for m in slot.entry().members() {
                        if m.node() != node_id && usize::from(m.node()) < self.nodes.len() {
                            peers.insert(m.node());
                        }
                    }
                }
            }
        }
        // 2. Active learners on this node or targeting partitions held by this node.
        for m in &self.active_moves {
            let p = m.task.partition();
            if self.nodes[idx].partitions.contains_key(&p) {
                if let Some(to) = m.task.to_node()
                    && to != node_id
                {
                    peers.insert(to);
                }
                if let Some(from) = m.task.source_node()
                    && from != node_id
                {
                    peers.insert(from);
                }
            }
        }
        // 3. Single feeder link (for empty nodes) and feed subscribers (empty nodes fed by us).
        if let Some(f) = self.nodes[idx].feeder_peer
            && f != node_id
        {
            peers.insert(f);
        }
        for &s in &self.nodes[idx].feed_subscribers {
            if s != node_id {
                peers.insert(s);
            }
        }
        peers.into_iter().collect()
    }

    fn tick_node_gossip(&mut self, node_id: u16, t: Nanos) {
        let idx = usize::from(node_id);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
            return;
        }
        // Periodic digest (one peer round-robin) + node heartbeat mark + level-triggered correction re-check.
        if t >= self.nodes[idx].next_gossip_tick_at {
            self.nodes[idx].next_gossip_tick_at = t.saturating_add(self.cfg.table_interval);
            let peers = self.gossip_peers_of(node_id);
            let unheard: Vec<u16> = peers
                .iter()
                .copied()
                .filter(|&peer| {
                    self.net.is_cut(peer, node_id) || self.nodes[usize::from(peer)].down
                })
                .collect();
            self.nodes[idx].node_counter += 1;
            let offered = self.nodes[idx].gossip.own_version_offered();
            let prev_unheard = self.nodes[idx]
                .gossip
                .table()
                .node(node_id)
                .map(|s| s.entry().unheard().to_vec())
                .unwrap_or_default();
            if self.nodes[idx].node_version <= offered {
                self.nodes[idx].node_version = offered.saturating_add(1);
            }
            if prev_unheard != unheard {
                self.nodes[idx].node_version = self.nodes[idx].node_version.saturating_add(1);
            }
            let mut outbound = Vec::new();
            if let Ok(ne) = NodeEntry::new(
                node_id,
                self.nodes[idx].node_version,
                self.nodes[idx].node_counter,
                false,
                true,
                unheard,
            ) {
                let (_, note_out) = self.nodes[idx].gossip.note_own_node(ne, true, &peers);
                outbound.extend(note_out);
            }
            if let Some(digest_out) = self.nodes[idx].gossip.next_digest_peer(&peers) {
                outbound.push(digest_out);
            }
            self.sync_gossip_stats(node_id);
            self.send_gossip_outbound(node_id, outbound, t);

            // Re-evaluate primary correction check for every held partition
            // whose slot or offered disagreement still disagrees.
            let held_parts: Vec<u32> = self.nodes[idx].partitions.keys().copied().collect();
            for p in held_parts {
                self.publish_own_entry(node_id, p, t);
                self.maybe_start_correction_read(node_id, p, t);
            }
        }
        // Throttled fleet.hints flush via PlacementGossip.
        let meta_dir = self.nodes[idx].disk.dir(NODE_META_DIR);
        let _ = self.nodes[idx].gossip.flush_hints(&*meta_dir, t);
        self.sync_gossip_stats(node_id);
    }

    // -----------------------------------------------------------------------
    // Planting wrong placement entries (for Corrected & Routes verification)
    // -----------------------------------------------------------------------

    fn build_wrong_entry(&self, partition: u32, kind: WrongEntryKind) -> Option<PlacementEntry> {
        let active = &self.partitions[partition as usize].active_record;
        let cur_max_count = self
            .nodes
            .iter()
            .filter_map(|n| n.gossip.table().get(partition).map(|s| s.entry().count()))
            .max()
            .unwrap_or(0);
        let cur_best = self
            .nodes
            .iter()
            .filter_map(|n| n.gossip.table().get(partition).map(|s| s.entry().clone()))
            .max();
        let bogus_members = || -> Vec<PlacementMember> {
            // Pick members differing from active (rotate node numbers).
            let mut list = Vec::new();
            let total = self.cfg.nodes;
            let want = active.members.len().min(usize::from(total));
            let mut candidate = (active.members.node(0) + 1) % total;
            while list.len() < want {
                let addr_gen = self.nodes[usize::from(candidate)].addr_gen;
                let addrs = vec![
                    PlacementAddress::new(USE_PEER, &peer_addr_at(candidate, addr_gen))
                        .expect("addr"),
                    PlacementAddress::new(USE_CLIENT, &client_addr_at(candidate, addr_gen))
                        .expect("addr"),
                    PlacementAddress::new(USE_ADMIN, &admin_addr_at(candidate, addr_gen))
                        .expect("addr"),
                ];
                list.push(
                    PlacementMember::new(candidate, 9_999 + u64::from(candidate), addrs)
                        .expect("member"),
                );
                candidate = (candidate + 1) % total;
            }
            list
        };

        match kind {
            WrongEntryKind::WrongEpoch => {
                let members = placement_members_from_cluster(&active.members);
                let leader = members.first().map(PlacementMember::node);
                PlacementEntry::new(
                    partition,
                    cur_max_count,
                    u64::from(active.epoch).saturating_add(5),
                    Some(0),
                    leader,
                    members,
                )
                .ok()
            }
            WrongEntryKind::WrongRecord => {
                let members = bogus_members();
                let leader = members.first().map(PlacementMember::node);
                PlacementEntry::new(
                    partition,
                    cur_max_count,
                    u64::from(active.epoch).saturating_add(5),
                    Some(0),
                    leader,
                    members,
                )
                .ok()
            }
            WrongEntryKind::HighCount(bump) => {
                let members = bogus_members();
                let leader = members.first().map(PlacementMember::node);
                let count = cur_max_count.saturating_add(bump.max(1)).min(u64::MAX - 4);
                PlacementEntry::new(
                    partition,
                    count,
                    u64::from(active.epoch).saturating_add(1),
                    Some(0),
                    leader,
                    members,
                )
                .ok()
            }
            WrongEntryKind::EqualRankConflict => {
                let base = cur_best?;
                let count = base.count();
                let epoch = base.epoch();
                let view = base.view();
                // Craft an entry with identical (count, epoch, view) and
                // differing contents whose fnv1a64 hash outranks `base`.
                for salt in 1u64..16_384 {
                    let mut members = bogus_members();
                    let leader = if view.is_some() {
                        members.first().map(PlacementMember::node)
                    } else {
                        None
                    };
                    if let Some(first) = members.first() {
                        let node = first.node();
                        let addrs = first.addresses().to_vec();
                        members[0] =
                            PlacementMember::new(node, 100_000 + salt, addrs).expect("member");
                    }
                    if let Ok(cand) =
                        PlacementEntry::new(partition, count, epoch, view, leader, members)
                        && cand.other_contents(&base)
                        && cand > base
                    {
                        return Some(cand);
                    }
                }
                None
            }
            WrongEntryKind::AtLimit => {
                let members = bogus_members();
                let leader = members.first().map(PlacementMember::node);
                PlacementEntry::new(
                    partition,
                    u64::MAX,
                    u64::from(active.epoch).saturating_add(1),
                    Some(0),
                    leader,
                    members,
                )
                .ok()
            }
        }
    }

    /// Plants a wrong placement entry of `kind` for `partition` into `node`'s
    /// live table and pushes it to `node`'s gossip peers.
    pub fn plant_wrong_entry(
        &mut self,
        node: u16,
        partition: u32,
        kind: WrongEntryKind,
    ) -> Option<PlacementEntry> {
        let entry = self.build_wrong_entry(partition, kind)?;
        if self.plant_raw_entry(node, entry.clone()) {
            Some(entry)
        } else {
            None
        }
    }

    /// Plants an explicit wrong [`PlacementEntry`] into `node`'s live table
    /// (recording it as planted for [`FleetRule::Corrected`]) and pushes it to
    /// `node`'s gossip peers.
    pub fn plant_raw_entry(&mut self, node: u16, entry: PlacementEntry) -> bool {
        let idx = usize::from(node);
        if self.nodes[idx].down {
            return false;
        }
        let p = entry.partition();
        let peers = self.gossip_peers_of(node);
        let before = self.nodes[idx]
            .gossip
            .table()
            .get(p)
            .map(|s| s.entry().clone());
        let Ok((Merged::Adopted, outbound)) = self.nodes[idx]
            .gossip
            .sim_plant_entry(entry.clone(), &peers)
        else {
            self.sync_gossip_stats(node);
            return false;
        };
        self.sync_gossip_stats(node);
        let hash = entry.hash();
        let count = entry.count();
        self.planted_hashes.insert(hash);
        let matches_committed = u32::try_from(entry.epoch())
            .ok()
            .and_then(|ep| self.partitions[p as usize].committed_records.get(&ep))
            .is_some_and(|rec| entry_matches_record(&entry, rec));
        if !matches_committed {
            self.planted_entries.push(entry.clone());
        }
        self.partitions[p as usize].max_count_seen =
            self.partitions[p as usize].max_count_seen.max(count);
        self.planted_wrongs.push(PlantedWrong {
            partition: p,
            hash,
            count,
            t0_view: None,
            healed: false,
            at_limit: count == u64::MAX,
        });
        self.verify_table_transition(node, p, before.as_ref(), &entry, true, false);
        self.report.wrong_entries_planted += 1;
        if count == u64::MAX {
            self.report.at_limit_seen += 1;
        }
        self.mix(0xBAD0 ^ (u64::from(p) << 16) ^ u64::from(node));
        self.note(|| {
            format!(
                "planted wrong entry on node {node} for p={p} (count={}, epoch={})",
                entry.count(),
                entry.epoch()
            )
        });
        let now = self.now;
        self.send_gossip_outbound(node, outbound, now);
        if self.nodes[idx].partitions.contains_key(&p) {
            self.maybe_start_correction_read(node, p, now);
        }
        true
    }

    /// Writes a planted wrong placement entry directly into `node`'s persisted
    /// `fleet.hints` file on disk without pushing it over the network yet, so
    /// a subsequent whole-fleet restart loads the poisoned hint file.
    pub fn plant_wrong_entry_in_hint_only(
        &mut self,
        node: u16,
        partition: u32,
        kind: WrongEntryKind,
    ) -> Option<PlacementEntry> {
        let entry = self.build_wrong_entry(partition, kind)?;
        let idx = usize::from(node);
        let mut copy = self.nodes[idx].gossip.table().clone();
        if !matches!(copy.merge(entry.clone(), Source::Hint), Ok(Merged::Adopted)) {
            return None;
        }
        let meta_dir = self.nodes[idx].disk.dir(NODE_META_DIR);
        save_fleet_hints(&*meta_dir, FLEET_CLUSTER, &copy).ok()?;
        let hash = entry.hash();
        let count = entry.count();
        self.planted_hashes.insert(hash);
        let matches_committed = u32::try_from(entry.epoch())
            .ok()
            .and_then(|ep| {
                self.partitions[partition as usize]
                    .committed_records
                    .get(&ep)
            })
            .is_some_and(|rec| entry_matches_record(&entry, rec));
        if !matches_committed {
            self.planted_entries.push(entry.clone());
        }
        self.partitions[partition as usize].max_count_seen = self.partitions[partition as usize]
            .max_count_seen
            .max(count);
        self.planted_wrongs.push(PlantedWrong {
            partition,
            hash,
            count,
            t0_view: None,
            healed: false,
            at_limit: count == u64::MAX,
        });
        self.report.wrong_entries_planted += 1;
        self.note(|| {
            format!(
                "planted wrong entry in {FLEET_HINTS_NAME} on node {node} for p={partition} (count={}, epoch={})",
                entry.count(),
                entry.epoch()
            )
        });
        Some(entry)
    }

    fn audit_planted_corrections(&mut self) {
        let all_up_and_linked = !self.net.partitioned()
            && self
                .nodes
                .iter()
                .all(|n| !n.down && n.stalled_until.is_none());
        let no_drops = self.net.faults().drop.0 == 0;
        let bound = self
            .cfg
            .table_interval
            .saturating_mul(4)
            .saturating_add(400 * MS);
        let now = self.now;

        let mut violations = Vec::new();
        for plant in &mut self.planted_wrongs {
            if plant.healed || plant.at_limit {
                continue;
            }
            let p = plant.partition;
            let active = &self.partitions[p as usize].active_record;
            // Check whether every node now holds the committed record and all
            // nodes agree on the exact same entry bytes.
            let mut first_bytes: Option<&[u8]> = None;
            let mut all_healed = true;
            for n in &self.nodes {
                let Some(slot) = n.gossip.table().get(p) else {
                    all_healed = false;
                    break;
                };
                let e = slot.entry();
                if self.planted_hashes.contains(&e.hash()) || !entry_matches_record(e, active) {
                    all_healed = false;
                    break;
                }
                match first_bytes {
                    None => first_bytes = Some(e.bytes()),
                    Some(fb) if fb != e.bytes() => {
                        all_healed = false;
                        break;
                    }
                    _ => {}
                }
            }
            if all_healed {
                plant.healed = true;
                continue;
            }
            if !all_up_and_linked || !no_drops {
                plant.t0_view = None;
                continue;
            }
            // Check if p has a normal-status primary in the active epoch with no open entry.
            let mut primary_ev: Option<(u32, u64)> = None;
            for n in &self.nodes {
                if let Some(PartHost::Running { replica, .. }) = n.partitions.get(&p)
                    && replica.role() == Role::Primary
                    && replica.member_role() == MemberRole::Member
                    && replica.epoch() == active.epoch
                    && !replica.is_crossing()
                    && replica.members().open_entry.is_none()
                {
                    primary_ev = Some((replica.epoch(), replica.view()));
                    break;
                }
            }
            match primary_ev {
                Some((ep, v)) => match plant.t0_view {
                    Some((t0, prev_ep, prev_v)) if prev_ep == ep && prev_v == v => {
                        if now >= t0.saturating_add(bound) {
                            violations.push((
                                p,
                                format!(
                                    "planted wrong entry (hash={:#x}, count={}) did not heal on all nodes within {} ms of normal-status primary ({ep}, {v})",
                                    plant.hash,
                                    plant.count,
                                    bound / MS
                                ),
                            ));
                            plant.healed = true;
                        }
                    }
                    _ => {
                        plant.t0_view = Some((now, ep, v));
                    }
                },
                None => {
                    plant.t0_view = None;
                }
            }
        }
        for (p, detail) in violations {
            self.broke(FleetRule::Corrected, Some(p), None, detail);
        }
    }

    // -----------------------------------------------------------------------
    // Simulated operator: MoveStep, join, plan, preferred_leaders, forget
    // -----------------------------------------------------------------------

    fn load_counter_snapshot(
        &self,
        node_id: u16,
        partition: u32,
    ) -> Option<(u64, u64, BTreeSet<u64>)> {
        let dir = self.nodes[usize::from(node_id)]
            .disk
            .dir(&part_snap_dir(partition));
        let mut snap_store = FileSnapshotStore::new(dir).ok()?;
        let (_lsn, bytes) = zr_core::SnapshotStore::latest(&mut snap_store).ok()??;
        decode_counter_snap(&bytes)
    }

    fn replay_local_counter_upto(
        &self,
        node_id: u16,
        partition: u32,
        max_lsn: u64,
    ) -> Option<(u64, u64, BTreeSet<u64>)> {
        let idx = usize::from(node_id);
        let (base, batches) = match self.nodes[idx].partitions.get(&partition) {
            Some(PartHost::Running { replica, .. }) => {
                let b_list: Vec<(u64, u64, bool)> = replica
                    .batches()
                    .filter(|b| b.first.0 > replica.base().0 && b.last.0 <= max_lsn)
                    .map(|b| (b.first.0, b.last.0, b.intact))
                    .collect();
                (replica.base().0, b_list)
            }
            _ => return None,
        };
        let (mut covered, mut sum, mut idem) = if base > 0 {
            let (s_lsn, s_sum, s_idem) = self.load_counter_snapshot(node_id, partition)?;
            (s_lsn.max(base), s_sum, s_idem)
        } else {
            (0, 0, BTreeSet::new())
        };
        let log_dir = part_log_dir(partition);
        let mut last_lsn = covered;
        for (first, last, intact) in batches {
            if !intact || first > last_lsn.saturating_add(1) {
                break;
            }
            let file_bytes = self.nodes[idx]
                .disk
                .undisturbed(|| self.nodes[idx].disk.read_file(&log_dir, &batch_file(first)));
            let Some(frame_bytes) = file_bytes
                .as_deref()
                .and_then(|bytes| bytes.get(BATCH_AT as usize..))
            else {
                break;
            };
            let Ok((_hdr, mark)) = check_replica_batch_mark(frame_bytes) else {
                break;
            };
            if mark == BatchMark::Plain {
                for rec in batch_records(frame_bytes) {
                    if let Some((k, delta)) = decode_counter_payload(rec)
                        && idem.insert(k)
                    {
                        sum = sum.saturating_add(delta);
                    }
                }
            }
            last_lsn = last;
            covered = last;
        }
        if covered == 0 {
            return None;
        }
        Some((covered, sum, idem))
    }

    /// Saves a durable counter snapshot on `node` for `partition` and releases
    /// committed log batches up to that snapshot via `Replica::release`,
    /// advancing `replica.base()` to exercise D380 skipped-view detection and
    /// `AdminCommand::RebuildView`.
    pub fn compact_partition_log(&mut self, node: u16, partition: u32) -> bool {
        let idx = usize::from(node);
        if idx >= self.nodes.len() || self.nodes[idx].down || partition >= self.cfg.partitions {
            return false;
        }
        let (old_base, target) = match self.nodes[idx].partitions.get(&partition) {
            Some(PartHost::Running { replica, .. }) => (
                replica.base().0,
                replica.readable().0.min(replica.commit().0),
            ),
            _ => return false,
        };
        if target <= old_base {
            return false;
        }
        let Some((snap_lsn, sum, idem)) = self.replay_local_counter_upto(node, partition, target)
        else {
            return false;
        };
        if snap_lsn <= old_base {
            return false;
        }
        let payload = encode_counter_snap(snap_lsn, sum, &idem);
        let snap_dir = self.nodes[idx].disk.dir(&part_snap_dir(partition));
        let Ok(mut snap_store) = FileSnapshotStore::new(snap_dir) else {
            return false;
        };
        if snap_store.save(Lsn(snap_lsn), &payload).is_err() {
            return false;
        }
        let now = self.now;
        let local_now = self.local(node, now);
        self.out.clear();
        let new_base = match self.nodes[idx].partitions.get_mut(&partition) {
            Some(PartHost::Running { replica, .. }) => {
                replica.set_wall(local_now / MS);
                replica.snapshot_saved(Lsn(snap_lsn));
                replica.release(local_now, Lsn(snap_lsn), &mut self.out);
                replica.base().0
            }
            _ => return false,
        };
        self.carry_out(node, partition, now);
        self.publish_slot(node, partition);
        new_base > old_base
    }

    fn step_follower(&mut self, node_id: u16, partition: u32) {
        let idx = usize::from(node_id);
        let (base_lsn, commit_lsn, is_healing, batches, view_state, sink_state) =
            match self.nodes[idx].partitions.get(&partition) {
                Some(PartHost::Running {
                    replica, follower, ..
                }) => {
                    let b_list: Vec<(u64, u64, bool)> = replica
                        .batches()
                        .filter(|b| b.last.0 <= replica.commit().0)
                        .map(|b| (b.first.0, b.last.0, b.intact))
                        .collect();
                    (
                        replica.base().0,
                        replica.commit().0,
                        replica.is_healing(),
                        b_list,
                        (
                            follower.view_applied_lsn,
                            follower.view_skipped,
                            follower.views_live,
                        ),
                        (follower.sink_applied_lsn, follower.sinks_live),
                    )
                }
                _ => return,
            };
        let log_dir = part_log_dir(partition);
        let (mut view_applied, mut view_skipped, prev_views_live) = view_state;
        let (mut sink_applied, prev_sinks_live) = sink_state;
        let mut view_updates: Vec<(u64, u64)> = Vec::new();
        let mut sink_updates: Vec<(u64, u64)> = Vec::new();

        // Advance view asynchronously (bounded batches per tick), marking
        // `view_skipped` under D380 whenever `base_lsn > view_applied + 1`.
        if !view_skipped {
            if base_lsn > view_applied.saturating_add(1) {
                view_skipped = true;
            } else {
                let mut applied_now = 0usize;
                for &(first, last, intact) in &batches {
                    if last <= view_applied {
                        continue;
                    }
                    if !intact || first > view_applied.saturating_add(1) {
                        break;
                    }
                    if applied_now >= FOLLOWER_BATCHES_PER_TICK {
                        break;
                    }
                    let file_bytes = self.nodes[idx].disk.undisturbed(|| {
                        self.nodes[idx].disk.read_file(&log_dir, &batch_file(first))
                    });
                    let Some(frame_bytes) = file_bytes
                        .as_deref()
                        .and_then(|bytes| bytes.get(BATCH_AT as usize..))
                    else {
                        break;
                    };
                    let Ok((_hdr, mark)) = check_replica_batch_mark(frame_bytes) else {
                        break;
                    };
                    if mark == BatchMark::Plain {
                        for rec in batch_records(frame_bytes) {
                            if let Some((idem, delta)) = decode_counter_payload(rec) {
                                view_updates.push((idem, delta));
                            }
                        }
                    }
                    view_applied = last;
                    applied_now += 1;
                }
            }
        }

        // Advance sink asynchronously; if compaction moved `base_lsn` ahead of
        // `sink_applied + 1`, load the durable counter snapshot written prior to
        // log release.
        let mut sink_snap: Option<(u64, u64, BTreeSet<u64>)> = None;
        if base_lsn > sink_applied.saturating_add(1)
            && let Some((snap_lsn, sum, idem)) = self.load_counter_snapshot(node_id, partition)
        {
            sink_applied = snap_lsn;
            sink_snap = Some((snap_lsn, sum, idem));
        }
        if base_lsn <= sink_applied.saturating_add(1) {
            let mut applied_now = 0usize;
            for &(first, last, intact) in &batches {
                if last <= sink_applied {
                    continue;
                }
                if !intact || first > sink_applied.saturating_add(1) {
                    break;
                }
                if applied_now >= FOLLOWER_BATCHES_PER_TICK {
                    break;
                }
                let file_bytes = self.nodes[idx]
                    .disk
                    .undisturbed(|| self.nodes[idx].disk.read_file(&log_dir, &batch_file(first)));
                let Some(frame_bytes) = file_bytes
                    .as_deref()
                    .and_then(|bytes| bytes.get(BATCH_AT as usize..))
                else {
                    break;
                };
                let Ok((_hdr, mark)) = check_replica_batch_mark(frame_bytes) else {
                    break;
                };
                if mark == BatchMark::Plain {
                    for rec in batch_records(frame_bytes) {
                        if let Some((idem, delta)) = decode_counter_payload(rec) {
                            sink_updates.push((idem, delta));
                        }
                    }
                }
                sink_applied = last;
                applied_now += 1;
            }
        }

        let new_views_live = !is_healing && !view_skipped && view_applied >= commit_lsn;
        let new_sinks_live = !is_healing && sink_applied >= commit_lsn;
        let changed = view_skipped != view_state.1
            || view_applied != view_state.0
            || sink_applied != sink_state.0
            || new_views_live != prev_views_live
            || new_sinks_live != prev_sinks_live
            || sink_snap.is_some();

        if let Some(PartHost::Running { follower, .. }) =
            self.nodes[idx].partitions.get_mut(&partition)
        {
            follower.view_skipped = view_skipped;
            if !view_skipped {
                for (idem, delta) in view_updates {
                    if follower.view_seen_idem.insert(idem) {
                        follower.view_counter_sum = follower.view_counter_sum.saturating_add(delta);
                    }
                }
                follower.view_applied_lsn = view_applied;
            }
            if let Some((snap_lsn, sum, idem)) = sink_snap {
                follower.sink_applied_lsn = snap_lsn;
                follower.sink_counter_sum = sum;
                follower.sink_seen_idem = idem;
            }
            for (idem, delta) in sink_updates {
                if follower.sink_seen_idem.insert(idem) {
                    follower.sink_counter_sum = follower.sink_counter_sum.saturating_add(delta);
                }
            }
            follower.sink_applied_lsn = sink_applied;
            follower.views_live = new_views_live;
            follower.sinks_live = new_sinks_live;
        }
        if changed {
            self.publish_slot(node_id, partition);
        }
    }

    fn lists_from_fleet_table(&self) -> Option<Lists> {
        let ref_node = self
            .nodes
            .iter()
            .find(|n| !n.down && n.stalled_until.is_none())?;
        Some(Lists::from_table(ref_node.gossip.table()))
    }

    fn would_cut_sharing_graph(&self, partition: u32, from: u16, to: u16) -> bool {
        self.lists_from_fleet_table()
            .is_some_and(|lists| move_cuts_sharing_graph(&lists, partition, from, to))
    }

    fn join_learner_for_move(
        &mut self,
        partition: u32,
        target: u16,
        record: Option<(NodeId, u64)>,
    ) -> Result<u64, JoinAnswer> {
        let idx = usize::from(target);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
            return Err(JoinAnswer::Overloaded);
        }
        let bypass_limit = self.defect == Some(FleetDefect::BypassMaxMoves);
        let effective_limit = if bypass_limit {
            usize::MAX
        } else {
            self.cfg.max_moves
        };
        let node_cfg =
            zr_runtime::GroupConfig::node(FLEET_CLUSTER, target, zr_core::RoutingSeed::NONE)
                .with_max_moves(effective_limit);
        let held = self.nodes[idx].learners.get(&partition).map(|l| {
            (
                l.stint(),
                Some(zr_runtime::LearnerMoveInfo {
                    move_for: zr_runtime::LearnerMove {
                        replace: l.record(),
                    },
                    joined_at_ms: 0,
                }),
            )
        });
        match node_cfg.admit_learner_join(
            partition,
            held,
            self.nodes[idx].learners.len(),
            zr_runtime::LearnerMove { replace: record },
        ) {
            Ok(Some(stint)) => return Ok(stint),
            Ok(None) => {}
            Err(zr_runtime::MembershipError::ConflictingMove {
                existing_stint,
                existing_replace,
                ..
            }) => {
                self.report.joins_refused_other_record += 1;
                return Err(JoinAnswer::Refused(Learner::new(
                    existing_stint,
                    existing_replace,
                )));
            }
            Err(zr_runtime::MembershipError::Overloaded(_)) => {
                self.report.joins_refused_overloaded += 1;
                return Err(JoinAnswer::Overloaded);
            }
            Err(_) => return Err(JoinAnswer::Overloaded),
        }

        let active_rec = self.partitions[partition as usize].active_record.clone();
        // Enforce core `check_join` against any existing durable area / tombstone.
        let decision = match self.nodes[idx].partitions.get(&partition) {
            Some(PartHost::Running { replica, .. }) => replica.check_join(&active_rec),
            Some(PartHost::Tombstone { area, .. }) => check_join(target, Some(area), &active_rec),
            None => check_join(target, None, &active_rec),
        };
        match decision {
            Ok(JoinDecision::ExistingLearner { stint }) => {
                let meta = self.nodes[idx].disk.dir(&part_meta_dir(partition));
                let stored = match read_learner_move(&*meta) {
                    Ok(v) => v,
                    Err(_) => return Err(JoinAnswer::Overloaded),
                };
                match stored {
                    Some((move_stint, info)) if move_stint == stint => {
                        if info.move_for.replace != record {
                            self.report.joins_refused_other_record += 1;
                            return Err(JoinAnswer::Refused(Learner::new(
                                stint,
                                info.move_for.replace,
                            )));
                        }
                    }
                    _ => {
                        let move_info = LearnerMoveInfo {
                            move_for: LearnerMove { replace: record },
                            joined_at_ms: self.local(target, self.now) / MS,
                        };
                        if write_learner_move(&*meta, stint, move_info).is_err() {
                            return Err(JoinAnswer::Overloaded);
                        }
                    }
                }
                self.nodes[idx]
                    .learners
                    .insert(partition, Learner::new(stint, record));
                return Ok(stint);
            }
            Ok(JoinDecision::Fresh | JoinDecision::ReplaceRetired) => {}
            Err(_) => {
                return Err(JoinAnswer::Overloaded);
            }
        }

        let is_replace_retired = matches!(decision, Ok(JoinDecision::ReplaceRetired));
        let stint = self.next_stint();
        let Ok(area) = GroupArea::new_learner(target, stint, active_rec) else {
            return Err(JoinAnswer::Overloaded);
        };
        if is_replace_retired {
            // Clear log and snapshots strictly BEFORE `meta` so a crash
            // mid-teardown never leaves unreferenced data without its retired
            // superblock tombstone.
            self.nodes[idx].disk.wipe(&part_log_dir(partition));
            self.nodes[idx].disk.wipe(&part_snap_dir(partition));
            self.nodes[idx].disk.wipe(&part_meta_dir(partition));
            self.forgotten_tombstones.remove(&(target, partition));
        } else {
            self.nodes[idx].disk.wipe(&part_log_dir(partition));
            self.nodes[idx].disk.wipe(&part_snap_dir(partition));
        }
        let meta = self.nodes[idx].disk.dir(&part_meta_dir(partition));
        let move_info = LearnerMoveInfo {
            move_for: LearnerMove { replace: record },
            joined_at_ms: self.local(target, self.now) / MS,
        };
        // Persist `learner.move` strictly BEFORE formatting the learner
        // superblock so a crash never leaves a learner without its move record.
        if write_learner_move(&*meta, stint, move_info).is_err() {
            return Err(JoinAnswer::Overloaded);
        }
        let (mc_num, mc_den) = self.mid_join_crash;
        if mc_num > 0 && self.rng.chance(mc_num, mc_den) {
            self.crash_node(target);
            let delay = self.rng.range(5 * MS, 30 * MS);
            self.nodes[idx].restart_at = Some(self.now.saturating_add(delay));
            return Err(JoinAnswer::Overloaded);
        }
        let sb_state = SuperblockState {
            cluster_id: FLEET_CLUSTER,
            partition,
            recovering: true,
            ..SuperblockState::default()
        };
        if format_part_with_area(&self.nodes[idx].disk, partition, &sb_state, &area.to_arc())
            .is_err()
        {
            let _ = remove_learner_move(&*meta);
            return Err(JoinAnswer::Overloaded);
        }
        let store_seed = self.rng.next_u64();
        let latency = self.cfg.disk_latency;
        let Ok((mut store, boot)) =
            PartStore::boot(&self.nodes[idx].disk, partition, store_seed, latency)
        else {
            let _ = remove_learner_move(&*meta);
            return Err(JoinAnswer::Overloaded);
        };
        let rcfg = self.replica_config(target, partition, false);
        let now = self.now;
        let local_now = self.local(target, now);
        self.out.clear();
        let Ok(mut replica) = Replica::new(rcfg, boot, local_now, &mut self.out) else {
            let _ = remove_learner_move(&*meta);
            return Err(JoinAnswer::Overloaded);
        };
        replica.set_wall(local_now / MS);
        for peer in 0..self.cfg.nodes {
            if peer != target {
                replica.set_peer_version(peer, LINK_PROTOCOL_VERSION);
            }
        }
        for h in store.take_held() {
            self.partitions[partition as usize].note_held(target, stint, h);
        }
        self.forgotten_tombstones.remove(&(target, partition));
        self.nodes[idx].partitions.insert(
            partition,
            PartHost::Running {
                replica: Box::new(replica),
                store: Box::new(store),
                follower: PartitionFollowerSim::default(),
                stint,
                last_durable_epoch: Some(area.record.epoch),
                pending_hand_out: None,
                correction_read: None,
                last_correction_start: None,
            },
        );
        self.nodes[idx]
            .learners
            .insert(partition, Learner::new(stint, record));
        self.publish_slot(target, partition);
        self.refresh_feeders_for(target);
        self.carry_out(target, partition, now);
        self.audit_move_limits();
        self.note(|| {
            format!("operator: joined node {target} as learner for p={partition} (stint {stint})")
        });
        Ok(stint)
    }

    /// Directly invokes the learner join RPC on `target` for `partition`
    /// carrying the move record `(from, from_stint)`.
    pub fn try_join_learner(
        &mut self,
        partition: u32,
        target: u16,
        from: u16,
        from_stint: u64,
    ) -> Result<u64, JoinAnswer> {
        self.join_learner_for_move(partition, target, Some((from, from_stint)))
    }

    /// Directly invokes the learner drop RPC on `target` for `partition`
    /// expecting move record `(from, from_stint)`.
    pub fn try_drop_learner(
        &mut self,
        partition: u32,
        target: u16,
        from: u16,
        from_stint: u64,
    ) -> bool {
        self.drop_learner_for_move(partition, target, Some((from, from_stint)))
    }

    /// Checks whether an ownerless orphan learner may be swept during
    /// `settle()` once `active_moves` is empty, mirroring the exact production
    /// `MoveStep::cancel` rule (`MembersInfo::settling` + durable view quorum
    /// from `MembersInfo::durable_log_view`).
    fn can_sweep_orphan_learner(&self, partition: u32, target: u16, target_stint: u64) -> bool {
        let po = &self.partitions[partition as usize];
        if po
            .active_record
            .members
            .position_of(target, target_stint)
            .is_some()
        {
            return false;
        }
        let active = &po.active_record;
        let Some(lead) = self.primary_node(partition) else {
            return false;
        };
        let lead_view = match self.nodes[usize::from(lead)].partitions.get(&partition) {
            Some(PartHost::Running { replica, .. }) => {
                let info = replica.members();
                if replica.role() == Role::Primary
                    && info.role == MemberRole::Member
                    && info.record.epoch == active.epoch
                    && !info.settling
                    && !info.pending.as_ref().is_some_and(|p| {
                        p.change
                            .learner()
                            .is_some_and(|l| l.node == target && l.stint == target_stint)
                    })
                    && !info
                        .open_entry
                        .as_ref()
                        .is_some_and(|o| o.proposed.position_of(target, target_stint).is_some())
                {
                    replica.view()
                } else {
                    return false;
                }
            }
            _ => return false,
        };
        let need = quorum(active.members.len());
        let mut attested = 0usize;
        for m in active.members.iter() {
            let n = &self.nodes[usize::from(m.node)];
            if n.down || n.stalled_until.is_some() {
                continue;
            }
            if let Some(PartHost::Running {
                replica,
                last_durable_epoch,
                ..
            }) = n.partitions.get(&partition)
            {
                let info = replica.members();
                if info.role == MemberRole::Member
                    && info.stint == m.stint
                    && info.record.epoch == active.epoch
                    && *last_durable_epoch == Some(active.epoch)
                    && !info.settling
                    && replica.view() == lead_view
                    && info.durable_log_view == Some(lead_view)
                {
                    attested += 1;
                }
            }
        }
        if attested < need {
            return false;
        }
        match self.nodes[usize::from(target)].partitions.get(&partition) {
            Some(PartHost::Running { replica, .. }) => {
                replica.member_role() == MemberRole::Learner && replica.can_drop_partition().is_ok()
            }
            _ => false,
        }
    }

    fn drop_learner_for_move(
        &mut self,
        partition: u32,
        target: u16,
        expected_record: Option<(NodeId, u64)>,
    ) -> bool {
        self.drop_learner_checked(partition, target, None, expected_record)
    }

    fn drop_learner_checked(
        &mut self,
        partition: u32,
        target: u16,
        expected_stint_opt: Option<u64>,
        expected_record: Option<(NodeId, u64)>,
    ) -> bool {
        let idx = usize::from(target);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
            return false;
        }
        let Some(&learner) = self.nodes[idx].learners.get(&partition) else {
            return false;
        };
        if let Some(expected_stint) = expected_stint_opt
            && learner.stint() != expected_stint
        {
            return false;
        }
        let meta = self.nodes[idx].disk.dir(&part_meta_dir(partition));
        let stored_record = match read_learner_move(&*meta) {
            Ok(Some((move_stint, info))) if move_stint == learner.stint() => info.move_for.replace,
            Ok(_) => None,
            Err(_) => return false,
        };
        if stored_record != expected_record {
            if self.defect != Some(FleetDefect::DropOtherMoveLearner) {
                return false;
            }
        } else {
            // Enforce only the real target-node production RPC gate
            // (`POST /admin/members/drop-partition` -> `Replica::can_drop_partition`),
            // with zero simulator-side oracle checks so `MoveStep::cancel` /
            // `MoveStep::give_up` / `MoveStep::next` are exercised directly.
            let target_ok = match self.nodes[idx].partitions.get(&partition) {
                Some(PartHost::Running { replica, .. }) => {
                    replica.member_role() == MemberRole::Learner
                        && replica.can_drop_partition().is_ok()
                }
                _ => false,
            };
            if !target_ok {
                return false;
            }
        }
        self.nodes[idx].partitions.remove(&partition);
        self.nodes[idx].learners.remove(&partition);
        let mut held = self.nodes[idx].gossip.held_partitions().clone();
        held.remove(&partition);
        self.nodes[idx].gossip.set_held_partitions(held);
        self.publish_slot(target, partition);
        let disk = &self.nodes[idx].disk;
        for d in [
            part_log_dir(partition),
            part_meta_dir(partition),
            part_snap_dir(partition),
        ] {
            disk.wipe(&d);
        }
        let active_epoch = self.partitions[partition as usize].active_record.epoch;
        self.dropped_learners
            .push((partition, target, learner.stint(), active_epoch));
        self.learner_drops.push(LearnerDropEvent {
            partition,
            target,
            dropped_record: stored_record,
            requested_record: expected_record,
        });
        self.refresh_feeders_for(target);
        self.audit_move_limits();
        self.note(|| format!("operator: dropped learner p={partition} on node {target}"));
        true
    }

    /// Returns the list of active members of `partition` that currently report
    /// durable adoption of `epoch` or higher.
    fn durable_members_at_epoch(&self, partition: u32, epoch: u32) -> Vec<u16> {
        let active = &self.partitions[partition as usize].active_record;
        if active.epoch < epoch {
            return Vec::new();
        }
        let mut out = Vec::new();
        for m in active.members.iter() {
            let n = &self.nodes[usize::from(m.node)];
            if n.down || n.stalled_until.is_some() {
                continue;
            }
            if let Some(PartHost::Running {
                replica,
                last_durable_epoch,
                ..
            }) = n.partitions.get(&partition)
                && replica.stint() == m.stint
                && replica.epoch() >= epoch
                && last_durable_epoch.is_some_and(|ep| ep >= epoch)
            {
                out.push(m.node);
            }
        }
        out
    }

    /// Independent observer verifying [`FleetRule::Forgotten`] after a forget
    /// operation completes: durable majority of the retiring epoch's member list
    /// AND preserved retired superblock tombstone on disk.
    fn audit_forget_event(&mut self, node: u16, partition: u32, retired_epoch: u32) {
        let need = quorum(
            self.partitions[partition as usize]
                .active_record
                .members
                .len(),
        );
        let durable = self.durable_members_at_epoch(partition, retired_epoch);
        if durable.len() < need {
            self.broke(
                FleetRule::Forgotten,
                Some(partition),
                Some(node),
                format!(
                    "deleted retired node {node}'s data for p={partition} at epoch {retired_epoch} with only {}/{need} new-list members durable",
                    durable.len()
                ),
            );
        }
        let tombstone_ok = read_tombstone_area(&self.nodes[usize::from(node)].disk, partition)
            .is_some_and(|a| a.role == MemberRole::Retired && a.record.epoch >= retired_epoch);
        if !tombstone_ok {
            self.broke(
                FleetRule::Forgotten,
                Some(partition),
                Some(node),
                format!(
                    "forgetting retired p={partition} on node {node} did not preserve its retired superblock tombstone"
                ),
            );
        }
    }

    /// Deletes a retired replica's log and snapshot data on `node` for
    /// `partition`, keeping its retired superblock tombstone intact.
    ///
    /// Enforces [`FleetRule::Forgotten`]: refuses unless a majority of the next
    /// epoch's member list has durably adopted the retiring epoch (unless
    /// [`FleetDefect::ForgetBeforeMajority`] is armed).
    pub fn forget_retired_node(&mut self, node: u16, partition: u32) -> bool {
        let idx = usize::from(node);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
            return false;
        }
        let area = match self.nodes[idx].partitions.get(&partition) {
            Some(PartHost::Running {
                replica,
                last_durable_epoch,
                ..
            }) if replica.member_role() == MemberRole::Retired
                && last_durable_epoch.is_some_and(|ep| ep >= replica.epoch()) =>
            {
                GroupArea::decode(&replica.area_bytes()).ok()
            }
            Some(PartHost::Tombstone {
                forgotten: true, ..
            }) => return true,
            Some(PartHost::Tombstone {
                area,
                forgotten: false,
            }) => Some(area.clone()),
            _ => None,
        };
        let Some(area) = area else {
            return false;
        };
        let retired_epoch = area.record.epoch;
        let snaps: Vec<PartitionMembers> = (0..self.cfg.nodes)
            .filter_map(|peer| {
                let pn = &self.nodes[usize::from(peer)];
                if pn.down || pn.stalled_until.is_some() {
                    return None;
                }
                if peer != node && (self.net.is_cut(node, peer) || self.net.is_cut(peer, node)) {
                    return None;
                }
                pn.published.get(&partition).cloned()
            })
            .collect();
        let target = forget_target_record(&area.record, &snaps);
        let majority_durable = check_forget_quorum(&target, &snaps).is_ok();

        if !majority_durable && self.defect != Some(FleetDefect::ForgetBeforeMajority) {
            return false;
        }

        // Delete log and snap directories; keep meta superblock tombstone!
        let disk = &self.nodes[idx].disk;
        disk.wipe(&part_log_dir(partition));
        disk.wipe(&part_snap_dir(partition));
        let _ = remove_learner_move(&*disk.dir(&part_meta_dir(partition)));
        if self.defect == Some(FleetDefect::ForgetWipesTombstone) {
            disk.wipe(&part_meta_dir(partition));
        }

        self.nodes[idx].partitions.insert(
            partition,
            PartHost::Tombstone {
                area,
                forgotten: true,
            },
        );
        self.nodes[idx].learners.remove(&partition);
        let mut held = self.nodes[idx].gossip.held_partitions().clone();
        held.remove(&partition);
        self.nodes[idx].gossip.set_held_partitions(held);
        self.publish_slot(node, partition);
        self.forgotten_tombstones
            .insert((node, partition), retired_epoch);
        self.refresh_feeders_for(node);
        self.report.retired_forgotten += 1;
        self.audit_forget_event(node, partition, retired_epoch);
        self.mix(0xF046 ^ (u64::from(partition) << 16) ^ u64::from(node));
        self.note(|| {
            format!(
                "operator: forgot retired p={partition} on node {node} (epoch {retired_epoch}, tombstone kept)"
            )
        });
        true
    }

    fn admin_delay(&mut self) -> Nanos {
        let (lo, hi) = self.cfg.net.latency;
        let lo = lo.max(1);
        let hi = hi.max(lo);
        self.rng.range(lo, hi)
    }

    fn send_admin_env(
        &mut self,
        from: Option<u16>,
        to: Option<u16>,
        to_addr: Option<&str>,
        payload: AdminPayload,
    ) -> bool {
        let now = self.now;
        let resolved_to = match (to, to_addr) {
            (_, Some(addr)) => {
                let Some(nid) = self.resolve_admin_addr(addr) else {
                    return false;
                };
                Some(nid)
            }
            (Some(nid), None) => {
                if usize::from(nid) >= self.nodes.len() {
                    return false;
                }
                Some(nid)
            }
            (None, None) => None,
        };
        if let Some(dst) = resolved_to {
            if self.nodes[usize::from(dst)].down {
                return false;
            }
            if let Some(src) = from
                && src != dst
                && (self.net.is_cut(src, dst) || self.net.is_cut(dst, src))
            {
                return false;
            }
        }
        let faults = self.net.faults().clone();
        if !self.calmed && faults.drop.0 > 0 && self.rng.chance(faults.drop.0, faults.drop.1) {
            return true;
        }
        let mut delay = self.admin_delay();
        if !self.calmed
            && faults.hold.0 > 0
            && faults.max_hold > 0
            && self.rng.chance(faults.hold.0, faults.hold.1)
        {
            delay = delay.saturating_add(self.rng.below(faults.max_hold + 1));
        }
        let seq = self.next_admin_seq;
        self.next_admin_seq += 1;
        self.admin_wire.push(Reverse(AdminEnvelope {
            deliver_at: now.saturating_add(delay),
            seq,
            from,
            to: resolved_to,
            payload,
        }));
        true
    }

    fn deliver_admin_env(&mut self, env: AdminEnvelope, t: Nanos) {
        let prev_now = self.now;
        self.now = t;
        if let Some(dst) = env.to {
            let idx = usize::from(dst);
            if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
                self.now = prev_now;
                return;
            }
        }
        match env.payload {
            AdminPayload::GetMembersReq {
                req_id,
                op_id,
                partition,
            } => {
                let Some(dst) = env.to else {
                    self.now = prev_now;
                    return;
                };
                // Sample published state strictly at arrival time `t_arrive`.
                let snap = self.nodes[usize::from(dst)]
                    .published
                    .get(&partition)
                    .cloned()
                    .unwrap_or(PartitionMembers {
                        partition,
                        cluster_id: FLEET_CLUSTER,
                        node: dst,
                        state: PartitionSlotState::Empty,
                    });
                let _ = self.send_admin_env(
                    Some(dst),
                    None,
                    None,
                    AdminPayload::GetMembersResp {
                        req_id,
                        op_id,
                        from: dst,
                        result: Ok(snap),
                    },
                );
            }
            AdminPayload::SubmitReq { req_id, op_id, cmd } => {
                let Some(dst) = env.to else {
                    self.now = prev_now;
                    return;
                };
                let result = self.nodes[usize::from(dst)]
                    .admin
                    .enqueue(cmd)
                    .map_err(|_| AdminRpcErr::Overloaded);
                let _ = self.send_admin_env(
                    Some(dst),
                    None,
                    None,
                    AdminPayload::SubmitResp {
                        req_id,
                        op_id,
                        result,
                    },
                );
            }
            AdminPayload::PollReq {
                req_id,
                op_id,
                cmd_id,
            } => {
                let Some(dst) = env.to else {
                    self.now = prev_now;
                    return;
                };
                let status = self.nodes[usize::from(dst)].admin.status(cmd_id);
                let _ = self.send_admin_env(
                    Some(dst),
                    None,
                    None,
                    AdminPayload::PollResp {
                        req_id,
                        op_id,
                        cmd_id,
                        result: Ok(status),
                    },
                );
            }
            AdminPayload::PeerGetMembersReq {
                forget_id,
                partition,
            } => {
                let Some(dst) = env.to else {
                    self.now = prev_now;
                    return;
                };
                let Some(src) = env.from else {
                    self.now = prev_now;
                    return;
                };
                let snap = self.nodes[usize::from(dst)]
                    .published
                    .get(&partition)
                    .cloned();
                let _ = self.send_admin_env(
                    Some(dst),
                    Some(src),
                    None,
                    AdminPayload::PeerGetMembersResp {
                        forget_id,
                        from: dst,
                        snap,
                    },
                );
            }
            AdminPayload::PeerGetMembersResp {
                forget_id,
                from,
                snap,
            } => {
                let Some(dst) = env.to else {
                    self.now = prev_now;
                    return;
                };
                if let Some(pf) = self.nodes[usize::from(dst)].admin.in_flight_forget.as_mut()
                    && pf.forget_id == forget_id
                    && pf.expected.remove(&from)
                    && let Some(s) = snap
                {
                    pf.snaps.push(s);
                }
            }
            AdminPayload::ViewSnapReq {
                rebuild_id,
                partition,
                ..
            } => {
                let Some(dst) = env.to else {
                    self.now = prev_now;
                    return;
                };
                let Some(src) = env.from else {
                    self.now = prev_now;
                    return;
                };
                let snap = match self.nodes[usize::from(dst)].partitions.get(&partition) {
                    Some(PartHost::Running {
                        replica, follower, ..
                    }) if replica.member_role() == MemberRole::Member
                        && !follower.view_skipped
                        && follower.view_applied_lsn >= replica.base().0 =>
                    {
                        Some((
                            follower.view_applied_lsn,
                            follower.view_counter_sum,
                            follower.view_seen_idem.clone(),
                        ))
                    }
                    _ => None,
                };
                let _ = self.send_admin_env(
                    Some(dst),
                    Some(src),
                    None,
                    AdminPayload::ViewSnapResp { rebuild_id, snap },
                );
            }
            AdminPayload::ViewSnapResp { rebuild_id, snap } => {
                let Some(dst) = env.to else {
                    self.now = prev_now;
                    return;
                };
                let idx = usize::from(dst);
                let mut completed: Option<(u64, u32, String, u64)> = None;
                let mut failed_attempt = false;
                let matched = self.nodes[idx]
                    .admin
                    .in_flight_rebuild
                    .as_ref()
                    .filter(|pr| pr.rebuild_id == rebuild_id)
                    .map(|pr| (pr.cmd_id, pr.partition, pr.name.clone()));
                if let Some((cmd_id, p, name)) = matched {
                    if let Some((lsn, sum, idem)) = snap {
                        let ok = match self.nodes[idx].partitions.get_mut(&p) {
                            Some(PartHost::Running {
                                replica, follower, ..
                            }) if lsn >= replica.base().0 => {
                                follower.view_applied_lsn = lsn;
                                follower.view_counter_sum = sum;
                                follower.view_seen_idem = idem;
                                follower.view_skipped = false;
                                follower.views_live =
                                    !replica.is_healing() && lsn >= replica.commit().0;
                                true
                            }
                            _ => false,
                        };
                        if ok {
                            completed = Some((cmd_id, p, name, lsn));
                        } else {
                            failed_attempt = true;
                        }
                    } else {
                        failed_attempt = true;
                    }
                }
                if let Some((cmd_id, p, name, lsn)) = completed {
                    self.nodes[idx].admin.in_flight_rebuild = None;
                    self.publish_slot(dst, p);
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Done(AdminOutcome::RebuiltView(RebuildViewResult {
                            partition: p,
                            name,
                            checkpoint: Lsn(lsn),
                        })),
                    );
                } else if failed_attempt
                    && let Some(pr) = self.nodes[idx].admin.in_flight_rebuild.as_mut()
                {
                    pr.awaiting_peer = None;
                    pr.deadline = t;
                }
            }
            AdminPayload::GetMembersResp {
                req_id,
                op_id,
                from,
                result,
            } => {
                self.on_op_get_members_resp(op_id, req_id, from, result, t);
            }
            AdminPayload::SubmitResp {
                req_id,
                op_id,
                result,
            } => {
                self.on_op_submit_resp(op_id, req_id, result, t);
            }
            AdminPayload::PollResp {
                req_id,
                op_id,
                cmd_id,
                result,
            } => {
                self.on_op_poll_resp(op_id, req_id, cmd_id, result, t);
            }
        }
        self.step_admin_queues(t);
        self.now = prev_now;
    }

    fn step_admin_queues(&mut self, t: Nanos) {
        let node_count = self.nodes.len() as u16;
        for node_id in 0..node_count {
            let idx = usize::from(node_id);
            if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
                continue;
            }
            // Complete any in-flight async `AdminCommand::Forget` once all peers
            // replied or its RPC timeout expires.
            let finish_forget = self.nodes[idx]
                .admin
                .in_flight_forget
                .as_ref()
                .is_some_and(|pf| pf.expected.is_empty() || t >= pf.deadline);
            if finish_forget && let Some(pf) = self.nodes[idx].admin.in_flight_forget.take() {
                let res =
                    self.complete_forget_with_snaps(node_id, pf.partition, pf.area, &pf.snaps);
                let status = match res {
                    Ok(fr) => AdminCommandStatus::Done(AdminOutcome::Forgotten(fr)),
                    Err(err) => AdminCommandStatus::Refused(err),
                };
                self.nodes[idx].admin.finish(pf.cmd_id, status);
            }

            // Advance any in-flight async `AdminCommand::RebuildView` candidate list.
            let need_next_rebuild = self.nodes[idx]
                .admin
                .in_flight_rebuild
                .as_ref()
                .is_some_and(|pr| pr.awaiting_peer.is_none() || t >= pr.deadline);
            if need_next_rebuild {
                let mut fail_cmd: Option<(u64, u32)> = None;
                let mut next_send: Option<(u16, u64, u32, String)> = None;
                if let Some(pr) = self.nodes[idx].admin.in_flight_rebuild.as_mut() {
                    if let Some(cand) = pr.candidates.pop_front() {
                        pr.awaiting_peer = Some(cand);
                        pr.deadline = t.saturating_add(ADMIN_RPC_TIMEOUT);
                        next_send = Some((cand, pr.rebuild_id, pr.partition, pr.name.clone()));
                    } else {
                        fail_cmd = Some((pr.cmd_id, pr.partition));
                    }
                }
                if let Some((cand, rebuild_id, p, name)) = next_send {
                    let sent = self.send_admin_env(
                        Some(node_id),
                        Some(cand),
                        None,
                        AdminPayload::ViewSnapReq {
                            rebuild_id,
                            partition: p,
                            name,
                        },
                    );
                    if !sent && let Some(pr) = self.nodes[idx].admin.in_flight_rebuild.as_mut() {
                        pr.awaiting_peer = None;
                        pr.deadline = t;
                    }
                } else if let Some((cmd_id, _p)) = fail_cmd {
                    self.nodes[idx].admin.in_flight_rebuild = None;
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Refused(MembershipError::Busy(
                            "no reachable member served view snapshot".to_string(),
                        )),
                    );
                }
            }

            // Dequeue and run one waiting admin command when no async Forget/Rebuild
            // is holding this worker slot.
            if self.nodes[idx].admin.in_flight_forget.is_some()
                || self.nodes[idx].admin.in_flight_rebuild.is_some()
            {
                continue;
            }
            let Some((cmd_id, cmd)) = self.nodes[idx].admin.queue.pop_front() else {
                continue;
            };
            self.exec_admin_command(node_id, cmd_id, cmd, t);
        }
    }

    fn exec_admin_command(&mut self, node_id: u16, cmd_id: u64, cmd: AdminCommand, t: Nanos) {
        let idx = usize::from(node_id);
        match cmd {
            AdminCommand::Join {
                partition,
                move_for,
                ..
            } => match self.join_learner_for_move(partition, node_id, move_for.replace) {
                Ok(stint) => {
                    let addresses = cluster_addresses_at(node_id, self.nodes[idx].addr_gen);
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Done(AdminOutcome::Joined(JoinResult {
                            partition,
                            node: node_id,
                            stint,
                            addresses,
                            already_learner: false,
                            move_for,
                        })),
                    );
                }
                Err(JoinAnswer::Refused(l)) => {
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Refused(MembershipError::ConflictingMove {
                            partition,
                            node: node_id,
                            existing_stint: l.stint(),
                            existing_replace: l.record(),
                            joined_at_ms: 0,
                        }),
                    );
                }
                Err(JoinAnswer::Overloaded) => {
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Refused(MembershipError::Overloaded(
                            "max_moves exceeded or node busy".to_string(),
                        )),
                    );
                }
                Err(_) => {
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Refused(MembershipError::Busy(
                            "join refused".to_string(),
                        )),
                    );
                }
            },
            AdminCommand::Change {
                partition,
                change,
                hold,
            } => {
                let local_now = self.local(node_id, t);
                self.out.clear();
                let (res, leader_admin) = match self.nodes[idx].partitions.get_mut(&partition) {
                    Some(PartHost::Running { replica, .. }) => {
                        replica.set_wall(local_now / MS);
                        let r = replica.change(local_now, change.clone(), hold, &mut self.out);
                        let la = replica.leader().and_then(|l| {
                            replica
                                .group_record()
                                .members
                                .address_of(l, AddressUse::Admin)
                                .map(str::to_owned)
                        });
                        (r, la)
                    }
                    _ => (Err(ChangeError::NotPrimary { leader: None }), None),
                };
                self.carry_out(node_id, partition, t);
                match res {
                    Ok(accepted) => {
                        if matches!(accepted, ChangeAccepted::UnderWay)
                            && let Some(mc) = map_member_change(&change)
                        {
                            self.partitions[partition as usize].registered_owner = Some(mc);
                        }
                        self.publish_slot(node_id, partition);
                        self.nodes[idx].admin.finish(
                            cmd_id,
                            AdminCommandStatus::Done(AdminOutcome::Changed(accepted)),
                        );
                    }
                    Err(error) => {
                        self.nodes[idx].admin.finish(
                            cmd_id,
                            AdminCommandStatus::Refused(MembershipError::Change {
                                error,
                                leader_admin,
                            }),
                        );
                    }
                }
            }
            AdminCommand::DropChange {
                partition,
                expected,
            } => {
                let matches_expected = match self.nodes[idx].partitions.get(&partition) {
                    Some(PartHost::Running { replica, .. }) => {
                        match (expected.as_ref(), replica.members().pending) {
                            (Some(exp), Some(pend)) => exp.matches(&pend.change),
                            (None, Some(_)) => true,
                            _ => false,
                        }
                    }
                    _ => false,
                };
                if !matches_expected {
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Refused(MembershipError::ChangeMismatch {
                            detail: "pending change did not match expected change".to_string(),
                        }),
                    );
                    return;
                }
                if let Some(exp) = expected.as_ref()
                    && let Some(owner) = self.partitions[partition as usize].registered_owner
                    && let Some(mc) = match exp {
                        ExpectedChange::Replace {
                            old_node,
                            old_stint,
                            new_node,
                            new_stint,
                        } => Some(MoveChange::Replace {
                            from: (*old_node, *old_stint),
                            to: (*new_node, *new_stint),
                        }),
                        ExpectedChange::Add { node, stint } => Some(MoveChange::Add {
                            node: *node,
                            stint: *stint,
                        }),
                        ExpectedChange::Remove { node, stint } => Some(MoveChange::Remove {
                            node: *node,
                            stint: *stint,
                        }),
                        _ => None,
                    }
                    && owner != mc
                {
                    self.broke(
                        FleetRule::MoveLimit,
                        Some(partition),
                        Some(node_id),
                        format!(
                            "DropChange attempted to drop registered change owned by another move ({owner:?} != {mc:?})"
                        ),
                    );
                }
                self.out.clear();
                let (res, leader_admin) = match self.nodes[idx].partitions.get_mut(&partition) {
                    Some(PartHost::Running { replica, .. }) => {
                        let r = replica.drop_change(&mut self.out);
                        let la = replica.leader().and_then(|l| {
                            replica
                                .group_record()
                                .members
                                .address_of(l, AddressUse::Admin)
                                .map(str::to_owned)
                        });
                        (r, la)
                    }
                    _ => (Err(ChangeError::NotPrimary { leader: None }), None),
                };
                self.carry_out(node_id, partition, t);
                match res {
                    Ok(dropped) => {
                        if dropped {
                            self.partitions[partition as usize].registered_owner = None;
                        }
                        self.publish_slot(node_id, partition);
                        self.nodes[idx].admin.finish(
                            cmd_id,
                            AdminCommandStatus::Done(AdminOutcome::DroppedChange(dropped)),
                        );
                    }
                    Err(error) => {
                        self.nodes[idx].admin.finish(
                            cmd_id,
                            AdminCommandStatus::Refused(MembershipError::Change {
                                error,
                                leader_admin,
                            }),
                        );
                    }
                }
            }
            AdminCommand::DropPartition {
                partition,
                stint,
                expected_move,
            } => {
                let expected_replace = expected_move.and_then(|lm| lm.replace);
                let dropped =
                    self.drop_learner_checked(partition, node_id, stint, expected_replace);
                if dropped {
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Done(AdminOutcome::DroppedPartition(true)),
                    );
                } else {
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Refused(MembershipError::DropRefused(
                            "learner drop refused".to_string(),
                        )),
                    );
                }
            }
            AdminCommand::TransferLeadership { partition, target } => {
                let local_now = self.local(node_id, t);
                self.out.clear();
                let (res, leader, leader_admin) =
                    match self.nodes[idx].partitions.get_mut(&partition) {
                        Some(PartHost::Running { replica, .. }) => {
                            replica.set_wall(local_now / MS);
                            let r = replica.transfer_leadership(target, local_now, &mut self.out);
                            let l = replica.leader();
                            let la = l.and_then(|ln| {
                                replica
                                    .group_record()
                                    .members
                                    .address_of(ln, AddressUse::Admin)
                                    .map(str::to_owned)
                            });
                            (r, l, la)
                        }
                        _ => (Err(TransferError::NotPrimary), None, None),
                    };
                self.carry_out(node_id, partition, t);
                match res {
                    Ok(status) => {
                        self.partitions[partition as usize].last_transfer_at = t;
                        self.report.leader_transfers += 1;
                        self.nodes[idx].admin.finish(
                            cmd_id,
                            AdminCommandStatus::Done(AdminOutcome::TransferredLeadership {
                                partition,
                                status,
                            }),
                        );
                    }
                    Err(error) => {
                        self.nodes[idx].admin.finish(
                            cmd_id,
                            AdminCommandStatus::Refused(MembershipError::Transfer {
                                error,
                                leader,
                                leader_admin,
                            }),
                        );
                    }
                }
            }
            AdminCommand::Forget { partition } => {
                let area = match self.nodes[idx].partitions.get(&partition) {
                    Some(PartHost::Running {
                        replica,
                        last_durable_epoch,
                        ..
                    }) if replica.member_role() == MemberRole::Retired
                        && last_durable_epoch.is_some_and(|ep| ep >= replica.epoch()) =>
                    {
                        GroupArea::decode(&replica.area_bytes()).ok()
                    }
                    Some(PartHost::Tombstone {
                        area,
                        forgotten: true,
                    }) => {
                        let epoch = area.record.epoch;
                        self.nodes[idx].admin.finish(
                            cmd_id,
                            AdminCommandStatus::Done(AdminOutcome::Forgotten(ForgetResult {
                                partition,
                                deleted_data: false,
                                kept_tombstone: true,
                                epoch: Some(epoch),
                            })),
                        );
                        return;
                    }
                    Some(PartHost::Tombstone {
                        area,
                        forgotten: false,
                    }) => Some(area.clone()),
                    _ => None,
                };
                let Some(area) = area else {
                    self.nodes[idx].admin.finish(
                        cmd_id,
                        AdminCommandStatus::Refused(MembershipError::Busy(
                            "partition not durably retired".to_string(),
                        )),
                    );
                    return;
                };
                let forget_id = self.next_forget_id;
                self.next_forget_id += 1;
                let mut snaps = Vec::new();
                if let Some(own_snap) = self.nodes[idx].published.get(&partition).cloned() {
                    snaps.push(own_snap);
                }
                let mut expected = BTreeSet::new();
                for peer in 0..self.cfg.nodes {
                    if peer == node_id {
                        continue;
                    }
                    if self.send_admin_env(
                        Some(node_id),
                        Some(peer),
                        None,
                        AdminPayload::PeerGetMembersReq {
                            forget_id,
                            partition,
                        },
                    ) {
                        expected.insert(peer);
                    }
                }
                self.nodes[idx].admin.in_flight_forget = Some(PendingForgetRpc {
                    cmd_id,
                    forget_id,
                    partition,
                    area,
                    expected,
                    snaps,
                    deadline: t.saturating_add(ADMIN_RPC_TIMEOUT),
                });
            }
            AdminCommand::RebuildView { partition, name } => {
                let candidates: VecDeque<u16> = self.nodes[idx]
                    .published
                    .get(&partition)
                    .and_then(|pm| pm.active())
                    .map(|a| {
                        a.info
                            .record
                            .members
                            .iter()
                            .map(|m| m.node)
                            .filter(|&n| n != node_id)
                            .collect()
                    })
                    .unwrap_or_default();
                let rebuild_id = self.next_rebuild_id;
                self.next_rebuild_id += 1;
                self.nodes[idx].admin.in_flight_rebuild = Some(PendingRebuildRpc {
                    cmd_id,
                    rebuild_id,
                    partition,
                    name,
                    candidates,
                    awaiting_peer: None,
                    deadline: t,
                });
            }
            _ => {
                self.nodes[idx].admin.finish(
                    cmd_id,
                    AdminCommandStatus::Refused(MembershipError::Invalid(
                        "unsupported admin command".to_string(),
                    )),
                );
            }
        }
    }

    fn complete_forget_with_snaps(
        &mut self,
        node: u16,
        partition: u32,
        area: GroupArea,
        snaps: &[PartitionMembers],
    ) -> Result<ForgetResult, MembershipError> {
        let idx = usize::from(node);
        let retired_epoch = area.record.epoch;
        let target = forget_target_record(&area.record, snaps);
        let majority_durable = check_forget_quorum(&target, snaps).is_ok();
        if !majority_durable && self.defect != Some(FleetDefect::ForgetBeforeMajority) {
            return Err(MembershipError::Busy(
                "forget quorum not yet durable".to_string(),
            ));
        }
        // If a member counted in `snaps` crashed, stalled, or lost its disk
        // while the async Forget RPC was in flight, retry once quorum is back.
        let need = quorum(target.members.len());
        let still_online_durable = target
            .members
            .iter()
            .filter(|m| {
                snaps.iter().any(|snap| {
                    snap.node == m.node
                        && matches!(
                            &snap.state,
                            PartitionSlotState::Active(a)
                                if a.info.role == MemberRole::Member
                                    && a.info.stint == m.stint
                                    && a.durable_epoch.is_some_and(|de| de >= target.epoch)
                        )
                }) && {
                    let n = &self.nodes[usize::from(m.node)];
                    !n.down && n.stalled_until.is_none() && n.partitions.contains_key(&partition)
                }
            })
            .count();
        if still_online_durable < need && self.defect != Some(FleetDefect::ForgetBeforeMajority) {
            return Err(MembershipError::Busy(
                "forget quorum changed while gathering snapshots".to_string(),
            ));
        }
        let disk = &self.nodes[idx].disk;
        disk.wipe(&part_log_dir(partition));
        disk.wipe(&part_snap_dir(partition));
        let _ = remove_learner_move(&*disk.dir(&part_meta_dir(partition)));
        if self.defect == Some(FleetDefect::ForgetWipesTombstone) {
            disk.wipe(&part_meta_dir(partition));
        }
        self.nodes[idx].partitions.insert(
            partition,
            PartHost::Tombstone {
                area,
                forgotten: true,
            },
        );
        self.nodes[idx].learners.remove(&partition);
        let mut held = self.nodes[idx].gossip.held_partitions().clone();
        held.remove(&partition);
        self.nodes[idx].gossip.set_held_partitions(held);
        self.publish_slot(node, partition);
        self.forgotten_tombstones
            .insert((node, partition), retired_epoch);
        self.refresh_feeders_for(node);
        self.report.retired_forgotten += 1;
        self.audit_forget_event(node, partition, retired_epoch);
        self.mix(0xF046 ^ (u64::from(partition) << 16) ^ u64::from(node));
        self.note(|| {
            format!(
                "operator: forgot retired p={partition} on node {node} (epoch {retired_epoch}, tombstone kept)"
            )
        });
        Ok(ForgetResult {
            partition,
            deleted_data: true,
            kept_tombstone: true,
            epoch: Some(retired_epoch),
        })
    }

    fn to_observed_slot(snap: Option<&PartitionMembers>) -> ObservedSlotSnapshot {
        let Some(pm) = snap else {
            return ObservedSlotSnapshot::Empty;
        };
        match &pm.state {
            PartitionSlotState::Empty => ObservedSlotSnapshot::Empty,
            PartitionSlotState::Retired {
                stint, forgotten, ..
            } => ObservedSlotSnapshot::Retired {
                stint: Some(*stint),
                forgotten: *forgotten,
            },
            PartitionSlotState::Active(a) => {
                let record = a
                    .info
                    .record
                    .members
                    .iter()
                    .map(|m| ObservedMemberEntry {
                        node: m.node,
                        stint: m.stint,
                        addresses: m
                            .addresses
                            .iter()
                            .map(|addr| ObservedMemberAddr {
                                use_kind: addr_use_str(addr.use_kind).to_string(),
                                address: addr.address.clone(),
                            })
                            .collect(),
                    })
                    .collect();
                let pending = a.info.pending.as_ref().and_then(|pend| {
                    map_member_change(&pend.change).map(|change| ObservedPendingChange {
                        change,
                        handed_out: pend.handed_out,
                    })
                });
                let open_entry_proposed = a
                    .info
                    .open_entry
                    .as_ref()
                    .map(|open| open.proposed.iter().map(|m| (m.node, m.stint)).collect());
                let learner_move = a.learner_move.map(|lm| match lm.move_for.replace {
                    Some((node, stint)) => ObservedLearnerMove::Replace { node, stint },
                    None => ObservedLearnerMove::Add,
                });
                ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
                    partition: Some(pm.partition),
                    cluster: Some(pm.cluster_id),
                    node: Some(pm.node),
                    is_member: a.info.role == MemberRole::Member,
                    is_learner: a.info.role == MemberRole::Learner,
                    is_primary_consensus: a.consensus_role == Role::Primary,
                    stint: Some(a.info.stint),
                    leader: a.leader,
                    leader_admin: a.leader_admin.clone(),
                    epoch: Some(a.info.record.epoch),
                    durable_epoch: a.durable_epoch,
                    view: Some(a.view),
                    durable_log_view: a.info.durable_log_view,
                    settling: Some(a.info.settling),
                    commit: a.commit,
                    held: a.held,
                    wait_reason: a.info.wait_reason.map(str::to_owned),
                    learner_move,
                    views_live: Some(a.views_live),
                    sinks_live: Some(a.sinks_live),
                    skipped_views: Some(a.skipped_views.clone()),
                    record: Some(record),
                    pending,
                    open_entry_proposed,
                }))
            }
        }
    }

    fn begin_fetch_primary(&mut self, op_idx: usize, t: Nanos) {
        if op_idx >= self.active_moves.len() {
            return;
        }
        let op_id = self.active_moves[op_idx].id;
        let partition = self.active_moves[op_idx].task.partition();
        let mut req_ids = BTreeMap::new();
        for node_id in 0..self.cfg.nodes {
            let addr = self.node_admin_addr(node_id);
            let req_id = self.next_admin_req_id;
            self.next_admin_req_id += 1;
            if self.send_admin_env(
                None,
                None,
                Some(&addr),
                AdminPayload::GetMembersReq {
                    req_id,
                    op_id,
                    partition,
                },
            ) {
                req_ids.insert(req_id, node_id);
            }
        }
        if req_ids.is_empty() {
            self.active_moves[op_idx].phase = OpPhase::Idle {
                next_poll_at: t.saturating_add(10 * MS),
            };
        } else {
            self.active_moves[op_idx].phase = OpPhase::FetchPrimary {
                req_ids,
                snaps: BTreeMap::new(),
                deadline: t.saturating_add(ADMIN_RPC_TIMEOUT),
            };
        }
    }

    fn finish_fetch_primary(&mut self, op_idx: usize, t: Nanos) {
        let snaps = match &mut self.active_moves[op_idx].phase {
            OpPhase::FetchPrimary { snaps, .. } => std::mem::take(snaps),
            _ => return,
        };
        let mut best_primary: Option<(u32, u64, u16, PartitionMembers)> = None;
        let mut best_any: Option<(u32, u64, u16, PartitionMembers)> = None;
        for (node, pm) in &snaps {
            if let Some(a) = pm.active() {
                let key = (a.info.record.epoch, a.view, *node);
                if a.consensus_role == Role::Primary
                    && a.leader == Some(*node)
                    && best_primary
                        .as_ref()
                        .is_none_or(|b| (key.0, key.1) > (b.0, b.1))
                {
                    best_primary = Some((key.0, key.1, key.2, pm.clone()));
                }
                if best_any
                    .as_ref()
                    .is_none_or(|b| (key.0, key.1) > (b.0, b.1))
                {
                    best_any = Some((key.0, key.1, key.2, pm.clone()));
                }
            }
        }
        let Some((_, _, primary_node, primary_snap)) = best_primary.or(best_any) else {
            self.active_moves[op_idx].phase = OpPhase::Idle {
                next_poll_at: t.saturating_add(10 * MS),
            };
            return;
        };
        if let Some(la) = primary_snap.active().and_then(|a| a.leader_admin.clone()) {
            self.active_moves[op_idx].last_leader_admin = Some(la);
        }
        let op_id = self.active_moves[op_idx].id;
        let partition = self.active_moves[op_idx].task.partition();
        let mut targets: BTreeMap<u16, String> = BTreeMap::new();
        if let Some(a) = primary_snap.active() {
            for m in a.info.record.members.iter() {
                let addr = m
                    .address(AddressUse::Admin)
                    .map(str::to_owned)
                    .unwrap_or_else(|| self.node_admin_addr(m.node));
                targets.insert(m.node, addr);
            }
        }
        if let Some(to) = self.active_moves[op_idx].task.to_node() {
            targets
                .entry(to)
                .or_insert_with(|| self.node_admin_addr(to));
        }
        if let Some(from) = self.active_moves[op_idx].task.source_node() {
            targets
                .entry(from)
                .or_insert_with(|| self.node_admin_addr(from));
        }
        let mut req_ids = BTreeMap::new();
        let mut collected = BTreeMap::new();
        for (nid, addr) in targets {
            let req_id = self.next_admin_req_id;
            self.next_admin_req_id += 1;
            if self.send_admin_env(
                None,
                None,
                Some(&addr),
                AdminPayload::GetMembersReq {
                    req_id,
                    op_id,
                    partition,
                },
            ) {
                req_ids.insert(req_id, nid);
            } else if let Some(prev) = snaps.get(&nid) {
                collected.insert(nid, prev.clone());
            }
        }
        if req_ids.is_empty() {
            self.active_moves[op_idx].phase = OpPhase::CombineAndDispatch {
                primary_node,
                primary_snap,
                snaps: collected,
            };
        } else {
            self.active_moves[op_idx].phase = OpPhase::FetchTargetAndPeers {
                primary_node,
                primary_snap,
                req_ids,
                snaps: collected,
                deadline: t.saturating_add(ADMIN_RPC_TIMEOUT),
            };
        }
    }

    fn on_op_get_members_resp(
        &mut self,
        op_id: u64,
        req_id: u64,
        from: u16,
        result: Result<PartitionMembers, AdminRpcErr>,
        t: Nanos,
    ) {
        let Some(op_idx) = self.active_moves.iter().position(|m| m.id == op_id) else {
            return;
        };
        let mut advance_phase = false;
        match &mut self.active_moves[op_idx].phase {
            OpPhase::FetchPrimary { req_ids, snaps, .. } => {
                if req_ids.remove(&req_id).is_some() {
                    if let Ok(pm) = result {
                        snaps.insert(from, pm);
                    }
                    if req_ids.is_empty() {
                        advance_phase = true;
                    }
                }
            }
            OpPhase::FetchTargetAndPeers {
                primary_node,
                primary_snap,
                req_ids,
                snaps,
                ..
            } => {
                if req_ids.remove(&req_id).is_some() {
                    if let Ok(pm) = result {
                        snaps.insert(from, pm);
                    }
                    if req_ids.is_empty() {
                        let pn = *primary_node;
                        let ps = primary_snap.clone();
                        let sn = std::mem::take(snaps);
                        self.active_moves[op_idx].phase = OpPhase::CombineAndDispatch {
                            primary_node: pn,
                            primary_snap: ps,
                            snaps: sn,
                        };
                        self.dispatch_combined_op(op_idx, t);
                        return;
                    }
                }
            }
            _ => {}
        }
        if advance_phase {
            self.finish_fetch_primary(op_idx, t);
        }
    }

    fn submit_op_admin(
        &mut self,
        op_idx: usize,
        target: u16,
        target_addr: &str,
        action: OpActionKind,
        cmd: AdminCommand,
        t: Nanos,
    ) -> bool {
        let op_id = self.active_moves[op_idx].id;
        let req_id = self.next_admin_req_id;
        self.next_admin_req_id += 1;
        if self.send_admin_env(
            None,
            None,
            Some(target_addr),
            AdminPayload::SubmitReq { req_id, op_id, cmd },
        ) {
            self.active_moves[op_idx].phase = OpPhase::AwaitSubmit {
                target,
                req_id,
                action,
                deadline: t.saturating_add(ADMIN_RPC_TIMEOUT),
            };
            true
        } else {
            self.active_moves[op_idx].phase = OpPhase::Idle {
                next_poll_at: t.saturating_add(10 * MS),
            };
            false
        }
    }

    fn on_op_submit_resp(
        &mut self,
        op_id: u64,
        req_id: u64,
        result: Result<u64, AdminRpcErr>,
        t: Nanos,
    ) {
        let Some(op_idx) = self.active_moves.iter().position(|m| m.id == op_id) else {
            return;
        };
        let (target, action) = match &self.active_moves[op_idx].phase {
            OpPhase::AwaitSubmit {
                target,
                req_id: want,
                action,
                ..
            } if *want == req_id => (*target, *action),
            _ => return,
        };
        match result {
            Ok(cmd_id) => {
                let poll_req = self.next_admin_req_id;
                self.next_admin_req_id += 1;
                let addr = self.node_admin_addr(target);
                let sent = self.send_admin_env(
                    None,
                    None,
                    Some(&addr),
                    AdminPayload::PollReq {
                        req_id: poll_req,
                        op_id,
                        cmd_id,
                    },
                );
                self.active_moves[op_idx].phase = OpPhase::AwaitCmd {
                    target,
                    cmd_id,
                    req_id: sent.then_some(poll_req),
                    action,
                    next_poll_at: t.saturating_add(ADMIN_POLL_INTERVAL),
                    deadline: t.saturating_add(ADMIN_RPC_TIMEOUT.saturating_mul(2)),
                };
            }
            Err(_) => {
                self.active_moves[op_idx].phase = OpPhase::Idle {
                    next_poll_at: t.saturating_add(10 * MS),
                };
            }
        }
    }

    fn on_op_poll_resp(
        &mut self,
        op_id: u64,
        req_id: u64,
        cmd_id: u64,
        result: Result<AdminCommandStatus, AdminRpcErr>,
        t: Nanos,
    ) {
        let Some(op_idx) = self.active_moves.iter().position(|m| m.id == op_id) else {
            return;
        };
        let (target, action) = match &self.active_moves[op_idx].phase {
            OpPhase::AwaitCmd {
                target,
                cmd_id: want_cmd,
                req_id: Some(want_req),
                action,
                ..
            } if *want_cmd == cmd_id && *want_req == req_id => (*target, *action),
            _ => return,
        };
        let mut finished = false;
        match result {
            Ok(AdminCommandStatus::Pending) => {
                self.active_moves[op_idx].phase = OpPhase::AwaitCmd {
                    target,
                    cmd_id,
                    req_id: None,
                    action,
                    next_poll_at: t.saturating_add(ADMIN_POLL_INTERVAL),
                    deadline: t.saturating_add(ADMIN_RPC_TIMEOUT.saturating_mul(2)),
                };
                return;
            }
            Ok(AdminCommandStatus::Done(outcome)) => match (action, outcome) {
                (OpActionKind::Join, AdminOutcome::Joined(jr)) => {
                    match &mut self.active_moves[op_idx].task {
                        OperatorTask::Replace {
                            step,
                            rebuilt_views,
                        } => {
                            if step.to_stint() != Some(jr.stint) {
                                rebuilt_views.clear();
                            }
                            *step = step.clone().with_to_stint(jr.stint);
                        }
                        OperatorTask::AddMember {
                            to_stint,
                            rebuilt_views,
                            ..
                        } => {
                            if *to_stint != Some(jr.stint) {
                                rebuilt_views.clear();
                            }
                            *to_stint = Some(jr.stint);
                        }
                        _ => {}
                    }
                }
                (OpActionKind::RebuildView, AdminOutcome::RebuiltView(rv)) => {
                    match &mut self.active_moves[op_idx].task {
                        OperatorTask::Replace { rebuilt_views, .. }
                        | OperatorTask::AddMember { rebuilt_views, .. } => {
                            rebuilt_views.insert(rv.name);
                        }
                        _ => {}
                    }
                }
                (OpActionKind::DropLearner, AdminOutcome::DroppedPartition(true)) => {
                    if self.active_moves[op_idx].cancelling {
                        self.report.moves_cancelled += 1;
                    } else {
                        self.report.moves_stopped += 1;
                    }
                    finished = true;
                }
                _ => {}
            },
            Ok(AdminCommandStatus::Refused(err)) => match (action, err) {
                (OpActionKind::Join, MembershipError::ConflictingMove { .. }) => {
                    self.report.moves_stopped += 1;
                    finished = true;
                }
                (OpActionKind::Join, MembershipError::Overloaded(_)) => {
                    if t >= self.active_moves[op_idx]
                        .started_at
                        .saturating_add(3_000 * MS)
                    {
                        self.report.moves_stopped += 1;
                        finished = true;
                    } else {
                        self.active_moves[op_idx].phase = OpPhase::Idle {
                            next_poll_at: t.saturating_add(25 * MS),
                        };
                        return;
                    }
                }
                (
                    OpActionKind::DropChange,
                    MembershipError::Change {
                        error: ChangeError::HandedOut | ChangeError::EntryOpen,
                        ..
                    },
                ) => {
                    self.active_moves[op_idx].cancel_refused = true;
                }
                _ => {}
            },
            _ => {}
        }
        if finished {
            self.active_moves.remove(op_idx);
        } else {
            self.begin_fetch_primary(op_idx, t);
        }
    }

    fn dispatch_combined_op(&mut self, op_idx: usize, t: Nanos) {
        let (primary_node, primary_snap, snaps) = match std::mem::replace(
            &mut self.active_moves[op_idx].phase,
            OpPhase::Idle {
                next_poll_at: t.saturating_add(10 * MS),
            },
        ) {
            OpPhase::CombineAndDispatch {
                primary_node,
                primary_snap,
                snaps,
            } => (primary_node, primary_snap, snaps),
            other => {
                self.active_moves[op_idx].phase = other;
                return;
            }
        };

        let op_snapshot = self.active_moves[op_idx].clone();
        let combine_defect = (self.defect == Some(FleetDefect::CombineAcceptsStaleViewSnapshot))
            .then_some(SnapshotCombineDefect::AcceptStaleMemberView);
        let primary_obs = Self::to_observed_slot(Some(&primary_snap));
        let mut member_obs: BTreeMap<NodeId, ObservedSlotSnapshot> = BTreeMap::new();
        for (&nid, pm) in &snaps {
            member_obs.insert(nid, Self::to_observed_slot(Some(pm)));
        }
        let lists_opt = self.lists_from_fleet_table();
        let marks_opt = self
            .nodes
            .iter()
            .find(|n| !n.down && n.stalled_until.is_none())
            .map(|n| Marks::from_table(n.gossip.table(), &[]));

        let p = op_snapshot.task.partition();
        let other_froms: Vec<u16> = self
            .active_moves
            .iter()
            .filter(|m| m.task.partition() == p)
            .filter_map(|m| m.task.source_node())
            .collect();
        let pick_transfer = |from: u16, member_nodes: &[u16]| -> Option<u16> {
            let active_candidates: Vec<u16> = member_nodes
                .iter()
                .copied()
                .filter(|&n| {
                    n != from && matches!(member_obs.get(&n), Some(ObservedSlotSnapshot::Active(_)))
                })
                .collect();
            let candidates: &[u16] = if active_candidates.is_empty() {
                member_nodes
            } else {
                &active_candidates
            };
            let mut adjusted_marks = marks_opt.clone().unwrap_or_else(Marks::new);
            for &other_from in &other_froms {
                if other_from != from
                    && let Ok(draining) =
                        NodeEntry::new(other_from, 100, 100, true, true, Vec::new())
                {
                    adjusted_marks.insert(draining);
                }
            }
            let placement = lists_opt.as_ref().map(|l| (l, &adjusted_marks));
            choose_transfer_target(FLEET_CLUSTER, p, from, candidates, placement)
        };

        match &op_snapshot.task {
            OperatorTask::Replace {
                step,
                rebuilt_views,
            } => {
                let from = step.from();
                let from_stint = step.from_stint();
                let to = step.to();
                let target_obs = snaps.get(&to).map(|pm| Self::to_observed_slot(Some(pm)));
                let from_obs = snaps.get(&from).map(|pm| Self::to_observed_slot(Some(pm)));
                let cuts_graph = lists_opt
                    .as_ref()
                    .is_some_and(|l| move_cuts_sharing_graph(l, p, from, to));
                let requested = Vec::new();
                let params = CombineMoveParams {
                    partition: p,
                    expected_cluster: Some(FLEET_CLUSTER),
                    from,
                    from_stint,
                    to,
                    cuts_graph,
                    cancel: op_snapshot.cancelling,
                    yes: false,
                    requested_views: &requested,
                    rebuilt_views,
                };
                let Some(combined) = combine_move_snapshots_with_defect(
                    &params,
                    &primary_obs,
                    target_obs.as_ref(),
                    &member_obs,
                    from_obs.as_ref(),
                    combine_defect,
                ) else {
                    return;
                };
                let state = &combined.state;
                let action = if op_snapshot.cancelling {
                    step.cancel(state, op_snapshot.cancel_refused)
                } else {
                    let next = step.next(state);
                    if matches!(next, MoveAction::Wait(_)) {
                        let since = *self.active_moves[op_idx].wait_other_since.get_or_insert(t);
                        if t >= since.saturating_add(2_000 * MS) {
                            step.give_up(state)
                        } else {
                            next
                        }
                    } else {
                        self.active_moves[op_idx].wait_other_since = None;
                        next
                    }
                };
                match action {
                    MoveAction::Join => {
                        let Some(record) = primary_snap.active().map(|a| a.info.record.clone())
                        else {
                            return;
                        };
                        let addr = self.node_admin_addr(to);
                        self.submit_op_admin(
                            op_idx,
                            to,
                            &addr,
                            OpActionKind::Join,
                            AdminCommand::Join {
                                partition: p,
                                record,
                                move_for: LearnerMove {
                                    replace: Some((from, from_stint)),
                                },
                            },
                            t,
                        );
                    }
                    MoveAction::CatchUp => {
                        // Never forge `Body::Commit`; wait for real replica catch-up.
                    }
                    MoveAction::ViewsAndSinks => {
                        let skipped = target_obs
                            .as_ref()
                            .and_then(|s| s.as_active())
                            .and_then(|a| a.skipped_views.as_ref())
                            .and_then(|v| v.first())
                            .cloned();
                        if let Some(name) = skipped {
                            let addr = self.node_admin_addr(to);
                            self.submit_op_admin(
                                op_idx,
                                to,
                                &addr,
                                OpActionKind::RebuildView,
                                AdminCommand::RebuildView { partition: p, name },
                                t,
                            );
                        }
                    }
                    MoveAction::Transfer => {
                        if let Some(lead) = state.leader
                            && lead == from
                            && t >= self.partitions[p as usize]
                                .last_transfer_at
                                .saturating_add(120 * MS)
                        {
                            let member_nodes: Vec<u16> =
                                state.members.iter().map(|&(n, _)| n).collect();
                            if let Some(target_lead) = pick_transfer(from, &member_nodes) {
                                let addr = self.node_admin_addr(lead);
                                self.submit_op_admin(
                                    op_idx,
                                    lead,
                                    &addr,
                                    OpActionKind::Transfer,
                                    AdminCommand::TransferLeadership {
                                        partition: p,
                                        target: target_lead,
                                    },
                                    t,
                                );
                            }
                        }
                    }
                    MoveAction::Register => {
                        if let Some(lead) = state.leader
                            && let Some(ts) =
                                step.to_stint().or_else(|| state.learner.map(|l| l.stint()))
                        {
                            let addr = combined
                                .primary_leader_admin
                                .clone()
                                .unwrap_or_else(|| self.node_admin_addr(lead));
                            let new_gen = self.nodes[usize::from(to)].addr_gen;
                            self.submit_op_admin(
                                op_idx,
                                lead,
                                &addr,
                                OpActionKind::Change,
                                AdminCommand::Change {
                                    partition: p,
                                    change: MemberChange::Replace {
                                        old_node: from,
                                        old_stint: from_stint,
                                        new: cluster_member_at(to, ts, new_gen),
                                    },
                                    hold: 100 * MS,
                                },
                                t,
                            );
                        }
                    }
                    MoveAction::Commit => {
                        if let Some(lead) = state.leader
                            && let Some(active_info) = primary_snap.active()
                            && active_info.info.open_entry.is_none()
                            && let Some(pend) = active_info.info.pending.as_ref()
                            && !pend.handed_out
                            && matches!(target_obs.as_ref(), Some(ObservedSlotSnapshot::Empty))
                            && let MemberChange::Replace {
                                old_node,
                                old_stint,
                                new,
                            } = &pend.change
                            && *old_node == from
                            && *old_stint == from_stint
                            && new.node == to
                            && step.to_stint() == Some(new.stint)
                        {
                            let addr = combined
                                .primary_leader_admin
                                .clone()
                                .unwrap_or_else(|| self.node_admin_addr(lead));
                            self.submit_op_admin(
                                op_idx,
                                lead,
                                &addr,
                                OpActionKind::DropChange,
                                AdminCommand::DropChange {
                                    partition: p,
                                    expected: Some(ExpectedChange::Replace {
                                        old_node: from,
                                        old_stint: from_stint,
                                        new_node: to,
                                        new_stint: new.stint,
                                    }),
                                },
                                t,
                            );
                        }
                    }
                    MoveAction::Forget => {
                        let addr = self.node_admin_addr(from);
                        self.submit_op_admin(
                            op_idx,
                            from,
                            &addr,
                            OpActionKind::Forget,
                            AdminCommand::Forget { partition: p },
                            t,
                        );
                    }
                    MoveAction::DropChange => {
                        if let Some(lead) = state.leader
                            && let Some(c) = state.change.as_ref()
                            && step.owns(c, state)
                            && let Some(ts) =
                                step.to_stint().or_else(|| state.learner.map(|l| l.stint()))
                        {
                            let addr = combined
                                .primary_leader_admin
                                .clone()
                                .unwrap_or_else(|| self.node_admin_addr(lead));
                            self.submit_op_admin(
                                op_idx,
                                lead,
                                &addr,
                                OpActionKind::DropChange,
                                AdminCommand::DropChange {
                                    partition: p,
                                    expected: Some(ExpectedChange::Replace {
                                        old_node: from,
                                        old_stint: from_stint,
                                        new_node: to,
                                        new_stint: ts,
                                    }),
                                },
                                t,
                            );
                        }
                    }
                    MoveAction::DropLearner => {
                        let already_gone = snaps.get(&to).is_some_and(|pm| {
                            !pm.active()
                                .is_some_and(|a| a.info.role == MemberRole::Learner)
                        });
                        if op_snapshot.cancelling && already_gone {
                            self.report.moves_cancelled += 1;
                            self.active_moves.remove(op_idx);
                        } else {
                            let addr = self.node_admin_addr(to);
                            self.submit_op_admin(
                                op_idx,
                                to,
                                &addr,
                                OpActionKind::DropLearner,
                                AdminCommand::DropPartition {
                                    partition: p,
                                    stint: step.to_stint(),
                                    expected_move: Some(LearnerMove {
                                        replace: Some((from, from_stint)),
                                    }),
                                },
                                t,
                            );
                        }
                    }
                    MoveAction::Wait(_) => {}
                    MoveAction::Done => {
                        if op_snapshot.cancelling {
                            self.report.moves_cancelled += 1;
                        } else {
                            self.report.moves_completed += 1;
                        }
                        self.note(|| {
                            format!(
                                "operator: move #{} p={p} ({from} -> {to}) finished (cancelling={})",
                                op_snapshot.id, op_snapshot.cancelling
                            )
                        });
                        self.active_moves.remove(op_idx);
                    }
                    MoveAction::Stop(stop) => {
                        if op_snapshot.cancelling {
                            self.report.moves_cancelled += 1;
                        } else {
                            self.report.moves_stopped += 1;
                        }
                        self.note(|| {
                            format!(
                                "operator: move #{} p={p} ({from} -> {to}) stopped: {stop:?}",
                                op_snapshot.id
                            )
                        });
                        self.active_moves.remove(op_idx);
                    }
                    _ => {
                        self.active_moves.remove(op_idx);
                    }
                }
            }
            OperatorTask::AddMember {
                to,
                to_stint,
                keep_learner,
                rebuilt_views,
                ..
            } => {
                let target_obs = snaps.get(to).map(|pm| Self::to_observed_slot(Some(pm)));
                let requested = Vec::new();
                let params = CombineMoveParams {
                    partition: p,
                    expected_cluster: Some(FLEET_CLUSTER),
                    from: NO_NODE,
                    from_stint: 0,
                    to: *to,
                    cuts_graph: false,
                    cancel: op_snapshot.cancelling,
                    yes: false,
                    requested_views: &requested,
                    rebuilt_views,
                };
                let Some(combined) = combine_move_snapshots_with_defect(
                    &params,
                    &primary_obs,
                    target_obs.as_ref(),
                    &member_obs,
                    None,
                    combine_defect,
                ) else {
                    return;
                };
                let state = &combined.state;
                let in_members = combined.members.iter().any(|m| m.node == *to);
                if in_members {
                    let need = quorum(combined.members.len());
                    if state.durable.len() >= need {
                        self.report.moves_completed += 1;
                        self.note(|| {
                            format!(
                                "operator: add #{id} p={p} (+{to}) finished",
                                id = op_snapshot.id
                            )
                        });
                        self.active_moves.remove(op_idx);
                    }
                    return;
                }
                if op_snapshot.cancelling {
                    if let Some(ch) = state.change
                        && matches!(ch, MoveChange::Add { node, .. } if node == *to)
                        && let Some(lead) = state.leader
                        && let Some(ts) = to_stint.or_else(|| state.learner.map(|l| l.stint()))
                    {
                        let addr = combined
                            .primary_leader_admin
                            .clone()
                            .unwrap_or_else(|| self.node_admin_addr(lead));
                        self.submit_op_admin(
                            op_idx,
                            lead,
                            &addr,
                            OpActionKind::DropChange,
                            AdminCommand::DropChange {
                                partition: p,
                                expected: Some(ExpectedChange::Add {
                                    node: *to,
                                    stint: ts,
                                }),
                            },
                            t,
                        );
                    } else if state.learner.is_some() && !*keep_learner {
                        let addr = self.node_admin_addr(*to);
                        self.submit_op_admin(
                            op_idx,
                            *to,
                            &addr,
                            OpActionKind::DropLearner,
                            AdminCommand::DropPartition {
                                partition: p,
                                stint: *to_stint,
                                expected_move: Some(LearnerMove { replace: None }),
                            },
                            t,
                        );
                    } else {
                        self.report.moves_cancelled += 1;
                        self.active_moves.remove(op_idx);
                    }
                    return;
                }
                let Some(learner) = state.learner else {
                    if state.change.is_some() {
                        return;
                    }
                    let Some(record) = primary_snap.active().map(|a| a.info.record.clone()) else {
                        return;
                    };
                    let addr = self.node_admin_addr(*to);
                    self.submit_op_admin(
                        op_idx,
                        *to,
                        &addr,
                        OpActionKind::Join,
                        AdminCommand::Join {
                            partition: p,
                            record,
                            move_for: LearnerMove { replace: None },
                        },
                        t,
                    );
                    return;
                };
                if learner.record().is_some() {
                    self.report.moves_stopped += 1;
                    self.active_moves.remove(op_idx);
                    return;
                }
                if !state.caught_up {
                    return;
                }
                if !state.views_live {
                    if let Some(name) = target_obs
                        .as_ref()
                        .and_then(|s| s.as_active())
                        .and_then(|a| a.skipped_views.as_ref())
                        .and_then(|v| v.first())
                        .cloned()
                    {
                        let addr = self.node_admin_addr(*to);
                        self.submit_op_admin(
                            op_idx,
                            *to,
                            &addr,
                            OpActionKind::RebuildView,
                            AdminCommand::RebuildView { partition: p, name },
                            t,
                        );
                    }
                    return;
                }
                if state.change.is_some() || state.leader_settling {
                    return;
                }
                if let Some(lead) = state.leader {
                    let ts = to_stint.unwrap_or(learner.stint());
                    let new_gen = self.nodes[usize::from(*to)].addr_gen;
                    let addr = combined
                        .primary_leader_admin
                        .clone()
                        .unwrap_or_else(|| self.node_admin_addr(lead));
                    self.submit_op_admin(
                        op_idx,
                        lead,
                        &addr,
                        OpActionKind::Change,
                        AdminCommand::Change {
                            partition: p,
                            change: MemberChange::Add(cluster_member_at(*to, ts, new_gen)),
                            hold: 100 * MS,
                        },
                        t,
                    );
                }
            }
            OperatorTask::RemoveMember {
                from,
                from_stint,
                keep,
                ..
            } => {
                let from_obs = snaps.get(from).map(|pm| Self::to_observed_slot(Some(pm)));
                let requested = Vec::new();
                let empty_rebuilt = BTreeSet::new();
                let params = CombineMoveParams {
                    partition: p,
                    expected_cluster: Some(FLEET_CLUSTER),
                    from: *from,
                    from_stint: *from_stint,
                    to: NO_NODE,
                    cuts_graph: false,
                    cancel: op_snapshot.cancelling,
                    yes: false,
                    requested_views: &requested,
                    rebuilt_views: &empty_rebuilt,
                };
                let Some(combined) = combine_move_snapshots_with_defect(
                    &params,
                    &primary_obs,
                    None,
                    &member_obs,
                    from_obs.as_ref(),
                    combine_defect,
                ) else {
                    return;
                };
                let state = &combined.state;
                let still_member = combined
                    .members
                    .iter()
                    .any(|m| m.node == *from && m.stint == *from_stint);
                if !still_member {
                    let need = quorum(combined.members.len());
                    let durable = zr_client::move_state::durable_members_for_epoch(
                        p,
                        Some(FLEET_CLUSTER),
                        combined.effective_epoch.unwrap_or(0),
                        &combined.members,
                        &member_obs,
                        None,
                    );
                    if durable.len() < need {
                        return;
                    }
                    let forgotten = from_obs.as_ref().is_some_and(|s| {
                        zr_client::move_state::slot_is_forgotten_for_stint(s, *from_stint)
                    });
                    if *keep || forgotten {
                        self.report.moves_completed += 1;
                        self.note(|| {
                            format!(
                                "operator: remove #{id} p={p} (-{from}) finished",
                                id = op_snapshot.id
                            )
                        });
                        self.active_moves.remove(op_idx);
                    } else {
                        let addr = self.node_admin_addr(*from);
                        self.submit_op_admin(
                            op_idx,
                            *from,
                            &addr,
                            OpActionKind::Forget,
                            AdminCommand::Forget { partition: p },
                            t,
                        );
                    }
                    return;
                }
                if combined.members.len() <= 1 || state.change.is_some() || state.leader_settling {
                    if combined.members.len() <= 1 {
                        self.report.moves_stopped += 1;
                        self.active_moves.remove(op_idx);
                    }
                    return;
                }
                if let Some(lead) = state.leader {
                    if lead == *from {
                        if t >= self.partitions[p as usize]
                            .last_transfer_at
                            .saturating_add(120 * MS)
                        {
                            let member_nodes: Vec<u16> =
                                combined.members.iter().map(|m| m.node).collect();
                            if let Some(target_lead) = pick_transfer(*from, &member_nodes) {
                                let addr = self.node_admin_addr(lead);
                                self.submit_op_admin(
                                    op_idx,
                                    lead,
                                    &addr,
                                    OpActionKind::Transfer,
                                    AdminCommand::TransferLeadership {
                                        partition: p,
                                        target: target_lead,
                                    },
                                    t,
                                );
                            }
                        }
                    } else {
                        let addr = combined
                            .primary_leader_admin
                            .clone()
                            .unwrap_or_else(|| self.node_admin_addr(lead));
                        self.submit_op_admin(
                            op_idx,
                            lead,
                            &addr,
                            OpActionKind::Change,
                            AdminCommand::Change {
                                partition: p,
                                change: MemberChange::Remove {
                                    node: *from,
                                    stint: *from_stint,
                                },
                                hold: 100 * MS,
                            },
                            t,
                        );
                    }
                }
            }
            OperatorTask::RotateAddress {
                node,
                stint,
                new_gen,
                ..
            } => {
                let target_client = client_addr_at(*node, *new_gen);
                let requested = Vec::new();
                let empty_rebuilt = BTreeSet::new();
                let params = CombineMoveParams {
                    partition: p,
                    expected_cluster: Some(FLEET_CLUSTER),
                    from: NO_NODE,
                    from_stint: 0,
                    to: NO_NODE,
                    cuts_graph: false,
                    cancel: op_snapshot.cancelling,
                    yes: false,
                    requested_views: &requested,
                    rebuilt_views: &empty_rebuilt,
                };
                let Some(combined) = combine_move_snapshots_with_defect(
                    &params,
                    &primary_obs,
                    None,
                    &member_obs,
                    None,
                    combine_defect,
                ) else {
                    return;
                };
                let already_rotated = combined.members.iter().any(|m| {
                    m.node == *node
                        && m.stint == *stint
                        && m.addr("client") == Some(target_client.as_str())
                });
                if already_rotated {
                    self.report.moves_completed += 1;
                    self.note(|| {
                        format!(
                            "operator: rotate-address #{id} p={p} node {node} -> gen {new_gen} finished",
                            id = op_snapshot.id
                        )
                    });
                    self.active_moves.remove(op_idx);
                    return;
                }
                let state = &combined.state;
                if state.change.is_some() || state.leader_settling {
                    return;
                }
                if let Some(lead) = state.leader {
                    let addr = combined
                        .primary_leader_admin
                        .clone()
                        .unwrap_or_else(|| self.node_admin_addr(lead));
                    self.submit_op_admin(
                        op_idx,
                        lead,
                        &addr,
                        OpActionKind::Change,
                        AdminCommand::Change {
                            partition: p,
                            change: MemberChange::NewAddress {
                                node: *node,
                                stint: *stint,
                                addresses: cluster_addresses_at(*node, *new_gen),
                            },
                            hold: 100 * MS,
                        },
                        t,
                    );
                } else {
                    let _ = primary_node;
                }
            }
        }
    }

    /// Starts a move of `partition` from `from` to `to` driven by shipped
    /// [`MoveStep`] over simulated async administration RPCs, returning its
    /// move ID if started.
    pub fn start_move(&mut self, partition: u32, from: u16, to: u16) -> Option<u64> {
        self.start_move_with_options(partition, from, to, false, false, false)
    }

    /// Starts a move with explicit `--keep`, `--keep-learner`, and `--yes`
    /// flags for [`MoveStep`].
    pub fn start_move_with_options(
        &mut self,
        partition: u32,
        from: u16,
        to: u16,
        keep: bool,
        keep_learner: bool,
        yes: bool,
    ) -> Option<u64> {
        if partition >= self.cfg.partitions
            || usize::from(from) >= self.nodes.len()
            || usize::from(to) >= self.nodes.len()
            || from == to
        {
            return None;
        }
        let active = &self.partitions[partition as usize].active_record;
        let pos = active.members.position_of_node(from)?;
        let from_stint = active.members.stint(pos);
        // Save a snapshot of `from`'s disk before the move so fault injection
        // can later simulate `from` returning with its old pre-move disk.
        self.snapshot_pre_move_disk(from, partition);

        let id = self.next_move_id;
        self.next_move_id += 1;
        let step = MoveStep::new(partition, from, from_stint, to)
            .with_keep(keep)
            .with_keep_learner(keep_learner)
            .with_yes(yes);
        let now = self.now;
        self.active_moves.push(OperatorMove {
            id,
            task: OperatorTask::Replace {
                step,
                rebuilt_views: BTreeSet::new(),
            },
            phase: OpPhase::Idle { next_poll_at: now },
            started_at: now,
            cancelling: false,
            cancel_refused: false,
            wait_other_since: None,
            last_leader_admin: None,
        });
        let op_idx = self.active_moves.len() - 1;
        self.begin_fetch_primary(op_idx, now);
        self.report.moves_started += 1;
        self.mix(0x400E ^ (u64::from(partition) << 16) ^ (u64::from(from) << 8) ^ u64::from(to));
        self.note(|| {
            format!("operator: started move #{id} p={partition} ({from}:{from_stint} -> {to})")
        });
        Some(id)
    }

    /// Starts adding non-member `to` to `partition` via async `AdminCommand::Join`
    /// and `MemberChange::Add`.
    pub fn start_add_member(&mut self, partition: u32, to: u16) -> Option<u64> {
        if partition >= self.cfg.partitions || usize::from(to) >= self.nodes.len() {
            return None;
        }
        if self.partitions[partition as usize]
            .active_record
            .members
            .contains_node(to)
        {
            return None;
        }
        let id = self.next_move_id;
        self.next_move_id += 1;
        let now = self.now;
        self.active_moves.push(OperatorMove {
            id,
            task: OperatorTask::AddMember {
                partition,
                to,
                to_stint: None,
                keep_learner: false,
                rebuilt_views: BTreeSet::new(),
            },
            phase: OpPhase::Idle { next_poll_at: now },
            started_at: now,
            cancelling: false,
            cancel_refused: false,
            wait_other_since: None,
            last_leader_admin: None,
        });
        let op_idx = self.active_moves.len() - 1;
        self.begin_fetch_primary(op_idx, now);
        self.report.moves_started += 1;
        self.note(|| format!("operator: started add #{id} p={partition} (+{to})"));
        Some(id)
    }

    /// Starts removing active member `from` from `partition` via async
    /// `MemberChange::Remove` and `AdminCommand::Forget`.
    pub fn start_remove_member(&mut self, partition: u32, from: u16) -> Option<u64> {
        if partition >= self.cfg.partitions || usize::from(from) >= self.nodes.len() {
            return None;
        }
        let active = &self.partitions[partition as usize].active_record;
        if active.members.len() <= 1 {
            return None;
        }
        let pos = active.members.position_of_node(from)?;
        let from_stint = active.members.stint(pos);
        self.snapshot_pre_move_disk(from, partition);
        let id = self.next_move_id;
        self.next_move_id += 1;
        let now = self.now;
        self.active_moves.push(OperatorMove {
            id,
            task: OperatorTask::RemoveMember {
                partition,
                from,
                from_stint,
                keep: false,
            },
            phase: OpPhase::Idle { next_poll_at: now },
            started_at: now,
            cancelling: false,
            cancel_refused: false,
            wait_other_since: None,
            last_leader_admin: None,
        });
        let op_idx = self.active_moves.len() - 1;
        self.begin_fetch_primary(op_idx, now);
        self.report.moves_started += 1;
        self.note(|| {
            format!("operator: started remove #{id} p={partition} (-{from}:{from_stint})")
        });
        Some(id)
    }

    /// Starts rotating `node`'s advertised peer/client/admin addresses on
    /// `partition` via async `MemberChange::NewAddress`. Calling this for
    /// multiple partitions holding `node` concurrently shares the same next
    /// address generation.
    pub fn start_rotate_address(&mut self, partition: u32, node: u16) -> Option<u64> {
        if partition >= self.cfg.partitions || usize::from(node) >= self.nodes.len() {
            return None;
        }
        let active = &self.partitions[partition as usize].active_record;
        let pos = active.members.position_of_node(node)?;
        let stint = active.members.stint(pos);
        let new_gen = self
            .active_moves
            .iter()
            .find_map(|m| match m.task {
                OperatorTask::RotateAddress {
                    node: n, new_gen, ..
                } if n == node => Some(new_gen),
                _ => None,
            })
            .unwrap_or_else(|| self.nodes[usize::from(node)].addr_gen.wrapping_add(1));
        let id = self.next_move_id;
        self.next_move_id += 1;
        let now = self.now;
        self.active_moves.push(OperatorMove {
            id,
            task: OperatorTask::RotateAddress {
                partition,
                node,
                stint,
                new_gen,
            },
            phase: OpPhase::Idle { next_poll_at: now },
            started_at: now,
            cancelling: false,
            cancel_refused: false,
            wait_other_since: None,
            last_leader_admin: None,
        });
        let op_idx = self.active_moves.len() - 1;
        self.begin_fetch_primary(op_idx, now);
        self.report.moves_started += 1;
        self.note(|| {
            format!(
                "operator: started rotate-address #{id} p={partition} node {node} -> gen {new_gen}"
            )
        });
        Some(id)
    }

    /// Requests cancellation (`--cancel`) of active move `move_id` (and any
    /// duplicate handle targeting the exact same replace move).
    pub fn cancel_move(&mut self, move_id: u64) -> bool {
        let Some(pos) = self.active_moves.iter().position(|m| m.id == move_id) else {
            return false;
        };
        let replace_key = match &self.active_moves[pos].task {
            OperatorTask::Replace { step, .. } => {
                Some((step.partition(), step.from(), step.from_stint(), step.to()))
            }
            _ => None,
        };
        let now = self.now;
        let mut restart_indices = Vec::new();
        for (idx, op) in self.active_moves.iter_mut().enumerate() {
            let matches = idx == pos
                || matches!(
                    (&op.task, replace_key),
                    (OperatorTask::Replace { step, .. }, Some(key))
                        if (step.partition(), step.from(), step.from_stint(), step.to()) == key
                );
            if matches {
                op.cancelling = true;
                if matches!(
                    op.phase,
                    OpPhase::AwaitCmd {
                        action: OpActionKind::Forget,
                        ..
                    }
                ) {
                    restart_indices.push(idx);
                }
            }
        }
        for idx in restart_indices {
            self.begin_fetch_primary(idx, now);
        }
        self.note(|| format!("operator: cancelling move #{move_id}"));
        true
    }

    /// Advances every active operator task's async RPC state machine (polling
    /// due commands, retrying timed-out requests, and dispatching combined
    /// snapshot decisions).
    pub fn step_operators(&mut self) {
        let now = self.now;
        let mut i = 0;
        while i < self.active_moves.len() {
            let op_id = self.active_moves[i].id;
            match self.active_moves[i].phase.clone() {
                OpPhase::Idle { next_poll_at } => {
                    if now >= next_poll_at {
                        self.begin_fetch_primary(i, now);
                    }
                }
                OpPhase::FetchPrimary { deadline, .. } => {
                    if now >= deadline {
                        self.finish_fetch_primary(i, now);
                    }
                }
                OpPhase::FetchTargetAndPeers {
                    primary_node,
                    primary_snap,
                    snaps,
                    deadline,
                    ..
                } => {
                    if now >= deadline {
                        self.active_moves[i].phase = OpPhase::CombineAndDispatch {
                            primary_node,
                            primary_snap,
                            snaps,
                        };
                        self.dispatch_combined_op(i, now);
                    }
                }
                OpPhase::CombineAndDispatch { .. } => {
                    self.dispatch_combined_op(i, now);
                }
                OpPhase::AwaitSubmit { deadline, .. } => {
                    if now >= deadline {
                        self.begin_fetch_primary(i, now);
                    }
                }
                OpPhase::AwaitCmd {
                    target,
                    cmd_id,
                    req_id,
                    action,
                    next_poll_at,
                    deadline,
                } => {
                    if now >= deadline {
                        self.begin_fetch_primary(i, now);
                    } else if req_id.is_none() && now >= next_poll_at {
                        let poll_req = self.next_admin_req_id;
                        self.next_admin_req_id += 1;
                        let addr = self.node_admin_addr(target);
                        let sent = self.send_admin_env(
                            None,
                            None,
                            Some(&addr),
                            AdminPayload::PollReq {
                                req_id: poll_req,
                                op_id,
                                cmd_id,
                            },
                        );
                        self.active_moves[i].phase = OpPhase::AwaitCmd {
                            target,
                            cmd_id,
                            req_id: sent.then_some(poll_req),
                            action,
                            next_poll_at: now.saturating_add(ADMIN_POLL_INTERVAL),
                            deadline,
                        };
                    }
                }
            }
            if i < self.active_moves.len() && self.active_moves[i].id == op_id {
                i += 1;
            }
        }
        self.audit_move_limits();
    }

    fn audit_move_limits(&mut self) {
        let mut violations = Vec::new();
        for n in &self.nodes {
            if n.down {
                continue;
            }
            let tracked = n.learners.len();
            let running_learners = n
                .partitions
                .values()
                .filter(|h| {
                    matches!(
                        h,
                        PartHost::Running { replica, .. } if replica.member_role() == MemberRole::Learner
                    )
                })
                .count();
            if tracked > self.cfg.max_moves || running_learners > self.cfg.max_moves {
                violations.push((
                    None,
                    Some(n.id),
                    format!(
                        "node {} holds {tracked} tracked / {running_learners} running learners, exceeding max_moves={}",
                        n.id, self.cfg.max_moves
                    ),
                ));
            }
        }
        for p in 0..self.cfg.partitions {
            let active_epoch = self.partitions[p as usize].active_record.epoch;
            let mut by_view: BTreeMap<u64, Vec<(u16, MemberChange)>> = BTreeMap::new();
            for n in &self.nodes {
                if n.down {
                    continue;
                }
                if let Some(PartHost::Running { replica, .. }) = n.partitions.get(&p)
                    && replica.role() == Role::Primary
                    && replica.epoch() == active_epoch
                    && let Some(pend) = replica.members().pending
                {
                    by_view
                        .entry(replica.view())
                        .or_default()
                        .push((n.id, pend.change));
                }
            }
            for (view, changes) in by_view {
                if changes.len() > 1 {
                    violations.push((
                        Some(p),
                        None,
                        format!(
                            "partition {p} has {} registered changes simultaneously in ({active_epoch}, {view})",
                            changes.len()
                        ),
                    ));
                }
            }
        }
        for drop_ev in std::mem::take(&mut self.learner_drops) {
            if drop_ev.dropped_record != drop_ev.requested_record {
                violations.push((
                    Some(drop_ev.partition),
                    Some(drop_ev.target),
                    format!(
                        "move for {:?} dropped another move's learner ({:?}) on node {}",
                        drop_ev.requested_record, drop_ev.dropped_record, drop_ev.target
                    ),
                ));
            }
        }
        for (p, n, detail) in violations {
            self.broke(FleetRule::MoveLimit, p, n, detail);
        }
    }

    /// Runs shipped [`preferred_leaders`] over node `0`'s placement table and
    /// initiates graceful leadership transfers for partitions whose current
    /// primary differs from the preferred leader.
    pub fn spread_leaders(&mut self) -> usize {
        let Some(ref_node) = self
            .nodes
            .iter()
            .find(|n| !n.down && n.stalled_until.is_none())
        else {
            return 0;
        };
        let lists = Lists::from_table(ref_node.gossip.table());
        let marks = Marks::from_table(ref_node.gossip.table(), &[]);
        let chosen = preferred_leaders(FLEET_CLUSTER, &lists, &marks);
        let now = self.now;
        let mut started = 0usize;
        for p in 0..self.cfg.partitions {
            let Some(cur) = self.primary_node(p) else {
                continue;
            };
            let Some(want) = chosen.get(p) else {
                continue;
            };
            if want == cur
                || self.nodes[usize::from(want)].down
                || self.nodes[usize::from(want)].stalled_until.is_some()
                || !matches!(
                    self.nodes[usize::from(want)].partitions.get(&p),
                    Some(PartHost::Running { replica, .. })
                        if replica.member_role() == MemberRole::Member
                )
            {
                continue;
            }
            let local_now = self.local(cur, now);
            self.out.clear();
            let res = match self.nodes[usize::from(cur)].partitions.get_mut(&p) {
                Some(PartHost::Running { replica, .. }) => {
                    replica.set_wall(local_now / MS);
                    replica.transfer_leadership(want, local_now, &mut self.out)
                }
                _ => Err(TransferError::NotPrimary),
            };
            if res.is_ok() {
                started += 1;
                self.report.leader_transfers += 1;
                self.carry_out(cur, p, now);
            }
        }
        started
    }

    /// Uses shipped [`plan`] to select a balanced move off the fleet's current
    /// placement table.
    pub fn pick_planned_move(&self, without: &[u16]) -> Option<(u32, u16, u16)> {
        let ref_node = self
            .nodes
            .iter()
            .find(|n| !n.down && n.stalled_until.is_none())?;
        let lists = Lists::from_table(ref_node.gossip.table());
        let marks = Marks::from_table(ref_node.gossip.table(), &[]);
        let fleet_ids: Vec<u16> = (0..self.cfg.nodes).collect();
        let planned = plan(FLEET_CLUSTER, &lists, &fleet_ids, without, &marks).ok()?;
        for mv in planned.moves() {
            if self.partitions[mv.partition as usize]
                .active_record
                .members
                .contains_node(mv.from)
                && !self.partitions[mv.partition as usize]
                    .active_record
                    .members
                    .contains_node(mv.to)
            {
                return Some((mv.partition, mv.from, mv.to));
            }
        }
        None
    }

    // -----------------------------------------------------------------------
    // Simulated clients routing through shipped `zr_core::placement::Routes`
    // -----------------------------------------------------------------------

    /// Queues an idempotent counter increment of `delta` on `partition` for
    /// simulated client `client_idx`, returning its unique idempotency key if
    /// queued.
    pub fn client_increment(
        &mut self,
        client_idx: usize,
        partition: u32,
        delta: u64,
    ) -> Option<u64> {
        if client_idx >= self.clients.len() || partition >= self.cfg.partitions || delta == 0 {
            return None;
        }
        if self.clients[client_idx].pending.is_some() {
            return None;
        }
        let idem_key = self.next_idem_key;
        self.next_idem_key += 1;
        self.clients[client_idx].pending = Some(PendingClientCmd {
            partition,
            idem_key,
            delta,
            in_flight: None,
            next_try_at: self.now,
        });
        Some(idem_key)
    }

    /// Returns a client's current [`Route`] for `partition`, if learned.
    pub fn client_route(&self, client_idx: usize, partition: u32) -> Option<&Route> {
        self.clients.get(client_idx)?.routes.route(partition)
    }

    fn build_wire_refusal(
        &self,
        node_id: u16,
        partition: u32,
        legacy: bool,
        is_member_host: bool,
        fallback_code: RefusalCode,
    ) -> Refusal {
        let idx = usize::from(node_id);
        let raw = if self.defect == Some(FleetDefect::CorruptNotLeaderHint) {
            let bogus_node = (node_id + 1) % self.cfg.nodes;
            let bogus_addr = self.node_client_addr(bogus_node);
            let route = RefusalRoute::default()
                .with_address(bogus_addr.clone())
                .with_epoch(999)
                .with_view(0)
                .with_members(vec![(bogus_node, bogus_addr)])
                .with_own(false)
                .with_count(999);
            Refusal::not_leader(Some(bogus_node), "corrupted leader hint")
                .with_partition(partition)
                .with_route(route)
        } else if is_member_host {
            let member_refusal = match self.nodes[idx].partitions.get(&partition) {
                Some(PartHost::Running { replica, .. }) => {
                    let route = EngineMember::<zr_testkit::Ledger, u64>::committed_route(replica);
                    if route.own {
                        Some(
                            Refusal::not_leader(
                                replica.leader(),
                                format!("not leader for partition {partition}"),
                            )
                            .with_partition(partition)
                            .with_route(route),
                        )
                    } else {
                        None
                    }
                }
                _ => None,
            };
            match member_refusal {
                Some(r) => r,
                None => self.nodes[idx]
                    .gossip
                    .refusal_for_unheld_partition(partition, &BTreeMap::new()),
            }
        } else if legacy {
            self.nodes[idx]
                .gossip
                .refusal_for_legacy_client(partition, &BTreeMap::new())
        } else {
            let gossip_refusal = self.nodes[idx]
                .gossip
                .refusal_for_unheld_partition(partition, &BTreeMap::new());
            match self.nodes[idx].partitions.get(&partition) {
                Some(PartHost::Tombstone { area, .. }) => {
                    retired_refusal_with_gossip(partition, &area.record, gossip_refusal)
                }
                Some(PartHost::Running { replica, .. })
                    if replica.member_role() == MemberRole::Retired =>
                {
                    retired_refusal_with_gossip(partition, replica.group_record(), gossip_refusal)
                }
                _ => gossip_refusal,
            }
        };
        let raw = if raw.code != fallback_code && !is_member_host && legacy {
            raw
        } else if is_member_host
            && fallback_code != RefusalCode::NotLeader
            && self.defect != Some(FleetDefect::CorruptNotLeaderHint)
        {
            Refusal::new(fallback_code, raw.detail)
        } else {
            raw
        };
        roundtrip_refusal_wire(raw)
    }

    /// Runs a single-shot client route probe from `seed_node` for `partition`
    /// using a fresh [`Routes`] instance, following up to `MAX_HOPS` refusals.
    pub fn probe_client_route(
        &mut self,
        seed_node: u16,
        partition: u32,
        legacy: bool,
    ) -> RouteProbeResult {
        let mut routes = Routes::new(self.cfg.partitions, vec![self.node_client_addr(seed_node)]);
        self.probe_with_routes(&mut routes, partition, legacy)
    }

    /// Independent observer auditing every client response/acknowledgement for
    /// [`FleetRule::NonHolder`] and [`FleetRule::Returned`].
    fn observe_client_response(&mut self, responder: u16, partition: u32, outcome: ClientOutcome) {
        let idx = usize::from(responder);
        if idx >= self.nodes.len() || partition >= self.cfg.partitions {
            return;
        }
        let active = &self.partitions[partition as usize].active_record;
        let (is_member_host, in_active_record) = match self.nodes[idx].partitions.get(&partition) {
            Some(PartHost::Running { replica, .. })
                if replica.member_role() == MemberRole::Member =>
            {
                let in_active = active
                    .members
                    .position_of(responder, replica.stint())
                    .is_some();
                (true, in_active)
            }
            _ => (false, false),
        };
        match outcome {
            ClientOutcome::Accepted => {
                if !is_member_host {
                    self.broke(
                        FleetRule::NonHolder,
                        Some(partition),
                        Some(responder),
                        format!(
                            "non-holder node {responder} accepted/answered client command for partition {partition} instead of refusing with NotLeader/Stopped"
                        ),
                    );
                } else if !in_active_record {
                    self.broke(
                        FleetRule::Returned,
                        Some(partition),
                        Some(responder),
                        format!(
                            "returned stale-stint replica on node {responder} answered client command for p={partition}"
                        ),
                    );
                }
            }
            ClientOutcome::Refused(code) => {
                if !is_member_host && !matches!(code, RefusalCode::NotLeader | RefusalCode::Stopped)
                {
                    self.broke(
                        FleetRule::NonHolder,
                        Some(partition),
                        Some(responder),
                        format!("non-holder node {responder} answered client with {code:?}"),
                    );
                }
            }
        }
    }

    /// Runs a single-shot client route probe using an existing [`Routes`]
    /// cache, returning the primary reached (if any), hops taken, and refusal
    /// codes observed.
    pub fn probe_with_routes(
        &mut self,
        routes: &mut Routes,
        partition: u32,
        legacy: bool,
    ) -> RouteProbeResult {
        let max_hops = routes.max_hops();
        let mut hops = 0u32;
        let mut refusals = Vec::new();
        let mut visited = Vec::new();
        let mut hinted_hop: Option<NodeId> = None;
        loop {
            let (target_node_opt, addr) = if let Some(h) = hinted_hop.take()
                && let Some(a) = routes.address(h)
            {
                (Some(h), a.to_owned())
            } else {
                match routes.target(partition) {
                    Target::Leader(n, a) | Target::Member(n, a) => (Some(n), a.to_owned()),
                    Target::Answered(a) | Target::Seed(a) => (None, a.to_owned()),
                    _ => {
                        return RouteProbeResult {
                            reached: None,
                            hops,
                            refusals,
                            visited,
                        };
                    }
                }
            };
            let Some(node_id) = target_node_opt
                .filter(|&nid| {
                    usize::from(nid) < self.nodes.len()
                        && self.resolve_client_addr(&addr) == Some(nid)
                })
                .or_else(|| self.resolve_client_addr(&addr))
            else {
                routes.failed(partition, target_node_opt, &addr);
                if hops >= max_hops {
                    return RouteProbeResult {
                        reached: None,
                        hops,
                        refusals,
                        visited,
                    };
                }
                hops += 1;
                continue;
            };
            visited.push(node_id);
            let idx = usize::from(node_id);
            if idx >= self.nodes.len()
                || self.nodes[idx].down
                || self.nodes[idx].stalled_until.is_some()
            {
                routes.failed(partition, target_node_opt, &addr);
                if hops >= max_hops {
                    return RouteProbeResult {
                        reached: None,
                        hops,
                        refusals,
                        visited,
                    };
                }
                hops += 1;
                continue;
            }
            let host_reply = match self.nodes[idx].partitions.get(&partition) {
                Some(PartHost::Running { replica, .. })
                    if replica.member_role() == MemberRole::Member
                        && replica.role() == Role::Primary =>
                {
                    0u8
                }
                Some(PartHost::Running { replica, .. })
                    if replica.member_role() == MemberRole::Member =>
                {
                    1u8
                }
                _ => 2u8,
            };
            match host_reply {
                0 => {
                    self.observe_client_response(node_id, partition, ClientOutcome::Accepted);
                    routes.answered(partition, Some(node_id), &addr);
                    return RouteProbeResult {
                        reached: Some(node_id),
                        hops,
                        refusals,
                        visited,
                    };
                }
                1 => {
                    let wire_refusal = self.build_wire_refusal(
                        node_id,
                        partition,
                        legacy,
                        true,
                        RefusalCode::NotLeader,
                    );
                    self.observe_client_response(
                        node_id,
                        partition,
                        ClientOutcome::Refused(wire_refusal.code),
                    );
                    refusals.push(wire_refusal.code);
                    hinted_hop = zr_client::apply_refusal_to_routes(
                        routes,
                        partition,
                        node_id,
                        &addr,
                        &wire_refusal,
                        &[],
                    );
                }
                _ => {
                    let expected_code = if legacy {
                        RefusalCode::Stopped
                    } else {
                        RefusalCode::NotLeader
                    };
                    let wire_refusal =
                        self.build_wire_refusal(node_id, partition, legacy, false, expected_code);
                    self.observe_client_response(
                        node_id,
                        partition,
                        ClientOutcome::Refused(wire_refusal.code),
                    );
                    refusals.push(wire_refusal.code);
                    hinted_hop = zr_client::apply_refusal_to_routes(
                        routes,
                        partition,
                        node_id,
                        &addr,
                        &wire_refusal,
                        &[],
                    );
                }
            }
            if hops >= max_hops {
                return RouteProbeResult {
                    reached: None,
                    hops,
                    refusals,
                    visited,
                };
            }
            hops += 1;
        }
    }

    fn step_clients(&mut self) {
        let now = self.now;
        let client_count = self.clients.len();
        for ci in 0..client_count {
            let Some(cmd) = self.clients[ci].pending.clone() else {
                continue;
            };
            if let Some((target, _, _, ref addr)) = cmd.in_flight {
                // Verify the target is still running and primary for this partition;
                // if it stepped down or went down, retry via Routes.
                let still_primary = !self.nodes[usize::from(target)].down
                    && self.nodes[usize::from(target)].stalled_until.is_none()
                    && matches!(
                        self.nodes[usize::from(target)].partitions.get(&cmd.partition),
                        Some(PartHost::Running { replica, .. }) if replica.role() == Role::Primary
                    );
                if !still_primary {
                    self.clients[ci]
                        .routes
                        .failed(cmd.partition, Some(target), addr);
                    if let Some(p) = self.clients[ci].pending.as_mut() {
                        p.in_flight = None;
                        p.next_try_at = now + 5 * MS;
                    }
                }
                continue;
            }
            if now < cmd.next_try_at {
                continue;
            }
            self.attempt_client_command(ci, cmd.partition, cmd.idem_key, cmd.delta, now);
        }
    }

    fn attempt_client_command(
        &mut self,
        ci: usize,
        partition: u32,
        idem_key: u64,
        delta: u64,
        now: Nanos,
    ) {
        let legacy = self.clients[ci].legacy;
        let max_hops = self.clients[ci].routes.max_hops();
        let mut hops = 0u32;
        let mut hinted_hop: Option<NodeId> = None;

        loop {
            let (target_node_opt, addr) = if let Some(h) = hinted_hop.take()
                && let Some(a) = self.clients[ci].routes.address(h)
            {
                (Some(h), a.to_owned())
            } else {
                match self.clients[ci].routes.target(partition) {
                    Target::Leader(n, a) | Target::Member(n, a) => (Some(n), a.to_owned()),
                    Target::Answered(a) | Target::Seed(a) => (None, a.to_owned()),
                    _ => {
                        if let Some(p) = self.clients[ci].pending.as_mut() {
                            p.next_try_at = now + 20 * MS;
                        }
                        return;
                    }
                }
            };
            let Some(node_id) = target_node_opt
                .filter(|&nid| {
                    usize::from(nid) < self.nodes.len()
                        && self.resolve_client_addr(&addr) == Some(nid)
                })
                .or_else(|| self.resolve_client_addr(&addr))
            else {
                self.clients[ci]
                    .routes
                    .failed(partition, target_node_opt, &addr);
                if hops >= max_hops {
                    break;
                }
                hops += 1;
                continue;
            };
            let idx = usize::from(node_id);
            if idx >= self.nodes.len()
                || self.nodes[idx].down
                || self.nodes[idx].stalled_until.is_some()
            {
                self.clients[ci]
                    .routes
                    .failed(partition, target_node_opt, &addr);
                if hops >= max_hops {
                    break;
                }
                hops += 1;
                continue;
            }

            // Dispatch strictly according to the node's own local host state
            // (never consulting the global oracle to short-circuit returned
            // old-epoch replicas). All outcomes pass through the independent
            // `observe_client_response` auditor.
            let is_local_member = matches!(
                self.nodes[idx].partitions.get(&partition),
                Some(PartHost::Running { replica, .. })
                    if replica.member_role() == MemberRole::Member
            );

            if !is_local_member {
                // Non-holder (absent, tombstone, learner, or retired):
                // must refuse ONLY with NotLeader (13) or Stopped (2).
                if self.defect == Some(FleetDefect::NonHolderAcceptsClient) {
                    self.clients[ci].pending = None;
                    self.observe_client_response(node_id, partition, ClientOutcome::Accepted);
                    return;
                }
                let expected_code = if legacy {
                    RefusalCode::Stopped
                } else {
                    RefusalCode::NotLeader
                };
                let wire_refusal =
                    self.build_wire_refusal(node_id, partition, legacy, false, expected_code);
                self.observe_client_response(
                    node_id,
                    partition,
                    ClientOutcome::Refused(wire_refusal.code),
                );
                hinted_hop = zr_client::apply_refusal_to_routes(
                    &mut self.clients[ci].routes,
                    partition,
                    node_id,
                    &addr,
                    &wire_refusal,
                    &[],
                );
            } else {
                // Local member replica (whether active or a returned old-epoch
                // replica): actually submit the command to `Replica::submit`!
                let mut recs = Records::new();
                recs.push(&encode_counter_payload(idem_key, delta));
                self.out.clear();
                let (submit_res, hash_opt, rep_epoch) =
                    match self.nodes[idx].partitions.get_mut(&partition) {
                        Some(PartHost::Running { replica, .. }) => {
                            let ep = replica.epoch();
                            let res = replica.submit(&recs, &mut self.out);
                            let hash = res.as_ref().ok().and_then(|&lsn| replica.hash_at(lsn));
                            (res, hash, ep)
                        }
                        _ => (Err(zr_core::Refusal::overloaded(1)), None, 0),
                    };
                match (submit_res, hash_opt) {
                    (Ok(lsn), Some(hash)) => {
                        self.report.client_hops += u64::from(hops);
                        self.report.client_max_hops_seen =
                            self.report.client_max_hops_seen.max(hops);
                        if hops > MAX_HOPS {
                            self.broke(
                                FleetRule::Routes,
                                Some(partition),
                                Some(node_id),
                                format!(
                                    "client took {hops} hops (> MAX_HOPS={MAX_HOPS}) reaching primary node {node_id}"
                                ),
                            );
                        }
                        if let Some(p) = self.clients[ci].pending.as_mut() {
                            p.in_flight = Some((node_id, lsn, hash, addr));
                        }
                        self.carry_out(node_id, partition, now);
                        return;
                    }
                    (Err(refusal), _) if refusal.code == RefusalCode::Overloaded => {
                        if let Some(p) = self.clients[ci].pending.as_mut() {
                            p.next_try_at = now + 10 * MS;
                        }
                        return;
                    }
                    (Err(refusal), _) => {
                        if self.defect == Some(FleetDefect::ReturnedReplicaAnswersClient)
                            && rep_epoch < self.partitions[partition as usize].active_record.epoch
                        {
                            // Defective stale-epoch replica answers the client
                            // directly despite `Replica::submit` refusing it.
                            self.clients[ci].pending = None;
                            self.observe_client_response(
                                node_id,
                                partition,
                                ClientOutcome::Accepted,
                            );
                            return;
                        }
                        let wire_refusal =
                            self.build_wire_refusal(node_id, partition, legacy, true, refusal.code);
                        self.observe_client_response(
                            node_id,
                            partition,
                            ClientOutcome::Refused(wire_refusal.code),
                        );
                        hinted_hop = zr_client::apply_refusal_to_routes(
                            &mut self.clients[ci].routes,
                            partition,
                            node_id,
                            &addr,
                            &wire_refusal,
                            &[],
                        );
                    }
                    (Ok(_), None) => {
                        if let Some(p) = self.clients[ci].pending.as_mut() {
                            p.next_try_at = now + 10 * MS;
                        }
                        return;
                    }
                }
            }

            if hops >= max_hops {
                break;
            }
            hops += 1;
        }
        self.report.client_hops += u64::from(hops);
        self.report.client_max_hops_seen = self.report.client_max_hops_seen.max(hops);
        if let Some(p) = self.clients[ci].pending.as_mut() {
            p.next_try_at = now + 20 * MS;
        }
    }

    // -----------------------------------------------------------------------
    // Time stepping, chaos driver, settling, and full fleet audit
    // -----------------------------------------------------------------------

    fn next_disk_due(&self, limit: Nanos) -> Option<(Nanos, u16, u32)> {
        let mut best: Option<(Nanos, u16, u32)> = None;
        for n in &self.nodes {
            if n.down || n.stalled_until.is_some() {
                continue;
            }
            for (&p, host) in &n.partitions {
                if let PartHost::Running { store, .. } = host
                    && let Some(due) = store.due()
                    && due <= limit
                    && best.is_none_or(|b| (due, n.id, p) < b)
                {
                    best = Some((due, n.id, p));
                }
            }
        }
        best
    }

    fn run_until(&mut self, end: Nanos) {
        loop {
            let net_due = self.net.next_due().filter(|&t| t <= end);
            let disk_due = self.next_disk_due(end);
            let admin_due = self
                .admin_wire
                .peek()
                .map(|Reverse(e)| e.deliver_at)
                .filter(|&t| t <= end);
            let next_kind = [
                net_due.map(|t| (t, 0u8)),
                disk_due.map(|(t, _, _)| (t, 1u8)),
                admin_due.map(|t| (t, 2u8)),
            ]
            .into_iter()
            .flatten()
            .min();
            match next_kind {
                None => break,
                Some((nt, 0)) => {
                    if let Some((from, to, ver, bytes)) = self.net.take_due(nt) {
                        self.deliver_net(nt, from, to, ver, bytes);
                    }
                }
                Some(_) if disk_due.is_some_and(|(dt, _, _)| next_kind == Some((dt, 1))) => {
                    if let Some((dt, node_id, partition)) = disk_due {
                        self.disk_step(node_id, partition, dt);
                    }
                }
                Some((_, 2)) => {
                    if let Some(Reverse(env)) = self.admin_wire.pop() {
                        let t = env.deliver_at;
                        self.deliver_admin_env(env, t);
                    }
                }
                _ => break,
            }
        }
    }

    /// Advances simulated time by `dt` nanoseconds, delivering network frames,
    /// completing disk phases, ticking every replica and gossip timer, stepping
    /// operators and clients, and checking continuous invariants.
    pub fn advance(&mut self, dt: Nanos) {
        let end = self.now.saturating_add(dt.max(1));
        self.run_until(end);
        self.now = end;

        // Trigger scheduled restarts and stall wakes.
        let node_count = self.nodes.len() as u16;
        for n in 0..node_count {
            if self.nodes[usize::from(n)]
                .restart_at
                .is_some_and(|t| t <= end)
            {
                self.nodes[usize::from(n)].restart_at = None;
                if self.nodes[usize::from(n)].down {
                    self.boot_node(n);
                } else {
                    self.crash_node(n);
                    self.boot_node(n);
                }
            }
            if self.nodes[usize::from(n)]
                .stalled_until
                .is_some_and(|t| t <= end)
            {
                self.wake_node(n);
            }
        }

        // Tick every running replica on every up, unstalled node.
        for n in 0..node_count {
            let idx = usize::from(n);
            if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
                continue;
            }
            let local_now = self.local(n, end);
            let wall = local_now / MS;
            let parts: Vec<u32> = self.nodes[idx].partitions.keys().copied().collect();
            for p in parts {
                if !matches!(
                    self.nodes[idx].partitions.get(&p),
                    Some(PartHost::Running { .. })
                ) {
                    continue;
                }
                self.out.clear();
                if let Some(PartHost::Running { replica, .. }) =
                    self.nodes[idx].partitions.get_mut(&p)
                {
                    replica.set_wall(wall);
                    replica.tick(local_now, &mut self.out);
                }
                self.carry_out(n, p, end);
                self.try_submit_hand_out(n, p, end);
                self.step_follower(n, p);
            }
            self.tick_node_gossip(n, end);
        }
        self.step_admin_queues(end);

        // Exercise planted TableOrder downgrade defect if armed: actually
        // replace a running node's live placement table with a downgraded slot
        // for partition 0 without restarting, leaving `audit_table_invariants`
        // to detect the violation independently.
        if self.defect == Some(FleetDefect::TableOrderDowngrade) {
            for n in 0..node_count {
                let idx = usize::from(n);
                if self.nodes[idx].down {
                    continue;
                }
                if let Some(slot) = self.nodes[idx].gossip.table().get(0)
                    && slot.entry().view().is_some()
                {
                    let lower = entry_from_record(
                        0,
                        0,
                        &self.partitions[0].committed_records[&0],
                        None,
                        None,
                    );
                    if &lower < slot.entry() {
                        let mut downgraded = Table::new(self.cfg.partitions).expect("valid table");
                        let _ = downgraded.merge(lower, Source::Formation);
                        for q in 1..self.cfg.partitions {
                            if let Some(s) = self.nodes[idx].gossip.table().get(q) {
                                let _ = downgraded.merge(s.entry().clone(), Source::Sent);
                            }
                        }
                        for ns in self.nodes[idx].gossip.table().nodes() {
                            let _ = downgraded.merge_node(ns.entry().clone(), Source::Sent);
                        }
                        self.nodes[idx].gossip.sim_replace_table(downgraded);
                        break;
                    }
                }
            }
        }

        self.step_operators();
        self.clear_recovered_damaged_nodes();
        self.step_clients();
        self.audit_table_invariants();
        self.audit_planted_corrections();
    }

    /// Stops all fault injection, heals every link, wakes every stalled node,
    /// clears disk/gossip corruption, and restarts every down node.
    pub fn calm_down(&mut self) {
        self.calmed = true;
        self.gossip_corrupt = (0, 1);
        self.net.heal();
        let mut quiet = self.cfg.net.clone();
        quiet.drop = (0, 1);
        quiet.duplicate = (0, 1);
        quiet.hold = (0, 1);
        quiet.max_hold = 0;
        self.net.set_faults(quiet);

        for n in 0..self.cfg.nodes {
            let idx = usize::from(n);
            self.nodes[idx].disk.set_faults(calm_disk_faults());
            if self.nodes[idx].stalled_until.is_some() {
                self.wake_node(n);
            }
            if self.nodes[idx].down {
                self.boot_node(n);
            }
        }
        self.refresh_all_feeders();
        // Send link-up digests across the healed fleet.
        let now = self.now;
        for n in 0..self.cfg.nodes {
            self.emit_link_up_digests(n, now);
        }
        self.note(|| "calm_down: all faults stopped and links healed".to_string());
    }

    fn random_valid_move(&mut self) -> Option<(u32, u16, u16)> {
        let p = self.rng.below(u64::from(self.cfg.partitions)) as u32;
        let active = &self.partitions[p as usize].active_record;
        if active.members.len() < 2 {
            return None;
        }
        let non_members: Vec<u16> = (0..self.cfg.nodes)
            .filter(|&n| !active.members.contains_node(n))
            .collect();
        if non_members.is_empty() {
            return None;
        }
        let from_idx = self.rng.below(active.members.len() as u64) as usize;
        let from = active.members.node(from_idx);
        let to = non_members[self.rng.below(non_members.len() as u64) as usize];
        if self.would_cut_sharing_graph(p, from, to) {
            return None;
        }
        Some((p, from, to))
    }

    /// Drives the fleet through `plan.steps` seeded chaos steps exercising
    /// client writes, moves (`plan` and random), dual concurrent operators,
    /// cancels, node crashes/stalls, asymmetric cuts, returning removed
    /// replicas, planted wrong entries, whole-fleet restarts, and leader spread.
    pub fn drive(&mut self, plan: &FleetPlan) {
        self.gossip_corrupt = plan.gossip_corrupt;
        // Brief warm-up so initial primaries elect before chaos strikes.
        for _ in 0..25 {
            self.advance(10 * MS);
            if (0..self.cfg.partitions).all(|p| self.primary_node(p).is_some()) {
                break;
            }
        }

        for _step in 0..plan.steps {
            self.report.steps += 1;

            // 1. Client counter writes routed through `Routes`.
            if self.rng.chance(plan.client_write.0, plan.client_write.1) && !self.clients.is_empty()
            {
                let ci = self.rng.below(self.clients.len() as u64) as usize;
                let p = self.rng.below(u64::from(self.cfg.partitions)) as u32;
                let delta = self.rng.range(1, 10);
                let _ = self.client_increment(ci, p, delta);
            }

            // 2. Start a partition move (preferentially replacing wiped active members).
            if self.active_moves.len() < 3 {
                if let Some((p, from, to)) = self.pick_wiped_replacement(false) {
                    let _ = self.start_move(p, from, to);
                } else if self.rng.chance(plan.move_start.0, plan.move_start.1) {
                    let picked = if self.rng.chance(plan.use_planner.0, plan.use_planner.1) {
                        let without_node = if self.rng.chance(1, 3) {
                            vec![self.rng.below(u64::from(self.cfg.nodes)) as u16]
                        } else {
                            Vec::new()
                        };
                        self.pick_planned_move(&without_node)
                            .or_else(|| self.random_valid_move())
                    } else {
                        self.random_valid_move()
                    };
                    if let Some((p, from, to)) = picked
                        && !self.active_moves.iter().any(|m| {
                            m.task.partition() == p
                                && m.task.source_node() == Some(from)
                                && m.task.to_node() == Some(to)
                        })
                    {
                        let _ = self.start_move(p, from, to);
                    }
                }
            }

            // 3. Dual concurrent operator on the same partition (same or different target).
            if !self.active_moves.is_empty()
                && self.active_moves.len() < 4
                && self.rng.chance(plan.dual_operator.0, plan.dual_operator.1)
            {
                let idx = self.rng.below(self.active_moves.len() as u64) as usize;
                let p = self.active_moves[idx].task.partition();
                if let (Some(from1), Some(to1)) = (
                    self.active_moves[idx].task.source_node(),
                    self.active_moves[idx].task.to_node(),
                ) {
                    let active = self.partitions[p as usize].active_record.clone();
                    let same_target = self.rng.chance(1, 2);
                    if same_target {
                        // Pick a distinct `from2 != from1` to the SAME target `to1` (tests join refusal).
                        if let Some(from2) =
                            active.members.iter().map(|m| m.node).find(|&n| n != from1)
                            && !self.active_moves.iter().any(|m| {
                                m.task.partition() == p
                                    && m.task.source_node() == Some(from2)
                                    && m.task.to_node() == Some(to1)
                            })
                            && self.start_move(p, from2, to1).is_some()
                        {
                            self.report.dual_operator_races += 1;
                        }
                    } else {
                        // Different target `to2` on the same partition!
                        let to2 = (0..self.cfg.nodes)
                            .find(|&n| n != to1 && !active.members.contains_node(n));
                        if let Some(t2) = to2
                            && !self.active_moves.iter().any(|m| {
                                m.task.partition() == p
                                    && m.task.source_node() == Some(from1)
                                    && m.task.to_node() == Some(t2)
                            })
                            && self.start_move(p, from1, t2).is_some()
                        {
                            self.report.dual_operator_races += 1;
                        }
                    }
                }
            }

            // 4. Cancel an active move (before or after commit).
            if !self.active_moves.is_empty()
                && self.rng.chance(plan.cancel_move.0, plan.cancel_move.1)
            {
                let idx = self.rng.below(self.active_moves.len() as u64) as usize;
                let id = self.active_moves[idx].id;
                let _ = self.cancel_move(id);
            }

            // 5. Node-level crash (preferentially hitting source/target/primary of a move).
            if self.rng.chance(plan.crash_node.0, plan.crash_node.1) {
                let victim = if !self.active_moves.is_empty() && self.rng.chance(1, 2) {
                    let m =
                        &self.active_moves[self.rng.below(self.active_moves.len() as u64) as usize];
                    let p = m.task.partition();
                    match self.rng.below(3) {
                        0 => m
                            .task
                            .source_node()
                            .unwrap_or_else(|| self.rng.below(u64::from(self.cfg.nodes)) as u16),
                        1 => m
                            .task
                            .to_node()
                            .unwrap_or_else(|| self.rng.below(u64::from(self.cfg.nodes)) as u16),
                        _ => self
                            .primary_node(p)
                            .or_else(|| m.task.source_node())
                            .unwrap_or_else(|| self.rng.below(u64::from(self.cfg.nodes)) as u16),
                    }
                } else {
                    self.rng.below(u64::from(self.cfg.nodes)) as u16
                };
                if !self.nodes[usize::from(victim)].down {
                    self.crash_node(victim);
                    let down_for = self.rng.range(40 * MS, 250 * MS);
                    self.restart_node_after(victim, down_for);
                }
            }

            // 6. Node-level stall.
            if self.rng.chance(plan.stall_node.0, plan.stall_node.1) {
                let victim = self.rng.below(u64::from(self.cfg.nodes)) as u16;
                if !self.nodes[usize::from(victim)].down
                    && self.nodes[usize::from(victim)].stalled_until.is_none()
                {
                    let dur = self.rng.range(30 * MS, 200 * MS);
                    self.stall_node(victim, dur);
                }
            }

            // 7. Network partition or lasting asymmetric cut (and occasional heal).
            if self.rng.chance(plan.cut_link.0, plan.cut_link.1) {
                if self.net.partitioned() && self.rng.chance(1, 2) {
                    self.heal_links();
                } else if self.cfg.nodes >= 2 {
                    let a = self.rng.below(u64::from(self.cfg.nodes)) as u16;
                    let mut b = self.rng.below(u64::from(self.cfg.nodes - 1)) as u16;
                    if b >= a {
                        b += 1;
                    }
                    // Half asymmetric one-way cut, half symmetric cut.
                    self.cut(a, b, true);
                    if self.rng.chance(1, 2) {
                        self.cut(b, a, true);
                    }
                }
            }

            // 8. Return a removed replica with its saved pre-move disk.
            if !self.saved_pre_move.is_empty()
                && self
                    .rng
                    .chance(plan.return_removed.0, plan.return_removed.1)
            {
                let keys: Vec<(u16, u32)> = self.saved_pre_move.keys().copied().collect();
                let (node, p) = keys[self.rng.below(keys.len() as u64) as usize];
                let _ = self.return_removed_with_old_disk(node, p);
            }

            // 9. Plant a wrong placement entry (wrong epoch, wrong record, high count, equal rank).
            if self
                .rng
                .chance(plan.plant_wrong_entry.0, plan.plant_wrong_entry.1)
            {
                let target = self.rng.below(u64::from(self.cfg.nodes)) as u16;
                let p = self.rng.below(u64::from(self.cfg.partitions)) as u32;
                let kind = match self.rng.below(4) {
                    0 => WrongEntryKind::WrongEpoch,
                    1 => WrongEntryKind::WrongRecord,
                    2 => WrongEntryKind::HighCount(self.rng.range(1, 4)),
                    _ => WrongEntryKind::EqualRankConflict,
                };
                let _ = self.plant_wrong_entry(target, p, kind);
            }

            // 10. Whole-fleet restart keeping `fleet.hints` files.
            if self
                .rng
                .chance(plan.whole_fleet_restart.0, plan.whole_fleet_restart.1)
            {
                self.crash_and_restart_all_keeping_hints();
            }

            // 11. Leadership spread via `preferred_leaders`.
            if self.rng.chance(plan.leader_spread.0, plan.leader_spread.1) {
                let _ = self.spread_leaders();
            }

            // 12. Node-level lost disk within per-partition fault budgets.
            if self.rng.chance(plan.lose_disk.0, plan.lose_disk.1) {
                let eligible: Vec<u16> = (0..self.cfg.nodes)
                    .filter(|&n| self.can_lose_node_disk(n))
                    .collect();
                if !eligible.is_empty() {
                    let victim = eligible[self.rng.below(eligible.len() as u64) as usize];
                    if self.lose_node_disk(victim) {
                        let down_for = self.rng.range(40 * MS, 250 * MS);
                        self.restart_node_after(victim, down_for);
                    }
                }
            }

            self.advance(plan.step_dt);
        }
    }

    /// Marks `node` as permanently damaged within the per-partition fault
    /// budget (`damaged <= n - quorum(n)` on every partition holding `node`).
    /// Returns `true` if `node` was marked damaged, or `false` if doing so
    /// would exhaust any partition's fault budget.
    pub fn mark_node_damaged(&mut self, node: u16) -> bool {
        let idx = usize::from(node);
        if idx >= self.nodes.len() || self.nodes[idx].damaged {
            return false;
        }
        for po in &self.partitions {
            if !po.active_record.members.contains_node(node) {
                continue;
            }
            let max_bad = po
                .active_record
                .members
                .len()
                .saturating_sub(quorum(po.active_record.members.len()));
            let cur_bad = po
                .active_record
                .members
                .iter()
                .filter(|m| self.nodes[usize::from(m.node)].damaged)
                .count();
            if cur_bad + 1 > max_bad {
                return false;
            }
        }
        self.nodes[idx].damaged = true;
        true
    }

    /// Returns whether `node` can lose its entire disk without violating any
    /// partition's fault budget, durable quorum of committed state, or
    /// uncommitted membership change safety.
    pub fn can_lose_node_disk(&self, node: u16) -> bool {
        if node >= self.cfg.nodes || self.nodes[usize::from(node)].damaged {
            return false;
        }
        for p in 0..self.cfg.partitions {
            for n in &self.nodes {
                if let Some(PartHost::Running { replica, .. }) = n.partitions.get(&p) {
                    let info = replica.members();
                    if info.pending.is_some() || info.open_entry.is_some() {
                        return false;
                    }
                }
            }
            if self.active_moves.iter().any(|m| {
                m.task.partition() == p
                    && (matches!(
                        m.task,
                        OperatorTask::AddMember { .. } | OperatorTask::RemoveMember { .. }
                    ) || matches!(
                        m.phase,
                        OpPhase::AwaitCmd {
                            action: OpActionKind::Change,
                            ..
                        }
                    ))
            }) {
                return false;
            }
            if self.nodes.iter().any(|n| {
                n.admin.queue.iter().any(|(_, cmd)| {
                    matches!(cmd, AdminCommand::Change { partition, .. } if *partition == p)
                })
            }) || self.admin_wire.iter().any(|Reverse(env)| {
                matches!(
                    env.payload,
                    AdminPayload::SubmitReq {
                        cmd: AdminCommand::Change { partition, .. },
                        ..
                    } if partition == p
                )
            }) {
                return false;
            }
            let po = &self.partitions[p as usize];
            let rec = &po.active_record;
            if !rec.members.contains_node(node) {
                continue;
            }
            if rec.members.len() <= 1 {
                return false;
            }
            let need = quorum(rec.members.len());
            let bad = rec
                .members
                .iter()
                .filter(|m| m.node == node || self.nodes[usize::from(m.node)].damaged)
                .count();
            if bad > rec.members.len().saturating_sub(need) {
                return false;
            }
            let max_committed_lsn = po.committed_hashes.keys().next_back().copied().unwrap_or(0);
            let durable_others = rec
                .members
                .iter()
                .filter(|m| m.node != node && !self.nodes[usize::from(m.node)].damaged)
                .filter(|m| {
                    let n = &self.nodes[usize::from(m.node)];
                    if n.down {
                        return false;
                    }
                    matches!(
                        n.partitions.get(&p),
                        Some(PartHost::Running {
                            replica,
                            stint,
                            last_durable_epoch,
                            ..
                        }) if *stint == m.stint
                            && *last_durable_epoch == Some(rec.epoch)
                            && replica.member_role() == MemberRole::Member
                            && replica.is_anchored()
                            && !replica.is_healing()
                            && replica.role() != Role::Recovering
                            && replica.commit().0 >= max_committed_lsn
                    )
                })
                .count();
            if durable_others < need {
                return false;
            }
        }
        true
    }

    /// Crashes `node` and replaces its disk with a fresh empty disk formatted
    /// only with its original `fleet.block`, wiping `fleet.hints` and all
    /// partition superblocks, logs, snapshots, learner move records, and
    /// tombstones. Returns `false` if [`Self::can_lose_node_disk`] rejects
    /// `node`.
    pub fn lose_node_disk(&mut self, node: u16) -> bool {
        if !self.can_lose_node_disk(node) {
            return false;
        }
        assert!(self.mark_node_damaged(node));
        self.crash_node(node);
        let idx = usize::from(node);
        let old_meta_dir = self.nodes[idx].disk.dir(NODE_META_DIR);
        let fleet_block = self.nodes[idx].disk.undisturbed(|| {
            match open_fleet_block(&*old_meta_dir).expect("open fleet block") {
                FleetOpen::Formatted { block, .. } => block,
                FleetOpen::Unformatted => panic!("node {node} missing fleet.block"),
            }
        });
        let fresh_disk = SimDisk::new(self.rng.next_u64(), SimClock::new(0));
        fresh_disk.set_faults(calm_disk_faults());
        format_fleet_block(&*fresh_disk.dir(NODE_META_DIR), &fleet_block)
            .expect("formatting fresh fleet block succeeds");
        fresh_disk.set_faults(self.cfg.disk.clone());
        self.nodes[idx].disk = fresh_disk;

        self.forgotten_tombstones.retain(|&(n, _), _| n != node);
        self.saved_pre_move.retain(|&(n, _), _| n != node);

        self.report.lost_disks += 1;
        self.mix(0x1057 ^ (u64::from(node) << 8) ^ self.report.lost_disks);
        self.note(|| {
            format!(
                "node {node}: lost disk (fresh empty fleet.block formatted; hints and all partition data wiped)"
            )
        });
        true
    }

    fn clear_recovered_damaged_nodes(&mut self) {
        for idx in 0..self.nodes.len() {
            if !self.nodes[idx].damaged || self.nodes[idx].down {
                continue;
            }
            let node = self.nodes[idx].id;
            let all_present = self.partitions.iter().all(|po| {
                let Some(pos) = po.active_record.members.position_of_node(node) else {
                    return true;
                };
                let want_stint = po.active_record.members.stint(pos);
                matches!(
                    self.nodes[idx].partitions.get(&po.id),
                    Some(PartHost::Running { replica, stint, .. })
                        if *stint == want_stint
                            && replica.member_role() == MemberRole::Member
                            && replica.is_anchored()
                )
            });
            if all_present {
                self.nodes[idx].damaged = false;
            }
        }
    }

    fn pick_wiped_replacement(&self, allow_cut: bool) -> Option<(u32, u16, u16)> {
        for p in 0..self.cfg.partitions {
            let active = &self.partitions[p as usize].active_record;
            for m in active.members.iter() {
                let from = m.node;
                let fn_state = &self.nodes[usize::from(from)];
                if fn_state.down || fn_state.partitions.contains_key(&p) {
                    continue;
                }
                if self
                    .active_moves
                    .iter()
                    .any(|mv| mv.task.partition() == p && mv.task.source_node() == Some(from))
                {
                    continue;
                }
                let candidates = (0..self.cfg.nodes).filter(|&n| {
                    !active.members.contains_node(n)
                        && !self.nodes[usize::from(n)].down
                        && self.nodes[usize::from(n)].stalled_until.is_none()
                });
                let best = candidates
                    .clone()
                    .find(|&n| {
                        !self.nodes[usize::from(n)].damaged
                            && !self.nodes[usize::from(n)].learners.contains_key(&p)
                            && self.nodes[usize::from(n)].learners.len() < self.cfg.max_moves
                            && !self.would_cut_sharing_graph(p, from, n)
                    })
                    .or_else(|| {
                        candidates.clone().find(|&n| {
                            !self.nodes[usize::from(n)].damaged
                                && !self.would_cut_sharing_graph(p, from, n)
                        })
                    })
                    .or_else(|| {
                        if allow_cut {
                            candidates
                                .clone()
                                .find(|&n| {
                                    !self.nodes[usize::from(n)].damaged
                                        && !self.nodes[usize::from(n)].learners.contains_key(&p)
                                        && self.nodes[usize::from(n)].learners.len()
                                            < self.cfg.max_moves
                                })
                                .or_else(|| {
                                    candidates
                                        .clone()
                                        .find(|&n| !self.nodes[usize::from(n)].damaged)
                                })
                                .or_else(|| candidates.clone().next())
                        } else {
                            None
                        }
                    });
                if let Some(to) = best {
                    return Some((p, from, to));
                }
            }
        }
        None
    }

    fn all_partitions_healthy_quorum(&self) -> bool {
        self.partitions.iter().all(|po| {
            let max_bad = po
                .active_record
                .members
                .len()
                .saturating_sub(quorum(po.active_record.members.len()));
            let bad = po
                .active_record
                .members
                .iter()
                .filter(|m| {
                    let n = &self.nodes[usize::from(m.node)];
                    if !n.damaged {
                        return false;
                    }
                    !matches!(
                        n.partitions.get(&po.id),
                        Some(PartHost::Running { replica, stint, .. })
                            if *stint == m.stint
                                && replica.member_role() == MemberRole::Member
                                && replica.is_anchored()
                    )
                })
                .count();
            bad <= max_bad
        })
    }

    fn fleet_unsettled_reason(&self) -> Option<String> {
        if self.net.partitioned() {
            return Some("network partitioned".to_string());
        }
        for n in &self.nodes {
            if n.down {
                return Some(format!("node {} still down", n.id));
            }
            if n.stalled_until.is_some() {
                return Some(format!("node {} still stalled", n.id));
            }
        }
        if !self.active_moves.is_empty() {
            let op = &self.active_moves[0];
            let p = op.task.partition();
            let to_diag = op.task.to_node().map(|to| {
                match self.nodes[usize::from(to)].partitions.get(&p) {
                    Some(PartHost::Running {
                        replica, follower, ..
                    }) => format!(
                        "to={to}(role={:?} mrole={:?} ep={} v={} held={} cross={} vlive={} slive={} vskip={} drop={:?})",
                        replica.role(),
                        replica.member_role(),
                        replica.epoch(),
                        replica.view(),
                        replica.held().0,
                        replica.is_crossing(),
                        follower.views_live,
                        follower.sinks_live,
                        follower.view_skipped,
                        replica.can_drop_partition()
                    ),
                    Some(PartHost::Tombstone { forgotten, .. }) => {
                        format!("to={to}(tomb f={forgotten})")
                    }
                    None => format!("to={to}(none)"),
                }
            });
            let lead_diag = self.primary_node(p).map(|lead| {
                match self.nodes[usize::from(lead)].partitions.get(&p) {
                    Some(PartHost::Running { replica, .. }) => {
                        let info = replica.members();
                        format!(
                            "lead={lead}(ep={} v={} lv={} dlv={:?} settling={} commit={} open={} pend={})",
                            replica.epoch(),
                            replica.view(),
                            replica.log_view(),
                            info.durable_log_view,
                            info.settling,
                            replica.commit().0,
                            info.open_entry.is_some(),
                            info.pending.is_some(),
                        )
                    }
                    _ => format!("lead={lead}(missing)"),
                }
            });
            return Some(format!(
                "{} active move(s) [first: #{} task={:?} phase={:?} cancel={} {lead_diag:?} {to_diag:?}]",
                self.active_moves.len(),
                op.id,
                op.task,
                op.phase,
                op.cancelling
            ));
        }
        let open_clients = self.clients.iter().filter(|c| c.pending.is_some()).count();
        if open_clients > 0 {
            return Some(format!("{open_clients} open client(s)"));
        }
        // Every partition has a primary in normal status and all active members agree.
        for po in &self.partitions {
            let p = po.id;
            let active = &po.active_record;
            let Some(lead) = self.primary_node(p) else {
                return Some(format!("p={p} has no primary (epoch={})", active.epoch));
            };
            let mut first: Option<(u32, u64, Lsn, Option<u64>)> = None;
            for m in active.members.iter() {
                let n = &self.nodes[usize::from(m.node)];
                let Some(PartHost::Running {
                    replica,
                    store,
                    follower,
                    last_durable_epoch,
                    ..
                }) = n.partitions.get(&p)
                else {
                    return Some(format!("p={p} active member {} not running", m.node));
                };
                if store.has_pending_ops()
                    || replica.member_role() != MemberRole::Member
                    || replica.stint() != m.stint
                    || replica.epoch() != active.epoch
                    || last_durable_epoch.is_none_or(|ep| ep < active.epoch)
                    || replica.is_crossing()
                    || !replica.settled()
                    || replica.members().open_entry.is_some()
                    || replica.members().pending.is_some()
                    || replica.leader() != Some(lead)
                    || follower.view_skipped
                    || !follower.views_live
                    || !follower.sinks_live
                {
                    return Some(format!(
                        "p={p} member {} unsettled (role={:?}, mrole={:?}, ep={}/{}, durable={:?}, crossing={}, settled={}, open={}, pending={}, lead={:?}/{lead}, disk={}, vlive={}, slive={}, vskip={})",
                        m.node,
                        replica.role(),
                        replica.member_role(),
                        replica.epoch(),
                        active.epoch,
                        last_durable_epoch,
                        replica.is_crossing(),
                        replica.settled(),
                        replica.members().open_entry.is_some(),
                        replica.members().pending.is_some(),
                        replica.leader(),
                        store.has_pending_ops(),
                        follower.views_live,
                        follower.sinks_live,
                        follower.view_skipped
                    ));
                }
                let state = (
                    replica.epoch(),
                    replica.view(),
                    replica.commit(),
                    replica.hash_at(replica.commit()),
                );
                match first {
                    None => first = Some(state),
                    Some(prev) if prev != state => {
                        return Some(format!(
                            "p={p} member {} state {state:?} != {prev:?}",
                            m.node
                        ));
                    }
                    _ => {}
                }
            }
            // Wait for any online non-member / returned old-epoch running replica
            // to retire via `Body::Epoch` and be forgotten before declaring settled.
            for n in &self.nodes {
                if let Some(PartHost::Running { replica, .. }) = n.partitions.get(&p)
                    && active.members.position_of(n.id, replica.stint()).is_none()
                {
                    let drop_res = replica.can_drop_partition();
                    let sweep_ok = self.can_sweep_orphan_learner(p, n.id, replica.stint());
                    let has_l = n.learners.get(&p).copied();
                    return Some(format!(
                        "p={p} non-member node {} still running (mrole={:?}, role={:?}, ep={}/{}, q={}, head={}, commit={}, stint={}, learner={has_l:?}, drop={drop_res:?}, sweep_ok={sweep_ok})",
                        n.id,
                        replica.member_role(),
                        replica.role(),
                        replica.epoch(),
                        active.epoch,
                        replica.group_record().q,
                        replica.head().0,
                        replica.commit().0,
                        replica.stint()
                    ));
                }
            }
            // Check all nodes' placement tables agree on p's committed record and leader
            // (unless an AtLimit u64::MAX entry was planted for p).
            let has_at_limit = self
                .planted_wrongs
                .iter()
                .any(|w| w.partition == p && w.at_limit);
            if !has_at_limit {
                let mut table_bytes: Option<&[u8]> = None;
                for n in &self.nodes {
                    let Some(slot) = n.gossip.table().get(p) else {
                        return Some(format!("p={p} node {} missing table slot", n.id));
                    };
                    let e = slot.entry();
                    if self.planted_hashes.contains(&e.hash())
                        || !entry_matches_record(e, active)
                        || e.leader() != Some(lead)
                    {
                        return Some(format!(
                            "p={p} node {} table mismatch (planted={}, ep={}/{}, count={}, lead={:?}/{lead})",
                            n.id,
                            self.planted_hashes.contains(&e.hash()),
                            e.epoch(),
                            active.epoch,
                            e.count(),
                            e.leader()
                        ));
                    }
                    match table_bytes {
                        None => table_bytes = Some(e.bytes()),
                        Some(tb) if tb != e.bytes() => {
                            return Some(format!(
                                "p={p} node {} table bytes differ (count={}, ep={}, view={:?})",
                                n.id,
                                e.count(),
                                e.epoch(),
                                e.view()
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }
        None
    }

    fn fleet_settled(&self) -> bool {
        self.fleet_unsettled_reason().is_none()
    }

    /// Calms all faults, drives active moves and open client commands to
    /// completion, and waits until every partition and placement table settles
    /// (plus one full quiet digest interval for [`FleetRule::Routes`]).
    pub fn settle(&mut self, within: Nanos) -> Result<(), FleetViolation> {
        self.calm_down();
        if !self.all_partitions_healthy_quorum() {
            return Ok(());
        }
        let until = self.now.saturating_add(within);
        let mut quiet_since: Option<Nanos> = None;

        while self.now < until {
            self.clear_recovered_damaged_nodes();
            // Reclaim any retired replicas that have durable majority adoption
            // and drop any orphaned learners once no active move owns them.
            if self.active_moves.is_empty() {
                for n in 0..self.cfg.nodes {
                    let retired_parts: Vec<u32> = self.nodes[usize::from(n)]
                        .partitions
                        .iter()
                        .filter_map(|(&p, h)| match h {
                            PartHost::Running { replica, .. }
                                if replica.member_role() == MemberRole::Retired =>
                            {
                                Some(p)
                            }
                            PartHost::Tombstone {
                                forgotten: false, ..
                            } => Some(p),
                            _ => None,
                        })
                        .collect();
                    for p in retired_parts {
                        let _ = self.forget_retired_node(n, p);
                    }
                    let orphan_learners: Vec<(u32, Learner)> = self.nodes[usize::from(n)]
                        .learners
                        .iter()
                        .map(|(&p, &l)| (p, l))
                        .collect();
                    for (p, l) in orphan_learners {
                        if self.can_sweep_orphan_learner(p, n, l.stint()) {
                            let _ = self.drop_learner_for_move(p, n, l.record());
                        }
                    }
                    let skipped_parts: Vec<u32> = self.nodes[usize::from(n)]
                        .partitions
                        .iter()
                        .filter_map(|(&p, h)| match h {
                            PartHost::Running {
                                replica, follower, ..
                            } if replica.member_role() == MemberRole::Member
                                && follower.view_skipped =>
                            {
                                Some(p)
                            }
                            _ => None,
                        })
                        .collect();
                    if self.nodes[usize::from(n)].admin.in_flight_rebuild.is_none()
                        && self.nodes[usize::from(n)].admin.queue.is_empty()
                    {
                        for p in skipped_parts {
                            let _ = self.nodes[usize::from(n)].admin.enqueue(
                                AdminCommand::RebuildView {
                                    partition: p,
                                    name: COUNTER_VIEW_NAME.to_string(),
                                },
                            );
                        }
                    }
                }
                if self.active_moves.is_empty() {
                    for p in 0..self.cfg.partitions {
                        let Some(lead) = self.primary_node(p) else {
                            continue;
                        };
                        let drop_stale_pending =
                            match self.nodes[usize::from(lead)].partitions.get(&p) {
                                Some(PartHost::Running { replica, .. }) => {
                                    let info = replica.members();
                                    if info.open_entry.is_none()
                                        && let Some(pend) = info.pending.as_ref()
                                        && !pend.handed_out
                                    {
                                        let target = match &pend.change {
                                            MemberChange::Replace { new, .. }
                                            | MemberChange::Add(new) => Some((new.node, new.stint)),
                                            _ => None,
                                        };
                                        target.is_some_and(|(tn, ts)| {
                                            !self.nodes[usize::from(tn)].down
                                                && !matches!(
                                                    self.nodes[usize::from(tn)].partitions.get(&p),
                                                    Some(PartHost::Running { stint, .. })
                                                        if *stint == ts
                                                )
                                        })
                                    } else {
                                        false
                                    }
                                }
                                _ => false,
                            };
                        if drop_stale_pending {
                            self.out.clear();
                            let dropped = match self.nodes[usize::from(lead)].partitions.get_mut(&p)
                            {
                                Some(PartHost::Running { replica, .. }) => {
                                    replica.drop_change(&mut self.out)
                                }
                                _ => Ok(false),
                            };
                            self.carry_out(lead, p, self.now);
                            if matches!(dropped, Ok(true)) {
                                self.partitions[p as usize].registered_owner = None;
                                self.publish_slot(lead, p);
                                self.note(|| {
                                    format!(
                                        "operator: dropped abandoned pending change for wiped learner on p={p}"
                                    )
                                });
                            }
                        }
                    }
                }
                if self.active_moves.is_empty()
                    && let Some((p, from, to)) = self.pick_wiped_replacement(true)
                {
                    let _ = self.start_move_with_options(p, from, to, false, false, true);
                }
            }

            if self.fleet_settled() {
                let since = *quiet_since.get_or_insert(self.now);
                if self.now >= since.saturating_add(self.cfg.table_interval) {
                    return Ok(());
                }
            } else {
                quiet_since = None;
            }
            self.advance(10 * MS);
        }

        // If any planted defect prevented healing, let `audit_planted_corrections`
        // record `FleetRule::Corrected` before returning `Liveness`.
        self.audit_planted_corrections();
        let reason = self
            .fleet_unsettled_reason()
            .unwrap_or_else(|| "quiet interval not reached".to_string());
        let detail = format!(
            "fleet did not settle within {} ms (active_moves={}, open_clients={}, reason={reason})",
            within / MS,
            self.active_moves.len(),
            self.clients.iter().filter(|c| c.pending.is_some()).count()
        );
        let v = FleetViolation {
            rule: FleetRule::Liveness,
            partition: None,
            node: None,
            detail,
        };
        self.violations.push(v.clone());
        Err(v)
    }

    /// Truncates the committed tail of `partition` to `after` on every active
    /// member (removing batch files starting above `after` and rewinding each
    /// superblock's commit/base) and restarts those nodes so they all agree on
    /// the truncated log. Intended only for negative `Agreement` oracle tests.
    #[doc(hidden)]
    pub fn truncate_committed_tail_for_test(&mut self, partition: u32, after: zr_core::Lsn) {
        let members: Vec<u16> = self.partitions[partition as usize]
            .active_record
            .members
            .iter()
            .map(|m| m.node)
            .collect();
        let log_dir = part_log_dir(partition);
        let meta_dir = part_meta_dir(partition);
        for &node in &members {
            let new_hash = if after == Lsn::ZERO {
                Some(0)
            } else {
                match self.nodes[usize::from(node)].partitions.get(&partition) {
                    Some(PartHost::Running { replica, .. }) => replica.hash_at(after),
                    _ => None,
                }
            }
            .expect("hash at truncation point must be known");
            self.crash_node(node);
            let disk = &self.nodes[usize::from(node)].disk;
            disk.undisturbed(|| {
                let dir = disk.dir(&log_dir);
                if let Ok(names) = dir.list() {
                    for name in names {
                        if let Some(first) = batch_of(&name)
                            && first > after.0
                        {
                            let _ = dir.remove(&name);
                        }
                    }
                    let _ = dir.sync();
                }
                let meta = disk.dir(&meta_dir);
                if let Ok(mut sb) = Superblock::open_with_area(meta) {
                    let mut state = *sb.state();
                    if state.commit_lsn > after {
                        state.commit_lsn = after;
                        state.commit_chain_hash = new_hash;
                    }
                    if state.base > after {
                        state.base = after;
                        state.base_chain_hash = new_hash;
                    }
                    sb.write(&state).expect("rewrite truncated superblock");
                }
            });
        }
        for node in members {
            self.restart_node(node);
        }
    }

    /// Marks `node`'s superblock for `partition` as `recovering = true` and
    /// restarts `node`, simulating reboot after an interrupted recovery write.
    /// Intended only for negative `Forgotten` operator durable-epoch tests.
    #[doc(hidden)]
    pub fn mark_superblock_recovering_for_test(&mut self, node: u16, partition: u32) {
        let meta_dir = part_meta_dir(partition);
        self.crash_node(node);
        let disk = &self.nodes[usize::from(node)].disk;
        disk.undisturbed(|| {
            let meta = disk.dir(&meta_dir);
            if let Ok(mut sb) = Superblock::open_with_area(meta) {
                let mut state = *sb.state();
                state.recovering = true;
                sb.write(&state).expect("rewrite recovering superblock");
            }
        });
        self.restart_node(node);
    }

    /// Runs the full final verification across all seven fleet rules plus
    /// single-partition agreement and exact counter sum.
    pub fn check(&mut self) -> Result<FleetReport, Box<FleetFailure>> {
        self.audit_move_limits();
        self.audit_table_invariants();
        self.audit_planted_corrections();

        // 1. Exact committed counter sum & no lost acknowledged writes (Agreement).
        for p in 0..self.cfg.partitions {
            let expected: u64 = self.partitions[p as usize].expected_idem.values().sum();
            let committed = self.partitions[p as usize].committed_sum;
            let missing: Vec<u64> = self.partitions[p as usize]
                .expected_idem
                .keys()
                .filter(|k| !self.partitions[p as usize].seen_idem.contains(k))
                .copied()
                .collect();
            if !missing.is_empty() || committed != expected {
                self.broke(
                    FleetRule::Agreement,
                    Some(p),
                    None,
                    format!(
                        "counter mismatch on p={p}: committed_sum={committed}, expected_sum={expected}, missing_idem={missing:?}"
                    ),
                );
            }
        }

        // 2. Active-member log & record agreement + core isolation against planted entries.
        let mut step2_errs: Vec<(FleetRule, u32, u16, String)> = Vec::new();
        for p in 0..self.cfg.partitions {
            let active = &self.partitions[p as usize].active_record;
            let mut ref_state: Option<(u32, Lsn, Option<u64>)> = None;
            for n in &self.nodes {
                if n.down {
                    continue;
                }
                if let Some(PartHost::Running { replica, .. }) = n.partitions.get(&p)
                    && self.planted_entries.iter().any(|pe| {
                        pe.partition() == p && entry_matches_record(pe, replica.group_record())
                    })
                {
                    step2_errs.push((
                        FleetRule::Corrected,
                        p,
                        n.id,
                        format!(
                            "running replica on node {} holds a planted wrong group record at epoch {}",
                            n.id,
                            replica.epoch()
                        ),
                    ));
                }
            }
            for m in active.members.iter() {
                let n = &self.nodes[usize::from(m.node)];
                if n.down {
                    continue;
                }
                if let Some(PartHost::Running { replica, .. }) = n.partitions.get(&p) {
                    if replica.group_record() != active && self.calmed {
                        step2_errs.push((
                            FleetRule::Agreement,
                            p,
                            m.node,
                            format!(
                                "settled active member {} holds epoch {} != active epoch {}",
                                m.node,
                                replica.epoch(),
                                active.epoch
                            ),
                        ));
                    }
                    if self.calmed {
                        let st = (
                            replica.epoch(),
                            replica.commit(),
                            replica.hash_at(replica.commit()),
                        );
                        match ref_state {
                            None => ref_state = Some(st),
                            Some(r) if r != st => {
                                step2_errs.push((
                                    FleetRule::Agreement,
                                    p,
                                    m.node,
                                    format!(
                                        "settled member {} disagreed on (epoch, commit, hash): {st:?} vs {r:?}",
                                        m.node
                                    ),
                                ));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        for (rule, p, node, detail) in step2_errs {
            self.broke(rule, Some(p), Some(node), detail);
        }

        // 2b. Verify every up active member kept all previously committed LSNs
        // and hashes, and replay the settled primary's actual on-disk log
        // against `expected_idem`.
        if self.calmed {
            let mut replay_errs: Vec<(Option<u16>, u32, String)> = Vec::new();
            for p in 0..self.cfg.partitions {
                let po = &self.partitions[p as usize];
                let active = &po.active_record;
                let max_committed_lsn =
                    po.committed_hashes.keys().next_back().copied().unwrap_or(0);
                for m in active.members.iter() {
                    let n = &self.nodes[usize::from(m.node)];
                    if n.down {
                        continue;
                    }
                    if let Some(PartHost::Running { replica, .. }) = n.partitions.get(&p) {
                        if replica.commit().0 < max_committed_lsn {
                            replay_errs.push((
                                Some(m.node),
                                p,
                                format!(
                                    "settled active member {} commit {} regressed below recorded max committed lsn {max_committed_lsn}",
                                    m.node,
                                    replica.commit().0
                                ),
                            ));
                        }
                        for (&lsn, &recorded_hash) in &po.committed_hashes {
                            if lsn <= replica.commit().0
                                && lsn > replica.base().0
                                && replica.hash_at(Lsn(lsn)) != Some(recorded_hash)
                            {
                                replay_errs.push((
                                    Some(m.node),
                                    p,
                                    format!(
                                        "settled active member {} hash mismatch at committed lsn {lsn}: {:?} != {recorded_hash:#x}",
                                        m.node,
                                        replica.hash_at(Lsn(lsn))
                                    ),
                                ));
                            }
                        }
                    }
                }
                if let Some(primary_id) = self.primary_node(p) {
                    let pnode = &self.nodes[usize::from(primary_id)];
                    if let Some(PartHost::Running { replica, .. }) = pnode.partitions.get(&p) {
                        let base = replica.base().0;
                        let commit = replica.commit().0;
                        let snap_opt = if base > 0 {
                            self.load_counter_snapshot(primary_id, p)
                        } else {
                            None
                        };
                        if base > 0 && snap_opt.is_none() {
                            replay_errs.push((
                                Some(primary_id),
                                p,
                                format!(
                                    "settled primary {primary_id} on p={p} has non-zero base {base} without snapshot state"
                                ),
                            ));
                        } else {
                            let (mut replayed_idem, mut replayed_sum) = match snap_opt {
                                Some((_snap_lsn, sum, idem)) => (idem, sum),
                                None => (BTreeSet::new(), 0u64),
                            };
                            let mut covered_to = base;
                            let log_dir = part_log_dir(p);
                            let mut replay_ok = true;
                            for b in replica.batches() {
                                if b.first.0 <= base {
                                    continue;
                                }
                                if b.last.0 > commit {
                                    break;
                                }
                                if !b.intact {
                                    replay_errs.push((
                                        Some(primary_id),
                                        p,
                                        format!(
                                            "settled primary {primary_id} batch {}..={} is not intact",
                                            b.first.0, b.last.0
                                        ),
                                    ));
                                    replay_ok = false;
                                    break;
                                }
                                let Some(expected_hash) = b.hash else {
                                    replay_errs.push((
                                        Some(primary_id),
                                        p,
                                        format!(
                                            "settled primary {primary_id} batch {}..={} has unknown hash",
                                            b.first.0, b.last.0
                                        ),
                                    ));
                                    replay_ok = false;
                                    break;
                                };
                                if b.first.0 != covered_to + 1 {
                                    replay_errs.push((
                                        Some(primary_id),
                                        p,
                                        format!(
                                            "settled primary {primary_id} log gap before batch {}..={} (covered through {covered_to})",
                                            b.first.0, b.last.0
                                        ),
                                    ));
                                    replay_ok = false;
                                    break;
                                }
                                let file_bytes = pnode.disk.undisturbed(|| {
                                    pnode.disk.read_file(&log_dir, &batch_file(b.first.0))
                                });
                                let Some(frame_bytes) = file_bytes
                                    .as_deref()
                                    .and_then(|bytes| bytes.get(BATCH_AT as usize..))
                                else {
                                    replay_errs.push((
                                        Some(primary_id),
                                        p,
                                        format!(
                                            "settled primary {primary_id} missing batch file for {}..={} on disk",
                                            b.first.0, b.last.0
                                        ),
                                    ));
                                    replay_ok = false;
                                    break;
                                };
                                let Ok((hdr, mark)) = check_replica_batch_mark(frame_bytes) else {
                                    replay_errs.push((
                                        Some(primary_id),
                                        p,
                                        format!(
                                            "settled primary {primary_id} batch {}..={} failed frame header validation",
                                            b.first.0, b.last.0
                                        ),
                                    ));
                                    replay_ok = false;
                                    break;
                                };
                                let disk_hash = batch_header_hash_for(&hdr, mark);
                                if hdr.first != b.first
                                    || hdr.last() != b.last
                                    || disk_hash != expected_hash
                                {
                                    replay_errs.push((
                                        Some(primary_id),
                                        p,
                                        format!(
                                            "settled primary {primary_id} on-disk batch {}..={} ({disk_hash:#x}) disagrees with replica state {}..={} ({expected_hash:#x})",
                                            hdr.first.0, hdr.last().0, b.first.0, b.last.0
                                        ),
                                    ));
                                    replay_ok = false;
                                    break;
                                }
                                if mark == BatchMark::Plain {
                                    for rec in batch_records(frame_bytes) {
                                        if let Some((idem, delta)) = decode_counter_payload(rec)
                                            && replayed_idem.insert(idem)
                                        {
                                            replayed_sum = replayed_sum.saturating_add(delta);
                                        }
                                    }
                                }
                                covered_to = b.last.0;
                            }
                            if replay_ok && covered_to != commit {
                                replay_errs.push((
                                    Some(primary_id),
                                    p,
                                    format!(
                                        "settled primary {primary_id} replayed log ended at {covered_to}, below commit {commit}"
                                    ),
                                ));
                            }
                            if replay_ok {
                                let expected_sum: u64 = po.expected_idem.values().sum();
                                let missing: Vec<u64> = po
                                    .expected_idem
                                    .keys()
                                    .filter(|k| !replayed_idem.contains(k))
                                    .copied()
                                    .collect();
                                if !missing.is_empty() || replayed_sum != expected_sum {
                                    replay_errs.push((
                                        Some(primary_id),
                                        p,
                                        format!(
                                            "replayed primary {primary_id} counter mismatch on p={p}: replayed_sum={replayed_sum}, expected_sum={expected_sum}, missing_idem={missing:?}"
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                if self.fleet_settled() {
                    for m in active.members.iter() {
                        let n = &self.nodes[usize::from(m.node)];
                        if let Some(PartHost::Running { follower, .. }) = n.partitions.get(&p)
                            && (follower.view_skipped
                                || !follower.views_live
                                || !follower.sinks_live
                                || follower.view_counter_sum != po.committed_sum
                                || follower.sink_counter_sum != po.committed_sum)
                        {
                            replay_errs.push((
                                Some(m.node),
                                p,
                                format!(
                                    "settled member {} follower mismatch on p={p}: view_sum={}/{}, sink_sum={}/{}, skipped={}, vlive={}, slive={}",
                                    m.node,
                                    follower.view_counter_sum,
                                    po.committed_sum,
                                    follower.sink_counter_sum,
                                    po.committed_sum,
                                    follower.view_skipped,
                                    follower.views_live,
                                    follower.sinks_live
                                ),
                            ));
                        }
                    }
                }
            }
            for (node, p, detail) in replay_errs {
                self.broke(FleetRule::Agreement, Some(p), node, detail);
            }
        }

        // 3. Check all non-AtLimit planted wrong entries healed (Corrected).
        if self.calmed {
            let unhealed: Vec<(u32, u64, u64)> = self
                .planted_wrongs
                .iter()
                .filter(|w| !w.at_limit && !w.healed)
                .map(|w| (w.partition, w.hash, w.count))
                .collect();
            for (p, hash, count) in unhealed {
                self.broke(
                    FleetRule::Corrected,
                    Some(p),
                    None,
                    format!(
                        "planted wrong entry (hash={hash:#x}, count={count}) for p={p} remained unhealed after settle"
                    ),
                );
            }
        }

        // 4. Settled Routes rule: given ANY single node (including empty nodes!),
        //    a fresh client reaches every partition's primary within 1 hop.
        if self.calmed && self.fleet_settled() {
            for p in 0..self.cfg.partitions {
                let has_at_limit = self
                    .planted_wrongs
                    .iter()
                    .any(|w| w.partition == p && w.at_limit);
                if has_at_limit {
                    continue;
                }
                let Some(expected_primary) = self.primary_node(p) else {
                    continue;
                };
                for seed_node in 0..self.cfg.nodes {
                    let probe = self.probe_client_route(seed_node, p, false);
                    if probe.reached != Some(expected_primary) || probe.hops > 1 {
                        self.broke(
                            FleetRule::Routes,
                            Some(p),
                            Some(seed_node),
                            format!(
                                "settled client from seed node {seed_node} reached {:?} in {} hops (expected primary {expected_primary} in <= 1 hop, refusals={:?})",
                                probe.reached, probe.hops, probe.refusals
                            ),
                        );
                    }
                }
            }
        }

        // 5. Verify no retired/unheld node holds a non-member replica that claims Primary (Returned).
        let mut returned_primaries: Vec<(u32, u16, u64)> = Vec::new();
        if self.calmed {
            for p in 0..self.cfg.partitions {
                let active = &self.partitions[p as usize].active_record;
                for n in &self.nodes {
                    if n.down {
                        continue;
                    }
                    if let Some(PartHost::Running { replica, .. }) = n.partitions.get(&p)
                        && replica.role() == Role::Primary
                        && active.members.position_of(n.id, replica.stint()).is_none()
                    {
                        returned_primaries.push((p, n.id, replica.stint()));
                    }
                }
            }
        }
        for (p, node, stint) in returned_primaries {
            self.broke(
                FleetRule::Returned,
                Some(p),
                Some(node),
                format!(
                    "settled node {node} (stint {stint}) outside active record still reported Primary for p={p}"
                ),
            );
        }

        // 5b. Verify no active committed member `(node, stint)` had its slot
        //     wiped to `Empty` by `DropPartition`.
        let dropped_committed: Vec<(u32, u16, u64, u32)> = self
            .dropped_learners
            .iter()
            .copied()
            .filter(|&(p, target, stint, _)| {
                self.partitions[p as usize]
                    .active_record
                    .members
                    .position_of(target, stint)
                    .is_some()
            })
            .collect();
        for (p, target, stint, epoch_at_drop) in dropped_committed {
            self.broke(
                FleetRule::Agreement,
                Some(p),
                Some(target),
                format!(
                    "active committed member (node={target}, stint={stint}) for p={p} (epoch at drop {epoch_at_drop}) had its slot wiped to Empty by DropPartition"
                ),
            );
        }

        if self.violations.is_empty() {
            Ok(self.report())
        } else {
            Err(Box::new(FleetFailure {
                seed: self.cfg.seed,
                violations: self.violations.clone(),
                tail: self.tail(80),
            }))
        }
    }
}

/// Builds a [`FleetWorld`], drives it through `plan`, settles it, and checks
/// every fleet and consensus rule.
pub fn run_fleet(cfg: FleetConfig, plan: &FleetPlan) -> Result<FleetReport, Box<FleetFailure>> {
    let mut world = FleetWorld::new(cfg);
    world.drive(plan);
    let _ = world.settle(plan.settle_within);
    world.check()
}

#[cfg(test)]
mod learner_move_tests {
    use super::*;

    #[test]
    fn mid_join_crash_leaves_orphan_cleaned_on_boot_and_move_persists_across_restart() {
        let mut world = FleetWorld::new(FleetConfig::calm(901_001, 4, 1, 3));
        world.settle(30_000 * MS).expect("initial fleet settles");

        let active = world.partitions[0].active_record.clone();
        let members: Vec<(u16, u64)> = active.members.iter().map(|m| (m.node, m.stint)).collect();
        let target = (0..4u16)
            .find(|n| !members.iter().any(|&(m, _)| m == *n))
            .expect("one non-member node");
        let (from, from_stint) = members[0];
        let (other, other_stint) = members[1];

        // Force a crash strictly after `write_learner_move` and before
        // `format_part_with_area`.
        world.mid_join_crash = (1, 1);
        assert_eq!(
            world.try_join_learner(0, target, from, from_stint),
            Err(JoinAnswer::Overloaded)
        );
        world.mid_join_crash = (0, 1);
        {
            let meta = world.nodes[usize::from(target)].disk.dir(&part_meta_dir(0));
            let names = meta.list().expect("list meta dir");
            assert!(
                !names
                    .iter()
                    .any(|n| n == "superblock" || n == "superblock.1"),
                "superblock should not exist after mid-join crash: {names:?}"
            );
            let stored = read_learner_move(&*meta)
                .expect("read orphan learner.move")
                .expect("orphan learner.move present");
            assert_eq!(stored.1.move_for.replace, Some((from, from_stint)));
        }

        // Reboot cleans up the orphan `learner.move` without turning target into a learner.
        world.boot_node(target);
        assert!(!world.nodes[usize::from(target)].down);
        assert!(!world.nodes[usize::from(target)].learners.contains_key(&0));
        {
            let meta = world.nodes[usize::from(target)].disk.dir(&part_meta_dir(0));
            assert_eq!(read_learner_move(&*meta).expect("orphan removed"), None);
        }

        // Clean join persists `learner.move` on disk, refuses mismatched join/drop,
        // and survives crash + reboot with zero in-memory fallback.
        let stint = world
            .try_join_learner(0, target, from, from_stint)
            .expect("clean learner join succeeds");
        {
            let meta = world.nodes[usize::from(target)].disk.dir(&part_meta_dir(0));
            let stored = read_learner_move(&*meta)
                .expect("read learner.move")
                .expect("learner.move persisted");
            assert_eq!(stored.0, stint);
            assert_eq!(stored.1.move_for.replace, Some((from, from_stint)));
        }
        assert!(matches!(
            world.try_join_learner(0, target, other, other_stint),
            Err(JoinAnswer::Refused(_))
        ));
        assert!(!world.try_drop_learner(0, target, other, other_stint));

        world.crash_node(target);
        world.boot_node(target);
        assert!(!world.nodes[usize::from(target)].down);
        assert_eq!(
            world.nodes[usize::from(target)]
                .learners
                .get(&0)
                .map(|l| (l.stint(), l.record())),
            Some((stint, Some((from, from_stint))))
        );
        assert!(matches!(
            world.try_join_learner(0, target, other, other_stint),
            Err(JoinAnswer::Refused(_))
        ));
        assert!(!world.try_drop_learner(0, target, other, other_stint));

        assert!(world.try_drop_learner(0, target, from, from_stint));
        let meta = world.nodes[usize::from(target)].disk.dir(&part_meta_dir(0));
        assert_eq!(read_learner_move(&*meta).expect("dropped"), None);
    }

    #[test]
    fn corrupt_learner_move_fails_boot_without_falling_back() {
        let mut world = FleetWorld::new(FleetConfig::calm(901_002, 4, 1, 3));
        world.settle(30_000 * MS).expect("initial fleet settles");

        let active = world.partitions[0].active_record.clone();
        let target = (0..4u16)
            .find(|n| !active.members.iter().any(|m| m.node == *n))
            .expect("one non-member node");
        let from = active
            .members
            .iter()
            .next()
            .cloned()
            .expect("active member");
        let _ = world
            .try_join_learner(0, target, from.node, from.stint)
            .expect("learner join succeeds");

        world.crash_node(target);
        {
            let meta = world.nodes[usize::from(target)].disk.dir(&part_meta_dir(0));
            let _ = meta.remove("learner.move");
            let mut file = meta.create("learner.move").expect("overwrite learner.move");
            file.write_at(0, b"corrupt").expect("write garbage");
            file.sync().expect("sync garbage");
            meta.sync().expect("sync meta");
        }
        world.boot_node(target);
        assert!(
            world.nodes[usize::from(target)].down,
            "corrupt learner.move must fail boot instead of falling back"
        );
    }

    #[test]
    fn chaos_with_mid_join_crash_completes_or_cancels_cleanly() {
        for seed in [901_101u64, 901_102] {
            let mut cfg = FleetConfig::calm(seed, 5, 4, 3);
            cfg.net = NetFaults {
                drop: (1, 16),
                hold: (1, 10),
                ..NetFaults::default()
            };
            let mut world = FleetWorld::new(cfg);
            world.mid_join_crash = (1, 4);
            let plan = FleetPlan {
                steps: 600,
                move_start: (1, 20),
                cancel_move: (1, 60),
                crash_node: (1, 120),
                ..FleetPlan::calm(600)
            };
            world.drive(&plan);
            world.mid_join_crash = (0, 1);
            world.settle(plan.settle_within).expect("fleet settles");
            world.check().expect("fleet rules hold");
        }
    }
}
