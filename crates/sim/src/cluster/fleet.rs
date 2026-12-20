//! Multi-partition fleet simulator: nodes holding multiple replicated
//! partition groups over one simulated disk and network identity each,
//! sharing a placement [`Table`], exchanging node-level placement gossip,
//! serving clients routed through [`Routes`], and driven by an operator
//! running [`MoveStep`] moves from random choices or [`plan`].
//!
//! Every node holds replicas only for the partitions placed on it (never for
//! unheld partitions), keeps one node-level crash, stall, and network-cut
//! domain affecting all partitions it hosts simultaneously, and persists its
//! placement table in `table.hint` across restarts.
//!
//! [`FleetWorld::check`] enforces the seven fleet rules ([`FleetRule::NonHolder`],
//! [`FleetRule::TableOrder`], [`FleetRule::Corrected`], [`FleetRule::MoveLimit`],
//! [`FleetRule::Routes`], [`FleetRule::Forgotten`], and [`FleetRule::Returned`])
//! alongside single-partition [`FleetRule::Agreement`] and [`FleetRule::Liveness`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use zr_base::Rng;
use zr_base::crc::crc32c;
use zr_cluster::{
    AddressUse, AreaMark, Body, Boot, ChangeAccepted, ChangeError, Config, DiskDone, DiskOp,
    GroupArea, GroupRecord, JoinDecision, Member as ClusterMember, MemberAddress, MemberChange,
    MemberRole, Members as ClusterMembers, Message, NO_NODE, Output, Replica, Role, TransferError,
    check_join, draw_stint, quorum, retired_notice,
};
use zr_core::placement::{
    Address as PlacementAddress, Change as MoveChange, Digest, Entries, Entry as PlacementEntry,
    JoinAnswer, Learner, Lists, MAX_HOPS, Marks, Member as PlacementMember, MemberState, Merged,
    MoveStep, NodeEntry, NodeId, Route, Routes, Source, Step as MoveAction, Table, Target,
    USE_ADMIN, USE_CLIENT, USE_PEER, answer_limit, plan, preferred_leaders, ring,
};
use zr_core::record::{put_group_record, put_var};
use zr_core::{LogError, Lsn, Nanos, Records, RefusalCode, Timestamp};
use zr_io::{Faults, SimClock, SimDisk};
use zr_runtime::{
    ActiveMembers, PartitionMembers, PartitionSlotState, check_forget_quorum, forget_target_record,
};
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
const TABLE_HINT_FILE: &str = "table.hint";
const TABLE_HINT_TMP: &str = "table.hint.tmp";
const TABLE_HINT_MAGIC: [u8; 8] = *b"ZRFHNT01";
const GOSSIP_WIRE_MAGIC: u8 = 0xF0;
const COUNTER_MAGIC: [u8; 4] = *b"CNTR";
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
    /// while keeping persisted `table.hint` files.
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
    /// Whole-fleet restarts preserving `table.hint` files.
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

fn peer_addr(node: u16) -> String {
    format!("127.0.0.1:{}", 10_000u16.saturating_add(node % 15_000))
}

fn client_addr(node: u16) -> String {
    format!("127.0.0.1:{}", 25_000u16.saturating_add(node % 15_000))
}

fn admin_addr(node: u16) -> String {
    format!("127.0.0.1:{}", 40_000u16.saturating_add(node % 15_000))
}

fn node_from_client_addr(addr: &str) -> Option<u16> {
    let port_str = addr.strip_prefix("127.0.0.1:")?;
    let port: u16 = port_str.parse().ok()?;
    port.checked_sub(25_000)
}

fn cluster_addresses(node: u16) -> Vec<MemberAddress> {
    vec![
        MemberAddress::new(AddressUse::Peer, peer_addr(node)).expect("valid peer address"),
        MemberAddress::new(AddressUse::Client, client_addr(node)).expect("valid client address"),
        MemberAddress::new(AddressUse::Admin, admin_addr(node)).expect("valid admin address"),
    ]
}

fn cluster_member(node: u16, stint: u64) -> ClusterMember {
    ClusterMember {
        node,
        stint,
        addresses: cluster_addresses(node),
    }
}

fn placement_members_from_cluster(members: &ClusterMembers) -> Vec<PlacementMember> {
    members
        .iter()
        .map(|m| {
            let addrs: Vec<PlacementAddress> = if m.addresses.is_empty() {
                vec![
                    PlacementAddress::new(USE_PEER, &peer_addr(m.node)).expect("valid addr"),
                    PlacementAddress::new(USE_CLIENT, &client_addr(m.node)).expect("valid addr"),
                    PlacementAddress::new(USE_ADMIN, &admin_addr(m.node)).expect("valid addr"),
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

fn encode_entries_push(entries: &[PlacementEntry], nodes: &[NodeEntry]) -> Bytes {
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    put_var(&mut out, 0);
    put_var(&mut out, entries.len() as u64);
    for e in entries {
        put_var(&mut out, e.bytes().len() as u64);
        out.extend_from_slice(e.bytes());
    }
    put_var(&mut out, nodes.len() as u64);
    for n in nodes {
        put_var(&mut out, n.bytes().len() as u64);
        out.extend_from_slice(n.bytes());
    }
    Bytes::from(out)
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

fn deduce_open_change(current: &ClusterMembers, proposed: &ClusterMembers) -> Option<MoveChange> {
    let old = current.as_slice();
    let new = proposed.as_slice();
    if old.len() == new.len() {
        for (a, b) in old.iter().zip(new.iter()) {
            if a.node != b.node || a.stint != b.stint {
                return Some(MoveChange::Replace {
                    from: (a.node, a.stint),
                    to: (b.node, b.stint),
                });
            }
        }
        None
    } else if new.len() == old.len() + 1 {
        let added = new.last()?;
        Some(MoveChange::Add {
            node: added.node,
            stint: added.stint,
        })
    } else if old.len() == new.len() + 1 {
        for a in old {
            if proposed.position_of(a.node, a.stint).is_none() {
                return Some(MoveChange::Remove {
                    node: a.node,
                    stint: a.stint,
                });
            }
        }
        None
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Per-partition store on a shared node-level SimDisk + table.hint I/O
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

fn save_table_hint_to_disk(disk: &SimDisk, cluster_id: u64, table: &Table) -> io::Result<()> {
    let mut body = Vec::new();
    body.extend_from_slice(&cluster_id.to_le_bytes());
    body.extend_from_slice(&table.partitions().to_le_bytes());
    let mut entries = Vec::new();
    for p in 0..table.partitions() {
        if let Some(slot) = table.get(p) {
            entries.push(slot.entry().bytes());
        }
    }
    body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        body.extend_from_slice(&(e.len() as u32).to_le_bytes());
        body.extend_from_slice(e);
    }
    let nodes: Vec<&[u8]> = table.nodes().map(|s| s.entry().bytes()).collect();
    body.extend_from_slice(&(nodes.len() as u32).to_le_bytes());
    for n in nodes {
        body.extend_from_slice(&(n.len() as u32).to_le_bytes());
        body.extend_from_slice(n);
    }
    let crc = crc32c(&body);
    let mut full = Vec::with_capacity(12 + body.len());
    full.extend_from_slice(&TABLE_HINT_MAGIC);
    full.extend_from_slice(&crc.to_le_bytes());
    full.extend_from_slice(&body);

    let dir = disk.dir(NODE_META_DIR);
    if dir.exists(TABLE_HINT_TMP).unwrap_or(false) {
        let _ = dir.remove(TABLE_HINT_TMP);
    }
    let mut file = dir.create(TABLE_HINT_TMP)?;
    file.write_at(0, &full)?;
    file.sync()?;
    drop(file);
    dir.rename(TABLE_HINT_TMP, TABLE_HINT_FILE)?;
    dir.sync()
}

fn load_table_hint_from_disk(
    disk: &SimDisk,
    cluster_id: u64,
    partitions: u32,
) -> Option<(Vec<PlacementEntry>, Vec<NodeEntry>)> {
    let bytes = disk.read_file(NODE_META_DIR, TABLE_HINT_FILE)?;
    if bytes.len() < 12 + 20 || bytes[..8] != TABLE_HINT_MAGIC {
        return None;
    }
    let expected_crc = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
    let body = &bytes[12..];
    if crc32c(body) != expected_crc {
        return None;
    }
    let mut at = 0usize;
    let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
        let end = at.checked_add(n)?;
        let slice = body.get(*at..end)?;
        *at = end;
        Some(slice)
    };
    let stored_cluster = u64::from_le_bytes(take(&mut at, 8)?.try_into().ok()?);
    let stored_parts = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?);
    if stored_cluster != cluster_id || stored_parts != partitions {
        return None;
    }
    let entry_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?) as usize;
    let mut entries = Vec::with_capacity(entry_count.min(partitions as usize));
    for _ in 0..entry_count {
        let len = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?) as usize;
        let raw = take(&mut at, len)?;
        let e = PlacementEntry::decode(raw).ok()?;
        entries.push(e);
    }
    let node_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?) as usize;
    let mut nodes = Vec::with_capacity(node_count.min(1024));
    for _ in 0..node_count {
        let len = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?) as usize;
        let raw = take(&mut at, len)?;
        let n = NodeEntry::decode(raw).ok()?;
        nodes.push(n);
    }
    if at != body.len() {
        return None;
    }
    Some((entries, nodes))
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

enum PartHost {
    Running {
        replica: Box<Replica>,
        store: Box<PartStore>,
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
    /// Per-partition snapshots published by this node for operator reads and
    /// remote forget-quorum checks.
    published: BTreeMap<u32, PartitionMembers>,
    /// Active learners hosted on this node with their move records.
    learners: BTreeMap<u32, Learner>,
    /// Shipped placement table for this node.
    table: Table,
    /// Last entry observed per partition while running (cleared on restart)
    /// for enforcing [`FleetRule::TableOrder`] monotonicity.
    last_table_entry: BTreeMap<u32, PlacementEntry>,
    last_hint_version: u64,
    last_hint_flush: Nanos,
    next_digest_at: Nanos,
    digest_resume: BTreeMap<u16, u32>,
    last_digest_answered: BTreeMap<u16, Nanos>,
    /// Peers currently subscribed to receive pushes from this node as a feeder
    /// (for empty nodes holding zero partitions).
    feed_subscribers: BTreeSet<u16>,
    /// Current feeder nodes chosen by this node when it holds zero partitions.
    feeder_peers: Vec<u16>,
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
            .map(|&n| cluster_member(n, 0))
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
struct OperatorMove {
    id: u64,
    step: MoveStep,
    started_at: Nanos,
    cancelling: bool,
    cancel_refused: bool,
    views_seeded: bool,
    last_action_at: Nanos,
    wait_other_since: Option<Nanos>,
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
    nodes: Vec<NodeState>,
    partitions: Vec<PartitionOracle>,
    clients: Vec<SimClient>,
    active_moves: Vec<OperatorMove>,
    saved_pre_move: BTreeMap<(u16, u32), SavedPartitionDisk>,
    /// Persisted learner move records keyed by `(node, partition, stint)` so
    /// restarting a learner node recovers its move identity cleanly.
    learner_records: BTreeMap<(u16, u32, u64), Option<(NodeId, u64)>>,
    planted_wrongs: Vec<PlantedWrong>,
    planted_hashes: BTreeSet<u64>,
    planted_entries: Vec<PlacementEntry>,
    learner_drops: Vec<LearnerDropEvent>,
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

        let formation_entries: Vec<PlacementEntry> = partitions
            .iter()
            .map(|po| entry_from_record(po.id, 0, &po.active_record, None, None))
            .collect();

        let drift = cfg.max_drift_ppm.min(900_000) as i64;
        let mut nodes = Vec::with_capacity(usize::from(cfg.nodes));
        for node_id in 0..cfg.nodes {
            let disk = SimDisk::new(rng.next_u64(), SimClock::new(0));
            disk.set_faults(calm_disk_faults());

            let mut table = Table::new(cfg.partitions).expect("valid table");
            for entry in &formation_entries {
                table
                    .merge(entry.clone(), Source::Formation)
                    .expect("formation entry merges");
            }
            let _ = save_table_hint_to_disk(&disk, FLEET_CLUSTER, &table);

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
            let version = table.version();
            nodes.push(NodeState {
                id: node_id,
                disk,
                clock_base: (0, i128::from(offset)),
                drift_ppm,
                down: false,
                restart_at: None,
                stalled_until: None,
                inbox: VecDeque::new(),
                partitions: BTreeMap::new(),
                published: BTreeMap::new(),
                learners: BTreeMap::new(),
                table,
                last_table_entry: BTreeMap::new(),
                last_hint_version: version,
                last_hint_flush: 0,
                next_digest_at: stagger.max(MS),
                digest_resume: BTreeMap::new(),
                last_digest_answered: BTreeMap::new(),
                feed_subscribers: BTreeSet::new(),
                feeder_peers: Vec::new(),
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
            let routes = Routes::new(cfg.partitions, vec![client_addr(seed_node)]);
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
            nodes,
            partitions,
            clients,
            active_moves: Vec::new(),
            saved_pre_move: BTreeMap::new(),
            learner_records: BTreeMap::new(),
            planted_wrongs: Vec::new(),
            planted_hashes: BTreeSet::new(),
            planted_entries: Vec::new(),
            learner_drops: Vec::new(),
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
            world.send_digests_from(n, now);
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
        &self.nodes[usize::from(node)].table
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

    fn publish_slot(&mut self, node_id: u16, partition: u32) {
        let idx = usize::from(node_id);
        let defect_mem_epoch = self.defect == Some(FleetDefect::OperatorForgetCountsMemoryEpoch);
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
                last_durable_epoch,
                ..
            }) => {
                let info = replica.members();
                let durable_epoch = if defect_mem_epoch {
                    Some(info.record.epoch)
                } else {
                    *last_durable_epoch
                };
                Some(PartitionSlotState::Active(Box::new(ActiveMembers {
                    info,
                    durable_epoch,
                    consensus_role: replica.role(),
                    view: replica.view(),
                    leader: replica.leader(),
                    leader_admin: None,
                    learner_move: None,
                    commit: replica.commit().0,
                    readable: replica.readable().0,
                    held: replica.held().0,
                    addresses: Vec::new(),
                    views_live: false,
                    skipped_views: Vec::new(),
                    sinks_live: false,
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
        self.nodes[idx].learners.clear();
        self.nodes[idx].last_table_entry.clear();
        self.nodes[idx].digest_resume.clear();
        self.nodes[idx].last_digest_answered.clear();

        // Rebuild placement table on restart: formation < hint file.
        let mut table = Table::new(self.cfg.partitions).expect("valid table");
        for po in &self.partitions {
            let f_entry = entry_from_record(po.id, 0, &po.committed_records[&0], None, None);
            let _ = table.merge(f_entry, Source::Formation);
        }
        if let Some((entries, node_entries)) =
            load_table_hint_from_disk(&self.nodes[idx].disk, FLEET_CLUSTER, self.cfg.partitions)
        {
            for e in entries {
                let _ = table.merge(e, Source::Hint);
            }
            for ne in node_entries {
                let _ = table.merge_node(ne, Source::Hint);
            }
        }
        self.nodes[idx].last_hint_version = table.version();
        self.nodes[idx].table = table;
        self.record_table_snapshot(node_id);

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
            let has_sb = self.nodes[idx].disk.undisturbed(|| {
                let d = self.nodes[idx].disk.dir(&meta_dir);
                d.list().is_ok_and(|names| !names.is_empty())
            });
            if !has_sb {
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
                let rec = self
                    .learner_records
                    .get(&(node_id, p, stint))
                    .copied()
                    .flatten()
                    .or_else(|| {
                        self.active_moves
                            .iter()
                            .find(|m| {
                                m.step.partition() == p
                                    && m.step.to() == node_id
                                    && m.step.to_stint() == Some(stint)
                            })
                            .map(|m| (m.step.from(), m.step.from_stint()))
                    });
                Some(Learner::new(stint, rec))
            } else {
                None
            };
            let host = PartHost::Running {
                replica: Box::new(replica),
                store: Box::new(store),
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
        // Send link-up digest immediately on boot to repair from peers/feeders.
        self.send_digests_from(node_id, now);
        self.nodes[idx].next_digest_at = now.saturating_add(self.cfg.table_interval);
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
        self.nodes[idx].learners.clear();
        self.nodes[idx].disk.crash();
        self.net.drop_in_flight_for(node);
        self.report.node_crashes += 1;
        // Fail any client commands currently waiting on this crashed node.
        let addr = client_addr(node);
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

    /// Restarts a crashed node immediately, loading its partition superblocks
    /// and persisted `table.hint`.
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

    /// Flushes `node`'s current placement table to `table.hint` on its disk.
    pub fn flush_hints(&mut self, node: u16) {
        let idx = usize::from(node);
        if self.nodes[idx].down {
            return;
        }
        if save_table_hint_to_disk(&self.nodes[idx].disk, FLEET_CLUSTER, &self.nodes[idx].table)
            .is_ok()
        {
            self.nodes[idx].last_hint_version = self.nodes[idx].table.version();
            self.nodes[idx].last_hint_flush = self.now;
        }
    }

    /// Flushes every running node's placement table to its `table.hint` file.
    pub fn flush_all_hints(&mut self) {
        for n in 0..self.cfg.nodes {
            self.flush_hints(n);
        }
    }

    /// Crashes and immediately restarts every node in the fleet while keeping
    /// their persisted `table.hint` files intact. Only dirty placement tables
    /// (`version > last_hint_version`) are flushed before crashing so poisoned
    /// hint-only files stay intact across the restart.
    pub fn crash_and_restart_all_keeping_hints(&mut self) {
        for n in 0..self.cfg.nodes {
            let idx = usize::from(n);
            if !self.nodes[idx].down
                && self.nodes[idx].table.version() > self.nodes[idx].last_hint_version
            {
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
            self.send_digests_from(n, now);
        }
        self.report.whole_fleet_restarts += 1;
        self.note(|| "whole fleet restarted keeping table.hint files".to_string());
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
            // Link healed: clear digest rate limit and trigger link-up digest.
            self.nodes[usize::from(to)]
                .last_digest_answered
                .remove(&from);
            self.nodes[usize::from(from)]
                .last_digest_answered
                .remove(&to);
            if !self.nodes[usize::from(from)].down
                && self.nodes[usize::from(from)].stalled_until.is_none()
            {
                self.send_digest_to(from, to, self.now);
            }
            if !self.nodes[usize::from(to)].down
                && self.nodes[usize::from(to)].stalled_until.is_none()
            {
                self.send_digest_to(to, from, self.now);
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
            for n in 0..self.cfg.nodes {
                self.nodes[usize::from(n)].last_digest_answered.clear();
            }
            for n in 0..self.cfg.nodes {
                if !self.nodes[usize::from(n)].down
                    && self.nodes[usize::from(n)].stalled_until.is_none()
                {
                    self.send_digests_from(n, self.now);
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
                .any(|m| m.step.partition() == partition && m.step.to() == node)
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
                            None => true,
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

    fn send_gossip_wire(&mut self, from: u16, to: u16, t: Nanos, body: Body) -> bool {
        if usize::from(to) >= self.nodes.len() || to == from || to == NO_NODE {
            return false;
        }
        let msg = Message::in_epoch(FLEET_CLUSTER, 0, from, 0, 0, 0, body);
        self.encoded.clear();
        if msg
            .encode_at(LINK_PROTOCOL_VERSION, &mut self.encoded)
            .is_err()
        {
            return false;
        }
        let crc = crc32c(&self.encoded);
        let mut framed = Vec::with_capacity(5 + self.encoded.len());
        framed.push(GOSSIP_WIRE_MAGIC);
        framed.extend_from_slice(&crc.to_le_bytes());
        framed.extend_from_slice(&self.encoded);
        if self
            .rng
            .chance(self.gossip_corrupt.0, self.gossip_corrupt.1)
            && framed.len() > 6
        {
            let pos = 5 + (self.rng.below((framed.len() - 5) as u64) as usize);
            framed[pos] ^= 1 << self.rng.below(8);
        }
        self.net
            .send(t, from, to, LINK_PROTOCOL_VERSION, Bytes::from(framed));
        true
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
        if bytes.first() == Some(&GOSSIP_WIRE_MAGIC) {
            self.receive_gossip_wire(from, to, bytes, t);
            return;
        }
        let Ok(msg) = Message::decode_at(version, bytes) else {
            return;
        };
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

    fn receive_gossip_wire(&mut self, _from: u16, to: u16, bytes: &Bytes, t: Nanos) {
        if bytes.len() < 6 {
            self.report.gossip_crc_errors += 1;
            return;
        }
        let expected_crc = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let payload = bytes.slice(5..);
        if crc32c(&payload) != expected_crc {
            self.report.gossip_crc_errors += 1;
            self.mix(0xc4c0 ^ u64::from(to));
            return;
        }
        let Ok(msg) = Message::decode_at(LINK_PROTOCOL_VERSION, &payload) else {
            self.report.gossip_crc_errors += 1;
            return;
        };
        if msg.cluster_id != FLEET_CLUSTER || msg.from == to || msg.from == NO_NODE {
            return;
        }
        self.handle_gossip_message(msg.from, to, msg.body, t);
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
                    }
                    if role == MemberRole::Member {
                        self.nodes[idx].learners.remove(&partition);
                        self.refresh_feeders_for(node_id);
                        should_publish_own = true;
                    }
                    self.note(|| {
                        format!("node {node_id} p={partition}: members epoch {epoch} role {role:?}")
                    });
                }
                Output::Proposed { .. } => {}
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
                    self.nodes[idx].learners.remove(&partition);
                    self.note(|| format!("node {node_id} p={partition}: retired at epoch {epoch}"));
                }
                Output::Installed { .. } => {}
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
            if let Some(slot) = self.nodes[idx].table.get(p) {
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
                let cur = self.nodes[idx].table.get(p).map(|s| s.entry().clone());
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
        let host = self.nodes[usize::from(node_id)]
            .partitions
            .get(&partition)?;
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
        Some(entry_from_record(
            partition,
            0,
            replica.group_record(),
            Some(replica.view()),
            Some(leader),
        ))
    }

    fn publish_own_entry(&mut self, node_id: u16, partition: u32, t: Nanos) {
        let Some(own) = self.own_entry_if_normal(node_id, partition) else {
            return;
        };
        let idx = usize::from(node_id);
        let before = self.nodes[idx]
            .table
            .get(partition)
            .map(|s| s.entry().clone());
        let merged = self.nodes[idx].table.write_own(own);
        if let Ok(Merged::Adopted) = merged
            && let Some(after) = self.nodes[idx]
                .table
                .get(partition)
                .map(|s| s.entry().clone())
        {
            self.verify_table_transition(node_id, partition, before.as_ref(), &after, false, false);
            self.push_entries_from(node_id, &[after], &[], None, t);
        }
        // Level trigger: if this node is primary and slot still disagrees, arm check.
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
        if !self.nodes[idx].table.disagrees(&own) {
            return;
        }
        // Check AtLimit (u64::MAX cannot be passed; count defect and do nothing).
        if self.nodes[idx]
            .table
            .get(partition)
            .is_some_and(|s| s.entry().count() == u64::MAX)
        {
            self.report.at_limit_seen += 1;
            return;
        }

        // Planted defect: raise count immediately without waiting for ReadReady.
        if self.defect == Some(FleetDefect::TableOrderUnconfirmedCountRaise) {
            let before = self.nodes[idx]
                .table
                .get(partition)
                .map(|s| s.entry().clone());
            if let Ok(Merged::Adopted) = self.nodes[idx].table.correct(own)
                && let Some(after) = self.nodes[idx]
                    .table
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
                self.push_entries_from(node_id, &[after], &[], None, t);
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
        let Some(target_hash) = self.nodes[idx]
            .table
            .get(partition)
            .map(|s| s.entry().hash())
        else {
            return;
        };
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
        // Only correct the exact disagreeing entry that armed this read; if a
        // newer entry already replaced the slot in the meantime, do not raise
        // count over it using an earlier read barrier.
        if !self.nodes[idx]
            .table
            .get(partition)
            .is_some_and(|s| s.entry().hash() == c.target_hash)
        {
            return;
        }

        let Some(own) = self.own_entry_if_normal(node_id, partition) else {
            return;
        };
        if !self.nodes[idx].table.disagrees(&own) {
            return;
        }
        let before = self.nodes[idx]
            .table
            .get(partition)
            .map(|s| s.entry().clone());
        match self.nodes[idx].table.correct(own) {
            Ok(Merged::Adopted) => {
                if let Some(after) = self.nodes[idx]
                    .table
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
                    self.push_entries_from(node_id, &[after], &[], None, t);
                }
            }
            Ok(Merged::AtLimit) => {
                self.report.at_limit_seen += 1;
            }
            _ => {}
        }
    }

    fn refresh_feeders_single(&mut self, node_id: u16) {
        let idx = usize::from(node_id);
        let holds_any = self.nodes[idx]
            .partitions
            .values()
            .any(|h| matches!(h, PartHost::Running { .. }));
        // Remove previous feeder subscriptions made by `node_id`.
        let old = std::mem::take(&mut self.nodes[idx].feeder_peers);
        for f in old {
            if usize::from(f) < self.nodes.len() {
                self.nodes[usize::from(f)].feed_subscribers.remove(&node_id);
            }
        }
        if holds_any {
            return;
        }
        // Empty node: pick up to 2 deterministic non-empty feeder peers.
        let mut candidates: Vec<u16> = (0..self.cfg.nodes)
            .filter(|&other| {
                other != node_id
                    && self.nodes[usize::from(other)]
                        .partitions
                        .values()
                        .any(|h| matches!(h, PartHost::Running { .. }))
            })
            .collect();
        if candidates.is_empty() {
            candidates = (0..self.cfg.nodes).filter(|&o| o != node_id).collect();
        }
        candidates.truncate(2);
        for &f in &candidates {
            self.nodes[usize::from(f)].feed_subscribers.insert(node_id);
        }
        self.nodes[idx].feeder_peers = candidates;
    }

    fn refresh_feeders_for(&mut self, node_id: u16) {
        self.refresh_feeders_single(node_id);
        let idx = usize::from(node_id);
        let holds_any = self.nodes[idx]
            .partitions
            .values()
            .any(|h| matches!(h, PartHost::Running { .. }));
        if !holds_any {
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
                if let Some(slot) = self.nodes[idx].table.get(p) {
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
            let p = m.step.partition();
            if self.nodes[idx].partitions.contains_key(&p) {
                if m.step.to() != node_id {
                    peers.insert(m.step.to());
                }
                if m.step.from() != node_id {
                    peers.insert(m.step.from());
                }
            }
        }
        // 3. Feeder links (for empty nodes) and feed subscribers (empty nodes fed by us).
        for &f in &self.nodes[idx].feeder_peers {
            if f != node_id {
                peers.insert(f);
            }
        }
        for &s in &self.nodes[idx].feed_subscribers {
            if s != node_id {
                peers.insert(s);
            }
        }
        peers.into_iter().collect()
    }

    fn push_entries_from(
        &mut self,
        from: u16,
        entries: &[PlacementEntry],
        nodes: &[NodeEntry],
        exclude: Option<u16>,
        t: Nanos,
    ) {
        if entries.is_empty() && nodes.is_empty() {
            return;
        }
        let payload = encode_entries_push(entries, nodes);
        let peers = self.gossip_peers_of(from);
        for peer in peers {
            if exclude == Some(peer) {
                continue;
            }
            if self.send_gossip_wire(
                from,
                peer,
                t,
                Body::GossipPush {
                    payload: payload.clone(),
                },
            ) {
                self.report.gossip_pushes += 1;
            }
        }
    }

    fn send_digest_to(&mut self, from: u16, to: u16, t: Nanos) {
        if from == to || self.nodes[usize::from(from)].down {
            return;
        }
        let resume = self.nodes[usize::from(from)]
            .digest_resume
            .get(&to)
            .copied()
            .unwrap_or(0);
        let digest = self.nodes[usize::from(from)].table.digest(resume);
        let bytes = Bytes::from(digest.encode());
        if self.send_gossip_wire(
            from,
            to,
            t,
            Body::GossipDigest {
                partitions: self.cfg.partitions,
                digest: bytes,
            },
        ) {
            self.report.gossip_digests += 1;
        }
    }

    fn send_digests_from(&mut self, from: u16, t: Nanos) {
        let peers = self.gossip_peers_of(from);
        for peer in peers {
            self.send_digest_to(from, peer, t);
        }
    }

    fn handle_gossip_message(&mut self, from: u16, to: u16, body: Body, t: Nanos) {
        let idx = usize::from(to);
        match body {
            Body::GossipPush { payload } => {
                let Ok(batch) = Entries::decode(&payload) else {
                    return;
                };
                self.apply_gossip_entries(from, to, &batch, true, t);
            }
            Body::GossipDigest { partitions, digest } => {
                if partitions != self.cfg.partitions {
                    return;
                }
                // If an empty node digests us, register it as a feed subscriber
                // so future pushes reach it immediately.
                if self.node_partition_count(from) == 0 {
                    self.nodes[idx].feed_subscribers.insert(from);
                }
                // Rate limit: at most 1 answer per peer per table_interval.
                if let Some(&last) = self.nodes[idx].last_digest_answered.get(&from)
                    && t < last.saturating_add(self.cfg.table_interval)
                {
                    return;
                }
                let Ok(d) = Digest::decode(&digest, partitions) else {
                    return;
                };
                let ans = self.nodes[idx].table.answer(&d);
                let encoded = ans.encode();
                if encoded.len() > answer_limit(partitions) {
                    return;
                }
                self.nodes[idx].last_digest_answered.insert(from, t);
                if (!ans.entries().is_empty() || !ans.nodes().is_empty() || !ans.spans().is_empty())
                    && self.send_gossip_wire(
                        to,
                        from,
                        t,
                        Body::GossipDiff {
                            payload: Bytes::from(encoded),
                        },
                    )
                {
                    self.report.gossip_diffs += 1;
                }
            }
            Body::GossipDiff { payload } => {
                if payload.len() > answer_limit(self.cfg.partitions) {
                    return;
                }
                let Ok(diff) = Entries::decode(&payload) else {
                    return;
                };
                // Update resume cursor if this diff was cut.
                if let Some(cut) = diff.cut() {
                    self.nodes[idx].digest_resume.insert(from, cut);
                } else if !diff.spans().is_empty() {
                    self.nodes[idx].digest_resume.insert(from, 0);
                }
                self.apply_gossip_entries(from, to, &diff, true, t);
                // If the diff carries differing spans (answer to our digest),
                // send back any higher entries we hold in those spans.
                if !diff.spans().is_empty() {
                    let back = self.nodes[idx].table.back(&diff);
                    if !back.entries().is_empty() || !back.nodes().is_empty() {
                        let back_bytes = back.encode();
                        if back_bytes.len() <= answer_limit(self.cfg.partitions)
                            && self.send_gossip_wire(
                                to,
                                from,
                                t,
                                Body::GossipDiff {
                                    payload: Bytes::from(back_bytes),
                                },
                            )
                        {
                            self.report.gossip_diffs += 1;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn apply_gossip_entries(&mut self, from: u16, to: u16, batch: &Entries, relay: bool, t: Nanos) {
        let idx = usize::from(to);
        let mut adopted_entries = Vec::new();
        let mut adopted_nodes = Vec::new();
        let mut touched_parts = Vec::new();

        for e in batch.entries() {
            let p = e.partition();
            if p >= self.cfg.partitions {
                continue;
            }
            if e.count() == u64::MAX {
                self.report.at_limit_seen += 1;
            }
            let before = self.nodes[idx].table.get(p).map(|s| s.entry().clone());
            if let Ok(Merged::Adopted) = self.nodes[idx].table.merge(e.clone(), Source::Sent)
                && let Some(after) = self.nodes[idx].table.get(p).map(|s| s.entry().clone())
            {
                self.verify_table_transition(to, p, before.as_ref(), &after, false, false);
                adopted_entries.push(after);
                touched_parts.push(p);
            }
        }
        for ne in batch.nodes() {
            if self.nodes[idx].table.merge_node(ne.clone(), Source::Sent) == Merged::Adopted {
                adopted_nodes.push(ne.clone());
            }
        }
        if relay && (!adopted_entries.is_empty() || !adopted_nodes.is_empty()) {
            self.push_entries_from(to, &adopted_entries, &adopted_nodes, Some(from), t);
        }
        for p in touched_parts {
            if self.nodes[idx].partitions.contains_key(&p) {
                // Holder adopts raised count if its own (epoch, view) is >= slot,
                // and primary arms read-confirmed correction if slot disagrees.
                self.publish_own_entry(to, p, t);
            }
        }
    }

    fn tick_node_gossip(&mut self, node_id: u16, t: Nanos) {
        let idx = usize::from(node_id);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
            return;
        }
        // Periodic digest + node heartbeat mark + level-triggered correction re-check.
        if t >= self.nodes[idx].next_digest_at {
            self.nodes[idx].next_digest_at = t.saturating_add(self.cfg.table_interval);
            // Refresh node mark (counter + unheard peers).
            let peers = self.gossip_peers_of(node_id);
            let unheard: Vec<u16> = peers
                .iter()
                .copied()
                .filter(|&peer| {
                    self.net.is_cut(peer, node_id) || self.nodes[usize::from(peer)].down
                })
                .collect();
            self.nodes[idx].node_counter += 1;
            let prev_unheard = self.nodes[idx]
                .table
                .node(node_id)
                .map(|s| s.entry().unheard().to_vec())
                .unwrap_or_default();
            if prev_unheard != unheard {
                self.nodes[idx].node_version += 1;
            }
            if let Ok(ne) = NodeEntry::new(
                node_id,
                self.nodes[idx].node_version,
                self.nodes[idx].node_counter,
                false,
                true,
                unheard,
            ) {
                let _ = self.nodes[idx].table.merge_node(ne, Source::Own);
            }
            self.send_digests_from(node_id, t);

            // Re-evaluate primary correction check for every held partition
            // whose slot still disagrees.
            let held_parts: Vec<u32> = self.nodes[idx].partitions.keys().copied().collect();
            for p in held_parts {
                self.publish_own_entry(node_id, p, t);
                self.maybe_start_correction_read(node_id, p, t);
            }
        }
        // Throttled table.hint flush.
        if self.nodes[idx].table.version() > self.nodes[idx].last_hint_version
            && t >= self.nodes[idx]
                .last_hint_flush
                .saturating_add(self.cfg.table_interval.saturating_mul(3))
        {
            self.flush_hints(node_id);
        }
    }

    // -----------------------------------------------------------------------
    // Planting wrong placement entries (for Corrected & Routes verification)
    // -----------------------------------------------------------------------

    fn build_wrong_entry(&self, partition: u32, kind: WrongEntryKind) -> Option<PlacementEntry> {
        let active = &self.partitions[partition as usize].active_record;
        let cur_max_count = self
            .nodes
            .iter()
            .filter_map(|n| n.table.get(partition).map(|s| s.entry().count()))
            .max()
            .unwrap_or(0);
        let cur_best = self
            .nodes
            .iter()
            .filter_map(|n| n.table.get(partition).map(|s| s.entry().clone()))
            .max();
        let bogus_members = || -> Vec<PlacementMember> {
            // Pick members differing from active (rotate node numbers).
            let mut list = Vec::new();
            let total = self.cfg.nodes;
            let want = active.members.len().min(usize::from(total));
            let mut candidate = (active.members.node(0) + 1) % total;
            while list.len() < want {
                let addrs = vec![
                    PlacementAddress::new(USE_PEER, &peer_addr(candidate)).expect("addr"),
                    PlacementAddress::new(USE_CLIENT, &client_addr(candidate)).expect("addr"),
                    PlacementAddress::new(USE_ADMIN, &admin_addr(candidate)).expect("addr"),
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
        let before = self.nodes[idx].table.get(p).map(|s| s.entry().clone());
        let Ok(Merged::Adopted) = self.nodes[idx].table.merge(entry.clone(), Source::Sent) else {
            return false;
        };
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
        self.push_entries_from(node, &[entry], &[], None, now);
        if self.nodes[idx].partitions.contains_key(&p) {
            self.maybe_start_correction_read(node, p, now);
        }
        true
    }

    /// Writes a planted wrong placement entry directly into `node`'s persisted
    /// `table.hint` file on disk without pushing it over the network yet, so
    /// a subsequent whole-fleet restart loads the poisoned hint file.
    pub fn plant_wrong_entry_in_hint_only(
        &mut self,
        node: u16,
        partition: u32,
        kind: WrongEntryKind,
    ) -> Option<PlacementEntry> {
        let entry = self.build_wrong_entry(partition, kind)?;
        let idx = usize::from(node);
        let mut copy = self.nodes[idx].table.clone();
        if !matches!(copy.merge(entry.clone(), Source::Hint), Ok(Merged::Adopted)) {
            return None;
        }
        save_table_hint_to_disk(&self.nodes[idx].disk, FLEET_CLUSTER, &copy).ok()?;
        self.nodes[idx].last_hint_version = self.nodes[idx].table.version();
        self.nodes[idx].last_hint_flush = self.now;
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
                "planted wrong entry in table.hint on node {node} for p={partition} (count={}, epoch={})",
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
                let Some(slot) = n.table.get(p) else {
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

    fn sharing_graph_components(&self, override_part: Option<(u32, u16, u16)>) -> usize {
        let mut adj: BTreeMap<u16, BTreeSet<u16>> = BTreeMap::new();
        for po in &self.partitions {
            let mut members: Vec<u16> = po.active_record.members.iter().map(|m| m.node).collect();
            if let Some((op_p, from, to)) = override_part
                && po.id == op_p
            {
                for m in &mut members {
                    if *m == from {
                        *m = to;
                    }
                }
            }
            for &a in &members {
                adj.entry(a).or_default();
                for &b in &members {
                    if a != b {
                        adj.entry(a).or_default().insert(b);
                    }
                }
            }
        }
        let mut seen = BTreeSet::new();
        let mut comps = 0usize;
        for &start in adj.keys() {
            if !seen.insert(start) {
                continue;
            }
            comps += 1;
            let mut q = VecDeque::new();
            q.push_back(start);
            while let Some(u) = q.pop_front() {
                if let Some(neighbors) = adj.get(&u) {
                    for &v in neighbors {
                        if seen.insert(v) {
                            q.push_back(v);
                        }
                    }
                }
            }
        }
        comps
    }

    fn would_cut_sharing_graph(&self, partition: u32, from: u16, to: u16) -> bool {
        let before = self.sharing_graph_components(None);
        let after = self.sharing_graph_components(Some((partition, from, to)));
        after > before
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

        let stint = self.next_stint();
        let Ok(area) = GroupArea::new_learner(target, stint, active_rec) else {
            return Err(JoinAnswer::Overloaded);
        };
        // Snapshot any existing directory state (e.g. a preserved retired
        // superblock tombstone under `JoinDecision::ReplaceRetired`) so a
        // transient disk fault mid-join restores it intact instead of wiping it.
        let prev_log = snapshot_dir_files(&self.nodes[idx].disk, &part_log_dir(partition));
        let prev_meta = snapshot_dir_files(&self.nodes[idx].disk, &part_meta_dir(partition));
        let prev_snap = snapshot_dir_files(&self.nodes[idx].disk, &part_snap_dir(partition));
        let restore_prev = |disk: &SimDisk| {
            restore_dir_files(disk, &part_log_dir(partition), &prev_log);
            restore_dir_files(disk, &part_meta_dir(partition), &prev_meta);
            restore_dir_files(disk, &part_snap_dir(partition), &prev_snap);
        };
        for d in [
            part_log_dir(partition),
            part_meta_dir(partition),
            part_snap_dir(partition),
        ] {
            self.nodes[idx].disk.wipe(&d);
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
            restore_prev(&self.nodes[idx].disk);
            return Err(JoinAnswer::Overloaded);
        }
        let store_seed = self.rng.next_u64();
        let latency = self.cfg.disk_latency;
        let Ok((mut store, boot)) =
            PartStore::boot(&self.nodes[idx].disk, partition, store_seed, latency)
        else {
            restore_prev(&self.nodes[idx].disk);
            return Err(JoinAnswer::Overloaded);
        };
        let rcfg = self.replica_config(target, partition, false);
        let now = self.now;
        let local_now = self.local(target, now);
        self.out.clear();
        let Ok(mut replica) = Replica::new(rcfg, boot, local_now, &mut self.out) else {
            restore_prev(&self.nodes[idx].disk);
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
        self.learner_records
            .insert((target, partition, stint), record);
        self.nodes[idx].partitions.insert(
            partition,
            PartHost::Running {
                replica: Box::new(replica),
                store: Box::new(store),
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
        let idx = usize::from(target);
        if self.nodes[idx].down || self.nodes[idx].stalled_until.is_some() {
            return false;
        }
        let Some(&learner) = self.nodes[idx].learners.get(&partition) else {
            return false;
        };
        if learner.record() != expected_record {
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
        self.publish_slot(target, partition);
        let disk = &self.nodes[idx].disk;
        for d in [
            part_log_dir(partition),
            part_meta_dir(partition),
            part_snap_dir(partition),
        ] {
            disk.wipe(&d);
        }
        self.learner_drops.push(LearnerDropEvent {
            partition,
            target,
            dropped_record: learner.record(),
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

    fn build_member_state(&self, op: &OperatorMove) -> Option<MemberState> {
        let p = op.step.partition();
        let from = op.step.from();
        let to = op.step.to();
        // Derive the target record and durable member set strictly from
        // published per-node `PartitionMembers` snapshots (not the oracle).
        let snaps: Vec<PartitionMembers> = (0..self.cfg.nodes)
            .filter_map(|peer| {
                let pn = &self.nodes[usize::from(peer)];
                if pn.down || pn.stalled_until.is_some() {
                    return None;
                }
                pn.published.get(&p).cloned()
            })
            .collect();
        let seed_rec = snaps.iter().find_map(|snap| match &snap.state {
            PartitionSlotState::Active(a) => Some(&a.info.record),
            PartitionSlotState::Retired { .. } | PartitionSlotState::Empty => None,
        })?;
        let rec = forget_target_record(seed_rec, &snaps);

        // Read primary state directly via `Replica::members()`, including
        // `info.settling` while crossing/adopting or loading an open entry.
        let primary_rep = rec
            .members
            .iter()
            .filter_map(|m| {
                let n = &self.nodes[usize::from(m.node)];
                if n.down || n.stalled_until.is_some() {
                    return None;
                }
                match n.partitions.get(&p) {
                    Some(PartHost::Running { replica, .. })
                        if replica.role() == Role::Primary
                            && replica.member_role() == MemberRole::Member
                            && replica.stint() == m.stint
                            && replica.epoch() == rec.epoch =>
                    {
                        Some((replica.view(), m.node, replica.as_ref()))
                    }
                    _ => None,
                }
            })
            .max_by_key(|&(v, node, _)| (v, node));

        let (
            primary,
            leader_settling,
            change,
            handed_out,
            primary_commit,
            primary_view,
            primary_epoch,
        ) = if let Some((pv, lead, replica)) = primary_rep {
            let info = replica.members();
            let (ch, ho) = if let Some(pend) = info.pending {
                (map_member_change(&pend.change), pend.handed_out)
            } else if let Some(open) = info.open_entry {
                (
                    deduce_open_change(&info.record.members, &open.proposed),
                    true,
                )
            } else {
                (None, false)
            };
            (
                Some(lead),
                info.settling,
                ch,
                ho,
                replica.commit().0,
                pv,
                replica.epoch(),
            )
        } else {
            (None, false, None, false, 0, 0, rec.epoch)
        };

        let view_durable = if primary.is_some() && !leader_settling {
            rec.members
                .iter()
                .filter_map(|m| {
                    let n = &self.nodes[usize::from(m.node)];
                    if n.down || n.stalled_until.is_some() {
                        return None;
                    }
                    let Some(PartHost::Running {
                        replica,
                        last_durable_epoch,
                        ..
                    }) = n.partitions.get(&p)
                    else {
                        return None;
                    };
                    let info = replica.members();
                    (info.role == MemberRole::Member
                        && info.stint == m.stint
                        && info.record.epoch == primary_epoch
                        && *last_durable_epoch == Some(primary_epoch)
                        && !info.settling
                        && replica.view() == primary_view
                        && info.durable_log_view == Some(primary_view))
                    .then_some(m.node)
                })
                .collect()
        } else {
            Vec::new()
        };

        let to_node = &self.nodes[usize::from(to)];
        let from_still_member = rec
            .members
            .position_of(op.step.from(), op.step.from_stint())
            .is_some();
        if from_still_member && (to_node.down || to_node.stalled_until.is_some()) {
            return None;
        }
        let (learner, caught_up) = if to_node.down || to_node.stalled_until.is_some() {
            (None, false)
        } else {
            let l = to_node.learners.get(&p).copied();
            let cu = l.is_some()
                && match to_node.partitions.get(&p) {
                    Some(PartHost::Running { replica, .. }) => {
                        replica.member_role() == MemberRole::Learner
                            && replica.role() == Role::Backup
                            && !replica.is_crossing()
                            && replica.epoch() == primary_epoch
                            && replica.held().0 >= primary_commit
                            && (primary_view == 0 || replica.view() >= primary_view)
                    }
                    _ => false,
                };
            (l, cu)
        };

        let durable: Vec<u16> = rec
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
                                    && a.durable_epoch.is_some_and(|de| de >= rec.epoch)
                        )
                })
            })
            .map(|m| m.node)
            .collect();
        let from_node = &self.nodes[usize::from(from)];
        let forgotten = !from_node.down
            && from_node.stalled_until.is_none()
            && match from_node.partitions.get(&p) {
                None => true,
                Some(PartHost::Tombstone { forgotten, area }) => {
                    *forgotten || area.stint != op.step.from_stint()
                }
                Some(PartHost::Running { replica, .. }) => replica.stint() != op.step.from_stint(),
            };
        let cuts_graph = self.would_cut_sharing_graph(p, from, to);

        let mut state = MemberState::default();
        state.members = rec.members.iter().map(|m| (m.node, m.stint)).collect();
        state.leader = primary;
        state.leader_settling = leader_settling;
        state.change = change;
        state.handed_out = handed_out;
        state.learner = learner;
        state.caught_up = caught_up;
        state.views_live = op.views_seeded;
        state.durable = durable;
        state.view_durable = view_durable;
        state.forgotten = forgotten;
        state.cuts_graph = cuts_graph;
        Some(state)
    }

    /// Starts a move of `partition` from `from` to `to` driven by shipped
    /// [`MoveStep`], returning its move ID if started.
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
        self.active_moves.push(OperatorMove {
            id,
            step,
            started_at: self.now,
            cancelling: false,
            cancel_refused: false,
            views_seeded: false,
            last_action_at: 0,
            wait_other_since: None,
        });
        self.report.moves_started += 1;
        self.mix(0x400E ^ (u64::from(partition) << 16) ^ (u64::from(from) << 8) ^ u64::from(to));
        self.note(|| {
            format!("operator: started move #{id} p={partition} ({from}:{from_stint} -> {to})")
        });
        Some(id)
    }

    /// Requests cancellation (`--cancel`) of active move `move_id` (and any
    /// duplicate handle targeting the exact same `(partition, from, from_stint, to)`).
    pub fn cancel_move(&mut self, move_id: u64) -> bool {
        let Some(key) = self.active_moves.iter().find(|m| m.id == move_id).map(|m| {
            (
                m.step.partition(),
                m.step.from(),
                m.step.from_stint(),
                m.step.to(),
            )
        }) else {
            return false;
        };
        for op in &mut self.active_moves {
            if (
                op.step.partition(),
                op.step.from(),
                op.step.from_stint(),
                op.step.to(),
            ) == key
            {
                op.cancelling = true;
            }
        }
        self.note(|| format!("operator: cancelling move #{move_id}"));
        true
    }

    /// Advances every active operator move by one [`MoveStep`] evaluation.
    pub fn step_operators(&mut self) {
        let now = self.now;
        let mut i = 0;
        while i < self.active_moves.len() {
            if now < self.active_moves[i].last_action_at.saturating_add(15 * MS) {
                i += 1;
                continue;
            }
            let op_snapshot = self.active_moves[i].clone();
            let Some(state) = self.build_member_state(&op_snapshot) else {
                i += 1;
                continue;
            };
            self.active_moves[i].last_action_at = now;
            let p = op_snapshot.step.partition();
            let from = op_snapshot.step.from();
            let from_stint = op_snapshot.step.from_stint();
            let to = op_snapshot.step.to();

            // Check give_up timeout while waiting on another change.
            let action = if op_snapshot.cancelling {
                op_snapshot.step.cancel(&state, op_snapshot.cancel_refused)
            } else {
                let next = op_snapshot.step.next(&state);
                if matches!(next, MoveAction::Wait(_)) {
                    let since = *self.active_moves[i].wait_other_since.get_or_insert(now);
                    if now >= since.saturating_add(2_000 * MS) {
                        op_snapshot.step.give_up(&state)
                    } else {
                        next
                    }
                } else {
                    self.active_moves[i].wait_other_since = None;
                    next
                }
            };

            let mut finished = false;
            match action {
                MoveAction::Join => {
                    // Check if target is down/stalled before calling join.
                    if !self.nodes[usize::from(to)].down
                        && self.nodes[usize::from(to)].stalled_until.is_none()
                    {
                        match self.join_learner_for_move(p, to, Some((from, from_stint))) {
                            Ok(stint) => {
                                self.active_moves[i].step =
                                    self.active_moves[i].step.clone().with_to_stint(stint);
                            }
                            Err(JoinAnswer::Refused(_)) => {
                                // Another move's learner occupies `to`: stop cleanly without
                                // dropping the other move's learner.
                                self.report.moves_stopped += 1;
                                finished = true;
                            }
                            Err(JoinAnswer::Overloaded) => {
                                // Retry later once capacity frees up or give up if old.
                                if now >= op_snapshot.started_at.saturating_add(3_000 * MS) {
                                    self.report.moves_stopped += 1;
                                    finished = true;
                                }
                            }
                            Err(_) => {}
                        }
                    }
                }
                MoveAction::CatchUp => {
                    // Prompt primary to send a Commit heartbeat to the learner
                    // so recovery/catch-up starts promptly.
                    if let Some(lead) = state.leader
                        && let Some(PartHost::Running { replica, .. }) =
                            self.nodes[usize::from(lead)].partitions.get(&p)
                    {
                        let msg = Message::in_epoch(
                            FLEET_CLUSTER,
                            p,
                            lead,
                            replica.epoch(),
                            replica.stint(),
                            replica.view(),
                            Body::Commit {
                                commit: replica.commit().0,
                                commit_mem: replica.commit().0,
                                head: replica.head().0,
                                round: 0,
                            },
                        );
                        let _ = self.send_consensus_wire(lead, to, now, &msg);
                    }
                }
                MoveAction::ViewsAndSinks => {
                    self.active_moves[i].views_seeded = true;
                }
                MoveAction::Transfer => {
                    if let Some(lead) = state.leader
                        && lead == from
                        && now
                            >= self.partitions[p as usize]
                                .last_transfer_at
                                .saturating_add(120 * MS)
                    {
                        // Prefer a healthy staying member that is not itself
                        // being moved off `p` by a concurrent operator move,
                        // avoiding symmetric transfer ping-pong.
                        let target = state
                            .members
                            .iter()
                            .map(|&(n, _)| n)
                            .find(|&n| {
                                n != from
                                    && !self.nodes[usize::from(n)].down
                                    && self.nodes[usize::from(n)].stalled_until.is_none()
                                    && !self
                                        .active_moves
                                        .iter()
                                        .any(|m| m.step.partition() == p && m.step.from() == n)
                            })
                            .or_else(|| {
                                state.members.iter().map(|&(n, _)| n).find(|&n| {
                                    n != from
                                        && !self.nodes[usize::from(n)].down
                                        && self.nodes[usize::from(n)].stalled_until.is_none()
                                })
                            });
                        if let Some(target_lead) = target {
                            let local_now = self.local(lead, now);
                            self.out.clear();
                            let ok = match self.nodes[usize::from(lead)].partitions.get_mut(&p) {
                                Some(PartHost::Running { replica, .. }) => {
                                    replica.set_wall(local_now / MS);
                                    replica
                                        .transfer_leadership(target_lead, local_now, &mut self.out)
                                        .is_ok()
                                }
                                _ => false,
                            };
                            if ok {
                                self.partitions[p as usize].last_transfer_at = now;
                                self.report.leader_transfers += 1;
                                self.carry_out(lead, p, now);
                            }
                        }
                    }
                }
                MoveAction::Register => {
                    if let Some(lead) = state.leader {
                        let to_stint = op_snapshot
                            .step
                            .to_stint()
                            .or_else(|| state.learner.map(|l| l.stint()));
                        if let Some(ts) = to_stint {
                            let mc = MemberChange::Replace {
                                old_node: from,
                                old_stint: from_stint,
                                new: cluster_member(to, ts),
                            };
                            let local_now = self.local(lead, now);
                            self.out.clear();
                            let res = match self.nodes[usize::from(lead)].partitions.get_mut(&p) {
                                Some(PartHost::Running { replica, .. }) => {
                                    replica.set_wall(local_now / MS);
                                    replica.change(local_now, mc, 100 * MS, &mut self.out)
                                }
                                _ => Err(ChangeError::NotPrimary { leader: None }),
                            };
                            if matches!(res, Ok(ChangeAccepted::UnderWay)) {
                                self.partitions[p as usize].registered_owner =
                                    Some(MoveChange::Replace {
                                        from: (from, from_stint),
                                        to: (to, ts),
                                    });
                            }
                            self.carry_out(lead, p, now);
                        }
                    }
                }
                MoveAction::Commit => {
                    // Wait for both-majority commit & durable epoch adoption.
                }
                MoveAction::Forget => {
                    let _ = self.forget_retired_node(from, p);
                }
                MoveAction::DropChange => {
                    if let Some(lead) = state.leader {
                        // Enforce MoveLimit ownership check before dropping.
                        let owned = state
                            .change
                            .as_ref()
                            .is_some_and(|c| op_snapshot.step.owns(c, &state));
                        if owned {
                            if let Some(owner_change) = self.partitions[p as usize].registered_owner
                                && !op_snapshot.step.owns(&owner_change, &state)
                            {
                                self.broke(
                                    FleetRule::MoveLimit,
                                    Some(p),
                                    Some(lead),
                                    format!(
                                        "move #{} attempted to drop registered change owned by another move ({owner_change:?})",
                                        op_snapshot.id
                                    ),
                                );
                            }
                            self.out.clear();
                            let res = match self.nodes[usize::from(lead)].partitions.get_mut(&p) {
                                Some(PartHost::Running { replica, .. }) => {
                                    replica.drop_change(&mut self.out)
                                }
                                _ => Err(ChangeError::NotPrimary { leader: None }),
                            };
                            self.carry_out(lead, p, now);
                            match res {
                                Ok(true) => {
                                    self.partitions[p as usize].registered_owner = None;
                                }
                                Err(ChangeError::HandedOut | ChangeError::EntryOpen) => {
                                    self.active_moves[i].cancel_refused = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                MoveAction::DropLearner => {
                    let dropped = self.drop_learner_for_move(p, to, Some((from, from_stint)));
                    let to_node = &self.nodes[usize::from(to)];
                    let learner_already_gone = !to_node.down
                        && to_node.stalled_until.is_none()
                        && !to_node.learners.contains_key(&p);
                    if dropped || (op_snapshot.cancelling && learner_already_gone) {
                        if op_snapshot.cancelling {
                            self.report.moves_cancelled += 1;
                        } else {
                            self.report.moves_stopped += 1;
                        }
                        finished = true;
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
                    finished = true;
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
                    finished = true;
                }
                _ => {
                    finished = true;
                }
            }

            if finished {
                self.active_moves.remove(i);
            } else {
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
        let lists = Lists::from_table(&ref_node.table);
        let marks = Marks::from_table(&ref_node.table, &[]);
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
        let lists = Lists::from_table(&ref_node.table);
        let marks = Marks::from_table(&ref_node.table, &[]);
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

    fn build_non_holder_hint(&self, node_id: u16, partition: u32) -> Option<PlacementEntry> {
        if self.defect == Some(FleetDefect::CorruptNotLeaderHint) {
            // Return a bogus hint pointing at another node that does not lead p.
            let bogus_node = (node_id + 1) % self.cfg.nodes;
            let addrs = vec![
                PlacementAddress::new(USE_PEER, &peer_addr(bogus_node)).expect("addr"),
                PlacementAddress::new(USE_CLIENT, &client_addr(bogus_node)).expect("addr"),
                PlacementAddress::new(USE_ADMIN, &admin_addr(bogus_node)).expect("addr"),
            ];
            let m = PlacementMember::new(bogus_node, 777, addrs).expect("member");
            return PlacementEntry::new(partition, 999, 999, Some(0), Some(bogus_node), vec![m])
                .ok();
        }
        self.nodes[usize::from(node_id)]
            .table
            .get(partition)
            .map(|s| s.entry().clone())
    }

    /// Runs a single-shot client route probe from `seed_node` for `partition`
    /// using a fresh [`Routes`] instance, following up to `MAX_HOPS` refusals.
    pub fn probe_client_route(
        &mut self,
        seed_node: u16,
        partition: u32,
        legacy: bool,
    ) -> RouteProbeResult {
        let mut routes = Routes::new(self.cfg.partitions, vec![client_addr(seed_node)]);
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
            let Some(node_id) = target_node_opt.or_else(|| node_from_client_addr(&addr)) else {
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
                    let code = RefusalCode::NotLeader;
                    self.observe_client_response(node_id, partition, ClientOutcome::Refused(code));
                    refusals.push(code);
                    let own_entry = self.own_entry_if_normal(node_id, partition);
                    let (entry, own) = match own_entry {
                        Some(e) => (Some(e), true),
                        None => (self.build_non_holder_hint(node_id, partition), false),
                    };
                    hinted_hop = routes.refused(partition, node_id, &addr, entry.as_ref(), own);
                }
                _ => {
                    let code = if legacy {
                        RefusalCode::Stopped
                    } else {
                        RefusalCode::NotLeader
                    };
                    self.observe_client_response(node_id, partition, ClientOutcome::Refused(code));
                    refusals.push(code);
                    let hint = if legacy {
                        None
                    } else {
                        self.build_non_holder_hint(node_id, partition)
                    };
                    hinted_hop = routes.refused(partition, node_id, &addr, hint.as_ref(), false);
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
            let Some(node_id) = target_node_opt.or_else(|| node_from_client_addr(&addr)) else {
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
                let refusal_code = if legacy {
                    RefusalCode::Stopped
                } else {
                    RefusalCode::NotLeader
                };
                self.observe_client_response(
                    node_id,
                    partition,
                    ClientOutcome::Refused(refusal_code),
                );
                let hint = if legacy {
                    None
                } else {
                    self.build_non_holder_hint(node_id, partition)
                };
                hinted_hop = self.clients[ci].routes.refused(
                    partition,
                    node_id,
                    &addr,
                    hint.as_ref(),
                    false,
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
                        self.observe_client_response(
                            node_id,
                            partition,
                            ClientOutcome::Refused(refusal.code),
                        );
                        let own_entry = self.own_entry_if_normal(node_id, partition);
                        let (entry, own) = match own_entry {
                            Some(e) => (Some(e), true),
                            None => (self.build_non_holder_hint(node_id, partition), false),
                        };
                        hinted_hop = self.clients[ci].routes.refused(
                            partition,
                            node_id,
                            &addr,
                            entry.as_ref(),
                            own,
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
            match (net_due, disk_due) {
                (None, None) => break,
                (Some(nt), Some((dt, _, _))) if nt <= dt => {
                    if let Some((from, to, ver, bytes)) = self.net.take_due(nt) {
                        self.deliver_net(nt, from, to, ver, bytes);
                    }
                }
                (Some(nt), None) => {
                    if let Some((from, to, ver, bytes)) = self.net.take_due(nt) {
                        self.deliver_net(nt, from, to, ver, bytes);
                    }
                }
                (_, Some((dt, node_id, partition))) => {
                    self.disk_step(node_id, partition, dt);
                }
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
            }
            self.tick_node_gossip(n, end);
        }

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
                if let Some(slot) = self.nodes[idx].table.get(0)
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
                            if let Some(s) = self.nodes[idx].table.get(q) {
                                let _ = downgraded.merge(s.entry().clone(), Source::Sent);
                            }
                        }
                        for ns in self.nodes[idx].table.nodes() {
                            let _ = downgraded.merge_node(ns.entry().clone(), Source::Sent);
                        }
                        self.nodes[idx].table = downgraded;
                        break;
                    }
                }
            }
        }

        self.step_operators();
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
            self.nodes[idx].last_digest_answered.clear();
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
            self.send_digests_from(n, now);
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

            // 2. Start a partition move (via `plan` or random choice).
            if self.active_moves.len() < 3 && self.rng.chance(plan.move_start.0, plan.move_start.1)
            {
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
                        m.step.partition() == p && m.step.from() == from && m.step.to() == to
                    })
                {
                    let _ = self.start_move(p, from, to);
                }
            }

            // 3. Dual concurrent operator on the same partition (same or different target).
            if !self.active_moves.is_empty()
                && self.active_moves.len() < 4
                && self.rng.chance(plan.dual_operator.0, plan.dual_operator.1)
            {
                let idx = self.rng.below(self.active_moves.len() as u64) as usize;
                let p = self.active_moves[idx].step.partition();
                let from1 = self.active_moves[idx].step.from();
                let to1 = self.active_moves[idx].step.to();
                let active = self.partitions[p as usize].active_record.clone();
                let same_target = self.rng.chance(1, 2);
                if same_target {
                    // Pick a distinct `from2 != from1` to the SAME target `to1` (tests join refusal).
                    if let Some(from2) = active.members.iter().map(|m| m.node).find(|&n| n != from1)
                        && !self.active_moves.iter().any(|m| {
                            m.step.partition() == p && m.step.from() == from2 && m.step.to() == to1
                        })
                        && self.start_move(p, from2, to1).is_some()
                    {
                        self.report.dual_operator_races += 1;
                    }
                } else {
                    // Different target `to2` on the same partition!
                    let to2 =
                        (0..self.cfg.nodes).find(|&n| n != to1 && !active.members.contains_node(n));
                    if let Some(t2) = to2
                        && !self.active_moves.iter().any(|m| {
                            m.step.partition() == p && m.step.from() == from1 && m.step.to() == t2
                        })
                        && self.start_move(p, from1, t2).is_some()
                    {
                        self.report.dual_operator_races += 1;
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
                    match self.rng.below(3) {
                        0 => m.step.from(),
                        1 => m.step.to(),
                        _ => self
                            .primary_node(m.step.partition())
                            .unwrap_or(m.step.from()),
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

            // 10. Whole-fleet restart keeping `table.hint` files.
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
                .filter(|m| self.nodes[usize::from(m.node)].damaged)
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
            let p = op.step.partition();
            let from = op.step.from();
            let to = op.step.to();
            let state = self.build_member_state(op);
            let action = state.as_ref().map(|s| {
                if op.cancelling {
                    op.step.cancel(s, op.cancel_refused)
                } else {
                    op.step.next(s)
                }
            });
            let to_diag = match self.nodes[usize::from(to)].partitions.get(&p) {
                Some(PartHost::Running { replica, .. }) => format!(
                    "role={:?} mrole={:?} ep={} v={} held={} cross={} drop={:?}",
                    replica.role(),
                    replica.member_role(),
                    replica.epoch(),
                    replica.view(),
                    replica.held().0,
                    replica.is_crossing(),
                    replica.can_drop_partition()
                ),
                Some(PartHost::Tombstone { forgotten, .. }) => format!("tomb(f={forgotten})"),
                None => "none".to_string(),
            };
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
                "{} active move(s) [first: #{} p={p} {from}->{} cancel={} action={action:?} state={state:?} {lead_diag:?} to=({to_diag})]",
                self.active_moves.len(),
                op.id,
                to,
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
                {
                    return Some(format!(
                        "p={p} member {} unsettled (role={:?}, mrole={:?}, ep={}/{}, durable={:?}, crossing={}, settled={}, open={}, pending={}, lead={:?}/{lead}, disk={})",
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
                        store.has_pending_ops()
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
                    let Some(slot) = n.table.get(p) else {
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
                        if base > 0 {
                            replay_errs.push((
                                Some(primary_id),
                                p,
                                format!(
                                    "settled primary {primary_id} on p={p} has non-zero base {base} without snapshot state"
                                ),
                            ));
                        } else {
                            let mut replayed_idem = BTreeSet::new();
                            let mut replayed_sum = 0u64;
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
