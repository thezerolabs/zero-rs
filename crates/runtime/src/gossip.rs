//! Peer placement gossip manager and unheld-partition `NotLeader` responder.
//!
//! Coordinates a node's placement [`Table`] above [`zr_core::placement`] and
//! [`crate::fleet`]:
//!
//! * Seeds the placement table at startup via [`seed_placement_table`] from
//!   [`FleetBlock`], optional persisted [`load_fleet_hints`], and local
//!   committed partition records (`Own > Hint > Formation`), working cleanly
//!   even on a fleet-formatted node that holds zero partitions.
//! * Learns local membership and view updates via [`PlacementGossip::note_own_partition`],
//!   primary corrections via [`PlacementGossip::correct_own_partition`], and
//!   local node mark updates via [`PlacementGossip::note_own_node`], emitting
//!   bounded [`Body::GossipPush`] messages to connected peers.
//! * Keeps a node's entry only for this node, the peers it has links to and
//!   the members its partitions' entries name, and for at most
//!   [`GossipConfig::max_nodes`] nodes: an entry a peer sends for any other
//!   node is dropped and counted, and [`PlacementGossip::prune_nodes`] drops
//!   the entries of nodes that have left that set.
//! * Repairs missed or dropped pushes via periodic and link-up
//!   [`Body::GossipDigest`] / [`Body::GossipDiff`] exchanges using
//!   [`Table::digest`], [`Table::answer`], and [`Table::back`], rate-limiting
//!   digest answers to at most one per peer per `table_interval`.
//! * Persists dirty table updates atomically via [`save_fleet_hints`] on a
//!   throttled schedule (or explicit flush) with zero retries.
//! * Builds extended [`RefusalCode::NotLeader`] (code 13) refusals carrying
//!   [`RefusalRoute`] TLV fields 1–7 (`own = false`) and human-readable member
//!   lists for legacy code-2 clients on the unheld-partition failure path.
//!   **Held partitions never consult [`PlacementGossip`] (zero lookup and zero
//!   lock on the held request path).**
//! * Exports structured [`PlacementSnapshot`] views ready for `/admin/placement`
//!   and `zr-ctl placement`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use bytes::Bytes;
use zr_cluster::{Body, Message};
use zr_core::placement::{
    Digest, Entries, Entry, MAX_ENTRY, MAX_MEMBERS, Merged, NodeEntry, NodeId, NodeSlot,
    PlacementError, Slot, Source, Table, USE_ADMIN, USE_CLIENT, USE_PEER, answer_limit, fnv1a64,
};
use zr_core::record::put_var;
use zr_core::{Nanos, PartitionId, Refusal, RefusalCode, RefusalRoute, RoutingSeed};
use zr_io::Dir;

use crate::fleet::{
    FleetBlock, FleetError, FleetHintStats, load_fleet_hints, save_fleet_hints,
    seed_placement_table,
};

/// Default periodic digest interval (`table_interval`, 1 second).
pub const DEFAULT_TABLE_INTERVAL_NS: Nanos = 1_000_000_000;

/// Default minimum interval between persisted `fleet.hints` snapshots
/// (`10 * table_interval`, 10 seconds).
pub const DEFAULT_HINT_FLUSH_INTERVAL_NS: Nanos = 10 * DEFAULT_TABLE_INTERVAL_NS;

/// How far an entry for this node that a peer offers can raise
/// [`PlacementGossip::own_version_offered`] above the version of the entry
/// this node holds for itself, and how far below `u64::MAX` it stops: `2^32`.
const OWN_VERSION_WINDOW: u64 = 1 << 32;

/// Headroom reserved below `u64::MAX` so untrusted hints and remote gossip
/// entries cannot exhaust correction counts and trap [`Table::correct`] at
/// [`Merged::AtLimit`].
const COUNT_HEADROOM: u64 = 1 << 32;

/// Highest correction count accepted from untrusted hints or unsolicited remote
/// gossip entries (`u64::MAX - 2^32`).
const MAX_REMOTE_COUNT: u64 = u64::MAX - COUNT_HEADROOM;

/// Default maximum encoded byte size of a single outbound [`Body::GossipPush`]
/// batch (64 KiB, well below [`Body::GOSSIP_MAX_PAYLOAD_BYTES`]).
pub const DEFAULT_PUSH_MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Default of [`GossipConfig::max_nodes`]: the most nodes a placement table
/// keeps an entry for.
pub const DEFAULT_MAX_NODES: usize = 4_096;

/// Minimum allowed byte cap for a push batch so any legal [`MAX_ENTRY`] entry
/// always fits in a single frame.
const MIN_PUSH_BATCH_BYTES: usize = MAX_ENTRY + 64;

/// Fixed framing overhead of an [`Entries`] wire header (`start: u32`,
/// `cut: u32`, and three varint counts up to 5 bytes each).
const ENTRIES_WIRE_HEADER_OVERHEAD: usize = 4 + 4 + 3 * 5;

// ---------------------------------------------------------------------------
// Configuration, counters, outbound messages, and drop diagnostics
// ---------------------------------------------------------------------------

/// Timing and framing parameters governing [`PlacementGossip`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GossipConfig {
    /// Minimum interval between answering [`Body::GossipDigest`] requests from
    /// the same peer (default 1 second).
    pub table_interval_ns: Nanos,
    /// Minimum interval between throttled `fleet.hints` persistence flushes
    /// (default 10 seconds).
    pub hint_flush_interval_ns: Nanos,
    /// Maximum encoded payload length of one outbound [`Body::GossipPush`]
    /// frame (clamped to `MAX_ENTRY + 64..=Body::GOSSIP_MAX_PAYLOAD_BYTES`).
    pub push_max_payload_bytes: usize,
    /// The most nodes the placement table keeps an entry for (default
    /// [`DEFAULT_MAX_NODES`], 4,096; at least 1). At the limit an entry a
    /// peer sends for one more node is dropped and counted in
    /// [`GossipStats::nodes_dropped_at_limit`]. Set it above the number of
    /// nodes in the fleet: a node whose entry is dropped is missing from
    /// `/admin/placement`.
    pub max_nodes: usize,
}

impl GossipConfig {
    /// Effective clamped push payload cap in bytes.
    pub fn effective_push_cap(&self) -> usize {
        self.push_max_payload_bytes
            .clamp(MIN_PUSH_BATCH_BYTES, Body::GOSSIP_MAX_PAYLOAD_BYTES)
    }
}

impl Default for GossipConfig {
    fn default() -> GossipConfig {
        GossipConfig {
            table_interval_ns: DEFAULT_TABLE_INTERVAL_NS,
            hint_flush_interval_ns: DEFAULT_HINT_FLUSH_INTERVAL_NS,
            push_max_payload_bytes: DEFAULT_PUSH_MAX_PAYLOAD_BYTES,
            max_nodes: DEFAULT_MAX_NODES,
        }
    }
}

/// Cumulative counters exported by [`PlacementGossip::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GossipStats {
    /// Outbound [`Body::GossipPush`] messages emitted.
    pub pushes_sent: u64,
    /// Inbound [`Body::GossipPush`] messages accepted for processing.
    pub pushes_received: u64,
    /// Outbound [`Body::GossipDigest`] messages emitted.
    pub digests_sent: u64,
    /// Inbound [`Body::GossipDigest`] messages processed.
    pub digests_received: u64,
    /// Inbound [`Body::GossipDigest`] messages dropped by per-peer rate limiting.
    pub digests_rate_limited: u64,
    /// Outbound [`Body::GossipDiff`] messages emitted (digest answers and back-fills).
    pub diffs_sent: u64,
    /// Inbound [`Body::GossipDiff`] messages processed.
    pub diffs_received: u64,
    /// Entries (partition or node) that outranked their slot and were adopted.
    pub entries_adopted: u64,
    /// Entries ignored because the local slot already held an equal or higher rank.
    pub entries_kept: u64,
    /// Entries that matched their slot and raised its [`Source`].
    pub entries_raised: u64,
    /// Entries blocked because the slot's correction count reached `u64::MAX`.
    pub entries_at_limit: u64,
    /// Same-epoch differing-member conflicts observed across incoming entries.
    pub conflicts: u64,
    /// Peer gossip frames dropped because `cluster_id` did not match this fleet.
    pub dropped_wrong_cluster: u64,
    /// Peer gossip frames dropped because `from` named this node or `u16::MAX`.
    pub dropped_self: u64,
    /// Peer gossip frames dropped due to malformed placement bytes or mismatched `P`.
    pub dropped_malformed: u64,
    /// Peer gossip frames dropped (or outbound digest answers suppressed)
    /// because payload exceeded wire or digest answer bounds.
    pub dropped_oversized: u64,
    /// Successful atomic `fleet.hints` flushes.
    pub hint_saves: u64,
    /// Failed `fleet.hints` flushes (reported to caller, never retried).
    pub hint_save_errors: u64,
    /// Node entries a peer sent that were dropped because the node is not
    /// this node, a peer it has a link to, or a member a partition's entry
    /// names.
    pub nodes_dropped_unknown: u64,
    /// Node entries a peer sent that were dropped because the table already
    /// keeps [`GossipConfig::max_nodes`] node entries.
    pub nodes_dropped_at_limit: u64,
    /// Node entries dropped from the table by [`PlacementGossip::prune_nodes`]
    /// because their node had left the set of nodes the table keeps.
    pub nodes_pruned: u64,
    /// Node entries a peer sent that were dropped because only the node they
    /// describe writes them: this node's own entry ranked above the one it
    /// holds, or the entry of a link peer, sent by another peer, at a version
    /// above the one held. One that differs only in its heartbeat count is
    /// counted in `entries_kept`. It rises for a moment when links come up,
    /// when a link peer's marks change and a relay passes them on before the
    /// peer's own push arrives, and after this node restarts; see
    /// [`PlacementGossip::own_version_offered`].
    pub nodes_dropped_not_owner: u64,
    /// Partition entries a peer sent that were dropped because the sender was
    /// not an authorized member for that partition on this node (not in the
    /// held entry's members on a holder, or not in the existing/formation
    /// members on a non-holder directly linked to every current member).
    pub entries_dropped_not_member: u64,
    /// Partition entries dropped (from persisted hints or inbound gossip)
    /// because their correction count exceeded the accepted remote limit.
    pub entries_dropped_count_limit: u64,
}

/// One outbound peer gossip [`Message`] addressed to a specific peer node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipOutbound {
    /// Destination peer node identifier.
    pub to: NodeId,
    /// Version-2 peer protocol message carrying tag `20`, `21`, or `22`.
    pub message: Message,
}

/// Why an inbound peer message was rejected without mutating the placement table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipDropReason {
    /// `message.cluster_id` did not match this fleet's cluster identity.
    WrongCluster,
    /// `message.from` named this node itself or invalid node `65,535`.
    FromSelf,
    /// Message body was not a placement gossip tag (`20`, `21`, or `22`).
    NotGossipMessage,
    /// Digest declared a partition count `P` different from this fleet's.
    PartitionCountMismatch,
    /// Payload failed `Digest::decode` or `Entries::decode` validation.
    Malformed(&'static str),
    /// Payload exceeded [`Body::GOSSIP_MAX_PAYLOAD_BYTES`] or digest `answer_limit`.
    Oversized,
    /// Peer exceeded the one-digest-per-`table_interval` answer rate limit.
    RateLimited,
}

/// Result of handling one inbound peer message via
/// [`PlacementGossip::handle_peer_message`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipHandleOutcome {
    /// Partition numbers whose placement slots adopted a higher-ranked entry.
    pub adopted_partitions: Vec<PartitionId>,
    /// Node identifiers whose [`NodeEntry`] slots adopted a higher-ranked entry.
    pub adopted_nodes: Vec<NodeId>,
    /// Partition numbers where a same-epoch differing-member conflict was seen.
    pub conflicts: Vec<PartitionId>,
    /// Follow-up messages to send (push relays, digest diffs, or back-fill diffs).
    pub outbound: Vec<GossipOutbound>,
    /// Rejection reason if the inbound frame was dropped before applying updates.
    pub rejected: Option<GossipDropReason>,
}

// ---------------------------------------------------------------------------
// Admin / CLI placement snapshot structures (`/admin/placement`, `zr-ctl placement`)
// ---------------------------------------------------------------------------

/// Per-replica membership, address, and optional lag summary inside
/// [`PartitionPlacementSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaLagInfo {
    /// Replica node identifier.
    pub node: NodeId,
    /// Replica stint number.
    pub stint: u64,
    /// Client-facing address (`USE_CLIENT`), if present in the record.
    pub client_addr: Option<String>,
    /// Peer-link address (`USE_PEER`), if present in the record.
    pub peer_addr: Option<String>,
    /// Administration listener address (`USE_ADMIN`), if present in the record.
    pub admin_addr: Option<String>,
    /// Batches behind the primary's head, when supplied by admin telemetry.
    pub lag_batches: Option<u64>,
    /// Bytes behind the primary's head, when supplied by admin telemetry.
    pub lag_bytes: Option<u64>,
}

/// Snapshot of one partition's placement slot for inspection and tooling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionPlacementSnapshot {
    /// Partition number.
    pub partition: PartitionId,
    /// Entry correction count.
    pub count: u64,
    /// Committed membership epoch.
    pub epoch: u64,
    /// View in which `primary` was heard, if known.
    pub view: Option<u64>,
    /// Last heard primary node identifier, if known.
    pub primary: Option<NodeId>,
    /// Origin of this slot (`Own`, `Sent`, `Hint`, or `Formation`).
    pub source: Source,
    /// Whether this local node holds a replica of `partition`.
    pub held_locally: bool,
    /// Table version at which this slot last changed.
    pub version: u64,
    /// Members of `partition` in record order with addresses and optional lag.
    pub members: Vec<ReplicaLagInfo>,
}

/// Snapshot of one fleet node's [`NodeEntry`] slot for inspection and tooling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodePlacementSnapshot {
    /// Node identifier.
    pub node: NodeId,
    /// Monotonic mark-change version.
    pub version: u64,
    /// Heartbeat counter propagated by digests.
    pub counter: u64,
    /// Whether the node is draining leadership.
    pub draining: bool,
    /// Whether the node's replicas report caught up.
    pub caught_up: bool,
    /// Whether any partition archive on this node is full or stopped.
    pub archive_full: bool,
    /// Peer node ids this node reports it cannot hear, in ascending order.
    pub unheard: Vec<NodeId>,
    /// Origin of this slot.
    pub source: Source,
}

/// Full point-in-time placement snapshot for `/admin/placement` and
/// `zr-ctl placement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementSnapshot {
    /// Cluster identity from the fleet block / configuration.
    pub cluster_id: u64,
    /// Answering node's identifier.
    pub node_id: NodeId,
    /// Total partition count `P`.
    pub partitions: u32,
    /// Fleet routing seed.
    pub routing_seed: RoutingSeed,
    /// Monotonic placement table version.
    pub table_version: u64,
    /// Per-partition placement entries in ascending partition order.
    pub entries: Vec<PartitionPlacementSnapshot>,
    /// Per-node health/mark entries in ascending node id order.
    pub nodes: Vec<NodePlacementSnapshot>,
}

// ---------------------------------------------------------------------------
// Unheld-partition `NotLeader` TLV refusal helpers
// ---------------------------------------------------------------------------

/// Builds an extended [`RefusalCode::NotLeader`] (code 13) refusal for an
/// unheld `partition` from placement `entry` and optional fallback
/// `known_client_addrs`.
///
/// Populates:
/// * `Refusal::leader` from `entry.leader()`;
/// * `Refusal::partition` = `Some(partition)` (field 2);
/// * `RefusalRoute::address` (field 1) from the leader's `USE_CLIENT` address
///   (falling back to `known_client_addrs`);
/// * `RefusalRoute::epoch` (field 3), `view` (field 4), `members` (field 5,
///   in record order), `own = false` (field 6), and `count` (field 7);
/// * `Refusal::detail` naming the partition, leader address (when known), and
///   all known member addresses so legacy clients without `CAP_NOT_LEADER`
///   receive the member list in code-2 text.
pub fn build_unheld_refusal(
    partition: PartitionId,
    entry: Option<&Entry>,
    known_client_addrs: &BTreeMap<NodeId, String>,
) -> Refusal {
    let Some(entry) = entry else {
        return Refusal::not_leader(
            None,
            format!("partition {partition} is not held on this node"),
        )
        .with_partition(partition);
    };

    let members: Vec<(u16, String)> = entry
        .members()
        .iter()
        .map(|m| {
            let addr = m
                .address(USE_CLIENT)
                .map(str::to_owned)
                .or_else(|| known_client_addrs.get(&m.node()).cloned())
                .unwrap_or_default();
            (m.node(), addr)
        })
        .collect();

    let leader = entry.leader();
    let leader_addr = leader.and_then(|l| {
        members
            .iter()
            .find(|(n, _)| *n == l)
            .map(|(_, a)| a.clone())
            .filter(|a| !a.is_empty())
    });

    let mut detail = format!("partition {partition} is not held on this node");
    if let Some(l) = leader {
        match leader_addr.as_deref() {
            Some(addr) => {
                let _ = write!(detail, "; leader node {l} ({addr})");
            }
            None => {
                let _ = write!(detail, "; leader node {l}");
            }
        }
    }
    if !members.is_empty() {
        detail.push_str("; members: ");
        for (idx, (node, addr)) in members.iter().enumerate() {
            if idx > 0 {
                detail.push_str(", ");
            }
            if addr.is_empty() {
                let _ = write!(detail, "{node}");
            } else {
                let _ = write!(detail, "{node}={addr}");
            }
        }
    }

    let mut route = RefusalRoute::default()
        .with_epoch(entry.epoch())
        .with_members(members)
        .with_own(false)
        .with_count(entry.count());
    if let Some(addr) = leader_addr {
        route = route.with_address(addr);
    }
    if let Some(view) = entry.view() {
        route = route.with_view(view);
    }

    Refusal::not_leader(leader, detail)
        .with_partition(partition)
        .with_route(route)
}

// ---------------------------------------------------------------------------
// Canonical `Entries` wire encoder for bounded `GossipPush` batches
// ---------------------------------------------------------------------------

fn var_len_u64(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

fn encode_entries_batch(entries: &[Entry], nodes: &[NodeEntry]) -> Bytes {
    let mut out = Vec::new();
    // `start = 0`, `cut = None (u32::MAX)`, `spans = []`.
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

/// Splits `entries` and `nodes` into one or more canonical [`Entries`] wire
/// payloads, each bounded by `max_bytes` (`>= MAX_ENTRY + 64`).
fn encode_push_batches(entries: &[Entry], nodes: &[NodeEntry], max_bytes: usize) -> Vec<Bytes> {
    if entries.is_empty() && nodes.is_empty() {
        return Vec::new();
    }
    let cap = max_bytes.clamp(MIN_PUSH_BATCH_BYTES, Body::GOSSIP_MAX_PAYLOAD_BYTES);
    let mut batches = Vec::new();
    let mut cur_entries: Vec<Entry> = Vec::new();
    let mut cur_nodes: Vec<NodeEntry> = Vec::new();
    let mut cur_bytes = ENTRIES_WIRE_HEADER_OVERHEAD;

    for e in entries {
        let cost = var_len_u64(e.bytes().len() as u64) + e.bytes().len();
        if (!cur_entries.is_empty() || !cur_nodes.is_empty()) && cur_bytes + cost > cap {
            batches.push(encode_entries_batch(&cur_entries, &cur_nodes));
            cur_entries.clear();
            cur_nodes.clear();
            cur_bytes = ENTRIES_WIRE_HEADER_OVERHEAD;
        }
        cur_bytes += cost;
        cur_entries.push(e.clone());
    }
    for n in nodes {
        let cost = var_len_u64(n.bytes().len() as u64) + n.bytes().len();
        if (!cur_entries.is_empty() || !cur_nodes.is_empty()) && cur_bytes + cost > cap {
            batches.push(encode_entries_batch(&cur_entries, &cur_nodes));
            cur_entries.clear();
            cur_nodes.clear();
            cur_bytes = ENTRIES_WIRE_HEADER_OVERHEAD;
        }
        cur_bytes += cost;
        cur_nodes.push(n.clone());
    }
    if !cur_entries.is_empty() || !cur_nodes.is_empty() {
        batches.push(encode_entries_batch(&cur_entries, &cur_nodes));
    }
    batches
}

fn node_marks_changed(prev: Option<&NodeEntry>, next: &NodeEntry) -> bool {
    match prev {
        None => {
            next.version() > 0 || next.draining() || next.caught_up() || !next.unheard().is_empty()
        }
        Some(old) => {
            old.version() != next.version()
                || old.draining() != next.draining()
                || old.caught_up() != next.caught_up()
                || old.unheard() != next.unheard()
        }
    }
}

fn dedup_target_peers(peers: &[NodeId], self_node: NodeId, exclude: Option<NodeId>) -> Vec<NodeId> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(peers.len());
    for &p in peers {
        if p == self_node || p == u16::MAX || exclude == Some(p) {
            continue;
        }
        if seen.insert(p) {
            out.push(p);
        }
    }
    out
}

/// `peers`, rising, for a binary search.
fn sorted_peers(peers: &[NodeId]) -> Vec<NodeId> {
    let mut sorted = peers.to_vec();
    sorted.sort_unstable();
    sorted
}

/// How many of `table`'s partition entries name each node as a member.
fn named_members(table: &Table) -> BTreeMap<NodeId, u32> {
    let mut named = BTreeMap::new();
    for p in 0..table.partitions() {
        if let Some(slot) = table.get(p) {
            for member in slot.entry().members() {
                *named.entry(member.node()).or_insert(0) += 1;
            }
        }
    }
    named
}

// ---------------------------------------------------------------------------
// PlacementGossip state machine
// ---------------------------------------------------------------------------

/// Runtime placement gossip coordinator and unheld-partition refusal builder.
///
/// Manages one node's [`Table`], generates bounded [`Body::GossipPush`] and
/// [`Body::GossipDigest`] / [`Body::GossipDiff`] frames, throttles atomic
/// `fleet.hints` persistence, and constructs extended [`RefusalCode::NotLeader`]
/// responses for unheld partitions.
///
/// **Zero-lock held path contract:** held partitions never read or lock
/// `PlacementGossip` on client request handling; only unheld partitions (the
/// refusal failure path) and admin queries consult it.
pub struct PlacementGossip {
    node_id: NodeId,
    cluster_id: u64,
    routing_seed: RoutingSeed,
    table: Table,
    /// How many of the table's partition entries name each node as a member.
    named: BTreeMap<NodeId, u32>,
    held_partitions: BTreeSet<PartitionId>,
    /// Authoritative entries committed locally for partitions this node holds.
    own_entries: BTreeMap<PartitionId, Entry>,
    /// Formation member node IDs per partition, used as secondary sender
    /// authority when available (`from_fleet`).
    formation_members: Vec<Vec<NodeId>>,
    /// Highest disagreeing entry offered to a holder by a non-member (with
    /// count clamped to `<= MAX_REMOTE_COUNT`) so `disagrees_with_own` and
    /// `correct_own_partition` can still heal a poisoned non-holder.
    offered_disagreement: BTreeMap<PartitionId, Entry>,
    cfg: GossipConfig,
    stats: GossipStats,
    digest_resume: BTreeMap<NodeId, u32>,
    awaiting_diff: BTreeSet<NodeId>,
    last_digest_answered_ns: BTreeMap<NodeId, Nanos>,
    digest_rr_cursor: usize,
    last_saved_version: u64,
    last_hint_flush_ns: Option<Nanos>,
    /// The highest version of an entry for this node a peer sent that ranked
    /// above the entry this node held for itself.
    own_version_offered: u64,
}

impl PlacementGossip {
    /// Seeds a [`PlacementGossip`] instance at node startup from `fleet`,
    /// optional on-disk `fleet.hints` in `hints_dir`, and the node's own
    /// committed partition records (`Own > Hint > Formation`).
    ///
    /// Works identically when `own_records` is empty (a fleet-formatted node
    /// holding zero partitions).
    pub fn from_fleet(
        node_id: NodeId,
        fleet: &FleetBlock,
        own_records: impl IntoIterator<Item = Entry>,
        hints_dir: Option<&dyn Dir>,
        hint_stats: Option<&FleetHintStats>,
        cfg: GossipConfig,
    ) -> Result<PlacementGossip, FleetError> {
        if node_id == u16::MAX {
            return Err(FleetError::Invalid("node_id 65535 is reserved"));
        }
        fleet.validate()?;
        let own_vec: Vec<Entry> = own_records.into_iter().collect();
        let held_partitions: BTreeSet<PartitionId> = own_vec.iter().map(Entry::partition).collect();
        let mut own_entries: BTreeMap<PartitionId, Entry> = BTreeMap::new();
        for entry in &own_vec {
            let p = entry.partition();
            match own_entries.get(&p) {
                Some(prev) if prev >= entry => {}
                _ => {
                    own_entries.insert(p, entry.clone());
                }
            }
        }
        let formation_members: Vec<Vec<NodeId>> = fleet
            .formation
            .iter()
            .map(|members| members.iter().map(|m| m.node_id).collect())
            .collect();
        let mut stats = GossipStats::default();
        let raw_hints = hints_dir
            .and_then(|dir| load_fleet_hints(dir, fleet.cluster_id, fleet.partitions, hint_stats));
        let hints = raw_hints.map(|hint_table| {
            let Ok(mut clean) = Table::new(hint_table.partitions()) else {
                return hint_table;
            };
            for p in 0..hint_table.partitions() {
                if let Some(slot) = hint_table.get(p) {
                    if slot.entry().count() > MAX_REMOTE_COUNT {
                        stats.entries_dropped_count_limit =
                            stats.entries_dropped_count_limit.saturating_add(1);
                    } else {
                        let _ = clean.merge(slot.entry().clone(), Source::Hint);
                    }
                }
            }
            for node_slot in hint_table.nodes() {
                let _ = clean.merge_node(node_slot.entry().clone(), Source::Hint);
            }
            clean
        });
        let table = seed_placement_table(fleet, own_vec, hints.as_ref())?;
        let last_saved_version = match hints.as_ref() {
            Some(h) if h.digest(0) == table.digest(0) => table.version(),
            _ => 0,
        };
        Ok(PlacementGossip {
            node_id,
            cluster_id: fleet.cluster_id,
            routing_seed: fleet.routing_seed,
            named: named_members(&table),
            table,
            held_partitions,
            own_entries,
            formation_members,
            offered_disagreement: BTreeMap::new(),
            cfg,
            stats,
            own_version_offered: 0,
            digest_resume: BTreeMap::new(),
            awaiting_diff: BTreeSet::new(),
            last_digest_answered_ns: BTreeMap::new(),
            digest_rr_cursor: 0,
            last_saved_version,
            last_hint_flush_ns: None,
        })
    }

    /// Creates a [`PlacementGossip`] instance around an already-seeded [`Table`].
    ///
    /// Rejects reserved `node_id == 65,535` (`u16::MAX`).
    pub fn new(
        node_id: NodeId,
        cluster_id: u64,
        routing_seed: RoutingSeed,
        table: Table,
        cfg: GossipConfig,
    ) -> Result<PlacementGossip, PlacementError> {
        if node_id == u16::MAX {
            return Err(PlacementError::Invalid("node_id 65535 is reserved"));
        }
        Ok(PlacementGossip {
            node_id,
            cluster_id,
            routing_seed,
            named: named_members(&table),
            table,
            held_partitions: BTreeSet::new(),
            own_entries: BTreeMap::new(),
            formation_members: Vec::new(),
            offered_disagreement: BTreeMap::new(),
            cfg,
            stats: GossipStats::default(),
            own_version_offered: 0,
            digest_resume: BTreeMap::new(),
            awaiting_diff: BTreeSet::new(),
            last_digest_answered_ns: BTreeMap::new(),
            digest_rr_cursor: 0,
            last_saved_version: 0,
            last_hint_flush_ns: None,
        })
    }

    /// Local node identifier.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Fleet cluster identifier.
    pub fn cluster_id(&self) -> u64 {
        self.cluster_id
    }

    /// Fleet partition count `P`.
    pub fn partitions(&self) -> u32 {
        self.table.partitions()
    }

    /// Fleet routing seed.
    pub fn routing_seed(&self) -> RoutingSeed {
        self.routing_seed
    }

    /// Read-only access to the underlying placement [`Table`].
    pub fn table(&self) -> &Table {
        &self.table
    }

    /// Active gossip configuration.
    pub fn config(&self) -> GossipConfig {
        self.cfg
    }

    /// Cumulative gossip and conflict statistics.
    pub fn stats(&self) -> GossipStats {
        self.stats
    }

    /// Replaces the set of partitions currently held locally on this node.
    pub fn set_held_partitions(&mut self, held: BTreeSet<PartitionId>) {
        self.own_entries.retain(|p, _| held.contains(p));
        self.offered_disagreement.retain(|p, _| held.contains(p));
        self.held_partitions = held;
    }

    /// Returns whether `partition` is currently held locally on this node.
    pub fn is_held(&self, partition: PartitionId) -> bool {
        self.held_partitions.contains(&partition)
    }

    /// Set of partition numbers currently held locally on this node.
    pub fn held_partitions(&self) -> &BTreeSet<PartitionId> {
        &self.held_partitions
    }

    /// Whether the placement table has adopted newer entries since the last
    /// persisted `fleet.hints` flush.
    pub fn is_dirty(&self) -> bool {
        self.table.version() > self.last_saved_version
    }

    /// Whether `own`'s partition slot (or a bounded disagreement offered to
    /// this holder by a non-member) disagrees with `own` (arms a primary's
    /// confirmation check).
    pub fn disagrees_with_own(&self, own: &Entry) -> bool {
        self.disagreement_hash(own).is_some()
    }

    /// Returns the hash of the highest-ranked disagreeing entry for `own`'s
    /// partition across the placement table and any bounded offered
    /// disagreement, or `None` when neither disagrees with `own`.
    pub fn disagreement_hash(&self, own: &Entry) -> Option<u64> {
        let p = own.partition();
        let in_table = self
            .table
            .get(p)
            .map(Slot::entry)
            .filter(|e| e.disagrees(own));
        let offered = self
            .offered_disagreement
            .get(&p)
            .filter(|e| e.disagrees(own));
        match (in_table, offered) {
            (Some(a), Some(b)) => Some(if b > a { b.hash() } else { a.hash() }),
            (Some(a), None) => Some(a.hash()),
            (None, Some(b)) => Some(b.hash()),
            (None, None) => None,
        }
    }

    /// Returns held partitions that currently have an active bounded offered
    /// disagreement recorded.
    #[doc(hidden)]
    pub fn offered_disagreement_partitions(&self) -> Vec<PartitionId> {
        self.offered_disagreement
            .keys()
            .copied()
            .filter(|p| self.held_partitions.contains(p))
            .collect()
    }

    /// Simulation helper merging `entry` into the placement table without
    /// altering `own_entries`, returning push messages when adopted.
    #[doc(hidden)]
    pub fn sim_plant_entry(
        &mut self,
        entry: Entry,
        peers: &[NodeId],
    ) -> Result<(Merged, Vec<GossipOutbound>), PlacementError> {
        let merged = self.change_slot(entry.partition(), |table| {
            table.merge(entry.clone(), Source::Sent)
        })?;
        self.record_merged(merged);
        let outbound = if merged == Merged::Adopted {
            self.make_push_messages(std::slice::from_ref(&entry), &[], peers, None)
        } else {
            Vec::new()
        };
        Ok((merged, outbound))
    }

    /// Simulation helper replacing the underlying placement table and
    /// rebuilding the named-member index.
    #[doc(hidden)]
    pub fn sim_replace_table(&mut self, table: Table) {
        self.named = named_members(&table);
        self.table = table;
    }

    /// Selects a deterministic feeder peer for an empty node (holding zero
    /// partitions) by lowest rendezvous hash of `(cluster_id, self.node_id, candidate)`
    /// among non-self candidates that currently hold at least one partition in
    /// this node's table.
    pub fn pick_feeder(&self, candidates: &[NodeId]) -> Option<NodeId> {
        let mut holders = BTreeSet::new();
        for p in 0..self.table.partitions() {
            if let Some(slot) = self.table.get(p) {
                for m in slot.entry().members() {
                    holders.insert(m.node());
                }
            }
        }
        let mut best: Option<(u64, NodeId)> = None;
        for &cand in candidates {
            if cand == self.node_id || cand == u16::MAX || !holders.contains(&cand) {
                continue;
            }
            let mut key = [0u8; 12];
            key[0..8].copy_from_slice(&self.cluster_id.to_le_bytes());
            key[8..10].copy_from_slice(&self.node_id.to_le_bytes());
            key[10..12].copy_from_slice(&cand.to_le_bytes());
            let rank = fnv1a64(&key);
            if best.is_none_or(|(b_rank, b_node)| (rank, cand) < (b_rank, b_node)) {
                best = Some((rank, cand));
            }
        }
        best.map(|(_, node)| node)
    }

    // -----------------------------------------------------------------------
    // Hint persistence (`fleet.hints`, zero retries)
    // -----------------------------------------------------------------------

    /// Atomically persists `fleet.hints` into `dir` when the table is dirty and
    /// at least `cfg.hint_flush_interval_ns` has elapsed since the previous
    /// flush.
    ///
    /// Returns `Ok(true)` when a flush was written, `Ok(false)` when skipped
    /// (clean or throttled), and propagates I/O errors immediately with zero
    /// retries.
    pub fn flush_hints(&mut self, dir: &dyn Dir, now_ns: Nanos) -> Result<bool, FleetError> {
        if !self.is_dirty() {
            return Ok(false);
        }
        if let Some(last) = self.last_hint_flush_ns
            && now_ns.saturating_sub(last) < self.cfg.hint_flush_interval_ns
        {
            return Ok(false);
        }
        self.flush_hints_now(dir, now_ns)
    }

    /// Atomically persists `fleet.hints` into `dir` immediately whenever the
    /// table is dirty, bypassing the throttle interval (for clean shutdown or
    /// tests). Never retries a failed write or sync.
    pub fn flush_hints_now(&mut self, dir: &dyn Dir, now_ns: Nanos) -> Result<bool, FleetError> {
        if !self.is_dirty() {
            return Ok(false);
        }
        match save_fleet_hints(dir, self.cluster_id, &self.table) {
            Ok(()) => {
                self.last_saved_version = self.table.version();
                self.last_hint_flush_ns = Some(now_ns);
                self.stats.hint_saves = self.stats.hint_saves.saturating_add(1);
                Ok(true)
            }
            Err(err) => {
                self.stats.hint_save_errors = self.stats.hint_save_errors.saturating_add(1);
                Err(err)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Learning from own partitions & primary corrections
    // -----------------------------------------------------------------------

    /// Merges a locally committed partition `entry` at [`Source::Own`] (via
    /// [`Table::write_own`], inheriting any raised correction count when
    /// `(epoch, view)` is at least the slot's) and returns bounded
    /// [`Body::GossipPush`] messages for `peers` whenever the slot rose.
    pub fn note_own_partition(
        &mut self,
        entry: Entry,
        peers: &[NodeId],
    ) -> Result<(Merged, Vec<GossipOutbound>), PlacementError> {
        let partition = entry.partition();
        let merged = self.change_slot(partition, |table| table.write_own(entry.clone()))?;
        let stored_own = match self.table.get(partition) {
            Some(slot) if !slot.entry().other_contents(&entry) => slot.entry().clone(),
            _ => entry,
        };
        if let Some(off) = self.offered_disagreement.get(&partition)
            && !off.disagrees(&stored_own)
        {
            self.offered_disagreement.remove(&partition);
        }
        self.own_entries.insert(partition, stored_own);
        self.held_partitions.insert(partition);
        self.record_merged(merged);
        let outbound = if merged == Merged::Adopted {
            if let Some(slot) = self.table.get(partition) {
                let stored = slot.entry().clone();
                self.make_push_messages(&[stored], &[], peers, None)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        Ok((merged, outbound))
    }

    /// Applies a confirmed primary correction for `entry` via [`Table::correct`]
    /// (raising `count = slot.count + 1` when the slot disagrees, or above any
    /// bounded non-member disagreement recorded on this holder) and returns
    /// bounded [`Body::GossipPush`] messages for `peers` when adopted.
    pub fn correct_own_partition(
        &mut self,
        entry: Entry,
        peers: &[NodeId],
    ) -> Result<(Merged, Vec<GossipOutbound>), PlacementError> {
        let partition = entry.partition();
        let offered = self.offered_disagreement.get(&partition).cloned();
        let merged = self.change_slot(partition, |table| {
            if let Some(off) = offered
                && off.disagrees(&entry)
            {
                let base_count = match table.get(partition) {
                    Some(slot) if slot.entry().disagrees(&entry) => {
                        slot.entry().count().max(off.count())
                    }
                    _ => off.count(),
                };
                match base_count.checked_add(1) {
                    Some(count) => table.write_own(entry.with_count(count)),
                    None => Ok(Merged::AtLimit),
                }
            } else {
                table.correct(entry.clone())
            }
        })?;
        self.offered_disagreement.remove(&partition);
        let stored_own = match self.table.get(partition) {
            Some(slot) if !slot.entry().other_contents(&entry) => slot.entry().clone(),
            _ => entry,
        };
        self.own_entries.insert(partition, stored_own);
        self.held_partitions.insert(partition);
        self.record_merged(merged);
        let outbound = if merged == Merged::Adopted {
            if let Some(slot) = self.table.get(partition) {
                let stored = slot.entry().clone();
                self.make_push_messages(&[stored], &[], peers, None)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        Ok((merged, outbound))
    }

    /// Merges a local [`NodeEntry`] at [`Source::Own`].
    ///
    /// Emits [`Body::GossipPush`] to `peers` only when adopted AND
    /// `push_on_mark_change` is `true` AND the node's marks (`draining`,
    /// `caught_up`, `unheard`) actually changed; pure heartbeat counter
    /// increments stay digest-only.
    pub fn note_own_node(
        &mut self,
        entry: NodeEntry,
        push_on_mark_change: bool,
        peers: &[NodeId],
    ) -> (Merged, Vec<GossipOutbound>) {
        let marks_changed =
            node_marks_changed(self.table.node(entry.node()).map(NodeSlot::entry), &entry);
        let merged = self.table.merge_node(entry.clone(), Source::Own);
        self.record_merged(merged);
        let outbound = if merged == Merged::Adopted && push_on_mark_change && marks_changed {
            self.make_push_messages(&[], &[entry], peers, None)
        } else {
            Vec::new()
        };
        (merged, outbound)
    }

    /// The highest version of an entry for this node that a peer has sent
    /// ranked above the one this node holds for itself, or `0`, within a
    /// bound.
    ///
    /// A node's entry is taken only from that node (see
    /// [`GossipStats::nodes_dropped_not_owner`]), so after a restart its
    /// peers may hold an entry for it at a version above the one it starts
    /// at. The node publishes its next entry at a version above this one, so
    /// that its peers take it.
    ///
    /// Nothing ties an offered entry to this node, so an offer raises it to
    /// at most `2^32` above the version of the entry this node holds for
    /// itself, and never above `u64::MAX - 2^32`: the version this node
    /// publishes at rises by at most about `2^32` for each entry it
    /// publishes, and it always keeps `2^32` versions to publish its own
    /// changes at. A peer that held a version further above, after a
    /// restart, takes this node's entry once the versions it publishes have
    /// passed it.
    pub const fn own_version_offered(&self) -> u64 {
        self.own_version_offered
    }

    // -----------------------------------------------------------------------
    // Periodic & link-up digest repair and inbound peer gossip dispatch
    // -----------------------------------------------------------------------

    /// Builds one [`Body::GossipDigest`] addressed to `peer`, resuming at the
    /// last cut point received from `peer` (or `0` if none).
    pub fn build_digest(&mut self, peer: NodeId) -> GossipOutbound {
        let resume = self.digest_resume.get(&peer).copied().unwrap_or(0);
        let digest = self.table.digest(resume).encode();
        self.awaiting_diff.insert(peer);
        self.stats.digests_sent = self.stats.digests_sent.saturating_add(1);
        GossipOutbound {
            to: peer,
            message: self.wrap_message(Body::GossipDigest {
                partitions: self.table.partitions(),
                digest: Bytes::from(digest),
            }),
        }
    }

    /// Resets `peer`'s digest resume point to `0` and emits an immediate
    /// link-up [`Body::GossipDigest`].
    pub fn on_link_up(&mut self, peer: NodeId) -> GossipOutbound {
        self.digest_resume.insert(peer, 0);
        self.build_digest(peer)
    }

    /// Selects the next peer in round-robin order from `peers` (skipping self
    /// and `u16::MAX`) and emits one periodic [`Body::GossipDigest`].
    pub fn next_digest_peer(&mut self, peers: &[NodeId]) -> Option<GossipOutbound> {
        let targets = dedup_target_peers(peers, self.node_id, None);
        if targets.is_empty() {
            return None;
        }
        let idx = self.digest_rr_cursor % targets.len();
        self.digest_rr_cursor = idx.wrapping_add(1);
        Some(self.build_digest(targets[idx]))
    }

    /// Processes one inbound peer gossip message (`GossipPush`, `GossipDigest`,
    /// or `GossipDiff`), updating the placement table at [`Source::Sent`] and
    /// returning any push relays or diff replies.
    ///
    /// Rejects cross-cluster, self-originated, rate-limited, oversized, or
    /// malformed payloads cleanly without panicking.
    ///
    /// `peers` are the peers this node has links to. Relays go to them, and
    /// a node's entry is merged only for one of them, for this node or for
    /// a member that a partition's entry names, up to
    /// [`GossipConfig::max_nodes`] nodes; any other is dropped and counted.
    pub fn handle_peer_message(
        &mut self,
        msg: &Message,
        now_ns: Nanos,
        peers: &[NodeId],
    ) -> GossipHandleOutcome {
        let mut outcome = GossipHandleOutcome::default();
        if msg.cluster_id != self.cluster_id {
            self.stats.dropped_wrong_cluster = self.stats.dropped_wrong_cluster.saturating_add(1);
            outcome.rejected = Some(GossipDropReason::WrongCluster);
            return outcome;
        }
        if msg.from == self.node_id || msg.from == u16::MAX {
            self.stats.dropped_self = self.stats.dropped_self.saturating_add(1);
            outcome.rejected = Some(GossipDropReason::FromSelf);
            return outcome;
        }

        match &msg.body {
            Body::GossipPush { payload } => {
                self.handle_push(msg.from, payload, peers, &mut outcome);
            }
            Body::GossipDigest { partitions, digest } => {
                self.handle_digest(msg.from, *partitions, digest, now_ns, &mut outcome);
            }
            Body::GossipDiff { payload } => {
                self.handle_diff(msg.from, payload, peers, &mut outcome);
            }
            _ => {
                outcome.rejected = Some(GossipDropReason::NotGossipMessage);
            }
        }
        outcome
    }

    fn handle_push(
        &mut self,
        from: NodeId,
        payload: &Bytes,
        peers: &[NodeId],
        outcome: &mut GossipHandleOutcome,
    ) {
        if payload.len() > Body::GOSSIP_MAX_PAYLOAD_BYTES {
            self.stats.dropped_oversized = self.stats.dropped_oversized.saturating_add(1);
            outcome.rejected = Some(GossipDropReason::Oversized);
            return;
        }
        let batch = match Entries::decode(payload) {
            Ok(b) => b,
            Err(err) => {
                self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
                outcome.rejected = Some(GossipDropReason::Malformed(placement_err_msg(&err)));
                return;
            }
        };
        self.stats.pushes_received = self.stats.pushes_received.saturating_add(1);
        let (relay_entries, relay_nodes) = self.apply_remote_entries(from, &batch, peers, outcome);
        if !relay_entries.is_empty() || !relay_nodes.is_empty() {
            outcome.outbound.extend(self.make_push_messages(
                &relay_entries,
                &relay_nodes,
                peers,
                Some(from),
            ));
        }
    }

    fn handle_digest(
        &mut self,
        from: NodeId,
        partitions: u32,
        digest_bytes: &Bytes,
        now_ns: Nanos,
        outcome: &mut GossipHandleOutcome,
    ) {
        if partitions != self.table.partitions() {
            self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
            outcome.rejected = Some(GossipDropReason::PartitionCountMismatch);
            return;
        }
        if digest_bytes.len() > Body::GOSSIP_MAX_PAYLOAD_BYTES {
            self.stats.dropped_oversized = self.stats.dropped_oversized.saturating_add(1);
            outcome.rejected = Some(GossipDropReason::Oversized);
            return;
        }
        if let Some(&prev_ns) = self.last_digest_answered_ns.get(&from)
            && self.cfg.table_interval_ns > 0
            && now_ns.saturating_sub(prev_ns) < self.cfg.table_interval_ns
        {
            self.stats.digests_rate_limited = self.stats.digests_rate_limited.saturating_add(1);
            outcome.rejected = Some(GossipDropReason::RateLimited);
            return;
        }
        let digest = match Digest::decode(digest_bytes, partitions) {
            Ok(d) => d,
            Err(err) => {
                self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
                outcome.rejected = Some(GossipDropReason::Malformed(placement_err_msg(&err)));
                return;
            }
        };
        self.stats.digests_received = self.stats.digests_received.saturating_add(1);
        self.last_digest_answered_ns.insert(from, now_ns);

        let answer = self.table.answer(&digest);
        if answer.spans().is_empty()
            && answer.entries().is_empty()
            && answer.nodes().is_empty()
            && answer.cut().is_none()
        {
            return;
        }
        let encoded = answer.encode();
        if encoded.len() > Body::GOSSIP_MAX_PAYLOAD_BYTES {
            self.stats.dropped_oversized = self.stats.dropped_oversized.saturating_add(1);
            return;
        }
        self.stats.diffs_sent = self.stats.diffs_sent.saturating_add(1);
        outcome.outbound.push(GossipOutbound {
            to: from,
            message: self.wrap_message(Body::GossipDiff {
                payload: Bytes::from(encoded),
            }),
        });
    }

    fn handle_diff(
        &mut self,
        from: NodeId,
        payload: &Bytes,
        peers: &[NodeId],
        outcome: &mut GossipHandleOutcome,
    ) {
        let max_diff = answer_limit(self.table.partitions()).min(Body::GOSSIP_MAX_PAYLOAD_BYTES);
        if payload.len() > max_diff {
            self.stats.dropped_oversized = self.stats.dropped_oversized.saturating_add(1);
            outcome.rejected = Some(GossipDropReason::Oversized);
            return;
        }
        let diff = match Entries::decode(payload) {
            Ok(d) => d,
            Err(err) => {
                self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
                outcome.rejected = Some(GossipDropReason::Malformed(placement_err_msg(&err)));
                return;
            }
        };
        self.stats.diffs_received = self.stats.diffs_received.saturating_add(1);

        // Only compute a back-fill reply and advance `digest_resume` when this
        // span-carrying diff answers an outstanding `GossipDigest` sent to
        // `from`. Unsolicited span-carrying diffs still merge any higher-ranked
        // entries they carry, but cannot hijack `digest_resume` or trigger
        // unthrottled `Table::back` replies.
        let solicited = !diff.spans().is_empty() && self.awaiting_diff.remove(&from);
        let back = if solicited {
            Some(self.table.back(&diff))
        } else {
            None
        };
        if solicited {
            self.digest_resume.insert(from, diff.cut().unwrap_or(0));
        }

        let (relay_entries, relay_nodes) = self.apply_remote_entries(from, &diff, peers, outcome);

        if let Some(back) = back
            && (!back.entries().is_empty() || !back.nodes().is_empty())
        {
            let encoded = back.encode();
            if encoded.len() <= max_diff {
                self.stats.diffs_sent = self.stats.diffs_sent.saturating_add(1);
                outcome.outbound.push(GossipOutbound {
                    to: from,
                    message: self.wrap_message(Body::GossipDiff {
                        payload: Bytes::from(encoded),
                    }),
                });
            }
        }
        if !relay_entries.is_empty() || !relay_nodes.is_empty() {
            outcome.outbound.extend(self.make_push_messages(
                &relay_entries,
                &relay_nodes,
                peers,
                Some(from),
            ));
        }
    }

    /// Merges what peer `from` sent. Partition entries enforce remote count
    /// headroom (`< u64::MAX`, and `<= MAX_REMOTE_COUNT` except for a single
    /// `+1` correction step from an existing/formation member) and sender
    /// membership authority on holders and non-holders directly linked to every
    /// member of the existing entry. A node's entry is merged only if the node
    /// is one the table keeps (see [`Self::keeps_node`]), only if it is not
    /// this node's own entry and, for a link peer, only if that peer sent it,
    /// and, for a node without an entry yet, only below
    /// [`GossipConfig::max_nodes`]; any other is dropped and counted, and so is
    /// not sent on.
    fn apply_remote_entries(
        &mut self,
        from: NodeId,
        batch: &Entries,
        peers: &[NodeId],
        outcome: &mut GossipHandleOutcome,
    ) -> (Vec<Entry>, Vec<NodeEntry>) {
        let mut adopted_parts = BTreeSet::new();
        let mut adopted_nodes = BTreeSet::new();
        let mut relay_node_ids = BTreeSet::new();
        let linked = sorted_peers(if batch.entries().is_empty() && batch.nodes().is_empty() {
            &[]
        } else {
            peers
        });

        for entry in batch.entries() {
            let p = entry.partition();
            if entry.count() == u64::MAX {
                self.stats.entries_dropped_count_limit =
                    self.stats.entries_dropped_count_limit.saturating_add(1);
                continue;
            }
            if let Some(own) = self.own_entries.get(&p).cloned()
                && !own.is_member(from)
            {
                self.stats.entries_dropped_not_member =
                    self.stats.entries_dropped_not_member.saturating_add(1);
                if let Some(bounded) = self.record_offered_disagreement(p, &own, entry)
                    && own.leader() != Some(self.node_id)
                {
                    let pushes =
                        self.make_targeted_entry_push(&bounded, own.members(), &linked, from);
                    outcome.outbound.extend(pushes);
                }
                continue;
            }
            let existing = self.table.get(p);
            if entry.count() > MAX_REMOTE_COUNT {
                let allowed_correction = existing.is_some_and(|ex| {
                    entry.count() < u64::MAX
                        && entry.count() == ex.entry().count().saturating_add(1)
                        && self.is_entry_or_formation_member(p, from, ex.entry())
                });
                if !allowed_correction {
                    self.stats.entries_dropped_count_limit =
                        self.stats.entries_dropped_count_limit.saturating_add(1);
                    continue;
                }
            }
            if !self.own_entries.contains_key(&p)
                && let Some(ex) = existing
                && entry.count() > ex.entry().count()
                && self.all_members_linked(ex.entry(), &linked)
                && !self.is_entry_or_formation_member(p, from, ex.entry())
            {
                self.stats.entries_dropped_not_member =
                    self.stats.entries_dropped_not_member.saturating_add(1);
                let ex_entry = ex.entry().clone();
                if let Some(bounded) = self.record_offered_disagreement(p, &ex_entry, entry) {
                    let pushes =
                        self.make_targeted_entry_push(&bounded, ex_entry.members(), &linked, from);
                    outcome.outbound.extend(pushes);
                }
                continue;
            }
            if let Some(existing) = existing
                && existing.entry().epoch() == entry.epoch()
                && existing.entry().members() != entry.members()
            {
                self.stats.conflicts = self.stats.conflicts.saturating_add(1);
                outcome.conflicts.push(p);
            }
            match self.change_slot(p, |table| table.merge(entry.clone(), Source::Sent)) {
                Ok(merged) => {
                    self.record_merged(merged);
                    if merged == Merged::Adopted {
                        if let Some(slot) = self.table.get(p)
                            && let Some(off) = self.offered_disagreement.get(&p)
                            && !off.disagrees(slot.entry())
                        {
                            self.offered_disagreement.remove(&p);
                        }
                        adopted_parts.insert(p);
                    }
                }
                Err(_) => {
                    // Out-of-range partition inside a batch is counted and skipped.
                    self.stats.dropped_malformed = self.stats.dropped_malformed.saturating_add(1);
                }
            }
        }

        // The partitions' entries are merged first, so a node that one of
        // this batch's entries names for the first time is kept.
        let max_nodes = self.cfg.max_nodes.max(1);
        for node_entry in batch.nodes() {
            let node = node_entry.node();
            if !self.keeps_node(node, &linked) {
                self.stats.nodes_dropped_unknown =
                    self.stats.nodes_dropped_unknown.saturating_add(1);
                continue;
            }
            // A node writes its own entry. This node's own entry is never
            // taken from a peer, and a link peer's only from that peer, which
            // sends it on its own link; a relay may still carry the entry of
            // a member this node has no link to, ranked as before.
            let owned_elsewhere =
                node == self.node_id || (node != from && linked.binary_search(&node).is_ok());
            if owned_elsewhere {
                // Counted only where it would have changed the marks: a
                // higher version, or, for this node's own entry, any higher
                // rank, which the node must publish past. A later heartbeat
                // count of a link peer, which peers that share it pass on,
                // counts as kept.
                let held = self.table.node(node).map(NodeSlot::entry);
                let counted = if node == self.node_id {
                    held.is_none_or(|held| node_entry > held)
                } else {
                    held.is_none_or(|held| node_entry.version() > held.version())
                };
                if counted {
                    self.stats.nodes_dropped_not_owner =
                        self.stats.nodes_dropped_not_owner.saturating_add(1);
                    if node == self.node_id {
                        // Within a window above the version held, and never
                        // in the last window below the highest.
                        let held_version = held.map_or(0, NodeEntry::version);
                        let ceiling = held_version
                            .saturating_add(OWN_VERSION_WINDOW)
                            .min(u64::MAX - OWN_VERSION_WINDOW);
                        let offered = node_entry.version().min(ceiling);
                        self.own_version_offered = self.own_version_offered.max(offered);
                    }
                } else {
                    self.record_merged(Merged::Kept);
                }
                continue;
            }
            if self.table.node(node).is_none() && self.table.node_count() >= max_nodes {
                self.stats.nodes_dropped_at_limit =
                    self.stats.nodes_dropped_at_limit.saturating_add(1);
                continue;
            }
            let marks_changed = node_marks_changed(
                self.table.node(node_entry.node()).map(NodeSlot::entry),
                node_entry,
            );
            let merged = self.table.merge_node(node_entry.clone(), Source::Sent);
            self.record_merged(merged);
            if merged == Merged::Adopted {
                adopted_nodes.insert(node_entry.node());
                if marks_changed {
                    relay_node_ids.insert(node_entry.node());
                }
            }
        }

        let mut relay_entries = Vec::with_capacity(adopted_parts.len());
        for p in adopted_parts {
            outcome.adopted_partitions.push(p);
            if let Some(slot) = self.table.get(p) {
                relay_entries.push(slot.entry().clone());
            }
        }

        let mut relay_nodes = Vec::with_capacity(relay_node_ids.len());
        for n in adopted_nodes {
            outcome.adopted_nodes.push(n);
            if relay_node_ids.contains(&n)
                && let Some(slot) = self.table.node(n)
            {
                relay_nodes.push(slot.entry().clone());
            }
        }

        (relay_entries, relay_nodes)
    }

    /// Whether `node` belongs to `entry`'s members or the fleet formation
    /// member list recorded for partition `p`.
    fn is_entry_or_formation_member(&self, p: PartitionId, node: NodeId, entry: &Entry) -> bool {
        entry.is_member(node)
            || self
                .formation_members
                .get(p as usize)
                .is_some_and(|members| members.contains(&node))
    }

    /// Whether every member of `entry` is either this node itself or directly
    /// present in sorted link peers `linked`.
    fn all_members_linked(&self, entry: &Entry, linked: &[NodeId]) -> bool {
        !linked.is_empty()
            && entry
                .members()
                .iter()
                .all(|m| m.node() == self.node_id || linked.binary_search(&m.node()).is_ok())
    }

    /// Records a bounded disagreement offered by a non-member so
    /// `disagrees_with_own` and `correct_own_partition` can still outrank a
    /// poisoned non-holder without adopting the entry into `self.table` or
    /// exhausting correction count headroom.
    ///
    /// Returns `Some(bounded)` only when the clamped entry strictly raises
    /// `self.offered_disagreement.get(&p)`.
    fn record_offered_disagreement(
        &mut self,
        p: PartitionId,
        own: &Entry,
        entry: &Entry,
    ) -> Option<Entry> {
        if !entry.disagrees(own) {
            return None;
        }
        let bounded = if entry.count() > MAX_REMOTE_COUNT {
            entry.with_count(MAX_REMOTE_COUNT)
        } else {
            entry.clone()
        };
        if !bounded.disagrees(own) {
            return None;
        }
        match self.offered_disagreement.get(&p) {
            Some(prev) if prev >= &bounded => None,
            _ => {
                self.offered_disagreement.insert(p, bounded.clone());
                Some(bounded)
            }
        }
    }

    fn make_targeted_entry_push(
        &mut self,
        entry: &Entry,
        members: &[zr_core::placement::Member],
        linked: &[NodeId],
        exclude: NodeId,
    ) -> Vec<GossipOutbound> {
        let mut targets = Vec::new();
        for m in members {
            let to = m.node();
            if to != self.node_id && to != exclude && linked.binary_search(&to).is_ok() {
                targets.push(to);
            }
        }
        if targets.is_empty() {
            return Vec::new();
        }
        self.make_push_messages(std::slice::from_ref(entry), &[], &targets, None)
    }

    /// Whether the table keeps an entry for `node`: this node, a peer this
    /// node has a link to (`linked`, sorted), or a member that one of the
    /// table's partition entries names.
    fn keeps_node(&self, node: NodeId, linked: &[NodeId]) -> bool {
        node == self.node_id
            || self.named.contains_key(&node)
            || linked.binary_search(&node).is_ok()
    }

    /// Makes one change to partition `partition`'s slot, and keeps the count
    /// of the members the partitions' entries name in step with it.
    fn change_slot(
        &mut self,
        partition: PartitionId,
        change: impl FnOnce(&mut Table) -> Result<Merged, PlacementError>,
    ) -> Result<Merged, PlacementError> {
        let mut before = [0; MAX_MEMBERS];
        let mut held = 0;
        if let Some(slot) = self.table.get(partition) {
            for member in slot.entry().members().iter().take(MAX_MEMBERS) {
                before[held] = member.node();
                held += 1;
            }
        }
        let merged = change(&mut self.table)?;
        if merged != Merged::Adopted {
            return Ok(merged);
        }
        if let Some(slot) = self.table.get(partition) {
            for member in slot.entry().members().iter().take(MAX_MEMBERS) {
                *self.named.entry(member.node()).or_insert(0) += 1;
            }
        }
        for node in &before[..held] {
            if let Some(count) = self.named.get_mut(node) {
                *count -= 1;
                if *count == 0 {
                    self.named.remove(node);
                }
            }
        }
        Ok(merged)
    }

    /// Drops the entry of every node the table no longer keeps: a node that
    /// is neither this node, nor one of `peers` (the peers this node has
    /// links to), nor a member that a partition's entry names. Returns how
    /// many it dropped, and counts them in [`GossipStats::nodes_pruned`].
    ///
    /// A node's entry is merged only while the node is in that set, and a
    /// node leaves it when its link goes and the last partition entry that
    /// named it is replaced. The runtime calls this once per `table_interval`.
    pub fn prune_nodes(&mut self, peers: &[NodeId]) -> usize {
        let linked = sorted_peers(peers);
        let (me, named) = (self.node_id, &self.named);
        let dropped = self.table.retain_nodes(|node| {
            node == me || named.contains_key(&node) || linked.binary_search(&node).is_ok()
        });
        self.stats.nodes_pruned = self.stats.nodes_pruned.saturating_add(dropped as u64);
        dropped
    }

    fn record_merged(&mut self, merged: Merged) {
        match merged {
            Merged::Adopted => {
                self.stats.entries_adopted = self.stats.entries_adopted.saturating_add(1);
            }
            Merged::Kept => {
                self.stats.entries_kept = self.stats.entries_kept.saturating_add(1);
            }
            Merged::Raised => {
                self.stats.entries_raised = self.stats.entries_raised.saturating_add(1);
            }
            Merged::AtLimit => {
                self.stats.entries_at_limit = self.stats.entries_at_limit.saturating_add(1);
            }
            _ => {}
        }
    }

    fn make_push_messages(
        &mut self,
        entries: &[Entry],
        nodes: &[NodeEntry],
        peers: &[NodeId],
        exclude: Option<NodeId>,
    ) -> Vec<GossipOutbound> {
        let targets = dedup_target_peers(peers, self.node_id, exclude);
        if targets.is_empty() {
            return Vec::new();
        }
        let payloads = encode_push_batches(entries, nodes, self.cfg.effective_push_cap());
        let mut out = Vec::with_capacity(targets.len().saturating_mul(payloads.len()));
        for payload in payloads {
            for &peer in &targets {
                self.stats.pushes_sent = self.stats.pushes_sent.saturating_add(1);
                out.push(GossipOutbound {
                    to: peer,
                    message: self.wrap_message(Body::GossipPush {
                        payload: payload.clone(),
                    }),
                });
            }
        }
        out
    }

    fn wrap_message(&self, body: Body) -> Message {
        Message::new(self.cluster_id, 0, self.node_id, 0, body)
    }

    // -----------------------------------------------------------------------
    // Unheld-partition `NotLeader` TLV responder
    // -----------------------------------------------------------------------

    /// Builds an extended [`RefusalCode::NotLeader`] (code 13) refusal for an
    /// unheld `partition` using the best known entry in this node's table.
    ///
    /// Populates `Refusal::partition`, `Refusal::leader`, [`RefusalRoute`]
    /// fields 1–7 (`own = false`), and a human-readable `detail` listing the
    /// leader and known members with their client addresses.
    ///
    /// Callers must invoke this ONLY on the unheld-partition failure path;
    /// requests for partitions held locally never consult `PlacementGossip`.
    pub fn refusal_for_unheld_partition(
        &self,
        partition: PartitionId,
        known_client_addrs: &BTreeMap<NodeId, String>,
    ) -> Refusal {
        let entry = self.table.get(partition).map(Slot::entry);
        build_unheld_refusal(partition, entry, known_client_addrs)
    }

    /// Builds the legacy code-2 ([`RefusalCode::Stopped`]) fallback refusal for
    /// a client that did not advertise `CAP_NOT_LEADER`, carrying the leader
    /// and member addresses in `detail`.
    pub fn refusal_for_legacy_client(
        &self,
        partition: PartitionId,
        known_client_addrs: &BTreeMap<NodeId, String>,
    ) -> Refusal {
        let full = self.refusal_for_unheld_partition(partition, known_client_addrs);
        Refusal::new(RefusalCode::Stopped, full.detail)
    }

    // -----------------------------------------------------------------------
    // Admin / CLI placement snapshot
    // -----------------------------------------------------------------------

    /// Captures a structured [`PlacementSnapshot`] of every known partition and
    /// node entry, annotating replicas with optional `(lag_batches, lag_bytes)`
    /// telemetry for `/admin/placement` and `zr-ctl placement`.
    pub fn placement_snapshot(
        &self,
        lag_by_partition: &BTreeMap<(PartitionId, NodeId), (u64, u64)>,
    ) -> PlacementSnapshot {
        let mut entries = Vec::new();
        for p in 0..self.table.partitions() {
            let Some(slot) = self.table.get(p) else {
                continue;
            };
            let entry = slot.entry();
            let members = entry
                .members()
                .iter()
                .map(|m| {
                    let lag = lag_by_partition.get(&(p, m.node())).copied();
                    ReplicaLagInfo {
                        node: m.node(),
                        stint: m.stint(),
                        client_addr: m.address(USE_CLIENT).map(str::to_owned),
                        peer_addr: m.address(USE_PEER).map(str::to_owned),
                        admin_addr: m.address(USE_ADMIN).map(str::to_owned),
                        lag_batches: lag.map(|(b, _)| b),
                        lag_bytes: lag.map(|(_, bytes)| bytes),
                    }
                })
                .collect();
            entries.push(PartitionPlacementSnapshot {
                partition: p,
                count: entry.count(),
                epoch: entry.epoch(),
                view: entry.view(),
                primary: entry.leader(),
                source: slot.source(),
                held_locally: self.held_partitions.contains(&p),
                version: slot.version(),
                members,
            });
        }

        let nodes = self
            .table
            .nodes()
            .map(|slot| {
                let n = slot.entry();
                NodePlacementSnapshot {
                    node: n.node(),
                    version: n.version(),
                    counter: n.counter(),
                    draining: n.draining(),
                    caught_up: n.caught_up(),
                    archive_full: n.archive_full(),
                    unheard: n.unheard().to_vec(),
                    source: slot.source(),
                }
            })
            .collect();

        PlacementSnapshot {
            cluster_id: self.cluster_id,
            node_id: self.node_id,
            partitions: self.table.partitions(),
            routing_seed: self.routing_seed,
            table_version: self.table.version(),
            entries,
            nodes,
        }
    }

    /// Convenience wrapper over [`Self::placement_snapshot`] with no replica lag
    /// annotations attached.
    pub fn placement_snapshot_basic(&self) -> PlacementSnapshot {
        self.placement_snapshot(&BTreeMap::new())
    }
}

fn placement_err_msg(err: &PlacementError) -> &'static str {
    match err {
        PlacementError::Malformed(msg) | PlacementError::Invalid(msg) => msg,
        _ => "invalid placement payload",
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use zr_core::placement::{Address, Member};

    fn sample_entry(p: u32, epoch: u64, view: Option<u64>, leader: Option<NodeId>) -> Entry {
        let members = (0..3u16)
            .map(|n| {
                Member::new(
                    n,
                    1,
                    vec![
                        Address::new(USE_PEER, &format!("10.0.0.{}:7001", n + 1)).unwrap(),
                        Address::new(USE_CLIENT, &format!("10.0.0.{}:7000", n + 1)).unwrap(),
                    ],
                )
                .unwrap()
            })
            .collect();
        Entry::new(p, 0, epoch, view, leader, members).unwrap()
    }

    #[test]
    fn push_batches_chunk_cleanly_and_round_trip_through_entries_decode() {
        let entries: Vec<Entry> = (0..40u32)
            .map(|p| sample_entry(p, 2, Some(5), Some(1)))
            .collect();
        let node = NodeEntry::new(2, 3, 10, true, true, vec![4]).unwrap();
        let batches =
            encode_push_batches(&entries, std::slice::from_ref(&node), MIN_PUSH_BATCH_BYTES);
        assert!(!batches.is_empty());

        let mut decoded_entries = Vec::new();
        let mut decoded_nodes = Vec::new();
        for batch in &batches {
            assert!(batch.len() <= MIN_PUSH_BATCH_BYTES);
            let parsed = Entries::decode(batch).unwrap();
            assert!(parsed.spans().is_empty());
            assert_eq!(parsed.cut(), None);
            decoded_entries.extend(parsed.entries().iter().cloned());
            decoded_nodes.extend(parsed.nodes().iter().cloned());
        }
        assert_eq!(decoded_entries, entries);
        assert_eq!(decoded_nodes, vec![node]);
    }

    #[test]
    fn unheld_refusal_sets_tlv_fields_own_false_and_legacy_text() {
        let entry = sample_entry(4, 3, Some(9), Some(2)).with_count(2);
        let refusal = build_unheld_refusal(4, Some(&entry), &BTreeMap::new());
        assert_eq!(refusal.code, RefusalCode::NotLeader);
        assert_eq!(refusal.partition, Some(4));
        assert_eq!(refusal.leader, Some(2));
        let route = refusal.route.as_ref().expect("route must be present");
        assert_eq!(route.address.as_deref(), Some("10.0.0.3:7000"));
        assert_eq!(route.epoch, Some(3));
        assert_eq!(route.view, Some(9));
        assert_eq!(route.count, 2);
        assert!(!route.own);
        assert_eq!(
            route.members,
            vec![
                (0, "10.0.0.1:7000".to_owned()),
                (1, "10.0.0.2:7000".to_owned()),
                (2, "10.0.0.3:7000".to_owned()),
            ]
        );
        assert!(refusal.detail.contains("10.0.0.1:7000"));
        assert!(refusal.detail.contains("10.0.0.2:7000"));
        assert!(refusal.detail.contains("10.0.0.3:7000"));
    }
}
