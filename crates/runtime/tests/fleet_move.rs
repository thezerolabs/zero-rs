//! Live multi-partition fleet move, snapshot transfer, quorum durability,
//! single-seed client routing, and six-node rebalance proofs over loopback TCP.
//!
//! Covers:
//! 1. Five live `Runtime<Ledger>` instances in one process over loopback
//!    `TcpLinks` formatted with 8 partitions on ring sets of 3 (`FleetBlock`),
//!    with continuous multi-threaded idempotent counter load where each caller
//!    starts knowing only one seed node and follows `NotLeader` TLV redirects
//!    through `zr_core::placement::Routes`.
//! 2. Periodic (~1 ms) quorum-durability invariant sampling verifying that every
//!    primary's commit position stays at or below the quorum-th highest durable
//!    `held` position among active members of the record in force.
//! 3. Live move of a partition whose source leads it (learner join, catch-up,
//!    leadership transfer, atomic replace, durable commit, and `forget`), live
//!    move of a backup-held partition after log release (requiring snapshot
//!    transfer over TCP) plus direct verification of live backup snapshot
//!    serving, and enrollment + `zr_core::placement::plan` rebalance onto a
//!    sixth empty node under load.
//! 4. Post-move exact-once verification of every acknowledged idempotent
//!    command, deletion of forgotten source data while keeping retired
//!    superblock tombstones, and view lifecycle across a partition move.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::fleet::{
    FleetBlock, FleetMember, FleetOpen, format_fleet_block, open_fleet_block,
};
use zero_rs_runtime::{
    ActiveMembers, AddressUse, AdminHandle, Call, ChangeAccepted, ChangeError, DEFAULT_CHANGE_HOLD,
    DirStorage, GossipConfig, GroupConfig, Handle, Inbound, KeyPlacement, LearnerMove, LinkConfig,
    Member, MemberAddress, MemberChange, MemberRole, Members, MembershipError, Outcome,
    PartitionSlotState, PeerLinks, ReplicaConfig, Role, Runtime, TcpLinks, TransferError, quorum,
};
use zr_base::crc::crc32c;
use zr_cluster::{Body, Message, Versions};
use zr_core::placement::{
    Address as PlacementAddress, Entry as PlacementEntry, Lists, MAX_HOPS, Marks,
    Member as PlacementMember, Routes, Target, USE_CLIENT, plan,
};
use zr_core::{
    IdemKey, Lsn, PartitionId, PartitionRule, Partitioner, Projection, Refusal, RefusalCode,
    RoutingSeed, Timestamp, ViewBatch, ViewStore,
};
use zr_io::{StdDir, StdOptions};
use zr_store::MemViewStore;
use zr_testkit::ledger::{Answer, Balance, Command, Fact, Ledger, Query};

const SEED: RoutingSeed = RoutingSeed::from_bytes([47; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(60);
const PARTITIONS: u32 = 8;
const REPLICAS: usize = 3;
const WIRE_V2: u16 = Versions::RELEASED.highest();

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-fleet-move-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn small_log_quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
    c.max_batches = 32;
    c.release_step = 4;
}

fn fast_gossip() -> GossipConfig {
    GossipConfig {
        table_interval_ns: 40 * MS,
        hint_flush_interval_ns: 200 * MS,
        ..GossipConfig::default()
    }
}

fn bind_ephemeral() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn rebind(addr: SocketAddr) -> TcpListener {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpListener::bind(addr) {
            Ok(l) => return l,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("rebind {addr} failed: {e}"),
        }
    }
}

fn client_addr(node: u16) -> String {
    format!("127.0.0.1:{}", 18_100 + node)
}

fn full_member(node: u16, stint: u64, peer: SocketAddr) -> Member {
    Member::new(
        node,
        stint,
        vec![
            MemberAddress {
                use_kind: AddressUse::Peer,
                address: peer.to_string(),
            },
            MemberAddress {
                use_kind: AddressUse::Client,
                address: client_addr(node),
            },
        ],
    )
    .unwrap()
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("runtime call did not settle within {PATIENCE:?}"))
}

#[track_caller]
fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + SETTLE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn dir_files(path: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_file())
            && let Ok(name) = entry.file_name().into_string()
        {
            names.push(name);
        }
    }
    names.sort();
    names
}

/// Returns `true` once `replica_dir` holds at least one finalized `.snap` file
/// and its `batches/` directory has released batch 1 (`<first:020>.frame` > 1).
fn log_released_past_one(replica_dir: &Path) -> bool {
    let has_snap = dir_files(&replica_dir.join("snap"))
        .iter()
        .any(|f| f.ends_with(".snap"));
    if !has_snap {
        return false;
    }
    let min_first = dir_files(&replica_dir.join("batches"))
        .iter()
        .filter_map(|f| f.strip_suffix(".frame"))
        .filter_map(|stem| stem.parse::<u64>().ok())
        .min();
    min_first.is_some_and(|first| first > 1)
}

fn key_for_partition(partitions: u32, target: PartitionId) -> String {
    let p = Partitioner::new(partitions, SEED);
    for i in 0..100_000u32 {
        let candidate = format!("fleet-acct-{i}");
        if p.partition_of(candidate.as_bytes()) == target {
            return candidate;
        }
    }
    panic!("no key found for partition {target}");
}

// ---------------------------------------------------------------------------
// Wire observation wrapper over live TcpLinks
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ObservedSnapChunk {
    from: u16,
    to: u16,
    partition: PartitionId,
    snap_lsn: u64,
    total_len: u64,
    base: u64,
    chunk_len: usize,
    crc_valid: bool,
}

#[derive(Default)]
struct WireObserver {
    install_snaps: Mutex<Vec<ObservedSnapChunk>>,
}

impl WireObserver {
    fn record_outbound(&self, from: u16, to: u16, version: u16, bytes: &Bytes) {
        if bytes.first().copied() != Some(13) {
            return;
        }
        let Ok(msg) = Message::decode_at(version, bytes) else {
            return;
        };
        if let Body::InstallSnap {
            snap_lsn,
            total_len,
            base,
            crc,
            chunk,
            ..
        } = msg.body
            && total_len > 0
            && !chunk.is_empty()
        {
            let crc_valid = crc32c(&chunk) == crc;
            self.install_snaps
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ObservedSnapChunk {
                    from,
                    to,
                    partition: msg.partition,
                    snap_lsn,
                    total_len,
                    base,
                    chunk_len: chunk.len(),
                    crc_valid,
                });
        }
    }

    fn snap_chunks_for(&self, partition: PartitionId) -> Vec<ObservedSnapChunk> {
        self.install_snaps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|c| c.partition == partition)
            .cloned()
            .collect()
    }

    fn snap_chunks_from(&self, from: u16, partition: PartitionId) -> Vec<ObservedSnapChunk> {
        self.install_snaps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|c| c.from == from && c.partition == partition)
            .cloned()
            .collect()
    }
}

struct ObserveLinks {
    me: u16,
    inner: TcpLinks,
    observer: Arc<WireObserver>,
}

impl ObserveLinks {
    fn new(me: u16, listener: TcpListener, observer: Arc<WireObserver>) -> io::Result<Arc<Self>> {
        let inner = TcpLinks::listen(me, listener, LinkConfig::default())?;
        Ok(Arc::new(Self {
            me,
            inner,
            observer,
        }))
    }

    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }
}

impl PeerLinks for ObserveLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        self.inner.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.inner.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        self.observer
            .record_outbound(self.me, to, version, &message);
        self.inner.send(to, version, message)
    }

    fn send_batch(&self, to: u16, messages: &[(u16, Bytes)]) -> usize {
        for (version, msg) in messages {
            self.observer.record_outbound(self.me, to, *version, msg);
        }
        self.inner.send_batch(to, messages)
    }

    fn set_spin(&self, spin: Duration) {
        self.inner.set_spin(spin);
    }

    fn bound_failure_detection(&self, within: Duration) {
        self.inner.bound_failure_detection(within);
    }

    fn versions(&self, into: &mut [u16]) {
        self.inner.versions(into);
    }

    fn version(&self, node: u16) -> u16 {
        self.inner.version(node)
    }

    fn peer(&self, node: u16, address: Option<&str>) {
        self.inner.peer(node, address);
    }

    fn stop(&self) {
        self.inner.stop();
    }
}

/// RAII guard that flips `stop` and joins all background worker threads on
/// drop so a test assertion panic never leaves threads running while nodes
/// or temporary directories tear down.
struct ThreadGuard<T> {
    stop: Arc<AtomicBool>,
    handles: Vec<std::thread::JoinHandle<T>>,
}

impl<T> ThreadGuard<T> {
    fn new(stop: Arc<AtomicBool>, handles: Vec<std::thread::JoinHandle<T>>) -> Self {
        Self { stop, handles }
    }

    fn stop_and_collect(&mut self) -> Vec<T> {
        self.stop.store(true, Ordering::SeqCst);
        let mut results = Vec::with_capacity(self.handles.len());
        for handle in self.handles.drain(..) {
            results.push(
                handle
                    .join()
                    .expect("background test thread exited cleanly"),
            );
        }
        results
    }
}

impl<T> Drop for ThreadGuard<T> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Refusal -> placement Entry bridge for Routes callers
// ---------------------------------------------------------------------------

/// Decodes a `NotLeader` refusal carrying a `RefusalRoute` TLV into a
/// placement [`PlacementEntry`] and `own` flag. Returns `None` for cross-
/// partition mismatches or held-backup refusals without a TLV route so callers
/// never fabricate synthetic views that outrank real gossip entries.
fn refusal_to_entry(
    partition: PartitionId,
    refusal: &Refusal,
    routes: &Routes,
) -> Option<(PlacementEntry, bool)> {
    if refusal.partition.is_some_and(|p| p != partition) {
        return None;
    }
    let route = refusal.route.as_ref()?;
    let mut members: Vec<PlacementMember> = Vec::with_capacity(route.members.len());
    for (node, addr) in &route.members {
        let resolved = if !addr.is_empty() {
            Some(addr.as_str())
        } else if refusal.leader == Some(*node)
            && let Some(leader_addr) = route.address.as_deref().filter(|a| !a.is_empty())
        {
            Some(leader_addr)
        } else {
            routes.address(*node)
        };
        if let Some(a_str) = resolved
            && let Ok(a) = PlacementAddress::new(USE_CLIENT, a_str)
        {
            members.push(PlacementMember::new(*node, 0, vec![a]).ok()?);
        }
    }
    if members.is_empty()
        && let Some(leader) = refusal.leader
        && let Some(addr) = route
            .address
            .as_deref()
            .filter(|a| !a.is_empty())
            .or_else(|| routes.address(leader))
    {
        let a = PlacementAddress::new(USE_CLIENT, addr).ok()?;
        members.push(PlacementMember::new(leader, 0, vec![a]).ok()?);
    }
    if members.is_empty() {
        return None;
    }
    let leader = refusal
        .leader
        .filter(|l| members.iter().any(|m| m.node() == *l));
    let entry = PlacementEntry::new(
        partition,
        route.count,
        route.epoch.unwrap_or(0),
        leader.and(route.view),
        leader,
        members,
    )
    .ok()?;
    Some((entry, route.own))
}

// ---------------------------------------------------------------------------
// Fleet helpers
// ---------------------------------------------------------------------------

struct FleetNode {
    id: u16,
    dir: PathBuf,
    peer_addr: SocketAddr,
    links: Arc<ObserveLinks>,
    runtime: Runtime<Ledger>,
}

impl FleetNode {
    fn start(
        cluster_id: u64,
        id: u16,
        partitions: u32,
        dir: PathBuf,
        listener: TcpListener,
        observer: Arc<WireObserver>,
    ) -> Self {
        let links = ObserveLinks::new(id, listener, observer).unwrap();
        let peer_addr = links.local_addr();
        let mut cfg = GroupConfig::node(cluster_id, id, SEED)
            .with_peer_address(peer_addr.to_string())
            .with_client_address(client_addr(id))
            .with_gossip_config(fast_gossip());
        cfg.tune = small_log_quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(partitions)
            .configure(|c| {
                c.snapshot_every = 8;
            })
            .storage(DirStorage::open(&dir).unwrap())
            .group(cfg, links.clone() as Arc<dyn PeerLinks>)
            .start()
            .unwrap();
        Self {
            id,
            dir,
            peer_addr,
            links,
            runtime,
        }
    }

    fn active(&self, partition: PartitionId) -> Option<ActiveMembers> {
        self.runtime
            .members(partition)
            .ok()
            .and_then(|pm| pm.active().cloned())
    }

    fn shutdown(self) {
        self.runtime.shutdown();
    }
}

fn find_primary(nodes: &[FleetNode], partition: PartitionId) -> (usize, ActiveMembers) {
    let deadline = Instant::now() + SETTLE;
    loop {
        for (idx, node) in nodes.iter().enumerate() {
            if let Some(active) = node.active(partition)
                && active.consensus_role == Role::Primary
                && active.info.role == MemberRole::Member
            {
                return (idx, active);
            }
        }
        assert!(
            Instant::now() < deadline,
            "no primary elected for partition {partition}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn find_primary_idx_by_node_id(nodes: &[FleetNode], node_id: u16) -> usize {
    nodes
        .iter()
        .position(|n| n.id == node_id)
        .unwrap_or_else(|| panic!("node {node_id} not in fleet"))
}

fn submit_replace(
    nodes: &[FleetNode],
    partition: PartitionId,
    old_node: u16,
    old_stint: u64,
    new_member: Member,
) {
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(
            Instant::now() < deadline,
            "replace({old_node} -> {}) on partition {partition} timed out",
            new_member.node
        );
        let (p_idx, _) = find_primary(nodes, partition);
        match nodes[p_idx].runtime.change(
            partition,
            MemberChange::Replace {
                old_node,
                old_stint,
                new: new_member.clone(),
            },
            DEFAULT_CHANGE_HOLD,
        ) {
            Ok(ChangeAccepted::UnderWay | ChangeAccepted::Done) => return,
            Err(MembershipError::Change {
                error:
                    ChangeError::NotPrimary { .. }
                    | ChangeError::AnotherInProgress
                    | ChangeError::EntryOpen
                    | ChangeError::HandedOut,
                ..
            })
            | Err(MembershipError::Busy(_)) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!(
                "unexpected replace error on partition {partition} ({old_node} -> {}): {err}",
                new_member.node
            ),
        }
    }
}

fn transfer_leadership_off(nodes: &[FleetNode], partition: PartitionId, from_node: u16) -> u16 {
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(
            Instant::now() < deadline,
            "leadership transfer off node {from_node} on partition {partition} timed out"
        );
        let (p_idx, active) = find_primary(nodes, partition);
        if nodes[p_idx].id != from_node {
            return nodes[p_idx].id;
        }
        let target = active
            .info
            .record
            .members
            .iter()
            .map(|m| m.node)
            .find(|&n| n != from_node)
            .expect("staying member exists for transfer");
        match nodes[p_idx].runtime.transfer_leadership(partition, target) {
            Ok(_) => {
                wait_for("leadership moved off source node", || {
                    nodes[p_idx]
                        .active(partition)
                        .is_none_or(|a| a.consensus_role != Role::Primary)
                        && nodes.iter().any(|n| {
                            n.id != from_node
                                && n.active(partition).is_some_and(|a| {
                                    a.consensus_role == Role::Primary
                                        && a.info.role == MemberRole::Member
                                })
                        })
                });
                let (new_idx, _) = find_primary(nodes, partition);
                return nodes[new_idx].id;
            }
            Err(MembershipError::Transfer {
                error:
                    TransferError::NotPrimary | TransferError::Busy | TransferError::ChangeInProgress,
                ..
            })
            | Err(MembershipError::Busy(_)) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!(
                "unexpected transfer_leadership error on partition {partition} ({from_node} -> {target}): {err}"
            ),
        }
    }
}

fn transfer_leadership_to(nodes: &[FleetNode], partition: PartitionId, target: u16) {
    let deadline = Instant::now() + SETTLE;
    let target_idx = find_primary_idx_by_node_id(nodes, target);
    loop {
        assert!(
            Instant::now() < deadline,
            "leadership transfer to node {target} on partition {partition} timed out"
        );
        if nodes[target_idx]
            .active(partition)
            .is_some_and(|a| a.consensus_role == Role::Primary && a.info.role == MemberRole::Member)
        {
            return;
        }
        let (p_idx, _) = find_primary(nodes, partition);
        if nodes[p_idx].id == target {
            return;
        }
        match nodes[p_idx].runtime.transfer_leadership(partition, target) {
            Ok(_) => {
                let step_wait = Instant::now() + Duration::from_millis(500);
                while Instant::now() < step_wait {
                    if nodes[target_idx].active(partition).is_some_and(|a| {
                        a.consensus_role == Role::Primary && a.info.role == MemberRole::Member
                    }) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
            Err(MembershipError::Transfer {
                error:
                    TransferError::NotPrimary | TransferError::Busy | TransferError::ChangeInProgress,
                ..
            })
            | Err(MembershipError::Busy(_)) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!(
                "unexpected transfer_leadership error on partition {partition} ({} -> {target}): {err}",
                nodes[p_idx].id
            ),
        }
    }
}

fn execute_live_move(
    nodes: &[FleetNode],
    partition: PartitionId,
    from_node: u16,
    to_node: u16,
    expect_leadership_transfer: bool,
) {
    let from_idx = find_primary_idx_by_node_id(nodes, from_node);
    let to_idx = find_primary_idx_by_node_id(nodes, to_node);

    let (_, primary_active) = find_primary(nodes, partition);
    let rec = primary_active.info.record.clone();
    let old_epoch = rec.epoch;
    let from_stint = rec
        .members
        .iter()
        .find(|m| m.node == from_node)
        .unwrap_or_else(|| {
            panic!("source node {from_node} is not a member of partition {partition}")
        })
        .stint;
    let staying: Vec<u16> = rec
        .members
        .iter()
        .map(|m| m.node)
        .filter(|&n| n != from_node)
        .collect();

    // Step 1: Join target as learner with durable replace record.
    let joined = nodes[to_idx]
        .runtime
        .join(
            partition,
            rec,
            LearnerMove {
                replace: Some((from_node, from_stint)),
            },
        )
        .expect("learner join succeeds");
    assert!(!joined.already_learner);
    assert_ne!(joined.stint, 0);
    let to_stint = joined.stint;

    // Step 2: Wait for learner catch-up near the primary's committed head.
    let catchup_deadline = Instant::now() + SETTLE;
    loop {
        let (p_idx, p_act) = find_primary(nodes, partition);
        let la = nodes[to_idx].active(partition);
        if la.as_ref().is_some_and(|la| {
            la.info.role == MemberRole::Learner
                && la.durable_epoch.is_some()
                && la.readable.saturating_add(16) >= p_act.commit
        }) {
            break;
        }
        assert!(
            Instant::now() < catchup_deadline,
            "timed out waiting for learner {to_node} catches up on partition {partition}: \
             primary=n{} commit={} held={} view={} learner={la:?}",
            nodes[p_idx].id,
            p_act.commit,
            p_act.held,
            p_act.view,
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    // Step 3: Transfer leadership off `from_node` if it currently leads.
    let (_, cur_p) = find_primary(nodes, partition);
    let leads_now = cur_p.leader == Some(from_node)
        || nodes[from_idx]
            .active(partition)
            .is_some_and(|a| a.consensus_role == Role::Primary);
    if expect_leadership_transfer {
        assert!(
            leads_now,
            "expected source node {from_node} to lead partition {partition}"
        );
    }
    if leads_now {
        let new_leader = transfer_leadership_off(nodes, partition, from_node);
        assert_ne!(new_leader, from_node);
    }

    // Step 4 & 5: Register atomic Replace and wait for durable new epoch + retirement.
    let new_member = full_member(to_node, to_stint, nodes[to_idx].peer_addr);
    submit_replace(nodes, partition, from_node, from_stint, new_member.clone());

    let target_epoch = old_epoch + 1;
    let new_members: Vec<u16> = staying.iter().copied().chain([to_node]).collect();
    wait_for(
        &format!("partition {partition} epoch {target_epoch} durable on {new_members:?}"),
        || {
            // Re-submit idempotently if a view change dropped the uncommitted proposal (D570).
            if let Some(n) = nodes.iter().find(|n| {
                n.active(partition).is_some_and(|a| {
                    a.consensus_role == Role::Primary
                        && a.info.role == MemberRole::Member
                        && a.info.record.epoch == old_epoch
                })
            }) {
                let _ = n.runtime.change(
                    partition,
                    MemberChange::Replace {
                        old_node: from_node,
                        old_stint: from_stint,
                        new: new_member.clone(),
                    },
                    DEFAULT_CHANGE_HOLD,
                );
            }
            new_members.iter().all(|&nid| {
                let idx = find_primary_idx_by_node_id(nodes, nid);
                nodes[idx].active(partition).is_some_and(|a| {
                    a.info.role == MemberRole::Member
                        && a.info.record.epoch >= target_epoch
                        && a.durable_epoch.is_some_and(|d| d >= target_epoch)
                })
            })
        },
    );
    wait_for(
        &format!("source node {from_node} retires on partition {partition}"),
        || {
            matches!(
                nodes[from_idx].runtime.members(partition),
                Ok(pm) if matches!(
                    pm.state,
                    PartitionSlotState::Retired { durable_epoch, .. } if durable_epoch >= target_epoch
                )
            )
        },
    );

    // Step 6: Forget removed source -> deletes data, preserves retired tombstone pair.
    let forgot = nodes[from_idx]
        .runtime
        .forget(partition)
        .expect("forget retired source succeeds");
    assert!(
        forgot.kept_tombstone,
        "forget must keep retired tombstone on node {from_node} partition {partition}"
    );
    assert!(
        forgot.epoch.is_some_and(|ep| ep >= target_epoch),
        "unexpected tombstone epoch: {forgot:?}"
    );

    let pdir = nodes[from_idx]
        .dir
        .join(format!("p{partition:04}"))
        .join("replica");
    assert!(
        dir_files(&pdir.join("batches")).is_empty(),
        "forgotten source log dir must be empty on node {from_node} partition {partition}"
    );
    assert!(
        dir_files(&pdir.join("snap")).is_empty(),
        "forgotten source snapshot dir must be empty on node {from_node} partition {partition}"
    );
    assert!(
        pdir.join("meta").join("superblock").is_file()
            && pdir.join("meta").join("superblock.1").is_file(),
        "forgotten source must retain retired superblock pair on node {from_node} partition {partition}"
    );
}

fn direct_deposit_once(nodes: &[FleetNode], key: &str, idem: u128, amount: u64) -> u64 {
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(Instant::now() < deadline, "direct deposit({key}) timed out");
        for node in nodes {
            match answered(node.runtime.handle().command_once(
                key,
                IdemKey(idem),
                Command::Deposit(amount),
            )) {
                Outcome::Accepted {
                    reply: Balance(b), ..
                } => return b,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::Unavailable
                            | RefusalCode::Stopped
                            | RefusalCode::ShuttingDown
                    ) => {}
                other => panic!("unexpected direct deposit outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn direct_balance(nodes: &[FleetNode], key: &str) -> u64 {
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(Instant::now() < deadline, "direct balance({key}) timed out");
        for node in nodes {
            match answered(node.runtime.handle().query(key, Query::Balance)) {
                Outcome::Answer {
                    answer: Answer(b), ..
                } => return b,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::Unavailable
                            | RefusalCode::Stopped
                            | RefusalCode::ShuttingDown
                    ) => {}
                other => panic!("unexpected direct balance outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ---------------------------------------------------------------------------
// Test 1: 5-node 8-partition fleet, moves under load, durability sampler,
//         single-seed Routes callers, and 6th-node rebalance
// ---------------------------------------------------------------------------

#[test]
fn five_nodes_eight_partitions_moves_under_load_and_six_node_rebalance() {
    let cluster_id = 7_701;
    let root = TempDir::new("five-to-six");
    let observer = Arc::new(WireObserver::default());

    // Bind 5 peer listeners upfront so FleetBlock and epoch-0 formation carry real addresses.
    let listeners: Vec<TcpListener> = (0..5).map(|_| bind_ephemeral()).collect();
    let peer_addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    let fleet_members: Vec<FleetMember> = (0..5u16)
        .map(|n| {
            FleetMember::new(
                n,
                peer_addrs[usize::from(n)].to_string(),
                Some(client_addr(n)),
                None,
            )
            .unwrap()
        })
        .collect();
    let formation = FleetBlock::formation_from_ring(&fleet_members, PARTITIONS, REPLICAS).unwrap();
    assert_eq!(formation.len(), PARTITIONS as usize);

    let mut nodes: Vec<FleetNode> = Vec::with_capacity(6);
    for (i, listener) in listeners.into_iter().enumerate() {
        let id = i as u16;
        let dir = root.sub(&format!("n{id}"));
        let std_dir = StdDir::open(&dir, StdOptions::default()).unwrap();
        let block = FleetBlock {
            generation: 1,
            cluster_id,
            node_id: id,
            partitions: PARTITIONS,
            routing_seed: SEED,
            partition_rule: PartitionRule::WholeKey,
            formatted_at_ms: 1_700_000_000_000,
            formation: formation.clone(),
        };
        format_fleet_block(&*std_dir, &block).unwrap();
        assert_eq!(
            open_fleet_block(&*std_dir).unwrap(),
            FleetOpen::Formatted {
                block,
                repair: None,
            }
        );
        nodes.push(FleetNode::start(
            cluster_id,
            id,
            PARTITIONS,
            dir,
            listener,
            observer.clone(),
        ));
    }

    // Form all 8 partitions on their ring sets of 3 via live `new_group`.
    for (p_idx, ring_members) in formation.iter().enumerate() {
        let p = p_idx as PartitionId;
        let member_vec: Vec<Member> = ring_members
            .iter()
            .map(|fm| full_member(fm.node_id, 0, peer_addrs[usize::from(fm.node_id)]))
            .collect();
        let members = Members::from_vec(member_vec).unwrap();
        for fm in ring_members {
            let formed = nodes[usize::from(fm.node_id)]
                .runtime
                .new_group(p, members.clone())
                .unwrap();
            assert_eq!(formed.partition, p);
            assert_eq!(formed.epoch, 0);
        }
    }

    // Wait for every partition to elect a primary and for placement gossip to converge on all 5 nodes.
    let keys: Vec<String> = (0..PARTITIONS)
        .map(|p| key_for_partition(PARTITIONS, p))
        .collect();
    for p in 0..PARTITIONS {
        let _ = find_primary(&nodes, p);
    }
    wait_for(
        "placement gossip converges across all 5 nodes for all 8 partitions",
        || {
            nodes.iter().all(|n| {
                n.runtime.placement_snapshot().is_some_and(|snap| {
                    snap.cluster_id == cluster_id
                        && snap.partitions == PARTITIONS
                        && snap.entries.len() == PARTITIONS as usize
                        && snap
                            .entries
                            .iter()
                            .all(|e| e.primary.is_some() && e.members.len() == REPLICAS)
                })
            })
        },
    );

    // Prepare Move 2's partition (`p_bak = 4`): commit 40 deposits so all 3 replicas
    // take snapshots (`snapshot_every = 8`) and release early log batches (`base > 0`).
    let p_lead: PartitionId = 0;
    let p_bak: PartitionId = 4;
    let expected_sums: Arc<Vec<AtomicU64>> =
        Arc::new((0..PARTITIONS).map(|_| AtomicU64::new(0)).collect());
    for seq in 1..=40u128 {
        let bal = direct_deposit_once(&nodes, &keys[p_bak as usize], seq, 1);
        assert_eq!(bal, seq as u64);
    }
    expected_sums[p_bak as usize].fetch_add(40, Ordering::SeqCst);

    // Wait for snapshots to appear on all 3 members of `p_bak` and for log release to run.
    let p_bak_members: Vec<u16> = formation[p_bak as usize]
        .iter()
        .map(|m| m.node_id)
        .collect();
    wait_for(
        "all 3 members of p_bak take snapshots and release early batches",
        || {
            p_bak_members.iter().all(|&nid| {
                let rep = nodes[usize::from(nid)]
                    .dir
                    .join(format!("p{p_bak:04}"))
                    .join("replica");
                log_released_past_one(&rep)
            })
        },
    );

    // Direct live backup snapshot serving check: pick a live `Role::Backup` of `p_bak`,
    // send a v2 `SnapRequest` over real `TcpLinks` from a non-member peer, and verify
    // that the backup itself serves a valid CRC-checked `InstallSnap` chunk.
    {
        let (p_bak_primary_idx, p_bak_primary_act) = find_primary(&nodes, p_bak);
        let p_bak_primary_id = nodes[p_bak_primary_idx].id;
        let backup_id = p_bak_members
            .iter()
            .copied()
            .find(|&n| n != p_bak_primary_id)
            .expect("backup exists on p_bak");
        let backup_idx = usize::from(backup_id);
        let non_member_id = (0..5u16)
            .find(|n| !p_bak_members.contains(n))
            .expect("non-member exists in 5-node fleet");
        let non_member_idx = usize::from(non_member_id);

        assert_eq!(
            nodes[backup_idx].active(p_bak).unwrap().consensus_role,
            Role::Backup,
            "chosen snapshot server must be in Role::Backup"
        );
        // Ensure non-member's links know backup's address and vice versa.
        nodes[non_member_idx]
            .links
            .peer(backup_id, Some(&nodes[backup_idx].peer_addr.to_string()));
        nodes[backup_idx].links.peer(
            non_member_id,
            Some(&nodes[non_member_idx].peer_addr.to_string()),
        );

        let snap_req = Message::in_epoch(
            cluster_id,
            p_bak,
            non_member_id,
            p_bak_primary_act.info.record.epoch,
            0,
            p_bak_primary_act.view,
            Body::SnapRequest {
                snap_lsn: 0,
                offset: 0,
            },
        );
        let mut raw = Vec::new();
        snap_req.encode_at(WIRE_V2, &mut raw).unwrap();
        let req_bytes = Bytes::from(raw);

        wait_for(
            "live backup replica serves verified InstallSnap chunk",
            || {
                let _ = nodes[non_member_idx]
                    .links
                    .send(backup_id, WIRE_V2, req_bytes.clone());
                observer.snap_chunks_from(backup_id, p_bak).iter().any(|c| {
                    c.to == non_member_id
                        && c.crc_valid
                        && c.snap_lsn > 0
                        && c.total_len > 0
                        && c.base > 0
                        && c.chunk_len > 0
                })
            },
        );
    }

    // Build shared caller handle registry (keyed by client address) and sampler admin registry.
    type HandleBook = Arc<RwLock<BTreeMap<String, (u16, Handle<Ledger>)>>>;
    let handle_book: HandleBook = Arc::new(RwLock::new(BTreeMap::new()));
    let admin_book: Arc<RwLock<BTreeMap<u16, AdminHandle>>> =
        Arc::new(RwLock::new(BTreeMap::new()));
    for n in &nodes {
        handle_book
            .write()
            .unwrap()
            .insert(client_addr(n.id), (n.id, n.runtime.handle()));
        admin_book
            .write()
            .unwrap()
            .insert(n.id, n.runtime.admin().expect("group runtime has admin"));
    }

    // Start the ~1 ms quorum-durability invariant sampler thread.
    let stop_sampler = Arc::new(AtomicBool::new(false));
    let sampler_checks = Arc::new(AtomicU64::new(0));
    let sampler_violations: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sampler_handle = {
        let stop = stop_sampler.clone();
        let checks = sampler_checks.clone();
        let violations = sampler_violations.clone();
        let admins = admin_book.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let snap: Vec<(u16, AdminHandle)> = {
                    let guard = admins.read().unwrap();
                    guard.iter().map(|(&id, h)| (id, h.clone())).collect()
                };
                for p in 0..PARTITIONS {
                    let mut primary_sample: Option<(u16, u32, u64, u64, Vec<u16>)> = None;
                    for (nid, admin) in &snap {
                        if let Some(pm) = admin.members(p)
                            && let Some(act) = pm.active()
                            && act.consensus_role == Role::Primary
                            && act.info.role == MemberRole::Member
                        {
                            let members: Vec<u16> =
                                act.info.record.members.iter().map(|m| m.node).collect();
                            primary_sample =
                                Some((*nid, act.info.record.epoch, act.view, act.commit, members));
                            break;
                        }
                    }
                    let Some((p_node, epoch, view, commit, members)) = primary_sample else {
                        continue;
                    };
                    if commit == 0 || members.is_empty() {
                        continue;
                    }
                    let need = quorum(members.len());
                    let read_quorum_held = |admins_snap: &[(u16, AdminHandle)]| -> (bool, u64) {
                        let mut helds = Vec::with_capacity(members.len());
                        for &m in &members {
                            let h = admins_snap
                                .iter()
                                .find(|(id, _)| *id == m)
                                .and_then(|(_, a)| a.members(p))
                                .and_then(|pm| match pm.state {
                                    PartitionSlotState::Active(a)
                                        if a.info.record.epoch > epoch =>
                                    {
                                        Some(u64::MAX)
                                    }
                                    PartitionSlotState::Active(a)
                                        if a.info.record.epoch == epoch =>
                                    {
                                        Some(a.held)
                                    }
                                    PartitionSlotState::Retired { record, .. }
                                        if record.epoch > epoch =>
                                    {
                                        Some(u64::MAX)
                                    }
                                    _ => None,
                                })
                                .unwrap_or(0);
                            helds.push(h);
                        }
                        helds.sort_unstable_by(|a, b| b.cmp(a));
                        let q_held = helds.get(need.saturating_sub(1)).copied().unwrap_or(0);
                        (q_held >= commit, q_held)
                    };

                    let (ok_now, mut q_held) = read_quorum_held(&snap);
                    if ok_now {
                        checks.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // Allow the microsecond PrepareOk-before-set_positions publication gap
                    // to settle against the frozen `commit` while confirming the primary
                    // remained in the exact same `(epoch, view)`.
                    let grace = Instant::now() + Duration::from_secs(10);
                    let mut settled = false;
                    while Instant::now() < grace {
                        std::thread::sleep(Duration::from_millis(2));
                        let fresh: Vec<(u16, AdminHandle)> = {
                            let guard = admins.read().unwrap();
                            guard.iter().map(|(&id, h)| (id, h.clone())).collect()
                        };
                        let still_same_primary = fresh
                            .iter()
                            .find(|(id, _)| *id == p_node)
                            .and_then(|(_, a)| a.members(p))
                            .and_then(|pm| pm.active().cloned())
                            .is_some_and(|a| {
                                a.consensus_role == Role::Primary
                                    && a.info.record.epoch == epoch
                                    && a.view == view
                            });
                        if !still_same_primary {
                            settled = true;
                            break;
                        }
                        let (ok, h) = read_quorum_held(&fresh);
                        q_held = h;
                        if ok {
                            checks.fetch_add(1, Ordering::Relaxed);
                            settled = true;
                            break;
                        }
                    }
                    if !settled {
                        violations.lock().unwrap().push(format!(
                            "partition {p} primary n{p_node} (epoch={epoch}, view={view}) commit={commit} \
                             exceeded quorum-th durable held={q_held} among {members:?}"
                        ));
                    }
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        })
    };

    let mut sampler_guard = ThreadGuard::new(stop_sampler.clone(), vec![sampler_handle]);

    // Start 5 multi-threaded idempotent counter callers, each seeded with ONLY ONE node.
    let stop_load = Arc::new(AtomicBool::new(false));
    let reached_node5: Arc<[AtomicBool; 5]> =
        Arc::new(std::array::from_fn(|_| AtomicBool::new(false)));
    let next_idem = Arc::new(AtomicU64::new(10_000));
    let mut caller_handles = Vec::with_capacity(5);
    for seed_node in 0..5u16 {
        let stop = stop_load.clone();
        let hit5 = reached_node5.clone();
        let idem_gen = next_idem.clone();
        let sums = expected_sums.clone();
        let book = handle_book.clone();
        let keys_clone = keys.clone();
        caller_handles.push(std::thread::spawn(move || {
            let mut routes = Routes::new(PARTITIONS, vec![client_addr(seed_node)]);
            let seed_addr = client_addr(seed_node);
            // Warm the client address book purely from the single seed node's
            // unheld-partition `NotLeader` TLV refusals before starting load.
            if let Some((_, seed_handle)) = book.read().unwrap().get(&seed_addr).cloned() {
                for p in 0..PARTITIONS {
                    if let Outcome::Refused(ref r) =
                        answered(seed_handle.query(keys_clone[p as usize].as_str(), Query::Balance))
                        && r.code == RefusalCode::NotLeader
                        && r.route.is_some()
                        && let Some((entry, own)) = refusal_to_entry(p, r, &routes)
                    {
                        routes.learn(&entry, own);
                    }
                }
            }
            let mut cursor = usize::from(seed_node);
            let mut acked = 0u64;
            let mut redirects = 0u64;

            while !stop.load(Ordering::Relaxed) {
                let p = (cursor % PARTITIONS as usize) as PartitionId;
                cursor += 1;
                let idem = u128::from(idem_gen.fetch_add(1, Ordering::Relaxed));
                let key = &keys_clone[p as usize];
                let cmd_deadline = Instant::now() + SETTLE;
                let mut hops_this_round = 0u32;
                let mut hinted_hop: Option<u16> = None;

                loop {
                    assert!(
                        Instant::now() < cmd_deadline,
                        "caller seeded at n{seed_node} timed out on partition {p} idem={idem}"
                    );
                    let (target_node_opt, target_addr) = if let Some(h) = hinted_hop.take()
                        && let Some(a) = routes.address(h)
                    {
                        (Some(h), a.to_string())
                    } else {
                        match routes.target(p) {
                            Target::Leader(n, a) | Target::Member(n, a) => (Some(n), a.to_string()),
                            Target::Answered(a) | Target::Seed(a) => (None, a.to_string()),
                            _ => (None, client_addr(seed_node)),
                        }
                    };
                    let handle_opt = {
                        let guard = book.read().unwrap();
                        guard.get(&target_addr).cloned()
                    };
                    let Some((actual_node, handle)) = handle_opt else {
                        routes.failed(p, target_node_opt, &target_addr);
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    match answered(handle.command_once(
                        key.as_str(),
                        IdemKey(idem),
                        Command::Deposit(1),
                    )) {
                        Outcome::Accepted { .. } => {
                            routes.answered(p, Some(actual_node), &target_addr);
                            sums[p as usize].fetch_add(1, Ordering::SeqCst);
                            acked += 1;
                            if actual_node == 5 {
                                hit5[usize::from(seed_node)].store(true, Ordering::Release);
                            }
                            break;
                        }
                        Outcome::Refused(ref refusal) if refusal.code == RefusalCode::NotLeader => {
                            redirects += 1;
                            hops_this_round += 1;
                            let entry_own = refusal_to_entry(p, refusal, &routes);
                            let (entry_ref, own) = match &entry_own {
                                Some((e, o)) => (Some(e), *o),
                                None => (None, false),
                            };
                            let hop = routes.refused(p, actual_node, &target_addr, entry_ref, own);
                            hinted_hop = hop.or_else(|| {
                                refusal.leader.filter(|&l| {
                                    l != actual_node && routes.address(l).is_some()
                                })
                            });
                            if hops_this_round > MAX_HOPS {
                                // During an active view change / leadership transfer, back off briefly.
                                hinted_hop = None;
                                hops_this_round = 0;
                                std::thread::sleep(Duration::from_millis(10));
                            }
                        }
                        Outcome::Refused(ref refusal)
                            if matches!(
                                refusal.code,
                                RefusalCode::Overloaded
                                    | RefusalCode::Unavailable
                                    | RefusalCode::Stopped
                                    | RefusalCode::ShuttingDown
                            ) =>
                        {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        other => panic!(
                            "caller seeded at n{seed_node} got unexpected outcome on p{p}: {other:?}"
                        ),
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            (routes, acked, redirects)
        }));
    }
    let mut caller_guard = ThreadGuard::new(stop_load.clone(), caller_handles);

    // Let callers warm up and discover primaries across all 8 partitions.
    wait_for(
        "callers commit initial load across all 8 partitions",
        || expected_sums.iter().all(|s| s.load(Ordering::Relaxed) >= 3),
    );

    // -----------------------------------------------------------------------
    // Move 1 under load: source currently leads `p_lead` (0).
    // -----------------------------------------------------------------------
    let (lead_primary_idx, lead_primary_act) = find_primary(&nodes, p_lead);
    let from_lead = nodes[lead_primary_idx].id;
    let lead_members: BTreeSet<u16> = lead_primary_act
        .info
        .record
        .members
        .iter()
        .map(|m| m.node)
        .collect();
    let to_lead = (0..5u16)
        .find(|n| !lead_members.contains(n))
        .expect("target node outside p_lead members");
    execute_live_move(&nodes, p_lead, from_lead, to_lead, true);

    // -----------------------------------------------------------------------
    // Move 2 under load: backup source on `p_bak` (4) with mandatory snapshot transfer.
    // -----------------------------------------------------------------------
    let (bak_primary_idx, bak_primary_act) = find_primary(&nodes, p_bak);
    let bak_primary_id = nodes[bak_primary_idx].id;
    let bak_members: Vec<u16> = bak_primary_act
        .info
        .record
        .members
        .iter()
        .map(|m| m.node)
        .collect();
    let from_bak = bak_members
        .iter()
        .copied()
        .find(|&n| n != bak_primary_id)
        .expect("backup member on p_bak");
    let to_bak = (0..5u16)
        .find(|n| !bak_members.contains(n))
        .expect("target node outside p_bak members");
    let snap_chunks_before = observer.snap_chunks_for(p_bak).len();
    execute_live_move(&nodes, p_bak, from_bak, to_bak, false);
    let snap_chunks_after = observer.snap_chunks_for(p_bak);
    assert!(
        snap_chunks_after.len() > snap_chunks_before,
        "Move 2 on p_bak must transfer a snapshot over TCP (before={snap_chunks_before}, after={})",
        snap_chunks_after.len()
    );
    assert!(
        snap_chunks_after.iter().all(|c| c.crc_valid),
        "every observed InstallSnap chunk on p_bak must carry a valid CRC-32C"
    );

    // -----------------------------------------------------------------------
    // Enroll empty 6th node (node 5) and rebalance with `zr_core::placement::plan`
    // -----------------------------------------------------------------------
    let n5 = FleetNode::start(
        cluster_id,
        5,
        PARTITIONS,
        root.sub("n5"),
        bind_ephemeral(),
        observer.clone(),
    );
    for p in 0..PARTITIONS {
        assert_eq!(
            n5.runtime.members(p).unwrap().state,
            PartitionSlotState::Empty
        );
    }
    handle_book
        .write()
        .unwrap()
        .insert(client_addr(5), (5, n5.runtime.handle()));
    admin_book
        .write()
        .unwrap()
        .insert(5, n5.runtime.admin().expect("n5 admin"));
    nodes.push(n5);

    // Build current membership `Lists` across all 8 partitions and plan rebalance onto 0..6.
    let current_lists: Vec<Vec<u16>> = (0..PARTITIONS)
        .map(|p| {
            let (_, act) = find_primary(&nodes, p);
            act.info.record.members.iter().map(|m| m.node).collect()
        })
        .collect();
    let lists = Lists::new(current_lists).unwrap();
    let rebalance_plan = plan(cluster_id, &lists, &[0, 1, 2, 3, 4, 5], &[], &Marks::new())
        .expect("rebalance plan succeeds");
    assert!(
        !rebalance_plan.moves().is_empty(),
        "rebalance onto empty 6th node must schedule moves"
    );
    assert!(
        rebalance_plan.moves().iter().any(|mv| mv.to == 5),
        "rebalance plan must place replicas onto node 5: {:?}",
        rebalance_plan.moves()
    );

    for mv in rebalance_plan.moves() {
        execute_live_move(&nodes, mv.partition, mv.from, mv.to, false);
    }

    // Balance primaries to match `rebalance_plan.leaders()` so node 5 leads at least one partition
    // and single-seed callers must route to node 5 via learned `NotLeader` TLV redirects.
    // Under heavy concurrent load an earlier partition can change views while later partitions are
    // transferring, so converge until all partitions sit on their planned leaders together before
    // checking balanced counts.
    let balance_deadline = Instant::now() + SETTLE;
    let (rep_counts, pri_counts) = loop {
        for p in 0..PARTITIONS {
            let Some(target) = rebalance_plan.leaders().get(p) else {
                continue;
            };
            transfer_leadership_to(&nodes, p, target);
        }

        // Verify balanced replica counts (24 replicas / 6 nodes == 4 each) and primary bounds (1..=2).
        let mut rep_counts: BTreeMap<u16, u32> = (0..6).map(|n| (n, 0)).collect();
        let mut pri_counts: BTreeMap<u16, u32> = (0..6).map(|n| (n, 0)).collect();
        let mut all_on_target = true;
        for p in 0..PARTITIONS {
            let (p_idx, act) = find_primary(&nodes, p);
            assert_eq!(act.info.record.members.len(), REPLICAS);
            for m in act.info.record.members.iter() {
                *rep_counts.entry(m.node).or_default() += 1;
            }
            let leader = nodes[p_idx].id;
            *pri_counts.entry(leader).or_default() += 1;
            if rebalance_plan.leaders().get(p) != Some(leader) {
                all_on_target = false;
            }
        }
        if all_on_target || Instant::now() >= balance_deadline {
            break (rep_counts, pri_counts);
        }
    };
    for (&nid, &reps) in &rep_counts {
        assert_eq!(
            reps, 4,
            "node {nid} must hold exactly 4 replicas after 6-node rebalance: {rep_counts:?}"
        );
    }
    for (&nid, &pris) in &pri_counts {
        assert!(
            (1..=2).contains(&pris),
            "node {nid} primary count {pris} outside balanced range 1..=2: {pri_counts:?}"
        );
    }

    // Wait deterministically for ALL 5 single-seed callers to discover and reach node 5
    // via `NotLeader` TLV redirects after rebalance before stopping load.
    wait_for(
        "all 5 single-seed callers discover and route to node 5 after rebalance",
        || {
            reached_node5
                .iter()
                .all(|flag| flag.load(Ordering::Acquire))
        },
    );

    let mut total_acked = 0u64;
    let mut total_redirects = 0u64;
    let mut caller_routes = Vec::with_capacity(5);
    for (routes, acked, redirects) in caller_guard.stop_and_collect() {
        assert!(acked > 0, "every caller must commit commands");
        total_acked += acked;
        total_redirects += redirects;
        caller_routes.push(routes);
    }

    let _ = sampler_guard.stop_and_collect();
    let violations = sampler_violations.lock().unwrap().clone();
    assert!(
        violations.is_empty(),
        "quorum durability invariant violated: {violations:?}"
    );
    let checks_done = sampler_checks.load(Ordering::Relaxed);
    assert!(
        checks_done > 0,
        "quorum durability sampler must observe live committed primaries"
    );

    // Every acknowledged idempotent command must be present in final state exactly once.
    for p in 0..PARTITIONS {
        let expected = expected_sums[p as usize].load(Ordering::SeqCst);
        let actual = direct_balance(&nodes, &keys[p as usize]);
        assert_eq!(
            actual, expected,
            "partition {p} final balance {actual} != acknowledged idempotent sum {expected}"
        );
    }

    // Wait for post-rebalance placement gossip to converge across all 6 nodes
    // before checking the settled `MAX_HOPS` bound and 0-hop steady state.
    wait_for(
        "post-rebalance placement gossip converges across all 6 nodes",
        || {
            let expected_primaries: Vec<(u32, u16)> = (0..PARTITIONS)
                .map(|p| {
                    let (idx, act) = find_primary(&nodes, p);
                    (act.info.record.epoch, nodes[idx].id)
                })
                .collect();
            nodes.iter().all(|n| {
                n.runtime.placement_snapshot().is_some_and(|snap| {
                    snap.entries.len() == PARTITIONS as usize
                        && expected_primaries
                            .iter()
                            .enumerate()
                            .all(|(p, &(ep, pri))| {
                                snap.entries.iter().any(|e| {
                                    e.partition == p as u32
                                        && e.epoch >= u64::from(ep)
                                        && e.primary == Some(pri)
                                })
                            })
                })
            })
        },
    );

    // Verify post-rebalance single-seed callers settle within MAX_HOPS and then hit in 0 hops.
    let book_guard = handle_book.read().unwrap();
    for (ci, routes) in caller_routes.iter_mut().enumerate() {
        // Warm once across all 8 partitions (each within MAX_HOPS).
        for p in 0..PARTITIONS {
            let mut hops = 0u32;
            let mut hinted_hop: Option<u16> = None;
            loop {
                let addr = if let Some(h) = hinted_hop.take()
                    && let Some(a) = routes.address(h)
                {
                    a.to_string()
                } else {
                    match routes.target(p) {
                        Target::Leader(_, a)
                        | Target::Member(_, a)
                        | Target::Answered(a)
                        | Target::Seed(a) => a.to_string(),
                        _ => panic!("caller {ci} had Target::Nowhere on p{p}"),
                    }
                };
                let (actual, handle) = book_guard.get(&addr).unwrap().clone();
                match answered(handle.query(keys[p as usize].as_str(), Query::Balance)) {
                    Outcome::Answer {
                        answer: Answer(val),
                        ..
                    } => {
                        assert_eq!(val, expected_sums[p as usize].load(Ordering::SeqCst));
                        routes.answered(p, Some(actual), &addr);
                        break;
                    }
                    Outcome::Refused(ref r) if r.code == RefusalCode::NotLeader => {
                        hops += 1;
                        assert!(
                            hops <= MAX_HOPS,
                            "caller {ci} needed {hops} > MAX_HOPS ({MAX_HOPS}) on settled p{p}"
                        );
                        let eo = refusal_to_entry(p, r, routes);
                        let (e_ref, own) = match &eo {
                            Some((e, o)) => (Some(e), *o),
                            None => (None, false),
                        };
                        let hop = routes.refused(p, actual, &addr, e_ref, own);
                        hinted_hop = hop.or_else(|| {
                            r.leader
                                .filter(|&l| l != actual && routes.address(l).is_some())
                        });
                    }
                    other => {
                        panic!("unexpected settled query outcome on p{p}: {other:?}");
                    }
                }
            }
        }
        // Second full sweep must hit every primary directly in 0 hops. A
        // partition whose earlier requests always landed on its primary by
        // luck may still hold `Target::Answered` without a cached `Entry`; if
        // another partition overwrote `answered`, one redirect teaches its
        // `Entry`, after which `Target::Leader` must hit in 0 hops.
        for p in 0..PARTITIONS {
            let addr = match routes.target(p) {
                Target::Leader(_, a) => a.to_string(),
                Target::Answered(a) => {
                    let a = a.to_string();
                    let (actual, handle) = book_guard.get(&a).unwrap().clone();
                    match answered(handle.query(keys[p as usize].as_str(), Query::Balance)) {
                        Outcome::Answer {
                            answer: Answer(val),
                            ..
                        } => {
                            assert_eq!(val, expected_sums[p as usize].load(Ordering::SeqCst));
                            continue;
                        }
                        Outcome::Refused(ref r) if r.code == RefusalCode::NotLeader => {
                            let eo = refusal_to_entry(p, r, routes);
                            let (e_ref, own) = match &eo {
                                Some((e, o)) => (Some(e), *o),
                                None => (None, false),
                            };
                            let _ = routes.refused(p, actual, &a, e_ref, own);
                            match routes.target(p) {
                                Target::Leader(_, la) => la.to_string(),
                                other => panic!(
                                    "caller {ci} partition {p} did not learn Leader after 1 redirect: {other:?}"
                                ),
                            }
                        }
                        other => {
                            panic!(
                                "settled caller {ci} p{p} unexpected outcome via Target::Answered: {other:?}"
                            );
                        }
                    }
                }
                other => {
                    panic!("caller {ci} partition {p} not settled to Leader/Answered: {other:?}")
                }
            };
            let mut cur_addr = addr;
            let deadline = Instant::now() + PATIENCE;
            loop {
                let (actual, handle) = book_guard.get(&cur_addr).unwrap().clone();
                match answered(handle.query(keys[p as usize].as_str(), Query::Balance)) {
                    Outcome::Answer {
                        answer: Answer(val),
                        ..
                    } => {
                        assert_eq!(val, expected_sums[p as usize].load(Ordering::SeqCst));
                        break;
                    }
                    Outcome::Refused(ref r)
                        if r.code == RefusalCode::NotLeader && Instant::now() < deadline =>
                    {
                        let eo = refusal_to_entry(p, r, routes);
                        let (e_ref, own) = match &eo {
                            Some((e, o)) => (Some(e), *o),
                            None => (None, false),
                        };
                        let _ = routes.refused(p, actual, &cur_addr, e_ref, own);
                        if let Target::Leader(_, la) = routes.target(p) {
                            cur_addr = la.to_string();
                        } else {
                            std::thread::sleep(Duration::from_millis(15));
                        }
                    }
                    Outcome::Refused(ref r)
                        if matches!(r.code, RefusalCode::Unavailable | RefusalCode::Overloaded)
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    other => {
                        panic!("settled caller {ci} p{p} did not hit primary directly: {other:?}")
                    }
                }
            }
        }
    }
    drop(book_guard);

    println!(
        "fleet_move: acked={total_acked} redirects={total_redirects} durability_checks={checks_done} \
         p_bak_snap_chunks={}",
        snap_chunks_after.len()
    );

    for node in nodes {
        node.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Test 2: View lifecycle across a partition move (rebuild on target,
//         source data cleared & tombstone preserved across restart)
// ---------------------------------------------------------------------------

struct BalancesProjection;

impl Projection<Ledger> for BalancesProjection {
    fn name(&self) -> &str {
        "balances"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(amount) = fact {
            let acct = String::from_utf8_lossy(key);
            out.put(format!("acct/{acct}"), format!("{lsn}:{amount}"));
        }
    }
}

struct GateInbound {
    inner: Arc<dyn Inbound>,
    cut: Arc<AtomicBool>,
}

impl Inbound for GateInbound {
    fn deliver(&self, version: u16, message: Bytes) {
        if !self.cut.load(Ordering::SeqCst) {
            self.inner.deliver(version, message);
        }
    }

    fn deliver_deferred(&self, version: u16, message: Bytes) -> Option<u32> {
        if self.cut.load(Ordering::SeqCst) {
            None
        } else {
            self.inner.deliver_deferred(version, message)
        }
    }

    fn wake_batch(&self, targets: &[u32]) {
        if !self.cut.load(Ordering::SeqCst) {
            self.inner.wake_batch(targets);
        }
    }

    fn placement(&self) -> KeyPlacement {
        self.inner.placement()
    }

    fn peer_refused(&self, why: String) {
        self.inner.peer_refused(why);
    }
}

struct GateLinks {
    inner: TcpLinks,
    cut: Arc<AtomicBool>,
}

impl PeerLinks for GateLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        self.inner.start(Arc::new(GateInbound {
            inner: inbound,
            cut: self.cut.clone(),
        }))
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.inner.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if self.cut.load(Ordering::SeqCst) {
            return false;
        }
        self.inner.send(to, version, message)
    }

    fn set_spin(&self, spin: Duration) {
        self.inner.set_spin(spin);
    }

    fn bound_failure_detection(&self, within: Duration) {
        self.inner.bound_failure_detection(within);
    }

    fn versions(&self, into: &mut [u16]) {
        self.inner.versions(into);
    }

    fn version(&self, node: u16) -> u16 {
        self.inner.version(node)
    }

    fn peer(&self, node: u16, address: Option<&str>) {
        self.inner.peer(node, address);
    }

    fn stop(&self) {
        self.inner.stop();
    }
}

#[test]
fn moved_partition_view_rebuilds_on_target_and_source_forgets_cleanly() {
    let cluster_id = 7_702;
    let root = TempDir::new("move-view");
    let dirs: Vec<PathBuf> = (0..4).map(|i| root.sub(&format!("n{i}"))).collect();

    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let formation: Vec<Member> = (0..3u16)
        .map(|i| full_member(i, 0, addrs[usize::from(i)]))
        .collect();

    let mut nodes: Vec<Option<Runtime<Ledger>>> = Vec::new();
    for (i, listener) in listeners.into_iter().enumerate() {
        let id = i as u16;
        let links = Arc::new(TcpLinks::listen(id, listener, LinkConfig::default()).unwrap());
        let mut cfg = GroupConfig::new(cluster_id, id, 3, SEED)
            .with_formation_members(formation.clone())
            .with_peer_address(addrs[i].to_string());
        cfg.new_group = true;
        cfg.tune = small_log_quick;
        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| c.snapshot_every = 8)
            .storage(DirStorage::open(&dirs[i]).unwrap())
            .view(|_| {
                Ok((
                    Box::new(BalancesProjection) as Box<dyn Projection<Ledger>>,
                    Box::new(MemViewStore::new()) as Box<dyn ViewStore>,
                ))
            })
            .group(cfg, links)
            .start()
            .unwrap();
        nodes.push(Some(rt));
    }

    let deposit_on_initial =
        |nodes: &[Option<Runtime<Ledger>>], key: &str, idem: u128, amt: u64| {
            let deadline = Instant::now() + SETTLE;
            loop {
                assert!(Instant::now() < deadline, "deposit({key}) timed out");
                for rt in nodes.iter().take(3).flatten() {
                    if let Outcome::Accepted { position, .. } = answered(rt.handle().command_once(
                        key,
                        IdemKey(idem),
                        Command::Deposit(amt),
                    )) {
                        return position.lsn;
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        };

    // Commit 2 initial deposits while `base == 0` so node 3 can attach its view cleanly
    // before falling behind snapshot release.
    let init_lsn1 = deposit_on_initial(&nodes, "alice", 1, 10);
    let init_lsn2 = deposit_on_initial(&nodes, "bob", 2, 20);
    assert!(init_lsn2 > init_lsn1);

    // Identify primary and a backup source to replace with node 3.
    let (primary_idx, primary_rec) = {
        let deadline = Instant::now() + SETTLE;
        loop {
            if let Some((idx, rec)) = nodes.iter().enumerate().find_map(|(i, slot)| {
                let rt = slot.as_ref()?;
                let act = rt.members(0).ok()?.active()?.clone();
                (act.consensus_role == Role::Primary).then_some((i, act.info.record))
            }) {
                break (idx, rec);
            }
            assert!(Instant::now() < deadline, "no primary");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let source_idx = (primary_idx + 1) % 3;
    let source_node = source_idx as u16;
    let healthy_idx = (primary_idx + 2) % 3;

    wait_for("initial 3 views catch up through init_lsn2", || {
        nodes.iter().flatten().all(|rt| {
            rt.handle()
                .view("balances")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= init_lsn2)
        })
    });

    // Start node 3 directly with `BalancesProjection` attached while partition 0
    // is still unheld, verify `StoreError::NotHeld(0)` before join, and join live
    // as learner replacing `source_node` without any intermediate restart.
    let l3 = bind_ephemeral();
    let addr3 = l3.local_addr().unwrap();
    let cut_n3 = Arc::new(AtomicBool::new(false));
    let links3_v: Arc<dyn PeerLinks> = Arc::new(GateLinks {
        inner: TcpLinks::listen(3, l3, LinkConfig::default()).unwrap(),
        cut: cut_n3.clone(),
    });
    let mut cfg3_v = GroupConfig::node(cluster_id, 3, SEED).with_peer_address(addr3.to_string());
    cfg3_v.tune = small_log_quick;
    let n3 = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| c.snapshot_every = 8)
        .storage(DirStorage::open(&dirs[3]).unwrap())
        .view(|_| {
            Ok((
                Box::new(BalancesProjection) as Box<dyn Projection<Ledger>>,
                Box::new(MemViewStore::new()) as Box<dyn ViewStore>,
            ))
        })
        .group(cfg3_v, links3_v)
        .start()
        .unwrap();
    let v_pre_join = n3
        .handle()
        .view("balances")
        .expect("view handle available on unheld node");
    assert!(!v_pre_join.held(0));
    assert!(matches!(
        v_pre_join.get(0, b"acct/alice"),
        Err(zr_core::StoreError::NotHeld(0))
    ));
    assert!(matches!(
        n3.rebuild_view(0, "balances"),
        Err(MembershipError::NotHeld(0))
    ));
    let joined3 = n3
        .join(
            0,
            primary_rec,
            LearnerMove {
                replace: Some((source_node, 0)),
            },
        )
        .unwrap();
    let stint3 = joined3.stint;
    assert!(v_pre_join.held(0));
    wait_for("learner node 3 catches up to initial commits", || {
        n3.members(0)
            .ok()
            .and_then(|pm| pm.active().cloned())
            .is_some_and(|a| a.readable >= init_lsn2.0)
    });
    wait_for("learner node 3 view catches up to init_lsn2", || {
        v_pre_join.checkpoint(0).is_ok_and(|cp| cp >= init_lsn2)
    });

    // Cut learner node 3 and advance the cluster past snapshot + log release so
    // node 3 catches up via snapshot install and skips its `"balances"` view.
    cut_n3.store(true, Ordering::SeqCst);
    let mut last_lsn = init_lsn2;
    for i in 1..=36u64 {
        let acct = match i % 3 {
            0 => "alice",
            1 => "bob",
            _ => "carol",
        };
        last_lsn = deposit_on_initial(&nodes, acct, u128::from(i + 10), 10 + i);
    }
    wait_for(
        "active replicas take snapshots and release batch 1 while learner is cut",
        || {
            (0..3).all(|idx| {
                let rep = dirs[idx].join("p0000").join("replica");
                log_released_past_one(&rep)
            })
        },
    );
    wait_for("healthy peer view catches up through last_lsn", || {
        nodes[healthy_idx]
            .as_ref()
            .unwrap()
            .handle()
            .view("balances")
            .and_then(|v| v.checkpoint(0).ok())
            .is_some_and(|cp| cp >= last_lsn)
    });

    // Reconnect learner node 3 -> installs snapshot and marks `"balances"` skipped.
    cut_n3.store(false, Ordering::SeqCst);
    wait_for(
        "learner node 3 installs snapshot and reports skipped balances view",
        || {
            n3.health()
                .followers
                .iter()
                .any(|(p, name, _)| *p == 0 && name == "balances")
        },
    );

    // Rebuild the skipped view on the pre-promotion learner target from the healthy peer's
    // view before promotion (`rebuild_view_from` seeds the unregistered learner directly).
    let v_healthy = nodes[healthy_idx]
        .as_ref()
        .unwrap()
        .handle()
        .view("balances")
        .unwrap();
    let rebuilt = n3
        .rebuild_view_from(0, "balances", &v_healthy)
        .expect("target learner rebuilds skipped view from healthy source");
    assert!(rebuilt.checkpoint >= last_lsn);
    assert!(
        n3.health().is_ok(),
        "target node 3 health should be ok after pre-promotion view rebuild: {:?}",
        n3.health()
    );

    let v_target = n3.handle().view("balances").unwrap();
    for key in [b"acct/alice".as_slice(), b"acct/bob", b"acct/carol"] {
        assert_eq!(
            v_target.get(0, key).unwrap(),
            v_healthy.get(0, key).unwrap(),
            "target view mismatch for {:?}",
            String::from_utf8_lossy(key)
        );
    }

    // Promote node 3 replacing `source_node`.
    nodes.push(Some(n3));
    let m3 = full_member(3, stint3, addr3);
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(Instant::now() < deadline, "replace timed out");
        let Some(p_rt) = nodes.iter().flatten().find(|rt| {
            rt.members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.consensus_role == Role::Primary)
        }) else {
            std::thread::sleep(Duration::from_millis(15));
            continue;
        };
        match p_rt.change(
            0,
            MemberChange::Replace {
                old_node: source_node,
                old_stint: 0,
                new: m3.clone(),
            },
            DEFAULT_CHANGE_HOLD,
        ) {
            Ok(ChangeAccepted::UnderWay | ChangeAccepted::Done) => break,
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }

    // Wait for epoch 1 durable on [primary, healthy, 3] and retirement on `source_idx`.
    wait_for("epoch 1 durable on new 3 members", || {
        [primary_idx, healthy_idx, 3].iter().all(|&idx| {
            nodes[idx]
                .as_ref()
                .unwrap()
                .members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| {
                    a.info.role == MemberRole::Member
                        && a.info.record.epoch >= 1
                        && a.durable_epoch.is_some_and(|d| d >= 1)
                })
        })
    });
    // Now that node 3 is an authorized epoch-1 member, also prove peer-link `rebuild_view`
    // fetches cleanly over live TCP from a healthy epoch-1 peer.
    let peer_rebuilt = nodes[3]
        .as_ref()
        .unwrap()
        .rebuild_view(0, "balances")
        .expect("promoted target node 3 rebuilds view over live peer links");
    assert!(peer_rebuilt.checkpoint >= last_lsn);
    assert!(nodes[3].as_ref().unwrap().health().is_ok());
    wait_for("source node retires", || {
        matches!(
            nodes[source_idx].as_ref().unwrap().members(0),
            Ok(pm) if matches!(
                pm.state,
                PartitionSlotState::Retired { durable_epoch, .. } if durable_epoch >= 1
            )
        )
    });

    // Forget source: data files deleted, retired superblock pair retained.
    let forgot = nodes[source_idx].as_ref().unwrap().forget(0).unwrap();
    assert!(forgot.deleted_data);
    assert!(forgot.kept_tombstone);
    assert_eq!(forgot.epoch, Some(1));

    // A new post-move write flows into node 3's view while retired source stops tracking it.
    let deadline = Instant::now() + SETTLE;
    let after_lsn = loop {
        assert!(Instant::now() < deadline, "post-move deposit timed out");
        let mut accepted = None;
        for &idx in &[primary_idx, healthy_idx, 3] {
            if let Outcome::Accepted { position, .. } =
                answered(nodes[idx].as_ref().unwrap().handle().command_once(
                    "dave",
                    IdemKey(999),
                    Command::Deposit(777),
                ))
            {
                accepted = Some(position.lsn);
                break;
            }
        }
        if let Some(lsn) = accepted {
            break lsn;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    wait_for("promoted target view follows post-move commit", || {
        v_target.checkpoint(0).unwrap() >= after_lsn
            && v_healthy.checkpoint(0).unwrap() >= after_lsn
    });
    assert_eq!(
        v_target.get(0, b"acct/dave").unwrap(),
        v_healthy.get(0, b"acct/dave").unwrap()
    );
    let v_retired_src = nodes[source_idx]
        .as_ref()
        .unwrap()
        .handle()
        .view("balances")
        .unwrap();
    assert!(!v_retired_src.held(0));
    assert!(
        matches!(
            v_retired_src.get(0, b"acct/dave"),
            Err(zr_core::StoreError::NotHeld(0))
        ),
        "retired source view slot must detach and report StoreError::NotHeld(0)"
    );

    // Restart retired forgotten source from disk alone WITH the same view builder ->
    // boots cleanly as Retired+forgotten and reports StoreError::NotHeld(0).
    nodes[source_idx].take().unwrap().shutdown();
    let l_src = rebind(addrs[source_idx]);
    let links_src = Arc::new(TcpLinks::listen(source_node, l_src, LinkConfig::default()).unwrap());
    let mut cfg_src = GroupConfig::node(cluster_id, source_node, SEED)
        .with_peer_address(addrs[source_idx].to_string());
    cfg_src.tune = small_log_quick;
    let restarted_src = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| c.snapshot_every = 8)
        .storage(DirStorage::open(&dirs[source_idx]).unwrap())
        .view(|_| {
            Ok((
                Box::new(BalancesProjection) as Box<dyn Projection<Ledger>>,
                Box::new(MemViewStore::new()) as Box<dyn ViewStore>,
            ))
        })
        .group(cfg_src, links_src)
        .start()
        .unwrap();
    let v_restarted_src = restarted_src.handle().view("balances").unwrap();
    assert!(!v_restarted_src.held(0));
    assert!(matches!(
        v_restarted_src.get(0, b"acct/dave"),
        Err(zr_core::StoreError::NotHeld(0))
    ));
    assert!(matches!(
        restarted_src.members(0).unwrap().state,
        PartitionSlotState::Retired {
            durable_epoch: 1,
            forgotten: true,
            ..
        }
    ));
    let p0_dir = dirs[source_idx].join("p0000").join("replica");
    assert!(dir_files(&p0_dir.join("batches")).is_empty());
    assert!(dir_files(&p0_dir.join("snap")).is_empty());
    assert!(p0_dir.join("meta").join("superblock").is_file());
    assert!(p0_dir.join("meta").join("superblock.1").is_file());

    restarted_src.shutdown();
    for rt in nodes.into_iter().flatten() {
        rt.shutdown();
    }
}

struct CuttableLinks {
    inner: TcpLinks,
    inbound: Mutex<Option<Arc<dyn Inbound>>>,
    cut_consensus: AtomicBool,
}

impl CuttableLinks {
    fn new(me: u16, listener: TcpListener, peers: Vec<SocketAddr>) -> io::Result<Arc<Self>> {
        let inner = TcpLinks::new(me, listener, peers, LinkConfig::default())?;
        Ok(Arc::new(Self {
            inner,
            inbound: Mutex::new(None),
            cut_consensus: AtomicBool::new(false),
        }))
    }

    fn set_cut_consensus(&self, cut: bool) {
        self.cut_consensus.store(cut, Ordering::SeqCst);
    }

    fn inject_inbound(&self, msg: &Message) {
        let mut bytes = Vec::new();
        msg.encode_at(WIRE_V2, &mut bytes).unwrap();
        if let Some(inb) = self
            .inbound
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            inb.deliver(WIRE_V2, Bytes::from(bytes));
        }
    }
}

impl PeerLinks for CuttableLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        *self.inbound.lock().unwrap_or_else(|e| e.into_inner()) = Some(inbound.clone());
        self.inner.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.inner.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if self.cut_consensus.load(Ordering::SeqCst)
            && let Ok(msg) = Message::decode_at(version, &message)
            && !matches!(
                msg.body,
                Body::GossipPush { .. } | Body::GossipDigest { .. } | Body::GossipDiff { .. }
            )
        {
            return true;
        }
        self.inner.send(to, version, message)
    }

    fn send_batch(&self, to: u16, messages: &[(u16, Bytes)]) -> usize {
        if self.cut_consensus.load(Ordering::SeqCst) {
            for (v, b) in messages {
                let _ = self.send(to, *v, b.clone());
            }
            return messages.len();
        }
        self.inner.send_batch(to, messages)
    }

    fn set_spin(&self, spin: Duration) {
        self.inner.set_spin(spin);
    }

    fn bound_failure_detection(&self, within: Duration) {
        self.inner.bound_failure_detection(within);
    }

    fn versions(&self, into: &mut [u16]) {
        self.inner.versions(into);
    }

    fn version(&self, peer: u16) -> u16 {
        PeerLinks::version(&self.inner, peer)
    }

    fn peer(&self, node: u16, address: Option<&str>) {
        self.inner.peer(node, address);
    }

    fn stop(&self) {
        self.inner.stop();
    }
}

#[test]
fn primary_correction_is_level_triggered_and_read_confirmed_and_isolated_primary_raises_nothing() {
    use zero_rs_runtime::gossip::PlacementGossip;
    use zr_cluster::QueryMode;
    use zr_core::placement::Table as PlacementTable;

    const CLUSTER: u64 = 8801;
    const TABLE_INTERVAL_MS: u64 = 100;

    fn heartbeat_reads_quick(c: &mut ReplicaConfig) {
        c.heartbeat = 20 * MS;
        c.election_timeout = 500 * MS;
        c.request_timeout = 40 * MS;
        c.query_mode = QueryMode::Quorum;
    }

    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut links_vec: Vec<Arc<CuttableLinks>> = Vec::with_capacity(3);
    let mut runtimes: Vec<Runtime<Ledger>> = Vec::with_capacity(3);

    let gossip_cfg = GossipConfig {
        table_interval_ns: TABLE_INTERVAL_MS * MS,
        ..GossipConfig::default()
    };

    for (me, listener) in listeners.into_iter().enumerate() {
        let me_u16 = me as u16;
        let links = CuttableLinks::new(me_u16, listener, addrs.clone()).unwrap();
        let mut gcfg = GroupConfig::new(CLUSTER, me_u16, 3, SEED).with_gossip_config(gossip_cfg);
        gcfg.new_group = true;
        gcfg.tune = heartbeat_reads_quick;
        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .memory()
            .group(gcfg, links.clone())
            .start()
            .unwrap();
        links_vec.push(links);
        runtimes.push(rt);
    }

    // Wait for a stable primary in normal status and execute one write so all
    // three replicas settle on epoch 0 and publish their initial own entry.
    let deadline = Instant::now() + SETTLE;
    let primary_idx = loop {
        assert!(
            Instant::now() < deadline,
            "3-node group did not elect a primary"
        );
        let mut found = None;
        for (i, rt) in runtimes.iter().enumerate() {
            let call = rt
                .handle()
                .command(b"acct/corr".as_slice(), Command::Deposit(10));
            if matches!(call.wait_timeout(PATIENCE), Ok(Outcome::Accepted { .. })) {
                found = Some(i);
                break;
            }
        }
        if let Some(p) = found {
            break p;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let primary_node = primary_idx as u16;

    // Wait for all 3 nodes' placement tables to hold epoch 0, count 0, primary == Some(primary_node).
    wait_for("initial placement table convergence", || {
        runtimes.iter().all(|rt| {
            rt.admin()
                .and_then(|a| a.placement())
                .and_then(|s| s.entries.into_iter().find(|e| e.partition == 0))
                .is_some_and(|e| e.epoch == 0 && e.count == 0 && e.primary == Some(primary_node))
        })
    });
    let stable_view = runtimes[primary_idx]
        .members(0)
        .unwrap()
        .active()
        .unwrap()
        .view;

    let make_push = |from: u16, to: u16, entry: PlacementEntry| -> Message {
        let mut pg = PlacementGossip::new(
            from,
            CLUSTER,
            SEED,
            PlacementTable::new(1).unwrap(),
            gossip_cfg,
        )
        .unwrap();
        let (_, mut msgs) = pg.note_own_partition(entry, &[to]).unwrap();
        msgs.remove(0).message
    };

    // 1. Push a disagreeing higher-ranked entry (`epoch = 99, count = 0`, wrong
    //    member/primary) into a backup while the primary stays in `stable_view`
    //    with no role or membership change. Assert convergence across all 3
    //    nodes to `count = 1, epoch = 0, primary = Some(primary_node)` within
    //    `3 * table_interval` + one read round.
    let backup_idx = (primary_idx + 1) % 3;
    let other_backup = ((primary_idx + 2) % 3) as u16;
    let planted_wrong = PlacementEntry::new(
        0,
        0,
        99,
        Some(7),
        Some(other_backup),
        vec![
            PlacementMember::new(
                other_backup,
                0,
                vec![PlacementAddress::new(USE_CLIENT, "127.0.0.1:19999").unwrap()],
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let push_msg = make_push(other_backup, backup_idx as u16, planted_wrong);
    let planted_at = Instant::now();
    links_vec[backup_idx].inject_inbound(&push_msg);

    // Bound: 3 * table_interval (300 ms) + 1 read round (~40 ms) + small OS
    // scheduling slack on shared CI cores.
    let bound = Duration::from_millis(3 * TABLE_INTERVAL_MS + 250);
    let conv_deadline = planted_at + bound;
    loop {
        let all_corrected = runtimes.iter().all(|rt| {
            rt.admin()
                .and_then(|a| a.placement())
                .and_then(|s| s.entries.into_iter().find(|e| e.partition == 0))
                .is_some_and(|e| e.count == 1 && e.epoch == 0 && e.primary == Some(primary_node))
        });
        if all_corrected {
            break;
        }
        assert!(
            Instant::now() < conv_deadline,
            "fleet failed to correct planted entry within {:?}: {:?}",
            bound,
            runtimes
                .iter()
                .map(|rt| rt.admin().unwrap().placement().unwrap().entries)
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let after_view = runtimes[primary_idx]
        .members(0)
        .unwrap()
        .active()
        .unwrap()
        .view;
    assert_eq!(after_view, stable_view);

    // 2. Partition the primary from all consensus messages (so `Replica::read`
    //    cannot gather a heartbeat quorum), inject a higher-ranked disagreeing
    //    entry (`count = 2, epoch = 50`) directly into the isolated primary,
    //    and verify that after `3 * table_interval` it has NOT raised `count`.
    for l in &links_vec {
        l.set_cut_consensus(true);
    }
    let planted_isolated = PlacementEntry::new(
        0,
        2,
        50,
        Some(3),
        Some(other_backup),
        vec![
            PlacementMember::new(
                other_backup,
                0,
                vec![PlacementAddress::new(USE_CLIENT, "127.0.0.1:19998").unwrap()],
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let push_isolated = make_push(backup_idx as u16, primary_node, planted_isolated);
    links_vec[primary_idx].inject_inbound(&push_isolated);

    std::thread::sleep(Duration::from_millis(3 * TABLE_INTERVAL_MS + 120));
    let isolated_entry = runtimes[primary_idx]
        .admin()
        .unwrap()
        .placement()
        .unwrap()
        .entries
        .into_iter()
        .find(|e| e.partition == 0)
        .unwrap();
    assert_eq!(
        (isolated_entry.count, isolated_entry.epoch),
        (2, 50),
        "primary whose Replica::read cannot confirm quorum must never raise count: {isolated_entry:?}"
    );

    for rt in runtimes {
        rt.shutdown();
    }
}

#[test]
fn formatted_runtime_reads_fleet_block_persists_and_reloads_hints_and_empty_node_serves_formation_and_picks_feeder()
 {
    use zero_rs_runtime::fleet::{FLEET_HINTS_NAME, decode_fleet_hints};
    use zr_core::placement::Source;

    let cluster_id = 7_926;
    let partitions = 2u32;
    let root = TempDir::new("fleet-e2e-206");

    // Bind 3 holder listeners (nodes 0..2) plus 1 empty node listener (node 3).
    let holder_listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let holder_addrs: Vec<SocketAddr> = holder_listeners
        .iter()
        .map(|l| l.local_addr().unwrap())
        .collect();
    let empty_listener_initial = bind_ephemeral();
    let empty_addr_initial = empty_listener_initial.local_addr().unwrap();

    let fleet_members: Vec<FleetMember> = (0..3u16)
        .map(|n| {
            FleetMember::new(
                n,
                holder_addrs[usize::from(n)].to_string(),
                Some(client_addr(n)),
                None,
            )
            .unwrap()
        })
        .collect();
    let formation = FleetBlock::formation_from_ring(&fleet_members, partitions, REPLICAS).unwrap();

    // Format nodes 0..=3 via `DirStorage::format_fleet` (`fleet.block` + `fleet.block.1`).
    let dirs: Vec<PathBuf> = (0..4).map(|n| root.sub(&format!("n{n}"))).collect();
    for n in 0..4u16 {
        let storage = DirStorage::open(&dirs[usize::from(n)]).unwrap();
        let block = FleetBlock {
            generation: 1,
            cluster_id,
            node_id: n,
            partitions,
            routing_seed: SEED,
            partition_rule: PartitionRule::WholeKey,
            formatted_at_ms: 1_700_000_206_000,
            formation: formation.clone(),
        };
        storage.format_fleet(&block).unwrap();
    }

    // 1. Validate startup checks against `fleet.block` BEFORE any `partitions` file is created:
    //    wrong `cluster_id`, wrong `node_id`, wrong `partitions`, and wrong `routing_seed`
    //    must all fail startup without creating `partitions`.
    let make_dummy_links = |me: u16| -> Arc<dyn PeerLinks> {
        let l = bind_ephemeral();
        Arc::new(TcpLinks::listen(me, l, LinkConfig::default()).unwrap())
    };
    let wrong_cluster = Runtime::builder(Ledger)
        .partitions(partitions)
        .storage(DirStorage::open(&dirs[3]).unwrap())
        .group(
            GroupConfig::node(cluster_id + 1, 3, SEED),
            make_dummy_links(3),
        )
        .start();
    assert!(
        matches!(wrong_cluster, Err(ref e) if e.to_string().contains("cluster_id")),
        "expected cluster_id mismatch refusal, got {}",
        wrong_cluster
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    );
    let wrong_node = Runtime::builder(Ledger)
        .partitions(partitions)
        .storage(DirStorage::open(&dirs[3]).unwrap())
        .group(GroupConfig::node(cluster_id, 2, SEED), make_dummy_links(2))
        .start();
    assert!(
        matches!(wrong_node, Err(ref e) if e.to_string().contains("node_id")),
        "expected node_id mismatch refusal, got {}",
        wrong_node.err().map(|e| e.to_string()).unwrap_or_default()
    );
    let wrong_parts = Runtime::builder(Ledger)
        .partitions(partitions + 2)
        .storage(DirStorage::open(&dirs[3]).unwrap())
        .group(GroupConfig::node(cluster_id, 3, SEED), make_dummy_links(3))
        .start();
    assert!(
        matches!(wrong_parts, Err(ref e) if e.to_string().contains("partitions")),
        "expected partitions mismatch refusal, got {}",
        wrong_parts.err().map(|e| e.to_string()).unwrap_or_default()
    );
    let wrong_seed = Runtime::builder(Ledger)
        .partitions(partitions)
        .storage(DirStorage::open(&dirs[3]).unwrap())
        .group(
            GroupConfig::node(cluster_id, 3, RoutingSeed::from_bytes([99; 16])),
            make_dummy_links(3),
        )
        .start();
    assert!(
        matches!(wrong_seed, Err(ref e) if e.to_string().contains("routing_seed")),
        "expected routing_seed mismatch refusal, got {}",
        wrong_seed.err().map(|e| e.to_string()).unwrap_or_default()
    );
    assert!(
        !dirs[3].join("partitions").exists(),
        "failed fleet.block validation must never create `partitions`"
    );

    // 2. Start empty node 3 BEFORE starting nodes 0..2 so zero gossip has occurred,
    //    and verify that empty node 3 answers unheld requests with formation routes!
    let fast_gossip = GossipConfig {
        table_interval_ns: 40 * MS,
        hint_flush_interval_ns: 80 * MS,
        ..GossipConfig::default()
    };
    let empty_links_1 =
        Arc::new(TcpLinks::listen(3, empty_listener_initial, LinkConfig::default()).unwrap());
    let empty_cfg_1 = GroupConfig::node(cluster_id, 3, SEED)
        .with_peer_address(empty_addr_initial.to_string())
        .with_client_address(client_addr(3))
        .with_gossip_config(fast_gossip);
    let empty_rt_1 = Runtime::builder(Ledger)
        .partitions(partitions)
        .storage(DirStorage::open(&dirs[3]).unwrap())
        .group(empty_cfg_1, empty_links_1.clone() as Arc<dyn PeerLinks>)
        .start()
        .unwrap();

    let key_p0 = key_for_partition(partitions, 0);
    match empty_rt_1
        .handle()
        .query(key_p0.as_str(), Query::Balance)
        .wait()
    {
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader, "{refusal:?}");
            assert_eq!(refusal.partition, Some(0));
            let route = refusal
                .route
                .expect("empty node must serve formation RefusalRoute before any gossip");
            assert_eq!(route.epoch, Some(0));
            assert!(!route.own);
            let mut got_members = route.members.clone();
            got_members.sort_by_key(|(id, _)| *id);
            assert_eq!(
                got_members,
                vec![
                    (0, client_addr(0)),
                    (1, client_addr(1)),
                    (2, client_addr(2)),
                ]
            );
        }
        other => panic!("expected formation NotLeader refusal from empty node, got {other:?}"),
    }
    let snap_before_gossip = empty_rt_1.placement_snapshot().unwrap();
    assert!(
        snap_before_gossip
            .entries
            .iter()
            .all(|e| e.source == Source::Formation && e.primary.is_none()),
        "{snap_before_gossip:?}"
    );

    // 3. Boot holder nodes 0..2 and form partitions 0..2. Do NOT manually wire any
    //    `links.peer` on empty node 3: `GroupGossip::refresh_feeder` + `pick_feeder`
    //    must open the single feeder link automatically, learn elected primaries via
    //    gossip, and flush `fleet.hints` onto disk!
    let observer = Arc::new(WireObserver::default());
    let mut holders: Vec<FleetNode> = holder_listeners
        .into_iter()
        .enumerate()
        .map(|(i, listener)| {
            FleetNode::start(
                cluster_id,
                i as u16,
                partitions,
                dirs[i].clone(),
                listener,
                observer.clone(),
            )
        })
        .collect();
    for (p_idx, ring_members) in formation.iter().enumerate() {
        let p = p_idx as PartitionId;
        let members = Members::from_vec(
            ring_members
                .iter()
                .map(|fm| full_member(fm.node_id, 0, holder_addrs[usize::from(fm.node_id)]))
                .collect(),
        )
        .unwrap();
        for fm in ring_members {
            holders[usize::from(fm.node_id)]
                .runtime
                .new_group(p, members.clone())
                .unwrap();
        }
    }
    let (p0_primary_idx, _) = find_primary(&holders, 0);
    let p0_primary_id = holders[p0_primary_idx].id;

    wait_for(
        "empty node 3 learns elected primaries over its single feeder link and writes fleet.hints",
        || {
            assert!(
                empty_links_1.peer_count() <= 1,
                "empty node must maintain at most one feeder link, got {}",
                empty_links_1.peer_count()
            );
            let learned = empty_rt_1.placement_snapshot().is_some_and(|snap| {
                snap.entries
                    .iter()
                    .all(|e| e.primary.is_some() && e.source == Source::Sent)
            });
            let persisted = std::fs::read(dirs[3].join(FLEET_HINTS_NAME))
                .ok()
                .and_then(|raw| decode_fleet_hints(&raw).ok())
                .is_some_and(|(c, t)| {
                    c == cluster_id
                        && t.get(0).and_then(|e| e.entry().leader()) == Some(p0_primary_id)
                });
            learned && persisted
        },
    );

    let raw_hints = std::fs::read(dirs[3].join(FLEET_HINTS_NAME)).unwrap();
    let (hint_cluster, hint_table) = decode_fleet_hints(&raw_hints).unwrap();
    assert_eq!(hint_cluster, cluster_id);
    assert_eq!(
        hint_table.get(0).unwrap().entry().leader(),
        Some(p0_primary_id)
    );

    // 4. Shut down empty node 3 AND all holders 0..2, then restart empty node 3
    //    completely isolated (with zero live peers reachable!). It must reload
    //    `fleet.hints` at startup (`Source::Hint`) and immediately answer `NotLeader`
    //    naming the persisted primary!
    empty_rt_1.shutdown();
    for h in holders.drain(..) {
        h.shutdown();
    }

    let isolated_listener = bind_ephemeral();
    let isolated_addr = isolated_listener.local_addr().unwrap();
    let empty_links_2 =
        Arc::new(TcpLinks::listen(3, isolated_listener, LinkConfig::default()).unwrap());
    let empty_cfg_2 = GroupConfig::node(cluster_id, 3, SEED)
        .with_peer_address(isolated_addr.to_string())
        .with_client_address(client_addr(3));
    let empty_rt_2 = Runtime::builder(Ledger)
        .partitions(partitions)
        .storage(DirStorage::open(&dirs[3]).unwrap())
        .group(empty_cfg_2, empty_links_2 as Arc<dyn PeerLinks>)
        .start()
        .unwrap();

    let reloaded_snap = empty_rt_2.placement_snapshot().unwrap();
    let p0_reloaded = reloaded_snap
        .entries
        .iter()
        .find(|e| e.partition == 0)
        .unwrap();
    assert_eq!(p0_reloaded.source, Source::Hint, "{p0_reloaded:?}");
    assert_eq!(p0_reloaded.primary, Some(p0_primary_id));

    match empty_rt_2
        .handle()
        .query(key_p0.as_str(), Query::Balance)
        .wait()
    {
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader);
            assert_eq!(refusal.leader, Some(p0_primary_id));
            let route = refusal.route.expect("reloaded hint route");
            assert_eq!(
                route.address.as_deref(),
                Some(client_addr(p0_primary_id).as_str())
            );
        }
        other => panic!("expected reloaded Hint NotLeader refusal, got {other:?}"),
    }

    empty_rt_2.shutdown();
}
