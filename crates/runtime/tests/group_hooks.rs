//! End-to-end integration tests for replication-group runtime hooks:
//! per-partition segment archiving (peer repair and primary-only overload),
//! disk checkpoint transfer hub (`PrepareOk` store-position propagation, CL5
//! checking, `Now` admission pacing, and log truncation floor), per-partition
//! blob replication hub, placement gossip convergence, graceful leadership
//! transfer and planners, online skipped-view rebuild, and group-mode
//! partition residents (`N1 -> E -> N2`, `IN_POLL` wake-ups, `IDLE_POLL_EVERY`,
//! failure isolation, and committed round hand-off parity).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    ARCHIVE_CAUSE, ActiveMembers, AddressUse, ArchiveFollowerConfig, ArchiveFollowerHealth,
    ArchiveRole, Call, ChangeError, DEFAULT_CHANGE_HOLD, DeviceTransferConfig, DirStorage,
    DiskTransferHub, GossipConfig, GroupConfig, Inbound, LearnerMove, Member, MemberAddress,
    MemberChange, MemberRole, MembershipError, Outcome, PeerLinks, RebuildViewResult,
    ReplicaConfig, Role, Runtime, TRANSFER_PACED_DETAIL, TransferError, TransferStatus,
    plan_drain_transfers, plan_leader_transfers,
};
use zr_archive::{Archive, ArchiveConfig, CutPolicy, HeadComparison, SecondCopy, compare_heads};
use zr_blob::{BlobConfig, FileBlobStore};
use zr_cluster::StorePosition;
use zr_core::placement::{Lists, Marks};
use zr_core::{Lsn, PartitionId, Projection, RefusalCode, RoutingSeed, Timestamp, ViewBatch};
use zr_io::{Faults, SimClock, SimDisk};
use zr_state::transfer::{DiskRoomLedger, PacingPlan};
use zr_store::{DiskViewConfig, DiskViewStore, FileViewStore, MemViewStore, ViewConfig};
use zr_testkit::inbox::{Command as InboxCommand, Inbox, Query as InboxQuery};
use zr_testkit::ledger::{Answer, Command, Fact, Ledger, Query};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(20);
const SETTLE: Duration = Duration::from_secs(60);

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn quick_blobs(c: &mut ReplicaConfig) {
    quick(c);
    c.replicates_blobs = true;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn fast_disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + SETTLE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

enum NetSlot {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

/// In-process peer mesh with deterministic per-node network cuts.
struct Net {
    nodes: Mutex<Vec<NetSlot>>,
    cut: Mutex<Vec<bool>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| NetSlot::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
        })
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
    }

    fn cut(&self, node: usize, cut: bool) {
        lock(&self.cut)[node] = cut;
    }

    fn restart(&self, node: usize) {
        lock(&self.nodes)[node] = NetSlot::Waiting(VecDeque::new());
    }
}

struct NetLinks {
    me: u16,
    net: Arc<Net>,
}

impl PeerLinks for NetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let slot = &mut nodes[usize::from(self.me)];
            let NetSlot::Waiting(waiting) =
                std::mem::replace(slot, NetSlot::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
        };
        for (version, message) in waiting {
            inbound.deliver(version, message);
        }
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        {
            let cut = lock(&self.net.cut);
            if cut[usize::from(self.me)] || cut.get(usize::from(to)).is_none_or(|&c| c) {
                return false;
            }
        }
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(NetSlot::Running(inbound)) => inbound.clone(),
                Some(NetSlot::Waiting(waiting)) if waiting.len() < 4096 => {
                    waiting.push_back((version, message));
                    return true;
                }
                _ => return false,
            }
        };
        inbound.deliver(version, message);
        true
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = NetSlot::Stopped;
    }
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("request did not settle within {PATIENCE:?}"))
}

fn ask_ledger(
    nodes: &[Runtime<Ledger>],
    mut send: impl FnMut(&Runtime<Ledger>) -> Outcome<Ledger>,
) -> (usize, Outcome<Ledger>) {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "no node accepted request");
        let outcome = send(&nodes[at]);
        let Outcome::Refused(ref refusal) = outcome else {
            return (at, outcome);
        };
        if let Some(hint) = refusal.leader.map(usize::from)
            && hint < nodes.len()
            && hint != at
        {
            at = hint;
        } else {
            at = (at + 1) % nodes.len();
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn deposit(nodes: &[Runtime<Ledger>], key: &str, amount: u64) -> (usize, Lsn) {
    let (leader, out) = ask_ledger(nodes, |rt| {
        answered(rt.handle().command(key, Command::Deposit(amount)))
    });
    match out {
        Outcome::Accepted { position, .. } => (leader, position.lsn),
        other => panic!("expected Accepted for deposit({key}, {amount}), got {other:?}"),
    }
}

fn balance(nodes: &[Runtime<Ledger>], key: &str) -> u64 {
    let (_, out) = ask_ledger(nodes, |rt| answered(rt.handle().query(key, Query::Balance)));
    match out {
        Outcome::Answer {
            answer: Answer(n), ..
        } => n,
        other => panic!("expected Balance for {key}, got {other:?}"),
    }
}

fn key_for_partition(partitions: u32, seed: RoutingSeed, target: PartitionId) -> String {
    let placement = zr_core::Partitioner::new(partitions, seed);
    for i in 0..10_000u32 {
        let candidate = format!("hook-k-{i}");
        if placement.partition_of(candidate.as_bytes()) == target {
            return candidate;
        }
    }
    panic!("no key found for partition {target}");
}

/// Simple projection mirroring every deposit onto `"last/<account>"` for
/// skipped-view rebuild verification.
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

// ---------------------------------------------------------------------------
// 1. Per-partition archive hook: peer backfill & primary-only overload
// ---------------------------------------------------------------------------

#[test]
fn archive_hook_backfills_corrupt_segment_from_peer_and_enforces_primary_only_overload() {
    // Part A: durable archiving, segment flush, and peer repair of a missing `.zra`.
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
    let archive_dirs: Vec<Arc<dyn zr_io::Dir>> = (0..3).map(|i| disks[i].dir("archive")).collect();

    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let arch_cfg = ArchiveFollowerConfig::new(
                ArchiveConfig::new(
                    0,
                    0,
                    CutPolicy {
                        max_segment_bytes: 512,
                        max_segment_age_ns: 0,
                    },
                    16 << 20,
                ),
                ArchiveRole::Backup,
            );
            let dir = archive_dirs[usize::from(me)].clone();
            let mut gcfg = GroupConfig::new(41, me, 3, GROUP_SEED)
                .with_archive_dirs(arch_cfg, move |_| Ok(dir.clone()));
            gcfg.new_group = true;
            gcfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    let mut leader = 0;
    for i in 1..=12u64 {
        let (l, _) = deposit(&nodes, "alice", i);
        leader = l;
    }

    // Wait for every node to archive all 12 records before flushing so all
    // peers cut identical segment boundaries before peer repair runs.
    for (idx, rt) in nodes.iter().enumerate() {
        wait_for("archive catches up before flush", || {
            rt.archive_stats(0)
                .is_some_and(|s| s.records_archived >= 12)
        });
        let _ = rt.archive_flush_segment(0);
        wait_for("archive closes flushed segment", || {
            rt.archive_stats(0)
                .is_some_and(|s| s.records_archived >= 12 && s.segments_closed >= 1)
        });
        assert_eq!(
            rt.archive_health(0),
            Some(ArchiveFollowerHealth::Healthy),
            "node {idx} archive should be healthy"
        );
        assert!(
            rt.archive_log_floor(0).is_some_and(|lsn| lsn >= Lsn(1)),
            "node {idx} archive log floor should advance"
        );
    }

    // Remove a closed `.zra` file from one backup node and trigger an immediate scrub.
    let backup = (leader + 1) % 3;
    let seg_name = archive_dirs[backup]
        .list()
        .unwrap()
        .into_iter()
        .find(|name| name.ends_with(".zra"))
        .expect("backup must have at least one closed .zra archive segment");
    archive_dirs[backup].remove(&seg_name).unwrap();

    let scrub = nodes[backup]
        .archive_scrub_now(0)
        .expect("archive_scrub_now succeeds");
    assert!(
        scrub.queued_repairs >= 1,
        "scrub must queue missing segment for peer repair: {scrub:?}"
    );

    // Wait for peer ArchiveSegRequest/ArchiveSegReply backfill to restore the segment.
    wait_for("peer archive repair completes", || {
        nodes[backup]
            .archive_stats(0)
            .is_some_and(|s| s.repairs_from_peer >= 1)
            && archive_dirs[backup].exists(&seg_name).unwrap_or(false)
    });
    assert_eq!(
        nodes[backup].archive_health(0),
        Some(ArchiveFollowerHealth::Healthy)
    );

    for rt in nodes {
        rt.shutdown();
    }

    // Part B: tiny local_max_bytes triggers primary-only Overloaded("archive")
    // while backups mark full_for_leader_pref without refusing or stepping down.
    let net2 = Net::new(3);
    let disks2: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
    let nodes2: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let arch_cfg = ArchiveFollowerConfig::new(
                ArchiveConfig::new(
                    0,
                    0,
                    CutPolicy {
                        max_segment_bytes: 200,
                        max_segment_age_ns: 0,
                    },
                    256,
                ),
                ArchiveRole::Backup,
            );
            let dir = disks2[usize::from(me)].dir("archive");
            let mut gcfg = GroupConfig::new(42, me, 3, GROUP_SEED)
                .with_archive_dirs(arch_cfg, move |_| Ok(dir.clone()));
            gcfg.new_group = true;
            gcfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(disks2[usize::from(me)].dir("node")))
                .group(gcfg, net2.links(me))
                .start()
                .unwrap()
        })
        .collect();

    let (primary2, _) = deposit(&nodes2, "cap-acct", 1);
    for rt in &nodes2 {
        let _ = rt.archive_flush_segment(0);
    }
    for i in 2..=12u64 {
        if nodes2[primary2].archive_overloaded(0) {
            break;
        }
        match answered(
            nodes2[primary2]
                .handle()
                .command("cap-acct", Command::Deposit(i)),
        ) {
            Outcome::Accepted { .. } => {}
            Outcome::Refused(ref r) if r.code == RefusalCode::Overloaded => break,
            other => panic!("unexpected outcome while filling archive: {other:?}"),
        }
        for rt in &nodes2 {
            let _ = rt.archive_flush_segment(0);
        }
    }

    wait_for(
        "primary reaches archive overload and backups reach full_for_leader_pref",
        || {
            for rt in &nodes2 {
                let _ = rt.archive_flush_segment(0);
            }
            nodes2[primary2].archive_overloaded(0)
                && nodes2.iter().all(|rt| rt.archive_full_for_leader_pref(0))
        },
    );

    // Primary refuses new commands with Overloaded("archive").
    let refused = answered(
        nodes2[primary2]
            .handle()
            .command("cap-acct", Command::Deposit(1)),
    );
    match refused {
        Outcome::Refused(r) => {
            assert_eq!(r.code, RefusalCode::Overloaded, "{r:?}");
            assert_eq!(r.detail, ARCHIVE_CAUSE, "{r:?}");
        }
        other => panic!("expected Overloaded(archive) on full primary, got {other:?}"),
    }

    // Backups report full_for_leader_pref without arming primary overload refusal,
    // and health surfaces the `"archive"` follower note without stopping the partition.
    for (idx, rt) in nodes2.iter().enumerate() {
        let h = rt.health();
        assert!(h.stopped.is_empty(), "node {idx} must stay running");
        assert!(
            h.followers
                .iter()
                .any(|(p, name, _)| *p == 0 && name == ARCHIVE_CAUSE),
            "node {idx} health missing archive note: {:?}",
            h.followers
        );
        if idx != primary2 {
            assert!(
                !rt.archive_overloaded(0),
                "backup node {idx} must not set archive_overloaded"
            );
            assert!(
                rt.archive_full_for_leader_pref(0),
                "backup node {idx} must set archive_full_for_leader_pref"
            );
        }
    }

    for rt in nodes2 {
        rt.shutdown();
    }
}

#[test]
fn full_archive_node_publishes_archive_full_mark_and_planner_ranks_it_last() {
    fn fast_gossip() -> GossipConfig {
        GossipConfig {
            table_interval_ns: 25 * MS,
            ..GossipConfig::default()
        }
    }

    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            // Node 0 has a tiny archive budget (`256` bytes -> full at 95%);
            // nodes 1 and 2 have plenty of archive room (`16 MiB`).
            let max_bytes = if me == 0 { 256 } else { 16 * 1024 * 1024 };
            let arch_cfg = ArchiveFollowerConfig::new(
                ArchiveConfig::new(
                    0,
                    0,
                    CutPolicy {
                        max_segment_bytes: 200,
                        max_segment_age_ns: 0,
                    },
                    max_bytes,
                ),
                ArchiveRole::Backup,
            );
            let dir = disks[usize::from(me)].dir("archive");
            let mut gcfg = GroupConfig::new(43, me, 3, GROUP_SEED)
                .with_archive_dirs(arch_cfg, move |_| Ok(dir.clone()))
                .with_gossip_config(fast_gossip());
            gcfg.new_group = true;
            gcfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    // Ensure node 0 is primary, then fill node 0's archive to >= 95% while
    // nodes 1 and 2 stay well below capacity.
    let (initial_primary, _) = deposit(&nodes, "rank-acct", 1);
    if initial_primary != 0 {
        wait_for("transfer leadership to node 0", || {
            nodes[initial_primary].transfer_leadership(0, 0).is_ok()
        });
        wait_for("node 0 becomes primary", || {
            nodes[0]
                .members(0)
                .ok()
                .and_then(|m| m.active().map(|a| a.consensus_role == Role::Primary))
                .unwrap_or(false)
        });
    }

    let mut next_amt = 2u64;
    wait_for("node 0 archive becomes full while peers keep room", || {
        if !nodes[0].archive_full_for_leader_pref(0) && !nodes[0].archive_overloaded(0) {
            match answered(
                nodes[0]
                    .handle()
                    .command("rank-acct", Command::Deposit(next_amt)),
            ) {
                Outcome::Accepted { .. } => {
                    next_amt += 1;
                }
                Outcome::Refused(ref r) if r.code == RefusalCode::Overloaded => {}
                other => panic!("unexpected outcome while filling node 0 archive: {other:?}"),
            }
        }
        for rt in &nodes {
            let _ = rt.archive_flush_segment(0);
        }
        nodes[0].archive_full_for_leader_pref(0)
            && !nodes[1].archive_full_for_leader_pref(0)
            && !nodes[2].archive_full_for_leader_pref(0)
    });

    // Wait (bounded to 3s so fail-first fails promptly) for placement gossip to
    // publish `archive_full == true` on node 0 across every node's snapshot.
    let gossip_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let converged = nodes.iter().all(|rt| {
            let Some(snap) = rt.placement_snapshot() else {
                return false;
            };
            let n0 = snap.nodes.iter().find(|n| n.node == 0);
            let n1 = snap.nodes.iter().find(|n| n.node == 1);
            let n2 = snap.nodes.iter().find(|n| n.node == 2);
            n0.is_some_and(|n| n.archive_full)
                && n1.is_some_and(|n| !n.archive_full)
                && n2.is_some_and(|n| !n.archive_full)
        });
        if converged {
            break;
        }
        assert!(
            Instant::now() < gossip_deadline,
            "placement gossip never published archive_full=true for node 0: {:?}",
            nodes[0].placement_snapshot()
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    // Build `Lists` + `Marks` from the converged placement snapshot and verify
    // both `preferred_leaders` and `plan_leader_transfers` steer leadership off
    // archive-full node 0 onto node 1 or 2.
    let snap = nodes[1].placement_snapshot().unwrap();
    let mut lists = Lists::new(vec![vec![0, 1, 2]]).unwrap();
    lists.set_leader(0, Some(0)).unwrap();
    let mut marks = Marks::new();
    for n in &snap.nodes {
        let entry = zr_core::placement::NodeEntry::new(
            n.node,
            n.version,
            n.counter,
            n.draining,
            n.caught_up,
            n.unheard.clone(),
        )
        .unwrap()
        .with_archive_full(n.archive_full);
        marks.insert(entry);
    }
    let preferred = zr_core::placement::preferred_leaders(43, &lists, &marks);
    assert!(
        matches!(preferred.get(0), Some(1 | 2)),
        "preferred_leaders must rank archive-full node 0 last, got {:?}",
        preferred.get(0)
    );
    let plan = plan_leader_transfers(43, &lists, &marks, &[Some(0)]);
    assert_eq!(plan.len(), 1, "expected transfer off node 0, got {plan:?}");
    let (part, target) = plan[0];
    assert_eq!(part, 0);
    assert_ne!(target, 0);

    wait_for("transfer leadership off full-archive node 0", || {
        nodes[0].transfer_leadership(0, target).is_ok()
    });
    let (new_leader, _) = deposit(&nodes, "rank-acct", 100);
    assert_ne!(new_leader, 0);

    for rt in nodes {
        rt.shutdown();
    }
}

fn quick_archive_snap(c: &mut ReplicaConfig) {
    c.heartbeat = 15 * MS;
    c.election_timeout = 220 * MS;
    c.request_timeout = 6 * MS;
    c.max_batches = 64;
    c.release_step = 2;
}

fn batch_firsts(disk: &SimDisk) -> Vec<u64> {
    let mut out: Vec<u64> = disk
        .dir("node/p0000/replica/batches")
        .list()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|name| zr_store::batches::batch_of(&name))
        .collect();
    out.sort_unstable();
    out
}

fn has_part_file(dir: &Arc<dyn zr_io::Dir>) -> bool {
    dir.list()
        .unwrap_or_default()
        .iter()
        .any(|name| name.ends_with(".part"))
}

fn pad_group(nodes: &[Runtime<Ledger>], key: &str, bytes: usize) -> (usize, Lsn) {
    let (leader, out) = ask_ledger(nodes, |rt| {
        answered(rt.handle().command(key, Command::Pad(bytes)))
    });
    match out {
        Outcome::Accepted { position, .. } => (leader, position.lsn),
        other => panic!("expected Accepted for pad({key}, {bytes}), got {other:?}"),
    }
}

fn active_group_info(rt: &Runtime<Ledger>) -> Option<ActiveMembers> {
    rt.members(0).ok().and_then(|m| m.active().cloned())
}

fn sim_peer_addr(node: u16) -> String {
    format!("127.0.0.1:{}", 19_000 + node)
}

fn sim_peer_member(node: u16, stint: u64) -> Member {
    Member::new(
        node,
        stint,
        vec![MemberAddress {
            use_kind: AddressUse::Peer,
            address: sim_peer_addr(node),
        }],
    )
    .unwrap()
}

#[test]
fn archive_hook_recovers_snapshot_installed_backups_with_and_without_open_part_and_new_member() {
    let cluster_id = 43;
    let net = Net::new(6);
    let disks: Vec<SimDisk> = (0..6).map(|_| fast_disk()).collect();
    let archive_dirs: Vec<Arc<dyn zr_io::Dir>> = (0..6).map(|i| disks[i].dir("archive")).collect();

    let cut = CutPolicy {
        max_segment_bytes: 380,
        max_segment_age_ns: 0,
    };
    let make_arch_cfg =
        || ArchiveFollowerConfig::new(ArchiveConfig::new(0, 0, cut, 16 << 20), ArchiveRole::Backup);
    let formation: Vec<Member> = (0..5u16).map(|i| sim_peer_member(i, 0)).collect();

    let mut nodes: Vec<Runtime<Ledger>> = (0..5u16)
        .map(|me| {
            let dir = archive_dirs[usize::from(me)].clone();
            let mut gcfg = GroupConfig::new(cluster_id, me, 5, GROUP_SEED)
                .with_formation_members(formation.clone())
                .with_peer_address(sim_peer_addr(me))
                .with_archive_dirs(make_arch_cfg(), move |_| Ok(dir.clone()));
            gcfg.new_group = true;
            gcfg.tune = quick_archive_snap;
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .configure(|cfg| {
                    cfg.snapshot_every = 4;
                    cfg.snapshot_on_shutdown = false;
                    cfg.scrub_rate = 0;
                })
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    // Commit two deposits plus one segment-closing pad so every member closes
    // its tail segment cleanly with zero `.part` staging files on disk.
    let _ = deposit(&nodes, "alice", 1);
    let _ = deposit(&nodes, "alice", 2);
    let (leader, closed_lsn) = pad_group(&nodes, "alice", 260);
    for (idx, rt) in nodes.iter().enumerate() {
        wait_for("initial closed archive segment on all 5 nodes", || {
            rt.archive_log_floor(0) == Some(closed_lsn) && !has_part_file(&archive_dirs[idx])
        });
    }

    let backups: Vec<usize> = (0..5).filter(|&i| i != leader).collect();
    let b_clean = backups[0];
    let b_part = backups[1];

    // Isolate backup `b_clean` right on a closed segment boundary (no `.part`).
    net.cut(b_clean, true);

    // Commit one small deposit so `b_part` stages an open `.part` file, then isolate `b_part`.
    let (_, staged_lsn) = deposit(&nodes, "alice", 3);
    wait_for("b_part stages open .part file", || {
        nodes[b_part]
            .archive_stats(0)
            .is_some_and(|s| s.records_archived >= staged_lsn.0)
            && has_part_file(&archive_dirs[b_part])
    });
    net.cut(b_part, true);

    // Advance the remaining 3-node quorum across multiple multi-record segments
    // and snapshot boundaries (straddling CutPolicy segment cuts) and past
    // `hold_timeout` so the quorum releases old replica batches/WAL before `staged_lsn`.
    for i in 4..=24u64 {
        let _ = deposit(&nodes, "alice", i);
    }
    std::thread::sleep(Duration::from_millis(450));
    for i in 25..=30u64 {
        let _ = deposit(&nodes, "alice", i);
    }
    let (_, quorum_lsn) = pad_group(&nodes, "alice", 260);

    let active_quorum: Vec<usize> = (0..5).filter(|&i| i != b_clean && i != b_part).collect();
    for &idx in &active_quorum {
        wait_for(
            "quorum archives and truncates replica log past isolated backups",
            || {
                nodes[idx].archive_log_floor(0) == Some(quorum_lsn)
                    && batch_firsts(&disks[idx])
                        .first()
                        .is_some_and(|&first| first > staged_lsn.0 + 4)
            },
        );
    }
    let released_floor = batch_firsts(&disks[active_quorum[0]])[0];
    assert!(
        released_floor > staged_lsn.0 + 4,
        "quorum must have truncated logs past isolated backups: {released_floor} vs {staged_lsn}"
    );

    // Reconnect both isolated backups AND join + promote a newly added 6th member
    // with an empty archive directory.
    net.cut(b_clean, false);
    net.cut(b_part, false);

    let dir5 = archive_dirs[5].clone();
    let mut gcfg5 = GroupConfig::node(cluster_id, 5, GROUP_SEED)
        .with_peer_address(sim_peer_addr(5))
        .with_archive_dirs(make_arch_cfg(), move |_| Ok(dir5.clone()));
    gcfg5.tune = quick_archive_snap;
    let node5 = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disks[5].dir("node")))
        .configure(|cfg| {
            cfg.snapshot_every = 4;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .group(gcfg5, net.links(5))
        .start()
        .unwrap();

    let rec = active_quorum
        .iter()
        .find_map(|&idx| active_group_info(&nodes[idx]))
        .expect("active group record")
        .info
        .record;
    let joined5 = node5.join(0, rec, LearnerMove::default()).unwrap();
    nodes.push(node5);

    let add_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(Instant::now() < add_deadline, "timed out adding node 5");
        let Some(primary_rt) = nodes
            .iter()
            .find(|rt| active_group_info(rt).is_some_and(|a| a.consensus_role == Role::Primary))
        else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        let member5 = sim_peer_member(5, joined5.stint);
        match primary_rt.change(0, MemberChange::Add(member5), DEFAULT_CHANGE_HOLD) {
            Ok(_) => break,
            Err(MembershipError::Change {
                error:
                    ChangeError::NotPrimary { .. }
                    | ChangeError::AnotherInProgress
                    | ChangeError::EntryOpen
                    | ChangeError::HandedOut,
                ..
            })
            | Err(MembershipError::Busy(_)) => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => panic!("unexpected MemberChange::Add error: {err}"),
        }
    }

    wait_for("epoch 1 durable across all 6 members", || {
        nodes.iter().all(|rt| {
            active_group_info(rt).is_some_and(|a| {
                a.info.role == MemberRole::Member
                    && a.info.record.epoch >= 1
                    && a.durable_epoch.is_some_and(|d| d >= 1)
            })
        })
    });

    // Commit further deposits across another snapshot + segment close so every
    // recovered member archives live records and can release its local WAL past
    // the snapshot base it installed.
    for i in 31..=42u64 {
        let _ = deposit(&nodes, "alice", i);
    }
    let (_, final_lsn) = pad_group(&nodes, "alice", 260);

    let recover_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < recover_deadline {
        let all_ready = (0..6).all(|idx| {
            nodes[idx].archive_health(0) == Some(ArchiveFollowerHealth::Healthy)
                && nodes[idx].archive_log_floor(0) == Some(final_lsn)
                && !has_part_file(&archive_dirs[idx])
                && batch_firsts(&disks[idx])
                    .first()
                    .is_some_and(|&first| first >= released_floor)
        }) && [b_clean, b_part, 5].into_iter().all(|idx| {
            nodes[idx]
                .archive_stats(0)
                .is_some_and(|s| s.repairs_from_peer >= 1)
        });
        if all_ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    for idx in 0..6 {
        assert_eq!(
            nodes[idx].archive_health(0),
            Some(ArchiveFollowerHealth::Healthy),
            "node {idx} archive health must be Healthy"
        );
        assert!(
            nodes[idx]
                .health()
                .followers
                .iter()
                .all(|(p, name, _)| !(*p == 0 && name == ARCHIVE_CAUSE)),
            "node {idx} must report no archive follower error: {:?}",
            nodes[idx].health().followers
        );
        assert_eq!(
            nodes[idx].archive_log_floor(0),
            Some(final_lsn),
            "node {idx} archive log floor must reach final closed LSN {final_lsn}, stats={:?}",
            nodes[idx].archive_stats(0)
        );
        assert!(
            !has_part_file(&archive_dirs[idx]),
            "node {idx} must have zero leftover .part files"
        );
        let first_batch = batch_firsts(&disks[idx]).first().copied().unwrap_or(0);
        assert!(
            first_batch >= released_floor,
            "node {idx} must release local replica batches past installed snapshot base ({first_batch} < {released_floor})"
        );
    }
    for idx in [b_clean, b_part, 5] {
        let stats = nodes[idx].archive_stats(0).expect("archive stats");
        assert!(
            stats.repairs_from_peer >= 1,
            "recovered node {idx} must have backfilled skipped segments from peers: {stats:?}"
        );
    }

    for rt in nodes {
        rt.shutdown();
    }

    // Reopen every node's archive directory and verify whole, gap-free,
    // cryptographically identical chain heads across all 6 members.
    let reopened: Vec<Archive> = (0..6)
        .map(|idx| {
            Archive::open(
                archive_dirs[idx].clone(),
                ArchiveConfig::new(0, 0, cut, 16 << 20),
            )
            .unwrap()
        })
        .collect();
    let ref_head = reopened[active_quorum[0]].head();
    assert_eq!(ref_head.last_lsn, final_lsn);
    assert!(ref_head.is_whole);
    assert_eq!(ref_head.gap_count, 0);

    for (idx, arch) in reopened.iter().enumerate() {
        assert!(arch.is_whole(), "node {idx} archive must be whole");
        assert!(
            arch.manifest().gaps.is_empty(),
            "node {idx} archive must have zero unfilled gaps: {:?}",
            arch.manifest().gaps
        );
        let report = arch.verify_archive::<dyn SecondCopy>(None);
        assert!(
            report.is_ok(),
            "node {idx} archive verification failed: {report:?}"
        );
        assert_eq!(
            compare_heads(&arch.head(), &ref_head),
            HeadComparison::Equal,
            "node {idx} archive head {:?} diverged from quorum {:?}",
            arch.head(),
            ref_head
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Disk transfer hub: StorePosition on PrepareOk, CL5, Now pacing, log floor
// ---------------------------------------------------------------------------

#[test]
fn disk_transfer_hub_propagates_store_position_enforces_now_pacing_and_log_floor() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
    let hubs: Vec<Arc<DiskTransferHub>> = (0..3)
        .map(|_| {
            let room = Arc::new(DiskRoomLedger::new(1 << 30, 0));
            DiskTransferHub::new(DeviceTransferConfig::default(), room)
        })
        .collect();

    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(43, me, 3, GROUP_SEED)
                .with_transfer_hub(hubs[usize::from(me)].clone());
            gcfg.new_group = true;
            gcfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    for (idx, rt) in nodes.iter().enumerate() {
        assert!(
            rt.transfer_hub().is_some(),
            "node {idx} missing transfer hub"
        );
        assert!(
            rt.transfer(0).is_some(),
            "node {idx} missing partition 0 transfer handle"
        );
    }

    let (primary, _) = deposit(&nodes, "tr", 10);
    let backup_ok = (primary + 1) % 3;
    let backup_bad = (primary + 2) % 3;

    let primary_tr = nodes[primary].transfer(0).unwrap();
    let ok_tr = nodes[backup_ok].transfer(0).unwrap();
    let bad_tr = nodes[backup_bad].transfer(0).unwrap();

    // Seed local seal boundary 1 on the primary and matching position on backup_ok.
    let good_hash = [0x11u8; 16];
    primary_tr.on_local_seal(1, good_hash);
    ok_tr.set_local_store_position(StorePosition {
        applied: 5,
        runs_owed: 0,
        sealed_boundary: 1,
        sealed_position: 5,
        seal_hash: good_hash,
        flags: StorePosition::FLAG_HAS_TABLES,
    });
    assert!(ok_tr.has_local_store_position());

    let _ = deposit(&nodes, "tr", 1);
    assert!(
        !primary_tr.cl5_status().has_divergence(),
        "matching peer StorePosition must not trigger CL5 divergence"
    );

    // Publish a divergent seal hash on backup_bad and verify PrepareOk propagates it
    // to the primary's CL5 comparator.
    bad_tr.set_local_store_position(StorePosition {
        applied: 5,
        runs_owed: 0,
        sealed_boundary: 1,
        sealed_position: 5,
        seal_hash: [0x22u8; 16],
        flags: StorePosition::FLAG_HAS_TABLES,
    });
    wait_for(
        "primary CL5 observes divergent PrepareOk StorePosition",
        || {
            let _ = deposit(&nodes, "tr", 1);
            let status = primary_tr.cl5_status();
            status.has_divergence() && status.mismatch_reports >= 1
        },
    );

    // Log truncation floor round-trips cleanly.
    primary_tr.set_log_truncation_floor(3);
    assert_eq!(primary_tr.log_truncation_floor(), 3);
    primary_tr.set_log_truncation_floor(0);

    // Activate TransferMode::Now admission pacing with a 1 B/s ceiling and 1 B
    // burst: the first oversized command puts the token bucket in multi-second
    // debt, and the immediate next command hits Overloaded("transfer_paced").
    let plan = PacingPlan {
        paced_rate_bps: 1,
        body_and_install_ns: 120_000_000_000,
        tail_ns: 0,
        total_duration_ns: 120_000_000_000,
        pace_tail: false,
        known_u_bps: None,
    };
    let start_ns = 0;
    primary_tr.start_now_pacing(plan, 0, start_ns, 180_000_000_000, 1);
    assert!(primary_tr.is_pacing_active());

    let mut saw_paced = false;
    for i in 0..4u64 {
        let out = answered(
            nodes[primary]
                .handle()
                .command("tr", Command::Deposit(90 + i)),
        );
        if let Outcome::Refused(r) = out {
            assert_eq!(r.code, RefusalCode::Overloaded, "{r:?}");
            assert_eq!(r.detail, TRANSFER_PACED_DETAIL, "{r:?}");
            saw_paced = true;
            break;
        }
    }
    assert!(
        saw_paced,
        "expected Overloaded(transfer_paced) under Now pacing"
    );
    assert!(primary_tr.refused_transfer_paced() >= 1);

    // Stopping pacing restores normal command admission immediately.
    let _ = primary_tr.finish_pacing(1);
    assert!(!primary_tr.is_pacing_active());
    let (after_leader, _) = deposit(&nodes, "tr", 5);
    assert_eq!(after_leader, primary);

    for rt in nodes {
        rt.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 3. Per-partition blob hub: primary upload, backup refusal, catch-up wholeness
// ---------------------------------------------------------------------------

#[test]
fn partition_blob_hub_replicates_primary_uploads_refuses_backups_and_heals_lagging_peer() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();

    let nodes: Vec<Runtime<Inbox>> = (0..3u16)
        .map(|me| {
            let store =
                FileBlobStore::open(disks[usize::from(me)].dir("blobs"), BlobConfig::default())
                    .unwrap();
            let mut gcfg = GroupConfig::new(44, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = quick_blobs;
            gcfg.blob_copy_timeout = Duration::from_millis(250);
            Runtime::builder(Inbox)
                .partitions(1)
                .configure(|c| {
                    c.blob_ttl = Duration::from_secs(30);
                    c.sweep_every = Duration::from_secs(5);
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .blobs(store)
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    for (idx, rt) in nodes.iter().enumerate() {
        assert!(
            rt.blob_hub_counters().is_some(),
            "node {idx} missing blob hub"
        );
        assert!(rt.health().blobs_whole);
    }

    // Determine primary via a Touch command.
    let mut primary = 0usize;
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(
            Instant::now() < deadline,
            "inbox group never elected primary"
        );
        match answered(nodes[primary].handle().command("box", InboxCommand::Touch)) {
            Outcome::Accepted { .. } => break,
            Outcome::Refused(r) => {
                primary = r
                    .leader
                    .map(usize::from)
                    .filter(|&l| l < 3 && l != primary)
                    .unwrap_or((primary + 1) % 3);
                std::thread::sleep(Duration::from_millis(5));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    let backup = (primary + 1) % 3;

    // Backup upload is refused with NotLeader.
    let backup_err = answered(nodes[backup].handle().store_blob_on(
        0,
        Bytes::new(),
        Bytes::from_static(b"backup-body"),
    ))
    .expect_err("backup must refuse blob upload");
    assert_eq!(backup_err.code, RefusalCode::NotLeader);

    // Cut the backup, upload a blob on primary (commits with 2 of 3), deliver it in a command.
    net.cut(backup, true);
    let payload = Bytes::from(vec![0x42u8; 4096]);
    let blob_ref = answered(nodes[primary].handle().store_blob_on(
        0,
        Bytes::new(),
        payload.clone(),
    ))
    .expect("primary upload with majority succeeds");

    let delivered = answered(
        nodes[primary]
            .handle()
            .command("box", InboxCommand::Deliver(blob_ref)),
    );
    assert!(
        matches!(delivered, Outcome::Accepted { .. }),
        "{delivered:?}"
    );

    // Reconnect backup and verify PartitionBlobHub catches up the missing blob cleanly.
    net.cut(backup, false);
    wait_for(
        "lagging backup fetches missing blob and becomes whole",
        || {
            let h = nodes[backup].health();
            if !h.blobs_whole || h.blobs_wanted != 0 {
                return false;
            }
            matches!(
                answered(nodes[backup].handle().load_blob_on(0, Bytes::new(), blob_ref)),
                Ok(ref bytes) if bytes == &payload
            )
        },
    );

    // Query confirms delivery count on primary.
    let count_out = answered(nodes[primary].handle().query("box", InboxQuery::Count));
    assert!(matches!(count_out, Outcome::Answer { .. }), "{count_out:?}");

    // Hub counters remain accessible with zero unknown-partition drops.
    for rt in &nodes {
        let counters = rt.blob_hub_counters().unwrap();
        assert_eq!(counters.unknown_partition_drops, 0);
        assert_eq!(counters.unknown_partition_offers_refused, 0);
    }

    for rt in nodes {
        rt.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 4. Placement gossip convergence across peers
// ---------------------------------------------------------------------------

#[test]
fn placement_gossip_converges_across_nodes_and_reflects_leadership() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
    let gossip_cfg = GossipConfig {
        table_interval_ns: 40 * MS,
        hint_flush_interval_ns: 200 * MS,
        ..GossipConfig::default()
    };

    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(45, me, 3, GROUP_SEED).with_gossip_config(gossip_cfg);
            gcfg.new_group = true;
            gcfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(2)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    let k0 = key_for_partition(2, GROUP_SEED, 0);
    let k1 = key_for_partition(2, GROUP_SEED, 1);
    let (leader0, _) = deposit(&nodes, &k0, 10);
    let (leader1, _) = deposit(&nodes, &k1, 20);

    wait_for("placement gossip converges on all 3 nodes", || {
        nodes.iter().enumerate().all(|(idx, rt)| {
            let Some(snap) = rt.placement_snapshot() else {
                return false;
            };
            let Some(stats) = rt.gossip_stats() else {
                return false;
            };
            let sent = stats.pushes_sent + stats.digests_sent + stats.diffs_sent;
            let recv = stats.pushes_received + stats.digests_received + stats.diffs_received;
            if snap.cluster_id != 45
                || snap.node_id != idx as u16
                || snap.partitions != 2
                || snap.entries.len() != 2
                || sent == 0
                || recv == 0
            {
                return false;
            }
            let p0 = snap.entries.iter().find(|e| e.partition == 0);
            let p1 = snap.entries.iter().find(|e| e.partition == 1);
            matches!(
                (p0, p1),
                (Some(e0), Some(e1))
                    if e0.primary == Some(leader0 as u16)
                        && e1.primary == Some(leader1 as u16)
                        && e0.members.len() == 3
                        && e1.members.len() == 3
            )
        })
    });

    for rt in nodes {
        rt.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 5. Leadership transfer + spread/drain planners
// ---------------------------------------------------------------------------

#[test]
fn leadership_transfer_moves_primary_and_planners_spread_and_drain() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();

    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(46, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    let (initial_leader, _) = deposit(&nodes, "alice", 50);
    let target = (initial_leader + 1) % 3;

    // Asking a backup to transfer leadership returns Transfer(NotPrimary).
    let backup_err = nodes[target]
        .transfer_leadership(0, initial_leader as u16)
        .expect_err("backup cannot initiate leadership transfer");
    assert!(
        matches!(
            backup_err,
            MembershipError::Transfer {
                error: TransferError::NotPrimary,
                ..
            }
        ),
        "unexpected backup error: {backup_err:?}"
    );

    // Asking the primary to transfer leadership to a voting backup succeeds and moves primary.
    let status = nodes[initial_leader]
        .transfer_leadership(0, target as u16)
        .expect("primary transfer_leadership succeeds");
    assert!(
        matches!(status, TransferStatus::Started { target: t, .. } if t == target as u16),
        "unexpected transfer status: {status:?}"
    );

    wait_for("target becomes primary after leadership transfer", || {
        matches!(
            answered(
                nodes[target]
                    .handle()
                    .command("alice", Command::Deposit(25))
            ),
            Outcome::Accepted { .. }
        )
    });
    assert_eq!(balance(&nodes, "alice"), 75);

    // Verify re-exported spread and drain planners on a 6-partition 3-node topology.
    let lists = Lists::new(vec![vec![0, 1, 2]; 6]).unwrap();
    let marks = Marks::new();
    let skewed = [Some(0), Some(0), Some(0), Some(0), Some(0), Some(0)];
    let spread_plan = plan_leader_transfers(46, &lists, &marks, &skewed);
    assert_eq!(
        spread_plan.len(),
        4,
        "spreading 6 partitions off node 0 should move 4 partitions: {spread_plan:?}"
    );
    let mut after_spread = skewed;
    for &(part, dest) in &spread_plan {
        after_spread[part as usize] = Some(dest);
    }
    let count_on = |n: u16| after_spread.iter().filter(|&&p| p == Some(n)).count();
    assert_eq!((count_on(0), count_on(1), count_on(2)), (2, 2, 2));

    let drain_plan = plan_drain_transfers(46, &lists, &marks, 0, &after_spread).unwrap();
    assert_eq!(
        drain_plan.len(),
        2,
        "draining node 0 must move both of its partitions: {drain_plan:?}"
    );
    assert!(drain_plan.iter().all(|&(_, dest)| dest != 0));

    for rt in nodes {
        rt.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 6. Online skipped-view rebuild (peer fetch + in-process source)
// ---------------------------------------------------------------------------

#[test]
fn rebuild_view_recovers_skipped_view_from_healthy_peer_and_follows_new_writes() {
    fn small_log(c: &mut ReplicaConfig) {
        quick(c);
        c.max_batches = 32;
        c.release_step = 4;
    }

    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();

    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(47, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = small_log;
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c| {
                    c.snapshot_every = 8;
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .view(|_| Ok((Box::new(BalancesProjection), Box::new(MemViewStore::new()))))
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    let (primary, _) = deposit(&nodes, "alice", 10);
    let _ = deposit(&nodes, "bob", 20);
    let lagged = (primary + 2) % 3;

    // Wait for every node's view to observe the initial two deposits.
    wait_for("initial views reach checkpoint 2", || {
        nodes.iter().all(|rt| {
            rt.handle()
                .view("balances")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= Lsn(2))
        })
    });

    // Cut the lagged backup and commit enough records for the primary to snapshot
    // and release its log well past LSN 2.
    net.cut(lagged, true);
    let mut last_lsn = Lsn(2);
    for i in 1..=36u64 {
        let acct = match i % 3 {
            0 => "alice",
            1 => "bob",
            _ => "carol",
        };
        let (_, at) = deposit(&nodes, acct, 100 + i);
        last_lsn = at;
    }

    // Reconnect the lagged backup so it catches up via snapshot install, skipping its view.
    net.cut(lagged, false);
    wait_for(
        "lagged node installs snapshot and marks skipped view out of service",
        || {
            let h = nodes[lagged].health();
            h.followers.iter().any(|(p, name, note)| {
                *p == 0 && name == "balances" && note.starts_with("out of service:")
            })
        },
    );
    assert_eq!(nodes[lagged].health().views_out_of_service, 1);

    // Reads on the out-of-service view are refused before touching stale data.
    let v_lagged = nodes[lagged].handle().view("balances").unwrap();
    assert!(
        matches!(
            v_lagged.get(0, b"acct/alice"),
            Err(zr_core::StoreError::Corrupt(_))
        ),
        "out-of-service view get must return StoreError::Corrupt"
    );
    let mut visited = 0usize;
    let scan_res = v_lagged.scan(0, b"", &mut |_: &[u8], _: &[u8]| {
        visited += 1;
        true
    });
    assert!(
        matches!(scan_res, Err(zr_core::StoreError::Corrupt(_))),
        "out-of-service view scan must return StoreError::Corrupt"
    );
    assert_eq!(visited, 0, "out-of-service scan must not invoke visitor");

    // Wait until a healthy peer's view has caught up through `last_lsn`.
    let healthy = (lagged + 1) % 3;
    wait_for("healthy peer view catches up through last_lsn", || {
        nodes[healthy]
            .handle()
            .view("balances")
            .and_then(|v| v.checkpoint(0).ok())
            .is_some_and(|cp| cp >= last_lsn)
    });

    // Rebuild the skipped view over peer links (`VIEW_REQ_TAG` / `VIEW_REP_TAG`).
    let rebuilt: RebuildViewResult = nodes[lagged]
        .rebuild_view(0, "balances")
        .expect("rebuild_view from healthy peer succeeds");
    assert_eq!(rebuilt.partition, 0);
    assert_eq!(rebuilt.name, "balances");
    assert!(
        rebuilt.checkpoint >= last_lsn,
        "rebuilt checkpoint {:?} must cover {last_lsn:?}",
        rebuilt.checkpoint
    );

    // Health clears and rebuilt view answers identically to the healthy peer.
    let h_after = nodes[lagged].health();
    assert!(
        h_after.is_ok(),
        "rebuilt view health should be ok: {h_after:?}"
    );
    assert_eq!(h_after.views_out_of_service, 0);
    let v_healthy = nodes[healthy].handle().view("balances").unwrap();
    let v_rebuilt = nodes[lagged].handle().view("balances").unwrap();
    for key in [b"acct/alice".as_slice(), b"acct/bob", b"acct/carol"] {
        assert_eq!(
            v_rebuilt.get(0, key).unwrap(),
            v_healthy.get(0, key).unwrap(),
            "rebuilt key {:?} mismatch",
            String::from_utf8_lossy(key)
        );
    }

    // Subsequent commits flow seamlessly into the rebuilt view.
    let (_, after_lsn) = deposit(&nodes, "dave", 777);
    wait_for("rebuilt view catches up on post-rebuild commit", || {
        v_rebuilt.checkpoint(0).unwrap() >= after_lsn
            && v_healthy.checkpoint(0).unwrap() >= after_lsn
    });
    assert_eq!(
        v_rebuilt.get(0, b"acct/dave").unwrap(),
        v_healthy.get(0, b"acct/dave").unwrap()
    );

    // Also exercise direct in-process `rebuild_view_from`.
    let from_res = nodes[lagged]
        .rebuild_view_from(0, "balances", &v_healthy)
        .expect("rebuild_view_from succeeds");
    assert!(from_res.checkpoint >= after_lsn);
    assert_eq!(
        v_rebuilt.get(0, b"acct/dave").unwrap(),
        v_healthy.get(0, b"acct/dave").unwrap()
    );

    for rt in nodes {
        rt.shutdown();
    }
}

#[test]
fn rebuild_view_keeps_file_view_store_durable_across_node_restart() {
    fn small_log(c: &mut ReplicaConfig) {
        quick(c);
        c.max_batches = 32;
        c.release_step = 4;
    }

    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
    let start_node =
        |me: u16, new_group: bool| -> Result<Runtime<Ledger>, zero_rs_runtime::RuntimeError> {
            let mut gcfg = GroupConfig::new(48, me, 3, GROUP_SEED);
            gcfg.new_group = new_group;
            gcfg.tune = small_log;
            let view_dir = disks[usize::from(me)].dir("view");
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c| {
                    c.snapshot_every = 8;
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .view(move |_| {
                    let store = FileViewStore::open(view_dir.clone(), ViewConfig::default())?;
                    Ok((Box::new(BalancesProjection), Box::new(store)))
                })
                .group(gcfg, net.links(me))
                .start()
        };

    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| Some(start_node(me, true).unwrap()))
        .collect();
    let deposit_opt = |nodes: &[Option<Runtime<Ledger>>], key: &str, amount: u64| -> (usize, Lsn) {
        let mut at = 0usize;
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(Instant::now() < deadline, "deposit timed out");
            let Some(rt) = nodes[at].as_ref() else {
                at = (at + 1) % nodes.len();
                continue;
            };
            match answered(rt.handle().command(key, Command::Deposit(amount))) {
                Outcome::Accepted { position, .. } => return (at, position.lsn),
                Outcome::Refused(r) => {
                    at = r
                        .leader
                        .map(usize::from)
                        .filter(|&l| l < nodes.len() && l != at && nodes[l].is_some())
                        .unwrap_or((at + 1) % nodes.len());
                    std::thread::sleep(Duration::from_millis(2));
                }
                other => panic!("unexpected deposit outcome: {other:?}"),
            }
        }
    };

    let (primary, _) = deposit_opt(&nodes, "alice", 10);
    let _ = deposit_opt(&nodes, "bob", 20);
    let lagged = (primary + 2) % 3;
    let healthy = (lagged + 1) % 3;

    wait_for("initial FileViewStore views reach checkpoint 2", || {
        nodes.iter().flatten().all(|rt| {
            rt.handle()
                .view("balances")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= Lsn(2))
        })
    });

    // Cut `lagged` while the surviving quorum snapshots and releases past LSN 2.
    net.cut(lagged, true);
    let mut last_lsn = Lsn(2);
    for i in 1..=36u64 {
        let acct = match i % 3 {
            0 => "alice",
            1 => "bob",
            _ => "carol",
        };
        let (_, at) = deposit_opt(&nodes, acct, 100 + i);
        last_lsn = at;
    }

    // Reconnect `lagged` so it installs a peer snapshot past its view checkpoint.
    net.cut(lagged, false);
    wait_for("lagged node skips FileViewStore view", || {
        nodes[lagged]
            .as_ref()
            .unwrap()
            .health()
            .followers
            .iter()
            .any(|(p, name, _)| *p == 0 && name == "balances")
    });
    wait_for(
        "healthy peer FileViewStore catches up through last_lsn",
        || {
            nodes[healthy]
                .as_ref()
                .unwrap()
                .handle()
                .view("balances")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= last_lsn)
        },
    );

    // Rebuild the skipped `FileViewStore` view online from a healthy peer.
    let rebuilt: RebuildViewResult = nodes[lagged]
        .as_ref()
        .unwrap()
        .rebuild_view(0, "balances")
        .expect("online rebuild_view over FileViewStore must succeed");
    assert_eq!(rebuilt.partition, 0);
    assert_eq!(rebuilt.name, "balances");
    assert!(rebuilt.checkpoint >= last_lsn);
    assert!(nodes[lagged].as_ref().unwrap().health().is_ok());

    // Commit one post-rebuild deposit and wait for the rebuilt view to apply it.
    let (_, after_lsn) = deposit_opt(&nodes, "dave", 777);
    wait_for(
        "rebuilt FileViewStore catches up on post-rebuild commit",
        || {
            let v_l = nodes[lagged]
                .as_ref()
                .unwrap()
                .handle()
                .view("balances")
                .unwrap();
            let v_h = nodes[healthy]
                .as_ref()
                .unwrap()
                .handle()
                .view("balances")
                .unwrap();
            v_l.checkpoint(0).unwrap() >= after_lsn && v_h.checkpoint(0).unwrap() >= after_lsn
        },
    );

    // Restart `lagged`: its rebuilt `FileViewStore` must still hold the rebuilt
    // and post-rebuild state on disk rather than reverting to checkpoint 2 and
    // failing startup with `RuntimeError::Behind`.
    nodes[lagged].take().unwrap().shutdown();
    net.restart(lagged);
    let restarted =
        start_node(lagged as u16, false).expect("restarted node with rebuilt FileViewStore starts");
    assert!(restarted.health().is_ok(), "{:?}", restarted.health());
    let v_restarted = restarted.handle().view("balances").unwrap();
    let v_healthy = nodes[healthy]
        .as_ref()
        .unwrap()
        .handle()
        .view("balances")
        .unwrap();
    assert!(
        v_restarted.checkpoint(0).unwrap() >= after_lsn,
        "restarted FileViewStore checkpoint {:?} regressed below {after_lsn:?}",
        v_restarted.checkpoint(0)
    );
    for key in [
        b"acct/alice".as_slice(),
        b"acct/bob",
        b"acct/carol",
        b"acct/dave",
    ] {
        assert_eq!(
            v_restarted.get(0, key).unwrap(),
            v_healthy.get(0, key).unwrap(),
            "key {:?} mismatch after restart",
            String::from_utf8_lossy(key)
        );
    }
    nodes[lagged] = Some(restarted);

    // One more commit after restart must still advance `FileViewStore` on disk.
    let (_, final_lsn) = deposit_opt(&nodes, "erin", 888);
    wait_for(
        "restarted FileViewStore applies post-restart commit",
        || {
            nodes[lagged]
                .as_ref()
                .unwrap()
                .handle()
                .view("balances")
                .unwrap()
                .checkpoint(0)
                .unwrap()
                >= final_lsn
        },
    );
    nodes[lagged].take().unwrap().shutdown();
    let reopened_view =
        FileViewStore::open(disks[lagged].dir("view"), ViewConfig::default()).unwrap();
    assert!(!zr_core::ViewStore::isolates_behind(&reopened_view));
    assert!(zr_core::ViewStore::checkpoint(&reopened_view) >= final_lsn);
    assert!(
        zr_core::ViewStore::get(&reopened_view, b"acct/erin")
            .unwrap()
            .is_some()
    );
    drop(reopened_view);

    for rt in nodes.into_iter().flatten() {
        rt.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 7. Group-mode partition residents
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod group_resident {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use zero_rs_runtime::{
        EdgeEvent, EdgePort, IDLE_POLL_EVERY, Origin, PartitionStats, PollMode, Resident,
        ResidentClose, ResidentExit, ResidentWaker, RuntimeConfig, RuntimeError,
    };
    use zr_core::{App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, QueryCtx};

    struct PipePoller {
        rx: UnixStream,
    }

    struct PipeWaker {
        tx: Arc<Mutex<UnixStream>>,
        wakes: Arc<AtomicUsize>,
    }

    impl ResidentWaker for PipeWaker {
        fn wake(&self) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
            let mut tx = lock(&self.tx);
            let _ = tx.write(&[1u8]);
        }
    }

    impl PipePoller {
        fn new() -> (PipePoller, Arc<PipeWaker>) {
            let (rx, tx) = UnixStream::pair().expect("UnixStream::pair");
            rx.set_nonblocking(true).unwrap();
            tx.set_nonblocking(true).unwrap();
            let waker = Arc::new(PipeWaker {
                tx: Arc::new(Mutex::new(tx)),
                wakes: Arc::new(AtomicUsize::new(0)),
            });
            (PipePoller { rx }, waker)
        }

        fn poll_nonblocking(&mut self) -> usize {
            self.rx.set_nonblocking(true).unwrap();
            let mut total = 0;
            let mut buf = [0u8; 64];
            loop {
                match self.rx.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            total
        }

        fn wait(&mut self, timeout: Duration) -> usize {
            if timeout.is_zero() {
                return self.poll_nonblocking();
            }
            self.rx.set_nonblocking(false).unwrap();
            let bounded = timeout.max(Duration::from_micros(1));
            self.rx.set_read_timeout(Some(bounded)).unwrap();
            let mut buf = [0u8; 64];
            let mut total = self.rx.read(&mut buf).unwrap_or_default();
            total += self.poll_nonblocking();
            total
        }
    }

    /// Minimal application recording `"E"` on `decide` and supporting a panic trigger.
    struct TraceApp {
        events: Arc<Mutex<Vec<&'static str>>>,
        panic_on: u64,
    }

    impl App for TraceApp {
        type Command = u64;
        type Query = ();
        type Fact = u64;
        type Reply = u64;
        type Answer = u64;
        type Rejection = ();
        type State = u64;

        fn init(&self, _partition: PartitionId) -> u64 {
            0
        }

        fn decide(
            &self,
            state: &u64,
            command: &u64,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<u64>,
        ) -> Result<u64, ()> {
            assert_ne!(*command, self.panic_on, "forced panic in group decide");
            lock(&self.events).push("E");
            facts.push(*command);
            Ok(state + command)
        }

        fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
            *state += fact;
        }

        fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
            *state
        }

        fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.to_le_bytes());
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            bytes
                .try_into()
                .map(u64::from_le_bytes)
                .map(DecodeOutcome::Value)
                .map_err(|_| CodecError::new("expected 8 bytes"))
        }

        fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            self.decode_fact(bytes, ctx)
        }
    }

    /// Idle resident backed by a lent `EdgePort` and real `PipePoller`.
    struct IdleResident<A: App> {
        port: Option<EdgePort<A>>,
        poller: PipePoller,
        waker: Arc<PipeWaker>,
        closing: bool,
        polls: Arc<AtomicUsize>,
        skips: Arc<AtomicUsize>,
        waits: Arc<AtomicUsize>,
        panic_on_take_in: Arc<AtomicBool>,
    }

    impl<A: App> IdleResident<A> {
        #[allow(clippy::type_complexity)]
        fn new(
            port: EdgePort<A>,
        ) -> (
            IdleResident<A>,
            Arc<PipeWaker>,
            Arc<AtomicUsize>,
            Arc<AtomicUsize>,
            Arc<AtomicUsize>,
            Arc<AtomicBool>,
        ) {
            let (poller, waker) = PipePoller::new();
            let polls = Arc::new(AtomicUsize::new(0));
            let skips = Arc::new(AtomicUsize::new(0));
            let waits = Arc::new(AtomicUsize::new(0));
            let panic_on_take_in = Arc::new(AtomicBool::new(false));
            let r = IdleResident {
                port: Some(port),
                poller,
                waker: waker.clone(),
                closing: false,
                polls: polls.clone(),
                skips: skips.clone(),
                waits: waits.clone(),
                panic_on_take_in: panic_on_take_in.clone(),
            };
            (r, waker, polls, skips, waits, panic_on_take_in)
        }
    }

    impl<A: App> Resident for IdleResident<A> {
        fn take_in(&mut self, mode: PollMode) -> bool {
            assert!(
                !self.panic_on_take_in.load(Ordering::SeqCst),
                "forced resident panic"
            );
            match mode {
                PollMode::Poll => {
                    self.polls.fetch_add(1, Ordering::Relaxed);
                    self.poller.poll_nonblocking();
                }
                PollMode::SkipPoll => {
                    self.skips.fetch_add(1, Ordering::Relaxed);
                }
            }
            false
        }

        fn hand_out(&mut self) -> bool {
            let mut worked = false;
            if let Some(port) = self.port.as_mut() {
                while port.poll().is_some() {
                    worked = true;
                }
            }
            worked
        }

        fn has_pending_work(&self) -> bool {
            false
        }

        fn sleep(&mut self) -> bool {
            match self.port.as_mut() {
                Some(port) => port.sleep(),
                None => true,
            }
        }

        fn wait(&mut self, timeout: Duration) {
            self.waits.fetch_add(1, Ordering::Relaxed);
            self.poller.wait(timeout);
        }

        fn awake(&mut self) {
            if let Some(port) = self.port.as_ref() {
                port.awake();
            }
        }

        fn waker(&self) -> Arc<dyn ResidentWaker> {
            self.waker.clone()
        }

        fn close(&mut self, _how: ResidentClose) {
            self.closing = true;
            if let Some(port) = self.port.take() {
                let _ = port.return_resident();
            }
        }

        fn is_done(&self) -> bool {
            self.closing
        }
    }

    #[test]
    fn a_replicas_turn_calls_take_in_then_its_own_turn_then_hand_out_once_each() {
        struct OrderResident {
            port: Option<EdgePort<TraceApp>>,
            poller: PipePoller,
            waker: Arc<PipeWaker>,
            events: Arc<Mutex<Vec<&'static str>>>,
            pending_cmd: Arc<Mutex<Option<(u64, String, u64)>>>,
            got_answer: Arc<AtomicBool>,
            closing: bool,
        }

        impl Resident for OrderResident {
            fn take_in(&mut self, mode: PollMode) -> bool {
                if mode == PollMode::Poll {
                    self.poller.poll_nonblocking();
                }
                let next = lock(&self.pending_cmd).take();
                if let Some((req, key, val)) = next {
                    lock(&self.events).push("N1");
                    let port = self.port.as_mut().unwrap();
                    port.command(1, req, Origin::key(key), None, val)
                        .expect("resident command should succeed");
                    port.flush();
                    return true;
                }
                false
            }

            fn hand_out(&mut self) -> bool {
                let mut worked = false;
                if let Some(port) = self.port.as_mut() {
                    while let Some(ev) = port.poll() {
                        if let EdgeEvent::Outcome { outcome, .. } = ev {
                            assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
                            lock(&self.events).push("N2");
                            self.got_answer.store(true, Ordering::SeqCst);
                            worked = true;
                        }
                    }
                }
                worked
            }

            fn has_pending_work(&self) -> bool {
                false
            }

            fn sleep(&mut self) -> bool {
                if lock(&self.pending_cmd).is_some() {
                    return false;
                }
                self.port.as_mut().is_none_or(EdgePort::sleep)
            }

            fn wait(&mut self, timeout: Duration) {
                self.poller.wait(timeout);
            }

            fn awake(&mut self) {
                if let Some(port) = self.port.as_ref() {
                    port.awake();
                }
            }

            fn waker(&self) -> Arc<dyn ResidentWaker> {
                self.waker.clone()
            }

            fn close(&mut self, _how: ResidentClose) {
                self.closing = true;
                if let Some(port) = self.port.take() {
                    let _ = port.return_resident();
                }
            }

            fn is_done(&self) -> bool {
                self.closing
            }
        }

        let net = Net::new(3);
        let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
        let events: Vec<Arc<Mutex<Vec<&'static str>>>> =
            (0..3).map(|_| Arc::new(Mutex::new(Vec::new()))).collect();

        let nodes: Vec<Runtime<TraceApp>> = (0..3u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(51, me, 3, GROUP_SEED);
                gcfg.new_group = true;
                gcfg.tune = quick;
                Runtime::builder(TraceApp {
                    events: events[usize::from(me)].clone(),
                    panic_on: u64::MAX,
                })
                .partitions(1)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
            })
            .collect();

        // Elect primary via a warm-up command.
        let mut primary = 0usize;
        let deadline = Instant::now() + SETTLE;
        loop {
            assert!(
                Instant::now() < deadline,
                "trace group never elected primary"
            );
            match answered(nodes[primary].handle().command("k", 1)) {
                Outcome::Accepted { .. } => break,
                Outcome::Refused(r) => {
                    primary = r
                        .leader
                        .map(usize::from)
                        .filter(|&l| l < 3 && l != primary)
                        .unwrap_or((primary + 1) % 3);
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        lock(&events[primary]).clear();

        let (poller, waker) = PipePoller::new();
        let port = nodes[primary].lend_resident_port(0).unwrap();
        let pending_cmd = Arc::new(Mutex::new(Some((7u64, "k".to_string(), 42u64))));
        let got_answer = Arc::new(AtomicBool::new(false));
        let resident = OrderResident {
            port: Some(port),
            poller,
            waker,
            events: events[primary].clone(),
            pending_cmd,
            got_answer: got_answer.clone(),
            closing: false,
        };
        let rhandle = nodes[primary]
            .attach_resident(0, Box::new(resident))
            .unwrap();

        wait_for("resident command completes N1 -> E -> N2", || {
            got_answer.load(Ordering::SeqCst)
        });
        assert_eq!(*lock(&events[primary]), vec!["N1", "E", "N2"]);

        rhandle.close(ResidentClose::Drain);
        assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
        for rt in nodes {
            rt.shutdown();
        }
    }

    #[test]
    fn a_replica_asleep_in_its_poller_is_woken_by_peer_disk_and_request() {
        let net = Net::new(3);
        let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
        let nodes: Vec<Runtime<Ledger>> = (0..3u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(52, me, 3, GROUP_SEED);
                gcfg.new_group = true;
                gcfg.tune = quick;
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(|c| {
                        c.spin = 0;
                        c.max_sleep = Duration::from_secs(10);
                    })
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .group(gcfg, net.links(me))
                    .start()
                    .unwrap()
            })
            .collect();

        let (primary, _) = deposit(&nodes, "wake", 1);
        let mut rhandles = Vec::new();
        let mut wakers = Vec::new();
        for rt in &nodes {
            let port = rt.lend_resident_port(0).unwrap();
            let (res, waker, _, _, _, _) = IdleResident::new(port);
            rhandles.push(rt.attach_resident(0, Box::new(res)).unwrap());
            wakers.push(waker);
        }

        // Wait until every replica has entered IN_POLL sleep at least once.
        wait_for("all replicas enter IN_POLL sleep", || {
            nodes.iter().all(|rt| rt.handle().sleeps(0).in_poll >= 1)
        });

        let before_wakes: Vec<usize> = wakers
            .iter()
            .map(|w| w.wakes.load(Ordering::SeqCst))
            .collect();
        let before_in_poll: Vec<u64> = nodes
            .iter()
            .map(|rt| rt.handle().sleeps(0).in_poll)
            .collect();

        // Issue commits from another thread: wakes primary (request + disk + peer) and
        // backups (peer + disk) out of IN_POLL promptly, nowhere near the 10 s max_sleep.
        let started = Instant::now();
        for i in 1..=10u64 {
            let (l, _) = deposit(&nodes, "wake", i);
            assert_eq!(l, primary);
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "IN_POLL wakes must be prompt, took {:?}",
            started.elapsed()
        );

        let total_wakes: usize = wakers
            .iter()
            .enumerate()
            .map(|(i, w)| w.wakes.load(Ordering::SeqCst) - before_wakes[i])
            .sum();
        assert!(
            total_wakes > 0,
            "peer/disk/request activity must invoke resident poller wakers"
        );
        let total_in_poll: u64 = nodes
            .iter()
            .enumerate()
            .map(|(i, rt)| rt.handle().sleeps(0).in_poll - before_in_poll[i])
            .sum();
        assert!(total_in_poll > 0);

        for rh in rhandles {
            rh.close(ResidentClose::Drain);
            assert_eq!(rh.wait(PATIENCE), Some(ResidentExit::Closed));
        }
        for rt in nodes {
            rt.shutdown();
        }
    }

    #[test]
    fn an_idle_replica_asks_its_residents_poller_once_in_sixteen_idle_turns() {
        let net = Net::new(1);
        let disk = fast_disk();
        let mut gcfg = GroupConfig::new(53, 0, 1, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.tune = |c| {
            c.heartbeat = 500 * MS;
            c.election_timeout = 2_000 * MS;
            c.request_timeout = 500 * MS;
        };
        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.spin = IDLE_POLL_EVERY * 4;
                c.max_sleep = Duration::from_secs(10);
            })
            .storage(DirStorage::new(disk.dir("node")))
            .group(gcfg, net.links(0))
            .start()
            .unwrap();

        let _ = answered(rt.handle().command("a", Command::Deposit(1)));
        let port = rt.lend_resident_port(0).unwrap();
        let (res, _, polls, skips, waits, _) = IdleResident::new(port);
        let rhandle = rt.attach_resident(0, Box::new(res)).unwrap();

        wait_for("idle replica spins and enters IN_POLL", || {
            waits.load(Ordering::Relaxed) >= 1
        });
        let p = polls.load(Ordering::Relaxed);
        let s = skips.load(Ordering::Relaxed);
        assert!(
            s >= p,
            "idle spin must skip poller on most turns (1 in {IDLE_POLL_EVERY}): polls={p} skips={s}"
        );

        rhandle.close(ResidentClose::Drain);
        assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
        rt.shutdown();
    }

    #[test]
    fn a_replica_that_has_failed_has_no_resident_and_resident_panic_is_isolated() {
        // Part A: panicking resident is detached cleanly without harming the replica.
        let net = Net::new(3);
        let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
        let nodes: Vec<Runtime<TraceApp>> = (0..3u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(54, me, 3, GROUP_SEED);
                gcfg.new_group = true;
                gcfg.tune = quick;
                Runtime::builder(TraceApp {
                    events: Arc::new(Mutex::new(Vec::new())),
                    panic_on: 999,
                })
                .partitions(1)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
            })
            .collect();

        let mut primary = 0usize;
        let deadline = Instant::now() + SETTLE;
        loop {
            assert!(Instant::now() < deadline, "group never elected primary");
            match answered(nodes[primary].handle().command("k", 1)) {
                Outcome::Accepted { .. } => break,
                Outcome::Refused(r) => {
                    primary = r
                        .leader
                        .map(usize::from)
                        .filter(|&l| l < 3 && l != primary)
                        .unwrap_or((primary + 1) % 3);
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("unexpected outcome: {other:?}"),
            }
        }

        let port = nodes[primary].lend_resident_port(0).unwrap();
        let (res, _, _, _, _, panic_flag) = IdleResident::new(port);
        panic_flag.store(true, Ordering::SeqCst);
        let panic_handle = nodes[primary].attach_resident(0, Box::new(res)).unwrap();
        let exit = panic_handle.wait(PATIENCE);
        assert!(
            matches!(exit, Some(ResidentExit::Panicked(_))),
            "expected Panicked exit, got {exit:?}"
        );
        // The replica itself stays healthy and continues committing commands.
        assert!(nodes[primary].health().is_ok());
        assert!(matches!(
            answered(nodes[primary].handle().command("k", 2)),
            Outcome::Accepted { .. }
        ));

        // Part B: when the application panics on a replica, any mounted resident is
        // detached with EngineStopped and no new resident may attach.
        let backup_or_primary = primary;
        let port2 = nodes[backup_or_primary].edge(|| {}).unwrap();
        let (res2, _, _, _, _, _) = IdleResident::new(port2);
        let rhandle2 = nodes[backup_or_primary]
            .attach_resident(0, Box::new(res2))
            .unwrap();
        wait_for("second resident mounts", || {
            nodes[backup_or_primary].handle().sleeps(0).in_poll >= 1 || rhandle2.exit().is_some()
        });

        let fail_out = answered(nodes[backup_or_primary].handle().command("k", 999));
        assert!(matches!(fail_out, Outcome::Refused(_)), "{fail_out:?}");
        assert_eq!(rhandle2.wait(PATIENCE), Some(ResidentExit::EngineStopped));

        let (poller, waker) = PipePoller::new();
        struct RejectMe {
            _poller: PipePoller,
            waker: Arc<PipeWaker>,
        }
        impl Resident for RejectMe {
            fn take_in(&mut self, _: PollMode) -> bool {
                false
            }
            fn hand_out(&mut self) -> bool {
                false
            }
            fn has_pending_work(&self) -> bool {
                false
            }
            fn sleep(&mut self) -> bool {
                true
            }
            fn wait(&mut self, _: Duration) {}
            fn awake(&mut self) {}
            fn waker(&self) -> Arc<dyn ResidentWaker> {
                self.waker.clone()
            }
            fn close(&mut self, _: ResidentClose) {}
            fn is_done(&self) -> bool {
                true
            }
        }
        assert!(matches!(
            nodes[backup_or_primary].attach_resident(
                0,
                Box::new(RejectMe {
                    _poller: poller,
                    waker,
                })
            ),
            Err(RuntimeError::Config(_))
        ));

        for rt in nodes {
            rt.shutdown();
        }
    }

    #[test]
    fn a_round_of_three_with_a_resident_on_each_replica_counts_what_it_counts_without() {
        const ROUNDS: u64 = 25;

        fn never_commit_tick(c: &mut ReplicaConfig) {
            c.commit_every = u64::MAX;
        }

        fn figures(counted: &PartitionStats) -> [u64; 8] {
            let g = counted.group.as_deref().expect("group stats");
            [
                g.hand.rounds,
                g.hand.sent,
                g.hand.unsent,
                g.hand.delivered,
                g.hand.undelivered,
                g.hand.disk_given,
                g.hand.disk_done,
                g.disk.appends,
            ]
        }

        fn at_rest(nodes: &[Runtime<Ledger>]) -> Vec<PartitionStats> {
            let read = || -> Vec<PartitionStats> {
                nodes
                    .iter()
                    .map(|rt| rt.handle().stats_snapshot(0).unwrap())
                    .collect()
            };
            let sleeps = |s: &PartitionStats| s.group.as_deref().map_or(0, |g| g.hand.sleeps);
            let deadline = Instant::now() + PATIENCE;
            loop {
                assert!(Instant::now() < deadline, "group did not come to rest");
                let before = read();
                std::thread::sleep(Duration::from_millis(10));
                let after = read();
                let rested = before.iter().zip(&after).all(|(b, a)| {
                    let (was, is) = (figures(b), figures(a));
                    was == is && is[5] == is[6] && sleeps(a) > sleeps(b)
                });
                if rested {
                    return after;
                }
            }
        }

        fn measure(with_residents: bool) -> [u64; 8] {
            let clock = SimClock::new(1_000_000_000);
            let net = Net::new(3);
            let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
            let nodes: Vec<Runtime<Ledger>> = (0..3u16)
                .map(|me| {
                    let mut gcfg = GroupConfig::new(55, me, 3, GROUP_SEED);
                    gcfg.new_group = true;
                    gcfg.tune = never_commit_tick;
                    Runtime::builder(Ledger)
                        .partitions(1)
                        .configure(|c: &mut RuntimeConfig| {
                            c.spin = 1;
                            c.max_sleep = Duration::from_millis(2);
                        })
                        .clock(Arc::new(clock.clone()))
                        .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                        .group(gcfg, net.links(me))
                        .start()
                        .unwrap()
                })
                .collect();

            // Warm up election and initial metadata before counting.
            for i in 1..=4u64 {
                let _ = deposit(&nodes, "warm", i);
            }

            let mut rhandles = Vec::new();
            if with_residents {
                for rt in &nodes {
                    let port = rt.lend_resident_port(0).unwrap();
                    let (res, _, _, _, _, _) = IdleResident::new(port);
                    rhandles.push(rt.attach_resident(0, Box::new(res)).unwrap());
                }
                wait_for("all three residents enter IN_POLL", || {
                    nodes.iter().all(|rt| rt.handle().sleeps(0).in_poll >= 1)
                });
            }

            let before = at_rest(&nodes);
            for i in 1..=ROUNDS {
                let _ = deposit(&nodes, "round", i);
            }
            let after = at_rest(&nodes);
            let mut sum = [0u64; 8];
            let mut total_sleeps = 0u64;
            let mut total_woken_readers = 0u64;
            let mut total_woken_disk = 0u64;
            for (a, b) in after.iter().zip(&before) {
                let ga = a.group.as_deref().unwrap();
                let gb = b.group.as_deref().unwrap();
                sum[0] += ga.hand.rounds - gb.hand.rounds;
                sum[1] += ga.hand.sent - gb.hand.sent;
                sum[2] += ga.hand.unsent - gb.hand.unsent;
                sum[3] += ga.hand.delivered - gb.hand.delivered;
                sum[4] += ga.hand.undelivered - gb.hand.undelivered;
                sum[5] += ga.hand.disk_given - gb.hand.disk_given;
                sum[6] += ga.hand.disk_done - gb.hand.disk_done;
                sum[7] += ga.disk.appends - gb.disk.appends;
                total_sleeps += ga.hand.sleeps - gb.hand.sleeps;
                total_woken_readers += ga.hand.woken_by_readers - gb.hand.woken_by_readers;
                total_woken_disk += ga.hand.woken_by_disk - gb.hand.woken_by_disk;
            }
            assert!(
                total_sleeps > 0,
                "threads asleep in poller must count in hand.sleeps (with_residents={with_residents})"
            );
            assert!(total_woken_readers <= sum[3]);
            assert!(total_woken_disk <= sum[6]);

            for rh in rhandles {
                rh.close(ResidentClose::Drain);
                assert_eq!(rh.wait(PATIENCE), Some(ResidentExit::Closed));
            }
            for rt in nodes {
                rt.shutdown();
            }
            sum
        }

        let without = measure(false);
        let with = measure(true);
        let expected = [
            ROUNDS,
            4 * ROUNDS,
            0,
            4 * ROUNDS,
            0,
            3 * ROUNDS,
            3 * ROUNDS,
            3 * ROUNDS,
        ];
        assert_eq!(without, expected, "baseline group round counts");
        assert_eq!(
            with, expected,
            "group round counts with idle residents must match baseline"
        );
    }

    #[test]
    fn rebuild_view_over_disk_view_store_swaps_atomically_for_concurrent_scanners_and_isolates_failed_seed()
     {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use zr_core::StoreError;

        struct BulkProjection;

        impl Projection<Ledger> for BulkProjection {
            fn name(&self) -> &str {
                "bulk"
            }

            fn project(
                &mut self,
                _lsn: Lsn,
                _at: Timestamp,
                key: &[u8],
                fact: &Fact,
                out: &mut ViewBatch,
            ) {
                let Fact::Deposited(gen_num) = *fact else {
                    return;
                };
                match key {
                    b"gen1" => {
                        for i in 0..600u32 {
                            out.put(format!("k/{i:04}"), format!("g{gen_num}-{i:04}"));
                        }
                    }
                    b"gen2" => {
                        for i in 0..300u32 {
                            out.delete(format!("k/{i:04}"));
                        }
                        for i in 300..900u32 {
                            out.put(format!("k/{i:04}"), format!("g{gen_num}-{i:04}"));
                        }
                    }
                    b"gen3" => {
                        for i in 300..600u32 {
                            out.delete(format!("k/{i:04}"));
                        }
                        for i in 600..1200u32 {
                            out.put(format!("k/{i:04}"), format!("g{gen_num}-{i:04}"));
                        }
                    }
                    _ => {}
                }
            }
        }

        let net = Net::new(3);
        let node_disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
        let view_disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();

        let nodes: Vec<Runtime<Ledger>> = (0..3u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(71, me, 3, GROUP_SEED);
                gcfg.new_group = true;
                gcfg.tune = quick;
                let vdir = view_disks[usize::from(me)].dir("dview");
                Runtime::builder(Ledger)
                    .partitions(1)
                    .storage(DirStorage::new(node_disks[usize::from(me)].dir("node")))
                    .view(move |_| {
                        let cfg = DiskViewConfig {
                            partition: 0,
                            projection: "bulk".to_string(),
                            app_version: "1".to_string(),
                            cluster: 71,
                            max_batch_bytes: 256 << 10,
                            scan_page_bytes: 256,
                            table_bytes: 8 << 10,
                            ..DiskViewConfig::default()
                        };
                        let store = DiskViewStore::open_runs(vdir.clone(), cfg)?;
                        Ok((Box::new(BulkProjection), Box::new(store)))
                    })
                    .group(gcfg, net.links(me))
                    .start()
                    .unwrap()
            })
            .collect();

        let (primary, lsn1) = deposit(&nodes, "gen1", 1);
        let target = (primary + 2) % 3;
        let healthy = (target + 1) % 3;

        wait_for("all DiskViewStore views reach gen1", || {
            nodes.iter().all(|rt| {
                rt.handle()
                    .view("bulk")
                    .and_then(|v| v.checkpoint(0).ok())
                    .is_some_and(|cp| cp >= lsn1)
            })
        });

        let expected_gen1: BTreeMap<Vec<u8>, Vec<u8>> = (0..600u32)
            .map(|i| {
                (
                    format!("k/{i:04}").into_bytes(),
                    format!("g1-{i:04}").into_bytes(),
                )
            })
            .collect();
        let expected_gen2: BTreeMap<Vec<u8>, Vec<u8>> = (300..900u32)
            .map(|i| {
                (
                    format!("k/{i:04}").into_bytes(),
                    format!("g2-{i:04}").into_bytes(),
                )
            })
            .collect();

        // Cut `target` so its DiskViewStore stays live at `gen1` (600 keys), while
        // the remaining quorum commits `gen2` (900 changed keys: 300 deleted,
        // 300 updated, 300 inserted -> > 512 changed keys).
        net.cut(target, true);
        let (_, lsn2) = deposit(&nodes, "gen2", 2);
        wait_for("healthy peer DiskViewStore reaches gen2", || {
            nodes[healthy]
                .handle()
                .view("bulk")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= lsn2)
        });

        // Continuously scan `target`'s multi-page DiskViewStore while `rebuild_view_from`
        // seeds > 512 changed keys: every scan must equal either `expected_gen1` or
        // `expected_gen2`, never a half-deleted or half-seeded intermediate mix.
        let v_target = nodes[target].handle().view("bulk").unwrap();
        let v_healthy = nodes[healthy].handle().view("bulk").unwrap();
        let stop_scan = Arc::new(AtomicBool::new(false));
        let scans_completed = Arc::new(AtomicUsize::new(0));
        let v_scan = v_target.clone();
        let stop_bg = Arc::clone(&stop_scan);
        let count_bg = Arc::clone(&scans_completed);
        let g1 = expected_gen1.clone();
        let g2 = expected_gen2.clone();
        let scanner = std::thread::spawn(move || {
            let mut saw_g2 = false;
            while !stop_bg.load(Ordering::Acquire) || !saw_g2 {
                let mut got = BTreeMap::new();
                v_scan
                    .scan(0, b"", |k, v| {
                        got.insert(k.to_vec(), v.to_vec());
                        true
                    })
                    .expect("scan during online DiskViewStore rebuild must not fail");
                if got == g2 {
                    saw_g2 = true;
                } else {
                    assert_eq!(
                        got,
                        g1,
                        "concurrent scan observed torn intermediate state ({} entries)",
                        got.len()
                    );
                }
                count_bg.fetch_add(1, Ordering::Release);
            }
        });

        while scans_completed.load(Ordering::Acquire) < 4 {
            std::thread::yield_now();
        }
        let cp = nodes[target]
            .rebuild_view_from(0, "bulk", &v_healthy)
            .expect("online DiskViewStore rebuild must succeed");
        assert!(cp.checkpoint >= lsn2);
        stop_scan.store(true, Ordering::Release);
        scanner.join().expect("scanner thread must pass cleanly");
        assert!(scans_completed.load(Ordering::Acquire) >= 5);

        // Advance `healthy` to `gen3` (another 900 changed keys), inject a disk-full
        // write failure on `target`'s view disk during `rebuild_view_from`, and
        // confirm the failed seed leaves the view out of service and refusing reads.
        let (_, lsn3) = deposit(&nodes, "gen3", 3);
        wait_for("healthy peer DiskViewStore reaches gen3", || {
            nodes[healthy]
                .handle()
                .view("bulk")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= lsn3)
        });
        view_disks[target].set_faults(Faults {
            full: (1, 1),
            latency: (0, 0),
            ..Faults::default()
        });
        let err = nodes[target]
            .rebuild_view_from(0, "bulk", &v_healthy)
            .expect_err("injected full fault during seed must fail rebuild");
        assert!(matches!(err, MembershipError::Failed(_)), "{err:?}");
        let h = nodes[target].health();
        assert_eq!(h.views_out_of_service, 1);
        assert!(!h.is_ok());
        assert!(matches!(
            v_target.get(0, b"k/0400"),
            Err(StoreError::Corrupt(_))
        ));
        assert!(matches!(
            v_target.scan(0, b"", |_, _| true),
            Err(StoreError::Corrupt(_))
        ));

        net.cut(target, false);
        for rt in nodes {
            rt.shutdown();
        }
    }
}

#[test]
fn peer_view_transfer_resets_deadline_per_page_and_fails_fast_over_limit() {
    #[derive(Clone)]
    struct BigView;
    impl Projection<Ledger> for BigView {
        fn name(&self) -> &str {
            "bigview"
        }
        fn project(
            &mut self,
            _lsn: Lsn,
            _at: Timestamp,
            key: &[u8],
            fact: &Fact,
            out: &mut ViewBatch,
        ) {
            match fact {
                Fact::Padded { .. } => {
                    let val = vec![b'v'; 24 * 1024];
                    for i in 0..20u32 {
                        out.put(
                            format!("{}-{}", String::from_utf8_lossy(key), i).into_bytes(),
                            val.clone(),
                        );
                    }
                }
                Fact::Deposited(amount) => {
                    out.put(
                        format!("acct/{}", String::from_utf8_lossy(key)).into_bytes(),
                        format!("{amount}").into_bytes(),
                    );
                }
                _ => {}
            }
        }
    }

    // Part A: Delayed-page link double taking > 2 s total across pages while
    // keeping each inter-page gap below the 2 s per-page progress timeout.
    struct DelayViewReplyLinks {
        inner: Arc<dyn PeerLinks>,
        delay: Duration,
        page_seq: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl PeerLinks for DelayViewReplyLinks {
        fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
            self.inner.start(inbound)
        }
        fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
            self.inner.cluster(cluster_id)
        }
        fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
            if message.first() == Some(&97) && message.get(23) == Some(&0) {
                let idx = self
                    .page_seq
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx > 0 {
                    std::thread::sleep(self.delay);
                }
            }
            self.inner.send(to, version, message)
        }
        fn version(&self, node: u16) -> u16 {
            self.inner.version(node)
        }
        fn versions(&self, out: &mut [u16]) {
            self.inner.versions(out);
        }
        fn peer(&self, node: u16, address: Option<&str>) {
            self.inner.peer(node, address);
        }
        fn stop(&self) {
            self.inner.stop();
        }
    }

    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(3141, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = |c| {
                quick(c);
                c.max_batches = 32;
                c.release_step = 4;
            };
            let links: Arc<dyn PeerLinks> = Arc::new(DelayViewReplyLinks {
                inner: net.links(me),
                delay: Duration::from_millis(900),
                page_seq: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            });
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .configure(|c| {
                    c.snapshot_every = 8;
                    c.snapshot_on_shutdown = false;
                    c.scrub_rate = 0;
                })
                .view(|_| Ok((Box::new(BigView), Box::new(MemViewStore::new()))))
                .group(gcfg, links)
                .start()
                .unwrap()
        })
        .collect();

    // Commit two padded commands producing 40 * 24 KiB (~960 KiB, 4 pages of
    // <= 256 KiB each; 3 inter-page delays * 900 ms = ~2.7 s total, < 2 s per page).
    let (primary, p_lsn) = pad_group(&nodes, "big", 64);
    let target = (primary + 2) % 3;
    let healthy = (target + 1) % 3;
    wait_for("all views reach big pad", || {
        nodes.iter().all(|rt| {
            rt.handle()
                .view("bigview")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= p_lsn)
        })
    });
    let (_, p2_lsn) = pad_group(&nodes, "big2", 64);
    wait_for("all views reach big2", || {
        nodes.iter().all(|rt| {
            rt.handle()
                .view("bigview")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= p2_lsn)
        })
    });
    let deposit_live = |rts: &[Runtime<Ledger>], skip: usize, key: &str, amount: u64| {
        let deadline = Instant::now() + SETTLE;
        let mut at = (skip + 1) % rts.len();
        loop {
            assert!(Instant::now() < deadline, "no live node accepted deposit");
            if at == skip {
                at = (at + 1) % rts.len();
                continue;
            }
            match answered(rts[at].handle().command(key, Command::Deposit(amount))) {
                Outcome::Accepted { position, .. } => return position.lsn,
                Outcome::Refused(refusal) => {
                    at = refusal
                        .leader
                        .map(usize::from)
                        .filter(|&i| i < rts.len() && i != skip)
                        .unwrap_or_else(|| (at + 1) % rts.len());
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("expected Accepted for deposit({key}, {amount}), got {other:?}"),
            }
        }
    };

    net.cut(target, true);
    for i in 0..36u64 {
        let _ = deposit_live(&nodes, target, &format!("d{i}"), i + 1);
    }
    wait_for("quorum releases past big2", || {
        batch_firsts(&disks[healthy])
            .first()
            .is_some_and(|&f| f > p2_lsn.0 + 1)
    });
    net.cut(target, false);
    wait_for("target skips past log base", || {
        nodes[target].health().views_out_of_service >= 1
    });
    let began_a = Instant::now();
    let rebuilt = nodes[target]
        .rebuild_view(0, "bigview")
        .expect("delayed multi-page transfer making progress must succeed");
    assert!(
        began_a.elapsed() >= Duration::from_secs(2),
        "expected delayed transfer to exceed single 2 s wall-clock deadline: {:?}",
        began_a.elapsed()
    );
    assert!(rebuilt.checkpoint >= p2_lsn);
    for rt in nodes {
        rt.shutdown();
    }

    // Part B: View exceeding `with_view_transfer_max_bytes` fails immediately
    // with an explicit limit error pointing to the config setter and zr-ctl.
    let net2 = Net::new(3);
    let disks2: Vec<SimDisk> = (0..3).map(|_| fast_disk()).collect();
    let cap = 4096usize;
    let nodes2: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg =
                GroupConfig::new(3142, me, 3, GROUP_SEED).with_view_transfer_max_bytes(cap);
            gcfg.new_group = true;
            gcfg.tune = |c| {
                quick(c);
                c.max_batches = 32;
                c.release_step = 4;
            };
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(disks2[usize::from(me)].dir("node")))
                .configure(|c| {
                    c.snapshot_every = 8;
                    c.snapshot_on_shutdown = false;
                    c.scrub_rate = 0;
                })
                .view(|_| Ok((Box::new(BigView), Box::new(MemViewStore::new()))))
                .group(gcfg, net2.links(me))
                .start()
                .unwrap()
        })
        .collect();
    let (primary2, big_lsn) = pad_group(&nodes2, "over", 64);
    let target2 = (primary2 + 2) % 3;
    let healthy2 = (target2 + 1) % 3;
    wait_for("all views reach over pad", || {
        nodes2.iter().all(|rt| {
            rt.handle()
                .view("bigview")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= big_lsn)
        })
    });
    net2.cut(target2, true);
    for i in 0..36u64 {
        let _ = deposit_live(&nodes2, target2, &format!("o{i}"), i + 1);
    }
    wait_for("quorum releases past over pad (cap test)", || {
        batch_firsts(&disks2[healthy2])
            .first()
            .is_some_and(|&f| f > big_lsn.0 + 1)
    });
    net2.cut(target2, false);
    wait_for("target2 skips past log base (cap test)", || {
        nodes2[target2].health().views_out_of_service >= 1
    });
    let began = Instant::now();
    let err = nodes2[target2]
        .rebuild_view(0, "bigview")
        .expect_err("view over transfer cap must fail");
    let elapsed = began.elapsed();
    let msg = err.to_string();
    assert!(
        matches!(err, MembershipError::Invalid(_)),
        "expected Invalid for TOO_LARGE, got {err:?}"
    );
    assert!(
        msg.contains(&cap.to_string())
            && msg.contains("with_view_transfer_max_bytes")
            && msg.contains("zr-ctl view restore"),
        "unexpected error message: {msg}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "TOO_LARGE must fail fast without retrying 3 rounds: {elapsed:?}"
    );
    for rt in nodes2 {
        rt.shutdown();
    }
}
