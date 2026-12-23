//! Deterministic cluster simulator tests for cryptographic erasure:
//!
//! 1. Byte-for-byte convergence of saved partition state (application state,
//!    idempotency table, durable timers) and placement-keyed blob pins at and
//!    after erasure record `q` when replaying with vs. without the scope key
//!    (including offline archive restore via `pending_erasures.bin`).
//! 2. Down member returning after `erase_deadline` behind `q` installs a peer
//!    snapshot at or past `q` via `need_snapshot_at` without replaying across
//!    the destroyed key, while `ErasureGate` destroys the key at
//!    `erase_deadline`.
//! 3. Primary change between `q` and key destruction: an unreported member
//!    holds `replay_low_water` at `0` until it reports to the new primary (then
//!    destroying via `LowWaterPassed`) or until `erase_deadline` elapses.
//! 4. Replicated-memory acknowledgements: crashing/restarting between `q`'s
//!    memory commit (`commit_mem >= q`) and durable commit (`commit < q`)
//!    never tombstones or destroys the key prematurely.
//! 5. Single-node `replay_low_water` equals the node's own local replay floor.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zero_rs_sim::{ClusterConfig, ClusterWorld, LogStore, NetFaults};
use zr_blob::MemBlobStore;
use zr_cluster::{
    DestroyReason, ErasureAction, ErasureGate, ErasurePhase, MemoryAcks, MemoryQuorum, OnLoss,
};
use zr_core::{
    App, ApplyCtx, BlobRef, BlobStore, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey,
    Log, Lsn, Nanos, PartitionId, PartitionRule, Position, Promise, Publish, QueryCtx, SnapshotCtx,
    SnapshotStore, Timer, Timestamp,
};
use zr_engine::{
    BlobPinFollower, BlobPins, Caller, Core, Engine, EngineConfig, Follower, Outcome,
    PENDING_ERASURES_FILE, Replica, SharedBlobStore, validate_pending_erasures_file,
};
use zr_io::{Dir, Faults, StdDir, StdOptions};
use zr_store::MemSnapshotStore;
use zr_testkit::MemLog;

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 30_000 * MS;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-sim-erasure-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn wait_primary(world: &mut ClusterWorld, within: Nanos) -> usize {
    let until = world.now() + within;
    while world.now() < until {
        if let Some(p) = world.primary() {
            return p;
        }
        world.advance(MS);
    }
    panic!("no primary elected within {} ms", within / MS);
}

fn wait_primary_other_than(world: &mut ClusterWorld, old: usize, within: Nanos) -> usize {
    let until = world.now() + within;
    while world.now() < until {
        if let Some(p) = world.primary()
            && p != old
        {
            return p;
        }
        world.advance(MS);
    }
    panic!(
        "no primary other than {old} elected within {} ms",
        within / MS
    );
}

fn wait_commit(world: &mut ClusterWorld, node: usize, target: Lsn, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        if world.replica(node).is_some_and(|r| r.commit() >= target) {
            return;
        }
        world.advance(MS);
    }
    panic!(
        "replica {node} did not reach durable commit {target} within {} ms",
        within / MS
    );
}

fn commit_until_lsn(world: &mut ClusterWorld, target: Lsn) -> Lsn {
    loop {
        let p = wait_primary(world, 5_000 * MS);
        let cur = world.replica(p).unwrap().commit();
        if cur >= target {
            return cur;
        }
        match world.write(p) {
            Ok(last) => wait_commit(world, p, last, 5_000 * MS),
            Err(_) => world.advance(5 * MS),
        }
    }
}

fn wait_all_exposed(world: &mut ClusterWorld, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        if (0..3).all(|i| world.replica(i).is_some_and(|r| r.exposed())) {
            return;
        }
        world.advance(MS);
    }
    panic!("not all replicas became exposed within {} ms", within / MS);
}

fn wait_commit_mem_ahead(world: &mut ClusterWorld, primary: usize, target: Lsn, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        if let Some(r) = world.replica(primary)
            && r.commit_mem() >= target
        {
            assert!(
                r.commit() < target,
                "expected commit_mem ({}) ahead of durable commit ({})",
                r.commit_mem(),
                r.commit()
            );
            return;
        }
        world.advance(MS);
    }
    panic!(
        "primary {primary} did not reach commit_mem >= {target} within {} ms",
        within / MS
    );
}

fn clean_cluster_cfg(seed: u64, replicas: u16, snapshot_every: u64) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults::none();
    cfg.disk = Faults::default();
    cfg.max_drift_ppm = 0;
    cfg.max_offset = 0;
    cfg.snapshot_every = snapshot_every;
    cfg.snapshot_pad = 64;
    cfg.store = LogStore::Batches;
    cfg.tune = |c| {
        c.heartbeat = 20 * MS;
        c.election_timeout = 200 * MS;
        c.scrub_interval = 0;
        c.erase_deadline = 4_000 * MS;
    };
    cfg
}

fn slow_disk_memory_ack_cfg(seed: u64) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, 3);
    cfg.net = NetFaults {
        latency: (100_000, 300_000),
        ..NetFaults::none()
    };
    cfg.disk = Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    };
    cfg.disk_latency = (15 * MS, 18 * MS);
    cfg.max_drift_ppm = 0;
    cfg.max_offset = 0;
    cfg.snapshot_every = u64::MAX;
    cfg.store = LogStore::Batches;
    cfg.tune = |c| {
        c.election_timeout = 500 * MS;
        c.scrub_interval = 0;
        c.erase_deadline = 500 * MS;
    };
    cfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
    cfg.on_loss = OnLoss::Automatic;
    cfg
}

#[test]
fn down_member_returning_after_erase_deadline_installs_peer_snapshot_past_q() {
    // snapshot_every = 12 so peers take a snapshot strictly past q while
    // `older == 0` (so `base == 0`, proving `need_snapshot_at` installs past q
    // even before log compaction advances `base`).
    let mut world = ClusterWorld::new(clean_cluster_cfg(4201, 3, 12));
    let p = wait_primary(&mut world, 5_000 * MS);

    // Commit a few initial batches while all 3 members are online, keeping node 2
    // below `q`.
    let down_node = (p + 2) % 3;
    let before_q = commit_until_lsn(&mut world, Lsn(3));
    world.advance(50 * MS);
    let down_before = world.keeper_lsn(down_node).unwrap();
    world.crash(down_node);

    // Commit erasure position `q` and enough subsequent records for live peers to
    // save a durable snapshot at or past `q`.
    let q_lsn = commit_until_lsn(&mut world, Lsn(before_q.0 + 3));
    let q_pos = Position {
        partition: 0,
        lsn: q_lsn,
    };
    let _ = commit_until_lsn(&mut world, Lsn(q_lsn.0 + 14));
    world.advance(100 * MS);
    assert!(
        world.replica(p).unwrap().snapshot() >= q_lsn,
        "live primary must hold a snapshot at or past q ({q_lsn})"
    );

    let deadline = world.replica(p).unwrap().erase_deadline();
    assert_eq!(deadline, 4_000 * MS);
    let mut gate = ErasureGate::new(deadline).unwrap();
    gate.schedule(b"scope-key-1".to_vec(), q_pos).unwrap();

    // Durable commit >= q -> tombstone emitted immediately. Because down_node is
    // offline below q, primary's replay_low_water stays <= down_before < q, so the
    // key is NOT destroyed yet.
    let mut actions = Vec::new();
    let t_durable = world.now();
    gate.step_replica(world.replica(p).unwrap(), t_durable, &mut actions);
    assert_eq!(
        actions,
        vec![ErasureAction::Tombstone {
            key_id: b"scope-key-1".to_vec(),
            at: q_pos,
        }]
    );
    assert!(
        world.replica(p).unwrap().replay_low_water() <= q_lsn,
        "down node must hold replay_low_water <= q"
    );

    // Halfway to erase_deadline: still tombstoned, not destroyed.
    actions.clear();
    world.advance(deadline / 2);
    gate.step_replica(world.replica(p).unwrap(), world.now(), &mut actions);
    assert!(actions.is_empty());
    assert_eq!(
        gate.phase(b"scope-key-1"),
        Some(ErasurePhase::Tombstoned {
            durable_at: t_durable
        })
    );

    // Past erase_deadline: key is destroyed via DeadlineElapsed even though
    // down_node is still offline.
    world.advance(deadline);
    gate.step_replica(world.replica(p).unwrap(), world.now(), &mut actions);
    assert_eq!(
        actions,
        vec![ErasureAction::Destroy {
            key_id: b"scope-key-1".to_vec(),
            at: q_pos,
            reason: DestroyReason::DeadlineElapsed,
        }]
    );

    // Down member returns behind `q`: gate requires a peer snapshot at >= q.
    world.restart(down_node);
    let local_at = world.keeper_lsn(down_node).unwrap();
    assert!(local_at <= down_before && local_at < q_lsn);
    assert_eq!(gate.required_snapshot_lsn(0, local_at), Some(q_lsn));

    let installed_before = world.replica(down_node).unwrap().counters().installed;
    assert!(world.request_snapshot_at(down_node, q_lsn));
    assert!(world.replica(down_node).unwrap().needs_snapshot());

    // Drive the cluster until down_node finishes installing a peer snapshot >= q
    // and clears `needs_snapshot`.
    let until = world.now() + 10_000 * MS;
    while world.now() < until {
        if let Some(r) = world.replica(down_node)
            && !r.needs_snapshot()
            && world.keeper_lsn(down_node).is_some_and(|lsn| lsn >= q_lsn)
        {
            break;
        }
        world.advance(10 * MS);
    }

    let down_rep = world.replica(down_node).unwrap();
    assert!(!down_rep.needs_snapshot());
    assert!(
        down_rep.counters().installed > installed_before,
        "returning member must install a peer snapshot rather than replaying across q"
    );
    assert!(
        world.keeper_lsn(down_node).unwrap() >= q_lsn,
        "returning member keeper must be at or past q after snapshot install"
    );
    assert_eq!(
        gate.required_snapshot_lsn(0, world.keeper_lsn(down_node).unwrap()),
        None
    );

    world.settle(SETTLE).unwrap();
    world.check().unwrap();
}

#[test]
fn primary_change_between_q_and_destruction_holds_key_back_until_report_or_deadline() {
    let mut world = ClusterWorld::new(clean_cluster_cfg(4202, 3, 6));
    let p1 = wait_primary(&mut world, 5_000 * MS);

    // Commit records through q1 so q1 is durable while snapshots are still <= q1.
    let q1_lsn = commit_until_lsn(&mut world, Lsn(4));
    let q1_pos = Position {
        partition: 0,
        lsn: q1_lsn,
    };

    let deadline = world.replica(p1).unwrap().erase_deadline();
    let mut gate = ErasureGate::new(deadline).unwrap();
    gate.schedule(b"key-failover-report".to_vec(), q1_pos)
        .unwrap();

    let mut actions = Vec::new();
    let t_durable_1 = world.now();
    gate.step_replica(world.replica(p1).unwrap(), t_durable_1, &mut actions);
    assert_eq!(
        actions,
        vec![ErasureAction::Tombstone {
            key_id: b"key-failover-report".to_vec(),
            at: q1_pos,
        }]
    );

    // Isolate p1 so the other two replicas elect a new primary p2 != p1.
    // p1 has NOT reported a low-water mark to p2!
    world.isolate(p1, true);
    let p2 = wait_primary_other_than(&mut world, p1, 5_000 * MS);

    // Advance commits and snapshots on the live majority (p2 + third member) far
    // past q1.
    let _ = commit_until_lsn(&mut world, Lsn(q1_lsn.0 + 18));
    world.advance(200 * MS);

    let p2_rep = world.replica(p2).unwrap();
    assert_eq!(
        p2_rep.member_replay_low_water(p1 as u16),
        Some(Lsn::ZERO),
        "unreported member after primary change must be tracked as 0"
    );
    assert_eq!(
        p2_rep.replay_low_water(),
        Lsn::ZERO,
        "unreported member must hold aggregated replay_low_water at 0"
    );

    // Before erase_deadline: key MUST stay tombstoned (held back by unreported p1).
    actions.clear();
    gate.step_replica(p2_rep, world.now(), &mut actions);
    assert!(
        actions.is_empty(),
        "key must not destroy while unreported member holds replay_low_water == 0"
    );

    // Heal p1: it catches up, saves snapshots past q1, and reports its replay floor
    // in PrepareOk to the active primary -> low_water passes q1 -> key destroys via
    // LowWaterPassed (well before erase_deadline)!
    world.isolate(p1, false);
    let _ = commit_until_lsn(&mut world, Lsn(q1_lsn.0 + 36));
    let until = world.now() + 3_000 * MS;
    let cur_p = loop {
        if let Some(p) = world.primary()
            && world
                .replica(p)
                .is_some_and(|r| r.replay_low_water() > q1_lsn)
        {
            break p;
        }
        assert!(
            world.now() < until,
            "replay_low_water never passed q1 ({q1_lsn}) after healing p1"
        );
        world.advance(20 * MS);
    };
    assert!(
        world.now() < t_durable_1 + deadline,
        "healed cluster should report low_water before erase_deadline"
    );
    let cur_rep = world.replica(cur_p).unwrap();
    assert!(cur_rep.replay_low_water() > q1_lsn);
    actions.clear();
    gate.step_replica(cur_rep, world.now(), &mut actions);
    assert_eq!(
        actions,
        vec![ErasureAction::Destroy {
            key_id: b"key-failover-report".to_vec(),
            at: q1_pos,
            reason: DestroyReason::LowWaterPassed,
        }]
    );

    // Second key: isolate cur_p to force another primary change and keep cur_p
    // isolated past erase_deadline -> key destroys via DeadlineElapsed.
    let base_commit = cur_rep.commit().0;
    let q2_lsn = commit_until_lsn(&mut world, Lsn(base_commit + 4));
    let q2_pos = Position {
        partition: 0,
        lsn: q2_lsn,
    };
    let cur_p2 = wait_primary(&mut world, 5_000 * MS);
    gate.schedule(b"key-failover-deadline".to_vec(), q2_pos)
        .unwrap();
    actions.clear();
    gate.step_replica(world.replica(cur_p2).unwrap(), world.now(), &mut actions);
    assert_eq!(
        actions,
        vec![ErasureAction::Tombstone {
            key_id: b"key-failover-deadline".to_vec(),
            at: q2_pos,
        }]
    );

    world.isolate(cur_p2, true);
    let p3 = wait_primary_other_than(&mut world, cur_p2, 5_000 * MS);
    assert_eq!(world.replica(p3).unwrap().replay_low_water(), Lsn::ZERO);
    world.advance(deadline + 50 * MS);
    let cur_p3 = wait_primary(&mut world, 5_000 * MS);
    actions.clear();
    gate.step_replica(world.replica(cur_p3).unwrap(), world.now(), &mut actions);
    assert_eq!(
        actions,
        vec![ErasureAction::Destroy {
            key_id: b"key-failover-deadline".to_vec(),
            at: q2_pos,
            reason: DestroyReason::DeadlineElapsed,
        }]
    );

    world.isolate(cur_p2, false);
    world.settle(SETTLE).unwrap();
    world.check().unwrap();
}

#[test]
fn memory_ack_restart_between_memory_commit_and_durable_commit_does_not_destroy_key() {
    // Part A: single-node crash between memory commit and durable commit never
    // tombstones/destroys before q reaches durable commit, then tombstones once q
    // commits durably.
    let mut world = ClusterWorld::new(slow_disk_memory_ack_cfg(4203));
    let p = wait_primary(&mut world, 5_000 * MS);

    let warm = world
        .write_with_promise(p, Promise::Replicated)
        .expect("warm write");
    wait_all_exposed(&mut world, 5_000 * MS);
    assert!(world.replica(p).unwrap().commit() >= warm);

    let q_lsn = world
        .write_with_promise(p, Promise::Replicated)
        .expect("memory-acked erasure write");
    wait_commit_mem_ahead(&mut world, p, q_lsn, 100 * MS);
    let q_pos = Position {
        partition: 0,
        lsn: q_lsn,
    };

    let deadline = world.replica(p).unwrap().erase_deadline();
    let mut gate = ErasureGate::new(deadline).unwrap();
    gate.schedule_replica(
        world.replica(p).unwrap(),
        b"mem-key-survives".to_vec(),
        q_lsn,
    )
    .unwrap();

    // Even if time jumps past erase_deadline while q is only memory-committed
    // (commit < q <= commit_mem), ErasureGate emits ZERO actions.
    let mut actions = Vec::new();
    gate.step_replica(
        world.replica(p).unwrap(),
        world.now() + deadline * 4,
        &mut actions,
    );
    assert!(actions.is_empty());
    assert_eq!(
        gate.phase(b"mem-key-survives"),
        Some(ErasurePhase::AwaitingDurable)
    );

    // Crash and restart a backup right in the window before disk sync completes.
    let backup = (p + 1) % 3;
    world.crash(backup);
    assert!(world.replica(p).unwrap().commit() < q_lsn);
    gate.step_replica(world.replica(p).unwrap(), world.now(), &mut actions);
    assert!(actions.is_empty());
    world.restart(backup);

    // Once q reaches durable commit, ErasureGate emits Tombstone (and NOT before).
    wait_commit(&mut world, p, q_lsn, 5_000 * MS);
    gate.step_replica(world.replica(p).unwrap(), world.now(), &mut actions);
    assert_eq!(
        actions,
        vec![ErasureAction::Tombstone {
            key_id: b"mem-key-survives".to_vec(),
            at: q_pos,
        }]
    );
    world.settle(SETTLE).unwrap();
    world.check().unwrap();

    // Part B: full-cluster crash between memory commit and durable commit loses
    // the unsynced batch -> ErasureGate NEVER tombstones or destroys the key!
    let mut world_all = ClusterWorld::new(slow_disk_memory_ack_cfg(4204));
    let p_all = wait_primary(&mut world_all, 5_000 * MS);
    let warm2 = world_all
        .write_with_promise(p_all, Promise::Replicated)
        .expect("warm write");
    wait_all_exposed(&mut world_all, 5_000 * MS);
    assert!(world_all.replica(p_all).unwrap().commit() >= warm2);

    let q2_lsn = world_all
        .write_with_promise(p_all, Promise::Replicated)
        .expect("lost memory-acked write");
    wait_commit_mem_ahead(&mut world_all, p_all, q2_lsn, 100 * MS);
    let q2_pos = Position {
        partition: 0,
        lsn: q2_lsn,
    };

    let mut gate2 = ErasureGate::new(500 * MS).unwrap();
    gate2
        .schedule_replica(
            world_all.replica(p_all).unwrap(),
            b"mem-key-lost".to_vec(),
            q2_lsn,
        )
        .unwrap();
    assert_eq!(gate2.entry(b"mem-key-lost").unwrap().at, q2_pos);

    // Crash all three replicas before disk sync finishes, then restart all.
    world_all.crash_all();
    world_all.advance(100 * MS);
    for i in 0..3 {
        world_all.restart(i);
    }
    let p_after = wait_primary(&mut world_all, 10_000 * MS);
    assert!(
        world_all.replica(p_after).unwrap().commit() < q2_lsn,
        "unsynced memory-only batch should not be durable after full-cluster crash"
    );

    actions.clear();
    world_all.advance(2_000 * MS);
    gate2.step_replica(
        world_all.replica(p_after).unwrap(),
        world_all.now(),
        &mut actions,
    );
    assert!(
        actions.is_empty(),
        "key must never be tombstoned or destroyed when q never became durable"
    );

    // Write new records until durable commit passes the lost `q2_lsn` and step
    // `gate2`: the lost erasure's key must stay untouched, and scheduling a new
    // erasure of the same key at its new position must succeed.
    let _ = commit_until_lsn(&mut world_all, Lsn(q2_lsn.0 + 3));
    let p_reused = wait_primary(&mut world_all, 5_000 * MS);
    assert!(world_all.replica(p_reused).unwrap().commit() > q2_lsn);
    actions.clear();
    gate2.step_replica(
        world_all.replica(p_reused).unwrap(),
        world_all.now() + 2_000 * MS,
        &mut actions,
    );
    assert!(
        actions.is_empty(),
        "reused LSN after accepted loss must not tombstone or destroy lost erasure key, got {actions:?}"
    );
    assert_eq!(gate2.phase(b"mem-key-lost"), None);

    let q3_lsn = commit_until_lsn(&mut world_all, Lsn(q2_lsn.0 + 5));
    let p_q3 = wait_primary(&mut world_all, 5_000 * MS);
    assert_eq!(
        gate2.schedule_replica(
            world_all.replica(p_q3).unwrap(),
            b"mem-key-lost".to_vec(),
            q3_lsn,
        ),
        Ok(true),
        "new erasure of the same key at its new position must be accepted"
    );
}

#[test]
fn single_node_replay_low_water_tracks_local_replay_floor() {
    let mut world = ClusterWorld::new(clean_cluster_cfg(4205, 1, 5));
    let p = wait_primary(&mut world, 5_000 * MS);

    let q_lsn = commit_until_lsn(&mut world, Lsn(6));
    let q_pos = Position {
        partition: 0,
        lsn: q_lsn,
    };
    let _ = commit_until_lsn(&mut world, Lsn(q_lsn.0 + 18));
    world.advance(100 * MS);

    let r = world.replica(p).unwrap();
    assert_eq!(r.replay_low_water(), r.local_replay_floor());
    assert!(
        r.replay_low_water() > q_lsn,
        "single-node replay_low_water ({}) should advance past q ({q_lsn})",
        r.replay_low_water()
    );

    let mut gate = ErasureGate::new(r.erase_deadline()).unwrap();
    gate.schedule(b"solo-key".to_vec(), q_pos).unwrap();
    let mut actions = Vec::new();
    gate.step_replica(r, world.now(), &mut actions);
    assert_eq!(
        actions,
        vec![
            ErasureAction::Tombstone {
                key_id: b"solo-key".to_vec(),
                at: q_pos,
            },
            ErasureAction::Destroy {
                key_id: b"solo-key".to_vec(),
                at: q_pos,
                reason: DestroyReason::LowWaterPassed,
            },
        ]
    );
    world.check().unwrap();
}

// ----- Convergence test: replica with key vs replica without key vs archive restore -----

const PART: PartitionId = 0;

#[derive(Clone, Debug, PartialEq, Eq)]
enum SimCmd {
    Write {
        value: u64,
        blobs: Vec<BlobRef>,
        timer: Option<(u64, Timestamp)>,
    },
    Erase {
        placement_key: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SimFact {
    Written {
        value: u64,
        blobs: Vec<BlobRef>,
        timer: Option<(u64, Timestamp)>,
    },
    Erased {
        placement_key: Vec<u8>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SimState {
    values: BTreeMap<Vec<u8>, u64>,
}

/// Self-contained erasure-aware application for simulator convergence checks
/// (simulates scope-key tombstoning without needing external crate deps).
#[derive(Clone)]
struct SimEraseApp {
    rule: PartitionRule,
    tombstones: Arc<BTreeMap<Vec<u8>, Position>>,
}

impl SimEraseApp {
    fn new(rule: PartitionRule, tombstones: BTreeMap<Vec<u8>, Position>) -> SimEraseApp {
        SimEraseApp {
            rule,
            tombstones: Arc::new(tombstones),
        }
    }
}

impl App for SimEraseApp {
    type Command = SimCmd;
    type Query = ();
    type Fact = SimFact;
    type Reply = u64;
    type Answer = Option<u64>;
    type Rejection = ();
    type State = SimState;

    const TRACKS_BLOBS: bool = true;

    fn init(&self, _partition: PartitionId) -> SimState {
        SimState::default()
    }

    fn decide(
        &self,
        _state: &SimState,
        command: &SimCmd,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<SimFact>,
    ) -> Result<u64, ()> {
        match command {
            SimCmd::Write {
                value,
                blobs,
                timer,
            } => {
                facts.push(SimFact::Written {
                    value: *value,
                    blobs: blobs.clone(),
                    timer: *timer,
                });
                Ok(*value)
            }
            SimCmd::Erase { placement_key } => {
                facts.push(SimFact::Erased {
                    placement_key: placement_key.clone(),
                });
                Ok(0)
            }
        }
    }

    fn apply(&self, state: &mut SimState, fact: &SimFact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            SimFact::Written { value, timer, .. } => {
                state.values.insert(ctx.key.to_vec(), *value);
                if let Some((id, due)) = *timer {
                    ctx.timers
                        .set(Timer::new(id, due, ctx.key.to_vec(), b"fire".to_vec()));
                }
            }
            SimFact::Erased { placement_key } => {
                state.values.retain(|k, _| {
                    self.rule.placement_key(k).ok() != Some(placement_key.as_slice())
                });
            }
        }
    }

    fn query(&self, state: &SimState, _query: &(), ctx: &QueryCtx<'_>) -> Option<u64> {
        state.values.get(ctx.key).copied()
    }

    fn publish(&self, key: &[u8], fact: &SimFact, out: &mut Publish<'_>) {
        if let SimFact::Written { value, .. } = fact {
            out.push(key, &value.to_le_bytes());
        }
    }

    fn blob_refs(&self, fact: &SimFact, out: &mut Vec<BlobRef>) {
        if let SimFact::Written { blobs, .. } = fact {
            out.extend_from_slice(blobs);
        }
    }

    fn erases<'a>(&self, fact: &'a SimFact) -> Option<&'a [u8]> {
        match fact {
            SimFact::Erased { placement_key } => Some(placement_key.as_slice()),
            SimFact::Written { .. } => None,
        }
    }

    fn encode_fact(&self, fact: &SimFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            SimFact::Written {
                value,
                blobs,
                timer,
            } => {
                out.push(1);
                out.extend_from_slice(&value.to_le_bytes());
                out.extend_from_slice(&(blobs.len() as u32).to_le_bytes());
                for b in blobs {
                    out.extend_from_slice(&b.hash);
                    out.extend_from_slice(&b.len.to_le_bytes());
                }
                match timer {
                    Some((id, due)) => {
                        out.push(1);
                        out.extend_from_slice(&id.to_le_bytes());
                        out.extend_from_slice(&due.0.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            SimFact::Erased { placement_key } => {
                out.push(2);
                out.extend_from_slice(&(placement_key.len() as u32).to_le_bytes());
                out.extend_from_slice(placement_key);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<SimFact>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("empty fact"))?;
        match tag {
            1 => {
                // Scope-local fact: if its placement key is tombstoned, return Erased.
                if let Ok(pk) = self.rule.placement_key(ctx.key)
                    && let Some(&by) = self.tombstones.get(pk)
                {
                    return Ok(DecodeOutcome::Erased { by });
                }
                if rest.len() < 12 {
                    return Err(CodecError::new("truncated write fact"));
                }
                let value = u64::from_le_bytes(rest[0..8].try_into().unwrap());
                let nblobs = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
                let mut at = 12usize;
                let mut blobs = Vec::with_capacity(nblobs);
                for _ in 0..nblobs {
                    let hash: [u8; 32] = rest[at..at + 32].try_into().unwrap();
                    at += 32;
                    let len = u64::from_le_bytes(rest[at..at + 8].try_into().unwrap());
                    at += 8;
                    blobs.push(BlobRef { hash, len });
                }
                let timer = if rest[at] == 1 {
                    at += 1;
                    let id = u64::from_le_bytes(rest[at..at + 8].try_into().unwrap());
                    at += 8;
                    let due = u64::from_le_bytes(rest[at..at + 8].try_into().unwrap());
                    Some((id, Timestamp(due)))
                } else {
                    None
                };
                Ok(DecodeOutcome::Value(SimFact::Written {
                    value,
                    blobs,
                    timer,
                }))
            }
            2 => {
                let klen = u32::from_le_bytes(rest[0..4].try_into().unwrap()) as usize;
                Ok(DecodeOutcome::Value(SimFact::Erased {
                    placement_key: rest[4..4 + klen].to_vec(),
                }))
            }
            other => Err(CodecError::new(format!("unknown fact tag {other}"))),
        }
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        if let Ok(pk) = self.rule.placement_key(ctx.key)
            && let Some(&by) = self.tombstones.get(pk)
        {
            return Ok(DecodeOutcome::Erased { by });
        }
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("expected 8-byte reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn snapshot(&self, state: &SimState, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&(state.values.len() as u32).to_le_bytes());
        for (k, v) in &state.values {
            out.extend_from_slice(&(k.len() as u32).to_le_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&v.to_le_bytes());
        }
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<SimState, CodecError> {
        let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let mut at = 4usize;
        let mut values = BTreeMap::new();
        for _ in 0..count {
            let klen = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            let key = bytes[at..at + klen].to_vec();
            at += klen;
            let val = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            at += 8;
            values.insert(key, val);
        }
        Ok(SimState { values })
    }
}

fn settle<A: App>(e: &mut Engine<A, u64, ()>) -> Vec<(u64, Outcome<A>)> {
    let mut out = Vec::new();
    for _ in 0..1_000 {
        e.tick();
        while let Some(item) = e.next_outcome() {
            out.push(item);
        }
        if e.is_idle() {
            return out;
        }
    }
    panic!("engine did not settle");
}

fn stage(store: &mut MemBlobStore, payload: &[u8]) -> BlobRef {
    let id = store.begin().unwrap();
    store.write(id, payload).unwrap();
    store.finish_staged(id, Timestamp(1_000_000)).unwrap()
}

fn shared_store(store: &MemBlobStore) -> SharedBlobStore {
    Arc::new(Mutex::new(Box::new(store.clone()) as Box<dyn BlobStore>))
}

#[test]
fn replay_with_key_without_key_and_archive_restore_converge_byte_for_byte_at_and_after_q() {
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let log = MemLog::new();
    let mut blobs_src = MemBlobStore::new();
    let b_t1_only = stage(&mut blobs_src, b"sim-t1-only");
    let b_shared = stage(&mut blobs_src, b"sim-shared");
    let b_t2_only = stage(&mut blobs_src, b"sim-t2-only");

    let app_with_key = Arc::new(SimEraseApp::new(rule, BTreeMap::new()));
    let cfg = EngineConfig {
        partition: PART,
        partition_rule: rule,
        idem_entries: 32,
        idem_bytes: 1 << 20,
        ..EngineConfig::default()
    };
    let mut engine: Engine<SimEraseApp, u64, ()> = Engine::open(
        Arc::clone(&app_with_key),
        (),
        Box::new(log.clone()),
        None,
        cfg.clone(),
    )
    .unwrap();
    engine.set_time(Timestamp(5_000));

    // LSN 1: baseline write on t2 before checkpoint (< q).
    engine.command(
        1,
        &Caller::key(b"t2:init"),
        Some(IdemKey(10)),
        SimCmd::Write {
            value: 1,
            blobs: vec![b_t2_only],
            timer: Some((10, Timestamp(90_000))),
        },
    );
    let _ = settle(&mut engine);

    // Save a checkpoint at LSN 1 (< q) to replay from with vs. without key!
    let mut ckpt_at_1 = Vec::new();
    let mut core_ckpt =
        Core::new(Arc::clone(&app_with_key), PART, 32, 1 << 20).with_partition_rule(rule);
    let mut rdr = log.reopen().reader().unwrap();
    let _ = rdr
        .read(Lsn(1), 1, &mut |lsn, payload| {
            core_ckpt.apply_record(lsn, payload).unwrap();
            Ok(())
        })
        .unwrap();
    assert!(core_ckpt.snapshot(&mut ckpt_at_1));

    // LSN 2: t1 sets durable timer 20, pins b_t1_only + b_shared, remembers IdemKey(20).
    engine.command(
        2,
        &Caller::key(b"t1:acct"),
        Some(IdemKey(20)),
        SimCmd::Write {
            value: 200,
            blobs: vec![b_t1_only, b_shared],
            timer: Some((20, Timestamp(80_000))),
        },
    );
    // LSN 3: t2 pins b_shared as well, remembers IdemKey(30).
    engine.command(
        3,
        &Caller::key(b"t2:acct"),
        Some(IdemKey(30)),
        SimCmd::Write {
            value: 300,
            blobs: vec![b_shared],
            timer: None,
        },
    );
    // LSN 4 (q): erase placement key `t1`.
    engine.command(
        4,
        &Caller::key(b"t1:erase"),
        Some(IdemKey(40)),
        SimCmd::Erase {
            placement_key: b"t1".to_vec(),
        },
    );
    // LSN 5: post-q write on `t2`.
    engine.command(
        5,
        &Caller::key(b"t2:post"),
        Some(IdemKey(50)),
        SimCmd::Write {
            value: 500,
            blobs: Vec::new(),
            timer: None,
        },
    );
    let _ = settle(&mut engine);

    // Build no-key app with tombstone for `t1` at q = (PART, 4).
    let mut tombstones = BTreeMap::new();
    tombstones.insert(
        b"t1".to_vec(),
        Position {
            partition: PART,
            lsn: Lsn(4),
        },
    );
    let app_without_key = Arc::new(SimEraseApp::new(rule, tombstones));

    // Replay from checkpoint at LSN 1 on:
    // (a) replica WITH key,
    // (b) replica WITHOUT key,
    // (c) offline archive restore WITHOUT key using Replica + pending_erasures.bin
    //     saving an intermediate checkpoint at LSN 2 (< q) before continuing to LSN 5!
    let mut core_with = Core::restore(
        Arc::clone(&app_with_key),
        PART,
        32,
        1 << 20,
        Lsn(1),
        &ckpt_at_1,
    )
    .unwrap()
    .with_partition_rule(rule);
    let mut core_without = Core::restore(
        Arc::clone(&app_without_key),
        PART,
        32,
        1 << 20,
        Lsn(1),
        &ckpt_at_1,
    )
    .unwrap()
    .with_partition_rule(rule);

    let mut records = Vec::new();
    let _ = log
        .reopen()
        .reader()
        .unwrap()
        .read(Lsn(2), 16, &mut |lsn, payload| {
            records.push((lsn, payload.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(records.len(), 4);

    // Archive restore with mid-erasure checkpoint (between p=2 and q=4) persisted via
    // pending_erasures.bin.
    let archive_dir = TempDir::new("archive-restore");
    let archive_zr: Arc<dyn Dir> = StdDir::open(archive_dir.path(), StdOptions::default()).unwrap();
    let archive_snaps = MemSnapshotStore::new();
    archive_snaps.clone().save(Lsn(1), &ckpt_at_1).unwrap();
    let core_arch_init = Core::restore(
        Arc::clone(&app_without_key),
        PART,
        32,
        1 << 20,
        Lsn(1),
        &ckpt_at_1,
    )
    .unwrap()
    .with_partition_rule(rule);
    let mut archive_rep = Replica::new(
        core_arch_init,
        log.reopen().reader().unwrap(),
        Box::new(archive_snaps.clone()),
        1, // checkpoint every single record (including LSN 2 & 3 between p and q!)
    )
    .with_pending_dir(Arc::clone(&archive_zr), 1 << 20);
    while archive_rep.step().unwrap() {}
    assert_eq!(archive_rep.newest(), Lsn(5));
    assert_eq!(
        validate_pending_erasures_file(&*archive_zr, PENDING_ERASURES_FILE, Lsn(5)).unwrap(),
        0
    );

    let mut snap_with_q = Vec::new();
    let mut snap_without_q = Vec::new();
    let mut snap_with_after = Vec::new();
    let mut snap_without_after = Vec::new();

    for (lsn, payload) in &records {
        core_with.apply_record(*lsn, payload).unwrap();
        core_without.apply_record(*lsn, payload).unwrap();
        if *lsn == Lsn(4) {
            assert!(core_with.snapshot(&mut snap_with_q));
            assert!(core_without.snapshot(&mut snap_without_q));
        } else if *lsn == Lsn(5) {
            assert!(core_with.snapshot(&mut snap_with_after));
            assert!(core_without.snapshot(&mut snap_without_after));
        }
    }

    let mut snap_archive_after = Vec::new();
    assert!(archive_rep.core().snapshot(&mut snap_archive_after));

    // Byte-for-byte saved partition convergence at q and after q (live, no-key, and archive)!
    assert_eq!(snap_with_q, snap_without_q, "snapshots must match at q");
    assert_eq!(
        snap_with_after, snap_without_after,
        "snapshots must match after q"
    );
    assert_eq!(
        snap_with_after, snap_archive_after,
        "archive restore must match live snapshot byte-for-byte after q"
    );
    assert!(core_with.timer(20).is_none());
    assert!(core_with.timer(10).is_some());

    // BlobPinFollower convergence WITH key vs WITHOUT key.
    let mut blobs_with = MemBlobStore::new();
    let mut blobs_without = MemBlobStore::new();
    for payload in [&b"sim-t1-only"[..], &b"sim-shared"[..], &b"sim-t2-only"[..]] {
        let _ = stage(&mut blobs_with, payload);
        let _ = stage(&mut blobs_without, payload);
    }
    let mut pf_with = BlobPinFollower::new(
        Arc::clone(&app_with_key),
        PART,
        shared_store(&blobs_with),
        log.reopen().reader().unwrap(),
        Arc::new(BlobPins::new(1)),
        log.reopen().first(),
    )
    .unwrap()
    .with_partition_rule(rule);
    let mut pf_without = BlobPinFollower::new(
        Arc::clone(&app_without_key),
        PART,
        shared_store(&blobs_without),
        log.reopen().reader().unwrap(),
        Arc::new(BlobPins::new(1)),
        log.reopen().first(),
    )
    .unwrap()
    .with_partition_rule(rule);
    while pf_with.step().unwrap() {}
    while pf_without.step().unwrap() {}
    assert_eq!(
        blobs_with.pin_entries_snapshot(PART).unwrap(),
        blobs_without.pin_entries_snapshot(PART).unwrap(),
        "blob pin stores must match byte-for-byte at and after q"
    );
    // The released blob goes at the next sweep past the time it is held until.
    blobs_with.sweep(Timestamp(u64::MAX), 16).unwrap();
    assert!(!blobs_with.contains(&b_t1_only).unwrap());
    assert!(blobs_with.contains(&b_shared).unwrap());
    assert!(blobs_with.contains(&b_t2_only).unwrap());

    // Repeating pre-q idempotent command on erased scope returns ReplyErased,
    // while surviving scope returns Accepted duplicate.
    let mut eng_after: Engine<SimEraseApp, u64, ()> = Engine::open(
        Arc::clone(&app_without_key),
        (),
        Box::new(log.reopen()),
        Some((Lsn(5), &snap_archive_after)),
        cfg,
    )
    .unwrap();
    eng_after.set_time(Timestamp(9_000));
    eng_after.command(
        100,
        &Caller::key(b"t1:acct"),
        Some(IdemKey(20)),
        SimCmd::Write {
            value: 200,
            blobs: Vec::new(),
            timer: None,
        },
    );
    let rep_erased = settle(&mut eng_after);
    assert_eq!(
        rep_erased[0].1,
        Outcome::ReplyErased {
            position: Position {
                partition: PART,
                lsn: Lsn(2),
            },
        }
    );

    eng_after.command(
        101,
        &Caller::key(b"t2:acct"),
        Some(IdemKey(30)),
        SimCmd::Write {
            value: 300,
            blobs: Vec::new(),
            timer: None,
        },
    );
    let rep_kept = settle(&mut eng_after);
    assert!(matches!(
        rep_kept[0].1,
        Outcome::Accepted {
            reply: 300,
            duplicate: true,
            ..
        }
    ));
}
