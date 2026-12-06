//! Deterministic simulation tests proving that a group replica restored from
//! a stale backup comes back marked `recovering = true`, does not vote with an
//! older log than what it once acknowledged, catches up from peers, and breaks
//! zero cluster safety invariants.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use zero_rs_sim::{
    CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR, ClusterConfig, ClusterPlan, ClusterWorld,
    LogStore,
};
use zr_cluster::Role;
use zr_core::{Lsn, Nanos};
use zr_io::{ReadOnlyDir, SimDisk};
use zr_wal::{mark_superblock_recovering, verify_superblock};

const MS: Nanos = 1_000_000;
const STEP: Nanos = 5 * MS;
const SETTLE: Nanos = 30_000 * MS;

type DiskBackup = BTreeMap<&'static str, BTreeMap<String, Vec<u8>>>;

/// Copies all durable files of a replica's disk directories (`meta`, `log`, `snap`).
fn backup_replica_disk(disk: &SimDisk) -> DiskBackup {
    let mut out = BTreeMap::new();
    for dir_name in [CLUSTER_META_DIR, CLUSTER_LOG_DIR, CLUSTER_SNAP_DIR] {
        let mut files = BTreeMap::new();
        for name in disk.durable_names(dir_name) {
            if let Some(bytes) = disk.read_file(dir_name, &name) {
                files.insert(name, bytes);
            }
        }
        out.insert(dir_name, files);
    }
    out
}

/// Restores `backup` onto a wiped `disk` and reseals the two-file format-4
/// superblock with `recovering = true` using the exact production helper
/// `zr_wal::mark_superblock_recovering`.
fn restore_replica_disk(disk: &SimDisk, backup: &DiskBackup) {
    for (&dir_name, files) in backup {
        let dir = disk.dir(dir_name);
        for (name, bytes) in files {
            let mut f = dir.create(name).unwrap();
            f.write_at(0, bytes).unwrap();
            f.sync().unwrap();
        }
        dir.sync().unwrap();
    }
    let meta = disk.dir(CLUSTER_META_DIR);
    let state = mark_superblock_recovering(meta.clone(), None).unwrap();
    assert!(state.recovering);
    assert_eq!(state.view, 0);
    assert_eq!(state.voted_view, 0);
    assert_eq!(state.commit_lsn, state.base);

    let report = verify_superblock(&*ReadOnlyDir::wrap(meta)).unwrap();
    assert!(
        report.is_clean(),
        "resealed superblock findings: {:?}",
        report.findings
    );
}

fn wait_for_primary(world: &mut ClusterWorld) -> usize {
    let until = world.now() + SETTLE;
    while world.now() < until {
        if let Some(p) = world.primary() {
            return p;
        }
        world.advance(STEP);
    }
    panic!("no primary elected:\n{}", world.tail(40));
}

fn commit_n(world: &mut ClusterWorld, count: usize) -> Lsn {
    let mut last = Lsn::ZERO;
    for _ in 0..count {
        let deadline = world.now() + SETTLE;
        loop {
            let p = wait_for_primary(world);
            if let Ok(lsn) = world.write(p) {
                last = lsn;
                break;
            }
            assert!(
                world.now() < deadline,
                "write timed out:\n{}",
                world.tail(40)
            );
            world.advance(STEP);
        }
        world.advance(2 * MS);
    }
    let deadline = world.now() + SETTLE;
    while world.now() < deadline {
        if let Some(p) = world.primary()
            && world.replica(p).is_some_and(|r| r.commit() >= last)
        {
            return last;
        }
        world.advance(STEP);
    }
    panic!("commit {last:?} did not settle:\n{}", world.tail(40));
}

fn wait_all_caught_up(world: &mut ClusterWorld, target: Lsn) {
    let deadline = world.now() + SETTLE;
    while world.now() < deadline {
        let n = world.config().replicas as usize;
        if (0..n).all(|i| {
            world
                .replica(i)
                .is_some_and(|r| r.role() != Role::Recovering && r.commit() >= target)
        }) {
            return;
        }
        world.advance(STEP);
    }
    panic!(
        "replicas did not catch up to {target:?}:\n{}",
        world.tail(40)
    );
}

fn run_stale_restore_scenario(seed: u64, replicas: u16, store: LogStore) {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.store = store;
    let mut world = ClusterWorld::new(cfg);

    // Phase 1: commit initial batches on all replicas and snapshot a backup of replica `target`.
    let p1 = commit_n(&mut world, 15);
    wait_all_caught_up(&mut world, p1);
    let primary_1 = wait_for_primary(&mut world);
    let target = (primary_1 + 1) % replicas as usize;
    // Let pending superblock writes settle durably before taking the backup.
    world.advance(50 * MS);
    let backup = backup_replica_disk(world.disk(target));

    // Phase 2: force a view change and commit further batches that `target` acknowledges.
    world.crash(primary_1);
    let p2 = commit_n(&mut world, 20);
    world.restart(primary_1);
    wait_all_caught_up(&mut world, p2);
    let view_before_restore = world.replica(target).unwrap().view();
    assert!(p2 > p1);
    assert!(view_before_restore >= 1);

    // Phase 3: lose `target`'s disk and restore the stale `p1` backup marked `recovering = true`.
    world.lose_disk(target);
    restore_replica_disk(world.disk(target), &backup);
    world.restart(target);

    // Immediately after boot, the restored replica MUST be Recovering (never voting with stale log).
    let restored_role = world.replica(target).unwrap().role();
    assert_eq!(
        restored_role,
        Role::Recovering,
        "seed {seed}: restored replica booted as {restored_role:?} instead of Recovering"
    );

    // Phase 4: trigger election pressure right while `target` is recovering.
    let current_primary = wait_for_primary(&mut world);
    if replicas == 3 {
        // Crash the primary briefly: only 1 normal backup + recovering `target` remain.
        // Because `target` is recovering, it must NOT vote to elect a view with stale state!
        world.crash(current_primary);
        world.advance(1_500 * MS);
        assert!(
            world.primary().is_none(),
            "seed {seed}: a recovering restored replica must not form a quorum with one backup"
        );
        assert_eq!(world.replica(target).unwrap().role(), Role::Recovering);
        world.restart(current_primary);
    } else {
        // In a 5-node group, 3 healthy nodes still form a quorum while `target` recovers.
        world.crash(current_primary);
        let mid = commit_n(&mut world, 10);
        assert!(mid > p2);
        world.restart(current_primary);
    }

    // Phase 5: let `target` recover from peers, commit more batches, verify zero violations.
    wait_all_caught_up(&mut world, p2);
    let p3 = commit_n(&mut world, 15);
    wait_all_caught_up(&mut world, p3);

    assert!(
        world.violations().is_empty(),
        "seed {seed}: safety violations: {:?}\n{}",
        world.violations(),
        world.tail(50)
    );
}

#[test]
fn restored_replica_recovers_safely_on_batch_store() {
    for seed in 90_001..90_005 {
        run_stale_restore_scenario(seed, 3, LogStore::Batches);
    }
    for seed in 90_101..90_103 {
        run_stale_restore_scenario(seed, 5, LogStore::Batches);
    }
}

#[test]
fn restored_replica_recovers_safely_on_segment_store() {
    for seed in 90_201..90_204 {
        run_stale_restore_scenario(seed, 3, LogStore::segments(seed));
    }
}

#[test]
fn served_cluster_restored_replica_with_snapshots_catches_up_cleanly() {
    for seed in 90_301..90_303 {
        let mut cfg = ClusterConfig::new(seed, 3);
        cfg.store = LogStore::Batches;
        cfg.snapshot_every = 8;
        let mut world = ClusterWorld::served(cfg);

        // Drive real application traffic until snapshots and log release occur.
        world.drive(&ClusterPlan::calm(250));
        world.settle(SETTLE).unwrap();

        let primary = wait_for_primary(&mut world);
        let target = (primary + 1) % 3;
        let backup = backup_replica_disk(world.disk(target));
        let backup_commit = world.replica(target).unwrap().commit();

        // Advance well past multiple snapshots so peers release past the backup.
        world.drive(&ClusterPlan::calm(500));
        world.settle(SETTLE).unwrap();
        let after_commit = world.replica(primary).unwrap().commit();
        assert!(after_commit > backup_commit);

        world.lose_disk(target);
        restore_replica_disk(world.disk(target), &backup);
        world.restart(target);
        assert_eq!(world.replica(target).unwrap().role(), Role::Recovering);

        // Drive more traffic while target catches up (including snapshot transfer if released).
        world.drive(&ClusterPlan::calm(300));
        world.settle(SETTLE).unwrap();
        wait_all_caught_up(&mut world, after_commit);

        assert!(
            world.violations().is_empty(),
            "seed {seed}: violations: {:?}\n{}",
            world.violations(),
            world.tail(50)
        );
    }
}
