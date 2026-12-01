//! A snapshot file that decays where it lies on the disk of a replica.
//!
//! The keeper beside a replica holds its newest snapshot and the one
//! before, and has the log released behind the older of the two. When the
//! newest no longer reads back whole, a start passes it over, takes the one
//! before, and reads the log on from there.

use zero_rs_sim::{ClusterConfig, ClusterPlan, ClusterWorld, NetFaults, run_cluster};
use zr_core::{Lsn, Nanos};

const MS: Nanos = 1_000_000;
/// How long a group may take to settle.
const SETTLE: Nanos = 30_000 * MS;

/// A group on a network that loses nothing, settled, whose keepers save a
/// snapshot every 16 records and whose replicas release their logs behind
/// them a few batches at a time.
fn releasing(seed: u64, replicas: u16) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = 16;
    cfg.snapshot_pad = 300;
    cfg.tune = |c| {
        c.release_step = 4;
        c.max_batches = 1 << 14;
    };
    let mut world = ClusterWorld::new(cfg);
    if let Err(v) = world.settle(SETTLE) {
        panic!(
            "seed {seed}: a new group did not settle: {v}\n{}",
            world.tail(60)
        );
    }
    world
}

/// Lets time pass until `done` holds.
#[track_caller]
fn until(world: &mut ClusterWorld, within: Nanos, done: impl Fn(&ClusterWorld) -> bool) {
    let end = world.now() + within;
    while !done(world) {
        assert!(
            world.now() < end,
            "seed {}: waited {} ms in vain\n{}",
            world.config().seed,
            within / MS,
            world.tail(60)
        );
        world.advance(MS);
    }
}

/// Writes `count` batches at the primary `p` and waits until the last is
/// committed there.
#[track_caller]
fn commit_writes(world: &mut ClusterWorld, p: usize, count: usize) -> Lsn {
    let mut last = Lsn(0);
    for _ in 0..count {
        match world.write(p) {
            Ok(lsn) => last = lsn,
            Err(refusal) => panic!("replica {p} refused a write: {refusal:?}"),
        }
        world.advance(MS);
    }
    until(world, 2_000 * MS, |w| {
        w.replica(p).is_some_and(|r| r.commit() >= last)
    });
    last
}

#[test]
fn a_cluster_replica_whose_newest_snapshot_is_damaged_starts_from_the_one_before() {
    for replicas in [3u16, 5] {
        let mut world = releasing(300 + u64::from(replicas), replicas);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 80);
        let hit = (p + 1) % replicas as usize;
        // A log released past the first snapshot: the replica has saved
        // two and more.
        until(&mut world, 2_000 * MS, |w| {
            w.replica(hit).is_some_and(|r| r.base() >= Lsn(16))
        });
        let base = world.replica(hit).map(|r| r.base()).expect("it is up");
        let at = world
            .corrupt_snapshot(hit)
            .expect("the replica holds a snapshot that is whole");
        assert!(
            at > base,
            "the newest snapshot, at {at}, is past where the log starts, after {base}"
        );
        world.kill(hit);
        world.restart_after(hit, 20 * MS);
        until(&mut world, 2_000 * MS, |w| !w.is_down(hit));
        commit_writes(&mut world, p, 20);
        if let Err(v) = world.settle(SETTLE) {
            panic!(
                "{replicas} replicas: the group did not settle: {v}\n{}",
                world.tail(80)
            );
        }
        let report = match world.check() {
            Ok(report) => report,
            Err(failure) => panic!("{failure}"),
        };
        assert!(!world.is_down(hit));
        assert_eq!(report.snapshots_damaged, 1);
        assert_eq!(
            world.counters(hit).installed,
            0,
            "the replica needed no snapshot from a peer"
        );
    }
}

#[test]
fn a_cluster_with_no_snapshot_to_damage_counts_none_and_a_plan_without_the_fault_draws_nothing() {
    // A replica that has saved no snapshot has none to damage.
    let mut cfg = ClusterConfig::new(41, 3);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    let mut world = ClusterWorld::new(cfg);
    world.settle(SETTLE).expect("a new group settles");
    assert_eq!(world.corrupt_snapshot(1), None);
    assert_eq!(world.report().snapshots_damaged, 0);

    // The fault is none in a plan that does not name it, and a plan that
    // names it as none runs like one that does not.
    assert_eq!(ClusterPlan::default().damage_snapshot, (0, 1));
    assert_eq!(ClusterPlan::calm(10).damage_snapshot, (0, 1));
    let plan = ClusterPlan {
        steps: 400,
        ..ClusterPlan::default()
    };
    let named = ClusterPlan {
        damage_snapshot: (0, 1),
        ..plan.clone()
    };
    let a = run_cluster(ClusterConfig::new(42, 3), &plan).unwrap_or_else(|f| panic!("{f}"));
    let b = run_cluster(ClusterConfig::new(42, 3), &named).unwrap_or_else(|f| panic!("{f}"));
    assert_eq!(a, b);
    assert_eq!(a.snapshots_damaged, 0);
}
