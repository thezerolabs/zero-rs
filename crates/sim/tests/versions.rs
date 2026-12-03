//! Groups whose replicas speak different versions of the peer protocol, as
//! while a group is upgraded one replica at a time.
//!
//! The released builds speak one version. These tests run in a build with
//! the `upgrade-rehearsal` feature, which knows a second one, made up for
//! them, in which a replica's acknowledgement of a prepared batch is longer
//! than in the first: a pair that spoke the wrong version could not read
//! each other's acknowledgements, and the world counts such a message as an
//! anomaly.

use zero_rs_sim::{ClusterConfig, ClusterWorld, NetFaults};
use zr_cluster::Versions;
use zr_core::{Lsn, Nanos};

const MS: Nanos = 1_000_000;

/// How long a group may take to settle.
const SETTLE: Nanos = 20_000 * MS;

fn versions(lowest: u16, highest: u16) -> Versions {
    Versions::new(lowest, highest).unwrap()
}

/// A group on a network that loses nothing, every replica speaking the
/// first version only, settled.
fn started(seed: u64, replicas: u16) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg.versions = |_| versions(1, 1);
    let mut world = ClusterWorld::new(cfg);
    if let Err(v) = world.settle(SETTLE) {
        panic!(
            "seed {seed}: a new group did not settle: {v}\n{}",
            world.tail(60)
        );
    }
    world
}

/// Lets time pass until `done` holds, a millisecond at a time, for at most
/// `within`.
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

/// Writes `count` batches through the group's primary, once it has one,
/// and waits until its commit point covers them.
#[track_caller]
fn commit(world: &mut ClusterWorld, count: usize) {
    until(world, 5_000 * MS, |w| w.primary().is_some());
    let p = world.primary().unwrap();
    let mut last = Lsn(0);
    for _ in 0..count {
        match world.write(p) {
            Ok(lsn) => last = lsn,
            Err(refusal) => panic!(
                "seed {}: replica {p} refused a write: {refusal:?}\n{}",
                world.config().seed,
                world.tail(60)
            ),
        }
        world.advance(MS);
    }
    until(world, 5_000 * MS, |w| {
        w.replica(p).is_some_and(|r| r.commit() >= last)
    });
}

#[test]
fn a_group_upgraded_one_replica_at_a_time_commits_throughout() {
    for replicas in [3u16, 5] {
        for seed in 1..=4u64 {
            let mut world = started(seed, replicas);
            commit(&mut world, 5);
            // First every replica learns the second version and keeps the
            // first; then every one drops the first.
            for range in [versions(1, 2), versions(2, 2)] {
                for i in 0..usize::from(replicas) {
                    // The replica is stopped for its upgrade, and the group
                    // commits without it: the replicas that carry the
                    // quorum then are of both kinds, or all upgraded.
                    world.kill(i);
                    commit(&mut world, 5);
                    world.set_versions(i, range);
                    world.restart(i);
                    commit(&mut world, 5);
                }
            }
            if let Err(v) = world.settle(SETTLE) {
                panic!(
                    "seed {seed}: the group did not settle: {v}\n{}",
                    world.tail(80)
                );
            }
            let report = match world.check() {
                Ok(report) => report,
                Err(failure) => panic!("{failure}"),
            };
            // No pair was ever without a version in common, and the
            // upgraded pairs spoke the second.
            assert_eq!(report.versions_refused, 0, "seed {seed}: {report:?}");
            assert!(
                report.sent_at.get(&2).is_some_and(|&sent| sent > 0),
                "seed {seed}: {:?}",
                report.sent_at
            );
            assert!(
                report.sent_at.get(&1).is_some_and(|&sent| sent > 0),
                "seed {seed}: {:?}",
                report.sent_at
            );
        }
    }
}
