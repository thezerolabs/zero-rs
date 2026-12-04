//! Groups whose replicas speak different versions of the peer protocol, as
//! while a group is upgraded one replica at a time.
//!
//! The newest release speaks one version. These tests run in a process
//! that also knows the one after it, made up for them and known only once
//! a test asks for it as it runs ([`Versions::rehearse`]), in which a
//! replica's acknowledgement of a prepared batch is longer than in the
//! newest: a pair that spoke the wrong version could not read each other's
//! acknowledgements, and the world counts such a message as an anomaly. A
//! replica not yet upgraded speaks the newest version a release speaks; an
//! upgraded one the made-up one too.

use zero_rs_sim::{ClusterConfig, ClusterWorld, NetFaults};
use zr_cluster::Versions;
use zr_core::{Lsn, Nanos};

const MS: Nanos = 1_000_000;

/// How long a group may take to settle.
const SETTLE: Nanos = 20_000 * MS;

fn versions(lowest: u16, highest: u16) -> Versions {
    Versions::new(lowest, highest).unwrap()
}

/// The newest version a release speaks, which a replica not yet upgraded
/// speaks here.
fn old() -> u16 {
    Versions::RELEASED.highest()
}

/// The version after [`old`], made up for these tests, which an upgraded
/// replica speaks here too. This process knows it from the first call on.
fn new() -> u16 {
    Versions::rehearse()
}

/// A group on a network that loses nothing, every replica speaking the
/// old version only, settled.
fn started(seed: u64, replicas: u16) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg.versions = |_| versions(old(), old());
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
    let (old, new) = (old(), new());
    for replicas in [3u16, 5] {
        for seed in 1..=4u64 {
            let mut world = started(seed, replicas);
            commit(&mut world, 5);
            // First every replica learns the new version and keeps the old
            // one; then every one drops the old one.
            for range in [versions(old, new), versions(new, new)] {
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
            // upgraded pairs spoke the new one.
            assert_eq!(report.versions_refused, 0, "seed {seed}: {report:?}");
            assert!(
                report.sent_at.get(&new).is_some_and(|&sent| sent > 0),
                "seed {seed}: {:?}",
                report.sent_at
            );
            assert!(
                report.sent_at.get(&old).is_some_and(|&sent| sent > 0),
                "seed {seed}: {:?}",
                report.sent_at
            );
            // Each link speaks what its hello settled until one of its ends
            // starts again. A replica started again writes at its highest
            // version until a link's hello says otherwise, and its peers at
            // what the link spoke before: the messages written so, in the
            // round each end was in, are dropped as stale, and no more.
            let starts = 2 * u64::from(replicas);
            let links = 2 * u64::from(replicas - 1);
            assert!(
                report.stale_versions > 0,
                "seed {seed}: no message went stale: {report:?}"
            );
            assert!(
                report.stale_versions <= starts * links * ROUND,
                "seed {seed}: {report:?}"
            );
        }
    }
}

/// Far more messages than a replica sends one peer in one round here.
const ROUND: u64 = 64;

#[test]
fn a_replica_started_again_with_versions_no_peer_speaks_is_refused_once_on_each_link_until_an_end_starts_again()
 {
    let (old, new) = (old(), new());
    for seed in 1..=4u64 {
        let mut world = started(seed, 3);
        commit(&mut world, 5);
        // Replica 2 comes back speaking only a version its peers do not.
        world.kill(2);
        world.set_versions(2, versions(new, new));
        world.restart(2);
        commit(&mut world, 5);
        world.advance(1_000 * MS);
        commit(&mut world, 5);
        // Each link between it and a peer was refused at its hello, once:
        // neither end tries another range until it starts again.
        let refused = world.report().versions_refused;
        assert!(
            (1..=4).contains(&refused),
            "seed {seed}: {refused} refusals\n{}",
            world.tail(40)
        );
        // Taken back to a range its peers share, it is heard again, and
        // nothing more is refused.
        world.kill(2);
        world.set_versions(2, versions(old, new));
        world.restart(2);
        commit(&mut world, 5);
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
        assert_eq!(report.versions_refused, refused, "seed {seed}: {report:?}");
    }
}
