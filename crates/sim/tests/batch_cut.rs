//! One power cut that finds every replica of a group with a batch just
//! made durable, and the record that its append completed not yet so.
//!
//! A replica's store makes a batch durable first and only then records
//! that the append completed, so that a start can drop an append that never
//! completed, which was never acknowledged, and keep as faulty a batch that
//! completed and was damaged since (D317). The replicas of a group append
//! the same batch at about the same time, so a power cut that takes every
//! machine at once can find each of them between the two.
//!
//! Every write that was not synced is torn in blocks of 4 KiB: each block
//! gets its new bytes, keeps its old ones, or is left as noise from end to
//! end with whatever else it held. A power cut damages nothing that was at
//! rest, and the batch was durable on every replica. So no start may find
//! a batch faulty, and the group must settle with every rule kept.
//!
//! The group has committed a load and been left alone; then one write
//! reaches the primary, and each machine loses its power as soon as its
//! store has synced the batch, before the next step of the append.
//!
//! `ZR_SIM_SEEDS` sets how many seeds run and `ZR_SIM_SEED` runs one alone.

mod common;

use common::{each, one_seed, soak_seeds};
use zero_rs_sim::{CLUSTER_LOG_DIR, ClusterConfig, ClusterWorld, NetFaults};
use zr_core::{Lsn, Nanos};
use zr_io::Faults;

const US: Nanos = 1_000;
const MS: Nanos = 1_000 * US;
/// How long a group may take to settle.
const SETTLE: Nanos = 30_000 * MS;
/// The seeds unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 120;
const FIRST_SEED: u64 = 7_700;
const REPLICAS: u16 = 3;
/// The batches of the load, all committed before the write the cut finds.
const LOAD: usize = 40;
/// How long the group is left alone after the load, so that every write
/// of the load has been synced.
const QUIET: Nanos = 20 * MS;
/// How often the world is looked at while the batch is on its way: well
/// within the least time between two steps of a disk operation.
const LOOK: Nanos = 5 * US;
/// How long the batch may take to reach the disk of every replica.
const REACH: Nanos = 50 * MS;

/// A calm group of three that has committed a load on every replica and
/// been left alone since. Every write that was not synced when a machine
/// loses its power is torn in blocks of 4 KiB.
fn loaded(seed: u64) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, REPLICAS);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg.disk = Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_tear_block: (1, 1),
        crash_scramble: (1, 2),
        ..Faults::default()
    };
    let mut world = ClusterWorld::new(cfg);
    if let Err(v) = world.settle(SETTLE) {
        panic!(
            "seed {seed}: a new group did not settle: {v}\n{}",
            world.tail(60)
        );
    }
    let p = world.primary().expect("a settled group has a primary");
    let mut last = Lsn(0);
    for _ in 0..LOAD {
        last = match world.write(p) {
            Ok(lsn) => lsn,
            Err(refusal) => panic!("seed {seed}: replica {p} refused a write: {refusal:?}"),
        };
        world.advance(MS);
    }
    let end = world.now() + 2_000 * MS;
    while !world.agreed() || world.replica(p).is_none_or(|r| r.commit() < last) {
        assert!(
            world.now() < end,
            "seed {seed}: the load was not committed on every replica\n{}",
            world.tail(60)
        );
        world.advance(MS);
    }
    world.advance(QUIET);
    world
}

/// What a replica's start after the cut found of the batch on its way.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Found {
    Whole,
    Gone,
    Faulty,
}

/// What one power cut left behind.
struct After {
    seed: u64,
    /// Whether the cut found every replica with the batch synced and the
    /// append not done: the case the scenario is for.
    reached: bool,
    /// What each replica's start found of the batch.
    found: Vec<Found>,
    /// How the group stood when it had not settled in time, or which rule
    /// the settled group broke.
    broken: Option<String>,
}

/// A loaded group takes one more write, and each machine loses its power
/// as soon as its store has synced the batch. Every replica starts again.
fn power_cut(seed: u64) -> After {
    let mut world = loaded(seed);
    let n = usize::from(REPLICAS);
    let synced = |world: &ClusterWorld, i: usize| world.disk(i).stats_in(CLUSTER_LOG_DIR).syncs;
    let before: Vec<u64> = (0..n).map(|i| synced(&world, i)).collect();
    let p = world.primary().expect("a loaded group has a primary");
    let lsn = match world.write(p) {
        Ok(lsn) => lsn,
        Err(refusal) => panic!("seed {seed}: replica {p} refused a write: {refusal:?}"),
    };
    let mut cut = vec![false; n];
    let end = world.now() + REACH;
    while cut.contains(&false) && world.now() < end {
        world.advance(LOOK);
        for i in 0..n {
            if !cut[i] && synced(&world, i) > before[i] {
                world.crash(i);
                cut[i] = true;
            }
        }
    }
    let reached = !cut.contains(&false);
    for (i, _) in cut.iter().enumerate().filter(|(_, cut)| !**cut) {
        world.crash(i);
    }
    let found = (0..n)
        .map(|i| {
            let faulty = world.report().faulty_at_start;
            world.restart(i);
            if world.report().faulty_at_start > faulty {
                Found::Faulty
            } else if world.replica(i).is_some_and(|r| r.head() >= lsn) {
                Found::Whole
            } else {
                Found::Gone
            }
        })
        .collect();
    let broken = match world.settle(SETTLE) {
        Err(v) => Some(v.to_string()),
        Ok(_) => world.check().err().map(|failure| failure.to_string()),
    };
    After {
        seed,
        reached,
        found,
        broken,
    }
}

#[test]
fn a_power_cut_that_finds_every_replica_with_a_batch_just_made_durable_leaves_none_faulty_and_the_group_settles()
 {
    let seeds = soak_seeds(FIRST_SEED, SEEDS);
    let count = seeds.len();
    let cuts = each(seeds, power_cut);
    let reached = cuts.iter().filter(|after| after.reached).count();
    let faulty = |after: &&After| after.found.contains(&Found::Faulty);
    let wrong: Vec<&After> = cuts
        .iter()
        .filter(|after| faulty(after) || after.broken.is_some())
        .collect();
    let unsettled = wrong.iter().filter(|after| after.broken.is_some()).count();
    let whole_nowhere = wrong
        .iter()
        .filter(|after| after.broken.is_some() && !after.found.contains(&Found::Whole))
        .count();
    let lines: Vec<String> = wrong
        .iter()
        .map(|after| {
            format!(
                "seed {}: the replicas found the batch {:?}; the group: {}",
                after.seed,
                after.found,
                after.broken.as_deref().unwrap_or("settled")
            )
        })
        .collect();
    assert!(
        lines.is_empty(),
        "of {count} power cuts, each finding the replicas with a batch just made durable \
         ({reached} of them every replica), {} left a batch faulty, and after {unsettled} the \
         group did not settle or broke a rule ({whole_nowhere} of them with the batch whole on \
         no replica):\n  {}",
        wrong.iter().filter(|after| faulty(*after)).count(),
        lines.join("\n  ")
    );
    assert!(
        one_seed() || 2 * reached >= count,
        "in only {reached} of {count} seeds did the cut find every replica with the batch \
         synced: the case was too seldom met"
    );
}
