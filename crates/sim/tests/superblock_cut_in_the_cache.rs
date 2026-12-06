//! One power cut that finds the superblock writes a loaded group makes in
//! the cache, in the disk's own time.
//!
//! A replica writes its superblock as its commit point moves on, and the
//! replicas of a group commit the same batches at about the same time.
//! Under load they therefore write their superblocks at about the same time
//! too, and a power cut that takes every machine at once can find each of
//! them with that write on its way: in the cache, and not synced yet.
//!
//! A simulated store carries a superblock write out in one step, the write
//! and its sync together, so no crash of a simulated group falls between
//! the two by itself. Here the next sync of every replica's superblock is
//! set to fail, and the group goes on taking writes. Each replica writes its
//! superblock when its own commit point or its vote calls for it; the sync
//! fails, and the disk settles the fate of the write as a power cut settles
//! it. That machine loses its power at once, before it can start again, and
//! once more than f have lost theirs so, so do the rest.
//!
//! Every write that was not synced is torn in blocks of 4 KiB: each block
//! gets its new bytes, keeps its old ones, or is left as noise. A replica
//! whose superblock sync failed starts nothing more, and the others lose
//! their power only once what they have on its way is done.
//!
//! A power cut damages nothing that was at rest. So no replica has a reason
//! to distrust its superblock afterwards, and a group that has every
//! replica back must settle.
//!
//! `ZR_SIM_SEEDS` sets how many seeds run and `ZR_SIM_SEED` runs one alone.

mod common;

use common::soak_seeds;
use zero_rs_sim::{CLUSTER_META_DIR, ClusterConfig, ClusterWorld, NetFaults};
use zr_core::{Lsn, Nanos};
use zr_io::Faults;

const MS: Nanos = 1_000_000;
/// How long a group may take to settle.
const SETTLE: Nanos = 30_000 * MS;
/// The seeds unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 24;
const FIRST_SEED: u64 = 7_300;
const REPLICAS: u16 = 3;
/// The batches of the load, all committed before the superblock syncs are
/// set to fail.
const LOAD: usize = 40;
/// How long the group is left alone after the load, so that every write
/// of the load has been synced.
const QUIET: Nanos = 20 * MS;
/// How often the world is looked at while superblock syncs are set to
/// fail: well within the least time a stopped replica waits before it
/// starts again.
const LOOK: Nanos = MS / 10;
/// How long the group goes on taking writes, at most, for more than f
/// replicas to write their superblocks.
const WRITING: Nanos = 2_000 * MS;

/// What one power cut left behind.
struct After {
    /// The replicas that did not trust their superblock when they started
    /// again.
    distrusting: Vec<usize>,
    /// How the group stood when it had not settled in time, or which rule
    /// the settled group broke.
    broken: Option<String>,
}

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
    let write = |world: &mut ClusterWorld| match world.write(p) {
        Ok(lsn) => lsn,
        Err(refusal) => panic!("seed {seed}: replica {p} refused a write: {refusal:?}"),
    };
    let mut last = Lsn(0);
    for _ in 0..LOAD {
        last = write(&mut world);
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

/// Starts every replica of a group whose machines all lost their power,
/// and lets it settle.
fn start_again(mut world: ClusterWorld) -> After {
    let mut distrusting = Vec::new();
    for i in 0..usize::from(REPLICAS) {
        let before = world.report().untrusted;
        world.restart(i);
        if world.report().untrusted > before {
            distrusting.push(i);
        }
    }
    let broken = match world.settle(SETTLE) {
        Err(v) => Some(v.to_string()),
        Ok(_) => world.check().err().map(|failure| failure.to_string()),
    };
    After {
        distrusting,
        broken,
    }
}

/// Lets `dt` pass a little at a time, and cuts the power of each machine
/// whose superblock sync has just failed, before its replica can start
/// again. Their replicas join `cut`.
fn cut_as_superblocks_fail(world: &mut ClusterWorld, dt: Nanos, cut: &mut Vec<usize>) {
    let end = world.now() + dt;
    while world.now() < end {
        world.advance(LOOK);
        for i in 0..usize::from(REPLICAS) {
            if !cut.contains(&i) && world.disk(i).stats_in(CLUSTER_META_DIR).failed_syncs > 0 {
                world.crash(i);
                cut.push(i);
            }
        }
    }
}

/// A loaded group goes on taking writes, with the next superblock sync of
/// every replica set to fail. Each machine loses its power as soon as its
/// replica's superblock write has failed so, and once more than f have,
/// the writes stop, the rest finish what is on its way, and every machine
/// loses its power. Every replica starts again. `None` if no more than f
/// replicas wrote their superblock in time.
fn power_cut_in_the_disks_own_time(seed: u64) -> Option<After> {
    let mut world = loaded(seed);
    let n = usize::from(REPLICAS);
    let f = (n - 1) / 2;
    for i in 0..n {
        world.disk(i).fail_next_syncs_in(CLUSTER_META_DIR, 1);
    }
    let mut cut = Vec::new();
    let end = world.now() + WRITING;
    while cut.len() <= f && world.now() < end {
        if let Some(p) = world.primary() {
            let _ = world.write(p);
        }
        cut_as_superblocks_fail(&mut world, MS, &mut cut);
    }
    if cut.len() <= f {
        return None;
    }
    cut_as_superblocks_fail(&mut world, QUIET, &mut cut);
    for i in 0..n {
        if !cut.contains(&i) {
            world.crash(i);
        }
    }
    Some(start_again(world))
}

#[test]
fn a_power_cut_that_finds_the_superblock_writes_a_loaded_group_makes_in_the_cache_costs_no_superblock_and_the_group_settles()
 {
    let seeds = soak_seeds(FIRST_SEED, SEEDS);
    let f = (usize::from(REPLICAS) - 1) / 2;
    let mut lost = Vec::new();
    let mut reached = 0;
    let mut unsettled = 0;
    let mut more_than_f = 0;
    for &seed in &seeds {
        let Some(after) = power_cut_in_the_disks_own_time(seed) else {
            continue;
        };
        reached += 1;
        if after.distrusting.is_empty() && after.broken.is_none() {
            continue;
        }
        unsettled += usize::from(after.broken.is_some());
        more_than_f += usize::from(after.distrusting.len() > f);
        lost.push(format!(
            "seed {seed}: replicas {:?} did not trust their superblock; the group: {}",
            after.distrusting,
            after.broken.as_deref().unwrap_or("settled")
        ));
    }
    assert!(
        2 * reached >= seeds.len(),
        "in only {reached} of {} seeds did more than {f} replicas write their superblock while \
         the group took writes",
        seeds.len()
    );
    assert!(
        lost.is_empty(),
        "of {reached} power cuts, each with the superblock write of more than f replicas caught \
         in the cache, {} cost a replica its superblock, {more_than_f} cost more than {f} \
         replicas theirs, and after {unsettled} the group did not settle or broke a rule:\n  {}",
        lost.len(),
        lost.join("\n  ")
    );
}
