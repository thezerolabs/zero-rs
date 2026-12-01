//! The replicated cluster in simulation: groups of three and five replicas
//! over a network that delays, loses, repeats and reorders messages and is
//! cut one way or both, on disks that crash, fail and rot, with clocks that
//! run fast or slow. Every run is held to the rules of `ClusterRule`:
//! committed batches agree everywhere, an acknowledged write survives while
//! a majority does, damage to at most f replicas heals, and appends and
//! reads are linearizable.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each chaos scenario runs and
//! `ZR_SIM_STEPS` how many steps each takes. `ZR_SIM_SEED` runs one seed
//! alone.

mod common;

use common::{each, one_seed, soak_seeds, soak_steps, total};
use zero_rs_sim::{
    BATCH_AT, ClusterConfig, ClusterFailure, ClusterPlan, ClusterReport, ClusterRule, ClusterWorld,
    NetFaults, run_cluster,
};
use zr_core::{Lsn, Nanos};
use zr_io::Faults;

const MS: Nanos = 1_000_000;
/// How long a group may take to settle in a scenario written by hand.
const SETTLE: Nanos = 30_000 * MS;

/// The seeds of each chaos scenario unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS_OF_THREE: u64 = 24;
const SEEDS_OF_FIVE: u64 = 12;
/// The steps of each seed unless `ZR_SIM_STEPS` says otherwise.
const STEPS: u64 = 3000;

/// The report of a run, or a failure that names the seed and shows the end
/// of its transcript.
#[track_caller]
fn held(result: Result<ClusterReport, Box<ClusterFailure>>) -> ClusterReport {
    match result {
        Ok(report) => report,
        Err(failure) => panic!(
            "{failure}(ZR_SIM_SEED={} runs a scenario with this seed alone)",
            failure.seed
        ),
    }
}

/// The group of a seed. The seeds differ in what a crash does to writes
/// that were not synced, and in how badly the network behaves.
fn cfg(seed: u64, replicas: u16) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.disk = match seed % 3 {
        // Every write that was not synced is lost.
        0 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        },
        // Every one is torn.
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        },
        _ => Faults::default(),
    };
    if (seed / 3).is_multiple_of(4) {
        // A network that loses one message in eight and holds back one in
        // five.
        cfg.net = NetFaults {
            drop: (1, 8),
            duplicate: (1, 20),
            hold: (1, 5),
            ..NetFaults::default()
        };
    }
    cfg
}

/// What a chaos run counts, by name.
const COUNTS: [&str; 32] = [
    "writes asked for",
    "writes taken",
    "writes acknowledged",
    "reads asked for",
    "reads taken",
    "reads answered",
    "batches in the end",
    "crashes",
    "kills",
    "partitions",
    "stalls",
    "bytes of batches flipped",
    "bytes of superblocks flipped",
    "failed writes and syncs",
    "replicas stopped",
    "view changes",
    "recoveries",
    "batches found damaged while running",
    "batches faulty at a start",
    "appends dropped at a start",
    "batches repaired",
    "batches truncated",
    "batches released",
    "released files left by a crash",
    "snapshots installed",
    "snapshots refused at their install",
    "chunks sent",
    "chunks dropped",
    "chunks damaged on their way",
    "transfers restarted",
    "disks lost",
    "replicas kept away",
];

fn counts(r: &ClusterReport) -> [u64; 32] {
    [
        r.writes[0],
        r.writes[1],
        r.writes[2],
        r.reads[0],
        r.reads[1],
        r.reads[2],
        r.batches,
        r.crashes,
        r.kills,
        r.partitions,
        r.stalls,
        r.corruptions,
        r.superblock_damage,
        r.io_failures,
        r.stops,
        r.view_changes,
        r.recoveries,
        r.found_faulty,
        r.faulty_at_start,
        r.dropped_at_start,
        r.repaired,
        r.truncated,
        r.released,
        r.leftovers,
        r.installed,
        r.installs_refused,
        r.chunks_sent,
        r.chunks_dropped,
        r.chunks_damaged,
        r.transfers_restarted,
        r.disks_lost,
        r.away,
    ]
}

/// Runs the chaos scenario for groups of `replicas`, says what it met over
/// all its seeds, and checks that it met every kind of fault.
fn chaos(replicas: u16, base: u64, seeds: u64) {
    let plan = ClusterPlan {
        steps: soak_steps(STEPS),
        ..ClusterPlan::default()
    };
    let seeds = soak_seeds(base, seeds);
    let count = seeds.len();
    let runs = each(seeds, |seed| {
        counts(&held(run_cluster(cfg(seed, replicas), &plan)))
    });
    let sum = total(&runs);
    let met: Vec<String> = COUNTS
        .iter()
        .zip(sum)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    eprintln!(
        "cluster of {replicas}: {count} seeds of {} steps, every rule kept; {}",
        plan.steps,
        met.join(", ")
    );
    if one_seed() {
        return;
    }
    for (name, n) in COUNTS.iter().zip(sum) {
        let rare = name.contains("superblock")
            || name.contains("recoveries")
            || name.contains("dropped")
            || name.contains("truncated")
            || name.contains("left by a crash")
            || name.contains("refused at their install")
            || name.contains("restarted");
        assert!(rare || n > 0, "the chaos met no {name}");
    }
}

#[test]
fn a_cluster_of_three_keeps_every_rule_through_crashes_partitions_and_damage() {
    chaos(3, 3_000_000, SEEDS_OF_THREE);
}

#[test]
fn a_cluster_of_five_keeps_every_rule_through_crashes_partitions_and_damage() {
    chaos(5, 5_000_000, SEEDS_OF_FIVE);
}

#[test]
fn a_cluster_of_one_keeps_every_rule_through_crashes() {
    let plan = ClusterPlan {
        steps: 800,
        ..ClusterPlan::default()
    };
    let runs = each(common::seeds(1_000_000, 6), |seed| {
        let r = held(run_cluster(cfg(seed, 1), &plan));
        [r.writes[2], r.reads[2], r.crashes + r.kills]
    });
    let sum = total(&runs);
    if !one_seed() {
        assert!(sum.iter().all(|c| *c > 0), "{sum:?}");
    }
}

#[test]
fn a_cluster_run_repeats_exactly_from_its_seed() {
    let plan = ClusterPlan {
        steps: 500,
        ..ClusterPlan::default()
    };
    for replicas in [3, 5] {
        let a = held(run_cluster(cfg(77, replicas), &plan));
        let b = held(run_cluster(cfg(77, replicas), &plan));
        assert_eq!(a, b, "two runs of one seed differ");
        let c = held(run_cluster(cfg(78, replicas), &plan));
        assert_ne!(a.digest, c.digest, "two seeds ran alike");
    }
}

/// A group on a network that loses nothing, settled. It keeps every log
/// whole: the scenarios that look at a log's files expect it, and those of
/// released logs set up their own groups.
fn calm(seed: u64, replicas: u16) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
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

/// The primary, once there is one other than `old`.
#[track_caller]
fn new_primary(world: &mut ClusterWorld, old: usize) -> usize {
    until(world, 5_000 * MS, |w| w.primary().is_some_and(|p| p != old));
    world.primary().unwrap_or(old)
}

/// Writes `count` batches through the primary `p` and waits until its
/// commit point covers them.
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

#[track_caller]
fn settle(world: &mut ClusterWorld) -> Vec<(Lsn, u64)> {
    match world.settle(SETTLE) {
        Ok(log) => log,
        Err(v) => panic!(
            "seed {}: the group did not settle: {v}\n{}",
            world.config().seed,
            world.tail(80)
        ),
    }
}

#[test]
fn a_committed_batch_damaged_on_f_replicas_of_a_cluster_is_repaired_and_never_truncated() {
    for replicas in [3u16, 5] {
        let mut world = calm(40 + u64::from(replicas), replicas);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 12);
        let before = settle(&mut world);
        let f = world.faults();
        // The primary and f - 1 others.
        let damaged: Vec<usize> = std::iter::once(p)
            .chain((0..replicas as usize).filter(|&i| i != p).take(f - 1))
            .collect();
        let files = world.batch_files(p);
        assert!(files.len() >= 12, "{files:?}");
        let [a, b, c] = [files.len() - 9, files.len() - 6, files.len() - 1].map(|k| files[k]);

        // Damage found while running, by reading the log back.
        for &i in &damaged {
            assert!(world.corrupt_batch(i, a, BATCH_AT + 50, 0x10));
        }
        assert_eq!(settle(&mut world), before);
        let found: u64 = damaged
            .iter()
            .map(|&i| world.counters(i).found_faulty)
            .sum();
        assert!(
            found >= f as u64,
            "reading back found {found} damaged batches"
        );

        // Damage found as every replica starts, in the middle of the log and
        // at its end, on the replicas the next view change hears from first.
        for &i in &damaged {
            for first in [b, c] {
                assert!(world.corrupt_batch(i, first, BATCH_AT + 50, 0x04));
            }
        }
        world.crash_all();
        assert_eq!(settle(&mut world), before, "the log after the crash");
        assert!(
            world.report().faulty_at_start >= 2 * f as u64,
            "{:?}",
            world.report()
        );
        let repaired: u64 = damaged.iter().map(|&i| world.counters(i).repaired).sum();
        assert!(repaired >= 3 * f as u64, "{repaired} batches repaired");
        for i in 0..replicas as usize {
            assert_eq!(world.counters(i).truncated, 0, "replica {i} truncated");
        }
        if let Err(failure) = world.check() {
            panic!("{failure}");
        }
    }
}

/// A group on a network that loses nothing, settled, whose keepers save a
/// snapshot every 16 records, of `pad` bytes and more, and whose replicas
/// release their logs behind them a few batches at a time and send
/// snapshots in chunks of 64 bytes, two at a time.
fn releasing(seed: u64, replicas: u16, pad: usize) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = 16;
    cfg.snapshot_pad = pad;
    cfg.tune = |c| {
        c.snapshot_chunk = 64;
        c.snapshot_window = 2;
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

/// Waits until every replica up other than `but` has released its log
/// past `lsn`.
#[track_caller]
fn released_past(world: &mut ClusterWorld, but: usize, lsn: Lsn) {
    let n = world.config().replicas as usize;
    until(world, 2_000 * MS, |w| {
        (0..n)
            .filter(|&i| i != but && !w.is_down(i))
            .all(|i| w.replica(i).is_some_and(|r| r.base() > lsn))
    });
}

#[track_caller]
fn rules_kept(world: &mut ClusterWorld) {
    if let Err(failure) = world.check() {
        panic!("{failure}");
    }
}

#[test]
fn a_cluster_replica_that_lost_its_disk_after_its_peers_released_rejoins_through_a_snapshot() {
    for replicas in [3u16, 5] {
        let mut world = releasing(100 + u64::from(replicas), replicas, 300);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 80);
        let lost = (p + 1) % replicas as usize;
        released_past(&mut world, usize::MAX, Lsn(16));
        world.lose_disk(lost);
        assert!(world.batch_files(lost).is_empty());
        world.restart_after(lost, 20 * MS);
        let q = world.primary().unwrap_or(p);
        commit_writes(&mut world, q, 20);
        settle(&mut world);
        assert!(
            world.counters(lost).installed >= 1,
            "{:?}",
            world.counters(lost)
        );
        assert!(world.replica(lost).is_some_and(|r| r.base() > Lsn(16)));
        let r = world.report();
        assert_eq!(r.disks_lost, 1);
        assert!(r.released > 0);
        rules_kept(&mut world);
    }
}

#[test]
fn a_cluster_replica_kept_away_while_its_peers_released_comes_back_through_a_snapshot() {
    for replicas in [3u16, 5] {
        let mut world = releasing(110 + u64::from(replicas), replicas, 300);
        let p = world.primary().expect("a settled group has a primary");
        let away = (p + 1) % replicas as usize;
        commit_writes(&mut world, p, 10);
        world.crash(away);
        commit_writes(&mut world, p, 80);
        released_past(&mut world, away, Lsn(32));
        world.restart(away);
        let before = settle(&mut world);
        assert!(
            world.counters(away).installed >= 1,
            "{:?}",
            world.counters(away)
        );
        assert!(world.replica(away).is_some_and(|r| r.base() > Lsn(32)));
        // It takes part: the group goes on without the primary.
        world.crash(p);
        let q = new_primary(&mut world, p);
        commit_writes(&mut world, q, 5);
        world.restart(p);
        let after = settle(&mut world);
        assert!(after.len() > before.len());
        rules_kept(&mut world);
    }
}

#[test]
fn a_cluster_snapshot_transfer_cut_by_damage_crashes_and_partitions_completes_in_the_end() {
    for replicas in [3u16, 5] {
        // A snapshot of more than 300 chunks.
        let mut world = releasing(120 + u64::from(replicas), replicas, 20_000);
        let p = world.primary().expect("a settled group has a primary");
        let away = (p + 1) % replicas as usize;
        world.crash(away);
        commit_writes(&mut world, p, 70);
        released_past(&mut world, away, Lsn(16));
        // Chunks damaged on their way: while that goes on, the snapshot
        // cannot arrive whole.
        world.damage_chunks((1, 8));
        world.restart(away);
        until(&mut world, 2_000 * MS, |w| w.report().chunks_damaged >= 4);
        assert_eq!(
            world.counters(away).installed,
            0,
            "the transfer was not cut"
        );
        // The receiver's machine crashes in the middle of it.
        world.crash(away);
        world.advance(30 * MS);
        world.damage_chunks((0, 1));
        let sent = world.report().chunks_sent;
        world.restart(away);
        until(&mut world, 2_000 * MS, |w| {
            w.report().chunks_sent > sent + 4
        });
        assert_eq!(
            world.counters(away).installed,
            0,
            "the transfer was not cut"
        );
        // Then it hears from no one for longer than it waits for a chunk.
        world.isolate(away, true);
        for _ in 0..300 {
            world.advance(MS);
        }
        world.isolate(away, false);
        settle(&mut world);
        let r = world.report();
        assert!(
            world.counters(away).installed >= 1,
            "{:?}",
            world.counters(away)
        );
        assert!(world.replica(away).is_some_and(|r| r.base() > Lsn(16)));
        assert!(r.chunks_damaged >= 4, "{r:?}");
        assert!(r.chunks_dropped + r.installs_refused > 0, "{r:?}");
        assert!(r.transfers_restarted > 0, "{r:?}");
        rules_kept(&mut world);
    }
}

#[test]
fn a_cluster_replica_whose_superblock_cannot_be_trusted_recovers_before_it_takes_part() {
    for replicas in [3u16, 5] {
        let mut world = calm(60 + u64::from(replicas), replicas);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 5);
        let before = settle(&mut world);
        let b = (p + 1) % replicas as usize;
        // Both copies damaged: the replica makes a new superblock and does
        // not know its view.
        world.crash(b);
        assert!(world.corrupt_superblock(b, 30, 0x01));
        assert!(world.corrupt_superblock(b, 512 + 30, 0x01));
        world.restart(b);
        assert_eq!(settle(&mut world), before);
        assert!(world.counters(b).recoveries >= 1, "{:?}", world.counters(b));
        assert!(world.report().untrusted >= 1);
        let q = world.primary().unwrap_or(p);
        commit_writes(&mut world, q, 3);
        settle(&mut world);
        if let Err(failure) = world.check() {
            panic!("{failure}");
        }
    }
}

#[test]
fn a_read_at_a_cluster_primary_cut_off_with_a_slow_clock_is_never_answered() {
    for replicas in [3u16, 5] {
        let mut world = calm(80 + u64::from(replicas), replicas);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 4);
        settle(&mut world);
        // The old primary's clock runs at a tenth of the true rate, far
        // slower than any lease would allow for, and it hears from no one.
        world.set_drift(p, -900_000);
        world.isolate(p, true);
        let q = new_primary(&mut world, p);
        commit_writes(&mut world, q, 3);
        // It may still think it leads, and take reads. None may be
        // answered: the group has moved on, and no backup answers its
        // rounds.
        let mut reads = Vec::new();
        for _ in 0..3 {
            if let Ok(id) = world.read(p) {
                reads.push(id);
            }
            world.advance(5 * MS);
        }
        world.advance(500 * MS);
        world.isolate(p, false);
        settle(&mut world);
        for id in &reads {
            assert_eq!(world.read_answer(*id), None, "read {id} was answered");
        }
        if let Err(failure) = world.check() {
            panic!("{failure}");
        }
    }
}

#[test]
fn a_cluster_primary_stalled_with_reads_in_hand_answers_them_only_as_of_their_arrival() {
    for replicas in [3u16, 5] {
        for seed in 0..4u64 {
            let mut world = calm(100 + seed * 10 + u64::from(replicas), replicas);
            let p = world.primary().expect("a settled group has a primary");
            commit_writes(&mut world, p, 4);
            world.set_drift(p, 400_000);
            // Reads taken just before the stall: the answers of the
            // backups to their rounds wait for it.
            let reads: Vec<u64> = (0..3).filter_map(|_| world.read(p).ok()).collect();
            assert_eq!(reads.len(), 3);
            world.advance(seed * 100_000);
            world.stall(p, 2_000 * MS);
            let q = new_primary(&mut world, p);
            commit_writes(&mut world, q, 3);
            settle(&mut world);
            // Whatever was answered was answered as of a moment after the
            // read came and before the group moved on: the check holds it
            // to that.
            if let Err(failure) = world.check() {
                panic!("{failure}");
            }
        }
    }
}

#[test]
fn the_cluster_check_catches_an_acknowledged_write_that_was_lost() {
    let mut world = calm(7, 3);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 5);
    settle(&mut world);
    // The primary is cut off, takes a write and answers at once, as a
    // primary that answered before the group held the write would.
    world.isolate(p, true);
    let last = world.write(p).expect("the primary takes the write");
    world.acknowledge_early(last);
    world.advance(10 * MS);
    world.crash(p);
    let q = new_primary(&mut world, p);
    commit_writes(&mut world, q, 2);
    settle(&mut world);
    let failure = world.check().expect_err("a lost write is caught");
    assert!(failure.breaks(ClusterRule::Durability), "{failure}");
}

#[test]
fn the_cluster_check_catches_a_stale_read_from_a_deposed_primary() {
    let mut world = calm(8, 3);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 5);
    settle(&mut world);
    world.isolate(p, true);
    let q = new_primary(&mut world, p);
    commit_writes(&mut world, q, 2);
    // A read served from the old primary's own state, without asking the
    // group, after the new primary acknowledged writes.
    let at = world.replica(p).expect("the old primary runs").commit();
    world.read_locally(p, at);
    settle(&mut world);
    let failure = world.check().expect_err("a stale read is caught");
    assert!(failure.breaks(ClusterRule::Linearizable), "{failure}");
}
