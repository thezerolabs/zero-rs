//! The replicated cluster in simulation: groups of three and five replicas
//! over a network that delays, loses, repeats and reorders messages and is
//! cut one way or both, on disks that crash, fail and rot, with clocks that
//! run fast or slow. Every run is held to the rules of `ClusterRule`:
//! committed batches agree everywhere, an acknowledged write survives while
//! a majority does, damage to at most f replicas heals, and appends and
//! reads are linearizable: with reads behind a round of heartbeats however
//! the clocks drift, and with reads under leases while the clocks keep
//! within the drift the lease allows for.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each chaos scenario runs and
//! `ZR_SIM_STEPS` how many steps each takes. `ZR_SIM_SEED` runs one seed
//! alone. `ZR_SIM_SKIP` skips the first seeds of each scenario, so that a
//! long run can be split into ranges.

mod common;

use common::{each, one_seed, soak_seeds, soak_steps, total};
use zero_rs_sim::{
    BATCH_AT, ClusterConfig, ClusterFailure, ClusterPlan, ClusterReport, ClusterRule, ClusterWorld,
    LogStore, NetFaults, SIM_CLUSTER, run_cluster,
};
use zr_cluster::{Body, Message, QueryMode, Role};
use zr_core::{Lsn, Nanos};
use zr_io::Faults;
use zr_store::segments::{SegmentCounters, Shape};
use zr_wal::LogSecret;

const MS: Nanos = 1_000_000;
/// How long a group may take to settle in a scenario written by hand.
const SETTLE: Nanos = 30_000 * MS;

/// The seeds of each chaos scenario unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS_OF_THREE: u64 = 24;
const SEEDS_OF_FIVE: u64 = 12;
/// How far each clock may run fast or slow, in millionths, when reads go
/// under leases: within the bound of the default lease, which allows a
/// backup's clock to run up to 100/90 times as fast as its primary's, so
/// about 5.3% each way. 4.5% each way is at most 1.045/0.955, or 1.094.
const DRIFT_WITHIN_LEASE: u64 = 45_000;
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
    // A quarter of the seeds, drawn by a hash of the seed apart from the
    // choices above, run on the model of a store that tells where a batch
    // starts only by its header: what their stores report at a start holds
    // runs of batches without headers (DX15135).
    cfg.runs_as_one = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 62 == 0;
    cfg
}

/// What a chaos run counts, by name.
const COUNTS: [&str; 40] = [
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
    "batches split",
    "runs learned from a peer where no sync showed them",
    "batches reported as part of a run",
    "runs reported across the commit point",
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
    "reads answered under a lease",
    "acknowledgements held to what the sender's store had answered",
    "rounds of asking before a view was raised",
    "views given up by a primary that heard no quorum",
];

fn counts(r: &ClusterReport) -> [u64; 40] {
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
        r.splits,
        r.probed,
        r.runs_joined,
        r.runs_across_commit,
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
        r.leased_reads,
        r.acks,
        r.pre_votes,
        r.step_downs,
    ]
}

/// The group of a seed whose primaries answer reads under their backups'
/// leases, with every clock within the drift the lease allows for.
fn under_leases(seed: u64, replicas: u16) -> ClusterConfig {
    let mut cfg = cfg(seed, replicas);
    cfg.max_drift_ppm = DRIFT_WITHIN_LEASE;
    cfg.tune = |c| c.query_mode = QueryMode::Lease;
    cfg
}

/// Runs the chaos scenario for groups of `replicas`, set up by `group`, says
/// what it met over all its seeds, and checks that it met every kind of
/// fault, and reads under a lease exactly when the group uses leases.
fn chaos(replicas: u16, base: u64, seeds: u64, group: fn(u64, u16) -> ClusterConfig) {
    let plan = ClusterPlan {
        steps: soak_steps(STEPS),
        ..ClusterPlan::default()
    };
    let seeds = soak_seeds(base, seeds);
    let count = seeds.len();
    let mode = group(base, replicas).replica(0).query_mode;
    let runs = each(seeds, |seed| {
        counts(&held(run_cluster(group(seed, replicas), &plan)))
    });
    let sum = total(&runs);
    let met: Vec<String> = COUNTS
        .iter()
        .zip(sum)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    eprintln!(
        "cluster of {replicas} ({mode:?}): {count} seeds of {} steps, every rule kept; {}",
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
            || name.contains("restarted")
            || name.contains("split")
            || name.starts_with("runs ")
            || name.ends_with("part of a run");
        if name.contains("under a lease") {
            assert_eq!(n > 0, mode == QueryMode::Lease, "{name}: {n}");
            continue;
        }
        assert!(rare || n > 0, "the chaos met no {name}");
    }
}

#[test]
fn a_cluster_of_three_keeps_every_rule_through_crashes_partitions_and_damage() {
    chaos(3, 3_000_000, SEEDS_OF_THREE, cfg);
}

#[test]
fn a_cluster_of_five_keeps_every_rule_through_crashes_partitions_and_damage() {
    chaos(5, 5_000_000, SEEDS_OF_FIVE, cfg);
}

#[test]
fn a_cluster_of_three_reading_under_leases_keeps_every_rule_while_clocks_drift_within_the_bound() {
    chaos(3, 23_000_000, SEEDS_OF_THREE, under_leases);
}

#[test]
fn a_cluster_of_five_reading_under_leases_keeps_every_rule_while_clocks_drift_within_the_bound() {
    chaos(5, 25_000_000, SEEDS_OF_FIVE, under_leases);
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
    started(calm_config(seed, replicas))
}

fn calm_config(seed: u64, replicas: u16) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg
}

/// A calm group whose primaries answer reads under their backups' leases,
/// with clocks that run fast or slow by up to `drift_ppm` millionths.
fn calm_under_leases(seed: u64, replicas: u16, drift_ppm: u64) -> ClusterWorld {
    let mut cfg = calm_config(seed, replicas);
    cfg.max_drift_ppm = drift_ppm;
    cfg.tune = |c| c.query_mode = QueryMode::Lease;
    started(cfg)
}

/// The group of `cfg`, settled.
fn started(cfg: ClusterConfig) -> ClusterWorld {
    let seed = cfg.seed;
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
fn a_cluster_primary_cut_off_under_leases_within_the_drift_bound_answers_till_a_view_could_start() {
    for replicas in [3u16, 5] {
        let mut world = calm_under_leases(180 + u64::from(replicas), replicas, DRIFT_WITHIN_LEASE);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 4);
        settle(&mut world);
        // The worst the bound allows for: the primary's clock slow, every
        // other fast.
        let fast = DRIFT_WITHIN_LEASE as i64;
        for i in 0..replicas as usize {
            world.set_drift(i, if i == p { -fast } else { fast });
        }
        world.isolate(p, true);
        // At once its backups' leases last, and no other view can have
        // started: it answers from what it holds, without a round.
        let head = world.replica(p).map(|r| r.head());
        let early = world.read(p).expect("the primary takes the read");
        assert_eq!(world.read_answer(early), head);
        assert!(world.counters(p).leased_reads > 0);
        let q = new_primary(&mut world, p);
        commit_writes(&mut world, q, 3);
        // The backups' promises outlast its leases, by any of the clocks:
        // by the time another view started, the leases had lapsed, and
        // what it takes now waits for a round that no one answers.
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
fn the_cluster_check_catches_a_stale_lease_read_from_a_primary_whose_clock_runs_too_slow() {
    for replicas in [3u16, 5] {
        let mut world = calm_under_leases(190 + u64::from(replicas), replicas, DRIFT_WITHIN_LEASE);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 4);
        settle(&mut world);
        // The old primary's clock runs at a tenth of the true rate, far
        // slower than the lease allows for, and it hears from no one.
        world.set_drift(p, -900_000);
        world.isolate(p, true);
        let q = new_primary(&mut world, p);
        commit_writes(&mut world, q, 3);
        // By its own clock its backups' leases still last, though the
        // group has moved on: it answers from what it holds.
        let stale = world.read(p).expect("the old primary takes the read");
        assert!(world.read_answer(stale).is_some(), "the read waits");
        world.isolate(p, false);
        settle(&mut world);
        let failure = world.check().expect_err("a stale read is caught");
        assert!(failure.breaks(ClusterRule::Linearizable), "{failure}");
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

/// A calm group of `replicas` in which some of the backups, as many as the
/// seed says and never more than the group can lose, hear each other and
/// no one else for several election timeouts while the primary and the
/// rest go on, and then hear everyone again. The primary kept a quorum
/// throughout: it is still the primary of its view at the end, and no
/// replica that was cut off ever raised its view. Every other seed reads
/// under leases.
fn cut_off_and_healed(seed: u64, replicas: u16) {
    let n = replicas as usize;
    let mut world = if seed.is_multiple_of(2) {
        calm(seed, replicas)
    } else {
        calm_under_leases(seed, replicas, 0)
    };
    let p = world.primary().expect("a settled group has a primary");
    let view = world.replica(p).map(|r| r.view());
    commit_writes(&mut world, p, 3);
    let f = (n - 1) / 2;
    let apart: Vec<usize> = (0..1 + (seed as usize / 2) % f)
        .map(|k| (p + 1 + k) % n)
        .collect();
    let raised: Vec<u64> = apart
        .iter()
        .map(|&a| world.counters(a).view_changes)
        .collect();
    let sever = |world: &mut ClusterWorld, cut: bool| {
        for &a in &apart {
            for r in (0..n).filter(|r| !apart.contains(r)) {
                world.cut(a, r, cut);
                world.cut(r, a, cut);
            }
        }
    };
    let still_leads = |world: &ClusterWorld, when: &str| {
        assert_eq!(
            (world.primary(), world.replica(p).map(|r| r.view())),
            (Some(p), view),
            "seed {seed}: the primary that kept its quorum lost its view {when}; cut off: {apart:?}\n{}",
            world.tail(60)
        );
    };
    // Two batches through the primary, which must take them and commit
    // them with the quorum it kept.
    let writes = |world: &mut ClusterWorld, when: &str| {
        for _ in 0..2 {
            let taken = world.write(p);
            let committed = taken.as_ref().is_ok_and(|&last| {
                let end = world.now() + 2_000 * MS;
                while world.now() < end && world.replica(p).is_some_and(|r| r.commit() < last) {
                    world.advance(MS);
                }
                world.replica(p).is_some_and(|r| r.commit() >= last)
            });
            assert!(
                committed,
                "seed {seed}: the primary that kept its quorum did not commit a write {when}: \
                 {taken:?}; cut off: {apart:?}\n{}",
                world.tail(60)
            );
        }
    };
    // Time passes a millisecond at a time, so that every replica's timers
    // are checked as often as its heartbeats need.
    let pass = |world: &mut ClusterWorld, dt: Nanos| {
        for _ in 0..dt / MS {
            world.advance(MS);
        }
    };
    sever(&mut world, true);
    for _ in 0..3 + seed % 5 {
        still_leads(&world, "while they were cut off");
        writes(&mut world, "while they were cut off");
        pass(&mut world, 200 * MS);
    }
    still_leads(&world, "while they were cut off");
    sever(&mut world, false);
    for _ in 0..4 {
        pass(&mut world, 200 * MS);
        still_leads(&world, "once they were healed");
        writes(&mut world, "once they were healed");
    }
    settle(&mut world);
    still_leads(&world, "once they were healed");
    for (&a, &before) in apart.iter().zip(&raised) {
        assert_eq!(
            world.counters(a).view_changes,
            before,
            "seed {seed}: replica {a} raised its view"
        );
    }
    for i in 0..n {
        assert_eq!(
            world.counters(i).step_downs,
            0,
            "seed {seed}: replica {i} gave a view up as a primary that hears no quorum"
        );
    }
    rules_kept(&mut world);
}

#[test]
fn backups_of_a_cluster_cut_off_and_healed_never_depose_a_primary_that_kept_its_quorum() {
    each(soak_seeds(33_000_000, SEEDS_OF_THREE), |seed| {
        cut_off_and_healed(seed, 3)
    });
    each(soak_seeds(35_000_000, SEEDS_OF_FIVE), |seed| {
        cut_off_and_healed(seed, 5)
    });
}

/// The election timeout of the simulator's replicas.
const ELECTION: Nanos = 100 * MS;

/// A calm group whose primary no longer hears a quorum while a backup still
/// hears it, with no link restored. In one half of the seeds what the
/// primary sends arrives and every answer to it is lost. In the other half
/// the cut is uneven: in a group of three one backup hears the primary
/// without being heard and the other is cut from it both ways; in a group
/// of five the primary reaches one backup only, and of the three that lost
/// it two reach each other and the third reaches neither of them, every
/// link cut both ways or not at all. The group has a primary other than
/// the old one within a bounded number of election timeouts, and commits
/// with it; the links are restored only after that, and the group settles
/// with the old primary in it. Every other seed runs under leases.
fn primary_without_a_quorum(seed: u64, replicas: u16) {
    let n = replicas as usize;
    let mut world = if seed.is_multiple_of(2) {
        calm(seed, replicas)
    } else {
        calm_under_leases(seed, replicas, 0)
    };
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 3);
    let both_ways = |world: &mut ClusterWorld, a: usize, b: usize| {
        world.cut(a, b, true);
        world.cut(b, a, true);
    };
    let turn = 1 + (seed as usize / 4) % 2;
    if (seed / 2).is_multiple_of(2) {
        for b in (0..n).filter(|&b| b != p) {
            world.cut(b, p, true);
        }
    } else if n == 3 {
        let hears = (p + turn) % 3;
        let lost = (p + 3 - turn) % 3;
        world.cut(hears, p, true);
        both_ways(&mut world, p, lost);
    } else {
        let alone = if turn == 1 {
            (p + 1) % n
        } else {
            (p + n - 1) % n
        };
        let pair = [(p + 2) % n, (p + 3) % n];
        for lost in pair.into_iter().chain([alone]) {
            both_ways(&mut world, p, lost);
        }
        for other in pair {
            both_ways(&mut world, alone, other);
        }
    }
    until(&mut world, 20 * ELECTION, |w| {
        w.primary().is_some_and(|q| q != p)
    });
    let q = world.primary().unwrap_or(p);
    for _ in 0..2 {
        let last = match world.write(q) {
            Ok(last) => last,
            Err(refusal) => panic!(
                "seed {seed}: the new primary {q} refused a write: {refusal:?}\n{}",
                world.tail(60)
            ),
        };
        until(&mut world, 20 * ELECTION, |w| {
            w.replica(q).is_some_and(|r| r.commit() >= last)
        });
    }
    assert_ne!(
        world.replica(p).map(|r| r.role()),
        Some(Role::Primary),
        "seed {seed}: the old primary still leads"
    );
    assert_eq!(
        world.counters(p).step_downs,
        1,
        "seed {seed}: the old primary gave its view up once, as one that hears no quorum"
    );
    settle(&mut world);
    rules_kept(&mut world);
}

#[test]
fn a_cluster_whose_primary_hears_no_quorum_has_a_new_primary_without_a_link_restored() {
    each(soak_seeds(43_000_000, SEEDS_OF_THREE), |seed| {
        primary_without_a_quorum(seed, 3)
    });
    each(soak_seeds(45_000_000, SEEDS_OF_FIVE), |seed| {
        primary_without_a_quorum(seed, 5)
    });
}

/// One frame of each kind that can move a replica to another view, or
/// answers one that asked for it.
fn frames_about_views(log_view: u64) -> [Body; 7] {
    [
        Body::StartViewChange,
        Body::DoViewChange {
            log_view,
            commit: 0,
            head: 0,
            head_hash: 0,
        },
        Body::StartView { commit: 0, head: 0 },
        Body::Commit {
            commit: 0,
            head: 0,
            round: 1,
        },
        Body::PreVote { nonce: 1 },
        Body::PreVoteAnswer {
            nonce: 1,
            yes: true,
        },
        Body::RecoveryResponse {
            nonce: 1,
            commit: 0,
            head: 0,
        },
    ]
}

/// A calm group, its primary, and the view of each replica. Every other
/// seed runs under leases.
fn calm_with_views(seed: u64, replicas: u16) -> (ClusterWorld, usize, Vec<Option<u64>>) {
    let mut world = if seed.is_multiple_of(2) {
        calm(seed, replicas)
    } else {
        calm_under_leases(seed, replicas, 0)
    };
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 3);
    let views = (0..replicas as usize)
        .map(|i| world.replica(i).map(|r| r.view()))
        .collect();
    (world, p, views)
}

/// Every replica of a calm group is handed, as from each of its peers,
/// frames that carry the one view no replica could ever leave. None takes
/// it, the group goes on with the primary it had, and no disk holds that
/// view: after a crash of all of them every replica starts in the view it
/// had, or as the primary it was in the next. Each frame refused is counted
/// as something the protocol rules out, and no other rule breaks.
fn frames_of_the_view_that_cannot_be_raised(seed: u64, replicas: u16) {
    let n = replicas as usize;
    let (mut world, p, views) = calm_with_views(seed, replicas);
    let about = world.config().replica(0);
    for round in 0..2 + seed % 3 {
        for (to, &view) in views.iter().enumerate() {
            for from in (0..n).filter(|&from| from != to) {
                for body in frames_about_views(round) {
                    let message = Message {
                        cluster_id: about.cluster_id,
                        partition: about.partition,
                        from: from as u16,
                        view: u64::MAX,
                        body,
                    };
                    world.hand(to, &message);
                    assert_eq!(
                        world.replica(to).map(|r| r.view()),
                        view,
                        "seed {seed}: replica {to} took a view from {message:?}\n{}",
                        world.tail(40)
                    );
                }
            }
        }
        for _ in 0..30 {
            world.advance(MS);
        }
        assert_eq!(
            world.primary(),
            Some(p),
            "seed {seed}: the group lost its primary\n{}",
            world.tail(40)
        );
        commit_writes(&mut world, p, 1);
    }
    world.crash_all();
    for (i, old) in views.iter().enumerate() {
        let found = world.replica(i).map(|r| r.view());
        assert!(
            found.zip(*old).is_some_and(|(v, old)| v <= old + 1),
            "seed {seed}: replica {i} was in view {old:?} and started in view {found:?}"
        );
    }
    settle(&mut world);
    match world.check() {
        Ok(_) => panic!("seed {seed}: the frames refused were not counted"),
        Err(failure) => assert!(
            failure
                .violations
                .iter()
                .all(|v| v.rule == ClusterRule::Anomaly),
            "{failure}"
        ),
    }
}

#[test]
fn a_cluster_refuses_every_frame_of_the_view_that_cannot_be_raised_and_writes_it_nowhere() {
    each(soak_seeds(53_000_000, SEEDS_OF_THREE), |seed| {
        frames_of_the_view_that_cannot_be_raised(seed, 3)
    });
    each(soak_seeds(55_000_000, SEEDS_OF_FIVE), |seed| {
        frames_of_the_view_that_cannot_be_raised(seed, 5)
    });
}

/// Every replica of a calm group is handed frames of later views that name
/// a sender outside the group, or the replica itself. None moves, nothing
/// is counted against a peer, and every rule holds.
fn frames_from_outside_the_group(seed: u64, replicas: u16) {
    let (mut world, p, views) = calm_with_views(seed, replicas);
    let about = world.config().replica(0);
    for (to, &view) in views.iter().enumerate() {
        for from in [
            replicas,
            replicas + 1 + (seed % 9) as u16,
            u16::MAX,
            to as u16,
        ] {
            let later = view.unwrap_or(0) + 1 + seed % 3;
            for body in frames_about_views(later) {
                let message = Message {
                    cluster_id: about.cluster_id,
                    partition: about.partition,
                    from,
                    view: later,
                    body,
                };
                world.hand(to, &message);
                assert_eq!(
                    world.replica(to).map(|r| r.view()),
                    view,
                    "seed {seed}: replica {to} took a view from {message:?}\n{}",
                    world.tail(40)
                );
            }
        }
    }
    for _ in 0..300 {
        world.advance(MS);
    }
    assert_eq!(
        world.primary(),
        Some(p),
        "seed {seed}: the group lost its primary\n{}",
        world.tail(40)
    );
    for (i, old) in views.iter().enumerate() {
        assert_eq!(
            world.replica(i).map(|r| r.view()),
            *old,
            "seed {seed}: replica {i} changed its view"
        );
    }
    commit_writes(&mut world, p, 2);
    settle(&mut world);
    rules_kept(&mut world);
}

#[test]
fn a_cluster_takes_no_frame_that_changes_the_view_from_outside_its_members() {
    each(soak_seeds(63_000_000, SEEDS_OF_THREE), |seed| {
        frames_from_outside_the_group(seed, 3)
    });
    each(soak_seeds(65_000_000, SEEDS_OF_FIVE), |seed| {
        frames_from_outside_the_group(seed, 5)
    });
}

/// A group on `store` whose stores report a run of batches without headers
/// as one batch. One replica, the primary in a third of the seeds, loses
/// the headers of two or three neighbouring batches, both the header and
/// the copy its store keeps, and is started again: at the start of its
/// log, in the middle, before its last batch, or with its last batch.
/// Every batch of the run is committed and the replica's superblock says
/// so, so none may be cut off: the replica has to learn from the log it
/// follows where each batch ends, and have each written again in its
/// place.
///
/// The store of batches is made to report the run as one. The store of
/// segments reports what its own rule finds: a batch whose header another
/// mark still holds a copy of is reported by itself, and every batch it
/// reports joined to the one before it is split off once.
fn run_of_lost_headers(seed: u64, replicas: u16, store: LogStore) {
    let mut cfg = calm_config(seed, replicas);
    cfg.store = store;
    cfg.runs_as_one = true;
    cfg.tune = |c| c.commit_every = 1;
    let mut world = started(cfg);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 14);
    let before = settle(&mut world);
    for _ in 0..100 {
        world.advance(MS);
    }
    let i = (p + (seed % 3) as usize) % replicas as usize;
    let files = world.batch_files(i);
    assert_eq!(files.len(), before.len(), "seed {seed}: {files:?}");
    assert!(files.len() >= 14, "seed {seed}: {files:?}");
    let len = 2 + (seed / 3 % 2) as usize;
    let at = match seed / 6 % 4 {
        0 => 0,
        1 => 5,
        2 => files.len() - len - 1,
        _ => files.len() - len,
    };
    world.crash(i);
    for &first in &files[at..at + len] {
        assert!(world.corrupt_batch(i, first, 10, 0x01));
        assert!(world.corrupt_batch(i, first, BATCH_AT + 10, 0x01));
    }
    world.restart(i);
    let end = before[at + len - 1].0;
    assert!(
        world.replica(i).is_some_and(|r| r.commit() >= end),
        "seed {seed}: replica {i} started with its commit point before {end}\n{}",
        world.tail(20)
    );
    assert_eq!(
        settle(&mut world),
        before,
        "seed {seed}: the log after the repair"
    );
    let counts = world.counters(i);
    assert!(
        counts.repaired >= len as u64,
        "seed {seed}: replica {i} had {} batches written again, of {len}",
        counts.repaired
    );
    // The last batch of the log is reported by itself, so a run that
    // holds it is one batch shorter in the report.
    let reported = if at + len == files.len() {
        len - 1
    } else {
        len
    };
    let splits = match store {
        LogStore::Batches => reported as u64 - 1,
        LogStore::Segments(_) => world.report().runs_joined,
    };
    assert_eq!(
        counts.splits, splits,
        "seed {seed}: replica {i} split the run of {len} at {at} on {store:?}"
    );
    assert_eq!(
        world.report().truncated,
        0,
        "seed {seed}: batches were cut off"
    );
    rules_kept(&mut world);
}

#[test]
fn a_cluster_replica_that_lost_the_headers_of_neighbouring_batches_has_each_written_again() {
    each(soak_seeds(73_000_000, SEEDS_OF_THREE), |seed| {
        run_of_lost_headers(seed, 3, LogStore::Batches);
        run_of_lost_headers(seed, 3, LogStore::segments(seed));
    });
    each(soak_seeds(75_000_000, SEEDS_OF_FIVE), |seed| {
        run_of_lost_headers(seed, 5, LogStore::Batches);
        run_of_lost_headers(seed, 5, LogStore::segments(seed));
    });
}

/// A calm group whose replicas keep their logs in segments of `units`
/// units of 4096 bytes.
fn calm_on_segments(seed: u64, replicas: u16, units: u32) -> ClusterConfig {
    let mut cfg = calm_config(seed, replicas);
    let shape = Shape::new(4096, units, LogSecret::new(seed), SIM_CLUSTER)
        .expect("the store takes segments of that size");
    cfg.store = LogStore::Segments(shape);
    cfg
}

#[test]
fn a_cluster_on_the_segment_store_writes_each_batch_as_a_frame_and_moves_on_to_segments_made_ahead()
{
    for replicas in [3u16, 5] {
        let seed = 60 + u64::from(replicas);
        // Segments of eight units hold two batches of a unit each, so the
        // writes fill one segment after another.
        let mut world = started(calm_on_segments(seed, replicas, 8));
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 30);
        let log = settle(&mut world);
        rules_kept(&mut world);
        let c = world.report().segments;
        let every = u64::from(replicas) * log.len() as u64;
        assert!(
            c.frames >= every,
            "seed {seed}: {c:?}, for {} batches on each of {replicas} replicas",
            log.len()
        );
        assert!(
            c.frame_writes > 0 && c.marks_at_head > 0,
            "seed {seed}: {c:?}"
        );
        assert!(c.append_syncs >= 2 * every, "seed {seed}: {c:?}");
        assert!(c.prepared > 0, "seed {seed}: {c:?}");

        // A group on the store of a file for each batch counts none of it.
        let mut cfg = calm_config(seed, replicas);
        cfg.store = LogStore::Batches;
        let mut world = started(cfg);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 30);
        settle(&mut world);
        assert_eq!(world.report().segments, SegmentCounters::default());
    }
}

/// Prints whether a new group keeps its logs in segments, in the
/// environment the test runs in. The next test runs it in environments of
/// its own.
#[test]
fn prints_the_store_a_new_group_keeps() {
    let store = ClusterConfig::new(7, 3).store;
    println!("segments {}", matches!(store, LogStore::Segments(_)));
}

#[test]
fn a_new_group_keeps_its_logs_in_the_store_zr_sim_store_names() {
    let run = |value: Option<&str>| {
        let exe = std::env::current_exe().expect("a test knows where its program is");
        let mut command = std::process::Command::new(exe);
        command.args([
            "--exact",
            "prints_the_store_a_new_group_keeps",
            "--nocapture",
            "--test-threads=1",
        ]);
        command.env_remove("ZR_SIM_STORE");
        if let Some(value) = value {
            command.env("ZR_SIM_STORE", value);
        }
        let out = command.output().expect("the test program runs");
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), text)
    };
    for (value, segments) in [
        (None, false),
        (Some("batches"), false),
        (Some("segments"), true),
    ] {
        let (passed, text) = run(value);
        assert!(passed, "ZR_SIM_STORE={value:?}:\n{text}");
        assert!(
            text.contains(&format!("segments {segments}")),
            "ZR_SIM_STORE={value:?}:\n{text}"
        );
    }
    for value in ["tape", "", "Segments"] {
        let (passed, text) = run(Some(value));
        assert!(!passed, "ZR_SIM_STORE={value:?} was taken:\n{text}");
        assert!(
            text.contains("ZR_SIM_STORE"),
            "ZR_SIM_STORE={value:?} was refused without its name:\n{text}"
        );
    }
}
