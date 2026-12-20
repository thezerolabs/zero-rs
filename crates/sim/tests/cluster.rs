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
    BATCH_AT, CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR, ClusterConfig, ClusterFailure,
    ClusterPlan, ClusterReport, ClusterRule, ClusterWorld, LogStore, NetFaults, SIM_CLUSTER,
    batch_file, batch_of, run_cluster,
};
use zr_cluster::{Body, Message, QueryMode, Role};
use zr_core::{Lsn, Nanos};
use zr_io::Faults;
use zr_store::segments::{Part, PartKind, SegmentCounters, Shape};
use zr_wal::LogSecret;

const MS: Nanos = 1_000_000;
/// How long a group may take to settle in a scenario written by hand.
const SETTLE: Nanos = 30_000 * MS;

/// The seeds of each chaos scenario unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS_OF_THREE: u64 = 24;
const SEEDS_OF_FIVE: u64 = 12;
/// The group of five reading under leases meets a start checked against a
/// cut, a count every run requires, in about one seed in eight on either
/// store (85 and 76 of 720 seeds, on segments and on batches). Twelve seeds
/// would miss it in about one fresh draw of five, and on segments its first
/// twelve do; forty-eight miss it in about one in four hundred.
const SEEDS_OF_FIVE_UNDER_LEASES: u64 = 48;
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
const COUNTS: [&str; 41] = [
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
    "batches reported joined to the batch before them",
    "runs reported across the commit point",
    "batches truncated",
    "starts checked against a cut",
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

fn counts(r: &ClusterReport) -> [u64; 41] {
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
        r.starts_after_cut,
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

/// The counts of a run of lost headers that a chaos scenario may leave at
/// zero, and requires where its default seeds reach them ([`Reached`]).
const SPLIT: &str = "batches split";
const JOINED: &str = "batches reported joined to the batch before them";

/// Of the counts a run may leave at zero, those that the default seeds of
/// a chaos scenario reach on each store, and that a run of it requires.
/// On segments a count is listed only with a margin: its default seeds
/// meet it at least twice, and its rate over 720 seeds puts it in at least
/// two of a fresh draw of as many. The tests that lose the headers of a
/// run on purpose require the others there: batches split and joined, and
/// runs learned from a peer.
struct Reached {
    batches: &'static [&'static str],
    segments: &'static [&'static str],
}

/// Runs the chaos scenario for groups of `replicas`, set up by `group`, says
/// what it met over all its seeds, and checks that it met every kind of
/// fault, each rare count its default seeds reach on the store it runs on
/// (`reached`), and reads under a lease exactly when the group uses leases.
/// The rare counts are required only of a run that holds the default
/// seeds, each taken at least as far: a run of other seeds, of fewer, or
/// of shorter ones may miss them.
fn chaos(
    replicas: u16,
    base: u64,
    default_seeds: u64,
    group: fn(u64, u16) -> ClusterConfig,
    reached: Reached,
) {
    let plan = ClusterPlan {
        steps: soak_steps(STEPS),
        ..ClusterPlan::default()
    };
    let seeds = soak_seeds(base, default_seeds);
    let count = seeds.len();
    let holds_defaults =
        seeds.first() == Some(&base) && count as u64 >= default_seeds && plan.steps >= STEPS;
    let mode = group(base, replicas).replica(0).query_mode;
    let reached = match group(base, replicas).store {
        LogStore::Batches => reached.batches,
        LogStore::Segments(_) | LogStore::SegmentsWith { .. } => reached.segments,
        other => panic!("the chaos names no counts for the store {other:?}"),
    };
    for name in reached {
        assert!(COUNTS.contains(name), "{name} is not a count of the chaos");
    }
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
        let rare = (name.contains("superblock")
            || name.contains("recoveries")
            || name.contains("dropped")
            || name.contains("truncated")
            || name.contains("left by a crash")
            || name.contains("refused at their install")
            || name.contains("restarted")
            || name.contains("split")
            || name.starts_with("runs ")
            || name.ends_with("joined to the batch before them"))
            && !(holds_defaults && reached.contains(name));
        if name.contains("under a lease") {
            assert_eq!(n > 0, mode == QueryMode::Lease, "{name}: {n}");
            continue;
        }
        assert!(rare || n > 0, "the chaos met no {name}");
    }
}

#[test]
fn a_cluster_of_three_keeps_every_rule_through_crashes_partitions_and_damage() {
    chaos(
        3,
        3_000_000,
        SEEDS_OF_THREE,
        cfg,
        Reached {
            batches: &[SPLIT, JOINED],
            segments: &[JOINED],
        },
    );
}

#[test]
fn a_cluster_of_five_keeps_every_rule_through_crashes_partitions_and_damage() {
    chaos(
        5,
        5_000_000,
        SEEDS_OF_FIVE,
        cfg,
        Reached {
            batches: &[JOINED],
            segments: &[],
        },
    );
}

#[test]
fn a_cluster_of_three_reading_under_leases_keeps_every_rule_while_clocks_drift_within_the_bound() {
    chaos(
        3,
        23_000_000,
        SEEDS_OF_THREE,
        under_leases,
        Reached {
            batches: &[JOINED],
            segments: &[],
        },
    );
}

#[test]
fn a_cluster_of_five_reading_under_leases_keeps_every_rule_while_clocks_drift_within_the_bound() {
    chaos(
        5,
        25_000_000,
        SEEDS_OF_FIVE_UNDER_LEASES,
        under_leases,
        Reached {
            batches: &[],
            segments: &[JOINED],
        },
    );
}

/// One seed of the group of three reading under leases, on segments, run
/// as the suite runs a seed by name. A replica of it once installed a
/// snapshot whose base lay in a batch that had lost its header, took the
/// hash it could not read at the base for a log that does not follow the
/// snapshot, and cut the batches after the base, acknowledged writes among
/// them. The run must keep every rule: no acknowledged write is missing at
/// its end.
#[test]
fn a_cluster_of_three_on_segments_keeps_the_acknowledged_writes_a_snapshot_install_once_cut() {
    let seed = 23_014_474;
    let mut group = under_leases(seed, 3);
    group.store = LogStore::segments(seed);
    let plan = ClusterPlan {
        steps: STEPS,
        ..ClusterPlan::default()
    };
    let report = held(run_cluster(group, &plan));
    assert!(report.writes[2] > 0, "the run acknowledged no write");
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

/// A calm group of three in which a removal from replica 0's log directory
/// is left in doubt: the name was made durable, then removed, and the sync
/// of the directory that would have made the removal durable failed, which
/// settled it as kept or forgotten.
fn removal_in_doubt(seed: u64) -> ClusterWorld {
    let world = calm(seed, 3);
    let disk = world.disk(0);
    let log = disk.dir(CLUSTER_LOG_DIR);
    drop(log.create("stray").expect("a new name"));
    log.sync().expect("a calm disk syncs its directories");
    log.remove("stray").expect("the name is there");
    disk.fail_next_dir_syncs_in(CLUSTER_LOG_DIR, 1);
    assert!(log.sync().is_err());
    world
}

/// A replica that lost its disk finds no name of it at any later crash of
/// its machine: a replaced disk holds nothing of the old one. Here the
/// crash that took the replica down kept the machine's cache, so a removal
/// that a failed sync of the directory forgot was still to be seen as done
/// when the disk was lost. Without the loss, the name comes back at the
/// next crash of the machine; with it, it never does.
#[test]
fn a_cluster_replica_that_lost_its_disk_finds_no_name_of_it_at_any_later_crash() {
    let mut forgotten = 0;
    for seed in 0..16 {
        // The same steps without the loss show whether the failed sync
        // forgot the removal.
        let control = removal_in_doubt(seed);
        control.disk(0).crash();
        let back = control.disk(0).dir(CLUSTER_LOG_DIR).exists("stray");
        if back.expect("the directory is there") {
            forgotten += 1;
        }
        let mut world = removal_in_doubt(seed);
        let disk = world.disk(0).clone();
        let faults = disk.faults();
        disk.set_faults(Faults {
            crash_keep_cache: (1, 1),
            ..faults.clone()
        });
        world.lose_disk(0);
        disk.set_faults(faults);
        disk.crash();
        for dir in [CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR] {
            let names = disk.dir(dir).list().expect("the directory is there");
            assert!(
                names.is_empty(),
                "seed {seed}: {dir} holds {names:?} after the disk was lost"
            );
        }
    }
    assert!(forgotten > 0, "no failed sync forgot the removal");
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
        assert!(world.corrupt_superblock(b, 0, 30, 0x01));
        assert!(world.corrupt_superblock(b, 1, 30, 0x01));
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
            whole: true,
            flags: 0,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
        },
        Body::StartView {
            commit: 0,
            head: 0,
            incarnation: 0,
            incarnation_at: 0,
        },
        Body::Commit {
            commit: 0,
            commit_mem: 0,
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
            incarnation: 0,
            incarnation_at: 0,
            normal: true,
            log_view: 0,
            head_hash: 0,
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
                    let message = Message::new(
                        about.cluster_id,
                        about.partition,
                        from as u16,
                        u64::MAX,
                        body,
                    );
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
                let message = Message::new(about.cluster_id, about.partition, from, later, body);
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
/// The store of batches is made to report the run as one. On segments
/// every part that tells the header of a batch of the run is damaged, the
/// frame's own header and each copy a mark holds, and so is every mark
/// between two batches of the run in one segment, which would tell where
/// the later one starts; the store reports what its own rule finds: every
/// batch it reports joined to the one before it is split off once. The
/// marks before the log's last batch are left whole: with them lost too,
/// a start keeps the run's first batch as the log's open end and nothing
/// after it (nothing is kept after a batch whose end is not known), while
/// the replica takes that batch to reach the commit point its superblock
/// names; it then asks its store to write again batches the store no
/// longer holds, and stops at every start. Returns how many batches the
/// stores reported joined.
fn run_of_lost_headers(seed: u64, replicas: u16, store: LogStore) -> u64 {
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
    let run = &files[at..at + len];
    let pairs = match store {
        LogStore::Batches => {
            for &first in run {
                assert!(world.corrupt_batch(i, first, 10, 0x01));
                assert!(world.corrupt_batch(i, first, BATCH_AT + 10, 0x01));
            }
            0
        }
        LogStore::Segments(shape) | LogStore::SegmentsWith { shape, .. } => {
            let joined = if at + len == files.len() {
                &run[..len - 1]
            } else {
                run
            };
            let (marks, pairs) = marks_between(&world, i, joined, shape.unit() as u64);
            lose_headers(&mut world, i, run, 0x01, seed);
            for (seq, offset) in marks {
                assert!(world.corrupt_segment(i, seq, offset, 0x01));
            }
            pairs
        }
        other => panic!("no headers are lost on the store {other:?}"),
    };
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
    let joined = world.report().runs_joined;
    let splits = match store {
        LogStore::Batches => reported as u64 - 1,
        // A run with the log's last batch lies after the last batch
        // reported with a header, where the count of runs joined does not
        // look: each batch of the run before the last that follows another
        // of the run in one segment is reported joined to it, and split.
        LogStore::Segments(_) | LogStore::SegmentsWith { .. } if at + len == files.len() => {
            joined + pairs
        }
        LogStore::Segments(_) | LogStore::SegmentsWith { .. } => joined,
        other => panic!("no headers are lost on the store {other:?}"),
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
    joined
}

/// Whether `kind` tells the header of the batch at `first`: the frame's
/// own, or a mark's copy of it.
fn tells_header_of(kind: PartKind, first: u64) -> bool {
    matches!(kind, PartKind::FrameHeader { first: f } | PartKind::HeaderCopy { first: f } if f == first)
}

/// Where to damage the marks of replica `i`'s log of segments, of units
/// of `unit` bytes, that lie between the frames of two batches of `run`
/// that follow each other in one segment: a byte in each unit of such a
/// mark, with the sequence number of its segment. One part of marks may
/// run over several units (what follows one mark's copies of headers, and
/// the whole of the mark after it). A mark there says how far the log
/// reached before the later frame, so where that frame starts; with these
/// marks and the headers lost, nothing does, and the store reports the two
/// batches as one (as the store's own test of a run of lost headers has
/// it). Also returns how many batches of `run` follow another of it in
/// one segment with no other frame between.
fn marks_between(world: &ClusterWorld, i: usize, run: &[u64], unit: u64) -> (Vec<(u64, u64)>, u64) {
    let mut marks = Vec::new();
    let mut pairs = 0;
    for (seq, parts) in world.segment_parts(i) {
        // The marks since the last frame of the run, while no other frame
        // came between.
        let mut since: Option<Vec<(u64, Part)>> = None;
        for part in parts {
            match part.kind {
                PartKind::FrameHeader { first } if run.contains(&first) => {
                    if since.is_some() {
                        pairs += 1;
                    }
                    for (seq, part) in since.take().unwrap_or_default() {
                        let end = part.at + part.len;
                        let mut at = part.at;
                        while at < end {
                            marks.push((seq, (at + 8).min(end - 1)));
                            at = (at / unit + 1) * unit;
                        }
                    }
                    since = Some(Vec::new());
                }
                PartKind::FrameHeader { .. } => since = None,
                PartKind::Mark => {
                    if let Some(between) = since.as_mut() {
                        between.push((seq, part));
                    }
                }
                _ => {}
            }
        }
    }
    (marks, pairs)
}

/// Damages, with the bits of `mask`, every part of replica `i`'s log of
/// segments that tells the header of a batch whose first position is in
/// `firsts`: each frame's own header and each copy a mark holds. The parts
/// are all found before any is damaged, so that a frame found only by a
/// header damaged first is not missed. Each batch must have had its own
/// header found, and none may be told of after. Returns the parts it
/// damaged, each with the sequence number of its segment.
fn lose_headers(
    world: &mut ClusterWorld,
    i: usize,
    firsts: &[u64],
    mask: u8,
    seed: u64,
) -> Vec<(u64, Part)> {
    let aimed: Vec<(u64, Part)> = world
        .segment_parts(i)
        .into_iter()
        .flat_map(|(seq, parts)| parts.into_iter().map(move |part| (seq, part)))
        .filter(|(_, part)| {
            firsts
                .iter()
                .any(|&first| tells_header_of(part.kind, first))
        })
        .collect();
    for &first in firsts {
        assert!(
            aimed
                .iter()
                .any(|(_, part)| part.kind == PartKind::FrameHeader { first }),
            "seed {seed}: replica {i} holds no header of the batch at {first}: {aimed:?}"
        );
    }
    for (seq, part) in &aimed {
        assert!(world.corrupt_segment(i, *seq, part.at + part.len / 2, mask));
    }
    let told: Vec<Part> = world
        .segment_parts(i)
        .into_iter()
        .flat_map(|(_, parts)| parts)
        .filter(|part| {
            firsts
                .iter()
                .any(|&first| tells_header_of(part.kind, first))
        })
        .collect();
    assert!(
        told.is_empty(),
        "seed {seed}: replica {i} still tells headers of {firsts:?}: {told:?}"
    );
    aimed
}

#[test]
fn a_cluster_replica_that_lost_the_headers_of_neighbouring_batches_has_each_written_again() {
    let mut joined = each(soak_seeds(73_000_000, SEEDS_OF_THREE), |seed| {
        run_of_lost_headers(seed, 3, LogStore::Batches);
        run_of_lost_headers(seed, 3, LogStore::segments(seed))
    });
    joined.extend(each(soak_seeds(75_000_000, SEEDS_OF_FIVE), |seed| {
        run_of_lost_headers(seed, 5, LogStore::Batches);
        run_of_lost_headers(seed, 5, LogStore::segments(seed))
    }));
    // On segments a run is split only where the store joined it: some
    // seed must have had a run joined, or the test of the split is empty.
    assert!(
        joined.iter().sum::<u64>() > 0,
        "no run of lost headers was reported joined on segments in {} seeds",
        joined.len()
    );
}

/// Two batches of replica `i`'s log, whose batches start at `files`, that
/// follow each other in one segment with no other frame between, neither
/// the log's first batch nor its last; the first such pair.
fn neighbours_in_one_segment(world: &ClusterWorld, i: usize, files: &[u64]) -> Option<[u64; 2]> {
    let inner = &files[1..files.len() - 1];
    world.segment_parts(i).into_iter().find_map(|(_, parts)| {
        let frames: Vec<u64> = parts
            .iter()
            .filter_map(|part| match part.kind {
                PartKind::FrameHeader { first } => Some(first),
                _ => None,
            })
            .collect();
        frames
            .windows(2)
            .find(|pair| {
                inner
                    .iter()
                    .position(|&first| first == pair[0])
                    .is_some_and(|k| inner.get(k + 1) == Some(&pair[1]))
            })
            .map(|pair| [pair[0], pair[1]])
    })
}

/// Makes replica `i`'s store, on segments of `shape`, report the batches at
/// `run`, which follow each other in one segment, as one batch without a
/// header: every part that tells the header of either is damaged, and
/// every mark between them.
fn lose_run_on_segments(
    world: &mut ClusterWorld,
    i: usize,
    run: &[u64; 2],
    shape: Shape,
    seed: u64,
) {
    let (marks, pairs) = marks_between(world, i, run, shape.unit() as u64);
    assert_eq!(
        pairs, 1,
        "seed {seed}: the batches at {run:?} are not neighbours in one segment"
    );
    lose_headers(world, i, run, 0x01, seed);
    for (seq, offset) in marks {
        assert!(world.corrupt_segment(i, seq, offset, 0x01));
    }
}

/// A calm group of `replicas` on segments of 128 units of 4096 bytes. The
/// backup that leads the next view, `b`, loses the headers of two committed
/// batches that follow each other in one segment in the middle of its log,
/// with every mark between them, so that its store reports the two as one
/// batch without a header. The primary crashes as `b` starts again, and `b`
/// takes the next view with its own log: the logs it is chosen from are of
/// the same view and head, and a tie keeps its own. It follows no log, so
/// no sync shows it where the batches of its run end: it has to learn that
/// from a peer's headers, proved by the chain, split the run there and have
/// each batch of it written again, while it takes a write. The old primary
/// comes back, the group settles on the log it had and the write, and every
/// rule holds.
fn primary_with_a_run_on_segments(seed: u64, replicas: u16) {
    let mut cfg = calm_on_segments(seed, replicas, 128);
    cfg.tune = |c| c.commit_every = 1;
    let Some(shape) = cfg.store.shape() else {
        panic!("seed {seed}: the group is not on segments");
    };
    let mut world = started(cfg);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 14);
    let before = settle(&mut world);
    for _ in 0..100 {
        world.advance(MS);
    }
    let view = world.replica(p).expect("the primary is up").view();
    let b = ((view + 1) % u64::from(replicas)) as usize;
    let files = world.batch_files(b);
    assert_eq!(files.len(), before.len(), "seed {seed}: {files:?}");
    let run = neighbours_in_one_segment(&world, b, &files).unwrap_or_else(|| {
        panic!("seed {seed}: replica {b} holds no two neighbouring batches in one segment")
    });
    let joined = world.report().runs_joined;
    world.crash(b);
    lose_run_on_segments(&mut world, b, &run, shape, seed);
    world.crash(p);
    world.restart(b);
    until(&mut world, 5_000 * MS, |w| w.primary() == Some(b));
    commit_writes(&mut world, b, 1);
    world.restart(p);
    let after = settle(&mut world);
    // The run is reported as one batch without a header, and with it the
    // batches after it up to the next whole mark, as the store's rule finds
    // them (the mark that covers the run's last batch holds a copy of its
    // header, lost with it). Where the batches end is learned from a peer,
    // each batch reported joined to the one before it is split off once,
    // and every batch of the run is written again.
    let counts = world.counters(b);
    let joined = world.report().runs_joined - joined;
    assert!(
        joined >= 1 && counts.probed >= 1 && counts.splits == joined && counts.repaired > joined,
        "seed {seed}: the batches at {run:?} on replica {b}: {joined} reported joined, \
         {} runs learned from a peer, {} splits, {} repaired",
        counts.probed,
        counts.splits,
        counts.repaired
    );
    assert_eq!(after.len(), before.len() + 1, "seed {seed}: {after:?}");
    assert_eq!(
        after[..before.len()],
        before[..],
        "seed {seed}: the log after the repair"
    );
    assert_eq!(
        world.report().truncated,
        0,
        "seed {seed}: batches were cut off"
    );
    rules_kept(&mut world);
}

#[test]
fn a_cluster_primary_that_took_its_view_with_a_run_of_lost_headers_on_segments_learns_from_a_peer_where_its_batches_end()
 {
    each(soak_seeds(86_000_000, SEEDS_OF_THREE), |seed| {
        primary_with_a_run_on_segments(seed, 3)
    });
    each(soak_seeds(88_000_000, SEEDS_OF_FIVE), |seed| {
        primary_with_a_run_on_segments(seed, 5)
    });
}

#[test]
fn a_cluster_primary_with_a_split_run_on_segments_repairs_parts_in_order_on_pinned_seeds() {
    primary_with_a_run_on_segments(86_000_026, 3);
    primary_with_a_run_on_segments(88_000_174, 5);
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
        // A segment of eight units holds one batch: its header, the mark at
        // the head of the write, the frame, its mark, and no room for the
        // next. The writes fill one segment after another.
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

#[test]
fn a_cluster_replica_whose_first_segment_lost_its_header_and_its_first_batch_starts_and_has_that_batch_written_again()
 {
    for replicas in [3u16, 5] {
        let seed = 80 + u64::from(replicas);
        let mut world = started(calm_on_segments(seed, replicas, 12));
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 8);
        let before = settle(&mut world);
        let i = (p + 1) % replicas as usize;
        world.crash(i);
        // Every unit of its first segment before the frame of the second
        // batch: the segment's header, the marks, the first batch's frame
        // and the copies of its header. Only the superblock still says
        // where the log starts.
        let (seq, parts) = world
            .segment_parts(i)
            .into_iter()
            .next()
            .expect("the replica holds a segment");
        let first = before[0].0.0;
        let second = parts
            .iter()
            .find(|part| matches!(part.kind, PartKind::FrameHeader { first: f } if f > first))
            .expect("the first segment holds a second batch");
        for unit in 0..second.at / 4096 {
            let offset = if unit == 0 { 2000 } else { unit * 4096 + 8 };
            assert!(world.corrupt_segment(i, seq, offset, 0x01));
        }
        world.restart(i);
        assert!(
            world.replica(i).is_some(),
            "seed {seed}: replica {i} did not start\n{}",
            world.tail(20)
        );
        assert_eq!(
            settle(&mut world),
            before,
            "seed {seed}: the log after the repair"
        );
        assert!(
            world.counters(i).repaired >= 1,
            "seed {seed}: {:?}",
            world.counters(i)
        );
        rules_kept(&mut world);
    }
}

/// Prints whether a new group keeps its logs in segments, in the
/// environment the test runs in. The next test runs it in environments of
/// its own.
#[test]
fn prints_the_store_a_new_group_keeps() {
    let store = ClusterConfig::new(7, 3).store;
    println!("segments {}", store.shape().is_some());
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

/// Whether a part is of one kind, given whether its file holds a frame.
type OfKind = fn(PartKind, bool) -> bool;

/// The kinds of part of a log of segments that damage is aimed at, each
/// with whether a part is of that kind.
const AIMS: [(&str, OfKind); 8] = [
    ("segment header", |k, _| k == PartKind::SegmentHeader),
    ("mark", |k, _| k == PartKind::Mark),
    ("copy of a header in a mark", |k, _| {
        matches!(k, PartKind::HeaderCopy { .. })
    }),
    ("frame's header", |k, _| {
        matches!(k, PartKind::FrameHeader { .. })
    }),
    ("frame's body", |k, _| matches!(k, PartKind::Body { .. })),
    ("frame's padding", |k, _| {
        matches!(k, PartKind::Padding { .. })
    }),
    ("zeroed space after the tail", |k, frames| {
        k == PartKind::Free && frames
    }),
    ("zeroed space of a segment made ahead", |k, frames| {
        k == PartKind::Free && !frames
    }),
];

/// Damages one part of the kind `aim` names, the middle one, on each of
/// the replicas `damaged`, and returns how many frames were hit.
fn aim_at(world: &mut ClusterWorld, damaged: &[usize], aim: usize) -> u64 {
    let (name, of_kind) = AIMS[aim];
    let seed = world.config().seed;
    let mut frames = 0;
    for &i in damaged {
        let files = world.segment_parts(i);
        let hits: Vec<(u64, Part)> = files
            .iter()
            .flat_map(|(seq, parts)| {
                let held = parts
                    .iter()
                    .any(|p| matches!(p.kind, PartKind::FrameHeader { .. }));
                parts
                    .iter()
                    .filter(move |p| of_kind(p.kind, held))
                    .map(move |p| (*seq, *p))
            })
            .collect();
        assert!(
            !hits.is_empty(),
            "seed {seed}: replica {i} has no {name}: {files:?}"
        );
        let (seq, part) = hits[hits.len() / 2];
        assert!(world.corrupt_segment(i, seq, part.at + part.len / 2, 0x10));
        if matches!(
            part.kind,
            PartKind::FrameHeader { .. } | PartKind::Body { .. } | PartKind::Padding { .. }
        ) {
            frames += 1;
        }
    }
    frames
}

#[test]
fn damage_to_each_part_of_a_log_of_segments_on_f_replicas_heals_and_every_rule_holds() {
    for replicas in [3u16, 5] {
        for (aim, (name, _)) in AIMS.iter().enumerate() {
            let seed = 900 + 10 * u64::from(replicas) + aim as u64;
            let mut world = started(calm_on_segments(seed, replicas, 16));
            let p = world.primary().expect("a settled group has a primary");
            commit_writes(&mut world, p, 12);
            let before = settle(&mut world);
            let f = world.faults();
            // The primary and f - 1 others.
            let damaged: Vec<usize> = std::iter::once(p)
                .chain((0..replicas as usize).filter(|&i| i != p).take(f - 1))
                .collect();
            let frames = aim_at(&mut world, &damaged, aim);
            world.crash_all();
            assert_eq!(
                settle(&mut world),
                before,
                "seed {seed}: the log after damage to a {name} on {damaged:?}"
            );
            // A start reads no body below the commit point: damage there is
            // found by reading the log back while running.
            let report = world.report();
            let found = report.faulty_at_start + report.found_faulty;
            assert!(
                found >= frames && report.repaired >= frames,
                "seed {seed}: {found} batches found damaged and {} repaired, of {frames} frames damaged",
                report.repaired
            );
            assert_eq!(
                report.truncated, 0,
                "seed {seed}: batches were cut off after damage to a {name}"
            );
            rules_kept(&mut world);
        }
    }
}

/// Lets 10 microseconds pass, the finest step the scenarios below take.
const FINE: Nanos = 10_000;

/// A calm group of three on `store` whose superblocks keep the commit
/// point of a view's start only, so that every batch written in the view
/// is above the commit point a start finds.
fn commit_kept_at_view_start(seed: u64, store: LogStore) -> ClusterConfig {
    let mut cfg = calm_config(seed, 3);
    cfg.store = store;
    cfg.tune = |c| c.commit_every = 1 << 20;
    cfg
}

/// The store of the scenarios of cuts: segments of eight units of 4096
/// bytes, a batch to a segment, so that a cut of several batches removes
/// several segments; or a file for each batch.
fn store_of_cuts(seed: u64, segments: bool) -> LogStore {
    if segments {
        calm_on_segments(seed, 3, 8).store
    } else {
        LogStore::Batches
    }
}

/// A group of three on the store `segments` names, in which one replica
/// cuts batches of its log, and is crashed at a time drawn from the seed,
/// from the moment the cut is given to its store until a few milliseconds
/// after: within the cut's steps, between them and the writes that follow,
/// or within those. It is started again at once, and the group settles
/// with every rule kept, the rule of cuts among them. Returns how many
/// starts were checked against a cut.
///
/// The replica is the primary, cut off from its backups while it takes
/// three writes of its own; the backups go on in a view of their own and
/// commit two writes; once linked again it cuts its three batches and
/// writes the group's two.
fn crash_across_a_cut(seed: u64, segments: bool) -> u64 {
    let mut world = started(commit_kept_at_view_start(
        seed,
        store_of_cuts(seed, segments),
    ));
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 5);
    settle(&mut world);
    world.isolate(p, true);
    for _ in 0..3 {
        let _ = world.write(p);
        world.advance(MS);
    }
    for _ in 0..50 {
        world.advance(MS);
    }
    let q = new_primary(&mut world, p);
    commit_writes(&mut world, q, 2);
    world.isolate(p, false);
    let cut = world.counters(p).truncated;
    let end = world.now() + 5_000 * MS;
    while world.counters(p).truncated == cut {
        assert!(
            world.now() < end,
            "seed {seed}: replica {p} cut nothing\n{}",
            world.tail(60)
        );
        world.advance(FINE);
    }
    let removed = world.counters(p).truncated - cut;
    assert!(
        removed >= 2,
        "seed {seed}: replica {p} cut {removed} batches"
    );
    let wait = (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40) % 400;
    for _ in 0..wait {
        world.advance(FINE);
    }
    world.crash(p);
    world.restart(p);
    settle(&mut world);
    rules_kept(&mut world);
    world.report().starts_after_cut
}

#[test]
fn a_cluster_replica_crashed_across_a_cut_never_finds_a_batch_the_cut_removed() {
    for segments in [true, false] {
        let base = 81_000_000 + 2_000_000 * u64::from(!segments);
        let checked: u64 = each(soak_seeds(base, 24), |seed| {
            crash_across_a_cut(seed, segments)
        })
        .iter()
        .sum();
        assert!(
            checked > 0,
            "segments {segments}: no start was checked against a cut"
        );
    }
}

/// A group of three on the store `segments` names, in which a backup whose
/// last two batches lost their headers and every copy of them while it was
/// down starts again: above the commit point it starts from, and with no
/// batch after them whose header holds their chain hashes, it cannot tell
/// them from its primary's. It cuts neither: it writes its primary's
/// batches over them in place, one by one. It is crashed at a time drawn
/// from the seed, from its start until a few milliseconds after: before,
/// within or after those writes. It is started again at once, and the
/// group settles with every rule kept; the backup has cut nothing and
/// written at least one batch over one it could not read. Returns, as
/// `[before, after]`, whether the crash came before both batches were
/// written over, and whether after one was.
fn crash_across_a_write_over(seed: u64, segments: bool) -> [u64; 2] {
    let mut world = started(commit_kept_at_view_start(
        seed,
        store_of_cuts(seed, segments),
    ));
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 5);
    settle(&mut world);
    let i = (p + 1 + (seed % 2) as usize) % 3;
    let files = world.batch_files(i);
    assert!(files.len() >= 5, "seed {seed}: {files:?}");
    world.crash(i);
    let lost = &files[files.len() - 2..];
    if segments {
        // Every part that tells a header: the frame's own and the copy
        // each mark holds, in whichever segment it lies.
        lose_headers(&mut world, i, lost, 0x01, seed);
    } else {
        for &first in lost {
            assert!(world.corrupt_batch(i, first, 10, 0x01));
            assert!(world.corrupt_batch(i, first, BATCH_AT + 10, 0x01));
        }
    }
    let over = world.report().written_over;
    let cut = world.counters(i).truncated;
    world.restart(i);
    let wait = (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40) % 600;
    for _ in 0..wait {
        world.advance(FINE);
    }
    let done = world.report().written_over - over;
    world.crash(i);
    world.restart(i);
    settle(&mut world);
    rules_kept(&mut world);
    let written = world.report().written_over - over;
    assert!(
        written >= 1,
        "seed {seed}: replica {i} wrote no batch over one it could not read\n{}",
        world.tail(60)
    );
    assert_eq!(
        world.counters(i).truncated,
        cut,
        "seed {seed}: replica {i} cut batches it could not tell from its primary's\n{}",
        world.tail(60)
    );
    [u64::from(done < 2), u64::from(done >= 1)]
}

#[test]
fn a_cluster_replica_crashed_while_it_writes_batches_it_could_not_read_over_cuts_none_and_keeps_every_rule()
 {
    for segments in [true, false] {
        let base = 82_000_000 + 2_000_000 * u64::from(!segments);
        let runs = each(soak_seeds(base, 24), |seed| {
            crash_across_a_write_over(seed, segments)
        });
        let [before, after] = total(&runs);
        if one_seed() {
            continue;
        }
        assert!(
            before > 0 && after > 0,
            "segments {segments}: {before} crashes came before both batches were written over, {after} after one was"
        );
    }
}

#[test]
fn the_cluster_check_catches_a_batch_found_again_after_a_cut_removed_it() {
    let seed = 85;
    let mut world = started(commit_kept_at_view_start(seed, LogStore::Batches));
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 3);
    settle(&mut world);
    world.isolate(p, true);
    for _ in 0..4 {
        let _ = world.write(p);
        world.advance(MS);
    }
    for _ in 0..50 {
        world.advance(MS);
    }
    // What the primary's disk holds of the batches its backups never saw.
    let disk = world.disk(p).clone();
    let kept: Vec<(u64, Vec<u8>)> = world
        .batch_files(p)
        .into_iter()
        .filter_map(|first| {
            disk.read_file(CLUSTER_LOG_DIR, &batch_file(first))
                .map(|bytes| (first, bytes))
        })
        .collect();
    let q = new_primary(&mut world, p);
    commit_writes(&mut world, q, 1);
    world.isolate(p, false);
    let log = settle(&mut world);
    assert!(world.counters(p).truncated >= 2, "{}", world.tail(40));
    let end = log.last().map_or(0, |(lsn, _)| lsn.0);
    world.crash(p);
    // One of the batches cut, past the end of the group's log, where no
    // write began since, put back as it was.
    let (first, bytes) = kept
        .iter()
        .find(|(first, _)| *first > end)
        .expect("a batch of the old primary lay past the group's log");
    disk.undisturbed(|| {
        let dir = disk.dir(CLUSTER_LOG_DIR);
        let mut file = dir
            .create(&batch_file(*first))
            .expect("the file was removed by the cut");
        file.write_at(0, bytes).expect("an undisturbed disk writes");
        file.sync().expect("an undisturbed disk syncs");
        dir.sync().expect("an undisturbed disk syncs");
    });
    world.restart(p);
    let failure = world
        .check()
        .expect_err("the check missed a batch found again after its cut");
    assert!(failure.breaks(ClusterRule::Cut), "{failure}");
}

#[test]
fn the_cluster_check_catches_a_batch_found_again_after_a_cut_that_failed_and_a_start_that_did_not_find_it()
 {
    let seed = 85;
    let mut world = started(commit_kept_at_view_start(seed, LogStore::Batches));
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 3);
    settle(&mut world);
    world.isolate(p, true);
    for _ in 0..4 {
        let _ = world.write(p);
        world.advance(MS);
    }
    for _ in 0..50 {
        world.advance(MS);
    }
    // What the primary's disk holds of the batches its backups never saw.
    let disk = world.disk(p).clone();
    let kept: Vec<(u64, Vec<u8>)> = world
        .batch_files(p)
        .into_iter()
        .filter_map(|first| {
            disk.read_file(CLUSTER_LOG_DIR, &batch_file(first))
                .map(|bytes| (first, bytes))
        })
        .collect();
    let q = new_primary(&mut world, p);
    commit_writes(&mut world, q, 1);
    // The old primary's cut of them fails at its sync of the directory,
    // and it stops. The crash at its next start is one of its process
    // alone: it starts on the machine's cache, which shows the cut done.
    let faults = disk.faults();
    disk.set_faults(Faults {
        crash_keep_cache: (1, 1),
        ..faults.clone()
    });
    disk.fail_next_dir_syncs_in(CLUSTER_LOG_DIR, 1);
    world.isolate(p, false);
    let log = settle(&mut world);
    disk.set_faults(faults);
    assert_eq!(
        disk.stats_in(CLUSTER_LOG_DIR).failed_dir_syncs,
        1,
        "{}",
        world.tail(40)
    );
    assert!(world.report().stops >= 1, "{}", world.tail(40));
    let end = log.last().map_or(0, |(lsn, _)| lsn.0);
    world.crash(p);
    // The last of the batches cut, past the end of the group's log, where
    // no write began since, put back as it was.
    let (first, bytes) = kept
        .iter()
        .filter(|(first, _)| *first > end)
        .max_by_key(|(first, _)| *first)
        .expect("a batch of the old primary lay past the group's log");
    disk.undisturbed(|| {
        let dir = disk.dir(CLUSTER_LOG_DIR);
        let name = batch_file(*first);
        let mut file = if dir.exists(&name).expect("a simulated directory answers") {
            dir.open(&name).expect("the file is there")
        } else {
            dir.create(&name).expect("the name is free")
        };
        file.set_len(0).expect("an undisturbed disk sets lengths");
        file.write_at(0, bytes).expect("an undisturbed disk writes");
        file.sync().expect("an undisturbed disk syncs");
        dir.sync().expect("an undisturbed disk syncs");
    });
    world.restart(p);
    let failure = world
        .check()
        .expect_err("the check missed a batch found again after a cut that failed");
    assert!(failure.breaks(ClusterRule::Cut), "{failure}");
}

#[test]
fn a_replica_that_starts_on_a_full_disk_says_it_left_its_last_batch_uncopied() {
    let mut cfg = calm_config(87, 3);
    cfg.store = LogStore::Batches;
    let mut world = started(cfg);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 3);
    settle(&mut world);
    // A backup's first start found no batch, so it made no spare file to
    // copy its last batch into; it starts again with no room on its disk.
    let b = (p + 1) % 3;
    world.crash(b);
    let disk = world.disk(b).clone();
    disk.set_room(Some(0));
    world.restart(b);
    disk.set_room(None);
    let start = format!("replica {b}: started with");
    let tail = world.tail(40);
    let line = tail
        .lines()
        .rfind(|line| line.contains(&start))
        .unwrap_or_else(|| panic!("replica {b} did not start:\n{tail}"));
    assert!(line.contains(", 1 uncopied,"), "{line}");
    assert_eq!(world.report().uncopied_at_start, 1, "{tail}");
}

/// A group of three on segments, on disks that tear every write a crash
/// cuts short (in blocks of 4 KiB with `blocks`, in sectors without) and
/// take long over each step of a write. Its primary takes a write that
/// one backup never receives. While the write is in flight on the
/// primary's store and on the other backup's, before either answered,
/// both crash, at a time drawn from the seed, and start again. The group
/// settles with every rule kept. No superblock is written while the write
/// is in flight, so blocks torn around it spare the superblock. Returns
/// whether the write was in flight on both at the crash, and how many
/// superblocks were not trusted at a start.
fn in_flight_on_two(seed: u64, blocks: bool) -> (bool, u64) {
    let mut cfg = calm_on_segments(seed, 3, 16);
    cfg.disk = Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_tear_block: (u64::from(blocks), 1),
        ..Faults::default()
    };
    cfg.disk_latency = (300_000, 600_000);
    let mut world = started(cfg);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 4);
    settle(&mut world);
    for _ in 0..100 {
        world.advance(MS);
    }
    let (b, t) = ((p + 1) % 3, (p + 2) % 3);
    world.cut(p, t, true);
    let lsn = world.write(p).expect("a settled primary takes a write");
    let in_flight = |w: &ClusterWorld, i: usize| {
        w.replica(i)
            .is_some_and(|r| r.head() >= lsn && r.held() < lsn)
    };
    let end = world.now() + 50 * MS;
    while !(in_flight(&world, p) && in_flight(&world, b)) {
        assert!(
            world.now() < end,
            "seed {seed}: the write was never in flight on both\n{}",
            world.tail(40)
        );
        world.advance(FINE);
    }
    for _ in 0..seed % 60 {
        if !(in_flight(&world, p) && in_flight(&world, b)) {
            break;
        }
        world.advance(FINE);
    }
    let both = in_flight(&world, p) && in_flight(&world, b);
    world.crash(p);
    world.crash(b);
    world.cut(p, t, false);
    world.restart(p);
    world.restart(b);
    settle(&mut world);
    rules_kept(&mut world);
    (both, world.report().untrusted)
}

#[test]
fn a_write_in_flight_on_two_of_three_replicas_that_both_crash_never_keeps_the_group_from_settling()
{
    for blocks in [false, true] {
        let base = 85_000_000 + 1_000_000 * u64::from(blocks);
        let runs = each(soak_seeds(base, 24), |seed| in_flight_on_two(seed, blocks));
        let both = runs.iter().filter(|(both, _)| *both).count();
        assert!(
            both * 2 >= runs.len(),
            "blocks {blocks}: the write was in flight on both at {both} crashes of {}",
            runs.len()
        );
        let untrusted: u64 = runs.iter().map(|(_, n)| n).sum();
        assert_eq!(untrusted, 0, "blocks {blocks}: a superblock was torn");
    }
}

/// A group of `replicas` on `store`, settled, in which the last batch of a
/// backup's log, and then of its primary's, is damaged after it was
/// committed: on the backup while it runs, found when it reads its log
/// back; on the primary while it is down, found at its start or by reading
/// back. Each marks the batch faulty and has it repaired from a peer, and
/// nothing is cut off.
fn last_batch_damaged(seed: u64, replicas: u16, store: LogStore) {
    let mut cfg = calm_config(seed, replicas);
    cfg.store = store;
    let mut world = started(cfg);
    for down in [false, true] {
        let p = world.primary().expect("a settled group has a primary");
        let i = if down { p } else { (p + 1) % replicas as usize };
        commit_writes(&mut world, p, 6);
        let before = settle(&mut world);
        let last = *world.batch_files(i).last().expect("a replica holds a log");
        let (found, at_start, repaired) = (
            world.counters(i).found_faulty,
            world.report().faulty_at_start,
            world.counters(i).repaired,
        );
        if down {
            world.crash(i);
        }
        assert!(world.corrupt_batch(i, last, BATCH_AT + 50, 0x10));
        if down {
            world.restart(i);
        }
        assert_eq!(
            settle(&mut world),
            before,
            "seed {seed}: the log after damage to the last batch of replica {i}"
        );
        let marked =
            world.counters(i).found_faulty - found + world.report().faulty_at_start - at_start;
        assert!(
            marked >= 1 && world.counters(i).repaired > repaired,
            "seed {seed}, down {down}: replica {i} marked {marked} batches faulty and repaired {}",
            world.counters(i).repaired - repaired
        );
    }
    assert_eq!(
        world.report().truncated,
        0,
        "seed {seed}: batches were cut off"
    );
    rules_kept(&mut world);
}

#[test]
fn a_replica_whose_last_batch_is_damaged_after_it_was_committed_marks_it_faulty_and_repairs_it_from_a_peer()
 {
    for replicas in [3u16, 5] {
        for seed in 0..4 {
            let seed = 87_000 + 10 * u64::from(replicas) + seed;
            last_batch_damaged(seed, replicas, LogStore::Batches);
            last_batch_damaged(seed, replicas, LogStore::segments(seed));
        }
    }
}

/// A group of three on segments. A backup is down while its last batch,
/// committed and known to be by its superblock, loses its header and the
/// copy of it that the mark covering it holds: its start keeps the batch
/// without a header, and nothing says where the log ends, so nothing can
/// be appended after it. The core learns the header from a peer and writes
/// the batch again in its place: nothing is cut, and appends go on.
fn open_end_repaired(seed: u64) {
    let mut cfg = calm_on_segments(seed, 3, 16);
    cfg.tune = |c| c.commit_every = 1;
    let mut world = started(cfg);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 6);
    let before = settle(&mut world);
    for _ in 0..100 {
        world.advance(MS);
    }
    let b = (p + 1) % 3;
    let last = *world.batch_files(b).last().expect("a replica holds a log");
    let (at_start, repaired) = (world.report().faulty_at_start, world.counters(b).repaired);
    world.crash(b);
    let aimed = lose_headers(&mut world, b, &[last], 0x10, seed);
    assert!(
        aimed
            .iter()
            .any(|(_, part)| matches!(part.kind, PartKind::HeaderCopy { .. })),
        "seed {seed}: no mark of replica {b} holds a copy of the header of the batch at {last}: {aimed:?}"
    );
    world.restart(b);
    let end = before.last().expect("a settled group holds a log").0;
    assert!(
        world.replica(b).is_some_and(|r| r.commit() >= end),
        "seed {seed}: replica {b} started with its commit point before {end}\n{}",
        world.tail(20)
    );
    assert_eq!(
        settle(&mut world),
        before,
        "seed {seed}: the log after replica {b} lost the header of its last batch"
    );
    assert!(
        world.report().faulty_at_start > at_start && world.counters(b).repaired > repaired,
        "seed {seed}: replica {b} kept its last batch without a header and did not repair it"
    );
    let p = world.primary().expect("a settled group has a primary");
    let head = commit_writes(&mut world, p, 3);
    settle(&mut world);
    assert!(
        world.replica(b).is_some_and(|r| r.held() >= head),
        "seed {seed}: replica {b} appended nothing after the batch it repaired"
    );
    assert_eq!(
        world.report().truncated,
        0,
        "seed {seed}: batches were cut off"
    );
    rules_kept(&mut world);
}

/// The power of a group of three goes. One replica starts again with its
/// last batch unreadable, header and all, above the commit point its
/// superblock records: what a power cut leaves of a batch whose last write
/// it tears in blocks of 4 KiB, and what damage at rest leaves too, for the
/// start cannot tell the two apart. Another replica lost its disk and
/// recovers from its peers. The third holds every batch whole, that one
/// with them. The batch the first cannot read is whole on a replica of the
/// group, so the group must settle with it, and with the log it had.
#[test]
fn a_cluster_replica_whose_last_batch_cannot_be_read_gets_it_from_the_peer_that_holds_it_while_another_recovers_a_lost_disk()
 {
    for seed in 150..153 {
        let mut world = calm(seed, 3);
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 20);
        let before = settle(&mut world);
        let unreadable = p;
        let lost = (p + 1) % 3;
        let whole = (p + 2) % 3;
        let tail = *world
            .batch_files(unreadable)
            .last()
            .expect("the group has committed batches");
        for i in 0..3 {
            world.crash(i);
        }
        assert!(world.corrupt_batch(unreadable, tail, 10, 0x01));
        assert!(world.corrupt_batch(unreadable, tail, BATCH_AT + 10, 0x01));
        world.lose_disk(lost);
        for i in [unreadable, whole, lost] {
            world.restart(i);
        }
        let r = world
            .replica(unreadable)
            .expect("the replica with the unreadable batch started");
        assert!(
            r.first_faulty() == Some(Lsn(tail)) && r.commit() < Lsn(tail),
            "seed {seed}: replica {unreadable} started with its first faulty batch at {:?} and \
             its commit point at {}, not with the batch at {tail} faulty above it",
            r.first_faulty(),
            r.commit()
        );
        match world.settle(SETTLE) {
            Ok(after) => assert_eq!(after, before, "seed {seed}: the log after the power cut"),
            Err(v) => panic!(
                "seed {seed}: the batch at {tail}, unreadable on replica {unreadable}, is whole on \
                 replica {whole}, and replica {lost} recovers a lost disk; the group did not \
                 settle: {v}\n{}",
                world.tail(40)
            ),
        }
        rules_kept(&mut world);
    }
}

#[test]
fn a_backup_whose_log_ends_in_a_batch_that_lost_its_header_and_its_end_has_it_repaired_and_appends_go_on()
 {
    for seed in 0..4 {
        open_end_repaired(88_500 + seed);
    }
}

/// The marks after the frame of `last` in its segment of replica `i`'s
/// log, up to the next frame header: a byte in each unit of each.
fn marks_after(world: &ClusterWorld, i: usize, last: u64, unit: u64) -> Vec<(u64, u64)> {
    let mut marks = Vec::new();
    for (seq, parts) in world.segment_parts(i) {
        let mut after = false;
        for part in parts {
            match part.kind {
                PartKind::FrameHeader { first } => after = first == last,
                PartKind::Mark if after => {
                    let end = part.at + part.len;
                    let mut at = part.at;
                    while at < end {
                        marks.push((seq, (at + 8).min(end - 1)));
                        at = (at / unit + 1) * unit;
                    }
                }
                _ => {}
            }
        }
    }
    marks
}

/// A group of three on segments of 32 units, so that the last batches
/// share a segment, whose superblocks keep the commit point of a view's
/// start only. With the third replica cut off, the primary commits a
/// batch, Y, that one backup acknowledged; then all three go down, and on
/// that backup the last two batches, X and Y, lose their headers, every
/// copy of them and the marks between them (with `after`, the marks after
/// Y too). From the mark at the head of X's write on, nothing in its log
/// says where X ends or that Y is there: its store finds one batch, open
/// at its end, at X's position, and cannot show it to be one batch. The
/// backup and the third replica start again while the primary stays down.
/// A view that starts without the primary must hold Y; once the primary is
/// back the group settles, every rule is kept and every replica holds Y.
/// Returns whether the seed put X and Y in one segment.
fn end_of_the_log_unsure(seed: u64, after: bool) -> u64 {
    let mut world = started(commit_kept_at_view_start(
        seed,
        calm_on_segments(seed, 3, 32).store,
    ));
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 5);
    settle(&mut world);
    let i = (p + 1 + (seed % 2) as usize) % 3;
    let j = 3 - p - i;
    world.isolate(j, true);
    let last = commit_writes(&mut world, p, 1);
    let hash = world
        .replica(p)
        .and_then(|q| q.hash_at(last))
        .expect("the primary holds what it committed");
    let files = world.batch_files(i);
    assert!(files.len() >= 5, "seed {seed}: {files:?}");
    for k in 0..3 {
        world.crash(k);
    }
    world.isolate(j, false);
    let lost = files[files.len() - 2..].to_vec();
    let (mut marks, pairs) = marks_between(&world, i, &lost, 4096);
    if pairs == 0 {
        return 0;
    }
    if after {
        marks.extend(marks_after(&world, i, lost[1], 4096));
    }
    lose_headers(&mut world, i, &lost, 0x01, seed);
    for (seq, offset) in marks {
        assert!(world.corrupt_segment(i, seq, offset, 0x01));
    }
    world.restart(i);
    world.restart(j);
    let end = world.now() + SETTLE;
    while world.now() < end {
        world.advance(MS);
        if let Some(q) = world.primary().filter(|&q| q != p) {
            assert_eq!(
                world.replica(q).and_then(|r| r.hash_at(last)),
                Some(hash),
                "seed {seed}: a view started without the primary, from a log without the batch committed at {last}\n{}",
                world.tail(40)
            );
            break;
        }
    }
    world.restart(p);
    settle(&mut world);
    rules_kept(&mut world);
    for k in 0..3 {
        assert_eq!(
            world.replica(k).and_then(|q| q.hash_at(last)),
            Some(hash),
            "seed {seed}: replica {k} lost the batch at {last}\n{}",
            world.tail(40)
        );
    }
    1
}

#[test]
fn a_cluster_replica_whose_log_ends_in_batches_that_lost_their_headers_and_marks_recovers_and_the_batch_it_acknowledged_is_kept()
 {
    for after in [false, true] {
        let made: u64 = each(soak_seeds(82_000_000, 48), |seed| {
            end_of_the_log_unsure(seed, after)
        })
        .iter()
        .sum();
        if !one_seed() {
            assert!(made > 0, "no seed put the last two batches in one segment");
        }
    }
}

/// Whether replica `i`'s store has answered its write of the batch at
/// `lsn`, so that it may acknowledge it.
fn holds(world: &ClusterWorld, i: usize, lsn: Lsn) -> bool {
    world.replica(i).is_some_and(|r| r.held() >= lsn)
}

/// A calm group of three on `store` in which every call of one backup's
/// disk stalls for 300 ms, and every write-and-sync takes as long. A write
/// goes on through the primary and the other backup, while the stalled
/// backup's store, and so its acknowledgement, waits. Returns how long its
/// store took to answer.
///
/// The batch store makes a batch durable with calls that block (a file
/// made, written and synced), and each of them stalls. The store of
/// segments makes each write of its log one write-and-sync in flight, which
/// takes the disk's time for it; a stall holds only the calls of the store
/// that block (its reads, the superblock, cuts, releases and starts).
fn stalled_backup(seed: u64, store: LogStore) -> Nanos {
    let mut cfg = calm_config(seed, 3);
    cfg.store = store;
    let mut world = started(cfg);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 3);
    settle(&mut world);
    let (b, other) = ((p + 1) % 3, (p + 2) % 3);
    let faults = world.config().disk.clone();
    world.disk(b).set_faults(Faults {
        stall: (1, 1),
        stall_for: (300 * MS, 300 * MS),
        latency: (300 * MS, 300 * MS),
        ..faults.clone()
    });
    let lsn = world.write(p).expect("a settled primary takes a write");
    let start = world.now();
    until(&mut world, 2_000 * MS, |w| {
        holds(w, other, lsn) && w.replica(p).is_some_and(|r| r.commit() >= lsn)
    });
    assert!(
        !holds(&world, b, lsn),
        "seed {seed}, {store:?}: replica {b}'s store answered within {} ms, though its disk takes 300 ms over every call",
        (world.now() - start) / MS
    );
    until(&mut world, 10_000 * MS, |w| holds(w, b, lsn));
    let took = world.now() - start;
    world.disk(b).set_faults(faults);
    settle(&mut world);
    rules_kept(&mut world);
    took
}

#[test]
fn a_replica_whose_disk_stalls_acknowledges_only_once_its_store_has_waited_out_the_stalls() {
    for seed in [88_001, 88_002] {
        for store in [LogStore::Batches, calm_on_segments(seed, 3, 16).store] {
            let took = stalled_backup(seed, store);
            assert!(
                took >= 300 * MS,
                "seed {seed}, {store:?}: the store answered in {} ms",
                took / MS
            );
        }
    }
}

#[test]
fn a_write_that_hangs_on_a_backups_disk_holds_its_acknowledgement_while_the_group_goes_on() {
    for seed in [89_001, 89_002, 89_003] {
        let mut world = started(calm_on_segments(seed, 3, 16));
        let p = world.primary().expect("a settled group has a primary");
        commit_writes(&mut world, p, 3);
        settle(&mut world);
        let b = (p + 1) % 3;
        world.disk(b).hang_next_write_syncs_in(CLUSTER_LOG_DIR, 1);
        let lsn = world.write(p).expect("a settled primary takes a write");
        world.advance(MS);
        let last = commit_writes(&mut world, p, 3);
        for _ in 0..500 {
            world.advance(MS);
        }
        assert!(
            world.replica(b).is_some_and(|r| r.head() >= last),
            "seed {seed}: replica {b} did not receive the writes\n{}",
            world.tail(40)
        );
        assert!(
            !holds(&world, b, lsn),
            "seed {seed}: replica {b}'s store answered a write that hangs\n{}",
            world.tail(40)
        );
        assert!(
            world.violations().is_empty(),
            "seed {seed}: {:?}",
            world.violations()
        );
        // Only a crash ends a write that hangs: the machine starts again
        // without it, and the replica is sent what it lacks.
        world.crash(b);
        world.restart(b);
        settle(&mut world);
        // The group may settle while the replica's last write is still in
        // flight: the check of its disk reads what the disk's cache holds.
        until(&mut world, 1_000 * MS, |w| holds(w, b, last));
        rules_kept(&mut world);
    }
}

/// A group of three made by `cfg`. A backup's sync of its log's directory
/// fails while it writes, which leaves in doubt what the directory gained
/// since its last sync: a crash of the machine keeps of it what the failed
/// sync settled, and the cache no longer tells which. The replica stops,
/// and its process starts again on the machine's cache, which still shows
/// every name. It writes on, its machine crashes, and it starts again: from
/// a log whose batches follow each other, and the group settles with every
/// rule kept. Returns whether the names the cache showed when the replica
/// stopped differed from those a crash would have kept: on segments a file
/// that could not be prepared is removed at once, and that removal is what
/// a crash would undo.
fn directory_in_doubt(cfg: ClusterConfig) -> bool {
    let seed = cfg.seed;
    let is_batches = matches!(cfg.store, LogStore::Batches);
    let mut world = started(cfg);
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 3);
    settle(&mut world);
    let b = (p + 1) % 3;
    let disk = world.disk(b).clone();
    let faults = disk.faults();
    // The crash of its machine at the start that follows its stop is one
    // of its process alone.
    disk.set_faults(Faults {
        crash_keep_cache: (1, 1),
        ..faults.clone()
    });
    // The batch store retries a failed directory sync once before stopping.
    let fail = if is_batches { 2 } else { 1 };
    disk.fail_next_dir_syncs_in(CLUSTER_LOG_DIR, fail);
    let mut ms = 0;
    while disk.stats_in(CLUSTER_LOG_DIR).failed_dir_syncs < u64::from(fail) {
        assert!(
            ms < 2_000,
            "seed {seed}: replica {b} never synced its log's directory\n{}",
            world.tail(40)
        );
        if ms % 5 == 0 {
            world
                .write(p)
                .unwrap_or_else(|r| panic!("seed {seed}: replica {p} refused a write: {r:?}"));
        }
        world.advance(MS);
        ms += 1;
    }
    // The replica has stopped and not started again yet.
    let keep_name = |name: &String| !is_batches || batch_of(name).is_some();
    let shown: std::collections::BTreeSet<String> = disk
        .dir(CLUSTER_LOG_DIR)
        .list()
        .expect("a simulated directory lists its names")
        .into_iter()
        .filter(keep_name)
        .collect();
    let kept: std::collections::BTreeSet<String> = disk
        .durable_names(CLUSTER_LOG_DIR)
        .into_iter()
        .filter(keep_name)
        .collect();
    let doubted = shown != kept;
    settle(&mut world);
    disk.set_faults(Faults {
        crash_keep_cache: (0, 1),
        ..faults.clone()
    });
    let p = world.primary().expect("a settled group has a primary");
    commit_writes(&mut world, p, 12);
    settle(&mut world);
    world.crash(b);
    disk.set_faults(faults);
    world.restart(b);
    assert!(
        world.replica(b).is_some(),
        "seed {seed}: replica {b} did not start after its machine crashed\n{}",
        world.tail(40)
    );
    settle(&mut world);
    rules_kept(&mut world);
    doubted
}

#[test]
fn a_replica_that_started_on_its_cache_after_a_failed_directory_sync_starts_again_after_its_machine_crashes()
 {
    for segments in [false, true] {
        let doubted = each((89_100..89_116).collect(), |seed| {
            let cfg = if segments {
                calm_on_segments(seed, 3, 16)
            } else {
                let mut cfg = calm_config(seed, 3);
                cfg.store = LogStore::Batches;
                cfg
            };
            directory_in_doubt(cfg)
        });
        assert!(
            doubted.iter().any(|&d| d),
            "no failed sync left a name in doubt in {} seeds on {}",
            doubted.len(),
            if segments { "segments" } else { "batches" }
        );
    }
}

/// Reseals byte 4092..4096 of a format-4 superblock file and writes the mutated
/// bytes durably to both `superblock` and `superblock.1`, removing any mark.
fn plant_superblock(world: &ClusterWorld, replica: usize, mut mutate: impl FnMut(&mut [u8])) {
    let meta = world.disk(replica).dir(CLUSTER_META_DIR);
    if meta.exists(zr_wal::SUPERBLOCK_MARK_NAME).unwrap() {
        meta.remove(zr_wal::SUPERBLOCK_MARK_NAME).unwrap();
    }
    for name in [zr_wal::SUPERBLOCK_NAME, zr_wal::SUPERBLOCK_TWIN_NAME] {
        let mut bytes = world
            .disk(replica)
            .read_file(CLUSTER_META_DIR, name)
            .expect("superblock file exists");
        mutate(&mut bytes);
        let crc = zr_base::crc::crc32c_append(zr_base::crc::crc32c(&bytes[..4092]), &bytes[4096..]);
        bytes[4092..4096].copy_from_slice(&crc.to_le_bytes());
        let mut f = meta.open(name).unwrap();
        f.write_at(0, &bytes).unwrap();
        f.sync().unwrap();
    }
    meta.sync().unwrap();
}

/// Advances a `releasing` group of three until replica `b` has released at
/// least one batch (`base > 0`) and dropped the first segment file when
/// running on segments, so an untrusted start still begins above position 1.
fn released_backup(seed: u64) -> (ClusterWorld, usize) {
    let mut world = releasing(seed, 3, 0);
    let p = world.primary().expect("settled group has a primary");
    let b = (p + 1) % 3;
    let on_segments = world.config().store.shape().is_some();
    for _ in 0..8 {
        commit_writes(&mut world, p, 32);
        settle(&mut world);
        let end = world.now() + 5_000 * MS;
        while world.replica(b).is_none_or(|r| r.base().0 == 0) {
            assert!(world.now() < end, "backup {b} never released its log");
            world.advance(10 * MS);
        }
        if !on_segments {
            return (world, b);
        }
        let seg1 = zr_store::segments::segment_file(1);
        let wait = world.now() + 200 * MS;
        while world.now() < wait && world.disk(b).dir(CLUSTER_LOG_DIR).exists(&seg1).unwrap() {
            world.advance(10 * MS);
        }
        if !world.disk(b).dir(CLUSTER_LOG_DIR).exists(&seg1).unwrap() {
            return (world, b);
        }
    }
    panic!("backup {b} never removed its first segment after releasing");
}

#[test]
fn no_older_vote_and_superblock_kept_stay_quiet_after_a_lost_disk_and_crash_before_any_write() {
    let mut world = started(calm_config(89_201, 3));
    let p = world.primary().expect("settled group has a primary");
    let b = (p + 1) % 3;
    commit_writes(&mut world, p, 4);
    settle(&mut world);
    world.lose_disk(b);
    world.restart(b);
    // Crash immediately before any superblock write completes on the new disk.
    world.crash(b);
    world.restart(b);
    settle(&mut world);
    rules_kept(&mut world);
}

#[test]
fn no_older_vote_and_superblock_kept_stay_quiet_after_an_untrusted_start_and_marked_write() {
    let (mut world, b) = released_backup(89_202);
    world.crash(b);
    assert!(world.corrupt_superblock(b, 0, 20, 0x01));
    assert!(world.corrupt_superblock(b, 1, 20, 0x01));
    world.isolate(b, true);
    world.restart(b);
    let end = world.now() + 200 * MS;
    while world
        .disk(b)
        .read_file(CLUSTER_META_DIR, zr_wal::SUPERBLOCK_NAME)
        .is_none_or(|bytes| bytes[29] & 1 == 0)
        || world.superblock_in_flight(b).is_some()
    {
        assert!(
            world.now() < end,
            "backup {b} did not answer a marked write"
        );
        world.advance(MS);
    }
    world.crash(b);
    world.restart(b);
    world.isolate(b, false);
    settle(&mut world);
    rules_kept(&mut world);
}

#[test]
fn no_older_vote_and_superblock_kept_stay_quiet_when_a_marked_superblock_is_relied_on() {
    let mut world = releasing(89_203, 3, 0);
    let p = world.primary().expect("settled group has a primary");
    let b = (p + 1) % 3;
    commit_writes(&mut world, p, 80);
    released_past(&mut world, usize::MAX, Lsn(16));
    // Wipe the disk so no damage at rest is recorded, advance the peers past
    // the snapshot, then let `b` install the snapshot and answer its
    // recovering superblock write.
    world.lose_disk(b);
    let q = world.primary().unwrap_or(p);
    commit_writes(&mut world, q, 10);
    world.restart(b);
    let end = world.now() + 10_000 * MS;
    while world.counters(b).installed == 0 {
        assert!(
            world.now() < end,
            "backup {b} never installed a snapshot: {:?}",
            world.counters(b)
        );
        world.advance(100_000);
    }
    world.isolate(b, true);
    let end = world.now() + 200 * MS;
    while world
        .disk(b)
        .read_file(CLUSTER_META_DIR, zr_wal::SUPERBLOCK_NAME)
        .is_none_or(|bytes| bytes.len() < 30 || bytes[29] & 1 == 0)
        || world.superblock_in_flight(b).is_some()
    {
        assert!(
            world.now() < end,
            "backup {b} never answered its recovering superblock write after snapshot install"
        );
        world.advance(100_000);
    }
    world.crash(b);
    world.restart(b);
    world.isolate(b, false);
    settle(&mut world);
    rules_kept(&mut world);
}

#[test]
fn the_rule_on_votes_fires_when_a_start_takes_an_older_state_than_was_relied_on() {
    // Older log view and older voted view.
    for field in ["view", "voted_view"] {
        let mut world = started(calm_config(89_210, 3));
        let p = world.primary().expect("settled group has a primary");
        commit_writes(&mut world, p, 4);
        // Move past view 1 so view - 1 and voted_view - 1 stay non-negative.
        world.crash(p);
        world.restart(p);
        settle(&mut world);
        let p = world.primary().expect("settled group has a primary");
        let b = (p + 1) % 3;
        let view = world.replica(b).unwrap().view();
        assert!(view >= 2, "{field}: expected view >= 2, got {view}");
        world.crash(b);
        let offset = if field == "view" { 32 } else { 40 };
        plant_superblock(&world, b, |bytes| {
            let cur = u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
            assert!(cur > 0, "{field}: expected non-zero field on disk");
            bytes[offset..offset + 8].copy_from_slice(&(cur - 1).to_le_bytes());
        });
        world.restart(b);
        let Err(failure) = world.check() else {
            panic!("{field}: NoOlderVote did not fire");
        };
        assert!(
            failure.breaks(ClusterRule::NoOlderVote),
            "{field}: expected NoOlderVote, got {failure}"
        );
    }

    // Unmarked copy at the same generation after a recovering write was answered.
    let (mut world, b) = released_backup(89_211);
    world.crash(b);
    assert!(world.corrupt_superblock(b, 0, 20, 0x01));
    assert!(world.corrupt_superblock(b, 1, 20, 0x01));
    world.isolate(b, true);
    world.restart(b);
    let end = world.now() + 200 * MS;
    while world
        .disk(b)
        .read_file(CLUSTER_META_DIR, zr_wal::SUPERBLOCK_NAME)
        .is_none_or(|bytes| bytes[29] & 1 == 0)
        || world.superblock_in_flight(b).is_some()
    {
        assert!(
            world.now() < end,
            "backup {b} did not answer a marked write"
        );
        world.advance(MS);
    }
    world.crash(b);
    plant_superblock(&world, b, |bytes| {
        assert_eq!(bytes[29] & 1, 1, "expected marked copy before clearing");
        bytes[29] &= !1;
    });
    world.restart(b);
    let failure = world
        .check()
        .expect_err("unmarked: NoOlderVote did not fire");
    assert!(
        failure.breaks(ClusterRule::NoOlderVote),
        "unmarked: expected NoOlderVote, got {failure}"
    );
}

#[test]
fn a_replica_on_segments_that_lost_its_disk_rejoins_and_settles() {
    let mut cfg = calm_on_segments(89_301, 3, 16);
    cfg.snapshot_every = 16;
    cfg.tune = |c| {
        c.snapshot_chunk = 128;
        c.snapshot_window = 2;
        c.release_step = 4;
        c.max_batches = 1 << 14;
    };
    let mut world = started(cfg);
    let p = world.primary().expect("settled group has a primary");
    commit_writes(&mut world, p, 40);
    let before = settle(&mut world);
    let lost = (p + 1) % 3;
    world.lose_disk(lost);
    assert!(world.batch_files(lost).is_empty());
    world.restart_after(lost, 20 * MS);
    let q = world.primary().unwrap_or(p);
    commit_writes(&mut world, q, 10);
    let after = settle(&mut world);
    assert!(after.len() >= before.len());
    rules_kept(&mut world);
}

#[test]
fn a_replica_on_segments_repairs_a_middle_gap_and_chain_break_preserving_later_batches() {
    for chain_break in [false, true] {
        let seed = if chain_break { 89_305 } else { 89_302 };
        let mut cfg = calm_on_segments(seed, 3, 16);
        cfg.tune = |c| c.commit_every = 1;
        let Some(shape) = cfg.store.shape() else {
            unreachable!()
        };
        let mut world = started(cfg);
        let p = world.primary().expect("settled group has a primary");
        commit_writes(&mut world, p, 8);
        let before = settle(&mut world);
        let b = (p + 1) % 3;
        let files = world.batch_files(b);
        assert!(files.len() >= 6, "expected >= 6 batches, got {files:?}");
        let mid_first = files[2];
        let mid_last = files[3] - 1;
        let prev_hash = world
            .replica(b)
            .unwrap()
            .hash_at(Lsn(mid_first - 1))
            .unwrap();
        world.crash(b);
        {
            let disk = world.disk(b);
            let (mut store, _, _) = zr_store::segments::SegmentStore::boot(
                disk.dir(CLUSTER_LOG_DIR),
                disk.dir(CLUSTER_META_DIR),
                shape,
            )
            .unwrap();
            assert_eq!(
                store.run(zr_cluster::DiskOp::Remove {
                    first: mid_first,
                    last: mid_last,
                }),
                zr_cluster::DiskDone::Done
            );
            if chain_break {
                let mut recs = zr_core::Records::new();
                for _ in mid_first..=mid_last {
                    recs.push(b"forked");
                }
                let mut raw = Vec::new();
                zr_wal::batch::encode_batch(&mut raw, Lsn(mid_first), 1, prev_hash, &recs);
                assert_eq!(
                    store.run(zr_cluster::DiskOp::Append {
                        first: mid_first,
                        frame: raw.into(),
                    }),
                    zr_cluster::DiskDone::Done
                );
            }
        }
        world.restart(b);
        assert_eq!(settle(&mut world), before, "chain_break={chain_break}");
        assert_eq!(world.counters(b).anomalies, 0, "chain_break={chain_break}");
        assert_eq!(world.counters(b).truncated, 0, "chain_break={chain_break}");
        let park_left: Vec<String> = world
            .disk(b)
            .dir(CLUSTER_LOG_DIR)
            .subdir("park")
            .unwrap()
            .list()
            .unwrap()
            .into_iter()
            .filter(|n| n.ends_with(".frame") || n.ends_with(".part"))
            .collect();
        assert!(
            park_left.is_empty(),
            "chain_break={chain_break}: park should drain: {park_left:?}"
        );
        // Ignore TrustedLog (we injected an uncounted middle-log fault directly).
        if let Err(failure) = world.check() {
            assert!(
                failure.breaks(ClusterRule::TrustedLog),
                "chain_break={chain_break}: unexpected failure: {failure}"
            );
        }
    }
}

#[test]
fn a_replica_on_segments_with_an_untrusted_superblock_and_lost_first_segment_header_recovers() {
    for with_release in [false, true] {
        let mut cfg = calm_on_segments(if with_release { 89_304 } else { 89_303 }, 3, 16);
        if with_release {
            cfg.snapshot_every = 8;
            cfg.tune = |c| {
                c.release_step = 4;
                c.max_batches = 1 << 14;
            };
        }
        let mut world = started(cfg);
        let p = world.primary().expect("settled group has a primary");
        commit_writes(&mut world, p, if with_release { 28 } else { 10 });
        if with_release {
            released_past(&mut world, usize::MAX, Lsn(8));
        }
        let before = settle(&mut world);
        let b = (p + 1) % 3;
        world.crash(b);
        assert!(world.corrupt_superblock(b, 0, 20, 0x01));
        assert!(world.corrupt_superblock(b, 1, 20, 0x01));
        let mut segs: Vec<String> = world
            .disk(b)
            .dir(CLUSTER_LOG_DIR)
            .list()
            .unwrap()
            .into_iter()
            .filter(|n| n.ends_with(".rseg"))
            .collect();
        segs.sort();
        assert!(!segs.is_empty());
        // Corrupt the first segment's header unit (unit 0).
        assert!(world.disk(b).corrupt(CLUSTER_LOG_DIR, &segs[0], 16, 0x01));
        world.restart(b);
        let after = settle(&mut world);
        assert_eq!(after.last(), before.last());
        assert_eq!(world.counters(b).anomalies, 0);
        rules_kept(&mut world);
    }
}
