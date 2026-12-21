//! The replicated cluster serving an application in simulation: every
//! replica runs the engine's member beside its core, with a standby fed by
//! the committed log, and clients follow the primary across failovers. Every
//! run is held to the rules of `ClusterRule`, the engine's among them:
//! nothing is released before it is durable on a majority of the disks,
//! nothing acknowledged is lost, nothing is decided twice, every request is
//! answered once, an engine that steps down leaves nothing waiting, a
//! subscriber that resumes on the next primary misses nothing and gets
//! nothing twice, and every copy of the partition is what the settled log
//! gives.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each chaos scenario runs and
//! `ZR_SIM_STEPS` how many steps each takes. `ZR_SIM_SEED` runs one seed
//! alone.

mod common;

use common::{each, one_seed, soak_seeds, soak_steps, total};
use zero_rs_sim::{
    ClusterConfig, ClusterFailure, ClusterPlan, ClusterReport, ClusterRule, ClusterWorld,
    NetFaults, Rule, ServedCounts, run_served,
};
use zr_cluster::QueryMode;
use zr_core::{Lsn, Nanos};
use zr_io::Faults;

const MS: Nanos = 1_000_000;
/// How long a group may take to settle in a scenario written by hand.
const SETTLE: Nanos = 30_000 * MS;

/// The seeds of each chaos scenario unless `ZR_SIM_SEEDS` says otherwise.
/// A group of five meets a step-down with requests in hand, which it must
/// reach, in about one seed in three, and a dozen seeds in a row may miss
/// it; twenty-four meet it, and every other event counted, on both stores.
const SEEDS_OF_THREE: u64 = 16;
const SEEDS_OF_FIVE: u64 = 24;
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
const COUNTS: [&str; 25] = [
    "commands sent",
    "commands accepted",
    "commands rejected",
    "requests refused",
    "commands sent again",
    "duplicates answered",
    "queries answered",
    "items delivered",
    "items caught up",
    "subscriptions resumed elsewhere",
    "engines built",
    "engines built from a snapshot",
    "engines stopped",
    "requests refused at a step-down",
    "snapshots saved",
    "outcomes checked against the log",
    "copies of the partition compared",
    "crashes",
    "partitions",
    "view changes",
    "batches released",
    "snapshots installed",
    "standbys started again from an installed snapshot",
    "disks lost",
    "queries answered under a lease",
];

fn counts(r: &ClusterReport) -> [u64; 25] {
    let s: &ServedCounts = &r.served;
    [
        s.commands,
        s.accepted,
        s.rejected,
        s.refused,
        s.retries,
        s.duplicates,
        s.answers,
        s.items,
        s.caught_up,
        s.resumed,
        s.promotions,
        s.from_snapshot,
        s.step_downs,
        s.refused_at_step_down,
        s.snapshots,
        s.records,
        s.states,
        r.crashes,
        r.partitions,
        r.view_changes,
        r.released,
        r.installed,
        s.restored,
        r.disks_lost,
        r.leased_reads,
    ]
}

/// The group of a seed whose primaries answer queries under their backups'
/// leases, with every clock within the drift the lease allows for: 4.5%
/// each way, at most 1.045/0.955 or 1.094 of one clock to another, where
/// the default lease allows for 100/90.
fn under_leases(seed: u64, replicas: u16) -> ClusterConfig {
    let mut cfg = cfg(seed, replicas);
    cfg.max_drift_ppm = 45_000;
    cfg.tune = |c| c.query_mode = QueryMode::Lease;
    cfg
}

/// Runs the chaos scenario for served groups of `replicas`, set up by
/// `group`, says what it met over all its seeds, and checks that it met
/// every kind of event, and queries under a lease exactly when the group
/// uses leases.
fn chaos(replicas: u16, base: u64, seeds: u64, group: fn(u64, u16) -> ClusterConfig) {
    let plan = ClusterPlan {
        steps: soak_steps(STEPS),
        ..ClusterPlan::default()
    };
    let seeds = soak_seeds(base, seeds);
    let count = seeds.len();
    let mode = group(base, replicas).replica(0).query_mode;
    let runs = each(seeds, |seed| {
        counts(&held(run_served(group(seed, replicas), &plan)))
    });
    let sum = total(&runs);
    let met: Vec<String> = COUNTS
        .iter()
        .zip(sum)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    eprintln!(
        "served cluster of {replicas} ({mode:?}): {count} seeds of {} steps, every rule kept; {}",
        plan.steps,
        met.join(", ")
    );
    if one_seed() {
        return;
    }
    for (name, n) in COUNTS.iter().zip(sum) {
        if name.contains("under a lease") {
            assert_eq!(n > 0, mode == QueryMode::Lease, "{name}: {n}");
            continue;
        }
        assert!(n > 0, "the chaos met no {name}");
    }
}

#[test]
fn a_served_cluster_of_three_keeps_the_engine_rules_across_failovers() {
    chaos(3, 13_000_000, SEEDS_OF_THREE, cfg);
}

#[test]
fn a_served_cluster_of_five_keeps_the_engine_rules_across_failovers() {
    chaos(5, 15_000_000, SEEDS_OF_FIVE, cfg);
}

#[test]
fn a_served_cluster_of_three_querying_under_leases_keeps_the_engine_rules_across_failovers() {
    chaos(3, 33_000_000, SEEDS_OF_THREE, under_leases);
}

#[test]
fn a_served_cluster_of_five_querying_under_leases_keeps_the_engine_rules_across_failovers() {
    chaos(5, 35_000_000, SEEDS_OF_FIVE, under_leases);
}

#[test]
fn a_served_cluster_run_repeats_exactly_from_its_seed() {
    let plan = ClusterPlan {
        steps: 500,
        ..ClusterPlan::default()
    };
    for replicas in [3, 5] {
        let a = held(run_served(cfg(77, replicas), &plan));
        let b = held(run_served(cfg(77, replicas), &plan));
        assert_eq!(a, b, "two runs of one seed differ");
        let c = held(run_served(cfg(78, replicas), &plan));
        assert_ne!(a.digest, c.digest, "two seeds ran alike");
    }
}

/// A served group on a network that loses nothing, settled.
fn calm(seed: u64, replicas: u16) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults::none();
    let mut world = ClusterWorld::served(cfg);
    if let Err(v) = world.settle(SETTLE) {
        panic!(
            "seed {seed}: a new group did not settle: {v}\n{}",
            world.tail(60)
        );
    }
    world
}

/// Settles the group, answers what is still open, settles it again and
/// checks every rule.
#[track_caller]
fn finish(world: &mut ClusterWorld) -> ClusterReport {
    let seed = world.config().seed;
    if let Err(v) = world.settle(SETTLE) {
        panic!(
            "seed {seed}: the group did not settle: {v}\n{}",
            world.tail(60)
        );
    }
    world.answer_all();
    if let Err(v) = world.settle(SETTLE) {
        panic!(
            "seed {seed}: the group did not settle: {v}\n{}",
            world.tail(60)
        );
    }
    held(world.check())
}

#[test]
fn a_served_cluster_refuses_what_its_cut_off_primary_held_and_serves_it_on_the_next() {
    let mut sum = ServedCounts::default();
    for seed in 1..=4 {
        let mut world = calm(seed, 3);
        world.drive(&ClusterPlan::calm(400));
        let old = world
            .primary()
            .unwrap_or_else(|| panic!("seed {seed}: no primary\n{}", world.tail(60)));
        // Cut off, the primary holds what it took and cannot commit it, and
        // the others elect another; clients give up on it and follow the
        // refusals of the others to the new primary.
        world.isolate(old, true);
        world.drive(&ClusterPlan::calm(800));
        assert!(
            world.primary().is_some_and(|p| p != old),
            "seed {seed}: the others elected no primary\n{}",
            world.tail(60)
        );
        // Back in touch, it learns of the new view and steps down, refusing
        // what it held.
        world.heal_links();
        world.drive(&ClusterPlan::calm(400));
        let r = finish(&mut world);
        let s = r.served;
        sum.promotions += s.promotions;
        sum.step_downs += s.step_downs;
        sum.refused_at_step_down += s.refused_at_step_down;
        sum.retries += s.retries;
        sum.duplicates += s.duplicates;
        sum.resumed += s.resumed;
        sum.items += s.items;
        sum.answers += s.answers;
        sum.states += s.states;
    }
    assert!(sum.promotions >= 8, "{sum:?}");
    assert!(sum.step_downs >= 4, "{sum:?}");
    assert!(sum.refused_at_step_down > 0, "{sum:?}");
    assert!(sum.retries > 0, "{sum:?}");
    assert!(sum.resumed > 0, "{sum:?}");
    assert!(sum.items > 0, "{sum:?}");
    assert!(sum.answers > 0, "{sum:?}");
    assert!(sum.states > 0, "{sum:?}");
}

#[test]
fn a_served_cluster_whose_engines_release_before_the_group_commits_breaks_early() {
    let mut world = calm(5, 3);
    // Every replica starts again with engines that release what they
    // decide at once, before the group has it on a majority of the disks.
    world.relax();
    world.crash_all();
    let _ = world.settle(SETTLE);
    world.drive(&ClusterPlan::calm(600));
    let _ = world.settle(SETTLE);
    world.answer_all();
    let _ = world.settle(SETTLE);
    match world.check() {
        Ok(report) => panic!("the checks saw nothing wrong: {report:?}"),
        Err(failure) => assert!(
            failure.breaks(ClusterRule::Engine(Rule::Early)),
            "{failure}"
        ),
    }
}

#[test]
fn a_served_cluster_replica_that_lost_its_disk_rejoins_with_its_standby_started_from_a_snapshot() {
    for replicas in [3u16, 5] {
        let seed = 30 + u64::from(replicas);
        let mut cfg = ClusterConfig::new(seed, replicas);
        cfg.net = NetFaults::none();
        cfg.snapshot_every = 16;
        let mut world = ClusterWorld::served(cfg);
        world.drive(&ClusterPlan::calm(600));
        let p = world
            .primary()
            .unwrap_or_else(|| panic!("seed {seed}: no primary\n{}", world.tail(60)));
        let lost = (p + 1) % replicas as usize;
        // Every replica has released some of its log.
        let end = world.now() + 2_000 * MS;
        while (0..replicas as usize).any(|i| world.replica(i).is_none_or(|r| r.base() == Lsn(0))) {
            assert!(
                world.now() < end,
                "seed {seed}: no release\n{}",
                world.tail(60)
            );
            world.drive(&ClusterPlan::calm(20));
        }
        world.lose_disk(lost);
        world.restart_after(lost, 20 * MS);
        world.drive(&ClusterPlan::calm(600));
        let r = finish(&mut world);
        assert!(
            world.counters(lost).installed >= 1,
            "{:?}",
            world.counters(lost)
        );
        assert!(world.replica(lost).is_some_and(|r| r.base() > Lsn(0)));
        assert_eq!(r.disks_lost, 1);
        assert!(r.served.restored >= 1, "{:?}", r.served);
    }
}

#[test]
fn a_served_cluster_refuses_raw_writes_and_reads() {
    let mut world = calm(9, 3);
    let p = world.primary().unwrap_or(0);
    assert!(world.write(p).is_err());
    assert!(world.read(p).is_err());
}

#[test]
fn a_served_cluster_under_relaxed_never_resumes_past_a_record_not_had() {
    let plan = ClusterPlan {
        steps: 1200,
        ..ClusterPlan::default()
    };
    let mut total_verified = 0u64;
    let mut total_lags = 0u64;
    for seed in 51_000..51_012 {
        let mut world = ClusterWorld::served(cfg(seed, 3));
        world.relax();
        world.crash_all();
        let _ = world.settle(SETTLE);
        world.drive(&plan);
        world
            .settle(SETTLE)
            .unwrap_or_else(|v| panic!("seed {seed}: group did not settle: {v}"));
        world.answer_all();
        world
            .settle(SETTLE)
            .unwrap_or_else(|v| panic!("seed {seed}: group did not settle: {v}"));
        let (verified, lags) = world
            .check_relaxed_resumes()
            .unwrap_or_else(|e| panic!("seed {seed}: {e}\n{}", world.tail(80)));
        total_verified += verified;
        total_lags += lags;
    }
    assert!(
        total_verified > 0,
        "expected exact mark resumes across relaxed failovers (lags={total_lags})"
    );
}

#[test]
fn a_served_cluster_catches_early_promote_reply_mismatch() {
    let mut world = calm(239_001, 3);
    world.drive(&ClusterPlan::calm(300));
    let old = world
        .primary()
        .unwrap_or_else(|| panic!("no primary\n{}", world.tail(60)));
    world.set_plant_early_promote_decision(true);
    world.isolate(old, true);
    world.drive(&ClusterPlan::calm(600));
    world.heal_links();
    world.drive(&ClusterPlan::calm(300));
    let _ = world.settle(SETTLE);
    world.answer_all();
    let _ = world.settle(SETTLE);
    match world.check() {
        Ok(report) => panic!("planted early-promote decision went undetected: {report:?}"),
        Err(failure) => assert!(
            failure
                .violations
                .iter()
                .any(|v| v.rule == ClusterRule::Engine(Rule::Answers)
                    && v.detail.contains("reply")),
            "expected Engine(Answers) reply mismatch, got: {failure}"
        ),
    }
}
