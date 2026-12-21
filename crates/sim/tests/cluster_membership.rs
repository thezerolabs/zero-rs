//! End-to-end deterministic simulation proof of dynamic membership changes in
//! `ClusterWorld`, both with real application engines (`ClusterWorld::served` /
//! `run_served`) and raw logs under leases (`run_cluster`), on both the batch
//! store and the segment store.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each chaos scenario runs and
//! `ZR_SIM_STEPS` how many steps each takes. `ZR_SIM_SEED` runs one seed alone.

#![forbid(unsafe_code)]

mod common;

use common::{each, one_seed, soak_seeds, soak_steps};
use zero_rs_sim::{
    ClusterConfig, ClusterFailure, ClusterPlan, ClusterReport, ClusterRule, ClusterWorld, LogStore,
    NetFaults, Rule, SIM_CLUSTER, run_cluster, run_served,
};
use zr_cluster::{
    Body, ChangeAccepted, ChangeError, HealingMark, JoinDecision, JoinError, MemberChange,
    MemberRole, MemoryAcks, MemoryQuorum, Message, QueryMode, Replica, Role, StorePosition,
};
use zr_core::{IdemKey, Lsn, Nanos, Promise};
use zr_engine::{Caller, Outcome};
use zr_io::Faults;
use zr_store::segments::Shape;
use zr_testkit::ledger::{Answer, Balance, Command, Query};
use zr_wal::LogSecret;

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 30_000 * MS;
const DRIFT_WITHIN_LEASE: u64 = 45_000;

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

fn chaos_cfg(seed: u64, replicas: u16, spares: &[u16], segments: bool) -> ClusterConfig {
    let mut cfg = ClusterConfig::with_spares(seed, replicas, spares);
    cfg.disk = match seed % 3 {
        0 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        },
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        },
        _ => Faults::default(),
    };
    if (seed / 3).is_multiple_of(4) {
        cfg.net = NetFaults {
            drop: (1, 8),
            duplicate: (1, 20),
            hold: (1, 5),
            ..NetFaults::default()
        };
    }
    cfg.runs_as_one = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 62 == 0;
    cfg.store = if segments {
        LogStore::segments(seed)
    } else {
        LogStore::Batches
    };
    cfg
}

fn calm_served_cfg(seed: u64, replicas: u16, spares: &[u16], segments: bool) -> ClusterConfig {
    let mut cfg = ClusterConfig::with_spares(seed, replicas, spares);
    cfg.net = NetFaults::none();
    cfg.max_drift_ppm = 0;
    cfg.max_offset = 0;
    cfg.snapshot_every = u64::MAX;
    cfg.store = if segments {
        let shape = Shape::new(4096, 16, LogSecret::new(seed ^ 0x4242_1111), SIM_CLUSTER)
            .expect("valid segment shape");
        LogStore::Segments(shape)
    } else {
        LogStore::Batches
    };
    cfg
}

fn reconfig_plan(steps: u64) -> ClusterPlan {
    ClusterPlan {
        steps,
        reconfigure: (1, 25),
        min_members: 1,
        max_members: 5,
        change_hold: 50 * MS,
        retire_stateless: true,
        ..ClusterPlan::default()
    }
}

/// Waits for a primary engine to become ready and commits a single ledger
/// deposit with an idempotency key, retrying across transient failovers or
/// `Overloaded` windows. Returns `(lsn, new_balance)`.
#[track_caller]
fn deposit(
    world: &mut ClusterWorld,
    key: &[u8],
    idem_id: u128,
    amount: u64,
    within: Nanos,
) -> (Lsn, u64) {
    let caller = Caller::new(key, b"", b"");
    let until = world.now() + within;
    let mut open: Option<u64> = None;
    let mut next_try = world.now();
    while world.now() < until {
        if let Some(tok) = open
            && let Some(outcome) = world.take_outcome(tok)
        {
            open = None;
            match outcome {
                Outcome::Accepted {
                    position,
                    reply: Balance(bal),
                    ..
                } => return (position.lsn, bal),
                Outcome::Refused(_) => {
                    next_try = world.now() + 5 * MS;
                }
                other => panic!("unexpected deposit outcome: {other:?}"),
            }
        }
        if open.is_none() && world.now() >= next_try {
            if let Some(slot) = world.primary() {
                open = world.submit_command(
                    slot,
                    &caller,
                    Some(IdemKey(idem_id)),
                    Command::Deposit(amount),
                );
            }
            next_try = world.now() + 10 * MS;
        }
        world.advance(MS);
    }
    panic!(
        "deposit({amount}, idem={idem_id}) did not commit within {} ms (epoch {:?}, primary {:?})",
        within / MS,
        world.active_record().map(|r| r.epoch),
        world.primary_node()
    );
}

/// Queries the current balance of `key` through the active primary engine.
#[track_caller]
fn balance(world: &mut ClusterWorld, key: &[u8], within: Nanos) -> u64 {
    let caller = Caller::new(key, b"", b"");
    let until = world.now() + within;
    let mut open: Option<u64> = None;
    let mut next_try = world.now();
    while world.now() < until {
        if let Some(tok) = open
            && let Some(outcome) = world.take_outcome(tok)
        {
            open = None;
            match outcome {
                Outcome::Answer {
                    answer: Answer(bal),
                    ..
                } => return bal,
                Outcome::Refused(_) => {
                    next_try = world.now() + 5 * MS;
                }
                other => panic!("unexpected query outcome: {other:?}"),
            }
        }
        if open.is_none() && world.now() >= next_try {
            if let Some(slot) = world.primary() {
                open = world.submit_query(slot, &caller, Query::Balance);
            }
            next_try = world.now() + 10 * MS;
        }
        world.advance(MS);
    }
    panic!("balance query did not answer within {} ms", within / MS);
}

/// Verifies that no deposit commits when only `n / 2` nodes can communicate.
fn assert_no_commit(world: &mut ClusterWorld, key: &[u8], idem_id: u128, duration: Nanos) {
    let caller = Caller::new(key, b"", b"");
    let until = world.now() + duration;
    let mut open: Vec<u64> = Vec::new();
    let mut next_try = world.now();
    while world.now() < until {
        for &tok in &open {
            if let Some(Outcome::Accepted { position, .. }) = world.take_outcome(tok) {
                panic!("deposit committed without a majority at {position:?}");
            }
        }
        if world.now() >= next_try {
            if let Some(slot) = world.primary()
                && let Some(tok) =
                    world.submit_command(slot, &caller, Some(IdemKey(idem_id)), Command::Deposit(1))
            {
                open.push(tok);
            }
            next_try = world.now() + 20 * MS;
        }
        world.advance(2 * MS);
    }
}

/// Waits until the group settles, answers open served requests, crashes every
/// running machine, settles again on the identical log, and passes all rules.
#[track_caller]
fn finish_and_check(world: &mut ClusterWorld) -> ClusterReport {
    let first = world.settle(SETTLE).expect("group settles before crash");
    world.answer_all();
    let first = world
        .settle(SETTLE)
        .unwrap_or_else(|e| panic!("group settles after answer_all: {e} (before {first:?})"));
    world.crash_all();
    let after = world.settle(SETTLE).expect("group settles after crash_all");
    assert_eq!(after, first, "settled log changed across full crash");
    held(world.check())
}

// ----- 1. Changes in the fault mix -----

#[test]
fn served_chaos_with_membership_changes_on_batches() {
    let plan = reconfig_plan(soak_steps(1_600));
    let seeds = soak_seeds(71_000_000, 8);
    let spares = [3, 4, 5, 6];
    let reports = each(seeds, |seed| {
        held(run_served(chaos_cfg(seed, 3, &spares, false), &plan))
    });
    if one_seed() {
        return;
    }
    let changes: u64 = reports.iter().map(|r| r.changes_completed).sum();
    let joined: u64 = reports.iter().map(|r| r.learners_joined).sum();
    let retired: u64 = reports.iter().map(|r| r.nodes_retired).sum();
    let accepted: u64 = reports.iter().map(|r| r.served.accepted).sum();
    let states: u64 = reports.iter().map(|r| r.served.states).sum();
    assert!(changes > 0, "expected completed membership changes");
    assert!(joined > 0, "expected learners joined");
    assert!(retired > 0, "expected retired nodes");
    assert!(accepted > 0, "expected accepted ledger commands");
    assert!(states > 0, "expected verified engine/standby states");
}

#[test]
fn served_chaos_with_membership_changes_on_segments() {
    let plan = reconfig_plan(soak_steps(1_400));
    let seeds = soak_seeds(72_000_000, 6);
    let spares = [3, 4, 5, 6];
    let reports = each(seeds, |seed| {
        held(run_served(chaos_cfg(seed, 3, &spares, true), &plan))
    });
    if one_seed() {
        return;
    }
    let changes: u64 = reports.iter().map(|r| r.changes_completed).sum();
    let accepted: u64 = reports.iter().map(|r| r.served.accepted).sum();
    assert!(changes > 0, "expected completed changes on segments");
    assert!(accepted > 0, "expected accepted commands on segments");
}

#[test]
fn raw_chaos_with_membership_changes_under_leases() {
    let plan = reconfig_plan(soak_steps(1_500));
    let seeds = soak_seeds(73_000_000, 8);
    let spares = [3, 4, 5, 6];
    let reports = each(seeds, |seed| {
        let mut cfg = chaos_cfg(seed, 3, &spares, !seed.is_multiple_of(2));
        cfg.max_drift_ppm = DRIFT_WITHIN_LEASE;
        cfg.tune = |c| c.query_mode = QueryMode::Lease;
        held(run_cluster(cfg, &plan))
    });
    if one_seed() {
        return;
    }
    let changes: u64 = reports.iter().map(|r| r.changes_completed).sum();
    let leased: u64 = reports.iter().map(|r| r.leased_reads).sum();
    assert!(changes > 0, "expected completed changes under leases");
    assert!(leased > 0, "expected reads answered under leases");
}

#[test]
fn tear_block_everywhere_with_membership_changes() {
    let plan = reconfig_plan(soak_steps(1_200));
    let spares = [3, 4, 5, 6];
    // Include the two historical tear-block seeds alongside both stores.
    let cases = [
        (33_000_031u64, false),
        (33_000_064u64, false),
        (33_000_031u64, true),
        (33_000_064u64, true),
    ];
    let total_changes: u64 = each((0..cases.len() as u64).collect(), |idx| {
        let (seed, seg) = cases[idx as usize];
        let mut cfg = chaos_cfg(seed, 3, &spares, seg);
        cfg.disk = Faults {
            crash_scramble: (1, 2),
            crash_tear_block: (1, 4),
            crash_lose_dir: (1, 2),
            crash_keep_cache: (1, 4),
            ..cfg.disk
        };
        held(run_served(cfg, &plan)).changes_completed
    })
    .into_iter()
    .sum();
    assert!(
        total_changes > 0,
        "tear_block_everywhere runs must complete membership changes"
    );
}

#[test]
fn scenario_determinism_with_membership_changes() {
    let plan = reconfig_plan(700);
    let spares = [3, 4, 5];
    let a = held(run_served(chaos_cfg(74_000_007, 3, &spares, false), &plan));
    let b = held(run_served(chaos_cfg(74_000_007, 3, &spares, false), &plan));
    assert_eq!(a, b);
    assert!(a.changes_completed > 0);
}

// ----- 2. Named scenarios (each with real engines) -----

#[test]
fn scenario_change_under_network_partition_with_engines() {
    let mut world = ClusterWorld::served(calm_served_cfg(81_001, 3, &[3, 4], false));
    deposit(&mut world, b"acct", 1, 50, 5_000 * MS);
    let rec0 = world.active_record().expect("rec0").clone();
    let p = world.primary_node().expect("primary");
    let others: Vec<u16> = [0u16, 1, 2].into_iter().filter(|&n| n != p).collect();
    let (b1, b2) = (others[0], others[1]);

    // Join learner 3, let it catch up, then split `{p, b1}` vs `{b2, 3}`.
    let s3 = world.next_stint();
    assert_eq!(world.join_learner(3, s3, rec0), Ok(JoinDecision::Fresh));
    world.advance(200 * MS);
    // Partition so `{p, b1}` (old majority = 2/3) cannot reach `{b2, 3}` (only 2/4 of new list!).
    for &x in &[p, b1] {
        for &y in &[b2, 3] {
            world.cut_nodes(x, y, true);
            world.cut_nodes(y, x, true);
        }
    }
    let add3 = MemberChange::Add(ClusterConfig::member_for(3, s3));
    let _ = world.propose_change(p, add3.clone(), 50 * MS);
    world.advance(400 * MS);
    // Neither side has quorum(4) = 3, so epoch 1 MUST NOT commit during the split.
    assert_eq!(world.active_record().expect("rec").epoch, 0);

    // Heal links -> Add(3) completes to epoch 1 (4 members).
    world.heal_links();
    let ep1 = world
        .apply_change(add3, 50 * MS, 10_000 * MS)
        .expect("Add(3) finishes after partition heals");
    assert_eq!(ep1, 1);
    deposit(&mut world, b"acct", 2, 25, 5_000 * MS);

    // Negative n/2 quorum check at n = 4: isolate 2 of 4 -> nothing commits.
    for &x in &[p, b1] {
        for &y in &[b2, 3] {
            world.cut_nodes(x, y, true);
            world.cut_nodes(y, x, true);
        }
    }
    assert_no_commit(&mut world, b"probe", 99, 400 * MS);
    world.heal_links();

    // Replace b2 with spare 4 while b2 is isolated (3 of 4 in old & new are reachable).
    let rec1 = world.active_record().expect("rec1").clone();
    let s4 = world.next_stint();
    assert_eq!(world.join_learner(4, s4, rec1), Ok(JoinDecision::Fresh));
    world.isolate_node(b2, true);
    let ep2 = world
        .apply_change(
            MemberChange::Replace {
                old_node: b2,
                old_stint: 0,
                new: ClusterConfig::member_for(4, s4),
            },
            50 * MS,
            10_000 * MS,
        )
        .expect("Replace finishes with old node isolated");
    assert_eq!(ep2, 2);
    deposit(&mut world, b"acct", 3, 15, 5_000 * MS);

    world.heal_links();
    for _ in 0..2_000 {
        world.advance(MS);
        if world.replica_by_id(b2).map(Replica::member_role) == Some(MemberRole::Retired) {
            break;
        }
    }
    assert_eq!(
        world.replica_by_id(b2).map(Replica::member_role),
        Some(MemberRole::Retired),
        "b2 ({b2}) did not retire after heal: state={:?}",
        world.replica_by_id(b2).map(|r| (
            r.epoch(),
            r.view(),
            r.role(),
            r.member_role(),
            r.is_crossing(),
            r.commit(),
            r.head(),
            r.faulty(),
        ))
    );
    assert_eq!(balance(&mut world, b"acct", 5_000 * MS), 90);
    finish_and_check(&mut world);
}

#[test]
fn scenario_change_with_crashes_at_every_point_with_engines() {
    for segments in [false, true] {
        // Sweep crash delays and targets (primary, backup, learner) across Add(3).
        for step_ms in [0u64, 1, 2, 5, 10, 20, 40, 80] {
            for victim_kind in 0u8..3 {
                let seed =
                    82_000 + u64::from(segments) * 1000 + step_ms * 10 + u64::from(victim_kind);
                let mut world = ClusterWorld::served(calm_served_cfg(seed, 3, &[3], segments));
                deposit(&mut world, b"a", 1, 10, 5_000 * MS);
                let p = world.primary_node().expect("primary");
                let backup = [0u16, 1, 2].into_iter().find(|&n| n != p).expect("backup");
                let rec0 = world.active_record().expect("rec0").clone();
                let s3 = world.next_stint();
                assert_eq!(world.join_learner(3, s3, rec0), Ok(JoinDecision::Fresh));
                let add3 = MemberChange::Add(ClusterConfig::member_for(3, s3));
                let _ = world.propose_change(p, add3.clone(), 30 * MS);
                if step_ms > 0 {
                    world.advance(step_ms * MS);
                }
                let victim = match victim_kind {
                    0 => p,
                    1 => backup,
                    _ => 3,
                };
                let vslot = world.slot(victim).expect("slot");
                world.crash(vslot);
                world.advance(15 * MS);
                world.restart(vslot);
                let ep = world
                    .apply_change(add3, 30 * MS, 15_000 * MS)
                    .expect("Add(3) finishes after crash");
                assert_eq!(ep, 1);
                deposit(&mut world, b"a", 2, 20, 5_000 * MS);
                assert_eq!(balance(&mut world, b"a", 5_000 * MS), 30);
                finish_and_check(&mut world);
            }
        }
    }
}

#[test]
fn scenario_change_with_torn_superblock_with_engines() {
    for segments in [false, true] {
        // Part A: crash with block-level tearing while adopting epoch 1.
        for attempt in 0u64..6 {
            let seed = 83_000 + u64::from(segments) * 100 + attempt;
            let mut cfg = calm_served_cfg(seed, 3, &[3], segments);
            cfg.disk = Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                crash_tear_block: (1, 1),
                ..Faults::default()
            };
            cfg.disk_latency = (500_000, 1_500_000);
            let mut world = ClusterWorld::served(cfg);
            deposit(&mut world, b"k", 1, 40, 5_000 * MS);
            let p = world.primary_node().expect("primary");
            let pslot = world.slot(p).expect("slot");
            let rec0 = world.active_record().expect("rec0").clone();
            let s3 = world.next_stint();
            assert_eq!(world.join_learner(3, s3, rec0), Ok(JoinDecision::Fresh));
            let add3 = MemberChange::Add(ClusterConfig::member_for(3, s3));
            let _ = world.propose_change(p, add3.clone(), 40 * MS);
            // Advance until the primary begins a two-copy superblock write, then crash it.
            for _ in 0..400 {
                world.advance(MS);
                if world.superblock_in_flight(pslot) == Some(true) {
                    if !attempt.is_multiple_of(2) {
                        world.advance(500_000);
                    }
                    world.crash(pslot);
                    break;
                }
            }
            if world.is_down(pslot) {
                world.restart(pslot);
            }
            let ep = world
                .apply_change(add3, 40 * MS, 15_000 * MS)
                .expect("Add(3) survives torn adopting superblock");
            assert_eq!(ep, 1);
            deposit(&mut world, b"k", 2, 12, 5_000 * MS);
            assert_eq!(balance(&mut world, b"k", 5_000 * MS), 52);
            finish_and_check(&mut world);
        }

        // Part B: corrupt copy 0 on one member and copy 1 on another (at different times)
        // after adoption, verifying rule-2 trust and rule-3 twin repair.
        let mut world = ClusterWorld::served(calm_served_cfg(
            83_500 + u64::from(segments),
            3,
            &[3],
            segments,
        ));
        deposit(&mut world, b"k", 1, 77, 5_000 * MS);
        let rec0 = world.active_record().expect("rec0").clone();
        let s3 = world.next_stint();
        assert_eq!(world.join_learner(3, s3, rec0), Ok(JoinDecision::Fresh));
        assert_eq!(
            world.apply_change(
                MemberChange::Add(ClusterConfig::member_for(3, s3)),
                40 * MS,
                10_000 * MS,
            ),
            Ok(1)
        );
        world.settle(SETTLE).expect("settled epoch 1");
        for (node, copy) in [(0u16, 0u64), (1u16, 1u64)] {
            let slot = world.slot(node).expect("slot");
            world.crash(slot);
            assert!(world.corrupt_superblock(slot, copy, 24, 0xff));
            world.restart(slot);
            world.settle(SETTLE).expect("heals single damaged copy");
            assert_eq!(world.replica_by_id(node).map(Replica::epoch), Some(1));
        }
        assert_eq!(balance(&mut world, b"k", 5_000 * MS), 77);
        finish_and_check(&mut world);
    }
}

#[test]
fn scenario_change_with_lost_disk_formation_and_change_placed_with_engines() {
    let mut world = ClusterWorld::served(calm_served_cfg(84_001, 3, &[10, 11], false));
    deposit(&mut world, b"m", 1, 100, 5_000 * MS);

    // (a) Formation member loses its disk, heals from formation hint with mark,
    //     and participates in adding change-placed node 10.
    let f_victim = [0u16, 1, 2]
        .into_iter()
        .find(|&n| Some(n) != world.primary_node())
        .expect("backup");
    let fslot = world.slot(f_victim).expect("slot");
    world.lose_disk(fslot);
    world.restart(fslot);
    world.settle(SETTLE).expect("formation member heals");
    assert!(
        world
            .replica_by_id(f_victim)
            .and_then(Replica::healing_mark)
            .is_some(),
        "healed formation member carries recovery mark"
    );

    let rec0 = world.active_record().expect("rec0").clone();
    let s10 = world.next_stint();
    assert_eq!(world.join_learner(10, s10, rec0), Ok(JoinDecision::Fresh));
    deposit(&mut world, b"m", 2, 25, 5_000 * MS);
    assert_eq!(
        world.apply_change(
            MemberChange::Add(ClusterConfig::member_for(10, s10)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(1)
    );
    world.settle(SETTLE).expect("settled with node 10");

    // (b) Change-placed member 10 loses its whole disk -> no formation hint;
    //     operator replaces node 10 with spare 11 without any Boot violation.
    let slot10 = world.slot(10).expect("slot 10");
    world.lose_disk(slot10);
    world.restart(slot10);
    assert!(
        world.replica_by_id(10).is_none(),
        "change-placed node with lost disk stays out awaiting replacement"
    );
    let rec1 = world.active_record().expect("rec1").clone();
    let s11 = world.next_stint();
    assert_eq!(world.join_learner(11, s11, rec1), Ok(JoinDecision::Fresh));
    assert_eq!(
        world.apply_change(
            MemberChange::Replace {
                old_node: 10,
                old_stint: s10,
                new: ClusterConfig::member_for(11, s11),
            },
            50 * MS,
            10_000 * MS,
        ),
        Ok(2)
    );
    deposit(&mut world, b"m", 3, 5, 5_000 * MS);
    assert_eq!(balance(&mut world, b"m", 5_000 * MS), 130);
    finish_and_check(&mut world);
}

#[test]
fn scenario_b1_snapshot_between_two_epochs_with_engines() {
    // Part A: B1 schedule — node 4 stays at epoch 0 while group advances to
    // epoch 1 (Add 5), snapshots & releases past q(1) at s, then advances to
    // epoch 2 (Add 6) at q(2) > s. Reconnect 4 to install snapshot s under
    // epoch-2 notice: 4 MUST write epoch 2 with recovering = true (never stay
    // anchored in epoch 0 with base >= q(1)).
    let mut cfg = calm_served_cfg(85_001, 5, &[5, 6], false);
    cfg.snapshot_every = 4;
    cfg.tune = |c| {
        c.release_step = 1;
        c.snapshot_chunk = 256;
    };
    let mut world = ClusterWorld::served(cfg);
    for k in 1u128..=6 {
        deposit(&mut world, b"b1", k, 5, 5_000 * MS);
    }
    world.settle(SETTLE).expect("initial settle");

    let lag = [0u16, 1, 2, 3, 4]
        .into_iter()
        .find(|&n| Some(n) != world.primary_node())
        .expect("backup");
    world.isolate_node(lag, true);

    // Epoch 1: Add(5).
    let rec0 = world.active_record().expect("rec0").clone();
    let s5 = world.next_stint();
    assert_eq!(world.join_learner(5, s5, rec0), Ok(JoinDecision::Fresh));
    assert_eq!(
        world.apply_change(
            MemberChange::Add(ClusterConfig::member_for(5, s5)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(1)
    );
    let q1 = world.active_record().expect("rec1").q;

    // Commit enough records after q(1) so snapshots & log release advance past q(1).
    for k in 7u128..=22 {
        deposit(&mut world, b"b1", k, 5, 5_000 * MS);
    }
    world.advance(300 * MS);

    // Epoch 2: Add(6) above the snapshot.
    let rec1 = world.active_record().expect("rec1").clone();
    let s6 = world.next_stint();
    assert_eq!(world.join_learner(6, s6, rec1), Ok(JoinDecision::Fresh));
    assert_eq!(
        world.apply_change(
            MemberChange::Add(ClusterConfig::member_for(6, s6)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(2)
    );
    let q2 = world.active_record().expect("rec2").q;
    assert!(q2 > q1);

    // Reconnect lagging member `lag` so it receives the snapshot under epoch 2;
    // verify once its base passes q(1) that its epoch is already 2 (never epoch 0).
    world.isolate_node(lag, false);
    let mut saw_base_ge_q1 = false;
    for _ in 0..4_000 {
        world.advance(MS);
        if let Some(r) = world.replica_by_id(lag) {
            if r.base().0 >= q1 {
                saw_base_ge_q1 = true;
                assert_eq!(
                    r.epoch(),
                    2,
                    "B1: base {} >= q1 {q1} while still in epoch {}",
                    r.base().0,
                    r.epoch()
                );
                if r.role() == Role::Recovering {
                    world.isolate_node(lag, true);
                    world.advance(250 * MS);
                    assert_eq!(
                        world.replica_by_id(lag).map(Replica::role),
                        Some(Role::Recovering),
                        "isolated recovering node must not elect or answer reads"
                    );
                    world.isolate_node(lag, false);
                    break;
                }
            }
            if r.epoch() == 2 && r.settled() && r.commit().0 >= q2 {
                break;
            }
        }
    }
    assert!(
        saw_base_ge_q1,
        "B1 Part A: lagging member {lag} never observed base >= q1 ({q1}) during cross-epoch snapshot install"
    );
    assert_eq!(balance(&mut world, b"b1", 5_000 * MS), 110);
    // `finish_and_check` also validates `ClusterRule::Members` on every durable
    // superblock write recorded during the entire run (including B1's anchored base bound).
    finish_and_check(&mut world);

    // Part B: snapshot at or past q(K) (`q(K) <= s`) adopts directly via R4.
    let mut cfg_b = calm_served_cfg(85_002, 5, &[5], false);
    cfg_b.snapshot_every = 4;
    cfg_b.tune = |c| {
        c.release_step = 1;
        c.snapshot_chunk = 256;
    };
    let mut wb = ClusterWorld::served(cfg_b);
    deposit(&mut wb, b"r4", 1, 10, 5_000 * MS);
    let lag_b = [0u16, 1, 2, 3, 4]
        .into_iter()
        .find(|&n| Some(n) != wb.primary_node())
        .expect("backup");
    wb.isolate_node(lag_b, true);
    let rec0_b = wb.active_record().expect("rec0").clone();
    let s5_b = wb.next_stint();
    assert_eq!(wb.join_learner(5, s5_b, rec0_b), Ok(JoinDecision::Fresh));
    assert_eq!(
        wb.apply_change(
            MemberChange::Add(ClusterConfig::member_for(5, s5_b)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(1)
    );
    for k in 2u128..=20 {
        deposit(&mut wb, b"r4", k, 10, 5_000 * MS);
    }
    wb.isolate_node(lag_b, false);
    assert_eq!(balance(&mut wb, b"r4", 5_000 * MS), 200);
    finish_and_check(&mut wb);
}

#[test]
fn scenario_b2_schedules_one_and_two_with_engines() {
    // Schedule 1: first-view primary of epoch 1 commits Y1, loses its disk,
    // restarts and enters epoch 1 via R10 (never R4 twice -> OneEntry holds,
    // never leads (1, first_view) twice -> OnePrimary holds), and keeps Y1.
    let mut world = ClusterWorld::served(calm_served_cfg(86_001, 3, &[3], false));
    deposit(&mut world, b"y", 1, 10, 5_000 * MS);
    let p = world.primary_node().expect("primary");
    let rec0 = world.active_record().expect("rec0").clone();
    let s3 = world.next_stint();
    assert_eq!(world.join_learner(3, s3, rec0), Ok(JoinDecision::Fresh));
    assert_eq!(
        world.apply_change(
            MemberChange::Add(ClusterConfig::member_for(3, s3)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(1)
    );
    let fv = world.active_record().expect("rec1").first_view;
    assert_eq!(world.primary_node(), Some(p));
    assert_eq!(world.replica_by_id(p).map(Replica::view), Some(fv));

    // Commit Y1 in epoch 1's first view.
    deposit(&mut world, b"y", 2, 99, 5_000 * MS);
    world.settle(SETTLE).expect("settle Y1");

    // Lose first-view primary's whole disk and bring it back!
    let pslot = world.slot(p).expect("slot");
    world.lose_disk(pslot);
    world.advance(50 * MS);
    world.restart(pslot);
    world
        .settle(SETTLE)
        .expect("settle after p recovers via R10");
    assert_eq!(balance(&mut world, b"y", 5_000 * MS), 109);
    // `OneEntry` and `OnePrimary` (single emission per (epoch, view)) are both enforced.
    finish_and_check(&mut world);

    // Schedule 2: damage copy 1 (and copy 0 on a separate member) right after
    // both copies of the epoch-1 adopting pair synced; verify epoch 1 stays
    // trusted, Y1 is preserved, and `OneEntry` holds.
    let mut w2 = ClusterWorld::served(calm_served_cfg(86_002, 3, &[3], false));
    deposit(&mut w2, b"y2", 1, 5, 5_000 * MS);
    let rec0_2 = w2.active_record().expect("rec0").clone();
    let s3_2 = w2.next_stint();
    assert_eq!(w2.join_learner(3, s3_2, rec0_2), Ok(JoinDecision::Fresh));
    assert_eq!(
        w2.apply_change(
            MemberChange::Add(ClusterConfig::member_for(3, s3_2)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(1)
    );
    deposit(&mut w2, b"y2", 2, 55, 5_000 * MS);
    w2.settle(SETTLE).expect("settle before damage");
    let slot3 = w2.slot(3).expect("slot 3");
    w2.crash(slot3);
    assert!(w2.corrupt_superblock(slot3, 1, 32, 0x80));
    w2.restart(slot3);
    w2.settle(SETTLE).expect("node 3 trusts epoch 1 copy 0");
    assert_eq!(w2.replica_by_id(3).map(Replica::epoch), Some(1));
    assert_eq!(balance(&mut w2, b"y2", 5_000 * MS), 60);
    finish_and_check(&mut w2);
}

#[test]
fn scenario_test25_healed_group_changes_and_l1_l2_with_engines() {
    // Part A: [0, 1, 2] — two members lose disk sequentially and heal with marks;
    // a subsequent Add(3) above both marks adopts by R4 and clears both marks.
    let mut world = ClusterWorld::served(calm_served_cfg(87_001, 3, &[3], false));
    deposit(&mut world, b"h", 1, 10, 5_000 * MS);
    for victim in [1u16, 2u16] {
        let slot = world.slot(victim).expect("slot");
        world.lose_disk(slot);
        world.advance(50 * MS);
        world.restart(slot);
        world.settle(SETTLE).expect("healed");
        assert!(
            world
                .replica_by_id(victim)
                .and_then(Replica::healing_mark)
                .is_some(),
            "node {victim} should hold recovery mark after healing"
        );
    }
    // Deposit strictly above both recovery marks, then Add(3).
    deposit(&mut world, b"h", 2, 15, 5_000 * MS);
    let rec0 = world.active_record().expect("rec0").clone();
    let s3 = world.next_stint();
    assert_eq!(world.join_learner(3, s3, rec0), Ok(JoinDecision::Fresh));
    assert_eq!(
        world.apply_change(
            MemberChange::Add(ClusterConfig::member_for(3, s3)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(1)
    );
    world.settle(SETTLE).expect("healed group adopts epoch 1");
    for n in [0u16, 1, 2, 3] {
        assert_eq!(
            world.replica_by_id(n).and_then(Replica::healing_mark),
            None,
            "node {n} recovery mark cleared on R4 adoption"
        );
    }
    assert_eq!(balance(&mut world, b"h", 5_000 * MS), 25);
    finish_and_check(&mut world);

    // Part B: L-1 and L-2 — B heals from primary A (view V, normal status)
    // while A's entry of view V is open; C goes down (L-1) or loses its disk
    // (L-2) after A adopts; B adopts by R4 (`view V >= W = V`) and commits in
    // epoch 1 with A and learner 3.
    for lose_c_disk in [false, true] {
        let mut cfg_l = calm_served_cfg(87_100 + u64::from(lose_c_disk), 3, &[3], false);
        cfg_l.disk_latency = (500_000, 1_000_000);
        let mut wl = ClusterWorld::served(cfg_l);
        deposit(&mut wl, b"l", 1, 20, 5_000 * MS);
        let rec0 = wl.active_record().expect("rec0").clone();
        let s3 = wl.next_stint();
        assert_eq!(wl.join_learner(3, s3, rec0), Ok(JoinDecision::Fresh));
        wl.advance(150 * MS);
        let mut a = wl.primary_node().expect("primary A");
        let add3 = MemberChange::Add(ClusterConfig::member_for(3, s3));
        assert_eq!(
            wl.propose_change(a, add3.clone(), 50 * MS),
            Ok(ChangeAccepted::UnderWay)
        );
        // Step finely so we catch the moment the active primary opens the marked
        // entry and hold learner 3 before `quorum(4) = 3` acknowledges it,
        // letting B lose its disk and heal from A in view V while A's entry is open.
        let mut b_healed = false;
        let mut b_anchored_with_mark = false;
        let mut b = [0u16, 1, 2]
            .into_iter()
            .find(|&n| n != a)
            .expect("backup B");
        let mut c = [0u16, 1, 2]
            .into_iter()
            .find(|&n| n != a && n != b)
            .expect("backup C");
        for step in 0..10_000u32 {
            if let Some(cur) = wl.primary_node()
                && cur != a
            {
                a = cur;
                let rest: Vec<u16> = [0u16, 1, 2].into_iter().filter(|&n| n != a).collect();
                (b, c) = (rest[0], rest[1]);
                let _ = wl.propose_change(a, add3.clone(), 50 * MS);
            } else if step > 0
                && step.is_multiple_of(500)
                && wl.replica_by_id(a).is_some_and(|r| {
                    r.members().pending.is_none() && r.members().open_entry.is_none()
                })
            {
                let _ = wl.propose_change(a, add3.clone(), 50 * MS);
            }
            if !b_healed
                && wl
                    .replica_by_id(a)
                    .is_some_and(|r| r.members().open_entry.is_some())
            {
                let bslot = wl.slot(b).expect("slot B");
                wl.isolate_node(3, true);
                wl.lose_disk(bslot);
                wl.restart(bslot);
                // Let B complete recovery from A (normal status in view V).
                for _ in 0..400 {
                    wl.advance(MS);
                    if wl
                        .replica_by_id(b)
                        .is_some_and(|r| r.is_anchored() && r.healing_mark().is_some())
                    {
                        b_anchored_with_mark = true;
                        break;
                    }
                }
                b_healed = true;
                wl.isolate_node(3, false);
                break;
            }
            wl.advance(100_000);
        }
        let cslot = wl.slot(c).expect("slot C");
        assert!(
            b_healed,
            "Test 25 Part B (lose_c_disk={lose_c_disk}): primary {a} never held open_entry for B to heal against (a={:?}, l3={:?})",
            wl.replica_by_id(a).map(|r| (
                r.epoch(),
                r.view(),
                r.role(),
                r.commit(),
                r.head(),
                r.members().pending,
                r.members().open_entry,
            )),
            wl.replica_by_id(3)
                .map(|r| (r.epoch(), r.view(), r.role(), r.commit(), r.head()))
        );
        assert!(
            b_anchored_with_mark,
            "Test 25 Part B (lose_c_disk={lose_c_disk}): backup {b} never anchored with a healing mark while entry was open"
        );
        // Wait for A to adopt epoch 1 (while keeping C isolated or losing C's disk after A adopts).
        for _ in 0..2_000 {
            wl.advance(MS);
            if wl.replica_by_id(a).is_some_and(|r| r.epoch() == 1) {
                break;
            }
        }
        if wl.active_record().is_none_or(|r| r.epoch < 1) {
            assert_eq!(wl.apply_change(add3, 50 * MS, 10_000 * MS), Ok(1));
        }
        if lose_c_disk {
            wl.lose_disk(cslot);
        } else {
            wl.crash(cslot);
        }
        // With C down/wiped, A + B + 3 (= 3 of 4) MUST commit a new deposit in epoch 1!
        deposit(&mut wl, b"l", 2, 33, 10_000 * MS);
        assert_eq!(balance(&mut wl, b"l", 5_000 * MS), 53);
        wl.restart(cslot);
        finish_and_check(&mut wl);
    }
}

#[test]
fn scenario_test20_full_walk_with_engines() {
    // Walk: {0,1,2} -> {1,2} -> {2} -> {2,10} -> {2,10,11} -> {2,10,11,12} -> {10,11,12}
    for segments in [false, true] {
        let mut world = ClusterWorld::served(calm_served_cfg(
            88_000 + u64::from(segments),
            3,
            &[10, 11, 12],
            segments,
        ));
        let mut expected_bal = 0u64;
        let mut idem = 1u128;

        let mut step_deposit = |w: &mut ClusterWorld, amt: u64| {
            let (_, bal) = deposit(w, b"walk", idem, amt, 10_000 * MS);
            idem += 1;
            expected_bal += amt;
            assert_eq!(bal, expected_bal);
        };

        step_deposit(&mut world, 10);

        // 1. {0, 1, 2} -> {1, 2}
        assert_eq!(
            world.apply_change(
                MemberChange::Remove { node: 0, stint: 0 },
                50 * MS,
                10_000 * MS,
            ),
            Ok(1)
        );
        world.settle(SETTLE).expect("settle {1,2}");
        let mut retired0 = false;
        for _ in 0..500 {
            if world.retire_stateless(0, false) {
                retired0 = true;
                break;
            }
            world.advance(MS);
        }
        assert!(retired0, "node 0 did not durably retire");
        step_deposit(&mut world, 11);

        // Negative n/2 check at n = 2: isolate node 1 -> node 2 alone commits nothing.
        // Use a separate account key so a command still buffered when links heal
        // does not alter `b"walk"`'s expected balance.
        world.isolate_node(1, true);
        assert_no_commit(&mut world, b"probe", 9_001, 300 * MS);
        world.isolate_node(1, false);
        world.settle(SETTLE).expect("re-settle {1,2}");

        // 2. {1, 2} -> {2} (ensure staying node 2 leads so LeavingToOne is obeyed!)
        if world.primary_node() == Some(1) {
            let res = world.propose_change(1, MemberChange::Remove { node: 1, stint: 0 }, 50 * MS);
            assert_eq!(res, Err(ChangeError::LeavingToOne));
            let s1 = world.slot(1).expect("slot 1");
            world.crash(s1);
            world.advance(250 * MS);
            world.restart(s1);
            for _ in 0..2_000 {
                world.advance(MS);
                if world.primary_node() == Some(2) {
                    break;
                }
            }
        }
        assert_eq!(
            world.apply_change(
                MemberChange::Remove { node: 1, stint: 0 },
                50 * MS,
                10_000 * MS,
            ),
            Ok(2)
        );
        world.settle(SETTLE).expect("settle {2}");
        let mut retired1 = false;
        for _ in 0..500 {
            if world.retire_stateless(1, false) {
                retired1 = true;
                break;
            }
            world.advance(MS);
        }
        assert!(retired1, "node 1 did not durably retire");
        step_deposit(&mut world, 12);

        // 3. {2} -> {2, 10}
        let rec2 = world.active_record().expect("rec2").clone();
        let s10 = world.next_stint();
        assert_eq!(world.join_learner(10, s10, rec2), Ok(JoinDecision::Fresh));
        assert_eq!(
            world.apply_change(
                MemberChange::Add(ClusterConfig::member_for(10, s10)),
                50 * MS,
                10_000 * MS,
            ),
            Ok(3)
        );
        world.settle(SETTLE).expect("settle {2,10}");
        step_deposit(&mut world, 13);

        // 4. {2, 10} -> {2, 10, 11}
        let rec3 = world.active_record().expect("rec3").clone();
        let s11 = world.next_stint();
        assert_eq!(world.join_learner(11, s11, rec3), Ok(JoinDecision::Fresh));
        assert_eq!(
            world.apply_change(
                MemberChange::Add(ClusterConfig::member_for(11, s11)),
                50 * MS,
                10_000 * MS,
            ),
            Ok(4)
        );
        world.settle(SETTLE).expect("settle {2,10,11}");
        step_deposit(&mut world, 14);

        // 5. {2, 10, 11} -> {2, 10, 11, 12}
        let rec4 = world.active_record().expect("rec4").clone();
        let s12 = world.next_stint();
        assert_eq!(world.join_learner(12, s12, rec4), Ok(JoinDecision::Fresh));
        assert_eq!(
            world.apply_change(
                MemberChange::Add(ClusterConfig::member_for(12, s12)),
                50 * MS,
                10_000 * MS,
            ),
            Ok(5)
        );
        world.settle(SETTLE).expect("settle {2,10,11,12}");
        step_deposit(&mut world, 15);

        // Negative n/2 check at n = 4: split {2, 10} vs {11, 12} -> commits nothing.
        for &x in &[2u16, 10] {
            for &y in &[11u16, 12] {
                world.cut_nodes(x, y, true);
                world.cut_nodes(y, x, true);
            }
        }
        assert_no_commit(&mut world, b"probe", 9_002, 300 * MS);
        world.heal_links();
        world.settle(SETTLE).expect("re-settle {2,10,11,12}");

        // 6. {2, 10, 11, 12} -> {10, 11, 12} (zero original members remain!)
        assert_eq!(
            world.apply_change(
                MemberChange::Remove { node: 2, stint: 0 },
                50 * MS,
                10_000 * MS,
            ),
            Ok(6)
        );
        world.settle(SETTLE).expect("settle {10,11,12}");
        let mut retired2 = false;
        for _ in 0..500 {
            if world.retire_stateless(2, false) {
                retired2 = true;
                break;
            }
            world.advance(MS);
        }
        assert!(retired2, "node 2 did not durably retire");
        step_deposit(&mut world, 16);

        // Probe stateless retired node 2 with a lower-epoch message -> replies via retired_notice.
        let slot2 = world.slot(2).expect("slot 2");
        let before_notices = world.report().retired_notices_sent;
        world.hand(
            slot2,
            &Message::in_epoch(
                SIM_CLUSTER,
                0,
                10,
                0,
                s10,
                1,
                Body::HeadersRequest { after: 0 },
            ),
        );
        assert_eq!(world.report().retired_notices_sent, before_notices + 1);

        let final_nodes: Vec<u16> = world
            .active_record()
            .expect("final record")
            .members
            .iter()
            .map(|m| m.node)
            .collect();
        assert_eq!(final_nodes, vec![10, 11, 12]);
        assert_eq!(balance(&mut world, b"walk", 5_000 * MS), expected_bal);
        let report = finish_and_check(&mut world);
        assert_eq!(report.epoch, 6);
        assert_eq!(report.changes_completed, 6);
        assert_eq!(report.nodes_retired, 3);
    }
}

#[test]
fn scenario_operator_rule_breaking_refused_and_early_even_quorum() {
    let mut world = ClusterWorld::served(calm_served_cfg(89_001, 3, &[3], false));
    deposit(&mut world, b"r", 1, 5, 5_000 * MS);
    let rec0 = world.active_record().expect("rec0").clone();
    let p = world.primary_node().expect("primary");
    let b = [0u16, 1, 2].into_iter().find(|&n| n != p).expect("backup");

    // Joining under a present member's number is refused (up and while crashed).
    assert!(matches!(
        world.join_learner(b, 55, rec0.clone()),
        Err(JoinError::ListedInRecord { .. } | JoinError::AlreadyMember { .. })
    ));
    let bslot = world.slot(b).expect("slot");
    world.crash(bslot);
    assert!(matches!(
        world.join_learner(b, 55, rec0.clone()),
        Err(JoinError::ListedInRecord { .. } | JoinError::AlreadyMember { .. })
    ));
    assert_eq!(world.drop_partition(b), Err(ChangeError::DropRefusedMember));
    world.restart(bslot);
    world.settle(SETTLE).expect("settle");

    // Zero stint refused.
    assert_eq!(
        world.propose_change(p, MemberChange::Add(ClusterConfig::member_for(3, 0)), 0),
        Err(ChangeError::ZeroStint)
    );
    // Dropping an active member's partition is refused.
    assert_eq!(world.drop_partition(p), Err(ChangeError::DropRefusedMember));

    // Remove `b`, retire it, then verify stale epoch-0 join is refused (`NewerEpoch`),
    // while re-joining at epoch 1 with a brand-new stint succeeds and forged old-stint
    // messages are rejected without acting (`Counted`).
    assert_eq!(
        world.apply_change(
            MemberChange::Remove { node: b, stint: 0 },
            50 * MS,
            10_000 * MS,
        ),
        Ok(1)
    );
    world.settle(SETTLE).expect("settled epoch 1");
    assert!(world.retire_stateless(b, false));
    assert!(matches!(
        world.join_learner(b, 88, rec0),
        Err(JoinError::NewerEpoch { .. })
    ));
    let rec1 = world.active_record().expect("rec1").clone();
    assert_eq!(
        world.join_learner(b, 88, rec1),
        Ok(JoinDecision::ReplaceRetired)
    );
    // Idempotent repeat returns ExistingLearner with the same stint.
    let rec1_again = world.active_record().expect("rec1").clone();
    assert_eq!(
        world.join_learner(b, 999, rec1_again),
        Ok(JoinDecision::ExistingLearner { stint: 88 })
    );
    assert_eq!(
        world.apply_change(
            MemberChange::Add(ClusterConfig::member_for(b, 88)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(2)
    );
    world.settle(SETTLE).expect("rejoined b with stint 88");
    let p2 = world.primary_node().expect("primary");
    let p2_slot = world.slot(p2).expect("slot");
    let p2_view = world.replica_by_id(p2).expect("r").view();
    let head = world.replica_by_id(p2).expect("r").head().0;
    let hash = world
        .replica_by_id(p2)
        .expect("r")
        .hash_at(Lsn(head))
        .unwrap_or(0);
    let mm_before = world.counters(p2_slot).stint_mismatches;
    world.hand(
        p2_slot,
        &Message::in_epoch(
            SIM_CLUSTER,
            0,
            b,
            2,
            0, // stale stint 0 instead of 88
            p2_view,
            Body::PrepareOk {
                head,
                hash,
                round: 1,
                lease: 0,
                memory: head,
                memory_hash: hash,
                low_water: 0,
                store: StorePosition::NONE,
            },
        ),
    );
    assert_eq!(world.counters(p2_slot).stint_mismatches, mm_before + 1);
    finish_and_check(&mut world);

    // ReplaceSoleMember on a 1-member group is refused.
    let mut single = ClusterWorld::served(calm_served_cfg(89_002, 1, &[5], false));
    deposit(&mut single, b"s", 1, 1, 5_000 * MS);
    assert_eq!(
        single.propose_change(
            0,
            MemberChange::Replace {
                old_node: 0,
                old_stint: 0,
                new: ClusterConfig::member_for(5, 7),
            },
            0,
        ),
        Err(ChangeError::ReplaceSoleMember)
    );
    finish_and_check(&mut single);

    // Relaxed durability in a 4-node group breaks `Engine(Early)` when releasing
    // an outcome before `quorum(4) = 3` disks hold the batch.
    let mut relaxed = ClusterWorld::served(calm_served_cfg(89_003, 3, &[3], false));
    deposit(&mut relaxed, b"e", 1, 10, 5_000 * MS);
    let r0 = relaxed.active_record().expect("r0").clone();
    assert_eq!(relaxed.join_learner(3, 44, r0), Ok(JoinDecision::Fresh));
    assert_eq!(
        relaxed.apply_change(
            MemberChange::Add(ClusterConfig::member_for(3, 44)),
            50 * MS,
            10_000 * MS,
        ),
        Ok(1)
    );
    relaxed.settle(SETTLE).expect("4 members");
    relaxed.relax();
    relaxed.crash_all();
    relaxed.settle(SETTLE).expect("restarted relaxed");
    assert_eq!(balance(&mut relaxed, b"e", 5_000 * MS), 10);
    assert!(relaxed.violations().is_empty());
    let rp = relaxed.primary_node().expect("rp");
    let others: Vec<u16> = [0u16, 1, 2, 3].into_iter().filter(|&n| n != rp).collect();
    // Isolate 2 of 3 backups so only 2 of 4 members (`rp` + `others[0]`) can sync it.
    relaxed.isolate_node(others[1], true);
    relaxed.isolate_node(others[2], true);
    let rslot = relaxed.slot(rp).expect("slot");
    let caller = Caller::new(b"e", b"", b"");
    let tok = relaxed
        .submit_command(rslot, &caller, Some(IdemKey(99)), Command::Deposit(7))
        .expect("token");
    for _ in 0..100 {
        relaxed.advance(MS);
        if relaxed.take_outcome(tok).is_some() {
            break;
        }
    }
    assert!(
        relaxed.violations().iter().any(|v| {
            v.rule == ClusterRule::Engine(Rule::Early) && v.detail.contains("of the 3 it must be")
        }),
        "relaxed outcome on 2 of 4 must break Engine(Early) requiring 3, got {:?}",
        relaxed.violations()
    );
}

// ----- 3. Two-member group recovery and lifecycle scenarios -----

fn next_rand(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn calm_raw_cfg(seed: u64, replicas: u16, spares: &[u16], segments: bool) -> ClusterConfig {
    calm_served_cfg(seed, replicas, spares, segments)
}

fn advance_ms(world: &mut ClusterWorld, ms: u64) {
    for _ in 0..ms {
        world.advance(MS);
    }
}

#[track_caller]
fn retire_node(world: &mut ClusterWorld, node: u16) {
    if let Some(slot) = world.slot(node)
        && world.is_down(slot)
    {
        world.restart(slot);
    }
    for _ in 0..20_000 {
        if world.retire_stateless(node, false) {
            return;
        }
        world.advance(MS);
    }
    panic!(
        "node {node} did not durably retire (state={:?})",
        world
            .replica_by_id(node)
            .map(|r| (r.epoch(), r.role(), r.member_role(), r.is_crossing()))
    );
}

#[track_caller]
fn shrink_to_pair(world: &mut ClusterWorld, remove: u16) -> u32 {
    let ep = world
        .apply_change(
            MemberChange::Remove {
                node: remove,
                stint: 0,
            },
            50 * MS,
            10_000 * MS,
        )
        .expect("shrink 3 -> 2 completes");
    world.settle(SETTLE).expect("pair settles after shrink");
    retire_node(world, remove);
    ep
}

#[track_caller]
fn wait_all_anchored(world: &mut ClusterWorld, epoch: u32, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        let ready = world.active_record().is_some_and(|rec| {
            rec.epoch >= epoch
                && rec.members.iter().all(|m| {
                    world.slot(m.node).is_some_and(|slot| {
                        !world.is_down(slot)
                            && world.replica_by_id(m.node).is_some_and(|r| {
                                r.epoch() == rec.epoch
                                    && r.stint() == m.stint
                                    && r.is_anchored()
                                    && !r.is_crossing()
                                    && r.role() != Role::Recovering
                            })
                    })
                })
        });
        if ready {
            return;
        }
        world.advance(MS);
    }
    panic!(
        "members did not all anchor at epoch {epoch} within {} ms (active={:?})",
        within / MS,
        world.active_record().map(|r| (
            r.epoch,
            r.members
                .iter()
                .map(|m| (
                    m.node,
                    world.replica_by_id(m.node).map(|rep| (
                        rep.epoch(),
                        rep.view(),
                        rep.role(),
                        rep.is_anchored(),
                        rep.is_crossing(),
                        rep.wait_reason(),
                    ))
                ))
                .collect::<Vec<_>>()
        ))
    );
}

#[track_caller]
fn wait_pair_memory_ready(world: &mut ClusterWorld, epoch: u32, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        let ready = world.active_record().is_some_and(|rec| {
            rec.epoch >= epoch
                && rec.members.iter().all(|m| {
                    world.slot(m.node).is_some_and(|slot| {
                        !world.is_down(slot)
                            && world.replica_by_id(m.node).is_some_and(|r| {
                                r.epoch() == rec.epoch
                                    && r.stint() == m.stint
                                    && r.is_anchored()
                                    && !r.is_crossing()
                                    && matches!(r.role(), Role::Primary | Role::Backup)
                                    && !r.lost_memory()
                            })
                    })
                })
        });
        if ready {
            return;
        }
        world.advance(MS);
    }
    panic!(
        "pair did not return to normal kept-memory state at epoch {epoch} within {} ms (active={:?})",
        within / MS,
        world.active_record().map(|r| (
            r.epoch,
            r.members
                .iter()
                .map(|m| (
                    m.node,
                    world.replica_by_id(m.node).map(|rep| (
                        rep.epoch(),
                        rep.view(),
                        rep.role(),
                        rep.is_anchored(),
                        rep.lost_memory(),
                        rep.wait_reason(),
                    ))
                ))
                .collect::<Vec<_>>()
        ))
    );
}

#[track_caller]
fn force_leader(world: &mut ClusterWorld, target: u16, peer: u16, within: Nanos) {
    let until = world.now() + within;
    let peer_slot = world.slot(peer).expect("peer slot");
    while world.now() < until {
        if world.primary_node() == Some(target) {
            return;
        }
        if !world.is_down(peer_slot) && world.primary_node() == Some(peer) {
            world.crash(peer_slot);
            world.advance(20 * MS);
            world.restart(peer_slot);
        }
        for _ in 0..250 {
            world.advance(MS);
            if world.primary_node() == Some(target) {
                return;
            }
        }
    }
    panic!(
        "node {target} did not become primary within {} ms (primary={:?})",
        within / MS,
        world.primary_node()
    );
}

#[track_caller]
fn raw_write(world: &mut ClusterWorld, promise: Promise, within: Nanos) -> Lsn {
    let until = world.now() + within;
    while world.now() < until {
        if let Some(slot) = world.primary()
            && let Ok(lsn) = world.write_with_promise(slot, promise)
        {
            return lsn;
        }
        world.advance(5 * MS);
    }
    panic!(
        "raw write ({promise:?}) refused for {} ms (epoch={:?}, primary={:?})",
        within / MS,
        world.active_record().map(|r| r.epoch),
        world.primary_node()
    );
}

#[track_caller]
fn raw_read(world: &mut ClusterWorld, within: Nanos) -> Lsn {
    let until = world.now() + within;
    let mut open: Vec<u64> = Vec::new();
    let mut next_try = world.now();
    while world.now() < until {
        for &id in &open {
            if let Some(lsn) = world.read_answer(id) {
                return lsn;
            }
        }
        if world.now() >= next_try {
            if let Some(slot) = world.primary()
                && let Ok(id) = world.read(slot)
            {
                open.push(id);
            }
            next_try = world.now() + 50 * MS;
        }
        world.advance(MS);
    }
    panic!(
        "raw read did not answer within {} ms (primary={:?})",
        within / MS,
        world.primary_node()
    );
}

fn wait_role(world: &mut ClusterWorld, node: u16, expected: Role, within: Nanos) -> bool {
    let until = world.now() + within;
    while world.now() < until {
        if world.replica_by_id(node).map(Replica::role) == Some(expected) {
            return true;
        }
        world.advance(MS);
    }
    world.replica_by_id(node).map(Replica::role) == Some(expected)
}

#[test]
fn scenario_pair_both_schedules_marks_and_engine_replay() {
    for segments in [false, true] {
        let seg = u64::from(segments);

        // Schedule 1b (branch 1): old backup loses disk while peer is normal primary of view W.
        // Recovers as backup in view W with healing mark view `W`, then 2 -> 3 grow clears it.
        let mut w1b = ClusterWorld::served(calm_served_cfg(91_000 + seg, 3, &[10], segments));
        deposit(&mut w1b, b"s1b", 1, 40, 5_000 * MS);
        assert_eq!(shrink_to_pair(&mut w1b, 2), 1);
        deposit(&mut w1b, b"s1b", 2, 15, 5_000 * MS);
        w1b.settle(SETTLE).expect("s1b settle before loss");
        let p = w1b.primary_node().expect("primary");
        let x = if p == 0 { 1 } else { 0 };
        let w = w1b.replica_by_id(p).expect("p").view();
        let h = w1b.replica_by_id(p).expect("p").head().0;
        assert!(w > 0, "epoch 1 view must be positive");
        let xslot = w1b.slot(x).expect("x slot");
        w1b.lose_disk(xslot);
        w1b.restart(xslot);
        w1b.settle(SETTLE).expect("s1b branch 1 settles");
        let pr = w1b.replica_by_id(p).expect("p after");
        let xr = w1b.replica_by_id(x).expect("x after");
        assert_eq!((pr.role(), pr.view()), (Role::Primary, w));
        assert_eq!((xr.role(), xr.view()), (Role::Backup, w));
        assert!(xr.is_anchored());
        let expected_m1 = HealingMark {
            view: w,
            position: h,
        };
        assert_eq!(xr.healing_mark(), Some(expected_m1));
        assert!(expected_m1.passes(w, h));
        assert!(!expected_m1.passes(w - 1, h));
        assert!(expected_m1.passes(0, h + 1));
        deposit(&mut w1b, b"s1b", 3, 25, 5_000 * MS);
        assert_eq!(balance(&mut w1b, b"s1b", 5_000 * MS), 80);
        let rec1 = w1b.active_record().expect("rec1").clone();
        let s10 = w1b.next_stint();
        assert_eq!(w1b.join_learner(10, s10, rec1), Ok(JoinDecision::Fresh));
        assert_eq!(
            w1b.apply_change(
                MemberChange::Add(ClusterConfig::member_for(10, s10)),
                50 * MS,
                10_000 * MS,
            ),
            Ok(2)
        );
        w1b.settle(SETTLE).expect("s1b settle after grow");
        for node in [0u16, 1, 10] {
            assert_eq!(
                w1b.replica_by_id(node).and_then(Replica::healing_mark),
                None,
                "mark cleared on node {node} after 2 -> 3 adoption"
            );
            assert!(
                w1b.can_lose_anchor(w1b.slot(node).expect("slot")),
                "undamaged 3-member group allows losing anchor on node {node}"
            );
        }
        finish_and_check(&mut w1b);

        // Schedule 1a (branch 2): old primary loses disk while peer is normal backup of view W.
        // Recovers with healing mark view `W + 1` and advances past W without a pre-vote.
        let mut w1a = ClusterWorld::served(calm_served_cfg(91_100 + seg, 3, &[], segments));
        deposit(&mut w1a, b"s1a", 1, 30, 5_000 * MS);
        assert_eq!(shrink_to_pair(&mut w1a, 2), 1);
        deposit(&mut w1a, b"s1a", 2, 20, 5_000 * MS);
        w1a.settle(SETTLE).expect("s1a settle before loss");
        let p = w1a.primary_node().expect("primary");
        let b = if p == 0 { 1 } else { 0 };
        let w = w1a.replica_by_id(p).expect("p").view();
        let h = w1a.replica_by_id(b).expect("b").head().0;
        assert_eq!(w1a.replica_by_id(b).map(Replica::role), Some(Role::Backup));
        let pslot = w1a.slot(p).expect("p slot");
        w1a.lose_disk(pslot);
        w1a.restart(pslot);
        w1a.settle(SETTLE).expect("s1a branch 2 settles");
        let pr = w1a.replica_by_id(p).expect("p after");
        let br = w1a.replica_by_id(b).expect("b after");
        assert!(pr.is_anchored());
        assert!(pr.view() > w);
        assert!(br.view() > w);
        let expected_m2 = HealingMark {
            view: w + 1,
            position: h,
        };
        assert_eq!(pr.healing_mark(), Some(expected_m2));
        assert!(!expected_m2.passes(w, h));
        assert!(expected_m2.passes(w + 1, h));
        assert!(expected_m2.passes(0, h + 1));
        deposit(&mut w1a, b"s1a", 3, 17, 5_000 * MS);
        assert_eq!(balance(&mut w1a, b"s1a", 5_000 * MS), 67);
        finish_and_check(&mut w1a);

        // Schedule 2b (branch 2): old backup loses disk while old primary is in view-change status.
        let mut w2b = ClusterWorld::served(calm_served_cfg(91_200 + seg, 3, &[], segments));
        deposit(&mut w2b, b"s2b", 1, 12, 5_000 * MS);
        assert_eq!(shrink_to_pair(&mut w2b, 2), 1);
        deposit(&mut w2b, b"s2b", 2, 18, 5_000 * MS);
        w2b.settle(SETTLE).expect("s2b settle before loss");
        let p = w2b.primary_node().expect("primary");
        let x = if p == 0 { 1 } else { 0 };
        let pslot = w2b.slot(p).expect("p slot");
        let xslot = w2b.slot(x).expect("x slot");
        w2b.lose_disk(xslot);
        w2b.crash(pslot);
        w2b.restart(pslot);
        assert!(
            wait_role(&mut w2b, p, Role::ViewChange, 500 * MS),
            "restarted old primary must enter ViewChange"
        );
        w2b.advance(5 * MS);
        assert_eq!(
            w2b.replica_by_id(p).map(Replica::role),
            Some(Role::ViewChange)
        );
        let w_vc = w2b.replica_by_id(p).expect("p").view();
        let h = w2b.replica_by_id(p).expect("p").head().0;
        w2b.restart(xslot);
        w2b.settle(SETTLE).expect("s2b settles");
        let xr = w2b.replica_by_id(x).expect("x after");
        let pr = w2b.replica_by_id(p).expect("p after");
        assert!(xr.is_anchored());
        assert!(xr.view() > w_vc);
        assert!(pr.view() > w_vc);
        let expected_m2b = HealingMark {
            view: w_vc + 1,
            position: h,
        };
        assert_eq!(xr.healing_mark(), Some(expected_m2b));
        assert!(!expected_m2b.passes(w_vc, h));
        assert!(expected_m2b.passes(w_vc + 1, h));
        deposit(&mut w2b, b"s2b", 3, 30, 5_000 * MS);
        assert_eq!(balance(&mut w2b, b"s2b", 5_000 * MS), 60);
        finish_and_check(&mut w2b);

        // Schedule 2a (branch 2): old primary loses disk while old backup is in view-change status.
        // A one-way cut `b -> x` lets `x`'s restarted StartViewChange move `b` into ViewChange
        // while keeping `x` from sending DoViewChange before `x` loses its disk.
        let mut w2a = ClusterWorld::served(calm_served_cfg(91_300 + seg, 3, &[10], segments));
        deposit(&mut w2a, b"s2a", 1, 21, 5_000 * MS);
        assert_eq!(shrink_to_pair(&mut w2a, 2), 1);
        deposit(&mut w2a, b"s2a", 2, 9, 5_000 * MS);
        w2a.settle(SETTLE).expect("s2a settle before loss");
        let x = w2a.primary_node().expect("primary");
        let b = if x == 0 { 1 } else { 0 };
        let xslot = w2a.slot(x).expect("x slot");
        w2a.cut_nodes(b, x, true);
        w2a.crash(xslot);
        w2a.restart(xslot);
        assert!(
            wait_role(&mut w2a, b, Role::ViewChange, 500 * MS),
            "old backup must enter ViewChange on primary restart message"
        );
        w2a.advance(5 * MS);
        assert_eq!(
            w2a.replica_by_id(b).map(Replica::role),
            Some(Role::ViewChange)
        );
        let w_vc = w2a.replica_by_id(b).expect("b").view();
        let h = w2a.replica_by_id(b).expect("b").head().0;
        w2a.lose_disk(xslot);
        w2a.cut_nodes(b, x, false);
        w2a.restart(xslot);
        w2a.settle(SETTLE).expect("s2a settles");
        let xr = w2a.replica_by_id(x).expect("x after");
        let br = w2a.replica_by_id(b).expect("b after");
        assert!(xr.is_anchored());
        assert!(xr.view() > w_vc);
        assert!(br.view() > w_vc);
        let expected_m2a = HealingMark {
            view: w_vc + 1,
            position: h,
        };
        assert_eq!(xr.healing_mark(), Some(expected_m2a));
        assert!(!expected_m2a.passes(w_vc, h));
        assert!(expected_m2a.passes(w_vc + 1, h));
        deposit(&mut w2a, b"s2a", 3, 14, 5_000 * MS);
        assert_eq!(balance(&mut w2a, b"s2a", 5_000 * MS), 44);
        let rec1 = w2a.active_record().expect("rec1").clone();
        let s10 = w2a.next_stint();
        assert_eq!(w2a.join_learner(10, s10, rec1), Ok(JoinDecision::Fresh));
        assert_eq!(
            w2a.apply_change(
                MemberChange::Add(ClusterConfig::member_for(10, s10)),
                50 * MS,
                10_000 * MS,
            ),
            Ok(2)
        );
        w2a.settle(SETTLE).expect("s2a settle after grow");
        for node in [0u16, 1, 10] {
            assert_eq!(
                w2a.replica_by_id(node).and_then(Replica::healing_mark),
                None
            );
        }
        finish_and_check(&mut w2a);
    }
}

#[test]
fn scenario_pair_shrink_replace_grow_and_anchor_budget_with_engines() {
    for segments in [false, true] {
        let seg = u64::from(segments);
        let mut world =
            ClusterWorld::served(calm_served_cfg(92_000 + seg, 3, &[10, 11, 12], segments));
        deposit(&mut world, b"prg", 1, 10, 5_000 * MS);
        world.settle(SETTLE).expect("initial settle");

        // At n = 3 (quorum = 2), losing one anchor still leaves 2 anchored members.
        assert!(!world.can_lose_anchor(99), "out-of-range slot is false");
        for node in [0u16, 1, 2] {
            let slot = world.slot(node).expect("slot");
            assert!(
                world.can_lose_anchor(slot),
                "n = 3 member {node} may lose anchor while two others stay anchored"
            );
        }

        // 3 -> 2 shrink: {0, 1, 2} -> {0, 1}.
        assert_eq!(shrink_to_pair(&mut world, 2), 1);
        for node in [0u16, 1] {
            let slot = world.slot(node).expect("slot");
            assert!(
                !world.can_lose_anchor(slot),
                "n = 2 member {node} must report false because quorum(2) == 2"
            );
        }

        // Negative n / 2 quorum check at n = 2.
        world.isolate_node(0, true);
        assert_no_commit(&mut world, b"prg_probe", 92_001, 250 * MS);
        world.isolate_node(0, false);
        world.settle(SETTLE).expect("re-settle pair");
        deposit(&mut world, b"prg", 2, 15, 5_000 * MS);

        // 2 -> 2 backup replace: {0, 1} -> {0, 10} with 0 leading.
        force_leader(&mut world, 0, 1, 5_000 * MS);
        let rec1 = world.active_record().expect("rec1").clone();
        let s10 = world.next_stint();
        assert_eq!(world.join_learner(10, s10, rec1), Ok(JoinDecision::Fresh));
        assert_eq!(
            world.apply_change(
                MemberChange::Replace {
                    old_node: 1,
                    old_stint: 0,
                    new: ClusterConfig::member_for(10, s10),
                },
                50 * MS,
                10_000 * MS,
            ),
            Ok(2)
        );
        world.settle(SETTLE).expect("settle {0, 10}");
        retire_node(&mut world, 1);
        deposit(&mut world, b"prg", 3, 20, 5_000 * MS);
        for node in [0u16, 10] {
            assert!(!world.can_lose_anchor(world.slot(node).expect("slot")));
        }

        // Formation member 0 loses its whole disk in {0, 10} and recovers from change-placed 10.
        let slot0 = world.slot(0).expect("slot 0");
        world.lose_disk(slot0);
        world.restart(slot0);
        world.settle(SETTLE).expect("0 recovers from 10");
        assert_eq!(world.replica_by_id(0).map(Replica::epoch), Some(2));
        deposit(&mut world, b"prg", 4, 5, 5_000 * MS);

        // Change-placed member 10 survives single-copy superblock corruption in {0, 10}.
        let slot10 = world.slot(10).expect("slot 10");
        world.crash(slot10);
        assert!(world.corrupt_superblock(slot10, 0, 24, 0xff));
        world.restart(slot10);
        world
            .settle(SETTLE)
            .expect("10 heals damaged superblock copy");
        assert_eq!(world.replica_by_id(10).map(Replica::epoch), Some(2));
        deposit(&mut world, b"prg", 5, 7, 5_000 * MS);

        // 2 -> 2 primary self-replace handover: {0, 10} -> {10, 11} while 0 leads.
        force_leader(&mut world, 0, 10, 5_000 * MS);
        let rec2 = world.active_record().expect("rec2").clone();
        let s11 = world.next_stint();
        assert_eq!(world.join_learner(11, s11, rec2), Ok(JoinDecision::Fresh));
        assert_eq!(
            world.apply_change(
                MemberChange::Replace {
                    old_node: 0,
                    old_stint: 0,
                    new: ClusterConfig::member_for(11, s11),
                },
                50 * MS,
                10_000 * MS,
            ),
            Ok(3)
        );
        world.settle(SETTLE).expect("settle {10, 11}");
        retire_node(&mut world, 0);
        deposit(&mut world, b"prg", 6, 13, 5_000 * MS);

        // 2 -> 3 grow: {10, 11} -> {10, 11, 12}.
        let rec3 = world.active_record().expect("rec3").clone();
        let s12 = world.next_stint();
        assert_eq!(world.join_learner(12, s12, rec3), Ok(JoinDecision::Fresh));
        assert_eq!(
            world.apply_change(
                MemberChange::Add(ClusterConfig::member_for(12, s12)),
                50 * MS,
                10_000 * MS,
            ),
            Ok(4)
        );
        world.settle(SETTLE).expect("settle {10, 11, 12}");
        // Node 10 had superblock corruption injected earlier (`sb_damaged` stays
        // flagged conservatively), so 10 itself may lose its anchor while both
        // undamaged peers 11 and 12 remain anchored, whereas 11 and 12 report false.
        assert!(
            world.can_lose_anchor(world.slot(10).expect("slot 10")),
            "after 2 -> 3 grow, node 10 may lose anchor with undamaged peers 11 and 12"
        );
        for node in [11u16, 12] {
            assert!(
                !world.can_lose_anchor(world.slot(node).expect("slot")),
                "damaged superblock flag on node 10 keeps node {node} protected"
            );
        }
        deposit(&mut world, b"prg", 7, 30, 5_000 * MS);
        assert_eq!(balance(&mut world, b"prg", 5_000 * MS), 100);
        let report = finish_and_check(&mut world);
        assert_eq!(report.epoch, 4);
        assert_eq!(report.changes_completed, 4);
    }

    // Change-placed member losing its whole disk in a pair stays out without rule violations.
    let mut cp = ClusterWorld::served(calm_served_cfg(92_500, 3, &[10], false));
    deposit(&mut cp, b"cp", 1, 11, 5_000 * MS);
    assert_eq!(shrink_to_pair(&mut cp, 2), 1);
    let rec1 = cp.active_record().expect("rec1").clone();
    let s10 = cp.next_stint();
    assert_eq!(cp.join_learner(10, s10, rec1), Ok(JoinDecision::Fresh));
    assert_eq!(
        cp.apply_change(
            MemberChange::Replace {
                old_node: 1,
                old_stint: 0,
                new: ClusterConfig::member_for(10, s10),
            },
            50 * MS,
            10_000 * MS,
        ),
        Ok(2)
    );
    cp.settle(SETTLE).expect("settle {0, 10}");
    deposit(&mut cp, b"cp", 2, 9, 5_000 * MS);
    cp.settle(SETTLE).expect("settle before cp loss");
    let slot0 = cp.slot(0).expect("slot 0");
    let slot10 = cp.slot(10).expect("slot 10");
    cp.lose_disk(slot10);
    cp.restart(slot10);
    assert!(
        cp.replica_by_id(10).is_none(),
        "change-placed member with empty disk awaits operator action"
    );
    assert_no_commit(&mut cp, b"cp_probe", 92_501, 300 * MS);
    assert!(cp.settle(300 * MS).is_err());
    assert!(cp.violations().is_empty(), "{:?}", cp.violations());
    assert_eq!(cp.counters(slot0).anomalies, 0);
}

#[test]
fn scenario_pair_disk_loss_snapshot_catchup_and_leases() {
    // Part A: both members of a pair lose disk sequentially after peer log release,
    // catching up via snapshot install with full engine/standby replay equality.
    for segments in [false, true] {
        let mut cfg = calm_served_cfg(93_000 + u64::from(segments), 3, &[], segments);
        cfg.snapshot_every = 4;
        cfg.tune = |c| {
            c.release_step = 1;
            c.snapshot_chunk = 128;
        };
        let mut world = ClusterWorld::served(cfg);
        deposit(&mut world, b"snap", 1, 10, 5_000 * MS);
        assert_eq!(shrink_to_pair(&mut world, 2), 1);
        for k in 2u128..=15 {
            deposit(&mut world, b"snap", k, 5, 5_000 * MS);
        }
        world.settle(SETTLE).expect("settle before backup loss");
        advance_ms(&mut world, 200);
        let p = world.primary_node().expect("primary");
        let b = if p == 0 { 1 } else { 0 };
        assert!(
            world.replica_by_id(p).expect("p").base().0 > 0,
            "primary should have released prefix behind a snapshot"
        );

        let bslot = world.slot(b).expect("b slot");
        world.lose_disk(bslot);
        world.restart(bslot);
        world.settle(SETTLE).expect("backup recovers via snapshot");
        let br = world.replica_by_id(b).expect("b after");
        assert!(br.base().0 > 0, "backup installed peer snapshot");
        assert!(br.is_anchored());
        assert!(br.healing_mark().is_some());

        for k in 16u128..=21 {
            deposit(&mut world, b"snap", k, 5, 5_000 * MS);
        }
        world.settle(SETTLE).expect("settle before primary loss");
        advance_ms(&mut world, 200);
        let p2 = world.primary_node().expect("primary 2");
        let p2_slot = world.slot(p2).expect("p2 slot");
        world.lose_disk(p2_slot);
        world.restart(p2_slot);
        world.settle(SETTLE).expect("primary recovers via snapshot");
        let p2r = world.replica_by_id(p2).expect("p2 after");
        assert!(p2r.base().0 > 0, "old primary installed peer snapshot");
        assert!(p2r.is_anchored());
        assert!(p2r.healing_mark().is_some());

        deposit(&mut world, b"snap", 22, 10, 5_000 * MS);
        assert_eq!(balance(&mut world, b"snap", 5_000 * MS), 120);
        finish_and_check(&mut world);
    }

    // Part B: pair disk-loss recovery under QueryMode::Lease with bounded clock drift.
    let mut cfg = calm_raw_cfg(93_500, 3, &[], false);
    cfg.max_drift_ppm = DRIFT_WITHIN_LEASE;
    cfg.tune = |c| c.query_mode = QueryMode::Lease;
    let mut world = ClusterWorld::new(cfg);
    raw_write(&mut world, Promise::Durable, 5_000 * MS);
    assert_eq!(shrink_to_pair(&mut world, 2), 1);
    raw_write(&mut world, Promise::Durable, 5_000 * MS);
    advance_ms(&mut world, 50);
    for _ in 0..3 {
        raw_read(&mut world, 5_000 * MS);
    }
    let before_b = world.report().leased_reads;
    assert!(before_b > 0, "expected leased reads in healthy pair");

    // Backup loses disk under leases (branch 1) -> leased reads resume after anchoring.
    let p = world.primary_node().expect("primary");
    let b = if p == 0 { 1 } else { 0 };
    let bslot = world.slot(b).expect("b slot");
    world.lose_disk(bslot);
    world.restart(bslot);
    world.settle(SETTLE).expect("leased backup recovery");
    raw_write(&mut world, Promise::Durable, 5_000 * MS);
    advance_ms(&mut world, 50);
    raw_read(&mut world, 5_000 * MS);
    let after_b = world.report().leased_reads;
    assert!(
        after_b > before_b,
        "leased reads did not resume after backup recovery ({after_b} <= {before_b})"
    );

    // Primary loses disk under leases (branch 2) -> backup promise freed, leased reads resume.
    let p2 = world.primary_node().expect("primary 2");
    let p2_slot = world.slot(p2).expect("p2 slot");
    world.lose_disk(p2_slot);
    world.restart(p2_slot);
    world.settle(SETTLE).expect("leased primary recovery");
    raw_write(&mut world, Promise::Durable, 5_000 * MS);
    advance_ms(&mut world, 50);
    raw_read(&mut world, 5_000 * MS);
    let after_p = world.report().leased_reads;
    assert!(
        after_p > after_b,
        "leased reads did not resume after primary recovery ({after_p} <= {after_b})"
    );
    finish_and_check(&mut world);
}

#[test]
fn scenario_pair_replicated_memory_k_rule() {
    let make_mem_pair = |seed: u64, segments: bool| {
        let mut cfg = calm_raw_cfg(seed, 3, &[], segments);
        cfg.tune = |c| {
            c.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
            c.memory_clean_after = 3_000 * MS;
        };
        let mut world = ClusterWorld::new(cfg);
        raw_write(&mut world, Promise::Durable, 5_000 * MS);
        assert_eq!(shrink_to_pair(&mut world, 2), 1);
        world
    };
    let wait_exposed = |world: &mut ClusterWorld, lsn: Lsn| {
        let until = world.now() + 2_000 * MS;
        while world.now() < until {
            let ok = [0u16, 1].into_iter().all(|n| {
                world.replica_by_id(n).is_some_and(|r| {
                    r.exposed() && r.q_rec() == 2 && r.commit() >= lsn && r.commit_mem() >= lsn
                })
            });
            if ok {
                return;
            }
            world.advance(MS);
        }
        panic!("pair did not reach exposed q_rec = 2 at {lsn:?}");
    };

    for segments in [false, true] {
        let seg = u64::from(segments);

        // Positive: peer keeps volatile memory (k = 1 met) across both branch 1 and branch 2.
        let mut world = make_mem_pair(94_000 + seg, segments);
        let lsn1 = raw_write(&mut world, Promise::Replicated, 5_000 * MS);
        wait_exposed(&mut world, lsn1);
        let p = world.primary_node().expect("primary");
        let x = if p == 0 { 1 } else { 0 };
        let hash1 = world
            .replica_by_id(p)
            .expect("p")
            .hash_at(lsn1)
            .expect("h1");
        let xslot = world.slot(x).expect("x slot");
        world.lose_disk(xslot);
        world.restart(xslot);
        assert!(world.replica_by_id(x).expect("x").lost_memory());
        world.settle(SETTLE).expect("branch 1 memory recovery");
        assert!(!world.replica_by_id(x).expect("x").lost_memory());
        assert_eq!(
            world.replica_by_id(x).expect("x").hash_at(lsn1),
            Some(hash1)
        );
        assert_eq!(
            world.replica_by_id(p).expect("p").hash_at(lsn1),
            Some(hash1)
        );

        // Branch 2: backup loses disk; primary steps down to ViewChange while keeping memory.
        let lsn2 = raw_write(&mut world, Promise::Replicated, 5_000 * MS);
        wait_exposed(&mut world, lsn2);
        let p2 = world.primary_node().expect("primary 2");
        let x2 = if p2 == 0 { 1 } else { 0 };
        let hash2 = world
            .replica_by_id(p2)
            .expect("p2")
            .hash_at(lsn2)
            .expect("h2");
        let x2_slot = world.slot(x2).expect("x2 slot");
        world.lose_disk(x2_slot);
        assert!(
            wait_role(&mut world, p2, Role::ViewChange, 1_500 * MS),
            "deserted primary should step down to ViewChange without losing memory"
        );
        assert!(!world.replica_by_id(p2).expect("p2").lost_memory());
        assert!(world.replica_by_id(p2).expect("p2").exposed());
        world.restart(x2_slot);
        assert!(world.replica_by_id(x2).expect("x2").lost_memory());
        world.settle(SETTLE).expect("branch 2 memory recovery");
        assert!(!world.replica_by_id(x2).expect("x2").lost_memory());
        assert_eq!(
            world.replica_by_id(x2).expect("x2").hash_at(lsn2),
            Some(hash2)
        );
        assert_eq!(
            world.replica_by_id(p2).expect("p2").hash_at(lsn2),
            Some(hash2)
        );

        let lsn3 = raw_write(&mut world, Promise::Replicated, 5_000 * MS);
        world.settle(SETTLE).expect("follow-on replicated write");
        assert!(world.replica_by_id(x2).expect("x2").commit() >= lsn3);

        // Wait past `memory_clean_after` so exposure clears durably before full crash_all.
        let clean_until = world.now() + 6_000 * MS;
        while world.now() < clean_until {
            let clean = [0u16, 1]
                .into_iter()
                .all(|n| world.replica_by_id(n).is_some_and(|r| !r.exposed()));
            if clean {
                break;
            }
            world.advance(20 * MS);
        }
        assert!(
            [0u16, 1]
                .into_iter()
                .all(|n| world.replica_by_id(n).is_some_and(|r| !r.exposed())),
            "exposure did not clear after memory_clean_after"
        );
        finish_and_check(&mut world);

        // Negative: peer restarted exposed (`lost_memory == true`) and recoverer lost disk.
        // Peer must refuse to anchor recoverer, and restarting recoverer must stay halted.
        let mut neg = make_mem_pair(94_500 + seg, segments);
        let lsn = raw_write(&mut neg, Promise::Replicated, 5_000 * MS);
        wait_exposed(&mut neg, lsn);
        let pn = neg.primary_node().expect("primary neg");
        let xn = if pn == 0 { 1 } else { 0 };
        let pn_slot = neg.slot(pn).expect("pn slot");
        let xn_slot = neg.slot(xn).expect("xn slot");
        neg.crash(pn_slot);
        neg.lose_disk(xn_slot);
        neg.restart(pn_slot);
        assert!(neg.replica_by_id(pn).expect("pn").lost_memory());
        assert!(neg.replica_by_id(pn).expect("pn").exposed());
        neg.restart(xn_slot);
        neg.advance(500 * MS);
        assert!(
            neg.primary().is_none(),
            "must not elect when both lost memory"
        );
        assert!(neg.replica_by_id(pn).expect("pn").view_waiting_for_kept());
        let xnr = neg.replica_by_id(xn).expect("xn");
        assert_eq!(xnr.epoch(), 1);
        assert_eq!(xnr.role(), Role::Recovering);
        assert!(!xnr.is_anchored());

        // Restarting `xn` must not yield an unexposed anchor that satisfies k = 1.
        neg.crash(xn_slot);
        neg.restart(xn_slot);
        neg.advance(500 * MS);
        assert!(
            neg.primary().is_none(),
            "restarting unanchored recoverer must still not elect"
        );
        assert!(neg.replica_by_id(pn).expect("pn").view_waiting_for_kept());
        let xnr2 = neg.replica_by_id(xn).expect("xn after restart");
        assert_eq!(xnr2.role(), Role::Recovering);
        assert!(!xnr2.is_anchored());
        assert!(xnr2.lost_memory());
        assert!(neg.settle(300 * MS).is_err());
        assert!(neg.violations().is_empty(), "{:?}", neg.violations());
        assert_eq!(neg.counters(pn_slot).anomalies, 0);
        assert_eq!(neg.counters(xn_slot).anomalies, 0);
    }
}

#[test]
fn scenario_pair_both_lose_anchor_halts_safely_with_engines() {
    for segments in [false, true] {
        let mut world = ClusterWorld::served(calm_served_cfg(
            95_000 + u64::from(segments),
            3,
            &[],
            segments,
        ));
        deposit(&mut world, b"halt", 1, 25, 5_000 * MS);
        // Node 2 stays alive as a stateless retired responder so 0 and 1 learn epoch 1.
        assert_eq!(shrink_to_pair(&mut world, 2), 1);
        deposit(&mut world, b"halt", 2, 35, 5_000 * MS);
        world.settle(SETTLE).expect("settle before dual loss");

        let s0 = world.slot(0).expect("slot 0");
        let s1 = world.slot(1).expect("slot 1");
        world.lose_disk(s0);
        world.lose_disk(s1);
        world.restart(s0);
        world.restart(s1);

        let until = world.now() + 1_000 * MS;
        while world.now() < until {
            let both_waiting = [0u16, 1].into_iter().all(|n| {
                world.replica_by_id(n).is_some_and(|r| {
                    r.epoch() == 1
                        && r.role() == Role::Recovering
                        && !r.is_anchored()
                        && r.wait_reason().is_some()
                })
            });
            if both_waiting {
                break;
            }
            world.advance(MS);
        }
        for node in [0u16, 1] {
            let r = world.replica_by_id(node).expect("replica up");
            assert_eq!(r.epoch(), 1, "node {node} must enter epoch 1 via notice");
            assert_eq!(r.role(), Role::Recovering);
            assert!(!r.is_anchored());
            assert!(
                r.wait_reason().is_some(),
                "node {node} must report waiting reason when both anchors are lost"
            );
        }
        assert!(world.primary().is_none());
        assert!(world.primary_node().is_none());
        assert_no_commit(&mut world, b"halt_probe", 95_001, 400 * MS);
        assert!(world.settle(300 * MS).is_err());
        assert!(world.violations().is_empty(), "{:?}", world.violations());
        assert_eq!(world.counters(s0).anomalies, 0);
        assert_eq!(world.counters(s1).anomalies, 0);
    }
}

#[test]
fn served_chaos_three_two_three_oscillation() {
    let plan = ClusterPlan {
        steps: soak_steps(1_600),
        reconfigure: (1, 12),
        min_members: 2,
        max_members: 3,
        change_hold: 50 * MS,
        retire_stateless: true,
        ..ClusterPlan::default()
    };
    let seeds = soak_seeds(75_000_000, 8);
    let spares = [3, 4, 5];
    let reports = each(seeds, |seed| {
        held(run_served(
            chaos_cfg(seed, 3, &spares, !seed.is_multiple_of(2)),
            &plan,
        ))
    });
    if one_seed() {
        return;
    }
    let changes: u64 = reports.iter().map(|r| r.changes_completed).sum();
    let retired: u64 = reports.iter().map(|r| r.nodes_retired).sum();
    let accepted: u64 = reports.iter().map(|r| r.served.accepted).sum();
    let states: u64 = reports.iter().map(|r| r.served.states).sum();
    assert!(changes > 0, "expected completed 3 <-> 2 <-> 3 changes");
    assert!(retired > 0, "expected retired nodes");
    assert!(accepted > 0, "expected accepted commands");
    assert!(states > 0, "expected verified engine/standby states");
}

#[test]
fn pair_randomized_fault_mix_with_single_anchor_loss() {
    let seeds = soak_seeds(76_000_000, 8);
    let rounds = (soak_steps(300) / 100).clamp(2, 8);
    let all_nodes = [0u16, 1, 2, 3, 4];

    let stats = each(seeds, |seed| {
        let mut rng = (seed ^ 0x9e37_79b9_7f4a_7c15) | 1;
        let mut cfg = chaos_cfg(seed, 3, &[3, 4], !seed.is_multiple_of(2));
        cfg.net = NetFaults {
            drop: (1, 16),
            duplicate: (1, 24),
            hold: (1, 6),
            ..NetFaults::default()
        };
        cfg.snapshot_every = 12;
        let mut world = ClusterWorld::served(cfg);

        let mut expected_bal = 0u64;
        let mut idem = 1u128;
        let mut pair_epochs = 0u64;
        let mut pair_disk_losses = 0u64;
        let mut replaces = 0u64;
        let mut grows = 0u64;

        let is_formation_origin = |node: u16, stint: u64| node < 3 && stint == 0;

        for round in 0..rounds {
            // Deposit in the 3-member group before shrinking to 2.
            let amt = 1 + (next_rand(&mut rng) % 15);
            let (_, bal) = deposit(&mut world, b"mix", idem, amt, 20_000 * MS);
            idem += 1;
            expected_bal += amt;
            assert_eq!(bal, expected_bal);

            // Shrink 3 -> 2 while keeping at least one original formation member (stint 0).
            let rec = world.active_record().expect("rec3").clone();
            assert_eq!(rec.members.len(), 3);
            let origin_count = rec
                .members
                .iter()
                .filter(|m| is_formation_origin(m.node, m.stint))
                .count();
            let removable: Vec<(u16, u64)> = rec
                .members
                .iter()
                .filter(|m| !is_formation_origin(m.node, m.stint) || origin_count > 1)
                .map(|m| (m.node, m.stint))
                .collect();
            let non_origins: Vec<(u16, u64)> = removable
                .iter()
                .copied()
                .filter(|&(n, s)| !is_formation_origin(n, s))
                .collect();
            let pool = if !non_origins.is_empty() && next_rand(&mut rng).is_multiple_of(2) {
                &non_origins
            } else {
                &removable
            };
            let (rem_node, rem_stint) = pool[(next_rand(&mut rng) as usize) % pool.len()];
            let ep2 = world
                .apply_change(
                    MemberChange::Remove {
                        node: rem_node,
                        stint: rem_stint,
                    },
                    50 * MS,
                    20_000 * MS,
                )
                .expect("3 -> 2 shrink completes under live net faults");
            pair_epochs += 1;
            wait_all_anchored(&mut world, ep2, 20_000 * MS);
            retire_node(&mut world, rem_node);

            // Confirm `can_lose_anchor` strictly enforces quorum(2) == 2.
            let pair_rec = world.active_record().expect("pair rec").clone();
            assert_eq!(pair_rec.members.len(), 2);
            let pair_ids: [u16; 2] = [
                pair_rec.members.as_slice()[0].node,
                pair_rec.members.as_slice()[1].node,
            ];
            for node in pair_ids {
                assert!(
                    !world.can_lose_anchor(world.slot(node).expect("slot")),
                    "n = 2 must not report can_lose_anchor == true"
                );
            }

            let mut lost_this_round = false;
            for step in 0..10u64 {
                let action = if step == 9 && !lost_this_round {
                    7
                } else {
                    next_rand(&mut rng) % 10
                };
                match action {
                    0..=2 => {
                        let a = 1 + (next_rand(&mut rng) % 12);
                        let (_, b) = deposit(&mut world, b"mix", idem, a, 20_000 * MS);
                        idem += 1;
                        expected_bal += a;
                        assert_eq!(b, expected_bal);
                    }
                    3 => {
                        assert_eq!(balance(&mut world, b"mix", 20_000 * MS), expected_bal);
                    }
                    4 => {
                        let pick = pair_ids[(next_rand(&mut rng) as usize) % 2];
                        let slot = world.slot(pick).expect("slot");
                        world.crash(slot);
                        let down = 5 + (next_rand(&mut rng) % 35);
                        world.advance(down * MS);
                        world.restart(slot);
                        world.advance(10 * MS);
                    }
                    5 => {
                        let pick = pair_ids[(next_rand(&mut rng) as usize) % 2];
                        let slot = world.slot(pick).expect("slot");
                        let delay = 10 + (next_rand(&mut rng) % 45);
                        world.stall(slot, delay * MS);
                        world.advance((delay + 5) * MS);
                    }
                    6 => {
                        let idx = (next_rand(&mut rng) as usize) % 2;
                        let (from, to) = (pair_ids[idx], pair_ids[1 - idx]);
                        world.cut_nodes(from, to, true);
                        let cut_ms = 20 + (next_rand(&mut rng) % 110);
                        world.advance(cut_ms * MS);
                        world.heal_links();
                    }
                    _ => {
                        // Inject single-anchor whole-disk loss on a stint-0 formation member
                        // only once both members of the pair are anchored in normal status
                        // with `lost_memory` cleared, so sequential losses do not overlap
                        // into a double memory loss.
                        wait_pair_memory_ready(&mut world, ep2, 20_000 * MS);
                        let victims: Vec<u16> = pair_rec
                            .members
                            .iter()
                            .filter(|m| is_formation_origin(m.node, m.stint))
                            .map(|m| m.node)
                            .collect();
                        let victim = victims[(next_rand(&mut rng) as usize) % victims.len()];
                        let vslot = world.slot(victim).expect("vslot");
                        world.lose_disk(vslot);
                        // Vary restart delay between immediate (normal peer) and past
                        // 2 * election_timeout (primary stepped down to ViewChange).
                        let delay = if next_rand(&mut rng).is_multiple_of(2) {
                            0
                        } else {
                            220 + (next_rand(&mut rng) % 100)
                        };
                        if delay > 0 {
                            advance_ms(&mut world, delay);
                        }
                        world.restart(vslot);
                        wait_pair_memory_ready(&mut world, ep2, 20_000 * MS);
                        pair_disk_losses += 1;
                        lost_this_round = true;
                    }
                }
            }

            // Exercise a 2 -> 2 replace while keeping an original stint-0 formation member.
            if round.is_multiple_of(2) {
                let cur = world.active_record().expect("cur").clone();
                let origins = cur
                    .members
                    .iter()
                    .filter(|m| is_formation_origin(m.node, m.stint))
                    .count();
                let old_candidates: Vec<(u16, u64)> = cur
                    .members
                    .iter()
                    .filter(|m| !is_formation_origin(m.node, m.stint) || origins > 1)
                    .map(|m| (m.node, m.stint))
                    .collect();
                let free: Vec<u16> = all_nodes
                    .into_iter()
                    .filter(|&n| !cur.members.contains_node(n))
                    .collect();
                if !old_candidates.is_empty() && !free.is_empty() {
                    let (old_node, old_stint) =
                        old_candidates[(next_rand(&mut rng) as usize) % old_candidates.len()];
                    let cand = free[(next_rand(&mut rng) as usize) % free.len()];
                    let stint = world.next_stint();
                    assert!(matches!(
                        world.join_learner(cand, stint, cur),
                        Ok(JoinDecision::Fresh | JoinDecision::ReplaceRetired)
                    ));
                    let ep_rep = world
                        .apply_change(
                            MemberChange::Replace {
                                old_node,
                                old_stint,
                                new: ClusterConfig::member_for(cand, stint),
                            },
                            50 * MS,
                            20_000 * MS,
                        )
                        .expect("2 -> 2 replace completes under live net faults");
                    replaces += 1;
                    wait_all_anchored(&mut world, ep_rep, 20_000 * MS);
                    retire_node(&mut world, old_node);
                }
            }

            // Grow 2 -> 3 and verify `can_lose_anchor` becomes true once all three anchor.
            let cur = world.active_record().expect("cur for grow").clone();
            let free: Vec<u16> = all_nodes
                .into_iter()
                .filter(|&n| !cur.members.contains_node(n))
                .collect();
            let add_node = free[(next_rand(&mut rng) as usize) % free.len()];
            let add_stint = world.next_stint();
            assert!(matches!(
                world.join_learner(add_node, add_stint, cur),
                Ok(JoinDecision::Fresh | JoinDecision::ReplaceRetired)
            ));
            let ep3 = world
                .apply_change(
                    MemberChange::Add(ClusterConfig::member_for(add_node, add_stint)),
                    50 * MS,
                    20_000 * MS,
                )
                .expect("2 -> 3 grow completes under live net faults");
            grows += 1;
            wait_all_anchored(&mut world, ep3, 20_000 * MS);
            let rec3 = world.active_record().expect("rec3 after grow").clone();
            assert_eq!(rec3.members.len(), 3);
            // Allow any async non-recovering superblock write from cross-epoch
            // snapshot recovery to become durable before asserting eligibility.
            let durable_until = world.now() + 20_000 * MS;
            while world.now() < durable_until {
                if rec3
                    .members
                    .iter()
                    .all(|m| world.slot(m.node).is_some_and(|s| world.can_lose_anchor(s)))
                {
                    break;
                }
                world.advance(MS);
            }
            for m in rec3.members.iter() {
                let slot = world.slot(m.node).expect("slot");
                assert!(
                    world.can_lose_anchor(slot),
                    "anchored 3-member group must allow single anchor loss on node {}",
                    m.node
                );
            }
        }

        world.heal_links();
        for node in all_nodes {
            if let Some(slot) = world.slot(node)
                && world
                    .active_record()
                    .is_some_and(|r| r.members.contains_node(node))
                && world.is_down(slot)
            {
                world.restart(slot);
            }
        }
        assert_eq!(balance(&mut world, b"mix", 20_000 * MS), expected_bal);
        let report = finish_and_check(&mut world);
        (
            pair_epochs,
            pair_disk_losses,
            replaces,
            grows,
            report.served.states,
        )
    });
    if one_seed() {
        return;
    }
    let total_pairs: u64 = stats.iter().map(|s| s.0).sum();
    let total_losses: u64 = stats.iter().map(|s| s.1).sum();
    let total_replaces: u64 = stats.iter().map(|s| s.2).sum();
    let total_grows: u64 = stats.iter().map(|s| s.3).sum();
    let total_states: u64 = stats.iter().map(|s| s.4).sum();
    assert!(total_pairs > 0, "expected 3 -> 2 shrink epochs");
    assert!(
        total_losses > 0,
        "expected single-anchor disk losses in pairs"
    );
    assert!(total_replaces > 0, "expected 2 -> 2 replacements");
    assert!(total_grows > 0, "expected 2 -> 3 grows");
    assert!(total_states > 0, "expected verified engine/standby states");
}

#[test]
fn product_learner_drop_operates_while_backup_is_crashed() {
    let plan = ClusterPlan {
        steps: soak_steps(1_600),
        reconfigure: (1, 15),
        crash: (1, 180),
        lose_disk: (0, 1),
        down_for: (80 * MS, 400 * MS),
        min_members: 3,
        max_members: 5,
        change_hold: 50 * MS,
        retire_stateless: true,
        ..ClusterPlan::default()
    };
    let seeds = soak_seeds(238_000, 12);
    let spares = [3, 4, 5, 6];
    let counts = each(seeds, |seed| {
        let mut world = ClusterWorld::served(chaos_cfg(seed, 3, &spares, false));
        world.drive(&plan);
        world
            .settle(SETTLE)
            .unwrap_or_else(|v| panic!("seed {seed}: group did not settle: {v}"));
        world.answer_all();
        world
            .settle(SETTLE)
            .unwrap_or_else(|v| panic!("seed {seed}: group did not settle after answer_all: {v}"));
        let report = held(world.check());
        (
            world.non_omniscient_learner_drops(),
            report.partitions_dropped,
        )
    });
    if one_seed() {
        return;
    }
    let non_omniscient: u64 = counts.iter().map(|c| c.0).sum();
    let dropped: u64 = counts.iter().map(|c| c.1).sum();
    assert!(
        non_omniscient > 0,
        "expected product learner-drop rule to drop learners while a backup was down (dropped={dropped})"
    );
}

#[test]
fn learner_drop_weak_quorum_resurrects_marked_entry_while_majority_is_safe() {
    for &weak in &[true, false] {
        let seed = 238_573;
        let mut cfg = calm_served_cfg(seed, 3, &[3], false);
        cfg.disk_latency = (100_000, 200_000);
        let mut world = ClusterWorld::served(cfg);
        world.set_weak_learner_drop_quorum(weak);
        deposit(&mut world, b"d573", 1, 10, 5_000 * MS);
        world.settle(SETTLE).expect("initial settle");

        let rec0 = world.active_record().expect("rec0").clone();
        let s3 = world.next_stint();
        assert_eq!(world.join_learner(3, s3, rec0), Ok(JoinDecision::Fresh));
        for _ in 0..200 {
            world.advance(MS);
        }
        let p0 = world
            .primary_node()
            .expect("primary p0 after learner catch-up");
        let backups: Vec<u16> = [0u16, 1, 2].into_iter().filter(|&n| n != p0).collect();
        let (b1, b2) = (backups[0], backups[1]);
        let p0_slot = world.slot(p0).expect("p0 slot");
        let b1_slot = world.slot(b1).expect("b1 slot");
        let b2_slot = world.slot(b2).expect("b2 slot");

        // Cut outbound links from p0 to both backups (leaving inbound
        // heartbeats intact so p0 stays primary and passes clause-2
        // reachability) so p0 durably writes the marked Add(3) entry only to
        // its own log without replicating it to either backup.
        world.cut_nodes(p0, b1, true);
        world.cut_nodes(p0, b2, true);
        let add3 = MemberChange::Add(ClusterConfig::member_for(3, s3));
        let prop = world.propose_change(p0, add3, 50 * MS);
        let mut p0_has_open = false;
        for _ in 0..200 {
            world.advance(MS);
            if world
                .members_info(p0)
                .is_some_and(|info| info.open_entry.is_some())
            {
                p0_has_open = true;
                break;
            }
        }
        assert!(
            p0_has_open,
            "weak={weak}: expected p0 ({p0}) to open marked entry naming learner 3 (prop={prop:?}, info={:?})",
            world.members_info(p0)
        );
        let v1 = world.replica_by_id(p0).expect("p0").view();

        // Crash p0 so it keeps the uncommitted marked entry from v1 on disk, and
        // keep it isolated while b1/b2 elect v2 without seeing p0's marked entry.
        world.crash(p0_slot);
        world.cut_nodes(b1, p0, true);
        world.cut_nodes(b2, p0, true);

        // Wait until b1 or b2 is elected primary of a new view v2 > v1, and
        // immediately cut it off from the other backup before the other backup
        // makes v2 durable.
        let (new_p, other_b, new_p_slot, other_b_slot) = {
            let mut elected = None;
            for _ in 0..20_000 {
                world.advance(100_000);
                for &(cand, other, cslot, oslot) in
                    &[(b1, b2, b1_slot, b2_slot), (b2, b1, b2_slot, b1_slot)]
                {
                    if world
                        .replica_by_id(cand)
                        .is_some_and(|r| r.role() == Role::Primary && r.view() > v1)
                    {
                        elected = Some((cand, other, cslot, oslot));
                        break;
                    }
                }
                if elected.is_some() {
                    break;
                }
            }
            elected.expect("surviving backups elect v2 primary")
        };
        world.cut_nodes(new_p, other_b, true);
        world.cut_nodes(other_b, new_p, true);

        let v2 = world.replica_by_id(new_p).expect("new_p").view();
        assert!(v2 > v1);
        let mut new_p_durable = false;
        for _ in 0..5_000 {
            world.advance(100_000);
            if world
                .members_info(new_p)
                .is_some_and(|info| !info.settling && info.durable_log_view == Some(v2))
            {
                new_p_durable = true;
                break;
            }
        }
        assert!(
            new_p_durable,
            "weak={weak}: expected new primary {new_p} to durably anchor view {v2}"
        );
        assert_ne!(
            world
                .members_info(other_b)
                .and_then(|info| info.durable_log_view),
            Some(v2),
            "weak={weak}: other backup {other_b} must not have anchored view {v2} yet"
        );

        let allowed = world.product_can_drop_learner(3);
        assert_eq!(
            allowed,
            weak,
            "weak={weak}: product_can_drop_learner(3) returned {allowed} (primary={:?}, new_p={:?}, new_p_info={:?}, other_b_info={:?})",
            world.primary_node(),
            world
                .replica_by_id(new_p)
                .map(|r| (r.role(), r.view(), r.epoch())),
            world.members_info(new_p),
            world.members_info(other_b)
        );
        if allowed {
            // Simulate an operator obeying the weakened drop gate and wiping
            // the learner's partition directory.
            let slot3 = world.slot(3).expect("learner 3 slot");
            world.lose_disk(slot3);
        }

        // Crash the new primary before `other_b` anchors v2, bring p0 back, and
        // heal `p0 <-> other_b` so p0 resurrects the old marked entry naming 3.
        world.crash(new_p_slot);
        world.restart(p0_slot);
        world.cut_nodes(p0, other_b, false);
        world.cut_nodes(other_b, p0, false);

        let mut resurrected = false;
        for _ in 0..2_000 {
            world.advance(MS);
            if [p0, other_b].into_iter().any(|node| {
                world
                    .replica_by_id(node)
                    .is_some_and(|r| r.role() == Role::Primary && r.view() > v2)
                    && world
                        .members_info(node)
                        .is_some_and(|info| info.open_entry.is_some())
            }) {
                resurrected = true;
                break;
            }
        }
        assert!(
            resurrected || !weak,
            "weak={weak}: expected v3 primary to resurrect v1 marked entry (p0={:?}, other_b={:?}, p0_info={:?}, other_b_info={:?})",
            world
                .replica_by_id(p0)
                .map(|r| (r.role(), r.view(), r.head(), r.commit())),
            world
                .replica_by_id(other_b)
                .map(|r| (r.role(), r.view(), r.head(), r.commit())),
            world.members_info(p0).map(|i| (
                i.durable_log_view,
                i.open_entry.is_some(),
                i.settling
            )),
            world.members_info(other_b).map(|i| (
                i.durable_log_view,
                i.open_entry.is_some(),
                i.settling
            ))
        );

        // Heal links and restart the crashed v2 primary.
        world.heal_links();
        if world.is_down(new_p_slot) {
            world.restart(new_p_slot);
        }
        let _ = other_b_slot;

        if weak {
            // With learner 3 dropped and wiped, the resurrected marked entry
            // prevents the group from committing or settling cleanly.
            let settled = world.settle(3_000 * MS);
            let check = world.check();
            assert!(
                settled.is_err() || check.is_err(),
                "weak=true: expected dropped learner resurrection to fail settle or check"
            );
        } else {
            // D573 majority blocked dropping learner 3, so it stays intact and
            // completes epoch 1 cleanly with zero rule violations.
            let settled = world.settle(SETTLE);
            assert!(settled.is_ok(), "weak=false: failed to settle: {settled:?}");
            world.answer_all();
            let _ = world.settle(SETTLE);
            held(world.check());
        }
    }
}
