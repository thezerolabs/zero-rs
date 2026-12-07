//! End-to-end deterministic simulation proof of dynamic membership changes in
//! `ClusterWorld`, both with real application engines (`ClusterWorld::served` /
//! `run_served`) and raw logs under leases (`run_cluster`), on both the batch
//! store and the segment store.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each chaos scenario runs and
//! `ZR_SIM_STEPS` how many steps each takes. `ZR_SIM_SEED` runs one seed alone.

mod common;

use common::{each, one_seed, soak_seeds, soak_steps};
use zero_rs_sim::{
    ClusterConfig, ClusterFailure, ClusterPlan, ClusterReport, ClusterRule, ClusterWorld, LogStore,
    NetFaults, Rule, SIM_CLUSTER, run_cluster, run_served,
};
use zr_cluster::{
    Body, ChangeAccepted, ChangeError, JoinDecision, JoinError, MemberChange, MemberRole, Message,
    QueryMode, Replica, Role, StorePosition,
};
use zr_core::{IdemKey, Lsn, Nanos};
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
