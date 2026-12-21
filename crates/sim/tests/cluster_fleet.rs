//! End-to-end deterministic multi-partition fleet simulation tests and
//! planted-defect negative proofs for all seven fleet rules.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each chaos scenario runs (default `8`,
//! scaling cleanly to `10000` in nightly and acceptance runs), `ZR_SIM_STEPS`
//! overrides steps per seed, and `ZR_SIM_SEED` runs a single seed alone.

#![forbid(unsafe_code)]

mod common;

use common::{each, one_seed, soak_seeds, soak_steps};
use zero_rs_sim::NetFaults;
use zero_rs_sim::fleet::{
    FLEET_CLUSTER, FleetConfig, FleetDefect, FleetFailure, FleetPlan, FleetReport, FleetRule,
    FleetWorld, WrongEntryKind, run_fleet,
};
use zr_cluster::{Body, Message};
use zr_core::placement::{
    Address as PlacementAddress, Entry as PlacementEntry, JoinAnswer, MAX_HOPS,
    Member as PlacementMember, Routes, USE_ADMIN, USE_CLIENT, USE_PEER,
};
use zr_core::{Lsn, Nanos, RefusalCode};
use zr_io::Faults;
use zr_runtime::PartitionSlotState;

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 30_000 * MS;

#[track_caller]
fn held(result: Result<FleetReport, Box<FleetFailure>>) -> FleetReport {
    match result {
        Ok(report) => report,
        Err(failure) => panic!(
            "{failure}(ZR_SIM_SEED={} runs a scenario with this seed alone)",
            failure.seed
        ),
    }
}

fn chaos_plan(steps: u64) -> FleetPlan {
    FleetPlan {
        steps,
        ..FleetPlan::default()
    }
}

fn chaos_five_cfg(seed: u64) -> FleetConfig {
    let mut cfg = FleetConfig::five_by_eight(seed);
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
    cfg
}

fn chaos_seven_cfg(seed: u64) -> FleetConfig {
    let mut cfg = FleetConfig::seven_by_seven(seed);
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
    cfg
}

fn wait_primaries(world: &mut FleetWorld, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        let all_up = (0..world.config().partitions).all(|p| world.primary_node(p).is_some());
        if all_up {
            return;
        }
        world.advance(10 * MS);
    }
    panic!(
        "not all partitions elected a primary within {} ms",
        within / MS
    );
}

fn wait_moves_done(world: &mut FleetWorld, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        if world.active_move_count() == 0 {
            return;
        }
        world.advance(10 * MS);
    }
    panic!(
        "{} active move(s) did not finish within {} ms",
        world.active_move_count(),
        within / MS
    );
}

fn non_member_of(world: &FleetWorld, partition: u32) -> u16 {
    let rec = world.active_record(partition);
    (0..world.config().nodes)
        .find(|&n| !rec.members.contains_node(n))
        .expect("fleet has a non-member for partition")
}

fn bogus_entry(
    partition: u32,
    count: u64,
    epoch: u64,
    view: Option<u64>,
    nodes: &[u16],
    stint_base: u64,
) -> PlacementEntry {
    let members: Vec<PlacementMember> = nodes
        .iter()
        .enumerate()
        .map(|(idx, &n)| {
            let port_off = n % 15_000;
            let addrs = vec![
                PlacementAddress::new(USE_PEER, &format!("127.0.0.1:{}", 10_000 + port_off))
                    .expect("addr"),
                PlacementAddress::new(USE_CLIENT, &format!("127.0.0.1:{}", 25_000 + port_off))
                    .expect("addr"),
                PlacementAddress::new(USE_ADMIN, &format!("127.0.0.1:{}", 40_000 + port_off))
                    .expect("addr"),
            ];
            PlacementMember::new(n, stint_base + idx as u64, addrs).expect("member")
        })
        .collect();
    let leader = view.and_then(|_| nodes.first().copied());
    PlacementEntry::new(partition, count, epoch, view, leader, members).expect("valid entry")
}

// ---------------------------------------------------------------------------
// 1. Seeded multi-partition chaos soak tests & determinism
// ---------------------------------------------------------------------------

#[test]
fn fleet_five_nodes_eight_partitions_moves_and_faults() {
    let plan = chaos_plan(soak_steps(360));
    let seeds = soak_seeds(81_000_000, 8);
    let reports = each(seeds, |seed| held(run_fleet(chaos_five_cfg(seed), &plan)));
    if one_seed() {
        return;
    }
    let commands: u64 = reports.iter().map(|r| r.commands_acked).sum();
    let moves_done: u64 = reports.iter().map(|r| r.moves_completed).sum();
    let planted: u64 = reports.iter().map(|r| r.wrong_entries_planted).sum();
    let corrected: u64 = reports.iter().map(|r| r.wrong_entries_corrected).sum();
    let pushes: u64 = reports.iter().map(|r| r.gossip_pushes).sum();
    let digests: u64 = reports.iter().map(|r| r.gossip_digests).sum();
    let crashes: u64 = reports.iter().map(|r| r.node_crashes).sum();
    let lost_disks: u64 = reports.iter().map(|r| r.lost_disks).sum();
    let forgotten: u64 = reports.iter().map(|r| r.retired_forgotten).sum();
    for r in &reports {
        assert_eq!(r.committed_sum, r.expected_sum);
        assert!(r.client_max_hops_seen <= MAX_HOPS);
    }
    assert!(commands > 0, "expected acknowledged counter commands");
    assert!(moves_done > 0, "expected completed partition moves");
    assert!(planted > 0, "expected planted wrong entries");
    assert!(corrected > 0, "expected primary read-confirmed corrections");
    assert!(
        pushes > 0 && digests > 0,
        "expected placement gossip traffic"
    );
    assert!(crashes > 0, "expected node-level crashes");
    assert!(lost_disks > 0, "expected node-level lost disks");
    assert!(forgotten > 0, "expected forgotten retired replicas");
}

#[test]
fn fleet_seven_nodes_seven_partitions_moves_and_faults() {
    let plan = chaos_plan(soak_steps(360));
    let seeds = soak_seeds(82_000_000, 8);
    let reports = each(seeds, |seed| held(run_fleet(chaos_seven_cfg(seed), &plan)));
    if one_seed() {
        return;
    }
    let commands: u64 = reports.iter().map(|r| r.commands_acked).sum();
    let moves_done: u64 = reports.iter().map(|r| r.moves_completed).sum();
    let corrected: u64 = reports.iter().map(|r| r.wrong_entries_corrected).sum();
    let lost_disks: u64 = reports.iter().map(|r| r.lost_disks).sum();
    let forgotten: u64 = reports.iter().map(|r| r.retired_forgotten).sum();
    for r in &reports {
        assert_eq!(r.committed_sum, r.expected_sum);
        assert!(r.client_max_hops_seen <= MAX_HOPS);
    }
    assert!(commands > 0, "expected acknowledged counter commands");
    assert!(moves_done > 0, "expected completed partition moves");
    assert!(corrected > 0, "expected primary corrections");
    assert!(lost_disks > 0, "expected node-level lost disks");
    assert!(forgotten > 0, "expected forgotten retired replicas");
}

#[test]
fn fleet_determinism() {
    let plan = chaos_plan(240);

    let r1 = held(run_fleet(chaos_five_cfg(83_000_001), &plan));
    let r2 = held(run_fleet(chaos_five_cfg(83_000_001), &plan));
    assert_eq!(r1, r2, "5x8 fleet run must be bit-for-bit deterministic");

    let s1 = held(run_fleet(chaos_seven_cfg(83_000_002), &plan));
    let s2 = held(run_fleet(chaos_seven_cfg(83_000_002), &plan));
    assert_eq!(s1, s2, "7x7 fleet run must be bit-for-bit deterministic");
}

// ---------------------------------------------------------------------------
// 2. Directed fleet, gossip, correction, move, return, cut & feeder tests
// ---------------------------------------------------------------------------

#[test]
fn directed_planted_wrong_entries_epoch_record_high_count_and_at_limit() {
    let mut world = FleetWorld::new(FleetConfig::calm(84_000_001, 7, 7, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    // 1. Wrong epoch only.
    let target0 = non_member_of(&world, 0);
    assert!(
        world
            .plant_wrong_entry(target0, 0, WrongEntryKind::WrongEpoch)
            .is_some()
    );
    world.settle(SETTLE).expect("settle after wrong epoch");
    assert!(world.table(target0).get(0).unwrap().entry().count() >= 1);

    // 2. Wrong epoch and wrong member record.
    let target1 = non_member_of(&world, 1);
    assert!(
        world
            .plant_wrong_entry(target1, 1, WrongEntryKind::WrongRecord)
            .is_some()
    );
    world.settle(SETTLE).expect("settle after wrong record");
    assert!(world.table(target1).get(1).unwrap().entry().count() >= 1);

    // 3. High count (primary raises to count + 1, then move adopts count cleanly).
    let target2 = non_member_of(&world, 2);
    let planted_hc = world
        .plant_wrong_entry(target2, 2, WrongEntryKind::HighCount(7))
        .expect("high-count entry planted");
    world.settle(SETTLE).expect("settle after high count");
    let healed_count = world.table(target2).get(2).unwrap().entry().count();
    assert!(
        healed_count > planted_hc.count(),
        "expected primary count ({healed_count}) > planted count ({})",
        planted_hc.count()
    );

    // Move partition 2 after correction: holders carry the raised count forward.
    let from = world.active_record(2).members.node(0);
    let to = non_member_of(&world, 2);
    assert!(world.start_move(2, from, to).is_some());
    wait_moves_done(&mut world, SETTLE);
    world
        .settle(SETTLE)
        .expect("settle after post-correction move");
    for n in 0..7 {
        let e = world.table(n).get(2).unwrap().entry();
        assert_eq!(e.epoch(), 1);
        assert!(e.count() >= healed_count);
    }

    // 4. At-limit (u64::MAX) is passed on and counted without panicking or core adoption.
    let target3 = non_member_of(&world, 3);
    assert!(
        world
            .plant_wrong_entry(target3, 3, WrongEntryKind::AtLimit)
            .is_some()
    );
    world.advance(500 * MS);
    let report = held(world.check());
    assert!(report.wrong_entries_corrected >= 3);
    assert!(report.at_limit_seen > 0);
}

#[test]
fn directed_equal_rank_split_brain_tie_breaks_and_heals() {
    let mut world = FleetWorld::new(FleetConfig::calm(84_000_002, 7, 7, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    // Plant two conflicting entries with identical (count=0, epoch=2, view=Some(0))
    // on two halves of the 7-node fleet.
    let e_left = bogus_entry(0, 0, 2, Some(0), &[0, 1, 2], 501);
    let e_right = bogus_entry(0, 0, 2, Some(0), &[3, 4, 5], 601);
    assert_ne!(e_left, e_right);
    for n in 0..3 {
        assert!(world.plant_raw_entry(n, e_left.clone()));
    }
    for n in 3..7 {
        assert!(world.plant_raw_entry(n, e_right.clone()));
    }
    world
        .settle(SETTLE)
        .expect("split-brain equal-rank entries heal");

    // Also plant a direct EqualRankConflict matching the live (count, epoch, view) of p=1.
    let non_holder = non_member_of(&world, 1);
    assert!(
        world
            .plant_wrong_entry(non_holder, 1, WrongEntryKind::EqualRankConflict)
            .is_some()
    );
    world
        .settle(SETTLE)
        .expect("live equal-rank conflict heals");

    let report = held(world.check());
    assert!(report.wrong_entries_corrected >= 2);
}

#[test]
fn directed_whole_fleet_restart_with_poisoned_hints_and_review_sequences() {
    let mut world = FleetWorld::new(FleetConfig::calm(84_000_003, 5, 8, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    // Sequence 1 & 2: crash p=0's primary so it enters view change / leader down,
    // plant wrong entry while primary is down, then bring it back.
    let prim0 = world.primary_node(0).expect("primary for p=0");
    let non0 = non_member_of(&world, 0);
    world.crash_node(prim0);
    assert!(
        world
            .plant_wrong_entry(non0, 0, WrongEntryKind::WrongEpoch)
            .is_some()
    );
    world.advance(250 * MS);
    world.restart_node(prim0);
    world.settle(SETTLE).expect("seq 1/2 healed");

    // Sequence 3: leadership transfer while wrong entry arrives on p=1.
    let non1 = non_member_of(&world, 1);
    let _ = world.spread_leaders();
    assert!(
        world
            .plant_wrong_entry(non1, 1, WrongEntryKind::WrongRecord)
            .is_some()
    );
    world.settle(SETTLE).expect("seq 3 healed");

    // Sequence 4: wrong entry planted while a move on p=2 is in progress.
    let from2 = world.active_record(2).members.node(0);
    let to2 = non_member_of(&world, 2);
    assert!(world.start_move(2, from2, to2).is_some());
    world.advance(60 * MS);
    let non2 = non_member_of(&world, 2);
    assert!(
        world
            .plant_wrong_entry(non2, 2, WrongEntryKind::WrongEpoch)
            .is_some()
    );
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("seq 4 healed");

    // Sequence 5: wrong entry written ONLY into a non-holder's `fleet.hints`,
    // followed by a whole-fleet restart keeping all hint files.
    let non3 = non_member_of(&world, 3);
    world.flush_all_hints();
    assert!(
        world
            .plant_wrong_entry_in_hint_only(non3, 3, WrongEntryKind::WrongRecord)
            .is_some()
    );
    world.crash_and_restart_all_keeping_hints();
    world
        .settle(SETTLE)
        .expect("seq 5 poisoned hint healed across whole-fleet restart");

    let report = held(world.check());
    assert!(report.wrong_entries_corrected >= 4);
    assert_eq!(report.final_epochs[2], 1);
}

#[test]
fn directed_removed_replica_returns_with_old_pre_move_disk() {
    let mut cfg = FleetConfig::calm(84_000_004, 5, 8, 3);
    cfg.client_count = 5;
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 5_000 * MS);

    // Commit writes before the move.
    assert!(world.client_increment(0, 0, 10).is_some());
    assert!(world.client_increment(1, 0, 15).is_some());
    world.settle(SETTLE).expect("pre-move writes committed");
    assert_eq!(world.committed_sum(), 25);

    // Move partition 0 off `from` to `to`, verify `from` is forgotten with tombstone.
    let from = world.active_record(0).members.node(0);
    let to = non_member_of(&world, 0);
    assert!(world.start_move(0, from, to).is_some());
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("move settled");
    assert!(
        world.node_has_tombstone(from, 0),
        "retired source must keep its tombstone superblock"
    );

    // Commit more writes in epoch 1.
    assert!(world.client_increment(2, 0, 30).is_some());
    world.settle(SETTLE).expect("epoch-1 writes committed");
    assert_eq!(world.committed_sum(), 55);

    // Return `from` with its old pre-move epoch-0 disk and drive client writes
    // (including from the client seeded at `from`).
    assert!(world.return_removed_with_old_disk(from, 0));
    assert!(world.client_increment(usize::from(from), 0, 5).is_some());
    world.advance(150 * MS);
    world
        .settle(SETTLE)
        .expect("returned replica retired cleanly");

    let report = held(world.check());
    assert_eq!(report.committed_sum, 60);
    assert_eq!(report.expected_sum, 60);
    assert_eq!(report.removed_returns, 1);
}

#[test]
fn directed_concurrent_dual_operators_same_and_different_targets() {
    let mut world = FleetWorld::new(FleetConfig::calm(84_000_005, 7, 7, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    // Case A: two operators targeting partition 0 with the SAME target node
    // but different source members -> second join RPC is refused with the
    // first move's record, and first move completes cleanly.
    let from_a1 = world.active_record(0).members.node(0);
    let from_a2 = world.active_record(0).members.node(1);
    let from_a2_stint = world.active_record(0).members.stint(1);
    let target_a = non_member_of(&world, 0);
    assert!(world.start_move(0, from_a1, target_a).is_some());
    world.advance(40 * MS); // let m1 join target_a first
    let refused = world.try_join_learner(0, target_a, from_a2, from_a2_stint);
    assert!(
        matches!(refused, Err(JoinAnswer::Refused(_))),
        "second operator join RPC to occupied target must be refused, got {refused:?}"
    );
    assert!(world.start_move(0, from_a2, target_a).is_some());
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("same-target race settled");
    assert!(
        world.report().joins_refused_other_record > 0,
        "second operator targeting occupied learner must be refused"
    );
    assert!(
        world.active_record(0).members.contains_node(target_a),
        "first move should have completed"
    );

    // Case B: two operators targeting partition 1 with DIFFERENT target nodes;
    // cancelling the second leaves the first intact and lets it complete.
    let from_b = world.active_record(1).members.node(0);
    let non_b: Vec<u16> = (0..7)
        .filter(|&n| !world.active_record(1).members.contains_node(n))
        .collect();
    let (to_b1, to_b2) = (non_b[0], non_b[1]);
    assert!(world.start_move(1, from_b, to_b1).is_some());
    world.advance(30 * MS);
    let mb2 = world.start_move(1, from_b, to_b2).expect("start mb2");
    world.advance(30 * MS);
    assert!(world.cancel_move(mb2));
    wait_moves_done(&mut world, SETTLE);
    world
        .settle(SETTLE)
        .expect("different-target cancel race settled");
    assert!(world.active_record(1).members.contains_node(to_b1));
    assert!(!world.active_record(1).members.contains_node(to_b2));
    assert!(!world.node_holds(to_b2, 1));

    // Case C: cancel before commit (drops learner & change, keeps epoch unchanged).
    let epoch_before = world.active_record(2).epoch;
    let from_c = world.active_record(2).members.node(0);
    let to_c = non_member_of(&world, 2);
    let mc = world.start_move(2, from_c, to_c).expect("start mc");
    world.advance(20 * MS);
    assert!(world.cancel_move(mc));
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("cancel before commit settled");
    assert_eq!(world.active_record(2).epoch, epoch_before);
    assert!(!world.node_holds(to_c, 2));

    // Case D: cancel AFTER commit (move has committed while retired source is
    // temporarily down before Forget -> `--cancel` stops with Committed and
    // leaves the committed epoch and new member intact).
    let epoch_d_before = world.active_record(3).epoch;
    let prim_d = world.primary_node(3).expect("primary for p=3");
    let from_d = world
        .active_record(3)
        .members
        .iter()
        .map(|m| m.node)
        .find(|&n| n != prim_d)
        .expect("backup for p=3");
    let to_d = non_member_of(&world, 3);
    let md = world.start_move(3, from_d, to_d).expect("start md");
    world.advance(20 * MS);
    world.crash_node(from_d);
    let commit_deadline = world.now() + SETTLE;
    while world.now() < commit_deadline && world.active_record(3).epoch == epoch_d_before {
        world.advance(20 * MS);
    }
    assert_eq!(
        world.active_record(3).epoch,
        epoch_d_before + 1,
        "move must commit with the two staying members and new target while backup source is down"
    );
    assert!(
        world.cancel_move(md),
        "move awaiting Forget on down source must still be active for post-commit cancel"
    );
    world.advance(40 * MS);
    assert_eq!(
        world.active_move_count(),
        0,
        "post-commit cancel must stop cleanly with Stop::Committed"
    );
    world.restart_node(from_d);
    world.settle(SETTLE).expect("post-commit cancel settled");
    assert_eq!(world.active_record(3).epoch, epoch_d_before + 1);
    assert!(world.active_record(3).members.contains_node(to_d));
    assert!(!world.active_record(3).members.contains_node(from_d));
    assert!(world.node_has_tombstone(from_d, 3));

    let _ = held(world.check());
}

#[test]
fn directed_lasting_asymmetric_cut_and_deposed_primary() {
    let mut world = FleetWorld::new(FleetConfig::calm(84_000_006, 5, 8, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    let old_primary = world.primary_node(0).expect("primary for p=0");
    // Genuine one-way asymmetric cut: cut `old_primary -> other` for every
    // other node while keeping ALL reverse links `other -> old_primary` OPEN.
    // The other 2 members of p=0 elect a new primary, and `old_primary` cannot
    // relay planted wrong entries to `new_primary` via non-members either.
    for other in 0..5u16 {
        if other != old_primary {
            world.cut(old_primary, other, true);
        }
    }
    // Wait for the healthy majority to elect a new primary in a higher view.
    let until = world.now() + 2_000 * MS;
    let mut new_primary = None;
    while world.now() < until {
        if let Some(p) = world.primary_node(0)
            && p != old_primary
        {
            new_primary = Some(p);
            break;
        }
        world.advance(20 * MS);
    }
    assert!(
        new_primary.is_some(),
        "healthy majority must elect a new primary while old primary's egress is cut one-way"
    );
    // Plant a wrong entry directly onto the cut-off deposed primary: it cannot
    // confirm a ReadReady or push the entry across the one-way cut, so no
    // correction count may be raised while the cut lasts.
    assert!(
        world
            .plant_wrong_entry(old_primary, 0, WrongEntryKind::WrongEpoch)
            .is_some()
    );
    world.advance(400 * MS);
    assert_eq!(
        world.report().wrong_entries_corrected,
        0,
        "deposed primary must not raise a correction count while one-way cut persists"
    );

    // Heal the asymmetric cut: the active primary receives the wrong entry via
    // link-up digest, confirms via ReadReady, and heals every node.
    world.heal_links();
    world
        .settle(SETTLE)
        .expect("fleet heals after asymmetric cut");
    let report = held(world.check());
    assert!(report.wrong_entries_corrected >= 1);
}

#[test]
fn directed_empty_node_feeder_routing_and_wrong_entry_one_failure_bound() {
    let mut cfg = FleetConfig::calm(84_000_007, 5, 8, 3);
    cfg.placement_nodes = Some(vec![0, 1, 2, 3]); // Node 4 starts completely empty!
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("fleet with empty node settles");

    // Node 4 holds zero partitions yet answers every partition within 1 hop via feeder links.
    assert_eq!(world.node_partition_count(4), 0);
    for p in 0..8 {
        let primary = world.primary_node(p).expect("primary exists");
        let modern = world.probe_client_route(4, p, false);
        assert_eq!(modern.reached, Some(primary));
        assert_eq!(modern.hops, 1, "empty node must route p={p} in 1 hop");
        assert_eq!(modern.refusals, vec![RefusalCode::NotLeader]);

        // Legacy client gets code 2 (Stopped) from non-holder.
        let legacy = world.probe_client_route(4, p, true);
        assert_eq!(legacy.refusals[0], RefusalCode::Stopped);
    }

    // Planted wrong entry on empty node 4 pointing to a distinct non-holder
    // `bogus_target != 4`: a client given node 4 and a real backup of p=0
    // fails/refuses at most once on `bogus_target` before following the real
    // holder's `own = true` answer to `primary0`.
    let backup = world
        .active_record(0)
        .members
        .iter()
        .map(|m| m.node)
        .find(|&n| Some(n) != world.primary_node(0))
        .expect("backup exists");
    let primary0 = world.primary_node(0).expect("primary exists");
    let bogus_target = (0..4u16)
        .find(|&n| !world.active_record(0).members.contains_node(n))
        .expect("distinct non-holder node in 0..4 exists");
    assert_ne!(bogus_target, 4);
    // Isolate node 4 and bogus_target briefly so both serve the planted wrong
    // entry without gossiping it to p=0's primary during the probe.
    world.isolate_node(4, true);
    world.isolate_node(bogus_target, true);
    let bogus = bogus_entry(0, 5, 99, Some(0), &[bogus_target, backup], 888);
    assert!(world.plant_raw_entry(4, bogus.clone()));
    assert!(world.plant_raw_entry(bogus_target, bogus));
    let mut client_routes = Routes::new(
        8,
        vec![
            format!("127.0.0.1:{}", 25_000 + 4),
            format!("127.0.0.1:{}", 25_000 + backup),
        ],
    );
    let probe = world.probe_with_routes(&mut client_routes, 0, false);
    assert_eq!(probe.reached, Some(primary0));
    assert!(probe.hops <= MAX_HOPS);
    assert_eq!(
        probe.visited.iter().filter(|&&n| n == bogus_target).count(),
        1,
        "client must fail on bogus target {bogus_target} at most once, visited={:?}",
        probe.visited
    );
    assert!(
        client_routes.route(0).is_some_and(|r| r.own()),
        "real holder's own answer must override failed relayed wrong entry"
    );
    // Subsequent call goes straight to primary in 0 hops!
    let next_probe = world.probe_with_routes(&mut client_routes, 0, false);
    assert_eq!(next_probe.reached, Some(primary0));
    assert_eq!(next_probe.hops, 0);

    // Move p=0 to a new node and check post-move cached client reaches new primary in <= 2 hops.
    world.heal_links();
    world.settle(SETTLE).expect("heal empty node");
    let move_from = primary0;
    let move_to = 4u16;
    assert!(world.start_move(0, move_from, move_to).is_some());
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("move to empty node settled");
    let new_primary = world.primary_node(0).expect("new primary");
    let post_move = world.probe_with_routes(&mut client_routes, 0, false);
    assert_eq!(post_move.reached, Some(new_primary));
    assert!(
        post_move.hops <= 2,
        "cached client must reach new primary within 2 hops after move, took {}",
        post_move.hops
    );

    let _ = held(world.check());
}

// ---------------------------------------------------------------------------
// 3. Planted-defect negative tests: every one of the 7 FleetRules must catch
//    a real violation!
// ---------------------------------------------------------------------------

#[test]
fn negative_rule_non_holder_catches_client_and_group_defects() {
    // Defect A: non-holder accepts client command instead of refusing with NotLeader.
    let mut cfg = FleetConfig::calm(85_000_001, 5, 8, 3);
    cfg.client_count = 5;
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 5_000 * MS);
    let non_holder = non_member_of(&world, 0);
    world.set_defect(FleetDefect::NonHolderAcceptsClient);
    assert!(
        world
            .client_increment(usize::from(non_holder), 0, 1)
            .is_some()
    );
    world.advance(30 * MS);
    let err = world
        .check()
        .expect_err("NonHolderAcceptsClient must fail check");
    assert!(
        err.breaks(FleetRule::NonHolder),
        "expected FleetRule::NonHolder, got: {err}"
    );

    // Defect B: non-holder acts on a group consensus message with a non-Epoch reply.
    let mut world2 = FleetWorld::new(FleetConfig::calm(85_000_002, 5, 8, 3));
    wait_primaries(&mut world2, 5_000 * MS);
    let holder = world2.active_record(0).members.node(0);
    let non_holder2 = non_member_of(&world2, 0);
    world2.set_defect(FleetDefect::NonHolderActsOnGroupMessage);
    let msg = Message::in_epoch(FLEET_CLUSTER, 0, holder, 0, 0, 0, Body::StartViewChange);
    world2.send_raw_group_message_to(holder, non_holder2, &msg);
    world2.advance(30 * MS);
    let err2 = world2
        .check()
        .expect_err("NonHolderActsOnGroupMessage must fail check");
    assert!(
        err2.breaks(FleetRule::NonHolder),
        "expected FleetRule::NonHolder, got: {err2}"
    );
}

#[test]
fn negative_rule_table_order_catches_downgrade_and_unconfirmed_raise() {
    // Defect A: running node downgrades its table entry for p=0.
    let mut world = FleetWorld::new(FleetConfig::calm(85_000_003, 5, 8, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("settle before downgrade");
    world.set_defect(FleetDefect::TableOrderDowngrade);
    world.advance(20 * MS);
    let err = world
        .check()
        .expect_err("TableOrderDowngrade must fail check");
    assert!(
        err.breaks(FleetRule::TableOrder),
        "expected FleetRule::TableOrder, got: {err}"
    );

    // Defect B: count raised without ReadReady confirmation.
    let mut world2 = FleetWorld::new(FleetConfig::calm(85_000_004, 5, 8, 3));
    wait_primaries(&mut world2, 5_000 * MS);
    world2
        .settle(SETTLE)
        .expect("settle before unconfirmed raise");
    world2.set_defect(FleetDefect::TableOrderUnconfirmedCountRaise);
    let primary0 = world2.primary_node(0).expect("primary exists");
    assert!(
        world2
            .plant_wrong_entry(primary0, 0, WrongEntryKind::WrongEpoch)
            .is_some()
    );
    world2.advance(50 * MS);
    let err2 = world2
        .check()
        .expect_err("TableOrderUnconfirmedCountRaise must fail check");
    assert!(
        err2.breaks(FleetRule::TableOrder),
        "expected FleetRule::TableOrder, got: {err2}"
    );
}

#[test]
fn negative_rule_corrected_catches_suppressed_primary_correction() {
    let mut world = FleetWorld::new(FleetConfig::calm(85_000_005, 5, 8, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    world.set_defect(FleetDefect::SuppressPrimaryCorrection);
    let non_holder = non_member_of(&world, 0);
    assert!(
        world
            .plant_wrong_entry(non_holder, 0, WrongEntryKind::WrongEpoch)
            .is_some()
    );
    // Advance past the bounded healing window (4 * table_interval + 400 ms).
    for _ in 0..120 {
        world.advance(10 * MS);
    }
    let err = world
        .check()
        .expect_err("SuppressPrimaryCorrection must fail check");
    assert!(
        err.breaks(FleetRule::Corrected),
        "expected FleetRule::Corrected, got: {err}"
    );
}

#[test]
fn negative_rule_move_limit_catches_learner_cap_bypass() {
    // Defect A: target node bypasses `max_moves` when accepting learner joins.
    let mut cfg = FleetConfig::calm(85_000_006, 7, 7, 3);
    cfg.max_moves = 1;
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    // Pick two partitions not held by node 6 so both target node 6 as learner.
    let unheld: Vec<u32> = (0..7)
        .filter(|&p| !world.active_record(p).members.contains_node(6))
        .collect();
    assert!(unheld.len() >= 2);
    let (p1, p2) = (unheld[0], unheld[1]);
    let f1 = world.active_record(p1).members.node(0);
    let f2 = world.active_record(p2).members.node(0);

    // Without the defect, runtime `GroupConfig::admit_learner_join` refuses the
    // second concurrent move to node 6 with `Overloaded` and `MoveLimit` holds.
    let m1 = world.start_move(p1, f1, 6).expect("start p1 move");
    let m2 = world.start_move(p2, f2, 6).expect("start p2 move");
    for _ in 0..8 {
        world.advance(20 * MS);
    }
    world
        .check()
        .expect("runtime max_moves admission must uphold FleetRule::MoveLimit");
    assert!(
        world.report().joins_refused_overloaded > 0,
        "runtime max_moves admission must refuse excess concurrent learner join"
    );
    let _ = world.cancel_move(m2);
    let _ = world.cancel_move(m1);
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("settle before bypass defect");

    let unheld: Vec<u32> = (0..7)
        .filter(|&p| !world.active_record(p).members.contains_node(6))
        .collect();
    assert!(unheld.len() >= 2);
    let (p1, p2) = (unheld[0], unheld[1]);
    let f1 = world.active_record(p1).members.node(0);
    let f2 = world.active_record(p2).members.node(0);

    world.set_defect(FleetDefect::BypassMaxMoves);
    assert!(world.start_move(p1, f1, 6).is_some());
    assert!(world.start_move(p2, f2, 6).is_some());
    for _ in 0..15 {
        world.advance(20 * MS);
    }
    let err = world.check().expect_err("BypassMaxMoves must fail check");
    assert!(
        err.breaks(FleetRule::MoveLimit),
        "expected FleetRule::MoveLimit, got: {err}"
    );

    // Defect B: an operator drops another move's learner despite mismatched
    // move record.
    let mut world2 = FleetWorld::new(FleetConfig::calm(85_000_011, 7, 7, 3));
    wait_primaries(&mut world2, 5_000 * MS);
    world2.settle(SETTLE).expect("initial settle");
    let from_owner = world2.active_record(0).members.node(0);
    let from_other = world2.active_record(0).members.node(1);
    let from_other_stint = world2.active_record(0).members.stint(1);
    let target = non_member_of(&world2, 0);
    assert!(world2.start_move(0, from_owner, target).is_some());
    world2.advance(40 * MS);
    assert!(
        world2.node_holds(target, 0),
        "m1 must hold learner on target"
    );
    // Without the defect, dropping another move's learner is refused.
    assert!(
        !world2.try_drop_learner(0, target, from_other, from_other_stint),
        "mismatched move record must not drop another move's learner"
    );
    // With DropOtherMoveLearner armed, the drop wipes m1's learner and the
    // independent MoveLimit auditor catches the violation.
    world2.set_defect(FleetDefect::DropOtherMoveLearner);
    assert!(world2.try_drop_learner(0, target, from_other, from_other_stint));
    let err2 = world2
        .check()
        .expect_err("DropOtherMoveLearner must fail check");
    assert!(
        err2.breaks(FleetRule::MoveLimit),
        "expected FleetRule::MoveLimit, got: {err2}"
    );
}

#[test]
fn negative_rule_routes_catches_corrupted_not_leader_hint() {
    let mut world = FleetWorld::new(FleetConfig::calm(85_000_007, 5, 8, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    world.set_defect(FleetDefect::CorruptNotLeaderHint);
    let err = world
        .check()
        .expect_err("CorruptNotLeaderHint must fail settled route probe");
    assert!(
        err.breaks(FleetRule::Routes),
        "expected FleetRule::Routes, got: {err}"
    );
}

#[test]
fn negative_rule_forgotten_catches_early_delete_and_wiped_tombstone() {
    // Defect A: forgetting before a majority of the new epoch list is durable.
    let mut world = FleetWorld::new(FleetConfig::calm(85_000_008, 5, 8, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    let from = world.active_record(0).members.node(0);
    let to = non_member_of(&world, 0);
    // Use keep=true so MoveStep stops without auto-forgetting `from`.
    assert!(
        world
            .start_move_with_options(0, from, to, true, false, false)
            .is_some()
    );
    wait_moves_done(&mut world, SETTLE);
    // Let `from` receive retirement notice and become durably Retired.
    for _ in 0..40 {
        world.advance(10 * MS);
    }
    // Crash 2 of the 3 new-list members so durable majority cannot be confirmed.
    let new_members: Vec<u16> = world
        .active_record(0)
        .members
        .iter()
        .map(|m| m.node)
        .collect();
    world.crash_node(new_members[0]);
    world.crash_node(new_members[1]);
    // Without the defect, forget must refuse.
    assert!(!world.forget_retired_node(from, 0));
    // With ForgetBeforeMajority armed, forget proceeds and breaks Forgotten.
    world.set_defect(FleetDefect::ForgetBeforeMajority);
    assert!(world.forget_retired_node(from, 0));
    let err = world
        .check()
        .expect_err("ForgetBeforeMajority must fail check");
    assert!(
        err.breaks(FleetRule::Forgotten),
        "expected FleetRule::Forgotten, got: {err}"
    );

    // Defect B: forgetting wipes the retired superblock tombstone directory.
    let mut world2 = FleetWorld::new(FleetConfig::calm(85_000_009, 5, 8, 3));
    wait_primaries(&mut world2, 5_000 * MS);
    world2.settle(SETTLE).expect("initial settle");
    let from2 = world2.active_record(0).members.node(0);
    let to2 = non_member_of(&world2, 0);
    world2.set_defect(FleetDefect::ForgetWipesTombstone);
    assert!(world2.start_move(0, from2, to2).is_some());
    wait_moves_done(&mut world2, SETTLE);
    let err2 = world2
        .check()
        .expect_err("ForgetWipesTombstone must fail check");
    assert!(
        err2.breaks(FleetRule::Forgotten),
        "expected FleetRule::Forgotten, got: {err2}"
    );
}

#[test]
fn negative_rule_forgotten_catches_operator_memory_epoch_defect() {
    // Under disk latency, isolate one future member during a move so it lags
    // at epoch 0 while `from` retires durably at epoch 1. Then crash one of the
    // two durable epoch-1 members and reconnect the lagging member: when it
    // enters epoch 1 in memory via a notice before its superblock write finishes,
    // OperatorForgetCountsMemoryEpoch lets check_forget_quorum pass early and
    // audit_forget_event catches the violation.
    let mut cfg = FleetConfig::calm(85_000_012, 5, 8, 3);
    cfg.disk_latency = (10 * MS, 20 * MS);
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 15_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    let from = world.active_record(0).members.node(0);
    let lag = world.active_record(0).members.node(1);
    let keep_up = world.active_record(0).members.node(2);
    let to = non_member_of(&world, 0);

    // Isolate `lag` at epoch 0 while `from -> to` moves to epoch 1.
    world.isolate_node(lag, true);
    assert!(
        world
            .start_move_with_options(0, from, to, true, false, false)
            .is_some()
    );
    wait_moves_done(&mut world, SETTLE);
    for _ in 0..40 {
        world.advance(10 * MS);
    }

    // Only `to` is now reachable and durably at epoch 1 (`keep_up` goes down,
    // `lag` is still isolated at epoch 0).
    world.crash_node(keep_up);
    assert!(!world.forget_retired_node(from, 0));

    // Mark `lag`'s superblock recovering and arm the defect before healing it:
    // the epoch-1 notice triggers `begin_r10`, advancing in-memory epoch ahead
    // of the in-flight superblock write under `disk_latency`.
    world.mark_superblock_recovering_for_test(lag, 0);
    world.set_defect(FleetDefect::OperatorForgetCountsMemoryEpoch);
    world.isolate_node(lag, false);

    let mut forgot = false;
    let until = world.now() + 5_000 * MS;
    while world.now() < until {
        if world.forget_retired_node(from, 0) {
            forgot = true;
            break;
        }
        world.advance(MS);
    }
    assert!(forgot, "expected forget to proceed under defect");

    world.restart_node(keep_up);
    let _ = world.settle(SETTLE);
    let err = world
        .check()
        .expect_err("OperatorForgetCountsMemoryEpoch must fail check");
    assert!(
        err.breaks(FleetRule::Forgotten),
        "expected FleetRule::Forgotten, got: {err}"
    );
}

#[test]
fn negative_rule_returned_catches_stale_stint_client_answer() {
    let mut cfg = FleetConfig::calm(85_000_010, 5, 8, 3);
    cfg.client_count = 5;
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    let from = world.active_record(0).members.node(0);
    let to = non_member_of(&world, 0);
    assert!(world.start_move(0, from, to).is_some());
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("move settled");

    // Isolate `from` and restart it with its pre-move epoch-0 disk so it boots
    // thinking it is still a member of epoch 0 (not in active epoch-1 record).
    world.isolate_node(from, true);
    assert!(world.return_removed_with_old_disk(from, 0));

    world.set_defect(FleetDefect::ReturnedReplicaAnswersClient);
    assert!(world.client_increment(usize::from(from), 0, 1).is_some());
    world.advance(30 * MS);
    let err = world
        .check()
        .expect_err("ReturnedReplicaAnswersClient must fail check");
    assert!(
        err.breaks(FleetRule::Returned),
        "expected FleetRule::Returned, got: {err}"
    );
}

#[test]
fn regression_pinned_fleet_chaos_seeds() {
    let plan = chaos_plan(360);
    for (label, cfg) in [
        (
            "retired-silence-and-learner-disk",
            chaos_seven_cfg(82_000_725),
        ),
        (
            "pre-depose-quorum-read-across-stall",
            chaos_five_cfg(81_000_156),
        ),
        (
            "cancel-during-view-change-marked-batch",
            chaos_five_cfg(81_000_191),
        ),
        ("forget-after-replace-retired", chaos_five_cfg(81_000_482)),
        (
            "concurrent-move-transfer-ping-pong",
            chaos_seven_cfg(82_001_053),
        ),
        (
            "stale-disk-return-quorum-guard",
            chaos_seven_cfg(82_000_987),
        ),
        (
            "superseded-epoch-orphan-learner-drop",
            chaos_five_cfg(81_001_256),
        ),
        (
            "read-only-superblock-inspection",
            chaos_five_cfg(81_000_015),
        ),
    ] {
        let report = held(run_fleet(cfg, &plan));
        assert_eq!(
            report.committed_sum, report.expected_sum,
            "committed counter mismatch on pinned seed {label}"
        );
    }
}

#[test]
fn negative_rule_agreement_catches_truncated_committed_tail() {
    let mut cfg = FleetConfig::calm(85_000_011, 5, 8, 3);
    cfg.client_count = 3;
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    for ci in 0..3 {
        assert!(world.client_increment(ci, 0, 10 + ci as u64).is_some());
    }
    world
        .settle(SETTLE)
        .expect("commands committed and settled");
    assert!(
        world.committed_sum() > 0 && world.committed_sum() == world.expected_sum(),
        "expected acknowledged writes on partition 0 before truncation"
    );

    // Truncate the committed tail on all active members of partition 0 so they
    // all agree on an empty log while the oracle remembers the committed LSNs
    // and acknowledged idempotency keys.
    world.truncate_committed_tail_for_test(0, Lsn::ZERO);
    world.settle(SETTLE).expect("truncated group re-settled");
    let err = world
        .check()
        .expect_err("truncated committed tail must fail check");
    assert!(
        err.breaks(FleetRule::Agreement),
        "expected FleetRule::Agreement, got: {err}"
    );
}

#[test]
fn directed_move_options_keep_and_keep_learner_and_d380_view_rebuild() {
    // Part A: `keep = true` stops after durable commit without forgetting `from`.
    let mut world = FleetWorld::new(FleetConfig::calm(86_000_001, 7, 7, 3));
    wait_primaries(&mut world, 5_000 * MS);
    assert!(world.client_increment(0, 0, 10).is_some());
    world.settle(SETTLE).expect("initial settle");
    assert!(world.client_increment(1, 0, 15).is_some());
    world.settle(SETTLE).expect("second write settle");

    let from0 = world.active_record(0).members.node(0);
    let to0 = non_member_of(&world, 0);
    assert!(
        world
            .start_move_with_options(0, from0, to0, true, false, false)
            .is_some()
    );
    wait_moves_done(&mut world, SETTLE);
    world.advance(100 * MS);
    match world.node_published(from0, 0).map(|pm| &pm.state) {
        Some(PartitionSlotState::Retired { forgotten, .. }) => {
            assert!(!forgotten, "keep=true must not auto-forget retired source");
        }
        Some(PartitionSlotState::Active(a)) => {
            assert_eq!(
                a.info.role,
                zr_cluster::MemberRole::Retired,
                "keep=true must leave source retired rather than forgotten"
            );
        }
        other => panic!("expected unforgotten retired source on keep=true, got {other:?}"),
    }
    world.settle(SETTLE).expect("settle after keep=true move");

    // Part B: `keep_learner = true` preserves the learner when `from` is removed
    // by another move (`Ends::FromGone`).
    assert!(world.client_increment(2, 1, 5).is_some());
    world.settle(SETTLE).expect("partition 1 write settle");
    let from1 = world.active_record(1).members.node(0);
    let non1: Vec<u16> = (0..7)
        .filter(|&n| !world.active_record(1).members.contains_node(n))
        .collect();
    let (to1_keep, to1_other) = (non1[0], non1[1]);
    // Cut inbound peer links into `to1_keep` before starting `m_keep` so
    // `m_keep` stays in CatchUp (never registering `Replace`) while `m_other`
    // replaces `from1 -> to1_other`.
    for m in 0..7u16 {
        if m != to1_keep {
            world.cut(m, to1_keep, true);
        }
    }
    assert!(
        world
            .start_move_with_options(1, from1, to1_keep, false, true, false)
            .is_some()
    );
    let join_deadline = world.now() + 2_000 * MS;
    while world.now() < join_deadline && !world.node_holds(to1_keep, 1) {
        world.advance(MS);
    }
    assert!(world.node_holds(to1_keep, 1), "learner must join to1_keep");
    world.advance(40 * MS);
    assert!(
        world
            .start_move_with_options(1, from1, to1_other, false, false, true)
            .is_some()
    );
    wait_moves_done(&mut world, SETTLE);
    assert!(
        world.node_holds(to1_keep, 1),
        "keep_learner=true must preserve learner after Ends::FromGone"
    );
    assert!(!world.active_record(1).members.contains_node(to1_keep));
    world.heal_links();
    world
        .settle(SETTLE)
        .expect("orphan learner swept on settle");

    // Part C: D380 log compaction triggers `view_skipped = true` on a fresh
    // learner, and `MoveAction::ViewsAndSinks` rebuilds it via async
    // `AdminCommand::RebuildView`.
    for step in 0..5 {
        assert!(world.client_increment(step % 3, 2, 10).is_some());
        world.settle(SETTLE).expect("compact write committed");
    }
    let members2: Vec<u16> = world
        .active_record(2)
        .members
        .iter()
        .map(|m| m.node)
        .collect();
    let mut compacted = 0usize;
    for m in members2 {
        if world.compact_partition_log(m, 2) {
            compacted += 1;
        }
    }
    assert!(
        compacted >= 1,
        "expected at least one member log to compact"
    );
    world.advance(60 * MS);

    let from2 = world.active_record(2).members.node(0);
    let to2 = non_member_of(&world, 2);
    assert!(world.start_move(2, from2, to2).is_some());
    wait_moves_done(&mut world, SETTLE);
    assert!(
        !world.node_view_skipped(to2, 2),
        "D380 view rebuild must clear view_skipped before completing move"
    );
    assert!(world.client_increment(0, 2, 7).is_some());
    world.settle(SETTLE).expect("post-rebuild settle");
    let report = held(world.check());
    assert_eq!(report.committed_sum, 87);
    assert_eq!(report.expected_sum, 87);
}

#[test]
fn directed_operator_add_remove_and_new_address_under_async_snapshots() {
    let mut cfg = FleetConfig::calm(86_000_002, 5, 8, 3);
    cfg.client_count = 5;
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 5_000 * MS);
    assert!(world.client_increment(0, 0, 12).is_some());
    world.settle(SETTLE).expect("initial settle");

    // 1. AddMember (3 -> 4 members).
    let added = non_member_of(&world, 0);
    assert!(world.start_add_member(0, added).is_some());
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("settle after AddMember");
    assert_eq!(world.active_record(0).members.len(), 4);
    assert!(world.active_record(0).members.contains_node(added));

    // 2. RemoveMember (4 -> 3 members, forgetting the removed node).
    let victim = world.active_record(0).members.node(0);
    assert!(world.start_remove_member(0, victim).is_some());
    wait_moves_done(&mut world, SETTLE);
    world.settle(SETTLE).expect("settle after RemoveMember");
    assert_eq!(world.active_record(0).members.len(), 3);
    assert!(!world.active_record(0).members.contains_node(victim));
    assert!(world.node_has_tombstone(victim, 0));

    // 3. RotateAddress (`MemberChange::NewAddress`) across every partition
    //    holding `rot_node` so all share the next generation and dialing the
    //    old rotated-away client address fails strictly.
    let rot_node = world.active_record(0).members.node(0);
    let old_client = world.node_client_addr(rot_node);
    let old_admin = world.node_admin_addr(rot_node);
    let holding_parts: Vec<u32> = (0..8)
        .filter(|&p| world.active_record(p).members.contains_node(rot_node))
        .collect();
    assert!(!holding_parts.is_empty());
    for p in holding_parts {
        assert!(world.start_rotate_address(p, rot_node).is_some());
    }
    wait_moves_done(&mut world, SETTLE);
    assert_eq!(world.node_addr_gen(rot_node), 1);
    assert_ne!(world.node_client_addr(rot_node), old_client);
    assert_ne!(world.node_admin_addr(rot_node), old_admin);

    // Dialing the rotated-away client address alone must fail strictly.
    let mut stale_routes = Routes::new(8, vec![old_client]);
    let stale_probe = world.probe_with_routes(&mut stale_routes, 0, false);
    assert_eq!(stale_probe.reached, None);

    // Dialing the rotated node's new address reaches primary in <= 1 hop.
    let primary0 = world.primary_node(0).expect("primary exists");
    let fresh_probe = world.probe_client_route(rot_node, 0, false);
    assert_eq!(fresh_probe.reached, Some(primary0));
    assert!(fresh_probe.hops <= 1);

    world.settle(SETTLE).expect("settle after RotateAddress");
    let report = held(world.check());
    assert_eq!(report.committed_sum, 12);
    assert_eq!(report.expected_sum, 12);
}

#[test]
fn directed_stale_primary_and_newer_target_snapshot_race_under_crashes_and_cuts() {
    let mut cfg = FleetConfig::five_by_eight(86_000_003);
    cfg.net = NetFaults::default();
    let mut world = FleetWorld::new(cfg);
    wait_primaries(&mut world, 5_000 * MS);

    for step in 0..8 {
        let _ = world.client_increment(step % 3, (step % 4) as u32, 3);
        if step == 1 {
            let from = world.active_record(0).members.node(0);
            let to = non_member_of(&world, 0);
            let _ = world.start_move(0, from, to);
        }
        if step == 2 {
            let spare = non_member_of(&world, 1);
            let _ = world.start_add_member(1, spare);
        }
        if step == 3 {
            if let Some(lead) = world.primary_node(0) {
                world.crash_node(lead);
                world.restart_node_after(lead, 60 * MS);
            }
            world.cut(0, 1, true);
        }
        if step == 5 {
            world.heal_links();
            if world.active_record(1).members.len() > 3 {
                let victim = world.active_record(1).members.node(0);
                let _ = world.start_remove_member(1, victim);
            }
        }
        world.advance(50 * MS);
    }

    world.settle(SETTLE).expect("race scenario settles");
    let report = held(world.check());
    assert_eq!(report.committed_sum, report.expected_sum);
    assert!(report.client_max_hops_seen <= MAX_HOPS);
}

#[test]
fn negative_combine_accepts_stale_view_snapshot_wipes_committed_member() {
    // Part 1: prove `FleetDefect::CombineAcceptsStaleViewSnapshot` bypasses the
    // durable-view quorum guard through the full async `admin_wire` operator
    // pipeline and causes `DropPartition` to wipe the learner.
    let mut world = FleetWorld::new(FleetConfig::calm(86_000_004, 5, 8, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    let prim0 = world.primary_node(0).expect("primary for p=0");
    let others: Vec<u16> = world
        .active_record(0)
        .members
        .iter()
        .map(|m| m.node)
        .filter(|&n| n != prim0)
        .collect();
    let (b1, b2) = (others[0], others[1]);
    let target = non_member_of(&world, 0);

    // Join `target` as learner for `prim0 -> target`, keeping it un-registered
    // while `b1, b2` move to a higher view and `prim0` stays at view 0.
    let m = world.start_move(0, prim0, target).expect("start move");
    let join_deadline = world.now() + 2_000 * MS;
    while world.now() < join_deadline && !world.node_holds(target, 0) {
        world.advance(10 * MS);
    }
    assert!(world.node_holds(target, 0), "learner must join target");
    // Isolate `prim0` so it stays at view 0 while `b1, b2` elect a new primary
    // in view >= 1; also keep `target` isolated so `m` waits in CatchUp/Views.
    world.isolate_node(target, true);
    world.cut(prim0, b1, true);
    world.cut(b1, prim0, true);
    world.cut(prim0, b2, true);
    world.cut(b2, prim0, true);
    let view_deadline = world.now() + 3_000 * MS;
    let mut new_prim = None;
    while world.now() < view_deadline {
        if let Some(p) = world.primary_node(0)
            && p != prim0
        {
            new_prim = Some(p);
            break;
        }
        world.advance(20 * MS);
    }
    let new_prim = new_prim.expect("majority [b1, b2] must elect new primary");
    // Advance commit on `[b1, b2]` while `target` is isolated so `m` cannot
    // register `Replace` before `down_member` crashes.
    assert!(world.client_increment(0, 0, 1).is_some());
    world.advance(60 * MS);
    let down_member = if new_prim == b1 { b2 } else { b1 };
    world.crash_node(down_member);
    assert!(world.cancel_move(m));

    // Without the defect, only `new_prim` holds the current view (1 < quorum 2),
    // so `MoveStep::cancel` refuses to drop `target`.
    world.advance(40 * MS);
    assert!(
        world.node_holds(target, 0),
        "healthy combine_move_snapshots must refuse to drop learner on stale member view"
    );

    // With `CombineAcceptsStaleViewSnapshot`, stale-view `prim0` is falsely
    // counted alongside `new_prim`, dispatching `DropPartition` to wipe `target`.
    world.set_defect(FleetDefect::CombineAcceptsStaleViewSnapshot);
    let drop_deadline = world.now() + 120 * MS;
    while world.now() < drop_deadline && world.node_holds(target, 0) {
        world.advance(5 * MS);
    }
    assert!(
        !world.node_holds(target, 0),
        "CombineAcceptsStaleViewSnapshot must trigger DropPartition on stale view"
    );

    // Part 2: verify `FleetWorld::check()` independently catches `DropPartition`
    // wiping an active committed member `(node, stint)` to `Empty`.
    let mut world2 = FleetWorld::new(FleetConfig::calm(86_000_005, 5, 8, 3));
    wait_primaries(&mut world2, 5_000 * MS);
    world2.settle(SETTLE).expect("initial settle");

    let prim2 = world2.primary_node(0).expect("primary for p=0");
    let backup2 = world2
        .active_record(0)
        .members
        .iter()
        .map(|m| m.node)
        .find(|&n| n != prim2)
        .expect("backup exists");
    let backup2_stint = world2.active_record(0).members.stint(
        world2
            .active_record(0)
            .members
            .position_of_node(backup2)
            .expect("pos"),
    );
    let target2 = non_member_of(&world2, 0);
    assert!(world2.start_move(0, backup2, target2).is_some());
    let join_deadline2 = world2.now() + 2_000 * MS;
    while world2.now() < join_deadline2 && !world2.node_holds(target2, 0) {
        world2.advance(10 * MS);
    }
    assert!(world2.node_holds(target2, 0));
    // Wait until `target2` has caught up and `HandOut` fires (polling at 10 us,
    // below `NetFaults::none()`'s 50 us minimum wire latency) so we cut off
    // `target2` before `Prepare` of the marked entry arrives; `{prim2, other}`
    // then commit epoch 1 containing `target2` while `target2` stays a local
    // `Learner` with `can_drop_partition() == Ok(())`.
    let reg_deadline2 = world2.now() + 2_000 * MS;
    while world2.now() < reg_deadline2
        && !world2
            .node_published(prim2, 0)
            .and_then(|p| p.active())
            .is_some_and(|a| {
                a.info.open_entry.is_some() || a.info.pending.as_ref().is_some_and(|p| p.handed_out)
            })
        && world2.active_record(0).epoch == 0
    {
        world2.advance(10_000);
    }
    world2.isolate_node(target2, true);
    let commit_deadline2 = world2.now() + 5_000 * MS;
    while world2.now() < commit_deadline2 && world2.active_record(0).epoch == 0 {
        world2.advance(20 * MS);
    }
    assert_eq!(world2.active_record(0).epoch, 1);
    assert!(world2.active_record(0).members.contains_node(target2));
    assert!(
        world2.try_drop_learner(0, target2, backup2, backup2_stint),
        "isolated learner lacking marked entry can be wiped by DropPartition"
    );
    let err = world2
        .check()
        .expect_err("wiping a committed active member via DropPartition must fail check");
    assert!(
        err.breaks(FleetRule::Agreement),
        "expected FleetRule::Agreement, got: {err}"
    );
}

#[test]
fn lost_disk_wipes_multi_partition_holder_hint_tombstone_and_learner_and_recovers() {
    let mut world = FleetWorld::new(FleetConfig::calm(86_000_001, 5, 8, 3));
    wait_primaries(&mut world, 5_000 * MS);
    world.settle(SETTLE).expect("initial settle");

    let victim = 0u16;
    let initial_parts: Vec<u32> = (0..world.config().partitions)
        .filter(|&p| world.active_record(p).members.contains_node(victim))
        .collect();
    assert!(
        initial_parts.len() >= 3,
        "victim must hold multiple partitions initially"
    );

    // Move one partition off `victim` so it holds a forgotten tombstone.
    let tomb_part = initial_parts[0];
    let tomb_to = non_member_of(&world, tomb_part);
    world
        .start_move(tomb_part, victim, tomb_to)
        .expect("start move to create tombstone");
    world
        .settle(SETTLE)
        .expect("tombstone move settled before lost disk");
    assert!(
        world.node_has_tombstone(victim, tomb_part),
        "victim must retain forgotten tombstone before disk loss"
    );

    // Commit writes across `victim`'s remaining held partitions and persist `fleet.hints`.
    let held_parts: Vec<u32> = (0..world.config().partitions)
        .filter(|&p| world.active_record(p).members.contains_node(victim))
        .collect();
    assert!(
        held_parts.len() >= 2,
        "victim must still hold multiple active partitions before disk loss"
    );
    for (idx, &p) in held_parts.iter().enumerate() {
        world.client_increment(idx % world.config().client_count, p, (idx as u64) + 1);
    }
    world
        .settle(SETTLE)
        .expect("writes on victim's held partitions settled");
    world.flush_hints(victim);
    let tomb_hint_epoch = world
        .table(victim)
        .get(tomb_part)
        .expect("tomb_part table entry before disk loss")
        .entry()
        .epoch();
    assert!(
        tomb_hint_epoch >= 1,
        "expected moved epoch in victim's persisted table before disk loss"
    );

    // Start a move onto `victim` and isolate it so its learner stays in-flight prior to Register.
    let learner_part = (0..world.config().partitions)
        .find(|&p| p != tomb_part && !world.active_record(p).members.contains_node(victim))
        .expect("non-held partition for learner");
    let learner_from = world.active_record(learner_part).members.node(0);
    world.isolate_node(victim, true);
    let _move_id = world
        .start_move(learner_part, learner_from, victim)
        .expect("start in-flight learner move");
    let join_deadline = world.now() + 5_000 * MS;
    let mut old_learner_stint = None;
    while world.now() < join_deadline {
        if let Some(learner) = world.node_learners(victim).get(&learner_part) {
            old_learner_stint = Some(learner.stint());
            break;
        }
        world.advance(10 * MS);
    }
    let old_learner_stint = old_learner_stint.expect("victim must hold an in-flight learner");
    assert!(
        !world
            .active_record(learner_part)
            .members
            .contains_node(victim),
        "learner must still be uncommitted prior to Register"
    );
    assert!(
        world.node_has_tombstone(victim, tomb_part),
        "tombstone must exist immediately before disk loss"
    );
    assert!(
        held_parts.iter().all(|&p| world.node_holds(victim, p)),
        "victim must hold multiple active partitions immediately before disk loss"
    );

    assert!(
        world.lose_node_disk(victim),
        "victim must be eligible to lose its disk"
    );
    assert_eq!(world.report().lost_disks, 1);

    // Heal and restart `victim` empty; verify all partition data, tombstone, learner, and hints are gone.
    world.heal_links();
    world.restart_node(victim);
    assert_eq!(
        world.node_partition_count(victim),
        0,
        "restarted victim must have zero partitions on disk"
    );
    assert!(
        !world.node_has_tombstone(victim, tomb_part),
        "forgotten tombstone must be wiped by disk loss"
    );
    assert!(
        !world.node_learners(victim).contains_key(&learner_part),
        "in-flight learner must be wiped by disk loss"
    );
    let post_wipe_epoch = world
        .table(victim)
        .get(tomb_part)
        .expect("formation entry from fresh fleet.block")
        .entry()
        .epoch();
    assert_eq!(
        post_wipe_epoch, 0,
        "persisted fleet.hints must be wiped by disk loss"
    );

    // Verify the in-flight move re-joins `victim` under a fresh stint.
    let rejoin_deadline = world.now() + 10_000 * MS;
    let mut rejoined_stint = None;
    while world.now() < rejoin_deadline {
        if let Some(learner) = world.node_learners(victim).get(&learner_part)
            && learner.stint() != old_learner_stint
        {
            rejoined_stint = Some(learner.stint());
            break;
        }
        if let Some(member) = world
            .active_record(learner_part)
            .members
            .iter()
            .find(|m| m.node == victim)
            && member.stint != old_learner_stint
        {
            rejoined_stint = Some(member.stint);
            break;
        }
        world.advance(10 * MS);
    }
    let rejoined_stint =
        rejoined_stint.expect("in-flight learner move must re-join victim under a fresh stint");

    // Settle must finish the re-joined move and replace all of `victim`'s lost active replicas.
    world
        .settle(SETTLE)
        .expect("fleet must recover after lost disk");
    for &p in &held_parts {
        assert!(
            !world.active_record(p).members.contains_node(victim),
            "lost active replica on p={p} must be replaced off victim"
        );
    }
    assert!(
        world
            .active_record(learner_part)
            .members
            .iter()
            .any(|m| m.node == victim && m.stint == rejoined_stint),
        "victim must hold learner_part under the fresh rejoined stint"
    );
    assert!(world.node_holds(victim, learner_part));

    // Move one replaced partition back onto `victim` under a fresh stint.
    let back_part = held_parts[0];
    let back_from = world.active_record(back_part).members.node(0);
    world
        .start_move(back_part, back_from, victim)
        .expect("start move back onto victim");
    world
        .settle(SETTLE)
        .expect("move back onto victim must settle");
    let back_member = world
        .active_record(back_part)
        .members
        .iter()
        .find(|m| m.node == victim)
        .expect("victim must rejoin back_part");
    assert_ne!(
        back_member.stint, 0,
        "victim must return to back_part under a fresh stint"
    );
    assert!(world.node_holds(victim, back_part));

    let report = held(world.check());
    assert_eq!(report.lost_disks, 1);
    assert_eq!(report.committed_sum, report.expected_sum);
}
