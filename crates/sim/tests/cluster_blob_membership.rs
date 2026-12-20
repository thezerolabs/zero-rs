//! End-to-end deterministic `ClusterWorld` simulation tests for replicated
//! blobs across membership changes: replace, shrink with dead member, 1-node
//! grow/shrink, pair replace, 4-node group with 1 down, primary self-removal,
//! concurrent uploads across staying-primary adoption, and multi-seed chaos.
//!
//! Environment overrides for the multi-seed chaos test:
//! `ZR_SIM_SEED` runs one seed alone; `ZR_SIM_SEEDS` sets how many seeds run
//! (default 8); `ZR_SIM_STEPS` sets how many steps each seed runs (default
//! 300).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use bytes::Bytes;
use zero_rs_sim::{
    BlobChunkDamage, BlobWorldConfig, CLUSTER_BLOB_DIR, ClusterConfig, ClusterWorld, NetFaults,
};
use zr_base::Rng;
use zr_blob::verify_blobs;
use zr_cluster::{
    ChangeAccepted, ChangeError, DEFAULT_CHANGE_HOLD, GroupRecord, JoinDecision, MemberChange,
    MemberRole, Role,
};
use zr_core::{BlobRef, IdemKey, Lsn, Nanos, Refusal, RefusalCode};
use zr_engine::Outcome;
use zr_testkit::inbox::Command;

const MS: Nanos = 1_000_000;
const DEFAULT_SEEDS: u64 = 8;
const DEFAULT_STEPS: u64 = 300;

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn calm_pool_config(seed: u64, replicas: u16, spares: &[u16]) -> ClusterConfig {
    let mut cfg = ClusterConfig::with_spares(seed, replicas, spares);
    cfg.net = NetFaults {
        latency: (200_000, 500_000),
        ..NetFaults::none()
    };
    cfg.max_drift_ppm = 0;
    cfg.max_offset = 0;
    cfg.snapshot_every = u64::MAX;
    cfg
}

fn calm_blob_config() -> BlobWorldConfig {
    BlobWorldConfig {
        blob_ttl: 60_000 * MS,
        sweep_every: 2_000 * MS,
        retry: 20 * MS,
        pause: 80 * MS,
        offer_timeout: 2_000 * MS,
        load_timeout: 2_000 * MS,
        pin_slack: 1,
        ..BlobWorldConfig::default()
    }
}

fn make_body(tag: u8, len: usize) -> Bytes {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(tag.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8));
    }
    Bytes::from(out)
}

#[track_caller]
fn wait_primary(world: &mut ClusterWorld, within: Nanos) -> usize {
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(p) = world.primary() {
            // Give the primary's standby/engine one short step to promote.
            world.advance(5 * MS);
            if world.primary() == Some(p) {
                return p;
            }
        }
        world.advance(2 * MS);
    }
    panic!("no primary elected within {} ms", within / MS);
}

#[track_caller]
fn wait_upload(world: &mut ClusterWorld, id: u64, within: Nanos) -> Result<BlobRef, Refusal> {
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(res) = world.take_blob_stored(id) {
            return res;
        }
        world.advance(2 * MS);
    }
    panic!("upload {id} did not finish within {} ms", within / MS);
}

#[track_caller]
fn upload_ok(world: &mut ClusterWorld, slot: usize, data: Bytes, within: Nanos) -> BlobRef {
    let id = world
        .store_blob(slot, data)
        .expect("primary upload accepted");
    match wait_upload(world, id, within) {
        Ok(blob) => blob,
        Err(r) => panic!("upload on slot {slot} failed: {r:?}"),
    }
}

#[track_caller]
fn load_bytes(world: &mut ClusterWorld, slot: usize, blob: BlobRef, within: Nanos) -> Bytes {
    let id = world.load_blob(slot, blob).expect("load accepted");
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(res) = world.take_blob_loaded(id) {
            return res.unwrap_or_else(|r| panic!("load on slot {slot} failed: {r:?}"));
        }
        world.advance(2 * MS);
    }
    panic!("load {id} on slot {slot} timed out");
}

#[track_caller]
fn commit_deliver(
    world: &mut ClusterWorld,
    mailbox: &[u8],
    idem: u128,
    blob: BlobRef,
    within: Nanos,
) -> (usize, Lsn) {
    let deadline = world.now() + within;
    while world.now() < deadline {
        let Some(p) = world.primary() else {
            world.advance(2 * MS);
            continue;
        };
        let Some(tok) =
            world.deliver_inbox(p, mailbox, Some(IdemKey(idem)), Command::Deliver(blob))
        else {
            world.advance(2 * MS);
            continue;
        };
        let step_deadline = (world.now() + 500 * MS).min(deadline);
        while world.now() < step_deadline {
            if let Some(out) = world.take_inbox_outcome(tok) {
                match out {
                    Outcome::Accepted { position, .. } => return (p, position.lsn),
                    Outcome::Refused(r)
                        if matches!(
                            r.code,
                            RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Stopped
                        ) =>
                    {
                        break;
                    }
                    other => panic!("unexpected inbox outcome: {other:?}"),
                }
            }
            world.advance(2 * MS);
        }
        world.advance(5 * MS);
    }
    panic!("deliver {blob} did not commit within {} ms", within / MS);
}

#[track_caller]
fn wait_epoch(world: &mut ClusterWorld, target_epoch: u32, within: Nanos) -> GroupRecord {
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(rec) = world.active_record().cloned()
            && rec.epoch >= target_epoch
        {
            let all_at_epoch = rec.members.iter().all(|m| {
                world.replica_by_id(m.node).is_some_and(|r| {
                    r.epoch() >= target_epoch && r.member_role() == MemberRole::Member
                })
            });
            if all_at_epoch {
                return rec;
            }
        }
        world.advance(2 * MS);
    }
    panic!(
        "group did not reach epoch {target_epoch} within {} ms (active={:?})",
        within / MS,
        world.active_record().map(|r| r.epoch)
    );
}

#[track_caller]
fn propose_until_accepted(world: &mut ClusterWorld, change: MemberChange, within: Nanos) {
    let deadline = world.now() + within;
    while world.now() < deadline {
        let Some(p_node) = world.primary_node() else {
            world.advance(5 * MS);
            continue;
        };
        match world.propose_change(p_node, change.clone(), DEFAULT_CHANGE_HOLD) {
            Ok(ChangeAccepted::UnderWay | ChangeAccepted::Done) => return,
            Err(
                ChangeError::NotPrimary { .. }
                | ChangeError::AnotherInProgress
                | ChangeError::HandedOut
                | ChangeError::EntryOpen,
            ) => {
                world.advance(5 * MS);
            }
            Err(e) => panic!("unexpected propose_change error: {e:?}"),
        }
    }
    panic!(
        "propose_change did not get accepted within {} ms",
        within / MS
    );
}

#[track_caller]
fn assert_active_blob_dirs_clean(world: &ClusterWorld) {
    let rec = world.active_record().expect("active record exists");
    for m in rec.members.iter() {
        let slot = world.slot(m.node).expect("member slot exists");
        let report = verify_blobs(world.disk(slot).dir(CLUSTER_BLOB_DIR).as_ref(), false)
            .unwrap_or_else(|e| panic!("verify_blobs on node {} failed: {e}", m.node));
        assert!(
            report.is_clean(),
            "node {} blob store not clean: {:?}",
            m.node,
            report.findings
        );
    }
}

#[test]
fn replace_three_node_group_copies_blob_from_surviving_pair_to_fresh_learner_at_base_zero() {
    let cfg = calm_pool_config(1001, 3, &[3]);
    let mut world = ClusterWorld::served_blobs(cfg, calm_blob_config());
    world.set_blob_auto_stamp(false);

    let p = wait_primary(&mut world, 2_000 * MS);
    let p_node = world.node_id(p);
    let b1_slot = (p + 1) % 3;
    let b2_slot = (p + 2) % 3;
    let b2_node = world.node_id(b2_slot);

    // Non-primary backup refuses uploads with NotLeader.
    let refused = world
        .store_blob(b1_slot, make_body(0xaa, 512))
        .expect_err("backup must refuse uploads");
    assert_eq!(refused.code, RefusalCode::NotLeader);

    // Upload and commit B1 across all three members.
    let body1 = make_body(0x11, 5_000);
    let blob1 = upload_ok(&mut world, p, body1.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"alice", 1, blob1, 2_000 * MS);

    // Isolate b1 so staged blob B2 is held ONLY on {p, b2} (NOT on b1!).
    world.isolate(b1_slot, true);
    let body2 = make_body(0x22, 6_000);
    let blob2 = upload_ok(&mut world, p, body2.clone(), 2_000 * MS);
    assert!(world.blob_stat_local(p, &blob2).is_some());
    assert!(world.blob_stat_local(b2_slot, &blob2).is_some());
    assert!(world.blob_stat_local(b1_slot, &blob2).is_none());
    world.heal_links();

    // Crash b2 (C) permanently before Replace(b2 -> 3) so only {p, b1} are live!
    world.crash(b2_slot);

    // Join fresh learner 3 at base == 0: it MUST start NotWhole even at base == 0!
    let rec0 = world.active_record().cloned().unwrap();
    let stint3 = world.next_stint();
    world
        .join_learner(3, stint3, rec0)
        .expect("learner 3 joins");
    let slot3 = world.slot(3).unwrap();
    assert!(
        !world.blob_whole(slot3),
        "fresh learner 3 must start NotWhole at base == 0"
    );

    // Replace dead b2 with learner 3: Clause 3 must copy both B1 and B2 before
    // handoff while b2 remains crashed.
    propose_until_accepted(
        &mut world,
        MemberChange::Replace {
            old_node: b2_node,
            old_stint: 0,
            new: ClusterConfig::member_for(3, stint3),
        },
        2_000 * MS,
    );
    let rec1 = wait_epoch(&mut world, 1, 10_000 * MS);
    assert_eq!(rec1.members.len(), 3);
    assert!(rec1.members.position_of(3, stint3).is_some());
    assert!(rec1.members.position_of_node(b2_node).is_none());
    // While dead C (b2) stayed down, both B (b1) and fresh learner D (3) MUST
    // already hold staged B2 locally before epoch-1 adoption.
    assert!(
        world.blob_stat_local(b1_slot, &blob2).is_some(),
        "surviving backup b1 must hold staged B2 before epoch 1"
    );
    assert!(
        world.blob_stat_local(slot3, &blob2).is_some(),
        "fresh learner 3 must hold staged B2 before epoch 1"
    );

    // Bring old member b2 back so it learns epoch 1, retires, and switches to
    // stateless retired mode.
    world.restart(b2_slot);
    let deadline = world.now() + 3_000 * MS;
    while !world.retire_stateless(b2_node, false) && world.now() < deadline {
        world.advance(5 * MS);
    }
    assert!(
        world.replica_by_id(b2_node).is_none(),
        "retired node {b2_node} switched to stateless retired"
    );

    // Commit a fact naming B2 in epoch 1 (after b2 is completely gone!).
    commit_deliver(&mut world, b"bob", 2, blob2, 2_000 * MS);
    world.settle_blobs(10_000 * MS).expect("epoch 1 settles");

    for node in [p_node, world.node_id(b1_slot), 3] {
        let slot = world.slot(node).unwrap();
        assert!(world.blob_whole(slot), "node {node} must be whole");
        assert_eq!(load_bytes(&mut world, slot, blob1, 2_000 * MS), body1);
        assert_eq!(load_bytes(&mut world, slot, blob2, 2_000 * MS), body2);
    }
    assert_active_blob_dirs_clean(&world);
    world.check().expect("all cluster and blob rules hold");
}

#[test]
fn shrink_three_to_two_with_removed_member_dead_never_deadlocks_wholeness() {
    let cfg = calm_pool_config(1002, 3, &[]);
    let mut world = ClusterWorld::served_blobs(cfg, calm_blob_config());
    world.set_blob_auto_stamp(false);

    let p = wait_primary(&mut world, 2_000 * MS);
    let keep_slot = (p + 1) % 3;
    let dead_slot = (p + 2) % 3;
    let dead_node = world.node_id(dead_slot);

    // Isolate keep_slot so staged blob B1 is held ONLY on {p, dead_slot}.
    world.isolate(keep_slot, true);
    let body1 = make_body(0x33, 4_500);
    let blob1 = upload_ok(&mut world, p, body1.clone(), 2_000 * MS);
    assert!(world.blob_stat_local(p, &blob1).is_some());
    assert!(world.blob_stat_local(dead_slot, &blob1).is_some());
    assert!(world.blob_stat_local(keep_slot, &blob1).is_none());
    world.heal_links();

    // Crash dead_slot permanently BEFORE registering Remove(dead_node).
    world.crash(dead_slot);

    // Shrink {p, keep, dead} -> {p, keep} with dead_slot down: Clause 3
    // QuestionRound must complete without dropping `self.whole` and must copy
    // B1 from `p` to `keep_slot` before handoff!
    propose_until_accepted(
        &mut world,
        MemberChange::Remove {
            node: dead_node,
            stint: 0,
        },
        2_000 * MS,
    );
    let rec1 = wait_epoch(&mut world, 1, 10_000 * MS);
    assert_eq!(rec1.members.len(), 2);
    assert!(rec1.members.position_of_node(dead_node).is_none());

    // `keep_slot` MUST already hold B1 locally as a result of Clause 3!
    assert!(
        world.blob_stat_local(keep_slot, &blob1).is_some(),
        "keep_slot must have pulled staged B1 from primary during Clause 3"
    );

    // Commit B1 in epoch 1, settle on the surviving pair, and verify both hold B1.
    commit_deliver(&mut world, b"alice", 1, blob1, 2_000 * MS);
    world.settle_blobs(10_000 * MS).expect("pair settles");
    assert_eq!(load_bytes(&mut world, p, blob1, 2_000 * MS), body1);
    assert_eq!(load_bytes(&mut world, keep_slot, blob1, 2_000 * MS), body1);
    assert_active_blob_dirs_clean(&world);
    world.check().expect("rules hold");
}

#[test]
fn single_node_grows_to_pair_and_shrinks_back_with_blobs() {
    let cfg = calm_pool_config(1003, 1, &[1]);
    let mut world = ClusterWorld::served_blobs(cfg, calm_blob_config());
    world.set_blob_auto_stamp(false);

    let p0 = wait_primary(&mut world, 2_000 * MS);
    assert_eq!(p0, 0);

    // Upload and commit B0 on 1-node group {0}.
    let body0 = make_body(0x41, 3_000);
    let blob0 = upload_ok(&mut world, 0, body0.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"alice", 1, blob0, 2_000 * MS);

    // Grow {0} -> {0, 1}.
    let rec0 = world.active_record().cloned().unwrap();
    let stint1 = world.next_stint();
    world
        .join_learner(1, stint1, rec0)
        .expect("learner 1 joins");
    let slot1 = world.slot(1).unwrap();
    assert!(!world.blob_whole(slot1));
    propose_until_accepted(
        &mut world,
        MemberChange::Add(ClusterConfig::member_for(1, stint1)),
        2_000 * MS,
    );
    let rec1 = wait_epoch(&mut world, 1, 10_000 * MS);
    assert_eq!(rec1.members.len(), 2);

    // Upload and commit B1 on pair {0, 1} (R1 quorum = 2 of 2).
    let p1 = wait_primary(&mut world, 2_000 * MS);
    let body1 = make_body(0x42, 4_000);
    let blob1 = upload_ok(&mut world, p1, body1.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"alice", 2, blob1, 2_000 * MS);
    assert_eq!(load_bytes(&mut world, slot1, blob0, 2_000 * MS), body0);
    assert_eq!(load_bytes(&mut world, slot1, blob1, 2_000 * MS), body1);

    // Shrink {0, 1} -> {0}.
    propose_until_accepted(
        &mut world,
        MemberChange::Remove {
            node: 1,
            stint: stint1,
        },
        2_000 * MS,
    );
    let rec2 = wait_epoch(&mut world, 2, 10_000 * MS);
    assert_eq!(rec2.members.len(), 1);
    assert!(rec2.members.position_of_node(0).is_some());

    // Upload and commit B2 on 1-node group {0}.
    let p2 = wait_primary(&mut world, 2_000 * MS);
    assert_eq!(p2, 0);
    let body2 = make_body(0x43, 2_500);
    let blob2 = upload_ok(&mut world, 0, body2.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"alice", 3, blob2, 2_000 * MS);

    world
        .settle_blobs(10_000 * MS)
        .expect("single node settles");
    assert_eq!(load_bytes(&mut world, 0, blob0, 2_000 * MS), body0);
    assert_eq!(load_bytes(&mut world, 0, blob1, 2_000 * MS), body1);
    assert_eq!(load_bytes(&mut world, 0, blob2, 2_000 * MS), body2);
    assert_active_blob_dirs_clean(&world);
    world.check().expect("rules hold");
}

#[test]
fn pair_replaces_member_and_four_node_group_tolerates_one_down() {
    // Part A: Formation {0} grows to pair {0, 1}, then replaces 1 -> 2 ({0, 2}).
    let cfg = calm_pool_config(1004, 1, &[1, 2]);
    let mut world = ClusterWorld::served_blobs(cfg, calm_blob_config());
    world.set_blob_auto_stamp(false);

    let _ = wait_primary(&mut world, 2_000 * MS);
    let rec0 = world.active_record().cloned().unwrap();
    let stint1 = world.next_stint();
    world
        .join_learner(1, stint1, rec0)
        .expect("learner 1 joins");
    propose_until_accepted(
        &mut world,
        MemberChange::Add(ClusterConfig::member_for(1, stint1)),
        2_000 * MS,
    );
    let rec1 = wait_epoch(&mut world, 1, 10_000 * MS);
    assert_eq!(rec1.members.len(), 2);

    let p = wait_primary(&mut world, 2_000 * MS);
    let body = make_body(0x51, 5_120);
    let blob = upload_ok(&mut world, p, body.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"alice", 1, blob, 2_000 * MS);

    let stint2 = world.next_stint();
    world
        .join_learner(2, stint2, rec1)
        .expect("learner 2 joins");
    propose_until_accepted(
        &mut world,
        MemberChange::Replace {
            old_node: 1,
            old_stint: stint1,
            new: ClusterConfig::member_for(2, stint2),
        },
        2_000 * MS,
    );
    let rec2 = wait_epoch(&mut world, 2, 10_000 * MS);
    assert_eq!(rec2.members.len(), 2);
    assert!(rec2.members.position_of(2, stint2).is_some());

    world.settle_blobs(10_000 * MS).expect("pair settles");
    for node in [0u16, 2] {
        let slot = world.slot(node).unwrap();
        assert_eq!(load_bytes(&mut world, slot, blob, 2_000 * MS), body);
    }
    assert_active_blob_dirs_clean(&world);
    world.check().expect("pair replace rules hold");

    // Part B: Formation {0, 1, 2} grows to 4-node group {0, 1, 2, 3}; with 1
    // down, R1 uploads (q=3) and R2 absence (w=2) both succeed.
    let cfg4 = calm_pool_config(1005, 3, &[3]);
    let mut w4 = ClusterWorld::served_blobs(cfg4, calm_blob_config());
    w4.set_blob_auto_stamp(false);

    let _ = wait_primary(&mut w4, 2_000 * MS);
    let rec4_0 = w4.active_record().cloned().unwrap();
    let stint3 = w4.next_stint();
    w4.join_learner(3, stint3, rec4_0).expect("learner 3 joins");
    propose_until_accepted(
        &mut w4,
        MemberChange::Add(ClusterConfig::member_for(3, stint3)),
        2_000 * MS,
    );
    let rec4_1 = wait_epoch(&mut w4, 1, 10_000 * MS);
    assert_eq!(rec4_1.members.len(), 4);

    let p4 = wait_primary(&mut w4, 2_000 * MS);
    let down_slot = (p4 + 3) % 4;
    let body_a = make_body(0x52, 4_096);
    let blob_a = upload_ok(&mut w4, p4, body_a.clone(), 2_000 * MS);
    commit_deliver(&mut w4, b"alice", 1, blob_a, 2_000 * MS);

    // Take 1 of 4 down: R1 quorum = 3 still succeeds, and R2 missing (w(4) = 2) resolves!
    w4.crash(down_slot);
    let p4_live = wait_primary(&mut w4, 2_000 * MS);
    let body_b = make_body(0x53, 3_500);
    let blob_b = upload_ok(&mut w4, p4_live, body_b.clone(), 2_000 * MS);
    commit_deliver(&mut w4, b"alice", 2, blob_b, 2_000 * MS);

    let ghost = BlobRef {
        hash: [0xCD; 32],
        len: 99,
    };
    commit_deliver(&mut w4, b"alice", 3, ghost, 2_000 * MS);
    let deadline = w4.now() + 5_000 * MS;
    while w4.blob_missing(p4_live) < 1 && w4.now() < deadline {
        w4.advance(5 * MS);
    }
    assert_eq!(
        w4.blob_missing(p4_live),
        1,
        "4-node group with 1 down must resolve R2 missing via w(4) = 2"
    );

    // Bring down_slot back; R3 sync (w(4) = 2) and catch-up settle cleanly.
    w4.restart(down_slot);
    w4.settle_blobs(10_000 * MS).expect("4-node group settles");
    for s in 0..4 {
        assert_eq!(load_bytes(&mut w4, s, blob_a, 2_000 * MS), body_a);
        assert_eq!(load_bytes(&mut w4, s, blob_b, 2_000 * MS), body_b);
    }
    assert_active_blob_dirs_clean(&w4);
    w4.check().expect("4-node rules hold");
}

#[test]
fn primary_self_removal_and_concurrent_uploads_across_adoption() {
    // Part A: Primary self-removal {0, 1, 2} -> {1, 2, 3} with concurrent uploads!
    let cfg = calm_pool_config(1006, 3, &[3]);
    let mut world = ClusterWorld::served_blobs(cfg, calm_blob_config());
    world.set_blob_auto_stamp(false);

    let p = wait_primary(&mut world, 2_000 * MS);
    let p_node = world.node_id(p);
    let body0 = make_body(0x61, 16_384);
    let blob0 = upload_ok(&mut world, p, body0.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"alice", 1, blob0, 2_000 * MS);

    let rec0 = world.active_record().cloned().unwrap();
    let stint3 = world.next_stint();
    world
        .join_learner(3, stint3, rec0)
        .expect("learner 3 joins");
    propose_until_accepted(
        &mut world,
        MemberChange::Replace {
            old_node: p_node,
            old_stint: 0,
            new: ClusterConfig::member_for(3, stint3),
        },
        2_000 * MS,
    );

    // Issue concurrent uploads on the primary while its own removal is in flight!
    // Every answered upload must satisfy BOTH `current` and `next` (without counting
    // `p_node` toward `next`), enforced continuously by ClusterWorld's dual-list oracle.
    let mut pending = Vec::new();
    let mut answered = Vec::new();
    for k in 0..6u8 {
        if let Some(cur_p) = world.primary() {
            let body = make_body(0x70 + k, 1_024 + usize::from(k) * 128);
            if let Ok(id) = world.store_blob(cur_p, body.clone()) {
                pending.push((id, body));
            }
        }
        world.advance(MS);
    }
    let rec1 = wait_epoch(&mut world, 1, 10_000 * MS);
    assert!(rec1.members.position_of_node(p_node).is_none());
    assert!(rec1.members.position_of(3, stint3).is_some());

    for (id, body) in pending {
        if let Ok(blob) = wait_upload(&mut world, id, 3_000 * MS) {
            answered.push((blob, body));
        }
    }
    assert!(
        !answered.is_empty(),
        "at least one concurrent upload must complete during primary self-removal dual-list window"
    );

    // Retire and completely wipe the former primary's partition!
    let deadline = world.now() + 3_000 * MS;
    while world.drop_partition(p_node).is_err() && world.now() < deadline {
        world.advance(5 * MS);
    }
    assert!(world.replica_by_id(p_node).is_none());

    // Every upload answered during primary self-removal MUST survive on the new group!
    for (next_idem, (blob, _)) in (10u128..).zip(&answered) {
        commit_deliver(&mut world, b"alice", next_idem, *blob, 2_000 * MS);
    }
    world.settle_blobs(10_000 * MS).expect("new group settles");
    for m in rec1.members.iter() {
        let slot = world.slot(m.node).unwrap();
        assert_eq!(load_bytes(&mut world, slot, blob0, 2_000 * MS), body0);
        for (blob, body) in &answered {
            assert_eq!(load_bytes(&mut world, slot, *blob, 2_000 * MS), *body);
        }
    }
    assert_active_blob_dirs_clean(&world);
    world.check().expect("self-removal rules hold");

    // Part B: Staying-primary adoption ({0, 1, 2} -> {0, 1, 2, 3}) with concurrent uploads.
    let cfg_stay = calm_pool_config(1007, 3, &[3]);
    let mut w_stay = ClusterWorld::served_blobs(cfg_stay, calm_blob_config());
    w_stay.set_blob_auto_stamp(false);
    let ps = wait_primary(&mut w_stay, 2_000 * MS);
    let stay_seed_body = make_body(0x62, 16_384);
    let stay_seed_blob = upload_ok(&mut w_stay, ps, stay_seed_body, 2_000 * MS);
    commit_deliver(&mut w_stay, b"stay", 1, stay_seed_blob, 2_000 * MS);

    let rec_s0 = w_stay.active_record().cloned().unwrap();
    let stint_s3 = w_stay.next_stint();
    w_stay
        .join_learner(3, stint_s3, rec_s0)
        .expect("learner 3 joins");
    propose_until_accepted(
        &mut w_stay,
        MemberChange::Add(ClusterConfig::member_for(3, stint_s3)),
        2_000 * MS,
    );
    let mut stay_pending = Vec::new();
    for k in 0..8u8 {
        if let Some(cur_p) = w_stay.primary() {
            let body = make_body(0x80 + k, 1_024 + usize::from(k) * 128);
            if let Ok(id) = w_stay.store_blob(cur_p, body.clone()) {
                stay_pending.push((id, body));
            }
        }
        w_stay.advance(MS);
    }
    let rec_s1 = wait_epoch(&mut w_stay, 1, 10_000 * MS);
    assert_eq!(rec_s1.members.len(), 4);
    assert_eq!(
        wait_primary(&mut w_stay, 2_000 * MS),
        ps,
        "stay_primary adoption keeps the same primary into epoch 1"
    );
    let mut idem = 10u128;
    let mut stay_answered = Vec::new();
    for (id, body) in stay_pending {
        if let Ok(blob) = wait_upload(&mut w_stay, id, 3_000 * MS) {
            commit_deliver(&mut w_stay, b"stay", idem, blob, 2_000 * MS);
            idem += 1;
            stay_answered.push((blob, body));
        }
    }
    assert!(
        !stay_answered.is_empty(),
        "at least one concurrent upload must complete during stay-primary adoption dual-list window"
    );
    w_stay
        .settle_blobs(10_000 * MS)
        .expect("4-node stay settles");
    for m in rec_s1.members.iter() {
        let slot = w_stay.slot(m.node).unwrap();
        for (blob, body) in &stay_answered {
            assert_eq!(load_bytes(&mut w_stay, slot, *blob, 2_000 * MS), *body);
        }
    }
    assert_active_blob_dirs_clean(&w_stay);
    w_stay.check().expect("stay-primary adoption rules hold");
}

#[derive(Default)]
struct ChaosStats {
    uploads_answered: u64,
    commands_committed: u64,
    loads_succeeded: u64,
    non_primary_refused: u64,
    epochs_advanced: u64,
}

fn run_membership_blob_chaos_seed(seed: u64, steps: u64) -> Result<ChaosStats, String> {
    let mut rng = Rng::new(seed ^ 0x51a0_b10b_0000_0001);
    let spares = [3u16, 4u16];
    let mut cfg = ClusterConfig::with_spares(seed, 3, &spares);
    cfg.max_offset = 200 * MS;
    cfg.snapshot_every = rng.range(10, 24);
    let blob_ttl = rng.range(800 * MS, 2_500 * MS);
    let bcfg = BlobWorldConfig {
        chunk: [512, 1024, 2048][rng.below(3) as usize],
        window: [1, 2, 4][rng.below(3) as usize],
        incoming: 3,
        retry: 20 * MS,
        pause: 100 * MS,
        offer_timeout: 800 * MS,
        load_timeout: 800 * MS,
        blob_ttl,
        sweep_every: rng.range(80 * MS, 250 * MS),
        pin_slack: 2,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    world.damage_blob_chunks((1, 30), BlobChunkDamage::Mixed);

    let all_nodes = [0u16, 1, 2, 3, 4];
    let mut stats = ChaosStats::default();
    let mut next_idem = 1u128;
    let mut pending_uploads: Vec<(u64, Bytes, Option<u64>)> = Vec::new();
    let mut answered: Vec<(BlobRef, Bytes, Option<u64>)> = Vec::new();
    let mut pending_cmds: Vec<(u64, BlobRef, Bytes, Option<u64>)> = Vec::new();
    let mut committed_live: Vec<(BlobRef, Bytes)> = Vec::new();
    let mut pending_loads: Vec<(u64, BlobRef, Bytes)> = Vec::new();
    let mut partition_until: Option<(Nanos, usize)> = None;
    let mut addr_port: u16 = 19_000;

    for step in 0..steps {
        let dt = rng.range(2 * MS, 15 * MS);
        world.advance(dt);

        // Drain completed uploads.
        let mut keep_up = Vec::new();
        for (id, body, min_exp) in pending_uploads.drain(..) {
            match world.take_blob_stored(id) {
                Some(Ok(blob)) => {
                    stats.uploads_answered += 1;
                    if answered.len() < 96 {
                        answered.push((blob, body, min_exp));
                    }
                }
                Some(Err(_)) => {}
                None => keep_up.push((id, body, min_exp)),
            }
        }
        pending_uploads = keep_up;

        // Drain completed commands.
        let mut keep_cmd = Vec::new();
        for (tok, blob, body, exp_opt) in pending_cmds.drain(..) {
            match world.take_inbox_outcome(tok) {
                Some(Outcome::Accepted { .. }) => {
                    stats.commands_committed += 1;
                    let guaranteed_in_time = match exp_opt {
                        None => true,
                        Some(exp) => (0..world.node_count()).all(|i| world.clock(i) <= exp),
                    };
                    if guaranteed_in_time && committed_live.len() < 64 {
                        committed_live.push((blob, body));
                    }
                }
                Some(_) => {}
                None => keep_cmd.push((tok, blob, body, exp_opt)),
            }
        }
        pending_cmds = keep_cmd;

        // Drain completed loads.
        let mut keep_load = Vec::new();
        for (id, blob, body) in pending_loads.drain(..) {
            match world.take_blob_loaded(id) {
                Some(Ok(got)) => {
                    if got != body {
                        return Err(format!("seed {seed}: load {blob} returned wrong bytes"));
                    }
                    stats.loads_succeeded += 1;
                }
                Some(Err(r)) if r.code == RefusalCode::NotFound => {
                    return Err(format!(
                        "seed {seed}: committed in-time blob {blob} returned NotFound: {r:?}"
                    ));
                }
                Some(Err(_)) => {}
                None => keep_load.push((id, blob, body)),
            }
        }
        pending_loads = keep_load;

        let active_nodes: Vec<u16> = world
            .active_record()
            .map(|r| r.members.iter().map(|m| m.node).collect())
            .unwrap_or_default();
        let active_slots: Vec<usize> = active_nodes
            .iter()
            .filter_map(|&nid| world.slot(nid))
            .collect();
        let up_active: Vec<usize> = active_slots
            .iter()
            .copied()
            .filter(|&s| !world.is_down(s))
            .collect();

        // Issue uploads (mostly to primary; occasionally to backup to assert refusal).
        if pending_uploads.len() < 8 && !up_active.is_empty() && rng.chance(1, 5) {
            let slot = if rng.chance(4, 5) {
                world
                    .primary()
                    .unwrap_or_else(|| up_active[rng.below(up_active.len() as u64) as usize])
            } else {
                up_active[rng.below(up_active.len() as u64) as usize]
            };
            let is_non_primary = world
                .replica(slot)
                .is_some_and(|r| r.role() != Role::Primary);
            let len = rng.range(64, 4096) as usize;
            let body = make_body(rng.below(256) as u8, len);
            let res = if rng.chance(1, 3) {
                world
                    .store_blob_with_expiry(slot, body.clone(), None)
                    .map(|id| (id, None))
            } else {
                let exp_floor = world.clock(slot).saturating_add(blob_ttl).max(1);
                world
                    .store_blob(slot, body.clone())
                    .map(|id| (id, Some(exp_floor)))
            };
            match res {
                Ok((id, exp_opt)) => {
                    if is_non_primary {
                        return Err(format!(
                            "seed {seed}: non-primary slot {slot} accepted upload {id}"
                        ));
                    }
                    pending_uploads.push((id, body, exp_opt));
                }
                Err(r) if is_non_primary && r.code == RefusalCode::NotLeader => {
                    stats.non_primary_refused += 1;
                }
                Err(_) => {}
            }
        }

        // Submit Inbox command referencing an answered blob.
        if pending_cmds.len() < 12
            && !answered.is_empty()
            && let Some(p) = world.primary()
            && rng.chance(1, 3)
        {
            let (blob, body, exp_opt) = answered[rng.below(answered.len() as u64) as usize].clone();
            let idem = next_idem;
            next_idem += 1;
            if let Some(tok) =
                world.deliver_inbox(p, b"alice", Some(IdemKey(idem)), Command::Deliver(blob))
            {
                pending_cmds.push((tok, blob, body, exp_opt));
            }
        }

        // Load a committed in-time blob from an active up member.
        if pending_loads.len() < 6
            && !committed_live.is_empty()
            && !up_active.is_empty()
            && rng.chance(1, 6)
        {
            let slot = up_active[rng.below(up_active.len() as u64) as usize];
            let (blob, body) =
                committed_live[rng.below(committed_live.len() as u64) as usize].clone();
            if let Ok(id) = world.load_blob(slot, blob) {
                pending_loads.push((id, blob, body));
            }
        }

        // Periodically drive membership changes (Add, Remove, Replace, NewAddress)
        // and clean up retired nodes.
        if step > 10
            && rng.chance(1, 35)
            && let Some(p_node) = world.primary_node()
        {
            let active_set: BTreeSet<u16> = active_nodes.iter().copied().collect();
            let free: Vec<u16> = all_nodes
                .iter()
                .copied()
                .filter(|n| !active_set.contains(n))
                .collect();
            // Retire or drop any non-active retired node before reusing it.
            for &nid in &free {
                if world
                    .replica_by_id(nid)
                    .is_some_and(|r| r.member_role() == MemberRole::Retired)
                {
                    if rng.chance(1, 2) {
                        let _ = world.retire_stateless(nid, false);
                    } else {
                        let _ = world.drop_partition(nid);
                    }
                }
            }
            let rec = world.active_record().cloned();
            if let Some(rec) = rec {
                let n = rec.members.len();
                let op = rng.below(4);
                match op {
                    0 if n < 4 && !free.is_empty() => {
                        let cand = free[rng.below(free.len() as u64) as usize];
                        let stint = world.next_stint();
                        if let Ok(dec) = world.join_learner(cand, stint, rec) {
                            let actual = match dec {
                                JoinDecision::ExistingLearner { stint: s } => s,
                                JoinDecision::Fresh | JoinDecision::ReplaceRetired => stint,
                            };
                            let _ = world.propose_change(
                                p_node,
                                MemberChange::Add(ClusterConfig::member_for(cand, actual)),
                                DEFAULT_CHANGE_HOLD,
                            );
                        }
                    }
                    1 if n > 2 => {
                        let rem = &rec.members.as_slice()[rng.below(n as u64) as usize];
                        let _ = world.propose_change(
                            p_node,
                            MemberChange::Remove {
                                node: rem.node,
                                stint: rem.stint,
                            },
                            DEFAULT_CHANGE_HOLD,
                        );
                    }
                    2 if !free.is_empty() && n >= 2 => {
                        let rem = rec.members.as_slice()[rng.below(n as u64) as usize].clone();
                        let cand = free[rng.below(free.len() as u64) as usize];
                        let stint = world.next_stint();
                        if let Ok(dec) = world.join_learner(cand, stint, rec) {
                            let actual = match dec {
                                JoinDecision::ExistingLearner { stint: s } => s,
                                JoinDecision::Fresh | JoinDecision::ReplaceRetired => stint,
                            };
                            let _ = world.propose_change(
                                p_node,
                                MemberChange::Replace {
                                    old_node: rem.node,
                                    old_stint: rem.stint,
                                    new: ClusterConfig::member_for(cand, actual),
                                },
                                DEFAULT_CHANGE_HOLD,
                            );
                        }
                    }
                    _ => {
                        let target = &rec.members.as_slice()[rng.below(n as u64) as usize];
                        addr_port = addr_port.wrapping_add(1).max(19_000);
                        if let Ok(addr) = zr_cluster::MemberAddress::new(
                            zr_cluster::AddressUse::Peer,
                            format!("127.0.0.1:{addr_port}"),
                        ) {
                            let _ = world.propose_change(
                                p_node,
                                MemberChange::NewAddress {
                                    node: target.node,
                                    stint: target.stint,
                                    addresses: vec![addr],
                                },
                                DEFAULT_CHANGE_HOLD,
                            );
                        }
                    }
                }
            }
        }

        // Faults within the dynamic f-fault model of the active membership.
        if partition_until.is_some_and(|(t, _)| world.now() >= t) {
            partition_until = None;
            world.heal_links();
        }
        let n_active = active_slots.len();
        let quorum = n_active / 2 + 1;
        let healthy_active: Vec<usize> = active_slots
            .iter()
            .copied()
            .filter(|&s| {
                partition_until.is_none_or(|(_, v)| v != s)
                    && !world.is_down(s)
                    && world.blob_whole(s)
                    && world
                        .replica(s)
                        .is_some_and(|r| !matches!(r.role(), Role::Recovering | Role::Stopped))
            })
            .collect();
        if healthy_active.len() > quorum && rng.chance(1, 50) {
            let victim = healthy_active[rng.below(healthy_active.len() as u64) as usize];
            let is_formation = world.replica(victim).is_some_and(|r| r.stint() == 0);
            if is_formation && n_active >= 3 && world.can_lose_anchor(victim) && rng.chance(1, 5) {
                world.lose_disk(victim);
                world.restart_after(victim, rng.range(20 * MS, 120 * MS));
            } else if rng.chance(1, 2) {
                world.crash(victim);
                world.restart_after(victim, rng.range(15 * MS, 100 * MS));
            } else if partition_until.is_none() {
                world.isolate(victim, true);
                partition_until = Some((world.now() + rng.range(20 * MS, 120 * MS), victim));
            }
        }
    }

    world
        .settle_blobs(30_000 * MS)
        .map_err(|v| format!("seed {seed}: {v}"))?;
    world.check().map_err(|f| format!("{f}"))?;
    let rec = world
        .active_record()
        .ok_or_else(|| format!("seed {seed}: missing active record"))?;
    stats.epochs_advanced = u64::from(rec.epoch);
    for m in rec.members.iter() {
        let slot = world
            .slot(m.node)
            .ok_or_else(|| format!("seed {seed}: missing slot for {}", m.node))?;
        let report = verify_blobs(world.disk(slot).dir(CLUSTER_BLOB_DIR).as_ref(), false)
            .map_err(|e| format!("seed {seed} node {}: verify_blobs error: {e}", m.node))?;
        if !report.is_clean() {
            return Err(format!(
                "seed {seed} node {}: blob dir not clean: {:?}",
                m.node, report.findings
            ));
        }
    }
    Ok(stats)
}

#[test]
fn seeded_blob_membership_chaos_preserves_every_answered_in_time_blob() {
    let steps = env_u64("ZR_SIM_STEPS").unwrap_or(DEFAULT_STEPS);
    if let Some(one) = env_u64("ZR_SIM_SEED") {
        let stats = run_membership_blob_chaos_seed(one, steps).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            stats.uploads_answered > 0 && stats.commands_committed > 0,
            "seed {one} exercised no blob workload"
        );
        return;
    }
    let count = env_u64("ZR_SIM_SEEDS").unwrap_or(DEFAULT_SEEDS);
    let mut failed = 0u64;
    let mut first = String::new();
    let mut total = ChaosStats::default();
    for seed in 1..=count {
        match run_membership_blob_chaos_seed(seed, steps) {
            Ok(s) => {
                total.uploads_answered += s.uploads_answered;
                total.commands_committed += s.commands_committed;
                total.loads_succeeded += s.loads_succeeded;
                total.non_primary_refused += s.non_primary_refused;
                total.epochs_advanced += s.epochs_advanced;
            }
            Err(err) => {
                if failed == 0 {
                    first = err;
                }
                failed += 1;
            }
        }
    }
    assert_eq!(
        failed, 0,
        "{failed} of {count} seeds failed. The first of them:\n{first}\n\
         (ZR_SIM_SEED=<seed> ZR_SIM_STEPS={steps} runs a seed alone)"
    );
    if count >= 4 && steps >= 100 {
        assert!(
            total.uploads_answered > 0,
            "chaos seeds answered zero blob uploads"
        );
        assert!(
            total.commands_committed > 0,
            "chaos seeds committed zero inbox commands"
        );
        assert!(
            total.loads_succeeded > 0,
            "chaos seeds completed zero blob loads"
        );
        assert!(
            total.non_primary_refused > 0,
            "chaos seeds exercised zero non-primary upload refusals"
        );
        assert!(
            total.epochs_advanced > 0,
            "chaos seeds advanced zero membership epochs"
        );
    }
}

#[test]
fn learner_reaches_whole_then_restarts_before_promotion_and_resyncs() {
    let cfg = calm_pool_config(2001, 3, &[3]);
    let mut world = ClusterWorld::served_blobs(cfg, calm_blob_config());
    world.set_blob_auto_stamp(false);

    let p = wait_primary(&mut world, 2_000 * MS);
    let body1 = make_body(0x91, 3_500);
    let blob1 = upload_ok(&mut world, p, body1.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"alice", 1, blob1, 2_000 * MS);

    let body2 = make_body(0x92, 4_200);
    let blob2 = upload_ok(&mut world, p, body2.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"alice", 2, blob2, 2_000 * MS);

    // Phase 1: Join learner 3 without promoting yet; wait until it reaches blob_whole.
    let rec0 = world.active_record().cloned().unwrap();
    let stint3 = world.next_stint();
    world
        .join_learner(3, stint3, rec0)
        .expect("learner 3 joins");
    let slot3 = world.slot(3).unwrap();
    assert!(
        !world.blob_whole(slot3),
        "fresh learner 3 must start NotWhole"
    );
    let deadline = world.now() + 5_000 * MS;
    while !world.blob_whole(slot3) && world.now() < deadline {
        world.advance(5 * MS);
    }
    assert!(
        world.blob_whole(slot3),
        "learner 3 must reach blob_whole before restart"
    );

    // Crash learner 3 (keeping CLUSTER_BLOB_DIR intact) and verify joined.mark persisted.
    world.crash(slot3);
    {
        use zr_core::BlobStore;
        let store = zr_blob::FileBlobStore::open(
            world.disk(slot3).dir(CLUSTER_BLOB_DIR),
            zr_blob::BlobConfig::default(),
        )
        .expect("open learner blob dir while stopped");
        assert!(
            store.joined().expect("read joined.mark"),
            "learner 3 must have persisted joined.mark after reaching blob_whole"
        );
    }

    // Commit another blob while learner 3 is down so restart must re-sync it.
    let p_live = wait_primary(&mut world, 2_000 * MS);
    let body3 = make_body(0x93, 3_800);
    let blob3 = upload_ok(&mut world, p_live, body3.clone(), 2_000 * MS);
    commit_deliver(&mut world, b"bob", 3, blob3, 2_000 * MS);

    // Phase 2: Restart learner 3 before promotion; it MUST boot NotWhole despite joined.mark.
    world.restart(slot3);
    assert!(
        !world.blob_whole(slot3),
        "restarted learner 3 must start NotWhole even with joined.mark present"
    );
    let deadline = world.now() + 5_000 * MS;
    while !world.blob_whole(slot3) && world.now() < deadline {
        world.advance(5 * MS);
    }
    assert!(
        world.blob_whole(slot3),
        "restarted learner 3 must re-sync to blob_whole"
    );

    // Promote learner 3 into epoch 1 and verify all committed blobs are readable on every member.
    propose_until_accepted(
        &mut world,
        MemberChange::Add(ClusterConfig::member_for(3, stint3)),
        2_000 * MS,
    );
    let rec1 = wait_epoch(&mut world, 1, 10_000 * MS);
    assert_eq!(rec1.members.len(), 4);
    world
        .settle_blobs(10_000 * MS)
        .expect("4-node group settles");
    for m in rec1.members.iter() {
        let slot = world.slot(m.node).unwrap();
        assert!(world.blob_whole(slot), "node {} must be whole", m.node);
        assert_eq!(load_bytes(&mut world, slot, blob1, 2_000 * MS), body1);
        assert_eq!(load_bytes(&mut world, slot, blob2, 2_000 * MS), body2);
        assert_eq!(load_bytes(&mut world, slot, blob3, 2_000 * MS), body3);
    }
    assert_active_blob_dirs_clean(&world);
    world.check().expect("all cluster and blob rules hold");
}

#[test]
fn sole_member_with_pin_slack_above_snapshot_every_restarts_and_scales_out() {
    let mut cfg = calm_pool_config(2002, 1, &[1]);
    cfg.snapshot_every = 2;
    let bcfg = BlobWorldConfig {
        pin_slack: 20,
        ..calm_blob_config()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    world.set_blob_auto_stamp(false);

    let p0 = wait_primary(&mut world, 2_000 * MS);
    assert_eq!(p0, 0);

    let mut committed = Vec::new();
    for i in 0..28u8 {
        let body = make_body(0xa0 + i, 1_500 + usize::from(i) * 64);
        let blob = upload_ok(&mut world, 0, body.clone(), 2_000 * MS);
        commit_deliver(&mut world, b"solo", u128::from(i) + 1, blob, 2_000 * MS);
        committed.push((blob, body));
    }

    // Give standby time to snapshot and release log batches once the pin follower saves.
    let deadline = world.now() + 3_000 * MS;
    while world.replica(0).is_some_and(|r| r.base() == Lsn::ZERO) && world.now() < deadline {
        world.advance(5 * MS);
    }
    let released_base = world.replica(0).expect("sole member up").base();
    assert!(
        released_base > Lsn::ZERO,
        "expected sole member to snapshot and release log batches"
    );

    // Crash sole member (keeping CLUSTER_BLOB_DIR intact) and persist a lagging pin
    // checkpoint plus stale sync mark so restart genuinely triggers `skipped == true`
    // and exercises D668 stale-sync clearing.
    world.crash(0);
    {
        use zr_core::BlobStore;
        let mut store = zr_blob::FileBlobStore::open(
            world.disk(0).dir(CLUSTER_BLOB_DIR),
            zr_blob::BlobConfig::default(),
        )
        .expect("open sole-member blob dir while stopped");
        store
            .save_pinned(0, Lsn::ZERO)
            .expect("write lagging pin checkpoint");
        store
            .save_sync_mark(0, released_base)
            .expect("write stale sync mark");
    }
    world.restart(0);
    assert!(
        world.blob_whole(0),
        "sole member (D668) must boot Whole even when pin follower skipped released batches"
    );
    let _ = wait_primary(&mut world, 2_000 * MS);

    // Scale out {0} -> {0, 1}.
    let rec0 = world.active_record().cloned().unwrap();
    let stint1 = world.next_stint();
    world
        .join_learner(1, stint1, rec0)
        .expect("learner 1 joins");
    let slot1 = world.slot(1).unwrap();
    assert!(!world.blob_whole(slot1));
    propose_until_accepted(
        &mut world,
        MemberChange::Add(ClusterConfig::member_for(1, stint1)),
        2_000 * MS,
    );
    let rec1 = wait_epoch(&mut world, 1, 10_000 * MS);
    assert_eq!(rec1.members.len(), 2);

    world
        .settle_blobs(10_000 * MS)
        .expect("scaled-out pair settles");
    for node in [0u16, 1] {
        let slot = world.slot(node).unwrap();
        assert!(world.blob_whole(slot), "node {node} must be whole");
        for (blob, body) in &committed {
            assert_eq!(load_bytes(&mut world, slot, *blob, 2_000 * MS), *body);
        }
    }
    assert_active_blob_dirs_clean(&world);
    world.check().expect("all cluster and blob rules hold");

    // Verify D668 cleared the stale sync mark on disk.
    world.crash(0);
    {
        use zr_core::BlobStore;
        let store = zr_blob::FileBlobStore::open(
            world.disk(0).dir(CLUSTER_BLOB_DIR),
            zr_blob::BlobConfig::default(),
        )
        .expect("reopen sole-member blob dir while stopped");
        assert_eq!(
            store.sync_mark(0).expect("read sync mark"),
            None,
            "sole member (D668) must have cleared stale sync-0.lsn"
        );
    }
}
