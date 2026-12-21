//! Deterministic simulation tests driving the shipped `crates/runtime`
//! `MemberDriver` (`group.rs`) and `PartitionBlobHub` (`blob.rs`) over
//! `SimNet`, `SimDisk`, and `SimClock`.
//!
//! Environment overrides:
//! - `ZR_SIM_SEED`: run a single specific seed in the multi-seed chaos tests.
//! - `ZR_SIM_SEEDS`: number of seeds to run (default `8`; scales to `10000`
//!   in nightly runs).
//! - `ZR_SIM_STEPS`: number of chaos steps per seed (default `180`).

#![forbid(unsafe_code)]

use bytes::Bytes;
use zero_rs_sim::{
    BlobChunkDamage, BlobWorldConfig, ShippedClusterConfig, ShippedClusterPlan,
    ShippedClusterWorld, run_shipped_blobs, run_shipped_cluster,
};
use zr_cluster::{MemberChange, Role, TransferStatus};
use zr_core::{BlobRef, IdemKey, Lsn, Nanos, RefusalCode};
use zr_engine::Outcome;

const MS: Nanos = 1_000_000;
const DEFAULT_SEEDS: u64 = 8;
const DEFAULT_STEPS: u64 = 180;

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn seed_range(base: u64) -> Vec<u64> {
    if let Some(one) = env_u64("ZR_SIM_SEED") {
        return vec![one];
    }
    let count = env_u64("ZR_SIM_SEEDS").unwrap_or(DEFAULT_SEEDS).max(1);
    (0..count).map(|i| base + i).collect()
}

fn make_body(tag: u8, len: usize) -> Bytes {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(tag.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8));
    }
    Bytes::from(out)
}

#[track_caller]
fn wait_primary<A: zr_core::App>(world: &mut ShippedClusterWorld<A>, within: Nanos) -> usize {
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(p) = world.primary() {
            world.advance(10 * MS);
            if world.primary() == Some(p) {
                return p;
            }
        }
        world.advance(5 * MS);
    }
    panic!("no primary elected within {} ms", within / MS);
}

#[track_caller]
fn wait_accepted_deposit(
    world: &mut ShippedClusterWorld<zr_testkit::Ledger>,
    key: &[u8],
    idem: IdemKey,
    amount: u64,
) {
    let deadline = world.now() + 8_000 * MS;
    while world.now() < deadline {
        let p = wait_primary(world, 3_000 * MS);
        if let Some(tok) = world.submit_deposit(p, key, idem, amount) {
            let sub_deadline = world.now() + 2_000 * MS;
            while world.now() < sub_deadline {
                if let Some(outcome) = world.take_outcome(tok) {
                    match outcome {
                        Outcome::Accepted { .. } => return,
                        Outcome::Refused(_) => break,
                        other => panic!("unexpected deposit outcome: {other:?}"),
                    }
                }
                world.advance(10 * MS);
            }
        }
        world.advance(10 * MS);
    }
    panic!("deposit idem={idem:?} did not commit within budget");
}

#[track_caller]
fn upload_and_deliver(
    world: &mut ShippedClusterWorld<zr_testkit::inbox::Inbox>,
    mailbox: &[u8],
    idem: IdemKey,
    data: Bytes,
) -> BlobRef {
    let deadline = world.now() + 12_000 * MS;
    let bref = loop {
        assert!(world.now() < deadline, "blob upload timed out");
        let p = wait_primary(world, 3_000 * MS);
        if let Ok(up_id) = world.store_blob(p, data.clone()) {
            let wait_end = world.now() + 4_000 * MS;
            let mut done: Option<BlobRef> = None;
            while world.now() < wait_end {
                if let Some(res) = world.take_blob_stored(up_id) {
                    if let Ok(b) = res {
                        done = Some(b);
                    }
                    break;
                }
                world.advance(10 * MS);
            }
            if let Some(b) = done {
                break b;
            }
        }
        world.advance(15 * MS);
    };
    deliver_only(world, mailbox, idem, bref)
}

#[track_caller]
fn deliver_only(
    world: &mut ShippedClusterWorld<zr_testkit::inbox::Inbox>,
    mailbox: &[u8],
    idem: IdemKey,
    bref: BlobRef,
) -> BlobRef {
    let deadline = world.now() + 8_000 * MS;
    while world.now() < deadline {
        let p = wait_primary(world, 3_000 * MS);
        if let Some(tok) = world.submit_deliver(p, mailbox, idem, bref) {
            let wait_end = world.now() + 3_000 * MS;
            while world.now() < wait_end {
                if let Some(outcome) = world.take_outcome(tok) {
                    match outcome {
                        Outcome::Accepted { .. } => return bref,
                        Outcome::Refused(_) => break,
                        other => panic!("unexpected inbox deliver outcome: {other:?}"),
                    }
                }
                world.advance(10 * MS);
            }
        }
        world.advance(10 * MS);
    }
    panic!("deliver of {bref:?} timed out");
}

#[test]
fn shipped_driver_multi_seed_chaos_with_reconfigurations() {
    let steps = env_u64("ZR_SIM_STEPS").unwrap_or(DEFAULT_STEPS);
    let plan = ShippedClusterPlan::chaos(steps);
    let seeds = seed_range(100);
    let mut total_commits = 0u64;
    let mut total_accepted = 0u64;
    let mut total_routed = 0u64;
    let mut total_sent = 0u64;
    let mut total_disk = 0u64;
    let mut max_epoch = 0u32;

    for seed in &seeds {
        let report = run_shipped_cluster(*seed, &plan);
        assert!(
            report.is_ok(),
            "shipped driver seed {seed} violated rules: {:?}\nreport: {report:?}",
            report.violations
        );
        total_commits += report.commits;
        total_accepted += report.accepted;
        total_routed += report.not_leader_routed;
        total_sent += report.messages_sent;
        total_disk += report.disk_ops;
        max_epoch = max_epoch.max(report.max_epoch);
    }

    assert!(total_commits > 0, "expected committed batches across seeds");
    assert!(
        total_accepted > 0,
        "expected accepted commands across seeds"
    );
    assert!(
        total_routed > 0,
        "expected committed-record NotLeader routes verified across seeds"
    );
    assert!(total_sent > 0, "expected peer frames sent via PeerLinks");
    assert!(
        total_disk > 0,
        "expected disk ops queued via MemberDiskSink"
    );
    if seeds.len() >= 4 && steps >= 100 {
        assert!(
            max_epoch > 0,
            "expected at least one online membership epoch advance across {} seeds",
            seeds.len()
        );
    }
}

#[test]
fn shipped_driver_directed_walk_and_replay_low_water() {
    let mut cfg = ShippedClusterConfig::calm(777, 3, &[3, 4]);
    cfg.snapshot_every = 4;
    let mut world = ShippedClusterWorld::new_ledger(cfg);
    world.advance(100 * MS);

    // Commit enough records on [0, 1, 2] to trigger >= 2 snapshots and advance
    // the live `replay_low_water` floor hook through `MemberDriver::keep`.
    for i in 1u64..=16 {
        wait_accepted_deposit(&mut world, b"acct", IdemKey(u128::from(i)), 5);
    }
    world.advance(250 * MS);

    // Send a write directly to a backup and verify committed-record NotLeader route.
    let p0 = wait_primary(&mut world, 2_000 * MS);
    let backup = [0usize, 1, 2].into_iter().find(|&s| s != p0).unwrap();
    let tok = world
        .submit_deposit(backup, b"acct", IdemKey(999), 1)
        .expect("backup up");
    world.advance(10 * MS);
    let outcome = world.take_outcome(tok).expect("backup refused immediately");
    let Outcome::Refused(refusal) = outcome else {
        panic!("expected backup refusal, got {outcome:?}");
    };
    assert_eq!(refusal.code, RefusalCode::NotLeader);
    assert_eq!(refusal.partition, Some(0));
    let route = refusal.route.expect("committed route attached on backup");
    assert!(route.own);
    assert_eq!(route.epoch, Some(0));
    assert_eq!(route.members.len(), 3);

    // Walk: Add node 3 -> epoch 1 [0, 1, 2, 3].
    let m3 = world.join_learner(3).expect("join learner 3");
    world
        .propose_change(MemberChange::Add(m3))
        .expect("propose Add 3");
    assert!(world.wait_epoch(1, 5_000 * MS), "epoch 1 must commit");
    wait_accepted_deposit(&mut world, b"acct", IdemKey(101), 10);

    // Walk: Replace node 0 with node 4 -> epoch 2 [4, 1, 2, 3].
    let m4 = world.join_learner(4).expect("join learner 4");
    world
        .propose_change(MemberChange::Replace {
            old_node: 0,
            old_stint: 0,
            new: m4,
        })
        .expect("propose Replace 0 -> 4");
    assert!(world.wait_epoch(2, 5_000 * MS), "epoch 2 must commit");
    world.advance(150 * MS);
    assert!(world.is_retired(0), "node 0 must retire at epoch 2");
    wait_accepted_deposit(&mut world, b"acct", IdemKey(102), 15);

    // Walk: Remove node 1 -> epoch 3 [4, 2, 3].
    world
        .propose_change(MemberChange::Remove { node: 1, stint: 0 })
        .expect("propose Remove 1");
    assert!(world.wait_epoch(3, 5_000 * MS), "epoch 3 must commit");
    world.advance(150 * MS);
    assert!(world.is_retired(1), "node 1 must retire at epoch 3");
    wait_accepted_deposit(&mut world, b"acct", IdemKey(103), 20);

    // Transfer leadership among [2, 3, 4].
    let p_before = wait_primary(&mut world, 2_000 * MS);
    let old_node = world.node_id(p_before);
    let target = [2u16, 3, 4].into_iter().find(|&n| n != old_node).unwrap();
    let st = world
        .transfer_leadership(target)
        .expect("transfer leadership");
    assert!(matches!(
        st,
        TransferStatus::Started { .. } | TransferStatus::AlreadyLeader
    ));
    let deadline = world.now() + 4_000 * MS;
    while world.now() < deadline {
        if let Some(slot) = world.slot_of(target)
            && world
                .replica(slot)
                .is_some_and(|r| r.role() == Role::Primary)
        {
            break;
        }
        world.advance(15 * MS);
    }
    wait_accepted_deposit(&mut world, b"acct", IdemKey(104), 25);

    assert!(world.settle(8_000 * MS), "directed walk must settle");
    let report = world.check_ledger();
    assert!(
        report.is_ok(),
        "directed walk violated rules: {:?}",
        report.violations
    );
    assert_eq!(report.max_epoch, 3);
    assert!(report.not_leader_routed > 0);
    assert!(
        report.max_replay_low_water > Lsn::ZERO,
        "expected replay_low_water to advance past 0 after snapshots: {report:?}"
    );
}

#[test]
fn shipped_driver_blobs_across_membership_changes_acceptance() {
    let mut cfg = ShippedClusterConfig::calm(909, 3, &[3, 4]);
    cfg.snapshot_every = u64::MAX;
    let blob_cfg = BlobWorldConfig {
        chunk: 1024,
        blob_ttl: 60_000 * MS,
        sweep_every: 2_000 * MS,
        retry: 20 * MS,
        pause: 80 * MS,
        offer_timeout: 3_000 * MS,
        load_timeout: 3_000 * MS,
        pin_slack: 1,
        ..BlobWorldConfig::default()
    };
    let mut world = ShippedClusterWorld::new_blobs(cfg, blob_cfg);
    world.damage_blob_chunks((1, 8), BlobChunkDamage::Mixed);
    world.advance(100 * MS);

    let mut expected: Vec<(BlobRef, Bytes)> = Vec::new();
    let mut next_idem = 1u128;

    // Upload 3 multi-chunk blobs on initial group [0, 1, 2].
    for i in 0..3u8 {
        let body = make_body(i + 1, 2600 + usize::from(i) * 512);
        let bref = upload_and_deliver(&mut world, b"m0", IdemKey(next_idem), body.clone());
        next_idem += 1;
        expected.push((bref, body));
    }

    // Add node 3 -> epoch 1 [0, 1, 2, 3]. Incoming learner syncs all 3 blobs to wholeness.
    let m3 = world.join_learner(3).expect("join learner 3");
    world
        .propose_change(MemberChange::Add(m3))
        .expect("propose Add 3");
    assert!(
        world.wait_epoch(1, 10_000 * MS),
        "blob Add epoch 1 must commit"
    );

    // Upload 2 more blobs on [0, 1, 2, 3].
    for i in 3..5u8 {
        let body = make_body(i + 1, 3100);
        let bref = upload_and_deliver(&mut world, b"m1", IdemKey(next_idem), body.clone());
        next_idem += 1;
        expected.push((bref, body));
    }

    // Replace node 0 with node 4 -> epoch 2 [4, 1, 2, 3].
    let m4 = world.join_learner(4).expect("join learner 4");
    world
        .propose_change(MemberChange::Replace {
            old_node: 0,
            old_stint: 0,
            new: m4,
        })
        .expect("propose Replace 0 -> 4");
    assert!(
        world.wait_epoch(2, 10_000 * MS),
        "blob Replace epoch 2 must commit"
    );

    // Crash node 2 briefly and recover while uploading another blob.
    world.crash(2, 120 * MS);
    let body5 = make_body(6, 2800);
    let bref5 = upload_and_deliver(&mut world, b"m2", IdemKey(next_idem), body5.clone());
    next_idem += 1;
    expected.push((bref5, body5));

    // Remove node 1 -> epoch 3 [4, 2, 3].
    world.advance(200 * MS);
    world
        .propose_change(MemberChange::Remove { node: 1, stint: 0 })
        .expect("propose Remove 1");
    assert!(
        world.wait_epoch(3, 10_000 * MS),
        "blob Remove epoch 3 must commit"
    );

    let body6 = make_body(7, 2400);
    let bref6 = upload_and_deliver(&mut world, b"m2", IdemKey(next_idem), body6.clone());
    expected.push((bref6, body6));

    assert!(
        world.settle(12_000 * MS),
        "blob acceptance run must settle: {:?}",
        world.settle_blocker()
    );

    // Verify EVERY surviving member [2, 3, 4] loads EVERY committed blob byte-for-byte intact.
    for node_id in [2u16, 3, 4] {
        let slot = world.slot_of(node_id).unwrap();
        for (bref, want) in &expected {
            let load_id = world
                .load_blob(slot, *bref)
                .expect("surviving member accepts blob load");
            let deadline = world.now() + 4_000 * MS;
            let got = loop {
                if let Some(res) = world.take_blob_loaded(load_id) {
                    break res.expect("blob load succeeded");
                }
                assert!(
                    world.now() < deadline,
                    "node {node_id} blob load {bref:?} timed out"
                );
                world.advance(10 * MS);
            };
            assert_eq!(
                &got, want,
                "node {node_id} loaded mismatched bytes for {bref:?}"
            );
        }
    }

    let report = world.check_blobs();
    assert!(
        report.is_ok(),
        "blob acceptance run violated rules: {:?}",
        report.violations
    );
    assert_eq!(report.max_epoch, 3);
    assert!(report.blobs_uploaded >= expected.len() as u64);
    assert!(report.blobs_loaded >= (expected.len() * 3) as u64);
}

#[test]
fn shipped_driver_multi_seed_blobs_chaos() {
    let steps = env_u64("ZR_SIM_STEPS").unwrap_or(DEFAULT_STEPS);
    let plan = ShippedClusterPlan::chaos(steps);
    let seeds = seed_range(200);
    let mut total_uploaded = 0u64;

    for seed in &seeds {
        let report = run_shipped_blobs(*seed, &plan);
        assert!(
            report.is_ok(),
            "shipped blob chaos seed {seed} violated rules: {:?}\nreport: {report:?}",
            report.violations
        );
        total_uploaded += report.blobs_uploaded;
    }
    assert!(
        total_uploaded > 0,
        "expected blobs uploaded through shipped PartitionBlobHub across seeds"
    );
}

#[test]
fn shipped_driver_is_bit_deterministic() {
    let plan = ShippedClusterPlan::chaos(120);
    let a = run_shipped_cluster(42, &plan);
    let b = run_shipped_cluster(42, &plan);
    assert!(a.is_ok(), "ledger seed 42 failed: {:?}", a.violations);
    assert_eq!(a, b, "identical seed must produce bit-identical report");

    let ba = run_shipped_blobs(99, &plan);
    let bb = run_shipped_blobs(99, &plan);
    assert!(ba.is_ok(), "blob seed 99 failed: {:?}", ba.violations);
    assert_eq!(
        ba, bb,
        "identical blob seed must produce bit-identical report"
    );
}

#[test]
fn shipped_driver_learner_reaches_whole_restarts_before_promotion_and_promotes() {
    let mut cfg = ShippedClusterConfig::calm(3001, 3, &[3]);
    cfg.snapshot_every = u64::MAX;
    let blob_cfg = BlobWorldConfig {
        chunk: 1024,
        blob_ttl: 60_000 * MS,
        sweep_every: 2_000 * MS,
        retry: 20 * MS,
        pause: 80 * MS,
        offer_timeout: 3_000 * MS,
        load_timeout: 3_000 * MS,
        pin_slack: 1,
        ..BlobWorldConfig::default()
    };
    let mut world = ShippedClusterWorld::new_blobs(cfg, blob_cfg);
    world.advance(100 * MS);

    let body1 = make_body(0xb1, 2_800);
    let blob1 = upload_and_deliver(&mut world, b"m0", IdemKey(1), body1.clone());
    let body2 = make_body(0xb2, 3_200);
    let blob2 = upload_and_deliver(&mut world, b"m0", IdemKey(2), body2.clone());

    // Phase 1: Join learner 3 without promoting yet; wait until blob_whole and joined.mark.
    let m3 = world.join_learner(3).expect("join learner 3");
    let slot3 = world.slot_of(3).expect("learner 3 slot");
    assert!(
        !world.blob_whole(slot3),
        "fresh learner 3 must start NotWhole"
    );
    let deadline = world.now() + 6_000 * MS;
    while !(world.blob_whole(slot3) && world.blob_joined(slot3)) && world.now() < deadline {
        world.advance(10 * MS);
    }
    assert!(
        world.blob_whole(slot3),
        "learner 3 must reach blob_whole before restart"
    );
    assert!(
        world.blob_joined(slot3),
        "learner 3 must persist joined.mark upon reaching blob_whole"
    );

    // Phase 2: Crash and restart learner 3 before promotion (keeping CLUSTER_BLOB_DIR intact).
    world.restart_node(slot3);
    assert!(
        !world.blob_whole(slot3),
        "restarted learner 3 must boot NotWhole even with joined.mark persisted"
    );
    let body3 = make_body(0xb3, 2_600);
    let blob3 = upload_and_deliver(&mut world, b"m1", IdemKey(3), body3.clone());
    let deadline = world.now() + 6_000 * MS;
    while !world.blob_whole(slot3) && world.now() < deadline {
        world.advance(10 * MS);
    }
    assert!(
        world.blob_whole(slot3),
        "restarted learner 3 must re-sync to blob_whole"
    );

    // Promote learner 3 into epoch 1 and settle.
    world
        .propose_change(MemberChange::Add(m3))
        .expect("propose Add 3");
    assert!(world.wait_epoch(1, 10_000 * MS), "epoch 1 must commit");
    assert!(
        world.settle(10_000 * MS),
        "group must settle: {:?}",
        world.settle_blocker()
    );

    for node_id in [0u16, 1, 2, 3] {
        let slot = world.slot_of(node_id).unwrap();
        assert!(world.blob_whole(slot), "node {node_id} must be whole");
        for (bref, want) in [(blob1, &body1), (blob2, &body2), (blob3, &body3)] {
            let load_id = world.load_blob(slot, bref).expect("load accepted");
            let deadline = world.now() + 4_000 * MS;
            let got = loop {
                if let Some(res) = world.take_blob_loaded(load_id) {
                    break res.expect("load succeeded");
                }
                assert!(world.now() < deadline, "load timed out on node {node_id}");
                world.advance(10 * MS);
            };
            assert_eq!(&got, want, "node {node_id} blob mismatch for {bref:?}");
        }
    }
    let report = world.check_blobs();
    assert!(
        report.is_ok(),
        "learner restart test violated rules: {:?}",
        report.violations
    );
}

#[test]
fn shipped_driver_sole_member_pin_slack_above_snapshot_every_restarts_and_scales_out() {
    let mut cfg = ShippedClusterConfig::calm(3002, 1, &[1]);
    cfg.snapshot_every = 2;
    let blob_cfg = BlobWorldConfig {
        chunk: 1024,
        blob_ttl: 60_000 * MS,
        sweep_every: 2_000 * MS,
        retry: 20 * MS,
        pause: 80 * MS,
        offer_timeout: 3_000 * MS,
        load_timeout: 3_000 * MS,
        pin_slack: 20,
        ..BlobWorldConfig::default()
    };
    let mut world = ShippedClusterWorld::new_blobs(cfg, blob_cfg);
    world.advance(100 * MS);

    let mut expected = Vec::new();
    for i in 0..12u8 {
        let body = make_body(0xc0 + i, 1_400 + usize::from(i) * 48);
        let bref = upload_and_deliver(
            &mut world,
            b"solo",
            IdemKey(u128::from(i) + 1),
            body.clone(),
        );
        expected.push((bref, body));
    }

    let deadline = world.now() + 4_000 * MS;
    while world.replica(0).is_some_and(|r| r.base() == Lsn::ZERO) && world.now() < deadline {
        world.advance(10 * MS);
    }
    assert!(
        world.replica(0).is_some_and(|r| r.base() > Lsn::ZERO),
        "expected sole member to snapshot and release log batches"
    );

    // Restart sole member without wiping CLUSTER_BLOB_DIR.
    world.restart_node(0);
    assert!(
        world.blob_whole(0),
        "sole member (D668) must boot Whole even after skipping released log batches"
    );
    let _ = wait_primary(&mut world, 3_000 * MS);

    // Scale out {0} -> {0, 1}.
    let m1 = world.join_learner(1).expect("join learner 1");
    let slot1 = world.slot_of(1).expect("learner 1 slot");
    assert!(!world.blob_whole(slot1));
    world
        .propose_change(MemberChange::Add(m1))
        .expect("propose Add 1");
    assert!(world.wait_epoch(1, 10_000 * MS), "epoch 1 must commit");
    assert!(
        world.settle(10_000 * MS),
        "scaled-out pair must settle: {:?}",
        world.settle_blocker()
    );

    for node_id in [0u16, 1] {
        let slot = world.slot_of(node_id).unwrap();
        assert!(world.blob_whole(slot), "node {node_id} must be whole");
        for (bref, want) in &expected {
            let load_id = world.load_blob(slot, *bref).expect("load accepted");
            let deadline = world.now() + 4_000 * MS;
            let got = loop {
                if let Some(res) = world.take_blob_loaded(load_id) {
                    break res.expect("load succeeded");
                }
                assert!(world.now() < deadline, "load timed out on node {node_id}");
                world.advance(10 * MS);
            };
            assert_eq!(&got, want, "node {node_id} blob mismatch for {bref:?}");
        }
    }
    let report = world.check_blobs();
    assert!(
        report.is_ok(),
        "sole-member scale-out test violated rules: {:?}",
        report.violations
    );
}

#[test]
fn shipped_driver_catches_duplicate_deposit_on_key_with_refused_deposits() {
    let cfg = ShippedClusterConfig::calm(225_001, 3, &[]);
    let mut world = ShippedClusterWorld::new_ledger(cfg);
    world.advance(100 * MS);

    let p = wait_primary(&mut world, 3_000 * MS);
    let backup = [0usize, 1, 2].into_iter().find(|&s| s != p).unwrap();

    // Send a 1-unit deposit to a backup so it is strictly Refused.
    let ref_tok = world
        .submit_deposit(backup, b"acct", IdemKey(1), 1)
        .expect("backup up");
    world.advance(20 * MS);
    assert!(matches!(
        world.take_outcome(ref_tok),
        Some(Outcome::Refused(_))
    ));

    // Also send a 1-unit deposit to a backup on a second key with ONLY refused deposits.
    let ref_only_tok = world
        .submit_deposit(backup, b"refused-only", IdemKey(2), 1)
        .expect("backup up");
    world.advance(20 * MS);
    assert!(matches!(
        world.take_outcome(ref_only_tok),
        Some(Outcome::Refused(_))
    ));

    // Accept one legitimate 1-unit deposit on `acct`.
    wait_accepted_deposit(&mut world, b"acct", IdemKey(3), 1);

    // Plant a second real 1-unit deposit application onto `acct` without
    // registering it (balance becomes 2 while accepted=1 and refused=1).
    let p_now = wait_primary(&mut world, 3_000 * MS);
    let dup_tok = world
        .plant_untracked_deposit(p_now, b"acct", 1)
        .expect("primary up");
    let deadline = world.now() + 3_000 * MS;
    while world.now() < deadline {
        if world.take_outcome(dup_tok).is_some() {
            break;
        }
        world.advance(10 * MS);
    }

    assert!(world.settle(8_000 * MS), "world must settle");
    let report = world.check_ledger();
    assert!(
        !report.is_ok(),
        "expected planted second 1-unit deposit to fail check_ledger()"
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.rule == zero_rs_sim::ClusterRule::Engine(zero_rs_sim::Rule::Invented)),
        "expected Invented violation, got {:?}",
        report.violations
    );
}

#[test]
fn shipped_driver_catches_stale_balance_query_answer() {
    let cfg = ShippedClusterConfig::calm(225_002, 3, &[]);
    let mut world = ShippedClusterWorld::new_ledger(cfg);
    world.advance(100 * MS);

    wait_accepted_deposit(&mut world, b"acct", IdemKey(1), 5);
    wait_accepted_deposit(&mut world, b"acct", IdemKey(2), 7);

    world.set_plant_stale_query(true);
    let p = wait_primary(&mut world, 3_000 * MS);
    let qtok = world.submit_balance_query(p, b"acct").expect("primary up");
    let deadline = world.now() + 3_000 * MS;
    while world.now() < deadline {
        if world.take_outcome(qtok).is_some() {
            break;
        }
        world.advance(10 * MS);
    }

    assert!(world.settle(8_000 * MS), "world must settle");
    let report = world.check_ledger();
    assert!(
        !report.is_ok(),
        "expected planted stale balance query to fail check_ledger()"
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.rule == zero_rs_sim::ClusterRule::Linearizable),
        "expected Linearizable violation, got {:?}",
        report.violations
    );
}
