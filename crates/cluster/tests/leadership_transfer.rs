#![forbid(unsafe_code)]

//! Unit and deterministic multi-replica tests for graceful leadership transfer,
//! election-timeout bounds, even-share primary placement helpers, and peer
//! recovery when local snapshots behind the log base are damaged or missing.

mod support;

use std::collections::BTreeMap;

use support::{CLUSTER, Group, MS};
use zero_rs_cluster::{
    AddressUse, Body, ChangeAccepted, ChangeError, Config, DEFAULT_CHANGE_HOLD, DiskOp,
    MIN_ELECTION_HEARTBEAT_RATIO, Member, MemberAddress, MemberChange, Message, Output, QueryMode,
    TransferError, TransferStatus, plan_drain_transfers, plan_leader_transfers,
};
use zr_core::placement::{Lists, Marks, NodeEntry};
use zr_core::{Lsn, RefusalCode};

fn fast_group(n: u16, seed: u64, mode: QueryMode) -> Group {
    Group::tuned(n, seed, move |c| {
        c.heartbeat = 10 * MS;
        c.election_timeout = 80 * MS;
        c.request_timeout = 20 * MS;
        c.transfer_timeout = Some(160 * MS);
        c.scrub_interval = 0;
        c.query_mode = mode;
        c.lease_duration = 50 * MS;
        c.max_clock_drift = 5 * MS;
    })
}

fn expected_next_view(view: u64, target: usize, n: usize) -> u64 {
    let n = n as u64;
    let start = view + 1;
    let rem = start % n;
    let want = target as u64;
    start + (want + n - rem) % n
}

#[test]
fn leadership_transfer_moves_to_exact_next_view_for_any_member_without_losing_batches() {
    for (n, mode) in [
        (3u16, QueryMode::Quorum),
        (5u16, QueryMode::Quorum),
        (3u16, QueryMode::Lease),
    ] {
        let mut g = fast_group(n, 10 + u64::from(n), mode);
        assert!(g.run_until(2_000, Group::settled), "initial settle");

        let mut committed = g.commit_batches(5);
        assert!(g.run_until(1_000, Group::settled));

        // Transfer across two different offsets (+1 and +2) to exercise both
        // immediate next views and multi-step view jumps.
        for offset in [1usize, 2usize] {
            let p = g.primary().expect("active primary");
            let target = (p + offset) % n as usize;
            let old_view = g.replica(p).view();
            let want_view = expected_next_view(old_view, target, n as usize);

            let mut started = None;
            g.call(p, |r, now, out| {
                started = Some(r.transfer_leadership(target as u16, now, out));
            });
            assert_eq!(
                started,
                Some(Ok(TransferStatus::Started {
                    target: target as u16,
                    view: want_view,
                }))
            );
            assert_eq!(g.replica(p).transferring_to(), Some(target as u16));

            // New writes on the draining primary are refused with Overloaded.
            let refused = g
                .submit(p, &[b"blocked during drain"])
                .expect_err("draining primary stops taking commands");
            assert_eq!(refused.code, RefusalCode::Overloaded);

            assert!(
                g.run_until(2_000, |g| {
                    g.settled()
                        && g.primary() == Some(target)
                        && g.replica(target).view() == want_view
                }),
                "transfer from {p} to {target} (n={n}, mode={mode:?}) did not land on view {want_view}"
            );
            assert_eq!(
                g.replica(p).counters().leadership_transfers_handed_off,
                1,
                "previous primary must record handed-off transfer"
            );

            // Every previously committed batch stays intact and new writes commit on target.
            for &(lsn, hash) in &committed {
                assert_eq!(g.replica(target).hash_at(lsn), Some(hash));
            }
            committed.extend(g.commit_batches(3));
            assert!(g.run_until(1_000, Group::settled));
        }
    }
}

#[test]
fn leadership_transfer_waits_for_lagging_target_before_stepping_down() {
    let mut g = fast_group(3, 21, QueryMode::Quorum);
    assert!(g.run_until(2_000, Group::settled));

    let p = g.primary().expect("primary");
    let target = (p + 2) % 3;

    // Isolate target and commit batches on the remaining quorum.
    g.isolate(target, true);
    let committed = g.commit_batches(8);
    let tail_lsn = committed.last().unwrap().0;
    assert!(g.replica(target).head() < tail_lsn);

    // Start transfer with a generous timeout so target can catch up once healed.
    let old_view = g.replica(p).view();
    let want_view = expected_next_view(old_view, target, 3);
    let mut started = None;
    g.call(p, |r, now, out| {
        started = Some(r.transfer_leadership(target as u16, now, out));
    });
    assert_eq!(
        started,
        Some(Ok(TransferStatus::Started {
            target: target as u16,
            view: want_view,
        }))
    );

    // While isolated, primary stays primary and refuses new commands.
    g.run(40);
    assert_eq!(g.primary(), Some(p));
    assert_eq!(g.replica(p).view(), old_view);
    assert_eq!(
        g.submit(p, &[b"during lag"]).unwrap_err().code,
        RefusalCode::Overloaded
    );

    // Heal target: it catches up all 8 batches and then takes view `want_view`.
    g.isolate(target, false);
    assert!(
        g.run_until(2_000, |g| {
            g.settled() && g.primary() == Some(target) && g.replica(target).view() == want_view
        }),
        "lagging target did not catch up and assume leadership"
    );
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(target).hash_at(lsn), Some(hash));
    }
}

#[test]
fn leadership_transfer_refusals_cancellation_and_change_exclusion() {
    let mut g = Group::tuned(3, 33, |c| {
        c.heartbeat = 10 * MS;
        c.election_timeout = 80 * MS;
        c.request_timeout = 20 * MS;
        c.transfer_timeout = Some(160 * MS);
        c.scrub_interval = 0;
        c.query_mode = QueryMode::Quorum;
        c.members = Some(
            (0..3u16)
                .map(|node| Member {
                    node,
                    stint: 0,
                    addresses: vec![
                        MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 7600 + node))
                            .expect("valid peer address"),
                    ],
                })
                .collect(),
        );
    });
    assert!(g.run_until(2_000, Group::settled));
    let p = g.primary().expect("primary");
    let b1 = (p + 1) % 3;
    let b2 = (p + 2) % 3;

    // Backup refuses transfer with NotPrimary.
    let mut res = None;
    g.call(b1, |r, now, out| {
        res = Some(r.transfer_leadership(p as u16, now, out));
    });
    assert_eq!(res, Some(Err(TransferError::NotPrimary)));

    // Targeting current primary returns AlreadyLeader without disrupting writes.
    g.call(p, |r, now, out| {
        res = Some(r.transfer_leadership(p as u16, now, out));
    });
    assert_eq!(res, Some(Ok(TransferStatus::AlreadyLeader)));
    assert_eq!(g.replica(p).transferring_to(), None);

    // Non-member target returns UnknownTarget.
    g.call(p, |r, now, out| {
        res = Some(r.transfer_leadership(99, now, out));
    });
    assert_eq!(res, Some(Err(TransferError::UnknownTarget)));

    // Isolate b1 so drain stays active while we test Busy, change exclusion, and cancel.
    g.isolate(b1, true);
    g.call(p, |r, now, out| {
        res = Some(r.transfer_leadership(b1 as u16, now, out));
    });
    assert!(matches!(res, Some(Ok(TransferStatus::Started { .. }))));

    // Second transfer while draining returns Busy.
    g.call(p, |r, now, out| {
        res = Some(r.transfer_leadership(b2 as u16, now, out));
    });
    assert_eq!(res, Some(Err(TransferError::Busy)));

    // Membership change during transfer is refused with AnotherInProgress.
    let mut change_res = None;
    g.call(p, |r, now, out| {
        change_res = Some(r.change(
            now,
            MemberChange::Remove {
                node: b1 as u16,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
            out,
        ));
    });
    assert_eq!(change_res, Some(Err(ChangeError::AnotherInProgress)));

    // Cancelling transfer resumes writes immediately.
    let mut cancelled = false;
    g.call(p, |r, _, _| {
        cancelled = r.cancel_transfer();
    });
    assert!(cancelled);
    let mut cancelled_again = true;
    g.call(p, |r, _, _| {
        cancelled_again = r.cancel_transfer();
    });
    assert!(!cancelled_again);
    g.isolate(b1, false);
    let post = g.commit_batches(2);
    assert_eq!(post.len(), 2);

    // Conversely, registering a membership change blocks leadership transfer.
    g.call(p, |r, now, out| {
        change_res = Some(r.change(
            now,
            MemberChange::Remove {
                node: b2 as u16,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
            out,
        ));
    });
    assert_eq!(change_res, Some(Ok(ChangeAccepted::UnderWay)));
    g.call(p, |r, now, out| {
        res = Some(r.transfer_leadership(b1 as u16, now, out));
    });
    assert_eq!(res, Some(Err(TransferError::ChangeInProgress)));
}

#[test]
fn leadership_transfer_times_out_for_dead_target_even_at_empty_log() {
    let mut g = fast_group(3, 44, QueryMode::Quorum);
    assert!(g.run_until(2_000, Group::settled));
    let p = g.primary().expect("primary");
    let dead = (p + 1) % 3;
    let old_view = g.replica(p).view();
    assert_eq!(
        g.replica(p).head(),
        Lsn::ZERO,
        "test specifically exercises empty-log dead-target safety"
    );

    // Crash the target before starting the transfer.
    g.crash(dead);

    let mut started = None;
    g.call(p, |r, now, out| {
        started = Some(r.transfer_leadership(dead as u16, now, out));
    });
    assert!(matches!(started, Some(Ok(TransferStatus::Started { .. }))));

    // Must refuse writes during drain and NEVER blindly step down to a dead target.
    g.run(60);
    assert_eq!(g.primary(), Some(p));
    assert_eq!(g.replica(p).view(), old_view);
    assert_eq!(g.replica(p).transferring_to(), Some(dead as u16));

    // After transfer_timeout (160 ms), transfer aborts and primary resumes normal writes.
    assert!(
        g.run_until(300, |g| g.replica(p).transferring_to().is_none()),
        "transfer must time out cleanly"
    );
    assert_eq!(g.primary(), Some(p));
    assert_eq!(g.replica(p).view(), old_view);
    assert_eq!(g.replica(p).counters().leadership_transfers_timed_out, 1);
    assert_eq!(g.replica(p).counters().leadership_transfers_handed_off, 0);

    // Primary resumes committing batches immediately on the surviving quorum.
    let done = g.commit_batches(3);
    assert_eq!(done.len(), 3);
}

#[test]
fn election_timeout_and_transfer_timeout_config_bounds() {
    let mut c = Config::new(CLUSTER, 0, 0, 3, 1);
    c.heartbeat = 25 * MS;
    c.election_timeout = c.heartbeat * MIN_ELECTION_HEARTBEAT_RATIO - 1;
    assert!(
        c.check().is_err(),
        "election_timeout below lower bound must be refused"
    );

    c.election_timeout = c.heartbeat * MIN_ELECTION_HEARTBEAT_RATIO;
    assert_eq!(c.check(), Ok(()));
    assert_eq!(c.transfer_timeout_in_force(), 2 * c.election_timeout);

    c.transfer_timeout = Some(0);
    assert!(c.check().is_err(), "zero transfer_timeout must be refused");

    c.transfer_timeout = Some(120 * MS);
    assert_eq!(c.check(), Ok(()));
    assert_eq!(c.transfer_timeout_in_force(), 120 * MS);
}

#[test]
fn plan_leader_transfers_and_drain_spread_primaries_evenly() {
    for nodes in [3u16, 5u16] {
        let partitions = 16usize;
        let members: Vec<u16> = (0..nodes).collect();
        let lists = Lists::new(vec![members.clone(); partitions]).expect("valid lists");
        let marks = Marks::new();

        // 1. Startup: all 16 partitions initially led by node 0.
        let mut primaries: Vec<Option<u16>> = vec![Some(0); partitions];
        let startup_plan = plan_leader_transfers(CLUSTER, &lists, &marks, &primaries);
        assert!(
            !startup_plan.is_empty(),
            "skewed startup must plan transfers"
        );
        for (p, target) in startup_plan {
            primaries[p as usize] = Some(target);
        }
        let max_share = (partitions as u32).div_ceil(u32::from(nodes));
        let min_share = (partitions as u32) / u32::from(nodes);
        let mut counts: BTreeMap<u16, u32> = BTreeMap::new();
        for &p in &primaries {
            *counts.entry(p.unwrap()).or_default() += 1;
        }
        for n in 0..nodes {
            let c = counts.get(&n).copied().unwrap_or(0);
            assert!(
                (min_share..=max_share).contains(&c),
                "node {n} leads {c} of {partitions} across {nodes} nodes (expected {min_share}..={max_share})"
            );
        }
        // Re-running once balanced is a no-op.
        assert!(plan_leader_transfers(CLUSTER, &lists, &marks, &primaries).is_empty());

        // 2. Failover: mark node 0 down by having all peers list node 0 unheard.
        let mut down_marks = Marks::new();
        for peer in 1..nodes {
            down_marks.insert(NodeEntry::new(peer, 1, 1, false, true, vec![0]).expect("entry"));
        }
        // Simulate un-rebalanced failover where all of node 0's partitions fell onto node 1.
        for p in &mut primaries {
            if *p == Some(0) {
                *p = Some(1);
            }
        }
        let failover_plan = plan_leader_transfers(CLUSTER, &lists, &down_marks, &primaries);
        for (p, target) in failover_plan {
            assert_ne!(target, 0, "down node must never be targeted");
            primaries[p as usize] = Some(target);
        }
        let live_nodes = u32::from(nodes - 1);
        let failover_cap = (partitions as u32).div_ceil(live_nodes);
        let mut down_counts: BTreeMap<u16, u32> = BTreeMap::new();
        for &p in &primaries {
            *down_counts.entry(p.unwrap()).or_default() += 1;
        }
        assert_eq!(down_counts.get(&0).copied().unwrap_or(0), 0);
        for n in 1..nodes {
            assert!(down_counts.get(&n).copied().unwrap_or(0) <= failover_cap);
        }

        // 3. Recovery: node 0 returns healthy -> rebalance spreads back across all nodes.
        let recovery_plan = plan_leader_transfers(CLUSTER, &lists, &marks, &primaries);
        for (p, target) in recovery_plan {
            primaries[p as usize] = Some(target);
        }
        let mut rec_counts: BTreeMap<u16, u32> = BTreeMap::new();
        for &p in &primaries {
            *rec_counts.entry(p.unwrap()).or_default() += 1;
        }
        for n in 0..nodes {
            let c = rec_counts.get(&n).copied().unwrap_or(0);
            assert!((min_share..=max_share).contains(&c));
        }

        // 4. Drain node 1 -> node 1 leads 0 partitions.
        let drain_plan = plan_drain_transfers(CLUSTER, &lists, &marks, 1, &primaries).unwrap();
        assert!(!drain_plan.is_empty());
        for (p, target) in drain_plan {
            assert_eq!(primaries[p as usize], Some(1));
            assert_ne!(target, 1);
            primaries[p as usize] = Some(target);
        }
        assert!(
            primaries.iter().all(|&p| p != Some(1)),
            "drained node must lead 0 partitions"
        );

        // 5. Stale non-member current primary produces no transfer for that partition.
        let mut stale = primaries.clone();
        stale[0] = Some(999);
        let stale_plan = plan_leader_transfers(CLUSTER, &lists, &marks, &stale);
        assert!(
            stale_plan.iter().all(|&(p, _)| p != 0),
            "non-member stale primary must not emit a transfer"
        );
    }
}

#[test]
fn plan_drain_transfers_errors_and_fallback() {
    use zero_rs_cluster::{DrainPlanError, plan_drain_transfers};
    use zr_core::placement::{Lists, Marks, NodeEntry};

    const CLUSTER: u64 = 77;

    // 1. Invalid drain node (u16::MAX).
    let lists = Lists::new(vec![vec![0, 1, 2]]).unwrap();
    let marks = Marks::new();
    assert_eq!(
        plan_drain_transfers(CLUSTER, &lists, &marks, u16::MAX, &[Some(0)]),
        Err(DrainPlanError::InvalidNode { node: u16::MAX })
    );

    // 2. Sole-member partition led by drain_node cannot be drained.
    let sole = Lists::new(vec![vec![0, 1], vec![0]]).unwrap();
    assert_eq!(
        plan_drain_transfers(CLUSTER, &sole, &marks, 0, &[Some(0), Some(0)]),
        Err(DrainPlanError::UndrainablePartitions {
            drain_node: 0,
            partitions: vec![1],
        })
    );

    // 3. All remaining members excluded from preferred_leaders (all draining):
    // falls back to least-loaded non-drain_node member, ranking archive_full last.
    let mut all_drain_marks = Marks::new();
    all_drain_marks.insert(NodeEntry::new(1, 1, 1, true, true, vec![]).unwrap());
    all_drain_marks.insert(
        NodeEntry::new(2, 1, 1, true, true, vec![])
            .unwrap()
            .with_archive_full(true),
    );
    let fallback_lists = Lists::new(vec![vec![0, 1, 2], vec![0, 1, 2]]).unwrap();
    // Node 1 already leads partition 0, node 0 leads partition 1.
    // Because node 2 has archive_full=true, partition 1 falls back to node 1.
    let plan = plan_drain_transfers(
        CLUSTER,
        &fallback_lists,
        &all_drain_marks,
        0,
        &[Some(1), Some(0)],
    )
    .unwrap();
    assert_eq!(plan, vec![(1, 1)]);

    // Without archive_full, least-loaded fallback picks node 2 (0 primaries) over node 1 (1).
    let mut even_drain_marks = Marks::new();
    even_drain_marks.insert(NodeEntry::new(1, 1, 1, true, true, vec![]).unwrap());
    even_drain_marks.insert(NodeEntry::new(2, 1, 1, true, true, vec![]).unwrap());
    let even_plan = plan_drain_transfers(
        CLUSTER,
        &fallback_lists,
        &even_drain_marks,
        0,
        &[Some(1), Some(0)],
    )
    .unwrap();
    assert_eq!(even_plan, vec![(1, 2)]);
}

#[test]
fn need_snapshot_recovers_damaged_local_snapshot_at_same_and_higher_base() {
    // Part A: Same-base replacement snapshot (all replicas released to base=6,
    // peers hold snapshot at LSN 6 with id.base == victim.base() == 6).
    let mut g = Group::tuned(3, 55, |c| {
        c.heartbeat = 10 * MS;
        c.election_timeout = 80 * MS;
        c.request_timeout = 20 * MS;
        c.scrub_interval = 0;
        c.snapshot_chunk = 128;
        c.snapshot_window = 2;
        c.release_step = 16;
    });
    assert!(g.run_until(2_000, Group::settled));
    let _committed = g.commit_batches(10);
    assert!(g.run_until(1_000, Group::settled));

    let snap_6 = vec![0xA5u8; 512];
    for i in 0..3 {
        g.nodes[i].store.save_snapshot(6, &snap_6);
        g.call(i, |r, now, out| {
            r.snapshot_saved(Lsn(6));
            r.release(now, Lsn(6), out);
        });
    }
    assert!(g.run_until(1_000, |g| {
        (0..3).all(|i| g.replica(i).base() == Lsn(6)) && g.settled()
    }));

    let p = g.primary().expect("primary");
    let victim = (p + 1) % 3;
    let dead_peer = (p + 2) % 3;

    // Crash one peer so victim also proves peer rotation if it hits the dead peer first.
    g.crash(dead_peer);
    // Destroy all local snapshots on victim while its log base remains 6.
    g.nodes[victim].store.snapshots.clear();
    assert!(g.nodes[victim].store.snapshots.is_empty());

    let mut requested = false;
    g.call(victim, |r, now, out| {
        requested = r.need_snapshot(now, out);
    });
    assert!(requested);
    assert!(g.replica(victim).needs_snapshot());
    assert!(
        !g.replica(victim).settled(),
        "replica needing snapshot repair must not report settled"
    );

    // While snapshot_needed is set, an explicit SnapRequest must immediately
    // answer no_snapshot without issuing DiskOp::SnapRead against damaged files.
    let mut snap_reply_out = Vec::new();
    g.call(victim, |r, now, _| {
        let req = Message::new(
            CLUSTER,
            0,
            p as u16,
            r.view(),
            Body::SnapRequest {
                snap_lsn: 6,
                offset: 0,
            },
        );
        r.receive(now, req, &mut snap_reply_out);
    });
    assert!(
        snap_reply_out.iter().any(|o| matches!(
            o,
            Output::Send { to, message }
                if *to == p as u16 && matches!(message.body, Body::InstallSnap { total_len: 0, .. })
        )),
        "snapshot_needed replica must reply no_snapshot to explicit SnapRequest"
    );
    assert!(
        !snap_reply_out
            .iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::SnapRead { .. }))),
        "snapshot_needed replica must not issue DiskOp::SnapRead"
    );

    assert!(
        g.run_until(3_000, |g| !g.replica(victim).needs_snapshot()),
        "victim did not recover same-base snapshot from surviving peer"
    );
    assert_eq!(
        g.nodes[victim].store.snapshots.get(&6).map(|b| b.as_ref()),
        Some(snap_6.as_slice()),
        "victim must hold intact peer snapshot at LSN 6"
    );
    assert!(g.nodes[victim].installed.contains(&Lsn(6)));
    assert_eq!(g.replica(victim).base(), Lsn(6));
    assert!(g.replica(victim).counters().installed >= 1);

    // Part B: Higher-base replacement snapshot (peers also have snapshot at LSN 10 > base 6).
    g.start(dead_peer);
    assert!(g.run_until(2_000, Group::settled));
    let snap_10 = vec![0x5Au8; 640];
    for i in 0..3 {
        if i != victim {
            g.nodes[i].store.save_snapshot(10, &snap_10);
            g.call(i, |r, _, _| r.snapshot_saved(Lsn(10)));
        }
    }
    g.nodes[victim].store.snapshots.clear();
    g.call(victim, |r, now, out| {
        assert!(r.need_snapshot(now, out));
    });
    assert!(
        g.run_until(3_000, |g| !g.replica(victim).needs_snapshot()),
        "victim did not recover higher-base snapshot from peer"
    );
    assert_eq!(
        g.nodes[victim].store.snapshots.get(&10).map(|b| b.as_ref()),
        Some(snap_10.as_slice())
    );
    assert_eq!(g.replica(victim).base(), Lsn(10));
    assert!(g.run_until(1_000, Group::settled));

    // Part C: Single-node group has no peer to recover from -> returns false.
    let mut solo = Group::new(1, 99);
    assert!(solo.run_until(500, Group::settled));
    let _ = solo.commit_batches(4);
    solo.nodes[0].store.save_snapshot(2, b"solo snap");
    solo.call(0, |r, now, out| {
        r.snapshot_saved(Lsn(2));
        r.release(now, Lsn(2), out);
    });
    assert!(solo.run_until(500, |g| g.replica(0).base() == Lsn(2)));
    let mut solo_ok = true;
    solo.call(0, |r, now, out| {
        solo_ok = r.need_snapshot(now, out);
    });
    assert!(!solo_ok, "single-node group cannot fetch peer snapshot");
}

#[test]
fn want_snapshot_preserves_installing_and_upgrades_mid_download_local_repair() {
    // Part A: `want_snapshot` arrives while a same-base `local_repair` install
    // is already syncing (`t.installing == true`). `t.local_repair` must stay
    // set so completing the install clears `snapshot_needed` and emits
    // `Output::Installed(6)`, after which subsequent messages rebase to LSN 76.
    let mut g = Group::tuned(3, 71, |c| {
        c.heartbeat = 10 * MS;
        c.election_timeout = 500 * MS;
        c.request_timeout = 500 * MS;
        c.scrub_interval = 0;
        c.pipeline = 1;
        c.snapshot_chunk = 128;
        c.snapshot_window = 2;
        c.release_step = 80;
        c.catch_up_bytes = 1;
    });
    assert!(g.run_until(2_000, Group::settled));
    let _ = g.commit_batches(10);
    assert!(g.run_until(1_000, Group::settled));

    let snap_6 = vec![0xA5u8; 512];
    for i in 0..3 {
        g.nodes[i].store.save_snapshot(6, &snap_6);
        g.call(i, |r, now, out| {
            r.snapshot_saved(Lsn(6));
            r.release(now, Lsn(6), out);
        });
    }
    assert!(g.run_until(1_000, |g| {
        (0..3).all(|i| g.replica(i).base() == Lsn(6)) && g.settled()
    }));

    let p = g.primary().expect("primary");
    let victim = (p + 2) % 3;
    let other = (p + 1) % 3;

    // Mark batch 7 faulty while isolated and step once so its initial
    // RepairRequest is sent (and dropped) and backs off for `request_timeout`
    // (500 ms) while victim downloads `snap_6`.
    g.isolate(victim, true);
    g.nodes[victim].store.damage_body(7);
    g.call(victim, |r, _, out| r.suspect(Lsn(7), out));
    assert!(g.run_until(50, |g| g.replica(victim).faulty() == 1));
    g.step();

    // Heal victim long enough (~6 ms) to download `snap_6` and block at SnapInstall(6).
    g.isolate(victim, false);
    g.nodes[victim].store.snapshots.clear();
    g.nodes[victim].store.install_waits = true;
    g.call(victim, |r, now, out| {
        assert!(r.need_snapshot(now, out));
    });
    assert!(
        g.run_until(100, |g| matches!(
            g.nodes[victim].store.pending.front(),
            Some(DiskOp::SnapInstall { lsn: 6, .. })
        )),
        "victim did not reach pending SnapInstall(6) before repair retry"
    );
    assert_eq!(g.replica(victim).faulty(), 1);

    // Advance the quorum past the in-memory batch cache (cap = 2*pipeline + 64 = 66)
    // and release to base 76 while SnapInstall(6) waits.
    g.isolate(victim, true);
    let _ = g.commit_batches(70);
    let snap_76 = vec![0x3Cu8; 512];
    for i in [p, other] {
        g.nodes[i].store.save_snapshot(76, &snap_76);
        g.call(i, |r, now, out| {
            r.snapshot_saved(Lsn(76));
            r.release(now, Lsn(76), out);
        });
    }
    assert!(g.run_until(1_000, |g| {
        g.replica(p).base() == Lsn(76) && g.replica(other).base() == Lsn(76)
    }));

    // Heal victim while SnapInstall(6) is still pending; wait for a peer to
    // reply `Repair { base: 76, frame: None }` and deliver it so `want_snapshot`
    // runs while `t.installing == true`.
    g.recording = true;
    g.sent.clear();
    g.isolate(victim, false);
    assert!(
        g.run_until(1_000, |g| {
            g.sent.iter().any(|(_, to, m, _)| {
                *to as usize == victim
                    && matches!(
                        m.body,
                        Body::Repair {
                            base: 76,
                            frame: None,
                            ..
                        }
                    )
            })
        }),
        "victim did not trigger Repair(base=76, frame=None) while installing"
    );
    g.exchange();
    assert!(
        matches!(
            g.nodes[victim].store.pending.front(),
            Some(DiskOp::SnapInstall { lsn: 6, .. })
        ),
        "SnapInstall(6) must still be pending before install_waits clears"
    );
    assert!(g.replica(victim).needs_snapshot());

    // Complete SnapInstall(6): `t.local_repair` must still be set so completion
    // emits `Installed(6)` and clears `snapshot_needed`.
    g.nodes[victim].store.install_waits = false;
    g.exchange();
    assert!(
        g.nodes[victim].installed.contains(&Lsn(6)),
        "same-base local_repair install must emit Installed(6) even after want_snapshot"
    );
    assert!(
        !g.replica(victim).needs_snapshot(),
        "same-base local_repair install must clear snapshot_needed"
    );

    // Subsequent peer messages rebase victim to LSN 76 and settle the group.
    assert!(
        g.run_until(3_000, |g| {
            g.settled()
                && g.replica(victim).base() == Lsn(76)
                && !g.replica(victim).needs_snapshot()
        }),
        "victim did not rebase to LSN 76 after same-base install completed"
    );
    assert!(g.nodes[victim].installed.contains(&Lsn(76)));
    assert_eq!(
        g.nodes[victim].store.snapshots.get(&76).map(|b| b.as_ref()),
        Some(snap_76.as_slice())
    );

    // Part B: `want_snapshot` arrives mid-download (`!t.installing`,
    // `t.id.base == 6 < need`) from the EXACT SAME source peer `p2`.
    // `self.transfer` must be replaced immediately with a higher-base transfer
    // so victim2 installs `snap_80_b` directly without ever installing `snap_6_b`.
    let mut g2 = Group::tuned(3, 72, |c| {
        c.heartbeat = 10 * MS;
        c.election_timeout = 500 * MS;
        c.request_timeout = 500 * MS;
        c.scrub_interval = 0;
        c.pipeline = 1;
        c.snapshot_chunk = 64;
        c.snapshot_window = 1;
        c.release_step = 80;
        c.catch_up_bytes = 1;
    });
    assert!(g2.run_until(2_000, Group::settled));
    let _ = g2.commit_batches(14);
    assert!(g2.run_until(1_000, Group::settled));

    let snap_6_b = vec![0xB4u8; 512];
    for i in 0..3 {
        g2.nodes[i].store.save_snapshot(6, &snap_6_b);
        g2.call(i, |r, now, out| {
            r.snapshot_saved(Lsn(6));
            r.release(now, Lsn(6), out);
        });
    }
    assert!(g2.run_until(1_000, |g| {
        (0..3).all(|i| g.replica(i).base() == Lsn(6)) && g.settled()
    }));

    let p2 = g2.primary().expect("primary");
    // `(victim2 + 1) % 3 == p2`, so `start_local_snapshot_repair` picks `p2` first.
    let victim2 = (p2 + 2) % 3;
    let other2 = (p2 + 1) % 3;

    g2.nodes[victim2].store.snapshots.clear();
    g2.call(victim2, |r, now, out| {
        assert!(r.need_snapshot(now, out));
    });
    assert!(
        g2.run_until(100, |g| {
            let len = g.nodes[victim2].store.received.len();
            (64..512).contains(&len)
        }),
        "victim2 did not pause mid-download of same-base local_repair"
    );
    g2.isolate(victim2, true);
    assert!(g2.replica(victim2).needs_snapshot());
    assert!(!g2.nodes[victim2].installed.contains(&Lsn(6)));
    assert_eq!(g2.replica(victim2).counters().transfers_restarted, 0);

    // Advance `{p2, other2}` past the in-memory batch cache (cap = 66) to base 80
    // while `p2` retains `snap_6_b` alongside `snap_80_b`.
    let _ = g2.commit_batches(70);
    let snap_80_b = vec![0x6Du8; 512];
    for i in [p2, other2] {
        g2.nodes[i].store.save_snapshot(80, &snap_80_b);
        g2.call(i, |r, now, out| {
            r.snapshot_saved(Lsn(80));
            r.release(now, Lsn(80), out);
        });
    }
    assert!(g2.run_until(1_000, |g| {
        g.replica(p2).base() == Lsn(80) && g.replica(other2).base() == Lsn(80)
    }));

    // Heal only `victim2 <-> p2` so `want_snapshot` arrives from the exact same
    // source `p2` while `snap_6_b` is still mid-download (long before its 500 ms
    // request timeout fires).
    g2.recording = true;
    g2.sent.clear();
    g2.cut(victim2, p2, false);
    for lsn in 7..=14 {
        g2.nodes[victim2].store.damage_body(lsn);
        g2.call(victim2, |r, _, out| r.suspect(Lsn(lsn), out));
        g2.exchange();
    }
    assert_eq!(g2.replica(victim2).faulty(), 8);
    assert!(
        g2.run_until(1_000, |g| {
            g.sent.iter().any(|(from, to, m, _)| {
                *from as usize == p2
                    && *to as usize == victim2
                    && matches!(
                        m.body,
                        Body::Repair {
                            base: 80,
                            frame: None,
                            ..
                        }
                    )
            })
        }),
        "p2 did not send Repair(base=80, frame=None) to victim2"
    );

    assert!(
        g2.run_until(3_000, |g| {
            g.replica(victim2).base() == Lsn(80) && !g.replica(victim2).needs_snapshot()
        }),
        "victim2 did not upgrade mid-download local_repair to higher-base snap_80"
    );
    assert!(
        !g2.nodes[victim2].installed.contains(&Lsn(6)),
        "mid-download same-base local_repair must be replaced before installing LSN 6"
    );
    assert!(g2.nodes[victim2].installed.contains(&Lsn(80)));
    assert_eq!(
        g2.nodes[victim2]
            .store
            .snapshots
            .get(&80)
            .map(|b| b.as_ref()),
        Some(snap_80_b.as_slice())
    );

    g2.isolate(victim2, false);
    assert!(g2.run_until(2_000, Group::settled));
}
