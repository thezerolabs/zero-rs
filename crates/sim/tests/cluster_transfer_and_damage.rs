#![forbid(unsafe_code)]

//! Deterministic `ClusterWorld` simulation tests for graceful leadership
//! transfer, even-share primary placement and drain across multi-partition
//! groups, damaged-snapshot peer recovery, and disk-loss recovery without
//! reformatting.

use std::collections::BTreeMap;

use zero_rs_sim::{
    CLUSTER_LOG_DIR, ClusterConfig, ClusterPlan, ClusterWorld, LogStore, NetFaults, SIM_CLUSTER,
    run_cluster,
};
use zr_cluster::{TransferError, TransferStatus, plan_drain_transfers, plan_leader_transfers};
use zr_core::placement::{Lists, Marks, NodeEntry};
use zr_core::{IdemKey, Lsn, Nanos};
use zr_engine::{Caller, Outcome};
use zr_io::Faults;
use zr_store::segments::Shape;
use zr_testkit::ledger::{Answer, Command, Query};
use zr_wal::LogSecret;

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 30_000 * MS;

#[track_caller]
fn until(world: &mut ClusterWorld, within: Nanos, done: impl Fn(&ClusterWorld) -> bool) {
    let end = world.now() + within;
    while !done(world) {
        assert!(
            world.now() < end,
            "seed {}: waited {} ms without meeting condition\n{}",
            world.config().seed,
            within / MS,
            world.tail(60)
        );
        world.advance(2 * MS);
    }
}

#[track_caller]
fn wait_primary(world: &mut ClusterWorld, within: Nanos) -> usize {
    until(world, within, |w| w.primary().is_some());
    world.primary().expect("primary elected")
}

#[track_caller]
fn commit_raw_writes(world: &mut ClusterWorld, count: usize) -> Vec<(Lsn, u64)> {
    let mut committed = Vec::with_capacity(count);
    for _ in 0..count {
        let mut last = None;
        let deadline = world.now() + 5_000 * MS;
        while last.is_none() {
            assert!(
                world.now() < deadline,
                "seed {}: could not submit write within 5 s\n{}",
                world.config().seed,
                world.tail(60)
            );
            if let Some(p) = world.primary()
                && let Ok(lsn) = world.write(p)
            {
                last = Some((p, lsn));
                break;
            }
            world.advance(2 * MS);
        }
        let (p, lsn) = last.unwrap();
        until(world, 5_000 * MS, |w| {
            w.replica(p).is_some_and(|r| r.commit() >= lsn)
                || w.primary()
                    .and_then(|q| w.replica(q))
                    .is_some_and(|r| r.commit() >= lsn)
        });
        let holder = world.primary().unwrap_or(p);
        let hash = world
            .replica(holder)
            .and_then(|r| r.hash_at(lsn))
            .expect("committed batch hash");
        committed.push((lsn, hash));
    }
    committed
}

#[track_caller]
fn deposit_served(world: &mut ClusterWorld, key: &[u8], idem: u128, amount: u64) -> Lsn {
    let caller = Caller::new(key, b"", b"");
    let deadline = world.now() + 10_000 * MS;
    while world.now() < deadline {
        let Some(p) = world.primary() else {
            world.advance(2 * MS);
            continue;
        };
        let Some(tok) =
            world.submit_command(p, &caller, Some(IdemKey(idem)), Command::Deposit(amount))
        else {
            world.advance(2 * MS);
            continue;
        };
        let wait_end = (world.now() + 2_000 * MS).min(deadline);
        while world.now() < wait_end {
            if let Some(out) = world.take_outcome(tok) {
                match out {
                    Outcome::Accepted { position, .. } => return position.lsn,
                    Outcome::Refused(_) => break,
                    other => panic!("unexpected deposit outcome: {other:?}"),
                }
            }
            world.advance(2 * MS);
        }
    }
    panic!(
        "seed {}: deposit {idem} did not commit within 10 s\n{}",
        world.config().seed,
        world.tail(60)
    );
}

#[track_caller]
fn query_balance_served(world: &mut ClusterWorld, key: &[u8]) -> u64 {
    let caller = Caller::new(key, b"", b"");
    let deadline = world.now() + 10_000 * MS;
    while world.now() < deadline {
        let Some(p) = world.primary() else {
            world.advance(2 * MS);
            continue;
        };
        let Some(tok) = world.submit_query(p, &caller, Query::Balance) else {
            world.advance(2 * MS);
            continue;
        };
        let wait_end = (world.now() + 2_000 * MS).min(deadline);
        while world.now() < wait_end {
            if let Some(out) = world.take_outcome(tok) {
                match out {
                    Outcome::Answer {
                        answer: Answer(val),
                        ..
                    } => return val,
                    Outcome::Refused(_) => break,
                    other => panic!("unexpected query outcome: {other:?}"),
                }
            }
            world.advance(2 * MS);
        }
    }
    panic!(
        "seed {}: balance query did not answer within 10 s\n{}",
        world.config().seed,
        world.tail(60)
    );
}

#[track_caller]
fn transfer_until_primary(world: &mut ClusterWorld, target: u16, within: Nanos) {
    let end = world.now() + within;
    while world.primary_node() != Some(target) {
        assert!(
            world.now() < end,
            "seed {}: leadership transfer to node {target} did not finish within {} ms\n{}",
            world.config().seed,
            within / MS,
            world.tail(60)
        );
        match world.transfer_leadership(target) {
            Ok(TransferStatus::AlreadyLeader) => return,
            Ok(TransferStatus::Started { .. })
            | Err(TransferError::Busy)
            | Err(TransferError::NotPrimary) => {}
            Err(e) => panic!("unexpected transfer error toward {target}: {e}"),
        }
        world.advance(5 * MS);
    }
}

#[test]
fn leadership_transfer_under_load_and_packet_loss_keeps_agreement_across_seeds() {
    let mut completed_transfers = 0u64;
    for &(seed, replicas, served) in &[
        (71_001u64, 3u16, false),
        (71_002, 5, false),
        (71_003, 3, true),
        (71_004, 5, true),
        (71_005, 3, false),
        (71_006, 3, true),
    ] {
        let mut cfg = ClusterConfig::new(seed, replicas);
        cfg.net = NetFaults {
            drop: (1, 16),
            duplicate: (1, 20),
            hold: (1, 8),
            max_hold: 20 * MS,
            latency: (500_000, 3 * MS),
        };
        cfg.snapshot_every = 24;
        cfg.tune = |c| {
            c.heartbeat = 10 * MS;
            c.election_timeout = 100 * MS;
            c.transfer_timeout = Some(400 * MS);
        };
        let mut world = if served {
            ClusterWorld::served(cfg)
        } else {
            ClusterWorld::new(cfg)
        };
        wait_primary(&mut world, 5_000 * MS);

        let mut next_idem = 1u128;
        let mut expected_balance = 0u64;

        for round in 0..4u64 {
            // Drive live traffic before and alongside transfers.
            if served {
                for _ in 0..3 {
                    deposit_served(&mut world, b"alice", next_idem, 7);
                    next_idem += 1;
                    expected_balance += 7;
                }
            } else {
                let _ = commit_raw_writes(&mut world, 4);
            }

            let cur = world.primary_node().expect("active primary");
            let target = (cur + 1 + (round as u16 % (replicas - 1))) % replicas;
            assert_ne!(cur, target);
            transfer_until_primary(&mut world, target, 10_000 * MS);
            assert_eq!(world.primary_node(), Some(target));
            completed_transfers += 1;

            // Verify writes continue cleanly on the new primary.
            if served {
                deposit_served(&mut world, b"alice", next_idem, 5);
                next_idem += 1;
                expected_balance += 5;
            } else {
                let _ = commit_raw_writes(&mut world, 2);
            }
        }

        world.settle(SETTLE).unwrap_or_else(|v| {
            panic!(
                "seed {seed}: group did not settle after transfers: {v}\n{}",
                world.tail(60)
            )
        });
        if served {
            assert_eq!(query_balance_served(&mut world, b"alice"), expected_balance);
        }
        world
            .check()
            .unwrap_or_else(|f| panic!("seed {seed} broke rules: {f}"));
    }
    assert!(completed_transfers >= 24);
}

#[test]
fn multi_partition_drain_and_even_share_primary_spread_for_sixteen_partitions() {
    for nodes in [3u16, 5u16] {
        let partitions = 16usize;
        let members: Vec<u16> = (0..nodes).collect();
        let lists = Lists::new(vec![members; partitions]).expect("valid lists");
        let marks = Marks::new();

        // Build 16 independent replicated partitions sharing nodes `0..nodes`.
        let mut worlds: Vec<ClusterWorld> = (0..partitions)
            .map(|p| {
                let mut cfg = ClusterConfig::new(72_000 + u64::from(nodes) * 100 + p as u64, nodes);
                cfg.net = NetFaults::none();
                cfg.max_drift_ppm = 0;
                cfg.max_offset = 0;
                cfg.snapshot_every = u64::MAX;
                let mut w = ClusterWorld::new(cfg);
                w.settle(SETTLE).expect("partition initial settle");
                w
            })
            .collect();

        // Force an initial skewed placement where node 0 leads every partition.
        for w in &mut worlds {
            transfer_until_primary(w, 0, 5_000 * MS);
        }
        let primaries = |ws: &[ClusterWorld]| -> Vec<Option<u16>> {
            ws.iter().map(ClusterWorld::primary_node).collect()
        };
        assert!(primaries(&worlds).iter().all(|&p| p == Some(0)));

        // 1. Startup rebalance via preferred_leaders -> even share + 1 max.
        let plan = plan_leader_transfers(SIM_CLUSTER, &lists, &marks, &primaries(&worlds));
        assert!(!plan.is_empty());
        for (p, target) in plan {
            transfer_until_primary(&mut worlds[p as usize], target, 5_000 * MS);
        }
        let max_share = (partitions as u32).div_ceil(u32::from(nodes));
        let min_share = (partitions as u32) / u32::from(nodes);
        let count_leaders = |ws: &[ClusterWorld]| -> BTreeMap<u16, u32> {
            let mut counts = BTreeMap::new();
            for w in ws {
                let p = w.primary_node().expect("settled partition has primary");
                *counts.entry(p).or_default() += 1;
            }
            counts
        };
        let startup_counts = count_leaders(&worlds);
        for n in 0..nodes {
            let c = startup_counts.get(&n).copied().unwrap_or(0);
            assert!(
                (min_share..=max_share).contains(&c),
                "nodes={nodes}: node {n} leads {c}/{partitions} after startup spread (expected {min_share}..={max_share})"
            );
        }

        // 2. Failover: crash the last node across all 16 partitions and rebalance survivors.
        let crashed = nodes - 1;
        for w in &mut worlds {
            w.crash(usize::from(crashed));
            until(w, 5_000 * MS, |world| {
                world.primary_node().is_some_and(|p| p != crashed)
            });
        }
        let mut down_marks = Marks::new();
        for peer in 0..crashed {
            down_marks
                .insert(NodeEntry::new(peer, 1, 1, false, true, vec![crashed]).expect("entry"));
        }
        let failover_plan =
            plan_leader_transfers(SIM_CLUSTER, &lists, &down_marks, &primaries(&worlds));
        for (p, target) in failover_plan {
            assert_ne!(target, crashed);
            transfer_until_primary(&mut worlds[p as usize], target, 5_000 * MS);
        }
        let failover_cap = (partitions as u32).div_ceil(u32::from(nodes - 1));
        let failover_counts = count_leaders(&worlds);
        assert_eq!(failover_counts.get(&crashed).copied().unwrap_or(0), 0);
        for n in 0..crashed {
            let c = failover_counts.get(&n).copied().unwrap_or(0);
            assert!(
                c <= failover_cap,
                "nodes={nodes}: node {n} leads {c}/{partitions} after failover (cap {failover_cap})"
            );
        }

        // 3. Recovery: bring the crashed node back and rebalance back to all nodes.
        for w in &mut worlds {
            w.restart(usize::from(crashed));
            w.settle(SETTLE).expect("partition recovers crashed node");
        }
        let recovery_plan = plan_leader_transfers(SIM_CLUSTER, &lists, &marks, &primaries(&worlds));
        for (p, target) in recovery_plan {
            transfer_until_primary(&mut worlds[p as usize], target, 5_000 * MS);
        }
        let recovery_counts = count_leaders(&worlds);
        for n in 0..nodes {
            let c = recovery_counts.get(&n).copied().unwrap_or(0);
            assert!(
                (min_share..=max_share).contains(&c),
                "nodes={nodes}: node {n} leads {c}/{partitions} after recovery (expected {min_share}..={max_share})"
            );
        }

        // 4. Drain node 0 across all 16 partitions -> node 0 leads 0 partitions.
        let drain_plan =
            plan_drain_transfers(SIM_CLUSTER, &lists, &marks, 0, &primaries(&worlds)).unwrap();
        assert!(!drain_plan.is_empty());
        for (p, target) in drain_plan {
            transfer_until_primary(&mut worlds[p as usize], target, 5_000 * MS);
        }
        let drain_counts = count_leaders(&worlds);
        assert_eq!(
            drain_counts.get(&0).copied().unwrap_or(0),
            0,
            "drained node 0 must lead 0 partitions"
        );

        // Every partition commits post-drain writes and passes all safety rules.
        for (p, w) in worlds.iter_mut().enumerate() {
            let _ = commit_raw_writes(w, 2);
            w.settle(SETTLE)
                .unwrap_or_else(|v| panic!("partition {p} did not settle: {v}"));
            w.check()
                .unwrap_or_else(|f| panic!("partition {p} broke rules: {f}"));
        }
    }
}

#[test]
fn damaged_snapshot_recovers_from_peer_on_three_and_five_node_raw_and_served_groups() {
    for &(replicas, served) in &[(3u16, false), (5u16, false), (3u16, true), (5u16, true)] {
        let seed = 73_000 + u64::from(replicas) * 10 + u64::from(served);
        let mut cfg = ClusterConfig::new(seed, replicas);
        cfg.net = NetFaults::none();
        cfg.max_drift_ppm = 0;
        cfg.max_offset = 0;
        cfg.snapshot_every = 16;
        cfg.snapshot_pad = 300;
        cfg.tune = |c| {
            c.release_step = 4;
            c.max_batches = 1 << 14;
        };
        let mut world = if served {
            ClusterWorld::served(cfg)
        } else {
            ClusterWorld::new(cfg)
        };
        world.settle(SETTLE).expect("initial settle");

        let p = wait_primary(&mut world, 5_000 * MS);
        let hit = (p + 1) % replicas as usize;

        let mut next_idem = 1u128;
        let mut expected_balance = 0u64;
        if served {
            for _ in 0..70 {
                deposit_served(&mut world, b"alice", next_idem, 3);
                next_idem += 1;
                expected_balance += 3;
            }
        } else {
            let _ = commit_raw_writes(&mut world, 70);
        }

        // Wait until `hit` has released its log behind its local snapshots.
        until(&mut world, 5_000 * MS, |w| {
            w.replica(hit).is_some_and(|r| r.base() >= Lsn(16))
        });

        // Corrupt EVERY intact snapshot on `hit`'s disk so local fallback is impossible.
        let mut destroyed = 0u64;
        while world.corrupt_snapshot(hit).is_some() {
            destroyed += 1;
        }
        assert!(
            destroyed >= 2,
            "expected at least 2 intact snapshots on replica {hit}, destroyed {destroyed}"
        );

        // Restart `hit`: its log starts past 0 and NO intact local snapshot exists.
        world.kill(hit);
        world.restart_after(hit, 20 * MS);
        until(&mut world, 5_000 * MS, |w| !w.is_down(hit));

        if served {
            for _ in 0..10 {
                deposit_served(&mut world, b"alice", next_idem, 2);
                next_idem += 1;
                expected_balance += 2;
            }
        } else {
            let _ = commit_raw_writes(&mut world, 10);
        }

        world.settle(SETTLE).unwrap_or_else(|v| {
            panic!(
                "replicas={replicas} served={served}: did not settle after total snapshot damage: {v}\n{}",
                world.tail(80)
            )
        });
        assert!(
            world.counters(hit).installed >= 1,
            "replicas={replicas} served={served}: replica {hit} must install a peer replacement snapshot"
        );
        if served {
            assert_eq!(query_balance_served(&mut world, b"alice"), expected_balance);
        }
        let report = world
            .check()
            .unwrap_or_else(|f| panic!("replicas={replicas} served={served} broke rules: {f}"));
        assert_eq!(report.snapshots_damaged, destroyed);
    }
}

/// Builds the exact `every_fault` group configuration under `ZR_SIM_ONLY`
/// (`crash_scramble`, `crash_tear_block`, `crash_lose_dir`, `crash_keep_cache`
/// disabled) so reported regression seeds replay identically.
fn every_fault_only_group_cfg(seed: u64, replicas: u16) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    if (seed / 12).is_multiple_of(2) {
        cfg.snapshot_every = u64::MAX;
    }
    let crash = match seed % 3 {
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
    cfg.disk = Faults {
        crash_scramble: (0, 1),
        crash_tear_block: (0, 1),
        crash_lose_dir: (0, 1),
        crash_keep_cache: (0, 1),
        ..crash
    };
    if (seed / 3).is_multiple_of(4) {
        cfg.net = NetFaults {
            drop: (1, 8),
            duplicate: (1, 20),
            hold: (1, 5),
            ..NetFaults::default()
        };
    }
    cfg
}

#[test]
fn reported_every_fault_seeds_recover_from_snapshot_rot_and_damage() {
    // Seed 33000335: 3 replicas, released logs, bit-rot only on damaged replica.
    {
        let cfg = every_fault_only_group_cfg(33_000_335, 3);
        let damaged = Faults {
            rot: (1, 2000),
            ..cfg.disk.clone()
        };
        let plan = ClusterPlan {
            steps: 3_000,
            damage_snapshot: (0, 1),
            damaged_disk: Some(damaged),
            ..ClusterPlan::default()
        };
        let report = run_cluster(cfg, &plan).unwrap_or_else(|f| panic!("seed 33000335 broke: {f}"));
        assert!(
            report.installed > 0,
            "seed 33000335 expected peer snapshot recovery to install a replacement"
        );
    }

    // Seed 33000014 (3 replicas) and 35000008 (5 replicas): released logs with damage_snapshot only.
    for &(seed, replicas) in &[(33_000_014u64, 3u16), (35_000_008u64, 5u16)] {
        let cfg = every_fault_only_group_cfg(seed, replicas);
        let damaged = cfg.disk.clone();
        let plan = ClusterPlan {
            steps: 3_000,
            damage_snapshot: (1, 300),
            damaged_disk: Some(damaged),
            ..ClusterPlan::default()
        };
        let report = run_cluster(cfg, &plan)
            .unwrap_or_else(|f| panic!("seed {seed} (replicas={replicas}) broke: {f}"));
        assert!(
            report.snapshots_damaged > 0,
            "seed {seed} expected snapshot damage to occur"
        );
        assert!(
            report.installed > 0,
            "seed {seed} expected peer snapshot installation to recover damaged snapshots"
        );
    }
}

#[test]
fn seeded_damage_snapshot_chaos_recovers_across_three_and_five_replicas() {
    let mut total_damaged = 0u64;
    let mut total_installed = 0u64;
    for &(replicas, base_seed, count) in &[(3u16, 74_000u64, 6u64), (5u16, 75_000u64, 4u64)] {
        for offset in 0..count {
            let seed = base_seed + offset;
            let mut cfg = ClusterConfig::new(seed, replicas);
            cfg.snapshot_every = 16;
            cfg.snapshot_pad = 256;
            cfg.net = NetFaults {
                drop: (1, 16),
                duplicate: (1, 24),
                hold: (1, 8),
                ..NetFaults::default()
            };
            let damaged = Faults {
                crash_tear_block: (1, 4),
                rot: (1, 1500),
                read_fail: (1, 400),
                ..cfg.disk.clone()
            };
            let plan = ClusterPlan {
                steps: 1_200,
                damage_snapshot: (1, 120),
                corrupt_chunk: (1, 20),
                damaged_disk: Some(damaged),
                ..ClusterPlan::default()
            };
            let report = run_cluster(cfg, &plan)
                .unwrap_or_else(|f| panic!("chaos seed {seed} (replicas={replicas}) broke: {f}"));
            total_damaged += report.snapshots_damaged;
            total_installed += report.installed;
        }
    }
    assert!(
        total_damaged > 0 && total_installed > 0,
        "chaos sweep must exercise snapshot damage ({total_damaged}) and peer installs ({total_installed})"
    );
}

#[test]
fn disk_loss_restart_without_reformatting_never_loses_committed_batches() {
    // Models a replica that loses its disk and starts again with the initial
    // group configuration without reformatting (`new_group: false`): it boots
    // unanchored (`superblock: None`), recovers from surviving peers, and
    // preserves every committed batch even when another member subsequently
    // crashes.
    for &(seed, replicas, served) in &[
        (76_001u64, 3u16, false),
        (76_002, 5, false),
        (76_003, 3, true),
        (76_004, 5, true),
        (76_005, 3, false),
        (76_006, 3, true),
    ] {
        let mut cfg = ClusterConfig::new(seed, replicas);
        cfg.net = NetFaults {
            drop: (1, 20),
            duplicate: (1, 24),
            hold: (1, 10),
            max_hold: 15 * MS,
            latency: (400_000, 2 * MS),
        };
        cfg.snapshot_every = 16;
        let mut world = if served {
            ClusterWorld::served(cfg)
        } else {
            ClusterWorld::new(cfg)
        };
        world.settle(SETTLE).expect("initial settle");

        let mut committed_raw = Vec::new();
        let mut next_idem = 1u128;
        let mut expected_balance = 0u64;

        for round in 0..3usize {
            if served {
                for _ in 0..8 {
                    deposit_served(&mut world, b"alice", next_idem, 11);
                    next_idem += 1;
                    expected_balance += 11;
                }
            } else {
                committed_raw.extend(commit_raw_writes(&mut world, 8));
            }

            let p = wait_primary(&mut world, 5_000 * MS);
            let victim = (p + 1 + (round % (replicas as usize - 1))) % replicas as usize;

            // Wipe victim's disk completely and restart without reformatting.
            world.lose_disk(victim);
            world.restart_after(victim, 10 * MS);
            until(&mut world, 5_000 * MS, |w| !w.is_down(victim));

            // Commit more writes while victim recovers from peers.
            if served {
                for _ in 0..4 {
                    deposit_served(&mut world, b"alice", next_idem, 5);
                    next_idem += 1;
                    expected_balance += 5;
                }
            } else {
                committed_raw.extend(commit_raw_writes(&mut world, 4));
            }

            // Wait for victim to finish unanchored recovery and settle.
            world.settle(SETTLE).unwrap_or_else(|v| {
                panic!("seed {seed} round {round}: did not settle after disk loss: {v}")
            });

            // Immediately crash a DIFFERENT member (the current primary!) so
            // the recovered victim must participate in the surviving quorum
            // without losing a single committed batch.
            let other = wait_primary(&mut world, 5_000 * MS);
            let crash_node = if other == victim {
                (victim + 1) % replicas as usize
            } else {
                other
            };
            world.crash(crash_node);
            until(&mut world, 5_000 * MS, |w| {
                w.primary().is_some_and(|q| q != crash_node)
            });

            if served {
                assert_eq!(query_balance_served(&mut world, b"alice"), expected_balance);
                deposit_served(&mut world, b"alice", next_idem, 3);
                next_idem += 1;
                expected_balance += 3;
            } else {
                let new_p = world.primary().expect("surviving quorum elected primary");
                let r = world.replica(new_p).expect("primary up");
                let base = r.base();
                for &(lsn, hash) in &committed_raw {
                    if lsn >= base {
                        assert_eq!(
                            r.hash_at(lsn),
                            Some(hash),
                            "seed {seed}: committed batch {lsn} lost after disk-loss recovery"
                        );
                    }
                }
                committed_raw.extend(commit_raw_writes(&mut world, 3));
            }

            world.restart(crash_node);
            world.settle(SETTLE).unwrap_or_else(|v| {
                panic!("seed {seed} round {round}: did not settle after peer restart: {v}")
            });
        }

        if served {
            assert_eq!(query_balance_served(&mut world, b"alice"), expected_balance);
        }
        let report = world
            .check()
            .unwrap_or_else(|f| panic!("seed {seed} broke rules after disk loss: {f}"));
        assert_eq!(report.disks_lost, 3);
    }
}

#[test]
fn persistent_unreadable_batch_heals_from_peer_on_batches_and_segments() {
    for &segments in &[false, true] {
        let seed = if segments { 231_102 } else { 231_101 };
        let mut cfg = ClusterConfig::new(seed, 3);
        cfg.net = NetFaults::none();
        cfg.max_drift_ppm = 0;
        cfg.max_offset = 0;
        cfg.snapshot_every = u64::MAX;
        cfg.store = if segments {
            let shape = Shape::new(4096, 16, LogSecret::new(seed ^ 0x51a9_2310), SIM_CLUSTER)
                .expect("valid segment shape");
            LogStore::Segments(shape)
        } else {
            LogStore::Batches
        };
        let mut world = ClusterWorld::new(cfg);
        world.settle(SETTLE).expect("initial settle");

        let committed = commit_raw_writes(&mut world, 10);
        world.settle(SETTLE).expect("settled before damage");

        let p = wait_primary(&mut world, 5_000 * MS);
        let victim = (p + 1) % 3;
        world.crash(victim);

        let (file_name, range) = if segments {
            let (seq, parts) = world
                .segment_parts(victim)
                .into_iter()
                .find(|(_, parts)| {
                    parts
                        .iter()
                        .any(|part| matches!(part.kind, zr_store::segments::PartKind::Body { .. }))
                })
                .expect("segment holding acknowledged batch");
            let body = parts
                .iter()
                .find(|part| matches!(part.kind, zr_store::segments::PartKind::Body { .. }))
                .expect("body part");
            (
                zr_store::segments::segment_file(seq),
                body.at..body.at.saturating_add(body.len.min(64)),
            )
        } else {
            let files = world.batch_files(victim);
            assert!(files.len() >= 3, "expected >= 3 batch files, got {files:?}");
            let first = files[1];
            let name = zero_rs_sim::batch_file(first);
            let len = world
                .disk(victim)
                .read_file(CLUSTER_LOG_DIR, &name)
                .expect("batch bytes")
                .len() as u64;
            let start = zero_rs_sim::BATCH_AT;
            (name, start..len.min(start + 64))
        };
        assert!(
            world
                .disk(victim)
                .fail_reads_persistently(CLUSTER_LOG_DIR, &file_name, range),
            "segments={segments}: inject persistent unreadable range into {file_name}"
        );

        world.restart(victim);
        world.settle(SETTLE).unwrap_or_else(|v| {
            panic!(
                "segments={segments}: did not settle after persistent read error: {v}\n{}",
                world.tail(80)
            )
        });
        assert!(
            world.counters(victim).repaired >= 1,
            "segments={segments}: expected victim {victim} to repair unreadable batch from peer: {:?}",
            world.counters(victim)
        );
        assert!(
            world
                .disk(victim)
                .unreadable_ranges(CLUSTER_LOG_DIR, &file_name)
                .is_empty(),
            "segments={segments}: expected peer repair overwrite to heal unreadable ranges on {file_name}"
        );
        let holder = world.primary().expect("primary up");
        let r = world.replica(holder).expect("primary replica");
        for &(lsn, hash) in &committed {
            assert_eq!(
                r.hash_at(lsn),
                Some(hash),
                "segments={segments}: committed batch {lsn} altered"
            );
        }
        let report = world
            .check()
            .unwrap_or_else(|f| panic!("segments={segments}: broke rules: {f}"));
        assert_eq!(
            report.keeper_stops, 0,
            "segments={segments}: replica must not loop on keeper_refused"
        );
    }
}
