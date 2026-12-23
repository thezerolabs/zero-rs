//! Deterministic simulator tests for causal/versioned WAL envelopes + HLC
//! monotonicity, two-phase VSR superblock rolling upgrades, and non-blocking
//! plaintext `WalObserver` lag/catch-up recovery.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use zero_rs_sim::{CLUSTER_META_DIR, ClusterConfig, ClusterWorld, NetFaults, SimConfig, World};
use zr_base::{HlcClock, HlcDriftError, HlcTimestamp, NamespaceId, NodeId, SimRng};
use zr_cluster::{PeerWireCaps, RollingUpgradeState, UpgradePhase, Versions, WireVersionRefusal};
use zr_core::{
    App, CodecCtx, DecodeOutcome, KeyRange, Log, Lsn, Nanos, Position, Promise, Records,
    RefusalCode, StateStore, TableId, TableSpec, Timestamp,
};
use zr_engine::{
    BoundedObserverTap, Caller, CausalCommand, CommittedDelta, Engine, EngineConfig,
    ObserverCatchUp, ObserverEvent, Outcome, PayloadDecryptor, StateCatchUpReader, WalObserver,
};
use zr_io::{Clock, Faults, SimClock, SimDisk};
use zr_runtime::{ObserverCatchUpDriver, ObserverConfig};
use zr_state::MemStore;
use zr_testkit::Ledger;
use zr_testkit::ledger::{Command, Fact};
use zr_wal::{
    CausalEnvelope, ENVELOPE_SCHEMA_VER, EnvelopeDecodeError, Superblock, SuperblockWireVersions,
    Wal, WalConfig, decode_enveloped_record, encode_enveloped_record,
    read_superblock_wire_versions,
};

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 20_000 * MS;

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

#[track_caller]
fn commit_batches(world: &mut ClusterWorld, count: usize) -> Lsn {
    until(world, 5_000 * MS, |w| w.primary().is_some());
    let p = world.primary().unwrap();
    let mut last = Lsn(0);
    for _ in 0..count {
        last = world
            .write(p)
            .unwrap_or_else(|r| panic!("replica {p} refused write: {r:?}\n{}", world.tail(40)));
        world.advance(MS);
    }
    until(world, 5_000 * MS, |w| {
        w.replica(p).is_some_and(|r| r.commit() >= last)
    });
    last
}

#[test]
fn hlc_monotonic_over_100k_burst_within_1ms_with_backward_skew_and_torn_wal_envelope_recovery() {
    let rng = SimRng::new(0x031_147);
    let ns = NamespaceId::generate_at(1_700_000_000_000, &rng).unwrap();
    let origin_node = NodeId::generate_at(1_700_000_000_000, &rng).unwrap();
    let mut clock = HlcClock::with_max_drift_us(7, 50_000);

    // 120,000 events all packed inside a single 1 ms window (1,000 us) with
    // frequent backward clock skew jumps and remote HLC observations.
    let base_us: u64 = 1_700_000_000_000;
    let mut prev = clock.tick(base_us);
    let mut skewed_in_window = 0usize;
    let mut skewed_out_of_window = 0usize;
    for i in 0..120_000u64 {
        let wall_us = if i % 5 == 0 {
            // Backward jump up to 60 seconds behind the current physical clock.
            base_us.saturating_sub(500 + (i % 60_000_000))
        } else {
            // Stay strictly within 1 ms [base_us, base_us + 999].
            base_us + (i % 1_000)
        };
        let ts = if i % 10_000 == 5_000 {
            let remote = HlcTimestamp::new(base_us + 250, 99, 99);
            if i == 55_000 {
                assert_eq!(wall_us, base_us - 55_500);
            }
            if i <= 45_000 {
                let merged = clock.observe(wall_us, remote).unwrap();
                assert_eq!(merged.physical_us, prev.physical_us);
                assert_eq!(merged.logical, prev.logical + 1);
                skewed_in_window += 1;
                merged
            } else {
                assert_eq!(
                    clock.observe(wall_us, remote),
                    Err(HlcDriftError {
                        remote_us: base_us + 250,
                        local_us: wall_us,
                        max_drift_us: 50_000,
                    })
                );
                assert_eq!(clock.last(), prev);
                skewed_out_of_window += 1;
                continue;
            }
        } else if i % 10_000 == 5_001 {
            let remote = HlcTimestamp::new(base_us + 250, 99, 99);
            clock.observe(wall_us, remote).unwrap()
        } else {
            clock.tick(wall_us)
        };
        assert!(
            ts > prev,
            "HLC went backwards at i={i}: prev={prev} ts={ts}"
        );
        assert!(
            ts.to_be_bytes() > prev.to_be_bytes(),
            "big-endian HLC wire encoding failed sort order at i={i}"
        );
        assert_eq!(HlcTimestamp::from_slice(&ts.to_be_bytes()), Some(ts));
        prev = ts;
    }
    assert_eq!(skewed_in_window, 5);
    assert_eq!(skewed_out_of_window, 7);
    // Excessive forward remote drift is rejected cleanly.
    let far_future = HlcTimestamp::new(base_us + 500_000, 0, 99);
    assert!(clock.observe(base_us, far_future).is_err());

    // Persist 32 causal-enveloped WAL records onto SimDisk, then crash mid-write
    // with crash_tear to simulate a torn envelope header at the WAL tail.
    let sim_clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(147, sim_clock.clone());
    let wal_cfg = WalConfig {
        segment_size: 256 * 1024,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(disk.dir("wal"), wal_cfg.clone()).unwrap();
    let mut expected = Vec::new();
    let mut encode_buf = Vec::with_capacity(512);

    for seq in 1..=32u64 {
        let hlc_ts = clock.tick(base_us + 1_000 + seq);
        let mut idem = [0u8; 32];
        idem[..8].copy_from_slice(&seq.to_le_bytes());
        let env = CausalEnvelope::new(
            ns,
            hlc_ts,
            origin_node,
            seq,
            idem,
            (seq > 1).then_some(seq - 1),
        );

        // Verify zero-allocation encode into caller buffer and every torn cut.
        encode_buf.clear();
        let cap_before = encode_buf.capacity();
        env.encode(&mut encode_buf);
        assert_eq!(encode_buf.capacity(), cap_before);
        for cut in 0..encode_buf.len() {
            assert!(matches!(
                CausalEnvelope::decode_prefix(&encode_buf[..cut]),
                Err(EnvelopeDecodeError::Truncated { .. })
            ));
        }

        let payload = format!("causal-payload-{seq:04}");
        encode_buf.clear();
        encode_enveloped_record(&env, payload.as_bytes(), &mut encode_buf);

        let mut batch = Records::new();
        batch.push(&encode_buf);
        wal.begin_append(&batch).unwrap();
        let durable = loop {
            if let Some(res) = wal.poll_append() {
                break res.unwrap();
            }
            sim_clock.advance(25_000);
        };
        assert_eq!(durable, Lsn(seq));
        expected.push((Lsn(seq), env, payload.into_bytes()));
    }

    // Inject torn-write crash on record 33 (large enough to span sectors).
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        latency: (100_000, 300_000),
        ..Faults::default()
    });
    let torn_env = CausalEnvelope::new(
        ns,
        clock.tick(base_us + 2_000),
        origin_node,
        33,
        [0xFF; 32],
        Some(32),
    );
    encode_buf.clear();
    encode_enveloped_record(&torn_env, &[0xCC; 2048], &mut encode_buf);
    let mut torn_batch = Records::new();
    torn_batch.push(&encode_buf);
    wal.begin_append(&torn_batch).unwrap();
    drop(wal);
    disk.crash();
    disk.set_faults(Faults::default());

    // Reopen WAL: torn tail is cut off cleanly and records 1..=32 survive intact.
    let mut reopened = Wal::open(disk.dir("wal"), wal_cfg).unwrap();
    assert_eq!(reopened.last(), Lsn(32));
    let mut recovered = Vec::new();
    let mut last_hlc = HlcTimestamp::ZERO;
    reopened
        .replay(Lsn(1), &mut |lsn, raw| {
            let (env, payload) = decode_enveloped_record(raw).expect("valid enveloped record");
            assert!(env.hlc_ts > last_hlc);
            last_hlc = env.hlc_ts;
            recovered.push((lsn, env, payload.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(recovered, expected);
}

#[test]
fn vsr_three_node_rolling_upgrade_under_live_writes_leader_changes_and_crash_restart() {
    let old = Versions::RELEASED.highest();
    let new = Versions::rehearse();
    let v_old_only = Versions::new(old, old).unwrap();
    let v_mixed = Versions::new(old, new).unwrap();
    let v_new_only = Versions::new(new, new).unwrap();

    let mut cfg = ClusterConfig::new(148, 3);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg.versions = |_| Versions::RELEASED;
    let mut world = ClusterWorld::new(cfg);
    world.settle(SETTLE).unwrap();

    // Persist initial superblock wire versions (N, N) on each replica and track
    // each replica's RollingUpgradeState alongside the live VSR group.
    let initial_sb_vers = SuperblockWireVersions::new(old, old).unwrap();
    let mut states: Vec<RollingUpgradeState> = (0..3u16)
        .map(|node| RollingUpgradeState::new(node, old, initial_sb_vers, [0, 1, 2]).unwrap())
        .collect();

    for i in 0..3usize {
        world.kill(i);
        let mut sb = Superblock::open_with_area(world.disk(i).dir(CLUSTER_META_DIR)).unwrap();
        sb.write_wire_versions(initial_sb_vers).unwrap();
        drop(sb);
        world.restart(i);
    }
    world.settle(SETTLE).unwrap();
    let mut committed = commit_batches(&mut world, 5);
    assert!(committed.0 >= 5);

    // Phase 1: upgrade replicas one at a time, starting with the current
    // primary to force a live leader change, plus an injected crash/restart on
    // the second replica.
    let first_primary = world.primary().expect("settled group has a primary");
    let upgrade_order = [
        first_primary,
        (first_primary + 1) % 3,
        (first_primary + 2) % 3,
    ];

    for (step, &node) in upgrade_order.iter().enumerate() {
        let was_primary = world.primary() == Some(node);
        if step == 1 {
            // Exercise an unclean crash + restart fault mid-rolling-upgrade.
            world.crash(node);
        } else {
            world.kill(node);
        }

        // Remaining quorum elects a new primary if needed and keeps committing.
        let new_commit = commit_batches(&mut world, 4);
        assert!(new_commit > committed);
        if was_primary {
            let new_primary = world.primary().expect("quorum elected new primary");
            assert_ne!(
                new_primary, node,
                "killing primary must force leader change"
            );
        }

        // Upgrade binary on `node` to support N..=N+1 while superblock stays at
        // active_wire_ver = N.
        let persisted = read_superblock_wire_versions(&*world.disk(node).dir(CLUSTER_META_DIR))
            .unwrap()
            .expect("intact superblock");
        assert_eq!(persisted, initial_sb_vers);
        states[node] = RollingUpgradeState::new(node as u16, new, persisted, [0, 1, 2]).unwrap();
        assert_eq!(states[node].emit_version(), old);
        assert!(states[node].can_decode(old));
        assert!(states[node].can_decode(new));
        assert_eq!(
            states[node].phase(),
            UpgradePhase::Phase1Mixed { target_ver: new }
        );

        world.set_versions(node, v_mixed);
        world.restart(node);
        committed = commit_batches(&mut world, 4);
        assert!(committed > new_commit);

        // Exchange PeerWireCaps across all 3 replicas after this step.
        let caps: Vec<PeerWireCaps> = states.iter().map(RollingUpgradeState::local_caps).collect();
        let mut phase2_actions = [None; 3];
        for (i, state) in states.iter_mut().enumerate() {
            for (j, &peer_caps) in caps.iter().enumerate() {
                if i == j {
                    continue;
                }
                if let Some(action) = state.record_peer_caps(j as u16, peer_caps).unwrap() {
                    phase2_actions[i] = Some(action);
                }
            }
        }

        if step < 2 {
            // Not all active replicas upgraded yet -> MUST stay in Phase 1 and
            // emit `old`!
            for (i, action) in phase2_actions.iter().enumerate() {
                assert!(
                    action.is_none(),
                    "replica {i} must not activate Phase 2 before all active members confirm N+1"
                );
                assert_eq!(states[i].emit_version(), old);
            }
        } else {
            // All 3 active replicas confirmed N+1 -> Phase 2 atomic superblock
            // bump to active_wire_ver = N+1 on every replica!
            for (i, action) in phase2_actions.into_iter().enumerate() {
                let action = action.expect("all 3 replicas must trigger Phase 2 activation");
                assert_eq!(action.next, SuperblockWireVersions::new(old, new).unwrap());
                assert_eq!(
                    states[i].phase(),
                    UpgradePhase::Phase2Ready { target_ver: new }
                );
                world.kill(i);
                let mut sb =
                    Superblock::open_with_area(world.disk(i).dir(CLUSTER_META_DIR)).unwrap();
                states[i].apply_to_superblock(&mut sb, action).unwrap();
                assert_eq!(
                    sb.wire_versions(),
                    SuperblockWireVersions::new(old, new).unwrap()
                );
                drop(sb);
                assert_eq!(states[i].emit_version(), new);
                assert_eq!(states[i].phase(), UpgradePhase::Steady);
                world.set_versions(i, v_new_only);
                world.restart(i);
                committed = commit_batches(&mut world, 4);
            }
        }
    }

    // Verify persisted Phase 2 wire versions survive a subsequent crash/restart
    // and live writes continue with zero lost commits.
    world.crash(0);
    committed = commit_batches(&mut world, 4);
    assert_eq!(
        read_superblock_wire_versions(&*world.disk(0).dir(CLUSTER_META_DIR)).unwrap(),
        Some(SuperblockWireVersions::new(old, new).unwrap())
    );
    world.restart(0);
    world.settle(SETTLE).unwrap();
    let report = world.check().unwrap_or_else(|f| panic!("{f}"));
    assert_eq!(report.versions_refused, 0);
    assert!(report.sent_at.get(&old).is_some_and(|&n| n > 0));
    assert!(report.sent_at.get(&new).is_some_and(|&n| n > 0));
    assert!(committed.0 >= 30);

    // Advance min_supported_ver to N+1 and verify refusal of a stale N-only peer.
    let stale_peer_caps = PeerWireCaps::new(old, old, old).unwrap();
    for (i, state) in states.iter_mut().enumerate() {
        let min_action = state
            .advance_min_supported(new)
            .unwrap()
            .expect("min_supported_ver bump action");
        world.kill(i);
        let mut sb = Superblock::open_with_area(world.disk(i).dir(CLUSTER_META_DIR)).unwrap();
        state.apply_to_superblock(&mut sb, min_action).unwrap();
        drop(sb);
        assert_eq!(
            read_superblock_wire_versions(&*world.disk(i).dir(CLUSTER_META_DIR)).unwrap(),
            Some(SuperblockWireVersions::new(new, new).unwrap())
        );
        let refusal = state
            .record_peer_caps(((i + 1) % 3) as u16, stale_peer_caps)
            .unwrap_err();
        assert_eq!(
            refusal,
            WireVersionRefusal::PeerTooOld {
                peer_max: old,
                min_supported: new,
            }
        );
        assert_eq!(refusal.refusal_code(), RefusalCode::Unsupported);
        world.restart(i);
    }

    // Downgrading replica 2 to `old` once its superblock persists `(new, new)`
    // refuses startup cleanly with `LocalTooOld` while the upgraded quorum
    // keeps committing.
    world.kill(2);
    world.set_versions(2, v_old_only);
    world.restart(2);
    assert!(world.replica(2).is_none());
    assert_eq!(
        world.wire_version_refusal(2),
        Some(WireVersionRefusal::LocalTooOld {
            required: new,
            local_max: old,
        })
    );
    commit_batches(&mut world, 3);

    // A stale peer whose own disk is still at `(old, old)` boots `old`, and its
    // links are refused by peers requiring `new` while the upgraded quorum
    // keeps writing.
    let meta_dir = world.disk(2).dir(CLUSTER_META_DIR);
    let mut sb2 = Superblock::open_with_area(meta_dir.clone()).unwrap();
    assert!(
        sb2.write_wire_versions(initial_sb_vers).is_err(),
        "superblock must refuse downgrading wire versions"
    );
    let stale_state = *sb2.state();
    let stale_store = sb2.store();
    let stale_secret = sb2.segment_secret();
    let stale_area = sb2.area().to_vec();
    drop(sb2);
    for name in meta_dir.list().unwrap() {
        meta_dir.remove(&name).unwrap();
    }
    meta_dir.sync().unwrap();
    let mut sb2 = Superblock::format(meta_dir, &stale_state, stale_store).unwrap();
    if let Some(secret) = stale_secret {
        sb2.set_segment_secret(secret);
    }
    sb2.set_wire_versions(initial_sb_vers).unwrap();
    sb2.begin_write(
        &stale_state,
        (!stale_area.is_empty()).then_some(stale_area.as_slice()),
    )
    .unwrap();
    while sb2.write_step().unwrap().is_none() {}
    drop(sb2);
    world.restart(2);
    assert!(world.replica(2).is_some());
    commit_batches(&mut world, 3);
    world.advance(1_000 * MS);
    commit_batches(&mut world, 3);
    assert!(
        world.report().versions_refused > 0,
        "stale v{old} peer must be refused once group requires v{new}"
    );
}

#[test]
fn vsr_two_phase_superblock_rolling_upgrade_driven_end_to_end_with_mid_plan_crash_and_downgrade_refusal()
 {
    let old = Versions::RELEASED.highest();
    let new = Versions::rehearse();
    let v_old_only = Versions::new(old, old).unwrap();
    let v_mixed = Versions::new(old, new).unwrap();

    let mut cfg = ClusterConfig::new(272, 3);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg.versions = |_| Versions::RELEASED;
    let mut world = ClusterWorld::new(cfg);
    world.settle(SETTLE).unwrap();

    let stored_wv = |world: &ClusterWorld, node: usize| -> Option<SuperblockWireVersions> {
        let dir = world.disk(node).dir(CLUSTER_META_DIR);
        let mut best: Option<(u64, Option<SuperblockWireVersions>)> = None;
        for (copy_idx, name) in ["superblock", "superblock.1"].into_iter().enumerate() {
            let Ok(file) = dir.open(name) else {
                continue;
            };
            let Ok(len) = file.len() else {
                continue;
            };
            if len < 4096 {
                continue;
            }
            let mut buf = vec![0u8; len as usize];
            if file.read_at(0, &mut buf).ok() != Some(buf.len()) {
                continue;
            }
            if &buf[..8] != b"ZRSUP\0\0\x04" {
                continue;
            }
            let generation = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            if (generation % 2) as usize != copy_idx {
                continue;
            }
            let stored_crc = u32::from_le_bytes(buf[4092..4096].try_into().unwrap());
            let crc = zr_base::crc::crc32c_append(zr_base::crc::crc32c(&buf[..4092]), &buf[4096..]);
            if crc != stored_crc {
                continue;
            }
            let wv = SuperblockWireVersions::decode_from_carried(&buf[2048..2060]);
            if best.is_none_or(|(g, _)| generation > g) {
                best = Some((generation, wv));
            }
        }
        best.and_then(|(_, wv)| wv)
    };

    // Pre-ZRWV directories boot seeded with the released wire version `(old, old)`
    // rather than `(1, 1)`.
    for i in 0..3usize {
        assert_eq!(stored_wv(&world, i), None);
        let r = world.replica(i).expect("replica up");
        assert_eq!(r.min_supported_ver(), old);
        assert_eq!(r.active_wire_ver(), old);
    }
    let _ = commit_batches(&mut world, 4);

    // Phase 1: upgrade replicas 0 and 1 to `old..=new` while replica 2 stays on
    // `old..=old`. Mixed binaries interoperate in Phase 1 speaking `old`, and
    // neither upgraded replica persists Phase 2 before replica 2 confirms.
    for node in [0usize, 1] {
        world.kill(node);
        let _ = commit_batches(&mut world, 3);
        world.set_versions(node, v_mixed);
        world.restart(node);
        let _ = commit_batches(&mut world, 4);
        let r = world.replica(node).expect("upgraded replica up");
        assert_eq!(
            r.rolling_upgrade().phase(),
            UpgradePhase::Phase1Mixed { target_ver: new }
        );
        assert_eq!(r.active_wire_ver(), old);
        assert_eq!(
            stored_wv(&world, node),
            None,
            "Phase 2 must not persist while replica 2 is still on v{old}"
        );
    }
    assert_eq!(
        world.report().sent_at.get(&new).copied().unwrap_or(0),
        0,
        "Phase 1 must emit v{old} exclusively even between upgraded pairs"
    );

    // Upgrade replica 2 to `old..=new`. On the next tick, replica 2 exchanges
    // `PeerWireCaps` with replicas 0 and 1, planning Phase 2 on every replica
    // before the two-copy superblock write finishes on disk.
    world.kill(2);
    let _ = commit_batches(&mut world, 2);
    world.set_versions(2, v_mixed);
    world.restart(2);
    world.advance(1);

    let phase2_wv = SuperblockWireVersions::new(old, new).unwrap();
    assert_eq!(
        world
            .replica(0)
            .expect("replica 0 up")
            .pending_superblock_wire_versions(),
        Some(phase2_wv),
        "replica 0 must plan Phase 2 as soon as all 3 members confirm v{new}"
    );
    assert_eq!(
        stored_wv(&world, 0),
        None,
        "superblock write on replica 0 is still in flight before disk steps complete"
    );

    // Crash replica 0 between planning Phase 2 and finishing its superblock
    // write, while replicas 1 and 2 complete Phase 2 persistence.
    world.crash(0);
    assert_eq!(
        stored_wv(&world, 0),
        None,
        "mid-write crash must leave replica 0 without persisted Phase 2 ZRWV"
    );
    let _ = commit_batches(&mut world, 4);
    for peer in [1usize, 2] {
        assert_eq!(
            stored_wv(&world, peer),
            Some(phase2_wv),
            "replica {peer} must persist Phase 2 ZRWV"
        );
        assert_eq!(
            read_superblock_wire_versions(&*world.disk(peer).dir(CLUSTER_META_DIR)).unwrap(),
            Some(phase2_wv)
        );
        assert_eq!(world.replica(peer).unwrap().active_wire_ver(), new);
    }

    // Restarting replica 0 from its pre-Phase-2 superblock boots back into
    // `Phase1Mixed` (`(old, old)`), re-observes peers once links reconnect,
    // plans Phase 2 again, and persists `(old, new)` to both superblock copies.
    world.restart(0);
    assert_eq!(
        world
            .replica(0)
            .expect("replica 0 restarted")
            .rolling_upgrade()
            .phase(),
        UpgradePhase::Phase1Mixed { target_ver: new },
        "restarted replica 0 must boot into Phase1Mixed before re-observing peers"
    );
    let committed = commit_batches(&mut world, 5);
    world.settle(SETTLE).unwrap();

    for i in 0..3usize {
        assert_eq!(
            stored_wv(&world, i),
            Some(phase2_wv),
            "all 3 real superblocks must persist Phase 2 `(old, new)`"
        );
        let r = world.replica(i).expect("replica up");
        assert_eq!(r.active_wire_ver(), new);
        assert_eq!(r.rolling_upgrade().phase(), UpgradePhase::Steady);
    }
    let report = world.check().unwrap_or_else(|f| panic!("{f}"));
    assert_eq!(report.versions_refused, 0);
    assert!(report.sent_at.get(&old).is_some_and(|&n| n > 0));
    assert!(report.sent_at.get(&new).is_some_and(|&n| n > 0));
    assert!(committed.0 >= 18);

    // Downgrade attempt: restarting replica 2 with an older binary `old..=old`
    // (`local_max < persisted.active_wire_ver`) must refuse to start.
    world.kill(2);
    world.set_versions(2, v_old_only);
    world.restart(2);
    assert!(
        world.replica(2).is_none(),
        "binary older than persisted active_wire_ver must refuse to start"
    );
    assert_eq!(
        world.wire_version_refusal(2),
        Some(WireVersionRefusal::LocalTooOld {
            required: new,
            local_max: old,
        })
    );
    let after_downgrade_refusal = commit_batches(&mut world, 3);
    assert!(after_downgrade_refusal > committed);

    // Advancing `min_supported_ver` on the live upgraded replicas persists
    // `(new, new)` through real superblock DiskOps without manual disk edits.
    for node in [0usize, 1] {
        assert!(world.advance_min_supported_ver(node, new).unwrap());
    }
    world.advance(50 * MS);
    let floor_wv = SuperblockWireVersions::new(new, new).unwrap();
    for node in [0usize, 1] {
        assert_eq!(
            read_superblock_wire_versions(&*world.disk(node).dir(CLUSTER_META_DIR)).unwrap(),
            Some(floor_wv)
        );
        assert_eq!(world.replica(node).unwrap().min_supported_ver(), new);
    }
}

#[derive(Default)]
struct RecordingObserver {
    deltas: Mutex<Vec<CommittedDelta>>,
    lags: Mutex<Vec<(zr_core::PartitionId, u64, u64)>>,
}

impl WalObserver for RecordingObserver {
    fn on_event(&self, event: ObserverEvent) {
        match event {
            ObserverEvent::Delta(delta) => {
                self.deltas
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(delta);
            }
            ObserverEvent::ObserverLagged {
                partition,
                missed_from_cursor,
                current_cursor,
            } => {
                self.lags
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((partition, missed_from_cursor, current_cursor));
            }
            ObserverEvent::ResyncRequired { .. } => {}
            _ => {}
        }
    }
}

#[test]
fn stalled_wal_observer_never_blocks_commits_reports_lag_and_catches_up_without_loss() {
    let mut world = World::new(
        Ledger,
        SimConfig {
            seed: 149,
            ..SimConfig::default()
        },
    )
    .unwrap();

    // Attach a small fixed-capacity tap (4 slots) to the hot partition engine.
    let tap = Arc::new(BoundedObserverTap::new(4));
    world
        .engine_mut()
        .set_observer(Some(Arc::clone(&tap) as Arc<dyn WalObserver>));

    let collector = Arc::new(RecordingObserver::default());
    let reader = StateCatchUpReader::new(world.engine().reader().unwrap());
    let mut driver = ObserverCatchUpDriver::new(
        Arc::clone(&tap),
        Box::new(reader),
        Arc::clone(&collector) as Arc<dyn WalObserver>,
        ObserverConfig {
            ring_capacity: 4,
            catch_up_batch_size: 7,
            ..ObserverConfig::default()
        },
    );

    let accounts: [&[u8]; 4] = [b"alice", b"bob", b"carol", b"dave"];
    let mut expected_balances: BTreeMap<Vec<u8>, u64> = BTreeMap::new();

    // Phase A: active observer drains live commits 1..=20 cleanly.
    let start_ns = world.clock().now();
    for i in 1..=20u64 {
        let acct = accounts[(i as usize) % accounts.len()];
        let amount = i * 10;
        let tok = world.command(acct, None, Command::Deposit(amount));
        let outcomes = world.settle();
        assert!(matches!(
            outcomes.as_slice(),
            [(t, Outcome::Accepted { .. })] if *t == tok
        ));
        *expected_balances.entry(acct.to_vec()).or_insert(0) += amount;
        let drain = driver.drain_until_idle(32).unwrap();
        assert_eq!(drain.lag_events, 0);
    }
    let active_elapsed_ns = world.clock().now().saturating_sub(start_ns);
    assert_eq!(driver.delivered_through(), 20);

    // Phase B: observer stalls completely (zero polls!) while 60 more commits
    // (15x ring capacity) hammer the partition hot path.
    let stall_start_ns = world.clock().now();
    for i in 21..=80u64 {
        let acct = accounts[(i as usize) % accounts.len()];
        let amount = i * 10;
        let tok = world.command(acct, None, Command::Deposit(amount));
        let outcomes = world.settle();
        assert!(matches!(
            outcomes.as_slice(),
            [(t, Outcome::Accepted { .. })] if *t == tok
        ));
        *expected_balances.entry(acct.to_vec()).or_insert(0) += amount;
    }
    let stalled_elapsed_ns = world.clock().now().saturating_sub(stall_start_ns);

    // Hot-path commit latency/progress is unaffected by the stalled observer:
    // average simulated time per commit stays identical to the active baseline.
    let active_per_commit = active_elapsed_ns / 20;
    let stalled_per_commit = stalled_elapsed_ns / 60;
    assert!(
        stalled_per_commit <= active_per_commit.saturating_mul(2).max(1),
        "stalled observer slowed commits: active={active_per_commit}ns/op stalled={stalled_per_commit}ns/op"
    );

    let tap_stats = tap.stats();
    assert!(tap_stats.lagged);
    assert_eq!(tap_stats.queued, 4);
    assert_eq!(tap_stats.dropped, 56);
    assert_eq!(tap_stats.missed_from_cursor, Some(25));
    assert_eq!(tap_stats.latest_cursor, 80);

    // Phase C: observer wakes up, drains buffered prefix 21..=24, receives
    // ObserverLagged(25..=80), and catches up cleanly in pages of 7.
    let catch_up_stats = driver.drain_until_idle(256).unwrap();
    assert_eq!(catch_up_stats.live_deltas, 4);
    assert_eq!(catch_up_stats.lag_events, 1);
    assert_eq!(catch_up_stats.catch_up_deltas, 56);
    assert_eq!(catch_up_stats.delivered_through, 80);
    assert!(!driver.is_catching_up());
    assert!(!tap.is_lagged());

    // Phase D: live streaming resumes cleanly for commits 81..=90 with zero
    // additional lag.
    for i in 81..=90u64 {
        let acct = accounts[(i as usize) % accounts.len()];
        let amount = i * 10;
        let tok = world.command(acct, None, Command::Deposit(amount));
        let outcomes = world.settle();
        assert!(matches!(
            outcomes.as_slice(),
            [(t, Outcome::Accepted { .. })] if *t == tok
        ));
        *expected_balances.entry(acct.to_vec()).or_insert(0) += amount;
        let post = driver.drain_until_idle(32).unwrap();
        assert_eq!(post.lag_events, 0);
        assert_eq!(post.delivered_through, i);
    }

    // Verify every committed cursor 1..=90 was received in strict order with
    // zero gaps, zero duplicates, and exact plaintext state reconstruction.
    let deltas = collector
        .deltas
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let cursors: Vec<u64> = deltas.iter().map(|d| d.cursor).collect();
    assert_eq!(cursors, (1..=90u64).collect::<Vec<_>>());

    let lags = collector
        .lags
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(
        lags.contains(&(0, 25, 80)),
        "expected lag (0, 25, 80), got {lags:?}"
    );

    let mut replayed_balances: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let ledger = Ledger;
    for delta in &deltas {
        let ctx = CodecCtx::new(
            0,
            &delta.key,
            Position {
                partition: 0,
                lsn: delta.lsn(),
            },
        );
        for fact_bytes in &delta.facts {
            match ledger.decode_fact(fact_bytes, &ctx).unwrap() {
                DecodeOutcome::Value(Fact::Deposited(amount)) => {
                    *replayed_balances.entry(delta.key.to_vec()).or_insert(0) += amount;
                }
                other => panic!("unexpected fact decoded during observer replay: {other:?}"),
            }
        }
    }
    assert_eq!(replayed_balances, expected_balances);
    for (acct, bal) in &expected_balances {
        assert_eq!(world.engine().state().balance(acct), *bal);
    }

    world.check().unwrap();
}

#[test]
fn causal_command_metadata_and_decrypted_state_catch_up_reader() {
    let sim_clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(1490, sim_clock.clone());
    let wal = Wal::open(disk.dir("wal"), WalConfig::default()).unwrap();
    let mut engine: Engine<Ledger, u64, ()> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(wal),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    engine.set_time(Timestamp(1_700_000_000_000_000_000));

    let tap = Arc::new(BoundedObserverTap::new(16));
    engine.set_observer(Some(Arc::clone(&tap) as Arc<dyn WalObserver>));

    let mut hlc = HlcClock::new(5);
    let ns = NamespaceId::new(42);
    let node = NodeId::new(5);
    let env = CausalEnvelope::new(ns, hlc.tick(1_700_000_000_000), node, 1, [0x11; 32], None);
    let causal = CausalCommand::new(env, Command::Deposit(250));
    engine.command_causal(1, &Caller::key(b"acct-1"), None, causal, Promise::Durable);
    let mut got = None;
    for _ in 0..1_000 {
        engine.set_time(Timestamp(sim_clock.now()));
        engine.tick();
        if let Some(pair) = engine.next_outcome() {
            got = Some(pair);
        }
        if engine.is_idle() && got.is_some() {
            break;
        }
        sim_clock.advance(25_000);
    }
    let (tok, outcome) = got.expect("causal command outcome");
    assert_eq!(tok, 1);
    let lsn = match outcome {
        Outcome::Accepted { position, .. } => position.lsn,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(engine.last_envelope(), Some(env));
    assert_eq!(engine.envelope_at(lsn), Some(env));

    // Tap received the plaintext delta carrying the exact CausalEnvelope fields.
    match tap.poll() {
        Some(ObserverEvent::Delta(delta)) => {
            assert_eq!(delta.cursor, lsn.0);
            assert_eq!(delta.namespace_id, ns);
            assert_eq!(delta.hlc_ts, env.hlc_ts);
            assert_eq!(delta.schema_ver, ENVELOPE_SCHEMA_VER);
            assert_eq!(delta.envelope, Some(env));
            assert_eq!(delta.key.as_ref(), b"acct-1");
        }
        other => panic!("expected Delta with causal envelope, got {other:?}"),
    }

    // Exercise StateCatchUpReader with a custom PayloadDecryptor callback and a
    // zr-state MemStore StateVersion range scan.
    let table = TableId(1);
    let mut mem = MemStore::new(&[TableSpec::records(table, "obs")]);
    {
        let writer = mem.record(Lsn(1)).unwrap();
        // Store XOR-masked bytes to verify decryptor invocation on state scan.
        let masked: Vec<u8> = b"plaintext-val".iter().map(|b| b ^ 0x5A).collect();
        writer.put(table, b"k1", &masked);
    }
    let version = mem.publish().unwrap();

    struct XorDecryptor(u8);
    impl PayloadDecryptor for XorDecryptor {
        fn decrypt(
            &self,
            _cursor: u64,
            _namespace_id: NamespaceId,
            _key: &[u8],
            ciphertext: &[u8],
        ) -> Result<Vec<u8>, String> {
            Ok(ciphertext.iter().map(|b| b ^ self.0).collect())
        }
    }

    let mut catch_up = StateCatchUpReader::new(engine.reader().unwrap())
        .with_state_version(version)
        .with_default_namespace(ns)
        .with_decryptor(Arc::new(XorDecryptor(0x5A)));
    assert_eq!(catch_up.state_position(), Some(Lsn(1)));
    let (scanned, complete) = catch_up
        .scan_state_range(table, KeyRange::all(), 16)
        .unwrap();
    assert!(complete);
    assert_eq!(
        scanned,
        vec![(
            Bytes::from_static(b"k1"),
            Bytes::from_static(b"plaintext-val")
        )]
    );
    let batch = catch_up.read_batch(1, None, 10).unwrap();
    assert_eq!(batch.deltas.len(), 1);
    assert_eq!(batch.deltas[0].cursor, 1);
    assert_eq!(batch.deltas[0].namespace_id, ns);
    assert!(batch.caught_up);
}

#[test]
fn four_partition_runtime_observer_recovers_uneven_load_and_overflows_without_gaps_or_duplicates() {
    use zr_core::PartitionId;
    use zr_runtime::Runtime;
    use zr_testkit::ledger::Query;

    let tap = Arc::new(BoundedObserverTap::new(6));
    let rt = Runtime::builder(Ledger)
        .partitions(4)
        .memory()
        .observer(Arc::clone(&tap) as Arc<dyn WalObserver>)
        .start()
        .unwrap();
    let handle = rt.handle();

    let collector = Arc::new(RecordingObserver::default());
    let mut driver = handle
        .observer_driver(
            Arc::clone(&tap),
            Arc::clone(&collector) as Arc<dyn WalObserver>,
            ObserverConfig {
                ring_capacity: 6,
                catch_up_batch_size: 4,
                ..ObserverConfig::default()
            },
        )
        .unwrap();

    // Discover 4 distinct account keys per partition so we can generate uneven
    // per-partition load deterministically regardless of random routing seed.
    let mut keys_by_part: BTreeMap<PartitionId, Vec<Vec<u8>>> = BTreeMap::new();
    for probe in 0..512u32 {
        if (0..4u32).all(|p| keys_by_part.get(&p).is_some_and(|v| v.len() >= 4)) {
            break;
        }
        let candidate = format!("probe-acct-{probe}").into_bytes();
        let p = handle.partition_of(&candidate);
        let list = keys_by_part.entry(p).or_default();
        if list.len() < 4 {
            list.push(candidate);
        }
    }
    for p in 0..4u32 {
        assert_eq!(
            keys_by_part.get(&p).map(Vec::len),
            Some(4),
            "failed to find 4 keys for partition {p}"
        );
    }

    let mut expected_balances: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let mut expected_per_part: [u64; 4] = [0; 4];

    let mut deposit = |p: PartitionId, seq: u64| {
        let keys = &keys_by_part[&p];
        let key = keys[(seq as usize) % keys.len()].clone();
        let amount = (u64::from(p) + 1) * 100 + seq + 1;
        match handle
            .command(key.as_slice(), Command::Deposit(amount))
            .wait()
        {
            Outcome::Accepted { position, .. } => {
                assert_eq!(position.partition, p);
                expected_per_part[p as usize] += 1;
                assert_eq!(position.lsn.0, expected_per_part[p as usize]);
            }
            other => panic!("expected Accepted on partition {p}, got {other:?}"),
        }
        *expected_balances.entry(key).or_insert(0) += amount;
    };

    // Wave 1: live low-rate commits across all 4 partitions drained without lag.
    for round in 0..3u64 {
        for p in 0..4u32 {
            deposit(p, round);
        }
        let stats = driver.drain_until_idle(64).unwrap();
        assert_eq!(stats.lag_events, 0);
    }

    // Wave 2: consumer stalls completely while uneven bursts hit the 4
    // partitions (P0=45, P2=33, P1=9, P3=4 — overflowing the 6-slot tap!).
    let wave2_counts: [(PartitionId, u64); 4] = [(0, 45), (2, 33), (1, 9), (3, 4)];
    for &(p, count) in &wave2_counts {
        for i in 0..count {
            deposit(p, 10 + i);
        }
    }
    assert!(tap.is_lagged());

    // Wave 3: begin draining only partway (leaving P0 and P2 mid-catch-up!),
    // then commit fresh live writes across ALL 4 partitions while catch-up is
    // actively paging so live-during-catch-up target extension and interleaved
    // healthy/lagged partitions are both exercised.
    for _ in 0..10 {
        driver.step().unwrap();
    }
    assert!(driver.is_catching_up());
    for p in 0..4u32 {
        let extra = if p % 2 == 0 { 11 } else { 3 };
        for i in 0..extra {
            deposit(p, 200 + i);
        }
    }

    let final_stats = driver.drain_until_idle(2_048).unwrap();
    assert!(!driver.is_catching_up());
    assert!(tap.is_empty());
    for p in 0..4u32 {
        assert_eq!(
            final_stats.delivered_through_by_partition.get(&p).copied(),
            Some(expected_per_part[p as usize]),
            "partition {p} delivered_through mismatch"
        );
    }

    let lags = collector
        .lags
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(
        !lags.is_empty(),
        "expected at least one per-partition lag event under 6-slot tap overflow"
    );

    let deltas = collector
        .deltas
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let mut cursors_by_part: BTreeMap<PartitionId, Vec<u64>> = BTreeMap::new();
    let mut replayed_balances: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for delta in &deltas {
        cursors_by_part
            .entry(delta.partition)
            .or_default()
            .push(delta.cursor);
        let ctx = CodecCtx::new(0, &delta.key, delta.position());
        for fact_bytes in &delta.facts {
            match Ledger.decode_fact(fact_bytes, &ctx).unwrap() {
                DecodeOutcome::Value(Fact::Deposited(amount)) => {
                    *replayed_balances.entry(delta.key.to_vec()).or_insert(0) += amount;
                }
                other => panic!("unexpected fact decoded: {other:?}"),
            }
        }
    }

    // Every committed record of every partition must be delivered in strict
    // ascending per-partition cursor order 1..=N with zero gaps or duplicates.
    for p in 0..4u32 {
        let expected_cursors: Vec<u64> = (1..=expected_per_part[p as usize]).collect();
        assert_eq!(
            cursors_by_part.get(&p),
            Some(&expected_cursors),
            "partition {p} cursor sequence had gaps or duplicates"
        );
    }
    assert_eq!(replayed_balances, expected_balances);

    for (acct, expected_bal) in &expected_balances {
        match handle.query(acct.as_slice(), Query::Balance).wait() {
            Outcome::Answer { answer: bal, .. } => {
                assert_eq!(bal, zr_testkit::ledger::Answer(*expected_bal))
            }
            other => panic!("unexpected query outcome: {other:?}"),
        }
    }
    rt.shutdown();
}

#[test]
fn runtime_stalled_observer_commit_p99_log_trimming_and_seeded_disk_faults() {
    use std::time::{Duration, Instant};
    use zr_base::Histogram;
    use zr_core::{ApplyCtx, CodecError, DecideCtx, PartitionId, QueryCtx, SnapshotCtx};
    use zr_runtime::{DirStorage, Handle, ObserverStepOutcome, Origin, Runtime};
    use zr_seal::{Algorithm, KeyRing, Sealed};

    const OBS_TABLE: TableId = TableId(1);

    #[derive(Clone)]
    struct KvObsApp {
        specs: Vec<TableSpec>,
    }

    impl KvObsApp {
        fn new() -> Self {
            Self {
                specs: vec![TableSpec::records(OBS_TABLE, "obs_kv").read_by_apply()],
            }
        }
    }

    impl App for KvObsApp {
        type State = BTreeMap<Vec<u8>, Vec<u8>>;
        type Command = Vec<u8>;
        type Fact = Vec<u8>;
        type Reply = usize;
        type Query = ();
        type Answer = Option<Vec<u8>>;
        type Rejection = &'static str;

        fn tables(&self) -> &[TableSpec] {
            &self.specs
        }

        fn init(&self, _: PartitionId) -> Self::State {
            BTreeMap::new()
        }

        fn decide(
            &self,
            _: &Self::State,
            cmd: &Self::Command,
            _: &DecideCtx<'_>,
            facts: &mut Vec<Self::Fact>,
        ) -> Result<Self::Reply, Self::Rejection> {
            facts.push(cmd.clone());
            Ok(cmd.len())
        }

        fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
            state.insert(ctx.key.to_vec(), fact.clone());
            ctx.store.put(OBS_TABLE, ctx.key, fact);
        }

        fn query(&self, state: &Self::State, (): &(), ctx: &QueryCtx<'_>) -> Self::Answer {
            state.get(ctx.key).cloned()
        }

        fn encode_fact(&self, fact: &Self::Fact, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(fact);
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
            Ok(DecodeOutcome::Value(bytes.to_vec()))
        }

        fn encode_reply(&self, reply: &usize, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&(*reply as u64).to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<usize>, CodecError> {
            let raw: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("bad reply len"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(raw) as usize))
        }

        fn snapshot(&self, state: &Self::State, _: SnapshotCtx, out: &mut Vec<u8>) -> bool {
            out.extend_from_slice(&(state.len() as u32).to_le_bytes());
            for (k, v) in state {
                out.extend_from_slice(&(k.len() as u32).to_le_bytes());
                out.extend_from_slice(k);
                out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                out.extend_from_slice(v);
            }
            true
        }

        fn restore(&self, bytes: &[u8], _: SnapshotCtx) -> Result<Self::State, CodecError> {
            if bytes.len() < 4 {
                return Err(CodecError::new("short snapshot"));
            }
            let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
            let mut pos = 4usize;
            let mut map = BTreeMap::new();
            for _ in 0..count {
                let klen = u32::from_le_bytes(
                    bytes
                        .get(pos..pos + 4)
                        .ok_or_else(|| CodecError::new("short klen"))?
                        .try_into()
                        .unwrap(),
                ) as usize;
                pos += 4;
                let k = bytes
                    .get(pos..pos + klen)
                    .ok_or_else(|| CodecError::new("short k"))?
                    .to_vec();
                pos += klen;
                let vlen = u32::from_le_bytes(
                    bytes
                        .get(pos..pos + 4)
                        .ok_or_else(|| CodecError::new("short vlen"))?
                        .try_into()
                        .unwrap(),
                ) as usize;
                pos += 4;
                let v = bytes
                    .get(pos..pos + vlen)
                    .ok_or_else(|| CodecError::new("short v"))?
                    .to_vec();
                pos += vlen;
                map.insert(k, v);
            }
            Ok(map)
        }
    }

    // 1. Measure real wall-clock Runtime commit p99 with no observer vs a stalled
    //    BoundedObserverTap(4) whose ring overflows on every commit after the 4th.
    let measure_runtime_p99 = |with_stalled: bool| -> (Histogram, u64) {
        let disk = SimDisk::new(
            if with_stalled { 214_102 } else { 214_101 },
            SimClock::new(0),
        );
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let tap = Arc::new(BoundedObserverTap::new(4));
        let mut builder = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("rt-p99")));
        if with_stalled {
            builder = builder.observer(Arc::clone(&tap) as Arc<dyn WalObserver>);
        }
        let rt = builder.start().unwrap();
        let h = rt.handle();
        for i in 0..64u64 {
            assert!(matches!(
                h.command(if i % 2 == 0 { "a" } else { "b" }, Command::Deposit(1))
                    .wait(),
                Outcome::Accepted { .. }
            ));
        }
        let mut hist = Histogram::new();
        for i in 0..800u64 {
            let acct = match i % 4 {
                0 => "a",
                1 => "b",
                2 => "c",
                _ => "d",
            };
            let t0 = Instant::now();
            let out = h.command(acct, Command::Deposit(1)).wait();
            let dt = t0.elapsed().as_nanos() as u64;
            assert!(matches!(out, Outcome::Accepted { .. }));
            hist.record(dt);
        }
        let dropped = tap.stats().dropped;
        drop(h);
        rt.shutdown();
        (hist, dropped)
    };

    let (mut base_hist, base_dropped) = measure_runtime_p99(false);
    let (mut stall_hist, mut stall_dropped) = measure_runtime_p99(true);
    assert_eq!(base_dropped, 0);
    assert!(
        stall_dropped >= 860,
        "stalled 4-slot tap must drop excess events on the hot path, dropped={stall_dropped}"
    );
    // Allow scheduling slack for multi-way parallel CI test runners (and one
    // retry if an OS context-switch spike hit the stalled probe) while still
    // failing any blocking/stall regression on the partition commit hot path.
    let mut base_p99_us = base_hist.quantile(0.99) / 1_000;
    let mut stall_p99_us = stall_hist.quantile(0.99) / 1_000;
    if stall_p99_us > base_p99_us.saturating_mul(6).saturating_add(35_000) {
        let (b2, bd2) = measure_runtime_p99(false);
        let (s2, sd2) = measure_runtime_p99(true);
        assert_eq!(bd2, 0);
        assert!(sd2 >= 860);
        base_hist = b2;
        stall_hist = s2;
        stall_dropped = sd2;
        let _ = stall_dropped;
        base_p99_us = base_hist.quantile(0.99) / 1_000;
        stall_p99_us = stall_hist.quantile(0.99) / 1_000;
    }
    assert!(
        stall_p99_us <= base_p99_us.saturating_mul(6).saturating_add(35_000),
        "stalled observer degraded Runtime commit p99: base_p99={base_p99_us}us stalled_p99={stall_p99_us}us"
    );

    // 2. Seeded fault-injection + WAL segment trimming + Sealed AEAD + persisted
    //    CausalEnvelope catch-up/resync across multiple seeds.
    struct ResyncingDownstream {
        handle: Handle<Sealed<KvObsApp>>,
        materialized: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
        observed_ns: Mutex<BTreeMap<u64, NamespaceId>>,
        bootstrapped_at: Mutex<Option<u64>>,
        resyncs: Mutex<Vec<(u64, u64, Option<u64>)>>,
    }

    impl WalObserver for ResyncingDownstream {
        fn on_event(&self, event: ObserverEvent) {
            match event {
                ObserverEvent::Delta(d) => {
                    let boot = *self
                        .bootstrapped_at
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if boot.is_none_or(|sc| d.cursor > sc)
                        && let Some(val) = d.facts.first()
                    {
                        self.materialized
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(d.key.to_vec(), val.to_vec());
                    }
                    self.observed_ns
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(d.cursor, d.namespace_id);
                }
                ObserverEvent::ObserverLagged { .. } => {}
                ObserverEvent::ResyncRequired {
                    partition,
                    missed_from_cursor,
                    first_available_cursor,
                    state_cursor,
                } => {
                    self.resyncs
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((missed_from_cursor, first_available_cursor, state_cursor));
                    let version = self
                        .handle
                        .state_version(partition)
                        .expect("partition state_version available");
                    let pos = version.position().0;
                    // Retry transient simulated disk read faults during StateVersion bootstrap.
                    let mut snap = BTreeMap::new();
                    let mut ok = false;
                    for _ in 0..32 {
                        snap.clear();
                        let res =
                            version.range(OBS_TABLE, KeyRange::all(), usize::MAX, &mut |k, v| {
                                snap.insert(k.to_vec(), v.to_vec());
                            });
                        if res.is_ok() {
                            ok = true;
                            break;
                        }
                    }
                    assert!(
                        ok,
                        "StateVersion range scan must succeed across transient read faults"
                    );
                    *self
                        .materialized
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = snap;
                    *self
                        .bootstrapped_at
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(pos);
                }
                _ => {}
            }
        }
    }

    for seed in [214_201u64, 214_202] {
        let disk = SimDisk::new(seed, SimClock::new(0));
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &[0x42; 32]).unwrap();
        let sealed_app = Sealed::seeded_by_os(KvObsApp::new(), ring).unwrap();
        let tap = Arc::new(BoundedObserverTap::new(2));
        let rt = Runtime::builder(sealed_app)
            .partitions(1)
            .observer(Arc::clone(&tap) as Arc<dyn WalObserver>)
            .observer_pin_bytes(16_384)
            .storage(DirStorage::new(disk.dir("sealed-trim")).segment_size(4096))
            .configure(|c| {
                c.snapshot_every = 4;
            })
            .start()
            .unwrap();
        let h = rt.handle();
        let downstream = Arc::new(ResyncingDownstream {
            handle: h.clone(),
            materialized: Mutex::new(BTreeMap::new()),
            observed_ns: Mutex::new(BTreeMap::new()),
            bootstrapped_at: Mutex::new(None),
            resyncs: Mutex::new(Vec::new()),
        });
        let mut driver = rt
            .observer_driver(
                Arc::clone(&tap),
                Arc::clone(&downstream) as Arc<dyn WalObserver>,
                ObserverConfig {
                    ring_capacity: 2,
                    catch_up_batch_size: 5,
                    ..ObserverConfig::default()
                },
            )
            .unwrap();

        // Commit 36 causal commands across distinct namespaces while observer is stalled,
        // forcing WAL segment rotation + trimming past `missed_from_cursor = 3`.
        let mut expected = BTreeMap::new();
        let mut expected_ns_by_lsn = BTreeMap::new();
        let mut hlc = HlcClock::new(7);
        for seq in 1..=36u64 {
            let ns = NamespaceId::new(500 + u128::from(seq % 5));
            let mut idem = [0u8; 32];
            idem[..8].copy_from_slice(&seq.to_be_bytes());
            let env = CausalEnvelope::new(
                ns,
                hlc.tick(1_700_000_000_000 + seq * 10),
                NodeId::new(7),
                seq,
                idem,
                (seq > 1).then_some(seq - 1),
            );
            let key = format!("k-{seq:03}");
            let mut val = vec![(seq & 0xff) as u8; 480];
            val[..8].copy_from_slice(&seq.to_le_bytes());
            expected.insert(key.clone().into_bytes(), val.clone());
            match h
                .command_causal(
                    Origin::new(key.as_str(), "u1", "t1"),
                    None,
                    CausalCommand::new(env, val),
                    None,
                )
                .wait()
            {
                Outcome::Accepted { position, .. } => {
                    expected_ns_by_lsn.insert(position.lsn.0, ns);
                }
                other => panic!("expected Accepted, got {other:?}"),
            }
        }

        // Wait until WAL trimming advances `first` past cursor 3.
        let trim_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < trim_deadline {
            if rt
                .log_reader(0)
                .unwrap()
                .first()
                .is_some_and(|first| first.0 > 3)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let first_retained = rt.log_reader(0).unwrap().first().unwrap();
        assert!(
            first_retained.0 > 3,
            "seed {seed}: expected WAL trimming past cursor 3, first={first_retained}"
        );

        // Inject seeded disk read faults while `ObserverCatchUpDriver` recovers across
        // trimmed segments (`StateVersion` resync) + post-snapshot WAL catch-up.
        disk.set_faults(Faults {
            read_fail: (1, 10),
            latency: (0, 0),
            ..Faults::default()
        });
        let mut transient_faults_seen = 0usize;
        for _ in 0..512 {
            match driver.step() {
                Ok(ObserverStepOutcome::Idle) if !driver.is_catching_up() => break,
                Ok(_) => {}
                Err(_) => {
                    transient_faults_seen += 1;
                }
            }
        }
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let _ = driver.drain_until_idle(256).unwrap();

        assert!(
            transient_faults_seen > 0 || !downstream.resyncs.lock().unwrap().is_empty(),
            "seed {seed}: resync must trigger under trimmed WAL"
        );
        assert!(
            !downstream.resyncs.lock().unwrap().is_empty(),
            "seed {seed}: expected ResyncRequired after WAL trimming"
        );
        assert_eq!(
            *downstream.materialized.lock().unwrap(),
            expected,
            "seed {seed}: StateVersion resync + decrypted catch-up missed state"
        );

        // Verify caught-up post-resync deltas carry their persisted CausalEnvelope NamespaceId
        // (without any preset `with_default_namespace` override).
        let obs_ns = downstream.observed_ns.lock().unwrap().clone();
        for (cursor, got_ns) in &obs_ns {
            if let Some(exp_ns) = expected_ns_by_lsn.get(cursor) {
                assert_eq!(
                    got_ns, exp_ns,
                    "seed {seed}: cursor {cursor} namespace mismatch"
                );
            }
        }

        drop(h);
        rt.shutdown();
    }
}

#[test]
fn rolling_upgrade_apply_to_superblock_joins_concurrent_actions_in_both_orders() {
    let initial = SuperblockWireVersions::new(1, 2).unwrap();
    let target = SuperblockWireVersions::new(2, 3).unwrap();
    let peer_v3 = PeerWireCaps::new(1, 3, 2).unwrap();

    for phase2_first_request in [true, false] {
        for apply_first_first in [true, false] {
            let mut state = RollingUpgradeState::new(0, 3, initial, [0, 1, 2]).unwrap();
            let (a1, a2) = if phase2_first_request {
                assert_eq!(state.record_peer_caps(1, peer_v3), Ok(None));
                let p2 = state
                    .record_peer_caps(2, peer_v3)
                    .unwrap()
                    .expect("phase 2 action");
                let min_a = state
                    .advance_min_supported(2)
                    .unwrap()
                    .expect("min bump action");
                (p2, min_a)
            } else {
                let min_a = state
                    .advance_min_supported(2)
                    .unwrap()
                    .expect("min bump action");
                assert_eq!(state.record_peer_caps(1, peer_v3), Ok(None));
                let p2 = state
                    .record_peer_caps(2, peer_v3)
                    .unwrap()
                    .expect("phase 2 action");
                (min_a, p2)
            };

            let disk = SimDisk::new(0x438, SimClock::new(0));
            let mut sb = Superblock::format(
                disk.dir("meta"),
                &zr_wal::SuperblockState::default(),
                zr_wal::StoreKind::BatchFiles,
            )
            .unwrap();
            sb.write_wire_versions(initial).unwrap();

            let (first, second) = if apply_first_first {
                (a1, a2)
            } else {
                (a2, a1)
            };
            state.apply_to_superblock(&mut sb, first).unwrap();
            state.apply_to_superblock(&mut sb, second).unwrap();
            assert_eq!(sb.wire_versions(), target);
            assert_eq!(state.persisted(), target);
            assert!(
                sb.set_wire_versions(SuperblockWireVersions::new(1, 3).unwrap())
                    .is_err()
            );
            assert!(
                sb.write_wire_versions(SuperblockWireVersions::new(2, 2).unwrap())
                    .is_err()
            );
            state.confirm_superblock_persisted(SuperblockWireVersions::new(2, 2).unwrap());
            assert_eq!(state.persisted(), target);
        }
    }
}
