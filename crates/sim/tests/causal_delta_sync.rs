//! Deterministic simulator chaos tests for bidirectional causal WAL delta
//! streaming (`DeltaCursor`, `(NamespaceId, KeyScopeId)` scope filtering,
//! pre-upload `DeltaCompactor` compaction hook, `N-2`..`N` wire version
//! compatibility, and HLC causality preservation across 72-hour disconnections).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use zero_rs_sim::{ClusterConfig, ClusterWorld, NetFaults, SimNet};
use zr_base::{Entropy, HlcClock, HlcTimestamp, KeyScopeId, NamespaceId, NodeId, SimRng};
use zr_cluster::{
    DEFAULT_DELTA_RETRY_INTERVAL_US, DeltaSyncConfig, DeltaSyncMsg, DeltaSyncOutput, DeltaSyncPeer,
    DeltaSyncSession, PeerWireCaps, RollingUpgradeState, Versions,
};
use zr_core::{Log, Lsn, Nanos, Records, RefusalCode};
use zr_io::{Faults, SimClock, SimDisk};
use zr_wal::{
    CausalEnvelope, DELTA_WIRE_VER_CURRENT, DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_PREV, DeltaBatch,
    DeltaCursor, DeltaRecord, DeltaScopeFilter, DeltaWireError, LastWriteWinsCompactor,
    SuperblockWireVersions, Wal, WalConfig, decode_delta_batch, decode_delta_batch_with_bounds,
    decode_wal_delta_record, encode_wal_delta_record,
};

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 20_000 * MS;
const OFFLINE_72H_US: u64 = 72 * 3_600_000_000;

fn rng_below(rng: &SimRng, bound: u64) -> u64 {
    if bound == 0 {
        return 0;
    }
    rng.next_u64().expect("SimRng is infallible") % bound
}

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
fn commit_vsr_batches(world: &mut ClusterWorld, count: usize) -> Lsn {
    until(world, 5_000 * MS, |w| w.primary().is_some());
    let primary = world.primary().expect("VSR primary");
    let mut last = Lsn(0);
    for _ in 0..count {
        last = world
            .write(primary)
            .unwrap_or_else(|r| panic!("replica {primary} refused write: {r:?}"));
        world.advance(MS);
    }
    until(world, 5_000 * MS, |w| {
        w.replica(primary).is_some_and(|r| r.commit() >= last)
    });
    last
}

type LwwRank = (HlcTimestamp, u64, NodeId, bool);

/// Deterministic Last-Write-Wins key-value oracle used to verify exact
/// bidirectional convergence (including tombstones) between edge and hub.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LwwKvOracle {
    entries: BTreeMap<Vec<u8>, (LwwRank, Option<Vec<u8>>)>,
}

impl LwwKvOracle {
    fn apply(&mut self, rec: &DeltaRecord) {
        let rank = (
            rec.envelope.hlc_ts,
            rec.envelope.origin_seq,
            rec.envelope.origin_node,
            rec.tombstone,
        );
        let value = if rec.tombstone {
            None
        } else {
            Some(rec.payload.clone())
        };
        match self.entries.get_mut(&rec.key) {
            Some((existing_rank, existing_val)) => {
                if rank > *existing_rank {
                    *existing_rank = rank;
                    *existing_val = value;
                }
            }
            None => {
                self.entries.insert(rec.key.clone(), (rank, value));
            }
        }
    }

    fn live_keys(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.entries
            .iter()
            .filter_map(|(k, (_, v))| v.as_ref().map(|val| (k.clone(), val.clone())))
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ChaosRunDigest {
    live_keys: BTreeMap<Vec<u8>, Vec<u8>>,
    edge_committed: usize,
    hub_committed: usize,
    edge_compacted_away: u64,
    hub_compacted_away: u64,
    mid_sync_disconnects: usize,
}

fn run_72h_offline_chaos_sync(seed: u64) -> ChaosRunDigest {
    let rng = SimRng::new(seed);
    let base_us: u64 = 1_700_000_000_000_000;

    let ns_primary = NamespaceId::generate_at(base_us / 1_000, &rng).unwrap();
    let ns_other = NamespaceId::generate_at(base_us / 1_000 + 1, &rng).unwrap();
    let scope_synced = KeyScopeId::generate(&rng).unwrap();
    let scope_isolated = KeyScopeId::generate(&rng).unwrap();

    let edge_id = NodeId::generate_at(base_us / 1_000 + 2, &rng).unwrap();
    let hub_id = NodeId::generate_at(base_us / 1_000 + 3, &rng).unwrap();

    // 1. Spin up a 3-node VSR cluster at wire version N (`DELTA_WIRE_VER_CURRENT = 3`,
    //    `min_supported_ver = DELTA_WIRE_VER_MIN = 1` for N-2 compatibility).
    let mut cluster_cfg = ClusterConfig::new(seed, 3);
    cluster_cfg.net = NetFaults::none();
    cluster_cfg.snapshot_every = u64::MAX;
    cluster_cfg.versions = |_| Versions::RELEASED;
    let mut cluster = ClusterWorld::new(cluster_cfg);
    cluster.settle(SETTLE).unwrap();

    let hub_upgrade = RollingUpgradeState::new(
        0,
        DELTA_WIRE_VER_CURRENT,
        SuperblockWireVersions::new(DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_CURRENT).unwrap(),
        [0, 1, 2],
    )
    .unwrap();

    // 2. Persist 3,000 offline Edge mutations across 72 simulated hours into a
    //    real `zr-wal::Wal` on `SimDisk`, spanning multiple `(NamespaceId, KeyScopeId)`
    //    scopes and including heavy hot-key churn + tombstones.
    let sim_clock = SimClock::new(base_us.saturating_mul(1_000));
    let edge_disk = SimDisk::new(seed ^ 0xE06E, sim_clock.clone());
    let wal_cfg = WalConfig {
        segment_size: 2 * 1024 * 1024,
        ..WalConfig::default()
    };
    let mut edge_wal = Wal::open(edge_disk.dir("edge-wal"), wal_cfg.clone()).unwrap();

    // Give Edge a deterministic wall-clock skew (+/- 30s) relative to Hub.
    let edge_skew_forward = rng_below(&rng, 2) == 0;
    let edge_skew_us: u64 = 15_000_000 + rng_below(&rng, 15_000_000);
    let mut edge_clock = HlcClock::new((edge_id.get() as u64) ^ ((edge_id.get() >> 64) as u64));
    let hub_clock = HlcClock::new((hub_id.get() as u64) ^ ((hub_id.get() >> 64) as u64));

    let mut ground_truth = LwwKvOracle::default();
    let mut edge_oracle = LwwKvOracle::default();
    let mut hub_oracle = LwwKvOracle::default();

    let mut expected_edge_synced_hw: Option<DeltaCursor> = None;
    let mut max_edge_synced_hlc = HlcTimestamp::ZERO;
    let mut expected_edge_tombstoned_keys: BTreeSet<Vec<u8>> = BTreeSet::new();

    // Generate 3,000 Edge mutations spread across the 72-hour offline window:
    //   - 1,600 updates across 20 hot keys in (ns_primary, scope_synced)
    //     (keys hot-16..hot-19 end with deletion tombstones!)
    //   -   400 unique cold keys in (ns_primary, scope_synced)
    //   -   500 mutations in (ns_primary, scope_isolated)  [MUST NOT SYNC]
    //   -   500 mutations in (ns_other, scope_synced)      [MUST NOT SYNC]
    let total_edge_ops: u64 = 3_000;
    let step_us = OFFLINE_72H_US / total_edge_ops;
    let mut wal_batch = Records::new();
    let mut encode_buf = Vec::with_capacity(256);
    let mut hot_count = 0u64;
    let mut cold_count = 0u64;
    let mut iso_scope_count = 0u64;
    let mut other_ns_count = 0u64;

    for seq in 1..=total_edge_ops {
        let raw_wall_us = base_us + seq * step_us;
        let edge_wall_us = if edge_skew_forward {
            raw_wall_us.saturating_add(edge_skew_us)
        } else {
            raw_wall_us.saturating_sub(edge_skew_us)
        };
        let hlc_ts = edge_clock.tick(edge_wall_us);
        let idem: [u8; 32] = rng.array::<32>().unwrap();
        let base_cursor = (seq > 1).then_some(seq - 1);

        let (ns, ks, key, payload, tombstone) = if seq % 6 == 0 && iso_scope_count < 500 {
            iso_scope_count += 1;
            (
                ns_primary,
                scope_isolated,
                format!("edge-iso-{iso_scope_count:04}").into_bytes(),
                format!("iso-payload-{iso_scope_count}").into_bytes(),
                false,
            )
        } else if seq % 6 == 3 && other_ns_count < 500 {
            other_ns_count += 1;
            (
                ns_other,
                scope_synced,
                format!("edge-other-ns-{other_ns_count:04}").into_bytes(),
                format!("other-ns-payload-{other_ns_count}").into_bytes(),
                false,
            )
        } else if cold_count < 400 && (seq % 5 == 1 || hot_count >= 1_600) {
            let idx = cold_count;
            cold_count += 1;
            (
                ns_primary,
                scope_synced,
                format!("edge-cold-{idx:04}").into_bytes(),
                format!("edge-cold-val-{idx}-seed-{seed}").into_bytes(),
                false,
            )
        } else {
            let hot_idx = hot_count % 20;
            let round = hot_count / 20;
            hot_count += 1;
            let key = format!("hot-{hot_idx:02}").into_bytes();
            // Final update (round == 79) on hot-16..hot-19 is a deletion tombstone.
            let is_tombstone = hot_idx >= 16 && round == 79;
            if is_tombstone {
                expected_edge_tombstoned_keys.insert(key.clone());
            }
            let payload = if is_tombstone {
                Vec::new()
            } else {
                format!("edge-hot-{hot_idx:02}-r{round:03}-seq{seq}").into_bytes()
            };
            (ns_primary, scope_synced, key, payload, is_tombstone)
        };

        let env = CausalEnvelope::new(ns, hlc_ts, edge_id, seq, idem, base_cursor);
        let rec = DeltaRecord {
            envelope: env,
            key_scope: ks,
            key,
            payload,
            tombstone,
            wire_ver: DELTA_WIRE_VER_MIN,
        };

        if ns == ns_primary && ks == scope_synced {
            ground_truth.apply(&rec);
            edge_oracle.apply(&rec);
            expected_edge_synced_hw = Some(rec.cursor());
            if rec.hlc_ts() > max_edge_synced_hlc {
                max_edge_synced_hlc = rec.hlc_ts();
            }
        }

        encode_buf.clear();
        encode_wal_delta_record(&rec, &mut encode_buf).unwrap();
        wal_batch.push(&encode_buf);

        if wal_batch.len() >= 50 || seq == total_edge_ops {
            edge_wal.begin_append(&wal_batch).unwrap();
            loop {
                if let Some(res) = edge_wal.poll_append() {
                    res.unwrap();
                    break;
                }
                sim_clock.advance(25_000);
            }
            wal_batch.clear();
        }
    }
    assert_eq!(hot_count, 1_600);
    assert_eq!(cold_count, 400);
    assert_eq!(iso_scope_count, 500);
    assert_eq!(other_ns_count, 500);
    assert_eq!(expected_edge_tombstoned_keys.len(), 4);

    // Reopen Edge's WAL after 72 simulated hours and restore all 3,000 records
    // into an N-2 Edge DeltaSyncSession configured with LastWriteWinsCompactor.
    drop(edge_wal);
    let mut reopened_wal = Wal::open(edge_disk.dir("edge-wal"), wal_cfg).unwrap();
    assert_eq!(reopened_wal.last(), Lsn(total_edge_ops));

    let edge_caps_n_minus_2 =
        PeerWireCaps::new(DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_MIN).unwrap();
    let edge_cfg = DeltaSyncConfig::new(
        edge_id,
        edge_caps_n_minus_2,
        DeltaScopeFilter::scoped(ns_primary, scope_synced),
    )
    .with_compactor(Arc::new(LastWriteWinsCompactor::new()))
    .with_max_batch_records(32)
    .with_max_in_flight(3)
    .with_retry_interval_us(150_000);
    let mut edge_session = DeltaSyncSession::with_clock(edge_cfg, edge_clock);

    let mut replayed_count = 0u64;
    reopened_wal
        .replay(Lsn(1), &mut |_lsn, raw| {
            let rec = decode_wal_delta_record(raw).expect("valid persisted WAL delta record");
            // Restored at the end of the 72 hours, within the edge's skew.
            edge_session.restore_committed_record(rec, base_us + OFFLINE_72H_US);
            replayed_count += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(replayed_count, total_edge_ops);

    // 3. Generate 1,200 Hub mutations over the same 72 simulated hours,
    //    replicate and commit every single one through the 3-node VSR
    //    `ClusterWorld`, and then populate Hub's `DeltaSyncSession` by reading
    //    the durable committed batch files directly off a VSR backup replica!
    let mut hub_writer_clock = hub_clock.clone();
    let mut expected_hub_synced_hw: Option<DeltaCursor> = None;
    let mut max_hub_synced_hlc = HlcTimestamp::ZERO;
    let mut expected_hub_tombstoned_keys: BTreeSet<Vec<u8>> = BTreeSet::new();

    let total_hub_ops: u64 = 1_200;
    let hub_step_us = OFFLINE_72H_US / total_hub_ops;
    let mut hub_hot = 0u64;
    let mut hub_cold = 0u64;
    let mut hub_iso = 0u64;
    let mut hub_other_ns = 0u64;
    let mut hub_vsr_batch = Records::new();
    let mut hub_encode_buf = Vec::with_capacity(256);

    for seq in 1..=total_hub_ops {
        let wall_us = base_us + seq * hub_step_us;
        let idem: [u8; 32] = rng.array::<32>().unwrap();
        let (ns, ks, key, payload, tombstone) = if seq % 6 == 0 && hub_iso < 200 {
            hub_iso += 1;
            (
                ns_primary,
                scope_isolated,
                format!("hub-iso-{hub_iso:04}").into_bytes(),
                format!("hub-iso-val-{hub_iso}").into_bytes(),
                false,
            )
        } else if seq % 6 == 3 && hub_other_ns < 200 {
            hub_other_ns += 1;
            (
                ns_other,
                scope_synced,
                format!("hub-other-ns-{hub_other_ns:04}").into_bytes(),
                format!("hub-other-val-{hub_other_ns}").into_bytes(),
                false,
            )
        } else if hub_cold < 200 && (seq % 4 == 1 || hub_hot >= 600) {
            let idx = hub_cold;
            hub_cold += 1;
            (
                ns_primary,
                scope_synced,
                format!("hub-cold-{idx:04}").into_bytes(),
                format!("hub-cold-val-{idx}-seed-{seed}").into_bytes(),
                false,
            )
        } else {
            let hot_idx = hub_hot % 15;
            let round = hub_hot / 15;
            hub_hot += 1;
            // First 5 Hub hot keys overlap with Edge's hot-00..hot-04 for LWW conflict convergence;
            // hub-hot-13..14 end with tombstones.
            let key = if hot_idx < 5 {
                format!("hot-{hot_idx:02}").into_bytes()
            } else {
                format!("hub-hot-{hot_idx:02}").into_bytes()
            };
            let is_tombstone = hot_idx >= 13 && round == 39;
            if is_tombstone {
                expected_hub_tombstoned_keys.insert(key.clone());
            }
            let payload = if is_tombstone {
                Vec::new()
            } else {
                format!("hub-hot-{hot_idx:02}-r{round:03}-seq{seq}").into_bytes()
            };
            (ns_primary, scope_synced, key, payload, is_tombstone)
        };

        let hlc_ts = hub_writer_clock.tick(wall_us);
        let base_cursor = (seq > 1).then_some(seq - 1);
        let rec = DeltaRecord {
            envelope: CausalEnvelope::new(ns, hlc_ts, hub_id, seq, idem, base_cursor),
            key_scope: ks,
            key,
            payload,
            tombstone,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        };
        if ns == ns_primary && ks == scope_synced {
            ground_truth.apply(&rec);
            hub_oracle.apply(&rec);
            expected_hub_synced_hw = Some(rec.cursor());
            if rec.hlc_ts() > max_hub_synced_hlc {
                max_hub_synced_hlc = rec.hlc_ts();
            }
        }
        hub_encode_buf.clear();
        encode_wal_delta_record(&rec, &mut hub_encode_buf).unwrap();
        hub_vsr_batch.push(&hub_encode_buf);
        if hub_vsr_batch.len() >= 30 || seq == total_hub_ops {
            until(&mut cluster, 5_000 * MS, |w| w.primary().is_some());
            let primary = cluster.primary().expect("VSR primary");
            let last = cluster
                .write_records(primary, &hub_vsr_batch)
                .expect("commit hub delta batch to VSR cluster");
            cluster.advance(MS);
            until(&mut cluster, 5_000 * MS, |w| {
                (0..3).all(|node| w.replica(node).is_some_and(|r| r.commit() >= last))
            });
            hub_vsr_batch.clear();
        }
    }
    assert_eq!(hub_hot, 600);
    assert_eq!(hub_cold, 200);
    assert_eq!(hub_iso, 200);
    assert_eq!(hub_other_ns, 200);
    assert_eq!(expected_hub_tombstoned_keys.len(), 2);

    // Read all 1,200 VSR-replicated Hub records off a VSR backup replica's
    // durable `CLUSTER_LOG_DIR` batch files into `hub_session`!
    let hub_cfg = DeltaSyncConfig::from_rolling_upgrade(
        hub_id,
        &hub_upgrade,
        DeltaScopeFilter::namespace(ns_primary),
    )
    .with_compactor(Arc::new(LastWriteWinsCompactor::new()))
    .with_max_batch_records(32)
    .with_max_in_flight(3)
    .with_retry_interval_us(150_000);
    let mut hub_session = DeltaSyncSession::with_clock(hub_cfg, hub_writer_clock);
    let vsr_primary = cluster.primary().expect("VSR primary");
    let vsr_backup = (0..3).find(|&i| i != vsr_primary).expect("VSR backup");
    let backup_commit = cluster.replica(vsr_backup).unwrap().commit();
    let mut backup_reader = cluster
        .open_log_reader(vsr_backup)
        .expect("open VSR backup log reader");
    let mut vsr_replayed = 0u64;
    let mut next_from = Lsn(1);
    while next_from <= backup_commit {
        let advanced = backup_reader
            .read(next_from, 256, &mut |lsn, rec_bytes| {
                if lsn <= backup_commit {
                    let rec = decode_wal_delta_record(rec_bytes).expect("valid VSR delta record");
                    hub_session.restore_committed_record(rec, base_us + OFFLINE_72H_US);
                    vsr_replayed += 1;
                }
                Ok(())
            })
            .expect("read VSR backup log");
        assert!(advanced > next_from, "VSR backup log reader must advance");
        next_from = advanced;
    }
    assert_eq!(
        vsr_replayed, total_hub_ops,
        "VSR backup replica log must feed every committed Hub record into hub_session"
    );

    // 4. Reconnect at T0 + 72 hours over a lossy, duplicating, reordering SimNet
    //    with mid-sync disconnects driven by SimRng.
    let reconnect_base_us = base_us + OFFLINE_72H_US + 5_000_000;
    let net_seed = rng.next_u64().unwrap();
    let mut net = SimNet::new(
        net_seed,
        2,
        NetFaults {
            latency: (1_000_000, 12_000_000),
            drop: (1, 6),
            duplicate: (1, 4),
            hold: (1, 3),
            max_hold: 80_000_000,
        },
    );

    const EDGE_NET_ID: u16 = 0;
    const HUB_NET_ID: u16 = 1;

    let mut edge_seen_origin_seqs: BTreeSet<(NodeId, u64)> = BTreeSet::new();
    let mut edge_seen_idem: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut hub_seen_origin_seqs: BTreeSet<(NodeId, u64)> = BTreeSet::new();
    let mut hub_seen_idem: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut captured_edge_batches: (Option<DeltaSyncMsg>, Option<DeltaSyncMsg>) = (None, None);
    let mut captured_hub_batches: (Option<DeltaSyncMsg>, Option<DeltaSyncMsg>) = (None, None);

    let mut sim_now_ns: Nanos = 0;
    let mut edge_committed_count = 0usize;
    let mut hub_committed_count = 0usize;
    let mut batches_delivered = 0usize;
    let mut mid_sync_disconnects = 0usize;
    let mut next_disconnect_at = 2 + rng_below(&rng, 2) as usize;

    let handle_outputs =
        |src: u16,
         outputs: Vec<DeltaSyncOutput>,
         sim_now_ns: Nanos,
         net: &mut SimNet,
         edge_oracle: &mut LwwKvOracle,
         hub_oracle: &mut LwwKvOracle,
         edge_seen_origin_seqs: &mut BTreeSet<(NodeId, u64)>,
         edge_seen_idem: &mut BTreeSet<[u8; 32]>,
         hub_seen_origin_seqs: &mut BTreeSet<(NodeId, u64)>,
         hub_seen_idem: &mut BTreeSet<[u8; 32]>,
         edge_committed_count: &mut usize,
         hub_committed_count: &mut usize,
         captured_edge_batches: &mut (Option<DeltaSyncMsg>, Option<DeltaSyncMsg>),
         captured_hub_batches: &mut (Option<DeltaSyncMsg>, Option<DeltaSyncMsg>)| {
            for out in outputs {
                match out {
                    DeltaSyncOutput::Send { to, msg } => {
                        if let DeltaSyncMsg::DeltaBatch {
                            wire_ver,
                            framed_batch,
                            ..
                        } = &msg
                        {
                            // Every batch in BOTH directions MUST downgrade to N-2 (v1).
                            assert_eq!(
                                *wire_ver, DELTA_WIRE_VER_MIN,
                                "expected N-2 downgraded delta frame"
                            );
                            assert!(
                                decode_delta_batch_with_bounds(
                                    framed_batch,
                                    DELTA_WIRE_VER_MIN,
                                    DELTA_WIRE_VER_MIN
                                )
                                .is_ok(),
                                "N-2 decoder must accept downgraded frame"
                            );
                            assert!(
                                matches!(
                                    decode_delta_batch(framed_batch, DELTA_WIRE_VER_PREV),
                                    Err(DeltaWireError::UnsupportedWireVersion {
                                        wire_ver: DELTA_WIRE_VER_MIN,
                                        ..
                                    })
                                ),
                                "min=N-1 decoder must reject N-2 batch frame"
                            );
                            if src == EDGE_NET_ID {
                                if captured_edge_batches.0.is_none() {
                                    captured_edge_batches.0 = Some(msg.clone());
                                }
                                captured_edge_batches.1 = Some(msg.clone());
                            }
                            if src == HUB_NET_ID {
                                if captured_hub_batches.0.is_none() {
                                    captured_hub_batches.0 = Some(msg.clone());
                                }
                                captured_hub_batches.1 = Some(msg.clone());
                            }
                        }
                        let dst = if to == edge_id {
                            EDGE_NET_ID
                        } else {
                            assert_eq!(to, hub_id);
                            HUB_NET_ID
                        };
                        let raw = msg.to_bytes().expect("DeltaSyncMsg encode");
                        net.send(sim_now_ns, src, dst, DELTA_WIRE_VER_MIN, Bytes::from(raw));
                    }
                    DeltaSyncOutput::CommitDelta(rec) => {
                        assert_eq!(
                            rec.namespace_id(),
                            ns_primary,
                            "other namespace leaked across scope filter"
                        );
                        assert_eq!(
                            rec.key_scope, scope_synced,
                            "isolated key scope leaked across scope filter"
                        );
                        assert_eq!(rec.wire_ver, DELTA_WIRE_VER_MIN);

                        if src == EDGE_NET_ID {
                            assert!(
                                edge_seen_origin_seqs.insert((rec.origin_node(), rec.origin_seq())),
                                "duplicate (origin, seq) committed on edge: {:?}",
                                (rec.origin_node(), rec.origin_seq())
                            );
                            assert!(
                                edge_seen_idem.insert(rec.idempotency_key()),
                                "duplicate idempotency key committed on edge"
                            );
                            edge_oracle.apply(&rec);
                            *edge_committed_count += 1;
                        } else {
                            assert!(
                                hub_seen_origin_seqs.insert((rec.origin_node(), rec.origin_seq())),
                                "duplicate (origin, seq) committed on hub: {:?}",
                                (rec.origin_node(), rec.origin_seq())
                            );
                            assert!(
                                hub_seen_idem.insert(rec.idempotency_key()),
                                "duplicate idempotency key committed on hub"
                            );
                            hub_oracle.apply(&rec);
                            *hub_committed_count += 1;
                        }
                    }
                    DeltaSyncOutput::PeerNegotiated {
                        wire_ver,
                        effective_filter,
                        ..
                    } => {
                        assert_eq!(wire_ver, DELTA_WIRE_VER_MIN);
                        assert_eq!(
                            effective_filter,
                            DeltaScopeFilter::scoped(ns_primary, scope_synced)
                        );
                    }
                    DeltaSyncOutput::PeerRefused { code, detail, .. } => {
                        panic!("unexpected refusal during N-2 <-> N sync: {code:?}: {detail}");
                    }
                }
            }
        };

    // Initiate reconnect from Edge to Hub.
    let init_outputs = edge_session.connect_peer(hub_id, reconnect_base_us);
    handle_outputs(
        EDGE_NET_ID,
        init_outputs,
        sim_now_ns,
        &mut net,
        &mut edge_oracle,
        &mut hub_oracle,
        &mut edge_seen_origin_seqs,
        &mut edge_seen_idem,
        &mut hub_seen_origin_seqs,
        &mut hub_seen_idem,
        &mut edge_committed_count,
        &mut hub_committed_count,
        &mut captured_edge_batches,
        &mut captured_hub_batches,
    );

    let mut converged = false;
    for _step in 0..3_000 {
        let now_us = reconnect_base_us + sim_now_ns / 1_000;

        while let Some((_from, to, _ver, bytes)) = net.take_due(sim_now_ns) {
            let msg = DeltaSyncMsg::decode(&bytes).expect("valid DeltaSyncMsg bytes");
            if matches!(msg, DeltaSyncMsg::DeltaBatch { .. }) {
                batches_delivered += 1;
            }
            let outputs = if to == EDGE_NET_ID {
                edge_session.on_message(msg, now_us)
            } else {
                hub_session.on_message(msg, now_us)
            };
            handle_outputs(
                to,
                outputs,
                sim_now_ns,
                &mut net,
                &mut edge_oracle,
                &mut hub_oracle,
                &mut edge_seen_origin_seqs,
                &mut edge_seen_idem,
                &mut hub_seen_origin_seqs,
                &mut hub_seen_idem,
                &mut edge_committed_count,
                &mut hub_committed_count,
                &mut captured_edge_batches,
                &mut captured_hub_batches,
            );
        }

        // Inject 3 mid-sync hard disconnects (alternating one-sided and two-sided).
        let both_synced_now = edge_session
            .peer(hub_id)
            .is_some_and(DeltaSyncPeer::is_synced)
            && hub_session
                .peer(edge_id)
                .is_some_and(DeltaSyncPeer::is_synced);

        if !both_synced_now && mid_sync_disconnects < 3 && batches_delivered >= next_disconnect_at {
            net.set_cut(EDGE_NET_ID, HUB_NET_ID, true);
            net.set_cut(HUB_NET_ID, EDGE_NET_ID, true);
            sim_now_ns += 250 * MS;
            while net.take_due(sim_now_ns).is_some() {}

            edge_session.on_disconnect(hub_id);
            if mid_sync_disconnects % 2 == 1 {
                hub_session.on_disconnect(edge_id);
            }
            net.heal();

            let reconnect_us = reconnect_base_us + sim_now_ns / 1_000;
            let reconnect_outs = edge_session.reconnect_peer(hub_id, reconnect_us);
            handle_outputs(
                EDGE_NET_ID,
                reconnect_outs,
                sim_now_ns,
                &mut net,
                &mut edge_oracle,
                &mut hub_oracle,
                &mut edge_seen_origin_seqs,
                &mut edge_seen_idem,
                &mut hub_seen_origin_seqs,
                &mut hub_seen_idem,
                &mut edge_committed_count,
                &mut hub_committed_count,
                &mut captured_edge_batches,
                &mut captured_hub_batches,
            );
            mid_sync_disconnects += 1;
            next_disconnect_at = batches_delivered + 2 + rng_below(&rng, 2) as usize;
        }

        let tick_us = reconnect_base_us + sim_now_ns / 1_000;
        let e_tick = edge_session.tick(tick_us);
        handle_outputs(
            EDGE_NET_ID,
            e_tick,
            sim_now_ns,
            &mut net,
            &mut edge_oracle,
            &mut hub_oracle,
            &mut edge_seen_origin_seqs,
            &mut edge_seen_idem,
            &mut hub_seen_origin_seqs,
            &mut hub_seen_idem,
            &mut edge_committed_count,
            &mut hub_committed_count,
            &mut captured_edge_batches,
            &mut captured_hub_batches,
        );
        let h_tick = hub_session.tick(tick_us);
        handle_outputs(
            HUB_NET_ID,
            h_tick,
            sim_now_ns,
            &mut net,
            &mut edge_oracle,
            &mut hub_oracle,
            &mut edge_seen_origin_seqs,
            &mut edge_seen_idem,
            &mut hub_seen_origin_seqs,
            &mut hub_seen_idem,
            &mut edge_committed_count,
            &mut hub_committed_count,
            &mut captured_edge_batches,
            &mut captured_hub_batches,
        );

        let edge_synced = edge_session
            .peer(hub_id)
            .is_some_and(DeltaSyncPeer::is_synced);
        let hub_synced = hub_session
            .peer(edge_id)
            .is_some_and(DeltaSyncPeer::is_synced);
        if edge_synced && hub_synced && net.in_flight() == 0 {
            converged = true;
            break;
        }
        sim_now_ns += 50 * MS;
    }

    assert!(
        converged,
        "seed {seed}: bidirectional sync failed to converge (edge_synced={}, hub_synced={}, in_flight={})",
        edge_session
            .peer(hub_id)
            .is_some_and(DeltaSyncPeer::is_synced),
        hub_session
            .peer(edge_id)
            .is_some_and(DeltaSyncPeer::is_synced),
        net.in_flight()
    );

    // 5. Explicitly replay both stale-epoch and current-epoch DeltaBatch frames
    //    post-convergence in each direction to verify zero duplicate commits.
    let post_sync_us = reconnect_base_us + sim_now_ns / 1_000 + 10_000;
    for dup_edge in [captured_edge_batches.0, captured_edge_batches.1]
        .into_iter()
        .flatten()
    {
        let outs = hub_session.on_message(dup_edge, post_sync_us);
        assert!(
            !outs
                .iter()
                .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_))),
            "replayed Edge batch must produce zero commits on Hub"
        );
    }
    for dup_hub in [captured_hub_batches.0, captured_hub_batches.1]
        .into_iter()
        .flatten()
    {
        let outs = edge_session.on_message(dup_hub, post_sync_us);
        assert!(
            !outs
                .iter()
                .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_))),
            "replayed Hub batch must produce zero commits on Edge"
        );
    }

    // 6. Verify all invariants!
    // (a) Chaos faults and mid-sync disconnects genuinely occurred.
    assert!(
        net.stats().dropped > 0,
        "seed {seed}: expected packet drops"
    );
    assert!(
        net.stats().duplicated > 0,
        "seed {seed}: expected packet duplicates"
    );
    assert!(
        net.stats().held > 0,
        "seed {seed}: expected reordered holds"
    );
    assert_eq!(mid_sync_disconnects, 3);

    // (b) Pre-upload compaction achieved major reduction on hot keys.
    assert!(
        edge_session.stats().records_compacted_away >= 1_500,
        "seed {seed}: expected >= 1500 compacted edge records, got {}",
        edge_session.stats().records_compacted_away
    );
    assert!(
        hub_session.stats().records_compacted_away >= 500,
        "seed {seed}: expected >= 500 compacted hub records, got {}",
        hub_session.stats().records_compacted_away
    );

    // (c) Exact bidirectional convergence (zero data loss, tombstones preserved,
    //     overlapping hot keys resolved identically, zero scope leakage).
    let expected_live = ground_truth.live_keys();
    assert_eq!(edge_oracle.live_keys(), expected_live);
    assert_eq!(hub_oracle.live_keys(), expected_live);

    for tomb_key in expected_edge_tombstoned_keys
        .iter()
        .chain(expected_hub_tombstoned_keys.iter())
    {
        assert!(
            !expected_live.contains_key(tomb_key),
            "tombstoned key must be deleted on both nodes"
        );
        assert_eq!(
            edge_oracle.entries.get(tomb_key).map(|(_, v)| v.is_none()),
            Some(true)
        );
        assert_eq!(
            hub_oracle.entries.get(tomb_key).map(|(_, v)| v.is_none()),
            Some(true)
        );
    }
    // 400 edge cold + 200 hub cold + 16 live edge/shared hot + 8 live hub-only hot = 624 live keys.
    assert_eq!(expected_live.len(), 624);

    // (d) Resumable per-origin high-water cursors match exact synced scope frontier.
    assert_eq!(
        hub_session.durable_cursors().get(&edge_id),
        expected_edge_synced_hw.as_ref()
    );
    assert_eq!(
        edge_session.durable_cursors().get(&hub_id),
        expected_hub_synced_hw.as_ref()
    );

    // (e) HLC causality strictly advances past all remote timestamps despite 72h offline + clock skew.
    let next_edge_hlc = edge_session.hlc_clock_mut().tick(post_sync_us);
    let next_hub_hlc = hub_session.hlc_clock_mut().tick(post_sync_us);
    assert!(next_edge_hlc > max_hub_synced_hlc);
    assert!(next_edge_hlc > max_edge_synced_hlc);
    assert!(next_hub_hlc > max_edge_synced_hlc);
    assert!(next_hub_hlc > max_hub_synced_hlc);

    // (f) VSR hub cluster invariants hold cleanly.
    let _ = commit_vsr_batches(&mut cluster, 3);
    cluster.check().unwrap_or_else(|f| panic!("{f}"));

    ChaosRunDigest {
        live_keys: expected_live,
        edge_committed: edge_committed_count,
        hub_committed: hub_committed_count,
        edge_compacted_away: edge_session.stats().records_compacted_away,
        hub_compacted_away: hub_session.stats().records_compacted_away,
        mid_sync_disconnects,
    }
}

#[test]
fn edge_72h_offline_n_minus_2_bidirectional_sync_with_vsr_cluster_under_lossy_chaos() {
    let seeds = [0x0156_0001u64, 0x0156_0002, 0x0156_0003];
    for &seed in &seeds {
        let digest = run_72h_offline_chaos_sync(seed);
        assert_eq!(digest.live_keys.len(), 624);
        assert!(digest.edge_committed > 0);
        assert!(digest.hub_committed > 0);
    }

    // Bit-for-bit determinism check for identical SimRng seed.
    let a = run_72h_offline_chaos_sync(0x0156_CAFE);
    let b = run_72h_offline_chaos_sync(0x0156_CAFE);
    assert_eq!(a, b, "same SimRng seed must replay bit-for-bit identically");
}

#[test]
fn wire_version_n_minus_2_n_minus_1_n_matrix_and_refusal_below_min_supported() {
    let ns = NamespaceId::new(77);
    let ks = KeyScopeId::new(88);
    let hub_id = NodeId::new(1);

    let mut upgrade = RollingUpgradeState::new(
        0,
        DELTA_WIRE_VER_CURRENT,
        SuperblockWireVersions::new(DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_CURRENT).unwrap(),
        [0, 1, 2],
    )
    .unwrap();

    // Test N-2 (v1), N-1 (v2), and N (v3) edges all syncing cleanly against N hub.
    for edge_ver in DELTA_WIRE_VER_MIN..=DELTA_WIRE_VER_CURRENT {
        let edge_id = NodeId::new(100 + u128::from(edge_ver));
        let mut hub = DeltaSyncSession::new(DeltaSyncConfig::from_rolling_upgrade(
            hub_id,
            &upgrade,
            DeltaScopeFilter::scoped(ns, ks),
        ));
        let mut edge = DeltaSyncSession::new(DeltaSyncConfig::new(
            edge_id,
            PeerWireCaps::new(DELTA_WIRE_VER_MIN, edge_ver, edge_ver).unwrap(),
            DeltaScopeFilter::scoped(ns, ks),
        ));

        edge.emit_local_mutation(
            ns,
            ks,
            b"edge-k".to_vec(),
            format!("v{edge_ver}-edge").into_bytes(),
            false,
            [edge_ver as u8; 32],
            1_000_000,
        );
        hub.emit_local_mutation(
            ns,
            ks,
            b"hub-k".to_vec(),
            format!("v{edge_ver}-hub").into_bytes(),
            false,
            [(edge_ver + 10) as u8; 32],
            1_000_005,
        );

        let mut now_us = 2_000_000u64;
        let mut queue: Vec<(NodeId, DeltaSyncMsg)> = Vec::new();
        let mut edge_commits = Vec::new();
        let mut hub_commits = Vec::new();

        for out in edge.connect_peer(hub_id, now_us) {
            if let DeltaSyncOutput::Send { to, msg } = out {
                queue.push((to, msg));
            }
        }

        for _ in 0..200 {
            if queue.is_empty() {
                if edge.peer(hub_id).is_some_and(DeltaSyncPeer::is_synced)
                    && hub.peer(edge_id).is_some_and(DeltaSyncPeer::is_synced)
                {
                    break;
                }
                now_us += DEFAULT_DELTA_RETRY_INTERVAL_US;
                for out in edge.tick(now_us) {
                    if let DeltaSyncOutput::Send { to, msg } = out {
                        queue.push((to, msg));
                    }
                }
                for out in hub.tick(now_us) {
                    if let DeltaSyncOutput::Send { to, msg } = out {
                        queue.push((to, msg));
                    }
                }
                continue;
            }
            let (to, msg) = queue.remove(0);
            now_us += 1_000;
            let outs = if to == edge_id {
                edge.on_message(msg, now_us)
            } else {
                hub.on_message(msg, now_us)
            };
            for out in outs {
                match out {
                    DeltaSyncOutput::Send { to: dst, msg } => queue.push((dst, msg)),
                    DeltaSyncOutput::CommitDelta(rec) => {
                        assert_eq!(rec.wire_ver, edge_ver);
                        if to == edge_id {
                            edge_commits.push(rec);
                        } else {
                            hub_commits.push(rec);
                        }
                    }
                    DeltaSyncOutput::PeerNegotiated { wire_ver, .. } => {
                        assert_eq!(wire_ver, edge_ver);
                    }
                    DeltaSyncOutput::PeerRefused { code, detail, .. } => {
                        panic!("unexpected refusal at v{edge_ver}: {code:?} {detail}");
                    }
                }
            }
        }

        assert_eq!(
            edge.peer(hub_id).unwrap().negotiated_wire_ver(),
            Some(edge_ver)
        );
        assert_eq!(
            hub.peer(edge_id).unwrap().negotiated_wire_ver(),
            Some(edge_ver)
        );
        assert_eq!(edge_commits.len(), 1);
        assert_eq!(hub_commits.len(), 1);
    }

    // Advancing VSR `min_supported_ver` does not alter `delta_caps()`, and
    // advancing `delta_caps()` does not alter VSR `local_caps()`.
    let delta_before = upgrade.delta_caps();
    let vsr_before = upgrade.local_caps();
    let _vsr_action = upgrade
        .advance_min_supported(DELTA_WIRE_VER_PREV)
        .unwrap()
        .expect("vsr min_supported_ver bump action");
    assert_eq!(upgrade.delta_caps(), delta_before);

    upgrade
        .advance_delta_min_supported(DELTA_WIRE_VER_PREV)
        .unwrap();
    assert_eq!(upgrade.local_caps(), vsr_before);
    assert_eq!(
        upgrade.delta_caps(),
        PeerWireCaps::delta_with_min(DELTA_WIRE_VER_PREV).unwrap()
    );

    // Confirm a real `Replica::rolling_upgrade()` (whose VSR max_supported_ver
    // is 2 under Versions::RELEASED = 2..=2) still negotiates delta v3 between
    // two peers and accepts a v1 delta peer.
    let mut cfg = ClusterConfig::new(0x0410_CAFE, 3);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg.versions = |_| Versions::RELEASED;
    let mut real_cluster = ClusterWorld::new(cfg);
    real_cluster.settle(SETTLE).unwrap();
    let real_upgrade = real_cluster.replica(0).unwrap().rolling_upgrade();
    assert_eq!(real_upgrade.local_caps().max_supported_ver, 2);
    assert_eq!(real_upgrade.delta_caps(), PeerWireCaps::DELTA_DEFAULT);

    let mut real_hub = DeltaSyncSession::new(DeltaSyncConfig::from_rolling_upgrade(
        NodeId::new(201),
        real_upgrade,
        DeltaScopeFilter::scoped(ns, ks),
    ));
    let mut real_peer = DeltaSyncSession::new(DeltaSyncConfig::from_rolling_upgrade(
        NodeId::new(202),
        real_upgrade,
        DeltaScopeFilter::scoped(ns, ks),
    ));
    let peer_hello = real_peer
        .connect_peer(NodeId::new(201), 3_000_000)
        .into_iter()
        .find_map(|o| match o {
            DeltaSyncOutput::Send { msg, .. } => Some(msg),
            _ => None,
        })
        .expect("real peer hello");
    let _ = real_hub.on_message(peer_hello, 3_001_000);
    assert_eq!(
        real_hub
            .peer(NodeId::new(202))
            .unwrap()
            .negotiated_wire_ver(),
        Some(DELTA_WIRE_VER_CURRENT)
    );

    let mut v1_peer = DeltaSyncSession::new(DeltaSyncConfig::new(
        NodeId::new(203),
        PeerWireCaps::new(DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_MIN).unwrap(),
        DeltaScopeFilter::scoped(ns, ks),
    ));
    let v1_hello = v1_peer
        .connect_peer(NodeId::new(201), 3_002_000)
        .into_iter()
        .find_map(|o| match o {
            DeltaSyncOutput::Send { msg, .. } => Some(msg),
            _ => None,
        })
        .expect("v1 peer hello");
    let _ = real_hub.on_message(v1_hello, 3_003_000);
    assert_eq!(
        real_hub
            .peer(NodeId::new(203))
            .unwrap()
            .negotiated_wire_ver(),
        Some(DELTA_WIRE_VER_MIN)
    );

    let mut strict_hub = DeltaSyncSession::new(DeltaSyncConfig::from_rolling_upgrade(
        hub_id,
        &upgrade,
        DeltaScopeFilter::scoped(ns, ks),
    ));
    let old_edge_id = NodeId::new(999);
    let mut old_edge = DeltaSyncSession::new(DeltaSyncConfig::new(
        old_edge_id,
        PeerWireCaps::new(DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_MIN).unwrap(),
        DeltaScopeFilter::scoped(ns, ks),
    ));

    let hello = old_edge
        .connect_peer(hub_id, 5_000_000)
        .into_iter()
        .find_map(|o| match o {
            DeltaSyncOutput::Send { msg, .. } => Some(msg),
            _ => None,
        })
        .expect("hello message");

    let hub_reply = strict_hub.on_message(hello, 5_001_000);
    let refusal_msg = hub_reply
        .iter()
        .find_map(|o| match o {
            DeltaSyncOutput::Send {
                msg: m @ DeltaSyncMsg::Refusal { .. },
                ..
            } => Some(m.clone()),
            _ => None,
        })
        .expect("hub must emit Refusal for N-2 peer below min_supported_ver");
    assert!(matches!(
        refusal_msg,
        DeltaSyncMsg::Refusal {
            code: RefusalCode::Unsupported,
            ..
        }
    ));

    let edge_after = old_edge.on_message(refusal_msg, 5_002_000);
    assert!(edge_after.iter().any(|o| matches!(
        o,
        DeltaSyncOutput::PeerRefused {
            code: RefusalCode::Unsupported,
            ..
        }
    )));
    assert_eq!(
        old_edge
            .peer(hub_id)
            .and_then(DeltaSyncPeer::refusal)
            .map(|(c, _)| c),
        Some(RefusalCode::Unsupported)
    );

    // Direct framing check: v1 batch fails with UnsupportedWireVersion on min=2,
    // while v2 and v3 succeed.
    let batch = DeltaBatch {
        wire_ver: DELTA_WIRE_VER_MIN,
        batch_seq: 1,
        filter: DeltaScopeFilter::scoped(ns, ks),
        high_water_cursors: Vec::new(),
        records: Vec::new(),
        has_more: false,
        coalesced: false,
        coalesced_records: Vec::new(),
    };
    let v1_bytes = batch.to_bytes(DELTA_WIRE_VER_MIN).unwrap();
    let v2_bytes = batch.to_bytes(DELTA_WIRE_VER_PREV).unwrap();
    let v3_bytes = batch.to_bytes(DELTA_WIRE_VER_CURRENT).unwrap();
    assert_eq!(
        decode_delta_batch(&v1_bytes, DELTA_WIRE_VER_PREV),
        Err(DeltaWireError::UnsupportedWireVersion {
            wire_ver: DELTA_WIRE_VER_MIN,
            min_supported: DELTA_WIRE_VER_PREV,
            max_supported: DELTA_WIRE_VER_CURRENT,
        })
    );
    assert_eq!(
        decode_delta_batch(&v2_bytes, DELTA_WIRE_VER_PREV)
            .unwrap()
            .wire_ver,
        2
    );
    assert_eq!(
        decode_delta_batch(&v3_bytes, DELTA_WIRE_VER_PREV)
            .unwrap()
            .wire_ver,
        3
    );
}

#[test]
fn namespace_wide_vs_key_scope_filtering_and_disjoint_scope_refusal() {
    let ns_a = NamespaceId::new(11);
    let ns_b = NamespaceId::new(22);
    let ks_1 = KeyScopeId::new(101);
    let ks_2 = KeyScopeId::new(202);
    let caps = PeerWireCaps::new(1, 3, 3).unwrap();

    let hub_id = NodeId::new(1);
    let edge_scoped_id = NodeId::new(2);
    let edge_ns_id = NodeId::new(3);
    let edge_other_ns_id = NodeId::new(4);

    let mut hub = DeltaSyncSession::new(DeltaSyncConfig::new(
        hub_id,
        caps,
        DeltaScopeFilter::namespace(ns_a),
    ));
    hub.emit_local_mutation(
        ns_a,
        ks_1,
        b"k1".to_vec(),
        b"v1".to_vec(),
        false,
        [1; 32],
        1_000,
    );
    hub.emit_local_mutation(
        ns_a,
        ks_2,
        b"k2".to_vec(),
        b"v2".to_vec(),
        false,
        [2; 32],
        2_000,
    );
    hub.emit_local_mutation(
        ns_b,
        ks_1,
        b"k3".to_vec(),
        b"v3".to_vec(),
        false,
        [3; 32],
        3_000,
    );

    // Edge 1 subscribes to (ns_a, Some(ks_1)) -> receives ONLY k1.
    let mut edge_scoped = DeltaSyncSession::new(DeltaSyncConfig::new(
        edge_scoped_id,
        caps,
        DeltaScopeFilter::scoped(ns_a, ks_1),
    ));
    // Edge 2 subscribes to (ns_a, None) -> receives k1 AND k2, never k3.
    let mut edge_ns = DeltaSyncSession::new(DeltaSyncConfig::new(
        edge_ns_id,
        caps,
        DeltaScopeFilter::namespace(ns_a),
    ));

    let sync_pair = |hub: &mut DeltaSyncSession, edge: &mut DeltaSyncSession| -> Vec<DeltaRecord> {
        let e_id = edge.local_node();
        let h_id = hub.local_node();
        let mut q = Vec::new();
        let mut committed = Vec::new();
        let mut now_us = 10_000u64;
        for out in edge.connect_peer(h_id, now_us) {
            if let DeltaSyncOutput::Send { to, msg } = out {
                q.push((to, msg));
            }
        }
        for _ in 0..100 {
            if q.is_empty() {
                break;
            }
            let (to, msg) = q.remove(0);
            now_us += 100;
            let outs = if to == e_id {
                edge.on_message(msg, now_us)
            } else {
                hub.on_message(msg, now_us)
            };
            for out in outs {
                match out {
                    DeltaSyncOutput::Send { to: dst, msg } => q.push((dst, msg)),
                    DeltaSyncOutput::CommitDelta(rec) if to == e_id => committed.push(rec),
                    _ => {}
                }
            }
        }
        committed
    };

    let scoped_commits = sync_pair(&mut hub, &mut edge_scoped);
    assert_eq!(scoped_commits.len(), 1);
    assert_eq!(scoped_commits[0].key, b"k1");

    let ns_commits = sync_pair(&mut hub, &mut edge_ns);
    assert_eq!(ns_commits.len(), 2);
    let keys: BTreeSet<Vec<u8>> = ns_commits.into_iter().map(|r| r.key).collect();
    assert!(keys.contains(b"k1".as_slice()));
    assert!(keys.contains(b"k2".as_slice()));
    assert!(!keys.contains(b"k3".as_slice()));

    // Edge 3 requests disjoint namespace ns_b -> refused cleanly with Forbidden.
    let mut edge_other = DeltaSyncSession::new(DeltaSyncConfig::new(
        edge_other_ns_id,
        caps,
        DeltaScopeFilter::namespace(ns_b),
    ));
    let hello = edge_other
        .connect_peer(hub_id, 50_000)
        .into_iter()
        .find_map(|o| match o {
            DeltaSyncOutput::Send { msg, .. } => Some(msg),
            _ => None,
        })
        .unwrap();
    let reply = hub.on_message(hello, 51_000);
    assert!(reply.iter().any(|o| matches!(
        o,
        DeltaSyncOutput::Send {
            msg: DeltaSyncMsg::Refusal {
                code: RefusalCode::Forbidden,
                ..
            },
            ..
        }
    )));
}

#[test]
fn small_bounded_dedup_capacity_still_suppresses_ancient_duplicate_batches() {
    let ns = NamespaceId::new(55);
    let ks = KeyScopeId::new(66);
    let caps = PeerWireCaps::new(1, 3, 3).unwrap();
    let edge_id = NodeId::new(10);
    let hub_id = NodeId::new(20);

    // Tiny bounded dedup set (capacity 24) while streaming 250 distinct records!
    let mut edge = DeltaSyncSession::new(
        DeltaSyncConfig::new(edge_id, caps, DeltaScopeFilter::scoped(ns, ks))
            .with_max_batch_records(25)
            .with_max_in_flight(4)
            .with_dedup_capacity(24),
    );
    let mut hub = DeltaSyncSession::new(
        DeltaSyncConfig::new(hub_id, caps, DeltaScopeFilter::scoped(ns, ks))
            .with_max_batch_records(25)
            .with_max_in_flight(4)
            .with_dedup_capacity(24),
    );

    let rng = SimRng::new(0x0DEA_DBEE_F156);
    let mut first_record = None;
    let mut last_record = None;
    for seq in 1..=250u64 {
        let idem: [u8; 32] = rng.array::<32>().unwrap();
        let rec = edge.emit_local_mutation(
            ns,
            ks,
            format!("rec-{seq:04}").into_bytes(),
            format!("val-{seq:04}").into_bytes(),
            false,
            idem,
            1_000_000 + seq * 1_000,
        );
        if seq == 1 {
            first_record = Some(rec.clone());
        }
        if seq == 250 {
            last_record = Some(rec);
        }
    }

    let mut q = Vec::new();
    let mut now_us = 5_000_000u64;
    let mut committed_seqs = BTreeSet::new();
    let mut first_batch_copy: Option<DeltaSyncMsg> = None;

    for out in edge.connect_peer(hub_id, now_us) {
        if let DeltaSyncOutput::Send { to, msg } = out {
            q.push((to, msg));
        }
    }

    for _ in 0..400 {
        if q.is_empty() {
            if edge.peer(hub_id).is_some_and(DeltaSyncPeer::is_synced)
                && hub.peer(edge_id).is_some_and(DeltaSyncPeer::is_synced)
            {
                break;
            }
            now_us += DEFAULT_DELTA_RETRY_INTERVAL_US;
            for out in edge.tick(now_us) {
                if let DeltaSyncOutput::Send { to, msg } = out {
                    q.push((to, msg));
                }
            }
            for out in hub.tick(now_us) {
                if let DeltaSyncOutput::Send { to, msg } = out {
                    q.push((to, msg));
                }
            }
            continue;
        }
        let (to, msg) = q.remove(0);
        if to == hub_id
            && first_batch_copy.is_none()
            && matches!(msg, DeltaSyncMsg::DeltaBatch { batch_seq: 1, .. })
        {
            first_batch_copy = Some(msg.clone());
        }
        now_us += 1_000;
        let outs = if to == edge_id {
            edge.on_message(msg, now_us)
        } else {
            hub.on_message(msg, now_us)
        };
        for out in outs {
            match out {
                DeltaSyncOutput::Send { to: dst, msg } => q.push((dst, msg)),
                DeltaSyncOutput::CommitDelta(rec) if to == hub_id => {
                    assert!(
                        committed_seqs.insert(rec.origin_seq()),
                        "duplicate commit of seq {}",
                        rec.origin_seq()
                    );
                }
                _ => {}
            }
        }
    }

    assert_eq!(committed_seqs.len(), 250);
    assert!(
        hub.dedup_len() <= 24,
        "dedup set must remain strictly bounded"
    );

    // 1. Replay ancient batch 1 AFTER its keys were evicted from the 24-entry dedup set.
    let ancient = first_batch_copy.expect("captured batch 1");
    let dup_outs = hub.on_message(ancient, now_us + 10_000);
    assert!(
        !dup_outs
            .iter()
            .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_))),
        "ancient duplicate batch must never cause duplicate commits"
    );
    assert!(hub.stats().duplicates_suppressed >= 25);

    // 2. Deliver an evicted record (seq=1) inside a fresh contiguous batch_seq=11:
    //    durable_cursors must still suppress it even after dedup eviction.
    let evicted_rec = first_record.expect("record 1");
    let batch_11 = DeltaBatch {
        wire_ver: DELTA_WIRE_VER_CURRENT,
        batch_seq: 11,
        filter: DeltaScopeFilter::scoped(ns, ks),
        high_water_cursors: Vec::new(),
        records: vec![evicted_rec],
        has_more: false,
        coalesced: false,
        coalesced_records: Vec::new(),
    };
    let sup_before = hub.stats().duplicates_suppressed;
    let outs_11 = hub.on_message(
        DeltaSyncMsg::DeltaBatch {
            from_node: edge_id,
            session_epoch: 1,
            wire_ver: DELTA_WIRE_VER_CURRENT,
            batch_seq: 11,
            framed_batch: batch_11.to_bytes(DELTA_WIRE_VER_CURRENT).unwrap(),
        },
        now_us + 20_000,
    );
    assert!(
        !outs_11
            .iter()
            .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_))),
        "evicted ancient record must be suppressed by contiguous durable_cursors"
    );
    assert_eq!(hub.stats().duplicates_suppressed, sup_before + 1);

    // 3. Deliver a fresh origin_seq=251 reusing record 250's 32-byte idempotency_key:
    //    bounded idempotency set must suppress it with zero duplicate commits.
    let mut retry_rec = last_record.expect("record 250");
    retry_rec.envelope.origin_seq = 251;
    retry_rec.envelope.hlc_ts = HlcTimestamp::new(2_000_000, 1, 10);
    let batch_12 = DeltaBatch {
        wire_ver: DELTA_WIRE_VER_CURRENT,
        batch_seq: 12,
        filter: DeltaScopeFilter::scoped(ns, ks),
        high_water_cursors: Vec::new(),
        records: vec![retry_rec],
        has_more: false,
        coalesced: false,
        coalesced_records: Vec::new(),
    };
    let sup_before_idem = hub.stats().duplicates_suppressed;
    let outs_12 = hub.on_message(
        DeltaSyncMsg::DeltaBatch {
            from_node: edge_id,
            session_epoch: 1,
            wire_ver: DELTA_WIRE_VER_CURRENT,
            batch_seq: 12,
            framed_batch: batch_12.to_bytes(DELTA_WIRE_VER_CURRENT).unwrap(),
        },
        now_us + 30_000,
    );
    assert!(
        !outs_12
            .iter()
            .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_))),
        "reused 32-byte idempotency_key must be suppressed by bounded dedup set"
    );
    assert_eq!(hub.stats().duplicates_suppressed, sup_before_idem + 1);
}

#[test]
fn two_runtime_nodes_sync_engine_causal_commits_end_to_end_to_converged_lww_state_across_crash() {
    use std::collections::VecDeque;
    use std::time::Duration;
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, PartitionId,
        Promise, QueryCtx,
    };
    use zr_engine::{BoundedObserverTap, CausalCommand, Outcome, WalObserver};
    use zr_runtime::{DeltaSyncBridge, DirStorage, ObserverConfig, Origin, Runtime};

    /// Minimal key-value application emitting raw command bytes as a single
    /// committed fact so `DeltaSyncBridge`'s default `PUT\0` / `DEL\0` parser
    /// projects every committed engine record directly into LWW state.
    struct RawKvApp;

    impl App for RawKvApp {
        type State = BTreeMap<Vec<u8>, Vec<u8>>;
        type Command = Vec<u8>;
        type Fact = Vec<u8>;
        type Reply = Vec<u8>;
        type Rejection = String;
        type Query = ();
        type Answer = Option<Vec<u8>>;

        fn init(&self, _partition: PartitionId) -> Self::State {
            BTreeMap::new()
        }

        fn decide(
            &self,
            _state: &Self::State,
            cmd: &Self::Command,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<Self::Fact>,
        ) -> Result<Self::Reply, Self::Rejection> {
            facts.push(cmd.clone());
            Ok(b"ok".to_vec())
        }

        fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
            if fact.starts_with(b"DEL\0") {
                state.remove(ctx.key);
            } else if let Some(val) = fact.strip_prefix(b"PUT\0") {
                state.insert(ctx.key.to_vec(), val.to_vec());
            } else {
                state.insert(ctx.key.to_vec(), fact.clone());
            }
        }

        fn query(
            &self,
            state: &Self::State,
            _query: &Self::Query,
            ctx: &QueryCtx<'_>,
        ) -> Self::Answer {
            state.get(ctx.key).cloned()
        }

        fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(fact);
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
            Ok(DecodeOutcome::Value(bytes.to_vec()))
        }

        fn encode_reply(&self, reply: &Self::Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(reply);
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
            Ok(DecodeOutcome::Value(bytes.to_vec()))
        }
    }

    let base_us: u64 = 1_710_000_000_000_000;
    let rng = SimRng::new(0x270_E2E);
    let ns = NamespaceId::generate_at(base_us / 1_000, &rng).unwrap();
    let ks = KeyScopeId::generate(&rng).unwrap();
    let node_a_id = NodeId::new(101);
    let node_b_id = NodeId::new(202);
    let caps = PeerWireCaps::new(
        DELTA_WIRE_VER_MIN,
        DELTA_WIRE_VER_CURRENT,
        DELTA_WIRE_VER_CURRENT,
    )
    .unwrap();

    let disk_a = SimDisk::new(0xA11A, SimClock::new(0));
    let disk_b = SimDisk::new(0xB22B, SimClock::new(0));
    disk_a.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk_b.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });

    let tap_a = Arc::new(BoundedObserverTap::new(64));
    let tap_b = Arc::new(BoundedObserverTap::new(64));

    let rt_a = Runtime::builder(RawKvApp)
        .storage(DirStorage::new(disk_a.dir("rt-a")))
        .partitions(1)
        .observer(Arc::clone(&tap_a) as Arc<dyn WalObserver>)
        .start()
        .expect("start rt_a");
    let rt_b = Runtime::builder(RawKvApp)
        .storage(DirStorage::new(disk_b.dir("rt-b")))
        .partitions(1)
        .observer(Arc::clone(&tap_b) as Arc<dyn WalObserver>)
        .start()
        .expect("start rt_b");

    let obs_cfg = ObserverConfig {
        default_namespace: ns,
        ..ObserverConfig::default()
    };
    let mut bridge_a = rt_a
        .delta_sync_bridge(
            Arc::clone(&tap_a),
            obs_cfg.clone(),
            DeltaSyncConfig::new(node_a_id, caps, DeltaScopeFilter::scoped(ns, ks)),
            Some(HlcClock::new(101)),
            Some(disk_a.dir("cursors-a")),
            base_us,
        )
        .expect("open bridge_a");
    let mut bridge_b = rt_b
        .delta_sync_bridge(
            Arc::clone(&tap_b),
            obs_cfg.clone(),
            DeltaSyncConfig::new(node_b_id, caps, DeltaScopeFilter::scoped(ns, ks)),
            Some(HlcClock::new(202)),
            Some(disk_b.dir("cursors-b")),
            base_us,
        )
        .expect("open bridge_b");

    // 1. Commit real causal commands through `rt_a` and `rt_b` while offline:
    //    - `shared-hot`: written at `t + 100` on A (`"from-a-v1"`) and at `t + 500` on B (`"from-b-v2"` -> B wins LWW!)
    //    - `only-a`: written on A (`"alpha"`)
    //    - `only-b`: written on B (`"bravo"`)
    //    - `deleted-by-a`: written on B at `t + 200` (`"temp"`), then tombstoned on A at `t + 900` (`DEL\0` -> A tombstone wins!)
    let mut hlc_a = HlcClock::new(101);
    let mut hlc_b = HlcClock::new(202);

    let commit_on = |rt: &Runtime<RawKvApp>,
                     node: NodeId,
                     seq: u64,
                     ts: HlcTimestamp,
                     key: &[u8],
                     cmd: &[u8]| {
        let mut idem32 = [0u8; 32];
        idem32[..16].copy_from_slice(&node.to_be_bytes());
        idem32[24..32].copy_from_slice(&seq.to_be_bytes());
        let env = CausalEnvelope::new(ns, ts, node, seq, idem32, (seq > 1).then_some(seq - 1));
        let outcome = rt
            .command_causal(
                Origin::key(key),
                Some(IdemKey(
                    u128::from(seq) ^ (u128::from_be_bytes(node.to_be_bytes()) << 64),
                )),
                CausalCommand::new(env, cmd.to_vec()),
                Some(Promise::Durable),
            )
            .wait_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("causal command wait timed out"));
        assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
    };

    commit_on(
        &rt_a,
        node_a_id,
        1,
        hlc_a.tick(base_us + 100),
        b"shared-hot",
        b"PUT\0from-a-v1",
    );
    commit_on(
        &rt_a,
        node_a_id,
        2,
        hlc_a.tick(base_us + 300),
        b"only-a",
        b"PUT\0alpha",
    );
    commit_on(
        &rt_a,
        node_a_id,
        3,
        hlc_a.tick(base_us + 900),
        b"deleted-by-a",
        b"DEL\0",
    );

    commit_on(
        &rt_b,
        node_b_id,
        1,
        hlc_b.tick(base_us + 200),
        b"deleted-by-a",
        b"PUT\0temp",
    );
    commit_on(
        &rt_b,
        node_b_id,
        2,
        hlc_b.tick(base_us + 400),
        b"only-b",
        b"PUT\0bravo",
    );
    commit_on(
        &rt_b,
        node_b_id,
        3,
        hlc_b.tick(base_us + 500),
        b"shared-hot",
        b"PUT\0from-b-v2",
    );

    assert_eq!(
        bridge_a
            .ingest_committed_deltas(64, base_us + 1_000)
            .unwrap(),
        3
    );
    assert_eq!(
        bridge_b
            .ingest_committed_deltas(64, base_us + 1_000)
            .unwrap(),
        3
    );

    // Verify spoofed sender frames are rejected at the authenticated transport boundary.
    let init_a = bridge_a.connect_peer(node_b_id, base_us + 2_000).unwrap();
    assert!(!init_a.is_empty());
    let spoof_err = bridge_b
        .receive_authenticated_frame(NodeId::new(999), &init_a[0].1, base_us + 2_000)
        .unwrap_err();
    assert_eq!(spoof_err.kind(), std::io::ErrorKind::PermissionDenied);

    // 2. Pump authenticated `ZRDS` frames until quiescence (initiator A -> responder B).
    let pump = |ba: &mut DeltaSyncBridge, bb: &mut DeltaSyncBridge, now: u64| {
        let mut q: VecDeque<(NodeId, NodeId, Vec<u8>)> = VecDeque::new();
        for (to, bytes) in ba.connect_peer(node_b_id, now).unwrap() {
            q.push_back((node_a_id, to, bytes));
        }
        let mut steps = 0usize;
        while let Some((from, to, frame)) = q.pop_front() {
            steps += 1;
            assert!(steps < 256, "delta sync frame loop must converge");
            let replies = if to == node_a_id {
                ba.receive_authenticated_frame(from, &frame, now + steps as u64)
                    .unwrap()
            } else {
                bb.receive_authenticated_frame(from, &frame, now + steps as u64)
                    .unwrap()
            };
            for (next_to, bytes) in replies {
                q.push_back((to, next_to, bytes));
            }
        }
    };

    pump(&mut bridge_a, &mut bridge_b, base_us + 3_000);

    // 3. Simulate a restart of `bridge_a` from durable `cursors-a` (`delta_cursors.bin`),
    //    commit one more command on `rt_a` (`seq = 4`), and sync incrementally to `bridge_b`!
    drop(bridge_a);
    let mut bridge_a = rt_a
        .delta_sync_bridge(
            Arc::clone(&tap_a),
            obs_cfg,
            DeltaSyncConfig::new(node_a_id, caps, DeltaScopeFilter::scoped(ns, ks)),
            Some(HlcClock::new(101)),
            Some(disk_a.dir("cursors-a")),
            base_us + 5_000,
        )
        .expect("reopen bridge_a from durable cursors");
    assert_eq!(
        bridge_a
            .session()
            .durable_cursors()
            .get(&node_b_id)
            .map(|c| c.origin_seq),
        Some(3),
        "reopened bridge_a must restore persisted remote cursor for node_b"
    );
    assert_eq!(bridge_a.session().local_origin_seq(), 3);

    commit_on(
        &rt_a,
        node_a_id,
        4,
        hlc_a.tick(base_us + 6_000),
        b"post-restart-a",
        b"PUT\0delta-4",
    );
    // Notice `ObserverCatchUpDriver` in `reopened bridge_a` starts at LSN 0 and
    // catches up records 1..=4 from the WAL while `restore_local_origin_seq(3)`
    // + `node_b`'s durable cursor deduplicate 1..=3 and transmit record 4 cleanly!
    assert!(
        bridge_a
            .ingest_committed_deltas(64, base_us + 6_500)
            .unwrap()
            >= 1
    );
    pump(&mut bridge_a, &mut bridge_b, base_us + 7_000);

    let expected: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::from([
        (b"only-a".to_vec(), b"alpha".to_vec()),
        (b"only-b".to_vec(), b"bravo".to_vec()),
        (b"post-restart-a".to_vec(), b"delta-4".to_vec()),
        (b"shared-hot".to_vec(), b"from-b-v2".to_vec()),
    ]);
    assert_eq!(bridge_a.live_keys_in(ns, ks), expected);
    assert_eq!(bridge_b.live_keys_in(ns, ks), expected);
    assert_eq!(bridge_a.get_lww(ns, ks, b"deleted-by-a"), None);
    assert_eq!(bridge_b.get_lww(ns, ks, b"deleted-by-a"), None);

    rt_a.shutdown();
    rt_b.shutdown();
}
