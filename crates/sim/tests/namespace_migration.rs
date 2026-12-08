//! Deterministic simulation tests for per-[`NamespaceId`] live migration,
//! compaction space reclamation, and cluster-wide `fence_read_only(epoch)`
//! split-brain prevention:
//!
//! 1. **100-Namespace Live Migration:** Cluster A hosts 100 active namespaces
//!    with multi-scope sealed keys (`MultiScopeKeyRing` Layer-1 `SealedRunImage`
//!    and Layer-2 per-record `SaltResolver`), secondary `idx:<prefix>` indexes,
//!    TTL idempotency records (`TtlIdempotencyStore`), and running durable timers
//!    (`DiskTimerWheel`). Migrates 1 active namespace from Cluster A to Cluster B
//!    (`export` -> concurrent live writes & timers -> `freeze_namespace` returning
//!    `MovedOrFrozen` -> final cutover WAL delta -> `import_namespace` ->
//!    `drop_namespace` + compaction space reclamation) while all 99 staying
//!    namespaces continue writing and firing timers uninterrupted, proving:
//!    - 0 lost commits and 0 duplicated commits across all 100 namespaces;
//!    - Every durable timer fires **exactly once** (pre-cutover on Cluster A or
//!      post-cutover on Cluster B, never both, never lost);
//!    - Multi-scope sealed keys decrypt cleanly on Cluster B;
//!    - Source run-file bytes physically drop after `drop_namespace` + compaction.
//! 2. **DR Split-Brain `fence_read_only(epoch)`:** Partitions a Primary Cell,
//!    invokes `fence_read_only(epoch)`, verifies live client writes, namespace
//!    mutations, AND due background durable timer commits are all hard-rejected
//!    with `FencedReadOnly` while reads continue uninterrupted, and verifies
//!    stale lower-epoch fence/unfence attempts are rejected.
//! 3. **Snapshot Integrity, Rollback & Withheld-Drop Compaction:** Verifies
//!    tampered/foreign/truncated snapshots abort atomically without mutating
//!    target state, `unfreeze_namespace` cleanly rolls back aborted migrations,
//!    and `compact_sealed_runs_dropping_namespaces` reclaims dropped-namespace
//!    sealed runs without touching neighboring scopes.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use zero_rs_sim::{ClusterConfig, ClusterWorld, NetFaults};
use zr_base::{Entropy, HlcTimestamp, KeyScopeId, NamespaceId, NodeId, SimRng};
use zr_cluster::{
    FenceEpochError, FencedReadOnly, MovedOrFrozen, NamespaceLifecycleState, WriteFenceRefusal,
};
use zr_core::{Nanos, Refusal, RefusalCode, StateStore, TableId, TableSpec};
use zr_io::{Dir, SimClock, SimDisk};
use zr_runtime::{
    NamespaceMigrationOptions, NamespacePartition, NamespacePartitionConfig,
    PartitionMigrationError, begin_namespace_migration, cutover_namespace_migration,
    wal_delta_from_envelope,
};
use zr_seal::{InMemorySaltStore, MULTI_SCOPE_KEY_LEN, MultiScopeKeyRing, SUB_SALT_LEN};
use zr_state::block::Op;
use zr_state::disk::{DiskStore, DiskStoreConfig, settings_for_tables};
use zr_state::format::{FileId, Parity, Settings, TableSettings};
use zr_state::idem_store::{IDEM_TABLE_ID, TtlIdemConfig, idem_table_spec};
use zr_state::ns_migration::{
    DroppedNamespaces, NamespaceMigrationError, NamespaceSnapshotChunk, WalDeltaEntry, WalDeltaOp,
    compact_dropping_namespaces, compact_sealed_runs_dropping_namespaces, encode_ns_internal_key,
    import_namespace_snapshot,
};
use zr_state::run::{Found, Image, Run, RunBuilder, RunSpec};
use zr_state::sealed_block::{BlockScope, SealedCompactionOptions, SealedRun, SealedRunImage};
use zr_state::timer_wheel::{
    TIMER_TABLE_ID, TimerBudgetConfig, TimerRecord, TimerWheelConfig, timer_table_spec,
};
use zr_wal::CausalEnvelope;

const DATA_TABLE: TableId = TableId(1);
const INDEX_TABLE: TableId = TableId(2);
const GB: u64 = 1_000_000_000;
const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 30_000 * MS;

fn partition_tables() -> Vec<TableSpec> {
    vec![
        TableSpec::records(DATA_TABLE, "data").filter_bits(10),
        TableSpec::records(INDEX_TABLE, "index").filter_bits(10),
        timer_table_spec(TIMER_TABLE_ID),
        idem_table_spec(IDEM_TABLE_ID),
    ]
}

fn sim_disk_config(tables: &[TableSpec], table_bytes: u64, snapshot_every: u64) -> DiskStoreConfig {
    let settings = settings_for_tables(
        tables,
        Settings {
            block_size: 4096,
            table_bytes,
            snapshot_every,
            tier_ratio: 4,
            piece_bytes: 64 * 4096,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    DiskStoreConfig {
        settings,
        stated_device_rate: Some(2 * GB),
        block_cache_bytes: Some(8 << 20),
        cache_account_bytes: 8 << 20,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn sealed_run_settings() -> Settings {
    Settings {
        block_size: 4096,
        tables: vec![TableSettings::records(DATA_TABLE.0)],
        ..Settings::default()
    }
}

fn drain_disk_steps(store: &mut DiskStore) {
    let mut guard = 0usize;
    while store.step().expect("disk store step succeeds") {
        guard += 1;
        assert!(guard < 10_000, "unexpected infinite disk store step loop");
    }
}

fn dir_bytes_with_suffix(dir: &dyn Dir, suffix: &str) -> u64 {
    let mut total = 0u64;
    for name in dir.list().expect("list dir") {
        if name.ends_with(suffix) {
            let file = dir.open(&name).expect("open file");
            total += file.len().expect("file len");
        }
    }
    total
}

fn deterministic_idem_key(tag: u64, ns_idx: u64, seq: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&tag.to_be_bytes());
    out[8..16].copy_from_slice(&ns_idx.to_be_bytes());
    out[16..24].copy_from_slice(&seq.to_be_bytes());
    out[24..32].copy_from_slice(&(tag ^ ns_idx.wrapping_mul(31) ^ seq).to_be_bytes());
    out
}

fn open_disk_partition(
    disk: &SimDisk,
    clock: &SimClock,
    part_dir: &str,
    dev_dir: &str,
    initial_epoch: u64,
    hlc_node_id: u64,
    idem_ram_cap: usize,
) -> NamespacePartition<DiskStore> {
    let tables = partition_tables();
    let cfg = sim_disk_config(&tables, 128 * 1024, 500);
    let store = DiskStore::open(
        disk.dir(part_dir),
        disk.dir(dev_dir),
        &tables,
        cfg,
        Arc::new(clock.clone()),
        0,
    )
    .expect("open DiskStore");

    NamespacePartition::new(
        NamespacePartitionConfig {
            data_table: DATA_TABLE,
            index_table: INDEX_TABLE,
            timer_wheel: TimerWheelConfig {
                table: TIMER_TABLE_ID,
                prefetch_window_ms: 60_000,
                max_prefetch_entries: 4_096,
            },
            idem: TtlIdemConfig {
                table: IDEM_TABLE_ID,
                ram_capacity: idem_ram_cap,
                ttl_ms: 300_000,
                bloom_partitions: 4,
                bloom_slice_counters: 2_048,
            },
            initial_epoch,
            hlc_node_id,
        },
        store,
    )
}

#[test]
fn live_migration_100_namespaces_zero_loss_exact_once_timers_and_reclaim() {
    const NUM_NAMESPACES: usize = 100;
    const MIG_IDX: usize = 42;
    const SCOPES_PER_NS: usize = 2;

    let master_rng = SimRng::new(0x0003_1158_0100);
    let key_rng = master_rng.fork();
    let salt_rng = master_rng.fork();
    let ring_a_rng = master_rng.fork();
    let ring_b_rng = master_rng.fork();

    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk_a = SimDisk::new(0x000A_11CE_0001, clock.clone());
    let disk_b = SimDisk::new(0x000B_0B00_0002, clock.clone());
    let sealed_dir_a = disk_a.dir("sealed-a");
    let sealed_dir_b = disk_b.dir("sealed-b");

    let mut cluster_a = open_disk_partition(&disk_a, &clock, "part-a", "dev-a", 1, 1, 64);
    let mut cluster_b = open_disk_partition(&disk_b, &clock, "part-b", "dev-b", 1, 2, 64);

    let mut ring_a = MultiScopeKeyRing::with_entropy(ring_a_rng);
    let mut ring_b = MultiScopeKeyRing::with_entropy(ring_b_rng);
    let mut salts_a = InMemorySaltStore::new();
    let mut salts_b = InMemorySaltStore::new();
    let seal_settings = sealed_run_settings();

    let namespaces: Vec<NamespaceId> = (0..NUM_NAMESPACES)
        .map(|i| NamespaceId::new(10_000 + i as u128))
        .collect();
    let scopes: [KeyScopeId; SCOPES_PER_NS] = [KeyScopeId::new(101), KeyScopeId::new(202)];
    let ns_mig = namespaces[MIG_IDX];

    // Provision 200 multi-scope keys on Cluster A (100 namespaces x 2 scopes).
    // Cluster B receives ONLY the migrated namespace's keys, proving Cluster B
    // can decrypt all migrated key scopes cleanly while having zero keys for
    // the 99 staying namespaces.
    for (i, &ns) in namespaces.iter().enumerate() {
        for &sc in &scopes {
            let key_bytes = key_rng
                .array::<MULTI_SCOPE_KEY_LEN>()
                .expect("draw scope key");
            ring_a
                .insert_aes256_key(ns, sc, 1, &key_bytes)
                .expect("insert key on cluster A");
            if i == MIG_IDX {
                ring_b
                    .insert_aes256_key(ns, sc, 1, &key_bytes)
                    .expect("insert migrated ns key on cluster B");
            }
        }
    }

    // Ground truth across all 100 namespaces.
    type ExpectedKey = (NamespaceId, KeyScopeId, Vec<u8>);
    let mut expected_data: BTreeMap<ExpectedKey, (u64, Vec<u8>)> = BTreeMap::new();
    let mut expected_indexes: BTreeMap<(NamespaceId, Vec<u8>), Vec<u8>> = BTreeMap::new();
    let mut expected_idems: BTreeMap<(NamespaceId, [u8; 32]), Vec<u8>> = BTreeMap::new();
    let mut timer_fire_counts: BTreeMap<u64, u32> = BTreeMap::new();
    let mut timer_owner: BTreeMap<u64, NamespaceId> = BTreeMap::new();
    let mut next_record_id = 1_000u64;
    let mut next_timer_id = 1u64;

    let mut now_ms = 10_000u64;

    // -----------------------------------------------------------------------
    // Phase 0: Seed all 100 namespaces on Cluster A with multi-scope sealed
    // runs (Layer 1 + Layer 2), secondary indexes, idempotency records, and
    // durable timers.
    // -----------------------------------------------------------------------
    for (ns_idx, &ns) in namespaces.iter().enumerate() {
        // 2 key scopes per namespace, each sealed into its own Layer-1 SealedRunImage
        // on Cluster A's SimDisk containing Layer-2 per-record sealed values.
        for (s_idx, &sc) in scopes.iter().enumerate() {
            let file_id = FileId::new(1, 0, (ns_idx * SCOPES_PER_NS + s_idx) as u32)
                .expect("allocate FileId");
            let spec = RunSpec {
                id: file_id,
                level: 0,
                last_level: false,
                last: true,
                first_position: 1,
                last_position: 10,
                inputs: Vec::new(),
            };
            let mut builder = RunBuilder::with_capacity(spec, &seal_settings, 16 * 1024);

            // Give the migrated namespace extra keys so its sealed runs occupy
            // substantial space for measurable compaction reclamation.
            let keys_per_scope = if ns_idx == MIG_IDX { 24 } else { 2 };
            let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(keys_per_scope);
            for k_idx in 0..keys_per_scope {
                let user_key = format!("rec-{k_idx:04}").into_bytes();
                let ikey = encode_ns_internal_key(DATA_TABLE, ns, sc, &user_key);
                let record_id = next_record_id;
                next_record_id += 1;

                let salt = salt_rng.array::<SUB_SALT_LEN>().expect("draw salt");
                salts_a.insert(ns, sc, record_id, salt);
                if ns_idx == MIG_IDX {
                    salts_b.insert(ns, sc, record_id, salt);
                }

                let plain =
                    format!("ns{ns_idx:03}-sc{s_idx}-rec{k_idx:04}-payload-init").into_bytes();
                let sealed_val = ring_a
                    .seal_record(ns, sc, record_id, &user_key, &plain, &salts_a)
                    .expect("seal Layer-2 record");
                rows.push((ikey, sealed_val));
                expected_data.insert((ns, sc, user_key), (record_id, plain));
            }
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            for (ikey, val) in &rows {
                builder.add(Op::Put, ikey, val).expect("add sealed entry");
            }

            let img = builder
                .finish_sealed(BlockScope::new(ns, sc), &ring_a)
                .expect("finish Layer-1 sealed run");
            let file_name = format!("ns_{ns_idx:03}_sc_{s_idx}.srun");
            img.write_to_dir(&*sealed_dir_a, &file_name)
                .expect("write sealed run to Cluster A disk");
            cluster_a
                .register_sealed_run(file_name, img)
                .expect("register sealed run");
        }

        // Secondary `idx:<ns><suffix>` entries.
        let idx_suffix = format!("owner:ns{ns_idx:03}").into_bytes();
        let idx_val = format!("primary-acct-{ns_idx:03}").into_bytes();
        let idx_idem = deterministic_idem_key(1, ns_idx as u64, 0);
        let idx_reply = format!("idx-ok-{ns_idx:03}").into_bytes();
        let out = cluster_a
            .put_index(
                ns,
                &idx_suffix,
                &idx_val,
                Some(idx_idem),
                &idx_reply,
                now_ms,
            )
            .expect("put initial index");
        assert!(!out.duplicate);
        expected_indexes.insert((ns, idx_suffix), idx_val);
        expected_idems.insert((ns, idx_idem), idx_reply);

        // Live data entry with idempotency key (exercising RAM + spillover across 100 ns).
        let live_key = b"live-init".to_vec();
        let live_rid = next_record_id;
        next_record_id += 1;
        let salt = salt_rng.array::<SUB_SALT_LEN>().expect("draw live salt");
        salts_a.insert(ns, scopes[0], live_rid, salt);
        if ns_idx == MIG_IDX {
            salts_b.insert(ns, scopes[0], live_rid, salt);
        }
        let live_plain = format!("live-ns{ns_idx:03}-v1").into_bytes();
        let live_sealed = ring_a
            .seal_record(ns, scopes[0], live_rid, &live_key, &live_plain, &salts_a)
            .expect("seal live record");
        let data_idem = deterministic_idem_key(2, ns_idx as u64, 0);
        let data_reply = format!("data-ok-{ns_idx:03}").into_bytes();
        let out = cluster_a
            .put_data(
                ns,
                scopes[0],
                &live_key,
                &live_sealed,
                Some(data_idem),
                &data_reply,
                now_ms,
            )
            .expect("put initial live data");
        assert!(!out.duplicate);
        expected_data.insert((ns, scopes[0], live_key), (live_rid, live_plain));
        expected_idems.insert((ns, data_idem), data_reply);

        // Schedule durable timers for each namespace.
        if ns_idx == MIG_IDX {
            // Migrating namespace gets timers across ALL 4 migration phases:
            //   - t_pre_snap (fires BEFORE bulk snapshot export)
            //   - t_mid_online (fires BETWEEN bulk snapshot and freeze -> WAL delta CancelTimer!)
            //   - t_mid_freeze (becomes due DURING freeze -> skipped on A, fires ONCE on B!)
            //   - t_post_cutover_1 & t_post_cutover_2 (due AFTER cutover -> fire ONCE on B!)
            for fire_at in [
                now_ms + 50,
                now_ms + 150,
                now_ms + 250,
                now_ms + 400,
                now_ms + 600,
            ] {
                let tid = next_timer_id;
                next_timer_id += 1;
                cluster_a
                    .schedule_timer(
                        TimerRecord::new(
                            fire_at,
                            tid,
                            ns,
                            format!("mig-timer-{tid}").into_bytes(),
                            format!("payload-{tid}").into_bytes(),
                        ),
                        now_ms,
                    )
                    .expect("schedule migrating timer");
                timer_fire_counts.insert(tid, 0);
                timer_owner.insert(tid, ns);
            }
        } else {
            // Staying namespaces get timers due during the freeze window AND after migration.
            let tid = next_timer_id;
            next_timer_id += 1;
            let fire_at = if ns_idx % 2 == 0 {
                now_ms + 240 // fires DURING ns_mig freeze window!
            } else {
                now_ms + 500 // fires after migration completes
            };
            cluster_a
                .schedule_timer(
                    TimerRecord::new(
                        fire_at,
                        tid,
                        ns,
                        format!("stay-timer-{ns_idx}").into_bytes(),
                        format!("stay-payload-{tid}").into_bytes(),
                    ),
                    now_ms,
                )
                .expect("schedule staying timer");
            timer_fire_counts.insert(tid, 0);
            timer_owner.insert(tid, ns);
        }
    }

    // Flush Cluster A's DiskStore so baseline runs sit on SimDisk.
    cluster_a.store_mut().freeze_boundary(true, Vec::new());
    drain_disk_steps(cluster_a.store_mut());

    // Fire the pre-snapshot timer for ns_mig on Cluster A (now_ms = 10_060).
    now_ms = 10_060;
    let pre_drain = cluster_a
        .tick_timers(
            now_ms,
            || 0,
            TimerBudgetConfig::default(),
            |rec| {
                *timer_fire_counts.get_mut(&rec.timer_id).unwrap() += 1;
            },
        )
        .expect("tick pre-snapshot timers");
    assert_eq!(pre_drain.fired, 1, "exactly 1 pre-snapshot timer must fire");

    // Measure Cluster A sealed run bytes on SimDisk before migration.
    let source_srun_bytes_before = dir_bytes_with_suffix(&*sealed_dir_a, ".srun");
    assert!(source_srun_bytes_before > 0);

    // -----------------------------------------------------------------------
    // Phase 1: Online bulk snapshot export of ns_mig while ALL 100 namespaces
    // remain Active!
    // -----------------------------------------------------------------------
    let snapshot = begin_namespace_migration(&mut cluster_a, ns_mig, now_ms, Some(&ring_a))
        .expect("begin online migration export");
    assert_eq!(snapshot.header.namespace_id, ns_mig);
    assert_eq!(snapshot.header.key_scopes, vec![scopes[0], scopes[1]]);
    // 24 keys per scope (48) + 1 live-init key = 49 records.
    assert_eq!(snapshot.header.record_count, 49);
    assert_eq!(snapshot.header.index_count, 1);
    // 5 scheduled - 1 fired pre-snapshot = 4 live timers in snapshot.
    assert_eq!(snapshot.header.timer_count, 4);
    assert_eq!(snapshot.header.idem_count, 2);

    // Verify ZERO cross-namespace leakage inside the snapshot chunk stream.
    for chunk in &snapshot.chunks {
        match chunk {
            NamespaceSnapshotChunk::KeyScopeData { namespace_id, .. }
            | NamespaceSnapshotChunk::SecondaryIndexEntry { namespace_id, .. } => {
                assert_eq!(*namespace_id, ns_mig);
            }
            NamespaceSnapshotChunk::DurableTimer { record } => {
                assert_eq!(record.namespace_id, ns_mig);
            }
            NamespaceSnapshotChunk::IdempotencyEntry { record } => {
                assert_eq!(record.namespace_id, ns_mig);
            }
            NamespaceSnapshotChunk::Trailer { .. } => {}
        }
    }

    // -----------------------------------------------------------------------
    // Phase 2: Concurrent live writes & timers during online snapshot window
    // on BOTH ns_mig AND all 99 staying namespaces!
    // -----------------------------------------------------------------------
    now_ms = 10_160;
    // 2a. All 99 staying namespaces continue writing uninterrupted.
    for (ns_idx, &ns) in namespaces.iter().enumerate() {
        if ns_idx == MIG_IDX {
            continue;
        }
        let k = b"online-phase-key".to_vec();
        let rid = next_record_id;
        next_record_id += 1;
        let salt = salt_rng.array::<SUB_SALT_LEN>().expect("draw salt");
        salts_a.insert(ns, scopes[1], rid, salt);
        let plain = format!("stay-online-{ns_idx:03}").into_bytes();
        let sealed = ring_a
            .seal_record(ns, scopes[1], rid, &k, &plain, &salts_a)
            .expect("seal staying online write");
        let idem_k = deterministic_idem_key(3, ns_idx as u64, 1);
        let rep = format!("stay-online-rep-{ns_idx:03}").into_bytes();
        let out = cluster_a
            .put_data(ns, scopes[1], &k, &sealed, Some(idem_k), &rep, now_ms)
            .expect("staying namespace online write");
        assert!(!out.duplicate);
        expected_data.insert((ns, scopes[1], k), (rid, plain));
        expected_idems.insert((ns, idem_k), rep);
    }

    // 2b. ns_mig ALSO receives live writes, a secondary index update, a newly
    //     scheduled timer, AND its mid-online timer fires on Cluster A!
    let mig_delta_key = b"delta-write-after-snap".to_vec();
    let mig_delta_rid = next_record_id;
    next_record_id += 1;
    let delta_salt = salt_rng.array::<SUB_SALT_LEN>().expect("draw delta salt");
    salts_a.insert(ns_mig, scopes[1], mig_delta_rid, delta_salt);
    salts_b.insert(ns_mig, scopes[1], mig_delta_rid, delta_salt);
    let mig_delta_plain = b"migrating-delta-secret-value".to_vec();
    let mig_delta_sealed = ring_a
        .seal_record(
            ns_mig,
            scopes[1],
            mig_delta_rid,
            &mig_delta_key,
            &mig_delta_plain,
            &salts_a,
        )
        .expect("seal mig delta record");
    let mig_delta_idem = deterministic_idem_key(4, MIG_IDX as u64, 1);
    let mig_delta_rep = b"mig-delta-ok".to_vec();
    let delta_out = cluster_a
        .put_data(
            ns_mig,
            scopes[1],
            &mig_delta_key,
            &mig_delta_sealed,
            Some(mig_delta_idem),
            &mig_delta_rep,
            now_ms,
        )
        .expect("put mig delta data");
    assert!(!delta_out.duplicate);
    expected_data.insert(
        (ns_mig, scopes[1], mig_delta_key.clone()),
        (mig_delta_rid, mig_delta_plain.clone()),
    );
    expected_idems.insert((ns_mig, mig_delta_idem), mig_delta_rep.clone());

    let mig_delta_idx_suffix = b"email:delta@example.test".to_vec();
    let mig_delta_idx_val = b"delta-write-after-snap".to_vec();
    cluster_a
        .put_index(
            ns_mig,
            &mig_delta_idx_suffix,
            &mig_delta_idx_val,
            None,
            b"",
            now_ms,
        )
        .expect("put mig delta index");
    expected_indexes.insert((ns_mig, mig_delta_idx_suffix), mig_delta_idx_val);

    // Schedule one more timer for ns_mig during the online delta window.
    let delta_tid = next_timer_id;
    cluster_a
        .schedule_timer(
            TimerRecord::new(
                now_ms + 300,
                delta_tid,
                ns_mig,
                b"mig-delta-timer".to_vec(),
                b"delta-timer-payload".to_vec(),
            ),
            now_ms,
        )
        .expect("schedule delta timer");
    timer_fire_counts.insert(delta_tid, 0);
    timer_owner.insert(delta_tid, ns_mig);

    // Tick timers at now_ms = 10_160: ns_mig's mid-online timer (due at 10_150)
    // fires ONCE on Cluster A and emits CancelTimer in the final WAL delta!
    let mid_online_drain = cluster_a
        .tick_timers(
            now_ms,
            || 0,
            TimerBudgetConfig::default(),
            |rec| {
                *timer_fire_counts.get_mut(&rec.timer_id).unwrap() += 1;
            },
        )
        .expect("tick mid-online timers");
    assert_eq!(mid_online_drain.fired, 1);

    // -----------------------------------------------------------------------
    // Phase 3: Freeze ns_mig (~100ms cutover window) returning MovedOrFrozen
    // while ALL 99 staying namespaces keep writing & firing timers nonstop!
    // -----------------------------------------------------------------------
    now_ms = 10_260;
    let target_hint = "cluster-b:7070".to_string();
    let freeze_lsn = cluster_a
        .freeze_namespace(ns_mig, Some(target_hint.clone()))
        .expect("freeze migrating namespace");
    assert_eq!(
        cluster_a.fence().namespace_state(ns_mig),
        NamespaceLifecycleState::Frozen {
            freeze_lsn,
            target_hint: Some(target_hint.clone()),
        }
    );

    // Every write path for ns_mig on Cluster A MUST return MovedOrFrozen.
    let frozen_err = cluster_a
        .put_data(
            ns_mig,
            scopes[0],
            b"blocked-during-freeze",
            b"nope",
            None,
            b"",
            now_ms,
        )
        .unwrap_err();
    match &frozen_err {
        PartitionMigrationError::Fence(WriteFenceRefusal::Namespace(MovedOrFrozen {
            namespace_id,
            freeze_lsn: got_lsn,
            target_hint: got_hint,
        })) => {
            assert_eq!(*namespace_id, ns_mig);
            assert_eq!(*got_lsn, freeze_lsn);
            assert_eq!(got_hint.as_deref(), Some("cluster-b:7070"));
        }
        other => panic!("expected MovedOrFrozen refusal, got {other:?}"),
    }
    let refusal: Refusal = frozen_err
        .to_refusal()
        .expect("MovedOrFrozen converts into zr_core::Refusal");
    assert_eq!(refusal.code, RefusalCode::Moved);
    assert_eq!(
        refusal.route.as_deref().and_then(|r| r.address.as_deref()),
        Some("cluster-b:7070")
    );

    assert!(matches!(
        cluster_a.put_index(ns_mig, b"blocked-idx", b"v", None, b"", now_ms),
        Err(PartitionMigrationError::Fence(
            WriteFenceRefusal::Namespace(MovedOrFrozen { .. })
        ))
    ));
    assert!(matches!(
        cluster_a.schedule_timer(
            TimerRecord::new(now_ms + 10, 999_999, ns_mig, b"k".to_vec(), b"p".to_vec()),
            now_ms,
        ),
        Err(PartitionMigrationError::Fence(
            WriteFenceRefusal::Namespace(MovedOrFrozen { .. })
        ))
    ));

    // Reads on ns_mig still succeed while frozen.
    assert!(
        cluster_a
            .get_data(ns_mig, scopes[1], &mig_delta_key)
            .expect("read while frozen")
            .is_some()
    );

    // Meanwhile, ALL 99 staying namespaces write uninterrupted during the freeze!
    for (ns_idx, &ns) in namespaces.iter().enumerate() {
        if ns_idx == MIG_IDX {
            continue;
        }
        let k = b"during-freeze-key".to_vec();
        let rid = next_record_id;
        next_record_id += 1;
        let salt = salt_rng.array::<SUB_SALT_LEN>().expect("draw salt");
        salts_a.insert(ns, scopes[0], rid, salt);
        let plain = format!("stay-freeze-{ns_idx:03}").into_bytes();
        let sealed = ring_a
            .seal_record(ns, scopes[0], rid, &k, &plain, &salts_a)
            .expect("seal staying write during freeze");
        let out = cluster_a
            .put_data(ns, scopes[0], &k, &sealed, None, b"", now_ms)
            .expect("staying namespace MUST remain completely unblocked during ns_mig freeze");
        assert!(!out.duplicate);
        expected_data.insert((ns, scopes[0], k), (rid, plain));
    }

    // Tick timers at now_ms = 10_260 (DURING freeze!):
    // - Even-indexed staying namespaces' timers (due at 10_240) MUST fire on Cluster A.
    // - ns_mig's mid-freeze timer (due at 10_250) MUST be skipped on Cluster A!
    let mut fired_during_freeze_for_mig = 0usize;
    let mut fired_during_freeze_for_stay = 0usize;
    let freeze_drain = cluster_a
        .tick_timers(
            now_ms,
            || 0,
            TimerBudgetConfig::default(),
            |rec| {
                *timer_fire_counts.get_mut(&rec.timer_id).unwrap() += 1;
                if rec.namespace_id == ns_mig {
                    fired_during_freeze_for_mig += 1;
                } else {
                    fired_during_freeze_for_stay += 1;
                }
            },
        )
        .expect("tick timers during freeze");
    assert_eq!(
        fired_during_freeze_for_mig, 0,
        "frozen namespace timers MUST NOT fire on source during cutover freeze"
    );
    assert!(
        fired_during_freeze_for_stay >= 49,
        "active staying namespaces' due timers MUST continue firing during freeze"
    );
    assert_eq!(freeze_drain.fired, fired_during_freeze_for_stay);

    // -----------------------------------------------------------------------
    // Phase 4: Final WAL delta cutover + import onto Cluster B + drop &
    // compaction reclamation on Cluster A!
    // -----------------------------------------------------------------------
    // Inject an overlapping stale-LSN entry (lsn <= cutover_lsn) AND a duplicate
    // idempotency entry constructed from a Wave-1 CausalEnvelope to verify
    // idempotent replay skips both without corrupting or duplicating commits!
    let dup_env = CausalEnvelope::new(
        ns_mig,
        HlcTimestamp::new(now_ms * 1_000, 1, 1),
        NodeId::new(1),
        1,
        deterministic_idem_key(2, MIG_IDX as u64, 0), // already in snapshot!
        Some(snapshot.header.cutover_lsn),
    );
    let extra_delta = vec![
        WalDeltaEntry {
            lsn: snapshot.header.cutover_lsn, // <= cutover_lsn -> skipped!
            namespace_id: ns_mig,
            hlc_ts: HlcTimestamp::new(now_ms * 1_000, 0, 1),
            idempotency_key: None,
            reply: Vec::new(),
            idem_ttl_ms: None,
            op: WalDeltaOp::PutData {
                table: DATA_TABLE,
                key_scope: scopes[0],
                key: b"live-init".to_vec(),
                value: b"STALE-OVERWRITE-MUST-BE-SKIPPED".to_vec(),
            },
        },
        wal_delta_from_envelope(
            freeze_lsn + 1,
            &dup_env,
            b"dup-replay".to_vec(),
            None,
            WalDeltaOp::PutData {
                table: DATA_TABLE,
                key_scope: scopes[0],
                key: b"live-init".to_vec(),
                value: b"DUP-IDEM-OVERWRITE-MUST-BE-SKIPPED".to_vec(),
            },
        ),
    ];

    let cutover_opts = NamespaceMigrationOptions {
        target_hint: Some(target_hint.clone()),
        now_ms,
        source_sealer: Some(&ring_a),
        source_dir: Some(&*sealed_dir_a),
        target_sealer: Some(&ring_b),
        target_seal_settings: Some(&seal_settings),
        target_dir: Some(&*sealed_dir_b),
        target_run_boundary: 1,
    };

    let migration_report = cutover_namespace_migration(
        &mut cluster_a,
        &mut cluster_b,
        ns_mig,
        &snapshot,
        &extra_delta,
        &cutover_opts,
    )
    .expect("complete live migration cutover");

    assert_eq!(migration_report.namespace_id, ns_mig);
    assert_eq!(migration_report.import_report.records_loaded, 49);
    assert_eq!(migration_report.import_report.indexes_loaded, 1);
    assert_eq!(migration_report.import_report.timers_loaded, 4);
    assert_eq!(migration_report.import_report.idem_loaded, 2);
    assert_eq!(migration_report.import_report.delta_skipped_lsn, 1);
    assert_eq!(migration_report.import_report.delta_skipped_idempotent, 1);
    // Genuine delta entries: PutData + PutIndex + ScheduleTimer + CancelTimer (mid-online fire) = 4.
    assert_eq!(migration_report.import_report.delta_applied, 4);
    assert_eq!(migration_report.reclaim_report.runs_removed, SCOPES_PER_NS);
    assert_eq!(
        migration_report.reclaim_report.runs_kept,
        (NUM_NAMESPACES - 1) * SCOPES_PER_NS
    );
    assert!(migration_report.reclaim_report.bytes_reclaimed > 0);
    assert_eq!(migration_report.target_sealed_runs.len(), SCOPES_PER_NS);

    // -----------------------------------------------------------------------
    // Phase 5: Verify Cluster B decrypts ALL multi-scope sealed keys cleanly
    // (both Layer-1 SealedRunImage and Layer-2 per-record ciphertexts), has
    // exact indexes & idempotency dedup, and fires remaining timers ONCE!
    // -----------------------------------------------------------------------
    // 5a. Reload Layer-1 SealedRunImages from Cluster B's SimDisk and verify
    //     every migrated key decrypts via Cluster B's MultiScopeKeyRing!
    assert_eq!(cluster_b.sealed_runs().len(), SCOPES_PER_NS);
    let mut verified_on_b_sealed = 0usize;
    for (run_name, _) in cluster_b.sealed_runs() {
        let disk_img = SealedRunImage::read_from_dir(&*sealed_dir_b, run_name)
            .expect("read migrated sealed run from Cluster B disk");
        assert_eq!(disk_img.scope.namespace_id, ns_mig);
        let opened = SealedRun::open(&disk_img, &ring_b)
            .expect("open Layer-1 sealed run with Cluster B key ring");

        for ((ns, sc, user_key), (record_id, expected_plain)) in &expected_data {
            if *ns != ns_mig || *sc != disk_img.scope.key_scope {
                continue;
            }
            let ikey = encode_ns_internal_key(DATA_TABLE, *ns, *sc, user_key);
            let Found::Entry { op: Op::Put, value } = opened
                .get(None, &ikey)
                .expect("lookup in Cluster B sealed run")
            else {
                panic!("missing migrated key {user_key:?} in Cluster B sealed run");
            };
            let plain = ring_b
                .open_record(Some(*record_id), user_key, &value, &salts_b)
                .expect("decrypt Layer-2 record on Cluster B");
            assert_eq!(&plain, expected_plain);
            verified_on_b_sealed += 1;
        }
    }
    let expected_mig_data_count = expected_data
        .keys()
        .filter(|(ns, _, _)| *ns == ns_mig)
        .count();
    assert_eq!(verified_on_b_sealed, expected_mig_data_count);

    // 5b. Verify Cluster B live store reads, secondary indexes, and idempotency
    //     dedup (retrying writes originally committed on Cluster A MUST return
    //     duplicate = true with the cached reply and zero double-writes!).
    for ((ns, suffix), want_val) in &expected_indexes {
        if *ns == ns_mig {
            let rows = cluster_b
                .scan_index(ns_mig, suffix)
                .expect("scan migrated index on Cluster B");
            assert_eq!(rows.len(), 1);
            assert_eq!(&rows[0].1, want_val);
        }
    }
    for ((ns, idem_k), want_reply) in &expected_idems {
        if *ns == ns_mig {
            let retry = cluster_b
                .put_data(
                    ns_mig,
                    scopes[0],
                    b"must-not-execute",
                    b"dup",
                    Some(*idem_k),
                    b"wrong-reply",
                    now_ms + 10,
                )
                .expect("idempotent retry on Cluster B");
            assert!(
                retry.duplicate,
                "migrated idempotency key must suppress duplicate commit on Cluster B"
            );
            assert_eq!(&retry.reply, want_reply);
            assert!(
                cluster_b
                    .get_data(ns_mig, scopes[0], b"must-not-execute")
                    .expect("verify suppressed key absent")
                    .is_none()
            );
        }
    }

    // 5c. Post-cutover writes succeed on Cluster B for ns_mig.
    now_ms = 10_300;
    let post_key = b"post-cutover-write".to_vec();
    let post_rid = next_record_id;
    let post_salt = salt_rng.array::<SUB_SALT_LEN>().expect("draw post salt");
    salts_b.insert(ns_mig, scopes[0], post_rid, post_salt);
    let post_plain = b"served-live-on-cluster-b".to_vec();
    let post_sealed = ring_b
        .seal_record(
            ns_mig,
            scopes[0],
            post_rid,
            &post_key,
            &post_plain,
            &salts_b,
        )
        .expect("seal post-cutover record on Cluster B");
    let post_out = cluster_b
        .put_data(
            ns_mig,
            scopes[0],
            &post_key,
            &post_sealed,
            None,
            b"",
            now_ms,
        )
        .expect("post-cutover write on Cluster B");
    assert!(!post_out.duplicate);
    let read_back = cluster_b
        .get_data(ns_mig, scopes[0], &post_key)
        .expect("read post-cutover write")
        .expect("post-cutover value present");
    assert_eq!(
        ring_b
            .open_record(Some(post_rid), &post_key, &read_back, &salts_b)
            .expect("decrypt post-cutover write"),
        post_plain
    );

    // 5d. Advance time past ALL remaining timers on BOTH Cluster A (99 staying
    //     namespaces) and Cluster B (migrated namespace), verifying EXACTLY-ONCE
    //     delivery for every single timer across both clusters!
    now_ms = 11_000;
    let drain_b = cluster_b
        .tick_timers(
            now_ms,
            || 0,
            TimerBudgetConfig::default(),
            |rec| {
                assert_eq!(rec.namespace_id, ns_mig);
                *timer_fire_counts.get_mut(&rec.timer_id).unwrap() += 1;
            },
        )
        .expect("drain migrated timers on Cluster B");
    // Of 6 total ns_mig timers: 1 fired pre-snap on A, 1 fired mid-online on A,
    // remaining 4 (1 mid-freeze + 2 post-cutover + 1 delta-scheduled) MUST fire ONCE on B!
    assert_eq!(drain_b.fired, 4);

    let _ = cluster_a
        .tick_timers(
            now_ms,
            || 0,
            TimerBudgetConfig::default(),
            |rec| {
                assert_ne!(
                    rec.namespace_id, ns_mig,
                    "dropped namespace must NEVER fire timers on Cluster A"
                );
                *timer_fire_counts.get_mut(&rec.timer_id).unwrap() += 1;
            },
        )
        .expect("drain remaining staying timers on Cluster A");

    for (&tid, &count) in &timer_fire_counts {
        let owner = timer_owner[&tid];
        assert_eq!(
            count, 1,
            "timer {tid} (owner {owner}) fired {count} times; expected EXACTLY ONCE"
        );
    }

    // -----------------------------------------------------------------------
    // Phase 6: Verify source run-file space reclamation AND intact state for
    // ALL 99 staying namespaces on Cluster A!
    // -----------------------------------------------------------------------
    let source_srun_bytes_after = dir_bytes_with_suffix(&*sealed_dir_a, ".srun");
    assert!(
        source_srun_bytes_after < source_srun_bytes_before,
        "source sealed run bytes must drop after drop_namespace + compaction: before={source_srun_bytes_before}, after={source_srun_bytes_after}"
    );
    assert_eq!(
        source_srun_bytes_before - source_srun_bytes_after,
        migration_report.reclaim_report.bytes_reclaimed
    );

    // Flush Cluster A's DiskStore drop tombstones and run background compaction.
    cluster_a.store_mut().freeze_boundary(true, Vec::new());
    drain_disk_steps(cluster_a.store_mut());

    // Also prove shared-run compaction (`compact_dropping_namespaces`) drops
    // `ns_mig` entries and physically shrinks shared run-file bytes while
    // retaining all 99 staying namespaces.
    let shared_spec = RunSpec {
        id: FileId::new(9, 0, 0).expect("shared FileId"),
        level: 0,
        last_level: false,
        last: true,
        first_position: 1,
        last_position: 500,
        inputs: Vec::new(),
    };
    let mut shared_builder = RunBuilder::with_capacity(shared_spec, &seal_settings, 128 * 1024);
    let mut shared_rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for k in 0..80u32 {
        shared_rows.push((
            encode_ns_internal_key(
                DATA_TABLE,
                ns_mig,
                scopes[0],
                format!("bulk-{k:04}").as_bytes(),
            ),
            vec![0x55u8; 512],
        ));
    }
    for (ns_idx, &ns) in namespaces.iter().enumerate() {
        if ns_idx == MIG_IDX {
            continue;
        }
        shared_rows.push((
            encode_ns_internal_key(DATA_TABLE, ns, scopes[0], b"stay"),
            format!("keep-{ns_idx:03}").into_bytes(),
        ));
    }
    shared_rows.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in &shared_rows {
        shared_builder.add(Op::Put, k, v).expect("add shared row");
    }
    let shared_built = shared_builder.finish().expect("finish shared run");
    let shared_img = Image {
        bytes: &shared_built.image,
        block_size: seal_settings.block_size as usize,
    };
    let shared_run = Run::open(
        &shared_img,
        shared_built.footer.id,
        shared_built.image.len() as u64,
        seal_settings.block_size as usize,
        seal_settings.parity,
    )
    .expect("open shared run");
    let compact_spec = RunSpec {
        id: FileId::new(10, 1, 0).expect("compact FileId"),
        level: 1,
        last_level: true,
        last: true,
        first_position: 1,
        last_position: 500,
        inputs: vec![shared_built.footer.id],
    };
    let compact_rep = compact_dropping_namespaces(
        &[(&shared_run, &shared_img)],
        cluster_a.dropped_namespaces(),
        compact_spec,
        &seal_settings,
        true,
    )
    .expect("compact dropping migrated namespace");
    assert_eq!(compact_rep.entries_dropped, 80);
    assert_eq!(compact_rep.entries_kept, (NUM_NAMESPACES - 1) as u64);
    assert!(
        compact_rep.output_bytes < compact_rep.input_bytes,
        "shared run bytes must shrink after compacting dropped namespace"
    );

    // Verify ALL 99 staying namespaces on Cluster A have 0 lost or corrupted
    // commits across live data, sealed runs, secondary indexes, and idempotency.
    for (ns_idx, &ns) in namespaces.iter().enumerate() {
        if ns_idx == MIG_IDX {
            assert_eq!(
                cluster_a.fence().namespace_state(ns),
                NamespaceLifecycleState::Dropped
            );
            continue;
        }
        assert_eq!(
            cluster_a.fence().namespace_state(ns),
            NamespaceLifecycleState::Active
        );
        for (k, sc) in [
            (b"live-init".as_slice(), scopes[0]),
            (b"online-phase-key".as_slice(), scopes[1]),
            (b"during-freeze-key".as_slice(), scopes[0]),
        ] {
            let (rid, want_plain) = &expected_data[&(ns, sc, k.to_vec())];
            let raw = cluster_a
                .get_data(ns, sc, k)
                .expect("read staying key")
                .expect("staying key must exist");
            let plain = ring_a
                .open_record(Some(*rid), k, &raw, &salts_a)
                .expect("decrypt staying key on Cluster A");
            assert_eq!(&plain, want_plain);
        }
        let suffix = format!("owner:ns{ns_idx:03}").into_bytes();
        let idx_rows = cluster_a
            .scan_index(ns, &suffix)
            .expect("scan staying index");
        assert_eq!(idx_rows.len(), 1);
        assert_eq!(idx_rows[0].1, expected_indexes[&(ns, suffix)]);
    }
}

#[test]
fn dr_split_brain_fence_read_only_blocks_all_writes_and_timers_allows_reads() {
    // 1. Set up a 3-replica ClusterWorld and network-partition its primary to
    //    model a partitioned Primary Cell prior to DR promotion.
    let mut cluster_cfg = ClusterConfig::new(0x0311_58D8, 3);
    cluster_cfg.net = NetFaults::none();
    let mut world = ClusterWorld::served(cluster_cfg);
    world.settle(SETTLE).expect("cluster settles");
    let partitioned_primary = world.primary().expect("initial primary elected");
    world.isolate(partitioned_primary, true);
    world.advance(500 * MS);

    // 2. Partitioned Primary Cell state coordinator with active namespaces,
    //    live records, secondary indexes, idempotency entries, and due timers.
    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(0x000D_8FE0_CE01, clock.clone());
    let mut primary_cell = open_disk_partition(&disk, &clock, "part0", "dev0", 2, 1, 32);

    let ns_a = NamespaceId::new(100);
    let ns_b = NamespaceId::new(200);
    let scope = KeyScopeId::new(1);
    let now_ms = 5_000u64;

    let idem_a = deterministic_idem_key(99, 100, 1);
    primary_cell
        .put_data(
            ns_a,
            scope,
            b"account/1",
            b"balance=500",
            Some(idem_a),
            b"ok-500",
            now_ms,
        )
        .expect("pre-fence client write");
    primary_cell
        .put_index(ns_a, b"status:open", b"account/1", None, b"", now_ms)
        .expect("pre-fence index write");
    primary_cell
        .schedule_timer(
            TimerRecord::new(
                now_ms + 100,
                1,
                ns_a,
                b"account/1".to_vec(),
                b"billing".to_vec(),
            ),
            now_ms,
        )
        .expect("schedule timer A");
    primary_cell
        .schedule_timer(
            TimerRecord::new(
                now_ms + 100,
                2,
                ns_b,
                b"account/2".to_vec(),
                b"sweep".to_vec(),
            ),
            now_ms,
        )
        .expect("schedule timer B");

    let lsn_before_fence = primary_cell.current_lsn();

    // 3. Reject stale lower epoch (< initial_epoch = 2) before fencing.
    assert_eq!(
        primary_cell.fence_read_only(1),
        Err(FenceEpochError::StaleEpoch {
            requested_epoch: 1,
            current_epoch: 2,
        })
    );
    assert!(!primary_cell.fence().is_fenced_read_only());

    // 4. Invoke cluster-wide hard write fence at epoch 5 before DR promotion.
    assert_eq!(primary_cell.fence_read_only(5), Ok(5));
    assert!(primary_cell.fence().is_fenced_read_only());
    assert_eq!(primary_cell.fence().fenced_epoch(), Some(5));

    // 4a. Live client commands MUST be hard-rejected with FencedReadOnly.
    let write_err = primary_cell
        .put_data(
            ns_a,
            scope,
            b"account/1",
            b"split-brain-write",
            None,
            b"",
            now_ms + 200,
        )
        .unwrap_err();
    assert!(matches!(
        write_err,
        PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(FencedReadOnly {
            fenced_epoch: 5
        }))
    ));
    let refusal = write_err.to_refusal().expect("converts to Refusal");
    assert_eq!(refusal.code, RefusalCode::Unavailable);

    assert!(matches!(
        primary_cell.delete_data(ns_a, scope, b"account/1", None, b"", now_ms + 200),
        Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
            FencedReadOnly { fenced_epoch: 5 }
        )))
    ));

    // 4b. Namespace mutations (indexes, timer schedule/cancel, drop) MUST be hard-rejected.
    assert!(matches!(
        primary_cell.put_index(
            ns_a,
            b"status:closed",
            b"account/1",
            None,
            b"",
            now_ms + 200
        ),
        Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
            FencedReadOnly { fenced_epoch: 5 }
        )))
    ));
    assert!(matches!(
        primary_cell.schedule_timer(
            TimerRecord::new(now_ms + 500, 3, ns_a, b"k".to_vec(), b"p".to_vec()),
            now_ms + 200,
        ),
        Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
            FencedReadOnly { fenced_epoch: 5 }
        )))
    ));
    assert!(matches!(
        primary_cell.drop_namespace(ns_a, None),
        Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
            FencedReadOnly { fenced_epoch: 5 }
        )))
    ));

    // 4c. Background durable timer commits MUST be hard-rejected with
    //     FencedReadOnly even when timers are past due!
    let mut fired_while_fenced = 0usize;
    let timer_err = primary_cell
        .tick_timers(
            now_ms + 500, // well past fire_at_ms = now_ms + 100!
            || 0,
            TimerBudgetConfig::default(),
            |_| fired_while_fenced += 1,
        )
        .unwrap_err();
    assert!(matches!(
        timer_err,
        PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(FencedReadOnly {
            fenced_epoch: 5
        }))
    ));
    assert_eq!(
        fired_while_fenced, 0,
        "fenced primary cell MUST NEVER fire durable timers"
    );
    assert_eq!(
        primary_cell.current_lsn(),
        lsn_before_fence,
        "zero state mutations may commit while fenced read-only"
    );

    // 4d. Reads MUST continue uninterrupted while fenced read-only!
    assert_eq!(
        primary_cell
            .get_data(ns_a, scope, b"account/1")
            .expect("read data while fenced")
            .as_deref(),
        Some(b"balance=500".as_slice())
    );
    assert_eq!(
        primary_cell
            .scan_index(ns_a, b"status:")
            .expect("scan index while fenced")
            .len(),
        1
    );
    assert_eq!(
        primary_cell
            .peek_idempotency(ns_a, idem_a, now_ms + 200)
            .expect("peek idempotency while fenced")
            .expect("idem hit preserved")
            .reply,
        b"ok-500"
    );
    assert_eq!(
        primary_cell
            .list_timers(ns_a, 10)
            .expect("list timers while fenced")
            .len(),
        1
    );
    assert_eq!(
        primary_cell
            .list_timers(ns_b, 10)
            .expect("list timers B while fenced")
            .len(),
        1
    );
    // Emergency read-only snapshot export also remains allowed while fenced!
    let evac_snap = primary_cell
        .export_namespace(ns_a, now_ms + 200, None)
        .expect("read-only export allowed while fenced");
    assert_eq!(evac_snap.header.record_count, 1);
    assert_eq!(evac_snap.header.timer_count, 1);

    // 4e. Stale lower-epoch fence attempts are rejected without weakening fence.
    for stale in [0u64, 1, 2, 4] {
        assert_eq!(
            primary_cell.fence_read_only(stale),
            Err(FenceEpochError::StaleEpoch {
                requested_epoch: stale,
                current_epoch: 5,
            })
        );
    }
    // Same epoch is idempotent; higher epoch advances monotonically.
    assert_eq!(primary_cell.fence_read_only(5), Ok(5));
    assert_eq!(primary_cell.fence_read_only(7), Ok(7));
    assert_eq!(primary_cell.fence().fenced_epoch(), Some(7));

    // Stale unfence (<= 7) is rejected; only strictly higher epoch (8) unfences.
    assert_eq!(
        primary_cell.unfence_read_only(7),
        Err(FenceEpochError::StaleEpoch {
            requested_epoch: 7,
            current_epoch: 7,
        })
    );
    assert!(primary_cell.fence().is_fenced_read_only());

    let stats = primary_cell.fence().read_only().stats();
    assert!(stats.blocked_client_commands >= 2);
    assert!(stats.blocked_namespace_mutations >= 3);
    assert_eq!(stats.blocked_timer_commits, 1);

    // Unfencing at epoch 8 restores writes and timer firing cleanly.
    assert_eq!(primary_cell.unfence_read_only(8), Ok(8));
    assert!(!primary_cell.fence().is_fenced_read_only());
    let mut fired_after_unfence = Vec::new();
    let drain = primary_cell
        .tick_timers(
            now_ms + 500,
            || 0,
            TimerBudgetConfig::default(),
            |rec| fired_after_unfence.push(rec.timer_id),
        )
        .expect("timers resume after unfence");
    assert_eq!(drain.fired, 2);
    assert_eq!(fired_after_unfence, vec![1, 2]);
}

#[test]
fn snapshot_integrity_tamper_rollback_and_withheld_drop_compaction() {
    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk_src = SimDisk::new(0x5A01, clock.clone());
    let disk_dst = SimDisk::new(0x5A02, clock.clone());

    let mut src = open_disk_partition(&disk_src, &clock, "part-s", "dev-s", 1, 1, 16);
    let mut dst = open_disk_partition(&disk_dst, &clock, "part-d", "dev-d", 1, 2, 16);

    let ns = NamespaceId::new(77);
    let foreign_ns = NamespaceId::new(88);
    let scope = KeyScopeId::new(5);

    src.put_data(ns, scope, b"k1", b"val-1", Some([3u8; 32]), b"r1", 1_000)
        .unwrap();
    src.put_index(ns, b"tag:blue", b"k1", None, b"", 1_000)
        .unwrap();
    src.schedule_timer(
        TimerRecord::new(2_000, 10, ns, b"k1".to_vec(), b"fire".to_vec()),
        1_000,
    )
    .unwrap();

    // Freeze, export, then simulate aborted migration via `unfreeze_namespace`.
    let _freeze_lsn = src.freeze_namespace(ns, Some("cell-b".into())).unwrap();
    let snap = src.export_namespace(ns, 1_500, None).unwrap();

    // 1. Tampered payload fails SHA-256 verification and leaves dst untouched.
    let mut tampered = snap.clone();
    if let NamespaceSnapshotChunk::KeyScopeData { value, .. } = &mut tampered.chunks[0] {
        value[0] ^= 0xFF;
    }
    let err = {
        let (store, wheel, idem) = dst.parts_mut();
        import_namespace_snapshot(
            ns,
            &tampered.header,
            &tampered.chunks,
            &[],
            store,
            wheel,
            idem,
            1_500,
        )
        .unwrap_err()
    };
    assert!(matches!(
        err,
        NamespaceMigrationError::ChecksumMismatch { .. }
    ));
    assert!(dst.get_data(ns, scope, b"k1").unwrap().is_none());
    assert!(dst.list_timers(ns, 10).unwrap().is_empty());

    // 2. Missing trailer fails atomically.
    let truncated_chunks = &snap.chunks[..snap.chunks.len() - 1];
    let err = {
        let (store, wheel, idem) = dst.parts_mut();
        import_namespace_snapshot(
            ns,
            &snap.header,
            truncated_chunks,
            &[],
            store,
            wheel,
            idem,
            1_500,
        )
        .unwrap_err()
    };
    assert!(matches!(err, NamespaceMigrationError::MissingTrailer));
    assert!(dst.get_data(ns, scope, b"k1").unwrap().is_none());

    // 3. Importing under wrong expected namespace fails atomically.
    let err = {
        let (store, wheel, idem) = dst.parts_mut();
        import_namespace_snapshot(
            foreign_ns,
            &snap.header,
            &snap.chunks,
            &[],
            store,
            wheel,
            idem,
            1_500,
        )
        .unwrap_err()
    };
    assert!(matches!(
        err,
        NamespaceMigrationError::NamespaceMismatch {
            expected,
            found,
        } if expected == foreign_ns && found == ns
    ));

    // 4. Clean rollback on source via `unfreeze_namespace` resumes writes and timers.
    src.unfreeze_namespace(ns).unwrap();
    src.put_data(ns, scope, b"k2", b"after-rollback", None, b"", 2_500)
        .unwrap();
    let mut fired = 0usize;
    let drain = src
        .tick_timers(2_500, || 0, TimerBudgetConfig::default(), |_| fired += 1)
        .unwrap();
    assert_eq!(drain.fired, 1);
    assert_eq!(fired, 1);

    // 5. `compact_sealed_runs_dropping_namespaces` reclaims 100% of a dropped
    //    namespace's sealed run bytes even if its key has been withheld!
    let rng = SimRng::new(0x9988_7766);
    let mut ring = MultiScopeKeyRing::with_entropy(rng.fork());
    let key = rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
    ring.insert_aes256_key(ns, scope, 1, &key).unwrap();
    let settings = sealed_run_settings();
    let spec = RunSpec {
        id: FileId::new(1, 0, 0).unwrap(),
        level: 0,
        last_level: false,
        last: true,
        first_position: 1,
        last_position: 10,
        inputs: Vec::new(),
    };
    let mut builder = RunBuilder::with_capacity(spec, &settings, 16 * 1024);
    builder
        .add(
            Op::Put,
            &encode_ns_internal_key(DATA_TABLE, ns, scope, b"secret"),
            b"bytes",
        )
        .unwrap();
    let sealed_img = builder
        .finish_sealed(BlockScope::new(ns, scope), &ring)
        .unwrap();

    // Withhold the key AND drop the namespace -> compaction still reclaims 100%!
    ring.revoke_or_withhold(ns, scope);
    let mut dropped = DroppedNamespaces::new();
    dropped.mark_dropped(ns, 10);
    let comp_spec = RunSpec {
        id: FileId::new(2, 1, 0).unwrap(),
        level: 1,
        last_level: true,
        last: true,
        first_position: 1,
        last_position: 10,
        inputs: vec![sealed_img.id],
    };
    let rep = compact_sealed_runs_dropping_namespaces(
        &[&sealed_img],
        &dropped,
        comp_spec,
        &settings,
        &ring,
        SealedCompactionOptions {
            drop_tombstones: true,
        },
    )
    .expect("dropped scope reclaims without needing withheld key");
    assert!(rep.dropped_whole_scope);
    assert!(rep.outcome.is_none());
    assert_eq!(rep.output_bytes, 0);
    assert_eq!(rep.bytes_reclaimed, sealed_img.bytes.len() as u64);
}
