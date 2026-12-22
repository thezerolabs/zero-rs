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

use zero_rs_sim::{
    ClusterConfig, ClusterWorld, NetFaults, ShippedClusterConfig, ShippedClusterWorld,
};
use zr_base::{Entropy, HlcTimestamp, KeyScopeId, NamespaceId, NodeId, SimRng};
use zr_cluster::{
    FenceEpochError, FencedReadOnly, MovedOrFrozen, NamespaceLifecycleState, WriteFenceRefusal,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Nanos, PartitionId,
    QueryCtx, Refusal, RefusalCode, SnapshotCtx, StateStore, TableId, TableSpec, Timer, TimerPlan,
    Timestamp,
};
use zr_engine::{Caller, Outcome};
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
use zr_testkit::ledger::{Answer, Balance, Command as LedgerCommand, Query as LedgerQuery};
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
                ..TtlIdemConfig::default()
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
    // 1. Set up a real 3-replica served ClusterWorld, commit a pre-fence write,
    //    partition the old primary, commit `fence_read_only(5)` on the majority
    //    quorum, and verify neither the isolated old primary nor any quorum
    //    replica acknowledges writes while linearizable reads continue.
    let mut cluster_cfg = ClusterConfig::new(0x0311_58D8, 3);
    cluster_cfg.net = NetFaults::none();
    cluster_cfg.max_drift_ppm = 0;
    cluster_cfg.max_offset = 0;
    let mut world = ClusterWorld::served(cluster_cfg);
    world.settle(SETTLE).expect("cluster settles");
    let partitioned_primary = world.primary().expect("initial primary elected");
    let acct = Caller::key(b"account/1");

    // Pre-fence write succeeds on initial primary.
    let pre_tok = world
        .submit_command(
            partitioned_primary,
            &acct,
            Some(IdemKey(1)),
            LedgerCommand::Deposit(500),
        )
        .expect("submit pre-fence deposit");
    for _ in 0..80 {
        if world.take_outcome(pre_tok).is_some() {
            break;
        }
        world.advance(10 * MS);
    }
    let pre_read_tok = world
        .submit_query(partitioned_primary, &acct, LedgerQuery::Balance)
        .expect("submit pre-fence query");
    let mut pre_balance = None;
    for _ in 0..80 {
        if let Some(Outcome::Answer {
            answer: Answer(b), ..
        }) = world.take_outcome(pre_read_tok)
        {
            pre_balance = Some(b);
            break;
        }
        world.advance(10 * MS);
    }
    assert_eq!(pre_balance, Some(500));

    // Partition old primary and wait for majority quorum to elect a new primary.
    world.isolate(partitioned_primary, true);
    let mut quorum_primary = None;
    for _ in 0..200 {
        world.advance(15 * MS);
        if let Some(p) = world.primary()
            && p != partitioned_primary
        {
            quorum_primary = Some(p);
            break;
        }
    }
    let quorum_primary = quorum_primary.expect("quorum elects new primary");

    // Commit cluster-wide `fence_read_only(5)` on the quorum primary.
    let fence_lsn = world
        .fence_read_only(quorum_primary, 5)
        .expect("fence_read_only(5) accepted on quorum primary");
    for _ in 0..100 {
        world.advance(10 * MS);
        let quorum_fenced = (0..3)
            .filter(|&i| i != partitioned_primary)
            .all(|i| world.replica_fence(i).and_then(|f| f.fenced_epoch()) == Some(5));
        if quorum_fenced
            && world
                .replica(quorum_primary)
                .is_some_and(|r| r.commit() >= fence_lsn)
        {
            break;
        }
    }
    for i in 0..3 {
        if i != partitioned_primary {
            assert_eq!(
                world.replica_fence(i).and_then(|f| f.fenced_epoch()),
                Some(5),
                "quorum replica {i} must enforce committed fence epoch 5"
            );
        }
    }

    // Submit writes to BOTH the isolated old primary AND every quorum replica:
    // none may ever acknowledge `Outcome::Accepted`!
    let iso_write_tok = world
        .submit_command(
            partitioned_primary,
            &acct,
            Some(IdemKey(2)),
            LedgerCommand::Deposit(999),
        )
        .expect("submit to isolated old primary");
    let qp_write_tok = world
        .submit_command(
            quorum_primary,
            &acct,
            Some(IdemKey(3)),
            LedgerCommand::Deposit(777),
        )
        .expect("submit to fenced quorum primary");
    for _ in 0..25 {
        world.advance(10 * MS);
    }
    if let Some(out) = world.take_outcome(iso_write_tok) {
        assert!(
            !matches!(out, Outcome::Accepted { .. }),
            "isolated old primary must NEVER acknowledge a write: {out:?}"
        );
    }
    match world
        .take_outcome(qp_write_tok)
        .expect("fenced quorum primary immediately refuses write")
    {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Unavailable),
        other => panic!("expected Unavailable refusal on fenced quorum primary, got {other:?}"),
    }

    // Linearizable reads on the fenced quorum primary MUST still succeed!
    let read_tok = world
        .submit_query(quorum_primary, &acct, LedgerQuery::Balance)
        .expect("query on fenced quorum primary");
    let mut fenced_balance = None;
    for _ in 0..100 {
        match world.take_outcome(read_tok) {
            Some(Outcome::Answer {
                answer: Answer(b), ..
            }) => {
                fenced_balance = Some(b);
                break;
            }
            Some(other) => {
                panic!("expected Answer(500) on fenced quorum primary, got {other:?}")
            }
            None => {}
        }
        world.advance(10 * MS);
    }
    assert_eq!(fenced_balance, Some(500));

    // Stale fence/unfence epochs MUST be refused with BadMessage.
    assert_eq!(
        world.fence_read_only(quorum_primary, 4).unwrap_err().code,
        RefusalCode::BadMessage
    );
    assert_eq!(
        world.unfence_read_only(quorum_primary, 5).unwrap_err().code,
        RefusalCode::BadMessage
    );

    // Heal partition, unfence at epoch 6, and verify writes resume cleanly.
    world.heal_links();
    world.settle(SETTLE).expect("cluster settles while fenced");
    for i in 0..3 {
        assert_eq!(
            world.replica_fence(i).and_then(|f| f.fenced_epoch()),
            Some(5),
            "all 3 replicas must agree on fence epoch 5 after partition heals"
        );
    }
    let active_primary = world.primary().expect("settled primary");
    let unfence_lsn = world
        .unfence_read_only(active_primary, 6)
        .expect("unfence_read_only(6) accepted");
    for _ in 0..100 {
        world.advance(10 * MS);
        if (0..3).all(|i| {
            world
                .replica_fence(i)
                .is_some_and(|f| !f.is_fenced() && f.current_epoch() == 6)
        }) && world
            .replica(active_primary)
            .is_some_and(|r| r.commit() >= unfence_lsn)
        {
            break;
        }
    }
    for i in 0..3 {
        let f = world.replica_fence(i).expect("running replica");
        assert!(!f.is_fenced());
        assert_eq!(f.current_epoch(), 6);
    }
    let post_tok = world
        .submit_command(
            active_primary,
            &acct,
            Some(IdemKey(4)),
            LedgerCommand::Deposit(250),
        )
        .expect("post-unfence write");
    let mut post_balance = None;
    for _ in 0..100 {
        if let Some(Outcome::Accepted {
            reply: Balance(b), ..
        }) = world.take_outcome(post_tok)
        {
            post_balance = Some(b);
            break;
        }
        world.advance(10 * MS);
    }
    assert_eq!(post_balance, Some(750));
    world.settle(SETTLE).expect("cluster settles after unfence");
    world.check().expect("zero VSR or engine rule violations");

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
    assert_eq!(primary_cell.current_lsn(), lsn_before_fence);

    // 4. Invoke cluster-wide hard write fence at epoch 5 before DR promotion.
    assert_eq!(primary_cell.fence_read_only(5), Ok(5));
    assert!(primary_cell.fence().is_fenced_read_only());
    assert_eq!(primary_cell.fence().fenced_epoch(), Some(5));
    let lsn_at_fence = primary_cell.current_lsn();
    assert_eq!(lsn_at_fence, lsn_before_fence + 1);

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
        lsn_at_fence,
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

#[derive(Clone, Copy, Default)]
struct TimerKvApp;

#[derive(Clone, Debug, PartialEq, Eq)]
enum TimerKvCmd {
    Put(Vec<u8>),
    Schedule {
        id: u64,
        delay_ns: u64,
        value: Vec<u8>,
    },
    TimerFired(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TimerKvGet;

#[derive(Clone, Debug, PartialEq, Eq)]
enum TimerKvFact {
    Put(Vec<u8>),
    Scheduled { id: u64, due: u64, value: Vec<u8> },
    Fired(Vec<u8>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TimerKvState {
    kv: BTreeMap<Vec<u8>, Vec<u8>>,
    timer_fires: u64,
}

impl App for TimerKvApp {
    type Command = TimerKvCmd;
    type Query = TimerKvGet;
    type Fact = TimerKvFact;
    type Reply = u64;
    type Answer = Option<Vec<u8>>;
    type Rejection = String;
    type State = TimerKvState;

    fn init(&self, _partition: PartitionId) -> Self::State {
        TimerKvState::default()
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        match command {
            TimerKvCmd::Put(v) => {
                facts.push(TimerKvFact::Put(v.clone()));
                Ok(state.kv.len() as u64 + 1)
            }
            TimerKvCmd::Schedule {
                id,
                delay_ns,
                value,
            } => {
                let due = ctx.now.0.saturating_add(*delay_ns);
                facts.push(TimerKvFact::Scheduled {
                    id: *id,
                    due,
                    value: value.clone(),
                });
                Ok(due)
            }
            TimerKvCmd::TimerFired(v) => {
                facts.push(TimerKvFact::Fired(v.clone()));
                Ok(state.timer_fires + 1)
            }
        }
    }

    fn apply_timers(&self, fact: &Self::Fact, key: &[u8], timers: &mut TimerPlan) {
        if let TimerKvFact::Scheduled { id, value, .. } = fact {
            timers.set(*id, key.len(), value.len());
        }
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            TimerKvFact::Put(v) => {
                state.kv.insert(ctx.key.to_vec(), v.clone());
            }
            TimerKvFact::Scheduled { id, due, value } => {
                ctx.timers.set(Timer::new(
                    *id,
                    Timestamp(*due),
                    ctx.key.to_vec(),
                    value.clone(),
                ));
            }
            TimerKvFact::Fired(v) => {
                state.timer_fires += 1;
                state.kv.insert(ctx.key.to_vec(), v.clone());
            }
        }
    }

    fn query(&self, state: &Self::State, _query: &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer {
        state.kv.get(ctx.key).cloned()
    }

    fn on_timer(&self, _state: &Self::State, timer: &Timer) -> Option<Self::Command> {
        Some(TimerKvCmd::TimerFired(timer.payload.clone()))
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            TimerKvFact::Put(v) => {
                out.push(1);
                out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                out.extend_from_slice(v);
            }
            TimerKvFact::Scheduled { id, due, value } => {
                out.push(2);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
                out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                out.extend_from_slice(value);
            }
            TimerKvFact::Fired(v) => {
                out.push(3);
                out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                out.extend_from_slice(v);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("truncated"))?;
        match tag {
            1 | 3 => {
                if rest.len() < 4 {
                    return Err(CodecError::new("truncated"));
                }
                let len = u32::from_le_bytes(rest[0..4].try_into().unwrap()) as usize;
                if rest.len() != 4 + len {
                    return Err(CodecError::new("bad fact len"));
                }
                let v = rest[4..].to_vec();
                Ok(DecodeOutcome::Value(if tag == 1 {
                    TimerKvFact::Put(v)
                } else {
                    TimerKvFact::Fired(v)
                }))
            }
            2 => {
                if rest.len() < 20 {
                    return Err(CodecError::new("truncated"));
                }
                let id = u64::from_le_bytes(rest[0..8].try_into().unwrap());
                let due = u64::from_le_bytes(rest[8..16].try_into().unwrap());
                let len = u32::from_le_bytes(rest[16..20].try_into().unwrap()) as usize;
                if rest.len() != 20 + len {
                    return Err(CodecError::new("bad schedule len"));
                }
                Ok(DecodeOutcome::Value(TimerKvFact::Scheduled {
                    id,
                    due,
                    value: rest[20..].to_vec(),
                }))
            }
            _ => Err(CodecError::new("unknown fact tag")),
        }
    }

    fn encode_reply(&self, reply: &Self::Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        let arr: [u8; 8] = bytes.try_into().map_err(|_| CodecError::new("bad reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn snapshot(&self, state: &Self::State, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&state.timer_fires.to_le_bytes());
        out.extend_from_slice(&(state.kv.len() as u32).to_le_bytes());
        for (k, v) in &state.kv {
            out.extend_from_slice(&(k.len() as u32).to_le_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&(v.len() as u32).to_le_bytes());
            out.extend_from_slice(v);
        }
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        if bytes.len() < 12 {
            return Err(CodecError::new("truncated"));
        }
        let timer_fires = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let mut pos = 12;
        let mut kv = BTreeMap::new();
        for _ in 0..count {
            if pos + 4 > bytes.len() {
                return Err(CodecError::new("truncated"));
            }
            let klen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + klen + 4 > bytes.len() {
                return Err(CodecError::new("truncated"));
            }
            let k = bytes[pos..pos + klen].to_vec();
            pos += klen;
            let vlen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + vlen > bytes.len() {
                return Err(CodecError::new("truncated"));
            }
            let v = bytes[pos..pos + vlen].to_vec();
            pos += vlen;
            kv.insert(k, v);
        }
        if pos != bytes.len() {
            return Err(CodecError::new("trailing snapshot bytes"));
        }
        Ok(TimerKvState { kv, timer_fires })
    }
}

fn wait_shipped_outcome(
    world: &mut ShippedClusterWorld<TimerKvApp>,
    tok: u64,
    max_steps: usize,
) -> Option<Outcome<TimerKvApp>> {
    for _ in 0..max_steps {
        if let Some(out) = world.take_outcome(tok) {
            return Some(out);
        }
        world.advance(10 * MS);
    }
    world.take_outcome(tok)
}

#[test]
fn vsr_three_replica_read_only_fence_survives_partition_full_restart_view_change_and_unfence() {
    let cfg = ShippedClusterConfig::calm(0x0166_F3EC_0005, 3, &[]);
    let mut world = ShippedClusterWorld::with_app(TimerKvApp, cfg);
    assert!(world.settle(SETTLE), "initial 3-replica group settles");
    let old_primary = world.primary().expect("initial primary");

    // 1. Pre-fence client write + schedule a durable timer due in 500 ms.
    let put_tok = world
        .submit_command(
            old_primary,
            b"k1",
            Some(IdemKey(10)),
            TimerKvCmd::Put(b"v1".to_vec()),
        )
        .expect("submit pre-fence Put");
    assert!(matches!(
        wait_shipped_outcome(&mut world, put_tok, 100),
        Some(Outcome::Accepted { .. })
    ));

    let timer_tok = world
        .submit_command(
            old_primary,
            b"timer-key",
            Some(IdemKey(11)),
            TimerKvCmd::Schedule {
                id: 77,
                delay_ns: 600 * MS,
                value: b"fired-payload".to_vec(),
            },
        )
        .expect("submit pre-fence timer schedule");
    assert!(matches!(
        wait_shipped_outcome(&mut world, timer_tok, 100),
        Some(Outcome::Accepted { .. })
    ));
    assert!(world.settle(SETTLE));

    // 2. Partition old primary; wait for remaining 2-replica quorum to elect a
    //    new primary and promote its engine, then commit `fence_read_only(5)`.
    let old_primary = world.primary().expect("primary before partition");
    world.isolate(old_primary, true);
    let mut quorum_primary = None;
    for _ in 0..120 {
        world.advance(15 * MS);
        if let Some(p) = world.primary()
            && p != old_primary
        {
            quorum_primary = Some(p);
            break;
        }
    }
    let quorum_primary = quorum_primary.expect("majority quorum elects new primary");
    // Give standby -> engine promotion one slice if needed.
    world.advance(30 * MS);

    let fence_lsn = world
        .fence_read_only(quorum_primary, 5)
        .expect("commit fence_read_only(5) on majority quorum");
    for _ in 0..80 {
        world.advance(10 * MS);
        let committed = (0..3).filter(|&i| i != old_primary).all(|i| {
            world.replica_fence(i).and_then(|f| f.fenced_epoch()) == Some(5)
                && world.replica(i).is_some_and(|r| r.commit() >= fence_lsn)
        });
        if committed {
            break;
        }
    }
    for i in 0..3 {
        if i != old_primary {
            assert_eq!(
                world.replica_fence(i).and_then(|f| f.fenced_epoch()),
                Some(5),
                "quorum replica {i} must hold committed fence epoch 5"
            );
        }
    }
    let commit_at_fence = world.replica(quorum_primary).unwrap().commit();

    // 3. Advance clock well past the scheduled timer due time (1,000 ms > 600 ms)
    //    and attempt client writes on BOTH the isolated old primary and quorum!
    let iso_tok = world
        .submit_command(
            old_primary,
            b"k-split",
            Some(IdemKey(12)),
            TimerKvCmd::Put(b"isolated-write".to_vec()),
        )
        .expect("submit to isolated old primary");
    let fenced_tok = world
        .submit_command(
            quorum_primary,
            b"k-fenced",
            Some(IdemKey(13)),
            TimerKvCmd::Put(b"quorum-write".to_vec()),
        )
        .expect("submit to fenced quorum primary");
    world.advance(1_000 * MS);

    if let Some(out) = world.take_outcome(iso_tok) {
        assert!(
            !matches!(out, Outcome::Accepted { .. }),
            "isolated old primary must NEVER acknowledge any write: {out:?}"
        );
    }
    match world
        .take_outcome(fenced_tok)
        .expect("fenced quorum primary immediately refuses client write")
    {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Unavailable),
        other => panic!("expected Unavailable refusal while fenced, got {other:?}"),
    }
    assert_eq!(
        world.replica(quorum_primary).unwrap().commit(),
        commit_at_fence,
        "fenced primary must NOT commit any due durable timer record while fenced"
    );
    for i in 0..3 {
        if i != old_primary {
            let st = world.standby_state(i).expect("quorum standby state");
            assert_eq!(st.timer_fires, 0, "zero timers may fire while fenced");
            assert!(!st.kv.contains_key(b"timer-key".as_slice()));
        }
    }

    // Reads MUST continue succeeding while fenced!
    let read_tok = world
        .submit_query(quorum_primary, b"k1", TimerKvGet)
        .expect("query while fenced");
    match wait_shipped_outcome(&mut world, read_tok, 80) {
        Some(Outcome::Answer { answer, .. }) => assert_eq!(answer.as_deref(), Some(&b"v1"[..])),
        other => panic!("expected read Answer(Some(b\"v1\")) while fenced, got {other:?}"),
    }

    // 4. Heal partition, then crash and restart EVERY replica (0, 1, 2) from disk!
    world.heal_links();
    assert!(world.settle(SETTLE), "group converges after healing links");
    for slot in 0..3 {
        world.restart_node(slot);
    }
    assert!(
        world.settle(SETTLE),
        "group recovers from disk after full 3-node restart"
    );
    for slot in 0..3 {
        assert_eq!(
            world.replica_fence(slot).and_then(|f| f.fenced_epoch()),
            Some(5),
            "fence epoch 5 must survive full restart from disk on replica {slot}"
        );
    }
    let post_restart_primary = world.primary().expect("primary after full restart");
    let post_restart_write = world
        .submit_command(
            post_restart_primary,
            b"k-after-restart",
            Some(IdemKey(14)),
            TimerKvCmd::Put(b"still-blocked".to_vec()),
        )
        .expect("write after full restart");
    match wait_shipped_outcome(&mut world, post_restart_write, 40) {
        Some(Outcome::Refused(r)) => assert_eq!(r.code, RefusalCode::Unavailable),
        other => panic!("expected Unavailable after full restart, got {other:?}"),
    }
    let post_restart_read = world
        .submit_query(post_restart_primary, b"k1", TimerKvGet)
        .expect("read after full restart");
    match wait_shipped_outcome(&mut world, post_restart_read, 80) {
        Some(Outcome::Answer { answer, .. }) => assert_eq!(answer.as_deref(), Some(&b"v1"[..])),
        other => panic!("expected read Answer after full restart, got {other:?}"),
    }

    // 5. Force a view change to a new primary and verify fence STILL holds and
    //    stale epochs (`<= 5`) are refused!
    world.isolate(post_restart_primary, true);
    let mut new_view_primary = None;
    for _ in 0..120 {
        world.advance(15 * MS);
        if let Some(p) = world.primary()
            && p != post_restart_primary
        {
            new_view_primary = Some(p);
            break;
        }
    }
    let new_view_primary = new_view_primary.expect("view change elects new primary");
    assert_ne!(new_view_primary, post_restart_primary);
    world.heal_links();
    assert!(world.settle(SETTLE));
    let active_primary = world.primary().expect("settled primary after view change");
    assert_eq!(
        world
            .replica_fence(active_primary)
            .and_then(|f| f.fenced_epoch()),
        Some(5)
    );
    assert_eq!(
        world.fence_read_only(active_primary, 4).unwrap_err().code,
        RefusalCode::BadMessage
    );
    assert_eq!(
        world.unfence_read_only(active_primary, 5).unwrap_err().code,
        RefusalCode::BadMessage
    );

    // 6. Commit `unfence_read_only(6)` -> verify fence clears, due timer fires
    //    durably, and client writes resume cleanly!
    let unfence_lsn = world
        .unfence_read_only(active_primary, 6)
        .expect("commit unfence_read_only(6)");
    for _ in 0..100 {
        world.advance(15 * MS);
        let all_unfenced = (0..3).all(|i| {
            world
                .replica_fence(i)
                .is_some_and(|f| !f.is_fenced() && f.current_epoch() == 6)
                && world.replica(i).is_some_and(|r| r.commit() >= unfence_lsn)
        });
        if all_unfenced {
            break;
        }
    }
    // Give the now-unfenced primary engine a tick slice to fire the overdue timer
    // and replicate its commit.
    world.advance(200 * MS);
    assert!(world.settle(SETTLE));

    for slot in 0..3 {
        let f = world.replica_fence(slot).expect("running replica");
        assert!(!f.is_fenced());
        assert_eq!(f.current_epoch(), 6);
        let st = world.standby_state(slot).expect("standby state");
        assert_eq!(
            st.timer_fires, 1,
            "due timer must fire once unfence(6) commits (slot {slot})"
        );
        assert_eq!(
            st.kv.get(b"timer-key".as_slice()).map(Vec::as_slice),
            Some(&b"fired-payload"[..])
        );
    }

    let final_primary = world.primary().expect("final primary");
    let resume_tok = world
        .submit_command(
            final_primary,
            b"k2",
            Some(IdemKey(15)),
            TimerKvCmd::Put(b"resumed".to_vec()),
        )
        .expect("write after unfence");
    assert!(matches!(
        wait_shipped_outcome(&mut world, resume_tok, 100),
        Some(Outcome::Accepted { .. })
    ));
    assert!(world.settle(SETTLE));
    assert!(
        world.violations().is_empty(),
        "unexpected cluster violations: {:?}",
        world.violations()
    );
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

#[test]
fn namespace_partition_disk_store_crash_before_checkpoint_preserves_writes_and_fires_timers_once() {
    use zr_io::Faults;

    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(34901, (*clock).clone());
    disk.set_faults(Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let tables = partition_tables();
    // Large `table_bytes` and `snapshot_every` ensure ZERO periodic checkpoint seals
    // or L0 run flushes occur before `disk.crash()`.
    let disk_cfg = sim_disk_config(&tables, 64 << 20, 100_000);
    let ns_cfg = NamespacePartitionConfig {
        data_table: DATA_TABLE,
        index_table: INDEX_TABLE,
        timer_wheel: TimerWheelConfig::default(),
        idem: TtlIdemConfig {
            ram_capacity: 2,
            ..TtlIdemConfig::default()
        },
        hlc_node_id: 1,
        initial_epoch: 1,
    };

    let store = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        disk_cfg.clone(),
        clock.clone(),
        1,
    )
    .expect("open initial DiskStore");
    let mut part = NamespacePartition::new(ns_cfg, store);

    let ns = NamespaceId::new(42);
    let scope = KeyScopeId::new(1);
    let idem_a = [0x11u8; 32];
    let idem_b = [0x22u8; 32];
    let idem_c = [0x33u8; 32];

    let out_a = part
        .put_data(
            ns,
            scope,
            b"acct-a",
            b"bal-100",
            Some(idem_a),
            b"ack-a",
            1_000,
        )
        .expect("put_data acct-a");
    let out_b = part
        .put_data(
            ns,
            scope,
            b"acct-b",
            b"bal-200",
            Some(idem_b),
            b"ack-b",
            1_001,
        )
        .expect("put_data acct-b");
    let out_c = part
        .put_data(
            ns,
            scope,
            b"acct-c",
            b"bal-300",
            Some(idem_c),
            b"ack-c",
            1_002,
        )
        .expect("put_data acct-c (forces idem_a spillover)");
    assert!(!out_a.duplicate && !out_b.duplicate && !out_c.duplicate);
    part.delete_data(ns, scope, b"acct-b", None, b"del-b", 1_003)
        .expect("delete_data acct-b");
    part.put_index(ns, b"by-owner:alice", b"acct-a", None, b"idx-ok", 1_004)
        .expect("put_index");

    // Schedule two due timers (100, 101) and one future timer (102).
    part.schedule_timer(
        TimerRecord::new(1_500, 100, ns, b"k-100".to_vec(), b"due-100".to_vec()),
        1_005,
    )
    .expect("schedule timer 100");
    part.schedule_timer(
        TimerRecord::new(1_600, 101, ns, b"k-101".to_vec(), b"due-101".to_vec()),
        1_005,
    )
    .expect("schedule timer 101");
    part.schedule_timer(
        TimerRecord::new(5_000, 102, ns, b"k-102".to_vec(), b"future-102".to_vec()),
        1_005,
    )
    .expect("schedule timer 102");

    // Fire due timers 100 and 101 at now_ms = 2_000.
    let mut fired_before_crash = Vec::new();
    let drain_rep = part
        .tick_timers(
            2_000,
            || 0,
            TimerBudgetConfig::default(),
            |rec| {
                fired_before_crash.push(rec.timer_id);
            },
        )
        .expect("tick_timers before crash");
    assert_eq!(drain_rep.fired, 2);
    assert_eq!(fired_before_crash, vec![100, 101]);

    let pre_crash_lsn = part.current_lsn();
    assert_eq!(
        part.store().checkpoint_manager().newest_sealed(),
        None,
        "test must crash before any DiskStore checkpoint seal exists"
    );

    // Simulate abrupt power cut without calling `freeze_boundary` or `step()`.
    drop(part);
    disk.crash();

    // Reopen DiskStore and NamespacePartition after crash.
    let reopened_store = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        disk_cfg,
        clock,
        2,
    )
    .expect("reopen DiskStore after uncheckpointed crash");
    let mut reopened = NamespacePartition::new(ns_cfg, reopened_store);

    assert!(
        reopened.current_lsn() >= pre_crash_lsn,
        "recovered LSN {} must not regress below pre-crash LSN {}",
        reopened.current_lsn(),
        pre_crash_lsn
    );
    assert_eq!(
        reopened.get_data(ns, scope, b"acct-a").unwrap(),
        Some(b"bal-100".to_vec())
    );
    assert_eq!(reopened.get_data(ns, scope, b"acct-b").unwrap(), None);
    assert_eq!(
        reopened.get_data(ns, scope, b"acct-c").unwrap(),
        Some(b"bal-300".to_vec())
    );
    assert_eq!(
        reopened.scan_index(ns, b"by-owner:").unwrap().len(),
        1,
        "acknowledged secondary index write must survive uncheckpointed crash"
    );

    // Idempotency keys (both spilled and RAM-ring) must suppress duplicates after crash.
    let dup_a = reopened
        .put_data(
            ns,
            scope,
            b"acct-a",
            b"wrong",
            Some(idem_a),
            b"wrong",
            2_010,
        )
        .unwrap();
    assert!(dup_a.duplicate && dup_a.reply == b"ack-a");
    let dup_c = reopened
        .put_data(
            ns,
            scope,
            b"acct-c",
            b"wrong",
            Some(idem_c),
            b"wrong",
            2_010,
        )
        .unwrap();
    assert!(dup_c.duplicate && dup_c.reply == b"ack-c");

    // Re-ticking at now_ms = 2_000 MUST NOT re-fire timers 100 or 101 (strictly exactly-once).
    let mut refired = Vec::new();
    let drain_after = reopened
        .tick_timers(
            2_000,
            || 0,
            TimerBudgetConfig::default(),
            |rec| {
                refired.push(rec.timer_id);
            },
        )
        .expect("tick_timers at 2_000 after crash");
    assert_eq!(drain_after.fired, 0);
    assert!(
        refired.is_empty(),
        "already-fired timers re-fired after crash: {refired:?}"
    );

    // Advancing past 5_000 fires remaining future timer 102 once.
    let mut fired_future = Vec::new();
    let drain_future = reopened
        .tick_timers(
            5_500,
            || 0,
            TimerBudgetConfig::default(),
            |rec| {
                fired_future.push(rec.timer_id);
            },
        )
        .expect("tick_timers at 5_500 after crash");
    assert_eq!(drain_future.fired, 1);
    assert_eq!(fired_future, vec![102]);
}

#[test]
fn namespace_ownership_and_read_only_fence_survive_crashes_during_and_after_migration() {
    use zr_cluster::FenceEpochError;
    use zr_core::StateStore;
    use zr_runtime::migrate_namespace;

    let tables = partition_tables();
    let disk_cfg = sim_disk_config(&tables, 64 << 20, 100_000);
    let make_ns_cfg = |node_id: u64| NamespacePartitionConfig {
        data_table: DATA_TABLE,
        index_table: INDEX_TABLE,
        timer_wheel: TimerWheelConfig::default(),
        idem: TtlIdemConfig::default(),
        hlc_node_id: node_id,
        initial_epoch: 1,
    };
    let open_part = |disk: &SimDisk, clock: &Arc<SimClock>, node_id: u64, wall_ms: u64| {
        let store = DiskStore::open(
            disk.dir("part"),
            disk.dir("dev"),
            &tables,
            disk_cfg.clone(),
            clock.clone(),
            wall_ms,
        )
        .expect("open DiskStore");
        NamespacePartition::new(make_ns_cfg(node_id), store)
    };
    let seal_checkpoint = |part: &mut NamespacePartition<DiskStore>| {
        part.store_mut().freeze_boundary(true, Vec::new());
        while part.store_mut().step().expect("step checkpoint") {}
        assert!(
            part.store().checkpoint_manager().newest_sealed().is_some(),
            "checkpoint must be sealed"
        );
    };

    let ns_a = NamespaceId::new(3051);
    let ns_b = NamespaceId::new(3052);
    let ns_c = NamespaceId::new(3053);
    let scope = KeyScopeId::new(1);

    // -------------------------------------------------------------------------
    // Case A: `migrate_namespace` succeeds; `source` seals a checkpoint (drop
    // persisted in runs) while `target` has NO checkpoint; both crash & restart.
    // Result: `target` is sole Active owner with 100% of data/indexes/timers/idem,
    // and `source` remains Dropped with target_hint preserved.
    // -------------------------------------------------------------------------
    {
        let clock = Arc::new(SimClock::new(0));
        let src_disk = SimDisk::new(30501, (*clock).clone());
        let dst_disk = SimDisk::new(30502, (*clock).clone());
        let mut src = open_part(&src_disk, &clock, 1, 1);
        let mut dst = open_part(&dst_disk, &clock, 2, 1);

        src.put_data(
            ns_a,
            scope,
            b"acct",
            b"bal-500",
            Some([0xA1; 32]),
            b"ok-a",
            1_000,
        )
        .unwrap();
        src.put_index(ns_a, b"owner:bob", b"acct", None, b"", 1_001)
            .unwrap();
        src.schedule_timer(
            TimerRecord::new(4_000, 11, ns_a, b"t11".to_vec(), b"p11".to_vec()),
            1_002,
        )
        .unwrap();

        let opts = NamespaceMigrationOptions {
            target_hint: Some("cell-b:7070".into()),
            now_ms: 1_100,
            source_sealer: None,
            source_dir: None,
            target_sealer: None,
            target_seal_settings: None,
            target_dir: None,
            target_run_boundary: 1,
        };
        migrate_namespace(&mut src, &mut dst, ns_a, &opts).unwrap();
        seal_checkpoint(&mut src);
        assert_eq!(dst.store().checkpoint_manager().newest_sealed(), None);

        drop(src);
        drop(dst);
        src_disk.crash();
        dst_disk.crash();

        let src_re = open_part(&src_disk, &clock, 1, 2);
        let mut dst_re = open_part(&dst_disk, &clock, 2, 2);
        assert_eq!(
            src_re.fence().namespace_state(ns_a),
            NamespaceLifecycleState::Dropped
        );
        assert!(src_re.dropped_namespaces().is_dropped(ns_a));
        assert_eq!(
            dst_re.fence().namespace_state(ns_a),
            NamespaceLifecycleState::Active
        );
        match src_re.get_data(ns_a, scope, b"acct").unwrap_err() {
            PartitionMigrationError::Fence(WriteFenceRefusal::Namespace(m)) => {
                assert_eq!(m.target_hint.as_deref(), Some("cell-b:7070"));
            }
            other => panic!("expected MovedOrFrozen on dropped source, got {other:?}"),
        }
        assert_eq!(
            dst_re.get_data(ns_a, scope, b"acct").unwrap().as_deref(),
            Some(b"bal-500".as_slice())
        );
        assert_eq!(dst_re.scan_index(ns_a, b"owner:").unwrap().len(), 1);
        let dup = dst_re
            .put_data(
                ns_a,
                scope,
                b"acct",
                b"wrong",
                Some([0xA1; 32]),
                b"wrong",
                1_200,
            )
            .unwrap();
        assert!(dup.duplicate && dup.reply == b"ok-a");
        let mut fired = Vec::new();
        dst_re
            .tick_timers(
                4_500,
                || 0,
                TimerBudgetConfig::default(),
                |r| fired.push(r.timer_id),
            )
            .unwrap();
        assert_eq!(fired, vec![11]);
    }

    // -------------------------------------------------------------------------
    // Case B: `migrate_namespace` succeeds; `target` seals a checkpoint while
    // `source` has NO checkpoint; `source` crashes & restarts.
    // Result: `source` recovers `Dropped` (never reverting to `Active`), so two
    // partitions never accept writes for the same tenant.
    // -------------------------------------------------------------------------
    {
        let clock = Arc::new(SimClock::new(0));
        let src_disk = SimDisk::new(30503, (*clock).clone());
        let dst_disk = SimDisk::new(30504, (*clock).clone());
        let mut src = open_part(&src_disk, &clock, 1, 1);
        let mut dst = open_part(&dst_disk, &clock, 2, 1);

        src.put_data(ns_b, scope, b"k", b"v1", None, b"", 1_000)
            .unwrap();
        let opts = NamespaceMigrationOptions {
            target_hint: Some("cell-b:7071".into()),
            now_ms: 1_050,
            source_sealer: None,
            source_dir: None,
            target_sealer: None,
            target_seal_settings: None,
            target_dir: None,
            target_run_boundary: 1,
        };
        migrate_namespace(&mut src, &mut dst, ns_b, &opts).unwrap();
        seal_checkpoint(&mut dst);
        assert_eq!(src.store().checkpoint_manager().newest_sealed(), None);

        drop(src);
        src_disk.crash();
        let mut src_re = open_part(&src_disk, &clock, 1, 2);

        assert_eq!(
            src_re.fence().namespace_state(ns_b),
            NamespaceLifecycleState::Dropped
        );
        assert!(src_re.dropped_namespaces().is_dropped(ns_b));
        assert!(
            src_re
                .put_data(ns_b, scope, b"k", b"split-brain", None, b"", 1_200)
                .is_err(),
            "restarted source must refuse writes to migrated namespace"
        );
        assert!(
            dst.put_data(ns_b, scope, b"k", b"v2", None, b"", 1_200)
                .is_ok(),
            "target remains sole Active writer"
        );
    }

    // -------------------------------------------------------------------------
    // Case C: Mid-migration crashes (after `freeze_namespace` before import,
    // and after `import_namespace` before `drop_namespace`) plus uncheckpointed
    // cluster-wide `ReadOnlyFence` persistence across crash/restart.
    // -------------------------------------------------------------------------
    {
        let clock = Arc::new(SimClock::new(0));
        let src_disk = SimDisk::new(30505, (*clock).clone());
        let dst_disk = SimDisk::new(30506, (*clock).clone());
        let mut src = open_part(&src_disk, &clock, 1, 1);
        let mut dst = open_part(&dst_disk, &clock, 2, 1);

        src.put_data(ns_c, scope, b"item", b"val-c", None, b"", 1_000)
            .unwrap();
        src.schedule_timer(
            TimerRecord::new(2_000, 99, ns_c, b"item".to_vec(), b"fire".to_vec()),
            1_001,
        )
        .unwrap();

        // Step 1: Freeze on `src`, then crash before importing onto `dst`.
        let freeze_lsn = src
            .freeze_namespace_durable(ns_c, Some("cell-b:7072".into()))
            .unwrap();
        drop(src);
        src_disk.crash();

        let mut src = open_part(&src_disk, &clock, 1, 2);
        assert_eq!(
            src.fence().namespace_state(ns_c),
            NamespaceLifecycleState::Frozen {
                freeze_lsn,
                target_hint: Some("cell-b:7072".into()),
            }
        );
        assert!(
            src.put_data(ns_c, scope, b"item", b"blocked", None, b"", 2_100)
                .is_err()
        );
        let mut fired_on_frozen = 0usize;
        src.tick_timers(
            2_500,
            || 0,
            TimerBudgetConfig::default(),
            |_| {
                fired_on_frozen += 1;
            },
        )
        .unwrap();
        assert_eq!(
            fired_on_frozen, 0,
            "frozen timer must stay suppressed after restart"
        );

        // Step 2: Export from `src` and import onto `dst`, then crash BOTH before `src.drop_namespace`.
        let snap = src.export_namespace(ns_c, 2_500, None).unwrap();
        dst.import_namespace(ns_c, &snap, &[], 2_500).unwrap();
        drop(src);
        drop(dst);
        src_disk.crash();
        dst_disk.crash();

        let mut src = open_part(&src_disk, &clock, 1, 3);
        let mut dst = open_part(&dst_disk, &clock, 2, 3);
        // At most one partition is Active (`dst` is Active; `src` is still Frozen, NOT Active!).
        assert!(matches!(
            src.fence().namespace_state(ns_c),
            NamespaceLifecycleState::Frozen { .. }
        ));
        assert_eq!(
            dst.fence().namespace_state(ns_c),
            NamespaceLifecycleState::Active
        );
        assert_eq!(
            dst.get_data(ns_c, scope, b"item").unwrap().as_deref(),
            Some(b"val-c".as_slice())
        );

        // Complete the deferred `drop_namespace` on `src`.
        src.drop_namespace(ns_c, None).unwrap();
        assert_eq!(
            src.fence().namespace_state(ns_c),
            NamespaceLifecycleState::Dropped
        );

        // Step 3: Fence `dst` read-only at epoch 7, crash without checkpoint, and restart.
        assert_eq!(dst.fence_read_only_durable(7).unwrap(), 7);
        drop(dst);
        dst_disk.crash();

        let mut dst = open_part(&dst_disk, &clock, 2, 4);
        assert!(dst.fence().read_only().is_fenced());
        assert_eq!(dst.fence().read_only().fenced_epoch(), Some(7));
        assert_eq!(
            dst.unfence_read_only(7),
            Err(FenceEpochError::StaleEpoch {
                requested_epoch: 7,
                current_epoch: 7,
            })
        );
        assert!(matches!(
            dst.put_data(ns_c, scope, b"item", b"blocked-ro", None, b"", 3_000),
            Err(PartitionMigrationError::Fence(WriteFenceRefusal::ReadOnly(
                FencedReadOnly { fenced_epoch: 7 }
            )))
        ));
        assert_eq!(
            dst.get_data(ns_c, scope, b"item").unwrap().as_deref(),
            Some(b"val-c".as_slice())
        );

        // Unfence at epoch 8, crash again without checkpoint, and verify monotonic epoch 8 persists.
        assert_eq!(dst.unfence_read_only_durable(8).unwrap(), 8);
        drop(dst);
        dst_disk.crash();

        let mut dst = open_part(&dst_disk, &clock, 2, 5);
        assert!(!dst.fence().read_only().is_fenced());
        assert_eq!(dst.fence().read_only().current_epoch(), 8);
        assert_eq!(
            dst.fence_read_only(7),
            Err(FenceEpochError::StaleEpoch {
                requested_epoch: 7,
                current_epoch: 8,
            })
        );
        dst.put_data(ns_c, scope, b"item", b"val-c2", None, b"", 3_500)
            .unwrap();
        assert_eq!(
            dst.get_data(ns_c, scope, b"item").unwrap().as_deref(),
            Some(b"val-c2".as_slice())
        );
    }
}

#[test]
fn seeded_vsr_fence_and_namespace_migration_under_network_and_disk_faults() {
    use zr_io::Faults;
    use zr_runtime::migrate_namespace;

    // 1. 3-replica VSR ClusterWorld enforcing `fence_read_only` / `unfence_read_only`
    //    under seeded network packet loss, duplication, and reordering (`NetFaults`).
    for seed in [0x0222_1581_u64, 0x0222_1582] {
        let mut cluster_cfg = ClusterConfig::new(seed, 3);
        cluster_cfg.net = NetFaults {
            latency: (50_000, 1_500_000),
            drop: (1, 12),
            duplicate: (1, 16),
            hold: (1, 10),
            max_hold: 10 * MS,
        };
        let mut world = ClusterWorld::served(cluster_cfg);
        for _ in 0..400 {
            if world.primary().is_some() {
                break;
            }
            world.advance(10 * MS);
        }
        let acct = Caller::key(b"fault-acct/1");

        let mut pre_done = false;
        for _attempt in 0..10 {
            if let Some(p) = world.primary() {
                let pre_tok = world
                    .submit_command(p, &acct, Some(IdemKey(1)), LedgerCommand::Deposit(250))
                    .unwrap();
                for _ in 0..200 {
                    if let Some(Outcome::Accepted { .. }) = world.take_outcome(pre_tok) {
                        pre_done = true;
                        break;
                    }
                    world.advance(10 * MS);
                }
                if pre_done {
                    break;
                }
            }
            world.advance(20 * MS);
        }
        assert!(
            pre_done,
            "seed {seed}: pre-fence deposit must commit under NetFaults"
        );

        // Fence read-only at epoch 9 while packets drop/duplicate/reorder.
        let mut fenced_ok = false;
        for _ in 0..20 {
            if let Some(p) = world.primary()
                && world.fence_read_only(p, 9).is_ok()
            {
                for _ in 0..200 {
                    world.advance(10 * MS);
                    let fenced_count = (0..3)
                        .filter(|&i| {
                            world.replica_fence(i).and_then(|f| f.fenced_epoch()) == Some(9)
                        })
                        .count();
                    if fenced_count >= 2 {
                        fenced_ok = true;
                        break;
                    }
                }
                if fenced_ok {
                    break;
                }
            }
            world.advance(20 * MS);
        }
        assert!(
            fenced_ok,
            "seed {seed}: quorum must enforce read-only fence epoch 9 under NetFaults"
        );

        // Crash and restart a replica while fenced under NetFaults; fence must hold!
        let cur_primary = world.primary().unwrap_or(0);
        let victim = (cur_primary + 1) % 3;
        world.crash(victim);
        world.advance(50 * MS);
        world.restart(victim);
        for _ in 0..200 {
            world.advance(15 * MS);
            if world.replica_fence(victim).and_then(|f| f.fenced_epoch()) == Some(9) {
                break;
            }
        }
        assert_eq!(
            world.replica_fence(victim).and_then(|f| f.fenced_epoch()),
            Some(9),
            "seed {seed}: restarted replica must recover fence epoch 9 under NetFaults"
        );

        // Unfence at epoch 10 and verify a post-unfence command commits cleanly.
        let mut unfenced_ok = false;
        for _ in 0..20 {
            if let Some(p) = world.primary()
                && world.unfence_read_only(p, 10).is_ok()
            {
                for _ in 0..200 {
                    world.advance(10 * MS);
                    let open_count = (0..3)
                        .filter(|&i| {
                            world
                                .replica_fence(i)
                                .is_some_and(|f| !f.is_fenced() && f.current_epoch() == 10)
                        })
                        .count();
                    if open_count >= 2 {
                        unfenced_ok = true;
                        break;
                    }
                }
                if unfenced_ok {
                    break;
                }
            }
            world.advance(20 * MS);
        }
        assert!(
            unfenced_ok,
            "seed {seed}: quorum must unfence at epoch 10 under NetFaults"
        );

        let mut post_committed = false;
        for _attempt in 0..10 {
            if let Some(p) = world.primary() {
                let tok = world
                    .submit_command(p, &acct, Some(IdemKey(100)), LedgerCommand::Deposit(50))
                    .unwrap();
                for _ in 0..200 {
                    if let Some(Outcome::Accepted { .. }) = world.take_outcome(tok) {
                        post_committed = true;
                        break;
                    }
                    world.advance(10 * MS);
                }
                if post_committed {
                    break;
                }
            }
            world.advance(20 * MS);
        }
        assert!(post_committed);
        let net_stats = world.report().net;
        assert!(
            net_stats.dropped > 0 || net_stats.duplicated > 0 || net_stats.held > 0,
            "seed {seed}: expected injected network faults"
        );
        world
            .settle(SETTLE)
            .expect("cluster converges cleanly after NetFaults sweep");
    }

    // 2. Seeded `SimDisk` write/sync/read fault sweep across `NamespacePartition`
    //    migrations: at most one partition is ever `Active` and zero data is lost.
    let tables = partition_tables();
    let disk_cfg = sim_disk_config(&tables, 64 << 20, 100_000);
    for seed in [0x0222_1583_u64, 0x0222_1584] {
        let clock = Arc::new(SimClock::new(0));
        let src_disk = SimDisk::new(seed, (*clock).clone());
        let dst_disk = SimDisk::new(seed ^ 0x7777, (*clock).clone());
        let ns_cfg = |node_id: u64| NamespacePartitionConfig {
            data_table: DATA_TABLE,
            index_table: INDEX_TABLE,
            timer_wheel: TimerWheelConfig::default(),
            idem: TtlIdemConfig::default(),
            hlc_node_id: node_id,
            initial_epoch: 1,
        };
        let open_clean = |d: &SimDisk, node_id: u64| {
            d.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            let s = DiskStore::open(
                d.dir("part"),
                d.dir("dev"),
                &tables,
                disk_cfg.clone(),
                clock.clone(),
                1,
            )
            .unwrap();
            NamespacePartition::new(ns_cfg(node_id), s)
        };

        let mut src = open_clean(&src_disk, 1);
        let mut dst = open_clean(&dst_disk, 2);
        let scope = KeyScopeId::new(1);
        for idx in 1..=8u128 {
            let ns = NamespaceId::new(idx);
            src.put_data(
                ns,
                scope,
                b"acct",
                format!("bal-{idx}").as_bytes(),
                None,
                b"",
                1_000,
            )
            .unwrap();
        }

        let faults = Faults {
            write_fail: (1, 10),
            sync_fail: (1, 12),
            crash_tear: (1, 2),
            crash_keep: (1, 2),
            latency: (0, 0),
            ..Faults::default()
        };
        let opts = NamespaceMigrationOptions {
            target_hint: Some("dst-cell:7070".into()),
            now_ms: 1_500,
            source_sealer: None,
            source_dir: None,
            target_sealer: None,
            target_seal_settings: None,
            target_dir: None,
            target_run_boundary: 1,
        };

        for idx in 1..=8u128 {
            let ns = NamespaceId::new(idx);
            let mut migrated = false;
            for _attempt in 0..64 {
                src_disk.set_faults(faults.clone());
                dst_disk.set_faults(faults.clone());
                match migrate_namespace(&mut src, &mut dst, ns, &opts) {
                    Ok(_) => {
                        migrated = true;
                        break;
                    }
                    Err(_) => {
                        drop(src);
                        drop(dst);
                        src_disk.crash();
                        dst_disk.crash();
                        src = open_clean(&src_disk, 1);
                        dst = open_clean(&dst_disk, 2);
                        let src_state = src.fence().namespace_state(ns);
                        let dst_state = dst.fence().namespace_state(ns);
                        let src_has_data = src_state != NamespaceLifecycleState::Dropped
                            && !src.is_importing(ns)
                            && src.get_data(ns, scope, b"acct").unwrap().is_some();
                        let dst_has_data = if dst.is_importing(ns) {
                            assert!(
                                dst.get_data(ns, scope, b"acct").is_err(),
                                "seed {seed} ns {idx}: importing tenant must remain unreadable after crash!"
                            );
                            false
                        } else {
                            dst_state != NamespaceLifecycleState::Dropped
                                && dst.get_data(ns, scope, b"acct").unwrap().is_some()
                        };
                        assert!(
                            src_has_data || dst_has_data,
                            "seed {seed} ns {idx}: namespace data lost from both partitions after crash!"
                        );
                        let src_active_owner =
                            src_has_data && src_state == NamespaceLifecycleState::Active;
                        let dst_active_owner =
                            dst_has_data && dst_state == NamespaceLifecycleState::Active;
                        assert!(
                            !(src_active_owner && dst_active_owner),
                            "seed {seed} ns {idx}: split-brain dual Active owners after faulted migration!"
                        );
                        // Reconcile partial progress cleanly once `dst` holds the authoritative copy.
                        if dst_has_data
                            && (dst_active_owner || src_state == NamespaceLifecycleState::Dropped)
                        {
                            if src_state != NamespaceLifecycleState::Dropped {
                                src.drop_namespace(ns, opts.target_hint.clone()).unwrap();
                            }
                            if matches!(dst_state, NamespaceLifecycleState::Frozen { .. }) {
                                dst.unfreeze_namespace_durable(ns).unwrap();
                            }
                            migrated = true;
                            break;
                        }
                    }
                }
            }
            assert!(
                migrated,
                "seed {seed} ns {idx}: migration did not converge within 64 faulted attempts"
            );
            assert_eq!(
                src.fence().namespace_state(ns),
                NamespaceLifecycleState::Dropped
            );
            assert!(!dst.is_importing(ns));
            assert_eq!(
                dst.fence().namespace_state(ns),
                NamespaceLifecycleState::Active
            );
            assert_eq!(
                dst.get_data(ns, scope, b"acct").unwrap().as_deref(),
                Some(format!("bal-{idx}").as_bytes())
            );
        }
    }
}

mod runtime_vsr_migration {
    use std::collections::{BTreeMap, VecDeque};
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use zr_base::{Entropy, NamespaceId, SimRng};
    use zr_cluster::NamespaceLifecycleState;
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, PartitionId,
        QueryCtx, RefusalCode, RoutingSeed, SnapshotCtx, TableId, TableSpec, Timer, TimerPlan,
        Timestamp,
    };
    use zr_io::{Faults, SimClock, SimDisk};
    use zr_runtime::{
        DirStorage, GroupConfig, Handle, Inbound, NamespaceMigrating, NamespaceStateSlice, Origin,
        Outcome, PeerLinks, ReplicaConfig, Runtime, RuntimeConfig, RuntimeMigrationAnswer,
        RuntimeMigrationCommand, RuntimeMigrationQuery, RuntimeMigrationRejection,
        RuntimeMigrationReply, drop_runtime_namespace, export_runtime_namespace,
        freeze_runtime_namespace, import_runtime_namespace, migrate_runtime_namespace,
        unfreeze_runtime_namespace,
    };

    const VSR_TABLE: TableId = TableId(1);
    const MS: u64 = 1_000_000;
    const PATIENCE: Duration = Duration::from_secs(20);

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn parse_ns_and_account(key: &[u8]) -> (NamespaceId, String) {
        let text = std::str::from_utf8(key).unwrap_or("ns0000/default");
        if let Some(rest) = text.strip_prefix("ns")
            && let Some((digits, acct)) = rest.split_once('/')
            && let Ok(n) = digits.parse::<u128>()
            && n > 0
        {
            return (NamespaceId::new(n), acct.to_owned());
        }
        (NamespaceId::new(u128::MAX), text.to_owned())
    }

    fn table_prefix_for_ns(ns: NamespaceId) -> Vec<u8> {
        let mut p = Vec::with_capacity(19);
        p.extend_from_slice(b"ns:");
        p.extend_from_slice(&ns.to_be_bytes());
        p
    }

    fn table_key_for(ns: NamespaceId, acct: &str) -> Vec<u8> {
        let mut k = table_prefix_for_ns(ns);
        k.extend_from_slice(acct.as_bytes());
        k
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum TenantCmd {
        Deposit(u64),
        ScheduleBonus {
            timer_id: u64,
            delay_ns: u64,
            amount: u64,
        },
        ApplyTimerBonus(u64),
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum TenantQuery {
        Balance,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum TenantFact {
        Deposited(u64),
        BonusScheduled {
            timer_id: u64,
            delay_ns: u64,
            amount: u64,
        },
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct TenantState {
        by_ns: BTreeMap<NamespaceId, BTreeMap<String, u64>>,
    }

    #[derive(Clone, Debug)]
    struct VsrTenantApp {
        tables: Vec<TableSpec>,
    }

    impl VsrTenantApp {
        fn new() -> Self {
            Self {
                tables: vec![TableSpec::records(VSR_TABLE, "ns_balances").filter_bits(10)],
            }
        }
    }

    impl App for VsrTenantApp {
        type Command = TenantCmd;
        type Query = TenantQuery;
        type Fact = TenantFact;
        type Reply = u64;
        type Answer = (u64, Option<u64>);
        type Rejection = String;
        type State = TenantState;

        fn init(&self, _partition: PartitionId) -> Self::State {
            TenantState::default()
        }

        fn tables(&self) -> &[TableSpec] {
            &self.tables
        }

        fn decide(
            &self,
            state: &Self::State,
            command: &Self::Command,
            ctx: &DecideCtx<'_>,
            facts: &mut Vec<Self::Fact>,
        ) -> Result<Self::Reply, Self::Rejection> {
            let (ns, acct) = parse_ns_and_account(ctx.key);
            let cur = state
                .by_ns
                .get(&ns)
                .and_then(|m| m.get(&acct))
                .copied()
                .unwrap_or(0);
            match *command {
                TenantCmd::Deposit(amount) | TenantCmd::ApplyTimerBonus(amount) => {
                    facts.push(TenantFact::Deposited(amount));
                    Ok(cur + amount)
                }
                TenantCmd::ScheduleBonus {
                    timer_id,
                    delay_ns,
                    amount,
                } => {
                    facts.push(TenantFact::BonusScheduled {
                        timer_id,
                        delay_ns,
                        amount,
                    });
                    Ok(cur)
                }
            }
        }

        fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
            let (ns, acct) = parse_ns_and_account(ctx.key);
            match *fact {
                TenantFact::Deposited(amount) => {
                    let entry = state
                        .by_ns
                        .entry(ns)
                        .or_default()
                        .entry(acct.clone())
                        .or_insert(0);
                    *entry += amount;
                    let tkey = table_key_for(ns, &acct);
                    ctx.store.put(VSR_TABLE, &tkey, &entry.to_be_bytes());
                }
                TenantFact::BonusScheduled {
                    timer_id,
                    delay_ns,
                    amount,
                } => {
                    let due = Timestamp(ctx.at.0.saturating_add(delay_ns));
                    ctx.timers.set(Timer::new(
                        timer_id,
                        due,
                        ctx.key.to_vec(),
                        amount.to_le_bytes().to_vec(),
                    ));
                }
            }
        }

        fn apply_timers(&self, fact: &Self::Fact, key: &[u8], timers: &mut TimerPlan) {
            if let TenantFact::BonusScheduled { timer_id, .. } = *fact {
                timers.set(timer_id, key.len(), 8);
            }
        }

        fn on_timer(&self, _state: &Self::State, timer: &Timer) -> Option<Self::Command> {
            if timer.payload.len() == 8 {
                let amount = u64::from_le_bytes(timer.payload[..8].try_into().ok()?);
                Some(TenantCmd::ApplyTimerBonus(amount))
            } else {
                None
            }
        }

        fn query(
            &self,
            state: &Self::State,
            _query: &Self::Query,
            ctx: &QueryCtx<'_>,
        ) -> Self::Answer {
            let (ns, acct) = parse_ns_and_account(ctx.key);
            let mem_bal = state
                .by_ns
                .get(&ns)
                .and_then(|m| m.get(&acct))
                .copied()
                .unwrap_or(0);
            let tkey = table_key_for(ns, &acct);
            let table_bal = match ctx.store.get(VSR_TABLE, &tkey) {
                Ok(Some(raw)) if raw.len() == 8 => {
                    Some(u64::from_be_bytes(raw.try_into().unwrap()))
                }
                Ok(_) => None,
                Err(_not_loaded) => None,
            };
            (mem_bal, table_bal)
        }

        fn prefetch_query(&self, _query: &Self::Query, key: &[u8], reads: &mut zr_core::ReadSet) {
            let (ns, acct) = parse_ns_and_account(key);
            reads.key(VSR_TABLE, &table_key_for(ns, &acct));
        }

        fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            match *fact {
                TenantFact::Deposited(amount) => {
                    out.push(1);
                    out.extend_from_slice(&amount.to_le_bytes());
                }
                TenantFact::BonusScheduled {
                    timer_id,
                    delay_ns,
                    amount,
                } => {
                    out.push(2);
                    out.extend_from_slice(&timer_id.to_le_bytes());
                    out.extend_from_slice(&delay_ns.to_le_bytes());
                    out.extend_from_slice(&amount.to_le_bytes());
                }
            }
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
            match bytes.first().copied() {
                Some(1) if bytes.len() == 9 => {
                    let amount = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
                    Ok(DecodeOutcome::Value(TenantFact::Deposited(amount)))
                }
                Some(2) if bytes.len() == 25 => {
                    let timer_id = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
                    let delay_ns = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
                    let amount = u64::from_le_bytes(bytes[17..25].try_into().unwrap());
                    Ok(DecodeOutcome::Value(TenantFact::BonusScheduled {
                        timer_id,
                        delay_ns,
                        amount,
                    }))
                }
                _ => Err(CodecError::new("corrupt TenantFact")),
            }
        }

        fn encode_reply(&self, reply: &Self::Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
            if bytes.len() != 8 {
                return Err(CodecError::new("corrupt TenantReply"));
            }
            Ok(DecodeOutcome::Value(u64::from_le_bytes(
                bytes.try_into().unwrap(),
            )))
        }

        fn snapshot(&self, state: &Self::State, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
            out.clear();
            out.extend_from_slice(&(state.by_ns.len() as u32).to_le_bytes());
            for (ns, accounts) in &state.by_ns {
                out.extend_from_slice(&ns.to_be_bytes());
                out.extend_from_slice(&(accounts.len() as u32).to_le_bytes());
                for (acct, bal) in accounts {
                    out.extend_from_slice(&(acct.len() as u32).to_le_bytes());
                    out.extend_from_slice(acct.as_bytes());
                    out.extend_from_slice(&bal.to_le_bytes());
                }
            }
            true
        }

        fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
            if bytes.len() < 4 {
                return Err(CodecError::new("truncated TenantState snapshot"));
            }
            let ns_count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
            let mut off = 4usize;
            let mut by_ns = BTreeMap::new();
            for _ in 0..ns_count {
                if off + 20 > bytes.len() {
                    return Err(CodecError::new("truncated ns header"));
                }
                let ns = NamespaceId::from_slice(&bytes[off..off + 16])
                    .ok_or_else(|| CodecError::new("invalid ns"))?;
                off += 16;
                let acct_count =
                    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
                off += 4;
                let mut map = BTreeMap::new();
                for _ in 0..acct_count {
                    if off + 4 > bytes.len() {
                        return Err(CodecError::new("truncated acct len"));
                    }
                    let alen = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
                    off += 4;
                    if off + alen + 8 > bytes.len() {
                        return Err(CodecError::new("truncated acct entry"));
                    }
                    let acct = std::str::from_utf8(&bytes[off..off + alen])
                        .map_err(|_| CodecError::new("invalid utf8 acct"))?
                        .to_owned();
                    off += alen;
                    let bal = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                    off += 8;
                    map.insert(acct, bal);
                }
                by_ns.insert(ns, map);
            }
            if off != bytes.len() {
                return Err(CodecError::new("trailing TenantState snapshot bytes"));
            }
            Ok(TenantState { by_ns })
        }
    }

    impl NamespaceStateSlice for VsrTenantApp {
        fn namespace_for_key(&self, key: &[u8], _tenant: &[u8]) -> NamespaceId {
            parse_ns_and_account(key).0
        }

        fn export_namespace_state(
            &self,
            state: &Self::State,
            namespace_id: NamespaceId,
            out: &mut Vec<u8>,
        ) {
            out.clear();
            let Some(accounts) = state.by_ns.get(&namespace_id) else {
                out.extend_from_slice(&0u32.to_le_bytes());
                return;
            };
            out.extend_from_slice(&(accounts.len() as u32).to_le_bytes());
            for (acct, bal) in accounts {
                out.extend_from_slice(&(acct.len() as u32).to_le_bytes());
                out.extend_from_slice(acct.as_bytes());
                out.extend_from_slice(&bal.to_le_bytes());
            }
        }

        fn validate_namespace_state(
            &self,
            _namespace_id: NamespaceId,
            bytes: &[u8],
        ) -> Result<(), CodecError> {
            let _ = decode_ns_accounts(bytes)?;
            Ok(())
        }

        fn import_namespace_state(
            &self,
            state: &mut Self::State,
            namespace_id: NamespaceId,
            bytes: &[u8],
        ) -> Result<(), CodecError> {
            let map = decode_ns_accounts(bytes)?;
            if map.is_empty() {
                state.by_ns.remove(&namespace_id);
            } else {
                state.by_ns.insert(namespace_id, map);
            }
            Ok(())
        }

        fn drop_namespace_state(&self, state: &mut Self::State, namespace_id: NamespaceId) {
            state.by_ns.remove(&namespace_id);
        }

        fn namespace_table_prefixes(&self, namespace_id: NamespaceId) -> Vec<(TableId, Vec<u8>)> {
            vec![(VSR_TABLE, table_prefix_for_ns(namespace_id))]
        }
    }

    fn decode_ns_accounts(bytes: &[u8]) -> Result<BTreeMap<String, u64>, CodecError> {
        if bytes.len() < 4 {
            return Err(CodecError::new("truncated namespace slice"));
        }
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let mut off = 4usize;
        let mut out = BTreeMap::new();
        for _ in 0..count {
            if off + 4 > bytes.len() {
                return Err(CodecError::new("truncated account len"));
            }
            let len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
            off += 4;
            if off + len + 8 > bytes.len() {
                return Err(CodecError::new("truncated account entry"));
            }
            let acct = std::str::from_utf8(&bytes[off..off + len])
                .map_err(|_| CodecError::new("invalid utf8 account"))?
                .to_owned();
            off += len;
            let bal = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            off += 8;
            out.insert(acct, bal);
        }
        if off != bytes.len() {
            return Err(CodecError::new("trailing bytes in namespace slice"));
        }
        Ok(out)
    }

    enum PeerSlot {
        Waiting(VecDeque<(u16, Bytes)>),
        Running(Arc<dyn Inbound>),
        Stopped,
    }

    struct LossyNet {
        nodes: Mutex<Vec<PeerSlot>>,
        cut: Mutex<Vec<bool>>,
        rng: Mutex<SimRng>,
        drop_pct: AtomicU32,
        dropped_packets: AtomicU32,
    }

    impl LossyNet {
        fn new(n: usize, seed: u64, drop_pct: u32) -> Arc<Self> {
            Arc::new(Self {
                nodes: Mutex::new((0..n).map(|_| PeerSlot::Waiting(VecDeque::new())).collect()),
                cut: Mutex::new(vec![false; n]),
                rng: Mutex::new(SimRng::new(seed)),
                drop_pct: AtomicU32::new(drop_pct),
                dropped_packets: AtomicU32::new(0),
            })
        }

        fn links(self: &Arc<Self>, me: u16) -> Arc<dyn PeerLinks> {
            Arc::new(LossyLinks {
                me,
                net: Arc::clone(self),
            })
        }

        fn set_drop_pct(&self, pct: u32) {
            self.drop_pct.store(pct, Ordering::SeqCst);
        }

        fn dropped_count(&self) -> u32 {
            self.dropped_packets.load(Ordering::SeqCst)
        }

        fn cut(&self, node: usize, isolated: bool) {
            lock(&self.cut)[node] = isolated;
        }

        fn prepare_restart(&self, node: usize) {
            lock(&self.nodes)[node] = PeerSlot::Waiting(VecDeque::new());
            lock(&self.cut)[node] = false;
        }
    }

    struct LossyLinks {
        me: u16,
        net: Arc<LossyNet>,
    }

    impl PeerLinks for LossyLinks {
        fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
            let waiting = {
                let mut nodes = lock(&self.net.nodes);
                let slot = &mut nodes[usize::from(self.me)];
                match std::mem::replace(slot, PeerSlot::Running(inbound.clone())) {
                    PeerSlot::Waiting(waiting) => waiting,
                    PeerSlot::Stopped => VecDeque::new(),
                    PeerSlot::Running(_) => return Err(io::Error::other("started twice")),
                }
            };
            for (version, msg) in waiting {
                inbound.deliver(version, msg);
            }
            Ok(())
        }

        fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
            Ok(())
        }

        fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
            {
                let cut = lock(&self.net.cut);
                if cut[usize::from(self.me)] || cut.get(usize::from(to)).is_none_or(|&c| c) {
                    return false;
                }
            }
            let pct = self.net.drop_pct.load(Ordering::Relaxed);
            if pct > 0 {
                let roll = lock(&self.net.rng).next_u64().unwrap() % 100;
                if roll < u64::from(pct) {
                    self.net.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
            let inbound = {
                let mut nodes = lock(&self.net.nodes);
                match nodes.get_mut(usize::from(to)) {
                    Some(PeerSlot::Running(inbound)) => inbound.clone(),
                    Some(PeerSlot::Waiting(waiting)) if waiting.len() < 4096 => {
                        waiting.push_back((version, message));
                        return true;
                    }
                    _ => return false,
                }
            };
            inbound.deliver(version, message);
            true
        }

        fn stop(&self) {
            lock(&self.net.nodes)[usize::from(self.me)] = PeerSlot::Stopped;
        }
    }

    fn tune_fast_vsr(c: &mut ReplicaConfig) {
        c.heartbeat = 20 * MS;
        c.election_timeout = 180 * MS;
        c.request_timeout = 15 * MS;
    }

    type MigratingTenantApp = NamespaceMigrating<VsrTenantApp>;

    struct VsrClusterRig {
        cluster_id: u64,
        seed: RoutingSeed,
        net: Arc<LossyNet>,
        disks: Vec<SimDisk>,
        nodes: Vec<Option<Runtime<MigratingTenantApp>>>,
    }

    impl VsrClusterRig {
        fn start(
            cluster_id: u64,
            seed_base: u64,
            routing_seed: RoutingSeed,
            drop_pct: u32,
        ) -> Self {
            let net = LossyNet::new(3, seed_base ^ 0x9E37_79B9, drop_pct);
            let mut disks = Vec::with_capacity(3);
            let mut nodes = Vec::with_capacity(3);
            for me in 0..3u16 {
                let disk = SimDisk::new(seed_base + u64::from(me), SimClock::new(0));
                disk.set_faults(Faults {
                    latency: (0, 0),
                    ..Faults::default()
                });
                let rt = Self::boot_replica(cluster_id, me, routing_seed, true, &disk, &net);
                disks.push(disk);
                nodes.push(Some(rt));
            }
            Self {
                cluster_id,
                seed: routing_seed,
                net,
                disks,
                nodes,
            }
        }

        fn boot_replica(
            cluster_id: u64,
            me: u16,
            routing_seed: RoutingSeed,
            new_group: bool,
            disk: &SimDisk,
            net: &Arc<LossyNet>,
        ) -> Runtime<MigratingTenantApp> {
            let mut gcfg = GroupConfig::new(cluster_id, me, 3, routing_seed);
            gcfg.new_group = new_group;
            gcfg.tune = tune_fast_vsr;
            Runtime::builder(NamespaceMigrating::new(VsrTenantApp::new()))
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 8;
                })
                .storage(DirStorage::new(disk.dir("node")))
                .group(gcfg, net.links(me))
                .start()
                .expect("start VSR replica runtime")
        }

        fn handles(&self) -> Vec<Handle<MigratingTenantApp>> {
            self.nodes
                .iter()
                .filter_map(|n| n.as_ref().map(Runtime::handle))
                .collect()
        }

        fn crash_node(&mut self, idx: usize) {
            self.net.cut(idx, true);
            self.disks[idx].set_faults(Faults {
                write_fail: (1, 1),
                sync_fail: (1, 1),
                latency: (0, 0),
                ..Faults::default()
            });
            if let Some(rt) = self.nodes[idx].take() {
                rt.shutdown();
            }
            self.disks[idx].crash();
        }

        fn restart_node(&mut self, idx: usize) {
            assert!(self.nodes[idx].is_none(), "node {idx} still running");
            self.disks[idx].set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            self.net.prepare_restart(idx);
            let rt = Self::boot_replica(
                self.cluster_id,
                idx as u16,
                self.seed,
                false,
                &self.disks[idx],
                &self.net,
            );
            self.nodes[idx] = Some(rt);
        }

        fn primary_index(&self) -> Option<usize> {
            for (idx, node) in self.nodes.iter().enumerate() {
                let Some(rt) = node else { continue };
                match rt
                    .handle()
                    .query(
                        b"ns0000/probe".to_vec(),
                        RuntimeMigrationQuery::NamespaceStatus {
                            namespace_id: NamespaceId::new(1),
                        },
                    )
                    .wait()
                {
                    Outcome::Answer { .. } => return Some(idx),
                    Outcome::Refused(refusal)
                        if refusal.code == RefusalCode::NotLeader
                            && let Some(leader) = refusal.leader =>
                    {
                        let leader_idx = usize::from(leader);
                        if self.nodes.get(leader_idx).is_some_and(Option::is_some) {
                            return Some(leader_idx);
                        }
                    }
                    _ => {}
                }
            }
            None
        }

        fn node_reader_get(&self, node_idx: usize, table: TableId, key: &[u8]) -> Option<Vec<u8>> {
            let reader = self.nodes[node_idx]
                .as_ref()?
                .handle()
                .reader(0)
                .expect("partition 0 reader");
            let view = reader.view().ok()?;
            let mut buf = Vec::new();
            if view.get(table, key, &mut buf).ok()? {
                Some(buf)
            } else {
                None
            }
        }

        fn exec_app_cmd(
            &self,
            key: &str,
            idem: u128,
            cmd: TenantCmd,
        ) -> Result<u64, RuntimeMigrationRejection<String>> {
            let deadline = Instant::now() + PATIENCE;
            let mut at = 0usize;
            loop {
                assert!(
                    Instant::now() < deadline,
                    "timed out executing {cmd:?} on key {key} in cluster {}",
                    self.cluster_id
                );
                let alive: Vec<_> = self
                    .nodes
                    .iter()
                    .enumerate()
                    .filter_map(|(i, n)| n.as_ref().map(|rt| (i, rt.handle())))
                    .collect();
                let (_, handle) = &alive[at % alive.len()];
                match handle
                    .command_from(
                        Origin::key(key),
                        Some(IdemKey(idem)),
                        RuntimeMigrationCommand::App(cmd.clone()),
                    )
                    .wait()
                {
                    Outcome::Accepted {
                        reply: RuntimeMigrationReply::App(v),
                        ..
                    } => return Ok(v),
                    Outcome::Rejected(rej) => return Err(rej),
                    Outcome::Refused(refusal)
                        if matches!(
                            refusal.code,
                            RefusalCode::NotLeader
                                | RefusalCode::Overloaded
                                | RefusalCode::Stopped
                                | RefusalCode::ShuttingDown
                        ) =>
                    {
                        if refusal.code == RefusalCode::NotLeader
                            && let Some(leader) = refusal.leader
                            && let Some(pos) = alive
                                .iter()
                                .position(|(orig_idx, _)| *orig_idx == usize::from(leader))
                        {
                            at = pos;
                        } else {
                            at = (at + 1) % alive.len();
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    other => panic!("unexpected app command outcome: {other:?}"),
                }
            }
        }

        fn query_app(&self, key: &str) -> RuntimeMigrationAnswer<(u64, Option<u64>)> {
            let deadline = Instant::now() + PATIENCE;
            let mut at = 0usize;
            loop {
                assert!(
                    Instant::now() < deadline,
                    "timed out querying {key} in cluster {}",
                    self.cluster_id
                );
                let alive: Vec<_> = self
                    .nodes
                    .iter()
                    .enumerate()
                    .filter_map(|(i, n)| n.as_ref().map(|rt| (i, rt.handle())))
                    .collect();
                let (_, handle) = &alive[at % alive.len()];
                match handle
                    .query(key, RuntimeMigrationQuery::App(TenantQuery::Balance))
                    .wait()
                {
                    Outcome::Answer { answer, .. } => return answer,
                    Outcome::Refused(refusal)
                        if matches!(
                            refusal.code,
                            RefusalCode::NotLeader
                                | RefusalCode::Overloaded
                                | RefusalCode::Stopped
                                | RefusalCode::ShuttingDown
                        ) =>
                    {
                        if refusal.code == RefusalCode::NotLeader
                            && let Some(leader) = refusal.leader
                            && let Some(pos) = alive
                                .iter()
                                .position(|(orig_idx, _)| *orig_idx == usize::from(leader))
                        {
                            at = pos;
                        } else {
                            at = (at + 1) % alive.len();
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    other => panic!("unexpected query outcome: {other:?}"),
                }
            }
        }

        fn query_status(&self, key: &str, ns: NamespaceId) -> NamespaceLifecycleState {
            let deadline = Instant::now() + PATIENCE;
            let mut at = 0usize;
            loop {
                assert!(Instant::now() < deadline, "timed out querying status");
                let alive = self.handles();
                match alive[at % alive.len()]
                    .query(
                        key,
                        RuntimeMigrationQuery::NamespaceStatus { namespace_id: ns },
                    )
                    .wait()
                {
                    Outcome::Answer {
                        answer: RuntimeMigrationAnswer::Status { state, .. },
                        ..
                    } => return state,
                    Outcome::Refused(_) => {
                        at = (at + 1) % alive.len();
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    other => panic!("unexpected status outcome: {other:?}"),
                }
            }
        }

        fn shutdown_all(mut self) {
            self.net.set_drop_pct(0);
            for idx in 0..self.nodes.len() {
                self.disks[idx].set_faults(Faults {
                    latency: (0, 0),
                    ..Faults::default()
                });
                if let Some(rt) = self.nodes[idx].take() {
                    rt.shutdown();
                }
            }
        }
    }

    #[test]
    fn runtime_vsr_groups_migrate_namespace_under_crashes_and_message_loss() {
        let mut cluster_a =
            VsrClusterRig::start(31_101, 0x311A_0000, RoutingSeed::from_bytes([0xA1; 16]), 12);
        let mut cluster_b =
            VsrClusterRig::start(31_102, 0x311B_0000, RoutingSeed::from_bytes([0xB2; 16]), 12);

        let ns_move = NamespaceId::new(1);
        let ns_stay_1 = NamespaceId::new(2);
        let ns_stay_2 = NamespaceId::new(3);

        let mut expected_move = BTreeMap::<String, u64>::new();
        let mut expected_stay_1 = BTreeMap::<String, u64>::new();
        let mut expected_stay_2 = BTreeMap::<String, u64>::new();
        let mut next_idem = 100u128;

        // 1. Populate moving and staying namespaces on Cluster A while VSR drops 12% of peer messages.
        for acct_idx in 0..4u64 {
            let acct = format!("acct-{acct_idx}");
            let amt_move = (acct_idx + 1) * 100;
            next_idem += 1;
            let got = cluster_a
                .exec_app_cmd(
                    &format!("ns0001/{acct}"),
                    next_idem,
                    TenantCmd::Deposit(amt_move),
                )
                .expect("deposit ns_move");
            *expected_move.entry(acct.clone()).or_insert(0) += amt_move;
            assert_eq!(got, expected_move[&acct]);

            let amt_s1 = (acct_idx + 1) * 50;
            next_idem += 1;
            let got_s1 = cluster_a
                .exec_app_cmd(
                    &format!("ns0002/{acct}"),
                    next_idem,
                    TenantCmd::Deposit(amt_s1),
                )
                .expect("deposit ns_stay_1");
            *expected_stay_1.entry(acct.clone()).or_insert(0) += amt_s1;
            assert_eq!(got_s1, expected_stay_1[&acct]);

            let amt_s2 = (acct_idx + 1) * 25;
            next_idem += 1;
            let got_s2 = cluster_a
                .exec_app_cmd(
                    &format!("ns0003/{acct}"),
                    next_idem,
                    TenantCmd::Deposit(amt_s2),
                )
                .expect("deposit ns_stay_2");
            *expected_stay_2.entry(acct.clone()).or_insert(0) += amt_s2;
            assert_eq!(got_s2, expected_stay_2[&acct]);
        }

        // Verify freeze -> unfreeze rollback restores writes cleanly before the real cutover.
        let handles_a = cluster_a.handles();
        let (_p, _flsn) = freeze_runtime_namespace(
            &handles_a,
            b"ns0001/acct-0",
            ns_move,
            Some("cluster-b".into()),
            IdemKey(900_001),
            PATIENCE,
        )
        .expect("initial freeze for rollback check");
        let frozen_err = cluster_a
            .exec_app_cmd("ns0001/acct-0", 900_002, TenantCmd::Deposit(1))
            .expect_err("frozen namespace must refuse writes");
        let moved_refusal = frozen_err.to_refusal().expect("MovedOrFrozen refusal");
        assert_eq!(moved_refusal.code, RefusalCode::Moved);
        assert_eq!(
            moved_refusal
                .route
                .as_deref()
                .and_then(|r| r.address.as_deref()),
            Some("cluster-b")
        );
        unfreeze_runtime_namespace(
            &handles_a,
            b"ns0001/acct-0",
            ns_move,
            IdemKey(900_003),
            PATIENCE,
        )
        .expect("unfreeze rollback");

        // Schedule a quick bonus timer on `ns_stay_1` (5 ms out so it fires on Cluster A).
        next_idem += 1;
        cluster_a
            .exec_app_cmd(
                "ns0002/acct-0",
                next_idem,
                TenantCmd::ScheduleBonus {
                    timer_id: 7002,
                    delay_ns: 5 * MS,
                    amount: 333,
                },
            )
            .expect("schedule staying durable timer");

        // 2. Crash Cluster A's primary (unclean power cut + SimDisk::crash) while packets drop,
        //    forcing a VSR election on Cluster A, then commit one more write on the new primary.
        let crash_a1 = cluster_a.primary_index().unwrap_or(0);
        cluster_a.crash_node(crash_a1);
        next_idem += 1;
        cluster_a
            .exec_app_cmd("ns0001/acct-3", next_idem, TenantCmd::Deposit(55))
            .expect("post-primary-crash deposit on Cluster A");
        *expected_move.get_mut("acct-3").unwrap() += 55;
        cluster_a.restart_node(crash_a1);

        // Schedule a pending durable bonus timer on `ns_move` right before freezing (4 s out so
        // heavy parallel test host load cannot fire it before freeze, while it still fires well
        // within PATIENCE after migrating to Cluster B).
        next_idem += 1;
        cluster_a
            .exec_app_cmd(
                "ns0001/acct-0",
                next_idem,
                TenantCmd::ScheduleBonus {
                    timer_id: 7001,
                    delay_ns: 4_000 * MS,
                    amount: 777,
                },
            )
            .expect("schedule migrating durable timer");

        // 3. Freeze `ns_move` on Cluster A and export its linearizable image under message loss,
        //    crashing a backup of Cluster A right between freeze and export while sibling
        //    namespaces keep committing on Cluster A.
        let handles_a = cluster_a.handles();
        let (src_part, freeze_lsn) = freeze_runtime_namespace(
            &handles_a,
            b"ns0001/acct-0",
            ns_move,
            Some("cluster-b".into()),
            IdemKey(910_001),
            PATIENCE,
        )
        .expect("freeze ns_move on Cluster A");
        assert!(freeze_lsn > Lsn::ZERO);

        // Sibling namespaces stay completely unblocked while `ns_move` is frozen!
        next_idem += 1;
        cluster_a
            .exec_app_cmd("ns0002/acct-1", next_idem, TenantCmd::Deposit(88))
            .expect("staying namespace write while ns_move is frozen");
        *expected_stay_1.get_mut("acct-1").unwrap() += 88;

        let crash_a2 = (crash_a1 + 1) % 3;
        cluster_a.crash_node(crash_a2);
        let export_handles_a = cluster_a.handles();
        let exported = export_runtime_namespace(
            &export_handles_a,
            b"ns0001/acct-0",
            ns_move,
            src_part,
            freeze_lsn,
            PATIENCE,
        )
        .expect("linearizable export from surviving quorum of Cluster A");
        assert!(exported.cutover_lsn >= freeze_lsn);
        assert_eq!(exported.table_rows.len(), 4);
        assert_eq!(exported.timers.len(), 1, "unfired timer 7001 must export");
        cluster_a.restart_node(crash_a2);

        // 4. Crash Cluster B's primary right before importing `exported` under 12% message loss,
        //    import onto Cluster B's surviving quorum, restart the crashed node, then crash
        //    Cluster B's NEW primary after import to prove VSR recovery of the imported state!
        // Warm Cluster B so a primary is elected before crashing it.
        next_idem += 1;
        cluster_b
            .exec_app_cmd("ns0099/warmup", next_idem, TenantCmd::Deposit(1))
            .expect("warmup Cluster B");
        let crash_b1 = cluster_b.primary_index().unwrap_or(0);
        cluster_b.crash_node(crash_b1);

        let wire_image = zr_runtime::RuntimeNamespaceImage::decode(&exported.encode())
            .expect("CRC-32C ZRNSIMG1 wire round-trip");
        let import_handles_b = cluster_b.handles();
        let (_dst_part, import_lsn) = import_runtime_namespace(
            &import_handles_b,
            b"ns0001/acct-0",
            wire_image,
            IdemKey(910_002),
            PATIENCE,
        )
        .expect("replicated ImportNamespace on Cluster B under crash + message loss");
        assert!(import_lsn > Lsn::ZERO);
        cluster_b.restart_node(crash_b1);

        // Complete DropNamespace on Cluster A.
        let drop_handles_a = cluster_a.handles();
        let (_drop_part, drop_lsn) = drop_runtime_namespace(
            &drop_handles_a,
            b"ns0001/acct-0",
            ns_move,
            Some("cluster-b".into()),
            IdemKey(910_003),
            PATIENCE,
        )
        .expect("replicated DropNamespace on Cluster A");
        assert!(drop_lsn > freeze_lsn);

        // Crash Cluster B's active primary AFTER import and force standby promotion (`ZRNS0001`
        // snapshot duplication + restore) on Cluster B!
        let crash_b2 = cluster_b.primary_index().unwrap_or((crash_b1 + 1) % 3);
        cluster_b.crash_node(crash_b2);

        // Post-migration write to `ns_move` on Cluster B's promoted primary!
        next_idem += 1;
        cluster_b
            .exec_app_cmd("ns0001/acct-2", next_idem, TenantCmd::Deposit(222))
            .expect("post-migration write on Cluster B after primary crash");
        *expected_move.get_mut("acct-2").unwrap() += 222;
        cluster_b.restart_node(crash_b2);

        // Ensure packet loss actually dropped VSR traffic during the migration!
        assert!(
            cluster_a.net.dropped_count() > 0 && cluster_b.net.dropped_count() > 0,
            "seeded lossy peer network must drop VSR messages on both groups (a={}, b={})",
            cluster_a.net.dropped_count(),
            cluster_b.net.dropped_count()
        );

        // 5. Heal message loss, wait for both durable timers (`7002` on Cluster A for `ns_stay_1`
        //    and migrated `7001` on Cluster B for `ns_move`) to fire once, and verify all state
        //    read through both Runtimes (`Handle::query` AND `Handle::reader`).
        cluster_a.net.set_drop_pct(0);
        cluster_b.net.set_drop_pct(0);
        *expected_stay_1.get_mut("acct-0").unwrap() += 333;
        *expected_move.get_mut("acct-0").unwrap() += 777;

        let timer_deadline = Instant::now() + PATIENCE;
        loop {
            let b_ans = cluster_b.query_app("ns0001/acct-0");
            let a_ans = cluster_a.query_app("ns0002/acct-0");
            if b_ans
                == RuntimeMigrationAnswer::App((
                    expected_move["acct-0"],
                    Some(expected_move["acct-0"]),
                ))
                && a_ans
                    == RuntimeMigrationAnswer::App((
                        expected_stay_1["acct-0"],
                        Some(expected_stay_1["acct-0"]),
                    ))
            {
                break;
            }
            assert!(
                Instant::now() < timer_deadline,
                "timed out waiting for migrated and staying timers to fire: b={b_ans:?}, a={a_ans:?}"
            );
            std::thread::sleep(Duration::from_millis(15));
        }

        // Verify Cluster A: `ns_move` is Dropped (`Moved` with `target_hint = "cluster-b"` on both
        // writes and queries, and `Handle::reader(0)` sees zero table rows for `ns_move`), while
        // `ns_stay_1` and `ns_stay_2` match every acknowledged write in both `query` and `reader`.
        assert_eq!(
            cluster_a.query_status("ns0001/acct-0", ns_move),
            NamespaceLifecycleState::Dropped
        );
        match cluster_a.query_app("ns0001/acct-0") {
            RuntimeMigrationAnswer::Moved(moved) => {
                assert_eq!(moved.namespace_id, ns_move);
                assert_eq!(moved.target_hint.as_deref(), Some("cluster-b"));
                assert_eq!(moved.to_refusal().code, RefusalCode::Moved);
            }
            other => panic!("expected Moved answer on Cluster A after drop, got {other:?}"),
        }
        let late_write_err = cluster_a
            .exec_app_cmd("ns0001/acct-0", 999_999, TenantCmd::Deposit(1))
            .expect_err("dropped namespace on Cluster A must refuse late writes");
        assert_eq!(
            late_write_err.to_refusal().unwrap().code,
            RefusalCode::Moved
        );

        let a_primary = cluster_a.primary_index().expect("Cluster A primary");
        for acct_idx in 0..4u64 {
            let acct = format!("acct-{acct_idx}");
            assert_eq!(
                cluster_a.node_reader_get(a_primary, VSR_TABLE, &table_key_for(ns_move, &acct)),
                None,
                "Cluster A table row for dropped ns_move/{acct} must be deleted"
            );

            let want_s1 = expected_stay_1[&acct];
            assert_eq!(
                cluster_a.query_app(&format!("ns0002/{acct}")),
                RuntimeMigrationAnswer::App((want_s1, Some(want_s1)))
            );
            assert_eq!(
                cluster_a
                    .node_reader_get(a_primary, VSR_TABLE, &table_key_for(ns_stay_1, &acct))
                    .as_deref(),
                Some(want_s1.to_be_bytes().as_slice())
            );

            let want_s2 = expected_stay_2[&acct];
            assert_eq!(
                cluster_a.query_app(&format!("ns0003/{acct}")),
                RuntimeMigrationAnswer::App((want_s2, Some(want_s2)))
            );
            assert_eq!(
                cluster_a
                    .node_reader_get(a_primary, VSR_TABLE, &table_key_for(ns_stay_2, &acct))
                    .as_deref(),
                Some(want_s2.to_be_bytes().as_slice())
            );
        }

        // Verify Cluster B: `ns_move` is Active and every account's balance matches in both
        // linearizable `Handle::query` and `Handle::reader(0)` across all 3 caught-up replicas!
        assert_eq!(
            cluster_b.query_status("ns0001/acct-0", ns_move),
            NamespaceLifecycleState::Active
        );
        for acct_idx in 0..4u64 {
            let acct = format!("acct-{acct_idx}");
            let want = expected_move[&acct];
            assert_eq!(
                cluster_b.query_app(&format!("ns0001/{acct}")),
                RuntimeMigrationAnswer::App((want, Some(want)))
            );
        }

        // Wait for all 3 replicas of Cluster B (including restarted replicas) to catch up their
        // table readers and verify every replica's `Handle::reader(0)` serves the migrated rows!
        let catchup_deadline = Instant::now() + PATIENCE;
        for node_idx in 0..3 {
            loop {
                let all_match = (0..4u64).all(|acct_idx| {
                    let acct = format!("acct-{acct_idx}");
                    let want = expected_move[&acct];
                    cluster_b
                        .node_reader_get(node_idx, VSR_TABLE, &table_key_for(ns_move, &acct))
                        .as_deref()
                        == Some(want.to_be_bytes().as_slice())
                });
                if all_match {
                    break;
                }
                assert!(
                    Instant::now() < catchup_deadline,
                    "Cluster B replica {node_idx} did not catch up migrated table rows"
                );
                std::thread::sleep(Duration::from_millis(15));
            }
        }

        // 6. Also exercise the end-to-end `migrate_runtime_namespace` coordinator directly on
        //    `ns_stay_2` (`NamespaceId(3)`) under renewed 10% VSR packet loss!
        cluster_a.net.set_drop_pct(10);
        cluster_b.net.set_drop_pct(10);
        let report = migrate_runtime_namespace(
            &cluster_a.handles(),
            &cluster_b.handles(),
            b"ns0003/acct-0",
            ns_stay_2,
            Some("cluster-b".into()),
            0x3333_4444_5555_6666,
            PATIENCE,
        )
        .expect("end-to-end migrate_runtime_namespace coordinator");
        assert_eq!(report.namespace_id, ns_stay_2);
        assert_eq!(report.table_rows, 4);
        assert_eq!(report.timers, 0);
        assert!(report.export_lsn >= report.freeze_lsn);
        assert!(report.drop_lsn > report.freeze_lsn);
        assert!(report.import_lsn > Lsn::ZERO);

        cluster_a.net.set_drop_pct(0);
        cluster_b.net.set_drop_pct(0);
        assert_eq!(
            cluster_a.query_status("ns0003/acct-0", ns_stay_2),
            NamespaceLifecycleState::Dropped
        );
        assert_eq!(
            cluster_b.query_status("ns0003/acct-0", ns_stay_2),
            NamespaceLifecycleState::Active
        );
        for acct_idx in 0..4u64 {
            let acct = format!("acct-{acct_idx}");
            let want_s2 = expected_stay_2[&acct];
            assert_eq!(
                cluster_b.query_app(&format!("ns0003/{acct}")),
                RuntimeMigrationAnswer::App((want_s2, Some(want_s2)))
            );
        }

        cluster_a.shutdown_all();
        cluster_b.shutdown_all();
    }
}
