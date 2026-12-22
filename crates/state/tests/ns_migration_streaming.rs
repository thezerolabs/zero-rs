//! Integration tests for streaming namespace export, bounded-batch import
//! under an invisible-until-complete marker, trailer-failure rollback, and
//! `O(N_tenant)` paged namespace purge (issue #346).

use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use zero_rs_state::MemStore;
use zero_rs_state::block::Op;
use zero_rs_state::disk::{DiskStore, DiskStoreConfig, settings_for_tables};
use zero_rs_state::format::{FileId, Parity, Settings};
use zero_rs_state::idem_store::{
    IDEM_EXP_END, IDEM_EXP_PREFIX, IDEM_KEY_PREFIX, IDEM_TABLE_ID, IdemRecord, TtlIdemConfig,
    TtlIdempotencyStore, encode_idem_exp_key, encode_idem_key, idem_table_spec,
};
use zero_rs_state::ns_migration::{
    DroppedNamespaces, NS_IMPORT_MARKER_PREFIX, NamespaceBatchImporter, NamespaceExportConfig,
    NamespaceImportOptions, NamespaceMigrationError, NamespaceSnapshotChunk, decode_ns_index_key,
    drop_namespace, encode_ns_data_key, encode_ns_data_tombstone_key, encode_ns_index_key,
    encode_ns_internal_key, export_namespace_snapshot,
    export_namespace_snapshot_stream_with_budget, import_namespace_snapshot_stream,
    is_namespace_importing, verify_namespace_snapshot,
};
use zero_rs_state::prefix_index::PrefixMemTable;
use zero_rs_state::run::{RunBuilder, RunSpec};
use zero_rs_state::sealed_block::{
    BlockContext, BlockScope, BlockSealError, BlockSealHeader, BlockSealer, SEALED_BLOCK_OVERHEAD,
};
use zero_rs_state::timer_wheel::{
    DiskTimerWheel, TIMER_TABLE_ID, TimerBudgetConfig, TimerRecord, TimerWheelConfig,
    timer_table_spec,
};
use zr_base::{HlcTimestamp, KeyScopeId, NamespaceId};
use zr_core::{
    KeyRange, Lsn, NotLoaded, StateStore, StateVersion, StateWrite, StoreError, TableId, TableSpec,
};
use zr_io::{SimClock, SimDisk};

const DATA_TABLE: TableId = TableId(1);
const IDX_TABLE: TableId = TableId(2);

fn migration_tables() -> Vec<TableSpec> {
    vec![
        TableSpec::records(DATA_TABLE, "data").filter_bits(10),
        TableSpec::records(IDX_TABLE, "idx").filter_bits(10),
        timer_table_spec(TIMER_TABLE_ID),
        idem_table_spec(IDEM_TABLE_ID),
    ]
}

fn open_disk_store(table_bytes: u64) -> DiskStore {
    let tables = migration_tables();
    let settings = settings_for_tables(
        &tables,
        Settings {
            block_size: 4096,
            table_bytes,
            snapshot_every: 1_000_000,
            tier_ratio: 4,
            piece_bytes: 64 * 1024,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    let config = DiskStoreConfig {
        settings,
        stated_device_rate: Some(1_000_000_000),
        cache_account_bytes: 64 << 20,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    };
    let clock = SimClock::new(1_000);
    let disk = SimDisk::new(4096, clock.clone());
    let root = disk.dir("store");
    let dev = disk.dir("dev");
    DiskStore::open(root, dev, &tables, config, Arc::new(clock), 1_000).expect("open DiskStore")
}

/// Simple deterministic XOR block sealer for testing sealed run streaming merges.
struct XorSealer {
    salt: u8,
}

impl BlockSealer for XorSealer {
    fn seal_block(
        &self,
        scope: BlockScope,
        _ctx: BlockContext,
        plain: &[u8],
    ) -> Result<Vec<u8>, BlockSealError> {
        let header = BlockSealHeader::new(scope.namespace_id, scope.key_scope, 1, 1);
        let h = header.encode_framed();
        let pad = SEALED_BLOCK_OVERHEAD - h.len();
        let mut out = Vec::with_capacity(SEALED_BLOCK_OVERHEAD + plain.len());
        out.extend_from_slice(&h);
        let mask = (scope.namespace_id.get() as u8) ^ self.salt;
        let nonce_len = 12usize.min(pad);
        out.extend(std::iter::repeat_n(0x11u8, nonce_len));
        for &b in plain {
            out.push(b ^ mask);
        }
        out.extend(std::iter::repeat_n(0x22u8, pad - nonce_len));
        Ok(out)
    }

    fn open_block(
        &self,
        _ctx: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError> {
        let (header, rest) = BlockSealHeader::decode_framed(sealed)?;
        let pad = SEALED_BLOCK_OVERHEAD - header.encode_framed().len();
        let nonce_len = 12usize.min(pad);
        let ct = &rest[nonce_len..nonce_len + out.len()];
        let mask = (header.namespace_id.get() as u8) ^ self.salt;
        for (dst, &src) in out.iter_mut().zip(ct) {
            *dst = src ^ mask;
        }
        Ok(header)
    }

    fn needs_reencrypt(&self, _header: &BlockSealHeader) -> bool {
        false
    }

    fn active_gen(&self, _scope: BlockScope) -> Result<u32, BlockSealError> {
        Ok(1)
    }
}

/// Spy wrapper counting entries visited by `StateVersion::range` on `IDEM_TABLE_ID`
/// and specifically under `idem_exp:`.
struct CountingVersion {
    inner: Arc<dyn StateVersion>,
    idem_range_visits: Arc<AtomicUsize>,
    idem_exp_visits: Arc<AtomicUsize>,
}

impl StateVersion for CountingVersion {
    fn position(&self) -> Lsn {
        self.inner.position()
    }

    fn kept(&self, older: Lsn) -> u64 {
        self.inner.kept(older)
    }

    fn get_in_memory(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        self.inner.get_in_memory(table, key)
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError> {
        self.inner.get(table, key, out)
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        let lo_is_exp = match range.start() {
            Bound::Included(b) | Bound::Excluded(b) => b.starts_with(IDEM_EXP_PREFIX),
            Bound::Unbounded => false,
        };
        let rv = self.idem_range_visits.clone();
        let ev = self.idem_exp_visits.clone();
        self.inner.range(table, range, limit, &mut |k, v| {
            if table == IDEM_TABLE_ID {
                rv.fetch_add(1, Ordering::Relaxed);
                if lo_is_exp || k.starts_with(IDEM_EXP_PREFIX) {
                    ev.fetch_add(1, Ordering::Relaxed);
                }
            }
            visit(k, v);
        })
    }
}

struct CountingStore {
    inner: MemStore,
    idem_range_visits: Arc<AtomicUsize>,
    idem_exp_visits: Arc<AtomicUsize>,
}

impl CountingStore {
    fn new(inner: MemStore) -> Self {
        Self {
            inner,
            idem_range_visits: Arc::new(AtomicUsize::new(0)),
            idem_exp_visits: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn reset_counts(&self) {
        self.idem_range_visits.store(0, Ordering::Relaxed);
        self.idem_exp_visits.store(0, Ordering::Relaxed);
    }

    fn idem_visits(&self) -> usize {
        self.idem_range_visits.load(Ordering::Relaxed)
    }

    fn idem_exp_visits(&self) -> usize {
        self.idem_exp_visits.load(Ordering::Relaxed)
    }
}

impl StateStore for CountingStore {
    fn tables(&self) -> &[TableSpec] {
        self.inner.tables()
    }

    fn recorded(&self) -> Option<&[TableSpec]> {
        self.inner.recorded()
    }

    fn position(&self) -> Lsn {
        self.inner.position()
    }

    fn record(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
        self.inner.record(lsn)
    }

    fn record_durable(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
        self.inner.record_durable(lsn)
    }

    fn commit_durable(&mut self) -> Result<(), StoreError> {
        self.inner.commit_durable()
    }

    fn publish(&mut self) -> Option<Arc<dyn StateVersion>> {
        self.inner.publish()
    }

    fn version(&self) -> Arc<dyn StateVersion> {
        Arc::new(CountingVersion {
            inner: self.inner.version(),
            idem_range_visits: self.idem_range_visits.clone(),
            idem_exp_visits: self.idem_exp_visits.clone(),
        })
    }

    fn wanted(&self) -> bool {
        self.inner.wanted()
    }

    fn checkpoint_bytes(&self) -> u64 {
        self.inner.checkpoint_bytes()
    }

    fn step(&mut self) -> Result<bool, StoreError> {
        self.inner.step()
    }

    fn must_wait(&self) -> bool {
        self.inner.must_wait()
    }

    fn checkpoint(&mut self, out: &mut Vec<u8>) -> Result<(), StoreError> {
        self.inner.checkpoint(out)
    }

    fn restore(&mut self, at: Lsn, bytes: &[u8]) -> Result<usize, StoreError> {
        self.inner.restore(at, bytes)
    }
}

#[test]
fn disk_store_streams_exports_imports_and_purges_16mib_tenant_within_tight_budget() {
    // 512 KiB memtable budget; tenant exceeds 16 MiB total state across all 4 categories.
    const MEMTABLE_BUDGET: u64 = 512 * 1024;
    const STREAM_BUDGET: usize = 256 * 1024;
    const BATCH_BYTES: usize = 512 * 1024;
    const BATCH_ENTRIES: usize = 256;

    let mut src = open_disk_store(MEMTABLE_BUDGET);
    let mut src_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
    let mut src_idem = TtlIdempotencyStore::new(TtlIdemConfig {
        ram_capacity: 16,
        ttl_ms: 600_000,
        ..TtlIdemConfig::default()
    });

    let ns_big = NamespaceId::new(101);
    let ns_other = NamespaceId::new(202);
    let sc1 = KeyScopeId::new(1);
    let sc2 = KeyScopeId::new(2);
    let sc3 = KeyScopeId::new(3);
    let scopes = [sc1, sc2, sc3];

    let now_ms = 10_000u64;

    // 1. Data: 640 records * 16 KiB = 10 MiB across 3 key scopes.
    let val_16k = vec![0x5Au8; 16 * 1024];
    for batch_start in (0..640usize).step_by(16) {
        let next_lsn = Lsn(src.position().0 + 1);
        let w = src.record_durable(next_lsn).unwrap();
        for i in batch_start..(batch_start + 16) {
            let sc = scopes[i % scopes.len()];
            let mut v = val_16k.clone();
            v[0] = (i & 0xFF) as u8;
            v[1] = ((i >> 8) & 0xFF) as u8;
            w.put(
                DATA_TABLE,
                &encode_ns_data_key(ns_big, sc, format!("k-{i:05}").as_bytes()),
                &v,
            );
        }
        src.commit_durable().unwrap();
        while src.step().unwrap() {}
    }
    // Neighboring tenant data.
    {
        let next_lsn = Lsn(src.position().0 + 1);
        let w = src.record_durable(next_lsn).unwrap();
        w.put(
            DATA_TABLE,
            &encode_ns_data_key(ns_other, sc1, b"stay"),
            b"neighbor-data",
        );
        src.commit_durable().unwrap();
    }

    // 2. Secondary indexes: 256 records * 8 KiB = 2 MiB.
    let idx_8k = vec![0x3Cu8; 8 * 1024];
    for batch_start in (0..256usize).step_by(16) {
        let next_lsn = Lsn(src.position().0 + 1);
        let w = src.record_durable(next_lsn).unwrap();
        for i in batch_start..(batch_start + 16) {
            let mut v = idx_8k.clone();
            v[0] = (i & 0xFF) as u8;
            w.put(
                IDX_TABLE,
                &encode_ns_index_key(ns_big, format!("email:{i:05}").as_bytes()),
                &v,
            );
        }
        src.commit_durable().unwrap();
        while src.step().unwrap() {}
    }

    // 3. Durable timers: 256 timers * 8 KiB = 2 MiB (first 32 already due at `now_ms`).
    let timer_8k = vec![0x77u8; 8 * 1024];
    for batch_start in (0..256usize).step_by(16) {
        let batch: Vec<TimerRecord> = (batch_start..batch_start + 16)
            .map(|i| {
                let fire_at = if i < 32 {
                    now_ms - 100 + i as u64
                } else {
                    now_ms + 300_000 + i as u64
                };
                let mut payload = timer_8k.clone();
                payload[0] = (i & 0xFF) as u8;
                TimerRecord::new(
                    fire_at,
                    1_000 + i as u64,
                    ns_big,
                    format!("rt-{i}").into_bytes(),
                    payload,
                )
            })
            .collect();
        src_wheel.schedule_batch(&mut src, now_ms, batch).unwrap();
        while src.step().unwrap() {}
    }
    // Neighboring tenant due timer on source (and later on target).
    src_wheel
        .schedule(
            &mut src,
            now_ms,
            TimerRecord::new(
                now_ms - 50,
                99_999,
                ns_other,
                b"nb".to_vec(),
                b"nb-t".to_vec(),
            ),
        )
        .unwrap();

    // 4. Idempotency records: 320 records * 8 KiB = 2.5 MiB (mostly spilled!).
    let reply_8k = vec![0xE1u8; 8 * 1024];
    let mut idem_recs: Vec<IdemRecord> = Vec::with_capacity(320);
    for i in 0..320usize {
        let mut key_32 = [0u8; 32];
        key_32[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let mut reply = reply_8k.clone();
        reply[0] = (i & 0xFF) as u8;
        idem_recs.push(IdemRecord {
            namespace_id: ns_big,
            key_32,
            lsn: Lsn(5_000 + i as u64),
            expires_at_ms: now_ms + 600_000,
            reply,
        });
    }
    for chunk in idem_recs.chunks(32) {
        src_idem.import_batch(&mut src, chunk, now_ms).unwrap();
        while src.step().unwrap() {}
    }
    // Also place one hot RAM ring entry for `ns_big`.
    let mut hot_key = [0xFFu8; 32];
    hot_key[0] = 0xAA;
    src_idem
        .record(&mut src, ns_big, hot_key, Lsn(9_000), b"hot-reply", now_ms)
        .unwrap();
    while src.step().unwrap() {}

    // Total tenant payload is > 16.5 MiB (10 + 2 + 2 + 2.5 MiB).
    let export_cfg = NamespaceExportConfig {
        data_table: Some(DATA_TABLE),
        index_table: Some(IDX_TABLE),
        sealed_runs: &[],
        sealer: None,
        index_memtables: &[],
        now_ms,
        cutover_lsn: src.position().0,
        hlc_ts: HlcTimestamp::new(now_ms * 1_000, 0, 1),
    };

    // Prepare target DiskStore with tight 512 KiB memtable budget and an existing neighbor.
    let mut dst = open_disk_store(MEMTABLE_BUDGET);
    let mut dst_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
    let mut dst_idem = TtlIdempotencyStore::new(TtlIdemConfig {
        ram_capacity: 16,
        ttl_ms: 600_000,
        ..TtlIdemConfig::default()
    });
    dst_wheel
        .schedule(
            &mut dst,
            now_ms,
            TimerRecord::new(
                now_ms - 10,
                77_777,
                ns_other,
                b"nb".to_vec(),
                b"fire-me".to_vec(),
            ),
        )
        .unwrap();

    // Stream export directly into push-based NamespaceBatchImporter without collecting the snapshot.
    let mut chunk_count = 0usize;
    let mut saw_mid_import_visibility_check = false;
    let mut max_dst_memtable_bytes = 0u64;
    let mut original_trailer = None;
    let mut import_err: Option<NamespaceMigrationError> = None;

    let stub_header = zero_rs_state::ns_migration::NamespaceSnapshotHeader {
        namespace_id: ns_big,
        cutover_lsn: export_cfg.cutover_lsn,
        hlc_ts: export_cfg.hlc_ts,
        key_scopes: vec![sc1, sc2, sc3],
        record_count: 640,
        timer_count: 256,
        idem_count: 321,
        index_count: 256,
    };
    let imp = NamespaceBatchImporter::begin(
        ns_big,
        stub_header,
        &mut dst,
        &mut dst_wheel,
        NamespaceImportOptions {
            max_batch_bytes: BATCH_BYTES,
            max_batch_entries: BATCH_ENTRIES,
        },
    )
    .unwrap();
    // Note: since we want exact header matching without pre-collecting, run a header
    // pass or abort the stub importer and verify streaming with exact header from Pass 1:
    imp.abort(&mut dst, &mut dst_wheel, &mut dst_idem).unwrap();

    // Capture exact header + trailer via streaming export, verifying chunk sizes stay bounded.
    let mut max_single_chunk_bytes = 0usize;
    let mut trailer_from_stream = None;
    let exported_header = export_namespace_snapshot_stream_with_budget(
        ns_big,
        &src,
        &src_wheel,
        &src_idem,
        &export_cfg,
        STREAM_BUDGET,
        |chunk| {
            let sz = match &chunk {
                NamespaceSnapshotChunk::KeyScopeData { key, value, .. } => key.len() + value.len(),
                NamespaceSnapshotChunk::SecondaryIndexEntry { key, value, .. } => {
                    key.len() + value.len()
                }
                NamespaceSnapshotChunk::DurableTimer { record } => {
                    record.routing_key.len() + record.payload.len()
                }
                NamespaceSnapshotChunk::IdempotencyEntry { record } => record.reply.len(),
                NamespaceSnapshotChunk::Trailer { sha256_or_crc } => {
                    trailer_from_stream = Some(*sha256_or_crc);
                    32
                }
            };
            max_single_chunk_bytes = max_single_chunk_bytes.max(sz);
            chunk_count += 1;
        },
    )
    .unwrap();
    assert_eq!(exported_header.record_count, 640);
    assert_eq!(exported_header.index_count, 256);
    assert_eq!(exported_header.timer_count, 256);
    assert_eq!(exported_header.idem_count, 321);
    assert_eq!(exported_header.key_scopes, vec![sc1, sc2, sc3]);
    assert_eq!(chunk_count, 640 + 256 + 256 + 321 + 1);
    assert!(max_single_chunk_bytes <= 17 * 1024);
    let expected_digest = trailer_from_stream.expect("trailer digest emitted");

    // Re-stream directly from `src` into `NamespaceBatchImporter` on `dst`!
    // Zero full-snapshot Vec is ever constructed.
    let mut imp = NamespaceBatchImporter::begin(
        ns_big,
        exported_header.clone(),
        &mut dst,
        &mut dst_wheel,
        NamespaceImportOptions {
            max_batch_bytes: BATCH_BYTES,
            max_batch_entries: BATCH_ENTRIES,
        },
    )
    .unwrap();
    let mut pushed = 0usize;
    let mut other_timer_fired_mid_import = false;

    export_namespace_snapshot_stream_with_budget(
        ns_big,
        &src,
        &src_wheel,
        &src_idem,
        &export_cfg,
        STREAM_BUDGET,
        |chunk| {
            if import_err.is_some() {
                return;
            }
            if let NamespaceSnapshotChunk::Trailer { sha256_or_crc } = chunk {
                original_trailer = Some(sha256_or_crc);
            }
            if let Err(err) = imp.push_chunk(chunk, &mut dst, &mut dst_wheel, &mut dst_idem, now_ms)
            {
                import_err = Some(err);
                return;
            }
            pushed += 1;
            max_dst_memtable_bytes = max_dst_memtable_bytes.max(dst.checkpoint_bytes());

            // Mid-import (after >10 MiB of data, indexes, and due timers have already flushed):
            // verify importing tenant stays invisible across list, drain_due, export, and reopened wheel!
            if !saw_mid_import_visibility_check && pushed == 1_050 {
                saw_mid_import_visibility_check = true;
                assert!(is_namespace_importing(&dst, TIMER_TABLE_ID, ns_big).unwrap());
                assert!(dst_wheel.list_by_namespace(&dst, ns_big, 100).unwrap().is_empty());

                // Export of an importing tenant must reject with ImportInProgress.
                let exp_err = export_namespace_snapshot_stream_with_budget(
                    ns_big,
                    &dst,
                    &dst_wheel,
                    &dst_idem,
                    &export_cfg,
                    STREAM_BUDGET,
                    |_| {},
                )
                .unwrap_err();
                assert!(matches!(
                    exp_err,
                    NamespaceMigrationError::ImportInProgress { namespace_id } if namespace_id == ns_big
                ));

                // Reopening a fresh DiskTimerWheel rehydrates the importing marker from disk.
                let reopened_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
                assert!(reopened_wheel.is_namespace_importing(&dst, ns_big).unwrap());
                assert!(
                    reopened_wheel
                        .list_by_namespace(&dst, ns_big, 100)
                        .unwrap()
                        .is_empty()
                );

                // `drain_due` fires `ns_other`'s due timer while skipping ALL of `ns_big`'s due timers!
                let mut fired = Vec::new();
                let _ = dst_wheel
                    .drain_due(
                        &mut dst,
                        now_ms,
                        || 0,
                        TimerBudgetConfig {
                            max_us_per_tick: u64::MAX,
                            max_timers_per_tick: 100,
                        },
                        |rec| fired.push((rec.namespace_id, rec.timer_id)),
                    )
                    .unwrap();
                assert_eq!(fired, vec![(ns_other, 77_777)]);
                other_timer_fired_mid_import = true;
            }
        },
    )
    .unwrap();
    assert!(
        import_err.is_none(),
        "unexpected push_chunk error: {import_err:?}"
    );
    assert!(saw_mid_import_visibility_check);
    assert!(other_timer_fired_mid_import);
    assert_eq!(original_trailer, Some(expected_digest));
    // Memtable stayed well below the 16.5 MiB tenant size because `step()` flushed after each batch!
    assert!(
        max_dst_memtable_bytes < 2 * 1024 * 1024,
        "expected bounded DiskStore memtable (< 2 MiB), saw {max_dst_memtable_bytes} bytes"
    );

    let report = imp
        .finish(&[], &mut dst, &mut dst_wheel, &mut dst_idem, now_ms)
        .unwrap();
    assert_eq!(report.records_loaded, 640);
    assert_eq!(report.indexes_loaded, 256);
    assert_eq!(report.timers_loaded, 256);
    assert_eq!(report.idem_loaded, 321);
    assert!(!is_namespace_importing(&dst, TIMER_TABLE_ID, ns_big).unwrap());

    // Re-exporting from `dst` must produce the EXACT same SHA-256 digest!
    let mut dst_digest = None;
    let dst_header = export_namespace_snapshot_stream_with_budget(
        ns_big,
        &dst,
        &dst_wheel,
        &dst_idem,
        &NamespaceExportConfig {
            cutover_lsn: exported_header.cutover_lsn,
            hlc_ts: exported_header.hlc_ts,
            ..export_cfg
        },
        STREAM_BUDGET,
        |chunk| {
            if let NamespaceSnapshotChunk::Trailer { sha256_or_crc } = chunk {
                dst_digest = Some(sha256_or_crc);
            }
        },
    )
    .unwrap();
    assert_eq!(dst_header, exported_header);
    assert_eq!(dst_digest, Some(expected_digest));

    // Now that the trailer committed, `ns_big`'s 32 due timers are visible and fire!
    let mut fired_after = Vec::new();
    let _ = dst_wheel
        .drain_due(
            &mut dst,
            now_ms,
            || 0,
            TimerBudgetConfig {
                max_us_per_tick: u64::MAX,
                max_timers_per_tick: 100,
            },
            |rec| fired_after.push(rec.namespace_id),
        )
        .unwrap();
    assert_eq!(fired_after.len(), 32);
    assert!(fired_after.iter().all(|&ns| ns == ns_big));

    // Bounded purge on `src` leaves `ns_other` completely untouched.
    let mut dropped = DroppedNamespaces::new();
    let drop_rep = drop_namespace(
        ns_big,
        src.position().0 + 1,
        &mut dropped,
        &mut src,
        Some(DATA_TABLE),
        Some(IDX_TABLE),
        &mut src_wheel,
        &mut src_idem,
    )
    .unwrap();
    assert_eq!(drop_rep.timers_purged, 256);
    assert_eq!(drop_rep.idem_purged, 321);
    assert_eq!(
        src_wheel
            .list_by_namespace(&src, ns_big, 100)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        src_wheel
            .list_by_namespace(&src, ns_other, 100)
            .unwrap()
            .len(),
        1
    );
    let mut buf = Vec::new();
    assert!(
        src.version()
            .get(
                DATA_TABLE,
                &encode_ns_data_key(ns_other, sc1, b"stay"),
                &mut buf
            )
            .unwrap()
    );
    assert_eq!(buf, b"neighbor-data");
    let _ = src
        .version()
        .get(TIMER_TABLE_ID, NS_IMPORT_MARKER_PREFIX, &mut buf);
}

#[test]
fn failed_trailer_rolls_back_streamed_import_cleanly() {
    let mut src = open_disk_store(256 * 1024);
    let mut src_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
    let mut src_idem = TtlIdempotencyStore::new(TtlIdemConfig {
        ram_capacity: 4,
        ttl_ms: 60_000,
        ..TtlIdemConfig::default()
    });
    let ns_bad = NamespaceId::new(1);
    let ns_keep = NamespaceId::new(2);
    let sc = KeyScopeId::new(1);
    let now_ms = 5_000u64;

    // Populate > 1 MiB for `ns_bad` across data, index, timers, and idempotency records.
    let big_val = vec![0x42u8; 16 * 1024];
    for i in 0..80usize {
        let lsn = Lsn(src.position().0 + 1);
        let w = src.record_durable(lsn).unwrap();
        w.put(
            DATA_TABLE,
            &encode_ns_data_key(ns_bad, sc, format!("k-{i:03}").as_bytes()),
            &big_val,
        );
        if i < 16 {
            w.put(
                IDX_TABLE,
                &encode_ns_index_key(ns_bad, format!("i-{i:03}").as_bytes()),
                b"v",
            );
        }
        src.commit_durable().unwrap();
        while src.step().unwrap() {}
    }
    for i in 0..12u64 {
        src_wheel
            .schedule(
                &mut src,
                now_ms,
                TimerRecord::new(
                    now_ms + 10_000 + i,
                    500 + i,
                    ns_bad,
                    b"r".to_vec(),
                    b"p".to_vec(),
                ),
            )
            .unwrap();
        let mut k = [0u8; 32];
        k[0] = i as u8;
        src_idem
            .record(&mut src, ns_bad, k, Lsn(200 + i), b"rep", now_ms)
            .unwrap();
    }

    let snap = export_namespace_snapshot(
        ns_bad,
        &src,
        &src_wheel,
        &src_idem,
        &NamespaceExportConfig {
            data_table: Some(DATA_TABLE),
            index_table: Some(IDX_TABLE),
            sealed_runs: &[],
            sealer: None,
            index_memtables: &[],
            now_ms,
            cutover_lsn: src.position().0,
            hlc_ts: HlcTimestamp::new(now_ms * 1_000, 0, 1),
        },
    )
    .unwrap();

    // Tamper the trailer digest.
    let mut bad_chunks = snap.chunks.clone();
    if let Some(NamespaceSnapshotChunk::Trailer { sha256_or_crc }) = bad_chunks.last_mut() {
        sha256_or_crc[0] ^= 0xFF;
    }

    let mut dst = open_disk_store(256 * 1024);
    let mut dst_wheel = DiskTimerWheel::new(TimerWheelConfig::default());
    let mut dst_idem = TtlIdempotencyStore::new(TtlIdemConfig {
        ram_capacity: 4,
        ttl_ms: 60_000,
        ..TtlIdemConfig::default()
    });
    // Pre-populate neighboring tenant `ns_keep`.
    {
        let w = dst.record_durable(Lsn(1)).unwrap();
        w.put(
            DATA_TABLE,
            &encode_ns_data_key(ns_keep, sc, b"safe"),
            b"intact",
        );
        dst.commit_durable().unwrap();
    }
    dst_wheel
        .schedule(
            &mut dst,
            now_ms,
            TimerRecord::new(
                now_ms + 50_000,
                999,
                ns_keep,
                b"nb".to_vec(),
                b"ok".to_vec(),
            ),
        )
        .unwrap();

    let err = import_namespace_snapshot_stream(
        ns_bad,
        &snap.header,
        bad_chunks.into_iter().map(Ok),
        &[],
        &mut dst,
        &mut dst_wheel,
        &mut dst_idem,
        now_ms,
        NamespaceImportOptions {
            max_batch_bytes: 128 * 1024,
            max_batch_entries: 16,
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        NamespaceMigrationError::ChecksumMismatch { .. }
    ));

    // Importing marker was cleared after bounded rollback, and zero state of `ns_bad` remains.
    assert!(!is_namespace_importing(&dst, TIMER_TABLE_ID, ns_bad).unwrap());
    assert!(
        dst_wheel
            .list_by_namespace(&dst, ns_bad, 100)
            .unwrap()
            .is_empty()
    );
    assert!(
        dst_idem
            .list_by_namespace(&dst, ns_bad, now_ms)
            .unwrap()
            .is_empty()
    );
    let mut buf = Vec::new();
    assert!(
        !dst.version()
            .get(
                DATA_TABLE,
                &encode_ns_data_key(ns_bad, sc, b"k-000"),
                &mut buf
            )
            .unwrap()
    );
    assert!(
        !dst.version()
            .get(IDX_TABLE, &encode_ns_index_key(ns_bad, b"i-000"), &mut buf)
            .unwrap()
    );

    // Neighbor `ns_keep` is completely unaffected.
    assert!(
        dst.version()
            .get(
                DATA_TABLE,
                &encode_ns_data_key(ns_keep, sc, b"safe"),
                &mut buf
            )
            .unwrap()
    );
    assert_eq!(buf, b"intact");
    assert_eq!(
        dst_wheel
            .list_by_namespace(&dst, ns_keep, 10)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn idem_purge_namespace_is_o_n_tenant_and_never_scans_global_idem_exp() {
    let mem = MemStore::new(&migration_tables());
    let mut store = CountingStore::new(mem);
    let mut idem = TtlIdempotencyStore::new(TtlIdemConfig {
        ram_capacity: 4,
        ttl_ms: 60_000,
        ..TtlIdemConfig::default()
    });
    let ns_other = NamespaceId::new(1);
    let ns_small = NamespaceId::new(2);
    let now_ms = 1_000u64;

    // Insert 20,000 spilled idempotency records for `ns_other`.
    let mut other_batch = Vec::with_capacity(500);
    for i in 0..20_000u64 {
        let mut key_32 = [0u8; 32];
        key_32[..8].copy_from_slice(&i.to_be_bytes());
        other_batch.push(IdemRecord {
            namespace_id: ns_other,
            key_32,
            lsn: Lsn(1 + i),
            expires_at_ms: now_ms + 60_000 + (i % 1_000),
            reply: b"ok".to_vec(),
        });
        if other_batch.len() == 500 {
            idem.import_batch(&mut store, &other_batch, now_ms).unwrap();
            other_batch.clear();
        }
    }
    assert_eq!(idem.spilled_count(), 20_000);

    // Insert 10 records for `ns_small` (6 spilled + 4 hot RAM ring).
    for i in 0..10u64 {
        let mut key_32 = [0xAAu8; 32];
        key_32[..8].copy_from_slice(&i.to_be_bytes());
        idem.record(
            &mut store,
            ns_small,
            key_32,
            Lsn(30_000 + i),
            b"small",
            now_ms,
        )
        .unwrap();
    }
    // Verify `ns_small` has both RAM ring entries and spilled entries.
    assert_eq!(
        idem.list_by_namespace(&store, ns_small, now_ms)
            .unwrap()
            .len(),
        10
    );

    // Measure range visits during `purge_namespace_bounded`.
    store.reset_counts();
    let purged = idem
        .purge_namespace_bounded(&mut store, ns_small, 4)
        .unwrap();
    assert_eq!(purged, 10);
    assert_eq!(
        store.idem_exp_visits(),
        0,
        "purge_namespace must never scan global idem_exp:"
    );
    assert!(
        store.idem_visits() <= 30,
        "expected O(N_tenant) visits on IDEM_TABLE_ID, got {}",
        store.idem_visits()
    );

    // Verify `ns_small` is completely gone (both `idem:` and `idem_exp:`).
    assert!(
        idem.list_by_namespace(&store, ns_small, now_ms)
            .unwrap()
            .is_empty()
    );
    let mut small_pk_found = 0usize;
    let _ = store.version().range(
        IDEM_TABLE_ID,
        KeyRange::new(
            Bound::Included(encode_idem_key(ns_small, &[0u8; 32]).as_slice()),
            Bound::Included(encode_idem_key(ns_small, &[0xFFu8; 32]).as_slice()),
        ),
        usize::MAX,
        &mut |_, _| small_pk_found += 1,
    );
    assert_eq!(small_pk_found, 0);

    let mut small_exp_found = 0usize;
    let _ = store.version().range(
        IDEM_TABLE_ID,
        KeyRange::between(IDEM_EXP_PREFIX, IDEM_EXP_END),
        usize::MAX,
        &mut |k, _| {
            if let Some((_, _, ns)) = zero_rs_state::idem_store::decode_idem_exp_key(k)
                && ns == ns_small
            {
                small_exp_found += 1;
            }
        },
    );
    assert_eq!(small_exp_found, 0);
    assert_eq!(idem.spilled_count(), 20_000);

    // Spot-check `ns_other` still intact (both key lookup and expiry index).
    let mut probe = [0u8; 32];
    probe[..8].copy_from_slice(&12_345u64.to_be_bytes());
    assert!(
        idem.peek(&store, ns_other, probe, now_ms)
            .unwrap()
            .is_some()
    );
    let mut exp_buf = Vec::new();
    assert!(
        store
            .version()
            .get(
                IDEM_TABLE_ID,
                &encode_idem_exp_key(now_ms + 60_000 + 345, &probe, ns_other),
                &mut exp_buf
            )
            .unwrap()
    );
    let _ = IDEM_KEY_PREFIX;
    let _ = encode_idem_exp_key(0, &[0u8; 32], ns_other);
}

#[test]
fn streaming_export_matches_full_merge_across_sealed_runs_counters_memtables_and_idems() {
    let settings = settings_for_tables(
        &migration_tables(),
        Settings {
            block_size: 4096,
            table_bytes: 64 * 1024,
            snapshot_every: 1_000,
            tier_ratio: 4,
            piece_bytes: 64 * 1024,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    let sealer = XorSealer { salt: 0x33 };
    let ns_a = NamespaceId::new(42);
    let ns_b = NamespaceId::new(99);
    let sc1 = KeyScopeId::new(1);
    let sc2 = KeyScopeId::new(2);

    let lane = |n: i128| n.to_le_bytes().to_vec();

    // Older sealed run for (ns_a, sc1): base put, counter base, range-deleted key, idx key.
    let mut b_old = RunBuilder::with_capacity(
        RunSpec {
            id: FileId::new(1, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: 1,
            last_position: 10,
            inputs: Vec::new(),
        },
        &settings,
        64 * 1024,
    );
    let mut old_rows = vec![
        (
            Op::Put,
            encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"ctr"),
            lane(100),
        ),
        (
            Op::Put,
            encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"del_me"),
            b"old".to_vec(),
        ),
        (
            Op::Put,
            encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"keep_sealed"),
            b"s-old".to_vec(),
        ),
        (
            Op::Put,
            encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"rdel_a"),
            b"gone".to_vec(),
        ),
        (
            Op::Put,
            encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"tomb_post"),
            b"post-gone".to_vec(),
        ),
        (
            Op::Put,
            zero_rs_state::disk::encode_key(DATA_TABLE, b"raw_unprefixed"),
            b"raw-val".to_vec(),
        ),
        (
            Op::Put,
            zero_rs_state::disk::encode_key(IDX_TABLE, &encode_ns_index_key(ns_a, b"idx_old")),
            b"v-old".to_vec(),
        ),
        (
            Op::Put,
            zero_rs_state::disk::encode_key(IDX_TABLE, &encode_ns_index_key(ns_a, b"idx_sc")),
            b"from-sc1".to_vec(),
        ),
    ];
    old_rows.sort_by(|a, b| a.1.cmp(&b.1));
    for (op, k, v) in old_rows {
        b_old.add(op, &k, &v).unwrap();
    }
    let img_old = b_old
        .finish_sealed(BlockScope::new(ns_a, sc1), &sealer)
        .unwrap();

    // Newer sealed run for (ns_a, sc1): counter delta (`Op::Add`), point delete, range delete.
    let mut b_new = RunBuilder::with_capacity(
        RunSpec {
            id: FileId::new(2, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: 11,
            last_position: 20,
            inputs: Vec::new(),
        },
        &settings,
        64 * 1024,
    );
    let mut new_rows = vec![
        (
            Op::Add,
            encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"ctr"),
            lane(23),
        ),
        (
            Op::Delete,
            encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"del_me"),
            Vec::new(),
        ),
        (
            Op::Put,
            encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"live_override"),
            b"from-sealed".to_vec(),
        ),
    ];
    new_rows.sort_by(|a, b| a.1.cmp(&b.1));
    for (op, k, v) in new_rows {
        b_new.add(op, &k, &v).unwrap();
    }
    let r_start = encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"rdel_");
    let r_end = encode_ns_internal_key(DATA_TABLE, ns_a, sc1, b"rdel`");
    b_new.add_range(&r_start, &r_end).unwrap();
    let img_new = b_new
        .finish_sealed(BlockScope::new(ns_a, sc1), &sealer)
        .unwrap();

    // Sealed run for (ns_a, sc2): overrides `idx_sc` in index table!
    let mut b_sc2 = RunBuilder::with_capacity(
        RunSpec {
            id: FileId::new(3, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: 21,
            last_position: 30,
            inputs: Vec::new(),
        },
        &settings,
        64 * 1024,
    );
    b_sc2
        .add(
            Op::Put,
            &zero_rs_state::disk::encode_key(IDX_TABLE, &encode_ns_index_key(ns_a, b"idx_sc")),
            b"from-sc2",
        )
        .unwrap();
    let img_sc2 = b_sc2
        .finish_sealed(BlockScope::new(ns_a, sc2), &sealer)
        .unwrap();

    // Foreign sealed run for `ns_b` — must never be opened or decrypted.
    let mut b_foreign = RunBuilder::with_capacity(
        RunSpec {
            id: FileId::new(4, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: 1,
            last_position: 5,
            inputs: Vec::new(),
        },
        &settings,
        64 * 1024,
    );
    b_foreign
        .add(
            Op::Put,
            &encode_ns_internal_key(DATA_TABLE, ns_b, sc1, b"secret"),
            b"no",
        )
        .unwrap();
    let img_foreign = b_foreign
        .finish_sealed(BlockScope::new(ns_b, sc1), &XorSealer { salt: 0xEE })
        .unwrap();

    // Live MemStore overlays: `ns_del:` tombstone, live `Put` override, index rows, timers, idems.
    let mut store = MemStore::new(&migration_tables());
    let mut wheel = DiskTimerWheel::new(TimerWheelConfig::default());
    let mut idem = TtlIdempotencyStore::new(TtlIdemConfig {
        ram_capacity: 2,
        ttl_ms: 60_000,
        ..TtlIdemConfig::default()
    });
    {
        let w = store.record(Lsn(1)).unwrap();
        w.put(
            DATA_TABLE,
            &encode_ns_data_tombstone_key(ns_a, sc1, b"tomb_post"),
            &[],
        );
        w.put(
            DATA_TABLE,
            &encode_ns_data_key(ns_a, sc1, b"live_override"),
            b"from-live",
        );
        w.put(
            IDX_TABLE,
            &encode_ns_index_key(ns_a, b"idx_store_del"),
            b"will-delete",
        );
        w.put(
            IDX_TABLE,
            &encode_ns_index_key(ns_a, b"idx_store_keep"),
            b"keep-me",
        );
        store.publish();
    }
    let mut mem_idx = PrefixMemTable::new();
    mem_idx.delete_index(IDX_TABLE, &ns_a.to_be_bytes(), b"idx_store_del");
    mem_idx.put_index(IDX_TABLE, &ns_a.to_be_bytes(), b"idx_mem_add", b"mem-val");

    let now_ms = 2_000u64;
    wheel
        .schedule(
            &mut store,
            now_ms,
            TimerRecord::new(5_000, 1, ns_a, b"rk".to_vec(), b"tp".to_vec()),
        )
        .unwrap();
    let k1 = [1u8; 32];
    let k2 = [2u8; 32];
    let k3 = [3u8; 32];
    // k1 spills; k2 & k3 live in RAM; k1 gets overwritten in RAM with shorter TTL and expires!
    idem.record_with_ttl(&mut store, ns_a, k1, Lsn(1), b"spilled-old", now_ms, 50_000)
        .unwrap();
    idem.record_with_ttl(&mut store, ns_a, k2, Lsn(2), b"rep2", now_ms, 50_000)
        .unwrap();
    idem.record_with_ttl(&mut store, ns_a, k3, Lsn(3), b"rep3", now_ms, 50_000)
        .unwrap();

    let cfg = NamespaceExportConfig {
        data_table: Some(DATA_TABLE),
        index_table: Some(IDX_TABLE),
        sealed_runs: &[&img_new, &img_old, &img_sc2, &img_foreign],
        sealer: Some(&sealer),
        index_memtables: &[&mem_idx],
        now_ms: now_ms + 1_000,
        cutover_lsn: 40,
        hlc_ts: HlcTimestamp::new(3_000_000, 0, 1),
    };

    // Tiny 64-byte page budget exercises multi-page cursor refills across every category.
    let mut streamed = Vec::new();
    let header =
        export_namespace_snapshot_stream_with_budget(ns_a, &store, &wheel, &idem, &cfg, 64, |c| {
            streamed.push(c)
        })
        .unwrap();
    verify_namespace_snapshot(ns_a, &header, &streamed).unwrap();

    // Verify merged contents carefully!
    let mut data_entries = std::collections::BTreeMap::new();
    let mut idx_entries = std::collections::BTreeMap::new();
    for chunk in &streamed {
        match chunk {
            NamespaceSnapshotChunk::KeyScopeData {
                key_scope,
                key,
                op,
                value,
                ..
            } => {
                data_entries.insert((*key_scope, key.clone()), (*op, value.clone()));
            }
            NamespaceSnapshotChunk::SecondaryIndexEntry { key, value, .. } => {
                let (_, suffix) = decode_ns_index_key(key).unwrap();
                idx_entries.insert(suffix.to_vec(), value.clone());
            }
            _ => {}
        }
    }
    assert_eq!(
        data_entries.get(&(sc1, b"ctr".to_vec())),
        Some(&(Op::Put, lane(123)))
    );
    assert_eq!(
        data_entries.get(&(sc1, b"keep_sealed".to_vec())),
        Some(&(Op::Put, b"s-old".to_vec()))
    );
    assert_eq!(
        data_entries.get(&(sc1, b"live_override".to_vec())),
        Some(&(Op::Put, b"from-live".to_vec()))
    );
    assert_eq!(
        data_entries.get(&(sc1, b"raw_unprefixed".to_vec())),
        Some(&(Op::Put, b"raw-val".to_vec()))
    );
    assert!(!data_entries.contains_key(&(sc1, b"del_me".to_vec())));
    assert!(!data_entries.contains_key(&(sc1, b"rdel_a".to_vec())));
    assert!(!data_entries.contains_key(&(sc1, b"tomb_post".to_vec())));

    assert_eq!(
        idx_entries.get(b"idx_old".as_slice()),
        Some(&b"v-old".to_vec())
    );
    assert_eq!(
        idx_entries.get(b"idx_sc".as_slice()),
        Some(&b"from-sc2".to_vec())
    );
    assert_eq!(
        idx_entries.get(b"idx_store_keep".as_slice()),
        Some(&b"keep-me".to_vec())
    );
    assert_eq!(
        idx_entries.get(b"idx_mem_add".as_slice()),
        Some(&b"mem-val".to_vec())
    );
    assert!(!idx_entries.contains_key(b"idx_store_del".as_slice()));

    assert_eq!(header.timer_count, 1);
    assert_eq!(header.idem_count, 3);
}

#[test]
fn idem_purge_decrements_bloom_for_non_ring_overflow_keys_only() {
    let mut store = MemStore::new(&migration_tables());
    let ns_a = NamespaceId::new(7);
    let ns_b = NamespaceId::new(8);
    let now_ms = 1_000u64;

    // `recover()` loads the newest suffix of `idem_ram:` entries into `self.ring`
    // (sorted by ascending LSN), so giving `k1` and `k2` the lowest LSNs leaves
    // them strictly as `ram_overflow` entries while `k0` (lexicographically first)
    // and `kb` enter `self.ring` (the exact layout that triggered the old `.take()`
    // Bloom bug).
    let k0 = [0x01u8; 32];
    let k1 = [0x02u8; 32];
    let k2 = [0x03u8; 32];
    let kb = [0x09u8; 32];

    let mut idem = TtlIdempotencyStore::new(TtlIdemConfig {
        ram_capacity: 4,
        ttl_ms: 60_000,
        ..TtlIdemConfig::default()
    });
    idem.record(&mut store, ns_a, k1, Lsn(1), b"r1", now_ms)
        .unwrap();
    idem.record(&mut store, ns_a, k2, Lsn(2), b"r2", now_ms)
        .unwrap();
    idem.record(&mut store, ns_a, k0, Lsn(3), b"r0", now_ms)
        .unwrap();
    idem.record(&mut store, ns_b, kb, Lsn(4), b"rb", now_ms)
        .unwrap();

    // Recover with `ram_capacity: 2` so `k0` and `kb` enter `self.ring`, while
    // `k1` and `k2` remain strictly as `ram_overflow` entries on disk.
    let mut recovered = TtlIdempotencyStore::new(TtlIdemConfig {
        ram_capacity: 2,
        ttl_ms: 60_000,
        ..TtlIdemConfig::default()
    });
    recovered.recover(&store, now_ms).unwrap();
    assert_eq!(recovered.ram_len(), 2);

    let purged = recovered
        .purge_namespace_bounded(&mut store, ns_a, 1)
        .unwrap();
    assert_eq!(purged, 3);
    assert!(
        recovered
            .list_by_namespace(&store, ns_a, now_ms)
            .unwrap()
            .is_empty()
    );
    assert!(
        recovered
            .get(&mut store, ns_b, kb, now_ms)
            .unwrap()
            .is_some()
    );
    assert_eq!(recovered.ram_len(), 1);
    assert!(recovered.peek(&store, ns_a, k0, now_ms).unwrap().is_none());
    assert!(recovered.peek(&store, ns_a, k1, now_ms).unwrap().is_none());
    assert!(recovered.peek(&store, ns_a, k2, now_ms).unwrap().is_none());
    // Re-inserting and purging once more verifies Bloom counters did not underflow or leak.
    recovered
        .record(&mut store, ns_a, k2, Lsn(10), b"r2-new", now_ms)
        .unwrap();
    assert!(recovered.peek(&store, ns_a, k2, now_ms).unwrap().is_some());
    assert_eq!(recovered.purge_namespace(&mut store, ns_a).unwrap(), 1);
}
