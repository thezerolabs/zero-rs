//! Integration tests for the disk-backed state store, two-step checkpoints,
//! recovery ladder, isolated multi-range filter-part reads, pinned read-ahead,
//! dynamic merge thread recounting, sustained rate lowering, format & background
//! rate measurements, admission by runs owed, cache sizing, and view pool sizing.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use zero_rs_state::MemStore;
use zero_rs_state::block::BlockKind;
use zero_rs_state::cache::BlockCache;
use zero_rs_state::checkpoint::{
    self, CheckpointManager, DEFAULT_FROZEN_MAX, DEFAULT_L0_HARD, DEFAULT_L0_MAX, SEAL_RING_CAP,
    SealCompare, SealRing, check_disk_log_room, disk_log_room_factor, intent_file_name,
    seal_file_name,
};
use zero_rs_state::damage::{LoaderPool, RepairDisposition};
use zero_rs_state::disk::{
    AdmissionController, AdmissionDecision, DEFAULT_PREFETCH_RATE_BPS, DiskAccount, DiskOpenError,
    DiskStore, DiskStoreConfig, PrefetchStep, settings_for_tables,
};
use zero_rs_state::format::{FileId, Parity, Settings};
use zero_rs_state::ladder::{LadderError, RecoveryStep};
use zero_rs_state::levels::PieceOutput;
use zero_rs_state::listing::RateSource;
use zero_rs_state::merge::{
    BackgroundStep, BoundReason, DEVICE_RECORD_NAME, DeviceActivity, DeviceMeasureMode,
    DeviceRecordMissing, DeviceWriteTotals, MEASURE_TEMP_NAME, MeasureConfig, MergeOptions,
    MergePool, MergePoolConfig, PROVISIONAL_RATE_CAP_BPS, QUIET_BEFORE_BG_RUN_NS, RATE_WINDOW_NS,
    RateBindCause, RateWindowSample, ThreadTimeSplit, WindowVerdict, default_merge_threads,
    default_merge_write_rate, default_view_pool_bytes, format_device, parse_schedstat,
    read_device_record,
};
use zero_rs_state::parity::Layout;
use zero_rs_state::reader::{DiskSnapshot, Page, Snapshot};
use zero_rs_state::run::Reads;
use zero_rs_state::scrub::{ScrubMode, ScrubStep, Scrubber};

use zr_core::{KeyRange, Lsn, NotLoaded, StateStore, StateVersion, StoreError, TableId, TableSpec};
use zr_io::{Clock, Dir, SimClock, SimDisk};

const GB: u64 = 1_000_000_000;
const SEC_NS: u64 = 1_000_000_000;

fn sample_tables() -> Vec<TableSpec> {
    vec![
        TableSpec::records(TableId(1), "records").filter_bits(12),
        TableSpec::counters(TableId(2), "counters", 2).filter_bits(12),
    ]
}

fn small_settings(tables: &[TableSpec], table_bytes: u64, snapshot_every: u64) -> Settings {
    settings_for_tables(
        tables,
        Settings {
            block_size: 4096,
            table_bytes,
            snapshot_every,
            tier_ratio: 3,
            piece_bytes: 32 * 4096,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    )
}

fn base_config(tables: &[TableSpec], table_bytes: u64, snapshot_every: u64) -> DiskStoreConfig {
    DiskStoreConfig {
        settings: small_settings(tables, table_bytes, snapshot_every),
        stated_device_rate: Some(6 * GB),
        cache_account_bytes: 2 << 30,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn test_measure_config(quick: bool, duration_ms: u32, window_ms: u32) -> MeasureConfig {
    MeasureConfig {
        ring_bytes: 256 * 1024,
        chunk_bytes: 64 * 1024,
        duration_ms,
        window_ms,
        quick,
        reads: Reads::Direct,
        max_background_bytes: None,
    }
}

fn advance_for_rate(clock: &SimClock, rate_bps: u64) -> impl Fn(u64) + '_ {
    move |io_bytes: u64| {
        let ns = (u128::from(io_bytes) * 1_000_000_000)
            .div_ceil(u128::from(rate_bps.max(1)))
            .max(1) as u64;
        clock.advance(ns);
    }
}

fn drain_all_steps(store: &mut DiskStore) {
    let mut guard = 0usize;
    while store.step().unwrap() {
        guard += 1;
        assert!(guard < 2_000, "unexpected infinite step loop");
    }
}

fn collect_table(ver: &dyn StateVersion, table: TableId) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    let done = ver
        .range(table, KeyRange::all(), usize::MAX, &mut |k, v| {
            out.insert(k.to_vec(), v.to_vec());
        })
        .unwrap();
    assert!(done);
    out
}

fn mk_window(
    minute: u64,
    rate_bps: u64,
    thread_time: ThreadTimeSplit,
    piece_waiting_ns: u64,
) -> RateWindowSample {
    let end_ns = minute * RATE_WINDOW_NS;
    RateWindowSample {
        end_ns,
        wall_ms: 1_700_000_000_000 + minute * 60_000,
        duration_ns: RATE_WINDOW_NS,
        bytes_moved: rate_bps.saturating_mul(60),
        loader_read_bytes: 0,
        scrub_active: false,
        hold_occurred: false,
        background_run_occurred: false,
        backlogged: true,
        runs_owed: 4,
        commands_refused: 12,
        thread_time,
        piece_waiting_ns,
    }
}

fn device_bound_split() -> ThreadTimeSplit {
    ThreadTimeSplit {
        on_device_ns: 20 * SEC_NS,
        on_core_ns: SEC_NS,
        on_pace_ns: SEC_NS,
        on_bounds_ns: 0,
        computing_ns: 38 * SEC_NS,
    }
}

#[test]
fn apply_reads_nothing() {
    let clock = Arc::new(SimClock::new(100));
    let disk = SimDisk::new(1, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = sample_tables();
    let cfg = base_config(&tables, 4096, 200);

    let mut store = DiskStore::open(dir.clone(), dev_dir, &tables, cfg, clock, 1_000).unwrap();
    let mut reference = MemStore::new(&tables);

    // Phase 1: populate and flush multiple sorted runs so existing `.run` files sit on disk.
    let mut lsn = 1u64;
    for batch in 0..8u64 {
        for i in 0..15u64 {
            let key = format!("k-{:04}", (batch * 11 + i) % 80);
            let val = format!("v-{batch}-{i}-{}", "x".repeat(48));
            if let Some(w) = store.record(Lsn(lsn)) {
                w.put(TableId(1), key.as_bytes(), val.as_bytes());
                w.add(TableId(2), key.as_bytes(), &[i as i128 + 1, -2]);
            }
            if let Some(w) = reference.record(Lsn(lsn)) {
                w.put(TableId(1), key.as_bytes(), val.as_bytes());
                w.add(TableId(2), key.as_bytes(), &[i as i128 + 1, -2]);
            }
            lsn += 1;
        }
        store.freeze_boundary(batch % 3 == 2, Vec::new());
        drain_all_steps(&mut store);
    }

    // Phase 2: poison reads in the partition directory so ANY read of an existing store file
    // would fail. Apply puts, deletes, range deletes, and counter adds exclusively in memory.
    let reads_before = disk.stats_in("part").direct_reads;
    let failed_before = disk.stats_in("part").failed_reads;
    disk.fail_next_reads_in("part", 10_000);

    for step in 0..120u64 {
        let k = format!("k-{:04}", step % 90);
        let sw = store.record(Lsn(lsn)).unwrap();
        let rw = reference.record(Lsn(lsn)).unwrap();
        match step % 4 {
            0 => {
                let v = format!("blind-{step}-{}", "y".repeat(64));
                sw.put(TableId(1), k.as_bytes(), v.as_bytes());
                rw.put(TableId(1), k.as_bytes(), v.as_bytes());
            }
            1 => {
                sw.delete(TableId(1), k.as_bytes());
                rw.delete(TableId(1), k.as_bytes());
            }
            2 => {
                let lo = format!("k-{:04}", (step % 40) * 2);
                let hi = format!("k-{:04}", (step % 40) * 2 + 2);
                sw.delete_range(TableId(1), lo.as_bytes(), hi.as_bytes());
                rw.delete_range(TableId(1), lo.as_bytes(), hi.as_bytes());
            }
            _ => {
                let delta = [(step as i128) * 3, -(step as i128)];
                sw.add(TableId(2), k.as_bytes(), &delta);
                rw.add(TableId(2), k.as_bytes(), &delta);
            }
        }
        lsn += 1;
    }

    // Idempotent replay of an already-applied LSN is ignored with zero reads.
    assert!(store.record(Lsn(lsn - 1)).is_none());

    let stats_after_apply = disk.stats_in("part");
    assert_eq!(stats_after_apply.direct_reads, reads_before);
    assert_eq!(stats_after_apply.failed_reads, failed_before);

    // Disarm the read failure hook so flush read-backs and verification scans can execute.
    disk.fail_next_reads_in("part", 0);
    let _ = store.publish();
    let _ = reference.publish();
    assert_eq!(
        collect_table(&*store.version(), TableId(1)),
        collect_table(&*reference.version(), TableId(1))
    );
    assert_eq!(
        collect_table(&*store.version(), TableId(2)),
        collect_table(&*reference.version(), TableId(2))
    );

    // Flush and merge the blindly applied records, then re-verify full equality against MemStore.
    store.freeze_boundary(true, b"small".to_vec());
    drain_all_steps(&mut store);
    assert_eq!(
        collect_table(&*store.version(), TableId(1)),
        collect_table(&*reference.version(), TableId(1))
    );
    assert_eq!(
        collect_table(&*store.version(), TableId(2)),
        collect_table(&*reference.version(), TableId(2))
    );
}

#[test]
fn a_lookups_filter_part_reads_go_together() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(2, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "items").filter_bits(14)];
    let mut cfg = base_config(&tables, 1 << 20, 10_000);
    cfg.settings.tier_ratio = 8;
    cfg.run_merges_in_step = false;

    let mut store = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg,
        clock.clone(),
        10,
    )
    .unwrap();

    // Flush 6 overlapping L0 runs so every lookup of "key-0500" must consult all 6 runs.
    let mut run_ids = Vec::new();
    let mut lsn = 1u64;
    for r in 0..6u64 {
        if let Some(w) = store.record(Lsn(lsn)) {
            w.put(TableId(1), b"key-0001", format!("lo-{r}").as_bytes());
            w.put(TableId(1), b"key-0999", format!("hi-{r}").as_bytes());
            w.put(
                TableId(1),
                format!("key-{:04}", 100 + r).as_bytes(),
                b"present",
            );
        }
        lsn += 1;
        store.freeze_boundary(false, Vec::new());
        let out = store.flush_next().unwrap().unwrap();
        run_ids.push(out.file.unwrap());
    }
    store.freeze_boundary(true, Vec::new());
    let _ = store.flush_next().unwrap();

    // Evict all pinned blocks from cache so every run's filter part must come from disk.
    for &id in &run_ids {
        store.cache().remove(id, 0..16);
    }

    let before = disk.stats_in("part");
    let mut pool = LoaderPool::new(4096, dir.write_unit());
    let ver = store.disk_version();
    let res = ver
        .lookup_grouped(TableId(1), b"key-0500", &mut pool)
        .unwrap();
    let after = disk.stats_in("part");

    assert!(res.resolved);
    assert_eq!(res.value, None);
    assert_eq!(res.batches_issued, 1, "all 6 filter parts in one batch");
    assert_eq!(res.parts_read, 6);
    assert!(res.damaged.is_empty());
    assert_eq!(after.read_batches - before.read_batches, 1);
    assert_eq!(after.max_read_batch, 6);

    // Corrupt a single bit inside run 2's filter part (one block in a 15+1 parity group) and
    // evict all 6 filter parts again. Only run 2 fails; the other 5 valid ranges return and enter
    // cache cleanly.
    let bad_id = run_ids[2];
    let bad_slot = store.meta_cache().get(bad_id).unwrap().footer().parts[0].slot;
    assert!(disk.corrupt(
        "part",
        &bad_id.file_name(),
        u64::from(bad_slot) * 4096 + 24,
        0x01
    ));
    for &id in &run_ids {
        store.cache().remove(id, 0..16);
    }

    let res2 = ver
        .lookup_grouped(TableId(1), b"key-0500", &mut pool)
        .unwrap();
    assert!(!res2.resolved);
    assert_eq!(res2.batches_issued, 1);
    assert_eq!(res2.parts_read, 5, "the other 5 valid ranges must return");
    assert_eq!(res2.damaged.len(), 1);
    assert_eq!(res2.damaged[0].file, bad_id);
    assert_eq!(res2.damaged[0].slot, bad_slot);
    assert_eq!(
        res2.candidates_checked, 4,
        "stop evaluating older runs after encountering damaged candidate"
    );

    // Send ONLY the 1 damaged range to fallback recovery (step 2: parity repair).
    let disp = store.handle_damage(&res2.damaged[0]).unwrap();
    match disp {
        RepairDisposition::Repaired { file, blocks, .. } => {
            assert_eq!(file, bad_id);
            assert!(blocks.contains(&bad_slot));
        }
        other => panic!("expected parity repair, got {other:?}"),
    }
    assert!(store.damage_tracker().is_empty());

    // Re-running the lookup hits the 5 already-cached healthy filter parts and reads ONLY the
    // repaired one.
    let res3 = store
        .disk_version()
        .lookup_grouped(TableId(1), b"key-0500", &mut pool)
        .unwrap();
    assert!(res3.resolved);
    assert_eq!(res3.value, None);
    assert_eq!(res3.parts_read, 1);
    assert!(res3.damaged.is_empty());

    // Inject a single transient I/O failure on run 2's filter part only: batch 1 returns the 5
    // healthy ranges and retries ONLY the 1 failed range in batch 2.
    for &id in &run_ids {
        store.cache().remove(id, 0..16);
    }
    disk.fail_read_range_of("part", &bad_id.file_name(), u64::from(bad_slot) * 4096, 0);
    let stats_before_retry = disk.stats_in("part");
    let res_retry = store
        .disk_version()
        .lookup_grouped(TableId(1), b"key-0500", &mut pool)
        .unwrap();
    let stats_after_retry = disk.stats_in("part");
    assert!(res_retry.resolved);
    assert_eq!(res_retry.parts_read, 6);
    assert_eq!(res_retry.batches_issued, 2);
    assert_eq!(
        stats_after_retry.read_batch_ranges - stats_before_retry.read_batch_ranges,
        7,
        "6 in initial batch + 1 targeted retry"
    );

    // Also test > 20 candidate runs: chunked strictly at <= 20 ranges per Dir call.
    for r in 6..25u64 {
        if let Some(w) = store.record(Lsn(lsn)) {
            w.put(TableId(1), b"key-0001", format!("lo-{r}").as_bytes());
            w.put(TableId(1), b"key-0999", format!("hi-{r}").as_bytes());
        }
        lsn += 1;
        store.freeze_boundary(false, Vec::new());
        let out = store.flush_next().unwrap().unwrap();
        run_ids.push(out.file.unwrap());
    }
    for &id in &run_ids {
        store.cache().remove(id, 0..16);
    }
    let res25 = store
        .disk_version()
        .lookup_grouped(TableId(1), b"key-0500", &mut pool)
        .unwrap();
    assert!(res25.resolved);
    assert_eq!(res25.parts_read, 25);
    assert_eq!(res25.batches_issued, 2, "20 + 5 chunked across 2 batches");
    assert_eq!(disk.stats_in("part").max_read_batch, 20);
}

#[test]
fn a_seal_goes_before_its_files() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(3, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(10)];
    let cfg = base_config(&tables, 1 << 20, 10_000);

    let mut store = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();

    // Write enough flushes and checkpoints to trigger compaction so checkpoint 1 references an
    // older L0 file that checkpoints 2 and 3 no longer reference.
    let mut lsn = 1u64;
    let mut sealed_boundaries = Vec::new();
    for cp in 0..4u64 {
        for j in 0..3u64 {
            if let Some(w) = store.record(Lsn(lsn)) {
                w.put(
                    TableId(1),
                    format!("k-{j:02}").as_bytes(),
                    format!("val-{cp}-{j}-{}", "a".repeat(64)).as_bytes(),
                );
            }
            lsn += 1;
            let is_cp = j == 2;
            store.freeze_boundary(is_cp, format!("sm-{cp}").into_bytes());
            drain_all_steps(&mut store);
            if is_cp && let Some((b, _)) = store.checkpoint_manager().newest_sealed() {
                sealed_boundaries.push(b);
            }
        }
    }
    assert!(sealed_boundaries.len() >= 3);
    assert_eq!(store.levels().kept_seals().len(), 2);
    assert!(store.floor() > 0, "floor tracks older of two kept seals");

    let listing = checkpoint::list_checkpoints(&*dir).unwrap();
    assert_eq!(listing.seals.len(), 2, "at most two seals remain on disk");
    assert!(!dir.exists(&seal_file_name(sealed_boundaries[0])).unwrap());

    // Simulate a crash right AFTER removing the older kept seal (and syncing dir) and BEFORE
    // removing files that only it named (planted orphan `.run` file).
    let older_b = listing.seals[0];
    let orphan = FileId::new(1, 0, 99).unwrap().file_name();
    {
        let mut f = dir.create(&orphan).unwrap();
        f.write_at(0, &[0u8; 4096]).unwrap();
        f.sync().unwrap();
    }
    dir.sync().unwrap();
    CheckpointManager::remove_seal_only(&*dir, older_b).unwrap();
    disk.crash();

    // Reopen after crash: evicted seal is gone, startup never reads it, orphan sits harmlessly.
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    assert!(!dir.exists(&seal_file_name(older_b)).unwrap());
    assert!(dir.exists(&orphan).unwrap());

    let mut reopened = DiskStore::open(dir.clone(), dev_dir, &tables, cfg, clock, 2).unwrap();
    assert_eq!(reopened.recovery_step(), RecoveryStep::NewestClean);
    assert_eq!(reopened.levels().kept_seals().len(), 1);
    assert_eq!(
        reopened.floor(),
        0,
        "only one kept seal remains so floor is 0"
    );

    // Next counted checkpoint cleans up the unreferenced orphan file.
    if let Some(w) = reopened.record(Lsn(lsn)) {
        w.put(TableId(1), b"k-00", b"after-crash");
    }
    reopened.freeze_boundary(true, b"sm-post".to_vec());
    drain_all_steps(&mut reopened);
    assert!(
        !dir.exists(&orphan).unwrap(),
        "orphan run removed at next counted checkpoint"
    );
}

#[test]
fn crash_tests_of_piece_and_seal() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(4, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = sample_tables();
    let cfg = base_config(&tables, 1 << 20, 10_000);

    let mut store = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();

    // Checkpoint 1 (sealed cleanly).
    let mut lsn = 1u64;
    if let Some(w) = store.record(Lsn(lsn)) {
        w.put(TableId(1), b"alpha", b"1");
        w.add(TableId(2), b"cnt", &[10, 20]);
    }
    lsn += 1;
    store.freeze_boundary(true, b"cp1".to_vec());
    drain_all_steps(&mut store);
    let cp1_b = store.levels().kept_seals()[0].boundary;

    // Boundary 2..4: flush with merges stalled so intent exists, seal does NOT exist yet.
    store.set_merges_stalled(true);
    let replay_start_lsn = lsn;
    let replay_records = [
        (lsn, b"beta".as_slice(), b"2".as_slice(), [5i128, -1], false),
        (lsn + 1, b"gamma".as_slice(), b"3".as_slice(), [7, 3], false),
        (lsn + 2, b"delta".as_slice(), b"4".as_slice(), [1, 1], true),
    ];
    for &(r_lsn, k, v, d, is_cp) in &replay_records {
        if let Some(w) = store.record(Lsn(r_lsn)) {
            w.put(TableId(1), k, v);
            w.add(TableId(2), b"cnt", &d);
        }
        store.freeze_boundary(is_cp, b"cp2".to_vec());
        let _ = store.flush_next().unwrap();
    }
    assert!(store.pending_piece_count() > 0, "merges queued and stalled");

    // Leave a torn `.seal.tmp` and a torn `.tmp` run file simulating crash mid-write.
    {
        let mut f = dir.create("cp-0000000000000004.seal.tmp").unwrap();
        f.write_at(0, b"torn-seal").unwrap();
        f.sync().unwrap();
        let mut rf = dir.create("0000000000401000.tmp").unwrap();
        rf.write_at(0, b"torn-run").unwrap();
        rf.sync().unwrap();
    }
    dir.sync().unwrap();
    disk.crash();

    // Reopen: recovers checkpoint 1 cleanly, cleans stale `.tmp` files, replays log records, and
    // adopts already-written whole flush files without rewriting them.
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let mut reopened = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        2,
    )
    .unwrap();
    assert_eq!(reopened.recovery_step(), RecoveryStep::NewestClean);
    assert_eq!(reopened.position(), Lsn(replay_start_lsn - 1));
    assert!(!dir.exists("cp-0000000000000004.seal.tmp").unwrap());
    assert!(!dir.exists("0000000000401000.tmp").unwrap());

    let mut adopted_count = 0usize;
    for &(r_lsn, k, v, d, is_cp) in &replay_records {
        if let Some(w) = reopened.record(Lsn(r_lsn)) {
            w.put(TableId(1), k, v);
            w.add(TableId(2), b"cnt", &d);
        }
        reopened.freeze_boundary(is_cp, b"cp2".to_vec());
        let out = reopened.flush_next().unwrap().unwrap();
        if out.adopted {
            adopted_count += 1;
        }
    }
    assert_eq!(adopted_count, 3, "all 3 whole flush runs adopted on replay");
    drain_all_steps(&mut reopened);
    assert_eq!(reopened.levels().kept_seals().len(), 2);
    let cp2_seal = reopened.levels().kept_seals()[1].clone();
    let cp2_b = cp2_seal.boundary;
    let cp2_hash = reopened.checkpoint_manager().newest_sealed().unwrap().1;

    // Verify a brand-new replica running the same log from scratch writes the exact same seal hash.
    let disk_clean = SimDisk::new(40, SimClock::new(0));
    let mut clean = DiskStore::open(
        disk_clean.dir("part"),
        disk_clean.dir("dev"),
        &tables,
        cfg.clone(),
        Arc::new(SimClock::new(0)),
        1,
    )
    .unwrap();
    if let Some(w) = clean.record(Lsn(1)) {
        w.put(TableId(1), b"alpha", b"1");
        w.add(TableId(2), b"cnt", &[10, 20]);
    }
    clean.freeze_boundary(true, b"cp1".to_vec());
    drain_all_steps(&mut clean);
    for &(r_lsn, k, v, d, is_cp) in &replay_records {
        if let Some(w) = clean.record(Lsn(r_lsn)) {
            w.put(TableId(1), k, v);
            w.add(TableId(2), b"cnt", &d);
        }
        clean.freeze_boundary(is_cp, b"cp2".to_vec());
        drain_all_steps(&mut clean);
    }
    assert_eq!(
        clean.checkpoint_manager().newest_sealed().unwrap().1,
        cp2_hash
    );

    // Step 2: flip 1 bit in a footer block of a file in checkpoint 2 -> repaired from parity.
    let target_sf = cp2_seal.files[0];
    let layout = Layout::for_file(target_sf.len, 4096, Parity::OneInSixteen).unwrap();
    let footer_slot = layout.content() - 1;
    assert!(disk.corrupt(
        "part",
        &target_sf.id.file_name(),
        u64::from(footer_slot) * 4096 + 40,
        0x80
    ));
    let repaired_store = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        3,
    )
    .unwrap();
    assert_eq!(repaired_store.recovery_step(), RecoveryStep::NewestRepaired);
    assert!(!repaired_store.repaired_on_open().is_empty());

    // Step 3: corrupt newest seal (`cp2`) -> falls back cleanly to `cp1`.
    let cp2_intent_bytes = disk.read_file("part", &intent_file_name(cp2_b)).unwrap();
    assert!(!cp2_intent_bytes.is_empty());
    assert!(disk.corrupt("part", &seal_file_name(cp2_b), 40, 0x0f));
    let fb_store = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        4,
    )
    .unwrap();
    assert_eq!(fb_store.recovery_step(), RecoveryStep::FallbackClean);
    assert_eq!(fb_store.levels().kept_seals()[0].boundary, cp1_b);

    // Settings mismatch refuses immediately without touching a leftover `.tmp` file.
    {
        let mut t = dir.create("keepme.tmp").unwrap();
        t.write_at(0, b"stay").unwrap();
        t.sync().unwrap();
    }
    let mut bad_cfg = cfg.clone();
    bad_cfg.settings.tier_ratio = 7;
    match DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        bad_cfg,
        clock.clone(),
        5,
    ) {
        Err(DiskOpenError::Ladder(LadderError::SettingsMismatch(_))) => {}
        Err(other) => panic!("expected SettingsMismatch, got {other}"),
        Ok(_) => panic!("expected SettingsMismatch refusal"),
    }
    assert!(
        dir.exists("keepme.tmp").unwrap(),
        "settings mismatch must not touch files"
    );

    // Steps 4 & 5: remove the file listed by the only surviving seal `cp1`.
    let cp1_file = fb_store.levels().kept_seals()[0].files[0].id;
    dir.remove(&cp1_file.file_name()).unwrap();
    dir.sync().unwrap();

    // Single node -> step 5 Unrecoverable naming the file.
    match DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        6,
    ) {
        Err(DiskOpenError::Ladder(LadderError::Unrecoverable { file: Some(id), .. })) => {
            assert_eq!(id, cp1_file)
        }
        Err(other) => panic!("expected Unrecoverable naming {cp1_file}, got {other}"),
        Ok(_) => panic!("expected Unrecoverable"),
    }

    // Replicated group -> step 4 NeedsPeerRepair naming the file and expected hash.
    let mut group_cfg = cfg;
    group_cfg.in_group = true;
    match DiskStore::open(dir, dev_dir, &tables, group_cfg, clock, 7) {
        Err(DiskOpenError::Ladder(LadderError::NeedsPeerRepair { files, .. })) => {
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].sealed.id, cp1_file);
        }
        Err(other) => panic!("expected NeedsPeerRepair, got {other}"),
        Ok(_) => panic!("expected NeedsPeerRepair"),
    }
}

#[test]
fn a_slower_device_lowers_the_pace() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(5, (*clock).clone());
    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = sample_tables();
    let cfg = base_config(&tables, 4096, 100);

    let mut store =
        DiskStore::open(dir, dev_dir.clone(), &tables, cfg, clock, 1_700_000_000_000).unwrap();
    assert_eq!(store.rate_monitor().effective_rate_bps(), 6 * GB);
    assert_eq!(store.rate_monitor().target_threads(), 8);
    assert_eq!(store.rate_monitor().write_rate_bps(), 3 * GB);
    assert_eq!(store.view_pool_bytes(), 90 * GB);

    // Slow device to half (3 GB/s) for 3 hours (180 backlogged 60 s counted windows).
    let mut lowered_once = false;
    for m in 1..=180u64 {
        let upd = store
            .record_rate_window(mk_window(m, 3 * GB, device_bound_split(), 0))
            .unwrap();
        assert_eq!(upd.verdict, WindowVerdict::Counted { rate_bps: 3 * GB });
        if upd.lowered_changed {
            lowered_once = true;
        }
    }
    assert!(lowered_once);
    assert_eq!(store.rate_monitor().effective_rate_bps(), 3 * GB);
    assert_eq!(store.rate_monitor().record().lowered, 3 * GB);
    assert!(store.rate_monitor().record().lowered_ms > 0);
    assert_eq!(store.rate_monitor().write_rate_bps(), 1_500_000_000);
    assert_eq!(store.rate_monitor().target_threads(), 4);
    assert_eq!(store.view_pool_bytes(), 45 * GB);

    // Persisted in the device record across restarts.
    let persisted = read_device_record(&*dev_dir, Reads::Direct).unwrap();
    assert_eq!(persisted.lowered, 3 * GB);
    assert!(persisted.lowered_ms > 0);

    // After a correct lowering, merges write ~0.33 of 3 GB/s (under pace 0.5) and may even wait
    // on thread count (`on_device < 10%`), so `device_rate_binds` MUST stay silent.
    let post_lower_split = ThreadTimeSplit {
        on_device_ns: 3 * SEC_NS,
        on_core_ns: 0,
        on_pace_ns: 0,
        on_bounds_ns: 0,
        computing_ns: 57 * SEC_NS,
    };
    let _ = store
        .record_rate_window(mk_window(181, 3 * GB, post_lower_split, 40 * SEC_NS))
        .unwrap();
    assert!(
        store.health().device_rate_binds.is_none(),
        "device_rate_binds must remain silent after a correct lowering"
    );
    assert!(store.health().device_rate_provisional_binds.is_none());
}

#[test]
fn a_lowered_rate_that_binds_is_named() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(6, (*clock).clone());
    let tables = sample_tables();

    // Case 1: L lowered from 6 GB/s to 3 GB/s, then device speed recovers so pace binds.
    let mut cfg1 = base_config(&tables, 4096, 100);
    cfg1.stated_device_rate = None;
    let dev1 = disk.dir("dev1");
    let mcfg = test_measure_config(false, 2, 1);
    let rec = format_device(
        &*dev1,
        &*clock,
        1_700_000_000_000,
        None,
        &mcfg,
        Some(&advance_for_rate(&clock, 6 * GB)),
    )
    .unwrap();
    assert!(!rec.provisional);
    assert_eq!(rec.rate, 6 * GB);

    let mut store1 = DiskStore::open(
        disk.dir("part1"),
        dev1,
        &tables,
        cfg1,
        Arc::new(SimClock::new(0)),
        1_700_000_000_000,
    )
    .unwrap();
    for m in 1..=180u64 {
        let _ = store1
            .record_rate_window(mk_window(m, 3 * GB, device_bound_split(), 0))
            .unwrap();
    }
    assert_eq!(store1.rate_monitor().effective_rate_bps(), 3 * GB);

    // Device recovers: threads wait on the pace alone for >= 50% of one backlogged window.
    let pace_bound = ThreadTimeSplit {
        on_device_ns: 10 * SEC_NS,
        on_core_ns: 0,
        on_pace_ns: 35 * SEC_NS,
        on_bounds_ns: 0,
        computing_ns: 15 * SEC_NS,
    };
    let _ = store1
        .record_rate_window(mk_window(181, 3 * GB, pace_bound, 0))
        .unwrap();
    let warn = store1
        .health()
        .device_rate_binds
        .expect("device_rate_binds must fire within one window");
    assert!(matches!(
        warn.cause,
        RateBindCause::Lowered {
            rate_bps: 6_000_000_000,
            lowered_bps: 3_000_000_000,
            lowered_ms,
        } if lowered_ms > 0
    ));
    assert_eq!(warn.runs_owed, 4);
    assert_eq!(warn.commands_refused, 12);
    assert!(store1.health().device_rate_provisional_binds.is_none());
    // Warning moves nothing: L stays at 3 GB/s.
    assert_eq!(store1.rate_monitor().effective_rate_bps(), 3 * GB);

    // Case 2: stated device_rate at half the device (3 GB/s) also raises `device_rate_binds`.
    let mut cfg2 = base_config(&tables, 4096, 100);
    cfg2.stated_device_rate = Some(3 * GB);
    let mut store2 = DiskStore::open(
        disk.dir("part2"),
        disk.dir("dev2"),
        &tables,
        cfg2,
        Arc::new(SimClock::new(0)),
        1_700_000_000_000,
    )
    .unwrap();
    let _ = store2
        .record_rate_window(mk_window(1, 3 * GB, pace_bound, 0))
        .unwrap();
    let warn2 = store2
        .health()
        .device_rate_binds
        .expect("device_rate_binds must fire for stated B below device");
    assert_eq!(warn2.cause, RateBindCause::Stated { rate_bps: 3 * GB });
    assert_eq!(store2.rate_monitor().effective_rate_bps(), 3 * GB);
}

#[test]
fn one_slow_minute_does_not_lower_the_pace() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(7, (*clock).clone());
    let tables = sample_tables();
    let cfg = base_config(&tables, 4096, 100);
    let mut store = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        cfg,
        clock,
        1_700_000_000_000,
    )
    .unwrap();

    // 59 fast minutes (6 GB/s) and 1 slow minute at a third of speed (2 GB/s).
    for m in 1..=60u64 {
        let rate = if m == 30 { 2 * GB } else { 6 * GB };
        let _ = store
            .record_rate_window(mk_window(m, rate, device_bound_split(), 0))
            .unwrap();
    }
    assert!(
        store.health().device_rate_low.is_some(),
        "device_rate_low warns on 2 GB/s < 0.8 * 6 GB/s"
    );
    assert_eq!(store.rate_monitor().record().lowered, 0);
    assert_eq!(store.rate_monitor().effective_rate_bps(), 6 * GB);
    assert_eq!(store.rate_monitor().write_rate_bps(), 3 * GB);
    assert_eq!(store.rate_monitor().target_threads(), 8);

    // View-change holds and background runs void windows completely.
    let mut held = mk_window(61, GB, device_bound_split(), 0);
    held.hold_occurred = true;
    assert_eq!(
        store.record_rate_window(held).unwrap().verdict,
        WindowVerdict::VoidHoldOrBackground
    );
    let mut bg = mk_window(62, GB, device_bound_split(), 0);
    bg.background_run_occurred = true;
    assert_eq!(
        store.record_rate_window(bg).unwrap().verdict,
        WindowVerdict::VoidHoldOrBackground
    );

    // Combined non-device waits > 10% void window.
    let high_wait = ThreadTimeSplit {
        on_device_ns: 20 * SEC_NS,
        on_core_ns: 4 * SEC_NS,
        on_pace_ns: 2 * SEC_NS,
        on_bounds_ns: 2 * SEC_NS,
        computing_ns: 32 * SEC_NS,
    };
    assert_eq!(
        store
            .record_rate_window(mk_window(63, GB, high_wait, 0))
            .unwrap()
            .verdict,
        WindowVerdict::VoidWaitShareExceeded
    );

    // Optional item 4 (loader-heavy mixed windows > 20% of device bytes).
    store.rate_monitor_mut().set_void_mixed_loader_windows(true);
    let mut mixed = mk_window(64, GB, device_bound_split(), 0);
    mixed.loader_read_bytes = mixed.bytes_moved / 4; // 25% > 20%
    assert_eq!(
        store.record_rate_window(mixed).unwrap().verdict,
        WindowVerdict::VoidMixedLoaders
    );
    assert_eq!(store.health().device_windows_mixed, 1);
    assert_eq!(store.rate_monitor().record().lowered, 0);
}

#[test]
fn the_scrub_does_not_hide_a_slow_device() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(8, (*clock).clone());
    let tables = sample_tables();
    let cfg = base_config(&tables, 4096, 100);
    let mut store = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        cfg,
        clock,
        1_700_000_000_000,
    )
    .unwrap();

    // Scrub active on every single window; device slowed to half (3 GB/s) for 3 hours.
    for m in 1..=180u64 {
        let mut s = mk_window(m, 3 * GB, device_bound_split(), 0);
        s.scrub_active = true;
        let upd = store.record_rate_window(s).unwrap();
        assert!(matches!(upd.verdict, WindowVerdict::Counted { .. }));
    }
    assert_eq!(store.rate_monitor().effective_rate_bps(), 3 * GB);
    assert_eq!(store.rate_monitor().write_rate_bps(), 1_500_000_000);
    assert_eq!(store.rate_monitor().target_threads(), 4);

    // 6 more hours (360 minutes): alternate device-bound 3 GB/s windows and thread-count-bound
    // windows (`on_device < 10%`, reading low because the 4 threads bound). L MUST stay at 3 GB/s.
    let count_bound_split = ThreadTimeSplit {
        on_device_ns: 3 * SEC_NS, // 5% < 10% floor -> fails item 3, not counted
        on_core_ns: 0,
        on_pace_ns: 0,
        on_bounds_ns: 0,
        computing_ns: 57 * SEC_NS,
    };
    for m in 181..=540u64 {
        let mut s = if m.is_multiple_of(2) {
            mk_window(m, 3 * GB, device_bound_split(), 0)
        } else {
            mk_window(m, 2 * GB, count_bound_split, 45 * SEC_NS)
        };
        s.scrub_active = true;
        let upd = store.record_rate_window(s).unwrap();
        assert!(
            !upd.lowered_changed,
            "L must not ratchet down at minute {m}"
        );
    }
    assert_eq!(store.rate_monitor().effective_rate_bps(), 3 * GB);
    assert_eq!(store.rate_monitor().target_threads(), 4);
}

#[test]
fn a_lowered_count_lets_pieces_finish() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(9, (*clock).clone());
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(10)];
    let piece_bytes = 32 * 4096u64;
    let settings = settings_for_tables(
        &tables,
        Settings {
            block_size: 4096,
            table_bytes: 4096,
            snapshot_every: 10_000,
            tier_ratio: 3,
            piece_bytes,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );

    // Part A: hold 8 concurrent pieces at a barrier, lower pool from 8 -> 4 while all 8 execute,
    // check `bound_threads == 8` (and DiskAccount old count) until pre-shrink pieces install,
    // verify all 8 finish cleanly and excess 4 workers exit only afterward.
    let all_entered = Arc::new(Barrier::new(9));
    let release = Arc::new(Barrier::new(9));
    let finished_count = Arc::new(AtomicUsize::new(0));
    let entered_clone = all_entered.clone();
    let release_clone = release.clone();
    let exec = Arc::new(
        move |_dir: Arc<dyn Dir>,
              piece: &zero_rs_state::levels::PlannedPiece,
              _settings: &Settings,
              _reads: Reads,
              _opts: &MergeOptions<'_>| {
            if piece.id.job <= 8 {
                entered_clone.wait();
                release_clone.wait();
            }
            Ok(PieceOutput {
                piece: piece.id,
                written: Vec::new(),
                moved: Vec::new(),
                stats: zero_rs_state::levels::PieceStats::default(),
            })
        },
    );
    let done_clone = finished_count.clone();
    let pool = MergePool::start(
        MergePoolConfig {
            threads: 8,
            bound_reason: BoundReason::DeviceCount,
            piece_bytes,
            write_rate_bps: 0,
            reads: Reads::Direct,
            shared_cores: None,
            lower_priority: None,
            cache: None,
            clock: clock.clone(),
            adopt_existing: false,
            executor: Some(exec),
        },
        Arc::new(move |_part, res| {
            assert!(res.is_ok());
            done_clone.fetch_add(1, Ordering::SeqCst);
        }),
    )
    .unwrap();
    assert!(pool.wait_started(Duration::from_secs(5)));
    pool.register_partition(1, disk.dir("p1"), settings.clone());

    let mk_piece =
        |merge_id: u64, job: u8, seq: u32, is_final: bool| zero_rs_state::levels::PlannedPiece {
            id: zero_rs_state::listing::Piece { boundary: 1, job },
            estimated_bytes: piece_bytes / 2,
            kind: zero_rs_state::levels::PieceKind::Merge {
                merge_id,
                seq,
                started_boundary: 1,
                src_level: 0,
                dst_level: 1,
                last_level: false,
                bottommost: false,
                is_sweep: false,
                input_runs: Vec::new(),
                inputs: Vec::new(),
                erased: Vec::new(),
                range: zero_rs_state::erase::KeyRange::all(),
                is_final,
                appended_table: None,
            },
        };
    pool.enqueue(1, (0..8u32).map(|i| mk_piece(1, (i + 1) as u8, i, i == 7)));

    // Wait until all 8 initial workers are executing pieces 1..=8.
    all_entered.wait();
    assert_eq!(pool.live_workers(), 8);

    // Lower target thread count from 8 -> 4 while all 8 pieces are in flight.
    pool.set_threads(4).unwrap();
    assert_eq!(pool.stats().threads, 4);
    assert_eq!(
        pool.bound_threads(),
        8,
        "output bound keeps old count while pre-shrink pieces run"
    );
    assert_eq!(pool.held_bytes_limit(), 8 * piece_bytes);
    let acct = DiskAccount::compute(pool.bound_threads(), piece_bytes, 3 * GB, 0);
    assert_eq!(acct.held_piece_bytes, 8 * piece_bytes);
    assert_eq!(acct.inflight_piece_bytes, 8 * piece_bytes);

    // Release all 8 pieces; every one completes and excess 4 workers exit cleanly.
    release.wait();
    assert!(pool.wait_idle(Duration::from_secs(5)));
    assert!(pool.wait_workers_at_most(4, Duration::from_secs(5)));
    assert_eq!(finished_count.load(Ordering::SeqCst), 8);
    assert_eq!(pool.live_workers(), 4);
    // Until installation advances past the pre-shrink pieces, bound_threads stays 8.
    assert_eq!(pool.bound_threads(), 8);
    assert!(pool.stats().pieces_held_peak_bytes <= 8 * piece_bytes);

    // Installing all pieces drops bound_threads to 4.
    pool.update_partition_state(1, Some((1, None)), 0);
    assert_eq!(pool.bound_threads(), 4);
    assert_eq!(pool.held_bytes_limit(), 4 * piece_bytes);

    // The 4 surviving workers continue executing subsequent work normally.
    pool.enqueue(1, [mk_piece(2, 9, 0, false), mk_piece(2, 10, 1, true)]);
    assert!(pool.wait_idle(Duration::from_secs(5)));
    assert_eq!(finished_count.load(Ordering::SeqCst), 10);
    pool.update_partition_state(1, Some((2, None)), 0);
    assert_eq!(pool.bound_threads(), 4);

    // Growing back up to 6 spawns 2 more workers dynamically.
    pool.set_threads(6).unwrap();
    assert!(pool.wait_started(Duration::from_secs(5)));
    assert_eq!(pool.live_workers(), 6);
    pool.shutdown();

    // Part B: byte-equal files between a real merge run lowered 8 -> 4 mid-flight and a run at 4
    // throughout.
    let run_real_merge =
        |start_threads: usize, shrink_to: Option<usize>| -> BTreeMap<String, Vec<u8>> {
            let c = Arc::new(SimClock::new(0));
            let d = SimDisk::new(99, (*c).clone());
            let pdir = d.dir("part");
            let ddir = d.dir("dev");
            let mut cfg = base_config(&tables, 1 << 20, 10_000);
            cfg.settings = settings.clone();
            cfg.run_merges_in_step = false;
            let mut st = DiskStore::open(pdir.clone(), ddir, &tables, cfg, c.clone(), 1).unwrap();
            let completed: Arc<Mutex<Vec<PieceOutput>>> = Arc::new(Mutex::new(Vec::new()));
            let comp_cb = completed.clone();
            let mp = MergePool::start(
                MergePoolConfig {
                    threads: start_threads,
                    bound_reason: BoundReason::DeviceCount,
                    piece_bytes,
                    write_rate_bps: 0,
                    reads: Reads::Direct,
                    shared_cores: None,
                    lower_priority: None,
                    cache: Some(st.cache().clone()),
                    clock: c,
                    adopt_existing: false,
                    executor: None,
                },
                Arc::new(move |_, res| {
                    comp_cb.lock().unwrap().push(res.unwrap());
                }),
            )
            .unwrap();
            mp.register_partition(1, pdir.clone(), settings.clone());

            let mut lsn = 1u64;
            for b in 0..6u64 {
                for k in 0..24u64 {
                    if let Some(w) = st.record(Lsn(lsn)) {
                        w.put(
                            TableId(1),
                            format!("key-{:03}", k * 3 + (b % 3)).as_bytes(),
                            format!("val-{b}-{k}-{}", "z".repeat(120)).as_bytes(),
                        );
                    }
                    lsn += 1;
                }
                st.freeze_boundary(b == 5, Vec::new());
                let _ = st.flush_next().unwrap();
                let pieces = st.take_planned_pieces();
                if !pieces.is_empty() {
                    mp.enqueue(1, pieces);
                    if let Some(t) = shrink_to {
                        mp.set_threads(t).unwrap();
                    }
                }
                loop {
                    assert!(mp.wait_idle(Duration::from_secs(5)));
                    let batch: Vec<PieceOutput> = completed.lock().unwrap().drain(..).collect();
                    if batch.is_empty() {
                        break;
                    }
                    for out in batch {
                        let _ = st.apply_piece_output(out).unwrap();
                    }
                    let more = st.take_planned_pieces();
                    if more.is_empty() {
                        break;
                    }
                    mp.enqueue(1, more);
                }
            }
            mp.shutdown();
            let mut files = BTreeMap::new();
            for name in pdir.list().unwrap() {
                if name.ends_with(".run") || name.ends_with(".seal") {
                    files.insert(name.clone(), d.read_file("part", &name).unwrap());
                }
            }
            files
        };

    let files_shrunk = run_real_merge(8, Some(4));
    let files_const4 = run_real_merge(4, None);
    assert!(!files_shrunk.is_empty());
    assert_eq!(files_shrunk, files_const4);
}

#[test]
fn format_measures_b_by_default() {
    let clock = SimClock::new(10);
    let disk = SimDisk::new(10, clock.clone());
    let dev = disk.dir("dev");
    let cfg = test_measure_config(false, 4, 1);

    let record = format_device(
        &*dev,
        &clock,
        1_700_000_000_000,
        None,
        &cfg,
        Some(&advance_for_rate(&clock, 3 * GB)),
    )
    .unwrap();

    assert!(!record.provisional, "default format produces measured B");
    assert_eq!(
        record.source,
        RateSource::Measured {
            window_ms: 1,
            run_ms: 4
        }
    );
    assert_eq!(record.lowered, 0);
    assert_eq!(record.background_bytes, 0);
    assert!(
        (2_900_000_000..=3_100_000_000).contains(&record.rate),
        "unexpected measured rate {}",
        record.rate
    );
    assert!(!dev.exists(MEASURE_TEMP_NAME).unwrap());
    assert_eq!(read_device_record(&*dev, Reads::Direct).unwrap(), record);
}

#[test]
fn a_quick_format_takes_seconds() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(111, clock.clone());
    let dev = disk.dir("dev");
    let part = disk.dir("part");
    let quick_cfg = test_measure_config(true, 2, 1);
    let start_ns = clock.now();
    let record = format_device(
        &*dev,
        &clock,
        1_700_000_000_000,
        None,
        &quick_cfg,
        Some(&advance_for_rate(&clock, 6 * GB)),
    )
    .unwrap();
    let elapsed_s = (clock.now() - start_ns) / SEC_NS;
    assert!(elapsed_s < 15, "quick format took {elapsed_s}s");
    assert!(record.provisional);
    assert!(record.rate <= PROVISIONAL_RATE_CAP_BPS);
    assert_eq!(record.rate, PROVISIONAL_RATE_CAP_BPS);
    assert!(!dev.exists(MEASURE_TEMP_NAME).unwrap());

    // Store opens and serves immediately under provisional B.
    let tables = sample_tables();
    let mut scfg = base_config(&tables, 4096, 100);
    scfg.stated_device_rate = None;
    let mut store =
        DiskStore::open(part, dev, &tables, scfg, Arc::new(clock), 1_700_000_000_000).unwrap();
    if let Some(w) = store.record(Lsn(1)) {
        w.put(TableId(1), b"hello", b"world");
    }
    let _ = store.publish();
    let mut out = Vec::new();
    assert!(store.version().get(TableId(1), b"hello", &mut out).unwrap());
    assert_eq!(out, b"world");
    assert!(store.health().device_record.provisional);
}

#[test]
fn a_provisional_b_that_binds_is_named() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(12, (*clock).clone());
    let dev = disk.dir("dev");
    let part = disk.dir("part");

    let qcfg = test_measure_config(true, 1, 1);
    let rec = format_device(
        &*dev,
        &*clock,
        1_700_000_000_000,
        None,
        &qcfg,
        Some(&advance_for_rate(&clock, 6 * GB)),
    )
    .unwrap();
    assert!(rec.provisional);
    assert_eq!(rec.rate, GB);

    let tables = sample_tables();
    let mut cfg = base_config(&tables, 4096, 100);
    cfg.stated_device_rate = None;
    cfg.device_measure = DeviceMeasureMode::Background;
    cfg.measure_config = MeasureConfig {
        ring_bytes: 256 * 1024,
        chunk_bytes: 64 * 1024,
        duration_ms: 2,
        window_ms: 1,
        quick: false,
        reads: Reads::Direct,
        max_background_bytes: Some(8 << 20),
    };
    let mut store =
        DiskStore::open(part, dev, &tables, cfg, clock.clone(), 1_700_000_000_000).unwrap();

    // Under provisional B with scrub running, threads waiting on their number (< 10% on device,
    // piece waiting >= 50%) raise `device_rate_provisional_binds` within one window.
    let mut w = mk_window(
        1,
        GB,
        ThreadTimeSplit {
            on_device_ns: 2 * SEC_NS,
            on_core_ns: 0,
            on_pace_ns: 0,
            on_bounds_ns: 0,
            computing_ns: 58 * SEC_NS,
        },
        40 * SEC_NS,
    );
    w.scrub_active = true;
    let _ = store.record_rate_window(w).unwrap();
    let pwarn = store
        .health()
        .device_rate_provisional_binds
        .expect("provisional B binding must be named within one window");
    assert_eq!(pwarn.rate_bps, GB);
    assert!(pwarn.waited_on_threads);
    assert_eq!(pwarn.runs_owed, 4);
    assert_eq!(pwarn.commands_refused, 12);
    assert!(store.health().device_rate_binds.is_none());

    // With ONLY the scrub active (DeviceActivity::default() is quiet!), background run starts
    // after 60 s, pauses the scrub, completes, lifts B to ~6 GB/s, and resumes the scrub.
    let mut scrubber = Scrubber::new(0, Reads::Direct, ScrubMode::VerifyOnly, false, None);
    assert_eq!(
        store
            .step_background_measure(
                1_700_000_060_000,
                DeviceActivity::default(),
                Some(&mut scrubber),
                None,
            )
            .unwrap(),
        BackgroundStep::WaitingForQuiet
    );
    clock.advance(QUIET_BEFORE_BG_RUN_NS);

    let mut saw_paused = false;
    let mut completed_rate = None;
    let hook = advance_for_rate(&clock, 6 * GB);
    for _ in 0..500 {
        let step = store
            .step_background_measure(
                1_700_000_120_000,
                DeviceActivity::default(),
                Some(&mut scrubber),
                Some(&hook),
            )
            .unwrap();
        match step {
            BackgroundStep::Running { .. } => {
                assert!(scrubber.is_paused_for_background_run());
                assert_eq!(scrubber.step(clock.now()).unwrap(), ScrubStep::Paused);
                saw_paused = true;
            }
            BackgroundStep::Completed {
                measured_rate_bps, ..
            } => {
                completed_rate = Some(measured_rate_bps);
                break;
            }
            other => panic!("unexpected step {other:?}"),
        }
    }
    assert!(saw_paused, "scrub must pause while background run executes");
    assert!(
        !scrubber.is_paused_for_background_run(),
        "scrub must resume once background run completes"
    );
    let lifted = completed_rate.expect("background run must complete");
    assert!(lifted > 5 * GB && lifted <= 7 * GB, "got {lifted}");
    assert!(!store.health().device_record.provisional);
    assert!(store.health().device_rate_provisional_binds.is_none());
    assert_eq!(default_merge_threads(lifted), 8);
}

#[test]
fn the_background_run_gives_way_to_work() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(13, (*clock).clone());
    let dev = disk.dir("dev");
    let part = disk.dir("part");

    let qcfg = test_measure_config(true, 1, 1);
    let _ = format_device(
        &*dev,
        &*clock,
        1_700_000_000_000,
        None,
        &qcfg,
        Some(&advance_for_rate(&clock, 6 * GB)),
    )
    .unwrap();

    let cap = 3 * 4096u64;
    let tables = sample_tables();
    let mut cfg = base_config(&tables, 4096, 100);
    cfg.stated_device_rate = None;
    cfg.device_measure = DeviceMeasureMode::Background;
    cfg.measure_config = MeasureConfig {
        ring_bytes: 8 * 4096,
        chunk_bytes: 4096,
        duration_ms: 10_000,
        window_ms: 2_000,
        quick: false,
        reads: Reads::Direct,
        max_background_bytes: Some(cap),
    };
    let mut store = DiskStore::open(
        part.clone(),
        dev.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        10,
    )
    .unwrap();
    let mut scrubber = Scrubber::new(0, Reads::Direct, ScrubMode::VerifyOnly, false, None);

    // Not quiet for 60 s yet: 59 s stays WaitingForQuiet.
    assert_eq!(
        store
            .step_background_measure(10, DeviceActivity::default(), Some(&mut scrubber), None)
            .unwrap(),
        BackgroundStep::WaitingForQuiet
    );
    clock.advance(59 * SEC_NS);
    assert_eq!(
        store
            .step_background_measure(11, DeviceActivity::default(), Some(&mut scrubber), None)
            .unwrap(),
        BackgroundStep::WaitingForQuiet
    );
    // Log write > 1 MB/s resets quiet timer.
    assert_eq!(
        store
            .step_background_measure(
                12,
                DeviceActivity {
                    log_write_rate_bps: 2_000_000,
                    ..DeviceActivity::default()
                },
                Some(&mut scrubber),
                None,
            )
            .unwrap(),
        BackgroundStep::WaitingForQuiet
    );

    // Wait a full 60 s quiet, run 1 chunk, then interrupt with a flush: stops within 1 chunk.
    assert_eq!(
        store
            .step_background_measure(13, DeviceActivity::default(), Some(&mut scrubber), None)
            .unwrap(),
        BackgroundStep::WaitingForQuiet
    );
    clock.advance(QUIET_BEFORE_BG_RUN_NS);
    let r1 = store
        .step_background_measure(
            14,
            DeviceActivity::default(),
            Some(&mut scrubber),
            Some(&|_| clock.advance(1_000)),
        )
        .unwrap();
    assert_eq!(
        r1,
        BackgroundStep::Running {
            chunk_bytes_written: 4096,
            bytes_written_total: 4096,
        }
    );
    assert!(scrubber.is_paused_for_background_run());
    assert!(dev.exists(MEASURE_TEMP_NAME).unwrap());

    let abandoned = store
        .step_background_measure(
            15,
            DeviceActivity {
                flush_active: true,
                ..DeviceActivity::default()
            },
            Some(&mut scrubber),
            None,
        )
        .unwrap();
    assert_eq!(
        abandoned,
        BackgroundStep::Abandoned {
            bytes_written_total: 4096,
        }
    );
    assert!(!scrubber.is_paused_for_background_run());
    assert!(!dev.exists(MEASURE_TEMP_NAME).unwrap());

    // Restart preserves background_bytes across restarts so total NEVER passes cap.
    let mut reopened = DiskStore::open(part, dev.clone(), &tables, cfg, clock.clone(), 20).unwrap();
    assert_eq!(reopened.rate_monitor().record().background_bytes, 4096);
    assert_eq!(
        reopened
            .step_background_measure(20, DeviceActivity::default(), Some(&mut scrubber), None)
            .unwrap(),
        BackgroundStep::WaitingForQuiet
    );
    clock.advance(QUIET_BEFORE_BG_RUN_NS);
    let r2 = reopened
        .step_background_measure(
            21,
            DeviceActivity::default(),
            Some(&mut scrubber),
            Some(&|_| clock.advance(1_000)),
        )
        .unwrap();
    assert_eq!(
        r2,
        BackgroundStep::Running {
            chunk_bytes_written: 4096,
            bytes_written_total: 8192,
        }
    );
    let r3 = reopened
        .step_background_measure(
            22,
            DeviceActivity::default(),
            Some(&mut scrubber),
            Some(&|_| clock.advance(1_000)),
        )
        .unwrap();
    assert_eq!(
        r3,
        BackgroundStep::CapReached {
            bytes_written_total: cap,
        }
    );
    assert_eq!(reopened.rate_monitor().record().background_bytes, cap);
    assert!(!dev.exists(MEASURE_TEMP_NAME).unwrap());
    assert!(reopened.rate_monitor().record().provisional);

    // Verify completed run lifts B only ONCE (subsequent step returns Idle).
    assert!(
        reopened
            .rate_monitor_mut()
            .apply_measured_rate(5 * GB, 100, 600, 30, true)
    );
    assert!(
        !reopened
            .rate_monitor_mut()
            .apply_measured_rate(9 * GB, 100, 600, 31, true),
        "B must lift at most once from background measurement"
    );
    assert_eq!(reopened.rate_monitor().record().rate, 5 * GB);
    assert_eq!(
        reopened
            .step_background_measure(32, DeviceActivity::default(), Some(&mut scrubber), None)
            .unwrap(),
        BackgroundStep::Idle
    );
}

#[test]
fn the_cache_follows_the_footers() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(14, (*clock).clone());
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(20)];

    // 1. Default floor is 1 GiB when account permits, bounded by `cache_account_bytes`.
    let mut cfg = base_config(&tables, 1 << 20, 10_000);
    cfg.cache_account_bytes = 2 << 30;
    cfg.run_merges_in_step = false;
    let mut store = DiskStore::open(
        disk.dir("p1"),
        disk.dir("d1"),
        &tables,
        cfg,
        clock.clone(),
        1,
    )
    .unwrap();
    assert_eq!(store.cache().limit(), 1 << 30);

    // Flush a run: declared bytes rise, cache stays at max(1 GiB, 2 * declared).
    if let Some(w) = store.record(Lsn(1)) {
        w.put(TableId(1), b"k1", b"v1");
    }
    store.freeze_boundary(false, Vec::new());
    let out = store.flush_next().unwrap().unwrap();
    assert!(store.declared_part_bytes() >= 8192);
    assert_eq!(out.cache_limit, 1 << 30);
    assert!(store.health().filters_not_pinned.is_none());

    // 2. When memory account is smaller than `2 * declared`, cache clamps to account and
    // `filters_not_pinned` is raised in health.
    let small_account = 8192u64; // pinned half = 4096 bytes (< 2 blocks = 8192 bytes!)
    let mut cfg_tight = base_config(&tables, 1 << 20, 10_000);
    cfg_tight.cache_account_bytes = small_account;
    cfg_tight.run_merges_in_step = false;
    let mut tight =
        DiskStore::open(disk.dir("p2"), disk.dir("d2"), &tables, cfg_tight, clock, 1).unwrap();
    assert_eq!(tight.cache().limit(), small_account);
    for i in 1..=3u64 {
        if let Some(w) = tight.record(Lsn(i)) {
            w.put(TableId(1), format!("k-{i}").as_bytes(), b"payload");
        }
        tight.freeze_boundary(false, Vec::new());
        let f = tight.flush_next().unwrap().unwrap();
        assert_eq!(
            f.cache_limit, small_account,
            "cache must never grow past account"
        );
    }
    let np = tight
        .health()
        .filters_not_pinned
        .expect("filters_not_pinned must be reported when account is short");
    assert!(np.not_pinned > 0);
}

#[test]
fn after_a_restart_the_newest_parts_are_loaded_ahead() {
    let clock = Arc::new(SimClock::new(1_000));
    let disk = SimDisk::new(15, (*clock).clone());
    let dir = disk.dir("part");
    let dev = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(16)];
    let mut cfg = base_config(&tables, 1 << 20, 10_000);
    cfg.settings.tier_ratio = 8; // keep 3 separate L0 runs in the seal
    cfg.prefetch_rate_bps = DEFAULT_PREFETCH_RATE_BPS;

    let mut store = DiskStore::open(
        dir.clone(),
        dev.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    for b in 1..=3u64 {
        if let Some(w) = store.record(Lsn(b)) {
            w.put(TableId(1), b"a-000", format!("lo-{b}").as_bytes());
            w.put(TableId(1), b"z-999", format!("hi-{b}").as_bytes());
            w.put(TableId(1), format!("m-{b:03}").as_bytes(), b"val");
        }
        store.freeze_boundary(b == 3, Vec::new());
        drain_all_steps(&mut store);
    }
    drop(store);

    // Restart with a brand-new cold cache.
    let mut reopened = DiskStore::open(dir.clone(), dev, &tables, cfg, clock.clone(), 2).unwrap();
    assert_eq!(reopened.prefetcher().rate_bps(), 64 << 20);
    assert!(reopened.prefetcher().remaining() >= 6);
    assert_eq!(
        reopened
            .disk_version()
            .get_in_memory(TableId(1), b"m-absent"),
        Err(NotLoaded),
        "before read-ahead finishes, filter part is not in cache"
    );

    // Drive prefetch to completion, advancing the simulated clock whenever the 64 MiB/s pacer asks.
    loop {
        match reopened.step_prefetch(clock.now()).unwrap() {
            PrefetchStep::Done { pinned_full } => {
                assert!(!pinned_full);
                break;
            }
            PrefetchStep::Wait(ns) => clock.advance(ns),
            PrefetchStep::Loaded { damaged, .. } => assert!(damaged.is_empty()),
        }
    }

    // Verify exact order: every Index block precedes every Filter block, and within each kind
    // boundaries strictly descend (newest boundary first).
    let order = reopened.prefetcher().loaded_order();
    assert!(!order.is_empty());
    let first_filter = order
        .iter()
        .position(|(_, _, k)| *k == BlockKind::Filter)
        .expect("expected filter parts loaded");
    assert!(
        order[..first_filter]
            .iter()
            .all(|(_, _, k)| *k == BlockKind::Index),
        "all index blocks must precede filter parts"
    );
    assert!(
        order[first_filter..]
            .iter()
            .all(|(_, _, k)| *k == BlockKind::Filter),
        "no index block after filter parts"
    );
    for w in order[..first_filter].windows(2) {
        assert!(
            w[0].0.boundary() >= w[1].0.boundary(),
            "index blocks must load newest boundary first"
        );
    }
    for w in order[first_filter..].windows(2) {
        assert!(
            w[0].0.boundary() >= w[1].0.boundary(),
            "filter parts must load newest boundary first"
        );
    }

    // Once loaded ahead, an absent key in the newest (and every) file reads NOTHING from disk.
    let reads_before = disk.stats_in("part").direct_reads;
    assert_eq!(
        reopened
            .disk_version()
            .get_in_memory(TableId(1), b"m-absent-xyz"),
        Ok(None)
    );
    let mut out = Vec::new();
    assert!(
        !reopened
            .version()
            .get(TableId(1), b"m-absent-xyz", &mut out)
            .unwrap()
    );
    assert_eq!(disk.stats_in("part").direct_reads, reads_before);

    // Re-scheduling read-ahead (as after installing a received stream) also stops cleanly when
    // pinned half is full.
    let small_cache = Arc::new(BlockCache::new(8192, 1)); // pinned half = 4096 (1 block)
    let live = reopened.levels().installed().file_ids();
    let footers = reopened.meta_cache().footers_for(&live);
    let mut pf = zero_rs_state::disk::PinnedPrefetcher::from_footers(&footers, 4096, 64 << 20);
    let mut pool = LoaderPool::new(4096, dir.write_unit());
    let s1 = pf
        .step(&*dir, &small_cache, &mut pool, Reads::Direct, 10_000)
        .unwrap();
    assert!(matches!(
        s1,
        PrefetchStep::Loaded {
            blocks_loaded: 1,
            ..
        }
    ));
    let s2 = pf
        .step(&*dir, &small_cache, &mut pool, Reads::Direct, 10_000_000)
        .unwrap();
    assert_eq!(s2, PrefetchStep::Done { pinned_full: true });
}

#[test]
fn a_start_without_its_device_record_goes_on_provisional() {
    let tables = sample_tables();

    // Case A: device record removed (absent).
    let clock_a = Arc::new(SimClock::new(0));
    let disk_a = SimDisk::new(16, (*clock_a).clone());
    let part_a = disk_a.dir("part");
    let dev_a = disk_a.dir("dev");
    let mut cfg = base_config(&tables, 4096, 100);
    cfg.stated_device_rate = None;
    cfg.measure_config = MeasureConfig {
        ring_bytes: 256 * 1024,
        chunk_bytes: 64 * 1024,
        duration_ms: 2,
        window_ms: 1,
        quick: false,
        reads: Reads::Direct,
        max_background_bytes: Some(8 << 20),
    };
    assert!(!dev_a.exists(DEVICE_RECORD_NAME).unwrap());
    let mut store_a = DiskStore::open(
        part_a,
        dev_a.clone(),
        &tables,
        cfg.clone(),
        clock_a.clone(),
        500,
    )
    .unwrap();
    let ha = store_a.health();
    assert_eq!(ha.device_record_missing, Some(DeviceRecordMissing::Absent));
    assert!(ha.device_record.provisional);
    assert!(ha.device_record.rate <= PROVISIONAL_RATE_CAP_BPS);
    assert_eq!(ha.device_record.lowered, 0);
    assert_eq!(ha.device_record.background_bytes, 0);
    // New provisional record is written immediately so the next start finds it.
    assert!(dev_a.exists(DEVICE_RECORD_NAME).unwrap());

    // First quiet minute triggers background run and lifts B to 6 GB/s.
    assert_eq!(
        store_a
            .step_background_measure(500, DeviceActivity::default(), None, None)
            .unwrap(),
        BackgroundStep::WaitingForQuiet
    );
    clock_a.advance(QUIET_BEFORE_BG_RUN_NS);
    let hook_a = advance_for_rate(&clock_a, 6 * GB);
    let mut lifted_a = false;
    for _ in 0..500 {
        if let BackgroundStep::Completed { .. } = store_a
            .step_background_measure(600, DeviceActivity::default(), None, Some(&hook_a))
            .unwrap()
        {
            lifted_a = true;
            break;
        }
    }
    assert!(lifted_a);
    assert!(!store_a.health().device_record.provisional);
    assert!(store_a.health().device_record_missing.is_none());

    // Case B: device record present but corrupt.
    assert!(disk_a.corrupt("dev", DEVICE_RECORD_NAME, 12, 0xff));
    let clock_b = Arc::new(SimClock::new(0));
    let store_b = DiskStore::open(disk_a.dir("part"), dev_a, &tables, cfg, clock_b, 700).unwrap();
    let hb = store_b.health();
    assert!(matches!(
        hb.device_record_missing,
        Some(DeviceRecordMissing::Invalid(_))
    ));
    assert!(hb.device_record.provisional);
    assert!(hb.device_record.rate <= PROVISIONAL_RATE_CAP_BPS);
    assert_eq!(hb.device_record.lowered, 0);
    assert_eq!(hb.device_record.background_bytes, 0);
}

#[test]
fn view_pool_bytes_default_follows_min_b_l() {
    // 30 s * pace (min(B, L) / 2): 13.97 GiB (~14.0), 41.91 GiB (~41.9), 83.82 GiB (~83.8).
    let gib = (1u64 << 30) as f64;
    let p1 = default_view_pool_bytes(GB);
    let p3 = default_view_pool_bytes(3 * GB);
    let p6 = default_view_pool_bytes(6 * GB);
    assert_eq!(p1, 30 * default_merge_write_rate(GB));
    assert_eq!(p3, 30 * default_merge_write_rate(3 * GB));
    assert_eq!(p6, 30 * default_merge_write_rate(6 * GB));
    assert!(((p1 as f64 / gib) - 14.0).abs() < 0.05);
    assert!(((p3 as f64 / gib) - 41.9).abs() < 0.05);
    assert!(((p6 as f64 / gib) - 83.8).abs() < 0.05);
    assert_eq!(default_view_pool_bytes(0), 0);

    // Lowering L lowers `view_pool_bytes` immediately in `DiskStore`.
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(17, (*clock).clone());
    let tables = sample_tables();
    let cfg = base_config(&tables, 4096, 100);
    let mut store = DiskStore::open(disk.dir("p"), disk.dir("d"), &tables, cfg, clock, 1).unwrap();
    assert_eq!(store.view_pool_bytes(), p6);
    for m in 1..=60u64 {
        let _ = store
            .record_rate_window(mk_window(m, 3 * GB, device_bound_split(), 0))
            .unwrap();
    }
    assert_eq!(store.view_pool_bytes(), p3);
    assert_eq!(store.health().view_pool_bytes, p3);
}

#[test]
fn admission_by_runs_owed_and_hold_refusals_and_log_room() {
    // Factor `3 + l0_max` (7 at default l0_max = 4).
    assert_eq!(DEFAULT_FROZEN_MAX, 2);
    assert_eq!(DEFAULT_L0_MAX, 4);
    assert_eq!(DEFAULT_L0_HARD, 16);
    assert_eq!(disk_log_room_factor(DEFAULT_L0_MAX), 7);
    assert!(check_disk_log_room(700_000, 100_000, 4, 1).is_ok());
    assert!(check_disk_log_room(699_999, 100_000, 4, 1).is_err());
    assert!(check_disk_log_room(100_000, 100_000, 4, 20).is_ok());
    assert!(check_disk_log_room(100_000, 0, 4, 1).is_err());

    // Admission controller: free <= 2, paced 3..=4, refused > 4, hold counter tracks refusals.
    let mut adm = AdmissionController::new(4, 1_000, 0);
    adm.record_retired(0, 1_000);
    adm.record_retired(SEC_NS, 1_000); // 1_000 B/s
    assert!((adm.retire_rate_bps() - 1_000.0).abs() < 1.0);
    assert_eq!(
        adm.decide(SEC_NS, 2, None, None, 500, false),
        AdmissionDecision::Admit
    );
    // At 3 runs owed, drain the 1_000 B bucket, then next command before refill is refused.
    assert_eq!(
        adm.decide(SEC_NS, 3, None, None, 1_000, false),
        AdmissionDecision::Admit
    );
    assert_eq!(
        adm.decide(SEC_NS, 3, None, None, 500, false),
        AdmissionDecision::Overloaded {
            runs_owed: 3,
            during_hold: false,
        }
    );
    // Past l0_max during a view-change hold increments `refused_during_hold`.
    assert_eq!(
        adm.decide(SEC_NS, 5, None, None, 10, true),
        AdmissionDecision::Overloaded {
            runs_owed: 5,
            during_hold: true,
        }
    );
    assert_eq!(adm.refused_during_hold(), 1);
    assert_eq!(adm.refused_total(), 2);

    // Inherited post-failover debt (> l0_max) admits at half local retire rate (500 B/s).
    adm.set_inherited_debt(true);
    assert_eq!(
        adm.decide(2 * SEC_NS, 6, None, None, 500, false),
        AdmissionDecision::Admit
    );
    assert_eq!(
        adm.decide(2 * SEC_NS, 6, None, None, 100, false),
        AdmissionDecision::Overloaded {
            runs_owed: 6,
            during_hold: false,
        }
    );

    // Standby `must_wait()` triggers at `frozen_max = 2` and `l0_hard = 16`, NOT below.
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(18, (*clock).clone());
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(10)];
    let mut cfg = base_config(&tables, 1 << 20, 10_000);
    cfg.run_merges_in_step = false;
    let mut store = DiskStore::open(disk.dir("p"), disk.dir("d"), &tables, cfg, clock, 1).unwrap();

    if let Some(w) = store.record(Lsn(1)) {
        w.put(TableId(1), b"a", b"1");
    }
    store.freeze_boundary(false, Vec::new());
    assert!(!store.must_wait(), "1 frozen table < frozen_max (2)");
    if let Some(w) = store.record(Lsn(2)) {
        w.put(TableId(1), b"b", b"2");
    }
    store.freeze_boundary(false, Vec::new());
    assert!(store.must_wait(), "2 frozen tables == frozen_max (2)");

    // log_reserve prevents flush from consuming reserved log space without losing frozen table.
    store.set_disk_free_bytes(Some(100));
    assert!(matches!(store.flush_next(), Err(StoreError::Full(_))));
    assert_eq!(store.frozen_count(), 2);
    store.set_disk_free_bytes(None);
    let _ = store.flush_next().unwrap();
    let _ = store.flush_next().unwrap();
    assert!(!store.must_wait());

    // Push runs owed up to `l0_hard = 16` with merges disabled: must_wait flips true at 16.
    let mut next_lsn = 3u64;
    while store.runs_owed() < DEFAULT_L0_HARD {
        assert!(!store.must_wait(), "below l0_hard ({})", store.runs_owed());
        if let Some(w) = store.record(Lsn(next_lsn)) {
            w.put(TableId(1), format!("k-{next_lsn}").as_bytes(), b"v");
        }
        next_lsn += 1;
        store.freeze_boundary(false, Vec::new());
        let _ = store.flush_next().unwrap();
    }
    assert_eq!(store.runs_owed(), DEFAULT_L0_HARD);
    assert!(store.must_wait(), "runs_owed == l0_hard (16) must wait");

    // SealRing holds 64 entries and classifies Match / Mismatch / Uncompared.
    let mut ring = SealRing::new();
    for b in 1..=(SEAL_RING_CAP as u64 + 2) {
        let mut h = [0u8; 16];
        h[0] = b as u8;
        ring.record(b, h);
    }
    assert_eq!(ring.len(), SEAL_RING_CAP);
    assert_eq!(ring.compare(1, [1; 16]), SealCompare::Uncompared);
    let mut h65 = [0u8; 16];
    h65[0] = 65;
    assert_eq!(ring.compare(65, h65), SealCompare::Match);
    assert!(matches!(
        ring.compare(65, [0xff; 16]),
        SealCompare::Mismatch { .. }
    ));
    assert_eq!(ring.uncompared_reports(), 1);
    assert_eq!(ring.mismatch_reports(), 1);

    // Whole-device endurance counters.
    let mut wt = DeviceWriteTotals {
        log_shares_device: true,
        ..DeviceWriteTotals::default()
    };
    wt.record_store_write(1000);
    wt.record_log_write(250);
    assert_eq!(wt.log_device_bytes_written, 250);
    assert_eq!(wt.store_device_bytes_written, 1250);
    assert!(DeviceWriteTotals::warns_endurance(40, 10, 3.0));
    assert!(!DeviceWriteTotals::warns_endurance(20, 10, 3.0));

    // Linux schedstat parser (cross-platform) + live read on Linux.
    let parsed = parse_schedstat("123456789 9876543 42\n").unwrap();
    assert_eq!(parsed.cpu_ns, 123_456_789);
    assert_eq!(parsed.runqueue_wait_ns, 9_876_543);
    assert_eq!(parsed.timeslices, 42);
    assert!(parse_schedstat("bad").is_none());
    #[cfg(target_os = "linux")]
    let _ = zero_rs_state::merge::read_thread_schedstat();
}

#[test]
fn range_deleted_keys_stay_deleted_after_reopen() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(31, (*clock).clone());
    let dir = disk.dir("part");
    let dev = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(12)];
    let mut cfg = base_config(&tables, 1 << 20, 10_000);
    cfg.settings.tier_ratio = 8; // keep range-delete L0 run unmerged across seal & reopen

    let mut store = DiskStore::open(
        dir.clone(),
        dev.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    if let Some(w) = store.record(Lsn(1)) {
        for i in 1..=6u8 {
            w.put(
                TableId(1),
                format!("k-{i:02}").as_bytes(),
                format!("v-{i:02}").as_bytes(),
            );
        }
    }
    store.freeze_boundary(false, Vec::new());
    let _ = store.flush_next().unwrap();

    // Flush a range deletion covering [k-02, k-06) and seal the checkpoint.
    if let Some(w) = store.record(Lsn(2)) {
        w.delete_range(TableId(1), b"k-02", b"k-06");
        w.put(TableId(1), b"k-07", b"v-07");
    }
    store.freeze_boundary(true, b"rdel-cp".to_vec());
    let rdel_id = store.flush_next().unwrap().unwrap().file.unwrap();
    drain_all_steps(&mut store);
    drop(store);

    // Reopen cleanly: verified ranges from startup footer reading populate meta_cache directly
    // without a second Run::open or empty-range fallback.
    let mut reopened = DiskStore::open(dir, dev, &tables, cfg, clock.clone(), 2).unwrap();
    let cached_run = reopened
        .meta_cache()
        .get(rdel_id)
        .expect("range-delete run must be cached from startup");
    assert!(cached_run.deletes(&zero_rs_state::disk::encode_key(TableId(1), b"k-03")));

    let ver = reopened.disk_version();
    for i in 2..=5u8 {
        let key = format!("k-{i:02}");
        let mut out = Vec::new();
        assert!(
            !ver.get(TableId(1), key.as_bytes(), &mut out).unwrap(),
            "{key} must stay deleted after reopen"
        );
    }
    for i in [1u8, 6, 7] {
        let key = format!("k-{i:02}");
        let mut out = Vec::new();
        assert!(ver.get(TableId(1), key.as_bytes(), &mut out).unwrap());
        assert_eq!(out, format!("v-{i:02}").as_bytes());
    }
    assert_eq!(
        collect_table(&*ver, TableId(1))
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec![b"k-01".to_vec(), b"k-06".to_vec(), b"k-07".to_vec()]
    );

    // Warm pinned blocks via prefetcher and confirm get_in_memory also honors range deletion.
    loop {
        match reopened.step_prefetch(clock.now()).unwrap() {
            PrefetchStep::Done { .. } => break,
            PrefetchStep::Wait(ns) => clock.advance(ns),
            PrefetchStep::Loaded { damaged, .. } => assert!(damaged.is_empty()),
        }
    }
    assert_eq!(
        reopened.disk_version().get_in_memory(TableId(1), b"k-03"),
        Ok(None)
    );
}

#[test]
fn settings_mismatch_leaves_device_dir_and_temps_untouched() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(32, (*clock).clone());
    let tables = sample_tables();
    let cfg = base_config(&tables, 1 << 20, 10_000);

    // Case 1: sealed checkpoint with mismatched settings must NOT touch empty device_dir.
    let part1 = disk.dir("part1");
    let dev_init = disk.dir("dev_init");
    let mut store = DiskStore::open(
        part1.clone(),
        dev_init,
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    if let Some(w) = store.record(Lsn(1)) {
        w.put(TableId(1), b"a", b"1");
    }
    store.freeze_boundary(true, b"s1".to_vec());
    drain_all_steps(&mut store);
    drop(store);

    let fresh_dev = disk.dir("fresh_dev");
    assert!(!fresh_dev.exists(DEVICE_RECORD_NAME).unwrap());
    let mut bad_cfg = cfg.clone();
    bad_cfg.stated_device_rate = None;
    bad_cfg.settings.tier_ratio = 9;
    assert!(matches!(
        DiskStore::open(
            part1,
            fresh_dev.clone(),
            &tables,
            bad_cfg.clone(),
            clock.clone(),
            2
        ),
        Err(DiskOpenError::Ladder(LadderError::SettingsMismatch(_)))
    ));
    assert!(
        !fresh_dev.exists(DEVICE_RECORD_NAME).unwrap(),
        "settings mismatch must not create or mutate device record"
    );

    // Case 2: unsealed intact `.intent` only (no `.seal`) with mismatched settings still refuses
    // BEFORE removing any leftover `.tmp` file.
    let part2 = disk.dir("part2");
    let intent = zero_rs_state::listing::Intent {
        settings: cfg.settings.clone(),
        boundary: 1,
        position: 1,
        places: Vec::new(),
        merges: Vec::new(),
        files: Vec::new(),
        pieces: Vec::new(),
        small: Vec::new(),
    };
    let _ = checkpoint::write_intent(&*part2, &intent, Reads::Direct).unwrap();
    {
        let mut t = part2.create("unsealed.tmp").unwrap();
        t.write_at(0, b"keep").unwrap();
        t.sync().unwrap();
    }
    part2.sync().unwrap();

    let fresh_dev2 = disk.dir("fresh_dev2");
    assert!(matches!(
        DiskStore::open(
            part2.clone(),
            fresh_dev2.clone(),
            &tables,
            bad_cfg,
            clock,
            3
        ),
        Err(DiskOpenError::Ladder(LadderError::SettingsMismatch(_)))
    ));
    assert!(
        part2.exists("unsealed.tmp").unwrap(),
        "intent settings mismatch must not delete temp files"
    );
    assert!(!fresh_dev2.exists(DEVICE_RECORD_NAME).unwrap());
}

#[test]
fn range_limit_zero_kept_and_flush_adoption_hash_check() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(33, (*clock).clone());
    let part = disk.dir("part");
    let dev = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(10)];
    let cfg = base_config(&tables, 1 << 20, 10_000);

    let mut store = DiskStore::open(part.clone(), dev, &tables, cfg.clone(), clock, 1).unwrap();
    let mut mem = MemStore::new(&tables);

    // Empty store: limit == 0 returns Ok(true) on both MemStore and DiskStore.
    assert!(
        store
            .version()
            .range(TableId(1), KeyRange::all(), 0, &mut |_, _| {
                panic!("must not visit with limit 0")
            })
            .unwrap()
    );
    assert!(
        mem.version()
            .range(TableId(1), KeyRange::all(), 0, &mut |_, _| {
                panic!("must not visit with limit 0")
            })
            .unwrap()
    );

    if let Some(w) = store.record(Lsn(5)) {
        w.put(TableId(1), b"alpha", b"payload");
    }
    if let Some(w) = mem.record(Lsn(5)) {
        w.put(TableId(1), b"alpha", b"payload");
    }
    let _ = store.publish();
    let _ = mem.publish();

    // Non-empty store: limit == 0 returns Ok(false) matching MemStore.
    let d_done = store
        .version()
        .range(TableId(1), KeyRange::all(), 0, &mut |_, _| {
            panic!("must not visit with limit 0")
        })
        .unwrap();
    let m_done = mem
        .version()
        .range(TableId(1), KeyRange::all(), 0, &mut |_, _| {
            panic!("must not visit with limit 0")
        })
        .unwrap();
    assert!(!m_done);
    assert_eq!(d_done, m_done);

    // StateVersion::kept returns 0 for older >= position and > 0 for older < position.
    let ver = store.version();
    assert_eq!(ver.position(), Lsn(5));
    assert_eq!(ver.kept(Lsn(5)), 0);
    assert_eq!(ver.kept(Lsn(6)), 0);
    assert!(ver.kept(Lsn(4)) > 0);
    assert!(ver.kept(Lsn(0)) > 0);

    // Flush adoption checks both byte length and index+footer SHA-256 hash.
    store.freeze_boundary(false, Vec::new());
    let out = store.flush_next().unwrap().unwrap();
    let fid = out.file.unwrap();
    let run = store.meta_cache().get(fid).unwrap();
    let file = part.open(&fid.file_name()).unwrap();
    let actual_len = file.len().unwrap();
    let blocks = zero_rs_state::run::FileBlocks::new(&*file, 4096, Reads::Direct);
    let actual_hash = run.footer_hash(&blocks).unwrap();
    let mut wrong_hash = actual_hash;
    wrong_hash[0] ^= 0xff;

    assert!(
        zero_rs_state::ladder::adopt_flush_run(
            &*part,
            out.boundary,
            run.footer(),
            actual_len + 4096,
            &actual_hash,
            &cfg.settings,
            Reads::Direct,
        )
        .unwrap()
        .is_none(),
        "wrong length must refuse flush adoption"
    );
    assert!(
        zero_rs_state::ladder::adopt_flush_run(
            &*part,
            out.boundary,
            run.footer(),
            actual_len,
            &wrong_hash,
            &cfg.settings,
            Reads::Direct,
        )
        .unwrap()
        .is_none(),
        "wrong footer hash must refuse flush adoption"
    );
    let adopted = zero_rs_state::ladder::adopt_flush_run(
        &*part,
        out.boundary,
        run.footer(),
        actual_len,
        &actual_hash,
        &cfg.settings,
        Reads::Direct,
    )
    .unwrap()
    .expect("matching length and footer hash must adopt");
    assert_eq!(adopted.layout, *run.layout());
}

#[test]
fn merge_device_io_ns_counts_input_reads() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(34, (*clock).clone());
    let part = disk.dir("part");
    let dev = disk.dir("dev");
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(10)];
    let mut cfg = base_config(&tables, 1 << 20, 10_000);
    cfg.settings.tier_ratio = 2;
    cfg.run_merges_in_step = false;

    let mut store =
        DiskStore::open(part.clone(), dev, &tables, cfg.clone(), clock.clone(), 1).unwrap();
    if let Some(w) = store.record(Lsn(1)) {
        w.put(TableId(1), b"k1", b"value-one");
    }
    store.freeze_boundary(false, Vec::new());
    let _ = store.flush_next().unwrap();

    if let Some(w) = store.record(Lsn(2)) {
        w.delete(TableId(1), b"k1");
    }
    store.freeze_boundary(false, Vec::new());
    let _ = store.flush_next().unwrap();

    let pieces = store.take_planned_pieces();
    assert!(!pieces.is_empty());

    // Arm deterministic per-I/O stall so every disk read advances SimClock by 5_000 ns.
    disk.set_faults(zr_io::Faults {
        stall: (1, 1),
        stall_for: (5_000, 5_000),
        ..zr_io::Faults::default()
    });

    let pacer = Mutex::new(zero_rs_state::merge::Pacer::new(0));
    let io_ns = std::sync::atomic::AtomicU64::new(0);
    let opts = MergeOptions {
        drop_tombstones: Some(true), // cancel k1 + delete -> ZERO output files written!
        pacer: Some((&pacer, &*clock)),
        device_io_ns: Some(&io_ns),
        ..MergeOptions::default()
    };
    let out = zero_rs_state::merge::execute_piece(
        part.clone(),
        &pieces[0],
        &cfg.settings,
        Reads::Direct,
        &opts,
    )
    .unwrap();
    assert!(
        out.written.is_empty(),
        "tombstone cancellation wrote no file"
    );
    assert!(
        io_ns.load(Ordering::Relaxed) >= 5_000,
        "input run reads must contribute to device_io_ns even with zero output files"
    );

    // DirRunSource::with_io_timer also credits input block reads.
    let src_io = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let src = zero_rs_state::merge::DirRunSource::new(part, &cfg.settings, Reads::Direct, None)
        .with_io_timer(src_io.clone(), clock);
    let _ = store
        .levels()
        .installed()
        .scan_forward(&src, &cfg.settings, b"", None)
        .unwrap();
    assert!(src_io.load(Ordering::Relaxed) >= 5_000);
}

/// A table of `keys` keys written over twelve flushes, each spread across the whole table so
/// that the runs on every level span it, with deletions, a range deletion, and rows still in
/// a frozen and in the active memtable; and what it holds.
fn wide_table(
    disk: &SimDisk,
    clock: &Arc<SimClock>,
    keys: usize,
) -> (DiskStore, BTreeMap<Vec<u8>, Vec<u8>>) {
    let tables = vec![TableSpec::records(TableId(1), "t").filter_bits(10)];
    let cfg = base_config(&tables, 64 << 20, 10_000);
    let mut store = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        cfg,
        clock.clone(),
        1,
    )
    .unwrap();
    let key = |i: usize| format!("k{i:08}").into_bytes();
    let mut model = BTreeMap::new();
    let rounds = 12usize;
    for r in 0..rounds {
        let w = store.record(Lsn(r as u64 + 1)).unwrap();
        for i in (r..keys).step_by(rounds) {
            let value = format!("v{r:02}-{i:08}-{}", "x".repeat(80)).into_bytes();
            w.put(TableId(1), &key(i), &value);
            model.insert(key(i), value);
        }
        if r == 7 {
            for i in (0..keys).step_by(97) {
                w.delete(TableId(1), &key(i));
                model.remove(&key(i));
            }
            w.delete_range(TableId(1), &key(keys / 2), &key(keys / 2 + 40));
            model.retain(|k, _| *k < key(keys / 2) || *k >= key(keys / 2 + 40));
        }
        store.freeze_boundary(false, Vec::new());
        if r + 1 < rounds {
            let _ = store.flush_next().unwrap();
            drain_all_steps(&mut store);
        }
    }
    // The last round stays frozen; a few more rows stay in the active memtable.
    let w = store.record(Lsn(rounds as u64 + 1)).unwrap();
    for i in (5..keys).step_by(501) {
        w.put(TableId(1), &key(i), b"in the active memtable");
        model.insert(key(i), b"in the active memtable".to_vec());
    }
    w.delete(TableId(1), &key(3));
    model.remove(&key(3));
    let _ = store.publish();
    (store, model)
}

#[test]
fn a_range_read_reads_blocks_for_the_rows_it_returns_not_for_the_rest_of_the_table() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(35, (*clock).clone());
    let keys = 24_000usize;
    let (store, model) = wide_table(&disk, &clock, keys);
    let levels: Vec<usize> = store
        .levels()
        .installed()
        .levels
        .iter()
        .map(|l| l.len())
        .collect();
    assert!(
        levels.iter().filter(|&&n| n > 0).count() >= 2,
        "runs on several levels: {levels:?}"
    );
    let ver = store.disk_version();
    // Every read of a block now takes the clock a nanosecond on: the stalls count them.
    disk.set_faults(zr_io::Faults {
        stall: (1, 1),
        stall_for: (1, 1),
        ..zr_io::Faults::default()
    });
    let reads = |f: &mut dyn FnMut()| {
        let before = disk.stats().stalls;
        f();
        disk.stats().stalls - before
    };
    let read = |range: KeyRange<'_>, limit: usize| {
        let mut rows = Vec::new();
        let mut done = false;
        let n = reads(&mut || {
            rows.clear();
            done = ver
                .range(TableId(1), range, limit, &mut |k, v| {
                    rows.push((k.to_vec(), v.to_vec()));
                })
                .unwrap();
        });
        (rows, done, n)
    };
    let expect = |range: KeyRange<'_>, limit: usize| {
        let rows: Vec<(Vec<u8>, Vec<u8>)> = model
            .iter()
            .filter(|(k, _)| range.contains(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let done = rows.len() <= limit;
        let rows: Vec<_> = if range.is_reverse() {
            rows.into_iter().rev().take(limit).collect()
        } else {
            rows.into_iter().take(limit).collect()
        };
        (rows, done)
    };

    let (all, done, whole) = read(KeyRange::all(), usize::MAX);
    assert!(done);
    assert_eq!(all.len(), model.len());
    assert!(whole > 400, "the whole table reads {whole} blocks");

    // A bound on the blocks one small read takes, whatever is left of the table past it.
    let bound = 48;
    let from = format!("k{:08}", 100).into_bytes();
    let to = format!("k{:08}", 20_000).into_bytes();
    let near_end = format!("k{:08}", keys - 200).into_bytes();
    for (range, limit) in [
        (KeyRange::starting_at(&from), 10),
        (
            KeyRange::new(Bound::Included(&from[..]), Bound::Included(&to[..])),
            10,
        ),
        (
            KeyRange::new(Bound::Excluded(&from[..]), Bound::Unbounded),
            10,
        ),
        (
            KeyRange::new(Bound::Unbounded, Bound::Excluded(&near_end[..])).rev(),
            10,
        ),
        (
            KeyRange::new(Bound::Included(&from[..]), Bound::Included(&to[..])).rev(),
            10,
        ),
        (KeyRange::all().rev(), 10),
    ] {
        let (rows, done, n) = read(range, limit);
        assert_eq!((rows, done), expect(range, limit), "{range:?}");
        assert!(n <= bound, "{range:?} with limit {limit} read {n} blocks");
    }

    // One page of a view's scan, and paging through the whole table both ways: each page
    // reads a bounded number of blocks, so the whole costs blocks in proportion to the table.
    let snapshot = DiskSnapshot::new(ver.clone());
    for reverse in [false, true] {
        let range = if reverse {
            KeyRange::all().rev()
        } else {
            KeyRange::all()
        };
        let mut after: Option<Vec<u8>> = None;
        let mut seen = Vec::new();
        let mut total = 0;
        let mut pages = 0;
        loop {
            let mut page = Page::new(100, 1 << 20);
            let mut done = false;
            let n = reads(&mut || {
                done = snapshot
                    .scan(TableId(1), range, after.as_deref(), &mut page)
                    .unwrap();
            });
            assert!(n <= bound, "page {pages} read {n} blocks");
            total += n;
            pages += 1;
            seen.extend(page.iter().map(|(k, v)| (k.to_vec(), v.to_vec())));
            after = page.iter().last().map(|(k, _)| k.to_vec());
            if done {
                break;
            }
        }
        let mut want: Vec<(Vec<u8>, Vec<u8>)> =
            model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        if reverse {
            want.reverse();
        }
        assert_eq!(seen, want);
        assert!(
            total <= pages * bound,
            "{pages} pages read {total} blocks; the whole table reads {whole}"
        );
    }
}

#[test]
fn adding_a_table_across_restarts_preserves_old_data_seals_new_table_and_refuses_table_removal() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(33401, (*clock).clone());
    let part = disk.dir("part");
    let dev = disk.dir("dev");

    let t1 = TableSpec::records(TableId(1), "t1").filter_bits(10);
    let t2 = TableSpec::records(TableId(2), "t2").filter_bits(10);
    let tables_v1 = vec![t1.clone()];
    let tables_v2 = vec![t1.clone(), t2];

    let cfg_v1 = base_config(&tables_v1, 1 << 20, 10);
    let mut store = DiskStore::open(
        part.clone(),
        dev.clone(),
        &tables_v1,
        cfg_v1,
        clock.clone(),
        1,
    )
    .expect("open v1");
    if let Some(w) = store.record(Lsn(1)) {
        w.put(TableId(1), b"alpha", b"one");
    }
    store.freeze_boundary(true, b"small-v1".to_vec());
    drain_all_steps(&mut store);
    assert_eq!(store.levels().installed().sealed_frontier, 1);
    drop(store);

    // Upgrade: reopen with [T1, T2], read T1, write to T2, seal checkpoint 2.
    let cfg_v2 = base_config(&tables_v2, 1 << 20, 10);
    let mut store = DiskStore::open(
        part.clone(),
        dev.clone(),
        &tables_v2,
        cfg_v2.clone(),
        clock.clone(),
        1,
    )
    .expect("reopen with added table T2");
    assert_eq!(store.recovered_position(), Lsn(1));
    assert_eq!(
        collect_table(&*store.version(), TableId(1)).get(b"alpha".as_slice()),
        Some(&b"one".to_vec())
    );
    assert!(collect_table(&*store.version(), TableId(2)).is_empty());

    if let Some(w) = store.record(Lsn(2)) {
        w.put(TableId(2), b"beta", b"two");
    }
    store.freeze_boundary(true, b"small-v2".to_vec());
    drain_all_steps(&mut store);
    assert_eq!(store.levels().installed().sealed_frontier, 2);
    drop(store);

    // Reopen again with [T1, T2]: both tables hold their rows.
    let store = DiskStore::open(
        part.clone(),
        dev.clone(),
        &tables_v2,
        cfg_v2,
        clock.clone(),
        1,
    )
    .expect("reopen after sealing T2");
    assert_eq!(store.recovered_position(), Lsn(2));
    assert_eq!(
        collect_table(&*store.version(), TableId(1)).get(b"alpha".as_slice()),
        Some(&b"one".to_vec())
    );
    assert_eq!(
        collect_table(&*store.version(), TableId(2)).get(b"beta".as_slice()),
        Some(&b"two".to_vec())
    );
    drop(store);

    // Removing T2 (reopening with [T1] only) must still be refused with SettingsMismatch.
    let cfg_removed = base_config(&tables_v1, 1 << 20, 10);
    let err = match DiskStore::open(part, dev, &tables_v1, cfg_removed, clock, 1) {
        Ok(_) => panic!("removing a recorded table must fail with SettingsMismatch"),
        Err(e) => e,
    };
    assert!(
        matches!(err, DiskOpenError::Ladder(LadderError::SettingsMismatch(_))),
        "expected SettingsMismatch when removing T2, got {err:?}"
    );
}

#[test]
fn full_default_background_run_completes_on_1_to_2_gbps_simulated_device() {
    use std::sync::Mutex;
    use zero_rs_state::merge::{
        BackgroundMeasure, BackgroundStepEnv, DeviceRateMonitor, load_or_recover_device_record,
    };
    use zr_io::{Dir, DirLock, File, IoBuf, Pending, Ready};

    struct SparseRingState {
        present: bool,
        len: u64,
        window: Vec<u8>,
    }

    struct SparseRingFile {
        state: Arc<Mutex<SparseRingState>>,
        unit: usize,
    }

    impl File for SparseRingFile {
        fn len(&self) -> std::io::Result<u64> {
            Ok(self.state.lock().unwrap().len)
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let g = self.state.lock().unwrap();
            if offset >= g.len {
                return Ok(0);
            }
            let avail = usize::try_from(g.len - offset)
                .unwrap_or(usize::MAX)
                .min(buf.len());
            let win_len = g.window.len();
            let start = (offset as usize) % win_len;
            if start + avail <= win_len {
                buf[..avail].copy_from_slice(&g.window[start..start + avail]);
            } else {
                let first = win_len - start;
                buf[..first].copy_from_slice(&g.window[start..]);
                buf[first..avail].copy_from_slice(&g.window[..avail - first]);
            }
            Ok(avail)
        }

        fn read_direct(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read_at(offset, buf)
        }

        fn direct_read_align(&self) -> std::io::Result<usize> {
            Ok(self.unit)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
            let mut g = self.state.lock().unwrap();
            let end = offset.saturating_add(data.len() as u64);
            g.len = g.len.max(end);
            let win_len = g.window.len();
            let start = (offset as usize) % win_len;
            if start + data.len() <= win_len {
                g.window[start..start + data.len()].copy_from_slice(data);
            } else {
                for (i, &b) in data.iter().enumerate() {
                    g.window[((offset + i as u64) as usize) % win_len] = b;
                }
            }
            Ok(())
        }

        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }

        fn set_len(&mut self, len: u64) -> std::io::Result<()> {
            self.state.lock().unwrap().len = len;
            Ok(())
        }

        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> std::io::Result<()> {
            self.write_at(offset, &buf)
        }

        fn poll_write_sync(&mut self) -> Option<(IoBuf, std::io::Result<()>)> {
            None
        }

        fn write_unit(&self) -> usize {
            self.unit
        }
    }

    struct RingModelDir {
        inner: Arc<dyn Dir>,
        ring: Arc<Mutex<SparseRingState>>,
    }

    impl Dir for RingModelDir {
        fn list(&self) -> std::io::Result<Vec<String>> {
            let mut names = self.inner.list()?;
            if self.ring.lock().unwrap().present && !names.iter().any(|n| n == MEASURE_TEMP_NAME) {
                names.push(MEASURE_TEMP_NAME.to_string());
            }
            Ok(names)
        }

        fn exists(&self, name: &str) -> std::io::Result<bool> {
            if name == MEASURE_TEMP_NAME {
                return Ok(self.ring.lock().unwrap().present);
            }
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> std::io::Result<Box<dyn File>> {
            if name == MEASURE_TEMP_NAME {
                if !self.ring.lock().unwrap().present {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "measure.tmp missing",
                    ));
                }
                return Ok(Box::new(SparseRingFile {
                    state: Arc::clone(&self.ring),
                    unit: self.inner.write_unit(),
                }));
            }
            self.inner.open(name)
        }

        fn create(&self, name: &str) -> std::io::Result<Box<dyn File>> {
            if name == MEASURE_TEMP_NAME {
                let mut g = self.ring.lock().unwrap();
                if g.present {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "measure.tmp exists",
                    ));
                }
                g.present = true;
                g.len = 0;
                drop(g);
                return Ok(Box::new(SparseRingFile {
                    state: Arc::clone(&self.ring),
                    unit: self.inner.write_unit(),
                }));
            }
            self.inner.create(name)
        }

        fn remove(&self, name: &str) -> std::io::Result<()> {
            if name == MEASURE_TEMP_NAME {
                let mut g = self.ring.lock().unwrap();
                if !g.present {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "measure.tmp missing",
                    ));
                }
                g.present = false;
                g.len = 0;
                return Ok(());
            }
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
            self.inner.rename(from, to)
        }

        fn sync(&self) -> std::io::Result<()> {
            self.inner.sync()
        }

        fn subdir(&self, name: &str) -> std::io::Result<Arc<dyn Dir>> {
            self.inner.subdir(name)
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
            if name == MEASURE_TEMP_NAME {
                let mut g = self.ring.lock().unwrap();
                g.present = true;
                g.len = len;
                return Box::new(Ready(Some(Ok(()))));
            }
            self.inner.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<DirLock>> {
            self.inner.lock(name)
        }

        fn lock_anywhere(&self, name: &str) -> std::io::Result<(Option<DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    let clock = SimClock::new(0);
    let disk = SimDisk::new(71, clock.clone());
    let dir = RingModelDir {
        inner: disk.dir("dev"),
        ring: Arc::new(Mutex::new(SparseRingState {
            present: false,
            len: 0,
            window: vec![0u8; 4 << 20],
        })),
    };

    let cfg = MeasureConfig::full_default(Reads::Direct);
    assert!(cfg.max_background_bytes.is_none());
    let mut bg = BackgroundMeasure::new(cfg, DeviceMeasureMode::Background);
    assert!(
        bg.cap_bytes() > 128 << 30,
        "full_default cap must exceed 128 GiB, got {}",
        bg.cap_bytes()
    );

    let loaded =
        load_or_recover_device_record(&dir, None, 1_700_000_000_000, Reads::Direct).unwrap();
    assert!(loaded.record.provisional);
    let mut monitor = DeviceRateMonitor::new(loaded, 0);

    assert_eq!(
        bg.step(
            BackgroundStepEnv {
                dir: &dir,
                clock: &clock,
                wall_ms: 1_700_000_000_000,
                activity: DeviceActivity::default(),
                on_io_bytes: None,
            },
            &mut monitor,
            None,
        )
        .unwrap(),
        BackgroundStep::WaitingForQuiet
    );
    clock.advance(QUIET_BEFORE_BG_RUN_NS);

    let target_bps = 1_100_000_000u64; // 1.1 GB/s (within 1–2 GB/s range)
    let hook = advance_for_rate(&clock, target_bps);
    let mut completed = None;
    for _ in 0..300_000 {
        let step = bg
            .step(
                BackgroundStepEnv {
                    dir: &dir,
                    clock: &clock,
                    wall_ms: 1_700_000_660_000,
                    activity: DeviceActivity::default(),
                    on_io_bytes: Some(&hook),
                },
                &mut monitor,
                None,
            )
            .unwrap();
        match step {
            BackgroundStep::Running { .. } => {}
            BackgroundStep::Completed {
                measured_rate_bps,
                bytes_written_total,
            } => {
                completed = Some((measured_rate_bps, bytes_written_total));
                break;
            }
            other => panic!("unexpected step {other:?}"),
        }
    }

    let (measured, total_written) =
        completed.expect("MeasureConfig::full_default at 1.1 GB/s must reach Completed");
    assert!(
        total_written > 128 << 30,
        "10-min 1.1 GB/s run writes ~220 GB (> 128 GiB old cap), got {total_written}"
    );
    assert!(
        (1_000_000_000..=1_200_000_000).contains(&measured),
        "expected ~1.1 GB/s measured B, got {measured}"
    );
    assert!(!monitor.record().provisional);
    assert_eq!(monitor.record().rate, measured);
}

#[test]
fn direct_read_get_in_memory_acquires_zero_mutexes_under_concurrent_merge_and_cache_contention() {
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    use zero_rs_state::cache::Class;
    use zero_rs_state::{forbid_store_locks, store_lock_acquisitions};

    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(33501, (*clock).clone());
    disk.set_faults(zr_io::Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: (0, 0),
        ..zr_io::Faults::default()
    });
    let tables = sample_tables();
    let mut cfg = base_config(&tables, 16 * 1024, 100_000);
    cfg.run_merges_in_step = false;

    let mut store = DiskStore::open(
        disk.dir("part"),
        disk.dir("device"),
        &tables,
        cfg,
        clock.clone(),
        1,
    )
    .expect("open DiskStore");

    // Populate and flush multiple L0 runs so overlapping runs + planned merge pieces exist.
    let mut lsn = 0u64;
    for round in 0..8u64 {
        for i in 0..120u64 {
            lsn += 1;
            let key = format!("present-{round:02}-{i:04}");
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(TableId(1), key.as_bytes(), &[0x44u8; 96]);
            let _ = store.end_record(Vec::new());
        }
        store.freeze_boundary(false, Vec::new());
        while store.frozen_count() > 0 {
            store.flush_next().unwrap();
        }
    }
    let _ = store.publish();
    let version = store.disk_version();
    assert!(
        !version.file_sizes().is_empty(),
        "expected installed runs with resident filter parts"
    );

    // Spawn background merge + BlockCache shard-hammering threads sharing the exact same
    // node-wide `BlockCache` while the partition thread performs lock-free direct reads.
    let pieces = store.take_planned_pieces();
    let merge_dir = store.dir().clone();
    let merge_settings = store.settings().clone();
    let merge_reads = store.reads();
    let shared_cache = store.cache().clone();
    let stop = Arc::new(AtomicBool::new(false));

    let mut workers = Vec::new();
    if !pieces.is_empty() {
        let cache_for_merge = shared_cache.clone();
        workers.push(std::thread::spawn(move || {
            let mut outputs = Vec::new();
            let opts = MergeOptions {
                drop_tombstones: None,
                counters: None,
                cache: Some(&cache_for_merge),
                pacer: None,
                sleep: None,
                adopt_existing: false,
                device_io_ns: None,
            };
            for piece in &pieces {
                outputs.push(
                    zero_rs_state::merge::execute_piece(
                        merge_dir.clone(),
                        piece,
                        &merge_settings,
                        merge_reads,
                        &opts,
                    )
                    .expect("concurrent merge piece executes cleanly"),
                );
            }
            outputs
        }));
    }

    let mut hammer_threads = Vec::new();
    for tid in 0..4u32 {
        let hammer_cache = shared_cache.for_store();
        let stop_flag = Arc::clone(&stop);
        hammer_threads.push(std::thread::spawn(move || {
            let block: Arc<[u8]> = Arc::from(vec![0xa5u8; 4096]);
            let fid = FileId::new(1, 0, tid).unwrap();
            let mut slot = 0u32;
            while !stop_flag.load(Ordering::Relaxed) {
                let _ = hammer_cache.insert(Class::Data, fid, slot & 255, Arc::clone(&block));
                let _ = hammer_cache.get(Class::Data, fid, slot & 255);
                slot = slot.wrapping_add(1);
            }
        }));
    }

    // Partition-thread direct read loop under `forbid_store_locks()`:
    // ANY `BlockCache` shard `Mutex` or `RunMetaCache` `Mutex` acquisition panics immediately.
    let stats_before = shared_cache.stats();
    let locks_before = store_lock_acquisitions();
    let mut latencies_ns = Vec::with_capacity(20_000);
    {
        let _guard = forbid_store_locks();
        for i in 0..20_000u64 {
            let probe = format!("present-03-0050-absent-{i:06}");
            let t0 = Instant::now();
            let res = version.get_in_memory(TableId(1), probe.as_bytes());
            latencies_ns.push(t0.elapsed().as_nanos() as u64);
            // Filter parts are 12 bits/key (~0.2% false-positive rate): either definitively
            // `Ok(None)` (~99.8%) or `Err(NotLoaded)` on a filter false positive.
            assert!(matches!(res, Ok(None) | Err(NotLoaded)));
        }
    }
    let locks_after = store_lock_acquisitions();
    assert_eq!(
        locks_after, locks_before,
        "DiskVersion::get_in_memory must acquire 0 Mutexes on the partition thread"
    );

    stop.store(true, Ordering::Relaxed);
    for h in hammer_threads {
        h.join().unwrap();
    }
    for w in workers {
        for out in w.join().unwrap() {
            store.apply_piece_output(out).unwrap();
        }
    }

    let stats_after = shared_cache.stats();
    assert!(
        stats_after.part_hits > stats_before.part_hits,
        "lock-free direct reads must still account part_hits ({} -> {})",
        stats_before.part_hits,
        stats_after.part_hits
    );

    latencies_ns.sort_unstable();
    let p99_ns = latencies_ns[(latencies_ns.len() * 99) / 100];
    assert!(
        p99_ns < 250_000,
        "direct-read p99 under 4-thread shard contention should stay sub-250us even in debug builds, got {p99_ns} ns"
    );
}

#[test]
fn forget_runs_reclaims_data_blocks_of_unlinked_runs() {
    use zero_rs_state::cache::Class;

    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(503_001, (*clock).clone());
    disk.set_faults(zr_io::Faults {
        latency: (0, 0),
        ..zr_io::Faults::default()
    });
    let tables = sample_tables();
    let mut cfg = base_config(&tables, 16 * 1024, 100_000);
    cfg.run_merges_in_step = true;

    let mut store = DiskStore::open(disk.dir("part"), disk.dir("device"), &tables, cfg, clock, 1)
        .expect("open DiskStore");

    // Flush several overlapping L0 runs with a checkpoint at boundary 1 so merging and
    // advancing seals unlink superseded runs.
    let mut lsn = 0u64;
    for round in 0..8u64 {
        for i in 0..100u64 {
            lsn += 1;
            let key = format!("k-{i:04}");
            let val = vec![round as u8; 80];
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(TableId(1), key.as_bytes(), &val);
            let _ = store.end_record(Vec::new());
        }
        store.freeze_boundary(round == 0, Vec::new());
        while store.frozen_count() > 0 {
            store.flush_next().unwrap();
        }
    }

    let initial_ids: Vec<FileId> = store
        .disk_version()
        .file_sizes()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(!initial_ids.is_empty());

    // Populate Class::Data entries for every initial run file so we can verify data-block reclamation.
    let cache = store.cache().clone();
    let bs = store.settings().block_size as usize;
    for &fid in &initial_ids {
        assert!(cache.insert(Class::Data, fid, 0, Arc::from(vec![0x7Au8; bs])));
        assert!(cache.holds(fid, 0));
    }

    // Drive merges and checkpoints until at least one initial run is unlinked.
    for round in 8..16u64 {
        for i in 0..100u64 {
            lsn += 1;
            let key = format!("k-{i:04}");
            let val = vec![round as u8; 80];
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(TableId(1), key.as_bytes(), &val);
            let _ = store.end_record(Vec::new());
        }
        store.freeze_boundary(round % 2 == 0, Vec::new());
        while store.step().unwrap() {}
    }
    let _ = store.reclaim_unpinned().unwrap();

    let live_ids: std::collections::BTreeSet<FileId> = store
        .disk_version()
        .file_sizes()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let mut reclaimed = 0usize;
    for &fid in &initial_ids {
        if !live_ids.contains(&fid) && !disk.dir("part").exists(&fid.file_name()).unwrap() {
            assert!(
                !cache.holds(fid, 0),
                "unlinked run {fid:?} still had data block slot 0 cached"
            );
            reclaimed += 1;
        }
    }
    assert!(
        reclaimed > 0,
        "expected at least one merged initial run to be unlinked and forgotten from BlockCache"
    );
}
