//! Focused tests for `DiskViewStore` backed by `zero-rs-state` sorted runs
//! (`StateBack`), shared node-wide `StateViewResources`, 15+1 XOR parity
//! self-healing, `scrub_run`, and unrecoverable multi-block damage marks.

use std::sync::Arc;

use zero_rs_store::dview::{DiskViewConfig, DiskViewStore, StateViewResources};
use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::{Dir, SimClock, SimDisk};
use zr_state::format::FileId;
use zr_state::scrub;

const UNIT: u64 = 4096;

fn small_config(partition: u32, projection: &str) -> DiskViewConfig {
    DiskViewConfig {
        partition,
        projection: projection.into(),
        table_bytes: 2 << 10,
        block_bytes: 4096,
        run_bytes: 64 << 10,
        journal_segment_bytes: 64 * UNIT,
        max_batch_bytes: 64 << 10,
        ..DiskViewConfig::default()
    }
}

fn find_largest_run(dir: &dyn Dir) -> String {
    let mut best: Option<(u64, String)> = None;
    for name in dir.list().expect("list view dir") {
        if FileId::parse_file_name(&name).is_none() {
            continue;
        }
        let len = dir.open(&name).expect("open run").len().expect("len");
        if best.as_ref().is_none_or(|(b, _)| len > *b) {
            best = Some((len, name));
        }
    }
    best.expect("expected at least one .run file").1
}

fn flip_byte_in_file(disk: &SimDisk, dir: &str, name: &str, offset: usize) {
    assert!(
        disk.corrupt(dir, name, offset as u64, 0x5a),
        "expected byte flip at {dir}/{name}+{offset} to succeed"
    );
}

#[test]
fn multiple_views_share_one_block_cache_budget_and_stay_isolated() {
    let disk = SimDisk::new(3_301, SimClock::new(0));
    let cache_budget = 64 << 10; // 64 KiB shared across all views
    let resources = StateViewResources::new(cache_budget, 0, Arc::new(disk.clock()));

    let mut v1 = DiskViewStore::open_state_with_resources(
        disk.dir("v1"),
        small_config(1, "orders"),
        &resources,
    )
    .expect("open v1");
    let mut v2 = DiskViewStore::open_state_with_resources(
        disk.dir("v2"),
        small_config(2, "orders"),
        &resources,
    )
    .expect("open v2");

    // Write overlapping keys with distinct values into both views so identical
    // FileIds and keys would collide if `BlockCache::for_store()` were missing.
    for round in 0..8u64 {
        let mut b1 = ViewBatch::new();
        let mut b2 = ViewBatch::new();
        for i in 0..40u64 {
            let k = format!("k-{round:02}-{i:03}");
            b1.put(k.clone().into_bytes(), vec![b'A'; 128]);
            b2.put(k.into_bytes(), vec![b'B'; 128]);
        }
        v1.commit(&b1, Lsn(round + 1)).expect("commit v1");
        v2.commit(&b2, Lsn(round + 1)).expect("commit v2");
    }
    v1.backup(&*disk.dir("bk1")).expect("backup v1");
    v2.backup(&*disk.dir("bk2")).expect("backup v2");

    for round in 0..8u64 {
        for i in 0..40u64 {
            let k = format!("k-{round:02}-{i:03}");
            assert_eq!(
                v1.get(k.as_bytes()).expect("get v1"),
                Some(vec![b'A'; 128]),
                "v1 value mismatch for {k}"
            );
            assert_eq!(
                v2.get(k.as_bytes()).expect("get v2"),
                Some(vec![b'B'; 128]),
                "v2 value mismatch for {k}"
            );
            assert!(
                resources.cache_bytes() <= resources.cache_limit(),
                "shared cache {} exceeded budget {}",
                resources.cache_bytes(),
                resources.cache_limit()
            );
        }
    }
    assert!(
        resources.cache_bytes() > 0,
        "expected shared cache activity"
    );
    assert_eq!(resources.cache_limit(), cache_budget);
    assert!(resources.device_counters().bytes_written() > 0);
}

#[test]
fn single_block_bit_flip_is_repaired_in_place_by_15_plus_1_parity_on_read() {
    let disk = SimDisk::new(3_302, SimClock::new(0));
    let resources = StateViewResources::new(0, 0, Arc::new(disk.clock()));
    let cfg = small_config(7, "accounts");
    let mut store =
        DiskViewStore::open_state_with_resources(disk.dir("v"), cfg.clone(), &resources)
            .expect("open");

    let mut batch = ViewBatch::new();
    for i in 0..80u64 {
        batch.put(format!("acct-{i:04}").into_bytes(), vec![i as u8; 200]);
    }
    store.commit(&batch, Lsn(1)).expect("commit");
    // Flush active table into a durable sorted run.
    let mut filler = ViewBatch::new();
    filler.put(b"zzz".to_vec(), vec![9u8; 2048]);
    store.commit(&filler, Lsn(2)).expect("commit filler");
    store.step().expect("step");
    drop(store);

    let run_name = find_largest_run(&*disk.dir("v"));
    let original = disk.read_file("v", &run_name).expect("read original run");
    // Corrupt one byte inside data block 0 payload (frame CRC mismatch).
    flip_byte_in_file(&disk, "v", &run_name, 100);
    assert_ne!(
        disk.read_file("v", &run_name).expect("read corrupt run"),
        original
    );

    // Reopening runs ladder Step 2 local 15+1 XOR parity repair automatically.
    let store = DiskViewStore::open_state_with_resources(disk.dir("v"), cfg.clone(), &resources)
        .expect("reopen after single-block flip");
    assert_eq!(store.damage(), None);
    for i in 0..80u64 {
        assert_eq!(
            store
                .get(format!("acct-{i:04}").as_bytes())
                .expect("read repaired key"),
            Some(vec![i as u8; 200])
        );
    }
    assert_eq!(
        disk.read_file("v", &run_name).expect("read repaired run"),
        original,
        "15+1 parity repair must restore exact original run bytes"
    );
    drop(store);

    // Reopen again after flipping a byte and verify check passes with clean marks.
    flip_byte_in_file(&disk, "v", &run_name, 100);
    let live = DiskViewStore::open_state_with_resources(
        disk.dir("v"),
        cfg,
        &StateViewResources::new(0, 0, Arc::new(disk.clock())),
    )
    .expect("reopen");
    assert_eq!(live.damage(), None);
    assert_eq!(live.check().expect("check after repair"), Lsn(2));
    assert_eq!(
        disk.read_file("v", &run_name).expect("read restored run"),
        original
    );
    assert!(
        scrub::read_damage_marks(&*disk.dir("v"))
            .expect("read marks")
            .is_empty(),
        "repaired run should have no standing damage marks"
    );
}

#[test]
fn single_block_bit_flip_while_open_is_repaired_by_lookup_and_scrub_run() {
    let disk = SimDisk::new(3_303, SimClock::new(0));
    let resources = StateViewResources::new(0, 0, Arc::new(disk.clock()));
    let cfg = small_config(8, "ledger");
    let mut store =
        DiskViewStore::open_state_with_resources(disk.dir("v"), cfg, &resources).expect("open");

    let mut batch = ViewBatch::new();
    for i in 0..80u64 {
        batch.put(format!("entry-{i:04}").into_bytes(), vec![i as u8; 200]);
    }
    store.commit(&batch, Lsn(1)).expect("commit");
    let mut filler = ViewBatch::new();
    filler.put(b"zzz".to_vec(), vec![7u8; 2048]);
    store.commit(&filler, Lsn(2)).expect("commit filler");
    store.step().expect("step");

    let run_name = find_largest_run(&*disk.dir("v"));
    let original = disk.read_file("v", &run_name).expect("read original run");

    // Flip a byte while the store is already open (bypassing startup recovery).
    flip_byte_in_file(&disk, "v", &run_name, 100);
    assert_eq!(
        store.get(b"entry-0000").expect("lookup self-heals"),
        Some(vec![0u8; 200])
    );
    assert_eq!(store.damage(), None);
    assert_eq!(
        disk.read_file("v", &run_name)
            .expect("run repaired in place"),
        original
    );

    // Flip a byte again while open and verify `check()` (calling `scrub_run`) repairs it.
    flip_byte_in_file(&disk, "v", &run_name, 120);
    store.check().expect("check/scrub_run repairs single block");
    assert_eq!(store.damage(), None);
    assert_eq!(
        disk.read_file("v", &run_name)
            .expect("run repaired by scrub"),
        original
    );
}

#[test]
fn unrecoverable_multi_block_corruption_persists_damage_marks_cleanly() {
    let disk = SimDisk::new(3_304, SimClock::new(0));
    let resources = StateViewResources::new(0, 0, Arc::new(disk.clock()));
    let cfg = small_config(9, "events");
    let mut store =
        DiskViewStore::open_state_with_resources(disk.dir("v"), cfg.clone(), &resources)
            .expect("open");

    let mut batch = ViewBatch::new();
    for i in 0..80u64 {
        batch.put(format!("evt-{i:04}").into_bytes(), vec![i as u8; 200]);
    }
    store.commit(&batch, Lsn(1)).expect("commit");
    let mut filler = ViewBatch::new();
    filler.put(b"zzz".to_vec(), vec![3u8; 2048]);
    store.commit(&filler, Lsn(2)).expect("commit filler");
    store.step().expect("step");

    let run_name = find_largest_run(&*disk.dir("v"));
    let len = disk.read_file("v", &run_name).expect("read run").len();
    assert!(
        len >= 2 * 4096,
        "expected multi-block run for 2-block stripe corruption, got {len}"
    );
    // Corrupt block 0 AND block 1 (same 16-block 15+1 parity stripe -> unrecoverable).
    flip_byte_in_file(&disk, "v", &run_name, 100);
    flip_byte_in_file(&disk, "v", &run_name, 4096 + 100);

    let err = store.check().expect_err("multi-block rot must fail check");
    assert!(
        matches!(err, StoreError::Corrupt(_)),
        "expected Corrupt error, got {err:?}"
    );
    assert!(store.damage().is_some(), "view must be marked damaged");
    let marks = scrub::read_damage_marks(&*disk.dir("v")).expect("read damage marks");
    assert!(
        !marks.is_empty(),
        "unrecoverable run corruption must persist zr-state .damage marks"
    );

    drop(store);
    let reopened =
        DiskViewStore::open_state_with_resources(disk.dir("v"), cfg, &resources).expect("reopen");
    assert!(reopened.damage().is_some());
    assert!(matches!(
        reopened.get(b"evt-0000"),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn state_back_enforces_key_limit_and_supports_replace_all_and_linked_backup() {
    let disk = SimDisk::new(3_305, SimClock::new(0));
    let mut store = DiskViewStore::open_state(disk.dir("v"), DiskViewConfig::default())
        .expect("default config with max_key_bytes=4096 must open");

    let mut too_long = ViewBatch::new();
    too_long.put(vec![b'k'; 2047], b"v".to_vec());
    assert!(matches!(
        store.commit(&too_long, Lsn(1)),
        Err(StoreError::Invalid(_))
    ));

    let mut ok_batch = ViewBatch::new();
    ok_batch.put(vec![b'k'; 2046], b"ok".to_vec());
    store.commit(&ok_batch, Lsn(1)).expect("2046-byte key fits");
    assert_eq!(
        store.get(&vec![b'k'; 2046]).expect("get"),
        Some(b"ok".to_vec())
    );

    let replaced = store
        .replace_all(&[(b"a".to_vec(), b"1".to_vec())], Lsn(5))
        .expect("replace_all");
    assert!(replaced);
    assert_eq!(store.get(&vec![b'k'; 2046]).expect("old gone"), None);
    assert_eq!(store.get(b"a").expect("new present"), Some(b"1".to_vec()));
    assert_eq!(store.checkpoint(), Lsn(5));

    let bk = store.backup_linked(1, None).expect("backup_linked");
    assert_eq!(bk.position, Lsn(5));
    let copy = store
        .backup_copy(&*disk.dir("copy"), 1, None)
        .expect("backup_copy");
    assert_eq!(copy.position, Lsn(5));
}
