//! The front of the view store larger than memory, over a store behind it
//! that is kept in memory: the conformance suite, and the front's own
//! rules.

use std::thread;
use std::time::{Duration, Instant};

use zero_rs_store::dview::{DiskViewConfig, DiskViewStore, MemBackDisk};
use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::{SimClock, SimDisk};
use zr_testkit::stores::check_view_store;

const DIR: &str = "view";
const UNIT: u64 = 4096;

fn open(disk: &SimDisk, back: &MemBackDisk, config: &DiskViewConfig) -> DiskViewStore {
    DiskViewStore::open(disk.dir(DIR), config.clone(), back).expect("open")
}

#[test]
fn the_conformance_suite_passes_with_the_default_settings() {
    let disk = SimDisk::new(41, SimClock::new(0));
    let back = MemBackDisk::new();
    check_view_store(&mut || Box::new(open(&disk, &back, &DiskViewConfig::default())));
}

#[test]
fn the_conformance_suite_passes_with_a_crash_before_every_reopening() {
    let disk = SimDisk::new(42, SimClock::new(0));
    let back = MemBackDisk::new();
    check_view_store(&mut || {
        disk.crash();
        Box::new(open(&disk, &back, &DiskViewConfig::default()))
    });
    assert!(disk.stats().crashes >= 4);
}

#[test]
fn a_segment_too_small_for_the_largest_batch_is_refused_at_open() {
    let disk = SimDisk::new(45, SimClock::new(0));
    let back = MemBackDisk::new();
    // A batch of 64 KiB is a record of 17 units, which a segment holds
    // behind its header and one mark: 19 units, and no fewer.
    let config = |units: u64| DiskViewConfig {
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: units * UNIT,
        ..DiskViewConfig::default()
    };
    match DiskViewStore::open(disk.dir(DIR), config(18), &back) {
        Err(StoreError::Invalid(text)) => {
            assert!(text.contains("journal_segment_bytes"), "{text}");
        }
        Err(e) => panic!("{e}"),
        Ok(_) => panic!(
            "a store opened with segments of 18 units, which cannot hold a batch of \
             max_batch_bytes"
        ),
    }
    // The refusal left nothing behind, and the smallest segment that is
    // allowed takes the largest batch there is.
    let mut store = open(&disk, &back, &config(19));
    let mut batch = ViewBatch::new();
    batch.put("k", vec![7u8; (64 << 10) - 16 - 8 - 1]);
    store.commit(&batch, Lsn(1)).expect("the largest batch");
    let mut over = ViewBatch::new();
    over.put("k", vec![7u8; (64 << 10) - 16 - 8]);
    assert!(matches!(
        store.commit(&over, Lsn(2)),
        Err(StoreError::Invalid(_))
    ));
    store
        .commit(&batch, Lsn(2))
        .expect("the largest batch again");
    drop(store);
    let store = open(&disk, &back, &config(19));
    assert_eq!(store.checkpoint(), Lsn(2));
    assert_eq!(
        store.get(b"k").expect("get"),
        Some(vec![7u8; (64 << 10) - 25])
    );
}

#[test]
fn a_commit_waits_for_a_store_behind_that_does_not_finish_and_memory_and_journal_stay_bounded() {
    const COMMITS: u64 = 80;
    const VALUE: usize = 3000;
    let disk = SimDisk::new(47, SimClock::new(0));
    let back = MemBackDisk::new();
    let config = DiskViewConfig {
        table_bytes: 16 << 10,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * UNIT,
        ..DiskViewConfig::default()
    };
    let mut store = open(&disk, &back, &config);

    // The store behind takes the first table and never finishes with it.
    back.hold();
    let committer = thread::spawn(move || {
        for i in 0..COMMITS {
            let mut batch = ViewBatch::new();
            batch.put(format!("key/{i:04}"), vec![i as u8; VALUE]);
            store.commit(&batch, Lsn(i + 1)).expect("commit");
        }
        store
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    while !back.waiting() && !committer.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the commits neither waited nor ended"
        );
        thread::sleep(Duration::from_millis(1));
    }
    let waited = back.waiting();
    assert_eq!(back.position(), Lsn(0), "the store behind was held");
    back.release();
    let store = committer.join().expect("the committing thread");
    let stats = store.stats();

    // Two tables at most, each of its size and one batch more; and the
    // journal behind each, of its bound and one record more, with what
    // the oldest segment still holds of records let go of.
    let entry = 8 + 8 + VALUE as u64;
    let record = 2 * UNIT;
    let journal_bound = config.table_bytes + config.table_bytes / 2;
    let most_table = 2 * (config.table_bytes + entry);
    let most_journal = 2 * (journal_bound + record) + config.journal_segment_bytes;
    assert!(
        stats.peak_table_bytes <= most_table,
        "with the store behind stalled the tables grew to {} bytes; their bound is {most_table}",
        stats.peak_table_bytes
    );
    assert!(
        stats.peak_journal_bytes <= most_journal,
        "with the store behind stalled the journal grew to {} bytes; its bound is {most_journal}",
        stats.peak_journal_bytes
    );
    assert!(waited, "no commit waited for the store behind");
    assert!(
        stats.waits >= 1 && stats.wait_nanos > 0,
        "the wait was not counted: {stats:?}"
    );
    assert_eq!(store.checkpoint(), Lsn(COMMITS));
    assert!(
        back.position() > Lsn(COMMITS / 2),
        "once let go, the store behind takes the tables as they fill"
    );
    let mut seen = 0;
    store
        .scan(b"key/", &mut |_, value| {
            seen += 1;
            value.len() == VALUE
        })
        .expect("scan");
    assert_eq!(seen, COMMITS);
}
