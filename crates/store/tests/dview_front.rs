//! The front of the view store larger than memory, over a store behind it
//! that is kept in memory: the conformance suite, and the front's own
//! rules.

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
