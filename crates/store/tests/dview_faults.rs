//! Crashes, failed writes and syncs, and damage, against the front of the
//! view store larger than memory on a simulated disk, over a store behind
//! it that is kept in memory.

use zero_rs_store::dview::{DiskViewConfig, DiskViewStore, MemBackDisk};
use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::{SimClock, SimDisk};

/// The view's directory on the simulated disk.
const DIR: &str = "view";
const UNIT: u64 = 4096;

fn open(disk: &SimDisk, back: &MemBackDisk, config: &DiskViewConfig) -> DiskViewStore {
    DiskViewStore::open(disk.dir(DIR), config.clone(), back)
        .unwrap_or_else(|e| panic!("opening failed: {e}"))
}

/// Settings under which nothing is handed to the store behind, so that
/// every commit is in the journal alone, in segments of 19 units: the
/// header, and a mark and a record of one unit for each of nine commits.
fn journal_only() -> DiskViewConfig {
    DiskViewConfig {
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * UNIT,
        ..DiskViewConfig::default()
    }
}

fn key(n: u64) -> Vec<u8> {
    format!("key/{n:03}").into_bytes()
}

fn value(n: u64) -> Vec<u8> {
    vec![n as u8; 40]
}

/// The batch of commit `n` of a test that counts its commits: one entry,
/// whose record takes one unit of the journal.
fn entry(n: u64) -> ViewBatch {
    let mut batch = ViewBatch::new();
    batch.put(key(n), value(n));
    batch
}

/// Checks that `store` holds the entry of every commit up to `last`.
fn holds_through(store: &DiskViewStore, last: u64, what: &str) {
    for n in 1..=last {
        match store.get(&key(n)) {
            Ok(Some(found)) => assert!(
                found == value(n),
                "{what}: commit {n} of {last} reads as something else"
            ),
            Ok(None) => panic!("{what}: commit {n} of {last} is gone"),
            Err(e) => panic!("{what}: commit {n} of {last} cannot be read: {e}"),
        }
    }
}

#[test]
fn a_store_behind_that_fails_while_it_takes_a_table_stops_the_store_and_loses_nothing() {
    for kept in [false, true] {
        let what = format!("the table reached the disk all the same: {kept}");
        let disk = SimDisk::new(50 + u64::from(kept), SimClock::new(0));
        let back = MemBackDisk::new();
        let config = orders();
        let mut store = filled(&disk, &back, 3);
        back.fail_next_step(kept);
        // The commit is durable in the journal before the store behind is
        // asked for anything: it is acknowledged, and the store stops.
        store
            .commit(&entry(4), Lsn(4))
            .unwrap_or_else(|e| panic!("{what}: a commit that was durable failed: {e}"));
        assert!(store.is_failed(), "{what}");
        assert_eq!(store.damage(), None, "{what}");
        match store.commit(&entry(5), Lsn(5)) {
            Err(StoreError::Io(_)) => {}
            other => panic!("{what}: a commit to a stopped store returned {other:?}"),
        }
        // Reads go on, with everything acknowledged.
        holds_through(&store, 4, &what);
        assert_eq!(store.checkpoint(), Lsn(4), "{what}");
        assert_eq!(store.get(&key(5)).expect("get"), None, "{what}");
        assert_eq!(back.position(), Lsn(if kept { 4 } else { 3 }), "{what}");

        disk.crash();
        drop(store);
        let mut store = open(&disk, &back, &config);
        assert!(!store.is_failed(), "{what}");
        holds_through(&store, 4, &what);
        assert_eq!(store.checkpoint(), Lsn(4), "{what}");
        store
            .commit(&entry(5), Lsn(5))
            .unwrap_or_else(|e| panic!("{what}: the store did not go on once opened again: {e}"));
        assert_eq!(back.position(), Lsn(5), "{what}");
        drop(store);
        disk.crash();
        let store = open(&disk, &back, &config);
        holds_through(&store, 5, &what);
        assert_eq!(store.checkpoint(), Lsn(5), "{what}");
    }
}

/// Settings of a view an error can call by its names, under which the
/// table is handed to the store behind at every commit.
fn orders() -> DiskViewConfig {
    DiskViewConfig {
        partition: 3,
        projection: "orders".into(),
        table_bytes: 1 << 10,
        scan_page_bytes: 256,
        ..journal_only()
    }
}

/// A store over a view of `count` entries, each of them held by the store
/// behind.
fn filled(disk: &SimDisk, back: &MemBackDisk, count: u64) -> DiskViewStore {
    let mut store = open(disk, back, &orders());
    for n in 1..=count {
        store.commit(&entry(n), Lsn(n)).expect("commit");
    }
    assert_eq!(back.position(), Lsn(count));
    store
}
