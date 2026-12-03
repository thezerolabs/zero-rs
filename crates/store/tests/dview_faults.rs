//! Crashes, failed writes and syncs, and damage, against the front of the
//! view store larger than memory on a simulated disk, over a store behind
//! it that is kept in memory.

use zero_rs_store::dview::{DiskViewConfig, DiskViewStore, MemBackDisk};
use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

/// The view's directory on the simulated disk, and its journal's.
const DIR: &str = "view";
const JOURNAL: &str = "view/journal";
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

/// The ways a crash treats what was not synced.
fn crashes() -> Vec<(&'static str, Faults)> {
    let lose = Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    };
    let tear = Faults {
        crash_tear: (1, 1),
        crash_tear_block: (1, 1),
        crash_scramble: (1, 1),
        ..lose.clone()
    };
    vec![
        ("losing", lose),
        ("tearing in blocks", tear),
        (
            "keeping",
            Faults {
                crash_keep: (1, 1),
                ..Faults::default()
            },
        ),
        (
            "a mix",
            Faults {
                crash_tear_block: (1, 2),
                crash_scramble: (1, 2),
                ..Faults::default()
            },
        ),
    ]
}

#[test]
fn a_commit_whose_sync_failed_is_durable_once_an_open_has_shown_it() {
    let config = journal_only();
    for (kind, (name, faults)) in crashes().into_iter().enumerate() {
        for seed in 0..8u64 {
            let what = format!("crashes {name}, seed {seed}");
            let disk = SimDisk::new(100 + seed * 16 + kind as u64, SimClock::new(0));
            disk.set_faults(faults.clone());
            disk.record_rewrites();
            let back = MemBackDisk::new();
            let mut store = open(&disk, &back, &config);
            let acked = 1 + seed % 4;
            for n in 1..=acked {
                store.commit(&entry(n), Lsn(n)).expect("commit");
            }

            // The sync of the next commit fails. Its record is whole in
            // the cache, and what the disk holds of it only a crash of the
            // machine will show.
            let failed = acked + 1;
            disk.fail_next_syncs_in(JOURNAL, 1);
            match store.commit(&entry(failed), Lsn(failed)) {
                Err(StoreError::Io(_)) => {}
                other => panic!("{what}: a commit whose sync failed returned {other:?}"),
            }
            assert!(store.is_failed(), "{what}");
            assert_eq!(store.checkpoint(), Lsn(acked), "{what}");
            // The process dies and the machine stays up, its cache with it.
            disk.crash_process();
            drop(store);

            let mut store = open(&disk, &back, &config);
            assert_eq!(
                store.checkpoint(),
                Lsn(failed),
                "{what}: the record was whole in the cache, and the open reads it"
            );
            let next = failed + 1;
            store
                .commit(&entry(next), Lsn(next))
                .unwrap_or_else(|e| panic!("{what}: the commit after the open failed: {e}"));
            drop(store);

            // Now the machine goes down and takes what was never synced.
            // Commit `failed` was shown by an open and commit `next` was
            // acknowledged on top of it: both are there, with all before.
            disk.crash();
            let store = open(&disk, &back, &config);
            holds_through(&store, next, &what);
            assert_eq!(store.checkpoint(), Lsn(next), "{what}");
            assert_eq!(store.damage(), None, "{what}");
            assert_eq!(disk.take_rewrites(), [], "{what}");
        }
    }
}

#[test]
fn a_commit_that_filled_its_segment_unsynced_is_durable_before_the_next_goes_to_another_segment() {
    // Nine commits of one unit each fill a segment of 19 units.
    const FILLS: u64 = 9;
    let config = journal_only();
    // The steps the open and the first eight commits take, from a disk of
    // its own.
    let before = {
        let disk = SimDisk::new(7, SimClock::new(0));
        let back = MemBackDisk::new();
        let steps = IoSteps::new();
        let mut store =
            DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back).expect("open");
        for n in 1..FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
        }
        let before = steps.count();
        store.commit(&entry(FILLS), Lsn(FILLS)).expect("commit");
        let trace = steps.trace();
        assert_eq!(
            trace[before as usize..before as usize + 2],
            [StepKind::Write, StepKind::FileSync],
            "the ninth commit is one write and one sync"
        );
        before
    };
    for (name, faults) in crashes() {
        let what = format!("crashes {name}");
        let disk = SimDisk::new(7, SimClock::new(0));
        disk.set_faults(faults);
        disk.record_rewrites();
        let back = MemBackDisk::new();
        // The process dies between the write of the ninth commit and its
        // sync.
        let dying = disk.clone();
        let steps = IoSteps::crash_at(before + 2, move || dying.crash_process());
        let mut store =
            DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back).expect("open");
        for n in 1..FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
        }
        assert!(store.commit(&entry(FILLS), Lsn(FILLS)).is_err(), "{what}");
        assert!(steps.crashed(), "{what}");
        drop(store);

        // The machine stayed up: the record is whole in its cache, and an
        // open reads it.
        let mut store = open(&disk, &back, &config);
        assert_eq!(store.checkpoint(), Lsn(FILLS), "{what}");
        // The segment is full. The next commit goes to the next one, and
        // its sync says nothing of the segment before.
        store
            .commit(&entry(FILLS + 1), Lsn(FILLS + 1))
            .unwrap_or_else(|e| panic!("{what}: the commit after the open failed: {e}"));
        drop(store);
        disk.crash();
        let store = open(&disk, &back, &config);
        holds_through(&store, FILLS + 1, &what);
        assert_eq!(store.checkpoint(), Lsn(FILLS + 1), "{what}");
        assert_eq!(store.damage(), None, "{what}");
        assert_eq!(disk.take_rewrites(), [], "{what}");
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
