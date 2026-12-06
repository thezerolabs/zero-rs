//! The conformance suites of the testkit, run against every store of this
//! crate: the file-backed ones on a simulated disk and on a real directory,
//! and the in-memory ones.

use std::path::PathBuf;
use std::sync::Arc;

use zero_rs_store::{FileSnapshotStore, FileViewStore, MemSnapshotStore, MemViewStore, ViewConfig};
use zr_core::{Lsn, ViewBatch, ViewStore};
use zr_io::{Dir, SimClock, SimDisk, StdDir, StdOptions, SyncMode};
use zr_testkit::stores::{check_snapshot_store, check_view_store};

/// A directory of the operating system for one test, emptied first so that
/// the test does not start from what an earlier run left behind.
fn real_dir(name: &str) -> Arc<dyn Dir> {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let options = StdOptions {
        sync: SyncMode::Os,
        uring: true,
        ..StdOptions::default()
    };
    let dir: Arc<dyn Dir> = StdDir::open(&path, options).expect("open the test directory");
    clear(&*dir);
    dir
}

/// Removes every file in `dir`.
fn clear(dir: &dyn Dir) {
    for name in dir.list().expect("list") {
        dir.remove(&name).expect("remove");
    }
}

/// A view store configuration under which the suite compacts many times:
/// whenever the journal holds a few kilobytes, however much is live.
fn eager_compaction() -> ViewConfig {
    ViewConfig {
        compact_min_bytes: 4096,
        compact_ratio: 0,
        ..ViewConfig::default()
    }
}

#[test]
fn file_snapshot_store_on_a_simulated_disk() {
    for keep in [1, 2, 5] {
        let disk = SimDisk::new(11 + keep as u64, SimClock::new(0));
        let dir = disk.dir("snapshots");
        check_snapshot_store(&mut || {
            Box::new(FileSnapshotStore::open(dir.clone(), keep).expect("open"))
        });
    }
}

#[test]
fn file_snapshot_store_survives_a_crash_before_every_reopening() {
    for keep in [1, 2, 5] {
        let disk = SimDisk::new(21 + keep as u64, SimClock::new(0));
        check_snapshot_store(&mut || {
            disk.crash();
            Box::new(FileSnapshotStore::open(disk.dir("snapshots"), keep).expect("open"))
        });
        assert!(disk.stats().crashes >= 4);
    }
}

#[test]
fn file_snapshot_store_on_a_real_directory() {
    let dir = real_dir("conformance-snapshots");
    check_snapshot_store(&mut || Box::new(FileSnapshotStore::new(dir.clone()).expect("open")));
    clear(&*dir);
}

#[test]
fn mem_snapshot_store() {
    let store = MemSnapshotStore::new();
    check_snapshot_store(&mut || Box::new(store.clone()));
    assert!(store.saves() > 0);

    let store = MemSnapshotStore::with_keep(1);
    check_snapshot_store(&mut || Box::new(store.clone()));
    assert_eq!(store.held().len(), 1);
}

#[test]
fn file_view_store_on_a_simulated_disk() {
    let disk = SimDisk::new(31, SimClock::new(0));
    let dir = disk.dir("view");
    check_view_store(&mut || Box::new(FileViewStore::new(dir.clone()).expect("open")));
}

#[test]
fn file_view_store_that_compacts_often() {
    let disk = SimDisk::new(32, SimClock::new(0));
    let dir = disk.dir("view");
    check_view_store(&mut || {
        Box::new(FileViewStore::open(dir.clone(), eager_compaction()).expect("open"))
    });
    let store = FileViewStore::open(dir, eager_compaction()).expect("open");
    assert!(
        store.generation() >= 3,
        "the suite was meant to compact several times, and reached generation {}",
        store.generation()
    );
}

#[test]
fn file_view_store_survives_a_crash_before_every_reopening() {
    for config in [ViewConfig::default(), eager_compaction()] {
        let disk = SimDisk::new(33, SimClock::new(0));
        check_view_store(&mut || {
            disk.crash();
            Box::new(FileViewStore::open(disk.dir("view"), config.clone()).expect("open"))
        });
        assert!(disk.stats().crashes >= 4);
    }
}

#[test]
fn file_view_store_on_a_real_directory() {
    let dir = real_dir("conformance-view");
    check_view_store(&mut || Box::new(FileViewStore::new(dir.clone()).expect("open")));
    clear(&*dir);
}

#[test]
fn file_view_store_that_compacts_often_on_a_real_directory() {
    let dir = real_dir("conformance-view-compacting");
    check_view_store(&mut || {
        Box::new(FileViewStore::open(dir.clone(), eager_compaction()).expect("open"))
    });
    let names = dir.list().expect("list");
    assert_eq!(
        names.len(),
        2,
        "one base file and one journal remain, found {names:?}"
    );
    clear(&*dir);
}

#[test]
fn the_view_stores_of_this_crate_count_every_commit() {
    let mut batch = ViewBatch::new();
    batch.put("a", "1");

    // A commit through a clone counts for every clone: they share the
    // entries.
    let mem = MemViewStore::new();
    let mut clone = mem.clone();
    let first = mem
        .commit_count()
        .expect("a store in memory counts its commits");
    clone.commit(&batch, Lsn(1)).expect("commit");
    clone.commit(&ViewBatch::new(), Lsn(1)).expect("commit");
    assert_eq!(mem.commit_count(), Some(first + 2));
    assert!(clone.commit(&batch, Lsn(0)).is_err());
    assert_eq!(mem.commit_count(), Some(first + 2), "a refused commit");

    // An empty batch at the checkpoint the store holds changes nothing,
    // and counts all the same.
    let disk = SimDisk::new(34, SimClock::new(0));
    let mut file = FileViewStore::new(disk.dir("view")).expect("open");
    let first = file
        .commit_count()
        .expect("a store on files counts its commits");
    file.commit(&batch, Lsn(1)).expect("commit");
    file.commit(&ViewBatch::new(), Lsn(1)).expect("commit");
    assert_eq!(file.commit_count(), Some(first + 2));
    assert!(file.commit(&batch, Lsn(0)).is_err());
    assert_eq!(file.commit_count(), Some(first + 2), "a refused commit");
}

#[test]
fn a_commit_made_only_at_a_count_is_not_made_after_a_commit_through_a_clone() {
    let mem = MemViewStore::new();
    let mut clone = mem.clone();
    let mut mine = mem.clone();
    let count = mem
        .commit_count()
        .expect("a store in memory counts its commits");
    let mut theirs = ViewBatch::new();
    theirs.put("a", "theirs");
    clone.commit(&theirs, Lsn(1)).expect("commit");

    // The clone's commit moved the count every clone reads, so a commit
    // made only at the count read before it is not made.
    let mut batch = ViewBatch::new();
    batch.put("a", "mine");
    assert!(!mine.commit_if_count(&batch, Lsn(2), count).expect("commit"));
    assert_eq!(mem.get(b"a").expect("get"), Some(b"theirs".to_vec()));
    assert_eq!(mem.checkpoint(), Lsn(1));
    assert_eq!(mem.commit_count(), Some(count + 1));
    // At the count as it now is, it is made, and raises it by one.
    assert!(
        mine.commit_if_count(&batch, Lsn(2), count + 1)
            .expect("commit")
    );
    assert_eq!(mem.get(b"a").expect("get"), Some(b"mine".to_vec()));
    assert_eq!(mem.checkpoint(), Lsn(2));
    assert_eq!(mem.commit_count(), Some(count + 2));
}

#[test]
fn mem_view_store() {
    let store = MemViewStore::new();
    check_view_store(&mut || Box::new(store.clone()));
    assert!(store.commits() > 0);
    assert!(!store.is_empty());
}
