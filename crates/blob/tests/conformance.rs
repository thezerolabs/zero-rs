//! The conformance suite of the testkit, run against both blob stores of
//! this crate: the file-backed one on a simulated disk and on a real
//! directory, and the in-memory one.

use std::path::PathBuf;
use std::sync::Arc;

use zero_rs_blob::{BlobConfig, FileBlobStore, MemBlobStore};
use zr_io::{Dir, SimClock, SimDisk, StdDir, StdOptions, SyncMode};
use zr_testkit::stores::check_blob_store;

/// The smallest limits the suite is written for: blobs of a megabyte and
/// four writes at once.
fn small_limits() -> BlobConfig {
    BlobConfig {
        max_blob: 1 << 20,
        max_open_writes: 4,
    }
}

#[test]
fn file_blob_store_on_a_simulated_disk() {
    let disk = SimDisk::new(41, SimClock::new(0));
    let dir = disk.dir("blobs");
    check_blob_store(&mut || Box::new(FileBlobStore::new(dir.clone()).expect("open")));
    let leftovers = dir.list().expect("list");
    assert_eq!(leftovers, Vec::<String>::new());
}

#[test]
fn file_blob_store_with_small_limits() {
    let disk = SimDisk::new(42, SimClock::new(0));
    let dir = disk.dir("blobs");
    check_blob_store(&mut || {
        Box::new(FileBlobStore::open(dir.clone(), small_limits()).expect("open"))
    });
}

#[test]
fn file_blob_store_survives_a_crash_before_every_reopening() {
    let disk = SimDisk::new(43, SimClock::new(0));
    check_blob_store(&mut || {
        disk.crash();
        Box::new(FileBlobStore::new(disk.dir("blobs")).expect("open"))
    });
    assert!(disk.stats().crashes >= 3);
}

/// Removes every file in `dir` and in the subdirectories a blob store keeps
/// there. Returns how many files the subdirectories held.
fn clear(dir: &dyn Dir) -> usize {
    for name in dir.list().expect("list") {
        dir.remove(&name).expect("remove");
    }
    let mut blobs = 0;
    for shard in 0..256 {
        let sub = dir.subdir(&format!("{shard:02x}")).expect("subdirectory");
        for name in sub.list().expect("list") {
            sub.remove(&name).expect("remove");
            blobs += 1;
        }
    }
    blobs
}

#[test]
fn file_blob_store_on_a_real_directory() {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance-blobs");
    let options = StdOptions {
        sync: SyncMode::Os,
        uring: true,
    };
    let dir: Arc<dyn Dir> = StdDir::open(&path, options).expect("open the test directory");
    // An earlier run may have left files behind.
    clear(&*dir);
    check_blob_store(&mut || Box::new(FileBlobStore::new(dir.clone()).expect("open")));
    let leftovers = dir.list().expect("list");
    assert_eq!(leftovers, Vec::<String>::new());
    assert!(clear(&*dir) > 0, "the suite stored no blob");
}

#[test]
fn mem_blob_store() {
    let store = MemBlobStore::new();
    check_blob_store(&mut || Box::new(store.clone()));
    assert!(!store.is_empty());
    assert_eq!(store.open_writes(), 0);

    let store = MemBlobStore::with_config(small_limits()).expect("limits");
    check_blob_store(&mut || Box::new(store.clone()));
}
