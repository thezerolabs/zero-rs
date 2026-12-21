//! Integration tests for `pins-<partition>.log` (`ZRPL` / `ZRPB`), torn-tail
//! truncation, interior-corruption rejection, proportional `ZRPK` compaction,
//! `expiry.time` recovery, and concurrent multi-partition pin/release/sweep.

use std::thread;

use zero_rs_blob::{BlobConfig, FileBlobStore, verify_blobs};
use zr_core::{BlobPin, BlobRef, BlobStore, StoreError, Timestamp};
use zr_io::{SimClock, SimDisk};

fn stage(store: &mut FileBlobStore, data: &[u8], expires: u64) -> BlobRef {
    let id = store.begin().unwrap();
    store.write(id, data).unwrap();
    store.finish_staged(id, Timestamp(expires)).unwrap()
}

fn pin_log_name(partition: u32) -> String {
    format!("pins-{partition:010}.log")
}

fn pin_bin_name(partition: u32) -> String {
    format!("pins-{partition:010}.bin")
}

#[test]
fn pin_log_compacts_at_4mib_and_2x_live_and_unlinks_log() {
    let disk = SimDisk::new(1, SimClock::new(0));
    let root = disk.dir("b");
    let mut store = FileBlobStore::open(root.clone(), BlobConfig::default()).unwrap();
    let blob = stage(&mut store, b"compact-me", 10_000);
    let mut out = Vec::new();
    // Each pin/release pair appends one 4 KiB ZRPB record. After 511 pairs the
    // log holds 1 header + 1022 records = 4,190,208 bytes (< 4 MiB), so no
    // compaction has run yet. The 512th pin brings it to 4,194,304 bytes
    // (4 MiB) while live encoded ZRPK is 88 bytes, triggering compaction.
    for i in 0..511usize {
        let key = format!("k-{i:04}");
        out.clear();
        store
            .pin_for_key(0, key.as_bytes(), &[blob], &mut out)
            .unwrap();
        assert_eq!(
            out,
            vec![if i == 0 {
                BlobPin::Pinned
            } else {
                BlobPin::Kept
            }]
        );
        assert_eq!(store.release_placement_key(0, key.as_bytes()).unwrap(), 1);
    }
    assert!(
        !root.exists(&pin_bin_name(0)).unwrap(),
        "compaction must not fire below 4 MiB"
    );
    assert!(root.exists(&pin_log_name(0)).unwrap());

    out.clear();
    store.pin_for_key(0, b"k-0511", &[blob], &mut out).unwrap();
    assert_eq!(out, vec![BlobPin::Kept]);

    assert!(
        root.exists(&pin_bin_name(0)).unwrap(),
        "expected compacted pins-0000000000.bin"
    );
    assert!(
        !root.exists(&pin_log_name(0)).unwrap(),
        "expected pins-0000000000.log to be removed after compaction"
    );
    let snap_before = store.pin_entries_snapshot(0).unwrap();
    assert_eq!(snap_before.len(), 20 + 2 + 6 + 32 + 8);
    drop(store);

    assert!(verify_blobs(&*root, false).unwrap().is_clean());
    let reopened = FileBlobStore::open(root, BlobConfig::default()).unwrap();
    assert_eq!(reopened.pin_entries_snapshot(0).unwrap(), snap_before);
}

#[test]
fn pin_log_torn_tail_truncates_and_interior_corruption_fails_closed() {
    let disk = SimDisk::new(2, SimClock::new(0));
    let root = disk.dir("b");
    let mut store = FileBlobStore::open(root.clone(), BlobConfig::default()).unwrap();
    let b1 = stage(&mut store, b"first", 10_000);
    let b2 = stage(&mut store, b"second", 10_000);
    let mut out = Vec::new();
    store.pin_for_key(0, b"k1", &[b1], &mut out).unwrap();
    store.pin_for_key(0, b"k2", &[b2], &mut out).unwrap();
    let snap_after_1 = {
        let mut s = FileBlobStore::open(disk.dir("ref"), BlobConfig::default()).unwrap();
        let rb1 = stage(&mut s, b"first", 10_000);
        let mut o = Vec::new();
        s.pin_for_key(0, b"k1", &[rb1], &mut o).unwrap();
        s.pin_entries_snapshot(0).unwrap()
    };
    let snap_after_2 = store.pin_entries_snapshot(0).unwrap();
    drop(store);

    // Append a torn trailing byte sequence (no valid frame follows).
    let log_name = pin_log_name(0);
    let original = {
        let f = root.open(&log_name).unwrap();
        let len = f.len().unwrap() as usize;
        let mut buf = vec![0u8; len];
        f.read_at(0, &mut buf).unwrap();
        buf
    };
    {
        let mut f = root.open(&log_name).unwrap();
        f.set_len(original.len() as u64 - 13).unwrap();
        f.sync().unwrap();
    }
    let report = verify_blobs(&*root, false).unwrap();
    assert!(!report.is_clean(), "verify_blobs must report torn tail");

    let reopened = FileBlobStore::open(root.clone(), BlobConfig::default()).unwrap();
    assert_eq!(reopened.pin_entries_snapshot(0).unwrap(), snap_after_1);
    drop(reopened);
    assert!(
        verify_blobs(&*root, false).unwrap().is_clean(),
        "open must truncate torn tail cleanly"
    );

    // Restore intact 2-record log and corrupt interior record 1.
    let mut interior = original.clone();
    interior[4096 + 24] ^= 0xff;
    {
        let mut f = root.open(&log_name).unwrap();
        f.write_at(0, &interior).unwrap();
        f.set_len(interior.len() as u64).unwrap();
        f.sync().unwrap();
    }
    assert!(!verify_blobs(&*root, false).unwrap().is_clean());
    let err = FileBlobStore::open(root.clone(), BlobConfig::default())
        .err()
        .expect("interior corruption must fail closed");
    assert!(matches!(err, StoreError::Corrupt(_)), "got {err:?}");

    // Leftover pins-*.log.tmp is reported by verify_blobs and cleaned on open.
    {
        let mut f = root.open(&log_name).unwrap();
        f.write_at(0, &original).unwrap();
        f.set_len(original.len() as u64).unwrap();
        f.sync().unwrap();
        drop(root.create("pins-0000000000.log.tmp").unwrap());
    }
    assert!(!verify_blobs(&*root, false).unwrap().is_clean());
    let reopened = FileBlobStore::open(root.clone(), BlobConfig::default()).unwrap();
    assert_eq!(reopened.pin_entries_snapshot(0).unwrap(), snap_after_2);
    assert!(verify_blobs(&*root, false).unwrap().is_clean());
}

#[test]
fn missing_expiry_with_only_pin_log_keeps_blobs_held_for_good() {
    let disk = SimDisk::new(3, SimClock::new(0));
    let root = disk.dir("b");
    let mut store = FileBlobStore::open(root.clone(), BlobConfig::default()).unwrap();
    let blob = stage(&mut store, b"from-log", 10_000);
    let mut out = Vec::new();
    store.pin_for_key(0, b"k0", &[blob], &mut out).unwrap();
    drop(store);

    assert!(root.exists(&pin_log_name(0)).unwrap());
    assert!(!root.exists(&pin_bin_name(0)).unwrap());
    let _ = root.remove("expiry.time");

    let mut reopened = FileBlobStore::open(root.clone(), BlobConfig::default()).unwrap();
    out.clear();
    reopened.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
    assert_eq!(out, vec![BlobPin::Kept]);
    assert_eq!(reopened.release_placement_key(0, b"k0").unwrap(), 1);
    assert_eq!(reopened.release_placement_key(0, b"k1").unwrap(), 1);
    reopened.sweep(Timestamp(u64::MAX), 16).unwrap();
    assert!(
        reopened.contains(&blob).unwrap(),
        "blob must remain held when expiry.time was missing beside pins-*.log"
    );
}

#[test]
fn concurrent_cross_partition_pin_release_and_sweep_preserves_pinned_blob() {
    let disk = SimDisk::new(4, SimClock::new(0));
    let root = disk.dir("b");
    let mut store = FileBlobStore::open(root, BlobConfig::default()).unwrap();
    let shared = stage(&mut store, b"shared-across-partitions", 100);
    let mut out = Vec::new();
    store.pin_for_key(0, b"p0-k0", &[shared], &mut out).unwrap();
    assert_eq!(out, vec![BlobPin::Pinned]);

    let mut h0 = store.handle().unwrap();
    let mut h1 = store.handle().unwrap();
    let mut hs = store.handle().unwrap();

    let t0 = thread::spawn(move || {
        let mut o = Vec::new();
        for i in 0..50usize {
            let key = format!("p0-k{i}");
            o.clear();
            h0.pin_for_key(0, key.as_bytes(), &[shared], &mut o)
                .unwrap();
            assert_eq!(o, vec![BlobPin::Kept]);
            if i > 0 {
                let prev = format!("p0-k{}", i - 1);
                h0.release_placement_key_at(0, prev.as_bytes(), Timestamp(100))
                    .unwrap();
            }
        }
    });
    let t1 = thread::spawn(move || {
        let mut o = Vec::new();
        for i in 0..50usize {
            let key = format!("p1-k{i}");
            o.clear();
            h1.pin_batch_for_keys(1, &[(key.as_bytes(), &[shared])], &mut o)
                .unwrap();
            assert_eq!(o, vec![BlobPin::Kept]);
        }
    });
    let ts = thread::spawn(move || {
        for _ in 0..50 {
            hs.sweep(Timestamp(200), 16).unwrap();
        }
    });

    t0.join().unwrap();
    t1.join().unwrap();
    ts.join().unwrap();
    assert!(store.contains(&shared).unwrap());
}
