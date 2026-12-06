//! Read-only verification of snapshot stores, view stores (base and journal),
//! and replica log stores (batch files and format-4 segments).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use bytes::Bytes;
use zero_rs_store::batches::{BATCH_AT, BatchStore, batch_file, verify_batches};
use zero_rs_store::segments::{SegmentStore, Shape, segment_file, verify_segments};
use zero_rs_store::{
    FileSnapshotStore, FileViewStore, ViewConfig, latest_intact_snapshot, verify_snapshots,
    verify_view,
};
use zr_cluster::DiskOp;
use zr_core::{Lsn, Records, SnapshotStore, ViewBatch, ViewStore};
use zr_io::{ReadOnlyDir, SimClock, SimDisk};
use zr_wal::batch::encode_batch;
use zr_wal::{LogSecret, SuperblockState};

fn sim(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

fn dir_snapshot(disk: &SimDisk, path: &str) -> BTreeMap<String, Vec<u8>> {
    disk.dir(path)
        .list()
        .unwrap()
        .into_iter()
        .map(|n| (n.clone(), disk.read_file(path, &n).unwrap()))
        .collect()
}

#[test]
fn snapshot_verifier_checks_clean_and_damaged_snapshots() {
    let disk = sim(1);
    let mut store = FileSnapshotStore::open(disk.dir("snap"), 3).unwrap();
    store.save(Lsn(10), b"snap-ten").unwrap();
    store.save(Lsn(20), &vec![0x5a; 100_000]).unwrap();
    drop(store);

    let before = dir_snapshot(&disk, "snap");
    let ro = ReadOnlyDir::wrap(disk.dir("snap"));
    let r = verify_snapshots(&*ro).unwrap();
    assert!(r.is_clean(), "{:?}", r.findings);
    assert_eq!(r.snapshots_checked, 2);
    assert_eq!(r.positions, vec![10, 20]);
    assert_eq!(r.latest, Some(Lsn(20)));
    assert_eq!(
        latest_intact_snapshot(&*ro).unwrap(),
        Some((Lsn(20), "snap-00000000000000000020.snap".to_string()))
    );
    assert_eq!(dir_snapshot(&disk, "snap"), before);

    // Flip a payload byte in snap 20 -> detected, naming file.
    assert!(disk.corrupt("snap", "snap-00000000000000000020.snap", 70_000, 0x01));
    let bad = verify_snapshots(&*ReadOnlyDir::wrap(disk.dir("snap"))).unwrap();
    assert!(!bad.is_clean());
    assert!(
        bad.findings
            .iter()
            .any(|f| f.file == "snap-00000000000000000020.snap" && f.detail.contains("checksum")),
        "{:?}",
        bad.findings
    );
    // latest_intact_snapshot skips the damaged snap 20 and falls back to 10.
    assert_eq!(
        latest_intact_snapshot(&*ReadOnlyDir::wrap(disk.dir("snap"))).unwrap(),
        Some((Lsn(10), "snap-00000000000000000010.snap".to_string()))
    );

    // Leftover unsynced mark is flagged.
    let _ = disk
        .dir("snap")
        .create("snap-00000000000000000010.unsynced")
        .unwrap();
    let marked = verify_snapshots(&*ReadOnlyDir::wrap(disk.dir("snap"))).unwrap();
    assert!(
        marked
            .findings
            .iter()
            .any(|f| f.file == "snap-00000000000000000010.unsynced")
    );
}

#[test]
fn view_verifier_checks_base_v1_v2_and_journal_damage() {
    let disk = sim(2);
    let mut store = FileViewStore::open(disk.dir("view"), ViewConfig::default()).unwrap();
    let mut b1 = ViewBatch::new();
    b1.put(b"alpha".to_vec(), b"one".to_vec());
    b1.put(b"beta".to_vec(), b"two".to_vec());
    store.commit(&b1, Lsn(1)).unwrap();
    store.compact().unwrap();
    let mut b2 = ViewBatch::new();
    b2.put(b"gamma".to_vec(), b"three".to_vec());
    b2.delete(b"alpha".to_vec());
    store.commit(&b2, Lsn(2)).unwrap();
    store.close().unwrap();

    let before = dir_snapshot(&disk, "view");
    let ro = ReadOnlyDir::wrap(disk.dir("view"));
    let r = verify_view(&*ro).unwrap();
    assert!(r.is_clean(), "{:?}", r.findings);
    assert_eq!(r.bases_checked, 1);
    assert_eq!(r.journals_checked, 1);
    assert_eq!(r.records_checked, 1);
    assert_eq!(r.generation, Some(1));
    assert_eq!(r.checkpoint, Some(Lsn(2)));
    assert_eq!(dir_snapshot(&disk, "view"), before);

    // Corrupt view base payload.
    assert!(disk.corrupt("view", "view-00000000000000000001.base", 52, 0x02));
    let rb = verify_view(&*ReadOnlyDir::wrap(disk.dir("view"))).unwrap();
    assert!(!rb.is_clean());
    assert!(
        rb.findings
            .iter()
            .any(|f| f.file == "view-00000000000000000001.base"),
        "{:?}",
        rb.findings
    );
    // Restore base, corrupt journal record payload.
    assert!(disk.corrupt("view", "view-00000000000000000001.base", 52, 0x02));
    let jname = "view-00000000000000000001.journal";
    let jlen = disk.read_file("view", jname).unwrap().len() as u64;
    assert!(jlen > 4096 + 20);
    assert!(disk.corrupt("view", jname, 4096 + 20, 0x40));
    let rj = verify_view(&*ReadOnlyDir::wrap(disk.dir("view"))).unwrap();
    assert!(!rj.is_clean());
    assert!(
        rj.findings.iter().any(|f| f.file == jname),
        "{:?}",
        rj.findings
    );

    // Unclean mark and missing base for gen > 0.
    assert!(disk.corrupt("view", jname, 4096 + 20, 0x40));
    let _ = disk.dir("view").create("view.open").unwrap();
    disk.dir("view")
        .remove("view-00000000000000000001.base")
        .unwrap();
    let rm = verify_view(&*ReadOnlyDir::wrap(disk.dir("view"))).unwrap();
    assert!(rm.open_mark);
    assert!(rm.findings.iter().any(|f| f.file == "view.open"));
    assert!(
        rm.findings
            .iter()
            .any(|f| f.file == "view-00000000000000000001.base" && f.detail.contains("missing"))
    );
}

#[test]
fn replica_batch_and_segment_verifiers_detect_damage() {
    let disk = sim(3);
    let mut init = SuperblockState {
        cluster_id: 7,
        partition: 0,
        ..SuperblockState::default()
    };
    BatchStore::format(&*disk.dir("log"), disk.dir("meta"), 7, 0).unwrap();
    let (mut store, _, _) = BatchStore::boot(disk.dir("log"), disk.dir("meta")).unwrap();

    let mut recs1 = Records::new();
    recs1.push(b"first-fact");
    let mut frame1 = Vec::new();
    let h1 = encode_batch(&mut frame1, Lsn(1), 1, 0, &recs1);
    let mut recs2 = Records::new();
    recs2.push(b"second-fact");
    let mut frame2 = Vec::new();
    let h2 = encode_batch(&mut frame2, Lsn(2), 1, h1, &recs2);
    let _ = store.run(DiskOp::Append {
        first: 1,
        frame: Bytes::from(frame1),
    });
    let _ = store.run(DiskOp::Append {
        first: 2,
        frame: Bytes::from(frame2),
    });
    init.view = 1;
    init.voted_view = 1;
    init.commit_lsn = Lsn(2);
    init.commit_chain_hash = h2;
    let _ = store.run(DiskOp::Superblock(init));
    drop(store);

    let r = verify_batches(&*ReadOnlyDir::wrap(disk.dir("log")), Some(&init)).unwrap();
    assert!(r.is_clean(), "{:?}", r.findings);
    assert_eq!(r.batches_checked, 2);
    assert_eq!(r.last_lsn, Some(Lsn(2)));

    // Corrupt second batch body.
    let f2 = batch_file(2);
    assert!(disk.corrupt("log", &f2, BATCH_AT + 48 + 4, 0x08));
    let bad = verify_batches(&*ReadOnlyDir::wrap(disk.dir("log")), Some(&init)).unwrap();
    assert!(!bad.is_clean());
    assert!(bad.findings.iter().any(|f| f.file == f2));

    // Format-4 segment store verifier.
    let sdisk = sim(4);
    let shape = Shape::new(4096, 16, LogSecret::new(0x1122_3344_5566_7788), 7).unwrap();
    let sinit = SuperblockState {
        cluster_id: 7,
        partition: 0,
        ..SuperblockState::default()
    };
    SegmentStore::format(&*sdisk.dir("slog"), sdisk.dir("smeta"), 7, 0).unwrap();
    let (mut sstore, _, _) =
        SegmentStore::boot(sdisk.dir("slog"), sdisk.dir("smeta"), shape).unwrap();
    let mut recs = Records::new();
    recs.push(b"seg-fact");
    let mut sframe = Vec::new();
    let _ = encode_batch(&mut sframe, Lsn(1), 1, 0, &recs);
    let _ = sstore.run(DiskOp::Append {
        first: 1,
        frame: Bytes::from(sframe),
    });
    drop(sstore);

    let sr = verify_segments(&*ReadOnlyDir::wrap(sdisk.dir("slog")), Some(&sinit)).unwrap();
    assert!(sr.is_clean(), "{:?}", sr.findings);
    assert_eq!(sr.batches_checked, 1);

    let sname = segment_file(1);
    assert!(sdisk.corrupt("slog", &sname, 4096 + 50, 0x01));
    let sbad = verify_segments(&*ReadOnlyDir::wrap(sdisk.dir("slog")), Some(&sinit)).unwrap();
    assert!(!sbad.is_clean());
    assert!(sbad.findings.iter().any(|f| f.file == sname));
}
