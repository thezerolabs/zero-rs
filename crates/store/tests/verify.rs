//! Read-only verification of snapshot stores, view stores (base and journal),
//! and replica log stores (batch files and format-4 segments).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use bytes::Bytes;
use zero_rs_store::batches::{BATCH_AT, BatchStore, DOUBT_MARK, batch_file, verify_batches};
use zero_rs_store::segments::{PARK_DIR, SegmentStore, Shape, segment_file, verify_segments};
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

fn encode_doubt_mark(entries: &[u64]) -> Vec<u8> {
    let mut sector = [0u8; 512];
    sector[0..8].copy_from_slice(b"zr-doubt");
    sector[8..10].copy_from_slice(&1u16.to_le_bytes());
    sector[10..12].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    for (i, &first) in entries.iter().enumerate() {
        let at = 16 + i * 8;
        sector[at..at + 8].copy_from_slice(&first.to_le_bytes());
    }
    let crc = zr_base::crc::crc32c_append(zr_base::crc32c(&sector[..12]), &sector[16..512]);
    sector[12..16].copy_from_slice(&crc.to_le_bytes());
    let mut out = vec![0u8; 4096 + 512];
    out[0..512].copy_from_slice(&sector);
    out[4096..4096 + 512].copy_from_slice(&sector);
    out
}

#[test]
fn verify_batches_flags_legacy_part_doubt_mark_and_handles_max_base() {
    let disk = sim(31);
    BatchStore::format(&*disk.dir("log"), disk.dir("meta"), 7, 0).unwrap();
    let (mut store, _, _) = BatchStore::boot(disk.dir("log"), disk.dir("meta")).unwrap();
    let mut recs = Records::new();
    recs.push(b"one");
    let mut frame = Vec::new();
    let h1 = encode_batch(&mut frame, Lsn(1), 1, 0, &recs);
    let _ = store.run(DiskOp::Append {
        first: 1,
        frame: Bytes::from(frame),
    });
    let sb = SuperblockState {
        cluster_id: 7,
        partition: 0,
        view: 1,
        voted_view: 1,
        commit_lsn: Lsn(1),
        commit_chain_hash: h1,
        ..SuperblockState::default()
    };
    let _ = store.run(DiskOp::Superblock(sb));
    drop(store);

    let dir = disk.dir("log");
    // Normal preallocated spare.part and a clean two-copy empty doubt.mark stay clean.
    drop(dir.create("spare.part").unwrap());
    {
        let mut mf = dir.create(DOUBT_MARK).unwrap();
        mf.write_at(0, &encode_doubt_mark(&[])).unwrap();
        mf.sync().unwrap();
    }
    let clean = verify_batches(&*ReadOnlyDir::wrap(dir.clone()), Some(&sb)).unwrap();
    assert!(clean.is_clean(), "{:?}", clean.findings);

    // Non-empty doubt.mark is flagged.
    {
        let mut mf = dir.open(DOUBT_MARK).unwrap();
        mf.write_at(0, &encode_doubt_mark(&[1])).unwrap();
        mf.sync().unwrap();
    }
    let nonempty = verify_batches(&*ReadOnlyDir::wrap(dir.clone()), Some(&sb)).unwrap();
    assert!(
        nonempty
            .findings
            .iter()
            .any(|f| f.file == DOUBT_MARK && f.detail.contains("unsynced directory entry")),
        "{:?}",
        nonempty.findings
    );

    // Damaged single copy and unread (both copies corrupt) doubt.mark are flagged.
    assert!(disk.corrupt("log", DOUBT_MARK, 4096 + 2, 0xff));
    let one_bad = verify_batches(&*ReadOnlyDir::wrap(dir.clone()), Some(&sb)).unwrap();
    assert!(
        one_bad
            .findings
            .iter()
            .any(|f| f.file == DOUBT_MARK && f.detail.contains("damaged")),
        "{:?}",
        one_bad.findings
    );
    assert!(disk.corrupt("log", DOUBT_MARK, 2, 0xff));
    let unread = verify_batches(&*ReadOnlyDir::wrap(dir.clone()), Some(&sb)).unwrap();
    assert!(
        unread
            .findings
            .iter()
            .any(|f| f.file == DOUBT_MARK && f.detail.contains("no readable copy")),
        "{:?}",
        unread.findings
    );
    dir.remove(DOUBT_MARK).unwrap();

    // Leftover `<first:020>.part` and legacy `<first:020>.batch` are both flagged.
    drop(dir.create("00000000000000000002.part").unwrap());
    drop(dir.create("00000000000000000003.batch").unwrap());
    let staged = verify_batches(&*ReadOnlyDir::wrap(dir.clone()), Some(&sb)).unwrap();
    assert!(
        staged
            .findings
            .iter()
            .any(|f| f.file == "00000000000000000002.part" && f.detail.contains("staging")),
        "{:?}",
        staged.findings
    );
    assert!(
        staged
            .findings
            .iter()
            .any(|f| f.file == "00000000000000000003.batch" && f.detail.contains("legacy")),
        "{:?}",
        staged.findings
    );
    dir.remove("00000000000000000002.part").unwrap();
    dir.remove("00000000000000000003.batch").unwrap();

    // `base == u64::MAX` must not overflow `sb.base.0 + 1`.
    let max_sb = SuperblockState {
        cluster_id: 7,
        base: Lsn(u64::MAX),
        commit_lsn: Lsn(u64::MAX),
        ..SuperblockState::default()
    };
    let overflow_check = verify_batches(&*ReadOnlyDir::wrap(dir), Some(&max_sb)).unwrap();
    assert!(!overflow_check.is_clean());
}

#[test]
fn verify_segments_checks_park_subdir_and_superblock_chain() {
    let disk = sim(32);
    let shape = Shape::new(4096, 16, LogSecret::new(0x0102_0304_0506_0708), 11).unwrap();
    SegmentStore::format(&*disk.dir("slog"), disk.dir("smeta"), 11, 0).unwrap();
    let (mut store, _, _) = SegmentStore::boot(disk.dir("slog"), disk.dir("smeta"), shape).unwrap();

    let mut parent = 0u64;
    let mut hashes = Vec::new();
    for first in 1..=4u64 {
        let mut recs = Records::new();
        recs.push(format!("fact-{first}").as_bytes());
        let mut frame = Vec::new();
        parent = encode_batch(&mut frame, Lsn(first), 1, parent, &recs);
        hashes.push(parent);
        let _ = store.run(DiskOp::Append {
            first,
            frame: Bytes::from(frame),
        });
    }
    let good_sb = SuperblockState {
        cluster_id: 11,
        view: 1,
        voted_view: 1,
        commit_lsn: Lsn(4),
        commit_chain_hash: hashes[3],
        ..SuperblockState::default()
    };
    let _ = store.run(DiskOp::Superblock(good_sb));
    drop(store);

    // Matching superblock verifies clean.
    let ok = verify_segments(&*ReadOnlyDir::wrap(disk.dir("slog")), Some(&good_sb)).unwrap();
    assert!(ok.is_clean(), "{:?}", ok.findings);

    // Wrong commit chain hash or commit position past end is flagged.
    let mut bad_hash_sb = good_sb;
    bad_hash_sb.commit_chain_hash ^= 1;
    let bad_h = verify_segments(&*ReadOnlyDir::wrap(disk.dir("slog")), Some(&bad_hash_sb)).unwrap();
    assert!(
        bad_h
            .findings
            .iter()
            .any(|f| f.detail.contains("chain hash at commit position 4")),
        "{:?}",
        bad_h.findings
    );

    let mut past_sb = good_sb;
    past_sb.commit_lsn = Lsn(5);
    let bad_c = verify_segments(&*ReadOnlyDir::wrap(disk.dir("slog")), Some(&past_sb)).unwrap();
    assert!(
        bad_c.findings.iter().any(|f| f
            .detail
            .contains("does not reach superblock commit position 5")),
        "{:?}",
        bad_c.findings
    );

    // Wrong base chain hash is flagged when base batch is still present.
    let mut bad_base_sb = good_sb;
    bad_base_sb.base = Lsn(2);
    bad_base_sb.base_chain_hash = hashes[1] ^ 1;
    let bad_b = verify_segments(&*ReadOnlyDir::wrap(disk.dir("slog")), Some(&bad_base_sb)).unwrap();
    assert!(
        bad_b
            .findings
            .iter()
            .any(|f| f.detail.contains("chain hash at base position 2")),
        "{:?}",
        bad_b.findings
    );

    // Truncating read (short read_full returning Ok(false)) is flagged.
    struct ShortFile {
        inner: Box<dyn zr_io::File>,
        cutoff: u64,
    }
    impl zr_io::File for ShortFile {
        fn len(&self) -> std::io::Result<u64> {
            self.inner.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if offset >= self.cutoff {
                return Ok(0);
            }
            let allow = ((self.cutoff - offset) as usize).min(buf.len());
            self.inner.read_at(offset, &mut buf[..allow])
        }
        fn write_at(&mut self, _: u64, _: &[u8]) -> std::io::Result<()> {
            unreachable!()
        }
        fn sync(&mut self) -> std::io::Result<()> {
            unreachable!()
        }
        fn set_len(&mut self, _: u64) -> std::io::Result<()> {
            unreachable!()
        }
        fn begin_write_sync(&mut self, _: u64, _: zr_io::IoBuf) -> std::io::Result<()> {
            unreachable!()
        }
        fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, std::io::Result<()>)> {
            None
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }
    struct ShortDir {
        inner: std::sync::Arc<dyn zr_io::Dir>,
        cutoff: u64,
    }
    impl zr_io::Dir for ShortDir {
        fn list(&self) -> std::io::Result<Vec<String>> {
            self.inner.list()
        }
        fn exists(&self, name: &str) -> std::io::Result<bool> {
            self.inner.exists(name)
        }
        fn open(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
            Ok(Box::new(ShortFile {
                inner: self.inner.open(name)?,
                cutoff: self.cutoff,
            }))
        }
        fn open_subdir(
            &self,
            name: &str,
        ) -> std::io::Result<Option<std::sync::Arc<dyn zr_io::Dir>>> {
            self.inner.open_subdir(name)
        }
        fn create(&self, _: &str) -> std::io::Result<Box<dyn zr_io::File>> {
            unreachable!()
        }
        fn remove(&self, _: &str) -> std::io::Result<()> {
            unreachable!()
        }
        fn rename(&self, _: &str, _: &str) -> std::io::Result<()> {
            unreachable!()
        }
        fn link_into(&self, _: &str, _: &str, _: &str) -> std::io::Result<()> {
            unreachable!()
        }
        fn sync(&self) -> std::io::Result<()> {
            unreachable!()
        }
        fn begin_sync(&self) -> Box<dyn zr_io::Pending> {
            unreachable!()
        }
        fn subdir(&self, _: &str) -> std::io::Result<std::sync::Arc<dyn zr_io::Dir>> {
            unreachable!()
        }
        fn begin_prepare(&self, _: &str, _: u64) -> Box<dyn zr_io::Pending> {
            unreachable!()
        }
        fn direct(&self) -> std::io::Result<std::sync::Arc<dyn zr_io::Dir>> {
            unreachable!()
        }
        fn writes_in_flight(&self, _: usize) -> std::io::Result<std::sync::Arc<dyn zr_io::Dir>> {
            unreachable!()
        }
        fn lock(&self, _: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            unreachable!()
        }
        fn lock_anywhere(
            &self,
            _: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            unreachable!()
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }
    let short_dir = ShortDir {
        inner: disk.dir("slog"),
        cutoff: 4096,
    };
    let short_r = verify_segments(&short_dir, Some(&good_sb)).unwrap();
    assert!(
        short_r
            .findings
            .iter()
            .any(|f| f.detail.contains("ended unexpectedly")),
        "{:?}",
        short_r.findings
    );

    // Park anomalies (`.part`, legacy `.batch`, non-empty `doubt.mark`, and
    // corrupt `.frame`) are all reported without creating or mutating files.
    let park_path = format!("slog/{PARK_DIR}");
    let pdir = disk.dir(&park_path);
    drop(pdir.create("00000000000000000005.part").unwrap());
    drop(pdir.create("00000000000000000006.batch").unwrap());
    {
        let mut mf = pdir.create(DOUBT_MARK).unwrap();
        mf.write_at(0, &encode_doubt_mark(&[5])).unwrap();
        mf.sync().unwrap();
    }
    {
        let mut ff = pdir.create(&batch_file(5)).unwrap();
        ff.write_at(0, &[0xff; 512]).unwrap();
        ff.sync().unwrap();
    }
    let parked_bad =
        verify_segments(&*ReadOnlyDir::wrap(disk.dir("slog")), Some(&good_sb)).unwrap();
    assert!(
        parked_bad
            .findings
            .iter()
            .any(|f| f.file == "park/00000000000000000005.part"),
        "{:?}",
        parked_bad.findings
    );
    assert!(
        parked_bad
            .findings
            .iter()
            .any(|f| f.file == "park/00000000000000000006.batch"),
        "{:?}",
        parked_bad.findings
    );
    assert!(
        parked_bad
            .findings
            .iter()
            .any(|f| f.file == "park/doubt.mark"),
        "{:?}",
        parked_bad.findings
    );
    assert!(
        parked_bad
            .findings
            .iter()
            .any(|f| f.file == format!("park/{}", batch_file(5))),
        "{:?}",
        parked_bad.findings
    );

    // Remove a middle batch via SegmentStore so batches 3 and 4 move into `park/`;
    // `verify_segments` inspects `park/` and flags the missing batch at position 2.
    pdir.remove("00000000000000000005.part").unwrap();
    pdir.remove("00000000000000000006.batch").unwrap();
    pdir.remove(DOUBT_MARK).unwrap();
    pdir.remove(&batch_file(5)).unwrap();
    let (mut store2, _, _) =
        SegmentStore::boot(disk.dir("slog"), disk.dir("smeta"), shape).unwrap();
    assert_eq!(
        store2.run(DiskOp::Remove { first: 2, last: 2 }),
        zr_cluster::DiskDone::Done
    );
    drop(store2);
    let gap = verify_segments(&*ReadOnlyDir::wrap(disk.dir("slog")), Some(&good_sb)).unwrap();
    assert!(
        gap.findings
            .iter()
            .any(|f| f.detail.contains("batch starts at 3, expected 2")),
        "{:?}",
        gap.findings
    );
}

#[test]
fn view_verifier_accepts_d514_superseded_record_and_rejects_bad_copy_or_batch_padding() {
    use zero_rs_store::scan_copied_view;

    let disk = sim(480);
    let unit = disk.dir("view").write_unit() as u64;
    let jname = "view-00000000000000000000.journal";

    let mut store = FileViewStore::open(disk.dir("view"), ViewConfig::default()).unwrap();
    let mut b1 = ViewBatch::new();
    b1.put(b"a".to_vec(), b"1".to_vec());
    store.commit(&b1, Lsn(1)).unwrap();

    // Commit a second batch whose sync fails; crash process, reopen so D514
    // writes a ZRVC copy after it, then close cleanly and crash power.
    disk.fail_next_syncs(1);
    let mut b2 = ViewBatch::new();
    b2.put(b"b".to_vec(), b"2".to_vec());
    assert!(store.commit(&b2, Lsn(2)).is_err());
    drop(store);
    disk.crash_process();

    let reopened = FileViewStore::open(disk.dir("view"), ViewConfig::default()).unwrap();
    let expected_cp = reopened.checkpoint();
    reopened.close().unwrap();
    disk.crash();

    let raw = disk.read_file("view", jname).unwrap();
    let copy_off = (0..raw.len())
        .step_by(unit as usize)
        .find(|&off| raw.get(off..off + 4) == Some(b"ZRVC"))
        .expect("reopen must append a ZRVC copy record") as u64;
    let rec2_off = 2 * unit;
    let rec1_pad_off = unit + 16 + 16 + 8 + 1 + 1;
    assert!(
        copy_off >= rec2_off,
        "copy_off={copy_off}, rec2_off={rec2_off}"
    );
    let named = u64::from_le_bytes(
        raw[copy_off as usize + 16..copy_off as usize + 24]
            .try_into()
            .unwrap(),
    );
    assert!(
        named == unit || named == rec2_off,
        "unexpected named offset {named}"
    );

    // Tear the record named by the ZRVC copy (simulating a block tear where the
    // failed sync's record did not survive intact, while the synced ZRVC copy did).
    let tear_off = named;
    assert!(disk.corrupt("view", jname, tear_off, 0xff));
    assert!(disk.corrupt("view", jname, tear_off + 20, 0xaa));

    let r = verify_view(&*ReadOnlyDir::wrap(disk.dir("view"))).unwrap();
    assert!(
        r.is_clean(),
        "superseded record should be accepted: {:?}",
        r.findings
    );
    assert_eq!(r.superseded_records, 1);
    assert_eq!(r.checkpoint, Some(expected_cp));

    // scan_copied_view(..., true) also accepts the superseded record without error.
    let copied_ok = sim(481);
    let jbytes = disk.read_file("view", jname).unwrap();
    {
        let mut f = copied_ok.dir("view").create(jname).unwrap();
        f.write_at(0, &jbytes).unwrap();
        f.sync().unwrap();
    }
    copied_ok.dir("view").sync().unwrap();
    assert_eq!(
        scan_copied_view(&*copied_ok.dir("view"), true).unwrap().0,
        expected_cp
    );

    // Non-zero padding immediately before the ZRVC copy is also tolerated (D514).
    let pad_before_copy = copy_off - 1;
    assert!(disk.corrupt("view", jname, pad_before_copy, 0x55));
    let r_pad = verify_view(&*ReadOnlyDir::wrap(disk.dir("view"))).unwrap();
    assert!(
        r_pad.is_clean(),
        "non-zero padding before ZRVC copy must be ignored: {:?}",
        r_pad.findings
    );
    assert_eq!(r_pad.superseded_records, 1);

    // Negative case: corrupting the ZRVC copy itself is reported as damage.
    assert!(disk.corrupt("view", jname, copy_off + 24, 0x01));
    let r_bad_copy = verify_view(&*ReadOnlyDir::wrap(disk.dir("view"))).unwrap();
    assert!(
        !r_bad_copy.is_clean(),
        "corrupted ZRVC copy must fail verification"
    );

    // Negative case: non-zero padding before a ZRVR batch record is reported as damage.
    let clean = sim(482);
    let mut s = FileViewStore::open(clean.dir("view"), ViewConfig::default()).unwrap();
    s.commit(&b1, Lsn(1)).unwrap();
    s.commit(&b2, Lsn(2)).unwrap();
    s.close().unwrap();
    assert!(clean.corrupt("view", jname, rec1_pad_off, 0x77));
    let r_bad_pad = verify_view(&*ReadOnlyDir::wrap(clean.dir("view"))).unwrap();
    assert!(
        !r_bad_pad.is_clean(),
        "non-zero padding before ZRVR batch must fail verification"
    );
}
