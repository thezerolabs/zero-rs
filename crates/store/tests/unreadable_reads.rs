//! Tests for persistent read-error resilience across `BatchStore`,
//! `SegmentStore`, their readers, and offline verifiers.

#![forbid(unsafe_code)]

use bytes::Bytes;
use zero_rs_store::batches::{
    BATCH_AT, BatchReader, BatchStore, DOUBT_MARK, batch_file, verify_batches,
};
use zero_rs_store::segments::{PARK_DIR, SegmentStore, Shape, segment_file, verify_segments};
use zr_cluster::{DiskDone, DiskOp};
use zr_core::{LogError, LogReader, Lsn, Records, SnapshotStore};
use zr_io::{Faults, ReadOnlyDir, SimClock, SimDisk};
use zr_wal::batch::encode_batch;
use zr_wal::segments::{ItemKind, Layout, ReplicaSegment, scan_segment_lossy};
use zr_wal::{LogSecret, SuperblockState};

const LOG: &str = "log";
const META: &str = "meta";
const SNAP: &str = "snap";
const CLUSTER: u64 = 33;
const SECRET: LogSecret = LogSecret::new(0x5ec2_e733_0033_0099);
const SECTOR: usize = 512;

fn sim(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        flush_latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn batch_bytes(first: u64, parent: u64, payload: &[u8]) -> (Bytes, u64) {
    let mut records = Records::new();
    records.push(payload);
    let mut out = Vec::new();
    let hash = encode_batch(&mut out, Lsn(first), 1, parent, &records);
    (Bytes::from(out), hash)
}

fn seg_shape(disk: &SimDisk, segment_units: u32) -> Shape {
    let unit = Shape::unit_for(disk.dir(LOG).write_unit());
    Shape::new(unit, segment_units, SECRET, CLUSTER).unwrap()
}

#[test]
fn batch_store_handles_unreadable_sectors_across_boot_read_replace_and_verify() {
    let disk = sim(1);
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), CLUSTER, 0).unwrap();
    let (mut store, _, _) = BatchStore::boot(disk.dir(LOG), disk.dir(META)).unwrap();
    let (f1, h1) = batch_bytes(1, 0, &vec![0x11; 1024]);
    let (f2, h2) = batch_bytes(2, h1, &vec![0x22; 1024]);
    let (f3, _h3) = batch_bytes(3, h2, &vec![0x33; 1024]);
    for (first, frame) in [(1, f1.clone()), (2, f2.clone()), (3, f3.clone())] {
        assert_eq!(store.run(DiskOp::Append { first, frame }), DiskDone::Done);
    }
    drop(store);

    // Inject persistent unreadable body sector in batch 1, unreadable sector 0 in
    // batch 2, and unreadable header+body in batch 3 (last batch).
    let n1 = batch_file(1);
    let n2 = batch_file(2);
    let n3 = batch_file(3);
    assert!(disk.fail_reads_persistently(LOG, &n1, BATCH_AT + 512..BATCH_AT + 1024));
    assert!(disk.fail_reads_persistently(LOG, &n2, 0..SECTOR as u64));
    assert!(disk.fail_reads_persistently(LOG, &n3, 0..BATCH_AT + 512));

    // Offline verify reports findings for all three and does not abort.
    let report = verify_batches(&*ReadOnlyDir::wrap(disk.dir(LOG)), None).unwrap();
    assert!(!report.is_clean());
    for name in [&n1, &n2, &n3] {
        assert!(
            report.findings.iter().any(|f| f.file == *name),
            "missing finding for {name}: {:?}",
            report.findings
        );
    }

    // Boot succeeds: batch 1 and 2 recover headers despite unreadable ranges,
    // all three are reported faulty, and last batch copy uses `&[]` without failing.
    let (mut store, boot, stats) = BatchStore::boot(disk.dir(LOG), disk.dir(META)).unwrap();
    assert_eq!(stats.faulty, 3);
    assert_eq!(boot.batches.len(), 3);
    assert_eq!(boot.batches[0].first, 1);
    assert!(boot.batches[0].header.is_some());
    assert!(!boot.batches[0].intact);
    assert_eq!(boot.batches[1].first, 2);
    assert!(boot.batches[1].header.is_some());
    assert!(!boot.batches[1].intact);
    assert_eq!(boot.batches[2].first, 3);
    assert!(!boot.batches[2].intact);

    // Running DiskOp::Read returns empty bytes instead of DiskDone::Failed.
    assert_eq!(
        store.run(DiskOp::Read { first: 1 }),
        DiskDone::Read(Some(Bytes::new()))
    );
    assert!(!store.stopped());

    // BatchReader maps persistent read errors to LogError::Corrupt.
    let mut reader = BatchReader::new(disk.dir(LOG));
    let err = reader.read(Lsn(1), 4, &mut |_, _| Ok(())).unwrap_err();
    assert!(
        matches!(err, LogError::Corrupt { lsn, .. } if lsn == Lsn(1)),
        "expected Corrupt at Lsn(1), got {err:?}"
    );

    // Replace heals the unreadable batch files.
    assert_eq!(
        store.run(DiskOp::Replace {
            first: 1,
            frame: f1.clone()
        }),
        DiskDone::Done
    );
    assert_eq!(
        store.run(DiskOp::Replace {
            first: 2,
            frame: f2.clone()
        }),
        DiskDone::Done
    );
    assert_eq!(
        store.run(DiskOp::Replace {
            first: 3,
            frame: f3.clone()
        }),
        DiskDone::Done
    );
    assert_eq!(
        store.run(DiskOp::Read { first: 1 }),
        DiskDone::Read(Some(f1))
    );
    assert!(disk.unreadable_ranges(LOG, &n1).is_empty());
    let clean = verify_batches(&*ReadOnlyDir::wrap(disk.dir(LOG)), None).unwrap();
    assert!(clean.is_clean(), "{:?}", clean.findings);

    // Unreadable doubt mark fails verify_batches with a finding (not Err).
    let mut dm = if disk.dir(LOG).exists(DOUBT_MARK).unwrap() {
        disk.dir(LOG).open(DOUBT_MARK).unwrap()
    } else {
        disk.dir(LOG).create(DOUBT_MARK).unwrap()
    };
    dm.write_at(0, &[1u8; 1024]).unwrap();
    dm.sync().unwrap();
    drop(dm);
    disk.dir(LOG).sync().unwrap();
    assert!(disk.fail_reads_persistently(LOG, DOUBT_MARK, 0..512));
    let dm_report = verify_batches(&*ReadOnlyDir::wrap(disk.dir(LOG)), None).unwrap();
    assert!(
        dm_report.findings.iter().any(|f| f.file == DOUBT_MARK),
        "{:?}",
        dm_report.findings
    );
}

#[test]
fn batch_store_snap_read_returns_empty_chunk_on_persistent_read_error() {
    let disk = sim(2);
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), CLUSTER, 0).unwrap();
    let mut snaps = zero_rs_store::FileSnapshotStore::open(disk.dir(SNAP), 2).unwrap();
    snaps.save(Lsn(5), &vec![0xab; 2048]).unwrap();
    let snap_name = zero_rs_store::FileSnapshotStore::file_name(Lsn(5));
    let (mut store, _, _) = BatchStore::boot(disk.dir(LOG), disk.dir(META)).unwrap();
    store.keep_snapshots(disk.dir(SNAP)).unwrap();

    assert!(disk.fail_reads_persistently(SNAP, &snap_name, 0..512));
    assert_eq!(
        store.run(DiskOp::SnapRead {
            lsn: 5,
            offset: 0,
            len: 1024,
        }),
        DiskDone::Chunk {
            total: 0,
            bytes: Bytes::new(),
        }
    );
    assert!(!store.stopped());
}

#[test]
fn scan_segment_lossy_handles_unreadable_header_boundary_and_body_units() {
    let layout = Layout::new(4096, SECRET).unwrap();
    let unit = layout.unit() as u64;
    let seg_units = 16u32;
    let len = u64::from(seg_units) * unit;
    let mut bytes = vec![0u8; len as usize];
    let mut hbuf = Vec::new();
    ReplicaSegment {
        seq: 1,
        first: Lsn(1),
        size: len,
        cluster_id: CLUSTER,
        prev_chain_hash: 0,
    }
    .encode(layout, &mut hbuf);
    bytes[..hbuf.len()].copy_from_slice(&hbuf);

    // Multi-unit frame at unit 1 spanning 2 units.
    let (f1, _h1) = batch_bytes(1, 0, &vec![0x42; 4500]);
    let mut encoded = Vec::new();
    zr_wal::segments::encode_replica_frame(&mut encoded, layout, &f1).unwrap();
    assert_eq!(encoded.len(), 2 * layout.unit());
    bytes[layout.unit()..layout.unit() + encoded.len()].copy_from_slice(&encoded);

    // Fail unit 0 (header) and unit 2 (second unit of frame body).
    let scanned = scan_segment_lossy(layout, seg_units, 1, len, 0, |at, dst| {
        if at == 0 || at == 2 * unit {
            return Err("bad sector");
        }
        let from = at as usize;
        dst.copy_from_slice(&bytes[from..from + dst.len()]);
        Ok(())
    });
    assert!(scanned.header.is_none());
    assert!(!scanned.blank);
    assert!(matches!(
        scanned.items.first().map(|i| &i.kind),
        Some(ItemKind::Frame { whole: false, .. })
    ));

    // Fail unit 1 (frame start) -> classified as ItemKind::Other.
    let scanned_start = scan_segment_lossy(layout, seg_units, 1, len, 0, |at, dst| {
        if at == unit {
            return Err("bad sector");
        }
        let from = at as usize;
        dst.copy_from_slice(&bytes[from..from + dst.len()]);
        Ok(())
    });
    assert!(scanned_start.header.is_some());
    assert!(matches!(
        scanned_start.items.first().map(|i| &i.kind),
        Some(ItemKind::Other)
    ));
}

#[test]
fn segment_store_handles_unreadable_rpool_segment_and_park_files() {
    let disk = sim(3);
    let shape = seg_shape(&disk, 16);
    SegmentStore::format(&*disk.dir(LOG), disk.dir(META), CLUSTER, 0).unwrap();
    let (mut store, _, _) = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape).unwrap();

    let (f1, h1) = batch_bytes(1, 0, &vec![0x51; 1024]);
    let (f2, h2) = batch_bytes(2, h1, &vec![0x52; 1024]);
    assert_eq!(
        store.run(DiskOp::Append {
            first: 1,
            frame: f1.clone()
        }),
        DiskDone::Done
    );
    assert_eq!(
        store.run(DiskOp::Append {
            first: 2,
            frame: f2.clone()
        }),
        DiskDone::Done
    );
    // Commit superblock through 2.
    let sb = SuperblockState {
        cluster_id: CLUSTER,
        view: 1,
        voted_view: 1,
        commit_lsn: Lsn(2),
        commit_chain_hash: h2,
        ..SuperblockState::default()
    };
    assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
    drop(store);

    // Add an unreadable `.rpool` file; boot drops it instead of failing.
    let mut rpool = disk.dir(LOG).create("00000000000000000099.rpool").unwrap();
    rpool.set_len(shape.segment_bytes()).unwrap();
    rpool.write_at(0, &[0u8; 512]).unwrap();
    rpool.sync().unwrap();
    drop(rpool);
    disk.dir(LOG).sync().unwrap();
    assert!(disk.fail_reads_persistently(LOG, "00000000000000000099.rpool", 0..512));

    let seg_name = segment_file(1);
    let unit = shape.unit() as u64;
    // Mark batch 1's unit unreadable (unit 2: unit 0 is header, unit 1 is mark).
    assert!(disk.fail_reads_persistently(LOG, &seg_name, 2 * unit..2 * unit + 512));

    // Offline verify reports the unreadable segment unit and does not abort.
    let report = verify_segments(&*ReadOnlyDir::wrap(disk.dir(LOG)), Some(&sb)).unwrap();
    assert!(!report.is_clean());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.file == seg_name && f.detail.contains("failed to read")),
        "{:?}",
        report.findings
    );

    // Boot succeeds even with unreadable `.rpool` and unreadable batch unit in segment 1.
    let (mut store, boot, stats) =
        SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape).unwrap();
    assert!(!disk.dir(LOG).exists("00000000000000000099.rpool").unwrap());
    assert!(stats.faulty >= 1);
    assert!(boot.batches.iter().any(|b| b.first == 1 && !b.intact));
    assert!(boot.batches.iter().any(|b| b.first == 2 && b.intact));

    // Running read returns empty bytes instead of DiskDone::Failed.
    assert_eq!(
        store.run(DiskOp::Read { first: 1 }),
        DiskDone::Read(Some(Bytes::new()))
    );
    assert!(!store.stopped());

    // SegmentReader maps unreadable batch to LogError::Corrupt.
    let mut reader = store.reader();
    let err = reader.read(Lsn(1), 4, &mut |_, _| Ok(())).unwrap_err();
    assert!(
        matches!(err, LogError::Corrupt { lsn, .. } if lsn == Lsn(1)),
        "expected Corrupt at Lsn(1), got {err:?}"
    );
    drop(reader);

    // Unreadable SnapRead returns empty chunk instead of failing.
    let mut snaps = zero_rs_store::FileSnapshotStore::open(disk.dir(SNAP), 2).unwrap();
    snaps.save(Lsn(2), &vec![0xcd; 2048]).unwrap();
    let snap_name = zero_rs_store::FileSnapshotStore::file_name(Lsn(2));
    store.keep_snapshots(disk.dir(SNAP)).unwrap();
    assert!(disk.fail_reads_persistently(SNAP, &snap_name, 0..512));
    assert_eq!(
        store.run(DiskOp::SnapRead {
            lsn: 2,
            offset: 0,
            len: 512,
        }),
        DiskDone::Chunk {
            total: 0,
            bytes: Bytes::new(),
        }
    );
    assert!(!store.stopped());

    // Unreadable park file above the segment end is flagged by verify_segments,
    // tolerated on boot, yields empty bytes on DiskOp::Read, and yields
    // LogError::Corrupt on SegmentReader.
    let (f3, _h3) = batch_bytes(3, h2, &vec![0x53; 1024]);
    let park_path = format!("{LOG}/{PARK_DIR}");
    let pfile = batch_file(3);
    let mut pf = disk.dir(&park_path).create(&pfile).unwrap();
    let mut sector = [0u8; SECTOR];
    sector[..48].copy_from_slice(&f3[..48]);
    pf.write_at(0, &sector).unwrap();
    pf.write_at(BATCH_AT, &f3).unwrap();
    pf.sync().unwrap();
    drop(pf);
    disk.dir(&park_path).sync().unwrap();
    assert!(disk.fail_reads_persistently(&park_path, &pfile, BATCH_AT..BATCH_AT + 512));

    let park_report = verify_segments(&*ReadOnlyDir::wrap(disk.dir(LOG)), Some(&sb)).unwrap();
    assert!(
        park_report
            .findings
            .iter()
            .any(|f| f.file == format!("{PARK_DIR}/{pfile}")),
        "{:?}",
        park_report.findings
    );

    let (mut store, boot, _) = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape).unwrap();
    assert!(
        boot.batches.iter().any(|b| b.first == 3 && !b.intact),
        "expected parked batch 3 reported faulty: {:?}",
        boot.batches
    );
    assert_eq!(
        store.run(DiskOp::Read { first: 3 }),
        DiskDone::Read(Some(Bytes::new()))
    );
    let mut reader = store.reader();
    let err = reader.read(Lsn(3), 4, &mut |_, _| Ok(())).unwrap_err();
    assert!(
        matches!(err, LogError::Corrupt { lsn, .. } if lsn == Lsn(3)),
        "expected Corrupt at Lsn(3), got {err:?}"
    );
}
