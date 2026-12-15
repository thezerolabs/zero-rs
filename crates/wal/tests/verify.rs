//! Read-only verification of WAL logs and two-file format-4 superblocks,
//! operator cleanup of blank prepared segments left above a gap, and marking
//! restored superblocks as recovering.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use zero_rs_wal::{
    CopyStatus, LogSecret, SUPERBLOCK_MARK_NAME, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, StoreKind,
    Superblock, SuperblockState, Wal, WalConfig, drop_prepared_above_gap, list_headed_segments,
    mark_superblock_recovering, scan_copied_segment, verify_superblock, verify_wal,
};
use zr_base::crc32c;
use zr_core::{Log, LogReader, Lsn, Records};
use zr_io::{ReadOnlyDir, SimClock, SimDisk};

const SEG: u64 = 4096;
const SECRET: u64 = 0x4242_1337_cafe_f00d;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn append(wal: &mut Wal, clock: &SimClock, payload: &[u8]) -> Lsn {
    let mut records = Records::new();
    records.push(payload);
    wal.begin_append(&records).unwrap();
    loop {
        if let Some(res) = wal.poll_append() {
            return res.unwrap();
        }
        clock.advance(25_000);
    }
}

fn snapshot_dir(disk: &SimDisk, dir: &str) -> BTreeMap<String, Vec<u8>> {
    disk.dir(dir)
        .list()
        .unwrap()
        .into_iter()
        .map(|name| {
            let data = disk.read_file(dir, &name).unwrap();
            (name, data)
        })
        .collect()
}

fn make_multi_segment_wal(disk: &SimDisk, clock: &SimClock, dir: &str, count: usize) {
    let mut wal = Wal::open_with_secret(
        disk.dir(dir),
        WalConfig {
            segment_size: SEG,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
    .unwrap();
    let payload = vec![0xab; 900];
    for _ in 0..count {
        append(&mut wal, clock, &payload);
    }
    wal.close().unwrap();
}

#[test]
fn clean_wal_verifies_without_writes() {
    let (disk, clock) = sim(1);
    make_multi_segment_wal(&disk, &clock, "wal", 10);
    let before = snapshot_dir(&disk, "wal");
    let stats_before = disk.stats_in("wal");

    let ro = ReadOnlyDir::wrap(disk.dir("wal"));
    let report = verify_wal(&*ro).unwrap();
    assert!(
        report.is_clean(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(report.segments_checked >= 2);
    assert_eq!(report.batches_checked, 10);
    assert_eq!(report.records_checked, 10);
    assert_eq!(report.first_lsn, Some(Lsn(1)));
    assert_eq!(report.last_lsn, Some(Lsn(10)));
    assert_eq!(report.formats, vec![5]);
    assert!(report.closed);

    assert_eq!(snapshot_dir(&disk, "wal"), before);
    let stats_after = disk.stats_in("wal");
    assert_eq!(stats_after.writes, stats_before.writes);
    assert_eq!(stats_after.syncs, stats_before.syncs);
}

#[test]
fn clean_empty_wal_verifies() {
    let (disk, _) = sim(2);
    let mut wal = Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: SEG,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
    .unwrap();
    wal.close().unwrap();

    let ro = ReadOnlyDir::wrap(disk.dir("wal"));
    let report = verify_wal(&*ro).unwrap();
    assert!(report.is_clean(), "{:?}", report.findings);
    assert_eq!(report.batches_checked, 0);
    assert_eq!(report.last_lsn, None);
    assert!(report.closed);
}

#[test]
fn detects_wal_segment_header_and_batch_and_closed_and_tail_damage() {
    // Corrupted segment header in segment 1.
    let (disk, clock) = sim(10);
    make_multi_segment_wal(&disk, &clock, "wal", 10);
    assert!(disk.corrupt("wal", "0000000001.seg", 10, 0x01));
    let r = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(!r.is_clean());
    assert!(r.findings.iter().any(|f| f.file == "0000000001.seg"));

    // Corrupted batch body in segment 1.
    let (disk, clock) = sim(11);
    make_multi_segment_wal(&disk, &clock, "wal", 10);
    assert!(disk.corrupt("wal", "0000000001.seg", 64 + 48 + 16, 0x80));
    let r = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(!r.is_clean());
    assert!(
        r.findings
            .iter()
            .any(|f| f.file == "0000000001.seg" && f.detail.contains("checksum")),
        "{:?}",
        r.findings
    );

    // Non-zero byte in batch padding of a unit-aligned batch.
    let (disk, clock) = sim(12);
    make_multi_segment_wal(&disk, &clock, "wal", 2);
    assert!(disk.corrupt("wal", "0000000001.seg", SEG - 1, 0x04));
    let r = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(!r.is_clean());
    assert!(
        r.findings
            .iter()
            .any(|f| f.file == "0000000001.seg" && f.detail.contains("padding is not zero")),
        "{:?}",
        r.findings
    );

    // Non-zero byte in trailing zero region after the last batch.
    let (disk, clock) = sim(120);
    let mut wal = Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: SEG * 2,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
    .unwrap();
    append(&mut wal, &clock, b"short");
    wal.close().unwrap();
    assert!(disk.corrupt("wal", "0000000001.seg", SEG * 2 - 1, 0x04));
    let r = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(!r.is_clean());
    assert!(
        r.findings
            .iter()
            .any(|f| f.file == "0000000001.seg" && f.detail.contains("non-zero trailing")),
        "{:?}",
        r.findings
    );

    // Corrupted close record.
    let (disk, clock) = sim(13);
    make_multi_segment_wal(&disk, &clock, "wal", 3);
    assert!(disk.corrupt("wal", "closed", 24, 0x01));
    let r = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(!r.is_clean());
    assert!(r.findings.iter().any(|f| f.file == "closed"));

    // Missing middle segment.
    let (disk, clock) = sim(14);
    make_multi_segment_wal(&disk, &clock, "wal", 14);
    let d = disk.dir("wal");
    d.remove("0000000002.seg").unwrap();
    d.sync().unwrap();
    let r = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(!r.is_clean());
    assert!(
        r.findings
            .iter()
            .any(|f| f.detail.contains("segment 2 is missing")),
        "{:?}",
        r.findings
    );
}

fn old_format1_segment(seq: u64, first: u64) -> Vec<u8> {
    let mut b = vec![0u8; SEG as usize];
    b[0..8].copy_from_slice(b"ZRWAL\0\0\x01");
    b[8..16].copy_from_slice(&seq.to_le_bytes());
    b[16..24].copy_from_slice(&first.to_le_bytes());
    b[24..32].copy_from_slice(&SEG.to_le_bytes());
    let crc = crc32c(&b[..60]);
    b[60..64].copy_from_slice(&crc.to_le_bytes());
    b
}

fn old_format1_batch(lsn: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = (payload.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(payload);
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"ZRB1");
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[8..16].copy_from_slice(&lsn.to_le_bytes());
    b[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    b[20..24].copy_from_slice(&crc32c(&body).to_le_bytes());
    let crc = crc32c(&b[..28]);
    b[28..32].copy_from_slice(&crc.to_le_bytes());
    b.extend_from_slice(&body);
    b
}

#[test]
fn detects_and_drops_prepared_segment_above_gap_safely() {
    let (disk, _) = sim(20);
    let dir = disk.dir("wal");
    let per_seg = 4u64;
    let rec_len = ((SEG as usize - 64) / per_seg as usize) - 32 - 4;
    let mut expected = Vec::new();
    for seq in 1..=2 {
        let first = expected.len() as u64 + 1;
        let mut seg = old_format1_segment(seq, first);
        let mut at = 64;
        for lsn in first..first + per_seg {
            let payload = vec![lsn as u8; rec_len];
            let batch = old_format1_batch(lsn, &payload);
            seg[at..at + batch.len()].copy_from_slice(&batch);
            at += batch.len();
            expected.push(payload);
        }
        let mut f = dir.create(&format!("{seq:010}.seg")).unwrap();
        f.write_at(0, &seg).unwrap();
        f.sync().unwrap();
    }
    // Segment 3 absent; segments 4 and 5 blank prepared.
    for seq in [4u64, 5u64] {
        let mut f = dir.create(&format!("{seq:010}.seg")).unwrap();
        f.set_len(SEG).unwrap();
        f.sync().unwrap();
    }
    dir.sync().unwrap();

    // Non-zero byte in segment 4 makes drop_prepared_above_gap refuse without deleting anything.
    assert!(disk.corrupt("wal", "0000000004.seg", 128, 0x01));
    let snap_dirty = snapshot_dir(&disk, "wal");
    assert!(drop_prepared_above_gap(&*dir).is_err());
    assert_eq!(snapshot_dir(&disk, "wal"), snap_dirty);
    // Restore segment 4 to all zeros.
    assert!(disk.corrupt("wal", "0000000004.seg", 128, 0x01));

    let ro = ReadOnlyDir::wrap(dir.clone());
    let report = verify_wal(&*ro).unwrap();
    assert!(!report.is_clean());
    assert_eq!(report.missing_below_prepared, Some(3));
    assert_eq!(report.prepared_above_gap, vec![4, 5]);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detail.contains("segment 3 is missing below segment 4"))
    );

    // Removes highest sequence first (5, then 4).
    let removed = drop_prepared_above_gap(&*dir).unwrap();
    assert_eq!(removed, vec![5, 4]);

    let clean = verify_wal(&*ReadOnlyDir::wrap(dir.clone())).unwrap();
    assert!(clean.is_clean(), "{:?}", clean.findings);
    assert_eq!(clean.formats, vec![1]);

    // Refuses once already clean.
    assert!(drop_prepared_above_gap(&*dir).is_err());

    // WAL opens cleanly with every record intact.
    let wal = Wal::open_with_secret(
        dir,
        WalConfig {
            segment_size: SEG,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
    .unwrap();
    let mut reader: Box<dyn LogReader> = wal.reader().unwrap();
    let mut got = Vec::new();
    let mut at = wal.first();
    while at <= wal.last() {
        at = reader
            .read(at, 4, &mut |_, payload| {
                got.push(payload.to_vec());
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(got, expected);
}

#[test]
fn superblock_verify_distinguishes_single_vs_both_and_marks_recovering() {
    let (disk, _) = sim(30);
    let dir = disk.dir("meta");
    let state = SuperblockState {
        cluster_id: 99,
        partition: 2,
        view: 5,
        voted_view: 6,
        commit_lsn: Lsn(42),
        commit_chain_hash: 0xdead_beef,
        base: Lsn(20),
        base_chain_hash: 0x1234_5678,
        recovering: false,
        exposed: false,
        q_rec: 0,
        incarnation: 0,
        incarnation_at: 0,
        read_only_fence: Default::default(),
    };
    let mut sb = Superblock::format(dir.clone(), &state, StoreKind::BatchFiles).unwrap();
    let area = b"group-membership-payload";
    sb.begin_write(&state, Some(area)).unwrap();
    while sb.write_step().unwrap().is_none() {}
    drop(sb);

    // Clean pair.
    let r = verify_superblock(&*ReadOnlyDir::wrap(dir.clone())).unwrap();
    assert!(r.is_clean(), "{:?}", r.findings);
    assert!(matches!(r.copies[0], CopyStatus::Whole { .. }));
    assert!(matches!(r.copies[1], CopyStatus::Whole { .. }));

    // Single copy damaged (`superblock.1`).
    assert!(disk.corrupt("meta", SUPERBLOCK_TWIN_NAME, 16, 0x01));
    let r1 = verify_superblock(&*ReadOnlyDir::wrap(dir.clone())).unwrap();
    assert!(!r1.is_clean());
    assert!(r1.active.is_some());
    assert!(
        r1.findings
            .iter()
            .any(|f| f.file == SUPERBLOCK_TWIN_NAME && f.detail.contains("single superblock copy")),
        "{:?}",
        r1.findings
    );

    // Both copies damaged.
    assert!(disk.corrupt("meta", SUPERBLOCK_NAME, 16, 0x01));
    let r2 = verify_superblock(&*ReadOnlyDir::wrap(dir.clone())).unwrap();
    assert!(!r2.is_clean());
    assert!(r2.active.is_none());
    assert!(
        r2.findings
            .iter()
            .any(|f| f.detail.contains("both copies of the superblock")),
        "{:?}",
        r2.findings
    );

    // Restore copy 0 and add unsynced mark; verify flags both single damage and mark.
    assert!(disk.corrupt("meta", SUPERBLOCK_NAME, 16, 0x01));
    let _ = dir.create(SUPERBLOCK_MARK_NAME).unwrap();
    let r3 = verify_superblock(&*ReadOnlyDir::wrap(dir.clone())).unwrap();
    assert!(r3.mark_present);
    assert!(r3.findings.iter().any(|f| f.file == SUPERBLOCK_MARK_NAME));
    assert!(r3.findings.iter().any(|f| f.file == SUPERBLOCK_TWIN_NAME));

    // Mark recovering reseals BOTH copies cleanly while preserving cluster/partition/area.
    let marked = mark_superblock_recovering(dir.clone(), Some((Lsn(25), 0xaaaa_bbbb))).unwrap();
    assert!(marked.recovering);
    assert_eq!(marked.cluster_id, 99);
    assert_eq!(marked.partition, 2);
    assert_eq!(marked.view, 0);
    assert_eq!(marked.voted_view, 0);
    assert_eq!(marked.base, Lsn(25));
    assert_eq!(marked.base_chain_hash, 0xaaaa_bbbb);
    assert_eq!(marked.commit_lsn, Lsn(25));
    assert_eq!(marked.commit_chain_hash, 0xaaaa_bbbb);

    let r4 = verify_superblock(&*ReadOnlyDir::wrap(dir.clone())).unwrap();
    assert!(r4.is_clean(), "{:?}", r4.findings);
    let reopened = Superblock::open_with_area(dir).unwrap();
    assert!(reopened.state().recovering);
    assert_eq!(reopened.area(), area);
    assert_eq!(reopened.store(), StoreKind::BatchFiles);
}

#[test]
fn reused_format5_segments_and_pooled_spare_verify_scan_and_catch_damage() {
    let seg_size = 8192u64;
    let (disk, clock) = sim(41);
    disk.set_write_unit(512);
    let mut wal = Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: seg_size,
            reuse_segments: 6,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
    .unwrap();

    // Fill several segments with non-zero bytes, then release them together so
    // the reuse pool fills with full format-5 segments carrying non-zero data.
    let big = vec![0x5du8; 2500];
    let release_to = (0..20u8)
        .map(|round| {
            let mut p = big.clone();
            p[0] = round;
            append(&mut wal, &clock, &p)
        })
        .last()
        .unwrap();
    wal.release_before(release_to).unwrap();
    // Keep earlier headed segments alive (so the log's secret stays
    // discoverable when testing a headless reused segment below) while rolling
    // onto a recycled kind-1 segment holding 1 batch of ~1200 B (>4 KiB of
    // earlier-life bytes left past its tail) and an unwritten pooled spare at
    // `last_seq + 1`.
    let mut prev_active = String::new();
    let mut kind1_active = false;
    for extra in 0..32u8 {
        let _ = append(&mut wal, &clock, &[0x91u8.wrapping_add(extra); 1200]);
        clock.advance(50_000);
        let segs: Vec<String> = {
            let mut v: Vec<String> = disk
                .dir("wal")
                .list()
                .unwrap()
                .into_iter()
                .filter(|n| n.ends_with(".seg"))
                .collect();
            v.sort();
            v
        };
        if segs.len() >= 3 {
            let active_name = &segs[segs.len() - 2];
            let just_rolled = !prev_active.is_empty() && active_name != &prev_active;
            prev_active = active_name.clone();
            if !just_rolled {
                continue;
            }
            let active_bytes = disk.read_file("wal", active_name).unwrap();
            let spare_bytes = disk.read_file("wal", &segs[segs.len() - 1]).unwrap();
            let first_seq: u64 = segs[0].strip_suffix(".seg").unwrap().parse().unwrap();
            let spare_hdr_seq = u64::from_le_bytes(spare_bytes[8..16].try_into().unwrap());
            if active_bytes[..8] == *b"ZRWAL\0\0\x05"
                && active_bytes[56] == 1
                && active_bytes[4096..].iter().any(|&b| b != 0)
                && spare_bytes[..8] == *b"ZRWAL\0\0\x05"
                && spare_hdr_seq < first_seq
            {
                kind1_active = true;
                break;
            }
        }
    }
    assert!(
        kind1_active,
        "expected an active reused kind-1 segment followed by an unwritten pooled spare"
    );
    // Append one tiny batch into the active kind-1 segment so it has multiple
    // batches with earlier-life trailing bytes still past its tail.
    let _ = append(&mut wal, &clock, b"small-tail-batch");
    clock.advance(50_000);
    wal.close().unwrap();

    let ro = ReadOnlyDir::wrap(disk.dir("wal"));
    let report = verify_wal(&*ro).unwrap();
    assert!(
        report.is_clean(),
        "expected clean reused WAL with pooled spare, got: {:?}",
        report.findings
    );
    assert!(report.closed);
    assert_eq!(report.formats, vec![5]);
    assert_eq!(report.prepared_segments, 1);

    let last_seq = report.last_seq.unwrap();
    let last_name = format!("{last_seq:010}.seg");
    let spare_name = format!("{:010}.seg", last_seq + 1);
    let last_bytes = disk.read_file("wal", &last_name).unwrap();
    assert_eq!(last_bytes[56], 1, "active segment must be kind 1");
    assert!(
        last_bytes[report.last_offset as usize..]
            .iter()
            .any(|&b| b != 0),
        "active reused segment should contain non-zero earlier-life trailing bytes"
    );

    // `list_headed_segments` skips the unwritten pooled spare in both modes.
    let headed_off = list_headed_segments(&*ro, false).unwrap();
    let headed_live = list_headed_segments(&*ro, true).unwrap();
    assert_eq!(headed_off, headed_live);
    assert!(headed_off.iter().all(|(_, n)| n != &spare_name));
    assert_eq!(headed_off.last().unwrap().0.seq, last_seq);

    // `scan_copied_segment` accepts the kind-1 segment with earlier-life tail
    // in both offline (`trim_tail = false`) and live (`trim_tail = true`) modes
    // without zeroing the legitimate inherited tail.
    let mut copy_file = disk.dir("copy").create(&last_name).unwrap();
    copy_file.write_at(0, &last_bytes).unwrap();
    let scanned_off = scan_copied_segment(&mut *copy_file, last_seq, None, None, false).unwrap();
    assert!(!scanned_off.trimmed);
    assert_eq!(scanned_off.end_offset, report.last_offset);
    let scanned_live = scan_copied_segment(&mut *copy_file, last_seq, None, None, true).unwrap();
    assert!(!scanned_live.trimmed);
    assert_eq!(scanned_live.end_offset, report.last_offset);

    let clean_snap = snapshot_dir(&disk, "wal");

    // 1. Corrupting batch body inside a kind-1 segment is caught.
    assert!(disk.corrupt("wal", &last_name, 64 + 48 + 10, 0x20));
    let bad_body = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(
        bad_body
            .findings
            .iter()
            .any(|f| f.file == last_name && f.detail.contains("checksum")),
        "{:?}",
        bad_body.findings
    );
    let mut bad_copy = disk.dir("copy").open(&last_name).unwrap();
    bad_copy
        .write_at(0, &disk.read_file("wal", &last_name).unwrap())
        .unwrap();
    assert!(scan_copied_segment(&mut *bad_copy, last_seq, None, None, false).is_err());
    assert!(disk.corrupt("wal", &last_name, 64 + 48 + 10, 0x20));

    // 2. Corrupting the trailing 4-byte keyed magic (class 3a) is caught.
    assert!(disk.corrupt("wal", &last_name, 64 + 44, 0x01));
    let bad_magic = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(
        bad_magic
            .findings
            .iter()
            .any(|f| f.file == last_name && f.detail.contains("not a batch header")),
        "{:?}",
        bad_magic.findings
    );
    assert!(disk.corrupt("wal", &last_name, 64 + 44, 0x01));

    // 3. Corrupting the first batch header's seal & magic creates a hole before
    // the second batch in the same kind-1 segment and is caught via batch_after.
    assert!(disk.corrupt("wal", &last_name, 64, 0xff));
    assert!(disk.corrupt("wal", &last_name, 64 + 44, 0xff));
    let hole = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(
        hole.findings
            .iter()
            .any(|f| f.file == last_name && f.detail.contains("a batch is missing")),
        "{:?}",
        hole.findings
    );
    assert!(disk.corrupt("wal", &last_name, 64, 0xff));
    assert!(disk.corrupt("wal", &last_name, 64 + 44, 0xff));

    // 4. Zeroing the header of a kind-1 segment that holds batches is reported
    // as a lost header (using `Seal::reused`).
    {
        let mut f = disk.dir("wal").open(&last_name).unwrap();
        f.write_at(0, &[0u8; 64]).unwrap();
        f.sync().unwrap();
    }
    let headless = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(
        headless
            .findings
            .iter()
            .any(|f| f.file == last_name && f.detail.contains("lost its header")),
        "{:?}",
        headless.findings
    );
    {
        let mut f = disk.dir("wal").open(&last_name).unwrap();
        f.write_at(0, &clean_snap[&last_name]).unwrap();
        f.sync().unwrap();
    }

    // 5. A pooled spare carrying a different log secret is rejected.
    {
        let mut wrong = clean_snap[&spare_name].clone();
        wrong[48] ^= 0x01;
        let crc = crc32c(&wrong[..60]);
        wrong[60..64].copy_from_slice(&crc.to_le_bytes());
        let mut f = disk.dir("wal").open(&spare_name).unwrap();
        f.write_at(0, &wrong).unwrap();
        f.sync().unwrap();
    }
    let bad_spare = verify_wal(&*ReadOnlyDir::wrap(disk.dir("wal"))).unwrap();
    assert!(
        bad_spare
            .findings
            .iter()
            .any(|f| f.file == spare_name && f.detail.contains("carries the header of segment")),
        "{:?}",
        bad_spare.findings
    );
    assert!(list_headed_segments(&*ReadOnlyDir::wrap(disk.dir("wal")), false).is_err());

    // 6. `drop_prepared_above_gap` works cleanly on a log with kind-1 reused
    // segments and never deletes a non-zero pooled spare placed above a gap.
    let wdir = disk.dir("wal");
    wdir.remove("closed").unwrap();
    wdir.remove(&spare_name).unwrap();
    let gap_spare = format!("{:010}.seg", last_seq + 2);
    {
        let mut f = wdir.create(&gap_spare).unwrap();
        f.write_at(0, &clean_snap[&spare_name]).unwrap();
        f.sync().unwrap();
    }
    assert!(drop_prepared_above_gap(&*wdir).is_err());
    assert!(wdir.exists(&gap_spare).unwrap());
    // Replace with an all-zero prepared segment above the gap -> dropped cleanly.
    {
        let mut f = wdir.open(&gap_spare).unwrap();
        f.write_at(0, &vec![0u8; seg_size as usize]).unwrap();
        f.sync().unwrap();
    }
    let dropped = drop_prepared_above_gap(&*wdir).unwrap();
    assert_eq!(dropped, vec![last_seq + 2]);
    assert!(verify_wal(&*ReadOnlyDir::wrap(wdir)).unwrap().is_clean());
}
