//! Integration tests for `zero-rs-archive`: golden formats, cross-replica
//! byte determinism, deterministic cuts, local quota boundaries, second-copy
//! read-back verification and safe eviction, damage detection, gap spans and
//! peer repair, fail-stop without retries on `SimDisk`, crash cleanup, and
//! restore/head tools.

use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use zero_rs_archive::{
    Archive, ArchiveConfig, ArchiveError, ArchiveHealth, ArchiveQuota, CutPolicy, DamageKind,
    Digest, DirSecondCopy, FLAG_LOCAL, FLAG_VERIFIED_REMOTE, GENESIS_DIGEST, GapSpan,
    HeadComparison, MANIFEST_FILE, MANIFEST_GAP_LEN, MANIFEST_HEADER_LEN, MANIFEST_MAGIC,
    MANIFEST_PAGE_TMP, MANIFEST_SEGMENT_LEN, MANIFEST_TMP, MANIFEST_TRAILER_LEN,
    MANIFEST_V2_HEADER_LEN, MANIFEST_VERSION_V2, MAX_MANIFEST_GAPS, MAX_MANIFEST_SEGMENTS,
    Manifest, MemSecondCopy, RECORD_HEADER_LEN, RebuildConfig, SEGMENT_HEADER_LEN, SEGMENT_MAGIC,
    SEGMENT_OVERHEAD_LEN, SEGMENT_TRAILER_LEN, SEGMENT_TRAILER_MAGIC, STREAM_READ_BUF_LEN,
    SealedPrefix, SecondCopy, SecondCopyKey, SegmentHeader, SegmentMeta, compare_heads,
    decode_manifest, decode_manifest_page, encode_manifest, encode_record_header,
    encode_segment_header, encode_segment_trailer, hex_digest, manifest_page_file_name,
    part_file_name, segment_file_name, verify_segment_bytes,
};
use zr_core::record::{RecordView, RecordWriter};
use zr_core::{IdemKey, Lsn, PartitionId, Position, Timestamp};
use zr_io::{Dir, Faults, ReadOnlyDir, SimClock, SimDisk};

fn encode_app_record(ts: Timestamp, seq: u64, body_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let key = format!("tenant-a:acct-{}", seq % 7);
    let reply = format!("ok-{seq}");
    let idem = Some((
        IdemKey(u128::from(seq) + 100),
        b"tenant-a/user-1".as_slice(),
    ));
    let timer = seq.is_multiple_of(3).then_some(seq * 10);
    let mut writer =
        RecordWriter::begin_scoped(&mut out, ts, idem, timer, key.as_bytes(), reply.as_bytes());
    writer.fact(|buf| {
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.resize(buf.len() + body_len, (seq as u8).wrapping_mul(31));
    });
    writer.fact(|buf| {
        buf.extend_from_slice(b"audit-fact");
    });
    writer.finish();
    out
}

fn read_raw_file(dir: &dyn Dir, name: &str) -> Vec<u8> {
    let file = dir.open(name).expect("open raw file");
    let len = usize::try_from(file.len().expect("file len")).expect("fits usize");
    let mut buf = vec![0u8; len];
    let n = file.read_at(0, &mut buf).expect("read raw file");
    assert_eq!(n, len);
    buf
}

fn overwrite_raw_file(dir: &dyn Dir, name: &str, bytes: &[u8]) {
    let mut file = dir.open(name).expect("open raw file for overwrite");
    file.set_len(bytes.len() as u64).expect("set_len");
    file.write_at(0, bytes).expect("write raw bytes");
    file.sync().expect("sync overwritten file");
}

fn flip_file_bit(dir: &dyn Dir, name: &str, offset: usize, mask: u8) {
    let mut bytes = read_raw_file(dir, name);
    bytes[offset] ^= mask;
    overwrite_raw_file(dir, name, &bytes);
}

fn build_valid_segment(
    partition: u32,
    incarnation: u64,
    prev_digest: Digest,
    records: &[(Lsn, Timestamp, &[u8])],
) -> Vec<u8> {
    assert!(!records.is_empty());
    let first_lsn = records[0].0;
    let last_lsn = records[records.len() - 1].0;
    let first_ts = records[0].1;
    let last_ts = records[records.len() - 1].1;
    let hdr = encode_segment_header(&SegmentHeader {
        partition,
        incarnation,
        first_lsn,
        prev_digest,
    });
    let mut out = Vec::new();
    out.extend_from_slice(&hdr);
    for &(lsn, ts, payload) in records {
        let len_u32 = u32::try_from(payload.len()).expect("payload fits u32");
        out.extend_from_slice(&encode_record_header(lsn, ts, len_u32));
        out.extend_from_slice(payload);
    }
    let mut trailer_prefix = [0u8; SEGMENT_TRAILER_LEN - 32];
    trailer_prefix[0..4].copy_from_slice(&SEGMENT_TRAILER_MAGIC);
    trailer_prefix[4..12].copy_from_slice(&(records.len() as u64).to_le_bytes());
    trailer_prefix[12..20].copy_from_slice(&last_lsn.0.to_le_bytes());
    trailer_prefix[20..28].copy_from_slice(&first_ts.0.to_le_bytes());
    trailer_prefix[28..36].copy_from_slice(&last_ts.0.to_le_bytes());
    out.extend_from_slice(&trailer_prefix);
    let digest: Digest = Sha256::digest(&out).into();
    out.extend_from_slice(&digest);
    out
}

#[derive(Copy, Clone)]
enum ForgeMode {
    FlipLastPayloadByte,
    TruncateOneByte,
    ReturnDifferentValidSegment,
}

struct ForgingSecondCopy {
    inner: MemSecondCopy,
    mode: ForgeMode,
    alternate: Vec<u8>,
}

impl SecondCopy for ForgingSecondCopy {
    fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError> {
        self.inner.put(key, bytes)
    }

    fn get(&self, key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
        let mut bytes = self.inner.get(key)?;
        match self.mode {
            ForgeMode::FlipLastPayloadByte => {
                let idx = SEGMENT_HEADER_LEN + RECORD_HEADER_LEN;
                bytes[idx] ^= 0x01;
                Ok(bytes)
            }
            ForgeMode::TruncateOneByte => {
                bytes.pop();
                Ok(bytes)
            }
            ForgeMode::ReturnDifferentValidSegment => Ok(self.alternate.clone()),
        }
    }

    fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError> {
        self.inner.exists(key)
    }

    fn list(&self, partition: PartitionId) -> Result<Vec<SecondCopyKey>, ArchiveError> {
        self.inner.list(partition)
    }

    fn put_manifest(&self, partition: PartitionId, bytes: &[u8]) -> Result<(), ArchiveError> {
        self.inner.put_manifest(partition, bytes)
    }

    fn get_manifest(&self, partition: PartitionId) -> Result<Option<Vec<u8>>, ArchiveError> {
        self.inner.get_manifest(partition)
    }
}

#[test]
fn golden_segment_and_manifest_layout_and_sha256() {
    let disk = SimDisk::new(1, SimClock::new(0));
    let dir = disk.dir("golden");
    let cfg = ArchiveConfig::new(
        7,
        42,
        CutPolicy {
            max_segment_bytes: 4096,
            max_segment_age_ns: 60_000_000_000,
        },
        1024 * 1024,
    );
    let mut archive = Archive::open(Arc::clone(&dir), cfg).expect("open");
    let ts = Timestamp(1_700_000_000_000_000_000);
    let payload = b"golden-payload";
    assert_eq!(archive.append(Lsn(1), ts, payload).expect("append"), 0);
    let meta = archive
        .flush_segment()
        .expect("flush")
        .expect("closed segment");

    let seg_bytes = read_raw_file(dir.as_ref(), &segment_file_name(Lsn(1)));
    assert_eq!(seg_bytes.len(), 166);
    assert_eq!(&seg_bytes[0..8], &SEGMENT_MAGIC);
    assert_eq!(&seg_bytes[8..12], &1u32.to_le_bytes());
    assert_eq!(&seg_bytes[12..16], &7u32.to_le_bytes());
    assert_eq!(&seg_bytes[16..24], &42u64.to_le_bytes());
    assert_eq!(&seg_bytes[24..32], &1u64.to_le_bytes());
    assert_eq!(&seg_bytes[32..64], &GENESIS_DIGEST);
    assert_eq!(&seg_bytes[64..72], &1u64.to_le_bytes());
    assert_eq!(&seg_bytes[72..80], &ts.0.to_le_bytes());
    assert_eq!(&seg_bytes[80..84], &14u32.to_le_bytes());
    assert_eq!(&seg_bytes[84..98], payload);
    assert_eq!(&seg_bytes[98..102], &SEGMENT_TRAILER_MAGIC);
    assert_eq!(&seg_bytes[102..110], &1u64.to_le_bytes());
    assert_eq!(&seg_bytes[110..118], &1u64.to_le_bytes());
    assert_eq!(&seg_bytes[118..126], &ts.0.to_le_bytes());
    assert_eq!(&seg_bytes[126..134], &ts.0.to_le_bytes());

    let expected_seg_hex = "11f7c52d804b084c61de0428274bbf3421ad4c0f661bbf602f87191588a4103c";
    assert_eq!(hex_digest(&meta.digest), expected_seg_hex);
    assert_eq!(
        hex_digest(&seg_bytes[134..166].try_into().expect("32 bytes")),
        expected_seg_hex
    );

    let key = SecondCopyKey {
        partition: 7,
        first_lsn: Lsn(1),
        digest: meta.digest,
    };
    assert_eq!(
        key.object_name(),
        format!("p000007/seg-00000000000000000001-{expected_seg_hex}.zra")
    );

    let man_bytes = read_raw_file(dir.as_ref(), MANIFEST_FILE);
    assert_eq!(man_bytes.len(), 201);
    assert_eq!(
        man_bytes.len(),
        MANIFEST_HEADER_LEN + MANIFEST_SEGMENT_LEN + MANIFEST_TRAILER_LEN
    );
    assert_eq!(&man_bytes[0..8], &MANIFEST_MAGIC);
    assert_eq!(man_bytes[MANIFEST_HEADER_LEN + 112], FLAG_LOCAL);
    let expected_man_hex = "57d0c07fe98f39e8a6f7a39123b1c6046ffb08edc51245f422c441c906e547f0";
    assert_eq!(
        hex_digest(&man_bytes[169..201].try_into().expect("32 bytes")),
        expected_man_hex
    );

    // Round-trip helper encode_segment_trailer parity.
    let verified = verify_segment_bytes(&seg_bytes, Some(7), Some(42)).expect("verify");
    assert_eq!(
        encode_segment_trailer(&verified.trailer),
        seg_bytes[98..166]
    );
}

#[test]
fn two_replicas_different_batching_and_wall_clocks_write_identical_bytes() {
    let clock_a = SimClock::new(1_000);
    let clock_b = SimClock::new(9_000_000_000_000_000_000);
    let disk_a = SimDisk::new(11, clock_a);
    let disk_b = SimDisk::new(99, clock_b);
    let dir_a = disk_a.dir("replica-a");
    let dir_b = disk_b.dir("replica-b");

    let cfg = ArchiveConfig::new(
        3,
        9,
        CutPolicy {
            max_segment_bytes: 512,
            max_segment_age_ns: 5_000_000,
        },
        1024 * 1024,
    );
    let mut rep_a = Archive::open(Arc::clone(&dir_a), cfg).expect("open a");
    let mut rep_b = Archive::open(Arc::clone(&dir_b), cfg).expect("open b");

    let records: Vec<(Lsn, Timestamp, Vec<u8>)> = (1..=35u64)
        .map(|i| {
            let ts = Timestamp(10_000_000 + i * 700_000);
            let payload = encode_app_record(ts, i, (i as usize % 5) * 23);
            (Lsn(i), ts, payload)
        })
        .collect();

    // Replica A appends one by one.
    for (lsn, ts, payload) in &records {
        rep_a.append(*lsn, *ts, payload).expect("append a");
    }

    // Replica B appends in uneven bursts with a different reopen point.
    let mut idx = 0usize;
    let chunks = [5usize, 2, 9, 1, 7, 11];
    for &step in &chunks {
        let end = (idx + step).min(records.len());
        for (lsn, ts, payload) in &records[idx..end] {
            rep_b.append(*lsn, *ts, payload).expect("append b");
        }
        idx = end;
    }
    assert_eq!(idx, records.len());

    assert!(rep_a.manifest().segments.len() >= 5);
    assert_eq!(rep_a.manifest().segments, rep_b.manifest().segments);
    assert_eq!(
        compare_heads(&rep_a.head(), &rep_b.head()),
        HeadComparison::Equal
    );

    for seg in &rep_a.manifest().segments {
        let name = segment_file_name(seg.first_lsn);
        let bytes_a = read_raw_file(dir_a.as_ref(), &name);
        let bytes_b = read_raw_file(dir_b.as_ref(), &name);
        assert_eq!(bytes_a, bytes_b, "segment {name} must match byte for byte");
    }

    // Restored payloads still parse as valid RecordView values.
    let restored = rep_a
        .restore_records(Lsn(1), None::<&MemSecondCopy>)
        .expect("restore");
    assert_eq!(restored.len(), rep_a.log_floor().0 as usize);
    for (rec, (lsn, ts, raw)) in restored.iter().zip(records.iter()) {
        assert_eq!(
            rec.position,
            Position {
                partition: 3,
                lsn: *lsn
            }
        );
        assert_eq!(rec.timestamp, *ts);
        assert_eq!(&rec.payload, raw);
        let view = RecordView::parse(&rec.payload).expect("valid RecordView");
        assert_eq!(view.at, *ts);
        assert_eq!(view.facts().count(), 2);
    }
}

#[test]
fn deterministic_size_cuts_exact_overflow_and_single_oversized_record() {
    let disk = SimDisk::new(2, SimClock::new(0));
    // Overhead = 132 B. Each record adds 20 + payload.len().
    let cfg = ArchiveConfig::new(
        0,
        0,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut archive = Archive::open(disk.dir("size"), cfg).expect("open");

    // 132 + (20 + 10) = 162 < 200 -> stays open.
    assert_eq!(
        archive
            .append(Lsn(1), Timestamp(1), &[1u8; 10])
            .expect("r1"),
        0
    );
    assert_eq!(archive.log_floor(), Lsn::ZERO);
    assert_eq!(archive.open_record_count(), 1);

    // 162 + (20 + 18) = 200 == 200 -> exact hit closes segment 1 immediately.
    assert_eq!(
        archive
            .append(Lsn(2), Timestamp(2), &[2u8; 18])
            .expect("r2"),
        1
    );
    assert_eq!(archive.log_floor(), Lsn(2));
    assert_eq!(archive.open_record_count(), 0);
    assert_eq!(archive.manifest().segments[0].byte_len, 200);

    // Empty payload record: 132 + 20 = 152 < 200 -> stays open.
    assert_eq!(archive.append(Lsn(3), Timestamp(3), &[]).expect("r3"), 0);
    // Overflow pre-cut + oversized single record: 132 + (20 + 100) = 252 > 200.
    // Closes [3..=3] BEFORE writing 4, then closes [4..=4] immediately AFTER.
    assert_eq!(
        archive
            .append(Lsn(4), Timestamp(4), &[4u8; 100])
            .expect("r4"),
        2
    );
    assert_eq!(archive.open_record_count(), 0);
    assert_eq!(archive.manifest().segments.len(), 3);
    assert_eq!(archive.manifest().segments[1].first_lsn, Lsn(3));
    assert_eq!(archive.manifest().segments[1].last_lsn, Lsn(3));
    assert_eq!(archive.manifest().segments[1].byte_len, 152);
    assert_eq!(archive.manifest().segments[2].first_lsn, Lsn(4));
    assert_eq!(archive.manifest().segments[2].last_lsn, Lsn(4));
    assert_eq!(
        archive.manifest().segments[2].byte_len,
        (SEGMENT_OVERHEAD_LEN + RECORD_HEADER_LEN + 100) as u64
    );
    assert!(archive.verify_archive(None::<&MemSecondCopy>).is_ok());
}

#[test]
fn deterministic_record_age_cuts_and_flat_or_out_of_order_timestamps() {
    let disk = SimDisk::new(3, SimClock::new(0));
    let cfg = ArchiveConfig::new(
        0,
        0,
        CutPolicy {
            max_segment_bytes: 1024 * 1024,
            max_segment_age_ns: 1_000,
        },
        1024 * 1024,
    );
    let mut archive = Archive::open(disk.dir("age"), cfg).expect("open");

    assert_eq!(
        archive.append(Lsn(1), Timestamp(5_000), b"a").expect("r1"),
        0
    );
    // Out-of-order backwards timestamp: saturating_sub -> 0 < 1_000.
    assert_eq!(
        archive.append(Lsn(2), Timestamp(4_200), b"b").expect("r2"),
        0
    );
    // Flat timestamp equal to first_ts.
    assert_eq!(
        archive.append(Lsn(3), Timestamp(5_000), b"c").expect("r3"),
        0
    );
    // Just below threshold (999 ns).
    assert_eq!(
        archive.append(Lsn(4), Timestamp(5_999), b"d").expect("r4"),
        0
    );
    assert_eq!(archive.log_floor(), Lsn::ZERO);

    // Exact threshold (6_000 - 5_000 == 1_000) cuts [1..=4] before writing 5.
    assert_eq!(
        archive.append(Lsn(5), Timestamp(6_000), b"e").expect("r5"),
        1
    );
    assert_eq!(archive.log_floor(), Lsn(4));
    let seg = archive.manifest().segments[0];
    assert_eq!(seg.first_timestamp, Timestamp(5_000));
    assert_eq!(seg.last_timestamp, Timestamp(5_999));
    assert_eq!(seg.record_count, 4);

    // Second cut far ahead, with u64::MAX timestamp handled safely.
    assert_eq!(
        archive
            .append(Lsn(6), Timestamp(u64::MAX), b"f")
            .expect("r6"),
        1
    );
    assert_eq!(archive.log_floor(), Lsn(5));
    archive.flush_segment().expect("flush");
    assert!(archive.verify_archive(None::<&MemSecondCopy>).is_ok());
}

#[test]
fn reopen_rejects_mismatched_policy_partition_and_incarnation() {
    let disk = SimDisk::new(4, SimClock::new(0));
    let dir = disk.dir("cfg");

    // Zero policy or zero local max rejected.
    let bad_cut = ArchiveConfig::new(
        1,
        2,
        CutPolicy {
            max_segment_bytes: 0,
            max_segment_age_ns: 0,
        },
        1024,
    );
    assert!(matches!(
        Archive::open(Arc::clone(&dir), bad_cut),
        Err(ArchiveError::Config(_))
    ));
    let bad_cap = ArchiveConfig::new(
        1,
        2,
        CutPolicy {
            max_segment_bytes: 512,
            max_segment_age_ns: 0,
        },
        0,
    );
    assert!(matches!(
        Archive::open(Arc::clone(&dir), bad_cap),
        Err(ArchiveError::Config(_))
    ));

    let good = ArchiveConfig::new(
        1,
        2,
        CutPolicy {
            max_segment_bytes: 512,
            max_segment_age_ns: 100,
        },
        4096,
    );
    let archive = Archive::open(Arc::clone(&dir), good).expect("initial open");
    drop(archive);

    let wrong_part = ArchiveConfig {
        partition: 9,
        ..good
    };
    assert!(matches!(
        Archive::open(Arc::clone(&dir), wrong_part),
        Err(ArchiveError::Config(_))
    ));
    let wrong_inc = ArchiveConfig {
        incarnation: 3,
        ..good
    };
    assert!(matches!(
        Archive::open(Arc::clone(&dir), wrong_inc),
        Err(ArchiveError::Config(_))
    ));
    let wrong_bytes = ArchiveConfig {
        cut_policy: CutPolicy {
            max_segment_bytes: 1024,
            max_segment_age_ns: 100,
        },
        ..good
    };
    assert!(matches!(
        Archive::open(Arc::clone(&dir), wrong_bytes),
        Err(ArchiveError::Config(_))
    ));
    let wrong_age = ArchiveConfig {
        cut_policy: CutPolicy {
            max_segment_bytes: 512,
            max_segment_age_ns: 0,
        },
        ..good
    };
    assert!(matches!(
        Archive::open(Arc::clone(&dir), wrong_age),
        Err(ArchiveError::Config(_))
    ));

    // Reopening with identical identity/policy and expanded local_max_bytes is allowed.
    let expanded = ArchiveConfig {
        local_max_bytes: 8192,
        ..good
    };
    Archive::open(dir, expanded).expect("reopen with expanded quota");
}

#[test]
fn out_of_order_append_rejected_without_latching_stopped() {
    let disk = SimDisk::new(5, SimClock::new(0));
    let cfg = ArchiveConfig::new(0, 0, CutPolicy::default(), 1024 * 1024);
    let mut archive = Archive::open(disk.dir("ooo"), cfg).expect("open");

    assert!(matches!(
        archive.append(Lsn(0), Timestamp(1), b"x"),
        Err(ArchiveError::OutOfOrder {
            expected: Lsn(1),
            found: Lsn(0)
        })
    ));
    assert!(matches!(
        archive.append(Lsn(2), Timestamp(1), b"x"),
        Err(ArchiveError::OutOfOrder {
            expected: Lsn(1),
            found: Lsn(2)
        })
    ));
    assert!(!archive.is_stopped());

    archive.append(Lsn(1), Timestamp(1), b"ok").expect("r1");
    assert!(matches!(
        archive.append(Lsn(1), Timestamp(2), b"dup"),
        Err(ArchiveError::OutOfOrder {
            expected: Lsn(2),
            found: Lsn(1)
        })
    ));
    assert!(!archive.is_stopped());
    archive.append(Lsn(2), Timestamp(2), b"ok2").expect("r2");
}

#[test]
fn quota_exact_u128_boundaries_and_log_floor_pin() {
    assert_eq!(ArchiveQuota::health_for(0, 0), ArchiveHealth::Full);
    assert_eq!(ArchiveQuota::health_for(799, 1000), ArchiveHealth::Ok);
    assert_eq!(ArchiveQuota::health_for(800, 1000), ArchiveHealth::Degraded);
    assert_eq!(ArchiveQuota::health_for(949, 1000), ArchiveHealth::Degraded);
    assert_eq!(ArchiveQuota::health_for(950, 1000), ArchiveHealth::Full);
    assert_eq!(ArchiveQuota::health_for(1500, 1000), ArchiveHealth::Full);
    assert_eq!(
        ArchiveQuota::health_for(u64::MAX, u64::MAX),
        ArchiveHealth::Full
    );
    assert_eq!(ArchiveQuota::new(799, 1000).used_percent_floor(), 79);
    assert_eq!(ArchiveQuota::new(950, 1000).remaining_bytes(), 50);
    assert!(ArchiveHealth::Full.blocks_primary_writes());
    assert!(!ArchiveHealth::Degraded.blocks_primary_writes());
    assert!(!ArchiveHealth::Ok.blocks_primary_writes());

    // Live archive quota transitions: 5 segments of exactly 200 B each, cap = 1000 B.
    let disk = SimDisk::new(6, SimClock::new(0));
    let cfg = ArchiveConfig::new(
        0,
        0,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        1000,
    );
    let mut archive = Archive::open(disk.dir("quota"), cfg).expect("open");

    // Payload of 48 B -> 132 + 20 + 48 = 200 B exact single-record segment.
    for i in 1..=3u64 {
        assert_eq!(
            archive
                .append(Lsn(i), Timestamp(i), &[0xAA; 48])
                .expect("append"),
            1
        );
        assert_eq!(archive.log_floor(), Lsn(i));
    }
    assert_eq!(archive.local_bytes(), 600);
    assert_eq!(archive.health(), ArchiveHealth::Ok);

    // 4th segment reaches 800 / 1000 = 80% -> Degraded.
    assert_eq!(
        archive
            .append(Lsn(4), Timestamp(4), &[0xAA; 48])
            .expect("append 4"),
        1
    );
    assert_eq!(archive.local_bytes(), 800);
    assert_eq!(archive.health(), ArchiveHealth::Degraded);

    // Open unclosed staging record does NOT advance log_floor or local_bytes.
    assert_eq!(
        archive
            .append(Lsn(5), Timestamp(5), &[0xBB; 10])
            .expect("append 5"),
        0
    );
    assert_eq!(archive.log_floor(), Lsn(4));
    assert_eq!(archive.local_bytes(), 800);
    assert_eq!(archive.health(), ArchiveHealth::Degraded);

    // Closing [5..=5] adds 162 B -> 962 / 1000 >= 95% -> Full.
    archive.flush_segment().expect("flush");
    assert_eq!(archive.log_floor(), Lsn(5));
    assert_eq!(archive.local_bytes(), 962);
    assert_eq!(archive.health(), ArchiveHealth::Full);
    assert_eq!(archive.quota().health_with_extra(0), ArchiveHealth::Full);
}

#[test]
fn second_copy_upload_forged_readback_refused_and_safe_eviction() {
    let disk = SimDisk::new(7, SimClock::new(0));
    let dir = disk.dir("remote");
    let cfg = ArchiveConfig::new(
        2,
        1,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        200,
    );
    let mut archive = Archive::open(Arc::clone(&dir), cfg).expect("open");
    assert_eq!(
        archive
            .append(Lsn(1), Timestamp(10), &[0x55; 48])
            .expect("append"),
        1
    );
    assert_eq!(archive.health(), ArchiveHealth::Full);

    // Eviction forbidden before verified upload.
    assert!(matches!(
        archive.evict_local(Lsn(1)),
        Err(ArchiveError::EvictionForbidden {
            first_lsn: Lsn(1),
            ..
        })
    ));

    // Forged bit-flip on read-back must fail and keep verified_remote = false.
    let flip_store = ForgingSecondCopy {
        inner: MemSecondCopy::new(),
        mode: ForgeMode::FlipLastPayloadByte,
        alternate: Vec::new(),
    };
    assert!(matches!(
        archive.copy_and_verify(Lsn(1), &flip_store),
        Err(ArchiveError::DigestMismatch {
            first_lsn: Lsn(1),
            ..
        })
    ));
    assert!(!archive.manifest().segments[0].verified_remote);

    // Truncated read-back must fail and keep verified_remote = false.
    let trunc_store = ForgingSecondCopy {
        inner: MemSecondCopy::new(),
        mode: ForgeMode::TruncateOneByte,
        alternate: Vec::new(),
    };
    assert!(matches!(
        archive.copy_and_verify(Lsn(1), &trunc_store),
        Err(ArchiveError::Corrupt(_))
    ));
    assert!(!archive.manifest().segments[0].verified_remote);

    // Different self-consistent segment returned on read-back must fail.
    let alt_seg = build_valid_segment(
        2,
        1,
        GENESIS_DIGEST,
        &[(Lsn(1), Timestamp(10), &[0x77; 48])],
    );
    let swap_store = ForgingSecondCopy {
        inner: MemSecondCopy::new(),
        mode: ForgeMode::ReturnDifferentValidSegment,
        alternate: alt_seg,
    };
    assert!(matches!(
        archive.copy_and_verify(Lsn(1), &swap_store),
        Err(ArchiveError::DigestMismatch {
            first_lsn: Lsn(1),
            ..
        })
    ));
    assert!(!archive.manifest().segments[0].verified_remote);
    assert!(!archive.is_stopped());

    // Valid upload and full read-back verification.
    let remote = MemSecondCopy::new();
    let key = archive.copy_and_verify(Lsn(1), &remote).expect("copy");
    assert_eq!(remote.len(), 1);
    assert_eq!(remote.total_bytes(), 200);
    assert!(remote.exists(&key).expect("exists"));
    assert!(archive.manifest().segments[0].verified_remote);
    assert_eq!(
        archive.manifest().segments[0].flags(),
        FLAG_LOCAL | FLAG_VERIFIED_REMOTE
    );

    // Reopen preserves verified_remote flag.
    drop(archive);
    let mut archive = Archive::open(Arc::clone(&dir), cfg).expect("reopen");
    assert!(archive.manifest().segments[0].verified_remote);

    // Evict local copy safely.
    let freed = archive.evict_local(Lsn(1)).expect("evict");
    assert_eq!(freed, 200);
    assert_eq!(archive.local_bytes(), 0);
    assert_eq!(archive.health(), ArchiveHealth::Ok);
    assert!(archive.is_whole());
    assert!(!dir.exists(&segment_file_name(Lsn(1))).expect("exists"));

    // Double eviction refused.
    assert!(matches!(
        archive.evict_local(Lsn(1)),
        Err(ArchiveError::EvictionForbidden {
            first_lsn: Lsn(1),
            ..
        })
    ));

    // Verify without remote counts unchecked remote-only segment.
    let rep_no_remote = archive.verify_archive(None::<&MemSecondCopy>);
    assert!(rep_no_remote.is_ok());
    assert_eq!(rep_no_remote.segments_checked, 0);
    assert_eq!(rep_no_remote.remote_only_unchecked, 1);

    // Verify with remote checks full remote bytes.
    let rep_remote = archive.verify_archive(Some(&remote));
    assert!(rep_remote.is_ok());
    assert_eq!(rep_remote.segments_checked, 1);
    assert_eq!(rep_remote.bytes_checked, 200);
    assert_eq!(rep_remote.remote_only_unchecked, 0);

    // Restore works through remote, and fails if remote is omitted.
    assert!(matches!(
        archive.restore_records(Lsn(1), None::<&MemSecondCopy>),
        Err(ArchiveError::SecondCopy(_))
    ));
    let restored = archive
        .restore_records(Lsn(1), Some(&remote))
        .expect("restore remote");
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].payload, vec![0x55; 48]);

    // Tampered remote object caught by verify_archive.
    let mut bad_remote_bytes = remote.get(&key).expect("get");
    bad_remote_bytes[SEGMENT_HEADER_LEN + RECORD_HEADER_LEN] ^= 0x80;
    assert!(remote.tamper(&key, &bad_remote_bytes));
    let bad_rep = archive.verify_archive(Some(&remote));
    assert!(!bad_rep.is_ok());
    assert_eq!(bad_rep.damage.len(), 1);
    assert_eq!(bad_rep.damage[0].kind, DamageKind::RemoteMismatch);
    assert_eq!(bad_rep.damage[0].first_lsn, Lsn(1));
    assert_eq!(bad_rep.damage[0].last_lsn, Lsn(1));

    // Missing remote object caught by verify_archive.
    assert!(remote.remove(&key));
    let miss_rep = archive.verify_archive(Some(&remote));
    assert_eq!(miss_rep.damage.len(), 1);
    assert_eq!(miss_rep.damage[0].kind, DamageKind::MissingRemote);

    // Corrupted local file must never be uploaded to remote.
    let dir2 = disk.dir("corrupt-upload");
    let mut arch2 = Archive::open(Arc::clone(&dir2), cfg).expect("open 2");
    arch2
        .append(Lsn(1), Timestamp(1), &[0x11; 48])
        .expect("append");
    flip_file_bit(dir2.as_ref(), &segment_file_name(Lsn(1)), 90, 0x01);
    let clean_remote = MemSecondCopy::new();
    assert!(matches!(
        arch2.copy_and_verify(Lsn(1), &clean_remote),
        Err(ArchiveError::DigestMismatch { .. })
    ));
    assert!(clean_remote.is_empty());
}

#[test]
fn damage_detection_header_payload_trailer_manifest_missing_and_broken_chain() {
    let disk = SimDisk::new(8, SimClock::new(0));
    let dir = disk.dir("damage");
    let cfg = ArchiveConfig::new(
        1,
        5,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut archive = Archive::open(Arc::clone(&dir), cfg).expect("open");
    for i in 1..=3u64 {
        archive
            .append(Lsn(i), Timestamp(i * 10), &[i as u8; 48])
            .expect("append");
    }
    assert_eq!(archive.manifest().segments.len(), 3);
    let seg1_name = segment_file_name(Lsn(1));
    let seg2_name = segment_file_name(Lsn(2));
    let seg1_good = read_raw_file(dir.as_ref(), &seg1_name);
    let seg2_good = read_raw_file(dir.as_ref(), &seg2_name);

    // 1. Header magic bit flip.
    flip_file_bit(dir.as_ref(), &seg1_name, 0, 0x01);
    let rep = archive.verify_archive(None::<&MemSecondCopy>);
    assert_eq!(rep.damage.len(), 1);
    assert_eq!(rep.damage[0].first_lsn, Lsn(1));
    assert_eq!(rep.damage[0].last_lsn, Lsn(1));
    assert_eq!(rep.damage[0].kind, DamageKind::Corrupt);

    // 2. Payload bit flip.
    overwrite_raw_file(dir.as_ref(), &seg1_name, &seg1_good);
    flip_file_bit(
        dir.as_ref(),
        &seg1_name,
        SEGMENT_HEADER_LEN + RECORD_HEADER_LEN + 5,
        0x40,
    );
    let rep = archive.verify_archive(None::<&MemSecondCopy>);
    assert_eq!(rep.damage.len(), 1);
    assert_eq!(rep.damage[0].kind, DamageKind::DigestMismatch);

    // 3. Trailer digest bit flip.
    overwrite_raw_file(dir.as_ref(), &seg1_name, &seg1_good);
    let last_byte = seg1_good.len() - 1;
    flip_file_bit(dir.as_ref(), &seg1_name, last_byte, 0x02);
    let rep = archive.verify_archive(None::<&MemSecondCopy>);
    assert_eq!(rep.damage.len(), 1);
    assert_eq!(rep.damage[0].kind, DamageKind::DigestMismatch);

    // 4. Trailer magic bit flip.
    overwrite_raw_file(dir.as_ref(), &seg1_name, &seg1_good);
    flip_file_bit(
        dir.as_ref(),
        &seg1_name,
        seg1_good.len() - SEGMENT_TRAILER_LEN,
        0x10,
    );
    let rep = archive.verify_archive(None::<&MemSecondCopy>);
    assert_eq!(rep.damage.len(), 1);
    assert_eq!(rep.damage[0].kind, DamageKind::Corrupt);

    // 5. Self-consistent segment 2 with wrong prev_digest -> BrokenChain!
    overwrite_raw_file(dir.as_ref(), &seg1_name, &seg1_good);
    let forged_seg2 = build_valid_segment(1, 5, [0xFF; 32], &[(Lsn(2), Timestamp(20), &[2u8; 48])]);
    overwrite_raw_file(dir.as_ref(), &seg2_name, &forged_seg2);
    let rep = archive.verify_archive(None::<&MemSecondCopy>);
    assert_eq!(rep.damage.len(), 1);
    assert_eq!(rep.damage[0].first_lsn, Lsn(2));
    assert_eq!(rep.damage[0].last_lsn, Lsn(2));
    assert_eq!(rep.damage[0].kind, DamageKind::BrokenChain);

    // 6. Missing local file -> MissingLocal.
    overwrite_raw_file(dir.as_ref(), &seg2_name, &seg2_good);
    dir.remove(&seg2_name).expect("remove seg2");
    let rep = archive.verify_archive(None::<&MemSecondCopy>);
    assert_eq!(rep.damage.len(), 1);
    assert_eq!(rep.damage[0].first_lsn, Lsn(2));
    assert_eq!(rep.damage[0].last_lsn, Lsn(2));
    assert_eq!(rep.damage[0].kind, DamageKind::MissingLocal);

    // 7. Manifest bit flip rejected on reopen.
    flip_file_bit(dir.as_ref(), MANIFEST_FILE, 12, 0x01);
    assert!(matches!(
        Archive::open(Arc::clone(&dir), cfg),
        Err(ArchiveError::Corrupt(_))
    ));
}

#[test]
fn untrusted_manifest_and_segment_decoders_reject_malformed_and_oom_inputs() {
    // Empty and short slices.
    assert!(matches!(
        decode_manifest(&[]),
        Err(ArchiveError::Corrupt(_))
    ));
    assert!(matches!(
        verify_segment_bytes(&[0u8; 100], None, None),
        Err(ArchiveError::Corrupt(_))
    ));

    // OOM segment_count and gap_count rejected before allocation.
    let mut oom = vec![0u8; MANIFEST_HEADER_LEN + MANIFEST_TRAILER_LEN];
    oom[0..8].copy_from_slice(&MANIFEST_MAGIC);
    oom[8..12].copy_from_slice(&1u32.to_le_bytes());
    oom[24..32].copy_from_slice(&4096u64.to_le_bytes());
    oom[40..44].copy_from_slice(&((MAX_MANIFEST_SEGMENTS as u32) + 1).to_le_bytes());
    assert!(matches!(
        decode_manifest(&oom),
        Err(ArchiveError::Corrupt(_))
    ));

    oom[40..44].copy_from_slice(&0u32.to_le_bytes());
    oom[44..48].copy_from_slice(&((MAX_MANIFEST_GAPS as u32) + 1).to_le_bytes());
    assert!(matches!(
        decode_manifest(&oom),
        Err(ArchiveError::Corrupt(_))
    ));

    oom[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    oom[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        decode_manifest(&oom),
        Err(ArchiveError::Corrupt(_))
    ));

    // Reserved flag bit rejected even with a freshly recomputed SHA-256.
    let valid_seg = build_valid_segment(0, 0, GENESIS_DIGEST, &[(Lsn(1), Timestamp(1), b"a")]);
    let verified = verify_segment_bytes(&valid_seg, Some(0), Some(0)).expect("verify");
    let manifest = Manifest {
        partition: 0,
        incarnation: 0,
        cut_policy: CutPolicy::default(),
        generation: 1,
        sealed: SealedPrefix::default(),
        segments: vec![verified.to_meta(true, false)],
        gaps: Vec::new(),
    };
    let mut encoded = encode_manifest(&manifest).expect("encode");
    let flag_pos = MANIFEST_HEADER_LEN + 112;
    encoded[flag_pos] = FLAG_LOCAL | 0x04;
    let body_end = encoded.len() - MANIFEST_TRAILER_LEN;
    let new_digest: Digest = Sha256::digest(&encoded[..body_end]).into();
    encoded[body_end..].copy_from_slice(&new_digest);
    assert!(matches!(
        decode_manifest(&encoded),
        Err(ArchiveError::Corrupt(_))
    ));

    // Trailing byte rejected.
    let mut trailing = encode_manifest(&manifest).expect("encode");
    trailing.push(0);
    assert!(matches!(
        decode_manifest(&trailing),
        Err(ArchiveError::Corrupt(_))
    ));

    // Unrecorded hole between segments rejected.
    let seg3_meta = SegmentMeta {
        first_lsn: Lsn(3),
        last_lsn: Lsn(3),
        record_count: 1,
        byte_len: verified.byte_len,
        first_timestamp: Timestamp(3),
        last_timestamp: Timestamp(3),
        prev_digest: verified.trailer.digest,
        digest: [0x33; 32],
        local: true,
        verified_remote: false,
    };
    let hole_manifest = Manifest {
        segments: vec![verified.to_meta(true, false), seg3_meta],
        ..manifest.clone()
    };
    assert!(matches!(
        encode_manifest(&hole_manifest),
        Err(ArchiveError::Corrupt(_))
    ));

    // Overlapping gap and segment rejected.
    let overlap_manifest = Manifest {
        gaps: vec![GapSpan {
            first_lsn: Lsn(1),
            last_lsn: Lsn(2),
            end_digest: GENESIS_DIGEST,
        }],
        ..manifest
    };
    assert!(matches!(
        encode_manifest(&overlap_manifest),
        Err(ArchiveError::Corrupt(_))
    ));

    // Gap manifest encoded size check (56 + 48 + 32 = 136 bytes).
    let gap_only = Manifest {
        partition: 0,
        incarnation: 0,
        cut_policy: CutPolicy::default(),
        generation: 1,
        sealed: SealedPrefix::default(),
        segments: Vec::new(),
        gaps: vec![GapSpan {
            first_lsn: Lsn(1),
            last_lsn: Lsn(10),
            end_digest: [0xAB; 32],
        }],
    };
    let gap_bytes = encode_manifest(&gap_only).expect("encode gap manifest");
    assert_eq!(
        gap_bytes.len(),
        MANIFEST_HEADER_LEN + MANIFEST_GAP_LEN + MANIFEST_TRAILER_LEN
    );
    assert_eq!(decode_manifest(&gap_bytes).expect("decode"), gap_only);

    // Missing manifest.zrm while a closed .zra exists fails as Corrupt on open.
    let disk = SimDisk::new(9, SimClock::new(0));
    let dir = disk.dir("no-man");
    let mut f = dir.create(&segment_file_name(Lsn(1))).expect("create");
    f.write_at(0, &valid_seg).expect("write");
    f.sync().expect("sync");
    drop(f);
    dir.sync().expect("dir sync");
    let cfg = ArchiveConfig::new(0, 0, CutPolicy::default(), 1024 * 1024);
    assert!(matches!(
        Archive::open(dir, cfg),
        Err(ArchiveError::Corrupt(_))
    ));
}

#[test]
fn gap_spans_checkpoint_member_and_peer_repair_forward_reverse_and_middle() {
    let disk = SimDisk::new(10, SimClock::new(0));
    let dir_a = disk.dir("peer-a");
    let dir_b = disk.dir("peer-b");

    // 3 records of 10 B payload each -> 132 + 3*(20+10) = 222 B exact segment!
    let cfg = ArchiveConfig::new(
        4,
        12,
        CutPolicy {
            max_segment_bytes: 222,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut peer_a = Archive::open(Arc::clone(&dir_a), cfg).expect("open a");
    for i in 1..=12u64 {
        peer_a
            .append(Lsn(i), Timestamp(100 + i), &[i as u8; 10])
            .expect("append a");
    }
    assert_eq!(peer_a.manifest().segments.len(), 4);
    let seg1_bytes = peer_a.read_segment_bytes(Lsn(1)).expect("seg1");
    let seg2_bytes = peer_a.read_segment_bytes(Lsn(4)).expect("seg2");
    let seg3_bytes = peer_a.read_segment_bytes(Lsn(7)).expect("seg3");
    let seg2_meta = peer_a.manifest().segments[1];
    let seg3_meta = peer_a.manifest().segments[2];

    // Peer B starts from a checkpoint at LSN 9 carrying seg3's ending digest.
    let mut peer_b = Archive::open(Arc::clone(&dir_b), cfg).expect("open b");
    peer_b
        .record_gap_with_head(Lsn(1), Lsn(9), Some(seg3_meta.digest))
        .expect("record gap");
    assert!(!peer_b.is_whole());
    assert_eq!(peer_b.expected_next_lsn(), Some(Lsn(10)));

    // Continuing from LSN 10 produces byte-identical segment 4 and equal head!
    for i in 10..=12u64 {
        peer_b
            .append(Lsn(i), Timestamp(100 + i), &[i as u8; 10])
            .expect("append b");
    }
    assert_eq!(
        peer_b.read_segment_bytes(Lsn(10)).expect("b seg4"),
        peer_a.read_segment_bytes(Lsn(10)).expect("a seg4")
    );
    assert_eq!(
        compare_heads(&peer_a.head(), &peer_b.head()),
        HeadComparison::Equal
    );
    assert!(!peer_b.head().is_whole);

    // verify_archive reports exact gap 1..=9; restore refuses to cross gap.
    let rep = peer_b.verify_archive(None::<&MemSecondCopy>);
    assert!(!rep.is_ok());
    assert_eq!(rep.damage.len(), 1);
    assert_eq!(rep.damage[0].kind, DamageKind::Gap);
    assert_eq!(rep.damage[0].first_lsn, Lsn(1));
    assert_eq!(rep.damage[0].last_lsn, Lsn(9));
    assert!(matches!(
        peer_b.restore_records(Lsn(1), None::<&MemSecondCopy>),
        Err(ArchiveError::Corrupt(_))
    ));
    // Restoring strictly after the gap succeeds.
    assert_eq!(
        peer_b
            .restore_records(Lsn(10), None::<&MemSecondCopy>)
            .expect("restore tail")
            .len(),
        3
    );

    // Reject tampered bytes, wrong partition, wrong incarnation, wrong digest,
    // wrong end_digest, and unanchored middle segment without modifying disk.
    let mut tampered = seg3_bytes.clone();
    tampered[90] ^= 0x01;
    assert!(matches!(
        peer_b.install_repaired_segment(&tampered, None),
        Err(ArchiveError::DigestMismatch { .. })
    ));
    let wrong_part = build_valid_segment(
        99,
        12,
        seg2_meta.digest,
        &[
            (Lsn(7), Timestamp(107), &[7u8; 10]),
            (Lsn(8), Timestamp(108), &[8u8; 10]),
            (Lsn(9), Timestamp(109), &[9u8; 10]),
        ],
    );
    assert!(matches!(
        peer_b.install_repaired_segment(&wrong_part, None),
        Err(ArchiveError::RepairRejected(_))
    ));
    let wrong_chain_seg3 = build_valid_segment(
        4,
        12,
        seg2_meta.digest,
        &[
            (Lsn(7), Timestamp(107), &[99u8; 10]),
            (Lsn(8), Timestamp(108), &[8u8; 10]),
            (Lsn(9), Timestamp(109), &[9u8; 10]),
        ],
    );
    assert!(matches!(
        peer_b.install_repaired_segment(&wrong_chain_seg3, None),
        Err(ArchiveError::RepairRejected(_))
    ));
    assert!(matches!(
        peer_b.install_repaired_segment(&seg2_bytes, Some([0xEE; 32])),
        Err(ArchiveError::DigestMismatch { .. })
    ));
    assert!(matches!(
        peer_b.install_repaired_segment(&seg2_bytes, None),
        Err(ArchiveError::RepairRejected(_))
    ));
    assert!(!peer_b.is_stopped());
    assert_eq!(peer_b.manifest().gaps.len(), 1);
    assert!(
        !dir_b
            .exists(&segment_file_name(Lsn(4)))
            .expect("not written")
    );

    // Middle repair WITH expected_digest splits [1..=9] into [1..=3] (pinned to seg1)
    // and [7..=9] (pinned to seg3).
    peer_b
        .install_repaired_segment(&seg2_bytes, Some(seg2_meta.digest))
        .expect("install seg2");
    assert_eq!(peer_b.manifest().gaps.len(), 2);
    assert_eq!(
        peer_b.manifest().gaps[0].end_digest,
        peer_a.manifest().segments[0].digest
    );

    // Forged seg1 is rejected automatically against the pinned left_gap.end_digest!
    let forged_seg1 = build_valid_segment(
        4,
        12,
        GENESIS_DIGEST,
        &[
            (Lsn(1), Timestamp(101), &[0xFF; 10]),
            (Lsn(2), Timestamp(102), &[2u8; 10]),
            (Lsn(3), Timestamp(103), &[3u8; 10]),
        ],
    );
    assert!(matches!(
        peer_b.install_repaired_segment(&forged_seg1, None),
        Err(ArchiveError::RepairRejected(_))
    ));

    // Finish gap healing in reverse order (seg3 then seg1) without expected_digest.
    peer_b
        .install_repaired_segment(&seg3_bytes, None)
        .expect("install seg3");
    assert!(!peer_b.is_whole());
    peer_b
        .install_repaired_segment(&seg1_bytes, None)
        .expect("install seg1");
    assert!(peer_b.is_whole());
    assert!(peer_b.verify_archive(None::<&MemSecondCopy>).is_ok());
    assert_eq!(
        peer_b
            .restore_records(Lsn(1), None::<&MemSecondCopy>)
            .expect("b"),
        peer_a
            .restore_records(Lsn(1), None::<&MemSecondCopy>)
            .expect("a")
    );

    // Corrupt a closed segment locally and heal it in place, preserving local_bytes.
    let bytes_before = peer_b.local_bytes();
    flip_file_bit(dir_b.as_ref(), &segment_file_name(Lsn(4)), 90, 0x04);
    assert!(!peer_b.verify_archive(None::<&MemSecondCopy>).is_ok());
    peer_b
        .install_repaired_segment(&seg2_bytes, None)
        .expect("heal seg2");
    assert_eq!(peer_b.local_bytes(), bytes_before);
    assert!(peer_b.verify_archive(None::<&MemSecondCopy>).is_ok());

    // Evict seg1 to remote, then re-hydrate via install_repaired_segment:
    // verified_remote must stay true.
    let remote = MemSecondCopy::new();
    peer_b.copy_and_verify(Lsn(1), &remote).expect("copy seg1");
    peer_b.evict_local(Lsn(1)).expect("evict seg1");
    assert_eq!(peer_b.local_bytes(), bytes_before - seg1_bytes.len() as u64);
    let hydrated = peer_b
        .install_repaired_segment(&seg1_bytes, None)
        .expect("rehydrate seg1");
    assert!(hydrated.local);
    assert!(hydrated.verified_remote);
    assert_eq!(peer_b.local_bytes(), bytes_before);
}

#[test]
fn simdisk_fail_stop_write_sync_dir_sync_and_storage_full_no_retry() {
    let base_cfg = ArchiveConfig::new(
        0,
        0,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );

    // 1. write_fail -> latches stopped, zero retry.
    let disk_w = SimDisk::new(21, SimClock::new(0));
    let mut arch_w = Archive::open(disk_w.dir("w"), base_cfg).expect("open w");
    disk_w.set_faults(Faults {
        write_fail: (1, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let err = arch_w
        .append(Lsn(1), Timestamp(1), b"hello")
        .expect_err("write must fail");
    assert!(matches!(err, ArchiveError::Io(_)));
    assert!(arch_w.is_stopped());
    assert!(arch_w.stop_reason().is_some());
    let failed_writes = disk_w.stats().failed_writes;
    assert_eq!(failed_writes, 1);
    assert!(
        arch_w
            .append(Lsn(1), Timestamp(1), b"retry")
            .expect_err("must stay stopped")
            .is_stopped()
    );
    assert_eq!(disk_w.stats().failed_writes, failed_writes);

    // 2. sync_fail -> latches stopped, zero retry.
    let disk_s = SimDisk::new(22, SimClock::new(0));
    let mut arch_s = Archive::open(disk_s.dir("s"), base_cfg).expect("open s");
    arch_s
        .append(Lsn(1), Timestamp(1), b"hello")
        .expect("stage");
    disk_s.set_faults(Faults {
        sync_fail: (1, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let err = arch_s.flush_segment().expect_err("sync must fail");
    assert!(matches!(err, ArchiveError::Io(_)));
    assert!(arch_s.is_stopped());
    assert_eq!(disk_s.stats().failed_syncs, 1);
    assert!(arch_s.flush_segment().expect_err("stopped").is_stopped());
    assert_eq!(disk_s.stats().failed_syncs, 1);

    // 3. dir_sync_fail -> latches stopped, zero retry.
    let disk_d = SimDisk::new(23, SimClock::new(0));
    let mut arch_d = Archive::open(disk_d.dir("d"), base_cfg).expect("open d");
    arch_d
        .append(Lsn(1), Timestamp(1), b"hello")
        .expect("stage");
    disk_d.set_faults(Faults {
        dir_sync_fail: (1, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let err = arch_d.flush_segment().expect_err("dir sync must fail");
    assert!(matches!(err, ArchiveError::Io(_)));
    assert!(arch_d.is_stopped());
    assert_eq!(disk_d.stats().failed_dir_syncs, 1);
    assert!(
        arch_d
            .append(Lsn(2), Timestamp(2), b"after")
            .expect_err("stopped")
            .is_stopped()
    );
    assert_eq!(disk_d.stats().failed_dir_syncs, 1);

    // 4. StorageFull via SimDisk::set_room -> ArchiveError::StorageFull + stopped, zero retry.
    let disk_f = SimDisk::new(24, SimClock::new(0));
    let mut arch_f = Archive::open(disk_f.dir("f"), base_cfg).expect("open f");
    disk_f.set_room(Some(10));
    let err = arch_f
        .append(Lsn(1), Timestamp(1), &[0x99; 48])
        .expect_err("out of space");
    assert!(err.is_storage_full());
    assert!(arch_f.is_stopped());
    assert_eq!(disk_f.stats().no_room, 1);
    assert!(
        arch_f
            .append(Lsn(1), Timestamp(1), b"x")
            .expect_err("stopped")
            .is_stopped()
    );
    assert_eq!(disk_f.stats().no_room, 1);

    // 5. create_fail -> latches stopped, zero retry.
    let disk_c = SimDisk::new(25, SimClock::new(0));
    let mut arch_c = Archive::open(disk_c.dir("c"), base_cfg).expect("open c");
    disk_c.set_faults(Faults {
        create_fail: (1, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let err = arch_c
        .append(Lsn(1), Timestamp(1), b"hello")
        .expect_err("create must fail");
    assert!(matches!(err, ArchiveError::Io(_)));
    assert!(arch_c.is_stopped());
    assert_eq!(disk_c.stats().failed_creates, 1);
    assert!(
        arch_c
            .append(Lsn(1), Timestamp(1), b"retry")
            .expect_err("stopped")
            .is_stopped()
    );
    assert_eq!(disk_c.stats().failed_creates, 1);

    // 6. rename_fail -> latches stopped, zero retry.
    let disk_r = SimDisk::new(26, SimClock::new(0));
    let mut arch_r = Archive::open(disk_r.dir("r"), base_cfg).expect("open r");
    arch_r
        .append(Lsn(1), Timestamp(1), b"hello")
        .expect("stage");
    disk_r.set_faults(Faults {
        rename_fail: (1, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let err = arch_r.flush_segment().expect_err("rename must fail");
    assert!(matches!(err, ArchiveError::Io(_)));
    assert!(arch_r.is_stopped());
    assert_eq!(disk_r.stats().failed_renames, 1);
    assert!(arch_r.flush_segment().expect_err("stopped").is_stopped());
    assert_eq!(disk_r.stats().failed_renames, 1);
}

#[test]
fn simdisk_crash_cleanup_orphan_files_and_deterministic_replay() {
    let cfg = ArchiveConfig::new(
        0,
        1,
        CutPolicy {
            max_segment_bytes: 222,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );

    // Reference uncrashed replica.
    let ref_disk = SimDisk::new(30, SimClock::new(0));
    let mut reference = Archive::open(ref_disk.dir("ref"), cfg).expect("open ref");
    for i in 1..=6u64 {
        reference
            .append(Lsn(i), Timestamp(100 + i), &[i as u8; 10])
            .expect("ref append");
    }

    // Crashing replica: closes [1..=3], stages [4..=5] unclosed in .part, plus
    // leaves durable manifest.tmp and orphan seg-00000000000000000099.zra.
    let disk = SimDisk::new(31, SimClock::new(0));
    let dir = disk.dir("crash");
    let mut crashed = Archive::open(Arc::clone(&dir), cfg).expect("open crash");
    for i in 1..=5u64 {
        crashed
            .append(Lsn(i), Timestamp(100 + i), &[i as u8; 10])
            .expect("append");
    }
    assert_eq!(crashed.log_floor(), Lsn(3));
    assert_eq!(crashed.open_record_count(), 2);

    let mut tmp = dir.create(MANIFEST_TMP).expect("create manifest.tmp");
    tmp.write_at(0, b"partial-manifest").expect("write tmp");
    tmp.sync().expect("sync tmp");
    drop(tmp);

    let orphan_name = segment_file_name(Lsn(99));
    let mut orphan = dir.create(&orphan_name).expect("create orphan");
    orphan.write_at(0, b"orphan-seg").expect("write orphan");
    orphan.sync().expect("sync orphan");
    drop(orphan);

    let stale_part = part_file_name(Lsn(77));
    let mut part = dir.create(&stale_part).expect("create stale part");
    part.write_at(0, b"stale-part").expect("write part");
    part.sync().expect("sync part");
    drop(part);
    dir.sync().expect("sync dir before crash");

    drop(crashed);
    drop(dir);
    disk.crash();

    let dir = disk.dir("crash");
    let mut recovered = Archive::open(Arc::clone(&dir), cfg).expect("reopen after crash");
    assert!(!dir.exists(MANIFEST_TMP).expect("tmp cleaned"));
    assert!(!dir.exists(&orphan_name).expect("orphan cleaned"));
    assert!(!dir.exists(&stale_part).expect("stale part cleaned"));
    assert!(
        !dir.exists(&part_file_name(Lsn(4)))
            .expect("open part cleaned")
    );
    assert_eq!(recovered.log_floor(), Lsn(3));

    // Replay from log_floor().next() reproduces exact identical segments and head.
    let start = recovered.log_floor().next().0;
    for i in start..=6u64 {
        recovered
            .append(Lsn(i), Timestamp(100 + i), &[i as u8; 10])
            .expect("replay");
    }
    assert_eq!(
        compare_heads(&recovered.head(), &reference.head()),
        HeadComparison::Equal
    );
    assert_eq!(
        recovered.read_segment_bytes(Lsn(4)).expect("rec seg2"),
        reference.read_segment_bytes(Lsn(4)).expect("ref seg2")
    );

    // Mid-eviction fault: manifest commits local = false BEFORE dir.remove fails.
    // Archive latches stopped, and reopening removes the unreferenced .zra cleanly.
    let remote = MemSecondCopy::new();
    recovered.copy_and_verify(Lsn(1), &remote).expect("copy");
    disk.set_faults(Faults {
        remove_fail: (1, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let evict_err = recovered.evict_local(Lsn(1)).expect_err("remove must fail");
    assert!(matches!(evict_err, ArchiveError::Io(_)));
    assert!(recovered.is_stopped());
    assert!(
        dir.exists(&segment_file_name(Lsn(1)))
            .expect("file still present")
    );

    disk.set_faults(Faults::default());
    drop(recovered);
    drop(dir);
    disk.crash();

    let dir = disk.dir("crash");
    let after_evict = Archive::open(Arc::clone(&dir), cfg).expect("reopen after mid-evict");
    assert!(
        !dir.exists(&segment_file_name(Lsn(1)))
            .expect("evicted file reaped")
    );
    assert!(after_evict.is_whole());
    assert_eq!(after_evict.local_bytes(), 222);
    assert!(after_evict.verify_archive(Some(&remote)).is_ok());
}

#[test]
fn restore_from_lsn_parity_and_head_comparisons() {
    let disk = SimDisk::new(40, SimClock::new(0));
    let cfg = ArchiveConfig::new(
        5,
        2,
        CutPolicy {
            max_segment_bytes: 222,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut a = Archive::open(disk.dir("a"), cfg).expect("open a");
    let mut b = Archive::open(disk.dir("b"), cfg).expect("open b");
    assert_eq!(compare_heads(&a.head(), &b.head()), HeadComparison::Equal);

    for i in 1..=9u64 {
        a.append(Lsn(i), Timestamp(500 + i), &[i as u8; 10])
            .expect("append a");
    }
    for i in 1..=6u64 {
        b.append(Lsn(i), Timestamp(500 + i), &[i as u8; 10])
            .expect("append b");
    }
    assert_eq!(
        compare_heads(&a.head(), &b.head()),
        HeadComparison::Ahead { delta_lsns: 3 }
    );
    assert_eq!(
        compare_heads(&b.head(), &a.head()),
        HeadComparison::Behind { delta_lsns: 3 }
    );

    // Divergent payload at the same last_lsn.
    let mut c = Archive::open(disk.dir("c"), cfg).expect("open c");
    for i in 1..=6u64 {
        let byte = if i == 6 { 0xFF } else { i as u8 };
        c.append(Lsn(i), Timestamp(500 + i), &[byte; 10])
            .expect("append c");
    }
    assert_eq!(
        compare_heads(&b.head(), &c.head()),
        HeadComparison::Diverged
    );

    // Different partition or incarnation -> Diverged.
    let other_part = Archive::open(
        disk.dir("p6"),
        ArchiveConfig {
            partition: 6,
            ..cfg
        },
    )
    .expect("open p6");
    let other_inc = Archive::open(
        disk.dir("i9"),
        ArchiveConfig {
            incarnation: 9,
            ..cfg
        },
    )
    .expect("open i9");
    assert_eq!(
        compare_heads(&a.head(), &other_part.head()),
        HeadComparison::Diverged
    );
    assert_eq!(
        compare_heads(&a.head(), &other_inc.head()),
        HeadComparison::Diverged
    );

    // Evict segment 1 ([1..=3]) to remote while keeping [4..=6] and [7..=9] local.
    let remote = MemSecondCopy::new();
    a.copy_and_verify(Lsn(1), &remote).expect("copy");
    a.evict_local(Lsn(1)).expect("evict");

    let all_from_zero = a.restore_records(Lsn::ZERO, Some(&remote)).expect("from 0");
    let all_from_one = a.restore_records(Lsn(1), Some(&remote)).expect("from 1");
    assert_eq!(all_from_zero.len(), 9);
    assert_eq!(all_from_zero, all_from_one);

    // Mid-segment start inside evicted segment (LSN 2..=9).
    let from_two = a.restore_records(Lsn(2), Some(&remote)).expect("from 2");
    assert_eq!(from_two.len(), 8);
    assert_eq!(from_two[0].position.lsn, Lsn(2));
    assert_eq!(from_two[7].position.lsn, Lsn(9));

    // Exact local boundary (LSN 4..=9) does not even need remote!
    let from_four = a
        .restore_records(Lsn(4), None::<&MemSecondCopy>)
        .expect("from 4 local only");
    assert_eq!(from_four.len(), 6);
    assert_eq!(from_four[0].position.lsn, Lsn(4));

    // Past end returns empty.
    assert!(
        a.restore_records(Lsn(100), None::<&MemSecondCopy>)
            .expect("past end")
            .is_empty()
    );
}

#[test]
fn streaming_verify_large_payload_over_64kib_buffer() {
    let disk = SimDisk::new(50, SimClock::new(0));
    let dir = disk.dir("large");
    let payload_len = STREAM_READ_BUF_LEN * 2 + 19_123;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| (i.wrapping_mul(17) ^ (i >> 8)) as u8)
        .collect();

    let cfg = ArchiveConfig::new(
        0,
        0,
        CutPolicy {
            max_segment_bytes: 1024 * 1024,
            max_segment_age_ns: 0,
        },
        4 * 1024 * 1024,
    );
    let mut archive = Archive::open(Arc::clone(&dir), cfg).expect("open");
    archive
        .append(Lsn(1), Timestamp(42), &payload)
        .expect("append large");
    archive.flush_segment().expect("flush");

    let rep = archive.verify_archive(None::<&MemSecondCopy>);
    assert!(rep.is_ok());
    assert_eq!(rep.segments_checked, 1);

    let restored = archive
        .restore_records(Lsn(1), None::<&MemSecondCopy>)
        .expect("restore large");
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].payload, payload);

    // Flip a single bit past the second 64 KiB chunk.
    flip_file_bit(
        dir.as_ref(),
        &segment_file_name(Lsn(1)),
        STREAM_READ_BUF_LEN * 2 + 500,
        0x08,
    );
    let bad = archive.verify_archive(None::<&MemSecondCopy>);
    assert_eq!(bad.damage.len(), 1);
    assert_eq!(bad.damage[0].kind, DamageKind::DigestMismatch);

    // restore_each must fail closed and deliver zero records.
    let mut seen = 0usize;
    let err = archive
        .restore_each(Lsn(1), None::<&MemSecondCopy>, |_| {
            seen += 1;
            Ok(())
        })
        .expect_err("must fail on corrupt large segment");
    assert!(matches!(err, ArchiveError::DigestMismatch { .. }));
    assert_eq!(seen, 0);
}

#[test]
fn open_failure_preserves_temp_and_part_files() {
    let disk = SimDisk::new(60, SimClock::new(0));
    let good_cfg = ArchiveConfig::new(
        1,
        2,
        CutPolicy {
            max_segment_bytes: 512,
            max_segment_age_ns: 100,
        },
        1024 * 1024,
    );
    let part_name = part_file_name(Lsn(99));

    let plant_temps = |dir: &dyn Dir| {
        let mut tmp = dir.create(MANIFEST_TMP).expect("create manifest.tmp");
        tmp.write_at(0, b"staged-manifest").expect("write tmp");
        tmp.sync().expect("sync tmp");
        drop(tmp);
        let mut part = dir.create(&part_name).expect("create part");
        part.write_at(0, b"staged-part").expect("write part");
        part.sync().expect("sync part");
        drop(part);
        dir.sync().expect("sync dir");
    };

    // (a) Wrong partition / incarnation / cut_policy must not remove temps.
    let dir_cfg = disk.dir("wrong-cfg");
    drop(Archive::open(Arc::clone(&dir_cfg), good_cfg).expect("init"));
    plant_temps(dir_cfg.as_ref());

    for bad in [
        ArchiveConfig {
            partition: 9,
            ..good_cfg
        },
        ArchiveConfig {
            incarnation: 9,
            ..good_cfg
        },
        ArchiveConfig {
            cut_policy: CutPolicy {
                max_segment_bytes: 1024,
                max_segment_age_ns: 100,
            },
            ..good_cfg
        },
    ] {
        assert!(matches!(
            Archive::open(Arc::clone(&dir_cfg), bad),
            Err(ArchiveError::Config(_))
        ));
        assert!(dir_cfg.exists(MANIFEST_TMP).expect("tmp kept"));
        assert!(dir_cfg.exists(&part_name).expect("part kept"));
    }

    // Matching config succeeds and cleans both temps.
    drop(Archive::open(Arc::clone(&dir_cfg), good_cfg).expect("reopen good"));
    assert!(!dir_cfg.exists(MANIFEST_TMP).expect("tmp removed"));
    assert!(!dir_cfg.exists(&part_name).expect("part removed"));

    // (b) Corrupt manifest.zrm must not remove temps.
    plant_temps(dir_cfg.as_ref());
    flip_file_bit(dir_cfg.as_ref(), MANIFEST_FILE, 12, 0x01);
    assert!(matches!(
        Archive::open(Arc::clone(&dir_cfg), good_cfg),
        Err(ArchiveError::Corrupt(_))
    ));
    assert!(dir_cfg.exists(MANIFEST_TMP).expect("tmp kept on corrupt"));
    assert!(dir_cfg.exists(&part_name).expect("part kept on corrupt"));

    // (c) Missing manifest.zrm alongside an orphan .zra must not remove temps.
    let dir_orphan = disk.dir("orphan-zra");
    let seg = build_valid_segment(1, 2, GENESIS_DIGEST, &[(Lsn(1), Timestamp(1), b"a")]);
    let mut f = dir_orphan
        .create(&segment_file_name(Lsn(1)))
        .expect("create seg");
    f.write_at(0, &seg).expect("write seg");
    f.sync().expect("sync seg");
    drop(f);
    plant_temps(dir_orphan.as_ref());
    assert!(matches!(
        Archive::open(Arc::clone(&dir_orphan), good_cfg),
        Err(ArchiveError::Corrupt(_))
    ));
    assert!(dir_orphan.exists(MANIFEST_TMP).expect("tmp kept on orphan"));
    assert!(dir_orphan.exists(&part_name).expect("part kept on orphan"));
}

#[test]
fn unauthenticated_gap_repairs_rejected_without_expected_digest() {
    let disk = SimDisk::new(61, SimClock::new(0));
    let cfg = ArchiveConfig::new(
        4,
        12,
        CutPolicy {
            max_segment_bytes: 222,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut source = Archive::open(disk.dir("src"), cfg).expect("open src");
    for i in 1..=9u64 {
        source
            .append(Lsn(i), Timestamp(100 + i), &[i as u8; 10])
            .expect("append src");
    }
    let seg1 = source.read_segment_bytes(Lsn(1)).expect("seg1");
    let seg1_digest = source.manifest().segments[0].digest;
    let seg3_digest = source.manifest().segments[2].digest;

    // (a) Forged (and even genuine) left-edge forward split with expected_digest = None.
    let dir_a = disk.dir("case-a");
    let mut arch_a = Archive::open(Arc::clone(&dir_a), cfg).expect("open a");
    arch_a
        .record_gap_with_head(Lsn(1), Lsn(9), Some(seg3_digest))
        .expect("gap 1..=9");
    let forged_seg1 = build_valid_segment(
        4,
        12,
        GENESIS_DIGEST,
        &[
            (Lsn(1), Timestamp(101), &[0xEE; 10]),
            (Lsn(2), Timestamp(102), &[2u8; 10]),
            (Lsn(3), Timestamp(103), &[3u8; 10]),
        ],
    );
    assert!(matches!(
        arch_a.install_repaired_segment(&forged_seg1, None),
        Err(ArchiveError::RepairRejected(_))
    ));
    assert!(matches!(
        arch_a.install_repaired_segment(&seg1, None),
        Err(ArchiveError::RepairRejected(_))
    ));
    assert!(!dir_a.exists(&segment_file_name(Lsn(1))).expect("no file"));
    assert!(!arch_a.is_stopped());
    // Explicit expected_digest allows authenticated forward repair.
    arch_a
        .install_repaired_segment(&seg1, Some(seg1_digest))
        .expect("authenticated forward repair");

    // (b) Forged unanchored right-edge repair when gap.end_digest == GENESIS_DIGEST.
    let dir_b = disk.dir("case-b");
    let mut arch_b = Archive::open(Arc::clone(&dir_b), cfg).expect("open b");
    arch_b.record_gap(Lsn(1), Lsn(3)).expect("unknown gap");
    assert!(matches!(
        arch_b.install_repaired_segment(&forged_seg1, None),
        Err(ArchiveError::RepairRejected(_))
    ));
    assert!(!dir_b.exists(&segment_file_name(Lsn(1))).expect("no file"));
    assert!(!arch_b.is_stopped());

    // (c) Forged post-unknown-gap left-edge repair with expected_digest = None.
    let dir_c = disk.dir("case-c");
    let mut arch_c = Archive::open(Arc::clone(&dir_c), cfg).expect("open c");
    arch_c.record_gap(Lsn(1), Lsn(3)).expect("unknown gap1");
    arch_c
        .record_gap_with_head(Lsn(4), Lsn(9), Some(seg3_digest))
        .expect("anchored gap2");
    let forged_seg2 = build_valid_segment(
        4,
        12,
        [0xAA; 32],
        &[
            (Lsn(4), Timestamp(104), &[0xEE; 10]),
            (Lsn(5), Timestamp(105), &[5u8; 10]),
            (Lsn(6), Timestamp(106), &[6u8; 10]),
        ],
    );
    assert!(matches!(
        arch_c.install_repaired_segment(&forged_seg2, None),
        Err(ArchiveError::RepairRejected(_))
    ));
    assert!(!dir_c.exists(&segment_file_name(Lsn(4))).expect("no file"));
    assert!(!arch_c.is_stopped());
}

#[test]
fn flush_segment_pre_io_generation_overflow_keeps_open_segment() {
    let disk = SimDisk::new(62, SimClock::new(0));
    let dir = disk.dir("gen-max");
    let cfg = ArchiveConfig::new(
        0,
        0,
        CutPolicy {
            max_segment_bytes: 512,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let max_manifest = Manifest {
        partition: 0,
        incarnation: 0,
        cut_policy: cfg.cut_policy,
        generation: u64::MAX,
        sealed: SealedPrefix::default(),
        segments: Vec::new(),
        gaps: Vec::new(),
    };
    let encoded = encode_manifest(&max_manifest).expect("encode max manifest");
    let mut file = dir.create(MANIFEST_FILE).expect("create manifest");
    file.write_at(0, &encoded).expect("write manifest");
    file.sync().expect("sync manifest");
    drop(file);
    dir.sync().expect("sync dir");

    let mut archive = Archive::open(dir, cfg).expect("open at u64::MAX gen");
    assert_eq!(
        archive
            .append(Lsn(1), Timestamp(10), b"staged")
            .expect("stage record 1"),
        0
    );
    assert_eq!(archive.open_record_count(), 1);
    assert!(matches!(
        archive.flush_segment(),
        Err(ArchiveError::Config(_))
    ));
    // Open segment remains intact and archive is not latched stopped.
    assert_eq!(archive.open_record_count(), 1);
    assert_eq!(archive.expected_next_lsn(), Some(Lsn(2)));
    assert!(!archive.is_stopped());
}

#[test]
fn unknown_head_gap_rejects_zero_sentinel_and_blocks_append_until_filled() {
    let disk = SimDisk::new(63, SimClock::new(0));
    let cfg = ArchiveConfig::new(
        2,
        7,
        CutPolicy {
            max_segment_bytes: 222,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut peer = Archive::open(disk.dir("peer"), cfg).expect("open peer");
    for i in 1..=6u64 {
        peer.append(Lsn(i), Timestamp(100 + i), &[i as u8; 10])
            .expect("append peer");
    }
    let seg1 = peer.read_segment_bytes(Lsn(1)).expect("seg1");
    let seg1_digest = peer.manifest().segments[0].digest;

    let dir = disk.dir("member");
    let mut member = Archive::open(Arc::clone(&dir), cfg).expect("open member");

    // Passing Some(GENESIS_DIGEST) explicitly is rejected.
    assert!(matches!(
        member.record_gap_with_head(Lsn(1), Lsn(3), Some(GENESIS_DIGEST)),
        Err(ArchiveError::Config(_))
    ));
    assert!(member.manifest().gaps.is_empty());
    assert!(!member.is_stopped());

    // Trailing unknown-head gap refuses append without creating a .part file.
    member.record_gap(Lsn(1), Lsn(3)).expect("record gap");
    assert!(matches!(
        member.append(Lsn(4), Timestamp(104), &[4u8; 10]),
        Err(ArchiveError::Config(_))
    ));
    assert!(!dir.exists(&part_file_name(Lsn(4))).expect("no part"));
    assert!(!member.is_stopped());

    // Backfilling the trailing gap restores chain head and unblocks append.
    member
        .install_repaired_segment(&seg1, Some(seg1_digest))
        .expect("backfill seg1");
    for i in 4..=6u64 {
        member
            .append(Lsn(i), Timestamp(100 + i), &[i as u8; 10])
            .expect("append after backfill");
    }
    assert_eq!(
        compare_heads(&member.head(), &peer.head()),
        HeadComparison::Equal
    );

    // Trailing unknown-head gap after a closed segment also blocks append.
    member
        .record_gap(Lsn(7), Lsn(9))
        .expect("record second unknown gap");
    assert!(matches!(
        member.append(Lsn(10), Timestamp(110), &[10u8; 10]),
        Err(ArchiveError::Config(_))
    ));
    assert!(!member.is_stopped());
}

#[test]
fn buffered_seq_reader_handles_many_records_crossing_64kib_boundaries() {
    let disk = SimDisk::new(64, SimClock::new(0));
    let dir = disk.dir("many");
    let cfg = ArchiveConfig::new(
        0,
        1,
        CutPolicy {
            max_segment_bytes: 4 * 1024 * 1024,
            max_segment_age_ns: 0,
        },
        8 * 1024 * 1024,
    );
    let mut archive = Archive::open(Arc::clone(&dir), cfg).expect("open");
    // 2,000 records * (20 + 67) = 174,000 B (> 2.6 * 64 KiB buffer, splitting
    // record headers and payloads across multiple buffer refills).
    let count = 2_000u64;
    for i in 1..=count {
        let mut payload = vec![(i.wrapping_mul(13) & 0xff) as u8; 67];
        payload[..8].copy_from_slice(&i.to_le_bytes());
        assert_eq!(
            archive
                .append(Lsn(i), Timestamp(1_000 + i), &payload)
                .expect("append"),
            0
        );
    }
    let meta = archive
        .flush_segment()
        .expect("flush")
        .expect("closed segment");
    assert!(meta.byte_len > (STREAM_READ_BUF_LEN as u64) * 2);

    let rep = archive.verify_archive(None::<&MemSecondCopy>);
    assert!(rep.is_ok());
    assert_eq!(rep.segments_checked, 1);
    assert_eq!(rep.bytes_checked, meta.byte_len);

    // Full restore and mid-segment restore (exercising skip_exact across refills).
    let all = archive
        .restore_records(Lsn(1), None::<&MemSecondCopy>)
        .expect("restore all");
    assert_eq!(all.len(), count as usize);
    assert_eq!(all[0].position.lsn, Lsn(1));
    assert_eq!(all[1999].position.lsn, Lsn(2_000));

    let tail = archive
        .restore_records(Lsn(1_500), None::<&MemSecondCopy>)
        .expect("restore tail");
    assert_eq!(tail.len(), 501);
    for (idx, rec) in tail.iter().enumerate() {
        let expected_lsn = 1_500 + idx as u64;
        assert_eq!(rec.position.lsn, Lsn(expected_lsn));
        assert_eq!(rec.timestamp, Timestamp(1_000 + expected_lsn));
        assert_eq!(&rec.payload[..8], &expected_lsn.to_le_bytes());
    }
}

#[test]
fn reconcile_log_first_discards_open_part_coalesces_trailing_gap_and_installs_straddling_segment() {
    let disk = SimDisk::new(66, SimClock::new(0));
    // 132 overhead + 3 * (20 + 10) = 222 B per 3-record segment.
    let cfg = ArchiveConfig::new(
        7,
        3,
        CutPolicy {
            max_segment_bytes: 222,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );

    let mut source = Archive::open(disk.dir("src"), cfg).expect("open src");
    for i in 1..=15u64 {
        source
            .append(Lsn(i), Timestamp(1_000 + i), &[i as u8; 10])
            .expect("append src");
    }
    assert_eq!(source.manifest().segments.len(), 5);

    let dir_b = disk.dir("backup");
    let mut backup = Archive::open(Arc::clone(&dir_b), cfg).expect("open backup");
    // Close seg 1 (1..=3) and stage LSN 4 into an open `.part`.
    for i in 1..=4u64 {
        backup
            .append(Lsn(i), Timestamp(1_000 + i), &[i as u8; 10])
            .expect("append backup");
    }
    assert_eq!(backup.manifest().segments.len(), 1);
    assert_eq!(backup.open_record_count(), 1);
    assert!(dir_b.exists(&part_file_name(Lsn(4))).expect("part exists"));

    // `log_first <= expected_next_lsn()` (LSN 5) is a no-op and preserves the open `.part`.
    assert!(
        !backup
            .reconcile_log_first(Lsn(1))
            .expect("reconcile LSN 1 no-op")
    );
    assert!(
        !backup
            .reconcile_log_first(Lsn(5))
            .expect("reconcile LSN 5 no-op")
    );
    assert_eq!(backup.open_record_count(), 1);
    assert!(dir_b.exists(&part_file_name(Lsn(4))).expect("part kept"));

    // Snapshot releases WAL through LSN 8 (`log_first = LSN 9`): discards `.part` at 4
    // and records trailing unknown gap `4..=8`.
    assert!(
        backup
            .reconcile_log_first(Lsn(9))
            .expect("reconcile LSN 9 records gap")
    );
    assert_eq!(backup.open_record_count(), 0);
    assert!(
        !dir_b
            .exists(&part_file_name(Lsn(4)))
            .expect("part discarded")
    );
    assert_eq!(
        backup.manifest().gaps,
        vec![GapSpan {
            first_lsn: Lsn(4),
            last_lsn: Lsn(8),
            end_digest: GENESIS_DIGEST,
        }]
    );

    // Second snapshot install releases through LSN 11 (`log_first = LSN 12`, straddling
    // peer segment 4 = `10..=12`): coalesces in place to `4..=11`.
    assert!(
        backup
            .reconcile_log_first(Lsn(12))
            .expect("reconcile LSN 12 coalesces")
    );
    assert_eq!(
        backup.manifest().gaps,
        vec![GapSpan {
            first_lsn: Lsn(4),
            last_lsn: Lsn(11),
            end_digest: GENESIS_DIGEST,
        }]
    );
    assert!(backup.manifest().has_trailing_unknown_gap());

    let seg4_bytes = source.read_segment_bytes(Lsn(10)).expect("seg4 bytes");
    let seg4_meta = source.manifest().segments[3];
    assert_eq!(
        (seg4_meta.first_lsn, seg4_meta.last_lsn),
        (Lsn(10), Lsn(12))
    );

    // Unauthenticated straddling install (`expected_digest = None`) is rejected.
    assert!(matches!(
        backup.install_repaired_segment(&seg4_bytes, None),
        Err(ArchiveError::RepairRejected(_))
    ));
    // Forged non-genesis segment with zero `prev_digest` is rejected even when digest is supplied.
    let forged_zero_prev = build_valid_segment(
        7,
        3,
        GENESIS_DIGEST,
        &[
            (Lsn(10), Timestamp(1_010), &[10u8; 10]),
            (Lsn(11), Timestamp(1_011), &[11u8; 10]),
            (Lsn(12), Timestamp(1_012), &[12u8; 10]),
        ],
    );
    let forged_verified =
        verify_segment_bytes(&forged_zero_prev, Some(7), Some(3)).expect("valid framing");
    assert!(matches!(
        backup.install_repaired_segment(&forged_zero_prev, Some(forged_verified.trailer.digest)),
        Err(ArchiveError::RepairRejected(_))
    ));

    // Authenticated straddling install (`Some(seg4_meta.digest)`) anchors left gap `4..=9`
    // to `seg3.digest`, clears `has_trailing_unknown_gap`, and advances `expected_next_lsn` to 13.
    let installed4 = backup
        .install_repaired_segment(&seg4_bytes, Some(seg4_meta.digest))
        .expect("straddling install");
    assert_eq!(installed4.first_lsn, Lsn(10));
    assert_eq!(installed4.last_lsn, Lsn(12));
    assert!(!backup.manifest().has_trailing_unknown_gap());
    assert_eq!(backup.expected_next_lsn(), Some(Lsn(13)));
    assert_eq!(
        backup.manifest().gaps,
        vec![GapSpan {
            first_lsn: Lsn(4),
            last_lsn: Lsn(9),
            end_digest: source.manifest().segments[2].digest,
        }]
    );

    // Live appends resume immediately at LSN 13..=15 with identical chain digest to `source`
    // even before `4..=9` finishes backfilling!
    for i in 13..=15u64 {
        backup
            .append(Lsn(i), Timestamp(1_000 + i), &[i as u8; 10])
            .expect("append post-straddle");
    }
    assert_eq!(backup.log_floor(), Lsn(15));
    assert_eq!(
        compare_heads(&backup.head(), &source.head()),
        HeadComparison::Equal
    );
    assert!(!backup.is_whole());

    // Reverse-order backfill of `7..=9` and `4..=6` succeeds from the anchored right edge.
    let seg3_bytes = source.read_segment_bytes(Lsn(7)).expect("seg3 bytes");
    let seg2_bytes = source.read_segment_bytes(Lsn(4)).expect("seg2 bytes");
    backup
        .install_repaired_segment(&seg3_bytes, None)
        .expect("backfill seg3");
    backup
        .install_repaired_segment(&seg2_bytes, None)
        .expect("backfill seg2");
    assert!(backup.is_whole());
    assert!(backup.verify_archive(None::<&MemSecondCopy>).is_ok());
}

#[test]
fn paged_manifest_upgrades_one_million_v1_archive_and_exceeds_one_million_segments_with_bounded_manifest()
 {
    let disk = SimDisk::new(77, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let dir = disk.dir("million");
    // 132 overhead + (20 + 8) = 160 B exact 1-record segment.
    let cut = CutPolicy {
        max_segment_bytes: 160,
        max_segment_age_ns: 0,
    };
    let cfg = ArchiveConfig::new(3, 11, cut, 64 << 20);

    // Build a valid 0.3.1 v1 manifest at the old 1,000,000-segment hard ceiling
    // (evicted verified-remote history) so opening and appending past 1,000,000
    // exercises both v1 -> v2 paged upgrade and > 1,000,000 segment operation.
    let base_count = MAX_MANIFEST_SEGMENTS;
    let mut segments = Vec::with_capacity(base_count);
    let mut prev_digest = GENESIS_DIGEST;
    for i in 1..=(base_count as u64) {
        let mut digest = [0u8; 32];
        digest[0..8].copy_from_slice(&i.to_le_bytes());
        digest[8..16].copy_from_slice(&i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        digest[31] = 0xA5;
        segments.push(SegmentMeta {
            first_lsn: Lsn(i),
            last_lsn: Lsn(i),
            record_count: 1,
            byte_len: 160,
            first_timestamp: Timestamp(10_000 + i),
            last_timestamp: Timestamp(10_000 + i),
            prev_digest,
            digest,
            local: false,
            verified_remote: true,
        });
        prev_digest = digest;
    }
    let v1_manifest = Manifest {
        partition: 3,
        incarnation: 11,
        cut_policy: cut,
        generation: base_count as u64,
        sealed: SealedPrefix::default(),
        segments,
        gaps: Vec::new(),
    };
    let v1_bytes = encode_manifest(&v1_manifest).expect("encode 1M v1 manifest");
    let mut mf = dir.create(MANIFEST_FILE).expect("create v1 manifest");
    mf.write_at(0, &v1_bytes).expect("write v1 manifest");
    mf.sync().expect("sync v1 manifest");
    drop(mf);
    dir.sync().expect("sync dir");

    let mut archive = Archive::open(Arc::clone(&dir), cfg).expect("open 1M v1 archive");
    assert_eq!(archive.head().segment_count, base_count);

    // Append 150 more 1-record segments past 1,000,000 -> total 1,000,150 segments!
    let extra = 150u64;
    let remote = MemSecondCopy::new();
    for offset in 1..=extra {
        let lsn = (base_count as u64) + offset;
        let closed = archive
            .append(Lsn(lsn), Timestamp(10_000 + lsn), &lsn.to_le_bytes())
            .expect("append past 1,000,000 segments");
        assert_eq!(closed, 1);
    }

    let expected_total = base_count + (extra as usize);
    assert!(expected_total > 1_000_000);
    assert_eq!(archive.head().segment_count, expected_total);
    assert_eq!(archive.head().last_lsn, Lsn(expected_total as u64));
    assert!(archive.is_whole());

    // Active `manifest.zrm` must stay bounded <= 8 KiB instead of rewriting 113+ MiB!
    let active_len = dir
        .open(MANIFEST_FILE)
        .expect("open active manifest")
        .len()
        .expect("active manifest len");
    assert!(
        active_len <= 8 * 1024,
        "active manifest.zrm must stay <= 8 KiB, got {active_len} bytes"
    );

    // Upload and evict a segment that has already spilled into a sealed manifest page
    // (`base_count + 1`, since 150 > 64 active tail entries) and verify local_bytes accounting.
    let spilled_lsn = Lsn((base_count as u64) + 1);
    archive
        .copy_and_verify(spilled_lsn, &remote)
        .expect("copy_and_verify spilled segment");
    let freed = archive
        .evict_local(spilled_lsn)
        .expect("evict_local spilled segment");
    assert_eq!(freed, 160);
    assert_eq!(archive.local_bytes(), (extra - 1) * 160);

    // Reopen from disk, verify full 1,000,150-segment chain, and restore tail records
    // (including re-reading the evicted spilled segment from `remote`).
    drop(archive);
    let reopened = Archive::open(Arc::clone(&dir), cfg).expect("reopen >1M paged archive");
    assert_eq!(reopened.head().segment_count, expected_total);
    assert_eq!(reopened.local_bytes(), (extra - 1) * 160);
    assert!(reopened.is_whole());

    let report = reopened.verify_archive(None::<&MemSecondCopy>);
    assert!(report.is_ok(), "verify report failed: {:?}", report.damage);
    assert_eq!(report.segments_checked, (extra - 1) as usize);
    assert_eq!(report.remote_only_unchecked, base_count + 1);

    let restored = reopened
        .restore_records(spilled_lsn, Some(&remote))
        .expect("restore tail across sealed page and active manifest");
    assert_eq!(restored.len(), extra as usize);
    assert_eq!(restored[0].position.lsn, spilled_lsn);
    assert_eq!(
        restored.last().unwrap().position.lsn,
        Lsn(expected_total as u64)
    );
}

#[test]
fn two_tier_paged_manifest_rolls_over_pages_survives_mid_coalesce_leftovers_and_flags_page_damage()
{
    let clock = SimClock::new(0);
    let disk = SimDisk::new(81, clock);
    let dir = disk.dir("paged-rollover");
    let cut = CutPolicy {
        max_segment_bytes: 160,
        max_segment_age_ns: 0,
    };
    let cfg = ArchiveConfig::new(5, 21, cut, 64 << 20);

    // Canonical encoding invariant: v2 header with `sealed.segment_count == 0` must be rejected.
    let mut non_canonical_v2 = vec![0u8; MANIFEST_V2_HEADER_LEN + MANIFEST_TRAILER_LEN];
    non_canonical_v2[0..8].copy_from_slice(&MANIFEST_MAGIC);
    non_canonical_v2[8..12].copy_from_slice(&MANIFEST_VERSION_V2.to_le_bytes());
    non_canonical_v2[24..32].copy_from_slice(&160u64.to_le_bytes());
    let body_end = non_canonical_v2.len() - MANIFEST_TRAILER_LEN;
    let digest: Digest = Sha256::digest(&non_canonical_v2[..body_end]).into();
    non_canonical_v2[body_end..].copy_from_slice(&digest);
    assert!(matches!(
        decode_manifest(&non_canonical_v2),
        Err(ArchiveError::Corrupt(_))
    ));

    // Append 2,180 1-record segments from scratch -> rolls over two 1,024-entry sealed pages
    // (`1..=1024`, `1025..=2048`), coalesces a third sealed page (`2049..=2176`), and keeps a
    // small active tail (`2177..=2180`) in `manifest.zrm`.
    let mut archive = Archive::open(Arc::clone(&dir), cfg).expect("open empty archive");
    let total = 2_180u64;
    for lsn in 1..=total {
        let closed = archive
            .append(Lsn(lsn), Timestamp(5_000 + lsn), &lsn.to_le_bytes())
            .expect("append segment");
        assert_eq!(closed, 1);
    }
    assert_eq!(archive.head().segment_count, total as usize);
    assert_eq!(archive.sealed_pages().len(), 3);
    assert_eq!(archive.sealed_pages()[0].first_lsn, Lsn(1));
    assert_eq!(archive.sealed_pages()[0].last_lsn, Lsn(1_024));
    assert_eq!(archive.sealed_pages()[1].first_lsn, Lsn(1_025));
    assert_eq!(archive.sealed_pages()[1].last_lsn, Lsn(2_048));
    assert_eq!(archive.sealed_pages()[2].first_lsn, Lsn(2_049));

    let page0_name = archive.sealed_pages()[0].file_name.clone();
    let page0_bytes = read_raw_file(dir.as_ref(), &page0_name);
    let decoded_page0 = decode_manifest_page(&page0_bytes).expect("decode sealed page 0");
    assert_eq!(decoded_page0.segments.len(), 1_024);

    // An already-open archive's `verify_archive` must catch bit-rot inside a sealed page.
    flip_file_bit(dir.as_ref(), &page0_name, 32, 0x01);
    let bad_report = archive.verify_archive(None::<&MemSecondCopy>);
    assert!(!bad_report.is_ok());
    assert!(
        bad_report
            .damage
            .iter()
            .any(|d| d.kind == DamageKind::Corrupt),
        "expected Corrupt damage on corrupt mpage, got {:?}",
        bad_report.damage
    );
    drop(archive);

    // `Archive::open` on a directory with a corrupt `mpage-*.zrm` must fail closed BEFORE
    // deleting `.part`, `manifest.tmp`, or `mpage.tmp` crash artifacts.
    let staged_part = part_file_name(Lsn(total + 1));
    for temp_name in [staged_part.as_str(), MANIFEST_TMP, MANIFEST_PAGE_TMP] {
        let mut tf = dir.create(temp_name).expect("create staging file");
        tf.write_at(0, b"preserve-on-failed-open").expect("write");
        tf.sync().expect("sync");
    }
    assert!(matches!(
        Archive::open(Arc::clone(&dir), cfg),
        Err(ArchiveError::Corrupt(_))
    ));
    for temp_name in [staged_part.as_str(), MANIFEST_TMP, MANIFEST_PAGE_TMP] {
        assert!(
            dir.exists(temp_name).expect("exists"),
            "{temp_name} must be preserved when Archive::open fails"
        );
    }

    // Restore valid `page0_bytes` and also plant a superseded pre-coalesce page file
    // (`mpage-00000000000000002049-00000000000000002112.zrm`); `Archive::open` must succeed,
    // sweep both `mpage.tmp` and the superseded page file, and restore cleanly from page 2.
    overwrite_raw_file(dir.as_ref(), &page0_name, &page0_bytes);
    let superseded_page = manifest_page_file_name(Lsn(2_049), Lsn(2_112));
    {
        let mut sf = dir
            .create(&superseded_page)
            .expect("create superseded page");
        sf.write_at(0, b"stale-coalesced-page").expect("write");
        sf.sync().expect("sync");
    }
    dir.sync().expect("sync dir");

    let reopened = Archive::open(Arc::clone(&dir), cfg).expect("reopen clean paged archive");
    assert!(!dir.exists(MANIFEST_PAGE_TMP).expect("exists"));
    assert!(!dir.exists(&superseded_page).expect("exists"));
    let clean_report = reopened.verify_archive(None::<&MemSecondCopy>);
    assert!(clean_report.is_ok(), "{:?}", clean_report.damage);

    let restored = reopened
        .restore_records(Lsn(1_500), None::<&MemSecondCopy>)
        .expect("restore from middle of sealed page 2");
    assert_eq!(restored.len(), (total - 1_500 + 1) as usize);
    assert_eq!(restored[0].position.lsn, Lsn(1_500));
    assert_eq!(restored.last().unwrap().position.lsn, Lsn(total));
}

#[test]
fn second_copy_worm_listing_manifest_upload_and_key_parsing() {
    let disk = SimDisk::new(302, SimClock::new(0));
    let src_dir = disk.dir("src");
    let sc_dir = disk.dir("sc");
    let cfg = ArchiveConfig::new(
        3,
        7,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );

    let mut arch = Archive::open(Arc::clone(&src_dir), cfg).expect("open");
    for i in 1..=3u64 {
        arch.append(Lsn(i), Timestamp(i * 10), &[i as u8; 48])
            .expect("append");
    }

    let mem = MemSecondCopy::new();
    let dir_sc = DirSecondCopy::new(Arc::clone(&sc_dir));

    let k1 = arch.copy_and_verify(Lsn(1), &mem).expect("copy 1 mem");
    let k2 = arch.copy_and_verify(Lsn(2), &mem).expect("copy 2 mem");
    let k3 = arch.copy_and_verify(Lsn(3), &mem).expect("copy 3 mem");
    assert_eq!(
        mem.len(),
        3,
        "manifest must not count in MemSecondCopy::len"
    );
    assert_eq!(mem.list(3).expect("list mem"), vec![k1, k2, k3]);
    assert!(mem.list(9).expect("list empty partition").is_empty());

    // Strict key parsing round-trip and rejections.
    assert_eq!(
        SecondCopyKey::parse_object_name(&k1.object_name()),
        Some(k1)
    );
    assert!(SecondCopyKey::parse_object_name("p000003/manifest.zrm").is_none());
    assert!(SecondCopyKey::parse_object_name("p0000003/seg-00000000000000000001-00.zra").is_none());
    let upper = k1.object_name().replace("a", "A");
    if upper != k1.object_name() {
        assert!(SecondCopyKey::parse_object_name(&upper).is_none());
    }

    // Remote-normalized manifest marks verified_remote entries as local = false.
    let remote_m_bytes = mem
        .get_manifest(3)
        .expect("get_manifest")
        .expect("manifest uploaded");
    let remote_m = decode_manifest(&remote_m_bytes).expect("decode remote manifest");
    assert_eq!(remote_m.segments.len(), 3);
    assert!(
        remote_m
            .segments
            .iter()
            .all(|s| !s.local && s.verified_remote)
    );

    // WORM enforcement on MemSecondCopy: identical re-put ok, differing bytes fail.
    let seg1_bytes = mem.get(&k1).expect("get seg1");
    mem.put(&k1, &seg1_bytes).expect("idempotent re-put");
    let mut bad = seg1_bytes.clone();
    bad[SEGMENT_HEADER_LEN] ^= 0x01;
    assert!(matches!(
        mem.put(&k1, &bad),
        Err(ArchiveError::SecondCopy(_))
    ));
    assert_eq!(mem.get(&k1).expect("unchanged"), seg1_bytes);

    // Same WORM and manifest behavior on DirSecondCopy.
    for (k, bytes) in [
        (k1, mem.get(&k1).unwrap()),
        (k2, mem.get(&k2).unwrap()),
        (k3, mem.get(&k3).unwrap()),
    ] {
        dir_sc.put(&k, &bytes).expect("dir put");
        dir_sc.put(&k, &bytes).expect("dir idempotent re-put");
        let mut altered = bytes.clone();
        altered[SEGMENT_HEADER_LEN] ^= 0x02;
        assert!(matches!(
            dir_sc.put(&k, &altered),
            Err(ArchiveError::SecondCopy(_))
        ));
    }
    assert_eq!(dir_sc.list(3).expect("dir list"), vec![k1, k2, k3]);
    assert!(dir_sc.list(4).expect("dir list missing").is_empty());

    // Monotonic put_manifest refuses regressing from 3 segments back to 1 segment.
    let mut stale_arch_dir = disk.dir("stale");
    let mut stale = Archive::open(Arc::clone(&stale_arch_dir), cfg).expect("open stale");
    stale
        .append(Lsn(1), Timestamp(10), &[1u8; 48])
        .expect("append stale");
    stale.copy_and_verify(Lsn(1), &dir_sc).expect("copy stale");
    let stale_bytes = encode_manifest(stale.manifest()).expect("encode stale");
    dir_sc
        .put_manifest(3, &remote_m_bytes)
        .expect("publish full manifest");
    dir_sc
        .put_manifest(3, &stale_bytes)
        .expect("ignore stale manifest");
    let kept = decode_manifest(&dir_sc.get_manifest(3).expect("get kept").expect("present"))
        .expect("decode kept");
    assert_eq!(kept.total_segment_count(), 3);

    // ReadOnlyDir wrapper allows listing and reading without creating subdirs.
    let ro = DirSecondCopy::new(ReadOnlyDir::wrap(Arc::clone(&sc_dir)));
    assert_eq!(ro.list(3).expect("ro list"), vec![k1, k2, k3]);
    assert!(ro.list(99).expect("ro list missing").is_empty());
    assert!(ro.put(&k1, &bad).is_err());
    stale_arch_dir = disk.dir("unused");
    let _ = stale_arch_dir;
}

#[test]
fn rebuild_from_second_copy_handles_manifest_stale_manifest_no_manifest_paging_and_gaps() {
    let disk = SimDisk::new(303, SimClock::new(0));
    let src_dir = disk.dir("src");
    let cfg = ArchiveConfig::new(
        2,
        19,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut src = Archive::open(Arc::clone(&src_dir), cfg).expect("open src");
    let sc_dir = disk.dir("sc");
    let remote = DirSecondCopy::new(Arc::clone(&sc_dir));
    let total = 70u64;
    let mut keys = Vec::new();
    for i in 1..=total {
        src.append(Lsn(i), Timestamp(i * 10), &[i as u8; 48])
            .expect("append");
        keys.push(src.copy_and_verify(Lsn(i), &remote).expect("copy"));
    }
    let expected_head = src.head();
    let expected_records: Vec<_> = (1..=total)
        .map(|i| (Lsn(i), Timestamp(i * 10), vec![i as u8; 48]))
        .collect();
    // Evict oldest segments locally too, verifying remote manifest stays whole.
    for i in 1..=65u64 {
        src.evict_local(Lsn(i)).expect("evict");
    }
    drop(src);

    // 1. Metadata-only rebuild with manifest.zrm (>64 segments -> spills mpage-*.zrm).
    let rebuilt_meta_dir = disk.dir("rebuilt-meta");
    let rep = Archive::rebuild_from_second_copy(
        Arc::clone(&rebuilt_meta_dir),
        RebuildConfig {
            partition: 2,
            hydrate_segments: false,
            allow_gaps: false,
            max_entries_per_manifest_page: 20,
        },
        &remote,
    )
    .expect("rebuild with manifest");
    assert!(rep.used_remote_manifest);
    assert_eq!(rep.segments_verified, total as usize);
    assert_eq!(rep.segments_hydrated, 0);
    assert_eq!(rep.pages_written, 4); // 69 spilled into [20, 20, 20, 9] + 1 inline
    assert_eq!(rep.trailing_segments_recovered, 0);
    assert_eq!(rep.head, expected_head);
    let reopened = Archive::open(Arc::clone(&rebuilt_meta_dir), cfg).expect("open rebuilt meta");
    assert!(reopened.verify_archive(Some(&remote)).is_ok());
    let restored: Vec<_> = reopened
        .restore_records(Lsn(1), Some(&remote))
        .expect("restore meta")
        .into_iter()
        .map(|r| (r.position.lsn, r.timestamp, r.payload))
        .collect();
    assert_eq!(restored, expected_records);

    // Refuse non-empty target directory.
    assert!(matches!(
        Archive::rebuild_from_second_copy(
            Arc::clone(&rebuilt_meta_dir),
            RebuildConfig::new(2),
            &remote,
        ),
        Err(ArchiveError::Config(_))
    ));

    // 2. Rebuild with stale manifest (behind trailing segments) recovers tail.
    let stale_mem = MemSecondCopy::new();
    for k in &keys {
        stale_mem.put(k, &remote.get(k).unwrap()).expect("copy");
    }
    let stale_dir = disk.dir("stale-src");
    let mut stale_arch = Archive::open(Arc::clone(&stale_dir), cfg).expect("open stale");
    for i in 1..=5u64 {
        stale_arch
            .append(Lsn(i), Timestamp(i * 10), &[i as u8; 48])
            .expect("append stale");
    }
    let stale_bytes = encode_manifest(stale_arch.manifest()).expect("encode stale");
    stale_mem
        .put_manifest(2, &stale_bytes)
        .expect("put stale manifest");

    let rebuilt_stale_dir = disk.dir("rebuilt-stale");
    let stale_rep = Archive::rebuild_from_second_copy(
        Arc::clone(&rebuilt_stale_dir),
        RebuildConfig::new(2),
        &stale_mem,
    )
    .expect("rebuild from stale manifest");
    assert!(stale_rep.used_remote_manifest);
    assert_eq!(stale_rep.trailing_segments_recovered, (total - 5) as usize);
    assert_eq!(stale_rep.head, expected_head);

    // 3. Rebuild without any manifest.zrm, hydrating all segments locally.
    assert!(stale_mem.remove_manifest(2));
    let rebuilt_nom_dir = disk.dir("rebuilt-nom");
    let nom_rep = Archive::rebuild_from_second_copy(
        Arc::clone(&rebuilt_nom_dir),
        RebuildConfig {
            partition: 2,
            hydrate_segments: true,
            allow_gaps: false,
            max_entries_per_manifest_page: 32,
        },
        &stale_mem,
    )
    .expect("rebuild without manifest");
    assert!(!nom_rep.used_remote_manifest);
    assert_eq!(nom_rep.cut_policy, CutPolicy::default());
    assert_eq!(nom_rep.segments_hydrated, total as usize);
    assert_eq!(nom_rep.pages_written, 3); // 69 spilled into [32, 32, 5] + 1 inline
    assert_eq!(nom_rep.head, expected_head);
    let reopened_nom = Archive::open(
        Arc::clone(&rebuilt_nom_dir),
        ArchiveConfig::new(2, 19, CutPolicy::default(), 64 * 1024 * 1024),
    )
    .expect("open hydrated no-manifest");
    assert!(reopened_nom.verify_archive(None::<&MemSecondCopy>).is_ok());

    // 4. Missing middle segment fails closed when allow_gaps == false and
    //    synthesizes a GapSpan when allow_gaps == true.
    assert!(stale_mem.remove(&keys[10]));
    let fail_gap_dir = disk.dir("fail-gap");
    assert!(matches!(
        Archive::rebuild_from_second_copy(
            Arc::clone(&fail_gap_dir),
            RebuildConfig {
                partition: 2,
                hydrate_segments: true,
                allow_gaps: false,
                max_entries_per_manifest_page: 32,
            },
            &stale_mem,
        ),
        Err(ArchiveError::Corrupt(_))
    ));
    assert!(
        fail_gap_dir.list().expect("list").is_empty(),
        "failed rebuild must clean up staged hydrated files"
    );

    let ok_gap_dir = disk.dir("ok-gap");
    let gap_rep = Archive::rebuild_from_second_copy(
        Arc::clone(&ok_gap_dir),
        RebuildConfig {
            partition: 2,
            hydrate_segments: false,
            allow_gaps: true,
            max_entries_per_manifest_page: 32,
        },
        &stale_mem,
    )
    .expect("rebuild allow gaps");
    assert_eq!(gap_rep.gaps.len(), 1);
    assert_eq!(gap_rep.gaps[0].first_lsn, Lsn(11));
    assert_eq!(gap_rep.gaps[0].last_lsn, Lsn(11));
    assert!(!gap_rep.head.is_whole);
}

#[test]
fn oversized_second_copy_object_is_rejected_without_reading_or_allocating() {
    use std::io;
    use zr_io::{DirLock, File, Pending};

    const ONE_TIB: u64 = 1 << 40;

    struct SparsePanicFile;
    impl File for SparsePanicFile {
        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("oversized second-copy object must be rejected before read_at");
        }
        fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
        fn len(&self) -> io::Result<u64> {
            Ok(ONE_TIB)
        }
        fn set_len(&mut self, _len: u64) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
        fn sync(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn begin_write_sync(&mut self, _offset: u64, _buf: zr_io::IoBuf) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
        fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
            None
        }
        fn write_unit(&self) -> usize {
            1
        }
    }

    struct SparseOverrideDir {
        inner: Arc<dyn Dir>,
        target_name: String,
    }
    impl Dir for SparseOverrideDir {
        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }
        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }
        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            if name == self.target_name {
                Ok(Box::new(SparsePanicFile))
            } else {
                self.inner.open(name)
            }
        }
        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.inner.create(name)
        }
        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }
        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }
        fn sync(&self) -> io::Result<()> {
            self.inner.sync()
        }
        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            Ok(Arc::new(Self {
                inner: self.inner.subdir(name)?,
                target_name: self.target_name.clone(),
            }))
        }
        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            Ok(self.inner.open_subdir(name)?.map(|child| {
                Arc::new(Self {
                    inner: child,
                    target_name: self.target_name.clone(),
                }) as Arc<dyn Dir>
            }))
        }
        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
            self.inner.begin_prepare(name, len)
        }
        fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
            self.inner.lock(name)
        }
        fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    let disk = SimDisk::new(4720, SimClock::new(0));
    let cfg = ArchiveConfig::new(
        0,
        1,
        CutPolicy {
            max_segment_bytes: 256,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut archive = Archive::open(disk.dir("arch"), cfg).unwrap();
    archive.append(Lsn(1), Timestamp(10), b"alpha").unwrap();
    archive.flush_segment().unwrap();

    let sc_root = disk.dir("sc");
    let real_sc = DirSecondCopy::new(Arc::clone(&sc_root));
    let key = archive.copy_and_verify(Lsn(1), &real_sc).unwrap();
    let seg_obj_file = key.segment_object_file_name();

    let sparse_sc = DirSecondCopy::new(Arc::new(SparseOverrideDir {
        inner: sc_root,
        target_name: seg_obj_file,
    }));

    // copy_and_verify over DirSecondCopy refuses the oversized existing object without reading.
    assert!(matches!(
        archive.copy_and_verify(Lsn(1), &sparse_sc),
        Err(ArchiveError::SecondCopy(_))
    ));

    // A remote whose put succeeds but whose get_bounded rejects the readback returns Corrupt.
    struct PutOkGetOversize(DirSecondCopy);
    impl SecondCopy for PutOkGetOversize {
        fn put(&self, _key: &SecondCopyKey, _bytes: &[u8]) -> Result<(), ArchiveError> {
            Ok(())
        }
        fn get(&self, _key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
            panic!("copy_and_verify must call get_bounded, not unbounded get");
        }
        fn get_bounded(
            &self,
            key: &SecondCopyKey,
            max_bytes: u64,
        ) -> Result<Vec<u8>, ArchiveError> {
            self.0.get_bounded(key, max_bytes)
        }
        fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError> {
            self.0.exists(key)
        }
        fn list(&self, partition: u32) -> Result<Vec<SecondCopyKey>, ArchiveError> {
            self.0.list(partition)
        }
    }
    let put_ok_sparse = PutOkGetOversize(DirSecondCopy::new(Arc::new(SparseOverrideDir {
        inner: Arc::clone(&disk.dir("sc")),
        target_name: key.segment_object_file_name(),
    })));
    assert!(matches!(
        archive.copy_and_verify(Lsn(1), &put_ok_sparse),
        Err(ArchiveError::Corrupt(_))
    ));

    // Evict local copy so verify/restore hit SecondCopy.
    archive.evict_local(Lsn(1)).unwrap();

    // verify_archive classifies Corrupt from get_bounded as RemoteMismatch.
    let rep = archive.verify_archive(Some(&sparse_sc));
    assert_eq!(rep.damage.len(), 1);
    assert_eq!(rep.damage[0].kind, DamageKind::RemoteMismatch);

    // restore_each fails closed with Corrupt.
    assert!(matches!(
        archive.restore_each(Lsn(1), Some(&sparse_sc), |_| Ok(())),
        Err(ArchiveError::Corrupt(_))
    ));

    // rebuild_from_second_copy fails closed with Corrupt without allocating 1 TiB.
    assert!(matches!(
        Archive::rebuild_from_second_copy(disk.dir("rebuilt"), RebuildConfig::new(0), &sparse_sc),
        Err(ArchiveError::Corrupt(_))
    ));
}

#[test]
fn stream_verified_file_records_rejects_mid_pass_mutations_and_swaps() {
    use std::io;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zero_rs_archive::{stream_verified_file_records, verify_segment_file_with_buf};
    use zr_io::File;

    struct MutateOnReadFile {
        data: Arc<Mutex<Vec<u8>>>,
        reads: AtomicUsize,
        mutate_at: usize,
        replacement: Vec<u8>,
    }

    impl File for MutateOnReadFile {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let idx = self.reads.fetch_add(1, Ordering::SeqCst);
            let mut bytes = self.data.lock().unwrap();
            if idx == self.mutate_at {
                bytes.copy_from_slice(&self.replacement);
            }
            let start = offset as usize;
            if start >= bytes.len() {
                return Ok(0);
            }
            let take = (bytes.len() - start).min(buf.len());
            buf[..take].copy_from_slice(&bytes[start..start + take]);
            Ok(take)
        }
        fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
        fn len(&self) -> io::Result<u64> {
            Ok(self.data.lock().unwrap().len() as u64)
        }
        fn set_len(&mut self, _len: u64) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
        fn sync(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn begin_write_sync(&mut self, _offset: u64, _buf: zr_io::IoBuf) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
        fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
            None
        }
        fn write_unit(&self) -> usize {
            1
        }
    }

    let orig = build_valid_segment(
        0,
        1,
        GENESIS_DIGEST,
        &[
            (Lsn(1), Timestamp(100), b"skipped-rec"),
            (Lsn(2), Timestamp(200), b"deliv-rec-2"),
            (Lsn(3), Timestamp(300), b"deliv-rec-3"),
        ],
    );
    let alt_same_len = build_valid_segment(
        0,
        1,
        GENESIS_DIGEST,
        &[
            (Lsn(1), Timestamp(100), b"SKIPPED-REC"),
            (Lsn(2), Timestamp(200), b"DELIV-REC-2"),
            (Lsn(3), Timestamp(300), b"DELIV-REC-3"),
        ],
    );
    assert_eq!(orig.len(), alt_same_len.len());

    let rec1_payload_off = SEGMENT_HEADER_LEN + RECORD_HEADER_LEN;
    let rec2_hdr_off = rec1_payload_off + b"skipped-rec".len();
    let rec2_ts_off = rec2_hdr_off + 8;
    let rec2_payload_off = rec2_hdr_off + RECORD_HEADER_LEN;

    let mut flip_payload = orig.clone();
    flip_payload[rec2_payload_off] ^= 0x02;

    let mut flip_ts = orig.clone();
    flip_ts[rec2_ts_off] ^= 0x01;

    let mut flip_skipped = orig.clone();
    flip_skipped[rec1_payload_off] ^= 0x04;

    for (label, replacement) in [
        ("delivered-payload", flip_payload),
        ("delivered-timestamp", flip_ts),
        ("skipped-record", flip_skipped),
        ("equal-length-valid-swap", alt_same_len),
    ] {
        let f = MutateOnReadFile {
            data: Arc::new(Mutex::new(orig.clone())),
            reads: AtomicUsize::new(0),
            mutate_at: 1, // Trigger right as Pass 2 starts.
            replacement,
        };
        let mut buf = vec![0u8; STREAM_READ_BUF_LEN];
        let verified = verify_segment_file_with_buf(&f, Some(0), Some(1), &mut buf).unwrap();
        let err = stream_verified_file_records(&f, &verified, Lsn(2), &mut buf, &mut |_| Ok(()))
            .unwrap_err();
        assert!(
            matches!(err, ArchiveError::DigestMismatch { .. }),
            "case={label}: expected DigestMismatch, got {err:?}"
        );
    }
}
