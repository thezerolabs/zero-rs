//! `fuzz_archive_segment`: untrusted immutable archive segment decoder,
//! streaming SHA-256 verifier, and record reader ([`zr_archive`]).
//!
//! Arbitrary bytes drive three modes selected by the first byte:
//! - Mode 0: raw untrusted bytes fed directly to [`decode_segment_header`],
//!   [`decode_segment_trailer`], [`verify_segment_bytes`], and in-memory
//!   chunked [`verify_segment_file`] / [`read_segment_records_from_file`]
//!   across multiple read chunk sizes (including 1 B and 7 B splits). Checks
//!   byte-slice vs chunked-file equivalence, zero panics, linear allocation
//!   bounds, and canonical byte-for-byte re-encode round-trip on valid inputs.
//! - Mode 1: SHA-256-repaired bytes (optionally fixing header/trailer magics
//!   and recomputing the trailing 32-byte digest) so coverage penetrates past
//!   the hash barrier into record framing, contiguous LSNs, length limits, and
//!   trailer consistency checks.
//! - Mode 2: scripted [`Archive`] writes on [`SimDisk`] followed by targeted
//!   mutations (bit flips, truncation, trailing bytes, forged `prev_digest`)
//!   confirming every non-trivial mutation is rejected and never yields a
//!   record from a damaged segment.

use std::io;

use sha2::{Digest as _, Sha256};
use zr_archive::{
    Archive, ArchiveConfig, ArchivedRecord, CutPolicy, Digest, GENESIS_DIGEST, MIN_SEGMENT_LEN,
    RECORD_HEADER_LEN, SEGMENT_HEADER_LEN, SEGMENT_MAGIC, SEGMENT_TRAILER_LEN,
    SEGMENT_TRAILER_MAGIC, SEGMENT_VERSION, STREAM_READ_BUF_LEN, SegmentHeader, SegmentTrailer,
    decode_segment_header, decode_segment_trailer, encode_record_header, encode_segment_header,
    encode_segment_trailer, read_segment_records_from_bytes, read_segment_records_from_file,
    segment_file_name, verify_segment_bytes, verify_segment_file,
};
use zr_core::record::RecordWriter;
use zr_core::{IdemKey, Lsn, Timestamp};
use zr_io::{File, IoBuf, SimClock, SimDisk};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// Longest input accepted by `fuzz_archive_segment` (matches `scripts/fuzz.sh`).
const MAX_INPUT_BYTES: usize = 65_536;

/// Maximum records appended in scripted mode 2.
const MAX_SCRIPT_RECORDS: usize = 16;

/// Per-input heap allocation bound (D462).
const ALLOCATIONS: Linear = Linear {
    base: 4_096,
    per_unit: 16,
};

/// In-memory read-only [`zr_io::File`] that caps every [`File::read_at`] call
/// to `max_chunk` bytes to exercise arbitrary chunk-boundary splits in
/// [`verify_segment_file`] and [`read_segment_records_from_file`] without
/// touching the filesystem.
struct ChunkedMemFile<'a> {
    data: &'a [u8],
    max_chunk: usize,
}

impl<'a> ChunkedMemFile<'a> {
    fn new(data: &'a [u8], max_chunk: usize) -> Self {
        ChunkedMemFile {
            data,
            max_chunk: max_chunk.max(1),
        }
    }
}

impl File for ChunkedMemFile<'_> {
    fn len(&self) -> io::Result<u64> {
        Ok(self.data.len() as u64)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.data.len() - start;
        let take = avail.min(buf.len()).min(self.max_chunk);
        buf[..take].copy_from_slice(&self.data[start..start + take]);
        Ok(take)
    }

    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "chunked memory file is read-only",
        ))
    }

    fn sync(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "chunked memory file is read-only",
        ))
    }

    fn set_len(&mut self, _len: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "chunked memory file is read-only",
        ))
    }

    fn begin_write_sync(&mut self, _offset: u64, _buf: IoBuf) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "chunked memory file is read-only",
        ))
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        None
    }

    fn write_unit(&self) -> usize {
        4096
    }
}

/// Runs one `fuzz_archive_segment` input.
pub fn run(data: &[u8]) {
    if data.is_empty() || data.len() > MAX_INPUT_BYTES {
        return;
    }
    let units = data.len() as u64;
    let (_, allocations) = counted(|| {
        let mut input = Input::new(data);
        match input.byte() % 3 {
            0 => {
                let chunk_hint = input.byte();
                fuzz_segment_bytes(input.rest(), chunk_hint);
            }
            1 => fuzz_repaired_segment(&mut input),
            _ => fuzz_scripted_segment(&mut input),
        }
    });
    ALLOCATIONS.check("archive segment allocations", allocations, units);
}

fn chunk_sizes_for(len: usize, chunk_hint: u8) -> [usize; 3] {
    let custom = 1 + usize::from(chunk_hint);
    if len <= 4096 {
        [1, custom.min(64), STREAM_READ_BUF_LEN]
    } else {
        [7, custom.max(19), STREAM_READ_BUF_LEN]
    }
}

fn fuzz_segment_bytes(raw: &[u8], chunk_hint: u8) {
    // Exercise standalone header and trailer decoders on arbitrary slices.
    let hdr_slice = &raw[..raw.len().min(SEGMENT_HEADER_LEN)];
    let _ = decode_segment_header(hdr_slice);
    let trl_start = raw.len().saturating_sub(SEGMENT_TRAILER_LEN);
    let _ = decode_segment_trailer(&raw[trl_start..], Lsn(1));

    let slice_res = verify_segment_bytes(raw, None, None);
    let chunks = chunk_sizes_for(raw.len(), chunk_hint);

    for chunk in chunks {
        let file = ChunkedMemFile::new(raw, chunk);
        let file_res = verify_segment_file(&file, None, None);
        match (&slice_res, &file_res) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "bytes vs chunk={chunk} verifier disagreed"),
            (Err(_), Err(_)) => {}
            (a, b) => panic!(
                "bytes vs chunk={chunk} verifier accept/reject disagreed: bytes={a:?}, file={b:?}"
            ),
        }
    }

    let Ok(verified) = slice_res else {
        // Corrupt/rejected bytes must also yield zero records via file reader.
        let file = ChunkedMemFile::new(raw, chunks[0]);
        let mut seen = 0usize;
        let res = read_segment_records_from_file(&file, Lsn(1), None, None, |_| {
            seen += 1;
            Ok(())
        });
        assert!(res.is_err());
        assert_eq!(seen, 0);
        return;
    };

    assert_eq!(verified.byte_len, raw.len() as u64);
    assert!(verified.header.first_lsn.0 >= 1);
    assert!(verified.trailer.record_count >= 1);
    assert_eq!(
        verified
            .header
            .first_lsn
            .0
            .checked_add(verified.trailer.record_count - 1),
        Some(verified.trailer.last_lsn.0)
    );

    // Collect records from byte-slice reader and verify framing metadata.
    let mut records: Vec<ArchivedRecord> = Vec::new();
    let count = read_segment_records_from_bytes(
        raw,
        Lsn(1),
        Some(verified.header.partition),
        Some(verified.header.incarnation),
        |rec| {
            records.push(rec);
            Ok(())
        },
    )
    .expect("verified segment bytes must read cleanly");
    assert_eq!(count, verified.trailer.record_count);
    assert_eq!(records.len() as u64, verified.trailer.record_count);
    assert_eq!(records[0].timestamp, verified.trailer.first_timestamp);
    assert_eq!(
        records[records.len() - 1].timestamp,
        verified.trailer.last_timestamp
    );

    // Mid-segment from_lsn offset for streaming skip_exact equivalence.
    let mid_offset = verified.trailer.record_count / 2;
    let mid_lsn = Lsn(verified.header.first_lsn.0 + mid_offset);
    let expected_tail: Vec<&ArchivedRecord> = records
        .iter()
        .filter(|r| r.position.lsn >= mid_lsn)
        .collect();

    for chunk in chunks {
        let file = ChunkedMemFile::new(raw, chunk);
        let mut got_all = Vec::new();
        let n_all = read_segment_records_from_file(
            &file,
            Lsn(1),
            Some(verified.header.partition),
            Some(verified.header.incarnation),
            |rec| {
                got_all.push(rec);
                Ok(())
            },
        )
        .expect("verified segment file must read cleanly");
        assert_eq!(n_all, count);
        assert_eq!(got_all, records, "chunk={chunk} full read mismatch");

        let mut got_tail = Vec::new();
        let n_tail = read_segment_records_from_file(
            &file,
            mid_lsn,
            Some(verified.header.partition),
            Some(verified.header.incarnation),
            |rec| {
                got_tail.push(rec);
                Ok(())
            },
        )
        .expect("verified segment file tail read must succeed");
        assert_eq!(n_tail as usize, expected_tail.len());
        assert_eq!(got_tail.len(), expected_tail.len());
        for (got, want) in got_tail.iter().zip(expected_tail.iter()) {
            assert_eq!(got, *want, "chunk={chunk} mid-lsn tail mismatch");
        }
    }

    // Deterministic canonical byte-for-byte re-encode round-trip.
    let mut rebuilt = Vec::with_capacity(raw.len());
    rebuilt.extend_from_slice(&encode_segment_header(&verified.header));
    for (idx, rec) in records.iter().enumerate() {
        assert_eq!(rec.position.partition, verified.header.partition);
        assert_eq!(rec.position.lsn.0, verified.header.first_lsn.0 + idx as u64);
        let len_u32 = u32::try_from(rec.payload.len()).expect("valid payload fits u32");
        rebuilt.extend_from_slice(&encode_record_header(
            rec.position.lsn,
            rec.timestamp,
            len_u32,
        ));
        rebuilt.extend_from_slice(&rec.payload);
    }
    rebuilt.extend_from_slice(&encode_segment_trailer(&verified.trailer));
    assert_eq!(rebuilt, raw, "verified segment must round-trip byte-exact");
}

fn fuzz_repaired_segment(input: &mut Input<'_>) {
    let flags = input.byte();
    let chunk_hint = input.byte();
    let raw = input.rest();
    if raw.len() < MIN_SEGMENT_LEN {
        fuzz_segment_bytes(raw, chunk_hint);
        return;
    }
    let mut buf = raw.to_vec();
    if flags & 0x01 != 0 {
        buf[0..8].copy_from_slice(&SEGMENT_MAGIC);
        buf[8..12].copy_from_slice(&SEGMENT_VERSION.to_le_bytes());
    }
    if flags & 0x02 != 0 {
        let trl_off = buf.len() - SEGMENT_TRAILER_LEN;
        buf[trl_off..trl_off + 4].copy_from_slice(&SEGMENT_TRAILER_MAGIC);
    }
    let body_end = buf.len() - 32;
    let digest: Digest = Sha256::digest(&buf[..body_end]).into();
    buf[body_end..].copy_from_slice(&digest);
    fuzz_segment_bytes(&buf, chunk_hint);
}

fn fuzz_scripted_segment(input: &mut Input<'_>) {
    let partition = u32::from(input.byte() % 8);
    let incarnation = u64::from(input.u16());
    let max_seg_bytes = 180 + u64::from(input.u16() % 1024);
    let max_age_ns = if input.bool() {
        1 + u64::from(input.u16()) * 10
    } else {
        0
    };
    let mut_kind = input.byte() % 5;
    let mut_pos = usize::from(input.u16());
    let mut_mask = input.byte().max(1);
    let chunk_hint = input.byte();

    let disk = SimDisk::new(1, SimClock::new(0));
    let cfg = ArchiveConfig::new(
        partition,
        incarnation,
        CutPolicy {
            max_segment_bytes: max_seg_bytes,
            max_segment_age_ns: max_age_ns,
        },
        4 * 1024 * 1024,
    );
    let mut archive = Archive::open(disk.dir("seg"), cfg).expect("open archive");

    let mut lsn = 1u64;
    let mut ts = 10_000u64;
    for _ in 0..MAX_SCRIPT_RECORDS {
        if input.is_empty() {
            break;
        }
        let delta = i16::from_le_bytes([input.byte(), input.byte()]);
        let step = u64::from(delta.unsigned_abs());
        ts = if delta >= 0 {
            ts.saturating_add(step)
        } else {
            ts.saturating_sub(step)
        };
        let payload = input.piece();
        archive
            .append(Lsn(lsn), Timestamp(ts), payload)
            .expect("append");
        lsn += 1;
    }
    if lsn == 1 {
        archive
            .append(Lsn(1), Timestamp(ts), b"seed")
            .expect("append fallback");
    }
    archive.flush_segment().expect("flush");

    let Some(first_meta) = archive.manifest().segments.first().copied() else {
        return;
    };
    let good = archive
        .read_segment_bytes(first_meta.first_lsn)
        .expect("read valid closed segment");
    fuzz_segment_bytes(&good, chunk_hint);

    // Apply an adversarial mutation and assert strict rejection.
    let mut bad = good.clone();
    match mut_kind {
        0 => {
            let idx = mut_pos % bad.len();
            bad[idx] ^= mut_mask;
        }
        1 => {
            bad.pop();
        }
        2 => {
            bad.push(mut_mask);
        }
        3 => {
            // Forge prev_digest in header without updating digest -> must fail.
            bad[32] ^= mut_mask;
        }
        _ => {
            // Corrupt first record's payload_len to u32::MAX and recompute digest -> must fail!
            bad[SEGMENT_HEADER_LEN + 16..SEGMENT_HEADER_LEN + 20]
                .copy_from_slice(&u32::MAX.to_le_bytes());
            let body_end = bad.len() - 32;
            let forged: Digest = Sha256::digest(&bad[..body_end]).into();
            bad[body_end..].copy_from_slice(&forged);
        }
    }

    assert!(verify_segment_bytes(&bad, Some(partition), Some(incarnation)).is_err());
    let bad_file = ChunkedMemFile::new(&bad, 7);
    assert!(verify_segment_file(&bad_file, Some(partition), Some(incarnation)).is_err());
    let mut yielded = 0usize;
    let read_res = read_segment_records_from_file(
        &bad_file,
        Lsn(1),
        Some(partition),
        Some(incarnation),
        |_| {
            yielded += 1;
            Ok(())
        },
    );
    assert!(read_res.is_err());
    assert_eq!(yielded, 0);

    // Ensure valid segment file name helper stays consistent.
    assert!(segment_file_name(first_meta.first_lsn).starts_with("seg-"));
}

fn build_segment(
    partition: u32,
    incarnation: u64,
    prev_digest: Digest,
    records: &[(Lsn, Timestamp, &[u8])],
) -> Vec<u8> {
    let first_lsn = records[0].0;
    let last_lsn = records[records.len() - 1].0;
    let first_timestamp = records[0].1;
    let last_timestamp = records[records.len() - 1].1;
    let mut out = Vec::new();
    out.extend_from_slice(&encode_segment_header(&SegmentHeader {
        partition,
        incarnation,
        first_lsn,
        prev_digest,
    }));
    for &(lsn, ts, payload) in records {
        let len_u32 = u32::try_from(payload.len()).expect("fits u32");
        out.extend_from_slice(&encode_record_header(lsn, ts, len_u32));
        out.extend_from_slice(payload);
    }
    let mut prefix = [0u8; SEGMENT_TRAILER_LEN - 32];
    prefix[0..4].copy_from_slice(&SEGMENT_TRAILER_MAGIC);
    prefix[4..12].copy_from_slice(&(records.len() as u64).to_le_bytes());
    prefix[12..20].copy_from_slice(&last_lsn.0.to_le_bytes());
    prefix[20..28].copy_from_slice(&first_timestamp.0.to_le_bytes());
    prefix[28..36].copy_from_slice(&last_timestamp.0.to_le_bytes());
    out.extend_from_slice(&prefix);
    let digest: Digest = Sha256::digest(&out).into();
    out.extend_from_slice(&digest);
    out
}

fn seal_recomputed_digest(buf: &mut [u8]) {
    let body_end = buf.len() - 32;
    let digest: Digest = Sha256::digest(&buf[..body_end]).into();
    buf[body_end..].copy_from_slice(&digest);
}

/// Deterministic starting corpus covering valid single- and multi-record
/// segments, `RecordWriter` payloads, single-bit corruptions, OOM payload
/// lengths, non-contiguous LSNs, SHA-256-repaired mutations, and scripts.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    // 1. Canonical 1-record genesis segment (golden vector layout).
    let seg1 = build_segment(
        7,
        42,
        GENESIS_DIGEST,
        &[(
            Lsn(1),
            Timestamp(1_700_000_000_000_000_000),
            b"golden-payload",
        )],
    );
    seeds.push(Script::new().byte(0).byte(0).raw(&seg1).build());

    // 2. Multi-record segment with empty payload, non-empty payloads, and out-of-order timestamps.
    let seg_multi = build_segment(
        3,
        9,
        [0x5a; 32],
        &[
            (Lsn(10), Timestamp(5_000), b""),
            (Lsn(11), Timestamp(4_500), b"backwards-ts"),
            (Lsn(12), Timestamp(5_000), b"flat-ts-payload-0123456789"),
            (Lsn(13), Timestamp(6_100), b"tail"),
        ],
    );
    seeds.push(Script::new().byte(0).byte(6).raw(&seg_multi).build());

    // 3. Real RecordWriter payload archived on SimDisk.
    let mut rw_bytes = Vec::new();
    let mut w = RecordWriter::begin(
        &mut rw_bytes,
        Timestamp(99_000),
        Some(IdemKey(7)),
        Some(123),
        b"acct-1",
        b"ok",
    );
    w.fact(|buf| buf.extend_from_slice(b"deposited-100"));
    w.finish();
    let seg_rw = build_segment(
        0,
        1,
        GENESIS_DIGEST,
        &[(Lsn(1), Timestamp(99_000), &rw_bytes)],
    );
    seeds.push(Script::new().byte(0).byte(18).raw(&seg_rw).build());

    // 4. Header magic bit flip.
    let mut bad_hdr = seg1.clone();
    bad_hdr[0] ^= 0x01;
    seeds.push(Script::new().byte(0).byte(0).raw(&bad_hdr).build());

    // 5. Payload bit flip inside record 1 ("backwards-ts").
    let mut bad_pay = seg_multi.clone();
    bad_pay[SEGMENT_HEADER_LEN + RECORD_HEADER_LEN * 2 + 2] ^= 0x40;
    seeds.push(Script::new().byte(0).byte(6).raw(&bad_pay).build());

    // 6. Trailer digest bit flip.
    let mut bad_trl = seg1.clone();
    let last = bad_trl.len() - 1;
    bad_trl[last] ^= 0x80;
    seeds.push(Script::new().byte(0).byte(0).raw(&bad_trl).build());

    // 7. Truncated and trailing-byte variants.
    seeds.push(
        Script::new()
            .byte(0)
            .byte(0)
            .raw(&seg1[..seg1.len() - 1])
            .build(),
    );
    let mut trailing = seg1.clone();
    trailing.push(0x00);
    seeds.push(Script::new().byte(0).byte(0).raw(&trailing).build());

    // 8. Crafted u32::MAX payload_len with freshly recomputed SHA-256 (OOM guard).
    let mut oom_len = seg1.clone();
    oom_len[SEGMENT_HEADER_LEN + 16..SEGMENT_HEADER_LEN + 20]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    seal_recomputed_digest(&mut oom_len);
    seeds.push(Script::new().byte(0).byte(0).raw(&oom_len).build());

    // 9. Non-contiguous LSN (10, 12) with valid SHA-256.
    let mut bad_lsn = seg_multi.clone();
    let rec2_off = SEGMENT_HEADER_LEN + RECORD_HEADER_LEN;
    bad_lsn[rec2_off..rec2_off + 8].copy_from_slice(&12u64.to_le_bytes());
    seal_recomputed_digest(&mut bad_lsn);
    seeds.push(Script::new().byte(0).byte(6).raw(&bad_lsn).build());

    // 10. Mode 1 (SHA-256-repaired) over valid multi-record segment and malformed record count.
    seeds.push(
        Script::new()
            .byte(1)
            .byte(0x03)
            .byte(6)
            .raw(&seg_multi)
            .build(),
    );
    let mut zero_count = seg1.clone();
    let cnt_off = zero_count.len() - SEGMENT_TRAILER_LEN + 4;
    zero_count[cnt_off..cnt_off + 8].copy_from_slice(&0u64.to_le_bytes());
    seeds.push(
        Script::new()
            .byte(1)
            .byte(0x03)
            .byte(0)
            .raw(&zero_count)
            .build(),
    );

    // 11. Mode 2: scripted Archive construction + mutation.
    let mut s = Script::new();
    s.byte(2)
        .byte(1) // partition
        .u16(5) // incarnation
        .u16(40) // max_seg_bytes = 220
        .byte(1) // age cuts enabled
        .u16(20) // age = 201 ns
        .byte(4) // mut_kind = forged u32::MAX payload_len
        .u16(10) // mut_pos
        .byte(0x01) // mut_mask
        .byte(6) // chunk_hint
        .u16(10)
        .piece(b"alpha-record")
        .u16(50)
        .piece(b"beta-record")
        .u16(100)
        .piece(b"gamma-record");
    seeds.push(s.build());

    // 12. Short / empty edge input.
    seeds.push(Script::new().byte(0).byte(0).raw(b"ZRASEG01").build());

    // Verify helper encode_segment_trailer matches our seed trailer bytes.
    let verified = verify_segment_bytes(&seg1, Some(7), Some(42)).expect("seed 1 valid");
    let expected_trl = encode_segment_trailer(&SegmentTrailer {
        record_count: verified.trailer.record_count,
        last_lsn: verified.trailer.last_lsn,
        first_timestamp: verified.trailer.first_timestamp,
        last_timestamp: verified.trailer.last_timestamp,
        digest: verified.trailer.digest,
    });
    assert_eq!(
        &seg1[seg1.len() - SEGMENT_TRAILER_LEN..],
        expected_trl.as_slice()
    );

    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert_eq!(corpus.len(), 14);
        for seed in &corpus {
            run(seed);
        }
    }

    #[test]
    fn empty_and_oversized_inputs_do_not_panic() {
        run(&[]);
        run(&[0]);
        run(&[1]);
        run(&[2]);
        let big = vec![0xa5; MAX_INPUT_BYTES + 256];
        run(&big);
    }

    #[test]
    fn valid_seed_round_trips_across_one_byte_chunks() {
        let seg = build_segment(
            1,
            2,
            GENESIS_DIGEST,
            &[
                (Lsn(1), Timestamp(10), b"one"),
                (Lsn(2), Timestamp(20), b"two-longer-payload"),
                (Lsn(3), Timestamp(15), b""),
            ],
        );
        let one_byte = ChunkedMemFile::new(&seg, 1);
        let from_file = verify_segment_file(&one_byte, Some(1), Some(2)).unwrap();
        let from_bytes = verify_segment_bytes(&seg, Some(1), Some(2)).unwrap();
        assert_eq!(from_file, from_bytes);
        fuzz_segment_bytes(&seg, 0);
    }
}
