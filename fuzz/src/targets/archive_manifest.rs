//! `fuzz_archive_manifest`: untrusted archive manifest decoder, chain-continuity
//! validator, and second-copy/gap state invariants ([`zr_archive`]).
//!
//! Arbitrary bytes drive four modes selected by the first byte:
//! - Mode 0: raw untrusted bytes passed directly to [`decode_manifest`] and
//!   [`decode_manifest_page`]; every accepted manifest or page must satisfy
//!   bounds, invariants, canonical byte-for-byte re-encode round-trip, and
//!   single-bit tamper rejection.
//! - Mode 1: SHA-256-repaired manifest bytes (optionally patching v1/v2 header
//!   magic/version and recomputing the trailing 32-byte digest) so coverage
//!   penetrates past the hash barrier into entry count caps, canonical v2
//!   `SealedPrefix` invariants, reserved flag bits, non-overlap, contiguous LSN
//!   coverage, and digest chain links.
//! - Mode 2: scripted v1/v2 manifest construction (optional sealed prefix,
//!   segments with local/remote flags, and anchored/unknown gap spans) followed
//!   by adversarial mutations.
//! - Mode 3: scripted [`ManifestPage`] construction and SHA-256-repaired page
//!   mutations verifying immutable `chain_digest` flag-invariance and strict
//!   rejection of corrupted page headers, reserved bytes, or broken links.

use sha2::{Digest as _, Sha256};
use zr_archive::{
    CutPolicy, Digest, FLAG_LOCAL, FLAG_VERIFIED_REMOTE, GENESIS_DIGEST, GapSpan, MANIFEST_GAP_LEN,
    MANIFEST_HEADER_LEN, MANIFEST_MAGIC, MANIFEST_PAGE_HEADER_LEN, MANIFEST_PAGE_MAX_SEGMENTS,
    MANIFEST_SEGMENT_LEN, MANIFEST_TRAILER_LEN, MANIFEST_V2_HEADER_LEN, MANIFEST_VERSION,
    MANIFEST_VERSION_V2, MAX_MANIFEST_GAPS, MAX_MANIFEST_SEGMENTS, MIN_SEGMENT_LEN, Manifest,
    ManifestPage, SealedPrefix, SegmentMeta, compute_manifest_page_chain_digest, decode_manifest,
    decode_manifest_page, encode_manifest, encode_manifest_page,
};
use zr_core::{Lsn, Timestamp};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// Longest input accepted by `fuzz_archive_manifest` (matches `scripts/fuzz.sh`).
const MAX_INPUT_BYTES: usize = 65_536;

/// Maximum entries constructed in scripted mode 2.
const MAX_SCRIPT_ITEMS: usize = 32;

/// Per-input heap allocation bound (D462).
const ALLOCATIONS: Linear = Linear {
    base: 512,
    per_unit: 4,
};

/// Runs one `fuzz_archive_manifest` input.
pub fn run(data: &[u8]) {
    if data.is_empty() || data.len() > MAX_INPUT_BYTES {
        return;
    }
    let units = data.len() as u64;
    let (_, allocations) = counted(|| {
        let mut input = Input::new(data);
        match input.byte() % 4 {
            0 => {
                let rest = input.rest();
                fuzz_manifest_bytes(rest);
                fuzz_manifest_page_bytes(rest);
            }
            1 => fuzz_repaired_manifest(&mut input),
            2 => fuzz_scripted_manifest(&mut input),
            _ => fuzz_scripted_manifest_page(&mut input),
        }
    });
    ALLOCATIONS.check("archive manifest allocations", allocations, units);
}

fn fuzz_manifest_bytes(raw: &[u8]) {
    let Ok(manifest) = decode_manifest(raw) else {
        return;
    };

    assert!(manifest.cut_policy.max_segment_bytes > 0);
    assert!(manifest.segments.len() <= MAX_MANIFEST_SEGMENTS);
    assert!(manifest.gaps.len() <= MAX_MANIFEST_GAPS);

    // Check wholeness and local byte accounting invariants.
    let expected_whole = manifest.gaps.is_empty()
        && manifest
            .segments
            .iter()
            .all(|seg| seg.local || seg.verified_remote);
    assert_eq!(manifest.is_whole(), expected_whole);

    let expected_local_bytes = manifest
        .segments
        .iter()
        .filter(|seg| seg.local)
        .fold(manifest.sealed.local_bytes, |acc, seg| {
            acc.saturating_add(seg.byte_len)
        });
    assert_eq!(manifest.local_bytes(), expected_local_bytes);

    // Every valid decoded manifest must re-encode to the exact same bytes.
    let reencoded = encode_manifest(&manifest).expect("decoded manifest must re-encode cleanly");
    assert_eq!(reencoded, raw, "manifest must round-trip byte-exact");

    // Flipping a byte in the header or trailer digest must fail decoding.
    let mut flipped_hdr = reencoded.clone();
    flipped_hdr[0] ^= 0x01;
    assert!(decode_manifest(&flipped_hdr).is_err());

    let mut flipped_digest = reencoded;
    let last = flipped_digest.len() - 1;
    flipped_digest[last] ^= 0x80;
    assert!(decode_manifest(&flipped_digest).is_err());
}

fn fuzz_manifest_page_bytes(raw: &[u8]) {
    let Ok(page) = decode_manifest_page(raw) else {
        return;
    };

    assert!(!page.segments.is_empty());
    assert!(page.segments.len() <= MANIFEST_PAGE_MAX_SEGMENTS);
    let expected_local_bytes = page
        .segments
        .iter()
        .filter(|seg| seg.local)
        .fold(0u64, |acc, seg| acc.saturating_add(seg.byte_len));
    assert_eq!(page.local_bytes(), expected_local_bytes);

    let reencoded = encode_manifest_page(&page).expect("decoded page must re-encode cleanly");
    assert_eq!(reencoded, raw, "manifest page must round-trip byte-exact");

    let mut flipped_hdr = reencoded.clone();
    flipped_hdr[0] ^= 0x01;
    assert!(decode_manifest_page(&flipped_hdr).is_err());

    let mut flipped_digest = reencoded;
    let last = flipped_digest.len() - 1;
    flipped_digest[last] ^= 0x80;
    assert!(decode_manifest_page(&flipped_digest).is_err());
}

fn fuzz_repaired_manifest(input: &mut Input<'_>) {
    let flags = input.byte();
    let raw = input.rest();
    let use_v2 = flags & 0x08 != 0;
    let header_len = if use_v2 {
        MANIFEST_V2_HEADER_LEN
    } else {
        MANIFEST_HEADER_LEN
    };
    if raw.len() < header_len + MANIFEST_TRAILER_LEN {
        fuzz_manifest_bytes(raw);
        return;
    }
    let mut buf = raw.to_vec();
    if flags & 0x01 != 0 {
        buf[0..8].copy_from_slice(&MANIFEST_MAGIC);
        let ver = if use_v2 {
            MANIFEST_VERSION_V2
        } else {
            MANIFEST_VERSION
        };
        buf[8..12].copy_from_slice(&ver.to_le_bytes());
    }
    if flags & 0x02 != 0 && buf[24..32] == [0u8; 8] {
        buf[24..32].copy_from_slice(&4096u64.to_le_bytes());
    }
    if flags & 0x04 != 0 {
        let body_avail = buf.len() - header_len - MANIFEST_TRAILER_LEN;
        let max_segs = body_avail / MANIFEST_SEGMENT_LEN;
        let raw_segs = u32::from_le_bytes([buf[40], buf[41], buf[42], buf[43]]) as usize;
        let seg_count = if max_segs == 0 {
            0
        } else {
            raw_segs % (max_segs + 1)
        };
        let rem = body_avail - seg_count * MANIFEST_SEGMENT_LEN;
        let max_gaps = rem / MANIFEST_GAP_LEN;
        let raw_gaps = u32::from_le_bytes([buf[44], buf[45], buf[46], buf[47]]) as usize;
        let gap_count = if max_gaps == 0 {
            0
        } else {
            raw_gaps % (max_gaps + 1)
        };
        let target_len = header_len
            + seg_count * MANIFEST_SEGMENT_LEN
            + gap_count * MANIFEST_GAP_LEN
            + MANIFEST_TRAILER_LEN;
        buf.truncate(target_len);
        buf[40..44].copy_from_slice(&(seg_count as u32).to_le_bytes());
        buf[44..48].copy_from_slice(&(gap_count as u32).to_le_bytes());
    }
    seal_manifest_digest(&mut buf);
    fuzz_manifest_bytes(&buf);
}

fn fuzz_scripted_manifest(input: &mut Input<'_>) {
    let partition = u32::from(input.byte() % 16);
    let incarnation = u64::from(input.u16());
    let max_segment_bytes = 256 + u64::from(input.u16());
    let max_segment_age_ns = u64::from(input.u16()) * 1_000;
    let generation = u64::from(input.u32());
    let mut_kind = input.byte() % 9;

    let mut manifest = Manifest::empty(
        partition,
        incarnation,
        CutPolicy {
            max_segment_bytes,
            max_segment_age_ns,
        },
    );
    manifest.generation = generation;

    let mut next_lsn = 1u64;
    let mut prev_digest = GENESIS_DIGEST;
    let mut prev_was_unknown_gap = false;

    for step in 0..MAX_SCRIPT_ITEMS {
        if input.is_empty() {
            break;
        }
        let is_gap = input.byte().is_multiple_of(4);
        let span = 1 + u64::from(input.byte() % 8);
        let Some(last_lsn) = next_lsn.checked_add(span - 1) else {
            break;
        };
        if is_gap {
            let known = input.bool();
            let end_digest = if known {
                synth_digest(step as u64, last_lsn, 0xA5)
            } else {
                GENESIS_DIGEST
            };
            manifest.gaps.push(GapSpan {
                first_lsn: Lsn(next_lsn),
                last_lsn: Lsn(last_lsn),
                end_digest,
            });
            prev_digest = end_digest;
            prev_was_unknown_gap = !known;
        } else {
            let local = input.bool();
            let verified_remote = input.bool();
            let seg_prev = if prev_was_unknown_gap {
                synth_digest(step as u64, next_lsn, 0x33)
            } else {
                prev_digest
            };
            let digest = synth_digest(step as u64, last_lsn, 0x5A);
            let min_len = (MIN_SEGMENT_LEN as u64).saturating_add((span - 1) * 20);
            let extra = u64::from(input.byte());
            manifest.segments.push(SegmentMeta {
                first_lsn: Lsn(next_lsn),
                last_lsn: Lsn(last_lsn),
                record_count: span,
                byte_len: min_len + extra,
                first_timestamp: Timestamp(1_000 + next_lsn),
                last_timestamp: Timestamp(1_000 + last_lsn),
                prev_digest: seg_prev,
                digest,
                local,
                verified_remote,
            });
            prev_digest = digest;
            prev_was_unknown_gap = false;
        }
        let Some(after) = last_lsn.checked_add(1) else {
            break;
        };
        next_lsn = after;
    }

    let encoded = encode_manifest(&manifest).expect("scripted valid manifest encodes");
    fuzz_manifest_bytes(&encoded);
    assert_eq!(manifest.highest_lsn().0, next_lsn - 1);
    assert_eq!(manifest.has_trailing_unknown_gap(), prev_was_unknown_gap);
    if !prev_was_unknown_gap {
        assert_eq!(manifest.next_prev_digest(), prev_digest);
    }

    // Apply one adversarial mutation and verify strict rejection.
    match mut_kind {
        0 if !manifest.segments.is_empty() => {
            // Reserved flag bit set on segment 0 with valid SHA-256.
            let mut bad = encoded;
            bad[MANIFEST_HEADER_LEN + 112] |= 0x04;
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest(&bad).is_err());
        }
        1 => {
            // OOM segment_count > MAX_MANIFEST_SEGMENTS.
            let mut bad = encoded;
            bad[40..44].copy_from_slice(&((MAX_MANIFEST_SEGMENTS as u32) + 1).to_le_bytes());
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest(&bad).is_err());
        }
        2 => {
            // OOM gap_count > MAX_MANIFEST_GAPS.
            let mut bad = encoded;
            bad[44..48].copy_from_slice(&((MAX_MANIFEST_GAPS as u32) + 1).to_le_bytes());
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest(&bad).is_err());
        }
        3 => {
            // Trailing byte appended.
            let mut bad = encoded;
            bad.push(0);
            assert!(decode_manifest(&bad).is_err());
        }
        4 if manifest.segments.len() >= 2 => {
            // Break prev_digest link on segment 1 if adjacent to segment 0.
            if manifest.segments[0].last_lsn.0 + 1 == manifest.segments[1].first_lsn.0 {
                let mut bad = encoded;
                let prev_off = MANIFEST_HEADER_LEN + MANIFEST_SEGMENT_LEN + 48;
                bad[prev_off] ^= 0xFF;
                seal_manifest_digest(&mut bad);
                assert!(decode_manifest(&bad).is_err());
            }
        }
        5 => {
            // Zero max_segment_bytes with valid SHA-256.
            let mut bad = encoded;
            bad[24..32].copy_from_slice(&0u64.to_le_bytes());
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest(&bad).is_err());
        }
        6 if !manifest.gaps.is_empty() => {
            // Inverted gap (last_lsn < first_lsn) with valid SHA-256.
            let mut bad = encoded;
            let gap_off = MANIFEST_HEADER_LEN + manifest.segments.len() * MANIFEST_SEGMENT_LEN;
            bad[gap_off..gap_off + 8].copy_from_slice(&10u64.to_le_bytes());
            bad[gap_off + 8..gap_off + 16].copy_from_slice(&5u64.to_le_bytes());
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest(&bad).is_err());
        }
        7 if !manifest.segments.is_empty() => {
            // Unrecorded hole: shift last segment's first/last LSN forward by 1.
            let mut bad = encoded;
            let last_idx = manifest.segments.len() - 1;
            let seg_off = MANIFEST_HEADER_LEN + last_idx * MANIFEST_SEGMENT_LEN;
            let f = manifest.segments[last_idx].first_lsn.0;
            let l = manifest.segments[last_idx].last_lsn.0;
            if let (Some(nf), Some(nl)) = (f.checked_add(1), l.checked_add(1)) {
                bad[seg_off..seg_off + 8].copy_from_slice(&nf.to_le_bytes());
                bad[seg_off + 8..seg_off + 16].copy_from_slice(&nl.to_le_bytes());
                seal_manifest_digest(&mut bad);
                assert!(decode_manifest(&bad).is_err());
            }
        }
        _ => {
            // u64::MAX LSN overflow in a segment entry.
            let mut bad =
                vec![0u8; MANIFEST_HEADER_LEN + MANIFEST_SEGMENT_LEN + MANIFEST_TRAILER_LEN];
            bad[0..8].copy_from_slice(&MANIFEST_MAGIC);
            bad[8..12].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
            bad[24..32].copy_from_slice(&4096u64.to_le_bytes());
            bad[40..44].copy_from_slice(&1u32.to_le_bytes());
            let s = MANIFEST_HEADER_LEN;
            bad[s..s + 8].copy_from_slice(&u64::MAX.to_le_bytes());
            bad[s + 8..s + 16].copy_from_slice(&u64::MAX.to_le_bytes());
            bad[s + 16..s + 24].copy_from_slice(&2u64.to_le_bytes());
            bad[s + 24..s + 32].copy_from_slice(&(MIN_SEGMENT_LEN as u64 + 20).to_le_bytes());
            bad[s + 112] = FLAG_LOCAL;
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest(&bad).is_err());
        }
    }
}

fn fuzz_scripted_manifest_page(input: &mut Input<'_>) {
    let partition = u32::from(input.byte() % 16);
    let incarnation = u64::from(input.u16());
    let is_genesis_page = input.bool();
    let count = 1 + usize::from(input.byte() % (MAX_SCRIPT_ITEMS as u8));
    let mut_kind = input.byte() % 6;

    let (mut next_lsn, prev_page_first_lsn, prev_page_chain_digest, mut prev_seg_digest) =
        if is_genesis_page {
            (1u64, Lsn::ZERO, GENESIS_DIGEST, GENESIS_DIGEST)
        } else {
            let start = 2 + u64::from(input.u16());
            let prev_first = Lsn(1 + u64::from(input.byte()) % (start - 1));
            (
                start,
                prev_first,
                synth_digest(900, prev_first.0, 0x77),
                synth_digest(901, start - 1, 0x88),
            )
        };
    let page_prev_seg = prev_seg_digest;
    let mut segments = Vec::with_capacity(count);
    for step in 0..count {
        let span = 1 + u64::from(input.byte() % 6);
        let Some(last_lsn) = next_lsn.checked_add(span - 1) else {
            break;
        };
        let digest = synth_digest(step as u64, last_lsn, 0x4E);
        let min_len = (MIN_SEGMENT_LEN as u64).saturating_add((span - 1) * 20);
        let local = input.bool();
        let verified_remote = if local { input.bool() } else { true };
        segments.push(SegmentMeta {
            first_lsn: Lsn(next_lsn),
            last_lsn: Lsn(last_lsn),
            record_count: span,
            byte_len: min_len + u64::from(input.byte()),
            first_timestamp: Timestamp(2_000 + next_lsn),
            last_timestamp: Timestamp(2_000 + last_lsn),
            prev_digest: prev_seg_digest,
            digest,
            local,
            verified_remote,
        });
        prev_seg_digest = digest;
        let Some(after) = last_lsn.checked_add(1) else {
            break;
        };
        next_lsn = after;
    }
    if segments.is_empty() {
        return;
    }
    let first_lsn = segments[0].first_lsn;
    let last_lsn = segments[segments.len() - 1].last_lsn;
    let chain_digest = compute_manifest_page_chain_digest(
        partition,
        incarnation,
        first_lsn,
        last_lsn,
        prev_page_first_lsn,
        &prev_page_chain_digest,
        &page_prev_seg,
        &segments,
    );
    let page = ManifestPage {
        partition,
        incarnation,
        first_lsn,
        last_lsn,
        prev_page_first_lsn,
        prev_page_chain_digest,
        prev_segment_digest: page_prev_seg,
        chain_digest,
        segments,
    };
    let encoded = encode_manifest_page(&page).expect("scripted page encodes");
    fuzz_manifest_page_bytes(&encoded);

    // Mutating `local` / `verified_remote` flags on an entry must preserve `chain_digest`!
    let mut toggled = page.clone();
    toggled.segments[0].local = !toggled.segments[0].local;
    toggled.segments[0].verified_remote = true;
    let toggled_bytes = encode_manifest_page(&toggled).expect("flag-toggled page encodes");
    let decoded_toggled = decode_manifest_page(&toggled_bytes).expect("flag-toggled page decodes");
    assert_eq!(decoded_toggled.chain_digest, page.chain_digest);

    match mut_kind {
        0 => {
            // Non-zero reserved header field with valid file SHA-256.
            let mut bad = encoded;
            bad[44..48].copy_from_slice(&1u32.to_le_bytes());
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest_page(&bad).is_err());
        }
        1 => {
            // Tampered `chain_digest` with valid file SHA-256.
            let mut bad = encoded;
            bad[120] ^= 0x40;
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest_page(&bad).is_err());
        }
        2 => {
            // Reserved flag bit set on segment 0 with valid file SHA-256.
            let mut bad = encoded;
            bad[MANIFEST_PAGE_HEADER_LEN + 112] |= 0x20;
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest_page(&bad).is_err());
        }
        3 => {
            // Segment count exceeding `MANIFEST_PAGE_MAX_SEGMENTS`.
            let mut bad = encoded;
            bad[40..44].copy_from_slice(&((MANIFEST_PAGE_MAX_SEGMENTS as u32) + 1).to_le_bytes());
            seal_manifest_digest(&mut bad);
            assert!(decode_manifest_page(&bad).is_err());
        }
        4 => {
            // Genesis page (`first_lsn == 1`) with non-zero `prev_page_first_lsn`.
            let mut bad = encoded;
            if page.first_lsn == Lsn(1) {
                bad[48..56].copy_from_slice(&1u64.to_le_bytes());
                seal_manifest_digest(&mut bad);
                assert!(decode_manifest_page(&bad).is_err());
            }
        }
        _ => {
            let mut bad = encoded;
            bad.push(0);
            assert!(decode_manifest_page(&bad).is_err());
        }
    }
}

fn synth_digest(step: u64, lsn: u64, tag: u8) -> Digest {
    let mut h = Sha256::new();
    h.update(step.to_le_bytes());
    h.update(lsn.to_le_bytes());
    h.update([tag]);
    let mut d: Digest = h.finalize().into();
    if d == GENESIS_DIGEST {
        d[0] = 1;
    }
    d
}

fn seal_manifest_digest(buf: &mut [u8]) {
    let body_end = buf.len() - MANIFEST_TRAILER_LEN;
    let digest: Digest = Sha256::digest(&buf[..body_end]).into();
    buf[body_end..].copy_from_slice(&digest);
}

/// Deterministic starting corpus covering empty, multi-segment, evicted remote,
/// gapped, OOM-count, reserved-flag, hole, broken-chain, repaired, and scripted
/// manifest inputs.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let policy = CutPolicy {
        max_segment_bytes: 4096,
        max_segment_age_ns: 60_000_000_000,
    };

    // 1. Empty manifest.
    let empty = Manifest::empty(0, 1, policy);
    let empty_bytes = encode_manifest(&empty).expect("empty manifest encodes");
    seeds.push(Script::new().byte(0).raw(&empty_bytes).build());

    // 2. Multi-segment manifest covering local, local+verified_remote, and evicted remote-only.
    let d1 = synth_digest(1, 3, 0x11);
    let d2 = synth_digest(2, 6, 0x22);
    let d3 = synth_digest(3, 9, 0x33);
    let multi = Manifest {
        partition: 7,
        incarnation: 42,
        cut_policy: policy,
        generation: 5,
        sealed: SealedPrefix::default(),
        segments: vec![
            SegmentMeta {
                first_lsn: Lsn(1),
                last_lsn: Lsn(3),
                record_count: 3,
                byte_len: 222,
                first_timestamp: Timestamp(100),
                last_timestamp: Timestamp(102),
                prev_digest: GENESIS_DIGEST,
                digest: d1,
                local: false,
                verified_remote: true,
            },
            SegmentMeta {
                first_lsn: Lsn(4),
                last_lsn: Lsn(6),
                record_count: 3,
                byte_len: 222,
                first_timestamp: Timestamp(103),
                last_timestamp: Timestamp(105),
                prev_digest: d1,
                digest: d2,
                local: true,
                verified_remote: true,
            },
            SegmentMeta {
                first_lsn: Lsn(7),
                last_lsn: Lsn(9),
                record_count: 3,
                byte_len: 222,
                first_timestamp: Timestamp(106),
                last_timestamp: Timestamp(108),
                prev_digest: d2,
                digest: d3,
                local: true,
                verified_remote: false,
            },
        ],
        gaps: Vec::new(),
    };
    let multi_bytes = encode_manifest(&multi).expect("multi manifest encodes");
    seeds.push(Script::new().byte(0).raw(&multi_bytes).build());

    // 3. Checkpoint-installed gapped manifest with anchored end_digest + closed tail segment.
    let gapped = Manifest {
        partition: 2,
        incarnation: 1,
        cut_policy: policy,
        generation: 2,
        sealed: SealedPrefix::default(),
        segments: vec![SegmentMeta {
            first_lsn: Lsn(7),
            last_lsn: Lsn(9),
            record_count: 3,
            byte_len: 222,
            first_timestamp: Timestamp(200),
            last_timestamp: Timestamp(202),
            prev_digest: d2,
            digest: d3,
            local: true,
            verified_remote: false,
        }],
        gaps: vec![GapSpan {
            first_lsn: Lsn(1),
            last_lsn: Lsn(6),
            end_digest: d2,
        }],
    };
    let gapped_bytes = encode_manifest(&gapped).expect("gapped manifest encodes");
    seeds.push(Script::new().byte(0).raw(&gapped_bytes).build());

    // 4. Interleaved segment + anchored gap + segment + unknown trailing gap.
    let interleaved = Manifest {
        partition: 4,
        incarnation: 8,
        cut_policy: policy,
        generation: 4,
        sealed: SealedPrefix::default(),
        segments: vec![
            SegmentMeta {
                first_lsn: Lsn(1),
                last_lsn: Lsn(3),
                record_count: 3,
                byte_len: 222,
                first_timestamp: Timestamp(10),
                last_timestamp: Timestamp(12),
                prev_digest: GENESIS_DIGEST,
                digest: d1,
                local: true,
                verified_remote: false,
            },
            SegmentMeta {
                first_lsn: Lsn(7),
                last_lsn: Lsn(9),
                record_count: 3,
                byte_len: 222,
                first_timestamp: Timestamp(20),
                last_timestamp: Timestamp(22),
                prev_digest: d2,
                digest: d3,
                local: true,
                verified_remote: false,
            },
        ],
        gaps: vec![
            GapSpan {
                first_lsn: Lsn(4),
                last_lsn: Lsn(6),
                end_digest: d2,
            },
            GapSpan {
                first_lsn: Lsn(10),
                last_lsn: Lsn(15),
                end_digest: GENESIS_DIGEST,
            },
        ],
    };
    let interleaved_bytes = encode_manifest(&interleaved).expect("interleaved encodes");
    seeds.push(Script::new().byte(0).raw(&interleaved_bytes).build());

    // 5. OOM segment_count = u32::MAX.
    let mut oom_seg = empty_bytes.clone();
    oom_seg[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    seal_manifest_digest(&mut oom_seg);
    seeds.push(Script::new().byte(0).raw(&oom_seg).build());

    // 6. OOM gap_count = MAX_MANIFEST_GAPS + 1.
    let mut oom_gap = empty_bytes.clone();
    oom_gap[44..48].copy_from_slice(&((MAX_MANIFEST_GAPS as u32) + 1).to_le_bytes());
    seal_manifest_digest(&mut oom_gap);
    seeds.push(Script::new().byte(0).raw(&oom_gap).build());

    // 7. Reserved flag bit 0x80 with valid SHA-256.
    let mut bad_flag = multi_bytes.clone();
    bad_flag[MANIFEST_HEADER_LEN + 112] = FLAG_LOCAL | FLAG_VERIFIED_REMOTE | 0x80;
    seal_manifest_digest(&mut bad_flag);
    seeds.push(Script::new().byte(0).raw(&bad_flag).build());

    // 8. Broken prev_digest chain between adjacent segments with valid SHA-256.
    let mut bad_chain = multi_bytes.clone();
    bad_chain[MANIFEST_HEADER_LEN + MANIFEST_SEGMENT_LEN + 48] ^= 0x01;
    seal_manifest_digest(&mut bad_chain);
    seeds.push(Script::new().byte(0).raw(&bad_chain).build());

    // 9. Mode 1 (SHA-256-repaired with length alignment) over interleaved manifest.
    seeds.push(
        Script::new()
            .byte(1)
            .byte(0x07)
            .raw(&interleaved_bytes)
            .build(),
    );

    // 10. Mode 2: scripted manifest + adversarial mutation.
    let mut s = Script::new();
    s.byte(2)
        .byte(3) // partition
        .u16(9) // incarnation
        .u16(512) // max_segment_bytes
        .u16(100) // max_segment_age_ns
        .u32(7) // generation
        .byte(4) // mut_kind = broken prev_digest
        .byte(1) // segment
        .byte(2) // span 3
        .byte(1) // local
        .byte(0) // verified_remote
        .byte(10) // extra bytes
        .byte(1) // segment
        .byte(2) // span 3
        .byte(1) // local
        .byte(1) // verified_remote
        .byte(10) // extra bytes
        .byte(0) // gap
        .byte(3) // span 4
        .byte(1); // known end_digest
    seeds.push(s.build());

    // 11. Short / truncated edge input.
    seeds.push(Script::new().byte(0).raw(b"ZRAMAN01").build());

    // 12. Valid v2 paged manifest (`sealed.segment_count > 0`) + active tail segment.
    let page_segs = vec![
        SegmentMeta {
            first_lsn: Lsn(1),
            last_lsn: Lsn(3),
            record_count: 3,
            byte_len: 222,
            first_timestamp: Timestamp(100),
            last_timestamp: Timestamp(102),
            prev_digest: GENESIS_DIGEST,
            digest: d1,
            local: false,
            verified_remote: true,
        },
        SegmentMeta {
            first_lsn: Lsn(4),
            last_lsn: Lsn(6),
            record_count: 3,
            byte_len: 222,
            first_timestamp: Timestamp(103),
            last_timestamp: Timestamp(105),
            prev_digest: d1,
            digest: d2,
            local: true,
            verified_remote: true,
        },
    ];
    let page_chain = compute_manifest_page_chain_digest(
        7,
        42,
        Lsn(1),
        Lsn(6),
        Lsn::ZERO,
        &GENESIS_DIGEST,
        &GENESIS_DIGEST,
        &page_segs,
    );
    let v2_manifest = Manifest {
        partition: 7,
        incarnation: 42,
        cut_policy: policy,
        generation: 12,
        sealed: SealedPrefix {
            segment_count: 2,
            page_count: 1,
            last_lsn: Lsn(6),
            last_digest: d2,
            local_bytes: 222,
            head_page_first_lsn: Lsn(1),
            head_page_chain_digest: page_chain,
        },
        segments: vec![SegmentMeta {
            first_lsn: Lsn(7),
            last_lsn: Lsn(9),
            record_count: 3,
            byte_len: 222,
            first_timestamp: Timestamp(106),
            last_timestamp: Timestamp(108),
            prev_digest: d2,
            digest: d3,
            local: true,
            verified_remote: false,
        }],
        gaps: Vec::new(),
    };
    let v2_bytes = encode_manifest(&v2_manifest).expect("v2 manifest encodes");
    seeds.push(Script::new().byte(0).raw(&v2_bytes).build());

    // 13. Non-canonical v2 manifest (`sealed.segment_count == 0`) with valid SHA-256.
    let mut non_canonical_v2 = vec![0u8; MANIFEST_V2_HEADER_LEN + MANIFEST_TRAILER_LEN];
    non_canonical_v2[0..8].copy_from_slice(&MANIFEST_MAGIC);
    non_canonical_v2[8..12].copy_from_slice(&MANIFEST_VERSION_V2.to_le_bytes());
    non_canonical_v2[24..32].copy_from_slice(&4096u64.to_le_bytes());
    seal_manifest_digest(&mut non_canonical_v2);
    seeds.push(Script::new().byte(0).raw(&non_canonical_v2).build());

    // 14. Valid sealed `ManifestPage` (`mpage-*.zrm`) raw bytes.
    let page = ManifestPage {
        partition: 7,
        incarnation: 42,
        first_lsn: Lsn(1),
        last_lsn: Lsn(6),
        prev_page_first_lsn: Lsn::ZERO,
        prev_page_chain_digest: GENESIS_DIGEST,
        prev_segment_digest: GENESIS_DIGEST,
        chain_digest: page_chain,
        segments: page_segs,
    };
    let page_bytes = encode_manifest_page(&page).expect("manifest page encodes");
    seeds.push(Script::new().byte(0).raw(&page_bytes).build());

    // 15. Mode 3: scripted `ManifestPage` + tampered `chain_digest` mutation.
    let mut ps = Script::new();
    ps.byte(3)
        .byte(5) // partition
        .u16(12) // incarnation
        .byte(1) // genesis page
        .byte(2) // 3 segments
        .byte(1) // mut_kind = tampered chain_digest
        .byte(2)
        .byte(1)
        .byte(0)
        .byte(16)
        .byte(1)
        .byte(0)
        .byte(8)
        .byte(3)
        .byte(1)
        .byte(1)
        .byte(24);
    seeds.push(ps.build());

    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert_eq!(corpus.len(), 15);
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
        let big = vec![0x5a; MAX_INPUT_BYTES + 256];
        run(&big);
    }

    #[test]
    fn valid_manifest_round_trips_and_rejects_oom_counts() {
        let mut oom = vec![0u8; MANIFEST_HEADER_LEN + MANIFEST_TRAILER_LEN];
        oom[0..8].copy_from_slice(&MANIFEST_MAGIC);
        oom[8..12].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
        oom[24..32].copy_from_slice(&4096u64.to_le_bytes());
        oom[40..44].copy_from_slice(&((MAX_MANIFEST_SEGMENTS as u32) + 1).to_le_bytes());
        seal_manifest_digest(&mut oom);
        assert!(decode_manifest(&oom).is_err());

        let m = Manifest::empty(1, 2, CutPolicy::default());
        let enc = encode_manifest(&m).unwrap();
        assert_eq!(decode_manifest(&enc).unwrap(), m);
        fuzz_manifest_bytes(&enc);
    }
}
