//! Binary formats and untrusted-byte encoders/decoders for archive segments
//! and manifests.
//!
//! All multi-byte integers are encoded in little-endian byte order. Every
//! decoder treats its input as untrusted, checking magic bytes, versions,
//! reserved flag bits, strict ordering, non-overlap, exact lengths, integer
//! bounds, allocation limits, and SHA-256 digests before accepting any field.

use sha2::{Digest as _, Sha256};
use zr_core::{Lsn, PartitionId, Position, Timestamp};
use zr_io::File;

use crate::error::ArchiveError;

/// A 32-byte SHA-256 digest used to verify and chain archive segments.
pub type Digest = [u8; 32];

/// The sentinel digest (`[0u8; 32]`) used as `prev_digest` for the segment
/// starting at `Lsn(1)` and as `end_digest` for a gap whose ending digest is
/// unknown.
pub const GENESIS_DIGEST: Digest = [0u8; 32];

/// Magic bytes starting every immutable archive segment file (`ZRASEG01`).
pub const SEGMENT_MAGIC: [u8; 8] = *b"ZRASEG01";

/// Current on-disk segment format version.
pub const SEGMENT_VERSION: u32 = 1;

/// Magic bytes starting every segment trailer (`ZRAE`).
pub const SEGMENT_TRAILER_MAGIC: [u8; 4] = *b"ZRAE";

/// Encoded length of a segment header in bytes.
pub const SEGMENT_HEADER_LEN: usize = 64;

/// Encoded length of a segment trailer in bytes (including the 32-byte SHA-256).
pub const SEGMENT_TRAILER_LEN: usize = 68;

/// Fixed per-segment framing overhead in bytes (header plus trailer).
pub const SEGMENT_OVERHEAD_LEN: usize = SEGMENT_HEADER_LEN + SEGMENT_TRAILER_LEN;

/// Encoded length of one record frame header in bytes (`lsn`, `timestamp_ns`, `payload_len`).
pub const RECORD_HEADER_LEN: usize = 20;

/// Smallest valid encoded segment size in bytes (one zero-byte record).
pub const MIN_SEGMENT_LEN: usize = SEGMENT_OVERHEAD_LEN + RECORD_HEADER_LEN;

/// Maximum permitted length of a single archived record payload (256 MiB).
pub const MAX_RECORD_BYTES: usize = 256 << 20;

/// Magic bytes starting every manifest file (`ZRAMAN01`).
pub const MANIFEST_MAGIC: [u8; 8] = *b"ZRAMAN01";

/// Baseline on-disk manifest format version (no sealed manifest pages).
pub const MANIFEST_VERSION: u32 = 1;

/// Two-tier paged on-disk manifest format version (carries a 104-byte
/// [`SealedPrefix`] summary in the header when `sealed.segment_count > 0`).
pub const MANIFEST_VERSION_V2: u32 = 2;

/// Encoded length of a v1 manifest header in bytes.
pub const MANIFEST_HEADER_LEN: usize = 56;

/// Encoded length of the [`SealedPrefix`] summary inside a v2 manifest header.
pub const MANIFEST_SEALED_PREFIX_LEN: usize = 104;

/// Encoded length of a v2 manifest header in bytes (`56 + 104`).
pub const MANIFEST_V2_HEADER_LEN: usize = MANIFEST_HEADER_LEN + MANIFEST_SEALED_PREFIX_LEN;

/// Maximum closed segments kept inline in `manifest.zrm` before spilling
/// contiguous prefix batches into sealed `mpage-*.zrm` page files.
pub const ACTIVE_MANIFEST_MAX_SEGMENTS: usize = 64;

/// Encoded length of one segment entry inside a manifest or manifest page in bytes.
pub const MANIFEST_SEGMENT_LEN: usize = 113;

/// Encoded length of one gap span entry inside a manifest in bytes.
pub const MANIFEST_GAP_LEN: usize = 48;

/// Encoded length of a manifest trailer (SHA-256 digest) in bytes.
pub const MANIFEST_TRAILER_LEN: usize = 32;

/// Magic bytes starting every sealed manifest page file (`ZRAMPG01`).
pub const MANIFEST_PAGE_MAGIC: [u8; 8] = *b"ZRAMPG01";

/// Current on-disk sealed manifest page format version.
pub const MANIFEST_PAGE_VERSION: u32 = 1;

/// Encoded length of a sealed manifest page header in bytes.
pub const MANIFEST_PAGE_HEADER_LEN: usize = 152;

/// Encoded length of a sealed manifest page trailer (SHA-256 digest) in bytes.
pub const MANIFEST_PAGE_TRAILER_LEN: usize = 32;

/// Maximum segment entries stored inside a single sealed `mpage-*.zrm` file.
pub const MANIFEST_PAGE_MAX_SEGMENTS: usize = 1_024;

/// Maximum valid encoded sealed manifest page file length in bytes (`115,896` B).
pub const MAX_MANIFEST_PAGE_BYTES: u64 = (MANIFEST_PAGE_HEADER_LEN as u64)
    + (MANIFEST_PAGE_MAX_SEGMENTS as u64) * (MANIFEST_SEGMENT_LEN as u64)
    + (MANIFEST_PAGE_TRAILER_LEN as u64);

/// Prefix shared by sealed manifest page file names.
pub const MANIFEST_PAGE_PREFIX: &str = "mpage-";

/// Suffix of sealed manifest page files.
pub const MANIFEST_PAGE_EXT: &str = ".zrm";

/// Temporary staging file name written before atomically renaming a sealed
/// manifest page file.
pub const MANIFEST_PAGE_TMP: &str = "mpage.tmp";

/// Manifest segment entry flag bit indicating the `.zra` file is stored locally.
pub const FLAG_LOCAL: u8 = 0x01;

/// Manifest segment entry flag bit indicating the segment has been uploaded to
/// a second copy, read back whole, and verified against its SHA-256 digest.
pub const FLAG_VERIFIED_REMOTE: u8 = 0x02;

const FLAG_KNOWN_MASK: u8 = FLAG_LOCAL | FLAG_VERIFIED_REMOTE;

/// Hard upper bound on inline segment entries accepted in a single
/// `manifest.zrm` by [`decode_manifest`] and [`encode_manifest`] to bound
/// memory allocation on untrusted inputs (while still decoding legacy `0.3.1`
/// v1 manifests up to `1,000,000` inline entries for automatic paged upgrade).
pub const MAX_MANIFEST_SEGMENTS: usize = 1_000_000;

/// Hard upper bound on gap span entries accepted by [`decode_manifest`] and
/// [`encode_manifest`] to bound memory allocation on untrusted inputs.
pub const MAX_MANIFEST_GAPS: usize = 100_000;

/// Maximum valid encoded `manifest.zrm` file length in bytes.
pub const MAX_MANIFEST_BYTES: u64 = (MANIFEST_V2_HEADER_LEN as u64)
    + (MAX_MANIFEST_SEGMENTS as u64) * (MANIFEST_SEGMENT_LEN as u64)
    + (MAX_MANIFEST_GAPS as u64) * (MANIFEST_GAP_LEN as u64)
    + (MANIFEST_TRAILER_LEN as u64);

/// Fixed read buffer size (64 KiB) used by streaming segment verification.
pub const STREAM_READ_BUF_LEN: usize = 64 * 1024;

/// Active manifest file name inside a partition archive directory.
pub const MANIFEST_FILE: &str = "manifest.zrm";

/// Temporary staging file name written before atomically replacing [`MANIFEST_FILE`].
pub const MANIFEST_TMP: &str = "manifest.tmp";

/// Suffix of closed immutable archive segment files.
pub const SEGMENT_EXT: &str = ".zra";

/// Suffix of open staging segment files.
pub const PART_EXT: &str = ".part";

/// Prefix shared by archive segment file names.
pub const SEGMENT_PREFIX: &str = "seg-";

/// Default maximum target segment size (64 MiB).
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 64 << 20;

/// Default maximum record-timestamp span inside one segment (5 minutes).
pub const DEFAULT_MAX_SEGMENT_AGE_NS: u64 = 300_000_000_000;

/// Returns the canonical closed segment file name for `first_lsn`.
pub fn segment_file_name(first_lsn: Lsn) -> String {
    format!("{SEGMENT_PREFIX}{:020}{SEGMENT_EXT}", first_lsn.0)
}

/// Returns the canonical staging file name for `first_lsn`.
pub fn part_file_name(first_lsn: Lsn) -> String {
    format!("{SEGMENT_PREFIX}{:020}{PART_EXT}", first_lsn.0)
}

/// Returns the canonical sealed manifest page file name covering
/// `[first_lsn, last_lsn]`.
pub fn manifest_page_file_name(first_lsn: Lsn, last_lsn: Lsn) -> String {
    format!(
        "{MANIFEST_PAGE_PREFIX}{:020}-{:020}{MANIFEST_PAGE_EXT}",
        first_lsn.0, last_lsn.0
    )
}

/// Parses a canonical sealed manifest page file name
/// (`mpage-<first_lsn:020>-<last_lsn:020>.zrm`), returning `(first_lsn, last_lsn)`.
pub fn parse_manifest_page_file_name(name: &str) -> Option<(Lsn, Lsn)> {
    let rest = name
        .strip_prefix(MANIFEST_PAGE_PREFIX)?
        .strip_suffix(MANIFEST_PAGE_EXT)?;
    let (first_str, last_str) = rest.split_once('-')?;
    if first_str.len() != 20
        || last_str.len() != 20
        || !first_str.bytes().all(|b| b.is_ascii_digit())
        || !last_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let first = first_str.parse::<u64>().ok()?;
    let last = last_str.parse::<u64>().ok()?;
    if first == 0 || last < first {
        return None;
    }
    Some((Lsn(first), Lsn(last)))
}

/// Formats a 32-byte SHA-256 digest as 64 lowercase hexadecimal ASCII characters.
pub fn hex_digest(digest: &Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Deterministic policy controlling where closed archive segments end.
///
/// Both thresholds depend strictly on record payload lengths and record
/// timestamps — never on wall-clock time or log batch boundaries — so every
/// member writes byte-identical segments and SHA-256 chain heads.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CutPolicy {
    /// Target maximum encoded segment length in bytes (including the 64-byte
    /// header and 68-byte trailer). Must be non-zero. A single record whose
    /// framed segment exceeds this limit is placed in its own single-record
    /// segment and closed immediately.
    pub max_segment_bytes: u64,
    /// Maximum span `record_ts.saturating_sub(first_record_ts)` in nanoseconds
    /// within one segment. `0` disables age-based cuts.
    pub max_segment_age_ns: u64,
}

impl CutPolicy {
    /// Validates the policy fields.
    pub fn validate(&self) -> Result<(), ArchiveError> {
        if self.max_segment_bytes == 0 {
            return Err(ArchiveError::Config(
                "max_segment_bytes must be non-zero".into(),
            ));
        }
        Ok(())
    }
}

impl Default for CutPolicy {
    fn default() -> Self {
        CutPolicy {
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            max_segment_age_ns: DEFAULT_MAX_SEGMENT_AGE_NS,
        }
    }
}

/// Decoded 64-byte header at the start of an immutable archive segment.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SegmentHeader {
    /// Partition identifier this segment belongs to.
    pub partition: PartitionId,
    /// Group life (incarnation) identifier (`0` when unused).
    pub incarnation: u64,
    /// First record [`Lsn`] stored in this segment (`>= 1`).
    pub first_lsn: Lsn,
    /// SHA-256 digest of the immediately preceding segment, or
    /// [`GENESIS_DIGEST`] at genesis.
    pub prev_digest: Digest,
}

/// Decoded 68-byte trailer at the end of an immutable archive segment.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SegmentTrailer {
    /// Number of contiguous records in this segment (`>= 1`).
    pub record_count: u64,
    /// Last record [`Lsn`] stored in this segment (`first_lsn + record_count - 1`).
    pub last_lsn: Lsn,
    /// Timestamp of record 0 in this segment.
    pub first_timestamp: Timestamp,
    /// Timestamp of record `record_count - 1` in this segment.
    pub last_timestamp: Timestamp,
    /// SHA-256 digest over all preceding bytes of the segment (`0..len - 32`).
    pub digest: Digest,
}

/// Verified metadata extracted from a complete segment file or byte slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedSegment {
    /// Verified segment header.
    pub header: SegmentHeader,
    /// Verified segment trailer.
    pub trailer: SegmentTrailer,
    /// Total encoded segment length in bytes.
    pub byte_len: u64,
}

impl VerifiedSegment {
    /// Builds a [`SegmentMeta`] manifest entry with the given storage flags.
    pub fn to_meta(&self, local: bool, verified_remote: bool) -> SegmentMeta {
        SegmentMeta {
            first_lsn: self.header.first_lsn,
            last_lsn: self.trailer.last_lsn,
            record_count: self.trailer.record_count,
            byte_len: self.byte_len,
            first_timestamp: self.trailer.first_timestamp,
            last_timestamp: self.trailer.last_timestamp,
            prev_digest: self.header.prev_digest,
            digest: self.trailer.digest,
            local,
            verified_remote,
        }
    }
}

/// One closed segment's metadata entry stored in [`Manifest`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SegmentMeta {
    /// First record [`Lsn`] in the segment (`>= 1`).
    pub first_lsn: Lsn,
    /// Last record [`Lsn`] in the segment.
    pub last_lsn: Lsn,
    /// Number of records in the segment (`>= 1`).
    pub record_count: u64,
    /// Total encoded length of the `.zra` file in bytes.
    pub byte_len: u64,
    /// Timestamp of record 0.
    pub first_timestamp: Timestamp,
    /// Timestamp of record `record_count - 1`.
    pub last_timestamp: Timestamp,
    /// SHA-256 digest of the preceding segment (or [`GENESIS_DIGEST`]).
    pub prev_digest: Digest,
    /// SHA-256 digest of this segment.
    pub digest: Digest,
    /// Whether the `.zra` file is expected on local disk.
    pub local: bool,
    /// Whether a copy in the second store was uploaded, read back whole, and
    /// matched against [`digest`](Self::digest).
    pub verified_remote: bool,
}

impl SegmentMeta {
    /// Returns `true` if all content and chain fields equal `verified` (ignoring
    /// the `local` and `verified_remote` presence flags).
    pub fn matches_verified(&self, verified: &VerifiedSegment) -> bool {
        self.first_lsn == verified.header.first_lsn
            && self.last_lsn == verified.trailer.last_lsn
            && self.record_count == verified.trailer.record_count
            && self.byte_len == verified.byte_len
            && self.first_timestamp == verified.trailer.first_timestamp
            && self.last_timestamp == verified.trailer.last_timestamp
            && self.prev_digest == verified.header.prev_digest
            && self.digest == verified.trailer.digest
    }

    /// Encodes the `local` and `verified_remote` booleans into the manifest
    /// flags byte.
    pub fn flags(&self) -> u8 {
        let mut flags = 0u8;
        if self.local {
            flags |= FLAG_LOCAL;
        }
        if self.verified_remote {
            flags |= FLAG_VERIFIED_REMOTE;
        }
        flags
    }
}

/// An inclusive range of [`Lsn`]s skipped locally (for example, after
/// installing a peer checkpoint) and awaiting peer or second-copy repair.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GapSpan {
    /// First missing [`Lsn`] (inclusive, `>= 1`).
    pub first_lsn: Lsn,
    /// Last missing [`Lsn`] (inclusive, `>= first_lsn`).
    pub last_lsn: Lsn,
    /// Expected SHA-256 digest of the segment ending at `last_lsn`, or
    /// [`GENESIS_DIGEST`] when unknown.
    pub end_digest: Digest,
}

/// Summary of the contiguous gap-free prefix of closed segments spilled out of
/// `manifest.zrm` into sealed `mpage-*.zrm` page files.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SealedPrefix {
    /// Total number of closed segments stored across all sealed manifest pages.
    pub segment_count: u64,
    /// Total number of sealed manifest page files (`mpage-*.zrm`).
    pub page_count: u64,
    /// Inclusive `last_lsn` of the newest segment in the sealed prefix
    /// ([`Lsn::ZERO`] when `segment_count == 0`).
    pub last_lsn: Lsn,
    /// SHA-256 digest of the newest segment in the sealed prefix
    /// ([`GENESIS_DIGEST`] when `segment_count == 0`).
    pub last_digest: Digest,
    /// Total encoded byte size of sealed-prefix segments currently marked
    /// `local == true`.
    pub local_bytes: u64,
    /// `first_lsn` of the newest (tail) sealed manifest page ([`Lsn::ZERO`]
    /// when `segment_count == 0`).
    pub head_page_first_lsn: Lsn,
    /// Immutable `chain_digest` of the newest (tail) sealed manifest page
    /// ([`GENESIS_DIGEST`] when `segment_count == 0`).
    pub head_page_chain_digest: Digest,
}

/// One sealed manifest page (`mpage-<first_lsn:020>-<last_lsn:020>.zrm`)
/// holding up to [`MANIFEST_PAGE_MAX_SEGMENTS`] contiguous closed segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestPage {
    /// Partition identifier this page belongs to.
    pub partition: PartitionId,
    /// Group life (incarnation) identifier (`0` when unused).
    pub incarnation: u64,
    /// First record [`Lsn`] of `segments[0]`.
    pub first_lsn: Lsn,
    /// Last record [`Lsn`] of `segments[segments.len() - 1]`.
    pub last_lsn: Lsn,
    /// `first_lsn` of the immediately preceding sealed page, or [`Lsn::ZERO`]
    /// for the genesis page starting at `Lsn(1)`.
    pub prev_page_first_lsn: Lsn,
    /// Immutable `chain_digest` of the immediately preceding sealed page, or
    /// [`GENESIS_DIGEST`] for the genesis page starting at `Lsn(1)`.
    pub prev_page_chain_digest: Digest,
    /// SHA-256 digest of the segment immediately preceding `segments[0]`, or
    /// [`GENESIS_DIGEST`] when `first_lsn == Lsn(1)`.
    pub prev_segment_digest: Digest,
    /// Immutable SHA-256 chain digest over the page identity, predecessor page
    /// chain link, and the 112 immutable bytes (excluding mutable presence
    /// flags) of every segment entry in [`segments`](Self::segments).
    pub chain_digest: Digest,
    /// Contiguous closed segments (`1..=MANIFEST_PAGE_MAX_SEGMENTS`), strictly
    /// ascending by [`SegmentMeta::first_lsn`].
    pub segments: Vec<SegmentMeta>,
}

impl ManifestPage {
    /// Returns the total encoded byte count of segments in this page marked
    /// `local == true` (saturating on overflow).
    pub fn local_bytes(&self) -> u64 {
        self.segments
            .iter()
            .filter(|seg| seg.local)
            .fold(0u64, |acc, seg| acc.saturating_add(seg.byte_len))
    }
}

/// Partition archive manifest stored atomically in `manifest.zrm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Partition identifier this archive holds.
    pub partition: PartitionId,
    /// Group life (incarnation) identifier (`0` when unused).
    pub incarnation: u64,
    /// Fixed deterministic segment cut policy for this directory.
    pub cut_policy: CutPolicy,
    /// Monotonically increasing durable manifest update counter.
    pub generation: u64,
    /// Summary of any contiguous gap-free prefix spilled into sealed
    /// `mpage-*.zrm` page files (`SealedPrefix::default()` when all segments
    /// live inline in [`segments`](Self::segments)).
    pub sealed: SealedPrefix,
    /// Active tail closed segments after [`sealed`](Self::sealed), strictly
    /// ascending by [`SegmentMeta::first_lsn`].
    pub segments: Vec<SegmentMeta>,
    /// Unfilled gap spans, strictly ascending by [`GapSpan::first_lsn`] and
    /// disjoint from [`sealed`](Self::sealed) and [`segments`](Self::segments).
    pub gaps: Vec<GapSpan>,
}

impl Manifest {
    /// Creates an empty manifest at generation `0`.
    pub fn empty(partition: PartitionId, incarnation: u64, cut_policy: CutPolicy) -> Self {
        Manifest {
            partition,
            incarnation,
            cut_policy,
            generation: 0,
            sealed: SealedPrefix::default(),
            segments: Vec::new(),
            gaps: Vec::new(),
        }
    }

    /// Returns the total number of closed segments tracked across both sealed
    /// `mpage-*.zrm` pages and inline [`segments`](Self::segments).
    pub fn total_segment_count(&self) -> u64 {
        self.sealed
            .segment_count
            .saturating_add(self.segments.len() as u64)
    }

    /// Returns `true` if there are no gaps and every closed segment is either
    /// present locally or verified in a second copy.
    pub fn is_whole(&self) -> bool {
        self.gaps.is_empty()
            && self
                .segments
                .iter()
                .all(|seg| seg.local || seg.verified_remote)
    }

    /// Returns the total encoded byte count of all closed segments (across
    /// sealed pages and inline tail segments) marked `local == true`
    /// (saturating on overflow).
    pub fn local_bytes(&self) -> u64 {
        self.segments
            .iter()
            .filter(|seg| seg.local)
            .fold(self.sealed.local_bytes, |acc, seg| {
                acc.saturating_add(seg.byte_len)
            })
    }

    /// Returns the highest [`Lsn`] covered by either a closed segment or a
    /// recorded gap, or [`Lsn::ZERO`] when empty.
    pub fn highest_lsn(&self) -> Lsn {
        let seg_last = self
            .segments
            .last()
            .map_or(self.sealed.last_lsn, |s| s.last_lsn);
        let gap_last = self.gaps.last().map_or(Lsn::ZERO, |g| g.last_lsn);
        seg_last.max(gap_last)
    }

    /// Returns the `prev_digest` that the next contiguous segment starting
    /// after [`highest_lsn`](Self::highest_lsn) must carry.
    pub fn next_prev_digest(&self) -> Digest {
        let (seg_last, seg_digest) = self
            .segments
            .last()
            .map_or((self.sealed.last_lsn, self.sealed.last_digest), |s| {
                (s.last_lsn, s.digest)
            });
        match self.gaps.last() {
            None => seg_digest,
            Some(gap) => {
                if seg_last > gap.last_lsn {
                    seg_digest
                } else {
                    gap.end_digest
                }
            }
        }
    }

    /// Returns `true` when the highest-LSN entry in the manifest is a
    /// [`GapSpan`] whose `end_digest` is unknown ([`GENESIS_DIGEST`]).
    pub fn has_trailing_unknown_gap(&self) -> bool {
        let seg_last = self
            .segments
            .last()
            .map_or(self.sealed.last_lsn, |s| s.last_lsn);
        match self.gaps.last() {
            None => false,
            Some(gap) => gap.last_lsn > seg_last && gap.end_digest == GENESIS_DIGEST,
        }
    }
}

/// One record read back from a verified archive segment during restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivedRecord {
    /// Partition and [`Lsn`] of this record.
    pub position: Position,
    /// Record timestamp in nanoseconds since the Unix epoch.
    pub timestamp: Timestamp,
    /// Raw `RecordView` payload bytes as committed in the log.
    pub payload: Vec<u8>,
}

/// Encodes a 64-byte segment header in little-endian wire layout.
pub fn encode_segment_header(header: &SegmentHeader) -> [u8; SEGMENT_HEADER_LEN] {
    let mut buf = [0u8; SEGMENT_HEADER_LEN];
    buf[0..8].copy_from_slice(&SEGMENT_MAGIC);
    buf[8..12].copy_from_slice(&SEGMENT_VERSION.to_le_bytes());
    buf[12..16].copy_from_slice(&header.partition.to_le_bytes());
    buf[16..24].copy_from_slice(&header.incarnation.to_le_bytes());
    buf[24..32].copy_from_slice(&header.first_lsn.0.to_le_bytes());
    buf[32..64].copy_from_slice(&header.prev_digest);
    buf
}

/// Decodes and validates a 64-byte segment header from untrusted bytes.
pub fn decode_segment_header(bytes: &[u8]) -> Result<SegmentHeader, ArchiveError> {
    if bytes.len() != SEGMENT_HEADER_LEN {
        return Err(ArchiveError::Corrupt(format!(
            "segment header length {} != {SEGMENT_HEADER_LEN}",
            bytes.len()
        )));
    }
    if bytes[0..8] != SEGMENT_MAGIC {
        return Err(ArchiveError::Corrupt("invalid segment header magic".into()));
    }
    let version = read_u32_le(bytes, 8)?;
    if version != SEGMENT_VERSION {
        return Err(ArchiveError::Corrupt(format!(
            "unsupported segment version {version}"
        )));
    }
    let partition = read_u32_le(bytes, 12)?;
    let incarnation = read_u64_le(bytes, 16)?;
    let first_lsn = Lsn(read_u64_le(bytes, 24)?);
    if first_lsn == Lsn::ZERO {
        return Err(ArchiveError::Corrupt("segment first_lsn is zero".into()));
    }
    let prev_digest = read_digest(bytes, 32)?;
    Ok(SegmentHeader {
        partition,
        incarnation,
        first_lsn,
        prev_digest,
    })
}

/// Encodes the 20-byte record frame header (`lsn`, `timestamp_ns`, `payload_len`).
pub fn encode_record_header(
    lsn: Lsn,
    timestamp: Timestamp,
    payload_len: u32,
) -> [u8; RECORD_HEADER_LEN] {
    let mut buf = [0u8; RECORD_HEADER_LEN];
    buf[0..8].copy_from_slice(&lsn.0.to_le_bytes());
    buf[8..16].copy_from_slice(&timestamp.0.to_le_bytes());
    buf[16..20].copy_from_slice(&payload_len.to_le_bytes());
    buf
}

/// Encodes the 36-byte trailer prefix (everything in the trailer before the
/// 32-byte SHA-256 digest).
pub(crate) fn encode_trailer_prefix(
    record_count: u64,
    last_lsn: Lsn,
    first_timestamp: Timestamp,
    last_timestamp: Timestamp,
) -> [u8; SEGMENT_TRAILER_LEN - 32] {
    let mut buf = [0u8; SEGMENT_TRAILER_LEN - 32];
    buf[0..4].copy_from_slice(&SEGMENT_TRAILER_MAGIC);
    buf[4..12].copy_from_slice(&record_count.to_le_bytes());
    buf[12..20].copy_from_slice(&last_lsn.0.to_le_bytes());
    buf[20..28].copy_from_slice(&first_timestamp.0.to_le_bytes());
    buf[28..36].copy_from_slice(&last_timestamp.0.to_le_bytes());
    buf
}

/// Encodes a complete 68-byte segment trailer in little-endian wire layout.
pub fn encode_segment_trailer(trailer: &SegmentTrailer) -> [u8; SEGMENT_TRAILER_LEN] {
    let mut buf = [0u8; SEGMENT_TRAILER_LEN];
    let prefix = encode_trailer_prefix(
        trailer.record_count,
        trailer.last_lsn,
        trailer.first_timestamp,
        trailer.last_timestamp,
    );
    buf[0..36].copy_from_slice(&prefix);
    buf[36..68].copy_from_slice(&trailer.digest);
    buf
}

/// Decodes and validates a 68-byte segment trailer against its header's `first_lsn`.
pub fn decode_segment_trailer(
    bytes: &[u8],
    first_lsn: Lsn,
) -> Result<SegmentTrailer, ArchiveError> {
    if bytes.len() != SEGMENT_TRAILER_LEN {
        return Err(ArchiveError::Corrupt(format!(
            "segment trailer length {} != {SEGMENT_TRAILER_LEN}",
            bytes.len()
        )));
    }
    if bytes[0..4] != SEGMENT_TRAILER_MAGIC {
        return Err(ArchiveError::Corrupt(
            "invalid segment trailer magic".into(),
        ));
    }
    let record_count = read_u64_le(bytes, 4)?;
    if record_count == 0 {
        return Err(ArchiveError::Corrupt(
            "segment trailer record_count is zero".into(),
        ));
    }
    let last_lsn = Lsn(read_u64_le(bytes, 12)?);
    let expected_last = first_lsn
        .0
        .checked_add(record_count - 1)
        .ok_or_else(|| ArchiveError::Corrupt("segment last_lsn overflows u64".into()))?;
    if last_lsn.0 != expected_last {
        return Err(ArchiveError::Corrupt(format!(
            "segment trailer last_lsn {} != expected {expected_last}",
            last_lsn.0
        )));
    }
    let first_timestamp = Timestamp(read_u64_le(bytes, 20)?);
    let last_timestamp = Timestamp(read_u64_le(bytes, 28)?);
    let digest = read_digest(bytes, 36)?;
    Ok(SegmentTrailer {
        record_count,
        last_lsn,
        first_timestamp,
        last_timestamp,
        digest,
    })
}

/// Validates a complete segment byte slice end to end: header, optional
/// partition and incarnation, trailer, full SHA-256 digest, and every framed
/// record's contiguous LSN, length bound, and timestamps.
pub fn verify_segment_bytes(
    bytes: &[u8],
    expected_partition: Option<PartitionId>,
    expected_incarnation: Option<u64>,
) -> Result<VerifiedSegment, ArchiveError> {
    if bytes.len() < MIN_SEGMENT_LEN {
        return Err(ArchiveError::Corrupt(format!(
            "segment length {} is smaller than minimum {MIN_SEGMENT_LEN}",
            bytes.len()
        )));
    }
    let header = decode_segment_header(&bytes[..SEGMENT_HEADER_LEN])?;
    check_header_identity(&header, expected_partition, expected_incarnation)?;

    let records_end = bytes.len() - SEGMENT_TRAILER_LEN;
    let trailer = decode_segment_trailer(&bytes[records_end..], header.first_lsn)?;

    let computed: Digest = Sha256::digest(&bytes[..bytes.len() - 32]).into();
    if computed != trailer.digest {
        return Err(ArchiveError::DigestMismatch {
            first_lsn: header.first_lsn,
            expected: trailer.digest,
            actual: computed,
        });
    }

    let mut pos = SEGMENT_HEADER_LEN;
    let mut expected_lsn = Some(header.first_lsn);
    let mut count = 0u64;
    let mut first_ts = Timestamp(0);
    let mut last_ts = Timestamp(0);

    while pos < records_end {
        if records_end - pos < RECORD_HEADER_LEN {
            return Err(ArchiveError::Corrupt(
                "truncated record frame header in segment".into(),
            ));
        }
        let lsn = Lsn(read_u64_le(bytes, pos)?);
        let ts = Timestamp(read_u64_le(bytes, pos + 8)?);
        let payload_len = read_u32_le(bytes, pos + 16)?;
        if expected_lsn != Some(lsn) {
            return Err(ArchiveError::Corrupt(format!(
                "non-contiguous record LSN {lsn} in segment starting at {}",
                header.first_lsn
            )));
        }
        expected_lsn = lsn.0.checked_add(1).map(Lsn);
        let payload_len_usize = usize::try_from(payload_len)
            .map_err(|_| ArchiveError::Corrupt("record payload length exceeds usize".into()))?;
        if payload_len_usize > MAX_RECORD_BYTES {
            return Err(ArchiveError::Corrupt(format!(
                "record payload length {payload_len_usize} exceeds limit {MAX_RECORD_BYTES}"
            )));
        }
        pos += RECORD_HEADER_LEN;
        if payload_len_usize > records_end - pos {
            return Err(ArchiveError::Corrupt(
                "truncated record payload in segment".into(),
            ));
        }
        pos += payload_len_usize;
        if count == 0 {
            first_ts = ts;
        }
        last_ts = ts;
        count += 1;
    }

    check_trailer_counts(&header, &trailer, count, first_ts, last_ts)?;
    Ok(VerifiedSegment {
        header,
        trailer,
        byte_len: bytes.len() as u64,
    })
}

/// Validates a segment file in a single streaming pass using a 64 KiB read buffer.
pub fn verify_segment_file(
    file: &dyn File,
    expected_partition: Option<PartitionId>,
    expected_incarnation: Option<u64>,
) -> Result<VerifiedSegment, ArchiveError> {
    let mut buf = vec![0u8; STREAM_READ_BUF_LEN];
    verify_segment_file_with_buf(file, expected_partition, expected_incarnation, &mut buf)
}

/// Single-pass streaming verification using a caller-supplied sequential read buffer.
pub fn verify_segment_file_with_buf(
    file: &dyn File,
    expected_partition: Option<PartitionId>,
    expected_incarnation: Option<u64>,
    buf: &mut [u8],
) -> Result<VerifiedSegment, ArchiveError> {
    if buf.is_empty() {
        return Err(ArchiveError::Config(
            "streaming verification buffer must be non-empty".into(),
        ));
    }
    let file_len = file.len().map_err(ArchiveError::from_io)?;
    if file_len < MIN_SEGMENT_LEN as u64 {
        return Err(ArchiveError::Corrupt(format!(
            "segment file length {file_len} is smaller than minimum {MIN_SEGMENT_LEN}"
        )));
    }
    let mut reader = SeqReader::new(file, buf, 0, file_len);
    let mut hdr_buf = [0u8; SEGMENT_HEADER_LEN];
    reader.read_exact(&mut hdr_buf)?;
    let header = decode_segment_header(&hdr_buf)?;
    check_header_identity(&header, expected_partition, expected_incarnation)?;

    let mut hasher = Sha256::new();
    hasher.update(hdr_buf);

    let records_end = file_len - SEGMENT_TRAILER_LEN as u64;
    let mut pos = SEGMENT_HEADER_LEN as u64;
    let mut expected_lsn = Some(header.first_lsn);
    let mut count = 0u64;
    let mut first_ts = Timestamp(0);
    let mut last_ts = Timestamp(0);
    let mut rec_hdr = [0u8; RECORD_HEADER_LEN];

    while pos < records_end {
        if records_end - pos < RECORD_HEADER_LEN as u64 {
            return Err(ArchiveError::Corrupt(
                "truncated record frame header in segment file".into(),
            ));
        }
        reader.read_exact(&mut rec_hdr)?;
        hasher.update(rec_hdr);

        let lsn = Lsn(read_u64_le(&rec_hdr, 0)?);
        let ts = Timestamp(read_u64_le(&rec_hdr, 8)?);
        let payload_len = read_u32_le(&rec_hdr, 16)?;
        if expected_lsn != Some(lsn) {
            return Err(ArchiveError::Corrupt(format!(
                "non-contiguous record LSN {lsn} in segment starting at {}",
                header.first_lsn
            )));
        }
        expected_lsn = lsn.0.checked_add(1).map(Lsn);
        let payload_len_u64 = u64::from(payload_len);
        if payload_len_u64 > MAX_RECORD_BYTES as u64 {
            return Err(ArchiveError::Corrupt(format!(
                "record payload length {payload_len_u64} exceeds limit {MAX_RECORD_BYTES}"
            )));
        }
        pos += RECORD_HEADER_LEN as u64;
        if payload_len_u64 > records_end - pos {
            return Err(ArchiveError::Corrupt(
                "truncated record payload in segment file".into(),
            ));
        }

        reader.hash_exact(payload_len_u64, &mut hasher)?;
        pos += payload_len_u64;

        if count == 0 {
            first_ts = ts;
        }
        last_ts = ts;
        count += 1;
    }

    let mut trl_buf = [0u8; SEGMENT_TRAILER_LEN];
    reader.read_exact(&mut trl_buf)?;
    let trailer = decode_segment_trailer(&trl_buf, header.first_lsn)?;
    hasher.update(&trl_buf[..SEGMENT_TRAILER_LEN - 32]);
    let computed: Digest = hasher.finalize().into();
    if computed != trailer.digest {
        return Err(ArchiveError::DigestMismatch {
            first_lsn: header.first_lsn,
            expected: trailer.digest,
            actual: computed,
        });
    }

    check_trailer_counts(&header, &trailer, count, first_ts, last_ts)?;
    Ok(VerifiedSegment {
        header,
        trailer,
        byte_len: file_len,
    })
}

/// Verifies `bytes` end to end and invokes `visit` for every record with
/// `lsn >= from_lsn`. No record is delivered if verification fails.
pub fn read_segment_records_from_bytes(
    bytes: &[u8],
    from_lsn: Lsn,
    expected_partition: Option<PartitionId>,
    expected_incarnation: Option<u64>,
    mut visit: impl FnMut(ArchivedRecord) -> Result<(), ArchiveError>,
) -> Result<u64, ArchiveError> {
    let verified = verify_segment_bytes(bytes, expected_partition, expected_incarnation)?;
    stream_verified_slice_records(bytes, &verified, from_lsn, &mut visit)
}

/// Streams records with `lsn >= from_lsn` from a byte slice already validated
/// by [`verify_segment_bytes`].
pub(crate) fn stream_verified_slice_records(
    bytes: &[u8],
    verified: &VerifiedSegment,
    from_lsn: Lsn,
    visit: &mut impl FnMut(ArchivedRecord) -> Result<(), ArchiveError>,
) -> Result<u64, ArchiveError> {
    let records_end = bytes.len() - SEGMENT_TRAILER_LEN;
    let mut pos = SEGMENT_HEADER_LEN;
    let mut delivered = 0u64;

    while pos < records_end {
        let lsn = Lsn(read_u64_le(bytes, pos)?);
        let timestamp = Timestamp(read_u64_le(bytes, pos + 8)?);
        let payload_len = usize::try_from(read_u32_le(bytes, pos + 16)?)
            .map_err(|_| ArchiveError::Corrupt("record payload length exceeds usize".into()))?;
        pos += RECORD_HEADER_LEN;
        let payload_end = pos
            .checked_add(payload_len)
            .filter(|&end| end <= records_end)
            .ok_or_else(|| ArchiveError::Corrupt("truncated record payload in segment".into()))?;
        if lsn >= from_lsn {
            visit(ArchivedRecord {
                position: Position {
                    partition: verified.header.partition,
                    lsn,
                },
                timestamp,
                payload: bytes[pos..payload_end].to_vec(),
            })?;
            delivered += 1;
        }
        pos = payload_end;
    }

    Ok(delivered)
}

/// Verifies `file` with a single streaming 64 KiB pass and then streams every
/// record with `lsn >= from_lsn` to `visit` without buffering the whole file.
///
/// No record is delivered if Pass-1 segment verification fails. During Pass 2
/// every byte from offset `0` through the verified trailer is re-hashed and
/// checked against `verified` (plus file length at start and end) so a
/// concurrent file mutation fails closed with an error at segment completion.
pub fn read_segment_records_from_file(
    file: &dyn File,
    from_lsn: Lsn,
    expected_partition: Option<PartitionId>,
    expected_incarnation: Option<u64>,
    mut visit: impl FnMut(ArchivedRecord) -> Result<(), ArchiveError>,
) -> Result<u64, ArchiveError> {
    let mut buf = vec![0u8; STREAM_READ_BUF_LEN];
    let verified =
        verify_segment_file_with_buf(file, expected_partition, expected_incarnation, &mut buf)?;
    stream_verified_file_records(file, &verified, from_lsn, &mut buf, &mut visit)
}

/// Streams records with `lsn >= from_lsn` from a file whose digest was just
/// verified against `verified`, using `buf` for buffered sequential reads.
///
/// Re-verifies `file.len() == verified.byte_len`, header equality, framing
/// lengths, record counts, trailer equality, full SHA-256 digest (including
/// skipped records with `lsn < from_lsn`), and trailing
/// `file.len() == verified.byte_len` so concurrent external file mutation
/// fails closed. Callers that must be atomic across errors should write
/// delivered records to a temporary staging target and discard it on `Err`.
pub fn stream_verified_file_records(
    file: &dyn File,
    verified: &VerifiedSegment,
    from_lsn: Lsn,
    buf: &mut [u8],
    visit: &mut impl FnMut(ArchivedRecord) -> Result<(), ArchiveError>,
) -> Result<u64, ArchiveError> {
    if buf.is_empty() {
        return Err(ArchiveError::Config(
            "streaming restore buffer must be non-empty".into(),
        ));
    }
    let start_len = file.len().map_err(ArchiveError::from_io)?;
    if start_len != verified.byte_len {
        return Err(ArchiveError::Corrupt(format!(
            "segment file length {start_len} changed from verified {} during restore",
            verified.byte_len
        )));
    }
    let records_end = verified.byte_len - SEGMENT_TRAILER_LEN as u64;
    let mut reader = SeqReader::new(file, buf, 0, verified.byte_len);

    let mut hdr_buf = [0u8; SEGMENT_HEADER_LEN];
    reader.read_exact(&mut hdr_buf)?;
    let header = decode_segment_header(&hdr_buf)?;
    if header != verified.header {
        return Err(ArchiveError::Corrupt(
            "segment header changed during restore".into(),
        ));
    }

    let mut hasher = Sha256::new();
    hasher.update(hdr_buf);

    let mut pos = SEGMENT_HEADER_LEN as u64;
    let mut expected_lsn = Some(verified.header.first_lsn);
    let mut count = 0u64;
    let mut delivered = 0u64;
    let mut first_ts = Timestamp(0);
    let mut last_ts = Timestamp(0);
    let mut rec_hdr = [0u8; RECORD_HEADER_LEN];

    while pos < records_end {
        if records_end - pos < RECORD_HEADER_LEN as u64 {
            return Err(ArchiveError::Corrupt(
                "truncated record frame header while restoring segment".into(),
            ));
        }
        reader.read_exact(&mut rec_hdr)?;
        hasher.update(rec_hdr);

        let lsn = Lsn(read_u64_le(&rec_hdr, 0)?);
        let timestamp = Timestamp(read_u64_le(&rec_hdr, 8)?);
        let payload_len = read_u32_le(&rec_hdr, 16)?;
        if expected_lsn != Some(lsn) {
            return Err(ArchiveError::Corrupt(
                "record LSN changed during restore".into(),
            ));
        }
        expected_lsn = lsn.0.checked_add(1).map(Lsn);
        let payload_len_u64 = u64::from(payload_len);
        if payload_len_u64 > MAX_RECORD_BYTES as u64 {
            return Err(ArchiveError::Corrupt(
                "record payload length exceeds limit during restore".into(),
            ));
        }
        pos += RECORD_HEADER_LEN as u64;
        if payload_len_u64 > records_end - pos {
            return Err(ArchiveError::Corrupt(
                "truncated record payload while restoring segment".into(),
            ));
        }
        if lsn >= from_lsn {
            let payload_len_usize = usize::try_from(payload_len)
                .map_err(|_| ArchiveError::Corrupt("record payload length exceeds usize".into()))?;
            let mut payload = vec![0u8; payload_len_usize];
            if !payload.is_empty() {
                reader.read_exact(&mut payload)?;
            }
            hasher.update(&payload);
            visit(ArchivedRecord {
                position: Position {
                    partition: verified.header.partition,
                    lsn,
                },
                timestamp,
                payload,
            })?;
            delivered += 1;
        } else if payload_len_u64 > 0 {
            reader.hash_exact(payload_len_u64, &mut hasher)?;
        }
        pos += payload_len_u64;
        if count == 0 {
            first_ts = timestamp;
        }
        last_ts = timestamp;
        count += 1;
    }

    let mut trl_buf = [0u8; SEGMENT_TRAILER_LEN];
    reader.read_exact(&mut trl_buf)?;
    let trailer = decode_segment_trailer(&trl_buf, header.first_lsn)?;
    hasher.update(&trl_buf[..SEGMENT_TRAILER_LEN - 32]);
    let computed: Digest = hasher.finalize().into();
    if computed != verified.trailer.digest {
        return Err(ArchiveError::DigestMismatch {
            first_lsn: header.first_lsn,
            expected: verified.trailer.digest,
            actual: computed,
        });
    }
    if trailer != verified.trailer {
        return Err(ArchiveError::Corrupt(
            "segment trailer changed during restore".into(),
        ));
    }
    check_trailer_counts(&header, &trailer, count, first_ts, last_ts)?;

    let end_len = file.len().map_err(ArchiveError::from_io)?;
    if end_len != verified.byte_len {
        return Err(ArchiveError::Corrupt(format!(
            "segment file length {end_len} changed from verified {} during restore",
            verified.byte_len
        )));
    }
    Ok(delivered)
}

/// Validates and encodes `manifest` into its canonical SHA-256-checked wire
/// format (`version = 1` when `manifest.sealed.segment_count == 0`,
/// `version = 2` when `manifest.sealed.segment_count > 0`).
pub fn encode_manifest(manifest: &Manifest) -> Result<Vec<u8>, ArchiveError> {
    validate_manifest(manifest)?;
    let has_sealed = manifest.sealed.segment_count > 0;
    let version = if has_sealed {
        MANIFEST_VERSION_V2
    } else {
        MANIFEST_VERSION
    };
    let header_len = if has_sealed {
        MANIFEST_V2_HEADER_LEN
    } else {
        MANIFEST_HEADER_LEN
    };
    let seg_count = manifest.segments.len();
    let gap_count = manifest.gaps.len();
    let total_len = manifest_encoded_len_with_header(header_len, seg_count, gap_count)?;
    let seg_count_u32 = u32::try_from(seg_count)
        .map_err(|_| ArchiveError::Corrupt("manifest segment_count exceeds u32".into()))?;
    let gap_count_u32 = u32::try_from(gap_count)
        .map_err(|_| ArchiveError::Corrupt("manifest gap_count exceeds u32".into()))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&MANIFEST_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&manifest.partition.to_le_bytes());
    out.extend_from_slice(&manifest.incarnation.to_le_bytes());
    out.extend_from_slice(&manifest.cut_policy.max_segment_bytes.to_le_bytes());
    out.extend_from_slice(&manifest.cut_policy.max_segment_age_ns.to_le_bytes());
    out.extend_from_slice(&seg_count_u32.to_le_bytes());
    out.extend_from_slice(&gap_count_u32.to_le_bytes());
    out.extend_from_slice(&manifest.generation.to_le_bytes());

    if has_sealed {
        out.extend_from_slice(&manifest.sealed.segment_count.to_le_bytes());
        out.extend_from_slice(&manifest.sealed.page_count.to_le_bytes());
        out.extend_from_slice(&manifest.sealed.last_lsn.0.to_le_bytes());
        out.extend_from_slice(&manifest.sealed.last_digest);
        out.extend_from_slice(&manifest.sealed.local_bytes.to_le_bytes());
        out.extend_from_slice(&manifest.sealed.head_page_first_lsn.0.to_le_bytes());
        out.extend_from_slice(&manifest.sealed.head_page_chain_digest);
    }

    for seg in &manifest.segments {
        encode_segment_meta_into(&mut out, seg);
    }

    for gap in &manifest.gaps {
        out.extend_from_slice(&gap.first_lsn.0.to_le_bytes());
        out.extend_from_slice(&gap.last_lsn.0.to_le_bytes());
        out.extend_from_slice(&gap.end_digest);
    }

    let digest: Digest = Sha256::digest(&out).into();
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Decodes and validates a manifest from untrusted bytes, checking the SHA-256
/// digest, canonical v1/v2 version rule, and bounds before allocating entry
/// vectors.
pub fn decode_manifest(bytes: &[u8]) -> Result<Manifest, ArchiveError> {
    let min_len = MANIFEST_HEADER_LEN + MANIFEST_TRAILER_LEN;
    if bytes.len() < min_len {
        return Err(ArchiveError::Corrupt(format!(
            "manifest length {} is smaller than minimum {min_len}",
            bytes.len()
        )));
    }
    if bytes[0..8] != MANIFEST_MAGIC {
        return Err(ArchiveError::Corrupt("invalid manifest magic".into()));
    }
    let version = read_u32_le(bytes, 8)?;
    let header_len = match version {
        MANIFEST_VERSION => MANIFEST_HEADER_LEN,
        MANIFEST_VERSION_V2 => MANIFEST_V2_HEADER_LEN,
        _ => {
            return Err(ArchiveError::Corrupt(format!(
                "unsupported manifest version {version}"
            )));
        }
    };
    if bytes.len() < header_len + MANIFEST_TRAILER_LEN {
        return Err(ArchiveError::Corrupt(format!(
            "manifest v{version} length {} is smaller than minimum {}",
            bytes.len(),
            header_len + MANIFEST_TRAILER_LEN
        )));
    }
    let partition = read_u32_le(bytes, 12)?;
    let incarnation = read_u64_le(bytes, 16)?;
    let max_segment_bytes = read_u64_le(bytes, 24)?;
    let max_segment_age_ns = read_u64_le(bytes, 32)?;
    if max_segment_bytes == 0 {
        return Err(ArchiveError::Corrupt(
            "manifest max_segment_bytes is zero".into(),
        ));
    }
    let seg_count = usize::try_from(read_u32_le(bytes, 40)?)
        .map_err(|_| ArchiveError::Corrupt("manifest segment_count exceeds usize".into()))?;
    let gap_count = usize::try_from(read_u32_le(bytes, 44)?)
        .map_err(|_| ArchiveError::Corrupt("manifest gap_count exceeds usize".into()))?;
    let generation = read_u64_le(bytes, 48)?;

    if seg_count > MAX_MANIFEST_SEGMENTS {
        return Err(ArchiveError::Corrupt(format!(
            "manifest segment_count {seg_count} exceeds limit {MAX_MANIFEST_SEGMENTS}"
        )));
    }
    if gap_count > MAX_MANIFEST_GAPS {
        return Err(ArchiveError::Corrupt(format!(
            "manifest gap_count {gap_count} exceeds limit {MAX_MANIFEST_GAPS}"
        )));
    }
    let expected_len = manifest_encoded_len_with_header(header_len, seg_count, gap_count)?;
    if bytes.len() != expected_len {
        return Err(ArchiveError::Corrupt(format!(
            "manifest length {} != expected {expected_len}",
            bytes.len()
        )));
    }

    let body_end = bytes.len() - MANIFEST_TRAILER_LEN;
    let stored_digest = read_digest(bytes, body_end)?;
    let computed: Digest = Sha256::digest(&bytes[..body_end]).into();
    if computed != stored_digest {
        return Err(ArchiveError::Corrupt(format!(
            "manifest digest mismatch: expected {}, got {}",
            hex_digest(&stored_digest),
            hex_digest(&computed)
        )));
    }

    let sealed = if version == MANIFEST_VERSION_V2 {
        let s = SealedPrefix {
            segment_count: read_u64_le(bytes, 56)?,
            page_count: read_u64_le(bytes, 64)?,
            last_lsn: Lsn(read_u64_le(bytes, 72)?),
            last_digest: read_digest(bytes, 80)?,
            local_bytes: read_u64_le(bytes, 112)?,
            head_page_first_lsn: Lsn(read_u64_le(bytes, 120)?),
            head_page_chain_digest: read_digest(bytes, 128)?,
        };
        if s.segment_count == 0 {
            return Err(ArchiveError::Corrupt(
                "manifest v2 requires non-zero sealed segment_count".into(),
            ));
        }
        s
    } else {
        SealedPrefix::default()
    };

    let mut pos = header_len;
    let mut segments = Vec::with_capacity(seg_count);
    for _ in 0..seg_count {
        segments.push(decode_segment_meta_at(bytes, pos)?);
        pos += MANIFEST_SEGMENT_LEN;
    }

    let mut gaps = Vec::with_capacity(gap_count);
    for _ in 0..gap_count {
        let first_lsn = Lsn(read_u64_le(bytes, pos)?);
        let last_lsn = Lsn(read_u64_le(bytes, pos + 8)?);
        let end_digest = read_digest(bytes, pos + 16)?;
        gaps.push(GapSpan {
            first_lsn,
            last_lsn,
            end_digest,
        });
        pos += MANIFEST_GAP_LEN;
    }

    let manifest = Manifest {
        partition,
        incarnation,
        cut_policy: CutPolicy {
            max_segment_bytes,
            max_segment_age_ns,
        },
        generation,
        sealed,
        segments,
        gaps,
    };
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Computes the immutable `chain_digest` for a [`ManifestPage`], hashing the
/// page identity, predecessor page chain link, and the 112 immutable bytes
/// (`0..112`, excluding mutable presence flags) of every segment entry.
#[allow(clippy::too_many_arguments)]
pub fn compute_manifest_page_chain_digest(
    partition: PartitionId,
    incarnation: u64,
    first_lsn: Lsn,
    last_lsn: Lsn,
    prev_page_first_lsn: Lsn,
    prev_page_chain_digest: &Digest,
    prev_segment_digest: &Digest,
    segments: &[SegmentMeta],
) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"ZRAMPG01-CHAIN");
    hasher.update(MANIFEST_PAGE_VERSION.to_le_bytes());
    hasher.update(partition.to_le_bytes());
    hasher.update(incarnation.to_le_bytes());
    hasher.update(first_lsn.0.to_le_bytes());
    hasher.update(last_lsn.0.to_le_bytes());
    let count_u32 = u32::try_from(segments.len()).unwrap_or(u32::MAX);
    hasher.update(count_u32.to_le_bytes());
    hasher.update(prev_page_first_lsn.0.to_le_bytes());
    hasher.update(prev_page_chain_digest);
    hasher.update(prev_segment_digest);
    for seg in segments {
        hasher.update(seg.first_lsn.0.to_le_bytes());
        hasher.update(seg.last_lsn.0.to_le_bytes());
        hasher.update(seg.record_count.to_le_bytes());
        hasher.update(seg.byte_len.to_le_bytes());
        hasher.update(seg.first_timestamp.0.to_le_bytes());
        hasher.update(seg.last_timestamp.0.to_le_bytes());
        hasher.update(seg.prev_digest);
        hasher.update(seg.digest);
    }
    hasher.finalize().into()
}

/// Validates and encodes a [`ManifestPage`] into its SHA-256-checked wire format.
pub fn encode_manifest_page(page: &ManifestPage) -> Result<Vec<u8>, ArchiveError> {
    validate_manifest_page(page)?;
    let seg_count = page.segments.len();
    let total_len = manifest_page_encoded_len(seg_count)?;
    let seg_count_u32 = u32::try_from(seg_count)
        .map_err(|_| ArchiveError::Corrupt("manifest page segment_count exceeds u32".into()))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&MANIFEST_PAGE_MAGIC);
    out.extend_from_slice(&MANIFEST_PAGE_VERSION.to_le_bytes());
    out.extend_from_slice(&page.partition.to_le_bytes());
    out.extend_from_slice(&page.incarnation.to_le_bytes());
    out.extend_from_slice(&page.first_lsn.0.to_le_bytes());
    out.extend_from_slice(&page.last_lsn.0.to_le_bytes());
    out.extend_from_slice(&seg_count_u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved = 0
    out.extend_from_slice(&page.prev_page_first_lsn.0.to_le_bytes());
    out.extend_from_slice(&page.prev_page_chain_digest);
    out.extend_from_slice(&page.prev_segment_digest);
    out.extend_from_slice(&page.chain_digest);

    for seg in &page.segments {
        encode_segment_meta_into(&mut out, seg);
    }

    let file_digest: Digest = Sha256::digest(&out).into();
    out.extend_from_slice(&file_digest);
    Ok(out)
}

/// Decodes and validates a [`ManifestPage`] from untrusted bytes, checking the
/// full file SHA-256 digest, immutable `chain_digest`, bounds, and segment
/// contiguity before returning.
pub fn decode_manifest_page(bytes: &[u8]) -> Result<ManifestPage, ArchiveError> {
    let min_len = MANIFEST_PAGE_HEADER_LEN + MANIFEST_SEGMENT_LEN + MANIFEST_PAGE_TRAILER_LEN;
    if bytes.len() < min_len {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page length {} is smaller than minimum {min_len}",
            bytes.len()
        )));
    }
    if (bytes.len() as u64) > MAX_MANIFEST_PAGE_BYTES {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page length {} exceeds limit {MAX_MANIFEST_PAGE_BYTES}",
            bytes.len()
        )));
    }
    if bytes[0..8] != MANIFEST_PAGE_MAGIC {
        return Err(ArchiveError::Corrupt("invalid manifest page magic".into()));
    }
    let version = read_u32_le(bytes, 8)?;
    if version != MANIFEST_PAGE_VERSION {
        return Err(ArchiveError::Corrupt(format!(
            "unsupported manifest page version {version}"
        )));
    }
    let partition = read_u32_le(bytes, 12)?;
    let incarnation = read_u64_le(bytes, 16)?;
    let first_lsn = Lsn(read_u64_le(bytes, 24)?);
    let last_lsn = Lsn(read_u64_le(bytes, 32)?);
    let seg_count = usize::try_from(read_u32_le(bytes, 40)?)
        .map_err(|_| ArchiveError::Corrupt("manifest page segment_count exceeds usize".into()))?;
    let reserved = read_u32_le(bytes, 44)?;
    if reserved != 0 {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page has non-zero reserved header field {reserved:#010x}"
        )));
    }
    if seg_count == 0 || seg_count > MANIFEST_PAGE_MAX_SEGMENTS {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page segment_count {seg_count} outside 1..={MANIFEST_PAGE_MAX_SEGMENTS}"
        )));
    }
    let expected_len = manifest_page_encoded_len(seg_count)?;
    if bytes.len() != expected_len {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page length {} != expected {expected_len}",
            bytes.len()
        )));
    }

    let body_end = bytes.len() - MANIFEST_PAGE_TRAILER_LEN;
    let stored_digest = read_digest(bytes, body_end)?;
    let computed: Digest = Sha256::digest(&bytes[..body_end]).into();
    if computed != stored_digest {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page digest mismatch: expected {}, got {}",
            hex_digest(&stored_digest),
            hex_digest(&computed)
        )));
    }

    let prev_page_first_lsn = Lsn(read_u64_le(bytes, 48)?);
    let prev_page_chain_digest = read_digest(bytes, 56)?;
    let prev_segment_digest = read_digest(bytes, 88)?;
    let chain_digest = read_digest(bytes, 120)?;

    let mut pos = MANIFEST_PAGE_HEADER_LEN;
    let mut segments = Vec::with_capacity(seg_count);
    for _ in 0..seg_count {
        segments.push(decode_segment_meta_at(bytes, pos)?);
        pos += MANIFEST_SEGMENT_LEN;
    }

    let page = ManifestPage {
        partition,
        incarnation,
        first_lsn,
        last_lsn,
        prev_page_first_lsn,
        prev_page_chain_digest,
        prev_segment_digest,
        chain_digest,
        segments,
    };
    validate_manifest_page(&page)?;
    Ok(page)
}

fn encode_segment_meta_into(out: &mut Vec<u8>, seg: &SegmentMeta) {
    out.extend_from_slice(&seg.first_lsn.0.to_le_bytes());
    out.extend_from_slice(&seg.last_lsn.0.to_le_bytes());
    out.extend_from_slice(&seg.record_count.to_le_bytes());
    out.extend_from_slice(&seg.byte_len.to_le_bytes());
    out.extend_from_slice(&seg.first_timestamp.0.to_le_bytes());
    out.extend_from_slice(&seg.last_timestamp.0.to_le_bytes());
    out.extend_from_slice(&seg.prev_digest);
    out.extend_from_slice(&seg.digest);
    out.push(seg.flags());
}

fn decode_segment_meta_at(bytes: &[u8], pos: usize) -> Result<SegmentMeta, ArchiveError> {
    let first_lsn = Lsn(read_u64_le(bytes, pos)?);
    let last_lsn = Lsn(read_u64_le(bytes, pos + 8)?);
    let record_count = read_u64_le(bytes, pos + 16)?;
    let byte_len = read_u64_le(bytes, pos + 24)?;
    let first_timestamp = Timestamp(read_u64_le(bytes, pos + 32)?);
    let last_timestamp = Timestamp(read_u64_le(bytes, pos + 40)?);
    let prev_digest = read_digest(bytes, pos + 48)?;
    let digest = read_digest(bytes, pos + 80)?;
    let flags = bytes[pos + 112];
    if flags & !FLAG_KNOWN_MASK != 0 {
        return Err(ArchiveError::Corrupt(format!(
            "manifest segment entry at LSN {first_lsn} has reserved flag bits {flags:#04x}"
        )));
    }
    Ok(SegmentMeta {
        first_lsn,
        last_lsn,
        record_count,
        byte_len,
        first_timestamp,
        last_timestamp,
        prev_digest,
        digest,
        local: flags & FLAG_LOCAL != 0,
        verified_remote: flags & FLAG_VERIFIED_REMOTE != 0,
    })
}

fn validate_segment_meta(seg: &SegmentMeta) -> Result<(), ArchiveError> {
    if seg.first_lsn == Lsn::ZERO {
        return Err(ArchiveError::Corrupt(
            "manifest segment first_lsn is zero".into(),
        ));
    }
    if seg.record_count == 0 {
        return Err(ArchiveError::Corrupt(format!(
            "manifest segment at LSN {} has zero record_count",
            seg.first_lsn
        )));
    }
    let expected_last = seg
        .first_lsn
        .0
        .checked_add(seg.record_count - 1)
        .ok_or_else(|| ArchiveError::Corrupt("manifest segment last_lsn overflows u64".into()))?;
    if seg.last_lsn.0 != expected_last {
        return Err(ArchiveError::Corrupt(format!(
            "manifest segment at LSN {} has last_lsn {} != expected {expected_last}",
            seg.first_lsn, seg.last_lsn
        )));
    }
    let min_bytes = seg
        .record_count
        .checked_mul(RECORD_HEADER_LEN as u64)
        .and_then(|n| n.checked_add(SEGMENT_OVERHEAD_LEN as u64))
        .ok_or_else(|| {
            ArchiveError::Corrupt("manifest segment minimum byte_len overflows u64".into())
        })?;
    if seg.byte_len < min_bytes {
        return Err(ArchiveError::Corrupt(format!(
            "manifest segment at LSN {} byte_len {} < minimum {min_bytes}",
            seg.first_lsn, seg.byte_len
        )));
    }
    Ok(())
}

pub(crate) fn validate_manifest_page(page: &ManifestPage) -> Result<(), ArchiveError> {
    if page.segments.is_empty() || page.segments.len() > MANIFEST_PAGE_MAX_SEGMENTS {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page segment_count {} outside 1..={MANIFEST_PAGE_MAX_SEGMENTS}",
            page.segments.len()
        )));
    }
    for seg in &page.segments {
        validate_segment_meta(seg)?;
    }
    let first = page.segments[0];
    let last = page.segments[page.segments.len() - 1];
    if page.first_lsn != first.first_lsn || page.last_lsn != last.last_lsn {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page bounds {}..={} do not match segments {}..={}",
            page.first_lsn, page.last_lsn, first.first_lsn, last.last_lsn
        )));
    }
    if page.first_lsn == Lsn(1) {
        if page.prev_page_first_lsn != Lsn::ZERO
            || page.prev_page_chain_digest != GENESIS_DIGEST
            || page.prev_segment_digest != GENESIS_DIGEST
        {
            return Err(ArchiveError::Corrupt(
                "genesis manifest page must have zero predecessor links".into(),
            ));
        }
    } else {
        if page.prev_page_first_lsn == Lsn::ZERO || page.prev_page_first_lsn >= page.first_lsn {
            return Err(ArchiveError::Corrupt(format!(
                "manifest page at {} has invalid prev_page_first_lsn {}",
                page.first_lsn, page.prev_page_first_lsn
            )));
        }
        if page.prev_page_chain_digest == GENESIS_DIGEST
            || page.prev_segment_digest == GENESIS_DIGEST
        {
            return Err(ArchiveError::Corrupt(
                "non-genesis manifest page must carry non-zero predecessor digests".into(),
            ));
        }
    }

    let mut expected_prev_digest = page.prev_segment_digest;
    let mut prev_last: Option<Lsn> = None;
    for seg in &page.segments {
        if let Some(last_lsn) = prev_last
            && last_lsn.0.checked_add(1) != Some(seg.first_lsn.0)
        {
            return Err(ArchiveError::Corrupt(format!(
                "manifest page segments non-contiguous between {last_lsn} and {}",
                seg.first_lsn
            )));
        }
        if seg.prev_digest != expected_prev_digest {
            return Err(ArchiveError::Corrupt(format!(
                "manifest page digest chain broken at segment LSN {}",
                seg.first_lsn
            )));
        }
        if seg.digest == GENESIS_DIGEST {
            return Err(ArchiveError::Corrupt(format!(
                "manifest page segment at LSN {} has zero digest",
                seg.first_lsn
            )));
        }
        prev_last = Some(seg.last_lsn);
        expected_prev_digest = seg.digest;
    }

    if page.chain_digest == GENESIS_DIGEST {
        return Err(ArchiveError::Corrupt(
            "manifest page chain_digest is zero".into(),
        ));
    }
    let expected_chain = compute_manifest_page_chain_digest(
        page.partition,
        page.incarnation,
        page.first_lsn,
        page.last_lsn,
        page.prev_page_first_lsn,
        &page.prev_page_chain_digest,
        &page.prev_segment_digest,
        &page.segments,
    );
    if page.chain_digest != expected_chain {
        return Err(ArchiveError::Corrupt(format!(
            "manifest page chain_digest mismatch at LSN {}",
            page.first_lsn
        )));
    }
    Ok(())
}

/// Validates ordering, contiguity, bounds, and SHA-256 chain continuity across
/// a manifest's sealed prefix, segment table, and gap table.
pub(crate) fn validate_manifest(manifest: &Manifest) -> Result<(), ArchiveError> {
    if manifest.cut_policy.max_segment_bytes == 0 {
        return Err(ArchiveError::Corrupt(
            "manifest max_segment_bytes is zero".into(),
        ));
    }
    if manifest.segments.len() > MAX_MANIFEST_SEGMENTS {
        return Err(ArchiveError::Corrupt(format!(
            "manifest segment_count {} exceeds limit {MAX_MANIFEST_SEGMENTS}",
            manifest.segments.len()
        )));
    }
    if manifest.gaps.len() > MAX_MANIFEST_GAPS {
        return Err(ArchiveError::Corrupt(format!(
            "manifest gap_count {} exceeds limit {MAX_MANIFEST_GAPS}",
            manifest.gaps.len()
        )));
    }

    let sealed = &manifest.sealed;
    if sealed.segment_count == 0 {
        if *sealed != SealedPrefix::default() {
            return Err(ArchiveError::Corrupt(
                "manifest with zero sealed segments has non-zero sealed prefix fields".into(),
            ));
        }
    } else {
        if sealed.page_count == 0 || sealed.page_count > sealed.segment_count {
            return Err(ArchiveError::Corrupt(format!(
                "manifest sealed page_count {} invalid for segment_count {}",
                sealed.page_count, sealed.segment_count
            )));
        }
        if let Some(max_segs) = sealed
            .page_count
            .checked_mul(MANIFEST_PAGE_MAX_SEGMENTS as u64)
            && sealed.segment_count > max_segs
        {
            return Err(ArchiveError::Corrupt(format!(
                "manifest sealed segment_count {} exceeds capacity {} of {} page(s)",
                sealed.segment_count, max_segs, sealed.page_count
            )));
        }
        if sealed.last_lsn == Lsn::ZERO || sealed.last_lsn.0 < sealed.segment_count {
            return Err(ArchiveError::Corrupt(format!(
                "manifest sealed last_lsn {} < segment_count {}",
                sealed.last_lsn, sealed.segment_count
            )));
        }
        if sealed.last_digest == GENESIS_DIGEST {
            return Err(ArchiveError::Corrupt(
                "manifest sealed last_digest is zero".into(),
            ));
        }
        if sealed.head_page_first_lsn == Lsn::ZERO || sealed.head_page_first_lsn > sealed.last_lsn {
            return Err(ArchiveError::Corrupt(format!(
                "manifest sealed head_page_first_lsn {} outside 1..={}",
                sealed.head_page_first_lsn, sealed.last_lsn
            )));
        }
        if sealed.page_count == 1 && sealed.head_page_first_lsn != Lsn(1) {
            return Err(ArchiveError::Corrupt(format!(
                "manifest with 1 sealed page must start at LSN 1, found {}",
                sealed.head_page_first_lsn
            )));
        }
        if sealed.page_count > 1 && sealed.head_page_first_lsn.0 < sealed.page_count {
            return Err(ArchiveError::Corrupt(format!(
                "manifest sealed head_page_first_lsn {} < page_count {}",
                sealed.head_page_first_lsn, sealed.page_count
            )));
        }
        if sealed.head_page_chain_digest == GENESIS_DIGEST {
            return Err(ArchiveError::Corrupt(
                "manifest sealed head_page_chain_digest is zero".into(),
            ));
        }
        if sealed
            .segment_count
            .checked_add(manifest.segments.len() as u64)
            .is_none()
        {
            return Err(ArchiveError::Corrupt(
                "manifest total segment count overflows u64".into(),
            ));
        }
    }

    for seg in &manifest.segments {
        validate_segment_meta(seg)?;
    }

    for gap in &manifest.gaps {
        if gap.first_lsn == Lsn::ZERO {
            return Err(ArchiveError::Corrupt(
                "manifest gap first_lsn is zero".into(),
            ));
        }
        if gap.last_lsn < gap.first_lsn {
            return Err(ArchiveError::Corrupt(format!(
                "manifest gap {}..={} is inverted",
                gap.first_lsn, gap.last_lsn
            )));
        }
    }

    // Two-pointer merge walk verifying strict ascending order, mutual
    // disjointness, contiguous coverage from LSN 1 (or `sealed.last_lsn + 1`),
    // and digest chain links.
    enum Prev {
        Segment { last: Lsn, digest: Digest },
        Gap { last: Lsn, end_digest: Digest },
    }

    let mut si = 0usize;
    let mut gi = 0usize;
    let mut prev: Option<Prev> = if sealed.segment_count > 0 {
        Some(Prev::Segment {
            last: sealed.last_lsn,
            digest: sealed.last_digest,
        })
    } else {
        None
    };

    while si < manifest.segments.len() || gi < manifest.gaps.len() {
        let take_seg = match (manifest.segments.get(si), manifest.gaps.get(gi)) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(s), Some(g)) => {
                if s.first_lsn == g.first_lsn {
                    return Err(ArchiveError::Corrupt(format!(
                        "manifest segment and gap overlap at LSN {}",
                        s.first_lsn
                    )));
                }
                s.first_lsn < g.first_lsn
            }
            (None, None) => break,
        };

        if take_seg {
            let seg = manifest.segments[si];
            si += 1;
            match prev {
                None => {
                    if seg.first_lsn != Lsn(1) {
                        return Err(ArchiveError::Corrupt(format!(
                            "manifest starts at LSN {} without a preceding gap",
                            seg.first_lsn
                        )));
                    }
                    if seg.prev_digest != GENESIS_DIGEST {
                        return Err(ArchiveError::Corrupt(
                            "genesis segment prev_digest is non-zero".into(),
                        ));
                    }
                }
                Some(Prev::Segment { last, digest }) => {
                    if last.0.checked_add(1) != Some(seg.first_lsn.0) {
                        return Err(ArchiveError::Corrupt(format!(
                            "manifest segments non-contiguous between {} and {}",
                            last, seg.first_lsn
                        )));
                    }
                    if seg.prev_digest != digest {
                        return Err(ArchiveError::Corrupt(format!(
                            "manifest digest chain broken at segment LSN {}",
                            seg.first_lsn
                        )));
                    }
                }
                Some(Prev::Gap { last, end_digest }) => {
                    if last.0.checked_add(1) != Some(seg.first_lsn.0) {
                        return Err(ArchiveError::Corrupt(format!(
                            "manifest gap ending at {} is not contiguous with segment at {}",
                            last, seg.first_lsn
                        )));
                    }
                    if end_digest != GENESIS_DIGEST && seg.prev_digest != end_digest {
                        return Err(ArchiveError::Corrupt(format!(
                            "manifest segment at LSN {} does not chain to preceding gap end_digest",
                            seg.first_lsn
                        )));
                    }
                }
            }
            prev = Some(Prev::Segment {
                last: seg.last_lsn,
                digest: seg.digest,
            });
        } else {
            let gap = manifest.gaps[gi];
            gi += 1;
            match prev {
                None => {
                    if gap.first_lsn != Lsn(1) {
                        return Err(ArchiveError::Corrupt(format!(
                            "manifest first gap starts at LSN {}, expected 1",
                            gap.first_lsn
                        )));
                    }
                }
                Some(Prev::Segment { last, .. }) | Some(Prev::Gap { last, .. }) => {
                    if last.0.checked_add(1) != Some(gap.first_lsn.0) {
                        return Err(ArchiveError::Corrupt(format!(
                            "manifest gap starting at {} is not contiguous after {}",
                            gap.first_lsn, last
                        )));
                    }
                }
            }
            prev = Some(Prev::Gap {
                last: gap.last_lsn,
                end_digest: gap.end_digest,
            });
        }
    }

    Ok(())
}

/// Reads an entire file whose length must not exceed `max_len` bytes.
pub(crate) fn read_whole_bounded(
    file: &dyn File,
    max_len: u64,
    label: &str,
) -> Result<Vec<u8>, ArchiveError> {
    let len = file.len().map_err(ArchiveError::from_io)?;
    if len > max_len {
        return Err(ArchiveError::Corrupt(format!(
            "{label} length {len} exceeds maximum {max_len}"
        )));
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| ArchiveError::Corrupt(format!("{label} length {len} exceeds usize")))?;
    let mut out = vec![0u8; len_usize];
    if !out.is_empty() {
        read_exact_at(file, 0, &mut out)?;
    }
    Ok(out)
}

/// Reads an entire file whose length must equal `expected_len` bytes exactly.
pub(crate) fn read_exact_len_file(
    file: &dyn File,
    expected_len: u64,
    label: &str,
) -> Result<Vec<u8>, ArchiveError> {
    let actual_len = file.len().map_err(ArchiveError::from_io)?;
    if actual_len != expected_len {
        return Err(ArchiveError::Corrupt(format!(
            "{label} length {actual_len} != expected {expected_len}"
        )));
    }
    let len_usize = usize::try_from(actual_len)
        .map_err(|_| ArchiveError::Corrupt(format!("{label} length {actual_len} exceeds usize")))?;
    let mut out = vec![0u8; len_usize];
    if !out.is_empty() {
        read_exact_at(file, 0, &mut out)?;
    }
    Ok(out)
}

/// Loops [`File::read_at`] until `buf` is filled, reporting unexpected EOF as
/// [`ArchiveError::Corrupt`].
pub(crate) fn read_exact_at(
    file: &dyn File,
    mut offset: u64,
    mut buf: &mut [u8],
) -> Result<(), ArchiveError> {
    while !buf.is_empty() {
        let n = file.read_at(offset, buf).map_err(ArchiveError::from_io)?;
        if n == 0 {
            return Err(ArchiveError::Corrupt(format!(
                "unexpected end of file at offset {offset}"
            )));
        }
        if n > buf.len() {
            return Err(ArchiveError::Corrupt(
                "file read_at returned more bytes than requested".into(),
            ));
        }
        offset = offset
            .checked_add(n as u64)
            .ok_or_else(|| ArchiveError::Corrupt("file read offset overflow".into()))?;
        buf = &mut buf[n..];
    }
    Ok(())
}

fn manifest_encoded_len_with_header(
    header_len: usize,
    seg_count: usize,
    gap_count: usize,
) -> Result<usize, ArchiveError> {
    let seg_bytes = seg_count
        .checked_mul(MANIFEST_SEGMENT_LEN)
        .ok_or_else(|| ArchiveError::Corrupt("manifest segment table size overflow".into()))?;
    let gap_bytes = gap_count
        .checked_mul(MANIFEST_GAP_LEN)
        .ok_or_else(|| ArchiveError::Corrupt("manifest gap table size overflow".into()))?;
    header_len
        .checked_add(seg_bytes)
        .and_then(|n| n.checked_add(gap_bytes))
        .and_then(|n| n.checked_add(MANIFEST_TRAILER_LEN))
        .ok_or_else(|| ArchiveError::Corrupt("manifest total size overflow".into()))
}

fn manifest_page_encoded_len(seg_count: usize) -> Result<usize, ArchiveError> {
    let seg_bytes = seg_count
        .checked_mul(MANIFEST_SEGMENT_LEN)
        .ok_or_else(|| ArchiveError::Corrupt("manifest page segment table size overflow".into()))?;
    MANIFEST_PAGE_HEADER_LEN
        .checked_add(seg_bytes)
        .and_then(|n| n.checked_add(MANIFEST_PAGE_TRAILER_LEN))
        .ok_or_else(|| ArchiveError::Corrupt("manifest page total size overflow".into()))
}

fn check_header_identity(
    header: &SegmentHeader,
    expected_partition: Option<PartitionId>,
    expected_incarnation: Option<u64>,
) -> Result<(), ArchiveError> {
    if let Some(partition) = expected_partition
        && header.partition != partition
    {
        return Err(ArchiveError::Corrupt(format!(
            "segment partition {} != expected {partition}",
            header.partition
        )));
    }
    if let Some(incarnation) = expected_incarnation
        && header.incarnation != incarnation
    {
        return Err(ArchiveError::Corrupt(format!(
            "segment incarnation {} != expected {incarnation}",
            header.incarnation
        )));
    }
    Ok(())
}

fn check_trailer_counts(
    header: &SegmentHeader,
    trailer: &SegmentTrailer,
    count: u64,
    first_ts: Timestamp,
    last_ts: Timestamp,
) -> Result<(), ArchiveError> {
    if count == 0 || count != trailer.record_count {
        return Err(ArchiveError::Corrupt(format!(
            "segment starting at {} has {count} records, trailer says {}",
            header.first_lsn, trailer.record_count
        )));
    }
    if first_ts != trailer.first_timestamp {
        return Err(ArchiveError::Corrupt(format!(
            "segment starting at {} first timestamp {} != trailer {}",
            header.first_lsn, first_ts.0, trailer.first_timestamp.0
        )));
    }
    if last_ts != trailer.last_timestamp {
        return Err(ArchiveError::Corrupt(format!(
            "segment starting at {} last timestamp {} != trailer {}",
            header.first_lsn, last_ts.0, trailer.last_timestamp.0
        )));
    }
    Ok(())
}

/// Small sequential buffered reader over [`File::read_at`] using a
/// caller-owned fixed scratch slice (typically [`STREAM_READ_BUF_LEN`]).
struct SeqReader<'a> {
    file: &'a dyn File,
    buf: &'a mut [u8],
    file_pos: u64,
    file_end: u64,
    head: usize,
    tail: usize,
}

impl<'a> SeqReader<'a> {
    fn new(file: &'a dyn File, buf: &'a mut [u8], start: u64, file_end: u64) -> Self {
        SeqReader {
            file,
            buf,
            file_pos: start,
            file_end,
            head: 0,
            tail: 0,
        }
    }

    fn fill_buf(&mut self) -> Result<&[u8], ArchiveError> {
        if self.head == self.tail {
            self.head = 0;
            self.tail = 0;
            let remaining = self.file_end.saturating_sub(self.file_pos);
            if remaining == 0 {
                return Ok(&[]);
            }
            let want = remaining.min(self.buf.len() as u64) as usize;
            let n = self
                .file
                .read_at(self.file_pos, &mut self.buf[..want])
                .map_err(ArchiveError::from_io)?;
            if n == 0 {
                return Err(ArchiveError::Corrupt(format!(
                    "unexpected end of file at offset {}",
                    self.file_pos
                )));
            }
            if n > want {
                return Err(ArchiveError::Corrupt(
                    "file read_at returned more bytes than requested".into(),
                ));
            }
            self.file_pos = self
                .file_pos
                .checked_add(n as u64)
                .ok_or_else(|| ArchiveError::Corrupt("file read offset overflow".into()))?;
            self.tail = n;
        }
        Ok(&self.buf[self.head..self.tail])
    }

    fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<(), ArchiveError> {
        while !dst.is_empty() {
            let avail = self.tail - self.head;
            if avail == 0 && dst.len() >= self.buf.len() {
                let remaining = self.file_end.saturating_sub(self.file_pos);
                if (dst.len() as u64) > remaining {
                    return Err(ArchiveError::Corrupt(format!(
                        "unexpected end of file at offset {}",
                        self.file_pos
                    )));
                }
                read_exact_at(self.file, self.file_pos, dst)?;
                self.file_pos = self
                    .file_pos
                    .checked_add(dst.len() as u64)
                    .ok_or_else(|| ArchiveError::Corrupt("file read offset overflow".into()))?;
                return Ok(());
            }
            let chunk = self.fill_buf()?;
            if chunk.is_empty() {
                return Err(ArchiveError::Corrupt(format!(
                    "unexpected end of file at offset {}",
                    self.file_pos
                )));
            }
            let take = dst.len().min(chunk.len());
            dst[..take].copy_from_slice(&chunk[..take]);
            self.head += take;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    fn hash_exact(&mut self, mut len: u64, hasher: &mut Sha256) -> Result<(), ArchiveError> {
        while len > 0 {
            let chunk = self.fill_buf()?;
            if chunk.is_empty() {
                return Err(ArchiveError::Corrupt(format!(
                    "unexpected end of file at offset {}",
                    self.file_pos
                )));
            }
            let take = len.min(chunk.len() as u64) as usize;
            hasher.update(&chunk[..take]);
            self.head += take;
            len -= take as u64;
        }
        Ok(())
    }
}

fn read_u32_le(bytes: &[u8], at: usize) -> Result<u32, ArchiveError> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| ArchiveError::Corrupt("u32 offset overflow".into()))?;
    let slice = bytes
        .get(at..end)
        .ok_or_else(|| ArchiveError::Corrupt("truncated u32 field".into()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| ArchiveError::Corrupt("truncated u32 field".into()))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], at: usize) -> Result<u64, ArchiveError> {
    let end = at
        .checked_add(8)
        .ok_or_else(|| ArchiveError::Corrupt("u64 offset overflow".into()))?;
    let slice = bytes
        .get(at..end)
        .ok_or_else(|| ArchiveError::Corrupt("truncated u64 field".into()))?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| ArchiveError::Corrupt("truncated u64 field".into()))?;
    Ok(u64::from_le_bytes(arr))
}

fn read_digest(bytes: &[u8], at: usize) -> Result<Digest, ArchiveError> {
    let end = at
        .checked_add(32)
        .ok_or_else(|| ArchiveError::Corrupt("digest offset overflow".into()))?;
    let slice = bytes
        .get(at..end)
        .ok_or_else(|| ArchiveError::Corrupt("truncated digest field".into()))?;
    slice
        .try_into()
        .map_err(|_| ArchiveError::Corrupt("truncated digest field".into()))
}
