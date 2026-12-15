//! Read-only verification of a write-ahead log directory, operator cleanup of
//! a prepared segment left above a gap by an earlier build, and bounded-memory
//! backup segment scanning.

use std::io;

use zr_base::crc::crc32c_append;
use zr_base::{batch_chain_hash, crc32c};
use zr_core::Lsn;
use zr_io::{Dir, File};

use crate::format::{
    ARCHIVED_LEN, ARCHIVED_NAME, ARCHIVED_TMP_NAME, ArchivedMark, CLOSED_LEN, CLOSED_NAME,
    COPY_HEADER, COPY_MAGIC, COPY_NAME, Closed, FRAME_HEADER, Format, FrameHeader, IDLE_NAME,
    IDLE_SLOT_MIN, IdleMark, LogSecret, Peek, SEG_HEADER, Seal, SegHeader, SegKind, batch_after,
    formats_read, hole_is_damage, parse_pool_name, parse_segment_name, peek_frame, segment_name,
    segment_noise, unknown_format,
};
use crate::wal::MAX_SEGMENT;

const MIN_SEGMENT: u64 = 4096;
const COPY_NEW_NAME: &str = "settle.new";
const STREAM_BUF: usize = 64 * 1024;

/// A single issue reported while verifying a log or superblock directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalFinding {
    /// File name within the directory.
    pub file: String,
    /// Byte offset where the issue was observed, or `0` for whole-file or
    /// metadata issues.
    pub offset: u64,
    /// Human-readable description of the issue.
    pub detail: String,
}

impl WalFinding {
    pub(crate) fn new(file: impl Into<String>, offset: u64, detail: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            offset,
            detail: detail.into(),
        }
    }
}

/// Summary produced by [`verify_wal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WalReport {
    /// Number of segments with a decoded header that were checked.
    pub segments_checked: u64,
    /// Number of blank prepared segments verified to contain only zeros.
    pub prepared_segments: u64,
    /// Total valid batches verified across all segments.
    pub batches_checked: u64,
    /// Total framed records verified across all batches.
    pub records_checked: u64,
    /// Total bytes read and checked.
    pub bytes_checked: u64,
    /// First record position present in the log, if the log holds any record.
    pub first_lsn: Option<Lsn>,
    /// Last record position present in the log, if the log holds any record.
    pub last_lsn: Option<Lsn>,
    /// Sequence number of the last headed segment, if any.
    pub last_seq: Option<u64>,
    /// Byte offset immediately after the last valid batch in `last_seq`.
    pub last_offset: u64,
    /// Chain hash of the last valid batch, or `0` if none / unchained.
    pub last_chain_hash: u64,
    /// Distinct segment format numbers observed, in ascending order.
    pub formats: Vec<u8>,
    /// Whether a valid `closed` record matched the log end.
    pub closed: bool,
    /// Missing segment number when prepared blank segment(s) lie above a gap.
    pub missing_below_prepared: Option<u64>,
    /// Sequence numbers of prepared blank segment(s) lying above a gap.
    pub prepared_above_gap: Vec<u64>,
    /// All findings detected; empty means the log directory is clean.
    pub findings: Vec<WalFinding>,
}

impl WalReport {
    /// Returns `true` when no damage or anomaly was found.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Decoded public fields of a segment header, without exposing the log secret.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SegmentSummary {
    /// Format version number (`1`, `2`, `3`, or `5`).
    pub format: u8,
    /// Segment sequence number.
    pub seq: u64,
    /// Position of the segment's first record.
    pub first: Lsn,
    /// Declared segment size in bytes.
    pub size: u64,
    /// Cluster id (`0` for standalone logs).
    pub cluster_id: u64,
    /// Anchor chain hash from the previous segment.
    pub prev_chain_hash: u64,
}

/// Result of scanning a copied WAL segment during backup and zeroing any
/// incomplete trailing bytes when `trim_tail` is set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CopiedSegment {
    /// Format version number (`1`, `2`, `3`, or `5`).
    pub format: u8,
    /// Segment sequence number.
    pub seq: u64,
    /// Position of the segment's first record from the header.
    pub header_first: Lsn,
    /// Last complete record position stored in this segment (`None` if header-only).
    pub last_lsn: Option<Lsn>,
    /// Byte offset immediately after the last complete batch.
    pub end_offset: u64,
    /// Chain hash after the last complete batch (or header anchor if header-only).
    pub end_chain_hash: u64,
    /// Number of valid batches retained.
    pub batches: u64,
    /// Whether trailing incomplete or non-zero bytes were zeroed in the copy.
    pub trimmed: bool,
    /// Keyed format secret, if format 3 or 5.
    pub secret: Option<LogSecret>,
}

/// Reads and decodes a segment header strictly read-only.
///
/// Returns `Ok(None)` when the file is empty or its first bytes are all zero
/// (a prepared unwritten segment). Returns `Err(InvalidData)` if the header is
/// malformed or of an unsupported format.
pub fn read_segment_header(file: &dyn File, seq: u64) -> io::Result<Option<SegmentSummary>> {
    let len = file.len()?;
    if len == 0 {
        return Ok(None);
    }
    let mut head = [0u8; SEG_HEADER];
    let got = read_up_to(file, 0, &mut head)?;
    if head[..got].iter().all(|&b| b == 0) {
        return Ok(None);
    }
    if let Some(number) = unknown_format(&head[..got]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "segment {seq} is of format {number}, and this build reads formats {}",
                formats_read()
            ),
        ));
    }
    if got < SEG_HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("segment {seq} is shorter than its header"),
        ));
    }
    let Some(header) = SegHeader::decode(&head) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("segment {seq} has a damaged header"),
        ));
    };
    if header.seq != seq {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("segment {seq} carries the header of segment {}", header.seq),
        ));
    }
    Ok(Some(SegmentSummary {
        format: header.format.number(),
        seq: header.seq,
        first: header.first,
        size: header.size,
        cluster_id: header.cluster_id,
        prev_chain_hash: header.prev_chain_hash,
    }))
}

/// Lists `(seq, filename)` pairs for all `NNNNNNNNNN.seg` files in `dir`,
/// sorted ascending by sequence number.
pub fn list_segments(dir: &dyn Dir) -> io::Result<Vec<(u64, String)>> {
    let mut out: Vec<(u64, String)> = dir
        .list()?
        .into_iter()
        .filter_map(|name| parse_segment_name(&name).map(|seq| (seq, name)))
        .collect();
    out.sort_unstable_by_key(|(seq, _)| *seq);
    Ok(out)
}

/// Lists `(summary, filename)` pairs for all headed `NNNNNNNNNN.seg` files in
/// `dir`, skipping blank prepared segments and an unwritten pooled spare at
/// `last_seq + 1` that still carries an earlier released format-5 header of the
/// same log secret.
///
/// When `allow_missing` is `true` (for live backups), files removed between
/// listing and opening are skipped, and a trailing segment that rolls mid-scan
/// stops the list at the consistent headed prefix.
pub fn list_headed_segments(
    dir: &dyn Dir,
    allow_missing: bool,
) -> io::Result<Vec<(SegmentSummary, String)>> {
    let mut out = Vec::new();
    let mut first_valid_seq: Option<u64> = None;
    let mut last_valid: Option<(u64, Lsn)> = None;
    let mut keyed: Option<LogSecret> = None;
    let mut saw_blank: Option<u64> = None;

    for (seq, name) in list_segments(dir)? {
        let mut attempts = if allow_missing { 2 } else { 1 };
        let header = loop {
            attempts -= 1;
            let file = match dir.open(&name) {
                Ok(f) => f,
                Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => break None,
                Err(e) => return Err(e),
            };
            let len = file.len()?;
            if len == 0 {
                if last_valid.is_some() {
                    saw_blank.get_or_insert(seq);
                }
                break None;
            }
            let mut head = [0u8; SEG_HEADER];
            let got = read_up_to(&*file, 0, &mut head)?;
            if head[..got].iter().all(|&b| b == 0) {
                if last_valid.is_some() {
                    saw_blank.get_or_insert(seq);
                }
                break None;
            }
            if let Some(number) = unknown_format(&head[..got]) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "segment {seq} is of format {number}, and this build reads formats {}",
                        formats_read()
                    ),
                ));
            }
            if got < SEG_HEADER {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("segment {seq} is shorter than its header"),
                ));
            }
            let Some(header) = SegHeader::decode(&head) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("segment {seq} has a damaged header"),
                ));
            };
            if header.seq != seq {
                if saw_blank.is_none()
                    && let (Some(first_seq), Some((last_seq, last_first))) =
                        (first_valid_seq, last_valid)
                    && let Some(holds_batches) = check_pooled_spare(
                        &*file, seq, len, &header, first_seq, last_seq, last_first, keyed,
                    )?
                {
                    if holds_batches {
                        if attempts > 0 {
                            continue;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("segment {seq} has lost its header but holds batches"),
                        ));
                    }
                    saw_blank = Some(seq);
                    break None;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("segment {seq} carries the header of segment {}", header.seq),
                ));
            }
            break Some(header);
        };

        let Some(header) = header else {
            continue;
        };
        if let Some(blank_seq) = saw_blank {
            if allow_missing {
                // Live writer rolled into `blank_seq` while listing; stop at the
                // consistent prefix ending before `blank_seq`.
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("segment {blank_seq} has no header but segment {seq} follows it"),
            ));
        }
        if first_valid_seq.is_none() {
            first_valid_seq = Some(seq);
        }
        last_valid = Some((seq, header.first));
        if header.format.keyed() && keyed.is_none() {
            keyed = Some(header.secret);
        }
        out.push((
            SegmentSummary {
                format: header.format.number(),
                seq: header.seq,
                first: header.first,
                size: header.size,
                cluster_id: header.cluster_id,
                prev_chain_hash: header.prev_chain_hash,
            },
            name,
        ));
    }
    Ok(out)
}

/// Verifies every segment, header, batch, checksum, record framing, padding,
/// trailing zero region, cross-segment chain, `closed` record, and `settle`
/// copy in a write-ahead log directory without writing anything.
pub fn verify_wal(dir: &dyn Dir) -> io::Result<WalReport> {
    let mut report = WalReport::default();
    let mut names = dir.list()?;
    names.sort_unstable();
    let mut buf = vec![0u8; STREAM_BUF];

    if names.iter().any(|n| n == COPY_NEW_NAME) {
        report.findings.push(WalFinding::new(
            COPY_NEW_NAME,
            0,
            "leftover temporary settle copy",
        ));
    }
    if names.iter().any(|n| n == COPY_NAME) {
        verify_settle(dir, &names, &mut buf, &mut report)?;
    }

    let closed = if names.iter().any(|n| n == CLOSED_NAME) {
        verify_closed_file(dir, &mut report)?
    } else {
        None
    };
    if names.iter().any(|n| n == ARCHIVED_TMP_NAME) {
        report.findings.push(WalFinding::new(
            ARCHIVED_TMP_NAME,
            0,
            "leftover temporary archive seal mark",
        ));
    }
    let archived = if names.iter().any(|n| n == ARCHIVED_NAME) {
        verify_archived_file(dir, &mut report)?
    } else {
        None
    };
    let mut archived_seg_last: Option<Lsn> = None;

    let mut seqs: Vec<u64> = names.iter().filter_map(|n| parse_segment_name(n)).collect();
    seqs.sort_unstable();
    let mut pool_seqs: Vec<u64> = names.iter().filter_map(|n| parse_pool_name(n)).collect();
    pool_seqs.sort_unstable();
    let mut listed = Vec::with_capacity(seqs.len() + pool_seqs.len());
    listed.extend_from_slice(&seqs);
    listed.extend_from_slice(&pool_seqs);
    listed.sort_unstable();
    listed.dedup();

    let mut first_valid: Option<(u64, Lsn)> = None;
    let mut prev: Option<CheckedSeg> = None;
    let mut cluster: Option<(u64, u64)> = None;
    let mut keyed: Option<(u64, LogSecret)> = None;
    let mut blank: Vec<BlankSeg> = Vec::new();
    let mut emptied_leading: Vec<u64> = Vec::new();

    for seq in seqs {
        let name = segment_name(seq);
        let file = match dir.open(&name) {
            Ok(file) => file,
            Err(e) => {
                report
                    .findings
                    .push(WalFinding::new(name, 0, format!("could not open: {e}")));
                continue;
            }
        };
        let len = file.len()?;
        if prev.is_none() && blank.is_empty() && len == 0 {
            emptied_leading.push(seq);
            continue;
        }
        let mut head = [0u8; SEG_HEADER];
        let got = read_up_to(&*file, 0, &mut head)?;
        report.bytes_checked += got as u64;

        if let Some(number) = unknown_format(&head[..got]) {
            report.findings.push(WalFinding::new(
                name,
                0,
                format!(
                    "segment {seq} is of format {number}, and this build reads formats {}",
                    formats_read()
                ),
            ));
            continue;
        }

        if head[..got].iter().all(|&b| b == 0) {
            let first_nz =
                first_nonzero(&*file, got as u64, len, &mut buf, &mut report.bytes_checked)?;
            let all_zero = first_nz.is_none();
            if let Some(nz_at) = first_nz {
                let (seals, bound) = match keyed {
                    Some((_, secret)) => (
                        vec![Seal::new(Format::V5, secret), Seal::reused(secret, seq)],
                        prev.map_or(Lsn(1), |p| p.first),
                    ),
                    None => (
                        vec![
                            Seal::without_secret(Format::V1),
                            Seal::without_secret(Format::V2),
                            Seal::without_secret(Format::V5),
                        ],
                        Lsn(1),
                    ),
                };
                if batch_after(&*file, SEG_HEADER as u64, len, bound, &seals)? {
                    report.findings.push(WalFinding::new(
                        name,
                        nz_at,
                        format!("segment {seq} has lost its header but holds batches"),
                    ));
                } else {
                    report.findings.push(WalFinding::new(
                        name,
                        nz_at,
                        format!("unwritten segment {seq} has non-zero bytes at offset {nz_at}"),
                    ));
                }
            }
            blank.push(BlankSeg {
                seq,
                len,
                all_zero,
                pooled_spare: false,
            });
            continue;
        }

        if got < SEG_HEADER {
            if let Some(b) = blank.first() {
                report.findings.push(WalFinding::new(
                    segment_name(b.seq),
                    0,
                    format!(
                        "segment {} has no header but segment {seq} follows it",
                        b.seq
                    ),
                ));
            }
            report.findings.push(WalFinding::new(
                name,
                0,
                format!("segment {seq} is shorter than its header ({got} bytes)"),
            ));
            continue;
        }
        let Some(header) = SegHeader::decode(&head) else {
            if let Some(b) = blank.first() {
                report.findings.push(WalFinding::new(
                    segment_name(b.seq),
                    0,
                    format!(
                        "segment {} has no header but segment {seq} follows it",
                        b.seq
                    ),
                ));
            }
            let stored = u32::from_le_bytes([head[60], head[61], head[62], head[63]]);
            let found = crc32c(&head[..SEG_HEADER - 4]);
            let detail = if stored != found {
                format!(
                    "segment {seq} has a damaged header (expected crc {stored:08x}, found {found:08x})"
                )
            } else {
                format!("segment {seq} has a damaged header")
            };
            report.findings.push(WalFinding::new(name, 0, detail));
            continue;
        };

        // Recognize an unwritten pooled spare at `last_seq + 1` carrying an
        // earlier released format-5 header of the same log secret.
        if header.seq != seq
            && blank.is_empty()
            && let (Some((first_seq, _)), Some(p)) = (first_valid, prev)
            && let Some(holds_batches) = check_pooled_spare(
                &*file,
                seq,
                len,
                &header,
                first_seq,
                p.seq,
                p.first,
                keyed.map(|(_, s)| s),
            )?
        {
            report.bytes_checked = report
                .bytes_checked
                .saturating_add(len.saturating_sub(SEG_HEADER as u64));
            if holds_batches {
                report.findings.push(WalFinding::new(
                    name,
                    SEG_HEADER as u64,
                    format!("segment {seq} has lost its header but holds batches"),
                ));
            }
            blank.push(BlankSeg {
                seq,
                len,
                all_zero: false,
                pooled_spare: !holds_batches,
            });
            continue;
        }

        if let Some(b) = blank.first() {
            report.findings.push(WalFinding::new(
                segment_name(b.seq),
                0,
                format!(
                    "segment {} has no header but segment {seq} follows it",
                    b.seq
                ),
            ));
        }

        report.segments_checked += 1;
        let fmt_num = header.format.number();
        if !report.formats.contains(&fmt_num) {
            report.formats.push(fmt_num);
            report.formats.sort_unstable();
        }

        let mut header_ok = true;
        if header.seq != seq {
            report.findings.push(WalFinding::new(
                &name,
                0,
                format!("segment {seq} carries the header of segment {}", header.seq),
            ));
            header_ok = false;
        }
        if !(MIN_SEGMENT..=MAX_SEGMENT).contains(&header.size) {
            report.findings.push(WalFinding::new(
                &name,
                0,
                format!("segment {seq} declares invalid size {} bytes", header.size),
            ));
            header_ok = false;
        } else if len < header.size {
            report.findings.push(WalFinding::new(
                &name,
                len,
                format!(
                    "segment {seq} is shorter than its header says ({len} < {})",
                    header.size
                ),
            ));
            header_ok = false;
        } else if len > header.size {
            report.findings.push(WalFinding::new(
                &name,
                header.size,
                format!(
                    "segment {seq} is longer than its header says ({len} > {})",
                    header.size
                ),
            ));
        }
        if header.first.0 == 0 {
            report.findings.push(WalFinding::new(
                &name,
                0,
                format!("segment {seq} starts at position 0"),
            ));
            header_ok = false;
        }

        if let Some(p) = prev {
            if seq != p.seq + 1 {
                report.findings.push(WalFinding::new(
                    &name,
                    0,
                    format!("segment {} is missing", p.seq + 1),
                ));
            }
            if header.format < p.format {
                report.findings.push(WalFinding::new(
                    &name,
                    0,
                    format!(
                        "segment {seq} is of format {} and follows segment {}, of format {}",
                        header.format.number(),
                        p.seq,
                        p.format.number()
                    ),
                ));
            }
            if !p.format.chained() && header.prev_chain_hash != 0 {
                report.findings.push(WalFinding::new(
                    &name,
                    0,
                    format!(
                        "segment {seq} names a chain hash for segment {}, of format {}",
                        p.seq,
                        p.format.number()
                    ),
                ));
            }
            if p.complete && seq == p.seq + 1 {
                if header.first != p.next {
                    let after_empty =
                        header.first == p.first && p.batches == 0 && p.format <= header.format;
                    if !after_empty {
                        report.findings.push(WalFinding::new(
                            &name,
                            0,
                            format!(
                                "segment {seq} starts at {} but segment {} ended before {}",
                                header.first.0, p.seq, p.next.0
                            ),
                        ));
                    }
                } else if p.format.chained()
                    && header.format.chained()
                    && header.prev_chain_hash != p.chain
                {
                    report.findings.push(WalFinding::new(
                        &name,
                        0,
                        format!(
                            "segment {seq} does not continue the chain of segment {} (expected {:016x}, found {:016x})",
                            p.seq, p.chain, header.prev_chain_hash
                        ),
                    ));
                }
            }
        }

        if header.format.keyed() {
            match keyed {
                None => keyed = Some((seq, header.secret)),
                Some((other, secret)) if secret != header.secret => {
                    report.findings.push(WalFinding::new(
                        &name,
                        0,
                        format!(
                            "segment {seq} does not carry the secret that segment {other} carries"
                        ),
                    ));
                }
                Some(_) => {}
            }
        }
        if header.format.chained() {
            if header.first == Lsn(1) && header.prev_chain_hash != 0 {
                report.findings.push(WalFinding::new(
                    &name,
                    0,
                    format!("segment {seq} starts the log and names a chain hash before it"),
                ));
            }
            match cluster {
                None => cluster = Some((seq, header.cluster_id)),
                Some((other, id)) if id != header.cluster_id => {
                    report.findings.push(WalFinding::new(
                        &name,
                        0,
                        format!(
                            "segment {seq} belongs to cluster {}, segment {other} to cluster {id}",
                            header.cluster_id
                        ),
                    ));
                }
                Some(_) => {}
            }
        }

        if !header_ok {
            prev = Some(CheckedSeg {
                seq,
                format: header.format,
                first: header.first,
                next: header.first,
                chain: header.prev_chain_hash,
                batches: 0,
                end_offset: SEG_HEADER as u64,
                complete: false,
            });
            continue;
        }
        if first_valid.is_none() {
            first_valid = Some((seq, header.first));
        }

        let seal = Seal::of_segment(header.format, header.kind, header.secret, header.seq);
        let scan_limit = len.min(header.size);
        let mut offset = SEG_HEADER as u64;
        let mut next = header.first;
        let mut chain = header.prev_chain_hash;
        let mut batches = 0u64;
        let mut complete = true;

        if header.kind == SegKind::Reused {
            let oldest_first = first_valid.map_or(header.first, |(_, f)| f);
            loop {
                match scan_reused_slot_streaming(
                    &*file,
                    offset,
                    scan_limit,
                    &header,
                    seal,
                    &mut buf,
                    &mut report.bytes_checked,
                )? {
                    ReusedSlot::AtEnd => break,
                    ReusedSlot::Valid(info) => {
                        if info.first != next {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                format!("batch starts at {}, expected {}", info.first.0, next.0),
                            ));
                            complete = false;
                            break;
                        }
                        if info.parent != chain {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                format!(
                                    "batch at {} does not continue chain (expected {:016x}, found {:016x})",
                                    info.first.0, chain, info.parent
                                ),
                            ));
                            complete = false;
                            break;
                        }
                        let Some(batch_last) = info
                            .count
                            .checked_sub(1)
                            .and_then(|d| info.first.0.checked_add(u64::from(d)))
                            .map(Lsn)
                        else {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                "batch position overflows",
                            ));
                            complete = false;
                            break;
                        };
                        let Some(after) = batch_last.0.checked_add(1).map(Lsn) else {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                "batch reaches invalid end position",
                            ));
                            complete = false;
                            break;
                        };
                        if report.first_lsn.is_none() {
                            report.first_lsn = Some(info.first);
                        }
                        report.last_lsn = Some(batch_last);
                        report.batches_checked += 1;
                        report.records_checked += u64::from(info.count);
                        batches += 1;
                        next = after;
                        chain = info.hash;
                        offset = info.end;
                    }
                    ReusedSlot::Hole { raw, .. } => {
                        if let Some(why) =
                            check_listed_header(&raw, seq, header.secret, &listed, oldest_first)
                        {
                            report.findings.push(WalFinding::new(&name, offset, why));
                            complete = false;
                            break;
                        }
                        // Offline verification expects a settled log, so an
                        // unsettled crash tail on a reused segment with writes
                        // in flight is flagged here until `Wal::open` clears it.
                        if let Some(search_from) = offset.checked_add(1)
                            && batch_after(&*file, search_from, scan_limit, next, &[seal])?
                        {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                "a batch is missing, and the log goes on after it",
                            ));
                            complete = false;
                        }
                        report.bytes_checked = report.bytes_checked.saturating_add(
                            scan_limit.saturating_sub(offset.saturating_add(FRAME_HEADER as u64)),
                        );
                        break;
                    }
                    ReusedSlot::Bad(why) => {
                        report.findings.push(WalFinding::new(&name, offset, why));
                        complete = false;
                        break;
                    }
                }
            }
        } else {
            loop {
                match scan_batch_streaming(
                    &*file,
                    offset,
                    scan_limit,
                    seal,
                    &mut buf,
                    &mut report.bytes_checked,
                )? {
                    BatchScan::End => {
                        if let Some(nz_at) = first_nonzero(
                            &*file,
                            offset,
                            scan_limit,
                            &mut buf,
                            &mut report.bytes_checked,
                        )? {
                            report.findings.push(WalFinding::new(
                                &name,
                                nz_at,
                                format!(
                                    "segment {seq} has non-zero trailing bytes at offset {nz_at} after end of batches"
                                ),
                            ));
                            complete = false;
                        }
                        break;
                    }
                    BatchScan::Valid(info) => {
                        if info.first != next {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                format!("batch starts at {}, expected {}", info.first.0, next.0),
                            ));
                            complete = false;
                            break;
                        }
                        if header.format.chained() && info.parent != chain {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                format!(
                                    "batch at {} does not continue chain (expected {:016x}, found {:016x})",
                                    info.first.0, chain, info.parent
                                ),
                            ));
                            complete = false;
                            break;
                        }
                        let Some(batch_last) = info
                            .count
                            .checked_sub(1)
                            .and_then(|d| info.first.0.checked_add(u64::from(d)))
                            .map(Lsn)
                        else {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                "batch position overflows",
                            ));
                            complete = false;
                            break;
                        };
                        let Some(after) = batch_last.0.checked_add(1).map(Lsn) else {
                            report.findings.push(WalFinding::new(
                                &name,
                                offset,
                                "batch reaches invalid end position",
                            ));
                            complete = false;
                            break;
                        };
                        if report.first_lsn.is_none() {
                            report.first_lsn = Some(info.first);
                        }
                        report.last_lsn = Some(batch_last);
                        report.batches_checked += 1;
                        report.records_checked += u64::from(info.count);
                        batches += 1;
                        next = after;
                        chain = info.hash;
                        offset = info.end;
                    }
                    BatchScan::Bad(why) => {
                        report.findings.push(WalFinding::new(&name, offset, why));
                        complete = false;
                        break;
                    }
                }
            }
        }

        if complete && archived.is_some_and(|a| a.seq == seq) {
            archived_seg_last = Some(Lsn(next.0.saturating_sub(1)));
        }

        prev = Some(CheckedSeg {
            seq,
            format: header.format,
            first: header.first,
            next,
            chain,
            batches,
            end_offset: offset,
            complete,
        });
    }

    if !emptied_leading.is_empty() && prev.is_some() {
        for seq in emptied_leading {
            report.findings.push(WalFinding::new(
                segment_name(seq),
                0,
                format!("leftover emptied released segment {seq}"),
            ));
        }
    } else if prev.is_none() {
        for seq in emptied_leading {
            blank.insert(
                0,
                BlankSeg {
                    seq,
                    len: 0,
                    all_zero: true,
                    pooled_spare: false,
                },
            );
        }
        blank.sort_unstable_by_key(|b| b.seq);
        if blank.iter().any(|b| b.seq > 2) {
            report.findings.push(WalFinding::new(
                segment_name(blank[0].seq),
                0,
                "the segment written last is missing",
            ));
        }
    }

    if let Some(last) = prev {
        report.last_seq = Some(last.seq);
        report.last_offset = last.end_offset;
        report.last_chain_hash = last.chain;
        let trailing: Vec<BlankSeg> = blank.into_iter().filter(|b| b.seq > last.seq).collect();
        let first_prepared = trailing.iter().find(|b| b.len > 0).map(|b| b.seq);
        if let Some(above) = first_prepared
            && trailing.first().map(|b| b.seq) != last.seq.checked_add(1)
        {
            let missing = last.seq.saturating_add(1);
            report.missing_below_prepared = Some(missing);
            report.prepared_above_gap = trailing
                .iter()
                .filter(|b| b.len >= SEG_HEADER as u64 && b.all_zero)
                .map(|b| b.seq)
                .collect();
            report.findings.push(WalFinding::new(
                segment_name(above),
                0,
                format!(
                    "segment {missing} is missing below segment {above}, which is prepared and \
                     holds no record: either a written segment was lost, or a build before this \
                     one was stopped while it removed prepared segments"
                ),
            ));
        } else if let Some(start_seq) = last.seq.checked_add(1) {
            for (expect, b) in (start_seq..).zip(trailing.iter()) {
                if b.seq != expect {
                    report.findings.push(WalFinding::new(
                        segment_name(b.seq),
                        0,
                        format!(
                            "segment {expect} is missing below prepared segment {}",
                            b.seq
                        ),
                    ));
                    break;
                }
                if b.len > 0 && (b.all_zero || b.pooled_spare) {
                    report.prepared_segments += 1;
                }
            }
        }
    } else {
        for b in &blank {
            if b.len > 0 && b.all_zero {
                report.prepared_segments += 1;
            }
        }
    }

    if let Some(c) = closed {
        check_closed_consistency(dir, c, prev, &mut report)?;
    }
    if let Some(a) = archived {
        check_archived_consistency(a, prev, archived_seg_last, &mut report);
    }
    if names.iter().any(|n| n == IDLE_NAME) {
        verify_idle_file(dir, keyed.map(|(_, s)| s), closed.is_some(), &mut report)?;
    }

    Ok(report)
}

/// Removes blank prepared segment file(s) left above a single-segment gap by
/// an earlier build that stopped mid-open.
///
/// Inspects the directory strictly read-only first. Refuses without modifying
/// any file unless the directory is otherwise completely clean, every segment
/// above the last valid written segment lies past the missing `last + 1` slot,
/// and every such file contains strictly zero bytes. Files are emptied,
/// synced, and removed highest sequence number first, followed by syncing the
/// directory.
pub fn drop_prepared_above_gap(dir: &dyn Dir) -> io::Result<Vec<u64>> {
    let report = verify_wal(dir)?;
    let Some(missing) = report.missing_below_prepared else {
        if report.is_clean() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log is already clean and has no prepared segment above a gap",
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "log does not have the prepared-above-gap shape: {}",
                report.findings[0].detail
            ),
        ));
    };
    if report.findings.len() != 1 || report.prepared_above_gap.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to remove prepared segments because {} finding(s) are present beyond \
                 the gap at segment {missing}",
                report.findings.len()
            ),
        ));
    }
    let last_seq = report.last_seq.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no written segment precedes the gap",
        )
    })?;
    let all_segs = list_segments(dir)?;
    let above: Vec<u64> = all_segs
        .into_iter()
        .map(|(s, _)| s)
        .filter(|&s| s > last_seq)
        .collect();
    if above != report.prepared_above_gap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing to remove segments: not every file above the gap is a whole blank prepared segment",
        ));
    }

    let mut buf = vec![0u8; STREAM_BUF];
    let mut removed = Vec::with_capacity(above.len());
    for &seq in above.iter().rev() {
        let name = segment_name(seq);
        let mut file = dir.open(&name)?;
        let len = file.len()?;
        let mut counted = 0u64;
        if len < SEG_HEADER as u64
            || first_nonzero(&*file, 0, len, &mut buf, &mut counted)?.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("refusing to remove {name}: file is not all zeros"),
            ));
        }
        file.set_len(0)?;
        file.sync()?;
        drop(file);
        dir.remove(&name)?;
        removed.push(seq);
    }
    dir.sync()?;
    Ok(removed)
}

/// Validates a copied WAL segment file (in a backup destination, never a live
/// source). When `trim_tail` is `true`, any incomplete or non-zero trailing
/// bytes after the last complete chained batch are overwritten with zeros so
/// the backup copy ends cleanly on a durable batch boundary.
pub fn scan_copied_segment(
    file: &mut dyn File,
    seq: u64,
    prev: Option<(Lsn, u8, u64)>,
    expected_secret: Option<LogSecret>,
    trim_tail: bool,
) -> io::Result<CopiedSegment> {
    let len = file.len()?;
    if len < SEG_HEADER as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("segment {seq} is shorter than its header"),
        ));
    }
    let mut head = [0u8; SEG_HEADER];
    if read_up_to(file, 0, &mut head)? < SEG_HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("segment {seq} is shorter than its header"),
        ));
    }
    if let Some(number) = unknown_format(&head) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "segment {seq} is of format {number}, and this build reads formats {}",
                formats_read()
            ),
        ));
    }
    let header = SegHeader::decode(&head).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("segment {seq} has a damaged header"),
        )
    })?;
    if header.seq != seq
        || !(MIN_SEGMENT..=MAX_SEGMENT).contains(&header.size)
        || len != header.size
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("segment {seq} header does not match file sequence or length"),
        ));
    }
    if header.format.keyed()
        && let Some(secret) = expected_secret
        && secret != header.secret
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("segment {seq} carries a different secret from earlier segments"),
        ));
    }
    if let Some((prev_next, prev_fmt, prev_chain)) = prev {
        if header.format.number() < prev_fmt {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("segment {seq} regresses format version"),
            ));
        }
        if header.first != prev_next {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "segment {seq} starts at {}, expected {}",
                    header.first.0, prev_next.0
                ),
            ));
        }
        if prev_fmt >= 2 && header.format.chained() && header.prev_chain_hash != prev_chain {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("segment {seq} breaks chain continuity"),
            ));
        }
    }

    let seal = Seal::of_segment(header.format, header.kind, header.secret, header.seq);
    let mut buf = vec![0u8; STREAM_BUF];
    let mut counted = 0u64;
    let mut offset = SEG_HEADER as u64;
    let mut next = header.first;
    let mut chain = header.prev_chain_hash;
    let mut last_lsn = None;
    let mut batches = 0u64;
    let mut need_zero_from: Option<u64> = None;

    if header.kind == SegKind::Reused {
        loop {
            match scan_reused_slot_streaming(
                file,
                offset,
                header.size,
                &header,
                seal,
                &mut buf,
                &mut counted,
            )? {
                ReusedSlot::AtEnd => break,
                ReusedSlot::Valid(info) => {
                    if info.first != next || info.parent != chain {
                        let damaged = if trim_tail {
                            hole_is_damage(file, offset, header.size, next, &[seal])?
                        } else {
                            match offset.checked_add(1) {
                                Some(from) => batch_after(file, from, header.size, next, &[seal])?,
                                None => false,
                            }
                        };
                        if trim_tail && !damaged {
                            need_zero_from = Some(offset);
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "segment {seq} batch at offset {offset} is out of sequence or chain"
                            ),
                        ));
                    }
                    let Some(bl) = info
                        .count
                        .checked_sub(1)
                        .and_then(|d| info.first.0.checked_add(u64::from(d)))
                        .map(Lsn)
                    else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("segment {seq} batch position overflows"),
                        ));
                    };
                    let Some(after) = bl.0.checked_add(1).map(Lsn) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("segment {seq} batch reaches invalid end position"),
                        ));
                    };
                    last_lsn = Some(bl);
                    next = after;
                    chain = info.hash;
                    offset = info.end;
                    batches += 1;
                }
                ReusedSlot::Hole { needs_trim, .. } => {
                    let has_later = match offset.checked_add(1) {
                        Some(from) => batch_after(file, from, header.size, next, &[seal])?,
                        None => false,
                    };
                    if has_later {
                        let damaged = !trim_tail
                            || match offset.checked_add(1) {
                                Some(from) => {
                                    hole_is_damage(file, from, header.size, next, &[seal])?
                                }
                                None => false,
                            };
                        if damaged {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "segment {seq} at offset {offset}: a batch is missing, and the log goes on after it"
                                ),
                            ));
                        }
                        need_zero_from = Some(offset);
                    } else if trim_tail && needs_trim {
                        need_zero_from = Some(offset);
                    }
                    break;
                }
                ReusedSlot::Bad(why) => {
                    let damaged = match offset.checked_add(1) {
                        Some(from) if trim_tail => {
                            hole_is_damage(file, from, header.size, next, &[seal])?
                        }
                        Some(from) => batch_after(file, from, header.size, next, &[seal])?,
                        None => false,
                    };
                    if trim_tail && !damaged {
                        need_zero_from = Some(offset);
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("segment {seq} at offset {offset}: {why}"),
                    ));
                }
            }
        }
    } else {
        loop {
            match scan_batch_streaming(file, offset, header.size, seal, &mut buf, &mut counted)? {
                BatchScan::End => {
                    if let Some(nz) =
                        first_nonzero(file, offset, header.size, &mut buf, &mut counted)?
                    {
                        if trim_tail {
                            need_zero_from = Some(nz);
                        } else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("segment {seq} has non-zero trailing bytes at offset {nz}"),
                            ));
                        }
                    }
                    break;
                }
                BatchScan::Valid(info) => {
                    if info.first != next || (header.format.chained() && info.parent != chain) {
                        if trim_tail {
                            need_zero_from = Some(offset);
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "segment {seq} batch at offset {offset} is out of sequence or chain"
                            ),
                        ));
                    }
                    let Some(bl) = info
                        .count
                        .checked_sub(1)
                        .and_then(|d| info.first.0.checked_add(u64::from(d)))
                        .map(Lsn)
                    else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("segment {seq} batch position overflows"),
                        ));
                    };
                    let Some(after) = bl.0.checked_add(1).map(Lsn) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("segment {seq} batch reaches invalid end position"),
                        ));
                    };
                    last_lsn = Some(bl);
                    next = after;
                    chain = info.hash;
                    offset = info.end;
                    batches += 1;
                }
                BatchScan::Bad(why) => {
                    if trim_tail {
                        need_zero_from = Some(offset);
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("segment {seq} at offset {offset}: {why}"),
                    ));
                }
            }
        }
    }

    let trimmed = if let Some(from) = need_zero_from {
        buf.fill(0);
        let mut at = from;
        while at < header.size {
            let n = (header.size - at).min(buf.len() as u64) as usize;
            file.write_at(at, &buf[..n])?;
            at += n as u64;
        }
        true
    } else {
        false
    };

    Ok(CopiedSegment {
        format: header.format.number(),
        seq,
        header_first: header.first,
        last_lsn,
        end_offset: offset,
        end_chain_hash: chain,
        batches,
        trimmed,
        secret: header.format.keyed().then_some(header.secret),
    })
}

#[derive(Copy, Clone)]
struct BlankSeg {
    seq: u64,
    len: u64,
    all_zero: bool,
    pooled_spare: bool,
}

#[derive(Copy, Clone)]
struct CheckedSeg {
    seq: u64,
    format: Format,
    first: Lsn,
    next: Lsn,
    chain: u64,
    batches: u64,
    end_offset: u64,
    complete: bool,
}

struct ValidBatch {
    first: Lsn,
    count: u32,
    parent: u64,
    hash: u64,
    end: u64,
}

enum BatchScan {
    End,
    Valid(ValidBatch),
    Bad(String),
}

enum ReusedSlot {
    AtEnd,
    Valid(ValidBatch),
    Hole {
        raw: [u8; FRAME_HEADER],
        /// `true` when the slot had a partial/earlier-life header of this
        /// segment's seal (class 1 earlier-life or class 3b) rather than pure
        /// class-4 tail bytes.
        needs_trim: bool,
    },
    Bad(String),
}

/// Checks whether `header` (whose `header.seq != seq`) represents an unwritten
/// pooled spare renamed into `last_seq + 1` carrying an earlier released
/// format-5 header of the same log secret.
///
/// Returns `Ok(None)` when the segment is not a pooled-spare candidate,
/// `Ok(Some(false))` when it is a clean unwritten pooled spare, and
/// `Ok(Some(true))` when it holds a batch sealed for `seq` (or an unkeyed-magic
/// `ZRB3` batch at or above `last_first`), meaning its new header was lost.
#[allow(clippy::too_many_arguments)]
fn check_pooled_spare(
    file: &dyn File,
    seq: u64,
    len: u64,
    header: &SegHeader,
    first_valid_seq: u64,
    last_seq: u64,
    last_first: Lsn,
    keyed_secret: Option<LogSecret>,
) -> io::Result<Option<bool>> {
    if last_seq.checked_add(1) != Some(seq)
        || header.format != Format::V5
        || header.seq >= first_valid_seq
        || keyed_secret != Some(header.secret)
        || !(MIN_SEGMENT..=MAX_SEGMENT).contains(&header.size)
        || len != header.size
    {
        return Ok(None);
    }
    let seals = [
        Seal::new(Format::V5, header.secret),
        Seal::reused(header.secret, seq),
    ];
    let has_batch = batch_after(file, SEG_HEADER as u64, len, last_first, &seals)?;
    Ok(Some(has_batch))
}

/// Rejects a slot in a reused (kind-1) segment `seq` that carries a sealed
/// batch header of another live or pooled segment listed in the directory, or a
/// kind-0 (`ZRB3`) header whose position is at or above `oldest_first`.
fn check_listed_header(
    raw: &[u8; FRAME_HEADER],
    seq: u64,
    secret: LogSecret,
    listed: &[u64],
    oldest_first: Lsn,
) -> Option<String> {
    let tail_magic = &raw[FRAME_HEADER - 4..FRAME_HEADER];
    for &other in listed {
        if other == seq {
            continue;
        }
        let seal = Seal::reused(secret, other);
        if tail_magic == seal.magic()
            && matches!(peek_frame(raw, seal), Peek::Header(_) | Peek::Wrong(_))
        {
            return Some(format!("found a batch header of segment {other}"));
        }
    }
    let plain = Seal::new(Format::V5, secret);
    if let Peek::Header(h) = peek_frame(raw, plain)
        && h.first >= oldest_first
    {
        return Some(format!("found a batch that starts at {}", h.first.0));
    }
    None
}

fn stream_check_body(
    file: &dyn File,
    body_at: u64,
    body_end: u64,
    hdr: &FrameHeader,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<Result<(), String>> {
    let mut crc = 0u32;
    let mut at = body_at;
    let mut framing = RecordFramer::new(hdr.count);
    while at < body_end {
        let want = (body_end - at).min(buf.len() as u64) as usize;
        let n = read_up_to(file, at, &mut buf[..want])?;
        *bytes_checked += n as u64;
        if n < want {
            return Ok(Err("segment is shorter than its header says".to_string()));
        }
        crc = crc32c_append(crc, &buf[..n]);
        framing.feed(&buf[..n]);
        at += n as u64;
    }
    if crc != hdr.body_crc {
        return Ok(Err(format!(
            "batch body fails its checksum (expected {:08x}, found {crc:08x})",
            hdr.body_crc
        )));
    }
    if !framing.finish() {
        return Ok(Err("batch body is not framed records".to_string()));
    }
    Ok(Ok(()))
}

/// Evaluates one slot of a reused (kind-1) format-5 segment using the
/// four-class rule with bounded streaming body verification.
fn scan_reused_slot_streaming(
    file: &dyn File,
    offset: u64,
    size: u64,
    seg_header: &SegHeader,
    seal: Seal,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<ReusedSlot> {
    if offset
        .checked_add(FRAME_HEADER as u64)
        .is_none_or(|end| end > size)
    {
        return Ok(ReusedSlot::AtEnd);
    }
    let mut raw = [0u8; FRAME_HEADER];
    let got = read_up_to(file, offset, &mut raw)?;
    *bytes_checked += got as u64;
    if got < FRAME_HEADER {
        return Ok(ReusedSlot::Bad(
            "segment is shorter than its header says".to_string(),
        ));
    }
    if raw[FRAME_HEADER - 4..FRAME_HEADER] == seal.magic() {
        match peek_frame(&raw, seal) {
            Peek::Header(hdr) if hdr.first >= seg_header.first => {
                let body_at = offset + FRAME_HEADER as u64;
                let Some(body_end) = body_at.checked_add(u64::from(hdr.body_len)) else {
                    return Ok(ReusedSlot::Bad(
                        "batch runs past the end of its segment".to_string(),
                    ));
                };
                let Some(end) = body_end.checked_add(u64::from(hdr.pad)) else {
                    return Ok(ReusedSlot::Bad(
                        "batch runs past the end of its segment".to_string(),
                    ));
                };
                if end > size {
                    return Ok(ReusedSlot::Bad(
                        "batch runs past the end of its segment".to_string(),
                    ));
                }
                if let Err(why) =
                    stream_check_body(file, body_at, body_end, &hdr, buf, bytes_checked)?
                {
                    return Ok(ReusedSlot::Bad(why));
                }
                if hdr.pad > 0
                    && let Some(nz) = first_nonzero(file, body_end, end, buf, bytes_checked)?
                {
                    return Ok(ReusedSlot::Bad(format!(
                        "batch padding is not zero at offset {nz}"
                    )));
                }
                let hash =
                    batch_chain_hash(hdr.parent, hdr.view, hdr.first.0, hdr.count, hdr.body_crc);
                Ok(ReusedSlot::Valid(ValidBatch {
                    first: hdr.first,
                    count: hdr.count,
                    parent: hdr.parent,
                    hash,
                    end,
                }))
            }
            Peek::Header(_) => Ok(ReusedSlot::Hole {
                raw,
                needs_trim: true,
            }),
            Peek::Wrong(why) | Peek::Bad(why) => Ok(ReusedSlot::Bad(why.to_string())),
            Peek::End => Ok(ReusedSlot::Hole {
                raw,
                needs_trim: false,
            }),
        }
    } else {
        let mut mended = raw;
        mended[FRAME_HEADER - 4..FRAME_HEADER].copy_from_slice(&seal.magic());
        match peek_frame(&mended, seal) {
            Peek::Wrong(why) => Ok(ReusedSlot::Bad(why.to_string())),
            Peek::Header(hdr) => {
                // Class 3: damaged magic (3a) when the body is whole, or a write
                // stopped inside the trailing four magic bytes (3b, hole).
                let body_at = offset + FRAME_HEADER as u64;
                let end = body_at
                    .checked_add(u64::from(hdr.body_len))
                    .and_then(|b| b.checked_add(u64::from(hdr.pad)).map(|e| (b, e)));
                if let Some((body_end, end)) = end
                    && end <= size
                    && stream_check_body(file, body_at, body_end, &hdr, buf, bytes_checked)?.is_ok()
                {
                    return Ok(ReusedSlot::Bad("not a batch header".to_string()));
                }
                Ok(ReusedSlot::Hole {
                    raw,
                    needs_trim: true,
                })
            }
            Peek::End | Peek::Bad(_) => Ok(ReusedSlot::Hole {
                raw,
                needs_trim: false,
            }),
        }
    }
}

fn scan_batch_streaming(
    file: &dyn File,
    offset: u64,
    size: u64,
    seal: Seal,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<BatchScan> {
    let header_len = seal.format.frame_header();
    if offset
        .checked_add(header_len as u64)
        .is_none_or(|end| end > size)
    {
        return Ok(BatchScan::End);
    }
    let mut raw = [0u8; FRAME_HEADER];
    let got = read_up_to(file, offset, &mut raw[..header_len])?;
    *bytes_checked += got as u64;
    if got < header_len {
        return Ok(BatchScan::Bad(
            "segment is shorter than its header says".to_string(),
        ));
    }
    let header = match peek_frame(&raw[..header_len], seal) {
        Peek::End => return Ok(BatchScan::End),
        Peek::Bad(why) | Peek::Wrong(why) => return Ok(BatchScan::Bad(why.to_string())),
        Peek::Header(h) => h,
    };
    let body_at = offset + header_len as u64;
    let body_len = u64::from(header.body_len);
    let pad_len = u64::from(header.pad);
    let Some(body_end) = body_at.checked_add(body_len) else {
        return Ok(BatchScan::Bad(
            "batch runs past the end of its segment".to_string(),
        ));
    };
    let Some(end) = body_end.checked_add(pad_len) else {
        return Ok(BatchScan::Bad(
            "batch runs past the end of its segment".to_string(),
        ));
    };
    if end > size {
        return Ok(BatchScan::Bad(
            "batch runs past the end of its segment".to_string(),
        ));
    }

    // Stream the batch body in fixed chunks while verifying CRC-32C and record framing.
    if let Err(why) = stream_check_body(file, body_at, body_end, &header, buf, bytes_checked)? {
        return Ok(BatchScan::Bad(why));
    }

    if pad_len > 0
        && let Some(nz) = first_nonzero(file, body_end, end, buf, bytes_checked)?
    {
        return Ok(BatchScan::Bad(format!(
            "batch padding is not zero at offset {nz}"
        )));
    }

    let hash = if seal.format.chained() {
        batch_chain_hash(
            header.parent,
            header.view,
            header.first.0,
            header.count,
            header.body_crc,
        )
    } else {
        0
    };
    Ok(BatchScan::Valid(ValidBatch {
        first: header.first,
        count: header.count,
        parent: header.parent,
        hash,
        end,
    }))
}

/// Incremental validator for `count` length-prefixed (`u32` LE) records.
struct RecordFramer {
    remaining_records: u32,
    len_bytes: [u8; 4],
    len_have: usize,
    payload_left: u64,
    bad: bool,
}

impl RecordFramer {
    fn new(count: u32) -> Self {
        Self {
            remaining_records: count,
            len_bytes: [0; 4],
            len_have: 0,
            payload_left: 0,
            bad: false,
        }
    }

    fn feed(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() && !self.bad {
            if self.payload_left > 0 {
                let take = (chunk.len() as u64).min(self.payload_left) as usize;
                self.payload_left -= take as u64;
                chunk = &chunk[take..];
                continue;
            }
            if self.remaining_records == 0 {
                self.bad = true;
                return;
            }
            let need = 4 - self.len_have;
            let take = need.min(chunk.len());
            self.len_bytes[self.len_have..self.len_have + take].copy_from_slice(&chunk[..take]);
            self.len_have += take;
            chunk = &chunk[take..];
            if self.len_have == 4 {
                self.payload_left = u64::from(u32::from_le_bytes(self.len_bytes));
                self.len_have = 0;
                self.remaining_records -= 1;
            }
        }
    }

    fn finish(&self) -> bool {
        !self.bad && self.remaining_records == 0 && self.len_have == 0 && self.payload_left == 0
    }
}

fn verify_closed_file(dir: &dyn Dir, report: &mut WalReport) -> io::Result<Option<Closed>> {
    let file = dir.open(CLOSED_NAME)?;
    let len = file.len()?;
    let mut b = [0u8; CLOSED_LEN + 1];
    let got = read_up_to(&*file, 0, &mut b)?;
    report.bytes_checked += got as u64;
    if len != CLOSED_LEN as u64 || got != CLOSED_LEN {
        report.findings.push(WalFinding::new(
            CLOSED_NAME,
            0,
            format!("close record is {len} bytes, expected {CLOSED_LEN}"),
        ));
        return Ok(None);
    }
    let Some(closed) = Closed::decode(&b[..CLOSED_LEN]) else {
        report.findings.push(WalFinding::new(
            CLOSED_NAME,
            0,
            "close record fails its magic or checksum",
        ));
        return Ok(None);
    };
    if closed.last.0 == u64::MAX {
        report.findings.push(WalFinding::new(
            CLOSED_NAME,
            0,
            "close record names invalid position",
        ));
        return Ok(None);
    }
    Ok(Some(closed))
}

fn verify_archived_file(dir: &dyn Dir, report: &mut WalReport) -> io::Result<Option<ArchivedMark>> {
    let file = dir.open(ARCHIVED_NAME)?;
    let len = file.len()?;
    let mut b = [0u8; ARCHIVED_LEN + 1];
    let got = read_up_to(&*file, 0, &mut b)?;
    report.bytes_checked += got as u64;
    if len != ARCHIVED_LEN as u64 || got != ARCHIVED_LEN {
        report.findings.push(WalFinding::new(
            ARCHIVED_NAME,
            0,
            format!("archive seal mark is {len} bytes, expected {ARCHIVED_LEN}"),
        ));
        return Ok(None);
    }
    let Some(mark) = ArchivedMark::decode(&b[..ARCHIVED_LEN]) else {
        report.findings.push(WalFinding::new(
            ARCHIVED_NAME,
            0,
            "archive seal mark fails its magic or checksum",
        ));
        return Ok(None);
    };
    if mark.seq == 0 || mark.last == Lsn::ZERO || mark.last.0 == u64::MAX {
        report.findings.push(WalFinding::new(
            ARCHIVED_NAME,
            0,
            "archive seal mark names invalid segment or position",
        ));
        return Ok(None);
    }
    Ok(Some(mark))
}

fn check_archived_consistency(
    a: ArchivedMark,
    prev: Option<CheckedSeg>,
    archived_seg_last: Option<Lsn>,
    report: &mut WalReport,
) {
    let found = report.last_lsn.map_or(0, |l| l.0);
    if found < a.last.0 {
        report.findings.push(WalFinding::new(
            ARCHIVED_NAME,
            0,
            format!(
                "the log ends at position {found} and was archived through position {}",
                a.last.0
            ),
        ));
        return;
    }
    if prev.is_none_or(|last| last.seq < a.seq) {
        report.findings.push(WalFinding::new(
            ARCHIVED_NAME,
            0,
            format!(
                "archive seal mark names segment {}, past last segment",
                a.seq
            ),
        ));
        return;
    }
    if let Some(seg_last) = archived_seg_last
        && seg_last != a.last
    {
        report.findings.push(WalFinding::new(
            ARCHIVED_NAME,
            0,
            format!(
                "archive seal mark names segment {} ending at position {}, segment ends at position {}",
                a.seq, a.last.0, seg_last.0
            ),
        ));
    }
}

fn verify_idle_file(
    dir: &dyn Dir,
    secret: Option<LogSecret>,
    is_closed: bool,
    report: &mut WalReport,
) -> io::Result<()> {
    let file = dir.open(IDLE_NAME)?;
    let len = file.len()?;
    if len == 0 {
        return Ok(());
    }
    if is_closed {
        report.findings.push(WalFinding::new(
            IDLE_NAME,
            0,
            "leftover non-empty idle mark alongside close record",
        ));
    }
    let max_idle = (2 * crate::format::MAX_UNIT as u64).max(128 * 1024);
    if len < (2 * IDLE_SLOT_MIN) as u64 || len > max_idle || len % 2 != 0 {
        report.findings.push(WalFinding::new(
            IDLE_NAME,
            0,
            format!("idle mark file has invalid length {len}"),
        ));
        return Ok(());
    }
    let total = len as usize;
    let mut raw = vec![0u8; total];
    let got = read_up_to(&*file, 0, &mut raw)?;
    report.bytes_checked += got as u64;
    if got < total {
        return Ok(());
    }
    let slot_len = total / 2;
    let mut best: Option<IdleMark> = None;
    for chunk in [&raw[..slot_len], &raw[slot_len..]] {
        if let Some(mark) = IdleMark::decode(chunk, secret)
            && best.is_none_or(|b| mark.generation > b.generation)
        {
            best = Some(mark);
        }
    }
    if let Some(mark) = best {
        let found = report.last_lsn.map_or(0, |l| l.0);
        if found < mark.last.0 {
            report.findings.push(WalFinding::new(
                IDLE_NAME,
                0,
                format!(
                    "the log ends at position {found} and was marked durable while idle through position {}",
                    mark.last.0
                ),
            ));
        }
    }
    Ok(())
}

fn check_closed_consistency(
    dir: &dyn Dir,
    c: Closed,
    prev: Option<CheckedSeg>,
    report: &mut WalReport,
) -> io::Result<()> {
    let found = report.last_lsn.map_or(0, |l| l.0);
    if found < c.last.0 {
        report.findings.push(WalFinding::new(
            CLOSED_NAME,
            0,
            format!(
                "the log ends at position {found} and was closed in order at position {}",
                c.last.0
            ),
        ));
        return Ok(());
    }
    if found > c.last.0 {
        report.findings.push(WalFinding::new(
            CLOSED_NAME,
            0,
            format!(
                "the log ends at position {found}, past close record position {}",
                c.last.0
            ),
        ));
        return Ok(());
    }
    match prev {
        None => {
            if !(c.seq == 1 && c.last == Lsn::ZERO && c.tail == SEG_HEADER as u64) {
                report.findings.push(WalFinding::new(
                    CLOSED_NAME,
                    0,
                    format!(
                        "close record names segment {} offset {} for an empty log",
                        c.seq, c.tail
                    ),
                ));
                return Ok(());
            }
        }
        Some(last) => {
            if c.seq != last.seq || c.tail != last.end_offset {
                report.findings.push(WalFinding::new(
                    CLOSED_NAME,
                    0,
                    format!(
                        "close record names segment {} offset {}, log ends at segment {} offset {}",
                        c.seq, c.tail, last.seq, last.end_offset
                    ),
                ));
                return Ok(());
            }
        }
    }
    if c.spare > 0 {
        let Some(spare_seq) = c.seq.checked_add(1) else {
            report.findings.push(WalFinding::new(
                CLOSED_NAME,
                0,
                "close record names a spare segment past u64::MAX",
            ));
            return Ok(());
        };
        let spare_name = segment_name(spare_seq);
        if !dir.exists(&spare_name)? {
            report.findings.push(WalFinding::new(
                spare_name,
                0,
                format!(
                    "close record expects prepared segment {spare_seq} of {} bytes, but it is missing",
                    c.spare
                ),
            ));
            return Ok(());
        }
        let spare_len = dir.open(&spare_name)?.len()?;
        if spare_len != c.spare {
            report.findings.push(WalFinding::new(
                spare_name,
                0,
                format!(
                    "prepared segment {spare_seq} is {spare_len} bytes, close record says {}",
                    c.spare
                ),
            ));
            return Ok(());
        }
    }
    report.closed = true;
    Ok(())
}

fn verify_settle(
    dir: &dyn Dir,
    names: &[String],
    buf: &mut [u8],
    report: &mut WalReport,
) -> io::Result<()> {
    let file = dir.open(COPY_NAME)?;
    let total = file.len()?;
    let min_len = (COPY_HEADER + SEG_HEADER) as u64;
    if total < min_len {
        report.findings.push(WalFinding::new(
            COPY_NAME,
            0,
            format!("incomplete settle copy ({total} bytes)"),
        ));
        return Ok(());
    }
    let mut head = [0u8; COPY_HEADER];
    if read_up_to(&*file, 0, &mut head)? < COPY_HEADER {
        report.findings.push(WalFinding::new(
            COPY_NAME,
            0,
            "settle copy header truncated",
        ));
        return Ok(());
    }
    report.bytes_checked += COPY_HEADER as u64;
    let head_crc = u32::from_le_bytes([head[36], head[37], head[38], head[39]]);
    if head[..8] != COPY_MAGIC || crc32c(&head[..COPY_HEADER - 4]) != head_crc {
        report.findings.push(WalFinding::new(
            COPY_NAME,
            0,
            "settle copy header is damaged",
        ));
        return Ok(());
    }
    let seq = u64::from_le_bytes(head[8..16].try_into().unwrap_or([0; 8]));
    let offset = u64::from_le_bytes(head[16..24].try_into().unwrap_or([0; 8]));
    let payload_len = u64::from_le_bytes(head[24..32].try_into().unwrap_or([0; 8]));
    let body_crc = u32::from_le_bytes([head[32], head[33], head[34], head[35]]);
    if min_len.checked_add(payload_len) != Some(total) {
        report.findings.push(WalFinding::new(
            COPY_NAME,
            0,
            format!("settle copy length mismatch ({total} bytes, expected header + {payload_len})"),
        ));
        return Ok(());
    }
    let mut seg_head = [0u8; SEG_HEADER];
    if read_up_to(&*file, COPY_HEADER as u64, &mut seg_head)? < SEG_HEADER {
        report.findings.push(WalFinding::new(
            COPY_NAME,
            COPY_HEADER as u64,
            "settle copy truncated in segment header",
        ));
        return Ok(());
    }
    report.bytes_checked += SEG_HEADER as u64;
    let mut crc = crc32c(&seg_head);
    let mut at = min_len;
    while at < total {
        let want = (total - at).min(buf.len() as u64) as usize;
        let n = read_up_to(&*file, at, &mut buf[..want])?;
        report.bytes_checked += n as u64;
        if n < want {
            report.findings.push(WalFinding::new(
                COPY_NAME,
                at,
                "settle copy ended unexpectedly",
            ));
            return Ok(());
        }
        crc = crc32c_append(crc, &buf[..n]);
        at += n as u64;
    }
    if crc != body_crc {
        report.findings.push(WalFinding::new(
            COPY_NAME,
            COPY_HEADER as u64,
            format!("settle copy fails its checksum (expected {body_crc:08x}, found {crc:08x})"),
        ));
        return Ok(());
    }
    let target = segment_name(seq);
    let belongs = if names.contains(&target) {
        let seg_file = dir.open(&target)?;
        let mut actual_head = [0u8; SEG_HEADER];
        offset
            .checked_add(payload_len)
            .is_some_and(|end| seg_file.len().is_ok_and(|l| l >= end))
            && read_up_to(&*seg_file, 0, &mut actual_head)? == SEG_HEADER
            && (actual_head == seg_head || segment_noise(&actual_head))
    } else {
        false
    };
    if !belongs {
        report.findings.push(WalFinding::new(
            COPY_NAME,
            0,
            format!(
                "the copy `{COPY_NAME}` that an open made of the end of segment {seq} does not \
                 belong to the segment of that name: segment files were put back beside it"
            ),
        ));
    } else {
        report.findings.push(WalFinding::new(
            COPY_NAME,
            0,
            format!(
                "unsettled open copy `{COPY_NAME}` left for segment {seq} at offset {offset} \
                 ({payload_len} bytes)"
            ),
        ));
    }
    Ok(())
}

fn read_up_to(file: &dyn File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        let at = offset
            .checked_add(got as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        match file.read_at(at, &mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

fn first_nonzero(
    file: &dyn File,
    from: u64,
    until: u64,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<Option<u64>> {
    let mut at = from;
    while at < until {
        let want = (until - at).min(buf.len() as u64) as usize;
        let n = read_up_to(file, at, &mut buf[..want])?;
        *bytes_checked += n as u64;
        if let Some(pos) = buf[..n].iter().position(|&b| b != 0) {
            return Ok(Some(at + pos as u64));
        }
        if n < want {
            break;
        }
        at += n as u64;
    }
    Ok(None)
}
