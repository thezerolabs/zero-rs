//! The decoders of the segment format, opened to the fuzz targets by the
//! `fuzzing` feature, which nothing else turns on (D469).
//!
//! Each function takes the bytes the log reads from disk and gives back
//! what the log makes of them, in plain types, so that the format itself
//! stays private. None of this is part of the crate's API.

use zr_core::{Lsn, Records};

use crate::format::{self, Format, LogSecret, Peek, Seal, SegHeader, SegKind, Torn};

/// The size of a segment header.
pub const SEGMENT_HEADER: usize = format::SEG_HEADER;

/// The largest segment the log makes, which no offset in a segment reaches.
pub const MAX_SEGMENT: u64 = crate::wal::MAX_SEGMENT;

/// The number of the format a log writes.
pub const WRITTEN: u8 = 5;

/// The format that goes by `number`: 1, 2, 3 or 5.
fn format_of(number: u8) -> Format {
    Format::ALL
        .into_iter()
        .find(|f| f.number() == number)
        .expect("a format the log knows: 1, 2, 3 or 5")
}

/// The size of a batch header: 48 bytes in formats 2, 3 and 5, 32 in format 1.
pub fn frame_header_len(format: u8) -> usize {
    format_of(format).frame_header()
}

/// What a segment header says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    /// The number of the segment's format.
    pub format: u8,
    /// Its sequence number.
    pub seq: u64,
    /// The position of its first record.
    pub first: u64,
    /// Its size in bytes.
    pub size: u64,
    /// The cluster the log belongs to.
    pub cluster_id: u64,
    /// The chain hash its first batch continues.
    pub prev_chain_hash: u64,
    /// The log's secret, as the bits it is made of: 0 before format 3.
    pub secret: u64,
    /// The segment kind byte at offset 56 in format 5: 0 for zero-filled,
    /// 1 for reused, always 0 before format 5.
    pub kind: u8,
}

/// What the log makes of `b` as a segment header, and that header's bytes
/// as the log would write them.
pub fn segment_header(b: &[u8]) -> Option<(SegmentHeader, Vec<u8>)> {
    let h = SegHeader::decode(b)?;
    let mut encoded = Vec::with_capacity(SEGMENT_HEADER);
    h.encode(&mut encoded);
    let header = SegmentHeader {
        format: h.format.number(),
        seq: h.seq,
        first: h.first.0,
        size: h.size,
        cluster_id: h.cluster_id,
        prev_chain_hash: h.prev_chain_hash,
        secret: h.secret.bits(),
        kind: h.kind.byte(),
    };
    Some((header, encoded))
}

/// What the bytes where a batch header would be turned out to hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FramePeek {
    /// All zero: the end of the data in a segment.
    End,
    /// Not a batch header.
    Bad(&'static str),
    /// A batch header whose checksum passes and that breaks a rule.
    Wrong(&'static str),
    /// A batch header.
    Header {
        /// The position of its first record.
        first: u64,
        /// Its number of records.
        count: u32,
        /// The view it was written in.
        view: u64,
        /// The chain hash of the batch before it.
        parent: u64,
        /// The length of its body.
        body_len: u32,
        /// The CRC-32C of its body.
        body_crc: u32,
        /// The zero bytes that follow its body: 0 in format 1.
        pad: u32,
    },
}

/// The non-zero per-segment batch magic at bytes 44..48 of a format-5 kind-1
/// (reused) batch header.
pub fn batch_magic(secret: u64, seq: u64) -> [u8; 4] {
    format::batch_magic(LogSecret::new(secret), seq)
}

/// What the log makes of `h`, which must be as long as a batch header of
/// the format, as the header of a batch of a log whose secret is `secret`.
/// For format 5 kind 1 (reused), pass `kind = 1` and the segment `seq`.
pub fn peek_frame(h: &[u8], format: u8, kind: u8, secret: u64, seq: u64) -> FramePeek {
    assert_eq!(h.len(), frame_header_len(format), "a batch header's length");
    let seg_kind = SegKind::from_byte(kind).expect("a segment kind the log knows: 0 or 1");
    let seal = Seal::of_segment(format_of(format), seg_kind, LogSecret::new(secret), seq);
    match format::peek_frame(h, seal) {
        Peek::End => FramePeek::End,
        Peek::Bad(why) => FramePeek::Bad(why),
        Peek::Wrong(why) => FramePeek::Wrong(why),
        Peek::Header(h) => FramePeek::Header {
            first: h.first.0,
            count: h.count,
            view: h.view,
            parent: h.parent,
            body_len: h.body_len,
            body_crc: h.body_crc,
            pad: h.pad,
        },
    }
}

/// Whether `body` is exactly `count` framed records.
pub fn check_body(body: &[u8], count: u32) -> bool {
    format::check_body(body, count)
}

/// The records of a body that passed [`check_body`], each with its
/// position, the first at `first`.
pub fn records(body: &[u8], first: u64) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let done: Result<(), ()> = format::records_of(body, Lsn(first), |lsn, record| {
        out.push((lsn.0, record.to_vec()));
        Ok(true)
    });
    done.expect("the visitor never fails");
    out
}

/// Whether a write cut short by a crash could have left `h`, which must be
/// as long as a batch header of the format and is neither zero nor a batch
/// header, where a batch header would be at `offset`, below
/// [`MAX_SEGMENT`]. `None` if not; if so, the conditions under which it
/// could: nothing but zeros from the first offset to the end of the
/// segment, and no batch that continues the log from the second on.
#[allow(
    clippy::type_complexity,
    reason = "the two conditions are those of the log's own type"
)]
pub fn torn_header(h: &[u8], offset: u64, format: u8) -> Option<(Option<u64>, Option<u64>)> {
    assert_eq!(h.len(), frame_header_len(format), "a batch header's length");
    assert!(offset < MAX_SEGMENT, "an offset in a segment");
    match format::torn_header(h, offset, format_of(format)) {
        Torn::No => None,
        Torn::Maybe {
            zeros_from,
            batch_from,
            ..
        } => Some((zeros_from, batch_from)),
    }
}

/// A batch of `format`, 2, 3 or 5, holding `records`, the first at `first`,
/// written in `view` after the batch whose chain hash is `parent`, with
/// `pad` zero bytes after its body, as a log whose secret is `secret` writes
/// it (with `kind` and segment `seq` for format 5); and its own chain hash.
#[allow(clippy::too_many_arguments)]
pub fn encode_frame(
    format: u8,
    kind: u8,
    secret: u64,
    seq: u64,
    first: u64,
    view: u64,
    parent: u64,
    records: &[&[u8]],
    pad: u16,
) -> (Vec<u8>, u64) {
    assert!(format >= 2, "a format whose batches the log writes");
    let seg_kind = SegKind::from_byte(kind).expect("a segment kind the log knows: 0 or 1");
    let seal = Seal::of_segment(format_of(format), seg_kind, LogSecret::new(secret), seq);
    let mut batch = Records::new();
    for record in records {
        batch.push(record);
    }
    let mut out = Vec::new();
    let hash = format::encode_frame(
        &mut out,
        seal,
        Lsn(first),
        view,
        parent,
        &batch,
        usize::from(pad),
    );
    (out, hash)
}
