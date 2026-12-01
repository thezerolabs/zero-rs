//! The decoders of the segment format, opened to the fuzz targets by the
//! `fuzzing` feature, which nothing else turns on (D469).
//!
//! Each function takes the bytes the log reads from disk and gives back
//! what the log makes of them, in plain types, so that the format itself
//! stays private. None of this is part of the crate's API.

use zr_core::{Lsn, Records};

use crate::format::{self, Format, Peek, SegHeader, Torn};

/// The size of a segment header.
pub const SEGMENT_HEADER: usize = format::SEG_HEADER;

/// The largest segment the log makes, which no offset in a segment reaches.
pub const MAX_SEGMENT: u64 = crate::wal::MAX_SEGMENT;

fn format_of(v2: bool) -> Format {
    if v2 { Format::V2 } else { Format::V1 }
}

/// The size of a batch header: 48 bytes in format 2, 32 in format 1.
pub fn frame_header_len(v2: bool) -> usize {
    format_of(v2).frame_header()
}

/// What a segment header says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    /// Whether the segment is of format 2.
    pub v2: bool,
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
}

/// What the log makes of `b` as a segment header, and that header's bytes
/// as the log would write them.
pub fn segment_header(b: &[u8]) -> Option<(SegmentHeader, Vec<u8>)> {
    let h = SegHeader::decode(b)?;
    let mut encoded = Vec::with_capacity(SEGMENT_HEADER);
    h.encode(&mut encoded);
    let header = SegmentHeader {
        v2: h.format == Format::V2,
        seq: h.seq,
        first: h.first.0,
        size: h.size,
        cluster_id: h.cluster_id,
        prev_chain_hash: h.prev_chain_hash,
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

/// What the log makes of `h`, which must be as long as a batch header of
/// the format, as the header of a batch.
pub fn peek_frame(h: &[u8], v2: bool) -> FramePeek {
    assert_eq!(h.len(), frame_header_len(v2), "a batch header's length");
    match format::peek_frame(h, format_of(v2)) {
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
pub fn torn_header(h: &[u8], offset: u64, v2: bool) -> Option<(Option<u64>, Option<u64>)> {
    assert_eq!(h.len(), frame_header_len(v2), "a batch header's length");
    assert!(offset < MAX_SEGMENT, "an offset in a segment");
    match format::torn_header(h, offset, format_of(v2)) {
        Torn::No => None,
        Torn::Maybe {
            zeros_from,
            batch_from,
        } => Some((zeros_from, batch_from)),
    }
}

/// A batch of format 2 holding `records`, the first at `first`, written in
/// `view` after the batch whose chain hash is `parent`, with `pad` zero
/// bytes after its body, as the log writes it; and its own chain hash.
pub fn encode_frame(
    first: u64,
    view: u64,
    parent: u64,
    records: &[&[u8]],
    pad: u16,
) -> (Vec<u8>, u64) {
    let mut batch = Records::new();
    for record in records {
        batch.push(record);
    }
    let mut out = Vec::new();
    let hash = format::encode_frame(&mut out, Lsn(first), view, parent, &batch, usize::from(pad));
    (out, hash)
}
