//! Batches of format 2 on their own, outside any segment.
//!
//! The replicated cluster moves batches between replicas and checks each
//! one against the chain before it keeps it. A batch here is what a segment
//! of format 2 holds, without the padding a log may write after it for
//! direct writes: the 48-byte header described in the crate's
//! documentation, under its CRC-32C, then the body. Padding is not part of
//! the chain hash, so a batch keeps its hash with or without it, and a batch
//! on its own has none.
//!
//! A batch on its own stays of format 2 while a log's segments are written
//! in format 3: it is sealed with no log's secret, since it travels between
//! replicas, and nothing ever searches for one among other bytes, which is
//! what the secret of a log is for (DX11319).

use std::fmt;

use zr_base::batch_chain_hash;
use zr_core::{Lsn, Records};

use crate::format::{self, FRAME_HEADER, Format, LogSecret, Peek, Seal};

/// The seal of a batch on its own: that of format 2, which has no secret.
fn seal() -> Seal {
    Seal::new(Format::V2, LogSecret::PUBLIC)
}

/// The size of the header of a batch.
pub const BATCH_HEADER: usize = FRAME_HEADER;

/// Batch header flag bit 0: marks a standalone membership-change entry batch.
///
/// Only replica decoders accept this bit; single-node WAL logs interpret the
/// low 16 flag bits strictly under their own format rules (zero in formats 1 to
/// 3, in-flight `(c, k)` counts in format 5).
pub const BATCH_FLAG_GROUP: u32 = 1 << 0;

/// Batch header flag bit 1: marks a standalone incarnation-change entry batch.
///
/// Only replica decoders aware of [`BatchMark`] accept this bit; single-node
/// WAL logs never accept control marks, and bits 0 and 1 are never both set.
pub const BATCH_FLAG_INCARNATION: u32 = 1 << 1;

/// Compatibility alias for [`BATCH_FLAG_INCARNATION`].
pub const BATCH_FLAG_INCARNATION_RESERVED: u32 = BATCH_FLAG_INCARNATION;

/// Control-entry mark carried in the low 16 flag bits of a replica batch header.
///
/// Bits 0 ([`BATCH_FLAG_GROUP`]) and 1 ([`BATCH_FLAG_INCARNATION`]) are
/// mutually exclusive. Single-node WAL logs accept only [`BatchMark::Plain`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum BatchMark {
    /// Ordinary application batch (low flag bits `0`).
    #[default]
    Plain = 0,
    /// Standalone membership-change entry batch ([`BATCH_FLAG_GROUP`], bit 0).
    /// Its chain hash sets bit 31 of `count`.
    Group = 1,
    /// Standalone incarnation-change entry batch ([`BATCH_FLAG_INCARNATION`],
    /// bit 1). Its chain hash sets bit 30 of `count`.
    Incarnation = 2,
}

impl BatchMark {
    /// Returns the low-16 header flag word for this mark.
    #[inline]
    pub const fn flag_bits(self) -> u32 {
        match self {
            BatchMark::Plain => 0,
            BatchMark::Group => BATCH_FLAG_GROUP,
            BatchMark::Incarnation => BATCH_FLAG_INCARNATION,
        }
    }

    /// Decodes a wire mark byte (`0 = Plain`, `1 = Group`, `2 = Incarnation`).
    #[inline]
    pub const fn from_byte(b: u8) -> Option<BatchMark> {
        match b {
            0 => Some(BatchMark::Plain),
            1 => Some(BatchMark::Group),
            2 => Some(BatchMark::Incarnation),
            _ => None,
        }
    }

    /// Returns the canonical wire byte for this mark (`0`, `1`, or `2`).
    #[inline]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// Whether this mark identifies a control entry (`Group` or `Incarnation`).
    #[inline]
    pub const fn is_control(self) -> bool {
        !matches!(self, BatchMark::Plain)
    }

    /// Whether this mark is [`BatchMark::Group`].
    #[inline]
    pub const fn is_group(self) -> bool {
        matches!(self, BatchMark::Group)
    }

    /// Whether this mark is [`BatchMark::Incarnation`].
    #[inline]
    pub const fn is_incarnation(self) -> bool {
        matches!(self, BatchMark::Incarnation)
    }
}

/// Computes the chain hash of `header` for `mark`: setting bit 31 of `count`
/// for [`BatchMark::Group`], bit 30 of `count` for [`BatchMark::Incarnation`],
/// and leaving `count` unchanged for [`BatchMark::Plain`].
#[inline]
pub fn batch_header_hash_for(header: &BatchHeader, mark: BatchMark) -> u64 {
    match mark {
        BatchMark::Plain => header.hash(),
        BatchMark::Group => batch_chain_hash(
            header.parent,
            header.view,
            header.first.0,
            header.count | (1u32 << 31),
            header.body_crc,
        ),
        BatchMark::Incarnation => batch_chain_hash(
            header.parent,
            header.view,
            header.first.0,
            header.count | (1u32 << 30),
            header.body_crc,
        ),
    }
}

/// Computes the chain hash of `header`, setting bit 31 of `count` in the hash
/// input when `marked` is `true` so stripping [`BATCH_FLAG_GROUP`] breaks the
/// chain.
#[inline]
pub fn batch_header_hash(header: &BatchHeader, marked: bool) -> u64 {
    batch_header_hash_for(
        header,
        if marked {
            BatchMark::Group
        } else {
            BatchMark::Plain
        },
    )
}

/// What the header of a batch says.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BatchHeader {
    /// The position of the first record.
    pub first: Lsn,
    /// How many records the batch holds, at least one.
    pub count: u32,
    /// The view the batch was written in.
    pub view: u64,
    /// The chain hash of the batch before it, or 0 for the first batch.
    pub parent: u64,
    /// The length of the body in bytes.
    pub body_len: u32,
    /// The CRC-32C of the body.
    pub body_crc: u32,
}

impl BatchHeader {
    /// The position of the last record.
    pub fn last(&self) -> Lsn {
        Lsn(self.first.0 + u64::from(self.count) - 1)
    }

    /// The chain hash of the batch: [`zr_base::batch_chain_hash`] of its
    /// parent, view, first position, count and body checksum.
    pub fn hash(&self) -> u64 {
        batch_chain_hash(
            self.parent,
            self.view,
            self.first.0,
            self.count,
            self.body_crc,
        )
    }

    /// The size of the whole batch, header and body, in bytes.
    pub fn len(&self) -> usize {
        BATCH_HEADER + self.body_len as usize
    }

    /// Never true: a batch has a header. Here for the lint that wants it
    /// beside [`BatchHeader::len`].
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// Why bytes are not a batch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BatchError(pub &'static str);

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BatchError {}

/// Appends one batch holding `records`, the first of which is at `first`,
/// written in `view` after the batch whose chain hash is `parent`. Returns
/// the chain hash of the new batch. The batch has no padding.
pub fn encode_batch(
    out: &mut Vec<u8>,
    first: Lsn,
    view: u64,
    parent: u64,
    records: &Records,
) -> u64 {
    format::encode_frame(out, seal(), first, view, parent, records, 0)
}

/// The size of the batch that would hold `records`.
pub fn batch_len(records: &Records) -> usize {
    format::frame_len(records)
}

/// Encodes `header` in the standalone batch header format, with no padding.
pub fn encode_batch_header(header: &BatchHeader) -> [u8; BATCH_HEADER] {
    encode_marked_batch_header(header, false)
}

/// Encodes `header` in the standalone batch header format, with no padding,
/// carrying `mark` in the low 16 flag bits.
pub fn encode_batch_header_with_mark(header: &BatchHeader, mark: BatchMark) -> [u8; BATCH_HEADER] {
    let raw = format::FrameHeader {
        first: header.first,
        count: header.count,
        view: header.view,
        parent: header.parent,
        body_len: header.body_len,
        body_crc: header.body_crc,
        pad: 0,
        mark,
        in_flight: 0,
        max_in_flight: 0,
    };
    format::encode_frame_header(seal(), &raw)
}

/// Encodes `header` in the standalone batch header format, with no padding,
/// setting [`BATCH_FLAG_GROUP`] when `marked` is `true`.
pub fn encode_marked_batch_header(header: &BatchHeader, marked: bool) -> [u8; BATCH_HEADER] {
    encode_batch_header_with_mark(
        header,
        if marked {
            BatchMark::Group
        } else {
            BatchMark::Plain
        },
    )
}

/// Appends one standalone marked group-entry batch carrying `record` at `first`
/// with [`BATCH_FLAG_GROUP`] set and returns its marked chain hash (computed
/// with bit 31 of `count` set).
pub fn encode_marked_batch(
    out: &mut Vec<u8>,
    first: Lsn,
    view: u64,
    parent: u64,
    record: &[u8],
) -> u64 {
    encode_single_control_batch(out, first, view, parent, record, BatchMark::Group)
}

/// Appends one standalone incarnation-entry batch carrying `record` at `first`
/// with [`BATCH_FLAG_INCARNATION`] set and returns its marked chain hash
/// (computed with bit 30 of `count` set).
pub fn encode_incarnation_batch(
    out: &mut Vec<u8>,
    first: Lsn,
    view: u64,
    parent: u64,
    record: &[u8],
) -> u64 {
    encode_single_control_batch(out, first, view, parent, record, BatchMark::Incarnation)
}

fn encode_single_control_batch(
    out: &mut Vec<u8>,
    first: Lsn,
    view: u64,
    parent: u64,
    record: &[u8],
    mark: BatchMark,
) -> u64 {
    assert!(
        record.len() <= u32::MAX as usize - 4,
        "control batch record length overflows u32 frame body"
    );
    let body_len = (4 + record.len()) as u32;
    let start = out.len();
    out.resize(start + BATCH_HEADER, 0);
    out.extend_from_slice(&(record.len() as u32).to_le_bytes());
    out.extend_from_slice(record);
    let body_crc = zr_base::crc32c(&out[start + BATCH_HEADER..]);
    let header = BatchHeader {
        first,
        count: 1,
        view,
        parent,
        body_len,
        body_crc,
    };
    let encoded = encode_batch_header_with_mark(&header, mark);
    out[start..start + BATCH_HEADER].copy_from_slice(&encoded);
    batch_header_hash_for(&header, mark)
}

/// Reads the header at the start of `bytes`: its magic, its checksum and
/// the rules of the format. The body is not looked at.
pub fn decode_batch_header(bytes: &[u8]) -> Result<BatchHeader, BatchError> {
    if bytes.len() < BATCH_HEADER {
        return Err(BatchError("shorter than a batch header"));
    }
    let h = match format::peek_frame(&bytes[..BATCH_HEADER], seal()) {
        Peek::Header(h) => h,
        Peek::End => return Err(BatchError("zeros where a batch header would be")),
        Peek::Bad(why) | Peek::Wrong(why) => return Err(BatchError(why)),
    };
    if h.first.0 == 0 {
        return Err(BatchError("batch at position 0"));
    }
    // A header that names padding belongs to a segment: on its own, the
    // bytes after the body would not be there, and a log that wrote this
    // header as it is would look for them.
    if h.pad != 0 {
        return Err(BatchError("a batch on its own names padding"));
    }
    if h.first.0.checked_add(u64::from(h.count)).is_none() {
        return Err(BatchError("batch runs past the last position"));
    }
    Ok(BatchHeader {
        first: h.first,
        count: h.count,
        view: h.view,
        parent: h.parent,
        body_len: h.body_len,
        body_crc: h.body_crc,
    })
}

/// Checks a whole batch: its header, and that the body after it is exactly
/// as long as the header says, passes its checksum and holds the number of
/// records the header says. Returns the header.
pub fn check_batch(bytes: &[u8]) -> Result<BatchHeader, BatchError> {
    let h = decode_batch_header(bytes)?;
    if bytes.len() != h.len() {
        return Err(BatchError("batch is not as long as its header says"));
    }
    let body = &bytes[BATCH_HEADER..];
    if zr_base::crc32c(body) != h.body_crc {
        return Err(BatchError("batch body fails its checksum"));
    }
    if !format::check_body(body, h.count) {
        return Err(BatchError("batch body does not hold its records"));
    }
    Ok(h)
}

/// Reads the header of a standalone replica batch, returning `(header, mark)`
/// accepting [`BATCH_FLAG_GROUP`] (bit 0) or [`BATCH_FLAG_INCARNATION`] (bit 1)
/// exclusively on single-record batches. Combining bits 0 and 1 or setting
/// bits 2..=15 is refused.
pub fn decode_replica_batch_header_mark(
    bytes: &[u8],
) -> Result<(BatchHeader, BatchMark), BatchError> {
    if bytes.len() < BATCH_HEADER {
        return Err(BatchError("shorter than a batch header"));
    }
    let h = match format::peek_frame_replica(&bytes[..BATCH_HEADER], seal()) {
        Peek::Header(h) => h,
        Peek::End => return Err(BatchError("zeros where a batch header would be")),
        Peek::Bad(why) | Peek::Wrong(why) => return Err(BatchError(why)),
    };
    if h.first.0 == 0 {
        return Err(BatchError("batch at position 0"));
    }
    if h.pad != 0 {
        return Err(BatchError("a batch on its own names padding"));
    }
    if h.first.0.checked_add(u64::from(h.count)).is_none() {
        return Err(BatchError("batch runs past the last position"));
    }
    Ok((
        BatchHeader {
            first: h.first,
            count: h.count,
            view: h.view,
            parent: h.parent,
            body_len: h.body_len,
            body_crc: h.body_crc,
        },
        h.mark,
    ))
}

/// Checks a whole standalone replica batch: header (allowing
/// [`BATCH_FLAG_GROUP`] or [`BATCH_FLAG_INCARNATION`] with `count == 1`),
/// exact length, body CRC-32C, and record framing. For unmarked batches
/// (`flags & 0xffff == 0`), delegates directly to [`check_batch`] with a
/// single header checksum pass.
pub fn check_replica_batch_mark(bytes: &[u8]) -> Result<(BatchHeader, BatchMark), BatchError> {
    if bytes.len() < BATCH_HEADER {
        return Err(BatchError("shorter than a batch header"));
    }
    let flags = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
    if (flags & 0xffff) == 0 {
        return check_batch(bytes).map(|h| (h, BatchMark::Plain));
    }
    let (h, mark) = decode_replica_batch_header_mark(bytes)?;
    if bytes.len() != h.len() {
        return Err(BatchError("batch is not as long as its header says"));
    }
    let body = &bytes[BATCH_HEADER..];
    if zr_base::crc32c(body) != h.body_crc {
        return Err(BatchError("batch body fails its checksum"));
    }
    if !format::check_body(body, h.count) {
        return Err(BatchError("batch body does not hold its records"));
    }
    Ok((h, mark))
}

/// Reads the header of a standalone replica batch, returning `(header, marked)`
/// where `marked` is `true` when [`BATCH_FLAG_GROUP`] is set. Callers that
/// handle [`BATCH_FLAG_INCARNATION`] use [`decode_replica_batch_header_mark`];
/// this boolean helper rejects bit 1 so callers cannot hash without bit 30.
pub fn decode_replica_batch_header(bytes: &[u8]) -> Result<(BatchHeader, bool), BatchError> {
    let (h, mark) = decode_replica_batch_header_mark(bytes)?;
    match mark {
        BatchMark::Plain => Ok((h, false)),
        BatchMark::Group => Ok((h, true)),
        BatchMark::Incarnation => Err(BatchError(
            "batch header has flags this version does not know",
        )),
    }
}

/// Checks a whole standalone replica batch for plain or group-marked entries.
/// Callers that handle [`BATCH_FLAG_INCARNATION`] use [`check_replica_batch_mark`].
pub fn check_replica_batch(bytes: &[u8]) -> Result<(BatchHeader, bool), BatchError> {
    let (h, mark) = check_replica_batch_mark(bytes)?;
    match mark {
        BatchMark::Plain => Ok((h, false)),
        BatchMark::Group => Ok((h, true)),
        BatchMark::Incarnation => Err(BatchError(
            "batch header has flags this version does not know",
        )),
    }
}

/// The records of a batch that passed [`check_batch`], in order.
pub fn batch_records(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut body = bytes.get(BATCH_HEADER..).unwrap_or(&[]);
    std::iter::from_fn(move || {
        if body.len() < 4 {
            return None;
        }
        let len = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let record = body.get(4..4 + len)?;
        body = &body[4 + len..];
        Some(record)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(payloads: &[&[u8]]) -> Records {
        let mut r = Records::new();
        for p in payloads {
            r.push(p);
        }
        r
    }

    #[test]
    fn a_batch_reads_back_as_it_was_written() {
        let r = records(&[b"one", b"", b"three"]);
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(7), 3, 0xabc, &r);
        assert_eq!(out.len(), batch_len(&r));
        let h = check_batch(&out).unwrap();
        assert_eq!(h.first, Lsn(7));
        assert_eq!(h.count, 3);
        assert_eq!(h.last(), Lsn(9));
        assert_eq!(h.view, 3);
        assert_eq!(h.parent, 0xabc);
        assert_eq!(h.hash(), hash);
        assert_eq!(h.len(), out.len());
        assert_eq!(decode_batch_header(&out).unwrap(), h);
        let read: Vec<&[u8]> = batch_records(&out).collect();
        assert_eq!(read, [b"one".as_slice(), b"", b"three"]);
    }

    #[test]
    fn every_damaged_byte_and_every_cut_is_caught() {
        let r = records(&[b"payload", b"more"]);
        let mut out = Vec::new();
        encode_batch(&mut out, Lsn(1), 0, 0, &r);
        for at in 0..out.len() {
            let mut bad = out.clone();
            bad[at] ^= 0x10;
            assert!(check_batch(&bad).is_err(), "byte {at}");
        }
        for cut in 0..out.len() {
            assert!(check_batch(&out[..cut]).is_err(), "cut at {cut}");
        }
        let mut long = out.clone();
        long.push(0);
        assert!(check_batch(&long).is_err());
        assert!(check_batch(&[0; BATCH_HEADER]).is_err());
    }

    #[test]
    fn a_batch_as_a_padded_segment_holds_it_is_refused_on_its_own() {
        let r = records(&[b"payload", b"more"]);
        let mut plain = Vec::new();
        let hash = encode_batch(&mut plain, Lsn(1), 0, 0, &r);
        let mut padded = Vec::new();
        assert_eq!(
            format::encode_frame(&mut padded, seal(), Lsn(1), 0, 0, &r, 16),
            hash
        );
        assert_eq!(padded.len(), plain.len() + 16);
        // With its padding, without it, and with only the header changed.
        assert!(decode_batch_header(&padded).is_err());
        assert!(check_batch(&padded).is_err());
        assert!(check_batch(&padded[..plain.len()]).is_err());
    }

    #[test]
    fn marked_batch_round_trips_replica_decoders_and_is_refused_by_single_node() {
        let mut marked = Vec::new();
        let mhash = encode_marked_batch(&mut marked, Lsn(3), 2, 0x1234, b"group-record");
        assert!(decode_batch_header(&marked).is_err());
        assert!(check_batch(&marked).is_err());
        let (h, is_marked) = check_replica_batch(&marked).expect("replica decoder accepts bit 0");
        assert!(is_marked);
        assert_eq!(h.first, Lsn(3));
        assert_eq!(h.count, 1);
        assert_eq!(batch_header_hash(&h, true), mhash);
        assert_ne!(mhash, h.hash());

        // Reserved bit 1 and higher flag bits remain refused everywhere.
        for bit in [BATCH_FLAG_INCARNATION_RESERVED, 1 << 2, 1 << 15] {
            let mut bad = marked.clone();
            bad[40..44].copy_from_slice(&bit.to_le_bytes());
            let crc = zr_base::crc32c(&bad[..44]);
            bad[44..48].copy_from_slice(&crc.to_le_bytes());
            assert!(decode_replica_batch_header(&bad).is_err());
            assert!(check_replica_batch(&bad).is_err());
        }

        // Marked batch with count != 1 is refused.
        let mut two = Vec::new();
        encode_batch(&mut two, Lsn(3), 2, 0x1234, &records(&[b"a", b"b"]));
        two[40..44].copy_from_slice(&BATCH_FLAG_GROUP.to_le_bytes());
        let crc = zr_base::crc32c(&two[..44]);
        two[44..48].copy_from_slice(&crc.to_le_bytes());
        assert!(decode_replica_batch_header(&two).is_err());
        assert!(check_replica_batch(&two).is_err());

        // Replica segment frame round-trip preserves bit 0 byte-for-byte.
        let layout = format::Layout::new(4096, LogSecret::new(0xdead_beef)).expect("valid layout");
        let mut seg_frame = Vec::new();
        let (sh, sm) = format::encode_replica_frame_marked(&mut seg_frame, layout, &marked)
            .expect("segment frame accepts marked batch");
        assert_eq!((sh, sm), (h, true));
        assert_eq!(
            format::check_replica_frame_marked(&seg_frame, layout),
            Some((h, true))
        );
        assert_eq!(
            format::replica_frame_batch(&seg_frame, layout),
            Some(marked)
        );
    }

    #[test]
    fn incarnation_batch_round_trips_with_bit_30_hash_and_rejects_mixed_flags() {
        let mut inc = Vec::new();
        let ihash = encode_incarnation_batch(&mut inc, Lsn(4), 3, 0x5678, b"incarnation-rec");
        // Single-node and boolean-only replica decoders refuse bit 1.
        assert!(decode_batch_header(&inc).is_err());
        assert!(check_batch(&inc).is_err());
        assert!(decode_replica_batch_header(&inc).is_err());
        assert!(check_replica_batch(&inc).is_err());

        let (h, mark) = check_replica_batch_mark(&inc).expect("mark decoder accepts bit 1");
        assert_eq!(mark, BatchMark::Incarnation);
        assert_eq!(h.first, Lsn(4));
        assert_eq!(h.count, 1);
        assert_eq!(batch_header_hash_for(&h, BatchMark::Incarnation), ihash);
        assert_ne!(ihash, h.hash());
        assert_ne!(ihash, batch_header_hash_for(&h, BatchMark::Group));

        // Combining bit 0 and bit 1, or setting bits 2..=15, is refused everywhere.
        for bits in [BATCH_FLAG_GROUP | BATCH_FLAG_INCARNATION, 1 << 2, 1 << 15] {
            let mut bad = inc.clone();
            bad[40..44].copy_from_slice(&bits.to_le_bytes());
            let crc = zr_base::crc32c(&bad[..44]);
            bad[44..48].copy_from_slice(&crc.to_le_bytes());
            assert!(decode_replica_batch_header_mark(&bad).is_err());
            assert!(check_replica_batch_mark(&bad).is_err());
        }

        // Incarnation batch with count != 1 is refused.
        let mut two = Vec::new();
        encode_batch(&mut two, Lsn(4), 3, 0x5678, &records(&[b"a", b"b"]));
        two[40..44].copy_from_slice(&BATCH_FLAG_INCARNATION.to_le_bytes());
        let crc = zr_base::crc32c(&two[..44]);
        two[44..48].copy_from_slice(&crc.to_le_bytes());
        assert!(decode_replica_batch_header_mark(&two).is_err());
        assert!(check_replica_batch_mark(&two).is_err());

        // Replica segment frame round-trip preserves bit 1 byte-for-byte.
        let layout = format::Layout::new(4096, LogSecret::new(0xfeed_face)).expect("valid layout");
        let mut seg_frame = Vec::new();
        let (sh, sm) = format::encode_replica_frame_with_mark(&mut seg_frame, layout, &inc)
            .expect("segment frame accepts incarnation batch");
        assert_eq!((sh, sm), (h, BatchMark::Incarnation));
        assert_eq!(
            format::check_replica_frame_with_mark(&seg_frame, layout),
            Some((h, BatchMark::Incarnation))
        );
        assert_eq!(format::replica_frame_batch(&seg_frame, layout), Some(inc));
    }
}
