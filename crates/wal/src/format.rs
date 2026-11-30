//! The bytes of a segment: headers, batches and how to read them back.

use std::io;

use zr_base::crc32c;
use zr_core::{Lsn, Records};
use zr_io::File;

pub(crate) const SEG_MAGIC: [u8; 8] = *b"ZRWAL\0\0\x01";
pub(crate) const SEG_HEADER: usize = 64;
pub(crate) const FRAME_MAGIC: [u8; 4] = *b"ZRB1";
pub(crate) const FRAME_HEADER: usize = 32;
/// How much is read at a time when scanning a segment.
const READ_AHEAD: usize = 256 * 1024;

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(x)
}

/// The file name of segment `seq`.
pub(crate) fn segment_name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// The sequence number in a segment file name, if it is one.
pub(crate) fn parse_segment_name(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".seg")?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// What a segment's header says.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct SegHeader {
    pub seq: u64,
    pub first: Lsn,
    pub size: u64,
}

impl SegHeader {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&SEG_MAGIC);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.first.0.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.resize(start + SEG_HEADER - 4, 0);
        let crc = crc32c(&out[start..]);
        out.extend_from_slice(&crc.to_le_bytes());
    }

    pub(crate) fn decode(b: &[u8]) -> Option<SegHeader> {
        if b.len() < SEG_HEADER || b[..8] != SEG_MAGIC {
            return None;
        }
        if crc32c(&b[..SEG_HEADER - 4]) != u32_at(b, SEG_HEADER - 4) {
            return None;
        }
        Some(SegHeader {
            seq: u64_at(b, 8),
            first: Lsn(u64_at(b, 16)),
            size: u64_at(b, 24),
        })
    }
}

/// The name of the file a close in order leaves (D201).
pub(crate) const CLOSED_NAME: &str = "closed";
const CLOSED_MAGIC: [u8; 8] = *b"ZRWALC\0\x01";
pub(crate) const CLOSED_LEN: usize = 44;

/// What a close in order found: where the log ended, and whether the
/// segment after the last was prepared (D201).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Closed {
    /// The last segment.
    pub seq: u64,
    /// Where the next batch would have gone in it.
    pub tail: u64,
    /// The last record.
    pub last: Lsn,
    /// The size of segment `seq + 1`, prepared and synced, or zero if it was
    /// not ready.
    pub spare: u64,
}

impl Closed {
    /// Whether segment `seq` was prepared and had nothing written to it
    /// when the log was closed: the one after the last, if it was ready,
    /// and the first of a log that was empty.
    pub(crate) fn left_unwritten(&self, seq: u64) -> bool {
        (self.spare != 0 && seq == self.seq + 1) || (self.last == Lsn::ZERO && seq == self.seq)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CLOSED_LEN);
        out.extend_from_slice(&CLOSED_MAGIC);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.tail.to_le_bytes());
        out.extend_from_slice(&self.last.0.to_le_bytes());
        out.extend_from_slice(&self.spare.to_le_bytes());
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    pub(crate) fn decode(b: &[u8]) -> Option<Closed> {
        if b.len() != CLOSED_LEN || b[..8] != CLOSED_MAGIC {
            return None;
        }
        if crc32c(&b[..CLOSED_LEN - 4]) != u32_at(b, CLOSED_LEN - 4) {
            return None;
        }
        Some(Closed {
            seq: u64_at(b, 8),
            tail: u64_at(b, 16),
            last: Lsn(u64_at(b, 24)),
            spare: u64_at(b, 32),
        })
    }
}

/// Appends one batch holding `records`, the first of which is at `first`.
pub(crate) fn encode_frame(out: &mut Vec<u8>, first: Lsn, records: &Records) {
    let start = out.len();
    out.resize(start + FRAME_HEADER, 0);
    for r in records.iter() {
        out.extend_from_slice(&(r.len() as u32).to_le_bytes());
        out.extend_from_slice(r);
    }
    let body_len = (out.len() - start - FRAME_HEADER) as u32;
    let body_crc = crc32c(&out[start + FRAME_HEADER..]);
    let h = &mut out[start..start + FRAME_HEADER];
    h[0..4].copy_from_slice(&FRAME_MAGIC);
    h[4..8].copy_from_slice(&(records.len() as u32).to_le_bytes());
    h[8..16].copy_from_slice(&first.0.to_le_bytes());
    h[16..20].copy_from_slice(&body_len.to_le_bytes());
    h[20..24].copy_from_slice(&body_crc.to_le_bytes());
    let crc = crc32c(&h[..28]);
    h[28..32].copy_from_slice(&crc.to_le_bytes());
}

/// The size of the batch that would hold `records`.
pub(crate) fn frame_len(records: &Records) -> usize {
    FRAME_HEADER + records.byte_len() + 4 * records.len()
}

/// A batch header that passed its own checks.
#[derive(Copy, Clone, Debug)]
pub(crate) struct FrameHeader {
    pub first: Lsn,
    pub count: u32,
    pub body_len: u32,
    pub body_crc: u32,
}

/// What the 32 bytes where a batch header would be turned out to hold.
pub(crate) enum Peek {
    /// All zero: the end of the data in this segment.
    End,
    /// Not a batch header.
    Bad(&'static str),
    Header(FrameHeader),
}

pub(crate) fn peek_frame(h: &[u8]) -> Peek {
    debug_assert_eq!(h.len(), FRAME_HEADER);
    if h.iter().all(|b| *b == 0) {
        return Peek::End;
    }
    if h[..4] != FRAME_MAGIC {
        return Peek::Bad("not a batch header");
    }
    if crc32c(&h[..28]) != u32_at(h, 28) {
        return Peek::Bad("batch header fails its checksum");
    }
    let header = FrameHeader {
        count: u32_at(h, 4),
        first: Lsn(u64_at(h, 8)),
        body_len: u32_at(h, 16),
        body_crc: u32_at(h, 20),
    };
    if header.count == 0 {
        return Peek::Bad("batch with no records");
    }
    Peek::Header(header)
}

/// Checks that `body` is exactly `count` framed records.
pub(crate) fn check_body(body: &[u8], count: u32) -> bool {
    let mut at = 0usize;
    for _ in 0..count {
        if body.len() - at < 4 {
            return false;
        }
        let len = u32_at(body, at) as usize;
        at += 4;
        if body.len() - at < len {
            return false;
        }
        at += len;
    }
    at == body.len()
}

/// Calls `visit` with each record of a body that passed [`check_body`].
pub(crate) fn records_of<E>(
    body: &[u8],
    first: Lsn,
    mut visit: impl FnMut(Lsn, &[u8]) -> Result<bool, E>,
) -> Result<(), E> {
    let mut at = 0usize;
    let mut lsn = first;
    while at < body.len() {
        let len = u32_at(body, at) as usize;
        at += 4;
        if !visit(lsn, &body[at..at + len])? {
            return Ok(());
        }
        at += len;
        lsn = lsn.next();
    }
    Ok(())
}

/// The unit in which a write can be torn: after a crash, each sector a
/// write touched holds the new bytes or the old ones, never a mixture.
pub(crate) const SECTOR: u64 = 512;

/// Whether a write cut short by a crash could have left what was found.
///
/// Segments are filled with zeros before use and the tail is wiped when a
/// log is opened, so the bytes an unfinished write did not reach are always
/// zero. That is what tells a torn last batch, which is cut off quietly,
/// from damage to a batch that had been acknowledged, which is reported.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Torn {
    /// No: this is damage.
    No,
    /// Yes, as long as each condition that is given holds: nothing but zeros
    /// from `zeros_from` to the end of the segment, and no batch that
    /// continues the log anywhere from `batch_from` on. At least one is
    /// given.
    Maybe {
        zeros_from: Option<u64>,
        batch_from: Option<u64>,
    },
}

/// The outcome of looking for a batch at an offset.
pub(crate) enum Scan {
    /// Nothing more in this segment.
    End,
    /// Something is there and it is not a valid batch.
    Bad { why: &'static str, torn: Torn },
    /// A valid batch. Its body is in the reader's buffer; see
    /// [`SegReader::body`].
    Frame {
        first: Lsn,
        count: u32,
        /// The offset just after the batch.
        end: u64,
    },
}

fn zero(b: &[u8]) -> bool {
    b.iter().all(|x| *x == 0)
}

/// Where the body length lies in a batch header.
const BODY_LEN: std::ops::Range<usize> = 16..20;

/// Classifies bytes at `offset` that are not a batch header and not zero.
fn torn_header(h: &[u8], offset: u64) -> Torn {
    // The header lies across a sector boundary and one of the two sectors
    // was not written. Nothing written after this batch can then exist,
    // since it was the last write. If the body length is in the sector that
    // was written, everything after the batch must be zero; if not, the end
    // of the batch is unknown, and no batch that continues the log may be
    // found further on. Damage to a header in the middle of the log fails
    // either test and is reported.
    let boundary = (offset / SECTOR + 1) * SECTOR;
    if boundary < offset + FRAME_HEADER as u64 {
        let split = (boundary - offset) as usize;
        let kept = if zero(&h[..split]) {
            Some(split..FRAME_HEADER)
        } else if zero(&h[split..]) {
            Some(0..split)
        } else {
            None
        };
        if let Some(kept) = kept {
            // The length is not covered by a checksum that passed, so the
            // search for a later batch is made in every case.
            let body_at = offset + FRAME_HEADER as u64;
            let len_kept = kept.start <= BODY_LEN.start && BODY_LEN.end <= kept.end;
            return Torn::Maybe {
                zeros_from: len_kept.then(|| body_at + u32_at(h, BODY_LEN.start) as u64),
                batch_from: Some(body_at),
            };
        }
    }
    // The write stopped inside the header, so nothing after it was written
    // either.
    if h[FRAME_HEADER - 1] == 0 {
        return Torn::Maybe {
            zeros_from: Some(offset + FRAME_HEADER as u64),
            batch_from: None,
        };
    }
    Torn::No
}

/// Whether a valid batch header for a batch at `next` or later lies
/// anywhere from `from` to `size`, at any byte offset.
pub(crate) fn batch_after(file: &dyn File, from: u64, size: u64, next: Lsn) -> io::Result<bool> {
    const CHUNK: usize = 1 << 20;
    let mut buf = vec![0u8; CHUNK + FRAME_HEADER];
    let mut at = from;
    while at + FRAME_HEADER as u64 <= size {
        let want = buf.len().min((size - at) as usize);
        let n = file.read_at(at, &mut buf[..want])?;
        if n < FRAME_HEADER {
            break;
        }
        let window = &buf[..n];
        for i in 0..=n - FRAME_HEADER {
            if window[i..i + 4] == FRAME_MAGIC
                && let Peek::Header(h) = peek_frame(&window[i..i + FRAME_HEADER])
                && h.first >= next
            {
                return Ok(true);
            }
        }
        // The windows overlap, so that no header is missed where two meet.
        at += (n - FRAME_HEADER + 1) as u64;
    }
    Ok(false)
}

/// Reads a segment through a buffer.
pub(crate) struct SegReader {
    file: Box<dyn File>,
    /// Kept at the largest length needed so far, so that a refill does not
    /// clear it again.
    buf: Vec<u8>,
    /// How many bytes of `buf` hold what the file had.
    valid: usize,
    /// The file offset of `buf[0]`.
    at: u64,
    /// Where in `buf` the body of the batch found last is.
    body: (usize, usize),
    /// How much the next refill reads ahead. It starts small, so that a
    /// follower woken for one batch at the tail reads little, and doubles
    /// up to [`READ_AHEAD`] while reading goes on.
    ahead: usize,
}

/// The read-ahead of a reader that has just started or been invalidated.
const READ_AHEAD_MIN: usize = 4 << 10;

impl SegReader {
    pub(crate) fn new(file: Box<dyn File>) -> SegReader {
        SegReader {
            file,
            buf: Vec::new(),
            valid: 0,
            at: 0,
            body: (0, 0),
            ahead: READ_AHEAD_MIN,
        }
    }

    /// Forgets what has been read, so the next read goes to the file.
    pub(crate) fn invalidate(&mut self) {
        self.valid = 0;
        self.body = (0, 0);
        self.ahead = READ_AHEAD_MIN;
    }

    /// Makes `len` bytes at `offset` available in the buffer and returns
    /// where they start in it. Fewer may be available at the end of the file;
    /// the returned count says how many.
    /// Nothing is read ahead past `limit`, the end of the segment.
    fn fill(&mut self, offset: u64, len: usize, limit: u64) -> io::Result<(usize, usize)> {
        let cached_end = self.at + self.valid as u64;
        if offset >= self.at && offset + len as u64 <= cached_end {
            return Ok(((offset - self.at) as usize, len));
        }
        let room = usize::try_from(limit.saturating_sub(offset)).unwrap_or(usize::MAX);
        let want = len.max(self.ahead.min(room));
        self.ahead = (self.ahead * 2).min(READ_AHEAD);
        if self.buf.len() < want {
            self.buf.resize(want, 0);
        }
        // Until the read returns, nothing in the buffer is valid.
        self.valid = 0;
        let n = self.file.read_at(offset, &mut self.buf[..want])?;
        self.valid = n;
        self.at = offset;
        Ok((0, len.min(n)))
    }

    /// Looks for a batch at `offset` in a segment of `size` bytes.
    pub(crate) fn scan(&mut self, offset: u64, size: u64) -> io::Result<Scan> {
        const DAMAGED: Torn = Torn::No;
        if offset + FRAME_HEADER as u64 > size {
            return Ok(Scan::End);
        }
        let (start, n) = self.fill(offset, FRAME_HEADER, size)?;
        if n < FRAME_HEADER {
            return Ok(Scan::Bad {
                why: "segment is shorter than its header says",
                torn: DAMAGED,
            });
        }
        let raw = &self.buf[start..start + FRAME_HEADER];
        let header = match peek_frame(raw) {
            Peek::End => return Ok(Scan::End),
            Peek::Bad(why) => {
                return Ok(Scan::Bad {
                    why,
                    torn: torn_header(raw, offset),
                });
            }
            Peek::Header(h) => h,
        };
        let body_at = offset + FRAME_HEADER as u64;
        let end = body_at + header.body_len as u64;
        if end > size {
            return Ok(Scan::Bad {
                why: "batch runs past the end of its segment",
                torn: DAMAGED,
            });
        }
        let (start, n) = self.fill(body_at, header.body_len as usize, size)?;
        if n < header.body_len as usize {
            return Ok(Scan::Bad {
                why: "segment is shorter than its header says",
                torn: DAMAGED,
            });
        }
        let body = &self.buf[start..start + n];
        if crc32c(body) != header.body_crc {
            return Ok(Scan::Bad {
                why: "batch body fails its checksum",
                torn: Torn::Maybe {
                    zeros_from: Some(end),
                    batch_from: None,
                },
            });
        }
        if !check_body(body, header.count) {
            return Ok(Scan::Bad {
                why: "batch body is not framed records",
                torn: DAMAGED,
            });
        }
        self.body = (start, n);
        Ok(Scan::Frame {
            first: header.first,
            count: header.count,
            end,
        })
    }

    /// The body of the batch the last successful [`SegReader::scan`] found.
    pub(crate) fn body(&self) -> &[u8] {
        &self.buf[self.body.0..self.body.0 + self.body.1]
    }

    /// The file being read.
    pub(crate) fn file(&self) -> &dyn File {
        &*self.file
    }

    /// Gives the file back.
    pub(crate) fn into_file(self) -> Box<dyn File> {
        self.file
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_names_round_trip() {
        assert_eq!(segment_name(7), "0000000007.seg");
        assert_eq!(parse_segment_name("0000000007.seg"), Some(7));
        assert_eq!(parse_segment_name("4294967296.seg"), Some(4_294_967_296));
        for bad in [
            "7.seg",
            "0000000007.tmp",
            "000000000a.seg",
            "00000000007.seg",
            ".seg",
            "+000000007.seg",
        ] {
            assert_eq!(parse_segment_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn segment_header_round_trips_and_rejects_damage() {
        let h = SegHeader {
            seq: 3,
            first: Lsn(1001),
            size: 1 << 26,
        };
        let mut bytes = Vec::new();
        h.encode(&mut bytes);
        assert_eq!(bytes.len(), SEG_HEADER);
        assert_eq!(SegHeader::decode(&bytes), Some(h));
        assert_eq!(SegHeader::decode(&bytes[..63]), None);
        assert_eq!(SegHeader::decode(&[0u8; 64]), None);
        for i in 0..SEG_HEADER {
            let mut damaged = bytes.clone();
            damaged[i] ^= 0x40;
            assert_eq!(SegHeader::decode(&damaged), None, "byte {i}");
        }
    }

    #[test]
    fn frame_header_rejects_damage() {
        let mut records = Records::new();
        records.push(b"alpha");
        records.push(b"");
        records.push(b"gamma!");
        let mut bytes = Vec::new();
        encode_frame(&mut bytes, Lsn(42), &records);
        assert_eq!(bytes.len(), frame_len(&records));
        let Peek::Header(h) = peek_frame(&bytes[..FRAME_HEADER]) else {
            panic!("valid header")
        };
        assert_eq!(
            (h.first, h.count, h.body_len as usize),
            (Lsn(42), 3, bytes.len() - FRAME_HEADER)
        );
        let body = &bytes[FRAME_HEADER..];
        assert_eq!(crc32c(body), h.body_crc);
        assert!(check_body(body, 3));
        assert!(!check_body(body, 2));
        assert!(!check_body(body, 4));
        assert!(!check_body(&body[..body.len() - 1], 3));
        let mut seen = Vec::new();
        records_of::<()>(body, h.first, |lsn, p| {
            seen.push((lsn, p.to_vec()));
            Ok(true)
        })
        .unwrap();
        assert_eq!(
            seen,
            vec![
                (Lsn(42), b"alpha".to_vec()),
                (Lsn(43), vec![]),
                (Lsn(44), b"gamma!".to_vec())
            ]
        );
        for i in 0..FRAME_HEADER {
            let mut damaged = bytes[..FRAME_HEADER].to_vec();
            damaged[i] ^= 1;
            assert!(matches!(peek_frame(&damaged), Peek::Bad(_)), "byte {i}");
        }
        assert!(matches!(peek_frame(&[0u8; FRAME_HEADER]), Peek::End));
    }
}
