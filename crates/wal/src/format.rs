//! The bytes of a segment: headers, batches and how to read them back.
//!
//! Segments are written in format 3, whose batches carry the view they were
//! written in and the chain hash of the batch before them, and whose batch
//! headers are sealed with the log's secret, so that no bytes a client had
//! written are taken for one (DX11310). Segments of format 2, whose batch
//! headers carry a plain checksum instead, and of format 1, which zero-rs
//! 0.2 wrote and whose batches carry no chain either, are still read, each
//! by the rules of its format (D293, DX11316).
//!
//! Everything that tells one format from another is here: [`Format`] and
//! what it answers, [`Seal`], and the encoders and decoders below, which ask
//! them. The rest of the crate names a format only to compare it with
//! another or to ask it something (DX11311).

use std::fmt;
use std::io;

use zr_base::chain::siphash24;
use zr_base::{batch_chain_hash, crc32c};
use zr_core::{Lsn, Records};
use zr_io::File;

pub(crate) const SEG_HEADER: usize = 64;
/// The size of a batch header in the format that is written, and in format
/// 2.
pub(crate) const FRAME_HEADER: usize = 48;
/// How much is read at a time when scanning a segment.
const READ_AHEAD: usize = 256 * 1024;
/// Where in the flags of a batch header of formats 2 and 3 the length of its
/// padding starts: the high 16 bits are the number of zero bytes that follow
/// the body, and the low 16 bits are not defined (D401).
const PAD_SHIFT: u32 = 16;
/// The most padding a batch can carry.
pub(crate) const MAX_PAD: u64 = u16::MAX as u64;

/// The format of a segment, told by the magic of its header. The order is
/// the order they came in: the segments of a log never go back to an
/// earlier one.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Format {
    /// What zero-rs 0.2 wrote: 32-byte batch headers and no chain. Read,
    /// never written.
    V1,
    /// 48-byte batch headers that carry a view and the chain hash of the
    /// batch before, under a CRC-32C. Read; a log on its own no longer
    /// writes it. The batches a replica keeps one to a file are of this
    /// format still ([`crate::batch`]).
    V2,
    /// Format 2 with the log's secret in the segment header, and batch
    /// headers sealed with it in place of their CRC-32C (DX11310).
    V3,
}

impl Format {
    /// The format a log writes.
    pub(crate) const WRITTEN: Format = Format::V3;

    /// Every format, oldest first.
    pub(crate) const ALL: [Format; 3] = [Format::V1, Format::V2, Format::V3];

    /// The number the format goes by.
    pub(crate) fn number(self) -> u8 {
        match self {
            Format::V1 => 1,
            Format::V2 => 2,
            Format::V3 => 3,
        }
    }

    fn segment_magic(self) -> [u8; 8] {
        match self {
            Format::V1 => *b"ZRWAL\0\0\x01",
            Format::V2 => *b"ZRWAL\0\0\x02",
            Format::V3 => *b"ZRWAL\0\0\x03",
        }
    }

    fn frame_magic(self) -> [u8; 4] {
        match self {
            Format::V1 => *b"ZRB1",
            Format::V2 => *b"ZRB2",
            Format::V3 => *b"ZRB3",
        }
    }

    /// The size of a batch header.
    pub(crate) fn frame_header(self) -> usize {
        match self {
            Format::V1 => 32,
            Format::V2 | Format::V3 => FRAME_HEADER,
        }
    }

    /// Where the body length lies in a batch header.
    fn body_len(self) -> std::ops::Range<usize> {
        match self {
            Format::V1 => 16..20,
            Format::V2 | Format::V3 => 32..36,
        }
    }

    /// Whether its batches carry a view and the chain hash of the batch
    /// before, and its segment headers a cluster and an anchor of the chain.
    pub(crate) fn chained(self) -> bool {
        self >= Format::V2
    }

    /// Whether its segment headers carry the log's secret and its batch
    /// headers are sealed with it.
    pub(crate) fn keyed(self) -> bool {
        self >= Format::V3
    }

    /// Where the bytes of a segment header that the format gives no meaning
    /// start; they end where the header's checksum starts. Formats 2 and 3
    /// refuse a header in which one of them is not zero.
    fn free_from(self) -> usize {
        match self {
            Format::V1 => 32,
            Format::V2 => 48,
            Format::V3 => 56,
        }
    }
}

/// The secret of a log: 64 bits that whoever creates the log draws at
/// random and hands to [`Wal::open_with_secret`](crate::Wal::open_with_secret).
///
/// The log keeps it in the header of each of its segments and seals every
/// batch header with it. Bytes that a client had written into a record can
/// then not pass for a batch header of the log, whatever the client knows of
/// the format and of the log's positions, unless the client knows the secret
/// too (DX11310). So it is to be kept from clients: the log never returns it,
/// and it is in no error, statistic or `Debug` output of this crate. Whoever
/// can read the log's files can read it; it protects against what clients
/// write, not against who holds the disk.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct LogSecret(u64);

impl LogSecret {
    /// The secret of a log created without one, by [`Wal::open`](crate::Wal::open):
    /// the same for every such log, and so no secret. A client that can
    /// write a record's bytes freely can then still write what passes for a
    /// batch header (DX11313).
    pub const PUBLIC: LogSecret = LogSecret(0);

    /// The secret that is the 64 bits given, which the caller drew at
    /// random: the log draws nothing itself.
    pub const fn new(bits: u64) -> LogSecret {
        LogSecret(bits)
    }

    /// The bits it is made of, for the fuzz targets, which check what the
    /// log reads against what they wrote. Nothing else can ask.
    #[cfg(feature = "fuzzing")]
    pub(crate) fn bits(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for LogSecret {
    /// Says nothing of the secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogSecret(..)")
    }
}

/// The second half of the key a batch header of format 3 is sealed under;
/// the first half is the log's secret.
const SEAL_KEY: [u8; 8] = *b"ZRB3seal";

/// What it takes to write the batch headers of a segment and to tell them
/// from other bytes: the segment's format and, where the format seals them
/// with it, the log's secret.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seal {
    pub format: Format,
    /// `None` when the format is keyed and the secret is not known: the
    /// header that held it is lost.
    secret: Option<LogSecret>,
}

impl Seal {
    /// The seal of a segment of `format` in the log whose secret is
    /// `secret`. Formats 1 and 2 make no use of the secret.
    pub(crate) fn new(format: Format, secret: LogSecret) -> Seal {
        Seal {
            format,
            secret: Some(secret),
        }
    }

    /// The seal of a segment of `format` in a log whose secret went with
    /// the header that held it. In a keyed format the last four bytes of a
    /// batch header can then not be checked, and are not: a header is told by
    /// its magic and the rules of its fields alone. Nothing is written
    /// under it.
    pub(crate) fn without_secret(format: Format) -> Seal {
        Seal {
            format,
            secret: None,
        }
    }

    /// What the last four bytes of a batch header hold for the bytes
    /// before them, `covered`: their CRC-32C in formats 1 and 2, and in
    /// format 3 the low 32 bits of their SipHash-2-4 under the log's secret
    /// followed by [`SEAL_KEY`]. `None` if the secret is needed and not
    /// known.
    fn check(self, covered: &[u8]) -> Option<u32> {
        if !self.format.keyed() {
            return Some(crc32c(covered));
        }
        let secret = self.secret?;
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&secret.0.to_le_bytes());
        key[8..].copy_from_slice(&SEAL_KEY);
        Some(siphash24(&key, covered) as u32)
    }
}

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
    pub format: Format,
    pub seq: u64,
    pub first: Lsn,
    pub size: u64,
    /// The cluster the log belongs to, 0 for a log on its own. Always 0 in
    /// format 1.
    pub cluster_id: u64,
    /// The chain hash of the last batch of the segment before, when that
    /// segment carries a chain, and 0 otherwise: it anchors the chain of this
    /// segment. Always 0 in format 1.
    pub prev_chain_hash: u64,
    /// The log's secret. Formats 1 and 2 have none: there it is
    /// [`LogSecret::PUBLIC`], and it is not written.
    pub secret: LogSecret,
}

impl SegHeader {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        debug_assert!(self.format.chained() || (self.cluster_id == 0 && self.prev_chain_hash == 0));
        debug_assert!(self.format.keyed() || self.secret == LogSecret::PUBLIC);
        let start = out.len();
        out.extend_from_slice(&self.format.segment_magic());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.first.0.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.extend_from_slice(&self.prev_chain_hash.to_le_bytes());
        if self.format.keyed() {
            out.extend_from_slice(&self.secret.0.to_le_bytes());
        }
        out.resize(start + SEG_HEADER - 4, 0);
        let crc = crc32c(&out[start..]);
        out.extend_from_slice(&crc.to_le_bytes());
    }

    pub(crate) fn decode(b: &[u8]) -> Option<SegHeader> {
        if b.len() < SEG_HEADER {
            return None;
        }
        let format = Format::ALL
            .into_iter()
            .find(|f| b[..8] == f.segment_magic())?;
        if crc32c(&b[..SEG_HEADER - 4]) != u32_at(b, SEG_HEADER - 4) {
            return None;
        }
        // Format 1 has nothing after its size: it pads its header with
        // zeros, and what is there is not looked at. In the later formats
        // the bytes without a meaning are ones this version does not know
        // the meaning of.
        if format.chained()
            && b[format.free_from()..SEG_HEADER - 4]
                .iter()
                .any(|x| *x != 0)
        {
            return None;
        }
        let (cluster_id, prev_chain_hash) = if format.chained() {
            (u64_at(b, 32), u64_at(b, 40))
        } else {
            (0, 0)
        };
        let secret = if format.keyed() {
            LogSecret(u64_at(b, 48))
        } else {
            LogSecret::PUBLIC
        };
        Some(SegHeader {
            format,
            seq: u64_at(b, 8),
            first: Lsn(u64_at(b, 16)),
            size: u64_at(b, 24),
            cluster_id,
            prev_chain_hash,
            secret,
        })
    }
}

/// The name of the file a close in order leaves (D201).
pub(crate) const CLOSED_NAME: &str = "closed";
const CLOSED_MAGIC: [u8; 8] = *b"ZRWALC\0\x01";
pub(crate) const CLOSED_LEN: usize = 44;

/// What a close in order found: where the log ended, and whether the
/// segment after the last was prepared (D201). The same in both formats:
/// what it says holds for either (D295).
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
    /// and the first of a log that was empty. A record that names the last
    /// sequence number there is names no segment after it (D474).
    pub(crate) fn left_unwritten(&self, seq: u64) -> bool {
        (self.spare != 0 && self.seq.checked_add(1) == Some(seq))
            || (self.last == Lsn::ZERO && seq == self.seq)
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

/// Appends one batch holding `records`, the first of which is at `first`,
/// written in `view` after the batch whose chain hash is `parent`, with its
/// header sealed as `seal` says: one of format 2 or 3. Returns the chain
/// hash of the new batch.
///
/// `pad` zero bytes follow the body, at most [`MAX_PAD`]: a log written
/// past the page cache ends each batch on the device's alignment, so that
/// the next one starts on it and no write touches a block that holds a
/// batch already written (D401). The header says how many there are, so
/// the reader knows where the next batch starts, and zeros where a header
/// would be still end the data.
pub(crate) fn encode_frame(
    out: &mut Vec<u8>,
    seal: Seal,
    first: Lsn,
    view: u64,
    parent: u64,
    records: &Records,
    pad: usize,
) -> u64 {
    debug_assert!(pad as u64 <= MAX_PAD);
    debug_assert!(seal.format.chained());
    let start = out.len();
    out.resize(start + FRAME_HEADER, 0);
    for r in records.iter() {
        out.extend_from_slice(&(r.len() as u32).to_le_bytes());
        out.extend_from_slice(r);
    }
    let count = records.len() as u32;
    let body_end = out.len();
    let body_len = (body_end - start - FRAME_HEADER) as u32;
    let body_crc = crc32c(&out[start + FRAME_HEADER..body_end]);
    out.resize(body_end + pad, 0);
    let h = &mut out[start..start + FRAME_HEADER];
    h[0..4].copy_from_slice(&seal.format.frame_magic());
    h[4..8].copy_from_slice(&count.to_le_bytes());
    h[8..16].copy_from_slice(&first.0.to_le_bytes());
    h[16..24].copy_from_slice(&view.to_le_bytes());
    h[24..32].copy_from_slice(&parent.to_le_bytes());
    h[32..36].copy_from_slice(&body_len.to_le_bytes());
    h[36..40].copy_from_slice(&body_crc.to_le_bytes());
    // Bytes 40..44 are flags: the length of the padding, in the high half.
    h[40..44].copy_from_slice(&((pad as u32) << PAD_SHIFT).to_le_bytes());
    // Nothing is written under a seal whose secret is not known.
    let check = seal.check(&h[..44]);
    debug_assert!(check.is_some());
    h[44..48].copy_from_slice(&check.unwrap_or(0).to_le_bytes());
    batch_chain_hash(parent, view, first.0, count, body_crc)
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
    /// The view the batch was written in. Always 0 in format 1.
    pub view: u64,
    /// The chain hash of the batch before it. Always 0 in format 1.
    pub parent: u64,
    pub body_len: u32,
    pub body_crc: u32,
    /// The zero bytes after the body. Always 0 in format 1.
    pub pad: u32,
}

/// What the bytes where a batch header would be turned out to hold.
pub(crate) enum Peek {
    /// All zero: the end of the data in this segment.
    End,
    /// Not a batch header. A write that a crash cut short may have left it.
    Bad(&'static str),
    /// A batch header whose checksum passes and that breaks a rule of the
    /// format. It was written so, and no crash explains it (D292).
    Wrong(&'static str),
    Header(FrameHeader),
}

pub(crate) fn peek_frame(h: &[u8], seal: Seal) -> Peek {
    let format = seal.format;
    let len = format.frame_header();
    debug_assert_eq!(h.len(), len);
    if h.iter().all(|b| *b == 0) {
        return Peek::End;
    }
    if h[..4] != format.frame_magic() {
        return Peek::Bad("not a batch header");
    }
    // Without the secret of a keyed format there is nothing to check the
    // last four bytes against (see `Seal::without_secret`).
    if seal
        .check(&h[..len - 4])
        .is_some_and(|check| check != u32_at(h, len - 4))
    {
        return Peek::Bad("batch header fails its checksum");
    }
    let header = match format {
        Format::V1 => FrameHeader {
            count: u32_at(h, 4),
            first: Lsn(u64_at(h, 8)),
            view: 0,
            parent: 0,
            body_len: u32_at(h, 16),
            body_crc: u32_at(h, 20),
            pad: 0,
        },
        Format::V2 | Format::V3 => {
            let flags = u32_at(h, 40);
            if flags & ((1 << PAD_SHIFT) - 1) != 0 {
                return Peek::Wrong("batch header has flags this version does not know");
            }
            FrameHeader {
                count: u32_at(h, 4),
                first: Lsn(u64_at(h, 8)),
                view: u64_at(h, 16),
                parent: u64_at(h, 24),
                body_len: u32_at(h, 32),
                body_crc: u32_at(h, 36),
                pad: flags >> PAD_SHIFT,
            }
        }
    };
    if header.count == 0 {
        return Peek::Wrong("batch with no records");
    }
    // The position after a batch's last record is one there is: the log
    // writes no batch that would run past it (D475).
    if header
        .first
        .0
        .checked_add(u64::from(header.count))
        .is_none()
    {
        return Peek::Wrong("batch runs past the last position there is");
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

/// A batch that passed its checks.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Batch {
    pub first: Lsn,
    pub count: u32,
    /// The view it was written in. Always 0 in format 1.
    pub view: u64,
    /// The chain hash it names for the batch before it. Always 0 in format
    /// 1.
    pub parent: u64,
    /// Its own chain hash. Always 0 in format 1, which has no chain.
    pub hash: u64,
    /// The offset just after it.
    pub end: u64,
}

impl Batch {
    /// Why this batch is not the one that comes next in a segment of
    /// `format`, where the next batch starts at `next` and, in a format
    /// with a chain, names `parent` as the chain hash of the batch before
    /// it. `None` if it is.
    pub(crate) fn out_of_place(&self, format: Format, next: Lsn, parent: u64) -> Option<String> {
        if self.first != next {
            return Some(format!("found a batch that starts at {}", self.first));
        }
        if format.chained() && self.parent != parent {
            return Some(format!(
                "the batch at {} does not continue the chain of the batch before it",
                self.first
            ));
        }
        None
    }
}

/// The outcome of looking for a batch at an offset.
pub(crate) enum Scan {
    /// Nothing more in this segment.
    End,
    /// Something is there and it is not a valid batch.
    Bad { why: &'static str, torn: Torn },
    /// A valid batch. Its body is in the reader's buffer; see
    /// [`SegReader::body`].
    Frame(Batch),
}

fn zero(b: &[u8]) -> bool {
    b.iter().all(|x| *x == 0)
}

/// Classifies bytes at `offset` that are not a batch header of `format` and
/// not zero.
pub(crate) fn torn_header(h: &[u8], offset: u64, format: Format) -> Torn {
    let len = format.frame_header();
    let body_len = format.body_len();
    // The header lies across a sector boundary and one of the two sectors
    // was not written. Nothing written after this batch can then exist,
    // since it was the last write. If the body length is in the sector that
    // was written, everything after the batch must be zero; if not, the end
    // of the batch is unknown, and no batch that continues the log may be
    // found further on. Damage to a header in the middle of the log fails
    // either test and is reported.
    let boundary = (offset / SECTOR + 1) * SECTOR;
    if boundary < offset + len as u64 {
        let split = (boundary - offset) as usize;
        let kept = if zero(&h[..split]) {
            Some(split..len)
        } else if zero(&h[split..]) {
            Some(0..split)
        } else {
            None
        };
        if let Some(kept) = kept {
            // The length is not covered by a checksum that passed, so the
            // search for a later batch is made in every case.
            let body_at = offset + len as u64;
            let len_kept = kept.start <= body_len.start && body_len.end <= kept.end;
            return Torn::Maybe {
                zeros_from: len_kept.then(|| body_at + u32_at(h, body_len.start) as u64),
                batch_from: Some(body_at),
            };
        }
    }
    // The write stopped inside the header, so nothing after it was written
    // either.
    if h[len - 1] == 0 {
        return Torn::Maybe {
            zeros_from: Some(offset + len as u64),
            batch_from: None,
        };
    }
    Torn::No
}

/// Whether a valid batch header for a batch at `next` or later lies
/// anywhere from `from` to `size`, at any byte offset. `seals` is the seal
/// of the segment, or, if its header is lost, each seal its batches may be
/// under.
///
/// What a record holds is searched like everything else, and a client chose
/// those bytes. Under the seal of format 3 they pass for a header only if
/// the client knew the log's secret (DX11310); in formats 1 and 2 nothing
/// stops them.
pub(crate) fn batch_after(
    file: &dyn File,
    from: u64,
    size: u64,
    next: Lsn,
    seals: &[Seal],
) -> io::Result<bool> {
    const CHUNK: usize = 1 << 20;
    // The longest header looked for; the windows overlap by it.
    let lens = || seals.iter().map(|s| s.format.frame_header());
    let span = lens().max().unwrap_or(0);
    let shortest = lens().min().unwrap_or(0);
    let mut buf = vec![0u8; CHUNK + span];
    let mut at = from;
    while at + shortest as u64 <= size {
        let want = buf.len().min((size - at) as usize);
        let n = file.read_at(at, &mut buf[..want])?;
        if n < shortest {
            break;
        }
        let window = &buf[..n];
        for i in 0..=n - shortest {
            for seal in seals {
                let len = seal.format.frame_header();
                if i + len <= n
                    && window[i..i + 4] == seal.format.frame_magic()
                    && let Peek::Header(h) = peek_frame(&window[i..i + len], *seal)
                    && h.first >= next
                {
                    return Ok(true);
                }
            }
        }
        // Done at the end of the segment, or at the end of the file when a
        // read stops that short.
        if at + n as u64 >= size || n <= span {
            break;
        }
        // The windows overlap, so that no header is missed where two meet.
        at += (n - span + 1) as u64;
    }
    Ok(false)
}

/// Reads a segment through a buffer.
pub(crate) struct SegReader {
    file: Box<dyn File>,
    /// The format of the segment, and the seal of its batch headers.
    format: Format,
    seal: Seal,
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
    pub(crate) fn new(file: Box<dyn File>, seal: Seal) -> SegReader {
        SegReader {
            file,
            format: seal.format,
            seal,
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
        let header_len = self.format.frame_header();
        if offset + header_len as u64 > size {
            return Ok(Scan::End);
        }
        let (start, n) = self.fill(offset, header_len, size)?;
        if n < header_len {
            return Ok(Scan::Bad {
                why: "segment is shorter than its header says",
                torn: DAMAGED,
            });
        }
        let raw = &self.buf[start..start + header_len];
        let header = match peek_frame(raw, self.seal) {
            Peek::End => return Ok(Scan::End),
            Peek::Bad(why) => {
                return Ok(Scan::Bad {
                    why,
                    torn: torn_header(raw, offset, self.format),
                });
            }
            Peek::Wrong(why) => {
                return Ok(Scan::Bad { why, torn: DAMAGED });
            }
            Peek::Header(h) => h,
        };
        let body_at = offset + header_len as u64;
        let body_len = header.body_len as usize;
        let end = body_at + body_len as u64 + header.pad as u64;
        if end > size {
            return Ok(Scan::Bad {
                why: "batch runs past the end of its segment",
                torn: DAMAGED,
            });
        }
        // The body and its padding, in one read.
        let whole = body_len + header.pad as usize;
        let (start, n) = self.fill(body_at, whole, size)?;
        if n < whole {
            return Ok(Scan::Bad {
                why: "segment is shorter than its header says",
                torn: DAMAGED,
            });
        }
        let body = &self.buf[start..start + body_len];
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
        // The padding was zeros before the batch was written and the batch
        // wrote zeros over it, so no crash leaves anything else there
        // (D401).
        if !zero(&self.buf[start + body_len..start + whole]) {
            return Ok(Scan::Bad {
                why: "batch padding is not zero",
                torn: DAMAGED,
            });
        }
        self.body = (start, body_len);
        Ok(Scan::Frame(self.batch(&header, end)))
    }

    /// Reads the batch header at `offset` in a segment of `size` bytes, as
    /// [`SegReader::scan`] does, without reading the body: only the header's
    /// own checks are made, and that the batch fits in the segment. When
    /// there is no such header there, says why.
    pub(crate) fn skim(
        &mut self,
        offset: u64,
        size: u64,
    ) -> io::Result<Result<Batch, &'static str>> {
        let header_len = self.format.frame_header();
        if offset + header_len as u64 > size {
            return Ok(Err("segment ends where a batch header should be"));
        }
        let (start, n) = self.fill(offset, header_len, size)?;
        if n < header_len {
            return Ok(Err("segment is shorter than its header says"));
        }
        let header = match peek_frame(&self.buf[start..start + header_len], self.seal) {
            Peek::End => return Ok(Err("zeros where a batch header should be")),
            Peek::Bad(why) | Peek::Wrong(why) => return Ok(Err(why)),
            Peek::Header(h) => h,
        };
        let end = offset + header_len as u64 + header.body_len as u64 + header.pad as u64;
        if end > size {
            return Ok(Err("batch runs past the end of its segment"));
        }
        Ok(Ok(self.batch(&header, end)))
    }

    /// The batch whose header is `header` and that ends at `end`, with its
    /// chain hash.
    fn batch(&self, header: &FrameHeader, end: u64) -> Batch {
        let hash = if self.format.chained() {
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
        Batch {
            first: header.first,
            count: header.count,
            view: header.view,
            parent: header.parent,
            hash,
            end,
        }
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

    /// A secret that is not the public one.
    const SECRET: LogSecret = LogSecret::new(0x5ec2_e75e_c2e7_0001);

    /// The seal of format 2, which has no secret.
    fn plain() -> Seal {
        Seal::new(Format::V2, LogSecret::PUBLIC)
    }

    /// A batch of format 2, which the tests of that format's bytes write.
    fn encode_frame(
        out: &mut Vec<u8>,
        first: Lsn,
        view: u64,
        parent: u64,
        records: &Records,
        pad: usize,
    ) -> u64 {
        super::encode_frame(out, plain(), first, view, parent, records, pad)
    }

    /// What `h` holds as a batch header of `format`, in a log whose secret
    /// is the public one.
    fn peek_frame(h: &[u8], format: Format) -> Peek {
        super::peek_frame(h, Seal::new(format, LogSecret::PUBLIC))
    }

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
            format: Format::V2,
            seq: 3,
            first: Lsn(1001),
            size: 1 << 26,
            cluster_id: 0x0c1a_57e4,
            prev_chain_hash: 0xfeed_f00d_dead_beef,
            secret: LogSecret::PUBLIC,
        };
        let mut bytes = Vec::new();
        h.encode(&mut bytes);
        assert_eq!(bytes.len(), SEG_HEADER);
        assert_eq!(SegHeader::decode(&bytes), Some(h));
        assert_eq!(SegHeader::decode(&bytes[..63]), None);
        assert_eq!(SegHeader::decode(&[0u8; 64]), None);
        for i in 0..SEG_HEADER {
            for bit in 0..8 {
                let mut damaged = bytes.clone();
                damaged[i] ^= 1 << bit;
                assert_eq!(SegHeader::decode(&damaged), None, "byte {i} bit {bit}");
            }
        }
    }

    #[test]
    fn a_segment_header_of_format_2_is_laid_out_as_documented() {
        let h = SegHeader {
            format: Format::V2,
            seq: 3,
            first: Lsn(1001),
            size: 4096,
            cluster_id: 9,
            prev_chain_hash: 0x0102_0304_0506_0708,
            secret: LogSecret::PUBLIC,
        };
        let mut b = Vec::new();
        h.encode(&mut b);
        assert_eq!(&b[0..8], b"ZRWAL\0\0\x02");
        assert_eq!(u64_at(&b, 8), 3);
        assert_eq!(u64_at(&b, 16), 1001);
        assert_eq!(u64_at(&b, 24), 4096);
        assert_eq!(u64_at(&b, 32), 9);
        assert_eq!(u64_at(&b, 40), 0x0102_0304_0506_0708);
        assert!(b[48..60].iter().all(|x| *x == 0));
        assert_eq!(u32_at(&b, 60), crc32c(&b[..60]));
    }

    #[test]
    fn a_segment_header_of_format_2_with_reserved_bytes_set_is_refused() {
        let h = SegHeader {
            format: Format::V2,
            seq: 1,
            first: Lsn(1),
            size: 4096,
            cluster_id: 0,
            prev_chain_hash: 0,
            secret: LogSecret::PUBLIC,
        };
        for at in 48..60 {
            let mut b = Vec::new();
            h.encode(&mut b);
            b[at] = 1;
            let crc = crc32c(&b[..60]);
            b[60..64].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(SegHeader::decode(&b), None, "byte {at}");
        }
    }

    #[test]
    fn a_segment_header_of_format_1_is_read() {
        // As zero-rs 0.2 wrote it: zeros from byte 32 to the checksum.
        let mut b = Vec::new();
        b.extend_from_slice(b"ZRWAL\0\0\x01");
        b.extend_from_slice(&4u64.to_le_bytes());
        b.extend_from_slice(&77u64.to_le_bytes());
        b.extend_from_slice(&8192u64.to_le_bytes());
        b.resize(60, 0);
        let crc = crc32c(&b);
        b.extend_from_slice(&crc.to_le_bytes());
        let h = SegHeader::decode(&b).expect("a header of format 1");
        assert_eq!(
            h,
            SegHeader {
                format: Format::V1,
                seq: 4,
                first: Lsn(77),
                size: 8192,
                cluster_id: 0,
                prev_chain_hash: 0,
                secret: LogSecret::PUBLIC,
            }
        );
        let mut again = Vec::new();
        h.encode(&mut again);
        assert_eq!(again, b);
    }

    fn three_records() -> Records {
        let mut records = Records::new();
        records.push(b"alpha");
        records.push(b"");
        records.push(b"gamma!");
        records
    }

    #[test]
    fn frame_header_rejects_damage() {
        let records = three_records();
        let mut bytes = Vec::new();
        let hash = encode_frame(&mut bytes, Lsn(42), 5, 0xabcd, &records, 0);
        assert_eq!(bytes.len(), frame_len(&records));
        let Peek::Header(h) = peek_frame(&bytes[..FRAME_HEADER], Format::V2) else {
            panic!("valid header")
        };
        assert_eq!(
            (h.first, h.count, h.view, h.parent, h.body_len as usize),
            (Lsn(42), 3, 5, 0xabcd, bytes.len() - FRAME_HEADER)
        );
        assert_eq!(hash, batch_chain_hash(0xabcd, 5, 42, 3, h.body_crc));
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
            for bit in 0..8 {
                let mut damaged = bytes[..FRAME_HEADER].to_vec();
                damaged[i] ^= 1 << bit;
                assert!(
                    matches!(peek_frame(&damaged, Format::V2), Peek::Bad(_)),
                    "byte {i} bit {bit}"
                );
            }
        }
        assert!(matches!(
            peek_frame(&[0u8; FRAME_HEADER], Format::V2),
            Peek::End
        ));
        // A header of the other format is not a header of this one.
        assert!(matches!(peek_frame(&bytes[..32], Format::V1), Peek::Bad(_)));
    }

    #[test]
    fn a_batch_header_of_format_2_is_laid_out_as_documented() {
        let records = three_records();
        let mut b = Vec::new();
        encode_frame(&mut b, Lsn(42), 5, 0xabcd, &records, 0);
        assert_eq!(&b[0..4], b"ZRB2");
        assert_eq!(u32_at(&b, 4), 3);
        assert_eq!(u64_at(&b, 8), 42);
        assert_eq!(u64_at(&b, 16), 5);
        assert_eq!(u64_at(&b, 24), 0xabcd);
        assert_eq!(u32_at(&b, 32) as usize, b.len() - 48);
        assert_eq!(u32_at(&b, 36), crc32c(&b[48..]));
        assert_eq!(u32_at(&b, 40), 0);
        assert_eq!(u32_at(&b, 44), crc32c(&b[..44]));
    }

    #[test]
    fn a_header_that_passes_its_checksum_and_breaks_a_rule_is_never_taken_for_a_torn_write() {
        let records = three_records();
        let mut b = Vec::new();
        encode_frame(&mut b, Lsn(42), 0, 0, &records, 0);
        for (at, value) in [(40, 1u32), (4, 0)] {
            let mut h = b[..FRAME_HEADER].to_vec();
            h[at..at + 4].copy_from_slice(&value.to_le_bytes());
            let crc = crc32c(&h[..44]);
            h[44..48].copy_from_slice(&crc.to_le_bytes());
            assert!(matches!(peek_frame(&h, Format::V2), Peek::Wrong(_)), "{at}");
        }
    }

    /// A batch as zero-rs 0.2 wrote it.
    fn encode_frame_v1(out: &mut Vec<u8>, first: Lsn, records: &Records) {
        let start = out.len();
        out.resize(start + 32, 0);
        for r in records.iter() {
            out.extend_from_slice(&(r.len() as u32).to_le_bytes());
            out.extend_from_slice(r);
        }
        let body_len = (out.len() - start - 32) as u32;
        let body_crc = crc32c(&out[start + 32..]);
        let h = &mut out[start..start + 32];
        h[0..4].copy_from_slice(b"ZRB1");
        h[4..8].copy_from_slice(&(records.len() as u32).to_le_bytes());
        h[8..16].copy_from_slice(&first.0.to_le_bytes());
        h[16..20].copy_from_slice(&body_len.to_le_bytes());
        h[20..24].copy_from_slice(&body_crc.to_le_bytes());
        let crc = crc32c(&h[..28]);
        h[28..32].copy_from_slice(&crc.to_le_bytes());
    }

    #[test]
    fn a_batch_header_of_format_1_is_read_without_a_chain() {
        let records = three_records();
        let mut b = Vec::new();
        encode_frame_v1(&mut b, Lsn(9), &records);
        let Peek::Header(h) = peek_frame(&b[..32], Format::V1) else {
            panic!("valid header")
        };
        assert_eq!(
            (h.first, h.count, h.view, h.parent, h.body_len as usize),
            (Lsn(9), 3, 0, 0, b.len() - 32)
        );
        for i in 0..32 {
            let mut damaged = b[..32].to_vec();
            damaged[i] ^= 1;
            assert!(
                matches!(peek_frame(&damaged, Format::V1), Peek::Bad(_)),
                "byte {i}"
            );
        }
        assert!(matches!(peek_frame(&[0u8; 32], Format::V1), Peek::End));
    }

    #[test]
    fn a_header_torn_at_a_sector_boundary_keeps_its_length_where_the_format_has_it() {
        let records = three_records();
        let mut b = Vec::new();
        encode_frame(&mut b, Lsn(2), 0, 7, &records, 0);
        let h = &b[..FRAME_HEADER];
        // The header starts 30 bytes before a boundary: the length, at 32,
        // is in the second sector.
        let offset = SECTOR - 30;
        let mut first_lost = h.to_vec();
        first_lost[..30].fill(0);
        let body_at = offset + FRAME_HEADER as u64;
        assert_eq!(
            torn_header(&first_lost, offset, Format::V2),
            Torn::Maybe {
                zeros_from: Some(body_at + u32_at(h, 32) as u64),
                batch_from: Some(body_at),
            }
        );
        let mut second_lost = h.to_vec();
        second_lost[30..].fill(0);
        assert_eq!(
            torn_header(&second_lost, offset, Format::V2),
            Torn::Maybe {
                zeros_from: None,
                batch_from: Some(body_at),
            }
        );
    }

    #[test]
    fn a_padded_batch_names_its_padding_in_the_high_half_of_its_flags() {
        let records = three_records();
        let mut plain = Vec::new();
        let plain_hash = encode_frame(&mut plain, Lsn(42), 5, 0xabcd, &records, 0);
        let mut b = Vec::new();
        let hash = encode_frame(&mut b, Lsn(42), 5, 0xabcd, &records, 100);
        assert_eq!(b.len(), plain.len() + 100);
        assert!(b[plain.len()..].iter().all(|x| *x == 0), "padding is zeros");
        assert_eq!(u32_at(&b, 40), 100 << 16);
        assert_eq!(u32_at(&b, 44), crc32c(&b[..44]));
        // The body, its checksum and so the chain do not depend on padding.
        assert_eq!(&b[32..40], &plain[32..40]);
        assert_eq!(hash, plain_hash);
        let Peek::Header(h) = peek_frame(&b[..FRAME_HEADER], Format::V2) else {
            panic!("valid header")
        };
        assert_eq!((h.pad, h.body_len as usize), (100, plain.len() - 48));
        let mut most = Vec::new();
        encode_frame(&mut most, Lsn(42), 5, 0xabcd, &records, MAX_PAD as usize);
        let Peek::Header(h) = peek_frame(&most[..FRAME_HEADER], Format::V2) else {
            panic!("valid header")
        };
        assert_eq!(h.pad as u64, MAX_PAD);
    }

    #[test]
    fn a_flag_in_the_low_half_is_one_this_version_does_not_know_padded_or_not() {
        let records = three_records();
        for pad in [0u32, 7] {
            for bit in 0..16 {
                let mut b = Vec::new();
                encode_frame(&mut b, Lsn(42), 0, 0, &records, pad as usize);
                let mut h = b[..FRAME_HEADER].to_vec();
                let flags = (pad << 16) | (1 << bit);
                h[40..44].copy_from_slice(&flags.to_le_bytes());
                let crc = crc32c(&h[..44]);
                h[44..48].copy_from_slice(&crc.to_le_bytes());
                assert!(
                    matches!(peek_frame(&h, Format::V2), Peek::Wrong(_)),
                    "pad {pad} bit {bit}"
                );
            }
        }
    }

    /// A segment of format 2 on a simulated disk holding `frames` one after
    /// another from the end of its header, and the reader of it.
    fn segment_of(frames: &[Vec<u8>], size: u64) -> SegReader {
        let disk = zr_io::SimDisk::new(1, zr_io::SimClock::new(0));
        let dir = disk.dir("seg");
        let mut f = dir.create("0000000001.seg").unwrap();
        f.set_len(size).unwrap();
        // The reader is pointed at batches only; the segment header is not
        // read.
        let mut at = SEG_HEADER as u64;
        for frame in frames {
            f.write_at(at, frame).unwrap();
            at += frame.len() as u64;
        }
        SegReader::new(f, plain())
    }

    #[test]
    fn a_reader_steps_over_the_padding_to_the_next_batch() {
        let records = three_records();
        let mut first = Vec::new();
        let hash = encode_frame(&mut first, Lsn(1), 0, 0, &records, 61);
        let mut second = Vec::new();
        encode_frame(&mut second, Lsn(4), 0, hash, &records, 0);
        let mut r = segment_of(&[first.clone(), second.clone()], 4096);
        let at = SEG_HEADER as u64;
        let Scan::Frame(batch) = r.scan(at, 4096).unwrap() else {
            panic!("the padded batch")
        };
        assert_eq!(batch.end, at + first.len() as u64);
        assert_eq!(r.body(), &first[FRAME_HEADER..first.len() - 61]);
        let skimmed = r.skim(at, 4096).unwrap().unwrap();
        assert_eq!(skimmed.end, batch.end);
        let Scan::Frame(next) = r.scan(batch.end, 4096).unwrap() else {
            panic!("the batch after the padding")
        };
        assert_eq!((next.first, next.parent), (Lsn(4), hash));
        assert!(matches!(r.scan(next.end, 4096).unwrap(), Scan::End));
    }

    #[test]
    fn padding_that_is_not_zero_is_damage_and_never_a_torn_write() {
        let records = three_records();
        let mut b = Vec::new();
        encode_frame(&mut b, Lsn(1), 0, 0, &records, 40);
        let last = b.len() - 1;
        b[last] = 1;
        let mut r = segment_of(&[b], 4096);
        match r.scan(SEG_HEADER as u64, 4096).unwrap() {
            Scan::Bad { why, torn } => {
                assert_eq!(why, "batch padding is not zero");
                assert_eq!(torn, Torn::No);
            }
            _ => panic!("padding that is not zero was taken"),
        }
    }

    #[test]
    fn padding_that_runs_past_the_segment_is_damage() {
        let records = three_records();
        let mut b = Vec::new();
        encode_frame(&mut b, Lsn(1), 0, 0, &records, 1000);
        let size = SEG_HEADER as u64 + b.len() as u64 - 1;
        let mut r = segment_of(&[b[..b.len() - 1].to_vec()], size);
        assert!(matches!(
            r.scan(SEG_HEADER as u64, size).unwrap(),
            Scan::Bad { torn: Torn::No, .. }
        ));
        assert!(r.skim(SEG_HEADER as u64, size).unwrap().is_err());
    }

    /// The key a batch header of format 3 is sealed under, as the format
    /// documents it: the secret, then eight fixed bytes.
    fn key_of(secret: u64) -> [u8; 16] {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&secret.to_le_bytes());
        key[8..].copy_from_slice(b"ZRB3seal");
        key
    }

    #[test]
    fn a_segment_header_of_format_3_is_laid_out_as_documented() {
        let h = SegHeader {
            format: Format::V3,
            seq: 3,
            first: Lsn(1001),
            size: 4096,
            cluster_id: 9,
            prev_chain_hash: 0x0102_0304_0506_0708,
            secret: SECRET,
        };
        let mut b = Vec::new();
        h.encode(&mut b);
        assert_eq!(b.len(), SEG_HEADER);
        assert_eq!(&b[0..8], b"ZRWAL\0\0\x03");
        assert_eq!(u64_at(&b, 8), 3);
        assert_eq!(u64_at(&b, 16), 1001);
        assert_eq!(u64_at(&b, 24), 4096);
        assert_eq!(u64_at(&b, 32), 9);
        assert_eq!(u64_at(&b, 40), 0x0102_0304_0506_0708);
        assert_eq!(u64_at(&b, 48), 0x5ec2_e75e_c2e7_0001);
        assert!(b[56..60].iter().all(|x| *x == 0));
        assert_eq!(u32_at(&b, 60), crc32c(&b[..60]));
        assert_eq!(SegHeader::decode(&b), Some(h));
        for i in 0..SEG_HEADER {
            for bit in 0..8 {
                let mut damaged = b.clone();
                damaged[i] ^= 1 << bit;
                assert_eq!(SegHeader::decode(&damaged), None, "byte {i} bit {bit}");
            }
        }
    }

    #[test]
    fn a_segment_header_of_format_3_with_reserved_bytes_set_is_refused() {
        let h = SegHeader {
            format: Format::V3,
            seq: 1,
            first: Lsn(1),
            size: 4096,
            cluster_id: 0,
            prev_chain_hash: 0,
            secret: SECRET,
        };
        for at in 56..60 {
            let mut b = Vec::new();
            h.encode(&mut b);
            b[at] = 1;
            let crc = crc32c(&b[..60]);
            b[60..64].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(SegHeader::decode(&b), None, "byte {at}");
        }
    }

    #[test]
    fn a_segment_header_of_format_2_carries_no_secret() {
        // Bytes 48..56, where format 3 keeps the secret, are ones format 2
        // gives no meaning: a header of format 2 that holds something there
        // is refused, and one that is read has the public secret.
        let h = SegHeader {
            format: Format::V2,
            seq: 1,
            first: Lsn(1),
            size: 4096,
            cluster_id: 0,
            prev_chain_hash: 0,
            secret: LogSecret::PUBLIC,
        };
        let mut b = Vec::new();
        h.encode(&mut b);
        assert_eq!(
            SegHeader::decode(&b).map(|h| h.secret),
            Some(LogSecret::PUBLIC)
        );
        b[48..56].copy_from_slice(&SECRET.0.to_le_bytes());
        let crc = crc32c(&b[..60]);
        b[60..64].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(SegHeader::decode(&b), None);
    }

    #[test]
    fn a_batch_header_of_format_3_is_laid_out_as_documented() {
        let records = three_records();
        let mut b = Vec::new();
        let seal = Seal::new(Format::V3, SECRET);
        let hash = super::encode_frame(&mut b, seal, Lsn(42), 5, 0xabcd, &records, 0);
        assert_eq!(&b[0..4], b"ZRB3");
        assert_eq!(u32_at(&b, 4), 3);
        assert_eq!(u64_at(&b, 8), 42);
        assert_eq!(u64_at(&b, 16), 5);
        assert_eq!(u64_at(&b, 24), 0xabcd);
        assert_eq!(u32_at(&b, 32) as usize, b.len() - 48);
        assert_eq!(u32_at(&b, 36), crc32c(&b[48..]));
        assert_eq!(u32_at(&b, 40), 0);
        assert_eq!(
            u32_at(&b, 44),
            siphash24(&key_of(0x5ec2_e75e_c2e7_0001), &b[..44]) as u32
        );
        // Its magic and its last four bytes aside, it is the batch of
        // format 2, and so is its chain hash.
        let mut two = Vec::new();
        let hash_two = encode_frame(&mut two, Lsn(42), 5, 0xabcd, &records, 0);
        assert_eq!(&b[4..44], &two[4..44]);
        assert_eq!(&b[48..], &two[48..]);
        assert_eq!(hash, hash_two);
        // Padding is named where format 2 names it.
        let mut padded = Vec::new();
        super::encode_frame(&mut padded, seal, Lsn(42), 5, 0xabcd, &records, 100);
        assert_eq!(u32_at(&padded, 40), 100 << 16);
        let Peek::Header(h) = super::peek_frame(&padded[..FRAME_HEADER], seal) else {
            panic!("valid header")
        };
        assert_eq!((h.pad, h.body_len as usize), (100, b.len() - 48));
    }

    #[test]
    fn a_batch_header_of_format_3_is_one_only_under_the_secret_it_was_sealed_with() {
        let records = three_records();
        let mut b = Vec::new();
        let seal = Seal::new(Format::V3, SECRET);
        super::encode_frame(&mut b, seal, Lsn(42), 5, 0xabcd, &records, 0);
        let h = &b[..FRAME_HEADER];
        let Peek::Header(read) = super::peek_frame(h, seal) else {
            panic!("valid header")
        };
        assert_eq!(
            (read.first, read.count, read.view, read.parent),
            (Lsn(42), 3, 5, 0xabcd)
        );
        for other in [
            LogSecret::PUBLIC,
            LogSecret::new(SECRET.0 ^ 1),
            LogSecret::new(!SECRET.0),
        ] {
            assert!(matches!(
                super::peek_frame(h, Seal::new(Format::V3, other)),
                Peek::Bad(_)
            ));
        }
        // The checksum of format 2 in place of the seal makes no header.
        let mut summed = h.to_vec();
        let crc = crc32c(&summed[..44]);
        summed[44..48].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(super::peek_frame(&summed, seal), Peek::Bad(_)));
        // Nor is a header of format 2 one of format 3, or the other way.
        let mut two = Vec::new();
        encode_frame(&mut two, Lsn(42), 5, 0xabcd, &records, 0);
        assert!(matches!(
            super::peek_frame(&two[..FRAME_HEADER], seal),
            Peek::Bad(_)
        ));
        assert!(matches!(peek_frame(h, Format::V2), Peek::Bad(_)));
        for i in 0..FRAME_HEADER {
            for bit in 0..8 {
                let mut damaged = h.to_vec();
                damaged[i] ^= 1 << bit;
                assert!(
                    matches!(super::peek_frame(&damaged, seal), Peek::Bad(_)),
                    "byte {i} bit {bit}"
                );
            }
        }
        assert!(matches!(
            super::peek_frame(&[0u8; FRAME_HEADER], seal),
            Peek::End
        ));
    }

    #[test]
    fn a_header_of_format_3_that_is_sealed_and_breaks_a_rule_is_never_taken_for_a_torn_write() {
        let records = three_records();
        let seal = Seal::new(Format::V3, SECRET);
        let mut b = Vec::new();
        super::encode_frame(&mut b, seal, Lsn(42), 0, 0, &records, 0);
        for (at, value) in [(40, 1u32), (4, 0)] {
            let mut h = b[..FRAME_HEADER].to_vec();
            h[at..at + 4].copy_from_slice(&value.to_le_bytes());
            let check = siphash24(&key_of(SECRET.0), &h[..44]) as u32;
            h[44..48].copy_from_slice(&check.to_le_bytes());
            assert!(
                matches!(super::peek_frame(&h, seal), Peek::Wrong(_)),
                "{at}"
            );
        }
    }

    #[test]
    fn without_the_secret_a_header_of_format_3_is_told_by_its_magic_and_its_fields() {
        let records = three_records();
        let mut b = Vec::new();
        super::encode_frame(
            &mut b,
            Seal::new(Format::V3, SECRET),
            Lsn(42),
            5,
            0xabcd,
            &records,
            0,
        );
        let unknown = Seal::without_secret(Format::V3);
        let mut h = b[..FRAME_HEADER].to_vec();
        assert!(matches!(super::peek_frame(&h, unknown), Peek::Header(_)));
        // Whatever its last four bytes hold.
        h[44] ^= 0xff;
        assert!(matches!(super::peek_frame(&h, unknown), Peek::Header(_)));
        // The magic and the rules of the fields still count.
        let mut flagged = h.clone();
        flagged[40] = 1;
        assert!(matches!(
            super::peek_frame(&flagged, unknown),
            Peek::Wrong(_)
        ));
        h[3] = b'2';
        assert!(matches!(super::peek_frame(&h, unknown), Peek::Bad(_)));
        // Formats without a secret are checked as ever.
        let mut two = Vec::new();
        encode_frame(&mut two, Lsn(42), 5, 0xabcd, &records, 0);
        let plain_unknown = Seal::without_secret(Format::V2);
        assert!(matches!(
            super::peek_frame(&two[..FRAME_HEADER], plain_unknown),
            Peek::Header(_)
        ));
        two[44] ^= 0xff;
        assert!(matches!(
            super::peek_frame(&two[..FRAME_HEADER], plain_unknown),
            Peek::Bad(_)
        ));
    }

    #[test]
    fn a_search_finds_a_header_of_format_3_only_under_the_secret_of_the_log() {
        let records = three_records();
        let disk = zr_io::SimDisk::new(1, zr_io::SimClock::new(0));
        let dir = disk.dir("seg");
        let size: u64 = 4096;
        // A file that holds a batch under `seal`, where no batch of a
        // segment would start.
        let holding = |name: &str, seal: Seal| {
            let mut f = dir.create(name).unwrap();
            f.set_len(size).unwrap();
            let mut b = Vec::new();
            super::encode_frame(&mut b, seal, Lsn(7), 0, 0, &records, 0);
            f.write_at(1001, &b).unwrap();
            f
        };
        let own = Seal::new(Format::V3, SECRET);
        let public = Seal::new(Format::V3, LogSecret::PUBLIC);
        let found = |f: &dyn File, seals: &[Seal]| {
            batch_after(f, SEG_HEADER as u64, size, Lsn(1), seals).unwrap()
        };

        let f = holding("own", own);
        assert!(found(&*f, &[own]));
        assert!(!found(&*f, &[public]));
        assert!(!found(&*f, &[plain()]));
        // A batch before the position asked for is not one that goes on.
        assert!(!batch_after(&*f, SEG_HEADER as u64, size, Lsn(8), &[own]).unwrap());

        let f = holding("public", public);
        assert!(!found(&*f, &[own]));
        assert!(found(&*f, &[public]));

        let f = holding("two", plain());
        assert!(!found(&*f, &[own]));
        assert!(found(&*f, &[plain()]));
        assert!(found(&*f, &[own, plain()]));

        // With the secret lost, a header of format 3 sealed with any is
        // found.
        let unknown = Seal::without_secret(Format::V3);
        for name in ["own", "public"] {
            assert!(found(&*dir.open(name).unwrap(), &[unknown]), "{name}");
        }
        assert!(!found(&*dir.open("two").unwrap(), &[unknown]));
    }

    #[test]
    fn a_secret_is_not_shown_when_it_is_printed() {
        assert_eq!(format!("{SECRET:?}"), "LogSecret(..)");
        let h = SegHeader {
            format: Format::V3,
            seq: 1,
            first: Lsn(1),
            size: 4096,
            cluster_id: 0,
            prev_chain_hash: 0,
            secret: SECRET,
        };
        let printed = format!("{h:?} {:?}", Seal::new(Format::V3, SECRET));
        for shown in [
            format!("{}", SECRET.0),
            format!("{:x}", SECRET.0),
            format!("{:X}", SECRET.0),
        ] {
            assert!(!printed.contains(&shown), "{printed}");
        }
    }
}
