//! The bytes of a segment: headers, batches and how to read them back.
//!
//! Segments are written in format 5, whose segment header carries a kind byte
//! at byte 56 (`0` for a freshly zero-filled segment, whose batch layout matches
//! format 3). Segments of format 3 (whose batches carry the view they were
//! written in and the chain hash of the batch before them, and whose batch
//! headers are sealed with the log's secret, so that no bytes a client had
//! written are taken for one, DX11310), of format 2 (whose batch headers carry
//! a plain checksum instead), and of format 1 (which zero-rs 0.2 wrote and
//! whose batches carry no chain either) are still read, each by the rules of
//! its format (D293, DX11316).
//!
//! Everything that tells one format from another is here: [`Format`] and
//! what it answers, [`Seal`], and the encoders and decoders below, which ask
//! them. The rest of the crate names a format only to compare it with
//! another or to ask it something (DX11311).

use std::collections::BTreeMap;
use std::fmt;
use std::io;

use zr_base::chain::siphash24;
use zr_base::{batch_chain_hash, crc32c};
use zr_core::{Lsn, Records};
use zr_io::File;

use crate::batch::{self, BatchError, BatchHeader};

pub(crate) const SEG_HEADER: usize = 64;
/// The size of a batch header in the format that is written, and in format
/// 2.
pub(crate) const FRAME_HEADER: usize = 48;
/// How much is read at a time when scanning a segment.
pub(crate) const READ_AHEAD: usize = 256 * 1024;
/// Where in the flags of a batch header of formats 2, 3 and 5 the length of its
/// padding starts: the high 16 bits are the number of zero bytes that follow
/// the body (D401). In format 5 single-node segments, bits 0..4 hold `c`
/// (batches already in flight at begin, 0..=15), bits 4..8 hold `k` (maximum
/// writes in flight minus one, 0..=15), and bits 8..16 must be zero.
const PAD_SHIFT: u32 = 16;
const IN_FLIGHT_MASK: u32 = 0x0f;
const MAX_IN_FLIGHT_SHIFT: u32 = 4;
const MAX_IN_FLIGHT_MASK: u32 = 0x0f;
const FLIGHT_LOW_MASK: u32 = 0xff;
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
    /// headers sealed with it in place of their CRC-32C (DX11310). Read,
    /// no longer written.
    V3,
    /// Format 3 with a segment kind byte at byte 56 of the segment header:
    /// 0 for a zero-filled segment (format 3 batch layout), 1 for a segment
    /// reused from the release pool. Format 4 is reserved for a replica's
    /// log segments and is never read or written here.
    V5,
}

/// How a format-5 segment was prepared, stored in byte 56 of its header.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum SegKind {
    /// Created and filled with zeros; uses format 3's batch layout and rules.
    #[default]
    Fresh,
    /// Renamed in from the release pool without zero-filling; uses the keyed
    /// batch layout with the seal at bytes 0..4 and per-segment magic at 44..48.
    Reused,
}

impl SegKind {
    pub(crate) fn byte(self) -> u8 {
        match self {
            SegKind::Fresh => 0,
            SegKind::Reused => 1,
        }
    }

    pub(crate) fn from_byte(b: u8) -> Option<SegKind> {
        match b {
            0 => Some(SegKind::Fresh),
            1 => Some(SegKind::Reused),
            _ => None,
        }
    }
}

impl Format {
    /// The format a log writes.
    pub(crate) const WRITTEN: Format = Format::V5;

    /// Every format, oldest first.
    pub(crate) const ALL: [Format; 4] = [Format::V1, Format::V2, Format::V3, Format::V5];

    /// The number the format goes by.
    pub(crate) fn number(self) -> u8 {
        match self {
            Format::V1 => 1,
            Format::V2 => 2,
            Format::V3 => 3,
            Format::V5 => 5,
        }
    }

    fn segment_magic(self) -> [u8; 8] {
        match self {
            Format::V1 => *b"ZRWAL\0\0\x01",
            Format::V2 => *b"ZRWAL\0\0\x02",
            Format::V3 => *b"ZRWAL\0\0\x03",
            Format::V5 => *b"ZRWAL\0\0\x05",
        }
    }

    fn frame_magic(self) -> [u8; 4] {
        match self {
            Format::V1 => *b"ZRB1",
            Format::V2 => *b"ZRB2",
            Format::V3 | Format::V5 => *b"ZRB3",
        }
    }

    /// The size of a batch header.
    pub(crate) fn frame_header(self) -> usize {
        match self {
            Format::V1 => 32,
            Format::V2 | Format::V3 | Format::V5 => FRAME_HEADER,
        }
    }

    /// Where the body length lies in a batch header.
    fn body_len(self) -> std::ops::Range<usize> {
        match self {
            Format::V1 => 16..20,
            Format::V2 | Format::V3 | Format::V5 => 32..36,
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
    /// start; they end where the header's checksum starts. Formats 2, 3 and 5
    /// refuse a header in which one of them is not zero.
    fn free_from(self) -> usize {
        match self {
            Format::V1 => 32,
            Format::V2 => 48,
            Format::V3 => 56,
            Format::V5 => 57,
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

    /// Its bytes, little-endian, as a segment header holds them: for the
    /// record of a replica's secret in the superblock (D602), which is
    /// read by whoever can read the superblock, as the headers are.
    pub(crate) fn to_le_bytes(self) -> [u8; 8] {
        self.0.to_le_bytes()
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

/// The second half of the key a batch header of format 3 (and format 5 kind 0)
/// is sealed under; the first half is the log's secret.
const SEAL_KEY: [u8; 8] = *b"ZRB3seal";

/// The second half of the key a batch header of format 5 kind 1 is sealed
/// under; the first half is the log's secret.
const SEAL_KEY_V5: [u8; 8] = *b"ZRB5seal";

/// The second half of the key used to derive the per-segment batch magic of a
/// format 5 kind 1 segment; the first half is the log's secret.
const MAGIC_KEY_V5: [u8; 8] = *b"ZRB5magc";

/// The non-zero 4-byte batch magic placed at bytes 44..48 of every batch
/// header in reused (kind-1) format-5 segment `seq`.
pub(crate) fn batch_magic(secret: LogSecret, seq: u64) -> [u8; 4] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.0.to_le_bytes());
    key[8..].copy_from_slice(&MAGIC_KEY_V5);
    let raw = siphash24(&key, &seq.to_le_bytes()) as u32;
    (if raw == 0 { 1 } else { raw }).to_le_bytes()
}

/// What it takes to write the batch headers of a segment and to tell them
/// from other bytes: the segment's format, kind and, where the format seals
/// them with it, the log's secret (and sequence number for reused segments).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seal {
    pub format: Format,
    pub kind: SegKind,
    /// `None` when the format is keyed and the secret is not known: the
    /// header that held it is lost.
    secret: Option<LogSecret>,
    /// Sequence number of a reused (kind-1) segment; 0 otherwise.
    seq: u64,
    /// Batch magic for this segment: `format.frame_magic()` for fresh and
    /// earlier segments, or [`batch_magic`] for reused format-5 segments.
    magic: [u8; 4],
}

impl Seal {
    /// The seal of a fresh (or pre-format-5) segment of `format` in the log
    /// whose secret is `secret`. Formats 1 and 2 make no use of the secret.
    pub(crate) fn new(format: Format, secret: LogSecret) -> Seal {
        Seal {
            format,
            kind: SegKind::Fresh,
            secret: Some(secret),
            seq: 0,
            magic: format.frame_magic(),
        }
    }

    /// The seal of segment `seq` of `format` and `kind`. Computes the
    /// per-segment batch magic once for reused format-5 segments.
    pub(crate) fn of_segment(format: Format, kind: SegKind, secret: LogSecret, seq: u64) -> Seal {
        if format == Format::V5 && kind == SegKind::Reused {
            Seal {
                format,
                kind,
                secret: Some(secret),
                seq,
                magic: batch_magic(secret, seq),
            }
        } else {
            Seal::new(format, secret)
        }
    }

    /// The seal of a reused (kind-1) format-5 segment numbered `seq`.
    pub(crate) fn reused(secret: LogSecret, seq: u64) -> Seal {
        Seal::of_segment(Format::V5, SegKind::Reused, secret, seq)
    }

    /// The seal of a segment of `format` in a log whose secret went with
    /// the header that held it. In a keyed format the last four bytes of a
    /// batch header can then not be checked, and are not: a header is told by
    /// its magic and the rules of its fields alone. Nothing is written
    /// under it.
    pub(crate) fn without_secret(format: Format) -> Seal {
        Seal {
            format,
            kind: SegKind::Fresh,
            secret: None,
            seq: 0,
            magic: format.frame_magic(),
        }
    }

    /// Whether this seal uses format 5's reused (kind-1) layout.
    pub(crate) fn is_reused(self) -> bool {
        self.format == Format::V5 && self.kind == SegKind::Reused
    }

    /// The 4-byte batch magic for this segment (at bytes 44..48 in kind 1,
    /// bytes 0..4 otherwise).
    pub(crate) fn magic(self) -> [u8; 4] {
        self.magic
    }

    /// What the last four bytes of a batch header hold for the bytes
    /// before them, `covered`: their CRC-32C in formats 1 and 2, and in
    /// format 3 (and format 5 kind 0) the low 32 bits of their SipHash-2-4
    /// under the log's secret followed by [`SEAL_KEY`]. `None` if the secret
    /// is needed and not known.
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

    /// What bytes 0..4 of a format-5 kind-1 batch header hold for bytes
    /// 4..48 (`tail`): the low 32 bits of SipHash-2-4 under the log's secret
    /// followed by [`SEAL_KEY_V5`], over `seq` (u64 LE) followed by `tail`.
    fn check_v5(self, tail: &[u8]) -> Option<u32> {
        debug_assert_eq!(tail.len(), FRAME_HEADER - 4);
        let secret = self.secret?;
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&secret.0.to_le_bytes());
        key[8..].copy_from_slice(&SEAL_KEY_V5);
        let mut msg = [0u8; 8 + FRAME_HEADER - 4];
        msg[..8].copy_from_slice(&self.seq.to_le_bytes());
        msg[8..].copy_from_slice(tail);
        Some(siphash24(&key, &msg) as u32)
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

/// The file name of a released segment held in the reuse pool.
pub(crate) fn pool_name(seq: u64) -> String {
    format!("{seq:010}.pool")
}

/// The sequence number in a pool file name, if it is one.
pub(crate) fn parse_pool_name(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".pool")?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// What the magic of every segment header of the log starts with: the byte
/// after it is the number of the segment's format.
const SEGMENT_MAGIC_STEM: [u8; 7] = *b"ZRWAL\0\0";

/// The number of the format in `b`, the first bytes of a segment, if they
/// are the header of a segment of a format this build does not read: the
/// magic of a segment header with a number that no format here goes by,
/// under a checksum that holds where every format so far keeps it. A later
/// format that moves its checksum, or a header of such a format that is
/// damaged, is a damaged header to this build (DX20303).
pub(crate) fn unknown_format(b: &[u8]) -> Option<u8> {
    if b.len() < SEG_HEADER || b[..7] != SEGMENT_MAGIC_STEM {
        return None;
    }
    let number = b[7];
    if Format::ALL.iter().any(|f| f.number() == number) {
        return None;
    }
    (crc32c(&b[..SEG_HEADER - 4]) == u32_at(b, SEG_HEADER - 4)).then_some(number)
}

/// The numbers of the formats this build reads, as a message gives them:
/// "1, 2, 3 and 5".
pub(crate) fn formats_read() -> String {
    let numbers: Vec<String> = Format::ALL.iter().map(|f| f.number().to_string()).collect();
    match numbers.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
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
    /// How the segment was prepared, stored in byte 56 of format 5. Always
    /// [`SegKind::Fresh`] in earlier formats.
    pub kind: SegKind,
}

impl SegHeader {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        debug_assert!(self.format.chained() || (self.cluster_id == 0 && self.prev_chain_hash == 0));
        debug_assert!(self.format.keyed() || self.secret == LogSecret::PUBLIC);
        debug_assert!(self.format == Format::V5 || self.kind == SegKind::Fresh);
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
        if self.format == Format::V5 {
            out.push(self.kind.byte());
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
        let kind = if format == Format::V5 {
            SegKind::from_byte(b[56])?
        } else {
            SegKind::Fresh
        };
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
            kind,
        })
    }
}

/// The name of the file a close in order leaves (D201).
pub(crate) const CLOSED_NAME: &str = "closed";
const CLOSED_MAGIC: [u8; 8] = *b"ZRWALC\0\x01";
pub(crate) const CLOSED_LEN: usize = 44;

/// Two-slot ping-pong durable high-water mark written asynchronously when an
/// overlapping (`c > 0`) append burst drains to idle (`Log::note_idle`).
pub(crate) const IDLE_NAME: &str = "idle";
const IDLE_MAGIC: [u8; 8] = *b"ZRWALI\0\x01";
const IDLE_SEAL_KEY: [u8; 8] = *b"ZRI1seal";
pub(crate) const IDLE_LEN: usize = 44;
pub(crate) const IDLE_SLOT_MIN: usize = 64;

/// Durable high-water mark stored in one unit-aligned slot of [`IDLE_NAME`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdleMark {
    /// Strictly increasing slot generation (`>= 1`).
    pub generation: u64,
    /// Active segment sequence number when the mark was written.
    pub seq: u64,
    /// Last durable record position at that idle transition.
    pub last: Lsn,
}

impl IdleMark {
    fn seal_tag(secret: LogSecret, header_32: &[u8]) -> u64 {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&secret.0.to_le_bytes());
        key[8..].copy_from_slice(&IDLE_SEAL_KEY);
        siphash24(&key, header_32)
    }

    pub(crate) fn encode_into(&self, secret: LogSecret, slot: &mut [u8]) {
        debug_assert!(slot.len() >= IDLE_SLOT_MIN);
        slot.fill(0);
        slot[..8].copy_from_slice(&IDLE_MAGIC);
        slot[8..16].copy_from_slice(&self.generation.to_le_bytes());
        slot[16..24].copy_from_slice(&self.seq.to_le_bytes());
        slot[24..32].copy_from_slice(&self.last.0.to_le_bytes());
        let tag = Self::seal_tag(secret, &slot[..32]);
        slot[32..40].copy_from_slice(&tag.to_le_bytes());
        let crc = crc32c(&slot[..40]);
        slot[40..IDLE_LEN].copy_from_slice(&crc.to_le_bytes());
    }

    pub(crate) fn decode(slot: &[u8], secret: Option<LogSecret>) -> Option<IdleMark> {
        if slot.len() < IDLE_LEN || slot[..8] != IDLE_MAGIC {
            return None;
        }
        if crc32c(&slot[..40]) != u32_at(slot, 40) {
            return None;
        }
        if slot[IDLE_LEN..].iter().any(|&b| b != 0) {
            return None;
        }
        let generation = u64_at(slot, 8);
        let seq = u64_at(slot, 16);
        let last_raw = u64_at(slot, 24);
        if generation == 0 || seq == 0 || last_raw == 0 || last_raw == u64::MAX {
            return None;
        }
        if let Some(secret) = secret
            && u64_at(slot, 32) != Self::seal_tag(secret, &slot[..32])
        {
            return None;
        }
        Some(IdleMark {
            generation,
            seq,
            last: Lsn(last_raw),
        })
    }
}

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

/// Durable seal mark written by [`crate::Wal::archive_active_segment`] so an
/// explicitly archived active segment never accepts further appends before or
/// after a restart.
pub(crate) const ARCHIVED_NAME: &str = "archived";
pub(crate) const ARCHIVED_TMP_NAME: &str = "archived.tmp";
const ARCHIVED_MAGIC: [u8; 8] = *b"ZRWALA\0\x01";
pub(crate) const ARCHIVED_LEN: usize = 28;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ArchivedMark {
    /// Highest segment sequence number sealed and handed to the archive.
    pub seq: u64,
    /// Last durable record position covered by that sealed segment.
    pub last: Lsn,
}

impl ArchivedMark {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ARCHIVED_LEN);
        out.extend_from_slice(&ARCHIVED_MAGIC);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.last.0.to_le_bytes());
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    pub(crate) fn decode(b: &[u8]) -> Option<ArchivedMark> {
        if b.len() != ARCHIVED_LEN || b[..8] != ARCHIVED_MAGIC {
            return None;
        }
        if crc32c(&b[..ARCHIVED_LEN - 4]) != u32_at(b, ARCHIVED_LEN - 4) {
            return None;
        }
        Some(ArchivedMark {
            seq: u64_at(b, 8),
            last: Lsn(u64_at(b, 16)),
        })
    }
}

/// The name of the file that holds a copy of what an open writes again at
/// the end of the log, while it writes it (D511).
pub(crate) const COPY_NAME: &str = "settle";
pub(crate) const COPY_MAGIC: [u8; 8] = *b"ZRWALS\0\x01";
/// The bytes of a copy before the segment's header and the bytes copied.
pub(crate) const COPY_HEADER: usize = 40;

/// What an open was writing again at the end of the log: `bytes`, at
/// `offset` in segment `seq`, as they were before it wrote them, and the
/// segment's header as it was then (D511).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rewrite<'a> {
    /// The segment.
    pub seq: u64,
    /// Where in it the bytes go.
    pub offset: u64,
    /// The segment's header, [`SEG_HEADER`] bytes.
    pub header: &'a [u8],
    /// The bytes.
    pub bytes: &'a [u8],
}

impl Rewrite<'_> {
    /// A copy of `len` bytes, zeros: the segment's header is read into
    /// [`Rewrite::header_mut`], the bytes into [`Rewrite::bytes_mut`], and
    /// the copy is then sealed with [`Rewrite::seal`]. The bytes are read
    /// into it once, and held once.
    pub(crate) fn buffer(len: usize) -> Vec<u8> {
        vec![0u8; COPY_HEADER + SEG_HEADER + len]
    }

    pub(crate) fn header_mut(record: &mut [u8]) -> &mut [u8] {
        &mut record[COPY_HEADER..COPY_HEADER + SEG_HEADER]
    }

    pub(crate) fn bytes_mut(record: &mut [u8]) -> &mut [u8] {
        &mut record[COPY_HEADER + SEG_HEADER..]
    }

    /// Fills in the head of `record`, a [`Rewrite::buffer`] that holds the
    /// segment's header and the bytes: a copy of them at `offset` in
    /// segment `seq`.
    pub(crate) fn seal(record: &mut [u8], seq: u64, offset: u64) {
        let len = (record.len() - COPY_HEADER - SEG_HEADER) as u64;
        record[..8].copy_from_slice(&COPY_MAGIC);
        record[8..16].copy_from_slice(&seq.to_le_bytes());
        record[16..24].copy_from_slice(&offset.to_le_bytes());
        record[24..32].copy_from_slice(&len.to_le_bytes());
        let body = crc32c(&record[COPY_HEADER..]);
        record[32..36].copy_from_slice(&body.to_le_bytes());
        let head = crc32c(&record[..COPY_HEADER - 4]);
        record[COPY_HEADER - 4..COPY_HEADER].copy_from_slice(&head.to_le_bytes());
    }

    /// The copy `b` holds, if it is whole: a write of it that a crash or a
    /// failure cut short holds none.
    pub(crate) fn decode(b: &[u8]) -> Option<Rewrite<'_>> {
        if b.len() < COPY_HEADER + SEG_HEADER || b[..8] != COPY_MAGIC {
            return None;
        }
        if crc32c(&b[..COPY_HEADER - 4]) != u32_at(b, COPY_HEADER - 4) {
            return None;
        }
        let body = &b[COPY_HEADER..];
        if (body.len() - SEG_HEADER) as u64 != u64_at(b, 24) || crc32c(body) != u32_at(b, 32) {
            return None;
        }
        Some(Rewrite {
            seq: u64_at(b, 8),
            offset: u64_at(b, 16),
            header: &body[..SEG_HEADER],
            bytes: &body[SEG_HEADER..],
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
    encode_frame_with_flight(out, seal, first, view, parent, records, pad, 0, 0)
}

/// Like [`encode_frame`], also recording the format-5 in-flight counts:
/// `in_flight` (`c`, batches already in flight when this batch began) and
/// `max_in_flight` (`k`, maximum writes in flight minus one). Both are zero
/// when writing with one write in flight (`K = 1`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_frame_with_flight(
    out: &mut Vec<u8>,
    seal: Seal,
    first: Lsn,
    view: u64,
    parent: u64,
    records: &Records,
    pad: usize,
    in_flight: u8,
    max_in_flight: u8,
) -> u64 {
    debug_assert!(pad as u64 <= MAX_PAD);
    debug_assert!(seal.format.chained());
    debug_assert!(in_flight <= max_in_flight);
    debug_assert!(usize::from(max_in_flight) < zr_io::MAX_WRITES_IN_FLIGHT);
    debug_assert!(seal.format == Format::V5 || (in_flight == 0 && max_in_flight == 0));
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
    let header = FrameHeader {
        first,
        count,
        view,
        parent,
        body_len,
        body_crc,
        pad: pad as u32,
        mark: batch::BatchMark::Plain,
        in_flight,
        max_in_flight,
    };
    out[start..start + FRAME_HEADER].copy_from_slice(&encode_frame_header(seal, &header));
    batch_chain_hash(parent, view, first.0, count, body_crc)
}

/// Encodes `header` sealed under `seal`.
pub(crate) fn encode_frame_header(seal: Seal, header: &FrameHeader) -> [u8; FRAME_HEADER] {
    let mut h = [0u8; FRAME_HEADER];
    h[4..8].copy_from_slice(&header.count.to_le_bytes());
    h[8..16].copy_from_slice(&header.first.0.to_le_bytes());
    h[16..24].copy_from_slice(&header.view.to_le_bytes());
    h[24..32].copy_from_slice(&header.parent.to_le_bytes());
    h[32..36].copy_from_slice(&header.body_len.to_le_bytes());
    h[36..40].copy_from_slice(&header.body_crc.to_le_bytes());
    // Bytes 40..44 are flags: padding length in the high half, the
    // control-entry mark (bit 0 group, bit 1 incarnation) for replica frames,
    // or format-5 in-flight counts `(c, k)` in bits 0..8 for single-node logs
    // (all zero at `K = 1`).
    debug_assert!(header.in_flight <= header.max_in_flight);
    debug_assert!(usize::from(header.max_in_flight) < zr_io::MAX_WRITES_IN_FLIGHT);
    debug_assert!(
        header.mark == batch::BatchMark::Plain
            || (header.in_flight == 0 && header.max_in_flight == 0)
    );
    let low = if header.mark.is_control() {
        header.mark.flag_bits()
    } else {
        u32::from(header.in_flight) | (u32::from(header.max_in_flight) << MAX_IN_FLIGHT_SHIFT)
    };
    let flags = (header.pad << PAD_SHIFT) | low;
    h[40..44].copy_from_slice(&flags.to_le_bytes());
    // Nothing is written under a seal whose secret is not known.
    seal_frame_header(&mut h, seal);
    h
}

/// Writes the magic and seal bytes of a 48-byte batch header whose body fields
/// already occupy `h[4..44]`. Used both when encoding a batch and when a spare
/// retry switches a rolling batch between kind 0 and kind 1.
pub(crate) fn seal_frame_header(h: &mut [u8], seal: Seal) {
    debug_assert_eq!(h.len(), FRAME_HEADER);
    if seal.is_reused() {
        h[44..48].copy_from_slice(&seal.magic);
        let check = seal.check_v5(&h[4..48]);
        debug_assert!(check.is_some());
        h[0..4].copy_from_slice(&check.unwrap_or(0).to_le_bytes());
    } else {
        h[0..4].copy_from_slice(&seal.format.frame_magic());
        let check = seal.check(&h[..44]);
        debug_assert!(check.is_some());
        h[44..48].copy_from_slice(&check.unwrap_or(0).to_le_bytes());
    }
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
    /// Control-entry mark in the low 16 flag bits. Always
    /// [`batch::BatchMark::Plain`] in single-node logs and in format 1.
    pub mark: batch::BatchMark,
    /// Number of batches already in flight when this batch began (`c`, 0..=15).
    /// Always 0 in formats 1 to 3 and when `K = 1`.
    pub in_flight: u8,
    /// Maximum writes in flight minus one (`k`, 0..=15). Always 0 in formats 1
    /// to 3 and when `K = 1`.
    pub max_in_flight: u8,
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
    peek_frame_inner(h, seal, false)
}

/// Replica variant of [`peek_frame`] that accepts [`batch::BATCH_FLAG_GROUP`]
/// (bit 0) or [`batch::BATCH_FLAG_INCARNATION`] (bit 1), never both, on
/// single-record frames while continuing to refuse bits 2..=15.
pub(crate) fn peek_frame_replica(h: &[u8], seal: Seal) -> Peek {
    peek_frame_inner(h, seal, true)
}

fn peek_frame_inner(h: &[u8], seal: Seal, allow_group_mark: bool) -> Peek {
    let format = seal.format;
    let len = format.frame_header();
    debug_assert_eq!(h.len(), len);
    if h.iter().all(|b| *b == 0) {
        return Peek::End;
    }
    if seal.is_reused() {
        if h[len - 4..len] != seal.magic {
            return Peek::Bad("not a batch header");
        }
        if seal
            .check_v5(&h[4..len])
            .is_none_or(|check| check != u32_at(h, 0))
        {
            return Peek::Bad("batch header fails its checksum");
        }
    } else {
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
            mark: batch::BatchMark::Plain,
            in_flight: 0,
            max_in_flight: 0,
        },
        Format::V2 | Format::V3 | Format::V5 => {
            let flags = u32_at(h, 40);
            let low = flags & ((1 << PAD_SHIFT) - 1);
            let (mark, in_flight, max_in_flight) = if low == 0 {
                (batch::BatchMark::Plain, 0, 0)
            } else if allow_group_mark && low == batch::BATCH_FLAG_GROUP {
                (batch::BatchMark::Group, 0, 0)
            } else if allow_group_mark && low == batch::BATCH_FLAG_INCARNATION {
                (batch::BatchMark::Incarnation, 0, 0)
            } else if !allow_group_mark && format == Format::V5 && (low & !FLIGHT_LOW_MASK) == 0 {
                let c = (low & IN_FLIGHT_MASK) as u8;
                let k = ((low >> MAX_IN_FLIGHT_SHIFT) & MAX_IN_FLIGHT_MASK) as u8;
                if c > k {
                    return Peek::Wrong("batch header names more writes in flight than its limit");
                }
                (batch::BatchMark::Plain, c, k)
            } else {
                return Peek::Wrong("batch header has flags this version does not know");
            };
            FrameHeader {
                count: u32_at(h, 4),
                first: Lsn(u64_at(h, 8)),
                view: u64_at(h, 16),
                parent: u64_at(h, 24),
                body_len: u32_at(h, 32),
                body_crc: u32_at(h, 36),
                pad: flags >> PAD_SHIFT,
                mark,
                in_flight,
                max_in_flight,
            }
        }
    };
    if header.count == 0 {
        return Peek::Wrong("batch with no records");
    }
    if header.mark.is_control() && header.count != 1 {
        return Peek::Wrong("a marked entry batch must hold one record");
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
        /// For a format-5 batch whose own header passed its seal (e.g. torn
        /// body), its recorded `max_in_flight` (`k = K - 1`).
        max_in_flight: Option<u8>,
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
    /// Batches already in flight when this batch began (`c`, 0..=15).
    pub in_flight: u8,
    /// Maximum writes in flight minus one (`k`, 0..=15).
    pub max_in_flight: u8,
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
    /// A batch whose header and body pass their checksums, and whose
    /// padding, from `padding` to its end, is not zero. Its body is in the
    /// reader's buffer, as a valid batch's is. Damage in the middle of the
    /// log (D401); where it is the last batch, a torn write or damage that
    /// cost nothing the batch holds (D512).
    Padded { batch: Batch, padding: u64 },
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
                max_in_flight: None,
            };
        }
    }
    // The write stopped inside the header, so nothing after it was written
    // either.
    if h[len - 1] == 0 {
        return Torn::Maybe {
            zeros_from: Some(offset + len as u64),
            batch_from: None,
            max_in_flight: None,
        };
    }
    Torn::No
}

/// Whether `h` at `offset` crosses a 512-byte sector boundary with one of the
/// two halves entirely zero (possible only on a write unit below 64 bytes).
pub(crate) fn sector_split_zero(h: &[u8], offset: u64) -> bool {
    let boundary = (offset / SECTOR + 1) * SECTOR;
    if boundary < offset + h.len() as u64 {
        let split = (boundary - offset) as usize;
        return zero(&h[..split]) || zero(&h[split..]);
    }
    false
}

/// What the magic of every batch header starts with: the byte after it is
/// the number of the batch's format.
const FRAME_MAGIC_STEM: [u8; 3] = *b"ZRB";

/// Whether `h`, the bytes where a batch header of `seal`'s format goes,
/// which are not zero and not a valid header, are noise: what a disk that
/// writes in blocks can leave of a unit it was writing when the power went
/// (D510), rather than a header that was written whole and damaged since.
/// They do not start as the magic of a batch of any format does, a later
/// one's too, and with the magic of this one put back their checksum still
/// fails: a header whose magic alone was damaged is not noise.
pub(crate) fn noise(h: &[u8], seal: Seal) -> bool {
    let len = seal.format.frame_header();
    if h.len() < len || h[..FRAME_MAGIC_STEM.len()] == FRAME_MAGIC_STEM {
        return false;
    }
    let mut mended = h[..len].to_vec();
    mended[..4].copy_from_slice(&seal.format.frame_magic());
    seal.check(&mended[..len - 4])
        .is_some_and(|check| check != u32_at(&mended, len - 4))
}

/// Whether `b`, the bytes where a segment header goes, which are not zero
/// and do not decode as one, are noise, as [`noise`] has it for a batch
/// header: they do not start as the magic of a segment of any format does,
/// a later one's too, and with the magic of no format put back do they
/// decode.
pub(crate) fn segment_noise(b: &[u8]) -> bool {
    if b.len() < SEG_HEADER || b[..SEGMENT_MAGIC_STEM.len()] == SEGMENT_MAGIC_STEM {
        return false;
    }
    let mut mended = b[..SEG_HEADER].to_vec();
    !Format::ALL.into_iter().any(|format| {
        mended[..8].copy_from_slice(&format.segment_magic());
        SegHeader::decode(&mended).is_some()
    })
}

/// Whether `b` begins with the 7-byte stem common to all segment headers.
pub(crate) fn segment_magic_stem(b: &[u8]) -> bool {
    b.len() >= SEGMENT_MAGIC_STEM.len() && b[..SEGMENT_MAGIC_STEM.len()] == SEGMENT_MAGIC_STEM
}

/// Whether `b`, in a directory with segment reuse enabled, is noise for
/// segment `seq`: does not start with the segment header stem, and replacing
/// bytes 0..8 with any known format's magic does not decode as a header whose
/// sequence number is `seq`.
pub(crate) fn segment_noise_for(b: &[u8], seq: u64) -> bool {
    if b.len() < SEG_HEADER || segment_magic_stem(b) {
        return false;
    }
    let mut mended = [0u8; SEG_HEADER];
    mended.copy_from_slice(&b[..SEG_HEADER]);
    !Format::ALL.into_iter().any(|format| {
        mended[..8].copy_from_slice(&format.segment_magic());
        SegHeader::decode(&mended).is_some_and(|h| h.seq == seq)
    })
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
                if i + len <= n {
                    let magic_at = if seal.is_reused() { i + len - 4 } else { i };
                    if window[magic_at..magic_at + 4] == seal.magic()
                        && let Peek::Header(h) = peek_frame(&window[i..i + len], *seal)
                        && h.first >= next
                    {
                        return Ok(true);
                    }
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

/// Whether sealed batch headers in `from..size` prove that the hole at position
/// `next` was already durable before a later batch began.
///
/// Scans in offset order without double-counting across chunk boundaries. Any
/// header of formats 1 to 3 at or past `next`, or any header whose `first`
/// equals `next`, is unconditional damage. For format-5 headers with
/// `first > next`, let `seen` be the number of such headers encountered before
/// header `m`: if `m.in_flight <= seen`, then `m` started strictly after the
/// hole was durable (`m - h >= seen + 1 > c_m`), so the hole is damage. At
/// `K = 1` every `in_flight` is `0`, matching [`batch_after`] identically.
pub(crate) fn hole_is_damage(
    file: &dyn File,
    from: u64,
    size: u64,
    next: Lsn,
    seals: &[Seal],
) -> io::Result<bool> {
    let mut seen: usize = 0;
    visit_sealed(file, from, size, next, seals, |seal, h| {
        if h.first == next || seal.format != Format::V5 {
            return true;
        }
        if usize::from(h.in_flight) <= seen {
            return true;
        }
        seen = seen.saturating_add(1);
        false
    })
}

/// The sealed batches an open cuts off after a hole at position `next` that
/// [`hole_is_damage`] took for a torn write: the batch headers in `from..size`
/// that one of `seals` seals and that start past `next`, with the first
/// position the earliest of them holds and the last position the latest holds.
/// `None` when there is none, as there never is with one write in flight.
///
/// Each was begun while the batch at the hole was still in flight, as the
/// count of writes in flight in its header shows, so the log cannot tell
/// whether that batch had been acknowledged and damaged since, or was torn by
/// a crash with these batches written after it; only the batch headers are
/// checked here, not the bodies.
pub(crate) fn sealed_after(
    file: &dyn File,
    from: u64,
    size: u64,
    next: Lsn,
    seals: &[Seal],
) -> io::Result<Option<Discarded>> {
    let mut found: Option<Discarded> = None;
    visit_sealed(file, from, size, next, seals, |_, h| {
        if h.first > next {
            let last = Lsn(h
                .first
                .0
                .saturating_add(u64::from(h.count))
                .saturating_sub(1));
            found = Some(match found {
                None => Discarded {
                    batches: 1,
                    first: h.first,
                    last,
                },
                Some(d) => Discarded {
                    batches: d.batches + 1,
                    first: d.first.min(h.first),
                    last: d.last.max(last),
                },
            });
        }
        false
    })?;
    Ok(found)
}

/// What an open cut off after a hole: see [`sealed_after`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Discarded {
    /// The sealed batches after the hole.
    pub batches: u64,
    /// The first position the earliest of them holds.
    pub first: Lsn,
    /// The last position the latest of them holds.
    pub last: Lsn,
}

/// Visits, in offset order and once each, the batch headers in `from..size`
/// that one of `seals` seals and that start at `next` or past it, until
/// `visit` returns true. Returns whether it did.
fn visit_sealed(
    file: &dyn File,
    from: u64,
    size: u64,
    next: Lsn,
    seals: &[Seal],
    mut visit: impl FnMut(Seal, &FrameHeader) -> bool,
) -> io::Result<bool> {
    const CHUNK: usize = 1 << 20;
    let lens = || seals.iter().map(|s| s.format.frame_header());
    let span = lens().max().unwrap_or(0);
    let shortest = lens().min().unwrap_or(0);
    if shortest == 0 || from >= size {
        return Ok(false);
    }
    let mut buf = vec![0u8; CHUNK + span];
    let mut scanned_to = vec![from; seals.len()];
    let mut at = from;
    while at + shortest as u64 <= size {
        let want = (size - at).min(buf.len() as u64) as usize;
        let mut n = 0usize;
        while n < want {
            let got = file.read_at(at + n as u64, &mut buf[n..want])?;
            if got == 0 {
                break;
            }
            n += got;
        }
        if n < shortest {
            break;
        }
        let window = &buf[..n];
        for i in 0..=n - shortest {
            let abs = at + i as u64;
            for (si, seal) in seals.iter().enumerate() {
                if abs < scanned_to[si] {
                    continue;
                }
                let len = seal.format.frame_header();
                if i + len <= n {
                    scanned_to[si] = abs + 1;
                    let magic_at = if seal.is_reused() { i + len - 4 } else { i };
                    if window[magic_at..magic_at + 4] == seal.magic()
                        && let Peek::Header(h) = peek_frame(&window[i..i + len], *seal)
                        && h.first >= next
                        && visit(*seal, &h)
                    {
                        return Ok(true);
                    }
                }
            }
        }
        if at + n as u64 >= size || n <= span {
            break;
        }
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
    /// The checksum the header of the batch found last to fail its body
    /// checksum stored, and the one the body had, until taken.
    crcs: Option<(u32, u32)>,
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
            crcs: None,
        }
    }

    /// A reader that reads into `buf`, which an earlier reader gave back,
    /// and reads [`READ_AHEAD`] ahead from its first read: for one that reads
    /// segments from end to end, such as the scrub's.
    pub(crate) fn with_buffer(file: Box<dyn File>, seal: Seal, buf: Vec<u8>) -> SegReader {
        SegReader {
            ahead: READ_AHEAD,
            buf,
            ..SegReader::new(file, seal)
        }
    }

    /// The buffer, for the next reader to read into, and the file.
    pub(crate) fn into_parts(self) -> (Box<dyn File>, Vec<u8>) {
        (self.file, self.buf)
    }

    /// The checksum stored for the body of the batch that a scan found to
    /// fail its checksum, and the checksum the body has; `None` once taken.
    pub(crate) fn take_body_crcs(&mut self) -> Option<(u32, u32)> {
        self.crcs.take()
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

    /// Reads `len` bytes starting at `offset` through the read-ahead buffer,
    /// without reading ahead past `limit`. Returns `None` if fewer than `len`
    /// bytes remain in the file.
    pub(crate) fn read_bytes(
        &mut self,
        offset: u64,
        len: usize,
        limit: u64,
    ) -> io::Result<Option<&[u8]>> {
        let (start, n) = self.fill(offset, len, limit)?;
        if n < len {
            return Ok(None);
        }
        Ok(Some(&self.buf[start..start + len]))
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
        let found = crc32c(body);
        if found != header.body_crc {
            self.crcs = Some((header.body_crc, found));
            return Ok(Scan::Bad {
                why: "batch body fails its checksum",
                torn: Torn::Maybe {
                    zeros_from: Some(end),
                    batch_from: None,
                    max_in_flight: (self.format == Format::V5).then_some(header.max_in_flight),
                },
            });
        }
        if !check_body(body, header.count) {
            return Ok(Scan::Bad {
                why: "batch body is not framed records",
                torn: DAMAGED,
            });
        }
        self.body = (start, body_len);
        // The padding was zeros before the batch was written and the batch
        // wrote zeros over it (D401). A crash can still leave a block of it
        // as noise on a disk that writes in blocks, where the padding takes
        // a whole block of a unit larger than the blocks, and a bit of it can
        // rot; the batch is whole either way (D512).
        if !zero(&self.buf[start + body_len..start + whole]) {
            return Ok(Scan::Padded {
                batch: self.batch(&header, end),
                padding: body_at + body_len as u64,
            });
        }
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
            in_flight: header.in_flight,
            max_in_flight: header.max_in_flight,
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

// A replica's log in segments: format 4 (DX15201).
//
// Nothing above this line knows of it, and it asks nothing of `Format`: a
// log on its own writes and accepts what it did. A replica's segment is cut
// into units of `A` bytes. The header owns the first, each frame starts on
// a boundary and is padded to the next, and between frames lie marks, one
// unit each, that say how far the log had been written and synced when
// they were issued. The crate's documentation has the layout; `class_log`
// has the rule that decides, at a start, what of the end of the log is
// kept.

/// The smallest unit of a replica's segment, in bytes.
pub const MIN_UNIT: u32 = 4096;

/// The largest unit of a replica's segment, in bytes: a frame's padding is
/// less than a unit and must fit the 16 bits a batch header has for it.
pub const MAX_UNIT: u32 = 1 << 16;

/// The fewest units a replica's segment has: its header, the mark at the
/// head of a write, a frame of one unit, and the three units kept free
/// after every frame (DX15207).
pub const MIN_SEGMENT_UNITS: u32 = 6;

const REPLICA_MAGIC: [u8; 8] = *b"ZRWAL\0\0\x04";
const MARK_MAGIC: [u8; 4] = *b"ZRM4";
/// The second half of the key a mark is sealed under; the first half is the
/// log's secret.
const MARK_KEY: [u8; 8] = *b"ZRM4seal";
/// The bytes of a mark before its copies of headers.
const MARK_HEAD: usize = 48;
/// One copy of a header in a mark: the unit its frame starts at, then the
/// header as it is on disk.
const MARK_COPY: usize = 4 + FRAME_HEADER;
const MARK_SEAL: usize = 8;

/// What every segment of one replica's log shares: the size of a unit, and
/// the secret its frames and marks are sealed under.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    unit: u32,
    secret: LogSecret,
}

impl Layout {
    /// The layout with units of `unit` bytes, a power of two from
    /// [`MIN_UNIT`] to [`MAX_UNIT`], in the log whose secret is `secret`.
    pub fn new(unit: u32, secret: LogSecret) -> Option<Layout> {
        let fits = unit.is_power_of_two() && (MIN_UNIT..=MAX_UNIT).contains(&unit);
        fits.then_some(Layout { unit, secret })
    }

    /// The size of a unit in bytes.
    pub fn unit(self) -> usize {
        self.unit as usize
    }

    /// How many copies of headers one mark holds.
    pub fn copies(self) -> usize {
        (self.unit() - MARK_HEAD - MARK_SEAL) / MARK_COPY
    }

    /// The units the frame of a batch of `batch_len` bytes takes.
    pub fn frame_units(self, batch_len: usize) -> u32 {
        batch_len.div_ceil(self.unit()) as u32
    }

    /// The seal of the log's frames: that of format 3.
    fn frames(self) -> Seal {
        Seal::new(Format::V3, self.secret)
    }

    /// The seal of a mark whose bytes before the seal are `covered`.
    fn seal_mark(self, covered: &[u8]) -> u64 {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&self.secret.0.to_le_bytes());
        key[8..].copy_from_slice(&MARK_KEY);
        siphash24(&key, covered)
    }
}

/// Whether a write of a frame of `units` units may start at unit `tail` of
/// a segment of `segment` units: the mark at its head, the frame, and three
/// units after it must fit (DX15207).
pub fn frame_fits(tail: u32, units: u32, segment: u32) -> bool {
    u64::from(tail) + u64::from(units) + 4 <= u64::from(segment)
}

/// What the header of a replica's segment says.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReplicaSegment {
    /// The segment's sequence number.
    pub seq: u64,
    /// The position of its first record.
    pub first: Lsn,
    /// Its size in bytes.
    pub size: u64,
    /// The cluster the log belongs to.
    pub cluster_id: u64,
    /// The chain hash of the batch before its first.
    pub prev_chain_hash: u64,
}

impl ReplicaSegment {
    /// Appends the unit that starts the segment (DX15202).
    pub fn encode(&self, layout: Layout, out: &mut Vec<u8>) {
        let start = out.len();
        out.resize(start + layout.unit(), 0);
        let h = &mut out[start..start + SEG_HEADER];
        h[..8].copy_from_slice(&REPLICA_MAGIC);
        h[8..16].copy_from_slice(&self.seq.to_le_bytes());
        h[16..24].copy_from_slice(&self.first.0.to_le_bytes());
        h[24..32].copy_from_slice(&self.size.to_le_bytes());
        h[32..40].copy_from_slice(&self.cluster_id.to_le_bytes());
        h[40..48].copy_from_slice(&self.prev_chain_hash.to_le_bytes());
        h[48..56].copy_from_slice(&layout.secret.0.to_le_bytes());
        h[56..60].copy_from_slice(&layout.unit.to_le_bytes());
        let crc = crc32c(&h[..60]);
        h[60..64].copy_from_slice(&crc.to_le_bytes());
    }

    /// What `unit`, the first unit of a segment, says as the header of a
    /// segment of the log laid out as `layout`. `None` if it is not one:
    /// damaged, lost, or of another log.
    pub fn decode(unit: &[u8], layout: Layout) -> Option<ReplicaSegment> {
        let (header, named, secret) = Self::read(unit)?;
        let ours = named == layout.unit && secret == layout.secret && unit.len() == layout.unit();
        ours.then_some(header)
    }

    /// Whether `unit` is a whole header of format 4 that is not of the log
    /// laid out as `layout`: another log's, or this log's under another
    /// size of unit.
    pub fn foreign(unit: &[u8], layout: Layout) -> bool {
        Self::read(unit).is_some() && Self::decode(unit, layout).is_none()
    }

    /// Decodes a format-4 segment header unit without knowing the log's layout
    /// beforehand, returning `(header, unit_bytes, secret)`.
    pub fn inspect(unit: &[u8]) -> Option<(ReplicaSegment, u32, LogSecret)> {
        Self::read(unit)
    }

    /// The header, the size of a unit it names and the secret it carries.
    fn read(unit: &[u8]) -> Option<(ReplicaSegment, u32, LogSecret)> {
        if unit.len() < SEG_HEADER || unit[..8] != REPLICA_MAGIC {
            return None;
        }
        if crc32c(&unit[..60]) != u32_at(unit, 60) {
            return None;
        }
        let named = u32_at(unit, 56);
        Layout::new(named, LogSecret::PUBLIC)?;
        // The header owns its unit: anything else in it is damage.
        let rest = &unit[SEG_HEADER..unit.len().min(named as usize)];
        if rest.iter().any(|b| *b != 0) {
            return None;
        }
        let header = ReplicaSegment {
            seq: u64_at(unit, 8),
            first: Lsn(u64_at(unit, 16)),
            size: u64_at(unit, 24),
            cluster_id: u64_at(unit, 32),
            prev_chain_hash: u64_at(unit, 40),
        };
        let units = header.size / u64::from(named);
        let sound = header.first.0 >= 1
            && header.size.is_multiple_of(u64::from(named))
            && units >= u64::from(MIN_SEGMENT_UNITS)
            && header.size <= crate::wal::MAX_SEGMENT;
        sound.then_some((header, named, LogSecret(u64_at(unit, 48))))
    }
}

/// Writes the 48 bytes of the header of a batch that says `f`, carries `mark`
/// in the low flag bits, and is followed by `pad` zero bytes after its body,
/// under `seal`.
fn put_frame_header(h: &mut [u8], seal: Seal, f: &BatchHeader, pad: u32, mark: batch::BatchMark) {
    h[0..4].copy_from_slice(&seal.format.frame_magic());
    h[4..8].copy_from_slice(&f.count.to_le_bytes());
    h[8..16].copy_from_slice(&f.first.0.to_le_bytes());
    h[16..24].copy_from_slice(&f.view.to_le_bytes());
    h[24..32].copy_from_slice(&f.parent.to_le_bytes());
    h[32..36].copy_from_slice(&f.body_len.to_le_bytes());
    h[36..40].copy_from_slice(&f.body_crc.to_le_bytes());
    let flags = (pad << PAD_SHIFT) | mark.flag_bits();
    h[40..44].copy_from_slice(&flags.to_le_bytes());
    let check = seal.check(&h[..44]);
    debug_assert!(check.is_some());
    h[44..48].copy_from_slice(&check.unwrap_or(0).to_le_bytes());
}

/// The zero bytes after the body of a frame whose header says `f`.
fn frame_pad(layout: Layout, f: &BatchHeader) -> u32 {
    let unit = layout.unit();
    ((unit - f.len() % unit) % unit) as u32
}

/// Appends the frame a replica's log keeps for `batch`, preserving any
/// [`batch::BatchMark`] (`Plain`, `Group`, or `Incarnation`), sealed under the
/// log's secret, followed by zero padding to the next unit boundary.
pub fn encode_replica_frame_with_mark(
    out: &mut Vec<u8>,
    layout: Layout,
    batch: &[u8],
) -> Result<(BatchHeader, batch::BatchMark), BatchError> {
    let (h, mark) = batch::decode_replica_batch_header_mark(batch)?;
    if batch.len() != h.len() {
        return Err(BatchError("batch is not as long as its header says"));
    }
    let start = out.len();
    let pad = frame_pad(layout, &h);
    out.extend_from_slice(batch);
    out.resize(start + batch.len() + pad as usize, 0);
    put_frame_header(
        &mut out[start..start + FRAME_HEADER],
        layout.frames(),
        &h,
        pad,
        mark,
    );
    Ok((h, mark))
}

/// Appends the frame a replica's log keeps for `batch`, a batch of format
/// 2 as replicas send it: the same header (preserving
/// [`batch::BATCH_FLAG_GROUP`] when set) sealed under the log's secret, the
/// same body, and zero padding to the next unit boundary. The body is not
/// checked. Returns `(header, marked)`. Rejects [`batch::BATCH_FLAG_INCARNATION`];
/// use [`encode_replica_frame_with_mark`] to carry incarnation entries.
pub fn encode_replica_frame_marked(
    out: &mut Vec<u8>,
    layout: Layout,
    batch: &[u8],
) -> Result<(BatchHeader, bool), BatchError> {
    let (h, marked) = batch::decode_replica_batch_header(batch)?;
    if batch.len() != h.len() {
        return Err(BatchError("batch is not as long as its header says"));
    }
    let start = out.len();
    let pad = frame_pad(layout, &h);
    out.extend_from_slice(batch);
    out.resize(start + batch.len() + pad as usize, 0);
    let mark = if marked {
        batch::BatchMark::Group
    } else {
        batch::BatchMark::Plain
    };
    put_frame_header(
        &mut out[start..start + FRAME_HEADER],
        layout.frames(),
        &h,
        pad,
        mark,
    );
    Ok((h, marked))
}

/// Appends the frame a replica's log keeps for `batch`, preserving any
/// group-entry batch mark. Returns what the batch's header says.
pub fn encode_replica_frame(
    out: &mut Vec<u8>,
    layout: Layout,
    batch: &[u8],
) -> Result<BatchHeader, BatchError> {
    encode_replica_frame_marked(out, layout, batch).map(|(h, _)| h)
}

/// What the header at the start of `head` says of a frame of a replica's
/// log, its [`batch::BatchMark`], and the units the frame takes.
fn peek_replica_frame_mark(
    head: &[u8],
    layout: Layout,
) -> Option<(BatchHeader, batch::BatchMark, u32)> {
    let Peek::Header(h) = peek_frame_replica(head.get(..FRAME_HEADER)?, layout.frames()) else {
        return None;
    };
    let header = BatchHeader {
        first: h.first,
        count: h.count,
        view: h.view,
        parent: h.parent,
        body_len: h.body_len,
        body_crc: h.body_crc,
    };
    // A frame ends on a boundary, with less than a unit of padding.
    if h.first.0 == 0 || h.pad != frame_pad(layout, &header) {
        return None;
    }
    Some((header, h.mark, layout.frame_units(header.len())))
}

/// Checks `frame`, every unit of one frame of a replica's log, preserving its
/// [`batch::BatchMark`] (`Plain`, `Group`, or `Incarnation`).
pub fn check_replica_frame_with_mark(
    frame: &[u8],
    layout: Layout,
) -> Option<(BatchHeader, batch::BatchMark)> {
    let (h, mark, units) = peek_replica_frame_mark(frame, layout)?;
    if frame.len() != units as usize * layout.unit() {
        return None;
    }
    let (body, pad) = frame[FRAME_HEADER..].split_at(h.body_len as usize);
    let whole =
        crc32c(body) == h.body_crc && check_body(body, h.count) && pad.iter().all(|b| *b == 0);
    whole.then_some((h, mark))
}

/// Checks `frame`, every unit of one frame of a replica's log: its header
/// seals (accepting [`batch::BATCH_FLAG_GROUP`] on single-record frames), it
/// is as long as the header says, its body passes its checksum and holds its
/// records, and its padding is zero. Returns `(header, marked)`.
pub fn check_replica_frame_marked(frame: &[u8], layout: Layout) -> Option<(BatchHeader, bool)> {
    let (h, mark) = check_replica_frame_with_mark(frame, layout)?;
    match mark {
        batch::BatchMark::Plain => Some((h, false)),
        batch::BatchMark::Group => Some((h, true)),
        batch::BatchMark::Incarnation => None,
    }
}

/// Checks `frame`, every unit of one frame of a replica's log. Returns what
/// the header says.
pub fn check_replica_frame(frame: &[u8], layout: Layout) -> Option<BatchHeader> {
    check_replica_frame_marked(frame, layout).map(|(h, _)| h)
}

/// The batch of format 2 that `frame`, every unit of one whole frame of a
/// replica's log, holds: what was given to [`encode_replica_frame_with_mark`]
/// (or [`encode_replica_frame`]), with any control-entry batch mark preserved.
pub fn replica_frame_batch(frame: &[u8], layout: Layout) -> Option<Vec<u8>> {
    let (h, mark) = check_replica_frame_with_mark(frame, layout)?;
    let mut out = frame[..h.len()].to_vec();
    let plain = Seal::new(Format::V2, LogSecret::PUBLIC);
    put_frame_header(&mut out[..FRAME_HEADER], plain, &h, 0, mark);
    Some(out)
}

/// A copy of a frame's header in a mark, with the frame's place.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HeaderCopy {
    /// The unit of the segment the frame starts at.
    pub unit: u32,
    /// What the frame's header says.
    pub header: BatchHeader,
    /// Control mark carried by the frame (`Plain`, `Group`, or `Incarnation`).
    pub mark: batch::BatchMark,
}

/// A completion mark: one unit between frames which says that, when it was
/// issued, every frame before it up to `through` had been written and
/// synced (DX15010, DX15204).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mark {
    /// The last position the mark vouches for.
    pub through: u64,
    /// The chain hash of the log at `through`; 0 in an open mark.
    pub hash: u64,
    /// Whether the batch at the log's end has lost its header: `through`
    /// is then that batch's first position, how far it reaches is not
    /// known, and neither is the chain hash (DX15214). Only a start writes
    /// such a mark.
    pub open: bool,
    /// The sequence number of the segment the mark lies in.
    pub seq: u64,
    /// The offset of the mark in its segment.
    pub at: u64,
    /// The offset in the segment where the next mark would lie: the end of
    /// the frames written with this mark at their head, the unit after the
    /// mark when it heads none, and the segment's size for the mark that
    /// ends its segment (DX15205, DX15206).
    pub end: u64,
    /// The headers of the frames this mark is the first to cover.
    pub copies: Vec<HeaderCopy>,
}

impl Mark {
    /// Appends the mark's unit. It holds at most [`Layout::copies`] copies.
    pub fn encode(&self, layout: Layout, out: &mut Vec<u8>) {
        debug_assert!(self.copies.len() <= layout.copies());
        let unit = layout.unit();
        let start = out.len();
        out.resize(start + unit, 0);
        let m = &mut out[start..start + unit];
        m[..4].copy_from_slice(&MARK_MAGIC);
        m[4..6].copy_from_slice(&(self.copies.len() as u16).to_le_bytes());
        m[6] = u8::from(self.open);
        m[8..16].copy_from_slice(&self.through.to_le_bytes());
        m[16..24].copy_from_slice(&self.hash.to_le_bytes());
        m[24..32].copy_from_slice(&self.seq.to_le_bytes());
        m[32..40].copy_from_slice(&self.at.to_le_bytes());
        m[40..48].copy_from_slice(&self.end.to_le_bytes());
        for (i, copy) in self.copies.iter().enumerate() {
            let at = MARK_HEAD + i * MARK_COPY;
            m[at..at + 4].copy_from_slice(&copy.unit.to_le_bytes());
            let pad = frame_pad(layout, &copy.header);
            put_frame_header(
                &mut m[at + 4..at + MARK_COPY],
                layout.frames(),
                &copy.header,
                pad,
                copy.mark,
            );
        }
        let seal = layout.seal_mark(&m[..unit - MARK_SEAL]);
        m[unit - MARK_SEAL..].copy_from_slice(&seal.to_le_bytes());
    }

    /// What `unit`, the unit at offset `at` of segment `seq`, says as a
    /// mark. `None` if it is not a whole mark of that place.
    pub fn decode(unit: &[u8], layout: Layout, seq: u64, at: u64) -> Option<Mark> {
        let len = layout.unit();
        if unit.len() != len || unit[..4] != MARK_MAGIC {
            return None;
        }
        if layout.seal_mark(&unit[..len - MARK_SEAL]) != u64_at(unit, len - MARK_SEAL) {
            return None;
        }
        let count = usize::from(u16::from_le_bytes([unit[4], unit[5]]));
        // The one flag there is says the mark is open.
        if unit[6] > 1 || unit[7] != 0 || count > layout.copies() {
            return None;
        }
        let mut mark = Mark {
            through: u64_at(unit, 8),
            hash: u64_at(unit, 16),
            open: unit[6] == 1,
            seq: u64_at(unit, 24),
            at: u64_at(unit, 32),
            end: u64_at(unit, 40),
            copies: Vec::with_capacity(count),
        };
        // A mark that reached another place is no mark there.
        if mark.seq != seq || mark.at != at || !at.is_multiple_of(len as u64) {
            return None;
        }
        let aligned = mark.end.is_multiple_of(len as u64);
        if mark.end <= at || !aligned || (mark.open && mark.hash != 0) {
            return None;
        }
        // No batch holds the last position there is, so no mark vouches
        // for it.
        if mark.through == u64::MAX {
            return None;
        }
        // The frames it copies lie before it, in order.
        let mut from = 1u64;
        for i in 0..count {
            let o = MARK_HEAD + i * MARK_COPY;
            let (header, mark_kind, units) =
                peek_replica_frame_mark(&unit[o + 4..o + MARK_COPY], layout)?;
            let first = u64::from(u32_at(unit, o));
            let end = first + u64::from(units);
            if first < from || end * len as u64 > at {
                return None;
            }
            from = end;
            mark.copies.push(HeaderCopy {
                unit: first as u32,
                header,
                mark: mark_kind,
            });
        }
        let rest = &unit[MARK_HEAD + count * MARK_COPY..len - MARK_SEAL];
        rest.iter().all(|b| *b == 0).then_some(mark)
    }
}

/// What lies on boundaries of a replica's segment, after its header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemKind {
    /// Units that are all zero.
    Zero,
    /// A whole mark.
    Mark(Mark),
    /// A frame whose header seals.
    Frame {
        /// What its header says.
        header: BatchHeader,
        /// Control mark carried by the frame (`Plain`, `Group`, or `Incarnation`).
        mark: batch::BatchMark,
        /// Whether its body and padding pass their checks; true for a body
        /// that was not read.
        whole: bool,
    },
    /// One unit that is not zero and seals as nothing.
    Other,
}

/// One thing on the boundaries of a segment, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The unit it starts at.
    pub at: u32,
    /// The units it takes.
    pub units: u32,
    /// What it is.
    pub kind: ItemKind,
}

/// What one file of a replica's log holds, unit by unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanned {
    /// The sequence number in the file's name.
    pub seq: u64,
    /// The file's length in bytes.
    pub len: u64,
    /// Its length in units, one that is cut short counted.
    pub units: u32,
    /// Its header, if its first unit holds one of this log.
    pub header: Option<ReplicaSegment>,
    /// Whether its first unit is all zero.
    pub blank: bool,
    /// What lies after the first unit, in order.
    pub items: Vec<Item>,
}

impl Scanned {
    /// Whether the file holds nothing but zeros.
    pub fn is_zero(&self) -> bool {
        self.blank && self.items.iter().all(|i| i.kind == ItemKind::Zero)
    }

    /// Whether unit `unit` is zero, or past the end of the file.
    fn zero_at(&self, unit: u32) -> bool {
        self.items
            .iter()
            .find(|i| i.at <= unit && unit < i.at + i.units)
            .is_none_or(|i| i.kind == ItemKind::Zero)
    }

    /// Whether anything that is not zero lies at unit `unit` or after it.
    fn holds_from(&self, unit: u32) -> bool {
        self.items
            .iter()
            .any(|i| i.at + i.units > unit && i.kind != ItemKind::Zero)
    }
}

/// Fills `buf` from offset `at` of a file of `len` bytes; what lies past
/// the end of the file reads as zero.
fn read_unit<E>(
    read: &mut impl FnMut(u64, &mut [u8]) -> Result<(), E>,
    len: u64,
    at: u64,
    buf: &mut [u8],
) -> Result<(), E> {
    let have = len.saturating_sub(at).min(buf.len() as u64) as usize;
    if have > 0 {
        read(at, &mut buf[..have])?;
    }
    buf[have..].fill(0);
    Ok(())
}

/// Reads what lies on the boundaries of file `seq` of a replica's log of
/// segments of `segment_units` units, `len` bytes long, through `read`,
/// which fills a buffer from an offset of the file.
///
/// Every boundary is looked at, to the end of the file: a unit that is
/// zero does not end the search (DX15020). The body of a frame is read and
/// checked if the frame's first position is `bodies_from` or later, and is
/// taken as whole otherwise (DX15050). A frame is one only if it ends
/// within the file and within the segment: a header that claims more is a
/// unit that does not seal, so nothing read from the file sizes a read
/// larger than a segment (DX15238).
pub fn scan_segment<E>(
    layout: Layout,
    segment_units: u32,
    seq: u64,
    len: u64,
    bodies_from: u64,
    read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<Scanned, E> {
    scan_segment_inner(layout, segment_units, seq, len, bodies_from, false, read)
}

/// Lossy variant of [`scan_segment`] that records unit read errors instead of
/// aborting: an unreadable unit 0 yields `header = None, blank = false`, an
/// unreadable unit `at >= 1` yields [`ItemKind::Other`] (upgradable via
/// header copies in a following [`Mark`]), and an unreadable unit inside a
/// multi-unit frame body marks that frame `whole = false`.
#[doc(hidden)]
pub fn scan_segment_lossy<E>(
    layout: Layout,
    segment_units: u32,
    seq: u64,
    len: u64,
    bodies_from: u64,
    read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Scanned {
    match scan_segment_inner(layout, segment_units, seq, len, bodies_from, true, read) {
        Ok(scanned) => scanned,
        Err(_) => unreachable!("lossy segment scan never propagates unit read errors"),
    }
}

fn scan_segment_inner<E>(
    layout: Layout,
    segment_units: u32,
    seq: u64,
    len: u64,
    bodies_from: u64,
    lossy: bool,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<Scanned, E> {
    let unit = layout.unit();
    let units = len.div_ceil(unit as u64).min(u64::from(u32::MAX)) as u32;
    let mut buf = vec![0u8; unit];
    let (mut header, mut blank) = (None, true);
    if units > 0 {
        match read_unit(&mut read, len, 0, &mut buf) {
            Ok(()) => {
                // A header that reached another file is no header there.
                header = ReplicaSegment::decode(&buf, layout).filter(|h| h.seq == seq);
                blank = buf.iter().all(|b| *b == 0);
            }
            Err(_) if lossy => {
                header = None;
                blank = false;
            }
            Err(e) => return Err(e),
        }
    }
    let mut items: Vec<Item> = Vec::new();
    let mut frame = Vec::new();
    let mut at = 1u32;
    while at < units {
        let offset = u64::from(at) * unit as u64;
        match read_unit(&mut read, len, offset, &mut buf) {
            Ok(()) => {}
            Err(_) if lossy => {
                items.push(Item {
                    at,
                    units: 1,
                    kind: ItemKind::Other,
                });
                at += 1;
                continue;
            }
            Err(e) => return Err(e),
        }
        if buf.iter().all(|b| *b == 0) {
            match items.last_mut() {
                Some(Item {
                    kind: ItemKind::Zero,
                    units: run,
                    ..
                }) => *run += 1,
                _ => items.push(Item {
                    at,
                    units: 1,
                    kind: ItemKind::Zero,
                }),
            }
            at += 1;
            continue;
        }
        if let Some(mark) = Mark::decode(&buf, layout, seq, offset) {
            items.push(Item {
                at,
                units: 1,
                kind: ItemKind::Mark(mark),
            });
            at += 1;
            continue;
        }
        let taken = match peek_replica_frame_mark(&buf, layout) {
            Some((header, mark, taken))
                if taken <= units - at && taken <= segment_units.saturating_sub(at) =>
            {
                // Always check the body of incarnation-marked frames even below
                // `bodies_from`: they are single-unit control entries whose body
                // must be parsed at boot, and silent bit-rot in one must report
                // `whole = false` (faulty, repairable) rather than `whole = true`
                // with an unparseable body.
                let mut read_units = 0usize;
                let whole = if header.first.0 < bodies_from && !mark.is_incarnation() {
                    true
                } else if taken == 1 {
                    check_replica_frame_with_mark(&buf, layout).is_some()
                } else {
                    frame.resize(taken as usize * unit, 0);
                    frame[..unit].copy_from_slice(&buf);
                    if lossy {
                        let mut ok = true;
                        for u in 1..taken as usize {
                            let u_off = offset + (u * unit) as u64;
                            let dst = &mut frame[u * unit..(u + 1) * unit];
                            if read_unit(&mut read, len, u_off, dst).is_err() {
                                ok = false;
                                break;
                            }
                            read_units = u + 1;
                        }
                        ok && check_replica_frame_with_mark(&frame, layout).is_some()
                    } else {
                        read_unit(&mut read, len, offset + unit as u64, &mut frame[unit..])?;
                        read_units = taken as usize;
                        check_replica_frame_with_mark(&frame, layout).is_some()
                    }
                };
                let hides_mark = !whole
                    && taken > 1
                    && (1..read_units).any(|u| {
                        let u_off = offset + (u * unit) as u64;
                        Mark::decode(&frame[u * unit..(u + 1) * unit], layout, seq, u_off).is_some()
                    });
                if hides_mark {
                    items.push(Item {
                        at,
                        units: 1,
                        kind: ItemKind::Other,
                    });
                    1
                } else {
                    items.push(Item {
                        at,
                        units: taken,
                        kind: ItemKind::Frame {
                            header,
                            mark,
                            whole,
                        },
                    });
                    taken
                }
            }
            _ => {
                items.push(Item {
                    at,
                    units: 1,
                    kind: ItemKind::Other,
                });
                1
            }
        };
        at += taken;
    }
    Ok(Scanned {
        seq,
        len,
        units,
        header,
        blank,
        items,
    })
}

/// A batch a start keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The position of its first record.
    pub first: u64,
    /// What its header says, from the frame or from a mark's copy; `None`
    /// if neither is left.
    pub header: Option<BatchHeader>,
    /// Control mark carried by the frame (`Plain`, `Group`, or `Incarnation`).
    pub mark: batch::BatchMark,
    /// Whether the frame is whole.
    pub intact: bool,
    /// Which of the files given holds it.
    pub seg: usize,
    /// The unit it starts at.
    pub at: u32,
    /// The units it takes, 0 if they are not known.
    pub units: u32,
}

/// One thing a start does to the files before it reports. Each is made
/// durable before the next begins. `seg` counts the files as they were
/// given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Set the file's length to 0, sync it, remove it, sync the directory.
    Remove {
        /// The file.
        seg: usize,
    },
    /// Set the file's length to `units` units and sync it.
    Shorten {
        /// The file.
        seg: usize,
        /// Its new length in units.
        units: u32,
    },
    /// Write the marks, one unit each from unit `at`, in one write, and
    /// sync.
    Marks {
        /// The file.
        seg: usize,
        /// The unit the first mark goes to.
        at: u32,
        /// The marks.
        marks: Vec<Mark>,
    },
    /// Set the file's length to a segment's size, write zeros from unit
    /// `from` to its end, and sync (DX15021).
    Fill {
        /// The file.
        seg: usize,
        /// The first unit to write zeros to.
        from: u32,
    },
    /// Write the file's header again: it is lost.
    Header {
        /// The file.
        seg: usize,
        /// The position of the segment's first record.
        first: u64,
        /// The chain hash of the batch before it.
        prev_chain_hash: u64,
    },
}

/// What a start makes of a replica's log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classed {
    /// The batches kept, in order.
    pub batches: Vec<Kept>,
    /// What the start does before it reports them, in order.
    pub steps: Vec<Step>,
    /// The last position of the log, if any is known. When the last batch
    /// has lost its header this is its first position.
    pub last: Option<u64>,
    /// The chain hash at `last`, if it is known.
    pub hash: Option<u64>,
    /// Whether the last batch kept has lost its header and nothing says
    /// where it ends: nothing can be appended until it is written again.
    pub open: bool,
    /// Where the next write goes once the steps are done: a file and a
    /// unit in it. `None` when no file holds anything of the log, or the
    /// log ends in the mark that ends its segment: the next write starts
    /// a segment.
    pub tail: Option<(usize, u32)>,
    /// The file of zeros after the log that is kept for the next segment.
    pub prepared: Option<usize>,
    /// The files after the file of an open end that hold anything. They
    /// stay as they are, and no batch of theirs is kept: the repair that
    /// closes the end looks at them again.
    pub beyond: Vec<usize>,
    /// Whether the units show that the last batch kept past the floor is
    /// one batch at its own first position, and that no batch answered
    /// is missing after it. Where they do not, a start reports no
    /// superblock.
    pub shown: bool,
}

/// What a start knows of a replica's log beside its files: what the
/// superblock it trusts says, if it trusts one.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Anchor {
    /// The last position released: the log starts after it. 0 beside a
    /// superblock that is not trusted.
    pub base: u64,
    /// The chain hash at `base`, beside a superblock that is trusted.
    pub base_hash: Option<u64>,
    /// The position the log was committed through, and the chain hash
    /// there, beside a superblock that is trusted and not recovering.
    pub commit: Option<(u64, u64)>,
}

/// Files that no crash and no single fault leave behind: a start that
/// finds them does not guess.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Unsound(pub &'static str);

impl fmt::Display for Unsound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a replica's log is not one a crash leaves: {}", self.0)
    }
}

/// The log as a start gathers it, file by file.
#[derive(Clone, Default)]
struct Walk {
    batches: Vec<Kept>,
    /// The last position held so far, and the chain hash there.
    pos: Option<u64>,
    hash: Option<u64>,
    /// The units since the last frame or mark that hold neither: where a
    /// frame whose header is lost lies, if positions turn out missing.
    loose: Option<(usize, u32, u32)>,
    /// Whether those units are more than one run.
    split: bool,
    /// How many of those units are not zero.
    stray: u32,
    /// Whether the last batch kept has lost its header and nothing after
    /// it says where it ends: `pos` is then its first position.
    open: bool,
    /// The length of a segment, in bytes.
    size: u64,
    /// The position the log starts after, and the chain hash there where
    /// the superblock that says so is trusted.
    floor: u64,
    floor_hash: Option<u64>,
    /// The file in which the walk took its position from the floor.
    floored: Option<usize>,
    /// Whether the last whole mark ended its segment: what follows it in
    /// its file is not of the log.
    closed: bool,
    /// Whether the last thing taken was a whole mark.
    marked: bool,
    /// Whether an open mark joined the positions before the batch it names
    /// to that batch, the last kept: it is then not one batch at its own
    /// first position.
    merged: bool,
}

impl Walk {
    fn new(size: u64, anchor: &Anchor) -> Self {
        Walk {
            size,
            floor: anchor.base,
            floor_hash: anchor.base_hash,
            ..Walk::default()
        }
    }

    /// Takes note of units that hold no frame and no mark; `stray` if they
    /// are not zero.
    fn pass(&mut self, seg: usize, at: u32, units: u32, stray: bool) {
        self.marked = false;
        if self.closed {
            return;
        }
        if stray {
            self.stray = self.stray.saturating_add(units);
        }
        match self.loose {
            Some((s, a, n)) if s == seg && a + n == at => self.loose = Some((s, a, n + units)),
            Some(_) => self.split = true,
            None => self.loose = Some((seg, at, units)),
        }
    }

    fn settle(&mut self) {
        self.loose = None;
        self.split = false;
        self.stray = 0;
    }

    /// The positions up to `upto` that nothing kept so far holds are those
    /// of frames whose headers are lost: one batch is kept for them.
    /// Positions at or below the floor were released, and need no unit.
    fn lost(&mut self, upto: u64) -> Result<(), Unsound> {
        let Some(pos) = self.pos else {
            return Ok(());
        };
        if upto <= pos {
            return Ok(());
        }
        // An open batch reaches as far as what follows it says.
        if !self.open {
            match self.loose {
                Some((seg, at, units)) => self.batches.push(Kept {
                    first: pos + 1,
                    header: None,
                    mark: batch::BatchMark::Plain,
                    intact: false,
                    seg,
                    at,
                    units: if self.split { 0 } else { units },
                }),
                None if upto <= self.floor => {}
                None => return Err(Unsound("positions are missing where no unit holds them")),
            }
        }
        self.pos = Some(upto);
        self.hash = if upto == self.floor {
            self.floor_hash
        } else {
            None
        };
        self.open = false;
        self.merged = false;
        self.settle();
        Ok(())
    }

    /// The units passed over hold a batch whose header is lost, the last
    /// of the log so far: nothing says where it ends.
    fn lost_open(&mut self) -> Result<(), Unsound> {
        if let (Some(pos), false) = (self.pos, self.open) {
            // No batch holds the last position there is.
            if pos >= u64::MAX - 1 {
                return Err(Unsound("a batch lies after the last position there is"));
            }
            self.lost(pos + 1)?;
            self.hash = None;
            self.open = true;
        }
        Ok(())
    }

    /// Before the first whole item of a log whose start no header says,
    /// units that are not zero hold the positions from the floor to the
    /// one that item tells, `p`, where `p` is past the position after the
    /// floor: the walk takes its position from the floor.
    fn floor(&mut self, p: u64) {
        if self.pos.is_none() && self.stray > 0 && p.saturating_sub(1) > self.floor {
            self.pos = Some(self.floor);
            self.hash = self.floor_hash;
            self.floored = self.loose.map(|(seg, ..)| seg);
        }
    }

    /// Keeps a frame whose header is known.
    fn frame(
        &mut self,
        seg: usize,
        item: &Item,
        header: &BatchHeader,
        mark: batch::BatchMark,
        whole: bool,
    ) -> Result<(), Unsound> {
        if self.closed {
            return Ok(());
        }
        let first = header.first.0;
        // A whole mark says where the next write starts; any frame whose
        // position regresses or skips past a marked or gapless boundary is
        // loose (for example from a misdirected write or lost fill).
        if let Some(pos) = self.pos
            && (first <= pos
                || (!self.open
                    && (self.marked || self.loose.is_none())
                    && first > pos.max(self.floor).saturating_add(1)))
        {
            self.pass(seg, item.at, item.units, true);
            return Ok(());
        }
        self.marked = false;
        self.floor(first);
        self.lost(first - 1)?;
        self.batches.push(Kept {
            first,
            header: Some(*header),
            mark,
            intact: whole,
            seg,
            at: item.at,
            units: item.units,
        });
        self.pos = Some(header.last().0);
        self.hash = Some(batch::batch_header_hash_for(header, mark));
        self.open = false;
        self.merged = false;
        self.settle();
        Ok(())
    }

    /// Takes what a whole mark says of the log before it.
    fn mark(&mut self, mark: &Mark) -> Result<(), Unsound> {
        if self.closed {
            return Ok(());
        }
        self.floor(mark.through.saturating_add(1));
        match self.pos {
            Some(pos) if mark.open => {
                // The batch at `through` has no header and is the last.
                if mark.through > pos {
                    let first = if self.open { pos } else { pos + 1 };
                    self.lost(mark.through)?;
                    self.hash = None;
                    self.open = true;
                    self.merged = mark.through > first;
                }
            }
            Some(pos) if mark.through > pos => {
                self.lost(mark.through)?;
                self.hash = Some(mark.hash);
            }
            Some(pos) if mark.through == pos => {
                self.hash = self.hash.or(Some(mark.hash));
                self.open = false;
                self.merged = false;
            }
            Some(_) => {}
            None if mark.open => {}
            None => {
                self.pos = Some(mark.through);
                self.hash = Some(mark.hash);
            }
        }
        self.settle();
        if mark.end >= self.size {
            self.closed = true;
        }
        self.marked = true;
        Ok(())
    }

    /// Enters a file whose header, if it has one, says where it starts.
    /// Without one, the units at its start may hold what the file before
    /// left loose.
    fn enter(&mut self, header: Option<&ReplicaSegment>) -> Result<(), Unsound> {
        self.closed = false;
        self.marked = false;
        let Some(h) = header else {
            return Ok(());
        };
        // A header is a whole item too: before the first, units that are
        // not zero in the files before hold the positions from the floor.
        self.floor(h.first.0);
        let before = h.first.0 - 1;
        match self.pos {
            Some(pos) if before < pos => {
                return Err(Unsound("a segment starts before the one before it ends"));
            }
            Some(pos) if before > pos || self.open => {
                self.lost(before)?;
                self.open = false;
                self.hash = Some(h.prev_chain_hash);
            }
            Some(_) => self.hash = self.hash.or(Some(h.prev_chain_hash)),
            None => {
                self.pos = Some(before);
                self.hash = Some(h.prev_chain_hash);
            }
        }
        self.settle();
        Ok(())
    }

    /// Whether a frame whose header says `header` is the next of the log.
    /// After a batch whose end is not known nothing can be shown to be.
    fn chains(&self, header: &BatchHeader) -> bool {
        !self.open
            && self.pos.is_none_or(|pos| header.first.0 == pos + 1)
            && self.hash.is_none_or(|hash| header.parent == hash)
    }

    /// Whether a file whose header says `header` starts where the log
    /// reaches.
    fn follows(&self, header: &ReplicaSegment) -> bool {
        self.pos
            .is_some_and(|pos| header.first.0.checked_sub(1) == Some(pos))
            && self.hash.is_none_or(|hash| hash == header.prev_chain_hash)
    }

    /// Keeps everything in `items`: they lie before a whole mark, or in a
    /// segment found short, and every frame among them had completed or
    /// was whole when a start kept it (points 1 of DX15011, DX15013).
    fn all(&mut self, seg: usize, items: &[Item]) -> Result<(), Unsound> {
        for item in items {
            match &item.kind {
                ItemKind::Frame {
                    header,
                    mark,
                    whole,
                } => self.frame(seg, item, header, *mark, *whole)?,
                ItemKind::Mark(mark) => self.mark(mark)?,
                ItemKind::Zero | ItemKind::Other => {
                    self.pass(seg, item.at, item.units, item.kind == ItemKind::Other);
                }
            }
        }
        Ok(())
    }

    /// A batch without a header whose first position is at or below the
    /// floor and whose end is above it is kept from the position after the
    /// floor.
    fn relabel(&mut self) {
        let count = self.batches.len();
        for i in 0..count {
            let b = &self.batches[i];
            if b.header.is_some() || b.first > self.floor {
                continue;
            }
            let end = match self.batches.get(i + 1) {
                Some(next) => next.first - 1,
                None if self.open => u64::MAX,
                None => self.pos.unwrap_or(0),
            };
            if end > self.floor {
                self.batches[i].first = self.floor + 1;
                if self.open && i + 1 == count {
                    self.pos = Some(self.floor + 1);
                }
            }
        }
    }
}

/// The items of a file with the frames whose headers are lost put back
/// from the copies the file's marks hold: each is a frame that is not
/// whole, in the units its copy names.
fn with_copies(scan: &Scanned, layout: Layout) -> Vec<Item> {
    let mut copies: BTreeMap<u32, (BatchHeader, batch::BatchMark)> = BTreeMap::new();
    for item in &scan.items {
        if let ItemKind::Mark(mark) = &item.kind {
            copies.extend(mark.copies.iter().map(|c| (c.unit, (c.header, c.mark))));
        }
    }
    if copies.is_empty() {
        return scan.items.clone();
    }
    let mut out: Vec<Item> = Vec::with_capacity(scan.items.len());
    // Units before this one are spoken for.
    let mut done = 1u32;
    for item in &scan.items {
        let end = item.at + item.units;
        if end <= done {
            continue;
        }
        if !matches!(item.kind, ItemKind::Zero | ItemKind::Other) {
            if let ItemKind::Frame { header, mark, .. } = &item.kind
                && let Some(&(ch, cm)) = copies.get(&item.at)
                && (ch, cm) != (*header, *mark)
            {
                let units = layout.frame_units(ch.len());
                out.push(Item {
                    at: item.at,
                    units,
                    kind: ItemKind::Frame {
                        header: ch,
                        mark: cm,
                        whole: false,
                    },
                });
                done = done.max(item.at + units);
                continue;
            }
            out.push(item.clone());
            done = done.max(end);
            continue;
        }
        let mut at = item.at.max(done);
        while at < end {
            let next = copies.range(at..end).next().map(|(u, h)| (*u, *h));
            let upto = next.map_or(end, |(u, _)| u);
            if upto > at {
                out.push(Item {
                    at,
                    units: upto - at,
                    kind: item.kind.clone(),
                });
            }
            let Some((unit, (header, mark))) = next else {
                break;
            };
            let units = layout.frame_units(header.len());
            out.push(Item {
                at: unit,
                units,
                kind: ItemKind::Frame {
                    header,
                    mark,
                    whole: false,
                },
            });
            at = unit + units;
            done = at;
        }
    }
    out
}

/// How many whole marks for the end of the log, at position `pos`, stand
/// one after the other at the very end of what is kept of a file, which
/// ends before unit `end`: two at most are counted (DX15211).
fn end_marks(items: &[Item], end: u32, unit: u64, walk: &Walk) -> usize {
    let mut have = 0;
    let mut next = end;
    for item in items.iter().rev().filter(|i| i.at < end) {
        match &item.kind {
            ItemKind::Mark(m)
                if item.at + 1 == next
                    && Some(m.through) == walk.pos
                    && m.open == walk.open
                    && m.end == m.at + unit =>
            {
                have += 1;
                next = item.at;
                if have == 2 {
                    break;
                }
            }
            _ => break,
        }
    }
    have
}

/// The marks a start writes from unit `at` of file `seq`: `count` of them
/// or more, as many as it takes to hold `copies`, each for the log's end.
fn start_marks(
    layout: Layout,
    seq: u64,
    at: u32,
    count: usize,
    walk: &Walk,
    copies: &[HeaderCopy],
) -> Vec<Mark> {
    let unit = layout.unit() as u64;
    let count = count.max(copies.len().div_ceil(layout.copies()));
    let mut chunks = copies.chunks(layout.copies());
    (0..count as u64)
        .map(|i| Mark {
            through: walk.pos.unwrap_or(0),
            hash: if walk.open { 0 } else { walk.hash.unwrap_or(0) },
            open: walk.open,
            seq,
            at: (u64::from(at) + i) * unit,
            end: (u64::from(at) + i + 1) * unit,
            copies: chunks.next().map_or_else(Vec::new, <[HeaderCopy]>::to_vec),
        })
        .collect()
}

/// The step that writes a lost header again, for each file up to `upto`,
/// the log's last, whose header is lost, where the position the file
/// starts at and the chain hash before it are known (DX15218).
fn lost_headers(
    segs: &[Scanned],
    upto: usize,
    walk: &Walk,
    entered: &[(Option<u64>, Option<u64>)],
) -> Vec<Step> {
    let mut steps = Vec::new();
    for (seg, scan) in segs.iter().enumerate().take(upto + 1) {
        if scan.units == 0 || scan.header.is_some() {
            continue;
        }
        let first = walk.batches.iter().find(|b| b.seg == seg);
        let known = match (first, entered.get(seg)) {
            (Some(b), at) => match (b.header, at) {
                (Some(h), _) => Some((h.first.0, h.parent)),
                // A batch without a header starts the file where the walk
                // stood as it entered the file only where that is the
                // batch's first position. Where a run of units left loose
                // before the file ends inside it, the batch starts later:
                // nothing is written then, and a later start, once the run
                // is whole, writes the header.
                (None, Some((Some(pos), Some(hash)))) if pos.checked_add(1) == Some(b.first) => {
                    Some((b.first, *hash))
                }
                _ => None,
            },
            // No batch lies in it: it is the log's last file, and the next
            // batch written is its first.
            (None, _) if seg == upto && !walk.open => {
                walk.pos.zip(walk.hash).map(|(pos, hash)| (pos + 1, hash))
            }
            (None, _) => None,
        };
        if let Some((first, prev_chain_hash)) = known {
            steps.push(Step::Header {
                seg,
                first,
                prev_chain_hash,
            });
        }
    }
    steps
}

/// Decides, at a start, what a replica's log holds: the rule for the tail
/// of the log (DX15011, with DX15012 to DX15015).
///
/// `segs` are the files of the log in the order of their sequence
/// numbers, each as [`scan_segment`] read it, the files after the log's
/// last segment included; a segment is `segment_units` units long.
///
/// Let M be the last whole mark, and U the unit its `end` names, where the
/// next mark would lie; for the mark that ends its segment, U is the unit
/// after the next file's header. Then:
///
/// 1. Everything before M is kept. A frame there had completed: one that
///    fails, or has lost its header, is kept as not intact.
/// 2. The frames between M and U are the write M heads. If U is zero no
///    later write became durable and none of them was acknowledged: the
///    whole ones that chain on are kept, up to the first thing that is not
///    whole. If U is not zero a write was issued there, which happens only
///    after M's write returned: they are all kept, as under 1.
/// 3. From U on, when U is not zero, whole frames that chain on are kept
///    wherever they lie; a unit between them that does not seal was a
///    mark.
///
/// Everything after what is kept is cleared the way a cut is made: the
/// file is shortened, a mark for the end is written, in two units, and the
/// file is made long again and filled with zeros. A mark is also written
/// where nothing is cleared and whole frames stand that no mark covers. A
/// file found shorter than a segment is a cut or a clearing that did not
/// finish: everything that seals in it is kept, what does not seal at its
/// end was the mark being written, and the start finishes from there.
///
/// Where no whole mark is left, the start of the log stands for M, and U
/// is the unit after the first file's header (DX15208). Files after the
/// one that holds U are removed unless they are zero (DX15209).
///
/// This is the rule beside no superblock a start can trust: see
/// [`class_log_with`].
pub fn class_log(layout: Layout, segment_units: u32, segs: &[Scanned]) -> Result<Classed, Unsound> {
    class_log_with(layout, segment_units, segs, &Anchor::default())
}

/// [`class_log`] beside what the superblock a start trusts says of the log
/// (`anchor`), with the rules that need it:
///
/// - Before the first whole item of a log whose first header is lost,
///   units that are not zero hold the positions from the base to that
///   item, as one batch without a header. A batch without a header that
///   reaches past the base is kept from the position after it.
/// - A run of units without a header goes on across a file whose header
///   is lost.
/// - Point 3 goes on into the files after U's, and runs from the file
///   after U's where U is zero.
/// - Where what is kept ends before the commit point, a whole frame at
///   the commit point, with its chain hash, is kept with the whole frames
///   that chain into it, and the positions before them are one batch
///   without a header; the walk goes on after it as point 3 does. Without
///   such a frame, the units after what is kept are one batch without a
///   header, open.
/// - Where the log ends open, nothing is cleared and no file after it is
///   removed: a start writes nothing but a lost segment header.
/// - `shown` says whether the units show the last batch kept to be one
///   batch at its own first position, and no batch answered to be missing
///   after it.
pub fn class_log_with(
    layout: Layout,
    segment_units: u32,
    segs: &[Scanned],
    anchor: &Anchor,
) -> Result<Classed, Unsound> {
    let unit = layout.unit() as u64;
    let size = u64::from(segment_units) * unit;
    if segs
        .windows(2)
        .any(|w| w[0].seq.checked_add(1) != Some(w[1].seq))
    {
        return Err(Unsound("a file of the log is missing"));
    }
    if segs.iter().any(|s| s.len > size) {
        return Err(Unsound("a file is longer than a segment"));
    }
    let sanitized = sanitize_misplaced_frames(segs, size);
    let segs = sanitized.as_slice();
    // A file without a byte is what a removal left behind.
    let mut removed: Vec<usize> = (0..segs.len()).filter(|i| segs[*i].units == 0).collect();
    let live = |i: usize| segs[i].units > 0;
    // The file after the log's last is kept for the next segment if it is
    // a whole segment of zeros (DX15215).
    let ready = |i: usize| segs.get(i).is_some_and(|s| s.len == size && s.is_zero());
    let mut walk = Walk::new(size, anchor);
    let mut entered = vec![(None, None); segs.len()];

    if let Some(short) = (0..segs.len()).find(|i| live(*i) && segs[*i].len < size) {
        // A cut and a clearing remove the files after the one they
        // shorten before they shorten it: what lies in a later file now
        // is not of the log.
        let items = with_copies(&segs[short], layout);
        let sealed = |i: &&Item| matches!(i.kind, ItemKind::Frame { .. } | ItemKind::Mark(_));
        let Some(end) = items.iter().rev().find(sealed).map(|i| i.at + i.units) else {
            // Nothing of the log is in it: it goes, and the files before
            // it are the log.
            let mut classed = class_log_with(layout, segment_units, &segs[..short], anchor)?;
            let mut steps: Vec<Step> = (short..segs.len())
                .rev()
                .map(|seg| Step::Remove { seg })
                .collect();
            steps.append(&mut classed.steps);
            classed.steps = steps;
            return Ok(classed);
        };
        // Everything in a file found short had completed or was kept whole.
        let mut covered = 0;
        for seg in (0..=short).filter(|i| live(*i)) {
            walk.enter(segs[seg].header.as_ref())?;
            entered[seg] = (walk.pos, walk.hash);
            if seg < short {
                walk.all(seg, &with_copies(&segs[seg], layout))?;
                continue;
            }
            for item in items.iter().filter(|i| i.at < end) {
                walk.all(seg, std::slice::from_ref(item))?;
                if matches!(item.kind, ItemKind::Mark(_)) {
                    covered = walk.batches.len();
                }
            }
        }
        walk.relabel();
        let shown = !walk.merged && shown_last(&walk, segs, None);
        floored(&walk, &mut entered);
        let prepared = ready(short + 1).then_some(short + 1);
        removed.extend((short + 1..segs.len()).filter(|i| live(*i) && Some(*i) != prepared));
        removed.sort_unstable();
        let mut steps: Vec<Step> = removed
            .iter()
            .rev()
            .map(|seg| Step::Remove { seg: *seg })
            .collect();
        if segs[short].len != u64::from(end) * unit {
            steps.push(Step::Shorten {
                seg: short,
                units: end,
            });
        }
        let copies = copies_of(&walk.batches[covered..], short);
        let target = (segment_units.saturating_sub(end) as usize).min(2);
        let need = target.saturating_sub(end_marks(&items, end, unit, &walk));
        let marks = if need > 0 {
            start_marks(layout, segs[short].seq, end, need, &walk, &copies)
        } else {
            Vec::new()
        };
        let tail = end + marks.len() as u32;
        if tail > segment_units {
            return Err(Unsound("no room is left for the mark of the log's end"));
        }
        if !marks.is_empty() {
            steps.push(Step::Marks {
                seg: short,
                at: end,
                marks,
            });
        }
        steps.push(Step::Fill {
            seg: short,
            from: tail,
        });
        steps.extend(lost_headers(segs, short, &walk, &entered));
        return Ok(Classed {
            batches: walk.batches,
            steps,
            last: walk.pos,
            hash: walk.hash,
            open: walk.open,
            tail: (tail < segment_units).then_some((short, tail)),
            prepared,
            beyond: Vec::new(),
            shown,
        });
    }

    // M, the last whole mark: the file that holds it and the unit it is at.
    let last_mark = (0..segs.len()).rev().find_map(|seg| {
        segs[seg].items.iter().rev().find_map(|i| match &i.kind {
            ItemKind::Mark(m) => Some((seg, i.at, m)),
            _ => None,
        })
    });
    let Some(first_live) = (0..segs.len()).find(|i| live(*i)) else {
        let steps = removed
            .iter()
            .rev()
            .map(|seg| Step::Remove { seg: *seg })
            .collect();
        return Ok(Classed {
            batches: Vec::new(),
            steps,
            last: None,
            hash: None,
            open: false,
            tail: None,
            prepared: None,
            beyond: Vec::new(),
            shown: true,
        });
    };
    let (ms, m_at, mark) = match last_mark {
        Some((seg, at, m)) => (seg, at, Some(m)),
        None => (first_live, 0, None),
    };
    // Point 1: everything before M.
    for seg in (0..=ms).filter(|i| live(*i)) {
        walk.enter(segs[seg].header.as_ref())?;
        entered[seg] = (walk.pos, walk.hash);
        let items = with_copies(&segs[seg], layout);
        let before = items.iter().filter(|i| seg < ms || i.at < m_at);
        for item in before {
            walk.all(seg, std::slice::from_ref(item))?;
        }
    }
    if let Some(m) = mark {
        walk.mark(m)?;
    }
    let covered = walk.batches.len();
    // U: the file and the unit.
    let closes = mark.is_some_and(|m| m.end >= size);
    let (us, uu) = match mark {
        Some(_) if closes => (ms + 1, 1),
        Some(m) => (ms, (m.end / unit) as u32),
        None => (ms, 1),
    };
    let u_zero = segs.get(us).is_none_or(|s| s.zero_at(uu));
    let between = segs[ms]
        .items
        .iter()
        .filter(|i| mark.is_some() && !closes && i.at > m_at && i.at < uu);
    // Where what is kept ends: a file and a unit.
    let mut end = (ms, m_at + 1);
    // The batch point 2 keeps open from the units of the write M heads.
    let mut by_head = None;
    if u_zero {
        // Point 2, U zero: nothing between M and U was acknowledged.
        for item in between {
            match &item.kind {
                ItemKind::Frame {
                    header,
                    mark,
                    whole: true,
                } if walk.chains(header) => {
                    walk.frame(ms, item, header, *mark, true)?;
                    end = (ms, item.at + item.units);
                }
                _ => break,
            }
        }
    } else {
        // Point 2, U not zero: the write M heads had returned.
        let mut frames = false;
        for item in between {
            frames = true;
            walk.all(ms, std::slice::from_ref(item))?;
        }
        if frames {
            // What is left unsealed there is a frame whose header is lost.
            if walk.loose.is_some() {
                let count = walk.batches.len();
                walk.lost_open()?;
                if walk.batches.len() > count {
                    by_head = Some(count);
                }
            }
            end = (ms, uu);
        }
        walk.settle();
    }
    // Point 3: whole frames that chain on, wherever they lie from U, or
    // from the file after U's where U is zero.
    if !walk.open {
        let (from_seg, from_unit) = if u_zero { (us + 1, 1) } else { (us, uu) };
        if let Some(kept) = chain_on(&mut walk, segs, &mut entered, ms, from_seg, from_unit)? {
            end = kept;
        }
    }
    // The commit point of a superblock that is trusted and not recovering
    // is a sealed statement.
    if let Some((c, hc)) = anchor.commit
        && c > walk.pos.unwrap_or(walk.floor).max(walk.floor)
    {
        let inside = end.0.max(ms);
        let mut trial = walk.clone();
        let mut tried = entered.clone();
        match commit_claim(&mut trial, segs, &mut tried, inside, end, (c, hc)) {
            Ok(Some(kept)) => {
                walk = trial;
                entered = tried;
                end = kept;
            }
            Ok(None) if !walk.open => {
                if let Some(open) = open_after(&mut walk, segs, end, false) {
                    end = open;
                }
            }
            Ok(None) | Err(_) => {}
        }
    }
    // An open mark at or below a trusted base, with units that are not
    // zero after it: the log's end is the base, cleared from that mark's
    // unit.
    if let Some(m) = mark
        && m.open
        && m.through <= walk.floor
        && anchor.commit.is_some()
        && !walk.open
        && walk.pos.is_none_or(|pos| pos <= walk.floor)
        && segs[ms].holds_from(m_at + 1)
    {
        walk.pos = Some(walk.floor);
        walk.hash = walk.floor_hash;
        end = (ms, m_at);
    }
    walk.relabel();
    // A whole frame after what is kept that cannot be the next append
    // shows that a batch answered is missing: the superblock is not
    // reported, and nothing past what is kept is written.
    let withheld = stray_frame(&walk, segs, end);
    if withheld
        && !walk.open
        && let Some(open) = open_after(&mut walk, segs, end, true)
    {
        end = open;
        walk.relabel();
    }
    let shown = !withheld && !walk.merged && shown_last(&walk, segs, by_head.map(|b| (b, ms, uu)));
    floored(&walk, &mut entered);
    let (ks, ke) = end;
    if walk.open {
        // The log ends open: nothing is cleared, and the files after it
        // stay for the repair that closes it.
        let after = ks + 1;
        let prepared = ready(after).then_some(after);
        let beyond: Vec<usize> = (after..segs.len())
            .filter(|i| live(*i) && Some(*i) != prepared)
            .collect();
        let mut steps: Vec<Step> = removed
            .iter()
            .rev()
            .map(|seg| Step::Remove { seg: *seg })
            .collect();
        steps.extend(lost_headers(segs, ks, &walk, &entered));
        return Ok(Classed {
            batches: walk.batches,
            steps,
            last: walk.pos,
            hash: walk.hash,
            open: true,
            tail: None,
            prepared,
            beyond,
            shown,
        });
    }
    let uncovered = walk.batches.len() > covered;
    // The log ends in the mark that ends its segment: what lies after that
    // mark in its file is left alone, and the next write starts a segment.
    let closed = closes && !uncovered && ks == ms;
    let nothing = mark.is_none() && walk.batches.is_empty();
    // What is not kept is cleared: whatever is not zero after the end of
    // what is kept, and the rest of the write M heads where not all of it
    // is kept, zero or not, since M's `end` then points past the end of
    // the log as a mark's does after a cut (DX15213).
    let past = mark.is_some() && !closes && ks == ms && ke < uu;
    let clear = !closed && !nothing && (past || segs[ks].holds_from(ke));
    // Files after the log go, highest first, but a whole segment of zeros
    // right after it, which is kept for the next segment.
    let after = if nothing { ks } else { ks + 1 };
    let prepared = ready(after).then_some(after);
    removed.extend((after..segs.len()).filter(|i| live(*i) && Some(*i) != prepared));
    removed.sort_unstable();
    let mut steps: Vec<Step> = removed
        .iter()
        .rev()
        .map(|seg| Step::Remove { seg: *seg })
        .collect();
    if nothing {
        return Ok(Classed {
            batches: Vec::new(),
            steps,
            last: walk.pos,
            hash: walk.hash,
            open: false,
            tail: None,
            prepared,
            beyond: Vec::new(),
            shown,
        });
    }
    let target = (segment_units.saturating_sub(ke) as usize).min(2);
    let need = match (clear, uncovered) {
        (true, _) => target.saturating_sub(end_marks(&segs[ks].items, ke, unit, &walk)),
        (false, true) => 1,
        (false, false) => 0,
    };
    let copies = copies_of(&walk.batches[covered..], ks);
    let marks = if need > 0 {
        start_marks(layout, segs[ks].seq, ke, need, &walk, &copies)
    } else {
        Vec::new()
    };
    let tail = ke + marks.len() as u32;
    if tail > segment_units {
        return Err(Unsound("no room is left for the mark of the log's end"));
    }
    if clear {
        steps.push(Step::Shorten { seg: ks, units: ke });
    }
    if !marks.is_empty() {
        steps.push(Step::Marks {
            seg: ks,
            at: ke,
            marks,
        });
    }
    if clear {
        steps.push(Step::Fill {
            seg: ks,
            from: tail,
        });
    }
    steps.extend(lost_headers(segs, ks, &walk, &entered));
    Ok(Classed {
        batches: walk.batches,
        steps,
        last: walk.pos,
        hash: walk.hash,
        open: walk.open,
        tail: (!closed && tail < segment_units).then_some((ks, tail)),
        prepared,
        beyond: Vec::new(),
        shown,
    })
}

/// Downgrades position-independent frames contradicted by later
/// position-bound marks, segment headers, or `HeaderCopy` owners to
/// [`ItemKind::Other`].
fn sanitize_misplaced_frames(segs: &[Scanned], size: u64) -> Vec<Scanned> {
    let mut out = segs.to_vec();
    let active_end = (0..out.len())
        .find(|&i| out[i].units > 0 && out[i].len < size)
        .map_or(out.len(), |short| short + 1);
    let mut ceilings = vec![u32::MAX; active_end];
    for (seg, scan) in out.iter().enumerate().take(active_end) {
        if scan.units == 0 {
            ceilings[seg] = 0;
            continue;
        }
        let mut ceiling = u32::MAX;
        if seg + 1 == active_end && scan.len < size {
            ceiling = scan
                .items
                .iter()
                .rev()
                .find(|i| matches!(i.kind, ItemKind::Frame { .. } | ItemKind::Mark(_)))
                .map_or(0, |i| i.at + i.units);
        }
        if let Some(m_at) = scan.items.iter().find_map(|i| match &i.kind {
            ItemKind::Mark(m) if i.at < ceiling && m.end >= size => Some(i.at),
            _ => None,
        }) {
            ceiling = ceiling.min(m_at + 1);
        }
        ceilings[seg] = ceiling;
    }
    let mut owners = Vec::new();
    for (seg, scan) in out.iter().enumerate().take(active_end) {
        if scan.units == 0 {
            continue;
        }
        let ceiling = ceilings[seg];
        for item in scan.items.iter().filter(|i| i.at < ceiling) {
            if let ItemKind::Mark(m) = &item.kind {
                for c in &m.copies {
                    owners.push((seg, c.unit, c.header.first.0, c.header.last().0));
                }
            }
        }
    }
    let mut upper_bound: Option<u64> = None;
    let tighten = |ub: &mut Option<u64>, cap: u64| {
        *ub = Some(ub.map_or(cap, |b| b.min(cap)));
    };
    for seg in (0..active_end).rev() {
        if out[seg].units == 0 {
            continue;
        }
        let ceiling = ceilings[seg];
        let mut seg_copies: Vec<(u32, u64)> = out[seg]
            .items
            .iter()
            .filter(|i| i.at < ceiling)
            .filter_map(|i| match &i.kind {
                ItemKind::Mark(m) => Some(&m.copies),
                _ => None,
            })
            .flatten()
            .map(|c| (c.unit, c.header.first.0))
            .collect();
        seg_copies.sort_unstable_by_key(|&(u, _)| u);
        for item in out[seg].items.iter_mut().rev() {
            if item.at >= ceiling {
                continue;
            }
            while let Some(&(_, cf)) = seg_copies
                .last()
                .filter(|&&(cu, _)| cu >= item.at + item.units)
            {
                tighten(&mut upper_bound, cf.saturating_sub(1));
                seg_copies.pop();
            }
            match &item.kind {
                ItemKind::Mark(m) if !m.open => {
                    tighten(&mut upper_bound, m.through);
                }
                ItemKind::Frame { header, .. } => {
                    let over_bound = upper_bound.is_some_and(|b| header.last().0 > b);
                    let stolen_copy = upper_bound.is_some()
                        && owners.iter().any(|&(cs, cu, cf, cl)| {
                            (cs, cu) != (seg, item.at)
                                && header.first.0 <= cl
                                && cf <= header.last().0
                        });
                    if over_bound || stolen_copy {
                        item.kind = ItemKind::Other;
                    }
                }
                _ => {}
            }
            while let Some(&(_, cf)) = seg_copies.last().filter(|&&(cu, _)| cu >= item.at) {
                tighten(&mut upper_bound, cf.saturating_sub(1));
                seg_copies.pop();
            }
        }
        for (_, cf) in seg_copies {
            tighten(&mut upper_bound, cf.saturating_sub(1));
        }
        if let Some(sh) = &out[seg].header {
            tighten(&mut upper_bound, sh.first.0.saturating_sub(1));
        }
    }
    out
}

/// Where the walk took its position from a trusted floor, the file's lost
/// header can be written again: it starts after the floor.
fn floored(walk: &Walk, entered: &mut [(Option<u64>, Option<u64>)]) {
    if let (Some(seg), Some(hash)) = (walk.floored, walk.floor_hash)
        && let Some(at) = entered.get_mut(seg)
    {
        *at = (Some(walk.floor), Some(hash));
    }
}

/// Point 3: keeps the whole frames that chain on, from unit `from` of file
/// `seg`, and on into each later file whose header, if it has one, starts
/// where the log reaches, up to a frame that does not chain on or a whole
/// mark. The walk has entered the files up to `inside`. What lies between
/// the frames is taken as loose, and what lies after the last of them is
/// left alone. Returns where the last frame kept ends.
fn chain_on(
    walk: &mut Walk,
    segs: &[Scanned],
    entered: &mut [(Option<u64>, Option<u64>)],
    inside: usize,
    seg: usize,
    from: u32,
) -> Result<Option<(usize, u32)>, Unsound> {
    let mut end = None;
    // What the walk takes before the next frame it keeps: a file it
    // enters, or an item it passes over.
    let mut waiting: Vec<(usize, Option<&Item>)> = Vec::new();
    for s in seg.min(inside + 1)..segs.len() {
        let scan = &segs[s];
        if scan.units == 0 {
            continue;
        }
        if s > inside {
            if scan.header.as_ref().is_some_and(|h| !walk.follows(h)) {
                break;
            }
            waiting.push((s, None));
        }
        if s < seg {
            continue;
        }
        let start = if s == seg { from } else { 1 };
        for item in scan.items.iter().filter(|i| i.at >= start) {
            match &item.kind {
                ItemKind::Frame {
                    header,
                    mark,
                    whole: true,
                } if walk.chains(header) => {
                    for (t, taken) in waiting.drain(..) {
                        match taken {
                            None => {
                                walk.enter(segs[t].header.as_ref())?;
                                entered[t] = (walk.pos, walk.hash);
                            }
                            Some(i) => walk.pass(t, i.at, i.units, i.kind != ItemKind::Zero),
                        }
                    }
                    walk.frame(s, item, header, *mark, true)?;
                    end = Some((s, item.at + item.units));
                }
                ItemKind::Frame { .. } | ItemKind::Mark(_) => return Ok(end),
                ItemKind::Zero | ItemKind::Other => waiting.push((s, Some(item))),
            }
        }
    }
    Ok(end)
}

/// The commit point `commit` of a trusted superblock lies past what is
/// kept, which ends at `end`: finds the whole frame there with the commit
/// point's chain hash after `end`, and keeps it with the whole frames that
/// chain into it. The positions before them are one batch without a
/// header. Returns where what is kept now ends, `None` where no such frame
/// lies, and an error where the walk cannot keep them.
fn commit_claim(
    walk: &mut Walk,
    segs: &[Scanned],
    entered: &mut [(Option<u64>, Option<u64>)],
    inside: usize,
    end: (usize, u32),
    commit: (u64, u64),
) -> Result<Option<(usize, u32)>, Unsound> {
    let (c, hc) = commit;
    let (ks, ke) = end;
    let after: Vec<(usize, &Item)> = (ks..segs.len())
        .filter(|s| segs[*s].units > 0)
        .flat_map(|s| {
            segs[s]
                .items
                .iter()
                .filter(move |i| s > ks || i.at >= ke)
                .map(move |i| (s, i))
        })
        .collect();
    let whole = |i: &Item| match &i.kind {
        ItemKind::Frame {
            header,
            mark,
            whole: true,
        } => Some((*header, *mark)),
        _ => None,
    };
    let at_commit = |(h, mark): (BatchHeader, batch::BatchMark)| {
        h.last().0 == c && batch::batch_header_hash_for(&h, mark) == hc
    };
    let Some(found) = after
        .iter()
        .position(|(_, i)| whole(i).is_some_and(at_commit))
    else {
        return Ok(None);
    };
    // The whole frames before it that chain into it, each the parent of
    // the next, back to the first past what is kept.
    let above = walk.pos.unwrap_or(walk.floor);
    let mut chain = vec![found];
    let (mut next, _) = whole(after[found].1).ok_or(Unsound("a frame at the commit point"))?;
    for j in (0..found).rev() {
        let Some((h, mark)) = whole(after[j].1) else {
            continue;
        };
        if batch::batch_header_hash_for(&h, mark) != next.parent
            || h.last().0.checked_add(1) != Some(next.first.0)
            || h.first.0 <= above
        {
            break;
        }
        chain.push(j);
        next = h;
    }
    chain.reverse();
    let mut inside = inside;
    for (j, (s, item)) in after.iter().enumerate().take(found + 1) {
        for t in inside + 1..=*s {
            if segs[t].units > 0 {
                walk.enter(segs[t].header.as_ref())?;
                entered[t] = (walk.pos, walk.hash);
            }
        }
        inside = inside.max(*s);
        match (&item.kind, chain.contains(&j)) {
            (ItemKind::Frame { header, mark, .. }, true) => {
                walk.frame(*s, item, header, *mark, true)?
            }
            _ => walk.pass(*s, item.at, item.units, item.kind != ItemKind::Zero),
        }
    }
    if walk.pos != Some(c) || walk.open {
        return Err(Unsound("the frames at the commit point are not the log's"));
    }
    // The walk goes on from the frame at the commit point: batches answered
    // after the superblock was written may follow it.
    let (fs, f) = after[found];
    chain_on(walk, segs, entered, inside, fs, f.at + f.units)?;
    let Some((seg, cover)) = walk.batches.last().map(|b| (b.seg, b.at + b.units)) else {
        return Ok(Some((fs, f.at + f.units)));
    };
    // The unit right after the last frame kept is where the append put the
    // mark that covers it: a loose unit there is that mark, lost, and holds
    // no position. Units that are not zero past it hold a batch without a
    // header, open.
    if let Some(open) = open_after(walk, segs, (seg, cover + 1), false) {
        return Ok(Some(open));
    }
    Ok(Some((seg, cover)))
}

/// The units that are not zero after `from`, in its file or the first
/// later one that holds any and whose header, if it has one, starts where
/// the log reaches (any header where `any`), hold a batch without a header
/// after the log's last position or the trusted floor, whichever is higher:
/// it is kept, open, over those units in that file. Returns where they end.
fn open_after(
    walk: &mut Walk,
    segs: &[Scanned],
    from: (usize, u32),
    any: bool,
) -> Option<(usize, u32)> {
    let pos = walk.pos.unwrap_or(walk.floor).max(walk.floor);
    let first = pos.checked_add(1)?;
    for (s, scan) in segs.iter().enumerate().skip(from.0) {
        if scan.units == 0 {
            continue;
        }
        if s > from.0 && !any && scan.header.as_ref().is_some_and(|h| !walk.follows(h)) {
            return None;
        }
        let start = if s == from.0 { from.1 } else { 1 };
        // A run of units that starts before `start` counts from it.
        let mut held = scan
            .items
            .iter()
            .filter(|i| i.at + i.units > start && i.kind != ItemKind::Zero);
        let Some(head) = held.next() else {
            continue;
        };
        let at = head.at.max(start);
        let tail = held.next_back().unwrap_or(head);
        let units = tail.at + tail.units - at;
        walk.batches.push(Kept {
            first,
            header: None,
            mark: batch::BatchMark::Plain,
            intact: false,
            seg: s,
            at,
            units,
        });
        walk.pos = Some(first);
        walk.hash = None;
        walk.open = true;
        walk.merged = false;
        walk.settle();
        return Some((s, at + units));
    }
    None
}

/// Whether a whole frame lies after what is kept, which ends at `end`,
/// that cannot be the next append: any after an open end, and after a
/// closed one any that does not start at the position after its end or
/// does not name its chain hash as parent. Every file found is looked at.
fn stray_frame(walk: &Walk, segs: &[Scanned], end: (usize, u32)) -> bool {
    let (fs, fu) = match walk.batches.last() {
        Some(b) if walk.open => (b.seg, b.at + 1),
        _ => end,
    };
    let next = walk.pos.unwrap_or(walk.floor).checked_add(1);
    let bad = |h: &BatchHeader| {
        walk.open || next != Some(h.first.0) || walk.hash.is_some_and(|hash| hash != h.parent)
    };
    (fs..segs.len()).any(|s| {
        segs[s]
            .items
            .iter()
            .filter(|i| s > fs || i.at >= fu)
            .any(|i| matches!(&i.kind, ItemKind::Frame { header, whole: true, .. } if bad(header)))
    })
}

/// Whether the units show the last batch kept past the floor to be one
/// batch at its own first position: it has a header; it is
/// closed and holds one position; it is the frame of the write a whole
/// head mark heads (`by_head`: its place among the batches, the mark's
/// file and its `end`) and nothing that is not zero lies after that mark's
/// `end`; or fewer than five units that are not zero and hold no whole
/// item lie after the last whole item before it.
fn shown_last(walk: &Walk, segs: &[Scanned], by_head: Option<(usize, usize, u32)>) -> bool {
    let Some(b) = walk.batches.last().filter(|b| b.first > walk.floor) else {
        return true;
    };
    if b.header.is_some() || (!walk.open && walk.pos == Some(b.first)) {
        return true;
    }
    let later = |s: usize| (s + 1..segs.len()).filter(|t| segs[*t].units > 0);
    if let Some((index, ms, uu)) = by_head
        && index + 1 == walk.batches.len()
    {
        let past = segs[ms]
            .items
            .iter()
            .any(|i| i.kind != ItemKind::Zero && i.at + i.units > uu + 1);
        if !past && later(ms).all(|t| segs[t].is_zero()) {
            return true;
        }
    }
    let whole = |i: &Item| {
        matches!(
            i.kind,
            ItemKind::Mark(_) | ItemKind::Frame { whole: true, .. }
        )
    };
    let loose = |i: &Item| {
        matches!(
            i.kind,
            ItemKind::Other | ItemKind::Frame { whole: false, .. }
        )
    };
    let items = &segs[b.seg].items;
    let from = items
        .iter()
        .filter(|i| i.at < b.at && whole(i))
        .map(|i| i.at + i.units)
        .next_back()
        .unwrap_or(1);
    let here: u32 = items
        .iter()
        .filter(|i| i.at >= from && loose(i))
        .map(|i| i.units)
        .sum();
    let there: u32 = later(b.seg)
        .flat_map(|t| segs[t].items.iter().filter(|i| loose(i)))
        .map(|i| i.units)
        .sum();
    here.saturating_add(there) < 5
}

/// The copies a mark holds for `batches`, those of them that lie in file
/// `seg` and whose headers are known.
fn copies_of(batches: &[Kept], seg: usize) -> Vec<HeaderCopy> {
    let known = |b: &Kept| {
        Some(HeaderCopy {
            unit: b.at,
            header: b.header?,
            mark: b.mark,
        })
    };
    batches
        .iter()
        .filter(|b| b.seg == seg)
        .filter_map(known)
        .collect()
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
            kind: SegKind::Fresh,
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
            kind: SegKind::Fresh,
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
            kind: SegKind::Fresh,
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
                kind: SegKind::Fresh,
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
                max_in_flight: None,
            }
        );
        let mut second_lost = h.to_vec();
        second_lost[30..].fill(0);
        assert_eq!(
            torn_header(&second_lost, offset, Format::V2),
            Torn::Maybe {
                zeros_from: None,
                batch_from: Some(body_at),
                max_in_flight: None,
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
    fn padding_that_is_not_zero_leaves_the_batch_whole_and_says_where_it_starts() {
        let records = three_records();
        let mut b = Vec::new();
        encode_frame(&mut b, Lsn(1), 0, 0, &records, 40);
        let last = b.len() - 1;
        b[last] = 1;
        let end = SEG_HEADER as u64 + b.len() as u64;
        let padding = end - 40;
        let mut r = segment_of(&[b], 4096);
        match r.scan(SEG_HEADER as u64, 4096).unwrap() {
            Scan::Padded { batch, padding: at } => {
                assert_eq!((batch.first, batch.count, batch.end), (Lsn(1), 3, end));
                assert_eq!(at, padding);
                let mut got = Vec::new();
                records_of::<()>(r.body(), batch.first, |_, p| {
                    got.push(p.to_vec());
                    Ok(true)
                })
                .unwrap();
                assert_eq!(got, [&b"alpha"[..], &b""[..], &b"gamma!"[..]]);
            }
            _ => panic!("padding that is not zero was not told apart"),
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
            kind: SegKind::Fresh,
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
            kind: SegKind::Fresh,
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
            kind: SegKind::Fresh,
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
            kind: SegKind::Fresh,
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

    #[test]
    fn a_copy_of_the_end_of_the_log_reads_back_only_whole() {
        let copy = |len: usize| {
            let mut b = Rewrite::buffer(len);
            for (i, x) in Rewrite::header_mut(&mut b).iter_mut().enumerate() {
                *x = i as u8;
            }
            Rewrite::bytes_mut(&mut b).fill(0xa5);
            Rewrite::seal(&mut b, 7, 8192);
            b
        };
        let b = copy(5000);
        assert_eq!(b.len(), COPY_HEADER + SEG_HEADER + 5000);
        let header: Vec<u8> = (0..SEG_HEADER as u8).collect();
        let bytes = vec![0xa5; 5000];
        assert_eq!(
            Rewrite::decode(&b),
            Some(Rewrite {
                seq: 7,
                offset: 8192,
                header: &header,
                bytes: &bytes,
            })
        );
        // A write of it cut short, at any length.
        for len in 0..b.len() {
            assert!(Rewrite::decode(&b[..len]).is_none(), "{len}");
        }
        // One flipped bit anywhere, or a byte more.
        for at in 0..b.len() {
            let mut d = b.clone();
            d[at] ^= 0x10;
            assert!(Rewrite::decode(&d).is_none(), "{at}");
        }
        let mut longer = b.clone();
        longer.push(0);
        assert!(Rewrite::decode(&longer).is_none());
        // Nothing to copy but the header.
        let empty = copy(0);
        assert_eq!(
            Rewrite::decode(&empty).map(|c| (c.seq, c.offset, c.header.len(), c.bytes.len())),
            Some((7, 8192, SEG_HEADER, 0))
        );
    }

    #[test]
    fn a_segment_header_of_format_5_carries_its_kind_at_byte_56() {
        assert_eq!(formats_read(), "1, 2, 3 and 5");
        let h = SegHeader {
            format: Format::V5,
            seq: 3,
            first: Lsn(1001),
            size: 4096,
            cluster_id: 9,
            prev_chain_hash: 0x0102_0304_0506_0708,
            secret: SECRET,
            kind: SegKind::Fresh,
        };
        let mut b = Vec::new();
        h.encode(&mut b);
        assert_eq!(b.len(), SEG_HEADER);
        assert_eq!(&b[0..8], b"ZRWAL\0\0\x05");
        assert_eq!(b[56], 0);
        assert_eq!(&b[57..60], &[0, 0, 0]);
        assert_eq!(u32_at(&b, 60), crc32c(&b[..60]));
        assert_eq!(SegHeader::decode(&b), Some(h));
        for at in 56..60 {
            let mut bad = b.clone();
            bad[at] = 2;
            let crc = crc32c(&bad[..60]);
            bad[60..64].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(SegHeader::decode(&bad), None, "byte {at}");
        }
        let reused = SegHeader {
            kind: SegKind::Reused,
            ..h
        };
        let mut r = Vec::new();
        reused.encode(&mut r);
        assert_eq!(r[56], 1);
        assert_eq!(&r[57..60], &[0, 0, 0]);
        assert_eq!(SegHeader::decode(&r), Some(reused));
        assert_eq!(parse_pool_name(&pool_name(42)), Some(42));
        assert_eq!(parse_pool_name("0000000042.seg"), None);
        assert_eq!(parse_pool_name("42.pool"), None);
    }

    #[test]
    fn a_batch_header_of_format_5_kind_1_puts_seal_first_and_keyed_magic_last() {
        let records = three_records();
        let seal = Seal::reused(SECRET, 7);
        let mut frame = Vec::new();
        let hash = super::encode_frame(&mut frame, seal, Lsn(12), 2, 0x1234, &records, 16);
        let h = &frame[..FRAME_HEADER];
        assert_eq!(&h[44..48], &batch_magic(SECRET, 7));
        assert_ne!(&h[44..48], &[0, 0, 0, 0]);
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&SECRET.0.to_le_bytes());
        key[8..].copy_from_slice(b"ZRB5seal");
        let mut msg = [0u8; 8 + 44];
        msg[..8].copy_from_slice(&7u64.to_le_bytes());
        msg[8..].copy_from_slice(&h[4..48]);
        assert_eq!(u32_at(h, 0), siphash24(&key, &msg) as u32);
        assert!(
            matches!(super::peek_frame(h, seal), Peek::Header(ph) if ph.first == Lsn(12) && ph.pad == 16)
        );
        assert!(matches!(
            super::peek_frame(h, Seal::reused(SECRET, 8)),
            Peek::Bad(_)
        ));
        assert!(matches!(
            super::peek_frame(h, Seal::new(Format::V3, SECRET)),
            Peek::Bad(_)
        ));
        // Rekeying between kind 0 and kind 1 preserves the chain hash and body.
        let mut fresh = Vec::new();
        let fresh_hash = super::encode_frame(
            &mut fresh,
            Seal::new(Format::V5, SECRET),
            Lsn(12),
            2,
            0x1234,
            &records,
            16,
        );
        assert_eq!(fresh_hash, hash);
        seal_frame_header(&mut fresh[..FRAME_HEADER], seal);
        assert_eq!(fresh, frame);
    }

    #[test]
    fn format_5_in_flight_flags_round_trip_and_reject_invalid_values() {
        let records = three_records();
        for seal in [Seal::new(Format::V5, SECRET), Seal::reused(SECRET, 7)] {
            let mut plain = Vec::new();
            let mut zero_flight = Vec::new();
            let h1 = super::encode_frame(&mut plain, seal, Lsn(10), 1, 0x55aa, &records, 32);
            let h2 = super::encode_frame_with_flight(
                &mut zero_flight,
                seal,
                Lsn(10),
                1,
                0x55aa,
                &records,
                32,
                0,
                0,
            );
            assert_eq!(h1, h2);
            assert_eq!(plain, zero_flight);
            assert_eq!(&plain[40..42], &[0, 0]);

            for (c, k) in [(0, 0), (0, 3), (2, 3), (3, 3), (15, 15)] {
                let mut frame = Vec::new();
                super::encode_frame_with_flight(
                    &mut frame,
                    seal,
                    Lsn(10),
                    1,
                    0x55aa,
                    &records,
                    32,
                    c,
                    k,
                );
                let low = u16::from_le_bytes([frame[40], frame[41]]);
                assert_eq!(low, u16::from(c) | (u16::from(k) << 4));
                match super::peek_frame(&frame[..FRAME_HEADER], seal) {
                    Peek::Header(ph) => {
                        assert_eq!(ph.in_flight, c);
                        assert_eq!(ph.max_in_flight, k);
                        assert_eq!(ph.pad, 32);
                    }
                    Peek::End => panic!("expected Header for ({c}, {k}), got End"),
                    Peek::Wrong(why) => panic!("expected Header for ({c}, {k}), got Wrong({why})"),
                    Peek::Bad(why) => panic!("expected Header for ({c}, {k}), got Bad({why})"),
                }
            }

            // c > k is refused as Peek::Wrong even when freshly sealed.
            let mut bad_ck = plain.clone();
            bad_ck[40] = (3 << 4) | 4;
            seal_frame_header(&mut bad_ck[..FRAME_HEADER], seal);
            assert!(matches!(
                super::peek_frame(&bad_ck[..FRAME_HEADER], seal),
                Peek::Wrong(_)
            ));

            // Reserved bits 8..16 must remain zero.
            let mut bad_hi = plain.clone();
            bad_hi[41] = 0x01;
            seal_frame_header(&mut bad_hi[..FRAME_HEADER], seal);
            assert!(matches!(
                super::peek_frame(&bad_hi[..FRAME_HEADER], seal),
                Peek::Wrong(_)
            ));
        }

        // Earlier single-node formats still refuse any non-zero low flag bits.
        for seal in [
            Seal::without_secret(Format::V2),
            Seal::new(Format::V3, SECRET),
        ] {
            let mut frame = Vec::new();
            super::encode_frame(&mut frame, seal, Lsn(4), 0, 0, &records, 0);
            frame[40] = 0x10;
            seal_frame_header(&mut frame[..FRAME_HEADER], seal);
            assert!(matches!(
                super::peek_frame(&frame[..FRAME_HEADER], seal),
                Peek::Wrong(_)
            ));
        }
    }

    #[test]
    fn hole_is_damage_distinguishes_in_flight_tails_from_durable_holes() {
        let records = three_records();
        let disk = zr_io::SimDisk::new(7, zr_io::SimClock::new(0));
        let dir = disk.dir("holes");

        for (tag, seal) in [
            ("fresh", Seal::new(Format::V5, SECRET)),
            ("reused", Seal::reused(SECRET, 9)),
        ] {
            // Empty tail has no damage.
            let mut empty = dir.create(&format!("{tag}-empty")).unwrap();
            empty.set_len(16_384).unwrap();
            assert!(!super::hole_is_damage(&*empty, 4096, 16_384, Lsn(10), &[seal]).unwrap());

            // In-flight tail: batches at Lsn(13) (c=1, k=3) and Lsn(16) (c=2, k=3)
            // could both have started while Lsn(10) was still in flight.
            let mut flight = dir.create(&format!("{tag}-flight")).unwrap();
            flight.set_len(16_384).unwrap();
            let mut b1 = Vec::new();
            super::encode_frame_with_flight(&mut b1, seal, Lsn(13), 0, 0, &records, 0, 1, 3);
            let mut b2 = Vec::new();
            super::encode_frame_with_flight(&mut b2, seal, Lsn(16), 0, 0, &records, 0, 2, 3);
            flight.write_at(4096, &b1).unwrap();
            flight.write_at(8192, &b2).unwrap();
            assert!(!super::hole_is_damage(&*flight, 4096, 16_384, Lsn(10), &[seal]).unwrap());

            // Batch starting right at `next` (Lsn(10)) is always damage.
            let mut at_next = dir.create(&format!("{tag}-next")).unwrap();
            at_next.set_len(16_384).unwrap();
            let mut bn = Vec::new();
            super::encode_frame_with_flight(&mut bn, seal, Lsn(10), 0, 0, &records, 0, 3, 3);
            at_next.write_at(4096, &bn).unwrap();
            assert!(super::hole_is_damage(&*at_next, 4096, 16_384, Lsn(10), &[seal]).unwrap());

            // First batch past hole with c=0 proves the missing batch was durable.
            let mut c0 = dir.create(&format!("{tag}-c0")).unwrap();
            c0.set_len(16_384).unwrap();
            let mut bc0 = Vec::new();
            super::encode_frame_with_flight(&mut bc0, seal, Lsn(13), 0, 0, &records, 0, 0, 3);
            c0.write_at(4096, &bc0).unwrap();
            assert!(super::hole_is_damage(&*c0, 4096, 16_384, Lsn(10), &[seal]).unwrap());

            // Second batch past hole with c=1 (seen==1 => c <= seen) is durable damage.
            let mut c11 = dir.create(&format!("{tag}-c11")).unwrap();
            c11.set_len(16_384).unwrap();
            let mut b2_bad = Vec::new();
            super::encode_frame_with_flight(&mut b2_bad, seal, Lsn(16), 0, 0, &records, 0, 1, 3);
            c11.write_at(4096, &b1).unwrap();
            c11.write_at(8192, &b2_bad).unwrap();
            assert!(super::hole_is_damage(&*c11, 4096, 16_384, Lsn(10), &[seal]).unwrap());

            // A single batch spanning the 1 MiB scan chunk boundary is counted once.
            let big_size = (1 << 20) + 8192;
            let mut span = dir.create(&format!("{tag}-span")).unwrap();
            span.set_len(big_size).unwrap();
            span.write_at((1 << 20) - 16, &b1).unwrap();
            assert!(!super::hole_is_damage(&*span, 0, big_size, Lsn(10), &[seal]).unwrap());
        }

        // Format V3 never overlaps writes, so any V3 batch past a hole is damage.
        let v3 = Seal::new(Format::V3, SECRET);
        let mut f_v3 = dir.create("v3-hole").unwrap();
        f_v3.set_len(16_384).unwrap();
        let mut bv3 = Vec::new();
        super::encode_frame(&mut bv3, v3, Lsn(13), 0, 0, &records, 0);
        f_v3.write_at(4096, &bv3).unwrap();
        assert!(super::hole_is_damage(&*f_v3, 4096, 16_384, Lsn(10), &[v3]).unwrap());
    }

    #[test]
    fn class_log_with_open_after_stray_frame_starts_above_base() {
        let unit = 4096u32;
        let unit_u64 = u64::from(unit);
        let seg_units = 6u32;
        let layout = Layout::new(unit, SECRET).expect("valid layout");
        let seg = Scanned {
            seq: 1,
            len: u64::from(seg_units) * unit_u64,
            units: seg_units,
            header: None,
            blank: true,
            items: vec![
                Item {
                    at: 1,
                    units: 1,
                    kind: ItemKind::Mark(Mark {
                        through: 1,
                        hash: 0,
                        open: false,
                        seq: 1,
                        at: unit_u64,
                        end: 2 * unit_u64,
                        copies: Vec::new(),
                    }),
                },
                Item {
                    at: 2,
                    units: 1,
                    kind: ItemKind::Other,
                },
                Item {
                    at: 3,
                    units: 1,
                    kind: ItemKind::Frame {
                        header: BatchHeader {
                            first: Lsn(1),
                            count: 1,
                            view: 1,
                            parent: 99,
                            body_len: 16,
                            body_crc: 0,
                        },
                        mark: batch::BatchMark::Plain,
                        whole: true,
                    },
                },
                Item {
                    at: 4,
                    units: 2,
                    kind: ItemKind::Zero,
                },
            ],
        };
        let anchor = Anchor {
            base: 4,
            base_hash: Some(0x1234),
            commit: None,
        };
        let classed = class_log_with(layout, seg_units, &[seg], &anchor).expect("classed");
        assert!(classed.open);
        assert_eq!(classed.last, Some(anchor.base + 1));
        assert_eq!(classed.batches.len(), 1);
        assert_eq!(classed.batches[0].header, None);
        assert_eq!(classed.batches[0].first, anchor.base + 1);
    }

    #[test]
    fn open_tail_at_floor_clears_chain_hash() {
        let unit = 4096u32;
        let unit_u64 = u64::from(unit);
        let seg_units = 6u32;
        let layout = Layout::new(unit, SECRET).expect("valid layout");
        let anchor = Anchor {
            base: 2,
            base_hash: Some(0x1234),
            commit: None,
        };
        let header = ReplicaSegment {
            seq: 1,
            first: Lsn(2),
            size: u64::from(seg_units) * unit_u64,
            cluster_id: 1,
            prev_chain_hash: 0x99,
        };

        // Path 1: open mark with `mark.through == anchor.base` (`> pos`).
        let open_mark_seg = Scanned {
            seq: 1,
            len: u64::from(seg_units) * unit_u64,
            units: seg_units,
            header: Some(header),
            blank: false,
            items: vec![
                Item {
                    at: 1,
                    units: 1,
                    kind: ItemKind::Other,
                },
                Item {
                    at: 2,
                    units: 1,
                    kind: ItemKind::Mark(Mark {
                        through: 2,
                        hash: 0,
                        open: true,
                        seq: 1,
                        at: 2 * unit_u64,
                        end: 3 * unit_u64,
                        copies: Vec::new(),
                    }),
                },
                Item {
                    at: 3,
                    units: 3,
                    kind: ItemKind::Zero,
                },
            ],
        };
        let classed_mark =
            class_log_with(layout, seg_units, &[open_mark_seg], &anchor).expect("classed");
        assert!(classed_mark.open);
        assert_eq!(classed_mark.hash, None);

        // Path 2: unsealed frame between M and non-zero U where `pos + 1 == anchor.base`.
        let lost_open_seg = Scanned {
            seq: 1,
            len: u64::from(seg_units) * unit_u64,
            units: seg_units,
            header: Some(header),
            blank: false,
            items: vec![
                Item {
                    at: 1,
                    units: 1,
                    kind: ItemKind::Mark(Mark {
                        through: 1,
                        hash: 0x99,
                        open: false,
                        seq: 1,
                        at: unit_u64,
                        end: 3 * unit_u64,
                        copies: Vec::new(),
                    }),
                },
                Item {
                    at: 2,
                    units: 1,
                    kind: ItemKind::Other,
                },
                Item {
                    at: 3,
                    units: 1,
                    kind: ItemKind::Other,
                },
                Item {
                    at: 4,
                    units: 2,
                    kind: ItemKind::Zero,
                },
            ],
        };
        let classed_lost =
            class_log_with(layout, seg_units, &[lost_open_seg], &anchor).expect("classed");
        assert!(classed_lost.open);
        assert_eq!(classed_lost.hash, None);
    }
}
