//! A checkpoint's two payloads, the intent and the seal; the device's record; the damage mark;
//! and the file each lies in.
//!
//! **The file.** Each is a file in the format of the store's snapshot files: a header of 32
//! bytes, then the payload ([`file_bytes`], [`read_file`]).
//!
//! | Bytes  | Field                                  |
//! |--------|----------------------------------------|
//! | 0..4   | magic, the ASCII letters `ZRSS`        |
//! | 4..8   | the file format's version, 1           |
//! | 8..16  | a position: the boundary's, or 0       |
//! | 16..24 | the payload's length                   |
//! | 24..28 | CRC-32C of the payload                 |
//! | 28..32 | CRC-32C of bytes 0..28                 |
//!
//! **Every payload** begins with its own magic (4 bytes) and the format's version (32 bits), so
//! no payload reads as another's.
//!
//! **The intent** ([`Intent`], magic `ZRIN`) is written at a checkpoint's boundary: the
//! settings fixed at format, the tables among them; the boundary's number and position; the
//! merge rule's place in each level and each merge under way, its inputs and cursor; the
//! logical list as the files known, each with its id, level, length, first and last key and
//! counts, and the pieces (b, j) chosen at or before the boundary whose files are still to
//! come; and the small part. Its bytes may differ between replicas, in the small part only.
//!
//! **The seal** ([`Seal`], magic `ZRSL`) is written when every piece chosen at or before the
//! boundary is installed: the settings fixed at format, the merge rule's version among them;
//! the boundary's number and position; and every file of the list in id order with its level,
//! length and footer hash. It holds nothing a replica has alone, so its bytes are fixed by its
//! list, and are the same on every replica. Its hash ([`seal_hash`]) is the first 16 bytes of
//! the SHA-256 of its payload.
//!
//! **The device's record** ([`DeviceRecord`], magic `ZRDV`) is the node's own: the rate B its
//! merges are paced by, how and when it was found, whether it is provisional, the bytes the
//! background run has written, and L, the rate the device was lowered to.
//!
//! **The damage mark** ([`DamageMark`], magic `ZRDM`) names a file, a block and the check that
//! failed. It stands from when the damage is found until it is repaired.

use sha2::{Digest, Sha256};
use zr_base::crc32c;

use crate::footer::Counts;
use crate::format::{FORMAT_VERSION, FileId, FormatError, KEY_MAX, Reader, Settings, put_key};
use crate::parity::Layout;

/// The bytes of a file's header.
pub const FILE_HEADER: usize = 32;

/// The magic of a file's header.
pub const FILE_MAGIC: [u8; 4] = *b"ZRSS";

/// The version of the file's header.
pub const FILE_VERSION: u32 = 1;

/// The magic of an intent's payload.
pub const INTENT_MAGIC: [u8; 4] = *b"ZRIN";

/// The magic of a seal's payload.
pub const SEAL_MAGIC: [u8; 4] = *b"ZRSL";

/// The magic of the device's record.
pub const DEVICE_MAGIC: [u8; 4] = *b"ZRDV";

/// The magic of a damage mark.
pub const DAMAGE_MAGIC: [u8; 4] = *b"ZRDM";

/// The bytes of a seal's hash.
pub const SEAL_HASH_LEN: usize = 16;

/// The file of a payload at `position`: its header, then the payload.
pub fn file_bytes(position: u64, payload: &[u8]) -> Vec<u8> {
    todo!()
}

/// Reads a file's header and checks its payload: the position and the payload.
pub fn read_file(bytes: &[u8]) -> Result<(u64, &[u8]), FormatError> {
    todo!()
}

/// The hash of a seal: the first 16 bytes of the SHA-256 of its payload, the bytes after its
/// file's header.
pub fn seal_hash(payload: &[u8]) -> [u8; SEAL_HASH_LEN] {
    let digest = Sha256::digest(payload);
    let mut out = [0u8; SEAL_HASH_LEN];
    out.copy_from_slice(&digest[..SEAL_HASH_LEN]);
    out
}

fn begin(magic: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out
}

fn open<'a>(
    payload: &'a [u8],
    magic: [u8; 4],
    what: &'static str,
) -> Result<Reader<'a>, FormatError> {
    let mut r = Reader::new(payload, what);
    if r.array::<4>()? != magic {
        return Err(r.damaged("its magic is not its kind's"));
    }
    let found = r.u32()?;
    if found != FORMAT_VERSION {
        return Err(FormatError::Version { what, found });
    }
    Ok(r)
}

fn refused(what: &'static str, why: &'static str) -> FormatError {
    FormatError::Refused { what, why }
}

/// Checks a boundary's number: boundaries are counted from 1.
fn check_boundary(boundary: u64, what: &'static str) -> Result<(), FormatError> {
    if boundary == 0 {
        return Err(refused(what, "boundaries are counted from 1"));
    }
    FileId::new(boundary, 0, 0).map(|_| ())
}

fn check_key_order(first: &[u8], last: &[u8], what: &'static str) -> Result<(), FormatError> {
    if first.len() < 2 || last.len() < 2 || first > last {
        return Err(refused(what, "a file's keys are not in order"));
    }
    Ok(())
}

fn put_counts(out: &mut Vec<u8>, c: &Counts) {
    for v in [
        c.entries,
        c.puts,
        c.deletes,
        c.adds,
        c.ranges,
        c.key_bytes,
        c.value_bytes,
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn get_counts(r: &mut Reader<'_>) -> Result<Counts, FormatError> {
    let c = Counts {
        entries: r.u64()?,
        puts: r.u64()?,
        deletes: r.u64()?,
        adds: r.u64()?,
        ranges: r.u64()?,
        key_bytes: r.u64()?,
        value_bytes: r.u64()?,
    };
    let sum = c
        .puts
        .checked_add(c.deletes)
        .and_then(|s| s.checked_add(c.adds));
    if sum != Some(c.entries) {
        return Err(r.damaged("a file's counts of entries do not add up"));
    }
    Ok(c)
}

/// A file the logical list knows, as an intent names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownFile {
    /// Its id.
    pub id: FileId,
    /// The level it lies in.
    pub level: u8,
    /// Its length in bytes.
    pub len: u64,
    /// Its least key.
    pub first_key: Vec<u8>,
    /// Its greatest key.
    pub last_key: Vec<u8>,
    /// Its counts.
    pub counts: Counts,
}

/// A merge under way, as an intent names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeUnderWay {
    /// The files it reads, ascending, each a file the intent knows.
    pub inputs: Vec<FileId>,
    /// The key it has written up to; empty before its first piece is installed.
    pub cursor: Vec<u8>,
}

/// A piece of a merge chosen at a boundary: (b, j).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Piece {
    /// The boundary it was chosen at.
    pub boundary: u64,
    /// Its job's index among those the rule chose there, from 1.
    pub job: u8,
}

/// A checkpoint's intent: written at its boundary, and read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    /// The settings fixed at format, the tables with their kinds and marks among them.
    pub settings: Settings,
    /// The boundary's number, from 1.
    pub boundary: u64,
    /// The log position at which the boundary closed.
    pub position: u64,
    /// The merge rule's place in each level, a key; empty for a level's start.
    pub places: Vec<Vec<u8>>,
    /// The merges under way.
    pub merges: Vec<MergeUnderWay>,
    /// The files the logical list knows, in id order.
    pub files: Vec<KnownFile>,
    /// The pieces chosen at or before the boundary whose files are still to come, in order.
    pub pieces: Vec<Piece>,
    /// The small part: what the application's snapshot and the engine's tables write.
    pub small: Vec<u8>,
}

impl Intent {
    /// The intent's payload. Its files and pieces are written in their order whatever the order
    /// they are held in; one named twice, or a field past the format's limits, is refused.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        todo!()
    }

    /// Reads an intent's payload, exactly.
    pub fn decode(payload: &[u8]) -> Result<Intent, FormatError> {
        todo!()
    }
}

fn check_key(key: &[u8], what: &'static str) -> Result<(), FormatError> {
    if key.len() > KEY_MAX {
        return Err(refused(what, "a key is longer than the format allows"));
    }
    Ok(())
}

fn check_piece(p: &Piece, boundary: u64) -> Result<(), &'static str> {
    if p.boundary == 0 || p.boundary > boundary || p.job == 0 {
        return Err("a piece is not one chosen at or before its boundary");
    }
    Ok(())
}

/// A file of the list at a sealed boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedFile {
    /// Its id.
    pub id: FileId,
    /// The level it lies in.
    pub level: u8,
    /// Its length in bytes, parity included.
    pub len: u64,
    /// The hash of its index and footer blocks.
    pub footer_hash: [u8; 32],
}

/// A checkpoint's seal: written when every piece chosen at or before its boundary is
/// installed, and read back. The checkpoint counts from then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    /// The settings fixed at format, the merge rule's version among them.
    pub settings: Settings,
    /// The boundary's number, from 1.
    pub boundary: u64,
    /// The log position at which the boundary closed.
    pub position: u64,
    /// Every file of the list at the boundary.
    pub files: Vec<SealedFile>,
}

/// The bytes of a sealed file's entry.
const SEALED_FILE: usize = 8 + 1 + 8 + 32;

impl Seal {
    /// The seal's payload: its files in id order whatever the order they are held in, so the
    /// bytes are fixed by the list alone. A file named twice, or one whose length no file of
    /// these settings has, is refused.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        todo!()
    }

    fn check_len(&self, len: u64) -> Result<Layout, FormatError> {
        Layout::for_file(len, self.settings.block_size as usize, self.settings.parity)
    }

    /// Reads a seal's payload, exactly.
    pub fn decode(payload: &[u8]) -> Result<Seal, FormatError> {
        todo!()
    }
}

/// How the device's rate was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateSource {
    /// Measured by a run of the store's mix: the least window of `window_ms` over `run_ms`.
    Measured {
        /// The window, in milliseconds.
        window_ms: u32,
        /// The run, in milliseconds.
        run_ms: u32,
    },
    /// Stated by the operator.
    Stated,
}

/// The device's record: the node's own, never in a checkpoint or a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    /// B: the device's rate, in bytes a second.
    pub rate: u64,
    /// How B was found.
    pub source: RateSource,
    /// When B was found, in milliseconds since the Unix epoch.
    pub found_ms: u64,
    /// Whether B is provisional, from the short run at format; only a measured B is.
    pub provisional: bool,
    /// The bytes the background run has written so far, so its cap holds across restarts.
    pub background_bytes: u64,
    /// L: the rate the device was lowered to, in bytes a second, below B; 0 when not lowered.
    pub lowered: u64,
    /// When L was set, in milliseconds since the Unix epoch; 0 when not lowered.
    pub lowered_ms: u64,
}

/// The bytes of the device's record.
pub const DEVICE_RECORD_LEN: usize = 60;

impl DeviceRecord {
    fn check(&self) -> Result<(), &'static str> {
        if self.rate == 0 {
            return Err("its rate is zero");
        }
        match self.source {
            RateSource::Measured { window_ms, run_ms } if window_ms == 0 || window_ms > run_ms => {
                return Err("its window is not within its run");
            }
            RateSource::Stated if self.provisional => {
                return Err("a stated rate is provisional");
            }
            _ => {}
        }
        if self.lowered >= self.rate || (self.lowered == 0) != (self.lowered_ms == 0) {
            return Err("its lowered rate is not below its rate, with its time");
        }
        Ok(())
    }

    /// The record's payload; one that breaks its rules is refused.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        todo!()
    }

    /// Reads the record's payload, exactly.
    pub fn decode(payload: &[u8]) -> Result<DeviceRecord, FormatError> {
        todo!()
    }
}

/// The check that found a block damaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DamageCheck {
    /// The block's own checksum.
    Checksum = 1,
    /// The block's id and number: a good block in the wrong place.
    Misplaced = 2,
    /// The checksum the index or footer names for the block.
    Named = 3,
    /// The block's rules, its checksum passing.
    Rules = 4,
    /// Its group's parity, which the content does not give.
    Parity = 5,
    /// A read that failed three times.
    Read = 6,
}

impl DamageCheck {
    /// The check a byte names.
    pub fn from_byte(byte: u8) -> Option<DamageCheck> {
        todo!()
    }
}

/// A damage mark: a file, a block of it and the check that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DamageMark {
    /// The file.
    pub file: FileId,
    /// The block's place in it.
    pub block: u32,
    /// The check that failed.
    pub check: DamageCheck,
}

/// The bytes of a damage mark.
pub const DAMAGE_MARK_LEN: usize = 24;

impl DamageMark {
    /// The mark's payload.
    pub fn encode(&self) -> Vec<u8> {
        todo!()
    }

    /// Reads a mark's payload, exactly.
    pub fn decode(payload: &[u8]) -> Result<DamageMark, FormatError> {
        todo!()
    }

    /// The mark's file name: the file's id and the block's place in hex, so a file and a block
    /// have one mark.
    pub fn file_name(&self) -> String {
        todo!()
    }
}
