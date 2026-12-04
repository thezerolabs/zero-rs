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
    let mut out = Vec::with_capacity(FILE_HEADER + payload.len());
    out.extend_from_slice(&FILE_MAGIC);
    out.extend_from_slice(&FILE_VERSION.to_le_bytes());
    out.extend_from_slice(&position.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&crc32c(payload).to_le_bytes());
    let crc = crc32c(&out[..28]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Reads a file's header and checks its payload: the position and the payload.
pub fn read_file(bytes: &[u8]) -> Result<(u64, &[u8]), FormatError> {
    let what = "a checkpoint's file";
    let damaged = |why| FormatError::Damaged { what, why };
    if bytes.len() < FILE_HEADER {
        return Err(damaged("it is shorter than its header"));
    }
    let mut r = Reader::new(&bytes[..FILE_HEADER], what);
    let magic = r.array::<4>()?;
    let version = r.u32()?;
    let position = r.u64()?;
    let len = r.u64()?;
    let payload_crc = r.u32()?;
    let header_crc = r.u32()?;
    if magic != FILE_MAGIC || header_crc != crc32c(&bytes[..28]) {
        return Err(damaged("its header is not whole"));
    }
    if version != FILE_VERSION {
        return Err(FormatError::Version {
            what,
            found: version,
        });
    }
    let payload = &bytes[FILE_HEADER..];
    if len != payload.len() as u64 {
        return Err(damaged("its length is not its header's"));
    }
    if crc32c(payload) != payload_crc {
        return Err(damaged("its payload's checksum does not match its bytes"));
    }
    Ok((position, payload))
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
        let what = "an intent";
        self.settings.validate()?;
        check_boundary(self.boundary, what)?;
        let mut files: Vec<&KnownFile> = self.files.iter().collect();
        files.sort_by_key(|f| f.id);
        let mut pieces = self.pieces.clone();
        pieces.sort_unstable();
        if files.windows(2).any(|w| w[0].id == w[1].id) || pieces.windows(2).any(|w| w[0] == w[1]) {
            return Err(refused(what, "a file or a piece is named twice"));
        }
        let mut out = begin(INTENT_MAGIC);
        self.settings.encode(&mut out);
        out.extend_from_slice(&self.boundary.to_le_bytes());
        out.extend_from_slice(&self.position.to_le_bytes());
        if self.places.len() > usize::from(u8::MAX) {
            return Err(refused(what, "it names more levels than the format holds"));
        }
        out.push(self.places.len() as u8);
        for place in &self.places {
            check_key(place, what)?;
            put_key(&mut out, place);
        }
        out.extend_from_slice(&(self.merges.len() as u32).to_le_bytes());
        for m in &self.merges {
            if m.inputs.is_empty()
                || m.inputs.len() > usize::from(u16::MAX)
                || m.inputs.windows(2).any(|w| w[0] >= w[1])
            {
                return Err(refused(
                    what,
                    "a merge's inputs are not one or more, ascending",
                ));
            }
            if m.inputs
                .iter()
                .any(|i| files.binary_search_by_key(i, |f| f.id).is_err())
            {
                return Err(refused(what, "a merge reads a file the list does not know"));
            }
            check_key(&m.cursor, what)?;
            out.extend_from_slice(&(m.inputs.len() as u16).to_le_bytes());
            for id in &m.inputs {
                out.extend_from_slice(&id.get().to_le_bytes());
            }
            put_key(&mut out, &m.cursor);
        }
        out.extend_from_slice(&(files.len() as u32).to_le_bytes());
        for f in &files {
            if f.id.boundary() > self.boundary || f.len == 0 {
                return Err(refused(what, "a file is from a later boundary, or empty"));
            }
            check_key_order(&f.first_key, &f.last_key, what)?;
            check_key(&f.first_key, what)?;
            check_key(&f.last_key, what)?;
            out.extend_from_slice(&f.id.get().to_le_bytes());
            out.push(f.level);
            out.extend_from_slice(&f.len.to_le_bytes());
            put_key(&mut out, &f.first_key);
            put_key(&mut out, &f.last_key);
            let c = &f.counts;
            if c.puts
                .checked_add(c.deletes)
                .and_then(|s| s.checked_add(c.adds))
                != Some(c.entries)
            {
                return Err(refused(what, "a file's counts of entries do not add up"));
            }
            put_counts(&mut out, c);
        }
        out.extend_from_slice(&(pieces.len() as u32).to_le_bytes());
        for p in &pieces {
            check_piece(p, self.boundary).map_err(|why| refused(what, why))?;
            out.extend_from_slice(&p.boundary.to_le_bytes());
            out.push(p.job);
        }
        out.extend_from_slice(&(self.small.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.small);
        Ok(out)
    }

    /// Reads an intent's payload, exactly.
    pub fn decode(payload: &[u8]) -> Result<Intent, FormatError> {
        let what = "an intent";
        let mut r = open(payload, INTENT_MAGIC, what)?;
        let (settings, used) = Settings::decode(&payload[r.at()..])?;
        r.take(used)?;
        let boundary = r.u64()?;
        let position = r.u64()?;
        if boundary == 0 || FileId::new(boundary, 0, 0).is_err() {
            return Err(r.damaged("its boundary is not one the format numbers"));
        }
        let n = r.u8()?;
        let n = r.count(n.into(), 2)?;
        let mut places = Vec::with_capacity(n);
        for _ in 0..n {
            places.push(r.key()?.to_vec());
        }
        let n = r.u32()?;
        let n = r.count(n.into(), 12)?;
        let mut merges = Vec::with_capacity(n);
        for _ in 0..n {
            let k = r.u16()?;
            let k = r.count(k.into(), 8)?;
            let mut inputs: Vec<FileId> = Vec::with_capacity(k);
            for _ in 0..k {
                let id = FileId::from_u64(r.u64()?)
                    .map_err(|_| r.damaged("a merge's input names no boundary"))?;
                if inputs.last().is_some_and(|&l| l >= id) {
                    return Err(r.damaged("a merge's inputs are not in ascending order"));
                }
                inputs.push(id);
            }
            if inputs.is_empty() {
                return Err(r.damaged("a merge reads no file"));
            }
            merges.push(MergeUnderWay {
                inputs,
                cursor: r.key()?.to_vec(),
            });
        }
        let n = r.u32()?;
        let n = r.count(n.into(), 8 + 1 + 8 + 8 + 56)?;
        let mut files: Vec<KnownFile> = Vec::with_capacity(n);
        for _ in 0..n {
            let id = FileId::from_u64(r.u64()?)
                .map_err(|_| r.damaged("a file's id names no boundary"))?;
            if files.last().is_some_and(|l| l.id >= id) || id.boundary() > boundary {
                return Err(r.damaged("its files are not in id order, up to its boundary"));
            }
            let level = r.u8()?;
            let len = r.u64()?;
            let first_key = r.key()?.to_vec();
            let last_key = r.key()?.to_vec();
            if len == 0 || check_key_order(&first_key, &last_key, what).is_err() {
                return Err(r.damaged("a file is empty, or its keys are not in order"));
            }
            files.push(KnownFile {
                id,
                level,
                len,
                first_key,
                last_key,
                counts: get_counts(&mut r)?,
            });
        }
        for m in &merges {
            if m.inputs
                .iter()
                .any(|i| files.binary_search_by_key(i, |f| f.id).is_err())
            {
                return Err(r.damaged("a merge reads a file it does not know"));
            }
        }
        let n = r.u32()?;
        let n = r.count(n.into(), 9)?;
        let mut pieces: Vec<Piece> = Vec::with_capacity(n);
        for _ in 0..n {
            let p = Piece {
                boundary: r.u64()?,
                job: r.u8()?,
            };
            check_piece(&p, boundary).map_err(|why| r.damaged(why))?;
            if pieces.last().is_some_and(|&l| l >= p) {
                return Err(r.damaged("its pieces are not in order"));
            }
            pieces.push(p);
        }
        let n = r.u64()?;
        if n != r.left() as u64 {
            return Err(r.damaged("its small part is not the rest of it"));
        }
        let small = r.take(n as usize)?.to_vec();
        r.done()?;
        Ok(Intent {
            settings,
            boundary,
            position,
            places,
            merges,
            files,
            pieces,
            small,
        })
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
        let what = "a seal";
        self.settings.validate()?;
        check_boundary(self.boundary, what)?;
        let mut files: Vec<&SealedFile> = self.files.iter().collect();
        files.sort_by_key(|f| f.id);
        if files.windows(2).any(|w| w[0].id == w[1].id) {
            return Err(refused(what, "a file is named twice"));
        }
        let mut out = begin(SEAL_MAGIC);
        self.settings.encode(&mut out);
        out.extend_from_slice(&self.boundary.to_le_bytes());
        out.extend_from_slice(&self.position.to_le_bytes());
        out.extend_from_slice(&(files.len() as u32).to_le_bytes());
        out.reserve(files.len() * SEALED_FILE);
        for f in files {
            if f.id.boundary() > self.boundary {
                return Err(refused(what, "a file is from a later boundary"));
            }
            self.check_len(f.len)
                .map_err(|_| refused(what, "a file's length is not one a file has"))?;
            out.extend_from_slice(&f.id.get().to_le_bytes());
            out.push(f.level);
            out.extend_from_slice(&f.len.to_le_bytes());
            out.extend_from_slice(&f.footer_hash);
        }
        Ok(out)
    }

    fn check_len(&self, len: u64) -> Result<Layout, FormatError> {
        Layout::for_file(len, self.settings.block_size as usize, self.settings.parity)
    }

    /// Reads a seal's payload, exactly.
    pub fn decode(payload: &[u8]) -> Result<Seal, FormatError> {
        let what = "a seal";
        let mut r = open(payload, SEAL_MAGIC, what)?;
        let (settings, used) = Settings::decode(&payload[r.at()..])?;
        r.take(used)?;
        let boundary = r.u64()?;
        let position = r.u64()?;
        if boundary == 0 || FileId::new(boundary, 0, 0).is_err() {
            return Err(r.damaged("its boundary is not one the format numbers"));
        }
        let n = r.u32()?;
        let n = r.count(n.into(), SEALED_FILE)?;
        let mut seal = Seal {
            settings,
            boundary,
            position,
            files: Vec::with_capacity(n),
        };
        for _ in 0..n {
            let id = FileId::from_u64(r.u64()?)
                .map_err(|_| r.damaged("a file's id names no boundary"))?;
            if seal.files.last().is_some_and(|l| l.id >= id) || id.boundary() > boundary {
                return Err(r.damaged("its files are not in id order, up to its boundary"));
            }
            let level = r.u8()?;
            let len = r.u64()?;
            if seal.check_len(len).is_err() {
                return Err(r.damaged("a file's length is not one a file has"));
            }
            seal.files.push(SealedFile {
                id,
                level,
                len,
                footer_hash: r.array()?,
            });
        }
        r.done()?;
        Ok(seal)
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
        self.check()
            .map_err(|why| refused("the device's record", why))?;
        let mut out = begin(DEVICE_MAGIC);
        out.extend_from_slice(&self.rate.to_le_bytes());
        let (source, window_ms, run_ms) = match self.source {
            RateSource::Measured { window_ms, run_ms } => (1u8, window_ms, run_ms),
            RateSource::Stated => (2u8, 0, 0),
        };
        out.extend_from_slice(&[source, u8::from(self.provisional), 0, 0]);
        out.extend_from_slice(&window_ms.to_le_bytes());
        out.extend_from_slice(&run_ms.to_le_bytes());
        for v in [
            self.found_ms,
            self.background_bytes,
            self.lowered,
            self.lowered_ms,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        debug_assert_eq!(out.len(), DEVICE_RECORD_LEN);
        Ok(out)
    }

    /// Reads the record's payload, exactly.
    pub fn decode(payload: &[u8]) -> Result<DeviceRecord, FormatError> {
        let mut r = open(payload, DEVICE_MAGIC, "the device's record")?;
        let rate = r.u64()?;
        let [source, flags, z0, z1] = r.array()?;
        let window_ms = r.u32()?;
        let run_ms = r.u32()?;
        if flags > 1 || z0 != 0 || z1 != 0 {
            return Err(r.damaged("its flags are not the format's"));
        }
        let source = match (source, window_ms, run_ms) {
            (1, _, _) => RateSource::Measured { window_ms, run_ms },
            (2, 0, 0) => RateSource::Stated,
            _ => return Err(r.damaged("how its rate was found is not the format's")),
        };
        let record = DeviceRecord {
            rate,
            source,
            found_ms: r.u64()?,
            provisional: flags == 1,
            background_bytes: r.u64()?,
            lowered: r.u64()?,
            lowered_ms: r.u64()?,
        };
        r.done()?;
        record.check().map_err(|why| r.damaged(why))?;
        Ok(record)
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
        Some(match byte {
            1 => DamageCheck::Checksum,
            2 => DamageCheck::Misplaced,
            3 => DamageCheck::Named,
            4 => DamageCheck::Rules,
            5 => DamageCheck::Parity,
            6 => DamageCheck::Read,
            _ => return None,
        })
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
        let mut out = begin(DAMAGE_MAGIC);
        out.extend_from_slice(&self.file.get().to_le_bytes());
        out.extend_from_slice(&self.block.to_le_bytes());
        out.extend_from_slice(&[self.check as u8, 0, 0, 0]);
        out
    }

    /// Reads a mark's payload, exactly.
    pub fn decode(payload: &[u8]) -> Result<DamageMark, FormatError> {
        let mut r = open(payload, DAMAGE_MAGIC, "a damage mark")?;
        let file =
            FileId::from_u64(r.u64()?).map_err(|_| r.damaged("its file names no boundary"))?;
        let block = r.u32()?;
        let [check, z0, z1, z2] = r.array()?;
        let check = DamageCheck::from_byte(check)
            .filter(|_| z0 == 0 && z1 == 0 && z2 == 0)
            .ok_or_else(|| r.damaged("its check is not one the format names"))?;
        r.done()?;
        Ok(DamageMark { file, block, check })
    }

    /// The mark's file name: the file's id and the block's place in hex, so a file and a block
    /// have one mark.
    pub fn file_name(&self) -> String {
        format!("{:016x}-{:08x}.damage", self.file.get(), self.block)
    }
}
