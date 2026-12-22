//! Hard-linked and copied backups for disk-backed views, plus the thread-safe
//! [`DiskViewHandle`] used to request online backups and run online checks.
//!
//! # Hard-linked backup directory layout
//!
//! Each hard-linked backup lives in a subdirectory named
//! `backup-<generation>/` under the view's directory (20 zero-padded ASCII
//! decimal digits matching `MANIFEST-<generation>`). Files are written and
//! synced in strict crash-safe order:
//!
//! 1. Create `backup-<generation>/` and sync the parent directory.
//! 2. Record `<generation>` alongside any previous generation in `BACKUPS`
//!    (written as `BACKUPS.tmp`, synced, renamed, parent synced).
//! 3. Hard-link every run named by the manifest via [`Dir::link_into`] and sync
//!    `backup-<generation>/`.
//! 4. Write `BACKUP.tmp` (one storage unit with CRC-32C), sync it, rename to
//!    `BACKUP`, and sync `backup-<generation>/`.
//! 5. Hard-link `MANIFEST-<generation>` via [`Dir::link_into`] and sync
//!    `backup-<generation>/` — this sync is the backup's atomic commit point.
//! 6. Remove any older complete backup's files (`MANIFEST-*` first and synced
//!    before unlinking `BACKUP` and run links highest-first, then synced), and
//!    shrink `BACKUPS` to `[<generation>]`.
//!
//! # `BACKUP` record format (one unit, little-endian)
//!
//! - `0..4`: magic `ZRVB`
//! - `4..8`: format version `1` (`u32`)
//! - `8..16`: manifest generation (`u64`, `>= 1`)
//! - `16..24`: replica identifier (`u64`, `0` for a standalone node)
//! - `24..32`: checkpoint position `P` (`u64`)
//! - `32..40`: journal epoch (`u64`, `>= 1`)
//! - `40..48`: journal sequence (`u64`)
//! - `48`: `has_anchor` (`u8`, `0` or `1`)
//! - `49..52`: reserved (`[u8; 3]`, zero)
//! - `52..60`: `anchor.first` (`u64`, zero when `has_anchor == 0`)
//! - `60..64`: `anchor.count` (`u32`, `>= 1` when `has_anchor == 1`, zero otherwise)
//! - `64..72`: `anchor.chain_hash` (`u64`, zero when `has_anchor == 0`)
//! - `72..76`: CRC-32C over bytes `0..72` (`u32`)
//! - `76..unit_bytes`: zero padding
//!
//! # `BACKUPS` index format (one unit, little-endian)
//!
//! Because [`Dir::list`] lists regular files only (not subdirectories), the
//! view directory keeps a one-unit index file `BACKUPS` recording known backup
//! generations so opening (including opening a marked view) can locate the
//! newest complete backup and report its log pin without scanning run files.
//!
//! - `0..4`: magic `ZRVI`
//! - `4..8`: format version `1` (`u32`)
//! - `8..12`: count of generations `N` (`u32`, `<= 64`)
//! - `12..16`: reserved (`u32`, zero)
//! - `16..16 + 8*N`: strictly ascending nonzero manifest generations (`u64`)
//! - `16 + 8*N..20 + 8*N`: CRC-32C over bytes `0..16 + 8*N` (`u32`)
//! - remaining bytes to `unit_bytes`: zero padding

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zr_base::crc32c;
use zr_core::{Lsn, StoreError};
use zr_io::{Dir, MAX_WRITE_UNIT, MIN_WRITE_UNIT};

use super::back::{BackError, BackupInfo, Damage, FoundBy, LogAnchor};
use super::block::is_valid_unit;
use super::check::{self, CheckReport};
use super::manifest::{
    MANIFEST_TMP, Manifest, ManifestHeader, ManifestRun, is_zero_manifest_name, manifest_file_name,
    manifest_unsynced_name, parse_manifest_name, parse_manifest_unsynced_name, read_manifest,
    read_manifest_header, write_manifest_durable,
};
use super::reader::Shared;
use super::run::{parse_run_name, parse_run_tmp_name, run_file_name, run_tmp_name};
use super::runs::is_zero_run_name;
use crate::util::{le_u32, le_u64, parse_number, read_full, remove_if_present, zeroed};

/// Directory name prefix for hard-linked backups inside a view directory.
pub const BACKUP_DIR_PREFIX: &str = "backup-";

/// File name of the backup metadata record inside each backup directory.
pub const BACKUP_RECORD_NAME: &str = "BACKUP";

/// Temporary file name used while writing and syncing [`BACKUP_RECORD_NAME`].
pub const BACKUP_RECORD_TMP: &str = "BACKUP.tmp";

/// Four-byte magic at the start of every `BACKUP` record (`ZRVB`).
pub const BACKUP_MAGIC: [u8; 4] = *b"ZRVB";

/// Current on-disk `BACKUP` record format version.
pub const BACKUP_VERSION: u32 = 1;

/// Number of leading bytes in a `BACKUP` record covered by CRC-32C (`0..72`).
pub const BACKUP_HEADER_SEALED_BYTES: usize = 72;

/// Encoded header length of a `BACKUP` record including its CRC-32C (`0..76`).
pub const BACKUP_HEADER_BYTES: usize = BACKUP_HEADER_SEALED_BYTES + 4;

/// File name of the durable backup-generation index in the view directory.
pub const BACKUP_INDEX_NAME: &str = "BACKUPS";

/// Temporary staging file written before renaming to [`BACKUP_INDEX_NAME`].
pub const BACKUP_INDEX_TMP: &str = "BACKUPS.tmp";

/// Four-byte magic at the start of every `BACKUPS` index file (`ZRVI`).
pub const BACKUP_INDEX_MAGIC: [u8; 4] = *b"ZRVI";

/// Current on-disk `BACKUPS` index format version.
pub const BACKUP_INDEX_VERSION: u32 = 1;

/// Maximum number of backup generations stored in a single `BACKUPS` index unit.
pub const MAX_INDEXED_BACKUPS: usize = 64;

/// Streaming copy buffer size for off-device backup copies and restores (1 MiB).
pub(crate) const BACKUP_COPY_BYTES: usize = 1 << 20;

/// Formats the subdirectory name for a hard-linked backup of `generation`.
pub fn backup_dir_name(generation: u64) -> String {
    format!("{BACKUP_DIR_PREFIX}{generation:020}")
}

/// Parses a `backup-<20 digits>` subdirectory name into its nonzero generation.
pub fn parse_backup_dir_name(name: &str) -> Option<u64> {
    parse_number(name.strip_prefix(BACKUP_DIR_PREFIX)?).filter(|&g| g > 0)
}

/// Failure returned when decoding or validating a `BACKUP` metadata record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupRecordError {
    /// Stable human-readable refusal reason.
    pub reason: &'static str,
    /// Stored checksum when CRC verification failed (`0` otherwise).
    pub expected_crc: u32,
    /// Computed checksum when CRC verification failed (`0` otherwise).
    pub found_crc: u32,
}

const UNSUPPORTED_BACKUP_VERSION_REASON: &str = "unsupported BACKUP format version";

impl BackupRecordError {
    const fn new(reason: &'static str) -> Self {
        Self {
            reason,
            expected_crc: 0,
            found_crc: 0,
        }
    }

    const fn version(found: u32) -> Self {
        Self {
            reason: UNSUPPORTED_BACKUP_VERSION_REASON,
            expected_crc: BACKUP_VERSION,
            found_crc: found,
        }
    }

    pub(crate) fn unsupported_version(&self) -> Option<u32> {
        (self.reason == UNSUPPORTED_BACKUP_VERSION_REASON
            && self.expected_crc == BACKUP_VERSION
            && self.found_crc != BACKUP_VERSION)
            .then_some(self.found_crc)
    }

    const fn crc(reason: &'static str, expected_crc: u32, found_crc: u32) -> Self {
        Self {
            reason,
            expected_crc,
            found_crc,
        }
    }
}

impl fmt::Display for BackupRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(found) = self.unsupported_version() {
            write!(
                f,
                "BACKUP record has format version {found}; this code reads version {BACKUP_VERSION}"
            )
        } else if self.expected_crc != self.found_crc {
            write!(
                f,
                "{} (expected {:08x}, found {:08x})",
                self.reason, self.expected_crc, self.found_crc
            )
        } else {
            f.write_str(self.reason)
        }
    }
}

impl std::error::Error for BackupRecordError {}

impl From<BackupRecordError> for StoreError {
    fn from(e: BackupRecordError) -> StoreError {
        if e.unsupported_version().is_some() {
            StoreError::Invalid(format!("the backup record cannot be read: {e}"))
        } else {
            StoreError::Corrupt(format!("the backup record failed its check: {e}"))
        }
    }
}

/// Metadata stored in `backup-<generation>/BACKUP` (one unit, CRC-32C sealed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupRecord {
    /// Manifest generation captured by this backup (`>= 1`).
    pub generation: u64,
    /// Replica identifier on which the backup was taken (`0` for standalone).
    pub replica: u64,
    /// Checkpoint position `P` covered durably by this backup.
    pub position: Lsn,
    /// Journal epoch recorded by the backup's manifest (`>= 1`).
    pub journal_epoch: u64,
    /// Journal sequence recorded by the backup's manifest.
    pub journal_seq: u64,
    /// Batch anchor in the partition log holding `position`, if available.
    pub anchor: Option<LogAnchor>,
}

impl BackupRecord {
    /// Builds a validated `BackupRecord` from `manifest`, `replica`, and `anchor`.
    pub fn for_manifest(
        manifest: &Manifest,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<Self, StoreError> {
        let pos = manifest.header.position;
        if let Some(a) = anchor
            && !a.contains(pos)
        {
            return Err(StoreError::Invalid(format!(
                "backup log anchor (first={}, count={}) does not contain checkpoint position {pos}",
                a.first, a.count
            )));
        }
        Ok(Self {
            generation: manifest.header.generation,
            replica,
            position: pos,
            journal_epoch: manifest.header.journal_epoch,
            journal_seq: manifest.header.journal_seq,
            anchor,
        })
    }

    /// Encodes this record into a zero-padded buffer of exact size `unit_bytes`.
    pub fn encode(&self, unit_bytes: usize) -> Result<Vec<u8>, StoreError> {
        if !is_valid_unit(unit_bytes) {
            return Err(StoreError::Invalid(format!(
                "invalid backup record unit size {unit_bytes}"
            )));
        }
        if self.generation == 0 {
            return Err(StoreError::Invalid(
                "backup record generation must be nonzero".into(),
            ));
        }
        if self.journal_epoch == 0 {
            return Err(StoreError::Invalid(
                "backup record journal epoch must be nonzero".into(),
            ));
        }
        if let Some(a) = self.anchor
            && !a.contains(self.position)
        {
            return Err(StoreError::Invalid(format!(
                "backup log anchor (first={}, count={}) does not contain position {}",
                a.first, a.count, self.position
            )));
        }
        let mut out = zeroed(unit_bytes)?;
        out[0..4].copy_from_slice(&BACKUP_MAGIC);
        out[4..8].copy_from_slice(&BACKUP_VERSION.to_le_bytes());
        out[8..16].copy_from_slice(&self.generation.to_le_bytes());
        out[16..24].copy_from_slice(&self.replica.to_le_bytes());
        out[24..32].copy_from_slice(&self.position.0.to_le_bytes());
        out[32..40].copy_from_slice(&self.journal_epoch.to_le_bytes());
        out[40..48].copy_from_slice(&self.journal_seq.to_le_bytes());
        if let Some(a) = self.anchor {
            out[48] = 1;
            out[52..60].copy_from_slice(&a.first.0.to_le_bytes());
            out[60..64].copy_from_slice(&a.count.to_le_bytes());
            out[64..72].copy_from_slice(&a.chain_hash.to_le_bytes());
        }
        let crc = crc32c(&out[..BACKUP_HEADER_SEALED_BYTES]);
        out[BACKUP_HEADER_SEALED_BYTES..BACKUP_HEADER_BYTES].copy_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Decodes and strictly validates a complete one-unit `BACKUP` record.
    pub fn decode(raw: &[u8]) -> Result<Self, BackupRecordError> {
        if !is_valid_unit(raw.len()) {
            return Err(BackupRecordError::new(
                "BACKUP length is not a valid storage unit",
            ));
        }
        if raw[0..4] != BACKUP_MAGIC {
            return Err(BackupRecordError::new("bad BACKUP magic"));
        }
        let stored_crc = le_u32(raw, BACKUP_HEADER_SEALED_BYTES);
        let computed_crc = crc32c(&raw[..BACKUP_HEADER_SEALED_BYTES]);
        if stored_crc != computed_crc {
            return Err(BackupRecordError::crc(
                "BACKUP checksum mismatch",
                stored_crc,
                computed_crc,
            ));
        }
        let version = le_u32(raw, 4);
        if version != BACKUP_VERSION {
            return Err(BackupRecordError::version(version));
        }
        if raw[BACKUP_HEADER_BYTES..].iter().any(|&b| b != 0) {
            return Err(BackupRecordError::new("nonzero trailing padding in BACKUP"));
        }
        let generation = le_u64(raw, 8);
        if generation == 0 {
            return Err(BackupRecordError::new("BACKUP generation is zero"));
        }
        let replica = le_u64(raw, 16);
        let position = Lsn(le_u64(raw, 24));
        let journal_epoch = le_u64(raw, 32);
        if journal_epoch == 0 {
            return Err(BackupRecordError::new("BACKUP journal epoch is zero"));
        }
        let journal_seq = le_u64(raw, 40);
        if raw[49..52] != [0, 0, 0] {
            return Err(BackupRecordError::new("nonzero reserved bytes in BACKUP"));
        }
        let anchor_first = Lsn(le_u64(raw, 52));
        let anchor_count = le_u32(raw, 60);
        let anchor_chain_hash = le_u64(raw, 64);
        let anchor = match raw[48] {
            0 => {
                if anchor_first.0 != 0 || anchor_count != 0 || anchor_chain_hash != 0 {
                    return Err(BackupRecordError::new(
                        "nonzero anchor fields when BACKUP records no anchor",
                    ));
                }
                None
            }
            1 => {
                let a = LogAnchor {
                    first: anchor_first,
                    count: anchor_count,
                    chain_hash: anchor_chain_hash,
                };
                if !a.contains(position) {
                    return Err(BackupRecordError::new(
                        "BACKUP anchor does not contain backup position",
                    ));
                }
                Some(a)
            }
            _ => {
                return Err(BackupRecordError::new("invalid anchor flag byte in BACKUP"));
            }
        };
        Ok(Self {
            generation,
            replica,
            position,
            journal_epoch,
            journal_seq,
            anchor,
        })
    }

    /// Reads and validates `BACKUP` inside `bk_dir`.
    ///
    /// When `expected_unit` is `Some(u)`, requires the file length to equal `u`.
    /// Missing files return `StoreError::Corrupt` naming the missing record.
    pub fn read_from(bk_dir: &dyn Dir, expected_unit: Option<usize>) -> Result<Self, StoreError> {
        let (rec, _) = read_record_counted(bk_dir, expected_unit).map_err(|e| match e {
            ReadRecordError::Io(io) => StoreError::Io(io),
            ReadRecordError::Missing => StoreError::Corrupt(format!(
                "the backup is missing its {BACKUP_RECORD_NAME} record"
            )),
            ReadRecordError::Corrupt(err) => err.into(),
        })?;
        Ok(rec)
    }

    /// Checks that this record's generation, checkpoint, and journal mark match `header`.
    pub fn matches_header(&self, header: &ManifestHeader) -> Result<(), &'static str> {
        if self.generation != header.generation {
            return Err("BACKUP generation does not match manifest generation");
        }
        if self.position != header.position {
            return Err("BACKUP position does not match manifest position");
        }
        if self.journal_epoch != header.journal_epoch {
            return Err("BACKUP journal epoch does not match manifest journal epoch");
        }
        if self.journal_seq != header.journal_seq {
            return Err("BACKUP journal sequence does not match manifest journal sequence");
        }
        Ok(())
    }

    /// Writes `self` atomically into `bk_dir` via `BACKUP.tmp`, sync, rename,
    /// and directory sync.
    pub(crate) fn write_to(&self, bk_dir: &dyn Dir, unit_bytes: usize) -> Result<(), StoreError> {
        let encoded = self.encode(unit_bytes)?;
        if bk_dir.exists(BACKUP_RECORD_TMP)? {
            remove_if_present(bk_dir, BACKUP_RECORD_TMP)?;
        }
        let mut file = bk_dir.create(BACKUP_RECORD_TMP)?;
        if let Err(e) = file.write_at(0, &encoded).and_then(|()| file.sync()) {
            drop(file);
            let _ = remove_if_present(bk_dir, BACKUP_RECORD_TMP);
            return Err(StoreError::Io(e));
        }
        drop(file);
        bk_dir.rename(BACKUP_RECORD_TMP, BACKUP_RECORD_NAME)?;
        bk_dir.sync()?;
        Ok(())
    }
}

/// Internal error when reading `BACKUP` with byte counts preserved.
pub(crate) enum ReadRecordError {
    Io(io::Error),
    Missing,
    Corrupt(BackupRecordError),
}

/// Reads and validates `BACKUP` from `bk_dir`, returning `(record, bytes_read)`.
pub(crate) fn read_record_counted(
    bk_dir: &dyn Dir,
    expected_unit: Option<usize>,
) -> Result<(BackupRecord, u64), ReadRecordError> {
    let file = match bk_dir.open(BACKUP_RECORD_NAME) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(ReadRecordError::Missing),
        Err(e) => return Err(ReadRecordError::Io(e)),
    };
    let len = file.len().map_err(ReadRecordError::Io)?;
    if len == 0 {
        return Err(ReadRecordError::Corrupt(BackupRecordError::new(
            "BACKUP file is empty",
        )));
    }
    if len < MIN_WRITE_UNIT as u64 || len > MAX_WRITE_UNIT as u64 {
        return Err(ReadRecordError::Corrupt(BackupRecordError::new(
            "BACKUP length is not a valid storage unit",
        )));
    }
    if let Some(u) = expected_unit
        && len != u as u64
    {
        return Err(ReadRecordError::Corrupt(BackupRecordError::new(
            "BACKUP length does not match manifest unit size",
        )));
    }
    let len_usize = usize::try_from(len).map_err(|_| {
        ReadRecordError::Corrupt(BackupRecordError::new("BACKUP length overflows memory"))
    })?;
    let mut raw = zeroed(len_usize).map_err(|e| match e {
        StoreError::Io(io) => ReadRecordError::Io(io),
        _ => ReadRecordError::Corrupt(BackupRecordError::new("BACKUP buffer allocation failed")),
    })?;
    if !read_full(&*file, 0, &mut raw).map_err(ReadRecordError::Io)? {
        return Err(ReadRecordError::Corrupt(BackupRecordError::new(
            "unexpected end of BACKUP file",
        )));
    }
    let rec = BackupRecord::decode(&raw).map_err(ReadRecordError::Corrupt)?;
    Ok((rec, len))
}

/// Summary returned after completing a hard-linked or copied backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupResult {
    /// Manifest generation captured by the backup (`0` for non-manifest backs).
    pub generation: u64,
    /// Subdirectory name (`backup-<generation>`) for hard-linked backups inside
    /// the view directory, or `None` for off-device copies.
    pub dir_name: Option<String>,
    /// Replica identifier written to `BACKUP`.
    pub replica: u64,
    /// Checkpoint position `P` covered durably by the backup (equal to the
    /// view's checkpoint after flushing both tables).
    pub position: Lsn,
    /// Journal epoch recorded in the backup manifest and `BACKUP` record.
    pub journal_epoch: u64,
    /// Journal sequence recorded in the backup manifest and `BACKUP` record.
    pub journal_seq: u64,
    /// Number of sorted run files included in the backup.
    pub runs: u64,
    /// Log anchor recorded in `BACKUP`, if supplied by the caller.
    pub anchor: Option<LogAnchor>,
}

/// Encodes a one-unit `BACKUPS` generation index sorted ascending and deduplicated.
fn encode_backup_index(generations: &[u64], unit_bytes: usize) -> Result<Vec<u8>, StoreError> {
    if !is_valid_unit(unit_bytes) {
        return Err(StoreError::Invalid(format!(
            "invalid backup index unit size {unit_bytes}"
        )));
    }
    let mut unique = BTreeSet::new();
    for &g in generations {
        if g == 0 {
            return Err(StoreError::Invalid(
                "backup index generation must be nonzero".into(),
            ));
        }
        unique.insert(g);
    }
    // Keep at most the newest `MAX_INDEXED_BACKUPS` generations to stay bounded.
    let mut kept: Vec<u64> = unique.into_iter().collect();
    if kept.len() > MAX_INDEXED_BACKUPS {
        let drop_n = kept.len() - MAX_INDEXED_BACKUPS;
        kept.drain(..drop_n);
    }
    let sealed = 16 + kept.len() * 8;
    let total = sealed + 4;
    if total > unit_bytes {
        return Err(StoreError::Invalid(
            "backup index exceeds one storage unit".into(),
        ));
    }
    let mut out = zeroed(unit_bytes)?;
    out[0..4].copy_from_slice(&BACKUP_INDEX_MAGIC);
    out[4..8].copy_from_slice(&BACKUP_INDEX_VERSION.to_le_bytes());
    out[8..12].copy_from_slice(&(kept.len() as u32).to_le_bytes());
    for (idx, &g) in kept.iter().enumerate() {
        let off = 16 + idx * 8;
        out[off..off + 8].copy_from_slice(&g.to_le_bytes());
    }
    let crc = crc32c(&out[..sealed]);
    out[sealed..total].copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}

#[derive(Debug)]
enum BackupIndexDecodeError {
    Corrupt(&'static str),
    Version(u32),
}

/// Decodes and strictly validates a one-unit `BACKUPS` generation index.
fn decode_backup_index(raw: &[u8]) -> Result<Vec<u64>, BackupIndexDecodeError> {
    if !is_valid_unit(raw.len()) {
        return Err(BackupIndexDecodeError::Corrupt(
            "BACKUPS length is not a valid storage unit",
        ));
    }
    if raw[0..4] != BACKUP_INDEX_MAGIC {
        return Err(BackupIndexDecodeError::Corrupt("bad BACKUPS magic"));
    }
    let count = le_u32(raw, 8) as usize;
    let Some(sealed) = count.checked_mul(8).and_then(|n| 16usize.checked_add(n)) else {
        return Err(BackupIndexDecodeError::Corrupt(
            "BACKUPS count overflows unit",
        ));
    };
    let Some(total) = sealed.checked_add(4) else {
        return Err(BackupIndexDecodeError::Corrupt(
            "BACKUPS count overflows unit",
        ));
    };
    if total > raw.len() {
        return Err(BackupIndexDecodeError::Corrupt(
            "BACKUPS count overflows unit",
        ));
    }
    let stored = le_u32(raw, sealed);
    let computed = crc32c(&raw[..sealed]);
    if stored != computed {
        return Err(BackupIndexDecodeError::Corrupt("BACKUPS checksum mismatch"));
    }
    let version = le_u32(raw, 4);
    if version != BACKUP_INDEX_VERSION {
        return Err(BackupIndexDecodeError::Version(version));
    }
    if count > MAX_INDEXED_BACKUPS {
        return Err(BackupIndexDecodeError::Corrupt(
            "BACKUPS count exceeds maximum",
        ));
    }
    if le_u32(raw, 12) != 0 {
        return Err(BackupIndexDecodeError::Corrupt(
            "nonzero reserved bytes in BACKUPS",
        ));
    }
    if raw[total..].iter().any(|&b| b != 0) {
        return Err(BackupIndexDecodeError::Corrupt(
            "nonzero trailing padding in BACKUPS",
        ));
    }
    let mut gens = Vec::with_capacity(count);
    let mut prev = 0u64;
    for idx in 0..count {
        let g = le_u64(raw, 16 + idx * 8);
        if g == 0 || g <= prev {
            return Err(BackupIndexDecodeError::Corrupt(
                "BACKUPS generations are not strictly ascending and nonzero",
            ));
        }
        prev = g;
        gens.push(g);
    }
    Ok(gens)
}

/// Reads the `BACKUPS` index file from `dir`, returning empty when absent.
pub(crate) fn read_backup_index(dir: &dyn Dir) -> Result<Vec<u64>, StoreError> {
    if !dir.exists(BACKUP_INDEX_NAME)? {
        return Ok(Vec::new());
    }
    let file = dir.open(BACKUP_INDEX_NAME)?;
    let len = file.len()?;
    if len < MIN_WRITE_UNIT as u64 || len > MAX_WRITE_UNIT as u64 {
        return Err(StoreError::Corrupt(format!(
            "{BACKUP_INDEX_NAME} length {len} is not a valid storage unit"
        )));
    }
    let len_usize = usize::try_from(len).map_err(|_| {
        StoreError::Corrupt(format!("{BACKUP_INDEX_NAME} length {len} overflows memory"))
    })?;
    let mut raw = zeroed(len_usize)?;
    if !read_full(&*file, 0, &mut raw)? {
        return Err(StoreError::Corrupt(format!(
            "unexpected end of {BACKUP_INDEX_NAME}"
        )));
    }
    decode_backup_index(&raw).map_err(|err| match err {
        BackupIndexDecodeError::Version(v) => StoreError::Invalid(format!(
            "{BACKUP_INDEX_NAME} has format version {v}; this code reads version {BACKUP_INDEX_VERSION}"
        )),
        BackupIndexDecodeError::Corrupt(reason) => StoreError::Corrupt(reason.into()),
    })
}

/// Checks whether `BACKUPS` has a valid-CRC unsupported format version, leaving
/// absent or corrupt index files to `link_backup`'s repair path.
pub(crate) fn check_backup_index_version(dir: &dyn Dir) -> Result<(), StoreError> {
    match read_backup_index(dir) {
        Ok(_) | Err(StoreError::Corrupt(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Returns the highest generation recorded in `BACKUPS`, or `0` when absent or
/// corrupt. Propagates real storage I/O errors directly.
pub(crate) fn max_indexed_backup_gen_best_effort(dir: &dyn Dir) -> Result<u64, StoreError> {
    match read_backup_index(dir) {
        Ok(gens) => Ok(gens.into_iter().max().unwrap_or(0)),
        Err(StoreError::Corrupt(_)) => Ok(0),
        Err(e) => Err(e),
    }
}

/// Builds the bounded generation list `[prior..., new_gen]` capped at
/// [`MAX_INDEXED_BACKUPS`], pruning older *incomplete* (manifest-less or
/// missing subdirectory) entries before ever dropping a complete backup entry.
fn prune_index_for_insert(
    dir: &dyn Dir,
    prior_gens: &[u64],
    new_gen: u64,
) -> Result<Vec<u64>, StoreError> {
    let mut unique = BTreeSet::new();
    for &g in prior_gens {
        if g > 0 {
            unique.insert(g);
        }
    }
    unique.insert(new_gen);
    if unique.len() <= MAX_INDEXED_BACKUPS {
        return Ok(unique.into_iter().collect());
    }
    let mut complete = Vec::new();
    let mut incomplete = Vec::new();
    for g in unique {
        if g == new_gen {
            complete.push(g);
            continue;
        }
        let has_manifest = match dir.open_subdir(&backup_dir_name(g)) {
            Ok(Some(sub)) => sub.exists(&manifest_file_name(g))?,
            Ok(None) => false,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => false,
            Err(e) => return Err(StoreError::Io(e)),
        };
        if has_manifest {
            complete.push(g);
        } else {
            incomplete.push(g);
        }
    }
    if complete.len() >= MAX_INDEXED_BACKUPS {
        let drop_n = complete.len() - MAX_INDEXED_BACKUPS;
        complete.drain(..drop_n);
        return Ok(complete);
    }
    let room_for_incomplete = MAX_INDEXED_BACKUPS - complete.len();
    if incomplete.len() > room_for_incomplete {
        let drop_n = incomplete.len() - room_for_incomplete;
        incomplete.drain(..drop_n);
    }
    complete.extend(incomplete);
    complete.sort_unstable();
    Ok(complete)
}

/// Writes `BACKUPS` atomically via `BACKUPS.tmp`, sync, rename, and `dir.sync()`.
fn write_backup_index(
    dir: &dyn Dir,
    generations: &[u64],
    unit_bytes: usize,
) -> Result<(), StoreError> {
    let write_unit = unit_bytes.max(dir.write_unit()).max(MIN_WRITE_UNIT);
    let encoded = encode_backup_index(generations, write_unit)?;
    if dir.exists(BACKUP_INDEX_TMP)? {
        remove_if_present(dir, BACKUP_INDEX_TMP)?;
    }
    let mut file = dir.create(BACKUP_INDEX_TMP)?;
    if let Err(e) = file.write_at(0, &encoded).and_then(|()| file.sync()) {
        drop(file);
        let _ = remove_if_present(dir, BACKUP_INDEX_TMP);
        return Err(StoreError::Io(e));
    }
    drop(file);
    dir.rename(BACKUP_INDEX_TMP, BACKUP_INDEX_NAME)?;
    dir.sync()?;
    Ok(())
}

/// Checks whether `bk_dir` holds a complete backup for `generation`:
/// `MANIFEST-<generation>`, a matching valid `BACKUP` record, and directory
/// entries for every run named by the manifest.
///
/// Returns `Ok(None)` when `MANIFEST-<generation>` is absent (incomplete backup),
/// `Ok(Some(record))` when metadata and run listing are complete, and
/// `Err(StoreError::Corrupt(_))` when `MANIFEST-<generation>` is present but
/// any metadata check fails or a named run is missing. Does not read run blocks;
/// use [`super::DiskViewStore::check_backup`] for a full uncached block check.
pub fn is_complete_backup(
    bk_dir: &dyn Dir,
    generation: u64,
) -> Result<Option<BackupRecord>, StoreError> {
    if generation == 0 {
        return Err(StoreError::Invalid(
            "backup generation must be nonzero".into(),
        ));
    }
    let mname = manifest_file_name(generation);
    if !bk_dir.exists(&mname)? || bk_dir.exists(&manifest_unsynced_name(generation))? {
        return Ok(None);
    }
    let manifest = match read_manifest(bk_dir, generation, FoundBy::Check) {
        Ok(m) => m,
        Err(BackError::Store(e)) => return Err(e),
        Err(BackError::Damage(_)) => {
            return Err(StoreError::Corrupt(format!(
                "backup manifest {mname} failed its check"
            )));
        }
    };
    let record = BackupRecord::read_from(bk_dir, Some(manifest.header.unit_bytes as usize))?;
    if let Err(reason) = record.matches_header(&manifest.header) {
        return Err(StoreError::Corrupt(reason.into()));
    }
    let present: BTreeSet<u64> = bk_dir
        .list()?
        .iter()
        .filter_map(|n| parse_run_name(n))
        .collect();
    for entry in &manifest.runs {
        let num = entry.meta.header.run;
        if !present.contains(&num) {
            return Err(StoreError::Corrupt(format!(
                "backup is missing run file {}",
                run_file_name(num)
            )));
        }
    }
    Ok(Some(record))
}

/// Lists all complete hard-linked backups discoverable from `dir` (via
/// `BACKUPS` and the highest manifest generation), sorted by ascending
/// generation. Does not read run blocks.
pub fn list_complete_backups(dir: &dyn Dir) -> Result<Vec<BackupRecord>, StoreError> {
    let mut candidates: BTreeSet<u64> = read_backup_index(dir)?.into_iter().collect();
    if let Some(highest) = dir
        .list()?
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .max()
    {
        candidates.insert(highest);
    }
    let mut out = Vec::new();
    for g in candidates {
        let bk_dir = match dir.open_subdir(&backup_dir_name(g)) {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => break,
            Err(e) => return Err(StoreError::Io(e)),
        };
        if let Some(rec) = is_complete_backup(&*bk_dir, g)? {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Probes the newest complete backup's manifest header and `BACKUP` record for
/// the view's log pin, reading zero run files and never failing.
///
/// Returns `(pin, diagnostic_note)`. When a newest candidate has
/// `MANIFEST-<g>` present but its header or `BACKUP` record fails validation,
/// returns `(None, Some(note))` so marked open can report it after the mark text.
pub(crate) fn probe_latest_pin(
    dir: &dyn Dir,
    fallback_gen: Option<u64>,
) -> (Option<Lsn>, Option<String>) {
    let mut candidates = BTreeSet::new();
    let mut index_note = None;
    match read_backup_index(dir) {
        Ok(gens) => candidates.extend(gens),
        Err(e) => {
            index_note = Some(format!(
                "the backup index file {BACKUP_INDEX_NAME} failed its check and gives no pin ({e})"
            ));
        }
    }
    if let Some(g) = fallback_gen
        && g > 0
    {
        candidates.insert(g);
    }
    if candidates.is_empty() {
        return (None, index_note);
    }
    for g in candidates.into_iter().rev() {
        let name = backup_dir_name(g);
        let bk_dir = match dir.open_subdir(&name) {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return (None, index_note),
            Err(e) => {
                return (
                    None,
                    Some(format!(
                        "newest backup {name} could not be opened and gives no pin ({e})"
                    )),
                );
            }
        };
        let mname = manifest_file_name(g);
        match bk_dir.exists(&mname) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                return (
                    None,
                    Some(format!(
                        "newest backup {name} could not be checked and gives no pin ({e})"
                    )),
                );
            }
        }
        let mark = manifest_unsynced_name(g);
        match bk_dir.exists(&mark) {
            Ok(false) => {}
            Ok(true) => continue,
            Err(e) => {
                return (
                    None,
                    Some(format!(
                        "newest backup {name} could not be checked and gives no pin ({e})"
                    )),
                );
            }
        }
        let header = match read_manifest_header(&*bk_dir, g) {
            Ok(h) => h,
            Err(e) => {
                return (
                    None,
                    Some(format!(
                        "newest backup {name} failed its manifest header check and gives no pin ({e})"
                    )),
                );
            }
        };
        let rec = match BackupRecord::read_from(&*bk_dir, Some(header.unit_bytes as usize)) {
            Ok(r) => r,
            Err(e) => {
                return (
                    None,
                    Some(format!(
                        "newest backup {name} failed its {BACKUP_RECORD_NAME} check and gives no pin ({e})"
                    )),
                );
            }
        };
        if let Err(reason) = rec.matches_header(&header) {
            return (
                None,
                Some(format!(
                    "newest backup {name} record disagrees with its manifest and gives no pin ({reason})"
                )),
            );
        }
        return (Some(header.position), None);
    }
    (None, index_note)
}

/// Removes all files inside an obsolete backup directory, syncing after removing
/// the manifest so even a partial crash never leaves a manifest naming missing runs.
fn clear_backup_dir(bk_dir: &dyn Dir) -> io::Result<()> {
    let names = bk_dir.list()?;
    if names.is_empty() {
        return Ok(());
    }
    let mut manifests = Vec::new();
    let mut rest = Vec::new();
    for name in names {
        if name == MANIFEST_TMP
            || is_zero_manifest_name(&name)
            || parse_manifest_name(&name).is_some()
        {
            manifests.push(name);
        } else {
            rest.push(name);
        }
    }
    if !manifests.is_empty() {
        manifests.sort();
        for name in manifests.into_iter().rev() {
            remove_if_present(bk_dir, &name)?;
        }
        // Make manifest removal durable before unlinking BACKUP or any run file.
        bk_dir.sync()?;
    }
    if !rest.is_empty() {
        rest.sort();
        for name in rest.into_iter().rev() {
            remove_if_present(bk_dir, &name)?;
        }
        bk_dir.sync()?;
    }
    Ok(())
}

fn run_backup_damage(entry: &ManifestRun, unit: u64) -> Damage {
    Damage {
        found_by: FoundBy::Check,
        file: entry.meta.header.run,
        unit,
        first: entry.meta.header.first_lsn,
        last: entry.meta.header.last_lsn,
        expected: 0,
        found: 0,
    }
}

/// Checks whether `bk_dir` holds no stray temporary files or unsynced doubt
/// marks left by an earlier interrupted attempt.
fn has_stray_backup_temps(bk_dir: &dyn Dir) -> io::Result<bool> {
    Ok(bk_dir.list()?.iter().any(|name| {
        name == MANIFEST_TMP
            || name == BACKUP_RECORD_TMP
            || parse_run_tmp_name(name).is_some()
            || parse_manifest_unsynced_name(name).is_some()
    }))
}

/// Returns `Some(old_gen)` when `to` already holds an intact, durably synced
/// manifest (with all named runs present) that differs from `(gen_num,
/// header_crc, body_crc)`. Corrupt, unsynced, or manifest-less partial targets
/// return `Ok(None)` so retries over failed/stale targets continue to succeed.
fn conflicting_complete_backup(
    to: &dyn Dir,
    gen_num: u64,
    header_crc: u32,
    body_crc: u32,
) -> Result<Option<u64>, StoreError> {
    let names = to.list()?;
    let unsynced: BTreeSet<u64> = names
        .iter()
        .filter_map(|n| parse_manifest_unsynced_name(n))
        .collect();
    let mut manifests: Vec<u64> = names
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .collect();
    if manifests.is_empty() {
        return Ok(None);
    }
    manifests.sort_unstable();
    let present_runs: BTreeSet<u64> = names.iter().filter_map(|n| parse_run_name(n)).collect();
    for g in manifests.into_iter().rev() {
        if unsynced.contains(&g) {
            continue;
        }
        let existing = match read_manifest(to, g, FoundBy::Check) {
            Ok(m) => m,
            Err(BackError::Store(e)) => return Err(e),
            Err(BackError::Damage(_)) => continue,
        };
        let all_runs = existing
            .runs
            .iter()
            .all(|e| present_runs.contains(&e.meta.header.run));
        if !all_runs {
            continue;
        }
        let same_manifest = g == gen_num
            && existing.header.header_crc == header_crc
            && existing.header.body_crc == body_crc;
        if !same_manifest {
            return Ok(Some(g));
        }
    }
    Ok(None)
}

/// Creates a hard-linked backup of `manifest` and its runs in
/// `dir/backup-<generation>/` in strict crash-safe order:
/// link runs -> sync -> write & sync `BACKUP` -> link manifest -> sync ->
/// clear older backups -> shrink `BACKUPS`.
///
/// Recovers automatically if `BACKUPS` itself was corrupted by completing and
/// syncing `backup-<generation>/` first and then atomically rewriting `BACKUPS`.
pub(crate) fn link_backup(
    dir: &dyn Dir,
    manifest: &Manifest,
    replica: u64,
    anchor: Option<LogAnchor>,
) -> Result<BackupInfo, BackError> {
    let record = BackupRecord::for_manifest(manifest, replica, anchor)?;
    let gen_num = manifest.header.generation;
    let unit_bytes = manifest.header.unit_bytes as usize;
    let unit_u64 = u64::from(manifest.header.unit_bytes);
    let mname = manifest_file_name(gen_num);

    // Pre-verify source manifest and every source run length before mutating anything.
    if !dir.exists(&mname)? {
        return Err(BackError::Damage(Damage {
            found_by: FoundBy::Check,
            file: gen_num,
            unit: 0,
            first: Lsn(0),
            last: manifest.header.position,
            expected: 0,
            found: 0,
        }));
    }
    for entry in &manifest.runs {
        let rname = run_file_name(entry.meta.header.run);
        let src = match dir.open(&rname) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(BackError::Damage(run_backup_damage(entry, 0)));
            }
            Err(e) => return Err(BackError::Store(StoreError::Io(e))),
        };
        let expected_len = u64::from(entry.meta.header.units)
            .checked_mul(unit_u64)
            .ok_or_else(|| BackError::Damage(run_backup_damage(entry, 0)))?;
        if src.len()? != expected_len {
            return Err(BackError::Damage(run_backup_damage(entry, 0)));
        }
    }

    let (prior_gens, index_corrupt) = match read_backup_index(dir) {
        Ok(gens) => (gens, false),
        Err(StoreError::Corrupt(_)) => {
            // Preserve any fallback candidate discovered from directory manifests
            // and repair BACKUPS atomically once the new backup is durable.
            let discovered: Vec<u64> = dir
                .list()?
                .iter()
                .filter_map(|n| parse_manifest_name(n))
                .filter(|&g| g != gen_num)
                .collect();
            (discovered, true)
        }
        Err(e) => return Err(BackError::Store(e)),
    };
    let bk_name = backup_dir_name(gen_num);
    if !index_corrupt && !prior_gens.contains(&gen_num) {
        let combined = prune_index_for_insert(dir, &prior_gens, gen_num)?;
        write_backup_index(dir, &combined, unit_bytes)?;
    }
    let bk_dir = dir.subdir(&bk_name)?;
    dir.sync()?;

    // Check whether a complete backup of this exact immutable generation already
    // exists (verifying full decoded manifest CRCs, all run lengths, and zero
    // stray temporary files).
    let mut already_complete = false;
    if bk_dir.exists(&mname)? {
        let manifest_ok = match read_manifest(&*bk_dir, gen_num, FoundBy::Check) {
            Ok(existing) => {
                existing.header.position == manifest.header.position
                    && existing.header.header_crc == manifest.header.header_crc
                    && existing.header.body_crc == manifest.header.body_crc
            }
            Err(BackError::Store(e)) => return Err(BackError::Store(e)),
            Err(BackError::Damage(_)) => false,
        };
        let mut runs_ok = manifest_ok && !has_stray_backup_temps(&*bk_dir)?;
        if runs_ok {
            for entry in &manifest.runs {
                let rname = run_file_name(entry.meta.header.run);
                let expected_len = u64::from(entry.meta.header.units).saturating_mul(unit_u64);
                match bk_dir.open(&rname) {
                    Ok(f) if f.len()? == expected_len => {}
                    Ok(_) => {
                        runs_ok = false;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        runs_ok = false;
                        break;
                    }
                    Err(e) => return Err(BackError::Store(StoreError::Io(e))),
                }
            }
        }
        if runs_ok {
            let current_rec = match BackupRecord::read_from(&*bk_dir, Some(unit_bytes)) {
                Ok(r) => Some(r),
                Err(StoreError::Corrupt(_)) => None,
                Err(e) => return Err(BackError::Store(e)),
            };
            if current_rec != Some(record) {
                record.write_to(&*bk_dir, unit_bytes)?;
            }
            already_complete = true;
        } else {
            // Incomplete or mismatched manifest-bearing directory; remove
            // manifest first, sync, then rebuild cleanly below.
            clear_backup_dir(&*bk_dir)?;
        }
    }

    if !already_complete {
        // Remove any partial files left by an earlier interrupted attempt.
        clear_backup_dir(&*bk_dir)?;

        // 1. Link every sorted run named by the manifest, then sync the subdir.
        for entry in &manifest.runs {
            let rname = run_file_name(entry.meta.header.run);
            match dir.link_into(&rname, &bk_name, &rname) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(BackError::Damage(run_backup_damage(entry, 0)));
                }
                Err(e) => return Err(BackError::Store(StoreError::Io(e))),
            }
        }
        bk_dir.sync()?;

        // 2. Write and sync the BACKUP metadata record before linking the manifest.
        record.write_to(&*bk_dir, unit_bytes)?;

        // 3. Link the manifest guarded by its `.unsynced` doubt mark and sync
        //    — atomic commit point of the backup.
        let mark = manifest_unsynced_name(gen_num);
        if !bk_dir.exists(&mark)? {
            drop(bk_dir.create(&mark)?);
        }
        match dir.link_into(&mname, &bk_name, &mname) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = remove_if_present(&*bk_dir, &mark);
                return Err(BackError::Damage(Damage {
                    found_by: FoundBy::Check,
                    file: gen_num,
                    unit: 0,
                    first: Lsn(0),
                    last: manifest.header.position,
                    expected: 0,
                    found: 0,
                }));
            }
            Err(e) => {
                let _ = remove_if_present(&*bk_dir, &mark);
                return Err(BackError::Store(StoreError::Io(e)));
            }
        }
        bk_dir.sync()?;
        remove_if_present(&*bk_dir, &mark)?;
        bk_dir.sync()?;
    }

    // 4. Remove files of every older backup generation (manifest removed and
    //    synced first), remove their empty subdirectories (plus any empty
    //    `backup-*` subdirectories left behind), then write/shrink BACKUPS to
    //    `[gen_num]` (or sync the directory if only empty directories were swept).
    let mut had_older = false;
    let mut removed_any = false;
    for old_gen in prior_gens {
        if old_gen == gen_num {
            continue;
        }
        had_older = true;
        let old_name = backup_dir_name(old_gen);
        if let Some(old_dir) = dir.open_subdir(&old_name)? {
            clear_backup_dir(&*old_dir)?;
            drop(old_dir);
            if remove_empty_subdir_best_effort(dir, &old_name)? {
                removed_any = true;
            }
        }
    }
    let subdirs = match dir.list_subdirs() {
        Ok(subs) => subs,
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Vec::new(),
        Err(e) => return Err(BackError::Store(StoreError::Io(e))),
    };
    for sub in subdirs {
        if !sub.starts_with(BACKUP_DIR_PREFIX) || sub == bk_name {
            continue;
        }
        if let Some(old_dir) = dir.open_subdir(&sub)? {
            let is_empty = old_dir.list()?.is_empty();
            drop(old_dir);
            if is_empty && remove_empty_subdir_best_effort(dir, &sub)? {
                removed_any = true;
            }
        }
    }
    if had_older || index_corrupt {
        write_backup_index(dir, &[gen_num], unit_bytes)?;
    } else if removed_any {
        dir.sync()?;
    }

    Ok(BackupInfo {
        position: manifest.header.position,
        mark: manifest.header.journal_mark(),
        generation: gen_num,
        runs: manifest.runs.len() as u64,
    })
}

/// Removes an empty subdirectory, returning `Ok(true)` if removed or
/// `Ok(false)` when absent or unsupported by the directory backend.
pub(crate) fn remove_empty_subdir_best_effort(dir: &dyn Dir, name: &str) -> io::Result<bool> {
    match dir.remove_empty_subdir(name) {
        Ok(()) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Failure when streaming a single run file from one directory to another.
pub(crate) enum CopyRunError {
    Missing,
    BadLen,
    ShortRead { unit: u64 },
    Io(io::Error),
}

/// Atomically copies `src_dir/<run>.run` to `dst_dir/<run>.run` via `<run>.run.tmp`,
/// syncing the temporary file before renaming. Caller syncs `dst_dir`.
pub(crate) fn copy_run_file(
    src_dir: &dyn Dir,
    dst_dir: &dyn Dir,
    run: u64,
    expected_len: u64,
    unit_bytes: u64,
    buf: &mut Vec<u8>,
) -> Result<(), CopyRunError> {
    let final_name = run_file_name(run);
    let tmp_name = run_tmp_name(run);
    if dst_dir.exists(&tmp_name).map_err(CopyRunError::Io)? {
        remove_if_present(dst_dir, &tmp_name).map_err(CopyRunError::Io)?;
    }
    let src = match src_dir.open(&final_name) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(CopyRunError::Missing),
        Err(e) => return Err(CopyRunError::Io(e)),
    };
    let len = src.len().map_err(CopyRunError::Io)?;
    if len != expected_len {
        return Err(CopyRunError::BadLen);
    }
    if buf.is_empty() {
        *buf = zeroed(BACKUP_COPY_BYTES).map_err(|e| match e {
            StoreError::Io(io) => CopyRunError::Io(io),
            other => CopyRunError::Io(io::Error::other(other.to_string())),
        })?;
    }
    let mut dst = dst_dir.create(&tmp_name).map_err(CopyRunError::Io)?;
    let copied: Result<(), CopyRunError> = (|| {
        let mut offset = 0u64;
        while offset < len {
            let chunk = (len - offset).min(buf.len() as u64) as usize;
            match read_full(&*src, offset, &mut buf[..chunk]) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(CopyRunError::ShortRead {
                        unit: offset / unit_bytes,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(CopyRunError::ShortRead {
                        unit: offset / unit_bytes,
                    });
                }
                Err(e) => return Err(CopyRunError::Io(e)),
            }
            dst.write_at(offset, &buf[..chunk])
                .map_err(CopyRunError::Io)?;
            offset += chunk as u64;
        }
        dst.sync().map_err(CopyRunError::Io)?;
        Ok(())
    })();
    drop(dst);
    if let Err(err) = copied {
        let _ = remove_if_present(dst_dir, &tmp_name);
        return Err(err);
    }
    dst_dir
        .rename(&tmp_name, &final_name)
        .map_err(CopyRunError::Io)?;
    Ok(())
}

/// Copies a consistent set of `manifest`'s runs, `BACKUP` record, and manifest
/// into an arbitrary target directory `to`, syncing runs and `BACKUP` before
/// renaming the manifest into place, then sweeping superseded files.
pub(crate) fn copy_backup_dir(
    src_dir: &dyn Dir,
    to: &dyn Dir,
    manifest: &Manifest,
    replica: u64,
    anchor: Option<LogAnchor>,
) -> Result<BackupInfo, BackError> {
    let record = BackupRecord::for_manifest(manifest, replica, anchor)?;
    let mut copy_manifest = manifest.clone();
    let encoded = copy_manifest.encode()?;
    let gen_num = copy_manifest.header.generation;
    if let Some(existing_gen) = conflicting_complete_backup(
        to,
        gen_num,
        copy_manifest.header.header_crc,
        copy_manifest.header.body_crc,
    )? {
        return Err(StoreError::Invalid(format!(
            "target backup directory already holds a complete backup at generation {existing_gen}; \
             copy generation {gen_num} into a fresh directory so the earlier backup's BACKUP \
             record is not overwritten"
        ))
        .into());
    }
    let unit_bytes = copy_manifest.header.unit_bytes as usize;
    let unit_u64 = u64::from(copy_manifest.header.unit_bytes);
    let mut buf = Vec::new();
    let mut keep_runs = BTreeSet::new();

    for entry in &copy_manifest.runs {
        let num = entry.meta.header.run;
        keep_runs.insert(num);
        let expected_len = u64::from(entry.meta.header.units)
            .checked_mul(unit_u64)
            .ok_or_else(|| BackError::Damage(run_backup_damage(entry, 0)))?;
        copy_run_file(src_dir, to, num, expected_len, unit_u64, &mut buf).map_err(
            |err| match err {
                CopyRunError::Missing | CopyRunError::BadLen => {
                    BackError::Damage(run_backup_damage(entry, 0))
                }
                CopyRunError::ShortRead { unit } => {
                    BackError::Damage(run_backup_damage(entry, unit))
                }
                CopyRunError::Io(e) => BackError::Store(StoreError::Io(e)),
            },
        )?;
    }
    to.sync()?;

    // Write and sync BACKUP before renaming the manifest into place.
    record.write_to(to, unit_bytes)?;

    write_manifest_durable(to, gen_num, &encoded)
        .map_err(|e| BackError::Store(StoreError::Io(e)))?;

    // Clean up superseded manifests, runs, temps, and stale doubt marks highest number first.
    let mut old_manifests = Vec::new();
    let mut old_runs = Vec::new();
    let mut old_tmps = Vec::new();
    let mut zero_names = Vec::new();
    let mut unsynced_marks = Vec::new();
    let mut has_manifest_tmp = false;
    let mut has_backup_tmp = false;
    for name in to.list()? {
        if name == MANIFEST_TMP {
            has_manifest_tmp = true;
        } else if name == BACKUP_RECORD_TMP {
            has_backup_tmp = true;
        } else if is_zero_manifest_name(&name) || is_zero_run_name(&name) {
            zero_names.push(name);
        } else if parse_manifest_unsynced_name(&name).is_some() {
            unsynced_marks.push(name);
        } else if let Some(g) = parse_manifest_name(&name)
            && g != gen_num
        {
            old_manifests.push(g);
        } else if let Some(r) = parse_run_name(&name)
            && !keep_runs.contains(&r)
        {
            old_runs.push(r);
        } else if let Some(r) = parse_run_tmp_name(&name) {
            old_tmps.push(r);
        }
    }
    old_manifests.sort_unstable();
    old_runs.sort_unstable();
    old_tmps.sort_unstable();
    zero_names.sort();
    unsynced_marks.sort();

    let mut removed = false;
    if has_manifest_tmp {
        remove_if_present(to, MANIFEST_TMP)?;
        removed = true;
    }
    if has_backup_tmp {
        remove_if_present(to, BACKUP_RECORD_TMP)?;
        removed = true;
    }
    for g in old_manifests.into_iter().rev() {
        remove_if_present(to, &manifest_file_name(g))?;
        removed = true;
    }
    for r in old_runs.into_iter().rev() {
        remove_if_present(to, &run_file_name(r))?;
        removed = true;
    }
    for r in old_tmps.into_iter().rev() {
        remove_if_present(to, &run_tmp_name(r))?;
        removed = true;
    }
    for name in zero_names {
        remove_if_present(to, &name)?;
        removed = true;
    }
    for name in unsynced_marks {
        remove_if_present(to, &name)?;
        removed = true;
    }
    if removed {
        to.sync()?;
    }

    Ok(BackupInfo {
        position: copy_manifest.header.position,
        mark: copy_manifest.header.journal_mark(),
        generation: gen_num,
        runs: copy_manifest.runs.len() as u64,
    })
}

/// Destination of an online backup queued via [`DiskViewHandle`].
pub(crate) enum BackupTarget {
    /// Hard-link inside `backup-<generation>/` under the view directory.
    Linked { replica: u64 },
    /// Copy runs, `BACKUP`, and manifest into `to`.
    Copy { to: Arc<dyn Dir>, replica: u64 },
}

/// Shared one-shot reply slot between `DiskViewStore::serve` and [`BackupTicket`].
type ReplySlot = Arc<(Mutex<Option<Result<BackupResult, StoreError>>>, Condvar)>;

/// One queued online backup request waiting for the owner thread's `serve`.
///
/// Drops automatically wake any waiting [`BackupTicket`] with `BrokenPipe` if
/// `serve` unwinds (for example inside the caller's `anchor_at` closure) before
/// calling [`PendingBackup::complete`].
pub(crate) struct PendingBackup {
    pub target: BackupTarget,
    reply: Option<ReplySlot>,
}

impl PendingBackup {
    /// Delivers `outcome` to the waiting [`BackupTicket`] and wakes it.
    pub(crate) fn complete(mut self, outcome: Result<BackupResult, StoreError>) {
        if let Some(reply) = self.reply.take() {
            let mut guard = reply
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(outcome);
            drop(guard);
            reply.1.notify_all();
        }
    }
}

impl Drop for PendingBackup {
    fn drop(&mut self) {
        if let Some(reply) = self.reply.take() {
            let mut guard = reply
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.is_none() {
                *guard = Some(Err(StoreError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "the online backup was aborted before completing",
                ))));
            }
            drop(guard);
            reply.1.notify_all();
        }
    }
}

#[derive(Default)]
struct MailboxInner {
    closed: bool,
    request: Option<PendingBackup>,
}

/// Bounded single-slot request mailbox linking [`DiskViewHandle`] to
/// [`super::DiskViewStore`].
///
/// Checking [`BackupMailbox::has_pending`] reads one `AtomicBool` with zero
/// lock overhead when no backup has been requested.
#[derive(Default)]
pub(crate) struct BackupMailbox {
    pending: AtomicBool,
    inner: Mutex<MailboxInner>,
}

impl BackupMailbox {
    fn lock(&self) -> MutexGuard<'_, MailboxInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[inline]
    pub(crate) fn has_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    fn submit(&self, target: BackupTarget) -> Result<BackupTicket, StoreError> {
        let mut inner = self.lock();
        if inner.closed {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the disk view store has been closed",
            )));
        }
        if inner.request.is_some() {
            return Err(StoreError::Invalid(
                "an online backup request is already pending for this view".into(),
            ));
        }
        let reply: ReplySlot = Arc::new((Mutex::new(None), Condvar::new()));
        inner.request = Some(PendingBackup {
            target,
            reply: Some(Arc::clone(&reply)),
        });
        self.pending.store(true, Ordering::Release);
        Ok(BackupTicket {
            reply,
            taken: false,
        })
    }

    pub(crate) fn take(&self) -> Option<PendingBackup> {
        if !self.pending.load(Ordering::Acquire) {
            return None;
        }
        let mut inner = self.lock();
        let req = inner.request.take();
        self.pending.store(false, Ordering::Release);
        req
    }

    /// Marks the owning store closed and fails any waiting ticket outside the
    /// mailbox lock so locks never nest.
    pub(crate) fn close(&self) {
        let req = {
            let mut inner = self.lock();
            inner.closed = true;
            self.pending.store(false, Ordering::Release);
            inner.request.take()
        };
        if let Some(req) = req {
            req.complete(Err(StoreError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the disk view store was closed before the backup ran",
            ))));
        }
    }
}

/// Ticket for an online backup submitted through [`DiskViewHandle`].
///
/// Use [`BackupTicket::try_take`] on single-threaded deterministic callers
/// (after calling [`super::DiskViewStore::serve`]) or [`BackupTicket::wait`]
/// from another thread while the owner thread runs `serve`.
pub struct BackupTicket {
    reply: ReplySlot,
    taken: bool,
}

impl fmt::Debug for BackupTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupTicket")
            .field("taken", &self.taken)
            .finish_non_exhaustive()
    }
}

impl BackupTicket {
    /// Returns the backup outcome if the store's owner thread has finished it.
    pub fn try_take(&mut self) -> Option<Result<BackupResult, StoreError>> {
        if self.taken {
            return None;
        }
        let mut guard = self
            .reply
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let outcome = guard.take();
        if outcome.is_some() {
            self.taken = true;
        }
        outcome
    }

    /// Blocks until the backup finishes or `timeout` elapses.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Option<Result<BackupResult, StoreError>> {
        if self.taken {
            return None;
        }
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self
            .reply
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(outcome) = guard.take() {
                self.taken = true;
                return Some(outcome);
            }
            let remaining = match deadline {
                Some(end) => end.saturating_duration_since(Instant::now()),
                None => timeout,
            };
            if remaining.is_zero() {
                return None;
            }
            let (next, _) = self
                .reply
                .1
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next;
        }
    }

    /// Blocks until the store's owner thread completes (or closes) the backup.
    pub fn wait(mut self) -> Result<BackupResult, StoreError> {
        if self.taken {
            return Err(StoreError::Invalid(
                "backup ticket outcome was already collected".into(),
            ));
        }
        let mut guard = self
            .reply
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(outcome) = guard.take() {
                self.taken = true;
                return outcome;
            }
            guard = self
                .reply
                .1
                .wait(guard)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

/// Immutable journal settings snapshot needed by online checks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OnlineJournalMeta {
    pub secret: u64,
    pub segment_bytes: u64,
}

/// Thread-safe handle to a running [`super::DiskViewStore`], taken before
/// handing the store to the runtime.
///
/// * [`DiskViewHandle::check`] runs a full uncached integrity check (manifest,
///   every block of every run over a fixed version one run at a time, and the
///   journal) directly on the caller's thread, writing `DAMAGE` on any finding.
/// * [`DiskViewHandle::request_backup`] / [`DiskViewHandle::backup`] queues a
///   backup request served on the store's owner thread at the next call to
///   [`super::DiskViewStore::serve`], which flushes both tables first so the
///   backup's checkpoint covers every file linked.
#[derive(Clone)]
pub struct DiskViewHandle {
    pub(crate) shared: Arc<Shared>,
    pub(crate) mailbox: Arc<BackupMailbox>,
    pub(crate) journal_meta: OnlineJournalMeta,
}

impl fmt::Debug for DiskViewHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskViewHandle")
            .field("checkpoint", &self.checkpoint())
            .field("pin", &self.pin())
            .field("marks_cleared", &self.marks_cleared())
            .finish_non_exhaustive()
    }
}

impl DiskViewHandle {
    /// Queues a hard-linked backup in `backup-<generation>/` under the view's
    /// directory, served at the next [`super::DiskViewStore::serve`] call.
    ///
    /// At most one backup request may be pending at a time.
    pub fn request_backup(&self, replica: u64) -> Result<BackupTicket, StoreError> {
        self.shared.health.refuse()?;
        self.mailbox.submit(BackupTarget::Linked { replica })
    }

    /// Queues a copied backup into `to` (including a `BACKUP` record for
    /// `replica`), served at the next [`super::DiskViewStore::serve`] call.
    pub fn request_backup_to(
        &self,
        to: Arc<dyn Dir>,
        replica: u64,
    ) -> Result<BackupTicket, StoreError> {
        self.shared.health.refuse()?;
        self.mailbox.submit(BackupTarget::Copy { to, replica })
    }

    /// Requests a hard-linked backup in `backup-<generation>/` and blocks until
    /// the owner thread completes it via [`super::DiskViewStore::serve`].
    pub fn backup(&self, replica: u64) -> Result<BackupResult, StoreError> {
        self.request_backup(replica)?.wait()
    }

    /// Requests a copied backup into `to` and blocks until the owner thread
    /// completes it via [`super::DiskViewStore::serve`].
    pub fn backup_to(&self, to: Arc<dyn Dir>, replica: u64) -> Result<BackupResult, StoreError> {
        self.request_backup_to(to, replica)?.wait()
    }

    /// Returns `true` if an online backup request is currently waiting for `serve`.
    pub fn has_pending_backup(&self) -> bool {
        self.mailbox.has_pending()
    }

    /// Runs a full uncached integrity check on the caller's thread over the
    /// manifest, every run of a fixed pinned version (one run at a time), and
    /// the journal.
    ///
    /// Refuses with `StoreError::Corrupt` if the store is already marked
    /// damaged. When this check detects new damage, it records the durable
    /// `DAMAGE` mark before returning `Ok(report)` with `first_finding` set.
    pub fn check(&self) -> Result<CheckReport, StoreError> {
        check::check_online(&self.shared, self.journal_meta)
    }

    /// The view's current checkpoint position.
    pub fn checkpoint(&self) -> Lsn {
        self.shared.checkpoint()
    }

    /// The damage refusal text if the view is marked damaged, else `None`.
    pub fn damage(&self) -> Option<String> {
        self.shared.health.text()
    }

    /// Checkpoint position `P` of the newest complete hard-linked backup, if any.
    pub fn pin(&self) -> Option<Lsn> {
        self.shared.pin()
    }

    /// Durable count of damage marks previously cleared via full offline check.
    pub fn marks_cleared(&self) -> u64 {
        self.shared.marks_cleared()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_dir_names_require_twenty_digits_and_nonzero_generation() {
        assert_eq!(backup_dir_name(1), "backup-00000000000000000001");
        assert_eq!(
            parse_backup_dir_name("backup-00000000000000000042"),
            Some(42)
        );
        assert_eq!(
            parse_backup_dir_name("backup-18446744073709551615"),
            Some(u64::MAX)
        );
        assert_eq!(parse_backup_dir_name("backup-00000000000000000000"), None);
        assert_eq!(parse_backup_dir_name("backup-1"), None);
        assert_eq!(parse_backup_dir_name("MANIFEST-00000000000000000001"), None);
    }

    #[test]
    fn backup_record_round_trips_and_rejects_every_bit_flip() {
        let with_anchor = BackupRecord {
            generation: 5,
            replica: 2,
            position: Lsn(12),
            journal_epoch: 3,
            journal_seq: 44,
            anchor: Some(LogAnchor {
                first: Lsn(10),
                count: 4,
                chain_hash: 0x0123_4567_89ab_cdef,
            }),
        };
        let raw = with_anchor.encode(4096).expect("encode");
        assert_eq!(raw.len(), 4096);
        assert_eq!(BackupRecord::decode(&raw).expect("decode"), with_anchor);

        for byte in 0..BACKUP_HEADER_BYTES {
            for bit in 0..8 {
                let mut flipped = raw.clone();
                flipped[byte] ^= 1 << bit;
                assert!(
                    BackupRecord::decode(&flipped).is_err(),
                    "byte {byte} bit {bit}"
                );
            }
        }
        let mut bad_pad = raw.clone();
        bad_pad[4095] = 1;
        assert!(BackupRecord::decode(&bad_pad).is_err());

        let no_anchor = BackupRecord {
            anchor: None,
            ..with_anchor
        };
        let raw_none = no_anchor.encode(16384).expect("encode 16k");
        assert_eq!(raw_none.len(), 16384);
        assert_eq!(BackupRecord::decode(&raw_none).expect("decode"), no_anchor);

        // Anchor not covering position is rejected on encode and decode.
        let bad_anchor = BackupRecord {
            anchor: Some(LogAnchor {
                first: Lsn(20),
                count: 1,
                chain_hash: 9,
            }),
            ..with_anchor
        };
        assert!(bad_anchor.encode(4096).is_err());
    }

    #[test]
    fn backup_index_round_trips_dedups_and_rejects_corruption() {
        let raw = encode_backup_index(&[9, 3, 9, 5], 4096).expect("encode");
        assert_eq!(decode_backup_index(&raw).expect("decode"), vec![3, 5, 9]);
        let mut flipped = raw.clone();
        flipped[18] ^= 0x80;
        assert!(decode_backup_index(&flipped).is_err());
        let mut bad_pad = raw;
        bad_pad[100] = 1;
        assert!(decode_backup_index(&bad_pad).is_err());
    }

    #[test]
    fn log_anchor_contains_handles_u64_max_boundary_without_overflow() {
        let single_max = LogAnchor {
            first: Lsn(u64::MAX),
            count: 1,
            chain_hash: 1,
        };
        assert!(single_max.contains(Lsn(u64::MAX)));
        assert!(!single_max.contains(Lsn(u64::MAX - 1)));

        let pair_max = LogAnchor {
            first: Lsn(u64::MAX - 1),
            count: 2,
            chain_hash: 2,
        };
        assert!(pair_max.contains(Lsn(u64::MAX - 1)));
        assert!(pair_max.contains(Lsn(u64::MAX)));
        assert!(!pair_max.contains(Lsn(u64::MAX - 2)));

        let empty = LogAnchor {
            first: Lsn(u64::MAX),
            count: 0,
            chain_hash: 0,
        };
        assert!(!empty.contains(Lsn(u64::MAX)));
    }

    #[test]
    fn prune_index_drops_incomplete_generations_before_complete_backup() {
        let disk = zr_io::SimDisk::new(77, zr_io::SimClock::new(0));
        let root = disk.dir("view");
        // Mark generation 1 as complete by placing MANIFEST-00000000000000000001 inside backup-1.
        let bk1 = root.subdir(&backup_dir_name(1)).expect("subdir");
        let mut mf = bk1.create(&manifest_file_name(1)).expect("create mf");
        mf.write_at(0, &[0u8; 4096]).expect("write");
        mf.sync().expect("sync");
        drop(mf);
        bk1.sync().expect("sync bk1");

        // Generations 2..=64 are incomplete (no manifest file in subdir).
        let prior: Vec<u64> = (1..=MAX_INDEXED_BACKUPS as u64).collect();
        let next = MAX_INDEXED_BACKUPS as u64 + 1;
        let kept = prune_index_for_insert(&*root, &prior, next).expect("prune");
        assert_eq!(kept.len(), MAX_INDEXED_BACKUPS);
        assert!(kept.contains(&1), "complete backup 1 must not be evicted");
        assert!(kept.contains(&next), "new generation must be retained");
        assert!(
            !kept.contains(&2),
            "oldest incomplete generation 2 should be pruned first"
        );
    }

    #[test]
    fn backup_manifest_unsynced_marks_guard_dir_sync_failures_and_are_swept_on_retry() {
        use super::super::check::{self, BackupCheckOutcome, CheckFileKind};
        use super::super::manifest::{ManifestIdentity, journal_secret_bytes};
        use zr_io::{Faults, SimClock, SimDisk};

        let make_manifest = |generation: u64| -> Manifest {
            let mut m = Manifest::initial(
                4096,
                4096,
                [1u8; 16],
                journal_secret_bytes(2),
                ManifestIdentity {
                    partition: 0,
                    name: "balances".to_string(),
                    app_version: "1".to_string(),
                    cluster: 0,
                    declared: 0,
                },
            );
            m.header.generation = generation;
            let _ = m.encode().expect("encode manifest");
            m
        };

        let m1 = make_manifest(1);
        let m2 = make_manifest(2);
        let m1_name = manifest_file_name(1);
        let m1_mark = manifest_unsynced_name(1);
        let m2_name = manifest_file_name(2);

        // 1. Copy backup: failed post-rename dir.sync() leaves MANIFEST-1.unsynced,
        //    which hides the incomplete backup until retry re-persists and clears it.
        let mut saw_unsynced_copy = false;
        for seed in 1u64..=64 {
            let disk = SimDisk::new(seed, SimClock::new(0));
            let src = disk.dir("src");
            let to = disk.dir("dst");
            disk.set_faults(Faults {
                dir_sync_fail: (1, 2),
                ..Faults::default()
            });
            let res = copy_backup_dir(&*src, &*to, &m1, 1, None);
            if res.is_err() && to.exists(&m1_name).expect("m1") && to.exists(&m1_mark).expect("mk")
            {
                saw_unsynced_copy = true;
                disk.set_faults(Faults::default());
                assert!(
                    is_complete_backup(&*to, 1).expect("complete").is_none(),
                    "unsynced manifest must not report complete"
                );
                assert!(
                    has_stray_backup_temps(&*to).expect("stray"),
                    "unsynced doubt mark must count as a stray temp"
                );
                assert!(
                    conflicting_complete_backup(&*to, 2, 0, 0)
                        .expect("conflict")
                        .is_none(),
                    "unsynced manifest must not block a retry or newer backup copy"
                );
                let unsynced_report = check::check_backup_dir(&*to).expect("check unsynced");
                assert!(
                    !unsynced_report.is_clean(),
                    "check_backup_dir must reject a backup whose manifest still has .unsynced"
                );
                assert_eq!(
                    unsynced_report
                        .first_finding
                        .as_ref()
                        .map(|f| (f.kind, f.file_number)),
                    Some((CheckFileKind::Manifest, 1))
                );
                assert!(matches!(
                    check::check_backup_full(&*to, Some(1)).expect("check explicit unsynced"),
                    BackupCheckOutcome::Damaged(_)
                ));

                // Also drop a stale orphan doubt mark and verify retry sweeps everything.
                let stale_mark = manifest_unsynced_name(99);
                drop(to.create(&stale_mark).expect("create stale mark"));
                let info = copy_backup_dir(&*src, &*to, &m2, 1, None).expect("retry copy");
                assert_eq!(info.generation, 2);
                assert!(disk.durable_names("dst").contains(&m2_name));
                assert!(!to.exists(&m1_name).expect("m1 swept"));
                assert!(!to.exists(&m1_mark).expect("m1 mark swept"));
                assert!(!to.exists(&stale_mark).expect("stale mark swept"));
                assert!(is_complete_backup(&*to, 2).expect("complete 2").is_some());
                assert!(!has_stray_backup_temps(&*to).expect("no temps"));
                assert!(
                    check::check_backup_dir(&*to)
                        .expect("check recovered")
                        .is_clean()
                );

                disk.crash();
                assert!(
                    is_complete_backup(&*to, 2)
                        .expect("complete after crash")
                        .is_some()
                );
                assert!(
                    check::check_backup_dir(&*to)
                        .expect("check clean after crash")
                        .is_clean()
                );

                // An unsynced newer manifest must never be selected over an older synced one.
                let mut m3 = make_manifest(3);
                let raw_m3 = m3.encode().expect("encode m3");
                let mut f = to.create(&manifest_file_name(3)).expect("create m3");
                f.write_at(0, &raw_m3).expect("write m3");
                f.sync().expect("sync m3");
                drop(f);
                drop(
                    to.create(&manifest_unsynced_name(3))
                        .expect("create m3 mark"),
                );
                match check::check_backup_full(&*to, None).expect("check skips unsynced newer") {
                    BackupCheckOutcome::Clean { report, .. } => {
                        assert_eq!(report.manifest_generation, 2);
                    }
                    BackupCheckOutcome::Damaged(report) => {
                        panic!(
                            "expected synced generation 2 to be selected over unsynced generation 3: {report:?}"
                        );
                    }
                }
                assert!(matches!(
                    check::check_backup_full(&*to, Some(3)).expect("check explicit unsynced 3"),
                    BackupCheckOutcome::Damaged(_)
                ));
                break;
            }
        }
        assert!(
            saw_unsynced_copy,
            "expected at least one seed to fail post-rename dir.sync() in copy_backup_dir"
        );

        // 2. Hard-linked backup: a leftover `.unsynced` mark hides the backup from
        //    `is_complete_backup` and `probe_latest_pin`, and forces `link_backup`
        //    to rebuild and durably re-sync on retry.
        let disk = SimDisk::new(99, SimClock::new(0));
        let root = disk.dir("view");
        let mut m1_encoded_src = m1.clone();
        let encoded_m1 = m1_encoded_src.encode().expect("encode m1");
        write_manifest_durable(&*root, 1, &encoded_m1).expect("seed root manifest");

        link_backup(&*root, &m1, 1, None).expect("initial link_backup");
        let bk1 = root
            .open_subdir(&backup_dir_name(1))
            .expect("open bk1")
            .expect("bk1 exists");
        assert!(is_complete_backup(&*bk1, 1).expect("complete").is_some());
        assert!(
            check::check_backup_dir(&*bk1)
                .expect("check bk1")
                .is_clean()
        );
        assert_eq!(probe_latest_pin(&*root, Some(1)), (Some(Lsn(0)), None));

        drop(bk1.create(&m1_mark).expect("plant doubt mark"));
        assert!(is_complete_backup(&*bk1, 1).expect("unsynced").is_none());
        assert!(has_stray_backup_temps(&*bk1).expect("stray mark"));
        assert!(
            !check::check_backup_dir(&*bk1)
                .expect("check unsynced bk1")
                .is_clean()
        );
        assert_eq!(probe_latest_pin(&*root, Some(1)), (None, None));

        link_backup(&*root, &m1, 1, None).expect("rebuild link_backup");
        assert!(!bk1.exists(&m1_mark).expect("mark cleared"));
        assert!(is_complete_backup(&*bk1, 1).expect("recovered").is_some());
        assert!(
            check::check_backup_dir(&*bk1)
                .expect("check recovered bk1")
                .is_clean()
        );
        assert_eq!(probe_latest_pin(&*root, Some(1)), (Some(Lsn(0)), None));
    }
}
