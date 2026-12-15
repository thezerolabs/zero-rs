//! The mark a view is given when damage is found in it, and what a store
//! knows of damage while it runs.
//!
//! Damage is stored data that fails its check where a write cut short
//! cannot be the cause. Whoever finds it (a lookup, a scan, a check, the
//! store behind at its own work, an open), the store records the finding
//! in the view's directory before it answers: one unit written as
//! `DAMAGE.tmp` and synced, renamed to `DAMAGE`, and the directory synced.
//! From then on every call is refused with one text, the damage's own
//! name, in this run and after every later open: an open that finds a
//! mark reads the mark and nothing else of the view. The store never
//! removes a mark; the repair, and the removal after it, are the
//! operator's.
//!
//! The mark is 4096 bytes, numbers little-endian: the magic `ZRVD`, the
//! version (1), what found the damage (1 the reading of the journal, 2 the
//! opening of the store behind it, 3 a lookup, 4 a scan, 5 that store's own
//! work, 6 a check, 7 a backup) and four bytes of zero; then, eight bytes
//! each, the file, the unit (for a backup, the record and the epoch of the
//! journal that the mark of the store behind names), the first and the last
//! position of the changes the file holds, the view's checkpoint when the
//! damage was found and the time,
//! in nanoseconds since 1970; then the checksum that was expected and the
//! one that was found, and the CRC-32C of the 72 bytes before it. The rest
//! is zero.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_base::crc32c;
use zr_core::{Lsn, StoreError, Timestamp};
use zr_io::{Clock, Dir, MAX_WRITE_UNIT, MIN_WRITE_UNIT};

use super::back::{Damage, FoundBy};
use super::block::is_valid_unit;
use crate::util::{le_u32, le_u64, read_full, remove_if_present, zeroed};

/// The name of the mark in the view's directory.
pub(crate) const MARK_NAME: &str = "DAMAGE";
/// The name the mark is written under before it is given its own.
pub(crate) const MARK_TMP: &str = "DAMAGE.tmp";
const MAGIC: [u8; 4] = *b"ZRVD";
const VERSION: u32 = 1;
/// The size of the mark.
const MARK_BYTES: usize = 4096;
/// The bytes of the mark its checksum covers; the checksum follows them.
const SEALED: usize = 72;

/// The durable counter file tracking damage marks cleared via full offline check.
pub(crate) const MARKS_CLEARED_NAME: &str = "MARKS_CLEARED";
/// Temporary staging file written before renaming to [`MARKS_CLEARED_NAME`].
pub(crate) const MARKS_CLEARED_TMP: &str = "MARKS_CLEARED.tmp";
const CLEARED_MAGIC: [u8; 4] = *b"ZRVC";
const CLEARED_VERSION: u32 = 1;
/// Bytes of the marks-cleared record covered by CRC-32C (`magic | version | count`).
const CLEARED_SEALED: usize = 16;
/// Total encoded header length of the marks-cleared record including CRC-32C.
const CLEARED_HEADER_BYTES: usize = CLEARED_SEALED + 4;

/// The number the mark holds for what found the damage.
fn code(found_by: FoundBy) -> u32 {
    match found_by {
        FoundBy::Journal => 1,
        FoundBy::Open => 2,
        FoundBy::Lookup => 3,
        FoundBy::Scan => 4,
        FoundBy::Step => 5,
        FoundBy::Check => 6,
        FoundBy::Backup => 7,
    }
}

/// What found the damage, from the number the mark holds for it.
fn found_by(code: u32) -> Option<FoundBy> {
    Some(match code {
        1 => FoundBy::Journal,
        2 => FoundBy::Open,
        3 => FoundBy::Lookup,
        4 => FoundBy::Scan,
        5 => FoundBy::Step,
        6 => FoundBy::Check,
        7 => FoundBy::Backup,
        _ => return None,
    })
}

/// A time as a date and a time of day in UTC, to the second.
fn utc(at: Timestamp) -> String {
    let seconds = at.0 / 1_000_000_000;
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // The date of a count of days since the first of January 1970, by the
    // 400 years that hold it, counted from a first of March so that a leap
    // day is the last day of its year.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * from_march + 2) / 5 + 1;
    let month = if from_march < 10 {
        from_march + 3
    } else {
        from_march - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// Reserved `u32` flag value in `DAMAGE` (`12..16`) for a restore guard mark.
const FLAG_RESTORE_GUARD: u32 = 1;

/// Streaming chunk size for fingerprinting `DAMAGE` / `DAMAGE.tmp` (64 KiB).
const MARK_FINGERPRINT_CHUNK: usize = 64 << 10;

/// One finding of damage, as the mark holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Finding {
    damage: Damage,
    /// The view's checkpoint when it was found.
    checkpoint: Lsn,
    /// When it was found.
    at: Timestamp,
    /// `true` when written as a durable guard before mutating an unmarked view
    /// during restore rather than on a concrete corruption finding.
    restore_guard: bool,
}

impl Finding {
    /// The mark that holds this finding.
    fn encode(&self) -> Vec<u8> {
        let damage = &self.damage;
        let flags = if self.restore_guard {
            FLAG_RESTORE_GUARD
        } else {
            0
        };
        let mut out = Vec::with_capacity(MARK_BYTES);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&code(damage.found_by).to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&damage.file.to_le_bytes());
        out.extend_from_slice(&damage.unit.to_le_bytes());
        out.extend_from_slice(&damage.first.0.to_le_bytes());
        out.extend_from_slice(&damage.last.0.to_le_bytes());
        out.extend_from_slice(&self.checkpoint.0.to_le_bytes());
        out.extend_from_slice(&self.at.0.to_le_bytes());
        out.extend_from_slice(&damage.expected.to_le_bytes());
        out.extend_from_slice(&damage.found.to_le_bytes());
        debug_assert_eq!(out.len(), SEALED);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out.resize(MARK_BYTES, 0);
        out
    }

    /// The finding `bytes` hold, if they are a mark that passes its check.
    fn decode(bytes: &[u8]) -> Option<Finding> {
        if bytes.len() < SEALED + 4
            || bytes[..4] != MAGIC
            || le_u32(bytes, 4) != VERSION
            || le_u32(bytes, SEALED) != crc32c(&bytes[..SEALED])
        {
            return None;
        }
        let restore_guard = match le_u32(bytes, 12) {
            0 => false,
            FLAG_RESTORE_GUARD => true,
            _ => return None,
        };
        Some(Finding {
            damage: Damage {
                found_by: found_by(le_u32(bytes, 8))?,
                file: le_u64(bytes, 16),
                unit: le_u64(bytes, 24),
                first: Lsn(le_u64(bytes, 32)),
                last: Lsn(le_u64(bytes, 40)),
                expected: le_u32(bytes, 64),
                found: le_u32(bytes, 68),
            },
            checkpoint: Lsn(le_u64(bytes, 48)),
            at: Timestamp(le_u64(bytes, 56)),
            restore_guard,
        })
    }

    /// The damage's own name: which view, where, what found it and when.
    /// The positions the file holds and the two checksums are named where
    /// they are known.
    fn place(&self, view: &str) -> String {
        if self.restore_guard {
            return format!(
                "{view} is damaged: a restore was interrupted before verification completed on \
                 {}, with the view at position {}",
                utc(self.at),
                self.checkpoint,
            );
        }
        let damage = &self.damage;
        let place = match damage.found_by {
            FoundBy::Journal => format!(
                "segment {} of the journal at unit {}",
                damage.file, damage.unit
            ),
            FoundBy::Backup => format!(
                "the mark of the journal the store behind keeps, which names record {} of epoch \
                 {}",
                damage.file, damage.unit
            ),
            _ => format!("file {} at unit {}", damage.file, damage.unit),
        };
        let mut known = Vec::new();
        if damage.last > Lsn(0) {
            known.push(format!(
                "changes from position {} to {}",
                damage.first, damage.last
            ));
        }
        if damage.expected != damage.found {
            known.push(format!(
                "checksum {:08x} expected, {:08x} found",
                damage.expected, damage.found
            ));
        }
        let known = if known.is_empty() {
            String::new()
        } else {
            format!(" ({})", known.join("; "))
        };
        format!(
            "{view} is damaged: {} found it in {place}{known} on {}, with the view at position {}",
            damage.found_by.words(),
            utc(self.at),
            self.checkpoint,
        )
    }

    /// What every call is refused with once the finding is in the file
    /// `name` of the view's directory.
    fn recorded(&self, view: &str, name: &str) -> String {
        format!(
            "{}; it is recorded in the file {name} of the view's directory, and repair is the \
             operator's",
            self.place(view)
        )
    }

    /// What every call is refused with when the finding could not be
    /// written down.
    fn unrecorded(&self, view: &str, error: &io::Error) -> String {
        format!(
            "{}; it could not be recorded in the view's directory ({error}), so the store has \
             stopped; repair is the operator's",
            self.place(view)
        )
    }
}

/// What a view that is marked is refused with when its mark does not pass
/// its own check: the writing of it was cut short, and that is a finding
/// too.
fn cut(view: &str, name: &str) -> String {
    format!(
        "{view} is marked as damaged: the file {name} of the view's directory is a mark that \
         was cut short while it was written, and does not say where the damage is; repair is \
         the operator's"
    )
}

/// The finding the file `name` holds, if it can be read and passes its
/// check.
fn load(dir: &dyn Dir, name: &str) -> Option<Finding> {
    let file = dir.open(name).ok()?;
    let mut bytes = [0u8; SEALED + 4];
    match read_full(&*file, 0, &mut bytes) {
        Ok(true) => Finding::decode(&bytes),
        _ => None,
    }
}

/// The mark of the view kept in `dir`, if it has one: what every call is
/// to be refused with, and the checkpoint the mark holds (0 if it holds
/// none that can be read).
///
/// `DAMAGE.tmp` marks a view as `DAMAGE` does, and so does a mark that
/// fails its own check or cannot be read: a mark whose writing was cut
/// short is still a finding. Nothing is removed.
fn read(dir: &dyn Dir, view: &str) -> io::Result<Option<(String, Lsn)>> {
    let mut unread = None;
    for name in [MARK_NAME, MARK_TMP] {
        if !dir.exists(name)? {
            continue;
        }
        if let Some(finding) = load(dir, name) {
            return Ok(Some((finding.recorded(view, name), finding.checkpoint)));
        }
        unread = unread.or(Some(name));
    }
    Ok(unread.map(|name| (cut(view, name), Lsn(0))))
}

/// Writes the mark that holds `finding`: under another name and synced,
/// then given its own name, and the directory synced.
fn write(dir: &dyn Dir, finding: &Finding) -> io::Result<()> {
    let mut file = dir.create(MARK_TMP)?;
    file.write_at(0, &finding.encode())?;
    file.sync()?;
    drop(file);
    dir.rename(MARK_TMP, MARK_NAME)?;
    dir.sync()
}

/// What is said of damage in the view kept in `dir` by a mark, without
/// opening the view: the text a store opened over it would refuse every
/// call with.
pub(crate) fn text_at(dir: &dyn Dir, view: &str) -> io::Result<Option<String>> {
    Ok(read(dir, view)?.map(|(text, _)| text))
}

/// Returns `true` when either `DAMAGE` or `DAMAGE.tmp` is present in `dir`.
pub(crate) fn has_mark(dir: &dyn Dir) -> io::Result<bool> {
    Ok(dir.exists(MARK_NAME)? || dir.exists(MARK_TMP)?)
}

/// Exact `(len, chained_crc32c)` digest of `DAMAGE` and `DAMAGE.tmp` bound into
/// an offline whole-check proof so a check taken before or for a different mark
/// cannot be replayed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MarkFingerprint {
    pub damage: Option<(u64, u32)>,
    pub damage_tmp: Option<(u64, u32)>,
}

impl MarkFingerprint {
    pub(crate) fn is_marked(&self) -> bool {
        self.damage.is_some() || self.damage_tmp.is_some()
    }
}

fn fingerprint_one_mark(dir: &dyn Dir, name: &str) -> Result<Option<(u64, u32)>, StoreError> {
    let file = match dir.open(name) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StoreError::Io(e)),
    };
    let len = file.len()?;
    if len == 0 {
        return Ok(Some((0, 0)));
    }
    let buf_len = len.min(MARK_FINGERPRINT_CHUNK as u64) as usize;
    let mut buf = zeroed(buf_len)?;
    let mut offset = 0u64;
    let mut acc = 0u32;
    while offset < len {
        let take = (len - offset).min(buf.len() as u64) as usize;
        if !read_full(&*file, offset, &mut buf[..take])? {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("mark file {name} shrunk while reading"),
            )));
        }
        let chunk_crc = crc32c(&buf[..take]);
        let mut step = [0u8; 16];
        step[0..4].copy_from_slice(&acc.to_le_bytes());
        step[4..8].copy_from_slice(&chunk_crc.to_le_bytes());
        step[8..16].copy_from_slice(&(take as u64).to_le_bytes());
        acc = crc32c(&step);
        offset = offset.saturating_add(take as u64);
    }
    Ok(Some((len, acc)))
}

/// Computes bounded-memory digests of `DAMAGE` and `DAMAGE.tmp` in `dir`.
pub(crate) fn fingerprint_marks(dir: &dyn Dir) -> Result<MarkFingerprint, StoreError> {
    Ok(MarkFingerprint {
        damage: fingerprint_one_mark(dir, MARK_NAME)?,
        damage_tmp: fingerprint_one_mark(dir, MARK_TMP)?,
    })
}

/// Formats `damage` with its timestamp and checkpoint as human-readable text.
pub(crate) fn format_finding(view: &str, damage: Damage, checkpoint: Lsn, at: Timestamp) -> String {
    let finding = Finding {
        damage,
        checkpoint,
        at,
        restore_guard: false,
    };
    finding.place(view)
}

/// Writes `DAMAGE` atomically for an offline check when the directory is not
/// already marked. Returns `(mark_written, detail_text)`.
pub(crate) fn write_offline(
    dir: &dyn Dir,
    view: &str,
    damage: Damage,
    checkpoint: Lsn,
    at: Timestamp,
) -> (bool, String) {
    let finding = Finding {
        damage,
        checkpoint,
        at,
        restore_guard: false,
    };
    match write(dir, &finding) {
        Ok(()) => (true, finding.recorded(view, MARK_NAME)),
        Err(e) => (false, finding.unrecorded(view, &e)),
    }
}

/// Writes a durable `DAMAGE` guard before a restore mutates an unmarked view,
/// so a crash partway through restore always leaves the directory marked with
/// an explicit interrupted-restore description.
pub(crate) fn write_restore_guard(dir: &dyn Dir, checkpoint: Lsn, at: Timestamp) -> io::Result<()> {
    let finding = Finding {
        damage: Damage {
            found_by: FoundBy::Check,
            file: 0,
            unit: 0,
            first: Lsn(0),
            last: Lsn(0),
            expected: 0,
            found: 0,
        },
        checkpoint,
        at,
        restore_guard: true,
    };
    write(dir, &finding)
}

/// Removes both `DAMAGE.tmp` and `DAMAGE` (if present) and syncs `dir`.
///
/// Removing `DAMAGE.tmp` before `DAMAGE` ensures that a crash between the two
/// unlinks preserves the full readable `DAMAGE` record when both existed.
pub(crate) fn remove_marks(dir: &dyn Dir) -> io::Result<()> {
    let had_tmp = dir.exists(MARK_TMP)?;
    let had_mark = dir.exists(MARK_NAME)?;
    if had_tmp {
        remove_if_present(dir, MARK_TMP)?;
    }
    if had_mark {
        remove_if_present(dir, MARK_NAME)?;
    }
    if had_tmp || had_mark {
        dir.sync()?;
    }
    Ok(())
}

/// Encodes a one-unit `MARKS_CLEARED` record of length `unit_bytes`.
fn encode_marks_cleared(count: u64, unit_bytes: usize) -> Result<Vec<u8>, StoreError> {
    if !is_valid_unit(unit_bytes) {
        return Err(StoreError::Invalid(format!(
            "invalid unit size {unit_bytes} for {MARKS_CLEARED_NAME}"
        )));
    }
    let mut out = zeroed(unit_bytes)?;
    out[0..4].copy_from_slice(&CLEARED_MAGIC);
    out[4..8].copy_from_slice(&CLEARED_VERSION.to_le_bytes());
    out[8..16].copy_from_slice(&count.to_le_bytes());
    let crc = crc32c(&out[..CLEARED_SEALED]);
    out[CLEARED_SEALED..CLEARED_HEADER_BYTES].copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Structured corruption details when decoding `MARKS_CLEARED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MarksClearedError {
    pub reason: &'static str,
    pub expected_crc: u32,
    pub found_crc: u32,
}

impl MarksClearedError {
    const fn new(reason: &'static str) -> Self {
        Self {
            reason,
            expected_crc: 0,
            found_crc: 0,
        }
    }
}

/// Result of reading `MARKS_CLEARED` with exact byte count and CRC details.
pub(crate) enum ReadMarksCleared {
    /// File was absent (`bytes_read == 0`, `count == 0`) or valid (`count`, `bytes_read`).
    Ok { count: u64, bytes_read: u64 },
    /// File existed but failed structural or checksum validation.
    Corrupt {
        err: MarksClearedError,
        bytes_read: u64,
    },
}

enum MarksClearedDecodeError {
    Corrupt(MarksClearedError),
    Version(u32),
}

/// Decodes and validates a one-unit `MARKS_CLEARED` record.
fn decode_marks_cleared(raw: &[u8]) -> Result<u64, MarksClearedDecodeError> {
    if !is_valid_unit(raw.len()) {
        return Err(MarksClearedDecodeError::Corrupt(MarksClearedError::new(
            "MARKS_CLEARED length is not a valid storage unit",
        )));
    }
    if raw[0..4] != CLEARED_MAGIC {
        return Err(MarksClearedDecodeError::Corrupt(MarksClearedError::new(
            "bad MARKS_CLEARED magic",
        )));
    }
    let stored = le_u32(raw, CLEARED_SEALED);
    let computed = crc32c(&raw[..CLEARED_SEALED]);
    if stored != computed {
        return Err(MarksClearedDecodeError::Corrupt(MarksClearedError {
            reason: "MARKS_CLEARED checksum mismatch",
            expected_crc: stored,
            found_crc: computed,
        }));
    }
    let version = le_u32(raw, 4);
    if version != CLEARED_VERSION {
        return Err(MarksClearedDecodeError::Version(version));
    }
    if raw[CLEARED_HEADER_BYTES..].iter().any(|&b| b != 0) {
        return Err(MarksClearedDecodeError::Corrupt(MarksClearedError::new(
            "nonzero trailing padding in MARKS_CLEARED",
        )));
    }
    Ok(le_u64(raw, 8))
}

/// Reads and validates `MARKS_CLEARED`, returning exact byte counts and CRC
/// values for integrity checks. Propagates storage I/O errors directly.
pub(crate) fn read_marks_cleared_detailed(dir: &dyn Dir) -> Result<ReadMarksCleared, StoreError> {
    let file = match dir.open(MARKS_CLEARED_NAME) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ReadMarksCleared::Ok {
                count: 0,
                bytes_read: 0,
            });
        }
        Err(e) => return Err(StoreError::Io(e)),
    };
    let len = file.len()?;
    if len < MIN_WRITE_UNIT as u64 || len > MAX_WRITE_UNIT as u64 {
        return Ok(ReadMarksCleared::Corrupt {
            err: MarksClearedError::new("MARKS_CLEARED length is not a valid storage unit"),
            bytes_read: 0,
        });
    }
    let Ok(len_usize) = usize::try_from(len) else {
        return Ok(ReadMarksCleared::Corrupt {
            err: MarksClearedError::new("MARKS_CLEARED length overflows memory"),
            bytes_read: 0,
        });
    };
    let mut raw = zeroed(len_usize)?;
    if !read_full(&*file, 0, &mut raw)? {
        return Ok(ReadMarksCleared::Corrupt {
            err: MarksClearedError::new("unexpected end of MARKS_CLEARED"),
            bytes_read: 0,
        });
    }
    match decode_marks_cleared(&raw) {
        Ok(count) => Ok(ReadMarksCleared::Ok {
            count,
            bytes_read: len,
        }),
        Err(MarksClearedDecodeError::Version(v)) => Err(StoreError::Invalid(format!(
            "{MARKS_CLEARED_NAME} has format version {v}; this code reads version {CLEARED_VERSION}"
        ))),
        Err(MarksClearedDecodeError::Corrupt(err)) => Ok(ReadMarksCleared::Corrupt {
            err,
            bytes_read: len,
        }),
    }
}

/// Checks only whether `MARKS_CLEARED` carries a valid-CRC later format version,
/// leaving missing or corrupt files to the normal open flow.
pub(crate) fn check_marks_cleared_version(dir: &dyn Dir) -> Result<(), StoreError> {
    let _ = read_marks_cleared_detailed(dir)?;
    Ok(())
}

/// Reads the durable count of damage marks cleared via full offline check.
/// Returns `0` when `MARKS_CLEARED` is absent.
pub(crate) fn read_marks_cleared(dir: &dyn Dir) -> Result<u64, StoreError> {
    match read_marks_cleared_detailed(dir)? {
        ReadMarksCleared::Ok { count, .. } => Ok(count),
        ReadMarksCleared::Corrupt { err, .. } => {
            if err.expected_crc != err.found_crc {
                Err(StoreError::Corrupt(format!(
                    "{} (expected {:08x}, found {:08x})",
                    err.reason, err.expected_crc, err.found_crc
                )))
            } else {
                Err(StoreError::Corrupt(err.reason.into()))
            }
        }
    }
}

/// Best-effort read of `MARKS_CLEARED` used during marked open so a corrupt
/// counter file is reported without failing the open.
pub(crate) fn read_marks_cleared_best_effort(dir: &dyn Dir) -> (u64, Option<String>) {
    match read_marks_cleared(dir) {
        Ok(count) => (count, None),
        Err(e) => (
            0,
            Some(format!(
                "the {MARKS_CLEARED_NAME} counter could not be read ({e})"
            )),
        ),
    }
}

fn write_marks_cleared(dir: &dyn Dir, count: u64, unit_bytes: usize) -> Result<(), StoreError> {
    let write_unit = unit_bytes.max(dir.write_unit()).max(MIN_WRITE_UNIT);
    let encoded = encode_marks_cleared(count, write_unit)?;
    if dir.exists(MARKS_CLEARED_TMP)? {
        remove_if_present(dir, MARKS_CLEARED_TMP)?;
    }
    let mut file = dir.create(MARKS_CLEARED_TMP)?;
    if let Err(e) = file.write_at(0, &encoded).and_then(|()| file.sync()) {
        drop(file);
        let _ = remove_if_present(dir, MARKS_CLEARED_TMP);
        return Err(StoreError::Io(e));
    }
    drop(file);
    dir.rename(MARKS_CLEARED_TMP, MARKS_CLEARED_NAME)?;
    dir.sync()?;
    Ok(())
}

/// Durably increments `MARKS_CLEARED` by 1 using write-sync-rename-dir-sync
/// and returns the new count.
pub(crate) fn increment_marks_cleared(dir: &dyn Dir, unit_bytes: usize) -> Result<u64, StoreError> {
    let current = read_marks_cleared(dir)?;
    let next = current
        .checked_add(1)
        .ok_or_else(|| StoreError::Full("marks cleared counter overflowed".into()))?;
    write_marks_cleared(dir, next, unit_bytes)?;
    Ok(next)
}

/// Preserves an absent or valid `MARKS_CLEARED` file untouched (`Ok(false)`),
/// or atomically replaces a corrupt `MARKS_CLEARED` file with a fresh valid
/// zero-count record (`Ok(true)`) during offline restore so a rotted counter
/// never leaves a restored view re-marking itself on the next open.
pub(crate) fn reset_corrupt_marks_cleared(
    dir: &dyn Dir,
    unit_bytes: usize,
) -> Result<bool, StoreError> {
    match read_marks_cleared_detailed(dir)? {
        ReadMarksCleared::Ok { .. } => Ok(false),
        ReadMarksCleared::Corrupt { .. } => {
            write_marks_cleared(dir, 0, unit_bytes)?;
            Ok(true)
        }
    }
}

/// What is known under the mark lock.
#[derive(Default)]
struct Known {
    /// What every call is refused with, once damage is known.
    text: Option<String>,
    /// The times damage was found. Only the first is written down.
    findings: u64,
}

/// What a store knows of damage to its view, and where it records it.
///
/// It is shared by the store and its readers. Whoever finds damage records
/// it here, on its own thread, before it returns its error; every call
/// asks here first whether it is to be refused.
pub(crate) struct Health {
    dir: Arc<dyn Dir>,
    clock: Arc<dyn Clock>,
    /// The view as an error names it.
    view: String,
    /// Whether damage is known. Set once, under the mark lock.
    damaged: AtomicBool,
    /// Whether a finding could not be written down: the store has stopped.
    stopped: AtomicBool,
    /// The mark lock: a lock of its own, never held with the tables'.
    known: Mutex<Known>,
}

impl Health {
    /// What is known of the view kept in `dir` before anything of it is
    /// read: whether it is marked. Returns, for a view that is marked, the
    /// checkpoint its mark holds.
    pub(crate) fn open(
        dir: Arc<dyn Dir>,
        clock: Arc<dyn Clock>,
        view: String,
    ) -> io::Result<(Health, Option<Lsn>)> {
        let mark = read(&*dir, &view)?;
        let (text, checkpoint) = match mark {
            Some((text, checkpoint)) => (Some(text), Some(checkpoint)),
            None => (None, None),
        };
        let health = Health {
            dir,
            clock,
            view,
            damaged: AtomicBool::new(text.is_some()),
            stopped: AtomicBool::new(false),
            known: Mutex::new(Known {
                findings: u64::from(text.is_some()),
                text,
            }),
        };
        Ok((health, checkpoint))
    }

    /// The mark lock. A lock poisoned by a thread that panicked is taken
    /// all the same: what it guards is whole after every change.
    fn lock(&self) -> MutexGuard<'_, Known> {
        self.known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Refuses, by the damage's name, once damage is known.
    pub(crate) fn refuse(&self) -> Result<(), StoreError> {
        if !self.damaged.load(Ordering::Acquire) {
            return Ok(());
        }
        match self.text() {
            Some(text) => Err(StoreError::Corrupt(text)),
            None => Ok(()),
        }
    }

    /// What every call is refused with, if damage is known.
    pub(crate) fn text(&self) -> Option<String> {
        self.lock().text.clone()
    }

    /// Whether a finding could not be written down.
    pub(crate) fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// The times damage was found, a mark found at open counting as one.
    pub(crate) fn findings(&self) -> u64 {
        self.lock().findings
    }

    /// Appends a diagnostic note to an already-marked store's refusal text
    /// during marked open (for example, when a backup header failed its check).
    pub(crate) fn append_note(&self, note: &str) {
        let mut known = self.lock();
        if let Some(text) = &mut known.text {
            text.push_str("; ");
            text.push_str(note);
        }
    }

    /// The view directory where damage marks are recorded.
    pub(crate) fn dir(&self) -> &Arc<dyn Dir> {
        &self.dir
    }

    /// Records `damage`, found with the view at `checkpoint`, and returns
    /// what the caller is to be refused with.
    ///
    /// The first finding is written down before this returns. A later one
    /// is counted and nothing is written: one mark is enough to refuse. If
    /// a step of the writing fails it is not tried again: the store stops,
    /// the finding stays known for as long as the store lives, and an open
    /// that finds no mark meets the same damage at the first read that
    /// needs it.
    ///
    /// The lock is held while the mark is made, written, synced, renamed
    /// and the directory synced, so that a second finder does not return
    /// before the mark is durable; `damage` and `stats` wait behind it
    /// meanwhile. A call refused on a sound view reads only the flag.
    pub(crate) fn record(&self, damage: Damage, checkpoint: Lsn) -> StoreError {
        self.record_reporting(damage, checkpoint).0
    }

    /// Like [`Health::record`], also returning `(mark_written, already_marked)`
    /// where `mark_written` is `true` only when *this* call wrote and synced
    /// `DAMAGE` for the first time, and `already_marked` is `true` when another
    /// thread had already recorded damage before acquiring the lock.
    pub(crate) fn record_reporting(
        &self,
        damage: Damage,
        checkpoint: Lsn,
    ) -> (StoreError, bool, bool) {
        let mut known = self.lock();
        known.findings += 1;
        if let Some(text) = &known.text {
            return (StoreError::Corrupt(text.clone()), false, true);
        }
        let finding = Finding {
            damage,
            checkpoint,
            at: self.clock.wall(),
            restore_guard: false,
        };
        let (text, written) = match write(&*self.dir, &finding) {
            Ok(()) => (finding.recorded(&self.view, MARK_NAME), true),
            Err(e) => {
                self.stopped.store(true, Ordering::Release);
                (finding.unrecorded(&self.view, &e), false)
            }
        };
        known.text = Some(text.clone());
        self.damaged.store(true, Ordering::Release);
        (StoreError::Corrupt(text), written, false)
    }
}

#[cfg(test)]
mod tests {
    use zr_io::{SimClock, SimDisk};

    use super::*;

    const VIEW: &str = "the view \"orders\" of partition 3";
    /// The view's directory on the simulated disk.
    const DIR: &str = "view";

    fn finding() -> Finding {
        Finding {
            damage: Damage {
                found_by: FoundBy::Lookup,
                file: 7,
                unit: 42,
                first: Lsn(100),
                last: Lsn(180),
                expected: 0xdead_beef,
                found: 0x0bad_f00d,
            },
            checkpoint: Lsn(190),
            at: Timestamp(1_000_000_000_123_456_789),
            restore_guard: false,
        }
    }

    fn opened(disk: &SimDisk) -> (Health, Option<Lsn>) {
        Health::open(disk.dir(DIR), Arc::new(disk.clock()), VIEW.to_string()).expect("open")
    }

    #[test]
    fn a_time_is_written_as_its_date_and_time_of_day_in_utc() {
        assert_eq!(utc(Timestamp(0)), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(Timestamp(999_999_999)), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            utc(Timestamp(951_782_400_000_000_000)),
            "2000-02-29 00:00:00 UTC"
        );
        assert_eq!(
            utc(Timestamp(951_868_799_000_000_000)),
            "2000-02-29 23:59:59 UTC"
        );
        assert_eq!(
            utc(Timestamp(951_868_800_000_000_000)),
            "2000-03-01 00:00:00 UTC"
        );
        assert_eq!(
            utc(Timestamp(1_000_000_000_000_000_000)),
            "2001-09-09 01:46:40 UTC"
        );
        assert_eq!(
            utc(Timestamp(4_102_444_799_000_000_000)),
            "2099-12-31 23:59:59 UTC"
        );
        assert_eq!(
            utc(Timestamp(4_107_542_400_000_000_000)),
            "2100-03-01 00:00:00 UTC"
        );
    }

    #[test]
    fn a_mark_gives_back_the_finding_it_was_written_from() {
        let finding = finding();
        let mark = finding.encode();
        assert_eq!(mark.len(), MARK_BYTES);
        assert_eq!(Finding::decode(&mark), Some(finding));
        for found in [
            FoundBy::Journal,
            FoundBy::Open,
            FoundBy::Lookup,
            FoundBy::Scan,
            FoundBy::Step,
            FoundBy::Check,
            FoundBy::Backup,
        ] {
            assert_eq!(found_by(code(found)), Some(found));
        }
        assert_eq!(found_by(8), None);
    }

    #[test]
    fn a_mark_with_any_bit_of_its_fields_changed_fails_its_check() {
        let mark = finding().encode();
        for byte in 0..SEALED + 4 {
            for bit in 0..8 {
                let mut changed = mark.clone();
                changed[byte] ^= 1 << bit;
                assert_eq!(Finding::decode(&changed), None, "byte {byte} bit {bit}");
            }
        }
        assert_eq!(Finding::decode(&mark[..SEALED + 3]), None);
        assert_eq!(Finding::decode(&[]), None);
    }

    #[test]
    fn a_refusal_names_the_view_the_place_what_found_it_and_when() {
        let text = finding().recorded(VIEW, MARK_NAME);
        assert_eq!(
            text,
            "the view \"orders\" of partition 3 is damaged: a lookup found it in file 7 at unit \
             42 (changes from position 100 to 180; checksum deadbeef expected, 0badf00d found) \
             on 2001-09-09 01:46:40 UTC, with the view at position 190; it is recorded in the \
             file DAMAGE of the view's directory, and repair is the operator's"
        );
        let mut journal = finding();
        journal.damage.found_by = FoundBy::Journal;
        assert!(
            journal
                .recorded(VIEW, MARK_NAME)
                .contains("the reading of the journal found it in segment 7 of the journal")
        );
        // What is not known is left out: the positions, the checksums.
        journal.damage.last = Lsn(0);
        let text = journal.recorded(VIEW, MARK_NAME);
        assert!(
            text.contains("at unit 42 (checksum deadbeef expected, 0badf00d found) on 2001-"),
            "{text}"
        );
        journal.damage.found = journal.damage.expected;
        let text = journal.recorded(VIEW, MARK_NAME);
        assert!(text.contains("at unit 42 on 2001-09-09"), "{text}");
        let mut backup = journal;
        backup.damage.found_by = FoundBy::Backup;
        backup.damage.last = Lsn(180);
        let text = backup.recorded(VIEW, MARK_NAME);
        assert!(
            text.contains(
                "a backup found it in the mark of the journal the store behind keeps, which \
                 names record 7 of epoch 42 (changes from position 100 to 180) on 2001-09-09"
            ),
            "{text}"
        );
    }

    #[test]
    fn the_first_finding_is_written_down_and_a_later_one_is_only_counted() {
        let disk = SimDisk::new(1, SimClock::new(1_000_000_000_000_000_000));
        let (health, marked) = opened(&disk);
        assert_eq!(marked, None);
        assert!(health.refuse().is_ok());
        assert_eq!(health.text(), None);
        assert_eq!(health.findings(), 0);

        let first = finding();
        let told = health.record(first.damage, first.checkpoint);
        let StoreError::Corrupt(text) = told else {
            panic!("damage is told as corruption, not as {told:?}");
        };
        assert!(text.contains("at unit 42"), "{text}");
        assert!(text.contains("on 2001-09-09 01:46:40 UTC"), "{text}");
        assert!(disk.dir(DIR).exists(MARK_NAME).expect("exists"));
        assert!(!disk.dir(DIR).exists(MARK_TMP).expect("exists"));
        assert!(!health.stopped());
        assert_eq!(health.findings(), 1);

        let written = disk.stats();
        let mut second = first.damage;
        second.unit = 43;
        let again = health.record(second, Lsn(200));
        assert!(matches!(again, StoreError::Corrupt(later) if later == text));
        assert_eq!(health.findings(), 2);
        assert!(matches!(health.refuse(), Err(StoreError::Corrupt(refused)) if refused == text));
        assert_eq!(disk.stats(), written);

        // The mark was durable when the first finding was told: a crash
        // just after keeps it, and an open says the same.
        disk.crash();
        let (health, marked) = opened(&disk);
        assert_eq!(marked, Some(Lsn(190)));
        assert_eq!(health.text(), Some(text));
        assert_eq!(health.findings(), 1);
    }

    #[test]
    fn a_mark_cut_short_and_a_mark_under_its_first_name_mark_the_view_too() {
        // Under its first name and whole: read as the mark it is.
        let disk = SimDisk::new(2, SimClock::new(0));
        let mut file = disk.dir(DIR).create(MARK_TMP).expect("create");
        file.write_at(0, &finding().encode()).expect("write");
        file.sync().expect("sync");
        disk.dir(DIR).sync().expect("sync");
        let (health, marked) = opened(&disk);
        assert_eq!(marked, Some(Lsn(190)));
        let text = health.text().expect("a text");
        assert!(text.contains("at unit 42"), "{text}");
        assert!(text.contains("recorded in the file DAMAGE.tmp"), "{text}");

        // Cut short, under either name: marked, with no place to name.
        for name in [MARK_NAME, MARK_TMP] {
            let disk = SimDisk::new(3, SimClock::new(0));
            let mut file = disk.dir(DIR).create(name).expect("create");
            file.write_at(0, &finding().encode()[..40]).expect("write");
            file.sync().expect("sync");
            disk.dir(DIR).sync().expect("sync");
            let (health, marked) = opened(&disk);
            assert_eq!(marked, Some(Lsn(0)));
            let text = health.text().expect("a text");
            assert!(text.contains("is marked as damaged"), "{text}");
            assert!(text.contains(name), "{text}");
            assert!(health.refuse().is_err());
        }

        // An empty file is a mark cut short as well.
        let disk = SimDisk::new(4, SimClock::new(0));
        drop(disk.dir(DIR).create(MARK_TMP).expect("create"));
        disk.dir(DIR).sync().expect("sync");
        let (_, marked) = opened(&disk);
        assert_eq!(marked, Some(Lsn(0)));
    }

    #[test]
    fn a_step_of_the_writing_that_fails_stops_the_store_and_keeps_the_finding() {
        // The steps of the writing: the file made, written and synced,
        // then renamed, and the directory synced.
        for step in 0..5 {
            let disk = SimDisk::new(5 + step, SimClock::new(0));
            let (health, _) = opened(&disk);
            match step {
                0 => disk.fail_next_creates_in(DIR, 1),
                1 => disk.fail_next_writes_in(DIR, 1),
                2 => disk.fail_next_syncs_in(DIR, 1),
                3 => disk.fail_next_renames_in(DIR, 1),
                _ => disk.fail_next_dir_syncs_in(DIR, 1),
            }
            let first = finding();
            let told = health.record(first.damage, first.checkpoint);
            let StoreError::Corrupt(text) = told else {
                panic!("damage is told as corruption, not as {told:?}");
            };
            assert!(text.contains("at unit 42"), "step {step}: {text}");
            assert!(
                text.contains("could not be recorded"),
                "step {step}: {text}"
            );
            assert!(health.stopped(), "step {step}");
            assert!(
                matches!(health.refuse(), Err(StoreError::Corrupt(refused)) if refused == text),
                "step {step}"
            );

            // It is not tried again: a second finding writes nothing.
            let written = disk.stats();
            let again = health.record(first.damage, first.checkpoint);
            assert!(matches!(again, StoreError::Corrupt(later) if later == text));
            assert_eq!(disk.stats(), written, "step {step}");
        }
    }
}
