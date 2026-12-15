//! Manifest files naming the immutable sorted runs of a disk-backed view.
//!
//! Each version of the run set is recorded in one file named
//! `MANIFEST-<generation>` (20 zero-padded ASCII decimal digits, starting at
//! `1`). A manifest is encoded whole, zero-padded to a whole number of storage
//! units, written once to `MANIFEST.tmp`, synced, renamed to
//! `MANIFEST-<generation>`, and finalized by syncing the directory.
//!
//! # Layout (all multi-byte integers little-endian)
//!
//! Header (108 bytes at offset `0..108`):
//! - `0..4`: magic `ZRVM`
//! - `4..8`: format version `1` (`u32`)
//! - `8..16`: generation (`u64`, `>= 1`, must match filename)
//! - `16..24`: position (`u64`, checkpoint covered by this manifest)
//! - `24..32`: journal epoch (`u64`, `>= 1`)
//! - `32..40`: journal sequence (`u64`, last journal record covered)
//! - `40..48`: next run number (`u64`, `>= 1`, strictly greater than every listed run)
//! - `48..64`: Bloom filter key (`[u8; 16]`)
//! - `64..80`: journal secret (`[u8; 16]`; 64-bit secret in `64..72`, zeros in `72..80`)
//! - `80..84`: unit size in bytes (`u32`, power of two in `4096..=65536`)
//! - `84..88`: block size in bytes (`u32`, nonzero multiple of unit size, `<= 65536`)
//! - `88..92`: run entry count (`u32`)
//! - `92..96`: identity length in bytes (`u32`, `20..=1024`)
//! - `96..100`: body length in bytes (`u32`, starting at offset `108`)
//! - `100..104`: body CRC-32C (`u32`, over `108..108 + body_len`)
//! - `104..108`: header CRC-32C (`u32`, over `0..104`)
//!
//! Body (`108..108 + body_len`):
//! 1. Identity (`identity_len` bytes): `partition (u32) | cluster (u64) |
//!    declared (u8) | reserved ([u8; 3], zero) | name_len (u16) |
//!    app_version_len (u16) | name (UTF-8) | app_version (UTF-8)`.
//! 2. `run_count` run entries, sorted by `(level asc, run asc)` in level 0 and
//!    strictly disjoint `(level asc, first_key asc)` in levels `>= 1`. Each
//!    entry holds 64 fixed bytes plus `first_key` and `last_key`:
//!    `run (u64) | level (u8) | reserved0 ([u8; 3], zero) | units (u32) |
//!    entries (u64) | deletes (u64) | first_lsn (u64) | last_lsn (u64) |
//!    top_unit (u32) | top_units (u16) | first_key_len (u16) |
//!    last_key_len (u16) | header_crc (u32) | reserved1 ([u8; 2], zero) |
//!    first_key | last_key`.
//!
//! Trailing padding (`108 + body_len .. ceil((108 + body_len) / unit) * unit`)
//! must be all zero bytes.

use std::collections::BTreeSet;
use std::fmt;
use std::io;

use zr_base::crc32c;
use zr_core::{Lsn, PartitionId, StoreError};
use zr_io::Dir;

use super::back::{BackError, Damage, FoundBy, Identity, JournalMark};
use super::block::{MAX_BLOCK_BYTES, is_valid_unit, le_u16, units_for_bytes};
use super::run::{RUN_HEADER_SEALED_BYTES, RUN_MAGIC, RUN_VERSION, RunHeader, RunMeta};
use crate::util::{le_u32, le_u64, parse_number, read_full, remove_if_present, zeroed};

/// Four-byte magic at the start of every manifest header (`ZRVM`).
pub const MANIFEST_MAGIC: [u8; 4] = *b"ZRVM";

/// Current on-disk manifest format version.
pub const MANIFEST_VERSION: u32 = 1;

/// Number of header bytes covered by the header CRC-32C (`0..104`).
pub const MANIFEST_HEADER_SEALED_BYTES: usize = 104;

/// Total encoded length of the manifest header including CRC-32C (`0..108`).
pub const MANIFEST_HEADER_BYTES: usize = MANIFEST_HEADER_SEALED_BYTES + 4;

/// Fixed prefix size of an encoded identity block inside the manifest body.
pub const IDENTITY_FIXED_BYTES: usize = 20;

/// Maximum allowed encoded length of the identity block (1 KiB).
pub const MAX_IDENTITY_BYTES: usize = 1024;

/// Fixed prefix size of each per-run record inside the manifest body.
pub const MANIFEST_RUN_FIXED_BYTES: usize = 64;

/// Maximum number of sorted run levels (`0..MAX_LEVELS`).
pub const MAX_LEVELS: u8 = 8;

/// Hard upper bound on a manifest file's byte length to bound memory on open (64 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 64 << 20;

/// File name prefix for finalized manifests.
pub const MANIFEST_PREFIX: &str = "MANIFEST-";

/// Temporary file name used while writing and syncing a manifest.
pub const MANIFEST_TMP: &str = "MANIFEST.tmp";

/// Zero-generation manifest name (always invalid).
pub const MANIFEST_ZERO: &str = "MANIFEST-00000000000000000000";

/// Suffix of the empty doubt-mark file held beside a manifest from before its
/// rename until a directory sync succeeds with the manifest in place.
pub(crate) const MANIFEST_UNSYNCED_SUFFIX: &str = ".unsynced";

/// Formats the finalized file name for manifest `generation`.
pub fn manifest_file_name(generation: u64) -> String {
    format!("{MANIFEST_PREFIX}{generation:020}")
}

/// Formats the doubt-mark file name for manifest `generation`.
pub(crate) fn manifest_unsynced_name(generation: u64) -> String {
    format!("{MANIFEST_PREFIX}{generation:020}{MANIFEST_UNSYNCED_SUFFIX}")
}

/// Parses a finalized `MANIFEST-<20 digits>` file name into its nonzero generation.
pub fn parse_manifest_name(name: &str) -> Option<u64> {
    parse_number(name.strip_prefix(MANIFEST_PREFIX)?).filter(|&g| g > 0)
}

/// Parses a `MANIFEST-<20 digits>.unsynced` doubt-mark file name into its nonzero generation.
pub(crate) fn parse_manifest_unsynced_name(name: &str) -> Option<u64> {
    parse_manifest_name(name.strip_suffix(MANIFEST_UNSYNCED_SUFFIX)?)
}

/// Writes `encoded` to `MANIFEST.tmp`, syncs it, places the per-generation
/// `.unsynced` doubt mark before renaming to `MANIFEST-<generation>`, syncs
/// `dir`, then removes the mark and syncs `dir` again so a crash cannot bring
/// the mark back.
///
/// Leaving the mark in place whenever the post-rename directory sync fails
/// ensures a later open after a process-only restart (with the page cache kept)
/// knows the manifest's directory entry is in doubt and re-writes it under a
/// fresh directory operation before removing any older manifest.
pub(crate) fn write_manifest_durable(
    dir: &dyn Dir,
    generation: u64,
    encoded: &[u8],
) -> io::Result<()> {
    if dir.exists(MANIFEST_TMP)? {
        remove_if_present(dir, MANIFEST_TMP)?;
    }
    let mut file = dir.create(MANIFEST_TMP)?;
    if let Err(e) = file.write_at(0, encoded).and_then(|()| file.sync()) {
        drop(file);
        let _ = remove_if_present(dir, MANIFEST_TMP);
        return Err(e);
    }
    drop(file);
    let mark = manifest_unsynced_name(generation);
    let mark_exists = match dir.exists(&mark) {
        Ok(exists) => exists,
        Err(e) => {
            let _ = remove_if_present(dir, MANIFEST_TMP);
            return Err(e);
        }
    };
    if !mark_exists {
        match dir.create(&mark) {
            Ok(mark_file) => drop(mark_file),
            Err(e) => {
                let _ = remove_if_present(dir, MANIFEST_TMP);
                return Err(e);
            }
        }
    }
    dir.rename(MANIFEST_TMP, &manifest_file_name(generation))?;
    dir.sync()?;
    remove_if_present(dir, &mark)?;
    dir.sync()
}

/// Returns `true` if `name` is the invalid zero-generation manifest name.
pub fn is_zero_manifest_name(name: &str) -> bool {
    name == MANIFEST_ZERO
}

/// Encodes a 64-bit journal secret into the 16-byte manifest field.
pub fn journal_secret_bytes(secret: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&secret.to_le_bytes());
    out
}

/// Computes the CRC-32C over the 62 sealed header bytes of `header`.
pub fn run_header_crc(header: &RunHeader) -> u32 {
    let mut buf = [0u8; RUN_HEADER_SEALED_BYTES];
    buf[0..4].copy_from_slice(&RUN_MAGIC);
    buf[4..8].copy_from_slice(&RUN_VERSION.to_le_bytes());
    buf[8..16].copy_from_slice(&header.run.to_le_bytes());
    buf[16..24].copy_from_slice(&header.entries.to_le_bytes());
    buf[24..32].copy_from_slice(&header.deletes.to_le_bytes());
    buf[32..36].copy_from_slice(&header.units.to_le_bytes());
    buf[36..40].copy_from_slice(&header.top_unit.to_le_bytes());
    buf[40..42].copy_from_slice(&header.top_units.to_le_bytes());
    buf[42..50].copy_from_slice(&header.first_lsn.0.to_le_bytes());
    buf[50..58].copy_from_slice(&header.last_lsn.0.to_le_bytes());
    buf[58..60].copy_from_slice(&header.first_key_len.to_le_bytes());
    buf[60..62].copy_from_slice(&header.last_key_len.to_le_bytes());
    crc32c(&buf)
}

/// View identity recorded inside a manifest body and checked at open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestIdentity {
    /// Partition identifier owning this view.
    pub partition: PartitionId,
    /// Projection or store name.
    pub name: String,
    /// Application version; empty on either side skips comparison at open.
    pub app_version: String,
    /// Cluster identifier, or `0` outside a replica group.
    pub cluster: u64,
    /// Bitmask of owner declarations; recorded and never compared at open.
    pub declared: u8,
}

impl ManifestIdentity {
    pub(crate) fn from_identity(id: &Identity) -> Self {
        Self {
            partition: id.partition,
            name: id.name.clone(),
            app_version: id.app_version.clone(),
            cluster: id.cluster,
            declared: id.declared,
        }
    }

    /// Returns whether `other` identifies the same view (`declared` is ignored,
    /// and an empty `app_version` on either side matches any version).
    pub fn matches(&self, other: &Self) -> bool {
        self.partition == other.partition
            && self.name == other.name
            && self.cluster == other.cluster
            && (self.app_version.is_empty()
                || other.app_version.is_empty()
                || self.app_version == other.app_version)
    }

    /// Validates field lengths against [`MAX_IDENTITY_BYTES`] and returns the
    /// encoded byte length without allocating.
    pub(crate) fn encoded_len(&self) -> Result<usize, StoreError> {
        let name_bytes = self.name.as_bytes();
        let ver_bytes = self.app_version.as_bytes();
        let _ = u16::try_from(name_bytes.len())
            .map_err(|_| StoreError::Invalid("manifest identity name exceeds u16 length".into()))?;
        let _ = u16::try_from(ver_bytes.len()).map_err(|_| {
            StoreError::Invalid("manifest identity app_version exceeds u16 length".into())
        })?;
        let total = IDENTITY_FIXED_BYTES
            .checked_add(name_bytes.len())
            .and_then(|n| n.checked_add(ver_bytes.len()))
            .ok_or_else(|| StoreError::Invalid("manifest identity length overflows".into()))?;
        if total > MAX_IDENTITY_BYTES {
            return Err(StoreError::Invalid(format!(
                "manifest identity of {total} bytes exceeds maximum of {MAX_IDENTITY_BYTES}"
            )));
        }
        Ok(total)
    }

    /// Encodes this identity block, enforcing [`MAX_IDENTITY_BYTES`].
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<usize, StoreError> {
        let total = self.encoded_len()?;
        let name_bytes = self.name.as_bytes();
        let ver_bytes = self.app_version.as_bytes();
        let name_len = name_bytes.len() as u16;
        let ver_len = ver_bytes.len() as u16;
        out.extend_from_slice(&self.partition.to_le_bytes());
        out.extend_from_slice(&self.cluster.to_le_bytes());
        out.push(self.declared);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&ver_len.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(ver_bytes);
        Ok(total)
    }

    /// Decodes and strictly validates an encoded identity slice.
    pub fn decode(raw: &[u8]) -> Result<Self, ManifestError> {
        if raw.len() < IDENTITY_FIXED_BYTES {
            return Err(ManifestError::new(
                "manifest identity shorter than 20-byte header",
            ));
        }
        if raw.len() > MAX_IDENTITY_BYTES {
            return Err(ManifestError::new(
                "manifest identity exceeds maximum length",
            ));
        }
        let partition = le_u32(raw, 0);
        let cluster = le_u64(raw, 4);
        let declared = raw[12];
        if raw[13..16] != [0, 0, 0] {
            return Err(ManifestError::new(
                "nonzero reserved bytes in manifest identity",
            ));
        }
        let name_len = usize::from(le_u16(raw, 16));
        let ver_len = usize::from(le_u16(raw, 18));
        let name_end = IDENTITY_FIXED_BYTES
            .checked_add(name_len)
            .ok_or_else(|| ManifestError::new("manifest identity name length overflows"))?;
        let ver_end = name_end
            .checked_add(ver_len)
            .ok_or_else(|| ManifestError::new("manifest identity app_version length overflows"))?;
        if ver_end > raw.len() {
            return Err(ManifestError::new("truncated manifest identity string"));
        }
        if ver_end != raw.len() {
            return Err(ManifestError::new(
                "trailing bytes in manifest identity block",
            ));
        }
        let name = std::str::from_utf8(&raw[IDENTITY_FIXED_BYTES..name_end])
            .map_err(|_| ManifestError::new("manifest identity name is not valid UTF-8"))?
            .to_string();
        let app_version = std::str::from_utf8(&raw[name_end..ver_end])
            .map_err(|_| ManifestError::new("manifest identity app_version is not valid UTF-8"))?
            .to_string();
        Ok(Self {
            partition,
            name,
            app_version,
            cluster,
            declared,
        })
    }
}

/// Decoded 108-byte manifest header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestHeader {
    /// Monotonic nonzero manifest generation matching the file name.
    pub generation: u64,
    /// Checkpoint position covered durably by this manifest's run set.
    pub position: Lsn,
    /// Journal epoch covered by this manifest (`>= 1`).
    pub journal_epoch: u64,
    /// Last journal record sequence covered by this manifest.
    pub journal_seq: u64,
    /// Lowest unallocated run number (`>= 1`, greater than every listed run).
    pub next_run: u64,
    /// 16-byte SipHash-2-4 key for per-run Bloom filters.
    pub filter_key: [u8; 16],
    /// 16-byte journal secret (`journal_secret` u64 LE in bytes `0..8`).
    pub journal_secret: [u8; 16],
    /// Storage alignment unit in bytes (power of two in `4096..=65536`).
    pub unit_bytes: u32,
    /// Target run block size in bytes (nonzero multiple of `unit_bytes`, `<= 65536`).
    pub block_bytes: u32,
    /// Number of run records in the manifest body.
    pub run_count: u32,
    /// Byte length of the encoded identity at the start of the body.
    pub identity_len: u32,
    /// Total byte length of the manifest body starting at offset `108`.
    pub body_len: u32,
    /// CRC-32C checksum over body bytes `108..108 + body_len`.
    pub body_crc: u32,
    /// CRC-32C checksum over header bytes `0..104`.
    pub header_crc: u32,
}

impl ManifestHeader {
    pub(crate) fn journal_mark(&self) -> JournalMark {
        JournalMark {
            epoch: self.journal_epoch,
            seq: self.journal_seq,
        }
    }

    /// Encodes the 108-byte header into `out`, setting and returning `header_crc`.
    fn encode_into(&self, out: &mut [u8; MANIFEST_HEADER_BYTES]) -> u32 {
        out[0..4].copy_from_slice(&MANIFEST_MAGIC);
        out[4..8].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
        out[8..16].copy_from_slice(&self.generation.to_le_bytes());
        out[16..24].copy_from_slice(&self.position.0.to_le_bytes());
        out[24..32].copy_from_slice(&self.journal_epoch.to_le_bytes());
        out[32..40].copy_from_slice(&self.journal_seq.to_le_bytes());
        out[40..48].copy_from_slice(&self.next_run.to_le_bytes());
        out[48..64].copy_from_slice(&self.filter_key);
        out[64..80].copy_from_slice(&self.journal_secret);
        out[80..84].copy_from_slice(&self.unit_bytes.to_le_bytes());
        out[84..88].copy_from_slice(&self.block_bytes.to_le_bytes());
        out[88..92].copy_from_slice(&self.run_count.to_le_bytes());
        out[92..96].copy_from_slice(&self.identity_len.to_le_bytes());
        out[96..100].copy_from_slice(&self.body_len.to_le_bytes());
        out[100..104].copy_from_slice(&self.body_crc.to_le_bytes());
        let crc = crc32c(&out[..MANIFEST_HEADER_SEALED_BYTES]);
        out[104..108].copy_from_slice(&crc.to_le_bytes());
        crc
    }

    /// Validates and decodes a 108-byte manifest header prefix.
    pub fn decode(raw: &[u8], expected_generation: Option<u64>) -> Result<Self, ManifestError> {
        if raw.len() < MANIFEST_HEADER_BYTES {
            return Err(ManifestError::new("manifest shorter than 108-byte header"));
        }
        if raw[0..4] != MANIFEST_MAGIC {
            return Err(ManifestError::new("bad manifest magic"));
        }
        let stored_crc = le_u32(raw, MANIFEST_HEADER_SEALED_BYTES);
        let computed_crc = crc32c(&raw[..MANIFEST_HEADER_SEALED_BYTES]);
        if stored_crc != computed_crc {
            return Err(ManifestError::crc(
                "manifest header checksum mismatch",
                0,
                Lsn(0),
                stored_crc,
                computed_crc,
            ));
        }
        let version = le_u32(raw, 4);
        if version != MANIFEST_VERSION {
            return Err(ManifestError::version(version));
        }
        let generation = le_u64(raw, 8);
        let position = Lsn(le_u64(raw, 16));
        if generation == 0 {
            return Err(ManifestError::at(
                "manifest generation is zero",
                0,
                position,
            ));
        }
        if let Some(expected) = expected_generation
            && generation != expected
        {
            return Err(ManifestError::at(
                "manifest generation does not match file name",
                0,
                position,
            ));
        }
        let journal_epoch = le_u64(raw, 24);
        if journal_epoch == 0 {
            return Err(ManifestError::at(
                "manifest journal epoch is zero",
                0,
                position,
            ));
        }
        let journal_seq = le_u64(raw, 32);
        let next_run = le_u64(raw, 40);
        if next_run == 0 {
            return Err(ManifestError::at(
                "manifest next run number is zero",
                0,
                position,
            ));
        }
        let mut filter_key = [0u8; 16];
        filter_key.copy_from_slice(&raw[48..64]);
        let mut journal_secret = [0u8; 16];
        journal_secret.copy_from_slice(&raw[64..80]);
        let unit_bytes = le_u32(raw, 80);
        let unit_usize = usize::try_from(unit_bytes)
            .ok()
            .filter(|&u| is_valid_unit(u))
            .ok_or_else(|| ManifestError::at("manifest unit size is invalid", 0, position))?;
        let block_bytes = le_u32(raw, 84);
        if usize::try_from(block_bytes)
            .ok()
            .filter(|&b| b > 0 && b <= MAX_BLOCK_BYTES && b.is_multiple_of(unit_usize))
            .is_none()
        {
            return Err(ManifestError::at(
                "manifest block size is invalid",
                0,
                position,
            ));
        }
        let run_count = le_u32(raw, 88);
        let identity_len = le_u32(raw, 92);
        if !(IDENTITY_FIXED_BYTES..=MAX_IDENTITY_BYTES).contains(&(identity_len as usize)) {
            return Err(ManifestError::at(
                "manifest identity length out of range",
                0,
                position,
            ));
        }
        let body_len = le_u32(raw, 96);
        if body_len < identity_len {
            return Err(ManifestError::at(
                "manifest body shorter than identity length",
                0,
                position,
            ));
        }
        let total_used = (MANIFEST_HEADER_BYTES as u64)
            .checked_add(u64::from(body_len))
            .ok_or_else(|| ManifestError::at("manifest total length overflows", 0, position))?;
        if total_used > MAX_MANIFEST_BYTES {
            return Err(ManifestError::at(
                "manifest exceeds maximum allowed size",
                0,
                position,
            ));
        }
        let body_crc = le_u32(raw, 100);
        Ok(Self {
            generation,
            position,
            journal_epoch,
            journal_seq,
            next_run,
            filter_key,
            journal_secret,
            unit_bytes,
            block_bytes,
            run_count,
            identity_len,
            body_len,
            body_crc,
            header_crc: stored_crc,
        })
    }
}

/// One run entry stored inside a manifest body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestRun {
    /// Level holding this run (`0..MAX_LEVELS`).
    pub level: u8,
    /// Full run metadata matching the run's header unit and top index bounds.
    pub meta: RunMeta,
}

/// Complete validated manifest describing one durable version of a view's runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Decoded header fields (checksums and length fields updated on encode).
    pub header: ManifestHeader,
    /// View identity recorded inside the body.
    pub identity: ManifestIdentity,
    /// Runs in canonical level order.
    pub runs: Vec<ManifestRun>,
}

impl Manifest {
    /// Constructs a new empty manifest of generation `1` and journal epoch `1`.
    pub fn initial(
        unit_bytes: u32,
        block_bytes: u32,
        filter_key: [u8; 16],
        journal_secret: [u8; 16],
        identity: ManifestIdentity,
    ) -> Self {
        Self {
            header: ManifestHeader {
                generation: 1,
                position: Lsn(0),
                journal_epoch: 1,
                journal_seq: 0,
                next_run: 1,
                filter_key,
                journal_secret,
                unit_bytes,
                block_bytes,
                run_count: 0,
                identity_len: 0,
                body_len: 0,
                body_crc: 0,
                header_crc: 0,
            },
            identity,
            runs: Vec::new(),
        }
    }

    /// Sorts `self.runs` into canonical manifest order: ascending `level`,
    /// ascending `run` within level 0, and ascending `first_key` in levels `>= 1`.
    pub fn canonical_sort_runs(&mut self) {
        self.runs.sort_by(|a, b| {
            a.level.cmp(&b.level).then_with(|| {
                if a.level == 0 {
                    a.meta.header.run.cmp(&b.meta.header.run)
                } else {
                    a.meta
                        .first_key
                        .cmp(&b.meta.first_key)
                        .then_with(|| a.meta.header.run.cmp(&b.meta.header.run))
                }
            })
        });
    }

    /// Validates invariants and encodes this manifest into a zero-padded buffer
    /// whose length is an exact multiple of `header.unit_bytes`.
    ///
    /// Also updates the derived length and CRC fields in `self.header`.
    pub fn encode(&mut self) -> Result<Vec<u8>, StoreError> {
        let unit_bytes = usize::try_from(self.header.unit_bytes)
            .ok()
            .filter(|&u| is_valid_unit(u))
            .ok_or_else(|| {
                StoreError::Invalid(format!(
                    "invalid manifest unit_bytes {}",
                    self.header.unit_bytes
                ))
            })?;
        if usize::try_from(self.header.block_bytes)
            .ok()
            .filter(|&b| b > 0 && b <= MAX_BLOCK_BYTES && b.is_multiple_of(unit_bytes))
            .is_none()
        {
            return Err(StoreError::Invalid(format!(
                "invalid manifest block_bytes {}",
                self.header.block_bytes
            )));
        }
        if self.header.generation == 0 {
            return Err(StoreError::Invalid(
                "manifest generation must be nonzero".into(),
            ));
        }
        if self.header.journal_epoch == 0 {
            return Err(StoreError::Invalid(
                "manifest journal epoch must be nonzero".into(),
            ));
        }
        if self.header.next_run == 0 {
            return Err(StoreError::Invalid(
                "manifest next_run must be nonzero".into(),
            ));
        }
        let run_count = u32::try_from(self.runs.len())
            .map_err(|_| StoreError::Invalid("manifest run count exceeds u32".into()))?;

        let identity_len = self.identity.encoded_len()?;
        let identity_len_u32 = u32::try_from(identity_len)
            .map_err(|_| StoreError::Invalid("manifest identity length exceeds u32".into()))?;

        validate_run_list(&self.runs, self.header.next_run, self.header.position)
            .map_err(|e| StoreError::Invalid(e.reason.to_string()))?;

        let mut expected_body_len = identity_len;
        for entry in &self.runs {
            expected_body_len = expected_body_len
                .checked_add(MANIFEST_RUN_FIXED_BYTES)
                .and_then(|n| n.checked_add(entry.meta.first_key.len()))
                .and_then(|n| n.checked_add(entry.meta.last_key.len()))
                .ok_or_else(|| StoreError::Invalid("manifest body length overflows".into()))?;
        }
        let body_len = u32::try_from(expected_body_len)
            .map_err(|_| StoreError::Invalid("manifest body length exceeds u32".into()))?;
        let used = MANIFEST_HEADER_BYTES
            .checked_add(expected_body_len)
            .ok_or_else(|| StoreError::Invalid("manifest total length overflows".into()))?;
        let units = units_for_bytes(used, unit_bytes)
            .ok_or_else(|| StoreError::Invalid("manifest unit count overflows".into()))?;
        let padded_len = units
            .checked_mul(unit_bytes)
            .ok_or_else(|| StoreError::Invalid("manifest padded length overflows".into()))?;
        if (padded_len as u64) > MAX_MANIFEST_BYTES {
            return Err(StoreError::Full(format!(
                "manifest of {padded_len} bytes exceeds maximum of {MAX_MANIFEST_BYTES}"
            )));
        }

        let mut body = Vec::new();
        body.try_reserve_exact(expected_body_len)
            .map_err(|_| StoreError::Full("manifest body allocation failed".into()))?;
        let written_id_len = self.identity.encode(&mut body)?;
        debug_assert_eq!(written_id_len, identity_len);

        for entry in &self.runs {
            let h = &entry.meta.header;
            body.extend_from_slice(&h.run.to_le_bytes());
            body.push(entry.level);
            body.extend_from_slice(&[0u8; 3]);
            body.extend_from_slice(&h.units.to_le_bytes());
            body.extend_from_slice(&h.entries.to_le_bytes());
            body.extend_from_slice(&h.deletes.to_le_bytes());
            body.extend_from_slice(&h.first_lsn.0.to_le_bytes());
            body.extend_from_slice(&h.last_lsn.0.to_le_bytes());
            body.extend_from_slice(&h.top_unit.to_le_bytes());
            body.extend_from_slice(&h.top_units.to_le_bytes());
            body.extend_from_slice(&h.first_key_len.to_le_bytes());
            body.extend_from_slice(&h.last_key_len.to_le_bytes());
            body.extend_from_slice(&h.crc.to_le_bytes());
            body.extend_from_slice(&[0u8; 2]);
            body.extend_from_slice(&entry.meta.first_key);
            body.extend_from_slice(&entry.meta.last_key);
        }
        debug_assert_eq!(body.len(), expected_body_len);

        let body_crc = crc32c(&body);
        self.header.run_count = run_count;
        self.header.identity_len = identity_len_u32;
        self.header.body_len = body_len;
        self.header.body_crc = body_crc;

        let mut hdr_raw = [0u8; MANIFEST_HEADER_BYTES];
        self.header.header_crc = self.header.encode_into(&mut hdr_raw);

        let mut out = zeroed(padded_len)?;
        out[..MANIFEST_HEADER_BYTES].copy_from_slice(&hdr_raw);
        out[MANIFEST_HEADER_BYTES..used].copy_from_slice(&body);
        Ok(out)
    }

    /// Decodes and strictly validates a complete unit-padded manifest image.
    ///
    /// Performs zero unchecked allocations, integer truncations, or overflows.
    pub fn decode(raw: &[u8], expected_generation: Option<u64>) -> Result<Self, ManifestError> {
        if raw.is_empty() {
            return Err(ManifestError::new("manifest file is empty"));
        }
        if (raw.len() as u64) > MAX_MANIFEST_BYTES {
            return Err(ManifestError::new("manifest exceeds maximum allowed size"));
        }
        let header = ManifestHeader::decode(raw, expected_generation)?;
        let unit_bytes = header.unit_bytes as usize;
        let pos = header.position;
        if !raw.len().is_multiple_of(unit_bytes) {
            return Err(ManifestError::at(
                "manifest length is not a whole number of units",
                0,
                pos,
            ));
        }
        let body_len = usize::try_from(header.body_len)
            .map_err(|_| ManifestError::at("manifest body length overflows usize", 0, pos))?;
        let used = MANIFEST_HEADER_BYTES
            .checked_add(body_len)
            .ok_or_else(|| ManifestError::at("manifest total length overflows", 0, pos))?;
        if used > raw.len() {
            return Err(ManifestError::at(
                "manifest truncated before end of body",
                0,
                pos,
            ));
        }
        let expected_units = units_for_bytes(used, unit_bytes)
            .ok_or_else(|| ManifestError::at("manifest unit count overflows", 0, pos))?;
        if expected_units != raw.len() / unit_bytes {
            return Err(ManifestError::at(
                "manifest unit count does not match body length",
                0,
                pos,
            ));
        }
        let body = &raw[MANIFEST_HEADER_BYTES..used];
        let computed_body_crc = crc32c(body);
        if header.body_crc != computed_body_crc {
            return Err(ManifestError::crc(
                "manifest body checksum mismatch",
                0,
                pos,
                header.body_crc,
                computed_body_crc,
            ));
        }
        if let Some(rel) = raw[used..].iter().position(|&b| b != 0) {
            let unit = ((used + rel) / unit_bytes) as u64;
            return Err(ManifestError::at(
                "nonzero trailing padding in manifest",
                unit,
                pos,
            ));
        }

        let id_len = header.identity_len as usize;
        let identity = ManifestIdentity::decode(&body[..id_len])
            .map_err(|e| ManifestError::at(e.reason, 0, pos))?;

        let run_count = usize::try_from(header.run_count)
            .map_err(|_| ManifestError::at("manifest run count overflows usize", 0, pos))?;
        let runs_slice = &body[id_len..];
        let min_bytes = (run_count as u64)
            .checked_mul(MANIFEST_RUN_FIXED_BYTES as u64)
            .ok_or_else(|| ManifestError::at("manifest run table size overflows", 0, pos))?;
        if min_bytes > runs_slice.len() as u64 {
            return Err(ManifestError::at(
                "manifest body too short for declared run count",
                ((MANIFEST_HEADER_BYTES + id_len) / unit_bytes) as u64,
                pos,
            ));
        }
        let mut runs = Vec::new();
        runs.try_reserve_exact(run_count)
            .map_err(|_| ManifestError::at("manifest run list allocation failed", 0, pos))?;

        let mut cursor = 0usize;
        for _ in 0..run_count {
            let abs_off = MANIFEST_HEADER_BYTES + id_len + cursor;
            let unit = (abs_off / unit_bytes) as u64;
            let remaining = runs_slice.len() - cursor;
            if remaining < MANIFEST_RUN_FIXED_BYTES {
                return Err(ManifestError::at(
                    "truncated manifest run entry header",
                    unit,
                    pos,
                ));
            }
            let rec = &runs_slice[cursor..];
            let run = le_u64(rec, 0);
            let level = rec[8];
            if rec[9..12] != [0, 0, 0] {
                return Err(ManifestError::at(
                    "nonzero reserved bytes in manifest run entry",
                    unit,
                    pos,
                ));
            }
            let units = le_u32(rec, 12);
            let entries = le_u64(rec, 16);
            let deletes = le_u64(rec, 24);
            let first_lsn = Lsn(le_u64(rec, 32));
            let last_lsn = Lsn(le_u64(rec, 40));
            let top_unit = le_u32(rec, 48);
            let top_units = le_u16(rec, 52);
            let first_key_len = le_u16(rec, 54);
            let last_key_len = le_u16(rec, 56);
            let header_crc = le_u32(rec, 58);
            if rec[62..64] != [0, 0] {
                return Err(ManifestError::at(
                    "nonzero trailing reserved bytes in manifest run entry",
                    unit,
                    pos,
                ));
            }
            let fk_start = MANIFEST_RUN_FIXED_BYTES;
            let fk_end = fk_start
                .checked_add(usize::from(first_key_len))
                .ok_or_else(|| ManifestError::at("manifest run key length overflows", unit, pos))?;
            let lk_end = fk_end
                .checked_add(usize::from(last_key_len))
                .ok_or_else(|| ManifestError::at("manifest run key length overflows", unit, pos))?;
            if lk_end > remaining {
                return Err(ManifestError::at(
                    "truncated manifest run entry keys",
                    unit,
                    pos,
                ));
            }
            let first_key = rec[fk_start..fk_end].to_vec();
            let last_key = rec[fk_end..lk_end].to_vec();
            let run_header = RunHeader {
                run,
                entries,
                deletes,
                units,
                top_unit,
                top_units,
                first_lsn,
                last_lsn,
                first_key_len,
                last_key_len,
                crc: header_crc,
            };
            validate_single_run(
                &run_header,
                level,
                &first_key,
                &last_key,
                header.next_run,
                pos,
            )
            .map_err(|mut e| {
                e.unit = unit;
                e.last_lsn = pos;
                e
            })?;
            runs.push(ManifestRun {
                level,
                meta: RunMeta {
                    header: run_header,
                    first_key,
                    last_key,
                },
            });
            cursor += lk_end;
        }
        if cursor != runs_slice.len() {
            let unit = ((MANIFEST_HEADER_BYTES + id_len + cursor) / unit_bytes) as u64;
            return Err(ManifestError::at(
                "trailing unparsed bytes after manifest run entries",
                unit,
                pos,
            ));
        }
        validate_run_ordering(&runs, pos)?;
        Ok(Self {
            header,
            identity,
            runs,
        })
    }
}

fn validate_single_run(
    h: &RunHeader,
    level: u8,
    first_key: &[u8],
    last_key: &[u8],
    next_run: u64,
    manifest_pos: Lsn,
) -> Result<(), ManifestError> {
    if h.run == 0 {
        return Err(ManifestError::new("manifest run number is zero"));
    }
    if h.run >= next_run {
        return Err(ManifestError::new(
            "manifest run number is not below next run number",
        ));
    }
    if level >= MAX_LEVELS {
        return Err(ManifestError::new("manifest run level out of range"));
    }
    if h.units < 4 {
        return Err(ManifestError::new("manifest run unit count is too small"));
    }
    if h.entries == 0 {
        return Err(ManifestError::new("manifest run has no entries"));
    }
    if h.deletes > h.entries {
        return Err(ManifestError::new(
            "manifest run delete count exceeds entry count",
        ));
    }
    if h.first_lsn > h.last_lsn {
        return Err(ManifestError::new("manifest run position span is inverted"));
    }
    if h.last_lsn > manifest_pos {
        return Err(ManifestError::new(
            "manifest run last position exceeds manifest position",
        ));
    }
    if !(3..h.units).contains(&h.top_unit) {
        return Err(ManifestError::new(
            "manifest run top index unit out of range",
        ));
    }
    if h.top_units == 0 {
        return Err(ManifestError::new("manifest run top index length is zero"));
    }
    if h.top_unit.checked_add(u32::from(h.top_units)) != Some(h.units) {
        return Err(ManifestError::new(
            "manifest run top index does not end at end of file",
        ));
    }
    if first_key.len() != usize::from(h.first_key_len) {
        return Err(ManifestError::new("manifest run first key length mismatch"));
    }
    if last_key.len() != usize::from(h.last_key_len) {
        return Err(ManifestError::new("manifest run last key length mismatch"));
    }
    if first_key > last_key {
        return Err(ManifestError::new("manifest run key range is inverted"));
    }
    if (h.entries == 1) != (first_key == last_key) {
        return Err(ManifestError::new(
            "manifest run key bounds disagree with entry count",
        ));
    }
    let expected_crc = run_header_crc(h);
    if h.crc != expected_crc {
        return Err(ManifestError::crc(
            "manifest run header checksum mismatch",
            0,
            manifest_pos,
            h.crc,
            expected_crc,
        ));
    }
    Ok(())
}

fn validate_run_ordering(runs: &[ManifestRun], manifest_pos: Lsn) -> Result<(), ManifestError> {
    let mut seen = BTreeSet::new();
    let mut prev: Option<&ManifestRun> = None;
    for entry in runs {
        if !seen.insert(entry.meta.header.run) {
            return Err(ManifestError::at(
                "duplicate run number in manifest",
                0,
                manifest_pos,
            ));
        }
        if let Some(p) = prev {
            if entry.level < p.level {
                return Err(ManifestError::at(
                    "manifest runs are not ordered by level",
                    0,
                    manifest_pos,
                ));
            }
            if entry.level == p.level {
                if entry.level == 0 {
                    if entry.meta.header.run <= p.meta.header.run {
                        return Err(ManifestError::at(
                            "manifest level 0 runs are not strictly ascending by run number",
                            0,
                            manifest_pos,
                        ));
                    }
                } else if entry.meta.first_key <= p.meta.last_key {
                    return Err(ManifestError::at(
                        "manifest level runs overlap or are out of key order",
                        0,
                        manifest_pos,
                    ));
                }
            }
        }
        prev = Some(entry);
    }
    Ok(())
}

fn validate_run_list(
    runs: &[ManifestRun],
    next_run: u64,
    manifest_pos: Lsn,
) -> Result<(), ManifestError> {
    for entry in runs {
        validate_single_run(
            &entry.meta.header,
            entry.level,
            &entry.meta.first_key,
            &entry.meta.last_key,
            next_run,
            manifest_pos,
        )?;
    }
    validate_run_ordering(runs, manifest_pos)
}

/// Structured validation failure returned when decoding a manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestError {
    /// Stable human-readable refusal reason.
    pub reason: &'static str,
    /// Unit offset within the manifest file where corruption was detected.
    pub unit: u64,
    /// Manifest checkpoint position if the header checksum succeeded, else `0`.
    pub last_lsn: Lsn,
    /// Stored checksum when a checksum failed; equal to `found` otherwise.
    pub expected: u32,
    /// Computed checksum when a checksum failed; equal to `expected` otherwise.
    pub found: u32,
}

const UNSUPPORTED_MANIFEST_VERSION_REASON: &str = "unsupported manifest format version";

impl ManifestError {
    fn new(reason: &'static str) -> Self {
        Self {
            reason,
            unit: 0,
            last_lsn: Lsn(0),
            expected: 0,
            found: 0,
        }
    }

    fn version(found: u32) -> Self {
        Self {
            reason: UNSUPPORTED_MANIFEST_VERSION_REASON,
            unit: 0,
            last_lsn: Lsn(0),
            expected: MANIFEST_VERSION,
            found,
        }
    }

    pub(crate) fn unsupported_version(&self) -> Option<u32> {
        (self.reason == UNSUPPORTED_MANIFEST_VERSION_REASON
            && self.expected == MANIFEST_VERSION
            && self.found != MANIFEST_VERSION)
            .then_some(self.found)
    }

    fn at(reason: &'static str, unit: u64, last_lsn: Lsn) -> Self {
        Self {
            reason,
            unit,
            last_lsn,
            expected: 0,
            found: 0,
        }
    }

    fn crc(reason: &'static str, unit: u64, last_lsn: Lsn, expected: u32, found: u32) -> Self {
        Self {
            reason,
            unit,
            last_lsn,
            expected,
            found,
        }
    }

    pub(crate) fn into_damage(self, generation: u64, found_by: FoundBy) -> Damage {
        Damage {
            found_by,
            file: generation,
            unit: self.unit,
            first: Lsn(0),
            last: self.last_lsn,
            expected: self.expected,
            found: self.found,
        }
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(found) = self.unsupported_version() {
            write!(
                f,
                "manifest has format version {found}; this code reads version {MANIFEST_VERSION}"
            )
        } else if self.expected != self.found {
            write!(
                f,
                "manifest at unit {}: {} (expected {:08x}, found {:08x})",
                self.unit, self.reason, self.expected, self.found
            )
        } else {
            write!(f, "manifest at unit {}: {}", self.unit, self.reason)
        }
    }
}

impl std::error::Error for ManifestError {}

impl From<ManifestError> for StoreError {
    fn from(e: ManifestError) -> StoreError {
        if e.unsupported_version().is_some() {
            StoreError::Invalid(e.to_string())
        } else {
            StoreError::Corrupt(e.to_string())
        }
    }
}

/// Reads and validates `MANIFEST-<generation>` from `dir`.
///
/// Storage I/O failures (including `read_fail`) stay [`BackError::Store`];
/// missing/truncated/corrupt files map to [`BackError::Damage`].
pub(crate) fn read_manifest(
    dir: &dyn Dir,
    generation: u64,
    found_by: FoundBy,
) -> Result<Manifest, BackError> {
    let name = manifest_file_name(generation);
    let file = match dir.open(&name) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(BackError::Damage(
                ManifestError::new("manifest file is missing").into_damage(generation, found_by),
            ));
        }
        Err(e) => return Err(BackError::Store(StoreError::Io(e))),
    };
    let len = file.len()?;
    if len == 0 {
        return Err(BackError::Damage(
            ManifestError::new("manifest file is empty").into_damage(generation, found_by),
        ));
    }
    if len < MANIFEST_HEADER_BYTES as u64 {
        return Err(BackError::Damage(
            ManifestError::new("manifest shorter than 108-byte header")
                .into_damage(generation, found_by),
        ));
    }
    if len > MAX_MANIFEST_BYTES {
        return Err(BackError::Damage(
            ManifestError::new("manifest exceeds maximum allowed size")
                .into_damage(generation, found_by),
        ));
    }
    let len_usize = usize::try_from(len).map_err(|_| {
        BackError::Damage(
            ManifestError::new("manifest exceeds maximum allowed size")
                .into_damage(generation, found_by),
        )
    })?;
    let mut raw = zeroed(len_usize)?;
    if !read_full(&*file, 0, &mut raw)? {
        return Err(BackError::Damage(
            ManifestError::new("unexpected end of manifest file").into_damage(generation, found_by),
        ));
    }
    Manifest::decode(&raw, Some(generation)).map_err(|e| {
        if e.unsupported_version().is_some() {
            BackError::Store(StoreError::Invalid(format!(
                "manifest {}: {e}",
                manifest_file_name(generation)
            )))
        } else {
            BackError::Damage(e.into_damage(generation, found_by))
        }
    })
}

/// Reads and validates only the 108-byte header of `MANIFEST-<generation>`.
///
/// Missing files ([`io::ErrorKind::NotFound`]) and other storage I/O failures
/// are returned as [`StoreError::Io`], while truncated or invalid headers are
/// returned as [`StoreError::Corrupt`].
pub fn read_manifest_header(dir: &dyn Dir, generation: u64) -> Result<ManifestHeader, StoreError> {
    let file = dir.open(&manifest_file_name(generation))?;
    let mut hdr = [0u8; MANIFEST_HEADER_BYTES];
    if !read_full(&*file, 0, &mut hdr)? {
        return Err(ManifestError::new("manifest shorter than 108-byte header").into());
    }
    ManifestHeader::decode(&hdr, Some(generation)).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_run(
        run: u64,
        level: u8,
        first_key: &[u8],
        last_key: &[u8],
        entries: u64,
    ) -> ManifestRun {
        let mut header = RunHeader {
            run,
            entries,
            deletes: u64::from(entries > 1),
            units: 5,
            top_unit: 4,
            top_units: 1,
            first_lsn: Lsn(1),
            last_lsn: Lsn(10),
            first_key_len: first_key.len() as u16,
            last_key_len: last_key.len() as u16,
            crc: 0,
        };
        header.crc = run_header_crc(&header);
        ManifestRun {
            level,
            meta: RunMeta {
                header,
                first_key: first_key.to_vec(),
                last_key: last_key.to_vec(),
            },
        }
    }

    #[test]
    fn manifest_names_require_twenty_digits_and_nonzero_generation() {
        assert_eq!(manifest_file_name(1), "MANIFEST-00000000000000000001");
        assert_eq!(
            parse_manifest_name("MANIFEST-00000000000000000001"),
            Some(1)
        );
        assert_eq!(
            parse_manifest_name("MANIFEST-18446744073709551615"),
            Some(u64::MAX)
        );
        assert_eq!(parse_manifest_name("MANIFEST-00000000000000000000"), None);
        assert!(is_zero_manifest_name("MANIFEST-00000000000000000000"));
        assert_eq!(parse_manifest_name("MANIFEST-1"), None);
        assert_eq!(parse_manifest_name("MANIFEST.tmp"), None);
    }

    #[test]
    fn manifest_round_trips_and_checks_header_size() {
        let mut m = Manifest::initial(
            4096,
            16384,
            *b"0123456789abcdef",
            journal_secret_bytes(0xfeed_face_cafe_beef),
            ManifestIdentity {
                partition: 7,
                name: "orders".into(),
                app_version: "1.2.3".into(),
                cluster: 99,
                declared: 1,
            },
        );
        m.header.generation = 4;
        m.header.position = Lsn(12);
        m.header.journal_epoch = 2;
        m.header.journal_seq = 55;
        m.header.next_run = 10;
        m.runs.push(sample_run(3, 0, b"a", b"m", 5));
        m.runs.push(sample_run(5, 0, b"b", b"b", 1));
        m.runs.push(sample_run(1, 1, b"a", b"f", 4));
        m.runs.push(sample_run(2, 1, b"g", b"z", 4));
        m.canonical_sort_runs();

        let encoded = m.encode().expect("encode");
        assert_eq!(encoded.len(), 4096);
        let decoded = Manifest::decode(&encoded, Some(4)).expect("decode");
        assert_eq!(decoded, m);
        assert_eq!(
            decoded.header.journal_mark(),
            JournalMark { epoch: 2, seq: 55 }
        );
    }
}
