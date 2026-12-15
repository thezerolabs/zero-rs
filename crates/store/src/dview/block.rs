//! On-disk block encodings and strict decoders for sorted run files.
//!
//! Every block in a run file begins on a unit boundary, spans a whole number
//! of units, carries a 32-byte header naming its kind, run number, and
//! starting unit, and is protected by a CRC-32C checksum over the first 28
//! header bytes followed by the used payload bytes. Trailing bytes between
//! `used` and the end of the final unit must be zero.

use std::cmp::Ordering;
use std::fmt;

use zr_base::crc::{crc32c, crc32c_append};
use zr_core::StoreError;
use zr_io::{MAX_WRITE_UNIT, MIN_WRITE_UNIT};

use super::filter::{BloomFilter, key_hash, query_validated_payload, validate_payload};
use crate::util::{le_u32, le_u64};

/// Four-byte magic at the start of every block header (`ZRVK`).
pub const BLOCK_MAGIC: [u8; 4] = *b"ZRVK";

/// Size of the fixed block header in bytes.
pub const BLOCK_HEADER_BYTES: usize = 32;

/// Sentinel value length marking a deleted key inside a data block.
pub const DELETE_MARKER: u32 = u32::MAX;

/// Fixed prefix size of a data block entry (`klen: u16 | vlen: u32`).
pub const DATA_ENTRY_HEADER_BYTES: usize = 6;

/// Fixed prefix size of an index block entry (`klen: u16 | unit: u32 | units: u16`).
pub const INDEX_ENTRY_HEADER_BYTES: usize = 8;

/// Fixed prefix size of a top index entry
/// (`klen: u16 | index_unit: u32 | index_units: u16 | filter_unit: u32 | filter_units: u16`).
pub const TOP_ENTRY_HEADER_BYTES: usize = 14;

/// Maximum target size for multi-entry blocks in bytes (64 KiB).
///
/// Matches the workspace write-unit ceiling and guarantees every entry offset
/// in a multi-entry data or index block fits in a `u16`.
pub const MAX_BLOCK_BYTES: usize = MAX_WRITE_UNIT;

/// Maximum number of units a single block may span (bounded by `u16`).
pub const MAX_SINGLE_BLOCK_UNITS: usize = u16::MAX as usize;

/// Largest value length (in bytes) that fits alongside `max_key_bytes` inside
/// a single-entry run data block on a store whose unit size is `unit_bytes`.
#[inline]
pub(crate) fn max_value_bytes_for_unit(max_key_bytes: usize, unit_bytes: usize) -> usize {
    let max_used = MAX_SINGLE_BLOCK_UNITS
        .saturating_mul(unit_bytes)
        .min(u32::MAX as usize);
    let overhead = BLOCK_HEADER_BYTES
        .saturating_add(DATA_ENTRY_HEADER_BYTES)
        .saturating_add(2)
        .saturating_add(max_key_bytes);
    max_used
        .saturating_sub(overhead)
        .min((DELETE_MARKER as usize) - 1)
}

/// Refuses `(max_key_bytes, max_value_bytes)` combinations that cannot fit in
/// a single-entry run data block at `unit_bytes`.
pub(crate) fn check_max_entry_for_unit(
    max_key_bytes: usize,
    max_value_bytes: usize,
    unit_bytes: usize,
) -> Result<(), StoreError> {
    if DataBlockBuilder::single_entry_units(max_key_bytes, Some(max_value_bytes), unit_bytes)
        .is_none()
    {
        let limit = max_value_bytes_for_unit(max_key_bytes, unit_bytes);
        return Err(StoreError::Invalid(format!(
            "max_value_bytes of {max_value_bytes} (with max_key_bytes of {max_key_bytes}) \
             exceeds the single-block run limit of {limit} bytes for unit size {unit_bytes}"
        )));
    }
    Ok(())
}

/// Reads a little-endian `u16` from `bytes[at..at + 2]`.
#[inline]
pub(crate) fn le_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

/// Returns whether `unit_bytes` is a valid run unit size (a power of two in
/// `4096..=65536`).
#[inline]
pub fn is_valid_unit(unit_bytes: usize) -> bool {
    unit_bytes.is_power_of_two() && (MIN_WRITE_UNIT..=MAX_WRITE_UNIT).contains(&unit_bytes)
}

/// Returns the number of whole units of `unit_bytes` required to hold `bytes`.
#[inline]
pub fn units_for_bytes(bytes: usize, unit_bytes: usize) -> Option<usize> {
    if unit_bytes == 0 {
        return None;
    }
    if bytes == 0 {
        return Some(0);
    }
    bytes.checked_add(unit_bytes - 1).map(|n| n / unit_bytes)
}

/// Returns the shortest slice `sep` satisfying `prev_last < sep <= next_first`.
///
/// Callers must pass strictly ordered keys (`prev_last < next_first`).
pub fn shortest_separator<'a>(prev_last: &[u8], next_first: &'a [u8]) -> &'a [u8] {
    debug_assert!(prev_last < next_first);
    let common = prev_last
        .iter()
        .zip(next_first.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if common < next_first.len() {
        &next_first[..=common]
    } else {
        next_first
    }
}

/// The kind of a block inside a run file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BlockKind {
    /// Sorted key-value and delete-mark entries.
    Data = 1,
    /// Per-index-block Bloom filter.
    Filter = 2,
    /// Separator index over data blocks.
    Index = 3,
    /// Top-level index over index and filter blocks, plus the run's last key.
    Top = 4,
}

impl BlockKind {
    /// Decodes a block kind from its on-disk byte.
    #[inline]
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Data),
            2 => Some(Self::Filter),
            3 => Some(Self::Index),
            4 => Some(Self::Top),
            _ => None,
        }
    }

    /// Encodes this block kind as its on-disk byte.
    #[inline]
    pub fn byte(self) -> u8 {
        self as u8
    }
}

/// Reason a block or run header failed on-disk validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockError {
    /// Stable human-readable description of the refusal.
    pub reason: &'static str,
    /// Expected checksum when a CRC check failed; `0` otherwise.
    pub expected_crc: u32,
    /// Computed checksum when a CRC check failed; `0` otherwise.
    pub found_crc: u32,
}

pub(crate) const UNSUPPORTED_RUN_VERSION_REASON: &str = "unsupported run format version";

impl BlockError {
    /// Builds a structural corruption error with no checksum mismatch pair.
    #[inline]
    pub const fn new(reason: &'static str) -> Self {
        Self {
            reason,
            expected_crc: 0,
            found_crc: 0,
        }
    }

    /// Builds a run-header unsupported format version refusal naming `found` and `expected`.
    #[inline]
    pub(crate) const fn run_version(expected: u32, found: u32) -> Self {
        Self {
            reason: UNSUPPORTED_RUN_VERSION_REASON,
            expected_crc: expected,
            found_crc: found,
        }
    }

    #[inline]
    pub(crate) fn unsupported_run_version(&self) -> Option<(u32, u32)> {
        (self.reason == UNSUPPORTED_RUN_VERSION_REASON && self.expected_crc != self.found_crc)
            .then_some((self.expected_crc, self.found_crc))
    }

    /// Builds a checksum mismatch error carrying both checksums.
    #[inline]
    pub const fn crc(reason: &'static str, expected_crc: u32, found_crc: u32) -> Self {
        Self {
            reason,
            expected_crc,
            found_crc,
        }
    }
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((expected, found)) = self.unsupported_run_version() {
            write!(
                f,
                "run has format version {found}; this code reads version {expected}"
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

impl std::error::Error for BlockError {}

impl From<BlockError> for StoreError {
    fn from(err: BlockError) -> StoreError {
        StoreError::Corrupt(err.to_string())
    }
}

/// Decoded 32-byte header at the start of every block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Kind of payload carried by this block.
    pub kind: BlockKind,
    /// Reserved flags byte (must be `0`).
    pub flags: u8,
    /// Entry count for data, index, and top blocks (`0` for filter blocks).
    pub entries: u16,
    /// Number of bytes in use, including the 32-byte header.
    pub used: u32,
    /// Number of the run file this block belongs to.
    pub run: u64,
    /// Starting unit index of this block inside its run file.
    pub unit: u32,
    /// Reserved field (must be `0`).
    pub reserved: u32,
    /// Stored CRC-32C checksum.
    pub crc: u32,
}

impl BlockHeader {
    /// Computes the block CRC-32C over bytes `0..28` followed by `32..used`.
    #[inline]
    pub fn compute_crc(raw: &[u8], used: usize) -> u32 {
        crc32c_append(crc32c(&raw[..28]), &raw[BLOCK_HEADER_BYTES..used])
    }

    /// Writes the 32-byte header and checksum into `raw[..32]`, covering
    /// `raw[32..used]`.
    fn write_into(&self, raw: &mut [u8]) {
        let used = self.used as usize;
        raw[0..4].copy_from_slice(&BLOCK_MAGIC);
        raw[4] = self.kind.byte();
        raw[5] = self.flags;
        raw[6..8].copy_from_slice(&self.entries.to_le_bytes());
        raw[8..12].copy_from_slice(&self.used.to_le_bytes());
        raw[12..20].copy_from_slice(&self.run.to_le_bytes());
        raw[20..24].copy_from_slice(&self.unit.to_le_bytes());
        raw[24..28].copy_from_slice(&self.reserved.to_le_bytes());
        let crc = Self::compute_crc(raw, used);
        raw[28..32].copy_from_slice(&crc.to_le_bytes());
    }

    /// Validates and decodes the block header at the start of `raw`.
    ///
    /// Verifies alignment, magic, `used` range, CRC-32C, kind, flags, reserved
    /// zero bytes, run number, starting unit, exact unit count for `used`, and
    /// all-zero trailing padding after `used`.
    pub fn decode(
        raw: &[u8],
        expected_kind: BlockKind,
        expected_run: u64,
        expected_unit: u32,
        unit_bytes: usize,
    ) -> Result<Self, BlockError> {
        if !is_valid_unit(unit_bytes) {
            return Err(BlockError::new("invalid unit size"));
        }
        if raw.is_empty() {
            return Err(BlockError::new("block is empty"));
        }
        if raw.len() < BLOCK_HEADER_BYTES {
            return Err(BlockError::new("block shorter than 32-byte header"));
        }
        if !raw.len().is_multiple_of(unit_bytes) {
            return Err(BlockError::new(
                "block length is not a whole number of units",
            ));
        }
        if raw[0..4] != BLOCK_MAGIC {
            return Err(BlockError::new("bad block magic"));
        }
        let used_u32 = le_u32(raw, 8);
        let used = usize::try_from(used_u32)
            .map_err(|_| BlockError::new("block used length exceeds block size"))?;
        if used < BLOCK_HEADER_BYTES {
            return Err(BlockError::new("block used length is smaller than header"));
        }
        if used > raw.len() {
            return Err(BlockError::new("block used length exceeds block size"));
        }
        let stored_crc = le_u32(raw, 28);
        let computed_crc = Self::compute_crc(raw, used);
        if stored_crc != computed_crc {
            return Err(BlockError::crc(
                "block checksum mismatch",
                stored_crc,
                computed_crc,
            ));
        }
        let kind =
            BlockKind::from_byte(raw[4]).ok_or_else(|| BlockError::new("unknown block kind"))?;
        if kind != expected_kind {
            return Err(BlockError::new("unexpected block kind"));
        }
        let flags = raw[5];
        if flags != 0 {
            return Err(BlockError::new("unsupported block flags"));
        }
        let entries = le_u16(raw, 6);
        let reserved = le_u32(raw, 24);
        if reserved != 0 {
            return Err(BlockError::new("nonzero reserved field in block header"));
        }
        let run = le_u64(raw, 12);
        if run == 0 {
            return Err(BlockError::new("block run number is zero"));
        }
        if run != expected_run {
            return Err(BlockError::new("block belongs to another run"));
        }
        let unit = le_u32(raw, 20);
        if unit == 0 {
            return Err(BlockError::new("block unit number is zero"));
        }
        if unit != expected_unit {
            return Err(BlockError::new("block read from wrong unit"));
        }
        let expected_units = used.div_ceil(unit_bytes);
        if expected_units != raw.len() / unit_bytes {
            return Err(BlockError::new(
                "block unit count does not match used length",
            ));
        }
        if raw[used..].iter().any(|&b| b != 0) {
            return Err(BlockError::new("nonzero padding after block payload"));
        }
        Ok(Self {
            kind,
            flags,
            entries,
            used: used_u32,
            run,
            unit,
            reserved,
            crc: stored_crc,
        })
    }
}

/// Validates key and optional value lengths for a data block entry.
fn check_data_entry_lens(key_len: usize, value_len: Option<usize>) -> Result<usize, StoreError> {
    if key_len > usize::from(u16::MAX) {
        return Err(StoreError::Invalid(format!(
            "key length {key_len} exceeds data block limit of {}",
            u16::MAX
        )));
    }
    let vbytes = match value_len {
        Some(len) => {
            if len >= DELETE_MARKER as usize {
                return Err(StoreError::Invalid(format!(
                    "value length {len} exceeds data block limit"
                )));
            }
            len
        }
        None => 0,
    };
    DATA_ENTRY_HEADER_BYTES
        .checked_add(key_len)
        .and_then(|n| n.checked_add(vbytes))
        .ok_or_else(|| StoreError::Invalid("data entry size overflows address space".into()))
}

/// Incremental builder for a single sorted data block.
#[derive(Debug)]
pub struct DataBlockBuilder {
    block_bytes: usize,
    unit_bytes: usize,
    buf: Vec<u8>,
    offsets: Vec<u16>,
    first_key: Vec<u8>,
    last_key: Vec<u8>,
}

impl DataBlockBuilder {
    /// Creates an empty builder targeting `block_bytes` padded to `unit_bytes`.
    pub fn new(block_bytes: usize, unit_bytes: usize) -> Self {
        let mut buf = Vec::with_capacity(block_bytes.min(MAX_BLOCK_BYTES));
        buf.resize(BLOCK_HEADER_BYTES, 0);
        Self {
            block_bytes,
            unit_bytes,
            buf,
            offsets: Vec::new(),
            first_key: Vec::new(),
            last_key: Vec::new(),
        }
    }

    /// Returns `true` when no entries have been pushed into the current block.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    /// Returns the number of entries pushed into the current block.
    #[inline]
    pub fn entries(&self) -> u16 {
        self.offsets.len() as u16
    }

    /// Returns the first key pushed into the current block, if any.
    #[inline]
    pub fn first_key(&self) -> Option<&[u8]> {
        if self.offsets.is_empty() {
            None
        } else {
            Some(&self.first_key)
        }
    }

    /// Returns the last key pushed into the current block, if any.
    #[inline]
    pub fn last_key(&self) -> Option<&[u8]> {
        if self.offsets.is_empty() {
            None
        } else {
            Some(&self.last_key)
        }
    }

    /// Current used byte length including header, entries, and offset table.
    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.buf.len() + self.offsets.len() * 2
    }

    /// Units this block will occupy if finished now (`0` when empty).
    #[inline]
    pub fn encoded_units(&self) -> usize {
        if self.offsets.is_empty() {
            return 0;
        }
        self.used_bytes().div_ceil(self.unit_bytes)
    }

    /// Returns whether an entry of `(key_len, value_len)` fits in this block.
    ///
    /// An empty block accepts any single entry whose encoded block fits in
    /// `u16::MAX` units; a non-empty block accepts an entry only if the block
    /// stays within `block_bytes` and all `u16` offset/count limits hold.
    pub fn would_fit(&self, key_len: usize, value_len: Option<usize>) -> bool {
        let Ok(entry_len) = check_data_entry_lens(key_len, value_len) else {
            return false;
        };
        if self.offsets.is_empty() {
            let Some(used) = BLOCK_HEADER_BYTES
                .checked_add(entry_len)
                .and_then(|n| n.checked_add(2))
            else {
                return false;
            };
            let Some(units) = units_for_bytes(used, self.unit_bytes) else {
                return false;
            };
            return u32::try_from(used).is_ok() && units <= MAX_SINGLE_BLOCK_UNITS;
        }
        if self.offsets.len() >= usize::from(u16::MAX) {
            return false;
        }
        if self.buf.len() > usize::from(u16::MAX) {
            return false;
        }
        let Some(new_used) = self
            .used_bytes()
            .checked_add(entry_len)
            .and_then(|n| n.checked_add(2))
        else {
            return false;
        };
        new_used <= self.block_bytes
    }

    /// Computes the unit count if `(key_len, value_len)` were placed in a fresh
    /// single-entry block.
    pub(crate) fn single_entry_units(
        key_len: usize,
        value_len: Option<usize>,
        unit_bytes: usize,
    ) -> Option<usize> {
        let entry_len = check_data_entry_lens(key_len, value_len).ok()?;
        let used = BLOCK_HEADER_BYTES.checked_add(entry_len)?.checked_add(2)?;
        u32::try_from(used).ok()?;
        let units = units_for_bytes(used, unit_bytes)?;
        (units <= MAX_SINGLE_BLOCK_UNITS).then_some(units)
    }

    /// Computes the unit count this non-empty block would occupy after pushing
    /// `(key_len, value_len)`, assuming [`Self::would_fit`] returned `true`.
    pub(crate) fn units_with(&self, key_len: usize, value_len: Option<usize>) -> Option<usize> {
        let entry_len = check_data_entry_lens(key_len, value_len).ok()?;
        let used = self.used_bytes().checked_add(entry_len)?.checked_add(2)?;
        units_for_bytes(used, self.unit_bytes)
    }

    /// Appends one entry in strictly ascending key order.
    pub fn push(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<(), StoreError> {
        let value_len = value.map(<[u8]>::len);
        let _ = check_data_entry_lens(key.len(), value_len)?;
        if !self.offsets.is_empty() && key <= self.last_key.as_slice() {
            return Err(StoreError::Invalid(
                "data block keys must be in strictly ascending order".into(),
            ));
        }
        if !self.would_fit(key.len(), value_len) {
            return Err(StoreError::Invalid(
                "entry does not fit in data block".into(),
            ));
        }
        let offset = u16::try_from(self.buf.len())
            .map_err(|_| StoreError::Invalid("data block offset exceeds u16".into()))?;
        self.offsets.push(offset);
        self.buf
            .extend_from_slice(&(key.len() as u16).to_le_bytes());
        let vlen = match value {
            Some(v) => v.len() as u32,
            None => DELETE_MARKER,
        };
        self.buf.extend_from_slice(&vlen.to_le_bytes());
        self.buf.extend_from_slice(key);
        if let Some(v) = value {
            self.buf.extend_from_slice(v);
        }
        if self.offsets.len() == 1 {
            self.first_key.clear();
            self.first_key.extend_from_slice(key);
        }
        self.last_key.clear();
        self.last_key.extend_from_slice(key);
        Ok(())
    }

    /// Seals the current data block into `out`, padded with zeros to whole
    /// units, clears the builder for reuse, and returns its unit count.
    pub fn finish(&mut self, run: u64, unit: u32, out: &mut Vec<u8>) -> Result<u16, StoreError> {
        if self.offsets.is_empty() {
            return Err(StoreError::Invalid("cannot finish empty data block".into()));
        }
        if run == 0 || unit == 0 {
            return Err(StoreError::Invalid(
                "block run and unit numbers must be nonzero".into(),
            ));
        }
        let entries = u16::try_from(self.offsets.len())
            .map_err(|_| StoreError::Invalid("data block entry count exceeds u16".into()))?;
        let used = self.used_bytes();
        let used_u32 = u32::try_from(used)
            .map_err(|_| StoreError::Invalid("data block used bytes exceed u32".into()))?;
        let units = used.div_ceil(self.unit_bytes);
        let units_u16 = u16::try_from(units)
            .map_err(|_| StoreError::Invalid("data block unit count exceeds u16".into()))?;
        let padded = units
            .checked_mul(self.unit_bytes)
            .ok_or_else(|| StoreError::Invalid("data block padded size overflows".into()))?;

        let start = out.len();
        out.reserve(padded);
        out.extend_from_slice(&self.buf);
        for &off in &self.offsets {
            out.extend_from_slice(&off.to_le_bytes());
        }
        debug_assert_eq!(out.len() - start, used);
        out.resize(start + padded, 0);

        let header = BlockHeader {
            kind: BlockKind::Data,
            flags: 0,
            entries,
            used: used_u32,
            run,
            unit,
            reserved: 0,
            crc: 0,
        };
        header.write_into(&mut out[start..start + padded]);

        // Release oversized capacity after a large single-entry block so memory stays bounded.
        let keep_cap = self.block_bytes.max(self.unit_bytes);
        if self.buf.capacity() > keep_cap.saturating_mul(2) {
            self.buf = Vec::with_capacity(keep_cap);
        } else {
            self.buf.clear();
        }
        self.buf.resize(BLOCK_HEADER_BYTES, 0);
        self.offsets.clear();
        self.first_key.clear();
        self.last_key.clear();
        Ok(units_u16)
    }
}

/// A validated on-disk data block holding sorted key-value and delete entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataBlock {
    raw: Vec<u8>,
    header: BlockHeader,
    entries_end: usize,
}

impl DataBlock {
    /// Validates and wraps a raw unit-aligned data block buffer.
    pub fn decode(
        raw: Vec<u8>,
        expected_run: u64,
        expected_unit: u32,
        unit_bytes: usize,
    ) -> Result<Self, BlockError> {
        let header = BlockHeader::decode(
            &raw,
            BlockKind::Data,
            expected_run,
            expected_unit,
            unit_bytes,
        )?;
        if header.entries == 0 {
            return Err(BlockError::new("data block has no entries"));
        }
        let used = header.used as usize;
        let table_bytes = usize::from(header.entries) * 2;
        if used - BLOCK_HEADER_BYTES < table_bytes {
            return Err(BlockError::new("block offset table exceeds used length"));
        }
        let entries_end = used - table_bytes;
        let mut cursor = BLOCK_HEADER_BYTES;
        let mut prev_key: Option<&[u8]> = None;
        for i in 0..usize::from(header.entries) {
            let off = usize::from(le_u16(&raw, entries_end + i * 2));
            if off != cursor {
                return Err(BlockError::new("block entry offset mismatch"));
            }
            if entries_end - cursor < DATA_ENTRY_HEADER_BYTES {
                return Err(BlockError::new("truncated data entry header"));
            }
            let klen = usize::from(le_u16(&raw, cursor));
            let vlen_raw = le_u32(&raw, cursor + 2);
            let vlen = if vlen_raw == DELETE_MARKER {
                0usize
            } else {
                usize::try_from(vlen_raw)
                    .map_err(|_| BlockError::new("truncated data entry payload"))?
            };
            let key_start = cursor + DATA_ENTRY_HEADER_BYTES;
            let key_end = key_start
                .checked_add(klen)
                .ok_or_else(|| BlockError::new("truncated data entry payload"))?;
            let val_end = key_end
                .checked_add(vlen)
                .ok_or_else(|| BlockError::new("truncated data entry payload"))?;
            if val_end > entries_end {
                return Err(BlockError::new("truncated data entry payload"));
            }
            let key = &raw[key_start..key_end];
            if let Some(prev) = prev_key
                && key <= prev
            {
                return Err(BlockError::new(
                    "data block keys are not strictly ascending",
                ));
            }
            prev_key = Some(key);
            cursor = val_end;
        }
        if cursor != entries_end {
            return Err(BlockError::new("block entries do not fill payload"));
        }
        Ok(Self {
            raw,
            header,
            entries_end,
        })
    }

    /// Decoded block header.
    #[inline]
    pub fn header(&self) -> BlockHeader {
        self.header
    }

    /// Number of entries in this block (always at least `1`).
    #[inline]
    pub fn len(&self) -> usize {
        usize::from(self.header.entries)
    }

    /// Always `false`, as empty data blocks are rejected on decode.
    #[inline]
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Raw validated block bytes, including header and trailing zero padding.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Returns the key at `index` (caller guarantees `index < self.len()`).
    #[inline]
    fn key_unchecked(&self, index: usize) -> &[u8] {
        let off = usize::from(le_u16(&self.raw, self.entries_end + index * 2));
        let klen = usize::from(le_u16(&self.raw, off));
        &self.raw[off + DATA_ENTRY_HEADER_BYTES..off + DATA_ENTRY_HEADER_BYTES + klen]
    }

    /// Returns `(key, value)` at `index`, where `value` is `None` for a delete mark.
    pub fn entry(&self, index: usize) -> Option<(&[u8], Option<&[u8]>)> {
        if index >= self.len() {
            return None;
        }
        let off = usize::from(le_u16(&self.raw, self.entries_end + index * 2));
        let klen = usize::from(le_u16(&self.raw, off));
        let vlen_raw = le_u32(&self.raw, off + 2);
        let key_start = off + DATA_ENTRY_HEADER_BYTES;
        let key_end = key_start + klen;
        let key = &self.raw[key_start..key_end];
        let value = if vlen_raw == DELETE_MARKER {
            None
        } else {
            Some(&self.raw[key_end..key_end + vlen_raw as usize])
        };
        Some((key, value))
    }

    /// First (smallest) key in this data block.
    #[inline]
    pub fn first_key(&self) -> &[u8] {
        self.key_unchecked(0)
    }

    /// Last (largest) key in this data block.
    #[inline]
    pub fn last_key(&self) -> &[u8] {
        self.key_unchecked(self.len() - 1)
    }

    /// Returns the smallest entry index whose key is `>= key`, or `self.len()`.
    pub fn lower_bound(&self, key: &[u8]) -> usize {
        let mut lo = 0usize;
        let mut hi = self.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key_unchecked(mid) < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Looks up `key` by binary search over the offset table.
    ///
    /// Returns `None` if `key` is absent, `Some(Some(val))` for a put, and
    /// `Some(None)` for a delete mark.
    pub fn get(&self, key: &[u8]) -> Option<Option<&[u8]>> {
        let mut lo = 0usize;
        let mut hi = self.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.key_unchecked(mid).cmp(key) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return self.entry(mid).map(|(_, v)| v),
            }
        }
        None
    }

    /// Iterates over all entries in strictly ascending key order.
    #[inline]
    pub fn iter(&self) -> DataBlockIter<'_> {
        DataBlockIter {
            block: self,
            index: 0,
        }
    }
}

/// Iterator over entries in a [`DataBlock`].
pub struct DataBlockIter<'a> {
    block: &'a DataBlock,
    index: usize,
}

impl<'a> Iterator for DataBlockIter<'a> {
    type Item = (&'a [u8], Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.block.entry(self.index)?;
        self.index += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.block.len() - self.index;
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for DataBlockIter<'_> {}

/// A validated on-disk filter block holding a [`BloomFilter`] payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterBlock {
    raw: Vec<u8>,
    header: BlockHeader,
    probes: u8,
    bit_len: u32,
}

impl FilterBlock {
    /// Encodes `filter` as a unit-aligned filter block into `out`, returning
    /// its unit count.
    pub fn encode(
        filter: &BloomFilter,
        run: u64,
        unit: u32,
        unit_bytes: usize,
        out: &mut Vec<u8>,
    ) -> Result<u16, StoreError> {
        if !is_valid_unit(unit_bytes) {
            return Err(StoreError::Invalid(format!(
                "invalid unit size {unit_bytes}"
            )));
        }
        if run == 0 || unit == 0 {
            return Err(StoreError::Invalid(
                "block run and unit numbers must be nonzero".into(),
            ));
        }
        let used = BLOCK_HEADER_BYTES
            .checked_add(filter.encoded_len())
            .ok_or_else(|| StoreError::Invalid("filter block size overflows".into()))?;
        let used_u32 = u32::try_from(used)
            .map_err(|_| StoreError::Invalid("filter block used bytes exceed u32".into()))?;
        let units = used.div_ceil(unit_bytes);
        let units_u16 = u16::try_from(units)
            .map_err(|_| StoreError::Invalid("filter block unit count exceeds u16".into()))?;
        let padded = units
            .checked_mul(unit_bytes)
            .ok_or_else(|| StoreError::Invalid("filter block padded size overflows".into()))?;

        let start = out.len();
        out.reserve(padded);
        out.resize(start + BLOCK_HEADER_BYTES, 0);
        filter.encode_into(out);
        debug_assert_eq!(out.len() - start, used);
        out.resize(start + padded, 0);

        let header = BlockHeader {
            kind: BlockKind::Filter,
            flags: 0,
            entries: 0,
            used: used_u32,
            run,
            unit,
            reserved: 0,
            crc: 0,
        };
        header.write_into(&mut out[start..start + padded]);
        Ok(units_u16)
    }

    /// Validates and wraps a raw unit-aligned filter block buffer.
    pub fn decode(
        raw: Vec<u8>,
        expected_run: u64,
        expected_unit: u32,
        unit_bytes: usize,
    ) -> Result<Self, BlockError> {
        let header = BlockHeader::decode(
            &raw,
            BlockKind::Filter,
            expected_run,
            expected_unit,
            unit_bytes,
        )?;
        if header.entries != 0 {
            return Err(BlockError::new("filter block header entries must be zero"));
        }
        let payload = &raw[BLOCK_HEADER_BYTES..header.used as usize];
        let (probes, bit_len) = validate_payload(payload)?;
        Ok(Self {
            raw,
            header,
            probes,
            bit_len,
        })
    }

    /// Decoded block header.
    #[inline]
    pub fn header(&self) -> BlockHeader {
        self.header
    }

    /// Number of hash probes checked per key.
    #[inline]
    pub fn probes(&self) -> u8 {
        self.probes
    }

    /// Length of the filter bitset in bits.
    #[inline]
    pub fn bit_len(&self) -> u32 {
        self.bit_len
    }

    /// Raw validated block bytes, including header and trailing zero padding.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Returns `true` if `key` may be present in the covered index range.
    #[inline]
    pub fn may_contain(&self, filter_key: &[u8; 16], key: &[u8]) -> bool {
        self.may_contain_hash(key_hash(filter_key, key))
    }

    /// Returns `true` if a key with precomputed digest `hash` may be present.
    #[inline]
    pub fn may_contain_hash(&self, hash: u64) -> bool {
        let payload = &self.raw[BLOCK_HEADER_BYTES..self.header.used as usize];
        query_validated_payload(payload, self.probes, self.bit_len, hash)
    }
}

/// One entry in an [`IndexBlock`], pointing to a contiguous data block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexEntry<'a> {
    /// Shortest separator key (`prev_last < key <= data_first`; equal to
    /// `data_first` for the first entry of the index block).
    pub key: &'a [u8],
    /// Starting unit of the data block in the run file.
    pub unit: u32,
    /// Number of units occupied by the data block.
    pub units: u16,
}

/// Unsealed buffer holding entries for one index block until its final unit
/// position in the run file is assigned.
#[derive(Debug)]
pub struct IndexBlockBuilder {
    block_bytes: usize,
    unit_bytes: usize,
    buf: Vec<u8>,
    offsets: Vec<u16>,
    first_key: Vec<u8>,
    last_key: Vec<u8>,
    next_data_unit: Option<u32>,
}

impl IndexBlockBuilder {
    /// Creates an empty index block builder targeting `block_bytes` padded to
    /// `unit_bytes`.
    pub fn new(block_bytes: usize, unit_bytes: usize) -> Self {
        let mut buf = Vec::with_capacity(block_bytes.min(MAX_BLOCK_BYTES));
        buf.resize(BLOCK_HEADER_BYTES, 0);
        Self {
            block_bytes,
            unit_bytes,
            buf,
            offsets: Vec::new(),
            first_key: Vec::new(),
            last_key: Vec::new(),
            next_data_unit: None,
        }
    }

    /// Returns `true` when no data block entries have been added yet.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    /// Number of entries currently buffered.
    #[inline]
    pub fn entries(&self) -> u16 {
        self.offsets.len() as u16
    }

    /// First key of this index block, if any.
    #[inline]
    pub fn first_key(&self) -> Option<&[u8]> {
        if self.offsets.is_empty() {
            None
        } else {
            Some(&self.first_key)
        }
    }

    /// Current used byte length including header, entries, and offset table.
    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.buf.len() + self.offsets.len() * 2
    }

    /// Units this block will occupy once encoded (`0` when empty).
    #[inline]
    pub fn encoded_units(&self) -> usize {
        if self.offsets.is_empty() {
            return 0;
        }
        self.used_bytes().div_ceil(self.unit_bytes)
    }

    /// Returns whether an index entry with separator length `key_len` fits.
    pub fn would_fit(&self, key_len: usize) -> bool {
        if key_len > usize::from(u16::MAX) {
            return false;
        }
        let Some(entry_len) = INDEX_ENTRY_HEADER_BYTES.checked_add(key_len) else {
            return false;
        };
        if self.offsets.is_empty() {
            let Some(used) = BLOCK_HEADER_BYTES
                .checked_add(entry_len)
                .and_then(|n| n.checked_add(2))
            else {
                return false;
            };
            let Some(units) = units_for_bytes(used, self.unit_bytes) else {
                return false;
            };
            return u32::try_from(used).is_ok() && units <= MAX_SINGLE_BLOCK_UNITS;
        }
        if self.offsets.len() >= usize::from(u16::MAX) || self.buf.len() > usize::from(u16::MAX) {
            return false;
        }
        let Some(new_used) = self
            .used_bytes()
            .checked_add(entry_len)
            .and_then(|n| n.checked_add(2))
        else {
            return false;
        };
        new_used <= self.block_bytes
    }

    /// Units a fresh single-entry index block with `key_len` would occupy.
    pub(crate) fn single_entry_units(key_len: usize, unit_bytes: usize) -> Option<usize> {
        if key_len > usize::from(u16::MAX) {
            return None;
        }
        let used = BLOCK_HEADER_BYTES
            .checked_add(INDEX_ENTRY_HEADER_BYTES)?
            .checked_add(key_len)?
            .checked_add(2)?;
        u32::try_from(used).ok()?;
        let units = units_for_bytes(used, unit_bytes)?;
        (units <= MAX_SINGLE_BLOCK_UNITS).then_some(units)
    }

    /// Units this non-empty index block would occupy after adding `key_len`.
    pub(crate) fn units_with(&self, key_len: usize) -> Option<usize> {
        let used = self
            .used_bytes()
            .checked_add(INDEX_ENTRY_HEADER_BYTES)?
            .checked_add(key_len)?
            .checked_add(2)?;
        units_for_bytes(used, self.unit_bytes)
    }

    /// Appends one data block descriptor in contiguous, strictly ascending order.
    pub fn push(&mut self, key: &[u8], data_unit: u32, data_units: u16) -> Result<(), StoreError> {
        if key.len() > usize::from(u16::MAX) {
            return Err(StoreError::Invalid(format!(
                "index separator length {} exceeds limit of {}",
                key.len(),
                u16::MAX
            )));
        }
        if data_unit == 0 || data_units == 0 {
            return Err(StoreError::Invalid(
                "index entry unit and unit count must be nonzero".into(),
            ));
        }
        let data_end = data_unit
            .checked_add(u32::from(data_units))
            .ok_or_else(|| StoreError::Invalid("index entry unit range overflows u32".into()))?;
        if let Some(expected) = self.next_data_unit
            && data_unit != expected
        {
            return Err(StoreError::Invalid(
                "index entries must reference contiguous data blocks".into(),
            ));
        }
        if !self.offsets.is_empty() && key <= self.last_key.as_slice() {
            return Err(StoreError::Invalid(
                "index separator keys must be strictly ascending".into(),
            ));
        }
        if !self.would_fit(key.len()) {
            return Err(StoreError::Invalid(
                "entry does not fit in index block".into(),
            ));
        }
        let offset = u16::try_from(self.buf.len())
            .map_err(|_| StoreError::Invalid("index block offset exceeds u16".into()))?;
        self.offsets.push(offset);
        self.buf
            .extend_from_slice(&(key.len() as u16).to_le_bytes());
        self.buf.extend_from_slice(&data_unit.to_le_bytes());
        self.buf.extend_from_slice(&data_units.to_le_bytes());
        self.buf.extend_from_slice(key);
        if self.offsets.len() == 1 {
            self.first_key.clear();
            self.first_key.extend_from_slice(key);
        }
        self.last_key.clear();
        self.last_key.extend_from_slice(key);
        self.next_data_unit = Some(data_end);
        Ok(())
    }

    /// Seals this index block into `out` at `(run, unit)`, returning its unit
    /// count and clearing the builder.
    pub fn finish(&mut self, run: u64, unit: u32, out: &mut Vec<u8>) -> Result<u16, StoreError> {
        if self.offsets.is_empty() {
            return Err(StoreError::Invalid(
                "cannot finish empty index block".into(),
            ));
        }
        if run == 0 || unit == 0 {
            return Err(StoreError::Invalid(
                "block run and unit numbers must be nonzero".into(),
            ));
        }
        let entries = u16::try_from(self.offsets.len())
            .map_err(|_| StoreError::Invalid("index block entry count exceeds u16".into()))?;
        let used = self.used_bytes();
        let used_u32 = u32::try_from(used)
            .map_err(|_| StoreError::Invalid("index block used bytes exceed u32".into()))?;
        let units = used.div_ceil(self.unit_bytes);
        let units_u16 = u16::try_from(units)
            .map_err(|_| StoreError::Invalid("index block unit count exceeds u16".into()))?;
        let padded = units
            .checked_mul(self.unit_bytes)
            .ok_or_else(|| StoreError::Invalid("index block padded size overflows".into()))?;

        let start = out.len();
        out.reserve(padded);
        out.extend_from_slice(&self.buf);
        for &off in &self.offsets {
            out.extend_from_slice(&off.to_le_bytes());
        }
        debug_assert_eq!(out.len() - start, used);
        out.resize(start + padded, 0);

        let header = BlockHeader {
            kind: BlockKind::Index,
            flags: 0,
            entries,
            used: used_u32,
            run,
            unit,
            reserved: 0,
            crc: 0,
        };
        header.write_into(&mut out[start..start + padded]);

        self.buf.clear();
        self.buf.resize(BLOCK_HEADER_BYTES, 0);
        self.offsets.clear();
        self.first_key.clear();
        self.last_key.clear();
        self.next_data_unit = None;
        Ok(units_u16)
    }

    /// Takes the buffered entries out as a [`PendingIndexBlock`] so the builder
    /// can begin the next index block while keeping memory compact.
    pub(crate) fn take_pending(&mut self) -> Option<PendingIndexBlock> {
        if self.offsets.is_empty() {
            return None;
        }
        let mut body = std::mem::take(&mut self.buf);
        body.shrink_to_fit();
        let mut offsets = std::mem::take(&mut self.offsets);
        offsets.shrink_to_fit();
        let first_key = std::mem::take(&mut self.first_key);
        self.last_key.clear();
        self.next_data_unit = None;

        self.buf = Vec::with_capacity(self.block_bytes.min(MAX_BLOCK_BYTES));
        self.buf.resize(BLOCK_HEADER_BYTES, 0);

        let used = body.len() + offsets.len() * 2;
        let units = used.div_ceil(self.unit_bytes);
        Some(PendingIndexBlock {
            body,
            offsets,
            first_key,
            units,
            unit_bytes: self.unit_bytes,
        })
    }
}

/// Closed index block waiting for its final unit offset after all data and
/// filter blocks have been emitted.
#[derive(Debug)]
pub(crate) struct PendingIndexBlock {
    body: Vec<u8>,
    offsets: Vec<u16>,
    first_key: Vec<u8>,
    units: usize,
    unit_bytes: usize,
}

impl PendingIndexBlock {
    #[inline]
    pub(crate) fn first_key(&self) -> &[u8] {
        &self.first_key
    }

    #[inline]
    pub(crate) fn units(&self) -> usize {
        self.units
    }

    pub(crate) fn encode(self, run: u64, unit: u32, out: &mut Vec<u8>) -> Result<u16, StoreError> {
        let entries = u16::try_from(self.offsets.len())
            .map_err(|_| StoreError::Invalid("index block entry count exceeds u16".into()))?;
        let used = self.body.len() + self.offsets.len() * 2;
        let used_u32 = u32::try_from(used)
            .map_err(|_| StoreError::Invalid("index block used bytes exceed u32".into()))?;
        let units_u16 = u16::try_from(self.units)
            .map_err(|_| StoreError::Invalid("index block unit count exceeds u16".into()))?;
        let padded = self
            .units
            .checked_mul(self.unit_bytes)
            .ok_or_else(|| StoreError::Invalid("index block padded size overflows".into()))?;

        let start = out.len();
        out.reserve(padded);
        out.extend_from_slice(&self.body);
        for &off in &self.offsets {
            out.extend_from_slice(&off.to_le_bytes());
        }
        debug_assert_eq!(out.len() - start, used);
        out.resize(start + padded, 0);

        let header = BlockHeader {
            kind: BlockKind::Index,
            flags: 0,
            entries,
            used: used_u32,
            run,
            unit,
            reserved: 0,
            crc: 0,
        };
        header.write_into(&mut out[start..start + padded]);
        Ok(units_u16)
    }
}

/// A validated on-disk index block mapping separator keys to data blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexBlock {
    raw: Vec<u8>,
    header: BlockHeader,
    entries_end: usize,
    data_end: u32,
}

impl IndexBlock {
    /// Validates and wraps a raw unit-aligned index block buffer.
    pub fn decode(
        raw: Vec<u8>,
        expected_run: u64,
        expected_unit: u32,
        unit_bytes: usize,
    ) -> Result<Self, BlockError> {
        let header = BlockHeader::decode(
            &raw,
            BlockKind::Index,
            expected_run,
            expected_unit,
            unit_bytes,
        )?;
        if header.entries == 0 {
            return Err(BlockError::new("index block has no entries"));
        }
        let used = header.used as usize;
        let table_bytes = usize::from(header.entries) * 2;
        if used - BLOCK_HEADER_BYTES < table_bytes {
            return Err(BlockError::new("block offset table exceeds used length"));
        }
        let entries_end = used - table_bytes;
        let mut cursor = BLOCK_HEADER_BYTES;
        let mut prev_key: Option<&[u8]> = None;
        let mut prev_end: Option<u32> = None;
        for i in 0..usize::from(header.entries) {
            let off = usize::from(le_u16(&raw, entries_end + i * 2));
            if off != cursor {
                return Err(BlockError::new("block entry offset mismatch"));
            }
            if entries_end - cursor < INDEX_ENTRY_HEADER_BYTES {
                return Err(BlockError::new("truncated index entry header"));
            }
            let klen = usize::from(le_u16(&raw, cursor));
            let data_unit = le_u32(&raw, cursor + 2);
            let data_units = le_u16(&raw, cursor + 6);
            if data_unit == 0 {
                return Err(BlockError::new("index entry unit is zero"));
            }
            if data_units == 0 {
                return Err(BlockError::new("index entry unit count is zero"));
            }
            let end = data_unit
                .checked_add(u32::from(data_units))
                .ok_or_else(|| BlockError::new("index entry unit range overflows"))?;
            if let Some(expected) = prev_end
                && data_unit != expected
            {
                return Err(BlockError::new(
                    "index entry data blocks are not contiguous",
                ));
            }
            let key_start = cursor + INDEX_ENTRY_HEADER_BYTES;
            let key_end = key_start
                .checked_add(klen)
                .ok_or_else(|| BlockError::new("truncated index entry key"))?;
            if key_end > entries_end {
                return Err(BlockError::new("truncated index entry key"));
            }
            let key = &raw[key_start..key_end];
            if let Some(prev) = prev_key
                && key <= prev
            {
                return Err(BlockError::new(
                    "index block keys are not strictly ascending",
                ));
            }
            prev_key = Some(key);
            prev_end = Some(end);
            cursor = key_end;
        }
        if cursor != entries_end {
            return Err(BlockError::new("block entries do not fill payload"));
        }
        Ok(Self {
            raw,
            header,
            entries_end,
            data_end: prev_end.unwrap_or(0),
        })
    }

    /// Decoded block header.
    #[inline]
    pub fn header(&self) -> BlockHeader {
        self.header
    }

    /// Number of entries in this index block (always at least `1`).
    #[inline]
    pub fn len(&self) -> usize {
        usize::from(self.header.entries)
    }

    /// Always `false`, as empty index blocks are rejected on decode.
    #[inline]
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Exclusive ending unit of the last data block referenced here.
    #[inline]
    pub fn data_end_unit(&self) -> u32 {
        self.data_end
    }

    /// Raw validated block bytes, including header and trailing zero padding.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    #[inline]
    fn key_unchecked(&self, index: usize) -> &[u8] {
        let off = usize::from(le_u16(&self.raw, self.entries_end + index * 2));
        let klen = usize::from(le_u16(&self.raw, off));
        &self.raw[off + INDEX_ENTRY_HEADER_BYTES..off + INDEX_ENTRY_HEADER_BYTES + klen]
    }

    /// Returns the index entry at `index`.
    pub fn entry(&self, index: usize) -> Option<IndexEntry<'_>> {
        if index >= self.len() {
            return None;
        }
        let off = usize::from(le_u16(&self.raw, self.entries_end + index * 2));
        let klen = usize::from(le_u16(&self.raw, off));
        let unit = le_u32(&self.raw, off + 2);
        let units = le_u16(&self.raw, off + 6);
        let key = &self.raw[off + INDEX_ENTRY_HEADER_BYTES..off + INDEX_ENTRY_HEADER_BYTES + klen];
        Some(IndexEntry { key, unit, units })
    }

    /// Finds the index of the largest entry whose separator key is `<= key`.
    pub fn find_index(&self, key: &[u8]) -> Option<usize> {
        if key < self.key_unchecked(0) {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.len();
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key_unchecked(mid) <= key {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Some(lo)
    }

    /// Finds the entry for the data block that may contain `key`.
    #[inline]
    pub fn find(&self, key: &[u8]) -> Option<IndexEntry<'_>> {
        self.entry(self.find_index(key)?)
    }

    /// Iterates over all entries in ascending order.
    #[inline]
    pub fn iter(&self) -> IndexBlockIter<'_> {
        IndexBlockIter {
            block: self,
            index: 0,
        }
    }
}

/// Iterator over entries in an [`IndexBlock`].
pub struct IndexBlockIter<'a> {
    block: &'a IndexBlock,
    index: usize,
}

impl<'a> Iterator for IndexBlockIter<'a> {
    type Item = IndexEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.block.entry(self.index)?;
        self.index += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.block.len() - self.index;
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for IndexBlockIter<'_> {}

/// One entry in a [`TopIndexBlock`], pointing to an index block and its
/// optional filter block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopEntry<'a> {
    /// Exact first key of the index block's first data block.
    pub first_key: &'a [u8],
    /// Starting unit of the index block.
    pub index_unit: u32,
    /// Number of units occupied by the index block.
    pub index_units: u16,
    /// Starting unit of the filter block, or `0` when the run has no filters.
    pub filter_unit: u32,
    /// Number of units occupied by the filter block, or `0` when the run has no filters.
    pub filter_units: u16,
}

/// A validated top index block covering every index and filter block of a run,
/// plus the run's last key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopIndexBlock {
    raw: Vec<u8>,
    header: BlockHeader,
    last_key_end: usize,
    entries_end: usize,
    has_filters: bool,
    data_end: u32,
    index_end: u32,
}

impl TopIndexBlock {
    /// Computes the encoded byte length (before unit padding) for a top index
    /// block given the sum of entry payload bytes (`sum(14 + klen)`), entry
    /// count, and `last_key_len`.
    pub(crate) fn encoded_used_bytes(
        entries_payload_bytes: usize,
        entry_count: usize,
        last_key_len: usize,
    ) -> Option<usize> {
        let table_bytes = entry_count.checked_mul(4)?;
        BLOCK_HEADER_BYTES
            .checked_add(2)?
            .checked_add(last_key_len)?
            .checked_add(entries_payload_bytes)?
            .checked_add(table_bytes)
    }

    /// Encodes a top index block into `out`, returning its unit count.
    pub fn encode(
        entries: &[TopEntry<'_>],
        last_key: &[u8],
        run: u64,
        unit: u32,
        unit_bytes: usize,
        out: &mut Vec<u8>,
    ) -> Result<u16, StoreError> {
        if !is_valid_unit(unit_bytes) {
            return Err(StoreError::Invalid(format!(
                "invalid unit size {unit_bytes}"
            )));
        }
        if entries.is_empty() {
            return Err(StoreError::Invalid("top index block has no entries".into()));
        }
        if run == 0 || unit == 0 {
            return Err(StoreError::Invalid(
                "block run and unit numbers must be nonzero".into(),
            ));
        }
        let entry_count = u16::try_from(entries.len())
            .map_err(|_| StoreError::Invalid("top index entry count exceeds u16".into()))?;
        let last_klen = u16::try_from(last_key.len())
            .map_err(|_| StoreError::Invalid("last key length exceeds u16".into()))?;

        let mut payload_bytes = 0usize;
        for entry in entries {
            if entry.first_key.len() > usize::from(u16::MAX) {
                return Err(StoreError::Invalid(
                    "top index key length exceeds u16".into(),
                ));
            }
            payload_bytes = payload_bytes
                .checked_add(TOP_ENTRY_HEADER_BYTES + entry.first_key.len())
                .ok_or_else(|| StoreError::Invalid("top index payload overflows".into()))?;
        }
        let used = Self::encoded_used_bytes(payload_bytes, entries.len(), last_key.len())
            .ok_or_else(|| StoreError::Invalid("top index size overflows".into()))?;
        let used_u32 = u32::try_from(used)
            .map_err(|_| StoreError::Invalid("top index used bytes exceed u32".into()))?;
        let units = used.div_ceil(unit_bytes);
        let units_u16 = u16::try_from(units)
            .map_err(|_| StoreError::Invalid("top index unit count exceeds u16".into()))?;
        let padded = units
            .checked_mul(unit_bytes)
            .ok_or_else(|| StoreError::Invalid("top index padded size overflows".into()))?;

        let start = out.len();
        out.reserve(padded);
        out.resize(start + BLOCK_HEADER_BYTES, 0);
        out.extend_from_slice(&last_klen.to_le_bytes());
        out.extend_from_slice(last_key);

        let mut offsets = Vec::with_capacity(entries.len());
        for entry in entries {
            let off = (out.len() - start) as u32;
            offsets.push(off);
            out.extend_from_slice(&(entry.first_key.len() as u16).to_le_bytes());
            out.extend_from_slice(&entry.index_unit.to_le_bytes());
            out.extend_from_slice(&entry.index_units.to_le_bytes());
            out.extend_from_slice(&entry.filter_unit.to_le_bytes());
            out.extend_from_slice(&entry.filter_units.to_le_bytes());
            out.extend_from_slice(entry.first_key);
        }
        for off in offsets {
            out.extend_from_slice(&off.to_le_bytes());
        }
        debug_assert_eq!(out.len() - start, used);
        out.resize(start + padded, 0);

        let header = BlockHeader {
            kind: BlockKind::Top,
            flags: 0,
            entries: entry_count,
            used: used_u32,
            run,
            unit,
            reserved: 0,
            crc: 0,
        };
        header.write_into(&mut out[start..start + padded]);
        Ok(units_u16)
    }

    /// Validates and wraps a raw unit-aligned top index block buffer.
    pub fn decode(
        raw: Vec<u8>,
        expected_run: u64,
        expected_unit: u32,
        unit_bytes: usize,
    ) -> Result<Self, BlockError> {
        let header = BlockHeader::decode(
            &raw,
            BlockKind::Top,
            expected_run,
            expected_unit,
            unit_bytes,
        )?;
        if header.entries == 0 {
            return Err(BlockError::new("top index block has no entries"));
        }
        let used = header.used as usize;
        let table_bytes = usize::from(header.entries) * 4;
        if used - BLOCK_HEADER_BYTES < table_bytes + 2 {
            return Err(BlockError::new("block offset table exceeds used length"));
        }
        let entries_end = used - table_bytes;
        let last_klen = usize::from(le_u16(&raw, BLOCK_HEADER_BYTES));
        let last_key_start = BLOCK_HEADER_BYTES + 2;
        let last_key_end = last_key_start
            .checked_add(last_klen)
            .ok_or_else(|| BlockError::new("truncated top index last key"))?;
        if last_key_end > entries_end {
            return Err(BlockError::new("truncated top index last key"));
        }
        let last_key = &raw[last_key_start..last_key_end];

        let mut cursor = last_key_end;
        let mut prev_key: Option<&[u8]> = None;
        let mut first_index_unit = 0u32;
        let mut prev_index_end: Option<u32> = None;
        let mut has_filters: Option<bool> = None;
        let mut first_filter_unit = 0u32;
        let mut prev_filter_end: Option<u32> = None;

        for i in 0..usize::from(header.entries) {
            let off = usize::try_from(le_u32(&raw, entries_end + i * 4))
                .map_err(|_| BlockError::new("block entry offset mismatch"))?;
            if off != cursor {
                return Err(BlockError::new("block entry offset mismatch"));
            }
            if entries_end - cursor < TOP_ENTRY_HEADER_BYTES {
                return Err(BlockError::new("truncated top index entry header"));
            }
            let klen = usize::from(le_u16(&raw, cursor));
            let index_unit = le_u32(&raw, cursor + 2);
            let index_units = le_u16(&raw, cursor + 6);
            let filter_unit = le_u32(&raw, cursor + 8);
            let filter_units = le_u16(&raw, cursor + 12);

            if index_unit < 2 {
                return Err(BlockError::new("top index entry index unit out of range"));
            }
            if index_units == 0 {
                return Err(BlockError::new("top index entry index unit count is zero"));
            }
            let idx_end = index_unit
                .checked_add(u32::from(index_units))
                .ok_or_else(|| BlockError::new("top index entry unit range overflows"))?;
            if let Some(expected) = prev_index_end {
                if index_unit != expected {
                    return Err(BlockError::new(
                        "top index entry index blocks are not contiguous",
                    ));
                }
            } else {
                first_index_unit = index_unit;
            }
            prev_index_end = Some(idx_end);

            let entry_has_filter = match (filter_unit, filter_units) {
                (0, 0) => false,
                (u, n) if u >= 2 && n >= 1 => true,
                _ => {
                    return Err(BlockError::new(
                        "top index entry filter range is inconsistent",
                    ));
                }
            };
            match has_filters {
                None => has_filters = Some(entry_has_filter),
                Some(prev) if prev != entry_has_filter => {
                    return Err(BlockError::new(
                        "top index entries mix filtered and unfiltered blocks",
                    ));
                }
                _ => {}
            }
            if entry_has_filter {
                let flt_end = filter_unit
                    .checked_add(u32::from(filter_units))
                    .ok_or_else(|| BlockError::new("top index entry filter range overflows"))?;
                if let Some(expected) = prev_filter_end {
                    if filter_unit != expected {
                        return Err(BlockError::new(
                            "top index entry filter blocks are not contiguous",
                        ));
                    }
                } else {
                    first_filter_unit = filter_unit;
                }
                prev_filter_end = Some(flt_end);
            }

            let key_start = cursor + TOP_ENTRY_HEADER_BYTES;
            let key_end = key_start
                .checked_add(klen)
                .ok_or_else(|| BlockError::new("truncated top index entry key"))?;
            if key_end > entries_end {
                return Err(BlockError::new("truncated top index entry key"));
            }
            let key = &raw[key_start..key_end];
            if let Some(prev) = prev_key
                && key <= prev
            {
                return Err(BlockError::new("top index keys are not strictly ascending"));
            }
            prev_key = Some(key);
            cursor = key_end;
        }
        if cursor != entries_end {
            return Err(BlockError::new("block entries do not fill payload"));
        }
        if let Some(last_entry_key) = prev_key
            && last_entry_key > last_key
        {
            return Err(BlockError::new("top index entry key exceeds run last key"));
        }
        let has_filters = has_filters.unwrap_or(false);
        let data_end = if has_filters {
            if prev_filter_end != Some(first_index_unit) {
                return Err(BlockError::new(
                    "filter blocks do not end where index blocks begin",
                ));
            }
            first_filter_unit
        } else {
            first_index_unit
        };
        Ok(Self {
            raw,
            header,
            last_key_end,
            entries_end,
            has_filters,
            data_end,
            index_end: prev_index_end.unwrap_or(0),
        })
    }

    /// Verifies that this top index agrees with the run header unit, returning
    /// the exclusive ending unit of the data block region.
    pub fn validate_against_header(
        &self,
        top_unit: u32,
        top_units: u16,
        total_units: u32,
        total_entries: u64,
        first_key_len: u16,
        last_key_len: u16,
    ) -> Result<u32, BlockError> {
        if top_unit.checked_add(u32::from(top_units)) != Some(total_units) {
            return Err(BlockError::new("run top index does not end at end of file"));
        }
        if self.index_end != top_unit {
            return Err(BlockError::new(
                "index blocks do not end where top index begins",
            ));
        }
        if self.first_key().len() != usize::from(first_key_len) {
            return Err(BlockError::new(
                "run first key length does not match top index",
            ));
        }
        if self.last_key().len() != usize::from(last_key_len) {
            return Err(BlockError::new(
                "run last key length does not match top index",
            ));
        }
        let same_bounds = self.first_key() == self.last_key();
        if (total_entries == 1) != same_bounds {
            return Err(BlockError::new("run key bounds disagree with entry count"));
        }
        Ok(self.data_end)
    }

    /// Decoded block header.
    #[inline]
    pub fn header(&self) -> BlockHeader {
        self.header
    }

    /// Number of index blocks covered (always at least `1`).
    #[inline]
    pub fn len(&self) -> usize {
        usize::from(self.header.entries)
    }

    /// Always `false`, as empty top index blocks are rejected on decode.
    #[inline]
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Whether every index block in this run has an associated filter block.
    #[inline]
    pub fn has_filters(&self) -> bool {
        self.has_filters
    }

    /// Exclusive ending unit of the data block region.
    #[inline]
    pub fn data_end_unit(&self) -> u32 {
        self.data_end
    }

    /// First (smallest) key in the run.
    #[inline]
    pub fn first_key(&self) -> &[u8] {
        self.key_unchecked(0)
    }

    /// Last (largest) key in the run.
    #[inline]
    pub fn last_key(&self) -> &[u8] {
        &self.raw[BLOCK_HEADER_BYTES + 2..self.last_key_end]
    }

    /// Raw validated block bytes, including header and trailing zero padding.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    #[inline]
    fn key_unchecked(&self, index: usize) -> &[u8] {
        let off = le_u32(&self.raw, self.entries_end + index * 4) as usize;
        let klen = usize::from(le_u16(&self.raw, off));
        &self.raw[off + TOP_ENTRY_HEADER_BYTES..off + TOP_ENTRY_HEADER_BYTES + klen]
    }

    /// Returns the top index entry at `index`.
    pub fn entry(&self, index: usize) -> Option<TopEntry<'_>> {
        if index >= self.len() {
            return None;
        }
        let off = le_u32(&self.raw, self.entries_end + index * 4) as usize;
        let klen = usize::from(le_u16(&self.raw, off));
        let index_unit = le_u32(&self.raw, off + 2);
        let index_units = le_u16(&self.raw, off + 6);
        let filter_unit = le_u32(&self.raw, off + 8);
        let filter_units = le_u16(&self.raw, off + 12);
        let first_key =
            &self.raw[off + TOP_ENTRY_HEADER_BYTES..off + TOP_ENTRY_HEADER_BYTES + klen];
        Some(TopEntry {
            first_key,
            index_unit,
            index_units,
            filter_unit,
            filter_units,
        })
    }

    /// Finds the index of the entry whose index block may contain `key`.
    ///
    /// Returns `None` when `key` falls outside `[first_key(), last_key()]`.
    pub fn find_index(&self, key: &[u8]) -> Option<usize> {
        if key < self.first_key() || key > self.last_key() {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.len();
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key_unchecked(mid) <= key {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Some(lo)
    }

    /// Finds the entry for the index block that may contain `key`.
    #[inline]
    pub fn find(&self, key: &[u8]) -> Option<TopEntry<'_>> {
        self.entry(self.find_index(key)?)
    }

    /// Iterates over all top index entries in ascending order.
    #[inline]
    pub fn iter(&self) -> TopIndexIter<'_> {
        TopIndexIter {
            block: self,
            index: 0,
        }
    }
}

/// Iterator over entries in a [`TopIndexBlock`].
pub struct TopIndexIter<'a> {
    block: &'a TopIndexBlock,
    index: usize,
}

impl<'a> Iterator for TopIndexIter<'a> {
    type Item = TopEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.block.entry(self.index)?;
        self.index += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.block.len() - self.index;
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for TopIndexIter<'_> {}
