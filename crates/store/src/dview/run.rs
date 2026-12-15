//! Sorted run files: writer, reader, header unit, and empty-file naming rules.
//!
//! Each run is an immutable sorted file named `<number>.run` (20 zero-padded
//! ASCII decimal digits, from `1` upward). A run is created empty under the
//! temporary name `<number>.run.tmp` (never pre-filled with zeros), written
//! once unit by unit from unit `1` onward (data blocks, filter blocks, index
//! blocks, then the top index block), synced, sealed with its header unit at
//! unit `0`, synced again, renamed to `<number>.run`, and finalized by syncing
//! the directory. Run numbers are never reused: [`next_run_number`] advances
//! past every `.run` and `.run.tmp` file present in the directory.

use std::fmt;
use std::io;
use std::mem;
use std::ops::Bound;
use std::sync::Arc;

use zr_base::crc32c;
use zr_core::{Lsn, StoreError};
use zr_io::{Dir, File, MIN_WRITE_UNIT, check_write_unit};

use super::block::{
    BLOCK_HEADER_BYTES, BlockError, DataBlock, DataBlockBuilder, FilterBlock, IndexBlock,
    IndexBlockBuilder, MAX_BLOCK_BYTES, MAX_SINGLE_BLOCK_UNITS, PendingIndexBlock,
    TOP_ENTRY_HEADER_BYTES, TopEntry, TopIndexBlock, UNSUPPORTED_RUN_VERSION_REASON, is_valid_unit,
    le_u16, shortest_separator, units_for_bytes,
};
use super::filter::{
    BloomFilter, DEFAULT_FILTER_BITS, MAX_FILTER_BITS, encoded_payload_len, key_hash,
};
use crate::segments::Shape;
use crate::util::{le_u32, le_u64, parse_number, read_full, remove_if_present, zeroed};

/// Four-byte magic at the start of every run header unit (`ZRVN`).
pub const RUN_MAGIC: [u8; 4] = *b"ZRVN";

/// Current on-disk run file format version.
pub const RUN_VERSION: u32 = 1;

/// Number of header bytes covered by the header CRC-32C (`0..62`).
pub const RUN_HEADER_SEALED_BYTES: usize = 62;

/// Total encoded length of the run header fields including CRC-32C (`0..66`).
pub const RUN_HEADER_BYTES: usize = RUN_HEADER_SEALED_BYTES + 4;

/// Default target size for data and index blocks (16 KiB).
pub const DEFAULT_BLOCK_BYTES: usize = 16 << 10;

/// Default target size ceiling for a single run file (64 MiB).
pub const DEFAULT_RUN_BYTES: u64 = 64 << 20;

/// Default write batching buffer size for [`RunWriter`] (1 MiB).
pub const DEFAULT_WRITE_BUFFER_BYTES: usize = 1 << 20;

/// File name suffix for a finalized run file.
pub const RUN_SUFFIX: &str = ".run";

/// File name suffix for an in-progress temporary run file.
pub const RUN_TMP_SUFFIX: &str = ".run.tmp";

/// Formats the final file name of run `run` (20 zero-padded digits + `.run`).
pub fn run_file_name(run: u64) -> String {
    format!("{run:020}{RUN_SUFFIX}")
}

/// Formats the temporary file name used while writing run `run`.
pub fn run_tmp_name(run: u64) -> String {
    format!("{run:020}{RUN_TMP_SUFFIX}")
}

/// Parses a finalized `<number>.run` file name into its nonzero run number.
pub fn parse_run_name(name: &str) -> Option<u64> {
    parse_number(name.strip_suffix(RUN_SUFFIX)?).filter(|&n| n > 0)
}

/// Parses a temporary `<number>.run.tmp` file name into its nonzero run number.
pub fn parse_run_tmp_name(name: &str) -> Option<u64> {
    parse_number(name.strip_suffix(RUN_TMP_SUFFIX)?).filter(|&n| n > 0)
}

/// Returns the valid run unit size for `dir` (`max(4096, dir.write_unit())`).
pub fn unit_for_dir(dir: &dyn Dir) -> Result<usize, StoreError> {
    let raw = Shape::unit_for(dir.write_unit()) as usize;
    check_write_unit(raw).map_err(|e| StoreError::Invalid(e.to_string()))
}

/// Returns the lowest valid run number (`>= 1`) at least `floor` and strictly
/// greater than every `.run` and `.run.tmp` file present in `dir`.
///
/// Guarantees that a run number left behind as an orphan after a crash is
/// never reused.
pub fn next_run_number(dir: &dyn Dir, floor: u64) -> Result<u64, StoreError> {
    let mut next = floor.max(1);
    for name in dir.list()? {
        let found = parse_run_name(&name).or_else(|| parse_run_tmp_name(&name));
        if let Some(num) = found {
            let after = num
                .checked_add(1)
                .ok_or_else(|| StoreError::Full("run numbers are exhausted".into()))?;
            if after > next {
                next = after;
            }
        }
    }
    Ok(next)
}

/// Settings governing how a run file is laid out and written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunConfig {
    /// On-disk allocation and alignment unit in bytes (power of two in `4096..=65536`).
    pub unit_bytes: usize,
    /// Target size of data and index blocks in bytes (nonzero multiple of `unit_bytes`,
    /// at most `65536`).
    pub block_bytes: usize,
    /// Target size ceiling of a run file in bytes (at least `block_bytes`).
    ///
    /// A single entry larger than `run_bytes` (or a minimum one-block run when
    /// `run_bytes` is smaller than its overhead units) is still written alone.
    pub run_bytes: u64,
    /// Bloom filter bits per key (`0` disables per-run filters; at most `64`).
    pub filter_bits: u32,
    /// 16-byte SipHash-2-4 key used for per-run Bloom filters.
    pub filter_key: [u8; 16],
    /// Maximum buffered bytes accumulated before flushing to the open file.
    pub write_buffer_bytes: usize,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            unit_bytes: MIN_WRITE_UNIT,
            block_bytes: DEFAULT_BLOCK_BYTES,
            run_bytes: DEFAULT_RUN_BYTES,
            filter_bits: DEFAULT_FILTER_BITS,
            filter_key: [0u8; 16],
            write_buffer_bytes: DEFAULT_WRITE_BUFFER_BYTES,
        }
    }
}

impl RunConfig {
    /// Validates every field of this configuration before any file is opened.
    pub fn validate(&self) -> Result<(), StoreError> {
        if !is_valid_unit(self.unit_bytes) {
            return Err(StoreError::Invalid(format!(
                "unit_bytes {} must be a power of two between {} and {}",
                self.unit_bytes, MIN_WRITE_UNIT, MAX_BLOCK_BYTES
            )));
        }
        if self.block_bytes == 0
            || self.block_bytes > MAX_BLOCK_BYTES
            || !self.block_bytes.is_multiple_of(self.unit_bytes)
        {
            return Err(StoreError::Invalid(format!(
                "block_bytes {} must be a nonzero multiple of unit_bytes {} up to {}",
                self.block_bytes, self.unit_bytes, MAX_BLOCK_BYTES
            )));
        }
        if self.run_bytes < self.block_bytes as u64 {
            return Err(StoreError::Invalid(format!(
                "run_bytes {} must be at least block_bytes {}",
                self.run_bytes, self.block_bytes
            )));
        }
        if self.filter_bits > MAX_FILTER_BITS {
            return Err(StoreError::Invalid(format!(
                "filter_bits {} exceeds maximum of {MAX_FILTER_BITS}",
                self.filter_bits
            )));
        }
        if self.write_buffer_bytes < self.unit_bytes {
            return Err(StoreError::Invalid(format!(
                "write_buffer_bytes {} must be at least unit_bytes {}",
                self.write_buffer_bytes, self.unit_bytes
            )));
        }
        Ok(())
    }
}

/// Decoded header stored in unit `0` of every run file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunHeader {
    /// Unique nonzero number identifying this run.
    pub run: u64,
    /// Total number of entries stored in this run (puts plus delete marks).
    pub entries: u64,
    /// Number of delete marks stored in this run (`<= entries`).
    pub deletes: u64,
    /// Total length of the run file in units (including unit `0`).
    pub units: u32,
    /// Starting unit of the top index block.
    pub top_unit: u32,
    /// Length of the top index block in units.
    pub top_units: u16,
    /// Earliest log position represented in this run.
    pub first_lsn: Lsn,
    /// Latest log position represented in this run (`>= first_lsn`).
    pub last_lsn: Lsn,
    /// Byte length of the run's smallest key (stored in the top index block).
    pub first_key_len: u16,
    /// Byte length of the run's largest key (stored in the top index block).
    pub last_key_len: u16,
    /// CRC-32C checksum over header bytes `0..62`.
    pub crc: u32,
}

impl RunHeader {
    /// Encodes this header into a zero-padded unit of `unit_bytes`, updating
    /// and returning the computed CRC-32C.
    pub fn encode(&self, unit_bytes: usize) -> Result<(Vec<u8>, u32), StoreError> {
        if !is_valid_unit(unit_bytes) {
            return Err(StoreError::Invalid(format!(
                "invalid unit size {unit_bytes}"
            )));
        }
        let mut out = vec![0u8; unit_bytes];
        out[0..4].copy_from_slice(&RUN_MAGIC);
        out[4..8].copy_from_slice(&RUN_VERSION.to_le_bytes());
        out[8..16].copy_from_slice(&self.run.to_le_bytes());
        out[16..24].copy_from_slice(&self.entries.to_le_bytes());
        out[24..32].copy_from_slice(&self.deletes.to_le_bytes());
        out[32..36].copy_from_slice(&self.units.to_le_bytes());
        out[36..40].copy_from_slice(&self.top_unit.to_le_bytes());
        out[40..42].copy_from_slice(&self.top_units.to_le_bytes());
        out[42..50].copy_from_slice(&self.first_lsn.0.to_le_bytes());
        out[50..58].copy_from_slice(&self.last_lsn.0.to_le_bytes());
        out[58..60].copy_from_slice(&self.first_key_len.to_le_bytes());
        out[60..62].copy_from_slice(&self.last_key_len.to_le_bytes());
        let crc = crc32c(&out[..RUN_HEADER_SEALED_BYTES]);
        out[62..66].copy_from_slice(&crc.to_le_bytes());
        Ok((out, crc))
    }

    /// Validates and decodes unit `0` of a run file.
    pub fn decode(
        raw: &[u8],
        expected_run: Option<u64>,
        unit_bytes: usize,
    ) -> Result<Self, BlockError> {
        if !is_valid_unit(unit_bytes) {
            return Err(BlockError::new("invalid unit size"));
        }
        if raw.len() != unit_bytes {
            return Err(BlockError::new("run header length does not match unit"));
        }
        if raw[0..4] != RUN_MAGIC {
            return Err(BlockError::new("bad run header magic"));
        }
        let stored_crc = le_u32(raw, RUN_HEADER_SEALED_BYTES);
        let computed_crc = crc32c(&raw[..RUN_HEADER_SEALED_BYTES]);
        if stored_crc != computed_crc {
            return Err(BlockError::crc(
                "run header checksum mismatch",
                stored_crc,
                computed_crc,
            ));
        }
        let version = le_u32(raw, 4);
        if version != RUN_VERSION {
            return Err(BlockError::run_version(RUN_VERSION, version));
        }
        let run = le_u64(raw, 8);
        if run == 0 {
            return Err(BlockError::new("run number is zero"));
        }
        if let Some(expected) = expected_run
            && run != expected
        {
            return Err(BlockError::new("run header belongs to another run"));
        }
        let entries = le_u64(raw, 16);
        if entries == 0 {
            return Err(BlockError::new("run has no entries"));
        }
        let deletes = le_u64(raw, 24);
        if deletes > entries {
            return Err(BlockError::new("run delete count exceeds entry count"));
        }
        let units = le_u32(raw, 32);
        if units < 4 {
            return Err(BlockError::new("run unit count is too small"));
        }
        let top_unit = le_u32(raw, 36);
        let top_units = le_u16(raw, 40);
        if top_unit < 3 || top_unit >= units {
            return Err(BlockError::new("run top index unit out of range"));
        }
        if top_units == 0 {
            return Err(BlockError::new("run top index length is zero"));
        }
        if top_unit.checked_add(u32::from(top_units)) != Some(units) {
            return Err(BlockError::new("run top index does not end at end of file"));
        }
        let first_lsn = Lsn(le_u64(raw, 42));
        let last_lsn = Lsn(le_u64(raw, 50));
        if first_lsn > last_lsn {
            return Err(BlockError::new("run position span is inverted"));
        }
        let first_key_len = le_u16(raw, 58);
        let last_key_len = le_u16(raw, 60);
        if raw[RUN_HEADER_BYTES..].iter().any(|&b| b != 0) {
            return Err(BlockError::new("nonzero padding in run header unit"));
        }
        Ok(Self {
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
            crc: stored_crc,
        })
    }
}

/// Summary describing a finalized run file (suitable for recording in a manifest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunMeta {
    /// Decoded header unit of the run, including its header CRC-32C.
    pub header: RunHeader,
    /// Smallest key stored in the run.
    pub first_key: Vec<u8>,
    /// Largest key stored in the run.
    pub last_key: Vec<u8>,
}

/// Structured corruption detail for a run file, carrying the location fields
/// needed to record a durable damage mark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunDamage {
    /// Run number where damage was found.
    pub file: u64,
    /// Unit index inside the run file where damage was found (`0` for the header).
    pub unit: u64,
    /// Earliest position in the run, or `Lsn(0)` if unknown.
    pub first: Lsn,
    /// Latest position in the run, or `Lsn(0)` if unknown.
    pub last: Lsn,
    /// Expected checksum when a checksum failed; equal to `found` otherwise.
    pub expected: u32,
    /// Found checksum when a checksum failed; equal to `expected` otherwise.
    pub found: u32,
    /// Stable human-readable reason for the refusal.
    pub reason: &'static str,
}

impl RunDamage {
    pub(crate) fn unsupported_version(&self) -> Option<(u32, u32)> {
        (self.reason == UNSUPPORTED_RUN_VERSION_REASON && self.expected != self.found)
            .then_some((self.expected, self.found))
    }
}

impl fmt::Display for RunDamage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((expected, found)) = self.unsupported_version() {
            write!(
                f,
                "run {} at unit {}: run has format version {found}; this code reads version {expected}",
                self.file, self.unit
            )
        } else if self.expected != self.found {
            write!(
                f,
                "run {} at unit {}: {} (expected {:08x}, found {:08x})",
                self.file, self.unit, self.reason, self.expected, self.found
            )
        } else {
            write!(
                f,
                "run {} at unit {}: {}",
                self.file, self.unit, self.reason
            )
        }
    }
}

/// Error returned while opening, reading, scanning, or verifying a run file.
#[derive(Debug)]
pub enum RunError {
    /// Underlying storage I/O error (not corruption).
    Io(io::Error),
    /// Invalid caller argument or configuration.
    Invalid(String),
    /// On-disk run data failed a checksum, placement, or structural invariant.
    Corrupt(RunDamage),
}

/// Error produced by [`RunWriter::finish_checked`], distinguishing pre-sync
/// write or allocation failures from `file.sync`, `dir.rename`, or `dir.sync`
/// failures that must stop the backend regardless of [`io::ErrorKind`].
#[derive(Debug)]
pub(crate) struct FinishError {
    pub(crate) error: StoreError,
    pub(crate) sync_or_rename: bool,
}

impl FinishError {
    fn write(error: StoreError) -> Self {
        Self {
            error,
            sync_or_rename: false,
        }
    }

    fn sync_or_rename(error: io::Error) -> Self {
        Self {
            error: StoreError::Io(error),
            sync_or_rename: true,
        }
    }
}

impl RunError {
    fn corrupt(file: u64, unit: u32, first: Lsn, last: Lsn, err: BlockError) -> Self {
        Self::Corrupt(RunDamage {
            file,
            unit: u64::from(unit),
            first,
            last,
            expected: err.expected_crc,
            found: err.found_crc,
            reason: err.reason,
        })
    }

    pub(crate) fn corrupt_reason(
        file: u64,
        unit: u32,
        first: Lsn,
        last: Lsn,
        reason: &'static str,
    ) -> Self {
        Self::corrupt(file, unit, first, last, BlockError::new(reason))
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "run I/O error: {e}"),
            Self::Invalid(msg) => write!(f, "invalid run operation: {msg}"),
            Self::Corrupt(d) => write!(f, "corrupt {d}"),
        }
    }
}

impl std::error::Error for RunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for RunError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<RunError> for StoreError {
    fn from(e: RunError) -> StoreError {
        match e {
            RunError::Io(io) => StoreError::Io(io),
            RunError::Invalid(msg) => StoreError::Invalid(msg),
            RunError::Corrupt(d) => StoreError::Corrupt(d.to_string()),
        }
    }
}

/// Progress returned by [`RunWriter::step_finish`].
pub(crate) enum FinishStep {
    /// Wrote `0` or more unit-aligned bytes and paused to stay within budget.
    Paused(u64),
    /// Synced body and header, renamed to `<run>.run`, and synced the directory.
    Done { meta: RunMeta, written: u64 },
}

enum FinishState {
    Open,
    WritingBody {
        header: RunHeader,
        header_bytes: Vec<u8>,
    },
    WritingHeader {
        header: RunHeader,
        header_bytes: Vec<u8>,
    },
    Finished,
}

/// Streaming single-pass writer for one sorted run file.
///
/// The file is created empty under `<run>.run.tmp` and written sequentially
/// from unit `1` onward. Calling [`RunWriter::finish`] flushes all remaining
/// blocks, syncs the file, writes unit `0`, syncs again, renames to
/// `<run>.run`, and syncs the directory.
pub struct RunWriter {
    dir: Arc<dyn Dir>,
    file: Option<Box<dyn File>>,
    run: u64,
    tmp_name: String,
    final_name: String,
    first_lsn: Lsn,
    last_lsn: Lsn,
    config: RunConfig,
    /// Next unit to assign to an emitted block (starts at `1`; unit `0` is the header).
    next_unit: u32,
    /// Starting unit corresponding to `write_buf[write_buf_pos]`.
    write_buf_unit: u32,
    write_buf: Vec<u8>,
    write_buf_pos: usize,
    bytes_written: u64,
    entries: u64,
    deletes: u64,
    first_key: Vec<u8>,
    last_key: Vec<u8>,
    prev_block_last_key: Vec<u8>,
    data_builder: DataBlockBuilder,
    index_builder: IndexBlockBuilder,
    filter_hashes: Vec<u64>,
    sealed_filters: Vec<BloomFilter>,
    sealed_filter_units: usize,
    sealed_indices: Vec<PendingIndexBlock>,
    sealed_index_units: usize,
    /// Exact sum of `TOP_ENTRY_HEADER_BYTES + first_key.len()` across `sealed_indices`.
    sealed_top_payload_bytes: usize,
    finish_state: FinishState,
    /// Poisoned after a failed write or seal so no write is retried and no partial run is finished.
    failed: bool,
}

impl RunWriter {
    /// Creates a new empty temporary run file for `run` in `dir`.
    pub fn create(
        dir: Arc<dyn Dir>,
        run: u64,
        first_lsn: Lsn,
        last_lsn: Lsn,
        config: RunConfig,
    ) -> Result<Self, StoreError> {
        config.validate()?;
        if run == 0 {
            return Err(StoreError::Invalid("run number must be nonzero".into()));
        }
        if first_lsn > last_lsn {
            return Err(StoreError::Invalid(
                "run first_lsn must not exceed last_lsn".into(),
            ));
        }
        let dir_unit = unit_for_dir(&*dir)?;
        if config.unit_bytes < dir_unit {
            return Err(StoreError::Invalid(format!(
                "unit_bytes {} is smaller than directory write unit {dir_unit}",
                config.unit_bytes
            )));
        }
        let tmp_name = run_tmp_name(run);
        let final_name = run_file_name(run);
        let file = dir.create(&tmp_name)?;
        Ok(Self {
            dir,
            file: Some(file),
            run,
            tmp_name,
            final_name,
            first_lsn,
            last_lsn,
            config,
            next_unit: 1,
            write_buf_unit: 1,
            write_buf: Vec::with_capacity(
                config.write_buffer_bytes.min(DEFAULT_WRITE_BUFFER_BYTES),
            ),
            write_buf_pos: 0,
            bytes_written: 0,
            entries: 0,
            deletes: 0,
            first_key: Vec::new(),
            last_key: Vec::new(),
            prev_block_last_key: Vec::new(),
            data_builder: DataBlockBuilder::new(config.block_bytes, config.unit_bytes),
            index_builder: IndexBlockBuilder::new(config.block_bytes, config.unit_bytes),
            filter_hashes: Vec::new(),
            sealed_filters: Vec::new(),
            sealed_filter_units: 0,
            sealed_indices: Vec::new(),
            sealed_index_units: 0,
            sealed_top_payload_bytes: 0,
            finish_state: FinishState::Open,
            failed: false,
        })
    }

    /// Run number assigned to this writer.
    #[inline]
    pub fn run(&self) -> u64 {
        self.run
    }

    /// Number of entries appended so far.
    #[inline]
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// Total bytes already written to the underlying file handle.
    #[inline]
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Encoded unit-aligned bytes currently queued in `write_buf` awaiting disk write.
    #[inline]
    pub(crate) fn pending_write_bytes(&self) -> u64 {
        (self.write_buf.len().saturating_sub(self.write_buf_pos)) as u64
    }

    /// Returns whether another entry of `(key_len, value_len)` fits within
    /// `config.run_bytes`, accounting for its data, filter, index, and top
    /// index units.
    ///
    /// Always returns `true` for the very first entry of a run (so long as the
    /// entry itself fits in a single block), and also returns `true` when the
    /// entry adds zero units to an already minimal one-block run.
    pub fn has_room_for(&self, key_len: usize, value_len: Option<usize>) -> bool {
        if self.entries == 0 {
            return DataBlockBuilder::single_entry_units(
                key_len,
                value_len,
                self.config.unit_bytes,
            )
            .is_some();
        }
        let Some(current_units) = self.estimated_total_units() else {
            return false;
        };
        let Some(new_units) = self.estimated_total_units_with(key_len, value_len) else {
            return false;
        };
        if u32::try_from(new_units).is_err() {
            return false;
        }
        if new_units <= current_units {
            return true;
        }
        let Some(new_bytes) = (new_units as u64).checked_mul(self.config.unit_bytes as u64) else {
            return false;
        };
        new_bytes <= self.config.run_bytes
    }

    /// Appends one sorted entry (`None` for a delete mark).
    ///
    /// Keys must be strictly ascending across the entire run.
    pub fn push(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<(), StoreError> {
        self.push_inner(key, value, true)
    }

    /// Appends one sorted entry without automatically issuing `write_at` when
    /// `write_buf` reaches `write_buffer_bytes`, so callers can flush under an
    /// explicit byte budget via [`Self::flush_chunked`].
    pub(crate) fn push_deferred(
        &mut self,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        self.push_inner(key, value, false)
    }

    fn push_inner(
        &mut self,
        key: &[u8],
        value: Option<&[u8]>,
        auto_flush: bool,
    ) -> Result<(), StoreError> {
        if self.failed {
            return Err(StoreError::Invalid(
                "run writer failed on an earlier write and cannot continue".into(),
            ));
        }
        if !matches!(self.finish_state, FinishState::Open) {
            return Err(StoreError::Invalid(
                "cannot push entries after run writer started finishing".into(),
            ));
        }
        let value_len = value.map(<[u8]>::len);
        if DataBlockBuilder::single_entry_units(key.len(), value_len, self.config.unit_bytes)
            .is_none()
        {
            return Err(StoreError::Invalid(
                "run entry exceeds maximum data block size".into(),
            ));
        }
        if self.entries > 0 && key <= self.last_key.as_slice() {
            return Err(StoreError::Invalid(
                "run keys must be in strictly ascending order".into(),
            ));
        }
        if !self.data_builder.is_empty() && !self.data_builder.would_fit(key.len(), value_len) {
            self.seal_data_block(auto_flush)?;
        }
        self.data_builder.push(key, value)?;
        if self.config.filter_bits > 0 {
            self.filter_hashes
                .push(key_hash(&self.config.filter_key, key));
        }
        if self.entries == 0 {
            self.first_key.clear();
            self.first_key.extend_from_slice(key);
        }
        self.last_key.clear();
        self.last_key.extend_from_slice(key);
        self.entries += 1;
        if value.is_none() {
            self.deletes += 1;
        }
        Ok(())
    }

    fn cleanup_tmp(&mut self) {
        drop(self.file.take());
        let _ = remove_if_present(&*self.dir, &self.tmp_name);
    }

    /// Abandons this in-progress run and removes its temporary file.
    pub fn abort(self) -> io::Result<()> {
        let RunWriter {
            dir,
            file,
            tmp_name,
            ..
        } = self;
        drop(file);
        remove_if_present(&*dir, &tmp_name)
    }

    /// Finishes writing the run, syncs the body, writes and syncs unit `0`,
    /// renames the file from `<run>.run.tmp` to `<run>.run`, and syncs `dir`.
    ///
    /// If writing or syncing the temporary file fails before rename, removes
    /// the temporary file on a best-effort basis before returning the error.
    pub fn finish(self) -> Result<RunMeta, StoreError> {
        self.finish_checked().map_err(|e| e.error)
    }

    /// Like [`Self::finish`], while tagging `file.sync`, `dir.rename`, and
    /// `dir.sync` failures so callers stop the backend even when the error kind
    /// reports out of space.
    pub(crate) fn finish_checked(mut self) -> Result<RunMeta, FinishError> {
        self.start_finish()?;
        match self.step_finish(u64::MAX, true)? {
            FinishStep::Done { meta, .. } => Ok(meta),
            FinishStep::Paused(_) => Err(FinishError::write(StoreError::Invalid(
                "uncapped run finish paused unexpectedly".into(),
            ))),
        }
    }

    /// Seals all remaining data, filter, index, and top-index blocks into
    /// `write_buf` and prepares unit `0` without issuing disk I/O yet.
    pub(crate) fn start_finish(&mut self) -> Result<(), FinishError> {
        if self.failed {
            self.cleanup_tmp();
            return Err(FinishError::write(StoreError::Invalid(
                "cannot finish a run writer that failed on an earlier write".into(),
            )));
        }
        if !matches!(self.finish_state, FinishState::Open) {
            return Err(FinishError::write(StoreError::Invalid(
                "run writer is already finishing".into(),
            )));
        }
        if self.entries == 0 {
            self.failed = true;
            self.cleanup_tmp();
            return Err(FinishError::write(StoreError::Invalid(
                "cannot finish an empty run".into(),
            )));
        }
        match self.encode_trailer_and_header() {
            Ok((header, header_bytes)) => {
                self.finish_state = FinishState::WritingBody {
                    header,
                    header_bytes,
                };
                Ok(())
            }
            Err(err) => {
                self.failed = true;
                self.cleanup_tmp();
                Err(err)
            }
        }
    }

    /// Advances a finishing writer started by [`Self::start_finish`], writing
    /// at most `remaining` unit-aligned bytes (or one unit when
    /// `allow_oversized` is true and nothing has been written in this call).
    pub(crate) fn step_finish(
        &mut self,
        remaining: u64,
        allow_oversized: bool,
    ) -> Result<FinishStep, FinishError> {
        if self.failed {
            return Err(FinishError::write(StoreError::Invalid(
                "cannot finish a run writer that failed on an earlier write".into(),
            )));
        }
        let unit = self.config.unit_bytes as u64;
        let mut written = 0u64;
        let mut rem = remaining;
        let mut allow = allow_oversized;

        match mem::replace(&mut self.finish_state, FinishState::Finished) {
            FinishState::WritingBody {
                header,
                header_bytes,
            } => {
                if self.pending_write_bytes() > 0 {
                    if rem < unit {
                        if !allow {
                            self.finish_state = FinishState::WritingBody {
                                header,
                                header_bytes,
                            };
                            return Ok(FinishStep::Paused(0));
                        }
                        let n = match self.flush_chunked(unit) {
                            Ok(n) => n,
                            Err(e) => {
                                self.cleanup_tmp();
                                return Err(FinishError::write(e));
                            }
                        };
                        written = written.saturating_add(n);
                        rem = rem.saturating_sub(n);
                        allow = false;
                        if self.pending_write_bytes() > 0 {
                            self.finish_state = FinishState::WritingBody {
                                header,
                                header_bytes,
                            };
                            return Ok(FinishStep::Paused(written));
                        }
                    } else {
                        let n = match self.flush_chunked(rem) {
                            Ok(n) => n,
                            Err(e) => {
                                self.cleanup_tmp();
                                return Err(FinishError::write(e));
                            }
                        };
                        written = written.saturating_add(n);
                        rem = rem.saturating_sub(n);
                        if n > 0 {
                            allow = false;
                        }
                        if self.pending_write_bytes() > 0 {
                            self.finish_state = FinishState::WritingBody {
                                header,
                                header_bytes,
                            };
                            return Ok(FinishStep::Paused(written));
                        }
                    }
                }

                // Units 1..next_unit are written; sync body before writing unit 0.
                let sync_res = match self.file.as_mut() {
                    Some(file) => file.sync(),
                    None => {
                        self.failed = true;
                        return Err(FinishError::write(StoreError::Invalid(
                            "run writer file already closed".into(),
                        )));
                    }
                };
                if let Err(e) = sync_res {
                    self.failed = true;
                    self.cleanup_tmp();
                    return Err(FinishError::sync_or_rename(e));
                }

                if rem < unit && !allow {
                    self.finish_state = FinishState::WritingHeader {
                        header,
                        header_bytes,
                    };
                    return Ok(FinishStep::Paused(written));
                }
                self.finish_header_and_rename(header, &header_bytes, written)
            }
            FinishState::WritingHeader {
                header,
                header_bytes,
            } => {
                if rem < unit && !allow {
                    self.finish_state = FinishState::WritingHeader {
                        header,
                        header_bytes,
                    };
                    return Ok(FinishStep::Paused(0));
                }
                self.finish_header_and_rename(header, &header_bytes, 0)
            }
            FinishState::Open | FinishState::Finished => Err(FinishError::write(
                StoreError::Invalid("run writer is not in finishing state".into()),
            )),
        }
    }

    fn finish_header_and_rename(
        &mut self,
        header: RunHeader,
        header_bytes: &[u8],
        body_written: u64,
    ) -> Result<FinishStep, FinishError> {
        let write_res = match self.file.as_mut() {
            Some(file) => file.write_at(0, header_bytes),
            None => {
                self.failed = true;
                return Err(FinishError::write(StoreError::Invalid(
                    "run writer file already closed".into(),
                )));
            }
        };
        if let Err(e) = write_res {
            self.failed = true;
            self.cleanup_tmp();
            return Err(FinishError::write(StoreError::Io(e)));
        }
        let hdr_len = header_bytes.len() as u64;
        self.bytes_written += hdr_len;
        let total_written = body_written.saturating_add(hdr_len);

        let sync_res = match self.file.as_mut() {
            Some(file) => file.sync(),
            None => {
                self.failed = true;
                return Err(FinishError::write(StoreError::Invalid(
                    "run writer file already closed".into(),
                )));
            }
        };
        if let Err(e) = sync_res {
            self.failed = true;
            self.cleanup_tmp();
            return Err(FinishError::sync_or_rename(e));
        }

        drop(self.file.take());
        if let Err(e) = self.dir.rename(&self.tmp_name, &self.final_name) {
            self.failed = true;
            return Err(FinishError::sync_or_rename(e));
        }
        if let Err(e) = self.dir.sync() {
            self.failed = true;
            return Err(FinishError::sync_or_rename(e));
        }
        Ok(FinishStep::Done {
            meta: RunMeta {
                header,
                first_key: mem::take(&mut self.first_key),
                last_key: mem::take(&mut self.last_key),
            },
            written: total_written,
        })
    }

    fn encode_trailer_and_header(&mut self) -> Result<(RunHeader, Vec<u8>), FinishError> {
        if !self.data_builder.is_empty() {
            self.seal_data_block(false).map_err(FinishError::write)?;
        }
        if !self.index_builder.is_empty() {
            self.seal_index_block().map_err(FinishError::write)?;
        }

        let index_count = self.sealed_indices.len();
        let filters = mem::take(&mut self.sealed_filters);
        let mut filter_spans = Vec::with_capacity(index_count);
        if self.config.filter_bits > 0 {
            debug_assert_eq!(filters.len(), index_count);
            for filter in &filters {
                let unit = self.next_unit;
                let units = FilterBlock::encode(
                    filter,
                    self.run,
                    unit,
                    self.config.unit_bytes,
                    &mut self.write_buf,
                )
                .map_err(FinishError::write)?;
                self.advance_unit(units).map_err(FinishError::write)?;
                filter_spans.push((unit, units));
            }
        } else {
            filter_spans.resize(index_count, (0u32, 0u16));
        }
        drop(filters);

        let indices = mem::take(&mut self.sealed_indices);
        let mut top_keys = Vec::with_capacity(index_count);
        let mut index_spans = Vec::with_capacity(index_count);
        for pending in indices {
            let first_key = pending.first_key().to_vec();
            let unit = self.next_unit;
            let units = pending
                .encode(self.run, unit, &mut self.write_buf)
                .map_err(FinishError::write)?;
            self.advance_unit(units).map_err(FinishError::write)?;
            top_keys.push(first_key);
            index_spans.push((unit, units));
        }

        let top_entries: Vec<TopEntry<'_>> = (0..index_count)
            .map(|i| TopEntry {
                first_key: &top_keys[i],
                index_unit: index_spans[i].0,
                index_units: index_spans[i].1,
                filter_unit: filter_spans[i].0,
                filter_units: filter_spans[i].1,
            })
            .collect();
        let top_unit = self.next_unit;
        let top_units = TopIndexBlock::encode(
            &top_entries,
            &self.last_key,
            self.run,
            top_unit,
            self.config.unit_bytes,
            &mut self.write_buf,
        )
        .map_err(FinishError::write)?;
        self.advance_unit(top_units).map_err(FinishError::write)?;

        let first_key_len = u16::try_from(self.first_key.len()).map_err(|_| {
            FinishError::write(StoreError::Invalid("first key length exceeds u16".into()))
        })?;
        let last_key_len = u16::try_from(self.last_key.len()).map_err(|_| {
            FinishError::write(StoreError::Invalid("last key length exceeds u16".into()))
        })?;
        let mut header = RunHeader {
            run: self.run,
            entries: self.entries,
            deletes: self.deletes,
            units: self.next_unit,
            top_unit,
            top_units,
            first_lsn: self.first_lsn,
            last_lsn: self.last_lsn,
            first_key_len,
            last_key_len,
            crc: 0,
        };
        let (header_bytes, crc) = header
            .encode(self.config.unit_bytes)
            .map_err(FinishError::write)?;
        header.crc = crc;
        Ok((header, header_bytes))
    }

    fn seal_data_block(&mut self, auto_flush: bool) -> Result<(), StoreError> {
        let res = self.seal_data_block_inner(auto_flush);
        if res.is_err() {
            self.failed = true;
        }
        res
    }

    fn seal_data_block_inner(&mut self, auto_flush: bool) -> Result<(), StoreError> {
        let data_entries = usize::from(self.data_builder.entries());
        let data_first = self
            .data_builder
            .first_key()
            .ok_or_else(|| StoreError::Invalid("no data block to seal".into()))?
            .to_vec();
        let data_last = self
            .data_builder
            .last_key()
            .ok_or_else(|| StoreError::Invalid("no data block to seal".into()))?
            .to_vec();
        let data_unit = self.next_unit;
        let data_units = self
            .data_builder
            .finish(self.run, data_unit, &mut self.write_buf)?;
        self.advance_unit(data_units)?;

        let separator: &[u8] = if self.index_builder.is_empty() {
            &data_first
        } else {
            shortest_separator(&self.prev_block_last_key, &data_first)
        };
        if !self.index_builder.is_empty() && !self.index_builder.would_fit(separator.len()) {
            // The hashes collected while building this newly sealed data block belong to
            // the new index block rather than the one being closed.
            let next_hashes = if self.config.filter_bits > 0 {
                let split = self.filter_hashes.len() - data_entries;
                self.filter_hashes.split_off(split)
            } else {
                Vec::new()
            };
            self.seal_index_block()?;
            self.filter_hashes = next_hashes;
            self.index_builder
                .push(&data_first, data_unit, data_units)?;
        } else {
            self.index_builder.push(separator, data_unit, data_units)?;
        }
        self.prev_block_last_key = data_last;
        if auto_flush {
            self.maybe_flush_write_buf()?;
        }
        Ok(())
    }

    fn seal_index_block(&mut self) -> Result<(), StoreError> {
        if self.config.filter_bits > 0 {
            let filter = BloomFilter::from_hashes(&self.filter_hashes, self.config.filter_bits)
                .ok_or_else(|| StoreError::Invalid("failed to build filter block".into()))?;
            let units =
                (BLOCK_HEADER_BYTES + filter.encoded_len()).div_ceil(self.config.unit_bytes);
            self.sealed_filter_units += units;
            self.sealed_filters.push(filter);
            self.filter_hashes.clear();
        }
        if let Some(pending) = self.index_builder.take_pending() {
            self.sealed_index_units += pending.units();
            self.sealed_top_payload_bytes += TOP_ENTRY_HEADER_BYTES + pending.first_key().len();
            self.sealed_indices.push(pending);
        }
        Ok(())
    }

    fn advance_unit(&mut self, units: u16) -> Result<(), StoreError> {
        self.next_unit = self
            .next_unit
            .checked_add(u32::from(units))
            .ok_or_else(|| StoreError::Full("run file unit count exceeds u32".into()))?;
        Ok(())
    }

    fn maybe_flush_write_buf(&mut self) -> Result<(), StoreError> {
        if self.pending_write_bytes() >= self.config.write_buffer_bytes as u64 {
            let _ = self.flush_chunked(u64::MAX)?;
        }
        Ok(())
    }

    /// Writes up to `max_bytes` (rounded down to whole units) from `write_buf`
    /// in chunks of at most `write_buffer_bytes` (aligned down to whole units,
    /// minimum one unit). Returns exact bytes written to the file.
    pub(crate) fn flush_chunked(&mut self, max_bytes: u64) -> Result<u64, StoreError> {
        if self.failed {
            return Err(StoreError::Invalid(
                "run writer failed on an earlier write and cannot continue".into(),
            ));
        }
        let unit = self.config.unit_bytes;
        let chunk_cap = (self.config.write_buffer_bytes / unit).max(1) * unit;
        let mut total = 0u64;

        while self.write_buf_pos < self.write_buf.len() {
            let avail = self.write_buf.len() - self.write_buf_pos;
            let rem = max_bytes.saturating_sub(total);
            let units_allowed = (rem / unit as u64).min((avail / unit) as u64);
            if units_allowed == 0 {
                break;
            }
            let take = (units_allowed as usize).saturating_mul(unit).min(chunk_cap);
            let offset = u64::from(self.write_buf_unit) * unit as u64;
            let end = self.write_buf_pos + take;
            let Some(file) = self.file.as_mut() else {
                self.failed = true;
                return Err(StoreError::Invalid("run writer file already closed".into()));
            };
            if let Err(err) = file.write_at(offset, &self.write_buf[self.write_buf_pos..end]) {
                self.failed = true;
                return Err(err.into());
            }
            self.bytes_written += take as u64;
            self.write_buf_unit += (take / unit) as u32;
            self.write_buf_pos = end;
            total = total.saturating_add(take as u64);
        }

        let keep_cap = self.config.write_buffer_bytes;
        let rem = self.write_buf.len().saturating_sub(self.write_buf_pos);
        if rem == 0 {
            self.write_buf_pos = 0;
            if self.write_buf.capacity() > keep_cap.saturating_mul(2) {
                self.write_buf = Vec::with_capacity(keep_cap);
            } else {
                self.write_buf.clear();
            }
        } else if self.write_buf_pos >= keep_cap && self.write_buf_pos >= rem {
            self.write_buf.copy_within(self.write_buf_pos.., 0);
            self.write_buf.truncate(rem);
            self.write_buf_pos = 0;
            if self.write_buf.capacity() > keep_cap.saturating_mul(2) && rem <= keep_cap {
                let mut shrunk = Vec::with_capacity(keep_cap);
                shrunk.extend_from_slice(&self.write_buf);
                self.write_buf = shrunk;
            }
        }
        Ok(total)
    }

    fn filter_units_for(&self, key_count: usize) -> Option<usize> {
        if self.config.filter_bits == 0 || key_count == 0 {
            return Some(0);
        }
        let payload = encoded_payload_len(key_count, self.config.filter_bits)?;
        let used = BLOCK_HEADER_BYTES.checked_add(payload)?;
        let _ = u32::try_from(used).ok()?;
        let units = units_for_bytes(used, self.config.unit_bytes)?;
        (units <= MAX_SINGLE_BLOCK_UNITS).then_some(units)
    }

    fn estimated_total_units(&self) -> Option<usize> {
        let mut data_units = (self.next_unit - 1) as usize;
        let mut index_units = self.sealed_index_units;
        let mut filter_units = self.sealed_filter_units;
        let mut top_count = self.sealed_indices.len();
        let mut top_payload = self.sealed_top_payload_bytes;

        let open_hashes = self.filter_hashes.len();
        if !self.data_builder.is_empty() {
            data_units = data_units.checked_add(self.data_builder.encoded_units())?;
            let data_first = self.data_builder.first_key()?;
            if self.index_builder.is_empty() {
                index_units = index_units.checked_add(IndexBlockBuilder::single_entry_units(
                    data_first.len(),
                    self.config.unit_bytes,
                )?)?;
                filter_units = filter_units.checked_add(self.filter_units_for(open_hashes)?)?;
                top_count += 1;
                top_payload = top_payload.checked_add(TOP_ENTRY_HEADER_BYTES + data_first.len())?;
            } else {
                let sep_len = shortest_separator(&self.prev_block_last_key, data_first).len();
                if self.index_builder.would_fit(sep_len) {
                    index_units =
                        index_units.checked_add(self.index_builder.units_with(sep_len)?)?;
                    filter_units = filter_units.checked_add(self.filter_units_for(open_hashes)?)?;
                    top_count += 1;
                    top_payload = top_payload.checked_add(
                        TOP_ENTRY_HEADER_BYTES + self.index_builder.first_key()?.len(),
                    )?;
                } else {
                    let cur_entries = usize::from(self.data_builder.entries());
                    let prev_hashes = open_hashes.saturating_sub(cur_entries);
                    index_units = index_units
                        .checked_add(self.index_builder.encoded_units())?
                        .checked_add(IndexBlockBuilder::single_entry_units(
                            data_first.len(),
                            self.config.unit_bytes,
                        )?)?;
                    filter_units = filter_units
                        .checked_add(self.filter_units_for(prev_hashes)?)?
                        .checked_add(self.filter_units_for(cur_entries)?)?;
                    top_count += 2;
                    top_payload = top_payload
                        .checked_add(
                            TOP_ENTRY_HEADER_BYTES + self.index_builder.first_key()?.len(),
                        )?
                        .checked_add(TOP_ENTRY_HEADER_BYTES + data_first.len())?;
                }
            }
        } else if !self.index_builder.is_empty() {
            index_units = index_units.checked_add(self.index_builder.encoded_units())?;
            filter_units = filter_units.checked_add(self.filter_units_for(open_hashes)?)?;
            top_count += 1;
            top_payload = top_payload
                .checked_add(TOP_ENTRY_HEADER_BYTES + self.index_builder.first_key()?.len())?;
        }

        let top_used =
            TopIndexBlock::encoded_used_bytes(top_payload, top_count, self.last_key.len())?;
        let top_units = units_for_bytes(top_used, self.config.unit_bytes)?;
        1usize
            .checked_add(data_units)?
            .checked_add(filter_units)?
            .checked_add(index_units)?
            .checked_add(top_units)
    }

    fn estimated_total_units_with(
        &self,
        key_len: usize,
        value_len: Option<usize>,
    ) -> Option<usize> {
        let mut data_units = (self.next_unit - 1) as usize;
        let mut index_units = self.sealed_index_units;
        let mut filter_units = self.sealed_filter_units;
        let mut top_count = self.sealed_indices.len();
        let mut top_payload = self.sealed_top_payload_bytes;
        let open_hashes = if self.config.filter_bits > 0 {
            self.filter_hashes.len()
        } else {
            0
        };

        if self.data_builder.would_fit(key_len, value_len) {
            data_units =
                data_units.checked_add(self.data_builder.units_with(key_len, value_len)?)?;
            let data_first_len = self.data_builder.first_key().map_or(key_len, <[u8]>::len);
            let total_hashes = open_hashes + usize::from(self.config.filter_bits > 0);
            if self.index_builder.is_empty() {
                index_units = index_units.checked_add(IndexBlockBuilder::single_entry_units(
                    data_first_len,
                    self.config.unit_bytes,
                )?)?;
                filter_units = filter_units.checked_add(self.filter_units_for(total_hashes)?)?;
                top_count += 1;
                top_payload = top_payload.checked_add(TOP_ENTRY_HEADER_BYTES + data_first_len)?;
            } else {
                let sep_len = self.data_builder.first_key().map_or(key_len, |fk| {
                    shortest_separator(&self.prev_block_last_key, fk).len()
                });
                if self.index_builder.would_fit(sep_len) {
                    index_units =
                        index_units.checked_add(self.index_builder.units_with(sep_len)?)?;
                    filter_units =
                        filter_units.checked_add(self.filter_units_for(total_hashes)?)?;
                    top_count += 1;
                    top_payload = top_payload.checked_add(
                        TOP_ENTRY_HEADER_BYTES + self.index_builder.first_key()?.len(),
                    )?;
                } else {
                    let cur_entries = usize::from(self.data_builder.entries()) + 1;
                    let prev_hashes = total_hashes.saturating_sub(cur_entries);
                    index_units = index_units
                        .checked_add(self.index_builder.encoded_units())?
                        .checked_add(IndexBlockBuilder::single_entry_units(
                            data_first_len,
                            self.config.unit_bytes,
                        )?)?;
                    filter_units = filter_units
                        .checked_add(self.filter_units_for(prev_hashes)?)?
                        .checked_add(self.filter_units_for(cur_entries)?)?;
                    top_count += 2;
                    top_payload = top_payload
                        .checked_add(
                            TOP_ENTRY_HEADER_BYTES + self.index_builder.first_key()?.len(),
                        )?
                        .checked_add(TOP_ENTRY_HEADER_BYTES + data_first_len)?;
                }
            }
        } else {
            // Current data block seals first, then the new entry starts a fresh data block.
            let new_data_units =
                DataBlockBuilder::single_entry_units(key_len, value_len, self.config.unit_bytes)?;
            data_units = data_units
                .checked_add(self.data_builder.encoded_units())?
                .checked_add(new_data_units)?;
            let data_first = self.data_builder.first_key()?;
            let active_index_entries_used;
            let active_index_first_len;
            let active_hashes;
            if self.index_builder.is_empty() {
                active_index_entries_used = BLOCK_HEADER_BYTES
                    + super::block::INDEX_ENTRY_HEADER_BYTES
                    + data_first.len()
                    + 2;
                active_index_first_len = data_first.len();
                active_hashes = open_hashes;
            } else {
                let sep_len = shortest_separator(&self.prev_block_last_key, data_first).len();
                if self.index_builder.would_fit(sep_len) {
                    active_index_entries_used = self.index_builder.used_bytes()
                        + super::block::INDEX_ENTRY_HEADER_BYTES
                        + sep_len
                        + 2;
                    active_index_first_len = self.index_builder.first_key()?.len();
                    active_hashes = open_hashes;
                } else {
                    let cur_entries = usize::from(self.data_builder.entries());
                    let prev_hashes = open_hashes.saturating_sub(cur_entries);
                    index_units = index_units.checked_add(self.index_builder.encoded_units())?;
                    filter_units = filter_units.checked_add(self.filter_units_for(prev_hashes)?)?;
                    top_count += 1;
                    top_payload = top_payload.checked_add(
                        TOP_ENTRY_HEADER_BYTES + self.index_builder.first_key()?.len(),
                    )?;
                    active_index_entries_used = BLOCK_HEADER_BYTES
                        + super::block::INDEX_ENTRY_HEADER_BYTES
                        + data_first.len()
                        + 2;
                    active_index_first_len = data_first.len();
                    active_hashes = cur_entries;
                }
            }
            // Conservatively upper-bound the new separator by `key_len`.
            let extra_idx = super::block::INDEX_ENTRY_HEADER_BYTES + key_len + 2;
            let next_used = active_index_entries_used.checked_add(extra_idx)?;
            let one_hash = usize::from(self.config.filter_bits > 0);
            if next_used <= self.config.block_bytes {
                index_units =
                    index_units.checked_add(units_for_bytes(next_used, self.config.unit_bytes)?)?;
                filter_units =
                    filter_units.checked_add(self.filter_units_for(active_hashes + one_hash)?)?;
                top_count += 1;
                top_payload =
                    top_payload.checked_add(TOP_ENTRY_HEADER_BYTES + active_index_first_len)?;
            } else {
                index_units = index_units
                    .checked_add(units_for_bytes(
                        active_index_entries_used,
                        self.config.unit_bytes,
                    )?)?
                    .checked_add(IndexBlockBuilder::single_entry_units(
                        key_len,
                        self.config.unit_bytes,
                    )?)?;
                filter_units = filter_units
                    .checked_add(self.filter_units_for(active_hashes)?)?
                    .checked_add(self.filter_units_for(one_hash)?)?;
                top_count += 2;
                top_payload = top_payload
                    .checked_add(TOP_ENTRY_HEADER_BYTES + active_index_first_len)?
                    .checked_add(TOP_ENTRY_HEADER_BYTES + key_len)?;
            }
        }

        if top_count > usize::from(u16::MAX) {
            return None;
        }
        let top_used = TopIndexBlock::encoded_used_bytes(top_payload, top_count, key_len)?;
        let top_units = units_for_bytes(top_used, self.config.unit_bytes)?;
        if top_units > usize::from(u16::MAX) {
            return None;
        }
        1usize
            .checked_add(data_units)?
            .checked_add(filter_units)?
            .checked_add(index_units)?
            .checked_add(top_units)
    }
}

/// Reader for a finalized sorted run file.
///
/// Opening reads only unit `0` (the run header) and the top index block; data,
/// index, and filter blocks are read and verified on demand.
pub struct RunReader {
    file: Box<dyn File>,
    run: u64,
    unit_bytes: usize,
    header: RunHeader,
    top: TopIndexBlock,
    data_end_unit: u32,
}

impl RunReader {
    /// Opens `<run>.run` in `dir`, validating its header unit, file length, and
    /// top index block.
    pub fn open(dir: &dyn Dir, run: u64, unit_bytes: usize) -> Result<Self, RunError> {
        if run == 0 {
            return Err(RunError::Invalid("run number must be nonzero".into()));
        }
        let file = dir.open(&run_file_name(run))?;
        Self::from_file(file, run, unit_bytes, None)
    }

    /// Opens a run file and verifies that its header unit, header CRC-32C, and
    /// bounding keys match `expected` (from a manifest entry).
    pub fn open_expected(
        dir: &dyn Dir,
        expected: &RunMeta,
        unit_bytes: usize,
    ) -> Result<Self, RunError> {
        let run = expected.header.run;
        if run == 0 {
            return Err(RunError::Invalid("run number must be nonzero".into()));
        }
        let file = dir.open(&run_file_name(run))?;
        Self::from_file(file, run, unit_bytes, Some(expected))
    }

    /// Opens an already-open file handle as run `run`.
    pub fn from_file(
        file: Box<dyn File>,
        run: u64,
        unit_bytes: usize,
        expected: Option<&RunMeta>,
    ) -> Result<Self, RunError> {
        if !is_valid_unit(unit_bytes) {
            return Err(RunError::Invalid(format!("invalid unit size {unit_bytes}")));
        }
        if run == 0 {
            return Err(RunError::Invalid("run number must be nonzero".into()));
        }
        let (exp_first, exp_last) = expected
            .map(|m| (m.header.first_lsn, m.header.last_lsn))
            .unwrap_or((Lsn(0), Lsn(0)));

        let file_len = file.len()?;
        if file_len < unit_bytes as u64 {
            return Err(RunError::corrupt_reason(
                run,
                0,
                exp_first,
                exp_last,
                "run file shorter than header unit",
            ));
        }
        let mut hdr_raw = alloc_buf(unit_bytes)?;
        if !read_full(&*file, 0, &mut hdr_raw)? {
            return Err(RunError::corrupt_reason(
                run,
                0,
                exp_first,
                exp_last,
                "run file shorter than header unit",
            ));
        }
        let header = RunHeader::decode(&hdr_raw, Some(run), unit_bytes)
            .map_err(|e| RunError::corrupt(run, 0, exp_first, exp_last, e))?;

        let expected_len = u64::from(header.units)
            .checked_mul(unit_bytes as u64)
            .ok_or_else(|| {
                RunError::corrupt_reason(
                    run,
                    0,
                    header.first_lsn,
                    header.last_lsn,
                    "run file length does not match header",
                )
            })?;
        if file_len != expected_len {
            return Err(RunError::corrupt_reason(
                run,
                0,
                header.first_lsn,
                header.last_lsn,
                "run file length does not match header",
            ));
        }

        if let Some(meta) = expected {
            if header.crc != meta.header.crc {
                return Err(RunError::corrupt(
                    run,
                    0,
                    meta.header.first_lsn,
                    meta.header.last_lsn,
                    BlockError::crc(
                        "run header checksum does not match manifest",
                        meta.header.crc,
                        header.crc,
                    ),
                ));
            }
            if header != meta.header {
                return Err(RunError::corrupt_reason(
                    run,
                    0,
                    meta.header.first_lsn,
                    meta.header.last_lsn,
                    "run header does not match manifest",
                ));
            }
        }

        let top_ctx = BlockReadCtx {
            run,
            unit_bytes,
            limit_unit: header.units,
            first: header.first_lsn,
            last: header.last_lsn,
        };
        let top_raw = read_units(&*file, top_ctx, header.top_unit, header.top_units)?;
        let top =
            TopIndexBlock::decode(top_raw, run, header.top_unit, unit_bytes).map_err(|e| {
                RunError::corrupt(run, header.top_unit, header.first_lsn, header.last_lsn, e)
            })?;
        let data_end_unit = top
            .validate_against_header(
                header.top_unit,
                header.top_units,
                header.units,
                header.entries,
                header.first_key_len,
                header.last_key_len,
            )
            .map_err(|e| {
                RunError::corrupt(run, header.top_unit, header.first_lsn, header.last_lsn, e)
            })?;

        if let Some(meta) = expected {
            if top.first_key() != meta.first_key.as_slice() {
                return Err(RunError::corrupt_reason(
                    run,
                    header.top_unit,
                    header.first_lsn,
                    header.last_lsn,
                    "run first key does not match manifest",
                ));
            }
            if top.last_key() != meta.last_key.as_slice() {
                return Err(RunError::corrupt_reason(
                    run,
                    header.top_unit,
                    header.first_lsn,
                    header.last_lsn,
                    "run last key does not match manifest",
                ));
            }
        }

        Ok(Self {
            file,
            run,
            unit_bytes,
            header,
            top,
            data_end_unit,
        })
    }

    /// Validated header unit of this run.
    #[inline]
    pub fn header(&self) -> &RunHeader {
        &self.header
    }

    /// Validated top index block of this run.
    #[inline]
    pub fn top_index(&self) -> &TopIndexBlock {
        &self.top
    }

    /// Unit size in bytes.
    #[inline]
    pub fn unit_bytes(&self) -> usize {
        self.unit_bytes
    }

    /// Exclusive ending unit of the data block region.
    #[inline]
    pub fn data_end_unit(&self) -> u32 {
        self.data_end_unit
    }

    /// Smallest key in this run.
    #[inline]
    pub fn first_key(&self) -> &[u8] {
        self.top.first_key()
    }

    /// Largest key in this run.
    #[inline]
    pub fn last_key(&self) -> &[u8] {
        self.top.last_key()
    }

    /// Builds the [`RunMeta`] describing this opened run.
    pub fn meta(&self) -> RunMeta {
        RunMeta {
            header: self.header,
            first_key: self.top.first_key().to_vec(),
            last_key: self.top.last_key().to_vec(),
        }
    }

    /// Reads and validates a filter block at `(unit, units)`.
    pub fn read_filter_block(&self, unit: u32, units: u16) -> Result<FilterBlock, RunError> {
        let raw = read_run_units(
            &*self.file,
            &self.header,
            self.unit_bytes,
            self.header.units,
            unit,
            units,
        )?;
        decode_filter_block(raw, &self.header, unit, self.unit_bytes)
    }

    /// Reads and validates an index block at `(unit, units)`.
    pub fn read_index_block(&self, unit: u32, units: u16) -> Result<IndexBlock, RunError> {
        let raw = read_run_units(
            &*self.file,
            &self.header,
            self.unit_bytes,
            self.header.units,
            unit,
            units,
        )?;
        decode_index_block(raw, &self.header, self.data_end_unit, unit, self.unit_bytes)
    }

    /// Reads and validates a data block at `(unit, units)`.
    pub fn read_data_block(&self, unit: u32, units: u16) -> Result<DataBlock, RunError> {
        let raw = read_run_units(
            &*self.file,
            &self.header,
            self.unit_bytes,
            self.data_end_unit,
            unit,
            units,
        )?;
        decode_data_block(raw, &self.header, unit, self.unit_bytes)
    }

    /// Looks up `key` in this run using its filter (when present), index, and
    /// data block.
    ///
    /// Returns `Ok(None)` when `key` is absent, `Ok(Some(Some(value)))` for a
    /// put, and `Ok(Some(None))` for a delete mark.
    pub fn get(
        &self,
        key: &[u8],
        filter_key: &[u8; 16],
    ) -> Result<Option<Option<Vec<u8>>>, RunError> {
        let Some(top_idx) = self.top.find_index(key) else {
            return Ok(None);
        };
        let top_entry = self.top.entry(top_idx).ok_or_else(|| {
            RunError::corrupt_reason(
                self.run,
                self.header.top_unit,
                self.header.first_lsn,
                self.header.last_lsn,
                "top index entry out of range",
            )
        })?;
        if top_entry.filter_units > 0 {
            let filter = self.read_filter_block(top_entry.filter_unit, top_entry.filter_units)?;
            if !filter.may_contain_hash(key_hash(filter_key, key)) {
                return Ok(None);
            }
        }
        let index = self.read_index_block(top_entry.index_unit, top_entry.index_units)?;
        validate_index_against_top(&self.header, top_idx, top_entry, &index)?;
        let Some(entry_idx) = index.find_index(key) else {
            return Ok(None);
        };
        let ie = index.entry(entry_idx).ok_or_else(|| {
            RunError::corrupt_reason(
                self.run,
                top_entry.index_unit,
                self.header.first_lsn,
                self.header.last_lsn,
                "index entry out of range",
            )
        })?;
        let data = self.read_data_block(ie.unit, ie.units)?;
        let check_ctx = DataCheckCtx {
            header: &self.header,
            top: &self.top,
            top_idx,
            index: &index,
            entry_idx,
            sep: ie.key,
            data_unit: ie.unit,
        };
        validate_data_against_index(&check_ctx, &data)?;
        Ok(data.get(key).map(|opt| opt.map(<[u8]>::to_vec)))
    }

    /// Returns a streaming iterator over every entry in this run in key order.
    pub fn iter(&self) -> RunIter<'_> {
        self.range(Bound::Unbounded, Bound::Unbounded)
    }

    /// Returns a streaming iterator over entries whose keys fall within
    /// `(from, to)`, reading at most one index block and one data block at a time.
    pub fn range(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> RunIter<'_> {
        RunIter {
            reader: self,
            core: RunIterCore::new(&self.top, from, to),
        }
    }

    /// Consumes this reader and returns an owned block-at-a-time iterator over
    /// entries whose keys fall within `(from, to)`.
    pub(crate) fn into_range(self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> OwnedRunIter {
        let core = RunIterCore::new(&self.top, from, to);
        OwnedRunIter { reader: self, core }
    }

    /// Reads and validates every block in the run (all index blocks, filter
    /// blocks, and data blocks), checking unit contiguity, global strict key
    /// ordering, separator bounds, filter membership for every key, and exact
    /// entry and delete counts.
    pub fn check(&self, filter_key: &[u8; 16]) -> Result<(), RunError> {
        let mut counts = RunCheckCounts::default();
        self.check_counted_into(filter_key, &mut counts)
    }

    /// Reads and validates every block in the run outside any cache, returning
    /// exact counts of blocks, entries, delete marks, and bytes verified
    /// (including unit 0 and the top index block verified when opening this
    /// reader).
    pub fn check_counted(&self, filter_key: &[u8; 16]) -> Result<RunCheckCounts, RunError> {
        let mut counts = RunCheckCounts::default();
        self.check_counted_into(filter_key, &mut counts)?;
        Ok(counts)
    }

    /// Reads and validates every block in the run, accumulating verified block
    /// and byte counts into `counts` progressively so partial counts remain
    /// available if corruption or an I/O error interrupts verification.
    pub fn check_counted_into(
        &self,
        filter_key: &[u8; 16],
        counts: &mut RunCheckCounts,
    ) -> Result<(), RunError> {
        let unit_u64 = self.unit_bytes as u64;
        // Unit 0 (run header) and the top index block were verified on open.
        counts.blocks_read = counts.blocks_read.saturating_add(2);
        counts.bytes_read = counts
            .bytes_read
            .saturating_add((1u64 + u64::from(self.header.top_units)).saturating_mul(unit_u64));

        let mut expected_data_unit = 1u32;
        let mut prev_last_key: Option<Vec<u8>> = None;
        let mut total_entries = 0u64;
        let mut total_deletes = 0u64;

        for top_idx in 0..self.top.len() {
            let te = self.top.entry(top_idx).ok_or_else(|| {
                RunError::corrupt_reason(
                    self.run,
                    self.header.top_unit,
                    self.header.first_lsn,
                    self.header.last_lsn,
                    "top index entry out of range",
                )
            })?;
            let filter = if te.filter_units > 0 {
                let flt = self.read_filter_block(te.filter_unit, te.filter_units)?;
                counts.blocks_read = counts.blocks_read.saturating_add(1);
                counts.filter_blocks_read = counts.filter_blocks_read.saturating_add(1);
                counts.bytes_read = counts
                    .bytes_read
                    .saturating_add(u64::from(te.filter_units).saturating_mul(unit_u64));
                Some(flt)
            } else {
                None
            };
            let index = self.read_index_block(te.index_unit, te.index_units)?;
            counts.blocks_read = counts.blocks_read.saturating_add(1);
            counts.index_blocks_read = counts.index_blocks_read.saturating_add(1);
            counts.bytes_read = counts
                .bytes_read
                .saturating_add(u64::from(te.index_units).saturating_mul(unit_u64));
            let first_ie = index.entry(0).ok_or_else(|| {
                RunError::corrupt_reason(
                    self.run,
                    te.index_unit,
                    self.header.first_lsn,
                    self.header.last_lsn,
                    "index block has no entries",
                )
            })?;
            if first_ie.key != te.first_key {
                return Err(RunError::corrupt_reason(
                    self.run,
                    te.index_unit,
                    self.header.first_lsn,
                    self.header.last_lsn,
                    "index block first key does not match top index",
                ));
            }
            for (pos, ie) in index.iter().enumerate() {
                if ie.unit != expected_data_unit {
                    return Err(RunError::corrupt_reason(
                        self.run,
                        te.index_unit,
                        self.header.first_lsn,
                        self.header.last_lsn,
                        "data blocks are not contiguous from unit 1",
                    ));
                }
                let data = self.read_data_block(ie.unit, ie.units)?;
                counts.blocks_read = counts.blocks_read.saturating_add(1);
                counts.data_blocks_read = counts.data_blocks_read.saturating_add(1);
                counts.bytes_read = counts
                    .bytes_read
                    .saturating_add(u64::from(ie.units).saturating_mul(unit_u64));
                if pos == 0 {
                    if data.first_key() != ie.key {
                        return Err(RunError::corrupt_reason(
                            self.run,
                            ie.unit,
                            self.header.first_lsn,
                            self.header.last_lsn,
                            "data block first key does not match index",
                        ));
                    }
                    if let Some(prev) = &prev_last_key
                        && prev.as_slice() >= data.first_key()
                    {
                        return Err(RunError::corrupt_reason(
                            self.run,
                            ie.unit,
                            self.header.first_lsn,
                            self.header.last_lsn,
                            "data block keys are not strictly ascending across blocks",
                        ));
                    }
                } else {
                    if let Some(prev) = &prev_last_key
                        && prev.as_slice() >= ie.key
                    {
                        return Err(RunError::corrupt_reason(
                            self.run,
                            te.index_unit,
                            self.header.first_lsn,
                            self.header.last_lsn,
                            "index separator does not exceed prior data block",
                        ));
                    }
                    if data.first_key() < ie.key {
                        return Err(RunError::corrupt_reason(
                            self.run,
                            ie.unit,
                            self.header.first_lsn,
                            self.header.last_lsn,
                            "data block first key precedes index separator",
                        ));
                    }
                }
                for (key, value) in data.iter() {
                    if let Some(flt) = &filter
                        && !flt.may_contain(filter_key, key)
                    {
                        return Err(RunError::corrupt_reason(
                            self.run,
                            te.filter_unit,
                            self.header.first_lsn,
                            self.header.last_lsn,
                            "filter block misses a key stored in its range",
                        ));
                    }
                    total_entries = total_entries.saturating_add(1);
                    counts.entries_read = counts.entries_read.saturating_add(1);
                    if value.is_none() {
                        total_deletes = total_deletes.saturating_add(1);
                        counts.deletes_read = counts.deletes_read.saturating_add(1);
                    }
                }
                let buf = prev_last_key.get_or_insert_with(Vec::new);
                buf.clear();
                buf.extend_from_slice(data.last_key());
                expected_data_unit = expected_data_unit
                    .checked_add(u32::from(ie.units))
                    .ok_or_else(|| {
                        RunError::corrupt_reason(
                            self.run,
                            te.index_unit,
                            self.header.first_lsn,
                            self.header.last_lsn,
                            "index entry unit range overflows",
                        )
                    })?;
            }
        }
        if expected_data_unit != self.data_end_unit {
            return Err(RunError::corrupt_reason(
                self.run,
                self.header.top_unit,
                self.header.first_lsn,
                self.header.last_lsn,
                "data blocks do not fill the data region",
            ));
        }
        if prev_last_key.as_deref() != Some(self.top.last_key()) {
            return Err(RunError::corrupt_reason(
                self.run,
                self.header.top_unit,
                self.header.first_lsn,
                self.header.last_lsn,
                "last data block key does not match run last key",
            ));
        }
        if total_entries != self.header.entries {
            return Err(RunError::corrupt_reason(
                self.run,
                0,
                self.header.first_lsn,
                self.header.last_lsn,
                "run entry count does not match data blocks",
            ));
        }
        if total_deletes != self.header.deletes {
            return Err(RunError::corrupt_reason(
                self.run,
                0,
                self.header.first_lsn,
                self.header.last_lsn,
                "run delete count does not match data blocks",
            ));
        }
        Ok(())
    }
}

/// Counts accumulated while checking one or more sorted run files directly from
/// disk outside the block cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunCheckCounts {
    /// Total verified blocks read (header unit, top index, filters, indexes, and data).
    pub blocks_read: u64,
    /// Verified data blocks read.
    pub data_blocks_read: u64,
    /// Verified index blocks read.
    pub index_blocks_read: u64,
    /// Verified Bloom filter blocks read.
    pub filter_blocks_read: u64,
    /// Total entries verified across data blocks.
    pub entries_read: u64,
    /// Total delete marks verified across data blocks.
    pub deletes_read: u64,
    /// Total verified run bytes read from disk.
    pub bytes_read: u64,
}

/// Block-loading interface shared by direct uncached [`RunReader`] iterators
/// and cache-backed scan iterators.
pub(crate) trait RunBlockSource {
    fn header(&self) -> &RunHeader;
    fn top(&self) -> &TopIndexBlock;
    fn unit_bytes(&self) -> usize;
    fn data_end_unit(&self) -> u32;
    fn load_index(&self, unit: u32, units: u16) -> Result<Arc<IndexBlock>, RunError>;
    fn load_data(&self, unit: u32, units: u16) -> Result<Arc<DataBlock>, RunError>;
}

impl RunBlockSource for RunReader {
    #[inline]
    fn header(&self) -> &RunHeader {
        &self.header
    }

    #[inline]
    fn top(&self) -> &TopIndexBlock {
        &self.top
    }

    #[inline]
    fn unit_bytes(&self) -> usize {
        self.unit_bytes
    }

    #[inline]
    fn data_end_unit(&self) -> u32 {
        self.data_end_unit
    }

    fn load_index(&self, unit: u32, units: u16) -> Result<Arc<IndexBlock>, RunError> {
        self.read_index_block(unit, units).map(Arc::new)
    }

    fn load_data(&self, unit: u32, units: u16) -> Result<Arc<DataBlock>, RunError> {
        self.read_data_block(unit, units).map(Arc::new)
    }
}

/// Validates that `file`'s byte length matches `expected.header.units * unit_bytes`.
pub(crate) fn verify_run_file_len(
    file: &dyn File,
    expected: &RunMeta,
    unit_bytes: usize,
) -> Result<(), RunError> {
    if !is_valid_unit(unit_bytes) {
        return Err(RunError::Invalid(format!("invalid unit size {unit_bytes}")));
    }
    let run = expected.header.run;
    if run == 0 {
        return Err(RunError::Invalid("run number must be nonzero".into()));
    }
    let expected_len = u64::from(expected.header.units)
        .checked_mul(unit_bytes as u64)
        .ok_or_else(|| {
            RunError::corrupt_reason(
                run,
                0,
                expected.header.first_lsn,
                expected.header.last_lsn,
                "run file length does not match header",
            )
        })?;
    let file_len = file.len()?;
    if file_len != expected_len {
        return Err(RunError::corrupt_reason(
            run,
            0,
            expected.header.first_lsn,
            expected.header.last_lsn,
            "run file length does not match header",
        ));
    }
    Ok(())
}

/// Reads and validates unit `0` (run header) and total file length against `expected`.
pub(crate) fn verify_run_file_header(
    file: &dyn File,
    expected: &RunMeta,
    unit_bytes: usize,
) -> Result<(), RunError> {
    if !is_valid_unit(unit_bytes) {
        return Err(RunError::Invalid(format!("invalid unit size {unit_bytes}")));
    }
    let run = expected.header.run;
    if run == 0 {
        return Err(RunError::Invalid("run number must be nonzero".into()));
    }
    let exp_first = expected.header.first_lsn;
    let exp_last = expected.header.last_lsn;
    let file_len = file.len()?;
    if file_len < unit_bytes as u64 {
        return Err(RunError::corrupt_reason(
            run,
            0,
            exp_first,
            exp_last,
            "run file shorter than header unit",
        ));
    }
    let mut hdr_raw = alloc_buf(unit_bytes)?;
    if !read_full(file, 0, &mut hdr_raw)? {
        return Err(RunError::corrupt_reason(
            run,
            0,
            exp_first,
            exp_last,
            "run file shorter than header unit",
        ));
    }
    let header = RunHeader::decode(&hdr_raw, Some(run), unit_bytes)
        .map_err(|e| RunError::corrupt(run, 0, exp_first, exp_last, e))?;
    let expected_len = u64::from(header.units)
        .checked_mul(unit_bytes as u64)
        .ok_or_else(|| {
            RunError::corrupt_reason(
                run,
                0,
                header.first_lsn,
                header.last_lsn,
                "run file length does not match header",
            )
        })?;
    if file_len != expected_len {
        return Err(RunError::corrupt_reason(
            run,
            0,
            header.first_lsn,
            header.last_lsn,
            "run file length does not match header",
        ));
    }
    if header.crc != expected.header.crc {
        return Err(RunError::corrupt(
            run,
            0,
            exp_first,
            exp_last,
            BlockError::crc(
                "run header checksum does not match manifest",
                expected.header.crc,
                header.crc,
            ),
        ));
    }
    if header != expected.header {
        return Err(RunError::corrupt_reason(
            run,
            0,
            exp_first,
            exp_last,
            "run header does not match manifest",
        ));
    }
    Ok(())
}

/// Reads `units` aligned storage units starting at `unit` within `limit_unit`.
pub(crate) fn read_run_units(
    file: &dyn File,
    header: &RunHeader,
    unit_bytes: usize,
    limit_unit: u32,
    unit: u32,
    units: u16,
) -> Result<Vec<u8>, RunError> {
    let ctx = BlockReadCtx {
        run: header.run,
        unit_bytes,
        limit_unit,
        first: header.first_lsn,
        last: header.last_lsn,
    };
    read_units(file, ctx, unit, units)
}

/// Decodes and validates a top index block against its manifest [`RunMeta`].
pub(crate) fn decode_top_block(
    raw: Vec<u8>,
    expected: &RunMeta,
    unit_bytes: usize,
) -> Result<TopIndexBlock, RunError> {
    let header = &expected.header;
    let top = TopIndexBlock::decode(raw, header.run, header.top_unit, unit_bytes).map_err(|e| {
        RunError::corrupt(
            header.run,
            header.top_unit,
            header.first_lsn,
            header.last_lsn,
            e,
        )
    })?;
    let _ = top
        .validate_against_header(
            header.top_unit,
            header.top_units,
            header.units,
            header.entries,
            header.first_key_len,
            header.last_key_len,
        )
        .map_err(|e| {
            RunError::corrupt(
                header.run,
                header.top_unit,
                header.first_lsn,
                header.last_lsn,
                e,
            )
        })?;
    if top.first_key() != expected.first_key.as_slice() {
        return Err(RunError::corrupt_reason(
            header.run,
            header.top_unit,
            header.first_lsn,
            header.last_lsn,
            "run first key does not match manifest",
        ));
    }
    if top.last_key() != expected.last_key.as_slice() {
        return Err(RunError::corrupt_reason(
            header.run,
            header.top_unit,
            header.first_lsn,
            header.last_lsn,
            "run last key does not match manifest",
        ));
    }
    Ok(top)
}

/// Decodes and validates a raw filter block buffer.
pub(crate) fn decode_filter_block(
    raw: Vec<u8>,
    header: &RunHeader,
    unit: u32,
    unit_bytes: usize,
) -> Result<FilterBlock, RunError> {
    FilterBlock::decode(raw, header.run, unit, unit_bytes)
        .map_err(|e| RunError::corrupt(header.run, unit, header.first_lsn, header.last_lsn, e))
}

/// Decodes and validates a raw index block buffer against `data_end_unit`.
pub(crate) fn decode_index_block(
    raw: Vec<u8>,
    header: &RunHeader,
    data_end_unit: u32,
    unit: u32,
    unit_bytes: usize,
) -> Result<IndexBlock, RunError> {
    let block = IndexBlock::decode(raw, header.run, unit, unit_bytes)
        .map_err(|e| RunError::corrupt(header.run, unit, header.first_lsn, header.last_lsn, e))?;
    if block.data_end_unit() > data_end_unit {
        return Err(RunError::corrupt_reason(
            header.run,
            unit,
            header.first_lsn,
            header.last_lsn,
            "index entry points past data block region",
        ));
    }
    Ok(block)
}

/// Decodes and validates a raw data block buffer.
pub(crate) fn decode_data_block(
    raw: Vec<u8>,
    header: &RunHeader,
    unit: u32,
    unit_bytes: usize,
) -> Result<DataBlock, RunError> {
    DataBlock::decode(raw, header.run, unit, unit_bytes)
        .map_err(|e| RunError::corrupt(header.run, unit, header.first_lsn, header.last_lsn, e))
}

/// Checks that `index`'s first entry matches its parent top-index entry (and
/// starts at unit `1` when `top_idx == 0`).
pub(crate) fn validate_index_against_top(
    header: &RunHeader,
    top_idx: usize,
    te: TopEntry<'_>,
    index: &IndexBlock,
) -> Result<(), RunError> {
    let first_ie = index.entry(0).ok_or_else(|| {
        RunError::corrupt_reason(
            header.run,
            te.index_unit,
            header.first_lsn,
            header.last_lsn,
            "index block is empty",
        )
    })?;
    if first_ie.key != te.first_key {
        return Err(RunError::corrupt_reason(
            header.run,
            te.index_unit,
            header.first_lsn,
            header.last_lsn,
            "index block first key does not match top index",
        ));
    }
    if top_idx == 0 && first_ie.unit != 1 {
        return Err(RunError::corrupt_reason(
            header.run,
            te.index_unit,
            header.first_lsn,
            header.last_lsn,
            "first data block does not start at unit 1",
        ));
    }
    Ok(())
}

/// Parent index context for validating a data block's bounding keys.
pub(crate) struct DataCheckCtx<'a> {
    pub header: &'a RunHeader,
    pub top: &'a TopIndexBlock,
    pub top_idx: usize,
    pub index: &'a IndexBlock,
    pub entry_idx: usize,
    pub sep: &'a [u8],
    pub data_unit: u32,
}

/// Checks that `data`'s first and last keys respect its separator and neighbor bounds.
pub(crate) fn validate_data_against_index(
    ctx: &DataCheckCtx<'_>,
    data: &DataBlock,
) -> Result<(), RunError> {
    let h = ctx.header;
    if ctx.entry_idx == 0 {
        if data.first_key() != ctx.sep {
            return Err(RunError::corrupt_reason(
                h.run,
                ctx.data_unit,
                h.first_lsn,
                h.last_lsn,
                "data block first key does not match index",
            ));
        }
    } else if data.first_key() < ctx.sep {
        return Err(RunError::corrupt_reason(
            h.run,
            ctx.data_unit,
            h.first_lsn,
            h.last_lsn,
            "data block first key precedes index separator",
        ));
    }
    if let Some(next_ie) = ctx.index.entry(ctx.entry_idx + 1) {
        if data.last_key() >= next_ie.key {
            return Err(RunError::corrupt_reason(
                h.run,
                ctx.data_unit,
                h.first_lsn,
                h.last_lsn,
                "data block last key reaches next index separator",
            ));
        }
    } else if let Some(next_top) = ctx.top.entry(ctx.top_idx + 1) {
        if data.last_key() >= next_top.first_key {
            return Err(RunError::corrupt_reason(
                h.run,
                ctx.data_unit,
                h.first_lsn,
                h.last_lsn,
                "data block last key reaches next index block",
            ));
        }
    } else if data.last_key() != ctx.top.last_key() {
        return Err(RunError::corrupt_reason(
            h.run,
            ctx.data_unit,
            h.first_lsn,
            h.last_lsn,
            "last data block key does not match run last key",
        ));
    }
    Ok(())
}

enum StartBound {
    None,
    Included(Vec<u8>),
    Excluded(Vec<u8>),
}

enum EndBound {
    None,
    Included(Vec<u8>),
    Excluded(Vec<u8>),
}

/// Lending block-at-a-time iterator over a [`RunReader`].
pub struct RunIter<'a> {
    reader: &'a RunReader,
    core: RunIterCore,
}

/// Owned lending block-at-a-time iterator holding its own [`RunReader`].
pub(crate) struct OwnedRunIter {
    reader: RunReader,
    core: RunIterCore,
}

/// Owned lending block-at-a-time iterator backed by any [`RunBlockSource`].
pub(crate) struct SourcedRunIter<S> {
    source: S,
    core: RunIterCore,
}

impl<S: RunBlockSource> SourcedRunIter<S> {
    pub(crate) fn new(source: S, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Self {
        let core = RunIterCore::new(source.top(), from, to);
        Self { source, core }
    }

    pub(crate) fn next_entry(&mut self) -> Result<Option<RunEntry<'_>>, RunError> {
        self.core.next_entry(&self.source)
    }
}

struct RunIterCore {
    start: StartBound,
    end: EndBound,
    top_idx: usize,
    index_block: Option<Arc<IndexBlock>>,
    index_entry_idx: usize,
    data_block: Option<Arc<DataBlock>>,
    data_entry_idx: usize,
    prev_block_last_key: Option<Vec<u8>>,
    expected_next_data_unit: Option<u32>,
    started: bool,
    done: bool,
}

/// A borrowed key-value pair yielded while scanning a run (`None` marks a delete).
pub type RunEntry<'a> = (&'a [u8], Option<&'a [u8]>);

impl RunIter<'_> {
    /// Returns the next `(key, value)` entry, where `value` is `None` for a
    /// delete mark, or `Ok(None)` at the end of the range.
    pub fn next_entry(&mut self) -> Result<Option<RunEntry<'_>>, RunError> {
        self.core.next_entry(self.reader)
    }
}

/// Result of advancing an [`OwnedRunIter`] under a byte read budget.
pub(crate) enum BudgetedEntry<'a> {
    /// Yielded the next entry along with exact block bytes read from disk.
    Entry {
        entry: RunEntry<'a>,
        bytes_read: u64,
    },
    /// Next index or data block did not fit within the remaining read budget.
    Paused { bytes_read: u64 },
    /// Reached the end of the range.
    Done { bytes_read: u64 },
}

enum LoadStep {
    Loaded(u64),
    Paused(u64),
    Done(u64),
}

impl OwnedRunIter {
    /// Returns the next `(key, value)` entry without reading more than
    /// `remaining` bytes from disk (or one indivisible block when
    /// `allow_oversized` is true and zero bytes were read yet in this call).
    pub(crate) fn next_entry_budgeted(
        &mut self,
        remaining: u64,
        allow_oversized: bool,
    ) -> Result<BudgetedEntry<'_>, RunError> {
        self.core
            .next_entry_budgeted(&self.reader, remaining, allow_oversized)
    }
}

impl RunIterCore {
    fn new(top: &TopIndexBlock, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Self {
        let empty = match from {
            Bound::Included(k) => k > top.last_key(),
            Bound::Excluded(k) => k >= top.last_key(),
            Bound::Unbounded => false,
        } || match to {
            Bound::Included(k) => k < top.first_key(),
            Bound::Excluded(k) => k <= top.first_key(),
            Bound::Unbounded => false,
        } || match (from, to) {
            (Bound::Included(a), Bound::Included(b)) => a > b,
            (Bound::Included(a), Bound::Excluded(b))
            | (Bound::Excluded(a), Bound::Included(b))
            | (Bound::Excluded(a), Bound::Excluded(b)) => a >= b,
            _ => false,
        };
        Self {
            start: match from {
                Bound::Unbounded => StartBound::None,
                Bound::Included(k) => StartBound::Included(k.to_vec()),
                Bound::Excluded(k) => StartBound::Excluded(k.to_vec()),
            },
            end: match to {
                Bound::Unbounded => EndBound::None,
                Bound::Included(k) => EndBound::Included(k.to_vec()),
                Bound::Excluded(k) => EndBound::Excluded(k.to_vec()),
            },
            top_idx: 0,
            index_block: None,
            index_entry_idx: 0,
            data_block: None,
            data_entry_idx: 0,
            prev_block_last_key: None,
            expected_next_data_unit: None,
            started: false,
            done: empty,
        }
    }

    fn next_entry<S: RunBlockSource>(
        &mut self,
        reader: &S,
    ) -> Result<Option<RunEntry<'_>>, RunError> {
        match self.next_entry_budgeted(reader, u64::MAX, true)? {
            BudgetedEntry::Entry { entry, .. } => Ok(Some(entry)),
            BudgetedEntry::Paused { .. } | BudgetedEntry::Done { .. } => Ok(None),
        }
    }

    fn next_entry_budgeted<S: RunBlockSource>(
        &mut self,
        reader: &S,
        remaining: u64,
        allow_oversized: bool,
    ) -> Result<BudgetedEntry<'_>, RunError> {
        let mut read = 0u64;
        let mut allow = allow_oversized;
        loop {
            if self.done {
                return Ok(BudgetedEntry::Done { bytes_read: read });
            }
            let has_entry = self
                .data_block
                .as_ref()
                .is_some_and(|block| self.data_entry_idx < block.len());
            if has_entry {
                break;
            }
            match self.load_step(reader, remaining.saturating_sub(read), allow) {
                Ok(LoadStep::Loaded(n)) => {
                    read = read.saturating_add(n);
                    if n > 0 {
                        allow = false;
                    }
                }
                Ok(LoadStep::Paused(n)) => {
                    return Ok(BudgetedEntry::Paused {
                        bytes_read: read.saturating_add(n),
                    });
                }
                Ok(LoadStep::Done(n)) => {
                    self.done = true;
                    return Ok(BudgetedEntry::Done {
                        bytes_read: read.saturating_add(n),
                    });
                }
                Err(err) => {
                    self.done = true;
                    return Err(err);
                }
            }
        }
        let Some(block) = self.data_block.as_ref() else {
            self.done = true;
            return Ok(BudgetedEntry::Done { bytes_read: read });
        };
        let Some((key, _)) = block.entry(self.data_entry_idx) else {
            self.done = true;
            return Ok(BudgetedEntry::Done { bytes_read: read });
        };
        let past_end = match &self.end {
            EndBound::None => false,
            EndBound::Included(bound) => key > bound.as_slice(),
            EndBound::Excluded(bound) => key >= bound.as_slice(),
        };
        if past_end {
            self.done = true;
            return Ok(BudgetedEntry::Done { bytes_read: read });
        }
        let idx = self.data_entry_idx;
        self.data_entry_idx += 1;
        let Some(entry) = self.data_block.as_ref().and_then(|b| b.entry(idx)) else {
            self.done = true;
            return Ok(BudgetedEntry::Done { bytes_read: read });
        };
        Ok(BudgetedEntry::Entry {
            entry,
            bytes_read: read,
        })
    }

    fn load_step<S: RunBlockSource>(
        &mut self,
        reader: &S,
        remaining: u64,
        allow_oversized: bool,
    ) -> Result<LoadStep, RunError> {
        let can_read = |cost: u64, read: u64, allow: bool| -> bool {
            read.saturating_add(cost) <= remaining || (read == 0 && allow)
        };
        let header = reader.header();
        let top = reader.top();
        let unit = reader.unit_bytes() as u64;
        let mut read = 0u64;
        let mut allow = allow_oversized;

        if !self.started {
            if self.index_block.is_none() {
                let seek_key = match &self.start {
                    StartBound::None => None,
                    StartBound::Included(k) | StartBound::Excluded(k) => Some(k.as_slice()),
                };
                let top_idx = match seek_key {
                    Some(k) if k >= top.first_key() => top.find_index(k).unwrap_or(top.len()),
                    _ => 0,
                };
                if top_idx >= top.len() {
                    return Ok(LoadStep::Done(0));
                }
                let te = top.entry(top_idx).ok_or_else(|| {
                    RunError::corrupt_reason(
                        header.run,
                        header.top_unit,
                        header.first_lsn,
                        header.last_lsn,
                        "top index entry out of range",
                    )
                })?;
                let idx_cost = u64::from(te.index_units).saturating_mul(unit);
                if !can_read(idx_cost, read, allow) {
                    return Ok(LoadStep::Paused(0));
                }
                let index = reader.load_index(te.index_unit, te.index_units)?;
                read = read.saturating_add(idx_cost);
                allow = false;
                validate_index_against_top(header, top_idx, te, &index)?;
                let entry_idx = match seek_key {
                    Some(k) => index.find_index(k).unwrap_or(0),
                    None => 0,
                };
                self.top_idx = top_idx;
                self.index_block = Some(index);
                self.index_entry_idx = entry_idx;
            }

            let entry_idx = self.index_entry_idx;
            let loaded = {
                let index = self.index_block.as_ref().ok_or_else(|| {
                    RunError::corrupt_reason(
                        header.run,
                        header.top_unit,
                        header.first_lsn,
                        header.last_lsn,
                        "index block missing during seek",
                    )
                })?;
                let ie = index.entry(entry_idx).ok_or_else(|| {
                    RunError::corrupt_reason(
                        header.run,
                        header.top_unit,
                        header.first_lsn,
                        header.last_lsn,
                        "index entry out of range",
                    )
                })?;
                let data_cost = u64::from(ie.units).saturating_mul(unit);
                if !can_read(data_cost, read, allow) {
                    None
                } else {
                    let data = reader.load_data(ie.unit, ie.units)?;
                    let check_ctx = DataCheckCtx {
                        header,
                        top,
                        top_idx: self.top_idx,
                        index,
                        entry_idx,
                        sep: ie.key,
                        data_unit: ie.unit,
                    };
                    validate_data_against_index(&check_ctx, &data)?;
                    Some((data, ie.unit, ie.units, data_cost))
                }
            };
            let Some((data, ie_unit, ie_units, data_cost)) = loaded else {
                return Ok(LoadStep::Paused(read));
            };
            let mut data_pos = match &self.start {
                StartBound::None => 0,
                StartBound::Included(k) => data.lower_bound(k),
                StartBound::Excluded(k) => {
                    let p = data.lower_bound(k);
                    if p < data.len() && data.entry(p).is_some_and(|(ek, _)| ek == k.as_slice()) {
                        p + 1
                    } else {
                        p
                    }
                }
            };
            if data_pos > data.len() {
                data_pos = data.len();
            }
            self.record_loaded_block(&data, ie_unit, ie_units);
            self.index_entry_idx = entry_idx + 1;
            self.data_block = Some(data);
            self.data_entry_idx = data_pos;
            self.started = true;
            return Ok(LoadStep::Loaded(read.saturating_add(data_cost)));
        }

        let need_next_index = self
            .index_block
            .as_ref()
            .is_none_or(|idx| self.index_entry_idx >= idx.len());
        if need_next_index {
            let next_top = self.top_idx + 1;
            if next_top >= top.len() {
                if let Some(expected_unit) = self.expected_next_data_unit
                    && expected_unit != reader.data_end_unit()
                {
                    return Err(RunError::corrupt_reason(
                        header.run,
                        header.top_unit,
                        header.first_lsn,
                        header.last_lsn,
                        "data blocks do not cover the run data region",
                    ));
                }
                if let Some(prev) = &self.prev_block_last_key
                    && prev.as_slice() != top.last_key()
                {
                    return Err(RunError::corrupt_reason(
                        header.run,
                        header.top_unit,
                        header.first_lsn,
                        header.last_lsn,
                        "last data block key does not match run last key",
                    ));
                }
                return Ok(LoadStep::Done(0));
            }
            let te = top.entry(next_top).ok_or_else(|| {
                RunError::corrupt_reason(
                    header.run,
                    header.top_unit,
                    header.first_lsn,
                    header.last_lsn,
                    "top index entry out of range",
                )
            })?;
            let idx_cost = u64::from(te.index_units).saturating_mul(unit);
            if !can_read(idx_cost, read, allow) {
                return Ok(LoadStep::Paused(0));
            }
            let index = reader.load_index(te.index_unit, te.index_units)?;
            read = read.saturating_add(idx_cost);
            allow = false;
            validate_index_against_top(header, next_top, te, &index)?;
            self.top_idx = next_top;
            self.index_block = Some(index);
            self.index_entry_idx = 0;
        }

        let entry_idx = self.index_entry_idx;
        let loaded = {
            let index = self.index_block.as_ref().ok_or_else(|| {
                RunError::corrupt_reason(
                    header.run,
                    header.top_unit,
                    header.first_lsn,
                    header.last_lsn,
                    "index block missing during scan",
                )
            })?;
            let ie = index.entry(entry_idx).ok_or_else(|| {
                RunError::corrupt_reason(
                    header.run,
                    header.top_unit,
                    header.first_lsn,
                    header.last_lsn,
                    "index entry out of range",
                )
            })?;
            let te = top.entry(self.top_idx).ok_or_else(|| {
                RunError::corrupt_reason(
                    header.run,
                    header.top_unit,
                    header.first_lsn,
                    header.last_lsn,
                    "top index entry out of range",
                )
            })?;
            if let Some(expected_unit) = self.expected_next_data_unit
                && ie.unit != expected_unit
            {
                return Err(RunError::corrupt_reason(
                    header.run,
                    te.index_unit,
                    header.first_lsn,
                    header.last_lsn,
                    "data blocks are not contiguous from unit 1",
                ));
            }
            let data_cost = u64::from(ie.units).saturating_mul(unit);
            if !can_read(data_cost, read, allow) {
                None
            } else {
                let data = reader.load_data(ie.unit, ie.units)?;
                let check_ctx = DataCheckCtx {
                    header,
                    top,
                    top_idx: self.top_idx,
                    index,
                    entry_idx,
                    sep: ie.key,
                    data_unit: ie.unit,
                };
                validate_data_against_index(&check_ctx, &data)?;
                if let Some(prev) = &self.prev_block_last_key
                    && prev.as_slice() >= data.first_key()
                {
                    return Err(RunError::corrupt_reason(
                        header.run,
                        ie.unit,
                        header.first_lsn,
                        header.last_lsn,
                        "data block keys are not strictly ascending across blocks",
                    ));
                }
                if entry_idx > 0
                    && let Some(prev) = &self.prev_block_last_key
                    && prev.as_slice() >= ie.key
                {
                    return Err(RunError::corrupt_reason(
                        header.run,
                        te.index_unit,
                        header.first_lsn,
                        header.last_lsn,
                        "index separator does not exceed prior data block",
                    ));
                }
                Some((data, ie.unit, ie.units, data_cost))
            }
        };
        let Some((data, ie_unit, ie_units, data_cost)) = loaded else {
            return Ok(LoadStep::Paused(read));
        };
        self.record_loaded_block(&data, ie_unit, ie_units);
        self.index_entry_idx = entry_idx + 1;
        self.data_block = Some(data);
        self.data_entry_idx = 0;
        Ok(LoadStep::Loaded(read.saturating_add(data_cost)))
    }

    fn record_loaded_block(&mut self, data: &DataBlock, unit: u32, units: u16) {
        let buf = self.prev_block_last_key.get_or_insert_with(Vec::new);
        buf.clear();
        buf.extend_from_slice(data.last_key());
        self.expected_next_data_unit = unit.checked_add(u32::from(units));
    }
}

fn alloc_buf(len: usize) -> Result<Vec<u8>, RunError> {
    zeroed(len).map_err(|e| match e {
        StoreError::Io(io) => RunError::Io(io),
        other => RunError::Invalid(other.to_string()),
    })
}

#[derive(Clone, Copy)]
struct BlockReadCtx {
    run: u64,
    unit_bytes: usize,
    limit_unit: u32,
    first: Lsn,
    last: Lsn,
}

fn read_units(
    file: &dyn File,
    ctx: BlockReadCtx,
    unit: u32,
    units: u16,
) -> Result<Vec<u8>, RunError> {
    if unit == 0 || units == 0 {
        return Err(RunError::corrupt_reason(
            ctx.run,
            unit,
            ctx.first,
            ctx.last,
            "block unit range is invalid",
        ));
    }
    let Some(end_unit) = unit.checked_add(u32::from(units)) else {
        return Err(RunError::corrupt_reason(
            ctx.run,
            unit,
            ctx.first,
            ctx.last,
            "block unit range overflows",
        ));
    };
    if end_unit > ctx.limit_unit {
        return Err(RunError::corrupt_reason(
            ctx.run,
            unit,
            ctx.first,
            ctx.last,
            "block unit range exceeds file bounds",
        ));
    }
    let byte_len = usize::from(units)
        .checked_mul(ctx.unit_bytes)
        .ok_or_else(|| {
            RunError::corrupt_reason(
                ctx.run,
                unit,
                ctx.first,
                ctx.last,
                "block byte length overflows",
            )
        })?;
    let offset = u64::from(unit)
        .checked_mul(ctx.unit_bytes as u64)
        .ok_or_else(|| {
            RunError::corrupt_reason(
                ctx.run,
                unit,
                ctx.first,
                ctx.last,
                "block byte offset overflows",
            )
        })?;
    let mut buf = alloc_buf(byte_len)?;
    if !read_full(file, offset, &mut buf)? {
        return Err(RunError::corrupt_reason(
            ctx.run,
            unit,
            ctx.first,
            ctx.last,
            "unexpected end of run file",
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use zr_io::{SimClock, SimDisk};

    use super::*;

    #[test]
    fn flush_chunked_compacts_dead_prefix_when_pending_stays_nonzero() {
        let disk = SimDisk::new(42, SimClock::new(0));
        let dir = disk.dir("run");
        let cfg = RunConfig {
            unit_bytes: 4096,
            block_bytes: 16 << 10,
            run_bytes: 64 << 20,
            filter_bits: 10,
            filter_key: [7u8; 16],
            write_buffer_bytes: 16 << 10,
        };
        let mut writer =
            RunWriter::create(Arc::clone(&dir), 1, Lsn(1), Lsn(1), cfg).expect("create run writer");

        const COUNT: u32 = 128;
        const STEP: u64 = 12 << 10;
        let mut partial_flushes = 0usize;
        let mut max_cap = writer.write_buf.capacity();

        for i in 0..COUNT {
            let key = format!("k/{i:06}").into_bytes();
            let val = vec![(i & 0xff) as u8; 15_000];
            writer
                .push_deferred(&key, Some(&val))
                .expect("push deferred");
            max_cap = max_cap.max(writer.write_buf.capacity());
            while writer.pending_write_bytes() >= cfg.write_buffer_bytes as u64 {
                let written = writer.flush_chunked(STEP).expect("flush chunk");
                assert_eq!(written, STEP);
                assert!(
                    writer.pending_write_bytes() > 0,
                    "pending must stay nonzero across step {partial_flushes}"
                );
                partial_flushes += 1;
                max_cap = max_cap.max(writer.write_buf.capacity());
            }
        }
        assert!(partial_flushes >= 128, "flushes={partial_flushes}");
        assert!(
            writer.bytes_written() >= 1_500_000,
            "expected > 1.5 MiB written, got {}",
            writer.bytes_written()
        );
        assert!(
            max_cap <= cfg.write_buffer_bytes * 4,
            "write_buf capacity grew to {max_cap} bytes (limit {})",
            cfg.write_buffer_bytes * 4
        );

        writer.start_finish().expect("start finish");
        let meta = loop {
            match writer.step_finish(STEP, false).expect("step finish") {
                FinishStep::Paused(_) => {}
                FinishStep::Done { meta, .. } => break meta,
            }
        };
        assert_eq!(meta.header.entries, u64::from(COUNT));

        let reader =
            RunReader::open_expected(&*dir, &meta, cfg.unit_bytes).expect("open written run");
        reader.check(&cfg.filter_key).expect("check written run");
        let mut it = reader.iter();
        for i in 0..COUNT {
            let expected_key = format!("k/{i:06}").into_bytes();
            let expected_val = vec![(i & 0xff) as u8; 15_000];
            let (k, v) = it
                .next_entry()
                .expect("read entry")
                .expect("expected entry");
            assert_eq!(k, expected_key.as_slice());
            assert_eq!(v, Some(expected_val.as_slice()));
        }
        assert!(it.next_entry().expect("eof").is_none());
    }
}
