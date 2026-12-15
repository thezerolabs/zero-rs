//! The settings of a view store larger than memory.

use zr_core::{PartitionId, StoreError};
use zr_io::MIN_WRITE_UNIT;

use super::block::{MAX_BLOCK_BYTES, check_max_entry_for_unit};
use super::cache::{DEFAULT_CACHE_BYTES, DEFAULT_CACHE_META_SHARE, DEFAULT_OPEN_FILES};
use super::filter::{DEFAULT_FILTER_BITS, MAX_FILTER_BITS};
use super::levels::{DEFAULT_LEVEL_RATIO, DEFAULT_LEVEL0_RUNS};
use super::pace::DEFAULT_PACE;
use super::run::{DEFAULT_BLOCK_BYTES, DEFAULT_RUN_BYTES, DEFAULT_WRITE_BUFFER_BYTES};
use super::runs::DEFAULT_L0_STOP;
use crate::view::MAX_BATCH_BYTES;

/// Settings of a [`DiskViewStore`](super::DiskViewStore).
///
/// The limits on keys, values and batches and the size of a scan's page
/// mean what they mean in [`ViewConfig`](crate::ViewConfig). A batch,
/// a key or a value over its limit is refused before anything is written,
/// and the refusal does not stop the store.
#[derive(Clone, Debug)]
pub struct DiskViewConfig {
    /// The longest key a batch may put or delete, in bytes. Default 4096; at
    /// most 65535 (`u16::MAX`).
    pub max_key_bytes: usize,
    /// The longest value a batch may put, in bytes. Default 16 MiB. Bounded at
    /// open by the sorted-run format's single-block limit for the view's run
    /// unit (`65535 * unit_bytes - 40 - max_key_bytes`, about 256 MiB on a
    /// 4 KiB write unit).
    pub max_value_bytes: usize,
    /// The largest batch, measured as the payload of its journal record: 16
    /// bytes, plus 8 bytes and the key and value for each put, plus 4 bytes
    /// and the key for each delete. Default 64 MiB; at most
    /// [`MAX_BATCH_BYTES`].
    pub max_batch_bytes: usize,
    /// The most a scan gathers before it calls the visitor, where an entry
    /// counts as 8 bytes plus its key and value; an entry larger than this
    /// is gathered on its own. The visitor is never called under the
    /// store's lock. Default 64 KiB. With 0, every page is one entry.
    pub scan_page_bytes: usize,
    /// The size the table in memory may reach before it is handed to the
    /// store behind it, where an entry counts as 8 bytes plus its key and
    /// value. The store holds at most two tables, each at most this and one
    /// batch more. Default 64 MiB.
    pub table_bytes: u64,
    /// The size of a segment of the journal. A whole number of units of
    /// 4096 bytes (of the device's alignment for direct writes, where that
    /// is larger), at least six, and large enough for the largest record
    /// with the segment's header and one mark: a smaller setting is refused
    /// at open. Default 128 MiB.
    pub journal_segment_bytes: u64,
    /// The most work, in bytes, a commit has the store behind the table do
    /// before it returns. Default 32 MiB.
    pub step_cap_bytes: u64,
    /// The secret the journal's records and marks are sealed under. A torn
    /// end of the journal is searched for records over bytes the
    /// application wrote, and the seal is what keeps a value from passing
    /// for a record, so the application's data must not be able to know it.
    /// It is fixed when the view is made: an open with another secret is
    /// refused. Default 0, which sets none: a new view then draws one at
    /// random and records it, and a view that exists is opened under the
    /// one it records (D603). A view made by 0.3.1 under the default
    /// records 0, and keeps it until it is rebuilt.
    pub journal_secret: u64,
    /// The partition the view belongs to. Fixed when the view is made.
    pub partition: PartitionId,
    /// The name of the projection that fills the view. Fixed when the view
    /// is made.
    pub projection: String,
    /// The application's version of the projection. An open with another
    /// one is refused; an empty one is not compared.
    pub app_version: String,
    /// The cluster the view belongs to, 0 outside a replica group. Fixed
    /// when the view is made.
    pub cluster: u64,
    /// Whether the projection reads the view only through the read its
    /// step is given, and through no reader taken before. The store records
    /// the declaration and does not compare it at open. Default false.
    pub reads_only_through_step: bool,
    /// Target size of data and index blocks in sorted runs, in bytes. A nonzero
    /// multiple of the directory's write unit up to 64 KiB. Default 16 KiB.
    pub block_bytes: usize,
    /// Target maximum size of one sorted run file, in bytes (at least
    /// `block_bytes`). Default 64 MiB.
    pub run_bytes: u64,
    /// Bloom filter bits per key for sorted runs (`0` disables filters, at most
    /// 64). Default 10.
    pub filter_bits: u32,
    /// 16-byte SipHash-2-4 key used for sorted-run Bloom filters. Fixed when
    /// the view is created. Default all zeros.
    pub filter_key: [u8; 16],
    /// Maximum number of runs allowed in level 0 before the next commit that
    /// would freeze a table waits for the backend. Default 12.
    pub l0_stop: usize,
    /// Number of runs in level 0 that triggers a paced merge into level 1.
    /// Level 1's target size is `level0_runs * run_bytes`. May exceed
    /// `l0_stop`, in which case waits at `l0_stop` still force level-0 merges.
    /// Default 4; must be at least 1.
    pub level0_runs: usize,
    /// Byte-size multiplier between consecutive levels (`1` to `7`).
    /// Default 10; must be at least 2.
    pub level_ratio: u32,
    /// Bytes of flush and merge work (read plus written) credited per byte
    /// committed, before capping at `step_cap_bytes`. Default 96 (above the
    /// derived worst-case 74 bytes of work per changed byte at 100 GiB with
    /// ratio 10). Setting `0` withholds commit-driven work credit while still
    /// allowing explicit [`DiskViewStore::step`](super::DiskViewStore::step)
    /// calls and hard-bound waits to progress.
    pub pace: u32,
    /// Write batching buffer size for flushing and merging sorted runs, in
    /// bytes (at least the directory's write unit). Default 1 MiB.
    pub step_bytes: usize,
    /// Total memory budget for the sorted-run block cache, in bytes. Index,
    /// filter, and top blocks occupy up to `cache_meta_share` percent of this
    /// budget; data blocks occupy the rest and may borrow unused metadata space
    /// without ever evicting metadata blocks. Setting `0` disables block
    /// caching cleanly. Default 256 MiB.
    pub cache_bytes: u64,
    /// Percentage (`0..=100`) of `cache_bytes` reserved for metadata blocks
    /// (top index, filter, and index blocks). Values above `100` are refused at
    /// open with [`StoreError::Invalid`]. Default 75 (three quarters).
    pub cache_meta_share: u8,
    /// Maximum number of idle open sorted-run file handles retained in the LRU
    /// handle cache. Runs beyond this limit are opened on demand and evicted in
    /// turn; active reads never fail when the cache is full. Setting `0`
    /// disables idle handle caching. Default 512.
    pub open_files: usize,
}

impl Default for DiskViewConfig {
    fn default() -> DiskViewConfig {
        DiskViewConfig {
            max_key_bytes: 4096,
            max_value_bytes: 16 << 20,
            max_batch_bytes: 64 << 20,
            scan_page_bytes: 64 << 10,
            table_bytes: 64 << 20,
            journal_segment_bytes: 128 << 20,
            step_cap_bytes: 32 << 20,
            journal_secret: 0,
            partition: 0,
            projection: String::new(),
            app_version: String::new(),
            cluster: 0,
            reads_only_through_step: false,
            block_bytes: DEFAULT_BLOCK_BYTES,
            run_bytes: DEFAULT_RUN_BYTES,
            filter_bits: DEFAULT_FILTER_BITS,
            filter_key: [0u8; 16],
            l0_stop: DEFAULT_L0_STOP,
            level0_runs: DEFAULT_LEVEL0_RUNS,
            level_ratio: DEFAULT_LEVEL_RATIO,
            pace: DEFAULT_PACE,
            step_bytes: DEFAULT_WRITE_BUFFER_BYTES,
            cache_bytes: DEFAULT_CACHE_BYTES,
            cache_meta_share: DEFAULT_CACHE_META_SHARE,
            open_files: DEFAULT_OPEN_FILES,
        }
    }
}

impl DiskViewConfig {
    /// Refuses settings no store can be opened with, whatever the device.
    pub(crate) fn check(&self) -> Result<(), StoreError> {
        if self.max_key_bytes > usize::from(u16::MAX) {
            return Err(StoreError::Invalid(format!(
                "max_key_bytes of {} is over the limit of {}",
                self.max_key_bytes,
                u16::MAX
            )));
        }
        check_max_entry_for_unit(self.max_key_bytes, self.max_value_bytes, MAX_BLOCK_BYTES)?;
        if self.max_batch_bytes > MAX_BATCH_BYTES {
            return Err(StoreError::Invalid(format!(
                "max_batch_bytes of {} is over the limit of {MAX_BATCH_BYTES}",
                self.max_batch_bytes
            )));
        }
        if self.table_bytes == 0 {
            return Err(StoreError::Invalid(
                "table_bytes of 0 leaves no room for a commit".into(),
            ));
        }
        if self.block_bytes == 0
            || self.block_bytes > MAX_BLOCK_BYTES
            || !self.block_bytes.is_multiple_of(MIN_WRITE_UNIT)
        {
            return Err(StoreError::Invalid(format!(
                "block_bytes of {} must be a nonzero multiple of {MIN_WRITE_UNIT} up to \
                 {MAX_BLOCK_BYTES}",
                self.block_bytes
            )));
        }
        if self.run_bytes < self.block_bytes as u64 {
            return Err(StoreError::Invalid(format!(
                "run_bytes of {} must be at least block_bytes {}",
                self.run_bytes, self.block_bytes
            )));
        }
        if self.filter_bits > MAX_FILTER_BITS {
            return Err(StoreError::Invalid(format!(
                "filter_bits of {} exceeds maximum of {MAX_FILTER_BITS}",
                self.filter_bits
            )));
        }
        if self.l0_stop == 0 {
            return Err(StoreError::Invalid(
                "l0_stop of 0 leaves no room for a level-0 run".into(),
            ));
        }
        if self.level0_runs == 0 {
            return Err(StoreError::Invalid(
                "level0_runs of 0 must be at least 1".into(),
            ));
        }
        if self.level_ratio < 2 {
            return Err(StoreError::Invalid(format!(
                "level_ratio of {} must be at least 2",
                self.level_ratio
            )));
        }
        if self.step_bytes < MIN_WRITE_UNIT {
            return Err(StoreError::Invalid(format!(
                "step_bytes of {} must be at least {MIN_WRITE_UNIT}",
                self.step_bytes
            )));
        }
        if self.cache_meta_share > 100 {
            return Err(StoreError::Invalid(format!(
                "cache_meta_share of {} must be between 0 and 100",
                self.cache_meta_share
            )));
        }
        Ok(())
    }

    /// The bytes of journal behind the table in memory at which the table
    /// is handed on, however small it is: one and a half times its size.
    /// Commits are padded to whole units, so many small ones would
    /// otherwise grow the journal without bound.
    pub(crate) fn journal_bound(&self) -> u64 {
        self.table_bytes.saturating_add(self.table_bytes / 2)
    }
}
