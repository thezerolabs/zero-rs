//! Immutable point-in-time version of sorted runs across levels.
//!
//! Constructing a [`RunVersion`] from a [`Manifest`] performs zero run file
//! opens: each run's file handle is opened lazily through the shared bounded
//! [`RunCaches`] on first point lookup or scan, verifying the run's header,
//! length, checksum, and bounding keys against the manifest entry. Sequential
//! merge iterators and full integrity checks bypass both the block cache and
//! the open-file handle cache.

use std::collections::BTreeMap;
use std::io;
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zr_core::{Lsn, StoreError};
use zr_io::Dir;

use super::back::{BackError, BackVersion, ChangeIter, Damage, FoundBy, JournalMark};
use super::block::{DataBlock, FilterBlock, IndexBlock, TopIndexBlock};
use super::cache::{RunCaches, RunFile};
use super::filter::key_hash;
use super::iter::{MergeIter, range_overlaps};
use super::manifest::{MAX_LEVELS, Manifest};
use super::run::{
    DataCheckCtx, OwnedRunIter, RunBlockSource, RunCheckCounts, RunError, RunHeader, RunMeta,
    RunReader, SourcedRunIter, decode_data_block, decode_filter_block, decode_index_block,
    decode_top_block, read_run_units, run_file_name, validate_data_against_index,
    validate_index_against_top, verify_run_file_header, verify_run_file_len,
};
use super::table::Change;
use crate::util::le_u64;

/// Converts a [`RunError`] into a [`BackError`], attributing corruption and
/// vanished manifest-named run files to [`BackError::Damage`].
pub(crate) fn map_run_error(err: RunError, meta: &RunMeta, found_by: FoundBy) -> BackError {
    match err {
        RunError::Corrupt(d) => BackError::Damage(Damage {
            found_by,
            file: d.file,
            unit: d.unit,
            first: d.first,
            last: d.last,
            expected: d.expected,
            found: d.found,
        }),
        RunError::Io(e) if e.kind() == io::ErrorKind::NotFound => BackError::Damage(Damage {
            found_by,
            file: meta.header.run,
            unit: 0,
            first: meta.header.first_lsn,
            last: meta.header.last_lsn,
            expected: 0,
            found: 0,
        }),
        RunError::Io(e) => BackError::Store(StoreError::Io(e)),
        RunError::Invalid(msg) => BackError::Store(StoreError::Invalid(msg)),
    }
}

/// Cache-backed block source used by user scan iterators (`FoundBy::Scan`).
///
/// Holds no open file handle between block reads: each cache miss briefly
/// borrows a handle from [`RunCaches`] and drops it immediately after `read_at`.
pub(crate) struct CachedRunSource {
    run: Arc<LazyRun>,
    top: Arc<TopIndexBlock>,
}

/// Lending block-at-a-time scan iterator routed through [`RunCaches`].
pub(crate) type CachedRunIter = SourcedRunIter<CachedRunSource>;

impl RunBlockSource for CachedRunSource {
    #[inline]
    fn header(&self) -> &RunHeader {
        &self.run.meta.header
    }

    #[inline]
    fn top(&self) -> &TopIndexBlock {
        &self.top
    }

    #[inline]
    fn unit_bytes(&self) -> usize {
        self.run.unit_bytes
    }

    #[inline]
    fn data_end_unit(&self) -> u32 {
        self.top.data_end_unit()
    }

    fn load_index(&self, unit: u32, units: u16) -> Result<Arc<IndexBlock>, RunError> {
        let mut disk_reads = 0u32;
        self.run
            .load_index_cached(self.top.data_end_unit(), unit, units, &mut disk_reads)
    }

    fn load_data(&self, unit: u32, units: u16) -> Result<Arc<DataBlock>, RunError> {
        let mut disk_reads = 0u32;
        self.run
            .load_data_cached(self.top.data_end_unit(), unit, units, &mut disk_reads)
    }
}

/// Shared descriptor for one immutable sorted run backed by [`RunCaches`].
///
/// Keyed strictly by monotonic run number (independent of level) so a
/// manifest-only level promotion reuses the same [`LazyRun`], header
/// verification flag, open file handle, and warm cached blocks.
pub(crate) struct LazyRun {
    dir: Arc<dyn Dir>,
    meta: RunMeta,
    unit_bytes: usize,
    filter_key: [u8; 16],
    caches: Arc<RunCaches>,
    header_verified: AtomicBool,
}

impl LazyRun {
    pub(crate) fn new(
        dir: Arc<dyn Dir>,
        meta: RunMeta,
        unit_bytes: usize,
        filter_key: [u8; 16],
        caches: Arc<RunCaches>,
    ) -> Self {
        Self {
            dir,
            meta,
            unit_bytes,
            filter_key,
            caches,
            header_verified: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(crate) fn run(&self) -> u64 {
        self.meta.header.run
    }

    #[inline]
    pub(crate) fn meta(&self) -> &RunMeta {
        &self.meta
    }

    #[inline]
    pub(crate) fn first_key(&self) -> &[u8] {
        &self.meta.first_key
    }

    #[inline]
    pub(crate) fn last_key(&self) -> &[u8] {
        &self.meta.last_key
    }

    /// Total on-disk length of this run in bytes (`units * unit_bytes`).
    #[inline]
    pub(crate) fn disk_bytes(&self) -> u64 {
        u64::from(self.meta.header.units).saturating_mul(self.unit_bytes as u64)
    }

    /// Exact bytes read from disk when opening this run directly (header unit plus top index block).
    #[inline]
    pub(crate) fn open_read_bytes(&self) -> u64 {
        (1u64 + u64::from(self.meta.header.top_units)).saturating_mul(self.unit_bytes as u64)
    }

    #[inline]
    pub(crate) fn contains_key(&self, key: &[u8]) -> bool {
        key >= self.first_key() && key <= self.last_key()
    }

    #[inline]
    pub(crate) fn overlaps(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> bool {
        range_overlaps(self.first_key(), self.last_key(), from, to)
    }

    fn borrow_file(&self, disk_reads: &mut u32) -> Result<Arc<RunFile>, RunError> {
        self.caches.get_or_open_file(self.run(), || {
            let file = self.dir.open(&run_file_name(self.run()))?;
            if !self.header_verified.load(Ordering::Acquire) {
                verify_run_file_header(&*file, &self.meta, self.unit_bytes)?;
                *disk_reads = disk_reads.saturating_add(1);
                self.header_verified.store(true, Ordering::Release);
            } else {
                verify_run_file_len(&*file, &self.meta, self.unit_bytes)?;
            }
            Ok(file)
        })
    }

    fn read_units_pooled(
        &self,
        limit_unit: u32,
        unit: u32,
        units: u16,
        disk_reads: &mut u32,
    ) -> Result<Vec<u8>, RunError> {
        let handle = self.borrow_file(disk_reads)?;
        let raw = handle.with_file(|file| {
            read_run_units(
                file,
                &self.meta.header,
                self.unit_bytes,
                limit_unit,
                unit,
                units,
            )
        });
        match raw {
            Ok(bytes) => {
                *disk_reads = disk_reads.saturating_add(1);
                Ok(bytes)
            }
            Err(RunError::Io(e)) => {
                // Evict only the exact handle that errored so later reads do not
                // stay pinned to a stale handle; never retry the failed call here.
                self.caches.remove_file_if_same(self.run(), &handle);
                Err(RunError::Io(e))
            }
            Err(other) => Err(other),
        }
    }

    fn check_cached_len(&self, unit: u32, units: u16, actual: usize) -> Result<(), RunError> {
        if usize::from(units).checked_mul(self.unit_bytes) != Some(actual) {
            return Err(RunError::corrupt_reason(
                self.meta.header.run,
                unit,
                self.meta.header.first_lsn,
                self.meta.header.last_lsn,
                "cached block length does not match expected units",
            ));
        }
        Ok(())
    }

    fn load_top_cached(&self, disk_reads: &mut u32) -> Result<Arc<TopIndexBlock>, RunError> {
        let run = self.run();
        let unit = self.meta.header.top_unit;
        let units = self.meta.header.top_units;
        if let Some(cached) = self.caches.get_top(run, unit) {
            self.check_cached_len(unit, units, cached.as_bytes().len())?;
            return Ok(cached);
        }
        let raw = self.read_units_pooled(self.meta.header.units, unit, units, disk_reads)?;
        let top = Arc::new(decode_top_block(raw, &self.meta, self.unit_bytes)?);
        let cached = self.caches.insert_top(run, unit, top);
        self.check_cached_len(unit, units, cached.as_bytes().len())?;
        Ok(cached)
    }

    fn load_filter_cached(
        &self,
        unit: u32,
        units: u16,
        disk_reads: &mut u32,
    ) -> Result<Arc<FilterBlock>, RunError> {
        let run = self.run();
        if let Some(cached) = self.caches.get_filter(run, unit) {
            self.check_cached_len(unit, units, cached.as_bytes().len())?;
            return Ok(cached);
        }
        let raw = self.read_units_pooled(self.meta.header.units, unit, units, disk_reads)?;
        let filter = Arc::new(decode_filter_block(
            raw,
            &self.meta.header,
            unit,
            self.unit_bytes,
        )?);
        let cached = self.caches.insert_filter(run, unit, filter);
        self.check_cached_len(unit, units, cached.as_bytes().len())?;
        Ok(cached)
    }

    fn load_index_cached(
        &self,
        data_end_unit: u32,
        unit: u32,
        units: u16,
        disk_reads: &mut u32,
    ) -> Result<Arc<IndexBlock>, RunError> {
        let run = self.run();
        if let Some(cached) = self.caches.get_index(run, unit) {
            self.check_cached_len(unit, units, cached.as_bytes().len())?;
            return Ok(cached);
        }
        let raw = self.read_units_pooled(self.meta.header.units, unit, units, disk_reads)?;
        let index = Arc::new(decode_index_block(
            raw,
            &self.meta.header,
            data_end_unit,
            unit,
            self.unit_bytes,
        )?);
        let cached = self.caches.insert_index(run, unit, index);
        self.check_cached_len(unit, units, cached.as_bytes().len())?;
        Ok(cached)
    }

    fn load_data_cached(
        &self,
        data_end_unit: u32,
        unit: u32,
        units: u16,
        disk_reads: &mut u32,
    ) -> Result<Arc<DataBlock>, RunError> {
        let run = self.run();
        if let Some(cached) = self.caches.get_data(run, unit) {
            self.check_cached_len(unit, units, cached.as_bytes().len())?;
            return Ok(cached);
        }
        let raw = self.read_units_pooled(data_end_unit, unit, units, disk_reads)?;
        let data = Arc::new(decode_data_block(
            raw,
            &self.meta.header,
            unit,
            self.unit_bytes,
        )?);
        let cached = self.caches.insert_data(run, unit, data);
        self.check_cached_len(unit, units, cached.as_bytes().len())?;
        Ok(cached)
    }

    /// Looks up `key` in this run through the two-share block cache and Bloom
    /// filter (when present).
    ///
    /// Returns `Ok(None)` if absent, `Ok(Some(Some(val)))` for a put, and
    /// `Ok(Some(None))` for a delete mark.
    pub(crate) fn get(
        &self,
        key: &[u8],
        cached_hash: &mut Option<u64>,
        disk_reads: &mut u32,
        found_by: FoundBy,
    ) -> Result<Option<Option<Vec<u8>>>, BackError> {
        if !self.contains_key(key) {
            return Ok(None);
        }
        self.get_inner(key, cached_hash, disk_reads)
            .map_err(|e| map_run_error(e, &self.meta, found_by))
    }

    fn get_inner(
        &self,
        key: &[u8],
        cached_hash: &mut Option<u64>,
        disk_reads: &mut u32,
    ) -> Result<Option<Option<Vec<u8>>>, RunError> {
        let header = &self.meta.header;
        let top = self.load_top_cached(disk_reads)?;
        let Some(top_idx) = top.find_index(key) else {
            return Ok(None);
        };
        let top_entry = top.entry(top_idx).ok_or_else(|| {
            RunError::corrupt_reason(
                header.run,
                header.top_unit,
                header.first_lsn,
                header.last_lsn,
                "top index entry out of range",
            )
        })?;
        if top_entry.filter_units > 0 {
            let filter =
                self.load_filter_cached(top_entry.filter_unit, top_entry.filter_units, disk_reads)?;
            let hash = *cached_hash.get_or_insert_with(|| key_hash(&self.filter_key, key));
            if !filter.may_contain_hash(hash) {
                self.caches.record_filter_reject();
                return Ok(None);
            }
        }
        let data_end = top.data_end_unit();
        let index = self.load_index_cached(
            data_end,
            top_entry.index_unit,
            top_entry.index_units,
            disk_reads,
        )?;
        validate_index_against_top(header, top_idx, top_entry, &index)?;
        let Some(entry_idx) = index.find_index(key) else {
            return Ok(None);
        };
        let ie = index.entry(entry_idx).ok_or_else(|| {
            RunError::corrupt_reason(
                header.run,
                top_entry.index_unit,
                header.first_lsn,
                header.last_lsn,
                "index entry out of range",
            )
        })?;
        let data = self.load_data_cached(data_end, ie.unit, ie.units, disk_reads)?;
        let check_ctx = DataCheckCtx {
            header,
            top: &top,
            top_idx,
            index: &index,
            entry_idx,
            sep: ie.key,
            data_unit: ie.unit,
        };
        validate_data_against_index(&check_ctx, &data)?;
        Ok(data.get(key).map(|opt| opt.map(<[u8]>::to_vec)))
    }

    /// Opens a cache-backed scan iterator that borrows file handles only on
    /// cache misses and drops them immediately after reading each block.
    pub(crate) fn open_cached_iter(
        self: &Arc<Self>,
        from: Bound<&[u8]>,
        to: Bound<&[u8]>,
        found_by: FoundBy,
    ) -> Result<CachedRunIter, BackError> {
        let mut disk_reads = 0u32;
        let top = self
            .load_top_cached(&mut disk_reads)
            .map_err(|e| map_run_error(e, &self.meta, found_by))?;
        Ok(SourcedRunIter::new(
            CachedRunSource {
                run: Arc::clone(self),
                top,
            },
            from,
            to,
        ))
    }

    /// Opens an independent uncached streaming iterator over this run for
    /// single-pass merge reads, bypassing both block and file caches.
    pub(crate) fn open_iter(
        &self,
        from: Bound<&[u8]>,
        to: Bound<&[u8]>,
        found_by: FoundBy,
    ) -> Result<OwnedRunIter, BackError> {
        let reader = RunReader::open_expected(&*self.dir, &self.meta, self.unit_bytes)
            .map_err(|e| map_run_error(e, &self.meta, found_by))?;
        Ok(reader.into_range(from, to))
    }

    /// Reads and verifies every block of this run on a fresh uncached file handle.
    pub(crate) fn check(&self) -> Result<(), BackError> {
        let mut counts = RunCheckCounts::default();
        self.check_counted_into(&mut counts)
    }

    /// Reads and verifies every block of this run on a fresh uncached file
    /// handle, accumulating verified block and byte counts into `counts`.
    pub(crate) fn check_counted_into(&self, counts: &mut RunCheckCounts) -> Result<(), BackError> {
        let reader = RunReader::open_expected(&*self.dir, &self.meta, self.unit_bytes)
            .map_err(|e| map_run_error(e, &self.meta, FoundBy::Check))?;
        reader
            .check_counted_into(&self.filter_key, counts)
            .map_err(|e| map_run_error(e, &self.meta, FoundBy::Check))
    }
}

/// Fixed snapshot of all sorted runs in one durable manifest generation.
pub(crate) struct RunVersion {
    generation: u64,
    position: Lsn,
    journal_mark: JournalMark,
    unit_bytes: usize,
    journal_secret: u64,
    caches: Arc<RunCaches>,
    levels: Vec<Vec<Arc<LazyRun>>>,
    all_runs: Vec<Arc<LazyRun>>,
}

impl RunVersion {
    /// Builds a [`RunVersion`] from `manifest`, reusing [`LazyRun`] descriptors
    /// from `previous` for unchanged and manifest-promoted runs. Performs zero disk I/O.
    pub(crate) fn from_manifest(
        dir: &Arc<dyn Dir>,
        manifest: &Manifest,
        caches: &Arc<RunCaches>,
        previous: Option<&RunVersion>,
    ) -> Arc<Self> {
        let mut reusable: BTreeMap<u64, &Arc<LazyRun>> = BTreeMap::new();
        if let Some(prev) = previous {
            for run in &prev.all_runs {
                reusable.insert(run.run(), run);
            }
        }
        let unit_bytes = manifest.header.unit_bytes as usize;
        let filter_key = manifest.header.filter_key;
        let mut levels: Vec<Vec<Arc<LazyRun>>> =
            (0..usize::from(MAX_LEVELS)).map(|_| Vec::new()).collect();
        let mut all_runs = Vec::with_capacity(manifest.runs.len());
        for entry in &manifest.runs {
            let shared = match reusable.get(&entry.meta.header.run) {
                Some(existing) if existing.meta() == &entry.meta => Arc::clone(existing),
                _ => Arc::new(LazyRun::new(
                    Arc::clone(dir),
                    entry.meta.clone(),
                    unit_bytes,
                    filter_key,
                    Arc::clone(caches),
                )),
            };
            levels[usize::from(entry.level)].push(Arc::clone(&shared));
            all_runs.push(shared);
        }
        Arc::new(Self {
            generation: manifest.header.generation,
            position: manifest.header.position,
            journal_mark: manifest.header.journal_mark(),
            unit_bytes,
            journal_secret: le_u64(&manifest.header.journal_secret, 0),
            caches: Arc::clone(caches),
            levels,
            all_runs,
        })
    }

    #[inline]
    pub(crate) fn l0_count(&self) -> usize {
        self.levels[0].len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.all_runs.is_empty()
    }

    pub(crate) fn run_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.all_runs.iter().map(|r| r.run())
    }

    #[inline]
    pub(crate) fn levels(&self) -> &[Vec<Arc<LazyRun>>] {
        &self.levels
    }

    fn lookup_inner(
        &self,
        key: &[u8],
        cached_hash: &mut Option<u64>,
        disk_reads: &mut u32,
    ) -> Result<Option<Change>, BackError> {
        // Level 0 runs may overlap; search newest run first.
        for run in self.levels[0].iter().rev() {
            if let Some(entry) = run.get(key, cached_hash, disk_reads, FoundBy::Lookup)? {
                return Ok(entry.map(Change::Put));
            }
        }
        // Levels 1 and below hold strictly disjoint runs sorted by key range.
        for level in &self.levels[1..] {
            if level.is_empty() {
                continue;
            }
            let idx = level.partition_point(|r| r.last_key() < key);
            if let Some(run) = level.get(idx)
                && run.first_key() <= key
                && let Some(entry) = run.get(key, cached_hash, disk_reads, FoundBy::Lookup)?
            {
                return Ok(entry.map(Change::Put));
            }
        }
        Ok(None)
    }
}

impl BackVersion for RunVersion {
    fn position(&self) -> Lsn {
        self.position
    }

    fn get(&self, key: &[u8]) -> Result<Option<Change>, BackError> {
        let mut cached_hash = None;
        let mut disk_reads = 0u32;
        let result = self.lookup_inner(key, &mut cached_hash, &mut disk_reads);
        if disk_reads > 1 {
            self.caches.record_multi_read_lookup();
        }
        result
    }

    fn range(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Box<dyn ChangeIter + '_> {
        Box::new(MergeIter::for_version(self, from, to, FoundBy::Scan, false))
    }

    fn parts(&self) -> usize {
        self.all_runs.len()
    }

    fn check(&self, part: usize) -> Result<(), BackError> {
        let mut counts = RunCheckCounts::default();
        self.check_counted(part, &mut counts)
    }

    fn check_counted(&self, part: usize, counts: &mut RunCheckCounts) -> Result<(), BackError> {
        let Some(run) = self.all_runs.get(part) else {
            return Err(StoreError::Invalid(format!(
                "run part {part} is out of range (version has {} runs)",
                self.all_runs.len()
            ))
            .into());
        };
        run.check_counted_into(counts)
    }

    fn part_file(&self, part: usize) -> (String, u64) {
        match self.all_runs.get(part) {
            Some(run) => (run_file_name(run.run()), run.run()),
            None => (format!("part-{part}"), 0),
        }
    }

    fn manifest_generation(&self) -> Option<u64> {
        Some(self.generation)
    }

    fn journal_mark(&self) -> Option<JournalMark> {
        Some(self.journal_mark)
    }

    fn unit_bytes(&self) -> Option<usize> {
        Some(self.unit_bytes)
    }

    fn journal_secret(&self) -> Option<u64> {
        Some(self.journal_secret)
    }
}
