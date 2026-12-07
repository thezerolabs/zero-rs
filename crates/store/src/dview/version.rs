//! Immutable point-in-time version of sorted runs across levels.
//!
//! Constructing a [`RunVersion`] from a [`Manifest`] performs zero run file
//! opens: each run's file handle is opened lazily on first point lookup, scan,
//! or full check, verifying the run's header, length, checksum, and bounding
//! keys against the manifest entry.

use std::collections::BTreeMap;
use std::io;
use std::ops::Bound;
use std::sync::{Arc, Mutex};

use zr_core::{Lsn, StoreError};
use zr_io::Dir;

use super::back::{BackError, BackVersion, ChangeIter, Damage, FoundBy};
use super::iter::{MergeIter, range_overlaps};
use super::manifest::{MAX_LEVELS, Manifest};
use super::run::{OwnedRunIter, RunError, RunMeta, RunReader};
use super::table::Change;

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

/// Shared descriptor and lazily opened point-lookup handle for one sorted run.
pub(crate) struct LazyRun {
    dir: Arc<dyn Dir>,
    level: u8,
    meta: RunMeta,
    unit_bytes: usize,
    filter_key: [u8; 16],
    reader: Mutex<Option<RunReader>>,
}

impl LazyRun {
    pub(crate) fn new(
        dir: Arc<dyn Dir>,
        level: u8,
        meta: RunMeta,
        unit_bytes: usize,
        filter_key: [u8; 16],
    ) -> Self {
        Self {
            dir,
            level,
            meta,
            unit_bytes,
            filter_key,
            reader: Mutex::new(None),
        }
    }

    #[inline]
    pub(crate) fn run(&self) -> u64 {
        self.meta.header.run
    }

    #[inline]
    pub(crate) fn level(&self) -> u8 {
        self.level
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

    /// Exact bytes read from disk when opening this run (header unit plus top index block).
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

    /// Looks up `key` in this run using its filter, index, and data block.
    ///
    /// Returns `Ok(None)` if absent, `Ok(Some(Some(val)))` for a put, and
    /// `Ok(Some(None))` for a delete mark.
    pub(crate) fn get(
        &self,
        key: &[u8],
        found_by: FoundBy,
    ) -> Result<Option<Option<Vec<u8>>>, BackError> {
        if !self.contains_key(key) {
            return Ok(None);
        }
        let mut guard = self
            .reader
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reader = match guard.take() {
            Some(r) => r,
            None => RunReader::open_expected(&*self.dir, &self.meta, self.unit_bytes)
                .map_err(|e| map_run_error(e, &self.meta, found_by))?,
        };
        match reader.get(key, &self.filter_key) {
            Ok(found) => {
                *guard = Some(reader);
                Ok(found)
            }
            Err(RunError::Io(e)) => {
                // Drop a handle that errored so a subsequent read does not stay
                // pinned to a stale handle; never retry the failed call here.
                drop(reader);
                Err(map_run_error(RunError::Io(e), &self.meta, found_by))
            }
            Err(other) => {
                *guard = Some(reader);
                Err(map_run_error(other, &self.meta, found_by))
            }
        }
    }

    /// Opens an independent streaming iterator over this run for `(from, to)`.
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

    /// Reads and verifies every block of this run on a fresh file handle.
    pub(crate) fn check(&self) -> Result<(), BackError> {
        let reader = RunReader::open_expected(&*self.dir, &self.meta, self.unit_bytes)
            .map_err(|e| map_run_error(e, &self.meta, FoundBy::Check))?;
        reader
            .check(&self.filter_key)
            .map_err(|e| map_run_error(e, &self.meta, FoundBy::Check))
    }
}

/// Fixed snapshot of all sorted runs in one durable manifest generation.
pub(crate) struct RunVersion {
    position: Lsn,
    levels: Vec<Vec<Arc<LazyRun>>>,
    all_runs: Vec<Arc<LazyRun>>,
}

impl RunVersion {
    /// Builds a [`RunVersion`] from `manifest`, reusing open [`LazyRun`] handles
    /// from `previous` for unchanged runs. Performs zero disk I/O.
    pub(crate) fn from_manifest(
        dir: &Arc<dyn Dir>,
        manifest: &Manifest,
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
                Some(existing)
                    if existing.level() == entry.level && existing.meta() == &entry.meta =>
                {
                    Arc::clone(existing)
                }
                _ => Arc::new(LazyRun::new(
                    Arc::clone(dir),
                    entry.level,
                    entry.meta.clone(),
                    unit_bytes,
                    filter_key,
                )),
            };
            levels[usize::from(entry.level)].push(Arc::clone(&shared));
            all_runs.push(shared);
        }
        Arc::new(Self {
            position: manifest.header.position,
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
}

impl BackVersion for RunVersion {
    fn position(&self) -> Lsn {
        self.position
    }

    fn get(&self, key: &[u8]) -> Result<Option<Change>, BackError> {
        // Level 0 runs may overlap; search newest run first.
        for run in self.levels[0].iter().rev() {
            if let Some(entry) = run.get(key, FoundBy::Lookup)? {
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
                && let Some(entry) = run.get(key, FoundBy::Lookup)?
            {
                return Ok(entry.map(Change::Put));
            }
        }
        Ok(None)
    }

    fn range(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Box<dyn ChangeIter + '_> {
        Box::new(MergeIter::for_version(self, from, to, FoundBy::Scan, false))
    }

    fn parts(&self) -> usize {
        self.all_runs.len()
    }

    fn check(&self, part: usize) -> Result<(), BackError> {
        let Some(run) = self.all_runs.get(part) else {
            return Err(StoreError::Invalid(format!(
                "run part {part} is out of range (version has {} runs)",
                self.all_runs.len()
            ))
            .into());
        };
        run.check()
    }
}
