//! Disk-backed reader snapshots, export-aware directory fallback, and
//! index-only range split & row/byte estimation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::ops::Bound;
use std::sync::{Arc, OnceLock};

use zr_core::{
    KeyRange, Lsn, NotLoaded, StateVersion, StoreError, TableId, TableKind, counter_lanes,
};
use zr_io::{Dir, DirLock, File, Pending};

use crate::block::{self, BlockKind};
use crate::cache::{BlockCache, Class};
use crate::disk::{DiskVersion, encode_key};
use crate::format::FileId;
use crate::index::{DirEntry, IndexBlock};
use crate::levels::{FileMeta, LevelSlot};
use crate::run::{self, Reads, Run, RunError};

use super::{Estimate, Page, ReadError, Snapshot, failed, is_empty, past};

fn run_err(err: RunError) -> StoreError {
    match err {
        RunError::Io(io) => StoreError::Io(io),
        RunError::Full(io) => StoreError::Full(io.to_string()),
        RunError::Format(fmt) => StoreError::Corrupt(fmt.to_string()),
        RunError::ReadBack { .. } => StoreError::Corrupt(err.to_string()),
    }
}

/// Upper bound on index blocks read in a single `splits` request so memory and
/// work remain bounded even across very large tables.
const MAX_SPLIT_INDEX_BLOCKS: usize = 4_096;

/// Directory view shared by a partition's reader snapshots.
///
/// Reads check `primary` first (preserving full batched multi-range I/O on the
/// hot path even after exports have been created). Only on
/// [`io::ErrorKind::NotFound`] do reads re-read `exports` and retry inside the
/// `exports/` subdirectory, where hard links are always synced before primary
/// unlinks, avoiding any promotion-vs-unlink race.
pub struct ExportAwareDir {
    primary: Arc<dyn Dir>,
    exports: Arc<OnceLock<Arc<dyn Dir>>>,
}

impl ExportAwareDir {
    /// Wraps `primary` with the shared lazy `exports` subdirectory slot.
    pub(crate) fn new(
        primary: Arc<dyn Dir>,
        exports: Arc<OnceLock<Arc<dyn Dir>>>,
    ) -> ExportAwareDir {
        ExportAwareDir { primary, exports }
    }

    /// Underlying partition directory.
    pub fn primary(&self) -> &Arc<dyn Dir> {
        &self.primary
    }

    /// Opened `exports/` subdirectory if any export has been created.
    pub fn exports_dir(&self) -> Option<&Arc<dyn Dir>> {
        self.exports.get()
    }
}

impl Dir for ExportAwareDir {
    fn list(&self) -> io::Result<Vec<String>> {
        let mut names: BTreeSet<String> = self.primary.list()?.into_iter().collect();
        if let Some(exp) = self.exports.get() {
            for name in exp.list()? {
                names.insert(name);
            }
        }
        Ok(names.into_iter().collect())
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        if self.primary.exists(name)? {
            return Ok(true);
        }
        if let Some(exp) = self.exports.get() {
            return exp.exists(name);
        }
        Ok(false)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        match self.primary.open(name) {
            Ok(file) => Ok(file),
            Err(err) if err.kind() == io::ErrorKind::NotFound => match self.exports.get() {
                Some(exp) => exp.open(name),
                None => Err(err),
            },
            Err(err) => Err(err),
        }
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.primary.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.primary.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.primary.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.primary.link_into(name, subdir, to)
    }

    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        self.primary.rename_from_subdir(subdir, from, to)
    }

    fn free_bytes(&self) -> Option<u64> {
        self.primary.free_bytes()
    }

    fn sync(&self) -> io::Result<()> {
        self.primary.sync()
    }

    fn begin_sync(&self) -> Box<dyn Pending> {
        self.primary.begin_sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.primary.subdir(name)
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        self.primary.open_subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.primary.begin_prepare(name, len)
    }

    fn begin_rename(&self, from: &str, to: &str) -> Box<dyn Pending> {
        self.primary.begin_rename(from, to)
    }

    fn shares_full_flushes(&self) -> bool {
        self.primary.shares_full_flushes()
    }

    fn direct(&self) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(ExportAwareDir {
            primary: self.primary.direct()?,
            exports: Arc::clone(&self.exports),
        }))
    }

    fn writes_in_flight(&self, k: usize) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(ExportAwareDir {
            primary: self.primary.writes_in_flight(k)?,
            exports: Arc::clone(&self.exports),
        }))
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.primary.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.primary.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.primary.write_unit()
    }

    fn read_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        let mut results = self.primary.read_ranges(ranges)?;
        let Some(exp) = self.exports.get() else {
            return Ok(results);
        };
        let mut missed_idx: Vec<usize> = Vec::new();
        let mut missed: Vec<(&str, u64, &mut [u8])> = Vec::new();
        for (idx, (name, offset, buf)) in ranges.iter_mut().enumerate() {
            if matches!(results.get(idx), Some(Err(err)) if err.kind() == io::ErrorKind::NotFound) {
                missed_idx.push(idx);
                missed.push((*name, *offset, &mut **buf));
            }
        }
        if !missed.is_empty() {
            let fallback = exp.read_ranges(&mut missed)?;
            for (idx, res) in missed_idx.into_iter().zip(fallback) {
                results[idx] = res;
            }
        }
        Ok(results)
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        let mut results = self.primary.read_direct_ranges(ranges)?;
        let Some(exp) = self.exports.get() else {
            return Ok(results);
        };
        let mut missed_idx: Vec<usize> = Vec::new();
        let mut missed: Vec<(&str, u64, &mut [u8])> = Vec::new();
        for (idx, (name, offset, buf)) in ranges.iter_mut().enumerate() {
            if matches!(results.get(idx), Some(Err(err)) if err.kind() == io::ErrorKind::NotFound) {
                missed_idx.push(idx);
                missed.push((*name, *offset, &mut **buf));
            }
        }
        if !missed.is_empty() {
            let fallback = exp.read_direct_ranges(&mut missed)?;
            for (idx, res) in missed_idx.into_iter().zip(fallback) {
                results[idx] = res;
            }
        }
        Ok(results)
    }
}

/// Reader [`Snapshot`] backed directly by a [`DiskVersion`].
///
/// Unlike [`TablesVersion`](super::TablesVersion), which walks records for
/// `splits` and `estimate`, `DiskSnapshot` exposes its referenced on-disk run
/// files to [`ViewPool`](super::ViewPool) and computes `splits` and `estimate`
/// purely from run footers and index blocks without reading any data block.
pub struct DiskSnapshot {
    version: Arc<DiskVersion>,
    files: Arc<[(FileId, u64)]>,
}

impl DiskSnapshot {
    /// Wraps `version` directly (suitable for standalone readers without a
    /// [`ViewPool`](super::ViewPool)).
    pub fn new(version: Arc<DiskVersion>) -> DiskSnapshot {
        let files: Arc<[(FileId, u64)]> = version.file_sizes().into();
        DiskSnapshot { version, files }
    }

    /// Wraps `version` redirecting its directory reads through `view_dir` (the
    /// handle returned by [`ViewPool::register_partition`](super::ViewPool::register_partition))
    /// so reads transparently follow hard links inside `exports/` if the view
    /// is exported or gives way to the device pool.
    pub fn with_export_dir(version: &DiskVersion, view_dir: Arc<ExportAwareDir>) -> DiskSnapshot {
        let dir: Arc<dyn Dir> = view_dir;
        let redirected = Arc::new(version.with_dir(dir));
        let files: Arc<[(FileId, u64)]> = redirected.file_sizes().into();
        DiskSnapshot {
            version: redirected,
            files,
        }
    }

    /// Underlying [`DiskVersion`].
    pub fn disk_version(&self) -> &Arc<DiskVersion> {
        &self.version
    }

    /// Builds a reusable [`crate::prefix_index::PrefixScan`] over this snapshot's
    /// memtables and installed run files.
    pub fn prefix_scan(&self) -> Result<crate::prefix_index::PrefixScan<'_>, StoreError> {
        self.version.prefix_scan()
    }

    fn kind(&self, table: TableId) -> Result<TableKind, ReadError> {
        let tables = self.version.tables();
        tables
            .binary_search_by_key(&table, |spec| spec.id)
            .ok()
            .map(|idx| tables[idx].kind)
            .ok_or(ReadError::Table(table))
    }
}

impl fmt::Debug for DiskSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskSnapshot")
            .field("position", &self.version.position())
            .field("files", &self.files.len())
            .finish()
    }
}

impl Snapshot for DiskSnapshot {
    fn position(&self) -> Lsn {
        self.version.position()
    }

    fn kept(&self, older: Lsn) -> u64 {
        self.version.kept(older)
    }

    fn run_files(&self) -> &[(FileId, u64)] {
        &self.files
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
        if self.kind(table)? != TableKind::Records {
            return Err(ReadError::Table(table));
        }
        out.clear();
        match self.version.get_in_memory(table, key) {
            Ok(Some(value)) => {
                out.extend_from_slice(value);
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(NotLoaded) => self.version.get(table, key, out).map_err(failed),
        }
    }

    fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, ReadError> {
        let TableKind::Counters { .. } = self.kind(table)? else {
            return Err(ReadError::Table(table));
        };
        match self.version.get_in_memory(table, key) {
            Ok(Some(bytes)) => {
                counter_lanes(bytes, lanes);
                Ok(true)
            }
            Ok(None) => {
                lanes.fill(0);
                Ok(false)
            }
            Err(NotLoaded) => {
                let mut bytes = Vec::new();
                let found = self.version.get(table, key, &mut bytes).map_err(failed)?;
                counter_lanes(&bytes, lanes);
                Ok(found)
            }
        }
    }

    fn scan(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        after: Option<&[u8]>,
        page: &mut Page,
    ) -> Result<bool, ReadError> {
        self.kind(table)?;
        let range = match after {
            Some(after) => past(range, after),
            None => range,
        };
        if is_empty(&range) {
            return Ok(true);
        }
        let room = page.max_records.saturating_sub(page.len());
        let mut full = false;
        let done = self
            .version
            .range(table, range, room, &mut |key, value| {
                if !full && !page.push(key, value) {
                    full = true;
                }
            })
            .map_err(failed)?;
        Ok(done && !full)
    }

    fn splits(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        self.kind(table)?;
        splits_from_index(&self.version, table, range, parts, out).map_err(failed)
    }

    fn estimate(&self, table: TableId, range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        self.kind(table)?;
        estimate_from_index(&self.version, table, range).map_err(failed)
    }
}

/// Internal-key inclusive/exclusive slice bounds intersected with a table prefix
/// and any active merge cursor.
struct ClippedSpan {
    lo: Bound<Vec<u8>>,
    hi: Bound<Vec<u8>>,
}

impl ClippedSpan {
    fn from_query(table: TableId, range: &KeyRange<'_>) -> ClippedSpan {
        let lo = match range.start() {
            Bound::Included(k) => Bound::Included(encode_key(table, k)),
            Bound::Excluded(k) => Bound::Excluded(encode_key(table, k)),
            Bound::Unbounded => Bound::Included(table.0.to_be_bytes().to_vec()),
        };
        let hi = match range.end() {
            Bound::Included(k) => Bound::Included(encode_key(table, k)),
            Bound::Excluded(k) => Bound::Excluded(encode_key(table, k)),
            Bound::Unbounded => match table.0.checked_add(1) {
                Some(next) => Bound::Excluded(next.to_be_bytes().to_vec()),
                None => Bound::Unbounded,
            },
        };
        ClippedSpan { lo, hi }
    }

    fn intersect_clip(
        &self,
        clip_lo: Option<&[u8]>,
        clip_hi: Option<&[u8]>,
    ) -> Option<ClippedSpan> {
        let lo = match (&self.lo, clip_lo) {
            (Bound::Included(a) | Bound::Excluded(a), Some(c)) if c > a.as_slice() => {
                Bound::Included(c.to_vec())
            }
            (Bound::Unbounded, Some(c)) => Bound::Included(c.to_vec()),
            (other, _) => other.clone(),
        };
        let hi = match (&self.hi, clip_hi) {
            (Bound::Included(b), Some(c)) if c <= b.as_slice() => Bound::Excluded(c.to_vec()),
            (Bound::Excluded(b), Some(c)) if c < b.as_slice() => Bound::Excluded(c.to_vec()),
            (Bound::Unbounded, Some(c)) => Bound::Excluded(c.to_vec()),
            (other, _) => other.clone(),
        };
        let empty = match (&lo, &hi) {
            (Bound::Included(a), Bound::Included(b)) => a > b,
            (Bound::Included(a) | Bound::Excluded(a), Bound::Included(b) | Bound::Excluded(b)) => {
                a >= b
            }
            _ => false,
        };
        (!empty).then_some(ClippedSpan { lo, hi })
    }

    fn contains(&self, key: &[u8]) -> bool {
        let ok_lo = match &self.lo {
            Bound::Included(a) => key >= a.as_slice(),
            Bound::Excluded(a) => key > a.as_slice(),
            Bound::Unbounded => true,
        };
        let ok_hi = match &self.hi {
            Bound::Included(b) => key <= b.as_slice(),
            Bound::Excluded(b) => key < b.as_slice(),
            Bound::Unbounded => true,
        };
        ok_lo && ok_hi
    }

    fn overlaps_inclusive(&self, first: &[u8], last: &[u8]) -> bool {
        if first > last {
            return false;
        }
        let after_lo = match &self.lo {
            Bound::Included(a) => last >= a.as_slice(),
            Bound::Excluded(a) => last > a.as_slice(),
            Bound::Unbounded => true,
        };
        let before_hi = match &self.hi {
            Bound::Included(b) => first <= b.as_slice(),
            Bound::Excluded(b) => first < b.as_slice(),
            Bound::Unbounded => true,
        };
        after_lo && before_hi
    }

    fn covers_inclusive(&self, first: &[u8], last: &[u8]) -> bool {
        self.contains(first) && self.contains(last)
    }

    fn below_lo(&self, last_key: &[u8]) -> bool {
        match &self.lo {
            Bound::Included(a) => last_key < a.as_slice(),
            Bound::Excluded(a) => last_key <= a.as_slice(),
            Bound::Unbounded => false,
        }
    }

    fn above_hi(&self, key: &[u8]) -> bool {
        match &self.hi {
            Bound::Included(b) => key > b.as_slice(),
            Bound::Excluded(b) => key >= b.as_slice(),
            Bound::Unbounded => false,
        }
    }
}

struct ClippedFile<'a> {
    meta: &'a FileMeta,
    span: ClippedSpan,
}

fn clipped_files_in_slot<'a>(
    slot: &'a LevelSlot,
    query: &ClippedSpan,
    out: &mut Vec<ClippedFile<'a>>,
) {
    match slot {
        LevelSlot::Run(group) => {
            for meta in &group.files {
                if query.overlaps_inclusive(&meta.first_key, &meta.last_key) {
                    out.push(ClippedFile {
                        meta,
                        span: ClippedSpan {
                            lo: query.lo.clone(),
                            hi: query.hi.clone(),
                        },
                    });
                }
            }
        }
        LevelSlot::Merging(mv) => {
            if let Some(cursor) = mv.cursor.as_deref()
                && let Some(left) = query.intersect_clip(None, Some(cursor))
            {
                for meta in &mv.outputs {
                    if left.overlaps_inclusive(&meta.first_key, &meta.last_key) {
                        out.push(ClippedFile {
                            meta,
                            span: ClippedSpan {
                                lo: left.lo.clone(),
                                hi: left.hi.clone(),
                            },
                        });
                    }
                }
            }
            if let Some(right) = query.intersect_clip(mv.cursor.as_deref(), None) {
                for group in &mv.inputs {
                    for meta in &group.files {
                        if right.overlaps_inclusive(&meta.first_key, &meta.last_key) {
                            out.push(ClippedFile {
                                meta,
                                span: ClippedSpan {
                                    lo: right.lo.clone(),
                                    hi: right.hi.clone(),
                                },
                            });
                        }
                    }
                }
            }
        }
    }
}

fn load_index_block(
    dir: &dyn Dir,
    cache: &BlockCache,
    reads: Reads,
    block_size: usize,
    file_id: FileId,
    entry: &DirEntry,
) -> Result<Arc<[u8]>, StoreError> {
    // A held block counts only when its trailer carries the checksum the footer names; one
    // that carries another leaves the cache and is read again.
    if let Some(cached) = cache.get(Class::Part, file_id, entry.slot) {
        if block::trailer_crc(&cached) == entry.crc {
            return Ok(cached);
        }
        cache.remove(file_id, entry.slot..entry.slot + 1);
    }
    let file = dir.open(&file_id.file_name())?;
    let mut buf = vec![0u8; block_size];
    let offset = u64::from(entry.slot).saturating_mul(block_size as u64);
    run::read_exact(&*file, offset, &mut buf, reads)?;
    let header = block::check(&buf, file_id, entry.slot)
        .map_err(|err| StoreError::Corrupt(err.to_string()))?;
    if header.kind != BlockKind::Index {
        return Err(StoreError::Corrupt(format!(
            "block {} of file {} has kind {:?}, expected Index",
            entry.slot, file_id, header.kind
        )));
    }
    if block::trailer_crc(&buf) != entry.crc {
        return Err(StoreError::Corrupt(format!(
            "index block {} of file {} failed checksum",
            entry.slot, file_id
        )));
    }
    let arc: Arc<[u8]> = Arc::from(buf);
    let _ = cache.insert(Class::Part, file_id, entry.slot, Arc::clone(&arc));
    Ok(arc)
}

fn scale_round(value: u64, num: u64, den: u64) -> u64 {
    if den == 0 || num == 0 || value == 0 {
        return 0;
    }
    let n = u128::from(value)
        .saturating_mul(u128::from(num))
        .saturating_add(u128::from(den) / 2);
    let q = n / u128::from(den);
    u64::try_from(q).unwrap_or(u64::MAX)
}

fn table_live_rows_and_bytes(run: &Run, table_entries: u64) -> (u64, u64) {
    let footer = run.footer();
    let total = footer.counts.entries;
    if total == 0 || table_entries == 0 {
        return (0, 0);
    }
    let live_total = footer.counts.puts.saturating_add(footer.counts.adds);
    let user_bytes = footer
        .counts
        .key_bytes
        .saturating_sub(total.saturating_mul(2))
        .saturating_add(footer.counts.value_bytes);
    if footer.tables.len() == 1 {
        (live_total, user_bytes)
    } else {
        (
            scale_round(live_total, table_entries, total),
            scale_round(user_bytes, table_entries, total),
        )
    }
}

/// Counts data blocks (slots inside `slot_range`, or all slots when `None`)
/// whose key span overlaps `span`, reading at most the two boundary index
/// blocks of `run`.
fn count_index_blocks_in_span(
    version: &DiskVersion,
    run: &Run,
    span: &ClippedSpan,
    slot_bounds: Option<(u32, u32)>,
    index_cache: &mut BTreeMap<u32, Arc<[u8]>>,
) -> Result<u64, StoreError> {
    let footer = run.footer();
    let dir_entries = &footer.index;
    if dir_entries.is_empty() {
        return Ok(0);
    }
    let bs = version.settings().block_size as usize;

    // Locate first index block whose last_key is not strictly below `span.lo`.
    let first_dir = dir_entries.partition_point(|d| span.below_lo(&d.last_key));
    if first_dir >= dir_entries.len() {
        return Ok(0);
    }
    // Locate last index block that can overlap `span.hi`: the first one whose
    // `last_key` passes `span.hi` may still start inside `span`.
    let after_last = {
        let pos = dir_entries[first_dir..].partition_point(|d| !span.above_hi(&d.last_key));
        (first_dir + pos + 1).min(dir_entries.len())
    };

    let mut total = 0u64;
    let mut cum_slot = 0u32;
    for d in &dir_entries[..first_dir] {
        cum_slot = cum_slot.saturating_add(d.entries);
    }

    for (rel_idx, d) in dir_entries[first_dir..after_last].iter().enumerate() {
        let dir_idx = first_dir + rel_idx;
        let block_start = cum_slot;
        let block_end = cum_slot.saturating_add(d.entries).saturating_sub(1);
        cum_slot = cum_slot.saturating_add(d.entries);
        if d.entries == 0 {
            continue;
        }
        if let Some((s_lo, s_hi)) = slot_bounds
            && (block_end < s_lo || block_start > s_hi)
        {
            continue;
        }

        let is_interior = dir_idx > first_dir && dir_idx + 1 < after_last;
        if is_interior {
            let count = match slot_bounds {
                Some((s_lo, s_hi)) => {
                    let lo = block_start.max(s_lo);
                    let hi = block_end.min(s_hi);
                    u64::from(hi.saturating_sub(lo).saturating_add(1))
                }
                None => u64::from(d.entries),
            };
            total = total.saturating_add(count);
            continue;
        }

        let raw = if let Some(existing) = index_cache.get(&d.slot) {
            Arc::clone(existing)
        } else {
            let loaded = load_index_block(
                &**version.dir(),
                version.cache(),
                version.reads(),
                bs,
                footer.id,
                d,
            )?;
            index_cache.insert(d.slot, Arc::clone(&loaded));
            loaded
        };
        let ib = IndexBlock::parse(&raw, footer.id, d.slot)
            .map_err(|err| StoreError::Corrupt(err.to_string()))?;
        let mut hit_above = false;
        for entry in ib.iter() {
            if let Some((s_lo, s_hi)) = slot_bounds
                && (entry.slot < s_lo || entry.slot > s_hi)
            {
                continue;
            }
            if span.below_lo(entry.last_key) {
                continue;
            }
            if span.above_hi(entry.last_key) {
                // This first block whose `last_key` passes `hi` can still hold
                // keys inside `[lo, hi]`; skip subsequent blocks (except any
                // trailing `LargeNext` belonging to the same key).
                if !hit_above {
                    hit_above = true;
                    total = total.saturating_add(1);
                } else {
                    break;
                }
            } else {
                total = total.saturating_add(1);
            }
        }
    }
    Ok(total)
}

/// Estimates row and logical user-byte counts of `table` in `range` using only
/// in-memory memtables, run footers, filter-part counts, and at most two
/// boundary index blocks per partially overlapping run file (zero data block
/// reads).
pub(crate) fn estimate_from_index(
    version: &DiskVersion,
    table: TableId,
    range: KeyRange<'_>,
) -> Result<Estimate, StoreError> {
    if is_empty(&range) {
        return Ok(Estimate::default());
    }
    let forward = KeyRange::new(range.start(), range.end());
    let (mut rows, mut bytes) = version.memtable_estimate(table, &forward);
    let query = ClippedSpan::from_query(table, &forward);
    let table_span = ClippedSpan::from_query(table, &KeyRange::all());

    let runs = version.runs();
    let mut clipped = Vec::new();
    for level in &runs.levels {
        for slot in level {
            clipped_files_in_slot(slot, &query, &mut clipped);
        }
    }

    for cf in clipped {
        let run = version
            .meta_cache()
            .get_or_open(
                &**version.dir(),
                cf.meta,
                version.settings(),
                version.reads(),
            )
            .map_err(run_err)?;
        let footer = run.footer();
        let Ok(t_idx) = footer.tables.binary_search_by_key(&table.0, |t| t.table) else {
            continue;
        };
        let tr = &footer.tables[t_idx];
        if tr.entries == 0 || !cf.span.overlaps_inclusive(&tr.first_key, &tr.last_key) {
            continue;
        }
        let (table_rows, table_bytes) = table_live_rows_and_bytes(&run, tr.entries);
        if table_rows == 0 {
            continue;
        }
        if cf.span.covers_inclusive(&tr.first_key, &tr.last_key) {
            rows = rows.saturating_add(table_rows);
            bytes = bytes.saturating_add(table_bytes);
            continue;
        }

        let mut index_cache: BTreeMap<u32, Arc<[u8]>> = BTreeMap::new();
        let p_from = footer.parts.partition_point(|p| p.table < table.0);
        let p_to = footer.parts.partition_point(|p| p.table <= table.0);
        let (est_rows, est_bytes) = if p_from < p_to {
            let mut raw_keys = 0u64;
            let mut total_part_keys = 0u64;
            for p in &footer.parts[p_from..p_to] {
                total_part_keys = total_part_keys.saturating_add(u64::from(p.keys));
                if !cf.span.overlaps_inclusive(&p.first_key, &p.last_key) {
                    continue;
                }
                if cf.span.covers_inclusive(&p.first_key, &p.last_key) {
                    raw_keys = raw_keys.saturating_add(u64::from(p.keys));
                } else {
                    let part_blocks =
                        u64::from(p.last_block.saturating_sub(p.first_block).saturating_add(1));
                    let overlap = count_index_blocks_in_span(
                        version,
                        &run,
                        &cf.span,
                        Some((p.first_block, p.last_block)),
                        &mut index_cache,
                    )?
                    .min(part_blocks);
                    raw_keys = raw_keys.saturating_add(scale_round(
                        u64::from(p.keys),
                        overlap,
                        part_blocks,
                    ));
                }
            }
            let denom = total_part_keys.max(tr.entries);
            (
                scale_round(table_rows, raw_keys, denom),
                scale_round(table_bytes, raw_keys, denom),
            )
        } else {
            let total_blocks = if footer.tables.len() == 1 {
                u64::from(footer.data_blocks)
            } else {
                count_index_blocks_in_span(version, &run, &table_span, None, &mut index_cache)?
            };
            let overlap =
                count_index_blocks_in_span(version, &run, &cf.span, None, &mut index_cache)?
                    .min(total_blocks);
            (
                scale_round(table_rows, overlap, total_blocks),
                scale_round(table_bytes, overlap, total_blocks),
            )
        };
        rows = rows.saturating_add(est_rows);
        bytes = bytes.saturating_add(est_bytes);
    }

    Ok(Estimate { rows, bytes })
}

/// Computes up to `parts - 1` strictly ascending split keys inside `range`
/// (none equal to the range's first key) using only the index blocks of the
/// largest level containing overlapping data for `table` (zero data block
/// reads). Falls back to in-memory memtable keys only when no disk run overlaps
/// `range`.
pub(crate) fn splits_from_index(
    version: &DiskVersion,
    table: TableId,
    range: KeyRange<'_>,
    parts: usize,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), StoreError> {
    out.clear();
    if parts <= 1 || is_empty(&range) {
        return Ok(());
    }
    let forward = KeyRange::new(range.start(), range.end());
    let query = ClippedSpan::from_query(table, &forward);
    let prefix = table.0.to_be_bytes();
    let runs = version.runs();

    struct LevelChoice<'a> {
        bytes: u64,
        level: usize,
        files: Vec<(ClippedFile<'a>, Arc<Run>)>,
    }

    // Pick the level holding the most estimated overlapping table bytes (tie -> deeper level).
    let mut best_level: Option<LevelChoice<'_>> = None;
    for (lvl_idx, level) in runs.levels.iter().enumerate() {
        let mut clipped = Vec::new();
        for slot in level {
            clipped_files_in_slot(slot, &query, &mut clipped);
        }
        if clipped.is_empty() {
            continue;
        }
        let mut lvl_bytes = 0u64;
        let mut opened = Vec::with_capacity(clipped.len());
        for cf in clipped {
            let run = version
                .meta_cache()
                .get_or_open(
                    &**version.dir(),
                    cf.meta,
                    version.settings(),
                    version.reads(),
                )
                .map_err(run_err)?;
            let footer = run.footer();
            let Ok(t_idx) = footer.tables.binary_search_by_key(&table.0, |t| t.table) else {
                continue;
            };
            let tr = &footer.tables[t_idx];
            if tr.entries == 0 || !cf.span.overlaps_inclusive(&tr.first_key, &tr.last_key) {
                continue;
            }
            let (_, tb) = table_live_rows_and_bytes(&run, tr.entries);
            lvl_bytes = lvl_bytes.saturating_add(tb.max(1));
            opened.push((cf, run));
        }
        if opened.is_empty() {
            continue;
        }
        let better = best_level.as_ref().is_none_or(|best| {
            lvl_bytes > best.bytes || (lvl_bytes == best.bytes && lvl_idx > best.level)
        });
        if better {
            best_level = Some(LevelChoice {
                bytes: lvl_bytes,
                level: lvl_idx,
                files: opened,
            });
        }
    }

    let Some(LevelChoice { files: chosen, .. }) = best_level else {
        // No overlapping disk run: split purely from in-memory memtable keys.
        let mem_keys = version.memtable_keys(table, &forward);
        emit_even_keys(&mem_keys, parts, out);
        return Ok(());
    };

    // Count overlapping index blocks to keep index reads strictly bounded.
    let mut total_index_blocks = 0usize;
    let mut ranges_per_file: Vec<(usize, usize)> = Vec::with_capacity(chosen.len());
    for (cf, run) in &chosen {
        let dir_entries = &run.footer().index;
        let first_dir = dir_entries.partition_point(|d| cf.span.below_lo(&d.last_key));
        let after_last = if first_dir >= dir_entries.len() {
            first_dir
        } else {
            let pos = dir_entries[first_dir..].partition_point(|d| !cf.span.above_hi(&d.last_key));
            (first_dir + pos + 1).min(dir_entries.len())
        };
        total_index_blocks = total_index_blocks.saturating_add(after_last - first_dir);
        ranges_per_file.push((first_dir, after_last));
    }
    let stride = total_index_blocks.div_ceil(MAX_SPLIT_INDEX_BLOCKS).max(1);

    let bs = u64::from(version.settings().block_size);
    let bs_usize = version.settings().block_size as usize;
    let mut min_anchor: Option<Vec<u8>> = None;
    let mut weighted: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let mut seen_dir_idx = 0usize;

    let mut note_anchor = |uk: &[u8]| {
        if !forward.contains(uk) {
            return;
        }
        if min_anchor.as_deref().is_none_or(|cur| uk < cur) {
            min_anchor = Some(uk.to_vec());
        }
    };

    for ((cf, run), (first_dir, after_last)) in chosen.iter().zip(ranges_per_file) {
        let footer = run.footer();
        if let Ok(t_idx) = footer.tables.binary_search_by_key(&table.0, |t| t.table) {
            let fk = &footer.tables[t_idx].first_key;
            if fk.len() >= 2 && fk[..2] == prefix && cf.span.contains(fk) {
                note_anchor(&fk[2..]);
            }
        }
        let p_from = footer.parts.partition_point(|p| p.table < table.0);
        let p_to = footer.parts.partition_point(|p| p.table <= table.0);
        for p in &footer.parts[p_from..p_to] {
            if p.first_key.len() >= 2
                && p.first_key[..2] == prefix
                && cf.span.contains(&p.first_key)
            {
                note_anchor(&p.first_key[2..]);
            }
        }

        for d in &footer.index[first_dir..after_last] {
            let take = seen_dir_idx.is_multiple_of(stride);
            seen_dir_idx += 1;
            if !take {
                continue;
            }
            let raw = load_index_block(
                &**version.dir(),
                version.cache(),
                version.reads(),
                bs_usize,
                footer.id,
                d,
            )?;
            let ib = IndexBlock::parse(&raw, footer.id, d.slot)
                .map_err(|err| StoreError::Corrupt(err.to_string()))?;
            let weight = bs.saturating_mul(stride as u64);
            for entry in ib.iter() {
                if entry.last_key.len() < 2 || entry.last_key[..2] != prefix {
                    continue;
                }
                if !cf.span.contains(entry.last_key) {
                    continue;
                }
                let uk = &entry.last_key[2..];
                if !forward.contains(uk) {
                    continue;
                }
                note_anchor(uk);
                let add = match entry.kind {
                    BlockKind::Data | BlockKind::Large | BlockKind::LargeNext => weight,
                    _ => 0,
                };
                if add > 0 {
                    if let Some(slot) = weighted.get_mut(uk) {
                        *slot = slot.saturating_add(add);
                    } else {
                        weighted.insert(uk.to_vec(), add);
                    }
                }
            }
        }
    }

    if weighted.is_empty() {
        let mem_keys = version.memtable_keys(table, &forward);
        emit_even_keys(&mem_keys, parts, out);
        return Ok(());
    }

    let items: Vec<(Vec<u8>, u64)> = weighted.into_iter().collect();
    let total_weight: u128 = items.iter().map(|(_, w)| u128::from(*w)).sum();
    if total_weight == 0 {
        return Ok(());
    }

    let parts_u128 = parts as u128;
    let mut cum: u128 = 0;
    let mut idx = 0usize;
    for part in 1..parts {
        let target = (part as u128).saturating_mul(total_weight) / parts_u128;
        while idx + 1 < items.len() && cum.saturating_add(u128::from(items[idx].1)) <= target {
            cum = cum.saturating_add(u128::from(items[idx].1));
            idx += 1;
        }
        let cand = &items[idx].0;
        let is_first = min_anchor
            .as_deref()
            .is_some_and(|first| cand.as_slice() <= first);
        let is_included_start =
            matches!(forward.start(), Bound::Included(start) if cand.as_slice() <= start);
        let dup = out
            .last()
            .is_some_and(|prev| cand.as_slice() <= prev.as_slice());
        if !is_first && !is_included_start && !dup && forward.contains(cand) {
            out.push(cand.clone());
        }
    }
    Ok(())
}

fn emit_even_keys(keys: &[Vec<u8>], parts: usize, out: &mut Vec<Vec<u8>>) {
    let rows = keys.len() as u128;
    let parts_u128 = parts.max(1) as u128;
    if rows <= 1 || parts_u128 <= 1 {
        return;
    }
    for part in 1..parts {
        let idx = ((part as u128) * rows / parts_u128) as usize;
        if idx > 0
            && idx < keys.len()
            && out
                .last()
                .is_none_or(|prev| prev.as_slice() < keys[idx].as_slice())
        {
            out.push(keys[idx].clone());
        }
    }
}
