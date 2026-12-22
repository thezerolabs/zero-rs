//! Disk-backed [`StateStore`] implementation over active/frozen memtables and
//! sorted run files.
//!
//! The standby writes exclusively into the active in-memory table without
//! issuing any disk read during `apply`. When a boundary closes (table bytes
//! reaching `table_bytes`, log position crossing a multiple of `snapshot_every`,
//! or an explicit [`StateWrite::boundary`] request), the active table freezes.
//! Flushing writes and reads back a level-0 run file (or adopts an identical
//! file already whole on disk after a crash), installs it immediately into the
//! live [`RunList`], inserts its pinned filter parts and index blocks into the
//! shared [`BlockCache`], re-sizes the cache from live footers within the memory
//! account, writes a checkpoint intent when the boundary is a checkpoint, and
//! writes the checkpoint seal once every chosen piece up to that boundary is
//! installed (removing any evicted third seal before unlinking obsolete files).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::io;
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use zr_core::{
    KeyRange, Lsn, Nanos, NotLoaded, StateStore, StateVersion, StateWrite, StoreError, TableId,
    TableSpec, counter_add, decode_tables, encode_tables,
};
use zr_io::{Clock, Dir};

use crate::block::{self, BlockKind, Op};
use crate::cache::{self, BlockCache, Class, NotPinned};
use crate::checkpoint::{
    CheckpointError, CheckpointManager, CountedSealOutcome, DEFAULT_FROZEN_MAX, DEFAULT_L0_HARD,
    DEFAULT_L0_MAX,
};
use crate::damage::{
    self, DamageTracker, LoaderPool, MAX_READ_RANGES as DAMAGE_MAX_READ_RANGES, PartReadReq,
    RangeDamage, RepairContext, RepairDisposition,
};
use crate::erase;
use crate::filter::{self, FilterPart};
use crate::footer::Footer;
use crate::format::{FileId, FormatError, Settings, TableSettings};
use crate::ladder::{self, LadderError, RecoveryOptions, RecoveryStep};
use crate::ledger::Ledger;
use crate::levels::{
    AppendedWarning, FileMeta, LevelSlot, Levels, PieceOutput, PlannedPiece, RunList, RunSource,
    merge_spans, spans_cover,
};
use crate::listing::{DamageMark, DeviceRecord, SEAL_HASH_LEN};
use crate::merge::{
    self, BackgroundMeasure, BackgroundStep, BackgroundStepEnv, DeviceActivity, DeviceCounters,
    DeviceMeasureMode, DeviceRateBindsWarning, DeviceRateLowWarning, DeviceRateMonitor,
    DeviceRecordMissing, DeviceWriteTotals, MeasureConfig, MergeOptions, Pacer,
    ProvisionalRateBindsWarning, RateUpdate, RateWindowSample, SweepHold,
};
use crate::parity::Layout;
use crate::run::{Blocks, FileBlocks, Found, Reads, Run, RunBuilder, RunError, RunSpec, RunWriter};
use crate::scrub::Scrubber;
use crate::sealed_block::{BlockContext, BlockSealError, DiskStoreSealing, SEALED_BLOCK_OVERHEAD};
use crate::transfer::{
    SenderConfig, SenderError, StorePositionReport, TransferPinRegistry, TransferSender,
    load_incoming_pins,
};
use crate::tree::{Tree, TreeIter};

/// Re-exported multi-range read limit (`20` ranges per call).
pub const MAX_READ_RANGES: usize = DAMAGE_MAX_READ_RANGES;

/// Default rate limit for background read-ahead of the pinned cache half after restart or
/// received stream install (64 MiB/s).
pub const DEFAULT_PREFETCH_RATE_BPS: u64 = 64 << 20;

/// Default minimum free disk space reserved for the log that the store never consumes (4 GiB).
pub const DEFAULT_LOG_RESERVE_BYTES: u64 = 4 << 30;

/// Default number of shards created when a store owns its own [`BlockCache`].
pub const DEFAULT_CACHE_SHARDS: usize = 16;

/// Header magic for opaque [`StateStore::checkpoint`] descriptor payloads emitted by [`DiskStore`].
const DESCRIPTOR_MAGIC: &[u8; 8] = b"ZRDSKCP1";

const STANDALONE_JOURNAL_NAME: &str = "standalone.jnl";
const JNL_BATCH_MAGIC: [u8; 4] = *b"ZRDJ";
const JNL_HEADER_LEN: usize = 28;
const JNL_OP_PUT: u8 = 1;
const JNL_OP_DELETE: u8 = 2;
const JNL_OP_DELETE_RANGE: u8 = 3;
const JNL_OP_ADD: u8 = 4;

fn journal_block_context(lsn: u64) -> BlockContext {
    let boundary = (lsn & crate::format::BOUNDARY_MAX).max(1);
    let fid = FileId::new(boundary, crate::format::JOB_MAX, crate::format::INDEX_MAX)
        .expect("valid standalone journal FileId");
    let slot = (lsn as u32) ^ ((lsn >> 32) as u32);
    BlockContext::for_run_slot(fid, slot)
}

/// Encodes `(table, key)` into the store's unified key space (2-byte big-endian table id prefix).
pub fn encode_key(table: TableId, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + key.len());
    out.extend_from_slice(&table.0.to_be_bytes());
    out.extend_from_slice(key);
    out
}

/// Encodes `(table, key)` into `out`, clearing `out` first.
fn encode_key_into(table: TableId, key: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(2 + key.len());
    out.extend_from_slice(&table.0.to_be_bytes());
    out.extend_from_slice(key);
}

/// The runs a range read scans, opened through the version's cache of footers so that reading
/// a file a piece at a time does not read its footer again for each piece.
struct CachedRunSource<'a> {
    dir: &'a dyn Dir,
    settings: &'a Settings,
    reads: Reads,
    cache: &'a Arc<BlockCache>,
    meta: &'a RunMetaCache,
}

impl RunSource for CachedRunSource<'_> {
    fn with_run<R>(
        &self,
        meta: &FileMeta,
        f: impl FnOnce(&Run, &dyn Blocks, Option<&BlockCache>) -> Result<R, RunError>,
    ) -> Result<R, RunError> {
        let run = self
            .meta
            .get_or_open(self.dir, meta, self.settings, self.reads)?;
        let file = self.dir.open(&meta.id.file_name()).map_err(RunError::Io)?;
        let blocks = FileBlocks::new(&*file, self.settings.block_size as usize, self.reads);
        f(&run, &blocks, Some(&**self.cache))
    }
}

/// One memtable's entries a range read has still to lay over the runs' rows.
type MemHead<'a> = std::iter::Peekable<TreeIter<'a>>;

/// Lays a range read's memtables over the rows its scan of the runs gives, key by key in the
/// order of the scan, and visits the rows in the range until one past the limit.
struct Overlay<'a, 'v> {
    reverse: bool,
    lanes: usize,
    range: KeyRange<'a>,
    /// Each memtable's entries in the scan's span and order, oldest memtable first.
    heads: Vec<MemHead<'a>>,
    /// Each memtable's range deletions in the scan's span, as `merge_spans` leaves them.
    cuts: Vec<Vec<(Vec<u8>, Vec<u8>)>>,
    limit: usize,
    emitted: usize,
    visit: &'v mut dyn FnMut(&[u8], &[u8]),
}

impl<'a> Overlay<'a, '_> {
    /// The memtables' next key in the scan's order.
    fn next_key(&mut self) -> Option<&'a [u8]> {
        let reverse = self.reverse;
        let mut best: Option<&'a [u8]> = None;
        for head in &mut self.heads {
            if let Some(&(k, _)) = head.peek()
                && best.is_none_or(|b| comes_before(reverse, k, b))
            {
                best = Some(k);
            }
        }
        best
    }

    /// Visits the memtables' rows before `key` in the scan's order, or all that are left for
    /// `None`; `false` once a row past the limit is found.
    fn rows_before(&mut self, key: Option<&[u8]>) -> bool {
        while let Some(k) = self.next_key() {
            if key.is_some_and(|key| !comes_before(self.reverse, k, key)) {
                return true;
            }
            if !self.row(k, None) {
                return false;
            }
        }
        true
    }

    /// Lays the memtables over `base`, the runs' value of `key`, and visits the row if it is
    /// live and in the range; `false` if it is a row past the limit.
    fn row(&mut self, key: &[u8], base: Option<Vec<u8>>) -> bool {
        let mut value: Option<std::borrow::Cow<'a, [u8]>> = base.map(std::borrow::Cow::Owned);
        for (head, cuts) in self.heads.iter_mut().zip(&self.cuts) {
            if spans_cover(cuts, key) {
                value = None;
            }
            if head.peek().is_some_and(|&(k, _)| k == key) {
                let (_, raw) = head.next().expect("peeked");
                if let Some(entry) = MemEntryRef::decode(raw) {
                    match entry {
                        MemEntryRef::Put(v) => value = Some(std::borrow::Cow::Borrowed(v)),
                        MemEntryRef::Delete => value = None,
                        MemEntryRef::Add(delta) => {
                            let mut sum = [0i128; 4];
                            if let Some(old) = &value {
                                erase::fold_counter(&mut sum, self.lanes, old);
                            }
                            erase::fold_counter(&mut sum, self.lanes, delta);
                            value = Some(std::borrow::Cow::Owned(erase::encode_counter(
                                &sum, self.lanes,
                            )));
                        }
                    }
                }
            }
        }
        let (Some(value), Some(user_key)) = (value, key.get(2..)) else {
            return true;
        };
        if !self.range.contains(user_key) {
            return true;
        }
        if self.emitted == self.limit {
            return false;
        }
        (self.visit)(user_key, &value);
        self.emitted += 1;
        true
    }
}

/// Whether `a` comes before `b` in a scan in descending order if `reverse`, else ascending.
fn comes_before(reverse: bool, a: &[u8], b: &[u8]) -> bool {
    if reverse { a > b } else { a < b }
}

/// Exclusive upper key covering every possible key belonging to `table` (`None` for `u16::MAX`).
fn table_end_key(table: TableId) -> Option<Vec<u8>> {
    table
        .0
        .checked_add(1)
        .map(|next| next.to_be_bytes().to_vec())
}

/// Builds fixed [`Settings`] from application `tables` layered onto `base` (block size, table
/// bytes, snapshot_every, tier ratio, piece bytes, parity, rule version).
pub fn settings_for_tables(tables: &[TableSpec], mut base: Settings) -> Settings {
    let mut ts: Vec<TableSettings> = tables
        .iter()
        .map(|spec| TableSettings {
            id: spec.id.0,
            bits: spec.filter_bits,
            kind: spec.lanes() as u8,
            appended: spec.appended,
        })
        .collect();
    ts.sort_by_key(|t| t.id);
    ts.dedup_by_key(|t| t.id);
    base.tables = ts;
    base
}

const MEM_TAG_PUT: u8 = 1;
const MEM_TAG_DELETE: u8 = 2;
const MEM_TAG_ADD: u8 = 3;

/// Borrowed view of one point entry stored inside a [`MemTable`]'s copy-on-write [`Tree`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum MemEntryRef<'a> {
    Put(&'a [u8]),
    Delete,
    Add(&'a [u8]),
}

impl<'a> MemEntryRef<'a> {
    #[inline]
    pub(crate) fn decode(raw: &'a [u8]) -> Option<Self> {
        let (&tag, body) = raw.split_first()?;
        match tag {
            MEM_TAG_PUT => Some(Self::Put(body)),
            MEM_TAG_DELETE => Some(Self::Delete),
            MEM_TAG_ADD => Some(Self::Add(body)),
            _ => None,
        }
    }
}

/// Mutable/snapshotable ordered in-memory table backed by [`Tree`]'s reference-counted
/// copy-on-write nodes, preserving puts, tombstones, counter operands, and coalesced range
/// deletions with `O(1)` structural-sharing snapshots on publish.
///
/// Within one table (as within one run file), each key holds at most one point entry, and any
/// point entry is newer than any range deletion covering it.
#[derive(Clone, Default)]
pub(crate) struct MemTable {
    entries: Tree,
    ranges: Arc<[(Vec<u8>, Vec<u8>)]>,
    range_logical_bytes: u64,
    logical_bytes: u64,
    first_position: Option<u64>,
    last_position: u64,
}

impl fmt::Debug for MemTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemTable")
            .field("entry_count", &self.entries.len())
            .field("ranges", &self.ranges)
            .field("logical_bytes", &self.logical_bytes)
            .field("first_position", &self.first_position)
            .field("last_position", &self.last_position)
            .finish()
    }
}

impl MemTable {
    fn is_empty(&self) -> bool {
        self.entries.len() == 0 && self.ranges.is_empty()
    }

    fn note_position(&mut self, lsn: u64) {
        if self.first_position.is_none() {
            self.first_position = Some(lsn);
        }
        self.last_position = self.last_position.max(lsn);
    }

    #[inline]
    fn recompute_logical_bytes(&mut self) {
        let entry_bytes = self.entries.bytes().saturating_sub(self.entries.len()) as u64;
        self.logical_bytes = entry_bytes.saturating_add(self.range_logical_bytes);
    }

    fn put(&mut self, ikey: &[u8], value: &[u8], scratch: &mut Vec<u8>) {
        scratch.clear();
        scratch.reserve(1 + value.len());
        scratch.push(MEM_TAG_PUT);
        scratch.extend_from_slice(value);
        let mut ledger = Ledger::default();
        self.entries.put(ikey, scratch, &mut ledger);
        self.recompute_logical_bytes();
    }

    fn delete(&mut self, ikey: &[u8]) {
        let mut ledger = Ledger::default();
        self.entries.put(ikey, &[MEM_TAG_DELETE], &mut ledger);
        self.recompute_logical_bytes();
    }

    fn delete_range(&mut self, from: Vec<u8>, to: Vec<u8>) {
        if from >= to {
            return;
        }
        // Remove existing older point entries covered by `[from, to)` in O(log N) so that only
        // later writes inside this same table can sit above the range deletion.
        let mut ledger = Ledger::default();
        self.entries.delete_range(&from, &to, &mut ledger);
        self.range_logical_bytes = self
            .range_logical_bytes
            .saturating_add(from.len() as u64)
            .saturating_add(to.len() as u64);
        let mut all: Vec<(Vec<u8>, Vec<u8>)> = self.ranges.iter().cloned().collect();
        all.push((from, to));
        self.ranges = Arc::from(erase::coalesce(all));
        self.recompute_logical_bytes();
    }

    fn add(&mut self, ikey: &[u8], lanes: usize, delta: &[i128], scratch: &mut Vec<u8>) {
        let (tag, mut buf) = match self.get(ikey) {
            Some(MemEntryRef::Put(v)) => (MEM_TAG_PUT, v.to_vec()),
            Some(MemEntryRef::Add(v)) => (MEM_TAG_ADD, v.to_vec()),
            // Delete cleared older layers; adding atop it becomes a Put so older adds are never
            // folded across the tombstone.
            Some(MemEntryRef::Delete) => (MEM_TAG_PUT, Vec::with_capacity(lanes * 16)),
            None => (MEM_TAG_ADD, Vec::with_capacity(lanes * 16)),
        };
        counter_add(&mut buf, lanes, delta);
        scratch.clear();
        scratch.reserve(1 + buf.len());
        scratch.push(tag);
        scratch.extend_from_slice(&buf);
        let mut ledger = Ledger::default();
        self.entries.put(ikey, scratch, &mut ledger);
        self.recompute_logical_bytes();
    }

    pub(crate) fn deletes(&self, ikey: &[u8]) -> bool {
        erase::covers(&self.ranges, ikey)
    }

    pub(crate) fn get(&self, ikey: &[u8]) -> Option<MemEntryRef<'_>> {
        self.entries.get(ikey).and_then(MemEntryRef::decode)
    }

    pub(crate) fn seek_forward(&self, lower: &[u8]) -> crate::tree::TreeFwdCursor<'_> {
        self.entries.seek_forward(lower)
    }

    fn for_each_entry<E>(
        &self,
        mut f: impl FnMut(&[u8], MemEntryRef<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        for (k, raw) in self
            .entries
            .iter_range(Bound::Unbounded, Bound::Unbounded, false)
        {
            if let Some(entry) = MemEntryRef::decode(raw) {
                f(k, entry)?;
            }
        }
        Ok(())
    }
}

/// One frozen memtable awaiting its flush and read-back.
struct FrozenTable {
    boundary: u64,
    first_position: u64,
    last_position: u64,
    logical_bytes: u64,
    is_checkpoint: bool,
    small: Vec<u8>,
    table: Arc<MemTable>,
}

/// Thread-safe cache of already-verified [`Run`] metadata (footers, layouts, range deletions)
/// keyed by [`FileId`], allowing hot point lookups whose filter parts are pinned in [`BlockCache`]
/// to complete with zero disk opens or reads.
#[derive(Debug, Default)]
pub struct RunMetaCache {
    runs: Mutex<HashMap<FileId, Arc<Run>>>,
}

impl RunMetaCache {
    /// Creates an empty run metadata cache.
    pub fn new() -> RunMetaCache {
        RunMetaCache::default()
    }

    fn lock_runs(&self) -> MutexGuard<'_, HashMap<FileId, Arc<Run>>> {
        crate::cache::note_store_lock_acquisition();
        self.runs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Inserts an already-verified [`Run`] handle.
    pub fn insert(&self, run: Arc<Run>) {
        let id = run.footer().id;
        self.lock_runs().insert(id, run);
    }

    /// Inserts a [`Run`] built from verified parts.
    pub fn insert_parts(&self, footer: Footer, layout: Layout, ranges: Vec<(Vec<u8>, Vec<u8>)>) {
        self.insert(Arc::new(Run::from_parts(footer, layout, ranges)));
    }

    /// Fetches a cached [`Run`] without performing disk I/O.
    pub fn get(&self, id: FileId) -> Option<Arc<Run>> {
        self.lock_runs().get(&id).cloned()
    }

    /// Returns cached [`Run`] metadata or opens it from `dir` on a miss.
    pub fn get_or_open(
        &self,
        dir: &dyn Dir,
        meta: &FileMeta,
        settings: &Settings,
        reads: Reads,
    ) -> Result<Arc<Run>, RunError> {
        if let Some(r) = self.get(meta.id) {
            return Ok(r);
        }
        let file = dir.open(&meta.id.file_name()).map_err(RunError::Io)?;
        let len = file.len().map_err(RunError::Io)?;
        let bs = settings.block_size as usize;
        let blocks = FileBlocks::new(&*file, bs, reads);
        let run = Arc::new(Run::open(&blocks, meta.id, len, bs, settings.parity)?);
        self.insert(run.clone());
        Ok(run)
    }

    /// Removes metadata entries for unlinked run files.
    pub fn remove_many(&self, ids: &[FileId]) {
        if ids.is_empty() {
            return;
        }
        let mut map = self.lock_runs();
        for id in ids {
            map.remove(id);
        }
    }

    /// Computes total filter and index bytes declared by the footers of `live_ids`.
    pub fn declared_bytes_for(&self, live_ids: &BTreeSet<FileId>) -> u64 {
        let map = self.lock_runs();
        let mut total = 0u64;
        for id in live_ids {
            if let Some(run) = map.get(id) {
                let f = run.footer();
                total = total
                    .saturating_add(f.filter_bytes())
                    .saturating_add(f.index_bytes());
            }
        }
        total
    }

    /// Clones footers for every id in `live_ids` currently cached.
    pub fn footers_for(&self, live_ids: &BTreeSet<FileId>) -> Vec<Footer> {
        let map = self.lock_runs();
        live_ids
            .iter()
            .filter_map(|id| map.get(id).map(|r| r.footer().clone()))
            .collect()
    }
}

type WeakFilterPart = (u32, Weak<[u8]>, Arc<AtomicBool>);

/// Immutable per-run snapshot carried on [`DiskVersion`] so partition-thread direct reads
/// ([`DiskVersion::get_in_memory`]) probe verified footers, range deletions, and resident
/// filter parts without acquiring any [`Mutex`].
struct DirectRun {
    run: Arc<Run>,
    declared_filter_slots: usize,
    filter_parts: Box<[WeakFilterPart]>,
}

impl DirectRun {
    fn from_cache(run: Arc<Run>, cache: &BlockCache) -> Arc<DirectRun> {
        let footer = run.footer();
        let mut slots: Vec<u32> = footer.parts.iter().map(|p| p.slot).collect();
        slots.sort_unstable();
        slots.dedup();
        let declared_filter_slots = slots.len();
        let mut parts = Vec::with_capacity(declared_filter_slots);
        for slot in slots {
            if let Some((weak, asked)) = cache.weak_entry(footer.id, slot) {
                parts.push((slot, weak, asked));
            }
        }
        Arc::new(DirectRun {
            run,
            declared_filter_slots,
            filter_parts: parts.into_boxed_slice(),
        })
    }

    fn all_resident(&self) -> bool {
        self.filter_parts.len() == self.declared_filter_slots
            && self
                .filter_parts
                .iter()
                .all(|(_, w, _)| w.strong_count() > 0)
    }
}

fn build_direct_runs_map(
    live_ids: &BTreeSet<FileId>,
    meta_cache: &RunMetaCache,
    cache: &BlockCache,
) -> HashMap<FileId, Arc<DirectRun>> {
    let mut out = HashMap::with_capacity(live_ids.len());
    for &id in live_ids {
        if let Some(run) = meta_cache.get(id) {
            out.insert(id, DirectRun::from_cache(run, cache));
        }
    }
    out
}

/// Outcome of a grouped point lookup through [`DiskVersion::lookup_grouped`].
#[derive(Clone, Debug, Default)]
pub struct GroupedLookupOutcome {
    /// Resolved value if live (`None` when absent or deleted, or when obscured by a damaged file).
    pub value: Option<Vec<u8>>,
    /// True if a newer undamaged layer definitively answered the lookup (even if an older
    /// shadowed candidate was damaged).
    pub resolved: bool,
    /// Number of candidate run files consulted.
    pub candidates_checked: usize,
    /// Number of filter-part blocks fetched from disk during this lookup.
    pub parts_read: usize,
    /// Number of multi-range `Dir` calls issued to fetch missing filter parts.
    pub batches_issued: usize,
    /// Isolated damaged filter-part ranges discovered during the grouped read (to route through
    /// [`damage::handle_damaged_range`]).
    pub damaged: Vec<RangeDamage>,
}

/// Immutable published version of a [`DiskStore`] combining active and frozen memtable snapshots
/// with the installed [`RunList`].
pub struct DiskVersion {
    at: Lsn,
    tables: Arc<[TableSpec]>,
    settings: Arc<Settings>,
    active: Arc<MemTable>,
    frozen: Arc<[Arc<MemTable>]>,
    runs: Arc<RunList>,
    direct_runs: Arc<HashMap<FileId, Arc<DirectRun>>>,
    dir: Arc<dyn Dir>,
    reads: Reads,
    cache: Arc<BlockCache>,
    meta_cache: Arc<RunMetaCache>,
}

impl DiskVersion {
    /// Published log position.
    pub fn position(&self) -> Lsn {
        self.at
    }

    /// Installed run list visible at this version.
    pub fn runs(&self) -> &Arc<RunList> {
        &self.runs
    }

    /// Its store's handle on the shared block cache backing this version.
    pub fn cache(&self) -> &Arc<BlockCache> {
        &self.cache
    }

    /// Configured run block size in bytes.
    pub fn block_size(&self) -> usize {
        self.settings.block_size as usize
    }

    /// Required read buffer alignment in bytes for this version's read mode.
    pub fn read_align(&self) -> usize {
        match self.reads {
            Reads::Direct => self.dir.write_unit().max(1),
            Reads::ThroughCache => 1,
        }
    }

    pub(crate) fn tables(&self) -> &[TableSpec] {
        &self.tables
    }

    pub(crate) fn settings(&self) -> &Settings {
        &self.settings
    }

    pub(crate) fn dir(&self) -> &Arc<dyn Dir> {
        &self.dir
    }

    pub(crate) fn reads(&self) -> Reads {
        self.reads
    }

    pub(crate) fn meta_cache(&self) -> &Arc<RunMetaCache> {
        &self.meta_cache
    }

    /// Returns a clone of this immutable version reading run files through `dir`
    /// (for example an [`ExportAwareDir`](crate::reader::ExportAwareDir) that
    /// falls back between `exports/` hard links and the partition directory).
    pub fn with_dir(&self, dir: Arc<dyn Dir>) -> DiskVersion {
        DiskVersion {
            at: self.at,
            tables: self.tables.clone(),
            settings: self.settings.clone(),
            active: self.active.clone(),
            frozen: self.frozen.clone(),
            runs: self.runs.clone(),
            direct_runs: self.direct_runs.clone(),
            dir,
            reads: self.reads,
            cache: self.cache.clone(),
            meta_cache: self.meta_cache.clone(),
        }
    }

    /// Distinct `(FileId, byte_len)` pairs referenced by this version's
    /// installed [`RunList`], sorted by [`FileId`].
    pub fn file_sizes(&self) -> Vec<(FileId, u64)> {
        let mut by_id: BTreeMap<FileId, u64> = BTreeMap::new();
        for level in &self.runs.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => {
                        for f in &g.files {
                            by_id.entry(f.id).or_insert(f.len);
                        }
                    }
                    LevelSlot::Merging(m) => {
                        for g in &m.inputs {
                            for f in &g.files {
                                by_id.entry(f.id).or_insert(f.len);
                            }
                        }
                        for f in &m.outputs {
                            by_id.entry(f.id).or_insert(f.len);
                        }
                    }
                }
            }
        }
        by_id.into_iter().collect()
    }

    /// Inserts every distinct run [`FileId`] referenced by this version's [`RunList`] into `out`.
    pub fn extend_file_ids(&self, out: &mut BTreeSet<FileId>) {
        for level in &self.runs.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => {
                        for f in &g.files {
                            out.insert(f.id);
                        }
                    }
                    LevelSlot::Merging(m) => {
                        for g in &m.inputs {
                            for f in &g.files {
                                out.insert(f.id);
                            }
                        }
                        for f in &m.outputs {
                            out.insert(f.id);
                        }
                    }
                }
            }
        }
    }

    fn resolved_memtable_range(
        &self,
        table: TableId,
        range: &KeyRange<'_>,
    ) -> BTreeMap<Vec<u8>, Option<u64>> {
        let lo = match range.start() {
            Bound::Unbounded => Bound::Included(table.0.to_be_bytes().to_vec()),
            Bound::Included(k) => Bound::Included(encode_key(table, k)),
            Bound::Excluded(k) => Bound::Excluded(encode_key(table, k)),
        };
        let hi = match range.end() {
            Bound::Unbounded => match table_end_key(table) {
                Some(end) => Bound::Excluded(end),
                None => Bound::Unbounded,
            },
            Bound::Included(k) => Bound::Included(encode_key(table, k)),
            Bound::Excluded(k) => Bound::Excluded(encode_key(table, k)),
        };
        let empty = match (&lo, &hi) {
            (Bound::Included(a), Bound::Included(b)) => a > b,
            (Bound::Included(a) | Bound::Excluded(a), Bound::Included(b) | Bound::Excluded(b)) => {
                a >= b
            }
            _ => false,
        };
        let mut resolved: BTreeMap<Vec<u8>, Option<u64>> = BTreeMap::new();
        if empty {
            return resolved;
        }
        let mut newer_ranges: Vec<&[(Vec<u8>, Vec<u8>)]> = Vec::new();
        let lo_ref = match &lo {
            Bound::Included(v) => Bound::Included(v.as_slice()),
            Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        };
        let hi_ref = match &hi {
            Bound::Included(v) => Bound::Included(v.as_slice()),
            Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        };
        for mt in std::iter::once(&self.active).chain(self.frozen.iter()) {
            for (ikey, raw) in mt.entries.iter_range(lo_ref, hi_ref, false) {
                if resolved.contains_key(ikey) {
                    continue;
                }
                if newer_ranges.iter().any(|r| erase::covers(r, ikey)) {
                    resolved.insert(ikey.to_vec(), None);
                    continue;
                }
                let Some(entry) = MemEntryRef::decode(raw) else {
                    continue;
                };
                let live_len = match entry {
                    MemEntryRef::Put(v) | MemEntryRef::Add(v) => Some(v.len() as u64),
                    MemEntryRef::Delete => None,
                };
                resolved.insert(ikey.to_vec(), live_len);
            }
            if !mt.ranges.is_empty() {
                newer_ranges.push(&mt.ranges);
            }
        }
        resolved
    }

    /// Estimates `(rows, logical_user_bytes)` contributed by in-memory tables
    /// (`active` and `frozen`, newest-to-oldest) for `table` within forward `range`.
    pub(crate) fn memtable_estimate(&self, table: TableId, range: &KeyRange<'_>) -> (u64, u64) {
        let resolved = self.resolved_memtable_range(table, range);
        let mut rows = 0u64;
        let mut bytes = 0u64;
        for (ikey, vlen) in resolved {
            if let Some(vlen) = vlen {
                rows = rows.saturating_add(1);
                let klen = ikey.len().saturating_sub(2) as u64;
                bytes = bytes.saturating_add(klen).saturating_add(vlen);
            }
        }
        (rows, bytes)
    }

    /// Sorted live user keys in in-memory tables for `table` within forward `range`.
    pub(crate) fn memtable_keys(&self, table: TableId, range: &KeyRange<'_>) -> Vec<Vec<u8>> {
        let resolved = self.resolved_memtable_range(table, range);
        resolved
            .into_iter()
            .filter_map(|(ikey, vlen)| vlen.and_then(|_| ikey.get(2..).map(<[u8]>::to_vec)))
            .collect()
    }

    /// Builds a reusable [`crate::prefix_index::PrefixScan`] over this version's
    /// active/frozen memtables and installed run files (clipping active progressive
    /// merges at their cursor and reading blocks through `BlockCache::copy_into`
    /// and [`FileBlocks`], transparently decrypting [`DiskStoreSealing`] runs with
    /// zero per-block heap allocations).
    pub fn prefix_scan(&self) -> Result<crate::prefix_index::PrefixScan<'_>, StoreError> {
        let mut scan = crate::prefix_index::PrefixScan::new().with_settings(&self.settings);
        scan.push_disk_memtable(&self.active);
        for mt in self.frozen.iter() {
            scan.push_disk_memtable(mt);
        }
        let bs = self.settings.block_size as usize;
        let mut attach =
            |meta: &FileMeta, clip_start: Option<Vec<u8>>, clip_end: Option<Vec<u8>>| {
                let run = self
                    .meta_cache
                    .get_or_open(&*self.dir, meta, &self.settings, self.reads)
                    .map_err(run_err_to_store)?;
                let file = self.dir.open(&meta.id.file_name())?;
                let data_blocks = run.footer().data_blocks;
                let blocks = crate::prefix_index::OwnedRunBlocks::new(
                    file,
                    Arc::clone(&self.cache),
                    meta.id,
                    bs,
                    data_blocks,
                    self.reads,
                );
                scan.push_shared_run(run, blocks, clip_start, clip_end);
                Ok::<(), StoreError>(())
            };
        for level in &self.runs.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => {
                        for meta in &g.files {
                            attach(meta, None, None)?;
                        }
                    }
                    LevelSlot::Merging(m) => {
                        if let Some(c) = &m.cursor {
                            for meta in &m.outputs {
                                attach(meta, None, Some(c.clone()))?;
                            }
                        }
                        for g in &m.inputs {
                            for meta in &g.files {
                                attach(meta, m.cursor.clone(), None)?;
                            }
                        }
                    }
                }
            }
        }
        Ok(scan)
    }

    fn lanes_of(&self, table: TableId) -> usize {
        self.tables
            .binary_search_by_key(&table, |t| t.id)
            .ok()
            .map_or(0, |i| self.tables[i].lanes())
    }

    /// Resolves `(table, key)` issuing all missing candidate filter-part reads together in
    /// bounded batches of at most [`MAX_READ_RANGES`] (20) ranges per call.
    ///
    /// Any single damaged or unreadable range is reported in [`GroupedLookupOutcome::damaged`]
    /// without discarding the other valid filter parts from the same batch.
    pub fn lookup_grouped(
        &self,
        table: TableId,
        key: &[u8],
        pool: &mut LoaderPool,
    ) -> Result<GroupedLookupOutcome, StoreError> {
        let ikey = encode_key(table, key);
        let lanes = self.lanes_of(table);
        let mut acc: Option<[i128; 4]> = None;

        // 1. Check active memtable, then frozen memtables newest-to-oldest.
        for mt in std::iter::once(&self.active).chain(self.frozen.iter()) {
            match mt.get(&ikey) {
                Some(MemEntryRef::Put(v)) => {
                    let out = if lanes > 0
                        && let Some(mut sum) = acc
                    {
                        erase::fold_counter(&mut sum, lanes, v);
                        erase::encode_counter(&sum, lanes)
                    } else {
                        v.to_vec()
                    };
                    return Ok(GroupedLookupOutcome {
                        value: Some(out),
                        resolved: true,
                        ..GroupedLookupOutcome::default()
                    });
                }
                Some(MemEntryRef::Delete) => {
                    return Ok(GroupedLookupOutcome {
                        value: acc.map(|sum| erase::encode_counter(&sum, lanes)),
                        resolved: true,
                        ..GroupedLookupOutcome::default()
                    });
                }
                Some(MemEntryRef::Add(v)) => {
                    let sum = acc.get_or_insert([0i128; 4]);
                    if lanes > 0 {
                        erase::fold_counter(sum, lanes, v);
                    }
                    if mt.deletes(&ikey) {
                        return Ok(GroupedLookupOutcome {
                            value: Some(erase::encode_counter(sum, lanes)),
                            resolved: true,
                            ..GroupedLookupOutcome::default()
                        });
                    }
                }
                None if mt.deletes(&ikey) => {
                    return Ok(GroupedLookupOutcome {
                        value: acc.map(|sum| erase::encode_counter(&sum, lanes)),
                        resolved: true,
                        ..GroupedLookupOutcome::default()
                    });
                }
                None => {}
            }
        }

        // 2. Collect candidate run files and queue every uncached filter part together.
        let candidates = self.runs.candidate_files(&ikey);
        if candidates.is_empty() {
            return Ok(GroupedLookupOutcome {
                value: acc.map(|sum| erase::encode_counter(&sum, lanes)),
                resolved: true,
                ..GroupedLookupOutcome::default()
            });
        }

        let mut opened_runs: Vec<(&FileMeta, Arc<Run>)> = Vec::with_capacity(candidates.len());
        let mut missing_parts: Vec<PartReadReq> = Vec::new();
        for meta in &candidates {
            let run = self
                .meta_cache
                .get_or_open(&*self.dir, meta, &self.settings, self.reads)
                .map_err(run_err_to_store)?;
            if let Some(req) = filter_part_req_for_key(&run, table.0, &ikey)
                && !self.cache.holds(req.file, req.slot)
            {
                missing_parts.push(req);
            }
            opened_runs.push((meta, run));
        }

        let mut outcome = GroupedLookupOutcome::default();
        let mut damaged_files: BTreeSet<FileId> = BTreeSet::new();
        if !missing_parts.is_empty() {
            let grouped = damage::read_parts_grouped(
                &*self.dir,
                &missing_parts,
                pool,
                self.reads,
                Some(&self.cache),
            )?;
            outcome.batches_issued = grouped.batches_issued;
            outcome.parts_read = grouped.blocks.len();
            for d in &grouped.damaged {
                damaged_files.insert(d.file);
            }
            outcome.damaged = grouped.damaged;
        }

        // 3. Evaluate candidates newest-to-oldest using the now-cached filter parts.
        let hash = filter::key_hash(&ikey);
        let bs = self.settings.block_size as usize;
        let mut hit_damaged = false;
        for (meta, run) in opened_runs {
            outcome.candidates_checked += 1;
            if damaged_files.contains(&meta.id) {
                hit_damaged = true;
                break;
            }
            // A held part counts only when its trailer carries the checksum the footer names;
            // otherwise the lookup below reads it again.
            if let Some(req) = filter_part_req_for_key(&run, table.0, &ikey)
                && let Some(part_bytes) = self.cache.get(Class::Part, req.file, req.slot)
                && block::trailer_crc(&part_bytes) == req.expected_crc
            {
                let part = FilterPart::body(&part_bytes)
                    .map_err(|e| StoreError::Corrupt(e.to_string()))?;
                if !part.may_contain(hash) {
                    if run.deletes(&ikey) && !hit_damaged {
                        outcome.value = acc.map(|sum| erase::encode_counter(&sum, lanes));
                        outcome.resolved = true;
                        return Ok(outcome);
                    }
                    continue;
                }
            }
            let file = self.dir.open(&meta.id.file_name())?;
            let blocks = FileBlocks::new(&*file, bs, self.reads);
            let found = run
                .get(&blocks, Some(&self.cache), &ikey)
                .map_err(run_err_to_store)?;
            match found {
                Found::Entry { op: Op::Put, value } => {
                    if !hit_damaged {
                        let out = if lanes > 0
                            && let Some(mut sum) = acc
                        {
                            erase::fold_counter(&mut sum, lanes, &value);
                            erase::encode_counter(&sum, lanes)
                        } else {
                            value
                        };
                        outcome.value = Some(out);
                        outcome.resolved = true;
                        return Ok(outcome);
                    }
                }
                Found::Entry { op: Op::Delete, .. } | Found::Deleted => {
                    if !hit_damaged {
                        outcome.value = acc.map(|sum| erase::encode_counter(&sum, lanes));
                        outcome.resolved = true;
                        return Ok(outcome);
                    }
                }
                Found::Entry { op: Op::Add, value } => {
                    if !hit_damaged {
                        let sum = acc.get_or_insert([0i128; 4]);
                        if lanes > 0 {
                            erase::fold_counter(sum, lanes, &value);
                        }
                        if run.deletes(&ikey) {
                            outcome.value = Some(erase::encode_counter(sum, lanes));
                            outcome.resolved = true;
                            return Ok(outcome);
                        }
                    }
                }
                Found::Absent => {}
            }
        }

        if !hit_damaged {
            outcome.value = acc.map(|sum| erase::encode_counter(&sum, lanes));
            outcome.resolved = true;
        }
        Ok(outcome)
    }
}

fn filter_part_req_for_key(run: &Run, table: u16, ikey: &[u8]) -> Option<PartReadReq> {
    let footer = run.footer();
    let t_idx = footer
        .tables
        .binary_search_by_key(&table, |t| t.table)
        .ok()?;
    let tr = &footer.tables[t_idx];
    if tr.entries == 0 || ikey < tr.first_key.as_slice() || ikey > tr.last_key.as_slice() {
        return None;
    }
    let parts = &footer.parts;
    let from = parts.partition_point(|p| p.table < table);
    let to = parts.partition_point(|p| p.table <= table);
    if from >= to {
        return None;
    }
    let idx = from + parts[from..to].partition_point(|p| p.last_key.as_slice() < ikey);
    if idx == to || ikey < parts[idx].first_key.as_slice() {
        return None;
    }
    let p = &parts[idx];
    Some(PartReadReq {
        file: footer.id,
        slot: p.slot,
        expected_crc: p.crc,
        expected_kind: BlockKind::Filter,
    })
}

impl StateVersion for DiskVersion {
    fn position(&self) -> Lsn {
        self.at
    }

    fn kept(&self, older: Lsn) -> u64 {
        if older >= self.at {
            return 0;
        }
        let frozen_bytes: u64 = self.frozen.iter().map(|t| t.logical_bytes).sum();
        self.active.logical_bytes.saturating_add(frozen_bytes)
    }

    fn get_in_memory(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        let _no_locks = crate::cache::forbid_store_locks();

        let mut key_buf = [0u8; crate::format::KEY_MAX];
        let Some(ikey_len) = key.len().checked_add(2) else {
            return Err(NotLoaded);
        };
        if ikey_len > key_buf.len() {
            return Err(NotLoaded);
        }
        key_buf[0..2].copy_from_slice(&table.0.to_be_bytes());
        key_buf[2..ikey_len].copy_from_slice(key);
        let ikey = &key_buf[..ikey_len];

        for mt in std::iter::once(&self.active).chain(self.frozen.iter()) {
            match mt.get(ikey) {
                Some(MemEntryRef::Put(v)) => return Ok(Some(v)),
                Some(MemEntryRef::Delete) => return Ok(None),
                Some(MemEntryRef::Add(v)) => {
                    if mt.deletes(ikey) {
                        return Ok(Some(v));
                    }
                    // Counter operand may fold over older layers; defer to `get()`.
                    return Err(NotLoaded);
                }
                None if mt.deletes(ikey) => return Ok(None),
                None => {}
            }
        }
        let hash = filter::key_hash(ikey);
        let mut result: Result<Option<&[u8]>, NotLoaded> = Ok(None);
        self.runs.for_each_candidate_file(ikey, |meta| {
            let Some(direct) = self.direct_runs.get(&meta.id) else {
                result = Err(NotLoaded);
                return false;
            };
            let run = &direct.run;
            let footer = run.footer();
            let Ok(t_idx) = footer.tables.binary_search_by_key(&table.0, |t| t.table) else {
                return true;
            };
            let tr = &footer.tables[t_idx];
            if ikey < tr.first_key.as_slice() || ikey > tr.last_key.as_slice() {
                return true;
            }
            if tr.entries == 0 {
                if run.deletes(ikey) {
                    result = Ok(None);
                    return false;
                }
                return true;
            }
            let parts = &footer.parts;
            let from = parts.partition_point(|p| p.table < table.0);
            let to = parts.partition_point(|p| p.table <= table.0);
            if from >= to {
                // Table declared with 0 filter bits: cannot prove absence without disk.
                result = Err(NotLoaded);
                return false;
            }
            let idx = from + parts[from..to].partition_point(|p| p.last_key.as_slice() < ikey);
            if idx == to || ikey < parts[idx].first_key.as_slice() {
                if run.deletes(ikey) {
                    result = Ok(None);
                    return false;
                }
                return true;
            }
            let p = &parts[idx];
            let part = match direct
                .filter_parts
                .binary_search_by_key(&p.slot, |(slot, _, _)| *slot)
                .ok()
                .and_then(|pos| {
                    let (_, weak, asked) = &direct.filter_parts[pos];
                    weak.upgrade().inspect(|_| {
                        asked.store(true, Ordering::Relaxed);
                    })
                }) {
                Some(bytes) => {
                    self.cache.note_direct_part_probe(footer.id, p.slot, true);
                    bytes
                }
                None => {
                    self.cache.note_direct_part_probe(footer.id, p.slot, false);
                    result = Err(NotLoaded);
                    return false;
                }
            };
            // A held part whose trailer does not carry the checksum the footer names is not
            // this file's: the load reads it again.
            if block::trailer_crc(&part) != p.crc {
                result = Err(NotLoaded);
                return false;
            }
            let Ok(fp) = FilterPart::body(&part) else {
                result = Err(NotLoaded);
                return false;
            };
            if fp.may_contain(hash) {
                result = Err(NotLoaded);
                return false;
            }
            if run.deletes(ikey) {
                result = Ok(None);
                return false;
            }
            true
        });
        result
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError> {
        let align = match self.reads {
            Reads::Direct => self.dir.write_unit().max(1),
            Reads::ThroughCache => 1,
        };
        let mut pool = LoaderPool::new(self.settings.block_size as usize, align);
        let res = self.lookup_grouped(table, key, &mut pool)?;
        if !res.resolved {
            let msg = match res.damaged.first() {
                Some(d) => format!(
                    "damaged filter part in file {} block {}: {}",
                    d.file, d.slot, d.reason
                ),
                None => "lookup could not resolve due to damaged range".to_string(),
            };
            return Err(StoreError::Corrupt(msg));
        }
        match res.value {
            Some(v) => {
                out.extend_from_slice(&v);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        let prefix = table.0.to_be_bytes();
        let lo = match range.start() {
            Bound::Included(k) | Bound::Excluded(k) => encode_key(table, k),
            Bound::Unbounded => prefix.to_vec(),
        };
        // An included end ends the scan at the first key after it.
        let hi = match range.end() {
            Bound::Excluded(k) => Some(encode_key(table, k)),
            Bound::Included(k) => {
                let mut end = encode_key(table, k);
                end.push(0);
                Some(end)
            }
            Bound::Unbounded => table_end_key(table),
        };
        if hi.as_deref().is_some_and(|h| lo.as_slice() >= h) {
            return Ok(true);
        }
        let reverse = range.is_reverse();
        // The memtables oldest first, each read only inside [lo, hi).
        let layers: Vec<&MemTable> = self
            .frozen
            .iter()
            .rev()
            .chain(std::iter::once(&self.active))
            .map(|mt| &**mt)
            .collect();
        let span = (
            Bound::Included(lo.as_slice()),
            hi.as_deref().map_or(Bound::Unbounded, Bound::Excluded),
        );
        let mut overlay = Overlay {
            reverse,
            lanes: self.lanes_of(table),
            range,
            heads: layers
                .iter()
                .map(|mt| mt.entries.iter_range(span.0, span.1, reverse).peekable())
                .collect(),
            cuts: layers
                .iter()
                .map(|mt| {
                    merge_spans(
                        mt.ranges
                            .iter()
                            .filter_map(|(s, e)| {
                                let s = s.max(&lo).clone();
                                let e = match &hi {
                                    Some(h) => e.min(h).clone(),
                                    None => e.clone(),
                                };
                                (s < e).then_some((s, e))
                            })
                            .collect(),
                    )
                })
                .collect(),
            limit,
            emitted: 0,
            visit,
        };
        let source = CachedRunSource {
            dir: &*self.dir,
            settings: &self.settings,
            reads: self.reads,
            cache: &self.cache,
            meta: &self.meta_cache,
        };
        let complete = self
            .runs
            .scan(
                &source,
                &self.settings,
                &lo,
                hi.as_deref(),
                reverse,
                &mut |k, v| {
                    if k.len() < 2 || k[..2] != prefix {
                        return true;
                    }
                    overlay.rows_before(Some(k.as_slice())) && overlay.row(&k, Some(v))
                },
            )
            .map_err(run_err_to_store)?;
        Ok(complete && overlay.rows_before(None))
    }
}

/// One step outcome of [`PinnedPrefetcher::step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefetchStep {
    /// All queued parts were loaded or skipped, or the pinned cache half reached capacity.
    Done {
        /// True if prefetch stopped early because the pinned half is full.
        pinned_full: bool,
    },
    /// Rate limiter (`<= 64 MiB/s`) asks the caller to wait this many nanoseconds.
    Wait(Nanos),
    /// One grouped batch (at most 20 ranges) finished.
    Loaded {
        /// Number of blocks admitted into the pinned half.
        blocks_loaded: usize,
        /// Bytes read from disk in this batch.
        bytes_read: u64,
        /// Isolated damaged blocks encountered during prefetch (caller routes to recovery).
        damaged: Vec<RangeDamage>,
    },
}

/// Background loader that warms the pinned half of [`BlockCache`] after a restart or after
/// installing a received checkpoint stream: index blocks first, then filter parts, newest
/// boundary first, in grouped reads of at most 20 ranges paced at `<= 64 MiB/s`.
#[derive(Debug)]
pub struct PinnedPrefetcher {
    queue: VecDeque<PartReadReq>,
    block_size: usize,
    pacer: Pacer,
    loaded_blocks: u64,
    bytes_read: u64,
    order_log: Vec<(FileId, u32, BlockKind)>,
}

impl PinnedPrefetcher {
    /// Builds a read-ahead queue from `footers`:
    /// 1. Every index block ordered newest boundary first (`boundary DESC`, `id DESC`, `slot ASC`).
    /// 2. Every filter part ordered newest boundary first (`boundary DESC`, `id DESC`, `slot ASC`).
    pub fn from_footers(footers: &[Footer], block_size: usize, rate_bps: u64) -> PinnedPrefetcher {
        let mut sorted: Vec<&Footer> = footers.iter().collect();
        sorted.sort_by(|a, b| {
            b.id.boundary()
                .cmp(&a.id.boundary())
                .then_with(|| b.id.cmp(&a.id))
        });

        let mut queue = VecDeque::new();
        for f in &sorted {
            for d in &f.index {
                queue.push_back(PartReadReq {
                    file: f.id,
                    slot: d.slot,
                    expected_crc: d.crc,
                    expected_kind: BlockKind::Index,
                });
            }
        }
        for f in &sorted {
            for p in &f.parts {
                queue.push_back(PartReadReq {
                    file: f.id,
                    slot: p.slot,
                    expected_crc: p.crc,
                    expected_kind: BlockKind::Filter,
                });
            }
        }
        PinnedPrefetcher {
            queue,
            block_size: block_size.max(1),
            pacer: Pacer::new(rate_bps),
            loaded_blocks: 0,
            bytes_read: 0,
            order_log: Vec::new(),
        }
    }

    /// Empty completed prefetcher.
    pub fn empty(block_size: usize, rate_bps: u64) -> PinnedPrefetcher {
        Self::from_footers(&[], block_size, rate_bps)
    }

    /// Remaining queued blocks not yet inspected.
    pub fn remaining(&self) -> usize {
        self.queue.len()
    }

    /// Total blocks admitted into the cache so far.
    pub fn loaded_blocks(&self) -> u64 {
        self.loaded_blocks
    }

    /// Total bytes read from disk so far.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Exact `(file, slot, kind)` sequence requested so far (newest boundary first, index before
    /// filter parts).
    pub fn loaded_order(&self) -> &[(FileId, u32, BlockKind)] {
        &self.order_log
    }

    /// Configured pace in bytes per second.
    pub fn rate_bps(&self) -> u64 {
        self.pacer.rate_bps()
    }

    /// Runs at most one grouped read batch of up to [`MAX_READ_RANGES`] uncached blocks at
    /// monotonic time `now_ns`, stopping early once the cache's pinned half cannot fit another
    /// block.
    pub fn step(
        &mut self,
        dir: &dyn Dir,
        cache: &BlockCache,
        pool: &mut LoaderPool,
        reads: Reads,
        now_ns: Nanos,
    ) -> io::Result<PrefetchStep> {
        if self.queue.is_empty() {
            return Ok(PrefetchStep::Done { pinned_full: false });
        }
        let bs = self.block_size as u64;
        let pinned_cap = cache.limit() / 2;
        let used = cache.stats().part_bytes;
        if used.saturating_add(bs) > pinned_cap {
            self.queue.clear();
            return Ok(PrefetchStep::Done { pinned_full: true });
        }
        let wait = self.pacer.wait_at(now_ns);
        if wait > 0 {
            return Ok(PrefetchStep::Wait(wait));
        }

        let room_blocks =
            usize::try_from(pinned_cap.saturating_sub(used) / bs).unwrap_or(MAX_READ_RANGES);
        let take_max = room_blocks.clamp(1, MAX_READ_RANGES);
        let mut batch = Vec::with_capacity(take_max);
        while batch.len() < take_max {
            let Some(req) = self.queue.pop_front() else {
                break;
            };
            if cache.holds(req.file, req.slot) {
                continue;
            }
            batch.push(req);
        }
        if batch.is_empty() {
            return Ok(PrefetchStep::Done { pinned_full: false });
        }
        for req in &batch {
            self.order_log.push((req.file, req.slot, req.expected_kind));
        }
        let res = damage::read_parts_grouped(dir, &batch, pool, reads, Some(cache))?;
        let blocks_loaded = res.blocks.len();
        self.loaded_blocks = self.loaded_blocks.saturating_add(blocks_loaded as u64);
        self.bytes_read = self.bytes_read.saturating_add(res.bytes_read);
        let _ = self.pacer.reserve(now_ns, res.bytes_read);
        Ok(PrefetchStep::Loaded {
            blocks_loaded,
            bytes_read: res.bytes_read,
            damaged: res.damaged,
        })
    }
}

/// Decision returned by [`AdmissionController::decide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// Admit the command immediately.
    Admit,
    /// Refuse with `Overloaded` due to runs owed back-pressure.
    Overloaded {
        /// Effective runs owed driving the refusal.
        runs_owed: u64,
        /// True when refusal happened during an active view-change merge hold on the device.
        during_hold: bool,
    },
}

/// Primary command admission controller driven by runs owed (`<= 2` free, `2..=l0_max` paced at
/// the slower store's rolling 8-boundary retire rate, `> l0_max` refused unless draining
/// inherited post-failover debt at half the local retire rate).
#[derive(Clone, Debug)]
pub struct AdmissionController {
    free_limit: u64,
    l0_max: u64,
    retired: VecDeque<(Nanos, u64)>,
    tokens: f64,
    burst_bytes: f64,
    last_refill_ns: Nanos,
    inherited_debt: bool,
    refused_total: u64,
    refused_during_hold: u64,
}

impl AdmissionController {
    /// Creates an admission controller with `l0_max` (default 4) and token bucket burst equal to
    /// `table_bytes.max(1)`.
    pub fn new(l0_max: u64, table_bytes: u64, start_ns: Nanos) -> AdmissionController {
        let burst = table_bytes.max(1) as f64;
        AdmissionController {
            free_limit: 2,
            l0_max: l0_max.max(2),
            retired: VecDeque::with_capacity(9),
            tokens: burst,
            burst_bytes: burst,
            last_refill_ns: start_ns,
            inherited_debt: false,
            refused_total: 0,
            refused_during_hold: 0,
        }
    }

    /// Marks whether this primary inherited more than `l0_max` runs owed on view change (admits
    /// at half its own retire rate until back at or below `l0_max`).
    pub fn set_inherited_debt(&mut self, inherited: bool) {
        self.inherited_debt = inherited;
    }

    /// Records that a boundary holding `logical_bytes` retired when `F` passed it at `now_ns`.
    pub fn record_retired(&mut self, now_ns: Nanos, logical_bytes: u64) {
        if self.retired.len() == 8 {
            self.retired.pop_front();
        }
        self.retired.push_back((now_ns, logical_bytes));
    }

    /// Rolling retire rate in bytes per second across up to the last eight retired boundaries.
    pub fn retire_rate_bps(&self) -> f64 {
        if self.retired.len() < 2 {
            return 0.0;
        }
        let (first_ns, _) = self.retired[0];
        let (last_ns, _) = self.retired[self.retired.len() - 1];
        let span_ns = last_ns.saturating_sub(first_ns);
        if span_ns == 0 {
            return 0.0;
        }
        let bytes: u64 = self
            .retired
            .iter()
            .skip(1)
            .map(|&(_, b)| b)
            .fold(0u64, u64::saturating_add);
        (bytes as f64) * 1_000_000_000.0 / (span_ns as f64)
    }

    /// Evaluates whether a command writing `cmd_bytes` is admitted or refused with `Overloaded`.
    pub fn decide(
        &mut self,
        now_ns: Nanos,
        own_runs_owed: u64,
        counted_backup_runs_owed: Option<u64>,
        backup_retire_rate_bps: Option<f64>,
        cmd_bytes: u64,
        device_held: bool,
    ) -> AdmissionDecision {
        let effective_owed = own_runs_owed.max(counted_backup_runs_owed.unwrap_or(0));
        if own_runs_owed <= self.l0_max {
            self.inherited_debt = false;
        }
        if effective_owed <= self.free_limit {
            self.tokens = self.burst_bytes;
            self.last_refill_ns = now_ns;
            return AdmissionDecision::Admit;
        }
        let own_rate = self.retire_rate_bps();
        let pace_rate = if self.inherited_debt && own_runs_owed > self.l0_max {
            own_rate * 0.5
        } else if effective_owed > self.l0_max {
            self.count_refusal(device_held);
            return AdmissionDecision::Overloaded {
                runs_owed: effective_owed,
                during_hold: device_held,
            };
        } else {
            match backup_retire_rate_bps {
                Some(br) => own_rate.min(br.max(0.0)),
                None => own_rate,
            }
        };

        let dt_ns = now_ns.saturating_sub(self.last_refill_ns);
        self.last_refill_ns = now_ns;
        if pace_rate > 0.0 && dt_ns > 0 {
            let add = pace_rate * (dt_ns as f64) / 1_000_000_000.0;
            self.tokens = (self.tokens + add).min(self.burst_bytes);
        }
        let need = cmd_bytes.max(1) as f64;
        if self.tokens >= need {
            self.tokens -= need;
            AdmissionDecision::Admit
        } else {
            self.count_refusal(device_held);
            AdmissionDecision::Overloaded {
                runs_owed: effective_owed,
                during_hold: device_held,
            }
        }
    }

    fn count_refusal(&mut self, device_held: bool) {
        self.refused_total = self.refused_total.saturating_add(1);
        if device_held {
            self.refused_during_hold = self.refused_during_hold.saturating_add(1);
        }
    }

    pub(crate) fn record_external_refusal(&mut self, device_held: bool) {
        self.count_refusal(device_held);
    }

    /// Total commands refused for runs owed.
    pub fn refused_total(&self) -> u64 {
        self.refused_total
    }

    /// Subset of refusals that occurred while a view-change hold paused merges on the device.
    pub fn refused_during_hold(&self) -> u64 {
        self.refused_during_hold
    }

    /// Configured soft admission limit (`l0_max`).
    pub fn l0_max(&self) -> u64 {
        self.l0_max
    }
}

/// Disk-space account helper reflecting old-count preservation while pre-shrink pieces drain
/// and `view_pool_bytes` sized from `min(B, L)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskAccount {
    /// Bytes reserved for in-flight piece outputs (`bound_threads * piece_bytes`).
    pub inflight_piece_bytes: u64,
    /// Bytes reserved for early-finished pieces awaiting lower pieces (`bound_threads * piece_bytes`).
    pub held_piece_bytes: u64,
    /// Shared per-device view pool (`30 s * pace`, ~14.0 GiB per GB/s of `min(B, L)`).
    pub view_pool_bytes: u64,
    /// Space reserved exclusively for the log (`log_reserve`).
    pub log_reserve_bytes: u64,
}

impl DiskAccount {
    /// Computes the device's disk account using `bound_threads` (which remains at the old count
    /// until pre-shrink pieces install), `piece_bytes`, `effective_rate_bps` (`min(B, L)`), and
    /// `log_reserve_bytes`.
    pub fn compute(
        bound_threads: usize,
        piece_bytes: u64,
        effective_rate_bps: u64,
        log_reserve_bytes: u64,
    ) -> DiskAccount {
        let per_bound = (bound_threads as u64).saturating_mul(piece_bytes);
        DiskAccount {
            inflight_piece_bytes: per_bound,
            held_piece_bytes: per_bound,
            view_pool_bytes: merge::default_view_pool_bytes(effective_rate_bps),
            log_reserve_bytes,
        }
    }
}

/// Configuration for opening a [`DiskStore`].
#[derive(Clone, Debug)]
pub struct DiskStoreConfig {
    /// Fixed format settings (block size, table bytes, snapshot_every, tier ratio, piece bytes,
    /// parity, rule version). Table entries are populated from `tables` if left empty.
    pub settings: Settings,
    /// Maximum frozen memtables waiting to flush before `must_wait()` becomes true (default 2).
    pub frozen_max: usize,
    /// Soft admission threshold on runs owed (default 4).
    pub l0_max: u64,
    /// Hard standby wait threshold on runs owed (default 16).
    pub l0_hard: u64,
    /// Optional operator-stated device bandwidth `B` in bytes per second.
    pub stated_device_rate: Option<u64>,
    /// Optional explicit override for merge thread count.
    pub explicit_merge_threads: Option<usize>,
    /// Policy for running the background rate measurement under a provisional `B`.
    pub device_measure: DeviceMeasureMode,
    /// Measurement configuration used for background full runs.
    pub measure_config: MeasureConfig,
    /// Development/test setting allowing reads and read-backs through the page cache.
    pub read_back_through_cache: bool,
    /// Optional fixed block cache size override (`None` follows `max(1 GiB, 2 * footers)`).
    pub block_cache_bytes: Option<u64>,
    /// Upper bound given to the block cache by the node's memory account.
    pub cache_account_bytes: u64,
    /// Number of shards when creating an unshared block cache.
    pub cache_shards: usize,
    /// Background read-ahead rate for the pinned cache half after restart (default 64 MiB/s).
    pub prefetch_rate_bps: u64,
    /// Free disk reserve dedicated to the log (default 4 GiB).
    pub log_reserve_bytes: u64,
    /// Whether this replica runs inside a replicated group (controls step 4 vs step 5 fallback).
    pub in_group: bool,
    /// Whether the log shares this store's device (for `store_device_bytes_written`).
    pub log_shares_device: bool,
    /// Whether `step()` executes local merge pieces inline when no external [`merge::MergePool`]
    /// drives them (default `true`).
    pub run_merges_in_step: bool,
    /// Adopt whole matching files already present on disk during replay (default `true`).
    pub adopt_existing: bool,
}

impl Default for DiskStoreConfig {
    fn default() -> DiskStoreConfig {
        DiskStoreConfig {
            settings: Settings::default(),
            frozen_max: DEFAULT_FROZEN_MAX,
            l0_max: DEFAULT_L0_MAX,
            l0_hard: DEFAULT_L0_HARD,
            stated_device_rate: None,
            explicit_merge_threads: None,
            device_measure: DeviceMeasureMode::Background,
            measure_config: MeasureConfig::full_default(Reads::Direct),
            read_back_through_cache: false,
            block_cache_bytes: None,
            cache_account_bytes: u64::MAX,
            cache_shards: DEFAULT_CACHE_SHARDS,
            prefetch_rate_bps: DEFAULT_PREFETCH_RATE_BPS,
            log_reserve_bytes: DEFAULT_LOG_RESERVE_BYTES,
            in_group: false,
            log_shares_device: true,
            run_merges_in_step: true,
            adopt_existing: true,
        }
    }
}

impl DiskStoreConfig {
    /// Effective [`Reads`] mode (`Direct` unless `read_back_through_cache` is enabled).
    pub fn reads(&self) -> Reads {
        if self.read_back_through_cache {
            Reads::ThroughCache
        } else {
            Reads::Direct
        }
    }
}

/// Errors returned by [`DiskStore::open`].
#[derive(Debug)]
pub enum DiskOpenError {
    /// Device record persistence failed with an I/O error.
    DeviceRecordIo(io::Error),
    /// Startup recovery ladder refused or could not recover the partition.
    Ladder(LadderError),
}

impl fmt::Display for DiskOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiskOpenError::DeviceRecordIo(e) => write!(f, "device record I/O error: {e}"),
            DiskOpenError::Ladder(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DiskOpenError {}

/// Outcome of flushing one frozen memtable via [`DiskStore::flush_next`].
#[derive(Clone, Debug)]
pub struct FlushStepOutcome {
    /// Boundary number closed by this flush (1-based).
    pub boundary: u64,
    /// Last log position included in the flush.
    pub position: u64,
    /// Flushed level-0 file id, or `None` for an empty checkpoint boundary.
    pub file: Option<FileId>,
    /// True if an identical file already whole on disk was adopted instead of rewritten.
    pub adopted: bool,
    /// Canonical intent file written if this boundary was a checkpoint planned immediately.
    pub intent_written: Option<String>,
    /// Checkpoint seals persisted and read back during this flush.
    pub seals_counted: Vec<CountedSealOutcome>,
    /// Newly planned merge/erase pieces queued by this boundary.
    pub newly_planned: usize,
    /// Updated block cache byte limit after following live footers.
    pub cache_limit: u64,
}

/// Outcome of completing and installing one merge piece.
#[derive(Clone, Debug)]
pub struct PieceStepOutcome {
    /// True if this piece finished ahead of a lower piece and is held aside awaiting install.
    pub held: bool,
    /// Number of pieces installed into the live list (including drained held pieces).
    pub installed_count: usize,
    /// Intent file names newly written when paused checkpoint boundaries finished planning.
    pub intents_written: Vec<String>,
    /// Seals persisted and read back because `F` advanced.
    pub seals_counted: Vec<CountedSealOutcome>,
    /// Newly planned follow-up pieces queued.
    pub newly_planned: usize,
    /// Updated block cache byte limit after following live footers.
    pub cache_limit: u64,
}

/// Thread-safe registry of per-partition declared filter and index bytes so
/// multiple [`DiskStore`] partitions sharing one [`BlockCache`] always size
/// the shared cache from the summed node-wide declared bytes rather than a
/// single partition overwriting the limit with only its own footers.
///
/// Entries are tagged with a monotonic generation token so dropping an older
/// [`DiskStore`] handle after a partition reopen or tracker replacement cannot
/// remove or overwrite the newer registration, and `*_and_follow` helpers call
/// [`BlockCache::follow`] while holding the partition map mutex so concurrent
/// updates never apply out of order.
#[derive(Debug, Default)]
pub struct SharedCacheTracker {
    next_gen: AtomicU64,
    by_partition: Mutex<BTreeMap<u32, (u64, u64)>>,
}

impl SharedCacheTracker {
    /// Creates an empty shared-cache declared-bytes tracker.
    pub fn new() -> SharedCacheTracker {
        SharedCacheTracker::default()
    }

    fn alloc_gen(&self) -> u64 {
        self.next_gen
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    fn sum_declared(map: &BTreeMap<u32, (u64, u64)>) -> u64 {
        map.values()
            .fold(0u64, |acc, &(_, v)| acc.saturating_add(v))
    }

    /// Registers `partition` with a fresh generation token and `declared` bytes,
    /// returning `(generation, total_declared)`.
    pub fn register(&self, partition: u32, declared: u64) -> (u64, u64) {
        let generation = self.alloc_gen();
        let mut guard = self
            .by_partition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(partition, (generation, declared));
        (generation, Self::sum_declared(&guard))
    }

    /// Atomically registers `partition` with a fresh generation token and updates
    /// `cache` via [`BlockCache::follow`] while holding the tracker lock,
    /// returning `(generation, cache_limit)`.
    pub fn register_and_follow(
        &self,
        partition: u32,
        declared: u64,
        cache: &BlockCache,
        set: Option<u64>,
        account: u64,
    ) -> (u64, u64) {
        let generation = self.alloc_gen();
        let mut guard = self
            .by_partition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(partition, (generation, declared));
        let total = Self::sum_declared(&guard);
        let limit = cache.follow(total, set, account);
        (generation, limit)
    }

    /// Updates `declared` for `partition` only if its stored generation matches
    /// `generation`, then invokes [`BlockCache::follow`] under the tracker lock
    /// and returns the resulting cache limit.
    pub fn update_gen_and_follow(
        &self,
        partition: u32,
        generation: u64,
        declared: u64,
        cache: &BlockCache,
        set: Option<u64>,
        account: u64,
    ) -> u64 {
        let mut guard = self
            .by_partition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.get_mut(&partition)
            && slot.0 == generation
        {
            slot.1 = declared;
        }
        let total = Self::sum_declared(&guard);
        cache.follow(total, set, account)
    }

    /// Removes `partition` only if its stored generation equals `generation`,
    /// returning `(removed, remaining_declared)`.
    pub fn remove_gen(&self, partition: u32, generation: u64) -> (bool, u64) {
        let mut guard = self
            .by_partition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = if guard
            .get(&partition)
            .is_some_and(|&(stored, _)| stored == generation)
        {
            guard.remove(&partition);
            true
        } else {
            false
        };
        (removed, Self::sum_declared(&guard))
    }

    /// Removes `partition` only if its stored generation equals `generation`,
    /// updating `cache` via [`BlockCache::follow`] under the tracker lock when
    /// removed, and returns the remaining declared byte sum.
    pub fn remove_gen_and_follow(
        &self,
        partition: u32,
        generation: u64,
        cache: &BlockCache,
        set: Option<u64>,
        account: u64,
    ) -> u64 {
        let mut guard = self
            .by_partition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = if guard
            .get(&partition)
            .is_some_and(|&(stored, _)| stored == generation)
        {
            guard.remove(&partition);
            true
        } else {
            false
        };
        let remaining = Self::sum_declared(&guard);
        if removed {
            let _ = cache.follow(remaining, set, account);
        }
        remaining
    }

    /// Records `declared` filter and index bytes for `partition` (assigning a
    /// fresh generation token) and returns the saturated sum across all
    /// currently registered partitions.
    pub fn update(&self, partition: u32, declared: u64) -> u64 {
        self.register(partition, declared).1
    }

    /// Unconditionally removes `partition` and returns the remaining saturated
    /// sum across still-registered partitions.
    pub fn remove(&self, partition: u32) -> u64 {
        let mut guard = self
            .by_partition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&partition);
        Self::sum_declared(&guard)
    }

    /// Returns the current saturated sum of declared filter and index bytes
    /// across all registered partitions.
    pub fn total_declared(&self) -> u64 {
        let guard = self
            .by_partition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::sum_declared(&guard)
    }
}

/// Health snapshot exported by [`DiskStore::health`].
#[derive(Clone, Debug)]
pub struct DiskStoreHealth {
    /// Active device record (`B`, source, provisional flag, `L`, `lowered_ms`, background bytes).
    pub device_record: DeviceRecord,
    /// Effective rate `min(B, L)` in bytes per second.
    pub effective_rate_bps: u64,
    /// Merge write pace (`min(B, L) / 2`) in bytes per second.
    pub write_rate_bps: u64,
    /// Target merge thread count from `min(B, L)` (or explicit override).
    pub target_merge_threads: usize,
    /// Default per-device `view_pool_bytes` (`30 s * pace`, ~14.0 GiB per GB/s).
    pub view_pool_bytes: u64,
    /// Runs owed (`latest_boundary - sealed_frontier`).
    pub runs_owed: u64,
    /// Newest boundary installed whole (`F`).
    pub sealed_frontier: u64,
    /// Log release floor (older kept seal position, or `0` while `< 2` seals are kept).
    pub floor: u64,
    /// Frozen memtables currently waiting to flush.
    pub frozen_tables: usize,
    /// Active `device_rate_binds` warning (stated `B` or lowered `L < B`, pace alone).
    pub device_rate_binds: Option<DeviceRateBindsWarning>,
    /// Active `device_rate_provisional_binds` warning (provisional `B`, pace or count).
    pub device_rate_provisional_binds: Option<ProvisionalRateBindsWarning>,
    /// Active `device_rate_low` warning (day's least counted window `< 0.8 * min(B, L)`).
    pub device_rate_low: Option<DeviceRateLowWarning>,
    /// Active `device_record_missing` warning (absent or corrupt record at startup).
    pub device_record_missing: Option<DeviceRecordMissing>,
    /// Count of loader-heavy windows voided (`device_windows_mixed`).
    pub device_windows_mixed: u64,
    /// Present when the block cache's pinned half cannot hold all declared filter & index bytes.
    pub filters_not_pinned: Option<NotPinned>,
    /// Tables marked `appended` whose merge cancellation rate exceeded 1%.
    pub appended_warnings: Vec<AppendedWarning>,
    /// Standing `.damage` marks on disk.
    pub damage_marks: Vec<DamageMark>,
    /// Total commands refused for runs owed.
    pub refused_total: u64,
    /// Commands refused while a view-change hold paused merges on the device.
    pub refused_during_hold: u64,
    /// Whole-device write counters (`store_device_bytes_written`, `log_device_bytes_written`).
    pub writes: DeviceWriteTotals,
    /// Reader views converted into hard-linked exports when the device view pool filled.
    pub views_made_exports: u64,
    /// Reader views revoked because the view pool or export budget could not retain them.
    pub views_revoked_for_budget: u64,
    /// True when opened with the development `read_back_through_cache` fallback.
    pub read_back_through_cache: bool,
    /// Non-`None` once a fatal write, sync, or read-back error stopped the store.
    pub stopped: Option<String>,
}

/// Disk-backed partition store implementing [`StateStore`].
pub struct DiskStore {
    dir: Arc<dyn Dir>,
    device_dir: Arc<dyn Dir>,
    specs: Vec<TableSpec>,
    tables_arc: Arc<[TableSpec]>,
    recorded: Option<Vec<TableSpec>>,
    settings: Arc<Settings>,
    config: DiskStoreConfig,
    clock: Arc<dyn Clock>,
    position: Lsn,
    last_checkpoint_bucket: u64,
    next_boundary: u64,
    changed: bool,
    boundary_requested: bool,
    pending_small: Vec<u8>,
    record_open: bool,
    active: MemTable,
    active_snap: Arc<MemTable>,
    frozen: VecDeque<FrozenTable>,
    frozen_snap: Arc<[Arc<MemTable>]>,
    key_scratch: Vec<u8>,
    val_scratch: Vec<u8>,
    boundary_bytes: BTreeMap<u64, u64>,
    levels: Levels,
    checkpoints: CheckpointManager,
    pending_pieces: VecDeque<PlannedPiece>,
    merges_stalled: bool,
    sweep_hold: SweepHold,
    /// Transfer pin leases backing `sweep_hold` when set by
    /// [`DiskStore::set_sweep_hold_for_leases`]; once every one has lapsed
    /// the hold is cleared on its own (#340). Empty for a hold set by
    /// [`DiskStore::set_sweep_hold`], which stays until replaced.
    sweep_hold_leases: BTreeSet<u64>,
    extra_pinned: BTreeSet<FileId>,
    reader_pinned: BTreeSet<FileId>,
    incoming_pinned: BTreeSet<FileId>,
    scrub_pinned: Arc<std::sync::Mutex<BTreeSet<FileId>>>,
    transfer_pins: Arc<TransferPinRegistry>,
    views_made_exports: u64,
    views_revoked_for_budget: u64,
    cache: Arc<BlockCache>,
    shared_cache_tracker: Option<(u32, u64, Arc<SharedCacheTracker>)>,
    meta_cache: Arc<RunMetaCache>,
    direct_runs: Arc<HashMap<FileId, Arc<DirectRun>>>,
    prefetcher: PinnedPrefetcher,
    prefetch_pool: LoaderPool,
    rate_monitor: DeviceRateMonitor,
    bg_measure: BackgroundMeasure,
    admission: AdmissionController,
    damage_tracker: DamageTracker,
    counters: Arc<DeviceCounters>,
    write_totals: DeviceWriteTotals,
    recovery_step: RecoveryStep,
    recovered_position: Lsn,
    recovered_small: Vec<u8>,
    repaired_on_open: Vec<(FileId, Vec<u32>)>,
    disk_free_bytes: Option<u64>,
    disk_free_manual: bool,
    full_flush_refusals: u64,
    full_piece_refusals: u64,
    stopped: Option<String>,
    named_staged: BTreeMap<(TableId, Vec<u8>), Option<Vec<u8>>>,
    journaling_record: bool,
    journal_rollback: Option<(Lsn, MemTable, bool, bool)>,
    journal_op_count: u32,
    journal_body_buf: Vec<u8>,
    journal_frame_buf: Vec<u8>,
    journal_file: Option<(Box<dyn zr_io::File>, u64)>,
    sealing: Option<DiskStoreSealing>,
    newest: Arc<DiskVersion>,
}

impl DiskStore {
    /// Opens or recovers a partition store in `dir` on a device whose `device` record lives in
    /// `device_dir`, allocating a private [`BlockCache`].
    pub fn open(
        dir: Arc<dyn Dir>,
        device_dir: Arc<dyn Dir>,
        tables: &[TableSpec],
        config: DiskStoreConfig,
        clock: Arc<dyn Clock>,
        wall_ms: u64,
    ) -> Result<DiskStore, DiskOpenError> {
        Self::open_with_sealing(dir, device_dir, tables, config, clock, wall_ms, None)
    }

    /// Opens or recovers a partition store in `dir` with an optional two-layer
    /// [`DiskStoreSealing`] configuration, allocating a private [`BlockCache`].
    pub fn open_with_sealing(
        dir: Arc<dyn Dir>,
        device_dir: Arc<dyn Dir>,
        tables: &[TableSpec],
        config: DiskStoreConfig,
        clock: Arc<dyn Clock>,
        wall_ms: u64,
        sealing: Option<DiskStoreSealing>,
    ) -> Result<DiskStore, DiskOpenError> {
        let initial_limit = config
            .block_cache_bytes
            .unwrap_or(cache::DEFAULT_LEAST)
            .min(config.cache_account_bytes);
        let block_cache = Arc::new(BlockCache::new(initial_limit, config.cache_shards));
        let counters = Arc::new(DeviceCounters::default());
        Self::open_with_shared_inner(
            dir,
            device_dir,
            tables,
            config,
            clock,
            wall_ms,
            block_cache,
            counters,
            None,
            sealing,
        )
    }

    /// Opens or recovers a partition store sharing an existing node-wide [`BlockCache`] and
    /// device-wide [`DeviceCounters`]. The store takes a handle of its own on the cache
    /// ([`BlockCache::for_store`]), so that it finds only its own blocks.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit dependency injection for runtime and simulator callers"
    )]
    pub fn open_with_shared(
        dir: Arc<dyn Dir>,
        device_dir: Arc<dyn Dir>,
        tables: &[TableSpec],
        config: DiskStoreConfig,
        clock: Arc<dyn Clock>,
        wall_ms: u64,
        block_cache: Arc<BlockCache>,
        counters: Arc<DeviceCounters>,
    ) -> Result<DiskStore, DiskOpenError> {
        Self::open_with_shared_inner(
            dir,
            device_dir,
            tables,
            config,
            clock,
            wall_ms,
            block_cache,
            counters,
            None,
            None,
        )
    }

    /// Opens or recovers a partition store sharing an existing node-wide [`BlockCache`],
    /// [`SharedCacheTracker`], and device-wide [`DeviceCounters`]. The store takes a handle of
    /// its own on the cache ([`BlockCache::for_store`]), so that it finds only its own blocks.
    ///
    /// Registers `partition`'s declared filter and index bytes into `cache_tracker` *before*
    /// calling [`BlockCache::follow`], so opening another partition on the same node never
    /// shrinks the shared cache below the combined declared bytes across partitions.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit dependency injection for multi-partition runtime callers"
    )]
    pub fn open_with_shared_tracked(
        dir: Arc<dyn Dir>,
        device_dir: Arc<dyn Dir>,
        tables: &[TableSpec],
        config: DiskStoreConfig,
        clock: Arc<dyn Clock>,
        wall_ms: u64,
        block_cache: Arc<BlockCache>,
        counters: Arc<DeviceCounters>,
        partition: u32,
        cache_tracker: Arc<SharedCacheTracker>,
    ) -> Result<DiskStore, DiskOpenError> {
        Self::open_with_shared_tracked_and_sealing(
            dir,
            device_dir,
            tables,
            config,
            clock,
            wall_ms,
            block_cache,
            counters,
            partition,
            cache_tracker,
            None,
        )
    }

    /// Opens or recovers a partition store sharing an existing node-wide [`BlockCache`],
    /// [`SharedCacheTracker`], and device-wide [`DeviceCounters`] with an optional two-layer
    /// [`DiskStoreSealing`] configuration.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit dependency injection for multi-partition runtime callers"
    )]
    pub fn open_with_shared_tracked_and_sealing(
        dir: Arc<dyn Dir>,
        device_dir: Arc<dyn Dir>,
        tables: &[TableSpec],
        config: DiskStoreConfig,
        clock: Arc<dyn Clock>,
        wall_ms: u64,
        block_cache: Arc<BlockCache>,
        counters: Arc<DeviceCounters>,
        partition: u32,
        cache_tracker: Arc<SharedCacheTracker>,
        sealing: Option<DiskStoreSealing>,
    ) -> Result<DiskStore, DiskOpenError> {
        Self::open_with_shared_inner(
            dir,
            device_dir,
            tables,
            config,
            clock,
            wall_ms,
            block_cache,
            counters,
            Some((partition, cache_tracker)),
            sealing,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit dependency injection for runtime and simulator callers"
    )]
    fn open_with_shared_inner(
        dir: Arc<dyn Dir>,
        device_dir: Arc<dyn Dir>,
        tables: &[TableSpec],
        mut config: DiskStoreConfig,
        clock: Arc<dyn Clock>,
        wall_ms: u64,
        block_cache: Arc<BlockCache>,
        counters: Arc<DeviceCounters>,
        shared_cache_tracker: Option<(u32, Arc<SharedCacheTracker>)>,
        sealing: Option<DiskStoreSealing>,
    ) -> Result<DiskStore, DiskOpenError> {
        // A handle of its own on the cache: the ids of its files repeat in the other stores
        // that share it, so its blocks are held under this handle's identity.
        let block_cache = Arc::new(block_cache.for_store());
        let mut specs = tables.to_vec();
        specs.sort_by_key(|s| s.id);
        let settings = if config.settings.tables.is_empty() {
            settings_for_tables(&specs, config.settings.clone())
        } else {
            config.settings.clone()
        };
        let sealing = sealing.map(|s| s.with_fresh_raw_dir());
        let dir = match &sealing {
            Some(s) => s.wrap_dir(dir, settings.block_size as usize),
            None => dir,
        };
        config.settings = settings.clone();
        config.measure_config.reads = config.reads();
        let reads = config.reads();

        // Execute the startup recovery ladder FIRST so a settings/rule mismatch or unrecoverable
        // checkpoint never mutates `device_dir`.
        let recovered = ladder::recover(
            &*dir,
            &settings,
            RecoveryOptions {
                reads,
                in_group: config.in_group,
                read_only: false,
                counters: Some(&counters),
            },
        )
        .map_err(DiskOpenError::Ladder)?;

        // Load or recover the device record (never refuses open on missing/corrupt record).
        let loaded_device = merge::load_or_recover_device_record(
            &*device_dir,
            config.stated_device_rate,
            wall_ms,
            reads,
        )
        .map_err(DiskOpenError::DeviceRecordIo)?;

        let start_ns = clock.now();
        let mut rate_monitor = DeviceRateMonitor::new(loaded_device, start_ns);
        rate_monitor.set_explicit_merge_threads(config.explicit_merge_threads);
        let mut bg_measure = BackgroundMeasure::new(config.measure_config, config.device_measure);
        bg_measure.set_log_reserve_bytes(config.log_reserve_bytes);

        let mut checkpoints = CheckpointManager::new();
        checkpoints.seed_kept_seals(&recovered.kept_seals);

        let meta_cache = Arc::new(RunMetaCache::new());
        let (position, last_boundary, footers_vec, declared, recovered_small) =
            match recovered.checkpoint {
                Some(mut cp) => {
                    let mut fvec = Vec::with_capacity(cp.footers.len());
                    for sf in &cp.seal.files {
                        if let Some(footer) = cp.footers.remove(&sf.id) {
                            if let (Some(layout), Some(ranges)) =
                                (cp.layouts.remove(&sf.id), cp.ranges.remove(&sf.id))
                            {
                                meta_cache.insert_parts(footer.clone(), layout, ranges);
                            }
                            fvec.push(footer);
                        }
                    }
                    (
                        Lsn(cp.seal.position),
                        cp.seal.boundary,
                        fvec,
                        cp.declared_part_bytes,
                        cp.intent.small,
                    )
                }
                None => (Lsn(0), 0, Vec::new(), 0, Vec::new()),
            };

        // Size cache from live files' declared filter & index bytes (summed across partitions
        // atomically under the tracker lock when sharing one node-wide BlockCache).
        let tracked_reg = match shared_cache_tracker {
            Some((pid, tracker)) => {
                let (gen_id, _) = tracker.register_and_follow(
                    pid,
                    declared,
                    &block_cache,
                    config.block_cache_bytes,
                    config.cache_account_bytes,
                );
                Some((pid, gen_id, tracker))
            }
            None => {
                let _ = block_cache.follow(
                    declared,
                    config.block_cache_bytes,
                    config.cache_account_bytes,
                );
                None
            }
        };

        let bs = settings.block_size as usize;
        let prefetcher = PinnedPrefetcher::from_footers(&footers_vec, bs, config.prefetch_rate_bps);
        let align = match reads {
            Reads::Direct => dir.write_unit().max(1),
            Reads::ThroughCache => 1,
        };
        let prefetch_pool = LoaderPool::new(bs, align);

        let last_checkpoint_bucket = position.0.checked_div(settings.snapshot_every).unwrap_or(0);
        let active_snap = Arc::new(MemTable::default());
        let settings_arc = Arc::new(settings);
        let tables_arc: Arc<[TableSpec]> = specs.clone().into();
        let frozen_snap: Arc<[Arc<MemTable>]> = Arc::from(Vec::<Arc<MemTable>>::new());
        let runs = recovered.levels.installed();
        let direct_runs = Arc::new(build_direct_runs_map(
            &runs.file_ids(),
            &meta_cache,
            &block_cache,
        ));

        let newest = Arc::new(DiskVersion {
            at: position,
            tables: tables_arc.clone(),
            settings: settings_arc.clone(),
            active: active_snap.clone(),
            frozen: frozen_snap.clone(),
            runs,
            direct_runs: direct_runs.clone(),
            dir: dir.clone(),
            reads,
            cache: block_cache.clone(),
            meta_cache: meta_cache.clone(),
        });

        let incoming_pinned = load_incoming_pins(&*dir, reads);
        let transfer_pins = Arc::new(TransferPinRegistry::with_clock(clock.clone()));
        let admission = AdmissionController::new(config.l0_max, settings_arc.table_bytes, start_ns);
        let write_totals = DeviceWriteTotals {
            store_device_bytes_written: 0,
            log_device_bytes_written: 0,
            log_shares_device: config.log_shares_device,
            nvme_percentage_used: None,
        };

        let initial_free_bytes = device_dir.free_bytes().or_else(|| dir.free_bytes());

        let mut store = DiskStore {
            dir,
            device_dir,
            specs,
            tables_arc,
            recorded: None,
            settings: settings_arc,
            config,
            clock,
            position,
            last_checkpoint_bucket,
            next_boundary: last_boundary + 1,
            changed: false,
            boundary_requested: false,
            pending_small: Vec::new(),
            record_open: false,
            active: MemTable::default(),
            active_snap,
            frozen: VecDeque::new(),
            frozen_snap,
            key_scratch: Vec::new(),
            val_scratch: Vec::new(),
            boundary_bytes: BTreeMap::new(),
            levels: recovered.levels,
            checkpoints,
            pending_pieces: VecDeque::new(),
            merges_stalled: false,
            sweep_hold: SweepHold::none(),
            sweep_hold_leases: BTreeSet::new(),
            extra_pinned: BTreeSet::new(),
            reader_pinned: BTreeSet::new(),
            incoming_pinned,
            scrub_pinned: Arc::new(std::sync::Mutex::new(BTreeSet::new())),
            transfer_pins,
            views_made_exports: 0,
            views_revoked_for_budget: 0,
            cache: block_cache,
            shared_cache_tracker: tracked_reg,
            meta_cache,
            direct_runs,
            prefetcher,
            prefetch_pool,
            rate_monitor,
            bg_measure,
            admission,
            damage_tracker: recovered.damage_tracker,
            counters,
            write_totals,
            recovery_step: recovered.step,
            recovered_position: position,
            recovered_small,
            repaired_on_open: recovered.repaired_files,
            disk_free_bytes: initial_free_bytes,
            disk_free_manual: false,
            full_flush_refusals: 0,
            full_piece_refusals: 0,
            stopped: None,
            named_staged: BTreeMap::new(),
            journaling_record: false,
            journal_rollback: None,
            journal_op_count: 0,
            journal_body_buf: Vec::new(),
            journal_frame_buf: Vec::new(),
            journal_file: None,
            sealing,
            newest,
        };
        store
            .replay_standalone_journal()
            .map_err(DiskOpenError::Ladder)?;
        Ok(store)
    }

    fn lanes_of(&self, table: TableId) -> usize {
        self.specs
            .binary_search_by_key(&table, |s| s.id)
            .ok()
            .map_or(0, |i| self.specs[i].lanes())
    }

    /// Stages a pre-loaded record value for [`StateWrite::named`] ahead of `apply`, so `apply`
    /// never reads the disk.
    pub fn stage_named(&mut self, table: TableId, key: &[u8], value: Option<Vec<u8>>) {
        self.named_staged.insert((table, key.to_vec()), value);
    }

    /// Clears staged `apply_reads` records.
    pub fn clear_staged_named(&mut self) {
        self.named_staged.clear();
    }

    /// Supplies the opaque small-part snapshot bytes to embed in the next checkpoint intent.
    pub fn set_next_small(&mut self, small: Vec<u8>) {
        self.pending_small = small;
    }

    /// Sets simulated/measured free bytes remaining on the store device for `log_reserve` gating
    /// (`None` disables the pre-write software free-space check unless the underlying [`Dir`]
    /// reports device free space).
    pub fn set_disk_free_bytes(&mut self, free: Option<u64>) {
        self.disk_free_bytes = free;
        self.disk_free_manual = free.is_some();
    }

    /// Current cached/observed free bytes remaining on the store device, if known.
    pub fn disk_free_bytes(&self) -> Option<u64> {
        self.disk_free_bytes
    }

    /// Refreshes `disk_free_bytes` from the store device directory when [`Dir::free_bytes`]
    /// reports a live figure, preserving any explicit [`Self::set_disk_free_bytes`] override on
    /// directories without free-space reporting.
    pub fn refresh_disk_free_bytes(&mut self) -> Option<u64> {
        if let Some(obs) = self
            .device_dir
            .free_bytes()
            .or_else(|| self.dir.free_bytes())
        {
            self.disk_free_bytes = Some(obs);
            self.disk_free_manual = false;
        } else if !self.disk_free_manual {
            self.disk_free_bytes = None;
        }
        self.disk_free_bytes
    }

    /// Pauses or resumes executing merge pieces during [`StateStore::step`] (flushes continue).
    pub fn set_merges_stalled(&mut self, stalled: bool) {
        self.merges_stalled = stalled;
    }

    /// Whether inline merge piece execution is currently paused.
    pub fn merges_stalled(&self) -> bool {
        self.merges_stalled
    }

    /// Cumulative flush steps refused with [`StoreError::Full`] to protect `log_reserve_bytes`.
    pub fn full_flush_refusals(&self) -> u64 {
        self.full_flush_refusals
    }

    /// Cumulative merge pieces refused with [`StoreError::Full`] to protect `log_reserve_bytes`.
    pub fn full_piece_refusals(&self) -> u64 {
        self.full_piece_refusals
    }

    /// Estimated write bytes needed by the next unblocked pending merge piece, if any.
    pub fn next_piece_required_bytes(&self) -> Option<u64> {
        self.pending_pieces
            .iter()
            .find(|p| !self.sweep_hold.blocks(p))
            .map(|piece| self.settings.piece_bytes.min(piece.estimated_bytes))
    }

    /// Sweeps any superseded checkpoint files and run files that are no longer pinned (when
    /// checkpoint reclamation is not currently held) and refreshes observed free space.
    pub fn reclaim_unpinned(&mut self) -> io::Result<Vec<FileId>> {
        if self.is_stopped() || self.checkpoints.is_reclaim_held() {
            return Ok(Vec::new());
        }
        let pinned = {
            self.expire_transfer_pins();
            self.all_pinned()
        };
        let removed = self
            .checkpoints
            .sweep_unheld(&*self.dir, &self.levels, &pinned)?;
        if !removed.is_empty() {
            self.forget_runs(&removed);
        }
        let _ = self.refresh_disk_free_bytes();
        Ok(removed)
    }

    /// Sets or clears the last-level sweep key-range hold applied to inline merges executed by
    /// [`DiskStore::run_next_piece`] and [`StateStore::step`].
    pub fn set_sweep_hold(&mut self, hold: SweepHold) {
        self.sweep_hold = hold;
        self.sweep_hold_leases.clear();
    }

    /// Sets the last-level sweep hold for a checkpoint transfer whose
    /// sources pin their files under `leases`. The hold is cleared on its own
    /// at the next reclamation once every one of those leases has lapsed
    /// (`transfer_hold` without a read, or `transfer_pin_max`), so a stalled
    /// peer cannot hold sweeps past the documented bound (#340). An empty
    /// `leases` behaves as [`Self::set_sweep_hold`].
    #[doc(hidden)]
    pub fn set_sweep_hold_for_leases(&mut self, hold: SweepHold, leases: BTreeSet<u64>) {
        self.sweep_hold = hold;
        self.sweep_hold_leases = leases;
    }

    /// Drops every transfer pin lease that has lapsed at the store's clock,
    /// and clears a lease-backed sweep hold none of whose leases is left
    /// (#340). Runs before each reclamation, so pins and holds are bounded
    /// by time with no caller having to expire them.
    fn expire_transfer_pins(&mut self) {
        self.transfer_pins.expire_stale(self.clock.now());
        if !self.sweep_hold_leases.is_empty()
            && self
                .sweep_hold_leases
                .iter()
                .all(|&lease| !self.transfer_pins.is_lease_active(lease))
        {
            self.sweep_hold = SweepHold::none();
            self.sweep_hold_leases.clear();
        }
    }

    /// Current last-level sweep hold applied to inline merges.
    pub fn sweep_hold(&self) -> &SweepHold {
        &self.sweep_hold
    }

    /// Records bytes written by the log (also counted in `store_device_bytes_written` when
    /// `log_shares_device` is true).
    pub fn record_log_write(&mut self, bytes: u64) {
        self.write_totals.record_log_write(bytes);
        if self.config.log_shares_device {
            self.counters.add_written(bytes);
        }
    }

    /// Checks whether a write of `bytes` would violate `log_reserve_bytes`.
    fn has_room_for(&self, bytes: u64) -> bool {
        match self.disk_free_bytes {
            Some(free) => free
                .checked_sub(bytes)
                .is_some_and(|rem| rem >= self.config.log_reserve_bytes),
            None => true,
        }
    }

    /// Whether closing the currently open record via [`DiskStore::end_record`] will trigger a
    /// checkpoint boundary (allowing callers to skip serializing kernel state on ordinary records).
    pub fn will_freeze_checkpoint(&self) -> bool {
        if !self.record_open {
            return false;
        }
        let bucket = self
            .position
            .0
            .checked_div(self.settings.snapshot_every)
            .unwrap_or(self.last_checkpoint_bucket);
        bucket > self.last_checkpoint_bucket || self.boundary_requested
    }

    fn check_stopped(&self) -> Result<(), StoreError> {
        if let Some(reason) = &self.stopped {
            return Err(StoreError::Invalid(format!(
                "disk store is stopped: {reason}"
            )));
        }
        Ok(())
    }

    fn latch_fatal(&mut self, err: StoreError) -> StoreError {
        if !matches!(err, StoreError::Full(_)) {
            self.mark_stopped(err.to_string());
        }
        err
    }

    /// Closes the current record and freezes the active memtable if any deterministic boundary
    /// condition was met (`table_bytes`, crossing a multiple of `snapshot_every`, or
    /// `StateWrite::boundary`). Returns the assigned 1-based boundary number when frozen.
    pub fn end_record(&mut self, small: Vec<u8>) -> Option<u64> {
        if !self.record_open {
            return None;
        }
        self.record_open = false;
        let bucket = self
            .position
            .0
            .checked_div(self.settings.snapshot_every)
            .unwrap_or(self.last_checkpoint_bucket);
        let crossed_snap = bucket > self.last_checkpoint_bucket;
        let requested = self.boundary_requested;
        let full = self.active.logical_bytes >= self.settings.table_bytes;
        if !(full || crossed_snap || requested) {
            return None;
        }
        self.last_checkpoint_bucket = bucket;
        self.boundary_requested = false;
        let is_checkpoint = crossed_snap || requested;
        let cp_small = if is_checkpoint {
            if small.is_empty() {
                std::mem::take(&mut self.pending_small)
            } else {
                small
            }
        } else {
            Vec::new()
        };
        Some(self.freeze_active_inner(is_checkpoint, cp_small))
    }

    /// Explicitly freezes the active memtable at the current log position as a flush or
    /// checkpoint boundary, returning its 1-based boundary number.
    pub fn freeze_boundary(&mut self, is_checkpoint: bool, small: Vec<u8>) -> u64 {
        self.record_open = false;
        self.boundary_requested = false;
        if let Some(bucket) = self.position.0.checked_div(self.settings.snapshot_every) {
            self.last_checkpoint_bucket = bucket;
        }
        self.freeze_active_inner(
            is_checkpoint,
            if is_checkpoint { small } else { Vec::new() },
        )
    }

    fn freeze_active_inner(&mut self, is_checkpoint: bool, small: Vec<u8>) -> u64 {
        let boundary = self.next_boundary;
        self.next_boundary += 1;
        let table = std::mem::take(&mut self.active);
        let first_position = table.first_position.unwrap_or(self.position.0);
        let last_position = table.last_position.max(self.position.0);
        let logical_bytes = table.logical_bytes;
        self.active_snap = Arc::new(MemTable::default());
        self.frozen.push_back(FrozenTable {
            boundary,
            first_position,
            last_position,
            logical_bytes,
            is_checkpoint,
            small,
            table: Arc::new(table),
        });
        self.refresh_frozen_snap();
        self.boundary_bytes.insert(boundary, logical_bytes);
        self.changed = true;
        boundary
    }

    fn maybe_auto_freeze(&mut self) {
        if self.record_open {
            let small = std::mem::take(&mut self.pending_small);
            let _ = self.end_record(small);
        }
    }

    /// Re-sizes [`BlockCache`] from the filter and index bytes declared by every currently live
    /// file's footer (summed across all partitions sharing the cache when attached to a
    /// [`SharedCacheTracker`]), never exceeding `cache_account_bytes`.
    pub fn update_cache_from_footers(&self) -> u64 {
        let live_ids = self.levels.installed().file_ids();
        let declared = self.meta_cache.declared_bytes_for(&live_ids);
        match &self.shared_cache_tracker {
            Some((pid, gen_id, tracker)) => tracker.update_gen_and_follow(
                *pid,
                *gen_id,
                declared,
                &self.cache,
                self.config.block_cache_bytes,
                self.config.cache_account_bytes,
            ),
            None => self.cache.follow(
                declared,
                self.config.block_cache_bytes,
                self.config.cache_account_bytes,
            ),
        }
    }

    /// Flushes the oldest frozen memtable to a level-0 run file (or adopts an identical file
    /// already whole on disk), installs it immediately, updates the cache, persists any ready
    /// intent and seal (removing an evicted seal before obsolete files), and publishes a new
    /// version.
    ///
    /// Any write, sync, or read-back failure (other than retryable [`StoreError::Full`]) latches
    /// the store stopped and refuses further mutations until reopened.
    pub fn flush_next(&mut self) -> Result<Option<FlushStepOutcome>, StoreError> {
        self.check_stopped()?;
        match self.flush_next_inner() {
            Ok(outcome) => Ok(outcome),
            Err(StoreError::Io(ref io_err))
                if self.sealing.is_some() && io_err.kind() == io::ErrorKind::PermissionDenied =>
            {
                Err(StoreError::Invalid(io_err.to_string()))
            }
            Err(err) => Err(self.latch_fatal(err)),
        }
    }

    fn flush_next_inner(&mut self) -> Result<Option<FlushStepOutcome>, StoreError> {
        self.maybe_auto_freeze();
        let Some(ft) = self.frozen.front() else {
            return Ok(None);
        };
        let reads = self.config.reads();
        let (flushed_meta, adopted, built_footer, built_layout, built_ranges, built_pinned) =
            if ft.table.is_empty() {
                if ft.is_checkpoint {
                    let _ = self.refresh_disk_free_bytes();
                    if !self.has_room_for(4096) {
                        self.full_flush_refusals = self.full_flush_refusals.saturating_add(1);
                        return Err(StoreError::Full(format!(
                            "checkpoint flush would consume log_reserve ({})",
                            self.config.log_reserve_bytes
                        )));
                    }
                }
                (None, false, None, None, Vec::new(), Vec::new())
            } else {
                let id = FileId::new(ft.boundary, 0, 0).map_err(fmt_err_to_store)?;
                let spec = RunSpec {
                    id,
                    level: 0,
                    last_level: false,
                    last: true,
                    first_position: ft.first_position,
                    last_position: ft.last_position,
                    inputs: Vec::new(),
                };
                let est = (ft.logical_bytes as usize).saturating_add(64 << 10);
                let mut builder = RunBuilder::with_capacity(spec, &self.settings, est);
                ft.table
                    .for_each_entry(|k, entry| match entry {
                        MemEntryRef::Put(v) => builder.add(Op::Put, k, v),
                        MemEntryRef::Delete => builder.add(Op::Delete, k, &[]),
                        MemEntryRef::Add(v) => builder.add(Op::Add, k, v),
                    })
                    .map_err(fmt_err_to_store)?;
                for (rf, rt) in ft.table.ranges.iter() {
                    builder.add_range(rf, rt).map_err(fmt_err_to_store)?;
                }
                let built = builder.finish().map_err(fmt_err_to_store)?;
                let ranges: Vec<(Vec<u8>, Vec<u8>)> = ft.table.ranges.iter().cloned().collect();

                let expected_len = built.image.len() as u64;
                let expected_fhash = built.footer_hash();
                let adopted_opt = if self.config.adopt_existing {
                    ladder::adopt_flush_run(
                        &*self.dir,
                        ft.boundary,
                        &built.footer,
                        expected_len,
                        &expected_fhash,
                        &self.settings,
                        reads,
                    )
                    .map_err(run_err_to_store)?
                } else {
                    None
                };

                if let Some(af) = adopted_opt {
                    (
                        Some(af.meta),
                        true,
                        Some(af.footer),
                        Some(af.layout),
                        ranges,
                        af.pinned,
                    )
                } else {
                    let write_len = built.image.len() as u64;
                    let _ = self.refresh_disk_free_bytes();
                    if !self.has_room_for(write_len) {
                        self.full_flush_refusals = self.full_flush_refusals.saturating_add(1);
                        return Err(StoreError::Full(format!(
                            "flush of {write_len} bytes would consume log_reserve ({})",
                            self.config.log_reserve_bytes
                        )));
                    }
                    let mut writer = RunWriter::new(self.dir.clone(), reads);
                    if let Err(err) = writer.write(&built) {
                        let mapped = run_err_to_store(err);
                        if matches!(mapped, StoreError::Full(_)) {
                            self.full_flush_refusals = self.full_flush_refusals.saturating_add(1);
                        }
                        return Err(mapped);
                    }
                    for checked in writer.finish() {
                        if let Err(err) = checked.outcome {
                            let mapped = run_err_to_store(err);
                            if matches!(mapped, StoreError::Full(_)) {
                                self.full_flush_refusals =
                                    self.full_flush_refusals.saturating_add(1);
                            }
                            return Err(mapped);
                        }
                    }
                    self.counters.add_written(write_len);
                    self.write_totals.record_store_write(write_len);
                    if self.disk_free_manual
                        && let Some(free) = self.disk_free_bytes.as_mut()
                    {
                        *free = free.saturating_sub(write_len);
                    } else {
                        let _ = self.refresh_disk_free_bytes();
                    }
                    let meta = FileMeta::from_built(&built, ranges.clone());
                    (
                        Some(meta),
                        false,
                        Some(built.footer),
                        Some(built.layout),
                        ranges,
                        built.pinned,
                    )
                }
            };

        let Some(ft) = self.frozen.pop_front() else {
            return Ok(None);
        };
        self.refresh_frozen_snap();
        let prev_frontier = self.levels.sealed_frontier();
        let file_id = flushed_meta.as_ref().map(|m| m.id);
        if let (Some(fid), Some(footer), Some(layout)) = (file_id, built_footer, built_layout) {
            self.meta_cache.insert_parts(footer, layout, built_ranges);
            if !built_pinned.is_empty() {
                let _ = self.cache.install(fid, built_pinned);
            }
            self.upsert_direct_runs(&[fid]);
        }

        let flush_res = self
            .levels
            .on_flush(
                ft.boundary,
                ft.last_position,
                flushed_meta,
                ft.logical_bytes,
                ft.is_checkpoint,
                ft.small,
            )
            .map_err(fmt_err_to_store)?;

        let newly_planned = flush_res.newly_planned.len();
        self.pending_pieces.extend(flush_res.newly_planned);
        self.rebuild_newest_version();

        let cache_limit = self.update_cache_from_footers();
        let intent_written = match flush_res.intent {
            Some(ref intent) => Some(
                self.checkpoints
                    .save_intent(&*self.dir, intent, reads)
                    .map_err(cp_err_to_store)?,
            ),
            None => None,
        };

        let mut seals_counted = Vec::with_capacity(flush_res.newly_sealed.len());
        self.expire_transfer_pins();
        let pinned = self.all_pinned();
        for seal in flush_res.newly_sealed {
            let counted = self
                .checkpoints
                .save_and_count_seal(&*self.dir, &mut self.levels, seal, &pinned, reads)
                .map_err(cp_err_to_store)?;
            self.forget_runs(&counted.removed_runs);
            seals_counted.push(counted);
        }

        let new_frontier = self.levels.sealed_frontier();
        self.record_retired_range(prev_frontier, new_frontier);
        self.maybe_compact_standalone_journal();
        let _ = self.refresh_disk_free_bytes();

        Ok(Some(FlushStepOutcome {
            boundary: ft.boundary,
            position: ft.last_position,
            file: file_id,
            adopted,
            intent_written,
            seals_counted,
            newly_planned,
            cache_limit,
        }))
    }

    /// Executes and installs the next queued merge/erase piece inline (single-threaded path).
    ///
    /// Any write, sync, or read-back failure (other than retryable [`StoreError::Full`]) latches
    /// the store stopped and refuses further mutations until reopened.
    pub fn run_next_piece(&mut self) -> Result<Option<PieceStepOutcome>, StoreError> {
        self.check_stopped()?;
        let Some(idx) = self
            .pending_pieces
            .iter()
            .position(|p| !self.sweep_hold.blocks(p))
        else {
            return Ok(None);
        };
        let Some(piece) = self.pending_pieces.get(idx) else {
            return Ok(None);
        };
        let piece_need = self.settings.piece_bytes.min(piece.estimated_bytes);
        let _ = self.refresh_disk_free_bytes();
        if !self.has_room_for(piece_need) {
            self.full_piece_refusals = self.full_piece_refusals.saturating_add(1);
            return Err(StoreError::Full(format!(
                "merge piece would consume log_reserve ({})",
                self.config.log_reserve_bytes
            )));
        }
        let Some(piece) = self.pending_pieces.remove(idx) else {
            return Ok(None);
        };
        let opts = MergeOptions {
            drop_tombstones: None,
            counters: Some(&self.counters),
            cache: Some(&self.cache),
            pacer: None,
            sleep: None,
            adopt_existing: self.config.adopt_existing,
            device_io_ns: None,
        };
        let output = match merge::execute_piece_with_sealing(
            self.dir.clone(),
            &piece,
            &self.settings,
            self.config.reads(),
            &opts,
            self.sealing.as_ref(),
        ) {
            Ok(out) => out,
            Err(RunError::Full(err)) => {
                self.full_piece_refusals = self.full_piece_refusals.saturating_add(1);
                self.pending_pieces.insert(idx, piece);
                return Err(StoreError::Full(err.to_string()));
            }
            Err(RunError::Io(ref io_err))
                if self.sealing.is_some() && io_err.kind() == io::ErrorKind::PermissionDenied =>
            {
                self.pending_pieces.insert(idx, piece);
                return Err(StoreError::Invalid(io_err.to_string()));
            }
            Err(err) => return Err(self.latch_fatal(run_err_to_store(err))),
        };
        // Attribute exact per-piece disk bytes written (0 for adopted/moved files) rather than
        // subtracting shared `DeviceCounters`, keeping multi-partition accounting exact.
        self.record_piece_written(output.stats.bytes_written);
        self.apply_piece_output(output).map(Some)
    }

    /// Records exact disk bytes written by a piece produced for this partition (for example by a
    /// shared [`merge::MergePool`]).
    pub fn record_piece_written(&mut self, bytes: u64) {
        self.write_totals.record_store_write(bytes);
        if self.disk_free_manual
            && let Some(free) = self.disk_free_bytes.as_mut()
        {
            *free = free.saturating_sub(bytes);
        } else {
            let _ = self.refresh_disk_free_bytes();
        }
    }

    /// Installs a completed [`PieceOutput`] (produced either inline or by a device
    /// [`merge::MergePool`]), refreshes [`RunMetaCache`] and [`BlockCache`], persists any newly
    /// unblocked checkpoint intents and seals (evicting older seals before obsolete run files),
    /// updates retire-rate tracking, and publishes the updated version.
    ///
    /// Any checkpoint write, sync, or read-back failure latches the store stopped until reopened.
    pub fn apply_piece_output(
        &mut self,
        output: PieceOutput,
    ) -> Result<PieceStepOutcome, StoreError> {
        self.check_stopped()?;
        match self.apply_piece_output_inner(output) {
            Ok(outcome) => Ok(outcome),
            Err(err) => Err(self.latch_fatal(err)),
        }
    }

    fn apply_piece_output_inner(
        &mut self,
        output: PieceOutput,
    ) -> Result<PieceStepOutcome, StoreError> {
        let reads = self.config.reads();
        let bs = self.settings.block_size as usize;
        let mut written_ids = Vec::with_capacity(output.written.len());
        for f in &output.written {
            written_ids.push(f.id);
            if self.meta_cache.get(f.id).is_none()
                && let Ok(file) = self.dir.open(&f.id.file_name())
            {
                let blocks = FileBlocks::new(&*file, bs, reads);
                if let Ok(run) = Run::open(&blocks, f.id, f.len, bs, self.settings.parity) {
                    self.meta_cache.insert(Arc::new(run));
                }
            }
        }
        self.upsert_direct_runs(&written_ids);

        let prev_frontier = self.levels.sealed_frontier();
        let res = self
            .levels
            .complete_piece(output)
            .map_err(fmt_err_to_store)?;
        let newly_planned = res.newly_planned.len();
        self.pending_pieces.extend(res.newly_planned);
        self.rebuild_newest_version();

        let cache_limit = self.update_cache_from_footers();

        let mut intents_written = Vec::with_capacity(res.newly_intents.len());
        for intent in &res.newly_intents {
            let name = self
                .checkpoints
                .save_intent(&*self.dir, intent, reads)
                .map_err(cp_err_to_store)?;
            intents_written.push(name);
        }
        let mut seals_counted = Vec::with_capacity(res.newly_sealed.len());
        self.expire_transfer_pins();
        let pinned = self.all_pinned();
        for seal in res.newly_sealed {
            let counted = self
                .checkpoints
                .save_and_count_seal(&*self.dir, &mut self.levels, seal, &pinned, reads)
                .map_err(cp_err_to_store)?;
            self.forget_runs(&counted.removed_runs);
            seals_counted.push(counted);
        }

        let new_frontier = self.levels.sealed_frontier();
        self.record_retired_range(prev_frontier, new_frontier);
        self.maybe_compact_standalone_journal();
        let _ = self.refresh_disk_free_bytes();

        Ok(PieceStepOutcome {
            held: res.held,
            installed_count: res.installed_pieces.len(),
            intents_written,
            seals_counted,
            newly_planned,
            cache_limit,
        })
    }

    fn record_retired_range(&mut self, prev_f: u64, new_f: u64) {
        if new_f <= prev_f {
            return;
        }
        let now_ns = self.clock.now();
        let retired_keys: Vec<u64> = self
            .boundary_bytes
            .range((prev_f + 1)..=new_f)
            .map(|(&b, _)| b)
            .collect();
        for b in retired_keys {
            if let Some(bytes) = self.boundary_bytes.remove(&b) {
                self.admission.record_retired(now_ns, bytes);
            }
        }
    }

    /// Drains all queued planned pieces so an external shared device [`merge::MergePool`] can
    /// execute them concurrently.
    pub fn take_planned_pieces(&mut self) -> Vec<PlannedPiece> {
        self.pending_pieces.drain(..).collect()
    }

    /// Drains planned merge pieces that are not blocked by [`merge::SweepHold`] and fit above
    /// `log_reserve_bytes`, returning [`StoreError::Full`] (and incrementing
    /// `full_piece_refusals`) if the next eligible piece would encroach on `log_reserve_bytes`.
    pub fn take_dispatchable_pieces(&mut self) -> Result<Vec<PlannedPiece>, StoreError> {
        self.check_stopped()?;
        if self.merges_stalled || self.pending_pieces.is_empty() {
            return Ok(Vec::new());
        }
        let _ = self.refresh_disk_free_bytes();
        let mut out = Vec::new();
        let mut reserved_need = 0u64;
        let mut i = 0usize;
        while i < self.pending_pieces.len() {
            if self.sweep_hold.blocks(&self.pending_pieces[i]) {
                i += 1;
                continue;
            }
            let piece_need = self
                .settings
                .piece_bytes
                .min(self.pending_pieces[i].estimated_bytes);
            let cumulative = reserved_need.saturating_add(piece_need);
            if !self.has_room_for(cumulative) {
                if out.is_empty() {
                    self.full_piece_refusals = self.full_piece_refusals.saturating_add(1);
                    return Err(StoreError::Full(format!(
                        "merge piece would consume log_reserve ({})",
                        self.config.log_reserve_bytes
                    )));
                }
                break;
            }
            reserved_need = cumulative;
            out.push(
                self.pending_pieces
                    .remove(i)
                    .expect("index within pending_pieces"),
            );
        }
        Ok(out)
    }

    /// Requeues a merge piece that encountered [`RunError::Full`] on an external
    /// [`merge::MergePool`] and records the `full_piece_refusals` counter.
    pub fn requeue_piece_on_full(&mut self, piece: PlannedPiece) {
        self.full_piece_refusals = self.full_piece_refusals.saturating_add(1);
        let pos = self
            .pending_pieces
            .partition_point(|existing| existing.id < piece.id);
        self.pending_pieces.insert(pos, piece);
    }

    /// Latches a fatal [`RunError`] returned by an external [`merge::MergePool`] onto this store.
    pub fn fail_piece_error(&mut self, err: RunError) -> StoreError {
        self.latch_fatal(run_err_to_store(err))
    }

    /// Runs one paced grouped read-ahead step for the pinned cache half (`<= 64 MiB/s`, index
    /// blocks first then filter parts, newest boundary first).
    pub fn step_prefetch(&mut self, now_ns: Nanos) -> io::Result<PrefetchStep> {
        let step = self.prefetcher.step(
            &*self.dir,
            &self.cache,
            &mut self.prefetch_pool,
            self.config.reads(),
            now_ns,
        )?;
        if matches!(step, PrefetchStep::Loaded { blocks_loaded, .. } if blocks_loaded > 0)
            && self.refresh_incomplete_direct_runs()
        {
            self.rebuild_newest_version();
        }
        Ok(step)
    }

    /// Rebuilds the background pinned read-ahead queue from the currently installed live files
    /// (for example after installing a received checkpoint stream).
    pub fn schedule_prefetch_for_installed(&mut self) {
        let live = self.levels.installed().file_ids();
        let footers = self.meta_cache.footers_for(&live);
        self.prefetcher = PinnedPrefetcher::from_footers(
            &footers,
            self.settings.block_size as usize,
            self.config.prefetch_rate_bps,
        );
    }

    /// Records a completed 60-second device rate window and persists the `device` record if `L`
    /// moved downward.
    pub fn record_rate_window(&mut self, sample: RateWindowSample) -> io::Result<RateUpdate> {
        let update = self.rate_monitor.record_window(sample);
        if update.lowered_changed {
            merge::write_device_record(
                &*self.device_dir,
                self.rate_monitor.record(),
                self.config.reads(),
            )?;
        }
        Ok(update)
    }

    /// Advances the background full measurement run by at most one chunk under a provisional `B`,
    /// automatically pausing and resuming `scrubber`.
    pub fn step_background_measure(
        &mut self,
        wall_ms: u64,
        activity: DeviceActivity,
        scrubber: Option<&mut Scrubber>,
        on_io_bytes: Option<&dyn Fn(u64)>,
    ) -> io::Result<BackgroundStep> {
        let env = BackgroundStepEnv {
            dir: &*self.device_dir,
            clock: &*self.clock,
            wall_ms,
            activity,
            on_io_bytes,
        };
        self.bg_measure.step(env, &mut self.rate_monitor, scrubber)
    }

    /// Evaluates command admission against `log_reserve_bytes`, this store's runs owed, and
    /// optional f-th best backup.
    pub fn admit_command(
        &mut self,
        now_ns: Nanos,
        counted_backup_runs_owed: Option<u64>,
        backup_retire_rate_bps: Option<f64>,
        cmd_bytes: u64,
        device_held: bool,
    ) -> AdmissionDecision {
        if !self.has_room_for(cmd_bytes.max(1)) {
            self.admission.record_external_refusal(device_held);
            return AdmissionDecision::Overloaded {
                runs_owed: self.levels.runs_owed(),
                during_hold: device_held,
            };
        }
        self.admission.decide(
            now_ns,
            self.levels.runs_owed(),
            counted_backup_runs_owed,
            backup_retire_rate_bps,
            cmd_bytes,
            device_held,
        )
    }

    /// Routes an isolated damaged range (for example returned by [`DiskVersion::lookup_grouped`])
    /// through persistence and local parity/trailer repair.
    pub fn handle_damage(&mut self, dmg: &RangeDamage) -> io::Result<RepairDisposition> {
        let expected_hash = self.find_footer_hash(dmg.file);
        let ctx = RepairContext {
            dir: &*self.dir,
            settings: &self.settings,
            expected_footer_hash: expected_hash.as_ref(),
            reads: self.config.reads(),
            in_group: self.config.in_group,
            counters: Some(&self.counters),
        };
        let disp = damage::handle_damaged_range(dmg, ctx, &mut self.damage_tracker)?;
        if let RepairDisposition::Repaired { bytes_written, .. } = &disp {
            self.write_totals.record_store_write(*bytes_written);
        }
        Ok(disp)
    }

    /// Read mode (`Direct` or `ThroughCache`) configured for this store.
    pub fn reads(&self) -> Reads {
        self.config.reads()
    }

    /// Shared pin set protecting run files queued in an active device-wide scrub pass from
    /// checkpoint reclamation.
    pub fn scrub_pins(&self) -> Arc<std::sync::Mutex<BTreeSet<FileId>>> {
        Arc::clone(&self.scrub_pinned)
    }

    /// Builds a [`crate::scrub::PartitionScrubTarget`] snapshot of all live and kept run files
    /// (with their expected `footer_hash`es) and retained checkpoint intent/seal files.
    pub fn scrub_target(&self, partition: u64) -> crate::scrub::PartitionScrubTarget {
        let mut by_id: BTreeMap<FileId, crate::listing::SealedFile> = BTreeMap::new();
        for seal in self.levels.kept_seals() {
            for sf in &seal.files {
                by_id.insert(sf.id, *sf);
            }
        }
        let installed = self.levels.installed();
        for level in &installed.levels {
            for slot in level {
                match slot {
                    crate::levels::LevelSlot::Run(g) => {
                        for f in &g.files {
                            by_id.entry(f.id).or_insert(crate::listing::SealedFile {
                                id: f.id,
                                level: f.written_level,
                                len: f.len,
                                footer_hash: f.footer_hash,
                            });
                        }
                    }
                    crate::levels::LevelSlot::Merging(m) => {
                        for g in &m.inputs {
                            for f in &g.files {
                                by_id.entry(f.id).or_insert(crate::listing::SealedFile {
                                    id: f.id,
                                    level: f.written_level,
                                    len: f.len,
                                    footer_hash: f.footer_hash,
                                });
                            }
                        }
                        for f in &m.outputs {
                            by_id.entry(f.id).or_insert(crate::listing::SealedFile {
                                id: f.id,
                                level: f.written_level,
                                len: f.len,
                                footer_hash: f.footer_hash,
                            });
                        }
                    }
                }
            }
        }
        let runs: Vec<crate::listing::SealedFile> = by_id
            .into_values()
            .filter(|sf| self.dir.exists(&sf.id.file_name()).unwrap_or(false))
            .collect();
        let oldest_kept = self.levels.kept_seals().first().map_or(0, |s| s.boundary);
        let seals: Vec<String> = self
            .levels
            .kept_seals()
            .iter()
            .map(|s| crate::checkpoint::seal_file_name(s.boundary))
            .filter(|name| self.dir.exists(name).unwrap_or(false))
            .collect();
        let mut intents: Vec<(u64, String)> = self
            .dir
            .list()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|name| {
                let b = crate::checkpoint::parse_intent_file_name(&name)?;
                (b >= oldest_kept).then_some((b, name))
            })
            .collect();
        intents.sort_by_key(|(b, _)| *b);
        crate::scrub::PartitionScrubTarget {
            partition,
            dir: Arc::clone(&self.dir),
            settings: (*self.settings).clone(),
            runs,
            intents: intents.into_iter().map(|(_, n)| n).collect(),
            seals,
        }
    }

    /// Accounts for a background [`crate::scrub::Scrubber`] parity repair on `file`, refreshing
    /// cached blocks/metadata and clearing any in-memory damage marks for `file`.
    pub fn record_scrub_repair(&mut self, file: FileId, blocks: &[u32], bytes_written: u64) {
        self.write_totals.record_store_write(bytes_written);
        for &slot in blocks {
            self.cache.remove(file, slot..slot.saturating_add(1));
        }
        self.meta_cache.remove_many(&[file]);
        self.remove_direct_runs(&[file]);
        self.damage_tracker.clear_in_memory(file);
    }

    fn find_footer_hash(&self, id: FileId) -> Option<[u8; 32]> {
        for seal in self.levels.kept_seals().iter().rev() {
            if let Some(sf) = seal.files.iter().find(|f| f.id == id) {
                return Some(sf.footer_hash);
            }
        }
        let installed = self.levels.installed();
        for level in &installed.levels {
            for slot in level {
                match slot {
                    crate::levels::LevelSlot::Run(g) => {
                        if let Some(f) = g.files.iter().find(|f| f.id == id) {
                            return Some(f.footer_hash);
                        }
                    }
                    crate::levels::LevelSlot::Merging(m) => {
                        for g in &m.inputs {
                            if let Some(f) = g.files.iter().find(|f| f.id == id) {
                                return Some(f.footer_hash);
                            }
                        }
                        if let Some(f) = m.outputs.iter().find(|f| f.id == id) {
                            return Some(f.footer_hash);
                        }
                    }
                }
            }
        }
        None
    }

    /// Returns a point-in-time health snapshot.
    pub fn health(&self) -> DiskStoreHealth {
        DiskStoreHealth {
            device_record: *self.rate_monitor.record(),
            effective_rate_bps: self.rate_monitor.effective_rate_bps(),
            write_rate_bps: self.rate_monitor.write_rate_bps(),
            target_merge_threads: self.rate_monitor.target_threads(),
            view_pool_bytes: self.rate_monitor.view_pool_bytes(),
            runs_owed: self.levels.runs_owed(),
            sealed_frontier: self.levels.sealed_frontier(),
            floor: CheckpointManager::floor(&self.levels),
            frozen_tables: self.frozen.len(),
            device_rate_binds: self.rate_monitor.device_rate_binds(),
            device_rate_provisional_binds: self.rate_monitor.device_rate_provisional_binds(),
            device_rate_low: self.rate_monitor.device_rate_low(),
            device_record_missing: self.rate_monitor.device_record_missing().cloned(),
            device_windows_mixed: self.rate_monitor.device_windows_mixed(),
            filters_not_pinned: self.cache.filters_not_pinned(),
            appended_warnings: self.levels.appended_warnings(),
            damage_marks: self.damage_tracker.marks(),
            refused_total: self.admission.refused_total(),
            refused_during_hold: self.admission.refused_during_hold(),
            writes: self.write_totals,
            views_made_exports: self.views_made_exports,
            views_revoked_for_budget: self.views_revoked_for_budget,
            read_back_through_cache: self.config.read_back_through_cache,
            stopped: self.stopped.clone(),
        }
    }

    fn refresh_frozen_snap(&mut self) {
        let frozen_vec: Vec<Arc<MemTable>> = self
            .frozen
            .iter()
            .rev()
            .map(|ft| ft.table.clone())
            .collect();
        self.frozen_snap = Arc::from(frozen_vec);
    }

    fn upsert_direct_runs(&mut self, ids: &[FileId]) {
        if ids.is_empty() {
            return;
        }
        let map = Arc::make_mut(&mut self.direct_runs);
        for &id in ids {
            if let Some(run) = self.meta_cache.get(id) {
                map.insert(id, DirectRun::from_cache(run, &self.cache));
            }
        }
    }

    fn remove_direct_runs(&mut self, ids: &[FileId]) {
        if ids.is_empty() {
            return;
        }
        if ids.iter().any(|id| self.direct_runs.contains_key(id)) {
            let map = Arc::make_mut(&mut self.direct_runs);
            for id in ids {
                map.remove(id);
            }
        }
    }

    fn refresh_incomplete_direct_runs(&mut self) -> bool {
        let live_ids = self.levels.installed().file_ids();
        let mut needs_update = Vec::new();
        for id in live_ids {
            let incomplete = match self.direct_runs.get(&id) {
                Some(dr) => !dr.all_resident(),
                None => true,
            };
            if incomplete {
                needs_update.push(id);
            }
        }
        if needs_update.is_empty() {
            return false;
        }
        let map = Arc::make_mut(&mut self.direct_runs);
        let mut changed = false;
        for id in needs_update {
            if let Some(run) = self.meta_cache.get(id) {
                let next = DirectRun::from_cache(run, &self.cache);
                let prev_len = map.get(&id).map_or(0, |d| d.filter_parts.len());
                if next.filter_parts.len() != prev_len || !map.contains_key(&id) {
                    changed = true;
                }
                map.insert(id, next);
            }
        }
        changed
    }

    fn rebuild_newest_version(&mut self) {
        self.active_snap = Arc::new(self.active.clone());
        self.newest = Arc::new(DiskVersion {
            at: self.position,
            tables: self.tables_arc.clone(),
            settings: self.settings.clone(),
            active: self.active_snap.clone(),
            frozen: self.frozen_snap.clone(),
            runs: self.levels.installed(),
            direct_runs: self.direct_runs.clone(),
            dir: self.dir.clone(),
            reads: self.config.reads(),
            cache: self.cache.clone(),
            meta_cache: self.meta_cache.clone(),
        });
        self.changed = false;
    }

    /// Newest published [`DiskVersion`] typed handle.
    pub fn disk_version(&self) -> Arc<DiskVersion> {
        self.newest.clone()
    }

    /// Fixed store format settings.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// This store's handle on the shared block cache.
    pub fn cache(&self) -> &Arc<BlockCache> {
        &self.cache
    }

    /// Verified run metadata cache.
    pub fn meta_cache(&self) -> &Arc<RunMetaCache> {
        &self.meta_cache
    }

    /// Pinned half prefetcher state.
    pub fn prefetcher(&self) -> &PinnedPrefetcher {
        &self.prefetcher
    }

    /// Mutable pinned half prefetcher state.
    pub fn prefetcher_mut(&mut self) -> &mut PinnedPrefetcher {
        &mut self.prefetcher
    }

    /// Underlying [`Levels`] state machine.
    pub fn levels(&self) -> &Levels {
        &self.levels
    }

    /// Mutable reference to [`Levels`].
    pub fn levels_mut(&mut self) -> &mut Levels {
        &mut self.levels
    }

    /// Checkpoint persistence manager.
    pub fn checkpoint_manager(&self) -> &CheckpointManager {
        &self.checkpoints
    }

    /// Mutable checkpoint persistence manager.
    pub fn checkpoint_manager_mut(&mut self) -> &mut CheckpointManager {
        &mut self.checkpoints
    }

    /// Device rate monitor (`B`, `L`, windows, and warnings).
    pub fn rate_monitor(&self) -> &DeviceRateMonitor {
        &self.rate_monitor
    }

    /// Mutable device rate monitor.
    pub fn rate_monitor_mut(&mut self) -> &mut DeviceRateMonitor {
        &mut self.rate_monitor
    }

    /// Background full measurement runner.
    pub fn background_measure(&self) -> &BackgroundMeasure {
        &self.bg_measure
    }

    /// Runs-owed admission controller.
    pub fn admission(&self) -> &AdmissionController {
        &self.admission
    }

    /// Mutable admission controller.
    pub fn admission_mut(&mut self) -> &mut AdmissionController {
        &mut self.admission
    }

    /// Active damage mark tracker.
    pub fn damage_tracker(&self) -> &DamageTracker {
        &self.damage_tracker
    }

    /// Shared device write/setup counters.
    pub fn counters(&self) -> &Arc<DeviceCounters> {
        &self.counters
    }

    /// Ladder step used when opening this store.
    pub fn recovery_step(&self) -> RecoveryStep {
        self.recovery_step
    }

    /// Run files repaired from parity during startup recovery.
    pub fn repaired_on_open(&self) -> &[(FileId, Vec<u32>)] {
        &self.repaired_on_open
    }

    /// Log release floor (`0` while fewer than two sealed checkpoints are kept).
    pub fn floor(&self) -> u64 {
        CheckpointManager::floor(&self.levels)
    }

    /// Current runs owed (`latest_boundary - sealed_frontier`).
    pub fn runs_owed(&self) -> u64 {
        self.levels.runs_owed()
    }

    /// Number of frozen memtables awaiting flush.
    pub fn frozen_count(&self) -> usize {
        self.frozen.len()
    }

    /// Number of locally queued planned merge pieces.
    pub fn pending_piece_count(&self) -> usize {
        self.pending_pieces.len()
    }

    /// Current active memtable logical bytes.
    pub fn active_bytes(&self) -> u64 {
        self.active.logical_bytes
    }

    /// Current default `view_pool_bytes` derived from `min(B, L)`.
    pub fn view_pool_bytes(&self) -> u64 {
        self.rate_monitor.view_pool_bytes()
    }

    /// Total filter and index bytes declared across currently installed live files.
    pub fn declared_part_bytes(&self) -> u64 {
        let live = self.levels.installed().file_ids();
        self.meta_cache.declared_bytes_for(&live)
    }

    /// Extra externally pinned [`FileId`]s (transfers, maintenance) protected from
    /// checkpoint reclamation.
    pub fn extra_pinned_mut(&mut self) -> &mut BTreeSet<FileId> {
        &mut self.extra_pinned
    }

    /// Replaces the set of [`FileId`]s currently held by live pooled reader views
    /// (typically from [`ViewPool::pinned_files`](crate::reader::ViewPool::pinned_files))
    /// so checkpoint reclamation never unlinks them from the partition directory.
    pub fn set_reader_pins(&mut self, pinned: BTreeSet<FileId>) {
        self.reader_pinned = pinned;
    }

    /// Holds or releases on-disk unlinking of evicted checkpoint seals, intents, and
    /// obsolete run files during a live backup; when released (`held == false`), sweeps
    /// any deferred checkpoint and run files in strict seal-before-runs order.
    #[doc(hidden)]
    pub fn set_reclaim_held(&mut self, held: bool) -> io::Result<()> {
        if self.is_stopped() {
            return Ok(());
        }
        self.expire_transfer_pins();
        let pinned = self.all_pinned();
        match self
            .checkpoints
            .set_reclaim_held(held, &*self.dir, &self.levels, &pinned)
        {
            Ok(removed) => {
                if !removed.is_empty() {
                    self.meta_cache.remove_many(&removed);
                }
                Ok(())
            }
            Err(err) => {
                let _ =
                    self.latch_fatal(StoreError::Io(io::Error::new(err.kind(), err.to_string())));
                Err(err)
            }
        }
    }

    /// Shared checkpoint transfer pin registry protecting files pinned by active
    /// [`TransferSender`] streams and [`TransferReceiver`](crate::transfer::TransferReceiver)
    /// held-file leases against checkpoint reclamation.
    pub fn transfer_pins(&self) -> &Arc<TransferPinRegistry> {
        &self.transfer_pins
    }

    /// Reloads the held live-file pins recorded in `incoming/progress.note` on disk
    /// (call after completing or cancelling an incoming transfer if no live receiver
    /// lease replaced them).
    pub fn refresh_incoming_pins(&mut self) {
        self.incoming_pinned = load_incoming_pins(&*self.dir, self.config.reads());
    }

    /// Installs a verified incoming checkpoint from `receiver` into this open store,
    /// protecting all active reader-view, export, and sender pins from
    /// [`crate::transfer::InstallCleanup::PruneSuperseded`] deletion and reloading this
    /// store's in-memory [`Levels`], kept seals, metadata cache, block-cache sizing,
    /// prefetcher, and published [`DiskVersion`] to the newly installed checkpoint.
    pub fn install_received(
        &mut self,
        receiver: &mut crate::transfer::TransferReceiver,
        clock: &dyn Clock,
        cleanup: crate::transfer::InstallCleanup,
    ) -> Result<crate::transfer::InstallOutcome, crate::transfer::ReceiverError> {
        let protected = self.pinned_excluding_incoming();
        let outcome = receiver.install_protecting(clock, cleanup, &protected)?;
        self.reload_installed_checkpoint(&outcome)?;
        Ok(outcome)
    }

    fn reload_installed_checkpoint(
        &mut self,
        outcome: &crate::transfer::InstallOutcome,
    ) -> Result<(), crate::transfer::ReceiverError> {
        let reads = self.config.reads();
        let (recovered, highest_on_disk) = ladder::recover_up_to_boundary(
            &*self.dir,
            &self.settings,
            RecoveryOptions {
                reads,
                in_group: self.config.in_group,
                read_only: false,
                counters: Some(&self.counters),
            },
            Some(outcome.boundary),
        )
        .map_err(|err| {
            let msg = format!(
                "installed checkpoint at boundary {} failed live store reload: {err}",
                outcome.boundary
            );
            self.mark_stopped(msg.clone());
            crate::transfer::ReceiverError::FatalIo(io::Error::other(msg))
        })?;

        if !outcome.removed_runs.is_empty() {
            self.forget_runs(&outcome.removed_runs);
        }

        let (position, last_boundary, recovered_small) = match recovered.checkpoint {
            Some(mut cp) => {
                for sf in &cp.seal.files {
                    if let Some(footer) = cp.footers.remove(&sf.id)
                        && let (Some(layout), Some(ranges)) =
                            (cp.layouts.remove(&sf.id), cp.ranges.remove(&sf.id))
                    {
                        self.meta_cache.insert_parts(footer, layout, ranges);
                    }
                }
                (Lsn(cp.seal.position), cp.seal.boundary, cp.intent.small)
            }
            None => (Lsn(0), 0, Vec::new()),
        };

        let reclaim_held = self.checkpoints.is_reclaim_held();
        let mut checkpoints = CheckpointManager::new();
        checkpoints.set_reclaim_held_flag(reclaim_held);
        checkpoints.seed_kept_seals(&recovered.kept_seals);

        self.checkpoints = checkpoints;
        self.levels = recovered.levels;
        self.position = position;
        self.recovered_position = position;
        self.recovered_small = recovered_small;
        self.last_checkpoint_bucket = position
            .0
            .checked_div(self.settings.snapshot_every)
            .unwrap_or(0);
        self.next_boundary = highest_on_disk.max(last_boundary).saturating_add(1);
        self.changed = false;
        self.boundary_requested = false;
        self.pending_small.clear();
        self.record_open = false;
        self.active = MemTable::default();
        self.frozen.clear();
        self.refresh_frozen_snap();
        self.boundary_bytes.clear();
        self.pending_pieces.clear();
        self.named_staged.clear();
        self.journaling_record = false;
        self.journal_rollback = None;
        self.journal_op_count = 0;
        self.journal_body_buf.clear();
        if let Some((mut file, _)) = self.journal_file.take() {
            let _ = file.set_len(0).and_then(|()| file.sync());
        } else if self.dir.exists(STANDALONE_JOURNAL_NAME).unwrap_or(false) {
            let _ = self.dir.remove(STANDALONE_JOURNAL_NAME);
            let _ = self.dir.sync();
        }
        self.stopped = None;
        self.damage_tracker = recovered.damage_tracker;
        self.recovery_step = recovered.step;
        self.repaired_on_open = recovered.repaired_files;
        self.incoming_pinned = load_incoming_pins(&*self.dir, reads);
        let _ = self.update_cache_from_footers();
        self.direct_runs = Arc::new(build_direct_runs_map(
            &self.levels.installed().file_ids(),
            &self.meta_cache,
            &self.cache,
        ));
        self.rebuild_newest_version();
        self.schedule_prefetch_for_installed();
        Ok(())
    }

    /// Opens a pinned, resumable [`TransferSender`] over the sealed checkpoint at
    /// `boundary`, using this store's directory, read mode, clock, and pin registry.
    pub fn open_transfer_sender(
        &self,
        boundary: u64,
        cfg: SenderConfig,
    ) -> Result<TransferSender, SenderError> {
        TransferSender::open(
            self.dir.clone(),
            boundary,
            self.config.reads(),
            cfg,
            self.transfer_pins.clone(),
            self.clock.now(),
        )
    }

    /// Builds a 49-byte CL5 [`StorePositionReport`] snapshot for peer acknowledgements.
    pub fn store_position_report(&self, receiving: bool) -> StorePositionReport {
        let mut flags = StorePositionReport::FLAG_HAS_TABLES;
        if receiving {
            flags |= StorePositionReport::FLAG_RECEIVING;
        }
        let (sealed_boundary, sealed_position, seal_hash) = match self.levels.kept_seals().last() {
            Some(seal) => {
                let hash = self
                    .checkpoints
                    .ring()
                    .get(seal.boundary)
                    .unwrap_or([0u8; SEAL_HASH_LEN]);
                (seal.boundary, seal.position, hash)
            }
            None => (0, 0, [0u8; SEAL_HASH_LEN]),
        };
        StorePositionReport {
            applied: self.position.0,
            runs_owed: self.levels.runs_owed(),
            sealed_boundary,
            sealed_position,
            seal_hash,
            flags,
        }
    }

    /// Position of the oldest sealed checkpoint currently kept on disk (`0` when no
    /// sealed checkpoint exists yet; never an unsealed intent's position).
    pub fn oldest_kept_seal_position(&self) -> u64 {
        self.levels
            .kept_seals()
            .first()
            .map_or(0, |seal| seal.position)
    }

    /// Current effective device rate `min(B, L)` in bytes per second.
    pub fn effective_device_rate_bps(&self) -> u64 {
        self.rate_monitor.effective_rate_bps()
    }

    /// Updates the reader view-pool counters exported in [`DiskStoreHealth`].
    pub fn set_reader_health_counts(
        &mut self,
        views_made_exports: u64,
        views_revoked_for_budget: u64,
    ) {
        self.views_made_exports = views_made_exports;
        self.views_revoked_for_budget = views_revoked_for_budget;
    }

    /// Underlying partition store directory.
    pub fn dir(&self) -> &Arc<dyn Dir> {
        &self.dir
    }

    /// Configured two-layer [`DiskStoreSealing`], if any.
    pub fn sealing(&self) -> Option<&DiskStoreSealing> {
        self.sealing.as_ref()
    }

    /// Snapshot of currently recorded [`crate::sealed_block::SetAside`] items on this store.
    pub fn set_aside(&self) -> Vec<crate::sealed_block::SetAside> {
        self.sealing
            .as_ref()
            .map_or_else(Vec::new, DiskStoreSealing::set_aside)
    }

    /// Drains and returns all recorded [`crate::sealed_block::SetAside`] items on this store.
    pub fn take_set_aside(&self) -> Vec<crate::sealed_block::SetAside> {
        self.sealing
            .as_ref()
            .map_or_else(Vec::new, DiskStoreSealing::take_set_aside)
    }

    /// Returns an immutable disk-only [`DiskVersion`] over the currently installed
    /// [`RunList`] (with empty in-memory tables), suitable for publishing as a
    /// checkpoint snapshot to [`Readers::publish_checkpoint`](crate::reader::Readers::publish_checkpoint).
    pub fn checkpoint_version(&self) -> DiskVersion {
        let runs = self.levels.installed();
        DiskVersion {
            at: Lsn(runs.position),
            tables: self.tables_arc.clone(),
            settings: self.settings.clone(),
            active: Arc::new(MemTable::default()),
            frozen: Arc::from(Vec::new()),
            runs,
            direct_runs: self.direct_runs.clone(),
            dir: self.dir.clone(),
            reads: self.config.reads(),
            cache: self.cache.clone(),
            meta_cache: self.meta_cache.clone(),
        }
    }

    /// Forgets run files that were unlinked: their verified footers and all blocks
    /// (filter parts, index blocks, and data blocks) this store's handle holds of them.
    fn forget_runs(&mut self, ids: &[FileId]) {
        self.cache.forget_files(ids);
        self.meta_cache.remove_many(ids);
        self.remove_direct_runs(ids);
    }

    fn maybe_compact_standalone_journal(&mut self) {
        let Some((_, off)) = self.journal_file.as_ref() else {
            return;
        };
        if *off == 0 || !self.frozen.is_empty() || !self.active.is_empty() {
            return;
        }
        let sealed_pos = self
            .levels
            .kept_seals()
            .last()
            .map_or(0, |seal| seal.position);
        if sealed_pos >= self.position.0
            && let Some((file, offset)) = self.journal_file.as_mut()
            && file.set_len(0).and_then(|()| file.sync()).is_ok()
        {
            *offset = 0;
        }
    }

    fn replay_standalone_journal(&mut self) -> Result<(), LadderError> {
        if !self.dir.exists(STANDALONE_JOURNAL_NAME)? {
            return Ok(());
        }
        let mut file = self.dir.open(STANDALONE_JOURNAL_NAME)?;
        let len = usize::try_from(file.len()?).map_err(|_| {
            LadderError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "standalone journal exceeds addressable memory",
            ))
        })?;
        let mut bytes = vec![0u8; len];
        let mut read_off = 0usize;
        while read_off < len {
            let n = file.read_at(read_off as u64, &mut bytes[read_off..])?;
            if n == 0 {
                break;
            }
            read_off += n;
        }
        bytes.truncate(read_off);

        let has_valid_header_after = |from: usize| -> bool {
            let mut p = from;
            while p + JNL_HEADER_LEN <= bytes.len() {
                if bytes[p..p + 4] == JNL_BATCH_MAGIC {
                    let stored_hcrc =
                        u32::from_le_bytes(bytes[p + 24..p + 28].try_into().expect("4 bytes"));
                    if stored_hcrc == zr_base::crc32c(&bytes[p..p + 24]) {
                        return true;
                    }
                }
                p += 1;
            }
            false
        };

        let align = file.write_unit().max(self.dir.write_unit()).max(1);
        let mut off = 0usize;
        let mut last_good_end = 0usize;
        let mut replayed_any = false;
        while off < bytes.len() {
            while off < bytes.len() && bytes[off] == 0 {
                off += 1;
            }
            if off >= bytes.len() {
                break;
            }
            if off + JNL_HEADER_LEN > bytes.len() {
                break;
            }
            let magic_ok = bytes[off..off + 4] == JNL_BATCH_MAGIC;
            let stored_hcrc =
                u32::from_le_bytes(bytes[off + 24..off + 28].try_into().expect("4 bytes"));
            let hcrc_ok = magic_ok && stored_hcrc == zr_base::crc32c(&bytes[off..off + 24]);
            if !hcrc_ok {
                if has_valid_header_after(off + 1) {
                    return Err(LadderError::Unrecoverable {
                        boundary: 0,
                        file: None,
                        block: 0,
                        reason: format!("corrupt standalone journal header at offset {off}"),
                    });
                }
                break;
            }
            let lsn = u64::from_le_bytes(bytes[off + 4..off + 12].try_into().expect("8 bytes"));
            let op_count =
                u32::from_le_bytes(bytes[off + 12..off + 16].try_into().expect("4 bytes"));
            let body_len =
                u32::from_le_bytes(bytes[off + 16..off + 20].try_into().expect("4 bytes")) as usize;
            let body_crc =
                u32::from_le_bytes(bytes[off + 20..off + 24].try_into().expect("4 bytes"));
            let frame_end = match (off + JNL_HEADER_LEN).checked_add(body_len) {
                Some(end) if end <= bytes.len() => end,
                _ => {
                    break;
                }
            };
            let body = &bytes[off + JNL_HEADER_LEN..frame_end];
            if zr_base::crc32c(body) != body_crc {
                if has_valid_header_after(off + JNL_HEADER_LEN) {
                    return Err(LadderError::Unrecoverable {
                        boundary: 0,
                        file: None,
                        block: 0,
                        reason: format!("corrupt standalone journal batch body at LSN {lsn}"),
                    });
                }
                break;
            }

            if lsn > self.position.0 {
                let mut plain_body_buf = Vec::new();
                let body: &[u8] = if let Some(ref sealing) = self.sealing {
                    if body.len() < SEALED_BLOCK_OVERHEAD {
                        return Err(LadderError::Unrecoverable {
                            boundary: 0,
                            file: None,
                            block: 0,
                            reason: format!(
                                "sealed standalone journal batch at LSN {lsn} shorter than overhead"
                            ),
                        });
                    }
                    plain_body_buf.resize(body.len() - SEALED_BLOCK_OVERHEAD, 0);
                    match sealing.open_blob(journal_block_context(lsn), body, &mut plain_body_buf) {
                        Ok(_) => plain_body_buf.as_slice(),
                        Err(BlockSealError::KeyWithheld { .. }) => {
                            off = frame_end;
                            last_good_end = frame_end;
                            continue;
                        }
                        Err(err) => {
                            return Err(LadderError::Unrecoverable {
                                boundary: 0,
                                file: None,
                                block: 0,
                                reason: format!(
                                    "sealed standalone journal batch at LSN {lsn} failed open: {err}"
                                ),
                            });
                        }
                    }
                } else {
                    body
                };
                let Some(writer) = self.record(Lsn(lsn)) else {
                    return Err(LadderError::Unrecoverable {
                        boundary: 0,
                        file: None,
                        block: 0,
                        reason: format!("standalone journal could not replay LSN {lsn}"),
                    });
                };
                let mut boff = 0usize;
                let malformed = || LadderError::Unrecoverable {
                    boundary: 0,
                    file: None,
                    block: 0,
                    reason: format!("malformed standalone journal operation at LSN {lsn}"),
                };
                for _ in 0..op_count {
                    if boff + 3 > body.len() {
                        return Err(malformed());
                    }
                    let op = body[boff];
                    let table = TableId(u16::from_le_bytes([body[boff + 1], body[boff + 2]]));
                    boff += 3;
                    match op {
                        JNL_OP_PUT => {
                            if boff + 4 > body.len() {
                                return Err(malformed());
                            }
                            let klen = u32::from_le_bytes(
                                body[boff..boff + 4].try_into().expect("4 bytes"),
                            ) as usize;
                            boff += 4;
                            if boff + klen + 4 > body.len() {
                                return Err(malformed());
                            }
                            let key = &body[boff..boff + klen];
                            boff += klen;
                            let vlen = u32::from_le_bytes(
                                body[boff..boff + 4].try_into().expect("4 bytes"),
                            ) as usize;
                            boff += 4;
                            if boff + vlen > body.len() {
                                return Err(malformed());
                            }
                            let val = &body[boff..boff + vlen];
                            boff += vlen;
                            writer.put(table, key, val);
                        }
                        JNL_OP_DELETE => {
                            if boff + 4 > body.len() {
                                return Err(malformed());
                            }
                            let klen = u32::from_le_bytes(
                                body[boff..boff + 4].try_into().expect("4 bytes"),
                            ) as usize;
                            boff += 4;
                            if boff + klen > body.len() {
                                return Err(malformed());
                            }
                            let key = &body[boff..boff + klen];
                            boff += klen;
                            writer.delete(table, key);
                        }
                        JNL_OP_DELETE_RANGE => {
                            if boff + 4 > body.len() {
                                return Err(malformed());
                            }
                            let flen = u32::from_le_bytes(
                                body[boff..boff + 4].try_into().expect("4 bytes"),
                            ) as usize;
                            boff += 4;
                            if boff + flen + 4 > body.len() {
                                return Err(malformed());
                            }
                            let from = &body[boff..boff + flen];
                            boff += flen;
                            let tlen = u32::from_le_bytes(
                                body[boff..boff + 4].try_into().expect("4 bytes"),
                            ) as usize;
                            boff += 4;
                            if boff + tlen > body.len() {
                                return Err(malformed());
                            }
                            let to = &body[boff..boff + tlen];
                            boff += tlen;
                            writer.delete_range(table, from, to);
                        }
                        JNL_OP_ADD => {
                            if boff + 8 > body.len() {
                                return Err(malformed());
                            }
                            let lane_count = u32::from_le_bytes(
                                body[boff..boff + 4].try_into().expect("4 bytes"),
                            ) as usize;
                            let klen = u32::from_le_bytes(
                                body[boff + 4..boff + 8].try_into().expect("4 bytes"),
                            ) as usize;
                            boff += 8;
                            let lanes_bytes = lane_count.checked_mul(16).ok_or_else(malformed)?;
                            if boff + klen + lanes_bytes > body.len() {
                                return Err(malformed());
                            }
                            let key = &body[boff..boff + klen];
                            boff += klen;
                            let mut lanes = Vec::with_capacity(lane_count);
                            for _ in 0..lane_count {
                                lanes.push(i128::from_le_bytes(
                                    body[boff..boff + 16].try_into().expect("16 bytes"),
                                ));
                                boff += 16;
                            }
                            writer.add(table, key, &lanes);
                        }
                        _ => return Err(malformed()),
                    }
                }
                if boff != body.len() {
                    return Err(malformed());
                }
                let _ = self.end_record(Vec::new());
                replayed_any = true;
            }
            off = frame_end;
            last_good_end = frame_end;
        }

        let safe_len = last_good_end.div_ceil(align).saturating_mul(align);
        let tail_clean =
            bytes.len() == safe_len && bytes[last_good_end..safe_len].iter().all(|&b| b == 0);
        if !tail_clean {
            file.set_len(last_good_end as u64)?;
            if safe_len > last_good_end {
                let zeros = vec![0u8; safe_len - last_good_end];
                file.write_at(last_good_end as u64, &zeros)?;
            }
            file.sync()?;
        } else if replayed_any {
            file.sync()?;
        }
        if replayed_any {
            self.rebuild_newest_version();
        }
        self.journal_file = Some((file, safe_len as u64));
        Ok(())
    }

    fn pinned_excluding_incoming(&self) -> BTreeSet<FileId> {
        let mut combined = self.extra_pinned.clone();
        combined.extend(self.reader_pinned.iter().copied());
        if let Ok(guard) = self.scrub_pinned.lock() {
            combined.extend(guard.iter().copied());
        }
        self.transfer_pins
            .extend_pinned_live(self.clock.now(), &mut combined);
        combined
    }

    fn all_pinned(&self) -> BTreeSet<FileId> {
        let mut combined = self.pinned_excluding_incoming();
        combined.extend(self.incoming_pinned.iter().copied());
        combined
    }

    /// Whether [`StateStore::step`] currently has runnable flush or inline merge work.
    pub fn has_step_work(&self) -> bool {
        !self.frozen.is_empty()
            || (self.config.run_merges_in_step
                && !self.merges_stalled
                && self
                    .pending_pieces
                    .iter()
                    .any(|p| !self.sweep_hold.blocks(p)))
    }

    /// Attaches or replaces the node-wide [`SharedCacheTracker`] for `partition`,
    /// detaching any prior registration first, and atomically refreshes the shared
    /// [`BlockCache`] limit from the combined declared bytes.
    pub fn set_shared_cache_tracker(
        &mut self,
        partition: u32,
        tracker: Arc<SharedCacheTracker>,
    ) -> u64 {
        if let Some((old_pid, old_gen, old_tracker)) = self.shared_cache_tracker.take() {
            let _ = old_tracker.remove_gen_and_follow(
                old_pid,
                old_gen,
                &self.cache,
                self.config.block_cache_bytes,
                self.config.cache_account_bytes,
            );
        }
        let declared = self.declared_part_bytes();
        let (gen_id, limit) = tracker.register_and_follow(
            partition,
            declared,
            &self.cache,
            self.config.block_cache_bytes,
            self.config.cache_account_bytes,
        );
        self.shared_cache_tracker = Some((partition, gen_id, tracker));
        limit
    }

    /// Checkpoint log position recovered when this store was opened (`Lsn::ZERO` when empty).
    pub fn recovered_position(&self) -> Lsn {
        self.recovered_position
    }

    /// Opaque kernel snapshot bytes recovered from the selected checkpoint intent (empty when
    /// opened fresh or if the checkpoint recorded none).
    pub fn recovered_small(&self) -> &[u8] {
        &self.recovered_small
    }

    /// Whether a fatal write, sync, or read-back failure has stopped this store.
    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some()
    }

    /// Reason this store stopped, if [`DiskStore::is_stopped`] is `true`.
    pub fn stopped_reason(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    /// Latches the store stopped with `reason` (keeping the first failure if already stopped) so
    /// all further mutations are refused until reopened.
    pub fn mark_stopped(&mut self, reason: String) {
        if self.stopped.is_none() {
            self.stopped = Some(reason);
        }
    }

    /// Total bytes of distinct live run files in the currently installed [`RunList`].
    pub fn live_run_bytes(&self) -> u64 {
        self.newest
            .file_sizes()
            .into_iter()
            .fold(0u64, |acc, (_, len)| acc.saturating_add(len))
    }

    /// Cumulative store bytes attributed to this partition (`write_totals.store_device_bytes_written`).
    pub fn store_bytes_written(&self) -> u64 {
        self.write_totals.store_device_bytes_written
    }

    /// Computes the current [`DiskAccount`] given active `bound_threads` (pass
    /// `MergePool::bound_threads()` when backed by a pool).
    pub fn disk_account(&self, bound_threads: usize) -> DiskAccount {
        DiskAccount::compute(
            bound_threads,
            self.settings.piece_bytes,
            self.rate_monitor.effective_rate_bps(),
            self.config.log_reserve_bytes,
        )
    }

    /// Builds and seals a level-0 [`crate::sealed_block::SealedRunImage`] from the current
    /// active memtable under `scope` using `sealer`, returning `Ok(None)` when the active
    /// memtable is empty.
    pub fn seal_active_run(
        &self,
        id: FileId,
        scope: crate::sealed_block::BlockScope,
        sealer: &(impl crate::sealed_block::BlockSealer + ?Sized),
    ) -> Result<Option<crate::sealed_block::SealedRunImage>, crate::sealed_block::SealedRunError>
    {
        if self.active.is_empty() {
            return Ok(None);
        }
        let first_position = self.active.first_position.unwrap_or(self.position.0);
        let last_position = self
            .active
            .last_position
            .max(self.position.0)
            .max(first_position);
        let spec = RunSpec {
            id,
            level: 0,
            last_level: false,
            last: true,
            first_position,
            last_position,
            inputs: Vec::new(),
        };
        let est = (self.active.logical_bytes as usize).saturating_add(64 << 10);
        let mut builder = RunBuilder::with_capacity(spec, &self.settings, est);
        self.active.for_each_entry(|k, entry| match entry {
            MemEntryRef::Put(v) => builder.add(Op::Put, k, v),
            MemEntryRef::Delete => builder.add(Op::Delete, k, &[]),
            MemEntryRef::Add(v) => builder.add(Op::Add, k, v),
        })?;
        for (rf, rt) in self.active.ranges.iter() {
            builder.add_range(rf, rt)?;
        }
        let sealed = builder.finish_sealed(scope, sealer)?;
        Ok(Some(sealed))
    }
}

impl Drop for DiskStore {
    fn drop(&mut self) {
        if let Some((pid, gen_id, tracker)) = self.shared_cache_tracker.take() {
            let _ = tracker.remove_gen_and_follow(
                pid,
                gen_id,
                &self.cache,
                self.config.block_cache_bytes,
                self.config.cache_account_bytes,
            );
        }
    }
}

impl StateWrite for DiskStore {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        if self.journaling_record {
            self.journal_op_count = self.journal_op_count.saturating_add(1);
            self.journal_body_buf.push(JNL_OP_PUT);
            self.journal_body_buf
                .extend_from_slice(&table.0.to_le_bytes());
            self.journal_body_buf
                .extend_from_slice(&(key.len() as u32).to_le_bytes());
            self.journal_body_buf.extend_from_slice(key);
            self.journal_body_buf
                .extend_from_slice(&(value.len() as u32).to_le_bytes());
            self.journal_body_buf.extend_from_slice(value);
        }
        self.active.note_position(self.position.0);
        encode_key_into(table, key, &mut self.key_scratch);
        self.active
            .put(&self.key_scratch, value, &mut self.val_scratch);
        self.changed = true;
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        if self.journaling_record {
            self.journal_op_count = self.journal_op_count.saturating_add(1);
            self.journal_body_buf.push(JNL_OP_DELETE);
            self.journal_body_buf
                .extend_from_slice(&table.0.to_le_bytes());
            self.journal_body_buf
                .extend_from_slice(&(key.len() as u32).to_le_bytes());
            self.journal_body_buf.extend_from_slice(key);
        }
        self.active.note_position(self.position.0);
        encode_key_into(table, key, &mut self.key_scratch);
        self.active.delete(&self.key_scratch);
        self.changed = true;
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        if from >= to {
            return;
        }
        if self.journaling_record {
            self.journal_op_count = self.journal_op_count.saturating_add(1);
            self.journal_body_buf.push(JNL_OP_DELETE_RANGE);
            self.journal_body_buf
                .extend_from_slice(&table.0.to_le_bytes());
            self.journal_body_buf
                .extend_from_slice(&(from.len() as u32).to_le_bytes());
            self.journal_body_buf.extend_from_slice(from);
            self.journal_body_buf
                .extend_from_slice(&(to.len() as u32).to_le_bytes());
            self.journal_body_buf.extend_from_slice(to);
        }
        self.active.note_position(self.position.0);
        self.active
            .delete_range(encode_key(table, from), encode_key(table, to));
        self.changed = true;
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        let width = self.lanes_of(table);
        if width == 0 {
            return;
        }
        if self.journaling_record {
            self.journal_op_count = self.journal_op_count.saturating_add(1);
            self.journal_body_buf.push(JNL_OP_ADD);
            self.journal_body_buf
                .extend_from_slice(&table.0.to_le_bytes());
            self.journal_body_buf
                .extend_from_slice(&(lanes.len() as u32).to_le_bytes());
            self.journal_body_buf
                .extend_from_slice(&(key.len() as u32).to_le_bytes());
            self.journal_body_buf.extend_from_slice(key);
            for lane in lanes {
                self.journal_body_buf.extend_from_slice(&lane.to_le_bytes());
            }
        }
        self.active.note_position(self.position.0);
        encode_key_into(table, key, &mut self.key_scratch);
        self.active
            .add(&self.key_scratch, width, lanes, &mut self.val_scratch);
        self.changed = true;
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        let ikey = encode_key(table, key);
        for mt in std::iter::once(&self.active).chain(self.frozen.iter().rev().map(|f| &*f.table)) {
            match mt.get(&ikey) {
                Some(MemEntryRef::Put(v)) => return Some(v),
                Some(MemEntryRef::Delete) => return None,
                Some(MemEntryRef::Add(v)) if mt.deletes(&ikey) => return Some(v),
                None if mt.deletes(&ikey) => return None,
                _ => {}
            }
        }
        self.named_staged
            .get(&(table, key.to_vec()))
            .and_then(|v| v.as_deref())
    }

    fn boundary(&mut self) {
        self.boundary_requested = true;
    }
}

impl StateStore for DiskStore {
    fn tables(&self) -> &[TableSpec] {
        &self.specs
    }

    fn recorded(&self) -> Option<&[TableSpec]> {
        self.recorded.as_deref()
    }

    fn position(&self) -> Lsn {
        self.position
    }

    fn record(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
        if self.stopped.is_some() || lsn <= self.position {
            return None;
        }
        self.journaling_record = false;
        self.journal_rollback = None;
        self.maybe_auto_freeze();
        self.position = lsn;
        self.record_open = true;
        self.changed = true;
        Some(self)
    }

    fn record_durable(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
        if self.stopped.is_some() || lsn <= self.position {
            return None;
        }
        self.maybe_auto_freeze();
        self.journal_rollback = Some((
            self.position,
            self.active.clone(),
            self.changed,
            self.boundary_requested,
        ));
        self.position = lsn;
        self.record_open = true;
        self.changed = true;
        self.journaling_record = true;
        self.journal_op_count = 0;
        self.journal_body_buf.clear();
        Some(self)
    }

    fn commit_durable(&mut self) -> Result<(), StoreError> {
        self.check_stopped()?;
        let was_journaling = self.journaling_record;
        self.journaling_record = false;
        let rollback = self.journal_rollback.take();
        let restore_rollback = |this: &mut Self, rb: Option<(Lsn, MemTable, bool, bool)>| {
            if let Some((pos, active, changed, boundary_req)) = rb {
                this.position = pos;
                this.active = active;
                this.changed = changed;
                this.boundary_requested = boundary_req;
                this.record_open = false;
            }
        };
        if was_journaling {
            if let Some(ref sealing) = self.sealing {
                let ctx = journal_block_context(self.position.0);
                let sealed = match sealing.seal_blob(ctx, &self.journal_body_buf) {
                    Ok(s) => s,
                    Err(err) => {
                        self.journal_body_buf.fill(0);
                        self.journal_body_buf.clear();
                        self.journal_op_count = 0;
                        restore_rollback(self, rollback);
                        return Err(StoreError::Invalid(err.to_string()));
                    }
                };
                self.journal_body_buf.fill(0);
                self.journal_body_buf = sealed;
            }
            let body_len = match u32::try_from(self.journal_body_buf.len()) {
                Ok(n) => n,
                Err(_) => {
                    restore_rollback(self, rollback);
                    return Err(StoreError::Invalid(
                        "standalone journal batch exceeds 4 GiB".into(),
                    ));
                }
            };
            let body_crc = zr_base::crc32c(&self.journal_body_buf);
            self.journal_frame_buf.clear();
            self.journal_frame_buf
                .reserve(JNL_HEADER_LEN + self.journal_body_buf.len());
            self.journal_frame_buf.extend_from_slice(&JNL_BATCH_MAGIC);
            self.journal_frame_buf
                .extend_from_slice(&self.position.0.to_le_bytes());
            self.journal_frame_buf
                .extend_from_slice(&self.journal_op_count.to_le_bytes());
            self.journal_frame_buf
                .extend_from_slice(&body_len.to_le_bytes());
            self.journal_frame_buf
                .extend_from_slice(&body_crc.to_le_bytes());
            let hcrc = zr_base::crc32c(&self.journal_frame_buf[..24]);
            self.journal_frame_buf
                .extend_from_slice(&hcrc.to_le_bytes());
            self.journal_frame_buf
                .extend_from_slice(&self.journal_body_buf);
            self.journal_body_buf.clear();
            self.journal_op_count = 0;

            if self.journal_file.is_none() {
                let opened = match self.dir.exists(STANDALONE_JOURNAL_NAME) {
                    Ok(true) => match self.dir.open(STANDALONE_JOURNAL_NAME) {
                        Ok(f) => match f.len() {
                            Ok(len) => (f, len),
                            Err(e) => {
                                restore_rollback(self, rollback);
                                return Err(self.latch_fatal(StoreError::Io(e)));
                            }
                        },
                        Err(e) => {
                            restore_rollback(self, rollback);
                            return Err(self.latch_fatal(StoreError::Io(e)));
                        }
                    },
                    Ok(false) => match self.dir.create(STANDALONE_JOURNAL_NAME) {
                        Ok(f) => {
                            if let Err(e) = self.dir.sync() {
                                drop(f);
                                restore_rollback(self, rollback);
                                return Err(self.latch_fatal(StoreError::Io(e)));
                            }
                            (f, 0)
                        }
                        Err(e) => {
                            restore_rollback(self, rollback);
                            return Err(self.latch_fatal(StoreError::Io(e)));
                        }
                    },
                    Err(e) => {
                        restore_rollback(self, rollback);
                        return Err(self.latch_fatal(StoreError::Io(e)));
                    }
                };
                self.journal_file = Some(opened);
            }

            let (write_res, padded_len) = {
                let (file, offset) = self.journal_file.as_mut().expect("opened above");
                let align = file.write_unit().max(self.dir.write_unit()).max(1);
                let rem = self.journal_frame_buf.len() % align;
                if rem != 0 {
                    self.journal_frame_buf
                        .resize(self.journal_frame_buf.len() + (align - rem), 0);
                }
                let frame_len = self.journal_frame_buf.len() as u64;
                let align_u64 = align as u64;
                let at = (*offset).div_ceil(align_u64).saturating_mul(align_u64);
                let res = match file.write_at(at, &self.journal_frame_buf) {
                    Ok(()) => match file.sync() {
                        Ok(()) => {
                            *offset = at + frame_len;
                            Ok(())
                        }
                        Err(sync_err) => {
                            let _ = file.set_len(at);
                            let _ = file.sync();
                            Err(sync_err)
                        }
                    },
                    Err(write_err) => {
                        let _ = file.set_len(at);
                        let _ = file.sync();
                        Err(write_err)
                    }
                };
                (res, frame_len)
            };
            if let Err(e) = write_res {
                self.journal_file = None;
                restore_rollback(self, rollback);
                return Err(self.latch_fatal(StoreError::Io(e)));
            }
            self.write_totals.record_store_write(padded_len);
        }
        let _ = self.publish();
        Ok(())
    }

    fn publish(&mut self) -> Option<Arc<dyn StateVersion>> {
        self.maybe_auto_freeze();
        if !self.changed {
            return None;
        }
        self.rebuild_newest_version();
        Some(self.newest.clone())
    }

    fn version(&self) -> Arc<dyn StateVersion> {
        self.newest.clone()
    }

    fn wanted(&self) -> bool {
        self.changed
    }

    fn checkpoint_bytes(&self) -> u64 {
        let frozen: u64 = self.frozen.iter().map(|f| f.logical_bytes).sum();
        self.active.logical_bytes.saturating_add(frozen)
    }

    fn step(&mut self) -> Result<bool, StoreError> {
        self.check_stopped()?;
        self.maybe_auto_freeze();
        // Flushes and their read-backs always take priority over merge pieces.
        if !self.frozen.is_empty() {
            return Ok(self.flush_next()?.is_some());
        }
        if self.config.run_merges_in_step && !self.merges_stalled && !self.pending_pieces.is_empty()
        {
            return Ok(self.run_next_piece()?.is_some());
        }
        Ok(false)
    }

    fn must_wait(&self) -> bool {
        self.frozen.len() >= self.config.frozen_max
            || self.levels.runs_owed() >= self.config.l0_hard
    }

    fn checkpoint(&mut self, out: &mut Vec<u8>) -> Result<(), StoreError> {
        self.maybe_auto_freeze();
        out.extend_from_slice(DESCRIPTOR_MAGIC);
        out.extend_from_slice(&self.position.0.to_le_bytes());
        let (boundary, hash) = self
            .checkpoints
            .newest_sealed()
            .unwrap_or((0, [0u8; SEAL_HASH_LEN]));
        out.extend_from_slice(&boundary.to_le_bytes());
        out.extend_from_slice(&hash);
        encode_tables(&self.specs, out);
        Ok(())
    }

    fn restore(&mut self, at: Lsn, bytes: &[u8]) -> Result<usize, StoreError> {
        let head_len = DESCRIPTOR_MAGIC.len() + 8 + 8 + SEAL_HASH_LEN;
        if bytes.len() < head_len || &bytes[..DESCRIPTOR_MAGIC.len()] != DESCRIPTOR_MAGIC {
            return Err(StoreError::Corrupt(
                "invalid disk store checkpoint descriptor header".to_string(),
            ));
        }
        let (decoded, took) = decode_tables(&bytes[head_len..])
            .map_err(|e| StoreError::Corrupt(format!("invalid table metadata: {e}")))?;
        self.recorded = Some(decoded);
        if at > self.position {
            self.position = at;
        }
        Ok(head_len + took)
    }
}

fn fmt_err_to_store(err: FormatError) -> StoreError {
    match err {
        FormatError::Refused { .. }
        | FormatError::OutOfRange { .. }
        | FormatError::SettingsDiffer { .. } => StoreError::Invalid(err.to_string()),
        _ => StoreError::Corrupt(err.to_string()),
    }
}

fn run_err_to_store(err: RunError) -> StoreError {
    match err {
        RunError::Io(e) => StoreError::Io(e),
        RunError::Full(e) => StoreError::Full(e.to_string()),
        RunError::Format(e) => fmt_err_to_store(e),
        RunError::ReadBack { .. } => StoreError::Corrupt(err.to_string()),
    }
}

fn cp_err_to_store(err: CheckpointError) -> StoreError {
    match err {
        CheckpointError::Io(e) => StoreError::Io(e),
        CheckpointError::Format(e) => fmt_err_to_store(e),
        CheckpointError::ReadBack { .. } | CheckpointError::TooLarge { .. } => {
            StoreError::Corrupt(err.to_string())
        }
    }
}
