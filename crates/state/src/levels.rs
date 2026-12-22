//! Run lists, installed snapshots, the deterministic logical list, and the sealed frontier `F`.
//!
//! Two views of a partition's files coexist:
//!
//! - The **installed list** ([`RunList`]), published as an immutable [`Arc`] at every flush and
//!   every piece install. Readers and lookups inspect a `RunList` without taking any lock: a
//!   flushed run is visible immediately, and an active merge exposes its outputs strictly below
//!   its cursor and its inputs strictly at or above its cursor so no key or counter operand is
//!   ever read twice.
//! - The **logical list** inside [`Levels`], which plans boundaries strictly in order `1, 2, ...`
//!   using only deterministic metadata derived from the log and [`Settings`]. A piece finished
//!   before the piece below it in the same merge is held aside until the lower piece installs, so
//!   cursors move only in key order and checkpoint seals ([`Seal`]) are byte-for-byte identical on
//!   every replica.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::io;
use std::sync::Arc;

use zr_io::Dir;

use crate::block::Op;
use crate::cache::BlockCache;
use crate::erase::{self, EraseAction, KeyRange, RunKeyInput};

/// A single live `(key, value)` row returned by a run-list scan.
pub type ScanRow = (Vec<u8>, Vec<u8>);
use crate::footer::{Counts, Footer, TableRange};
use crate::format::{BOUNDARY_MAX, COUNTER_LANES_MAX, FileId, FormatError, Settings, table_of};
use crate::index::IndexBlock;
use crate::listing::{Intent, KnownFile, MergeUnderWay, Piece, Seal, SealedFile};
use crate::rule::{self, MAX_PIECES_PER_BOUNDARY};
use crate::run::{Blocks, BuiltRun, Found, OwnedEntry, Run, RunError};

/// Maximum number of deterministic key/byte cut hints retained per file for piece splitting.
pub const MAX_CUT_HINTS: usize = 64;

/// A deterministic key boundary inside a run file with cumulative data bytes up to and including
/// the block ending at `key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutHint {
    /// Last key of the sampled block or index entry.
    pub key: Vec<u8>,
    /// Cumulative data bytes of the file through this key.
    pub cumulative_bytes: u64,
}

/// Deterministic metadata for one run file on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMeta {
    /// Its id by place `(boundary, job, index)`.
    pub id: FileId,
    /// The level it currently occupies in the list.
    pub level: u8,
    /// The level it was originally written for (`footer.level`).
    pub written_level: u8,
    /// Total file length on disk, including parity and trailer.
    pub len: u64,
    /// SHA-256 hash of its index and footer blocks.
    pub footer_hash: [u8; 32],
    /// First log position represented in the file.
    pub first_position: u64,
    /// Last log position represented in the file.
    pub last_position: u64,
    /// Least key (point entry or range deletion start).
    pub first_key: Vec<u8>,
    /// Greatest key (point entry or range deletion exclusive end).
    pub last_key: Vec<u8>,
    /// True when `last_key` is strictly the exclusive end of a range deletion (no point entry at
    /// `last_key`).
    pub last_key_exclusive: bool,
    /// Entry and byte counts.
    pub counts: Counts,
    /// Tables present in the file, ascending.
    pub tables: Vec<TableRange>,
    /// Input file ids read to produce this file (empty for flushed runs).
    pub inputs: Vec<FileId>,
    /// Range deletions carried by this file, sorted and non-overlapping.
    pub ranges: Vec<(Vec<u8>, Vec<u8>)>,
    /// Sampled key/byte cut points derived purely from the file's index.
    pub cut_hints: Vec<CutHint>,
}

fn is_last_key_exclusive(footer: &Footer, ranges: &[(Vec<u8>, Vec<u8>)]) -> bool {
    if ranges.is_empty() {
        return false;
    }
    if footer.counts.entries == 0 {
        return true;
    }
    footer
        .index
        .last()
        .is_some_and(|d| footer.last_key > d.last_key)
}

fn hints_from_dir(footer: &Footer) -> Vec<CutHint> {
    let bs = u64::from(footer.block_size);
    let n = footer.index.len();
    if n == 0 {
        return Vec::new();
    }
    let step = n.div_ceil(MAX_CUT_HINTS);
    let mut out: Vec<CutHint> = Vec::with_capacity(n.min(MAX_CUT_HINTS));
    let mut cum_blocks = 0u64;
    for (i, d) in footer.index.iter().enumerate() {
        cum_blocks += u64::from(d.entries);
        if i % step == 0 || i + 1 == n {
            let cum_bytes = cum_blocks * bs;
            if let Some(last) = out.last_mut()
                && last.key == d.last_key
            {
                last.cumulative_bytes = cum_bytes;
            } else {
                out.push(CutHint {
                    key: d.last_key.clone(),
                    cumulative_bytes: cum_bytes,
                });
            }
        }
    }
    out
}

fn sample_block_hints(all: Vec<CutHint>) -> Vec<CutHint> {
    let n = all.len();
    if n <= MAX_CUT_HINTS {
        return all;
    }
    let step = n.div_ceil(MAX_CUT_HINTS);
    let mut out = Vec::with_capacity(MAX_CUT_HINTS);
    for (i, h) in all.into_iter().enumerate() {
        if i % step == 0 || i + 1 == n {
            out.push(h);
        }
    }
    out
}

fn collect_index_block_hints(
    footer: &Footer,
    mut read_index: impl FnMut(u32) -> Result<Vec<u8>, RunError>,
) -> Result<Vec<CutHint>, RunError> {
    if footer.index.is_empty() {
        return Ok(Vec::new());
    }
    if footer.index.len() >= 16 {
        return Ok(hints_from_dir(footer));
    }
    let bs = u64::from(footer.block_size);
    let mut all: Vec<CutHint> = Vec::new();
    for d in &footer.index {
        let block = read_index(d.slot)?;
        let ib = IndexBlock::parse(&block, footer.id, d.slot)?;
        for entry in ib.iter() {
            let cum_bytes = u64::from(entry.slot + 1) * bs;
            if let Some(last) = all.last_mut()
                && last.key.as_slice() == entry.last_key
            {
                last.cumulative_bytes = cum_bytes;
            } else {
                all.push(CutHint {
                    key: entry.last_key.to_vec(),
                    cumulative_bytes: cum_bytes,
                });
            }
        }
    }
    Ok(sample_block_hints(all))
}

impl FileMeta {
    /// Extracts deterministic metadata from a freshly built run and its range deletions.
    pub fn from_built(built: &BuiltRun, ranges: Vec<(Vec<u8>, Vec<u8>)>) -> FileMeta {
        let footer = &built.footer;
        let bs = built.layout.block_size();
        let cut_hints = collect_index_block_hints(footer, |slot| {
            let at = slot as usize * bs;
            Ok(built.image[at..at + bs].to_vec())
        })
        .unwrap_or_else(|_| hints_from_dir(footer));
        let last_key_exclusive = is_last_key_exclusive(footer, &ranges);
        FileMeta {
            id: footer.id,
            level: footer.level,
            written_level: footer.level,
            len: built.layout.file_len(),
            footer_hash: built.footer_hash(),
            first_position: footer.first_position,
            last_position: footer.last_position,
            first_key: footer.first_key.clone(),
            last_key: footer.last_key.clone(),
            last_key_exclusive,
            counts: footer.counts,
            tables: footer.tables.clone(),
            inputs: footer.inputs.clone(),
            ranges,
            cut_hints,
        }
    }

    /// Extracts deterministic metadata from an opened run and its backing blocks.
    pub fn from_run(
        run: &Run,
        blocks: &(impl Blocks + ?Sized),
        level: u8,
        footer_hash: [u8; 32],
    ) -> Result<FileMeta, RunError> {
        let footer = run.footer();
        let bs = run.layout().block_size();
        let ranges = run.ranges().to_vec();
        let cut_hints = collect_index_block_hints(footer, |slot| {
            let mut buf = vec![0u8; bs];
            blocks.read(slot, &mut buf)?;
            Ok(buf)
        })?;
        let last_key_exclusive = is_last_key_exclusive(footer, &ranges);
        Ok(FileMeta {
            id: footer.id,
            level,
            written_level: footer.level,
            len: run.layout().file_len(),
            footer_hash,
            first_position: footer.first_position,
            last_position: footer.last_position,
            first_key: footer.first_key.clone(),
            last_key: footer.last_key.clone(),
            last_key_exclusive,
            counts: footer.counts,
            tables: footer.tables.clone(),
            inputs: footer.inputs.clone(),
            ranges,
            cut_hints,
        })
    }

    /// Logical key and value bytes stored in this file.
    pub fn logical_bytes(&self) -> u64 {
        self.counts
            .key_bytes
            .saturating_add(self.counts.value_bytes)
    }

    /// Conservative upper bound on logical bytes that this file can contribute after merging
    /// (accounting for any short counter operand padded up to `COUNTER_LANES_MAX * 16` bytes).
    pub fn upper_bound_bytes(&self) -> u64 {
        let add_pad = self
            .counts
            .adds
            .saturating_mul(u64::from(COUNTER_LANES_MAX) * 16);
        self.logical_bytes().saturating_add(add_pad)
    }

    /// The single table id if this file holds entries/ranges of exactly one table.
    pub fn single_table(&self) -> Option<u16> {
        (self.tables.len() == 1).then(|| self.tables[0].table)
    }

    /// Whether this file's key span overlaps `other`'s key span.
    pub fn overlaps_file(&self, other: &FileMeta) -> bool {
        erase::spans_overlap(
            &self.first_key,
            &self.last_key,
            self.last_key_exclusive,
            &other.first_key,
            &other.last_key,
            other.last_key_exclusive,
        )
    }

    /// Whether `key` falls inside this file's `[first_key, last_key]` (or exclusive upper bound).
    pub fn contains_key(&self, key: &[u8]) -> bool {
        key >= self.first_key.as_slice()
            && (key < self.last_key.as_slice()
                || (!self.last_key_exclusive && key == self.last_key.as_slice()))
    }

    /// Returns a clone with `level` updated.
    pub fn at_level(&self, level: u8) -> FileMeta {
        let mut copy = self.clone();
        copy.level = level;
        copy
    }

    /// Converts to a checkpoint intent's [`KnownFile`].
    pub fn to_known_file(&self) -> KnownFile {
        KnownFile {
            id: self.id,
            level: self.level,
            len: self.len,
            first_key: self.first_key.clone(),
            last_key: self.last_key.clone(),
            counts: self.counts,
        }
    }

    /// Converts to a checkpoint seal's [`SealedFile`].
    pub fn to_sealed_file(&self) -> SealedFile {
        SealedFile {
            id: self.id,
            level: self.level,
            len: self.len,
            footer_hash: self.footer_hash,
        }
    }
}

/// One sorted run: disjoint files ordered ascending by `first_key`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunGroup {
    /// Files belonging to this run, sorted by `first_key` and non-overlapping.
    pub files: Vec<FileMeta>,
    /// If `Some(tid)`, every file belongs to the `appended`-marked table `tid`.
    pub appended_table: Option<u16>,
}

impl RunGroup {
    /// Builds a single-file run.
    pub fn single(file: FileMeta, appended_table: Option<u16>) -> RunGroup {
        RunGroup {
            files: vec![file],
            appended_table,
        }
    }

    /// Builds a run sorted by `first_key`.
    pub fn new(mut files: Vec<FileMeta>, appended_table: Option<u16>) -> RunGroup {
        files.sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
        debug_assert!(
            files.windows(2).all(|w| !w[0].overlaps_file(&w[1])),
            "RunGroup files must be strictly disjoint"
        );
        RunGroup {
            files,
            appended_table,
        }
    }

    /// Binary-searches for the unique file whose key span contains `key`.
    pub fn find_file(&self, key: &[u8]) -> Option<&FileMeta> {
        let i = self
            .files
            .partition_point(|f| f.first_key.as_slice() <= key);
        if i == 0 {
            return None;
        }
        let f = &self.files[i - 1];
        f.contains_key(key).then_some(f)
    }

    /// Logical key+value bytes across all files in this run.
    pub fn logical_bytes(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.logical_bytes()))
    }

    /// Whether this run has no files.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    fn set_level(&mut self, level: u8) {
        for f in &mut self.files {
            f.level = level;
        }
    }

    fn replace_file(&mut self, target: FileId, replacement: &[FileMeta]) -> bool {
        let Some(pos) = self.files.iter().position(|f| f.id == target) else {
            return false;
        };
        self.files.remove(pos);
        self.files.extend(replacement.iter().cloned());
        self.files
            .sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
        true
    }

    fn remove_file(&mut self, target: FileId) -> bool {
        let before = self.files.len();
        self.files.retain(|f| f.id != target);
        self.files.len() != before
    }
}

/// An in-progress merge inside an immutable [`RunList`]: outputs are read strictly below `cursor`
/// and inputs are read strictly at or above `cursor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveMergeView {
    /// Merge identifier assigned when the merge began.
    pub merge_id: u64,
    /// Source level of the merge.
    pub src_level: u8,
    /// Destination level of the merge.
    pub dst_level: u8,
    /// `Some(tid)` when merging a single `appended`-marked table below level 0.
    pub appended_table: Option<u16>,
    /// Input runs in newest-to-oldest order. Read only at keys `>= cursor`.
    pub inputs: Vec<RunGroup>,
    /// Installed output files so far (written and moved), sorted disjoint. Read only `< cursor`.
    pub outputs: Vec<FileMeta>,
    /// Installed cursor key, or `None` before the first piece installs.
    pub cursor: Option<Vec<u8>>,
}

impl ActiveMergeView {
    /// Returns the files consulted for a point lookup of `key`, ordered newest to oldest.
    pub fn files_for_key<'a>(&'a self, key: &[u8], out: &mut Vec<&'a FileMeta>) {
        if self.cursor.as_deref().is_some_and(|c| key < c) {
            let i = self
                .outputs
                .partition_point(|f| f.first_key.as_slice() <= key);
            if i > 0 && self.outputs[i - 1].contains_key(key) {
                out.push(&self.outputs[i - 1]);
            }
        } else {
            for run in &self.inputs {
                if let Some(f) = run.find_file(key) {
                    out.push(f);
                }
            }
        }
    }
}

/// One chronological slot within a level of a [`RunList`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LevelSlot {
    /// A settled run of disjoint files.
    Run(RunGroup),
    /// A merge whose pieces are installing in key order.
    Merging(ActiveMergeView),
}

/// An immutable published snapshot of installed run files across all levels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunList {
    /// Monotonic publication stamp.
    pub stamp: u64,
    /// Newest flushed boundary included in this list (0 when empty).
    pub boundary: u64,
    /// Newest log position flushed into this list (0 when empty).
    pub position: u64,
    /// Newest boundary installed whole (`F`).
    pub sealed_frontier: u64,
    /// Levels `0..=last_level`; within each level slots are ordered newest first.
    pub levels: Vec<Vec<LevelSlot>>,
}

/// Handle to an opened run and its backing block source for lookups and scans.
pub trait RunSource {
    /// Opens `meta` and passes its [`Run`], backing [`Blocks`], and optional [`BlockCache`] to `f`.
    fn with_run<R>(
        &self,
        meta: &FileMeta,
        f: impl FnOnce(&Run, &dyn Blocks, Option<&BlockCache>) -> Result<R, RunError>,
    ) -> Result<R, RunError>;
}

/// Result of a counted point lookup on a [`RunList`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupOutcome {
    /// Resolved value if the key is live, or `None` if absent/deleted.
    pub value: Option<Vec<u8>>,
    /// Number of candidate files actually consulted across levels.
    pub runs_asked: usize,
}

impl RunList {
    /// An empty run list with `last_level` (`>= 2`).
    pub fn empty(last_level: u8) -> RunList {
        RunList {
            stamp: 0,
            boundary: 0,
            position: 0,
            sealed_frontier: 0,
            levels: vec![Vec::new(); usize::from(last_level) + 1],
        }
    }

    /// Index of the deepest level (`levels.len() - 1`).
    pub fn last_level(&self) -> u8 {
        (self.levels.len() - 1) as u8
    }

    /// Collects every [`FileId`] referenced anywhere in this snapshot (inputs and outputs of
    /// active merges included).
    pub fn file_ids(&self) -> BTreeSet<FileId> {
        let mut ids = BTreeSet::new();
        for level in &self.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => ids.extend(g.files.iter().map(|f| f.id)),
                    LevelSlot::Merging(m) => {
                        for g in &m.inputs {
                            ids.extend(g.files.iter().map(|f| f.id));
                        }
                        ids.extend(m.outputs.iter().map(|f| f.id));
                    }
                }
            }
        }
        ids
    }

    /// Visits the candidate files consulted for `key` in strict newest-to-oldest order,
    /// respecting active merge cursors, without allocating. Stops early when `visit`
    /// returns `false`.
    pub(crate) fn for_each_candidate_file<'a>(
        &'a self,
        key: &[u8],
        mut visit: impl FnMut(&'a FileMeta) -> bool,
    ) {
        for level in &self.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => {
                        if let Some(f) = g.find_file(key)
                            && !visit(f)
                        {
                            return;
                        }
                    }
                    LevelSlot::Merging(m) => {
                        if m.cursor.as_deref().is_some_and(|c| key < c) {
                            let i = m.outputs.partition_point(|f| f.first_key.as_slice() <= key);
                            if i > 0
                                && m.outputs[i - 1].contains_key(key)
                                && !visit(&m.outputs[i - 1])
                            {
                                return;
                            }
                        } else {
                            for run in &m.inputs {
                                if let Some(f) = run.find_file(key)
                                    && !visit(f)
                                {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Returns the candidate files consulted for `key` in strict newest-to-oldest order,
    /// respecting active merge cursors.
    pub fn candidate_files<'a>(&'a self, key: &[u8]) -> Vec<&'a FileMeta> {
        let mut out = Vec::new();
        for level in &self.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => {
                        if let Some(f) = g.find_file(key) {
                            out.push(f);
                        }
                    }
                    LevelSlot::Merging(m) => m.files_for_key(key, &mut out),
                }
            }
        }
        out
    }

    /// Counts how many runs in this snapshot a point lookup of `key` could examine (inputs above
    /// active cursors, outputs below them).
    pub fn active_run_count_for_table(&self, table: u16, is_appended: bool) -> usize {
        let mut count = 0usize;
        for (l, level) in self.levels.iter().enumerate() {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => {
                        if l == 0
                            || (is_appended && g.appended_table == Some(table))
                            || (!is_appended && g.appended_table.is_none())
                        {
                            count += 1;
                        }
                    }
                    LevelSlot::Merging(m) => {
                        if l == 0
                            || (is_appended
                                && (m.appended_table == Some(table) || m.src_level == 0))
                            || (!is_appended && m.appended_table.is_none())
                        {
                            // At any single key a lookup inspects either outputs (1 run) or
                            // inputs (m.inputs.len() runs), never both.
                            count += m.inputs.len().max(1);
                        }
                    }
                }
            }
        }
        count
    }

    /// Point lookup for `key`, folding counter operands and honoring range deletions (including a
    /// range deletion in the same run beneath a point `Add`).
    pub fn get(
        &self,
        source: &impl RunSource,
        settings: &Settings,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, RunError> {
        Ok(self.get_counted(source, settings, key)?.value)
    }

    /// Point lookup returning both the resolved value and the number of files queried.
    pub fn get_counted(
        &self,
        source: &impl RunSource,
        settings: &Settings,
        key: &[u8],
    ) -> Result<LookupOutcome, RunError> {
        let lanes = table_of(key)
            .and_then(|t| settings.table(t))
            .map_or(0, |t| usize::from(t.kind));
        let candidates = self.candidate_files(key);
        let mut acc: Option<[i128; 4]> = None;
        let mut runs_asked = 0usize;

        for meta in candidates {
            runs_asked += 1;
            let (found, same_run_del) = source.with_run(meta, |run, blocks, cache| {
                let found = run.get(blocks, cache, key)?;
                let del = matches!(found, Found::Entry { op: Op::Add, .. }) && run.deletes(key);
                Ok((found, del))
            })?;
            match found {
                Found::Entry { op: Op::Put, value } => {
                    let out = if lanes > 0
                        && let Some(mut sum) = acc
                    {
                        erase::fold_counter(&mut sum, lanes, &value);
                        erase::encode_counter(&sum, lanes)
                    } else {
                        value
                    };
                    return Ok(LookupOutcome {
                        value: Some(out),
                        runs_asked,
                    });
                }
                Found::Entry { op: Op::Delete, .. } | Found::Deleted => {
                    let out = acc.map(|sum| erase::encode_counter(&sum, lanes));
                    return Ok(LookupOutcome {
                        value: out,
                        runs_asked,
                    });
                }
                Found::Entry { op: Op::Add, value } => {
                    let sum = acc.get_or_insert([0i128; 4]);
                    if lanes > 0 {
                        erase::fold_counter(sum, lanes, &value);
                    }
                    if same_run_del {
                        return Ok(LookupOutcome {
                            value: Some(erase::encode_counter(sum, lanes)),
                            runs_asked,
                        });
                    }
                }
                Found::Absent => {}
            }
        }

        Ok(LookupOutcome {
            value: acc.map(|sum| erase::encode_counter(&sum, lanes)),
            runs_asked,
        })
    }

    /// Reads a counter key's decoded lanes (`None` if absent/deleted).
    pub fn get_counter(
        &self,
        source: &impl RunSource,
        settings: &Settings,
        key: &[u8],
    ) -> Result<Option<[i128; 4]>, RunError> {
        let lanes = table_of(key)
            .and_then(|t| settings.table(t))
            .map_or(0, |t| usize::from(t.kind));
        let Some(bytes) = self.get(source, settings, key)? else {
            return Ok(None);
        };
        let mut out = [0i128; 4];
        if lanes > 0 {
            zr_core::counter_lanes(&bytes, &mut out[..lanes]);
        }
        Ok(Some(out))
    }

    /// Scans all live `(key, value)` pairs in `[from, to)` in ascending key order, using a k-way
    /// merge across visible runs while clipping active merges at their cursors.
    pub fn scan_forward(
        &self,
        source: &impl RunSource,
        settings: &Settings,
        from: &[u8],
        to: Option<&[u8]>,
    ) -> Result<Vec<ScanRow>, RunError> {
        let mut out = Vec::new();
        self.scan(source, settings, from, to, false, &mut |k, v| {
            out.push((k, v));
            true
        })?;
        Ok(out)
    }

    /// Scans all live `(key, value)` pairs in `[from, to)` in descending key order.
    pub fn scan_backward(
        &self,
        source: &impl RunSource,
        settings: &Settings,
        from: &[u8],
        to: Option<&[u8]>,
    ) -> Result<Vec<ScanRow>, RunError> {
        let mut out = Vec::new();
        self.scan(source, settings, from, to, true, &mut |k, v| {
            out.push((k, v));
            true
        })?;
        Ok(out)
    }

    /// Visits the live `(key, value)` pairs in `[from, to)`, in ascending key order or in
    /// descending order if `reverse`, until `visit` returns `false`; returns whether it visited
    /// them all. A k-way merge across the visible runs that clips active merges at their
    /// cursors. Each file is read a piece at a time, from where the last piece ended, so what a
    /// scan reads and holds follows the pairs it visits, not the size of `[from, to)`: a piece
    /// starts at [`SCAN_PIECE_FIRST`] entries, or one block back, and doubles as the scan goes
    /// on, up to [`SCAN_PIECE_ENTRIES`] entries or [`SCAN_PIECE_BYTES`] bytes, or
    /// [`SCAN_PIECE_BLOCKS`] blocks back.
    pub(crate) fn scan(
        &self,
        source: &impl RunSource,
        settings: &Settings,
        from: &[u8],
        to: Option<&[u8]>,
        reverse: bool,
        visit: &mut dyn FnMut(Vec<u8>, Vec<u8>) -> bool,
    ) -> Result<bool, RunError> {
        if let Some(hi) = to
            && from >= hi
        {
            return Ok(true);
        }
        let scan_range = KeyRange::new(
            (!from.is_empty()).then(|| from.to_vec()),
            to.map(ToOwned::to_owned),
        );

        // Build ranked sources (rank 0 = newest). Each source is a sorted list of non-overlapping
        // files plus its clipped range deletions.
        let mut sources: Vec<ScanSource> = Vec::new();
        let mut push_files = |files: &[FileMeta], clip_opt: Option<KeyRange>| {
            let clip = match clip_opt {
                Some(c) => match intersect_ranges(&scan_range, &c) {
                    Some(x) => x,
                    None => return,
                },
                None => scan_range.clone(),
            };
            let matching: Vec<FileMeta> = files
                .iter()
                .filter(|f| clip.overlaps_span(&f.first_key, &f.last_key, f.last_key_exclusive))
                .cloned()
                .collect();
            if matching.is_empty() {
                return;
            }
            let mut ranges = Vec::new();
            for f in &matching {
                for (s, e) in &f.ranges {
                    if let Some(pair) = clip.clip_pair(s, e) {
                        ranges.push(pair);
                    }
                }
            }
            let file = if reverse { matching.len() } else { 0 };
            sources.push(ScanSource {
                files: matching,
                clip,
                ranges: merge_spans(ranges),
                entries: VecDeque::new(),
                file,
                resume: None,
                piece: if reverse { 1 } else { SCAN_PIECE_FIRST },
            });
        };

        for level in &self.levels {
            for slot in level {
                match slot {
                    LevelSlot::Run(g) => push_files(&g.files, None),
                    LevelSlot::Merging(m) => {
                        if let Some(c) = &m.cursor {
                            push_files(&m.outputs, Some(KeyRange::new(None, Some(c.clone()))));
                        }
                        let in_clip = m
                            .cursor
                            .as_ref()
                            .map(|c| KeyRange::new(Some(c.clone()), None));
                        for g in &m.inputs {
                            push_files(&g.files, in_clip.clone());
                        }
                    }
                }
            }
        }

        let mut heap = BinaryHeap::new();
        for (rank, src) in sources.iter_mut().enumerate() {
            if let Some(e) = src.next(source, reverse)? {
                heap.push(ScanItem {
                    key: e.key,
                    rank,
                    reverse,
                    op: e.op,
                    value: e.value,
                });
            }
        }

        let mut same_key: Vec<ScanItem> = Vec::new();
        while let Some(first) = heap.pop() {
            let key = first.key.clone();
            same_key.clear();
            same_key.push(first);
            while heap.peek().is_some_and(|h| h.key == key) {
                same_key.push(heap.pop().expect("peeked"));
            }

            let lanes = table_of(&key)
                .and_then(|t| settings.table(t))
                .map_or(0, |t| usize::from(t.kind));
            let mut run_inputs: Vec<RunKeyInput<'_>> = Vec::with_capacity(same_key.len() + 2);
            let mut sk = 0usize;
            for (rank, src) in sources.iter().enumerate() {
                let pt = if sk < same_key.len() && same_key[sk].rank == rank {
                    let item = &same_key[sk];
                    sk += 1;
                    Some((item.op, item.value.as_slice()))
                } else {
                    None
                };
                let rdel = spans_cover(&src.ranges, &key);
                if pt.is_some() || rdel {
                    run_inputs.push((pt, rdel));
                }
            }
            let (resolved, _) = erase::resolve_key(lanes, true, false, &run_inputs);
            drop(run_inputs);

            for item in same_key.drain(..) {
                if let Some(next) = sources[item.rank].next(source, reverse)? {
                    heap.push(ScanItem {
                        key: next.key,
                        rank: item.rank,
                        reverse,
                        op: next.op,
                        value: next.value,
                    });
                }
            }
            if let Some((Op::Put | Op::Add, val)) = resolved
                && !visit(key, val)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Entries the first piece of a file a forward scan reads holds at most.
pub(crate) const SCAN_PIECE_FIRST: usize = 32;
/// Entries a piece of a file a forward scan reads holds at most, once it has grown.
pub(crate) const SCAN_PIECE_ENTRIES: usize = 4096;
/// Bytes of keys and values a piece of a file a forward scan reads holds at most, past its
/// first entry.
pub(crate) const SCAN_PIECE_BYTES: usize = 256 << 10;
/// Blocks back from where it ends a piece of a file a reverse scan reads starts at most, once
/// it has grown.
pub(crate) const SCAN_PIECE_BLOCKS: usize = 16;

/// One ranked source of a scan: a sorted list of non-overlapping files, read a piece at a time.
struct ScanSource {
    files: Vec<FileMeta>,
    clip: KeyRange,
    /// Its range deletions inside `clip`, sorted and not overlapping.
    ranges: Vec<(Vec<u8>, Vec<u8>)>,
    /// The entries of the piece read last not yet merged, in the scan's order.
    entries: VecDeque<OwnedEntry>,
    /// Forward, the file the next piece is read from; in reverse, the one after it.
    file: usize,
    /// Where the next piece of that file starts: forward, past this key; in reverse, before it.
    /// `None` for its start, or in reverse for the clip's end.
    resume: Option<Vec<u8>>,
    /// Forward, the entries the next piece holds at most; in reverse, the blocks back it starts.
    piece: usize,
}

impl ScanSource {
    /// Its next entry in the scan's order, reading the next piece if it holds none.
    fn next(
        &mut self,
        source: &impl RunSource,
        reverse: bool,
    ) -> Result<Option<OwnedEntry>, RunError> {
        loop {
            if let Some(e) = self.entries.pop_front() {
                return Ok(Some(e));
            }
            if reverse {
                if self.file == 0 {
                    return Ok(None);
                }
                self.read_back(source)?;
            } else {
                if self.file >= self.files.len() {
                    return Ok(None);
                }
                self.read_on(source)?;
            }
        }
    }

    /// Reads the next piece of the file a forward scan is in.
    fn read_on(&mut self, source: &impl RunSource) -> Result<(), RunError> {
        let meta = &self.files[self.file];
        let start = self.clip.start.as_deref().unwrap_or(&[]);
        let end = self.clip.end.as_deref();
        let resume = self.resume.take();
        let from = resume.as_deref().unwrap_or(start);
        let want = self.piece;
        let (piece, more) = source.with_run(meta, |run, blocks, _| {
            let mut v = Vec::new();
            let mut bytes = 0usize;
            for item in run.cursor(blocks, from)? {
                let e = item?;
                if resume.as_deref().is_some_and(|k| e.key.as_slice() <= k) {
                    continue;
                }
                if end.is_some_and(|hi| e.key.as_slice() >= hi) {
                    return Ok((v, false));
                }
                bytes += e.key.len() + e.value.len();
                v.push(e);
                if v.len() >= want || bytes >= SCAN_PIECE_BYTES {
                    return Ok((v, true));
                }
            }
            Ok((v, false))
        })?;
        self.piece = want.saturating_mul(2).min(SCAN_PIECE_ENTRIES);
        match piece.last() {
            Some(last) if more => self.resume = Some(last.key.clone()),
            _ => self.file += 1,
        }
        self.entries.extend(piece);
        Ok(())
    }

    /// Reads the piece before the one read last of the file a reverse scan is in.
    fn read_back(&mut self, source: &impl RunSource) -> Result<(), RunError> {
        let meta = &self.files[self.file - 1];
        let start = self.clip.start.as_deref();
        let upper = self.resume.take().or_else(|| self.clip.end.clone());
        let back = self.piece;
        let (piece, begun) = source.with_run(meta, |run, blocks, _| {
            let at = run.key_before(blocks, upper.as_deref(), back)?;
            // The piece starts at `at`, unless the clip starts later.
            let from = match (at, start) {
                (Some(k), Some(s)) if k.as_slice() > s => Some(k),
                (Some(k), None) => Some(k),
                _ => None,
            };
            let mut v = Vec::new();
            let first = from.as_deref().or(start).unwrap_or(&[]);
            for item in run.cursor(blocks, first)? {
                let e = item?;
                if upper.as_deref().is_some_and(|hi| e.key.as_slice() >= hi) {
                    break;
                }
                v.push(e);
            }
            Ok((v, from))
        })?;
        self.piece = back.saturating_mul(2).min(SCAN_PIECE_BLOCKS);
        match begun {
            Some(k) => self.resume = Some(k),
            None => self.file -= 1,
        }
        self.entries.extend(piece.into_iter().rev());
        Ok(())
    }
}

/// An entry of a scan's merge: its source's rank (0 is the newest) breaks ties of key.
#[derive(Eq, PartialEq)]
struct ScanItem {
    key: Vec<u8>,
    rank: usize,
    /// Whether the scan goes in descending key order.
    reverse: bool,
    op: Op,
    value: Vec<u8>,
}

impl Ord for ScanItem {
    fn cmp(&self, other: &Self) -> Ordering {
        let by_key = if self.reverse {
            self.key.cmp(&other.key)
        } else {
            other.key.cmp(&self.key)
        };
        by_key.then_with(|| other.rank.cmp(&self.rank))
    }
}

impl PartialOrd for ScanItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The keys in both `a` and `b`, if any.
fn intersect_ranges(a: &KeyRange, b: &KeyRange) -> Option<KeyRange> {
    let start = match (&a.start, &b.start) {
        (Some(x), Some(y)) => Some(x.max(y).clone()),
        (Some(x), None) | (None, Some(x)) => Some(x.clone()),
        (None, None) => None,
    };
    let end = match (&a.end, &b.end) {
        (Some(x), Some(y)) => Some(x.min(y).clone()),
        (Some(x), None) | (None, Some(x)) => Some(x.clone()),
        (None, None) => None,
    };
    if let (Some(s), Some(e)) = (&start, &end)
        && s >= e
    {
        return None;
    }
    Some(KeyRange { start, end })
}

/// Half-open spans `[s, e)` sorted, with those that overlap or touch made one, whatever
/// tables they are in, so that [`spans_cover`] can search them.
pub(crate) fn merge_spans(mut spans: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<(Vec<u8>, Vec<u8>)> {
    spans.retain(|(s, e)| s < e);
    spans.sort_unstable();
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(spans.len());
    for (s, e) in spans {
        if let Some((_, le)) = out.last_mut()
            && *le >= s
        {
            if e > *le {
                *le = e;
            }
            continue;
        }
        out.push((s, e));
    }
    out
}

/// Whether one of `spans`, as [`merge_spans`] leaves them, holds `key`.
pub(crate) fn spans_cover(spans: &[(Vec<u8>, Vec<u8>)], key: &[u8]) -> bool {
    let i = spans.partition_point(|(s, _)| s.as_slice() <= key);
    i > 0 && key < spans[i - 1].1.as_slice()
}

/// What a single planned background piece performs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PieceKind {
    /// One key-ordered piece of a multi-way merge.
    Merge {
        /// Identifier of the owning merge.
        merge_id: u64,
        /// Zero-based sequence index of this piece within its merge (installs strictly in order).
        seq: u32,
        /// Boundary at which the owning merge started (oldest-first scheduling key).
        started_boundary: u64,
        /// Source level.
        src_level: u8,
        /// Destination level.
        dst_level: u8,
        /// Whether `dst_level` is the store's last level (controls filter bits).
        last_level: bool,
        /// Whether no older run exists below or beside this merge (safe to drop tombstones).
        bottommost: bool,
        /// Whether this merge is a normal last-level sweep.
        is_sweep: bool,
        /// Input runs in newest-to-oldest order.
        input_runs: Vec<RunGroup>,
        /// Flattened ascending list of all input files overlapping `range` (for move/merge).
        inputs: Vec<FileMeta>,
        /// Additional range deletions from newer boundaries suppressing entries in this piece.
        erased: Vec<(Vec<u8>, Vec<u8>)>,
        /// Half-open key range `[start, end)` covered by this piece.
        range: KeyRange,
        /// Whether this is the last piece of `merge_id`.
        is_final: bool,
        /// If `Some(tid)`, a single-table `appended` merge below level 0.
        appended_table: Option<u16>,
    },
    /// A single-file rewrite dropping entries and sub-ranges inside `erase`.
    EraseCut {
        /// File to rewrite.
        target: FileMeta,
        /// Level where the file resides.
        level: u8,
        /// Whether `level` is the store's last level.
        last_level: bool,
        /// Coalesced range deletions to remove from `target`.
        erase: Vec<(Vec<u8>, Vec<u8>)>,
        /// If the target belonged to an active merge, its identifier and whether it was an output.
        merge_owner: Option<(u64, bool)>,
    },
}

/// A background job chosen at a boundary by the fixed rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedPiece {
    /// Its `(boundary, job)` place (`job >= 1`).
    pub id: Piece,
    /// Estimated input bytes to read.
    pub estimated_bytes: u64,
    /// Work specification.
    pub kind: PieceKind,
}

impl PlannedPiece {
    /// The lowest boundary associated with this piece's owning job (used for oldest-first
    /// scheduling across partitions).
    pub fn order_boundary(&self) -> u64 {
        match &self.kind {
            PieceKind::Merge {
                started_boundary, ..
            } => *started_boundary,
            PieceKind::EraseCut { .. } => self.id.boundary,
        }
    }

    /// Merge id and piece sequence if this is a merge piece.
    pub fn merge_seq(&self) -> Option<(u64, u32)> {
        match &self.kind {
            PieceKind::Merge { merge_id, seq, .. } => Some((*merge_id, *seq)),
            PieceKind::EraseCut { .. } => None,
        }
    }

    /// Whether this piece is a range-deletion cut (scheduled ahead of regular merge pieces).
    pub fn is_erase_cut(&self) -> bool {
        matches!(self.kind, PieceKind::EraseCut { .. })
    }
}

/// Per-table entry and cancellation counts observed in a merge piece for `appended`-marked tables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableCancellation {
    /// Table identifier.
    pub table: u16,
    /// Point entries read from this table's inputs.
    pub entries_read: u64,
    /// Point entries cancelled (overwritten, deleted, range-deleted, or folded).
    pub entries_cancelled: u64,
}

/// Accounting returned when a piece completes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PieceStats {
    /// Input bytes read from disk.
    pub bytes_read: u64,
    /// Output file bytes written to disk (parity and trailer included).
    pub bytes_written: u64,
    /// Point entries read across all inputs.
    pub entries_read: u64,
    /// Point entries emitted into output files.
    pub entries_written: u64,
    /// Number of input files moved without rewriting.
    pub files_moved: u64,
    /// Number of existing whole output files adopted on crash replay.
    pub files_adopted: u64,
    /// Per-table cancellation stats for tables marked `appended`.
    pub appended: Vec<TableCancellation>,
}

/// Completed result of running a [`PlannedPiece`], ready to hand to [`Levels::complete_piece`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceOutput {
    /// The piece identifier.
    pub piece: Piece,
    /// Newly written (or adopted) output files in index order.
    pub written: Vec<FileMeta>,
    /// Input files moved directly to the destination level without rewriting.
    pub moved: Vec<FileMeta>,
    /// Execution statistics.
    pub stats: PieceStats,
}

impl PieceOutput {
    /// Total disk bytes of newly written output files (used for the held-output bound).
    pub fn written_bytes(&self) -> u64 {
        self.written
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.len))
    }
}

/// Cumulative merge cancellation counters for one `appended`-marked table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AppendedStats {
    /// Total point entries read by merges for this table.
    pub entries_read: u64,
    /// Total point entries cancelled in merges for this table.
    pub entries_cancelled: u64,
}

impl AppendedStats {
    /// Whether cancellations exceed 1% of entries read (exact integer check).
    pub fn exceeds_warning_threshold(&self) -> bool {
        self.entries_read > 0
            && u128::from(self.entries_cancelled) * 100 > u128::from(self.entries_read)
    }
}

/// Health warning raised when an `appended`-marked table exceeds 1% merge cancellations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppendedWarning {
    /// Table identifier.
    pub table: u16,
    /// Total point entries read.
    pub entries_read: u64,
    /// Total point entries cancelled.
    pub entries_cancelled: u64,
}

/// Returned by [`Levels::on_flush`].
#[derive(Clone, Debug)]
pub struct FlushResult {
    /// Newly published installed run list (always includes the flushed run immediately).
    pub installed: Arc<RunList>,
    /// Pieces newly planned by the deterministic logical list.
    pub newly_planned: Vec<PlannedPiece>,
    /// Checkpoint seals that became ready immediately (e.g. when `F` already reached them).
    pub newly_sealed: Vec<Seal>,
    /// Checkpoint intent if this boundary was a checkpoint and finished logical planning during
    /// this flush. When causal planning is paused awaiting earlier pieces, this is `None` and the
    /// exact post-plan intent is returned in [`InstallResult::newly_intents`] once unblocked.
    pub intent: Option<Intent>,
}

/// Returned by [`Levels::complete_piece`].
#[derive(Clone, Debug)]
pub struct InstallResult {
    /// Current installed run list.
    pub installed: Arc<RunList>,
    /// True if this piece finished ahead of a lower piece in its merge and is held aside.
    pub held: bool,
    /// Pieces actually installed into `installed` in this call (in strict key order).
    pub installed_pieces: Vec<Piece>,
    /// New pieces planned because finishing this piece unblocked later boundaries.
    pub newly_planned: Vec<PlannedPiece>,
    /// Checkpoint intents newly emitted because earlier paused checkpoint boundaries finished
    /// logical planning during this call.
    pub newly_intents: Vec<Intent>,
    /// Checkpoint seals newly ready because `F` advanced.
    pub newly_sealed: Vec<Seal>,
}

#[derive(Clone, Debug)]
struct BoundaryEntry {
    boundary: u64,
    position: u64,
    flushed: Option<FileMeta>,
    flushed_bytes: u64,
    is_checkpoint: bool,
}

#[derive(Clone, Debug)]
enum LogicalRun {
    Realized(RunGroup),
    Pending {
        merge_id: u64,
        upper_bound_bytes: u64,
        appended_tables: BTreeSet<u16>,
        has_normal: bool,
        dst_is_last: bool,
    },
}

#[derive(Clone, Debug)]
struct LogicalMerge {
    id: u64,
    started_boundary: u64,
    src_level: u8,
    dst_level: u8,
    appended_table: Option<u16>,
    is_sweep: bool,
    bottommost: bool,
    input_runs: Vec<RunGroup>,
    remaining_inputs: BTreeMap<FileId, FileMeta>,
    realized_outputs: Vec<FileMeta>,
    pending_pieces: BTreeSet<Piece>,
    cursor: Option<Vec<u8>>,
    next_seq: u32,
    final_scheduled: bool,
    waiting_cuts: BTreeSet<FileId>,
}

#[derive(Clone, Debug)]
struct PendingCut {
    target: FileMeta,
    level: u8,
    erase: Vec<(Vec<u8>, Vec<u8>)>,
    merge_owner: Option<(u64, bool)>,
}

#[derive(Clone, Debug)]
struct InflightCut {
    target: FileMeta,
    level: u8,
}

#[derive(Clone, Debug)]
struct InstalledMergeTrack {
    next_install_seq: u32,
    dst_level: u8,
    appended_table: Option<u16>,
    all_outputs: Vec<FileMeta>,
    held: BTreeMap<u32, (PlannedPiece, PieceOutput)>,
}

#[derive(Clone, Debug)]
struct PlannedCheckpoint {
    boundary: u64,
    position: u64,
    known: BTreeMap<FileId, SealedFile>,
    pending_pieces: BTreeMap<Piece, u8>,
}

#[derive(Clone, Debug)]
struct RealizedPieceFiles {
    written: Vec<FileMeta>,
    moved: Vec<FileMeta>,
}

/// Tracks both the live installed [`RunList`] and the deterministic logical list across
/// boundaries for a single partition.
#[derive(Debug)]
pub struct Levels {
    settings: Settings,
    last_level: u8,
    next_merge_id: u64,
    latest_boundary: u64,
    latest_position: u64,
    planned_boundary: u64,
    sealed_frontier: u64,
    installed: Arc<RunList>,
    /// Files named by any list installed since the newest counted seal.
    installed_since_seal: BTreeSet<FileId>,
    /// Newest two counted checkpoints, oldest first.
    kept_seals: Vec<Seal>,
    /// Emitted checkpoint seals not yet recorded as counted via [`Levels::record_counted_seal`].
    uncounted_seals: BTreeMap<u64, Seal>,
    /// Checkpoints whose boundary was flushed but not yet logically planned (`boundary -> small`).
    unplanned_checkpoints: BTreeMap<u64, Vec<u8>>,
    /// Checkpoints whose logical plan is captured and are waiting for `F >= boundary`.
    waiting_checkpoints: BTreeMap<u64, PlannedCheckpoint>,
    /// Realized outputs retained while any waiting checkpoint still references that piece.
    realized_pieces: BTreeMap<Piece, RealizedPieceFiles>,
    /// Boundaries flushed into `installed` whose logical plan is queued.
    unplanned: VecDeque<BoundaryEntry>,
    /// Logical levels `0..=last_level`, newest first within each level.
    logical_levels: Vec<Vec<LogicalRun>>,
    /// Merges still scheduling pieces or waiting for their final piece to install.
    logical_merges: Vec<LogicalMerge>,
    /// Range-deletion cuts waiting for a job slot (`> 255` overflow).
    pending_cuts: VecDeque<PendingCut>,
    /// Cuts already emitted as pieces, not yet completed.
    inflight_cuts: BTreeMap<Piece, InflightCut>,
    /// All files currently awaiting a range-deletion cut.
    cutting_files: BTreeSet<FileId>,
    /// Every planned piece not yet finished by [`Levels::complete_piece`].
    uncompleted_pieces: BTreeMap<Piece, PlannedPiece>,
    /// Every planned piece not yet installed into `installed` (includes held early pieces).
    uninstalled_pieces: BTreeSet<Piece>,
    /// Per-merge installation ordering and held early outputs.
    merge_tracks: BTreeMap<u64, InstalledMergeTrack>,
    /// Held early pieces indexed by `Piece` for inspection and retention.
    held_pieces: BTreeMap<Piece, PieceOutput>,
    /// Cumulative `appended`-table cancellation statistics.
    appended_stats: BTreeMap<u16, AppendedStats>,
}

impl Levels {
    /// Creates an empty [`Levels`] for a formatted store with `settings`.
    pub fn new(settings: Settings) -> Result<Levels, FormatError> {
        Levels::new_at_boundary(settings, 0)
    }

    /// Creates an empty [`Levels`] starting at `boundary` (for limit testing or initialization).
    pub fn new_at_boundary(settings: Settings, boundary: u64) -> Result<Levels, FormatError> {
        settings.validate()?;
        rule::check_version(settings.rule_version)?;
        if boundary > BOUNDARY_MAX {
            return Err(FormatError::OutOfRange {
                what: "boundary",
                value: boundary,
                least: 1,
                most: BOUNDARY_MAX,
            });
        }
        let last_level = 2u8;
        let mut list = RunList::empty(last_level);
        list.boundary = boundary;
        list.sealed_frontier = boundary;
        Ok(Levels {
            settings,
            last_level,
            next_merge_id: 1,
            latest_boundary: boundary,
            latest_position: 0,
            planned_boundary: boundary,
            sealed_frontier: boundary,
            installed: Arc::new(list),
            installed_since_seal: BTreeSet::new(),
            kept_seals: Vec::new(),
            uncounted_seals: BTreeMap::new(),
            unplanned_checkpoints: BTreeMap::new(),
            waiting_checkpoints: BTreeMap::new(),
            realized_pieces: BTreeMap::new(),
            unplanned: VecDeque::new(),
            logical_levels: vec![Vec::new(); usize::from(last_level) + 1],
            logical_merges: Vec::new(),
            pending_cuts: VecDeque::new(),
            inflight_cuts: BTreeMap::new(),
            cutting_files: BTreeSet::new(),
            uncompleted_pieces: BTreeMap::new(),
            uninstalled_pieces: BTreeSet::new(),
            merge_tracks: BTreeMap::new(),
            held_pieces: BTreeMap::new(),
            appended_stats: BTreeMap::new(),
        })
    }

    /// Rebuilds [`Levels`] from a quiescent counted checkpoint `seal` (one with no merge in
    /// progress) and the opened metadata of its files, verifying that `settings` match the
    /// recorded settings in `seal`.
    ///
    /// Checkpoints that may fall mid-merge must be restored with [`Levels::from_checkpoint`] so
    /// each active merge's cursor clips unretired straddling inputs. When a file in `seal` names
    /// an input file that is also present in `seal`, `from_seal` refuses the mid-merge seal.
    pub fn from_seal(
        seal: &Seal,
        files: Vec<FileMeta>,
        settings: &Settings,
    ) -> Result<Levels, FormatError> {
        Levels::from_seal_inner(seal, None, files, settings)
    }

    /// Rebuilds [`Levels`] from a counted checkpoint `seal`, its companion post-plan `intent` for
    /// the same boundary and log position, and the opened metadata of `seal`'s files.
    ///
    /// Restores any active merges listed in `intent.merges` as [`ActiveMergeView`] slots with
    /// their exact cursors so straddling inputs are never exposed below the cursor alongside
    /// completed merge outputs, and shifts deeper levels using the same depth-growth rule applied
    /// between live boundaries.
    pub fn from_checkpoint(
        seal: &Seal,
        intent: &Intent,
        files: Vec<FileMeta>,
        settings: &Settings,
    ) -> Result<Levels, FormatError> {
        Levels::from_seal_inner(seal, Some(intent), files, settings)
    }

    fn from_seal_inner(
        seal: &Seal,
        intent: Option<&Intent>,
        files: Vec<FileMeta>,
        settings: &Settings,
    ) -> Result<Levels, FormatError> {
        settings.validate()?;
        rule::check_version(settings.rule_version)?;
        seal.settings.compare_allowing_added_tables(settings)?;
        rule::check_version(seal.settings.rule_version)?;
        if let Some(int) = intent {
            int.settings.compare_allowing_added_tables(settings)?;
            rule::check_version(int.settings.rule_version)?;
            if int.boundary != seal.boundary || int.position != seal.position {
                return Err(FormatError::Refused {
                    what: "a checkpoint",
                    why: "its intent and seal are not for the same boundary and position",
                });
            }
        }

        let mut by_id: BTreeMap<FileId, FileMeta> = files.into_iter().map(|f| (f.id, f)).collect();
        let mut remaining: BTreeMap<FileId, FileMeta> = BTreeMap::new();
        let mut max_lvl = 2u8;
        if let Some(int) = intent
            && int.places.len() > 1
        {
            let intent_last = u8::try_from(int.places.len() - 1).unwrap_or(u8::MAX);
            max_lvl = max_lvl.max(intent_last);
        }
        for sf in &seal.files {
            let Some(mut meta) = by_id.remove(&sf.id) else {
                return Err(FormatError::Refused {
                    what: "a seal",
                    why: "a file named by the seal was not provided",
                });
            };
            if meta.len != sf.len || meta.footer_hash != sf.footer_hash {
                return Err(FormatError::Damaged {
                    what: "a sealed file",
                    why: "its length or footer hash disagrees with the seal",
                });
            }
            meta.level = sf.level;
            max_lvl = max_lvl.max(sf.level);
            remaining.insert(meta.id, meta);
        }

        if intent.is_none() {
            let is_mid_merge = remaining
                .values()
                .any(|f| f.inputs.iter().any(|inp| remaining.contains_key(inp)));
            if is_mid_merge {
                return Err(FormatError::Refused {
                    what: "a seal",
                    why: "a mid-merge seal requires its companion checkpoint intent",
                });
            }
        }

        struct PendingRestore {
            orig_inputs: BTreeSet<FileId>,
            surviving_inputs: Vec<FileMeta>,
            outputs: Vec<FileMeta>,
            cursor: Option<Vec<u8>>,
            src_level: u8,
            dst_level: u8,
            appended_table: Option<u16>,
            is_sweep: bool,
        }

        let mut restored_merges: Vec<PendingRestore> = Vec::new();
        if let Some(int) = intent {
            let intent_pieces: BTreeSet<Piece> = int.pieces.iter().copied().collect();
            let intent_known: BTreeMap<FileId, &KnownFile> =
                int.files.iter().map(|f| (f.id, f)).collect();
            let mut seen_inputs: BTreeSet<FileId> = BTreeSet::new();

            for muw in &int.merges {
                if muw.inputs.is_empty() {
                    return Err(FormatError::Damaged {
                        what: "an intent",
                        why: "a merge reads no file",
                    });
                }
                let mut orig_inputs = BTreeSet::new();
                let mut surviving_inputs = Vec::new();
                for &id in &muw.inputs {
                    if !seen_inputs.insert(id) {
                        return Err(FormatError::Damaged {
                            what: "an intent",
                            why: "a merge input file is named more than once",
                        });
                    }
                    orig_inputs.insert(id);
                    if let Some(meta) = remaining.remove(&id) {
                        surviving_inputs.push(meta);
                    } else {
                        // An in-flight range-deletion cut on a merge input may have replaced `id`
                        // between writing the intent and emitting the seal.
                        let rep_id = remaining
                            .values()
                            .find(|f| {
                                f.inputs.len() == 1
                                    && f.inputs[0] == id
                                    && f.id.job() > 0
                                    && u8::try_from(f.id.job()).is_ok_and(|job| {
                                        intent_pieces.contains(&Piece {
                                            boundary: f.id.boundary(),
                                            job,
                                        })
                                    })
                                    && intent_known.get(&id).is_none_or(|kf| kf.level == f.level)
                            })
                            .map(|f| f.id);
                        if let Some(rid) = rep_id
                            && let Some(meta) = remaining.remove(&rid)
                        {
                            surviving_inputs.push(meta);
                        }
                    }
                }
                if surviving_inputs.is_empty() {
                    continue;
                }

                let min_in_lvl = surviving_inputs.iter().map(|f| f.level).min().unwrap_or(0);
                let max_in_lvl = surviving_inputs
                    .iter()
                    .map(|f| f.level)
                    .max()
                    .unwrap_or(min_in_lvl);
                let appended_table = if min_in_lvl == 0 {
                    None
                } else {
                    let first_app = appended_table_of(&surviving_inputs[0], settings);
                    first_app.filter(|&tid| {
                        surviving_inputs
                            .iter()
                            .all(|f| appended_table_of(f, settings) == Some(tid))
                    })
                };
                let (src_level, dst_level, is_sweep) = if min_in_lvl == 0 {
                    // Depth growth shifts an active L0 merge's destination level down past 1 while
                    // keeping its L0 inputs at level 0; infer the shifted destination from any
                    // output referencing `orig_inputs`.
                    let inferred_dst = remaining
                        .values()
                        .filter(|f| {
                            f.level > 0 && f.inputs.iter().any(|inp| orig_inputs.contains(inp))
                        })
                        .map(|f| f.level)
                        .max()
                        .unwrap_or(1)
                        .min(max_lvl);
                    (0, inferred_dst, false)
                } else if appended_table.is_some() {
                    let dst = if min_in_lvl == max_lvl {
                        max_lvl
                    } else {
                        min_in_lvl + 1
                    };
                    (min_in_lvl, dst, false)
                } else if max_in_lvl == max_lvl {
                    (max_lvl.saturating_sub(1), max_lvl, true)
                } else if min_in_lvl + 1 == max_lvl {
                    (min_in_lvl, max_lvl, true)
                } else {
                    (min_in_lvl, min_in_lvl + 1, false)
                };

                restored_merges.push(PendingRestore {
                    orig_inputs,
                    surviving_inputs,
                    outputs: Vec::new(),
                    cursor: (!muw.cursor.is_empty()).then(|| muw.cursor.clone()),
                    src_level,
                    dst_level,
                    appended_table,
                    is_sweep,
                });
            }

            let table_matches = |f: &FileMeta, src_level: u8, app_tbl: Option<u16>| -> bool {
                if src_level == 0 {
                    true
                } else if let Some(tid) = app_tbl {
                    appended_table_of(f, settings) == Some(tid)
                } else {
                    appended_table_of(f, settings).is_none()
                }
            };
            let wholly_below = |f: &FileMeta, c: &[u8]| -> bool {
                f.last_key.as_slice() < c || (f.last_key_exclusive && f.last_key.as_slice() == c)
            };
            let is_in_flight_piece = |f: &FileMeta| -> bool {
                f.id.job() > 0
                    && u8::try_from(f.id.job()).is_ok_and(|job| {
                        intent_pieces.contains(&Piece {
                            boundary: f.id.boundary(),
                            job,
                        })
                    })
            };
            let is_dst_erase_cut = |f: &FileMeta, dst_level: u8| -> bool {
                f.inputs.len() == 1
                    && intent_known
                        .get(&f.inputs[0])
                        .is_some_and(|kf| kf.level == dst_level)
            };

            // Pass 1: claim unambiguous outputs (all normal sweep files `< cursor`, or files
            // whose recorded inputs intersect a merge's inputs).
            for rm in &mut restored_merges {
                let Some(ref c) = rm.cursor else {
                    continue;
                };
                let mut candidates: Vec<FileId> = remaining
                    .values()
                    .filter(|f| {
                        f.level == rm.dst_level
                            && table_matches(f, rm.src_level, rm.appended_table)
                            && wholly_below(f, c)
                            && (rm.is_sweep
                                || f.inputs.iter().any(|inp| rm.orig_inputs.contains(inp)))
                    })
                    .map(|f| f.id)
                    .collect();
                candidates.sort_by_key(|id| chrono_order_key(&remaining[id]));
                for cid in candidates {
                    let overlaps = rm.outputs.iter().any(|o| o.overlaps_file(&remaining[&cid]));
                    if !overlaps && let Some(meta) = remaining.remove(&cid) {
                        rm.outputs.push(meta);
                    }
                }
            }

            // Pass 2: claim remaining disjoint outputs `< cursor` produced by earlier or
            // in-flight pieces whose inputs were already wholly retired below `cursor`.
            for rm in &mut restored_merges {
                let Some(ref c) = rm.cursor else {
                    continue;
                };
                if rm.is_sweep {
                    continue;
                }
                let min_in_first_pos = rm
                    .surviving_inputs
                    .iter()
                    .map(|f| f.first_position)
                    .min()
                    .unwrap_or(0);
                let max_in_last_pos = rm
                    .surviving_inputs
                    .iter()
                    .map(|f| f.last_position)
                    .max()
                    .unwrap_or(0);
                let mut candidates: Vec<FileId> = remaining
                    .values()
                    .filter(|f| {
                        if f.level != rm.dst_level
                            || !table_matches(f, rm.src_level, rm.appended_table)
                            || !wholly_below(f, c)
                        {
                            return false;
                        }
                        if rm.src_level < rm.dst_level {
                            (is_in_flight_piece(f) && !is_dst_erase_cut(f, rm.dst_level))
                                || (min_in_first_pos > 0 && f.last_position >= min_in_first_pos)
                        } else {
                            is_in_flight_piece(f) && f.last_position <= max_in_last_pos
                        }
                    })
                    .map(|f| f.id)
                    .collect();
                if rm.src_level < rm.dst_level {
                    candidates.sort_by_key(|id| chrono_order_key(&remaining[id]));
                } else {
                    candidates.sort_by_key(|id| {
                        let f = &remaining[id];
                        (f.last_position, f.first_position, f.id)
                    });
                }
                for cid in candidates {
                    let claim = {
                        let f = &remaining[&cid];
                        let overlaps_out = rm.outputs.iter().any(|o| o.overlaps_file(f));
                        let inputs_unlinked = !f.inputs.is_empty()
                            && (is_in_flight_piece(f)
                                || f.inputs.iter().any(|inp| intent_known.contains_key(inp)))
                            && !f.inputs.iter().any(|inp| {
                                rm.orig_inputs.contains(inp)
                                    || intent_known
                                        .get(inp)
                                        .is_some_and(|kf| kf.level == rm.dst_level)
                            });
                        let f_key = chrono_order_key(f);
                        let inverts_remaining = remaining.values().any(|other| {
                            other.id != cid
                                && other.level == rm.dst_level
                                && other.overlaps_file(f)
                                && if rm.src_level < rm.dst_level {
                                    chrono_order_key(other) < f_key
                                } else {
                                    chrono_order_key(other) > f_key
                                }
                        });
                        !overlaps_out && !inputs_unlinked && !inverts_remaining
                    };
                    if claim && let Some(meta) = remaining.remove(&cid) {
                        rm.outputs.push(meta);
                    }
                }
            }
        }

        let last_level = max_lvl;
        let mut levels = vec![Vec::<LevelSlot>::new(); usize::from(last_level) + 1];
        let mut logical_levels = vec![Vec::<LogicalRun>::new(); usize::from(last_level) + 1];

        // Level 0: each settled file is its own flushed run, newest log position first.
        let mut l0: Vec<FileMeta> = remaining
            .values()
            .filter(|f| f.level == 0)
            .cloned()
            .collect();
        l0.sort_by_key(chrono_order_key);
        for f in l0 {
            let g = RunGroup::single(f, None);
            levels[0].push(LevelSlot::Run(g.clone()));
            logical_levels[0].push(LogicalRun::Realized(g));
        }

        // Levels 1..=last_level: pack non-overlapping settled files into runs, newest log position
        // first, keeping appended tables in their own runs.
        for lvl in 1..=last_level {
            let mut normal: Vec<FileMeta> = Vec::new();
            let mut by_appended: BTreeMap<u16, Vec<FileMeta>> = BTreeMap::new();
            for f in remaining.values().filter(|f| f.level == lvl) {
                if let Some(tid) = appended_table_of(f, settings) {
                    by_appended.entry(tid).or_default().push(f.clone());
                } else {
                    normal.push(f.clone());
                }
            }
            for g in pack_runs(normal, None) {
                levels[usize::from(lvl)].push(LevelSlot::Run(g.clone()));
                logical_levels[usize::from(lvl)].push(LogicalRun::Realized(g));
            }
            for (tid, group_files) in by_appended {
                for g in pack_runs(group_files, Some(tid)) {
                    levels[usize::from(lvl)].push(LevelSlot::Run(g.clone()));
                    logical_levels[usize::from(lvl)].push(LogicalRun::Realized(g));
                }
            }
        }

        // Insert restored active merges at their exact chronological positions with cursors.
        let same_level_last_appended: BTreeSet<u16> = restored_merges
            .iter()
            .filter(|rm| rm.src_level == last_level && rm.dst_level == last_level)
            .filter_map(|rm| rm.appended_table)
            .collect();
        let mut next_merge_id = 1u64;
        let mut logical_merges = Vec::with_capacity(restored_merges.len());
        let mut merge_tracks = BTreeMap::new();
        for mut rm in restored_merges {
            let merge_id = next_merge_id;
            next_merge_id += 1;
            rm.outputs
                .sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
            let input_runs = if rm.src_level == 0 {
                let mut l0_in = rm.surviving_inputs.clone();
                l0_in.sort_by_key(chrono_order_key);
                l0_in
                    .into_iter()
                    .map(|f| RunGroup::single(f, None))
                    .collect()
            } else if rm.is_sweep {
                let upper: Vec<FileMeta> = rm
                    .surviving_inputs
                    .iter()
                    .filter(|f| f.level == rm.src_level)
                    .cloned()
                    .collect();
                let lower: Vec<FileMeta> = rm
                    .surviving_inputs
                    .iter()
                    .filter(|f| f.level != rm.src_level)
                    .cloned()
                    .collect();
                let mut runs = pack_runs(upper, None);
                runs.extend(pack_runs(lower, None));
                runs
            } else {
                pack_runs(rm.surviving_inputs.clone(), rm.appended_table)
            };

            let mut remaining_inputs = BTreeMap::new();
            let mut upper_bound = 0u64;
            let mut app_tables = BTreeSet::new();
            let mut has_normal = false;
            for f in &rm.surviving_inputs {
                remaining_inputs.insert(f.id, f.clone());
            }
            for f in rm.surviving_inputs.iter().chain(&rm.outputs) {
                upper_bound = upper_bound.saturating_add(f.upper_bound_bytes());
                for tr in &f.tables {
                    if settings.table(tr.table).is_some_and(|t| t.appended) {
                        app_tables.insert(tr.table);
                    } else {
                        has_normal = true;
                    }
                }
            }
            if let Some(tid) = rm.appended_table {
                app_tables.clear();
                app_tables.insert(tid);
                has_normal = false;
            }

            let bottommost = if rm.is_sweep {
                true
            } else if let Some(tid) = rm.appended_table
                && rm.dst_level == last_level
            {
                if rm.src_level == rm.dst_level {
                    let oldest_in = rm
                        .surviving_inputs
                        .iter()
                        .map(chrono_order_key)
                        .max()
                        .expect("non-empty");
                    !remaining.values().any(|f| {
                        f.level == last_level
                            && appended_table_of(f, settings) == Some(tid)
                            && chrono_order_key(f) > oldest_in
                    })
                } else {
                    !same_level_last_appended.contains(&tid)
                        && !remaining.values().any(|f| {
                            f.level == last_level && appended_table_of(f, settings) == Some(tid)
                        })
                }
            } else {
                false
            };

            let started_boundary = rm
                .outputs
                .iter()
                .filter(|f| f.id.job() > 0)
                .map(|f| f.id.boundary())
                .min()
                .unwrap_or(seal.boundary)
                .min(seal.boundary);

            let placeholder = LogicalRun::Pending {
                merge_id,
                upper_bound_bytes: upper_bound,
                appended_tables: app_tables,
                has_normal,
                dst_is_last: rm.dst_level == last_level,
            };
            let view = ActiveMergeView {
                merge_id,
                src_level: rm.src_level,
                dst_level: rm.dst_level,
                appended_table: rm.appended_table,
                inputs: input_runs.clone(),
                outputs: rm.outputs.clone(),
                cursor: rm.cursor.clone(),
            };
            let dst_idx = usize::from(rm.dst_level);
            if rm.src_level == rm.dst_level {
                logical_levels[dst_idx].push(placeholder);
                levels[dst_idx].push(LevelSlot::Merging(view));
            } else {
                logical_levels[dst_idx].insert(0, placeholder);
                levels[dst_idx].insert(0, LevelSlot::Merging(view));
            }

            merge_tracks.insert(
                merge_id,
                InstalledMergeTrack {
                    next_install_seq: 0,
                    dst_level: rm.dst_level,
                    appended_table: rm.appended_table,
                    all_outputs: rm.outputs.clone(),
                    held: BTreeMap::new(),
                },
            );
            logical_merges.push(LogicalMerge {
                id: merge_id,
                started_boundary,
                src_level: rm.src_level,
                dst_level: rm.dst_level,
                appended_table: rm.appended_table,
                is_sweep: rm.is_sweep,
                bottommost,
                input_runs,
                remaining_inputs,
                realized_outputs: rm.outputs,
                pending_pieces: BTreeSet::new(),
                cursor: rm.cursor,
                next_seq: 0,
                final_scheduled: false,
                waiting_cuts: BTreeSet::new(),
            });
        }

        let installed = Arc::new(RunList {
            stamp: 1,
            boundary: seal.boundary,
            position: seal.position,
            sealed_frontier: seal.boundary,
            levels,
        });
        let installed_since_seal = installed.file_ids();
        let mut lv = Levels {
            settings: settings.clone(),
            last_level,
            next_merge_id,
            latest_boundary: seal.boundary,
            latest_position: seal.position,
            planned_boundary: seal.boundary,
            sealed_frontier: seal.boundary,
            installed,
            installed_since_seal,
            kept_seals: vec![seal.clone()],
            uncounted_seals: BTreeMap::new(),
            unplanned_checkpoints: BTreeMap::new(),
            waiting_checkpoints: BTreeMap::new(),
            realized_pieces: BTreeMap::new(),
            unplanned: VecDeque::new(),
            logical_levels,
            logical_merges,
            pending_cuts: VecDeque::new(),
            inflight_cuts: BTreeMap::new(),
            cutting_files: BTreeSet::new(),
            uncompleted_pieces: BTreeMap::new(),
            uninstalled_pieces: BTreeSet::new(),
            merge_tracks,
            held_pieces: BTreeMap::new(),
            appended_stats: BTreeMap::new(),
        };
        lv.maybe_grow_depth();
        Ok(lv)
    }

    /// Store settings fixed at format.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Current deepest level (`1 + n`).
    pub fn last_level(&self) -> u8 {
        self.last_level
    }

    /// Newest flushed boundary installed.
    pub fn latest_boundary(&self) -> u64 {
        self.latest_boundary
    }

    /// Newest boundary whose logical list and pieces have been chosen.
    pub fn planned_boundary(&self) -> u64 {
        self.planned_boundary
    }

    /// `F`: the newest boundary whose flush and every piece chosen at or before it are installed.
    pub fn sealed_frontier(&self) -> u64 {
        self.sealed_frontier
    }

    /// Runs owed (`latest_boundary - sealed_frontier`).
    pub fn runs_owed(&self) -> u64 {
        self.latest_boundary.saturating_sub(self.sealed_frontier)
    }

    /// Current published installed [`RunList`].
    pub fn installed(&self) -> Arc<RunList> {
        self.installed.clone()
    }

    /// Counted checkpoint seals retained (at most two, oldest first).
    pub fn kept_seals(&self) -> &[Seal] {
        &self.kept_seals
    }

    /// Number of checkpoints whose intent has been requested and whose seal is still waiting for
    /// `F` to catch up.
    pub fn waiting_checkpoint_count(&self) -> usize {
        self.unplanned_checkpoints.len() + self.waiting_checkpoints.len()
    }

    /// All planned pieces not yet finished via [`Levels::complete_piece`], ordered by `(boundary,
    /// job)`.
    pub fn pending_pieces(&self) -> Vec<PlannedPiece> {
        self.uncompleted_pieces.values().cloned().collect()
    }

    /// Number of planned pieces not yet finished.
    pub fn pending_piece_count(&self) -> usize {
        self.uncompleted_pieces.len()
    }

    /// Number of range-deletion cuts still queued for future boundaries (past the 255 limit).
    pub fn overflow_cut_count(&self) -> usize {
        self.pending_cuts.len()
    }

    /// Held early pieces waiting for a lower piece in the same merge to install.
    pub fn held_pieces(&self) -> &BTreeMap<Piece, PieceOutput> {
        &self.held_pieces
    }

    /// Total written bytes of held early pieces on disk.
    pub fn held_bytes(&self) -> u64 {
        self.held_pieces
            .values()
            .fold(0u64, |acc, o| acc.saturating_add(o.written_bytes()))
    }

    /// Lowest uninstalled piece sequence number for `merge_id`, if active.
    pub fn lowest_uninstalled_seq(&self, merge_id: u64) -> Option<u32> {
        self.merge_tracks.get(&merge_id).map(|t| t.next_install_seq)
    }

    /// Cumulative cancellation statistics for `appended`-marked tables.
    pub fn appended_stats(&self) -> &BTreeMap<u16, AppendedStats> {
        &self.appended_stats
    }

    /// Warnings for every `appended`-marked table whose merge cancellations exceed 1%.
    pub fn appended_warnings(&self) -> Vec<AppendedWarning> {
        self.appended_stats
            .iter()
            .filter(|(_, s)| s.exceeds_warning_threshold())
            .map(|(&table, s)| AppendedWarning {
                table,
                entries_read: s.entries_read,
                entries_cancelled: s.entries_cancelled,
            })
            .collect()
    }

    /// Installs the flushed run of `boundary` immediately into the live [`RunList`], queues
    /// logical planning for `boundary`, and advances the logical list and `F` as far as possible.
    pub fn on_flush(
        &mut self,
        boundary: u64,
        position: u64,
        flushed: Option<FileMeta>,
        flushed_bytes: u64,
        is_checkpoint: bool,
        small: Vec<u8>,
    ) -> Result<FlushResult, FormatError> {
        if boundary == 0 || boundary > BOUNDARY_MAX {
            return Err(FormatError::OutOfRange {
                what: "boundary",
                value: boundary,
                least: 1,
                most: BOUNDARY_MAX,
            });
        }
        if boundary != self.latest_boundary + 1 {
            return Err(FormatError::Refused {
                what: "a boundary",
                why: "its number does not follow the last boundary",
            });
        }
        if position < self.latest_position {
            return Err(FormatError::Refused {
                what: "a boundary",
                why: "its log position runs backwards",
            });
        }
        if let Some(ref f) = flushed {
            if f.id.boundary() != boundary || f.id.job() != 0 {
                return Err(FormatError::Refused {
                    what: "a flushed run",
                    why: "its file id does not match this boundary's flush job",
                });
            }
            if f.level != 0 {
                return Err(FormatError::Refused {
                    what: "a flushed run",
                    why: "a flush must install at level 0",
                });
            }
        }

        // Install the flush immediately so readers see it without waiting for any merge.
        let mut next = (*self.installed).clone();
        next.stamp += 1;
        next.boundary = boundary;
        next.position = position;
        if let Some(ref f) = flushed {
            next.levels[0].insert(0, LevelSlot::Run(RunGroup::single(f.clone(), None)));
            self.installed_since_seal.insert(f.id);
        }
        self.installed = Arc::new(next);
        self.latest_boundary = boundary;
        self.latest_position = position;

        if is_checkpoint {
            self.unplanned_checkpoints.insert(boundary, small);
        }
        self.unplanned.push_back(BoundaryEntry {
            boundary,
            position,
            flushed,
            flushed_bytes,
            is_checkpoint,
        });

        let (newly_planned, newly_intents) = self.advance_logical();
        let newly_sealed = self.advance_frontier_and_seal();
        let intent = newly_intents
            .into_iter()
            .find(|int| int.boundary == boundary);

        Ok(FlushResult {
            installed: self.installed.clone(),
            newly_planned,
            newly_sealed,
            intent,
        })
    }

    /// Records the completion of a piece (after its written files were read back whole and named).
    ///
    /// Merge pieces install strictly in key order (`seq = 0, 1, 2, ...`). A piece finished ahead
    /// of a lower piece in the same merge is held until the lower piece installs.
    pub fn complete_piece(&mut self, output: PieceOutput) -> Result<InstallResult, FormatError> {
        let piece_id = output.piece;
        let Some(planned) = self.uncompleted_pieces.remove(&piece_id) else {
            return Err(FormatError::Refused {
                what: "a piece",
                why: "it is not a pending piece",
            });
        };

        for tc in &output.stats.appended {
            let entry = self.appended_stats.entry(tc.table).or_default();
            entry.entries_read = entry.entries_read.saturating_add(tc.entries_read);
            entry.entries_cancelled = entry.entries_cancelled.saturating_add(tc.entries_cancelled);
        }

        let mut installed_pieces = Vec::new();
        let mut held = false;

        match &planned.kind {
            PieceKind::EraseCut { .. } => {
                self.install_erase_cut(&planned, output);
                installed_pieces.push(piece_id);
            }
            PieceKind::Merge { merge_id, seq, .. } => {
                let merge_id = *merge_id;
                let seq = *seq;
                let expected = self
                    .merge_tracks
                    .get(&merge_id)
                    .map(|t| t.next_install_seq)
                    .unwrap_or(0);
                if seq != expected {
                    // Finished early: hold output files aside without advancing the cursor.
                    self.held_pieces.insert(piece_id, output.clone());
                    if let Some(track) = self.merge_tracks.get_mut(&merge_id) {
                        track.held.insert(seq, (planned, output));
                    }
                    held = true;
                } else {
                    self.install_merge_piece(planned, output);
                    installed_pieces.push(piece_id);
                    // Drain any consecutive held pieces in key order.
                    loop {
                        let next_ready = self
                            .merge_tracks
                            .get_mut(&merge_id)
                            .and_then(|t| t.held.remove(&t.next_install_seq));
                        let Some((hp, ho)) = next_ready else {
                            break;
                        };
                        let hid = hp.id;
                        self.held_pieces.remove(&hid);
                        self.install_merge_piece(hp, ho);
                        installed_pieces.push(hid);
                    }
                }
            }
        }

        let (newly_planned, newly_intents) = self.advance_logical();
        let newly_sealed = self.advance_frontier_and_seal();

        Ok(InstallResult {
            installed: self.installed.clone(),
            held,
            installed_pieces,
            newly_planned,
            newly_intents,
            newly_sealed,
        })
    }

    /// Records that `seal` has been persisted and read back whole (so it now counts).
    ///
    /// Keeps at most two counted seals. When a third seal is evicted, returns it so the caller
    /// removes that seal file and syncs the directory before removing any run file that only it
    /// named.
    pub fn record_counted_seal(&mut self, seal: Seal) -> Option<Seal> {
        self.uncounted_seals.remove(&seal.boundary);
        if let Some(pos) = self
            .kept_seals
            .iter()
            .position(|s| s.boundary == seal.boundary)
        {
            self.kept_seals[pos] = seal;
            return None;
        }
        self.kept_seals.push(seal);
        self.kept_seals.sort_by_key(|s| s.boundary);
        let evicted = if self.kept_seals.len() > 2 {
            Some(self.kept_seals.remove(0))
        } else {
            None
        };
        if self.kept_seals.len() == 2 {
            let floor = self.kept_seals[0].boundary;
            self.uncounted_seals.retain(|&b, _| b >= floor);
        }
        // Reset `installed_since_seal` to everything live now or held for replay since the newest
        // counted seal. Any emitted-but-uncounted seal remains pinned via `uncounted_seals`.
        let mut keep = self.installed.file_ids();
        for o in self.held_pieces.values() {
            keep.extend(o.written.iter().map(|f| f.id));
            keep.extend(o.moved.iter().map(|f| f.id));
        }
        self.installed_since_seal = keep;
        evicted
    }

    /// Returns the complete set of [`FileId`]s that must stay on disk right now.
    pub fn retained_files(&self, extra_pinned: &BTreeSet<FileId>) -> BTreeSet<FileId> {
        let mut keep = extra_pinned.clone();
        for s in &self.kept_seals {
            keep.extend(s.files.iter().map(|f| f.id));
        }
        for s in self.uncounted_seals.values() {
            keep.extend(s.files.iter().map(|f| f.id));
        }
        for cp in self.waiting_checkpoints.values() {
            keep.extend(cp.known.keys().copied());
            for p in cp.pending_pieces.keys() {
                if let Some(r) = self.realized_pieces.get(p) {
                    keep.extend(r.written.iter().map(|f| f.id));
                    keep.extend(r.moved.iter().map(|f| f.id));
                }
            }
        }
        keep.extend(self.installed.file_ids());
        keep.extend(self.installed_since_seal.iter().copied());
        for m in &self.logical_merges {
            keep.extend(m.remaining_inputs.keys().copied());
            keep.extend(m.realized_outputs.iter().map(|f| f.id));
        }
        for c in &self.pending_cuts {
            keep.insert(c.target.id);
        }
        for c in self.inflight_cuts.values() {
            keep.insert(c.target.id);
        }
        for p in self.uncompleted_pieces.values() {
            match &p.kind {
                PieceKind::Merge {
                    input_runs, inputs, ..
                } => {
                    for g in input_runs {
                        keep.extend(g.files.iter().map(|f| f.id));
                    }
                    keep.extend(inputs.iter().map(|f| f.id));
                }
                PieceKind::EraseCut { target, .. } => {
                    keep.insert(target.id);
                }
            }
        }
        for o in self.held_pieces.values() {
            keep.extend(o.written.iter().map(|f| f.id));
            keep.extend(o.moved.iter().map(|f| f.id));
        }
        for b in &self.unplanned {
            if let Some(ref f) = b.flushed {
                keep.insert(f.id);
            }
        }
        keep
    }

    /// Given the `.run` file ids currently on disk and any caller-pinned ids (open reader views,
    /// exports, transfer pins, incoming stream notes), returns the sorted ids safe to unlink.
    pub fn reclaimable_files(
        &self,
        on_disk: impl IntoIterator<Item = FileId>,
        extra_pinned: &BTreeSet<FileId>,
    ) -> Vec<FileId> {
        let keep = self.retained_files(extra_pinned);
        let mut dead: Vec<FileId> = on_disk
            .into_iter()
            .filter(|id| {
                !keep.contains(id)
                    && !(id.job() > 0
                        && u8::try_from(id.job()).is_ok_and(|job| {
                            self.uncompleted_pieces.contains_key(&Piece {
                                boundary: id.boundary(),
                                job,
                            })
                        }))
            })
            .collect();
        dead.sort_unstable();
        dead.dedup();
        dead
    }

    /// Builds a valid post-plan checkpoint [`Intent`] for `boundary` and `position` with opaque
    /// `small` state bytes.
    ///
    /// Refuses if causal planning has not yet reached `boundary` (`boundary > self.planned_boundary`),
    /// so an intent never omits the pieces, active merge cursors, or range-deletion drops chosen
    /// at `boundary`.
    pub fn build_intent(
        &self,
        boundary: u64,
        position: u64,
        small: Vec<u8>,
    ) -> Result<Intent, FormatError> {
        if boundary == 0 || boundary > BOUNDARY_MAX {
            return Err(FormatError::OutOfRange {
                what: "boundary",
                value: boundary,
                least: 1,
                most: BOUNDARY_MAX,
            });
        }
        if boundary > self.planned_boundary {
            return Err(FormatError::Refused {
                what: "an intent",
                why: "its boundary has not been logically planned yet",
            });
        }
        let mut files_map: BTreeMap<FileId, KnownFile> = BTreeMap::new();
        for level in &self.logical_levels {
            for run in level {
                if let LogicalRun::Realized(g) = run {
                    for f in &g.files {
                        if f.id.boundary() <= boundary {
                            files_map.insert(f.id, f.to_known_file());
                        }
                    }
                }
            }
        }
        let mut merges = Vec::new();
        for m in &self.logical_merges {
            let mut inputs: Vec<FileId> = m
                .remaining_inputs
                .values()
                .filter(|f| f.id.boundary() <= boundary)
                .map(|f| {
                    files_map.insert(f.id, f.to_known_file());
                    f.id
                })
                .collect();
            for f in &m.realized_outputs {
                if f.id.boundary() <= boundary {
                    files_map.insert(f.id, f.to_known_file());
                }
            }
            inputs.sort_unstable();
            inputs.dedup();
            if !inputs.is_empty() {
                merges.push(MergeUnderWay {
                    inputs,
                    cursor: m.cursor.clone().unwrap_or_default(),
                });
            }
        }
        for c in self.inflight_cuts.values() {
            if c.target.id.boundary() <= boundary {
                files_map.insert(c.target.id, c.target.to_known_file());
            }
        }
        for c in &self.pending_cuts {
            if c.target.id.boundary() <= boundary {
                files_map.insert(c.target.id, c.target.to_known_file());
            }
        }
        for u in &self.unplanned {
            if u.boundary <= boundary
                && let Some(ref f) = u.flushed
            {
                files_map.insert(f.id, f.to_known_file());
            }
        }

        let mut places = vec![Vec::new(); usize::from(self.last_level) + 1];
        for m in &self.logical_merges {
            let idx = usize::from(m.src_level);
            if idx < places.len()
                && let Some(ref c) = m.cursor
                && c > &places[idx]
            {
                places[idx] = c.clone();
            }
        }

        let pieces: Vec<Piece> = self
            .uninstalled_pieces
            .iter()
            .copied()
            .filter(|p| p.boundary <= boundary)
            .collect();

        Ok(Intent {
            settings: self.settings.clone(),
            boundary,
            position,
            places,
            merges,
            files: files_map.into_values().collect(),
            pieces,
            small,
        })
    }

    fn install_erase_cut(&mut self, planned: &PlannedPiece, output: PieceOutput) {
        let piece_id = planned.id;
        let info = self.inflight_cuts.remove(&piece_id);
        let PieceKind::EraseCut {
            target,
            level,
            merge_owner,
            ..
        } = &planned.kind
        else {
            unreachable!();
        };
        let target_id = target.id;
        let level_now = info.as_ref().map_or(*level, |i| i.level);
        let written: Vec<FileMeta> = output
            .written
            .iter()
            .map(|f| f.at_level(level_now))
            .collect();
        self.cutting_files.remove(&target_id);
        self.uninstalled_pieces.remove(&piece_id);
        for f in &written {
            self.installed_since_seal.insert(f.id);
        }

        // Update installed RunList (falling back to settled Run slots if an owning merge already
        // finalized).
        let mut next = (*self.installed).clone();
        next.stamp += 1;
        let mut replaced_installed = false;
        if let Some((mid, is_output)) = merge_owner {
            for lvl in &mut next.levels {
                for slot in lvl {
                    if let LevelSlot::Merging(mv) = slot
                        && mv.merge_id == *mid
                    {
                        if *is_output {
                            mv.outputs.retain(|f| f.id != target_id);
                            mv.outputs.extend(written.iter().cloned());
                            mv.outputs.sort_by(|a, b| {
                                a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id))
                            });
                        } else {
                            for g in &mut mv.inputs {
                                g.replace_file(target_id, &written);
                            }
                            mv.inputs.retain(|g| !g.is_empty());
                        }
                        replaced_installed = true;
                    }
                }
            }
            if let Some(track) = self.merge_tracks.get_mut(mid)
                && *is_output
            {
                track.all_outputs.retain(|f| f.id != target_id);
                track.all_outputs.extend(written.iter().cloned());
                track
                    .all_outputs
                    .sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
            }
        }
        if !replaced_installed {
            for lvl in &mut next.levels {
                for slot in lvl.iter_mut() {
                    if let LevelSlot::Run(g) = slot
                        && g.replace_file(target_id, &written)
                    {
                        break;
                    }
                }
                lvl.retain(|s| !matches!(s, LevelSlot::Run(g) if g.is_empty()));
            }
        }
        self.installed = Arc::new(next);

        // Update logical list (with the same settled-slot fallback if the owning merge finalized).
        let mut replaced_logical = false;
        if let Some((mid, is_output)) = merge_owner
            && let Some(m) = self.logical_merges.iter_mut().find(|m| m.id == *mid)
        {
            m.waiting_cuts.remove(&target_id);
            if *is_output {
                m.realized_outputs.retain(|f| f.id != target_id);
                m.realized_outputs.extend(written.iter().cloned());
                m.realized_outputs
                    .sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
            } else {
                m.remaining_inputs.remove(&target_id);
                for f in &written {
                    m.remaining_inputs.insert(f.id, f.clone());
                }
                for g in &mut m.input_runs {
                    g.replace_file(target_id, &written);
                }
                m.input_runs.retain(|g| !g.is_empty());
            }
            replaced_logical = true;
        }
        if !replaced_logical {
            for lvl in &mut self.logical_levels {
                for run in lvl.iter_mut() {
                    if let LogicalRun::Realized(g) = run
                        && g.replace_file(target_id, &written)
                    {
                        break;
                    }
                }
                lvl.retain(|r| !matches!(r, LogicalRun::Realized(g) if g.is_empty()));
            }
        }

        self.record_realized_piece(piece_id, written, Vec::new());
    }

    fn install_merge_piece(&mut self, planned: PlannedPiece, output: PieceOutput) {
        let piece_id = planned.id;
        let PieceKind::Merge {
            merge_id,
            range,
            is_final,
            ..
        } = planned.kind
        else {
            unreachable!();
        };

        self.uninstalled_pieces.remove(&piece_id);
        let dst_level = self
            .merge_tracks
            .get(&merge_id)
            .map(|t| t.dst_level)
            .unwrap_or(1);
        let written: Vec<FileMeta> = output
            .written
            .iter()
            .map(|f| f.at_level(dst_level))
            .collect();
        let moved: Vec<FileMeta> = output.moved.iter().map(|f| f.at_level(dst_level)).collect();

        for f in written.iter().chain(&moved) {
            self.installed_since_seal.insert(f.id);
        }

        // Advance installed RunList cursor (or finalize the merge slot).
        let mut next = (*self.installed).clone();
        next.stamp += 1;
        let mut finished_outputs: Option<(u8, Option<u16>, Vec<FileMeta>)> = None;

        if let Some(track) = self.merge_tracks.get_mut(&merge_id) {
            track.next_install_seq += 1;
            track.all_outputs.extend(written.iter().cloned());
            track.all_outputs.extend(moved.iter().cloned());
            track
                .all_outputs
                .sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
            if is_final {
                let t = self.merge_tracks.remove(&merge_id).expect("present");
                finished_outputs = Some((t.dst_level, t.appended_table, t.all_outputs));
            }
        }

        for lvl in &mut next.levels {
            let mut replace_at: Option<usize> = None;
            for (idx, slot) in lvl.iter_mut().enumerate() {
                if let LevelSlot::Merging(mv) = slot
                    && mv.merge_id == merge_id
                {
                    if is_final {
                        replace_at = Some(idx);
                    } else {
                        mv.outputs.extend(written.iter().cloned());
                        mv.outputs.extend(moved.iter().cloned());
                        mv.outputs.sort_by(|a, b| {
                            a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id))
                        });
                        mv.cursor = range.end.clone();
                        if let Some(ref c) = mv.cursor {
                            for g in &mut mv.inputs {
                                g.files.retain(|f| {
                                    f.last_key.as_slice() > c.as_slice()
                                        || (!f.last_key_exclusive
                                            && f.last_key.as_slice() == c.as_slice())
                                });
                            }
                            mv.inputs.retain(|g| !g.is_empty());
                        }
                    }
                    break;
                }
            }
            if let Some(idx) = replace_at {
                lvl.remove(idx);
                if let Some((dl, app_tbl, ref all)) = finished_outputs {
                    let groups = split_output_runs(all, dl, app_tbl, &self.settings);
                    for (offset, g) in groups.into_iter().enumerate() {
                        lvl.insert(idx + offset, LevelSlot::Run(g));
                    }
                }
            }
        }
        self.installed = Arc::new(next);

        // Update logical merge & replace Pending placeholder if this completes the merge.
        let mut realize_merge: Option<(u8, Option<u16>, Vec<FileMeta>)> = None;
        if let Some(pos) = self.logical_merges.iter().position(|m| m.id == merge_id) {
            let m = &mut self.logical_merges[pos];
            m.pending_pieces.remove(&piece_id);
            m.realized_outputs.extend(written.iter().cloned());
            m.realized_outputs.extend(moved.iter().cloned());
            m.realized_outputs
                .sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
            if m.final_scheduled && m.pending_pieces.is_empty() {
                let done = self.logical_merges.remove(pos);
                realize_merge = Some((done.dst_level, done.appended_table, done.realized_outputs));
            }
        }
        if let Some((dl, app_tbl, all)) = realize_merge {
            let lvl = &mut self.logical_levels[usize::from(dl)];
            if let Some(pos) = lvl.iter().position(
                |r| matches!(r, LogicalRun::Pending { merge_id: id, .. } if *id == merge_id),
            ) {
                lvl.remove(pos);
                let groups = split_output_runs(&all, dl, app_tbl, &self.settings);
                for (offset, g) in groups.into_iter().enumerate() {
                    lvl.insert(pos + offset, LogicalRun::Realized(g));
                }
            }
        }

        self.record_realized_piece(piece_id, written, moved);
    }

    fn record_realized_piece(
        &mut self,
        piece: Piece,
        written: Vec<FileMeta>,
        moved: Vec<FileMeta>,
    ) {
        if self
            .waiting_checkpoints
            .values()
            .any(|cp| cp.pending_pieces.contains_key(&piece))
        {
            self.realized_pieces
                .insert(piece, RealizedPieceFiles { written, moved });
        }
    }

    fn advance_logical(&mut self) -> (Vec<PlannedPiece>, Vec<Intent>) {
        let mut emitted = Vec::new();
        let mut intents = Vec::new();
        while let Some(front) = self.unplanned.front() {
            if !self.can_plan_boundary(front) {
                break;
            }
            let entry = self.unplanned.pop_front().expect("checked");
            // Check depth growth strictly between completed boundaries when no last-level merge
            // is pending so every replica shifts levels at the exact same boundary.
            self.maybe_grow_depth();
            let (pieces, intent) = self.plan_one_boundary(entry);
            emitted.extend(pieces);
            if let Some(int) = intent {
                intents.push(int);
            }
        }
        (emitted, intents)
    }

    fn is_merge_final_scheduled(&self, merge_id: u64) -> bool {
        self.logical_merges
            .iter()
            .any(|m| m.id == merge_id && m.final_scheduled)
    }

    fn can_plan_boundary(&self, entry: &BoundaryEntry) -> bool {
        let has_ranges = entry.flushed.as_ref().is_some_and(|f| !f.ranges.is_empty());

        // If this boundary carries range deletions, wait for all already-scheduled pieces so we
        // know exact file ids to drop or cut with zero timing divergence.
        if has_ranges && (!self.inflight_cuts.is_empty() || !self.uninstalled_pieces.is_empty()) {
            return false;
        }

        // Wait for any finalized merge targeting the last level whose pieces are still installing
        // (its exact realized output changes `V`). Open merges still scheduling pieces across
        // boundaries must never block boundary planning.
        if self.logical_levels[usize::from(self.last_level)]
            .iter()
            .any(|r| {
                matches!(
                    r,
                    LogicalRun::Pending {
                        merge_id,
                        dst_is_last: true,
                        ..
                    } if self.is_merge_final_scheduled(*merge_id)
                )
            })
        {
            return false;
        }

        // If overflow range-deletion cuts remain, let boundaries draining only overflow cuts make
        // progress without waiting on earlier cuts (unless fewer than 255 remain and a normal
        // merge needs exact sizes).
        if self.pending_cuts.len() >= usize::from(MAX_PIECES_PER_BOUNDARY) && !has_ranges {
            return true;
        }

        if !self.inflight_cuts.is_empty() {
            return false;
        }

        let v = self.last_level_normal_bytes();
        let n = self.last_level - 1;
        let targets =
            rule::level_targets(v, self.settings.table_bytes, self.settings.tier_ratio, n);
        let t_ratio = usize::from(self.settings.tier_ratio);

        for l in 1..usize::from(self.last_level) {
            let mut has_pending = false;
            let mut normal_upper = 0u64;
            let mut app_counts: BTreeMap<u16, usize> = BTreeMap::new();
            for run in &self.logical_levels[l] {
                match run {
                    LogicalRun::Realized(g) => match g.appended_table {
                        None => normal_upper = normal_upper.saturating_add(g.logical_bytes()),
                        Some(tid) => *app_counts.entry(tid).or_default() += 1,
                    },
                    LogicalRun::Pending {
                        merge_id,
                        upper_bound_bytes,
                        appended_tables,
                        has_normal,
                        ..
                    } if self.is_merge_final_scheduled(*merge_id) => {
                        has_pending = true;
                        if *has_normal {
                            normal_upper = normal_upper.saturating_add(*upper_bound_bytes);
                        }
                        for &tid in appended_tables {
                            *app_counts.entry(tid).or_default() += 1;
                        }
                    }
                    LogicalRun::Pending { .. } => {}
                }
            }
            if has_pending {
                if normal_upper >= targets[l - 1] {
                    return false;
                }
                if app_counts.values().any(|&c| c >= t_ratio) {
                    return false;
                }
            }
        }
        true
    }

    fn last_level_normal_bytes(&self) -> u64 {
        let mut bytes = 0u64;
        for run in &self.logical_levels[usize::from(self.last_level)] {
            if let LogicalRun::Realized(g) = run
                && g.appended_table.is_none()
            {
                bytes = bytes.saturating_add(g.logical_bytes());
            }
        }
        bytes
    }

    fn last_level_total_bytes(&self) -> u64 {
        let mut bytes = 0u64;
        for run in &self.logical_levels[usize::from(self.last_level)] {
            if let LogicalRun::Realized(g) = run {
                bytes = bytes.saturating_add(g.logical_bytes());
            }
        }
        bytes
    }

    fn maybe_grow_depth(&mut self) {
        // Never shift while any sweep or last-level merge is still open.
        if self
            .logical_merges
            .iter()
            .any(|m| m.dst_level == self.last_level)
        {
            return;
        }
        let v = self.last_level_total_bytes();
        let wanted_n = rule::tiered_levels(v, self.settings.table_bytes, self.settings.tier_ratio);
        let wanted_last = 1 + wanted_n;
        if wanted_last <= self.last_level {
            return;
        }
        let shift = wanted_last - self.last_level;
        for _ in 0..shift {
            // Insert an empty level 1 and shift levels >= 1 down by 1.
            self.logical_levels.insert(1, Vec::new());
            for (lvl_idx, lvl) in self.logical_levels.iter_mut().enumerate().skip(2) {
                for r in lvl {
                    if let LogicalRun::Realized(g) = r {
                        g.set_level(lvl_idx as u8);
                    }
                }
            }
            for m in &mut self.logical_merges {
                if m.src_level >= 1 {
                    m.src_level += 1;
                    for g in &mut m.input_runs {
                        for f in &mut g.files {
                            if f.level >= 1 {
                                f.level += 1;
                            }
                        }
                    }
                    for f in m.remaining_inputs.values_mut() {
                        if f.level >= 1 {
                            f.level += 1;
                        }
                    }
                }
                if m.dst_level >= 1 {
                    m.dst_level += 1;
                    for f in &mut m.realized_outputs {
                        f.level += 1;
                    }
                }
            }
            for c in &mut self.pending_cuts {
                if c.level >= 1 {
                    c.level += 1;
                    c.target.level += 1;
                }
            }
            for c in self.inflight_cuts.values_mut() {
                if c.level >= 1 {
                    c.level += 1;
                    c.target.level += 1;
                }
            }
            for t in self.merge_tracks.values_mut() {
                if t.dst_level >= 1 {
                    t.dst_level += 1;
                    for f in &mut t.all_outputs {
                        f.level += 1;
                    }
                }
            }
            let mut next = (*self.installed).clone();
            next.stamp += 1;
            next.levels.insert(1, Vec::new());
            for (lvl_idx, lvl) in next.levels.iter_mut().enumerate().skip(2) {
                for slot in lvl {
                    match slot {
                        LevelSlot::Run(g) => g.set_level(lvl_idx as u8),
                        LevelSlot::Merging(mv) => {
                            if mv.src_level >= 1 {
                                mv.src_level += 1;
                                for g in &mut mv.inputs {
                                    for f in &mut g.files {
                                        if f.level >= 1 {
                                            f.level += 1;
                                        }
                                    }
                                }
                            }
                            mv.dst_level = lvl_idx as u8;
                            for f in &mut mv.outputs {
                                f.level = lvl_idx as u8;
                            }
                        }
                    }
                }
            }
            self.installed = Arc::new(next);
            self.last_level += 1;
        }
    }

    fn plan_one_boundary(&mut self, entry: BoundaryEntry) -> (Vec<PlannedPiece>, Option<Intent>) {
        let boundary = entry.boundary;
        let mut emitted: Vec<PlannedPiece> = Vec::new();
        let mut next_job: u8 = 1;

        // 1. Apply range deletions from this boundary's flush to all older files before adding the
        //    new run itself (point entries inside the new run are newer than its own ranges).
        if let Some(ref f) = entry.flushed
            && !f.ranges.is_empty()
        {
            self.apply_range_deletions(&f.ranges);
        }

        // 2. Add the new flushed run to logical level 0.
        if let Some(f) = entry.flushed {
            self.logical_levels[0].insert(0, LogicalRun::Realized(RunGroup::single(f, None)));
        }

        // 3. Emit range-deletion cut pieces first (up to MAX_PIECES_PER_BOUNDARY = 255), NOT
        //    throttled by the 16x flush budget so quiet checkpoints still finish erasures promptly.
        while let Some(cut) = self.pending_cuts.pop_front() {
            let id = Piece {
                boundary,
                job: next_job,
            };
            let est = cut.target.len;
            let planned = PlannedPiece {
                id,
                estimated_bytes: est,
                kind: PieceKind::EraseCut {
                    target: cut.target.clone(),
                    level: cut.level,
                    last_level: cut.level == self.last_level,
                    erase: cut.erase,
                    merge_owner: cut.merge_owner,
                },
            };
            self.inflight_cuts.insert(
                id,
                InflightCut {
                    target: cut.target,
                    level: cut.level,
                },
            );
            self.uncompleted_pieces.insert(id, planned.clone());
            self.uninstalled_pieces.insert(id);
            emitted.push(planned);
            if next_job == MAX_PIECES_PER_BOUNDARY {
                let intent =
                    self.finish_boundary_plan(boundary, entry.position, entry.is_checkpoint);
                return (emitted, intent);
            }
            next_job += 1;
        }

        // 4. Start new merges for due levels (only when no cuts are pending/in-flight on their
        //    source/destination inputs).
        if self.pending_cuts.is_empty() && self.inflight_cuts.is_empty() {
            self.start_due_merges(boundary);
        }

        // 5. Choose next pieces from open merges, oldest merge first, up to 16 * flushed_bytes and
        //    at least one piece if any merge piece is ready.
        let budget = rule::boundary_budget(entry.flushed_bytes);
        let mut spent = 0u64;
        let mut merge_pieces_chosen = 0usize;

        while let Some(m_idx) = self.next_open_merge_index() {
            let (
                cut,
                merge_id,
                seq,
                started_boundary,
                src_level,
                dst_level,
                bottommost,
                is_sweep,
                appended_table,
                input_runs,
                range,
                inputs_in_range,
            ) = {
                let m = &self.logical_merges[m_idx];
                let all_refs: Vec<&FileMeta> = m.remaining_inputs.values().collect();
                let cut = rule::cut_next_piece(&all_refs, m.cursor.as_deref(), &self.settings);
                let range = KeyRange::new(m.cursor.clone(), cut.end.clone());
                let inputs_in_range: Vec<FileMeta> = m
                    .remaining_inputs
                    .values()
                    .filter(|f| {
                        range.overlaps_span(&f.first_key, &f.last_key, f.last_key_exclusive)
                    })
                    .cloned()
                    .collect();
                (
                    cut,
                    m.id,
                    m.next_seq,
                    m.started_boundary,
                    m.src_level,
                    m.dst_level,
                    m.bottommost,
                    m.is_sweep,
                    m.appended_table,
                    m.input_runs.clone(),
                    range,
                    inputs_in_range,
                )
            };

            if merge_pieces_chosen > 0 && spent.saturating_add(cut.estimated_bytes) > budget {
                break;
            }

            let is_final = cut.end.is_none();
            let id = Piece {
                boundary,
                job: next_job,
            };
            let planned = PlannedPiece {
                id,
                estimated_bytes: cut.estimated_bytes,
                kind: PieceKind::Merge {
                    merge_id,
                    seq,
                    started_boundary,
                    src_level,
                    dst_level,
                    last_level: dst_level == self.last_level,
                    bottommost,
                    is_sweep,
                    input_runs,
                    inputs: inputs_in_range,
                    erased: Vec::new(),
                    range: range.clone(),
                    is_final,
                    appended_table,
                },
            };

            {
                let m = &mut self.logical_merges[m_idx];
                m.next_seq += 1;
                m.pending_pieces.insert(id);
                if let Some(ref end_key) = cut.end {
                    m.cursor = Some(end_key.clone());
                    m.remaining_inputs.retain(|_, f| {
                        f.last_key.as_slice() > end_key.as_slice()
                            || (!f.last_key_exclusive
                                && f.last_key.as_slice() == end_key.as_slice())
                    });
                } else {
                    m.cursor = None;
                    m.remaining_inputs.clear();
                    m.final_scheduled = true;
                }
            }

            self.uncompleted_pieces.insert(id, planned.clone());
            self.uninstalled_pieces.insert(id);
            emitted.push(planned);
            spent = spent.saturating_add(cut.estimated_bytes);
            merge_pieces_chosen += 1;

            if next_job == MAX_PIECES_PER_BOUNDARY {
                break;
            }
            next_job += 1;
        }

        let intent = self.finish_boundary_plan(boundary, entry.position, entry.is_checkpoint);
        (emitted, intent)
    }

    fn finish_boundary_plan(
        &mut self,
        boundary: u64,
        position: u64,
        is_checkpoint: bool,
    ) -> Option<Intent> {
        self.planned_boundary = boundary;
        if is_checkpoint {
            let small = self
                .unplanned_checkpoints
                .remove(&boundary)
                .unwrap_or_default();
            let cp = self.capture_checkpoint(boundary, position);
            self.waiting_checkpoints.insert(boundary, cp);
            Some(
                self.build_intent(boundary, position, small)
                    .expect("validated boundary already planned"),
            )
        } else {
            None
        }
    }

    fn capture_checkpoint(&self, boundary: u64, position: u64) -> PlannedCheckpoint {
        let mut known = BTreeMap::new();
        let mut pending_pieces = BTreeMap::new();

        for level in &self.logical_levels {
            for run in level {
                if let LogicalRun::Realized(g) = run {
                    for f in &g.files {
                        if !self.cutting_files.contains(&f.id) {
                            known.insert(f.id, f.to_sealed_file());
                        }
                    }
                }
            }
        }
        for m in &self.logical_merges {
            for f in m.remaining_inputs.values() {
                if !self.cutting_files.contains(&f.id) {
                    known.insert(f.id, f.to_sealed_file());
                }
            }
            for f in &m.realized_outputs {
                if !self.cutting_files.contains(&f.id) {
                    known.insert(f.id, f.to_sealed_file());
                }
            }
            for &p in &m.pending_pieces {
                pending_pieces.insert(p, m.dst_level);
            }
        }
        for (&p, c) in &self.inflight_cuts {
            pending_pieces.insert(p, c.level);
        }
        // Any cut still sitting in `pending_cuts` (beyond 255 at this boundary) keeps its target
        // file in this boundary's seal until the future boundary that cuts it.
        for c in &self.pending_cuts {
            known.insert(c.target.id, c.target.to_sealed_file());
        }

        PlannedCheckpoint {
            boundary,
            position,
            known,
            pending_pieces,
        }
    }

    fn apply_range_deletions(&mut self, raw_ranges: &[(Vec<u8>, Vec<u8>)]) {
        let erased = erase::coalesce(raw_ranges.to_vec());
        if erased.is_empty() {
            return;
        }
        let mut dropped_ids: BTreeSet<FileId> = BTreeSet::new();
        let mut new_cuts: Vec<PendingCut> = Vec::new();

        // First merge into any already-queued overflow cuts so no file is queued twice.
        let mut kept_queue = VecDeque::with_capacity(self.pending_cuts.len());
        while let Some(mut pc) = self.pending_cuts.pop_front() {
            if erase::span_overlaps_any(
                &pc.target.first_key,
                &pc.target.last_key,
                pc.target.last_key_exclusive,
                &erased,
            ) {
                pc.erase.extend(erased.iter().cloned());
                pc.erase = erase::coalesce(pc.erase);
                if erase::span_wholly_inside(
                    &pc.target.first_key,
                    &pc.target.last_key,
                    pc.target.last_key_exclusive,
                    &pc.erase,
                ) {
                    self.cutting_files.remove(&pc.target.id);
                    dropped_ids.insert(pc.target.id);
                    continue;
                }
            }
            kept_queue.push_back(pc);
        }
        self.pending_cuts = kept_queue;

        // Classify realized runs across all levels.
        for (lvl_idx, lvl) in self.logical_levels.iter_mut().enumerate() {
            for run in lvl.iter_mut() {
                let LogicalRun::Realized(g) = run else {
                    continue;
                };
                g.files.retain(|f| {
                    if dropped_ids.contains(&f.id) {
                        return false;
                    }
                    if self.cutting_files.contains(&f.id) {
                        return true;
                    }
                    match erase::classify_span(
                        &f.first_key,
                        &f.last_key,
                        f.last_key_exclusive,
                        &erased,
                    ) {
                        EraseAction::Keep => true,
                        EraseAction::Drop => {
                            dropped_ids.insert(f.id);
                            false
                        }
                        EraseAction::Cut => {
                            new_cuts.push(PendingCut {
                                target: f.clone(),
                                level: lvl_idx as u8,
                                erase: erased.clone(),
                                merge_owner: None,
                            });
                            true
                        }
                    }
                });
            }
            lvl.retain(|r| !matches!(r, LogicalRun::Realized(g) if g.is_empty()));
        }

        // Classify files held by active merges (all previously scheduled pieces already installed).
        for m in &mut self.logical_merges {
            m.realized_outputs.retain(|f| {
                if dropped_ids.contains(&f.id) {
                    m.waiting_cuts.remove(&f.id);
                    return false;
                }
                if self.cutting_files.contains(&f.id) {
                    return true;
                }
                match erase::classify_span(&f.first_key, &f.last_key, f.last_key_exclusive, &erased)
                {
                    EraseAction::Keep => true,
                    EraseAction::Drop => {
                        m.waiting_cuts.remove(&f.id);
                        dropped_ids.insert(f.id);
                        false
                    }
                    EraseAction::Cut => {
                        m.waiting_cuts.insert(f.id);
                        new_cuts.push(PendingCut {
                            target: f.clone(),
                            level: m.dst_level,
                            erase: erased.clone(),
                            merge_owner: Some((m.id, true)),
                        });
                        true
                    }
                }
            });
            let rem_ids: Vec<FileId> = m.remaining_inputs.keys().copied().collect();
            for fid in rem_ids {
                if dropped_ids.contains(&fid) {
                    m.waiting_cuts.remove(&fid);
                    m.remaining_inputs.remove(&fid);
                    for g in &mut m.input_runs {
                        g.remove_file(fid);
                    }
                    m.input_runs.retain(|g| !g.is_empty());
                    continue;
                }
                if self.cutting_files.contains(&fid) {
                    continue;
                }
                let f = m.remaining_inputs[&fid].clone();
                match erase::classify_span(&f.first_key, &f.last_key, f.last_key_exclusive, &erased)
                {
                    EraseAction::Keep => {}
                    EraseAction::Drop => {
                        m.waiting_cuts.remove(&fid);
                        dropped_ids.insert(fid);
                        m.remaining_inputs.remove(&fid);
                        for g in &mut m.input_runs {
                            g.remove_file(fid);
                        }
                        m.input_runs.retain(|g| !g.is_empty());
                    }
                    EraseAction::Cut => {
                        m.waiting_cuts.insert(fid);
                        new_cuts.push(PendingCut {
                            target: f.clone(),
                            level: f.level,
                            erase: erased.clone(),
                            merge_owner: Some((m.id, false)),
                        });
                    }
                }
            }
            m.waiting_cuts.retain(|id| !dropped_ids.contains(id));
        }

        // Remove dropped files immediately from the installed RunList as well (the newer flush
        // carrying the range deletion is already installed above them in L0).
        if !dropped_ids.is_empty() {
            let mut next = (*self.installed).clone();
            next.stamp += 1;
            for lvl in &mut next.levels {
                for slot in lvl.iter_mut() {
                    match slot {
                        LevelSlot::Run(g) => g.files.retain(|f| !dropped_ids.contains(&f.id)),
                        LevelSlot::Merging(mv) => {
                            mv.outputs.retain(|f| !dropped_ids.contains(&f.id));
                            for g in &mut mv.inputs {
                                g.files.retain(|f| !dropped_ids.contains(&f.id));
                            }
                            mv.inputs.retain(|g| !g.is_empty());
                        }
                    }
                }
                lvl.retain(|s| !matches!(s, LevelSlot::Run(g) if g.is_empty()));
            }
            for t in self.merge_tracks.values_mut() {
                t.all_outputs.retain(|f| !dropped_ids.contains(&f.id));
            }
            self.installed = Arc::new(next);
        }

        // Sort cuts deterministically by (level, target.id).
        new_cuts.sort_by_key(|c| (c.level, c.target.id));
        for c in new_cuts {
            self.cutting_files.insert(c.target.id);
            self.pending_cuts.push_back(c);
        }
    }

    fn start_due_merges(&mut self, boundary: u64) {
        let t_ratio = usize::from(self.settings.tier_ratio);

        // 1. Level 0 -> Level 1 when L0 holds at least T runs (and no L0 merge is still open).
        let l0_open = self
            .logical_merges
            .iter()
            .any(|m| m.src_level == 0 && !m.final_scheduled);
        if !l0_open {
            let l0_count = self.logical_levels[0]
                .iter()
                .filter(|r| matches!(r, LogicalRun::Realized(_)))
                .count();
            if l0_count >= t_ratio {
                // Take the oldest T runs from the back of logical_levels[0] (keeping newest-first
                // order inside `input_runs`).
                let split_at = self.logical_levels[0].len() - t_ratio;
                let taken: Vec<LogicalRun> = self.logical_levels[0].drain(split_at..).collect();
                let input_runs: Vec<RunGroup> = taken
                    .into_iter()
                    .map(|r| match r {
                        LogicalRun::Realized(g) => g,
                        LogicalRun::Pending { .. } => unreachable!("L0 holds only flushed runs"),
                    })
                    .collect();
                self.open_merge(boundary, 0, 1, None, false, false, input_runs);
            }
        }

        // 2. Normal tiered levels 1..last_level (including the sweep into last_level).
        let v = self.last_level_normal_bytes();
        let n = self.last_level - 1;
        let targets =
            rule::level_targets(v, self.settings.table_bytes, self.settings.tier_ratio, n);
        for l in 1..self.last_level {
            let l_idx = usize::from(l);
            let is_sweep = l + 1 == self.last_level;
            let busy = self.logical_merges.iter().any(|m| {
                m.appended_table.is_none()
                    && !m.final_scheduled
                    && (m.src_level == l || (is_sweep && m.dst_level == self.last_level))
            });
            if busy {
                continue;
            }
            let has_pending_here = self.logical_levels[l_idx].iter().any(|r| {
                matches!(
                    r,
                    LogicalRun::Pending {
                        merge_id,
                        has_normal: true,
                        ..
                    } if self.is_merge_final_scheduled(*merge_id)
                )
            });
            if has_pending_here {
                continue;
            }
            let bytes: u64 = self.logical_levels[l_idx]
                .iter()
                .filter_map(|r| match r {
                    LogicalRun::Realized(g) if g.appended_table.is_none() => {
                        Some(g.logical_bytes())
                    }
                    _ => None,
                })
                .fold(0u64, u64::saturating_add);
            if bytes < targets[l_idx - 1] {
                continue;
            }
            let mut input_runs = Vec::new();
            let mut keep = Vec::new();
            for r in self.logical_levels[l_idx].drain(..) {
                match r {
                    LogicalRun::Realized(g) if g.appended_table.is_none() => input_runs.push(g),
                    other => keep.push(other),
                }
            }
            self.logical_levels[l_idx] = keep;
            if is_sweep {
                let last_idx = usize::from(self.last_level);
                let mut last_keep = Vec::new();
                for r in self.logical_levels[last_idx].drain(..) {
                    match r {
                        LogicalRun::Realized(g) if g.appended_table.is_none() => {
                            input_runs.push(g);
                        }
                        other => last_keep.push(other),
                    }
                }
                self.logical_levels[last_idx] = last_keep;
            }
            if !input_runs.is_empty() {
                self.open_merge(boundary, l, l + 1, None, is_sweep, is_sweep, input_runs);
            }
        }

        // 3. Tables marked `appended`: tiered per table through the last level.
        let appended_ids: Vec<u16> = self
            .settings
            .tables
            .iter()
            .filter(|t| t.appended)
            .map(|t| t.id)
            .collect();
        for tid in appended_ids {
            for l in 1..=self.last_level {
                let l_idx = usize::from(l);
                let busy = self.logical_merges.iter().any(|m| {
                    m.appended_table == Some(tid) && m.src_level == l && !m.final_scheduled
                });
                if busy {
                    continue;
                }
                let positions: Vec<usize> = self.logical_levels[l_idx]
                    .iter()
                    .enumerate()
                    .filter_map(|(i, r)| match r {
                        LogicalRun::Realized(g) if g.appended_table == Some(tid) => Some(i),
                        _ => None,
                    })
                    .collect();
                if positions.len() < t_ratio {
                    continue;
                }
                // Pick the oldest T runs (highest indices in `logical_levels[l_idx]`).
                let first_taken = positions[positions.len() - t_ratio];
                let take_pos: BTreeSet<usize> = positions[positions.len() - t_ratio..]
                    .iter()
                    .copied()
                    .collect();
                let mut input_runs = Vec::with_capacity(t_ratio);
                let mut keep = Vec::with_capacity(self.logical_levels[l_idx].len() - t_ratio);
                let mut older_same_level = false;
                for (i, r) in self.logical_levels[l_idx].drain(..).enumerate() {
                    if take_pos.contains(&i) {
                        if let LogicalRun::Realized(g) = r {
                            input_runs.push(g);
                        }
                    } else {
                        if l == self.last_level && i > first_taken {
                            let matches_tid = match &r {
                                LogicalRun::Realized(g) => g.appended_table == Some(tid),
                                LogicalRun::Pending {
                                    appended_tables, ..
                                } => appended_tables.contains(&tid),
                            };
                            if matches_tid {
                                older_same_level = true;
                            }
                        }
                        keep.push(r);
                    }
                }
                self.logical_levels[l_idx] = keep;
                let dst = if l == self.last_level { l } else { l + 1 };
                // Bottommost only when merging into last_level and no strictly older run of `tid`
                // remains at last_level.
                let older_at_last = if l == self.last_level {
                    older_same_level
                } else if dst == self.last_level {
                    self.logical_levels[usize::from(self.last_level)]
                        .iter()
                        .any(|r| match r {
                            LogicalRun::Realized(g) => g.appended_table == Some(tid),
                            LogicalRun::Pending {
                                appended_tables, ..
                            } => appended_tables.contains(&tid),
                        })
                } else {
                    false
                };
                let bottommost = dst == self.last_level && !older_at_last;
                self.open_merge(boundary, l, dst, Some(tid), false, bottommost, input_runs);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_merge(
        &mut self,
        boundary: u64,
        src_level: u8,
        dst_level: u8,
        appended_table: Option<u16>,
        is_sweep: bool,
        bottommost: bool,
        input_runs: Vec<RunGroup>,
    ) {
        let merge_id = self.next_merge_id;
        self.next_merge_id += 1;

        let mut remaining_inputs = BTreeMap::new();
        let mut upper_bound = 0u64;
        let mut app_tables = BTreeSet::new();
        let mut has_normal = false;
        let mut input_ids = BTreeSet::new();

        for g in &input_runs {
            for f in &g.files {
                input_ids.insert(f.id);
                upper_bound = upper_bound.saturating_add(f.upper_bound_bytes());
                for tr in &f.tables {
                    if self.settings.table(tr.table).is_some_and(|t| t.appended) {
                        app_tables.insert(tr.table);
                    } else {
                        has_normal = true;
                    }
                }
                remaining_inputs.insert(f.id, f.clone());
            }
        }
        if let Some(tid) = appended_table {
            app_tables.clear();
            app_tables.insert(tid);
            has_normal = false;
        }

        // Place Pending placeholder in logical_levels[dst_level].
        let placeholder = LogicalRun::Pending {
            merge_id,
            upper_bound_bytes: upper_bound,
            appended_tables: app_tables,
            has_normal,
            dst_is_last: dst_level == self.last_level,
        };
        if src_level == dst_level {
            // Same-level merge of oldest T runs of an appended table sits at the bottom.
            self.logical_levels[usize::from(dst_level)].push(placeholder);
        } else {
            self.logical_levels[usize::from(dst_level)].insert(0, placeholder);
        }

        // Mirror into installed RunList immediately: remove the input RunGroups from src/dst and
        // insert LevelSlot::Merging at the exact same chronological position!
        let mut next = (*self.installed).clone();
        next.stamp += 1;
        for lvl in [src_level, dst_level] {
            let slots = &mut next.levels[usize::from(lvl)];
            slots.retain(|slot| match slot {
                LevelSlot::Run(g) => {
                    g.files.is_empty() || !g.files.iter().all(|f| input_ids.contains(&f.id))
                }
                LevelSlot::Merging(_) => true,
            });
        }
        let view = ActiveMergeView {
            merge_id,
            src_level,
            dst_level,
            appended_table,
            inputs: input_runs.clone(),
            outputs: Vec::new(),
            cursor: None,
        };
        if src_level == dst_level {
            next.levels[usize::from(dst_level)].push(LevelSlot::Merging(view));
        } else {
            next.levels[usize::from(dst_level)].insert(0, LevelSlot::Merging(view));
        }
        self.installed = Arc::new(next);

        self.merge_tracks.insert(
            merge_id,
            InstalledMergeTrack {
                next_install_seq: 0,
                dst_level,
                appended_table,
                all_outputs: Vec::new(),
                held: BTreeMap::new(),
            },
        );

        self.logical_merges.push(LogicalMerge {
            id: merge_id,
            started_boundary: boundary,
            src_level,
            dst_level,
            appended_table,
            is_sweep,
            bottommost,
            input_runs,
            remaining_inputs,
            realized_outputs: Vec::new(),
            pending_pieces: BTreeSet::new(),
            cursor: None,
            next_seq: 0,
            final_scheduled: false,
            waiting_cuts: BTreeSet::new(),
        });
    }

    fn next_open_merge_index(&self) -> Option<usize> {
        self.logical_merges
            .iter()
            .enumerate()
            .filter(|(_, m)| !m.final_scheduled && m.waiting_cuts.is_empty())
            .min_by_key(|(_, m)| (m.started_boundary, m.id))
            .map(|(i, _)| i)
    }

    fn advance_frontier_and_seal(&mut self) -> Vec<Seal> {
        let lowest_uninstalled = self
            .uninstalled_pieces
            .first()
            .map(|p| p.boundary)
            .unwrap_or(u64::MAX);
        let new_f = self
            .planned_boundary
            .min(lowest_uninstalled.saturating_sub(1));
        if new_f > self.sealed_frontier {
            self.sealed_frontier = new_f;
            let mut next = (*self.installed).clone();
            next.stamp += 1;
            next.sealed_frontier = new_f;
            self.installed = Arc::new(next);
        }

        let ready_boundaries: Vec<u64> = self
            .waiting_checkpoints
            .keys()
            .copied()
            .take_while(|&b| b <= self.sealed_frontier)
            .collect();
        let mut seals = Vec::with_capacity(ready_boundaries.len());
        for b in ready_boundaries {
            let cp = self.waiting_checkpoints.remove(&b).expect("present");
            let mut files = cp.known;
            for (p, lvl) in cp.pending_pieces {
                if let Some(real) = self.realized_pieces.get(&p) {
                    for f in real.written.iter().chain(&real.moved) {
                        let mut sf = f.to_sealed_file();
                        sf.level = lvl;
                        files.insert(sf.id, sf);
                    }
                }
            }
            let seal = Seal {
                settings: self.settings.clone(),
                boundary: cp.boundary,
                position: cp.position,
                files: files.into_values().collect(),
            };
            self.uncounted_seals.insert(seal.boundary, seal.clone());
            seals.push(seal);
        }

        // Drop realized piece records no longer referenced by any waiting checkpoint.
        if !seals.is_empty() {
            let still_needed: BTreeSet<Piece> = self
                .waiting_checkpoints
                .values()
                .flat_map(|cp| cp.pending_pieces.keys().copied())
                .collect();
            self.realized_pieces.retain(|p, _| still_needed.contains(p));
        }

        seals
    }
}

/// Removes an evicted checkpoint seal file (and optional intent file), syncs the directory so no
/// live seal can ever reference a missing run, and only then removes `obsolete_runs` and syncs.
pub fn remove_seal_before_files(
    dir: &dyn Dir,
    seal_file: &str,
    intent_file: Option<&str>,
    obsolete_runs: &[FileId],
) -> io::Result<()> {
    if dir.exists(seal_file)? {
        dir.remove(seal_file)?;
    }
    if let Some(intent) = intent_file
        && dir.exists(intent)?
    {
        dir.remove(intent)?;
    }
    dir.sync()?;
    for id in obsolete_runs {
        let name = id.file_name();
        if dir.exists(&name)? {
            dir.remove(&name)?;
        }
    }
    if !obsolete_runs.is_empty() {
        dir.sync()?;
    }
    Ok(())
}

fn chrono_order_key(f: &FileMeta) -> std::cmp::Reverse<(u64, u64, FileId)> {
    std::cmp::Reverse((f.last_position, f.first_position, f.id))
}

fn appended_table_of(f: &FileMeta, settings: &Settings) -> Option<u16> {
    let tid = f.single_table()?;
    settings.table(tid).filter(|t| t.appended).map(|_| tid)
}

fn split_output_runs(
    files: &[FileMeta],
    dst_level: u8,
    appended_table: Option<u16>,
    settings: &Settings,
) -> Vec<RunGroup> {
    if files.is_empty() {
        return Vec::new();
    }
    if let Some(tid) = appended_table {
        return vec![RunGroup::new(files.to_vec(), Some(tid))];
    }
    if dst_level == 0 {
        return vec![RunGroup::new(files.to_vec(), None)];
    }
    let mut normal = Vec::new();
    let mut appended: BTreeMap<u16, Vec<FileMeta>> = BTreeMap::new();
    for f in files {
        if let Some(tid) = appended_table_of(f, settings) {
            appended.entry(tid).or_default().push(f.clone());
        } else {
            normal.push(f.clone());
        }
    }
    let mut out = Vec::new();
    if !normal.is_empty() {
        out.push(RunGroup::new(normal, None));
    }
    for (tid, list) in appended {
        out.push(RunGroup::new(list, Some(tid)));
    }
    out
}

fn pack_runs(mut files: Vec<FileMeta>, appended_table: Option<u16>) -> Vec<RunGroup> {
    if files.is_empty() {
        return Vec::new();
    }
    // Newest files first by log position (breaking ties deterministically by id). Never place a
    // file at or above any already-placed overlapping file, even if it is disjoint from an
    // earlier group, so relative chronological order is preserved across overlapping chains.
    files.sort_by_key(chrono_order_key);
    let mut groups: Vec<Vec<FileMeta>> = Vec::new();
    for f in files {
        let min_group = groups
            .iter()
            .rposition(|g| g.iter().any(|other| other.overlaps_file(&f)))
            .map_or(0, |idx| idx + 1);
        if min_group == groups.len() {
            groups.push(vec![f]);
        } else {
            groups[min_group].push(f);
        }
    }
    groups
        .into_iter()
        .map(|g| RunGroup::new(g, appended_table))
        .collect()
}

/// Checks that core state types are `Send`.
#[cfg(test)]
fn _assert_send_sync() {
    fn assert_send<T: Send>() {}
    assert_send::<Levels>();
    assert_send::<RunList>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::TableSettings;

    fn mk_key(t: u16, n: u64) -> Vec<u8> {
        let mut v = t.to_be_bytes().to_vec();
        v.extend_from_slice(&n.to_be_bytes());
        v
    }

    fn mk_meta(b: u64, job: u32, lvl: u8, pos: u64, lo: u64, hi: u64, bytes: u64) -> FileMeta {
        FileMeta {
            id: FileId::new(b, job, 0).unwrap(),
            level: lvl,
            written_level: lvl,
            len: 4096,
            footer_hash: [b as u8; 32],
            first_position: pos,
            last_position: pos,
            first_key: mk_key(1, lo),
            last_key: mk_key(1, hi),
            last_key_exclusive: false,
            counts: Counts {
                entries: 1,
                puts: 1,
                key_bytes: 10,
                value_bytes: bytes,
                ..Counts::default()
            },
            tables: vec![TableRange {
                table: 1,
                entries: 1,
                ranges: 0,
                first_key: mk_key(1, lo),
                last_key: mk_key(1, hi),
            }],
            inputs: Vec::new(),
            ranges: Vec::new(),
            cut_hints: Vec::new(),
        }
    }

    #[test]
    fn install_erase_cut_falls_back_to_settled_run_after_merge_finalizes() {
        let settings = Settings {
            block_size: 4096,
            table_bytes: 64 * 1024,
            tier_ratio: 4,
            piece_bytes: 256 * 1024,
            tables: vec![TableSettings::records(1)],
            ..Settings::default()
        };
        let mut lv = Levels::new(settings).unwrap();
        let settled = mk_meta(2, 1, 1, 2, 10, 20, 100);
        let replacement = mk_meta(3, 1, 1, 2, 10, 12, 50);

        let mut next = (*lv.installed).clone();
        next.levels[1].push(LevelSlot::Run(RunGroup::single(settled.clone(), None)));
        lv.installed = Arc::new(next);
        lv.logical_levels[1].push(LogicalRun::Realized(RunGroup::single(
            settled.clone(),
            None,
        )));

        let cut_piece = Piece {
            boundary: 3,
            job: 1,
        };
        let planned = PlannedPiece {
            id: cut_piece,
            estimated_bytes: settled.len,
            kind: PieceKind::EraseCut {
                target: settled.clone(),
                level: 1,
                last_level: false,
                erase: vec![(mk_key(1, 15), mk_key(1, 25))],
                // Owning merge 99 already finalized and left settled `Run` slots behind.
                merge_owner: Some((99, true)),
            },
        };
        lv.cutting_files.insert(settled.id);
        lv.inflight_cuts.insert(
            cut_piece,
            InflightCut {
                target: settled.clone(),
                level: 1,
            },
        );
        lv.uncompleted_pieces.insert(cut_piece, planned);
        lv.uninstalled_pieces.insert(cut_piece);

        let output = PieceOutput {
            piece: cut_piece,
            written: vec![replacement.clone()],
            moved: Vec::new(),
            stats: PieceStats::default(),
        };
        lv.complete_piece(output).unwrap();

        let ids = lv.installed().file_ids();
        assert!(!ids.contains(&settled.id));
        assert!(ids.contains(&replacement.id));
        let logical_has_rep = lv.logical_levels[1].iter().any(|r| {
            matches!(r, LogicalRun::Realized(g) if g.files.iter().any(|f| f.id == replacement.id))
        });
        let logical_has_old = lv.logical_levels[1].iter().any(
            |r| matches!(r, LogicalRun::Realized(g) if g.files.iter().any(|f| f.id == settled.id)),
        );
        assert!(logical_has_rep && !logical_has_old);
    }

    #[test]
    fn start_due_merges_saturates_u64_byte_sum() {
        let settings = Settings {
            block_size: 4096,
            table_bytes: 64 * 1024,
            tier_ratio: 4,
            piece_bytes: 256 * 1024,
            tables: vec![TableSettings::records(1)],
            ..Settings::default()
        };
        let mut lv = Levels::new(settings).unwrap();
        let f1 = mk_meta(1, 0, 1, 1, 1, 2, u64::MAX - 20);
        let f2 = mk_meta(2, 0, 1, 2, 3, 4, u64::MAX - 20);
        let mut next = (*lv.installed).clone();
        next.levels[1].push(LevelSlot::Run(RunGroup::single(f2.clone(), None)));
        next.levels[1].push(LevelSlot::Run(RunGroup::single(f1.clone(), None)));
        lv.installed = Arc::new(next);
        lv.logical_levels[1].push(LogicalRun::Realized(RunGroup::single(f2, None)));
        lv.logical_levels[1].push(LogicalRun::Realized(RunGroup::single(f1, None)));
        // Must saturate rather than overflowing `u64` in debug builds.
        lv.start_due_merges(3);
        assert_eq!(lv.logical_merges.len(), 1);
    }
}
