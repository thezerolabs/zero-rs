//! Zero-allocation prefix range iteration and exact lookup helpers for
//! secondary index keyspaces (`idx:<prefix>`).
//!
//! [`PrefixScan`] merges one or more in-memory memtables ([`PrefixMemTable`])
//! with any number of sealed `zr-state` run files ([`Run`] + [`Blocks`]) in
//! strictly sorted key order, honoring point tombstones (`Op::Delete`) and
//! range deletions across layers.
//!
//! All scratch storage (block buffers, index block buffer, encoded bounds, and
//! yielded key/value buffers) lives in caller-owned [`PrefixScratch`]. Once
//! warmed, steady-state [`PrefixCursor::next_entry`] iteration and
//! [`PrefixScan::get_exact`] lookups perform zero heap allocations per entry.
//!
//! Because [`PrefixScan`] reads blocks exclusively through the [`Blocks`] trait
//! into pre-allocated RAM block buffers, it is fully compatible with
//! block-level run-file encryption (for example via [`DecryptingBlocks`] or any
//! `BlockSealer`-backed [`Blocks`] implementation that decrypts blocks into RAM
//! prior to parsing).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::collections::btree_map;
use std::ops::Bound;

use zr_core::TableId;

use crate::block::{self, BlockKind, DataBlock, Entry, Op};
use crate::disk::encode_key;
use crate::erase;
use crate::filter::{self, FilterPart};
use crate::format::FormatError;
use crate::index::IndexBlock;
use crate::run::{Blocks, Run, RunError};

/// Canonical secondary index key prefix (`idx:`).
pub const IDX_KEY_PREFIX: &[u8] = b"idx:";

/// Inline memtable cursor capacity before spilling cursor array to the heap.
const INLINE_MEM_LAYERS: usize = 8;

/// Borrowed prefix key wrapper with zero-allocation encoding and upper-bound
/// helpers for secondary index lookups (`idx:<prefix>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PrefixKey<'a> {
    bytes: &'a [u8],
}

impl<'a> PrefixKey<'a> {
    /// Wraps a raw byte prefix.
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Returns the underlying prefix byte slice.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns `true` when `key` begins with this prefix.
    #[inline]
    pub fn matches(&self, key: &[u8]) -> bool {
        key.starts_with(self.bytes)
    }

    /// Encodes `idx:<subprefix>` into `out`, reusing `out`'s existing capacity.
    #[inline]
    pub fn encode_index_prefix(subprefix: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(IDX_KEY_PREFIX);
        out.extend_from_slice(subprefix);
    }

    /// Encodes `<table_be_2><prefix>` into `out`, reusing `out`'s existing
    /// capacity.
    #[inline]
    pub fn encode_table_prefix(table: TableId, prefix: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&table.0.to_be_bytes());
        out.extend_from_slice(prefix);
    }

    /// Encodes `<table_be_2>idx:<subprefix>` into `out`, reusing `out`'s
    /// existing capacity.
    #[inline]
    pub fn encode_table_index_prefix(table: TableId, subprefix: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&table.0.to_be_bytes());
        out.extend_from_slice(IDX_KEY_PREFIX);
        out.extend_from_slice(subprefix);
    }

    /// Encodes a complete secondary index internal key
    /// `<table_be_2>idx:<subprefix><suffix>` into `out`.
    #[inline]
    pub fn encode_table_index_key(
        table: TableId,
        subprefix: &[u8],
        suffix: &[u8],
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.extend_from_slice(&table.0.to_be_bytes());
        out.extend_from_slice(IDX_KEY_PREFIX);
        out.extend_from_slice(subprefix);
        out.extend_from_slice(suffix);
    }

    /// Computes the exclusive lexicographic upper bound immediately following
    /// every key beginning with `prefix`, writing it into `out`.
    ///
    /// Returns `true` when a finite upper bound exists, or `false` when
    /// `prefix` is empty or consists solely of `0xFF` bytes (unbounded above).
    pub fn exclusive_upper_bound(prefix: &[u8], out: &mut Vec<u8>) -> bool {
        out.clear();
        let Some(pos) = prefix.iter().rposition(|&b| b < u8::MAX) else {
            return false;
        };
        out.extend_from_slice(&prefix[..=pos]);
        out[pos] += 1;
        true
    }
}

/// Entry stored inside a [`PrefixMemTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefixMemEntry {
    /// Live value stored under the key.
    Put(Vec<u8>),
    /// Point deletion tombstone shadowing any older layer's value.
    Delete,
}

/// Ordered in-memory memtable layer supporting puts, point tombstones, and
/// coalesced range deletions for [`PrefixScan`].
#[derive(Clone, Debug, Default)]
pub struct PrefixMemTable {
    entries: BTreeMap<Vec<u8>, PrefixMemEntry>,
    ranges: Vec<(Vec<u8>, Vec<u8>)>,
}

impl PrefixMemTable {
    /// Creates an empty memtable layer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or overwrites `(table, key) -> value`.
    pub fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        self.entries
            .insert(encode_key(table, key), PrefixMemEntry::Put(value.to_vec()));
    }

    /// Inserts or overwrites secondary index entry `idx:<subprefix><suffix>`.
    pub fn put_index(&mut self, table: TableId, subprefix: &[u8], suffix: &[u8], value: &[u8]) {
        let mut ikey =
            Vec::with_capacity(2 + IDX_KEY_PREFIX.len() + subprefix.len() + suffix.len());
        PrefixKey::encode_table_index_key(table, subprefix, suffix, &mut ikey);
        self.entries
            .insert(ikey, PrefixMemEntry::Put(value.to_vec()));
    }

    /// Records a point tombstone deleting `(table, key)` across all older layers.
    pub fn delete(&mut self, table: TableId, key: &[u8]) {
        self.entries
            .insert(encode_key(table, key), PrefixMemEntry::Delete);
    }

    /// Records a point tombstone deleting secondary index key
    /// `idx:<subprefix><suffix>`.
    pub fn delete_index(&mut self, table: TableId, subprefix: &[u8], suffix: &[u8]) {
        let mut ikey =
            Vec::with_capacity(2 + IDX_KEY_PREFIX.len() + subprefix.len() + suffix.len());
        PrefixKey::encode_table_index_key(table, subprefix, suffix, &mut ikey);
        self.entries.insert(ikey, PrefixMemEntry::Delete);
    }

    /// Records a half-open range deletion `[from, to)` within `table`, removing
    /// any earlier entries in this memtable covered by `[from, to)`.
    pub fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        if from >= to {
            return;
        }
        let lo = encode_key(table, from);
        let hi = encode_key(table, to);
        let covered: Vec<Vec<u8>> = self
            .entries
            .range(lo.clone()..hi.clone())
            .map(|(k, _)| k.clone())
            .collect();
        for k in covered {
            self.entries.remove(&k);
        }
        let mut all = std::mem::take(&mut self.ranges);
        all.push((lo, hi));
        self.ranges = erase::coalesce(all);
    }

    /// Number of point entries (puts + tombstones) in this memtable.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when this memtable holds neither point entries nor range
    /// deletions.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.ranges.is_empty()
    }

    /// Returns `true` if a range deletion in this memtable covers `internal_key`.
    #[inline]
    pub fn covers_range_delete(&self, internal_key: &[u8]) -> bool {
        erase::covers(&self.ranges, internal_key)
    }

    /// Overlays this memtable's range deletions, puts, and point tombstones for
    /// `(table, user_prefix)` onto `index_map` (call in oldest-to-newest order).
    pub(crate) fn overlay_index_prefix(
        &self,
        table: TableId,
        user_prefix: &[u8],
        index_map: &mut BTreeMap<(TableId, Vec<u8>), Vec<u8>>,
    ) {
        if !self.ranges.is_empty() {
            index_map
                .retain(|(t, k), _| *t != table || !self.covers_range_delete(&encode_key(*t, k)));
        }
        let lo = encode_key(table, user_prefix);
        let mut hi_buf = Vec::new();
        let iter = if PrefixKey::exclusive_upper_bound(&lo, &mut hi_buf) {
            self.entries
                .range((Bound::Included(lo), Bound::Excluded(hi_buf)))
        } else {
            self.entries.range((Bound::Included(lo), Bound::Unbounded))
        };
        for (ikey, entry) in iter {
            if ikey.len() < 2 {
                continue;
            }
            let raw_user_key = ikey[2..].to_vec();
            match entry {
                PrefixMemEntry::Put(v) => {
                    index_map.insert((table, raw_user_key), v.clone());
                }
                PrefixMemEntry::Delete => {
                    index_map.remove(&(table, raw_user_key));
                }
            }
        }
    }
}

/// [`Blocks`] adapter that reads raw blocks from `inner` and invokes an
/// in-place decryption transform `decrypt(slot, block_buf)` in RAM before
/// [`PrefixScan`] parses sorted block entries.
///
/// Designed for zero-allocation interoperability with block-level run-file
/// encryption (`BlockSealer` decrypts blocks into the caller's pre-allocated
/// RAM block buffer).
pub struct DecryptingBlocks<'a, B: Blocks + ?Sized, F> {
    inner: &'a B,
    decrypt: F,
}

impl<'a, B: Blocks + ?Sized, F> DecryptingBlocks<'a, B, F>
where
    F: Fn(u32, &mut [u8]) -> Result<(), RunError>,
{
    /// Creates a new decrypting block reader wrapping `inner`.
    pub fn new(inner: &'a B, decrypt: F) -> Self {
        Self { inner, decrypt }
    }
}

impl<B: Blocks + ?Sized, F> Blocks for DecryptingBlocks<'_, B, F>
where
    F: Fn(u32, &mut [u8]) -> Result<(), RunError>,
{
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError> {
        self.inner.read(slot, out)?;
        (self.decrypt)(slot, out)
    }
}

/// Per-run streaming cursor state stored inside [`PrefixScratch`].
#[derive(Clone, Copy, Debug, Default)]
struct RunLayerState {
    active: bool,
    is_large: bool,
    next_slot: u32,
    entry_idx: usize,
    entry_count: usize,
    large_op: u8,
    large_key_len: usize,
    large_val_len: usize,
}

/// Caller-owned reusable scratch buffers for [`PrefixScan`] and [`PrefixCursor`].
///
/// Pre-allocating or warming a `PrefixScratch` once via [`PrefixScratch::prepare`]
/// allows repeated prefix scans and exact lookups to perform zero heap
/// allocations per entry in steady state.
#[derive(Debug, Default)]
pub struct PrefixScratch {
    lower_key: Vec<u8>,
    upper_key: Vec<u8>,
    has_upper: bool,
    exact_key: Vec<u8>,
    out_key: Vec<u8>,
    out_value: Vec<u8>,
    index_buf: Vec<u8>,
    run_buffers: Vec<Vec<u8>>,
    large_buffers: Vec<Vec<u8>>,
    run_states: Vec<RunLayerState>,
    min_layers: Vec<usize>,
}

impl PrefixScratch {
    /// Creates an empty scratch buffer set. Call [`prepare`](Self::prepare) to
    /// warm buffers ahead of zero-allocation scanning.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-allocates scratch buffers for scanning up to `run_count` sealed run
    /// files with `block_size`-byte blocks and keys/values up to
    /// `key_cap` / `value_cap` bytes.
    pub fn prepare(
        &mut self,
        run_count: usize,
        block_size: usize,
        key_cap: usize,
        value_cap: usize,
    ) {
        self.lower_key.reserve(key_cap);
        self.upper_key.reserve(key_cap);
        self.exact_key.reserve(key_cap);
        self.out_key.reserve(key_cap);
        self.out_value.reserve(value_cap);
        if self.index_buf.len() < block_size {
            self.index_buf.resize(block_size, 0);
        }
        self.ensure_runs(run_count, block_size);
        self.min_layers.reserve(run_count + INLINE_MEM_LAYERS);
    }

    fn ensure_runs(&mut self, run_count: usize, block_size: usize) {
        if self.run_states.len() < run_count {
            self.run_states.resize(run_count, RunLayerState::default());
        }
        while self.run_buffers.len() < run_count {
            self.run_buffers.push(vec![0u8; block_size]);
        }
        for buf in self.run_buffers.iter_mut().take(run_count) {
            if buf.len() != block_size {
                buf.resize(block_size, 0);
            }
        }
        while self.large_buffers.len() < run_count {
            self.large_buffers.push(Vec::new());
        }
    }
}

/// Zero-allocation multi-layer prefix scanner over memtables and sealed run
/// files ordered newest-to-oldest.
pub struct PrefixScan<'a> {
    memtables: Vec<&'a PrefixMemTable>,
    runs: Vec<(&'a Run, &'a dyn Blocks)>,
}

impl<'a> Default for PrefixScan<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PrefixScan<'a> {
    /// Creates an empty multi-layer prefix scanner. Add layers from newest to
    /// oldest using [`with_memtable`](Self::with_memtable) and
    /// [`with_run`](Self::with_run).
    pub fn new() -> Self {
        Self {
            memtables: Vec::new(),
            runs: Vec::new(),
        }
    }

    /// Appends an in-memory memtable layer (call in newest-to-oldest order).
    pub fn with_memtable(mut self, mem: &'a PrefixMemTable) -> Self {
        self.memtables.push(mem);
        self
    }

    /// Appends a sealed run-file layer backed by `blocks` (call in
    /// newest-to-oldest order).
    pub fn with_run(mut self, run: &'a Run, blocks: &'a dyn Blocks) -> Self {
        self.runs.push((run, blocks));
        self
    }

    /// Adds an in-memory memtable layer by mutable reference.
    pub fn push_memtable(&mut self, mem: &'a PrefixMemTable) {
        self.memtables.push(mem);
    }

    /// Adds a sealed run-file layer by mutable reference.
    pub fn push_run(&mut self, run: &'a Run, blocks: &'a dyn Blocks) {
        self.runs.push((run, blocks));
    }

    /// Maximum block size across all attached run files (or `0` if none).
    pub fn max_block_size(&self) -> usize {
        self.runs
            .iter()
            .map(|(r, _)| r.footer().block_size as usize)
            .max()
            .unwrap_or(0)
    }

    /// Number of attached sealed run-file layers.
    #[inline]
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    /// Number of attached in-memory memtable layers.
    #[inline]
    pub fn memtable_count(&self) -> usize {
        self.memtables.len()
    }

    /// Opens a zero-allocation streaming [`PrefixCursor`] over all live entries
    /// in `table` whose user key starts with `prefix`.
    pub fn cursor<'s>(
        &self,
        table: TableId,
        prefix: PrefixKey<'_>,
        scratch: &'s mut PrefixScratch,
    ) -> Result<PrefixCursor<'_, 'a, 's>, RunError> {
        PrefixKey::encode_table_prefix(table, prefix.as_bytes(), &mut scratch.lower_key);
        scratch.has_upper =
            PrefixKey::exclusive_upper_bound(&scratch.lower_key, &mut scratch.upper_key);
        self.open_cursor_from_bounds(scratch)
    }

    /// Opens a zero-allocation streaming [`PrefixCursor`] over secondary index
    /// entries in `table` matching `idx:<subprefix>`.
    pub fn cursor_index<'s>(
        &self,
        table: TableId,
        subprefix: &[u8],
        scratch: &'s mut PrefixScratch,
    ) -> Result<PrefixCursor<'_, 'a, 's>, RunError> {
        PrefixKey::encode_table_index_prefix(table, subprefix, &mut scratch.lower_key);
        scratch.has_upper =
            PrefixKey::exclusive_upper_bound(&scratch.lower_key, &mut scratch.upper_key);
        self.open_cursor_from_bounds(scratch)
    }

    /// Exact point lookup for `(table, key)` across all memtables, sealed runs,
    /// point tombstones, and range deletions, storing any found value in
    /// `scratch` with zero heap allocations once `scratch` is warmed.
    pub fn get_exact<'s>(
        &self,
        table: TableId,
        key: &[u8],
        scratch: &'s mut PrefixScratch,
    ) -> Result<Option<&'s [u8]>, RunError> {
        PrefixKey::encode_table_prefix(table, key, &mut scratch.exact_key);
        self.get_exact_internal(table, scratch)
    }

    /// Exact point lookup for secondary index key `idx:<subprefix><suffix>`
    /// across all memtables, sealed runs, and tombstones.
    pub fn get_index_exact<'s>(
        &self,
        table: TableId,
        subprefix: &[u8],
        suffix: &[u8],
        scratch: &'s mut PrefixScratch,
    ) -> Result<Option<&'s [u8]>, RunError> {
        PrefixKey::encode_table_index_key(table, subprefix, suffix, &mut scratch.exact_key);
        self.get_exact_internal(table, scratch)
    }

    fn get_exact_internal<'s>(
        &self,
        table: TableId,
        scratch: &'s mut PrefixScratch,
    ) -> Result<Option<&'s [u8]>, RunError> {
        let max_bs = self.max_block_size();
        if max_bs > 0 {
            if scratch.index_buf.len() < max_bs {
                scratch.index_buf.resize(max_bs, 0);
            }
            scratch.ensure_runs(self.runs.len(), max_bs);
            for (r, &(run, _)) in self.runs.iter().enumerate() {
                let bs = run.footer().block_size as usize;
                if scratch.run_buffers[r].len() != bs {
                    scratch.run_buffers[r].resize(bs, 0);
                }
            }
        }

        let found = 'lookup: {
            // 1. Check in-memory memtables newest-to-oldest.
            for mem in &self.memtables {
                match mem.entries.get(scratch.exact_key.as_slice()) {
                    Some(PrefixMemEntry::Put(v)) => {
                        scratch.out_value.clear();
                        scratch.out_value.extend_from_slice(v);
                        break 'lookup true;
                    }
                    Some(PrefixMemEntry::Delete) => break 'lookup false,
                    None if mem.covers_range_delete(&scratch.exact_key) => break 'lookup false,
                    None => {}
                }
            }

            // 2. Check sealed run files newest-to-oldest.
            let key_hash = filter::key_hash(&scratch.exact_key);
            for (r, &(run, blocks)) in self.runs.iter().enumerate() {
                let footer = run.footer();
                let Ok(t_idx) = footer.tables.binary_search_by_key(&table.0, |t| t.table) else {
                    continue;
                };
                let tr = &footer.tables[t_idx];
                let target = scratch.exact_key.as_slice();
                if target < tr.first_key.as_slice() || target > tr.last_key.as_slice() {
                    continue;
                }
                if tr.entries == 0 {
                    if run.deletes(target) {
                        break 'lookup false;
                    }
                    continue;
                }

                let bs = footer.block_size as usize;
                // Check filter part using reusable `index_buf` if present.
                let parts = &footer.parts;
                let from = parts.partition_point(|p| p.table < table.0);
                let to = parts.partition_point(|p| p.table <= table.0);
                if from < to {
                    let i =
                        from + parts[from..to].partition_point(|p| p.last_key.as_slice() < target);
                    if i == to || target < parts[i].first_key.as_slice() {
                        if run.deletes(target) {
                            break 'lookup false;
                        }
                        continue;
                    }
                    let p = &parts[i];
                    let fbuf = &mut scratch.index_buf[..bs];
                    blocks.read(p.slot, fbuf)?;
                    check_crc(fbuf, p.crc, "a filter part")?;
                    block::check(fbuf, footer.id, p.slot)?;
                    if !FilterPart::body(fbuf)?.may_contain(key_hash) {
                        if run.deletes(target) {
                            break 'lookup false;
                        }
                        continue;
                    }
                }

                // Locate index block and data block using reusable buffers.
                let dir = &footer.index;
                let d = dir.partition_point(|e| e.last_key.as_slice() < target);
                let Some(dir_entry) = dir.get(d) else {
                    if run.deletes(target) {
                        break 'lookup false;
                    }
                    continue;
                };
                let ibuf = &mut scratch.index_buf[..bs];
                blocks.read(dir_entry.slot, ibuf)?;
                check_crc(ibuf, dir_entry.crc, "an index block")?;
                let index = IndexBlock::parse(ibuf, footer.id, dir_entry.slot)?;
                let Some(be) = index.find(target) else {
                    if run.deletes(target) {
                        break 'lookup false;
                    }
                    continue;
                };

                match be.kind {
                    BlockKind::Data => {
                        let dbuf = &mut scratch.run_buffers[r][..bs];
                        blocks.read(be.slot, dbuf)?;
                        check_crc(dbuf, be.crc, "a data block")?;
                        let data = DataBlock::parse(dbuf, footer.id, be.slot)?;
                        match data.get(target) {
                            Some(Entry {
                                op: Op::Put, value, ..
                            }) => {
                                scratch.out_value.clear();
                                scratch.out_value.extend_from_slice(value);
                                break 'lookup true;
                            }
                            Some(Entry { op: Op::Delete, .. }) => break 'lookup false,
                            Some(Entry {
                                op: Op::Add, value, ..
                            }) => {
                                scratch.out_value.clear();
                                scratch.out_value.extend_from_slice(value);
                                break 'lookup true;
                            }
                            None => {
                                if run.deletes(target) {
                                    break 'lookup false;
                                }
                            }
                        }
                    }
                    _ if be.last_key != target => {
                        if run.deletes(target) {
                            break 'lookup false;
                        }
                    }
                    _ => {
                        // Walk back to BlockKind::Large if `be` landed on LargeNext.
                        let mut first_slot = be.slot;
                        if be.kind == BlockKind::LargeNext {
                            let i = (0..index.len())
                                .find(|&idx| index.entry(idx).slot == be.slot)
                                .unwrap_or(0);
                            let mut j = i;
                            while j > 0 && index.entry(j).kind == BlockKind::LargeNext {
                                j -= 1;
                                first_slot = index.entry(j).slot;
                            }
                        }
                        let mut st = RunLayerState::default();
                        load_run_block(
                            run,
                            blocks,
                            first_slot,
                            &mut st,
                            &mut scratch.run_buffers[r],
                            &mut scratch.large_buffers[r],
                        )?;
                        if let Some(entry) = run_current_entry(
                            &st,
                            &scratch.run_buffers[r],
                            &scratch.large_buffers[r],
                        ) {
                            match entry.op {
                                Op::Put | Op::Add => {
                                    scratch.out_value.clear();
                                    scratch.out_value.extend_from_slice(entry.value);
                                    break 'lookup true;
                                }
                                Op::Delete => break 'lookup false,
                            }
                        }
                    }
                }
            }
            false
        };

        if found {
            Ok(Some(&scratch.out_value[..]))
        } else {
            Ok(None)
        }
    }

    fn open_cursor_from_bounds<'s>(
        &self,
        scratch: &'s mut PrefixScratch,
    ) -> Result<PrefixCursor<'_, 'a, 's>, RunError> {
        let max_bs = self.max_block_size();
        if max_bs > 0 {
            if scratch.index_buf.len() < max_bs {
                scratch.index_buf.resize(max_bs, 0);
            }
            scratch.ensure_runs(self.runs.len(), max_bs);
            for (r, &(run, _)) in self.runs.iter().enumerate() {
                let bs = run.footer().block_size as usize;
                if scratch.run_buffers[r].len() != bs {
                    scratch.run_buffers[r].resize(bs, 0);
                }
            }
        }

        // Open zero-allocation memtable range iterators using inline storage
        // for up to `INLINE_MEM_LAYERS` memtables.
        let lo = Bound::Included(scratch.lower_key.as_slice());
        let hi = if scratch.has_upper {
            Bound::Excluded(scratch.upper_key.as_slice())
        } else {
            Bound::Unbounded
        };

        let mut mem_inline: [Option<MemCursor<'a>>; INLINE_MEM_LAYERS] =
            std::array::from_fn(|_| None);
        let mut mem_overflow: Vec<MemCursor<'a>> = Vec::new();
        for (i, &mem) in self.memtables.iter().enumerate() {
            let mut iter = mem.entries.range::<[u8], _>((lo, hi));
            let current = iter.next();
            let cursor = MemCursor { iter, current };
            if i < INLINE_MEM_LAYERS {
                mem_inline[i] = Some(cursor);
            } else {
                mem_overflow.push(cursor);
            }
        }

        // Seek each sealed run file to `lower_key` using reusable scratch buffers.
        let lower_slice = scratch.lower_key.as_slice();
        let upper_slice = scratch.has_upper.then_some(scratch.upper_key.as_slice());
        for (r, &(run, blocks)) in self.runs.iter().enumerate() {
            seek_run_layer(
                run,
                blocks,
                lower_slice,
                upper_slice,
                &mut scratch.run_states[r],
                &mut scratch.index_buf,
                &mut scratch.run_buffers[r],
                &mut scratch.large_buffers[r],
            )?;
        }

        Ok(PrefixCursor {
            memtables: &self.memtables,
            runs: &self.runs,
            mem_inline,
            mem_overflow,
            scratch,
        })
    }
}

/// Active range cursor over one [`PrefixMemTable`].
struct MemCursor<'a> {
    iter: btree_map::Range<'a, Vec<u8>, PrefixMemEntry>,
    current: Option<(&'a Vec<u8>, &'a PrefixMemEntry)>,
}

impl<'a> MemCursor<'a> {
    #[inline]
    fn advance(&mut self) {
        self.current = self.iter.next();
    }
}

/// Streaming zero-allocation k-way merge cursor over memtables and sealed run
/// files, yielding live `(user_key, value)` pairs matching the scan prefix in
/// strictly ascending byte order.
pub struct PrefixCursor<'scan, 'a, 's> {
    memtables: &'scan [&'a PrefixMemTable],
    runs: &'scan [(&'a Run, &'a dyn Blocks)],
    mem_inline: [Option<MemCursor<'a>>; INLINE_MEM_LAYERS],
    mem_overflow: Vec<MemCursor<'a>>,
    scratch: &'s mut PrefixScratch,
}

impl<'scan, 'a, 's> PrefixCursor<'scan, 'a, 's> {
    /// Advances the cursor and returns the next live `(user_key, value)` pair
    /// matching the scan prefix, borrowing from the caller's [`PrefixScratch`]
    /// with zero heap allocations per entry.
    #[allow(clippy::type_complexity)]
    pub fn next_entry(&mut self) -> Result<Option<(&[u8], &[u8])>, RunError> {
        let mem_count = self.memtables.len();
        let run_count = self.runs.len();

        let found = loop {
            let scratch = &mut *self.scratch;
            scratch.min_layers.clear();
            let mut winner_layer: Option<usize> = None;
            let mut winner_key: Option<&[u8]> = None;

            // 1. Inspect memtable layers (ranks `0..mem_count`, newest first).
            for m in 0..mem_count {
                let cur = if m < INLINE_MEM_LAYERS {
                    self.mem_inline[m].as_ref().and_then(|c| c.current)
                } else {
                    self.mem_overflow[m - INLINE_MEM_LAYERS].current
                };
                let Some((k, _)) = cur else {
                    continue;
                };
                let key_slice = k.as_slice();
                match winner_key {
                    None => {
                        winner_key = Some(key_slice);
                        winner_layer = Some(m);
                        scratch.min_layers.push(m);
                    }
                    Some(best) => match key_slice.cmp(best) {
                        Ordering::Less => {
                            winner_key = Some(key_slice);
                            winner_layer = Some(m);
                            scratch.min_layers.clear();
                            scratch.min_layers.push(m);
                        }
                        Ordering::Equal => {
                            scratch.min_layers.push(m);
                        }
                        Ordering::Greater => {}
                    },
                }
            }

            // 2. Inspect sealed run layers (ranks `mem_count..mem_count + run_count`).
            for r in 0..run_count {
                let Some(entry) = run_current_entry(
                    &scratch.run_states[r],
                    &scratch.run_buffers[r],
                    &scratch.large_buffers[r],
                ) else {
                    continue;
                };
                let rank = mem_count + r;
                match winner_key {
                    None => {
                        winner_key = Some(entry.key);
                        winner_layer = Some(rank);
                        scratch.min_layers.push(rank);
                    }
                    Some(best) => match entry.key.cmp(best) {
                        Ordering::Less => {
                            winner_key = Some(entry.key);
                            winner_layer = Some(rank);
                            scratch.min_layers.clear();
                            scratch.min_layers.push(rank);
                        }
                        Ordering::Equal => {
                            scratch.min_layers.push(rank);
                        }
                        Ordering::Greater => {}
                    },
                }
            }

            let Some(win_rank) = winner_layer else {
                break false;
            };

            // 3. Extract the winning (newest) entry's key, op, and value into
            // reusable scratch buffers before releasing borrows and advancing.
            let win_key = winner_key.expect("winner_layer implies winner_key");
            scratch.out_key.clear();
            scratch.out_key.extend_from_slice(win_key);

            let is_live = if win_rank < mem_count {
                let entry = if win_rank < INLINE_MEM_LAYERS {
                    self.mem_inline[win_rank]
                        .as_ref()
                        .and_then(|c| c.current)
                        .expect("winner mem layer has current")
                        .1
                } else {
                    self.mem_overflow[win_rank - INLINE_MEM_LAYERS]
                        .current
                        .expect("winner mem layer has current")
                        .1
                };
                match entry {
                    PrefixMemEntry::Put(val) => {
                        scratch.out_value.clear();
                        scratch.out_value.extend_from_slice(val);
                        true
                    }
                    PrefixMemEntry::Delete => false,
                }
            } else {
                let r = win_rank - mem_count;
                let entry = run_current_entry(
                    &scratch.run_states[r],
                    &scratch.run_buffers[r],
                    &scratch.large_buffers[r],
                )
                .expect("winner run layer has current");
                match entry.op {
                    Op::Put | Op::Add => {
                        scratch.out_value.clear();
                        scratch.out_value.extend_from_slice(entry.value);
                        true
                    }
                    Op::Delete => false,
                }
            };

            // 4. Check whether any strictly newer layer (`0..win_rank`) carries
            // a range deletion covering `scratch.out_key`.
            let mut shadowed_by_range = false;
            if is_live {
                let ikey = scratch.out_key.as_slice();
                for rank in 0..win_rank {
                    let covered = if rank < mem_count {
                        self.memtables[rank].covers_range_delete(ikey)
                    } else {
                        self.runs[rank - mem_count].0.deletes(ikey)
                    };
                    if covered {
                        shadowed_by_range = true;
                        break;
                    }
                }
            }

            // 5. Advance every layer currently positioned at `win_key`.
            let upper_has = scratch.has_upper;
            for &rank in &scratch.min_layers {
                if rank < mem_count {
                    if rank < INLINE_MEM_LAYERS {
                        if let Some(c) = self.mem_inline[rank].as_mut() {
                            c.advance();
                        }
                    } else {
                        self.mem_overflow[rank - INLINE_MEM_LAYERS].advance();
                    }
                } else {
                    let r = rank - mem_count;
                    let (run, blocks) = self.runs[r];
                    let upper_opt = upper_has.then_some(scratch.upper_key.as_slice());
                    advance_run_layer(
                        run,
                        blocks,
                        upper_opt,
                        &mut scratch.run_states[r],
                        &mut scratch.run_buffers[r],
                        &mut scratch.large_buffers[r],
                    )?;
                }
            }

            if is_live && !shadowed_by_range {
                break true;
            }
        };

        if found {
            // Strip the leading 2-byte big-endian TableId prefix.
            let user_key = self.scratch.out_key.get(2..).unwrap_or(&[]);
            Ok(Some((user_key, &self.scratch.out_value[..])))
        } else {
            Ok(None)
        }
    }

    /// Visits every remaining matching `(user_key, value)` pair in sorted order
    /// until exhausted or `visit` returns `false`. Returns the number of entries
    /// visited.
    pub fn for_each(
        &mut self,
        mut visit: impl FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<usize, RunError> {
        let mut count = 0usize;
        while let Some((k, v)) = self.next_entry()? {
            count += 1;
            if !visit(k, v) {
                break;
            }
        }
        Ok(count)
    }
}

#[inline]
fn run_current_entry<'b>(
    state: &RunLayerState,
    block_buf: &'b [u8],
    large_buf: &'b [u8],
) -> Option<Entry<'b>> {
    if !state.active || state.entry_idx >= state.entry_count {
        return None;
    }
    if state.is_large {
        let op = Op::from_byte(state.large_op)?;
        let klen = state.large_key_len;
        let vlen = state.large_val_len;
        Some(Entry {
            op,
            key: &large_buf[..klen],
            value: &large_buf[klen..klen + vlen],
        })
    } else {
        let at = usize::from(block::get16(
            block_buf,
            block::offset_at(block_buf.len(), state.entry_idx),
        ));
        let klen = usize::from(block::get16(block_buf, at + 1));
        let vlen = usize::from(block::get16(block_buf, at + 3));
        let k = at + block::ENTRY_HEADER;
        Some(Entry {
            op: Op::from_byte(block_buf[at])?,
            key: &block_buf[k..k + klen],
            value: &block_buf[k + klen..k + klen + vlen],
        })
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "disjoint scratch buffers passed to preserve zero-allocation borrowing"
)]
fn seek_run_layer(
    run: &Run,
    blocks: &dyn Blocks,
    lower_key: &[u8],
    upper_key: Option<&[u8]>,
    state: &mut RunLayerState,
    index_buf: &mut [u8],
    block_buf: &mut Vec<u8>,
    large_buf: &mut Vec<u8>,
) -> Result<(), RunError> {
    state.active = false;
    let footer = run.footer();
    if footer.data_blocks == 0 || footer.index.is_empty() {
        return Ok(());
    }
    if lower_key > footer.last_key.as_slice() {
        return Ok(());
    }
    if let Some(hi) = upper_key
        && footer.first_key.as_slice() >= hi
    {
        return Ok(());
    }

    let bs = footer.block_size as usize;
    let dir = &footer.index;
    let d = dir.partition_point(|e| e.last_key.as_slice() < lower_key);
    let Some(dir_entry) = dir.get(d) else {
        return Ok(());
    };
    let ibuf = &mut index_buf[..bs];
    blocks.read(dir_entry.slot, ibuf)?;
    check_crc(ibuf, dir_entry.crc, "an index block")?;
    let index = IndexBlock::parse(ibuf, footer.id, dir_entry.slot)?;

    // Binary search index block entries for the first block with `last_key >= lower_key`.
    let (mut lo, mut hi_idx) = (0usize, index.len());
    while lo < hi_idx {
        let mid = lo + (hi_idx - lo) / 2;
        if index.entry(mid).last_key < lower_key {
            lo = mid + 1;
        } else {
            hi_idx = mid;
        }
    }
    if lo >= index.len() {
        return Ok(());
    }

    let mut j = lo;
    let mut slot = index.entry(j).slot;
    while j > 0 && index.entry(j).kind == BlockKind::LargeNext {
        j -= 1;
        slot = index.entry(j).slot;
    }

    // If a large entry began in an earlier index block, step backwards to its
    // `BlockKind::Large` lead block.
    if index.entry(j).kind == BlockKind::LargeNext {
        while slot > 0 {
            slot -= 1;
            let bbuf = &mut block_buf[..bs];
            blocks.read(slot, bbuf)?;
            let h = block::check(bbuf, footer.id, slot)?;
            if h.kind == BlockKind::Large {
                break;
            }
        }
    }

    load_run_block(run, blocks, slot, state, block_buf, large_buf)?;
    if !state.active {
        return Ok(());
    }

    // Position within the loaded block at the first entry `>= lower_key`.
    if !state.is_large {
        let db = DataBlock::parse(&block_buf[..bs], footer.id, slot)?;
        state.entry_idx = db.lower_bound(lower_key);
        if state.entry_idx >= state.entry_count {
            advance_run_layer(run, blocks, upper_key, state, block_buf, large_buf)?;
            return Ok(());
        }
    } else if let Some(e) = run_current_entry(state, &block_buf[..bs], large_buf)
        && e.key < lower_key
    {
        advance_run_layer(run, blocks, upper_key, state, block_buf, large_buf)?;
        return Ok(());
    }

    if let Some(hi) = upper_key
        && let Some(e) = run_current_entry(state, &block_buf[..bs], large_buf)
        && e.key >= hi
    {
        state.active = false;
    }
    Ok(())
}

fn advance_run_layer(
    run: &Run,
    blocks: &dyn Blocks,
    upper_key: Option<&[u8]>,
    state: &mut RunLayerState,
    block_buf: &mut Vec<u8>,
    large_buf: &mut Vec<u8>,
) -> Result<(), RunError> {
    if !state.active {
        return Ok(());
    }
    state.entry_idx += 1;
    let bs = run.footer().block_size as usize;
    if state.entry_idx >= state.entry_count {
        let next = state.next_slot;
        load_run_block(run, blocks, next, state, block_buf, large_buf)?;
    }
    if state.active
        && let Some(hi) = upper_key
        && let Some(e) = run_current_entry(state, &block_buf[..bs], large_buf)
        && e.key >= hi
    {
        state.active = false;
    }
    Ok(())
}

fn load_run_block(
    run: &Run,
    blocks: &dyn Blocks,
    slot: u32,
    state: &mut RunLayerState,
    block_buf: &mut Vec<u8>,
    large_buf: &mut Vec<u8>,
) -> Result<(), RunError> {
    let footer = run.footer();
    if slot >= footer.data_blocks {
        state.active = false;
        state.entry_idx = 0;
        state.entry_count = 0;
        return Ok(());
    }
    let bs = footer.block_size as usize;
    if block_buf.len() != bs {
        block_buf.resize(bs, 0);
    }
    blocks.read(slot, block_buf)?;
    let header = block::check(block_buf, footer.id, slot)?;
    match header.kind {
        BlockKind::Data => {
            let db = DataBlock::parse(block_buf, footer.id, slot)?;
            state.active = true;
            state.is_large = false;
            state.next_slot = slot + 1;
            state.entry_idx = 0;
            state.entry_count = db.len();
            Ok(())
        }
        BlockKind::Large => {
            if header.count != 0 {
                return Err(FormatError::Damaged {
                    what: "a large entry",
                    why: "its first block has a count",
                }
                .into());
            }
            let op = Op::from_byte(block_buf[block::HEADER])
                .filter(|&o| o != Op::Delete)
                .ok_or(FormatError::Damaged {
                    what: "a large entry",
                    why: "its operation is not one a large entry has",
                })?;
            let klen = block::large_key(block_buf)?.len();
            let vlen = block::get32(block_buf, block::HEADER + 3) as usize;
            if block::fits_a_block(bs, klen, vlen) {
                return Err(FormatError::Damaged {
                    what: "a large entry",
                    why: "it fits a data block",
                }
                .into());
            }
            let n = block::large_blocks(bs, klen, vlen);
            if slot as usize + n > footer.data_blocks as usize {
                return Err(FormatError::Damaged {
                    what: "a large entry",
                    why: "its blocks run past the file's data",
                }
                .into());
            }
            let body = block::body_len(bs);
            large_buf.clear();
            large_buf.reserve(klen.saturating_add(vlen));
            let key_start = block::HEADER + block::LARGE_HEADER;
            large_buf.extend_from_slice(&block_buf[key_start..key_start + klen]);

            let mut val_copied = 0usize;
            let from0 = key_start + klen;
            let take0 = vlen.min(block::HEADER + body - from0);
            large_buf.extend_from_slice(&block_buf[from0..from0 + take0]);
            if block_buf[from0 + take0..bs - block::TRAILER]
                .iter()
                .any(|&b| b != 0)
            {
                return Err(FormatError::Damaged {
                    what: "a large entry",
                    why: "bytes past its value are not zero",
                }
                .into());
            }
            val_copied += take0;

            for b in 1..n {
                let next_slot = slot + b as u32;
                blocks.read(next_slot, block_buf)?;
                let h = block::check(block_buf, footer.id, next_slot)?;
                if h.kind != BlockKind::LargeNext || h.count != 0 {
                    return Err(FormatError::Damaged {
                        what: "a large entry",
                        why: "a further block is invalid",
                    }
                    .into());
                }
                let take = (vlen - val_copied).min(body);
                large_buf.extend_from_slice(&block_buf[block::HEADER..block::HEADER + take]);
                if block_buf[block::HEADER + take..bs - block::TRAILER]
                    .iter()
                    .any(|&x| x != 0)
                {
                    return Err(FormatError::Damaged {
                        what: "a large entry",
                        why: "bytes past its value are not zero",
                    }
                    .into());
                }
                val_copied += take;
            }

            state.active = true;
            state.is_large = true;
            state.next_slot = slot + n as u32;
            state.entry_idx = 0;
            state.entry_count = 1;
            state.large_op = op as u8;
            state.large_key_len = klen;
            state.large_val_len = vlen;
            Ok(())
        }
        _ => Err(FormatError::Damaged {
            what: "a run's data",
            why: "a block in it is of another kind",
        }
        .into()),
    }
}

fn check_crc(block: &[u8], crc: u32, what: &'static str) -> Result<(), FormatError> {
    if block::trailer_crc(block) != crc {
        return Err(FormatError::Damaged {
            what,
            why: "its checksum is not the one its file names",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::format::{FileId, Parity, Settings, TableSettings};
    use crate::run::{Image, RunBuilder, RunSpec};

    use super::*;

    const IDX_TABLE: TableId = TableId(7);

    fn test_settings() -> Settings {
        Settings {
            block_size: 4096,
            table_bytes: 64 * 1024,
            snapshot_every: 1000,
            tier_ratio: 4,
            piece_bytes: 64 * 1024,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: vec![TableSettings {
                id: IDX_TABLE.0,
                bits: 10,
                kind: 0,
                appended: false,
            }],
        }
    }

    fn build_run(boundary: u64, entries: &[(Op, &[u8], &[u8])]) -> (Vec<u8>, Run) {
        let settings = test_settings();
        let spec = RunSpec {
            id: FileId::new(boundary, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: boundary,
            last_position: boundary,
            inputs: Vec::new(),
        };
        let mut builder = RunBuilder::with_capacity(spec, &settings, 64 * 1024);
        for &(op, k, v) in entries {
            let ikey = encode_key(IDX_TABLE, k);
            builder.add(op, &ikey, v).unwrap();
        }
        let built = builder.finish().unwrap();
        let img = Image {
            bytes: &built.image,
            block_size: settings.block_size as usize,
        };
        let run = Run::open(
            &img,
            built.footer.id,
            built.image.len() as u64,
            settings.block_size as usize,
            settings.parity,
        )
        .unwrap();
        (built.image, run)
    }

    #[test]
    fn exclusive_upper_bound_handles_normal_and_all_ff() {
        let mut out = Vec::new();
        assert!(PrefixKey::exclusive_upper_bound(b"idx:user:", &mut out));
        assert_eq!(out, b"idx:user;");

        assert!(PrefixKey::exclusive_upper_bound(b"idx:\xff", &mut out));
        assert_eq!(out, b"idx;");

        assert!(!PrefixKey::exclusive_upper_bound(&[0xFF, 0xFF], &mut out));
        assert!(out.is_empty());
    }

    #[test]
    fn merges_memtable_and_multiple_sealed_runs_with_tombstones_and_encryption() {
        // Older run (boundary 1): keys a, b, c, d, other prefix.
        let (img1, run1) = build_run(
            1,
            &[
                (Op::Put, b"idx:user:001", b"v1_old"),
                (Op::Put, b"idx:user:002", b"v2_old"),
                (Op::Put, b"idx:user:003", b"v3_old"),
                (Op::Put, b"idx:user:004", b"v4_old"),
                (Op::Put, b"idx:zz:001", b"other"),
            ],
        );
        // Newer run (boundary 2): updates 002, tombstones 003, adds 005.
        let (mut img2_enc, run2) = build_run(
            2,
            &[
                (Op::Put, b"idx:user:002", b"v2_run2"),
                (Op::Delete, b"idx:user:003", b""),
                (Op::Put, b"idx:user:005", b"v5_run2"),
            ],
        );
        // Simulate block-level encryption on run2's data/index/filter blocks via XOR keystream.
        let mask_byte = 0xA5u8;
        for b in &mut img2_enc {
            *b ^= mask_byte;
        }
        // Newest memtable: updates 001, deletes 004, inserts 006.
        let mut mem = PrefixMemTable::new();
        mem.put_index(IDX_TABLE, b"user:", b"001", b"v1_mem");
        mem.delete_index(IDX_TABLE, b"user:", b"004");
        mem.put_index(IDX_TABLE, b"user:", b"006", b"v6_mem");

        let blocks1 = Image {
            bytes: &img1,
            block_size: 4096,
        };
        let raw_blocks2 = Image {
            bytes: &img2_enc,
            block_size: 4096,
        };
        let dec_blocks2 = DecryptingBlocks::new(&raw_blocks2, |_slot, buf| {
            for b in buf.iter_mut() {
                *b ^= mask_byte;
            }
            Ok(())
        });

        let scan = PrefixScan::new()
            .with_memtable(&mem)
            .with_run(&run2, &dec_blocks2)
            .with_run(&run1, &blocks1);

        let mut scratch = PrefixScratch::new();
        scratch.prepare(2, 4096, 64, 64);

        let mut rows = Vec::new();
        {
            let mut cursor = scan
                .cursor_index(IDX_TABLE, b"user:", &mut scratch)
                .unwrap();
            while let Some((k, v)) = cursor.next_entry().unwrap() {
                rows.push((k.to_vec(), v.to_vec()));
            }
        }

        assert_eq!(
            rows,
            vec![
                (b"idx:user:001".to_vec(), b"v1_mem".to_vec()),
                (b"idx:user:002".to_vec(), b"v2_run2".to_vec()),
                (b"idx:user:005".to_vec(), b"v5_run2".to_vec()),
                (b"idx:user:006".to_vec(), b"v6_mem".to_vec()),
            ]
        );

        // Exact lookups honor shadowing and tombstones.
        assert_eq!(
            scan.get_index_exact(IDX_TABLE, b"user:", b"001", &mut scratch)
                .unwrap(),
            Some(b"v1_mem".as_slice())
        );
        assert_eq!(
            scan.get_index_exact(IDX_TABLE, b"user:", b"002", &mut scratch)
                .unwrap(),
            Some(b"v2_run2".as_slice())
        );
        assert_eq!(
            scan.get_index_exact(IDX_TABLE, b"user:", b"003", &mut scratch)
                .unwrap(),
            None
        );
        assert_eq!(
            scan.get_index_exact(IDX_TABLE, b"user:", b"004", &mut scratch)
                .unwrap(),
            None
        );
        assert_eq!(
            scan.get_index_exact(IDX_TABLE, b"user:", b"005", &mut scratch)
                .unwrap(),
            Some(b"v5_run2".as_slice())
        );
    }
}
