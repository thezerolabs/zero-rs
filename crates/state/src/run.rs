//! A run: one file written once from sorted entries, and read by point lookups and cursors.
//!
//! **Building.** [`RunBuilder`] takes a run's entries in key order and its range deletions in
//! key order, and lays out its content as the format says: data blocks (a large entry's
//! included) from place 0, the blocks of range deletions, the filter parts, the index blocks
//! and the footer's blocks; then the parity blocks over all of them, and the trailer that lists
//! the footer's blocks and the parity blocks with their checksums. What it gives back is the
//! file's image, whole, its footer, and the filter parts and index blocks as the cache takes
//! them at the file's install.
//!
//! **Filter parts.** Each table's keys are cut into parts of at most [`PART_BLOCKS`] data
//! blocks, at the table's bits in a file of the last level and six more above it, a part ending
//! at a block's end when the next block could pass its capacity. A table declared with no bits
//! has no parts.
//!
//! **Reading.** [`Run::open`] reads a file's footer from its length alone and its range
//! deletions. [`Run::get`] looks a key up through its filter part, its index block and one data
//! block, each from the cache when it holds it; [`Run::cursor`] reads entries in key order. Both
//! read blocks through [`Blocks`]: a file's ([`FileBlocks`]) or an image in memory ([`Image`]);
//! each block read is checked by its frame and by the checksum its index or footer names.
//!
//! **Files.** [`RunWriter`] writes a run's file under a temporary name, reads it back from the
//! device and checks it before it names it, while it writes the next; [`repair`] rebuilds a
//! damaged file whole from its parity and renames it over the damaged one.

use std::sync::Arc;

use crate::block::{
    self, BlockKind, DataBlock, DataBlockBuilder, Entry, Op, RangeBlock, RangeBlockBuilder,
};
use crate::cache::{BlockCache, Class};
use crate::filter::{self, FilterPart};
use crate::footer::{Counts, Footer, TableRange};
use crate::format::{FileId, FormatError, KEY_MAX, Parity, Settings, table_of};
use crate::index::{BlockEntry, DirEntry, IndexBlock, IndexBlockBuilder, PartEntry};
use crate::parity::{self, Layout};

mod file;

pub use file::{Checked, FileBlocks, READ_TRIES, Reads, RunWriter, repair};

/// Reads `buf.len()` bytes at `offset` of `file` as `reads` says, falling back transparently from
/// [`Reads::Direct`] to [`Reads::ThroughCache`] when the file returns
/// [`std::io::ErrorKind::Unsupported`] (for example under fault-injection wrappers or file systems
/// without direct I/O).
pub(crate) fn read_exact(
    file: &dyn zr_io::File,
    offset: u64,
    buf: &mut [u8],
    reads: Reads,
) -> std::io::Result<()> {
    match file::read_exact(file, offset, buf, reads) {
        Err(e) if reads == Reads::Direct && e.kind() == std::io::ErrorKind::Unsupported => {
            file::read_exact(file, offset, buf, Reads::ThroughCache)
        }
        other => other,
    }
}

/// Writes `run`'s file under its temporary name, syncs it, reads it back and verifies it on the
/// calling thread (without spawning a `"run-read-back"` background thread), renames it to
/// [`FileId::file_name`], and syncs `dir`.
///
/// If `reads` is [`Reads::Direct`] and the underlying file returns
/// [`std::io::ErrorKind::Unsupported`], the read-back falls back transparently to
/// [`Reads::ThroughCache`]. Keeping the entire write and read-back on the calling thread keeps
/// deterministic I/O fault-injection step indices stable across replays.
pub fn write_run_sync(dir: &dyn zr_io::Dir, run: &BuiltRun, reads: Reads) -> Result<(), RunError> {
    use std::io;
    use zr_io::{AlignedBuf, IoBuf};

    const MOST_A_WRITE: usize = 4 << 20;
    const MOST_A_READ: usize = 4 << 20;

    let id = run.footer.id;
    let layout = &run.layout;
    let image = &run.image;
    let bs = layout.block_size();
    let piece = (layout.groups() as usize * bs).min(MOST_A_WRITE).max(bs) / bs * bs;
    let temp = id.temp_name();
    let write_err = |e: io::Error| {
        if e.kind() == io::ErrorKind::StorageFull {
            RunError::Full(e)
        } else {
            RunError::Io(e)
        }
    };

    if dir.exists(&temp).map_err(RunError::Io)? {
        dir.remove(&temp).map_err(RunError::Io)?;
    }
    let mut file = dir.create(&temp).map_err(write_err)?;
    let write_res = (|| -> io::Result<()> {
        let align = file.direct_align();
        if align <= 1 || !image.len().is_multiple_of(align) || !piece.is_multiple_of(align) {
            for (i, chunk) in image.chunks(piece).enumerate() {
                file.write_at((i * piece) as u64, chunk)?;
            }
            return file.sync();
        }
        let mem = file.direct_mem_align().max(1);
        let mut spare: Vec<IoBuf> = Vec::new();
        let mut in_flight = false;
        let wait_write = |f: &mut dyn zr_io::File| -> io::Result<IoBuf> {
            loop {
                if let Some((buf, done)) = f.poll_write_sync() {
                    return done.map(|()| buf);
                }
                f.wait_write_sync(std::time::Duration::from_millis(10));
            }
        };
        for (i, chunk) in image.chunks(piece).enumerate() {
            let mut buf = spare.pop().unwrap_or_default();
            buf.clear();
            buf.reserve(chunk.len() + mem);
            let from = buf.as_ptr().addr().next_multiple_of(mem) - buf.as_ptr().addr();
            buf.resize(from, 0);
            buf.extend_from_slice(chunk);
            if in_flight {
                spare.push(wait_write(&mut *file)?);
            }
            file.begin_write_sync_from((i * piece) as u64, buf, from, 0)?;
            in_flight = true;
        }
        if in_flight {
            spare.push(wait_write(&mut *file)?);
        }
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = dir.remove(&temp);
        return Err(write_err(e));
    }

    let check_res = (|| -> Result<Vec<u32>, RunError> {
        let rf = dir.open(&temp).map_err(RunError::Io)?;
        if rf.len().map_err(RunError::Io)? != layout.file_len() {
            return Ok((0..layout.blocks()).collect());
        }
        let len = layout.file_len() as usize;
        let mut active_reads = reads;
        let align = match active_reads {
            Reads::Direct => rf.write_unit(),
            Reads::ThroughCache => 1,
        };
        let mut buf = AlignedBuf::new(len, align);
        let read_back = &mut buf.as_mut_slice()[..len];
        let mut damaged = Vec::new();
        for (i, chunk) in read_back.chunks_mut(MOST_A_READ).enumerate() {
            let at = (i * MOST_A_READ) as u64;
            let first = file::read_exact(&*rf, at, chunk, active_reads);
            let resolved = match first {
                Err(e)
                    if active_reads == Reads::Direct && e.kind() == io::ErrorKind::Unsupported =>
                {
                    active_reads = Reads::ThroughCache;
                    file::read_exact(&*rf, at, chunk, Reads::ThroughCache)
                }
                other => other,
            };
            if resolved.is_err() {
                for (j, block) in chunk.chunks_mut(bs).enumerate() {
                    let off = at + (j * bs) as u64;
                    if read_exact(&*rf, off, block, active_reads).is_err() {
                        block.fill(0);
                        damaged.push((off / bs as u64) as u32);
                    }
                }
            }
        }
        let bytes = &buf.as_slice()[..len];
        if damaged.is_empty() && parity::check_written(bytes, layout, id).is_ok() {
            return Ok(damaged);
        }
        damaged.extend(parity::find_damage(bytes, layout, id));
        damaged.sort_unstable();
        damaged.dedup();
        Ok(damaged)
    })();
    let damaged = match check_res {
        Ok(damaged) => damaged,
        Err(e) => {
            let _ = dir.remove(&temp);
            return Err(e);
        }
    };
    if !damaged.is_empty() {
        let _ = dir.remove(&temp);
        return Err(RunError::ReadBack { file: id, damaged });
    }
    dir.rename(&temp, &id.file_name()).map_err(RunError::Io)?;
    dir.sync().map_err(RunError::Io)
}

/// The most data blocks one filter part covers.
pub const PART_BLOCKS: u32 = 64;

/// What a run is written as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSpec {
    /// Its id.
    pub id: FileId,
    /// The level it is written for.
    pub level: u8,
    /// Whether that level is the last: its filters are at the tables' bits, else six more.
    pub last_level: bool,
    /// Whether it is the last file its job writes.
    pub last: bool,
    /// The first log position its entries came from.
    pub first_position: u64,
    /// The last log position its entries came from.
    pub last_position: u64,
    /// The runs it is merged from, ascending; none for a flush.
    pub inputs: Vec<FileId>,
}

/// A table's filter part being filled.
struct OpenPart {
    table: u16,
    bits: u8,
    first_block: u32,
    last_block: u32,
    hashes: Vec<u64>,
    first_key: Vec<u8>,
    last_key: Vec<u8>,
}

/// A data block's entry in the index, held until the index is written.
struct Indexed {
    slot: u32,
    crc: u32,
    kind: BlockKind,
    last_key: Vec<u8>,
}

/// Builds a run's file from its entries and its range deletions, each in key order.
pub struct RunBuilder<'s> {
    spec: RunSpec,
    settings: &'s Settings,
    bs: usize,
    /// The content's blocks so far; while `open`, the last is the data block being filled.
    image: Vec<u8>,
    data: DataBlockBuilder,
    open: bool,
    open_last: Vec<u8>,
    index: Vec<Indexed>,
    part: Option<OpenPart>,
    parts: Vec<OpenPart>,
    ranges: Vec<(Vec<u8>, Vec<u8>)>,
    last_key: Option<Vec<u8>>,
    counts: Counts,
    /// Each table's point entries, first and last key, in table order.
    tables: Vec<(u16, u64, Vec<u8>, Vec<u8>)>,
    /// The most entries a data block can hold: the least entry is 9 bytes with its offset.
    most_a_block: usize,
}

/// A run built: its file's image, whole, its footer, and what the cache takes at its install.
#[derive(Debug)]
pub struct BuiltRun {
    /// The file's bytes: content, parity and trailer.
    pub image: Vec<u8>,
    /// Its footer.
    pub footer: Footer,
    /// Its places.
    pub layout: Layout,
    /// Its filter parts and index blocks, by place, as its writer built them.
    pub pinned: Vec<(u32, Arc<[u8]>)>,
}

impl BuiltRun {
    /// The SHA-256 hash of this file's index and footer blocks, as recorded in a checkpoint seal.
    pub fn footer_hash(&self) -> [u8; 32] {
        let bs = self.layout.block_size();
        let from = self.footer.first_index_slot() as usize * bs;
        let to = self.layout.content() as usize * bs;
        crate::footer::footer_hash(&self.image[from..to])
    }
}

fn refused(what: &'static str, why: &'static str) -> FormatError {
    FormatError::Refused { what, why }
}

impl<'s> RunBuilder<'s> {
    /// A builder of the run `spec` under the store's `settings`, reserving the default 68 MiB
    /// buffer.
    pub fn new(spec: RunSpec, settings: &'s Settings) -> RunBuilder<'s> {
        RunBuilder::with_capacity(spec, settings, 68 << 20)
    }

    /// A builder of the run `spec` under the store's `settings`, reserving `capacity` bytes for
    /// its image buffer.
    pub fn with_capacity(spec: RunSpec, settings: &'s Settings, capacity: usize) -> RunBuilder<'s> {
        let bs = settings.block_size as usize;
        RunBuilder {
            spec,
            settings,
            bs,
            image: Vec::with_capacity(capacity),
            data: DataBlockBuilder::new(bs),
            open: false,
            open_last: Vec::new(),
            index: Vec::new(),
            part: None,
            parts: Vec::new(),
            ranges: Vec::new(),
            last_key: None,
            counts: Counts::default(),
            tables: Vec::new(),
            most_a_block: block::body_len(bs) / (block::ENTRY_HEADER + 2 + 2),
        }
    }

    /// Sets whether this file is marked as the last file its job writes.
    pub fn set_last(&mut self, last: bool) {
        self.spec.last = last;
    }

    /// Whether neither point entries nor range deletions have been added yet.
    pub fn is_empty(&self) -> bool {
        self.counts.entries == 0 && self.counts.ranges == 0
    }

    /// The bytes of data blocks allocated so far (including any open block).
    pub fn data_bytes(&self) -> u64 {
        self.image.len() as u64
    }

    /// The sum of key and value bytes of point entries added so far.
    pub fn logical_bytes(&self) -> u64 {
        self.counts.key_bytes + self.counts.value_bytes
    }

    /// The range deletions added so far, in key order.
    pub fn ranges(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.ranges
    }

    /// The id this builder is writing under.
    pub fn id(&self) -> FileId {
        self.spec.id
    }

    fn slots(&self) -> u32 {
        (self.image.len() / self.bs) as u32
    }

    /// The table of `key`, which the settings must declare.
    fn table(&self, key: &[u8]) -> Result<u16, FormatError> {
        let t = table_of(key).ok_or_else(|| refused("a key", "it is shorter than a table's id"))?;
        self.settings
            .table(t)
            .map(|_| t)
            .ok_or_else(|| refused("a key", "its table is not one the settings declare"))
    }

    /// Adds a point entry; keys strictly ascending. A deletion has no value.
    pub fn add(&mut self, op: Op, key: &[u8], value: &[u8]) -> Result<(), FormatError> {
        let table = self.table(key)?;
        if key.len() > KEY_MAX {
            return Err(refused("a key", "it is longer than the format's"));
        }
        if self.last_key.as_deref().is_some_and(|last| last >= key) {
            return Err(refused("an entry", "its key does not follow the last"));
        }
        if op == Op::Delete && !value.is_empty() {
            return Err(refused("a deletion", "it has a value"));
        }
        if u32::try_from(value.len()).is_err() {
            return Err(refused("an entry", "its value is longer than the format's"));
        }
        let large = !block::fits_a_block(self.bs, key.len(), value.len());
        if large && op == Op::Delete {
            return Err(refused("a deletion", "it does not fit a block"));
        }
        // The part this key goes to ends here if it is another table's.
        if self.part.as_ref().is_some_and(|p| p.table != table) {
            self.close_part();
        }
        let first_slot;
        let last_slot;
        if large {
            self.finish_block();
            let n = block::large_blocks(self.bs, key.len(), value.len());
            let first = self.slots();
            self.image.resize(self.image.len() + n * self.bs, 0);
            let mut crcs = Vec::with_capacity(n);
            let at = first as usize * self.bs;
            block::write_large(
                &mut self.image[at..],
                self.bs,
                self.spec.id,
                first,
                Entry { op, key, value },
                &mut crcs,
            );
            for (b, crc) in crcs.into_iter().enumerate() {
                self.index.push(Indexed {
                    slot: first + b as u32,
                    crc,
                    kind: if b == 0 {
                        BlockKind::Large
                    } else {
                        BlockKind::LargeNext
                    },
                    last_key: key.to_vec(),
                });
            }
            first_slot = first;
            last_slot = first + n as u32 - 1;
        } else {
            if !self.open {
                self.open_block();
            }
            let at = self.image.len() - self.bs;
            if !self.data.add(&mut self.image[at..], op, key, value) {
                self.finish_block();
                self.open_block();
                let at = self.image.len() - self.bs;
                let added = self.data.add(&mut self.image[at..], op, key, value);
                debug_assert!(added, "an entry that fits a block fits an empty one");
            }
            self.open_last.clear();
            self.open_last.extend_from_slice(key);
            first_slot = self.slots() - 1;
            last_slot = first_slot;
        }
        self.note_key(table, key, first_slot, last_slot);
        self.counts.entries += 1;
        match op {
            Op::Put => self.counts.puts += 1,
            Op::Delete => self.counts.deletes += 1,
            Op::Add => self.counts.adds += 1,
        }
        self.counts.key_bytes += key.len() as u64;
        self.counts.value_bytes += value.len() as u64;
        match self.tables.last_mut() {
            Some(t) if t.0 == table => {
                t.1 += 1;
                t.3.clear();
                t.3.extend_from_slice(key);
            }
            _ => self.tables.push((table, 1, key.to_vec(), key.to_vec())),
        }
        self.last_key = Some(key.to_vec());
        if large {
            self.after_block();
        }
        Ok(())
    }

    /// Adds the range deletion `[start, end)`, after every range added before and not touching
    /// the last; `end` is in `start`'s table or is the next table's two bytes alone.
    pub fn add_range(&mut self, start: &[u8], end: &[u8]) -> Result<(), FormatError> {
        let table = self.table(start)?;
        if start.len() > KEY_MAX || end.len() > KEY_MAX {
            return Err(refused("a range", "a key is longer than the format's"));
        }
        if start >= end {
            return Err(refused("a range", "it does not end after it starts"));
        }
        let next = table.checked_add(1).map(u16::to_be_bytes);
        if table_of(end) != Some(table) && next.is_none_or(|n| end != n.as_slice()) {
            return Err(refused("a range", "it ends past its table"));
        }
        if self
            .ranges
            .last()
            .is_some_and(|(_, e)| e.as_slice() >= start)
        {
            return Err(refused("a range", "it does not start after the last ends"));
        }
        self.ranges.push((start.to_vec(), end.to_vec()));
        self.counts.ranges += 1;
        Ok(())
    }

    fn open_block(&mut self) {
        self.image.resize(self.image.len() + self.bs, 0);
        self.open = true;
    }

    /// Finishes the open data block, if one is open.
    fn finish_block(&mut self) {
        if !self.open {
            return;
        }
        let slot = self.slots() - 1;
        let at = self.image.len() - self.bs;
        let crc = self.data.finish(&mut self.image[at..], self.spec.id, slot);
        self.index.push(Indexed {
            slot,
            crc,
            kind: BlockKind::Data,
            last_key: std::mem::take(&mut self.open_last),
        });
        self.open = false;
        self.after_block();
    }

    /// At a block's end: the open part ends if one more block could pass its capacity or its
    /// blocks.
    fn after_block(&mut self) {
        let Some(p) = &self.part else { return };
        let capacity = filter::part_capacity(self.bs, p.bits);
        let blocks = p.last_block - p.first_block + 1;
        if blocks >= PART_BLOCKS || p.hashes.len() + self.most_a_block > capacity {
            self.close_part();
        }
    }

    fn close_part(&mut self) {
        if let Some(p) = self.part.take() {
            self.parts.push(p);
        }
    }

    /// Counts `key` of `table` in its filter part, the key's blocks being `first..=last`.
    fn note_key(&mut self, table: u16, key: &[u8], first: u32, last: u32) {
        let bits = self
            .settings
            .table(table)
            .map_or(0, |t| filter::bits_for_level(t.bits, self.spec.last_level));
        if bits == 0 {
            return;
        }
        let capacity = filter::part_capacity(self.bs, bits);
        if self
            .part
            .as_ref()
            .is_some_and(|p| p.hashes.len() >= capacity)
        {
            // Only a large entry's key can find its part full: blocks of the most small
            // entries are counted before they are begun.
            self.close_part();
        }
        let hash = filter::key_hash(key);
        match &mut self.part {
            Some(p) => {
                if first > p.last_block && p.last_block + 1 != first {
                    // A part's blocks are consecutive; nothing writes a gap, but a part never
                    // spans one.
                    self.close_part();
                    return self.note_key(table, key, first, last);
                }
                p.hashes.push(hash);
                p.last_block = last;
                p.last_key.clear();
                p.last_key.extend_from_slice(key);
            }
            None => {
                self.part = Some(OpenPart {
                    table,
                    bits,
                    first_block: first,
                    last_block: last,
                    hashes: vec![hash],
                    first_key: key.to_vec(),
                    last_key: key.to_vec(),
                })
            }
        }
    }

    /// Writes the ranges, the filter parts, the index and the footer, then the parity.
    pub fn finish(mut self) -> Result<BuiltRun, FormatError> {
        self.finish_block();
        self.close_part();
        if self.index.is_empty() && self.ranges.is_empty() {
            return Err(refused("a run", "it has no entry and no range"));
        }
        let bs = self.bs;
        let id = self.spec.id;
        let data_blocks = self.slots();

        // Range deletions.
        let mut range_crcs = Vec::new();
        let mut rb = RangeBlockBuilder::new(bs);
        let mut i = 0;
        while i < self.ranges.len() {
            let slot = self.slots();
            self.image.resize(self.image.len() + bs, 0);
            let at = self.image.len() - bs;
            while i < self.ranges.len() {
                let (s, e) = &self.ranges[i];
                if !rb.add(&mut self.image[at..], s, e) {
                    if rb.is_empty() {
                        return Err(refused("a range", "it does not fit a block"));
                    }
                    break;
                }
                i += 1;
            }
            range_crcs.push(rb.finish(&mut self.image[at..], id, slot));
        }

        // Filter parts.
        let mut parts = Vec::with_capacity(self.parts.len());
        let mut pinned = Vec::new();
        for p in std::mem::take(&mut self.parts) {
            let slot = self.slots();
            self.image.resize(self.image.len() + bs, 0);
            let at = self.image.len() - bs;
            let crc =
                filter::write_part(&mut self.image[at..], id, slot, p.table, p.bits, &p.hashes)?;
            pinned.push((slot, Arc::<[u8]>::from(&self.image[at..])));
            parts.push(PartEntry {
                table: p.table,
                bits: p.bits,
                keys: p.hashes.len() as u32,
                first_block: p.first_block,
                last_block: p.last_block,
                slot,
                crc,
                first_key: p.first_key,
                last_key: p.last_key,
            });
        }

        // Index blocks.
        let mut dir = Vec::new();
        let mut ib = IndexBlockBuilder::new(bs);
        let mut i = 0;
        while i < self.index.len() {
            let slot = self.slots();
            self.image.resize(self.image.len() + bs, 0);
            let at = self.image.len() - bs;
            let mut entries = 0;
            while i < self.index.len() {
                let e = &self.index[i];
                let entry = BlockEntry {
                    slot: e.slot,
                    crc: e.crc,
                    kind: e.kind,
                    last_key: &e.last_key,
                };
                if !ib.add(&mut self.image[at..], entry) {
                    break;
                }
                entries += 1;
                i += 1;
            }
            let last_key = self.index[i - 1].last_key.clone();
            let crc = ib.finish(&mut self.image[at..], id, slot);
            pinned.push((slot, Arc::<[u8]>::from(&self.image[at..])));
            dir.push(DirEntry {
                slot,
                crc,
                entries,
                last_key,
            });
        }

        // The tables' ranges: entries and range deletions together.
        let mut tables: Vec<TableRange> = self
            .tables
            .iter()
            .map(|(t, n, first, last)| TableRange {
                table: *t,
                entries: *n,
                ranges: 0,
                first_key: first.clone(),
                last_key: last.clone(),
            })
            .collect();
        for (s, e) in &self.ranges {
            let t = table_of(s).expect("checked when added");
            let at = match tables.binary_search_by_key(&t, |r| r.table) {
                Ok(at) => at,
                Err(at) => {
                    tables.insert(
                        at,
                        TableRange {
                            table: t,
                            entries: 0,
                            ranges: 0,
                            first_key: s.clone(),
                            last_key: e.clone(),
                        },
                    );
                    at
                }
            };
            let r = &mut tables[at];
            r.ranges += 1;
            if *s < r.first_key {
                r.first_key = s.clone();
            }
            if *e > r.last_key {
                r.last_key = e.clone();
            }
        }

        let footer = Footer {
            id,
            level: self.spec.level,
            last: self.spec.last,
            block_size: self.settings.block_size,
            parity: self.settings.parity,
            first_position: self.spec.first_position,
            last_position: self.spec.last_position,
            counts: self.counts,
            data_blocks,
            range_crcs,
            first_key: tables
                .first()
                .map(|t| t.first_key.clone())
                .unwrap_or_default(),
            last_key: tables
                .last()
                .map(|t| t.last_key.clone())
                .unwrap_or_default(),
            inputs: self.spec.inputs.clone(),
            tables,
            parts,
            index: dir,
        };
        let bytes = footer.encode();
        let first = self.slots();
        let f = Footer::blocks_for(bytes.len(), bs);
        if f > usize::from(u16::MAX) {
            return Err(refused(
                "a run",
                "its footer has more blocks than a frame counts",
            ));
        }
        self.image.resize(self.image.len() + f * bs, 0);
        let at = first as usize * bs;
        Footer::write_blocks(&bytes, &mut self.image[at..], bs, id, first);

        let layout = Layout::for_content(self.slots(), bs, self.settings.parity)?;
        self.image.resize(layout.file_len() as usize, 0);
        parity::finish_file(&mut self.image, &layout, id)?;
        // What the writer built, the reader reads: a footer that breaks a rule is refused
        // before any byte is written.
        Footer::decode(&bytes)?;
        Ok(BuiltRun {
            image: self.image,
            footer,
            layout,
            pinned,
        })
    }

    /// Builds the run and seals every block under `scope` using `sealer`, keeping all keys
    /// and values opaque on disk while preserving sorted binary search and scans in RAM.
    pub fn finish_sealed(
        self,
        scope: crate::sealed_block::BlockScope,
        sealer: &(impl crate::sealed_block::BlockSealer + ?Sized),
    ) -> Result<crate::sealed_block::SealedRunImage, crate::sealed_block::SealedRunError> {
        let built = self.finish()?;
        crate::sealed_block::SealedRunImage::seal_built_run(&built, scope, sealer)
    }
}

/// Where a run's blocks are read from: a file, or an image in memory.
pub trait Blocks {
    /// Reads the blocks from place `slot` into `out`, a whole number of blocks.
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError>;
}

/// A file's image in memory, read by blocks of `block_size`.
#[derive(Clone, Copy, Debug)]
pub struct Image<'a> {
    /// The file's bytes.
    pub bytes: &'a [u8],
    /// Its block size.
    pub block_size: usize,
}

impl Blocks for Image<'_> {
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError> {
        let at = slot as usize * self.block_size;
        let src = self
            .bytes
            .get(at..at + out.len())
            .ok_or_else(|| RunError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)))?;
        out.copy_from_slice(src);
        Ok(())
    }
}

/// Why reading or writing a run failed.
#[derive(Debug)]
pub enum RunError {
    /// A block, or the footer, breaks the format.
    Format(FormatError),
    /// The device or the file system failed.
    Io(std::io::Error),
    /// A file read back from the device is not what was written: its blocks `damaged` are
    /// not, or could not be read. It was not named, and was removed.
    ReadBack {
        /// The run.
        file: FileId,
        /// The blocks found damaged or not read, ascending; every block of a file whose length
        /// is not its layout's.
        damaged: Vec<u32>,
    },
    /// The device had no room for a write: a refusal, not damage. The temporary file was
    /// removed, and nothing else changed.
    Full(std::io::Error),
}

impl From<FormatError> for RunError {
    fn from(e: FormatError) -> RunError {
        RunError::Format(e)
    }
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Format(e) => write!(f, "{e}"),
            RunError::Io(e) => write!(f, "{e}"),
            RunError::ReadBack { file, damaged } => write!(
                f,
                "run {:016x} read back from the device has {} damaged blocks, the first {}",
                file.get(),
                damaged.len(),
                damaged.first().map_or(-1, |&s| i64::from(s))
            ),
            RunError::Full(e) => write!(f, "no room for a run's file: {e}"),
        }
    }
}

impl std::error::Error for RunError {}

/// What a point lookup in one run found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// An entry under the key.
    Entry {
        /// What it does.
        op: Op,
        /// Its value.
        value: Vec<u8>,
    },
    /// No entry, and a range deletion of this run covers the key: older runs are not asked.
    Deleted,
    /// Nothing in this run.
    Absent,
}

/// A run opened for reading: its footer and its range deletions.
#[derive(Debug)]
pub struct Run {
    footer: Footer,
    layout: Layout,
    ranges: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Run {
    /// Opens run `id`, a file of `len` bytes with blocks of `block_size` and `parity`: reads
    /// its last content block, then its footer, then its range deletions.
    pub fn open(
        blocks: &(impl Blocks + ?Sized),
        id: FileId,
        len: u64,
        block_size: usize,
        parity: Parity,
    ) -> Result<Run, RunError> {
        let layout = Layout::for_file(len, block_size, parity)?;
        let bs = block_size;
        let last = layout.content() - 1;
        let mut buf = vec![0u8; bs];
        blocks.read(last, &mut buf)?;
        let f = Footer::blocks_named(&buf, id, last)?;
        let first =
            last.checked_add(1)
                .and_then(|n| n.checked_sub(f))
                .ok_or(FormatError::Damaged {
                    what: "a file's last block",
                    why: "it names more footer blocks than the file has",
                })?;
        let mut fb = vec![0u8; f as usize * bs];
        blocks.read(first, &mut fb)?;
        let footer = Footer::read_blocks(&fb, bs, id, first)?;
        if footer.parity != parity {
            return Err(FormatError::Damaged {
                what: "a footer",
                why: "its parity is not its file's",
            }
            .into());
        }
        let cap = usize::try_from(footer.counts.ranges)
            .unwrap_or(usize::MAX)
            .min(1_024);
        let mut ranges = Vec::with_capacity(cap);
        for (r, &crc) in footer.range_crcs.iter().enumerate() {
            let slot = footer.data_blocks + r as u32;
            blocks.read(slot, &mut buf)?;
            check_crc(&buf, crc, "a block of ranges")?;
            let rb = RangeBlock::parse(&buf, id, slot)?;
            ranges.extend(rb.iter().map(|(s, e)| (s.to_vec(), e.to_vec())));
        }
        if ranges.len() as u64 != footer.counts.ranges {
            return Err(FormatError::Damaged {
                what: "a run's ranges",
                why: "its range blocks do not hold the count its footer names",
            }
            .into());
        }
        Ok(Run {
            footer,
            layout,
            ranges,
        })
    }

    /// Its footer.
    pub fn footer(&self) -> &Footer {
        &self.footer
    }

    /// Constructs a [`Run`] handle directly from already-verified parts without
    /// re-reading the file from disk.
    pub(crate) fn from_parts(
        footer: Footer,
        layout: Layout,
        ranges: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Run {
        Run {
            footer,
            layout,
            ranges,
        }
    }

    /// Its places.
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Its range deletions, in key order.
    pub fn ranges(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.ranges
    }

    /// Reads the index and footer blocks from `blocks` and computes their SHA-256 hash.
    pub fn footer_hash(&self, blocks: &(impl Blocks + ?Sized)) -> Result<[u8; 32], RunError> {
        let first = self.footer.first_index_slot();
        let count = self.layout.content() - first;
        let mut buf = vec![0u8; count as usize * self.bs()];
        blocks.read(first, &mut buf)?;
        Ok(crate::footer::footer_hash(&buf))
    }

    fn id(&self) -> FileId {
        self.footer.id
    }

    fn bs(&self) -> usize {
        self.footer.block_size as usize
    }

    /// The block at `slot` as `class`, from `cache` when it holds it, else read, checked
    /// against `crc`, and entered.
    ///
    /// A held block is taken only when the checksum its trailer carries is `crc`, the one this
    /// file names for it: a compare of two stored values, with nothing computed. One that
    /// carries another is not this file's block; it leaves the cache and the block is read.
    fn block(
        &self,
        blocks: &(impl Blocks + ?Sized),
        cache: Option<&BlockCache>,
        class: Class,
        slot: u32,
        crc: u32,
        what: &'static str,
    ) -> Result<Arc<[u8]>, RunError> {
        if let Some(c) = cache
            && let Some(b) = c.get(class, self.id(), slot)
        {
            if block::trailer_crc(&b) == crc {
                return Ok(b);
            }
            c.remove(self.id(), slot..slot + 1);
        }
        let mut buf = vec![0u8; self.bs()];
        blocks.read(slot, &mut buf)?;
        check_crc(&buf, crc, what)?;
        block::check(&buf, self.id(), slot)?;
        let b: Arc<[u8]> = Arc::from(buf);
        if let Some(c) = cache {
            c.insert(class, self.id(), slot, b.clone());
        }
        Ok(b)
    }

    /// Whether a range deletion of this run covers `key`.
    pub fn deletes(&self, key: &[u8]) -> bool {
        let i = self.ranges.partition_point(|(s, _)| s.as_slice() <= key);
        i > 0 && key < self.ranges[i - 1].1.as_slice()
    }

    /// Looks `key` up: its filter part, then its index block and one data block (a large
    /// entry's blocks all), each from `cache` when it holds it.
    pub fn get(
        &self,
        blocks: &(impl Blocks + ?Sized),
        cache: Option<&BlockCache>,
        key: &[u8],
    ) -> Result<Found, RunError> {
        let none = || {
            if self.deletes(key) {
                Found::Deleted
            } else {
                Found::Absent
            }
        };
        let Some(table) = table_of(key) else {
            return Ok(Found::Absent);
        };
        let Ok(t) = self.footer.tables.binary_search_by_key(&table, |t| t.table) else {
            return Ok(Found::Absent);
        };
        let range = &self.footer.tables[t];
        if key < range.first_key.as_slice() || key > range.last_key.as_slice() {
            return Ok(Found::Absent);
        }
        if range.entries == 0 {
            return Ok(none());
        }
        // The table's filter part whose keys span `key`; between two parts, none holds it.
        let parts = &self.footer.parts;
        let from = parts.partition_point(|p| p.table < table);
        let to = parts.partition_point(|p| p.table <= table);
        if from < to {
            let i = from + parts[from..to].partition_point(|p| p.last_key.as_slice() < key);
            if i == to || key < parts[i].first_key.as_slice() {
                return Ok(none());
            }
            let p = &parts[i];
            let b = self.block(blocks, cache, Class::Part, p.slot, p.crc, "a filter part")?;
            if !FilterPart::body(&b)?.may_contain(filter::key_hash(key)) {
                return Ok(none());
            }
        }
        // The index block, then the data block.
        let dir = &self.footer.index;
        let d = dir.partition_point(|e| e.last_key.as_slice() < key);
        let Some(e) = dir.get(d) else {
            return Ok(none());
        };
        let ib = self.block(blocks, cache, Class::Part, e.slot, e.crc, "an index block")?;
        let index = IndexBlock::parse(&ib, self.id(), e.slot)?;
        let Some(entry) = index.find(key) else {
            return Ok(none());
        };
        match entry.kind {
            BlockKind::Data => {
                let db = self.block(
                    blocks,
                    cache,
                    Class::Data,
                    entry.slot,
                    entry.crc,
                    "a data block",
                )?;
                let data = DataBlock::parse(&db, self.id(), entry.slot)?;
                Ok(match data.get(key) {
                    Some(e) => Found::Entry {
                        op: e.op,
                        value: e.value.to_vec(),
                    },
                    None => none(),
                })
            }
            _ if entry.last_key != key => Ok(none()),
            _ => {
                let large = self.read_large(blocks, entry.slot)?;
                Ok(Found::Entry {
                    op: large.op,
                    value: large.value,
                })
            }
        }
    }

    /// Reads the large entry whose first block is at `slot`, past the cache.
    fn read_large(
        &self,
        blocks: &(impl Blocks + ?Sized),
        slot: u32,
    ) -> Result<block::LargeEntry, RunError> {
        let bs = self.bs();
        let mut first = vec![0u8; bs];
        blocks.read(slot, &mut first)?;
        block::check(&first, self.id(), slot)?;
        let key = block::large_key(&first)?;
        let vlen = block::get32(&first, block::HEADER + 3) as usize;
        let n = block::large_blocks(bs, key.len(), vlen);
        if slot as usize + n > self.footer.data_blocks as usize {
            return Err(FormatError::Damaged {
                what: "a large entry",
                why: "its blocks run past the file's data",
            }
            .into());
        }
        let mut all = vec![0u8; n * bs];
        all[..bs].copy_from_slice(&first);
        if n > 1 {
            blocks.read(slot + 1, &mut all[bs..])?;
        }
        Ok(block::read_large(&all, bs, self.id(), slot)?)
    }

    /// A cursor over the run's entries in key order, from the first key at or after `from`.
    /// It reads data blocks past the cache, one after another.
    pub fn cursor<'r, B: Blocks + ?Sized>(
        &'r self,
        blocks: &'r B,
        from: &[u8],
    ) -> Result<Cursor<'r, B>, RunError> {
        let dir = &self.footer.index;
        let mut cursor = Cursor {
            run: self,
            blocks,
            slot: self.footer.data_blocks,
            next_slot: self.footer.data_blocks,
            block: vec![0u8; self.bs()],
            entries: Vec::new(),
            at: 0,
        };
        let d = dir.partition_point(|e| e.last_key.as_slice() < from);
        if let Some(e) = dir.get(d) {
            let mut ib = vec![0u8; self.bs()];
            blocks.read(e.slot, &mut ib)?;
            check_crc(&ib, e.crc, "an index block")?;
            let index = IndexBlock::parse(&ib, self.id(), e.slot)?;
            let i = (0..index.len()).find(|&i| index.entry(i).last_key >= from);
            if let Some(i) = i {
                let mut slot = index.entry(i).slot;
                // A large entry's further block starts the cursor at its first.
                let mut j = i;
                while index.entry(j).kind == BlockKind::LargeNext && j > 0 {
                    j -= 1;
                    slot = index.entry(j).slot;
                }
                cursor.slot = slot;
                cursor.load()?;
                cursor.at = cursor.entries.partition_point(|e| e.key.as_slice() < from);
            }
        }
        Ok(cursor)
    }

    /// A key from which a [`Run::cursor`] reads the entries of about `back` blocks before
    /// `before`: the last key of the block `back` blocks ahead of the one holding the first key
    /// at or after `before`, or ahead of the data's end for `None`. `None` if no block is that
    /// far ahead: a cursor from the run's first key then reads them. It reads the index block
    /// that names the block holding `before`, and the ones ahead of it as far as `back` blocks
    /// go.
    pub(crate) fn key_before<B: Blocks + ?Sized>(
        &self,
        blocks: &B,
        before: Option<&[u8]>,
        back: usize,
    ) -> Result<Option<Vec<u8>>, RunError> {
        let dir = &self.footer.index;
        if dir.is_empty() {
            return Ok(None);
        }
        let (mut d, mut from) = match before {
            Some(k) => {
                let d = dir.partition_point(|e| e.last_key.as_slice() < k);
                if d == dir.len() {
                    (d - 1, None)
                } else {
                    (d, Some(k))
                }
            }
            None => (dir.len() - 1, None),
        };
        // Entries to step back from the block holding `before`, to the one whose last key it is.
        let mut need = back + 1;
        let mut ib = vec![0u8; self.bs()];
        loop {
            let e = &dir[d];
            blocks.read(e.slot, &mut ib)?;
            check_crc(&ib, e.crc, "an index block")?;
            let index = IndexBlock::parse(&ib, self.id(), e.slot)?;
            let at = match from.take() {
                Some(k) => {
                    let (mut lo, mut hi) = (0, index.len());
                    while lo < hi {
                        let mid = lo + (hi - lo) / 2;
                        if index.entry(mid).last_key < k {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    lo
                }
                None => index.len(),
            };
            if at >= need {
                return Ok(Some(index.entry(at - need).last_key.to_vec()));
            }
            need -= at;
            if d == 0 {
                return Ok(None);
            }
            d -= 1;
        }
    }
}

/// Reads a run's entries in key order. See [`Run::cursor`].
pub struct Cursor<'r, B: Blocks + ?Sized> {
    run: &'r Run,
    blocks: &'r B,
    /// The place of the block whose entries are held, or the data's end.
    slot: u32,
    /// The place of the block after it.
    next_slot: u32,
    block: Vec<u8>,
    /// The entries of the data block at `slot`, read; none for a large entry's first block.
    entries: Vec<OwnedEntry>,
    at: usize,
}

/// An entry a cursor read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedEntry {
    /// What it does.
    pub op: Op,
    /// Its key.
    pub key: Vec<u8>,
    /// Its value.
    pub value: Vec<u8>,
}

impl<B: Blocks + ?Sized> Cursor<'_, B> {
    /// Reads the block at `slot`, if within the data: a data block's entries, or a large
    /// entry whole.
    fn load(&mut self) -> Result<(), RunError> {
        self.entries.clear();
        self.at = 0;
        let run = self.run;
        if self.slot >= run.footer.data_blocks {
            return Ok(());
        }
        self.blocks.read(self.slot, &mut self.block)?;
        let header = block::check(&self.block, run.id(), self.slot)?;
        match header.kind {
            BlockKind::Data => {
                let data = DataBlock::parse(&self.block, run.id(), self.slot)?;
                self.entries.extend(data.iter().map(|e| OwnedEntry {
                    op: e.op,
                    key: e.key.to_vec(),
                    value: e.value.to_vec(),
                }));
                self.next_slot = self.slot + 1;
            }
            BlockKind::Large => {
                let large = run.read_large(self.blocks, self.slot)?;
                let n = block::large_blocks(run.bs(), large.key.len(), large.value.len());
                self.next_slot = self.slot + n as u32;
                self.entries.push(OwnedEntry {
                    op: large.op,
                    key: large.key,
                    value: large.value,
                });
            }
            _ => {
                return Err(FormatError::Damaged {
                    what: "a run's data",
                    why: "a block in it is of another kind",
                }
                .into());
            }
        }
        Ok(())
    }

    fn step(&mut self) -> Result<Option<OwnedEntry>, RunError> {
        loop {
            if self.slot >= self.run.footer.data_blocks {
                return Ok(None);
            }
            if self.at < self.entries.len() {
                let e = std::mem::replace(
                    &mut self.entries[self.at],
                    OwnedEntry {
                        op: Op::Put,
                        key: Vec::new(),
                        value: Vec::new(),
                    },
                );
                self.at += 1;
                return Ok(Some(e));
            }
            self.slot = self.next_slot;
            self.load()?;
        }
    }
}

impl<B: Blocks + ?Sized> Iterator for Cursor<'_, B> {
    type Item = Result<OwnedEntry, RunError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.step() {
            Ok(Some(e)) => Some(Ok(e)),
            Ok(None) => None,
            Err(e) => {
                self.slot = self.run.footer.data_blocks;
                Some(Err(e))
            }
        }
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
