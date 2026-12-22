//! The footer of a run file: what the file holds and where, in the last blocks of its content.
//!
//! The footer's bytes:
//!
//! | Bytes     | Field                                                              |
//! |-----------|--------------------------------------------------------------------|
//! | 0..4      | magic, the ASCII letters `ZRSF`                                    |
//! | 4..8      | the format's version                                               |
//! | 8..12     | the footer's length in bytes, its checksum included                |
//! | 12..20    | the run's id: its boundary, job and index ([`FileId`])             |
//! | 20        | the level it was written for                                       |
//! | 21        | flags: bit 0 set on the last file its job wrote; the rest zero     |
//! | 22        | the parity ([`Parity::byte`])                                      |
//! | 23        | zero                                                               |
//! | 24..28    | the block size                                                     |
//! | 28..44    | the first and last log position its entries came from              |
//! | 44..100   | its counts: entries, puts, deletions, additions, range deletions, key bytes, value bytes |
//! | 100..120  | its blocks: data, range deletions, filter parts, index, footer     |
//! | 120..136  | the filter bytes and index bytes it declares                       |
//! | 136..     | its first and last key, each with its length (16 bits)             |
//! |           | the runs it was merged from: a count (32 bits) and their ids, ascending |
//! |           | the checksum of each block of range deletions                      |
//! |           | its tables: a count (32 bits), then each table's id (16 bits), entries and range deletions (64 bits each), first and last key |
//! |           | its filter parts ([`PartEntry`]), in the order of their places     |
//! |           | its index blocks ([`DirEntry`]), in the order of their places      |
//! | len-4..   | CRC-32C of the bytes before it                                     |
//!
//! The blocks of a file's content are, in order: data blocks (large entries' included) from
//! place 0, blocks of range deletions, filter parts, index blocks and the footer's blocks, the
//! last of which is the last block of the content. The footer's bytes fill the bodies of its
//! blocks in order, the rest zero, and each footer block's count is the number of footer blocks,
//! so the last block of the content says how many to read.
//!
//! The footer's hash, which a checkpoint's seal records for the file, is the SHA-256 of its
//! index blocks and footer blocks, whole, in the order of their places. The index and the
//! footer name the checksum of every other block, so the hash stands for every byte of the
//! file; parity is a function of the rest.

use sha2::{Digest, Sha256};
use zr_base::crc32c;

use crate::block::{self, BlockKind, HEADER, TRAILER};
use crate::filter::{self, PART_BITS_MAX};
use crate::format::{
    FORMAT_VERSION, FileId, FormatError, Parity, Reader, check_block_size, put_key, table_of,
};
use crate::index::{DirEntry, PartEntry};

/// The footer's magic.
pub const MAGIC: [u8; 4] = *b"ZRSF";

/// A file's counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Point entries: puts, deletions and additions.
    pub entries: u64,
    /// Puts.
    pub puts: u64,
    /// Deletions of one key.
    pub deletes: u64,
    /// Additions to counters.
    pub adds: u64,
    /// Range deletions.
    pub ranges: u64,
    /// The bytes of the point entries' keys.
    pub key_bytes: u64,
    /// The bytes of the point entries' values.
    pub value_bytes: u64,
}

/// What a file holds of one table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableRange {
    /// The table.
    pub table: u16,
    /// Its point entries in the file.
    pub entries: u64,
    /// Its range deletions in the file.
    pub ranges: u64,
    /// Its least key in the file: of an entry, or a range's start.
    pub first_key: Vec<u8>,
    /// Its greatest key in the file: of an entry, or a range's end.
    pub last_key: Vec<u8>,
}

/// A run file's footer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Footer {
    /// The run's id.
    pub id: FileId,
    /// The level it was written for.
    pub level: u8,
    /// Whether it is the last file its job wrote.
    pub last: bool,
    /// The block size.
    pub block_size: u32,
    /// The parity.
    pub parity: Parity,
    /// The first log position its entries came from.
    pub first_position: u64,
    /// The last log position its entries came from.
    pub last_position: u64,
    /// Its counts.
    pub counts: Counts,
    /// Its blocks of data, large entries' included, from place 0.
    pub data_blocks: u32,
    /// The checksums of its blocks of range deletions, which follow the data blocks.
    pub range_crcs: Vec<u32>,
    /// Its least key: of an entry, or a range's start.
    pub first_key: Vec<u8>,
    /// Its greatest key: of an entry, or a range's end.
    pub last_key: Vec<u8>,
    /// The runs it was merged from, ascending; none for a flush.
    pub inputs: Vec<FileId>,
    /// Its tables, ascending.
    pub tables: Vec<TableRange>,
    /// Its filter parts, which follow the blocks of range deletions.
    pub parts: Vec<PartEntry>,
    /// Its index blocks, which follow the filter parts.
    pub index: Vec<DirEntry>,
}

/// The bytes of a footer before its first variable field.
pub const FIXED: usize = 136;

impl Footer {
    /// The footer's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            FIXED + 64 + self.parts.len() * 64 + self.index.len() * 40 + self.tables.len() * 64,
        );
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&self.id.get().to_le_bytes());
        out.extend_from_slice(&[self.level, u8::from(self.last), self.parity.byte(), 0]);
        out.extend_from_slice(&self.block_size.to_le_bytes());
        out.extend_from_slice(&self.first_position.to_le_bytes());
        out.extend_from_slice(&self.last_position.to_le_bytes());
        let c = &self.counts;
        for v in [
            c.entries,
            c.puts,
            c.deletes,
            c.adds,
            c.ranges,
            c.key_bytes,
            c.value_bytes,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in [
            self.data_blocks,
            self.range_crcs.len() as u32,
            self.parts.len() as u32,
            self.index.len() as u32,
            0,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.filter_bytes().to_le_bytes());
        out.extend_from_slice(&self.index_bytes().to_le_bytes());
        debug_assert_eq!(out.len(), FIXED);
        put_key(&mut out, &self.first_key);
        put_key(&mut out, &self.last_key);
        out.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for id in &self.inputs {
            out.extend_from_slice(&id.get().to_le_bytes());
        }
        for crc in &self.range_crcs {
            out.extend_from_slice(&crc.to_le_bytes());
        }
        out.extend_from_slice(&(self.tables.len() as u32).to_le_bytes());
        for t in &self.tables {
            out.extend_from_slice(&t.table.to_le_bytes());
            out.extend_from_slice(&t.entries.to_le_bytes());
            out.extend_from_slice(&t.ranges.to_le_bytes());
            put_key(&mut out, &t.first_key);
            put_key(&mut out, &t.last_key);
        }
        for p in &self.parts {
            p.encode(&mut out);
        }
        for d in &self.index {
            d.encode(&mut out);
        }
        let len = out.len() + 4;
        out[8..12].copy_from_slice(&(len as u32).to_le_bytes());
        let blocks = Footer::blocks_for(len, self.block_size as usize) as u32;
        out[116..120].copy_from_slice(&blocks.to_le_bytes());
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Reads a footer's bytes, exactly: checksum, version, and every field in its order and
    /// limits.
    pub fn decode(bytes: &[u8]) -> Result<Footer, FormatError> {
        let what = "a footer";
        let damaged = |why| FormatError::Damaged { what, why };
        let n = bytes.len();
        if n < FIXED + 4 {
            return Err(damaged("it ends early"));
        }
        let stored = u32::from_le_bytes([bytes[n - 4], bytes[n - 3], bytes[n - 2], bytes[n - 1]]);
        if crc32c(&bytes[..n - 4]) != stored {
            return Err(damaged("its checksum does not match its bytes"));
        }
        let mut r = Reader::new(&bytes[..n - 4], what);
        if r.array::<4>()? != MAGIC {
            return Err(damaged("its magic is not a footer's"));
        }
        let found = r.u32()?;
        if found != FORMAT_VERSION {
            return Err(FormatError::Version { what, found });
        }
        if r.u32()? as usize != n {
            return Err(damaged("its length is not its bytes'"));
        }
        let id = FileId::from_u64(r.u64()?).map_err(|_| damaged("its id names no boundary"))?;
        let level = r.u8()?;
        let flags = r.u8()?;
        if flags > 1 {
            return Err(damaged("its flags are not the format's"));
        }
        let parity =
            Parity::from_byte(r.u8()?).ok_or_else(|| damaged("its parity is not the format's"))?;
        if r.u8()? != 0 {
            return Err(damaged("its reserved byte is not zero"));
        }
        let block_size = r.u32()?;
        check_block_size(block_size).map_err(|_| damaged("its block size is not the format's"))?;
        let bs = u64::from(block_size);
        let first_position = r.u64()?;
        let last_position = r.u64()?;
        if first_position > last_position {
            return Err(damaged("its log positions run backwards"));
        }
        let counts = Counts {
            entries: r.u64()?,
            puts: r.u64()?,
            deletes: r.u64()?,
            adds: r.u64()?,
            ranges: r.u64()?,
            key_bytes: r.u64()?,
            value_bytes: r.u64()?,
        };
        let sum = counts
            .puts
            .checked_add(counts.deletes)
            .and_then(|s| s.checked_add(counts.adds));
        if sum != Some(counts.entries) {
            return Err(damaged("its counts of entries do not add up"));
        }
        let data_blocks = r.u32()?;
        let range_blocks = r.u32()?;
        let part_count = r.u32()?;
        let index_count = r.u32()?;
        let footer_blocks = r.u32()?;
        if r.u64()? != u64::from(part_count) * bs || r.u64()? != u64::from(index_count) * bs {
            return Err(damaged("the bytes it declares are not its blocks'"));
        }
        if footer_blocks as usize != Footer::blocks_for(n, block_size as usize) {
            return Err(damaged("its count of footer blocks is not its length's"));
        }
        let content = u64::from(data_blocks)
            + u64::from(range_blocks)
            + u64::from(part_count)
            + u64::from(index_count)
            + u64::from(footer_blocks);
        if footer_blocks > u32::from(u16::MAX) {
            return Err(damaged("its blocks are more than a frame counts"));
        }
        if content > u64::from(parity.content_max()) {
            return Err(damaged("its blocks are more than a file's places"));
        }
        if data_blocks == 0 && range_blocks == 0 {
            return Err(damaged("it holds nothing"));
        }
        const MIN_RANGE_ENTRY_BYTES: usize = 10;
        let max_ranges = u64::from(range_blocks)
            .saturating_mul((block::body_len(block_size as usize) / MIN_RANGE_ENTRY_BYTES) as u64);
        if (data_blocks == 0) != (counts.entries == 0)
            || (range_blocks == 0) != (counts.ranges == 0)
            || u64::from(range_blocks) > counts.ranges
            || counts.ranges > max_ranges
        {
            return Err(damaged("its counts are not its blocks'"));
        }
        let first_key = r.key()?.to_vec();
        let last_key = r.key()?.to_vec();
        let n_inputs = r.u32()?;
        let n_inputs = r.count(n_inputs.into(), 8)?;
        let mut inputs = Vec::with_capacity(n_inputs);
        for _ in 0..n_inputs {
            let input =
                FileId::from_u64(r.u64()?).map_err(|_| damaged("an input names no boundary"))?;
            if (input.boundary(), input.job()) >= (id.boundary(), id.job()) {
                return Err(damaged("an input is not from an earlier job"));
            }
            if inputs.last().is_some_and(|&l| l >= input) {
                return Err(damaged("its inputs are not in ascending order"));
            }
            inputs.push(input);
        }
        let range_count = r.count(range_blocks.into(), 4)?;
        let mut range_crcs = Vec::with_capacity(range_count);
        for _ in 0..range_count {
            range_crcs.push(r.u32()?);
        }
        let n_tables = r.u32()?;
        let n_tables = r.count(n_tables.into(), 22)?;
        let mut tables: Vec<TableRange> = Vec::with_capacity(n_tables);
        let (mut entries, mut ranges) = (0u64, 0u64);
        for _ in 0..n_tables {
            let t = TableRange {
                table: r.u16()?,
                entries: r.u64()?,
                ranges: r.u64()?,
                first_key: r.key()?.to_vec(),
                last_key: r.key()?.to_vec(),
            };
            if tables.last().is_some_and(|l| l.table >= t.table) {
                return Err(damaged("its tables are not in ascending order"));
            }
            if t.entries == 0 && t.ranges == 0 {
                return Err(damaged("a table it names has nothing in it"));
            }
            if table_of(&t.first_key) != Some(t.table)
                || !ends_in_table(&t.last_key, t.table)
                || t.first_key > t.last_key
            {
                return Err(damaged("a table's keys are not that table's"));
            }
            entries = entries.saturating_add(t.entries);
            ranges = ranges.saturating_add(t.ranges);
            tables.push(t);
        }
        if entries != counts.entries || ranges != counts.ranges {
            return Err(damaged("its tables' counts do not add up to its own"));
        }
        if tables.first().map(|t| &t.first_key) != Some(&first_key)
            || tables.last().map(|t| &t.last_key) != Some(&last_key)
        {
            return Err(damaged("its first and last keys are not its tables'"));
        }
        let first_part = data_blocks + range_blocks;
        let n_parts = r.count(part_count.into(), 28)?;
        let mut parts: Vec<PartEntry> = Vec::with_capacity(n_parts);
        for i in 0..n_parts {
            let p = PartEntry::decode(&mut r)?;
            check_part(
                &p,
                parts.last(),
                first_part + i as u32,
                data_blocks,
                &tables,
                bs,
            )
            .map_err(damaged)?;
            parts.push(p);
        }
        let first_index = first_part + part_count;
        let n_index = r.count(index_count.into(), 14)?;
        let mut index: Vec<DirEntry> = Vec::with_capacity(n_index);
        let mut named = 0u64;
        for i in 0..n_index {
            let d = DirEntry::decode(&mut r)?;
            if d.slot != first_index + i as u32 {
                return Err(damaged("an index block is not at its place"));
            }
            if d.entries == 0 {
                return Err(damaged("an index block names no block"));
            }
            if index.last().is_some_and(|l| l.last_key > d.last_key) || d.last_key.len() < 2 {
                return Err(damaged("its index blocks' keys are not in order"));
            }
            named += u64::from(d.entries);
            index.push(d);
        }
        if named != u64::from(data_blocks) {
            return Err(damaged("its index does not name each data block once"));
        }
        r.done()?;
        Ok(Footer {
            id,
            level,
            last: flags == 1,
            block_size,
            parity,
            first_position,
            last_position,
            counts,
            data_blocks,
            range_crcs,
            first_key,
            last_key,
            inputs,
            tables,
            parts,
            index,
        })
    }

    /// The blocks a footer of `len` bytes takes, with blocks of `block_size`.
    pub fn blocks_for(len: usize, block_size: usize) -> usize {
        len.div_ceil(block_size.saturating_sub(HEADER + TRAILER).max(1))
    }

    /// The blocks of the file's content: data, range deletions, filter parts, index and the
    /// footer's own, given the footer's length.
    pub fn content_blocks(&self, footer_len: usize) -> u64 {
        u64::from(self.first_footer_slot())
            + Footer::blocks_for(footer_len, self.block_size as usize) as u64
    }

    /// The filter bytes it declares: its filter parts' blocks, which the cache holds pinned
    /// while the file is live.
    pub fn filter_bytes(&self) -> u64 {
        self.parts.len() as u64 * u64::from(self.block_size)
    }

    /// The index bytes it declares: its index blocks.
    pub fn index_bytes(&self) -> u64 {
        self.index.len() as u64 * u64::from(self.block_size)
    }

    /// The place of the first filter part.
    pub fn first_part_slot(&self) -> u32 {
        self.data_blocks + self.range_crcs.len() as u32
    }

    /// The place of the first index block.
    pub fn first_index_slot(&self) -> u32 {
        self.first_part_slot() + self.parts.len() as u32
    }

    /// The place of the first footer block.
    pub fn first_footer_slot(&self) -> u32 {
        self.first_index_slot() + self.index.len() as u32
    }

    /// Writes the footer's bytes `bytes` into `out`, its zeroed blocks from place `first` of
    /// the run.
    pub fn write_blocks(bytes: &[u8], out: &mut [u8], block_size: usize, run: FileId, first: u32) {
        let bs = block_size;
        let body = bs - HEADER - TRAILER;
        let f = Footer::blocks_for(bytes.len(), bs);
        debug_assert!(f <= usize::from(u16::MAX));
        for (b, chunk) in bytes.chunks(body).enumerate() {
            let block = &mut out[b * bs..(b + 1) * bs];
            block[HEADER..HEADER + chunk.len()].copy_from_slice(chunk);
            block[HEADER + chunk.len()..bs - TRAILER].fill(0);
            block::seal(block, run, first + b as u32, BlockKind::Footer, f as u16);
        }
    }

    /// The footer blocks the last block of a file's content says there are, checking that
    /// block as place `slot` of run `run`.
    pub fn blocks_named(last: &[u8], run: FileId, slot: u32) -> Result<u32, FormatError> {
        let header = block::check(last, run, slot)?;
        if header.kind != BlockKind::Footer || header.count == 0 {
            return Err(FormatError::Damaged {
                what: "a file's last block",
                why: "it is not a footer's",
            });
        }
        let f = u32::from(header.count);
        if u64::from(f) > u64::from(slot) + 1 {
            return Err(FormatError::Damaged {
                what: "a file's last block",
                why: "it names more footer blocks than the file has",
            });
        }
        Ok(f)
    }

    /// Reads the footer from `blocks`, its blocks from place `first` of run `run`, checking
    /// each, and that the footer names this run.
    pub fn read_blocks(
        blocks: &[u8],
        block_size: usize,
        run: FileId,
        first: u32,
    ) -> Result<Footer, FormatError> {
        let what = "a footer";
        let damaged = |why| FormatError::Damaged { what, why };
        let bs = block_size;
        if bs <= HEADER + TRAILER || blocks.is_empty() || !blocks.len().is_multiple_of(bs) {
            return Err(damaged("its blocks are not whole"));
        }
        let f = blocks.len() / bs;
        let mut bytes = Vec::with_capacity(f * (bs - HEADER - TRAILER));
        for (b, block) in blocks.chunks(bs).enumerate() {
            let slot = first
                .checked_add(b as u32)
                .ok_or_else(|| damaged("its blocks run past a file's places"))?;
            let header = block::check(block, run, slot)?;
            if header.kind != BlockKind::Footer {
                return Err(damaged("a block of it is of another kind"));
            }
            if usize::from(header.count) != f {
                return Err(damaged("its blocks do not agree on how many they are"));
            }
            bytes.extend_from_slice(&block[HEADER..bs - TRAILER]);
        }
        let len = bytes
            .get(8..12)
            .map(|l| u32::from_le_bytes([l[0], l[1], l[2], l[3]]) as usize)
            .filter(|&len| len <= bytes.len() && Footer::blocks_for(len, bs) == f)
            .ok_or_else(|| damaged("its length is not its blocks'"))?;
        if bytes[len..].iter().any(|&b| b != 0) {
            return Err(damaged("bytes past its end are not zero"));
        }
        let footer = Footer::decode(&bytes[..len])?;
        if footer.id != run {
            return Err(damaged("its id is not its file's"));
        }
        if footer.block_size as usize != bs {
            return Err(damaged("its block size is not its file's"));
        }
        if footer.first_footer_slot() != first {
            return Err(damaged("it is not where its own counts place it"));
        }
        Ok(footer)
    }
}

/// Whether `key` may end a table's stretch of a file: one of the table's keys, or the first
/// key past the table, which ends a range deletion of its last keys.
fn ends_in_table(key: &[u8], table: u16) -> bool {
    table_of(key) == Some(table)
        || table
            .checked_add(1)
            .is_some_and(|next| key == next.to_be_bytes().as_slice())
}

/// Checks a filter part's entry against the one before it, its place, the data blocks and the
/// tables.
fn check_part(
    p: &PartEntry,
    prev: Option<&PartEntry>,
    slot: u32,
    data_blocks: u32,
    tables: &[TableRange],
    block_size: u64,
) -> Result<(), &'static str> {
    if p.slot != slot {
        return Err("a filter part is not at its place");
    }
    if !(1..=PART_BITS_MAX).contains(&p.bits) || p.keys == 0 {
        return Err("a filter part's bits or keys are outside the format's");
    }
    if p.keys as usize > filter::part_capacity(block_size as usize, p.bits) {
        return Err("a filter part holds more keys than its block");
    }
    if p.first_block > p.last_block || p.last_block >= data_blocks {
        return Err("a filter part covers blocks the file does not have");
    }
    if table_of(&p.first_key) != Some(p.table)
        || table_of(&p.last_key) != Some(p.table)
        || p.first_key > p.last_key
    {
        return Err("a filter part's keys are not its table's");
    }
    if tables.binary_search_by_key(&p.table, |t| t.table).is_err() {
        return Err("a filter part's table is not one of the file's");
    }
    match prev {
        Some(q) if q.table == p.table => {
            if q.last_block.checked_add(1) != Some(p.first_block) || q.last_key >= p.first_key {
                return Err("a table's filter parts do not follow each other");
            }
        }
        Some(q) if q.table > p.table => return Err("its filter parts are not in table order"),
        _ => {}
    }
    Ok(())
}

/// The hash a seal records for a file: SHA-256 over its index blocks and footer blocks, which
/// lie together at the end of its content.
pub fn footer_hash(index_and_footer: &[u8]) -> [u8; 32] {
    Sha256::digest(index_and_footer).into()
}
