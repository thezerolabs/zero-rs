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
        todo!()
    }

    /// Reads a footer's bytes, exactly: checksum, version, and every field in its order and
    /// limits.
    pub fn decode(bytes: &[u8]) -> Result<Footer, FormatError> {
        todo!()
    }

    /// The blocks a footer of `len` bytes takes, with blocks of `block_size`.
    pub fn blocks_for(len: usize, block_size: usize) -> usize {
        todo!()
    }

    /// The blocks of the file's content: data, range deletions, filter parts, index and the
    /// footer's own, given the footer's length.
    pub fn content_blocks(&self, footer_len: usize) -> u64 {
        todo!()
    }

    /// The filter bytes it declares: its filter parts' blocks, which the cache holds pinned
    /// while the file is live.
    pub fn filter_bytes(&self) -> u64 {
        todo!()
    }

    /// The index bytes it declares: its index blocks.
    pub fn index_bytes(&self) -> u64 {
        todo!()
    }

    /// The place of the first filter part.
    pub fn first_part_slot(&self) -> u32 {
        todo!()
    }

    /// The place of the first index block.
    pub fn first_index_slot(&self) -> u32 {
        todo!()
    }

    /// The place of the first footer block.
    pub fn first_footer_slot(&self) -> u32 {
        todo!()
    }

    /// Writes the footer's bytes `bytes` into `out`, its zeroed blocks from place `first` of
    /// the run.
    pub fn write_blocks(bytes: &[u8], out: &mut [u8], block_size: usize, run: FileId, first: u32) {
        todo!()
    }

    /// The footer blocks the last block of a file's content says there are, checking that
    /// block as place `slot` of run `run`.
    pub fn blocks_named(last: &[u8], run: FileId, slot: u32) -> Result<u32, FormatError> {
        todo!()
    }

    /// Reads the footer from `blocks`, its blocks from place `first` of run `run`, checking
    /// each, and that the footer names this run.
    pub fn read_blocks(
        blocks: &[u8],
        block_size: usize,
        run: FileId,
        first: u32,
    ) -> Result<Footer, FormatError> {
        todo!()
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
