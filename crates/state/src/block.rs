//! The blocks of a run file, and its data blocks and blocks of range deletions.
//!
//! A run file is a row of blocks of the store's block size. Every block but a parity block
//! has the same frame:
//!
//! | Bytes          | Field                                                     |
//! |----------------|-----------------------------------------------------------|
//! | 0..8           | the id of the run it belongs to                            |
//! | 8..12          | its own number, its place in the file                      |
//! | 12             | its kind ([`BlockKind`])                                   |
//! | 13             | the format's version                                       |
//! | 14..16         | a count whose meaning is the kind's                        |
//! | 16..size-4     | its body                                                   |
//! | size-4..size   | CRC-32C of bytes 0..size-4                                 |
//!
//! So a block that passes its checksum in the wrong place is found by its id and number, and a
//! block is checked alone, without the index, as the scrub and a repair need. The index or the
//! footer names the same checksum for every block, so the hash of index and footer stands for
//! every byte of the file.
//!
//! **A data block** holds entries in key order. Its count is the number of entries. Each entry
//! is an operation byte ([`Op`]), the key's length (16 bits), the value's length (16 bits), the
//! key and the value, packed from the start of the body. The body ends with the entries'
//! offsets, 16 bits each, the first entry's last: the offset of entry `i` is at
//! `size - 6 - 2i`. The bytes between the last entry and the offsets are zero.
//!
//! **An entry too large for a block** has blocks of its own: a block of kind
//! [`BlockKind::Large`] whose body begins with the operation, the key's length (16 bits), the
//! value's length (32 bits) and the key, then the value, which goes on in the bodies of the
//! blocks of kind [`BlockKind::LargeNext`] after it. The unused end of the last is zero. Their
//! counts are 0. Only an entry that does not fit an empty data block is written so.
//!
//! **A block of range deletions** holds ranges `[start, end)` in key order that do not overlap.
//! Its count is the number of ranges. Each is the start's length (16 bits), the end's (16 bits),
//! the start and the end, packed from the start of the body, with offsets at the end as in a
//! data block.

use zr_base::crc32c;

use crate::format::{FORMAT_VERSION, FileId, FormatError, KEY_MAX, check_block_size};

/// The bytes of a block's frame before its body.
pub const HEADER: usize = 16;

/// The bytes of a block's frame after its body: its checksum.
pub const TRAILER: usize = 4;

/// The bytes of an entry of a data block before its key: the operation and two lengths.
pub const ENTRY_HEADER: usize = 5;

/// The bytes of a large entry's first block before its key.
pub const LARGE_HEADER: usize = 7;

/// What a block holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BlockKind {
    /// Entries in key order.
    Data = 1,
    /// The first block of an entry too large for a data block.
    Large = 2,
    /// A further block of such an entry.
    LargeNext = 3,
    /// Range deletions.
    Ranges = 4,
    /// A part of a table's filter.
    Filter = 5,
    /// A block of the index.
    Index = 6,
    /// A block of the footer.
    Footer = 7,
    /// A block of the trailer, after the parity: the footer's and the index's places and the
    /// checksums of the footer's blocks and of every parity block.
    Trailer = 8,
}

impl BlockKind {
    /// The kind a byte names.
    pub fn from_byte(byte: u8) -> Option<BlockKind> {
        todo!()
    }
}

/// A block's frame, read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The run it belongs to.
    pub run: u64,
    /// Its place in the run.
    pub slot: u32,
    /// What it holds.
    pub kind: BlockKind,
    /// The count its kind gives meaning to.
    pub count: u16,
}

/// The bytes of a block's body.
pub fn body_len(block_size: usize) -> usize {
    todo!()
}

/// Writes the frame of `block`: its header, and its checksum over everything before the
/// checksum, body included. Returns the checksum, which the index or footer names.
pub fn seal(block: &mut [u8], run: FileId, slot: u32, kind: BlockKind, count: u16) -> u32 {
    todo!()
}

/// The checksum a block's trailer holds. `block` is a whole block.
pub fn trailer_crc(block: &[u8]) -> u32 {
    todo!()
}

/// Checks `block`, read from place `slot` of run `run`: its checksum, its version, its kind,
/// and that its header names this run and this place.
pub fn check(block: &[u8], run: FileId, slot: u32) -> Result<Header, FormatError> {
    todo!()
}

/// Checks `block` as one of `kind`.
fn check_kind(
    block: &[u8],
    run: FileId,
    slot: u32,
    kind: BlockKind,
    what: &'static str,
) -> Result<Header, FormatError> {
    let header = check(block, run, slot)?;
    if header.kind != kind {
        return Err(FormatError::Damaged {
            what,
            why: "its block is of another kind",
        });
    }
    Ok(header)
}

pub(crate) fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

pub(crate) fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub(crate) fn get64(b: &[u8], at: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(x)
}

pub(crate) fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// The place of the offset of entry `i` in a block of `size` bytes whose entries are packed
/// from the start of its body with their offsets at the end.
pub(crate) fn offset_at(size: usize, i: usize) -> usize {
    size - TRAILER - 2 * (i + 1)
}

/// A packer of entries from the start of a block's body, with their offsets at its end.
#[derive(Debug)]
pub(crate) struct Packer {
    pub(crate) size: usize,
    pub(crate) count: usize,
    pub(crate) front: usize,
}

impl Packer {
    pub(crate) fn new(size: usize) -> Packer {
        Packer {
            size,
            count: 0,
            front: HEADER,
        }
    }

    /// Room for one more entry of `len` bytes, and its place.
    pub(crate) fn room(&self, len: usize) -> Option<usize> {
        let end = self.front + len;
        let offsets = 2 * (self.count + 1);
        (self.count < usize::from(u16::MAX) && end + offsets <= self.size - TRAILER)
            .then_some(self.front)
    }

    /// Records an entry of `len` bytes written at the front.
    pub(crate) fn push(&mut self, block: &mut [u8], len: usize) {
        put16(block, offset_at(self.size, self.count), self.front as u16);
        self.front += len;
        self.count += 1;
    }

    /// Seals the block and starts the next.
    pub(crate) fn finish(
        &mut self,
        block: &mut [u8],
        run: FileId,
        slot: u32,
        kind: BlockKind,
    ) -> u32 {
        let crc = seal(block, run, slot, kind, self.count as u16);
        self.count = 0;
        self.front = HEADER;
        crc
    }
}

/// Walks the entries of a packed block as it is read: each must begin where the one before it
/// ends, at the place its offset names, and the bytes between the last and the offsets must be
/// zero.
pub(crate) struct Unpacker<'a> {
    block: &'a [u8],
    what: &'static str,
    count: usize,
    i: usize,
    front: usize,
    limit: usize,
}

impl<'a> Unpacker<'a> {
    pub(crate) fn new(
        block: &'a [u8],
        count: u16,
        what: &'static str,
    ) -> Result<Unpacker<'a>, FormatError> {
        let count = usize::from(count);
        let damaged = |why| FormatError::Damaged { what, why };
        if count == 0 {
            return Err(damaged("it holds no entries"));
        }
        let room = block.len() - HEADER - TRAILER;
        if 2 * count > room {
            return Err(damaged("its count is more than it holds"));
        }
        Ok(Unpacker {
            block,
            what,
            count,
            i: 0,
            front: HEADER,
            limit: block.len() - TRAILER - 2 * count,
        })
    }

    pub(crate) fn damaged(&self, why: &'static str) -> FormatError {
        FormatError::Damaged {
            what: self.what,
            why,
        }
    }

    /// The next entry's place and the bytes left for it, or none after the last.
    pub(crate) fn next(&mut self) -> Result<Option<&'a [u8]>, FormatError> {
        if self.i == self.count {
            return Ok(None);
        }
        let named = usize::from(get16(self.block, offset_at(self.block.len(), self.i)));
        if named != self.front {
            return Err(self.damaged("an entry is not where its offset names"));
        }
        self.i += 1;
        Ok(Some(&self.block[self.front..self.limit]))
    }

    /// Marks the entry just read as `len` bytes long.
    pub(crate) fn took(&mut self, len: usize) {
        self.front += len;
    }

    /// Checks the zero bytes after the last entry.
    pub(crate) fn end(&self) -> Result<(), FormatError> {
        if self.block[self.front..self.limit].iter().any(|&b| b != 0) {
            return Err(self.damaged("bytes between its entries and their offsets are not zero"));
        }
        Ok(())
    }
}

/// A key's length and bytes as an entry holds them, checked against the format's limits.
fn key_in<'a>(
    rest: &'a [u8],
    at: usize,
    len: usize,
    u: &Unpacker<'_>,
) -> Result<&'a [u8], FormatError> {
    if len > KEY_MAX {
        return Err(u.damaged("a key is longer than the format allows"));
    }
    if len < 2 {
        return Err(u.damaged("a key is shorter than its table's two bytes"));
    }
    rest.get(at..at + len)
        .ok_or_else(|| u.damaged("an entry runs into the offsets"))
}

/// What an entry does to its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Op {
    /// Sets the key's value.
    Put = 1,
    /// Removes the key. Its value is empty.
    Delete = 2,
    /// Adds an amount to the key's counters.
    Add = 3,
}

impl Op {
    /// The operation a byte names.
    pub fn from_byte(byte: u8) -> Option<Op> {
        todo!()
    }
}

/// An entry of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    /// What it does.
    pub op: Op,
    /// The key, its table's two bytes first.
    pub key: &'a [u8],
    /// The value: empty for a deletion.
    pub value: &'a [u8],
}

/// Whether an entry fits an empty data block of `block_size`; one that does not has blocks of
/// its own.
pub fn fits_a_block(block_size: usize, key_len: usize, value_len: usize) -> bool {
    todo!()
}

/// The blocks a large entry takes.
pub fn large_blocks(block_size: usize, key_len: usize, value_len: usize) -> usize {
    todo!()
}

/// Fills one data block in place, entry by entry.
#[derive(Debug)]
pub struct DataBlockBuilder {
    packer: Packer,
}

impl DataBlockBuilder {
    /// A builder of blocks of `block_size` bytes.
    pub fn new(block_size: usize) -> DataBlockBuilder {
        todo!()
    }

    /// The entries added since the last block was finished.
    pub fn len(&self) -> usize {
        todo!()
    }

    /// Whether no entry has been added since the last block was finished.
    pub fn is_empty(&self) -> bool {
        todo!()
    }

    /// Adds an entry to `block`, which must be all zero but for the entries this builder put
    /// there. Returns false, changing nothing, if it does not fit. The caller gives keys in
    /// strictly ascending order.
    pub fn add(&mut self, block: &mut [u8], op: Op, key: &[u8], value: &[u8]) -> bool {
        todo!()
    }

    /// Writes the frame of `block` as data block `slot` of `run`, returns its checksum, and
    /// starts a new block.
    pub fn finish(&mut self, block: &mut [u8], run: FileId, slot: u32) -> u32 {
        todo!()
    }
}

/// A data block read and checked.
#[derive(Clone, Copy, Debug)]
pub struct DataBlock<'a> {
    block: &'a [u8],
    count: usize,
}

impl<'a> DataBlock<'a> {
    /// Reads `block`, read from place `slot` of run `run`: its frame, then every entry, which
    /// must be in strictly ascending key order and packed as this module says.
    pub fn parse(block: &'a [u8], run: FileId, slot: u32) -> Result<DataBlock<'a>, FormatError> {
        todo!()
    }

    /// Reads the entries of a block whose frame was checked, with `count` entries.
    pub(crate) fn body(block: &'a [u8], count: u16) -> Result<DataBlock<'a>, FormatError> {
        let mut u = Unpacker::new(block, count, "a data block")?;
        let mut last: Option<&[u8]> = None;
        while let Some(rest) = u.next()? {
            if rest.len() < ENTRY_HEADER {
                return Err(u.damaged("an entry runs into the offsets"));
            }
            let op = Op::from_byte(rest[0])
                .ok_or_else(|| u.damaged("an entry's operation is not one the format names"))?;
            let klen = usize::from(get16(rest, 1));
            let vlen = usize::from(get16(rest, 3));
            let key = key_in(rest, ENTRY_HEADER, klen, &u)?;
            if ENTRY_HEADER + klen + vlen > rest.len() {
                return Err(u.damaged("an entry runs into the offsets"));
            }
            if op == Op::Delete && vlen != 0 {
                return Err(u.damaged("a deletion has a value"));
            }
            if last.is_some_and(|l| l >= key) {
                return Err(u.damaged("its keys are not in ascending order"));
            }
            last = Some(key);
            u.took(ENTRY_HEADER + klen + vlen);
        }
        u.end()?;
        Ok(DataBlock {
            block,
            count: usize::from(count),
        })
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        todo!()
    }

    /// Whether it has no entries; a block read back always has one.
    pub fn is_empty(&self) -> bool {
        todo!()
    }

    fn at(&self, i: usize) -> usize {
        usize::from(get16(self.block, offset_at(self.block.len(), i)))
    }

    fn key_at(&self, i: usize) -> &'a [u8] {
        let at = self.at(i);
        let klen = usize::from(get16(self.block, at + 1));
        &self.block[at + ENTRY_HEADER..at + ENTRY_HEADER + klen]
    }

    /// Entry `i`, in key order; `i` is less than [`DataBlock::len`].
    pub fn entry(&self, i: usize) -> Entry<'a> {
        todo!()
    }

    /// The index of the first entry whose key is not less than `key`.
    pub fn lower_bound(&self, key: &[u8]) -> usize {
        todo!()
    }

    /// The entry of `key`, if the block has one.
    pub fn get(&self, key: &[u8]) -> Option<Entry<'a>> {
        todo!()
    }

    /// The entries in key order.
    pub fn iter(&self) -> impl Iterator<Item = Entry<'a>> + '_ {
        (0..self.count).map(|i| self.entry(i))
    }
}

/// Writes a large entry into `blocks`, the zeroed blocks from place `first` of run `run`, as
/// many as [`large_blocks`] says, and pushes each block's checksum to `crcs`.
pub fn write_large(
    blocks: &mut [u8],
    block_size: usize,
    run: FileId,
    first: u32,
    entry: Entry<'_>,
    crcs: &mut Vec<u32>,
) {
    todo!()
}

/// A large entry read back whole: its operation, key and value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LargeEntry {
    /// What it does.
    pub op: Op,
    /// The key.
    pub key: Vec<u8>,
    /// The value.
    pub value: Vec<u8>,
}

/// Reads the key of a large entry from its first block, already checked.
pub fn large_key(first: &[u8]) -> Result<&[u8], FormatError> {
    todo!()
}

/// Reads a large entry from `blocks`, its blocks from place `first` of run `run`, checking
/// each.
pub fn read_large(
    blocks: &[u8],
    block_size: usize,
    run: FileId,
    first: u32,
) -> Result<LargeEntry, FormatError> {
    todo!()
}

/// Fills one block of range deletions in place.
#[derive(Debug)]
pub struct RangeBlockBuilder {
    packer: Packer,
}

impl RangeBlockBuilder {
    /// A builder of blocks of `block_size` bytes.
    pub fn new(block_size: usize) -> RangeBlockBuilder {
        todo!()
    }

    /// The ranges added since the last block was finished.
    pub fn len(&self) -> usize {
        todo!()
    }

    /// Whether no range has been added since the last block was finished.
    pub fn is_empty(&self) -> bool {
        todo!()
    }

    /// Adds the range `[start, end)` to `block`; false, changing nothing, if it does not fit.
    /// The caller gives ranges in key order that do not overlap.
    pub fn add(&mut self, block: &mut [u8], start: &[u8], end: &[u8]) -> bool {
        todo!()
    }

    /// Writes the frame of `block` as block `slot` of `run`, returns its checksum, and starts
    /// a new block.
    pub fn finish(&mut self, block: &mut [u8], run: FileId, slot: u32) -> u32 {
        todo!()
    }
}

/// A block of range deletions read and checked.
#[derive(Clone, Copy, Debug)]
pub struct RangeBlock<'a> {
    block: &'a [u8],
    count: usize,
}

impl<'a> RangeBlock<'a> {
    /// Reads `block`, read from place `slot` of run `run`.
    pub fn parse(block: &'a [u8], run: FileId, slot: u32) -> Result<RangeBlock<'a>, FormatError> {
        todo!()
    }

    /// The number of ranges.
    pub fn len(&self) -> usize {
        todo!()
    }

    /// Whether it has no ranges; a block read back always has one.
    pub fn is_empty(&self) -> bool {
        todo!()
    }

    /// Range `i`, as its start and end.
    pub fn range(&self, i: usize) -> (&'a [u8], &'a [u8]) {
        todo!()
    }

    /// The ranges in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        (0..self.count).map(|i| self.range(i))
    }
}
