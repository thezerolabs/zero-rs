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
        Some(match byte {
            1 => BlockKind::Data,
            2 => BlockKind::Large,
            3 => BlockKind::LargeNext,
            4 => BlockKind::Ranges,
            5 => BlockKind::Filter,
            6 => BlockKind::Index,
            7 => BlockKind::Footer,
            8 => BlockKind::Trailer,
            _ => return None,
        })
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
    block_size - HEADER - TRAILER
}

/// Writes the frame of `block`: its header, and its checksum over everything before the
/// checksum, body included. Returns the checksum, which the index or footer names.
pub fn seal(block: &mut [u8], run: FileId, slot: u32, kind: BlockKind, count: u16) -> u32 {
    let n = block.len();
    block[0..8].copy_from_slice(&run.get().to_le_bytes());
    block[8..12].copy_from_slice(&slot.to_le_bytes());
    block[12] = kind as u8;
    block[13] = FORMAT_VERSION as u8;
    block[14..16].copy_from_slice(&count.to_le_bytes());
    let crc = crc32c(&block[..n - TRAILER]);
    block[n - TRAILER..].copy_from_slice(&crc.to_le_bytes());
    crc
}

/// The checksum a block's trailer holds. `block` is a whole block.
pub fn trailer_crc(block: &[u8]) -> u32 {
    get32(block, block.len() - TRAILER)
}

/// Checks `block`, read from place `slot` of run `run`: its checksum, its version, its kind,
/// and that its header names this run and this place.
pub fn check(block: &[u8], run: FileId, slot: u32) -> Result<Header, FormatError> {
    let damaged = |why| FormatError::Damaged {
        what: "a block",
        why,
    };
    let n = block.len();
    if !u32::try_from(n).is_ok_and(|n| check_block_size(n).is_ok()) {
        return Err(damaged("its size is not a block size"));
    }
    if crc32c(&block[..n - TRAILER]) != trailer_crc(block) {
        return Err(damaged("its checksum does not match its bytes"));
    }
    if u32::from(block[13]) != FORMAT_VERSION {
        return Err(FormatError::Version {
            what: "a block",
            found: block[13].into(),
        });
    }
    let kind = BlockKind::from_byte(block[12])
        .ok_or_else(|| damaged("its kind is not one the format names"))?;
    let found_file = get64(block, 0);
    let found_slot = get32(block, 8);
    if found_file != run.get() || found_slot != slot {
        return Err(FormatError::Misplaced {
            file: run.get(),
            slot,
            found_file,
            found_slot,
        });
    }
    Ok(Header {
        run: found_file,
        slot,
        kind,
        count: get16(block, 14),
    })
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
        match byte {
            1 => Some(Op::Put),
            2 => Some(Op::Delete),
            3 => Some(Op::Add),
            _ => None,
        }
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
    key_len <= KEY_MAX
        && ENTRY_HEADER
            .saturating_add(2)
            .saturating_add(key_len)
            .saturating_add(value_len)
            <= body_len(block_size)
}

/// The blocks a large entry takes.
pub fn large_blocks(block_size: usize, key_len: usize, value_len: usize) -> usize {
    (LARGE_HEADER + key_len + value_len).div_ceil(body_len(block_size))
}

/// Fills one data block in place, entry by entry.
#[derive(Debug)]
pub struct DataBlockBuilder {
    packer: Packer,
}

impl DataBlockBuilder {
    /// A builder of blocks of `block_size` bytes.
    pub fn new(block_size: usize) -> DataBlockBuilder {
        DataBlockBuilder {
            packer: Packer::new(block_size),
        }
    }

    /// The entries added since the last block was finished.
    pub fn len(&self) -> usize {
        self.packer.count
    }

    /// Whether no entry has been added since the last block was finished.
    pub fn is_empty(&self) -> bool {
        self.packer.count == 0
    }

    /// Adds an entry to `block`, which must be all zero but for the entries this builder put
    /// there. Returns false, changing nothing, if it does not fit. The caller gives keys in
    /// strictly ascending order.
    pub fn add(&mut self, block: &mut [u8], op: Op, key: &[u8], value: &[u8]) -> bool {
        let len = ENTRY_HEADER + key.len() + value.len();
        let Some(at) = self.packer.room(len) else {
            return false;
        };
        block[at] = op as u8;
        put16(block, at + 1, key.len() as u16);
        put16(block, at + 3, value.len() as u16);
        let k = at + ENTRY_HEADER;
        block[k..k + key.len()].copy_from_slice(key);
        block[k + key.len()..at + len].copy_from_slice(value);
        self.packer.push(block, len);
        true
    }

    /// Writes the frame of `block` as data block `slot` of `run`, returns its checksum, and
    /// starts a new block.
    pub fn finish(&mut self, block: &mut [u8], run: FileId, slot: u32) -> u32 {
        self.packer.finish(block, run, slot, BlockKind::Data)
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
        let header = check_kind(block, run, slot, BlockKind::Data, "a data block")?;
        DataBlock::body(block, header.count)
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
        self.count
    }

    /// Whether it has no entries; a block read back always has one.
    pub fn is_empty(&self) -> bool {
        self.count == 0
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
        let at = self.at(i);
        let b = self.block;
        let klen = usize::from(get16(b, at + 1));
        let vlen = usize::from(get16(b, at + 3));
        let k = at + ENTRY_HEADER;
        Entry {
            op: Op::from_byte(b[at]).expect("checked when the block was read"),
            key: &b[k..k + klen],
            value: &b[k + klen..k + klen + vlen],
        }
    }

    /// The index of the first entry whose key is not less than `key`.
    pub fn lower_bound(&self, key: &[u8]) -> usize {
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key_at(mid) < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// The entry of `key`, if the block has one.
    pub fn get(&self, key: &[u8]) -> Option<Entry<'a>> {
        let i = self.lower_bound(key);
        (i < self.count)
            .then(|| self.entry(i))
            .filter(|e| e.key == key)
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
    let bs = block_size;
    let n = large_blocks(bs, entry.key.len(), entry.value.len());
    let mut head = [0u8; LARGE_HEADER];
    head[0] = entry.op as u8;
    head[1..3].copy_from_slice(&(entry.key.len() as u16).to_le_bytes());
    head[3..7].copy_from_slice(&(entry.value.len() as u32).to_le_bytes());
    let sources: [&[u8]; 3] = [&head, entry.key, entry.value];
    let (mut s, mut from) = (0, 0);
    for b in 0..n {
        let block = &mut blocks[b * bs..(b + 1) * bs];
        let mut at = HEADER;
        let end = bs - TRAILER;
        while at < end && s < sources.len() {
            let src = sources[s];
            let take = (src.len() - from).min(end - at);
            block[at..at + take].copy_from_slice(&src[from..from + take]);
            at += take;
            from += take;
            if from == src.len() {
                s += 1;
                from = 0;
            }
        }
        block[at..end].fill(0);
        let kind = if b == 0 {
            BlockKind::Large
        } else {
            BlockKind::LargeNext
        };
        crcs.push(seal(block, run, first + b as u32, kind, 0));
    }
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
    let damaged = |why| FormatError::Damaged {
        what: "a large entry",
        why,
    };
    if first.len() < HEADER + LARGE_HEADER + TRAILER || first[12] != BlockKind::Large as u8 {
        return Err(damaged("its first block is not one"));
    }
    let klen = usize::from(get16(first, HEADER + 1));
    if !(2..=KEY_MAX).contains(&klen) {
        return Err(damaged("its key's length is outside the format's"));
    }
    let at = HEADER + LARGE_HEADER;
    first
        .get(at..at + klen)
        .filter(|_| at + klen <= first.len() - TRAILER)
        .ok_or_else(|| damaged("its key runs past its first block"))
}

/// Reads a large entry from `blocks`, its blocks from place `first` of run `run`, checking
/// each.
pub fn read_large(
    blocks: &[u8],
    block_size: usize,
    run: FileId,
    first: u32,
) -> Result<LargeEntry, FormatError> {
    let what = "a large entry";
    let damaged = |why| FormatError::Damaged { what, why };
    let bs = block_size;
    if blocks.len() < bs {
        return Err(damaged("it ends early"));
    }
    let header = check_kind(&blocks[..bs], run, first, BlockKind::Large, what)?;
    if header.count != 0 {
        return Err(damaged("its first block has a count"));
    }
    let op = Op::from_byte(blocks[HEADER])
        .filter(|&op| op != Op::Delete)
        .ok_or_else(|| damaged("its operation is not one a large entry has"))?;
    let key = large_key(&blocks[..bs])?;
    let vlen = get32(blocks, HEADER + 3) as usize;
    if fits_a_block(bs, key.len(), vlen) {
        return Err(damaged("it fits a data block"));
    }
    let n = large_blocks(bs, key.len(), vlen);
    if blocks.len() / bs < n {
        return Err(damaged("it ends early"));
    }
    let body = body_len(bs);
    let mut value = Vec::with_capacity(vlen);
    let mut from = HEADER + LARGE_HEADER + key.len();
    for b in 0..n {
        let block = &blocks[b * bs..(b + 1) * bs];
        if b > 0 {
            let slot = u32::try_from(b)
                .ok()
                .and_then(|b| first.checked_add(b))
                .ok_or_else(|| damaged("its blocks run past a file's places"))?;
            let h = check_kind(block, run, slot, BlockKind::LargeNext, what)?;
            if h.count != 0 {
                return Err(damaged("a further block has a count"));
            }
        }
        let take = (vlen - value.len()).min(HEADER + body - from);
        value.extend_from_slice(&block[from..from + take]);
        if block[from + take..bs - TRAILER].iter().any(|&x| x != 0) {
            return Err(damaged("bytes past its value are not zero"));
        }
        from = HEADER;
    }
    Ok(LargeEntry {
        op,
        key: key.to_vec(),
        value,
    })
}

/// Fills one block of range deletions in place.
#[derive(Debug)]
pub struct RangeBlockBuilder {
    packer: Packer,
}

impl RangeBlockBuilder {
    /// A builder of blocks of `block_size` bytes.
    pub fn new(block_size: usize) -> RangeBlockBuilder {
        RangeBlockBuilder {
            packer: Packer::new(block_size),
        }
    }

    /// The ranges added since the last block was finished.
    pub fn len(&self) -> usize {
        self.packer.count
    }

    /// Whether no range has been added since the last block was finished.
    pub fn is_empty(&self) -> bool {
        self.packer.count == 0
    }

    /// Adds the range `[start, end)` to `block`; false, changing nothing, if it does not fit.
    /// The caller gives ranges in key order that do not overlap.
    pub fn add(&mut self, block: &mut [u8], start: &[u8], end: &[u8]) -> bool {
        let len = 4 + start.len() + end.len();
        let Some(at) = self.packer.room(len) else {
            return false;
        };
        put16(block, at, start.len() as u16);
        put16(block, at + 2, end.len() as u16);
        block[at + 4..at + 4 + start.len()].copy_from_slice(start);
        block[at + 4 + start.len()..at + len].copy_from_slice(end);
        self.packer.push(block, len);
        true
    }

    /// Writes the frame of `block` as block `slot` of `run`, returns its checksum, and starts
    /// a new block.
    pub fn finish(&mut self, block: &mut [u8], run: FileId, slot: u32) -> u32 {
        self.packer.finish(block, run, slot, BlockKind::Ranges)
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
        let header = check_kind(block, run, slot, BlockKind::Ranges, "a block of ranges")?;
        let mut u = Unpacker::new(block, header.count, "a block of ranges")?;
        let mut last_end: Option<&[u8]> = None;
        while let Some(rest) = u.next()? {
            if rest.len() < 4 {
                return Err(u.damaged("a range runs into the offsets"));
            }
            let slen = usize::from(get16(rest, 0));
            let elen = usize::from(get16(rest, 2));
            let start = key_in(rest, 4, slen, &u)?;
            let end = key_in(rest, 4 + slen, elen, &u)?;
            if start >= end {
                return Err(u.damaged("a range does not end after it starts"));
            }
            if last_end.is_some_and(|e| e >= start) {
                return Err(u.damaged("its ranges are not in order apart from each other"));
            }
            last_end = Some(end);
            u.took(4 + slen + elen);
        }
        u.end()?;
        Ok(RangeBlock {
            block,
            count: usize::from(header.count),
        })
    }

    /// The number of ranges.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether it has no ranges; a block read back always has one.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Range `i`, as its start and end.
    pub fn range(&self, i: usize) -> (&'a [u8], &'a [u8]) {
        let b = self.block;
        let at = usize::from(get16(b, offset_at(b.len(), i)));
        let slen = usize::from(get16(b, at));
        let elen = usize::from(get16(b, at + 2));
        let s = at + 4;
        (&b[s..s + slen], &b[s + slen..s + slen + elen])
    }

    /// The ranges in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        (0..self.count).map(|i| self.range(i))
    }
}
