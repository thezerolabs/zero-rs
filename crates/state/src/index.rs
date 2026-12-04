//! The index of a run file.
//!
//! **An index block** names, for each block of data in its stretch, the block's last key, its
//! place (its offset is the place times the block size, and its length one block), its kind and
//! its CRC-32C, the checksum its own trailer holds. Its count is the number of entries. Each
//! entry is the place (32 bits), the checksum (32 bits), the kind (8 bits), the key's length
//! (16 bits) and the key, packed from the start of the body, with offsets at its end as in a
//! data block ([`crate::block`]). The index blocks together name every block of data in order,
//! from place 0: a data block, or each block of a large entry, whose last key is that entry's.
//!
//! **The footer** names each index block ([`DirEntry`]: its place, checksum, entries and last
//! key) and each filter part ([`PartEntry`]: its table, bits, keys, the data blocks it covers,
//! the table's first and last key there, its place and checksum), so a lookup that holds the
//! footer finds the one part and the one index block it needs.

use crate::block::{self, BlockKind, Packer, Unpacker, get16, get32, offset_at, put16, put32};
use crate::format::{FileId, FormatError, KEY_MAX, Reader, put_key};

/// The bytes of an index entry before its key.
pub const ENTRY_HEADER: usize = 11;

/// One entry of an index block: a block of data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockEntry<'a> {
    /// The block's place.
    pub slot: u32,
    /// Its checksum.
    pub crc: u32,
    /// Its kind: data, or a block of a large entry.
    pub kind: BlockKind,
    /// The last key it holds: for a block of a large entry, that entry's.
    pub last_key: &'a [u8],
}

/// Fills one index block in place.
#[derive(Debug)]
pub struct IndexBlockBuilder {
    packer: Packer,
}

impl IndexBlockBuilder {
    /// A builder of blocks of `block_size` bytes.
    pub fn new(block_size: usize) -> IndexBlockBuilder {
        IndexBlockBuilder {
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

    /// Adds an entry to `block`; false, changing nothing, if it does not fit.
    pub fn add(&mut self, block: &mut [u8], entry: BlockEntry<'_>) -> bool {
        let len = ENTRY_HEADER + entry.last_key.len();
        let Some(at) = self.packer.room(len) else {
            return false;
        };
        put32(block, at, entry.slot);
        put32(block, at + 4, entry.crc);
        block[at + 8] = entry.kind as u8;
        put16(block, at + 9, entry.last_key.len() as u16);
        block[at + ENTRY_HEADER..at + len].copy_from_slice(entry.last_key);
        self.packer.push(block, len);
        true
    }

    /// Writes the frame of `block` as block `slot` of `run`, returns its checksum, and starts
    /// a new block.
    pub fn finish(&mut self, block: &mut [u8], run: FileId, slot: u32) -> u32 {
        self.packer.finish(block, run, slot, BlockKind::Index)
    }
}

/// Whether `next` may follow `prev` in the index: places one after the other, and keys
/// strictly ascending but along the blocks of one large entry, which share its key and follow
/// its first block.
pub(crate) fn may_follow(prev: &BlockEntry<'_>, next: &BlockEntry<'_>) -> Result<(), &'static str> {
    if prev.slot.checked_add(1) != Some(next.slot) {
        return Err("its entries do not name consecutive places");
    }
    let in_large = matches!(prev.kind, BlockKind::Large | BlockKind::LargeNext);
    match next.kind {
        BlockKind::LargeNext if !in_large || prev.last_key != next.last_key => {
            Err("a large entry's further block does not follow its first")
        }
        BlockKind::LargeNext => Ok(()),
        _ if prev.kind == BlockKind::Large => {
            Err("a large entry's first block is not followed by the rest of it")
        }
        _ if prev.last_key >= next.last_key => Err("its keys are not in ascending order"),
        _ => Ok(()),
    }
}

/// An index block read and checked.
#[derive(Clone, Copy, Debug)]
pub struct IndexBlock<'a> {
    block: &'a [u8],
    count: usize,
}

impl<'a> IndexBlock<'a> {
    /// Reads `block`, read from place `slot` of run `run`: its frame, then every entry, which
    /// must name consecutive places with keys in order.
    pub fn parse(block: &'a [u8], run: FileId, slot: u32) -> Result<IndexBlock<'a>, FormatError> {
        let what = "an index block";
        let header = block::check(block, run, slot)?;
        if header.kind != BlockKind::Index {
            return Err(FormatError::Damaged {
                what,
                why: "its block is of another kind",
            });
        }
        let mut u = Unpacker::new(block, header.count, what)?;
        let mut prev: Option<BlockEntry<'a>> = None;
        while let Some(rest) = u.next()? {
            if rest.len() < ENTRY_HEADER {
                return Err(u.damaged("an entry runs into the offsets"));
            }
            let kind = BlockKind::from_byte(rest[8])
                .filter(|k| matches!(k, BlockKind::Data | BlockKind::Large | BlockKind::LargeNext))
                .ok_or_else(|| u.damaged("an entry names a block that holds no data"))?;
            let klen = usize::from(get16(rest, 9));
            if !(2..=KEY_MAX).contains(&klen) {
                return Err(u.damaged("a key's length is outside the format's"));
            }
            let last_key = rest
                .get(ENTRY_HEADER..ENTRY_HEADER + klen)
                .ok_or_else(|| u.damaged("an entry runs into the offsets"))?;
            let entry = BlockEntry {
                slot: get32(rest, 0),
                crc: get32(rest, 4),
                kind,
                last_key,
            };
            if let Some(p) = &prev {
                may_follow(p, &entry).map_err(|why| u.damaged(why))?;
            }
            prev = Some(entry);
            u.took(ENTRY_HEADER + klen);
        }
        u.end()?;
        Ok(IndexBlock {
            block,
            count: usize::from(header.count),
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

    /// Entry `i`.
    pub fn entry(&self, i: usize) -> BlockEntry<'a> {
        let b = self.block;
        let at = usize::from(get16(b, offset_at(b.len(), i)));
        let klen = usize::from(get16(b, at + 9));
        BlockEntry {
            slot: get32(b, at),
            crc: get32(b, at + 4),
            kind: BlockKind::from_byte(b[at + 8]).expect("checked when the block was read"),
            last_key: &b[at + ENTRY_HEADER..at + ENTRY_HEADER + klen],
        }
    }

    fn key_at(&self, i: usize) -> &'a [u8] {
        let b = self.block;
        let at = usize::from(get16(b, offset_at(b.len(), i)));
        let klen = usize::from(get16(b, at + 9));
        &b[at + ENTRY_HEADER..at + ENTRY_HEADER + klen]
    }

    /// The first entry whose last key is not less than `key`: the block that holds `key` if
    /// any does.
    pub fn find(&self, key: &[u8]) -> Option<BlockEntry<'a>> {
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key_at(mid) < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        (lo < self.count).then(|| self.entry(lo))
    }

    /// The entries in order.
    pub fn iter(&self) -> impl Iterator<Item = BlockEntry<'a>> + '_ {
        (0..self.count).map(|i| self.entry(i))
    }
}

/// The footer's entry for one index block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// The index block's place.
    pub slot: u32,
    /// Its checksum.
    pub crc: u32,
    /// Its entries.
    pub entries: u32,
    /// The last key its last entry names.
    pub last_key: Vec<u8>,
}

impl DirEntry {
    /// Appends its bytes: place, checksum, entries (32 bits each), the key's length (16 bits)
    /// and the key.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.crc.to_le_bytes());
        out.extend_from_slice(&self.entries.to_le_bytes());
        put_key(out, &self.last_key);
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<DirEntry, FormatError> {
        Ok(DirEntry {
            slot: r.u32()?,
            crc: r.u32()?,
            entries: r.u32()?,
            last_key: r.key()?.to_vec(),
        })
    }
}

/// The footer's entry for one filter part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartEntry {
    /// The table.
    pub table: u16,
    /// The bits a key it was built at.
    pub bits: u8,
    /// The keys it holds.
    pub keys: u32,
    /// The first data block it covers.
    pub first_block: u32,
    /// The last data block it covers.
    pub last_block: u32,
    /// The part's place.
    pub slot: u32,
    /// Its checksum.
    pub crc: u32,
    /// The table's first key in the blocks it covers.
    pub first_key: Vec<u8>,
    /// The table's last key in the blocks it covers.
    pub last_key: Vec<u8>,
}

impl PartEntry {
    /// Appends its bytes: table (16 bits), bits (8), a zero byte, keys, first and last block,
    /// place, checksum (32 bits each), then the first and last key, each with its length (16
    /// bits).
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.table.to_le_bytes());
        out.push(self.bits);
        out.push(0);
        for v in [
            self.keys,
            self.first_block,
            self.last_block,
            self.slot,
            self.crc,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        put_key(out, &self.first_key);
        put_key(out, &self.last_key);
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<PartEntry, FormatError> {
        let table = r.u16()?;
        let bits = r.u8()?;
        if r.u8()? != 0 {
            return Err(r.damaged("a filter part's reserved byte is not zero"));
        }
        Ok(PartEntry {
            table,
            bits,
            keys: r.u32()?,
            first_block: r.u32()?,
            last_block: r.u32()?,
            slot: r.u32()?,
            crc: r.u32()?,
            first_key: r.key()?.to_vec(),
            last_key: r.key()?.to_vec(),
        })
    }
}
