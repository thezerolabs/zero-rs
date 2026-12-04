//! The filters of a run file: for each table with entries in the file, a Bloom filter cut into
//! parts, each covering a stretch of consecutive data blocks and filling at most one block.
//!
//! A lookup hashes its key once ([`key_hash`]) and asks the part of each file it reads with the
//! same hash, so the hash is fixed by the format: a change to it is a change of format. A part
//! is built at its table's bits a key in a file of the last level and at
//! [`UPPER_LEVEL_BITS`] more above it ([`bits_for_level`]); a table declared with no bits has no
//! filter. The number of probes is fixed for each number of bits by a table ([`probes`]), with
//! no floating point in anything that shapes the bytes.
//!
//! The body of a part, after the block's frame:
//!
//! | Bytes    | Field                                                   |
//! |----------|---------------------------------------------------------|
//! | 0..2     | the table's id                                          |
//! | 2        | the bits a key it was built at                          |
//! | 3        | its probes, as [`probes`] gives them for those bits     |
//! | 4..8     | the keys it holds                                       |
//! | 8..12    | m, the bits of its array: a multiple of 64, at least 64 |
//! | 12..16   | zero                                                    |
//! | 16..     | the array, m / 8 bytes; bit `x` is bit `x % 8` of byte `x / 8` |
//!
//! The rest of the body is zero, and the block's count is 0. m is the keys times the bits a
//! key, rounded up to 64, so a part that is not full answers as wrongly as a full one.
//!
//! A key sets, and a probe tests, bits `g_i * m >> 32` for `i` below the probes, where
//! `g_i = h1 + i * h2` in 32 bits, `h1` the low half of the key's hash and `h2` the high half.

use crate::block::{self, BlockKind, HEADER, TRAILER};
use crate::format::{FILTER_BITS_MAX, FileId, FormatError, UPPER_LEVEL_BITS};

/// The bytes of a part's body before its array.
pub const PART_HEADER: usize = 16;

/// The most bits a key of a filter part: a table's most, in a file above the last level.
pub const PART_BITS_MAX: u8 = FILTER_BITS_MAX + UPPER_LEVEL_BITS;

const P1: u64 = 0x9e37_79b1_85eb_ca87;
const P2: u64 = 0xc2b2_ae3d_27d4_eb4f;
const P3: u64 = 0x1656_67b1_9e37_79f9;
const P4: u64 = 0x85eb_ca77_c2b2_ae63;
const P5: u64 = 0x27d4_eb2f_1656_67c5;

fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

fn merge(acc: u64, v: u64) -> u64 {
    (acc ^ round(0, v)).wrapping_mul(P1).wrapping_add(P4)
}

fn read64(b: &[u8], at: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(x)
}

/// The hash of a key that every filter of the store uses: XXH64 with seed 0, 64 bits, fixed by
/// the format.
pub fn key_hash(key: &[u8]) -> u64 {
    let len = key.len();
    let mut p = 0;
    let mut h = if len >= 32 {
        let mut v = [P1.wrapping_add(P2), P2, 0, 0u64.wrapping_sub(P1)];
        while p + 32 <= len {
            for (i, lane) in v.iter_mut().enumerate() {
                *lane = round(*lane, read64(key, p + 8 * i));
            }
            p += 32;
        }
        let mut h = v[0]
            .rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18));
        for lane in v {
            h = merge(h, lane);
        }
        h
    } else {
        P5
    };
    h = h.wrapping_add(len as u64);
    while p + 8 <= len {
        h ^= round(0, read64(key, p));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        p += 8;
    }
    if p + 4 <= len {
        let w = u32::from_le_bytes([key[p], key[p + 1], key[p + 2], key[p + 3]]);
        h ^= u64::from(w).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        p += 4;
    }
    while p < len {
        h ^= u64::from(key[p]).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
        p += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

/// round(bits x ln 2), at least 1, for 0 to [`PART_BITS_MAX`] bits a key.
const PROBES: [u8; PART_BITS_MAX as usize + 1] = [
    0, 1, 1, 2, 3, 3, 4, 5, 6, 6, 7, 8, 8, 9, 10, 10, 11, 12, 12, 13, 14, 15, 15, 16, 17, 17, 18,
];

/// The probes of a filter at `bits` a key: `bits` times ln 2, rounded, from a table, and at
/// least 1. 0 for no filter, and for more bits than a part may have.
pub fn probes(bits: u8) -> u8 {
    PROBES.get(usize::from(bits)).copied().unwrap_or(0)
}

/// The bits of a part's array at most, with blocks of `block_size`: the body after the part's
/// header, in whole words of 64 bits.
fn array_bits(block_size: usize) -> usize {
    (block::body_len(block_size) - PART_HEADER) * 8 / 64 * 64
}

/// The bits of the array of a part of `keys` keys at `bits` a key.
fn array_len(keys: u64, bits: u8) -> u64 {
    (keys * u64::from(bits)).div_ceil(64).max(1) * 64
}

/// The bits a key of a table's filter in a file: the table's own in a file of the last level,
/// [`UPPER_LEVEL_BITS`] more above it, and none for a table declared with none.
pub fn bits_for_level(table_bits: u8, last_level: bool) -> u8 {
    if table_bits == 0 || last_level {
        table_bits
    } else {
        table_bits + UPPER_LEVEL_BITS
    }
}

/// The most keys one part holds at `bits` a key, with blocks of `block_size`.
pub fn part_capacity(block_size: usize, bits: u8) -> usize {
    if bits == 0 {
        return 0;
    }
    array_bits(block_size) / usize::from(bits)
}

/// Writes a filter part over `hashes` into `block`, zeroed, as block `slot` of `run`, for
/// table `table` at `bits` a key. Returns its checksum. Refuses more hashes than
/// [`part_capacity`] or no bits.
pub fn write_part(
    block: &mut [u8],
    run: FileId,
    slot: u32,
    table: u16,
    bits: u8,
    hashes: &[u64],
) -> Result<u32, FormatError> {
    if !(1..=PART_BITS_MAX).contains(&bits) {
        return Err(FormatError::OutOfRange {
            what: "bits a key of a filter part",
            value: bits.into(),
            least: 1,
            most: PART_BITS_MAX.into(),
        });
    }
    let n = block.len();
    if hashes.is_empty() || hashes.len() > part_capacity(n, bits) {
        return Err(FormatError::Refused {
            what: "a filter part",
            why: "it holds no key, or more than one block holds",
        });
    }
    let m = array_len(hashes.len() as u64, bits);
    let k = probes(bits);
    let at = HEADER;
    block[at..n - TRAILER].fill(0);
    block::put16(block, at, table);
    block[at + 2] = bits;
    block[at + 3] = k;
    block::put32(block, at + 4, hashes.len() as u32);
    block::put32(block, at + 8, m as u32);
    let start = at + PART_HEADER;
    let array = &mut block[start..start + (m / 8) as usize];
    for &h in hashes {
        let (h1, h2) = (h as u32, (h >> 32) as u32);
        for i in 0..u32::from(k) {
            let bit = probe_bit(h1, h2, i, m);
            array[bit >> 3] |= 1 << (bit & 7);
        }
    }
    Ok(block::seal(block, run, slot, BlockKind::Filter, 0))
}

/// The bit probe `i` of a key with these hash halves tests in an array of `m` bits.
#[inline]
fn probe_bit(h1: u32, h2: u32, i: u32, m: u64) -> usize {
    let g = h1.wrapping_add(i.wrapping_mul(h2));
    ((u64::from(g) * m) >> 32) as usize
}

/// A filter part read and checked.
#[derive(Clone, Copy, Debug)]
pub struct FilterPart<'a> {
    table: u16,
    bits: u8,
    probes: u8,
    keys: u32,
    m: u32,
    array: &'a [u8],
}

impl<'a> FilterPart<'a> {
    /// Reads `block`, read from place `slot` of run `run`: its frame, then its body.
    pub fn parse(block: &'a [u8], run: FileId, slot: u32) -> Result<FilterPart<'a>, FormatError> {
        let header = block::check(block, run, slot)?;
        let damaged = |why| FormatError::Damaged {
            what: "a filter part",
            why,
        };
        if header.kind != BlockKind::Filter {
            return Err(damaged("its block is of another kind"));
        }
        if header.count != 0 {
            return Err(damaged("its block has a count"));
        }
        let part = FilterPart::body(block)?;
        let end = HEADER + PART_HEADER + part.array.len();
        if block[end..block.len() - TRAILER].iter().any(|&b| b != 0) {
            return Err(damaged("bytes past its array are not zero"));
        }
        Ok(part)
    }

    /// Reads the body of a block whose frame was checked when it was read, as a part held in
    /// the cache is: its header's fields alone, which a probe relies on.
    pub fn body(block: &'a [u8]) -> Result<FilterPart<'a>, FormatError> {
        let damaged = |why| FormatError::Damaged {
            what: "a filter part",
            why,
        };
        let at = HEADER;
        if block.len() < HEADER + PART_HEADER + TRAILER {
            return Err(damaged("it ends early"));
        }
        let bits = block[at + 2];
        let probes = block[at + 3];
        let keys = block::get32(block, at + 4);
        let m = block::get32(block, at + 8);
        if !(1..=PART_BITS_MAX).contains(&bits) {
            return Err(damaged("its bits a key are outside the format's"));
        }
        if probes != self::probes(bits) {
            return Err(damaged("its probes are not the format's for its bits"));
        }
        if keys == 0 {
            return Err(damaged("it holds no key"));
        }
        if u64::from(m) != array_len(keys.into(), bits) {
            return Err(damaged("its array is not its keys times its bits"));
        }
        if block::get32(block, at + 12) != 0 {
            return Err(damaged("its reserved bytes are not zero"));
        }
        let start = at + PART_HEADER;
        let array = block
            .get(start..start + m as usize / 8)
            .filter(|a| start + a.len() <= block.len() - TRAILER)
            .ok_or_else(|| damaged("its array is larger than its block"))?;
        Ok(FilterPart {
            table: block::get16(block, at),
            bits,
            probes,
            keys,
            m,
            array,
        })
    }

    /// The table it is a part of.
    pub fn table(&self) -> u16 {
        self.table
    }

    /// The bits a key it was built at.
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// The keys it holds.
    pub fn keys(&self) -> u32 {
        self.keys
    }

    /// Whether a key with this hash may be in the part. False is certain.
    pub fn may_contain(&self, hash: u64) -> bool {
        let (h1, h2) = (hash as u32, (hash >> 32) as u32);
        let m = u64::from(self.m);
        (0..u32::from(self.probes)).all(|i| {
            let bit = probe_bit(h1, h2, i, m);
            self.array[bit >> 3] & (1 << (bit & 7)) != 0
        })
    }
}
