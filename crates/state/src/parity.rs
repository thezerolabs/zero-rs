//! The parity of a run file, one block in sixteen or two (14+2), and its trailer.
//!
//! A file of N content blocks has G = ceil(N / 15) parity groups (ceil(N / 14) for 14+2).
//! Block `s` belongs to group `s mod G`, parity blocks included, so the blocks of a group lie G
//! apart: a run of up to G damaged blocks in a row, wherever it falls, has at most one block in
//! each group. The parity blocks follow the content, G of them (2G for 14+2), and hold each
//! group's highest place (its highest two). Every block before them, the footer and the index
//! among them, is content, and lies in a group like any other.
//!
//! With one parity block a group, it is the XOR of the group's content blocks (P). With two,
//! the lower is P and the higher Q, the sum over the group's content blocks of `2^i D_i` in
//! GF(2^8) with the polynomial 0x11D, `i` the block's index in its group, as RAID 6 computes it.
//!
//! **The trailer** ([`Trailer`]) is the file's last blocks, after the parity and outside every
//! group, framed as any block (kind 8). It names the footer's first place and count of blocks,
//! the index's first place and count, the CRC-32C of each footer block and the CRC-32C of every
//! parity block, so that every block of the file is listed with its checksum: data blocks by
//! the index, the blocks of ranges, the filter parts and the index blocks by the footer, the
//! footer's blocks and the parity blocks by the trailer. It has room for one checksum for every
//! block before it ([`trailer_blocks`]), since a footer may be nearly as long as the content;
//! what it does not use is zero.
//!
//! The layout is a function of the file's length, its block size and its parity alone: a
//! reader that knows them finds the content's last block, the footer's, the parity and the
//! trailer, and can rebuild a damaged block, the footer's included, without reading the footer
//! or the trailer first.

use zr_base::crc32c;

use crate::block::{self, BlockKind, HEADER, TRAILER, get32};
use crate::format::{FileId, FormatError, PARITY_GROUP as GROUP, Parity, check_block_size};

/// The bytes of a trailer's body before its checksums: the footer's first place and count,
/// the index's first place and count, and the count of parity blocks.
pub const TRAILER_FIXED: usize = 20;

/// The blocks of a trailer that lists `listed` blocks, the content and the parity before it,
/// in blocks of `block_size`: room for its fixed fields and one CRC-32C for each of them.
pub fn trailer_blocks(listed: u64, block_size: usize) -> u64 {
    (TRAILER_FIXED as u64 + 4 * listed).div_ceil(block::body_len(block_size) as u64)
}

/// Where the blocks of a file are, from its content's blocks or its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    block_size: usize,
    parity: Parity,
    content: u32,
    groups: u32,
    trailer: u32,
}

/// The groups, the trailer's blocks and the file's blocks of `content` blocks of content, or
/// none when they pass a file's places, the trailer passes the count its frames carry, or the
/// block size is not one a file may have.
fn shape(content: u32, block_size: usize, parity: Parity) -> Option<(u32, u32, u64)> {
    check_block_size(u32::try_from(block_size).ok()?).ok()?;
    if content == 0 || content > parity.content_max() {
        return None;
    }
    let groups = content.div_ceil(GROUP - parity.parity_blocks());
    let listed = u64::from(content) + u64::from(groups) * u64::from(parity.parity_blocks());
    let trailer = trailer_blocks(listed, block_size);
    let blocks = listed + trailer;
    (trailer <= u64::from(u16::MAX) && blocks <= u64::from(u32::MAX)).then_some((
        groups,
        trailer as u32,
        blocks,
    ))
}

impl Layout {
    /// The layout of a file of `content` blocks of content.
    pub fn for_content(
        content: u32,
        block_size: usize,
        parity: Parity,
    ) -> Result<Layout, FormatError> {
        check_block_size(u32::try_from(block_size).unwrap_or(u32::MAX))?;
        let (groups, trailer, _) =
            shape(content, block_size, parity).ok_or_else(|| FormatError::OutOfRange {
                what: "content blocks",
                value: content.into(),
                least: 1,
                most: Layout::most_content(block_size, parity).into(),
            })?;
        Ok(Layout {
            block_size,
            parity,
            content,
            groups,
            trailer,
        })
    }

    /// The most blocks of content a file in blocks of `block_size` may have: its blocks, its
    /// parity's and its trailer's, within 2^32 places, and its trailer within the 65,535
    /// blocks its frames count. Zero for a block size no file may have.
    pub fn most_content(block_size: usize, parity: Parity) -> u32 {
        let (mut fits, mut not) = (0u32, parity.content_max() + 1);
        while not - fits > 1 {
            let mid = fits + (not - fits) / 2;
            if shape(mid, block_size, parity).is_some() {
                fits = mid;
            } else {
                not = mid;
            }
        }
        fits
    }

    /// The layout of a file of `len` bytes, or why no file written has that length. The
    /// file's blocks rise strictly with its content's, so at most one content has them.
    pub fn for_file(len: u64, block_size: usize, parity: Parity) -> Result<Layout, FormatError> {
        let damaged = |why| FormatError::Damaged {
            what: "a run file",
            why,
        };
        check_block_size(u32::try_from(block_size).unwrap_or(u32::MAX))?;
        let bs = block_size as u64;
        if !len.is_multiple_of(bs) {
            return Err(damaged("its length is not whole blocks"));
        }
        let blocks = len / bs;
        let total = |c: u32| shape(c, block_size, parity).map_or(u64::MAX, |(_, _, b)| b);
        if blocks == 0 || blocks < total(1) {
            return Err(damaged(
                "it is shorter than one block, its parity and its trailer",
            ));
        }
        let (mut lo, mut hi) = (1u32, Layout::most_content(block_size, parity));
        if blocks > total(hi) {
            return Err(damaged("its length is more than its places"));
        }
        // The least content whose file has at least `blocks` blocks.
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if total(mid) < blocks {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if total(lo) != blocks {
            return Err(damaged("no content has its length"));
        }
        Layout::for_content(lo, block_size, parity)
    }

    /// The block size.
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// The parity.
    pub fn parity(&self) -> Parity {
        self.parity
    }

    /// The blocks of content: every block before the parity, the footer's last.
    pub fn content(&self) -> u32 {
        self.content
    }

    /// The groups.
    pub fn groups(&self) -> u32 {
        self.groups
    }

    /// The parity blocks: G, or 2G for 14+2.
    pub fn parity_blocks(&self) -> u32 {
        self.groups * self.parity.parity_blocks()
    }

    /// The place of the trailer's first block, after the parity.
    pub fn trailer_first(&self) -> u32 {
        self.content + self.parity_blocks()
    }

    /// The trailer's blocks.
    pub fn trailer(&self) -> u32 {
        self.trailer
    }

    /// The blocks of the file.
    pub fn blocks(&self) -> u32 {
        self.trailer_first() + self.trailer
    }

    /// The file's length in bytes.
    pub fn file_len(&self) -> u64 {
        u64::from(self.blocks()) * self.block_size as u64
    }

    /// The group of block `slot`, content or parity; a trailer's block is in none.
    pub fn group_of(&self, slot: u32) -> u32 {
        slot % self.groups
    }

    /// Whether block `slot` is a parity block.
    pub fn is_parity(&self, slot: u32) -> bool {
        (self.content..self.trailer_first()).contains(&slot)
    }

    /// Whether block `slot` is a block of the trailer.
    pub fn is_trailer(&self, slot: u32) -> bool {
        (self.trailer_first()..self.blocks()).contains(&slot)
    }

    /// The content blocks of group `group`, in order: the index of each is its `i` in Q.
    pub fn content_of(&self, group: u32) -> impl Iterator<Item = u32> + '_ {
        (group..self.content).step_by(self.groups as usize)
    }

    /// The parity blocks of group `group`: P, and Q for 14+2.
    pub fn parity_of(&self, group: u32) -> (u32, Option<u32>) {
        let p = self.content + group_slot(self.content, group, self.groups);
        match self.parity {
            Parity::OneInSixteen => (p, None),
            Parity::FourteenPlusTwo => (p, Some(p + self.groups)),
        }
    }
}

/// The place, counted from `start`, of the first of the G places from `start` whose residue
/// is `group`.
fn group_slot(start: u32, group: u32, groups: u32) -> u32 {
    (group + groups - start % groups) % groups
}

/// A file's trailer: where its footer and its index are, and the checksums of the footer's
/// blocks and of every parity block, the blocks no other list names.
///
/// Its body, the bodies of its blocks one after another: the footer's first place, its count
/// of blocks, the index's first place, its count of blocks and the count of parity blocks, each
/// a `u32`; then the CRC-32C of each footer block, as its frame carries it, and of each parity
/// block, over the whole block, each a `u32` in place order; then zero to the end. Each block's
/// frame counts the trailer's blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trailer {
    /// The footer's first place.
    pub footer_first: u32,
    /// The footer's blocks.
    pub footer_count: u32,
    /// The index's first place.
    pub index_first: u32,
    /// The index's blocks.
    pub index_count: u32,
    /// The CRC-32C of each footer block, in place order.
    pub footer_crcs: Vec<u32>,
    /// The CRC-32C of each parity block, in place order.
    pub parity_crcs: Vec<u32>,
}

/// The CRC-32C a trailer lists for a parity block: over the whole block, which has no frame.
pub fn parity_crc(block: &[u8]) -> u32 {
    crc32c(block)
}

impl Trailer {
    /// The trailer of `image`, the whole file of run `run`, from its blocks' frames alone: the
    /// content's last block is the footer's last and counts the footer's blocks, the index is
    /// the blocks of the index just before the footer, and the parity blocks are as computed.
    pub fn of_image(image: &[u8], layout: &Layout, run: FileId) -> Result<Trailer, FormatError> {
        Trailer::of_frames(image, layout, run, None)
    }

    /// As [`Trailer::of_image`], with the parity blocks' CRC-32C as given, in place order,
    /// where they were taken as the parity was computed; each is taken from `image` when none
    /// is given.
    fn of_frames(
        image: &[u8],
        layout: &Layout,
        run: FileId,
        parity_crcs: Option<Vec<u32>>,
    ) -> Result<Trailer, FormatError> {
        let bs = layout.block_size;
        let damaged = |why| FormatError::Damaged {
            what: "a run file",
            why,
        };
        if image.len() as u64 != layout.file_len() {
            return Err(damaged("its length is not its layout's"));
        }
        let content = layout.content;
        let last = block::check(block_at(image, bs, content - 1), run, content - 1)?;
        let footer_count = u32::from(last.count);
        if last.kind != BlockKind::Footer || footer_count == 0 || footer_count > content {
            return Err(damaged("its content's last block is not a footer's"));
        }
        let footer_first = content - footer_count;
        let mut footer_crcs = Vec::with_capacity(footer_count as usize);
        for s in footer_first..content {
            let b = block_at(image, bs, s);
            let h = block::check(b, run, s)?;
            if h.kind != BlockKind::Footer || h.count != last.count {
                return Err(damaged(
                    "its footer's blocks do not agree on how many they are",
                ));
            }
            footer_crcs.push(block::trailer_crc(b));
        }
        let mut index_first = footer_first;
        while index_first > 0
            && block::check(block_at(image, bs, index_first - 1), run, index_first - 1)?.kind
                == BlockKind::Index
        {
            index_first -= 1;
        }
        let parity_crcs = parity_crcs.unwrap_or_else(|| {
            (content..layout.trailer_first())
                .map(|s| parity_crc(block_at(image, bs, s)))
                .collect()
        });
        Ok(Trailer {
            footer_first,
            footer_count,
            index_first,
            index_count: footer_first - index_first,
            footer_crcs,
            parity_crcs,
        })
    }

    /// Writes the trailer into `out`, the trailer's blocks of a file of `layout` of run `run`.
    /// Refuses when `out` is not those blocks or its lists are not the counts it names.
    pub fn write(&self, out: &mut [u8], layout: &Layout, run: FileId) -> Result<(), FormatError> {
        let bs = layout.block_size;
        let body = block::body_len(bs);
        let t = layout.trailer as usize;
        let refused = |why| FormatError::Refused {
            what: "a trailer",
            why,
        };
        if out.len() != t * bs {
            return Err(refused("its blocks are not the layout's"));
        }
        if self.footer_crcs.len() != self.footer_count as usize
            || self.parity_crcs.len() != layout.parity_blocks() as usize
        {
            return Err(refused("its lists are not the counts it names"));
        }
        let lists = TRAILER_FIXED + 4 * (self.footer_crcs.len() + self.parity_crcs.len());
        if lists > t * body {
            return Err(refused("its lists pass its blocks"));
        }
        let mut bytes = Vec::with_capacity(t * body);
        for v in [
            self.footer_first,
            self.footer_count,
            self.index_first,
            self.index_count,
            layout.parity_blocks(),
        ] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        for crc in self.footer_crcs.iter().chain(&self.parity_crcs) {
            bytes.extend_from_slice(&crc.to_le_bytes());
        }
        bytes.resize(t * body, 0);
        for (b, (block, part)) in out.chunks_mut(bs).zip(bytes.chunks(body)).enumerate() {
            block[..HEADER].fill(0);
            block[HEADER..bs - TRAILER].copy_from_slice(part);
            block::seal(
                block,
                run,
                layout.trailer_first() + b as u32,
                BlockKind::Trailer,
                t as u16,
            );
        }
        Ok(())
    }

    /// Reads the trailer from `blocks`, the trailer's blocks of a file of `layout` of run
    /// `run`: each block's frame, its fields against the layout, and zero past its lists.
    pub fn read(blocks: &[u8], layout: &Layout, run: FileId) -> Result<Trailer, FormatError> {
        let bs = layout.block_size;
        let body = block::body_len(bs);
        let damaged = |why| FormatError::Damaged {
            what: "a trailer",
            why,
        };
        if blocks.len() != layout.trailer as usize * bs {
            return Err(damaged("its blocks are not the layout's"));
        }
        let mut bytes = Vec::with_capacity(layout.trailer as usize * body);
        for (b, block) in blocks.chunks(bs).enumerate() {
            let header = block::check(block, run, layout.trailer_first() + b as u32)?;
            if header.kind != BlockKind::Trailer {
                return Err(damaged("a block of it is of another kind"));
            }
            if u32::from(header.count) != layout.trailer {
                return Err(damaged("its blocks do not agree on how many they are"));
            }
            bytes.extend_from_slice(&block[HEADER..bs - TRAILER]);
        }
        let field = |i: usize| get32(&bytes, 4 * i);
        let (footer_first, footer_count, index_first, index_count, parity_count) =
            (field(0), field(1), field(2), field(3), field(4));
        if footer_count == 0
            || u64::from(footer_first) + u64::from(footer_count) != u64::from(layout.content)
        {
            return Err(damaged("its footer does not end the content"));
        }
        if u64::from(index_first) + u64::from(index_count) != u64::from(footer_first) {
            return Err(damaged("its index does not end where the footer begins"));
        }
        if parity_count != layout.parity_blocks() {
            return Err(damaged("its count of parity blocks is not the layout's"));
        }
        let crcs = |from: usize, n: u32| -> Vec<u32> {
            (0..n as usize)
                .map(|i| get32(&bytes, from + 4 * i))
                .collect()
        };
        let lists = TRAILER_FIXED + 4 * (footer_count as usize + parity_count as usize);
        if lists > bytes.len() {
            return Err(damaged("its lists pass its blocks"));
        }
        if bytes[lists..].iter().any(|&b| b != 0) {
            return Err(damaged("bytes past its lists are not zero"));
        }
        Ok(Trailer {
            footer_first,
            footer_count,
            index_first,
            index_count,
            footer_crcs: crcs(TRAILER_FIXED, footer_count),
            parity_crcs: crcs(TRAILER_FIXED + 4 * footer_count as usize, parity_count),
        })
    }

    /// Whether the trailer agrees with the blocks of `image` that are not `damaged`: each
    /// footer block and parity block it lists has the checksum it names, the footer's last
    /// block counts the footer's blocks it names, and the blocks it names as the index are the
    /// index's, the block before them not.
    /// `parity_crcs` are the CRC-32C of the file's parity blocks, in place order, taken as they
    /// were compared, so that none is taken twice.
    fn agrees(
        &self,
        image: &[u8],
        layout: &Layout,
        run: FileId,
        damaged: &[u32],
        parity_crcs: &[u32],
    ) -> bool {
        let bs = layout.block_size;
        let sound = |s: u32| damaged.binary_search(&s).is_err();
        let header = |s: u32| block::check(block_at(image, bs, s), run, s).ok();
        let footer_ok = (self.footer_first..layout.content)
            .zip(&self.footer_crcs)
            .all(|(s, &crc)| {
                !sound(s)
                    || header(s).is_some_and(|h| {
                        h.kind == BlockKind::Footer
                            && u32::from(h.count) == self.footer_count
                            && block::trailer_crc(block_at(image, bs, s)) == crc
                    })
            });
        let parity_ok = (layout.content..layout.trailer_first())
            .zip(self.parity_crcs.iter().zip(parity_crcs))
            .all(|(s, (listed, taken))| !sound(s) || listed == taken);
        let is_index = |s: u32| header(s).is_some_and(|h| h.kind == BlockKind::Index);
        let before = self.index_first.checked_sub(1);
        let index_ok = (self.index_first..self.footer_first).all(|s| !sound(s) || is_index(s))
            && before.is_none_or(|s| !sound(s) || !is_index(s));
        footer_ok && parity_ok && index_ok
    }
}

/// Writes the trailer of `image`, the whole file of run `run` with its content and its parity
/// written ([`compute`]), from its blocks' frames ([`Trailer::of_image`]).
pub fn write_trailer(image: &mut [u8], layout: &Layout, run: FileId) -> Result<(), FormatError> {
    let trailer = Trailer::of_image(image, layout, run)?;
    let bs = layout.block_size;
    let at = layout.trailer_first() as usize * bs;
    trailer.write(
        &mut image[at..at + layout.trailer as usize * bs],
        layout,
        run,
    )
}

fn block_at(image: &[u8], bs: usize, slot: u32) -> &[u8] {
    let at = slot as usize * bs;
    &image[at..at + bs]
}

/// XORs `src` into `dst`, of the same length: 64 bytes at a time, as four 128-bit words, which
/// the compiler makes vector instructions of, and what is left of less than 64 bytes by words
/// of 8 and then bytes.
///
/// # Panics
///
/// If the two are not of the same length.
pub fn xor_into(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len(), "XOR of two lengths");
    let (d, d_rest) = dst.as_chunks_mut::<64>();
    let (s, s_rest) = src.as_chunks::<64>();
    for (d, s) in d.iter_mut().zip(s) {
        let (d, s) = (d.as_chunks_mut::<16>().0, s.as_chunks::<16>().0);
        for (d, s) in d.iter_mut().zip(s) {
            *d = (u128::from_ne_bytes(*d) ^ u128::from_ne_bytes(*s)).to_ne_bytes();
        }
    }
    let (d, d_rest) = d_rest.as_chunks_mut::<8>();
    let (s, s_rest) = s_rest.as_chunks::<8>();
    for (d, s) in d.iter_mut().zip(s) {
        *d = (u64::from_ne_bytes(*d) ^ u64::from_ne_bytes(*s)).to_ne_bytes();
    }
    for (d, s) in d_rest.iter_mut().zip(s_rest) {
        *d ^= s;
    }
}

/// Multiplies every byte of `buf` by 2 in GF(2^8), polynomial 0x11D.
pub(crate) fn times_two(buf: &mut [u8]) {
    let (chunks, rest) = buf.as_chunks_mut::<8>();
    for c in chunks {
        let v = u64::from_ne_bytes(*c);
        let high = v & 0x8080_8080_8080_8080;
        *c = (((v & 0x7f7f_7f7f_7f7f_7f7f) << 1) ^ ((high >> 7) * 0x1d)).to_ne_bytes();
    }
    for b in rest {
        *b = gf_mul(*b, 2);
    }
}

const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const TABLES: ([u8; 512], [u8; 256]) = gf_tables();

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let (exp, log) = &TABLES;
    exp[usize::from(log[usize::from(a)]) + usize::from(log[usize::from(b)])]
}

/// 2^n in GF(2^8).
fn gf_pow2(n: u32) -> u8 {
    TABLES.0[(n % 255) as usize]
}

fn gf_inv(a: u8) -> u8 {
    let (exp, log) = &TABLES;
    exp[(255 - usize::from(log[usize::from(a)])) % 255]
}

/// Multiplies every byte of `buf` by `c`, through a table of 256.
fn scale(buf: &mut [u8], c: u8) {
    let table: [u8; 256] = std::array::from_fn(|x| gf_mul(x as u8, c));
    for b in buf {
        *b = table[usize::from(*b)];
    }
}

/// P, and Q when the file has it, of group `group`, from the content blocks of `image`.
fn group_parity(image: &[u8], layout: &Layout, group: u32) -> (Vec<u8>, Option<Vec<u8>>) {
    let bs = layout.block_size;
    let mut p = vec![0u8; bs];
    let mut q = (layout.parity == Parity::FourteenPlusTwo).then(|| vec![0u8; bs]);
    sum_groups(image, layout, group, 1, &mut p, q.as_deref_mut(), |_, _| {});
    (p, q)
}

/// How many groups are summed in one pass: in each row of the groups their blocks lie side by
/// side, so the file is read in stretches of that many blocks, and their sums, P and Q, take
/// about 256 KiB, which a processor's second-level cache holds.
fn groups_at_once(layout: &Layout) -> u32 {
    let sums = layout.parity.parity_blocks() as usize * layout.block_size;
    ((256 << 10) / sums).max(1) as u32
}

/// Sums the `count` groups from group `first` of `image` into `p`, a block for each, and into
/// `q` as well when the file has Q, in one pass over their content blocks: each is handed to
/// `visit` with its place and then summed, into P and into Q, while it is in cache. The rows of
/// the groups are taken from the last, and in each row the groups' blocks, side by side, in
/// order, so each group's blocks come from its last, as Q's sum by Horner's rule asks.
fn sum_groups(
    image: &[u8],
    layout: &Layout,
    first: u32,
    count: u32,
    p: &mut [u8],
    mut q: Option<&mut [u8]>,
    mut visit: impl FnMut(u32, &[u8]),
) {
    let bs = layout.block_size;
    p.fill(0);
    if let Some(q) = q.as_deref_mut() {
        q.fill(0);
    }
    // The first group has the most rows: a group's last row is shorter by the ones after it.
    let rows = (layout.content - first).div_ceil(layout.groups);
    for row in (0..rows).rev() {
        let start = first + row * layout.groups;
        for s in start..(start + count).min(layout.content) {
            let at = (s - start) as usize * bs;
            let b = block_at(image, bs, s);
            visit(s, b);
            xor_into(&mut p[at..at + bs], b);
            if let Some(q) = q.as_deref_mut() {
                let q = &mut q[at..at + bs];
                times_two(q);
                xor_into(q, b);
            }
        }
    }
}

/// Writes the parity blocks of `image`, a whole file whose content blocks are written; its
/// trailer, which lists them, is written after ([`write_trailer`]).
pub fn compute(image: &mut [u8], layout: &Layout) {
    fill_parity(image, layout, None);
}

/// Writes the parity blocks of `image`, as [`compute`] does, and when `crcs` is given sets each
/// of its places, in place order, to the CRC-32C of the parity block made there, taken while
/// the block is in cache, for the trailer.
fn fill_parity(image: &mut [u8], layout: &Layout, mut crcs: Option<&mut [u32]>) {
    let bs = layout.block_size;
    let most = groups_at_once(layout);
    let mut p = vec![0u8; most as usize * bs];
    let mut q = (layout.parity == Parity::FourteenPlusTwo).then(|| p.clone());
    let mut first = 0;
    while first < layout.groups {
        let count = most.min(layout.groups - first);
        let n = count as usize * bs;
        let q_n = q.as_deref_mut().map(|q| &mut q[..n]);
        sum_groups(image, layout, first, count, &mut p[..n], q_n, |_, _| {});
        for i in 0..count as usize {
            let (ps, qs) = layout.parity_of(first + i as u32);
            let sum_p = &p[i * bs..(i + 1) * bs];
            let sum_q = q.as_deref().map(|q| &q[i * bs..(i + 1) * bs]);
            for (s, sum) in std::iter::once((ps, sum_p)).chain(qs.zip(sum_q)) {
                if let Some(crcs) = crcs.as_deref_mut() {
                    crcs[(s - layout.content) as usize] = parity_crc(sum);
                }
                image[s as usize * bs..(s as usize + 1) * bs].copy_from_slice(sum);
            }
        }
        first += count;
    }
}

/// Writes the parity blocks of `image`, a whole file whose content blocks are written, and its
/// trailer: [`compute`] and then [`write_trailer`], with each parity block's CRC-32C taken as
/// the block is made rather than read again.
pub(crate) fn finish_file(
    image: &mut [u8],
    layout: &Layout,
    run: FileId,
) -> Result<(), FormatError> {
    let mut crcs = vec![0u32; layout.parity_blocks() as usize];
    fill_parity(image, layout, Some(&mut crcs));
    let trailer = Trailer::of_frames(image, layout, run, Some(crcs))?;
    let bs = layout.block_size;
    let at = layout.trailer_first() as usize * bs;
    trailer.write(
        &mut image[at..at + layout.trailer as usize * bs],
        layout,
        run,
    )
}

/// The groups whose parity blocks are not what the content gives: what the scrub finds of
/// damage the frames of the blocks do not show, a parity block's own.
pub fn mismatched(image: &[u8], layout: &Layout) -> Vec<u32> {
    let bs = layout.block_size;
    (0..layout.groups)
        .filter(|&g| {
            let (p, q) = group_parity(image, layout, g);
            let (ps, qs) = layout.parity_of(g);
            block_at(image, bs, ps) != p.as_slice()
                || qs
                    .zip(q)
                    .is_some_and(|(qs, q)| block_at(image, bs, qs) != q.as_slice())
        })
        .collect()
}

/// The damaged blocks of `image`, the whole file of run `run`: each content block whose frame
/// fails its check ([`block::check`]: checksum, version, kind, id and number), then each
/// parity block that its group, its content whole, does not give, or, in a group whose content
/// is not whole, whose CRC-32C is not the one a trailer sound in its frames and fields lists;
/// then the trailer's blocks, all of them, when the trailer fails its own check or names a
/// checksum or a place that a sound block does not have. Found from the file alone, its footer
/// unread.
///
/// One pass over the file: each content block is checked and folded into its group's parity
/// while it is in cache, and each parity block is compared and its CRC-32C taken while it is.
pub fn find_damage(image: &[u8], layout: &Layout, run: FileId) -> Vec<u32> {
    let bs = layout.block_size;
    let first = layout.trailer_first() as usize * bs;
    let trailer = Trailer::read(
        &image[first..first + layout.trailer as usize * bs],
        layout,
        run,
    )
    .ok();
    let mut out = Vec::new();
    let mut parity_crcs = vec![0u32; layout.parity_blocks() as usize];
    let most = groups_at_once(layout);
    let mut p = vec![0u8; most as usize * bs];
    let mut q = (layout.parity == Parity::FourteenPlusTwo).then(|| p.clone());
    let mut whole = vec![true; most as usize];
    let mut first = 0;
    while first < layout.groups {
        let count = most.min(layout.groups - first);
        let n = count as usize * bs;
        whole.fill(true);
        let q_n = q.as_deref_mut().map(|q| &mut q[..n]);
        sum_groups(image, layout, first, count, &mut p[..n], q_n, |s, b| {
            if block::check(b, run, s).is_err() {
                out.push(s);
                whole[(layout.group_of(s) - first) as usize] = false;
            }
        });
        for (i, &whole) in whole[..count as usize].iter().enumerate() {
            let (ps, qs) = layout.parity_of(first + i as u32);
            let sum_p = &p[i * bs..(i + 1) * bs];
            let sum_q = q.as_deref().map(|q| &q[i * bs..(i + 1) * bs]);
            for (s, sum) in std::iter::once((ps, sum_p)).chain(qs.zip(sum_q)) {
                let b = block_at(image, bs, s);
                let crc = parity_crc(b);
                parity_crcs[(s - layout.content) as usize] = crc;
                // A group whose content is not whole cannot check its parity; the trailer's
                // list can.
                let damaged = match (&trailer, whole) {
                    (_, true) => b != sum,
                    (Some(t), false) => crc != t.parity_crcs[(s - layout.content) as usize],
                    (None, false) => false,
                };
                if damaged {
                    out.push(s);
                }
            }
        }
        first += count;
    }
    out.sort_unstable();
    if !trailer.is_some_and(|t| t.agrees(image, layout, run, &out, &parity_crcs)) {
        out.extend(layout.trailer_first()..layout.blocks());
    }
    out
}

/// The read-back's check of `image`, a file of run `run` written and read back whole before it
/// is renamed in: every content block's frame, every parity block against the parity its
/// content gives, and the trailer against the footer blocks read and that parity, so that a
/// file whose trailer lists a place or a checksum wrongly is refused, however sound its frame.
pub fn check_written(image: &[u8], layout: &Layout, run: FileId) -> Result<(), FormatError> {
    if image.len() as u64 != layout.file_len() {
        return Err(FormatError::Damaged {
            what: "a run file read back",
            why: "its length is not its layout's",
        });
    }
    let found = find_damage(image, layout, run);
    let why = match found.first() {
        None => return Ok(()),
        Some(&s) if s < layout.content => "a block's frame fails its check",
        Some(&s) if s < layout.trailer_first() => "a parity block is not what its group gives",
        Some(_) => "its trailer is not what its content and its parity give",
    };
    Err(FormatError::Damaged {
        what: "a run file read back",
        why,
    })
}

/// Rebuilds the blocks `damaged` of `image`, the whole file `file`, from its parity, and its
/// trailer, when one of its blocks is among them, in place from the content: its places from
/// the length, the footer blocks' checksums from their frames and the parity blocks' from the
/// parity computed again.
/// Refuses, changing nothing, when a group has more damaged blocks than its parity rebuilds,
/// naming the file and the group. A trailer is written again only from a content whose footer
/// frames are sound; when they are not, that is refused after the groups are rebuilt.
pub fn rebuild(
    image: &mut [u8],
    layout: &Layout,
    file: FileId,
    damaged: &[u32],
) -> Result<(), FormatError> {
    if image.len() as u64 != layout.file_len() {
        return Err(FormatError::Damaged {
            what: "a run file",
            why: "its length is not its layout's",
        });
    }
    let mut by_group: std::collections::BTreeMap<u32, Vec<u32>> = Default::default();
    let mut trailer = false;
    for &s in damaged {
        if s >= layout.blocks() {
            return Err(FormatError::OutOfRange {
                what: "damaged block",
                value: s.into(),
                least: 0,
                most: u64::from(layout.blocks()) - 1,
            });
        }
        if layout.is_trailer(s) {
            trailer = true;
            continue;
        }
        let list = by_group.entry(layout.group_of(s)).or_default();
        if !list.contains(&s) {
            list.push(s);
        }
    }
    for (&group, list) in &mut by_group {
        list.sort_unstable();
        if list.len() > layout.parity.parity_blocks() as usize {
            return Err(FormatError::Unrepairable {
                file: file.get(),
                group,
                damaged: list.clone(),
            });
        }
    }
    for (&group, list) in &by_group {
        rebuild_group(image, layout, group, list);
    }
    if trailer {
        // Everything a trailer holds follows from the content: the places from the length, the
        // footer blocks' checksums from their frames, the parity blocks' from the parity
        // computed again rather than as read.
        let mut t = Trailer::of_image(image, layout, file)?;
        for g in 0..layout.groups {
            let (p, q) = group_parity(image, layout, g);
            let (ps, qs) = layout.parity_of(g);
            t.parity_crcs[(ps - layout.content) as usize] = parity_crc(&p);
            if let (Some(qs), Some(q)) = (qs, q) {
                t.parity_crcs[(qs - layout.content) as usize] = parity_crc(&q);
            }
        }
        let at = layout.trailer_first() as usize * layout.block_size;
        t.write(&mut image[at..], layout, file)?;
    }
    Ok(())
}

fn rebuild_group(image: &mut [u8], layout: &Layout, group: u32, lost: &[u32]) {
    let bs = layout.block_size;
    let members: Vec<u32> = layout.content_of(group).collect();
    let (ps, qs) = layout.parity_of(group);
    let lost_content: Vec<usize> = members
        .iter()
        .enumerate()
        .filter(|(_, s)| lost.contains(s))
        .map(|(i, _)| i)
        .collect();
    let p_lost = lost.contains(&ps);
    let q_lost = qs.is_some_and(|q| lost.contains(&q));
    let put = |image: &mut [u8], slot: u32, bytes: &[u8]| {
        image[slot as usize * bs..(slot as usize + 1) * bs].copy_from_slice(bytes);
    };
    // The XOR, and the Q sum, of the content blocks that are sound.
    let sums = |image: &[u8]| {
        let mut p = vec![0u8; bs];
        let mut q = vec![0u8; bs];
        for (i, &s) in members.iter().enumerate().rev() {
            if qs.is_some() {
                times_two(&mut q);
            }
            if !lost_content.contains(&i) {
                xor_into(&mut p, block_at(image, bs, s));
                if qs.is_some() {
                    xor_into(&mut q, block_at(image, bs, s));
                }
            }
        }
        (p, q)
    };
    match lost_content.as_slice() {
        [] => {}
        [x] if !p_lost => {
            let (mut d, _) = sums(image);
            xor_into(&mut d, block_at(image, bs, ps));
            put(image, members[*x], &d);
        }
        [x] => {
            // P is lost too: the block comes from Q alone.
            let (_, mut d) = sums(image);
            xor_into(&mut d, block_at(image, bs, qs.expect("two parity blocks")));
            scale(&mut d, gf_inv(gf_pow2(*x as u32)));
            put(image, members[*x], &d);
        }
        [x, y] => {
            let (mut pxy, mut qxy) = sums(image);
            xor_into(&mut pxy, block_at(image, bs, ps));
            xor_into(
                &mut qxy,
                block_at(image, bs, qs.expect("two parity blocks")),
            );
            // Dx = A Pxy + B Qxy, with A = 2^(y-x) / (2^(y-x) + 1), B = 2^-x / (2^(y-x) + 1).
            let (x, y) = (*x as u32, *y as u32);
            let g = gf_pow2(y - x);
            let denom = gf_inv(g ^ 1);
            let a = gf_mul(g, denom);
            let b = gf_mul(gf_inv(gf_pow2(x)), denom);
            let mut dx = pxy.clone();
            scale(&mut dx, a);
            scale(&mut qxy, b);
            xor_into(&mut dx, &qxy);
            let mut dy = pxy;
            xor_into(&mut dy, &dx);
            put(image, members[x as usize], &dx);
            put(image, members[y as usize], &dy);
        }
        _ => unreachable!("more lost than the parity rebuilds was refused"),
    }
    if p_lost || q_lost {
        let (p, q) = group_parity(image, layout, group);
        if p_lost {
            put(image, ps, &p);
        }
        if let (true, Some(qs), Some(q)) = (q_lost, qs, q) {
            put(image, qs, &q);
        }
    }
}
