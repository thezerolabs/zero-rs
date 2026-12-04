//! The frame of every block, data blocks, large entries, blocks of range deletions and index
//! blocks.

use zero_rs_state::block::{
    self, BlockKind, DataBlock, DataBlockBuilder, Entry, HEADER, Op, RangeBlock, RangeBlockBuilder,
    TRAILER,
};
use zero_rs_state::format::{FileId, FormatError, KEY_MAX};
use zero_rs_state::index::{BlockEntry, DirEntry, IndexBlock, IndexBlockBuilder, PartEntry};

const BS: usize = 16 * 1024;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn run() -> FileId {
    FileId::new(9, 2, 17).unwrap()
}

fn other_run() -> FileId {
    FileId::new(9, 2, 18).unwrap()
}

/// Sorted distinct keys of table 1, with values of random lengths up to `value_max`.
fn entries(rng: &mut Rng, n: usize, value_max: usize) -> Vec<(Op, Vec<u8>, Vec<u8>)> {
    let mut keys: Vec<Vec<u8>> = (0..n)
        .map(|_| {
            let mut k = vec![0, 1];
            let len = 1 + rng.below(40);
            k.extend(rng.bytes(len));
            k
        })
        .collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .map(|k| {
            let op = match rng.below(3) {
                0 => Op::Put,
                1 => Op::Delete,
                _ => Op::Add,
            };
            let value = if op == Op::Delete {
                Vec::new()
            } else {
                let len = rng.below(value_max + 1);
                rng.bytes(len)
            };
            (op, k, value)
        })
        .collect()
}

/// Packs entries into data blocks from place 0, as a writer would.
fn pack(entries: &[(Op, Vec<u8>, Vec<u8>)]) -> (Vec<Vec<u8>>, Vec<u32>) {
    let mut blocks = Vec::new();
    let mut crcs = Vec::new();
    let mut builder = DataBlockBuilder::new(BS);
    let mut block = vec![0u8; BS];
    for (op, key, value) in entries {
        if !builder.add(&mut block, *op, key, value) {
            let slot = blocks.len() as u32;
            crcs.push(builder.finish(&mut block, run(), slot));
            blocks.push(std::mem::replace(&mut block, vec![0u8; BS]));
            assert!(builder.add(&mut block, *op, key, value));
        }
    }
    if !builder.is_empty() {
        let slot = blocks.len() as u32;
        crcs.push(builder.finish(&mut block, run(), slot));
        blocks.push(block);
    }
    (blocks, crcs)
}

#[test]
fn data_blocks_round_trip_in_key_order() {
    let mut rng = Rng(1);
    let all = entries(&mut rng, 20_000, 300);
    let (blocks, crcs) = pack(&all);
    assert!(blocks.len() > 50, "{} blocks", blocks.len());
    let mut back = Vec::new();
    for (slot, block) in blocks.iter().enumerate() {
        assert_eq!(block::trailer_crc(block), crcs[slot]);
        let header = block::check(block, run(), slot as u32).unwrap();
        assert_eq!(header.kind, BlockKind::Data);
        assert_eq!(header.run, run().get());
        let data = DataBlock::parse(block, run(), slot as u32).unwrap();
        assert_eq!(usize::from(header.count), data.len());
        for e in data.iter() {
            back.push((e.op, e.key.to_vec(), e.value.to_vec()));
        }
        // Every key of the block is found, and keys between them are not.
        for i in 0..data.len() {
            let e = data.entry(i);
            assert_eq!(data.get(e.key), Some(e));
            assert_eq!(data.lower_bound(e.key), i);
            let mut before = e.key.to_vec();
            before.push(0);
            assert_eq!(data.lower_bound(&before), i + 1);
            if i + 1 < data.len() && before != data.entry(i + 1).key {
                assert_eq!(data.get(&before), None);
            }
        }
        assert_eq!(data.lower_bound(&[0]), 0);
        assert_eq!(data.lower_bound(&[0xff; 3]), data.len());
    }
    assert_eq!(back, all);
}

#[test]
fn a_block_in_the_wrong_place_is_found_by_its_id_and_number() {
    let mut rng = Rng(2);
    let all = entries(&mut rng, 3_000, 100);
    let (blocks, _) = pack(&all);
    let block = &blocks[3];
    block::check(block, run(), 3).unwrap();
    // A good block read from another place of its file.
    assert_eq!(
        block::check(block, run(), 4).unwrap_err(),
        FormatError::Misplaced {
            file: run().get(),
            slot: 4,
            found_file: run().get(),
            found_slot: 3,
        }
    );
    // A good block of another file.
    assert_eq!(
        block::check(block, other_run(), 3).unwrap_err(),
        FormatError::Misplaced {
            file: other_run().get(),
            slot: 3,
            found_file: run().get(),
            found_slot: 3,
        }
    );
    assert!(matches!(
        DataBlock::parse(block, run(), 2),
        Err(FormatError::Misplaced { .. })
    ));
    let message = block::check(block, run(), 4).unwrap_err().to_string();
    assert!(
        message.contains("block 4") && message.contains("block 3"),
        "{message}"
    );
    // Any one bit flipped anywhere fails its checksum.
    for at in (0..BS)
        .step_by(97)
        .chain([0, 8, 12, 13, 14, BS - 5, BS - 4, BS - 1])
    {
        let mut bad = block.clone();
        bad[at] ^= 1 << (at % 8);
        assert!(
            matches!(
                block::check(&bad, run(), 3),
                Err(FormatError::Damaged { .. })
            ),
            "a flip at {at}"
        );
    }
    // A block of the wrong size, a kind or version this format does not write.
    assert!(block::check(&block[..BS - 1], run(), 3).is_err());
    assert!(block::check(&[], run(), 3).is_err());
    for (at, value) in [(12, 0u8), (12, 9), (13, 0), (13, 2)] {
        let mut bad = block.clone();
        bad[at] = value;
        let crc = zr_base::crc32c(&bad[..BS - TRAILER]);
        bad[BS - TRAILER..].copy_from_slice(&crc.to_le_bytes());
        assert!(block::check(&bad, run(), 3).is_err(), "byte {at} = {value}");
    }
}

/// Seals `body` as a block of `kind`, with a valid checksum, whatever its bytes.
fn sealed(body: &[u8], kind: BlockKind, count: u16) -> Vec<u8> {
    let mut block = vec![0u8; BS];
    let n = body.len().min(BS - HEADER - TRAILER);
    block[HEADER..HEADER + n].copy_from_slice(&body[..n]);
    block::seal(&mut block, run(), 0, kind, count);
    block
}

#[test]
fn blocks_that_pass_their_checksum_but_break_their_rules_are_refused() {
    let mut rng = Rng(3);
    let all = entries(&mut rng, 400, 20);
    let (blocks, _) = pack(&all[..50]);
    let good = &blocks[0];
    let count = u16::from_le_bytes([good[14], good[15]]);
    let reseal = |mut b: Vec<u8>, count: u16| {
        block::seal(&mut b, run(), 0, BlockKind::Data, count);
        b
    };
    // The same bytes with one entry more or fewer counted.
    assert!(DataBlock::parse(&reseal(good.clone(), count + 1), run(), 0).is_err());
    assert!(DataBlock::parse(&reseal(good.clone(), count - 1), run(), 0).is_err());
    assert!(DataBlock::parse(&reseal(good.clone(), 0), run(), 0).is_err());
    // Two entries swapped: keys out of order.
    let mut swapped = all[..50].to_vec();
    swapped.swap(3, 4);
    let mut builder = DataBlockBuilder::new(BS);
    let mut b = vec![0u8; BS];
    for (op, k, v) in &swapped {
        assert!(builder.add(&mut b, *op, k, v));
    }
    builder.finish(&mut b, run(), 0);
    assert!(DataBlock::parse(&b, run(), 0).is_err());
    // A key twice.
    let mut twice = all[..50].to_vec();
    twice[4].1 = twice[3].1.clone();
    let mut builder = DataBlockBuilder::new(BS);
    let mut b = vec![0u8; BS];
    for (op, k, v) in &twice {
        assert!(builder.add(&mut b, *op, k, v));
    }
    builder.finish(&mut b, run(), 0);
    assert!(DataBlock::parse(&b, run(), 0).is_err());
    // A byte left in the gap between the entries and their offsets.
    let mut gap = good.clone();
    gap[BS / 2] = 1;
    assert!(DataBlock::parse(&reseal(gap, count), run(), 0).is_err());
    // A data block read as a block of ranges, and the other way.
    assert!(RangeBlock::parse(good, run(), 0).is_err());
}

/// Rebuilds a data block from its entries, as the writer would have.
fn rebuilt(data: &DataBlock<'_>) -> Vec<u8> {
    let mut builder = DataBlockBuilder::new(BS);
    let mut b = vec![0u8; BS];
    for e in data.iter() {
        assert!(builder.add(&mut b, e.op, e.key, e.value));
    }
    builder.finish(&mut b, run(), 0);
    b
}

#[test]
fn damaged_data_blocks_never_panic_and_only_the_one_encoding_reads() {
    // What the fuzz target of data blocks checks, from a fixed seed: whatever the bytes, with a
    // checksum that passes, a block is refused or read, and a block read is the one its entries
    // write.
    let mut rng = Rng(4);
    let all = entries(&mut rng, 2_000, 60);
    let (blocks, _) = pack(&all);
    let mut read = 0;
    for round in 0..20_000 {
        let mut b = blocks[round % blocks.len()].clone();
        let count = u16::from_le_bytes([b[14], b[15]]);
        // Damage a few bytes of the body, or its count.
        for _ in 0..1 + rng.below(3) {
            let at = HEADER + rng.below(BS - HEADER - TRAILER);
            b[at] = rng.next() as u8;
        }
        let count = match rng.below(4) {
            0 => rng.next() as u16,
            _ => count,
        };
        block::seal(&mut b, run(), 0, BlockKind::Data, count);
        if let Ok(data) = DataBlock::parse(&b, run(), 0) {
            read += 1;
            assert_eq!(rebuilt(&data), b);
            for e in data.iter() {
                assert_eq!(data.get(e.key), Some(e));
            }
        }
    }
    assert!(read > 0);
    for _ in 0..5_000 {
        let len = rng.below(BS);
        let body = rng.bytes(len);
        let b = sealed(&body, BlockKind::Data, rng.next() as u16);
        if let Ok(data) = DataBlock::parse(&b, run(), 0) {
            assert_eq!(rebuilt(&data), b);
        }
    }
}

#[test]
fn entries_too_large_for_a_block_have_blocks_of_their_own() {
    let body = BS - HEADER - TRAILER;
    // The largest value that fits an empty block with a key of 10 bytes, and one more.
    let fits = body - 5 - 10 - 2;
    assert!(block::fits_a_block(BS, 10, fits));
    assert!(!block::fits_a_block(BS, 10, fits + 1));
    assert!(!block::fits_a_block(BS, KEY_MAX + 1, 0));
    let mut rng = Rng(5);
    for value_len in [fits + 1, body, body * 3 - 17, body * 3, 1 << 20] {
        let key = {
            let mut k = vec![0, 3];
            k.extend(rng.bytes(30));
            k
        };
        let value = rng.bytes(value_len);
        let n = block::large_blocks(BS, key.len(), value.len());
        assert_eq!(n, (7 + key.len() + value_len).div_ceil(body));
        let mut blocks = vec![0u8; n * BS];
        let mut crcs = Vec::new();
        let entry = Entry {
            op: Op::Put,
            key: &key,
            value: &value,
        };
        block::write_large(&mut blocks, BS, run(), 40, entry, &mut crcs);
        assert_eq!(crcs.len(), n);
        for (i, chunk) in blocks.chunks(BS).enumerate() {
            let header = block::check(chunk, run(), 40 + i as u32).unwrap();
            let kind = if i == 0 {
                BlockKind::Large
            } else {
                BlockKind::LargeNext
            };
            assert_eq!(header.kind, kind);
            assert_eq!(block::trailer_crc(chunk), crcs[i]);
        }
        assert_eq!(block::large_key(&blocks[..BS]).unwrap(), &key[..]);
        let back = block::read_large(&blocks, BS, run(), 40).unwrap();
        assert_eq!(
            (back.op, back.key, back.value),
            (Op::Put, key.clone(), value)
        );
        // Read at another place, short a block, or damaged in its last block.
        assert!(block::read_large(&blocks, BS, run(), 41).is_err());
        assert!(block::read_large(&blocks[..(n - 1) * BS], BS, run(), 40).is_err());
        let mut bad = blocks.clone();
        bad[n * BS - 100] ^= 4;
        assert!(block::read_large(&bad, BS, run(), 40).is_err());
    }
    // A value that fits a data block is refused as a large entry's.
    let mut first = vec![0u8; BS];
    let small = [1u8; 4];
    let body_bytes = [
        &[1u8][..],
        &5u16.to_le_bytes(),
        &4u32.to_le_bytes(),
        b"\0\x01key",
        &small,
    ]
    .concat();
    first[HEADER..HEADER + body_bytes.len()].copy_from_slice(&body_bytes);
    block::seal(&mut first, run(), 0, BlockKind::Large, 0);
    assert!(block::read_large(&first, BS, run(), 0).is_err());
}

#[test]
fn blocks_of_range_deletions_round_trip() {
    let mut rng = Rng(6);
    let mut bounds: Vec<Vec<u8>> = (0..4_000)
        .map(|_| {
            let mut k = vec![0, 2];
            let len = 1 + rng.below(24);
            k.extend(rng.bytes(len));
            k
        })
        .collect();
    bounds.sort();
    bounds.dedup();
    let ranges: Vec<(Vec<u8>, Vec<u8>)> = bounds
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[a, b]| (a.clone(), b.clone()))
        .collect();
    let mut builder = RangeBlockBuilder::new(BS);
    let mut block = vec![0u8; BS];
    let mut blocks = Vec::new();
    for (s, e) in &ranges {
        if !builder.add(&mut block, s, e) {
            let slot = 100 + blocks.len() as u32;
            builder.finish(&mut block, run(), slot);
            blocks.push(std::mem::replace(&mut block, vec![0u8; BS]));
            assert!(builder.add(&mut block, s, e));
        }
    }
    let slot = 100 + blocks.len() as u32;
    builder.finish(&mut block, run(), slot);
    blocks.push(block);
    assert!(blocks.len() > 1);
    let mut back = Vec::new();
    for (i, b) in blocks.iter().enumerate() {
        let rb = RangeBlock::parse(b, run(), 100 + i as u32).unwrap();
        back.extend(rb.iter().map(|(s, e)| (s.to_vec(), e.to_vec())));
        assert!(DataBlock::parse(b, run(), 100 + i as u32).is_err());
    }
    assert_eq!(back, ranges);
    // An empty range, one backwards, and two that touch are refused.
    for (a, b) in [(&b"\0\x02b"[..], &b"\0\x02b"[..]), (b"\0\x02c", b"\0\x02b")] {
        let mut builder = RangeBlockBuilder::new(BS);
        let mut block = vec![0u8; BS];
        assert!(builder.add(&mut block, a, b));
        builder.finish(&mut block, run(), 0);
        assert!(RangeBlock::parse(&block, run(), 0).is_err());
    }
    let mut builder = RangeBlockBuilder::new(BS);
    let mut block = vec![0u8; BS];
    assert!(builder.add(&mut block, b"\0\x02a", b"\0\x02c"));
    assert!(builder.add(&mut block, b"\0\x02c", b"\0\x02d"));
    builder.finish(&mut block, run(), 0);
    assert!(RangeBlock::parse(&block, run(), 0).is_err());
    // Damaged bytes with a checksum that passes never panic; a block read is its own encoding.
    for _ in 0..20_000 {
        let mut b = blocks[0].clone();
        let at = HEADER + rng.below(BS - HEADER - TRAILER);
        b[at] = rng.next() as u8;
        let count = if rng.below(4) == 0 {
            rng.next() as u16
        } else {
            u16::from_le_bytes([b[14], b[15]])
        };
        block::seal(&mut b, run(), 0, BlockKind::Ranges, count);
        if let Ok(rb) = RangeBlock::parse(&b, run(), 0) {
            let mut builder = RangeBlockBuilder::new(BS);
            let mut again = vec![0u8; BS];
            for (s, e) in rb.iter() {
                assert!(builder.add(&mut again, s, e));
            }
            builder.finish(&mut again, run(), 0);
            assert_eq!(again, b);
        }
    }
}

#[test]
fn index_blocks_name_each_block_of_data_with_its_checksum() {
    let mut rng = Rng(7);
    let all = entries(&mut rng, 30_000, 200);
    let (blocks, crcs) = pack(&all);
    let mut builder = IndexBlockBuilder::new(BS);
    let mut index = Vec::new();
    let mut block = vec![0u8; BS];
    let first = blocks.len() as u32;
    let mut dir = Vec::new();
    let mut entries_in = 0;
    let mut last_key = Vec::new();
    for (slot, b) in blocks.iter().enumerate() {
        let data = DataBlock::parse(b, run(), slot as u32).unwrap();
        let key = data.entry(data.len() - 1).key.to_vec();
        let entry = BlockEntry {
            slot: slot as u32,
            crc: crcs[slot],
            kind: BlockKind::Data,
            last_key: &key,
        };
        if !builder.add(&mut block, entry) {
            let at = first + index.len() as u32;
            let crc = builder.finish(&mut block, run(), at);
            dir.push(DirEntry {
                slot: at,
                crc,
                entries: entries_in,
                last_key: last_key.clone(),
            });
            index.push(std::mem::replace(&mut block, vec![0u8; BS]));
            entries_in = 0;
            assert!(builder.add(&mut block, entry));
        }
        entries_in += 1;
        last_key = key;
    }
    let at = first + index.len() as u32;
    let crc = builder.finish(&mut block, run(), at);
    dir.push(DirEntry {
        slot: at,
        crc,
        entries: entries_in,
        last_key: last_key.clone(),
    });
    index.push(block);
    // Every key is found through the index, in the block that holds it.
    for (op, key, value) in all.iter().step_by(7) {
        let i = dir.partition_point(|d| d.last_key.as_slice() < key.as_slice());
        let ib = IndexBlock::parse(&index[i], run(), dir[i].slot).unwrap();
        assert_eq!(ib.len(), dir[i].entries as usize);
        assert_eq!(block::trailer_crc(&index[i]), dir[i].crc);
        let e = ib.find(key).unwrap();
        let data = DataBlock::parse(&blocks[e.slot as usize], run(), e.slot).unwrap();
        assert_eq!(block::trailer_crc(&blocks[e.slot as usize]), e.crc);
        let got = data.get(key).unwrap();
        assert_eq!((got.op, got.value), (*op, value.as_slice()));
    }
    // Past the last key, none.
    let last = IndexBlock::parse(index.last().unwrap(), run(), dir.last().unwrap().slot).unwrap();
    assert_eq!(last.find(&[0xff, 0xff]), None);
    // The footer's entries for index blocks and filter parts round trip.
    let part = PartEntry {
        table: 1,
        bits: 16,
        keys: 6_000,
        first_block: 3,
        last_block: 9,
        slot: 77,
        crc: 0xdead_beef,
        first_key: vec![0, 1, 2],
        last_key: vec![0, 1, 9, 9],
    };
    let mut bytes = Vec::new();
    part.encode(&mut bytes);
    dir[0].encode(&mut bytes);
    assert_eq!(
        bytes.len(),
        24 + (2 + 3) + (2 + 4) + 12 + 2 + dir[0].last_key.len()
    );
    // Entries that do not name consecutive places, or keys out of order, are refused.
    let mut builder = IndexBlockBuilder::new(BS);
    let mut b = vec![0u8; BS];
    for (slot, key) in [(0, &b"\0\x01a"[..]), (2, b"\0\x01b")] {
        let e = BlockEntry {
            slot,
            crc: 0,
            kind: BlockKind::Data,
            last_key: key,
        };
        assert!(builder.add(&mut b, e));
    }
    builder.finish(&mut b, run(), 5);
    assert!(IndexBlock::parse(&b, run(), 5).is_err());
    let mut builder = IndexBlockBuilder::new(BS);
    let mut b = vec![0u8; BS];
    for (slot, key) in [(0, &b"\0\x01b"[..]), (1, b"\0\x01a")] {
        let e = BlockEntry {
            slot,
            crc: 0,
            kind: BlockKind::Data,
            last_key: key,
        };
        assert!(builder.add(&mut b, e));
    }
    builder.finish(&mut b, run(), 5);
    assert!(IndexBlock::parse(&b, run(), 5).is_err());
    // The blocks of one large entry share its key; any other key twice is refused.
    for (kinds, ok) in [
        (
            [BlockKind::Data, BlockKind::Large, BlockKind::LargeNext],
            true,
        ),
        ([BlockKind::Data, BlockKind::Data, BlockKind::Data], false),
        (
            [BlockKind::Data, BlockKind::LargeNext, BlockKind::LargeNext],
            false,
        ),
        (
            [BlockKind::Large, BlockKind::Large, BlockKind::LargeNext],
            false,
        ),
    ] {
        let mut builder = IndexBlockBuilder::new(BS);
        let mut b = vec![0u8; BS];
        let keys: [&[u8]; 3] = [b"\0\x01a", b"\0\x01b", b"\0\x01b"];
        for i in 0..3 {
            let e = BlockEntry {
                slot: 10 + i as u32,
                crc: 0,
                kind: kinds[i],
                last_key: keys[i],
            };
            assert!(builder.add(&mut b, e));
        }
        builder.finish(&mut b, run(), 50);
        assert_eq!(IndexBlock::parse(&b, run(), 50).is_ok(), ok, "{kinds:?}");
    }
    // Damaged bytes with a checksum that passes never panic; a block read is its own encoding.
    for _ in 0..20_000 {
        let mut b = index[0].clone();
        let at = HEADER + rng.below(BS - HEADER - TRAILER);
        b[at] = rng.next() as u8;
        let count = if rng.below(4) == 0 {
            rng.next() as u16
        } else {
            u16::from_le_bytes([b[14], b[15]])
        };
        block::seal(&mut b, run(), first, BlockKind::Index, count);
        if let Ok(ib) = IndexBlock::parse(&b, run(), first) {
            let mut builder = IndexBlockBuilder::new(BS);
            let mut again = vec![0u8; BS];
            for e in ib.iter() {
                assert!(builder.add(&mut again, e));
            }
            builder.finish(&mut again, run(), first);
            assert_eq!(again, b);
        }
    }
}
