//! `fuzz_state_block`: data blocks of a run file and blocks of a large entry,
//! whatever their bytes.
//!
//! The input's first two bytes are a block's count and the rest its body; its
//! checksum is made to pass, so that the bytes reach every other check of the
//! reader. Whatever the bytes, a block is refused or read, never a panic, and
//! a block read is the one its entries write. The same bytes as the blocks of
//! a large entry are read back the same way. The input as a whole block,
//! checksum and all, is also checked.

use zr_state::block::{self, BlockKind, DataBlock, DataBlockBuilder, Entry, HEADER, Op, TRAILER};
use zr_state::format::FileId;

use crate::work::{Linear, counted};

const BS: usize = 4096;

/// Constant allocation ceiling for checking one data block and up to four
/// blocks of a large entry.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 0,
};

fn sealed(body: &[u8], kind: BlockKind, slot: u32, count: u16, run: FileId) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    let n = body.len().min(BS - HEADER - TRAILER);
    b[HEADER..HEADER + n].copy_from_slice(&body[..n]);
    block::seal(&mut b, run, slot, kind, count);
    b
}

/// Runs one `fuzz_state_block` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        let run = FileId::new(1, 0, 0).expect("valid file id");
        let _ = block::check(data, run, 0);
        let Some((count, body)) = data.split_first_chunk::<2>() else {
            return;
        };
        let b = sealed(body, BlockKind::Data, 0, u16::from_le_bytes(*count), run);
        if let Ok(d) = DataBlock::parse(&b, run, 0) {
            let mut builder = DataBlockBuilder::new(BS);
            let mut again = vec![0u8; BS];
            for e in d.iter() {
                assert!(builder.add(&mut again, e.op, e.key, e.value));
                assert_eq!(d.get(e.key), Some(e));
            }
            builder.finish(&mut again, run, 0);
            assert_eq!(again, b);
        }
        // The body as the first block of a large entry, the rest of it as the blocks after.
        let body_len = BS - HEADER - TRAILER;
        let mut blocks = sealed(body, BlockKind::Large, 5, 0, run);
        for (i, chunk) in body.chunks(body_len).skip(1).take(3).enumerate() {
            blocks.extend(sealed(chunk, BlockKind::LargeNext, 6 + i as u32, 0, run));
        }
        if let Ok(large) = block::read_large(&blocks, BS, run, 5) {
            let n = block::large_blocks(BS, large.key.len(), large.value.len());
            let mut again = vec![0u8; n * BS];
            let mut crcs = Vec::new();
            let entry = Entry {
                op: large.op,
                key: &large.key,
                value: &large.value,
            };
            block::write_large(&mut again, BS, run, 5, entry, &mut crcs);
            assert_eq!(again, blocks[..n * BS]);
            assert_eq!(
                block::large_key(&blocks[..BS]).expect("valid large entry key"),
                &large.key[..]
            );
        }
    });
    ALLOCATIONS.check("state block allocations", allocations, data.len() as u64);
}

/// Deterministic seed inputs: empty, short, a sealed 3-entry data block
/// (`Put`, `Delete`, `Add`), its body with valid and wrong counts, a flipped
/// copy, and a two-block large entry (valid and mutated).
pub fn seeds() -> Vec<Vec<u8>> {
    let run = FileId::new(1, 0, 0).expect("valid file id");
    let mut seeds = vec![Vec::new(), vec![0], vec![0, 0]];

    let mut raw_data = vec![0u8; BS];
    let mut builder = DataBlockBuilder::new(BS);
    assert!(builder.add(&mut raw_data, Op::Put, b"\x00\x01alpha", b"one"));
    assert!(builder.add(&mut raw_data, Op::Delete, b"\x00\x01beta", b""));
    assert!(builder.add(
        &mut raw_data,
        Op::Add,
        b"\x00\x01gamma",
        &42u64.to_le_bytes()
    ));
    let count = builder.len() as u16;
    builder.finish(&mut raw_data, run, 0);

    let mut framed_data = Vec::with_capacity(2 + BS - HEADER - TRAILER);
    framed_data.extend_from_slice(&count.to_le_bytes());
    framed_data.extend_from_slice(&raw_data[HEADER..BS - TRAILER]);
    let mut wrong_count = framed_data.clone();
    wrong_count[0] = (count + 1) as u8;
    let mut flipped_data = framed_data.clone();
    flipped_data[2] ^= 0x01;
    seeds.push(framed_data);
    seeds.push(wrong_count);
    seeds.push(flipped_data);
    seeds.push(raw_data);

    let large_val = vec![0xab; 5000];
    let large_entry = Entry {
        op: Op::Put,
        key: b"\x00\x01large-key",
        value: &large_val,
    };
    let n = block::large_blocks(BS, large_entry.key.len(), large_entry.value.len());
    let mut raw_large = vec![0u8; n * BS];
    let mut crcs = Vec::new();
    block::write_large(&mut raw_large, BS, run, 5, large_entry, &mut crcs);
    let mut framed_large = Vec::with_capacity(2 + n * (BS - HEADER - TRAILER));
    framed_large.extend_from_slice(&0u16.to_le_bytes());
    for blk in raw_large.as_chunks::<BS>().0 {
        framed_large.extend_from_slice(&blk[HEADER..BS - TRAILER]);
    }
    let mut bad_large = framed_large.clone();
    if let Some(last) = bad_large.last_mut() {
        *last ^= 0xff;
    }
    seeds.push(framed_large);
    seeds.push(bad_large);
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        for (i, seed) in corpus.iter().enumerate() {
            assert!(
                seed.len() <= 16_384,
                "seed {i} is {} bytes, above target max_len 16384",
                seed.len()
            );
            run(seed);
        }
    }
}
