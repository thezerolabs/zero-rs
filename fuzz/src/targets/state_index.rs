//! `fuzz_state_index`: index blocks of a run file, whatever their bytes.
//!
//! The input's first two bytes are the block's count and the rest its body;
//! its checksum is made to pass. Whatever the bytes, a block is refused or
//! read, never a panic, and a block read names consecutive places with keys
//! in order, finds the block of each of its keys, and is the one its entries
//! write.

use zr_state::block::{self, BlockKind, HEADER, TRAILER};
use zr_state::format::FileId;
use zr_state::index::{BlockEntry, IndexBlock, IndexBlockBuilder};

use crate::work::{Linear, counted};

const BS: usize = 4096;

/// Constant allocation ceiling for checking one index block.
const ALLOCATIONS: Linear = Linear {
    base: 32,
    per_unit: 0,
};

/// Runs one `fuzz_state_index` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        let run = FileId::new(1, 0, 0).expect("valid file id");
        let Some((count, body)) = data.split_first_chunk::<2>() else {
            return;
        };
        let mut b = vec![0u8; BS];
        let n = body.len().min(BS - HEADER - TRAILER);
        b[HEADER..HEADER + n].copy_from_slice(&body[..n]);
        block::seal(
            &mut b,
            run,
            40,
            BlockKind::Index,
            u16::from_le_bytes(*count),
        );
        if let Ok(ib) = IndexBlock::parse(&b, run, 40) {
            let mut builder = IndexBlockBuilder::new(BS);
            let mut again = vec![0u8; BS];
            for (i, e) in ib.iter().enumerate() {
                if i > 0 {
                    assert_eq!(e.slot, ib.entry(i - 1).slot + 1);
                    assert!(e.last_key >= ib.entry(i - 1).last_key);
                }
                let found = ib.find(e.last_key).expect("entry key found in index");
                assert_eq!(found.last_key, e.last_key);
                assert!(found.slot <= e.slot);
                assert!(builder.add(&mut again, e));
            }
            builder.finish(&mut again, run, 40);
            assert_eq!(again, b);
        }
    });
    ALLOCATIONS.check("state index allocations", allocations, data.len() as u64);
}

fn encode_index(entries: &[BlockEntry<'_>]) -> Vec<u8> {
    let run = FileId::new(1, 0, 0).expect("valid file id");
    let mut b = vec![0u8; BS];
    let mut builder = IndexBlockBuilder::new(BS);
    for &entry in entries {
        assert!(builder.add(&mut b, entry));
    }
    let count = builder.len() as u16;
    builder.finish(&mut b, run, 40);
    let mut out = Vec::with_capacity(2 + BS - HEADER - TRAILER);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&b[HEADER..BS - TRAILER]);
    out
}

/// Deterministic seed inputs: empty, short, zero-count, single data entry,
/// mixed `Data`/`Large`/`LargeNext` span, wrong-count, and flipped copies.
pub fn seeds() -> Vec<Vec<u8>> {
    let single = encode_index(&[BlockEntry {
        slot: 0,
        crc: 0x1111_2222,
        kind: BlockKind::Data,
        last_key: b"\x00\x01alpha",
    }]);
    let mixed = encode_index(&[
        BlockEntry {
            slot: 0,
            crc: 0x1111_2222,
            kind: BlockKind::Data,
            last_key: b"\x00\x01alpha",
        },
        BlockEntry {
            slot: 1,
            crc: 0x3333_4444,
            kind: BlockKind::Large,
            last_key: b"\x00\x01big",
        },
        BlockEntry {
            slot: 2,
            crc: 0x5555_6666,
            kind: BlockKind::LargeNext,
            last_key: b"\x00\x01big",
        },
        BlockEntry {
            slot: 3,
            crc: 0x7777_8888,
            kind: BlockKind::Data,
            last_key: b"\x00\x02omega",
        },
    ]);
    let mut wrong_count = mixed.clone();
    wrong_count[0] = 5;
    let mut bad_kind = single.clone();
    bad_kind[2 + 8] = 0xff;
    vec![
        Vec::new(),
        vec![0],
        vec![0, 0],
        single,
        mixed,
        wrong_count,
        bad_kind,
    ]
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
                seed.len() <= 4096,
                "seed {i} is {} bytes, above target max_len 4096",
                seed.len()
            );
            run(seed);
        }
    }
}
