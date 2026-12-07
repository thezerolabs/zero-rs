//! `fuzz_state_ranges`: blocks of range deletions of a run file, whatever
//! their bytes.
//!
//! The input's first two bytes are the block's count and the rest its body;
//! its checksum is made to pass. Whatever the bytes, a block is refused or
//! read, never a panic, and a block read holds ranges in order that do not
//! touch, and is the one its ranges write.

use zr_state::block::{self, BlockKind, HEADER, RangeBlock, RangeBlockBuilder, TRAILER};
use zr_state::format::FileId;

use crate::work::{Linear, counted};

const BS: usize = 4096;

/// Constant allocation ceiling for checking one range-deletion block.
const ALLOCATIONS: Linear = Linear {
    base: 32,
    per_unit: 0,
};

/// Runs one `fuzz_state_ranges` input.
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
            3,
            BlockKind::Ranges,
            u16::from_le_bytes(*count),
        );
        if let Ok(rb) = RangeBlock::parse(&b, run, 3) {
            let mut builder = RangeBlockBuilder::new(BS);
            let mut again = vec![0u8; BS];
            let mut last_end: Option<&[u8]> = None;
            for (start, end) in rb.iter() {
                assert!(start < end);
                if let Some(e) = last_end {
                    assert!(e < start);
                }
                last_end = Some(end);
                assert!(builder.add(&mut again, start, end));
            }
            builder.finish(&mut again, run, 3);
            assert_eq!(again, b);
        }
    });
    ALLOCATIONS.check("state ranges allocations", allocations, data.len() as u64);
}

fn encode_ranges(ranges: &[(&[u8], &[u8])]) -> Vec<u8> {
    let run = FileId::new(1, 0, 0).expect("valid file id");
    let mut b = vec![0u8; BS];
    let mut builder = RangeBlockBuilder::new(BS);
    for &(start, end) in ranges {
        assert!(builder.add(&mut b, start, end));
    }
    let count = builder.len() as u16;
    builder.finish(&mut b, run, 3);
    let mut out = Vec::with_capacity(2 + BS - HEADER - TRAILER);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&b[HEADER..BS - TRAILER]);
    out
}

/// Deterministic seed inputs: empty, short, zero-count, one-range, two
/// disjoint ranges, wrong-count, and flipped copies.
pub fn seeds() -> Vec<Vec<u8>> {
    let one = encode_ranges(&[(b"\x00\x01a", b"\x00\x01z")]);
    let two = encode_ranges(&[(b"\x00\x01a", b"\x00\x01c"), (b"\x00\x01e", b"\x00\x02a")]);
    let mut wrong_count = two.clone();
    wrong_count[0] = 3;
    let mut flipped = one.clone();
    flipped[6] ^= 0x10;
    vec![
        Vec::new(),
        vec![0],
        vec![0, 0],
        one,
        two,
        wrong_count,
        flipped,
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
