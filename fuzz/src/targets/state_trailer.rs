//! `fuzz_state_trailer`: trailers of a run file, whatever their bytes.
//!
//! The first four bytes choose the file: its content's blocks and its parity,
//! in blocks of 4 KiB. The rest is the trailer's body, laid into its blocks,
//! read once unframed and once framed, so that the bytes reach every check
//! past the frames. Whatever the bytes, a trailer is refused or read, never
//! a panic, and a trailer read writes back to the same blocks.

use zr_state::block::{self, BlockKind, HEADER, TRAILER};
use zr_state::format::{FileId, Parity};
use zr_state::parity::{Layout, Trailer};

use crate::work::{Linear, counted};

const BS: usize = 4096;

/// Constant allocation ceiling for checking one trailer image.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 0,
};

/// Runs one `fuzz_state_trailer` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        if data.len() < 4 {
            return;
        }
        let head = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let parity = if head & 1 == 0 {
            Parity::OneInSixteen
        } else {
            Parity::FourteenPlusTwo
        };
        let content = 1 + (head >> 1) % 20_000;
        let Ok(layout) = Layout::for_content(content, BS, parity) else {
            return;
        };
        let run = FileId::new(9, 2, 1).expect("valid file id");
        let t = layout.trailer() as usize;
        let body = block::body_len(BS);
        let mut blocks = vec![0u8; t * BS];
        for (b, block) in blocks.chunks_mut(BS).enumerate() {
            let from = (4 + b * body).min(data.len());
            let to = (4 + (b + 1) * body).min(data.len());
            block[HEADER..HEADER + (to - from)].copy_from_slice(&data[from..to]);
        }
        let _ = Trailer::read(&blocks, &layout, run);
        for (b, block) in blocks.chunks_mut(BS).enumerate() {
            let slot = layout.trailer_first() + b as u32;
            block::seal(block, run, slot, BlockKind::Trailer, t as u16);
        }
        if let Ok(trailer) = Trailer::read(&blocks, &layout, run) {
            let mut again = vec![0u8; t * BS];
            trailer
                .write(&mut again, &layout, run)
                .expect("decoded trailer re-writes");
            assert!(again == blocks, "a trailer read writes back to its blocks");
        }
    });
    ALLOCATIONS.check("state trailer allocations", allocations, data.len() as u64);
}

fn encode_trailer(content: u32, parity: Parity, footer_count: u32, index_count: u32) -> Vec<u8> {
    let parity_bit = match parity {
        Parity::OneInSixteen => 0u32,
        Parity::FourteenPlusTwo => 1u32,
    };
    let head = ((content - 1) << 1) | parity_bit;
    let layout = Layout::for_content(content, BS, parity).expect("valid layout");
    let run = FileId::new(9, 2, 1).expect("valid file id");
    let footer_first = content - footer_count;
    let index_first = footer_first - index_count;
    let trailer = Trailer {
        footer_first,
        footer_count,
        index_first,
        index_count,
        footer_crcs: (0..footer_count)
            .map(|i| 0x1000_0001u32.wrapping_add(i))
            .collect(),
        parity_crcs: (0..layout.parity_blocks())
            .map(|i| 0x2000_0001u32.wrapping_add(i))
            .collect(),
    };
    let t = layout.trailer() as usize;
    let mut blocks = vec![0u8; t * BS];
    trailer
        .write(&mut blocks, &layout, run)
        .expect("valid trailer seed");
    let mut out = Vec::with_capacity(4 + t * (BS - HEADER - TRAILER));
    out.extend_from_slice(&head.to_le_bytes());
    for blk in blocks.as_chunks::<BS>().0 {
        out.extend_from_slice(&blk[HEADER..BS - TRAILER]);
    }
    out
}

/// Deterministic seed inputs: empty, short, single-block `OneInSixteen`
/// trailer, 5-block `OneInSixteen`, 16-block `FourteenPlusTwo`, nonzero
/// trailing padding mutation, and bad footer-count mutation.
pub fn seeds() -> Vec<Vec<u8>> {
    let one = encode_trailer(1, Parity::OneInSixteen, 1, 0);
    let five = encode_trailer(5, Parity::OneInSixteen, 1, 1);
    let sixteen = encode_trailer(16, Parity::FourteenPlusTwo, 2, 2);
    let mut bad_pad = five.clone();
    if let Some(last) = bad_pad.last_mut() {
        *last = 1;
    }
    let mut bad_footer = five.clone();
    bad_footer[8..12].copy_from_slice(&0u32.to_le_bytes());
    vec![
        Vec::new(),
        vec![0, 1, 2],
        one,
        five,
        sixteen,
        bad_pad,
        bad_footer,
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
                seed.len() <= 65_536,
                "seed {i} is {} bytes, above target max_len 65536",
                seed.len()
            );
            run(seed);
        }
    }
}
