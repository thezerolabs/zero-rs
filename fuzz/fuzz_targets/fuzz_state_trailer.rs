//! Trailers of a run file, whatever their bytes.
//!
//! The first four bytes choose the file: its content's blocks and its parity, in blocks of 4 KiB.
//! The rest is the trailer's body, laid into its blocks, read once unframed and once framed, so
//! that the bytes reach every check past the frames. Whatever the bytes, a trailer is refused or
//! read, never a panic, and a trailer read writes back to the same blocks.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::block::{self, BlockKind, HEADER};
use zr_state::format::{FileId, Parity};
use zr_state::parity::{Layout, Trailer};

const BS: usize = 4096;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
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
    let run = FileId::new(9, 2, 1).unwrap();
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
        trailer.write(&mut again, &layout, run).unwrap();
        assert!(again == blocks, "a trailer read writes back to its blocks");
    }
});
