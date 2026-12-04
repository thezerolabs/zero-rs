//! Blocks of range deletions of a run file, whatever their bytes.
//!
//! The input's first two bytes are the block's count and the rest its body; its checksum is
//! made to pass. Whatever the bytes, a block is refused or read, never a panic, and a block
//! read holds ranges in order that do not touch, and is the one its ranges write.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::block::{self, BlockKind, HEADER, RangeBlock, RangeBlockBuilder, TRAILER};
use zr_state::format::FileId;

const BS: usize = 4096;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let run = FileId::new(1, 0, 0).unwrap();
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
