//! Index blocks of a run file, whatever their bytes.
//!
//! The input's first two bytes are the block's count and the rest its body; its checksum is
//! made to pass. Whatever the bytes, a block is refused or read, never a panic, and a block
//! read names consecutive places with keys in order, finds the block of each of its keys, and
//! is the one its entries write.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::block::{self, BlockKind, HEADER, TRAILER};
use zr_state::format::FileId;
use zr_state::index::{IndexBlock, IndexBlockBuilder};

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
            let found = ib.find(e.last_key).unwrap();
            assert_eq!(found.last_key, e.last_key);
            assert!(found.slot <= e.slot);
            assert!(builder.add(&mut again, e));
        }
        builder.finish(&mut again, run, 40);
        assert_eq!(again, b);
    }
});
