//! Data blocks of a run file and the blocks of a large entry, whatever their bytes.
//!
//! The input's first two bytes are a block's count and the rest its body; its checksum is made
//! to pass, so that the bytes reach every other check of the reader. Whatever the bytes, a
//! block is refused or read, never a panic, and a block read is the one its entries write. The
//! same bytes as the blocks of a large entry are read back the same way. The input as a block
//! whole, checksum and all, is only checked.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::block::{self, BlockKind, DataBlock, DataBlockBuilder, Entry, HEADER, TRAILER};
use zr_state::format::FileId;

const BS: usize = 4096;

fn sealed(body: &[u8], kind: BlockKind, slot: u32, count: u16, run: FileId) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    let n = body.len().min(BS - HEADER - TRAILER);
    b[HEADER..HEADER + n].copy_from_slice(&body[..n]);
    block::seal(&mut b, run, slot, kind, count);
    b
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let run = FileId::new(1, 0, 0).unwrap();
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
        assert_eq!(block::large_key(&blocks[..BS]).unwrap(), &large.key[..]);
    }
});
