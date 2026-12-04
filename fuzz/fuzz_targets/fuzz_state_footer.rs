//! Footers of a run file, whatever their bytes.
//!
//! The input is read as a footer as it is, then with its length and checksum made to pass, so
//! that the bytes reach every other check. Whatever the bytes, a footer is refused or read,
//! never a panic, and a footer read is its own encoding and reads back from its blocks.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::footer::Footer;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(f) = Footer::decode(data) {
        assert_eq!(f.encode(), data);
    }
    if data.len() < 16 {
        return;
    }
    let mut b = data.to_vec();
    let n = b.len();
    b[8..12].copy_from_slice(&(n as u32).to_le_bytes());
    let crc = zr_base::crc32c(&b[..n - 4]);
    b[n - 4..].copy_from_slice(&crc.to_le_bytes());
    if let Ok(f) = Footer::decode(&b) {
        assert_eq!(f.encode(), b);
        let bs = f.block_size as usize;
        let count = Footer::blocks_for(n, bs);
        let first = f.first_footer_slot();
        let mut blocks = vec![0u8; count * bs];
        Footer::write_blocks(&b, &mut blocks, bs, f.id, first);
        let last = &blocks[(count - 1) * bs..];
        assert_eq!(
            Footer::blocks_named(last, f.id, first + count as u32 - 1).unwrap(),
            count as u32
        );
        assert_eq!(Footer::read_blocks(&blocks, bs, f.id, first).unwrap(), f);
    }
});
