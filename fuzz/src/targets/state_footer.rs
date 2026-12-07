//! `fuzz_state_footer`: footers of a run file, whatever their bytes.
//!
//! The input is read as a footer as it is, then with its length and checksum
//! made to pass, so that the bytes reach every other check. Whatever the
//! bytes, a footer is refused or read, never a panic, and a footer read is
//! its own encoding and reads back from its blocks.

use zr_state::footer::{Counts, Footer, TableRange};
use zr_state::format::{FileId, Parity};
use zr_state::index::{DirEntry, PartEntry};

use crate::work::{Linear, counted};

/// Linear allocation ceiling relative to input byte length.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 1,
};

/// Runs one `fuzz_state_footer` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        if let Ok(f) = Footer::decode(data) {
            assert_eq!(f.encode(), data);
        }
        let n = data.len();
        let Ok(len_u32) = u32::try_from(n) else {
            return;
        };
        if n < 16 {
            return;
        }
        let mut b = data.to_vec();
        b[8..12].copy_from_slice(&len_u32.to_le_bytes());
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
                Footer::blocks_named(last, f.id, first + count as u32 - 1)
                    .expect("footer block count"),
                count as u32
            );
            assert_eq!(
                Footer::read_blocks(&blocks, bs, f.id, first).expect("footer blocks read back"),
                f
            );
        }
    });
    ALLOCATIONS.check("state footer allocations", allocations, data.len() as u64);
}

/// Deterministic seed inputs: empty, short, minimal data-only footer, full
/// footer with range block / filter part / merge input, truncated, and flipped
/// copies.
pub fn seeds() -> Vec<Vec<u8>> {
    let minimal = Footer {
        id: FileId::new(1, 0, 0).expect("valid file id"),
        level: 0,
        last: false,
        block_size: 4096,
        parity: Parity::OneInSixteen,
        first_position: 1,
        last_position: 1,
        counts: Counts {
            entries: 1,
            puts: 1,
            key_bytes: 3,
            value_bytes: 1,
            ..Counts::default()
        },
        data_blocks: 1,
        range_crcs: Vec::new(),
        first_key: b"\x00\x00k".to_vec(),
        last_key: b"\x00\x00k".to_vec(),
        inputs: Vec::new(),
        tables: vec![TableRange {
            table: 0,
            entries: 1,
            ranges: 0,
            first_key: b"\x00\x00k".to_vec(),
            last_key: b"\x00\x00k".to_vec(),
        }],
        parts: Vec::new(),
        index: vec![DirEntry {
            slot: 1,
            crc: 1,
            entries: 1,
            last_key: b"\x00\x00k".to_vec(),
        }],
    }
    .encode();

    let rich = Footer {
        id: FileId::new(2, 1, 0).expect("valid file id"),
        level: 1,
        last: true,
        block_size: 4096,
        parity: Parity::FourteenPlusTwo,
        first_position: 10,
        last_position: 25,
        counts: Counts {
            entries: 3,
            puts: 2,
            deletes: 1,
            adds: 0,
            ranges: 1,
            key_bytes: 9,
            value_bytes: 6,
        },
        data_blocks: 2,
        range_crcs: vec![0x1122_3344],
        first_key: b"\x00\x01a".to_vec(),
        last_key: b"\x00\x01z".to_vec(),
        inputs: vec![FileId::new(1, 0, 0).expect("valid input id")],
        tables: vec![TableRange {
            table: 1,
            entries: 3,
            ranges: 1,
            first_key: b"\x00\x01a".to_vec(),
            last_key: b"\x00\x01z".to_vec(),
        }],
        parts: vec![PartEntry {
            table: 1,
            bits: 10,
            keys: 3,
            first_block: 0,
            last_block: 1,
            slot: 3,
            crc: 0x5566_7788,
            first_key: b"\x00\x01a".to_vec(),
            last_key: b"\x00\x01m".to_vec(),
        }],
        index: vec![DirEntry {
            slot: 4,
            crc: 0x99aa_bbcc,
            entries: 2,
            last_key: b"\x00\x01m".to_vec(),
        }],
    }
    .encode();

    let mut bad_crc = minimal.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0x01;
    let mut bad_flags = rich.clone();
    bad_flags[21] = 2;
    let truncated = minimal[..minimal.len() - 1].to_vec();

    vec![
        Vec::new(),
        b"ZRSF".to_vec(),
        minimal,
        rich,
        bad_crc,
        bad_flags,
        truncated,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        assert!(Footer::decode(&corpus[2]).is_ok());
        assert!(Footer::decode(&corpus[3]).is_ok());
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
