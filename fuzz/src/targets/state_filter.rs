//! `fuzz_state_filter`: filter parts of a run file, whatever their bytes, and
//! parts built from the input's keys.
//!
//! The input's bytes are a part's body under a checksum made to pass: a part
//! is refused or read, never a panic, and a part read answers for any hash.
//! The input cut into keys builds a part at the bits its first byte picks,
//! which holds every one of them; a one-byte input holds no keys, so writing
//! a part over it is refused rather than unwrapped.

use zr_state::block::{self, BlockKind, HEADER, TRAILER};
use zr_state::filter::{self, FilterPart};
use zr_state::format::FileId;

use crate::work::{Linear, counted};

const BS: usize = 4096;

/// Constant allocation ceiling for checking one filter part and building one
/// from the input's key chunks.
const ALLOCATIONS: Linear = Linear {
    base: 32,
    per_unit: 0,
};

/// Runs one `fuzz_state_filter` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        let run = FileId::new(1, 0, 0).expect("valid file id");
        let mut b = vec![0u8; BS];
        let n = data.len().min(BS - HEADER - TRAILER);
        b[HEADER..HEADER + n].copy_from_slice(&data[..n]);
        block::seal(&mut b, run, 9, BlockKind::Filter, 0);
        if let Ok(part) = FilterPart::parse(&b, run, 9) {
            for chunk in data.chunks(8) {
                part.may_contain(filter::key_hash(chunk));
            }
        }
        let Some((&bits, rest)) = data.split_first() else {
            return;
        };
        let bits = 1 + bits % 26;
        let hashes: Vec<u64> = rest.chunks(3).map(filter::key_hash).collect();
        let cap = filter::part_capacity(BS, bits);
        let hashes = &hashes[..hashes.len().min(cap)];
        let mut b = vec![0u8; BS];
        if hashes.is_empty() {
            assert!(filter::write_part(&mut b, run, 9, 4, bits, hashes).is_err());
            return;
        }
        let crc = filter::write_part(&mut b, run, 9, 4, bits, hashes).expect("valid filter part");
        assert_eq!(block::trailer_crc(&b), crc);
        let part = FilterPart::parse(&b, run, 9).expect("written filter part parses");
        assert_eq!(part.keys() as usize, hashes.len());
        assert!(hashes.iter().all(|&h| part.may_contain(h)));
    });
    ALLOCATIONS.check("state filter allocations", allocations, data.len() as u64);
}

fn encoded_part_body(bits: u8, keys: &[&[u8]]) -> Vec<u8> {
    let run = FileId::new(1, 0, 0).expect("valid file id");
    let hashes: Vec<u64> = keys.iter().map(|k| filter::key_hash(k)).collect();
    let mut b = vec![0u8; BS];
    filter::write_part(&mut b, run, 9, 4, bits, &hashes).expect("valid filter seed");
    b[HEADER..BS - TRAILER].to_vec()
}

/// Deterministic seed inputs: empty, one-byte no-key inputs, short key lists,
/// and valid filter part bodies at 1, 10, and 26 bits per key plus a flipped copy.
pub fn seeds() -> Vec<Vec<u8>> {
    let keys: &[&[u8]] = &[b"\x00\x01alpha", b"\x00\x01beta", b"\x00\x01gamma"];
    let p10 = encoded_part_body(10, keys);
    let mut flipped = p10.clone();
    flipped[0] ^= 0x04;
    vec![
        Vec::new(),
        vec![0],
        vec![9],
        vec![255],
        vec![9, 1, 2, 3],
        vec![0, b'a', b'b', b'c', b'd', b'e', b'f'],
        encoded_part_body(1, keys),
        p10,
        encoded_part_body(26, keys),
        flipped,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_one_byte_input_with_no_keys_does_not_panic() {
        run(&[]);
        for bits in 0..=u8::MAX {
            run(&[bits]);
        }
        run(&[0x0a, 1, 2, 3]);
    }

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
