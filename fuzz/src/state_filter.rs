//! Filter parts of a run file, whatever their bytes, and parts built from the input's keys.
//!
//! The input's bytes are a part's body under a checksum made to pass: a part is refused or
//! read, never a panic, and a part read answers for any hash. The input cut into keys builds a
//! part at the bits its first byte picks, which holds every one of them; a one-byte input holds
//! no keys, so writing a part over it is refused rather than unwrapped.

use zr_state::block::{self, BlockKind, HEADER, TRAILER};
use zr_state::filter::{self, FilterPart};
use zr_state::format::FileId;

const BS: usize = 4096;

/// Runs one `fuzz_state_filter` input.
pub fn run(data: &[u8]) {
    let run = FileId::new(1, 0, 0).unwrap();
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
    let crc = filter::write_part(&mut b, run, 9, 4, bits, hashes).unwrap();
    assert_eq!(block::trailer_crc(&b), crc);
    let part = FilterPart::parse(&b, run, 9).unwrap();
    assert_eq!(part.keys() as usize, hashes.len());
    assert!(hashes.iter().all(|&h| part.may_contain(h)));
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn a_one_byte_input_with_no_keys_does_not_panic() {
        run(&[]);
        for bits in 0..=u8::MAX {
            run(&[bits]);
        }
        run(&[0x0a, 1, 2, 3]);
    }
}
