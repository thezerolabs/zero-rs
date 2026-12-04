//! A checkpoint's seal, whatever its bytes.
//!
//! The input is read as a seal's payload, then as a seal's file, then as the payload of a file
//! whose header is made to pass. A seal is refused or read, never a panic; a seal read is its
//! own encoding, so its hash is fixed by its bytes; and a file whose checksum fails is refused.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::listing::{self, Seal};

fn check(payload: &[u8]) {
    if let Ok(seal) = Seal::decode(payload) {
        let again = seal.encode().unwrap();
        assert_eq!(again, payload);
        assert_eq!(listing::seal_hash(&again), listing::seal_hash(payload));
        let mut reversed = seal.clone();
        reversed.files.reverse();
        assert_eq!(reversed.encode().unwrap(), payload);
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    check(data);
    if let Ok((_, payload)) = listing::read_file(data) {
        check(payload);
    }
    let file = listing::file_bytes(7, data);
    assert_eq!(listing::read_file(&file).unwrap(), (7, data));
    if let Some(last) = file.last().copied() {
        let mut bad = file.clone();
        let n = bad.len();
        bad[n - 1] = last ^ 1;
        assert!(listing::read_file(&bad).is_err());
    }
});
