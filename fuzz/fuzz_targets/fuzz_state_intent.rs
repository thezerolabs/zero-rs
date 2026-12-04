//! A checkpoint's intent, whatever its bytes.
//!
//! The input is read as an intent's payload, then as an intent's file. An intent is refused or
//! read, never a panic, and an intent read is its own encoding.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::listing::{self, Intent};

fn check(payload: &[u8]) {
    if let Ok(intent) = Intent::decode(payload) {
        assert_eq!(intent.encode().unwrap(), payload);
        let mut reversed = intent.clone();
        reversed.files.reverse();
        reversed.pieces.reverse();
        assert_eq!(reversed.encode().unwrap(), payload);
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    check(data);
    if let Ok((_, payload)) = listing::read_file(data) {
        check(payload);
    }
});
