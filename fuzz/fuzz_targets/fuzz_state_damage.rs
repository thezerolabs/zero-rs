//! A damage mark, whatever its bytes.
//!
//! The input is read as a mark's payload, then as its file. A mark is refused or read, never a
//! panic, and a mark read is its own encoding and has one file name.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::listing::{self, DamageMark};

fn check(payload: &[u8]) {
    if let Ok(mark) = DamageMark::decode(payload) {
        assert_eq!(mark.encode(), payload);
        assert_eq!(payload.len(), listing::DAMAGE_MARK_LEN);
        assert_eq!(
            mark.file_name(),
            format!("{:016x}-{:08x}.damage", mark.file.get(), mark.block)
        );
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    check(data);
    if let Ok((_, payload)) = listing::read_file(data) {
        check(payload);
    }
});
