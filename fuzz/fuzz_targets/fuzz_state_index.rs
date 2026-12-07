//! Index blocks of a run file: see `zr_fuzz::targets::state_index`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_INDEX.fuzz(data));
