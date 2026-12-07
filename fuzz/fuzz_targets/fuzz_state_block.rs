//! Data blocks and large entries of a run file: see `zr_fuzz::targets::state_block`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_BLOCK.fuzz(data));
