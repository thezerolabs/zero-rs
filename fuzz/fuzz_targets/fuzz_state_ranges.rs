//! Range-deletion blocks of a run file: see `zr_fuzz::targets::state_ranges`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_RANGES.fuzz(data));
