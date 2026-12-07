//! Filter parts of a run file: see `zr_fuzz::targets::state_filter`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_FILTER.fuzz(data));
