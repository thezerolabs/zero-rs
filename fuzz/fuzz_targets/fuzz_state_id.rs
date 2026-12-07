//! Run file ids, names, and format settings: see `zr_fuzz::targets::state_id`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_ID.fuzz(data));
