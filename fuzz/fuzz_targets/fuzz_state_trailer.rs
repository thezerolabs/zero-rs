//! Run file trailers: see `zr_fuzz::targets::state_trailer`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_TRAILER.fuzz(data));
