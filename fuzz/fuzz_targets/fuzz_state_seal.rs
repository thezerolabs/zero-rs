//! Checkpoint seals: see `zr_fuzz::targets::state_seal`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_SEAL.fuzz(data));
