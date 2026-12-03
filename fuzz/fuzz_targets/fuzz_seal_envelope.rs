//! Sealed items, encrypted at rest: see `zr_fuzz::targets::seal_envelope`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::SEAL_ENVELOPE.fuzz(data));
