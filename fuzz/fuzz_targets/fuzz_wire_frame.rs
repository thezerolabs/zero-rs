//! The native protocol's frames, client codec and carrier: see `zr_fuzz::targets::wire`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::wire::run(data));
