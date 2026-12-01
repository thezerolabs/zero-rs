//! The binary form of gateway messages and replies: see `zr_fuzz::targets::gateway_codec`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::gateway_codec::run(data));
