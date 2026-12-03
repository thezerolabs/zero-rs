//! Signed bearer tokens: see `zr_fuzz::targets::auth_token`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::AUTH_TOKEN.fuzz(data));
