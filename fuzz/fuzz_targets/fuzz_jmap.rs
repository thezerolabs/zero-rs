//! JMAP requests and the application's answers: see `zr_fuzz::targets::jmap`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::jmap::run(data));
