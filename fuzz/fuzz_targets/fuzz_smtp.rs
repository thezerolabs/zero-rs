//! SMTP sessions: see `zr_fuzz::targets::smtp`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::smtp::run(data));
