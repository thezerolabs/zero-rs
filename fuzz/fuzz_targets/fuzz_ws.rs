//! The WebSocket framing and its server end: see `zr_fuzz::targets::ws`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::ws::run(data));
