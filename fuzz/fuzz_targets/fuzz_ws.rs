//! The WebSocket framing and its server end: see `zr_fuzz::targets::ws`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::ws::run(data));
