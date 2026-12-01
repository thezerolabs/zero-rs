//! MQTT packets, decoded and on connections: see `zr_fuzz::targets::mqtt`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::mqtt::run(data));
