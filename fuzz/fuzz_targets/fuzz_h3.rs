//! HTTP/3 connections to the web handler: see `zr_fuzz::targets::h3`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::h3::run(data));
