//! HTTP/1.1 connections to the web handler: see `zr_fuzz::targets::h1`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::h1::run(data));
