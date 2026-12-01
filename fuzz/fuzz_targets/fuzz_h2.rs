//! HTTP/2 connections to the web handler: see `zr_fuzz::targets::h2`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::h2::run(data));
