//! HTTP/1.1 requests, read by the server and by a second reader: see
//! `zr_fuzz::targets::h1_diff`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::H1_DIFF.fuzz(data));
