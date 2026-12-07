//! Immutable partition archive segment decoder and streaming verifier: see `zr_fuzz::targets::archive_segment`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::ARCHIVE_SEGMENT.fuzz(data));
