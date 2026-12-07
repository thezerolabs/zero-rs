//! Immutable partition archive manifest decoder and chain validator: see `zr_fuzz::targets::archive_manifest`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::ARCHIVE_MANIFEST.fuzz(data));
