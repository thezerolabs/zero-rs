//! Manifest files of the disk-backed view store: see `zr_fuzz::targets::view_manifest`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::VIEW_MANIFEST.fuzz(data));
