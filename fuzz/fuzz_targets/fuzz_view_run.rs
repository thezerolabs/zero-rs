//! Sorted run files and block decoders of the disk-backed view store: see `zr_fuzz::targets::view_run`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::VIEW_RUN.fuzz(data));
