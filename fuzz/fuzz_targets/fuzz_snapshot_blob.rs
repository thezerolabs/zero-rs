//! Partition snapshots, the snapshot, blob and view stores, and their files damaged: see `zr_fuzz::targets::snapshot_blob`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::snapshot_blob::run(data));
