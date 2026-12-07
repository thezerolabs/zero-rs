//! Shared-memory ring header and frame reader: see `zr_fuzz::targets::shm_ring`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::SHM_RING.fuzz(data));
