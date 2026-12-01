//! Log records, the segment format and logs opened from damaged files: see `zr_fuzz::targets::record_wal`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::record_wal::run(data));
