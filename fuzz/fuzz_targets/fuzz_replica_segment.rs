//! The bytes of a segment of a replica's log, and what a start makes of them: see `zr_fuzz::targets::replica_segment`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::replica_segment::run(data));
