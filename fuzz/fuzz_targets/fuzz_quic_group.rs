//! Which endpoint of a group sharing a UDP port a QUIC datagram is for: see
//! `zr_fuzz::targets::quic_group`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::QUIC_GROUP.fuzz(data));
