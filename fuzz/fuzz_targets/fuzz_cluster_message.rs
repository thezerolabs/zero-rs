//! The messages replicas send each other: see
//! `zr_fuzz::targets::cluster_message`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::CLUSTER_MESSAGE.fuzz(data));
