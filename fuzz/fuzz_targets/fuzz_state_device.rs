//! Device records: see `zr_fuzz::targets::state_device`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_DEVICE.fuzz(data));
