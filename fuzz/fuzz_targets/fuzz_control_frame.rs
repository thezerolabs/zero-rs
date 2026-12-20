//! RDMA kind-5 node-level control frame decoder: see `zr_fuzz::targets::control_frame`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::CONTROL_FRAME.fuzz(data));
