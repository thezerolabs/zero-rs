//! RDMA fragment reader and receive-buffer postings: see `zr_fuzz::targets::rdma_ring`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::RDMA_RING.fuzz(data));
