//! Peer blob-replication wire messages: see `zr_fuzz::targets::blob_message`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::BLOB_MESSAGE.fuzz(data));
