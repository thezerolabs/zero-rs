//! HPACK, QPACK and their Huffman code: see `zr_fuzz::targets::hcodec`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::targets::hcodec::run(data));
