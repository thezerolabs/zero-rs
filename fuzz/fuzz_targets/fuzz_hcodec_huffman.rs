//! Differential fuzz target for static HPACK/QPACK Huffman decoding: see `zr_fuzz::targets::hcodec_huffman`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::HCODEC_HUFFMAN.fuzz(data));
