//! HPACK and QPACK field sections, read by the server and by a second
//! reader: see `zr_fuzz::targets::hcodec_diff`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::HCODEC_DIFF.fuzz(data));
