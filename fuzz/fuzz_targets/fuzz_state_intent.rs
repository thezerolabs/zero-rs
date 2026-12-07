//! Checkpoint intents: see `zr_fuzz::targets::state_intent`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_INTENT.fuzz(data));
