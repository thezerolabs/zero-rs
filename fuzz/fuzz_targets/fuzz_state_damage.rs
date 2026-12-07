//! Damage marks: see `zr_fuzz::targets::state_damage`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_DAMAGE.fuzz(data));
