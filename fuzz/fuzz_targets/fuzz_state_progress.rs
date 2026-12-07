//! Transfer progress notes and store position reports: see
//! `zr_fuzz::targets::state_progress`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| zr_fuzz::STATE_PROGRESS.fuzz(data));
