//! The device's record, whatever its bytes.
//!
//! The input is read as the record's payload, then as its file. A record is refused or read,
//! never a panic, and a record read is its own encoding.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::listing::{self, DeviceRecord};

fn check(payload: &[u8]) {
    if let Ok(record) = DeviceRecord::decode(payload) {
        assert_eq!(record.encode().unwrap(), payload);
        assert_eq!(payload.len(), listing::DEVICE_RECORD_LEN);
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    check(data);
    if let Ok((_, payload)) = listing::read_file(data) {
        check(payload);
    }
});
