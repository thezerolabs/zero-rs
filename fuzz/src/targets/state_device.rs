//! `fuzz_state_device`: the device's record, whatever its bytes.
//!
//! The input is read as the record's payload, then as its file. A record is
//! refused or read, never a panic, and a record read is its own encoding.

use zr_state::listing::{self, DeviceRecord, RateSource};

use crate::work::{Linear, counted};

/// Constant allocation ceiling for decoding a fixed-size device record.
const ALLOCATIONS: Linear = Linear {
    base: 16,
    per_unit: 0,
};

fn check(payload: &[u8]) {
    if let Ok(record) = DeviceRecord::decode(payload) {
        assert_eq!(record.encode().expect("decoded record re-encodes"), payload);
        assert_eq!(payload.len(), listing::DEVICE_RECORD_LEN);
    }
}

/// Runs one `fuzz_state_device` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        check(data);
        if let Ok((_, payload)) = listing::read_file(data) {
            check(payload);
        }
    });
    ALLOCATIONS.check("state device allocations", allocations, data.len() as u64);
}

/// Deterministic seed inputs: empty, provisional measured record, lowered
/// measured record, stated record, framed listing file, zero-rate mutation,
/// bad flags mutation, and truncated copy.
pub fn seeds() -> Vec<Vec<u8>> {
    let provisional = DeviceRecord {
        rate: 500_000_000,
        source: RateSource::Measured {
            window_ms: 1_000,
            run_ms: 10_000,
        },
        found_ms: 1_700_000_000_000,
        provisional: true,
        background_bytes: 0,
        lowered: 0,
        lowered_ms: 0,
    }
    .encode()
    .expect("valid provisional device record");

    let lowered = DeviceRecord {
        rate: 1_000_000_000,
        source: RateSource::Measured {
            window_ms: 5_000,
            run_ms: 60_000,
        },
        found_ms: 1_700_000_000_000,
        provisional: false,
        background_bytes: 64 << 20,
        lowered: 250_000_000,
        lowered_ms: 1_700_000_123_000,
    }
    .encode()
    .expect("valid lowered device record");

    let stated = DeviceRecord {
        rate: 200_000_000,
        source: RateSource::Stated,
        found_ms: 1_700_000_000_000,
        provisional: false,
        background_bytes: 4096,
        lowered: 0,
        lowered_ms: 0,
    }
    .encode()
    .expect("valid stated device record");

    let framed = listing::file_bytes(1, &lowered);
    let mut zero_rate = stated.clone();
    zero_rate[8..16].fill(0);
    let mut bad_flags = stated.clone();
    bad_flags[17] = 1; // Stated rate may not be provisional.
    let truncated = stated[..stated.len() - 1].to_vec();

    vec![
        Vec::new(),
        provisional,
        lowered,
        stated,
        framed,
        zero_rate,
        bad_flags,
        truncated,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        assert!(DeviceRecord::decode(&corpus[1]).is_ok());
        assert!(DeviceRecord::decode(&corpus[2]).is_ok());
        assert!(DeviceRecord::decode(&corpus[3]).is_ok());
        for (i, seed) in corpus.iter().enumerate() {
            assert!(
                seed.len() <= 4096,
                "seed {i} is {} bytes, above target max_len 4096",
                seed.len()
            );
            run(seed);
        }
    }
}
