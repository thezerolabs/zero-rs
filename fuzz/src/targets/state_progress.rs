//! `fuzz_state_progress`: a transfer progress note (`progress.note`) and
//! 49-byte `StorePositionReport`, whatever their bytes.
//!
//! The input is decoded as a raw `TransferProgress` payload, as a framed
//! listing file containing a `TransferProgress` payload, and (when at least
//! 49 bytes) as a `StorePositionReport`. Decoders never panic, never allocate
//! past a linear bound, and every accepted value round-trips identically.

use std::collections::BTreeSet;

use zr_state::format::FileId;
use zr_state::listing::{self, SEAL_HASH_LEN};
use zr_state::transfer::{PROGRESS_MAGIC, PartialFile, StorePositionReport, TransferProgress};

use crate::work::{Linear, counted};

/// Linear allocation ceiling relative to input byte length.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 1,
};

fn check_progress(payload: &[u8]) {
    if let Ok(progress) = TransferProgress::decode(payload) {
        let reencoded = progress.encode().expect("decoded progress re-encodes");
        assert_eq!(reencoded, payload);
        if progress.seal_len > 0 {
            assert!(progress.seal_received <= progress.seal_len);
        }
        if progress.seal_verified {
            assert!(
                progress.seal_len > 0
                    && progress.seal_received == progress.seal_len
                    && progress.boundary > 0
            );
        }
        if progress.intent_len > 0 {
            assert!(progress.intent_received <= progress.intent_len);
        }
        if progress.intent_verified {
            assert!(
                progress.seal_verified
                    && progress.intent_len > 0
                    && progress.intent_received == progress.intent_len
            );
        }
        assert!(progress.next_offset <= progress.announced_total);
    }
}

fn check_position_report(data: &[u8]) {
    if data.len() >= StorePositionReport::WIRE_BYTES {
        let mut raw = [0u8; StorePositionReport::WIRE_BYTES];
        raw.copy_from_slice(&data[..StorePositionReport::WIRE_BYTES]);
        if let Ok(report) = StorePositionReport::decode(&raw) {
            assert_eq!(report.encode().expect("decoded report re-encodes"), raw);
            assert_eq!(report.flags & !StorePositionReport::FLAGS_MASK, 0);
        }
    }
}

/// Runs one `fuzz_state_progress` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        check_progress(data);
        if let Ok((_, payload)) = listing::read_file(data) {
            check_progress(payload);
        }
        check_position_report(data);
    });
    ALLOCATIONS.check("state progress allocations", allocations, data.len() as u64);
}

/// Deterministic seed inputs covering empty, minimal progress, populated
/// progress with partial/held/staged file sets, framed listing file, invalid
/// magic/flags/offsets/ordering, truncated copies, and valid/invalid 49-byte
/// `StorePositionReport` payloads.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut out = vec![Vec::new()];

    let empty_progress = TransferProgress {
        announced_total: 4096,
        ..TransferProgress::default()
    }
    .encode()
    .expect("empty progress encodes");
    out.push(empty_progress.clone());
    out.push(listing::file_bytes(5, &empty_progress));

    let f1 = FileId::new(1, 0, 1).expect("valid file id");
    let f2 = FileId::new(2, 1, 2).expect("valid file id");
    let f3 = FileId::new(3, 2, 1).expect("valid file id");
    let mut held_files = BTreeSet::new();
    held_files.insert(f1);
    let mut staged_files = BTreeSet::new();
    staged_files.insert(f2);

    let full = TransferProgress {
        boundary: 3,
        position: 900,
        announced_total: 65_536,
        seal_len: 512,
        seal_received: 512,
        seal_verified: true,
        seal_hash: [0x5A; SEAL_HASH_LEN],
        intent_len: 1024,
        intent_received: 1024,
        intent_verified: true,
        next_offset: 8192,
        installing: false,
        held_check_failed: false,
        initial_held_bytes: 4096,
        bytes_received: 8192,
        bad_files_rejected: 1,
        partial: Some(PartialFile {
            id: f3,
            received: 2048,
        }),
        held_files,
        staged_files,
    };
    let full_bytes = full.encode().expect("full progress encodes");
    out.push(full_bytes.clone());
    out.push(listing::file_bytes(5, &full_bytes));

    // Corrupted magic, bad version, bad boolean flag, and truncated copy.
    let mut bad_magic = full_bytes.clone();
    bad_magic[0] ^= 0xff;
    out.push(bad_magic);

    let mut bad_ver = full_bytes.clone();
    bad_ver[4] = 99;
    out.push(bad_ver);

    let mut bad_bool = full_bytes.clone();
    // Byte 48 is `seal_verified` right after magic(4) + ver(4) + 5*u64(40).
    bad_bool[48] = 2;
    out.push(bad_bool);

    out.push(full_bytes[..full_bytes.len() - 1].to_vec());

    // Malformed magic-only stub.
    out.push(PROGRESS_MAGIC.to_vec());

    // Valid and invalid 49-byte `StorePositionReport` payloads.
    let report = StorePositionReport {
        applied: 1024,
        runs_owed: 2,
        sealed_boundary: 4,
        sealed_position: 1000,
        seal_hash: [0xA5; SEAL_HASH_LEN],
        flags: StorePositionReport::FLAG_HAS_TABLES | StorePositionReport::FLAG_RECEIVING,
    };
    let raw_report = report.encode().expect("valid report encodes");
    out.push(raw_report.to_vec());

    let mut bad_flags = raw_report;
    bad_flags[48] = 0x80;
    out.push(bad_flags.to_vec());

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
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
