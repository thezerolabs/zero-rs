//! `fuzz_state_intent`: a checkpoint's intent, whatever its bytes.
//!
//! The input is read as an intent's payload, then as an intent's file. An
//! intent is refused or read, never a panic, and an intent read is its own
//! encoding regardless of the in-memory order of its files and pieces.

use zr_state::footer::Counts;
use zr_state::format::{FileId, Settings, TableSettings};
use zr_state::listing::{self, Intent, KnownFile, MergeUnderWay, Piece};

use crate::work::{Linear, counted};

/// Linear allocation ceiling relative to input byte length.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 1,
};

fn check(payload: &[u8]) {
    if let Ok(intent) = Intent::decode(payload) {
        assert_eq!(intent.encode().expect("decoded intent re-encodes"), payload);
        let mut reversed = intent.clone();
        reversed.files.reverse();
        reversed.pieces.reverse();
        assert_eq!(
            reversed.encode().expect("reordered intent re-encodes"),
            payload
        );
    }
}

/// Runs one `fuzz_state_intent` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        check(data);
        if let Ok((_, payload)) = listing::read_file(data) {
            check(payload);
        }
    });
    ALLOCATIONS.check("state intent allocations", allocations, data.len() as u64);
}

/// Deterministic seed inputs: empty, minimal intent, populated intent with
/// known files / active merge / pieces / small snapshot, framed listing file,
/// flipped, and truncated copies.
pub fn seeds() -> Vec<Vec<u8>> {
    let minimal = Intent {
        settings: Settings::default(),
        boundary: 1,
        position: 0,
        places: Vec::new(),
        merges: Vec::new(),
        files: Vec::new(),
        pieces: Vec::new(),
        small: Vec::new(),
    }
    .encode()
    .expect("valid minimal intent");

    let f1 = FileId::new(1, 0, 0).expect("valid file id");
    let f2 = FileId::new(2, 0, 1).expect("valid file id");
    let populated = Intent {
        settings: Settings {
            tables: vec![TableSettings::records(1)],
            ..Settings::default()
        },
        boundary: 2,
        position: 120,
        places: vec![Vec::new(), b"\x00\x01mid".to_vec()],
        merges: vec![MergeUnderWay {
            inputs: vec![f1, f2],
            cursor: b"\x00\x01c".to_vec(),
        }],
        files: vec![
            KnownFile {
                id: f1,
                level: 0,
                len: 16_384,
                first_key: b"\x00\x01a".to_vec(),
                last_key: b"\x00\x01m".to_vec(),
                counts: Counts {
                    entries: 2,
                    puts: 1,
                    deletes: 1,
                    key_bytes: 6,
                    value_bytes: 4,
                    ..Counts::default()
                },
            },
            KnownFile {
                id: f2,
                level: 1,
                len: 32_768,
                first_key: b"\x00\x01k".to_vec(),
                last_key: b"\x00\x01z".to_vec(),
                counts: Counts {
                    entries: 1,
                    puts: 1,
                    ranges: 1,
                    key_bytes: 3,
                    value_bytes: 8,
                    ..Counts::default()
                },
            },
        ],
        pieces: vec![
            Piece {
                boundary: 1,
                job: 1,
            },
            Piece {
                boundary: 2,
                job: 2,
            },
        ],
        small: b"small-snapshot".to_vec(),
    }
    .encode()
    .expect("valid populated intent");

    let framed = listing::file_bytes(120, &populated);
    let mut flipped = populated.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x80;
    let truncated = minimal[..minimal.len() - 1].to_vec();

    vec![Vec::new(), minimal, populated, framed, flipped, truncated]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        assert!(Intent::decode(&corpus[1]).is_ok());
        assert!(Intent::decode(&corpus[2]).is_ok());
        for (i, seed) in corpus.iter().enumerate() {
            assert!(
                seed.len() <= 65_536,
                "seed {i} is {} bytes, above target max_len 65536",
                seed.len()
            );
            run(seed);
        }
    }
}
