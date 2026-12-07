//! `fuzz_state_seal`: a checkpoint's seal, whatever its bytes.
//!
//! The input is read as a seal's payload, then as a seal's file, then as the
//! payload of a file whose header is made to pass. A seal is refused or read,
//! never a panic; a seal read is its own encoding, so its hash is fixed by
//! its bytes; and a file whose checksum fails is refused.

use zr_state::format::{FileId, Settings, TableSettings};
use zr_state::listing::{self, Seal, SealedFile};
use zr_state::parity::Layout;

use crate::work::{Linear, counted};

/// Linear allocation ceiling relative to input byte length.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 1,
};

fn check(payload: &[u8]) {
    if let Ok(seal) = Seal::decode(payload) {
        let again = seal.encode().expect("decoded seal re-encodes");
        assert_eq!(again, payload);
        assert_eq!(listing::seal_hash(&again), listing::seal_hash(payload));
        let mut reversed = seal.clone();
        reversed.files.reverse();
        assert_eq!(
            reversed.encode().expect("reordered seal re-encodes"),
            payload
        );
    }
}

/// Runs one `fuzz_state_seal` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        check(data);
        if let Ok((_, payload)) = listing::read_file(data) {
            check(payload);
        }
        let file = listing::file_bytes(7, data);
        assert_eq!(
            listing::read_file(&file).expect("framed file reads"),
            (7, data)
        );
        if let Some(last) = file.last().copied() {
            let mut bad = file.clone();
            let n = bad.len();
            bad[n - 1] = last ^ 1;
            assert!(listing::read_file(&bad).is_err());
        }
    });
    ALLOCATIONS.check("state seal allocations", allocations, data.len() as u64);
}

/// Deterministic seed inputs: empty, empty-file seal, two-file seal with valid
/// parity-adjusted file lengths, framed listing file, flipped, and truncated copies.
pub fn seeds() -> Vec<Vec<u8>> {
    let settings = Settings {
        block_size: 4096,
        tables: vec![TableSettings::records(1)],
        ..Settings::default()
    };
    let len_two = Layout::for_content(2, settings.block_size as usize, settings.parity)
        .expect("valid layout")
        .file_len();
    let len_ten = Layout::for_content(10, settings.block_size as usize, settings.parity)
        .expect("valid layout")
        .file_len();

    let empty = Seal {
        settings: Settings::default(),
        boundary: 1,
        position: 0,
        files: Vec::new(),
    }
    .encode()
    .expect("valid empty seal");

    let two_files = Seal {
        settings,
        boundary: 3,
        position: 99,
        files: vec![
            SealedFile {
                id: FileId::new(1, 0, 0).expect("valid file id"),
                level: 0,
                len: len_two,
                footer_hash: [0x11; 32],
            },
            SealedFile {
                id: FileId::new(3, 1, 0).expect("valid file id"),
                level: 1,
                len: len_ten,
                footer_hash: [0x22; 32],
            },
        ],
    }
    .encode()
    .expect("valid two-file seal");

    let framed = listing::file_bytes(7, &two_files);
    let mut bad_file = framed.clone();
    if let Some(last) = bad_file.last_mut() {
        *last ^= 0x01;
    }
    let truncated = empty[..empty.len() - 1].to_vec();

    vec![Vec::new(), empty, two_files, framed, bad_file, truncated]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        assert!(Seal::decode(&corpus[1]).is_ok());
        assert!(Seal::decode(&corpus[2]).is_ok());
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
