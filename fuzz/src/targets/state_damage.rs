//! `fuzz_state_damage`: a damage mark, whatever its bytes.
//!
//! The input is read as a mark's payload, then as its file. A mark is refused
//! or read, never a panic, and a mark read is its own encoding and has one
//! file name.

use zr_state::format::FileId;
use zr_state::listing::{self, DamageCheck, DamageMark};

use crate::work::{Linear, counted};

/// Constant allocation ceiling for decoding a fixed-size damage mark.
const ALLOCATIONS: Linear = Linear {
    base: 16,
    per_unit: 0,
};

fn check(payload: &[u8]) {
    if let Ok(mark) = DamageMark::decode(payload) {
        assert_eq!(mark.encode(), payload);
        assert_eq!(payload.len(), listing::DAMAGE_MARK_LEN);
        assert_eq!(
            mark.file_name(),
            format!("{:016x}-{:08x}.damage", mark.file.get(), mark.block)
        );
    }
}

/// Runs one `fuzz_state_damage` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        check(data);
        if let Ok((_, payload)) = listing::read_file(data) {
            check(payload);
        }
    });
    ALLOCATIONS.check("state damage allocations", allocations, data.len() as u64);
}

/// Deterministic seed inputs: empty, every `DamageCheck` variant, a framed
/// listing file, an invalid check code, a flipped byte, and a truncated copy.
pub fn seeds() -> Vec<Vec<u8>> {
    let file = FileId::new(3, 1, 2).expect("valid file id");
    let mut seeds = vec![Vec::new()];
    for (i, kind) in [
        DamageCheck::Checksum,
        DamageCheck::Misplaced,
        DamageCheck::Named,
        DamageCheck::Rules,
        DamageCheck::Parity,
        DamageCheck::Read,
    ]
    .into_iter()
    .enumerate()
    {
        let payload = DamageMark {
            file,
            block: i as u32,
            check: kind,
        }
        .encode();
        if i == 0 {
            seeds.push(listing::file_bytes(3, &payload));
            let mut bad_kind = payload.clone();
            bad_kind[20] = 99;
            seeds.push(bad_kind);
            seeds.push(payload[..payload.len() - 1].to_vec());
        }
        seeds.push(payload);
    }
    seeds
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
