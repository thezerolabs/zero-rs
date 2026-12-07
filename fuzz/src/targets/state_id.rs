//! `fuzz_state_id`: a run file's id by its place, its name, and the settings
//! fixed at format, whatever their bytes.
//!
//! Eight bytes are an id: refused, or packed back to themselves from their
//! boundary, job and index. The input as text is a file's name: a name read
//! is the id's own spelling. The input as recorded settings is refused or
//! read, and settings read are their own encoding and equal to themselves
//! field by field.

use zr_state::format::{FileId, Parity, Settings, TableSettings};

use crate::work::{Linear, counted};

/// Constant allocation ceiling for decoding an id, file name, and settings.
const ALLOCATIONS: Linear = Linear {
    base: 32,
    per_unit: 0,
};

/// Runs one `fuzz_state_id` input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        if let Some(raw) = data.first_chunk::<8>() {
            let raw = u64::from_le_bytes(*raw);
            match FileId::from_u64(raw) {
                Ok(id) => {
                    assert_eq!(id.get(), raw);
                    assert_eq!(
                        FileId::new(id.boundary(), id.job(), id.index()).expect("valid id parts"),
                        id
                    );
                    assert_eq!(FileId::parse_file_name(&id.file_name()), Some(id));
                }
                Err(_) => assert!(raw >> 20 == 0),
            }
            let b = raw >> 20;
            let j = (raw >> 8) as u32 & 0x3ff;
            let i = raw as u32 & 0x1fff;
            if let Ok(id) = FileId::new(b, j, i) {
                assert_eq!((id.boundary(), id.job(), id.index()), (b, j, i));
            } else {
                assert!(b == 0 || j > 255 || i > 4095);
            }
        }
        if let Ok(name) = std::str::from_utf8(data)
            && let Some(id) = FileId::parse_file_name(name)
        {
            assert_eq!(id.file_name(), name);
        }
        if let Ok((settings, used)) = Settings::decode(data) {
            let mut again = Vec::new();
            settings.encode(&mut again);
            assert_eq!(again, data[..used]);
            settings.validate().expect("decoded settings validate");
            settings
                .compare(&settings)
                .expect("settings match themselves");
            let _ = settings.compare(&Settings::default());
        }
    });
    ALLOCATIONS.check("state id allocations", allocations, data.len() as u64);
}

/// Deterministic seed inputs: empty, zero id, valid min/max ids, file names,
/// default and multi-table encoded `Settings`, and mutated/truncated settings.
pub fn seeds() -> Vec<Vec<u8>> {
    let first = FileId::new(1, 0, 0).expect("valid file id");
    let max_parts = FileId::new(42, 255, 4095).expect("valid file id");

    let mut default_settings = Vec::new();
    Settings::default().encode(&mut default_settings);

    let custom = Settings {
        block_size: 4096,
        parity: Parity::FourteenPlusTwo,
        tables: vec![
            TableSettings::records(1),
            TableSettings {
                id: 2,
                bits: 0,
                kind: 2,
                appended: true,
            },
        ],
        ..Settings::default()
    };
    let mut custom_settings = Vec::new();
    custom.encode(&mut custom_settings);

    let mut flipped_settings = custom_settings.clone();
    flipped_settings[0] ^= 0x01;
    let truncated_settings = default_settings[..default_settings.len() - 1].to_vec();

    vec![
        Vec::new(),
        0u64.to_le_bytes().to_vec(),
        first.get().to_le_bytes().to_vec(),
        max_parts.get().to_le_bytes().to_vec(),
        first.file_name().into_bytes(),
        max_parts.file_name().into_bytes(),
        b"0000000000000000.run".to_vec(),
        default_settings,
        custom_settings,
        flipped_settings,
        truncated_settings,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        assert!(Settings::decode(&corpus[7]).is_ok());
        assert!(Settings::decode(&corpus[8]).is_ok());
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
