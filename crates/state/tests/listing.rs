//! A checkpoint's intent and seal, the device's record and the damage mark, and the files they
//! lie in.

use zero_rs_state::footer::Counts;
use zero_rs_state::format::{FileId, FormatError, Parity, Settings, TableSettings};
use zero_rs_state::listing::{
    self, DamageCheck, DamageMark, DeviceRecord, Intent, KnownFile, MergeUnderWay, Piece,
    RateSource, Seal, SealedFile,
};
use zero_rs_state::parity::Layout;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, self.below(i as u64 + 1) as usize);
        }
    }
}

fn key(table: u16, n: u64) -> Vec<u8> {
    let mut k = table.to_be_bytes().to_vec();
    k.extend_from_slice(&n.to_be_bytes());
    k
}

fn settings() -> Settings {
    Settings {
        tables: vec![
            TableSettings::records(1),
            TableSettings {
                id: 4,
                bits: 0,
                kind: 2,
                appended: true,
            },
        ],
        ..Settings::default()
    }
}

/// The length of a file of `content` blocks of 16 KiB with 15+1.
fn file_len(content: u32) -> u64 {
    Layout::for_content(content, 16 * 1024, Parity::OneInSixteen)
        .unwrap()
        .file_len()
}

fn sealed_files(rng: &mut Rng, n: usize, boundary: u64) -> Vec<SealedFile> {
    (0..n)
        .map(|i| {
            let b = 1 + rng.below(boundary);
            let mut hash = [0u8; 32];
            for chunk in hash.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next().to_le_bytes());
            }
            SealedFile {
                id: FileId::new(b, rng.below(256) as u32, i as u32).unwrap(),
                level: rng.below(7) as u8,
                len: file_len(1 + rng.below(5_000) as u32),
                footer_hash: hash,
            }
        })
        .collect()
}

fn known(f: &SealedFile, rng: &mut Rng) -> KnownFile {
    let first = rng.below(1 << 40);
    KnownFile {
        id: f.id,
        level: f.level,
        len: f.len,
        first_key: key(1, first),
        last_key: key(1, first + rng.below(1 << 20)),
        counts: Counts {
            entries: 30,
            puts: 10,
            deletes: 10,
            adds: 10,
            ranges: 2,
            key_bytes: 300,
            value_bytes: 3_000,
        },
    }
}

fn intent(rng: &mut Rng, seal: &Seal, small: Vec<u8>) -> Intent {
    let mut files: Vec<KnownFile> = seal.files.iter().map(|f| known(f, rng)).collect();
    files.sort_by_key(|f| f.id);
    let inputs: Vec<FileId> = files.iter().take(3).map(|f| f.id).collect();
    Intent {
        settings: seal.settings.clone(),
        boundary: seal.boundary,
        position: seal.position,
        places: vec![vec![], key(1, 77), key(4, 9)],
        merges: vec![MergeUnderWay {
            inputs,
            cursor: key(1, 5),
        }],
        files,
        pieces: vec![
            Piece {
                boundary: seal.boundary - 1,
                job: 2,
            },
            Piece {
                boundary: seal.boundary,
                job: 1,
            },
        ],
        small,
    }
}

#[test]
fn checkpoint_files_are_framed_as_the_stores_snapshot_files() {
    let payload = b"a payload of some bytes".to_vec();
    let bytes = listing::file_bytes(0x0102_0304_0506_0708, &payload);
    assert_eq!(bytes.len(), 32 + payload.len());
    assert_eq!(&bytes[0..4], b"ZRSS");
    assert_eq!(bytes[4..8], 1u32.to_le_bytes());
    assert_eq!(bytes[8..16], 0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(bytes[16..24], (payload.len() as u64).to_le_bytes());
    assert_eq!(bytes[24..28], zr_base::crc32c(&payload).to_le_bytes());
    assert_eq!(bytes[28..32], zr_base::crc32c(&bytes[..28]).to_le_bytes());
    assert_eq!(
        listing::read_file(&bytes).unwrap(),
        (0x0102_0304_0506_0708, payload.as_slice())
    );
    // Any byte changed, the file cut short or grown, is refused.
    for at in 0..bytes.len() {
        let mut b = bytes.clone();
        b[at] ^= 0x10;
        assert!(listing::read_file(&b).is_err(), "byte {at}");
    }
    for n in 0..bytes.len() {
        assert!(listing::read_file(&bytes[..n]).is_err());
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(listing::read_file(&longer).is_err());
    // Another version, its header whole, is named as such.
    let mut v2 = bytes.clone();
    v2[4] = 2;
    let crc = zr_base::crc32c(&v2[..28]);
    v2[28..32].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        listing::read_file(&v2),
        Err(FormatError::Version { found: 2, .. })
    ));
}

#[test]
fn a_seals_bytes_are_fixed_by_its_list_alone() {
    let mut rng = Rng(3);
    let boundary = 9_000;
    let files = sealed_files(&mut rng, 1_600, boundary);
    let seal = Seal {
        settings: settings(),
        boundary,
        position: 123_456_789,
        files: files.clone(),
    };
    let bytes = seal.encode().unwrap();
    let hash = listing::seal_hash(&bytes);
    // The same list installed in any order gives the same bytes and hash.
    for _ in 0..5 {
        let mut shuffled = files.clone();
        rng.shuffle(&mut shuffled);
        let again = Seal {
            files: shuffled,
            ..seal.clone()
        };
        let b = again.encode().unwrap();
        assert!(b == bytes);
        assert_eq!(listing::seal_hash(&b), hash);
    }
    // It reads back in id order, as written.
    let back = Seal::decode(&bytes).unwrap();
    let mut sorted = files.clone();
    sorted.sort_by_key(|f| f.id);
    assert_eq!(back.files, sorted);
    assert_eq!(back.encode().unwrap(), bytes);
    // 49 bytes a file, after the settings.
    let mut s = Vec::new();
    seal.settings.encode(&mut s);
    assert_eq!(bytes.len(), 8 + s.len() + 8 + 8 + 4 + 1_600 * 49);
    assert_eq!(&bytes[0..4], b"ZRSL");
    // The hash is the first 16 bytes of the SHA-256 of the payload.
    use sha2::Digest;
    assert_eq!(hash[..], sha2::Sha256::digest(&bytes)[..16]);
    // Any change to the list changes the hash.
    let mut other = seal.clone();
    other.files[7].level ^= 1;
    assert_ne!(listing::seal_hash(&other.encode().unwrap()), hash);
    let mut other = seal.clone();
    other.files.pop();
    assert_ne!(listing::seal_hash(&other.encode().unwrap()), hash);
}

#[test]
fn the_intents_small_part_may_differ_and_the_seal_does_not() {
    let mut rng = Rng(5);
    let boundary = 500;
    let seal = Seal {
        settings: settings(),
        boundary,
        position: 1_000_000,
        files: sealed_files(&mut rng, 40, boundary),
    };
    let one = intent(
        &mut Rng(9),
        &seal,
        b"the state as one replica writes it".to_vec(),
    );
    let two = intent(
        &mut Rng(9),
        &seal,
        b"the same state, its map in another order".to_vec(),
    );
    let (b1, b2) = (one.encode().unwrap(), two.encode().unwrap());
    assert_ne!(b1, b2);
    assert_eq!(Intent::decode(&b1).unwrap(), one);
    assert_eq!(Intent::decode(&b2).unwrap(), two);
    assert_eq!(&b1[0..4], b"ZRIN");
    // The two replicas' seals are the same bytes.
    let mut files = seal.files.clone();
    files.reverse();
    let other = Seal {
        files,
        ..seal.clone()
    };
    assert_eq!(seal.encode().unwrap(), other.encode().unwrap());
    // An intent's files and pieces are written in their order too.
    let mut shuffled = one.clone();
    rng.shuffle(&mut shuffled.files);
    shuffled.pieces.reverse();
    assert_eq!(shuffled.encode().unwrap(), b1);
    // An empty small part, no merges, no pieces, no files.
    let bare = Intent {
        settings: Settings::default(),
        boundary: 1,
        position: 0,
        places: vec![],
        merges: vec![],
        files: vec![],
        pieces: vec![],
        small: vec![],
    };
    assert_eq!(Intent::decode(&bare.encode().unwrap()).unwrap(), bare);
}

#[test]
fn intents_and_seals_that_break_their_rules_are_refused() {
    let mut rng = Rng(7);
    let boundary = 100;
    let seal = Seal {
        settings: settings(),
        boundary,
        position: 5,
        files: sealed_files(&mut rng, 10, boundary),
    };
    let good = intent(&mut rng, &seal, vec![1, 2, 3]);
    good.encode().unwrap();
    seal.encode().unwrap();
    let mut cases: Vec<(&str, Result<Vec<u8>, FormatError>)> = Vec::new();
    let mut s = seal.clone();
    s.boundary = 0;
    cases.push(("seal at boundary 0", s.encode()));
    let mut s = seal.clone();
    s.files.push(s.files[3]);
    cases.push(("seal naming a file twice", s.encode()));
    let mut s = seal.clone();
    s.files[0].id = FileId::new(boundary + 1, 0, 0).unwrap();
    cases.push(("seal naming a later file", s.encode()));
    let mut s = seal.clone();
    s.files[0].len += 1;
    cases.push(("seal with a length no file has", s.encode()));
    let mut s = seal.clone();
    // Fifteen content blocks make a file of 17 blocks with their parity and trailer, sixteen
    // one of 19 (20 under 14+2): no file has 18.
    s.files[0].len = 18 * 16 * 1024;
    cases.push(("seal with a length of blocks no file has", s.encode()));
    let mut s = seal.clone();
    s.settings.tier_ratio = 1;
    cases.push(("seal with settings out of range", s.encode()));
    let mut i = good.clone();
    i.boundary = 0;
    cases.push(("intent at boundary 0", i.encode()));
    let mut i = good.clone();
    i.files.push(i.files[0].clone());
    cases.push(("intent naming a file twice", i.encode()));
    let mut i = good.clone();
    i.pieces.push(Piece {
        boundary: boundary + 1,
        job: 1,
    });
    cases.push(("intent with a later piece", i.encode()));
    let mut i = good.clone();
    i.pieces.push(Piece {
        boundary: 3,
        job: 0,
    });
    cases.push(("intent with a piece of job 0", i.encode()));
    let mut i = good.clone();
    i.merges[0].inputs = vec![FileId::new(99, 9, 9).unwrap()];
    cases.push(("intent merging a file it does not know", i.encode()));
    let mut i = good.clone();
    i.merges[0].inputs.reverse();
    cases.push(("intent with inputs out of order", i.encode()));
    let mut i = good.clone();
    i.merges[0].inputs.clear();
    cases.push(("intent with a merge of nothing", i.encode()));
    let mut i = good.clone();
    i.files[2].counts.puts += 1;
    cases.push(("intent with counts that do not add up", i.encode()));
    let mut i = good.clone();
    let file = &mut i.files[1];
    std::mem::swap(&mut file.first_key, &mut file.last_key);
    file.first_key.push(0);
    cases.push(("intent with keys out of order", i.encode()));
    let mut i = good.clone();
    i.places.push(vec![7; 3_000]);
    cases.push(("intent with a key too long", i.encode()));
    for (what, result) in cases {
        assert!(result.is_err(), "{what} was written");
    }
}

#[test]
fn the_devices_record_round_trips_and_refuses_what_breaks_its_rules() {
    let provisional = DeviceRecord {
        rate: 1_000_000_000,
        source: RateSource::Measured {
            window_ms: 2_000,
            run_ms: 10_000,
        },
        found_ms: 1_796_000_000_000,
        provisional: true,
        background_bytes: 0,
        lowered: 0,
        lowered_ms: 0,
    };
    let measured = DeviceRecord {
        rate: 3_200_000_000,
        source: RateSource::Measured {
            window_ms: 60_000,
            run_ms: 600_000,
        },
        provisional: false,
        background_bytes: 1 << 40,
        lowered: 2_400_000_000,
        lowered_ms: 1_796_000_100_000,
        ..provisional
    };
    let stated = DeviceRecord {
        rate: 6_000_000_000,
        source: RateSource::Stated,
        provisional: false,
        ..provisional
    };
    for r in [provisional, measured, stated] {
        let bytes = r.encode().unwrap();
        assert_eq!(bytes.len(), listing::DEVICE_RECORD_LEN);
        assert_eq!(&bytes[0..4], b"ZRDV");
        assert_eq!(DeviceRecord::decode(&bytes).unwrap(), r);
        let file = listing::file_bytes(0, &bytes);
        let (_, payload) = listing::read_file(&file).unwrap();
        assert_eq!(DeviceRecord::decode(payload).unwrap(), r);
    }
    let bad = [
        DeviceRecord { rate: 0, ..stated },
        DeviceRecord {
            provisional: true,
            ..stated
        },
        DeviceRecord {
            source: RateSource::Measured {
                window_ms: 0,
                run_ms: 10,
            },
            ..provisional
        },
        DeviceRecord {
            source: RateSource::Measured {
                window_ms: 11,
                run_ms: 10,
            },
            ..provisional
        },
        DeviceRecord {
            lowered: measured.rate,
            ..measured
        },
        DeviceRecord {
            lowered_ms: 0,
            ..measured
        },
        DeviceRecord {
            lowered: 0,
            ..measured
        },
    ];
    for r in bad {
        assert!(r.encode().is_err(), "{r:?}");
    }
}

#[test]
fn damage_marks_name_their_file_block_and_check() {
    let file = FileId::new(4_000, 3, 17).unwrap();
    for check in [
        DamageCheck::Checksum,
        DamageCheck::Misplaced,
        DamageCheck::Named,
        DamageCheck::Rules,
        DamageCheck::Parity,
        DamageCheck::Read,
    ] {
        let mark = DamageMark {
            file,
            block: 4_095,
            check,
        };
        let bytes = mark.encode();
        assert_eq!(bytes.len(), listing::DAMAGE_MARK_LEN);
        assert_eq!(DamageMark::decode(&bytes).unwrap(), mark);
        assert_eq!(DamageCheck::from_byte(check as u8), Some(check));
        assert_eq!(
            mark.file_name(),
            format!("{:016x}-00000fff.damage", file.get())
        );
    }
    assert_eq!(DamageCheck::from_byte(0), None);
    assert_eq!(DamageCheck::from_byte(7), None);
}

/// Every payload, damaged anywhere, is refused or reads as what encodes to the same bytes.
#[test]
fn damaged_payloads_never_panic_and_only_the_one_encoding_reads() {
    let mut rng = Rng(21);
    let seal = Seal {
        settings: settings(),
        boundary: 300,
        position: 77,
        files: sealed_files(&mut rng, 12, 300),
    };
    let intent = intent(&mut rng, &seal, vec![9; 40]);
    let device = DeviceRecord {
        rate: 1 << 30,
        source: RateSource::Measured {
            window_ms: 2_000,
            run_ms: 10_000,
        },
        found_ms: 5,
        provisional: true,
        background_bytes: 6,
        lowered: 0,
        lowered_ms: 0,
    };
    let mark = DamageMark {
        file: FileId::new(1, 0, 0).unwrap(),
        block: 3,
        check: DamageCheck::Parity,
    };
    type Read = fn(&[u8]) -> Option<Vec<u8>>;
    let payloads: [(Vec<u8>, Read); 4] = [
        (seal.encode().unwrap(), |b| {
            Seal::decode(b).ok().map(|s| s.encode().unwrap())
        }),
        (intent.encode().unwrap(), |b| {
            Intent::decode(b).ok().map(|i| i.encode().unwrap())
        }),
        (device.encode().unwrap(), |b| {
            DeviceRecord::decode(b).ok().map(|d| d.encode().unwrap())
        }),
        (mark.encode(), |b| {
            DamageMark::decode(b).ok().map(|m| m.encode())
        }),
    ];
    for (bytes, read) in &payloads {
        assert_eq!(read(bytes).as_ref(), Some(bytes));
        for n in 0..bytes.len() {
            assert_eq!(read(&bytes[..n]), None, "cut to {n}");
        }
        for _ in 0..3_000 {
            let mut b = bytes.clone();
            let at = rng.below(b.len() as u64) as usize;
            b[at] = rng.next() as u8;
            if let Some(again) = read(&b) {
                assert_eq!(again, b);
            }
        }
        // No payload reads as another's.
        for (other, other_read) in &payloads {
            if other != bytes {
                assert_eq!(other_read(bytes), None);
            }
        }
    }
}
