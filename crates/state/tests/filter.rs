//! Filter parts: the hash the format fixes, the probes, and how often a part lets an absent
//! key through.

use zero_rs_state::block::{self, BlockKind, HEADER, TRAILER};
use zero_rs_state::filter::{self, FilterPart, PART_HEADER};
use zero_rs_state::format::{FileId, FormatError};

const BS: usize = 16 * 1024;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn run() -> FileId {
    FileId::new(3, 0, 1).unwrap()
}

#[test]
fn the_key_hash_is_xxh64_with_seed_zero() {
    // The hash is fixed by the format; these are XXH64's published answers.
    assert_eq!(filter::key_hash(b""), 0xef46_db37_51d8_e999);
    assert_eq!(filter::key_hash(b"a"), 0xd24e_c4f1_a98c_6e5b);
    assert_eq!(filter::key_hash(b"abc"), 0x44bc_2cf5_ad77_0999);
    assert_eq!(
        filter::key_hash(b"Nobody inspects the spammish repetition"),
        0xfbce_a83c_8a37_8bf1
    );
    // Every length up to two stripes takes its own path through the tail; none collide here.
    let bytes: Vec<u8> = (0..80u8).collect();
    let mut seen: Vec<u64> = (0..=80).map(|n| filter::key_hash(&bytes[..n])).collect();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 81);
}

#[test]
fn probes_are_bits_times_ln2_from_a_table() {
    assert_eq!(filter::probes(0), 0);
    let expected = [
        (1, 1),
        (2, 1),
        (3, 2),
        (4, 3),
        (5, 3),
        (6, 4),
        (7, 5),
        (8, 6),
        (9, 6),
        (10, 7),
        (12, 8),
        (16, 11),
        (20, 14),
        (22, 15),
        (26, 18),
    ];
    for (bits, k) in expected {
        assert_eq!(filter::probes(bits), k, "{bits} bits");
    }
    // The table is round(bits * ln 2), at least 1.
    for bits in 1..=26u8 {
        let k = (f64::from(bits) * std::f64::consts::LN_2).round().max(1.0) as u8;
        assert_eq!(filter::probes(bits), k, "{bits} bits");
    }
    assert_eq!(filter::bits_for_level(10, true), 10);
    assert_eq!(filter::bits_for_level(10, false), 16);
    assert_eq!(filter::bits_for_level(20, false), 26);
    assert_eq!(filter::bits_for_level(0, false), 0);
    assert_eq!(filter::bits_for_level(0, true), 0);
}

#[test]
fn a_part_fills_at_most_one_block() {
    let array_bits = (BS - HEADER - TRAILER - PART_HEADER) * 8 / 64 * 64;
    assert_eq!(array_bits, 130_752);
    assert_eq!(filter::part_capacity(BS, 10), 13_075);
    assert_eq!(filter::part_capacity(BS, 16), 8_172);
    assert_eq!(filter::part_capacity(BS, 20), 6_537);
    assert_eq!(filter::part_capacity(BS, 26), 5_028);
    assert_eq!(filter::part_capacity(BS, 0), 0);
    for bits in [1, 10, 16, 20, 26] {
        let cap = filter::part_capacity(BS, bits);
        let hashes: Vec<u64> = (0..cap as u64)
            .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15))
            .collect();
        let mut block = vec![0u8; BS];
        let crc = filter::write_part(&mut block, run(), 12, 7, bits, &hashes).unwrap();
        assert_eq!(block::trailer_crc(&block), crc);
        let part = FilterPart::parse(&block, run(), 12).unwrap();
        assert_eq!(
            (part.table(), part.bits(), part.keys()),
            (7, bits, cap as u32)
        );
        assert!(hashes.iter().all(|&h| part.may_contain(h)));
        // One more is refused.
        let mut more = hashes.clone();
        more.push(1);
        let mut block = vec![0u8; BS];
        assert!(filter::write_part(&mut block, run(), 12, 7, bits, &more).is_err());
    }
    let mut block = vec![0u8; BS];
    assert!(filter::write_part(&mut block, run(), 12, 7, 0, &[1]).is_err());
    assert!(filter::write_part(&mut block, run(), 12, 7, 27, &[1]).is_err());
}

/// The share of absent keys a Bloom filter with these numbers lets through, ideally.
fn ideal(bits: u8, keys: usize, m: usize) -> f64 {
    let k = f64::from(filter::probes(bits));
    (1.0 - (-k * keys as f64 / m as f64).exp()).powf(k)
}

#[test]
fn filters_miss_as_declared() {
    let mut rng = Rng(21);
    for (bits, probes_each) in [(10u8, 1_000_000usize), (16, 2_000_000), (20, 4_000_000)] {
        let mut through = 0usize;
        let mut asked = 0usize;
        let mut expected = 0.0;
        // Full parts and parts a third full: a part that is not full answers no worse.
        for keys in [
            filter::part_capacity(BS, bits),
            filter::part_capacity(BS, bits) / 3,
        ] {
            let mut keys_in = Vec::with_capacity(keys);
            for _ in 0..keys {
                let mut key = vec![0, 1];
                key.extend_from_slice(&rng.next().to_be_bytes());
                key.extend_from_slice(&rng.next().to_be_bytes()[..4]);
                keys_in.push(filter::key_hash(&key));
            }
            let mut block = vec![0u8; BS];
            filter::write_part(&mut block, run(), 0, 1, bits, &keys_in).unwrap();
            let part = FilterPart::parse(&block, run(), 0).unwrap();
            assert!(
                keys_in.iter().all(|&h| part.may_contain(h)),
                "a key in it not found"
            );
            let m = (keys * usize::from(bits)).div_ceil(64) * 64;
            for _ in 0..probes_each / 2 {
                // Absent keys: another table's, so never one put in.
                let mut key = vec![0, 2];
                key.extend_from_slice(&rng.next().to_be_bytes());
                key.extend_from_slice(&rng.next().to_be_bytes()[..4]);
                if part.may_contain(filter::key_hash(&key)) {
                    through += 1;
                }
                asked += 1;
            }
            expected += ideal(bits, keys, m) * (probes_each / 2) as f64;
        }
        let share = through as f64 / asked as f64;
        let ideal_share = expected / asked as f64;
        assert!(
            share <= 2.0 * ideal_share,
            "{bits} bits a key: {share:.6} of absent keys let through, ideally {ideal_share:.6}"
        );
        assert!(
            through > 0,
            "{bits} bits a key: no absent key let through in {asked}"
        );
    }
}

/// A change made to a filter part's block.
type Change<'a> = Box<dyn Fn(&mut Vec<u8>) + 'a>;

#[test]
fn damaged_filter_parts_are_refused() {
    let hashes: Vec<u64> = (0..1000u64)
        .map(|i| i.wrapping_mul(0x2545_f491_4f6c_dd1d))
        .collect();
    let mut good = vec![0u8; BS];
    filter::write_part(&mut good, run(), 4, 9, 10, &hashes).unwrap();
    FilterPart::parse(&good, run(), 4).unwrap();
    assert!(matches!(
        FilterPart::parse(&good, run(), 5),
        Err(FormatError::Misplaced { .. })
    ));
    let mut flipped = good.clone();
    flipped[HEADER + PART_HEADER + 5] ^= 1;
    assert!(FilterPart::parse(&flipped, run(), 4).is_err());
    // Bytes that break the part's rules under a checksum that passes.
    let body = HEADER;
    let cases: Vec<(&str, Change<'_>)> = vec![
        ("probes not the table's", Box::new(|b| b[body + 3] = 6)),
        ("bits past the limit", Box::new(|b| b[body + 2] = 27)),
        ("no bits", Box::new(|b| b[body + 2] = 0)),
        (
            "m not a multiple of 64",
            Box::new(|b| b[body + 8] = b[body + 8].wrapping_add(1)),
        ),
        (
            "m not keys times bits",
            Box::new(|b| b[body + 9] = b[body + 9].wrapping_add(1)),
        ),
        ("reserved not zero", Box::new(|b| b[body + 12] = 1)),
        (
            "a byte past the array",
            Box::new(|b| b[BS - TRAILER - 1] = 1),
        ),
        (
            "no keys",
            Box::new(|b| b[body + 4..body + 8].copy_from_slice(&[0; 4])),
        ),
    ];
    for (what, change) in cases {
        let mut b = good.clone();
        change(&mut b);
        block::seal(&mut b, run(), 4, BlockKind::Filter, 0);
        assert!(FilterPart::parse(&b, run(), 4).is_err(), "{what}");
    }
    let mut b = good.clone();
    block::seal(&mut b, run(), 4, BlockKind::Filter, 1);
    assert!(FilterPart::parse(&b, run(), 4).is_err(), "a count");
    let mut b = good.clone();
    block::seal(&mut b, run(), 4, BlockKind::Index, 0);
    assert!(FilterPart::parse(&b, run(), 4).is_err(), "another kind");
    // Whatever the bytes under a checksum that passes, a part is refused or read, never a
    // panic, and a part read answers for any hash.
    let mut rng = Rng(5);
    for _ in 0..50_000 {
        let mut b = good.clone();
        for _ in 0..1 + rng.next() % 3 {
            let at = HEADER + (rng.next() as usize) % (BS - HEADER - TRAILER);
            b[at] = rng.next() as u8;
        }
        if rng.next().is_multiple_of(4) {
            let at = HEADER + (rng.next() as usize) % PART_HEADER;
            b[at] = rng.next() as u8;
        }
        block::seal(&mut b, run(), 4, BlockKind::Filter, 0);
        if let Ok(part) = FilterPart::parse(&b, run(), 4) {
            for _ in 0..8 {
                part.may_contain(rng.next());
            }
        }
    }
}
