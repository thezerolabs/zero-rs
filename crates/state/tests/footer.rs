//! The footer of a run file.

use zero_rs_state::block::{self, BlockKind, HEADER, TRAILER};
use zero_rs_state::footer::{self, Counts, Footer, TableRange};
use zero_rs_state::format::{FileId, FormatError, Parity};
use zero_rs_state::index::{DirEntry, PartEntry};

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

fn key(table: u16, n: u64) -> Vec<u8> {
    let mut k = table.to_be_bytes().to_vec();
    k.extend_from_slice(&n.to_be_bytes());
    k
}

/// A footer with every field set, `parts` filter parts and `index` index blocks.
fn sample(parts: usize, index: usize) -> Footer {
    let id = FileId::new(1234, 3, 2).unwrap();
    let data_blocks = 4000;
    let ranges = 2;
    let first_part = data_blocks + ranges;
    let per_part = data_blocks / parts.max(1) as u32;
    let parts: Vec<PartEntry> = (0..parts)
        .map(|p| PartEntry {
            table: 1,
            bits: 16,
            keys: 8000,
            first_block: p as u32 * per_part,
            last_block: (p as u32 + 1) * per_part - 1,
            slot: first_part + p as u32,
            crc: 0x1000 + p as u32,
            first_key: key(1, p as u64 * 1000),
            last_key: key(1, p as u64 * 1000 + 999),
        })
        .collect();
    let first_index = first_part + parts.len() as u32;
    // The index blocks name every data block between them.
    let each = data_blocks / index as u32;
    let index: Vec<DirEntry> = (0..index)
        .map(|i| DirEntry {
            slot: first_index + i as u32,
            crc: 0x2000 + i as u32,
            entries: if i + 1 == index {
                data_blocks - each * (index as u32 - 1)
            } else {
                each
            },
            last_key: key(1, i as u64 * 10_000 + 9_999),
        })
        .collect();
    Footer {
        id,
        level: 3,
        last: true,
        block_size: BS as u32,
        parity: Parity::OneInSixteen,
        first_position: 1_000,
        last_position: 900_000,
        counts: Counts {
            entries: 900,
            puts: 700,
            deletes: 150,
            adds: 50,
            ranges: 7,
            key_bytes: 9_000,
            value_bytes: 90_000,
        },
        data_blocks,
        range_crcs: vec![0xaaaa, 0xbbbb],
        first_key: key(1, 0),
        last_key: key(2, 77),
        inputs: vec![
            FileId::new(1000, 0, 0).unwrap(),
            FileId::new(1000, 0, 1).unwrap(),
            FileId::new(1200, 2, 0).unwrap(),
        ],
        tables: vec![
            TableRange {
                table: 1,
                entries: 800,
                ranges: 5,
                first_key: key(1, 0),
                last_key: key(1, 9_999_999),
            },
            TableRange {
                table: 2,
                entries: 100,
                ranges: 2,
                first_key: key(2, 0),
                last_key: key(2, 77),
            },
        ],
        parts,
        index,
    }
}

#[test]
fn footers_round_trip_byte_for_byte() {
    for (parts, index) in [(0, 1), (4, 1), (40, 14), (400, 700)] {
        let footer = sample(parts, index);
        let bytes = footer.encode();
        assert_eq!(&bytes[0..4], b"ZRSF");
        assert_eq!(
            u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize,
            bytes.len()
        );
        assert_eq!(
            u64::from_le_bytes(bytes[12..20].try_into().unwrap()),
            footer.id.get()
        );
        let back = Footer::decode(&bytes).unwrap();
        assert_eq!(back, footer);
        assert_eq!(back.encode(), bytes);
        assert_eq!(footer.filter_bytes(), (parts * BS) as u64);
        assert_eq!(footer.index_bytes(), (index * BS) as u64);
        let f = Footer::blocks_for(bytes.len(), BS);
        assert_eq!(f, bytes.len().div_ceil(BS - HEADER - TRAILER));
        assert_eq!(
            footer.content_blocks(bytes.len()),
            u64::from(footer.data_blocks) + 2 + parts as u64 + index as u64 + f as u64
        );
        // Written into its blocks at the end of the content, read back from them.
        let first = footer.first_footer_slot();
        let mut blocks = vec![0u8; f * BS];
        Footer::write_blocks(&bytes, &mut blocks, BS, footer.id, first);
        for (i, b) in blocks.chunks(BS).enumerate() {
            let h = block::check(b, footer.id, first + i as u32).unwrap();
            assert_eq!(h.kind, BlockKind::Footer);
            assert_eq!(usize::from(h.count), f);
        }
        let last = &blocks[(f - 1) * BS..];
        assert_eq!(
            Footer::blocks_named(last, footer.id, first + f as u32 - 1).unwrap(),
            f as u32
        );
        assert_eq!(
            Footer::read_blocks(&blocks, BS, footer.id, first).unwrap(),
            footer
        );
        // Read as another file's, or from another place.
        let other = FileId::new(1234, 3, 3).unwrap();
        assert!(Footer::read_blocks(&blocks, BS, other, first).is_err());
        assert!(Footer::read_blocks(&blocks, BS, footer.id, first + 1).is_err());
        assert!(Footer::read_blocks(&blocks[BS..], BS, footer.id, first).is_err());
    }
}

#[test]
fn footers_with_any_byte_wrong_are_refused() {
    let footer = sample(40, 14);
    let bytes = footer.encode();
    for at in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[at] ^= 0x10;
        assert!(Footer::decode(&bad).is_err(), "a flip at {at}");
    }
    for n in 0..bytes.len() {
        assert!(Footer::decode(&bytes[..n]).is_err(), "a prefix of {n}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Footer::decode(&longer).is_err());
}

/// Encodes `footer` and decodes it again, its checksum and length made to pass.
fn reread(footer: &Footer) -> Result<Footer, FormatError> {
    Footer::decode(&footer.encode())
}

/// A change made to a footer that breaks one of its rules.
type Change = Box<dyn Fn(&mut Footer)>;

#[test]
fn footers_that_break_their_rules_are_refused() {
    let good = sample(40, 14);
    reread(&good).unwrap();
    let cases: Vec<(&str, Change)> = vec![
        ("inputs out of order", Box::new(|f| f.inputs.swap(0, 2))),
        ("an input twice", Box::new(|f| f.inputs[1] = f.inputs[0])),
        (
            "an input not older",
            Box::new(|f| f.inputs.push(FileId::new(1234, 3, 2).unwrap())),
        ),
        (
            "counts that do not add up",
            Box::new(|f| f.counts.puts += 1),
        ),
        (
            "table counts that do not add up",
            Box::new(|f| f.tables[0].entries += 1),
        ),
        (
            "ranges that do not add up",
            Box::new(|f| f.tables[1].ranges += 1),
        ),
        ("tables out of order", Box::new(|f| f.tables.swap(0, 1))),
        (
            "a table's key of another table",
            Box::new(|f| f.tables[0].last_key = key(2, 0)),
        ),
        (
            "first key after last",
            Box::new(|f| f.first_key = key(3, 0)),
        ),
        (
            "positions backwards",
            Box::new(|f| f.first_position = 1_000_000),
        ),
        ("block size", Box::new(|f| f.block_size = 12_000)),
        ("a part's place", Box::new(|f| f.parts[3].slot += 1)),
        (
            "a part past the data",
            Box::new(|f| f.parts[39].last_block = 4000),
        ),
        (
            "parts that overlap",
            Box::new(|f| f.parts[3].first_block -= 1),
        ),
        ("a part with no keys", Box::new(|f| f.parts[3].keys = 0)),
        ("a part's bits", Box::new(|f| f.parts[3].bits = 27)),
        ("an index block's place", Box::new(|f| f.index[2].slot += 1)),
        ("index keys out of order", Box::new(|f| f.index.swap(2, 3))),
        (
            "an index block with no entries",
            Box::new(|f| f.index[2].entries = 0),
        ),
        ("no index", Box::new(|f| f.index.clear())),
        ("no data", Box::new(|f| f.data_blocks = 0)),
        (
            "index entries fewer than the data",
            Box::new(|f| f.data_blocks = 4300),
        ),
    ];
    for (what, change) in cases {
        let mut f = good.clone();
        change(&mut f);
        assert!(reread(&f).is_err(), "{what}");
    }
}

#[test]
fn damaged_footers_never_panic_and_only_the_one_encoding_reads() {
    // What the fuzz target of footers checks, from a fixed seed: whatever its bytes, with its
    // checksum made to pass, a footer is refused or read, and a footer read is its own
    // encoding.
    let bytes = sample(40, 14).encode();
    let mut rng = Rng(8);
    let mut read = 0;
    for _ in 0..50_000 {
        let mut b = bytes.clone();
        for _ in 0..1 + rng.next() % 2 {
            let at = 12 + (rng.next() as usize) % (b.len() - 16);
            b[at] = rng.next() as u8;
        }
        let n = b.len();
        let crc = zr_base::crc32c(&b[..n - 4]);
        b[n - 4..].copy_from_slice(&crc.to_le_bytes());
        if let Ok(f) = Footer::decode(&b) {
            read += 1;
            assert_eq!(f.encode(), b);
        }
    }
    assert!(read > 0);
}

#[test]
fn the_footer_hash_is_sha256_of_index_and_footer() {
    assert_eq!(
        footer::footer_hash(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );
}

#[test]
fn footer_allows_earlier_job_at_same_boundary_and_rejects_same_or_later_job() {
    let mut good = sample(4, 2);
    good.inputs.push(FileId::new(1234, 0, 0).unwrap());
    assert_eq!(reread(&good).unwrap(), good);

    let mut same_job = good.clone();
    same_job.inputs.push(FileId::new(1234, 3, 0).unwrap());
    assert!(reread(&same_job).is_err());

    let mut later_job = good.clone();
    later_job.inputs.push(FileId::new(1234, 4, 0).unwrap());
    assert!(reread(&later_job).is_err());

    let mut later_boundary = good;
    later_boundary.inputs.push(FileId::new(1235, 0, 0).unwrap());
    assert!(reread(&later_boundary).is_err());
}

fn reseal_crc(bytes: &mut [u8]) {
    let n = bytes.len();
    let crc = zr_base::crc32c(&bytes[..n - 4]);
    bytes[n - 4..].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn footer_rejects_excess_range_counts_and_oversized_footer_block_count() {
    // 1. `range_blocks = 1, counts.ranges = u64::MAX` (re-checksummed).
    let mut base = sample(0, 1);
    base.range_crcs = vec![0x1111];
    base.parts.clear();
    base.index[0].slot = base.data_blocks + 1;
    let mut raw = base.encode();
    // counts.ranges sits at byte offset 44 + 4*8 = 76.
    raw[76..84].copy_from_slice(&u64::MAX.to_le_bytes());
    reseal_crc(&mut raw);
    assert!(matches!(
        Footer::decode(&raw),
        Err(FormatError::Damaged { .. })
    ));

    // 2. `range_blocks = 1, counts.ranges = max_ranges + 1` (re-checksummed).
    let max_ranges = (block::body_len(BS) / 10) as u64;
    let mut raw_plus_one = base.encode();
    raw_plus_one[76..84].copy_from_slice(&(max_ranges + 1).to_le_bytes());
    reseal_crc(&mut raw_plus_one);
    assert!(matches!(
        Footer::decode(&raw_plus_one),
        Err(FormatError::Damaged { .. })
    ));

    // 3. `Footer::blocks_named` rejects `count = u16::MAX` when slot + 1 < count,
    //    and omits `"checksum"` so damage classification remains `DamageCheck::Rules`.
    let id = FileId::new(9, 0, 0).unwrap();
    let mut last = vec![0u8; BS];
    block::seal(&mut last, id, 1, BlockKind::Footer, u16::MAX);
    match Footer::blocks_named(&last, id, 1) {
        Err(FormatError::Damaged { what, why }) => {
            assert_eq!(what, "a file's last block");
            assert_eq!(why, "it names more footer blocks than the file has");
            assert!(!why.contains("checksum"));
        }
        other => panic!("expected Damaged footer count error, got {other:?}"),
    }
}
