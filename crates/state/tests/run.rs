//! A run built from sorted entries, read back by point lookups and cursors.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use zero_rs_state::block::{self, BlockKind, Op};
use zero_rs_state::cache::{BlockCache, Class};
use zero_rs_state::filter;
use zero_rs_state::footer::Footer;
use zero_rs_state::format::{FileId, Parity, Settings, TableSettings};
use zero_rs_state::index::IndexBlock;
use zero_rs_state::parity::{self, Layout, Trailer};
use zero_rs_state::run::{
    Blocks, BuiltRun, Found, Image, PART_BLOCKS, Run, RunBuilder, RunError, RunSpec,
};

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

    fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next()) * u128::from(n)) >> 64) as u64
    }
}

fn settings(parity: Parity) -> Settings {
    let mut s = Settings {
        parity,
        ..Settings::default()
    };
    s.block_size = BS as u32;
    s.tables = vec![
        TableSettings::records(1),
        TableSettings {
            bits: 0,
            ..TableSettings::records(2)
        },
        TableSettings {
            bits: 20,
            ..TableSettings::records(3)
        },
    ];
    s
}

fn spec(n: u32, last_level: bool) -> RunSpec {
    RunSpec {
        id: FileId::new(u64::from(n) + 10, 1, n % 4096).unwrap(),
        level: 2,
        last_level,
        last: true,
        first_position: 100,
        last_position: 200,
        inputs: Vec::new(),
    }
}

fn key(table: u16, n: u64) -> Vec<u8> {
    let mut k = table.to_be_bytes().to_vec();
    k.extend_from_slice(&n.to_be_bytes());
    k
}

type Map = BTreeMap<Vec<u8>, (Op, Vec<u8>)>;

/// A map of entries over three tables, values of every size, large ones among them.
fn map(rng: &mut Rng, n: u64) -> Map {
    let mut m = Map::new();
    for i in 0..n {
        let table = [1u16, 2, 3][(i % 3) as usize];
        let k = key(table, 2 * rng.below(1 << 40));
        let op = match rng.below(10) {
            0 => Op::Delete,
            1 => Op::Add,
            _ => Op::Put,
        };
        let len = match (op, rng.below(200)) {
            (Op::Delete, _) => 0,
            (_, 0) => 16 * 1024 + rng.below(40_000) as usize,
            (_, 1..=20) => rng.below(2_000) as usize,
            _ => rng.below(120) as usize,
        };
        let value: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        m.insert(k, (op, value));
    }
    m
}

/// Range deletions between the map's keys, in order and apart.
fn ranges(rng: &mut Rng, m: &Map) -> Vec<(Vec<u8>, Vec<u8>)> {
    let keys: Vec<&Vec<u8>> = m.keys().collect();
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut i = 0;
    while i + 1 < keys.len() {
        i += 1 + rng.below(400) as usize;
        if i + 1 >= keys.len() {
            break;
        }
        let start = keys[i].clone();
        let span = 1 + rng.below(30) as usize;
        let end =
            if rng.below(8) == 0 || i + span >= keys.len() || keys[i + span][..2] != start[..2] {
                // To the table's end.
                (u16::from_be_bytes([start[0], start[1]]) + 1)
                    .to_be_bytes()
                    .to_vec()
            } else {
                keys[i + span].clone()
            };
        if out.last().is_some_and(|(_, e)| *e >= start) {
            continue;
        }
        i += span;
        while i < keys.len() && *keys[i] < end {
            i += 1;
        }
        out.push((start, end));
    }
    out
}

fn build(n: u32, last_level: bool, s: &Settings, m: &Map, r: &[(Vec<u8>, Vec<u8>)]) -> BuiltRun {
    let mut b = RunBuilder::new(spec(n, last_level), s);
    for (k, (op, v)) in m {
        b.add(*op, k, v).unwrap();
    }
    for (start, end) in r {
        b.add_range(start, end).unwrap();
    }
    b.finish().unwrap()
}

fn open(built: &BuiltRun, s: &Settings) -> Run {
    let image = Image {
        bytes: &built.image,
        block_size: BS,
    };
    Run::open(
        &image,
        built.footer.id,
        built.image.len() as u64,
        BS,
        s.parity,
    )
    .unwrap()
}

fn deleted(r: &[(Vec<u8>, Vec<u8>)], k: &[u8]) -> bool {
    r.iter().any(|(s, e)| s.as_slice() <= k && k < e.as_slice())
}

#[test]
fn a_run_reads_as_the_sorted_map_it_was_built_from() {
    for (seed, parity) in [(1, Parity::OneInSixteen), (2, Parity::FourteenPlusTwo)] {
        let s = settings(parity);
        let mut rng = Rng(seed);
        let m = map(&mut rng, 20_000);
        let r = ranges(&mut rng, &m);
        let built = build(seed as u32, seed == 1, &s, &m, &r);
        assert_eq!(built.image.len() as u64, built.layout.file_len());
        let reread = open(&built, &s);
        assert_eq!(reread.footer(), &built.footer);
        assert_eq!(reread.ranges(), r.as_slice(), "every range reads the same");
        let image = Image {
            bytes: &built.image,
            block_size: BS,
        };
        // Every key.
        for (k, (op, v)) in &m {
            assert_eq!(
                reread.get(&image, None, k).unwrap(),
                Found::Entry {
                    op: *op,
                    value: v.clone()
                }
            );
        }
        // Keys not there: absent, or deleted by a range of the run.
        for _ in 0..5_000 {
            let table = [1u16, 2, 3, 4][rng.below(4) as usize];
            let k = key(table, 2 * rng.below(1 << 40) + 1);
            let want = if deleted(&r, &k) {
                Found::Deleted
            } else {
                Found::Absent
            };
            assert_eq!(reread.get(&image, None, &k).unwrap(), want);
        }
        // A cursor from anywhere reads the map from there.
        let all: Vec<_> = reread
            .cursor(&image, &[])
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| (e.key, (e.op, e.value)))
            .collect();
        assert_eq!(all.len(), m.len());
        assert!(all.iter().map(|(k, v)| (k, v)).eq(m.iter()));
        for _ in 0..200 {
            let from = key([1u16, 2, 3][rng.below(3) as usize], rng.below(1 << 41));
            let got: Vec<Vec<u8>> = reread
                .cursor(&image, &from)
                .unwrap()
                .take(50)
                .map(|e| e.unwrap().key)
                .collect();
            let want: Vec<Vec<u8>> = m
                .range(from.clone()..)
                .take(50)
                .map(|(k, _)| k.clone())
                .collect();
            assert_eq!(got, want);
        }
    }
}

#[test]
fn a_runs_filter_parts_cover_each_table_in_parts_of_at_most_64_blocks() {
    let s = settings(Parity::OneInSixteen);
    let mut rng = Rng(5);
    let mut m = Map::new();
    // Small entries, many to a block, so that the parts end by their capacity, at 26 bits.
    for i in 0..300_000u64 {
        m.insert(key(3, 2 * i), (Op::Put, vec![rng.next() as u8; 2]));
    }
    for i in 0..60_000u64 {
        m.insert(key(1, 2 * i), (Op::Put, vec![1u8; 100]));
    }
    for (last_level, bits3) in [(true, 20u8), (false, 26)] {
        let built = build(9, last_level, &s, &m, &[]);
        let f = &built.footer;
        for p in &f.parts {
            assert!(p.last_block - p.first_block < PART_BLOCKS);
            assert_eq!(p.bits, if p.table == 3 { bits3 } else { bits3 - 10 });
        }
        for table in [1u16, 3] {
            let keys: u64 = f
                .parts
                .iter()
                .filter(|p| p.table == table)
                .map(|p| u64::from(p.keys))
                .sum();
            let entries = f.tables.iter().find(|t| t.table == table).unwrap().entries;
            assert_eq!(keys, entries, "table {table}'s keys are all in its parts");
        }
        assert!(
            f.parts.iter().all(|p| p.table != 2),
            "a table of no bits has no parts"
        );
        Footer::decode(&f.encode()).unwrap();
    }
}

/// Blocks read through an image, counting the reads.
struct Counting<'a> {
    image: Image<'a>,
    reads: RefCell<Vec<(u32, usize)>>,
}

impl Blocks for Counting<'_> {
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError> {
        self.reads.borrow_mut().push((slot, out.len()));
        self.image.read(slot, out)
    }
}

#[test]
fn a_filter_part_not_in_memory_costs_one_read() {
    let s = settings(Parity::OneInSixteen);
    let mut rng = Rng(8);
    let runs: Vec<(BuiltRun, Map)> = (0..6)
        .map(|n| {
            let mut m = Map::new();
            for _ in 0..30_000 {
                m.insert(key(1, 2 * rng.below(1 << 30)), (Op::Put, vec![7u8; 40]));
            }
            (build(n, true, &s, &m, &[]), m)
        })
        .collect();
    let cache = BlockCache::new(1 << 30, 16);
    let mut refused = 0;
    let mut passed = 0;
    for (built, _) in &runs {
        let counting = Counting {
            image: Image {
                bytes: &built.image,
                block_size: BS,
            },
            reads: RefCell::new(Vec::new()),
        };
        let run = open(built, &s);
        counting.reads.borrow_mut().clear();
        for _ in 0..2_000 {
            let k = key(1, 2 * rng.below(1 << 30) + 1);
            let parts_held: Vec<u32> = built
                .footer
                .parts
                .iter()
                .filter(|p| cache.holds(built.footer.id, p.slot))
                .map(|p| p.slot)
                .collect();
            counting.reads.borrow_mut().clear();
            assert_eq!(run.get(&counting, Some(&cache), &k).unwrap(), Found::Absent);
            let reads = counting.reads.borrow().clone();
            let part = built.footer.parts.iter().find(|p| {
                p.first_key.as_slice() <= k.as_slice() && k.as_slice() <= p.last_key.as_slice()
            });
            match part {
                None => assert!(reads.is_empty(), "a key between parts reads nothing"),
                Some(p) if parts_held.contains(&p.slot) => {
                    assert!(reads.iter().all(|&(slot, _)| slot != p.slot));
                    if reads.is_empty() {
                        refused += 1;
                    } else {
                        passed += 1;
                    }
                }
                Some(p) => {
                    assert_eq!(reads[0], (p.slot, BS), "the part is read first, one block");
                    if reads.len() == 1 {
                        refused += 1;
                    } else {
                        passed += 1;
                    }
                }
            }
        }
    }
    // At 10 bits a key, about 0.8% of absent keys pass a part.
    assert!(passed * 40 < refused, "{passed} passed, {refused} refused");
    let stats = cache.stats();
    let parts: u64 = runs.iter().map(|(b, _)| b.footer.parts.len() as u64).sum();
    assert!(stats.part_reads >= parts / 2);
}

#[test]
fn a_new_runs_parts_are_in_memory_before_its_first_lookup() {
    let s = settings(Parity::OneInSixteen);
    let mut rng = Rng(12);
    let cache = BlockCache::new(1 << 30, 16);
    for n in 0..4 {
        let m = map(&mut rng, 10_000);
        let built = build(n, false, &s, &m, &[]);
        assert_eq!(
            cache.install(built.footer.id, built.pinned.iter().cloned()),
            built.footer.parts.len() + built.footer.index.len()
        );
        let run = open(&built, &s);
        let counting = Counting {
            image: Image {
                bytes: &built.image,
                block_size: BS,
            },
            reads: RefCell::new(Vec::new()),
        };
        let before = cache.stats().part_reads;
        for _ in 0..1_000 {
            let k = key([1u16, 3][rng.below(2) as usize], 2 * rng.below(1 << 40) + 1);
            counting.reads.borrow_mut().clear();
            assert_eq!(run.get(&counting, Some(&cache), &k).unwrap(), Found::Absent);
            assert!(
                counting
                    .reads
                    .borrow()
                    .iter()
                    .all(|&(slot, _)| slot < built.footer.data_blocks),
                "no part and no index block is read"
            );
        }
        assert_eq!(cache.stats().part_reads, before);
        assert!(cache.holds(built.footer.id, built.footer.parts[0].slot));
    }
}

#[test]
fn a_held_block_whose_checksum_is_not_the_files_is_read_again() {
    // Two runs of the same id and keys of their own. The cache holds the first one's parts,
    // index blocks and data blocks under the handle the second one is read through; each
    // carries a checksum other than the one the second's footer and index name, so each is
    // read again and replaced, and every key of the second is found.
    let s = settings(Parity::OneInSixteen);
    let mut rng = Rng(21);
    let maps: Vec<Map> = (0..2)
        .map(|_| {
            let mut m = Map::new();
            for _ in 0..5_000 {
                m.insert(key(1, 2 * rng.below(1 << 30)), (Op::Put, vec![9u8; 40]));
            }
            m
        })
        .collect();
    let first = build(0, true, &s, &maps[0], &[]);
    let second = build(0, true, &s, &maps[1], &[]);
    assert_eq!(first.footer.id, second.footer.id);
    let cache = BlockCache::new(1 << 30, 16);
    cache.install(first.footer.id, first.pinned.iter().cloned());
    let run = open(&first, &s);
    let image = Image {
        bytes: &first.image,
        block_size: BS,
    };
    for k in maps[0].keys() {
        assert!(matches!(
            run.get(&image, Some(&cache), k).unwrap(),
            Found::Entry { .. }
        ));
    }
    let run = open(&second, &s);
    let image = Image {
        bytes: &second.image,
        block_size: BS,
    };
    for (k, (op, v)) in &maps[1] {
        assert_eq!(
            run.get(&image, Some(&cache), k).unwrap(),
            Found::Entry {
                op: *op,
                value: v.clone()
            }
        );
    }
    // What the cache now holds of that id is the second run's.
    for (slot, bytes) in &second.pinned {
        let held = cache.get(Class::Part, second.footer.id, *slot).unwrap();
        assert_eq!(&held[..], &bytes[..]);
    }
}

/// Every block of a run is listed with its checksum: the data blocks by the index, the blocks
/// of ranges, the filter parts and the index blocks by the footer, the footer's blocks and the
/// parity blocks by the trailer. Every frame's unused bytes are zero. The trailer names the
/// footer and the index, which the file's length alone also finds; a trailer lost is found and
/// written again. Each kind of block, a trailer of two blocks and more, 15+1 and 14+2, and a
/// file of one content block.
#[test]
fn every_block_is_listed_and_found_from_the_length() {
    const SMALL: usize = 4096;
    for (seed, parity) in [(31, Parity::OneInSixteen), (32, Parity::FourteenPlusTwo)] {
        let mut s = settings(parity);
        s.block_size = SMALL as u32;
        let mut rng = Rng(seed);
        let m = map(&mut rng, 30_000);
        let r = ranges(&mut rng, &m);
        let built = build(seed as u32, false, &s, &m, &r);
        let (image, layout, footer) = (&built.image, &built.layout, &built.footer);
        assert!(
            layout.trailer() >= 2,
            "a trailer of {} blocks",
            layout.trailer()
        );
        let id = footer.id;
        let at = move |slot: u32| &image[slot as usize * SMALL..(slot as usize + 1) * SMALL];
        let trailer_bytes = &image[layout.trailer_first() as usize * SMALL..];
        let trailer = Trailer::read(trailer_bytes, layout, id).unwrap();

        // Each block's place and checksum, from the list that names it.
        let mut listed: Vec<(u32, u32)> = Vec::new();
        for (i, entry) in footer.index.iter().enumerate() {
            let slot = footer.first_index_slot() + i as u32;
            listed.push((slot, entry.crc));
            let index = IndexBlock::parse(at(slot), id, slot).unwrap();
            listed.extend(index.iter().map(|e| (e.slot, e.crc)));
        }
        for (i, &crc) in footer.range_crcs.iter().enumerate() {
            listed.push((footer.data_blocks + i as u32, crc));
        }
        listed.extend(footer.parts.iter().map(|p| (p.slot, p.crc)));
        for (i, &crc) in trailer.footer_crcs.iter().enumerate() {
            listed.push((trailer.footer_first + i as u32, crc));
        }
        for (i, &crc) in trailer.parity_crcs.iter().enumerate() {
            listed.push((layout.content() + i as u32, crc));
        }
        // Every block before the trailer, once each.
        listed.sort_unstable();
        assert!(
            listed
                .iter()
                .map(|&(slot, _)| slot)
                .eq(0..layout.trailer_first())
        );
        // Each with the checksum its list names, and every kind of block among them.
        let mut kinds = BTreeSet::new();
        for &(slot, crc) in &listed {
            if layout.is_parity(slot) {
                assert_eq!(parity::parity_crc(at(slot)), crc, "parity block {slot}");
                continue;
            }
            let header = block::check(at(slot), id, slot).unwrap();
            assert_eq!(block::trailer_crc(at(slot)), crc, "block {slot}");
            kinds.insert(header.kind as u8);
        }
        assert_eq!(kinds, (1..=7).collect::<BTreeSet<u8>>());

        // Every frame's body bytes past what it holds are zero.
        unused_bytes_are_zero(image, SMALL, layout, id, &trailer);

        // The trailer names the footer and the index where the footer places them.
        assert_eq!(
            (
                trailer.footer_first,
                trailer.index_first,
                trailer.index_count
            ),
            (
                footer.first_footer_slot(),
                footer.first_index_slot(),
                footer.index.len() as u32
            )
        );
        // With the trailer gone, the length alone finds the footer, and the trailer is found
        // damaged and written again, byte for byte.
        let mut lost = image.clone();
        lost[layout.trailer_first() as usize * SMALL..].fill(0);
        let image_lost = Image {
            bytes: &lost,
            block_size: SMALL,
        };
        let opened = Run::open(&image_lost, id, lost.len() as u64, SMALL, parity).unwrap();
        assert_eq!(opened.footer(), footer);
        let found = parity::find_damage(&lost, layout, id);
        assert!(
            found
                .iter()
                .copied()
                .eq(layout.trailer_first()..layout.blocks())
        );
        parity::rebuild(&mut lost, layout, id, &found).unwrap();
        assert!(lost == *image);
    }

    // A file of one content block, its footer: the writer's least run holds a data block and
    // a footer, so this one is framed by hand. Its places follow from its length, and with its
    // trailer zeroed the footer is found and the trailer written again.
    for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
        let layout = Layout::for_content(1, SMALL, parity).unwrap();
        let id = FileId::new(5, 1, 0).unwrap();
        let mut one = vec![0u8; layout.file_len() as usize];
        block::seal(&mut one[..SMALL], id, 0, BlockKind::Footer, 1);
        parity::compute(&mut one, &layout);
        parity::write_trailer(&mut one, &layout, id).unwrap();
        let whole = one.clone();
        assert_eq!(
            Layout::for_file(one.len() as u64, SMALL, parity).unwrap(),
            layout
        );
        let t_at = layout.trailer_first() as usize * SMALL;
        let t = Trailer::read(&one[t_at..], &layout, id).unwrap();
        assert_eq!(
            (t.footer_first, t.footer_count, t.index_first, t.index_count),
            (0, 1, 0, 0)
        );
        one[t_at..].fill(0);
        assert_eq!(Footer::blocks_named(&one[..SMALL], id, 0).unwrap(), 1);
        let found = parity::find_damage(&one, &layout, id);
        assert!(
            found
                .iter()
                .copied()
                .eq(layout.trailer_first()..layout.blocks())
        );
        parity::rebuild(&mut one, &layout, id, &found).unwrap();
        assert!(one == whole);
    }
}

/// Checks that every frame of `image`, a run's file, holds zero past what its kind uses: a
/// data block, a block of ranges and an index block between their entries and their offsets,
/// a large entry's last block after its value, a filter part after its array, the footer after
/// its length and the trailer after its lists.
fn unused_bytes_are_zero(image: &[u8], bs: usize, layout: &Layout, id: FileId, trailer: &Trailer) {
    let body = block::body_len(bs);
    let at = |slot: u32| &image[slot as usize * bs..(slot as usize + 1) * bs];
    let zero = |bytes: &[u8], what: &str| {
        assert!(
            bytes.iter().all(|&b| b == 0),
            "{what}: unused bytes not zero"
        );
    };
    // Between the entries, packed from the header, and the offsets, two bytes each at the end.
    let between = |b: &[u8], used: usize, count: usize, what: &str| {
        zero(
            &b[block::HEADER + used..bs - block::TRAILER - 2 * count],
            what,
        );
    };
    let mut checked = BTreeSet::new();
    for slot in 0..layout.content() {
        let b = at(slot);
        let header = block::check(b, id, slot).unwrap();
        let what = format!("block {slot}, {:?}", header.kind);
        match header.kind {
            BlockKind::Data => {
                let d = block::DataBlock::parse(b, id, slot).unwrap();
                let used: usize = d
                    .iter()
                    .map(|e| block::ENTRY_HEADER + e.key.len() + e.value.len())
                    .sum();
                between(b, used, d.len(), &what);
            }
            BlockKind::Ranges => {
                let r = block::RangeBlock::parse(b, id, slot).unwrap();
                let used: usize = r.iter().map(|(s, e)| 4 + s.len() + e.len()).sum();
                between(b, used, r.len(), &what);
            }
            BlockKind::Index => {
                let x = IndexBlock::parse(b, id, slot).unwrap();
                let used: usize = x
                    .iter()
                    .map(|e| zero_rs_state::index::ENTRY_HEADER + e.last_key.len())
                    .sum();
                between(b, used, x.len(), &what);
            }
            BlockKind::Large => {
                let rest = &image[slot as usize * bs..layout.content() as usize * bs];
                let e = block::read_large(rest, bs, id, slot).unwrap();
                let total = block::LARGE_HEADER + e.key.len() + e.value.len();
                let n = block::large_blocks(bs, e.key.len(), e.value.len());
                let last = at(slot + n as u32 - 1);
                zero(
                    &last[block::HEADER + total - (n - 1) * body..bs - block::TRAILER],
                    &what,
                );
            }
            BlockKind::LargeNext => {}
            BlockKind::Filter => {
                let m = u32::from_le_bytes(
                    b[block::HEADER + 8..block::HEADER + 12].try_into().unwrap(),
                ) as usize;
                zero(
                    &b[block::HEADER + filter::PART_HEADER + m / 8..bs - block::TRAILER],
                    &what,
                );
            }
            BlockKind::Footer | BlockKind::Trailer => continue,
        }
        checked.insert(header.kind as u8);
    }
    // The footer and the trailer, each over its blocks' bodies joined.
    let joined = |first: u32, last: u32| -> Vec<u8> {
        (first..last)
            .flat_map(|s| at(s)[block::HEADER..bs - block::TRAILER].to_vec())
            .collect()
    };
    let f = joined(trailer.footer_first, layout.content());
    let len = u32::from_le_bytes(f[8..12].try_into().unwrap()) as usize;
    zero(&f[len..], "the footer");
    let t = joined(layout.trailer_first(), layout.blocks());
    let used = parity::TRAILER_FIXED + 4 * (trailer.footer_crcs.len() + trailer.parity_crcs.len());
    zero(&t[used..], "the trailer");
    assert_eq!(checked, (1u8..=6).collect::<BTreeSet<u8>>());
}

/// A built run's parity and trailer, made as the builder makes them, each parity block's
/// CRC-32C taken as the block is made, are the bytes that its content gives when they are
/// computed again from the file alone.
#[test]
fn a_runs_parity_and_trailer_are_what_its_content_gives() {
    for (seed, parity) in [(53, Parity::OneInSixteen), (54, Parity::FourteenPlusTwo)] {
        let s = settings(parity);
        let mut rng = Rng(seed);
        let m = map(&mut rng, 10_000);
        let r = ranges(&mut rng, &m);
        let built = build(seed as u32, true, &s, &m, &r);
        let layout = built.layout;
        let mut again = built.image.clone();
        again[layout.content() as usize * BS..].fill(0);
        parity::compute(&mut again, &layout);
        parity::write_trailer(&mut again, &layout, built.footer.id).unwrap();
        assert!(again == built.image, "the same parity and trailer");
    }
}

/// Two replicas that build a run from the same entries write the same bytes, the trailer's
/// room past its lists zero, so their files compare byte for byte.
#[test]
fn a_run_is_the_same_bytes_from_the_same_entries() {
    for (seed, parity) in [(51, Parity::OneInSixteen), (52, Parity::FourteenPlusTwo)] {
        let s = settings(parity);
        let mut rng = Rng(seed);
        let m = map(&mut rng, 10_000);
        let r = ranges(&mut rng, &m);
        let a = build(seed as u32, true, &s, &m, &r);
        let b = build(seed as u32, true, &s, &m, &r);
        assert_eq!(a.footer, b.footer);
        assert!(a.image == b.image, "the same bytes");
        let layout = a.layout;
        let t_at = layout.trailer_first() as usize * BS;
        let trailer = Trailer::read(&a.image[t_at..], &layout, a.footer.id).unwrap();
        let mut body = Vec::new();
        for t in a.image[t_at..].chunks(BS) {
            body.extend_from_slice(&t[block::HEADER..BS - block::TRAILER]);
        }
        let used =
            parity::TRAILER_FIXED + 4 * (trailer.footer_crcs.len() + trailer.parity_crcs.len());
        assert!(used < body.len());
        assert!(body[used..].iter().all(|&b| b == 0));
    }
}

#[test]
fn run_builder_with_capacity_and_footer_hash_match_opened_run() {
    let s = settings(Parity::OneInSixteen);
    let mut sp = spec(7, false);
    sp.last = false;
    let mut b = RunBuilder::with_capacity(sp, &s, 0);
    assert!(b.is_empty());
    assert_eq!(b.data_bytes(), 0);
    assert_eq!(b.logical_bytes(), 0);
    b.add(Op::Put, &key(1, 10), b"hello").unwrap();
    b.add_range(&key(1, 20), &key(1, 30)).unwrap();
    assert!(!b.is_empty());
    assert!(b.data_bytes() >= BS as u64);
    assert_eq!(b.logical_bytes(), (key(1, 10).len() + 5) as u64);
    assert_eq!(b.ranges().len(), 1);
    b.set_last(true);
    let built = b.finish().unwrap();
    assert!(built.footer.last);
    let img = Image {
        bytes: &built.image,
        block_size: BS,
    };
    let opened = Run::open(
        &img,
        built.footer.id,
        built.image.len() as u64,
        BS,
        Parity::OneInSixteen,
    )
    .unwrap();
    assert_eq!(built.footer_hash(), opened.footer_hash(&img).unwrap());
}

#[test]
fn run_open_rejects_oversized_footer_count_and_mismatched_range_count() {
    let s = settings(Parity::OneInSixteen);
    let mut b = RunBuilder::with_capacity(spec(11, true), &s, BS * 8);
    b.add(Op::Put, &key(1, 1), b"val").unwrap();
    b.add_range(&key(1, 10), &key(1, 20)).unwrap();
    let built = b.finish().unwrap();

    // 1. Tamper the last content block's footer count to `u16::MAX` with valid frame CRC.
    let mut bad_count = built.image.clone();
    let last_slot = built.layout.content() - 1;
    let at = last_slot as usize * BS;
    block::seal(
        &mut bad_count[at..at + BS],
        built.footer.id,
        last_slot,
        BlockKind::Footer,
        u16::MAX,
    );
    let bad_img = Image {
        bytes: &bad_count,
        block_size: BS,
    };
    let err = Run::open(
        &bad_img,
        built.footer.id,
        bad_count.len() as u64,
        BS,
        s.parity,
    )
    .expect_err("u16::MAX footer block count must fail Run::open");
    assert!(matches!(
        err,
        RunError::Format(zero_rs_state::format::FormatError::Damaged { .. })
    ));

    // 2. Re-checksummed footer declaring `counts.ranges = 2` (and matching table range sum)
    //    over a valid range block containing only 1 range entry.
    let mut f = built.footer.clone();
    f.counts.ranges = 2;
    f.tables[0].ranges = 2;
    let fbytes = f.encode();
    let mut bad_ranges = built.image.clone();
    let first_footer = built.footer.first_footer_slot();
    let f_at = first_footer as usize * BS;
    Footer::write_blocks(
        &fbytes,
        &mut bad_ranges[f_at..f_at + BS],
        BS,
        built.footer.id,
        first_footer,
    );
    let bad_ranges_img = Image {
        bytes: &bad_ranges,
        block_size: BS,
    };
    let err = Run::open(
        &bad_ranges_img,
        built.footer.id,
        bad_ranges.len() as u64,
        BS,
        s.parity,
    )
    .expect_err("mismatched range entry count must fail Run::open");
    assert!(matches!(
        err,
        RunError::Format(zero_rs_state::format::FormatError::Damaged { .. })
    ));
}
