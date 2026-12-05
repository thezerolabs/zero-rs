//! The parity of a run file: its layout from its length alone, a file rebuilt from its own
//! parity, and the trailer that lists the footer's blocks and the parity blocks.

use zero_rs_state::block::{self, BlockKind, HEADER, TRAILER};
use zero_rs_state::footer::{Counts, Footer, TableRange};
use zero_rs_state::format::{FileId, FormatError, Parity};
use zero_rs_state::index::DirEntry;
use zero_rs_state::parity::{self, Layout, TRAILER_FIXED, Trailer, trailer_blocks};

const BS: usize = 4096;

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

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn run() -> FileId {
    FileId::new(77, 1, 3).unwrap()
}

/// A whole file of `content` blocks of content, each a sealed block of random bytes, the last
/// framed as a footer of one block, with its parity and its trailer.
fn image(rng: &mut Rng, content: u32, parity: Parity) -> (Vec<u8>, Layout) {
    let layout = Layout::for_content(content, BS, parity).unwrap();
    let mut image = vec![0u8; layout.file_len() as usize];
    for s in 0..content {
        let b = &mut image[s as usize * BS..(s as usize + 1) * BS];
        rng.fill(&mut b[HEADER..BS - TRAILER]);
        let kind = if s + 1 == content {
            BlockKind::Footer
        } else {
            BlockKind::Data
        };
        block::seal(b, run(), s, kind, 1);
    }
    parity::compute(&mut image, &layout);
    parity::write_trailer(&mut image, &layout, run()).unwrap();
    (image, layout)
}

fn damage(rng: &mut Rng, image: &mut [u8], slot: u32) {
    let at = slot as usize * BS + rng.below(BS as u64) as usize;
    image[at] ^= 1 << rng.below(8);
}

#[test]
fn layouts_follow_from_a_files_length_alone() {
    for (bs, most) in [(BS, 2_000u32), (16 * 1024, 8_000)] {
        for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
            let data = 16 - parity.parity_blocks();
            let mut lengths = std::collections::BTreeSet::new();
            let mut trailers = std::collections::BTreeSet::new();
            for content in 1..=most {
                let layout = Layout::for_content(content, bs, parity).unwrap();
                let groups = content.div_ceil(data);
                let listed = content + groups * parity.parity_blocks();
                assert_eq!(layout.groups(), groups);
                assert_eq!(layout.trailer_first(), listed);
                assert_eq!(layout.groups(), listed.div_ceil(16));
                // The trailer has room for its fixed fields and a checksum for every block
                // before it, and no more blocks than that takes.
                let t = layout.trailer();
                assert_eq!(u64::from(t), trailer_blocks(listed.into(), bs));
                let room = t as usize * block::body_len(bs);
                assert!(room >= TRAILER_FIXED + 4 * listed as usize);
                assert!(room - block::body_len(bs) < TRAILER_FIXED + 4 * listed as usize);
                assert_eq!(layout.blocks(), listed + t);
                assert_eq!(layout.file_len(), u64::from(layout.blocks()) * bs as u64);
                assert_eq!(
                    Layout::for_file(layout.file_len(), bs, parity).unwrap(),
                    layout
                );
                assert!(
                    lengths.insert(layout.blocks()),
                    "one content for each length"
                );
                trailers.insert(t);
                // Each group holds its parity block or blocks after the content, and its
                // content blocks lie `groups` apart.
                for g in 0..groups {
                    let (p, q) = layout.parity_of(g);
                    assert!(layout.is_parity(p) && layout.group_of(p) == g);
                    if let Some(q) = q {
                        assert_eq!(q, p + groups);
                        assert!(layout.is_parity(q) && layout.group_of(q) == g);
                    }
                    let members: Vec<u32> = layout.content_of(g).collect();
                    assert!(!members.is_empty() && members.len() <= data as usize);
                    assert!(
                        members
                            .iter()
                            .all(|&s| layout.group_of(s) == g && s < content)
                    );
                }
            }
            // Its trailer passes one block, two and three on the way.
            assert!(
                [1u32, 2, 3].iter().all(|t| trailers.contains(t)),
                "{trailers:?}"
            );
            // A length no file has is refused.
            let last = *lengths.last().unwrap();
            for blocks in 1..last {
                let len = u64::from(blocks) * bs as u64;
                assert_eq!(
                    Layout::for_file(len, bs, parity).is_ok(),
                    lengths.contains(&blocks),
                    "{blocks} blocks of {bs}"
                );
            }
            assert!(Layout::for_file(bs as u64 * 17 + 1, bs, parity).is_err());
            assert!(Layout::for_file(0, bs, parity).is_err());
            assert!(Layout::for_content(0, bs, parity).is_err());
            // The most content: the file within 2^32 places and its trailer within the
            // blocks a frame counts.
            let top = Layout::most_content(bs, parity);
            let most = Layout::for_content(top, bs, parity).unwrap();
            assert!(most.trailer() <= u32::from(u16::MAX));
            assert_eq!(Layout::for_file(most.file_len(), bs, parity).unwrap(), most);
            assert!(Layout::for_content(top + 1, bs, parity).is_err());
            assert!(Layout::for_file(most.file_len() + bs as u64, bs, parity).is_err());
            assert!(Layout::for_content(parity.content_max() + 1, bs, parity).is_err());
        }
    }
    // Every block is content, parity or trailer, in that order.
    for content in [1u32, 2, 15, 16, 950, 951, 1_907] {
        for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
            let layout = Layout::for_content(content, BS, parity).unwrap();
            for s in 0..layout.blocks() {
                let kinds = [s < content, layout.is_parity(s), layout.is_trailer(s)];
                assert_eq!(kinds.iter().filter(|&&k| k).count(), 1, "block {s}");
            }
            assert!(!layout.is_trailer(layout.blocks()));
            assert!(layout.is_trailer(layout.trailer_first()));
        }
    }
    // A file of 64 MiB of content and parity in blocks of 16 KiB: 256 groups, its parity
    // exactly one block in 16 of those, and a trailer of two blocks after them.
    let layout = Layout::for_content(3_840, 16 * 1024, Parity::OneInSixteen).unwrap();
    assert_eq!(
        (layout.groups(), layout.trailer_first(), layout.trailer()),
        (256, 4_096, 2)
    );
    assert_eq!(layout.file_len(), (64 << 20) + 2 * 16 * 1024);
}

/// P and Q against a reference that multiplies byte by byte in GF(2^8), polynomial 0x11D.
#[test]
fn parity_blocks_are_xor_and_the_raid6_sum() {
    fn mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            let carry = a & 0x80 != 0;
            a <<= 1;
            if carry {
                a ^= 0x1d;
            }
            b >>= 1;
        }
        p
    }
    let mut rng = Rng(5);
    for content in [1u32, 13, 14, 15, 29, 200] {
        for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
            let (image, layout) = image(&mut rng, content, parity);
            for g in 0..layout.groups() {
                let members: Vec<u32> = layout.content_of(g).collect();
                let (ps, qs) = layout.parity_of(g);
                for at in (0..BS).step_by(7) {
                    let mut p = 0u8;
                    let mut q = 0u8;
                    let mut coef = 1u8;
                    for &s in &members {
                        let d = image[s as usize * BS + at];
                        p ^= d;
                        q ^= mul(coef, d);
                        coef = mul(coef, 2);
                    }
                    assert_eq!(image[ps as usize * BS + at], p);
                    if let Some(qs) = qs {
                        assert_eq!(image[qs as usize * BS + at], q);
                    }
                }
            }
            assert!(parity::mismatched(&image, &layout).is_empty());
        }
    }
}

#[test]
fn parity_rebuilds_one_block_in_each_group() {
    let mut rng = Rng(11);
    // 256 groups of 16 blocks: 3,840 content blocks and 256 parity blocks.
    let (whole, layout) = image(&mut rng, 3_840, Parity::OneInSixteen);
    assert_eq!((layout.groups(), layout.trailer_first()), (256, 4_096));
    let file = run();
    // One block, anywhere, a parity block among them.
    for slot in [0, 1, 3_839, 3_840, 4_095, 2_000] {
        let mut image = whole.clone();
        damage(&mut rng, &mut image, slot);
        let found = parity::find_damage(&image, &layout, file);
        assert_eq!(found, vec![slot]);
        parity::rebuild(&mut image, &layout, file, &found).unwrap();
        assert!(image == whole, "block {slot} rebuilt byte for byte");
    }
    // 256 blocks in a row, from any place before the trailer: one in each group.
    for _ in 0..6 {
        let start = rng.below(u64::from(layout.trailer_first()) - 255) as u32;
        let mut image = whole.clone();
        let damaged: Vec<u32> = (start..start + 256).collect();
        for &s in &damaged {
            damage(&mut rng, &mut image, s);
        }
        assert_eq!(parity::find_damage(&image, &layout, file), damaged);
        parity::rebuild(&mut image, &layout, file, &damaged).unwrap();
        assert!(
            image == whole,
            "256 blocks from {start} rebuilt byte for byte"
        );
    }
    // Two blocks of one group are refused, naming the file and the group, and nothing changes.
    let mut image = whole.clone();
    let s = 1_000u32;
    let t = s + layout.groups();
    damage(&mut rng, &mut image, s);
    damage(&mut rng, &mut image, t);
    let before = image.clone();
    let found = parity::find_damage(&image, &layout, file);
    assert_eq!(found, vec![s, t]);
    match parity::rebuild(&mut image, &layout, file, &found) {
        Err(FormatError::Unrepairable {
            file: f,
            group,
            damaged,
        }) => {
            assert_eq!(f, file.get());
            assert_eq!(group, layout.group_of(s));
            assert_eq!(damaged, vec![s, t]);
        }
        other => panic!("two blocks of one group: {other:?}"),
    }
    assert!(image == before);
    let text = parity::rebuild(&mut image, &layout, file, &found)
        .unwrap_err()
        .to_string();
    assert!(text.contains(&format!("{:016x}", file.get())), "{text}");
}

#[test]
fn fourteen_plus_two_rebuilds_two_blocks_of_a_group_and_refuses_three() {
    let mut rng = Rng(13);
    let (whole, layout) = image(&mut rng, 14 * 256, Parity::FourteenPlusTwo);
    assert_eq!((layout.groups(), layout.trailer_first()), (256, 4_096));
    let file = run();
    let g = 37;
    let members: Vec<u32> = layout.content_of(g).collect();
    let (p, q) = layout.parity_of(g);
    let q = q.unwrap();
    let pairs = [
        (members[0], members[13]),
        (members[3], members[4]),
        (members[5], p),
        (members[9], q),
        (p, q),
    ];
    for (a, b) in pairs {
        let mut image = whole.clone();
        damage(&mut rng, &mut image, a);
        damage(&mut rng, &mut image, b);
        parity::rebuild(&mut image, &layout, file, &[a, b]).unwrap();
        assert!(image == whole, "blocks {a} and {b} rebuilt byte for byte");
    }
    // Two blocks in a row of 512, one in each group twice over.
    let start = 1_234;
    let mut image = whole.clone();
    let damaged: Vec<u32> = (start..start + 512).collect();
    for &s in &damaged {
        damage(&mut rng, &mut image, s);
    }
    parity::rebuild(&mut image, &layout, file, &damaged).unwrap();
    assert!(image == whole);
    // Three in one group are refused.
    let mut image = whole.clone();
    let three = [members[1], members[2], p];
    for &s in &three {
        damage(&mut rng, &mut image, s);
    }
    let before = image.clone();
    match parity::rebuild(&mut image, &layout, file, &three) {
        Err(FormatError::Unrepairable { group, damaged, .. }) => {
            assert_eq!(group, g);
            assert_eq!(damaged, vec![members[1], members[2], p]);
        }
        other => panic!("three blocks of one group: {other:?}"),
    }
    assert!(image == before);
}

/// A file whose content ends in a footer of several blocks.
fn with_footer(rng: &mut Rng, parity: Parity) -> (Vec<u8>, Footer, Vec<u8>) {
    let key = |t: u16, n: u64| {
        let mut k = t.to_be_bytes().to_vec();
        k.extend_from_slice(&n.to_be_bytes());
        k
    };
    let data_blocks = 3_000u32;
    let index = 600u32;
    let each = data_blocks / index;
    let footer = Footer {
        id: run(),
        level: 1,
        last: true,
        block_size: BS as u32,
        parity,
        first_position: 10,
        last_position: 20,
        counts: Counts {
            entries: 3,
            puts: 3,
            ..Counts::default()
        },
        data_blocks,
        range_crcs: vec![],
        first_key: key(1, 0),
        last_key: key(1, 99_999),
        inputs: vec![],
        tables: vec![TableRange {
            table: 1,
            entries: 3,
            ranges: 0,
            first_key: key(1, 0),
            last_key: key(1, 99_999),
        }],
        parts: vec![],
        index: (0..index)
            .map(|i| DirEntry {
                slot: data_blocks + i,
                crc: i,
                entries: each,
                last_key: key(1, u64::from(i) * 100 + 99),
            })
            .collect(),
    };
    let bytes = footer.encode();
    let f = Footer::blocks_for(bytes.len(), BS) as u32;
    assert!(f >= 3, "the footer takes {f} blocks");
    let content = footer.first_footer_slot() + f;
    let layout = Layout::for_content(content, BS, parity).unwrap();
    let mut image = vec![0u8; layout.file_len() as usize];
    for s in 0..footer.first_footer_slot() {
        let b = &mut image[s as usize * BS..(s as usize + 1) * BS];
        rng.fill(&mut b[HEADER..BS - TRAILER]);
        let kind = if s < data_blocks {
            BlockKind::Data
        } else {
            BlockKind::Index
        };
        block::seal(b, run(), s, kind, 1);
    }
    let first = footer.first_footer_slot() as usize;
    Footer::write_blocks(
        &bytes,
        &mut image[first * BS..(first + f as usize) * BS],
        BS,
        run(),
        first as u32,
    );
    parity::compute(&mut image, &layout);
    parity::write_trailer(&mut image, &layout, run()).unwrap();
    (image, footer, bytes)
}

/// The footer, found from the file's length alone.
fn read_footer(image: &[u8], parity: Parity) -> Result<Footer, FormatError> {
    let layout = Layout::for_file(image.len() as u64, BS, parity)?;
    let last = layout.content() - 1;
    let lb = &image[last as usize * BS..(last as usize + 1) * BS];
    let f = Footer::blocks_named(lb, run(), last)?;
    let first = layout.content() - f;
    Footer::read_blocks(
        &image[first as usize * BS..layout.content() as usize * BS],
        BS,
        run(),
        first,
    )
}

#[test]
fn a_damaged_footer_block_is_rebuilt_without_reading_the_footer() {
    let mut rng = Rng(17);
    for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
        let (whole, footer, _) = with_footer(&mut rng, parity);
        assert_eq!(read_footer(&whole, parity).unwrap(), footer);
        let layout = Layout::for_file(whole.len() as u64, BS, parity).unwrap();
        let f = Footer::blocks_for(footer.encode().len(), BS) as u32;
        let first = layout.content() - f;
        // Each footer block, the last among them, which says how many there are.
        for slot in first..layout.content() {
            let mut image = whole.clone();
            damage(&mut rng, &mut image, slot);
            assert!(read_footer(&image, parity).is_err());
            let found = parity::find_damage(&image, &layout, run());
            assert_eq!(found, vec![slot]);
            parity::rebuild(&mut image, &layout, run(), &found).unwrap();
            assert!(image == whole);
            assert_eq!(read_footer(&image, parity).unwrap(), footer);
        }
        // Every footer block at once: they lie in different groups.
        let mut image = whole.clone();
        let all: Vec<u32> = (first..layout.content()).collect();
        for &s in &all {
            damage(&mut rng, &mut image, s);
        }
        assert_eq!(parity::find_damage(&image, &layout, run()), all);
        parity::rebuild(&mut image, &layout, run(), &all).unwrap();
        assert_eq!(read_footer(&image, parity).unwrap(), footer);
    }
}

#[test]
fn a_block_in_the_wrong_place_is_damage_and_rebuilt() {
    let mut rng = Rng(19);
    let (whole, layout) = image(&mut rng, 600, Parity::OneInSixteen);
    let mut image = whole.clone();
    // A good block written over another: it passes its checksum and names its own place.
    let (from, to) = (12usize, 400usize);
    image.copy_within(from * BS..(from + 1) * BS, to * BS);
    assert_eq!(parity::find_damage(&image, &layout, run()), vec![to as u32]);
    parity::rebuild(&mut image, &layout, run(), &[to as u32]).unwrap();
    assert!(image == whole);
}

/// The trailer's blocks of `image`.
fn trailer_of<'a>(image: &'a [u8], layout: &Layout) -> &'a [u8] {
    &image[layout.trailer_first() as usize * BS..]
}

/// `trailer` written over the trailer of `image`.
fn rewrite(image: &mut [u8], layout: &Layout, trailer: &Trailer) {
    let at = layout.trailer_first() as usize * BS;
    trailer.write(&mut image[at..], layout, run()).unwrap();
}

#[test]
fn the_trailer_lists_the_footer_the_index_and_the_parity() {
    let mut rng = Rng(23);
    for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
        let (whole, footer, bytes) = with_footer(&mut rng, parity);
        let layout = Layout::for_file(whole.len() as u64, BS, parity).unwrap();
        let f = Footer::blocks_for(bytes.len(), BS) as u32;
        let trailer = Trailer::read(trailer_of(&whole, &layout), &layout, run()).unwrap();
        assert_eq!(trailer, Trailer::of_image(&whole, &layout, run()).unwrap());
        // Where the footer and the index are, from the trailer alone.
        assert_eq!(
            (trailer.footer_first, trailer.footer_count),
            (footer.first_footer_slot(), f)
        );
        assert_eq!(trailer.index_first, footer.first_index_slot());
        assert_eq!(trailer.index_count, footer.index.len() as u32);
        assert_eq!(trailer.footer_first + f, layout.content());
        // The checksum of each footer block, as its frame carries it, and of each parity
        // block, over the whole block.
        for (s, &crc) in (trailer.footer_first..layout.content()).zip(&trailer.footer_crcs) {
            let b = &whole[s as usize * BS..(s as usize + 1) * BS];
            assert_eq!(crc, block::trailer_crc(b));
            assert_eq!(block::check(b, run(), s).unwrap().kind, BlockKind::Footer);
        }
        assert_eq!(trailer.parity_crcs.len() as u32, layout.parity_blocks());
        for (s, &crc) in (layout.content()..layout.trailer_first()).zip(&trailer.parity_crcs) {
            let b = &whole[s as usize * BS..(s as usize + 1) * BS];
            assert_eq!(crc, parity::parity_crc(b));
        }
        // Each block framed as the trailer's, counting its blocks; what the lists leave is zero.
        for (i, b) in trailer_of(&whole, &layout).chunks(BS).enumerate() {
            let h = block::check(b, run(), layout.trailer_first() + i as u32).unwrap();
            assert_eq!(
                (h.kind, u32::from(h.count)),
                (BlockKind::Trailer, layout.trailer())
            );
        }
        let mut again = vec![0u8; layout.trailer() as usize * BS];
        trailer.write(&mut again, &layout, run()).unwrap();
        assert!(again == trailer_of(&whole, &layout));
        let mut body = Vec::new();
        for b in again.chunks(BS) {
            body.extend_from_slice(&b[HEADER..BS - TRAILER]);
        }
        let used = TRAILER_FIXED + 4 * (f + layout.parity_blocks()) as usize;
        assert!(body[used..].iter().all(|&b| b == 0));
        assert_eq!(
            u32::from_le_bytes(body[16..20].try_into().unwrap()),
            layout.parity_blocks()
        );
        assert!(parity::find_damage(&whole, &layout, run()).is_empty());

        // Refused: a byte past the lists, its frame whole.
        let refuse = |blocks: &[u8], why: &str| {
            let err = Trailer::read(blocks, &layout, run()).unwrap_err();
            assert!(err.to_string().contains(why), "{err}, not {why}");
        };
        let reseal = |blocks: &mut [u8], i: usize, count: u16| {
            let b = &mut blocks[i * BS..(i + 1) * BS];
            block::seal(
                b,
                run(),
                layout.trailer_first() + i as u32,
                BlockKind::Trailer,
                count,
            );
        };
        let t = layout.trailer() as usize;
        let mut bad = again.clone();
        bad[(t - 1) * BS + BS - TRAILER - 1] = 1;
        reseal(&mut bad, t - 1, t as u16);
        refuse(&bad, "not zero");
        // A block that counts the trailer's blocks otherwise.
        let mut bad = again.clone();
        reseal(&mut bad, 0, t as u16 + 1);
        refuse(&bad, "how many");
        // A block of another kind, and one in another's place.
        let mut bad = again.clone();
        block::seal(
            &mut bad[..BS],
            run(),
            layout.trailer_first(),
            BlockKind::Footer,
            t as u16,
        );
        refuse(&bad, "another kind");
        if t > 1 {
            let mut bad = again.clone();
            bad.copy_within(BS..2 * BS, 0);
            assert!(Trailer::read(&bad, &layout, run()).is_err());
        }
        // A footer that does not end the content, an index that does not end at the footer,
        // a count of parity blocks not the layout's, and blocks not the layout's.
        let field = |i: usize, v: u32| {
            let mut bad = again.clone();
            bad[HEADER + 4 * i..HEADER + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
            reseal(&mut bad, 0, t as u16);
            bad
        };
        refuse(&field(0, trailer.footer_first + 1), "end the content");
        refuse(&field(1, 0), "end the content");
        refuse(
            &field(2, trailer.index_first + 1),
            "where the footer begins",
        );
        refuse(&field(4, layout.parity_blocks() + 1), "parity blocks");
        refuse(&again[..again.len() - BS], "not the layout's");
        // A trailer whose lists are not its counts is not written.
        let mut short = trailer.clone();
        short.footer_crcs.pop();
        assert!(short.write(&mut again.clone(), &layout, run()).is_err());
        assert!(trailer.write(&mut again[BS..], &layout, run()).is_err());
    }
}

#[test]
fn a_damaged_or_wrong_trailer_is_found_and_written_again() {
    let mut rng = Rng(29);
    for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
        let (whole, _, _) = with_footer(&mut rng, parity);
        let layout = Layout::for_file(whole.len() as u64, BS, parity).unwrap();
        let trailer: Vec<u32> = (layout.trailer_first()..layout.blocks()).collect();
        assert!(trailer.len() >= 2, "a trailer of {} blocks", trailer.len());
        let check = |image: &mut Vec<u8>, found: &[u32], what: &str| {
            assert_eq!(parity::find_damage(image, &layout, run()), found, "{what}");
            parity::rebuild(image, &layout, run(), found).unwrap();
            assert!(*image == whole, "{what}: rebuilt byte for byte");
        };
        // Any one block of it: the whole trailer is written again.
        for &s in &trailer {
            let mut image = whole.clone();
            damage(&mut rng, &mut image, s);
            check(&mut image, &trailer, "a trailer block");
        }
        // A trailer whole in its frames that names what the file does not have: a footer
        // block's checksum, a parity block's, the index's place.
        let good = Trailer::read(trailer_of(&whole, &layout), &layout, run()).unwrap();
        let mut wrong = good.clone();
        wrong.footer_crcs[0] ^= 1;
        let mut wrong_parity = good.clone();
        *wrong_parity.parity_crcs.last_mut().unwrap() ^= 1;
        let mut wrong_index = good.clone();
        wrong_index.index_first -= 1;
        wrong_index.index_count += 1;
        let mut short_index = good.clone();
        short_index.index_first += 1;
        short_index.index_count -= 1;
        for (bad, what) in [
            (wrong, "a footer block's checksum"),
            (wrong_parity, "a parity block's checksum"),
            (wrong_index, "an index that begins too soon"),
            (short_index, "an index that begins too late"),
        ] {
            let mut image = whole.clone();
            rewrite(&mut image, &layout, &bad);
            check(&mut image, &trailer, what);
        }
        // The trailer with a footer block and a parity block damaged beside it: the groups
        // are rebuilt first, and the trailer from them.
        let mut image = whole.clone();
        // The footer's last block lies in the group of the last parity block, so the first.
        let footer_last = layout.content() - 1;
        let p = layout.content();
        let mut found = vec![footer_last, p];
        found.extend(&trailer);
        for &s in &found {
            damage(&mut rng, &mut image, s);
        }
        check(
            &mut image,
            &found,
            "a footer block, a parity block and the trailer",
        );
        // Damage that runs from the parity into the trailer, one block in each group.
        let mut image = whole.clone();
        let start = layout.trailer_first() - layout.groups();
        let mut found: Vec<u32> = (start..layout.trailer_first()).collect();
        found.extend(&trailer);
        for &s in &found {
            damage(&mut rng, &mut image, s);
        }
        check(&mut image, &found, "a run into the trailer");
        // A trailer written again lists the parity its content gives, not the parity read: a
        // parity block damaged beside it and left for later is still found by the group.
        let mut image = whole.clone();
        let p = layout.content();
        damage(&mut rng, &mut image, p);
        image[layout.trailer_first() as usize * BS..].fill(0);
        parity::rebuild(&mut image, &layout, run(), &trailer).unwrap();
        assert!(trailer_of(&image, &layout) == trailer_of(&whole, &layout));
        assert_eq!(parity::find_damage(&image, &layout, run()), vec![p]);
    }
}

/// The read-back of a file written: its trailer is checked against the footer blocks read and
/// against the parity its content gives, so that a trailer whose frames pass but whose lists
/// are wrong, or that names a parity block its content does not give, is refused before the
/// file is renamed in.
#[test]
fn the_read_back_refuses_a_trailer_its_file_does_not_give() {
    let mut rng = Rng(31);
    for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
        let (whole, _, _) = with_footer(&mut rng, parity);
        let layout = Layout::for_file(whole.len() as u64, BS, parity).unwrap();
        parity::check_written(&whole, &layout, run()).unwrap();
        let refused = |image: &[u8], why: &str, what: &str| match parity::check_written(
            image,
            &layout,
            run(),
        ) {
            Err(FormatError::Damaged { why: w, .. }) => assert!(w.contains(why), "{what}: {w}"),
            other => panic!("{what}: {other:?}"),
        };
        let good = Trailer::read(trailer_of(&whole, &layout), &layout, run()).unwrap();

        // Lists that the footer blocks read or the parity do not give.
        let mut wrong_footer = good.clone();
        wrong_footer.footer_crcs[0] ^= 1;
        let mut wrong_parity = good.clone();
        wrong_parity.parity_crcs[0] ^= 1;
        let mut wrong_index = good.clone();
        wrong_index.index_first += 1;
        wrong_index.index_count -= 1;
        for (bad, what) in [
            (wrong_footer, "a footer block's checksum"),
            (wrong_parity, "a parity block's checksum"),
            (wrong_index, "the index's place"),
        ] {
            let mut image = whole.clone();
            rewrite(&mut image, &layout, &bad);
            refused(&image, "its trailer", what);
        }

        // A byte past the lists, its frame sealed again.
        let mut image = whole.clone();
        let last = layout.blocks() - 1;
        let at = last as usize * BS;
        image[at + BS - block::TRAILER - 1] = 1;
        block::seal(
            &mut image[at..at + BS],
            run(),
            last,
            BlockKind::Trailer,
            layout.trailer() as u16,
        );
        assert!(Trailer::read(trailer_of(&image, &layout), &layout, run()).is_err());
        refused(&image, "its trailer", "a byte past the lists");

        // A parity block its content does not give, though the trailer names it: the
        // trailer agrees with the parity read, not with the parity computed.
        let mut image = whole.clone();
        let p = layout.content() as usize * BS;
        image[p + 7] ^= 0x40;
        let mut named = good.clone();
        named.parity_crcs[0] = parity::parity_crc(&image[p..p + BS]);
        rewrite(&mut image, &layout, &named);
        refused(&image, "a parity block", "a parity block the trailer names");

        // A content block whose frame fails, and a file cut short.
        let mut image = whole.clone();
        damage(&mut rng, &mut image, 0);
        refused(&image, "frame", "a content block");
        refused(&whole[..whole.len() - BS], "length", "a file cut short");
    }
}

/// A group with a content block damaged cannot check its own parity, so a parity block of it
/// that is damaged too is found by the CRC-32C the trailer lists for it: rebuilt from Q under
/// 14+2, refused under 15+1 as more than the group's parity rebuilds, and never blamed on the
/// trailer, which would be written again to list the damaged block.
#[test]
fn a_parity_block_beside_a_damaged_content_block_is_found_by_the_trailer() {
    let mut rng = Rng(37);
    for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
        let (whole, _, _) = with_footer(&mut rng, parity);
        let layout = Layout::for_file(whole.len() as u64, BS, parity).unwrap();
        let g = layout.group_of(0);
        let (p, q) = layout.parity_of(g);
        let mut image = whole.clone();
        damage(&mut rng, &mut image, 0);
        damage(&mut rng, &mut image, p);
        let found = parity::find_damage(&image, &layout, run());
        assert_eq!(found, vec![0, p]);
        let rebuilt = parity::rebuild(&mut image, &layout, run(), &found);
        match parity {
            Parity::FourteenPlusTwo => {
                rebuilt.unwrap();
                assert!(image == whole, "rebuilt from Q byte for byte");
            }
            Parity::OneInSixteen => match rebuilt {
                Err(FormatError::Unrepairable { group, damaged, .. }) => {
                    assert_eq!((group, damaged), (g, vec![0, p]));
                }
                other => panic!("{other:?}"),
            },
        }
        // Q as well, under 14+2: three blocks of the group, refused.
        if let Some(q) = q {
            let mut image = whole.clone();
            for s in [0, p, q] {
                damage(&mut rng, &mut image, s);
            }
            let found = parity::find_damage(&image, &layout, run());
            assert_eq!(found, vec![0, p, q]);
            assert!(parity::rebuild(&mut image, &layout, run(), &found).is_err());
        }
    }
}

/// The XOR of 64 bytes at a time gives each byte's XOR at every length, from any place in
/// either buffer, and touches no byte past the ones it is given.
#[test]
fn xor_into_is_each_bytes_xor_at_every_length_and_place() {
    let mut rng = Rng(41);
    let mut a = vec![0u8; 16_384 + 128];
    let mut b = vec![0u8; 16_384 + 128];
    rng.fill(&mut a);
    rng.fill(&mut b);
    for len in (0..=200).chain([4095, 4096, 16_380, 16_384]) {
        for (at, from) in [(0, 0), (1, 0), (0, 7), (7, 63), (8, 8), (63, 1)] {
            let mut d = a.clone();
            parity::xor_into(&mut d[at..at + len], &b[from..from + len]);
            for (i, (&got, &was)) in d.iter().zip(&a).enumerate() {
                let want = if (at..at + len).contains(&i) {
                    was ^ b[from + i - at]
                } else {
                    was
                };
                assert_eq!(got, want, "byte {i} of {len} at {at} from {from}");
            }
        }
    }
}

/// The group a parity block belongs to.
fn group_of_parity(layout: &Layout, slot: u32) -> u32 {
    (0..layout.groups())
        .find(|&g| {
            let (p, q) = layout.parity_of(g);
            p == slot || q == Some(slot)
        })
        .unwrap()
}

/// What the read-back's check names of a file whose blocks `hit` are damaged: each content
/// block among them; each parity block among them whose group's content is whole, or that a
/// sound trailer lists; and, when a trailer block is among them, every block of the trailer.
fn nameable(layout: &Layout, hit: &[u32]) -> Vec<u32> {
    let trailer_hit = hit.iter().any(|&s| layout.is_trailer(s));
    let whole = |g: u32| {
        !hit.iter()
            .any(|&s| s < layout.content() && layout.group_of(s) == g)
    };
    let mut want: Vec<u32> = hit
        .iter()
        .copied()
        .filter(|&s| {
            s < layout.content()
                || (layout.is_parity(s) && (!trailer_hit || whole(group_of_parity(layout, s))))
        })
        .collect();
    if trailer_hit {
        want.extend(layout.trailer_first()..layout.blocks());
    }
    want
}

/// The read-back's check visits each block once, the content checked and summed into its
/// group's parity while in cache, and names exactly the damage its file can name: for any set
/// of damaged blocks, of the content, the parity and the trailer, under both parities, with
/// a last row of groups short, and with a footer and an index of many blocks.
#[test]
fn the_check_in_one_pass_names_each_damaged_block_its_file_can_name() {
    let mut rng = Rng(43);
    let mut files: Vec<(Vec<u8>, Layout)> = Vec::new();
    for content in [1u32, 13, 14, 15, 29, 200] {
        for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
            files.push(image(&mut rng, content, parity));
        }
    }
    for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
        let (whole, _, _) = with_footer(&mut rng, parity);
        let layout = Layout::for_file(whole.len() as u64, BS, parity).unwrap();
        files.push((whole, layout));
    }
    for (whole, layout) in &files {
        assert!(parity::find_damage(whole, layout, run()).is_empty());
        parity::check_written(whole, layout, run()).unwrap();
        let rounds = if whole.len() > 1 << 20 { 12 } else { 60 };
        for _ in 0..rounds {
            let mut image = whole.clone();
            let mut hit: Vec<u32> = (0..1 + rng.below(4))
                .map(|_| rng.below(u64::from(layout.blocks())) as u32)
                .collect();
            hit.sort_unstable();
            hit.dedup();
            for &s in &hit {
                damage(&mut rng, &mut image, s);
            }
            let found = parity::find_damage(&image, layout, run());
            assert_eq!(found, nameable(layout, &hit), "{hit:?} of {layout:?}");
            assert!(parity::check_written(&image, layout, run()).is_err());
        }
    }
}
