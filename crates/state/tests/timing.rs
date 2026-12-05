//! The figures of a run's build and reads in memory: a run of 64 MiB built on one thread, the
//! share of that time spent in XOR and CRC, a filter probe, a hit in each half of the cache,
//! and a file of 64 MiB checked as the read-back checks it and rebuilt from its parity.
//!
//! XOR and CRC are also timed each alone over the same file, and beside them a plain read of
//! it, the most any pass over the file in memory can go, so that a figure below its mark shows
//! whether the work or the memory bounds it. The read-back's check (`verify_gb_s`) is XOR and
//! CRC in one pass, each block checked and summed while it is in cache.
//!
//! Without `ZR_STATE_ROUNDS` the test builds a small run once and checks that what it measures
//! is sound, so the gate runs it quickly. With `ZR_STATE_ROUNDS=<n>` (a timing turn, in release)
//! it runs `n` rounds at full size, one after another, and prints each figure for each round and
//! then their least, middle and most.

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use zero_rs_state::block::{self, BlockKind, Op};
use zero_rs_state::cache::{BlockCache, Class};
use zero_rs_state::filter::{self, FilterPart};
use zero_rs_state::format::{FileId, Parity, Settings, TableSettings};
use zero_rs_state::parity;
use zero_rs_state::run::{RunBuilder, RunSpec};
use zr_base::crc32c;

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

const BS: usize = 16 * 1024;

fn settings() -> Settings {
    let mut s = Settings {
        parity: Parity::OneInSixteen,
        tables: vec![TableSettings::records(1)],
        ..Settings::default()
    };
    s.block_size = BS as u32;
    s
}

fn key(n: u64) -> Vec<u8> {
    let mut k = 1u16.to_be_bytes().to_vec();
    k.extend_from_slice(&n.to_be_bytes());
    k
}

/// One round's figures.
#[derive(Clone, Copy, Debug, Default)]
struct Round {
    /// The file's bytes built a second, MB/s.
    build_mb_s: f64,
    /// XOR (the parity) and CRC (each block's frame) as a share of the build's time, each
    /// timed alone over the whole file in memory.
    xor_crc_share: f64,
    /// The same share as the build has it: the CRC of each block at its seal, while the block
    /// is in cache, at `crc_hot_gb_s`, and the parity's one pass over the file in memory.
    xor_crc_share_built: f64,
    /// A plain read of the whole file in memory, every word added into a sum, GB/s: the most
    /// any pass over the file can go.
    read_gb_s: f64,
    /// The parity of the whole file computed alone (XOR), content bytes a second, GB/s.
    xor_gb_s: f64,
    /// The CRC-32C of each framed block computed alone, from the file in memory, GB/s.
    crc_gb_s: f64,
    /// The CRC-32C of one block over and over, the block in cache, GB/s.
    crc_hot_gb_s: f64,
    /// The read-back's check of the whole file, XOR and CRC in one pass and the trailer, GB/s.
    verify_gb_s: f64,
    /// A filter probe of an absent key, its hash included, ns.
    probe_ns: f64,
    /// The same with the hash taken before, ns.
    probe_bits_ns: f64,
    /// A hit in the cache's pinned half (a filter part or an index block), ns.
    part_hit_ns: f64,
    /// A hit in its data half, ns.
    data_hit_ns: f64,
    /// The read-back's check of the whole file in memory: every frame's CRC, every group's
    /// parity computed and compared, and the trailer, ms.
    verify_ms: f64,
    /// One block in every group rebuilt, ms.
    rebuild_ms: f64,
    /// The file's length, MiB.
    file_mib: f64,
}

fn round(entries: &[(Vec<u8>, Vec<u8>)], n: u32) -> Round {
    let s = settings();
    let spec = RunSpec {
        id: FileId::new(100 + u64::from(n), 1, 0).unwrap(),
        level: 1,
        last_level: true,
        last: true,
        first_position: 1,
        last_position: 2,
        inputs: Vec::new(),
    };
    let id = spec.id;

    // The build: blocks, filters, index, footer, parity and trailer, on this thread.
    let t = Instant::now();
    let mut b = RunBuilder::new(spec, &s);
    for (k, v) in entries {
        b.add(Op::Put, k, v).unwrap();
    }
    let built = b.finish().unwrap();
    let build = t.elapsed().as_secs_f64();
    let mut image = built.image;
    let layout = built.layout;
    let file_bytes = image.len() as f64;
    let content_bytes = f64::from(layout.content()) * BS as f64;

    // A plain read of the file: the bound of every pass over it.
    let t = Instant::now();
    black_box(read_all(black_box(&image)));
    let read = t.elapsed().as_secs_f64();

    // XOR and CRC: the parity computed again, and a CRC over each framed block.
    let t = Instant::now();
    parity::compute(&mut image, &layout);
    let xor = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let mut sum = 0u32;
    let mut framed = 0usize;
    for (slot, blk) in image.chunks(BS).enumerate() {
        if !layout.is_parity(slot as u32) {
            sum ^= crc32c(&blk[..BS - block::TRAILER]);
            framed += BS - block::TRAILER;
        }
    }
    black_box(sum);
    let crc = t.elapsed().as_secs_f64();

    // The CRC at the seal: one block, in cache, as many times as the file has blocks.
    let one = image[..BS - block::TRAILER].to_vec();
    let times = image.len() / BS;
    let t = Instant::now();
    let mut sum = 0u32;
    for _ in 0..times {
        sum ^= crc32c(black_box(&one));
    }
    black_box(sum);
    let crc_hot = t.elapsed().as_secs_f64();
    let crc_hot_rate = (times * one.len()) as f64 / crc_hot;

    // A filter probe: absent keys (another table's) against a full part.
    let part_block = built
        .pinned
        .iter()
        .find(|(slot, bytes)| {
            block::check(bytes, id, *slot).is_ok_and(|h| h.kind == BlockKind::Filter)
        })
        .map(|(_, bytes)| bytes.clone())
        .unwrap();
    let part = FilterPart::body(&part_block).unwrap();
    let probes = 1_000_000usize.min(entries.len() * 4);
    let mut rng = Rng(u64::from(n) * 7 + 1);
    let absent: Vec<Vec<u8>> = (0..probes)
        .map(|_| {
            let mut k = 2u16.to_be_bytes().to_vec();
            k.extend_from_slice(&rng.next().to_be_bytes());
            k
        })
        .collect();
    let t = Instant::now();
    let mut through = 0usize;
    for k in &absent {
        through += usize::from(part.may_contain(filter::key_hash(black_box(k))));
    }
    let probe = t.elapsed().as_secs_f64();
    let hashes: Vec<u64> = absent.iter().map(|k| filter::key_hash(k)).collect();
    let t = Instant::now();
    let mut through_bits = 0usize;
    for &h in &hashes {
        through_bits += usize::from(part.may_contain(black_box(h)));
    }
    let probe_bits = t.elapsed().as_secs_f64();
    assert_eq!(through, through_bits);

    // A hit in each half of the cache.
    let cache = BlockCache::new(1 << 30, 16);
    let pinned: Vec<u32> = built.pinned.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(
        cache.install(id, built.pinned.iter().cloned()),
        pinned.len()
    );
    let data: Vec<u32> = (0..built.footer.data_blocks.min(1_024)).collect();
    for &slot in &data {
        let at = slot as usize * BS;
        let bytes: Arc<[u8]> = Arc::from(&image[at..at + BS]);
        assert!(cache.insert(Class::Data, id, slot, bytes));
    }
    let asks = 400_000usize;
    let t = Instant::now();
    for i in 0..asks {
        let slot = pinned[i % pinned.len()];
        black_box(cache.get(Class::Part, id, slot).unwrap());
    }
    let part_hit = t.elapsed().as_secs_f64();
    let t = Instant::now();
    for i in 0..asks {
        let slot = data[(i * 7) % data.len()];
        black_box(cache.get(Class::Data, id, slot).unwrap());
    }
    let data_hit = t.elapsed().as_secs_f64();

    // The file checked as the read-back checks it, then one block in every group rebuilt.
    let t = Instant::now();
    parity::check_written(&image, &layout, id).unwrap();
    let verify = t.elapsed().as_secs_f64();
    let whole = image.clone();
    let groups = layout.groups();
    for g in 0..groups {
        // A block of group g, at a different row of the groups for each.
        let slot = Some(g + groups * (g % 15))
            .filter(|&s| s < layout.content())
            .unwrap_or(g);
        let at = slot as usize * BS + 100;
        image[at] ^= 0x5a;
    }
    let found = parity::find_damage(&image, &layout, id);
    assert_eq!(found.len(), groups as usize);
    let t = Instant::now();
    parity::rebuild(&mut image, &layout, id, &found).unwrap();
    let rebuild = t.elapsed().as_secs_f64();
    assert!(image == whole, "rebuilt byte for byte");

    let crc_framed_hot = framed as f64 / crc_hot_rate;
    Round {
        build_mb_s: file_bytes / build / 1e6,
        xor_crc_share: (xor + crc) / build,
        xor_crc_share_built: (xor + crc_framed_hot) / build,
        read_gb_s: file_bytes / read / 1e9,
        xor_gb_s: content_bytes / xor / 1e9,
        crc_gb_s: framed as f64 / crc / 1e9,
        crc_hot_gb_s: crc_hot_rate / 1e9,
        verify_gb_s: file_bytes / verify / 1e9,
        probe_ns: probe * 1e9 / probes as f64,
        probe_bits_ns: probe_bits * 1e9 / probes as f64,
        part_hit_ns: part_hit * 1e9 / asks as f64,
        data_hit_ns: data_hit * 1e9 / asks as f64,
        verify_ms: verify * 1e3,
        rebuild_ms: rebuild * 1e3,
        file_mib: file_bytes / f64::from(1 << 20),
    }
}

/// A plain read of `bytes`: each 8-byte word added into one of eight sums, so that no add
/// waits on the one before it, and the sums folded into one.
fn read_all(bytes: &[u8]) -> u64 {
    let mut sums = [0u64; 8];
    for chunk in bytes.as_chunks::<64>().0 {
        for (sum, word) in sums.iter_mut().zip(chunk.as_chunks::<8>().0) {
            *sum = sum.wrapping_add(u64::from_ne_bytes(*word));
        }
    }
    sums.iter().fold(0, |all, sum| all ^ sum)
}

/// A figure's name and how a round gives it.
type Field = (&'static str, fn(&Round) -> f64);

#[test]
fn a_runs_build_and_reads_in_memory_timed() {
    let rounds: Option<u32> = std::env::var("ZR_STATE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok());
    // 530,000 entries of 10-byte keys and 100-byte values make a file of about 64 MiB at
    // 16 KiB; the gate's run is a twentieth of that.
    let n = if rounds.is_some() { 530_000 } else { 26_500 };
    let mut rng = Rng(3);
    let entries: Vec<(Vec<u8>, Vec<u8>)> = (0..n)
        .map(|i| {
            let v: Vec<u8> = (0..100).map(|_| rng.next() as u8).collect();
            (key(2 * i), v)
        })
        .collect();
    let all: Vec<Round> = (0..rounds.unwrap_or(1))
        .map(|r| round(&entries, r))
        .collect();
    for (r, f) in all.iter().enumerate() {
        println!(
            "zr-state-timing round {r} file_mib {:.1} build_mb_s {:.1} xor_crc_share {:.4} \
             xor_crc_share_built {:.4} read_gb_s {:.2} xor_gb_s {:.2} crc_gb_s {:.2} \
             crc_hot_gb_s {:.2} verify_gb_s {:.2} \
             probe_ns {:.1} probe_bits_ns {:.1} part_hit_ns {:.1} data_hit_ns {:.1} \
             verify_ms {:.2} rebuild_ms {:.2}",
            f.file_mib,
            f.build_mb_s,
            f.xor_crc_share,
            f.xor_crc_share_built,
            f.read_gb_s,
            f.xor_gb_s,
            f.crc_gb_s,
            f.crc_hot_gb_s,
            f.verify_gb_s,
            f.probe_ns,
            f.probe_bits_ns,
            f.part_hit_ns,
            f.data_hit_ns,
            f.verify_ms,
            f.rebuild_ms
        );
    }
    let fields: [Field; 14] = [
        ("build_mb_s", |f| f.build_mb_s),
        ("xor_crc_share", |f| f.xor_crc_share),
        ("xor_crc_share_built", |f| f.xor_crc_share_built),
        ("read_gb_s", |f| f.read_gb_s),
        ("xor_gb_s", |f| f.xor_gb_s),
        ("crc_gb_s", |f| f.crc_gb_s),
        ("crc_hot_gb_s", |f| f.crc_hot_gb_s),
        ("verify_gb_s", |f| f.verify_gb_s),
        ("probe_ns", |f| f.probe_ns),
        ("probe_bits_ns", |f| f.probe_bits_ns),
        ("part_hit_ns", |f| f.part_hit_ns),
        ("data_hit_ns", |f| f.data_hit_ns),
        ("verify_ms", |f| f.verify_ms),
        ("rebuild_ms", |f| f.rebuild_ms),
    ];
    for (name, get) in fields {
        let mut v: Vec<f64> = all.iter().map(get).collect();
        v.sort_by(f64::total_cmp);
        println!(
            "zr-state-timing {name} least {:.4} middle {:.4} most {:.4}",
            v[0],
            v[v.len() / 2],
            v[v.len() - 1]
        );
        assert!(v.iter().all(|x| x.is_finite() && *x > 0.0), "{name}: {v:?}");
    }
    assert!(all.iter().all(|f| f.xor_crc_share < 1.0));
}
