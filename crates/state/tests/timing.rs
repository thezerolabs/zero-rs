//! The figures of a run's build and reads in memory: a run of 64 MiB built on one thread, the
//! share of that time spent in XOR and CRC, a filter probe, a hit in each half of the cache,
//! and a file of 64 MiB checked as the read-back checks it and rebuilt from its parity.
//!
//! XOR and CRC are also timed each alone over the same file, and beside them a plain read of
//! it, the most any pass over the file in memory can go, so that a figure below its mark shows
//! whether the work or the memory bounds it. The XOR is timed as well with its block and its sum
//! in cache, with its sum as wide as the parity's pass keeps, and over the file into a sum in
//! cache, to find which of them costs it. The read-back's check (`verify_gb_s`) is XOR and CRC in
//! one pass, each block checked and summed while it is in cache.
//!
//! A second test times the same run's file on the machine's own file system, in its temporary
//! directory: written and synced, read back past the page cache and checked, read whole past the
//! page cache alone (the device's rate), a block of 16 KiB read at random, the footer read by an
//! open, and a repair of one block in every group.
//!
//! Without `ZR_STATE_ROUNDS` each test builds a small run once and checks that what it measures
//! is sound, so the gate runs it quickly. With `ZR_STATE_ROUNDS=<n>` (a timing turn, in release,
//! one test at a time) each runs `n` rounds at full size, one after another, and prints each
//! figure for each round and then their least, middle and most.

use std::hint::black_box;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use zero_rs_state::block::{self, BlockKind, Op};
use zero_rs_state::cache::{BlockCache, Class};
use zero_rs_state::filter::{self, FilterPart};
use zero_rs_state::format::{FileId, Parity, Settings, TableSettings};
use zero_rs_state::parity;
use zero_rs_state::run::{
    BuiltRun, FileBlocks, Reads, Run, RunBuilder, RunSpec, RunWriter, repair,
};
use zr_base::crc32c;
use zr_io::{AlignedBuf, Dir, File, StdDir, StdOptions};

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
    /// One block XORed into a sum of one block over and over, both in cache, GB/s.
    xor_hot_gb_s: f64,
    /// One block XORed into each block of a sum of 256 KiB in turn, as the parity's pass sums
    /// several groups at once: the block in cache, the sum in the second-level cache, GB/s.
    xor_hot_wide_gb_s: f64,
    /// Every content block of the file, from memory in order, XORed into a sum of one block,
    /// GB/s: the XOR's own pass with the sum in cache.
    xor_stream_gb_s: f64,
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

/// The run of `entries`, its id from `n`.
fn build(entries: &[(Vec<u8>, Vec<u8>)], n: u64) -> BuiltRun {
    let s = settings();
    let spec = RunSpec {
        id: FileId::new(100 + n, 1, 0).unwrap(),
        level: 1,
        last_level: true,
        last: true,
        first_position: 1,
        last_position: 2,
        inputs: Vec::new(),
    };
    let mut b = RunBuilder::new(spec, &s);
    for (k, v) in entries {
        b.add(Op::Put, k, v).unwrap();
    }
    b.finish().unwrap()
}

fn round(entries: &[(Vec<u8>, Vec<u8>)], n: u32) -> Round {
    // The build: blocks, filters, index, footer, parity and trailer, on this thread.
    let t = Instant::now();
    let built = build(entries, u64::from(n));
    let build = t.elapsed().as_secs_f64();
    let id = built.footer.id;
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

    // XOR of one block into a sum in cache, into a sum of 256 KiB, and of the file from memory
    // into one block.
    let src = image[..BS].to_vec();
    let mut sum = vec![0u8; BS];
    let blocks = layout.content() as usize;
    let t = Instant::now();
    for _ in 0..blocks {
        parity::xor_into(black_box(&mut sum), black_box(&src));
    }
    let xor_hot = t.elapsed().as_secs_f64();
    let mut wide = vec![0u8; 256 << 10];
    let slices = wide.len() / BS;
    let t = Instant::now();
    for i in 0..blocks {
        let at = (i % slices) * BS;
        parity::xor_into(black_box(&mut wide[at..at + BS]), black_box(&src));
    }
    let xor_hot_wide = t.elapsed().as_secs_f64();
    let t = Instant::now();
    for blk in image[..blocks * BS].chunks(BS) {
        parity::xor_into(black_box(&mut sum), blk);
    }
    let xor_stream = t.elapsed().as_secs_f64();
    black_box((&sum, &wide));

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
        xor_hot_gb_s: content_bytes / xor_hot / 1e9,
        xor_hot_wide_gb_s: content_bytes / xor_hot_wide / 1e9,
        xor_stream_gb_s: content_bytes / xor_stream / 1e9,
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
             crc_hot_gb_s {:.2} xor_hot_gb_s {:.2} xor_hot_wide_gb_s {:.2} \
             xor_stream_gb_s {:.2} verify_gb_s {:.2} \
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
            f.xor_hot_gb_s,
            f.xor_hot_wide_gb_s,
            f.xor_stream_gb_s,
            f.verify_gb_s,
            f.probe_ns,
            f.probe_bits_ns,
            f.part_hit_ns,
            f.data_hit_ns,
            f.verify_ms,
            f.rebuild_ms
        );
    }
    let fields: [Field; 17] = [
        ("build_mb_s", |f| f.build_mb_s),
        ("xor_crc_share", |f| f.xor_crc_share),
        ("xor_crc_share_built", |f| f.xor_crc_share_built),
        ("read_gb_s", |f| f.read_gb_s),
        ("xor_gb_s", |f| f.xor_gb_s),
        ("crc_gb_s", |f| f.crc_gb_s),
        ("crc_hot_gb_s", |f| f.crc_hot_gb_s),
        ("xor_hot_gb_s", |f| f.xor_hot_gb_s),
        ("xor_hot_wide_gb_s", |f| f.xor_hot_wide_gb_s),
        ("xor_stream_gb_s", |f| f.xor_stream_gb_s),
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
    // In dedicated timed runs (`ZR_STATE_ROUNDS` set), XOR + CRC measured alone must remain below
    // the full build duration; in debug parallel gate runs OS preemption between separate
    // `Instant::now()` intervals can inflate the standalone XOR/CRC window past a short build.
    if rounds.is_some() {
        assert!(all.iter().all(|f| f.xor_crc_share < 1.0));
    }
}

/// One round's figures of a run's file on the machine's own file system.
#[derive(Clone, Copy, Debug, Default)]
struct DiskRound {
    /// The file written from start to end and synced, MB/s.
    write_mb_s: f64,
    /// Its read-back: read whole past the page cache and checked, then renamed and the
    /// directory synced, s.
    read_back_s: f64,
    /// The file read whole past the page cache, nothing else, MB/s: the device's rate.
    device_read_mb_s: f64,
    /// A block of 16 KiB read past the page cache at a random place into memory on the
    /// alignment (read in place), the middle of 2,000, us.
    block_read_us: f64,
    /// The same, the 99th of a hundred.
    block_read_p99_us: f64,
    /// The same into memory off the alignment (read into the file's own memory and copied), the
    /// middle of 2,000, us.
    block_read_staged_us: f64,
    /// A run opened from its length: its last content block, its footer and its ranges read, us.
    open_us: f64,
    /// One block of every group damaged on disk, the file repaired whole: read, rebuilt, written
    /// under its temporary name, read back and renamed, s.
    repair_s: f64,
    /// The file's length, MiB.
    file_mib: f64,
}

/// Reads all of `buf` from `file` at `offset` past the page cache.
fn read_direct_all(file: &dyn File, offset: u64, buf: &mut [u8]) {
    let mut done = 0;
    while done < buf.len() {
        let n = file
            .read_direct(offset + done as u64, &mut buf[done..])
            .unwrap();
        assert!(n > 0, "the file ends early");
        done += n;
    }
}

fn disk_round(
    dir: &Arc<dyn Dir>,
    path: &Path,
    entries: &[(Vec<u8>, Vec<u8>)],
    n: u32,
) -> DiskRound {
    let built = build(entries, 1_000 + u64::from(n));
    let id = built.footer.id;
    let name = id.file_name();
    let len = built.image.len();
    let layout = built.layout;

    let mut w = RunWriter::new(dir.clone(), Reads::Direct);
    let t = Instant::now();
    w.write(&built).unwrap();
    let write = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let done = w.finish();
    let read_back = t.elapsed().as_secs_f64();
    assert!(done.iter().all(|c| c.outcome.is_ok()), "{done:?}");

    let file = dir.open(&name).unwrap();
    let align = file.direct_read_align().unwrap();
    let mut whole = AlignedBuf::new(len, align);
    let t = Instant::now();
    for (i, piece) in whole.as_mut_slice()[..len].chunks_mut(4 << 20).enumerate() {
        read_direct_all(&*file, (i * (4 << 20)) as u64, piece);
    }
    let device = t.elapsed().as_secs_f64();
    assert!(
        whole.as_slice()[..len] == built.image[..],
        "read as written"
    );
    drop(whole);

    let blocks = FileBlocks::new(&*file, BS, Reads::Direct);
    let mut rng = Rng(u64::from(n) + 77);
    let mut aligned = AlignedBuf::new(BS, align);
    let mut staged = vec![0u8; BS + 1];
    let mut time_reads = |out: &mut [u8]| -> Vec<f64> {
        let mut times: Vec<f64> = (0..2_000)
            .map(|_| {
                let slot = (rng.next() % u64::from(layout.blocks())) as u32;
                let t = Instant::now();
                zero_rs_state::run::Blocks::read(&blocks, slot, out).unwrap();
                t.elapsed().as_secs_f64()
            })
            .collect();
        times.sort_by(f64::total_cmp);
        times
    };
    let times = time_reads(&mut aligned.as_mut_slice()[..BS]);
    // One byte past an allocation's start is off any alignment past 1.
    let staged_times = time_reads(&mut staged[1..]);
    let opens = 20;
    let t = Instant::now();
    for _ in 0..opens {
        black_box(Run::open(&blocks, id, len as u64, BS, layout.parity()).unwrap());
    }
    let open = t.elapsed().as_secs_f64() / f64::from(opens);
    drop(file);

    // One block of every group damaged on disk, each at a different row of the groups.
    {
        use std::os::unix::fs::FileExt;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join(&name))
            .unwrap();
        let groups = layout.groups();
        for g in 0..groups {
            let slot = Some(g + groups * (g % 15))
                .filter(|&s| s < layout.content())
                .unwrap_or(g);
            let at = slot as u64 * BS as u64 + 100;
            let mut b = [0u8; 1];
            f.read_exact_at(&mut b, at).unwrap();
            f.write_all_at(&[b[0] ^ 0x5a], at).unwrap();
        }
        f.sync_all().unwrap();
    }
    let t = Instant::now();
    let rebuilt = repair(&**dir, id, BS, layout.parity(), None, Reads::Direct).unwrap();
    let repair_s = t.elapsed().as_secs_f64();
    assert_eq!(rebuilt.len(), layout.groups() as usize);
    assert!(
        std::fs::read(path.join(&name)).unwrap() == built.image,
        "repaired byte for byte"
    );
    dir.remove(&name).unwrap();
    dir.sync().unwrap();

    DiskRound {
        write_mb_s: len as f64 / write / 1e6,
        read_back_s: read_back,
        device_read_mb_s: len as f64 / device / 1e6,
        block_read_us: times[times.len() / 2] * 1e6,
        block_read_p99_us: times[times.len() * 99 / 100] * 1e6,
        block_read_staged_us: staged_times[staged_times.len() / 2] * 1e6,
        open_us: open * 1e6,
        repair_s,
        file_mib: len as f64 / f64::from(1 << 20),
    }
}

/// A figure's name and how a round on disk gives it.
type DiskField = (&'static str, fn(&DiskRound) -> f64);

#[test]
fn a_runs_file_on_disk_timed() {
    let rounds: Option<u32> = std::env::var("ZR_STATE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok());
    let n = if rounds.is_some() { 530_000 } else { 26_500 };
    let mut rng = Rng(5);
    let entries: Vec<(Vec<u8>, Vec<u8>)> = (0..n)
        .map(|i| {
            let v: Vec<u8> = (0..100).map(|_| rng.next() as u8).collect();
            (key(2 * i), v)
        })
        .collect();
    let path = std::env::temp_dir().join(format!("zr-state-timing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    let std_dir = StdDir::open(&path, StdOptions::default()).unwrap();
    let dir: Arc<dyn Dir> = match std_dir.direct() {
        Ok(direct) => direct,
        Err(why) => {
            println!("zr-state-disk written through the page cache: {why}");
            std_dir.clone()
        }
    };
    let probe = {
        let mut f = dir.create("probe").unwrap();
        f.write_at(0, &[1u8; 4096]).unwrap();
        f.sync().unwrap();
        let mut b = [0u8; 4096];
        f.read_direct(0, &mut b)
    };
    dir.remove("probe").unwrap();
    if let Err(why) = probe {
        assert!(
            std::env::var_os("ZR_EXPECT_URING").is_none() || !cfg!(target_os = "linux"),
            "the temporary directory takes no read past the page cache: {why}"
        );
        println!("zr-state-disk skipped: {why}");
        let _ = std::fs::remove_dir_all(&path);
        return;
    }
    println!("zr-state-disk directory {}", path.display());
    let all: Vec<DiskRound> = (0..rounds.unwrap_or(1))
        .map(|r| disk_round(&dir, &path, &entries, r))
        .collect();
    drop(dir);
    let _ = std::fs::remove_dir_all(&path);
    for (r, f) in all.iter().enumerate() {
        println!(
            "zr-state-disk round {r} file_mib {:.1} write_mb_s {:.1} read_back_s {:.4} \
             device_read_mb_s {:.1} block_read_us {:.1} block_read_p99_us {:.1} \
             block_read_staged_us {:.1} open_us {:.1} repair_s {:.4}",
            f.file_mib,
            f.write_mb_s,
            f.read_back_s,
            f.device_read_mb_s,
            f.block_read_us,
            f.block_read_p99_us,
            f.block_read_staged_us,
            f.open_us,
            f.repair_s
        );
    }
    let fields: [DiskField; 8] = [
        ("write_mb_s", |f| f.write_mb_s),
        ("read_back_s", |f| f.read_back_s),
        ("device_read_mb_s", |f| f.device_read_mb_s),
        ("block_read_us", |f| f.block_read_us),
        ("block_read_p99_us", |f| f.block_read_p99_us),
        ("block_read_staged_us", |f| f.block_read_staged_us),
        ("open_us", |f| f.open_us),
        ("repair_s", |f| f.repair_s),
    ];
    for (name, get) in fields {
        let mut v: Vec<f64> = all.iter().map(get).collect();
        v.sort_by(f64::total_cmp);
        println!(
            "zr-state-disk {name} least {:.4} middle {:.4} most {:.4}",
            v[0],
            v[v.len() / 2],
            v[v.len() - 1]
        );
        assert!(v.iter().all(|x| x.is_finite() && *x > 0.0), "{name}: {v:?}");
    }
}
