//! `zr-bench archive-manifest`: per-segment-close manifest write amplification
//! and latency across archive history depth (`D-041-5`).
//!
//! Measures `Archive::append` when every record closes a segment across
//! archive depths from `1,000` through `> 1,000,000` closed segments. At each
//! checkpoint, reports:
//! - ending closed segment count and sealed `mpage-*.zrm` page count,
//! - active `manifest.zrm` byte size,
//! - mean manifest + sealed-page bytes written per segment close (contrasted
//!   against the unpaged single-file `O(N)` manifest size), and
//! - `Archive::append` close latency (`min`, `p50`, `p99`, `max`, `mean` in µs).
//!
//! ```text
//! zr-bench archive-manifest [--checkpoints 1000,100000,500000,1000000]
//!                           [--sample-closes 128] [--dir PATH]
//! ```

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use zr_archive::{
    ACTIVE_MANIFEST_MAX_SEGMENTS, Archive, ArchiveConfig, CutPolicy, GENESIS_DIGEST, MANIFEST_FILE,
    MANIFEST_HEADER_LEN, MANIFEST_PAGE_MAX_SEGMENTS, MANIFEST_SEGMENT_LEN, MANIFEST_TRAILER_LEN,
    Manifest, ManifestPage, SealedPrefix, SegmentMeta, compute_manifest_page_chain_digest,
    decode_manifest, decode_manifest_page, encode_manifest, encode_manifest_page,
    manifest_page_file_name,
};
use zr_base::Histogram;
use zr_core::{Lsn, Timestamp};
use zr_io::{Dir, Faults, SimClock, SimDisk, StdDir, StdOptions};

/// Default archive segment-count checkpoints measured before each sample window.
pub const DEFAULT_CHECKPOINTS: &[u64] = &[1_000, 100_000, 500_000, 1_000_000];

/// Default number of segment closes timed at each checkpoint (spans two full
/// 64-segment page spills).
pub const DEFAULT_SAMPLE_CLOSES: u64 = 128;

const BENCH_PARTITION: u32 = 0;
const BENCH_INCARNATION: u64 = 1;
const ONE_REC_SEGMENT_BYTES: u64 = 160;

/// Parsed command-line options for `zr-bench archive-manifest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveManifestOptions {
    /// Segment counts seeded before each measured close window (strictly ascending).
    pub checkpoints: Vec<u64>,
    /// Number of segment closes measured at each checkpoint (`>= 1`).
    pub sample_closes: u64,
    /// Optional OS directory path (`None` runs against zero-latency `SimDisk`).
    pub dir: Option<PathBuf>,
}

impl Default for ArchiveManifestOptions {
    fn default() -> Self {
        Self {
            checkpoints: DEFAULT_CHECKPOINTS.to_vec(),
            sample_closes: DEFAULT_SAMPLE_CLOSES,
            dir: None,
        }
    }
}

/// Measurements collected across one checkpoint's close window.
#[derive(Clone, Debug)]
pub struct CheckpointRow {
    /// Closed segment count at the start of the sample window.
    pub start_segments: u64,
    /// Closed segment count at the end of the sample window.
    pub end_segments: u64,
    /// Number of sealed `mpage-*.zrm` files at the end of the sample window.
    pub page_count: usize,
    /// Size of active `manifest.zrm` in bytes at the end of the sample window.
    pub active_manifest_bytes: u64,
    /// Mean bytes written to `manifest.tmp` + `mpage.tmp` per segment close.
    pub manifest_bytes_per_close: f64,
    /// What a single flat v1 manifest would have written on the final close.
    pub flat_v1_bytes_equivalent: u64,
    /// Per-close `Archive::append` latency distribution in nanoseconds.
    pub latency_ns: Histogram,
}

enum ParseOutcome {
    Help,
    Run(ArchiveManifestOptions),
}

fn usage_text() -> &'static str {
    "\
Usage:
  zr-bench archive-manifest [--checkpoints N1,N2,...] [--sample-closes N] [--dir PATH]

Options:
  --checkpoints LIST   Comma-separated starting segment counts, strictly ascending
                       (default: 1000,100000,500000,1000000)
  --sample-closes N    Segment closes measured at each checkpoint (default: 128)
  --dir PATH           Measure on an OS directory created for the run and removed
                       at exit (default: zero-latency SimDisk)
  -h, --help           Show this help message
"
}

fn parse_options<I>(args: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = String>,
{
    let mut opts = ArchiveManifestOptions::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "--checkpoints" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--checkpoints requires a comma-separated list".to_owned())?;
                let mut parsed = Vec::new();
                let mut prev = 0u64;
                for part in val.split(',') {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        return Err("--checkpoints contains an empty entry".to_owned());
                    }
                    let n: u64 = trimmed
                        .parse()
                        .map_err(|_| format!("invalid checkpoint segment count `{trimmed}`"))?;
                    if n == 0 {
                        return Err("checkpoint segment counts must be >= 1".to_owned());
                    }
                    if n <= prev {
                        return Err(format!(
                            "--checkpoints must be strictly ascending (`{n}` after `{prev}`)"
                        ));
                    }
                    prev = n;
                    parsed.push(n);
                }
                if parsed.is_empty() {
                    return Err("--checkpoints must name at least one checkpoint".to_owned());
                }
                opts.checkpoints = parsed;
            }
            "--sample-closes" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--sample-closes requires a positive integer".to_owned())?;
                let n: u64 = val
                    .parse()
                    .map_err(|_| format!("invalid --sample-closes value `{val}`"))?;
                if n == 0 {
                    return Err("--sample-closes must be >= 1".to_owned());
                }
                opts.sample_closes = n;
            }
            "--dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--dir requires a directory path".to_owned())?;
                opts.dir = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!("unknown option `{other}`\n{}", usage_text()));
            }
        }
    }
    Ok(ParseOutcome::Run(opts))
}

/// Entry point for `zr-bench archive-manifest`.
pub fn run_cli<I>(args: I) -> i32
where
    I: IntoIterator<Item = String>,
{
    let opts = match parse_options(args) {
        Ok(ParseOutcome::Help) => {
            print!("{}", usage_text());
            return 0;
        }
        Ok(ParseOutcome::Run(opts)) => opts,
        Err(err) => {
            eprintln!("zr-bench archive-manifest: {err}");
            return 2;
        }
    };

    let backend_label = match &opts.dir {
        Some(path) => format!("StdDir ({})", path.display()),
        None => "SimDisk (zero-latency)".to_owned(),
    };

    let rows = match run_benchmark(&opts) {
        Ok(rows) => rows,
        Err(err) => {
            eprintln!("zr-bench archive-manifest: {err}");
            return 1;
        }
    };

    println!(
        "archive-manifest: backend={}, sample_closes={}, active_cap={}, page_cap={}",
        backend_label, opts.sample_closes, ACTIVE_MANIFEST_MAX_SEGMENTS, MANIFEST_PAGE_MAX_SEGMENTS,
    );
    println!(
        "  {:>10}  {:>10}  {:>6}  {:>11}  {:>13}  {:>13}  {:>8}  {:>8}  {:>8}  {:>8}",
        "start_segs",
        "end_segs",
        "pages",
        "active_B",
        "meta_B/close",
        "flat_v1_B",
        "min_us",
        "p50_us",
        "p99_us",
        "mean_us",
    );
    for row in &rows {
        let h = &row.latency_ns;
        println!(
            "  {:>10}  {:>10}  {:>6}  {:>11}  {:>13.1}  {:>13}  {:>8.1}  {:>8.1}  {:>8.1}  {:>8.1}",
            row.start_segments,
            row.end_segments,
            row.page_count,
            row.active_manifest_bytes,
            row.manifest_bytes_per_close,
            row.flat_v1_bytes_equivalent,
            h.min() as f64 / 1_000.0,
            h.quantile(0.50) as f64 / 1_000.0,
            h.quantile(0.99) as f64 / 1_000.0,
            h.mean() / 1_000.0,
        );
    }
    0
}

/// Runs the benchmark across all configured checkpoints and returns one
/// [`CheckpointRow`] per checkpoint.
pub fn run_benchmark(opts: &ArchiveManifestOptions) -> Result<Vec<CheckpointRow>, String> {
    struct CleanupDir(Option<PathBuf>);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            if let Some(path) = &self.0 {
                let _ = fs::remove_dir_all(path);
            }
        }
    }

    let mut cleanup = CleanupDir(None);
    let dir: Arc<dyn Dir> = if let Some(path) = &opts.dir {
        if path.exists() {
            return Err(format!("--dir `{}` must not already exist", path.display()));
        }
        fs::create_dir_all(path)
            .map_err(|e| format!("create benchmark dir `{}`: {e}", path.display()))?;
        cleanup.0 = Some(path.clone());
        StdDir::open(path, StdOptions::default())
            .map_err(|e| format!("open StdDir `{}`: {e}", path.display()))?
    } else {
        let disk = SimDisk::new(0xA4C1_0177, SimClock::new(0));
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        disk.dir("archive-manifest-bench")
    };

    let cut = CutPolicy {
        max_segment_bytes: ONE_REC_SEGMENT_BYTES,
        max_segment_age_ns: 0,
    };
    let cfg = ArchiveConfig::new(BENCH_PARTITION, BENCH_INCARNATION, cut, u64::MAX / 2);

    // Initialize empty archive directory.
    drop(Archive::open(Arc::clone(&dir), cfg).map_err(|e| format!("init archive: {e}"))?);

    let mut rows = Vec::with_capacity(opts.checkpoints.len());
    let mut current_total = 0u64;

    for &checkpoint in &opts.checkpoints {
        if checkpoint < current_total {
            return Err(format!(
                "checkpoint {checkpoint} is smaller than current segment count {current_total} \
                 after previous sample window; space checkpoints at least --sample-closes apart"
            ));
        }
        if checkpoint > current_total {
            seed_archive_to_target(dir.as_ref(), cut, checkpoint)?;
        }

        let mut archive = Archive::open(Arc::clone(&dir), cfg)
            .map_err(|e| format!("open archive at checkpoint {checkpoint}: {e}"))?;
        if archive.head().segment_count as u64 != checkpoint {
            return Err(format!(
                "expected {checkpoint} segments at checkpoint start, got {}",
                archive.head().segment_count
            ));
        }

        let mut prev_pages: BTreeSet<String> = archive
            .sealed_pages()
            .iter()
            .map(|p| p.file_name.clone())
            .collect();
        let mut total_meta_bytes = 0u64;
        let mut latency_ns = Histogram::new();

        for offset in 1..=opts.sample_closes {
            let lsn = checkpoint + offset;
            let ts = Timestamp(1_000_000 + lsn);
            let payload = lsn.to_le_bytes();

            let t0 = Instant::now();
            let closed = archive
                .append(Lsn(lsn), ts, &payload)
                .map_err(|e| format!("append at LSN {lsn}: {e}"))?;
            let elapsed_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
            if closed != 1 {
                return Err(format!(
                    "expected 1 segment close at LSN {lsn}, got {closed}"
                ));
            }
            latency_ns.record(elapsed_ns.max(1));

            let active_bytes = file_len(dir.as_ref(), MANIFEST_FILE)?;
            total_meta_bytes = total_meta_bytes.saturating_add(active_bytes);

            for page in archive.sealed_pages() {
                if !prev_pages.contains(&page.file_name) {
                    total_meta_bytes =
                        total_meta_bytes.saturating_add(file_len(dir.as_ref(), &page.file_name)?);
                }
            }
            prev_pages = archive
                .sealed_pages()
                .iter()
                .map(|p| p.file_name.clone())
                .collect();
        }

        let end_segments = checkpoint + opts.sample_closes;
        let active_manifest_bytes = file_len(dir.as_ref(), MANIFEST_FILE)?;
        let flat_v1_bytes_equivalent = (MANIFEST_HEADER_LEN as u64)
            + end_segments * (MANIFEST_SEGMENT_LEN as u64)
            + (MANIFEST_TRAILER_LEN as u64);

        rows.push(CheckpointRow {
            start_segments: checkpoint,
            end_segments,
            page_count: archive.sealed_pages().len(),
            active_manifest_bytes,
            manifest_bytes_per_close: (total_meta_bytes as f64) / (opts.sample_closes as f64),
            flat_v1_bytes_equivalent,
            latency_ns,
        });
        current_total = end_segments;
    }

    Ok(rows)
}

fn file_len(dir: &dyn Dir, name: &str) -> Result<u64, String> {
    let f = dir.open(name).map_err(|e| format!("open `{name}`: {e}"))?;
    f.len().map_err(|e| format!("len `{name}`: {e}"))
}

fn write_atomic_dir_file(dir: &dyn Dir, name: &str, bytes: &[u8]) -> Result<(), String> {
    if dir
        .exists(name)
        .map_err(|e| format!("exists `{name}`: {e}"))?
    {
        let mut f = dir.open(name).map_err(|e| format!("open `{name}`: {e}"))?;
        f.set_len(0)
            .map_err(|e| format!("truncate `{name}`: {e}"))?;
        f.write_at(0, bytes)
            .map_err(|e| format!("write `{name}`: {e}"))?;
        f.sync().map_err(|e| format!("sync `{name}`: {e}"))?;
    } else {
        let mut f = dir
            .create(name)
            .map_err(|e| format!("create `{name}`: {e}"))?;
        f.write_at(0, bytes)
            .map_err(|e| format!("write `{name}`: {e}"))?;
        f.sync().map_err(|e| format!("sync `{name}`: {e}"))?;
    }
    Ok(())
}

/// Fast-forwards the archive directory from its current segment count to
/// `target` closed segments using the exact same 64-segment spill cadence and
/// 1,024-segment `mpage-*.zrm` layout that sequential appends produce.
fn seed_archive_to_target(dir: &dyn Dir, cut: CutPolicy, target: u64) -> Result<(), String> {
    let raw_man = {
        let f = dir
            .open(MANIFEST_FILE)
            .map_err(|e| format!("open manifest: {e}"))?;
        let len = usize::try_from(f.len().map_err(|e| format!("manifest len: {e}"))?)
            .map_err(|_| "manifest len exceeds usize".to_owned())?;
        let mut buf = vec![0u8; len];
        let n = f
            .read_at(0, &mut buf)
            .map_err(|e| format!("read manifest: {e}"))?;
        if n != len {
            return Err("short read on manifest.zrm".to_owned());
        }
        buf
    };
    let manifest =
        decode_manifest(&raw_man).map_err(|e| format!("decode manifest before seed: {e}"))?;
    let current_total = manifest.total_segment_count();
    if target <= current_total {
        return Ok(());
    }

    // Reopen the tail sealed page (if it has room below 1,024 entries) so new
    // 64-segment batches coalesce into it identically to live spills.
    let (
        mut kept_page_count,
        mut kept_sealed_segs,
        mut kept_sealed_local_bytes,
        mut prev_page_first,
        mut prev_page_chain,
        mut stream_prev_seg_digest,
        mut pending_segs,
    ) = if manifest.sealed.segment_count == 0 {
        (
            0u64,
            0u64,
            0u64,
            Lsn::ZERO,
            GENESIS_DIGEST,
            GENESIS_DIGEST,
            manifest.segments,
        )
    } else {
        let tail_name = manifest_page_file_name(
            manifest.sealed.head_page_first_lsn,
            manifest.sealed.last_lsn,
        );
        let tail_bytes = {
            let f = dir
                .open(&tail_name)
                .map_err(|e| format!("open tail page `{tail_name}`: {e}"))?;
            let len = usize::try_from(f.len().map_err(|e| format!("len `{tail_name}`: {e}"))?)
                .map_err(|_| "tail page len exceeds usize".to_owned())?;
            let mut buf = vec![0u8; len];
            let n = f
                .read_at(0, &mut buf)
                .map_err(|e| format!("read `{tail_name}`: {e}"))?;
            if n != len {
                return Err(format!("short read on `{tail_name}`"));
            }
            buf
        };
        let tail_page =
            decode_manifest_page(&tail_bytes).map_err(|e| format!("decode `{tail_name}`: {e}"))?;
        if tail_page.segments.len() == MANIFEST_PAGE_MAX_SEGMENTS {
            (
                manifest.sealed.page_count,
                manifest.sealed.segment_count,
                manifest.sealed.local_bytes,
                tail_page.first_lsn,
                tail_page.chain_digest,
                manifest.sealed.last_digest,
                manifest.segments,
            )
        } else {
            dir.remove(&tail_name)
                .map_err(|e| format!("remove superseded `{tail_name}`: {e}"))?;
            let tail_count = tail_page.segments.len() as u64;
            let tail_local = tail_page.local_bytes();
            let mut combined = tail_page.segments;
            combined.extend(manifest.segments);
            (
                manifest.sealed.page_count - 1,
                manifest.sealed.segment_count - tail_count,
                manifest.sealed.local_bytes.saturating_sub(tail_local),
                tail_page.prev_page_first_lsn,
                tail_page.prev_page_chain_digest,
                tail_page.prev_segment_digest,
                combined,
            )
        }
    };

    let mut prev_digest = pending_segs
        .last()
        .map_or(stream_prev_seg_digest, |seg| seg.digest);
    let to_add = usize::try_from(target - current_total)
        .map_err(|_| "seed delta exceeds usize".to_owned())?;
    pending_segs.reserve(to_add);

    for lsn in (current_total + 1)..=target {
        let mut digest = [0u8; 32];
        digest[0..8].copy_from_slice(&lsn.to_le_bytes());
        digest[8..16].copy_from_slice(&lsn.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        digest[31] = 0xB7;
        pending_segs.push(SegmentMeta {
            first_lsn: Lsn(lsn),
            last_lsn: Lsn(lsn),
            record_count: 1,
            byte_len: ONE_REC_SEGMENT_BYTES,
            first_timestamp: Timestamp(1_000_000 + lsn),
            last_timestamp: Timestamp(1_000_000 + lsn),
            prev_digest,
            digest,
            local: false,
            verified_remote: true,
        });
        prev_digest = digest;
    }

    let keep_inline = if target <= ACTIVE_MANIFEST_MAX_SEGMENTS as u64 {
        usize::try_from(target).unwrap()
    } else {
        usize::try_from(((target - 1) % (ACTIVE_MANIFEST_MAX_SEGMENTS as u64)) + 1).unwrap()
    };
    let seal_len = pending_segs.len() - keep_inline;
    let active_segments = pending_segs.split_off(seal_len);

    let mut sealed_last_lsn = if kept_sealed_segs == 0 {
        Lsn::ZERO
    } else {
        Lsn(kept_sealed_segs)
    };
    let mut sealed_last_digest = stream_prev_seg_digest;

    for chunk in pending_segs.chunks(MANIFEST_PAGE_MAX_SEGMENTS) {
        let first_lsn = chunk[0].first_lsn;
        let last_lsn = chunk[chunk.len() - 1].last_lsn;
        let chain_digest = compute_manifest_page_chain_digest(
            BENCH_PARTITION,
            BENCH_INCARNATION,
            first_lsn,
            last_lsn,
            prev_page_first,
            &prev_page_chain,
            &stream_prev_seg_digest,
            chunk,
        );
        let page = ManifestPage {
            partition: BENCH_PARTITION,
            incarnation: BENCH_INCARNATION,
            first_lsn,
            last_lsn,
            prev_page_first_lsn: prev_page_first,
            prev_page_chain_digest: prev_page_chain,
            prev_segment_digest: stream_prev_seg_digest,
            chain_digest,
            segments: chunk.to_vec(),
        };
        let page_local = page.local_bytes();
        let encoded_page =
            encode_manifest_page(&page).map_err(|e| format!("encode seed page: {e}"))?;
        let fname = manifest_page_file_name(first_lsn, last_lsn);
        write_atomic_dir_file(dir, &fname, &encoded_page)?;

        kept_page_count += 1;
        kept_sealed_segs += chunk.len() as u64;
        kept_sealed_local_bytes = kept_sealed_local_bytes.saturating_add(page_local);
        prev_page_first = first_lsn;
        prev_page_chain = chain_digest;
        sealed_last_lsn = last_lsn;
        sealed_last_digest = chunk[chunk.len() - 1].digest;
        stream_prev_seg_digest = sealed_last_digest;
    }

    let sealed = if kept_sealed_segs == 0 {
        SealedPrefix::default()
    } else {
        SealedPrefix {
            segment_count: kept_sealed_segs,
            page_count: kept_page_count,
            last_lsn: sealed_last_lsn,
            last_digest: sealed_last_digest,
            local_bytes: kept_sealed_local_bytes,
            head_page_first_lsn: prev_page_first,
            head_page_chain_digest: prev_page_chain,
        }
    };

    let new_manifest = Manifest {
        partition: BENCH_PARTITION,
        incarnation: BENCH_INCARNATION,
        cut_policy: cut,
        generation: target,
        sealed,
        segments: active_segments,
        gaps: Vec::new(),
    };
    let encoded_man =
        encode_manifest(&new_manifest).map_err(|e| format!("encode seed manifest: {e}"))?;
    write_atomic_dir_file(dir, MANIFEST_FILE, &encoded_man)?;
    dir.sync().map_err(|e| format!("sync seeded dir: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_help_and_option_validation() {
        assert_eq!(run_cli(["--help".to_owned()]), 0);
        assert_eq!(run_cli(["--unknown".to_owned()]), 2);
        assert_eq!(
            run_cli(["--checkpoints".to_owned(), "100,50".to_owned()]),
            2
        );
        assert_eq!(run_cli(["--sample-closes".to_owned(), "0".to_owned()]), 2);
    }

    #[test]
    fn benchmark_keeps_active_manifest_and_per_close_bytes_bounded_across_depths() {
        let opts = ArchiveManifestOptions {
            checkpoints: vec![10, 200, 2_500],
            sample_closes: 128,
            dir: None,
        };
        let rows = run_benchmark(&opts).expect("run archive-manifest benchmark");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].end_segments, 138);
        assert_eq!(rows[1].end_segments, 328);
        assert_eq!(rows[2].end_segments, 2_628);

        for row in &rows {
            assert!(
                row.active_manifest_bytes <= 8 * 1024,
                "active manifest.zrm exceeded 8 KiB: {}",
                row.active_manifest_bytes
            );
            assert!(
                row.manifest_bytes_per_close < 8_192.0,
                "per-close metadata write amplification exceeded 8 KiB/close: {}",
                row.manifest_bytes_per_close
            );
            assert_eq!(row.latency_ns.count(), 128);
        }
        assert!(rows[2].flat_v1_bytes_equivalent > 290_000);
    }
}
