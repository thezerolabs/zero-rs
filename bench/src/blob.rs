//! Content-addressed file blob store benchmark (`zr-bench blob`).
//!
//! Measures single- and multi-threaded durability and read performance over
//! [`FileBlobStore`] and [`StdDir`], producing latency percentiles (`p50`,
//! `p99`, `p99.9`, `max`, `mean` in microseconds), operation rate (`ops/s`),
//! and payload throughput (`MiB/s`):
//!
//! - **`write`**: writes unique payloads (`begin` -> `write` -> `finish`) so
//!   content deduplication is never triggered. With `--threads N`, each worker
//!   uses its own [`FileBlobStore::handle`] concurrently, exercising shard
//!   directory sync outside the subdirectory lock.
//! - **`read-seq`**: repeatedly reads a single blob (`blobs[0]`) per handle
//!   (warm open-file cache hit).
//! - **`read-interleaved`**: reads `blobs` distinct blobs in round-robin order
//!   per handle. When `blobs <= max_open_reads`, every read after priming hits
//!   the handle's open-file LRU cache; when `blobs > max_open_reads`, every
//!   read evicts LRU, re-opens the file, and (with `--verify-on-read on`)
//!   recomputes SHA-256 before returning any byte.
//! - **`read-random`**: reads `blobs` distinct blobs in deterministic
//!   pseudo-random order per handle, showing partial cache-hit behavior.
//! - **`--matrix`**: preset running three paired A/B comparisons in one
//!   invocation (`read_back` on vs off, `max_open_reads` 1 vs 4 over 4 blobs,
//!   and `verify_on_read` off vs on over `max(blobs, 5)` blobs so every
//!   interleaved read performs a fresh open). Each pair overrides the paired
//!   knob (and read pairs fix `verify_on_read=off` during `max_open_reads` and
//!   `max_open_reads=4` during `verify_on_read`) regardless of CLI flags.
//!
//! Any failed write or sync stops all workers immediately without retrying.

use std::fmt;
use std::fs;
use std::hint::black_box;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_blob::{BlobConfig, FileBlobStore};
use zr_core::{BlobRef, BlobStore};
use zr_io::{Dir, StdDir, StdOptions, SyncMode};

/// Default blob payload size in bytes (64 KiB, one chunk).
pub const DEFAULT_SIZE: usize = 65_536;

/// Maximum supported blob payload size in bytes (64 MiB, default `max_blob`).
pub const MAX_SIZE: usize = 64 * 1024 * 1024;

/// Default number of distinct blobs seeded for read benchmarks.
pub const DEFAULT_BLOBS: usize = 8;

/// Maximum number of distinct blobs seeded for read benchmarks.
pub const MAX_BLOBS: usize = 65_536;

/// Default number of measured operations per row.
pub const DEFAULT_COUNT: u64 = 200;

/// Maximum allowed measured operations per row.
pub const MAX_COUNT: u64 = 10_000_000;

/// Default worker thread count.
pub const DEFAULT_THREADS: usize = 1;

/// Maximum worker thread count.
pub const MAX_THREADS: usize = 64;

/// Default open-file read cache depth per handle (`BlobConfig::default()`).
pub const DEFAULT_MAX_OPEN_READS: usize = 4;

/// Maximum configurable open-file read cache depth per handle.
pub const MAX_OPEN_READS_LIMIT: usize = 1024;

/// Usage text printed for `zr-bench blob --help`.
pub const USAGE: &str = "\
usage: zr-bench blob [OPTIONS]
  --mode NAME                   write | read | all (default all)
  --size BYTES                  blob payload size in bytes (default 65536, 0..=67108864)
  --blobs N                     distinct blobs seeded for read modes (default 8, 1..=65536)
  --count N                     measured operations per row (default 200, 1..=10000000)
  --warmup N                    warmup operations per row (default min(count/10, 20))
  --threads N                   concurrent worker handles (default 1, 1..=64)
  --verify-on-read [off|on]     recompute SHA-256 on first read after open (default off)
  --read-back [off|on]          read back and CRC-check written bytes on finish (default on)
  --max-open-reads N            open blob files cached per handle (default 4, 1..=1024)
  --matrix [on|off]             run paired A/B matrix (overrides per-pair read-back/cache/verify flags)
  --path DIR                    parent directory for benchmark store (default system temp dir)
  --help, -h                    show this message";

static RUN_SEQ: AtomicU64 = AtomicU64::new(0);

/// Workload selection for `zr-bench blob`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobMode {
    /// Benchmark unique blob writes only.
    Write,
    /// Seed `blobs` distinct blobs and benchmark sequential, interleaved, and random reads.
    Read,
    /// Run both write and read benchmarks.
    All,
}

impl BlobMode {
    /// Human-readable mode label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
            Self::All => "all",
        }
    }
}

/// Parsed options for `zr-bench blob`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobOptions {
    /// Selected workload (`write`, `read`, or `all`).
    pub mode: BlobMode,
    /// Payload size in bytes per blob operation.
    pub size: usize,
    /// Distinct blobs seeded for read workloads.
    pub blobs: usize,
    /// Total measured operations per workload row (split across `threads`).
    pub count: u64,
    /// Total unmeasured warmup operations per workload row (split across `threads`).
    pub warmup: u64,
    /// Concurrent worker threads, each holding its own [`FileBlobStore`] handle.
    pub threads: usize,
    /// [`BlobConfig::verify_on_read`] setting (default `false`).
    pub verify_on_read: bool,
    /// [`BlobConfig::read_back`] setting (default `true`).
    pub read_back: bool,
    /// [`BlobConfig::max_open_reads`] setting (default `4`).
    pub max_open_reads: usize,
    /// Run the paired A/B preset (`read_back`, `max_open_reads`, `verify_on_read`).
    pub matrix: bool,
    /// Optional parent directory (or new directory path) for the temporary store.
    pub path: Option<PathBuf>,
    /// Set when `--help` / `-h` was requested.
    pub help: bool,
}

impl Default for BlobOptions {
    fn default() -> Self {
        Self {
            mode: BlobMode::All,
            size: DEFAULT_SIZE,
            blobs: DEFAULT_BLOBS,
            count: DEFAULT_COUNT,
            warmup: default_warmup(DEFAULT_COUNT),
            threads: DEFAULT_THREADS,
            verify_on_read: false,
            read_back: true,
            max_open_reads: DEFAULT_MAX_OPEN_READS,
            matrix: false,
            path: None,
            help: false,
        }
    }
}

const fn default_warmup(count: u64) -> u64 {
    let tenth = count / 10;
    if tenth > 20 { 20 } else { tenth }
}

const fn max_distinct_blobs(size: usize) -> u64 {
    match size {
        0 => 1,
        1 => 256,
        2 => 65_536,
        3 => 16_777_216,
        _ => u64::MAX,
    }
}

fn parse_bool_word(flag: &str, raw: &str) -> Result<bool, String> {
    match raw {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        other => Err(format!(
            "--{flag} {other}: expected on, off, true, or false"
        )),
    }
}

fn next_bool_flag(
    flag: &str,
    inline: Option<&str>,
    iter: &mut std::iter::Peekable<impl Iterator<Item = String>>,
) -> Result<bool, String> {
    if let Some(val) = inline {
        return parse_bool_word(flag, val);
    }
    if let Some(peek) = iter.peek()
        && matches!(peek.as_str(), "on" | "off" | "true" | "false" | "1" | "0")
        && let Some(val) = iter.next()
    {
        return parse_bool_word(flag, &val);
    }
    Ok(true)
}

fn next_value(
    flag: &str,
    inline: Option<&str>,
    iter: &mut std::iter::Peekable<impl Iterator<Item = String>>,
) -> Result<String, String> {
    if let Some(val) = inline {
        if val.is_empty() {
            return Err(format!("--{flag}: missing value"));
        }
        return Ok(val.to_owned());
    }
    match iter.next() {
        Some(val) if !val.is_empty() && !val.starts_with("--") => Ok(val),
        _ => Err(format!("--{flag}: missing value")),
    }
}

impl BlobOptions {
    /// Parses CLI arguments appearing after `blob`.
    pub fn parse<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut opts = Self::default();
        let mut explicit_warmup = false;
        let mut iter = args.into_iter().map(Into::into).peekable();

        while let Some(arg) = iter.next() {
            if arg == "-h" || arg == "--help" {
                opts.help = true;
                return Ok(opts);
            }
            let Some(rest) = arg.strip_prefix("--") else {
                return Err(format!("unexpected argument {arg:?}; run with --help"));
            };
            let (flag, inline) = match rest.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (rest, None),
            };
            match flag {
                "mode" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.mode = match raw.as_str() {
                        "write" => BlobMode::Write,
                        "read" => BlobMode::Read,
                        "all" => BlobMode::All,
                        other => {
                            return Err(format!("--mode {other}: expected write, read, or all"));
                        }
                    };
                }
                "size" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.size = raw
                        .parse()
                        .map_err(|_| format!("--size {raw}: not a valid integer"))?;
                }
                "blobs" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.blobs = raw
                        .parse()
                        .map_err(|_| format!("--blobs {raw}: not a valid integer"))?;
                }
                "count" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.count = raw
                        .parse()
                        .map_err(|_| format!("--count {raw}: not a valid integer"))?;
                }
                "warmup" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.warmup = raw
                        .parse()
                        .map_err(|_| format!("--warmup {raw}: not a valid integer"))?;
                    explicit_warmup = true;
                }
                "threads" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.threads = raw
                        .parse()
                        .map_err(|_| format!("--threads {raw}: not a valid integer"))?;
                }
                "verify-on-read" => {
                    opts.verify_on_read = next_bool_flag(flag, inline, &mut iter)?;
                }
                "read-back" => {
                    opts.read_back = next_bool_flag(flag, inline, &mut iter)?;
                }
                "max-open-reads" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.max_open_reads = raw
                        .parse()
                        .map_err(|_| format!("--max-open-reads {raw}: not a valid integer"))?;
                }
                "matrix" => {
                    opts.matrix = next_bool_flag(flag, inline, &mut iter)?;
                }
                "path" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.path = Some(PathBuf::from(raw));
                }
                other => {
                    return Err(format!("--{other}: unknown option; run with --help"));
                }
            }
        }

        if !explicit_warmup {
            opts.warmup = default_warmup(opts.count);
        }
        opts.validate()?;
        Ok(opts)
    }

    /// Validates numeric ranges and content-addressing uniqueness requirements.
    pub fn validate(&self) -> Result<(), String> {
        if self.size > MAX_SIZE {
            return Err(format!("--size {}: must be in 0..={MAX_SIZE}", self.size));
        }
        if self.blobs == 0 || self.blobs > MAX_BLOBS {
            return Err(format!(
                "--blobs {}: must be in 1..={MAX_BLOBS}",
                self.blobs
            ));
        }
        if self.count == 0 || self.count > MAX_COUNT {
            return Err(format!(
                "--count {}: must be in 1..={MAX_COUNT}",
                self.count
            ));
        }
        if self.warmup > 1_000_000 {
            return Err(format!("--warmup {}: must be at most 1000000", self.warmup));
        }
        if self.threads == 0 || self.threads > MAX_THREADS {
            return Err(format!(
                "--threads {}: must be in 1..={MAX_THREADS}",
                self.threads
            ));
        }
        if self.max_open_reads == 0 || self.max_open_reads > MAX_OPEN_READS_LIMIT {
            return Err(format!(
                "--max-open-reads {}: must be in 1..={MAX_OPEN_READS_LIMIT}",
                self.max_open_reads
            ));
        }
        let cap = max_distinct_blobs(self.size);
        let writes_enabled = matches!(self.mode, BlobMode::Write | BlobMode::All);
        if writes_enabled {
            let needed_writes = self.warmup.saturating_add(self.count);
            if needed_writes > cap {
                return Err(format!(
                    "--size {} can form at most {cap} distinct blob(s), fewer than {needed_writes} \
                     unique writes (warmup + count); increase --size or lower --count/--warmup",
                    self.size
                ));
            }
        }
        let reads_enabled = matches!(self.mode, BlobMode::Read | BlobMode::All);
        if reads_enabled {
            let needed = if self.matrix {
                self.blobs.max(DEFAULT_MAX_OPEN_READS + 1) as u64
            } else {
                self.blobs as u64
            };
            if needed > cap {
                return Err(format!(
                    "--size {} can form at most {cap} distinct blob(s), fewer than {needed} required; \
                     increase --size or lower --blobs",
                    self.size
                ));
            }
        }
        Ok(())
    }
}

/// Effective [`BlobConfig`] flags captured with each measured row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobRowConfig {
    /// Whether `finish` reads written bytes back and verifies CRC-32C.
    pub read_back: bool,
    /// Whether the first read after opening a blob recomputes SHA-256.
    pub verify_on_read: bool,
    /// Maximum open blob files cached per handle.
    pub max_open_reads: usize,
}

impl BlobRowConfig {
    fn to_blob_config(self, threads: usize, size: usize) -> BlobConfig {
        let base = BlobConfig::default();
        BlobConfig {
            max_blob: base.max_blob.max(size as u64),
            max_open_writes: base.max_open_writes.max(threads),
            max_open_reads: self.max_open_reads,
            verify_on_read: self.verify_on_read,
            read_back: self.read_back,
            ..base
        }
    }
}

#[derive(Clone, Copy)]
struct RowSpec {
    size: usize,
    count: u64,
    warmup: u64,
    min_warmup_per_thread: u64,
    threads: usize,
    config: BlobRowConfig,
}

fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

/// Measured statistics for one blob workload row.
#[derive(Clone)]
pub struct BlobRowReport {
    /// Workload label (`"write"`, `"read-seq"`, `"read-interleaved"`, `"read-random"`).
    pub workload: &'static str,
    /// Payload size in bytes per operation.
    pub size: usize,
    /// Number of distinct blobs targeted (`None` for unique writes).
    pub blobs: Option<usize>,
    /// Total measured operations completed across all worker threads.
    pub count: u64,
    /// Worker thread count.
    pub threads: usize,
    /// Store configuration active during this row.
    pub config: BlobRowConfig,
    /// Wall-clock duration covering the measured operations across all threads.
    pub elapsed: Duration,
    /// Merged per-operation latency histogram in nanoseconds.
    pub latency: Histogram,
}

impl BlobRowReport {
    /// Measured throughput in operations per second.
    pub fn ops_per_sec(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64().max(1e-9);
        self.count as f64 / secs
    }

    /// Measured payload throughput in MiB per second.
    pub fn mib_per_sec(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64().max(1e-9);
        (self.count as f64 * self.size as f64) / (1024.0 * 1024.0 * secs)
    }
}

impl fmt::Display for BlobRowReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.elapsed.as_secs_f64().max(1e-9);
        let lat = self.latency.summary();
        let blobs_part = match self.blobs {
            Some(n) => format!(" blobs={n}"),
            None => String::new(),
        };
        writeln!(
            f,
            "blob {}: size={}B{blobs_part} count={} threads={} read_back={} verify_on_read={} max_open_reads={} elapsed={secs:.3}s rate={:.1} ops/s throughput={:.1} MiB/s",
            self.workload,
            self.size,
            self.count,
            self.threads,
            on_off(self.config.read_back),
            on_off(self.config.verify_on_read),
            self.config.max_open_reads,
            self.ops_per_sec(),
            self.mib_per_sec(),
        )?;
        write!(
            f,
            "  latency (us): p50={:.2} p99={:.2} p99.9={:.2} max={:.2} mean={:.2}",
            lat.p50 as f64 / 1000.0,
            lat.p99 as f64 / 1000.0,
            lat.p999 as f64 / 1000.0,
            lat.max as f64 / 1000.0,
            self.latency.mean() / 1000.0,
        )
    }
}

/// One paired A/B comparison executed by `--matrix`.
#[derive(Clone)]
pub struct MatrixPair {
    /// Comparison title (e.g. `"read_back (write)"`).
    pub name: &'static str,
    /// Baseline row label.
    pub baseline_label: &'static str,
    /// Candidate row label.
    pub candidate_label: &'static str,
    /// Baseline rows.
    pub baseline: Vec<BlobRowReport>,
    /// Candidate rows aligned one-to-one with `baseline`.
    pub candidate: Vec<BlobRowReport>,
}

impl fmt::Display for MatrixPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "=== blob matrix: {} ===", self.name)?;
        writeln!(f, "[baseline: {}]", self.baseline_label)?;
        for row in &self.baseline {
            writeln!(f, "{row}")?;
        }
        writeln!(f, "[candidate: {}]", self.candidate_label)?;
        for row in &self.candidate {
            writeln!(f, "{row}")?;
        }
        for (idx, (base, cand)) in self.baseline.iter().zip(&self.candidate).enumerate() {
            let bl = base.latency.summary();
            let cl = cand.latency.summary();
            let p50_ratio = if bl.p50 > 0 {
                format!("{:.2}x", cl.p50 as f64 / bl.p50 as f64)
            } else {
                "n/a".to_owned()
            };
            let rate_ratio = if base.ops_per_sec() > 0.0 {
                format!("{:.2}x", cand.ops_per_sec() / base.ops_per_sec())
            } else {
                "n/a".to_owned()
            };
            let sep = if idx + 1 < self.baseline.len() {
                "\n"
            } else {
                ""
            };
            write!(
                f,
                "  compare {}: p50 {:.2}us -> {:.2}us ({p50_ratio}) rate {:.1} -> {:.1} ops/s ({rate_ratio}){sep}",
                base.workload,
                bl.p50 as f64 / 1000.0,
                cl.p50 as f64 / 1000.0,
                base.ops_per_sec(),
                cand.ops_per_sec(),
            )?;
        }
        Ok(())
    }
}

/// Top-level outcome returned by [`run`].
pub enum BlobOutcome {
    /// Usage help text requested.
    Help,
    /// Single-configuration run rows.
    Rows(Vec<BlobRowReport>),
    /// Paired A/B matrix comparisons.
    Matrix(Vec<MatrixPair>),
}

struct CleanupDir {
    path: PathBuf,
    active: bool,
}

impl Drop for CleanupDir {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn unique_dir_name() -> String {
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("zr-bench-blob-{}-{seq}", std::process::id())
}

fn prepare_run_dir(path: Option<&Path>) -> Result<CleanupDir, String> {
    let Some(p) = path else {
        let dir = std::env::temp_dir().join(unique_dir_name());
        fs::create_dir(&dir).map_err(|e| format!("create temp dir {}: {e}", dir.display()))?;
        return Ok(CleanupDir {
            path: dir,
            active: true,
        });
    };

    match fs::symlink_metadata(p) {
        Ok(lmeta) => {
            let meta = fs::metadata(p).map_err(|e| format!("stat {}: {e}", p.display()))?;
            if !meta.is_dir() {
                if lmeta.file_type().is_symlink() {
                    return Err(format!(
                        "{}: refusing symbolic link that does not point to a directory",
                        p.display()
                    ));
                }
                return Err(format!("{}: --path must refer to a directory", p.display()));
            }
            let child = p.join(unique_dir_name());
            fs::create_dir(&child)
                .map_err(|e| format!("create run subdir {}: {e}", child.display()))?;
            Ok(CleanupDir {
                path: child,
                active: true,
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = match p.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir,
                _ => Path::new("."),
            };
            let parent_meta = fs::metadata(parent)
                .map_err(|err| format!("parent directory {}: {err}", parent.display()))?;
            if !parent_meta.is_dir() {
                return Err(format!("{}: not a directory", parent.display()));
            }
            fs::create_dir(p).map_err(|err| format!("create dir {}: {err}", p.display()))?;
            Ok(CleanupDir {
                path: p.to_path_buf(),
                active: true,
            })
        }
        Err(e) => Err(format!("stat {}: {e}", p.display())),
    }
}

fn open_blob_store(
    dir_path: &Path,
    row_cfg: BlobRowConfig,
    threads: usize,
    size: usize,
) -> Result<FileBlobStore, String> {
    fs::create_dir_all(dir_path)
        .map_err(|e| format!("create store dir {}: {e}", dir_path.display()))?;
    let std_dir = StdDir::open(
        dir_path,
        StdOptions {
            sync: SyncMode::Full,
            ..StdOptions::default()
        },
    )
    .map_err(|e| format!("open StdDir {}: {e}", dir_path.display()))?;
    let dir_dyn: Arc<dyn Dir> = std_dir;
    let cfg = row_cfg.to_blob_config(threads, size);
    FileBlobStore::open(dir_dyn, cfg)
        .map_err(|e| format!("open FileBlobStore {}: {e}", dir_path.display()))
}

fn elapsed_ns(dur: Duration) -> u64 {
    u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn share_work(total: u64, threads: usize, idx: usize) -> u64 {
    let t = threads as u64;
    let base = total / t;
    let rem = total % t;
    base + u64::from((idx as u64) < rem)
}

fn worker_seq_base(warmup: u64, count: u64, threads: usize, idx: usize) -> u64 {
    let mut base = 0u64;
    for k in 0..idx {
        base = base
            .saturating_add(share_work(warmup, threads, k))
            .saturating_add(share_work(count, threads, k));
    }
    base
}

fn stamp_unique(buf: &mut [u8], run_tag: u64, global_seq: u64) {
    let len = buf.len();
    if len == 0 {
        return;
    }
    let seq_bytes = global_seq.to_le_bytes();
    let seq_take = len.min(seq_bytes.len());
    buf[..seq_take].copy_from_slice(&seq_bytes[..seq_take]);
    if len > 8 {
        let tag_bytes = run_tag.to_le_bytes();
        let tag_take = (len - 8).min(tag_bytes.len());
        buf[8..8 + tag_take].copy_from_slice(&tag_bytes[..tag_take]);
    }
}

fn write_one_blob(store: &mut FileBlobStore, data: &[u8]) -> Result<BlobRef, String> {
    let id = store.begin().map_err(|e| format!("blob begin: {e}"))?;
    store
        .write(id, data)
        .map_err(|e| format!("blob write: {e}"))?;
    store.finish(id).map_err(|e| format!("blob finish: {e}"))
}

fn read_one_blob(store: &FileBlobStore, blob: &BlobRef, buf: &mut [u8]) -> Result<(), String> {
    if buf.is_empty() {
        let _ = store
            .read(blob, 0, &mut [])
            .map_err(|e| format!("blob read at offset 0: {e}"))?;
        return Ok(());
    }
    let mut done = 0usize;
    while done < buf.len() {
        let n = store
            .read(blob, done as u64, &mut buf[done..])
            .map_err(|e| format!("blob read at offset {done}: {e}"))?;
        if n == 0 {
            return Err(format!(
                "short blob read: got {done} bytes, expected {}",
                buf.len()
            ));
        }
        done += n;
    }
    black_box(&buf[..]);
    Ok(())
}

struct BarrierState {
    arrived: usize,
    round: usize,
    aborted: bool,
}

struct AbortBarrier {
    parties: usize,
    state: Mutex<BarrierState>,
    cv: Condvar,
}

impl AbortBarrier {
    fn new(parties: usize) -> Self {
        Self {
            parties,
            state: Mutex::new(BarrierState {
                arrived: 0,
                round: 0,
                aborted: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn abort(&self) {
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.aborted {
            g.aborted = true;
            self.cv.notify_all();
        }
    }

    fn wait(&self) -> Option<bool> {
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if g.aborted {
            return None;
        }
        let round = g.round;
        g.arrived += 1;
        if g.arrived == self.parties {
            g.arrived = 0;
            g.round = round.wrapping_add(1);
            self.cv.notify_all();
            return Some(true);
        }
        while !g.aborted && g.round == round {
            g = self.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
        }
        if g.aborted { None } else { Some(false) }
    }
}

struct WorkerGuard<'a> {
    barrier: &'a AbortBarrier,
    abort: &'a AtomicBool,
    disarmed: bool,
}

impl<'a> WorkerGuard<'a> {
    fn new(barrier: &'a AbortBarrier, abort: &'a AtomicBool) -> Self {
        Self {
            barrier,
            abort,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for WorkerGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.abort.store(true, Ordering::Release);
            self.barrier.abort();
        }
    }
}

fn split_handles(root: FileBlobStore, threads: usize) -> Result<Vec<FileBlobStore>, String> {
    let mut handles = Vec::with_capacity(threads);
    for idx in 1..threads {
        let h = root
            .handle()
            .ok_or_else(|| format!("could not open blob store handle {idx} of {threads}"))?;
        handles.push(h);
    }
    handles.push(root);
    Ok(handles)
}

fn record_error(
    slot: &Mutex<Option<String>>,
    abort: &AtomicBool,
    barrier: &AbortBarrier,
    err: String,
) {
    abort.store(true, Ordering::Release);
    barrier.abort();
    let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.is_none() {
        *guard = Some(err);
    }
}

fn run_write_row(store_dir: &Path, spec: RowSpec) -> Result<BlobRowReport, String> {
    let root = open_blob_store(store_dir, spec.config, spec.threads, spec.size)?;
    let handles = split_handles(root, spec.threads)?;
    let run_tag = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let barrier = AbortBarrier::new(spec.threads);
    let abort = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let started_slot: Mutex<Option<Instant>> = Mutex::new(None);
    let elapsed_slot: Mutex<Duration> = Mutex::new(Duration::ZERO);

    let mut per_thread: Vec<Histogram> = Vec::with_capacity(spec.threads);
    thread::scope(|scope| {
        let mut joins = Vec::with_capacity(spec.threads);
        let mut spawn_guard = WorkerGuard::new(&barrier, &abort);
        for (idx, mut handle) in handles.into_iter().enumerate() {
            let my_warmup = share_work(spec.warmup, spec.threads, idx);
            let my_count = share_work(spec.count, spec.threads, idx);
            let mut global_seq = worker_seq_base(spec.warmup, spec.count, spec.threads, idx);
            let b = &barrier;
            let ab = &abort;
            let fe = &first_err;
            let st = &started_slot;
            let el = &elapsed_slot;
            let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                let mut guard = WorkerGuard::new(b, ab);
                let mut buf = vec![0xA5u8; spec.size];
                for _ in 0..my_warmup {
                    if ab.load(Ordering::Acquire) {
                        return Histogram::new();
                    }
                    stamp_unique(&mut buf, run_tag, global_seq);
                    if let Err(err) = write_one_blob(&mut handle, &buf) {
                        record_error(fe, ab, b, err);
                        return Histogram::new();
                    }
                    global_seq += 1;
                }
                let Some(leader) = b.wait() else {
                    return Histogram::new();
                };
                if ab.load(Ordering::Acquire) {
                    return Histogram::new();
                }
                if leader {
                    let mut g = st.lock().unwrap_or_else(PoisonError::into_inner);
                    *g = Some(Instant::now());
                }
                if b.wait().is_none() {
                    return Histogram::new();
                }

                let mut hist = Histogram::new();
                for _ in 0..my_count {
                    if ab.load(Ordering::Acquire) {
                        return hist;
                    }
                    stamp_unique(&mut buf, run_tag, global_seq);
                    let t0 = Instant::now();
                    if let Err(err) = write_one_blob(&mut handle, &buf) {
                        record_error(fe, ab, b, err);
                        return hist;
                    }
                    hist.record(elapsed_ns(t0.elapsed()));
                    global_seq += 1;
                }
                if b.wait() == Some(true)
                    && let Some(t0) = *st.lock().unwrap_or_else(PoisonError::into_inner)
                {
                    *el.lock().unwrap_or_else(PoisonError::into_inner) = t0.elapsed();
                }
                guard.disarm();
                hist
            });
            match spawned {
                Ok(j) => joins.push(j),
                Err(e) => {
                    record_error(
                        &first_err,
                        &abort,
                        &barrier,
                        format!("spawn blob write worker {idx}: {e}"),
                    );
                    break;
                }
            }
        }
        if joins.len() == spec.threads {
            spawn_guard.disarm();
        }
        drop(spawn_guard);
        for j in joins {
            match j.join() {
                Ok(h) => per_thread.push(h),
                Err(_) => record_error(
                    &first_err,
                    &abort,
                    &barrier,
                    "blob write worker panicked".to_owned(),
                ),
            }
        }
    });

    if let Some(err) = first_err
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
    {
        return Err(err);
    }

    let elapsed = elapsed_slot
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let mut merged = Histogram::new();
    for h in &per_thread {
        merged.merge(h);
    }

    Ok(BlobRowReport {
        workload: "write",
        size: spec.size,
        blobs: None,
        count: spec.count,
        threads: spec.threads,
        config: spec.config,
        elapsed,
        latency: merged,
    })
}

fn seed_blobs(store_dir: &Path, size: usize, blobs: usize) -> Result<Vec<BlobRef>, String> {
    let seed_cfg = BlobRowConfig {
        read_back: false,
        verify_on_read: false,
        max_open_reads: 1,
    };
    let mut store = open_blob_store(store_dir, seed_cfg, 1, size)?;
    let run_tag = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut buf = vec![0x5Cu8; size];
    let mut refs = Vec::with_capacity(blobs);
    for seq in 0..blobs {
        stamp_unique(&mut buf, run_tag, seq as u64);
        let blob_ref = write_one_blob(&mut store, &buf)?;
        refs.push(blob_ref);
    }
    Ok(refs)
}

#[derive(Clone, Copy)]
enum ReadPattern {
    Seq,
    Interleaved,
    Random,
}

impl ReadPattern {
    const fn label(self) -> &'static str {
        match self {
            Self::Seq => "read-seq",
            Self::Interleaved => "read-interleaved",
            Self::Random => "read-random",
        }
    }

    fn pick(self, blobs: usize, step: u64, rng: &mut u64) -> usize {
        match self {
            Self::Seq => 0,
            Self::Interleaved => (step as usize) % blobs,
            Self::Random => {
                *rng = splitmix64(*rng);
                (*rng as usize) % blobs
            }
        }
    }
}

fn run_read_row(
    store_dir: &Path,
    refs: &[BlobRef],
    spec: RowSpec,
    pattern: ReadPattern,
) -> Result<BlobRowReport, String> {
    if refs.is_empty() {
        return Err("no seeded blobs to read".to_owned());
    }
    let root = open_blob_store(store_dir, spec.config, spec.threads, spec.size)?;
    let handles = split_handles(root, spec.threads)?;
    let barrier = AbortBarrier::new(spec.threads);
    let abort = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let started_slot: Mutex<Option<Instant>> = Mutex::new(None);
    let elapsed_slot: Mutex<Duration> = Mutex::new(Duration::ZERO);
    let active_blobs = match pattern {
        ReadPattern::Seq => 1,
        ReadPattern::Interleaved | ReadPattern::Random => refs.len(),
    };

    let mut per_thread: Vec<Histogram> = Vec::with_capacity(spec.threads);
    thread::scope(|scope| {
        let mut joins = Vec::with_capacity(spec.threads);
        let mut spawn_guard = WorkerGuard::new(&barrier, &abort);
        for (idx, handle) in handles.into_iter().enumerate() {
            let my_warmup =
                share_work(spec.warmup, spec.threads, idx).max(spec.min_warmup_per_thread);
            let my_count = share_work(spec.count, spec.threads, idx);
            let b = &barrier;
            let ab = &abort;
            let fe = &first_err;
            let st = &started_slot;
            let el = &elapsed_slot;
            let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                let mut guard = WorkerGuard::new(b, ab);
                let mut buf = vec![0u8; spec.size];
                let mut rng = 0x5A52_424C_4F42_0001u64 ^ ((idx as u64).wrapping_mul(0x9E37_79B9));
                let mut step = 0u64;
                for _ in 0..my_warmup {
                    if ab.load(Ordering::Acquire) {
                        return Histogram::new();
                    }
                    let slot = pattern.pick(refs.len(), step, &mut rng);
                    if let Err(err) = read_one_blob(&handle, &refs[slot], &mut buf) {
                        record_error(fe, ab, b, err);
                        return Histogram::new();
                    }
                    step += 1;
                }
                let Some(leader) = b.wait() else {
                    return Histogram::new();
                };
                if ab.load(Ordering::Acquire) {
                    return Histogram::new();
                }
                if leader {
                    let mut g = st.lock().unwrap_or_else(PoisonError::into_inner);
                    *g = Some(Instant::now());
                }
                if b.wait().is_none() {
                    return Histogram::new();
                }

                let mut hist = Histogram::new();
                for _ in 0..my_count {
                    if ab.load(Ordering::Acquire) {
                        return hist;
                    }
                    let slot = pattern.pick(refs.len(), step, &mut rng);
                    let t0 = Instant::now();
                    if let Err(err) = read_one_blob(&handle, &refs[slot], &mut buf) {
                        record_error(fe, ab, b, err);
                        return hist;
                    }
                    hist.record(elapsed_ns(t0.elapsed()));
                    step += 1;
                }
                if b.wait() == Some(true)
                    && let Some(t0) = *st.lock().unwrap_or_else(PoisonError::into_inner)
                {
                    *el.lock().unwrap_or_else(PoisonError::into_inner) = t0.elapsed();
                }
                guard.disarm();
                hist
            });
            match spawned {
                Ok(j) => joins.push(j),
                Err(e) => {
                    record_error(
                        &first_err,
                        &abort,
                        &barrier,
                        format!("spawn blob read worker {idx}: {e}"),
                    );
                    break;
                }
            }
        }
        if joins.len() == spec.threads {
            spawn_guard.disarm();
        }
        drop(spawn_guard);
        for j in joins {
            match j.join() {
                Ok(h) => per_thread.push(h),
                Err(_) => record_error(
                    &first_err,
                    &abort,
                    &barrier,
                    "blob read worker panicked".to_owned(),
                ),
            }
        }
    });

    if let Some(err) = first_err
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
    {
        return Err(err);
    }

    let elapsed = elapsed_slot
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let mut merged = Histogram::new();
    for h in &per_thread {
        merged.merge(h);
    }

    Ok(BlobRowReport {
        workload: pattern.label(),
        size: spec.size,
        blobs: Some(active_blobs),
        count: spec.count,
        threads: spec.threads,
        config: spec.config,
        elapsed,
        latency: merged,
    })
}

fn run_read_suite(
    store_dir: &Path,
    refs: &[BlobRef],
    spec: RowSpec,
    patterns: &[ReadPattern],
) -> Result<Vec<BlobRowReport>, String> {
    let mut rows = Vec::with_capacity(patterns.len());
    for &pattern in patterns {
        rows.push(run_read_row(store_dir, refs, spec, pattern)?);
    }
    Ok(rows)
}

fn spec_for(opts: &BlobOptions, config: BlobRowConfig) -> RowSpec {
    RowSpec {
        size: opts.size,
        count: opts.count,
        warmup: opts.warmup,
        min_warmup_per_thread: 0,
        threads: opts.threads,
        config,
    }
}

fn run_matrix(root_dir: &Path, opts: &BlobOptions) -> Result<Vec<MatrixPair>, String> {
    let mut pairs = Vec::new();
    let do_write = matches!(opts.mode, BlobMode::Write | BlobMode::All);
    let do_read = matches!(opts.mode, BlobMode::Read | BlobMode::All);

    if do_write {
        let on_cfg = BlobRowConfig {
            read_back: true,
            verify_on_read: opts.verify_on_read,
            max_open_reads: opts.max_open_reads,
        };
        let off_cfg = BlobRowConfig {
            read_back: false,
            ..on_cfg
        };
        let base = vec![run_write_row(
            &root_dir.join("matrix-read-back-on"),
            spec_for(opts, on_cfg),
        )?];
        let cand = vec![run_write_row(
            &root_dir.join("matrix-read-back-off"),
            spec_for(opts, off_cfg),
        )?];
        pairs.push(MatrixPair {
            name: "read_back (write)",
            baseline_label: "read_back=on",
            candidate_label: "read_back=off",
            baseline: base,
            candidate: cand,
        });
    }

    if do_read {
        let read_dir = root_dir.join("matrix-reads");
        let cold_blobs = opts.blobs.max(DEFAULT_MAX_OPEN_READS + 1);
        let refs = seed_blobs(&read_dir, opts.size, cold_blobs)?;

        // Exercise max_open_reads=1 vs 4 over a 4-blob working set (0% vs 100% cache hit
        // on read-interleaved after priming, plus read-random). Matrix read pairs fix the
        // non-tested read knob (verify_on_read=off here, max_open_reads=4 below) regardless
        // of CLI flags, and prime at least 4 reads per handle when warmup > 0.
        let cache_refs = &refs[..DEFAULT_MAX_OPEN_READS];
        let patterns = [ReadPattern::Interleaved, ReadPattern::Random];
        let mor_1 = BlobRowConfig {
            read_back: opts.read_back,
            verify_on_read: false,
            max_open_reads: 1,
        };
        let mor_4 = BlobRowConfig {
            max_open_reads: DEFAULT_MAX_OPEN_READS,
            ..mor_1
        };
        let min_prime = if opts.warmup > 0 {
            DEFAULT_MAX_OPEN_READS as u64
        } else {
            0
        };
        let mut spec_mor_1 = spec_for(opts, mor_1);
        spec_mor_1.min_warmup_per_thread = min_prime;
        let mut spec_mor_4 = spec_for(opts, mor_4);
        spec_mor_4.min_warmup_per_thread = min_prime;
        let base_mor = run_read_suite(&read_dir, cache_refs, spec_mor_1, &patterns)?;
        let cand_mor = run_read_suite(&read_dir, cache_refs, spec_mor_4, &patterns)?;
        pairs.push(MatrixPair {
            name: "max_open_reads (4-blob working set)",
            baseline_label: "max_open_reads=1",
            candidate_label: "max_open_reads=4",
            baseline: base_mor,
            candidate: cand_mor,
        });

        // Exercise verify_on_read=off vs on over >=5 blobs with max_open_reads=4 so every
        // interleaved round-robin read misses the handle LRU cache and re-opens the file.
        let vor_off = BlobRowConfig {
            read_back: opts.read_back,
            verify_on_read: false,
            max_open_reads: DEFAULT_MAX_OPEN_READS,
        };
        let vor_on = BlobRowConfig {
            verify_on_read: true,
            ..vor_off
        };
        let vor_patterns = [
            ReadPattern::Seq,
            ReadPattern::Interleaved,
            ReadPattern::Random,
        ];
        let base_vor = run_read_suite(&read_dir, &refs, spec_for(opts, vor_off), &vor_patterns)?;
        let cand_vor = run_read_suite(&read_dir, &refs, spec_for(opts, vor_on), &vor_patterns)?;
        pairs.push(MatrixPair {
            name: "verify_on_read (SHA-256 on open)",
            baseline_label: "verify_on_read=off",
            candidate_label: "verify_on_read=on",
            baseline: base_vor,
            candidate: cand_vor,
        });
    }

    Ok(pairs)
}

/// Executes `zr-bench blob` according to `opts`.
pub fn run(opts: &BlobOptions) -> Result<BlobOutcome, String> {
    if opts.help {
        return Ok(BlobOutcome::Help);
    }
    opts.validate()?;
    let run_dir = prepare_run_dir(opts.path.as_deref())?;

    if opts.matrix {
        return run_matrix(&run_dir.path, opts).map(BlobOutcome::Matrix);
    }

    let spec = spec_for(
        opts,
        BlobRowConfig {
            read_back: opts.read_back,
            verify_on_read: opts.verify_on_read,
            max_open_reads: opts.max_open_reads,
        },
    );
    let mut rows = Vec::new();
    if matches!(opts.mode, BlobMode::Write | BlobMode::All) {
        rows.push(run_write_row(&run_dir.path.join("write"), spec)?);
    }
    if matches!(opts.mode, BlobMode::Read | BlobMode::All) {
        let read_dir = run_dir.path.join("read");
        let refs = seed_blobs(&read_dir, opts.size, opts.blobs)?;
        let suite = run_read_suite(
            &read_dir,
            &refs,
            spec,
            &[
                ReadPattern::Seq,
                ReadPattern::Interleaved,
                ReadPattern::Random,
            ],
        )?;
        rows.extend(suite);
    }
    Ok(BlobOutcome::Rows(rows))
}

/// CLI entrypoint called from `zr-bench main`.
pub fn run_cli<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let opts = match BlobOptions::parse(args) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("blob: {err}");
            return 1;
        }
    };
    match run(&opts) {
        Ok(BlobOutcome::Help) => {
            println!("{USAGE}");
            0
        }
        Ok(BlobOutcome::Rows(rows)) => {
            for row in rows {
                println!("{row}");
            }
            0
        }
        Ok(BlobOutcome::Matrix(pairs)) => {
            for pair in pairs {
                println!("{pair}");
            }
            0
        }
        Err(err) => {
            eprintln!("blob: {err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "zr-bench-blob-test-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn options_parse_defaults_and_flags() {
        let def = BlobOptions::parse(Vec::<String>::new()).unwrap();
        assert_eq!(def.mode, BlobMode::All);
        assert_eq!(def.size, DEFAULT_SIZE);
        assert_eq!(def.blobs, DEFAULT_BLOBS);
        assert_eq!(def.count, DEFAULT_COUNT);
        assert_eq!(def.warmup, 20);
        assert_eq!(def.threads, 1);
        assert!(!def.verify_on_read);
        assert!(def.read_back);
        assert_eq!(def.max_open_reads, 4);
        assert!(!def.matrix);
        assert!(def.path.is_none());

        let parsed = BlobOptions::parse([
            "--mode=read",
            "--size",
            "4096",
            "--blobs=6",
            "--count",
            "50",
            "--warmup",
            "4",
            "--threads",
            "3",
            "--verify-on-read",
            "on",
            "--read-back=off",
            "--max-open-reads",
            "1",
            "--matrix",
            "--path",
            "/tmp",
        ])
        .unwrap();
        assert_eq!(parsed.mode, BlobMode::Read);
        assert_eq!(parsed.size, 4096);
        assert_eq!(parsed.blobs, 6);
        assert_eq!(parsed.count, 50);
        assert_eq!(parsed.warmup, 4);
        assert_eq!(parsed.threads, 3);
        assert!(parsed.verify_on_read);
        assert!(!parsed.read_back);
        assert_eq!(parsed.max_open_reads, 1);
        assert!(parsed.matrix);
        assert_eq!(parsed.path, Some(PathBuf::from("/tmp")));

        // Zero-byte blob allowed when at most one distinct blob is needed.
        assert!(
            BlobOptions::parse([
                "--mode", "write", "--size", "0", "--count", "1", "--warmup", "0"
            ])
            .is_ok()
        );
        assert!(BlobOptions::parse(["--mode", "read", "--size", "0", "--blobs", "1"]).is_ok());
    }

    #[test]
    fn options_reject_invalid_values() {
        assert!(BlobOptions::parse(["--unknown"]).is_err());
        assert!(BlobOptions::parse(["positional"]).is_err());
        assert!(BlobOptions::parse(["--mode", "bogus"]).is_err());
        assert!(BlobOptions::parse(["--size", ""]).is_err());
        assert!(BlobOptions::parse(["--path", ""]).is_err());
        assert!(BlobOptions::parse(["--size=67108865"]).is_err());
        assert!(BlobOptions::parse(["--blobs", "0"]).is_err());
        assert!(BlobOptions::parse(["--count", "0"]).is_err());
        assert!(BlobOptions::parse(["--threads", "0"]).is_err());
        assert!(BlobOptions::parse(["--threads", "65"]).is_err());
        assert!(BlobOptions::parse(["--max-open-reads", "0"]).is_err());
        assert!(BlobOptions::parse(["--verify-on-read=maybe"]).is_err());
        assert!(BlobOptions::parse(["--read-back", "nope"]).is_err());
        // Cannot build multiple distinct content-addressed blobs past 256^size.
        assert!(BlobOptions::parse(["--mode", "write", "--size", "0", "--count", "2"]).is_err());
        assert!(
            BlobOptions::parse([
                "--mode", "write", "--size", "1", "--count", "257", "--warmup", "0"
            ])
            .is_err()
        );
        assert!(BlobOptions::parse(["--mode", "read", "--size", "0", "--blobs", "2"]).is_err());
        // Matrix read mode requires at least 5 distinct blobs.
        assert!(BlobOptions::parse(["--matrix", "--mode", "read", "--size", "0"]).is_err());
    }

    #[test]
    fn run_all_single_and_multi_thread_measures_and_cleans_up() {
        let dir = TempDir::new("all");
        let dir_str = dir.path.to_string_lossy().into_owned();

        let opts = BlobOptions::parse([
            "--mode",
            "all",
            "--size",
            "1024",
            "--blobs",
            "5",
            "--count",
            "6",
            "--warmup",
            "2",
            "--threads",
            "2",
            "--verify-on-read",
            "on",
            "--read-back",
            "off",
            "--max-open-reads",
            "1",
            "--path",
            &dir_str,
        ])
        .unwrap();
        let BlobOutcome::Rows(rows) = run(&opts).unwrap() else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].workload, "write");
        assert_eq!(rows[1].workload, "read-seq");
        assert_eq!(rows[2].workload, "read-interleaved");
        assert_eq!(rows[3].workload, "read-random");
        for row in &rows {
            assert_eq!(row.count, 6);
            assert_eq!(row.threads, 2);
            assert_eq!(row.latency.count(), 6);
            assert!(row.config.verify_on_read);
            assert!(!row.config.read_back);
            assert_eq!(row.config.max_open_reads, 1);
            let lat = row.latency.summary();
            assert!(lat.p50 <= lat.p99 && lat.p99 <= lat.p999);
            let text = row.to_string();
            assert!(text.contains("ops/s"));
            assert!(text.contains("MiB/s"));
            assert!(text.contains("p99.9="));
        }
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 0);
    }

    #[test]
    fn run_matrix_produces_all_three_pairs_and_cleans_up() {
        let dir = TempDir::new("matrix");
        let dir_str = dir.path.to_string_lossy().into_owned();

        let opts = BlobOptions::parse([
            "--matrix", "--size", "512", "--blobs", "5", "--count", "4", "--warmup", "1", "--path",
            &dir_str,
        ])
        .unwrap();
        let BlobOutcome::Matrix(pairs) = run(&opts).unwrap() else {
            panic!("expected matrix pairs");
        };
        assert_eq!(pairs.len(), 3);
        let text: String = pairs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("read_back (write)"));
        assert!(text.contains("max_open_reads"));
        assert!(text.contains("verify_on_read"));
        assert!(text.contains("compare "));
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn path_rejects_regular_file_and_symlink_to_file() {
        let dir = TempDir::new("path-reject");
        let file = dir.path.join("plain.dat");
        let link = dir.path.join("link.dat");
        fs::write(&file, b"keep").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();

        for target in [&file, &link] {
            let s = target.to_string_lossy().into_owned();
            let opts =
                BlobOptions::parse(["--mode", "write", "--count", "1", "--path", &s]).unwrap();
            assert!(run(&opts).is_err());
        }
        assert_eq!(fs::read(&file).unwrap(), b"keep");
    }

    #[test]
    fn zero_byte_read_calls_into_store_and_errors_when_missing() {
        let dir = TempDir::new("zero-read");
        let dir_str = dir.path.to_string_lossy().into_owned();
        let opts = BlobOptions::parse([
            "--mode",
            "read",
            "--size",
            "0",
            "--blobs",
            "1",
            "--count",
            "3",
            "--warmup",
            "0",
            "--verify-on-read",
            "on",
            "--path",
            &dir_str,
        ])
        .unwrap();
        let BlobOutcome::Rows(rows) = run(&opts).unwrap() else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].latency.count(), 3);

        let store_path = dir.path.join("empty-store");
        let store = open_blob_store(
            &store_path,
            BlobRowConfig {
                read_back: true,
                verify_on_read: true,
                max_open_reads: 1,
            },
            1,
            0,
        )
        .unwrap();
        let missing = BlobRef {
            hash: [0u8; 32],
            len: 0,
        };
        assert!(read_one_blob(&store, &missing, &mut []).is_err());
    }

    #[test]
    fn stamp_unique_is_distinct_across_workers_for_small_sizes() {
        use std::collections::HashSet;

        let threads = 4usize;
        let warmup = 17u64;
        let count = 300u64;
        let total = (warmup + count) as usize;
        for size in [3usize, 4, 8, 16, 24] {
            let mut seen = HashSet::with_capacity(total);
            let mut buf = vec![0xA5u8; size];
            for idx in 0..threads {
                let my_ops = share_work(warmup, threads, idx) + share_work(count, threads, idx);
                let base = worker_seq_base(warmup, count, threads, idx);
                for step in 0..my_ops {
                    stamp_unique(&mut buf, 0x1234_5678, base + step);
                    assert!(seen.insert(buf.clone()), "collision for size={size}");
                }
            }
            assert_eq!(seen.len(), total);
        }
    }

    #[test]
    fn abort_barrier_unblocks_peer_when_worker_panics() {
        let barrier = AbortBarrier::new(2);
        let abort = AtomicBool::new(false);
        let waited = thread::scope(|scope| {
            let b0 = &barrier;
            let a0 = &abort;
            let panicker = scope.spawn(move || {
                let _guard = WorkerGuard::new(b0, a0);
                panic!("simulated worker failure");
            });
            let waiter = scope.spawn(|| barrier.wait());
            assert!(panicker.join().is_err());
            waiter.join().unwrap()
        });
        assert_eq!(waited, None);
        assert!(abort.load(Ordering::Acquire));
    }
}
