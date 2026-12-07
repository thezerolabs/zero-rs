//! Block-store single-batch write benchmark (`zr-bench store-write`).
//!
//! Compares synchronous durability latency (`p50`, `p99`, `p99.9` in
//! microseconds) and write rate across three backends:
//! - **`dsync`**: regular backing file written through [`StdDir`] and
//!   [`FileBlockDevice`]. With `--direct-io on` (the default), aligns the write
//!   window to `file.direct_mem_align()` and submits asynchronous
//!   `begin_write_sync_from` (or `begin_write_sync`) operations which execute
//!   as zero-copy Linux `io_uring` `O_DIRECT` + `RWF_DSYNC` where the
//!   filesystem supports it (and report measured write counter deltas when it
//!   falls back to paired write+sync or the helper thread). Newly created
//!   backing files are pre-populated and synced before warmup so sparse block
//!   allocation does not skew tail latencies. With `--direct-io off`, exercises
//!   [`BlockDevice::write_units_fua`] directly.
//! - **`iopoll`**: NVMe pass-through over `io_uring` with
//!   `IORING_SETUP_IOPOLL` enabled (requires a dedicated `/dev/ngXnY` namespace
//!   and kernel `nvme.poll_queues > 0`). Skips cleanly with an explicit reason
//!   when no raw device is supplied or the kernel refuses polling queues.
//! - **`passthrough`**: NVMe pass-through over `io_uring` `IORING_OP_URING_CMD`
//!   with Force Unit Access (`FUA`) via [`NvmeBlockDevice`].
//! - **`all`**: runs `dsync`, `iopoll`, and `passthrough` in order, skipping
//!   raw-device backends cleanly when `--device` is omitted.
//!
//! # Safety guard
//!
//! Benchmark writes overwrite blocks on the target device. Any run that opens
//! a `--device` path requires `--i-understand-destructive` explicitly, and any
//! failed write stops immediately without retrying or issuing a compensating
//! flush.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_io::nvme::NvmeOptions;
use zr_io::{Dir, File, RingSetup, StdDir, StdOptions, StdStats, SyncMode, check_name};
use zr_store::block::{BlockDevice, FileBlockDevice, NvmeBlockDevice, check_block_range};

/// Minimum logical write unit size in bytes (4 KiB).
pub const MIN_UNIT_BYTES: u32 = 4096;

/// Maximum logical write unit size in bytes (64 KiB).
pub const MAX_UNIT_BYTES: u32 = 65_536;

/// Baseline logical write unit size in bytes on 4 KiB-page hosts.
pub const DEFAULT_UNIT_BYTES: u32 = 4096;

/// Baseline single-batch write size in bytes on 4 KiB-page hosts.
pub const DEFAULT_SIZE: usize = 4096;

/// Returns the default logical write unit for this host (`zr_io::page_size()`
/// rounded up to a power of two and clamped to `4096..=65_536`).
pub fn default_unit_bytes() -> u32 {
    let ps = zr_io::page_size();
    let pow2 = if ps.is_power_of_two() {
        ps
    } else {
        ps.next_power_of_two()
    };
    pow2.clamp(MIN_UNIT_BYTES as usize, MAX_UNIT_BYTES as usize) as u32
}

/// Maximum single-batch write size in bytes (64 KiB).
pub const MAX_SIZE: usize = 65_536;

/// Default number of measured batch writes per backend.
pub const DEFAULT_COUNT: u64 = 500;

/// Maximum allowed measured write count per backend.
pub const MAX_COUNT: u64 = 10_000_000;

/// Default number of rotating batch slots written in round-robin order.
pub const DEFAULT_SLOTS: u64 = 64;

/// Maximum allowed rotating slot count.
pub const MAX_SLOTS: u64 = 16_384;

/// Usage text printed for `zr-bench store-write --help`.
pub const USAGE: &str = "\
usage: zr-bench store-write [OPTIONS]
  --backend NAME                  dsync | iopoll | passthrough | all (default dsync)
  --path PATH                     file or directory for dsync (default system temp dir)
  --device PATH                   NVMe character device (/dev/ngXnY) for passthrough/iopoll
  --i-understand-destructive [on|off]
                                  required before opening --device for destructive writes
  --count N                       measured batch writes (default 500, max 10000000)
  --warmup N                      warmup batch writes (default min(count/10, 50))
  --size BYTES                    batch size in bytes, multiple of --unit-bytes (default --unit-bytes, max 65536)
  --unit-bytes BYTES              logical write unit, power of two in 4096..=65536 (default host page size)
  --slots N                       rotating batch slots (default 64, 1..=16384)
  --direct-io [on|off]            use O_DIRECT + RWF_DSYNC async write path for dsync (default on)
  --help, -h                      show this message";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Storage write backend selected for `zr-bench store-write`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// Regular backing file using `O_DIRECT` + `RWF_DSYNC` (or `write_units_fua`).
    Dsync,
    /// NVMe pass-through with `IORING_SETUP_IOPOLL`.
    Iopoll,
    /// NVMe pass-through with `IORING_OP_URING_CMD` and `FUA`.
    Passthrough,
    /// Run all three backends in order.
    All,
}

impl Backend {
    /// Human-readable backend label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dsync => "dsync",
            Self::Iopoll => "iopoll",
            Self::Passthrough => "passthrough",
            Self::All => "all",
        }
    }
}

/// Parsed options for `zr-bench store-write`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreWriteOptions {
    /// Selected backend or `all`.
    pub backend: Backend,
    /// Backing file or directory for `dsync` (`None` uses the system temp dir).
    pub path: Option<PathBuf>,
    /// Dedicated NVMe character device path (`/dev/ngXnY`).
    pub device: Option<PathBuf>,
    /// Explicit acknowledgement required before writing to `device`.
    pub destructive: bool,
    /// Measured batch writes per backend.
    pub count: u64,
    /// Unmeasured warmup batch writes per backend.
    pub warmup: u64,
    /// Logical write unit size in bytes (power of two in `4096..=65_536`).
    pub unit_bytes: u32,
    /// Single-batch write size in bytes (multiple of `unit_bytes`, at most `65_536`).
    pub size: usize,
    /// Number of rotating batch slots written in round-robin order.
    pub slots: u64,
    /// Whether `dsync` requests `O_DIRECT` + `RWF_DSYNC` via `begin_write_sync`.
    pub direct_io: bool,
    /// Whether `--unit-bytes` was set explicitly on the CLI (when `false`,
    /// `dsync` adapts upward to `dir.write_unit()` if larger than the host
    /// page size).
    pub explicit_unit_bytes: bool,
    /// Whether `--size` was set explicitly on the CLI.
    pub explicit_size: bool,
    /// Set when `--help` / `-h` was requested.
    pub help: bool,
}

impl Default for StoreWriteOptions {
    fn default() -> Self {
        let unit_bytes = default_unit_bytes();
        Self {
            backend: Backend::Dsync,
            path: None,
            device: None,
            destructive: false,
            count: DEFAULT_COUNT,
            warmup: default_warmup(DEFAULT_COUNT),
            unit_bytes,
            size: unit_bytes as usize,
            slots: DEFAULT_SLOTS,
            direct_io: true,
            explicit_unit_bytes: false,
            explicit_size: false,
            help: false,
        }
    }
}

const fn default_warmup(count: u64) -> u64 {
    let tenth = count / 10;
    if tenth > 50 { 50 } else { tenth }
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

impl StoreWriteOptions {
    /// Parses CLI arguments appearing after `store-write`.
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
                "backend" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.backend = match raw.as_str() {
                        "dsync" => Backend::Dsync,
                        "iopoll" => Backend::Iopoll,
                        "passthrough" => Backend::Passthrough,
                        "all" => Backend::All,
                        other => {
                            return Err(format!(
                                "--backend {other}: expected dsync, iopoll, passthrough, or all"
                            ));
                        }
                    };
                }
                "path" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.path = Some(PathBuf::from(raw));
                }
                "device" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.device = Some(PathBuf::from(raw));
                }
                "i-understand-destructive" => {
                    opts.destructive = next_bool_flag(flag, inline, &mut iter)?;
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
                "unit-bytes" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.unit_bytes = raw
                        .parse()
                        .map_err(|_| format!("--unit-bytes {raw}: not a valid integer"))?;
                    opts.explicit_unit_bytes = true;
                }
                "size" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.size = raw
                        .parse()
                        .map_err(|_| format!("--size {raw}: not a valid integer"))?;
                    opts.explicit_size = true;
                }
                "slots" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.slots = raw
                        .parse()
                        .map_err(|_| format!("--slots {raw}: not a valid integer"))?;
                }
                "direct-io" => {
                    opts.direct_io = next_bool_flag(flag, inline, &mut iter)?;
                }
                other => {
                    return Err(format!("--{other}: unknown option; run with --help"));
                }
            }
        }

        if !explicit_warmup {
            opts.warmup = default_warmup(opts.count);
        }
        if !opts.explicit_size {
            opts.size = opts.unit_bytes as usize;
        }
        opts.validate()?;
        Ok(opts)
    }

    /// Validates numeric bounds, alignment, and the destructive-device guard.
    pub fn validate(&self) -> Result<(), String> {
        if self.count == 0 || self.count > MAX_COUNT {
            return Err(format!(
                "--count {}: must be in 1..={MAX_COUNT}",
                self.count
            ));
        }
        if self.warmup > 1_000_000 {
            return Err(format!("--warmup {}: must be at most 1000000", self.warmup));
        }
        if !self.unit_bytes.is_power_of_two()
            || !(MIN_UNIT_BYTES..=MAX_UNIT_BYTES).contains(&self.unit_bytes)
        {
            return Err(format!(
                "--unit-bytes {}: must be a power of two in {MIN_UNIT_BYTES}..={MAX_UNIT_BYTES}",
                self.unit_bytes
            ));
        }
        let unit = self.unit_bytes as usize;
        if self.size < unit || self.size > MAX_SIZE || !self.size.is_multiple_of(unit) {
            return Err(format!(
                "--size {}: must be a multiple of --unit-bytes ({unit}) in {unit}..={MAX_SIZE}",
                self.size
            ));
        }
        if self.slots == 0 || self.slots > MAX_SLOTS {
            return Err(format!(
                "--slots {}: must be in 1..={MAX_SLOTS}",
                self.slots
            ));
        }
        let units_per_batch = (self.size / unit) as u64;
        let required_units = self
            .slots
            .checked_mul(units_per_batch)
            .ok_or_else(|| "slot capacity overflows u64".to_owned())?;
        required_units
            .checked_mul(u64::from(self.unit_bytes))
            .ok_or_else(|| "backing byte size overflows u64".to_owned())?;

        if self.device.is_some() {
            if self.backend == Backend::Dsync {
                return Err(
                    "--device cannot be used with --backend dsync (use --path for file writes, \
                     or --backend passthrough|iopoll|all)"
                        .to_owned(),
                );
            }
            if !self.destructive {
                return Err(
                    "refusing to write to raw NVMe device without --i-understand-destructive; \
                     benchmark writes overwrite blocks on the namespace"
                        .to_owned(),
                );
            }
        } else if self.backend == Backend::Passthrough {
            return Err(
                "--backend passthrough requires --device /dev/ngXnY and --i-understand-destructive"
                    .to_owned(),
            );
        }
        Ok(())
    }

    fn units_per_batch(&self) -> u64 {
        (self.size / self.unit_bytes as usize) as u64
    }

    fn required_units(&self) -> u64 {
        self.slots.saturating_mul(self.units_per_batch())
    }
}

/// Delta of [`StdStats`] write counters observed during a `dsync` run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileWriteCounters {
    /// Writes executed past the page cache as a single `O_DIRECT` + `RWF_DSYNC` op.
    pub direct_writes: u64,
    /// Of `direct_writes`, those copied into an aligned staging buffer.
    pub direct_staged: u64,
    /// Asynchronous writes submitted as linked write + `fdatasync` through `io_uring`.
    pub paired_writes: u64,
    /// Asynchronous writes performed by the fallback helper thread.
    pub thread_writes: u64,
    /// Files whose filesystem refused direct write alignment.
    pub direct_refused: u64,
}

impl FileWriteCounters {
    fn delta(before_open: &StdStats, before_measured: &StdStats, after: &StdStats) -> Self {
        Self {
            direct_writes: after
                .direct_writes
                .saturating_sub(before_measured.direct_writes),
            direct_staged: after
                .direct_staged
                .saturating_sub(before_measured.direct_staged),
            paired_writes: after
                .paired_writes
                .saturating_sub(before_measured.paired_writes),
            thread_writes: after
                .thread_writes
                .saturating_sub(before_measured.thread_writes),
            direct_refused: after
                .direct_refused
                .saturating_sub(before_open.direct_refused),
        }
    }
}

/// Measured batch-write statistics for one backend.
#[derive(Clone)]
pub struct BackendReport {
    /// Backend label (`"dsync"`, `"iopoll"`, or `"passthrough"`).
    pub backend: &'static str,
    /// Human-readable description of the active I/O path.
    pub detail: String,
    /// Target file or device path that was written.
    pub target: String,
    /// Logical write unit size in bytes.
    pub unit_bytes: u32,
    /// Single-batch write size in bytes.
    pub size: usize,
    /// Number of measured writes completed.
    pub count: u64,
    /// Total elapsed wall time across the measured writes.
    pub elapsed: Duration,
    /// Per-write durability latency histogram in nanoseconds.
    pub latency: Histogram,
    /// File backend counter delta when `backend == "dsync"` with direct async writes.
    pub file_counters: Option<FileWriteCounters>,
}

impl fmt::Display for BackendReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.elapsed.as_secs_f64().max(1e-9);
        let rate = self.count as f64 / secs;
        let mib_per_s = (self.count as f64 * self.size as f64) / (1024.0 * 1024.0 * secs);
        let lat = self.latency.summary();
        writeln!(
            f,
            "store-write {}: target={} detail={} unit={}B size={}B count={} elapsed={secs:.3}s rate={rate:.1} writes/s throughput={mib_per_s:.1} MiB/s",
            self.backend, self.target, self.detail, self.unit_bytes, self.size, self.count,
        )?;
        write!(
            f,
            "  latency (us): p50={:.2} p99={:.2} p99.9={:.2} max={:.2} mean={:.2}",
            lat.p50 as f64 / 1000.0,
            lat.p99 as f64 / 1000.0,
            lat.p999 as f64 / 1000.0,
            lat.max as f64 / 1000.0,
            self.latency.mean() / 1000.0,
        )?;
        if let Some(c) = self.file_counters {
            write!(
                f,
                "\n  io:           direct={} staged={} paired={} thread={} direct_refused={}",
                c.direct_writes,
                c.direct_staged,
                c.paired_writes,
                c.thread_writes,
                c.direct_refused,
            )?;
        }
        Ok(())
    }
}

/// Per-backend outcome inside a `store-write` run.
#[derive(Clone)]
pub enum BackendResult {
    /// Backend completed and produced latency statistics.
    Measured(BackendReport),
    /// Backend could not run on this host/configuration and was skipped cleanly.
    Skipped {
        /// Backend label.
        backend: &'static str,
        /// Plain-English explanation of why the backend was skipped.
        reason: String,
    },
}

impl fmt::Display for BackendResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Measured(report) => write!(f, "{report}"),
            Self::Skipped { backend, reason } => {
                write!(f, "store-write {backend}: skipped ({reason})")
            }
        }
    }
}

/// Top-level outcome returned by [`run`].
pub enum StoreWriteOutcome {
    /// Usage help text requested.
    Help,
    /// One or more backend results (one for single backend, three for `all`).
    Results(Vec<BackendResult>),
}

fn elapsed_ns(dur: Duration) -> u64 {
    u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
}

fn stamp_batch(buf: &mut [u8], seq: u64) {
    if buf.len() >= 8 {
        buf[..8].copy_from_slice(&seq.to_le_bytes());
        let tail = buf.len() - 8;
        buf[tail..].copy_from_slice(&(!seq).to_le_bytes());
    }
}

fn unique_file_name() -> String {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("zr-bench-store-write-{}-{seq}.img", std::process::id())
}

struct DsyncTarget {
    parent: PathBuf,
    file_name: String,
    create_new: bool,
    display_path: String,
}

fn resolve_dsync_target(path: Option<&Path>) -> Result<DsyncTarget, String> {
    let Some(p) = path else {
        let parent = std::env::temp_dir();
        let file_name = unique_file_name();
        let display_path = parent.join(&file_name).display().to_string();
        return Ok(DsyncTarget {
            parent,
            file_name,
            create_new: true,
            display_path,
        });
    };

    match fs::symlink_metadata(p) {
        Ok(lmeta) => {
            let meta = fs::metadata(p).map_err(|e| format!("stat {}: {e}", p.display()))?;
            if meta.is_dir() {
                let file_name = unique_file_name();
                let display_path = p.join(&file_name).display().to_string();
                return Ok(DsyncTarget {
                    parent: p.to_path_buf(),
                    file_name,
                    create_new: true,
                    display_path,
                });
            }
            if lmeta.file_type().is_symlink() {
                return Err(format!(
                    "{}: refusing to overwrite existing file through a symbolic link",
                    p.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "{}: --backend dsync requires a regular file or directory",
                    p.display()
                ));
            }
            let (parent, file_name) = split_file_path(p)?;
            Ok(DsyncTarget {
                parent,
                file_name,
                create_new: false,
                display_path: p.display().to_string(),
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let (parent, file_name) = split_file_path(p)?;
            let parent_meta = fs::metadata(&parent)
                .map_err(|err| format!("parent directory {}: {err}", parent.display()))?;
            if !parent_meta.is_dir() {
                return Err(format!("{}: not a directory", parent.display()));
            }
            Ok(DsyncTarget {
                parent,
                file_name,
                create_new: true,
                display_path: p.display().to_string(),
            })
        }
        Err(e) => Err(format!("stat {}: {e}", p.display())),
    }
}

fn split_file_path(p: &Path) -> Result<(PathBuf, String), String> {
    let Some(raw_name) = p.file_name() else {
        return Err(format!("{}: missing file name component", p.display()));
    };
    let Some(file_name) = raw_name.to_str() else {
        return Err(format!("{}: file name must be valid UTF-8", p.display()));
    };
    check_name(file_name).map_err(|e| format!("{}: {e}", p.display()))?;
    let parent = match p.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((parent, file_name.to_owned()))
}

struct CleanupGuard {
    dir: Arc<StdDir>,
    name: String,
    active: bool,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = self.dir.remove(&self.name);
        }
    }
}

fn alloc_aligned_window(size: usize, align: usize) -> (Vec<u8>, usize) {
    if align <= 1 || !align.is_power_of_two() {
        return (vec![0x5Au8; size], 0);
    }
    let mut buf = vec![0x5Au8; size + align];
    let rem = buf.as_ptr().addr() & (align - 1);
    let lead = if rem == 0 { 0 } else { align - rem };
    buf.truncate(lead + size);
    (buf, lead)
}

fn ensure_aligned_window(buf: &mut Vec<u8>, lead: &mut usize, size: usize, align: usize) {
    let aligned = align <= 1
        || !align.is_power_of_two()
        || (buf.as_ptr().addr().wrapping_add(*lead) & (align - 1)) == 0;
    if buf.len() != *lead + size || !aligned {
        let (fresh, fresh_lead) = alloc_aligned_window(size, align);
        *buf = fresh;
        *lead = fresh_lead;
    }
}

fn preallocate_file(file: &mut dyn File, total_bytes: u64) -> io::Result<()> {
    const CHUNK: usize = 256 * 1024;
    let chunk_len = usize::try_from(total_bytes).unwrap_or(CHUNK).min(CHUNK);
    let zeros = vec![0u8; chunk_len];
    let mut offset = 0u64;
    while offset < total_bytes {
        let n = usize::try_from(total_bytes - offset)
            .unwrap_or(chunk_len)
            .min(chunk_len);
        file.write_at(offset, &zeros[..n])?;
        offset += n as u64;
    }
    file.sync()
}

fn write_one_async_sync(
    file: &mut dyn File,
    offset: u64,
    buf: Vec<u8>,
    lead: usize,
) -> Result<Vec<u8>, String> {
    if lead == 0 {
        file.begin_write_sync(offset, buf)
            .map_err(|e| format!("begin_write_sync at byte {offset}: {e}"))?;
    } else {
        file.begin_write_sync_from(offset, buf, lead, 0)
            .map_err(|e| format!("begin_write_sync_from at byte {offset}: {e}"))?;
    }
    loop {
        if let Some((returned, res)) = file.poll_write_sync() {
            res.map_err(|e| format!("write_sync failed at byte {offset}: {e}"))?;
            return Ok(returned);
        }
        file.wait_write_sync(Duration::from_millis(50));
    }
}

fn resolve_dsync_unit_and_size(
    opts: &StoreWriteOptions,
    dir: &StdDir,
) -> Result<(u32, usize), String> {
    let mut unit_bytes = opts.unit_bytes;
    let mut size = opts.size;
    if !opts.explicit_unit_bytes {
        let dir_unit = dir.write_unit();
        if dir_unit.is_power_of_two()
            && (MIN_UNIT_BYTES as usize..=MAX_UNIT_BYTES as usize).contains(&dir_unit)
            && (dir_unit as u32) > unit_bytes
        {
            unit_bytes = dir_unit as u32;
            if !opts.explicit_size {
                size = unit_bytes as usize;
            } else if size < unit_bytes as usize || !size.is_multiple_of(unit_bytes as usize) {
                return Err(format!(
                    "--size {size} is not a multiple of directory write unit {unit_bytes}; \
                     pass a larger --size or explicit --unit-bytes"
                ));
            }
        }
    }
    Ok((unit_bytes, size))
}

fn run_dsync(opts: &StoreWriteOptions) -> Result<BackendResult, String> {
    let target = resolve_dsync_target(opts.path.as_deref())?;
    let std_opts = StdOptions {
        sync: SyncMode::Full,
        uring: true,
        ring: RingSetup::Deferred,
        direct_io: opts.direct_io,
        shared_full_flush: false,
        writes_in_flight: 1,
    };
    let dir = StdDir::open(&target.parent, std_opts)
        .map_err(|e| format!("open directory {}: {e}", target.parent.display()))?;

    let (unit_bytes, size) = resolve_dsync_unit_and_size(opts, &dir)?;
    let units_per_batch = (size / unit_bytes as usize) as u64;
    let required_units = opts
        .slots
        .checked_mul(units_per_batch)
        .ok_or_else(|| "slot capacity overflows u64".to_owned())?;
    let total_bytes = required_units
        .checked_mul(u64::from(unit_bytes))
        .ok_or_else(|| "backing byte size overflows u64".to_owned())?;
    let before_open = dir.stats();

    // Declare guard before opening/creating the file handle so the descriptor
    // closes before the guard removes a newly created benchmark file.
    let mut cleanup = CleanupGuard {
        dir: Arc::clone(&dir),
        name: target.file_name.clone(),
        active: false,
    };
    let dev = if target.create_new {
        let created =
            match FileBlockDevice::create(&*dir, &target.file_name, unit_bytes, required_units) {
                Ok(dev) => dev,
                Err(e) => {
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::AlreadyExists | io::ErrorKind::InvalidInput
                    ) {
                        let _ = dir.remove(&target.file_name);
                    }
                    return Err(format!("create {}: {e}", target.display_path));
                }
            };
        cleanup.active = true;
        // Pre-populate all rotating slots once so sparse allocation does not skew tail latencies.
        let mut file = created.into_inner();
        preallocate_file(&mut *file, total_bytes)
            .map_err(|e| format!("preallocate {}: {e}", target.display_path))?;
        FileBlockDevice::from_file(file, unit_bytes, required_units)
            .map_err(|e| format!("wrap {}: {e}", target.display_path))?
    } else {
        let opened = FileBlockDevice::open(&*dir, &target.file_name, unit_bytes)
            .map_err(|e| format!("open {}: {e}", target.display_path))?;
        if opened.total_units() < required_units {
            return Err(format!(
                "{}: capacity {} units is smaller than required {} units ({} slots x {} units)",
                target.display_path,
                opened.total_units(),
                required_units,
                opts.slots,
                units_per_batch,
            ));
        }
        opened
    };

    let total_units = dev.total_units();
    let mut latency = Histogram::new();
    let mut seq = 0u64;

    let (elapsed, detail, file_counters) = if opts.direct_io {
        let mut file = dev.into_inner();
        let mem_align = file.direct_mem_align();
        let (mut buf, mut lead) = alloc_aligned_window(size, mem_align);
        for _ in 0..opts.warmup {
            let lba = (seq % opts.slots) * units_per_batch;
            let (offset, _) = check_block_range(unit_bytes, total_units, lba, size)
                .map_err(|e| format!("range check failed: {e}"))?;
            ensure_aligned_window(&mut buf, &mut lead, size, mem_align);
            stamp_batch(&mut buf[lead..lead + size], seq);
            buf = write_one_async_sync(&mut *file, offset, buf, lead)?;
            seq += 1;
        }
        let before_measured = dir.stats();
        let started = Instant::now();
        for _ in 0..opts.count {
            let lba = (seq % opts.slots) * units_per_batch;
            let (offset, _) = check_block_range(unit_bytes, total_units, lba, size)
                .map_err(|e| format!("range check failed: {e}"))?;
            ensure_aligned_window(&mut buf, &mut lead, size, mem_align);
            stamp_batch(&mut buf[lead..lead + size], seq);
            let t0 = Instant::now();
            buf = write_one_async_sync(&mut *file, offset, buf, lead)?;
            latency.record(elapsed_ns(t0.elapsed()));
            seq += 1;
        }
        let elapsed = started.elapsed();
        drop(file);
        let delta = FileWriteCounters::delta(&before_open, &before_measured, &dir.stats());
        let label =
            if delta.direct_writes > 0 && delta.paired_writes == 0 && delta.thread_writes == 0 {
                "O_DIRECT+RWF_DSYNC"
            } else if delta.direct_writes > 0 {
                "O_DIRECT+RWF_DSYNC (mixed)"
            } else if delta.paired_writes > 0 {
                "io_uring write+fdatasync (direct unavailable)"
            } else {
                "helper-thread write+sync (io_uring unavailable)"
            };
        (elapsed, label.to_owned(), Some(delta))
    } else {
        let mut dev = dev;
        let mut buf = vec![0x5Au8; size];
        for _ in 0..opts.warmup {
            let lba = (seq % opts.slots) * units_per_batch;
            stamp_batch(&mut buf, seq);
            dev.write_units_fua(lba, &buf)
                .map_err(|e| format!("warmup write_units_fua at LBA {lba}: {e}"))?;
            seq += 1;
        }
        let started = Instant::now();
        for _ in 0..opts.count {
            let lba = (seq % opts.slots) * units_per_batch;
            stamp_batch(&mut buf, seq);
            let t0 = Instant::now();
            dev.write_units_fua(lba, &buf)
                .map_err(|e| format!("write_units_fua at LBA {lba}: {e}"))?;
            latency.record(elapsed_ns(t0.elapsed()));
            seq += 1;
        }
        let elapsed = started.elapsed();
        drop(dev);
        (elapsed, "buffered write_units_fua".to_owned(), None)
    };

    drop(cleanup);
    Ok(BackendResult::Measured(BackendReport {
        backend: "dsync",
        detail,
        target: target.display_path,
        unit_bytes,
        size,
        count: opts.count,
        elapsed,
        latency,
        file_counters,
    }))
}

fn read_nvme_poll_queues() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/sys/module/nvme/parameters/poll_queues")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn measure_nvme_device(
    backend: &'static str,
    mode_label: &str,
    dev_path: &Path,
    dev: &mut NvmeBlockDevice,
    opts: &StoreWriteOptions,
    skip_first_unsupported: bool,
) -> Result<BackendResult, String> {
    let required_units = opts.required_units();
    let units_per_batch = opts.units_per_batch();
    if dev.total_units() < required_units {
        return Err(format!(
            "{}: namespace has {} units, fewer than required {} units ({} slots x {} units)",
            dev_path.display(),
            dev.total_units(),
            required_units,
            opts.slots,
            units_per_batch,
        ));
    }

    let geom = dev.geometry();
    let mut buf = vec![0x5Au8; opts.size];
    let mut seq = 0u64;

    // Never retry a failed NVMe write: stop immediately on the first error.
    for _ in 0..opts.warmup {
        let lba = (seq % opts.slots) * units_per_batch;
        stamp_batch(&mut buf, seq);
        if let Err(e) = dev.write_units_fua(lba, &buf) {
            if skip_first_unsupported && seq == 0 && e.kind() == io::ErrorKind::Unsupported {
                return Ok(BackendResult::Skipped {
                    backend,
                    reason: format!(
                        "IORING_SETUP_IOPOLL rejected on first submission for {} ({e}); \
                         ensure kernel nvme.poll_queues > 0",
                        dev_path.display()
                    ),
                });
            }
            return Err(format!("{backend} warmup write failed at LBA {lba}: {e}"));
        }
        seq += 1;
    }

    let mut latency = Histogram::new();
    let started = Instant::now();
    for _ in 0..opts.count {
        let lba = (seq % opts.slots) * units_per_batch;
        stamp_batch(&mut buf, seq);
        let t0 = Instant::now();
        if let Err(e) = dev.write_units_fua(lba, &buf) {
            if skip_first_unsupported && seq == 0 && e.kind() == io::ErrorKind::Unsupported {
                return Ok(BackendResult::Skipped {
                    backend,
                    reason: format!(
                        "IORING_SETUP_IOPOLL rejected on first submission for {} ({e}); \
                         ensure kernel nvme.poll_queues > 0",
                        dev_path.display()
                    ),
                });
            }
            return Err(format!("{backend} write failed at LBA {lba}: {e}"));
        }
        latency.record(elapsed_ns(t0.elapsed()));
        seq += 1;
    }
    let elapsed = started.elapsed();

    let detail = format!(
        "{mode_label} (nsid={} lba={}B max_units={})",
        geom.nsid,
        geom.block_bytes,
        dev.max_units_per_cmd(),
    );
    Ok(BackendResult::Measured(BackendReport {
        backend,
        detail,
        target: dev_path.display().to_string(),
        unit_bytes: opts.unit_bytes,
        size: opts.size,
        count: opts.count,
        elapsed,
        latency,
        file_counters: None,
    }))
}

fn run_iopoll(opts: &StoreWriteOptions) -> Result<BackendResult, String> {
    let poll_queues = read_nvme_poll_queues();
    let Some(dev_path) = opts.device.as_deref() else {
        let pq_note = match poll_queues {
            Some(v) => format!("current nvme.poll_queues={v}"),
            None => "nvme.poll_queues not present".to_owned(),
        };
        return Ok(BackendResult::Skipped {
            backend: "iopoll",
            reason: format!(
                "IORING_SETUP_IOPOLL requires --device /dev/ngXnY --i-understand-destructive and \
                 kernel nvme.poll_queues > 0 ({pq_note})"
            ),
        });
    };
    if !opts.destructive {
        return Err(
            "refusing to write to raw NVMe device without --i-understand-destructive".to_owned(),
        );
    }
    if poll_queues.as_deref() == Some("0") {
        return Ok(BackendResult::Skipped {
            backend: "iopoll",
            reason: "kernel parameter nvme.poll_queues is 0; boot or reload nvme with \
                     nvme.poll_queues > 0 to enable IORING_SETUP_IOPOLL"
                .to_owned(),
        });
    }

    let nvme_opts = NvmeOptions {
        iopoll: true,
        ..NvmeOptions::default()
    };
    match NvmeBlockDevice::open_with_unit(dev_path, nvme_opts, opts.unit_bytes) {
        Ok(mut dev) => measure_nvme_device(
            "iopoll",
            "io_uring URING_CMD+IOPOLL+FUA",
            dev_path,
            &mut dev,
            opts,
            true,
        ),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) =>
        {
            let pq_note = match poll_queues {
                Some(v) => format!("; current nvme.poll_queues={v}"),
                None => String::new(),
            };
            Ok(BackendResult::Skipped {
                backend: "iopoll",
                reason: format!(
                    "IORING_SETUP_IOPOLL unavailable for {} ({e}); ensure kernel nvme.poll_queues > 0{pq_note}",
                    dev_path.display()
                ),
            })
        }
        Err(e) => Err(format!("iopoll open {}: {e}", dev_path.display())),
    }
}

fn run_passthrough(
    opts: &StoreWriteOptions,
    skip_if_missing: bool,
) -> Result<BackendResult, String> {
    let Some(dev_path) = opts.device.as_deref() else {
        if skip_if_missing {
            return Ok(BackendResult::Skipped {
                backend: "passthrough",
                reason: "no --device /dev/ngXnY supplied; pass --device and \
                         --i-understand-destructive to benchmark raw NVMe pass-through"
                    .to_owned(),
            });
        }
        return Err(
            "--backend passthrough requires --device /dev/ngXnY and --i-understand-destructive"
                .to_owned(),
        );
    };
    if !opts.destructive {
        return Err(
            "refusing to write to raw NVMe device without --i-understand-destructive".to_owned(),
        );
    }

    let nvme_opts = NvmeOptions {
        iopoll: false,
        ..NvmeOptions::default()
    };
    match NvmeBlockDevice::open_with_unit(dev_path, nvme_opts, opts.unit_bytes) {
        Ok(mut dev) => measure_nvme_device(
            "passthrough",
            "io_uring URING_CMD+FUA",
            dev_path,
            &mut dev,
            opts,
            false,
        ),
        Err(e) if skip_if_missing && e.kind() == io::ErrorKind::Unsupported => {
            Ok(BackendResult::Skipped {
                backend: "passthrough",
                reason: format!("NVMe pass-through unsupported on this host ({e})"),
            })
        }
        Err(e) => Err(format!("passthrough open {}: {e}", dev_path.display())),
    }
}

/// Executes `zr-bench store-write` according to `opts`.
pub fn run(opts: &StoreWriteOptions) -> Result<StoreWriteOutcome, String> {
    if opts.help {
        return Ok(StoreWriteOutcome::Help);
    }
    opts.validate()?;
    let results = match opts.backend {
        Backend::Dsync => vec![run_dsync(opts)?],
        Backend::Iopoll => vec![run_iopoll(opts)?],
        Backend::Passthrough => vec![run_passthrough(opts, false)?],
        Backend::All => vec![
            run_dsync(opts)?,
            run_iopoll(opts)?,
            run_passthrough(opts, true)?,
        ],
    };
    Ok(StoreWriteOutcome::Results(results))
}

/// CLI entrypoint called from `zr-bench main`.
pub fn run_cli<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let opts = match StoreWriteOptions::parse(args) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("store-write: {err}");
            return 1;
        }
    };
    match run(&opts) {
        Ok(StoreWriteOutcome::Help) => {
            println!("{USAGE}");
            0
        }
        Ok(StoreWriteOutcome::Results(results)) => {
            for r in results {
                println!("{r}");
            }
            0
        }
        Err(err) => {
            eprintln!("store-write: {err}");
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
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "zr-bench-sw-test-{label}-{}-{seq}",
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
        let host_unit = default_unit_bytes();
        let def = StoreWriteOptions::parse(Vec::<String>::new()).unwrap();
        assert_eq!(def.backend, Backend::Dsync);
        assert_eq!(def.count, DEFAULT_COUNT);
        assert_eq!(def.warmup, 50);
        assert_eq!(def.unit_bytes, host_unit);
        assert_eq!(def.size, host_unit as usize);
        assert!(!def.explicit_unit_bytes && !def.explicit_size);
        assert_eq!(def.slots, DEFAULT_SLOTS);
        assert!(def.direct_io);
        assert!(!def.destructive);
        assert!(def.path.is_none() && def.device.is_none());

        let parsed = StoreWriteOptions::parse([
            "--backend=all",
            "--count",
            "120",
            "--warmup",
            "5",
            "--unit-bytes",
            "8192",
            "--size",
            "16384",
            "--slots=16",
            "--direct-io",
            "off",
            "--device",
            "/dev/ng0n1",
            "--i-understand-destructive",
        ])
        .unwrap();
        assert_eq!(parsed.backend, Backend::All);
        assert_eq!(parsed.count, 120);
        assert_eq!(parsed.warmup, 5);
        assert_eq!(parsed.unit_bytes, 8192);
        assert_eq!(parsed.size, 16_384);
        assert!(parsed.explicit_unit_bytes && parsed.explicit_size);
        assert_eq!(parsed.slots, 16);
        assert!(!parsed.direct_io);
        assert!(parsed.destructive);
        assert_eq!(parsed.device, Some(PathBuf::from("/dev/ng0n1")));

        // Default --size tracks --unit-bytes when omitted.
        let unit_only = StoreWriteOptions::parse(["--unit-bytes", "16384"]).unwrap();
        assert_eq!(unit_only.size, 16_384);
        assert!(unit_only.explicit_unit_bytes && !unit_only.explicit_size);
    }

    #[test]
    fn options_reject_invalid_values_and_unconfirmed_device() {
        assert!(StoreWriteOptions::parse(["--unknown"]).is_err());
        assert!(StoreWriteOptions::parse(["--backend", "bogus"]).is_err());
        assert!(StoreWriteOptions::parse(["--path", ""]).is_err());
        assert!(StoreWriteOptions::parse(["--device", ""]).is_err());
        assert!(StoreWriteOptions::parse(["--count", ""]).is_err());
        assert!(StoreWriteOptions::parse(["--count", "0"]).is_err());
        assert!(StoreWriteOptions::parse(["--unit-bytes", "3000"]).is_err());
        assert!(StoreWriteOptions::parse(["--unit-bytes", "2048"]).is_err());
        assert!(StoreWriteOptions::parse(["--size", "6000"]).is_err());
        assert!(StoreWriteOptions::parse(["--size", "131072"]).is_err());
        assert!(StoreWriteOptions::parse(["--unit-bytes", "8192", "--size", "4096"]).is_err());
        assert!(StoreWriteOptions::parse(["--slots", "0"]).is_err());

        // Raw device safety guards.
        assert!(StoreWriteOptions::parse(["--backend", "passthrough"]).is_err());
        assert!(
            StoreWriteOptions::parse(["--backend", "passthrough", "--device", "/dev/ng0n1"])
                .is_err()
        );
        assert!(
            StoreWriteOptions::parse([
                "--backend",
                "passthrough",
                "--device",
                "/dev/ng0n1",
                "--i-understand-destructive",
                "off",
            ])
            .is_err()
        );
        assert!(
            StoreWriteOptions::parse(["--backend", "iopoll", "--device", "/dev/ng0n1"]).is_err()
        );
        assert!(StoreWriteOptions::parse(["--backend", "all", "--device", "/dev/ng0n1"]).is_err());
        assert!(
            StoreWriteOptions::parse([
                "--backend",
                "dsync",
                "--device",
                "/dev/ng0n1",
                "--i-understand-destructive",
            ])
            .is_err()
        );
    }

    #[test]
    fn run_enforces_destructive_guard_even_without_parse() {
        let opts = StoreWriteOptions {
            backend: Backend::Passthrough,
            device: Some(PathBuf::from("/dev/ng0n1")),
            destructive: false,
            ..StoreWriteOptions::default()
        };
        let err = run(&opts).err().unwrap();
        assert!(err.contains("--i-understand-destructive"));
    }

    #[test]
    fn dsync_direct_and_buffered_measure_and_clean_up() {
        let dir = TempDir::new("dsync");
        let dir_str = dir.path.to_string_lossy().into_owned();
        let unit = default_unit_bytes();
        let unit_str = unit.to_string();
        let buffered_size = ((unit as usize) * 2).min(MAX_SIZE);
        let buffered_str = buffered_size.to_string();

        let direct_opts = StoreWriteOptions::parse([
            "--backend",
            "dsync",
            "--path",
            &dir_str,
            "--count",
            "8",
            "--warmup",
            "2",
            "--unit-bytes",
            &unit_str,
            "--size",
            &unit_str,
            "--slots",
            "4",
        ])
        .unwrap();
        let StoreWriteOutcome::Results(res) = run(&direct_opts).unwrap() else {
            panic!("expected results");
        };
        assert_eq!(res.len(), 1);
        let BackendResult::Measured(rep) = &res[0] else {
            panic!("expected measured dsync result");
        };
        assert_eq!(rep.count, 8);
        assert_eq!(rep.unit_bytes, unit);
        assert_eq!(rep.size, unit as usize);
        let counters = rep.file_counters.unwrap();
        assert_eq!(
            counters.direct_writes + counters.paired_writes + counters.thread_writes,
            8
        );
        let lat = rep.latency.summary();
        assert!(lat.p50 <= lat.p99 && lat.p99 <= lat.p999);
        let text = rep.to_string();
        assert!(text.contains("store-write dsync:"));
        assert!(text.contains("p99.9="));
        assert!(text.contains("io:"));
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 0);

        let buffered_opts = StoreWriteOptions::parse([
            "--backend",
            "dsync",
            "--path",
            &dir_str,
            "--direct-io",
            "off",
            "--count",
            "6",
            "--warmup",
            "1",
            "--unit-bytes",
            &unit_str,
            "--size",
            &buffered_str,
            "--slots",
            "2",
        ])
        .unwrap();
        let StoreWriteOutcome::Results(res) = run(&buffered_opts).unwrap() else {
            panic!("expected results");
        };
        let BackendResult::Measured(rep) = &res[0] else {
            panic!("expected measured buffered dsync result");
        };
        assert_eq!(rep.count, 6);
        assert_eq!(rep.size, buffered_size);
        assert!(rep.file_counters.is_none());
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn dsync_rejects_symlink_to_regular_file() {
        let dir = TempDir::new("symlink");
        let real = dir.path.join("real.img");
        let link = dir.path.join("link.img");
        let unit = default_unit_bytes() as usize;
        fs::write(&real, vec![0xABu8; unit * 2]).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let link_str = link.to_string_lossy().into_owned();
        let opts = StoreWriteOptions::parse([
            "--backend",
            "dsync",
            "--path",
            &link_str,
            "--count",
            "2",
            "--warmup",
            "0",
            "--slots",
            "2",
        ])
        .unwrap();
        let err = run(&opts).err().unwrap();
        assert!(err.contains("symbolic link"), "unexpected err: {err}");
        assert!(fs::read(&real).unwrap().iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn all_without_device_runs_dsync_and_skips_nvme_backends() {
        let dir = TempDir::new("all");
        let dir_str = dir.path.to_string_lossy().into_owned();

        let opts = StoreWriteOptions::parse([
            "--backend",
            "all",
            "--path",
            &dir_str,
            "--count",
            "4",
            "--warmup",
            "1",
            "--slots",
            "2",
        ])
        .unwrap();
        let StoreWriteOutcome::Results(res) = run(&opts).unwrap() else {
            panic!("expected results");
        };
        assert_eq!(res.len(), 3);
        assert!(matches!(res[0], BackendResult::Measured(_)));
        match &res[1] {
            BackendResult::Skipped { backend, reason } => {
                assert_eq!(*backend, "iopoll");
                assert!(reason.contains("nvme.poll_queues"));
            }
            BackendResult::Measured(_) => panic!("iopoll should skip without --device"),
        }
        match &res[2] {
            BackendResult::Skipped { backend, reason } => {
                assert_eq!(*backend, "passthrough");
                assert!(reason.contains("--i-understand-destructive"));
            }
            BackendResult::Measured(_) => panic!("passthrough should skip without --device"),
        }
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 0);
    }
}
