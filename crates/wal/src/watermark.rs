//! Storage capacity watermark backpressure (`80%` warn / `90%` shed) for
//! write-ahead logs and shared storage partitions.
//!
//! Disk exhaustion is catastrophic for write-ahead logs because a full device
//! halts commits, consensus metadata persistence, and crash recovery. This
//! module monitors storage utilization against two configurable thresholds with
//! downward hysteresis:
//!
//! * **Below `warn_pct` (`< 80%` by default) — [`StorageWatermarkLevel::Normal`]:**
//!   All writes are admitted via [`WatermarkDecision::Allow`].
//! * **Between `warn_pct` and `shed_pct` (`80%..90%` by default) — [`StorageWatermarkLevel::Warn`]:**
//!   A typed [`StorageWatermarkEvent`] is delivered to registered
//!   [`StorageWatermarkListener`]s so applications and blob caches can evict
//!   cached blobs while writes continue under [`WatermarkDecision::EvictAndAllow`].
//! * **At or above `shed_pct` (`>= 90%` by default) — [`StorageWatermarkLevel::Shed`]:**
//!   [`WritePriority::NonCritical`] writes are shed cleanly with
//!   [`WatermarkShedError`], while [`WritePriority::Critical`] writes remain
//!   admitted using the reserved final headroom (`10%` by default) for critical
//!   metadata, commits, and recovery.
//!
//! Downward transitions require utilization to drop by `hysteresis_pct`
//! (default `2%`) below the threshold so oscillating near `80%` or `90%` does
//! not spam state-transition events.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zr_core::{Log, LogError, Lsn, Records, Refusal};
use zr_io::SimDisk;

use crate::Wal;

/// Default storage utilization percentage (`80%`) at which warning events fire
/// so callers begin evicting cached blobs.
pub const DEFAULT_WARN_WATERMARK_PCT: u8 = 80;

/// Default storage utilization percentage (`90%`) at which non-critical writes
/// are shed to preserve headroom for critical commits and recovery.
pub const DEFAULT_SHED_WATERMARK_PCT: u8 = 90;

/// Default downward hysteresis margin (`2%`) required before clearing a higher
/// watermark state.
pub const DEFAULT_HYSTERESIS_PCT: u8 = 2;

/// Default retry delay advertised when converting [`WatermarkShedError`] into
/// a [`Refusal`].
pub const DEFAULT_WATERMARK_RETRY_AFTER_MS: u32 = 250;

/// Default cache lifetime for [`PathDiskUsage`] OS `statfs`/`statvfs` samples.
pub const DEFAULT_PATH_SAMPLE_CACHE_TTL: Duration = Duration::from_millis(25);

/// Configuration validation error returned by [`StorageWatermarkConfig::validate`]
/// and [`StorageWatermarkMonitor::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatermarkConfigError {
    /// `total_bytes` was configured as `0`.
    ZeroTotalBytes,
    /// `warn_pct` and `shed_pct` did not satisfy `0 < warn_pct < shed_pct <= 100`.
    InvalidThresholds {
        /// Configured warning threshold percentage.
        warn_pct: u8,
        /// Configured shedding threshold percentage.
        shed_pct: u8,
    },
    /// `hysteresis_pct` did not satisfy `hysteresis_pct < warn_pct`.
    InvalidHysteresis {
        /// Configured downward hysteresis margin percentage.
        hysteresis_pct: u8,
        /// Configured warning threshold percentage.
        warn_pct: u8,
    },
}

impl fmt::Display for WatermarkConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTotalBytes => {
                f.write_str("storage watermark total_bytes must be greater than zero")
            }
            Self::InvalidThresholds { warn_pct, shed_pct } => write!(
                f,
                "storage watermark thresholds must satisfy 0 < warn_pct < shed_pct <= 100 \
                 (got warn_pct={warn_pct}, shed_pct={shed_pct})"
            ),
            Self::InvalidHysteresis {
                hysteresis_pct,
                warn_pct,
            } => write!(
                f,
                "storage watermark hysteresis_pct must be strictly below warn_pct \
                 (got hysteresis_pct={hysteresis_pct}, warn_pct={warn_pct})"
            ),
        }
    }
}

impl std::error::Error for WatermarkConfigError {}

/// Threshold configuration for [`StorageWatermarkMonitor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageWatermarkConfig {
    /// Usage percentage (`1..=99`) at which warning events are emitted so
    /// callers evict cached blobs. Defaults to [`DEFAULT_WARN_WATERMARK_PCT`] (`80`).
    pub warn_pct: u8,
    /// Usage percentage (`warn_pct + 1..=100`) at which non-critical writes are
    /// shed while critical writes continue using reserved headroom. Defaults to
    /// [`DEFAULT_SHED_WATERMARK_PCT`] (`90`).
    pub shed_pct: u8,
    /// Total monitored storage capacity in bytes.
    pub total_bytes: u64,
    /// Downward hysteresis margin in percentage points before transitioning
    /// back down from `Shed` or `Warn`. Defaults to [`DEFAULT_HYSTERESIS_PCT`] (`2`).
    pub hysteresis_pct: u8,
}

impl Default for StorageWatermarkConfig {
    fn default() -> Self {
        Self {
            warn_pct: DEFAULT_WARN_WATERMARK_PCT,
            shed_pct: DEFAULT_SHED_WATERMARK_PCT,
            total_bytes: 1 << 30,
            hysteresis_pct: DEFAULT_HYSTERESIS_PCT,
        }
    }
}

impl StorageWatermarkConfig {
    /// Creates a watermark configuration for `total_bytes` using the standard
    /// `80%` warn, `90%` shed, and `2%` hysteresis thresholds.
    pub const fn new(total_bytes: u64) -> Self {
        Self {
            warn_pct: DEFAULT_WARN_WATERMARK_PCT,
            shed_pct: DEFAULT_SHED_WATERMARK_PCT,
            total_bytes,
            hysteresis_pct: DEFAULT_HYSTERESIS_PCT,
        }
    }

    /// Overrides the warning and shedding utilization thresholds.
    pub const fn with_thresholds(mut self, warn_pct: u8, shed_pct: u8) -> Self {
        self.warn_pct = warn_pct;
        self.shed_pct = shed_pct;
        self
    }

    /// Overrides the downward hysteresis margin in percentage points.
    pub const fn with_hysteresis_pct(mut self, hysteresis_pct: u8) -> Self {
        self.hysteresis_pct = hysteresis_pct;
        self
    }

    /// Validates that `total_bytes > 0`, `0 < warn_pct < shed_pct <= 100`, and
    /// `hysteresis_pct < warn_pct`.
    pub const fn validate(&self) -> Result<(), WatermarkConfigError> {
        if self.total_bytes == 0 {
            return Err(WatermarkConfigError::ZeroTotalBytes);
        }
        if self.warn_pct == 0 || self.shed_pct > 100 || self.warn_pct >= self.shed_pct {
            return Err(WatermarkConfigError::InvalidThresholds {
                warn_pct: self.warn_pct,
                shed_pct: self.shed_pct,
            });
        }
        if self.hysteresis_pct >= self.warn_pct {
            return Err(WatermarkConfigError::InvalidHysteresis {
                hysteresis_pct: self.hysteresis_pct,
                warn_pct: self.warn_pct,
            });
        }
        Ok(())
    }

    /// Byte count at which usage enters [`StorageWatermarkLevel::Warn`].
    pub const fn warn_bytes(&self) -> u64 {
        ((self.total_bytes as u128 * self.warn_pct as u128) / 100) as u64
    }

    /// Byte count at which usage enters [`StorageWatermarkLevel::Shed`].
    pub const fn shed_bytes(&self) -> u64 {
        ((self.total_bytes as u128 * self.shed_pct as u128) / 100) as u64
    }

    /// Reserved headroom in bytes kept available above `shed_pct` for critical
    /// metadata, commits, and crash recovery.
    pub const fn critical_headroom_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.shed_bytes())
    }

    /// Downward percentage threshold below which [`StorageWatermarkLevel::Warn`]
    /// clears back to [`StorageWatermarkLevel::Normal`].
    pub const fn warn_clear_pct(&self) -> u8 {
        self.warn_pct.saturating_sub(self.hysteresis_pct)
    }

    /// Downward percentage threshold below which [`StorageWatermarkLevel::Shed`]
    /// clears back to [`StorageWatermarkLevel::Warn`] (or `Normal`).
    pub const fn shed_clear_pct(&self) -> u8 {
        self.shed_pct.saturating_sub(self.hysteresis_pct)
    }
}

/// Computes integer utilization percentage (`0..=100`) without overflow.
#[inline]
pub const fn usage_percent(used_bytes: u64, total_bytes: u64) -> u8 {
    if total_bytes == 0 {
        return 100;
    }
    let pct = (used_bytes as u128).saturating_mul(100) / (total_bytes as u128);
    if pct > 100 { 100 } else { pct as u8 }
}

/// Current storage watermark operating regime.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum StorageWatermarkLevel {
    /// Utilization is below `warn_pct` (`< 80%`); all writes are admitted.
    #[default]
    Normal = 0,
    /// Utilization reached `warn_pct` (`80%..90%`); cached blobs should be
    /// evicted while writes continue.
    Warn = 1,
    /// Utilization reached `shed_pct` (`>= 90%`); non-critical writes are shed
    /// while critical writes remain admitted in reserved headroom.
    Shed = 2,
}

impl StorageWatermarkLevel {
    #[inline]
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Normal,
            1 => Self::Warn,
            _ => Self::Shed,
        }
    }

    /// Evaluates the next watermark level from `self` given `usage_pct` and
    /// `cfg`, applying downward hysteresis.
    #[inline]
    pub const fn transition(self, usage_pct: u8, cfg: &StorageWatermarkConfig) -> Self {
        let warn_clear = cfg.warn_clear_pct();
        let shed_clear = cfg.shed_clear_pct();
        match self {
            Self::Normal => {
                if usage_pct >= cfg.shed_pct {
                    Self::Shed
                } else if usage_pct >= cfg.warn_pct {
                    Self::Warn
                } else {
                    Self::Normal
                }
            }
            Self::Warn => {
                if usage_pct >= cfg.shed_pct {
                    Self::Shed
                } else if usage_pct < warn_clear {
                    Self::Normal
                } else {
                    Self::Warn
                }
            }
            Self::Shed => {
                if usage_pct < warn_clear {
                    Self::Normal
                } else if usage_pct < shed_clear {
                    Self::Warn
                } else {
                    Self::Shed
                }
            }
        }
    }
}

/// Typed transition notification emitted whenever storage utilization crosses a
/// watermark boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageWatermarkEvent {
    /// Watermark level immediately prior to this transition.
    pub previous: StorageWatermarkLevel,
    /// Watermark level entered by this transition.
    pub current: StorageWatermarkLevel,
    /// Observed storage consumption in bytes at transition time.
    pub used_bytes: u64,
    /// Configured total storage capacity in bytes.
    pub total_bytes: u64,
    /// Observed storage utilization percentage (`0..=100`).
    pub usage_pct: u8,
}

/// Criticality classification for storage write admission under watermark
/// backpressure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WritePriority {
    /// Critical commits, metadata, and recovery writes kept alive above the
    /// shedding threshold (`>= 90%`) using reserved headroom.
    Critical,
    /// Bulk, catch-up, or non-critical writes shed with [`WatermarkShedError`]
    /// once storage reaches the shedding threshold (`>= 90%`).
    #[default]
    NonCritical,
}

/// Admission action returned by [`StorageWatermarkMonitor::decide_write`] and
/// [`StorageWatermarkMonitor::check_write`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WatermarkDecision {
    /// Storage is in [`StorageWatermarkLevel::Normal`]; admit the write as-is.
    Allow,
    /// Storage is at or above `warn_pct`; evict cached blobs while still
    /// admitting the write (including critical writes above `shed_pct`).
    EvictAndAllow,
    /// Storage is at or above `shed_pct`; shed this non-critical write.
    ShedNonCritical,
}

/// Typed backpressure error returned when a [`WritePriority::NonCritical`]
/// write is shed at or above [`StorageWatermarkConfig::shed_pct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WatermarkShedError {
    /// Observed storage usage in bytes before the rejected write.
    pub used_bytes: u64,
    /// Configured total storage capacity in bytes.
    pub total_bytes: u64,
    /// Observed or projected utilization percentage (`0..=100`).
    pub usage_pct: u8,
    /// Configured shedding threshold percentage (`90` by default).
    pub shed_pct: u8,
    /// Pending write size in bytes that was shed.
    pub pending_bytes: u64,
}

impl WatermarkShedError {
    /// Converts this shed error into a [`zr_core::RefusalCode::Overloaded`]
    /// refusal with `retry_after_ms`.
    pub fn to_refusal(&self, retry_after_ms: u32) -> Refusal {
        let mut refusal = Refusal::overloaded(retry_after_ms);
        refusal.detail = format!(
            "storage usage {}% ({}/{} bytes) reached {}% shedding watermark",
            self.usage_pct, self.used_bytes, self.total_bytes, self.shed_pct
        );
        refusal
    }
}

impl fmt::Display for WatermarkShedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "non-critical write of {} bytes shed at {}% storage watermark \
             ({}/{} bytes used, shed threshold {}%)",
            self.pending_bytes, self.usage_pct, self.used_bytes, self.total_bytes, self.shed_pct
        )
    }
}

impl std::error::Error for WatermarkShedError {}

impl From<WatermarkShedError> for Refusal {
    fn from(value: WatermarkShedError) -> Refusal {
        value.to_refusal(DEFAULT_WATERMARK_RETRY_AFTER_MS)
    }
}

/// Cumulative counters exposed by [`StorageWatermarkMonitor::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageWatermarkStats {
    /// Current operating watermark level.
    pub level: StorageWatermarkLevel,
    /// Most recently observed storage usage in bytes.
    pub used_bytes: u64,
    /// Configured total capacity in bytes.
    pub total_bytes: u64,
    /// Most recently observed utilization percentage (`0..=100`).
    pub usage_pct: u8,
    /// Number of transitions into [`StorageWatermarkLevel::Warn`].
    pub warn_transitions: u64,
    /// Number of transitions into [`StorageWatermarkLevel::Shed`].
    pub shed_transitions: u64,
    /// Number of downward recoveries toward lower watermark levels.
    pub recovery_transitions: u64,
    /// Total non-critical writes shed with [`WatermarkShedError`].
    pub non_critical_shed: u64,
    /// Total critical writes admitted while at or above `shed_pct`.
    pub critical_admitted_under_shed: u64,
    /// Total writes admitted normally or with eviction advisory.
    pub writes_admitted: u64,
    /// Total errors encountered while polling the attached [`DiskUsageSource`].
    pub probe_errors: u64,
}

/// Observer notified whenever [`StorageWatermarkMonitor`] transitions between
/// watermark levels (for example, to trigger cached blob eviction at `80%`).
pub trait StorageWatermarkListener: Send + Sync {
    /// Handles a watermark level transition event.
    fn on_watermark_event(&self, event: StorageWatermarkEvent);
}

impl<T: StorageWatermarkListener + ?Sized> StorageWatermarkListener for Arc<T> {
    fn on_watermark_event(&self, event: StorageWatermarkEvent) {
        (**self).on_watermark_event(event);
    }
}

/// Closure adapter implementing [`StorageWatermarkListener`].
pub struct CallbackWatermarkListener<F>(
    /// Closure invoked on each [`StorageWatermarkEvent`].
    pub F,
);

impl<F> CallbackWatermarkListener<F> {
    /// Wraps `callback` as a [`StorageWatermarkListener`].
    pub const fn new(callback: F) -> Self {
        Self(callback)
    }
}

impl<F> fmt::Debug for CallbackWatermarkListener<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallbackWatermarkListener")
    }
}

impl<F> StorageWatermarkListener for CallbackWatermarkListener<F>
where
    F: Fn(StorageWatermarkEvent) + Send + Sync,
{
    fn on_watermark_event(&self, event: StorageWatermarkEvent) {
        (self.0)(event);
    }
}

/// Point-in-time storage occupancy reading returned by a [`DiskUsageSource`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSpaceSample {
    /// Bytes currently consumed on the monitored device or quota.
    pub used_bytes: u64,
    /// Total capacity in bytes of the monitored device or quota.
    pub total_bytes: u64,
}

/// Abstraction for sampling disk utilization across deterministic simulated
/// disks ([`SimDiskUsage`]), operating-system paths ([`PathDiskUsage`]), and
/// caller-tracked byte totals ([`ManualDiskUsage`]).
pub trait DiskUsageSource: Send + Sync {
    /// Reads the current storage occupancy sample.
    fn sample(&self) -> io::Result<DiskSpaceSample>;
}

impl<T: DiskUsageSource + ?Sized> DiskUsageSource for Arc<T> {
    fn sample(&self) -> io::Result<DiskSpaceSample> {
        (**self).sample()
    }
}

/// [`DiskUsageSource`] backed by a deterministic [`SimDisk`].
#[derive(Clone)]
pub struct SimDiskUsage {
    disk: SimDisk,
    total_bytes: u64,
}

impl SimDiskUsage {
    /// Creates a usage source reporting `disk.used()` out of `total_bytes`.
    pub fn new(disk: SimDisk, total_bytes: u64) -> Self {
        Self { disk, total_bytes }
    }

    /// Creates a usage source whose `total_bytes` matches `disk`'s configured
    /// finite capacity (`disk.used() + disk.room()`), returning `None` if the
    /// disk has unlimited room.
    pub fn from_disk_capacity(disk: SimDisk) -> Option<Self> {
        let room = disk.room()?;
        let total = disk.used().saturating_add(room);
        Some(Self {
            disk,
            total_bytes: total,
        })
    }

    /// Returns the configured total byte capacity.
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Returns the underlying simulated disk handle.
    pub fn disk(&self) -> &SimDisk {
        &self.disk
    }
}

impl fmt::Debug for SimDiskUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimDiskUsage")
            .field("used_bytes", &self.disk.used())
            .field("total_bytes", &self.total_bytes)
            .finish()
    }
}

impl DiskUsageSource for SimDiskUsage {
    fn sample(&self) -> io::Result<DiskSpaceSample> {
        Ok(DiskSpaceSample {
            used_bytes: self.disk.used(),
            total_bytes: self.total_bytes,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathUsageMode {
    Filesystem,
    FixedQuota,
    DirectoryQuota,
}

/// [`DiskUsageSource`] querying OS filesystem availability via
/// [`zr_io::system::disk_space`] (`statfs`/`statvfs`) with short-TTL sample
/// caching.
#[derive(Clone, Debug)]
pub struct PathDiskUsage {
    path: PathBuf,
    total_bytes: u64,
    mode: PathUsageMode,
    sample_ttl: Duration,
    cache: Arc<Mutex<Option<(Instant, DiskSpaceSample)>>>,
}

impl PathDiskUsage {
    /// Creates an OS filesystem usage source for `path` reporting filesystem
    /// occupancy (`fs_total - free`) against caller-supplied capacity
    /// `total_bytes`.
    pub fn new(path: impl Into<PathBuf>, total_bytes: u64) -> Self {
        Self {
            path: path.into(),
            total_bytes,
            mode: PathUsageMode::FixedQuota,
            sample_ttl: DEFAULT_PATH_SAMPLE_CACHE_TTL,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates an OS filesystem usage source for `path` using the total
    /// capacity reported by the underlying filesystem (`statfs` / `statvfs`).
    pub fn from_filesystem(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let (_, total_bytes) = zr_io::system::disk_space(&path)?;
        if total_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filesystem reported zero total capacity",
            ));
        }
        Ok(Self {
            path,
            total_bytes,
            mode: PathUsageMode::Filesystem,
            sample_ttl: DEFAULT_PATH_SAMPLE_CACHE_TTL,
            cache: Arc::new(Mutex::new(None)),
        })
    }

    /// Creates a quota-scoped usage source for `path` that combines the sum of
    /// regular file sizes beneath `path` with the remaining filesystem headroom:
    /// `used = dir_used.max(quota_bytes.saturating_sub(free))`.
    pub fn for_directory_quota(path: impl Into<PathBuf>, quota_bytes: u64) -> Self {
        Self {
            path: path.into(),
            total_bytes: quota_bytes,
            mode: PathUsageMode::DirectoryQuota,
            sample_ttl: DEFAULT_PATH_SAMPLE_CACHE_TTL,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Overrides the OS sample cache TTL (`Duration::ZERO` disables caching).
    pub fn with_sample_ttl(mut self, ttl: Duration) -> Self {
        self.sample_ttl = ttl;
        self
    }

    /// Returns the monitored filesystem path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Queries the operating system for currently available bytes on the
    /// filesystem holding [`Self::path`].
    pub fn free_bytes(&self) -> io::Result<u64> {
        zr_io::system::free_bytes(&self.path)
    }

    /// Returns the configured capacity quota in bytes.
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    fn sample_uncached(&self) -> io::Result<DiskSpaceSample> {
        let (free, fs_total) = zr_io::system::disk_space(&self.path)?;
        let (used_bytes, total_bytes) = match self.mode {
            PathUsageMode::Filesystem => (fs_total.saturating_sub(free), fs_total),
            PathUsageMode::FixedQuota => (fs_total.saturating_sub(free), self.total_bytes),
            PathUsageMode::DirectoryQuota => {
                let dir_used = sum_directory_bytes(&self.path)?;
                (
                    dir_used.max(self.total_bytes.saturating_sub(free)),
                    self.total_bytes,
                )
            }
        };
        Ok(DiskSpaceSample {
            used_bytes,
            total_bytes,
        })
    }
}

fn sum_directory_bytes(root: &Path) -> io::Result<u64> {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for entry_res in entries {
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

impl DiskUsageSource for PathDiskUsage {
    fn sample(&self) -> io::Result<DiskSpaceSample> {
        if !self.sample_ttl.is_zero() {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((sampled_at, sample)) = *cache
                && sampled_at.elapsed() < self.sample_ttl
            {
                return Ok(sample);
            }
        }
        let sample = self.sample_uncached()?;
        if !self.sample_ttl.is_zero() {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            *cache = Some((Instant::now(), sample));
        }
        Ok(sample)
    }
}

/// Atomic caller-driven [`DiskUsageSource`] for explicit byte accounting.
#[derive(Debug)]
pub struct ManualDiskUsage {
    used_bytes: AtomicU64,
    total_bytes: u64,
}

impl ManualDiskUsage {
    /// Creates a manual usage source initialized to `initial_used` out of
    /// `total_bytes`.
    pub const fn new(total_bytes: u64, initial_used: u64) -> Self {
        Self {
            used_bytes: AtomicU64::new(initial_used),
            total_bytes,
        }
    }

    /// Replaces the tracked used byte count.
    pub fn set_used(&self, used_bytes: u64) {
        self.used_bytes.store(used_bytes, Ordering::Release);
    }

    /// Adds `delta` bytes to tracked usage (saturating at `u64::MAX`).
    pub fn add_used(&self, delta: u64) -> u64 {
        let mut cur = self.used_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(delta);
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Subtracts `delta` bytes from tracked usage (saturating at `0`).
    pub fn sub_used(&self, delta: u64) -> u64 {
        let mut cur = self.used_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(delta);
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns the currently recorded used bytes.
    pub fn used(&self) -> u64 {
        self.used_bytes.load(Ordering::Acquire)
    }

    /// Returns the configured total byte capacity.
    pub const fn total(&self) -> u64 {
        self.total_bytes
    }
}

impl DiskUsageSource for ManualDiskUsage {
    fn sample(&self) -> io::Result<DiskSpaceSample> {
        Ok(DiskSpaceSample {
            used_bytes: self.used(),
            total_bytes: self.total_bytes,
        })
    }
}

/// Thread-safe storage watermark monitor enforcing `80%` warning notifications
/// and `90%` non-critical write shedding with downward hysteresis.
///
/// The hot-path [`check_write`](Self::check_write) read path inspects atomics
/// without taking locks or allocating when no level transition occurs.
pub struct StorageWatermarkMonitor {
    config: StorageWatermarkConfig,
    level: AtomicU8,
    used_bytes: AtomicU64,
    admitted_since_sample: AtomicU64,
    has_sampled: AtomicBool,
    probe_errors: AtomicU64,
    warn_transitions: AtomicU64,
    shed_transitions: AtomicU64,
    recovery_transitions: AtomicU64,
    non_critical_shed: AtomicU64,
    critical_admitted_under_shed: AtomicU64,
    writes_admitted: AtomicU64,
    source: Option<Arc<dyn DiskUsageSource>>,
    transition_lock: Mutex<()>,
    listeners: Mutex<Vec<Arc<dyn StorageWatermarkListener>>>,
}

impl fmt::Debug for StorageWatermarkMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageWatermarkMonitor")
            .field("config", &self.config)
            .field("level", &self.level())
            .field("used_bytes", &self.used_bytes())
            .field("admitted_since_sample", &self.admitted_since_sample())
            .field("has_sampled", &self.has_sampled.load(Ordering::Acquire))
            .field("probe_errors", &self.probe_errors())
            .field("usage_pct", &self.usage_pct())
            .finish()
    }
}

impl StorageWatermarkMonitor {
    /// Creates a new monitor validating `config`.
    pub fn new(config: StorageWatermarkConfig) -> Result<Self, WatermarkConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            level: AtomicU8::new(StorageWatermarkLevel::Normal as u8),
            used_bytes: AtomicU64::new(0),
            admitted_since_sample: AtomicU64::new(0),
            has_sampled: AtomicBool::new(false),
            probe_errors: AtomicU64::new(0),
            warn_transitions: AtomicU64::new(0),
            shed_transitions: AtomicU64::new(0),
            recovery_transitions: AtomicU64::new(0),
            non_critical_shed: AtomicU64::new(0),
            critical_admitted_under_shed: AtomicU64::new(0),
            writes_admitted: AtomicU64::new(0),
            source: None,
            transition_lock: Mutex::new(()),
            listeners: Mutex::new(Vec::new()),
        })
    }

    /// Creates a new monitor attached to `source` for automatic disk sampling.
    pub fn with_source(
        config: StorageWatermarkConfig,
        source: Arc<dyn DiskUsageSource>,
    ) -> Result<Self, WatermarkConfigError> {
        let mut monitor = Self::new(config)?;
        monitor.source = Some(source);
        Ok(monitor)
    }

    /// Registers a [`StorageWatermarkListener`] to be notified on every
    /// watermark level transition.
    pub fn add_listener(&self, listener: Arc<dyn StorageWatermarkListener>) {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(listener);
    }

    /// Returns the monitor's validated configuration.
    #[inline]
    pub const fn config(&self) -> StorageWatermarkConfig {
        self.config
    }

    /// Returns the current watermark level without locking.
    #[inline]
    pub fn level(&self) -> StorageWatermarkLevel {
        StorageWatermarkLevel::from_u8(self.level.load(Ordering::Acquire))
    }

    /// Returns the last observed storage usage in bytes without locking.
    #[inline]
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes.load(Ordering::Acquire)
    }

    /// Returns bytes admitted since the most recent sample.
    #[inline]
    pub fn admitted_since_sample(&self) -> u64 {
        self.admitted_since_sample.load(Ordering::Acquire)
    }

    /// Returns cumulative errors observed while polling the attached
    /// [`DiskUsageSource`].
    #[inline]
    pub fn probe_errors(&self) -> u64 {
        self.probe_errors.load(Ordering::Relaxed)
    }

    /// Returns up to `bytes` of previously admitted write reservation (for
    /// example, when a WAL append fails after admission).
    pub fn release_admitted(&self, bytes: u64) {
        let mut cur = self.admitted_since_sample.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.admitted_since_sample.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns the last observed storage utilization percentage (`0..=100`).
    #[inline]
    pub fn usage_pct(&self) -> u8 {
        usage_percent(self.used_bytes(), self.config.total_bytes)
    }

    fn record_sample(&self, used_bytes: u64) -> Option<StorageWatermarkEvent> {
        let _guard = self
            .transition_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.used_bytes.store(used_bytes, Ordering::Release);
        self.admitted_since_sample.store(0, Ordering::Release);
        self.has_sampled.store(true, Ordering::Release);
        let usage_pct = usage_percent(used_bytes, self.config.total_bytes);
        let prev = StorageWatermarkLevel::from_u8(self.level.load(Ordering::Acquire));
        let next = prev.transition(usage_pct, &self.config);
        if next == prev {
            return None;
        }
        self.level.store(next as u8, Ordering::Release);
        if next > prev {
            match next {
                StorageWatermarkLevel::Warn => {
                    self.warn_transitions.fetch_add(1, Ordering::Relaxed);
                }
                StorageWatermarkLevel::Shed => {
                    self.shed_transitions.fetch_add(1, Ordering::Relaxed);
                }
                StorageWatermarkLevel::Normal => {}
            }
        } else {
            self.recovery_transitions.fetch_add(1, Ordering::Relaxed);
        }
        Some(StorageWatermarkEvent {
            previous: prev,
            current: next,
            used_bytes,
            total_bytes: self.config.total_bytes,
            usage_pct,
        })
    }

    fn notify_listeners(&self, event: StorageWatermarkEvent) {
        // Snapshot listeners outside the transition lock so callbacks (such as
        // cached blob evictors) may safely inspect or re-poll this monitor
        // without deadlocking.
        let listeners: Vec<Arc<dyn StorageWatermarkListener>> = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for listener in listeners {
            listener.on_watermark_event(event);
        }
    }

    fn has_listeners(&self) -> bool {
        !self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Evaluates `used_bytes` against the configured thresholds and hysteresis,
    /// resetting `admitted_since_sample` and emitting a [`StorageWatermarkEvent`]
    /// to all registered listeners if the watermark level changed.
    ///
    /// Returns `Some(event)` when a transition occurred, or `None` when the
    /// level remained unchanged.
    pub fn evaluate(&self, used_bytes: u64) -> Option<StorageWatermarkEvent> {
        let event = self.record_sample(used_bytes)?;
        self.notify_listeners(event);
        Some(event)
    }

    /// Polls the attached [`DiskUsageSource`] (if configured) and evaluates the
    /// sampled utilization.
    ///
    /// Returns `Ok(None)` when no source is attached or no level transition
    /// occurred. Probe errors increment [`Self::probe_errors`] and preserve the
    /// previous level, usage, and admitted-byte counter.
    pub fn poll_source(&self) -> io::Result<Option<StorageWatermarkEvent>> {
        let Some(source) = &self.source else {
            return Ok(None);
        };
        let sample = match source.sample() {
            Ok(sample) => sample,
            Err(err) => {
                self.probe_errors.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };
        Ok(self.evaluate(sample.used_bytes))
    }

    /// Polls the attached [`DiskUsageSource`] (if configured), incrementing
    /// [`Self::probe_errors`] and preserving the last level, usage, and
    /// admitted-byte counter on probe failure.
    pub fn poll_source_quiet(&self) -> Option<StorageWatermarkEvent> {
        let event = self.poll_source_quiet_no_notify()?;
        self.notify_listeners(event);
        Some(event)
    }

    fn poll_source_quiet_no_notify(&self) -> Option<StorageWatermarkEvent> {
        let source = self.source.as_ref()?;
        match source.sample() {
            Ok(sample) => self.record_sample(sample.used_bytes),
            Err(_) => {
                self.probe_errors.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Pure side-effect-free admission decision for a write of `pending_bytes`
    /// with `priority` given the monitor's last observed state and bytes
    /// admitted since that sample.
    #[inline]
    pub fn decide_write(&self, priority: WritePriority, pending_bytes: u64) -> WatermarkDecision {
        let level = self.level();
        let used = self.used_bytes();
        let admitted = self.admitted_since_sample.load(Ordering::Acquire);
        let projected = used.saturating_add(admitted).saturating_add(pending_bytes);
        let projected_pct = usage_percent(projected, self.config.total_bytes);

        let effective_shed =
            level == StorageWatermarkLevel::Shed || projected >= self.config.shed_bytes();
        if effective_shed {
            return match priority {
                WritePriority::Critical => WatermarkDecision::EvictAndAllow,
                WritePriority::NonCritical => WatermarkDecision::ShedNonCritical,
            };
        }

        let effective_warn =
            level == StorageWatermarkLevel::Warn || projected_pct >= self.config.warn_pct;
        if effective_warn {
            return WatermarkDecision::EvictAndAllow;
        }

        WatermarkDecision::Allow
    }

    /// Checks whether a write of `pending_bytes` with `priority` may proceed,
    /// atomically accounting admitted bytes since the last sample with zero
    /// heap allocations.
    ///
    /// * Below `warn_pct`: returns `Ok(WatermarkDecision::Allow)`.
    /// * At `warn_pct..shed_pct`: returns `Ok(WatermarkDecision::EvictAndAllow)`.
    /// * At or above `shed_pct`: sheds [`WritePriority::NonCritical`] with
    ///   `Err(WatermarkShedError)` while keeping [`WritePriority::Critical`]
    ///   alive (`Ok(WatermarkDecision::EvictAndAllow)`).
    pub fn check_write(
        &self,
        priority: WritePriority,
        pending_bytes: u64,
    ) -> Result<WatermarkDecision, WatermarkShedError> {
        match priority {
            WritePriority::Critical => {
                let level = self.level();
                let used = self.used_bytes();
                let prev_admitted = self
                    .admitted_since_sample
                    .fetch_add(pending_bytes, Ordering::AcqRel);
                let projected = used
                    .saturating_add(prev_admitted)
                    .saturating_add(pending_bytes);
                let projected_pct = usage_percent(projected, self.config.total_bytes);
                let effective_shed =
                    level == StorageWatermarkLevel::Shed || projected >= self.config.shed_bytes();
                let effective_warn =
                    level == StorageWatermarkLevel::Warn || projected_pct >= self.config.warn_pct;
                self.writes_admitted.fetch_add(1, Ordering::Relaxed);
                if effective_shed {
                    self.critical_admitted_under_shed
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(WatermarkDecision::EvictAndAllow)
                } else if effective_warn {
                    Ok(WatermarkDecision::EvictAndAllow)
                } else {
                    Ok(WatermarkDecision::Allow)
                }
            }
            WritePriority::NonCritical => {
                let shed_bytes = self.config.shed_bytes();
                let mut cur_admitted = self.admitted_since_sample.load(Ordering::Acquire);
                loop {
                    let level = self.level();
                    let used = self.used_bytes();
                    let projected = used
                        .saturating_add(cur_admitted)
                        .saturating_add(pending_bytes);
                    let projected_pct = usage_percent(projected, self.config.total_bytes);
                    if level == StorageWatermarkLevel::Shed || projected >= shed_bytes {
                        self.non_critical_shed.fetch_add(1, Ordering::Relaxed);
                        return Err(WatermarkShedError {
                            used_bytes: used,
                            total_bytes: self.config.total_bytes,
                            usage_pct: projected_pct
                                .max(usage_percent(used, self.config.total_bytes)),
                            shed_pct: self.config.shed_pct,
                            pending_bytes,
                        });
                    }
                    let next_admitted = cur_admitted.saturating_add(pending_bytes);
                    match self.admitted_since_sample.compare_exchange_weak(
                        cur_admitted,
                        next_admitted,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            let effective_warn = level == StorageWatermarkLevel::Warn
                                || projected_pct >= self.config.warn_pct;
                            self.writes_admitted.fetch_add(1, Ordering::Relaxed);
                            return if effective_warn {
                                Ok(WatermarkDecision::EvictAndAllow)
                            } else {
                                Ok(WatermarkDecision::Allow)
                            };
                        }
                        Err(actual) => cur_admitted = actual,
                    }
                }
            }
        }
    }

    /// Returns a point-in-time snapshot of watermark state and counters.
    pub fn stats(&self) -> StorageWatermarkStats {
        let used_bytes = self.used_bytes();
        StorageWatermarkStats {
            level: self.level(),
            used_bytes,
            total_bytes: self.config.total_bytes,
            usage_pct: usage_percent(used_bytes, self.config.total_bytes),
            warn_transitions: self.warn_transitions.load(Ordering::Relaxed),
            shed_transitions: self.shed_transitions.load(Ordering::Relaxed),
            recovery_transitions: self.recovery_transitions.load(Ordering::Relaxed),
            non_critical_shed: self.non_critical_shed.load(Ordering::Relaxed),
            critical_admitted_under_shed: self.critical_admitted_under_shed.load(Ordering::Relaxed),
            writes_admitted: self.writes_admitted.load(Ordering::Relaxed),
            probe_errors: self.probe_errors.load(Ordering::Relaxed),
        }
    }
}

/// Error returned by [`WatermarkedWal`] operations.
#[derive(Debug)]
pub enum WatermarkedWalError {
    /// A [`WritePriority::NonCritical`] batch was shed because storage reached
    /// the shedding watermark (`>= 90%`). The underlying [`Wal`] remains healthy
    /// and open for [`WritePriority::Critical`] writes.
    Shed(WatermarkShedError),
    /// The underlying [`Wal`] returned a [`LogError`].
    Log(LogError),
    /// Sampling the attached [`DiskUsageSource`] failed.
    UsageProbe(io::Error),
}

impl fmt::Display for WatermarkedWalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shed(err) => fmt::Display::fmt(err, f),
            Self::Log(err) => fmt::Display::fmt(err, f),
            Self::UsageProbe(err) => write!(f, "failed to probe storage usage: {err}"),
        }
    }
}

impl std::error::Error for WatermarkedWalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Shed(err) => Some(err),
            Self::Log(err) => Some(err),
            Self::UsageProbe(err) => Some(err),
        }
    }
}

impl From<WatermarkShedError> for WatermarkedWalError {
    fn from(err: WatermarkShedError) -> Self {
        Self::Shed(err)
    }
}

impl From<LogError> for WatermarkedWalError {
    fn from(err: LogError) -> Self {
        Self::Log(err)
    }
}

struct EventDispatcher {
    tx: Option<mpsc::Sender<StorageWatermarkEvent>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for EventDispatcher {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// [`Wal`] wrapper enforcing [`StorageWatermarkMonitor`] backpressure before
/// starting each append.
///
/// Non-critical batches reaching the `90%` shedding watermark are rejected with
/// [`WatermarkedWalError::Shed`] without touching or halting the underlying
/// WAL, keeping the final `10%` headroom available for critical metadata,
/// commits, and recovery.
///
/// Transition listener notifications triggered through this wrapper are
/// dispatched asynchronously on a lazily spawned `"zr-wal-wm"` background
/// thread that is joined when the wrapper is dropped.
pub struct WatermarkedWal {
    wal: Wal,
    monitor: Arc<StorageWatermarkMonitor>,
    dispatcher: Option<EventDispatcher>,
}

impl fmt::Debug for WatermarkedWal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatermarkedWal")
            .field("segments", &self.wal.segments())
            .field("stopped", &self.wal.is_stopped())
            .field("monitor", &self.monitor)
            .finish()
    }
}

impl WatermarkedWal {
    /// Wraps `wal` with storage watermark admission checks driven by `monitor`.
    pub fn new(wal: Wal, monitor: Arc<StorageWatermarkMonitor>) -> Self {
        Self {
            wal,
            monitor,
            dispatcher: None,
        }
    }

    fn dispatch_event(&mut self, event: StorageWatermarkEvent) {
        if !self.monitor.has_listeners() {
            return;
        }
        if self.dispatcher.is_none() {
            let (tx, rx) = mpsc::channel::<StorageWatermarkEvent>();
            let monitor = Arc::clone(&self.monitor);
            match thread::Builder::new()
                .name("zr-wal-wm".to_string())
                .spawn(move || {
                    while let Ok(ev) = rx.recv() {
                        monitor.notify_listeners(ev);
                    }
                }) {
                Ok(handle) => {
                    self.dispatcher = Some(EventDispatcher {
                        tx: Some(tx),
                        handle: Some(handle),
                    });
                }
                Err(_) => {
                    self.monitor.notify_listeners(event);
                    return;
                }
            }
        }
        if let Some(tx) = self.dispatcher.as_ref().and_then(|d| d.tx.as_ref())
            && let Err(err) = tx.send(event)
        {
            self.monitor.notify_listeners(err.0);
        }
    }

    /// Samples disk usage (if a source is attached), enforces the storage
    /// watermark for `priority`, and starts appending `records` in view `0`.
    pub fn begin_append_with_priority(
        &mut self,
        priority: WritePriority,
        records: &Records,
    ) -> Result<WatermarkDecision, WatermarkedWalError> {
        self.begin_append_in_with_priority(0, priority, records)
    }

    /// Samples disk usage (if a source is attached), enforces the storage
    /// watermark for `priority`, and starts appending `records` in `view`.
    ///
    /// On a usage-probe error, the monitor's last level and counters are
    /// preserved: [`WritePriority::Critical`] writes remain admitted while
    /// [`WritePriority::NonCritical`] writes are checked against the last
    /// observed state.
    pub fn begin_append_in_with_priority(
        &mut self,
        view: u64,
        priority: WritePriority,
        records: &Records,
    ) -> Result<WatermarkDecision, WatermarkedWalError> {
        if let Some(event) = self.monitor.poll_source_quiet_no_notify() {
            self.dispatch_event(event);
        }
        let pending = records.framed_len() as u64;
        let decision = self.monitor.check_write(priority, pending)?;
        let res = if view == 0 {
            self.wal.begin_append(records)
        } else {
            self.wal.begin_append_in(view, records)
        };
        if let Err(err) = res {
            self.monitor.release_admitted(pending);
            return Err(WatermarkedWalError::Log(err));
        }
        Ok(decision)
    }

    /// Polls completion of the oldest in-flight WAL append.
    pub fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.wal.poll_append()
    }

    /// Read-only access to the underlying [`Wal`].
    #[inline]
    pub fn inner(&self) -> &Wal {
        &self.wal
    }

    /// Mutable access to the underlying [`Wal`].
    #[inline]
    pub fn inner_mut(&mut self) -> &mut Wal {
        &mut self.wal
    }

    /// Unwraps and returns the underlying [`Wal`].
    #[inline]
    pub fn into_inner(self) -> Wal {
        self.wal
    }

    /// Returns the shared [`StorageWatermarkMonitor`].
    #[inline]
    pub fn monitor(&self) -> &Arc<StorageWatermarkMonitor> {
        &self.monitor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_io::SimClock;

    #[test]
    fn config_validation_rejects_invalid_thresholds_and_zero_capacity() {
        assert_eq!(
            StorageWatermarkConfig::new(0).validate(),
            Err(WatermarkConfigError::ZeroTotalBytes)
        );
        assert_eq!(
            StorageWatermarkConfig::new(1000)
                .with_thresholds(0, 90)
                .validate(),
            Err(WatermarkConfigError::InvalidThresholds {
                warn_pct: 0,
                shed_pct: 90,
            })
        );
        assert_eq!(
            StorageWatermarkConfig::new(1000)
                .with_thresholds(90, 90)
                .validate(),
            Err(WatermarkConfigError::InvalidThresholds {
                warn_pct: 90,
                shed_pct: 90,
            })
        );
        assert_eq!(
            StorageWatermarkConfig::new(1000)
                .with_thresholds(80, 101)
                .validate(),
            Err(WatermarkConfigError::InvalidThresholds {
                warn_pct: 80,
                shed_pct: 101,
            })
        );
        let ok = StorageWatermarkConfig::new(10_000);
        assert!(ok.validate().is_ok());
        assert_eq!(ok.warn_bytes(), 8_000);
        assert_eq!(ok.shed_bytes(), 9_000);
        assert_eq!(ok.critical_headroom_bytes(), 1_000);
    }

    #[test]
    fn hysteresis_prevents_oscillation_spam_around_80_and_90_percent() {
        let cfg = StorageWatermarkConfig::new(1_000);
        let monitor = StorageWatermarkMonitor::new(cfg).unwrap();
        let events = Arc::new(Mutex::new(Vec::<StorageWatermarkEvent>::new()));
        let sink = Arc::clone(&events);
        monitor.add_listener(Arc::new(CallbackWatermarkListener(move |ev| {
            sink.lock().unwrap().push(ev);
        })));

        assert_eq!(monitor.evaluate(790), None);
        assert_eq!(monitor.level(), StorageWatermarkLevel::Normal);

        // Cross 80% -> Warn.
        let ev = monitor.evaluate(800).expect("Normal -> Warn");
        assert_eq!(ev.previous, StorageWatermarkLevel::Normal);
        assert_eq!(ev.current, StorageWatermarkLevel::Warn);
        assert_eq!(ev.usage_pct, 80);

        // Oscillating inside [78%, 89%] emits zero additional events.
        for used in [795, 780, 810, 785, 899, 780] {
            assert_eq!(monitor.evaluate(used), None, "used={used}");
            assert_eq!(monitor.level(), StorageWatermarkLevel::Warn);
        }

        // Drop below 78% (80% - 2% hysteresis) -> Normal.
        let ev = monitor.evaluate(779).expect("Warn -> Normal");
        assert_eq!(ev.previous, StorageWatermarkLevel::Warn);
        assert_eq!(ev.current, StorageWatermarkLevel::Normal);

        // Jump to 90% -> Shed.
        let ev = monitor.evaluate(900).expect("Normal -> Shed");
        assert_eq!(ev.previous, StorageWatermarkLevel::Normal);
        assert_eq!(ev.current, StorageWatermarkLevel::Shed);

        // Oscillating inside [88%, 100%] stays in Shed with zero extra events.
        for used in [895, 880, 910, 885, 950] {
            assert_eq!(monitor.evaluate(used), None, "used={used}");
            assert_eq!(monitor.level(), StorageWatermarkLevel::Shed);
        }

        // Non-critical sheds while critical stays alive at >= 90%.
        let shed = monitor
            .check_write(WritePriority::NonCritical, 10)
            .expect_err("non-critical sheds at >= 90%");
        assert_eq!(shed.shed_pct, 90);
        assert_eq!(
            monitor.check_write(WritePriority::Critical, 10).unwrap(),
            WatermarkDecision::EvictAndAllow
        );

        // Drop below 88% (90% - 2%) -> Warn.
        let ev = monitor.evaluate(879).expect("Shed -> Warn");
        assert_eq!(ev.previous, StorageWatermarkLevel::Shed);
        assert_eq!(ev.current, StorageWatermarkLevel::Warn);

        // Recorded listener count matches exact 4 transitions.
        assert_eq!(events.lock().unwrap().len(), 4);
    }

    #[test]
    fn sim_disk_and_path_usage_sources_report_occupancy() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(42, clock);
        disk.set_room(Some(100_000));
        let usage = SimDiskUsage::from_disk_capacity(disk.clone()).expect("finite capacity");
        assert_eq!(usage.total_bytes(), 100_000);
        assert_eq!(usage.sample().unwrap().used_bytes, 0);

        let dir = disk.dir("data");
        let mut f = dir.create("a.bin").unwrap();
        f.write_at(0, &[7u8; 4096]).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();
        assert_eq!(usage.sample().unwrap().used_bytes, 4096);

        let path_usage = PathDiskUsage::new(std::env::temp_dir(), u64::MAX / 2);
        let free = path_usage.free_bytes().unwrap();
        assert!(free > 0);
        let sample = path_usage.sample().unwrap();
        assert_eq!(sample.total_bytes, u64::MAX / 2);
    }

    #[test]
    fn config_validation_rejects_hysteresis_not_below_warn() {
        assert_eq!(
            StorageWatermarkConfig::new(1000)
                .with_thresholds(10, 90)
                .with_hysteresis_pct(10)
                .validate(),
            Err(WatermarkConfigError::InvalidHysteresis {
                hysteresis_pct: 10,
                warn_pct: 10,
            })
        );
        assert_eq!(
            StorageWatermarkConfig::new(1000)
                .with_thresholds(10, 90)
                .with_hysteresis_pct(15)
                .validate(),
            Err(WatermarkConfigError::InvalidHysteresis {
                hysteresis_pct: 15,
                warn_pct: 10,
            })
        );
    }

    #[test]
    fn probe_errors_preserve_state_avoid_redundant_poll_and_dispatch_listener_off_thread() {
        use std::sync::atomic::AtomicBool;
        use zr_io::Dir;

        struct FlakySource {
            fail: AtomicBool,
            used: AtomicU64,
            total: u64,
            calls: AtomicU64,
        }

        impl DiskUsageSource for FlakySource {
            fn sample(&self) -> io::Result<DiskSpaceSample> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                if self.fail.load(Ordering::Acquire) {
                    return Err(io::Error::other("injected statfs failure"));
                }
                Ok(DiskSpaceSample {
                    used_bytes: self.used.load(Ordering::Acquire),
                    total_bytes: self.total,
                })
            }
        }

        let source = Arc::new(FlakySource {
            fail: AtomicBool::new(false),
            used: AtomicU64::new(850),
            total: 1_000,
            calls: AtomicU64::new(0),
        });
        let monitor = Arc::new(
            StorageWatermarkMonitor::with_source(
                StorageWatermarkConfig::new(1_000),
                source.clone(),
            )
            .unwrap(),
        );

        let caller_tid = thread::current().id();
        let observed = Arc::new(Mutex::new(Vec::<(
            thread::ThreadId,
            Option<String>,
            StorageWatermarkLevel,
        )>::new()));
        let observed_ref = Arc::clone(&observed);
        monitor.add_listener(Arc::new(CallbackWatermarkListener::new(
            move |ev: StorageWatermarkEvent| {
                observed_ref.lock().unwrap().push((
                    thread::current().id(),
                    thread::current().name().map(str::to_owned),
                    ev.current,
                ));
            },
        )));

        let clock = SimClock::new(0);
        let disk = SimDisk::new(91, clock.clone());
        let dir: Arc<dyn Dir> = disk.dir("wal");
        let wal = Wal::open(
            dir,
            crate::WalConfig {
                segment_size: 4096,
                ..crate::WalConfig::default()
            },
        )
        .unwrap();
        let mut wwal = WatermarkedWal::new(wal, Arc::clone(&monitor));

        let mut recs = Records::new();
        recs.push(&[1u8; 16]);
        let calls_before = source.calls.load(Ordering::Relaxed);
        wwal.begin_append_with_priority(WritePriority::NonCritical, &recs)
            .unwrap();
        assert_eq!(source.calls.load(Ordering::Relaxed), calls_before + 1);
        loop {
            if let Some(res) = wwal.poll_append() {
                res.unwrap();
                break;
            }
            clock.advance(25_000);
        }
        // poll_append must not issue a redundant second source poll.
        assert_eq!(source.calls.load(Ordering::Relaxed), calls_before + 1);

        // Transition to Shed, then inject probe errors: state is preserved,
        // Critical passes, NonCritical sheds, and probe_errors increments.
        source.used.store(950, Ordering::Release);
        assert!(monitor.poll_source().unwrap().is_some());
        source.fail.store(true, Ordering::Release);
        assert!(monitor.poll_source_quiet().is_none());
        assert_eq!(monitor.probe_errors(), 1);
        assert_eq!(monitor.stats().probe_errors, 1);
        assert_eq!(monitor.level(), StorageWatermarkLevel::Shed);

        assert!(matches!(
            wwal.begin_append_with_priority(WritePriority::NonCritical, &recs),
            Err(WatermarkedWalError::Shed(_))
        ));
        assert_eq!(monitor.probe_errors(), 2);
        wwal.begin_append_with_priority(WritePriority::Critical, &recs)
            .unwrap();
        loop {
            if let Some(res) = wwal.poll_append() {
                res.unwrap();
                break;
            }
            clock.advance(25_000);
        }
        assert_eq!(monitor.probe_errors(), 3);

        // Dropping WatermarkedWal joins the lazy "zr-wal-wm" thread so the
        // Warn transition event dispatched by begin_append has completed.
        drop(wwal);
        let events = observed.lock().unwrap();
        assert!(events.iter().any(|(tid, name, lvl)| {
            *tid != caller_tid
                && name.as_deref() == Some("zr-wal-wm")
                && *lvl == StorageWatermarkLevel::Warn
        }));
    }

    #[test]
    fn path_disk_usage_reports_fs_and_directory_quota_and_caches_samples() {
        let fs_probe = PathDiskUsage::from_filesystem(std::env::temp_dir()).unwrap();
        let fs_sample = fs_probe.sample().unwrap();
        assert!(fs_sample.total_bytes > 0);
        assert!(fs_sample.used_bytes <= fs_sample.total_bytes);

        let dir = std::env::temp_dir().join(format!(
            "zr-wm-quota-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let payload = vec![0x55u8; 8192];
        fs::write(dir.join("data.bin"), &payload).unwrap();

        let quota = 1 << 40;
        let quota_probe = PathDiskUsage::for_directory_quota(&dir, quota)
            .with_sample_ttl(Duration::from_secs(60));
        let first = quota_probe.sample().unwrap();
        assert_eq!(first.total_bytes, quota);
        assert!(first.used_bytes >= payload.len() as u64);

        // Within TTL, cached sample is returned even after adding more bytes.
        fs::write(dir.join("more.bin"), &payload).unwrap();
        let cached = quota_probe.sample().unwrap();
        assert_eq!(cached.used_bytes, first.used_bytes);

        // With TTL disabled, the fresh sample reflects the new file.
        let uncached_probe =
            PathDiskUsage::for_directory_quota(&dir, quota).with_sample_ttl(Duration::ZERO);
        let fresh = uncached_probe.sample().unwrap();
        assert!(fresh.used_bytes >= first.used_bytes + payload.len() as u64);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_non_critical_admissions_respect_shed_limit_via_cas() {
        use std::sync::Barrier;

        let cfg = StorageWatermarkConfig::new(1_000);
        let monitor = Arc::new(StorageWatermarkMonitor::new(cfg).unwrap());
        let barrier = Arc::new(Barrier::new(16));
        let admitted = Arc::new(AtomicU64::new(0));
        let shed = Arc::new(AtomicU64::new(0));

        thread::scope(|scope| {
            for _ in 0..16 {
                let monitor = Arc::clone(&monitor);
                let barrier = Arc::clone(&barrier);
                let admitted = Arc::clone(&admitted);
                let shed = Arc::clone(&shed);
                scope.spawn(move || {
                    barrier.wait();
                    match monitor.check_write(WritePriority::NonCritical, 100) {
                        Ok(_) => {
                            admitted.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            shed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });

        assert_eq!(admitted.load(Ordering::Relaxed), 8);
        assert_eq!(shed.load(Ordering::Relaxed), 8);
        assert_eq!(monitor.admitted_since_sample(), 800);
        assert_eq!(
            monitor.decide_write(WritePriority::NonCritical, 100),
            WatermarkDecision::ShedNonCritical
        );
        assert_eq!(
            monitor.decide_write(WritePriority::Critical, 100),
            WatermarkDecision::EvictAndAllow
        );

        monitor.release_admitted(200);
        assert_eq!(monitor.admitted_since_sample(), 600);
        assert_eq!(monitor.evaluate(100), None);
        assert_eq!(monitor.admitted_since_sample(), 0);
    }
}
