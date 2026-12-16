//! Device bandwidth measurement, background rate runs, per-thread time breakdown,
//! 60-second counted windows, hourly lowered rate `L`, and health warnings.

use std::collections::VecDeque;
use std::io;

use zr_core::Nanos;
use zr_io::{Clock, Dir};

use crate::listing::{self, DeviceRecord, RateSource};
use crate::merge::{default_merge_threads, default_merge_write_rate};
use crate::run::{self, Reads};
use crate::scrub::Scrubber;

/// File name of the per-device rate record in the device's root store directory.
pub const DEVICE_RECORD_NAME: &str = "device";

/// Temporary file name used for atomic replacement of the device rate record.
const DEVICE_RECORD_TEMP: &str = "device.tmp";

/// Temporary ring file used during format or background rate measurement.
pub const MEASURE_TEMP_NAME: &str = "measure.tmp";

/// Maximum provisional device rate assigned by quick format or missing-record recovery (1 GB/s).
pub const PROVISIONAL_RATE_CAP_BPS: u64 = 1_000_000_000;

/// Duration of one sustained-rate evaluation window (60 s).
pub const RATE_WINDOW_NS: Nanos = 60_000_000_000;

/// Minimum interval between hourly `L` evaluations (1 hour).
pub const LOWERED_EVAL_INTERVAL_NS: Nanos = 3_600_000_000_000;

/// Rolling lookback for hourly `L` computation (6 hours).
pub const LOWERED_HISTORY_NS: Nanos = 6 * 3_600_000_000_000;

/// Minimum number of counted windows inside 6 hours required before lowering `L`.
pub const LOWERED_MIN_WINDOWS: usize = 30;

/// Rolling lookback for the `device_rate_low` warning (24 hours).
pub const DAY_HISTORY_NS: Nanos = 24 * 3_600_000_000_000;

/// Continuous quiet duration required before starting the background rate run (60 s).
pub const QUIET_BEFORE_BG_RUN_NS: Nanos = 60_000_000_000;

/// Maximum log write rate still considered quiet for starting the background run (1 MB/s).
pub const QUIET_LOG_RATE_MAX_BPS: u64 = 1_000_000;

/// Maximum bytes kept in flight by the background measurement run (8 MiB).
pub const BG_RUN_MAX_IN_FLIGHT_BYTES: usize = 8 << 20;

/// Default full measurement duration at format or in the background (10 minutes).
pub const FULL_RUN_DURATION_MS: u32 = 10 * 60 * 1_000;

/// Default window length for the full measurement run (60 s).
pub const FULL_RUN_WINDOW_MS: u32 = 60 * 1_000;

/// Default maximum ring size for the full measurement run (64 GiB).
pub const FULL_RUN_RING_MAX_BYTES: u64 = 64 << 30;

/// Default short measurement duration under quick format (10 s).
pub const QUICK_RUN_DURATION_MS: u32 = 10 * 1_000;

/// Default window length for the short measurement run (2 s).
pub const QUICK_RUN_WINDOW_MS: u32 = 2 * 1_000;

/// Default maximum ring size for the short measurement run (4 GiB).
pub const QUICK_RUN_RING_MAX_BYTES: u64 = 4 << 30;

/// Default ceiling on combined core, pace, and merge-bound wait share (10% = 1,000 bps).
pub const DEFAULT_MAX_WAIT_SHARE_BPS: u32 = 1_000;

/// Default floor on time spent waiting on the device (10% = 1,000 bps).
pub const DEFAULT_MIN_DEVICE_SHARE_BPS: u32 = 1_000;

/// Standard fresh-view hold window in seconds used to size `view_pool_bytes` (30 s).
pub const VIEW_HOLD_SECONDS: u64 = 30;

/// Exact byte size of a `ZRSS`-framed device record (`32 + 60 = 92` bytes).
const DEVICE_RECORD_FILE_LEN: usize = listing::FILE_HEADER + listing::DEVICE_RECORD_LEN;

/// Upper bound on consecutive measurement chunks with zero clock progress before aborting.
const MAX_STALLED_CLOCK_CHUNKS: u32 = 10_000;

/// Per-second ring write rate used to size the default cumulative background measurement write cap
/// when [`MeasureConfig::max_background_bytes`] is `None` (5 GB/s of writes, corresponding to
/// 15 GB/s of 3x `io_bytes` — enough for two full 10-minute attempts at 6 GB/s `B` with headroom).
const DEFAULT_BG_MAX_WRITE_RATE_BPS: u64 = 5_000_000_000;

fn default_background_cap_bytes(config: &MeasureConfig) -> u64 {
    let ring_floor = config.ring_bytes.saturating_mul(2);
    let duration_budget = u128::from(config.duration_ms)
        .saturating_mul(u128::from(DEFAULT_BG_MAX_WRITE_RATE_BPS))
        / 1_000;
    let duration_cap = u64::try_from(duration_budget).unwrap_or(u64::MAX);
    ring_floor.max(duration_cap)
}

/// Default per-device `view_pool_bytes`: 30 seconds at the merge write pace (`min(B, L) / 2`),
/// giving about 14.0 GiB per GB/s (`15_000_000_000` bytes at 1 GB/s, `45_000_000_000` at 3 GB/s,
/// `90_000_000_000` at 6 GB/s).
pub fn default_view_pool_bytes(effective_rate_bps: u64) -> u64 {
    if effective_rate_bps == 0 {
        return 0;
    }
    VIEW_HOLD_SECONDS.saturating_mul(default_merge_write_rate(effective_rate_bps))
}

/// Returns `min(B, L)` for `record` (`record.rate` when `L` is unset).
pub fn effective_device_rate(record: &DeviceRecord) -> u64 {
    if record.lowered > 0 {
        record.rate.min(record.lowered)
    } else {
        record.rate
    }
}

/// Scheduler counters parsed from Linux `/proc/thread-self/schedstat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadSchedStat {
    /// Total time executed on CPU, in nanoseconds.
    pub cpu_ns: u64,
    /// Total time waiting runnable in the run queue (waiting for a core), in nanoseconds.
    pub runqueue_wait_ns: u64,
    /// Number of timeslices executed on this CPU.
    pub timeslices: u64,
}

/// Parses the three whitespace-separated `u64` counters of a Linux `schedstat` line.
pub fn parse_schedstat(text: &str) -> Option<ThreadSchedStat> {
    let mut parts = text.split_whitespace();
    let cpu_ns = parts.next()?.parse::<u64>().ok()?;
    let runqueue_wait_ns = parts.next()?.parse::<u64>().ok()?;
    let timeslices = parts.next()?.parse::<u64>().ok()?;
    Some(ThreadSchedStat {
        cpu_ns,
        runqueue_wait_ns,
        timeslices,
    })
}

/// Reads the calling thread's scheduler counters from `/proc/thread-self/schedstat` on Linux.
/// Returns `None` on other platforms or if `/proc` is unavailable.
#[cfg(target_os = "linux")]
pub fn read_thread_schedstat() -> Option<ThreadSchedStat> {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    parse_schedstat(&text)
}

/// Reads the calling thread's scheduler counters; returns `None` outside Linux.
#[cfg(not(target_os = "linux"))]
pub fn read_thread_schedstat() -> Option<ThreadSchedStat> {
    None
}

/// Breakdown of a merge thread's (or pool's summed) time during piece execution and waits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadTimeSplit {
    /// Waiting for a read or write of a piece to complete on the device.
    pub on_device_ns: u64,
    /// Runnable and waiting for a CPU core (`/proc/thread-self/schedstat` on Linux).
    pub on_core_ns: u64,
    /// Held by the merge write pace (`merge_write_rate`).
    pub on_pace_ns: u64,
    /// Held by the merge window bound or the held-output bytes bound.
    pub on_bounds_ns: u64,
    /// Remainder of time actively computing a piece.
    pub computing_ns: u64,
}

impl ThreadTimeSplit {
    /// Total accounted nanoseconds across all five buckets.
    pub fn total_ns(&self) -> u64 {
        self.on_device_ns
            .saturating_add(self.on_core_ns)
            .saturating_add(self.on_pace_ns)
            .saturating_add(self.on_bounds_ns)
            .saturating_add(self.computing_ns)
    }

    /// Combined wait time on a core, the write pace, and the piece scheduling bounds.
    pub fn wait_non_device_ns(&self) -> u64 {
        self.on_core_ns
            .saturating_add(self.on_pace_ns)
            .saturating_add(self.on_bounds_ns)
    }

    /// Accounted time spent outside device I/O (computing plus non-device waits).
    pub fn non_device_ns(&self) -> u64 {
        self.wait_non_device_ns().saturating_add(self.computing_ns)
    }

    /// Whether this breakdown carries a real merge-thread split (non-zero total
    /// time with non-zero non-device time rather than lumping wall time into
    /// `on_device_ns` alone).
    pub fn has_thread_split(&self) -> bool {
        self.total_ns() > 0 && self.non_device_ns() > 0
    }

    /// Accumulates `other` into `self` using saturating addition.
    pub fn add(&mut self, other: ThreadTimeSplit) {
        self.on_device_ns = self.on_device_ns.saturating_add(other.on_device_ns);
        self.on_core_ns = self.on_core_ns.saturating_add(other.on_core_ns);
        self.on_pace_ns = self.on_pace_ns.saturating_add(other.on_pace_ns);
        self.on_bounds_ns = self.on_bounds_ns.saturating_add(other.on_bounds_ns);
        self.computing_ns = self.computing_ns.saturating_add(other.computing_ns);
    }
}

/// Policy governing whether a provisional rate triggers the background full measurement run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceMeasureMode {
    /// Start the full run automatically once the device is quiet for 60 seconds.
    #[default]
    Background,
    /// Run the full measurement only when invoked by an operator command.
    Command,
    /// Keep the provisional rate without running background measurement.
    Never,
}

/// Reason a device opened without a valid persisted rate record (`device_record_missing`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceRecordMissing {
    /// No `device` file was found in the device directory.
    Absent,
    /// The `device` file existed but failed its framing, checksum, or field checks.
    Invalid(String),
}

/// Outcome of loading or recovering a store device's rate record at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedDeviceRecord {
    /// Active record now persisted on disk.
    pub record: DeviceRecord,
    /// Populated when the previous record was absent or corrupt and recovery fell back to a
    /// provisional rate (`<= 1 GB/s`, `L` unset, `background_bytes = 0`).
    pub missing: Option<DeviceRecordMissing>,
}

/// Atomically persists `record` as `device` in `dir`, reading it back whole before renaming.
pub fn write_device_record(dir: &dyn Dir, record: &DeviceRecord, reads: Reads) -> io::Result<()> {
    let payload = record
        .encode()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let framed = listing::file_bytes(0, &payload);
    if dir.exists(DEVICE_RECORD_TEMP)? {
        dir.remove(DEVICE_RECORD_TEMP)?;
    }
    let mut file = dir.create(DEVICE_RECORD_TEMP)?;
    let write_res = file.write_at(0, &framed).and_then(|()| file.sync());
    drop(file);
    if let Err(err) = write_res {
        let _ = dir.remove(DEVICE_RECORD_TEMP);
        return Err(err);
    }
    let check_res = (|| -> io::Result<()> {
        let rf = dir.open(DEVICE_RECORD_TEMP)?;
        if rf.len()? != framed.len() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "device record read-back length mismatch",
            ));
        }
        let mut back = vec![0u8; framed.len()];
        run::read_exact(&*rf, 0, &mut back, reads)?;
        if back != framed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "device record read-back bytes differ from written bytes",
            ));
        }
        let (_, back_payload) = listing::read_file(&back)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let decoded = DeviceRecord::decode(back_payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if decoded != *record {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "device record decoded value mismatch after read-back",
            ));
        }
        Ok(())
    })();
    if let Err(err) = check_res {
        let _ = dir.remove(DEVICE_RECORD_TEMP);
        return Err(err);
    }
    if let Err(err) = dir.rename(DEVICE_RECORD_TEMP, DEVICE_RECORD_NAME) {
        let _ = dir.remove(DEVICE_RECORD_TEMP);
        return Err(err);
    }
    dir.sync()
}

/// Reads and verifies the `device` record from `dir`.
pub fn read_device_record(dir: &dyn Dir, reads: Reads) -> io::Result<DeviceRecord> {
    let file = dir.open(DEVICE_RECORD_NAME)?;
    let len = file.len()?;
    if len != DEVICE_RECORD_FILE_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("device record has length {len}, expected {DEVICE_RECORD_FILE_LEN}"),
        ));
    }
    let mut buf = vec![0u8; DEVICE_RECORD_FILE_LEN];
    run::read_exact(&*file, 0, &mut buf, reads)?;
    let (_, payload) = listing::read_file(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    DeviceRecord::decode(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// Loads the `device` record on startup, applying `stated_rate` when configured or falling back
/// to a provisional `<= 1 GB/s` record if the file is missing or corrupt.
///
/// A missing or corrupt device record never causes open to fail: a new provisional record with
/// `L` unset and `background_bytes = 0` is written immediately so the next start finds it, and
/// `LoadedDeviceRecord::missing` carries the health warning reason.
pub fn load_or_recover_device_record(
    dir: &dyn Dir,
    stated_rate: Option<u64>,
    wall_ms: u64,
    reads: Reads,
) -> io::Result<LoadedDeviceRecord> {
    if let Some(rate) = stated_rate {
        let rate = rate.max(1);
        if let Ok(existing) = read_device_record(dir, reads)
            && existing.source == RateSource::Stated
            && !existing.provisional
            && existing.rate == rate
        {
            return Ok(LoadedDeviceRecord {
                record: existing,
                missing: None,
            });
        }
        let record = DeviceRecord {
            rate,
            source: RateSource::Stated,
            found_ms: wall_ms,
            provisional: false,
            background_bytes: 0,
            lowered: 0,
            lowered_ms: 0,
        };
        write_device_record(dir, &record, reads)?;
        return Ok(LoadedDeviceRecord {
            record,
            missing: None,
        });
    }

    match read_device_record(dir, reads) {
        Ok(record) => Ok(LoadedDeviceRecord {
            record,
            missing: None,
        }),
        Err(err) => {
            let reason = if err.kind() == io::ErrorKind::NotFound {
                DeviceRecordMissing::Absent
            } else {
                DeviceRecordMissing::Invalid(err.to_string())
            };
            let record = DeviceRecord {
                rate: PROVISIONAL_RATE_CAP_BPS,
                source: RateSource::Measured {
                    window_ms: QUICK_RUN_WINDOW_MS,
                    run_ms: QUICK_RUN_DURATION_MS,
                },
                found_ms: wall_ms,
                provisional: true,
                background_bytes: 0,
                lowered: 0,
                lowered_ms: 0,
            };
            write_device_record(dir, &record, reads)?;
            Ok(LoadedDeviceRecord {
                record,
                missing: Some(reason),
            })
        }
    }
}

/// Whether `device_rate_binds` was triggered under a stated `B` or a lowered `L`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateBindCause {
    /// Operator stated `device_rate` below what the device can sustain.
    Stated {
        /// Stated device rate `B` in bytes per second.
        rate_bps: u64,
    },
    /// Rate was lowered to `L < B` on earlier slow windows and the pace now binds.
    Lowered {
        /// Base device rate `B` in bytes per second.
        rate_bps: u64,
        /// Lowered rate `L` in bytes per second.
        lowered_bps: u64,
        /// Unix epoch timestamp in milliseconds when `L` was recorded.
        lowered_ms: u64,
    },
}

/// Warning `device_rate_binds`: merge threads waited on the pace alone for at least half of a
/// backlogged window under a stated `B` or a lowered `L < B`. Moves neither `B` nor `L`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRateBindsWarning {
    /// Whether the binding rate came from a stated `B` or a lowered `L`.
    pub cause: RateBindCause,
    /// Peak runs owed observed in the window.
    pub runs_owed: u64,
    /// Commands refused while the window ran.
    pub commands_refused: u64,
}

/// Warning `device_rate_provisional_binds`: merge threads waited on the pace or on their number
/// for at least half of a backlogged window under a provisional `B` (with `L` not below it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvisionalRateBindsWarning {
    /// Provisional rate `B` in bytes per second.
    pub rate_bps: u64,
    /// Peak runs owed observed in the window.
    pub runs_owed: u64,
    /// Commands refused while the window ran.
    pub commands_refused: u64,
    /// True if threads waited on the merge write pace for at least half the window.
    pub waited_on_pace: bool,
    /// True if a piece waited for a thread while threads spent less than the floor on the device.
    pub waited_on_threads: bool,
}

/// Warning `device_rate_low`: the day's least counted window fell below `0.8 * min(B, L)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRateLowWarning {
    /// Minimum counted window rate over the last 24 hours, in bytes per second.
    pub lowest_window_bps: u64,
    /// Current `min(B, L)` in bytes per second.
    pub effective_rate_bps: u64,
}

/// Classification of one 60-second window submitted to [`DeviceRateMonitor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowVerdict {
    /// Device was not backlogged (`runs_owed <= 2`) or duration was zero.
    NotBacklogged,
    /// Voided because a view-change hold or background rate run occurred in the window.
    VoidHoldOrBackground,
    /// Voided because loader reads exceeded one fifth of the window's device bytes.
    VoidMixedLoaders,
    /// Voided because merge threads recorded zero accounted time or lacked a real thread-time split.
    VoidNoThreadTime,
    /// Voided because combined core, pace, and scheduling-bound wait exceeded the ceiling (10%).
    VoidWaitShareExceeded,
    /// Voided because time on the device fell below the floor (10%), indicating thread count bound.
    VoidDeviceShareTooLow,
    /// Window counted toward both the 6-hour `L` set and the 24-hour `device_rate_low` check.
    Counted {
        /// Achieved whole-device throughput in bytes per second.
        rate_bps: u64,
    },
}

/// Completed 60-second observation of all users of one store device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateWindowSample {
    /// Monotonic end timestamp of the window, in nanoseconds.
    pub end_ns: Nanos,
    /// Wall-clock timestamp of the window end, in milliseconds since the Unix epoch.
    pub wall_ms: u64,
    /// Window duration in nanoseconds (typically [`RATE_WINDOW_NS`] = 60 s).
    pub duration_ns: Nanos,
    /// Total bytes moved on the device (reads and writes: merges, flushes, read-backs, loaders,
    /// scrub, and shared log).
    pub bytes_moved: u64,
    /// Bytes read by loaders during this window (used when mixed-window voiding is enabled).
    pub loader_read_bytes: u64,
    /// Whether the device scrub ran during this window. Scrub windows still count.
    pub scrub_active: bool,
    /// Whether a view-change hold overlapped this window (voids the window).
    pub hold_occurred: bool,
    /// Whether a background rate measurement overlapped this window (voids the window).
    pub background_run_occurred: bool,
    /// Whether any partition on this device had more than 2 runs owed.
    pub backlogged: bool,
    /// Highest runs owed on any partition sharing this device during the window.
    pub runs_owed: u64,
    /// Commands refused on this device during the window.
    pub commands_refused: u64,
    /// Summed per-thread time breakdown across merge threads on this device.
    pub thread_time: ThreadTimeSplit,
    /// Wall nanoseconds during which an eligible piece waited with every merge thread busy.
    pub piece_waiting_ns: u64,
}

/// Output of recording one window in [`DeviceRateMonitor::record_window`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateUpdate {
    /// How the window itself was classified.
    pub verdict: WindowVerdict,
    /// True when `L` moved downward during this call (caller should persist the record and apply
    /// the new write pace and thread count).
    pub lowered_changed: bool,
    /// Current effective rate `min(B, L)` in bytes per second.
    pub effective_rate_bps: u64,
    /// Current target merge thread count (respecting any explicit override).
    pub target_threads: usize,
    /// Current default merge write pace (`min(B, L) / 2`) in bytes per second.
    pub write_rate_bps: u64,
    /// Current default `view_pool_bytes` (`30 s * pace`, ~14.0 GiB per GB/s).
    pub view_pool_bytes: u64,
}

/// Sans-IO controller for a store device's rate `B`, hourly lowered rate `L`, default thread count,
/// write pace, view pool sizing, and binding/low-rate health warnings.
#[derive(Clone, Debug)]
pub struct DeviceRateMonitor {
    record: DeviceRecord,
    missing: Option<DeviceRecordMissing>,
    explicit_merge_threads: Option<usize>,
    max_wait_share_bps: u32,
    min_device_share_bps: u32,
    void_mixed_loader_windows: bool,
    last_eval_ns: Option<Nanos>,
    windows_6h: VecDeque<(Nanos, u64)>,
    windows_24h: VecDeque<(Nanos, u64)>,
    device_windows_mixed: u64,
    rate_binds: Option<DeviceRateBindsWarning>,
    provisional_binds: Option<ProvisionalRateBindsWarning>,
    rate_low: Option<DeviceRateLowWarning>,
}

impl DeviceRateMonitor {
    /// Creates a monitor initialized from `loaded` and monotonic clock start `start_ns`.
    pub fn new(loaded: LoadedDeviceRecord, start_ns: Nanos) -> DeviceRateMonitor {
        DeviceRateMonitor {
            record: loaded.record,
            missing: loaded.missing,
            explicit_merge_threads: None,
            max_wait_share_bps: DEFAULT_MAX_WAIT_SHARE_BPS,
            min_device_share_bps: DEFAULT_MIN_DEVICE_SHARE_BPS,
            void_mixed_loader_windows: false,
            last_eval_ns: Some(start_ns),
            windows_6h: VecDeque::new(),
            windows_24h: VecDeque::new(),
            device_windows_mixed: 0,
            rate_binds: None,
            provisional_binds: None,
            rate_low: None,
        }
    }

    /// Sets an explicit operator `merge_threads` override; when set, lowering `L` moves the write
    /// pace and view pool without changing the explicit thread count.
    pub fn set_explicit_merge_threads(&mut self, threads: Option<usize>) {
        self.explicit_merge_threads = threads.map(|t| t.max(1));
    }

    /// Configures the floor of time spent on the device (in basis points, default `1_000` = 10%).
    pub fn set_min_device_share_bps(&mut self, bps: u32) {
        self.min_device_share_bps = bps.min(10_000);
    }

    /// Configures the ceiling on combined non-device wait share (in basis points, default `1_000`).
    pub fn set_max_wait_share_bps(&mut self, bps: u32) {
        self.max_wait_share_bps = bps.min(10_000);
    }

    /// Enables or disables voiding loader-heavy windows (`loader_read_bytes > 20%` of device bytes),
    /// counted in `device_windows_mixed`.
    pub fn set_void_mixed_loader_windows(&mut self, enabled: bool) {
        self.void_mixed_loader_windows = enabled;
    }

    /// Current persisted/in-memory [`DeviceRecord`].
    pub fn record(&self) -> &DeviceRecord {
        &self.record
    }

    /// Mutable access to the underlying [`DeviceRecord`] (for example when stepping
    /// [`BackgroundMeasure`]).
    pub fn record_mut(&mut self) -> &mut DeviceRecord {
        &mut self.record
    }

    /// Current effective rate `min(B, L)` in bytes per second.
    pub fn effective_rate_bps(&self) -> u64 {
        effective_device_rate(&self.record)
    }

    /// Active target merge thread count (explicit override or default from `min(B, L)`).
    pub fn target_threads(&self) -> usize {
        self.explicit_merge_threads
            .unwrap_or_else(|| default_merge_threads(self.effective_rate_bps()))
    }

    /// Default merge write pace (`min(B, L) / 2`) in bytes per second.
    pub fn write_rate_bps(&self) -> u64 {
        default_merge_write_rate(self.effective_rate_bps())
    }

    /// Default `view_pool_bytes` (`30 s * pace`, ~14.0 GiB per GB/s of `min(B, L)`).
    pub fn view_pool_bytes(&self) -> u64 {
        default_view_pool_bytes(self.effective_rate_bps())
    }

    /// Active `device_record_missing` health warning, if opened without a valid record.
    pub fn device_record_missing(&self) -> Option<&DeviceRecordMissing> {
        self.missing.as_ref()
    }

    /// Active `device_rate_binds` health warning (stated `B` or lowered `L < B`, pace alone).
    pub fn device_rate_binds(&self) -> Option<DeviceRateBindsWarning> {
        self.rate_binds
    }

    /// Active `device_rate_provisional_binds` health warning (provisional `B`, pace or count).
    pub fn device_rate_provisional_binds(&self) -> Option<ProvisionalRateBindsWarning> {
        self.provisional_binds
    }

    /// Active `device_rate_low` health warning (24h least counted window `< 0.8 * min(B, L)`).
    pub fn device_rate_low(&self) -> Option<DeviceRateLowWarning> {
        self.rate_low
    }

    /// Count of backlogged windows voided because loader reads exceeded one fifth of bytes moved.
    pub fn device_windows_mixed(&self) -> u64 {
        self.device_windows_mixed
    }

    /// Number of counted windows currently retained inside the 6-hour rolling set.
    pub fn counted_windows_6h(&self) -> usize {
        self.windows_6h.len()
    }

    /// Replaces `B` with an operator-stated rate and resets `L` and provisional warnings.
    pub fn apply_stated_rate(&mut self, rate_bps: u64, wall_ms: u64) {
        self.record = DeviceRecord {
            rate: rate_bps.max(1),
            source: RateSource::Stated,
            found_ms: wall_ms,
            provisional: false,
            background_bytes: 0,
            lowered: 0,
            lowered_ms: 0,
        };
        self.missing = None;
        self.provisional_binds = None;
        self.rate_binds = None;
        self.windows_6h.clear();
        self.windows_24h.clear();
        self.rate_low = None;
    }

    /// Applies a completed full measurement run, resetting `B`, clearing `provisional` and `L`.
    /// When `from_background` is true, refuses to lift if the current rate is no longer
    /// provisional (`B` lifts at most once automatically).
    pub fn apply_measured_rate(
        &mut self,
        rate_bps: u64,
        window_ms: u32,
        run_ms: u32,
        wall_ms: u64,
        from_background: bool,
    ) -> bool {
        if from_background && !self.record.provisional {
            return false;
        }
        self.record.rate = rate_bps.max(1);
        self.record.source = RateSource::Measured { window_ms, run_ms };
        self.record.found_ms = wall_ms;
        self.record.provisional = false;
        self.record.lowered = 0;
        self.record.lowered_ms = 0;
        self.missing = None;
        self.provisional_binds = None;
        self.rate_binds = None;
        self.windows_6h.clear();
        self.windows_24h.clear();
        self.rate_low = None;
        true
    }

    /// Processes a completed window, updating counted history, hourly `L`, and health warnings.
    pub fn record_window(&mut self, sample: RateWindowSample) -> RateUpdate {
        self.prune_histories(sample.end_ns);
        let verdict = self.classify(&sample);

        if let WindowVerdict::Counted { rate_bps } = verdict {
            self.windows_6h.push_back((sample.end_ns, rate_bps));
            self.windows_24h.push_back((sample.end_ns, rate_bps));
        }

        let lowered_changed = self.maybe_lower_l(sample.end_ns, sample.wall_ms);
        self.update_bind_warnings(&sample);
        self.update_low_warning();

        RateUpdate {
            verdict,
            lowered_changed,
            effective_rate_bps: self.effective_rate_bps(),
            target_threads: self.target_threads(),
            write_rate_bps: self.write_rate_bps(),
            view_pool_bytes: self.view_pool_bytes(),
        }
    }

    fn prune_histories(&mut self, now_ns: Nanos) {
        let cut_6h = now_ns.saturating_sub(LOWERED_HISTORY_NS);
        while let Some(&(ts, _)) = self.windows_6h.front() {
            if ts < cut_6h {
                self.windows_6h.pop_front();
            } else {
                break;
            }
        }
        let cut_24h = now_ns.saturating_sub(DAY_HISTORY_NS);
        while let Some(&(ts, _)) = self.windows_24h.front() {
            if ts < cut_24h {
                self.windows_24h.pop_front();
            } else {
                break;
            }
        }
    }

    fn classify(&mut self, sample: &RateWindowSample) -> WindowVerdict {
        if !sample.backlogged || sample.duration_ns == 0 {
            return WindowVerdict::NotBacklogged;
        }
        if sample.hold_occurred || sample.background_run_occurred {
            return WindowVerdict::VoidHoldOrBackground;
        }
        if self.void_mixed_loader_windows
            && u128::from(sample.loader_read_bytes).saturating_mul(5)
                > u128::from(sample.bytes_moved)
        {
            self.device_windows_mixed = self.device_windows_mixed.saturating_add(1);
            return WindowVerdict::VoidMixedLoaders;
        }
        let total = u128::from(sample.thread_time.total_ns());
        if total == 0 || !sample.thread_time.has_thread_split() {
            return WindowVerdict::VoidNoThreadTime;
        }
        let wait_non_dev = u128::from(sample.thread_time.wait_non_device_ns());
        if wait_non_dev.saturating_mul(10_000)
            > total.saturating_mul(u128::from(self.max_wait_share_bps))
        {
            return WindowVerdict::VoidWaitShareExceeded;
        }
        let on_dev = u128::from(sample.thread_time.on_device_ns);
        if on_dev.saturating_mul(10_000)
            < total.saturating_mul(u128::from(self.min_device_share_bps))
        {
            return WindowVerdict::VoidDeviceShareTooLow;
        }
        let rate_u128 = u128::from(sample.bytes_moved).saturating_mul(1_000_000_000)
            / u128::from(sample.duration_ns);
        let rate_bps = rate_u128.min(u128::from(u64::MAX)) as u64;
        WindowVerdict::Counted {
            rate_bps: rate_bps.max(1),
        }
    }

    fn maybe_lower_l(&mut self, now_ns: Nanos, wall_ms: u64) -> bool {
        let due = self
            .last_eval_ns
            .is_none_or(|prev| now_ns.saturating_sub(prev) >= LOWERED_EVAL_INTERVAL_NS);
        if !due {
            return false;
        }
        self.last_eval_ns = Some(now_ns);
        if self.windows_6h.len() < LOWERED_MIN_WINDOWS {
            return false;
        }
        let mut rates: Vec<u64> = self.windows_6h.iter().map(|&(_, r)| r).collect();
        rates.sort_unstable();
        // Nearest-rank 10th percentile: with 30 windows index is 2 (requires >= 3 slow windows);
        // with 360 windows index is 35 (requires >= 36 slow windows).
        let idx = rates.len().div_ceil(10).saturating_sub(1);
        let p10 = rates[idx];
        let current = self.effective_rate_bps();
        if p10 > 0 && p10 < current {
            self.record.lowered = p10;
            // `DeviceRecord` requires non-zero `lowered_ms` whenever `lowered > 0`.
            self.record.lowered_ms = wall_ms.max(1);
            return true;
        }
        false
    }

    fn update_bind_warnings(&mut self, sample: &RateWindowSample) {
        // Non-backlogged, held, and background-run windows are not recorded windows, so any
        // prior bind warning intentionally stays latched until a later backlogged window clears
        // it (or a measured rate replaces a provisional B).
        if !sample.backlogged
            || sample.duration_ns == 0
            || sample.hold_occurred
            || sample.background_run_occurred
            || !sample.thread_time.has_thread_split()
        {
            return;
        }
        let total = u128::from(sample.thread_time.total_ns());
        let pace_half =
            total > 0 && u128::from(sample.thread_time.on_pace_ns).saturating_mul(2) >= total;
        let device_below_floor = total > 0
            && u128::from(sample.thread_time.on_device_ns).saturating_mul(10_000)
                < total.saturating_mul(u128::from(self.min_device_share_bps));
        let number_half = device_below_floor
            && u128::from(sample.piece_waiting_ns).saturating_mul(2)
                >= u128::from(sample.duration_ns);

        let lowered_active = self.record.lowered > 0 && self.record.lowered < self.record.rate;
        if self.record.provisional && !lowered_active {
            self.rate_binds = None;
            if pace_half || number_half {
                self.provisional_binds = Some(ProvisionalRateBindsWarning {
                    rate_bps: self.record.rate,
                    runs_owed: sample.runs_owed,
                    commands_refused: sample.commands_refused,
                    waited_on_pace: pace_half,
                    waited_on_threads: number_half,
                });
            } else {
                self.provisional_binds = None;
            }
        } else if lowered_active || self.record.source == RateSource::Stated {
            self.provisional_binds = None;
            if pace_half {
                let cause = if lowered_active {
                    RateBindCause::Lowered {
                        rate_bps: self.record.rate,
                        lowered_bps: self.record.lowered,
                        lowered_ms: self.record.lowered_ms,
                    }
                } else {
                    RateBindCause::Stated {
                        rate_bps: self.record.rate,
                    }
                };
                self.rate_binds = Some(DeviceRateBindsWarning {
                    cause,
                    runs_owed: sample.runs_owed,
                    commands_refused: sample.commands_refused,
                });
            } else {
                self.rate_binds = None;
            }
        } else {
            self.provisional_binds = None;
            self.rate_binds = None;
        }
    }

    fn update_low_warning(&mut self) {
        let Some(min_rate) = self.windows_24h.iter().map(|&(_, r)| r).min() else {
            self.rate_low = None;
            return;
        };
        let eff = self.effective_rate_bps();
        if u128::from(min_rate).saturating_mul(10) < u128::from(eff).saturating_mul(8) {
            self.rate_low = Some(DeviceRateLowWarning {
                lowest_window_bps: min_rate,
                effective_rate_bps: eff,
            });
        } else {
            self.rate_low = None;
        }
    }
}

/// Parameters controlling format-time or background device rate measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeasureConfig {
    /// Maximum size of the temporary ring file in bytes.
    pub ring_bytes: u64,
    /// Size of each write/read chunk (clamped to [`BG_RUN_MAX_IN_FLIGHT_BYTES`]).
    pub chunk_bytes: usize,
    /// Total duration of the measurement run in milliseconds.
    pub duration_ms: u32,
    /// Sub-window length whose minimum determines `B`, in milliseconds.
    pub window_ms: u32,
    /// Whether this is a short quick-format run (capped at 1 GB/s, marked provisional).
    pub quick: bool,
    /// Read mode (`Direct` or `ThroughCache`).
    pub reads: Reads,
    /// Cap on cumulative bytes written across all background measurement attempts (`None` defaults
    /// to `max(2 * ring_bytes, duration_s * 5 GB/s)`, allowing two full 10-minute runs across the
    /// 1–6 GB/s `B` range even when `ring_bytes` wraps at 64 GiB).
    pub max_background_bytes: Option<u64>,
}

impl MeasureConfig {
    /// Default full format measurement (10 min, 60 s windows, 64 GiB ring, direct reads).
    pub fn full_default(reads: Reads) -> MeasureConfig {
        MeasureConfig {
            ring_bytes: FULL_RUN_RING_MAX_BYTES,
            chunk_bytes: 1 << 20,
            duration_ms: FULL_RUN_DURATION_MS,
            window_ms: FULL_RUN_WINDOW_MS,
            quick: false,
            reads,
            max_background_bytes: None,
        }
    }

    /// Default quick format measurement (10 s, 2 s windows, 4 GiB ring, capped at 1 GB/s).
    pub fn quick_default(reads: Reads) -> MeasureConfig {
        MeasureConfig {
            ring_bytes: QUICK_RUN_RING_MAX_BYTES,
            chunk_bytes: 1 << 20,
            duration_ms: QUICK_RUN_DURATION_MS,
            window_ms: QUICK_RUN_WINDOW_MS,
            quick: true,
            reads,
            max_background_bytes: None,
        }
    }

    fn effective_chunk(&self) -> usize {
        let cap = usize::try_from(self.ring_bytes.max(1)).unwrap_or(usize::MAX);
        self.chunk_bytes
            .clamp(4096, BG_RUN_MAX_IN_FLIGHT_BYTES)
            .min(cap)
    }

    fn validated(&self) -> io::Result<()> {
        if self.ring_bytes == 0 || self.window_ms == 0 || self.window_ms > self.duration_ms {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid device measurement configuration",
            ));
        }
        Ok(())
    }
}

/// Deterministic non-zero chunk payload used during measurement so storage compression or
/// zero-page deduplication cannot inflate results.
fn fill_measure_chunk(buf: &mut [u8], offset: u64) {
    let mut x = (offset.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xa076_1d64_78bd_642f) | 1;
    for chunk in buf.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

/// Stamps a distinct 16-byte tag into every 512-byte sector of a pre-filled `buf` so each
/// sector across a wrapping 64 GiB measurement ring remains unique without regenerating every word.
fn stamp_measure_sectors(buf: &mut [u8], offset: u64) {
    let mut x = (offset.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xa076_1d64_78bd_642f) | 1;
    for (idx, sector) in buf.chunks_mut(512).enumerate() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let lo = x.to_le_bytes();
        let hi = (offset.wrapping_add((idx as u64) << 9) ^ x.rotate_left(29)).to_le_bytes();
        let n_lo = sector.len().min(8);
        sector[..n_lo].copy_from_slice(&lo[..n_lo]);
        if sector.len() > 8 {
            let n_hi = (sector.len() - 8).min(8);
            sector[8..8 + n_hi].copy_from_slice(&hi[..n_hi]);
        }
    }
}

struct RingIo {
    cursor: u64,
    initialized: u64,
    write_buf: Vec<u8>,
    read_buf: Vec<u8>,
}

impl RingIo {
    fn new(chunk_len: usize) -> RingIo {
        let mut write_buf = vec![0u8; chunk_len];
        fill_measure_chunk(&mut write_buf, 0);
        RingIo {
            cursor: 0,
            initialized: 0,
            write_buf,
            read_buf: vec![0u8; chunk_len],
        }
    }

    fn next_growth_bytes(&self, ring_bytes: u64, chunk_len: usize) -> u64 {
        let to_end = usize::try_from(ring_bytes - self.cursor).unwrap_or(usize::MAX);
        let write_len = chunk_len.clamp(1, to_end.max(1)) as u64;
        self.cursor
            .saturating_add(write_len)
            .saturating_sub(self.initialized)
    }

    fn step(
        &mut self,
        dir: &dyn Dir,
        ring_bytes: u64,
        chunk_len: usize,
        reads: Reads,
    ) -> io::Result<(u64, u64)> {
        let to_end = usize::try_from(ring_bytes - self.cursor).unwrap_or(usize::MAX);
        let write_len = chunk_len.clamp(1, to_end.max(1));
        let wl = write_len as u64;
        let at = self.cursor;
        stamp_measure_sectors(&mut self.write_buf[..write_len], at);
        {
            let mut f = dir.open(MEASURE_TEMP_NAME)?;
            f.write_at(at, &self.write_buf[..write_len])?;
            f.sync()?;
        }
        let rf = dir.open(MEASURE_TEMP_NAME)?;
        run::read_exact(&*rf, at, &mut self.read_buf[..write_len], reads)?;
        let mut total_io = wl.saturating_mul(2);
        self.initialized = self.initialized.max(at.saturating_add(wl));
        // Block-aligned sequential merge-read component from the opposite side of the ring once populated.
        let slots = self.initialized / wl;
        if slots > 0 {
            let stride = (ring_bytes / 2) / wl;
            let read_off = ((at / wl).saturating_add(stride) % slots) * wl;
            run::read_exact(&*rf, read_off, &mut self.read_buf[..write_len], reads)?;
            total_io = total_io.saturating_add(wl);
        }
        self.cursor = (at + wl) % ring_bytes;
        Ok((wl, total_io))
    }
}

fn update_min_window(
    win_start_ns: &mut Nanos,
    win_bytes: &mut u64,
    min_window_bps: &mut Option<u64>,
    now_ns: Nanos,
    window_ns: Nanos,
    force_close: bool,
) {
    let elapsed = now_ns.saturating_sub(*win_start_ns);
    if (elapsed >= window_ns || (force_close && elapsed > 0 && min_window_bps.is_none()))
        && *win_bytes > 0
    {
        let rate = (u128::from(*win_bytes).saturating_mul(1_000_000_000) / u128::from(elapsed))
            .min(u128::from(u64::MAX)) as u64;
        let rate = rate.max(1);
        *min_window_bps = Some(min_window_bps.map_or(rate, |prev| prev.min(rate)));
        *win_start_ns = now_ns;
        *win_bytes = 0;
    }
}

/// Formats a store device directory by recording `stated_rate` or executing either the full
/// measurement run (default) or the short provisional run (`config.quick = true`).
///
/// An optional `on_io_bytes` callback is invoked after each chunk with the total device bytes
/// moved in that chunk (writes + read-back + merge-read), allowing tests with a simulated clock
/// to advance time deterministically without wall-clock sleeps.
///
/// If measurement fails before completing, the temporary ring file is removed and no `device`
/// record is written.
pub fn format_device(
    dir: &dyn Dir,
    clock: &dyn Clock,
    wall_ms: u64,
    stated_rate: Option<u64>,
    config: &MeasureConfig,
    on_io_bytes: Option<&dyn Fn(u64)>,
) -> io::Result<DeviceRecord> {
    if let Some(rate) = stated_rate {
        let record = DeviceRecord {
            rate: rate.max(1),
            source: RateSource::Stated,
            found_ms: wall_ms,
            provisional: false,
            background_bytes: 0,
            lowered: 0,
            lowered_ms: 0,
        };
        write_device_record(dir, &record, config.reads)?;
        return Ok(record);
    }

    config.validated()?;
    if dir.exists(MEASURE_TEMP_NAME)? {
        dir.remove(MEASURE_TEMP_NAME)?;
    }
    let _created = dir.create(MEASURE_TEMP_NAME)?;
    drop(_created);

    let chunk_len = config.effective_chunk();
    let mut ring = RingIo::new(chunk_len);
    let duration_ns = u64::from(config.duration_ms).saturating_mul(1_000_000);
    let window_ns = u64::from(config.window_ms).saturating_mul(1_000_000);
    let start_ns = clock.now();
    let mut win_start_ns = start_ns;
    let mut win_bytes = 0u64;
    let mut min_window_bps: Option<u64> = None;
    let mut prev_ns = start_ns;
    let mut stalled_chunks = 0u32;

    let run_res = (|| -> io::Result<u64> {
        loop {
            let (_, io_bytes) = ring.step(dir, config.ring_bytes, chunk_len, config.reads)?;
            win_bytes = win_bytes.saturating_add(io_bytes);
            if let Some(cb) = on_io_bytes {
                cb(io_bytes);
            }
            let now_ns = clock.now();
            if now_ns <= prev_ns {
                stalled_chunks += 1;
                if stalled_chunks >= MAX_STALLED_CLOCK_CHUNKS {
                    return Err(io::Error::other(
                        "clock did not advance during device rate measurement",
                    ));
                }
            } else {
                stalled_chunks = 0;
                prev_ns = now_ns;
            }
            update_min_window(
                &mut win_start_ns,
                &mut win_bytes,
                &mut min_window_bps,
                now_ns,
                window_ns,
                false,
            );
            if now_ns.saturating_sub(start_ns) >= duration_ns {
                update_min_window(
                    &mut win_start_ns,
                    &mut win_bytes,
                    &mut min_window_bps,
                    now_ns,
                    window_ns,
                    true,
                );
                return Ok(min_window_bps.unwrap_or(1).max(1));
            }
        }
    })();

    let _ = dir.remove(MEASURE_TEMP_NAME);
    let _ = dir.sync();

    let measured = run_res?;
    let rate = if config.quick {
        measured.clamp(1, PROVISIONAL_RATE_CAP_BPS)
    } else {
        measured.max(1)
    };
    let record = DeviceRecord {
        rate,
        source: RateSource::Measured {
            window_ms: config.window_ms,
            run_ms: config.duration_ms,
        },
        found_ms: wall_ms,
        provisional: config.quick,
        background_bytes: 0,
        lowered: 0,
        lowered_ms: 0,
    };
    write_device_record(dir, &record, config.reads)?;
    Ok(record)
}

/// Snapshot of non-scrub device activity tested against the quiet rule before and during a
/// background rate run. The scrub intentionally does not count against quiet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceActivity {
    /// A memtable flush is running on any partition sharing this device.
    pub flush_active: bool,
    /// A merge piece is executing on this device.
    pub piece_active: bool,
    /// A run read-back is executing on this device.
    pub read_back_active: bool,
    /// A checkpoint transfer stream chunk is active on this device.
    pub stream_active: bool,
    /// Current log write rate on this device in bytes per second (`0` if the log is apart).
    pub log_write_rate_bps: u64,
}

impl DeviceActivity {
    /// Whether the device qualifies as quiet for starting or continuing the background run.
    pub fn is_quiet(&self) -> bool {
        !self.flush_active
            && !self.piece_active
            && !self.read_back_active
            && !self.stream_active
            && self.log_write_rate_bps <= QUIET_LOG_RATE_MAX_BPS
    }
}

/// Outcome of one chunk step of [`BackgroundMeasure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundStep {
    /// Nothing to do (rate is already measured/stated or policy is not `Background`).
    Idle,
    /// Waiting for 60 continuous quiet seconds before beginning the run.
    WaitingForQuiet,
    /// One chunk completed and the background run remains active.
    Running {
        /// Bytes written to the measurement ring in this chunk.
        chunk_bytes_written: u64,
        /// Cumulative bytes written across all background run attempts.
        bytes_written_total: u64,
    },
    /// Active run was stopped immediately because real work arrived; ring removed and scrub resumed.
    Abandoned {
        /// Cumulative bytes written across all background run attempts.
        bytes_written_total: u64,
    },
    /// Cumulative background attempt bytes reached twice one full run's cap; stopped permanently
    /// until an operator command or stated rate resets it.
    CapReached {
        /// Cumulative bytes written across all background run attempts.
        bytes_written_total: u64,
    },
    /// Full run finished cleanly and lifted `B` from provisional to measured (once).
    Completed {
        /// Newly measured device rate `B` in bytes per second.
        measured_rate_bps: u64,
        /// Cumulative bytes written across all background run attempts.
        bytes_written_total: u64,
    },
}

/// Environment passed to [`BackgroundMeasure::step`].
pub struct BackgroundStepEnv<'a> {
    /// Device root directory holding the `device` record and temporary ring file.
    pub dir: &'a dyn Dir,
    /// Monotonic clock governing the 60 s quiet period and measurement windows.
    pub clock: &'a dyn Clock,
    /// Wall-clock timestamp in milliseconds since the Unix epoch.
    pub wall_ms: u64,
    /// Non-scrub activity currently on the device.
    pub activity: DeviceActivity,
    /// Optional hook called with total device bytes moved by a chunk (for simulated clocks).
    pub on_io_bytes: Option<&'a dyn Fn(u64)>,
}

struct ActiveBgRun {
    started_ns: Nanos,
    win_start_ns: Nanos,
    win_bytes: u64,
    min_window_bps: Option<u64>,
    ring: RingIo,
}

/// Chunk-stepped background full rate measurement run triggered under a provisional `B`.
pub struct BackgroundMeasure {
    config: MeasureConfig,
    mode: DeviceMeasureMode,
    cap_bytes: u64,
    log_reserve_bytes: u64,
    quiet_since_ns: Option<Nanos>,
    active: Option<ActiveBgRun>,
    lifted: bool,
    cap_reached: bool,
}

impl BackgroundMeasure {
    /// Creates a background runner for `config` (forcing `quick = false`) under `mode`.
    /// `cap_bytes` bounds total bytes written across all attempts (`config.max_background_bytes`,
    /// defaulting to `max(2 * config.ring_bytes, duration_s * 5 GB/s)`).
    pub fn new(mut config: MeasureConfig, mode: DeviceMeasureMode) -> BackgroundMeasure {
        config.quick = false;
        let cap_bytes = config
            .max_background_bytes
            .unwrap_or_else(|| default_background_cap_bytes(&config));
        BackgroundMeasure {
            config,
            mode,
            cap_bytes,
            log_reserve_bytes: 0,
            quiet_since_ns: None,
            active: None,
            lifted: false,
            cap_reached: false,
        }
    }

    /// Configures the `log_reserve` floor in bytes that background ring writes must never consume.
    pub fn set_log_reserve_bytes(&mut self, bytes: u64) {
        self.log_reserve_bytes = bytes;
    }

    /// Whether a background measurement run is currently active.
    pub fn is_running(&self) -> bool {
        self.active.is_some()
    }

    /// Whether the cumulative write cap has been reached.
    pub fn is_cap_reached(&self) -> bool {
        self.cap_reached
    }

    /// Configured cumulative write cap across all background attempts.
    pub fn cap_bytes(&self) -> u64 {
        self.cap_bytes
    }

    /// Advances the background measurement state machine by at most one chunk (`<= 8 MiB`).
    ///
    /// Automatically pauses `scrubber` when the run starts and resumes it whenever the run is
    /// abandoned, hits its write cap, or completes.
    pub fn step(
        &mut self,
        env: BackgroundStepEnv<'_>,
        monitor: &mut DeviceRateMonitor,
        mut scrubber: Option<&mut Scrubber>,
    ) -> io::Result<BackgroundStep> {
        let dir = env.dir;
        let clock = env.clock;
        let wall_ms = env.wall_ms;
        let activity = env.activity;
        let on_io_bytes = env.on_io_bytes;
        if self.mode != DeviceMeasureMode::Background
            || self.lifted
            || !monitor.record().provisional
        {
            if self.active.take().is_some() {
                let _ = dir.remove(MEASURE_TEMP_NAME);
                if let Some(s) = scrubber.as_deref_mut() {
                    s.resume_from_background_run();
                }
            }
            self.quiet_since_ns = None;
            return Ok(BackgroundStep::Idle);
        }

        let already_written = monitor.record().background_bytes;
        if already_written >= self.cap_bytes {
            self.cap_reached = true;
            if self.active.take().is_some() {
                let _ = dir.remove(MEASURE_TEMP_NAME);
                let _ = dir.sync();
                if let Some(s) = scrubber.as_deref_mut() {
                    s.resume_from_background_run();
                }
                write_device_record(dir, monitor.record(), self.config.reads)?;
            }
            self.quiet_since_ns = None;
            return Ok(BackgroundStep::CapReached {
                bytes_written_total: already_written,
            });
        }

        if !activity.is_quiet() {
            self.quiet_since_ns = None;
            if self.active.take().is_some() {
                let _ = dir.remove(MEASURE_TEMP_NAME);
                let _ = dir.sync();
                if let Some(s) = scrubber.as_deref_mut() {
                    s.resume_from_background_run();
                }
                write_device_record(dir, monitor.record(), self.config.reads)?;
                return Ok(BackgroundStep::Abandoned {
                    bytes_written_total: monitor.record().background_bytes,
                });
            }
            return Ok(BackgroundStep::WaitingForQuiet);
        }

        let now_ns = clock.now();
        let rem_cap_preview = self.cap_bytes.saturating_sub(already_written);
        let max_chunk_preview = usize::try_from(rem_cap_preview)
            .unwrap_or(usize::MAX)
            .min(self.config.effective_chunk());
        if self.active.is_none() {
            let since = *self.quiet_since_ns.get_or_insert(now_ns);
            if now_ns.saturating_sub(since) < QUIET_BEFORE_BG_RUN_NS {
                return Ok(BackgroundStep::WaitingForQuiet);
            }
            self.config.validated()?;
            let first_grow = (max_chunk_preview as u64)
                .min(self.config.ring_bytes)
                .saturating_add(DEVICE_RECORD_FILE_LEN as u64);
            if let Some(free) = dir.free_bytes()
                && !free
                    .checked_sub(first_grow)
                    .is_some_and(|rem| rem >= self.log_reserve_bytes)
            {
                self.quiet_since_ns = None;
                return Ok(BackgroundStep::WaitingForQuiet);
            }
            if dir.exists(MEASURE_TEMP_NAME)? {
                dir.remove(MEASURE_TEMP_NAME)?;
            }
            let _created = dir.create(MEASURE_TEMP_NAME)?;
            drop(_created);
            if let Some(s) = scrubber.as_deref_mut() {
                s.pause_for_background_run();
            }
            let chunk_len = self.config.effective_chunk();
            self.active = Some(ActiveBgRun {
                started_ns: now_ns,
                win_start_ns: now_ns,
                win_bytes: 0,
                min_window_bps: None,
                ring: RingIo::new(chunk_len),
            });
        }

        let rem_cap = self.cap_bytes.saturating_sub(already_written);
        let max_chunk = usize::try_from(rem_cap)
            .unwrap_or(usize::MAX)
            .min(self.config.effective_chunk());
        if max_chunk == 0 {
            self.cap_reached = true;
            self.active = None;
            let _ = dir.remove(MEASURE_TEMP_NAME);
            if let Some(s) = scrubber.as_deref_mut() {
                s.resume_from_background_run();
            }
            write_device_record(dir, monitor.record(), self.config.reads)?;
            return Ok(BackgroundStep::CapReached {
                bytes_written_total: already_written,
            });
        }

        if let Some(free) = dir.free_bytes()
            && let Some(run_state) = self.active.as_ref()
        {
            let grow = run_state
                .ring
                .next_growth_bytes(self.config.ring_bytes, max_chunk)
                .saturating_add(DEVICE_RECORD_FILE_LEN as u64);
            if !free
                .checked_sub(grow)
                .is_some_and(|rem| rem >= self.log_reserve_bytes)
            {
                self.active = None;
                self.quiet_since_ns = None;
                let _ = dir.remove(MEASURE_TEMP_NAME);
                let _ = dir.sync();
                if let Some(s) = scrubber {
                    s.resume_from_background_run();
                }
                if dir
                    .free_bytes()
                    .is_none_or(|f| f >= DEVICE_RECORD_FILE_LEN as u64)
                {
                    let _ = write_device_record(dir, monitor.record(), self.config.reads);
                }
                return Ok(BackgroundStep::Abandoned {
                    bytes_written_total: monitor.record().background_bytes,
                });
            }
        }

        let Some(run_state) = self.active.as_mut() else {
            return Ok(BackgroundStep::WaitingForQuiet);
        };
        let step_res =
            run_state
                .ring
                .step(dir, self.config.ring_bytes, max_chunk, self.config.reads);
        let (written, io_bytes) = match step_res {
            Ok(pair) => pair,
            Err(err) => {
                self.active = None;
                self.quiet_since_ns = None;
                let _ = dir.remove(MEASURE_TEMP_NAME);
                if let Some(s) = scrubber.as_deref_mut() {
                    s.resume_from_background_run();
                }
                return Err(err);
            }
        };
        monitor.record_mut().background_bytes =
            monitor.record().background_bytes.saturating_add(written);
        run_state.win_bytes = run_state.win_bytes.saturating_add(io_bytes);
        if let Some(cb) = on_io_bytes {
            cb(io_bytes);
        }
        let after_ns = clock.now();
        let window_ns = u64::from(self.config.window_ms).saturating_mul(1_000_000);
        let duration_ns = u64::from(self.config.duration_ms).saturating_mul(1_000_000);
        update_min_window(
            &mut run_state.win_start_ns,
            &mut run_state.win_bytes,
            &mut run_state.min_window_bps,
            after_ns,
            window_ns,
            false,
        );

        let total_written = monitor.record().background_bytes;
        if after_ns.saturating_sub(run_state.started_ns) >= duration_ns {
            update_min_window(
                &mut run_state.win_start_ns,
                &mut run_state.win_bytes,
                &mut run_state.min_window_bps,
                after_ns,
                window_ns,
                true,
            );
            let measured = run_state.min_window_bps.unwrap_or(1).max(1);
            self.active = None;
            self.quiet_since_ns = None;
            self.lifted = true;
            let _ = dir.remove(MEASURE_TEMP_NAME);
            let _ = dir.sync();
            if let Some(s) = scrubber.as_deref_mut() {
                s.resume_from_background_run();
            }
            let _ = monitor.apply_measured_rate(
                measured,
                self.config.window_ms,
                self.config.duration_ms,
                wall_ms,
                true,
            );
            write_device_record(dir, monitor.record(), self.config.reads)?;
            return Ok(BackgroundStep::Completed {
                measured_rate_bps: measured,
                bytes_written_total: total_written,
            });
        }

        if total_written >= self.cap_bytes {
            self.active = None;
            self.quiet_since_ns = None;
            self.cap_reached = true;
            let _ = dir.remove(MEASURE_TEMP_NAME);
            let _ = dir.sync();
            if let Some(s) = scrubber {
                s.resume_from_background_run();
            }
            write_device_record(dir, monitor.record(), self.config.reads)?;
            return Ok(BackgroundStep::CapReached {
                bytes_written_total: total_written,
            });
        }

        Ok(BackgroundStep::Running {
            chunk_bytes_written: written,
            bytes_written_total: total_written,
        })
    }
}

/// Whole-device write counters for endurance tracking (`store_device_bytes_written` and
/// `log_device_bytes_written`, plus optional platform drive wear percentage).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceWriteTotals {
    /// Bytes written to the store device (includes log writes when `log_shares_device` is true).
    pub store_device_bytes_written: u64,
    /// Bytes written to the log (reported separately whether shared or on its own device).
    pub log_device_bytes_written: u64,
    /// Whether the log shares this store device.
    pub log_shares_device: bool,
    /// Drive's reported percentage of rated wear used (`0..=255`), when exposed without privilege.
    pub nvme_percentage_used: Option<u8>,
}

impl DeviceWriteTotals {
    /// Records `bytes` written by the store itself.
    pub fn record_store_write(&mut self, bytes: u64) {
        self.store_device_bytes_written = self.store_device_bytes_written.saturating_add(bytes);
    }

    /// Records `bytes` written by the log (also added to `store_device_bytes_written` when the
    /// log shares the store device).
    pub fn record_log_write(&mut self, bytes: u64) {
        self.log_device_bytes_written = self.log_device_bytes_written.saturating_add(bytes);
        if self.log_shares_device {
            self.store_device_bytes_written = self.store_device_bytes_written.saturating_add(bytes);
        }
    }

    /// Computes drive writes per day for `bytes_last_day` against `capacity_bytes`.
    pub fn drive_writes_per_day(bytes_last_day: u64, capacity_bytes: u64) -> f64 {
        if capacity_bytes == 0 {
            return 0.0;
        }
        bytes_last_day as f64 / capacity_bytes as f64
    }

    /// Returns `true` when the last day's write pace exceeds `rated_dwpd` (the drive would not
    /// reach its rated five-year life at that sustained pace).
    pub fn warns_endurance(bytes_last_day: u64, capacity_bytes: u64, rated_dwpd: f64) -> bool {
        rated_dwpd > 0.0 && Self::drive_writes_per_day(bytes_last_day, capacity_bytes) > rated_dwpd
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn sample_with_only_on_device_ns_filled_is_voided_and_never_lowers_l() {
        let loaded = LoadedDeviceRecord {
            record: DeviceRecord {
                rate: 6_000_000_000,
                source: RateSource::Stated,
                found_ms: 1_700_000_000_000,
                provisional: false,
                background_bytes: 0,
                lowered: 0,
                lowered_ms: 0,
            },
            missing: None,
        };
        let mut monitor = DeviceRateMonitor::new(loaded, 0);

        // Feed 40 backlogged 60-second windows (> 1 hour) whose `thread_time` only fills
        // `on_device_ns` (as an inline caller without merge-pool thread-time accounting does).
        for idx in 1..=70u64 {
            let end_ns = idx * RATE_WINDOW_NS;
            let sample = RateWindowSample {
                end_ns,
                wall_ms: 1_700_000_000_000 + idx * 60_000,
                duration_ns: RATE_WINDOW_NS,
                bytes_moved: 100_000_000 * 60, // 100 MB/s << 6 GB/s stated B
                loader_read_bytes: 0,
                scrub_active: false,
                hold_occurred: false,
                background_run_occurred: false,
                backlogged: true,
                runs_owed: 5,
                commands_refused: 3,
                thread_time: ThreadTimeSplit {
                    on_device_ns: 30_000_000_000,
                    ..ThreadTimeSplit::default()
                },
                piece_waiting_ns: 0,
            };
            let upd = monitor.record_window(sample);
            assert_eq!(upd.verdict, WindowVerdict::VoidNoThreadTime);
            assert!(!upd.lowered_changed);
        }

        assert_eq!(monitor.counted_windows_6h(), 0);
        assert_eq!(monitor.record().lowered, 0);
        assert_eq!(monitor.record().lowered_ms, 0);
        assert_eq!(monitor.effective_rate_bps(), 6_000_000_000);
        assert!(monitor.device_rate_low().is_none());
        assert!(monitor.device_rate_binds().is_none());
    }

    #[test]
    fn background_measure_respects_log_reserve_bytes_before_creating_or_growing_ring() {
        use zr_io::{Faults, SimClock, SimDisk};

        let clock = SimClock::new(100);
        let disk = SimDisk::new(348, clock.clone());
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let dir = disk.dir("dev");
        let log_reserve = 512 * 1024u64;
        let cfg = MeasureConfig {
            ring_bytes: 256 * 1024,
            chunk_bytes: 64 * 1024,
            duration_ms: 100,
            window_ms: 50,
            quick: false,
            reads: crate::run::Reads::Direct,
            max_background_bytes: None,
        };
        let loaded = LoadedDeviceRecord {
            record: DeviceRecord {
                rate: 50_000_000,
                source: RateSource::Measured {
                    window_ms: 50,
                    run_ms: 100,
                },
                found_ms: 1_700_000_000_000,
                provisional: true,
                background_bytes: 0,
                lowered: 0,
                lowered_ms: 0,
            },
            missing: None,
        };
        let mut monitor = DeviceRateMonitor::new(loaded, 0);
        let mut bg = BackgroundMeasure::new(cfg, DeviceMeasureMode::Background);
        bg.set_log_reserve_bytes(log_reserve);

        // 1. Free space within `log_reserve + first_chunk`: `measure.tmp` must not be created.
        disk.set_room(Some(log_reserve + 32 * 1024));
        let _ = bg
            .step(
                BackgroundStepEnv {
                    dir: &*dir,
                    clock: &clock,
                    wall_ms: 1_700_000_000_000,
                    activity: DeviceActivity::default(),
                    on_io_bytes: None,
                },
                &mut monitor,
                None,
            )
            .unwrap();
        clock.advance(QUIET_BEFORE_BG_RUN_NS + 1);
        let step1 = bg
            .step(
                BackgroundStepEnv {
                    dir: &*dir,
                    clock: &clock,
                    wall_ms: 1_700_000_060_000,
                    activity: DeviceActivity::default(),
                    on_io_bytes: None,
                },
                &mut monitor,
                None,
            )
            .unwrap();
        assert_eq!(step1, BackgroundStep::WaitingForQuiet);
        assert!(!dir.exists(MEASURE_TEMP_NAME).unwrap());
        assert_eq!(disk.room().unwrap(), log_reserve + 32 * 1024);

        // 2. Give room for one 64 KiB chunk (+ `device` record) above `log_reserve`, start the run,
        // and verify the second chunk abandons and deletes `measure.tmp` before touching `log_reserve`.
        disk.set_room(Some(log_reserve + 96 * 1024));
        let _ = bg
            .step(
                BackgroundStepEnv {
                    dir: &*dir,
                    clock: &clock,
                    wall_ms: 1_700_000_060_000,
                    activity: DeviceActivity::default(),
                    on_io_bytes: None,
                },
                &mut monitor,
                None,
            )
            .unwrap();
        clock.advance(QUIET_BEFORE_BG_RUN_NS + 1);
        let first_chunk = bg
            .step(
                BackgroundStepEnv {
                    dir: &*dir,
                    clock: &clock,
                    wall_ms: 1_700_000_120_000,
                    activity: DeviceActivity::default(),
                    on_io_bytes: None,
                },
                &mut monitor,
                None,
            )
            .unwrap();
        assert!(matches!(first_chunk, BackgroundStep::Running { .. }));
        assert!(disk.room().unwrap() >= log_reserve);

        let second_chunk = bg
            .step(
                BackgroundStepEnv {
                    dir: &*dir,
                    clock: &clock,
                    wall_ms: 1_700_000_120_010,
                    activity: DeviceActivity::default(),
                    on_io_bytes: None,
                },
                &mut monitor,
                None,
            )
            .unwrap();
        assert!(matches!(second_chunk, BackgroundStep::Abandoned { .. }));
        assert!(!dir.exists(MEASURE_TEMP_NAME).unwrap());
        assert!(disk.room().unwrap() >= log_reserve);
    }
}
