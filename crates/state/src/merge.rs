//! Streaming multi-way merge, crash file adoption, write pacing, view-change holds, and the
//! shared per-device merge scheduler and thread pool.
//!
//! Each merge input run opens at most one file and keeps one block buffer at a time (`O(runs)`
//! memory for inputs, independent of file count), and output files below level 0 are cut at the
//! table boundary and at [`rule::file_cut_bytes`], marking `last = true` on the final file only
//! once no further entry or range deletion follows.
//!
//! On a store device, [`MergePool`] runs a configurable number of worker threads (kept off cores
//! set aside via [`zr_io::thread::spawn`], with affinity and priority checks counted rather than
//! fatal), shares them across partitions oldest-boundary first with flushes prioritized ahead of
//! merge pieces, holds work during view changes (at most 10 s in any 60 s), writes pieces of a
//! merge concurrently in key order under the window and held-output bounds, and never holds a
//! pool lock across disk I/O or piece execution.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomOrd};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

mod rate;
pub use rate::*;

use zr_core::Nanos;
use zr_io::thread::CoreSet;
use zr_io::{Clock, Dir, File};

use crate::block::Op;
use crate::cache::BlockCache;
use crate::erase::{self, KeyRange, RangeCursor, RunKeyInput};

type PinnedBlocks = Vec<(u32, Arc<[u8]>)>;
type SchedRank = (bool, u64, u64, u32, Piece);
use crate::format::{FileId, FormatError, INDEX_MAX, Parity, Settings, table_of};
use crate::levels::{
    FileMeta, PieceKind, PieceOutput, PieceStats, PlannedPiece, RunGroup, RunSource,
    TableCancellation,
};
use crate::listing::Piece;
use crate::parity::{self, Layout};
use crate::rule;
use crate::run::{
    Blocks, FileBlocks, OwnedEntry, Reads, Run, RunBuilder, RunError, RunSpec, RunWriter,
};
pub use crate::sealed_block::{
    BatchCompactionReport, DiskStoreSealing, ScopeCompactionJob, SealedCompactionOptions,
    SealedCompactionOutcome, SetAside, ValueCompaction, ValueCompactionHook,
    compact_scopes_with_set_aside, compact_sealed_runs, compact_sealed_runs_with,
};

/// Chunk size used for write pacing (1 MiB).
pub const PACE_CHUNK_BYTES: u64 = 1 << 20;

/// Maximum duration merges on a device may be held for a view change within any rolling 60 s
/// window (10 s).
pub const VIEW_HOLD_MAX_NS: Nanos = 10_000_000_000;

/// Rolling window length governing view-change merge holds (60 s).
pub const VIEW_HOLD_WINDOW_NS: Nanos = 60_000_000_000;

/// Default merge thread count for a device with effective rate `device_rate_bps` (`min(B, L)`):
/// `max(2, ceil(1.2 * device_rate_bps / 1_000_000_000))`.
pub fn default_merge_threads(device_rate_bps: u64) -> usize {
    if device_rate_bps == 0 {
        return 2;
    }
    let ceil = (u128::from(device_rate_bps).saturating_mul(6)).div_ceil(5_000_000_000);
    (ceil.min(usize::MAX as u128) as usize).max(2)
}

/// Default node-wide cap `merge_threads_max`: half of the cores not set aside for partitions and
/// edges, at least 1.
pub fn default_merge_threads_max(shared_cores: usize) -> usize {
    (shared_cores / 2).max(1)
}

/// Default merge write pace (`merge_write_rate`): half of `effective_rate_bps` (`min(B, L)`),
/// at least 1 byte/s. The pace never lifts under merge debt.
pub fn default_merge_write_rate(effective_rate_bps: u64) -> u64 {
    (effective_rate_bps / 2).max(1)
}

/// Shares a node-wide thread cap `cap` across store devices in proportion to their effective
/// rates `rates` (`min(B, L)`), using largest-remainder rounding so the shares sum to `cap`
/// (capped at zero if `rates` is empty).
pub fn share_cap_across_devices(rates: &[u64], cap: usize) -> Vec<usize> {
    let n = rates.len();
    if n == 0 {
        return Vec::new();
    }
    if cap == 0 {
        return vec![0; n];
    }
    let total: u128 = rates.iter().map(|&r| u128::from(r.max(1))).sum();
    let mut shares = vec![0usize; n];
    let mut remainders = Vec::with_capacity(n);
    let mut assigned = 0usize;
    for (i, &r) in rates.iter().enumerate() {
        let num = u128::from(r.max(1)) * (cap as u128);
        let q = (num / total) as usize;
        let rem = num % total;
        shares[i] = q;
        assigned += q;
        remainders.push((rem, i));
    }
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for &(_, i) in remainders.iter().take(cap.saturating_sub(assigned)) {
        shares[i] += 1;
    }
    shares
}

/// Sans-IO byte-rate pacer over a monotonic nanosecond clock.
///
/// Enforces a strict average rate (`bytes_per_sec`) that never lifts under debt.
#[derive(Clone, Debug)]
pub struct Pacer {
    rate_bps: u64,
    next_free_ns: Nanos,
}

impl Pacer {
    /// Creates a pacer capped at `rate_bps` bytes per second (`0` means unpaced).
    pub fn new(rate_bps: u64) -> Pacer {
        Pacer {
            rate_bps,
            next_free_ns: 0,
        }
    }

    /// Configured rate in bytes per second (`0` when unpaced).
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    /// Updates the configured rate (for example when `min(B, L)` changes). Never lifts
    /// automatically under backlog.
    pub fn set_rate_bps(&mut self, rate_bps: u64) {
        self.rate_bps = rate_bps;
    }

    /// Reserves capacity for `bytes` at monotonic timestamp `now`, returning how many nanoseconds
    /// the caller should wait before issuing the operation (0 if immediately allowed).
    pub fn reserve(&mut self, now: Nanos, bytes: u64) -> Nanos {
        if self.rate_bps == 0 || bytes == 0 {
            return 0;
        }
        let start = now.max(self.next_free_ns);
        let cost = (u128::from(bytes).saturating_mul(1_000_000_000))
            .div_ceil(u128::from(self.rate_bps))
            .min(u128::from(u64::MAX)) as u64;
        self.next_free_ns = start.saturating_add(cost);
        start.saturating_sub(now)
    }

    /// Returns remaining wait at `now` without consuming budget.
    pub fn wait_at(&self, now: Nanos) -> Nanos {
        self.next_free_ns.saturating_sub(now)
    }
}

/// Sans-IO view-change hold tracker: pauses merges on a device while a newly promoted primary is
/// catching up to the log head, capped at [`VIEW_HOLD_MAX_NS`] (10 s) inside any rolling
/// [`VIEW_HOLD_WINDOW_NS`] (60 s) window.
#[derive(Clone, Debug, Default)]
pub struct ViewHold {
    /// Completed hold intervals `(start_ns, end_ns)` within the rolling window.
    history: VecDeque<(Nanos, Nanos)>,
    /// Start timestamp of the currently active hold, if any.
    active_since: Option<Nanos>,
}

impl ViewHold {
    /// Creates an inactive view-change hold.
    pub fn new() -> ViewHold {
        ViewHold::default()
    }

    fn prune(&mut self, now: Nanos) {
        let cutoff = now.saturating_sub(VIEW_HOLD_WINDOW_NS);
        while let Some(&(s, e)) = self.history.front() {
            if e <= cutoff {
                self.history.pop_front();
            } else if s < cutoff {
                self.history[0].0 = cutoff;
                break;
            } else {
                break;
            }
        }
    }

    fn used_in_window(&mut self, now: Nanos) -> Nanos {
        self.prune(now);
        let cutoff = now.saturating_sub(VIEW_HOLD_WINDOW_NS);
        let mut total: Nanos = self
            .history
            .iter()
            .map(|&(s, e)| e.saturating_sub(s.max(cutoff)))
            .fold(0u64, u64::saturating_add);
        if let Some(since) = self.active_since {
            total = total.saturating_add(now.saturating_sub(since.max(cutoff)));
        }
        total
    }

    /// Requests a hold at `now`. Returns `true` if the hold is active (budget remains in the
    /// current 60 s window).
    pub fn begin(&mut self, now: Nanos) -> bool {
        if self.active_since.is_some() {
            return self.is_held(now);
        }
        if self.used_in_window(now) >= VIEW_HOLD_MAX_NS {
            return false;
        }
        self.active_since = Some(now);
        true
    }

    /// Ends any active hold at `now`.
    pub fn end(&mut self, now: Nanos) {
        if let Some(since) = self.active_since.take() {
            let end = now.max(since);
            let used_before = self.used_in_window(end);
            let allowed = VIEW_HOLD_MAX_NS.saturating_sub(used_before);
            let clamped_end = since.saturating_add(end.saturating_sub(since).min(allowed));
            if clamped_end > since {
                self.history.push_back((since, clamped_end));
            }
            self.prune(end);
        }
    }

    /// Whether merges must currently hold at `now`. Automatically expires once the 10 s / 60 s
    /// budget is exhausted.
    pub fn is_held(&mut self, now: Nanos) -> bool {
        let Some(since) = self.active_since else {
            self.prune(now);
            return false;
        };
        if self.used_in_window(now) >= VIEW_HOLD_MAX_NS {
            // Cap reached: close the interval at the exact expiry time.
            let cutoff = now.saturating_sub(VIEW_HOLD_WINDOW_NS);
            let prior: Nanos = self
                .history
                .iter()
                .map(|&(s, e)| e.saturating_sub(s.max(cutoff)))
                .fold(0u64, u64::saturating_add);
            let rem = VIEW_HOLD_MAX_NS.saturating_sub(prior);
            let expiry = since.saturating_add(rem).min(now);
            if expiry > since {
                self.history.push_back((since, expiry));
            }
            self.active_since = None;
            return false;
        }
        true
    }

    /// Remaining hold nanoseconds available at `now` inside the current 60 s window.
    pub fn remaining_budget(&mut self, now: Nanos) -> Nanos {
        VIEW_HOLD_MAX_NS.saturating_sub(self.used_in_window(now))
    }
}

/// Optional key-range hold on a partition's last-level sweep, blocking any
/// sweep piece whose range overlaps keys not yet sent by a checkpoint transfer.
///
/// The two optional bounds encode all unsent sweep-order shapes:
/// - `(None, None)`: no hold active.
/// - `(Some(from), None)`: upper suffix `[from, ∞)` is unsent (`from = []` holds all keys).
/// - `(None, Some(until))`: lower prefix `[0, until)` is unsent.
/// - `(Some(from), Some(until))` with `from < until`: middle interval `[from, until)` is unsent
///   (after a wrapped stream passed the highest key and returned to the bottom).
/// - `(Some(from), Some(until))` with `until <= from`: wrapped complement `[0, until) ∪ [from, ∞)`
///   is unsent (while a stream that began at `until` is still sending upward past `from`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepHold {
    /// Start of the unsent upper key range (inclusive).
    pub hold_from: Option<Vec<u8>>,
    /// Exclusive upper bound of the unsent lower key range when a transfer wraps around a sweep
    /// cursor.
    pub hold_until: Option<Vec<u8>>,
}

impl SweepHold {
    /// An inactive sweep hold that blocks no piece.
    pub fn none() -> SweepHold {
        SweepHold::default()
    }

    /// Blocks every last-level sweep piece (before any last-level file has been sent).
    pub fn all() -> SweepHold {
        SweepHold {
            hold_from: Some(Vec::new()),
            hold_until: None,
        }
    }

    /// Blocks sweep pieces overlapping `[from, ∞)`.
    pub fn from_key(from: Vec<u8>) -> SweepHold {
        SweepHold {
            hold_from: Some(from),
            hold_until: None,
        }
    }

    /// Blocks sweep pieces overlapping the half-open interval `[from, until)`.
    /// Returns [`SweepHold::none`] when `from >= until`.
    pub fn interval(from: Vec<u8>, until: Vec<u8>) -> SweepHold {
        if from >= until {
            return SweepHold::none();
        }
        SweepHold {
            hold_from: Some(from),
            hold_until: Some(until),
        }
    }

    /// Blocks sweep pieces overlapping the wrapped union `[0, until) ∪ [from, ∞)`
    /// (for a transfer that began at `until` and has sent `[until, from)`).
    pub fn wrapped(until: Vec<u8>, from: Vec<u8>) -> SweepHold {
        if until.is_empty() {
            return SweepHold::from_key(from);
        }
        if until >= from {
            return SweepHold::all();
        }
        SweepHold {
            hold_from: Some(from),
            hold_until: Some(until),
        }
    }

    /// Whether this hold blocks any key range.
    pub fn is_active(&self) -> bool {
        self.hold_from.is_some() || self.hold_until.as_ref().is_some_and(|u| !u.is_empty())
    }

    /// Whether `piece` is a last-level sweep piece overlapping the held unsent range.
    pub fn blocks(&self, piece: &PlannedPiece) -> bool {
        if !self.is_active() {
            return false;
        }
        let PieceKind::Merge {
            is_sweep: true,
            ref range,
            ..
        } = piece.kind
        else {
            return false;
        };
        let overlaps_from = |from: &[u8]| range.end.as_deref().is_none_or(|e| e > from);
        let overlaps_until =
            |until: &[u8]| !until.is_empty() && range.start.as_deref().is_none_or(|s| s < until);
        match (&self.hold_from, &self.hold_until) {
            (None, None) => false,
            (Some(from), None) => overlaps_from(from),
            (None, Some(until)) => overlaps_until(until),
            (Some(from), Some(until)) if from < until => {
                overlaps_from(from) && overlaps_until(until)
            }
            (Some(from), Some(until)) => overlaps_from(from) || overlaps_until(until),
        }
    }
}

/// Why a device's merge thread count is capped when `merge_bound` rises.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BoundReason {
    /// No thread-count bottleneck recorded.
    #[default]
    None,
    /// Limited by the node-wide `merge_threads_max` cap.
    Cap,
    /// Limited by the device's own `merge_threads` count.
    DeviceCount,
}

/// Shared atomic device write and setup counters.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct DeviceCounters {
    /// `store_device_bytes_written`: bytes written to the store device (flushes, merges, repairs,
    /// and optionally shared-device log bytes).
    pub store_device_bytes_written: AtomicU64,
    /// `merge_priority_unset`: worker threads whose priority lowering returned an error.
    pub merge_priority_unset: AtomicU64,
    /// `merge_affinity_unset`: worker threads whose effective core affinity differed from the
    /// configured shared core set.
    pub merge_affinity_unset: AtomicU64,
}

impl DeviceCounters {
    /// Adds `bytes` to `store_device_bytes_written`.
    pub fn add_written(&self, bytes: u64) {
        self.store_device_bytes_written
            .fetch_add(bytes, AtomOrd::Relaxed);
    }

    /// Current value of `store_device_bytes_written`.
    pub fn bytes_written(&self) -> u64 {
        self.store_device_bytes_written.load(AtomOrd::Relaxed)
    }
}

/// Snapshot of a device [`MergePool`]'s statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct DeviceStats {
    /// Configured worker thread count on this device.
    pub threads: usize,
    /// Active thread count governing early-piece held-output bounds (keeps the old higher count
    /// until pieces started under it finish installing).
    pub bound_threads: usize,
    /// Number of worker threads currently alive (may briefly exceed `threads` while excess
    /// workers finish their current piece after a shrink).
    pub live_workers: usize,
    /// Total bytes written to the store device (`store_device_bytes_written`).
    pub store_device_bytes_written: u64,
    /// Workers whose priority could not be lowered (`merge_priority_unset`).
    pub merge_priority_unset: u64,
    /// Workers whose affinity did not match the shared core set (`merge_affinity_unset`).
    pub merge_affinity_unset: u64,
    /// Backlogged wall nanoseconds in which a piece was queued or executing on this device.
    pub backlogged_ns: u64,
    /// Backlogged wall nanoseconds in which an eligible piece waited with every worker busy.
    pub merge_bound_ns: u64,
    /// Backlogged wall-equivalent nanoseconds spent runnable waiting for a CPU core.
    pub merge_bound_core_ns: u64,
    /// Wall nanoseconds during which a ready piece waited for a free merge thread.
    pub piece_waiting_for_thread_ns: u64,
    /// Summed per-thread time split across device, core, pace, bounds, and compute.
    pub time_split: ThreadTimeSplit,
    /// Integrated busy worker-nanoseconds (`sum over dt of busy_threads * dt`).
    pub busy_thread_ns: u64,
    /// Total elapsed wall nanoseconds measured while at least one worker was busy.
    pub active_wall_ns: u64,
    /// Peak concurrently busy workers observed.
    pub peak_busy_threads: usize,
    /// Peak bytes held by early-finished pieces waiting for lower pieces.
    pub pieces_held_peak_bytes: u64,
    /// Total completed pieces.
    pub pieces_completed: u64,
    /// Whether the pool's thread count is constrained by `merge_threads_max` or its own count.
    pub bound_reason: BoundReason,
}

impl DeviceStats {
    /// `merge_bound`: share of backlogged time in which merge threads waited on a core or on
    /// their number (`0.0` when not backlogged).
    pub fn merge_bound(&self) -> f64 {
        if self.backlogged_ns == 0 {
            0.0
        } else {
            let bound = self
                .merge_bound_ns
                .saturating_add(self.merge_bound_core_ns)
                .min(self.backlogged_ns);
            bound as f64 / self.backlogged_ns as f64
        }
    }

    /// Average number of busy worker threads during active wall time.
    pub fn avg_busy_threads(&self) -> f64 {
        if self.active_wall_ns == 0 {
            0.0
        } else {
            self.busy_thread_ns as f64 / self.active_wall_ns as f64
        }
    }
}

/// Options controlling a single [`execute_piece`] call.
#[derive(Default)]
pub struct MergeOptions<'a> {
    /// Optional override for dropping tombstones and range deletions (`None` follows the piece's
    /// `bottommost` flag; `Some(false)` retains tombstones even at the last level).
    pub drop_tombstones: Option<bool>,
    /// Optional shared write counter incremented as each output file is written.
    pub counters: Option<&'a DeviceCounters>,
    /// Optional block cache into which newly written files' filter parts and index blocks are
    /// installed once read-back succeeds.
    pub cache: Option<&'a BlockCache>,
    /// Optional pacer invoked with `PACE_CHUNK_BYTES` chunks when writing output files.
    pub pacer: Option<(&'a Mutex<Pacer>, &'a dyn Clock)>,
    /// Optional sleep override used when the pacer asks to wait (defaults to `thread::sleep`).
    pub sleep: Option<&'a dyn Fn(Duration)>,
    /// Optional override for checking whether an already-written file on disk may be adopted.
    pub adopt_existing: bool,
    /// Optional accumulator credited with monotonic nanoseconds spent blocked on device I/O
    /// during this piece.
    pub device_io_ns: Option<&'a AtomicU64>,
}

impl<'a> MergeOptions<'a> {
    /// Default options with crash file adoption enabled.
    pub fn with_adoption() -> MergeOptions<'a> {
        MergeOptions {
            adopt_existing: true,
            ..MergeOptions::default()
        }
    }
}

type IoTimer<'a> = (&'a AtomicU64, &'a dyn Clock);

fn io_timer<'a>(opts: &MergeOptions<'a>) -> Option<IoTimer<'a>> {
    match (opts.device_io_ns, opts.pacer) {
        (Some(acc), Some((_, clk))) => Some((acc, clk)),
        _ => None,
    }
}

fn time_io<R>(timer: Option<IoTimer<'_>>, f: impl FnOnce() -> R) -> R {
    let Some((acc, clk)) = timer else {
        return f();
    };
    let t0 = clk.now();
    let out = f();
    acc.fetch_add(clk.now().saturating_sub(t0), AtomOrd::Relaxed);
    out
}

struct TimedBlocks<'a, B: Blocks + ?Sized> {
    inner: &'a B,
    timer: Option<IoTimer<'a>>,
}

impl<B: Blocks + ?Sized> Blocks for TimedBlocks<'_, B> {
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError> {
        time_io(self.timer, || self.inner.read(slot, out))
    }
}

/// [`RunSource`] backed by a [`Dir`] and optional [`BlockCache`].
pub struct DirRunSource {
    dir: Arc<dyn Dir>,
    block_size: usize,
    parity: Parity,
    reads: Reads,
    cache: Option<Arc<BlockCache>>,
    io_timer: Option<(Arc<AtomicU64>, Arc<dyn Clock>)>,
}

impl DirRunSource {
    /// Creates a directory-backed [`RunSource`] for runs matching `settings`.
    pub fn new(
        dir: Arc<dyn Dir>,
        settings: &Settings,
        reads: Reads,
        cache: Option<Arc<BlockCache>>,
    ) -> DirRunSource {
        DirRunSource {
            dir,
            block_size: settings.block_size as usize,
            parity: settings.parity,
            reads,
            cache,
            io_timer: None,
        }
    }

    /// Attaches a monotonic clock and nanosecond accumulator charged for each input block read.
    pub fn with_io_timer(mut self, acc: Arc<AtomicU64>, clock: Arc<dyn Clock>) -> DirRunSource {
        self.io_timer = Some((acc, clock));
        self
    }
}

impl RunSource for DirRunSource {
    fn with_run<R>(
        &self,
        meta: &FileMeta,
        f: impl FnOnce(&Run, &dyn Blocks, Option<&BlockCache>) -> Result<R, RunError>,
    ) -> Result<R, RunError> {
        let timer = self
            .io_timer
            .as_ref()
            .map(|(acc, clk)| (acc.as_ref(), clk.as_ref()));
        let file = time_io(timer, || {
            self.dir.open(&meta.id.file_name()).map_err(RunError::Io)
        })?;
        let len = file.len().map_err(RunError::Io)?;
        let raw = FileBlocks::new(&*file, self.block_size, self.reads);
        let blocks = TimedBlocks { inner: &raw, timer };
        let run = Run::open(&blocks, meta.id, len, self.block_size, self.parity)?;
        f(&run, &blocks, self.cache.as_deref())
    }
}

/// Result of inspecting existing files on disk for crash adoption of a piece.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Adoption {
    /// No valid prefix of the piece's files exists on disk.
    None,
    /// A valid prefix (`index = 0..adopted.len()`) was found whole, not yet marked `last`.
    Partial(Vec<FileMeta>),
    /// Every file of the piece through the file marked `last = true` is already whole on disk.
    Complete(Vec<FileMeta>),
}

/// Hard upper bound on a single run file loaded into memory during crash prefix adoption (512 MiB).
const MAX_ADOPT_FILE_BYTES: u64 = 512 << 20;

/// Inspects `dir` for whole files `FileId(piece.boundary, piece.job, 0), 1, ...` whose frame,
/// parity, trailer, and footer match `expected_level`, `expected_inputs` (sorted ascending), and
/// `range`.
pub fn inspect_adoption(
    dir: &dyn Dir,
    piece: Piece,
    expected_level: u8,
    expected_inputs: &[FileId],
    range: &KeyRange,
    settings: &Settings,
    reads: Reads,
) -> Result<Adoption, RunError> {
    let bs = settings.block_size as usize;
    let base = settings.table_bytes.max(settings.piece_bytes);
    let max_len = base
        .saturating_add(base / 4)
        .saturating_add(64 << 20)
        .min(MAX_ADOPT_FILE_BYTES);
    let mut adopted: Vec<FileMeta> = Vec::new();
    let mut prev_last: Option<(Vec<u8>, bool)> = None;

    for idx in 0..=INDEX_MAX {
        let id = FileId::new(piece.boundary, u32::from(piece.job), idx)?;
        let name = id.file_name();
        if !dir.exists(&name).map_err(RunError::Io)? {
            break;
        }
        let Ok(file) = dir.open(&name) else {
            break;
        };
        let Ok(len) = file.len() else {
            break;
        };
        if len > max_len {
            break;
        }
        let Ok(len_usize) = usize::try_from(len) else {
            break;
        };
        let Ok(layout) = Layout::for_file(len, bs, settings.parity) else {
            break;
        };
        // Read whole file and check frames, parity, and trailer before trusting it.
        let mut image = vec![0u8; len_usize];
        if crate::run::read_exact(&*file, 0, &mut image, reads).is_err() {
            break;
        }
        if parity::check_written(&image, &layout, id).is_err() {
            break;
        }
        let img_blocks = crate::run::Image {
            bytes: &image,
            block_size: bs,
        };
        let Ok(run) = Run::open(&img_blocks, id, len, bs, settings.parity) else {
            break;
        };
        let footer = run.footer();
        if footer.id != id
            || footer.level != expected_level
            || footer.block_size != settings.block_size
            || footer.parity != settings.parity
            || footer.inputs.as_slice() != expected_inputs
        {
            break;
        }
        let Ok(hash) = run.footer_hash(&img_blocks) else {
            break;
        };
        let Ok(meta) = FileMeta::from_run(&run, &img_blocks, expected_level, hash) else {
            break;
        };
        if !range.contains_span(&meta.first_key, &meta.last_key, meta.last_key_exclusive) {
            break;
        }
        if let Some((ref pl, pe)) = prev_last {
            let strictly_after =
                meta.first_key.as_slice() > pl.as_slice() || (pe && meta.first_key == *pl);
            if !strictly_after {
                break;
            }
        }
        let is_last = footer.last;
        prev_last = Some((meta.last_key.clone(), meta.last_key_exclusive));
        adopted.push(meta);
        if is_last {
            return Ok(Adoption::Complete(adopted));
        }
    }

    if adopted.is_empty() {
        Ok(Adoption::None)
    } else {
        Ok(Adoption::Partial(adopted))
    }
}

/// Opens a single run file and streams entries one data block at a time (`O(block_size)` RAM).
struct OpenFileCursor<'a> {
    file: Box<dyn File>,
    run: Run,
    block_size: usize,
    reads: Reads,
    slot: u32,
    next_slot: u32,
    block_buf: Vec<u8>,
    entries: Vec<OwnedEntry>,
    at: usize,
    end: Option<Vec<u8>>,
    bytes_read: u64,
    timer: Option<IoTimer<'a>>,
}

impl<'a> OpenFileCursor<'a> {
    fn open(
        dir: &dyn Dir,
        meta: &FileMeta,
        settings: &Settings,
        reads: Reads,
        start: &[u8],
        end: Option<Vec<u8>>,
        timer: Option<IoTimer<'a>>,
    ) -> Result<OpenFileCursor<'a>, RunError> {
        let bs = settings.block_size as usize;
        let file = time_io(timer, || {
            dir.open(&meta.id.file_name()).map_err(RunError::Io)
        })?;
        let len = file.len().map_err(RunError::Io)?;
        let raw = FileBlocks::new(&*file, bs, reads);
        let blocks = TimedBlocks { inner: &raw, timer };
        let run = Run::open(&blocks, meta.id, len, bs, settings.parity)?;
        let data_blocks = run.footer().data_blocks;

        let mut cur = OpenFileCursor {
            file,
            run,
            block_size: bs,
            reads,
            slot: data_blocks,
            next_slot: data_blocks,
            block_buf: vec![0u8; bs],
            entries: Vec::new(),
            at: 0,
            end,
            bytes_read: 0,
            timer,
        };

        let dir_entries = &cur.run.footer().index;
        let d = dir_entries.partition_point(|e| e.last_key.as_slice() < start);
        if let Some(e) = dir_entries.get(d) {
            let mut ib = vec![0u8; bs];
            let raw = FileBlocks::new(&*cur.file, bs, reads);
            let blocks = TimedBlocks {
                inner: &raw,
                timer: cur.timer,
            };
            blocks.read(e.slot, &mut ib)?;
            cur.bytes_read += bs as u64;
            if crate::block::trailer_crc(&ib) != e.crc {
                return Err(FormatError::Damaged {
                    what: "an index block",
                    why: "its checksum is not the one its file names",
                }
                .into());
            }
            let index = crate::index::IndexBlock::parse(&ib, cur.run.footer().id, e.slot)?;
            if let Some(i) = (0..index.len()).find(|&i| index.entry(i).last_key >= start) {
                let mut slot = index.entry(i).slot;
                let mut j = i;
                while index.entry(j).kind == crate::block::BlockKind::LargeNext && j > 0 {
                    j -= 1;
                    slot = index.entry(j).slot;
                }
                cur.slot = slot;
                cur.load_block()?;
                cur.at = cur.entries.partition_point(|en| en.key.as_slice() < start);
            }
        }
        Ok(cur)
    }

    fn load_block(&mut self) -> Result<(), RunError> {
        self.entries.clear();
        self.at = 0;
        let footer = self.run.footer();
        if self.slot >= footer.data_blocks {
            return Ok(());
        }
        let bs = self.block_size;
        let raw = FileBlocks::new(&*self.file, bs, self.reads);
        let blocks = TimedBlocks {
            inner: &raw,
            timer: self.timer,
        };
        blocks.read(self.slot, &mut self.block_buf)?;
        self.bytes_read += bs as u64;
        let header = crate::block::check(&self.block_buf, footer.id, self.slot)?;
        match header.kind {
            crate::block::BlockKind::Data => {
                let data = crate::block::DataBlock::parse(&self.block_buf, footer.id, self.slot)?;
                self.entries.extend(data.iter().map(|e| OwnedEntry {
                    op: e.op,
                    key: e.key.to_vec(),
                    value: e.value.to_vec(),
                }));
                self.next_slot = self.slot + 1;
            }
            crate::block::BlockKind::Large => {
                let key = crate::block::large_key(&self.block_buf)?;
                let vlen = crate::block::get32(&self.block_buf, crate::block::HEADER + 3) as usize;
                let n = crate::block::large_blocks(bs, key.len(), vlen);
                let end_slot = usize::try_from(self.slot)
                    .ok()
                    .and_then(|s| s.checked_add(n));
                if end_slot.is_none_or(|e| e > footer.data_blocks as usize) {
                    return Err(FormatError::Damaged {
                        what: "a large entry",
                        why: "its blocks run past the file's data",
                    }
                    .into());
                }
                let Some(total_bytes) = n.checked_mul(bs) else {
                    return Err(FormatError::Damaged {
                        what: "a large entry",
                        why: "its blocks run past the file's data",
                    }
                    .into());
                };
                let mut all = vec![0u8; total_bytes];
                all[..bs].copy_from_slice(&self.block_buf);
                if n > 1 {
                    blocks.read(self.slot + 1, &mut all[bs..])?;
                    self.bytes_read += ((n - 1) * bs) as u64;
                }
                let large = crate::block::read_large(&all, bs, footer.id, self.slot)?;
                self.next_slot = self
                    .slot
                    .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
                self.entries.push(OwnedEntry {
                    op: large.op,
                    key: large.key,
                    value: large.value,
                });
            }
            _ => {
                return Err(FormatError::Damaged {
                    what: "a run's data",
                    why: "a block in it is of another kind",
                }
                .into());
            }
        }
        Ok(())
    }

    fn next_entry(&mut self) -> Result<Option<OwnedEntry>, RunError> {
        loop {
            if self.slot >= self.run.footer().data_blocks {
                return Ok(None);
            }
            if self.at < self.entries.len() {
                if self
                    .end
                    .as_deref()
                    .is_some_and(|hi| self.entries[self.at].key.as_slice() >= hi)
                {
                    self.slot = self.run.footer().data_blocks;
                    return Ok(None);
                }
                let e = std::mem::replace(
                    &mut self.entries[self.at],
                    OwnedEntry {
                        op: Op::Put,
                        key: Vec::new(),
                        value: Vec::new(),
                    },
                );
                self.at += 1;
                return Ok(Some(e));
            }
            self.slot = self.next_slot;
            self.load_block()?;
        }
    }
}

/// Streams across a single sorted input [`RunGroup`], holding at most one open file and one block
/// buffer at a time.
struct StreamRun<'a> {
    files: Vec<FileMeta>,
    next_file: usize,
    current: Option<OpenFileCursor<'a>>,
    ranges: Vec<(Vec<u8>, Vec<u8>)>,
    range_idx: usize,
    start: Vec<u8>,
    end: Option<Vec<u8>>,
    settings: &'a Settings,
    reads: Reads,
    bytes_read: u64,
    timer: Option<IoTimer<'a>>,
}

impl<'a> StreamRun<'a> {
    fn new(
        files: Vec<FileMeta>,
        range: &KeyRange,
        settings: &'a Settings,
        reads: Reads,
        timer: Option<IoTimer<'a>>,
    ) -> StreamRun<'a> {
        let mut ranges = Vec::new();
        for f in &files {
            for (s, e) in &f.ranges {
                if let Some(pair) = range.clip_pair(s, e) {
                    ranges.push(pair);
                }
            }
        }
        StreamRun {
            files,
            next_file: 0,
            current: None,
            ranges: erase::coalesce(ranges),
            range_idx: 0,
            start: range.start.clone().unwrap_or_default(),
            end: range.end.clone(),
            settings,
            reads,
            bytes_read: 0,
            timer,
        }
    }

    fn next_entry(&mut self, dir: &dyn Dir) -> Result<Option<OwnedEntry>, RunError> {
        loop {
            if let Some(ref mut cur) = self.current {
                if let Some(e) = cur.next_entry()? {
                    return Ok(Some(e));
                }
                self.bytes_read = self.bytes_read.saturating_add(cur.bytes_read);
                self.current = None;
            }
            if self.next_file >= self.files.len() {
                return Ok(None);
            }
            let meta = &self.files[self.next_file];
            self.next_file += 1;
            if meta.counts.entries == 0 {
                continue;
            }
            let cur = OpenFileCursor::open(
                dir,
                meta,
                self.settings,
                self.reads,
                &self.start,
                self.end.clone(),
                self.timer,
            )?;
            self.current = Some(cur);
        }
    }

    fn range_covers(&mut self, key: &[u8]) -> bool {
        while self.range_idx < self.ranges.len() && self.ranges[self.range_idx].1.as_slice() <= key
        {
            self.range_idx += 1;
        }
        self.range_idx < self.ranges.len() && self.ranges[self.range_idx].0.as_slice() <= key
    }

    fn total_bytes_read(&self) -> u64 {
        self.bytes_read
            .saturating_add(self.current.as_ref().map_or(0, |c| c.bytes_read))
    }
}

fn pace_bytes(opts: &MergeOptions<'_>, bytes: u64) {
    let Some((pacer_mu, clock)) = opts.pacer else {
        return;
    };
    let mut left = bytes;
    while left > 0 {
        let chunk = left.min(PACE_CHUNK_BYTES);
        left -= chunk;
        let wait_ns = {
            let mut pacer = pacer_mu.lock().unwrap_or_else(|e| e.into_inner());
            pacer.reserve(clock.now(), chunk)
        };
        if wait_ns > 0 {
            let dur = Duration::from_nanos(wait_ns);
            if let Some(sleep) = opts.sleep {
                sleep(dur);
            } else {
                std::thread::sleep(dur);
            }
        }
    }
}

fn builder_capacity(cut_bytes: u64, block_size: u32, hint_bytes: u64) -> usize {
    let bs = u64::from(block_size);
    let target = cut_bytes.min(hint_bytes.max(bs * 4));
    let with_overhead = target.saturating_add(target / 6).saturating_add(bs * 8);
    with_overhead.min(68 << 20) as usize
}

/// Emits cut single-table (below L0) run files with deferred `last` marking so only the final
/// file of the piece sets `footer.last = true`, overlapping read-back via [`RunWriter`].
struct PieceFileEmitter<'a, 's> {
    piece: Piece,
    dst_level: u8,
    last_level: bool,
    first_position: u64,
    last_position: u64,
    input_ids: Vec<FileId>,
    settings: &'s Settings,
    cut_bytes: u64,
    hint_bytes: u64,
    next_index: u32,
    open: Option<(RunBuilder<'s>, u16)>,
    retained_ranges: Vec<(Vec<u8>, Vec<u8>)>,
    next_range: usize,
    moved_starts: Vec<Vec<u8>>,
    next_moved: usize,
    adopted: &'a [FileMeta],
    writer: RunWriter,
    written: Vec<FileMeta>,
    pending_pinned: HashMap<FileId, PinnedBlocks>,
    stats: PieceStats,
    opts: &'a MergeOptions<'a>,
}

impl<'a, 's> PieceFileEmitter<'a, 's> {
    fn open_new(&mut self, table: u16) -> Result<(), RunError> {
        let id = FileId::new(
            self.piece.boundary,
            u32::from(self.piece.job),
            self.next_index,
        )?;
        self.next_index = self
            .next_index
            .checked_add(1)
            .ok_or(FormatError::OutOfRange {
                what: "file index",
                value: u64::from(INDEX_MAX) + 1,
                least: 0,
                most: u64::from(INDEX_MAX),
            })?;
        let spec = RunSpec {
            id,
            level: self.dst_level,
            last_level: self.last_level,
            last: false,
            first_position: self.first_position,
            last_position: self.last_position,
            inputs: self.input_ids.clone(),
        };
        let cap = builder_capacity(self.cut_bytes, self.settings.block_size, self.hint_bytes);
        self.open = Some((RunBuilder::with_capacity(spec, self.settings, cap), table));
        Ok(())
    }

    fn drain_checked(&mut self) -> Result<(), RunError> {
        let checked = time_io(io_timer(self.opts), || self.writer.take_checked());
        for c in checked {
            c.outcome?;
            if let Some(parts) = self.pending_pinned.remove(&c.id)
                && let Some(cache) = self.opts.cache
            {
                cache.install(c.id, parts);
            }
        }
        Ok(())
    }

    fn flush_open(&mut self, is_last: bool) -> Result<(), RunError> {
        let Some((mut builder, _)) = self.open.take() else {
            return Ok(());
        };
        if builder.is_empty() {
            return Ok(());
        }
        builder.set_last(is_last);
        let ranges = builder.ranges().to_vec();
        let idx = builder.id().index() as usize;
        let built = builder.finish()?;
        let meta = FileMeta::from_built(&built, ranges);

        if let Some(prev) = self.adopted.get(idx)
            && prev.id == meta.id
            && prev.len == meta.len
            && prev.footer_hash == meta.footer_hash
            && prev.counts == meta.counts
            && prev.first_key == meta.first_key
            && prev.last_key == meta.last_key
        {
            self.stats.files_adopted += 1;
            self.written.push(prev.at_level(self.dst_level));
            return Ok(());
        }

        let len = built.image.len() as u64;
        pace_bytes(self.opts, len);
        time_io(io_timer(self.opts), || self.writer.write(&built))?;
        self.stats.bytes_written = self.stats.bytes_written.saturating_add(len);
        if let Some(c) = self.opts.counters {
            c.add_written(len);
        }
        if self.opts.cache.is_some() && !built.pinned.is_empty() {
            self.pending_pinned.insert(meta.id, built.pinned);
        }
        self.written.push(meta);
        self.drain_checked()
    }

    fn attach_ranges_before(&mut self, table: u16, limit: &[u8]) -> Result<(), RunError> {
        while self.next_range < self.retained_ranges.len() {
            let rt = table_of(&self.retained_ranges[self.next_range].0).unwrap_or(u16::MAX);
            if rt != table || self.retained_ranges[self.next_range].0.as_slice() >= limit {
                break;
            }
            if self.open.is_none() {
                self.open_new(table)?;
            }
            if self.retained_ranges[self.next_range].1.as_slice() <= limit {
                let (s, e) = self.retained_ranges[self.next_range].clone();
                self.open.as_mut().expect("opened").0.add_range(&s, &e)?;
                self.next_range += 1;
            } else {
                let s = self.retained_ranges[self.next_range].0.clone();
                self.open.as_mut().expect("opened").0.add_range(&s, limit)?;
                self.retained_ranges[self.next_range].0 = limit.to_vec();
                break;
            }
        }
        Ok(())
    }

    fn attach_all_ranges_before(&mut self, limit: &[u8]) -> Result<(), RunError> {
        while self.next_range < self.retained_ranges.len() {
            if self.retained_ranges[self.next_range].0.as_slice() >= limit {
                break;
            }
            if self.open.is_none() {
                let t = table_of(&self.retained_ranges[self.next_range].0).unwrap_or(0);
                self.open_new(t)?;
            }
            if self.retained_ranges[self.next_range].1.as_slice() <= limit {
                let (s, e) = self.retained_ranges[self.next_range].clone();
                self.open.as_mut().expect("opened").0.add_range(&s, &e)?;
                self.next_range += 1;
            } else {
                let s = self.retained_ranges[self.next_range].0.clone();
                self.open.as_mut().expect("opened").0.add_range(&s, limit)?;
                self.retained_ranges[self.next_range].0 = limit.to_vec();
                break;
            }
        }
        Ok(())
    }

    /// Closes the current output file whenever a moved input file (or cross-table touching range
    /// boundary at level 0) falls strictly between earlier output items and `next_key`, so no
    /// written file's `[first_key, last_key]` span ever straddles a moved file in the same
    /// [`RunGroup`].
    fn flush_if_crossed_moved(&mut self, table: u16, next_key: &[u8]) -> Result<(), RunError> {
        while self.next_moved < self.moved_starts.len()
            && self.moved_starts[self.next_moved].as_slice() <= next_key
        {
            let cut_at = self.moved_starts[self.next_moved].clone();
            if self.dst_level > 0 {
                let cur_t = self.open.as_ref().map_or(table, |(_, t)| *t);
                self.attach_ranges_before(cur_t, &cut_at)?;
            } else {
                self.attach_all_ranges_before(&cut_at)?;
            }
            if self.open.as_ref().is_some_and(|(b, _)| !b.is_empty()) {
                self.flush_open(false)?;
            }
            self.next_moved += 1;
        }
        Ok(())
    }

    fn attach_remaining_ranges_for_table(&mut self, table: u16) -> Result<(), RunError> {
        while self.next_range < self.retained_ranges.len() {
            let rt = table_of(&self.retained_ranges[self.next_range].0).unwrap_or(u16::MAX);
            if rt != table {
                break;
            }
            let s_key = self.retained_ranges[self.next_range].0.clone();
            self.flush_if_crossed_moved(table, &s_key)?;
            if self.open.is_none() {
                self.open_new(table)?;
            }
            let (s, e) = &self.retained_ranges[self.next_range];
            self.open.as_mut().expect("opened").0.add_range(s, e)?;
            self.next_range += 1;
        }
        Ok(())
    }

    fn flush_range_only_tables_before(&mut self, limit_table: Option<u16>) -> Result<(), RunError> {
        while self.next_range < self.retained_ranges.len() {
            let rt = table_of(&self.retained_ranges[self.next_range].0).unwrap_or(u16::MAX);
            if limit_table.is_some_and(|t| rt >= t) {
                break;
            }
            if let Some((_, cur_t)) = self.open {
                if cur_t == rt {
                    self.attach_remaining_ranges_for_table(rt)?;
                    continue;
                }
                self.attach_remaining_ranges_for_table(cur_t)?;
                self.flush_open(false)?;
            }
            self.open_new(rt)?;
            self.attach_remaining_ranges_for_table(rt)?;
            // Leave open until we know whether another file follows (so `last = true` is set if
            // this range-only file is the final file of the piece).
        }
        Ok(())
    }

    fn push_entry(&mut self, op: Op, key: &[u8], value: &[u8]) -> Result<(), RunError> {
        let table = table_of(key).ok_or(FormatError::Refused {
            what: "a key",
            why: "it is shorter than a table's id",
        })?;

        // 1. If an open builder belongs to an earlier table, attach its trailing ranges and keep
        //    or flush it before any intermediate range-only tables.
        if let Some((_, cur_t)) = self.open
            && cur_t != table
            && self.dst_level > 0
        {
            self.attach_remaining_ranges_for_table(cur_t)?;
            self.flush_open(false)?;
        }

        // 2. Emit any range-only tables strictly before `table`.
        if self.dst_level > 0 {
            self.flush_range_only_tables_before(Some(table))?;
            if let Some((_, cur_t)) = self.open
                && cur_t != table
            {
                self.flush_open(false)?;
            }
        }

        // 3. Never let a written file's span straddle an unwritten moved file.
        self.flush_if_crossed_moved(table, key)?;

        // 4. Cut within the same table at `cut_bytes` (logical key + value bytes, splitting any
        //    retained range crossing `key`).
        if self.dst_level > 0
            && self
                .open
                .as_ref()
                .is_some_and(|(b, _)| !b.is_empty() && b.logical_bytes() >= self.cut_bytes)
        {
            self.attach_ranges_before(table, key)?;
            self.flush_open(false)?;
        }

        if self.open.is_none() {
            self.open_new(table)?;
        }
        self.open.as_mut().expect("opened").0.add(op, key, value)?;
        self.stats.entries_written += 1;
        Ok(())
    }

    fn finish(mut self) -> Result<(Vec<FileMeta>, PieceStats), RunError> {
        if self.dst_level == 0 {
            while self.next_range < self.retained_ranges.len() {
                let s_key = self.retained_ranges[self.next_range].0.clone();
                self.flush_if_crossed_moved(0, &s_key)?;
                if self.open.is_none() {
                    let t = table_of(&self.retained_ranges[self.next_range].0).unwrap_or(0);
                    self.open_new(t)?;
                }
                let (s, e) = &self.retained_ranges[self.next_range];
                self.open.as_mut().expect("opened").0.add_range(s, e)?;
                self.next_range += 1;
            }
            self.flush_open(true)?;
        } else {
            if let Some((_, cur_t)) = self.open {
                self.attach_remaining_ranges_for_table(cur_t)?;
            }
            self.flush_range_only_tables_before(None)?;
            self.flush_open(true)?;
        }

        let cache = self.opts.cache;
        let finished = time_io(io_timer(self.opts), || self.writer.finish());
        for c in finished {
            c.outcome?;
            if let Some(parts) = self.pending_pinned.remove(&c.id)
                && let Some(cache) = cache
            {
                cache.install(c.id, parts);
            }
        }
        Ok((self.written, self.stats))
    }
}

/// Executes a single [`PlannedPiece`] against `dir`, writing new output runs under temporary
/// names, reading them back whole via `reads`, renaming them to their deterministic [`FileId`]s,
/// and syncing the directory.
pub fn execute_piece(
    dir: Arc<dyn Dir>,
    piece: &PlannedPiece,
    settings: &Settings,
    reads: Reads,
    opts: &MergeOptions<'_>,
) -> Result<PieceOutput, RunError> {
    execute_piece_with_sealing(dir, piece, settings, reads, opts, None)
}

/// Executes a single [`PlannedPiece`] against `dir` with an optional two-layer
/// [`DiskStoreSealing`] context for lazy re-encryption and [`SetAside::Withheld`] isolation.
pub fn execute_piece_with_sealing(
    dir: Arc<dyn Dir>,
    piece: &PlannedPiece,
    settings: &Settings,
    reads: Reads,
    opts: &MergeOptions<'_>,
    sealing: Option<&DiskStoreSealing>,
) -> Result<PieceOutput, RunError> {
    match &piece.kind {
        PieceKind::EraseCut {
            target,
            level,
            last_level,
            erase: erase_ranges,
            ..
        } => execute_erase_cut(
            dir,
            piece.id,
            target,
            *level,
            *last_level,
            erase_ranges,
            settings,
            reads,
            opts,
        ),
        PieceKind::Merge {
            dst_level,
            last_level,
            bottommost,
            input_runs,
            inputs,
            erased,
            range,
            ..
        } => execute_merge_piece(
            dir,
            piece.id,
            *dst_level,
            *last_level,
            *bottommost,
            input_runs,
            inputs,
            erased,
            range,
            settings,
            reads,
            opts,
            sealing,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_erase_cut(
    dir: Arc<dyn Dir>,
    piece: Piece,
    target: &FileMeta,
    level: u8,
    last_level: bool,
    erase_ranges: &[(Vec<u8>, Vec<u8>)],
    settings: &Settings,
    reads: Reads,
    opts: &MergeOptions<'_>,
) -> Result<PieceOutput, RunError> {
    if opts.adopt_existing
        && let Adoption::Complete(adopted) = inspect_adoption(
            &*dir,
            piece,
            level,
            &[target.id],
            &KeyRange::all(),
            settings,
            reads,
        )?
    {
        let n = adopted.len() as u64;
        return Ok(PieceOutput {
            piece,
            written: adopted,
            moved: Vec::new(),
            stats: PieceStats {
                files_adopted: n,
                ..PieceStats::default()
            },
        });
    }

    let timer = io_timer(opts);
    let bs = settings.block_size as usize;
    let file = time_io(timer, || {
        dir.open(&target.id.file_name()).map_err(RunError::Io)
    })?;
    let len = file.len().map_err(RunError::Io)?;
    let raw = FileBlocks::new(&*file, bs, reads);
    let blocks = TimedBlocks { inner: &raw, timer };
    let run = Run::open(&blocks, target.id, len, bs, settings.parity)?;
    let out_id = FileId::new(piece.boundary, u32::from(piece.job), 0)?;
    let cap = builder_capacity(len, settings.block_size, len);
    let outcome = erase::cut_run(
        &run,
        &blocks,
        out_id,
        level,
        last_level,
        erase_ranges,
        settings,
        cap,
    )?;
    drop(file);

    let mut stats = PieceStats {
        bytes_read: len,
        entries_read: outcome.entries_read,
        entries_written: outcome.entries_read.saturating_sub(outcome.entries_dropped),
        ..PieceStats::default()
    };
    let mut written = Vec::new();
    if let Some(built) = outcome.built {
        let meta = FileMeta::from_built(&built, outcome.ranges);
        let wlen = built.image.len() as u64;
        pace_bytes(opts, wlen);
        let mut writer = RunWriter::new(dir, reads);
        time_io(timer, || writer.write(&built))?;
        let finished = time_io(timer, || writer.finish());
        for c in finished {
            c.outcome?;
        }
        stats.bytes_written = wlen;
        if let Some(c) = opts.counters {
            c.add_written(wlen);
        }
        if let Some(cache) = opts.cache
            && !built.pinned.is_empty()
        {
            cache.install(meta.id, built.pinned);
        }
        written.push(meta);
    }

    Ok(PieceOutput {
        piece,
        written,
        moved: Vec::new(),
        stats,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_merge_piece(
    dir: Arc<dyn Dir>,
    piece: Piece,
    dst_level: u8,
    last_level: bool,
    bottommost: bool,
    input_runs: &[RunGroup],
    inputs: &[FileMeta],
    erased: &[(Vec<u8>, Vec<u8>)],
    range: &KeyRange,
    settings: &Settings,
    reads: Reads,
    opts: &MergeOptions<'_>,
    sealing: Option<&DiskStoreSealing>,
) -> Result<PieceOutput, RunError> {
    let drop_tombstones = opts.drop_tombstones.unwrap_or(bottommost);
    let erased_clean = erase::coalesce(erased.to_vec());
    let force_reencrypt =
        sealing.is_some_and(|s| inputs.iter().any(|f| s.file_needs_reencrypt(f.id)));
    let (moved_raw, to_merge) = if force_reencrypt {
        (Vec::new(), inputs.to_vec())
    } else {
        rule::partition_moved_inputs(inputs, range, dst_level, drop_tombstones, &erased_clean)
    };
    let moved: Vec<FileMeta> = moved_raw
        .into_iter()
        .map(|f| f.at_level(dst_level))
        .collect();

    if to_merge.is_empty() {
        return Ok(PieceOutput {
            piece,
            written: Vec::new(),
            stats: PieceStats {
                files_moved: moved.len() as u64,
                ..PieceStats::default()
            },
            moved,
        });
    }

    let mut input_ids: Vec<FileId> = to_merge.iter().map(|f| f.id).collect();
    input_ids.sort_unstable();
    input_ids.dedup();
    let merge_id_set: HashSet<FileId> = input_ids.iter().copied().collect();

    let adopted = if opts.adopt_existing {
        match inspect_adoption(&*dir, piece, dst_level, &input_ids, range, settings, reads)? {
            Adoption::Complete(files) => {
                let n = files.len() as u64;
                return Ok(PieceOutput {
                    piece,
                    written: files,
                    stats: PieceStats {
                        files_moved: moved.len() as u64,
                        files_adopted: n,
                        ..PieceStats::default()
                    },
                    moved,
                });
            }
            Adoption::Partial(files) => files,
            Adoption::None => Vec::new(),
        }
    } else {
        Vec::new()
    };

    let first_position = to_merge.iter().map(|f| f.first_position).min().unwrap_or(0);
    let last_position = to_merge
        .iter()
        .map(|f| f.last_position)
        .max()
        .unwrap_or(first_position);
    let hint_bytes: u64 = to_merge
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.len));

    // Build one streaming run per input RunGroup in strict newest-to-oldest order.
    let mut streams: Vec<StreamRun<'_>> = Vec::new();
    for g in input_runs {
        let mut files: Vec<FileMeta> = g
            .files
            .iter()
            .filter(|f| merge_id_set.contains(&f.id))
            .cloned()
            .collect();
        if files.is_empty() {
            continue;
        }
        files.sort_by(|a, b| a.first_key.cmp(&b.first_key).then_with(|| a.id.cmp(&b.id)));
        streams.push(StreamRun::new(
            files,
            range,
            settings,
            reads,
            io_timer(opts),
        ));
    }

    // Collect retained output range deletions (dropped when `drop_tombstones` is true).
    let retained_ranges = if drop_tombstones {
        Vec::new()
    } else {
        let mut all = Vec::new();
        for s in &streams {
            all.extend(s.ranges.iter().cloned());
        }
        let coalesced = erase::coalesce(all);
        erase::subtract(&coalesced, &erased_clean)
    };

    #[derive(Eq, PartialEq)]
    struct HeapItem {
        key: Vec<u8>,
        rank: usize,
        op: Op,
        value: Vec<u8>,
    }
    impl Ord for HeapItem {
        fn cmp(&self, other: &Self) -> Ordering {
            other
                .key
                .cmp(&self.key)
                .then_with(|| other.rank.cmp(&self.rank))
        }
    }
    impl PartialOrd for HeapItem {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }

    let mut heap = BinaryHeap::with_capacity(streams.len());
    for (rank, s) in streams.iter_mut().enumerate() {
        if let Some(e) = s.next_entry(&*dir)? {
            heap.push(HeapItem {
                key: e.key,
                rank,
                op: e.op,
                value: e.value,
            });
        }
    }

    let mut moved_starts: Vec<Vec<u8>> = moved.iter().map(|f| f.first_key.clone()).collect();
    if dst_level == 0 {
        for w in retained_ranges.windows(2) {
            if w[0].1 == w[1].0 {
                moved_starts.push(w[1].0.clone());
            }
        }
    }
    moved_starts.sort_unstable();
    moved_starts.dedup();

    let mut emitter = PieceFileEmitter {
        piece,
        dst_level,
        last_level,
        first_position,
        last_position,
        input_ids,
        settings,
        cut_bytes: rule::file_cut_bytes(settings),
        hint_bytes,
        next_index: 0,
        open: None,
        retained_ranges: retained_ranges.clone(),
        next_range: 0,
        moved_starts,
        next_moved: 0,
        adopted: &adopted,
        writer: RunWriter::new(dir.clone(), reads),
        written: Vec::new(),
        pending_pinned: HashMap::new(),
        stats: PieceStats {
            files_moved: moved.len() as u64,
            ..PieceStats::default()
        },
        opts,
    };

    let mut retained_rc = RangeCursor::new(&retained_ranges);
    let mut erased_rc = RangeCursor::new(&erased_clean);
    let mut same_key: Vec<HeapItem> = Vec::with_capacity(streams.len());
    let mut app_counts: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    let mut total_entries_read = 0u64;

    while let Some(first) = heap.pop() {
        let key = first.key.clone();
        same_key.clear();
        same_key.push(first);
        while heap.peek().is_some_and(|h| h.key == key) {
            same_key.push(heap.pop().expect("peeked"));
        }
        let n_seen = same_key.len() as u64;
        total_entries_read += n_seen;

        let tid = table_of(&key).unwrap_or(0);
        let t_spec = settings.table(tid);
        let lanes = t_spec.map_or(0, |t| usize::from(t.kind));
        let is_appended = t_spec.is_some_and(|t| t.appended);

        let killed_by_erased = erased_rc.covers(&key);
        let covered_retained = !drop_tombstones && retained_rc.covers(&key);

        if killed_by_erased {
            if is_appended {
                let e = app_counts.entry(tid).or_default();
                e.0 += n_seen;
                e.1 += n_seen;
            }
        } else {
            let mut run_inputs: Vec<RunKeyInput<'_>> = Vec::with_capacity(same_key.len() + 2);
            let mut sk = 0usize;
            for (rank, s) in streams.iter_mut().enumerate() {
                let pt = if sk < same_key.len() && same_key[sk].rank == rank {
                    let item = &same_key[sk];
                    sk += 1;
                    Some((item.op, item.value.as_slice()))
                } else {
                    None
                };
                let rdel = s.range_covers(&key);
                if pt.is_some() || rdel {
                    run_inputs.push((pt, rdel));
                }
            }
            let (resolved, cancelled) =
                erase::resolve_key(lanes, drop_tombstones, covered_retained, &run_inputs);
            drop(run_inputs);
            if is_appended {
                let e = app_counts.entry(tid).or_default();
                e.0 += n_seen;
                e.1 += cancelled;
            }
            if let Some((op, val)) = resolved {
                if op == Op::Put
                    && let Some(s) = sealing
                    && let Some(hook) = s.value_hook()
                {
                    match hook.compact_value(&key, &val) {
                        Ok(ValueCompaction::Keep(new_val)) => {
                            emitter.push_entry(Op::Put, &key, &new_val)?;
                        }
                        Ok(ValueCompaction::PreserveErased(marker)) => {
                            emitter.push_entry(Op::Put, &key, &marker)?;
                        }
                        Ok(ValueCompaction::Drop) => {}
                        Err(err) => {
                            if let Some(aside) = err.as_set_aside() {
                                s.record_set_aside(aside);
                                emitter.push_entry(Op::Put, &key, &val)?;
                            } else {
                                return Err(RunError::Io(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    err.to_string(),
                                )));
                            }
                        }
                    }
                } else {
                    emitter.push_entry(op, &key, &val)?;
                }
            }
        }

        for item in same_key.drain(..) {
            if let Some(next) = streams[item.rank].next_entry(&*dir)? {
                heap.push(HeapItem {
                    key: next.key,
                    rank: item.rank,
                    op: next.op,
                    value: next.value,
                });
            }
        }
    }

    let bytes_read: u64 = streams
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.total_bytes_read()));
    let (written, mut stats) = emitter.finish()?;
    stats.bytes_read = bytes_read;
    stats.entries_read = total_entries_read;
    stats.appended = app_counts
        .into_iter()
        .map(
            |(table, (entries_read, entries_cancelled))| TableCancellation {
                table,
                entries_read,
                entries_cancelled,
            },
        )
        .collect();

    Ok(PieceOutput {
        piece,
        written,
        moved,
        stats,
    })
}

/// Identifies a partition registered on a shared store device scheduler or pool.
pub type PartitionId = u64;

#[derive(Clone, Copy, Debug)]
struct InflightMeta {
    merge_seq: Option<(u64, u32)>,
    estimated_bytes: u64,
    /// Target worker count when this piece was dispatched.
    dispatched_threads: usize,
}

/// Sans-IO priority and bound scheduler shared across all partitions on one store device.
///
/// Enforces:
/// 1. Flushes and flush read-backs before merge pieces.
/// 2. View-change holds (at most 10 s in any 60 s).
/// 3. Optional per-partition sweep holds.
/// 4. Oldest merge boundary first, rotating tie-breaks across partitions in turn, and within one
///    merge strictly the lowest piece sequence not yet started (so pieces start in key order).
/// 5. The two early-piece bounds:
///    - window bound: `seq < lowest_uninstalled + bound_threads`, and
///    - held-output bound: `total_held_bytes + inflight_non_lowest_bytes + piece.estimated_bytes
///      <= bound_threads * piece_bytes`, unless `seq == lowest_uninstalled` (which installs
///      immediately on completion).
#[derive(Debug)]
pub struct DeviceScheduler {
    threads: usize,
    bound_threads: usize,
    piece_bytes: u64,
    active_flushes: usize,
    view_hold: ViewHold,
    sweep_holds: HashMap<PartitionId, SweepHold>,
    queued: BTreeMap<(PartitionId, Piece), PlannedPiece>,
    in_flight: HashMap<(PartitionId, Piece), InflightMeta>,
    /// Merge pieces finished executing but not yet installed (`(merge_id, seq, dispatched_threads)`).
    finished_uninstalled: HashMap<(PartitionId, Piece), (u64, u32, usize)>,
    lowest_uninstalled: HashMap<(PartitionId, u64), u32>,
    held_bytes_by_partition: HashMap<PartitionId, u64>,
    rr_cursor: PartitionId,
}

impl DeviceScheduler {
    /// Creates a scheduler for `threads` merge workers and maximum `piece_bytes` per piece.
    pub fn new(threads: usize, piece_bytes: u64) -> DeviceScheduler {
        let t = threads.max(1);
        DeviceScheduler {
            threads: t,
            bound_threads: t,
            piece_bytes: piece_bytes.max(1),
            active_flushes: 0,
            view_hold: ViewHold::new(),
            sweep_holds: HashMap::new(),
            queued: BTreeMap::new(),
            in_flight: HashMap::new(),
            finished_uninstalled: HashMap::new(),
            lowest_uninstalled: HashMap::new(),
            held_bytes_by_partition: HashMap::new(),
            rr_cursor: 0,
        }
    }

    fn recompute_bound_threads(&mut self) {
        let max_inflight = self
            .in_flight
            .values()
            .map(|m| m.dispatched_threads)
            .max()
            .unwrap_or(0);
        let max_held = self
            .finished_uninstalled
            .values()
            .map(|&(_, _, dt)| dt)
            .max()
            .unwrap_or(0);
        self.bound_threads = self.threads.max(max_inflight).max(max_held);
    }

    fn is_seq_installed(&self, partition: PartitionId, mid: u64, seq: u32) -> bool {
        self.lowest_uninstalled
            .get(&(partition, mid))
            .is_none_or(|&lo| seq < lo)
    }

    /// Current worker thread count.
    pub fn threads(&self) -> usize {
        self.threads
    }

    /// Active thread count governing the window and held-output bounds (retains the old higher
    /// count until pieces started under it finish installing).
    pub fn bound_threads(&self) -> usize {
        self.bound_threads
    }

    /// Maximum held output bytes allowed on the device before restricting non-lowest pieces.
    pub fn held_bytes_limit(&self) -> u64 {
        (self.bound_threads as u64).saturating_mul(self.piece_bytes)
    }

    /// Total bytes currently held by early-finished pieces across all partitions on this device.
    pub fn total_held_bytes(&self) -> u64 {
        self.held_bytes_by_partition
            .values()
            .fold(0u64, |a, &b| a.saturating_add(b))
    }

    /// Estimated bytes of already-dispatched non-lowest merge pieces currently executing.
    pub fn inflight_non_lowest_bytes(&self) -> u64 {
        self.in_flight
            .iter()
            .filter_map(|(&(part, _), meta)| {
                let (mid, seq) = meta.merge_seq?;
                let lowest = self
                    .lowest_uninstalled
                    .get(&(part, mid))
                    .copied()
                    .unwrap_or(seq);
                (seq > lowest).then_some(meta.estimated_bytes)
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Lowers or raises the target worker count; when lowered, keeps `bound_threads` at the
    /// highest worker count under which any still-uninstalled piece was dispatched.
    pub fn set_threads(&mut self, new_threads: usize) {
        self.threads = new_threads.max(1);
        self.recompute_bound_threads();
    }

    /// Marks that a flush or flush read-back is active on the device (prioritized ahead of merge
    /// pieces).
    pub fn begin_flush(&mut self) {
        self.active_flushes += 1;
    }

    /// Marks a flush or flush read-back complete.
    pub fn end_flush(&mut self) {
        self.active_flushes = self.active_flushes.saturating_sub(1);
    }

    /// Mutable reference to the device's view-change hold tracker.
    pub fn view_hold_mut(&mut self) -> &mut ViewHold {
        &mut self.view_hold
    }

    /// Sets or clears a sweep hold on `partition`.
    pub fn set_sweep_hold(&mut self, partition: PartitionId, hold: SweepHold) {
        if !hold.is_active() {
            self.sweep_holds.remove(&partition);
        } else {
            self.sweep_holds.insert(partition, hold);
        }
    }

    /// Enqueues a planned piece for `partition`.
    pub fn enqueue(&mut self, partition: PartitionId, piece: PlannedPiece) {
        if let Some((mid, seq)) = piece.merge_seq() {
            self.lowest_uninstalled
                .entry((partition, mid))
                .and_modify(|v| *v = (*v).min(seq))
                .or_insert(seq);
        }
        self.queued.insert((partition, piece.id), piece);
    }

    /// Updates a merge's lowest uninstalled piece sequence and `partition`'s current held bytes
    /// after an install or early completion.
    pub fn update_partition_state(
        &mut self,
        partition: PartitionId,
        merge_lowest: Option<(u64, Option<u32>)>,
        held_bytes: u64,
    ) {
        if held_bytes == 0 {
            self.held_bytes_by_partition.remove(&partition);
        } else {
            self.held_bytes_by_partition.insert(partition, held_bytes);
        }
        if let Some((mid, lowest)) = merge_lowest {
            match lowest {
                Some(seq) => {
                    self.lowest_uninstalled.insert((partition, mid), seq);
                }
                None => {
                    self.lowest_uninstalled.remove(&(partition, mid));
                }
            }
            self.finished_uninstalled.retain(|&(p, _), &mut (m, s, _)| {
                !(p == partition && m == mid && lowest.is_none_or(|lo| s < lo))
            });
            self.recompute_bound_threads();
        }
    }

    /// Marks `(partition, piece)` finished (no longer executing on a worker).
    ///
    /// Merge pieces that finished early and are still held awaiting installation keep their
    /// dispatch thread count alive until [`DeviceScheduler::update_partition_state`] advances
    /// `lowest_uninstalled` past their sequence number (or finalizes the merge).
    pub fn mark_finished(&mut self, partition: PartitionId, piece: Piece) {
        if let Some(meta) = self.in_flight.remove(&(partition, piece)) {
            if let Some((mid, seq)) = meta.merge_seq
                && !self.is_seq_installed(partition, mid, seq)
            {
                self.finished_uninstalled
                    .insert((partition, piece), (mid, seq, meta.dispatched_threads));
            }
            self.recompute_bound_threads();
        }
    }

    /// Drops an in-flight piece that will never run or install (e.g. an unregistered partition).
    fn discard_inflight(&mut self, partition: PartitionId, piece: Piece) {
        if let Some(meta) = self.in_flight.remove(&(partition, piece)) {
            if let Some((mid, seq)) = meta.merge_seq
                && self.lowest_uninstalled.get(&(partition, mid)) == Some(&seq)
            {
                let next_queued = self
                    .queued
                    .iter()
                    .filter(|((p, _), _)| *p == partition)
                    .filter_map(|(_, other)| other.merge_seq())
                    .filter_map(|(m, s)| (m == mid && s > seq).then_some(s))
                    .min();
                let next_inflight = self
                    .in_flight
                    .iter()
                    .filter(|((p, _), _)| *p == partition)
                    .filter_map(|(_, m)| m.merge_seq)
                    .filter_map(|(mm, s)| (mm == mid && s > seq).then_some(s))
                    .min();
                match (next_queued, next_inflight) {
                    (Some(a), Some(b)) => {
                        self.lowest_uninstalled.insert((partition, mid), a.min(b));
                    }
                    (Some(a), None) | (None, Some(a)) => {
                        self.lowest_uninstalled.insert((partition, mid), a);
                    }
                    (None, None) => {
                        self.lowest_uninstalled.remove(&(partition, mid));
                    }
                }
            }
            self.recompute_bound_threads();
        }
    }

    fn active_view_hold_remaining(&mut self, now: Nanos) -> Option<Nanos> {
        self.view_hold
            .is_held(now)
            .then(|| self.view_hold.remaining_budget(now))
    }

    /// Whether any piece is queued or currently running.
    pub fn has_work(&self) -> bool {
        !self.queued.is_empty() || !self.in_flight.is_empty()
    }

    /// Whether at least one queued piece is eligible to start right now (ignoring thread count).
    pub fn has_eligible(&mut self, now: Nanos) -> bool {
        self.peek_next_key(now).is_some()
    }

    fn is_eligible(&self, partition: PartitionId, piece: &PlannedPiece, total_held: u64) -> bool {
        if self
            .sweep_holds
            .get(&partition)
            .is_some_and(|h| h.blocks(piece))
        {
            return false;
        }
        let Some((mid, seq)) = piece.merge_seq() else {
            return true;
        };
        let lowest = self
            .lowest_uninstalled
            .get(&(partition, mid))
            .copied()
            .unwrap_or(seq);
        if seq == lowest {
            // The lowest uninstalled piece of its merge may always start (prevents deadlock even
            // when `total_held` exceeds the bound or the thread count was lowered).
            return true;
        }
        // Only start in strict key order within the merge (no queued piece with smaller seq).
        let has_lower_queued = self.queued.iter().any(|(&(p, _), other)| {
            p == partition && other.merge_seq().is_some_and(|(m, s)| m == mid && s < seq)
        });
        if has_lower_queued {
            return false;
        }
        let window_limit =
            lowest.saturating_add(u32::try_from(self.bound_threads).unwrap_or(u32::MAX));
        if seq >= window_limit {
            return false;
        }
        total_held.saturating_add(piece.estimated_bytes) <= self.held_bytes_limit()
    }

    fn peek_next_key(&mut self, now: Nanos) -> Option<(PartitionId, Piece)> {
        if self.active_flushes > 0 || self.view_hold.is_held(now) || self.queued.is_empty() {
            return None;
        }
        let total_held = self
            .total_held_bytes()
            .saturating_add(self.inflight_non_lowest_bytes());
        let rr = self.rr_cursor;
        let mut best: Option<(SchedRank, (PartitionId, Piece))> = None;

        for (&(part, pid), piece) in &self.queued {
            if !self.is_eligible(part, piece, total_held) {
                continue;
            }
            // Range-deletion cuts ahead of regular merges; then oldest owning boundary first;
            // then round-robin partition turn; then lowest seq in key order.
            let not_cut = !piece.is_erase_cut();
            let b = piece.order_boundary();
            let turn = part.wrapping_sub(rr.wrapping_add(1));
            let seq = piece.merge_seq().map_or(0, |(_, s)| s);
            let rank = (not_cut, b, turn, seq, pid);
            if best.as_ref().is_none_or(|(br, _)| rank < *br) {
                best = Some((rank, (part, pid)));
            }
        }
        best.map(|(_, k)| k)
    }

    /// Pops the next eligible `(partition, piece)` to execute, or `None` if flushes, holds, or
    /// bounds prevent starting a piece right now.
    pub fn pop_next(&mut self, now: Nanos) -> Option<(PartitionId, PlannedPiece)> {
        let key = self.peek_next_key(now)?;
        let piece = self.queued.remove(&key)?;
        self.in_flight.insert(
            key,
            InflightMeta {
                merge_seq: piece.merge_seq(),
                estimated_bytes: piece.estimated_bytes,
                dispatched_threads: self.threads,
            },
        );
        self.rr_cursor = key.0;
        Some((key.0, piece))
    }
}

/// Callback that executes or handles priority lowering on a newly spawned merge thread.
pub type PriorityFn = Arc<dyn Fn() -> io::Result<()> + Send + Sync>;

/// Callback invoked when a worker finishes a piece (never called while holding the pool mutex).
pub type CompleteFn = Arc<dyn Fn(PartitionId, Result<PieceOutput, RunError>) + Send + Sync>;

/// Optional per-piece execution hook (used by deterministic tests to inject ordering or faults).
pub type ExecuteFn = Arc<
    dyn Fn(
            Arc<dyn Dir>,
            &PlannedPiece,
            &Settings,
            Reads,
            &MergeOptions<'_>,
        ) -> Result<PieceOutput, RunError>
        + Send
        + Sync,
>;

/// Configuration for a store device's [`MergePool`].
pub struct MergePoolConfig {
    /// Device worker thread count (already clamped to `merge_threads_max` if desired).
    pub threads: usize,
    /// Optional reason recorded when `merge_bound` rises.
    pub bound_reason: BoundReason,
    /// Maximum input bytes per piece (used for the held-output bound `threads * piece_bytes`).
    pub piece_bytes: u64,
    /// Write pace in bytes per second (`0` disables pacing).
    pub write_rate_bps: u64,
    /// How runs are read (`Direct` or `ThroughCache`).
    pub reads: Reads,
    /// Optional expected shared core set; workers verify `zr_io::thread::allowed_cores()` against
    /// this set (or `zr_io::thread::unpinned_kept_on()` when `None`) and count mismatches under
    /// `merge_affinity_unset` without failing start.
    pub shared_cores: Option<CoreSet>,
    /// Optional function lowering the calling merge thread's priority (e.g. inherited nice + 10
    /// capped at 19 on Linux). Errors are counted under `merge_priority_unset` and never fail
    /// start.
    pub lower_priority: Option<PriorityFn>,
    /// Optional shared block cache populated on read-back completion.
    pub cache: Option<Arc<BlockCache>>,
    /// Clock used for pacing, view-change holds, and `merge_bound` accounting.
    pub clock: Arc<dyn Clock>,
    /// Whether workers adopt whole existing files on disk before rewriting.
    pub adopt_existing: bool,
    /// Optional custom piece executor (defaults to [`execute_piece`]).
    pub executor: Option<ExecuteFn>,
}

struct PartitionEntry {
    dir: Arc<dyn Dir>,
    settings: Settings,
    cache: Option<Arc<BlockCache>>,
    sealing: Option<DiskStoreSealing>,
}

struct PoolInner {
    scheduler: DeviceScheduler,
    partitions: HashMap<PartitionId, PartitionEntry>,
    busy: usize,
    /// Pieces whose slot was released (`busy` decremented) but whose
    /// completion callback has not yet returned; `wait_idle` waits for these.
    callbacks_pending: usize,
    live_workers: usize,
    next_worker_id: usize,
    peak_busy: usize,
    pieces_completed: u64,
    held_peak: u64,
    last_tick_ns: Nanos,
    backlogged_ns: u64,
    merge_bound_ns: u64,
    merge_bound_core_ns: u64,
    piece_waiting_for_thread_ns: u64,
    window_piece_waiting_ns: u64,
    time_split: ThreadTimeSplit,
    window_split: ThreadTimeSplit,
    busy_thread_ns: u64,
    active_wall_ns: u64,
    bound_reason: BoundReason,
    stopped: bool,
}

impl PoolInner {
    fn account(&mut self, now: Nanos) {
        let dt = now.saturating_sub(self.last_tick_ns);
        self.last_tick_ns = now;
        if dt == 0 {
            return;
        }
        if self.busy > 0 {
            self.active_wall_ns = self.active_wall_ns.saturating_add(dt);
            self.busy_thread_ns = self
                .busy_thread_ns
                .saturating_add(dt.saturating_mul(self.busy as u64));
        }
        let has_q = !self.scheduler.queued.is_empty();
        if has_q || self.busy > 0 {
            self.backlogged_ns = self.backlogged_ns.saturating_add(dt);
            let target = self.scheduler.threads();
            let eligible = self.scheduler.has_eligible(now);
            if self.busy >= target && eligible {
                self.merge_bound_ns = self.merge_bound_ns.saturating_add(dt);
                self.piece_waiting_for_thread_ns =
                    self.piece_waiting_for_thread_ns.saturating_add(dt);
                self.window_piece_waiting_ns = self.window_piece_waiting_ns.saturating_add(dt);
            } else if has_q
                && !eligible
                && self.busy < target
                && self.scheduler.active_flushes == 0
                && !self.scheduler.view_hold.is_held(now)
            {
                let idle_workers = (target - self.busy) as u64;
                let bound_wait = dt.saturating_mul(idle_workers);
                self.time_split.on_bounds_ns =
                    self.time_split.on_bounds_ns.saturating_add(bound_wait);
                self.window_split.on_bounds_ns =
                    self.window_split.on_bounds_ns.saturating_add(bound_wait);
            }
        }
    }

    fn record_piece_split(&mut self, split: ThreadTimeSplit) {
        self.time_split.add(split);
        self.window_split.add(split);
        let target = self.scheduler.threads().max(1) as u64;
        let core_wall = split.on_core_ns / target;
        self.merge_bound_core_ns = self.merge_bound_core_ns.saturating_add(core_wall);
    }
}

struct WorkerSlot {
    handle: JoinHandle<()>,
    done: Arc<AtomicBool>,
}

type PieceCompleteFn = Arc<dyn Fn(PartitionId, Piece, Result<PieceOutput, RunError>) + Send + Sync>;

#[derive(Clone)]
struct WorkerContext {
    inner: Arc<Mutex<PoolInner>>,
    wake: Arc<Condvar>,
    idle: Arc<Condvar>,
    counters: Arc<DeviceCounters>,
    pacer: Arc<Mutex<Pacer>>,
    clock: Arc<dyn Clock>,
    cache: Option<Arc<BlockCache>>,
    on_complete: CompleteFn,
    expected_cores: Option<CoreSet>,
    lower_priority: Option<PriorityFn>,
    executor: ExecuteFn,
    has_custom_executor: bool,
    started: Arc<AtomicUsize>,
    reads: Reads,
    adopt_existing: bool,
    on_piece_complete: Option<PieceCompleteFn>,
}

fn worker_body(ctx: WorkerContext, done_flag: Arc<AtomicBool>) {
    if let Some(want) = ctx.expected_cores
        && let Some(actual) = zr_io::thread::allowed_cores()
        && actual != want
    {
        ctx.counters
            .merge_affinity_unset
            .fetch_add(1, AtomOrd::Relaxed);
    }
    if let Some(ref lower) = ctx.lower_priority
        && lower().is_err()
    {
        ctx.counters
            .merge_priority_unset
            .fetch_add(1, AtomOrd::Relaxed);
    }
    ctx.started.fetch_add(1, AtomOrd::Release);

    loop {
        let job = {
            let mut st = ctx.inner.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let now = ctx.clock.now();
                st.account(now);
                if st.stopped {
                    st.live_workers = st.live_workers.saturating_sub(1);
                    done_flag.store(true, AtomOrd::Release);
                    ctx.idle.notify_all();
                    return;
                }
                if st.live_workers > st.scheduler.threads() {
                    st.live_workers -= 1;
                    done_flag.store(true, AtomOrd::Release);
                    ctx.idle.notify_all();
                    return;
                }
                if st.busy < st.scheduler.threads()
                    && let Some((part, piece)) = st.scheduler.pop_next(now)
                {
                    let Some((dir, settings, part_cache, part_sealing)) =
                        st.partitions.get(&part).map(|e| {
                            (
                                e.dir.clone(),
                                e.settings.clone(),
                                e.cache.clone(),
                                e.sealing.clone(),
                            )
                        })
                    else {
                        st.scheduler.discard_inflight(part, piece.id);
                        if !st.scheduler.has_work() && st.busy == 0 && st.callbacks_pending == 0 {
                            ctx.idle.notify_all();
                        }
                        continue;
                    };
                    st.busy += 1;
                    if st.busy > st.peak_busy {
                        st.peak_busy = st.busy;
                    }
                    break (part, piece, dir, settings, part_cache, part_sealing);
                }
                if !st.scheduler.queued.is_empty()
                    && let Some(rem_ns) = st.scheduler.active_view_hold_remaining(now)
                {
                    let wait_dur = Duration::from_nanos(rem_ns).min(Duration::from_millis(5));
                    st = ctx
                        .wake
                        .wait_timeout(st, wait_dur)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                } else {
                    st = ctx.wake.wait(st).unwrap_or_else(|e| e.into_inner());
                }
            }
        };

        // Lock is NOT held across any read, write, sync, or piece execution.
        let (part, piece, dir, settings, part_cache, part_sealing) = job;
        let pid = piece.id;
        let piece_start_ns = ctx.clock.now();
        let sched_before = read_thread_schedstat();
        let pace_wait_ns = AtomicU64::new(0);
        let device_io_ns = AtomicU64::new(0);
        let pace_sleep = |dur: Duration| {
            let t0 = ctx.clock.now();
            let mut st = ctx.inner.lock().unwrap_or_else(|e| e.into_inner());
            let deadline = std::time::Instant::now().checked_add(dur);
            while !st.stopped {
                match deadline {
                    Some(dl) => {
                        let now = std::time::Instant::now();
                        if now >= dl {
                            break;
                        }
                        st = ctx
                            .wake
                            .wait_timeout(st, dl - now)
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                    }
                    None => {
                        st = ctx.wake.wait(st).unwrap_or_else(|e| e.into_inner());
                    }
                }
            }
            let elapsed = ctx.clock.now().saturating_sub(t0);
            pace_wait_ns.fetch_add(elapsed, AtomOrd::Relaxed);
        };
        let opts = MergeOptions {
            drop_tombstones: None,
            counters: Some(&ctx.counters),
            cache: part_cache.as_deref().or(ctx.cache.as_deref()),
            pacer: Some((&ctx.pacer, &*ctx.clock)),
            sleep: Some(&pace_sleep),
            adopt_existing: ctx.adopt_existing,
            device_io_ns: Some(&device_io_ns),
        };
        let res = if !ctx.has_custom_executor && part_sealing.is_some() {
            execute_piece_with_sealing(
                dir,
                &piece,
                &settings,
                ctx.reads,
                &opts,
                part_sealing.as_ref(),
            )
        } else {
            (ctx.executor)(dir, &piece, &settings, ctx.reads, &opts)
        };
        let sched_after = read_thread_schedstat();
        let piece_end_ns = ctx.clock.now();
        let wall_ns = piece_end_ns.saturating_sub(piece_start_ns);
        let raw_core_ns = match (sched_before, sched_after) {
            (Some(b), Some(a)) => a.runqueue_wait_ns.saturating_sub(b.runqueue_wait_ns),
            _ => 0,
        };
        let on_pace_ns = pace_wait_ns.load(AtomOrd::Relaxed).min(wall_ns);
        let rem_after_pace = wall_ns.saturating_sub(on_pace_ns);
        let on_device_ns = device_io_ns.load(AtomOrd::Relaxed).min(rem_after_pace);
        let rem_after_dev = rem_after_pace.saturating_sub(on_device_ns);
        let on_core_ns = raw_core_ns.min(rem_after_dev);
        let computing_ns = rem_after_dev.saturating_sub(on_core_ns);

        let piece_ok = res.is_ok();
        {
            let mut st = ctx.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = ctx.clock.now();
            st.account(now);
            st.record_piece_split(ThreadTimeSplit {
                on_device_ns,
                on_core_ns,
                on_pace_ns,
                on_bounds_ns: 0,
                computing_ns,
            });
            st.busy = st.busy.saturating_sub(1);
            st.callbacks_pending += 1;
            st.pieces_completed += 1;
            if piece_ok {
                st.scheduler.mark_finished(part, pid);
            } else {
                st.scheduler.discard_inflight(part, pid);
            }
            let held = st.scheduler.total_held_bytes();
            if held > st.held_peak {
                st.held_peak = held;
            }
        }
        // Invoke completion callback outside `inner` after `mark_finished` and
        // `pieces_completed` are recorded so callbacks calling
        // `update_partition_state` or waking followers never race ahead of
        // worker slot accounting.
        if let Some(ref on_piece) = ctx.on_piece_complete {
            (on_piece)(part, pid, res);
        } else {
            (ctx.on_complete)(part, res);
        }
        let mut st = ctx.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.callbacks_pending = st.callbacks_pending.saturating_sub(1);
        ctx.wake.notify_all();
        if !st.scheduler.has_work() && st.busy == 0 && st.callbacks_pending == 0 {
            ctx.idle.notify_all();
        }
        drop(st);
    }
}

/// Multi-threaded per-device merge pool shared across partitions.
pub struct MergePool {
    inner: Arc<Mutex<PoolInner>>,
    wake: Arc<Condvar>,
    idle: Arc<Condvar>,
    counters: Arc<DeviceCounters>,
    pacer: Arc<Mutex<Pacer>>,
    clock: Arc<dyn Clock>,
    ctx: WorkerContext,
    workers: Mutex<Vec<WorkerSlot>>,
    started: Arc<AtomicUsize>,
    spawned_total: AtomicUsize,
}

impl MergePool {
    /// Spawns a merge pool with `config` and completion handler `on_complete`.
    ///
    /// Thread affinity and priority setup errors are counted in [`DeviceStats`] and never cause
    /// startup to fail.
    pub fn start(config: MergePoolConfig, on_complete: CompleteFn) -> io::Result<MergePool> {
        Self::start_with_spawn(config, on_complete, None, None, |name, task| {
            zr_io::thread::spawn(name, None, task)
        })
    }

    /// Spawns a merge pool sharing `counters` (if provided) and reporting the
    /// exact [`Piece`] identifier alongside every completed or failed piece.
    #[allow(
        clippy::type_complexity,
        reason = "matches CompleteFn callback signature on the MergePool constructor"
    )]
    pub fn start_with_piece_callback(
        config: MergePoolConfig,
        counters: Option<Arc<DeviceCounters>>,
        on_piece_complete: Arc<
            dyn Fn(PartitionId, Piece, Result<PieceOutput, RunError>) + Send + Sync,
        >,
    ) -> io::Result<MergePool> {
        let noop: CompleteFn = Arc::new(|_, _| {});
        Self::start_with_spawn(
            config,
            noop,
            counters,
            Some(on_piece_complete),
            |name, task| zr_io::thread::spawn(name, None, task),
        )
    }

    fn start_with_spawn<F>(
        config: MergePoolConfig,
        on_complete: CompleteFn,
        shared_counters: Option<Arc<DeviceCounters>>,
        on_piece_complete: Option<PieceCompleteFn>,
        mut spawn_fn: F,
    ) -> io::Result<MergePool>
    where
        F: FnMut(&str, Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>>,
    {
        let threads = config.threads.max(1);
        let now = config.clock.now();
        let inner = Arc::new(Mutex::new(PoolInner {
            scheduler: DeviceScheduler::new(threads, config.piece_bytes),
            partitions: HashMap::new(),
            busy: 0,
            callbacks_pending: 0,
            live_workers: 0,
            next_worker_id: threads,
            peak_busy: 0,
            pieces_completed: 0,
            held_peak: 0,
            last_tick_ns: now,
            backlogged_ns: 0,
            merge_bound_ns: 0,
            merge_bound_core_ns: 0,
            piece_waiting_for_thread_ns: 0,
            window_piece_waiting_ns: 0,
            time_split: ThreadTimeSplit::default(),
            window_split: ThreadTimeSplit::default(),
            busy_thread_ns: 0,
            active_wall_ns: 0,
            bound_reason: config.bound_reason,
            stopped: false,
        }));
        let wake = Arc::new(Condvar::new());
        let idle = Arc::new(Condvar::new());
        let counters = shared_counters.unwrap_or_else(|| Arc::new(DeviceCounters::default()));
        let pacer = Arc::new(Mutex::new(Pacer::new(config.write_rate_bps)));
        let started = Arc::new(AtomicUsize::new(0));
        let expected_cores = config.shared_cores.or_else(zr_io::thread::unpinned_kept_on);
        let has_custom_executor = config.executor.is_some();
        let executor: ExecuteFn = config.executor.unwrap_or_else(|| Arc::new(execute_piece));

        let ctx = WorkerContext {
            inner: inner.clone(),
            wake: wake.clone(),
            idle: idle.clone(),
            counters: counters.clone(),
            pacer: pacer.clone(),
            clock: config.clock.clone(),
            cache: config.cache.clone(),
            on_complete,
            expected_cores,
            lower_priority: config.lower_priority.clone(),
            executor,
            has_custom_executor,
            started: started.clone(),
            reads: config.reads,
            adopt_existing: config.adopt_existing,
            on_piece_complete,
        };

        let _guard = expected_cores
            .as_ref()
            .map(|c| zr_io::thread::keep_unpinned_on(Some(*c)));

        let mut workers = Vec::with_capacity(threads);
        for i in 0..threads {
            let name = format!("state-merge-{i}");
            let done_flag = Arc::new(AtomicBool::new(false));
            let wctx = ctx.clone();
            let wdone = done_flag.clone();
            {
                let mut st = inner.lock().unwrap_or_else(|e| e.into_inner());
                st.live_workers += 1;
            }
            let spawn_res = spawn_fn(&name, Box::new(move || worker_body(wctx, wdone)));
            match spawn_res {
                Ok(handle) => workers.push(WorkerSlot {
                    handle,
                    done: done_flag,
                }),
                Err(err) => {
                    {
                        let mut st = inner.lock().unwrap_or_else(|e| e.into_inner());
                        st.live_workers = st.live_workers.saturating_sub(1);
                        st.stopped = true;
                        wake.notify_all();
                    }
                    for slot in workers.drain(..) {
                        let _ = slot.handle.join();
                    }
                    return Err(err);
                }
            }
        }

        Ok(MergePool {
            inner,
            wake,
            idle,
            counters,
            pacer,
            clock: config.clock,
            ctx,
            workers: Mutex::new(workers),
            started,
            spawned_total: AtomicUsize::new(threads),
        })
    }

    /// Registers a partition's directory and settings with the pool.
    pub fn register_partition(&self, id: PartitionId, dir: Arc<dyn Dir>, settings: Settings) {
        self.register_partition_with_cache(id, dir, settings, None);
    }

    /// Registers a partition's directory, settings, and store-scoped
    /// [`BlockCache`] handle with the pool.
    pub fn register_partition_with_cache(
        &self,
        id: PartitionId,
        dir: Arc<dyn Dir>,
        settings: Settings,
        cache: Option<Arc<BlockCache>>,
    ) {
        self.register_partition_with_sealing(id, dir, settings, cache, None);
    }

    /// Registers a partition's directory, settings, store-scoped [`BlockCache`],
    /// and optional two-layer [`DiskStoreSealing`] hook with the pool.
    pub fn register_partition_with_sealing(
        &self,
        id: PartitionId,
        dir: Arc<dyn Dir>,
        settings: Settings,
        cache: Option<Arc<BlockCache>>,
        sealing: Option<DiskStoreSealing>,
    ) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.partitions.insert(
            id,
            PartitionEntry {
                dir,
                settings,
                cache,
                sealing,
            },
        );
    }

    /// Enqueues planned pieces for `partition` and wakes idle workers.
    pub fn enqueue(&self, partition: PartitionId, pieces: impl IntoIterator<Item = PlannedPiece>) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = self.clock.now();
        st.account(now);
        for p in pieces {
            st.scheduler.enqueue(partition, p);
        }
        self.wake.notify_all();
    }

    /// Updates a merge's lowest uninstalled sequence and `partition`'s held output bytes (called
    /// from the completion callback after updating [`crate::levels::Levels`]).
    pub fn update_partition_state(
        &self,
        partition: PartitionId,
        merge_lowest: Option<(u64, Option<u32>)>,
        held_bytes: u64,
    ) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.scheduler
            .update_partition_state(partition, merge_lowest, held_bytes);
        let total = st.scheduler.total_held_bytes();
        if total > st.held_peak {
            st.held_peak = total;
        }
        self.wake.notify_all();
    }

    /// Signals that a flush or flush read-back is starting on this device.
    pub fn begin_flush(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.scheduler.begin_flush();
    }

    /// Signals that a flush or flush read-back finished on this device.
    pub fn end_flush(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.scheduler.end_flush();
        self.wake.notify_all();
    }

    /// Begins a view-change hold on this device (returns `false` if the 10 s / 60 s budget is
    /// exhausted).
    pub fn begin_view_hold(&self) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.scheduler.view_hold_mut().begin(self.clock.now())
    }

    /// Ends any active view-change hold on this device.
    pub fn end_view_hold(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.scheduler.view_hold_mut().end(self.clock.now());
        self.wake.notify_all();
    }

    /// Sets or clears a sweep hold for `partition`.
    pub fn set_sweep_hold(&self, partition: PartitionId, hold: SweepHold) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.scheduler.set_sweep_hold(partition, hold);
        self.wake.notify_all();
    }

    /// Updates the write pace in bytes per second.
    pub fn set_write_rate_bps(&self, rate_bps: u64) {
        self.pacer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_rate_bps(rate_bps);
    }

    /// Dynamically updates the target merge thread count while the pool runs.
    ///
    /// When raised, spawns additional worker threads up to `new_threads` under the same core-set
    /// and priority configuration. When lowered, keeps `bound_threads` (and the held-output byte
    /// bound) at the old higher count until every piece dispatched under it finishes installing,
    /// and lets excess workers exit cleanly only after completing their current piece.
    pub fn set_threads(&self, new_threads: usize) -> io::Result<()> {
        self.reap_exited();
        let target = new_threads.max(1);
        let (to_spawn, first_id) = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = self.clock.now();
            st.account(now);
            if st.stopped {
                return Ok(());
            }
            st.scheduler.set_threads(target);
            if target > st.live_workers {
                let need = target - st.live_workers;
                let first = st.next_worker_id;
                st.next_worker_id += need;
                st.live_workers += need;
                (need, first)
            } else {
                self.wake.notify_all();
                (0, 0)
            }
        };
        if to_spawn == 0 {
            return Ok(());
        }
        let _guard = self
            .ctx
            .expected_cores
            .as_ref()
            .map(|c| zr_io::thread::keep_unpinned_on(Some(*c)));
        let mut added = Vec::with_capacity(to_spawn);
        for offset in 0..to_spawn {
            let id = first_id + offset;
            let name = format!("state-merge-{id}");
            let done_flag = Arc::new(AtomicBool::new(false));
            let wctx = self.ctx.clone();
            let wdone = done_flag.clone();
            match zr_io::thread::spawn(&name, None, move || worker_body(wctx, wdone)) {
                Ok(handle) => {
                    self.spawned_total.fetch_add(1, AtomOrd::Release);
                    added.push(WorkerSlot {
                        handle,
                        done: done_flag,
                    });
                }
                Err(err) => {
                    let unspawned = to_spawn - offset;
                    {
                        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        st.live_workers = st.live_workers.saturating_sub(unspawned);
                        let actual = st.live_workers.max(1);
                        st.scheduler.set_threads(actual);
                    }
                    self.workers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .extend(added);
                    self.wake.notify_all();
                    return Err(err);
                }
            }
        }
        self.workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(added);
        self.wake.notify_all();
        Ok(())
    }

    /// Joins any worker threads that exited after a thread-count shrink.
    pub fn reap_exited(&self) {
        let mut finished = Vec::new();
        {
            let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            let mut i = 0;
            while i < workers.len() {
                if workers[i].done.load(AtomOrd::Acquire) {
                    finished.push(workers.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        for slot in finished {
            let _ = slot.handle.join();
        }
    }

    /// Current number of live worker threads (including excess workers draining a current piece).
    pub fn live_workers(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .live_workers
    }

    /// Active thread count governing early-piece held-output bounds (`>= threads` while pre-shrink
    /// pieces finish installing).
    pub fn bound_threads(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scheduler
            .bound_threads()
    }

    /// Current held-output byte limit (`bound_threads * piece_bytes`).
    pub fn held_bytes_limit(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scheduler
            .held_bytes_limit()
    }

    /// Drains and returns the incremental `(ThreadTimeSplit, piece_waiting_ns)` accumulated since
    /// the last call, leaving cumulative [`DeviceStats`] unchanged.
    pub fn take_window_split(&self) -> (ThreadTimeSplit, u64) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.account(self.clock.now());
        let split = std::mem::take(&mut st.window_split);
        let waiting = std::mem::take(&mut st.window_piece_waiting_ns);
        (split, waiting)
    }

    /// Shared atomic counters (`store_device_bytes_written`, priority/affinity flags).
    pub fn counters(&self) -> &Arc<DeviceCounters> {
        &self.counters
    }

    /// Waits until all worker threads spawned so far have finished startup initialization
    /// (affinity and priority checks).
    pub fn wait_started(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let want = self.spawned_total.load(AtomOrd::Acquire);
        while self.started.load(AtomOrd::Acquire) < want {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    /// Waits until live worker count reaches `<= target`, or `timeout` expires.
    pub fn wait_workers_at_most(&self, target: usize, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while st.live_workers > target {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            st = self
                .idle
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        drop(st);
        self.reap_exited();
        true
    }

    /// Blocks until no pieces are queued or executing on any worker, or `timeout` expires.
    pub fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while st.scheduler.has_work() || st.busy > 0 || st.callbacks_pending > 0 {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            st = self
                .idle
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }

    /// Returns a point-in-time snapshot of the pool's statistics.
    pub fn stats(&self) -> DeviceStats {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.account(self.clock.now());
        DeviceStats {
            threads: st.scheduler.threads(),
            bound_threads: st.scheduler.bound_threads(),
            live_workers: st.live_workers,
            store_device_bytes_written: self
                .counters
                .store_device_bytes_written
                .load(AtomOrd::Relaxed),
            merge_priority_unset: self.counters.merge_priority_unset.load(AtomOrd::Relaxed),
            merge_affinity_unset: self.counters.merge_affinity_unset.load(AtomOrd::Relaxed),
            backlogged_ns: st.backlogged_ns,
            merge_bound_ns: st.merge_bound_ns,
            merge_bound_core_ns: st.merge_bound_core_ns,
            piece_waiting_for_thread_ns: st.piece_waiting_for_thread_ns,
            time_split: st.time_split,
            busy_thread_ns: st.busy_thread_ns,
            active_wall_ns: st.active_wall_ns,
            peak_busy_threads: st.peak_busy,
            pieces_held_peak_bytes: st.held_peak,
            pieces_completed: st.pieces_completed,
            bound_reason: st.bound_reason,
        }
    }

    /// Stops all worker threads and joins them.
    pub fn shutdown(self) {
        self.stop();
    }

    /// Stops all worker threads and joins them without consuming `self`.
    pub fn stop(&self) {
        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.stopped = true;
            self.wake.notify_all();
        }
        let handles: Vec<WorkerSlot> = {
            let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            workers.drain(..).collect()
        };
        for slot in handles {
            let _ = slot.handle.join();
        }
    }
}

impl Drop for MergePool {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_thread_counts_and_caps_match_design_formula() {
        assert_eq!(default_merge_threads(1_000_000_000), 2);
        assert_eq!(default_merge_threads(3_000_000_000), 4);
        assert_eq!(default_merge_threads(6_000_000_000), 8);
        assert_eq!(default_merge_threads_max(16), 8);
        assert_eq!(default_merge_threads_max(1), 1);
        assert_eq!(share_cap_across_devices(&[1, 3, 6], 10), vec![1, 3, 6]);
        assert_eq!(share_cap_across_devices(&[1, 1, 1], 5), vec![2, 2, 1]);
        assert_eq!(default_merge_write_rate(1_000_000_000), 500_000_000);
    }

    #[test]
    fn pacer_never_lifts_and_paces_accurately() {
        let mut p = Pacer::new(1_000_000); // 1 MB/s
        assert_eq!(p.reserve(0, 500_000), 0);
        // Next reserve immediately at t=0 must wait 0.5 s.
        assert_eq!(p.reserve(0, 500_000), 500_000_000);
        // At t=1s, free immediately.
        assert_eq!(p.reserve(1_000_000_000, 100_000), 0);
    }

    #[test]
    fn view_hold_caps_at_ten_seconds_per_sixty_seconds() {
        let mut h = ViewHold::new();
        assert!(h.begin(0));
        assert!(h.is_held(5_000_000_000));
        assert!(!h.is_held(10_000_000_000));
        // Cannot re-enter inside the same 60 s window (at 60 s, [0, 10 s] is still in [0, 60 s]).
        assert!(!h.begin(20_000_000_000));
        assert!(!h.begin(60_000_000_000));
        // At 70 s, [0, 10 s] has completely rolled out of [10 s, 70 s]; full 10 s budget renews.
        assert!(h.begin(70_000_000_000));
        assert!(h.is_held(75_000_000_000));
        h.end(75_000_000_000);
        assert_eq!(h.remaining_budget(75_000_000_000), 5_000_000_000);
    }

    #[test]
    fn partial_worker_spawn_failure_joins_earlier_workers() {
        use std::sync::atomic::AtomicBool;
        let exited = Arc::new(AtomicUsize::new(0));
        let failed = Arc::new(AtomicBool::new(false));
        let mut count = 0usize;
        let cfg = MergePoolConfig {
            threads: 4,
            bound_reason: BoundReason::None,
            piece_bytes: 4096,
            write_rate_bps: 0,
            reads: Reads::ThroughCache,
            shared_cores: None,
            lower_priority: None,
            cache: None,
            clock: Arc::new(zr_io::SimClock::new(0)),
            adopt_existing: false,
            executor: None,
        };
        let res =
            MergePool::start_with_spawn(cfg, Arc::new(|_, _| {}), None, None, |name, task| {
                let idx = count;
                count += 1;
                if idx == 2 {
                    failed.store(true, AtomOrd::SeqCst);
                    return Err(io::Error::other("injected spawn error"));
                }
                let exited = exited.clone();
                zr_io::thread::spawn(name, None, move || {
                    task();
                    exited.fetch_add(1, AtomOrd::SeqCst);
                })
            });
        assert!(res.is_err());
        assert!(failed.load(AtomOrd::SeqCst));
        assert_eq!(
            exited.load(AtomOrd::SeqCst),
            2,
            "earlier workers must be stopped and joined before returning Err"
        );
    }

    #[test]
    fn window_limit_saturates_above_u32_max_threads() {
        let dummy = |job: u8, seq: u32| PlannedPiece {
            id: Piece { boundary: 1, job },
            estimated_bytes: 0,
            kind: PieceKind::Merge {
                merge_id: 1,
                seq,
                started_boundary: 1,
                src_level: 0,
                dst_level: 1,
                last_level: false,
                bottommost: false,
                is_sweep: false,
                input_runs: Vec::new(),
                inputs: Vec::new(),
                erased: Vec::new(),
                range: KeyRange::all(),
                is_final: seq == 1,
                appended_table: None,
            },
        };
        #[cfg(target_pointer_width = "64")]
        let huge_threads = u32::MAX as usize + 2;
        #[cfg(not(target_pointer_width = "64"))]
        let huge_threads = usize::MAX;
        let mut sched = DeviceScheduler::new(huge_threads, 1);
        sched.enqueue(1, dummy(1, 0));
        sched.enqueue(1, dummy(2, 1));
        assert!(sched.pop_next(0).is_some());
        assert!(
            sched.pop_next(0).is_some(),
            "seq 1 must not be blocked by truncating threads to u32"
        );
    }
}
