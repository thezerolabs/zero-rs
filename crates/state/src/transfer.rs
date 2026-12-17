//! Resumable disk state-store checkpoint transfer, sweep-order layout, sweep
//! hold coordination, `incoming/` staging and install, rate derivation, pacing,
//! disk-room reservations, and 64-seal peer history comparison.
//!
//! A sealed checkpoint travels as a single logical byte stream with no fixed
//! upper size limit:
//!
//! 1. The `ZRSS`-framed checkpoint seal (`cp-<boundary>.seal`), carrying fixed
//!    format [`Settings`] and every run file's [`FileId`], level, byte length,
//!    and index+footer SHA-256 hash.
//! 2. The `ZRSS`-framed checkpoint intent (`cp-<boundary>.intent`), carrying
//!    level cursors, known key spans, active merges, and the opaque small part.
//! 3. Every run file listed in the seal, in deterministic sweep order: the last
//!    level's files in key order beginning at the sweep cursor and wrapping
//!    round, followed by any newly realized last-level files by id, then the
//!    tiered levels from deepest up to level 0 in ascending id order.
//!
//! Because [`StreamLayout`] is a pure function of `(seal_len, intent_len, seal,
//! intent)`, any replica holding the same sealed checkpoint serves the exact
//! same byte stream regardless of later local merges or sweeps.
//!
//! The source verifies each run block against the file's trailer, footer, and
//! index before sending it, pins unsent files through [`TransferPinRegistry`]
//! under a renewable `transfer_hold` lease capped at `transfer_pin_max`, lets
//! each file go as soon as the receiver advances past it, and engages a
//! [`SweepHold`] when pin-only bytes reach `D` (`transfer_pin_bytes`) while the
//! convergence conditions hold (yielding at `l0_hard - 2` on a source whose
//! admission is not bounded).
//!
//! The receiver treats every incoming byte as untrusted, stages chunks under
//! `incoming/` with an atomically persisted [`TransferProgress`] note naming
//! held live files (protecting them from concurrent local merges and startup
//! reclamation), verifies every completed file whole (every block frame, parity
//! group, trailer, footer hash, index, filter, range block, and canonical
//! encoding), re-checks every listed file once more before install, promotes
//! staged runs into the partition directory, writes the intent, and commits
//! atomically by saving and reading back the seal. Non-`StorageFull` write or
//! sync errors immediately halt the receiver without retrying.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering as AtomOrd};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use zr_base::crc32c;
use zr_core::Nanos;
use zr_io::{Clock, Dir, File};

use crate::block::{self, BlockKind};
use crate::checkpoint::{
    self, CheckpointError, MAX_CHECKPOINT_FILE_BYTES, SEAL_RING_CAP, SealCompare, SealRing,
    intent_file_name, parse_intent_file_name, parse_seal_file_name, seal_file_name,
};
use crate::footer::Footer;
use crate::format::{FileId, FormatError, Reader, Settings};
use crate::index::IndexBlock;
use crate::listing::{
    self, DeviceRecord, FILE_HEADER, FILE_MAGIC, FILE_VERSION, Intent, SEAL_HASH_LEN, Seal,
    SealedFile,
};
use crate::merge::{Pacer, SweepHold};
use crate::parity::{self, Layout, Trailer};
use crate::rule;
use crate::run::{self, FileBlocks, Reads, Run};
use crate::scrub;

const NS_PER_SEC: u64 = 1_000_000_000;
const NS_PER_SEC_U128: u128 = 1_000_000_000;

/// Name of the flat subdirectory under a partition directory holding staged
/// incoming checkpoint transfer files and the resumable progress note.
pub const INCOMING_SUBDIR: &str = "incoming";

/// Canonical file name of the resumable progress note inside [`INCOMING_SUBDIR`].
pub const PROGRESS_FILE_NAME: &str = "progress.note";

/// Temporary file name used for atomic replacement of [`PROGRESS_FILE_NAME`].
const PROGRESS_TEMP_NAME: &str = "progress.note.tmp";

/// Suffix appended to live run file names while [`TransferReceiver::install`]
/// promotes a verified run from [`INCOMING_SUBDIR`] into the live directory.
///
/// Ends with `.tmp` so crash recovery cleans stale leftovers automatically,
/// while remaining distinct from `scrub` repair `.tmp` files so
/// [`TransferReceiver::cancel`] never touches an in-progress scrub write.
pub const PROMOTE_TEMP_SUFFIX: &str = ".xfer.tmp";

/// Staged partial seal file inside [`INCOMING_SUBDIR`].
const SEAL_PART_NAME: &str = "seal.part";

/// Verified `ZRSS`-framed seal file inside [`INCOMING_SUBDIR`].
const SEAL_STAGED_NAME: &str = "seal.bin";

/// Staged partial intent file inside [`INCOMING_SUBDIR`].
const INTENT_PART_NAME: &str = "intent.part";

/// Verified `ZRSS`-framed intent file inside [`INCOMING_SUBDIR`].
const INTENT_STAGED_NAME: &str = "intent.bin";

/// Payload magic identifying a serialized [`TransferProgress`] note.
pub const PROGRESS_MAGIC: [u8; 4] = *b"ZRTP";

/// Payload format version for [`TransferProgress`].
pub const PROGRESS_VERSION: u32 = 1;

/// Maximum serialized [`TransferProgress`] file size accepted on load (16 MiB).
pub const MAX_PROGRESS_FILE_BYTES: u64 = 16 << 20;

/// Maximum chunk size emitted or accepted on a checkpoint transfer stream (1 MiB).
pub const TRANSFER_CHUNK_BYTES: usize = 1 << 20;

/// Default link-level window of in-flight chunks.
pub const DEFAULT_TRANSFER_WINDOW: usize = 4;

/// Minimum derived transfer rate `r` in bytes per second (512 MiB/s).
pub const MIN_TRANSFER_RATE_BPS: u64 = 512 << 20;

/// Default minimum rate floor guaranteed to each admitted transfer stream (20 MiB/s).
pub const DEFAULT_TRANSFER_MIN_RATE_BPS: u64 = 20 << 20;

/// Shared-device bandwidth threshold below which at most one transfer chunk may
/// queue at the device (2 GB/s).
pub const SHARED_DEVICE_FAST_THRESHOLD_BPS: u64 = 2_000_000_000;

/// Maximum concurrent transfer chunks at a device under 2 GB/s shared with the log.
pub const DEVICE_CHUNKS_SLOW_SHARED: usize = 1;

/// Default maximum concurrent transfer chunks at a fast or dedicated device.
pub const DEVICE_CHUNKS_DEFAULT: usize = 4;

/// Default device-level transfer read queue time budget (`transfer_queue_time`, 250 µs).
pub const DEFAULT_TRANSFER_QUEUE_TIME_NS: Nanos = 250_000;

/// Default per-read renewable source pin lease duration (`transfer_hold`, 60 s).
pub const DEFAULT_TRANSFER_HOLD_NS: Nanos = 60 * NS_PER_SEC;

/// Default hard upper bound on source pin lifetime and `Now` pacing duration
/// (`transfer_pin_max`, 1 hour).
pub const DEFAULT_TRANSFER_PIN_MAX_NS: Nanos = 3_600 * NS_PER_SEC;

/// Default wait limit for a `WhenAble` partition move (`move_wait`, 1 hour).
pub const DEFAULT_MOVE_WAIT_NS: Nanos = 3_600 * NS_PER_SEC;

/// Evaluation and reporting cadence while a `WhenAble` transfer waits (60 s).
pub const WAIT_REPORT_INTERVAL_NS: Nanos = 60 * NS_PER_SEC;

/// Assumed checkpoint install verification throughput `T_i` before measurement (1 GiB/s).
pub const DEFAULT_INSTALL_RATE_BPS: u64 = 1 << 30;

/// Margin below `l0_hard` at which a sweep hold yields on a source whose runs
/// owed are not bounded by primary admission (`l0_hard - 2`).
pub const DEFAULT_SWEEP_HOLD_YIELD_MARGIN: u64 = 2;

/// Minimum `repair_max` wait before a damaged primary steps down (10 s).
pub const DEFAULT_REPAIR_MIN_NS: Nanos = 10 * NS_PER_SEC;

/// Default lost-round spacing floor used when the immediate-resume exemption is
/// inactive (60 s).
pub const DEFAULT_FLOOR_ROUND_WAIT_SECS: u64 = 60;

/// Number of recent reports kept per peer for deferred comparison when a peer
/// seals ahead of the local store.
pub const CL5_REPORT_HISTORY_PER_PEER: usize = 4;

/// Number of recent local `(boundary, seal_hash)` pairs kept for peer comparison (64).
pub const CL5_SEAL_RING_CAP: usize = SEAL_RING_CAP;

/// Maximum distinct [`Cl5Divergence`] entries retained inside [`Cl5Comparator`].
pub const CL5_MAX_DIVERGENCES: usize = 256;

/// Upper bound on non-shrinking rounds before reporting non-convergence.
pub const NON_CONVERGING_ROUND_LIMIT: u32 = 2;

/// Consecutive non-shrinking rounds at which the immediate-resume exemption ends.
pub const EXEMPTION_NON_SHRINKING_LIMIT: u32 = 3;

/// Default source pin byte budget `D` (`transfer_pin_bytes`): half the store's bytes.
pub const fn default_transfer_pin_bytes(store_bytes: u64) -> u64 {
    store_bytes / 2
}

/// Default `repair_max` duration: `max(10 s, 2 * bytes_to_fetch / rate_bps)`.
pub fn default_repair_max_ns(bytes_to_fetch: u64, rate_bps: u64) -> Nanos {
    if bytes_to_fetch == 0 || rate_bps == 0 {
        return DEFAULT_REPAIR_MIN_NS;
    }
    let fetch_ns = (u128::from(bytes_to_fetch)
        .saturating_mul(2)
        .saturating_mul(NS_PER_SEC_U128))
    .div_ceil(u128::from(rate_bps))
    .min(u128::from(u64::MAX)) as u64;
    fetch_ns.max(DEFAULT_REPAIR_MIN_NS)
}

fn ceil_div_time_ns(bytes: u64, rate_bps: u64) -> Nanos {
    if bytes == 0 {
        return 0;
    }
    if rate_bps == 0 {
        return u64::MAX;
    }
    (u128::from(bytes).saturating_mul(NS_PER_SEC_U128))
        .div_ceil(u128::from(rate_bps))
        .min(u128::from(u64::MAX)) as u64
}

fn ceil_bytes_in_time(rate_bps: u64, duration_ns: Nanos) -> u64 {
    if rate_bps == 0 || duration_ns == 0 {
        return 0;
    }
    (u128::from(rate_bps).saturating_mul(u128::from(duration_ns)))
        .div_ceil(NS_PER_SEC_U128)
        .min(u128::from(u64::MAX)) as u64
}

fn floor_rate_for_budget(budget_bytes: u64, duration_ns: Nanos) -> u64 {
    if budget_bytes == 0 {
        return 0;
    }
    if duration_ns == 0 {
        return u64::MAX;
    }
    (u128::from(budget_bytes).saturating_mul(NS_PER_SEC_U128) / u128::from(duration_ns))
        .min(u128::from(u64::MAX)) as u64
}

// ---------------------------------------------------------------------------
// Rate derivation, device chunk limits, and self-metering
// ---------------------------------------------------------------------------

/// Derives the local end's transfer rate ceiling `r` in bytes per second:
/// `max(512 MiB/s, min(min(B, L), link_bps) / 4)`.
///
/// Passing `lowered_rate_l == 0` means the device rate `B` has not been lowered.
/// Each end applies this rule to its own device and link so a windowed pull
/// stream runs at the lesser end's rate without exchanging device metrics.
pub fn derive_transfer_rate(device_rate_b: u64, lowered_rate_l: u64, link_bps: u64) -> u64 {
    let eff = if lowered_rate_l > 0 {
        device_rate_b.min(lowered_rate_l)
    } else {
        device_rate_b
    };
    let quarter = eff.min(link_bps) / 4;
    quarter.max(MIN_TRANSFER_RATE_BPS)
}

/// Derives `r` directly from a persisted [`DeviceRecord`] and link rate in bytes per second.
pub fn derive_transfer_rate_from_record(record: &DeviceRecord, link_bps: u64) -> u64 {
    derive_transfer_rate(record.rate, record.lowered, link_bps)
}

/// Maximum concurrent transfer chunks permitted at a store device:
/// `1` when the log shares a device slower than 2 GB/s (`min(B, L) < 2_000_000_000`),
/// and `4` otherwise.
pub const fn device_chunk_limit(effective_device_rate_bps: u64, log_shares_device: bool) -> usize {
    if log_shares_device && effective_device_rate_bps < SHARED_DEVICE_FAST_THRESHOLD_BPS {
        DEVICE_CHUNKS_SLOW_SHARED
    } else {
        DEVICE_CHUNKS_DEFAULT
    }
}

/// Device-wide transfer read in-flight byte budget:
/// `max(piece_bytes, floor(min(B, L) * queue_time_ns / 1e9))`.
pub fn device_queue_budget_bytes(
    effective_device_rate_bps: u64,
    piece_bytes: u64,
    queue_time_ns: Nanos,
) -> u64 {
    let timed = (u128::from(effective_device_rate_bps).saturating_mul(u128::from(queue_time_ns))
        / NS_PER_SEC_U128)
        .min(u128::from(u64::MAX)) as u64;
    timed.max(piece_bytes)
}

/// Outcome of requesting budget from [`TransferMeter::try_acquire`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeterGrant {
    /// One chunk slot was acquired and rate tokens were reserved.
    Granted,
    /// In-flight chunk window is currently full; wait for a chunk completion.
    WindowFull,
    /// Rate meter asks the caller to wait this many nanoseconds before issuing.
    WaitRate(Nanos),
}

/// Self-metered token and in-flight window budget used independently by a
/// transfer sender or receiver.
#[derive(Clone, Debug)]
pub struct TransferMeter {
    pacer: Pacer,
    max_window: usize,
    in_flight: usize,
    started_ns: Option<Nanos>,
    last_done_ns: Nanos,
    completed_bytes: u64,
}

impl TransferMeter {
    /// Creates a meter capped at `rate_bps` bytes/s (`0` = unpaced) with at most
    /// `max_window` (`>= 1`) concurrent chunks in flight.
    pub fn new(rate_bps: u64, max_window: usize) -> TransferMeter {
        TransferMeter {
            pacer: Pacer::new(rate_bps),
            max_window: max_window.max(1),
            in_flight: 0,
            started_ns: None,
            last_done_ns: 0,
            completed_bytes: 0,
        }
    }

    /// Configured rate cap in bytes per second.
    pub fn rate_bps(&self) -> u64 {
        self.pacer.rate_bps()
    }

    /// Updates the rate cap (for example when `L` drops).
    pub fn set_rate_bps(&mut self, rate_bps: u64) {
        self.pacer.set_rate_bps(rate_bps);
    }

    /// Configured maximum concurrent chunks in flight.
    pub fn max_window(&self) -> usize {
        self.max_window
    }

    /// Updates the maximum concurrent chunks in flight (`>= 1`).
    pub fn set_max_window(&mut self, max_window: usize) {
        self.max_window = max_window.max(1);
    }

    /// Current number of chunks in flight.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Total bytes reported completed via [`TransferMeter::complete`].
    pub fn completed_bytes(&self) -> u64 {
        self.completed_bytes
    }

    /// Attempts to acquire one chunk slot and reserve `bytes` at `now_ns`.
    pub fn try_acquire(&mut self, now_ns: Nanos, bytes: u64) -> MeterGrant {
        if self.in_flight >= self.max_window {
            return MeterGrant::WindowFull;
        }
        let wait = self.pacer.wait_at(now_ns);
        if wait > 0 {
            return MeterGrant::WaitRate(wait);
        }
        if self.started_ns.is_none() {
            self.started_ns = Some(now_ns);
            self.last_done_ns = now_ns;
        }
        let _ = self.pacer.reserve(now_ns, bytes);
        self.in_flight = self.in_flight.saturating_add(1);
        MeterGrant::Granted
    }

    /// Releases one in-flight chunk slot and records `bytes` transferred at `now_ns`.
    pub fn complete(&mut self, now_ns: Nanos, bytes: u64) {
        self.in_flight = self.in_flight.saturating_sub(1);
        self.completed_bytes = self.completed_bytes.saturating_add(bytes);
        self.last_done_ns = self.last_done_ns.max(now_ns);
    }

    /// Measured average throughput in bytes per second, or `None` if no elapsed
    /// time has been recorded yet.
    pub fn measured_rate_bps(&self) -> Option<u64> {
        let start = self.started_ns?;
        let elapsed = self.last_done_ns.saturating_sub(start);
        if elapsed == 0 || self.completed_bytes == 0 {
            return None;
        }
        Some(floor_rate_for_budget(self.completed_bytes, elapsed).max(1))
    }
}

// ---------------------------------------------------------------------------
// Convergence conditions, TransferMode, Now pacing, and round tracking
// ---------------------------------------------------------------------------

/// Admission policy requested for a partition move.
///
/// A member's automatic catch-up always behaves like [`TransferMode::WhenAble`]
/// without a `move_wait` timeout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransferMode {
    /// Never pace partition admission; wait for conditions and report once a minute.
    #[default]
    WhenAble,
    /// Last resort: pace this partition's own admission to `w_p` so one round fits
    /// within the available log room and tail closes, capped at `transfer_pin_max`.
    Now,
}

/// Which convergence condition failed during [`evaluate_conditions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailingCondition {
    /// Condition 1: log written over `T_x + T_i` exceeds batch or byte room.
    Room,
    /// Condition 2: theoretical pin-only bytes exceed `transfer_pin_bytes` (`D`).
    Disk,
    /// Condition 3: receiver tail rate `min(u, a)` does not exceed source log growth `w`.
    Tail,
    /// Condition 4: shrinking rounds unavailable (`!cl1`, `c >= r`, or floor round too large).
    Rounds,
    /// Body transfer time `T_x` itself exceeds `transfer_pin_max`.
    PinMax,
}

/// Measured inputs used to evaluate the four convergence conditions and any `Now`
/// pacing plan at transfer start and at each pin renewal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferFigures {
    /// `S`: bytes the receiver still lacks (unheld checkpoint files).
    pub remaining_bytes: u64,
    /// `U`: total bytes in the tiered levels (`0..last_level`).
    pub tiered_bytes: u64,
    /// `L` (size): total bytes in the last level.
    pub last_level_bytes: u64,
    /// `r`: transfer rate in bytes per second.
    pub transfer_rate_bps: u64,
    /// Install verification rate in bytes per second (default 1 GiB/s).
    pub install_rate_bps: u64,
    /// `w`: source log growth rate in bytes per second.
    pub log_rate_bps: u64,
    /// Average batch size in bytes (`>= 1`) converting log bytes to batches.
    pub batch_bytes: u64,
    /// `c`: rate at which the source writes new run files (bytes per second).
    pub file_write_rate_bps: u64,
    /// `c_s`: rate at which a last-level sweep writes while running (bytes per second).
    pub sweep_write_rate_bps: u64,
    /// `H - A_0 - m`: available log room in batches after checkpoint and margin.
    pub log_room_batches: u64,
    /// `B_c`: available log room cap in bytes.
    pub log_room_bytes: u64,
    /// `u`: known peer log-fetch rate in bytes per second (`None` if not yet measured).
    pub tail_fetch_rate_bps: Option<u64>,
    /// `a`: sustainable receiver apply+disk rate in bytes per second.
    pub receiver_apply_rate_bps: u64,
    /// `D`: source disk budget for pin-only files (`transfer_pin_bytes`).
    pub pin_budget_bytes: u64,
    /// Hard upper bound on pin lifetime and `Now` pacing (`transfer_pin_max`).
    pub pin_max_ns: Nanos,
    /// Wait cap for `WhenAble` moves (`move_wait`).
    pub move_wait_ns: Nanos,
    /// Optional room requested via dynamic log-room extension (for reporting).
    pub room_asked_bytes: u64,
    /// Room actually granted for this transfer (for reporting).
    pub room_given_bytes: u64,
    /// Whether offset-based resume is available (hard requirement for condition 4).
    pub cl1_offsets_enabled: bool,
    /// Whether the immediate-resume exemption for shrinking rounds is active.
    pub exemption_active: bool,
    /// Lost-round wait spacing in seconds when `exemption_active` is `false` (default 60 s).
    pub floor_round_wait_secs: u64,
}

impl Default for TransferFigures {
    fn default() -> TransferFigures {
        TransferFigures {
            remaining_bytes: 0,
            tiered_bytes: 0,
            last_level_bytes: 0,
            transfer_rate_bps: MIN_TRANSFER_RATE_BPS,
            install_rate_bps: DEFAULT_INSTALL_RATE_BPS,
            log_rate_bps: 0,
            batch_bytes: 16 << 10,
            file_write_rate_bps: 0,
            sweep_write_rate_bps: 0,
            log_room_batches: 685_857,
            log_room_bytes: 16 << 30,
            tail_fetch_rate_bps: None,
            receiver_apply_rate_bps: 0,
            pin_budget_bytes: 0,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            move_wait_ns: DEFAULT_MOVE_WAIT_NS,
            room_asked_bytes: 0,
            room_given_bytes: 16 << 30,
            cl1_offsets_enabled: true,
            exemption_active: true,
            floor_round_wait_secs: DEFAULT_FLOOR_ROUND_WAIT_SECS,
        }
    }
}

impl TransferFigures {
    /// Effective byte cap of condition 1's log room: `min(log_room_bytes, log_room_batches * batch_bytes)`.
    pub fn effective_room_bytes(&self) -> u64 {
        let batch_cap = u128::from(self.log_room_batches)
            .saturating_mul(u128::from(self.batch_bytes.max(1)))
            .min(u128::from(u64::MAX)) as u64;
        self.log_room_bytes.min(batch_cap)
    }

    /// Effective tail catch-up ceiling `min(u, a)`, taking `a` when `u` is not yet measured.
    pub fn effective_tail_rate_bps(&self) -> u64 {
        match self.tail_fetch_rate_bps {
            Some(u) => u.min(self.receiver_apply_rate_bps),
            None => self.receiver_apply_rate_bps,
        }
    }
}

/// Computed admission pacing schedule for a [`TransferMode::Now`] move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacingPlan {
    /// `w_p`: maximum admitted log bytes per second for the moving partition.
    pub paced_rate_bps: u64,
    /// Duration covering body transfer and install (`T_x + T_i`).
    pub body_and_install_ns: Nanos,
    /// Duration covering tail drain when condition 3 failed (`0` when unpaced tail).
    pub tail_ns: Nanos,
    /// Total stated pacing duration (`body_and_install_ns + tail_ns`, `<= pin_max_ns`).
    pub total_duration_ns: Nanos,
    /// Whether admission remains paced through the tail (`true` when condition 3 failed).
    pub pace_tail: bool,
    /// Known peer log fetch rate `u` (if measured) included in move reports.
    pub known_u_bps: Option<u64>,
}

/// Admission pacing decision computed for [`TransferMode::Now`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NowPlan {
    /// Current conditions already allow completion without pacing admission.
    Unneeded,
    /// Admit as `Now` under the stated pacing schedule.
    Pace(PacingPlan),
    /// Refused because the total paced duration exceeds `transfer_pin_max`.
    RefusedExceedsPinMax {
        /// Total paced duration required (body + install + optional tail).
        needed_ns: Nanos,
        /// Configured hard cap (`transfer_pin_max`).
        pin_max_ns: Nanos,
        /// Computed `w_p` in bytes per second.
        paced_rate_bps: u64,
        /// Whether the tail contributed to `needed_ns`.
        pace_tail: bool,
        /// Known peer fetch rate `u`, if measured.
        known_u_bps: Option<u64>,
    },
    /// Refused because rate, log room, or receiver tail capacity is zero.
    RefusedZeroCapacity {
        /// Human-readable reason.
        reason: &'static str,
    },
}

/// Theoretical lazy-levelling pin-only byte bound during a sweep-ordered round:
/// `min(c * T_x, U + L * max(0, 1 - r / c_s))`.
pub fn theoretical_pin_bound(
    tiered_bytes: u64,
    last_level_bytes: u64,
    transfer_rate_bps: u64,
    file_write_rate_bps: u64,
    sweep_write_rate_bps: u64,
    body_time_ns: Nanos,
) -> u64 {
    let written_during_tx = ceil_bytes_in_time(file_write_rate_bps, body_time_ns);
    let last_share = if sweep_write_rate_bps <= transfer_rate_bps || sweep_write_rate_bps == 0 {
        0
    } else {
        let excess = u128::from(sweep_write_rate_bps - transfer_rate_bps);
        (u128::from(last_level_bytes).saturating_mul(excess))
            .div_ceil(u128::from(sweep_write_rate_bps))
            .min(u128::from(u64::MAX)) as u64
    };
    let structural = tiered_bytes.saturating_add(last_share);
    written_during_tx.min(structural)
}

/// Steady-state floor round size `wait_secs * c / (1 - c / r)` when the
/// immediate-resume exemption is inactive; returns `None` when `c >= r` or `r == 0`.
pub fn floor_round_bytes(
    file_write_rate_bps: u64,
    transfer_rate_bps: u64,
    wait_secs: u64,
) -> Option<u64> {
    if transfer_rate_bps == 0 || file_write_rate_bps >= transfer_rate_bps {
        return None;
    }
    let denom = u128::from(transfer_rate_bps - file_write_rate_bps);
    let num = u128::from(wait_secs)
        .saturating_mul(u128::from(file_write_rate_bps))
        .saturating_mul(u128::from(transfer_rate_bps));
    Some(num.div_ceil(denom).min(u128::from(u64::MAX)) as u64)
}

/// Complete report produced by [`evaluate_conditions`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConditionReport {
    /// Input figures snapshot.
    pub figures: TransferFigures,
    /// `T_x = ceil(S / r)` in nanoseconds.
    pub body_time_ns: Nanos,
    /// `T_i = ceil(S / install_rate_bps)` in nanoseconds.
    pub install_time_ns: Nanos,
    /// Log bytes written during `T_x + T_i`.
    pub log_bytes_needed: u64,
    /// Log batches written during `T_x + T_i`.
    pub log_batches_needed: u64,
    /// Effective byte room `min(B_c, (H - A_0 - m) * batch_bytes)`.
    pub effective_room_bytes: u64,
    /// Theoretical maximum bytes held solely by the source pin during this round.
    pub pin_bound_bytes: u64,
    /// Steady-state floor round size when `exemption_active` is `false`.
    pub floor_round_bytes: Option<u64>,
    /// Whether condition 1 (log room in both batches and bytes) holds.
    pub condition1_room: bool,
    /// Whether condition 2 (pin-only bytes `<= D`) holds.
    pub condition2_disk: bool,
    /// Whether condition 3 (`min(u, a) > w`) holds.
    pub condition3_tail: bool,
    /// Whether condition 4 (shrinking rounds) holds.
    pub condition4_rounds: bool,
    /// Whether `T_x <= transfer_pin_max`.
    pub within_pin_max: bool,
    /// Whether the source sweep hold at `D` may engage: `(cond1 && cond3) || cond4`
    /// while `within_pin_max`.
    pub sweep_hold_eligible: bool,
    /// Conditions that failed.
    pub failing: Vec<FailingCondition>,
    /// What asking this transfer as [`TransferMode::Now`] would do.
    pub now_plan: NowPlan,
}

impl ConditionReport {
    /// Whether the transfer can proceed without pacing admission (either one
    /// round fits all conditions, or condition 2 is covered by the sweep hold,
    /// or shrinking rounds can reduce the body while the tail closes).
    pub fn can_proceed_unpaced(&self) -> bool {
        self.within_pin_max
            && self.condition3_tail
            && (self.condition1_room || self.condition4_rounds)
    }

    /// Whether a single unpaced round finishes without needing the sweep hold or rounds.
    pub fn fits_single_round(&self) -> bool {
        self.within_pin_max && self.condition1_room && self.condition2_disk && self.condition3_tail
    }
}

/// Evaluates the four convergence conditions and computes the corresponding
/// [`NowPlan`] using exact integer arithmetic.
pub fn evaluate_conditions(figures: &TransferFigures) -> ConditionReport {
    let body_time_ns = ceil_div_time_ns(figures.remaining_bytes, figures.transfer_rate_bps);
    let install_rate = if figures.install_rate_bps == 0 {
        DEFAULT_INSTALL_RATE_BPS
    } else {
        figures.install_rate_bps
    };
    let install_time_ns = ceil_div_time_ns(figures.remaining_bytes, install_rate);
    let total_body_install_ns = body_time_ns.saturating_add(install_time_ns);

    let batch_size = figures.batch_bytes.max(1);
    let log_bytes_needed = ceil_bytes_in_time(figures.log_rate_bps, total_body_install_ns);
    let log_batches_needed = log_bytes_needed.div_ceil(batch_size);
    let effective_room_bytes = figures.effective_room_bytes();

    let condition1_room = figures.transfer_rate_bps > 0
        && log_bytes_needed <= effective_room_bytes
        && log_batches_needed <= figures.log_room_batches;

    let pin_bound_bytes = theoretical_pin_bound(
        figures.tiered_bytes,
        figures.last_level_bytes,
        figures.transfer_rate_bps,
        figures.file_write_rate_bps,
        figures.sweep_write_rate_bps,
        body_time_ns,
    );
    let condition2_disk = pin_bound_bytes <= figures.pin_budget_bytes;

    let tail_cap = figures.effective_tail_rate_bps();
    let condition3_tail = if figures.log_rate_bps == 0 {
        tail_cap > 0 || figures.remaining_bytes == 0
    } else {
        tail_cap > figures.log_rate_bps
    };

    let floor_bytes = if figures.exemption_active {
        None
    } else {
        floor_round_bytes(
            figures.file_write_rate_bps,
            figures.transfer_rate_bps,
            figures.floor_round_wait_secs,
        )
    };
    let condition4_rounds = if !figures.cl1_offsets_enabled
        || figures.transfer_rate_bps == 0
        || figures.file_write_rate_bps >= figures.transfer_rate_bps
    {
        false
    } else if figures.exemption_active {
        true
    } else if let Some(fb) = floor_bytes {
        let f_tx = ceil_div_time_ns(fb, figures.transfer_rate_bps);
        let f_ti = ceil_div_time_ns(fb, install_rate);
        let f_log = ceil_bytes_in_time(figures.log_rate_bps, f_tx.saturating_add(f_ti));
        let f_batches = f_log.div_ceil(batch_size);
        f_log <= effective_room_bytes && f_batches <= figures.log_room_batches
    } else {
        false
    };

    let within_pin_max = body_time_ns <= figures.pin_max_ns;
    let sweep_hold_eligible =
        within_pin_max && ((condition1_room && condition3_tail) || condition4_rounds);

    let mut failing = Vec::new();
    if !within_pin_max {
        failing.push(FailingCondition::PinMax);
    }
    if !condition1_room {
        failing.push(FailingCondition::Room);
    }
    if !condition2_disk {
        failing.push(FailingCondition::Disk);
    }
    if !condition3_tail {
        failing.push(FailingCondition::Tail);
    }
    if !condition4_rounds {
        failing.push(FailingCondition::Rounds);
    }

    let now_plan = compute_now_plan(
        figures,
        total_body_install_ns,
        effective_room_bytes,
        tail_cap,
        condition1_room,
        condition3_tail,
        condition4_rounds,
        within_pin_max,
    );

    ConditionReport {
        figures: *figures,
        body_time_ns,
        install_time_ns,
        log_bytes_needed,
        log_batches_needed,
        effective_room_bytes,
        pin_bound_bytes,
        floor_round_bytes: floor_bytes,
        condition1_room,
        condition2_disk,
        condition3_tail,
        condition4_rounds,
        within_pin_max,
        sweep_hold_eligible,
        failing,
        now_plan,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal breakdown of already-computed ConditionReport terms"
)]
fn compute_now_plan(
    figures: &TransferFigures,
    total_body_install_ns: Nanos,
    effective_room_bytes: u64,
    tail_cap: u64,
    condition1_room: bool,
    condition3_tail: bool,
    condition4_rounds: bool,
    within_pin_max: bool,
) -> NowPlan {
    if figures.remaining_bytes == 0 {
        return NowPlan::Unneeded;
    }
    if figures.transfer_rate_bps == 0 {
        return NowPlan::RefusedZeroCapacity {
            reason: "transfer rate r is zero",
        };
    }
    if within_pin_max && condition3_tail && (condition1_room || condition4_rounds) {
        return NowPlan::Unneeded;
    }
    if effective_room_bytes == 0 {
        return NowPlan::RefusedZeroCapacity {
            reason: "available log room is zero",
        };
    }
    let rate_c1 = floor_rate_for_budget(effective_room_bytes, total_body_install_ns);
    if rate_c1 == 0 {
        return NowPlan::RefusedZeroCapacity {
            reason: "log room cannot sustain 1 byte/s over body and install time",
        };
    }

    let (pace_tail, w_p, tail_ns) = if !condition3_tail {
        let half_tail = tail_cap / 2;
        if half_tail == 0 {
            return NowPlan::RefusedZeroCapacity {
                reason: "receiver tail capacity min(u, a) is too small to close the tail",
            };
        }
        let w_p = rate_c1.min(half_tail);
        let drain_rate = tail_cap.saturating_sub(w_p);
        if w_p == 0 || drain_rate == 0 {
            return NowPlan::RefusedZeroCapacity {
                reason: "computed paced rate w_p cannot drain the tail",
            };
        }
        let tail_ns = (u128::from(w_p).saturating_mul(u128::from(total_body_install_ns)))
            .div_ceil(u128::from(drain_rate))
            .min(u128::from(u64::MAX)) as u64;
        (true, w_p, tail_ns)
    } else {
        (false, rate_c1, 0)
    };

    let total_duration_ns = total_body_install_ns.saturating_add(tail_ns);
    if total_duration_ns > figures.pin_max_ns {
        return NowPlan::RefusedExceedsPinMax {
            needed_ns: total_duration_ns,
            pin_max_ns: figures.pin_max_ns,
            paced_rate_bps: w_p,
            pace_tail,
            known_u_bps: figures.tail_fetch_rate_bps,
        };
    }

    NowPlan::Pace(PacingPlan {
        paced_rate_bps: w_p,
        body_and_install_ns: total_body_install_ns,
        tail_ns,
        total_duration_ns,
        pace_tail,
        known_u_bps: figures.tail_fetch_rate_bps,
    })
}

/// One of the five conditions that permanently terminate a [`TransferMode::Now`]
/// partition admission pacing window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacingEndReason {
    /// 1. The move installed (and the tail closed when paced).
    Completed,
    /// 2. The stated end time computed at start (`T_x + T_i`, plus tail when paced) elapsed.
    StatedTimeElapsed,
    /// 3. The hard `transfer_pin_max` cap was reached.
    PinMaxReached,
    /// 4. The partition's replication group changed view.
    ViewChanged,
    /// 5. The primary's store or the source's store restarted.
    StoreRestarted,
}

impl PacingEndReason {
    /// True for every termination other than [`PacingEndReason::Completed`].
    pub const fn is_given_up(self) -> bool {
        !matches!(self, PacingEndReason::Completed)
    }
}

/// Terminal summary recorded once a [`TransferPacer`] stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacingOutcome {
    /// First of the five end conditions that occurred.
    pub reason: PacingEndReason,
    /// True when the move is reported as given up (`reason != Completed`).
    pub given_up: bool,
    /// Commands refused with `Overloaded` (`transfer_paced`) while pacing ran.
    pub refused_transfer_paced: u64,
    /// Active pacing schedule (`w_p`, durations, optional measured `u`).
    pub plan: PacingPlan,
    /// Monotonic timestamp when pacing started.
    pub started_ns: Nanos,
    /// Monotonic timestamp when pacing stopped.
    pub ended_ns: Nanos,
}

/// Per-partition admission pacer for an active [`TransferMode::Now`] move.
///
/// Tracks the stated end time (`started_ns + plan.total_duration_ns`) and hard
/// `transfer_pin_max` deadline so a primary stops pacing on time even if a
/// remote backup source disappears without notifying it.
#[derive(Clone, Debug)]
pub struct TransferPacer {
    plan: PacingPlan,
    view: u64,
    started_ns: Nanos,
    stated_end_ns: Nanos,
    pin_max_end_ns: Nanos,
    /// Available tokens scaled by `NS_PER_SEC_U128` (exact byte-nanoseconds).
    tokens_scaled: u128,
    /// Bucket capacity scaled by `NS_PER_SEC_U128` (exact byte-nanoseconds).
    burst_scaled: u128,
    last_refill_ns: Nanos,
    refused_transfer_paced: u64,
    outcome: Option<PacingOutcome>,
}

impl TransferPacer {
    /// Starts pacing a single partition at `start_ns` under `plan`, bound to
    /// replication `view`, hard deadline `pin_max_ns`, and token-bucket `burst_bytes`.
    pub fn start(
        plan: PacingPlan,
        view: u64,
        start_ns: Nanos,
        pin_max_ns: Nanos,
        burst_bytes: u64,
    ) -> TransferPacer {
        let burst_scaled = u128::from(burst_bytes.max(1)).saturating_mul(NS_PER_SEC_U128);
        TransferPacer {
            plan,
            view,
            started_ns: start_ns,
            stated_end_ns: start_ns.saturating_add(plan.total_duration_ns),
            pin_max_end_ns: start_ns.saturating_add(pin_max_ns),
            tokens_scaled: burst_scaled,
            burst_scaled,
            last_refill_ns: start_ns,
            refused_transfer_paced: 0,
            outcome: None,
        }
    }

    /// Starts pacing on the primary using a remote backup source's passed `(w_p, stated_end_ns)`.
    pub fn from_remote_grant(
        plan: PacingPlan,
        view: u64,
        start_ns: Nanos,
        stated_end_ns: Nanos,
        pin_max_ns: Nanos,
        burst_bytes: u64,
    ) -> TransferPacer {
        let mut p = Self::start(plan, view, start_ns, pin_max_ns, burst_bytes);
        p.stated_end_ns = stated_end_ns;
        p
    }

    /// Active pacing schedule.
    pub fn plan(&self) -> PacingPlan {
        self.plan
    }

    /// Monotonic stated end timestamp.
    pub fn stated_end_ns(&self) -> Nanos {
        self.stated_end_ns
    }

    /// Monotonic hard `transfer_pin_max` end timestamp.
    pub fn pin_max_end_ns(&self) -> Nanos {
        self.pin_max_end_ns
    }

    /// Whether pacing is still active.
    pub fn is_active(&self) -> bool {
        self.outcome.is_none()
    }

    /// Total commands refused as `transfer_paced`. Stops incrementing once ended.
    pub fn refused_transfer_paced(&self) -> u64 {
        self.refused_transfer_paced
    }

    /// Terminal outcome once pacing has ended.
    pub fn outcome(&self) -> Option<PacingOutcome> {
        self.outcome
    }

    fn stop_with(&mut self, reason: PacingEndReason, now_ns: Nanos) -> PacingOutcome {
        if let Some(existing) = self.outcome {
            return existing;
        }
        let out = PacingOutcome {
            reason,
            given_up: reason.is_given_up(),
            refused_transfer_paced: self.refused_transfer_paced,
            plan: self.plan,
            started_ns: self.started_ns,
            ended_ns: now_ns.max(self.started_ns),
        };
        self.outcome = Some(out);
        out
    }

    /// Checks wall/monotonic expiry (`transfer_pin_max` and stated end time).
    pub fn check_time(&mut self, now_ns: Nanos) -> Option<PacingOutcome> {
        if let Some(existing) = self.outcome {
            return Some(existing);
        }
        if now_ns >= self.pin_max_end_ns && self.pin_max_end_ns <= self.stated_end_ns {
            return Some(self.stop_with(PacingEndReason::PinMaxReached, now_ns));
        }
        if now_ns >= self.stated_end_ns {
            return Some(self.stop_with(PacingEndReason::StatedTimeElapsed, now_ns));
        }
        if now_ns >= self.pin_max_end_ns {
            return Some(self.stop_with(PacingEndReason::PinMaxReached, now_ns));
        }
        None
    }

    /// Ends pacing normally once the move is installed (and tail closed if paced).
    pub fn finish(&mut self, now_ns: Nanos) -> PacingOutcome {
        if let Some(expired) = self.check_time(now_ns) {
            return expired;
        }
        self.stop_with(PacingEndReason::Completed, now_ns)
    }

    /// Notifies the pacer of the group's current view; any change stops pacing.
    pub fn on_view_change(&mut self, now_ns: Nanos, new_view: u64) -> Option<PacingOutcome> {
        if new_view != self.view {
            return Some(self.stop_with(PacingEndReason::ViewChanged, now_ns));
        }
        self.check_time(now_ns)
    }

    /// Stops pacing because either the primary's store or the source's store restarted.
    pub fn on_store_restart(&mut self, now_ns: Nanos) -> PacingOutcome {
        self.stop_with(PacingEndReason::StoreRestarted, now_ns)
    }

    /// Evaluates whether a command writing `cmd_bytes` of log is admitted at `now_ns`.
    ///
    /// Uses exact `u128` byte-nanosecond accounting. When a single command exceeds
    /// `burst_bytes` and the bucket is full (with `paced_rate_bps > 0`), the command
    /// is admitted once and the excess cost advances `last_refill_ns` so large
    /// commands never starve while average throughput stays bounded by `paced_rate_bps`.
    ///
    /// Returns `true` when admitted (or after pacing has stopped) and `false` when
    /// refused with `Overloaded` (incrementing `transfer_paced`).
    pub fn admit(&mut self, now_ns: Nanos, cmd_bytes: u64) -> bool {
        if self.check_time(now_ns).is_some() {
            return true;
        }
        let dt_ns = now_ns.saturating_sub(self.last_refill_ns);
        if dt_ns > 0 {
            self.last_refill_ns = now_ns;
            if self.plan.paced_rate_bps > 0 {
                let add = u128::from(self.plan.paced_rate_bps).saturating_mul(u128::from(dt_ns));
                self.tokens_scaled = self
                    .tokens_scaled
                    .saturating_add(add)
                    .min(self.burst_scaled);
            }
        }
        let need = u128::from(cmd_bytes.max(1)).saturating_mul(NS_PER_SEC_U128);
        if self.tokens_scaled >= need {
            self.tokens_scaled -= need;
            true
        } else if need > self.burst_scaled
            && self.tokens_scaled == self.burst_scaled
            && self.plan.paced_rate_bps > 0
        {
            let excess = need - self.burst_scaled;
            let debt_ns = excess
                .div_ceil(u128::from(self.plan.paced_rate_bps))
                .min(u128::from(u64::MAX)) as u64;
            self.tokens_scaled = 0;
            self.last_refill_ns = self.last_refill_ns.max(now_ns).saturating_add(debt_ns);
            true
        } else {
            self.refused_transfer_paced = self.refused_transfer_paced.saturating_add(1);
            false
        }
    }
}

/// Diagnostic snapshot emitted once a minute while a `WhenAble` move or catch-up waits.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferWaitReport {
    /// Whether this transfer is an operator move (subject to `move_wait`) or a member catch-up.
    pub is_move: bool,
    /// Elapsed nanoseconds spent waiting so far.
    pub waited_ns: Nanos,
    /// Latest condition evaluation, including `now_plan` showing what `Now` would cost.
    pub report: ConditionReport,
}

/// Result returned by [`WhenAbleTracker::poll`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WhenAbleStatus {
    /// Conditions now allow starting unpaced.
    Proceed(ConditionReport),
    /// Still waiting; `Some(report)` is emitted at the first check past 1 minute
    /// and once every minute thereafter.
    Waiting(Option<TransferWaitReport>),
    /// Move stopped waiting at `move_wait` (never returned for a member catch-up).
    TimedOut(TransferWaitReport),
}

/// Wait tracker for a [`TransferMode::WhenAble`] move (capped at `move_wait`)
/// or an automatic member catch-up (no wait timeout).
#[derive(Clone, Debug)]
pub struct WhenAbleTracker {
    is_move: bool,
    started_ns: Nanos,
    move_wait_ns: Nanos,
    next_report_ns: Nanos,
    last_report: Option<TransferWaitReport>,
    timed_out: bool,
}

impl WhenAbleTracker {
    /// Creates a tracker for an operator-requested `WhenAble` move capped at `move_wait_ns`.
    pub fn new_move(start_ns: Nanos, move_wait_ns: Nanos) -> WhenAbleTracker {
        WhenAbleTracker {
            is_move: true,
            started_ns: start_ns,
            move_wait_ns,
            next_report_ns: start_ns.saturating_add(WAIT_REPORT_INTERVAL_NS),
            last_report: None,
            timed_out: false,
        }
    }

    /// Creates a tracker for a member catch-up, which never paces and never times out.
    pub fn new_catch_up(start_ns: Nanos) -> WhenAbleTracker {
        WhenAbleTracker {
            is_move: false,
            started_ns: start_ns,
            move_wait_ns: u64::MAX,
            next_report_ns: start_ns.saturating_add(WAIT_REPORT_INTERVAL_NS),
            last_report: None,
            timed_out: false,
        }
    }

    /// Most recently emitted wait report, if any.
    pub fn last_report(&self) -> Option<&TransferWaitReport> {
        self.last_report.as_ref()
    }

    /// Re-evaluates convergence conditions at `now_ns`.
    pub fn poll(&mut self, now_ns: Nanos, figures: &TransferFigures) -> WhenAbleStatus {
        let report = evaluate_conditions(figures);
        let waited_ns = now_ns.saturating_sub(self.started_ns);
        if self.timed_out {
            let wr = TransferWaitReport {
                is_move: self.is_move,
                waited_ns,
                report,
            };
            self.last_report = Some(wr.clone());
            return WhenAbleStatus::TimedOut(wr);
        }
        if report.can_proceed_unpaced() {
            return WhenAbleStatus::Proceed(report);
        }
        if self.is_move && waited_ns >= self.move_wait_ns {
            self.timed_out = true;
            let wr = TransferWaitReport {
                is_move: true,
                waited_ns,
                report,
            };
            self.last_report = Some(wr.clone());
            return WhenAbleStatus::TimedOut(wr);
        }
        if now_ns >= self.next_report_ns {
            let steps = now_ns.saturating_sub(self.next_report_ns) / WAIT_REPORT_INTERVAL_NS + 1;
            self.next_report_ns = self
                .next_report_ns
                .saturating_add(steps.saturating_mul(WAIT_REPORT_INTERVAL_NS));
            let wr = TransferWaitReport {
                is_move: self.is_move,
                waited_ns,
                report,
            };
            self.last_report = Some(wr.clone());
            WhenAbleStatus::Waiting(Some(wr))
        } else {
            WhenAbleStatus::Waiting(None)
        }
    }
}

/// Spacing verdict for the next round after a lost checkpoint transfer round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundDecision {
    /// Follow immediately without the lost-round backoff wait.
    ImmediateExempt,
    /// Apply normal whole-state lost-round backoff spacing.
    Spaced {
        /// Consecutive rounds that did not send fewer bytes than the prior round.
        non_shrinking_streak: u32,
        /// Whether a previously held file failed verification, permanently ending exemption.
        held_check_failed: bool,
    },
}

/// Tracks lost transfer rounds for non-convergence reporting and the narrowed
/// immediate-resume exemption.
///
/// Only bytes held locally *before* the round started count as skipped; a round
/// that does not shrink twice in a row flags non-convergence, a third
/// consecutive non-shrinking round loses immediate exemption, and any held file
/// failing verification permanently ends exemption for the transfer.
#[derive(Clone, Debug, Default)]
pub struct RoundTracker {
    rounds: u32,
    prev_sent_bytes: Option<u64>,
    non_shrinking_streak: u32,
    held_check_failed: bool,
}

impl RoundTracker {
    /// Creates a fresh round tracker.
    pub fn new() -> RoundTracker {
        RoundTracker::default()
    }

    /// Records that a previously held live file failed verification, permanently
    /// ending the immediate-resume exemption for this transfer.
    pub fn mark_held_check_failed(&mut self) {
        self.held_check_failed = true;
    }

    /// Total lost rounds recorded so far.
    pub fn rounds(&self) -> u32 {
        self.rounds
    }

    /// Consecutive lost rounds whose `sent_bytes` did not shrink below the previous round.
    pub fn non_shrinking_streak(&self) -> u32 {
        self.non_shrinking_streak
    }

    /// Whether the transfer should report that catch-up cannot converge at current rates
    /// (after two consecutive rounds that do not shrink).
    pub fn cannot_converge(&self) -> bool {
        self.non_shrinking_streak >= NON_CONVERGING_ROUND_LIMIT
    }

    /// Whether the immediate-resume exemption has been permanently disabled by a bad held file.
    pub fn held_check_failed(&self) -> bool {
        self.held_check_failed
    }

    /// Records one lost round that sent `sent_bytes` and skipped `preexisting_held_skipped`
    /// bytes already verified in the store before the round began.
    pub fn record_lost_round(
        &mut self,
        sent_bytes: u64,
        preexisting_held_skipped: u64,
    ) -> RoundDecision {
        self.rounds = self.rounds.saturating_add(1);
        if let Some(prev) = self.prev_sent_bytes {
            if sent_bytes < prev {
                self.non_shrinking_streak = 0;
            } else {
                self.non_shrinking_streak = self.non_shrinking_streak.saturating_add(1);
            }
        }
        self.prev_sent_bytes = Some(sent_bytes);

        if self.held_check_failed
            || preexisting_held_skipped == 0
            || self.non_shrinking_streak >= EXEMPTION_NON_SHRINKING_LIMIT
        {
            RoundDecision::Spaced {
                non_shrinking_streak: self.non_shrinking_streak,
                held_check_failed: self.held_check_failed,
            }
        } else {
            RoundDecision::ImmediateExempt
        }
    }
}

// ---------------------------------------------------------------------------
// Disk-room reservation hook and shared per-disk ledger
// ---------------------------------------------------------------------------

/// Error returned when a disk-room reservation cannot fit in available free space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomError {
    /// Bytes requested for this stream.
    pub requested: u64,
    /// Bytes currently available after subtracting reserves and other streams.
    pub available: u64,
}

impl fmt::Display for RoomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "insufficient disk room: stream needs {} bytes, only {} available after reserves",
            self.requested, self.available
        )
    }
}

impl std::error::Error for RoomError {}

/// Hook abstracting a shared per-disk byte reservation ledger across concurrent
/// incoming streams and active merges.
pub trait RoomReservation: Send + Sync + 'static {
    /// Allocates a unique stream identifier for tracking this stream's reservation.
    fn alloc_stream_id(&self) -> u64;

    /// Reserves `bytes` for `stream_id` (or replaces its existing reservation),
    /// rejecting if `bytes` exceeds free space minus reserves and other streams.
    fn set_reservation(&self, stream_id: u64, bytes: u64) -> Result<(), RoomError>;

    /// Releases any reservation currently held by `stream_id`.
    fn release(&self, stream_id: u64);

    /// Free bytes currently unreserved (after subtracting fixed reserves and all
    /// active stream reservations).
    fn available(&self) -> u64;

    /// Records `written_bytes` newly written to disk and `freed_bytes` unlinked
    /// from disk while updating `stream_id`'s remaining reservation to
    /// `reserved_bytes` in one atomic step.
    ///
    /// The default ignores the disk delta and delegates to
    /// [`Self::set_reservation`].
    fn update_usage_and_reservation(
        &self,
        stream_id: u64,
        written_bytes: u64,
        freed_bytes: u64,
        reserved_bytes: u64,
    ) -> Result<(), RoomError> {
        let _ = (written_bytes, freed_bytes);
        self.set_reservation(stream_id, reserved_bytes)
    }
}

#[derive(Debug)]
struct LedgerState {
    free_bytes: u64,
    reserves_bytes: u64,
    by_stream: BTreeMap<u64, u64>,
}

/// Thread-safe per-disk reservation ledger ensuring concurrent incoming streams
/// and background merges never count the same free bytes twice.
#[derive(Debug)]
pub struct DiskRoomLedger {
    next_id: AtomicU64,
    state: Mutex<LedgerState>,
}

impl DiskRoomLedger {
    /// Creates a ledger with `free_bytes` on disk and `reserves_bytes` reserved
    /// for active merges, one checkpoint, and `log_reserve`.
    pub fn new(free_bytes: u64, reserves_bytes: u64) -> DiskRoomLedger {
        DiskRoomLedger {
            next_id: AtomicU64::new(1),
            state: Mutex::new(LedgerState {
                free_bytes,
                reserves_bytes,
                by_stream: BTreeMap::new(),
            }),
        }
    }

    /// Updates observed free bytes on the disk.
    pub fn set_free_bytes(&self, free_bytes: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.free_bytes = free_bytes;
    }

    /// Updates fixed reserves (merges under way + one checkpoint + `log_reserve`).
    pub fn set_reserves_bytes(&self, reserves_bytes: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.reserves_bytes = reserves_bytes;
    }

    /// Total bytes currently reserved across all active streams.
    pub fn total_reserved(&self) -> u64 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.by_stream
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
    }

    /// Bytes currently reserved for `stream_id`.
    pub fn reserved_for(&self, stream_id: u64) -> u64 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.by_stream.get(&stream_id).copied().unwrap_or(0)
    }
}

impl RoomReservation for DiskRoomLedger {
    fn alloc_stream_id(&self) -> u64 {
        self.next_id.fetch_add(1, AtomOrd::Relaxed)
    }

    fn set_reservation(&self, stream_id: u64, bytes: u64) -> Result<(), RoomError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let others: u64 = st
            .by_stream
            .iter()
            .filter(|&(&id, _)| id != stream_id)
            .map(|(_, &b)| b)
            .fold(0u64, u64::saturating_add);
        let available = st
            .free_bytes
            .saturating_sub(st.reserves_bytes)
            .saturating_sub(others);
        if bytes > available {
            return Err(RoomError {
                requested: bytes,
                available,
            });
        }
        if bytes == 0 {
            st.by_stream.remove(&stream_id);
        } else {
            st.by_stream.insert(stream_id, bytes);
        }
        Ok(())
    }

    fn release(&self, stream_id: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.by_stream.remove(&stream_id);
    }

    fn available(&self) -> u64 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let reserved: u64 = st
            .by_stream
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);
        st.free_bytes
            .saturating_sub(st.reserves_bytes)
            .saturating_sub(reserved)
    }

    fn update_usage_and_reservation(
        &self,
        stream_id: u64,
        written_bytes: u64,
        freed_bytes: u64,
        reserved_bytes: u64,
    ) -> Result<(), RoomError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let new_free = st
            .free_bytes
            .saturating_add(freed_bytes)
            .saturating_sub(written_bytes);
        let others: u64 = st
            .by_stream
            .iter()
            .filter(|&(&id, _)| id != stream_id)
            .map(|(_, &b)| b)
            .fold(0u64, u64::saturating_add);
        let available = new_free
            .saturating_sub(st.reserves_bytes)
            .saturating_sub(others);
        st.free_bytes = new_free;
        if reserved_bytes > available {
            return Err(RoomError {
                requested: reserved_bytes,
                available,
            });
        }
        if reserved_bytes == 0 {
            st.by_stream.remove(&stream_id);
        } else {
            st.by_stream.insert(stream_id, reserved_bytes);
        }
        Ok(())
    }
}

struct ActiveRoomLease {
    hook: Arc<dyn RoomReservation>,
    stream_id: u64,
    reserved: u64,
}

impl ActiveRoomLease {
    fn acquire_with_freed(
        hook: Arc<dyn RoomReservation>,
        freed_bytes: u64,
        bytes: u64,
    ) -> Result<ActiveRoomLease, RoomError> {
        let stream_id = hook.alloc_stream_id();
        hook.update_usage_and_reservation(stream_id, 0, freed_bytes, bytes)?;
        Ok(ActiveRoomLease {
            hook,
            stream_id,
            reserved: bytes,
        })
    }

    fn acquire(hook: Arc<dyn RoomReservation>, bytes: u64) -> Result<ActiveRoomLease, RoomError> {
        Self::acquire_with_freed(hook, 0, bytes)
    }

    fn adjust(&mut self, bytes: u64) -> Result<(), RoomError> {
        self.update(0, 0, bytes)
    }

    fn update(
        &mut self,
        written_bytes: u64,
        freed_bytes: u64,
        reserved_bytes: u64,
    ) -> Result<(), RoomError> {
        self.hook.update_usage_and_reservation(
            self.stream_id,
            written_bytes,
            freed_bytes,
            reserved_bytes,
        )?;
        self.reserved = reserved_bytes;
        Ok(())
    }

    fn record_freed(&mut self, freed_bytes: u64) {
        if freed_bytes > 0 {
            let _ = self.hook.update_usage_and_reservation(
                self.stream_id,
                0,
                freed_bytes,
                self.reserved,
            );
        }
    }

    fn finish_with_freed(&mut self, freed_bytes: u64) {
        if freed_bytes > 0 {
            let _ = self
                .hook
                .update_usage_and_reservation(self.stream_id, 0, freed_bytes, 0);
        }
        self.hook.release(self.stream_id);
        self.reserved = 0;
    }
}

impl Drop for ActiveRoomLease {
    fn drop(&mut self) {
        self.hook.release(self.stream_id);
    }
}

// ---------------------------------------------------------------------------
// Deterministic sweep order and StreamLayout
// ---------------------------------------------------------------------------

/// Kind of entry carried by a contiguous [`StreamSegment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SegmentKind {
    /// `ZRSS`-framed checkpoint seal file (`cp-<boundary>.seal`).
    Seal {
        /// Checkpoint boundary number (1-based).
        boundary: u64,
    },
    /// `ZRSS`-framed checkpoint intent file (`cp-<boundary>.intent`).
    Intent {
        /// Checkpoint boundary number (1-based).
        boundary: u64,
    },
    /// Run file listed by the seal (`<file_id>.run`).
    Run {
        /// Sealed descriptor from the checkpoint seal.
        file: SealedFile,
        /// Known least key from `intent.files`, if realized before intent planning.
        first_key: Option<Vec<u8>>,
        /// Known greatest key from `intent.files`, if realized before intent planning.
        last_key: Option<Vec<u8>>,
    },
}

/// One contiguous byte range inside a checkpoint transfer stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSegment {
    /// Segment payload kind.
    pub kind: SegmentKind,
    /// Starting byte offset inside the stream (inclusive).
    pub offset: u64,
    /// Exact byte length of this segment.
    pub len: u64,
}

impl StreamSegment {
    /// Ending byte offset inside the stream (exclusive).
    pub fn end(&self) -> u64 {
        self.offset.saturating_add(self.len)
    }

    /// Returns the [`SealedFile`] descriptor when this segment carries a run file.
    pub fn as_run(&self) -> Option<&SealedFile> {
        match &self.kind {
            SegmentKind::Run { file, .. } => Some(file),
            _ => None,
        }
    }
}

/// Extracts `(last_level, sweep_cursor)` deterministically from `(seal, intent)`.
fn checkpoint_sweep_params(seal: &Seal, intent: &Intent) -> (u8, Vec<u8>) {
    let max_seal_level = seal.files.iter().map(|f| f.level).max().unwrap_or(0);
    let places_last = intent.places.len().saturating_sub(1) as u8;
    let last_level = places_last.max(max_seal_level);

    let mut cursor = if last_level > 0 {
        intent
            .places
            .get(usize::from(last_level - 1))
            .cloned()
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    if cursor.is_empty() && last_level > 0 {
        let known_levels: BTreeMap<FileId, u8> =
            intent.files.iter().map(|f| (f.id, f.level)).collect();
        for m in &intent.merges {
            let touches_last = m
                .inputs
                .iter()
                .any(|id| known_levels.get(id).copied() == Some(last_level));
            if touches_last && m.cursor > cursor {
                cursor = m.cursor.clone();
            }
        }
    }

    (last_level, cursor)
}

/// Computes the canonical sweep-ordered run list directly from `(seal, intent)`.
///
/// Returns `(last_level, sweep_cursor, ordered_runs)`:
/// 1. Last-level files known to `intent.files`, sorted ascending by `(first_key, id)`,
///    rotated so the first file whose `last_key >= sweep_cursor` comes first and
///    earlier files wrap round to follow.
/// 2. Any last-level files finalized after `intent` was emitted (not present in
///    `intent.files`), sorted ascending by `id`.
/// 3. Tiered levels from `last_level - 1` down to `0`, sorted ascending by `id`
///    within each level.
pub fn sweep_order_files(seal: &Seal, intent: &Intent) -> (u8, Vec<u8>, Vec<SealedFile>) {
    let (last_level, cursor) = checkpoint_sweep_params(seal, intent);
    let known_spans: BTreeMap<FileId, (&[u8], &[u8])> = intent
        .files
        .iter()
        .map(|f| (f.id, (f.first_key.as_slice(), f.last_key.as_slice())))
        .collect();

    let mut last_known: Vec<(&[u8], &[u8], SealedFile)> = Vec::new();
    let mut last_new: Vec<SealedFile> = Vec::new();
    let mut tiered: BTreeMap<u8, Vec<SealedFile>> = BTreeMap::new();

    for &sf in &seal.files {
        if sf.level == last_level {
            if let Some(&(fk, lk)) = known_spans.get(&sf.id) {
                last_known.push((fk, lk, sf));
            } else {
                last_new.push(sf);
            }
        } else {
            tiered.entry(sf.level).or_default().push(sf);
        }
    }

    last_known.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.2.id.cmp(&b.2.id)));
    last_new.sort_by_key(|f| f.id);

    if !cursor.is_empty() && !last_known.is_empty() {
        let split = last_known
            .iter()
            .position(|&(_, lk, _)| lk >= cursor.as_slice())
            .unwrap_or(0);
        last_known.rotate_left(split);
    }

    let mut ordered = Vec::with_capacity(seal.files.len());
    ordered.extend(last_known.into_iter().map(|(_, _, sf)| sf));
    ordered.extend(last_new);
    for (_, mut level_files) in tiered.into_iter().rev() {
        level_files.sort_by_key(|f| f.id);
        ordered.extend(level_files);
    }

    (last_level, cursor, ordered)
}

/// Footer key bounds `(first_key, last_key)` keyed by [`FileId`] for newly
/// realized last-level runs absent from `intent.files`.
pub type FileKeySpans = BTreeMap<FileId, (Vec<u8>, Vec<u8>)>;

/// Deterministic byte layout of one sealed checkpoint transfer stream.
///
/// Has no fixed upper size limit (supports multi-TiB streams using checked `u64`
/// byte arithmetic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamLayout {
    /// Checkpoint boundary number (1-based).
    pub boundary: u64,
    /// Checkpoint log position.
    pub position: u64,
    /// Byte length of the framed seal segment at offset `0`.
    pub seal_len: u64,
    /// Byte length of the framed intent segment at offset `seal_len`.
    pub intent_len: u64,
    /// Deepest level index of the checkpoint.
    pub last_level: u8,
    /// Sweep cursor key at the checkpoint boundary (empty if starting from lowest key).
    pub sweep_cursor: Vec<u8>,
    /// Total byte length of the entire stream (`seal_len + intent_len + sum(run lengths)`).
    pub total: u64,
    /// Ordered contiguous segments (`[Seal, Intent, Run_0, ...]`).
    pub segments: Vec<StreamSegment>,
    /// Number of leading last-level run segments (`segments[2 .. 2 + last_level_count]`).
    last_level_count: usize,
    /// Number of last-level files belonging to the `[cursor..)` tail before wrap-around.
    last_level_tail_count: usize,
    /// Number of last-level files known to `intent.files`.
    last_level_known_count: usize,
}

impl StreamLayout {
    /// Builds the exact stream layout from verified framed lengths and decoded `(seal, intent)`.
    pub fn from_seal_and_intent(
        seal_len: u64,
        intent_len: u64,
        seal: &Seal,
        intent: &Intent,
    ) -> Result<StreamLayout, FormatError> {
        let overflow = || FormatError::Damaged {
            what: "a transfer stream",
            why: "its total length overflows u64",
        };
        let (last_level, cursor, ordered) = sweep_order_files(seal, intent);
        let known_spans: BTreeMap<FileId, (&[u8], &[u8])> = intent
            .files
            .iter()
            .map(|f| (f.id, (f.first_key.as_slice(), f.last_key.as_slice())))
            .collect();

        let mut last_level_count = 0usize;
        let mut last_level_known_count = 0usize;
        for sf in &ordered {
            if sf.level == last_level {
                last_level_count += 1;
                if known_spans.contains_key(&sf.id) {
                    last_level_known_count += 1;
                }
            }
        }
        let last_level_tail_count = if !cursor.is_empty() && last_level_known_count > 0 {
            let mut sorted_known: Vec<(&[u8], &[u8], FileId)> = ordered[..last_level_known_count]
                .iter()
                .filter_map(|sf| known_spans.get(&sf.id).map(|&(fk, lk)| (fk, lk, sf.id)))
                .collect();
            sorted_known.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.2.cmp(&b.2)));
            sorted_known
                .iter()
                .position(|&(_, lk, _)| lk >= cursor.as_slice())
                .map_or(0, |split| sorted_known.len() - split)
        } else {
            0
        };

        let mut segments = Vec::with_capacity(2 + ordered.len());
        let mut off = 0u64;
        segments.push(StreamSegment {
            kind: SegmentKind::Seal {
                boundary: seal.boundary,
            },
            offset: off,
            len: seal_len,
        });
        off = off.checked_add(seal_len).ok_or_else(overflow)?;
        segments.push(StreamSegment {
            kind: SegmentKind::Intent {
                boundary: seal.boundary,
            },
            offset: off,
            len: intent_len,
        });
        off = off.checked_add(intent_len).ok_or_else(overflow)?;

        for sf in ordered {
            let (first_key, last_key) = match known_spans.get(&sf.id) {
                Some(&(fk, lk)) => (Some(fk.to_vec()), Some(lk.to_vec())),
                None => (None, None),
            };
            segments.push(StreamSegment {
                kind: SegmentKind::Run {
                    file: sf,
                    first_key,
                    last_key,
                },
                offset: off,
                len: sf.len,
            });
            off = off.checked_add(sf.len).ok_or_else(overflow)?;
        }

        Ok(StreamLayout {
            boundary: seal.boundary,
            position: seal.position,
            seal_len,
            intent_len,
            last_level,
            sweep_cursor: cursor,
            total: off,
            segments,
            last_level_count,
            last_level_tail_count,
            last_level_known_count,
        })
    }

    /// Byte offset where the first run segment begins (`seal_len + intent_len`).
    pub fn runs_start(&self) -> u64 {
        self.seal_len.saturating_add(self.intent_len)
    }

    /// Slice of all run segments in sweep order.
    pub fn run_segments(&self) -> &[StreamSegment] {
        self.segments.get(2..).unwrap_or(&[])
    }

    /// Returns the segment index and reference containing byte `offset`, or `None`
    /// if `offset >= self.total`.
    pub fn segment_at(&self, offset: u64) -> Option<(usize, &StreamSegment)> {
        if offset >= self.total {
            return None;
        }
        let idx = self.segments.partition_point(|s| s.end() <= offset);
        self.segments.get(idx).map(|s| (idx, s))
    }

    /// Looks up the segment carrying run file `id`.
    pub fn find_run(&self, id: FileId) -> Option<&StreamSegment> {
        self.run_segments()
            .iter()
            .find(|s| s.as_run().is_some_and(|f| f.id == id))
    }

    /// Returns `(tiered_bytes, last_level_bytes)` across all runs in this checkpoint.
    pub fn tiered_and_last_level_bytes(&self) -> (u64, u64) {
        let mut tiered = 0u64;
        let mut last = 0u64;
        for seg in self.run_segments() {
            if let Some(sf) = seg.as_run() {
                if sf.level == self.last_level {
                    last = last.saturating_add(sf.len);
                } else {
                    tiered = tiered.saturating_add(sf.len);
                }
            }
        }
        (tiered, last)
    }

    /// Computes the [`SweepHold`] covering all last-level key ranges not yet sent
    /// once the receiver has acknowledged up to `acked_offset`.
    ///
    /// Optional `extra_spans` maps newly realized [`FileId`]s (not present in
    /// `intent.files`) to `(first_key, last_key)` read from their footers on disk.
    pub fn unsent_sweep_hold(
        &self,
        acked_offset: u64,
        extra_spans: Option<&FileKeySpans>,
    ) -> SweepHold {
        let last_segs = &self.run_segments()[..self.last_level_count];
        if last_segs.is_empty() {
            return SweepHold::none();
        }
        let first_unsent = last_segs.iter().position(|s| s.end() > acked_offset);
        let Some(first_unsent) = first_unsent else {
            return SweepHold::none();
        };
        if first_unsent == 0 {
            return SweepHold::all();
        }

        fn seg_span<'a>(
            seg: &'a StreamSegment,
            extra_spans: Option<&'a FileKeySpans>,
        ) -> Option<(&'a [u8], &'a [u8])> {
            match &seg.kind {
                SegmentKind::Run {
                    first_key: Some(fk),
                    last_key: Some(lk),
                    ..
                } => Some((fk.as_slice(), lk.as_slice())),
                SegmentKind::Run { file, .. } => extra_spans
                    .and_then(|m| m.get(&file.id))
                    .map(|(fk, lk)| (fk.as_slice(), lk.as_slice())),
                _ => None,
            }
        }

        // Any newly realized file past `last_level_known_count` may sit anywhere in
        // the keyspace when its footer span is unknown; hold conservatively.
        if first_unsent >= self.last_level_known_count {
            let mut min_fk: Option<&[u8]> = None;
            for seg in &last_segs[first_unsent..] {
                let Some((fk, _)) = seg_span(seg, extra_spans) else {
                    return SweepHold::all();
                };
                min_fk = Some(match min_fk {
                    Some(cur) => cur.min(fk),
                    None => fk,
                });
            }
            return match min_fk {
                Some(fk) => SweepHold::from_key(fk.to_vec()),
                None => SweepHold::none(),
            };
        }

        let has_wrap = !self.sweep_cursor.is_empty()
            && self.last_level_tail_count > 0
            && self.last_level_tail_count < self.last_level_known_count;

        let Some((from_key, _)) = seg_span(&last_segs[first_unsent], extra_spans) else {
            return SweepHold::all();
        };

        if !has_wrap {
            // Unwrapped sweep starting from the lowest key: `[from_key, ∞)` is unsent,
            // plus any newly realized pending-piece files trailing `last_level_known_count`.
            let mut low = from_key;
            for seg in &last_segs[self.last_level_known_count..] {
                let Some((fk, _)) = seg_span(seg, extra_spans) else {
                    return SweepHold::all();
                };
                low = low.min(fk);
            }
            return SweepHold::from_key(low.to_vec());
        }

        let Some((tail_lo, _)) = seg_span(&last_segs[0], extra_spans) else {
            return SweepHold::all();
        };

        if first_unsent < self.last_level_tail_count {
            // Still sending the `[tail_lo, ∞)` portion; `[0, tail_lo) ∪ [from_key, ∞)` is unsent.
            let mut upper_from = from_key;
            for seg in &last_segs[self.last_level_known_count..] {
                let Some((fk, lk)) = seg_span(seg, extra_spans) else {
                    return SweepHold::all();
                };
                if fk < tail_lo && lk >= tail_lo {
                    // Straddles into the already-sent `[tail_lo, from_key)` window; hold all.
                    return SweepHold::all();
                }
                if fk >= tail_lo {
                    upper_from = upper_from.min(fk);
                }
            }
            SweepHold::wrapped(tail_lo.to_vec(), upper_from.to_vec())
        } else if first_unsent < self.last_level_known_count {
            // Finished `[tail_lo, ∞)` and now sending `[0, tail_lo)`; `[from_key, tail_lo)` is unsent,
            // plus any newly realized pending-piece files trailing `last_level_known_count`.
            let mut low = from_key;
            let mut reaches_upper = false;
            for seg in &last_segs[self.last_level_known_count..] {
                let Some((fk, lk)) = seg_span(seg, extra_spans) else {
                    return SweepHold::all();
                };
                if lk >= tail_lo {
                    reaches_upper = true;
                }
                low = low.min(fk);
            }
            if reaches_upper || low >= tail_lo {
                SweepHold::from_key(low.to_vec())
            } else {
                SweepHold::interval(low.to_vec(), tail_lo.to_vec())
            }
        } else {
            SweepHold::all()
        }
    }
}

// ---------------------------------------------------------------------------
// Source pin registry and sweep hold controller
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PinLease {
    boundary: u64,
    files: BTreeMap<FileId, u64>,
    lease_deadline_ns: Nanos,
    pin_max_deadline_ns: Nanos,
    /// For a lease taken by [`TransferPinRegistry::acquire_idle`]: how long
    /// it lives past its last use, renewed by every
    /// [`TransferPinRegistry::replace_files`] (#340).
    idle_ns: Option<Nanos>,
}

/// Thread-safe registry tracking active checkpoint transfer pin leases and
/// incoming receiver held-file pins so checkpoint reclamation never unlinks
/// files while a transfer depends on them.
#[derive(Default)]
pub struct TransferPinRegistry {
    next_id: AtomicU64,
    leases: Mutex<BTreeMap<u64, PinLease>>,
    /// The clock idle leases are timed against (#340); `None` for a
    /// registry made with [`TransferPinRegistry::new`], whose idle leases
    /// then never lapse.
    clock: Option<Arc<dyn Clock>>,
}

impl fmt::Debug for TransferPinRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferPinRegistry")
            .field("next_id", &self.next_id)
            .field("leases", &self.leases)
            .field("clock", &self.clock.is_some())
            .finish()
    }
}

impl TransferPinRegistry {
    /// Creates an empty transfer pin registry.
    pub fn new() -> TransferPinRegistry {
        TransferPinRegistry::default()
    }

    /// Creates an empty transfer pin registry whose idle leases
    /// ([`Self::acquire_idle`]) lapse against `clock` (#340).
    pub fn with_clock(clock: Arc<dyn Clock>) -> TransferPinRegistry {
        TransferPinRegistry {
            clock: Some(clock),
            ..TransferPinRegistry::default()
        }
    }

    /// Registers a pin lease protecting `files` that lapses once it has not
    /// been renewed by [`Self::replace_files`] for `idle_ns`, and in any case
    /// `pin_max_ns` after it was taken, timed by this registry's clock. With
    /// no clock ([`Self::new`]) the lease never lapses (#340).
    pub fn acquire_idle(
        &self,
        boundary: u64,
        files: BTreeMap<FileId, u64>,
        idle_ns: Nanos,
        pin_max_ns: Nanos,
    ) -> u64 {
        let (deadline, pin_max) = match &self.clock {
            Some(clock) => {
                let now = clock.now();
                let pin_max = now.saturating_add(pin_max_ns);
                (now.saturating_add(idle_ns).min(pin_max), pin_max)
            }
            None => (Nanos::MAX, Nanos::MAX),
        };
        let id = self.acquire(boundary, files, deadline, pin_max);
        let mut map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lease) = map.get_mut(&id) {
            lease.idle_ns = self.clock.as_ref().map(|_| idle_ns);
        }
        id
    }

    /// Inserts every [`FileId`] pinned by a lease that has not lapsed at
    /// `now_ns` into `out`: a lease past its deadline or its pin-max bound
    /// pins nothing, whether or not it has been removed yet (#340).
    pub fn extend_pinned_live(&self, now_ns: Nanos, out: &mut BTreeSet<FileId>) {
        let map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        for lease in map.values() {
            if now_ns < lease.lease_deadline_ns && now_ns < lease.pin_max_deadline_ns {
                out.extend(lease.files.keys().copied());
            }
        }
    }

    /// Registers a new pin lease protecting `files` (id -> byte len) and returns its lease id.
    pub fn acquire(
        &self,
        boundary: u64,
        files: BTreeMap<FileId, u64>,
        lease_deadline_ns: Nanos,
        pin_max_deadline_ns: Nanos,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, AtomOrd::Relaxed).wrapping_add(1);
        let mut map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(
            id,
            PinLease {
                boundary,
                files,
                lease_deadline_ns,
                pin_max_deadline_ns,
                idle_ns: None,
            },
        );
        id
    }

    /// Replaces the file set held by an existing lease (used by receiver `incoming/` notes).
    /// An idle lease ([`Self::acquire_idle`]) is renewed for another idle period.
    pub fn replace_files(&self, lease_id: u64, files: BTreeMap<FileId, u64>) {
        let now = self.clock.as_ref().map(|c| c.now());
        let mut map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lease) = map.get_mut(&lease_id) {
            lease.files = files;
            if let (Some(idle), Some(now)) = (lease.idle_ns, now) {
                lease.lease_deadline_ns = now.saturating_add(idle).min(lease.pin_max_deadline_ns);
            }
        }
    }

    /// Drops `released` file ids from `lease_id` and updates its lease deadline.
    ///
    /// Returns `true` when `lease_id` is still active and renewed, or `false` if it
    /// was already evicted or released (for example by [`Self::expire_stale`]).
    pub fn release_files_and_renew(
        &self,
        lease_id: u64,
        released: &[FileId],
        new_deadline_ns: Nanos,
    ) -> bool {
        let mut map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lease) = map.get_mut(&lease_id) {
            for id in released {
                lease.files.remove(id);
            }
            lease.lease_deadline_ns = new_deadline_ns.min(lease.pin_max_deadline_ns);
            true
        } else {
            false
        }
    }

    /// Returns `true` while `lease_id` remains registered and unevicted.
    pub fn is_lease_active(&self, lease_id: u64) -> bool {
        self.leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&lease_id)
    }

    /// Inserts every [`FileId`] and checkpoint boundary pinned by active leases
    /// other than `exclude_lease` into `files` and `boundaries`.
    pub fn extend_pinned_excluding(
        &self,
        exclude_lease: Option<u64>,
        files: &mut BTreeSet<FileId>,
        boundaries: &mut BTreeSet<u64>,
    ) {
        let map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        for (&id, lease) in &*map {
            if exclude_lease == Some(id) {
                continue;
            }
            if lease.boundary > 0 {
                boundaries.insert(lease.boundary);
            }
            files.extend(lease.files.keys().copied());
        }
    }

    /// Releases an entire pin lease immediately.
    pub fn release_lease(&self, lease_id: u64) {
        let mut map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&lease_id);
    }

    /// Removes and returns ids of all leases whose deadline or `transfer_pin_max` has elapsed.
    pub fn expire_stale(&self, now_ns: Nanos) -> Vec<u64> {
        let mut map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        let expired: Vec<u64> = map
            .iter()
            .filter(|(_, l)| now_ns >= l.lease_deadline_ns || now_ns >= l.pin_max_deadline_ns)
            .map(|(&id, _)| id)
            .collect();
        for id in &expired {
            map.remove(id);
        }
        expired
    }

    /// Number of active leases currently registered.
    pub fn active_leases(&self) -> usize {
        self.leases.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Checkpoint boundary associated with `lease_id`, if active.
    pub fn lease_boundary(&self, lease_id: u64) -> Option<u64> {
        self.leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&lease_id)
            .map(|l| l.boundary)
    }

    /// Returns a snapshot of every [`FileId`] currently pinned across all active leases.
    pub fn pinned_files(&self) -> BTreeSet<FileId> {
        let mut out = BTreeSet::new();
        self.extend_pinned(&mut out);
        out
    }

    /// Inserts every currently pinned [`FileId`] into `out`.
    pub fn extend_pinned(&self, out: &mut BTreeSet<FileId>) {
        let map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        for lease in map.values() {
            out.extend(lease.files.keys().copied());
        }
    }

    /// Files currently pinned by `lease_id`.
    pub fn files_for(&self, lease_id: u64) -> BTreeSet<FileId> {
        let map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&lease_id)
            .map(|l| l.files.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Bytes pinned by `lease_id` that are NOT present in `live_and_kept` (files held
    /// solely because of this transfer's pin).
    pub fn pin_only_bytes(&self, lease_id: u64, live_and_kept: &BTreeSet<FileId>) -> u64 {
        let map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        let Some(lease) = map.get(&lease_id) else {
            return 0;
        };
        lease
            .files
            .iter()
            .filter(|&(id, _)| !live_and_kept.contains(id))
            .map(|(_, &len)| len)
            .fold(0u64, u64::saturating_add)
    }

    /// Distinct bytes pinned across ALL leases that are not in `live_and_kept`.
    pub fn total_pin_only_bytes(&self, live_and_kept: &BTreeSet<FileId>) -> u64 {
        let map = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen: BTreeMap<FileId, u64> = BTreeMap::new();
        for lease in map.values() {
            for (&id, &len) in &lease.files {
                if !live_and_kept.contains(&id) {
                    seen.entry(id).or_insert(len);
                }
            }
        }
        seen.values().copied().fold(0u64, u64::saturating_add)
    }
}

/// Why a transfer pin (and any active sweep hold) yielded its files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinYieldReason {
    /// Device free space reached the store's own reserves (merges, one checkpoint, `log_reserve`).
    DiskReserves,
    /// Pin reached `D` while neither `(condition 1 && condition 3)` nor `condition 4` held.
    OutsideConditions,
    /// The sweep hold ran for the full body transfer time `T_x`.
    BodyTimeElapsed,
    /// The transfer reached the hard `transfer_pin_max` cap.
    PinMaxReached,
    /// On a source whose runs owed are not bounded by primary admission, runs owed
    /// reached `l0_hard - 2`.
    RunsOwedYield,
    /// Pin-only bytes exceeded `D` even after all last-level files were already sent.
    TieredExceedsBudget,
}

/// Inputs passed to [`SweepHoldController::evaluate`].
#[derive(Clone, Copy, Debug)]
pub struct SweepHoldInput<'a> {
    /// Current monotonic timestamp.
    pub now_ns: Nanos,
    /// Receiver's acknowledged stream offset.
    pub acked_offset: u64,
    /// Bytes currently held solely by this transfer's pin.
    pub pin_only_bytes: u64,
    /// `D`: `transfer_pin_bytes` budget.
    pub pin_budget_bytes: u64,
    /// Observed free bytes on the store device (`None` skips the software reserve check).
    pub disk_free_bytes: Option<u64>,
    /// Minimum free bytes kept for active merges, one checkpoint, and `log_reserve`.
    pub store_reserves_bytes: u64,
    /// Latest convergence report computed at start or pin renewal.
    pub conditions: &'a ConditionReport,
    /// Hard cap `transfer_pin_max` from transfer start.
    pub pin_max_ns: Nanos,
    /// `true` on primary or a counted backup whose runs owed admission bounds;
    /// `false` on an uncounted backup (yields at `l0_hard - 2`).
    pub admission_bounded: bool,
    /// Current runs owed (`latest_boundary - sealed_frontier`) on the source.
    pub runs_owed: u64,
    /// Hard standby threshold `l0_hard` (default `16`).
    pub l0_hard: u64,
}

/// Action returned by [`SweepHoldController::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SweepHoldDecision {
    /// Pin is below `D`; keep the pin and clear any sweep hold.
    Inactive,
    /// Pin is at or above `D`; keep the pin and install this [`SweepHold`] on the
    /// merge scheduler / store so no sweep piece starts in the unsent range.
    Hold(SweepHold),
    /// Release the sweep hold AND drop the transfer pin for the stated reason.
    YieldPin(PinYieldReason),
}

/// Coordinates a source partition's last-level sweep hold at `D` (`transfer_pin_bytes`),
/// bounding hold time by `min(T_x, transfer_pin_max)` and yielding cleanly at
/// `l0_hard - 2` on an uncounted backup.
///
/// The hold's `T_x` ceiling is anchored to the round's initial body transfer time
/// (either explicitly via [`SweepHoldController::with_round_tx`] /
/// [`SweepHoldController::anchor_round_tx`], or automatically from the first
/// evaluation's `conditions.body_time_ns`), and cumulative hold time is tracked
/// across transient `Inactive` dips so mid-round rate or remaining-byte changes
/// cannot prematurely shorten or silently extend the hold past the round's initial `T_x`.
#[derive(Clone, Debug)]
pub struct SweepHoldController {
    transfer_started_ns: Nanos,
    round_tx_ns: Option<Nanos>,
    hold_started_ns: Option<Nanos>,
    accumulated_hold_ns: Nanos,
    yielded: Option<PinYieldReason>,
}

impl SweepHoldController {
    /// Creates a new controller anchored at `transfer_started_ns`.
    pub fn new(transfer_started_ns: Nanos) -> SweepHoldController {
        SweepHoldController {
            transfer_started_ns,
            round_tx_ns: None,
            hold_started_ns: None,
            accumulated_hold_ns: 0,
            yielded: None,
        }
    }

    /// Creates a new controller anchored at `transfer_started_ns` with the round's
    /// initial body transfer time `round_tx_ns` (`T_x`).
    pub fn with_round_tx(transfer_started_ns: Nanos, round_tx_ns: Nanos) -> SweepHoldController {
        SweepHoldController {
            transfer_started_ns,
            round_tx_ns: Some(round_tx_ns),
            hold_started_ns: None,
            accumulated_hold_ns: 0,
            yielded: None,
        }
    }

    /// Anchors the round's initial body transfer time `T_x` if not already anchored.
    ///
    /// Ignored once a `T_x` ceiling has been established for this round so mid-round
    /// recomputations cannot inflate or shrink the hold ceiling.
    pub fn anchor_round_tx(&mut self, round_tx_ns: Nanos) {
        let _ = self.round_tx_ns.get_or_insert(round_tx_ns);
    }

    /// Anchored body transfer time `T_x` for this round, if established.
    pub fn round_tx_ns(&self) -> Option<Nanos> {
        self.round_tx_ns
    }

    /// Monotonic timestamp when the current sweep hold engaged, if active.
    pub fn hold_started_ns(&self) -> Option<Nanos> {
        self.hold_started_ns
    }

    /// Cumulative nanoseconds spent with an active sweep hold during this round
    /// as of `now_ns`.
    pub fn total_hold_ns(&self, now_ns: Nanos) -> Nanos {
        match self.hold_started_ns {
            Some(start) => self
                .accumulated_hold_ns
                .saturating_add(now_ns.saturating_sub(start)),
            None => self.accumulated_hold_ns,
        }
    }

    /// Terminal yield reason if the pin has already yielded.
    pub fn yielded(&self) -> Option<PinYieldReason> {
        self.yielded
    }

    /// Evaluates whether the transfer should run unheld, hold unsent sweep pieces,
    /// or yield its pin.
    pub fn evaluate(
        &mut self,
        layout: &StreamLayout,
        extra_spans: Option<&FileKeySpans>,
        input: SweepHoldInput<'_>,
    ) -> SweepHoldDecision {
        if let Some(reason) = self.yielded {
            return SweepHoldDecision::YieldPin(reason);
        }
        let round_tx = *self
            .round_tx_ns
            .get_or_insert(input.conditions.body_time_ns);
        if let Some(free) = input.disk_free_bytes
            && free <= input.store_reserves_bytes
        {
            return self.latch_yield(PinYieldReason::DiskReserves, input.now_ns);
        }
        let transfer_elapsed = input.now_ns.saturating_sub(self.transfer_started_ns);
        if transfer_elapsed >= input.pin_max_ns {
            return self.latch_yield(PinYieldReason::PinMaxReached, input.now_ns);
        }
        if input.pin_only_bytes == 0 || input.pin_only_bytes < input.pin_budget_bytes {
            self.pause_hold(input.now_ns);
            return SweepHoldDecision::Inactive;
        }
        if !input.conditions.sweep_hold_eligible {
            return self.latch_yield(PinYieldReason::OutsideConditions, input.now_ns);
        }
        let yield_at = input
            .l0_hard
            .saturating_sub(DEFAULT_SWEEP_HOLD_YIELD_MARGIN);
        if !input.admission_bounded && input.runs_owed >= yield_at {
            return self.latch_yield(PinYieldReason::RunsOwedYield, input.now_ns);
        }
        let hold_start = *self.hold_started_ns.get_or_insert(input.now_ns);
        let hold_elapsed = self
            .accumulated_hold_ns
            .saturating_add(input.now_ns.saturating_sub(hold_start));
        if hold_elapsed >= round_tx {
            return self.latch_yield(PinYieldReason::BodyTimeElapsed, input.now_ns);
        }

        let hold = layout.unsent_sweep_hold(input.acked_offset, extra_spans);
        if !hold.is_active() {
            if input.pin_only_bytes > input.pin_budget_bytes {
                return self.latch_yield(PinYieldReason::TieredExceedsBudget, input.now_ns);
            }
            self.pause_hold(input.now_ns);
            return SweepHoldDecision::Inactive;
        }
        SweepHoldDecision::Hold(hold)
    }

    fn pause_hold(&mut self, now_ns: Nanos) {
        if let Some(start) = self.hold_started_ns.take() {
            self.accumulated_hold_ns = self
                .accumulated_hold_ns
                .saturating_add(now_ns.saturating_sub(start));
        }
    }

    fn latch_yield(&mut self, reason: PinYieldReason, now_ns: Nanos) -> SweepHoldDecision {
        self.pause_hold(now_ns);
        self.yielded = Some(reason);
        SweepHoldDecision::YieldPin(reason)
    }
}

// ---------------------------------------------------------------------------
// Progress note (`incoming/progress.note`)
// ---------------------------------------------------------------------------

/// One in-progress partially received run file inside [`INCOMING_SUBDIR`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartialFile {
    /// Run file identifier.
    pub id: FileId,
    /// Bytes durably written to `<id>.run.part`.
    pub received: u64,
}

/// Resumable receiver progress note persisted atomically at `incoming/progress.note`.
///
/// Names every file already held in the live directory (and every target file
/// while `installing` is true) so local merges and startup never unlink a file
/// the transfer depends on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransferProgress {
    /// Checkpoint boundary number (`0` until seal verified).
    pub boundary: u64,
    /// Checkpoint log position (`0` until seal verified).
    pub position: u64,
    /// Total stream byte length announced by the source.
    pub announced_total: u64,
    /// Framed seal length in bytes (`0` until its 32-byte header is parsed).
    pub seal_len: u64,
    /// Seal bytes durably written to `seal.part` / `seal.bin`.
    pub seal_received: u64,
    /// Whether the seal file passed framing, CRC, decoding, and settings checks.
    pub seal_verified: bool,
    /// First 16 bytes of SHA-256 over the verified seal payload (zeros until verified).
    pub seal_hash: [u8; SEAL_HASH_LEN],
    /// Framed intent length in bytes (`0` until its 32-byte header is parsed).
    pub intent_len: u64,
    /// Intent bytes durably written to `intent.part` / `intent.bin`.
    pub intent_received: u64,
    /// Whether the intent file passed framing, CRC, decoding, and seal-parity checks.
    pub intent_verified: bool,
    /// Next stream byte offset the receiver requests from the source.
    pub next_offset: u64,
    /// True once run promotion into the live directory has begun (before seal save commits).
    pub installing: bool,
    /// True if any file previously marked held failed its verification check.
    pub held_check_failed: bool,
    /// Total bytes already held whole in the live directory before this round fetched runs.
    pub initial_held_bytes: u64,
    /// Cumulative bytes accepted during this transfer.
    pub bytes_received: u64,
    /// Number of corrupted checkpoint or run files rejected and rewound.
    pub bad_files_rejected: u64,
    /// Currently partially written run file in `incoming/`, if any.
    pub partial: Option<PartialFile>,
    /// Verified run files already present in the live directory (plus all seal files
    /// while `installing == true`), pinned against reclamation.
    pub held_files: BTreeSet<FileId>,
    /// Verified whole run files already staged inside `incoming/`.
    pub staged_files: BTreeSet<FileId>,
}

impl TransferProgress {
    /// Whether `id` is already verified whole either in the live directory or in `incoming/`.
    pub fn has_verified(&self, id: FileId) -> bool {
        self.held_files.contains(&id) || self.staged_files.contains(&id)
    }

    /// Set of live-directory [`FileId`]s that must stay pinned against reclamation.
    pub fn pinned_live_files(&self) -> BTreeSet<FileId> {
        self.held_files.clone()
    }

    /// Encodes this progress note into its canonical payload (to be wrapped by
    /// [`listing::file_bytes`]).
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let what = "a transfer progress note";
        let held_len = u32::try_from(self.held_files.len()).map_err(|_| FormatError::Refused {
            what,
            why: "too many held files",
        })?;
        let staged_len =
            u32::try_from(self.staged_files.len()).map_err(|_| FormatError::Refused {
                what,
                why: "too many staged files",
            })?;
        let cap = 128 + (self.held_files.len() + self.staged_files.len()) * 8;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&PROGRESS_MAGIC);
        out.extend_from_slice(&PROGRESS_VERSION.to_le_bytes());
        out.extend_from_slice(&self.boundary.to_le_bytes());
        out.extend_from_slice(&self.position.to_le_bytes());
        out.extend_from_slice(&self.announced_total.to_le_bytes());
        out.extend_from_slice(&self.seal_len.to_le_bytes());
        out.extend_from_slice(&self.seal_received.to_le_bytes());
        out.push(u8::from(self.seal_verified));
        out.extend_from_slice(&self.seal_hash);
        out.extend_from_slice(&self.intent_len.to_le_bytes());
        out.extend_from_slice(&self.intent_received.to_le_bytes());
        out.push(u8::from(self.intent_verified));
        out.extend_from_slice(&self.next_offset.to_le_bytes());
        out.push(u8::from(self.installing));
        out.push(u8::from(self.held_check_failed));
        out.extend_from_slice(&self.initial_held_bytes.to_le_bytes());
        out.extend_from_slice(&self.bytes_received.to_le_bytes());
        out.extend_from_slice(&self.bad_files_rejected.to_le_bytes());
        match self.partial {
            Some(p) => {
                out.push(1);
                out.extend_from_slice(&p.id.get().to_le_bytes());
                out.extend_from_slice(&p.received.to_le_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&held_len.to_le_bytes());
        for id in &self.held_files {
            out.extend_from_slice(&id.get().to_le_bytes());
        }
        out.extend_from_slice(&staged_len.to_le_bytes());
        for id in &self.staged_files {
            out.extend_from_slice(&id.get().to_le_bytes());
        }
        Ok(out)
    }

    /// Decodes a canonical progress note payload, validating bounds, flags, and strict id order.
    pub fn decode(payload: &[u8]) -> Result<TransferProgress, FormatError> {
        let what = "a transfer progress note";
        let mut r = Reader::new(payload, what);
        if r.array::<4>()? != PROGRESS_MAGIC {
            return Err(r.damaged("its magic is not a transfer progress note's"));
        }
        let version = r.u32()?;
        if version != PROGRESS_VERSION {
            return Err(FormatError::Version {
                what,
                found: version,
            });
        }
        let read_bool = |r: &mut Reader<'_>| -> Result<bool, FormatError> {
            match r.u8()? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(r.damaged("a boolean flag is neither 0 nor 1")),
            }
        };

        let boundary = r.u64()?;
        let position = r.u64()?;
        let announced_total = r.u64()?;
        let seal_len = r.u64()?;
        let seal_received = r.u64()?;
        let seal_verified = read_bool(&mut r)?;
        let seal_hash = r.array::<SEAL_HASH_LEN>()?;
        let intent_len = r.u64()?;
        let intent_received = r.u64()?;
        let intent_verified = read_bool(&mut r)?;
        let next_offset = r.u64()?;
        let installing = read_bool(&mut r)?;
        let held_check_failed = read_bool(&mut r)?;
        let initial_held_bytes = r.u64()?;
        let bytes_received = r.u64()?;
        let bad_files_rejected = r.u64()?;

        let partial = if read_bool(&mut r)? {
            let id = FileId::from_u64(r.u64()?)
                .map_err(|_| r.damaged("partial file id names no boundary"))?;
            let received = r.u64()?;
            Some(PartialFile { id, received })
        } else {
            None
        };

        let read_id_set = |r: &mut Reader<'_>| -> Result<BTreeSet<FileId>, FormatError> {
            let n = r.u32()?;
            let n = r.count(u64::from(n), 8)?;
            let mut set = BTreeSet::new();
            let mut prev: Option<FileId> = None;
            for _ in 0..n {
                let id = FileId::from_u64(r.u64()?)
                    .map_err(|_| r.damaged("file id names no boundary"))?;
                if prev.is_some_and(|p| p >= id) {
                    return Err(r.damaged("file ids are not strictly ascending"));
                }
                prev = Some(id);
                set.insert(id);
            }
            Ok(set)
        };

        let held_files = read_id_set(&mut r)?;
        let staged_files = read_id_set(&mut r)?;
        r.done()?;

        if (seal_len > 0 && seal_received > seal_len)
            || (seal_verified && (seal_len == 0 || seal_received != seal_len || boundary == 0))
            || (intent_len > 0 && intent_received > intent_len)
            || (intent_verified
                && (!seal_verified || intent_len == 0 || intent_received != intent_len))
            || next_offset > announced_total
        {
            return Err(r.damaged("progress note offsets are inconsistent"));
        }

        Ok(TransferProgress {
            boundary,
            position,
            announced_total,
            seal_len,
            seal_received,
            seal_verified,
            seal_hash,
            intent_len,
            intent_received,
            intent_verified,
            next_offset,
            installing,
            held_check_failed,
            initial_held_bytes,
            bytes_received,
            bad_files_rejected,
            partial,
            held_files,
            staged_files,
        })
    }
}

fn open_incoming_if_exists(live_dir: &dyn Dir) -> io::Result<Option<Arc<dyn Dir>>> {
    match live_dir.open_subdir(INCOMING_SUBDIR) {
        Ok(opt) => Ok(opt),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_bounded(dir: &dyn Dir, name: &str, limit: u64, reads: Reads) -> io::Result<Vec<u8>> {
    let file = dir.open(name)?;
    let len = file.len()?;
    if len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name} length {len} exceeds limit {limit}"),
        ));
    }
    let len_usize = usize::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name} length {len} overflows usize"),
        )
    })?;
    let mut buf = vec![0u8; len_usize];
    if !buf.is_empty() {
        run::read_exact(&*file, 0, &mut buf, reads)?;
    }
    Ok(buf)
}

/// Loads and validates `incoming/progress.note` under `live_dir`, returning
/// `Ok(None)` when `incoming/` or the note does not exist.
pub fn load_progress(
    live_dir: &dyn Dir,
    reads: Reads,
) -> Result<Option<TransferProgress>, CheckpointError> {
    let Some(inc) = open_incoming_if_exists(live_dir)? else {
        return Ok(None);
    };
    if !inc.exists(PROGRESS_FILE_NAME)? {
        return Ok(None);
    }
    let raw = read_bounded(&*inc, PROGRESS_FILE_NAME, MAX_PROGRESS_FILE_BYTES, reads)?;
    let (_, payload) = listing::read_file(&raw)?;
    let progress = TransferProgress::decode(payload)?;
    Ok(Some(progress))
}

/// Returns the set of live-directory [`FileId`]s protected by a valid
/// `incoming/progress.note` (empty if no valid note is present).
///
/// Called on startup recovery so files held for an in-progress transfer — or
/// moved into `live_dir` just before a crash prior to saving the seal — are
/// never reclaimed by local merges or checkpoint eviction.
pub fn load_incoming_pins(live_dir: &dyn Dir, reads: Reads) -> BTreeSet<FileId> {
    match load_progress(live_dir, reads) {
        Ok(Some(p)) => p.pinned_live_files(),
        Ok(None) | Err(_) => BTreeSet::new(),
    }
}

/// Removes orphan files inside `live_dir/incoming/` that are not referenced by
/// a valid `progress.note` (or clears the entire directory if no valid note exists).
///
/// Returns the number of orphan files removed.
pub fn cleanup_incoming_orphans(live_dir: &dyn Dir, reads: Reads) -> io::Result<usize> {
    let Some(inc) = open_incoming_if_exists(live_dir)? else {
        return Ok(0);
    };
    let mut keep: BTreeSet<String> = BTreeSet::new();
    if let Ok(Some(progress)) = load_progress(live_dir, reads) {
        keep.insert(PROGRESS_FILE_NAME.to_string());
        if progress.seal_verified {
            keep.insert(SEAL_STAGED_NAME.to_string());
        } else if progress.seal_received > 0 {
            keep.insert(SEAL_PART_NAME.to_string());
        }
        if progress.intent_verified {
            keep.insert(INTENT_STAGED_NAME.to_string());
        } else if progress.intent_received > 0 {
            keep.insert(INTENT_PART_NAME.to_string());
        }
        for id in &progress.staged_files {
            keep.insert(id.file_name());
        }
        if let Some(p) = progress.partial {
            keep.insert(part_file_name(p.id));
            // Keep a renamed completed `.run` file if crash happened between rename and note save.
            keep.insert(p.id.file_name());
        }
    }
    let names = inc.list()?;
    let mut removed = 0usize;
    for name in names {
        if keep.contains(&name) {
            continue;
        }
        match inc.remove(&name) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if removed > 0 {
        inc.sync()?;
    }
    Ok(removed)
}

fn part_file_name(id: FileId) -> String {
    format!("{}.part", id.file_name())
}

/// Verifies a run file in `dir` against its [`SealedFile`] descriptor and `settings`:
/// exact byte length, every block frame CRC/version/kind/id/slot, every parity
/// group, trailer CRC and listed footer/parity CRCs, canonical footer + SHA-256
/// `footer_hash`, index, range deletions, filter parts, and canonical data blocks.
pub fn verify_sealed_run(
    dir: &dyn Dir,
    sealed: &SealedFile,
    settings: &Settings,
    reads: Reads,
) -> Result<u64, String> {
    let name = sealed.id.file_name();
    let file = dir
        .open(&name)
        .map_err(|e| format!("failed to open run {name}: {e}"))?;
    let actual_len = file
        .len()
        .map_err(|e| format!("failed to stat run {name}: {e}"))?;
    drop(file);
    if actual_len != sealed.len {
        return Err(format!(
            "run {name} length {actual_len} differs from sealed length {}",
            sealed.len
        ));
    }
    let (marks, bytes_read) = scrub::verify_run(
        dir,
        sealed.id,
        settings.block_size as usize,
        settings.parity,
        Some(&sealed.footer_hash),
        reads,
    );
    if let Some(first) = marks.first() {
        return Err(format!(
            "run {name} failed {:?} verification at block {} ({} damaged block(s))",
            first.check,
            first.block,
            marks.len()
        ));
    }
    Ok(bytes_read)
}

// ---------------------------------------------------------------------------
// Sender per-block verification manifest
// ---------------------------------------------------------------------------

struct VerifiedRunManifest {
    id: FileId,
    layout: Layout,
    expected_crcs: Vec<u32>,
    file: Box<dyn File>,
}

impl VerifiedRunManifest {
    fn open(
        dir: &dyn Dir,
        sealed: &SealedFile,
        settings: &Settings,
        reads: Reads,
    ) -> Result<VerifiedRunManifest, SenderError> {
        let corrupt = |block: u32, reason: String| SenderError::CorruptSourceBlock {
            file: sealed.id,
            block,
            reason,
        };
        let bs = settings.block_size as usize;
        let file = dir.open(&sealed.id.file_name()).map_err(SenderError::Io)?;
        let len = file.len().map_err(SenderError::Io)?;
        if len != sealed.len {
            return Err(corrupt(
                0,
                format!("length {len} differs from sealed length {}", sealed.len),
            ));
        }
        let layout =
            Layout::for_file(len, bs, settings.parity).map_err(|e| corrupt(0, e.to_string()))?;
        let total_blocks = usize::try_from(layout.blocks())
            .map_err(|_| corrupt(0, "block count overflows usize".to_string()))?;
        let mut expected: Vec<Option<u32>> = vec![None; total_blocks];

        // 1. Read and validate trailer blocks.
        let trailer_first = layout.trailer_first();
        let trailer_count = layout.trailer();
        let trailer_bytes = usize::try_from(trailer_count)
            .ok()
            .and_then(|n| n.checked_mul(bs))
            .ok_or_else(|| corrupt(trailer_first, "trailer size overflows usize".to_string()))?;
        let mut tbuf = vec![0u8; trailer_bytes];
        run::read_exact(
            &*file,
            u64::from(trailer_first) * bs as u64,
            &mut tbuf,
            reads,
        )
        .map_err(SenderError::Io)?;
        let trailer = Trailer::read(&tbuf, &layout, sealed.id)
            .map_err(|e| corrupt(trailer_first, e.to_string()))?;
        for (i, blk) in tbuf.chunks_exact(bs).enumerate() {
            let slot = trailer_first as usize + i;
            if let Some(cell) = expected.get_mut(slot) {
                *cell = Some(block::trailer_crc(blk));
            }
        }
        for (i, &crc) in trailer.parity_crcs.iter().enumerate() {
            let slot = layout.content() as usize + i;
            if let Some(cell) = expected.get_mut(slot) {
                *cell = Some(crc);
            }
        }

        // 2. Read and validate footer blocks against trailer CRCs.
        let footer_bytes = usize::try_from(trailer.footer_count)
            .ok()
            .and_then(|n| n.checked_mul(bs))
            .ok_or_else(|| {
                corrupt(
                    trailer.footer_first,
                    "footer size overflows usize".to_string(),
                )
            })?;
        let mut fbuf = vec![0u8; footer_bytes];
        run::read_exact(
            &*file,
            u64::from(trailer.footer_first) * bs as u64,
            &mut fbuf,
            reads,
        )
        .map_err(SenderError::Io)?;
        for (i, blk) in fbuf.chunks_exact(bs).enumerate() {
            let slot = trailer.footer_first + i as u32;
            let want = trailer.footer_crcs.get(i).copied();
            if want != Some(block::trailer_crc(blk)) {
                return Err(corrupt(
                    slot,
                    "footer block CRC differs from trailer".into(),
                ));
            }
            if let Some(cell) = expected.get_mut(slot as usize) {
                *cell = want;
            }
        }
        let footer = Footer::read_blocks(&fbuf, bs, sealed.id, trailer.footer_first)
            .map_err(|e| corrupt(trailer.footer_first, e.to_string()))?;
        if footer.block_size != settings.block_size
            || footer.parity != settings.parity
            || trailer.index_first != footer.first_index_slot()
            || trailer.index_count != footer.index.len() as u32
            || trailer.footer_first != footer.first_footer_slot()
        {
            return Err(corrupt(
                trailer.footer_first,
                "footer layout disagrees with trailer or settings".into(),
            ));
        }

        // 3. Record range-deletion and filter-part CRCs from footer.
        for (i, &crc) in footer.range_crcs.iter().enumerate() {
            let slot = footer.data_blocks as usize + i;
            if let Some(cell) = expected.get_mut(slot) {
                *cell = Some(crc);
            }
        }
        for part in &footer.parts {
            let Some(cell) = expected.get_mut(part.slot as usize) else {
                return Err(corrupt(part.slot, "filter part slot out of range".into()));
            };
            *cell = Some(part.crc);
        }

        // 4. Read index blocks in slot order, recording data-block CRCs and hashing
        //    index + footer blocks to confirm `sealed.footer_hash`.
        let mut hasher = Sha256::new();
        let mut ibuf = vec![0u8; bs];
        for (idx_i, dir_entry) in footer.index.iter().enumerate() {
            let expected_slot = footer.first_index_slot() + idx_i as u32;
            if dir_entry.slot != expected_slot {
                return Err(corrupt(
                    dir_entry.slot,
                    "index block slot is not contiguous".into(),
                ));
            }
            run::read_exact(
                &*file,
                u64::from(dir_entry.slot) * bs as u64,
                &mut ibuf,
                reads,
            )
            .map_err(SenderError::Io)?;
            block::check(&ibuf, sealed.id, dir_entry.slot)
                .map_err(|e| corrupt(dir_entry.slot, e.to_string()))?;
            if block::trailer_crc(&ibuf) != dir_entry.crc {
                return Err(corrupt(
                    dir_entry.slot,
                    "index block CRC differs from footer".into(),
                ));
            }
            hasher.update(&ibuf);
            if let Some(cell) = expected.get_mut(dir_entry.slot as usize) {
                *cell = Some(dir_entry.crc);
            }
            let parsed = IndexBlock::parse(&ibuf, sealed.id, dir_entry.slot)
                .map_err(|e| corrupt(dir_entry.slot, e.to_string()))?;
            for entry in parsed.iter() {
                if entry.slot >= footer.data_blocks {
                    return Err(corrupt(
                        entry.slot,
                        "index entry slot exceeds data_blocks".into(),
                    ));
                }
                if let Some(cell) = expected.get_mut(entry.slot as usize) {
                    *cell = Some(entry.crc);
                }
            }
        }
        hasher.update(&fbuf);
        let computed: [u8; 32] = hasher.finalize().into();
        if computed != sealed.footer_hash {
            return Err(corrupt(
                trailer.footer_first,
                "index+footer SHA-256 differs from seal hash".into(),
            ));
        }

        let mut expected_crcs = Vec::with_capacity(total_blocks);
        for (slot, maybe) in expected.into_iter().enumerate() {
            let Some(crc) = maybe else {
                return Err(corrupt(
                    slot as u32,
                    "block slot missing expected CRC in manifest".into(),
                ));
            };
            expected_crcs.push(crc);
        }

        Ok(VerifiedRunManifest {
            id: sealed.id,
            layout,
            expected_crcs,
            file,
        })
    }

    /// Reads `[file_offset .. file_offset + len)` verifying every touched whole
    /// block against its frame header and manifest CRC before copying bytes out.
    fn read_verified_slice(
        &self,
        file_offset: u64,
        len: usize,
        reads: Reads,
        out: &mut Vec<u8>,
    ) -> Result<(), SenderError> {
        if len == 0 {
            return Ok(());
        }
        let bs = self.layout.block_size();
        let bs_u64 = bs as u64;
        let end_offset = file_offset.saturating_add(len as u64);
        let first_slot = (file_offset / bs_u64) as u32;
        let last_slot = ((end_offset - 1) / bs_u64) as u32;
        let mut blk = vec![0u8; bs];

        for slot in first_slot..=last_slot {
            let slot_off = u64::from(slot) * bs_u64;
            run::read_exact(&*self.file, slot_off, &mut blk, reads).map_err(SenderError::Io)?;
            let want = self
                .expected_crcs
                .get(slot as usize)
                .copied()
                .ok_or_else(|| SenderError::CorruptSourceBlock {
                    file: self.id,
                    block: slot,
                    reason: "slot past manifest end".into(),
                })?;
            if self.layout.is_parity(slot) {
                if parity::parity_crc(&blk) != want {
                    return Err(SenderError::CorruptSourceBlock {
                        file: self.id,
                        block: slot,
                        reason: "parity block CRC differs from trailer".into(),
                    });
                }
            } else {
                let hdr = block::check(&blk, self.id, slot).map_err(|e| {
                    SenderError::CorruptSourceBlock {
                        file: self.id,
                        block: slot,
                        reason: e.to_string(),
                    }
                })?;
                if self.layout.is_trailer(slot) && hdr.kind != BlockKind::Trailer {
                    return Err(SenderError::CorruptSourceBlock {
                        file: self.id,
                        block: slot,
                        reason: "trailer slot holds another block kind".into(),
                    });
                }
                if block::trailer_crc(&blk) != want {
                    return Err(SenderError::CorruptSourceBlock {
                        file: self.id,
                        block: slot,
                        reason: "block CRC differs from index/footer/trailer".into(),
                    });
                }
            }

            let slice_start = if slot == first_slot {
                (file_offset - slot_off) as usize
            } else {
                0
            };
            let slice_end = if slot == last_slot {
                (end_offset - slot_off) as usize
            } else {
                bs
            };
            out.extend_from_slice(&blk[slice_start..slice_end]);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Checkpoint transfer sender
// ---------------------------------------------------------------------------

/// Configuration governing a [`TransferSender`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SenderConfig {
    /// Maximum chunk size emitted per call (clamped to `1..=TRANSFER_CHUNK_BYTES`).
    pub max_chunk_bytes: usize,
    /// Renewable per-read pin lease duration (`transfer_hold`, default 60 s).
    pub transfer_hold_ns: Nanos,
    /// Hard maximum pin lifetime from stream open (`transfer_pin_max`, default 1 hour).
    pub transfer_pin_max_ns: Nanos,
    /// Source pin-only disk budget `D` (`transfer_pin_bytes`).
    pub transfer_pin_bytes: u64,
    /// Self-metering transfer rate ceiling `r` in bytes per second (`0` = unpaced).
    pub rate_bps: u64,
    /// Maximum concurrent chunks tracked by the sender's self-meter.
    pub max_window: usize,
}

impl Default for SenderConfig {
    fn default() -> SenderConfig {
        SenderConfig {
            max_chunk_bytes: TRANSFER_CHUNK_BYTES,
            transfer_hold_ns: DEFAULT_TRANSFER_HOLD_NS,
            transfer_pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            transfer_pin_bytes: u64::MAX,
            rate_bps: MIN_TRANSFER_RATE_BPS,
            max_window: DEFAULT_TRANSFER_WINDOW,
        }
    }
}

/// One bounded chunk emitted by [`TransferSender::read_chunk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferChunk {
    /// Sealed checkpoint boundary number.
    pub boundary: u64,
    /// Checkpoint log position.
    pub position: u64,
    /// Total length of the checkpoint stream in bytes.
    pub total: u64,
    /// First 16 bytes of SHA-256 over the seal payload.
    pub seal_hash: [u8; SEAL_HASH_LEN],
    /// Starting stream byte offset of `data`.
    pub offset: u64,
    /// Chunk payload (`1..=TRANSFER_CHUNK_BYTES` bytes).
    pub data: Vec<u8>,
    /// True when `offset + data.len() == total`.
    pub is_last: bool,
}

/// Parameters passed to [`TransferSender::evaluate_sweep_hold`].
#[derive(Clone, Copy, Debug)]
pub struct SenderHoldCheck<'a> {
    /// Current monotonic timestamp.
    pub now_ns: Nanos,
    /// File ids currently retained by the source's live installed list and kept seals.
    pub live_and_kept: &'a BTreeSet<FileId>,
    /// Observed free bytes on the store device (`None` skips reserve check).
    pub disk_free_bytes: Option<u64>,
    /// Minimum free bytes kept for active merges, one checkpoint, and `log_reserve`.
    pub store_reserves_bytes: u64,
    /// Latest convergence report.
    pub conditions: &'a ConditionReport,
    /// Whether primary admission bounds this source's runs owed.
    pub admission_bounded: bool,
    /// Current runs owed on this source.
    pub runs_owed: u64,
    /// Hard standby threshold `l0_hard`.
    pub l0_hard: u64,
}

/// Errors produced by [`TransferSender`].
#[derive(Debug)]
pub enum SenderError {
    /// Requested boundary has no valid sealed checkpoint on disk (only sealed checkpoints send).
    NotSealed(u64),
    /// Checkpoint seal or intent failed validation.
    Checkpoint(CheckpointError),
    /// Stream layout or format validation error.
    Format(FormatError),
    /// Underlying storage read error.
    Io(io::Error),
    /// Invalid request parameter (e.g. `max_len == 0`).
    InvalidRequest(&'static str),
    /// Requested offset exceeds `total`.
    OffsetOutOfBounds {
        /// Requested byte offset.
        offset: u64,
        /// Total stream length.
        total: u64,
    },
    /// Pin lease expired or reached `transfer_pin_max`.
    PinExpired,
    /// Pin was yielded due to disk reserves, sweep-hold timeout, or `l0_hard - 2`.
    PinYielded(PinYieldReason),
    /// Stream was already cancelled or finished.
    Closed,
    /// A source run block failed frame or manifest checksum verification before sending.
    CorruptSourceBlock {
        /// Run file identifier.
        file: FileId,
        /// Failing block slot.
        block: u32,
        /// Diagnostic detail.
        reason: String,
    },
}

impl fmt::Display for SenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SenderError::NotSealed(b) => write!(f, "boundary {b} is not a sealed checkpoint"),
            SenderError::Checkpoint(e) => write!(f, "checkpoint error: {e}"),
            SenderError::Format(e) => write!(f, "format error: {e}"),
            SenderError::Io(e) => write!(f, "source I/O error: {e}"),
            SenderError::InvalidRequest(why) => write!(f, "invalid transfer request: {why}"),
            SenderError::OffsetOutOfBounds { offset, total } => {
                write!(f, "offset {offset} exceeds stream total {total}")
            }
            SenderError::PinExpired => f.write_str("transfer pin lease expired"),
            SenderError::PinYielded(r) => write!(f, "transfer pin yielded: {r:?}"),
            SenderError::Closed => f.write_str("transfer sender is closed"),
            SenderError::CorruptSourceBlock {
                file,
                block,
                reason,
            } => write!(
                f,
                "source block {file} slot {block} failed pre-send check: {reason}"
            ),
        }
    }
}

impl std::error::Error for SenderError {}

struct PinLeaseGuard<'a> {
    registry: &'a TransferPinRegistry,
    lease_id: Option<u64>,
}

impl<'a> PinLeaseGuard<'a> {
    fn disarm(mut self) -> Option<u64> {
        self.lease_id.take()
    }
}

impl Drop for PinLeaseGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.lease_id.take() {
            self.registry.release_lease(id);
        }
    }
}

/// Resumable, pinned, pre-send-verified sender stream over one sealed checkpoint.
///
/// Dropping the sender automatically releases its pin lease from
/// [`TransferPinRegistry`].
pub struct TransferSender {
    dir: Arc<dyn Dir>,
    seal: Seal,
    seal_hash: [u8; SEAL_HASH_LEN],
    seal_framed: Vec<u8>,
    intent_framed: Vec<u8>,
    layout: StreamLayout,
    extra_spans: BTreeMap<FileId, (Vec<u8>, Vec<u8>)>,
    reads: Reads,
    cfg: SenderConfig,
    meter: TransferMeter,
    registry: Arc<TransferPinRegistry>,
    lease_id: Option<u64>,
    acked_offset: u64,
    lease_deadline_ns: Nanos,
    pin_max_deadline_ns: Nanos,
    cached_manifest: Option<VerifiedRunManifest>,
    yielded: Option<PinYieldReason>,
    expired: bool,
    closed: bool,
    sweep_hold_ctrl: SweepHoldController,
    bytes_sent: u64,
    chunks_sent: u64,
}

impl TransferSender {
    /// Opens a sender stream over the sealed checkpoint at `boundary` in `dir`,
    /// registering a pin lease in `registry` for every run file named by the seal.
    ///
    /// Refuses with [`SenderError::NotSealed`] if no seal file exists for `boundary`
    /// or if the checkpoint was reclaimed before its pin lease took effect.
    pub fn open(
        dir: Arc<dyn Dir>,
        boundary: u64,
        reads: Reads,
        cfg: SenderConfig,
        registry: Arc<TransferPinRegistry>,
        now_ns: Nanos,
    ) -> Result<TransferSender, SenderError> {
        let sname = seal_file_name(boundary);
        if !dir.exists(&sname).map_err(SenderError::Io)? {
            return Err(SenderError::NotSealed(boundary));
        }
        let seal_framed = match read_bounded(&*dir, &sname, MAX_CHECKPOINT_FILE_BYTES, reads) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(SenderError::NotSealed(boundary));
            }
            Err(e) => return Err(SenderError::Io(e)),
        };
        let (seal_pos, seal_payload) =
            listing::read_file(&seal_framed).map_err(SenderError::Format)?;
        let seal = Seal::decode(seal_payload).map_err(SenderError::Format)?;
        if seal.boundary != boundary || seal.position != seal_pos {
            return Err(SenderError::Format(FormatError::Damaged {
                what: "a seal",
                why: "header position or file name disagrees with payload",
            }));
        }
        let seal_hash = listing::seal_hash(seal_payload);

        // Acquire the pin lease BEFORE reading `intent` or opening any run file so
        // concurrent reclamation cannot unlink files in the window between check and pin.
        let pinned_map: BTreeMap<FileId, u64> =
            seal.files.iter().map(|sf| (sf.id, sf.len)).collect();
        let pin_max_deadline_ns = now_ns.saturating_add(cfg.transfer_pin_max_ns);
        let lease_deadline_ns = now_ns
            .saturating_add(cfg.transfer_hold_ns)
            .min(pin_max_deadline_ns);
        let lease_guard = PinLeaseGuard {
            registry: &registry,
            lease_id: Some(registry.acquire(
                boundary,
                pinned_map,
                lease_deadline_ns,
                pin_max_deadline_ns,
            )),
        };

        // Re-check that every sealed run (and companion intent) still exists once pinned.
        for sf in &seal.files {
            if !dir.exists(&sf.id.file_name()).map_err(SenderError::Io)? {
                return Err(SenderError::NotSealed(boundary));
            }
        }

        let iname = intent_file_name(boundary);
        let intent_framed = match read_bounded(&*dir, &iname, MAX_CHECKPOINT_FILE_BYTES, reads) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(SenderError::NotSealed(boundary));
            }
            Err(e) => return Err(SenderError::Checkpoint(CheckpointError::Io(e))),
        };
        let (intent_pos, intent_payload) =
            listing::read_file(&intent_framed).map_err(SenderError::Format)?;
        let intent = Intent::decode(intent_payload).map_err(SenderError::Format)?;
        if intent.boundary != boundary
            || intent.position != intent_pos
            || intent.position != seal.position
        {
            return Err(SenderError::Format(FormatError::Damaged {
                what: "an intent",
                why: "boundary or position disagrees with seal",
            }));
        }
        intent
            .settings
            .compare(&seal.settings)
            .map_err(SenderError::Format)?;

        let layout = StreamLayout::from_seal_and_intent(
            seal_framed.len() as u64,
            intent_framed.len() as u64,
            &seal,
            &intent,
        )
        .map_err(SenderError::Format)?;

        // Populate key spans for any last-level files finalized after `intent` was emitted so
        // `SweepHoldController` always has exact bounds.
        let mut extra_spans = BTreeMap::new();
        let bs = seal.settings.block_size as usize;
        for seg in layout.run_segments() {
            if let SegmentKind::Run {
                file,
                first_key: None,
                ..
            } = &seg.kind
                && file.level == layout.last_level
                && let Ok(f) = dir.open(&file.id.file_name())
                && let Ok(flen) = f.len()
            {
                let blocks = FileBlocks::new(&*f, bs, reads);
                if let Ok(run) = Run::open(&blocks, file.id, flen, bs, seal.settings.parity) {
                    let footer = run.footer();
                    extra_spans
                        .insert(file.id, (footer.first_key.clone(), footer.last_key.clone()));
                }
            }
        }

        let lease_id = lease_guard.disarm();
        let meter = TransferMeter::new(cfg.rate_bps, cfg.max_window);

        Ok(TransferSender {
            dir,
            seal,
            seal_hash,
            seal_framed,
            intent_framed,
            layout,
            extra_spans,
            reads,
            cfg,
            meter,
            registry,
            lease_id,
            acked_offset: 0,
            lease_deadline_ns,
            pin_max_deadline_ns,
            cached_manifest: None,
            yielded: None,
            expired: false,
            closed: false,
            sweep_hold_ctrl: SweepHoldController::new(now_ns),
            bytes_sent: 0,
            chunks_sent: 0,
        })
    }

    /// Sealed checkpoint metadata being streamed.
    pub fn seal(&self) -> &Seal {
        &self.seal
    }

    /// 16-byte seal payload hash prefix.
    pub fn seal_hash(&self) -> [u8; SEAL_HASH_LEN] {
        self.seal_hash
    }

    /// Deterministic stream layout in sweep order.
    pub fn layout(&self) -> &StreamLayout {
        &self.layout
    }

    /// Total stream length in bytes.
    pub fn total(&self) -> u64 {
        self.layout.total
    }

    /// Highest receiver-acknowledged stream offset seen so far.
    pub fn acked_offset(&self) -> u64 {
        self.acked_offset
    }

    /// Total payload bytes served by this sender.
    pub fn bytes_sent(&self) -> u64 {
        self.bytes_sent
    }

    /// Total chunks served by this sender.
    pub fn chunks_sent(&self) -> u64 {
        self.chunks_sent
    }

    /// Read-only access to the sender's self-meter.
    pub fn meter(&self) -> &TransferMeter {
        &self.meter
    }

    /// Mutable access to the sender's self-meter (for adjusting `r` when `L` drops).
    pub fn meter_mut(&mut self) -> &mut TransferMeter {
        &mut self.meter
    }

    /// Active pin lease id, or `None` once released.
    pub fn lease_id(&self) -> Option<u64> {
        self.lease_id
    }

    /// Anchors the round's initial body transfer time `T_x` on this sender's
    /// [`SweepHoldController`] before pin renewals evaluate the hold.
    pub fn anchor_round_tx(&mut self, round_tx_ns: Nanos) {
        self.sweep_hold_ctrl.anchor_round_tx(round_tx_ns);
    }

    /// Read-only access to the sender's [`SweepHoldController`].
    pub fn sweep_hold_controller(&self) -> &SweepHoldController {
        &self.sweep_hold_ctrl
    }

    /// Files currently still pinned by this sender.
    pub fn pinned_files(&self) -> BTreeSet<FileId> {
        match self.lease_id {
            Some(id) => self.registry.files_for(id),
            None => BTreeSet::new(),
        }
    }

    /// Bytes currently held solely by this sender's pin (absent from `live_and_kept`).
    pub fn pin_only_bytes(&self, live_and_kept: &BTreeSet<FileId>) -> u64 {
        match self.lease_id {
            Some(id) => self.registry.pin_only_bytes(id, live_and_kept),
            None => 0,
        }
    }

    fn release_pin(&mut self) {
        if let Some(id) = self.lease_id.take() {
            self.registry.release_lease(id);
        }
    }

    fn ensure_alive(&mut self, now_ns: Nanos) -> Result<(), SenderError> {
        if self.closed {
            return Err(SenderError::Closed);
        }
        if let Some(reason) = self.yielded {
            return Err(SenderError::PinYielded(reason));
        }
        if self.expired {
            return Err(SenderError::PinExpired);
        }
        if now_ns >= self.lease_deadline_ns || now_ns >= self.pin_max_deadline_ns {
            self.expired = true;
            self.release_pin();
            return Err(SenderError::PinExpired);
        }
        if let Some(id) = self.lease_id
            && !self.registry.is_lease_active(id)
        {
            self.lease_id = None;
            self.expired = true;
            return Err(SenderError::PinExpired);
        }
        Ok(())
    }

    fn renew_and_release_passed(&mut self, offset: u64, now_ns: Nanos) -> Result<(), SenderError> {
        let new_deadline = now_ns
            .saturating_add(self.cfg.transfer_hold_ns)
            .min(self.pin_max_deadline_ns);
        let new_acked = self.acked_offset.max(offset);
        if let Some(lease_id) = self.lease_id {
            let passed: Vec<FileId> = self
                .layout
                .run_segments()
                .iter()
                .filter(|s| s.end() <= new_acked)
                .filter_map(|s| s.as_run().map(|f| f.id))
                .collect();
            if !self
                .registry
                .release_files_and_renew(lease_id, &passed, new_deadline)
            {
                self.lease_id = None;
                self.expired = true;
                return Err(SenderError::PinExpired);
            }
        }
        self.acked_offset = new_acked;
        self.lease_deadline_ns = new_deadline;
        Ok(())
    }

    /// Applies a receiver's [`TransferProgress`] note: if it targets this exact
    /// sealed checkpoint, releases pins for every file already held, staged, or
    /// passed and returns `progress.next_offset`; otherwise returns `0`.
    pub fn resume_from(
        &mut self,
        progress: &TransferProgress,
        now_ns: Nanos,
    ) -> Result<u64, SenderError> {
        self.ensure_alive(now_ns)?;
        if progress.seal_verified
            && progress.boundary == self.seal.boundary
            && progress.seal_hash == self.seal_hash
            && progress.announced_total == self.layout.total
        {
            if let Some(lease_id) = self.lease_id {
                let mut skip: Vec<FileId> = progress
                    .held_files
                    .iter()
                    .chain(&progress.staged_files)
                    .copied()
                    .collect();
                for seg in self.layout.run_segments() {
                    if seg.end() <= progress.next_offset
                        && let Some(sf) = seg.as_run()
                    {
                        skip.push(sf.id);
                    }
                }
                let new_deadline = now_ns
                    .saturating_add(self.cfg.transfer_hold_ns)
                    .min(self.pin_max_deadline_ns);
                if !self
                    .registry
                    .release_files_and_renew(lease_id, &skip, new_deadline)
                {
                    self.lease_id = None;
                    self.expired = true;
                    return Err(SenderError::PinExpired);
                }
                self.lease_deadline_ns = new_deadline;
            }
            if progress.next_offset > self.acked_offset {
                self.acked_offset = progress.next_offset.min(self.layout.total);
            }
            return Ok(progress.next_offset.min(self.layout.total));
        }
        if !progress.seal_verified
            && progress.announced_total == self.layout.total
            && progress.next_offset < self.layout.seal_len
        {
            self.renew_and_release_passed(progress.next_offset, now_ns)?;
            return Ok(progress.next_offset);
        }
        // Different checkpoint or mismatched total: restart from byte 0 (renewing lease).
        self.renew_and_release_passed(0, now_ns)?;
        Ok(0)
    }

    /// Evaluates the sweep hold at `D` against the current source state. If the
    /// controller decides to yield, the sender's pin lease is released immediately.
    pub fn evaluate_sweep_hold(&mut self, check: SenderHoldCheck<'_>) -> SweepHoldDecision {
        if self.closed {
            return SweepHoldDecision::Inactive;
        }
        if let Some(reason) = self.yielded {
            return SweepHoldDecision::YieldPin(reason);
        }
        let pin_only = self.pin_only_bytes(check.live_and_kept);
        let decision = self.sweep_hold_ctrl.evaluate(
            &self.layout,
            Some(&self.extra_spans),
            SweepHoldInput {
                now_ns: check.now_ns,
                acked_offset: self.acked_offset,
                pin_only_bytes: pin_only,
                pin_budget_bytes: self.cfg.transfer_pin_bytes,
                disk_free_bytes: check.disk_free_bytes,
                store_reserves_bytes: check.store_reserves_bytes,
                conditions: check.conditions,
                pin_max_ns: self.cfg.transfer_pin_max_ns,
                admission_bounded: check.admission_bounded,
                runs_owed: check.runs_owed,
                l0_hard: check.l0_hard,
            },
        );
        if let SweepHoldDecision::YieldPin(reason) = decision {
            self.yielded = Some(reason);
            self.release_pin();
        }
        decision
    }

    /// Reads up to `max_len` bytes (clamped to `TRANSFER_CHUNK_BYTES`, 1 MiB) at
    /// stream `offset`, renewing the pin lease, releasing files passed by `offset`,
    /// and verifying every touched run block before returning it.
    ///
    /// Returns `Ok(None)` when `offset == total` (releasing any remaining pin).
    pub fn read_chunk(
        &mut self,
        offset: u64,
        max_len: usize,
        now_ns: Nanos,
    ) -> Result<Option<TransferChunk>, SenderError> {
        self.ensure_alive(now_ns)?;
        if max_len == 0 {
            return Err(SenderError::InvalidRequest("max_len must be at least 1"));
        }
        if offset > self.layout.total {
            return Err(SenderError::OffsetOutOfBounds {
                offset,
                total: self.layout.total,
            });
        }
        self.renew_and_release_passed(offset, now_ns)?;
        if offset == self.layout.total {
            self.release_pin();
            return Ok(None);
        }

        let cap = max_len
            .min(self.cfg.max_chunk_bytes.max(1))
            .min(TRANSFER_CHUNK_BYTES);
        let rem_total = self.layout.total - offset;
        let target = (rem_total.min(cap as u64)) as usize;
        let mut data = Vec::with_capacity(target);
        let mut cursor = offset;

        while data.len() < target {
            let need = target - data.len();
            let Some((_, seg)) = self.layout.segment_at(cursor) else {
                break;
            };
            let rel = cursor - seg.offset;
            let avail = seg.len - rel;
            let take = (avail.min(need as u64)) as usize;
            match &seg.kind {
                SegmentKind::Seal { .. } => {
                    let s = rel as usize;
                    data.extend_from_slice(&self.seal_framed[s..s + take]);
                }
                SegmentKind::Intent { .. } => {
                    let s = rel as usize;
                    data.extend_from_slice(&self.intent_framed[s..s + take]);
                }
                SegmentKind::Run { file, .. } => {
                    let need_open = self
                        .cached_manifest
                        .as_ref()
                        .is_none_or(|m| m.id != file.id);
                    if need_open {
                        let manifest = VerifiedRunManifest::open(
                            &*self.dir,
                            file,
                            &self.seal.settings,
                            self.reads,
                        )?;
                        self.cached_manifest = Some(manifest);
                    }
                    if let Some(ref manifest) = self.cached_manifest {
                        manifest.read_verified_slice(rel, take, self.reads, &mut data)?;
                    }
                }
            }
            cursor = cursor.saturating_add(take as u64);
        }

        let is_last = cursor == self.layout.total;
        self.bytes_sent = self.bytes_sent.saturating_add(data.len() as u64);
        self.chunks_sent = self.chunks_sent.saturating_add(1);

        Ok(Some(TransferChunk {
            boundary: self.seal.boundary,
            position: self.seal.position,
            total: self.layout.total,
            seal_hash: self.seal_hash,
            offset,
            data,
            is_last,
        }))
    }

    /// Marks the transfer finished and immediately releases its pin lease.
    pub fn finish(mut self) {
        self.closed = true;
        self.release_pin();
    }

    /// Cancels the transfer and immediately releases its pin lease.
    pub fn cancel(mut self) {
        self.closed = true;
        self.release_pin();
    }
}

impl Drop for TransferSender {
    fn drop(&mut self) {
        self.release_pin();
    }
}

// ---------------------------------------------------------------------------
// Checkpoint transfer receiver (`incoming/` staging and install)
// ---------------------------------------------------------------------------

/// Configuration governing a [`TransferReceiver`].
#[derive(Clone, Debug)]
pub struct ReceiverConfig {
    /// Read mode used for verifying incoming files and read-backs (`Direct` or `ThroughCache`).
    pub reads: Reads,
    /// Optional expected 16-byte seal hash prefix when known ahead of byte 0.
    pub expected_seal_hash: Option<[u8; SEAL_HASH_LEN]>,
    /// When `true`, reserve only `seal_probe_bytes` before byte 0 (expanding to
    /// the declared seal length once the 32-byte header arrives) and reserve the
    /// exact unheld run bytes once the seal verifies (allowing a stream whose
    /// full total exceeds free space when the receiver already holds most runs).
    pub allow_seal_probe_before_reserve: bool,
    /// Initial reservation byte cap used before byte 0 when
    /// `allow_seal_probe_before_reserve` is `true` (clamped to
    /// `32..=MAX_CHECKPOINT_FILE_BYTES`; defaults to `MAX_CHECKPOINT_FILE_BYTES`).
    pub seal_probe_bytes: u64,
    /// Optional shared pin registry (typically owned by [`DiskStore`](crate::DiskStore))
    /// updated automatically with every held live file and install-time moved file.
    pub pin_registry: Option<Arc<TransferPinRegistry>>,
    /// Self-metering transfer rate ceiling `r` in bytes per second (`0` = unpaced).
    pub rate_bps: u64,
    /// Maximum concurrent chunks tracked by the receiver's self-meter.
    pub max_window: usize,
}

impl ReceiverConfig {
    fn effective_seal_probe_bytes(&self) -> u64 {
        self.seal_probe_bytes
            .clamp(FILE_HEADER as u64, MAX_CHECKPOINT_FILE_BYTES)
    }
}

impl Default for ReceiverConfig {
    fn default() -> ReceiverConfig {
        ReceiverConfig {
            reads: Reads::Direct,
            expected_seal_hash: None,
            allow_seal_probe_before_reserve: false,
            seal_probe_bytes: MAX_CHECKPOINT_FILE_BYTES,
            pin_registry: None,
            rate_bps: MIN_TRANSFER_RATE_BPS,
            max_window: DEFAULT_TRANSFER_WINDOW,
        }
    }
}

/// Outcome of accepting a chunk via [`TransferReceiver::write_chunk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkOutcome {
    /// Request the next chunk starting at `next_offset` (which may jump forward
    /// across already-held verified runs).
    NeedOffset {
        /// Next byte offset needed from the source.
        next_offset: u64,
        /// Bytes skipped in this step because matching verified files were already held.
        skipped_bytes: u64,
    },
    /// Every segment (seal, intent, and all listed runs) is present and verified;
    /// caller may now invoke [`TransferReceiver::install`].
    ReadyToInstall,
}

/// Policy governing superseded checkpoint files after a new checkpoint seal is committed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InstallCleanup {
    /// Remove superseded seals/intents and sync the directory before unlinking
    /// obsolete `.run` files not listed by the newly installed seal.
    #[default]
    PruneSuperseded,
    /// Leave pre-existing seals and runs in place after clearing `incoming/`.
    KeepExisting,
}

/// Summary returned when [`TransferReceiver::install`] commits the seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallOutcome {
    /// Installed checkpoint boundary number.
    pub boundary: u64,
    /// Installed checkpoint log position.
    pub position: u64,
    /// First 16 bytes of SHA-256 over the installed seal payload.
    pub seal_hash: [u8; SEAL_HASH_LEN],
    /// Canonical seal file name committed in the live directory.
    pub seal_name: String,
    /// Opaque small-part snapshot bytes carried by the checkpoint intent.
    pub small: Vec<u8>,
    /// Number of listed run files reused directly from the live directory.
    pub files_reused: usize,
    /// Number of listed run files promoted from `incoming/` into the live directory.
    pub files_promoted: usize,
    /// Obsolete `.run` files unlinked after superseded seals were removed and synced.
    pub removed_runs: Vec<FileId>,
    /// Measured install duration `T_i` in nanoseconds.
    pub install_duration_ns: Nanos,
    /// Measured install verification+promotion throughput in bytes per second.
    pub measured_install_rate_bps: Option<u64>,
}

/// Errors produced by [`TransferReceiver`].
#[derive(Debug)]
pub enum ReceiverError {
    /// Chunk exceeds [`TRANSFER_CHUNK_BYTES`] (1 MiB).
    ChunkTooLarge {
        /// Observed chunk length.
        len: usize,
        /// Hard maximum allowed length.
        limit: usize,
    },
    /// Chunk extends past the announced stream total.
    ChunkOutOfBounds {
        /// Chunk start offset.
        offset: u64,
        /// Chunk byte length.
        len: usize,
        /// Announced stream total.
        total: u64,
    },
    /// Chunk leaves a gap past the expected offset (files ahead of a gap are never accepted).
    UnexpectedOffset {
        /// Next offset expected by the receiver.
        expected: u64,
        /// Offset supplied by caller.
        got: u64,
    },
    /// Disk-room reservation ledger rejected the stream before writing bytes.
    InsufficientDiskRoom(RoomError),
    /// Configured store settings or merge rule version differ from the incoming seal.
    SettingsMismatch(FormatError),
    /// Incoming seal or intent header/payload failed untrusted validation; partial reset to `retry_offset`.
    UntrustedCheckpoint {
        /// `"seal"` or `"intent"`.
        what: &'static str,
        /// Stream offset to re-request from.
        retry_offset: u64,
        /// Diagnostic detail.
        reason: String,
    },
    /// Completed run file (or held file during install's second check) failed full verification;
    /// receiver rewound `next_offset` to `retry_offset` so only that file is re-fetched.
    FileVerificationFailed {
        /// Failing run file id.
        file: FileId,
        /// True when the failing file had previously been marked held in the live directory.
        was_held: bool,
        /// Stream offset at which to re-request this single file.
        retry_offset: u64,
        /// Diagnostic detail.
        reason: String,
    },
    /// Existing `incoming/progress.note` was corrupt and cannot be resumed directly.
    CorruptProgress(String),
    /// `install()` was called before all bytes and files were verified.
    Incomplete {
        /// Next offset still missing.
        next_offset: u64,
        /// Total stream length.
        total: u64,
    },
    /// Local storage ran out of room (`io::ErrorKind::StorageFull`). Retryable; receiver does NOT halt.
    StorageFull(io::Error),
    /// Non-`StorageFull` write, sync, or rename error. Receiver latches halted without retrying.
    FatalIo(io::Error),
    /// Receiver was already halted by an earlier fatal write/sync failure.
    Halted(String),
    /// Invalid configuration or announced total.
    Invalid(&'static str),
}

impl fmt::Display for ReceiverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReceiverError::ChunkTooLarge { len, limit } => {
                write!(f, "chunk length {len} exceeds limit {limit}")
            }
            ReceiverError::ChunkOutOfBounds { offset, len, total } => {
                write!(f, "chunk {offset}..+ {len} passes stream total {total}")
            }
            ReceiverError::UnexpectedOffset { expected, got } => {
                write!(f, "unexpected chunk offset {got}, expected {expected}")
            }
            ReceiverError::InsufficientDiskRoom(e) => write!(f, "{e}"),
            ReceiverError::SettingsMismatch(e) => {
                write!(f, "incoming checkpoint settings differ: {e}")
            }
            ReceiverError::UntrustedCheckpoint {
                what,
                retry_offset,
                reason,
            } => write!(
                f,
                "untrusted incoming {what} rejected (retry at {retry_offset}): {reason}"
            ),
            ReceiverError::FileVerificationFailed {
                file,
                was_held,
                retry_offset,
                reason,
            } => write!(
                f,
                "{} run {file} failed verification (retry at {retry_offset}): {reason}",
                if *was_held { "held" } else { "incoming" }
            ),
            ReceiverError::CorruptProgress(why) => {
                write!(f, "corrupt incoming progress note: {why}")
            }
            ReceiverError::Incomplete { next_offset, total } => write!(
                f,
                "cannot install incomplete transfer (at {next_offset} of {total})"
            ),
            ReceiverError::StorageFull(e) => write!(f, "disk full receiving checkpoint: {e}"),
            ReceiverError::FatalIo(e) => write!(f, "fatal I/O error receiving checkpoint: {e}"),
            ReceiverError::Halted(why) => write!(f, "transfer receiver is halted: {why}"),
            ReceiverError::Invalid(why) => write!(f, "invalid transfer receiver input: {why}"),
        }
    }
}

impl std::error::Error for ReceiverError {}

fn parse_zrss_header_len(header: &[u8]) -> Result<(u64, u64), String> {
    if header.len() < FILE_HEADER {
        return Err("shorter than 32-byte header".into());
    }
    let mut r = Reader::new(&header[..FILE_HEADER], "a checkpoint header");
    let magic = r.array::<4>().map_err(|e| e.to_string())?;
    let version = r.u32().map_err(|e| e.to_string())?;
    let position = r.u64().map_err(|e| e.to_string())?;
    let payload_len = r.u64().map_err(|e| e.to_string())?;
    let _payload_crc = r.u32().map_err(|e| e.to_string())?;
    let header_crc = r.u32().map_err(|e| e.to_string())?;
    if magic != FILE_MAGIC || header_crc != crc32c(&header[..28]) {
        return Err("header magic or checksum mismatch".into());
    }
    if version != FILE_VERSION {
        return Err(format!("unsupported header version {version}"));
    }
    if payload_len > MAX_CHECKPOINT_FILE_BYTES {
        return Err(format!(
            "payload length {payload_len} exceeds limit {MAX_CHECKPOINT_FILE_BYTES}"
        ));
    }
    let total_len = (FILE_HEADER as u64)
        .checked_add(payload_len)
        .ok_or_else(|| "framed file length overflows u64".to_string())?;
    Ok((position, total_len))
}

/// Resumable receiver that stages an untrusted checkpoint transfer into
/// `live_dir/incoming/` and installs it atomically when the seal is saved.
pub struct TransferReceiver {
    live_dir: Arc<dyn Dir>,
    incoming: Arc<dyn Dir>,
    can_rename_from_incoming: bool,
    configured: Settings,
    cfg: ReceiverConfig,
    progress: TransferProgress,
    seal: Option<Seal>,
    intent: Option<Intent>,
    layout: Option<StreamLayout>,
    room_lease: Option<ActiveRoomLease>,
    pin_lease: Option<u64>,
    meter: TransferMeter,
    failed: Option<String>,
    /// Verification failures seen per staged file in this receiver's life,
    /// keyed by file name (`seal` and `intent` for the two metadata files).
    /// Reaching [`MAX_FILE_VERIFICATION_FAILURES`] halts the receiver (#339).
    file_failures: BTreeMap<String, u32>,
}

/// How many times one file of a checkpoint stream may fail verification
/// before the receiver halts instead of re-fetching it again (#339).
const MAX_FILE_VERIFICATION_FAILURES: u32 = 8;

/// Why a receiver halts once its idle pin lease lapsed (#340).
const RECEIVER_PIN_LAPSED: &str =
    "the receiver's pin on its held files lapsed after it sat idle past transfer_hold";

impl TransferReceiver {
    /// Starts (or resumes, if `incoming/progress.note` matches) receiving a
    /// checkpoint stream of `announced_total` bytes into `live_dir/incoming/`.
    ///
    /// When `incoming/` holds verified `.run` files from a previous checkpoint
    /// round, they are retained across the checkpoint switch until the new seal
    /// arrives so shared files are not re-fetched.
    pub fn begin(
        live_dir: Arc<dyn Dir>,
        configured: Settings,
        announced_total: u64,
        cfg: ReceiverConfig,
        room: Option<Arc<dyn RoomReservation>>,
    ) -> Result<TransferReceiver, ReceiverError> {
        configured
            .validate()
            .map_err(ReceiverError::SettingsMismatch)?;
        rule::check_version(configured.rule_version).map_err(ReceiverError::SettingsMismatch)?;
        if announced_total < (FILE_HEADER as u64) * 2 {
            return Err(ReceiverError::Invalid(
                "announced stream total is smaller than seal and intent headers",
            ));
        }

        // Attempt seamless resume when an existing progress note targets the same stream.
        if let Ok(Some(existing)) = load_progress(&*live_dir, cfg.reads) {
            let same_total = existing.announced_total == announced_total;
            let same_hash = match cfg.expected_seal_hash {
                // A note whose seal is not verified yet cannot show which
                // checkpoint it belongs to: start fresh rather than resume a
                // stream of another checkpoint of equal size (#339).
                Some(want) => existing.seal_verified && existing.seal_hash == want,
                None => true,
            };
            if same_total
                && same_hash
                && let Some(resumed) = Self::resume(
                    live_dir.clone(),
                    configured.clone(),
                    cfg.clone(),
                    room.clone(),
                )?
            {
                return Ok(resumed);
            }
        }

        let initial_reserve = if cfg.allow_seal_probe_before_reserve {
            cfg.effective_seal_probe_bytes().min(announced_total)
        } else {
            announced_total
        };
        let mut room_lease = match room {
            Some(hook) => Some(
                ActiveRoomLease::acquire(hook, initial_reserve)
                    .map_err(ReceiverError::InsufficientDiskRoom)?,
            ),
            None => None,
        };

        let incoming = live_dir.subdir(INCOMING_SUBDIR).map_err(classify_init_io)?;
        live_dir.sync().map_err(classify_init_io)?;
        let can_rename_from_incoming = probe_rename_from_incoming(&*live_dir);

        // Clean prior staging metadata and `.part` / `.tmp` files while keeping any
        // completed `.run` files from an earlier round so the new seal can reuse matches.
        let mut removed_any = false;
        let mut freed_bytes = 0u64;
        for name in incoming.list().map_err(classify_init_io)? {
            let is_completed_run = FileId::parse_file_name(&name).is_some();
            if !is_completed_run {
                let len = stream_file_len_or_zero(&*incoming, &name);
                match incoming.remove(&name) {
                    Ok(()) => {
                        removed_any = true;
                        freed_bytes = freed_bytes.saturating_add(len);
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(classify_init_io(e)),
                }
            }
        }
        if removed_any {
            incoming.sync().map_err(classify_init_io)?;
        }
        if let Some(ref mut lease) = room_lease {
            lease.record_freed(freed_bytes);
        }

        let progress = TransferProgress {
            announced_total,
            ..TransferProgress::default()
        };
        let meter = TransferMeter::new(cfg.rate_bps, cfg.max_window);
        let mut recv = TransferReceiver {
            live_dir,
            incoming,
            can_rename_from_incoming,
            configured,
            cfg,
            progress,
            seal: None,
            intent: None,
            layout: None,
            room_lease,
            pin_lease: None,
            meter,
            failed: None,
            file_failures: BTreeMap::new(),
        };
        let snap = recv.progress.clone();
        recv.save_progress_value(&snap)?;
        Ok(recv)
    }

    /// Resumes an interrupted transfer from `live_dir/incoming/progress.note`.
    /// Returns `Ok(None)` when no progress note exists.
    pub fn resume(
        live_dir: Arc<dyn Dir>,
        configured: Settings,
        cfg: ReceiverConfig,
        room: Option<Arc<dyn RoomReservation>>,
    ) -> Result<Option<TransferReceiver>, ReceiverError> {
        configured
            .validate()
            .map_err(ReceiverError::SettingsMismatch)?;
        rule::check_version(configured.rule_version).map_err(ReceiverError::SettingsMismatch)?;

        let Some(incoming) = open_incoming_if_exists(&*live_dir).map_err(classify_init_io)? else {
            return Ok(None);
        };
        if !incoming
            .exists(PROGRESS_FILE_NAME)
            .map_err(classify_init_io)?
        {
            return Ok(None);
        }

        let mut progress = match load_progress(&*live_dir, cfg.reads) {
            Ok(Some(p)) => p,
            Ok(None) => return Ok(None),
            Err(e) => return Err(ReceiverError::CorruptProgress(e.to_string())),
        };

        let mut seal: Option<Seal> = None;
        let mut intent: Option<Intent> = None;
        let mut layout: Option<StreamLayout> = None;
        let mut dirty = false;
        let mut freed_on_resume = 0u64;
        let can_rename_from_incoming = probe_rename_from_incoming(&*live_dir);

        if progress.seal_verified {
            match read_bounded(
                &*incoming,
                SEAL_STAGED_NAME,
                MAX_CHECKPOINT_FILE_BYTES,
                cfg.reads,
            )
            .ok()
            .and_then(|raw| {
                let (pos, payload) = listing::read_file(&raw).ok()?;
                let s = Seal::decode(payload).ok()?;
                let h = listing::seal_hash(payload);
                (raw.len() as u64 == progress.seal_len
                    && s.boundary == progress.boundary
                    && s.position == pos
                    && s.position == progress.position
                    && h == progress.seal_hash
                    && cfg.expected_seal_hash.is_none_or(|want| want == h))
                .then_some(s)
            }) {
                Some(s) => {
                    rule::check_version(s.settings.rule_version)
                        .map_err(ReceiverError::SettingsMismatch)?;
                    s.settings
                        .compare_allowing_added_tables(&configured)
                        .map_err(ReceiverError::SettingsMismatch)?;
                    seal = Some(s);
                }
                None => {
                    progress.seal_verified = false;
                    progress.seal_received = 0;
                    progress.seal_len = 0;
                    progress.seal_hash = [0; SEAL_HASH_LEN];
                    progress.intent_verified = false;
                    progress.intent_received = 0;
                    progress.intent_len = 0;
                    progress.partial = None;
                    progress.next_offset = 0;
                    dirty = true;
                }
            }
        } else if progress.seal_received > 0 {
            let (clamped, freed) =
                reconcile_part_file(&*incoming, SEAL_PART_NAME, progress.seal_received)
                    .map_err(classify_init_io)?;
            freed_on_resume = freed_on_resume.saturating_add(freed);
            if clamped != progress.seal_received {
                progress.seal_received = clamped;
                if clamped < FILE_HEADER as u64 {
                    progress.seal_len = 0;
                }
                progress.next_offset = clamped;
                dirty = true;
            }
        }

        if let Some(ref s) = seal {
            if progress.intent_verified {
                let raw_intent = read_bounded(
                    &*incoming,
                    INTENT_STAGED_NAME,
                    MAX_CHECKPOINT_FILE_BYTES,
                    cfg.reads,
                )
                .ok()
                .or_else(|| {
                    if progress.installing {
                        read_bounded(
                            &*live_dir,
                            &intent_file_name(s.boundary),
                            MAX_CHECKPOINT_FILE_BYTES,
                            cfg.reads,
                        )
                        .ok()
                    } else {
                        None
                    }
                });
                match raw_intent.and_then(|raw| {
                    let (pos, payload) = listing::read_file(&raw).ok()?;
                    let int = Intent::decode(payload).ok()?;
                    (raw.len() as u64 == progress.intent_len
                        && int.boundary == s.boundary
                        && int.position == pos
                        && int.position == s.position
                        && int.settings.compare(&s.settings).is_ok())
                    .then_some(int)
                }) {
                    Some(int) => {
                        let lo = StreamLayout::from_seal_and_intent(
                            progress.seal_len,
                            progress.intent_len,
                            s,
                            &int,
                        )
                        .map_err(|e| ReceiverError::CorruptProgress(e.to_string()))?;
                        if lo.total != progress.announced_total {
                            return Err(ReceiverError::CorruptProgress(
                                "persisted layout total disagrees with announced total".into(),
                            ));
                        }
                        intent = Some(int);
                        layout = Some(lo);
                    }
                    None => {
                        progress.intent_verified = false;
                        progress.intent_received = 0;
                        progress.intent_len = 0;
                        progress.partial = None;
                        progress.next_offset = progress.seal_len;
                        dirty = true;
                    }
                }
            } else if progress.intent_received > 0 {
                let (clamped, freed) =
                    reconcile_part_file(&*incoming, INTENT_PART_NAME, progress.intent_received)
                        .map_err(classify_init_io)?;
                freed_on_resume = freed_on_resume.saturating_add(freed);
                if clamped != progress.intent_received {
                    progress.intent_received = clamped;
                    if clamped < FILE_HEADER as u64 {
                        progress.intent_len = 0;
                    }
                    progress.next_offset = progress.seal_len.saturating_add(clamped);
                    dirty = true;
                }
            }
        }

        // Reconcile any staged `.run` or active `.part` file once layout is loaded.
        if let (Some(s), Some(lo)) = (&seal, &layout) {
            if let Some(p) = progress.partial {
                if let Some(seg) = lo.find_run(p.id)
                    && let Some(sf) = seg.as_run()
                {
                    let pname = part_file_name(p.id);
                    if incoming
                        .exists(&p.id.file_name())
                        .map_err(classify_init_io)?
                    {
                        // Crash occurred right after rename `.part` -> `.run` before note save.
                        if verify_sealed_run(&*incoming, sf, &s.settings, cfg.reads).is_ok() {
                            progress.staged_files.insert(p.id);
                            progress.partial = None;
                            dirty = true;
                        } else {
                            let bad_name = p.id.file_name();
                            let bad_len = stream_file_len_or_zero(&*incoming, &bad_name);
                            if incoming.remove(&bad_name).is_ok() {
                                freed_on_resume = freed_on_resume.saturating_add(bad_len);
                            }
                            incoming.sync().map_err(classify_init_io)?;
                            progress.partial = None;
                            progress.next_offset = seg.offset;
                            dirty = true;
                        }
                    } else {
                        let (clamped, freed) = reconcile_part_file(&*incoming, &pname, p.received)
                            .map_err(classify_init_io)?;
                        freed_on_resume = freed_on_resume.saturating_add(freed);
                        if clamped == 0 {
                            progress.partial = None;
                            progress.next_offset = seg.offset;
                            dirty = true;
                        } else if clamped != p.received {
                            progress.partial = Some(PartialFile {
                                id: p.id,
                                received: clamped,
                            });
                            progress.next_offset = seg.offset.saturating_add(clamped);
                            dirty = true;
                        }
                    }
                } else {
                    progress.partial = None;
                    dirty = true;
                }
            }
            // Drop any staged_files id whose `.run` file vanished before being promoted.
            let missing_staged: Vec<FileId> = progress
                .staged_files
                .iter()
                .copied()
                .filter(|id| {
                    !incoming.exists(&id.file_name()).unwrap_or(false)
                        && !live_dir.exists(&id.file_name()).unwrap_or(false)
                })
                .collect();
            for id in missing_staged {
                progress.staged_files.remove(&id);
                dirty = true;
            }
            let (computed_next, _) = compute_next_run_offset(lo, &progress);
            if computed_next != progress.next_offset {
                progress.next_offset = computed_next;
                dirty = true;
            }
        }

        let reserve_bytes = compute_required_reservation(
            &progress,
            seal.as_ref(),
            can_rename_from_incoming,
            cfg.allow_seal_probe_before_reserve,
            cfg.effective_seal_probe_bytes(),
        );
        let room_lease = match room {
            Some(hook) => Some(
                ActiveRoomLease::acquire_with_freed(hook, freed_on_resume, reserve_bytes)
                    .map_err(ReceiverError::InsufficientDiskRoom)?,
            ),
            None => None,
        };

        let meter = TransferMeter::new(cfg.rate_bps, cfg.max_window);
        let mut recv = TransferReceiver {
            live_dir,
            incoming,
            can_rename_from_incoming,
            configured,
            cfg,
            progress,
            seal,
            intent,
            layout,
            room_lease,
            pin_lease: None,
            meter,
            failed: None,
            file_failures: BTreeMap::new(),
        };
        recv.sync_pin_registry();
        if dirty {
            let snap = recv.progress.clone();
            recv.save_progress_value(&snap)?;
        }
        Ok(Some(recv))
    }

    /// Current durable progress note snapshot.
    pub fn progress(&self) -> &TransferProgress {
        &self.progress
    }

    /// Next stream byte offset the receiver wants.
    pub fn next_offset(&self) -> u64 {
        self.progress.next_offset
    }

    /// Verified seal once received.
    pub fn seal(&self) -> Option<&Seal> {
        self.seal.as_ref()
    }

    /// Verified stream layout once both seal and intent are received.
    pub fn layout(&self) -> Option<&StreamLayout> {
        self.layout.as_ref()
    }

    /// Bytes currently reserved in the disk-room ledger (`0` if no ledger attached).
    pub fn reserved_bytes(&self) -> u64 {
        self.room_lease.as_ref().map_or(0, |l| l.reserved)
    }

    /// Whether a fatal non-`StorageFull` write/sync failure has halted this receiver.
    pub fn is_halted(&self) -> bool {
        self.failed.is_some()
    }

    /// Reason this receiver halted, if [`TransferReceiver::is_halted`] is `true`.
    pub fn halted_reason(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// Whether every file of the sealed checkpoint is verified and ready to install.
    pub fn is_ready_to_install(&self) -> bool {
        let Some(ref seal) = self.seal else {
            return false;
        };
        self.progress.seal_verified
            && self.progress.intent_verified
            && self.progress.partial.is_none()
            && seal
                .files
                .iter()
                .all(|sf| self.progress.has_verified(sf.id))
    }

    /// Read-only access to the receiver's self-meter.
    pub fn meter(&self) -> &TransferMeter {
        &self.meter
    }

    /// Mutable access to the receiver's self-meter.
    pub fn meter_mut(&mut self) -> &mut TransferMeter {
        &mut self.meter
    }

    fn check_not_halted(&self) -> Result<(), ReceiverError> {
        if let Some(ref why) = self.failed {
            return Err(ReceiverError::Halted(why.clone()));
        }
        Ok(())
    }

    /// Counts one more verification failure of `file`, and halts the
    /// receiver once that file has failed [`MAX_FILE_VERIFICATION_FAILURES`]
    /// times, so a source that keeps serving a bad file is not fetched from
    /// forever (#339). The current call still returns its own error.
    fn note_verification_failure(&mut self, file: &str) {
        let count = self.file_failures.entry(file.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        if *count >= MAX_FILE_VERIFICATION_FAILURES && self.failed.is_none() {
            self.failed = Some(format!(
                "{file} failed verification {count} times; halting instead of fetching it again"
            ));
        }
    }

    /// The seal hash every chunk of this stream must carry: the expected
    /// hash given in [`ReceiverConfig::expected_seal_hash`], or once the seal
    /// has verified, the hash of that seal.
    pub fn trust_anchor(&self) -> Option<[u8; SEAL_HASH_LEN]> {
        self.cfg.expected_seal_hash.or(self
            .progress
            .seal_verified
            .then_some(self.progress.seal_hash))
    }

    /// Consumes a whole [`TransferChunk`] as served by a
    /// [`TransferSender`], checking its stream identity before any byte is
    /// written: its `seal_hash` must equal [`Self::trust_anchor`] when one is
    /// known, its `total` the announced total, and once the seal has
    /// verified, its `boundary` and `position` those of the seal. A chunk of
    /// another checkpoint is refused with
    /// [`ReceiverError::UntrustedCheckpoint`] (`what = "chunk"`) and changes
    /// nothing (#339). Otherwise behaves as [`Self::write_chunk`].
    pub fn write_transfer_chunk(
        &mut self,
        chunk: &TransferChunk,
    ) -> Result<ChunkOutcome, ReceiverError> {
        self.check_alive()?;
        let refuse = |reason: String, next: u64| ReceiverError::UntrustedCheckpoint {
            what: "chunk",
            retry_offset: next,
            reason,
        };
        let next = self.progress.next_offset;
        if chunk.total != self.progress.announced_total {
            return Err(refuse(
                format!(
                    "chunk announces stream total {} but this stream has {}",
                    chunk.total, self.progress.announced_total
                ),
                next,
            ));
        }
        if let Some(want) = self.trust_anchor()
            && chunk.seal_hash != want
        {
            return Err(refuse(
                "chunk carries the seal hash of another checkpoint".into(),
                next,
            ));
        }
        if self.progress.seal_verified
            && (chunk.boundary != self.progress.boundary
                || chunk.position != self.progress.position)
        {
            return Err(refuse(
                format!(
                    "chunk names checkpoint {}@{} but the verified seal is {}@{}",
                    chunk.boundary, chunk.position, self.progress.boundary, self.progress.position
                ),
                next,
            ));
        }
        self.write_chunk(chunk.offset, &chunk.data)
    }

    /// Classifies a write, sync, create, rename, remove, or set_len I/O error:
    /// `StorageFull` is retryable and never halts; every other error immediately
    /// latches halted without retrying.
    fn handle_io<T>(&mut self, res: io::Result<T>) -> Result<T, ReceiverError> {
        match res {
            Ok(v) => Ok(v),
            Err(e) if e.kind() == io::ErrorKind::StorageFull => Err(ReceiverError::StorageFull(e)),
            Err(e) => {
                if self.failed.is_none() {
                    self.failed = Some(e.to_string());
                }
                Err(ReceiverError::FatalIo(e))
            }
        }
    }

    fn handle_cp_err(&mut self, err: CheckpointError) -> ReceiverError {
        match err {
            CheckpointError::Io(e) if e.kind() == io::ErrorKind::StorageFull => {
                ReceiverError::StorageFull(e)
            }
            CheckpointError::Io(e) => {
                if self.failed.is_none() {
                    self.failed = Some(e.to_string());
                }
                ReceiverError::FatalIo(e)
            }
            other => {
                let msg = other.to_string();
                if self.failed.is_none() {
                    self.failed = Some(msg.clone());
                }
                ReceiverError::FatalIo(io::Error::other(msg))
            }
        }
    }

    fn save_progress_value(&mut self, value: &TransferProgress) -> Result<(), ReceiverError> {
        let payload = value
            .encode()
            .map_err(|e| ReceiverError::CorruptProgress(e.to_string()))?;
        let framed = listing::file_bytes(value.position, &payload);
        if self.handle_io(self.incoming.exists(PROGRESS_TEMP_NAME))? {
            self.handle_io(self.incoming.remove(PROGRESS_TEMP_NAME))?;
        }
        let mut f = self.handle_io(self.incoming.create(PROGRESS_TEMP_NAME))?;
        self.handle_io(f.write_at(0, &framed))?;
        self.handle_io(f.sync())?;
        drop(f);
        self.handle_io(self.incoming.rename(PROGRESS_TEMP_NAME, PROGRESS_FILE_NAME))?;
        self.handle_io(self.incoming.sync())?;
        Ok(())
    }

    fn commit_progress(&mut self, candidate: TransferProgress) -> Result<(), ReceiverError> {
        self.save_progress_value(&candidate)?;
        self.progress = candidate;
        self.sync_pin_registry();
        Ok(())
    }

    fn sync_pin_registry(&mut self) {
        let Some(ref reg) = self.cfg.pin_registry else {
            return;
        };
        let mut map: BTreeMap<FileId, u64> = BTreeMap::new();
        for &id in &self.progress.held_files {
            let len = self
                .seal
                .as_ref()
                .and_then(|s| s.files.iter().find(|f| f.id == id).map(|f| f.len))
                .unwrap_or(0);
            map.insert(id, len);
        }
        if map.is_empty() {
            if let Some(lid) = self.pin_lease.take() {
                reg.release_lease(lid);
            }
            return;
        }
        match self.pin_lease {
            Some(lid) if reg.is_lease_active(lid) => reg.replace_files(lid, map),
            Some(_) => {
                // The lease lapsed while this receiver sat idle past
                // `DEFAULT_TRANSFER_HOLD_NS`: its held files may already be
                // gone, so it stops rather than re-pin them (#340).
                self.pin_lease = None;
                if self.failed.is_none() {
                    self.failed = Some(RECEIVER_PIN_LAPSED.to_string());
                }
            }
            None => {
                let lid = reg.acquire_idle(
                    self.progress.boundary,
                    map,
                    DEFAULT_TRANSFER_HOLD_NS,
                    Nanos::MAX,
                );
                self.pin_lease = Some(lid);
            }
        }
    }

    /// Halts the receiver once its idle pin lease has lapsed (#340), and
    /// otherwise as [`Self::check_not_halted`].
    fn check_alive(&mut self) -> Result<(), ReceiverError> {
        if let (Some(lid), Some(reg)) = (self.pin_lease, self.cfg.pin_registry.as_ref())
            && !reg.is_lease_active(lid)
        {
            self.pin_lease = None;
            if self.failed.is_none() {
                self.failed = Some(RECEIVER_PIN_LAPSED.to_string());
            }
        }
        self.check_not_halted()
    }

    fn append_part(&mut self, name: &str, at: u64, slice: &[u8]) -> Result<(), ReceiverError> {
        let mut freed = 0u64;
        if at == 0 {
            if self.handle_io(self.incoming.exists(name))? {
                freed = stream_file_len_or_zero(&*self.incoming, name);
                self.handle_io(self.incoming.remove(name))?;
            }
            let mut f = match self.handle_io(self.incoming.create(name)) {
                Ok(f) => f,
                Err(err) => {
                    if let Some(ref mut lease) = self.room_lease {
                        lease.record_freed(freed);
                    }
                    return Err(err);
                }
            };
            let res = self
                .handle_io(f.write_at(0, slice))
                .and_then(|()| self.handle_io(f.sync()));
            drop(f);
            if let Err(err) = res {
                if matches!(err, ReceiverError::StorageFull(_)) {
                    let _ = self.incoming.remove(name);
                    let _ = self.incoming.sync();
                }
                if let Some(ref mut lease) = self.room_lease {
                    lease.record_freed(freed);
                }
                return Err(err);
            }
            if let Err(err) = self.handle_io(self.incoming.sync()) {
                if matches!(err, ReceiverError::StorageFull(_)) {
                    let _ = self.incoming.remove(name);
                    let _ = self.incoming.sync();
                }
                if let Some(ref mut lease) = self.room_lease {
                    lease.record_freed(freed);
                }
                return Err(err);
            }
        } else {
            let mut f = self.handle_io(self.incoming.open(name))?;
            let res = self
                .handle_io(f.write_at(at, slice))
                .and_then(|()| self.handle_io(f.sync()));
            drop(f);
            if let Err(err) = res {
                if matches!(err, ReceiverError::StorageFull(_))
                    && let Ok(mut pf) = self.incoming.open(name)
                {
                    let _ = pf.set_len(at);
                    let _ = pf.sync();
                }
                return Err(err);
            }
        }
        let written = slice.len() as u64;
        if let Some(ref mut lease) = self.room_lease {
            let next_res = lease.reserved.saturating_add(freed).saturating_sub(written);
            let _ = lease.update(written, freed, next_res);
        }
        Ok(())
    }

    fn required_reservation_for(&self, progress: &TransferProgress) -> u64 {
        compute_required_reservation(
            progress,
            self.seal.as_ref(),
            self.can_rename_from_incoming,
            self.cfg.allow_seal_probe_before_reserve,
            self.cfg.effective_seal_probe_bytes(),
        )
    }

    fn adjust_room_to_remaining(
        &mut self,
        progress: &TransferProgress,
    ) -> Result<(), ReceiverError> {
        self.adjust_room_with_freed(0, progress)
    }

    fn adjust_room_with_freed(
        &mut self,
        freed_bytes: u64,
        progress: &TransferProgress,
    ) -> Result<(), ReceiverError> {
        let req = self.required_reservation_for(progress);
        let Some(ref mut lease) = self.room_lease else {
            return Ok(());
        };
        lease
            .update(0, freed_bytes, req)
            .map_err(ReceiverError::InsufficientDiskRoom)
    }

    /// Consumes an untrusted chunk `data` starting at stream `offset`.
    ///
    /// Supports chunks crossing segment boundaries (seal -> intent -> runs),
    /// discards duplicate already-accepted prefixes, rejects gaps, validates
    /// each completed seal/intent/run before marking it held, and lowers the
    /// disk-room reservation as held and verified files are accounted for.
    pub fn write_chunk(&mut self, offset: u64, data: &[u8]) -> Result<ChunkOutcome, ReceiverError> {
        self.check_alive()?;
        if data.len() > TRANSFER_CHUNK_BYTES {
            return Err(ReceiverError::ChunkTooLarge {
                len: data.len(),
                limit: TRANSFER_CHUNK_BYTES,
            });
        }
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|&e| e <= self.progress.announced_total)
            .ok_or(ReceiverError::ChunkOutOfBounds {
                offset,
                len: data.len(),
                total: self.progress.announced_total,
            })?;

        if self.is_ready_to_install() {
            return Ok(ChunkOutcome::ReadyToInstall);
        }
        if offset > self.progress.next_offset {
            return Err(ReceiverError::UnexpectedOffset {
                expected: self.progress.next_offset,
                got: offset,
            });
        }
        if end <= self.progress.next_offset {
            return Ok(ChunkOutcome::NeedOffset {
                next_offset: self.progress.next_offset,
                skipped_bytes: 0,
            });
        }

        let trim = (self.progress.next_offset - offset) as usize;
        let mut rem = &data[trim..];
        let mut cur_offset = self.progress.next_offset;
        let mut total_skipped = 0u64;

        while !rem.is_empty() {
            if !self.progress.seal_verified {
                let consumed = self.feed_seal(rem)?;
                rem = &rem[consumed..];
                cur_offset = self.progress.next_offset;
                continue;
            }
            if !self.progress.intent_verified {
                let (consumed, skipped) = self.feed_intent(rem)?;
                rem = &rem[consumed..];
                total_skipped = total_skipped.saturating_add(skipped);
                cur_offset = self.progress.next_offset;
                if self.is_ready_to_install() {
                    return Ok(ChunkOutcome::ReadyToInstall);
                }
                if skipped > 0 {
                    // Remaining bytes in caller's chunk follow intent, not the jumped offset.
                    break;
                }
                continue;
            }
            let (consumed, skipped) = self.feed_run(cur_offset, rem)?;
            rem = &rem[consumed..];
            total_skipped = total_skipped.saturating_add(skipped);
            cur_offset = self.progress.next_offset;
            if self.is_ready_to_install() {
                return Ok(ChunkOutcome::ReadyToInstall);
            }
            if skipped > 0 {
                // Next needed offset jumped past held/staged runs; let caller request from there.
                break;
            }
        }

        if self.is_ready_to_install() {
            Ok(ChunkOutcome::ReadyToInstall)
        } else {
            Ok(ChunkOutcome::NeedOffset {
                next_offset: self.progress.next_offset,
                skipped_bytes: total_skipped,
            })
        }
    }

    fn feed_seal(&mut self, data: &[u8]) -> Result<usize, ReceiverError> {
        let already = self.progress.seal_received;
        let mut seal_len = self.progress.seal_len;

        // Recover cleanly if a prior attempt renamed `seal.part -> seal.bin` and then hit a
        // retryable `StorageFull` while saving `progress.note`.
        let already_staged = already > 0
            && !self.handle_io(self.incoming.exists(SEAL_PART_NAME))?
            && self.handle_io(self.incoming.exists(SEAL_STAGED_NAME))?;

        let prev_reserved_before_write = self.room_lease.as_ref().map(|l| l.reserved);
        let (take, new_recv) = if already_staged {
            let sf = self.handle_io(self.incoming.open(SEAL_STAGED_NAME))?;
            let slen = self.handle_io(sf.len())?;
            drop(sf);
            if slen == 0 || slen > MAX_CHECKPOINT_FILE_BYTES {
                return self.reject_seal(format!("staged seal length {slen} out of bounds"));
            }
            seal_len = slen;
            let take = slen.saturating_sub(already).min(data.len() as u64) as usize;
            (take, slen)
        } else {
            // Bound write to the header until the 32-byte header gives `seal_len`.
            let cap_u64 = if seal_len == 0 {
                (FILE_HEADER as u64).saturating_sub(already)
            } else {
                seal_len.saturating_sub(already)
            };
            let take = cap_u64.min(data.len() as u64) as usize;
            self.append_part(SEAL_PART_NAME, already, &data[..take])?;
            let new_recv = already.saturating_add(take as u64);

            if seal_len == 0 && new_recv == FILE_HEADER as u64 {
                let hdr = self.handle_io(read_bounded(
                    &*self.incoming,
                    SEAL_PART_NAME,
                    FILE_HEADER as u64,
                    self.cfg.reads,
                ))?;
                match parse_zrss_header_len(&hdr) {
                    Ok((_, flen))
                        if flen.saturating_add(FILE_HEADER as u64)
                            <= self.progress.announced_total =>
                    {
                        let rem_seal = flen.saturating_sub(new_recv);
                        if self.cfg.allow_seal_probe_before_reserve
                            && let Some(ref mut lease) = self.room_lease
                            && rem_seal > lease.reserved
                            && let Err(err) = lease.adjust(rem_seal)
                        {
                            // Keep `seal.part` aligned with persisted `already` so retry never hits NotFound.
                            if already == 0 {
                                if self.handle_io(self.incoming.exists(SEAL_PART_NAME))? {
                                    self.handle_io(self.incoming.remove(SEAL_PART_NAME))?;
                                    self.handle_io(self.incoming.sync())?;
                                }
                            } else {
                                let mut pf = self.handle_io(self.incoming.open(SEAL_PART_NAME))?;
                                self.handle_io(pf.set_len(already))?;
                                self.handle_io(pf.sync())?;
                            }
                            if let Some(prev) = prev_reserved_before_write
                                && let Some(ref mut lease) = self.room_lease
                            {
                                let _ = lease.update(0, take as u64, prev);
                            }
                            return Err(ReceiverError::InsufficientDiskRoom(err));
                        }
                        seal_len = flen;
                    }
                    Ok((_, flen)) => {
                        return self.reject_seal(format!(
                            "seal length {flen} leaves no room for intent in announced total {}",
                            self.progress.announced_total
                        ));
                    }
                    Err(why) => return self.reject_seal(why),
                }
            }
            (take, new_recv)
        };

        if already_staged || (seal_len > 0 && new_recv == seal_len) {
            let source_name = if already_staged {
                SEAL_STAGED_NAME
            } else {
                SEAL_PART_NAME
            };
            let raw = self.handle_io(read_bounded(
                &*self.incoming,
                source_name,
                seal_len,
                self.cfg.reads,
            ))?;
            let (pos, payload) = match listing::read_file(&raw) {
                Ok(v) => v,
                Err(e) => return self.reject_seal(e.to_string()),
            };
            let seal = match Seal::decode(payload) {
                Ok(s) => s,
                Err(e) => return self.reject_seal(e.to_string()),
            };
            if seal.position != pos {
                return self.reject_seal("seal header position differs from payload".into());
            }
            let hash = listing::seal_hash(payload);
            if let Some(want) = self.cfg.expected_seal_hash
                && hash != want
            {
                return self.reject_seal("seal hash differs from expected hash".into());
            }

            // Check format settings BEFORE accepting any run file!
            if let Err(err) = rule::check_version(seal.settings.rule_version).and_then(|()| {
                seal.settings
                    .compare_allowing_added_tables(&self.configured)
            }) {
                let freed = stream_file_len_or_zero(&*self.incoming, source_name);
                let removed = self.incoming.remove(source_name).is_ok();
                let _ = self.incoming.sync();
                if let Some(ref mut lease) = self.room_lease {
                    lease.finish_with_freed(if removed { freed } else { 0 });
                }
                return Err(ReceiverError::SettingsMismatch(err));
            }

            // Discover runs already held whole in `live_dir` or verified in `incoming/`.
            let mut held_files = BTreeSet::new();
            let mut staged_files = BTreeSet::new();
            let mut initial_held_bytes = 0u64;
            let wanted_names: BTreeSet<String> =
                seal.files.iter().map(|sf| sf.id.file_name()).collect();

            for sf in &seal.files {
                let rname = sf.id.file_name();
                if self.live_dir.exists(&rname).unwrap_or(false)
                    && verify_sealed_run(&*self.live_dir, sf, &seal.settings, self.cfg.reads)
                        .is_ok()
                {
                    held_files.insert(sf.id);
                    initial_held_bytes = initial_held_bytes.saturating_add(sf.len);
                    continue;
                }
                if self.incoming.exists(&rname).unwrap_or(false)
                    && verify_sealed_run(&*self.incoming, sf, &seal.settings, self.cfg.reads)
                        .is_ok()
                {
                    staged_files.insert(sf.id);
                    initial_held_bytes = initial_held_bytes.saturating_add(sf.len);
                }
            }

            let mut next = self.progress.clone();
            next.boundary = seal.boundary;
            next.position = seal.position;
            next.seal_len = seal_len;
            next.seal_received = seal_len;
            next.seal_verified = true;
            next.seal_hash = hash;
            next.next_offset = seal_len;
            next.held_files = held_files;
            next.staged_files = staged_files;
            next.initial_held_bytes = initial_held_bytes;
            next.bytes_received = next.bytes_received.saturating_add(take as u64);

            // Lower (or verify, under seal-probe mode) the disk-room reservation to unheld bytes
            // before removing orphan runs or finalizing `seal.bin`.
            let prev_reserved = self.room_lease.as_ref().map(|l| l.reserved);
            self.seal = Some(seal);
            if let Err(err) = self.adjust_room_to_remaining(&next) {
                self.seal = None;
                if !already_staged {
                    if already == 0 {
                        if self.incoming.exists(SEAL_PART_NAME).unwrap_or(false) {
                            let _ = self.incoming.remove(SEAL_PART_NAME);
                            let _ = self.incoming.sync();
                        }
                    } else if let Ok(mut pf) = self.incoming.open(SEAL_PART_NAME) {
                        let _ = pf.set_len(already);
                        let _ = pf.sync();
                    }
                    if let Some(prev) = prev_reserved_before_write
                        && let Some(ref mut lease) = self.room_lease
                    {
                        let _ = lease.update(0, take as u64, prev);
                    }
                }
                return Err(err);
            }

            // Remove orphan `.run` files, promote `seal.part -> seal.bin`, and persist note;
            // roll back `self.seal` if any step fails with a retryable `StorageFull`.
            if let Err(err) = self.finalize_staged_seal(&wanted_names, already_staged, next) {
                self.seal = None;
                if let Some(prev) = prev_reserved
                    && let Some(ref mut lease) = self.room_lease
                {
                    let _ = lease.adjust(prev);
                }
                return Err(err);
            }
        } else {
            let mut next = self.progress.clone();
            next.seal_len = seal_len;
            next.seal_received = new_recv;
            next.next_offset = new_recv;
            next.bytes_received = next.bytes_received.saturating_add(take as u64);
            self.commit_progress(next.clone())?;
            self.adjust_room_to_remaining(&next)?;
        }

        Ok(take)
    }

    fn finalize_staged_seal(
        &mut self,
        wanted_names: &BTreeSet<String>,
        already_staged: bool,
        next: TransferProgress,
    ) -> Result<(), ReceiverError> {
        let existing_names = self.handle_io(self.incoming.list())?;
        let mut freed_orphans = 0u64;
        for name in existing_names {
            if FileId::parse_file_name(&name).is_some() && !wanted_names.contains(&name) {
                let len = stream_file_len_or_zero(&*self.incoming, &name);
                self.handle_io(self.incoming.remove(&name))?;
                freed_orphans = freed_orphans.saturating_add(len);
            }
        }
        if let Some(ref mut lease) = self.room_lease {
            lease.record_freed(freed_orphans);
        }
        if !already_staged {
            self.handle_io(self.incoming.rename(SEAL_PART_NAME, SEAL_STAGED_NAME))?;
            self.handle_io(self.incoming.sync())?;
        }
        self.commit_progress(next)
    }

    fn reject_seal(&mut self, reason: String) -> Result<usize, ReceiverError> {
        let mut next = self.progress.clone();
        next.seal_len = 0;
        next.seal_received = 0;
        next.seal_verified = false;
        next.next_offset = 0;
        next.bad_files_rejected = next.bad_files_rejected.saturating_add(1);
        self.commit_progress(next.clone())?;
        self.note_verification_failure("the seal");
        let mut removed = false;
        let mut freed = 0u64;
        for name in [SEAL_PART_NAME, SEAL_STAGED_NAME] {
            if self.handle_io(self.incoming.exists(name))? {
                let len = stream_file_len_or_zero(&*self.incoming, name);
                self.handle_io(self.incoming.remove(name))?;
                freed = freed.saturating_add(len);
                removed = true;
            }
        }
        if removed {
            self.handle_io(self.incoming.sync())?;
        }
        let _ = self.adjust_room_with_freed(freed, &next);
        Err(ReceiverError::UntrustedCheckpoint {
            what: "seal",
            retry_offset: 0,
            reason,
        })
    }

    fn feed_intent(&mut self, data: &[u8]) -> Result<(usize, u64), ReceiverError> {
        let seal_len = self.progress.seal_len;
        let already = self.progress.intent_received;
        let mut intent_len = self.progress.intent_len;

        let already_staged = already > 0
            && !self.handle_io(self.incoming.exists(INTENT_PART_NAME))?
            && self.handle_io(self.incoming.exists(INTENT_STAGED_NAME))?;

        let (take, new_recv) = if already_staged {
            let inf = self.handle_io(self.incoming.open(INTENT_STAGED_NAME))?;
            let ilen = self.handle_io(inf.len())?;
            drop(inf);
            if ilen == 0 || ilen > MAX_CHECKPOINT_FILE_BYTES {
                return self.reject_intent(format!("staged intent length {ilen} out of bounds"));
            }
            intent_len = ilen;
            let take = ilen.saturating_sub(already).min(data.len() as u64) as usize;
            (take, ilen)
        } else {
            let cap_u64 = if intent_len == 0 {
                (FILE_HEADER as u64).saturating_sub(already)
            } else {
                intent_len.saturating_sub(already)
            };
            let take = cap_u64.min(data.len() as u64) as usize;
            self.append_part(INTENT_PART_NAME, already, &data[..take])?;
            let new_recv = already.saturating_add(take as u64);

            if intent_len == 0 && new_recv == FILE_HEADER as u64 {
                let hdr = self.handle_io(read_bounded(
                    &*self.incoming,
                    INTENT_PART_NAME,
                    FILE_HEADER as u64,
                    self.cfg.reads,
                ))?;
                match parse_zrss_header_len(&hdr) {
                    Ok((_, flen))
                        if seal_len
                            .checked_add(flen)
                            .is_some_and(|e| e <= self.progress.announced_total) =>
                    {
                        intent_len = flen;
                    }
                    Ok((_, flen)) => {
                        return self.reject_intent(format!(
                            "intent length {flen} exceeds announced total {}",
                            self.progress.announced_total
                        ));
                    }
                    Err(why) => return self.reject_intent(why),
                }
            }
            (take, new_recv)
        };

        if already_staged || (intent_len > 0 && new_recv == intent_len) {
            let source_name = if already_staged {
                INTENT_STAGED_NAME
            } else {
                INTENT_PART_NAME
            };
            let raw = self.handle_io(read_bounded(
                &*self.incoming,
                source_name,
                intent_len,
                self.cfg.reads,
            ))?;
            let (pos, payload) = match listing::read_file(&raw) {
                Ok(v) => v,
                Err(e) => return self.reject_intent(e.to_string()),
            };
            let intent = match Intent::decode(payload) {
                Ok(i) => i,
                Err(e) => return self.reject_intent(e.to_string()),
            };
            let Some(ref seal) = self.seal else {
                return self.reject_intent("missing verified seal".into());
            };
            if intent.boundary != seal.boundary
                || intent.position != pos
                || intent.position != seal.position
            {
                return self.reject_intent("intent boundary or position differs from seal".into());
            }
            if let Err(e) = intent.settings.compare(&seal.settings) {
                return self.reject_intent(format!("intent settings differ from seal: {e}"));
            }
            let layout =
                match StreamLayout::from_seal_and_intent(seal_len, intent_len, seal, &intent) {
                    Ok(l) => l,
                    Err(e) => return self.reject_intent(e.to_string()),
                };
            if layout.total != self.progress.announced_total {
                return self.reject_intent(format!(
                    "computed stream total {} differs from announced total {}",
                    layout.total, self.progress.announced_total
                ));
            }

            if !already_staged {
                self.handle_io(self.incoming.rename(INTENT_PART_NAME, INTENT_STAGED_NAME))?;
                self.handle_io(self.incoming.sync())?;
            }

            let mut next = self.progress.clone();
            next.intent_len = intent_len;
            next.intent_received = intent_len;
            next.intent_verified = true;
            next.bytes_received = next.bytes_received.saturating_add(take as u64);
            let (next_off, skipped) = compute_next_run_offset(&layout, &next);
            next.next_offset = next_off;

            // Persist progress before publishing in-memory `intent`/`layout` or lowering room.
            self.commit_progress(next.clone())?;
            self.intent = Some(intent);
            self.layout = Some(layout);
            self.adjust_room_to_remaining(&next)?;
            Ok((take, skipped))
        } else {
            let mut next = self.progress.clone();
            next.intent_len = intent_len;
            next.intent_received = new_recv;
            next.next_offset = seal_len.saturating_add(new_recv);
            next.bytes_received = next.bytes_received.saturating_add(take as u64);
            self.commit_progress(next.clone())?;
            self.adjust_room_to_remaining(&next)?;
            Ok((take, 0))
        }
    }

    fn reject_intent(&mut self, reason: String) -> Result<(usize, u64), ReceiverError> {
        let retry_offset = self.progress.seal_len;
        let mut next = self.progress.clone();
        next.intent_len = 0;
        next.intent_received = 0;
        next.intent_verified = false;
        next.next_offset = retry_offset;
        next.bad_files_rejected = next.bad_files_rejected.saturating_add(1);
        self.commit_progress(next.clone())?;
        self.note_verification_failure("the intent");
        let mut removed = false;
        let mut freed = 0u64;
        for name in [INTENT_PART_NAME, INTENT_STAGED_NAME] {
            if self.handle_io(self.incoming.exists(name))? {
                let len = stream_file_len_or_zero(&*self.incoming, name);
                self.handle_io(self.incoming.remove(name))?;
                freed = freed.saturating_add(len);
                removed = true;
            }
        }
        if removed {
            self.handle_io(self.incoming.sync())?;
        }
        let _ = self.adjust_room_with_freed(freed, &next);
        Err(ReceiverError::UntrustedCheckpoint {
            what: "intent",
            retry_offset,
            reason,
        })
    }

    fn feed_run(&mut self, cur_offset: u64, data: &[u8]) -> Result<(usize, u64), ReceiverError> {
        let (seg_offset, sf) = {
            let Some(ref layout) = self.layout else {
                return Err(ReceiverError::Invalid("missing verified stream layout"));
            };
            let Some((_, seg)) = layout.segment_at(cur_offset) else {
                return Err(ReceiverError::ChunkOutOfBounds {
                    offset: cur_offset,
                    len: data.len(),
                    total: layout.total,
                });
            };
            let Some(sf) = seg.as_run() else {
                return Err(ReceiverError::UnexpectedOffset {
                    expected: self.progress.next_offset,
                    got: cur_offset,
                });
            };
            (seg.offset, *sf)
        };

        // If already held or staged, jump over it cleanly.
        if self.progress.has_verified(sf.id) {
            let mut next = self.progress.clone();
            next.partial = None;
            let (next_off, skipped) = match self.layout.as_ref() {
                Some(lo) => compute_next_run_offset(lo, &next),
                None => (cur_offset, 0),
            };
            next.next_offset = next_off;
            self.commit_progress(next)?;
            return Ok((0, skipped));
        }

        let file_off = cur_offset - seg_offset;
        let rem_file = sf.len - file_off;
        let take = rem_file.min(data.len() as u64) as usize;
        let pname = part_file_name(sf.id);
        let final_name = sf.id.file_name();
        let already_staged = file_off > 0
            && !self.handle_io(self.incoming.exists(&pname))?
            && self.handle_io(self.incoming.exists(&final_name))?;
        if !already_staged {
            self.append_part(&pname, file_off, &data[..take])?;
        }
        let new_file_off = file_off.saturating_add(take as u64);

        if already_staged || new_file_off == sf.len {
            if !already_staged {
                self.handle_io(self.incoming.rename(&pname, &final_name))?;
                self.handle_io(self.incoming.sync())?;
            }

            let settings = match self.seal.as_ref() {
                Some(s) => s.settings.clone(),
                None => return Err(ReceiverError::Invalid("missing verified seal")),
            };
            if let Err(reason) = verify_sealed_run(&*self.incoming, &sf, &settings, self.cfg.reads)
            {
                let mut next = self.progress.clone();
                next.partial = None;
                next.next_offset = seg_offset;
                next.bad_files_rejected = next.bad_files_rejected.saturating_add(1);
                self.commit_progress(next.clone())?;
                self.note_verification_failure(&final_name);
                let mut freed = 0u64;
                if self.handle_io(self.incoming.exists(&final_name))? {
                    freed = stream_file_len_or_zero(&*self.incoming, &final_name);
                    self.handle_io(self.incoming.remove(&final_name))?;
                    self.handle_io(self.incoming.sync())?;
                }
                let _ = self.adjust_room_with_freed(freed, &next);
                return Err(ReceiverError::FileVerificationFailed {
                    file: sf.id,
                    was_held: false,
                    retry_offset: seg_offset,
                    reason,
                });
            }

            let mut next = self.progress.clone();
            next.partial = None;
            next.staged_files.insert(sf.id);
            next.bytes_received = next.bytes_received.saturating_add(take as u64);
            let (next_off, skipped) = match self.layout.as_ref() {
                Some(lo) => compute_next_run_offset_from(lo, &next, seg_offset + sf.len),
                None => (seg_offset + sf.len, 0),
            };
            next.next_offset = next_off;
            self.commit_progress(next.clone())?;
            self.adjust_room_to_remaining(&next)?;
            Ok((take, skipped))
        } else {
            let mut next = self.progress.clone();
            next.partial = Some(PartialFile {
                id: sf.id,
                received: new_file_off,
            });
            next.next_offset = seg_offset.saturating_add(new_file_off);
            next.bytes_received = next.bytes_received.saturating_add(take as u64);
            self.commit_progress(next.clone())?;
            self.adjust_room_to_remaining(&next)?;
            Ok((take, 0))
        }
    }

    /// Re-verifies every file named by the seal (held and staged), promotes staged
    /// runs from `incoming/` into the live partition directory, writes the intent,
    /// and commits atomically by saving and reading back the seal.
    ///
    /// When a [`crate::disk::DiskStore`] is already open on `live_dir`, install via
    /// [`crate::disk::DiskStore::install_received`] (or
    /// `PartitionTransferDriver::install_received`) rather than calling this method
    /// directly so the open store protects active reader/export pins and reloads its
    /// in-memory levels, kept seals, and published version to the installed checkpoint.
    pub fn install(
        &mut self,
        clock: &dyn Clock,
        cleanup: InstallCleanup,
    ) -> Result<InstallOutcome, ReceiverError> {
        self.install_with_commit_gate(clock, cleanup, || Ok(()))
    }

    /// Like [`TransferReceiver::install`], protecting `extra_keep_runs` (for example
    /// live reader view and export pins on an open [`crate::disk::DiskStore`]) from
    /// [`InstallCleanup::PruneSuperseded`] unlinking.
    pub fn install_protecting(
        &mut self,
        clock: &dyn Clock,
        cleanup: InstallCleanup,
        extra_keep_runs: &BTreeSet<FileId>,
    ) -> Result<InstallOutcome, ReceiverError> {
        self.install_with_commit_gate_and_keep(clock, cleanup, extra_keep_runs, || Ok(()))
    }

    /// Like [`TransferReceiver::install`], invoking `before_seal` immediately
    /// before the atomic commit point (saving the checkpoint seal) so crash tests
    /// can observe the pre-commit state on disk.
    pub fn install_with_commit_gate(
        &mut self,
        clock: &dyn Clock,
        cleanup: InstallCleanup,
        before_seal: impl FnOnce() -> io::Result<()>,
    ) -> Result<InstallOutcome, ReceiverError> {
        let empty = BTreeSet::new();
        self.install_with_commit_gate_and_keep(clock, cleanup, &empty, before_seal)
    }

    pub(crate) fn install_with_commit_gate_and_keep(
        &mut self,
        clock: &dyn Clock,
        cleanup: InstallCleanup,
        extra_keep_runs: &BTreeSet<FileId>,
        before_seal: impl FnOnce() -> io::Result<()>,
    ) -> Result<InstallOutcome, ReceiverError> {
        self.check_alive()?;
        if !self.is_ready_to_install() {
            return Err(ReceiverError::Incomplete {
                next_offset: self.progress.next_offset,
                total: self.progress.announced_total,
            });
        }
        let (seal, intent, layout) =
            match (self.seal.clone(), self.intent.clone(), self.layout.clone()) {
                (Some(s), Some(i), Some(l)) => (s, i, l),
                _ => {
                    return Err(ReceiverError::Incomplete {
                        next_offset: self.progress.next_offset,
                        total: self.progress.announced_total,
                    });
                }
            };

        let start_ns = clock.now();
        let mut verified_bytes = 0u64;
        let mut verified_in_live: BTreeSet<FileId> = BTreeSet::new();

        // 1. Second full verification pass over EVERY file the seal lists (held or staged).
        for seg in layout.run_segments() {
            let Some(sf) = seg.as_run() else {
                continue;
            };
            let rname = sf.id.file_name();
            let in_live = self.live_dir.exists(&rname).unwrap_or(false);
            let is_live_held = self.progress.held_files.contains(&sf.id)
                && (in_live || !self.progress.staged_files.contains(&sf.id));
            if is_live_held {
                match verify_sealed_run(&*self.live_dir, sf, &seal.settings, self.cfg.reads) {
                    Ok(read) => {
                        verified_bytes = verified_bytes.saturating_add(read);
                        verified_in_live.insert(sf.id);
                    }
                    Err(reason) => {
                        // After a mid-install crash, if an intact verified copy still sits in
                        // `incoming/`, fall back to promoting it rather than flagging corruption.
                        if self.progress.staged_files.contains(&sf.id)
                            && self.incoming.exists(&rname).unwrap_or(false)
                            && let Ok(read) = verify_sealed_run(
                                &*self.incoming,
                                sf,
                                &seal.settings,
                                self.cfg.reads,
                            )
                        {
                            verified_bytes = verified_bytes.saturating_add(read);
                            continue;
                        }
                        let mut next = self.progress.clone();
                        next.held_files.remove(&sf.id);
                        next.staged_files.remove(&sf.id);
                        next.held_check_failed = true;
                        next.next_offset = seg.offset;
                        next.bad_files_rejected = next.bad_files_rejected.saturating_add(1);
                        self.commit_progress(next.clone())?;
                        self.note_verification_failure(&rname);
                        self.adjust_room_to_remaining(&next)?;
                        return Err(ReceiverError::FileVerificationFailed {
                            file: sf.id,
                            was_held: true,
                            retry_offset: seg.offset,
                            reason,
                        });
                    }
                }
            } else {
                match verify_sealed_run(&*self.incoming, sf, &seal.settings, self.cfg.reads) {
                    Ok(read) => verified_bytes = verified_bytes.saturating_add(read),
                    Err(reason) => {
                        let mut next = self.progress.clone();
                        next.staged_files.remove(&sf.id);
                        next.next_offset = seg.offset;
                        next.bad_files_rejected = next.bad_files_rejected.saturating_add(1);
                        self.commit_progress(next.clone())?;
                        self.note_verification_failure(&rname);
                        let mut freed = 0u64;
                        if self.handle_io(self.incoming.exists(&rname))? {
                            freed = stream_file_len_or_zero(&*self.incoming, &rname);
                            self.handle_io(self.incoming.remove(&rname))?;
                            self.handle_io(self.incoming.sync())?;
                        }
                        self.adjust_room_with_freed(freed, &next)?;
                        return Err(ReceiverError::FileVerificationFailed {
                            file: sf.id,
                            was_held: false,
                            retry_offset: seg.offset,
                            reason,
                        });
                    }
                }
            }
        }

        // 2. Pin ALL target files in `progress.note` before promoting any file into `live_dir`
        //    so a crash between promotion and saving the seal keeps every moved file.
        let mut installing_note = self.progress.clone();
        installing_note.installing = true;
        for sf in &seal.files {
            installing_note.held_files.insert(sf.id);
        }
        self.commit_progress(installing_note)?;

        // 3. Promote every staged run file not already verified in `live_dir` during Step 1.
        let mut files_reused = 0usize;
        let mut files_promoted = 0usize;
        let mut renamed_runs_from_incoming = false;
        let mut freed_bytes = 0u64;
        for sf in &seal.files {
            if verified_in_live.contains(&sf.id) {
                files_reused += 1;
                continue;
            }
            let name = sf.id.file_name();
            if self.promote_staged_run(&name, sf.len, &mut freed_bytes)? {
                renamed_runs_from_incoming = true;
            }
            files_promoted += 1;
        }
        if files_promoted > 0 {
            self.handle_io(self.live_dir.sync())?;
            if renamed_runs_from_incoming {
                self.handle_io(self.incoming.sync())?;
            }
        }

        // 4. Promote or write the companion intent atomically with read-back.
        self.promote_or_write_intent(&intent, &mut freed_bytes)?;

        // Test hook right before the atomic commit point (saving the seal).
        self.handle_io(before_seal())?;

        // 5. COMMIT POINT: promote or write and read back the checkpoint seal atomically.
        let (seal_name, seal_hash) = self.promote_or_write_seal(&seal, &mut freed_bytes)?;

        // 6. Clean up `incoming/` staging files and progress note.
        let inc_names = self.handle_io(self.incoming.list())?;
        let mut inc_removed = false;
        for name in inc_names {
            match self.incoming.remove(&name) {
                Ok(()) => inc_removed = true,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return self.handle_io(Err(e)),
            }
        }
        if inc_removed {
            self.handle_io(self.incoming.sync())?;
        }

        // 7. Optionally remove superseded seals/intents (synced first!) before obsolete runs.
        let mut removed_runs = Vec::new();
        if cleanup == InstallCleanup::PruneSuperseded {
            let live_names = self.handle_io(self.live_dir.list())?;
            let mut keep_runs: BTreeSet<FileId> = seal.files.iter().map(|f| f.id).collect();
            keep_runs.extend(extra_keep_runs.iter().copied());
            let mut keep_boundaries: BTreeSet<u64> = BTreeSet::new();
            keep_boundaries.insert(seal.boundary);
            if let Some(ref reg) = self.cfg.pin_registry {
                reg.extend_pinned_excluding(self.pin_lease, &mut keep_runs, &mut keep_boundaries);
            }
            let mut removed_cp = false;
            for name in &live_names {
                let old_seal =
                    parse_seal_file_name(name).is_some_and(|b| !keep_boundaries.contains(&b));
                let old_intent =
                    parse_intent_file_name(name).is_some_and(|b| !keep_boundaries.contains(&b));
                if (old_seal || old_intent) && self.handle_io(self.live_dir.exists(name))? {
                    let len = stream_file_len_or_zero(&*self.live_dir, name);
                    self.handle_io(self.live_dir.remove(name))?;
                    freed_bytes = freed_bytes.saturating_add(len);
                    removed_cp = true;
                }
            }
            if removed_cp {
                self.handle_io(self.live_dir.sync())?;
            }
            for name in &live_names {
                if let Some(id) = FileId::parse_file_name(name)
                    && !keep_runs.contains(&id)
                    && self.handle_io(self.live_dir.exists(name))?
                {
                    let len = stream_file_len_or_zero(&*self.live_dir, name);
                    self.handle_io(self.live_dir.remove(name))?;
                    freed_bytes = freed_bytes.saturating_add(len);
                    removed_runs.push(id);
                }
            }
            if !removed_runs.is_empty() {
                removed_runs.sort_unstable();
                self.handle_io(self.live_dir.sync())?;
            }
        }

        // 8. Credit any superseded/replaced bytes and release reservation and pin lease.
        if let Some(ref mut lease) = self.room_lease {
            lease.finish_with_freed(freed_bytes);
        }
        if let Some(lid) = self.pin_lease.take()
            && let Some(ref reg) = self.cfg.pin_registry
        {
            reg.release_lease(lid);
        }

        let install_duration_ns = clock.now().saturating_sub(start_ns);
        let measured_install_rate_bps = if install_duration_ns > 0 && verified_bytes > 0 {
            Some(floor_rate_for_budget(verified_bytes, install_duration_ns).max(1))
        } else {
            None
        };

        Ok(InstallOutcome {
            boundary: seal.boundary,
            position: seal.position,
            seal_hash,
            seal_name,
            small: intent.small,
            files_reused,
            files_promoted,
            removed_runs,
            install_duration_ns,
            measured_install_rate_bps,
        })
    }

    /// Moves a verified run file from `incoming/<name>` into `live_dir/<name>`
    /// via [`Dir::rename_from_subdir`] when supported, falling back to streaming
    /// `live_dir/<name>.xfer.tmp` in bounded 1 MiB chunks with read-back check,
    /// rename, sync, and immediate staged unlink when cross-directory rename is
    /// unsupported.
    fn promote_staged_run(
        &mut self,
        name: &str,
        expected_len: u64,
        freed_bytes: &mut u64,
    ) -> Result<bool, ReceiverError> {
        let replaced = stream_file_len_or_zero(&*self.live_dir, name);
        match self
            .live_dir
            .rename_from_subdir(INCOMING_SUBDIR, name, name)
        {
            Ok(()) => {
                *freed_bytes = freed_bytes.saturating_add(replaced);
                return Ok(true);
            }
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
            Err(e) => return self.handle_io(Err(e)),
        }

        let temp = format!("{name}{PROMOTE_TEMP_SUFFIX}");
        if self.handle_io(self.live_dir.exists(&temp))? {
            self.handle_io(self.live_dir.remove(&temp))?;
        }
        let src = self.handle_io(self.incoming.open(name))?;
        let mut dst = self.handle_io(self.live_dir.create(&temp))?;
        let buf_len = expected_len.clamp(1, TRANSFER_CHUNK_BYTES as u64) as usize;
        let mut buf = vec![0u8; buf_len];
        let mut off = 0u64;
        while off < expected_len {
            let take = ((expected_len - off).min(buf.len() as u64)) as usize;
            self.handle_io(run::read_exact(
                &*src,
                off,
                &mut buf[..take],
                self.cfg.reads,
            ))?;
            self.handle_io(dst.write_at(off, &buf[..take]))?;
            off = off.saturating_add(take as u64);
        }
        self.handle_io(dst.sync())?;
        drop(dst);

        // Read back the destination file in bounded chunks to confirm durable device equality.
        let check_dst = self.handle_io(self.live_dir.open(&temp))?;
        let dst_len = self.handle_io(check_dst.len())?;
        if dst_len != expected_len {
            let err = io::Error::new(
                io::ErrorKind::InvalidData,
                format!("promoted {name} length {dst_len} differs from expected {expected_len}"),
            );
            return self.handle_io(Err(err));
        }
        let mut back = vec![0u8; buf.len()];
        let mut check_off = 0u64;
        while check_off < expected_len {
            let take = ((expected_len - check_off).min(buf.len() as u64)) as usize;
            self.handle_io(run::read_exact(
                &*src,
                check_off,
                &mut buf[..take],
                self.cfg.reads,
            ))?;
            self.handle_io(run::read_exact(
                &*check_dst,
                check_off,
                &mut back[..take],
                self.cfg.reads,
            ))?;
            if buf[..take] != back[..take] {
                let err = io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("promoted {name} read-back bytes differ at offset {check_off}"),
                );
                return self.handle_io(Err(err));
            }
            check_off = check_off.saturating_add(take as u64);
        }
        drop(check_dst);
        drop(src);

        self.handle_io(self.live_dir.rename(&temp, name))?;
        self.handle_io(self.live_dir.sync())?;
        if self.handle_io(self.incoming.exists(name))? {
            self.handle_io(self.incoming.remove(name))?;
            self.handle_io(self.incoming.sync())?;
        }
        *freed_bytes = freed_bytes.saturating_add(replaced);
        Ok(false)
    }

    fn promote_or_write_intent(
        &mut self,
        intent: &Intent,
        freed_bytes: &mut u64,
    ) -> Result<(), ReceiverError> {
        let target = intent_file_name(intent.boundary);
        if self.handle_io(self.incoming.exists(INTENT_STAGED_NAME))? {
            let replaced = stream_file_len_or_zero(&*self.live_dir, &target);
            match self
                .live_dir
                .rename_from_subdir(INCOMING_SUBDIR, INTENT_STAGED_NAME, &target)
            {
                Ok(()) => {
                    self.handle_io(self.live_dir.sync())?;
                    self.handle_io(self.incoming.sync())?;
                    let loaded =
                        checkpoint::read_intent(&*self.live_dir, intent.boundary, self.cfg.reads)
                            .map_err(|e| self.handle_cp_err(e))?;
                    if loaded != *intent {
                        return Err(self.handle_cp_err(CheckpointError::ReadBack {
                            name: target,
                            reason: "promoted intent payload differs from verified intent".into(),
                        }));
                    }
                    *freed_bytes = freed_bytes.saturating_add(replaced);
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
                Err(e) => return self.handle_io(Err(e)),
            }
        } else if self.handle_io(self.live_dir.exists(&target))?
            && let Ok(loaded) =
                checkpoint::read_intent(&*self.live_dir, intent.boundary, self.cfg.reads)
            && loaded == *intent
        {
            return Ok(());
        }
        let replaced = stream_file_len_or_zero(&*self.live_dir, &target);
        let _ = checkpoint::write_intent(&*self.live_dir, intent, self.cfg.reads)
            .map_err(|e| self.handle_cp_err(e))?;
        *freed_bytes = freed_bytes.saturating_add(replaced);
        Ok(())
    }

    fn promote_or_write_seal(
        &mut self,
        seal: &Seal,
        freed_bytes: &mut u64,
    ) -> Result<(String, [u8; SEAL_HASH_LEN]), ReceiverError> {
        let target = seal_file_name(seal.boundary);
        if self.handle_io(self.incoming.exists(SEAL_STAGED_NAME))? {
            let replaced = stream_file_len_or_zero(&*self.live_dir, &target);
            match self
                .live_dir
                .rename_from_subdir(INCOMING_SUBDIR, SEAL_STAGED_NAME, &target)
            {
                Ok(()) => {
                    self.handle_io(self.live_dir.sync())?;
                    self.handle_io(self.incoming.sync())?;
                    let (loaded, hash) =
                        checkpoint::read_seal(&*self.live_dir, seal.boundary, self.cfg.reads)
                            .map_err(|e| self.handle_cp_err(e))?;
                    if loaded != *seal || hash != self.progress.seal_hash {
                        return Err(self.handle_cp_err(CheckpointError::ReadBack {
                            name: target,
                            reason: "promoted seal payload or hash differs from verified seal"
                                .into(),
                        }));
                    }
                    *freed_bytes = freed_bytes.saturating_add(replaced);
                    return Ok((target, hash));
                }
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
                Err(e) => return self.handle_io(Err(e)),
            }
        }
        let replaced = stream_file_len_or_zero(&*self.live_dir, &target);
        let out = checkpoint::write_seal(&*self.live_dir, seal, self.cfg.reads)
            .map_err(|e| self.handle_cp_err(e))?;
        *freed_bytes = freed_bytes.saturating_add(replaced);
        Ok(out)
    }

    /// Cancels the transfer, removes all staged files and the progress note from
    /// `incoming/`, removes any leftover transfer-owned `<run>.xfer.tmp` promotion
    /// temporaries in `live_dir` (leaving concurrent scrub `.tmp` files untouched),
    /// syncs the touched directories, and releases room and pin leases.
    pub fn cancel(mut self) -> Result<(), ReceiverError> {
        self.check_not_halted()?;
        let names = self.handle_io(self.incoming.list())?;
        let mut removed = false;
        let mut freed_bytes = 0u64;
        for name in names {
            let len = stream_file_len_or_zero(&*self.incoming, &name);
            match self.incoming.remove(&name) {
                Ok(()) => {
                    removed = true;
                    freed_bytes = freed_bytes.saturating_add(len);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return self.handle_io(Err(e)),
            }
        }
        if removed {
            self.handle_io(self.incoming.sync())?;
        }
        let live_names = self.handle_io(self.live_dir.list())?;
        let mut live_removed = false;
        for name in live_names {
            if name
                .strip_suffix(PROMOTE_TEMP_SUFFIX)
                .and_then(FileId::parse_file_name)
                .is_some()
            {
                match self.live_dir.remove(&name) {
                    Ok(()) => live_removed = true,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return self.handle_io(Err(e)),
                }
            }
        }
        if live_removed {
            self.handle_io(self.live_dir.sync())?;
        }
        if let Some(ref mut lease) = self.room_lease {
            lease.finish_with_freed(freed_bytes);
        }
        if let Some(lid) = self.pin_lease.take()
            && let Some(ref reg) = self.cfg.pin_registry
        {
            reg.release_lease(lid);
        }
        Ok(())
    }
}

impl Drop for TransferReceiver {
    fn drop(&mut self) {
        if let Some(lid) = self.pin_lease.take()
            && let Some(ref reg) = self.cfg.pin_registry
        {
            reg.release_lease(lid);
        }
        // `room_lease` releases automatically in its own Drop; `incoming/` files stay
        // intact on disk so the transfer can resume after a restart.
    }
}

fn classify_init_io(err: io::Error) -> ReceiverError {
    if err.kind() == io::ErrorKind::StorageFull {
        ReceiverError::StorageFull(err)
    } else {
        ReceiverError::FatalIo(err)
    }
}

fn probe_rename_from_incoming(live_dir: &dyn Dir) -> bool {
    !matches!(
        live_dir.rename_from_subdir(INCOMING_SUBDIR, ".zr-probe-absent", ".zr-probe-absent"),
        Err(ref e) if e.kind() == io::ErrorKind::Unsupported
    )
}

fn is_accounted_transfer_file(name: &str) -> bool {
    name == SEAL_PART_NAME
        || name == SEAL_STAGED_NAME
        || name == INTENT_PART_NAME
        || name == INTENT_STAGED_NAME
        || FileId::parse_file_name(name).is_some()
        || name
            .strip_suffix(".part")
            .and_then(FileId::parse_file_name)
            .is_some()
        || parse_seal_file_name(name).is_some()
        || parse_intent_file_name(name).is_some()
}

fn stream_file_len_or_zero(dir: &dyn Dir, name: &str) -> u64 {
    if !is_accounted_transfer_file(name) {
        return 0;
    }
    if !dir.exists(name).unwrap_or(false) {
        return 0;
    }
    dir.open(name).and_then(|f| f.len()).unwrap_or(0)
}

fn reconcile_part_file(dir: &dyn Dir, name: &str, expected: u64) -> io::Result<(u64, u64)> {
    if !dir.exists(name)? {
        return Ok((0, 0));
    }
    let mut file = dir.open(name)?;
    let len = file.len()?;
    if len < expected {
        drop(file);
        dir.remove(name)?;
        dir.sync()?;
        return Ok((0, len));
    }
    if len > expected {
        file.set_len(expected)?;
        file.sync()?;
        return Ok((expected, len - expected));
    }
    Ok((expected, 0))
}

fn compute_next_run_offset(layout: &StreamLayout, progress: &TransferProgress) -> (u64, u64) {
    compute_next_run_offset_from(layout, progress, layout.runs_start())
}

fn compute_next_run_offset_from(
    layout: &StreamLayout,
    progress: &TransferProgress,
    from: u64,
) -> (u64, u64) {
    let mut skipped = 0u64;
    for seg in layout.run_segments() {
        let Some(sf) = seg.as_run() else {
            continue;
        };
        if progress.has_verified(sf.id) {
            if seg.offset >= from {
                skipped = skipped.saturating_add(sf.len);
            }
            continue;
        }
        if let Some(p) = progress.partial
            && p.id == sf.id
            && p.received < sf.len
        {
            return (seg.offset.saturating_add(p.received), skipped);
        }
        return (seg.offset, skipped);
    }
    (layout.total, skipped)
}

fn compute_required_reservation(
    progress: &TransferProgress,
    seal: Option<&Seal>,
    can_rename_from_incoming: bool,
    allow_seal_probe_before_reserve: bool,
    effective_seal_probe_bytes: u64,
) -> u64 {
    let remaining_receive = compute_remaining_unheld_bytes(progress, seal);
    if !progress.seal_verified && allow_seal_probe_before_reserve {
        let target = if progress.seal_len > 0 {
            progress.seal_len
        } else {
            effective_seal_probe_bytes
        };
        return target
            .saturating_sub(progress.seal_received)
            .min(remaining_receive);
    }
    if can_rename_from_incoming {
        return remaining_receive;
    }
    let install_copy_budget = compute_install_copy_budget(progress, seal);
    remaining_receive.saturating_add(install_copy_budget)
}

fn compute_install_copy_budget(progress: &TransferProgress, seal: Option<&Seal>) -> u64 {
    let Some(seal) = seal else {
        return 0;
    };
    let runs_sum: u64 = seal
        .files
        .iter()
        .map(|f| f.len)
        .fold(0u64, u64::saturating_add);
    let intent_len = if progress.intent_len > 0 {
        progress.intent_len
    } else {
        progress
            .announced_total
            .saturating_sub(progress.seal_len)
            .saturating_sub(runs_sum)
    };
    let meta_copy_bytes = progress.seal_len.saturating_add(intent_len);
    let max_copy_run = seal
        .files
        .iter()
        .filter(|sf| {
            progress.staged_files.contains(&sf.id) || !progress.held_files.contains(&sf.id)
        })
        .map(|sf| sf.len)
        .max()
        .unwrap_or(0);
    max_copy_run.max(meta_copy_bytes)
}

fn compute_remaining_unheld_bytes(progress: &TransferProgress, seal: Option<&Seal>) -> u64 {
    let Some(seal) = seal else {
        return progress
            .announced_total
            .saturating_sub(progress.next_offset);
    };
    let mut rem = 0u64;
    if !progress.intent_verified {
        let intent_rem = if progress.intent_len > 0 {
            progress.intent_len.saturating_sub(progress.intent_received)
        } else {
            let runs_sum: u64 = seal
                .files
                .iter()
                .map(|f| f.len)
                .fold(0u64, u64::saturating_add);
            progress
                .announced_total
                .saturating_sub(progress.seal_len)
                .saturating_sub(runs_sum)
                .saturating_sub(progress.intent_received)
        };
        rem = rem.saturating_add(intent_rem);
    }
    for sf in &seal.files {
        if progress.has_verified(sf.id) {
            continue;
        }
        let done = progress
            .partial
            .filter(|p| p.id == sf.id)
            .map_or(0, |p| p.received.min(sf.len));
        rem = rem.saturating_add(sf.len.saturating_sub(done));
    }
    rem
}

// ---------------------------------------------------------------------------
// CL5 64-seal history comparison
// ---------------------------------------------------------------------------

/// Peer store position report matching the 49-byte little-endian `StorePosition`
/// wire payload carried in peer protocol version 2 `PrepareOk` messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorePositionReport {
    /// Log position of the newest record the replica's standby has applied.
    pub applied: u64,
    /// Number of boundaries past `F` (the newest boundary whose run and chosen pieces installed).
    pub runs_owed: u64,
    /// Boundary number of the replica's newest sealed checkpoint (1-based; `0` with
    /// [`Self::FLAG_HAS_TABLES`] means tables present, nothing sealed yet).
    pub sealed_boundary: u64,
    /// Log position at which `sealed_boundary` closed.
    pub sealed_position: u64,
    /// First 16 bytes of SHA-256 over the newest seal's payload.
    pub seal_hash: [u8; SEAL_HASH_LEN],
    /// Status flags (`FLAG_RECEIVING` = bit 0, `FLAG_HAS_TABLES` = bit 1; bits 2..=7 zero).
    pub flags: u8,
}

impl StorePositionReport {
    /// Exact encoded wire length in bytes (`4 * 8 + 16 + 1 = 49`).
    pub const WIRE_BYTES: usize = 49;
    /// Bit 0: replica is currently receiving a checkpoint transfer stream.
    pub const FLAG_RECEIVING: u8 = 1 << 0;
    /// Bit 1: partition carries disk-backed tables.
    pub const FLAG_HAS_TABLES: u8 = 1 << 1;
    /// Bitmask of defined flag bits.
    pub const FLAGS_MASK: u8 = Self::FLAG_RECEIVING | Self::FLAG_HAS_TABLES;

    /// All-zero report denoting a partition with no table store.
    pub const NONE: StorePositionReport = StorePositionReport {
        applied: 0,
        runs_owed: 0,
        sealed_boundary: 0,
        sealed_position: 0,
        seal_hash: [0; SEAL_HASH_LEN],
        flags: 0,
    };

    /// Whether every field is zero (no table store).
    pub const fn is_none(&self) -> bool {
        self.applied == 0
            && self.runs_owed == 0
            && self.sealed_boundary == 0
            && self.sealed_position == 0
            && self.flags == 0
            && u128::from_ne_bytes(self.seal_hash) == 0
    }

    /// Whether bit 1 (`FLAG_HAS_TABLES`) is set.
    pub const fn has_tables(&self) -> bool {
        self.flags & Self::FLAG_HAS_TABLES != 0
    }

    /// Whether bit 0 (`FLAG_RECEIVING`) is set.
    pub const fn is_receiving(&self) -> bool {
        self.flags & Self::FLAG_RECEIVING != 0
    }

    /// Encodes into the canonical 49-byte little-endian layout, rejecting reserved flag bits.
    pub fn encode(&self) -> Result<[u8; Self::WIRE_BYTES], FormatError> {
        if self.flags & !Self::FLAGS_MASK != 0 {
            return Err(FormatError::Refused {
                what: "a store position report",
                why: "reserved flag bits are set",
            });
        }
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..8].copy_from_slice(&self.applied.to_le_bytes());
        out[8..16].copy_from_slice(&self.runs_owed.to_le_bytes());
        out[16..24].copy_from_slice(&self.sealed_boundary.to_le_bytes());
        out[24..32].copy_from_slice(&self.sealed_position.to_le_bytes());
        out[32..48].copy_from_slice(&self.seal_hash);
        out[48] = self.flags;
        Ok(out)
    }

    /// Decodes from the canonical 49-byte little-endian layout, rejecting reserved flag bits.
    pub fn decode(bytes: &[u8; Self::WIRE_BYTES]) -> Result<StorePositionReport, FormatError> {
        let flags = bytes[48];
        if flags & !Self::FLAGS_MASK != 0 {
            return Err(FormatError::Damaged {
                what: "a store position report",
                why: "reserved flag bits are set",
            });
        }
        let u64_at = |at: usize| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[at..at + 8]);
            u64::from_le_bytes(raw)
        };
        let mut seal_hash = [0u8; SEAL_HASH_LEN];
        seal_hash.copy_from_slice(&bytes[32..48]);
        Ok(StorePositionReport {
            applied: u64_at(0),
            runs_owed: u64_at(8),
            sealed_boundary: u64_at(16),
            sealed_position: u64_at(24),
            seal_hash,
            flags,
        })
    }
}

/// Recorded seal-hash divergence detected between this replica and a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cl5Divergence {
    /// Reporting replica identifier.
    pub peer: u16,
    /// Checkpoint boundary number where hashes differed.
    pub boundary: u64,
    /// Log position reported by the peer for `boundary`.
    pub position: u64,
    /// Local 16-byte seal hash prefix.
    pub local: [u8; SEAL_HASH_LEN],
    /// Peer-reported 16-byte seal hash prefix.
    pub remote: [u8; SEAL_HASH_LEN],
}

/// Outcome of comparing one peer [`StorePositionReport`] against [`Cl5Comparator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cl5Outcome {
    /// Peer report did not set `FLAG_HAS_TABLES` (not counted, not compared).
    NoTables,
    /// Peer has tables but has not sealed boundary 1 yet (`sealed_boundary == 0`).
    NothingSealedYet,
    /// Peer's seal hash matched this replica's seal for the same boundary.
    Match {
        /// Matched checkpoint boundary.
        boundary: u64,
    },
    /// Peer's seal hash differed from this replica's seal at the same boundary.
    Mismatch(Cl5Divergence),
    /// Peer reported a boundary ahead of our newest local seal; buffered (up to 4
    /// per peer) for comparison once we seal that boundary.
    PendingLocalSeal {
        /// Boundary waiting to be sealed locally.
        boundary: u64,
    },
    /// Peer's reported boundary fell outside the 64-seal history ring (counted as
    /// uncompared, never as a mismatch).
    Uncompared {
        /// Reporting replica identifier.
        peer: u16,
        /// Boundary outside the local 64-seal ring.
        boundary: u64,
    },
}

/// Compares peer [`StorePositionReport`]s against this partition's last 64 local
/// seals ([`SealRing`]), buffering up to [`CL5_REPORT_HISTORY_PER_PEER`] (4)
/// ahead-of-local reports per peer until the local store seals those boundaries.
#[derive(Clone, Debug, Default)]
pub struct Cl5Comparator {
    ring: SealRing,
    latest_local_boundary: u64,
    pending_by_peer: BTreeMap<u16, VecDeque<StorePositionReport>>,
    uncompared_by_peer: BTreeMap<u16, u64>,
    divergences: Vec<Cl5Divergence>,
}

impl Cl5Comparator {
    /// Creates an empty comparator.
    pub fn new() -> Cl5Comparator {
        Cl5Comparator::default()
    }

    /// Creates a comparator initialized from an existing [`SealRing`] and newest
    /// local sealed boundary.
    pub fn from_ring(ring: SealRing, latest_local_boundary: u64) -> Cl5Comparator {
        Cl5Comparator {
            ring,
            latest_local_boundary,
            pending_by_peer: BTreeMap::new(),
            uncompared_by_peer: BTreeMap::new(),
            divergences: Vec::new(),
        }
    }

    /// Records a newly sealed local `(boundary, seal_hash)` into the 64-seal ring
    /// and immediately compares any buffered peer reports at or below `boundary`.
    pub fn record_local_seal(
        &mut self,
        boundary: u64,
        seal_hash: [u8; SEAL_HASH_LEN],
    ) -> Vec<(u16, Cl5Outcome)> {
        self.ring.record(boundary, seal_hash);
        if boundary > self.latest_local_boundary {
            self.latest_local_boundary = boundary;
        }
        let mut resolved = Vec::new();
        let peers: Vec<u16> = self.pending_by_peer.keys().copied().collect();
        for peer in peers {
            let mut still_pending = VecDeque::new();
            let reports = self.pending_by_peer.remove(&peer).unwrap_or_default();
            for rep in reports {
                if rep.sealed_boundary <= self.latest_local_boundary {
                    let out = self.compare_now(peer, rep);
                    resolved.push((peer, out));
                } else {
                    still_pending.push_back(rep);
                }
            }
            if !still_pending.is_empty() {
                self.pending_by_peer.insert(peer, still_pending);
            }
        }
        resolved
    }

    /// Evaluates an incoming `report` from `peer`.
    pub fn observe_peer(&mut self, peer: u16, report: StorePositionReport) -> Cl5Outcome {
        if !report.has_tables() {
            return Cl5Outcome::NoTables;
        }
        if report.sealed_boundary == 0 {
            return Cl5Outcome::NothingSealedYet;
        }
        if report.sealed_boundary > self.latest_local_boundary {
            let q = self.pending_by_peer.entry(peer).or_default();
            if let Some(existing) = q
                .iter_mut()
                .find(|r| r.sealed_boundary == report.sealed_boundary)
            {
                *existing = report;
            } else {
                if q.len() == CL5_REPORT_HISTORY_PER_PEER {
                    q.pop_front();
                }
                q.push_back(report);
            }
            return Cl5Outcome::PendingLocalSeal {
                boundary: report.sealed_boundary,
            };
        }
        self.compare_now(peer, report)
    }

    fn compare_now(&mut self, peer: u16, report: StorePositionReport) -> Cl5Outcome {
        match self.ring.compare(report.sealed_boundary, report.seal_hash) {
            SealCompare::Match => Cl5Outcome::Match {
                boundary: report.sealed_boundary,
            },
            SealCompare::Mismatch { local, remote } => {
                let div = Cl5Divergence {
                    peer,
                    boundary: report.sealed_boundary,
                    position: report.sealed_position,
                    local,
                    remote,
                };
                let already_recorded = self.divergences.iter().any(|d| {
                    d.peer == div.peer
                        && d.boundary == div.boundary
                        && d.local == div.local
                        && d.remote == div.remote
                });
                if !already_recorded {
                    if self.divergences.len() == CL5_MAX_DIVERGENCES {
                        self.divergences.remove(0);
                    }
                    self.divergences.push(div);
                }
                Cl5Outcome::Mismatch(div)
            }
            SealCompare::Uncompared => {
                let entry = self.uncompared_by_peer.entry(peer).or_insert(0);
                *entry = entry.saturating_add(1);
                Cl5Outcome::Uncompared {
                    peer,
                    boundary: report.sealed_boundary,
                }
            }
        }
    }

    /// Underlying 64-seal hash ring.
    pub fn ring(&self) -> &SealRing {
        &self.ring
    }

    /// Distinct recorded seal divergences (deduplicated by `(peer, boundary, local, remote)`
    /// and bounded to the newest [`CL5_MAX_DIVERGENCES`] entries).
    pub fn divergences(&self) -> &[Cl5Divergence] {
        &self.divergences
    }

    /// Count of uncompared reports keyed by peer replica id.
    pub fn uncompared_by_peer(&self) -> &BTreeMap<u16, u64> {
        &self.uncompared_by_peer
    }

    /// Total uncompared reports across all peers.
    pub fn uncompared_reports(&self) -> u64 {
        self.ring.uncompared_reports()
    }

    /// Total mismatch reports across all peers.
    pub fn mismatch_reports(&self) -> u64 {
        self.ring.mismatch_reports()
    }

    /// Number of buffered ahead-of-local reports awaiting seals for `peer`.
    pub fn pending_count(&self, peer: u16) -> usize {
        self.pending_by_peer.get(&peer).map_or(0, VecDeque::len)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::footer::Counts;
    use crate::format::{Parity, TableSettings};
    use crate::listing::KnownFile;

    fn sample_settings() -> Settings {
        Settings {
            block_size: 4096,
            table_bytes: 64 << 10,
            snapshot_every: 100,
            tier_ratio: 6,
            piece_bytes: 256 << 10,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: vec![TableSettings::records(1)],
        }
    }

    #[test]
    fn rate_derivation_and_device_chunk_limits() {
        const GB: u64 = 1_000_000_000;
        const LINK_25G: u64 = 3_125_000_000;
        const LINK_100G: u64 = 12_500_000_000;

        // 1 GB/s and 2 GB/s clamp up to the 512 MiB/s floor.
        assert_eq!(derive_transfer_rate(GB, 0, LINK_25G), MIN_TRANSFER_RATE_BPS);
        assert_eq!(
            derive_transfer_rate(2 * GB, 0, LINK_25G),
            MIN_TRANSFER_RATE_BPS
        );
        // 3 GB/s -> 750 MB/s (~715 MiB/s).
        assert_eq!(derive_transfer_rate(3 * GB, 0, LINK_25G), 750_000_000);
        // 6 GB/s on 25 Gb/s -> link binds at 781.25 MB/s (~745 MiB/s).
        assert_eq!(derive_transfer_rate(6 * GB, 0, LINK_25G), 781_250_000);
        // 6 GB/s on 100 Gb/s -> device binds at 1.5 GB/s (~1,430 MiB/s).
        assert_eq!(derive_transfer_rate(6 * GB, 0, LINK_100G), 1_500_000_000);
        // Lowered rate L < B replaces B.
        assert_eq!(derive_transfer_rate(6 * GB, 3 * GB, LINK_100G), 750_000_000);
        assert_eq!(
            derive_transfer_rate(6 * GB, GB, LINK_100G),
            MIN_TRANSFER_RATE_BPS
        );

        // Device chunk limit: 1 on shared device < 2 GB/s, 4 otherwise.
        assert_eq!(device_chunk_limit(GB, true), 1);
        assert_eq!(device_chunk_limit(2 * GB - 1, true), 1);
        assert_eq!(device_chunk_limit(2 * GB, true), 4);
        assert_eq!(device_chunk_limit(6 * GB, true), 4);
        assert_eq!(device_chunk_limit(GB, false), 4);

        // Queue budget helper: max(piece, floor(rate * 250 us)).
        assert_eq!(
            device_queue_budget_bytes(6 * GB, 128 << 10, DEFAULT_TRANSFER_QUEUE_TIME_NS),
            1_500_000
        );
        assert_eq!(
            device_queue_budget_bytes(GB, 512 << 10, DEFAULT_TRANSFER_QUEUE_TIME_NS),
            512 << 10
        );
    }

    #[test]
    fn progress_note_round_trips_and_rejects_corruption() {
        let mut p = TransferProgress {
            boundary: 9,
            position: 900,
            announced_total: 25 << 30, // > 16 GiB (no fixed cap)
            seal_len: 512,
            seal_received: 512,
            seal_verified: true,
            seal_hash: [0xAB; SEAL_HASH_LEN],
            intent_len: 1024,
            intent_received: 1024,
            intent_verified: true,
            next_offset: 12 << 30,
            installing: false,
            held_check_failed: true,
            initial_held_bytes: 10 << 30,
            bytes_received: 2 << 30,
            bad_files_rejected: 1,
            partial: Some(PartialFile {
                id: FileId::new(9, 1, 2).unwrap(),
                received: 65_536,
            }),
            held_files: BTreeSet::new(),
            staged_files: BTreeSet::new(),
        };
        p.held_files.insert(FileId::new(3, 0, 0).unwrap());
        p.held_files.insert(FileId::new(5, 2, 1).unwrap());
        p.staged_files.insert(FileId::new(8, 1, 0).unwrap());

        let encoded = p.encode().unwrap();
        assert_eq!(TransferProgress::decode(&encoded).unwrap(), p);

        // Bad magic, bad version, trailing byte, and truncated buffer all fail.
        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 1;
        assert!(TransferProgress::decode(&bad_magic).is_err());

        let mut bad_ver = encoded.clone();
        bad_ver[4] = 9;
        assert!(TransferProgress::decode(&bad_ver).is_err());

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(TransferProgress::decode(&trailing).is_err());

        assert!(TransferProgress::decode(&encoded[..encoded.len() - 1]).is_err());
    }

    #[test]
    fn cl5_wire_round_trip_and_reserved_flags() {
        assert!(StorePositionReport::NONE.is_none());
        assert!(!StorePositionReport::NONE.has_tables());
        assert_eq!(StorePositionReport::NONE.encode().unwrap(), [0u8; 49]);

        let unsealed = StorePositionReport {
            applied: 42,
            runs_owed: 1,
            sealed_boundary: 0,
            sealed_position: 0,
            seal_hash: [0; 16],
            flags: StorePositionReport::FLAG_HAS_TABLES,
        };
        assert!(!unsealed.is_none());
        assert!(unsealed.has_tables());
        assert!(!unsealed.is_receiving());

        let max = StorePositionReport {
            applied: u64::MAX,
            runs_owed: u64::MAX - 1,
            sealed_boundary: 123_456,
            sealed_position: 987_654,
            seal_hash: [0x5A; 16],
            flags: StorePositionReport::FLAG_HAS_TABLES | StorePositionReport::FLAG_RECEIVING,
        };
        let wire = max.encode().unwrap();
        assert_eq!(StorePositionReport::decode(&wire).unwrap(), max);

        let mut bad = wire;
        bad[48] |= 1 << 2;
        assert!(StorePositionReport::decode(&bad).is_err());
    }

    #[test]
    fn sweep_order_wraps_around_cursor_then_walks_tiered_deepest_to_l0() {
        let settings = sample_settings();
        let valid_len = Layout::for_content(2, 4096, Parity::OneInSixteen)
            .unwrap()
            .file_len();
        let mk_id = |b, j, i| FileId::new(b, j, i).unwrap();
        let l2_a = mk_id(1, 1, 0);
        let l2_b = mk_id(1, 1, 1);
        let l2_c = mk_id(1, 1, 2);
        let l2_new = mk_id(3, 2, 0);
        let l1_x = mk_id(2, 1, 0);
        let l0_y = mk_id(3, 0, 0);

        let seal = Seal {
            settings: settings.clone(),
            boundary: 3,
            position: 300,
            files: vec![l2_a, l2_b, l2_c, l1_x, l0_y, l2_new]
                .into_iter()
                .map(|id| SealedFile {
                    id,
                    level: if id == l1_x {
                        1
                    } else if id == l0_y {
                        0
                    } else {
                        2
                    },
                    len: valid_len,
                    footer_hash: [id.index() as u8; 32],
                })
                .collect(),
        };
        let mk_known = |id, level, fk: &[u8], lk: &[u8]| KnownFile {
            id,
            level,
            len: valid_len,
            first_key: fk.to_vec(),
            last_key: lk.to_vec(),
            counts: Counts::default(),
        };
        let intent = Intent {
            settings,
            boundary: 3,
            position: 300,
            // `places[1]` is the sweep cursor into last level 2: starts inside `l2_b` (`k20..k30`).
            places: vec![Vec::new(), b"\x00\x01k25".to_vec(), Vec::new()],
            merges: Vec::new(),
            files: vec![
                mk_known(l2_a, 2, b"\x00\x01k00", b"\x00\x01k10"),
                mk_known(l2_b, 2, b"\x00\x01k20", b"\x00\x01k30"),
                mk_known(l2_c, 2, b"\x00\x01k40", b"\x00\x01k50"),
                mk_known(l1_x, 1, b"\x00\x01k05", b"\x00\x01k45"),
                mk_known(l0_y, 0, b"\x00\x01k12", b"\x00\x01k18"),
            ],
            pieces: Vec::new(),
            small: Vec::new(),
        };

        let layout = StreamLayout::from_seal_and_intent(128, 256, &seal, &intent).unwrap();
        let ids: Vec<FileId> = layout
            .run_segments()
            .iter()
            .filter_map(|s| s.as_run().map(|f| f.id))
            .collect();
        assert_eq!(ids, vec![l2_b, l2_c, l2_a, l2_new, l1_x, l0_y]);
        assert_eq!(layout.total, 128 + 256 + 6 * valid_len);

        // Hold before any run sent: blocks all sweep pieces.
        assert_eq!(layout.unsent_sweep_hold(0, None), SweepHold::all());
        // After sending `l2_b` (`k20..k30`): without `l2_new`'s footer span the hold
        // stays conservative (`SweepHold::all()`); with `l2_new` (`k11..k15`) supplied
        // it narrows to `[0, k20) U [k40, inf)`.
        let after_b = layout.find_run(l2_b).unwrap().end();
        let mut extra = BTreeMap::new();
        extra.insert(l2_new, (b"\x00\x01k11".to_vec(), b"\x00\x01k15".to_vec()));
        assert_eq!(layout.unsent_sweep_hold(after_b, None), SweepHold::all());
        assert_eq!(
            layout.unsent_sweep_hold(after_b, Some(&extra)),
            SweepHold::wrapped(b"\x00\x01k20".to_vec(), b"\x00\x01k40".to_vec())
        );
        // After sending `l2_b` and `l2_c` (`k20..k50`): with `l2_new` span known below `k20`,
        // unsent is `[k00, k20)`.
        let after_c = layout.find_run(l2_c).unwrap().end();
        assert_eq!(
            layout.unsent_sweep_hold(after_c, Some(&extra)),
            SweepHold::interval(b"\x00\x01k00".to_vec(), b"\x00\x01k20".to_vec())
        );
        // After sending all last-level runs: hold clears.
        let after_all_l2 = layout.find_run(l2_new).unwrap().end();
        assert_eq!(
            layout.unsent_sweep_hold(after_all_l2, Some(&extra)),
            SweepHold::none()
        );
    }
}
