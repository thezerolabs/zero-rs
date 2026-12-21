//! The tables of a partition across its threads, for an application that
//! declares them: the versions its standby publishes, the loads its engine
//! asks for and the loader that runs them, and the hints the edges send
//! ahead of a command.
//!
//! The partition thread takes no lock that another thread may hold for
//! long, and frees no version and no load. Versions reach it over a queue
//! from the follower thread and go back over another; loads go to the
//! partition's loader and come back over a pair of queues, and the hints
//! the engine is done with go back to the loader to be asked again.
//!
//! The loaders read the newest version from a slot behind a lock that the
//! partition thread never takes. The standby takes it with a try, and if a
//! reader holds it, publishes at its next step: it never waits on it
//! (DX28186). The slot is written before the version is queued for the
//! engine, so a loader never holds an older version than the engine's, and
//! it never moves back.
//!
//! A version is published at least every `publish_gap` while the standby
//! has changes, and at most every `publish_floor` while a reader waits for
//! a position or the engine has requests set aside (DX28204).
//!
//! The follower also publishes each version to the partition's readers
//! after the slot, and runs their housekeeping at each of its steps; while
//! a view is held it wakes for that at least every `view_check`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError, Weak, mpsc as std_mpsc,
};
use std::thread::Thread;
use std::time::{Duration, Instant};

use zr_base::{SmallBytes, mpsc, spsc};
use zr_core::{
    App, Hooks, KeyRange, Lsn, NotLoaded, PartitionId, ReadSet, StateVersion, StoreError, TableId,
    TableKind,
};
use zr_engine::{Core, Engine, EngineConfig, EngineStats, LoadJob, Member, Replica, Residency};
use zr_io::{Clock, Dir};
use zr_state::cache::BlockCache;
use zr_state::checkpoint::{parse_intent_file_name, parse_seal_file_name};
use zr_state::damage::{LoaderPool, RangeDamage};
use zr_state::disk::{DiskStoreHealth, DiskVersion, SharedCacheTracker};
use zr_state::format::Settings as StateSettings;
use zr_state::levels::{PieceOutput, PlannedPiece};
use zr_state::listing::{DamageCheck, DeviceRecord, Piece};
use zr_state::merge::{
    BoundReason, DeviceActivity, DeviceCounters, DeviceStats, MergePool, MergePoolConfig,
    default_merge_threads, default_merge_threads_max, default_merge_write_rate,
    effective_device_rate,
};
use zr_state::run::{Reads, RunError};
use zr_state::scrub::{
    CheckpointScrubOutcome, PartitionScrubTarget, RunScrubOutcome, ScrubItemOutcome, ScrubMode,
    ScrubStats, ScrubStep, Scrubber,
};
use zr_state::{
    DiskSnapshot, ExportAwareDir, FileId, ReaderSettings, Readers, TablesVersion, ViewPool,
};

use crate::config::RuntimeConfig;
use crate::events::{EventKind, EventLevel};
use crate::held::{Lease, Thread as HeldThread};
use crate::partition::panic_text;
use crate::shared::Shared;

/// Versions waiting for the partition thread. A newer one waits on the
/// follower thread while the queue is full, in place of the one before.
const VERSIONS: usize = 4;

/// Versions waiting to be dropped on the follower thread.
const RETIRED: usize = 64;

/// The hints each partition's loader holds jobs for. A hint that finds
/// none free is dropped.
const HINTS: usize = 64;

/// The hints the edges may queue for one partition's loader. One more is
/// dropped.
const HINT_QUEUE: usize = 1024;

/// How many times a loader reads a load in all while newer versions are
/// published as it reads, so that the load is stamped as high as it can be
/// (DX28204).
const READS: usize = 3;

/// How soon the follower tries again to put a version in the slot a reader
/// held, or in the partition's full queue.
const RETRY: Duration = Duration::from_micros(20);

/// How long a loader with nothing to do sleeps before it looks again. It is
/// woken when it is handed something.
const LOADER_IDLE: Duration = Duration::from_millis(50);

/// What health calls the check of the store's checkpoints against the
/// device.
pub(crate) const CHECKPOINTS: &str = "store checkpoints";

/// What health calls a partition's loader after it panicked, or once a
/// shutdown has left it running.
pub(crate) const LOADER: &str = "loader";

/// Maximum number of loader-reported damaged ranges buffered before the
/// standby drains them into [`DiskStore::handle_damage`](zr_state::DiskStore::handle_damage).
const MAX_QUEUED_DAMAGE: usize = 256;

/// Node-wide coordination for partitions sharing one store device directory
/// (`state-device`).
///
/// Serializes `BackgroundMeasure` and `write_device_record` across follower
/// threads so temporary files (`measure.tmp`, `device.tmp`) never race, tracks
/// a single monotonic `min(B, L)` so an idle partition never raises the shared
/// [`ViewPool`] above another partition's lowered `L`, and exposes a lock-free
/// flag so every partition pauses its log scrub while background measurement
/// runs.
#[derive(Clone, Copy, Debug, Default)]
struct PartitionDeviceSlot {
    flush_active: bool,
    piece_active: bool,
    read_back_active: bool,
    log_bytes: u64,
    log_since_ns: u64,
}

#[derive(Default)]
struct DeviceActivityTable {
    partitions: BTreeMap<PartitionId, PartitionDeviceSlot>,
    followers: BTreeMap<PartitionId, Thread>,
    links: BTreeMap<PartitionId, Weak<DiskTablesLink>>,
    latched_flush: bool,
    latched_piece: bool,
    latched_read_back: bool,
    latched_stream: bool,
}

pub(crate) enum StateScrubNotice {
    Repaired {
        file: FileId,
        blocks: Vec<u32>,
        bytes_written: u64,
    },
    Fatal(String),
}

pub(crate) struct DeviceStateScrub {
    pub(crate) scrubber: Scrubber,
    start_instant: Instant,
    interval: Duration,
    due: Instant,
    began: Option<Instant>,
    active_pass: bool,
}

pub(crate) struct DeviceMergePool {
    pool: Arc<MergePool>,
    explicit_threads: Option<usize>,
    threads_cap: usize,
}

pub(crate) struct FlushHoldGuard {
    pool: Option<Arc<MergePool>>,
}

impl Drop for FlushHoldGuard {
    fn drop(&mut self) {
        if let Some(pool) = &self.pool {
            pool.end_flush();
        }
    }
}

pub(crate) struct SharedDeviceState {
    bg_active: AtomicBool,
    active_streams: AtomicUsize,
    activity: Mutex<DeviceActivityTable>,
    canonical: Mutex<DeviceRecord>,
    state_scrub: Mutex<Option<DeviceStateScrub>>,
    merge_pool: Mutex<Option<DeviceMergePool>>,
}

impl SharedDeviceState {
    #[cfg(test)]
    pub(crate) fn new(initial: DeviceRecord) -> Arc<SharedDeviceState> {
        Arc::new(SharedDeviceState {
            bg_active: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            activity: Mutex::new(DeviceActivityTable::default()),
            canonical: Mutex::new(initial),
            state_scrub: Mutex::new(None),
            merge_pool: Mutex::new(None),
        })
    }

    pub(crate) fn with_scrubber(
        initial: DeviceRecord,
        scrub_rate: u64,
        scrub_interval: Duration,
        reads: Reads,
        counters: Arc<DeviceCounters>,
    ) -> Arc<SharedDeviceState> {
        let state_scrub = (scrub_rate > 0).then(|| {
            let now = Instant::now();
            let interval = scrub_interval.max(Duration::from_millis(1));
            DeviceStateScrub {
                scrubber: Scrubber::new(
                    scrub_rate,
                    reads,
                    ScrubMode::VerifyAndRepair,
                    true,
                    Some(counters),
                ),
                start_instant: now,
                interval,
                due: now.checked_add(interval).unwrap_or(now),
                began: None,
                active_pass: false,
            }
        });
        Arc::new(SharedDeviceState {
            bg_active: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            activity: Mutex::new(DeviceActivityTable::default()),
            canonical: Mutex::new(initial),
            state_scrub: Mutex::new(state_scrub),
            merge_pool: Mutex::new(None),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_merge_pool(
        self: &Arc<Self>,
        explicit_threads: Option<usize>,
        shared_cores: Option<zr_io::thread::CoreSet>,
        piece_bytes: u64,
        reads: Reads,
        counters: Arc<DeviceCounters>,
        adopt_existing: bool,
    ) -> io::Result<()> {
        let shared_core_count = shared_cores.map_or_else(
            || {
                std::thread::available_parallelism()
                    .map_or(4, usize::from)
                    .max(1)
            },
            |cs| cs.len().max(1),
        );
        let threads_cap = default_merge_threads_max(shared_core_count);
        let eff = {
            let canonical = self.lock_io();
            effective_device_rate(&canonical)
        };
        let (threads, bound_reason) = match explicit_threads {
            Some(t) => (t.max(1), BoundReason::None),
            None => {
                let raw = default_merge_threads(eff);
                if raw > threads_cap {
                    (threads_cap, BoundReason::Cap)
                } else {
                    (raw, BoundReason::DeviceCount)
                }
            }
        };
        let write_rate_bps = default_merge_write_rate(eff);
        let weak_dev = Arc::downgrade(self);
        let pool = MergePool::start_with_piece_callback(
            MergePoolConfig {
                threads,
                bound_reason,
                piece_bytes: piece_bytes.max(1),
                write_rate_bps,
                reads,
                shared_cores,
                lower_priority: None,
                cache: None,
                clock: Arc::new(zr_io::SystemClock::new()),
                adopt_existing,
                executor: None,
            },
            Some(counters),
            Arc::new(move |part, piece, res| {
                let Some(dev) = weak_dev.upgrade() else {
                    return;
                };
                let Ok(pid) = PartitionId::try_from(part) else {
                    return;
                };
                let (link_opt, follower_opt) = {
                    let tbl = lock(&dev.activity);
                    let link = tbl.links.get(&pid).and_then(Weak::upgrade);
                    let th = tbl.followers.get(&pid).cloned();
                    (link, th)
                };
                if let Some(link) = link_opt {
                    link.push_completed_piece(piece, res);
                }
                if let Some(th) = follower_opt {
                    th.unpark();
                }
            }),
        )?;
        *lock(&self.merge_pool) = Some(DeviceMergePool {
            pool: Arc::new(pool),
            explicit_threads,
            threads_cap,
        });
        Ok(())
    }

    pub(crate) fn register_merge_partition(
        &self,
        partition: PartitionId,
        dir: Arc<dyn Dir>,
        settings: StateSettings,
        cache: Arc<BlockCache>,
        sealing: Option<zr_state::DiskStoreSealing>,
    ) {
        let pool = lock(&self.merge_pool).as_ref().map(|m| Arc::clone(&m.pool));
        if let Some(pool) = pool {
            pool.register_partition_with_sealing(
                u64::from(partition),
                dir,
                settings,
                Some(cache),
                sealing,
            );
        }
    }

    pub(crate) fn enqueue_merge_pieces(&self, partition: PartitionId, pieces: Vec<PlannedPiece>) {
        if pieces.is_empty() {
            return;
        }
        let pool = lock(&self.merge_pool).as_ref().map(|m| Arc::clone(&m.pool));
        if let Some(pool) = pool {
            pool.enqueue(u64::from(partition), pieces);
        }
    }

    pub(crate) fn update_merge_partition_state(
        &self,
        partition: PartitionId,
        merge_lowest: Option<(u64, Option<u32>)>,
        held_bytes: u64,
    ) {
        let pool = lock(&self.merge_pool).as_ref().map(|m| Arc::clone(&m.pool));
        if let Some(pool) = pool {
            pool.update_partition_state(u64::from(partition), merge_lowest, held_bytes);
        }
    }

    pub(crate) fn hold_merge_flush(&self) -> FlushHoldGuard {
        let pool = lock(&self.merge_pool).as_ref().map(|m| Arc::clone(&m.pool));
        if let Some(ref p) = pool {
            p.begin_flush();
        }
        FlushHoldGuard { pool }
    }

    pub(crate) fn sync_merge_pool_rate(&self, eff_bps: u64) {
        let state = {
            let guard = lock(&self.merge_pool);
            guard
                .as_ref()
                .map(|m| (Arc::clone(&m.pool), m.explicit_threads, m.threads_cap))
        };
        if let Some((pool, explicit_threads, threads_cap)) = state {
            pool.set_write_rate_bps(default_merge_write_rate(eff_bps));
            let target = match explicit_threads {
                Some(t) => t.max(1),
                None => default_merge_threads(eff_bps).min(threads_cap).max(1),
            };
            let _ = pool.set_threads(target);
        }
    }

    pub(crate) fn merge_pool(&self) -> Option<Arc<MergePool>> {
        lock(&self.merge_pool).as_ref().map(|m| Arc::clone(&m.pool))
    }

    pub(crate) fn merge_pool_stats(&self) -> Option<DeviceStats> {
        let pool = lock(&self.merge_pool)
            .as_ref()
            .map(|m| Arc::clone(&m.pool))?;
        Some(pool.stats())
    }

    pub(crate) fn shutdown_merge_pool(&self) {
        let taken = lock(&self.merge_pool).take();
        if let Some(m) = taken {
            m.pool.stop();
        }
    }

    pub(crate) fn lock_scrubber(&self) -> MutexGuard<'_, Option<DeviceStateScrub>> {
        lock(&self.state_scrub)
    }

    pub(crate) fn register_link(&self, partition: PartitionId, link: &Arc<DiskTablesLink>) {
        let mut tbl = lock(&self.activity);
        tbl.links.insert(partition, Arc::downgrade(link));
    }

    pub(crate) fn state_scrub_due(&self) -> Option<Instant> {
        if self.is_bg_active() {
            return None;
        }
        lock(&self.state_scrub).as_ref().map(|s| s.due)
    }

    pub(crate) fn state_scrub_stats(&self) -> Option<ScrubStats> {
        lock(&self.state_scrub).as_ref().map(|s| s.scrubber.stats())
    }

    pub(crate) fn step_state_scrub(&self, now: Instant) -> bool {
        if self.is_bg_active() {
            return false;
        }
        let links: Vec<(PartitionId, Arc<DiskTablesLink>, Option<Thread>)> = {
            let tbl = lock(&self.activity);
            tbl.links
                .iter()
                .filter_map(|(&pid, weak)| {
                    let arc = weak.upgrade()?;
                    let th = tbl.followers.get(&pid).cloned();
                    Some((pid, arc, th))
                })
                .collect()
        };

        enum PendingDelivery {
            Notice(PartitionId, StateScrubNotice),
            Damage(PartitionId, Vec<RangeDamage>),
        }

        let mut deliveries: Vec<PendingDelivery> = Vec::new();
        let mut clear_all_pins = false;
        let mut did_step = false;

        {
            let mut guard = lock(&self.state_scrub);
            let Some(s) = guard.as_mut() else {
                return false;
            };
            if now < s.due {
                return false;
            }
            if !s.active_pass {
                let mut targets = Vec::with_capacity(links.len());
                let mut total_items = 0usize;
                for (_, link, _) in &links {
                    if let Some(target) = link.snapshot_and_pin_scrub_target() {
                        total_items = total_items
                            .saturating_add(target.runs.len())
                            .saturating_add(target.intents.len())
                            .saturating_add(target.seals.len());
                        targets.push(target);
                    }
                }
                if total_items == 0 {
                    for (_, link, _) in &links {
                        link.clear_scrub_pins();
                    }
                    s.due = now.checked_add(s.interval).unwrap_or(now);
                    return false;
                }
                s.scrubber.start_pass(targets);
                s.began = Some(now);
                s.active_pass = true;
            }

            let mono_ns = u64::try_from(now.saturating_duration_since(s.start_instant).as_nanos())
                .unwrap_or(u64::MAX);

            for _ in 0..8 {
                match s.scrubber.step(mono_ns) {
                    Ok(ScrubStep::Paused) => {
                        s.due = now.checked_add(Duration::from_millis(20)).unwrap_or(now);
                        break;
                    }
                    Ok(ScrubStep::Wait(wait_ns)) => {
                        s.due = now
                            .checked_add(Duration::from_nanos(wait_ns.max(1)))
                            .unwrap_or(now);
                        break;
                    }
                    Ok(ScrubStep::Checked(item)) => {
                        did_step = true;
                        s.due = now;
                        match item {
                            ScrubItemOutcome::Run { partition, outcome } => {
                                let pid = PartitionId::try_from(partition).unwrap_or(0);
                                match outcome {
                                    RunScrubOutcome::Clean { .. } => {}
                                    RunScrubOutcome::Repaired {
                                        id,
                                        blocks,
                                        bytes_written,
                                        ..
                                    } => {
                                        deliveries.push(PendingDelivery::Notice(
                                            pid,
                                            StateScrubNotice::Repaired {
                                                file: id,
                                                blocks,
                                                bytes_written,
                                            },
                                        ));
                                    }
                                    RunScrubOutcome::Damaged {
                                        id, marks, reason, ..
                                    } => {
                                        let ranges = if marks.is_empty() {
                                            vec![RangeDamage {
                                                file: id,
                                                slot: 0,
                                                check: DamageCheck::Read,
                                                reason,
                                            }]
                                        } else {
                                            marks
                                                .into_iter()
                                                .map(|m| RangeDamage {
                                                    file: id,
                                                    slot: m.block,
                                                    check: m.check,
                                                    reason: reason.clone(),
                                                })
                                                .collect()
                                        };
                                        deliveries.push(PendingDelivery::Damage(pid, ranges));
                                    }
                                }
                            }
                            ScrubItemOutcome::Checkpoint { partition, outcome } => {
                                let pid = PartitionId::try_from(partition).unwrap_or(0);
                                if let CheckpointScrubOutcome::Damaged {
                                    name, kind, reason, ..
                                } = outcome
                                {
                                    deliveries.push(PendingDelivery::Notice(
                                        pid,
                                        StateScrubNotice::Fatal(format!(
                                            "state scrub found damaged checkpoint {name} ({kind:?}): {reason}"
                                        )),
                                    ));
                                }
                            }
                        }
                    }
                    Ok(ScrubStep::PassComplete(_)) => {
                        did_step = true;
                        clear_all_pins = true;
                        s.active_pass = false;
                        let began = s.began.take().unwrap_or(now);
                        let next = began.checked_add(s.interval).unwrap_or(now);
                        s.due = now.max(next);
                        break;
                    }
                    Err(err) => {
                        clear_all_pins = true;
                        s.active_pass = false;
                        let began = s.began.take().unwrap_or(now);
                        let next = began.checked_add(s.interval).unwrap_or(now);
                        s.due = now.max(next);
                        if let Some(&(pid, _, _)) = links.first() {
                            deliveries.push(PendingDelivery::Notice(
                                pid,
                                StateScrubNotice::Fatal(format!("state scrub I/O error: {err}")),
                            ));
                        }
                        break;
                    }
                }
            }
        }

        if clear_all_pins {
            for (_, link, _) in &links {
                link.clear_scrub_pins();
            }
        }
        for delivery in deliveries {
            match delivery {
                PendingDelivery::Notice(pid, notice) => {
                    if let Some((_, link, th)) = links.iter().find(|(p, _, _)| *p == pid) {
                        if let StateScrubNotice::Fatal(ref msg) = notice
                            && link.is_evicted_checkpoint_notice(msg)
                        {
                            continue;
                        }
                        link.push_scrub_notice(notice);
                        if let Some(t) = th {
                            t.unpark();
                        }
                    }
                }
                PendingDelivery::Damage(pid, ranges) => {
                    if let Some((_, link, th)) = links.iter().find(|(p, _, _)| *p == pid) {
                        link.push_damage(ranges);
                        if let Some(t) = th {
                            t.unpark();
                        }
                    }
                }
            }
        }
        did_step
    }

    pub(crate) fn is_bg_active(&self) -> bool {
        self.bg_active.load(Ordering::Acquire)
    }

    pub(crate) fn set_bg_active(&self, active: bool) {
        self.bg_active.store(active, Ordering::Release);
    }

    pub(crate) fn lock_io(&self) -> MutexGuard<'_, DeviceRecord> {
        lock(&self.canonical)
    }

    /// Publishes `partition`'s latest flush/merge/log state and registers its
    /// follower thread handle so active background measurements wake promptly
    /// when another partition on the shared device starts non-scrub work.
    pub(crate) fn publish_partition_state(
        &self,
        partition: PartitionId,
        flush_active: bool,
        piece_active: bool,
        log_bytes: u64,
        log_since_ns: u64,
    ) {
        let wake_driver = {
            let mut tbl = lock(&self.activity);
            tbl.followers
                .entry(partition)
                .or_insert_with(std::thread::current);
            let slot = tbl.partitions.entry(partition).or_default();
            slot.flush_active = flush_active;
            slot.piece_active = piece_active;
            slot.log_bytes = log_bytes;
            slot.log_since_ns = log_since_ns;
            if flush_active {
                tbl.latched_flush = true;
            }
            if piece_active {
                tbl.latched_piece = true;
            }
            if self.is_bg_active() && (flush_active || piece_active || log_bytes > 0) {
                tbl.partitions
                    .keys()
                    .next()
                    .copied()
                    .filter(|&drv| drv != partition)
                    .and_then(|drv| tbl.followers.get(&drv).cloned())
            } else {
                None
            }
        };
        if let Some(th) = wake_driver {
            th.unpark();
        }
    }

    /// Marks `partition` as actively executing a synchronous `DiskStore::step`
    /// flush or merge piece (including its direct run read-back).
    pub(crate) fn begin_partition_store_step(
        &self,
        partition: PartitionId,
        will_flush: bool,
        will_piece: bool,
        uses_read_back: bool,
    ) {
        let wake_driver = {
            let mut tbl = lock(&self.activity);
            tbl.followers
                .entry(partition)
                .or_insert_with(std::thread::current);
            {
                let slot = tbl.partitions.entry(partition).or_default();
                if will_flush {
                    slot.flush_active = true;
                }
                if will_piece {
                    slot.piece_active = true;
                }
                if uses_read_back && (will_flush || will_piece) {
                    slot.read_back_active = true;
                }
            }
            if will_flush {
                tbl.latched_flush = true;
            }
            if will_piece {
                tbl.latched_piece = true;
            }
            if uses_read_back && (will_flush || will_piece) {
                tbl.latched_read_back = true;
            }
            if self.is_bg_active() {
                tbl.partitions
                    .keys()
                    .next()
                    .copied()
                    .filter(|&drv| drv != partition)
                    .and_then(|drv| tbl.followers.get(&drv).cloned())
            } else {
                None
            }
        };
        if let Some(th) = wake_driver {
            th.unpark();
        }
    }

    /// Clears `partition`'s in-step markers after `DiskStore::step` returns while
    /// retaining one-shot latches until the measurement driver observes them.
    pub(crate) fn end_partition_store_step(
        &self,
        partition: PartitionId,
        flush_active: bool,
        piece_active: bool,
        did_flush: bool,
        did_piece: bool,
        did_read_back: bool,
    ) {
        let mut tbl = lock(&self.activity);
        let slot = tbl.partitions.entry(partition).or_default();
        slot.flush_active = flush_active;
        slot.piece_active = piece_active;
        slot.read_back_active = false;
        tbl.latched_flush |= flush_active || did_flush;
        tbl.latched_piece |= piece_active || did_piece;
        tbl.latched_read_back |= did_read_back;
    }

    pub(crate) fn remove_partition(&self, partition: PartitionId) {
        let mut tbl = lock(&self.activity);
        tbl.partitions.remove(&partition);
        tbl.followers.remove(&partition);
        tbl.links.remove(&partition);
    }

    #[allow(dead_code)]
    pub(crate) fn begin_transfer_stream(&self) {
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        let wake_driver = {
            let mut tbl = lock(&self.activity);
            tbl.latched_stream = true;
            if self.is_bg_active() {
                tbl.partitions
                    .keys()
                    .next()
                    .copied()
                    .and_then(|drv| tbl.followers.get(&drv).cloned())
            } else {
                None
            }
        };
        if let Some(th) = wake_driver {
            th.unpark();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn end_transfer_stream(&self) {
        let _ = self
            .active_streams
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            });
    }

    /// Elects the lowest-numbered active partition on this device to drive
    /// `BackgroundMeasure::step` so `measure.tmp` and `device.tmp` stay
    /// serialized even if partition `0` is absent on a fleet node.
    pub(crate) fn is_measure_driver(&self, partition: PartitionId) -> bool {
        let tbl = lock(&self.activity);
        tbl.partitions
            .keys()
            .next()
            .is_none_or(|&lowest| lowest == partition)
    }

    /// Aggregates [`DeviceActivity`] across every partition sharing this device
    /// and clears one-shot work latches observed since the previous step.
    pub(crate) fn take_device_activity(&self, now_ns: u64) -> DeviceActivity {
        let streams = self.active_streams.load(Ordering::Acquire) > 0;
        let mut tbl = lock(&self.activity);
        let mut flush_active = std::mem::take(&mut tbl.latched_flush);
        let mut piece_active = std::mem::take(&mut tbl.latched_piece);
        let mut read_back_active = std::mem::take(&mut tbl.latched_read_back);
        let stream_active = streams || std::mem::take(&mut tbl.latched_stream);
        let mut log_write_rate_bps = 0u64;
        for slot in tbl.partitions.values() {
            flush_active |= slot.flush_active;
            piece_active |= slot.piece_active;
            read_back_active |= slot.read_back_active;
            if slot.log_bytes > 0 {
                let dt = now_ns.saturating_sub(slot.log_since_ns);
                let part_rate = if dt > 0 {
                    let scaled =
                        u128::from(slot.log_bytes).saturating_mul(1_000_000_000) / u128::from(dt);
                    u64::try_from(scaled).unwrap_or(u64::MAX)
                } else {
                    slot.log_bytes.saturating_mul(1_000_000_000)
                };
                log_write_rate_bps = log_write_rate_bps.saturating_add(part_rate);
            }
        }
        DeviceActivity {
            flush_active,
            piece_active,
            read_back_active,
            stream_active,
            log_write_rate_bps,
        }
    }

    /// Merges `canonical` and `local` in place: adopts any provisional-to-final
    /// `B` lift, keeps the larger `background_bytes`, and keeps the strictly
    /// smaller non-zero lowered rate `L`.
    pub(crate) fn reconcile(canonical: &mut DeviceRecord, local: &mut DeviceRecord) {
        if canonical.provisional && !local.provisional {
            canonical.rate = local.rate;
            canonical.source = local.source;
            canonical.found_ms = local.found_ms;
            canonical.provisional = false;
        } else if !canonical.provisional && local.provisional {
            local.rate = canonical.rate;
            local.source = canonical.source;
            local.found_ms = canonical.found_ms;
            local.provisional = false;
        }
        let bg = canonical.background_bytes.max(local.background_bytes);
        canonical.background_bytes = bg;
        local.background_bytes = bg;
        let (best_l, best_ms) = match (canonical.lowered, local.lowered) {
            (0, 0) => (0, 0),
            (0, b) => (b, local.lowered_ms),
            (a, 0) => (a, canonical.lowered_ms),
            (a, b) if b < a => (b, local.lowered_ms),
            (a, _) => (a, canonical.lowered_ms),
        };
        canonical.lowered = best_l;
        canonical.lowered_ms = best_ms;
        local.lowered = best_l;
        local.lowered_ms = best_ms;
    }

    pub(crate) fn seed_from(&self, local: &mut DeviceRecord, pool: &ViewPool) -> u64 {
        let eff = {
            let mut canonical = self.lock_io();
            Self::reconcile(&mut canonical, local);
            effective_device_rate(&canonical)
        };
        let _ = pool.update_device_rate(eff);
        self.sync_merge_pool_rate(eff);
        eff
    }

    pub(crate) fn sync_view_pool(&self, pool: &ViewPool) -> u64 {
        let canonical = self.lock_io();
        let eff = effective_device_rate(&canonical);
        pool.update_device_rate(eff)
    }
}

/// RAII guard pinning a checked-out [`DiskVersion`] in `DiskTablesLink::active_loads`
/// for the exact lifetime of a loader worker read (including panic unwind).
pub(crate) struct LoaderCheckoutGuard {
    link: Arc<DiskTablesLink>,
    version: Arc<DiskVersion>,
}

impl LoaderCheckoutGuard {
    pub(crate) fn version(&self) -> &Arc<DiskVersion> {
        &self.version
    }
}

impl Drop for LoaderCheckoutGuard {
    fn drop(&mut self) {
        let mut active = lock(&self.link.active_loads);
        if let Some(pos) = active.iter().position(|v| Arc::ptr_eq(v, &self.version)) {
            active.swap_remove(pos);
        }
    }
}

/// Shared disk-state metadata linking a partition's standby follower, loader
/// worker threads, reader views, shared cache tracker, shared device state,
/// and health queries.
pub(crate) struct DiskTablesLink {
    pub(crate) view_dir: Arc<ExportAwareDir>,
    pub(crate) view_pool: Arc<ViewPool>,
    pub(crate) cache_tracker: Arc<SharedCacheTracker>,
    pub(crate) device: Arc<SharedDeviceState>,
    /// Lock order: always acquire `disk_slot` before `active_loads`.
    disk_slot: Mutex<Arc<DiskVersion>>,
    active_loads: Mutex<Vec<Arc<DiskVersion>>>,
    damage: Mutex<Vec<RangeDamage>>,
    damage_dropped: AtomicU64,
    health: Mutex<Option<DiskStoreHealth>>,
    full_flush_refusals: AtomicU64,
    full_piece_refusals: AtomicU64,
    merges_stalled: AtomicBool,
    scrub_target: Mutex<Option<(PartitionScrubTarget, u64)>>,
    scrub_pins: Mutex<Option<Arc<Mutex<BTreeSet<FileId>>>>>,
    scrub_notices: Mutex<Vec<StateScrubNotice>>,
    completed_pieces: Mutex<Vec<(Piece, Result<PieceOutput, RunError>)>>,
    follower: OnceLock<Thread>,
    stopped: OnceLock<String>,
    loader_read_bytes: AtomicU64,
    sealing: Option<zr_state::DiskStoreSealing>,
}

impl DiskTablesLink {
    fn new(
        head: Arc<DiskVersion>,
        view_dir: Arc<ExportAwareDir>,
        view_pool: Arc<ViewPool>,
        cache_tracker: Arc<SharedCacheTracker>,
        device: Arc<SharedDeviceState>,
        initial_health: DiskStoreHealth,
        sealing: Option<zr_state::DiskStoreSealing>,
    ) -> Arc<DiskTablesLink> {
        Arc::new(DiskTablesLink {
            view_dir,
            view_pool,
            cache_tracker,
            device,
            disk_slot: Mutex::new(head),
            active_loads: Mutex::new(Vec::new()),
            damage: Mutex::new(Vec::new()),
            damage_dropped: AtomicU64::new(0),
            health: Mutex::new(Some(initial_health)),
            full_flush_refusals: AtomicU64::new(0),
            full_piece_refusals: AtomicU64::new(0),
            merges_stalled: AtomicBool::new(false),
            scrub_target: Mutex::new(None),
            scrub_pins: Mutex::new(None),
            scrub_notices: Mutex::new(Vec::new()),
            completed_pieces: Mutex::new(Vec::new()),
            follower: OnceLock::new(),
            stopped: OnceLock::new(),
            loader_read_bytes: AtomicU64::new(0),
            sealing,
        })
    }

    /// Atomically checks out the newest [`DiskVersion`] and registers it in
    /// `active_loads` while holding `disk_slot`, leaving zero window for
    /// checkpoint reclamation to unlink its `.run` files mid-read.
    pub(crate) fn checkout_newest(self: &Arc<Self>) -> LoaderCheckoutGuard {
        let slot = lock(&self.disk_slot);
        let version = Arc::clone(&*slot);
        lock(&self.active_loads).push(Arc::clone(&version));
        drop(slot);
        LoaderCheckoutGuard {
            link: Arc::clone(self),
            version,
        }
    }

    fn newest_position(&self) -> Lsn {
        lock(&self.disk_slot).position()
    }

    fn try_newest(&self) -> Option<Arc<DiskVersion>> {
        try_lock(&self.disk_slot).map(|slot| Arc::clone(&*slot))
    }

    /// Appends every run [`FileId`] referenced by `disk_slot` or any active
    /// loader checkout into `out` using the canonical `disk_slot -> active_loads`
    /// lock order.
    pub(crate) fn collect_loader_pins(&self, out: &mut BTreeSet<FileId>) {
        let slot = lock(&self.disk_slot);
        slot.extend_file_ids(out);
        let active = lock(&self.active_loads);
        for ver in active.iter() {
            ver.extend_file_ids(out);
        }
    }

    fn try_set(&self, version: Arc<DiskVersion>) -> bool {
        let Some(mut slot) = try_lock(&self.disk_slot) else {
            return false;
        };
        *slot = version;
        true
    }

    fn push_damage(&self, items: Vec<RangeDamage>) {
        if items.is_empty() {
            return;
        }
        let mut dropped = 0u64;
        let mut queue = lock(&self.damage);
        for item in items {
            if queue
                .iter()
                .any(|existing| existing.file == item.file && existing.slot == item.slot)
            {
                continue;
            }
            if queue.len() >= MAX_QUEUED_DAMAGE {
                dropped += 1;
                continue;
            }
            queue.push(item);
        }
        if dropped > 0 {
            self.damage_dropped.fetch_add(dropped, Ordering::Relaxed);
        }
    }

    pub(crate) fn take_damage(&self) -> Vec<RangeDamage> {
        std::mem::take(&mut *lock(&self.damage))
    }

    pub(crate) fn take_damage_dropped(&self) -> u64 {
        self.damage_dropped.swap(0, Ordering::Relaxed)
    }

    pub(crate) fn set_health(&self, health: DiskStoreHealth) {
        *lock(&self.health) = Some(health);
    }

    pub(crate) fn set_guard_counters(
        &self,
        full_flushes: u64,
        full_pieces: u64,
        merges_stalled: bool,
    ) {
        self.full_flush_refusals
            .store(full_flushes, Ordering::Relaxed);
        self.full_piece_refusals
            .store(full_pieces, Ordering::Relaxed);
        self.merges_stalled.store(merges_stalled, Ordering::Relaxed);
    }

    pub(crate) fn full_refusals(&self) -> (u64, u64, bool) {
        (
            self.full_flush_refusals.load(Ordering::Relaxed),
            self.full_piece_refusals.load(Ordering::Relaxed),
            self.merges_stalled.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn health(&self) -> Option<DiskStoreHealth> {
        lock(&self.health).clone()
    }

    pub(crate) fn set_scrub_pins_handle(&self, pins: Arc<Mutex<BTreeSet<FileId>>>) {
        *lock(&self.scrub_pins) = Some(pins);
    }

    pub(crate) fn update_scrub_target(&self, target: PartitionScrubTarget, oldest_kept: u64) {
        *lock(&self.scrub_target) = Some((target, oldest_kept));
    }

    fn snapshot_and_pin_scrub_target(&self) -> Option<PartitionScrubTarget> {
        if self.stopped.get().is_some() {
            return None;
        }
        let target = lock(&self.scrub_target).as_ref().map(|(t, _)| t.clone())?;
        if let Some(pins_arc) = lock(&self.scrub_pins).clone() {
            let mut pins = lock(&pins_arc);
            pins.clear();
            for sf in &target.runs {
                pins.insert(sf.id);
            }
        }
        Some(target)
    }

    pub(crate) fn clear_scrub_pins(&self) {
        if let Some(pins_arc) = lock(&self.scrub_pins).clone() {
            lock(&pins_arc).clear();
        }
    }

    fn is_evicted_checkpoint_notice(&self, msg: &str) -> bool {
        let Some((target, oldest_kept)) = lock(&self.scrub_target).clone() else {
            return false;
        };
        for word in msg.split_whitespace() {
            if let Some(b) = parse_seal_file_name(word).or_else(|| parse_intent_file_name(word))
                && b < oldest_kept
                && !target.dir.exists(word).unwrap_or(true)
            {
                return true;
            }
        }
        false
    }

    fn push_scrub_notice(&self, notice: StateScrubNotice) {
        let mut q = lock(&self.scrub_notices);
        if q.len() < MAX_QUEUED_DAMAGE {
            q.push(notice);
        }
    }

    pub(crate) fn take_scrub_notices(&self) -> Vec<StateScrubNotice> {
        std::mem::take(&mut *lock(&self.scrub_notices))
    }

    pub(crate) fn set_follower_thread(&self, thread: Thread) {
        let _ = self.follower.set(thread);
    }

    pub(crate) fn push_completed_piece(&self, piece: Piece, res: Result<PieceOutput, RunError>) {
        lock(&self.completed_pieces).push((piece, res));
        std::sync::atomic::fence(Ordering::SeqCst);
        if let Some(th) = self.follower.get() {
            th.unpark();
        }
    }

    pub(crate) fn take_completed_pieces(&self) -> Vec<(Piece, Result<PieceOutput, RunError>)> {
        std::mem::take(&mut *lock(&self.completed_pieces))
    }

    pub(crate) fn has_completed_pieces(&self) -> bool {
        !lock(&self.completed_pieces).is_empty()
    }

    pub(crate) fn set_stopped(&self, reason: String) {
        let _ = self.stopped.set(reason);
    }

    pub(crate) fn stopped(&self) -> Option<&str> {
        self.stopped.get().map(String::as_str)
    }

    pub(crate) fn take_loader_read_bytes(&self) -> u64 {
        self.loader_read_bytes.swap(0, Ordering::Relaxed)
    }

    pub(crate) fn set_aside(&self) -> Vec<zr_state::SetAside> {
        self.sealing
            .as_ref()
            .map_or_else(Vec::new, zr_state::DiskStoreSealing::set_aside)
    }
}

/// Owned `StateVersion` adapter executing point lookups on a loader worker
/// thread via [`DiskVersion::lookup_grouped`] with the thread's reusable
/// 20-block [`LoaderPool`], routing any isolated [`RangeDamage`] reports back
/// to the partition's standby follower.
struct GroupedDiskVersion {
    inner: Arc<DiskVersion>,
    pool: Mutex<LoaderPool>,
    disk: Arc<DiskTablesLink>,
    follower: Option<Thread>,
}

impl GroupedDiskVersion {
    fn into_pool(self) -> LoaderPool {
        self.pool
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl StateVersion for GroupedDiskVersion {
    fn position(&self) -> Lsn {
        self.inner.position()
    }

    fn kept(&self, older: Lsn) -> u64 {
        self.inner.kept(older)
    }

    fn get_in_memory(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        self.inner.get_in_memory(table, key)
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError> {
        let mut pool = lock(&self.pool);
        let res = self.inner.lookup_grouped(table, key, &mut pool)?;
        drop(pool);
        if res.parts_read > 0 {
            let block_bytes =
                (res.parts_read as u64).saturating_mul(self.inner.block_size() as u64);
            self.disk
                .loader_read_bytes
                .fetch_add(block_bytes, Ordering::Relaxed);
        }
        if !res.damaged.is_empty() {
            let first_msg = format!(
                "damaged filter part in file {} block {}: {}",
                res.damaged[0].file, res.damaged[0].slot, res.damaged[0].reason
            );
            self.disk.push_damage(res.damaged);
            if let Some(follower) = &self.follower {
                follower.unpark();
            }
            if !res.resolved {
                return Err(StoreError::Corrupt(first_msg));
            }
        } else if !res.resolved {
            return Err(StoreError::Corrupt(
                "lookup could not resolve due to damaged range".to_string(),
            ));
        }
        match res.value {
            Some(v) => {
                self.disk
                    .loader_read_bytes
                    .fetch_add((key.len() + v.len()) as u64, Ordering::Relaxed);
                out.extend_from_slice(&v);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        let mut bytes = 0u64;
        let done = self.inner.range(table, range, limit, &mut |k, v| {
            bytes = bytes.saturating_add((k.len() + v.len()) as u64);
            visit(k, v);
        })?;
        if bytes > 0 {
            self.disk
                .loader_read_bytes
                .fetch_add(bytes, Ordering::Relaxed);
        }
        Ok(done)
    }
}

/// A copy of the standby asked for by the engine after a breach, and the
/// answer.
struct Copying<A: App> {
    /// The position it is wanted at.
    asked: Option<Lsn>,
    /// The copy, or why there is none.
    given: Option<Result<Core<A>, String>>,
    /// Matching disk-backed version bundled with `given` so the partition
    /// thread never takes a blocking `disk_slot` lock after `engine.rebuild`.
    disk_version: Option<Arc<DiskVersion>>,
}

/// What one partition's engine, standby, loader, edges and readers share.
pub(crate) struct TablesShared<A: App> {
    /// The newest version published. The partition thread never locks it.
    slot: Mutex<Arc<dyn StateVersion>>,
    /// Told whenever the slot moves, for readers waiting on a position.
    moved: Condvar,
    /// How many readers wait on a position the slot does not hold yet.
    waiting: AtomicUsize,
    /// Whether the engine has requests set aside, which a version may let
    /// run.
    asked: AtomicBool,
    /// The edges' hints, for the loader.
    hints: mpsc::Sender<(TableId, SmallBytes)>,
    /// Which keys the engine's table holds, for the edges.
    residency: Arc<Residency>,
    /// The generation of the engine currently running for this partition, or
    /// 0 while none is live (on a backup, during a view change, or once
    /// stopped). Guards hints, follower version queueing, and in-flight loads.
    engine_gen: AtomicU64,
    /// The loader's thread and the follower's, for whoever hands them work.
    loader: OnceLock<Thread>,
    follower: OnceLock<Thread>,
    /// The copy of the standby the engine waits for after a breach.
    copying: Mutex<Copying<A>>,
    /// Whether a copy is given and not taken yet.
    copy_given: AtomicBool,
    /// Hints sent to the loader, and hints dropped for want of room.
    pub(crate) hints_sent: AtomicU64,
    pub(crate) hints_dropped: AtomicU64,
    /// Versions published, and of those, the ones published early because
    /// a reader waited or the engine asked.
    pub(crate) published: AtomicU64,
    pub(crate) published_early: AtomicU64,
    /// What the partition last wrote for health.
    pub(crate) health: Mutex<TablesHealth>,
    /// The partition's readers, which the follower publishes to, the kinds
    /// of the tables each version it publishes to them carries, and the
    /// clock their views are timed by.
    pub(crate) readers: Readers,
    /// Present only when this partition's table store runs on disk.
    pub(crate) disk: Option<Arc<DiskTablesLink>>,
    kinds: Arc<[(TableId, TableKind)]>,
    clock: Arc<dyn Clock>,
}

/// What a partition's engine tells health of its tables: the breaches that
/// opened or held open its minute of writing aside, by tenant, and the
/// timers whose commands were dropped 100 times in a row.
#[derive(Default)]
pub(crate) struct TablesHealth {
    pub(crate) breaches: Vec<(Vec<u8>, u64)>,
    pub(crate) stuck: Vec<u64>,
}

pub(crate) fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn try_lock<T: ?Sized>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match mutex.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

impl<A: App> TablesShared<A> {
    /// The newest version published. For loaders and readers: it takes the
    /// slot's lock to copy a reference.
    pub(crate) fn newest(&self) -> Arc<dyn StateVersion> {
        lock(&self.slot).clone()
    }

    /// The residency tags shared with the edges and every engine built for
    /// this partition.
    pub(crate) fn residency(&self) -> Arc<Residency> {
        Arc::clone(&self.residency)
    }

    /// Waits up to `timeout` for a version at `at` or later to be
    /// published, and returns the newest version then, whatever its
    /// position. While it waits, versions are published at most every
    /// `publish_floor`.
    pub(crate) fn wait(&self, at: Lsn, timeout: Duration) -> Arc<dyn StateVersion> {
        let deadline = Instant::now() + timeout;
        let mut slot = lock(&self.slot);
        if slot.position() >= at {
            return slot.clone();
        }
        self.waiting.fetch_add(1, Ordering::SeqCst);
        if let Some(follower) = self.follower.get() {
            follower.unpark();
        }
        while slot.position() < at {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            slot = self
                .moved
                .wait_timeout(slot, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        slot.clone()
    }

    /// Sends the loader a hint for each key `prefetch` names for `command`
    /// that the engine's table does not hold, so that it may be loaded
    /// before the command's turn. On the edge's thread; `reads` is the
    /// edge's own, kept between commands.
    pub(crate) fn hint(&self, app: &A, command: &A::Command, key: &[u8], reads: &mut ReadSet) {
        if self.engine_gen.load(Ordering::Acquire) == 0 {
            return;
        }
        reads.clear();
        // A hint costs time, never correctness: one that panics names
        // nothing, and the edge goes on.
        let named = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            app.prefetch(command, key, reads);
        }));
        if named.is_err() {
            reads.clear();
            return;
        }
        let mut sent = false;
        for (table, key) in reads.keys() {
            if self.residency.holds(table, key) {
                continue;
            }
            if self.hints.push((table, SmallBytes::from(key))).is_ok() {
                self.hints_sent.fetch_add(1, Ordering::Relaxed);
                sent = true;
            } else {
                self.hints_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        if sent && let Some(loader) = self.loader.get() {
            loader.unpark();
        }
    }
}

/// The partition thread's ends of the queues.
pub(crate) struct PartitionTables<A: App> {
    shared: Arc<TablesShared<A>>,
    versions: spsc::Consumer<Arc<dyn StateVersion>>,
    retired: spsc::Producer<Arc<dyn StateVersion>>,
    jobs: spsc::Producer<(u64, LoadJob)>,
    done: spsc::Consumer<(u64, LoadJob)>,
    spare: spsc::Producer<LoadJob>,
    /// What a full queue did not take, handed on first at the next turn.
    /// Reserved at start; the queues are sized so that they stay empty.
    held_jobs: Vec<(u64, LoadJob)>,
    held_spare: Vec<LoadJob>,
    held_retired: Vec<Arc<dyn StateVersion>>,
    /// The generation of the active engine (0 while no engine is mounted).
    engine_gen: u64,
    /// The highest generation ever issued on this partition.
    next_gen: u64,
    /// Whether this side asks the follower for copies after a limit breach
    /// (true on a single node; false in a group, where `Member::wants_core`
    /// handles both promotions and rebuilds).
    copies: bool,
    /// Whether jobs were pushed back to `spare` during `before` or `on_leave`
    /// and the loader should be woken in `after`.
    wake_loader: bool,
    /// The position a copy of the standby was asked for at.
    copy_asked: Option<Lsn>,
    /// Whether the engine wants a copy that could not be asked for yet: the
    /// follower held the lock.
    copy_unasked: bool,
    /// Whether the engine had requests set aside at the last turn.
    asked: bool,
    /// Whether what health reads is behind the engine's.
    health_behind: bool,
    /// Whether this partition's engine has already observed and applied a
    /// latched disk-store stop reason (prevents `has_news` from staying true
    /// after halting).
    disk_halted: bool,
}

impl<A: App> PartitionTables<A> {
    /// Whether anything waits for the partition thread: a version, a load,
    /// a copy of the standby, an ask for one it could not make yet, or an
    /// unhandled fatal disk-store stop.
    pub(crate) fn has_news(&self) -> bool {
        !self.versions.is_empty()
            || !self.done.is_empty()
            || (self.copies
                && (self.shared.copy_given.load(Ordering::Acquire) || self.copy_unasked))
            || (!self.disk_halted
                && self
                    .shared
                    .disk
                    .as_ref()
                    .is_some_and(|disk| disk.stopped().is_some()))
    }

    /// Writes what health reads of the tables when the engine's counters
    /// say it changed: only after a breach, or once a timer was stuck. It
    /// is written with a try, and again at the next change of the counters
    /// if health held it.
    pub(crate) fn note_health<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        engine: &Engine<A, T, H>,
        now: &EngineStats,
        before: &EngineStats,
    ) {
        self.health_behind |= now.limit_breaches != before.limit_breaches
            || (now.timers_stuck > 0
                && (now.timers_stuck != before.timers_stuck
                    || now.timers_fired != before.timers_fired
                    || now.timer_retries != before.timer_retries));
        if self.health_behind
            && let Some(mut health) = try_lock(&self.shared.health)
        {
            health.breaches = engine.window_breaches();
            health.stuck = engine.stuck_timers();
            self.health_behind = false;
        }
    }

    pub(crate) fn retire(&mut self, version: Arc<dyn StateVersion>) {
        if let Err(version) = self.retired.push(version) {
            self.held_retired.push(version);
        }
    }

    /// Retires any version the engine already let go of, before another turn
    /// overwrites its retired slot.
    pub(crate) fn retire_from<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        engine: &mut Engine<A, T, H>,
    ) {
        if let Some(old) = engine.retired() {
            self.retire(old);
        }
    }

    fn return_job(&mut self, job: LoadJob) {
        match self.spare.push(job) {
            Ok(()) => self.wake_loader = true,
            Err(job) => self.held_spare.push(job),
        }
    }

    /// Gives a newly promoted engine a fresh generation so late loads from
    /// earlier engines are discarded instead of handed into its pool.
    pub(crate) fn on_promote(&mut self) {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.engine_gen = self.next_gen;
        self.shared
            .engine_gen
            .store(self.engine_gen, Ordering::Release);
        if self.asked {
            self.asked = false;
            self.shared.asked.store(false, Ordering::Relaxed);
        }
    }

    /// Clears the active engine generation once the replica's engine has left
    /// its view or stopped, returning its hints and unsent loads to the loader
    /// thread and its versions to the follower thread.
    pub(crate) fn on_leave<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        member: &mut Member<A, T, H>,
    ) {
        if self.engine_gen == 0 {
            return;
        }
        self.engine_gen = 0;
        self.shared.engine_gen.store(0, Ordering::Release);
        self.shared.residency.clear();
        while let Some(version) = member.take_retired() {
            self.retire(version);
        }
        while let Some(job) = member.take_spent() {
            self.return_job(job);
        }
        while let Some((_, job)) = self.held_jobs.pop() {
            self.return_job(job);
        }
        if self.asked {
            self.asked = false;
            self.shared.asked.store(false, Ordering::Relaxed);
        }
    }

    /// Marks the partition inactive once it stops or winds down so edges stop
    /// hinting, the follower stops queueing versions, and the loader drops
    /// in-flight jobs for it.
    pub(crate) fn deactivate(&mut self) {
        if self.engine_gen == 0 {
            return;
        }
        self.engine_gen = 0;
        self.shared.engine_gen.store(0, Ordering::Release);
        self.shared.residency.clear();
        if self.asked {
            self.asked = false;
            self.shared.asked.store(false, Ordering::Relaxed);
        }
    }

    /// Before the engine's turn: hands it the versions and the loads that
    /// came in, and a copy of the standby it waits for. Returns whether
    /// there were any.
    pub(crate) fn before<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        engine: &mut Engine<A, T, H>,
    ) -> bool {
        self.before_with(Some(engine))
    }

    /// Drains any straggler versions or loads while the partition is stopped
    /// with no live engine.
    pub(crate) fn drain_stopped(&mut self) {
        let _ = self.before_with::<(), ()>(None);
        let _ = self.after_with::<(), ()>(None, false);
    }

    /// Before a group partition's turn: hands incoming versions and matching
    /// loads to `engine`, or drains stragglers back to the follower and loader
    /// threads while no engine is mounted.
    pub(crate) fn before_group<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        engine: Option<&mut Engine<A, T, H>>,
    ) -> bool {
        self.before_with(engine)
    }

    fn before_with<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        mut engine: Option<&mut Engine<A, T, H>>,
    ) -> bool {
        let mut worked = false;
        while let Some(version) = self.versions.pop() {
            if let Some(engine) = engine.as_deref_mut() {
                if let Some(old) = engine.take_version(version) {
                    self.retire(old);
                }
            } else {
                self.retire(version);
            }
            worked = true;
        }
        while let Some((generation, job)) = self.done.pop() {
            if job.is_hint() {
                if let Some(engine) = engine.as_deref_mut() {
                    engine.loaded(job);
                } else {
                    self.return_job(job);
                }
            } else if generation == self.engine_gen
                && let Some(engine) = engine.as_deref_mut()
            {
                engine.loaded(job);
            } else {
                // Returned late from an earlier engine: send back so the
                // loader thread drops it off the partition thread.
                self.return_job(job);
            }
            worked = true;
        }
        if !self.disk_halted
            && let Some(disk) = &self.shared.disk
            && let Some(reason) = disk.stopped()
            && let Some(eng) = engine.as_deref_mut()
        {
            if !eng.is_stopped() {
                eng.halt(reason);
                worked = true;
            }
            self.disk_halted = true;
        }
        if self.copies
            && self.copy_asked.is_some()
            && self.shared.copy_given.load(Ordering::Acquire)
            && let Some(engine) = engine
        {
            let taken = try_lock(&self.shared.copying).and_then(|mut copying| {
                let given = copying.given.take()?;
                let disk_ver = copying.disk_version.take();
                Some((given, disk_ver))
            });
            if let Some((given, disk_ver)) = taken {
                self.shared.copy_given.store(false, Ordering::Release);
                self.copy_asked = None;
                let built = given.and_then(|core| engine.rebuild(core).map_err(|e| e.to_string()));
                if let Err(why) = built {
                    // Nothing is decided without a copy at the head: the
                    // partition stops, and health says why.
                    panic!("the engine could not be built again from its standby: {why}");
                }
                if let Some(ver) =
                    disk_ver.or_else(|| self.shared.disk.as_ref().and_then(|d| d.try_newest()))
                    && let Some(old) = engine.take_version(ver)
                {
                    self.retire(old);
                }
                worked = true;
            }
        }
        worked
    }

    /// After the engine's turn: hands on what it let go of, the loads it
    /// asks for and whether it has requests set aside, and asks for a copy
    /// of the standby if it wants one. Returns whether it handed on any
    /// load.
    pub(crate) fn after<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        engine: &mut Engine<A, T, H>,
        parked: bool,
    ) -> bool {
        self.after_with(Some(engine), parked)
    }

    /// After a group partition's turn: drains retired versions, returned hints
    /// and stale jobs, and hands on any loads asked by `engine`. Returns
    /// whether anything was handed to the loader.
    pub(crate) fn after_group<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        engine: Option<&mut Engine<A, T, H>>,
        parked: bool,
    ) -> bool {
        self.after_with(engine, parked)
    }

    fn after_with<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        mut engine: Option<&mut Engine<A, T, H>>,
        parked: bool,
    ) -> bool {
        if let Some(engine) = engine.as_deref_mut()
            && let Some(old) = engine.retired()
        {
            self.retire(old);
        }
        while let Some(version) = self.held_retired.pop() {
            if let Err(version) = self.retired.push(version) {
                self.held_retired.push(version);
                break;
            }
        }
        let mut handed = false;
        while let Some(job) = self
            .held_spare
            .pop()
            .or_else(|| engine.as_deref_mut().and_then(Engine::spent))
        {
            match self.spare.push(job) {
                Ok(()) => handed = true,
                Err(job) => {
                    self.held_spare.push(job);
                    break;
                }
            }
        }
        if let Some(engine) = engine.as_deref_mut()
            && self.engine_gen != 0
        {
            let generation = self.engine_gen;
            while let Some(item) = self
                .held_jobs
                .pop()
                .or_else(|| engine.next_load().map(|job| (generation, job)))
            {
                if item.0 != generation {
                    self.return_job(item.1);
                    continue;
                }
                match self.jobs.push(item) {
                    Ok(()) => handed = true,
                    Err(item) => {
                        self.held_jobs.push(item);
                        break;
                    }
                }
            }
        }
        let wake_loader = handed || std::mem::take(&mut self.wake_loader);
        if wake_loader && let Some(loader) = self.shared.loader.get() {
            loader.unpark();
        }
        let mut wake_follower = false;
        let parked = parked && self.engine_gen != 0;
        if parked != self.asked {
            self.asked = parked;
            self.shared.asked.store(parked, Ordering::Relaxed);
            wake_follower |= parked;
        }
        if self.copies {
            self.copy_unasked = false;
            if let Some(engine) = engine.as_deref()
                && let Some(at) = engine.wants_state()
                && self.copy_asked != Some(at)
            {
                match try_lock(&self.shared.copying) {
                    Some(mut copying) => {
                        copying.asked = Some(at);
                        copying.given = None;
                        copying.disk_version = None;
                        self.shared.copy_given.store(false, Ordering::Release);
                        self.copy_asked = Some(at);
                        wake_follower = true;
                    }
                    // Asked again at the next turn, which comes at once.
                    None => self.copy_unasked = true,
                }
            }
        }
        if wake_follower && let Some(follower) = self.shared.follower.get() {
            follower.unpark();
        }
        handed
    }
}

/// The follower thread's ends of the queues, and when it last published.
pub(crate) struct FollowerTables<A: App> {
    shared: Arc<TablesShared<A>>,
    partition: PartitionId,
    versions: spsc::Producer<Arc<dyn StateVersion>>,
    retired: spsc::Consumer<Arc<dyn StateVersion>>,
    /// A version published and not in the slot yet: a reader held its lock.
    unslotted: Option<Arc<dyn StateVersion>>,
    /// A version in the slot and not queued for the engine yet: the queue
    /// was full.
    unsent: Option<Arc<dyn StateVersion>>,
    /// A version in the slot and not published to the readers yet: one of
    /// them was copying the one before.
    unread: Option<Arc<dyn StateVersion>>,
    /// Disk-backed version staged for both `slot` and `disk.disk_slot`.
    unslotted_disk: Option<Arc<DiskVersion>>,
    /// Disk-backed fresh version waiting to be published to `readers`.
    unread_disk: Option<Arc<DiskVersion>>,
    /// Disk-backed checkpoint version waiting to be published to `readers`.
    unread_checkpoint: Option<Arc<DiskVersion>>,
    /// Most recent disk-backed `Fresh` version currently installed inside
    /// `readers` (kept pinned even before any caller opens a `View` on it).
    last_fresh_disk: Option<Arc<DiskVersion>>,
    /// Most recent disk-backed `Checkpoint` version currently installed inside
    /// `readers` (kept pinned even before any caller opens a checkpoint view).
    last_checkpoint_disk: Option<Arc<DiskVersion>>,
    /// The position of the version in the slot.
    slotted: Lsn,
    last: Option<Instant>,
    gap: Duration,
    floor: Duration,
    /// When it must step again though nothing else wakes it: a version is
    /// due early at the floor, or one waits for the slot or the queue.
    due: Option<Instant>,
    /// The check of the store's checkpoints against the device.
    bound: Bound,
}

/// What the check of the store's checkpoints needs and where it got to.
struct Bound {
    snapshot_every: u64,
    device_rate: Option<u64>,
    records_rate: Option<u64>,
    /// The newest snapshot it was checked at, with the position applied
    /// and the time then.
    seen: Option<(Lsn, Lsn, Instant)>,
}

impl Bound {
    /// The warning, if the store in memory writes its checkpoints faster
    /// than a tenth of the device takes, at `rate` records a second.
    fn warning(&self, core_bytes: u64, rate: f64) -> Option<String> {
        zr_state::checkpoint_bound(core_bytes, rate, self.snapshot_every, self.device_rate)
    }
}

impl<A: App> FollowerTables<A> {
    /// Stages `version` for the loader's slot and the readers if it is newer
    /// than what is already slotted or staged. Used when the standby's store
    /// published outside [`FollowerTables::step`] (after duplicating a copy or
    /// restoring an installed snapshot).
    pub(crate) fn note_version(&mut self, version: Arc<dyn StateVersion>) {
        if version.position() > self.slotted
            && self
                .unslotted
                .as_ref()
                .is_none_or(|held| held.position() < version.position())
        {
            self.unslotted = Some(version);
        }
    }

    /// Tries to put the staged version in the loader's slot without waiting.
    fn try_slot(&mut self) -> bool {
        let Some(version) = self.unslotted.take() else {
            return false;
        };
        match try_lock(&self.shared.slot) {
            Some(mut slot) => {
                *slot = version.clone();
                drop(slot);
                self.slotted = version.position();
                self.shared.moved.notify_all();
                self.unread = Some(version.clone());
                // Only queue versions for the partition thread while an engine
                // is mounted. One not queued yet is dropped here, on this
                // thread.
                if self.shared.engine_gen.load(Ordering::Acquire) != 0 {
                    self.unsent = Some(version);
                } else {
                    self.unsent = None;
                }
                true
            }
            None => {
                self.unslotted = Some(version);
                false
            }
        }
    }

    /// Stages `version` and tries to place it in the loader's slot right away,
    /// without blocking, so a newly promoted or rebuilt engine's first loads
    /// see it immediately.
    pub(crate) fn slot_or_note(&mut self, version: Arc<dyn StateVersion>) {
        self.note_version(version);
        let _ = self.try_slot();
    }

    /// Drains retired versions and runs reader housekeeping when the standby
    /// is gone, so held views still expire on time and retired versions drop.
    pub(crate) fn housekeep(&mut self) -> bool {
        let mut progress = false;
        while self.retired.pop().is_some() {
            progress = true;
        }
        self.unsent = None;
        self.due = None;
        self.shared.readers.housekeep(self.shared.clock.now());
        progress
    }

    /// One step, after the standby's: drops what the engine let go of,
    /// answers a copy the engine asks for, and publishes a version if one
    /// is due. Returns whether anything happened, and the note for health
    /// on the store's checkpoints if it changed (`Some(None)` clears it).
    pub(crate) fn step(
        &mut self,
        shared: &Shared<A>,
        replica: &Replica<A>,
        now: Instant,
    ) -> (bool, Option<Option<String>>) {
        let mut progress = false;
        if self.shared.follower.get().is_none() {
            let _ = self.shared.follower.set(std::thread::current());
            self.shared.readers.set_publisher(std::thread::current());
        }
        while self.retired.pop().is_some() {
            progress = true;
        }
        progress |= self.copy(shared, replica);
        let core = replica.core();
        let since = self
            .last
            .map_or(Duration::MAX, |last| now.saturating_duration_since(last));
        let early = self.shared.waiting.load(Ordering::SeqCst) > 0
            || self.shared.readers.waiting()
            || self.shared.asked.load(Ordering::Relaxed)
            || core.tables_wanted();
        self.due = None;
        if early
            && since < self.floor
            && let Some(last) = self.last
        {
            self.due = Some(last + self.floor);
        }
        if self.unslotted.is_none()
            && (since >= self.gap || (early && since >= self.floor))
            && let Some(version) = core.publish_tables()
        {
            self.last = Some(now);
            self.shared.published.fetch_add(1, Ordering::Relaxed);
            if since < self.gap {
                self.shared.published_early.fetch_add(1, Ordering::Relaxed);
            }
            self.note_version(version);
        }
        progress |= self.try_slot();
        if self.shared.engine_gen.load(Ordering::Acquire) == 0 {
            self.unsent = None;
        } else if let Some(version) = self.unsent.take() {
            match self.versions.push(version) {
                Ok(()) => {
                    shared.parts[self.partition as usize].wake();
                    progress = true;
                }
                Err(version) => self.unsent = Some(version),
            }
        }
        let tick = self.shared.clock.now();
        if let Some(version) = self.unread.take() {
            let read = Arc::new(TablesVersion::new(
                version.clone(),
                self.shared.kinds.clone(),
            ));
            if self.shared.readers.publish(read, tick).is_err() {
                self.unread = Some(version);
            }
        }
        self.shared.readers.housekeep(tick);
        if self.unslotted.is_some() || self.unsent.is_some() || self.unread.is_some() {
            // A reader holds the slot for the time it takes to copy a
            // reference, and the partition takes a version at each turn.
            let soon = now + RETRY;
            self.due = Some(self.due.map_or(soon, |due| due.min(soon)));
        }
        let note = self.check(core, replica.newest(), now);
        (progress, note)
    }

    /// Slots a freshly installed or copied disk version immediately, falling
    /// back to `unslotted_disk` if a loader currently holds the slot.
    pub(crate) fn slot_or_note_disk(&mut self, version: Arc<DiskVersion>) {
        self.unslotted_disk = Some(version);
        let _ = self.try_slot_disk();
    }

    /// Stages a newly sealed disk checkpoint snapshot for [`Readers::publish_checkpoint`].
    pub(crate) fn note_disk_checkpoint(&mut self, version: Arc<DiskVersion>) {
        if self
            .unread_checkpoint
            .as_ref()
            .is_none_or(|held| held.position() <= version.position())
        {
            self.unread_checkpoint = Some(version);
        }
    }

    fn try_slot_disk(&mut self) -> bool {
        let Some(version) = self.unslotted_disk.take() else {
            return false;
        };
        let Some(disk) = &self.shared.disk else {
            return false;
        };
        let Some(mut slot) = try_lock(&self.shared.slot) else {
            self.unslotted_disk = Some(version);
            return false;
        };
        if !disk.try_set(version.clone()) {
            drop(slot);
            self.unslotted_disk = Some(version);
            return false;
        }
        let dyn_ver: Arc<dyn StateVersion> = version.clone();
        *slot = dyn_ver.clone();
        drop(slot);
        self.slotted = version.position();
        self.shared.moved.notify_all();
        self.unread_disk = Some(version);
        if self.shared.engine_gen.load(Ordering::Acquire) != 0 {
            self.unsent = Some(dyn_ver);
        } else {
            self.unsent = None;
        }
        true
    }

    /// Collects the complete set of run [`FileId`]s currently protected from
    /// primary-directory checkpoint reclamation:
    /// - active non-exported pooled reader holds (`view_pool.pinned_files`),
    /// - the shared loader `disk_slot` and every in-flight loader checkout,
    /// - the newest published-but-unheld `Fresh` and `Checkpoint` snapshots,
    /// - staged `unslotted_disk`, `unread_disk`, and `unread_checkpoint` versions.
    pub(crate) fn collect_disk_pins(&self) -> BTreeSet<FileId> {
        let Some(disk) = &self.shared.disk else {
            return BTreeSet::new();
        };
        let mut pins = disk.view_pool.pinned_files(u64::from(self.partition));
        disk.collect_loader_pins(&mut pins);
        for ver in [
            self.unslotted_disk.as_ref(),
            self.unread_disk.as_ref(),
            self.unread_checkpoint.as_ref(),
            self.last_fresh_disk.as_ref(),
            self.last_checkpoint_disk.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            ver.extend_file_ids(&mut pins);
        }
        pins
    }

    /// Answers any pending single-node engine rebuild copy request once the
    /// disk-backed standby reaches the requested position.
    pub(crate) fn answer_disk_copy(
        &mut self,
        shared: &Shared<A>,
        applied: Lsn,
        make_copy: impl FnOnce() -> Result<(Core<A>, Arc<DiskVersion>), String>,
    ) -> bool {
        let Some(mut copying) = try_lock(&self.shared.copying) else {
            return false;
        };
        let Some(at) = copying.asked else {
            return false;
        };
        if applied < at {
            return false;
        }
        let mut staged = None;
        let given = if applied > at {
            Err(format!(
                "the standby is at {}, past the position {} the engine asked for",
                applied.0, at.0
            ))
        } else {
            match make_copy() {
                Ok((core, ver)) => {
                    staged = Some(ver);
                    Ok(core)
                }
                Err(why) => Err(why),
            }
        };
        copying.asked = None;
        copying.disk_version = staged.clone();
        copying.given = Some(given);
        drop(copying);
        if let Some(ver) = staged
            && ver.position() >= self.slotted
        {
            self.unslotted_disk = Some(ver);
            let _ = self.try_slot_disk();
        }
        self.shared.copy_given.store(true, Ordering::Release);
        shared.parts[self.partition as usize].wake();
        true
    }

    /// One publication and reader-housekeeping step for a disk-backed standby.
    pub(crate) fn step_disk(
        &mut self,
        shared: &Shared<A>,
        now: Instant,
        wanted: bool,
        mut publish: impl FnMut() -> Option<Arc<DiskVersion>>,
    ) -> bool {
        let mut progress = false;
        if self.shared.follower.get().is_none() {
            let _ = self.shared.follower.set(std::thread::current());
            self.shared.readers.set_publisher(std::thread::current());
        }
        while self.retired.pop().is_some() {
            progress = true;
        }
        let since = self
            .last
            .map_or(Duration::MAX, |last| now.saturating_duration_since(last));
        let early = self.shared.waiting.load(Ordering::SeqCst) > 0
            || self.shared.readers.waiting()
            || self.shared.asked.load(Ordering::Relaxed)
            || wanted;
        self.due = None;
        if early
            && since < self.floor
            && let Some(last) = self.last
        {
            self.due = Some(last + self.floor);
        }
        if self.unslotted_disk.is_none()
            && (since >= self.gap || (early && since >= self.floor))
            && let Some(version) = publish()
        {
            self.last = Some(now);
            self.shared.published.fetch_add(1, Ordering::Relaxed);
            if since < self.gap {
                self.shared.published_early.fetch_add(1, Ordering::Relaxed);
            }
            if version.position() >= self.slotted {
                self.unslotted_disk = Some(version);
            }
        }
        progress |= self.try_slot_disk();
        if self.shared.engine_gen.load(Ordering::Acquire) == 0 {
            self.unsent = None;
        } else if let Some(version) = self.unsent.take() {
            match self.versions.push(version) {
                Ok(()) => {
                    shared.parts[self.partition as usize].wake();
                    progress = true;
                }
                Err(version) => self.unsent = Some(version),
            }
        }
        let tick = self.shared.clock.now();
        if let Some(version) = self.unread_disk.take() {
            let snap = Arc::new(DiskSnapshot::new(version.clone()));
            if self.shared.readers.publish(snap, tick).is_ok() {
                self.last_fresh_disk = Some(version);
            } else {
                self.unread_disk = Some(version);
            }
        }
        if let Some(cp_version) = self.unread_checkpoint.take() {
            let snap = Arc::new(DiskSnapshot::new(cp_version.clone()));
            if self.shared.readers.publish_checkpoint(snap, tick).is_ok() {
                self.last_checkpoint_disk = Some(cp_version);
            } else {
                self.unread_checkpoint = Some(cp_version);
            }
        }
        self.shared.readers.housekeep(tick);
        if self.unslotted_disk.is_some()
            || self.unsent.is_some()
            || self.unread_disk.is_some()
            || self.unread_checkpoint.is_some()
        {
            let soon = now + RETRY;
            self.due = Some(self.due.map_or(soon, |due| due.min(soon)));
        }
        progress
    }

    /// Returns a handle to this partition's shared [`DiskTablesLink`], if disk-backed.
    pub(crate) fn disk_link(&self) -> Option<&Arc<DiskTablesLink>> {
        self.shared.disk.as_ref()
    }

    /// When it must step again though nothing else wakes its thread: also
    /// for the readers' housekeeping, while a view is held.
    pub(crate) fn due(&self) -> Option<Instant> {
        let readers = self
            .shared
            .readers
            .next_check()
            .map(|wait| Instant::now() + wait);
        self.due.into_iter().chain(readers).min()
    }

    /// Hands the engine a copy of the standby at the position it asks for,
    /// once the standby is there.
    fn copy(&mut self, shared: &Shared<A>, replica: &Replica<A>) -> bool {
        let Some(mut copying) = try_lock(&self.shared.copying) else {
            return false;
        };
        let Some(at) = copying.asked else {
            return false;
        };
        let applied = replica.core().applied();
        if applied < at {
            // The standby gets there: the engine decides nothing meanwhile.
            return false;
        }
        let mut staged = None;
        let given = if applied > at {
            Err(format!(
                "the standby is at {}, past the position {} the engine asked for",
                applied.0, at.0
            ))
        } else {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                replica.core().duplicate()
            })) {
                Ok(Ok(Some(core))) => {
                    // Taking the copy published the standby's store at its
                    // position, and the store does not publish that version
                    // again: it goes to the loader's slot here, or the
                    // engine built from the copy would read below R until
                    // the standby next wrote.
                    staged = core.tables_version();
                    Ok(core)
                }
                Ok(Ok(None)) => Err("the standby holds no version at its position".to_string()),
                Ok(Err(e)) => Err(e.to_string()),
                Err(payload) => Err(format!(
                    "the application panicked: {}",
                    panic_text(&*payload)
                )),
            }
        };
        copying.asked = None;
        copying.disk_version = None;
        copying.given = Some(given);
        drop(copying);
        if let Some(version) = staged {
            self.note_version(version);
        }
        self.shared.copy_given.store(true, Ordering::Release);
        shared.parts[self.partition as usize].wake();
        true
    }

    /// Checks the store's checkpoints against the device: at the first
    /// step with the stated rate, and at each new snapshot with the rate
    /// measured since the one before, or the stated one if higher.
    fn check(&mut self, core: &Core<A>, newest: Lsn, now: Instant) -> Option<Option<String>> {
        let applied = core.applied();
        let Some((snapshot, from, then)) = self.bound.seen else {
            self.bound.seen = Some((newest, applied, now));
            let stated = self.bound.records_rate? as f64;
            return Some(self.bound.warning(core.tables_checkpoint_bytes(), stated));
        };
        if newest <= snapshot {
            return None;
        }
        self.bound.seen = Some((newest, applied, now));
        let seconds = now.saturating_duration_since(then).as_secs_f64();
        let measured = if seconds > 0.0 {
            applied.0.saturating_sub(from.0) as f64 / seconds
        } else {
            0.0
        };
        let rate = measured.max(self.bound.records_rate.unwrap_or(0) as f64);
        Some(self.bound.warning(core.tables_checkpoint_bytes(), rate))
    }
}

/// A loader's ends of one partition's queues, and the hint jobs it holds.
pub(crate) struct LoaderPart<A: App> {
    shared: Arc<TablesShared<A>>,
    partition: PartitionId,
    jobs: spsc::Consumer<(u64, LoadJob)>,
    done: spsc::Producer<(u64, LoadJob)>,
    spare: spsc::Consumer<LoadJob>,
    hints: mpsc::Receiver<(TableId, SmallBytes)>,
    /// Hint jobs free to be asked.
    pool: Vec<LoadJob>,
    /// A completed job that found `done` full (possible briefly across rapid
    /// view changes while stale loads drain). Never silently dropped.
    unsent: Option<(u64, LoadJob)>,
    /// Whether it panicked; then it runs nothing more.
    broken: bool,
}

impl<A: App> LoaderPart<A> {
    /// Reads `job` from `version`, and again from a newer one if one was
    /// published while it read, up to [`READS`] times in all.
    ///
    /// For disk-backed partitions, point lookups execute through
    /// [`DiskVersion::lookup_grouped`] using the worker thread's reusable
    /// 20-block [`LoaderPool`], routing any isolated [`RangeDamage`] entries
    /// to the standby follower.
    fn read(
        &self,
        job: &mut LoadJob,
        version: &mut Arc<dyn StateVersion>,
        pool_slot: &mut Option<(usize, usize, LoaderPool)>,
    ) {
        if let Some(disk) = &self.shared.disk {
            for _ in 0..READS {
                let checkout = disk.checkout_newest();
                let dv = Arc::clone(checkout.version());
                let bs = dv.block_size();
                let align = dv.read_align();
                let pool = match pool_slot.take() {
                    Some((pbs, palign, pool)) if pbs == bs && palign == align => pool,
                    _ => LoaderPool::new(bs, align),
                };
                let grouped = GroupedDiskVersion {
                    inner: dv,
                    pool: Mutex::new(pool),
                    disk: Arc::clone(disk),
                    follower: self.shared.follower.get().cloned(),
                };
                job.run(&grouped);
                *pool_slot = Some((bs, align, grouped.into_pool()));
                drop(checkout);
                if disk.newest_position() <= job.read_at() {
                    return;
                }
            }
            return;
        }
        for _ in 0..READS {
            job.run(&**version);
            let newest = self.shared.newest();
            if newest.position() <= job.read_at() {
                return;
            }
            *version = newest;
        }
    }

    /// Runs what the partition asked for and what the edges hinted.
    /// Returns whether there was anything.
    fn round(
        &mut self,
        shared: &Shared<A>,
        pool_slot: &mut Option<(usize, usize, LoaderPool)>,
    ) -> bool {
        let mut worked = false;
        let mut pushed = false;
        while let Some(job) = self.spare.pop() {
            if job.is_hint() {
                self.pool.push(job);
            }
            // Non-hint jobs returned here belong to dropped engines and are
            // freed on this thread rather than on the partition thread.
            worked = true;
        }
        if let Some((generation, job)) = self.unsent.take() {
            let live = self.shared.engine_gen.load(Ordering::Acquire);
            if job.is_hint() {
                if live == 0 {
                    self.pool.push(job);
                    worked = true;
                } else {
                    match self.done.push((0, job)) {
                        Ok(()) => {
                            worked = true;
                            pushed = true;
                        }
                        Err(item) => {
                            self.unsent = Some(item);
                            shared.parts[self.partition as usize].wake();
                            return worked;
                        }
                    }
                }
            } else if generation != live {
                worked = true;
            } else {
                match self.done.push((generation, job)) {
                    Ok(()) => {
                        worked = true;
                        pushed = true;
                    }
                    Err(item) => {
                        self.unsent = Some(item);
                        shared.parts[self.partition as usize].wake();
                        return worked;
                    }
                }
            }
        }
        if self.jobs.is_empty() && self.hints.is_empty() {
            if pushed {
                shared.parts[self.partition as usize].wake();
            }
            return worked;
        }
        let mut version = self.shared.newest();
        while let Some((generation, mut job)) = self.jobs.pop() {
            if generation != self.shared.engine_gen.load(Ordering::Acquire) {
                worked = true;
                continue;
            }
            self.read(&mut job, &mut version, pool_slot);
            if generation != self.shared.engine_gen.load(Ordering::Acquire) {
                worked = true;
                continue;
            }
            match self.done.push((generation, job)) {
                Ok(()) => {
                    worked = true;
                    pushed = true;
                }
                Err(item) => {
                    self.unsent = Some(item);
                    pushed = true;
                    break;
                }
            }
        }
        if self.unsent.is_none() {
            while !self.hints.is_empty() {
                if !self.jobs.is_empty() {
                    break;
                }
                if self.shared.engine_gen.load(Ordering::Acquire) == 0 {
                    while self.hints.pop().is_some() {
                        worked = true;
                    }
                    break;
                }
                if self.pool.is_empty() {
                    while let Some(job) = self.spare.pop() {
                        if job.is_hint() {
                            self.pool.push(job);
                        }
                        worked = true;
                    }
                }
                let Some(mut job) = self.pool.pop() else {
                    break;
                };
                let Some((table, key)) = self.hints.pop() else {
                    self.pool.push(job);
                    break;
                };
                job.rehint(table, &key);
                self.read(&mut job, &mut version, pool_slot);
                if self.shared.engine_gen.load(Ordering::Acquire) == 0 {
                    self.pool.push(job);
                    worked = true;
                    continue;
                }
                match self.done.push((0, job)) {
                    Ok(()) => {
                        worked = true;
                        pushed = true;
                    }
                    Err(item) => {
                        self.unsent = Some(item);
                        pushed = true;
                        break;
                    }
                }
            }
        }
        if pushed {
            shared.parts[self.partition as usize].wake();
        }
        worked
    }
}

enum LoaderCmd<A: App> {
    Take {
        part: Box<LoaderPart<A>>,
        reply: std_mpsc::SyncSender<Result<(), Box<LoaderPart<A>>>>,
    },
    GiveUp {
        partition: PartitionId,
        reply: std_mpsc::SyncSender<bool>,
    },
}

struct LoaderPending<A: App> {
    queue: VecDeque<LoaderCmd<A>>,
    closed: bool,
}

/// Control inbox letting a live replication group hand a partition's
/// [`LoaderPart`] to its fixed loader worker thread and take it back without
/// restarting the thread.
pub(crate) struct LoaderInbox<A: App> {
    thread: OnceLock<Thread>,
    has_cmd: AtomicBool,
    pending: Mutex<LoaderPending<A>>,
}

impl<A: App> LoaderInbox<A> {
    pub(crate) fn new() -> LoaderInbox<A> {
        LoaderInbox {
            thread: OnceLock::new(),
            has_cmd: AtomicBool::new(false),
            pending: Mutex::new(LoaderPending {
                queue: VecDeque::new(),
                closed: false,
            }),
        }
    }

    pub(crate) fn set_thread(&self, thread: Thread) {
        let _ = self.thread.set(thread);
    }

    fn wake(&self) {
        fence(Ordering::SeqCst);
        if let Some(thread) = self.thread.get() {
            thread.unpark();
        }
    }

    fn has_pending(&self) -> bool {
        self.has_cmd.load(Ordering::Acquire)
    }

    pub(crate) fn take(&self, part: LoaderPart<A>) -> Result<(), String> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        {
            let mut pending = lock(&self.pending);
            if pending.closed {
                return Err("the loader thread has stopped".to_string());
            }
            pending.queue.push_back(LoaderCmd::Take {
                part: Box::new(part),
                reply: tx,
            });
            self.has_cmd.store(true, Ordering::Release);
        }
        self.wake();
        match rx.recv() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(returned)) => Err(format!(
                "the loader thread could not take partition {}",
                returned.partition
            )),
            Err(_) => Err("the loader thread stopped before taking the partition".to_string()),
        }
    }

    pub(crate) fn give_up(&self, partition: PartitionId) -> bool {
        let (tx, rx) = std_mpsc::sync_channel(1);
        {
            let mut pending = lock(&self.pending);
            if pending.closed {
                return false;
            }
            pending.queue.push_back(LoaderCmd::GiveUp {
                partition,
                reply: tx,
            });
            self.has_cmd.store(true, Ordering::Release);
        }
        self.wake();
        rx.recv().unwrap_or(false)
    }

    fn drain(&self, parts: &mut Vec<LoaderPart<A>>, stopping: bool) -> bool {
        if !self.has_cmd.load(Ordering::Acquire) {
            return false;
        }
        let cmds = {
            let mut pending = lock(&self.pending);
            self.has_cmd.store(false, Ordering::Release);
            std::mem::take(&mut pending.queue)
        };
        if cmds.is_empty() {
            return false;
        }
        for cmd in cmds {
            match cmd {
                LoaderCmd::Take { part, reply } => {
                    let pid = part.partition;
                    if stopping || parts.iter().any(|existing| existing.partition == pid) {
                        let _ = reply.send(Err(part));
                    } else {
                        let _ = part.shared.loader.set(std::thread::current());
                        parts.push(*part);
                        let _ = reply.send(Ok(()));
                    }
                }
                LoaderCmd::GiveUp { partition, reply } => {
                    if let Some(at) = parts.iter().position(|p| p.partition == partition) {
                        let removed = parts.remove(at);
                        drop(removed);
                        let _ = reply.send(true);
                    } else {
                        let _ = reply.send(false);
                    }
                }
            }
        }
        true
    }

    pub(crate) fn close(&self) {
        let dropped = {
            let mut pending = lock(&self.pending);
            pending.closed = true;
            self.has_cmd.store(false, Ordering::Release);
            std::mem::take(&mut pending.queue)
        };
        drop(dropped);
    }
}

struct CloseLoaderInboxOnDrop<'a, A: App>(&'a LoaderInbox<A>);

impl<A: App> Drop for CloseLoaderInboxOnDrop<'_, A> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// The body of a loader thread: runs the loads of its partitions until the
/// runtime's workers stop.
fn run<A: App>(shared: Arc<Shared<A>>, parts: Vec<LoaderPart<A>>) {
    run_inner(shared, parts, None);
}

fn run_with_inbox<A: App>(
    shared: Arc<Shared<A>>,
    parts: Vec<LoaderPart<A>>,
    inbox: Arc<LoaderInbox<A>>,
) {
    inbox.set_thread(std::thread::current());
    run_inner(shared, parts, Some(inbox));
}

fn run_inner<A: App>(
    shared: Arc<Shared<A>>,
    mut parts: Vec<LoaderPart<A>>,
    inbox: Option<Arc<LoaderInbox<A>>>,
) {
    let _close_guard = inbox.as_deref().map(CloseLoaderInboxOnDrop);
    for part in &parts {
        let _ = part.shared.loader.set(std::thread::current());
    }
    let mut loader_pool: Option<(usize, usize, LoaderPool)> = None;
    while !shared.workers_stop.load(Ordering::SeqCst) {
        let mut worked = false;
        if let Some(inbox) = inbox.as_deref()
            && inbox.drain(&mut parts, shared.workers_stop.load(Ordering::SeqCst))
        {
            worked = true;
        }
        let mut waiting = false;
        for part in &mut parts {
            if part.broken {
                continue;
            }
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                part.round(&shared, &mut loader_pool)
            })) {
                Ok(moved) => {
                    worked |= moved;
                    waiting |= part.unsent.is_some();
                }
                Err(payload) => {
                    // The loads it held never come back: their requests
                    // are refused once `load_wait_ms` has passed.
                    part.broken = true;
                    let reason = format!("panicked: {}", panic_text(&*payload));
                    let mut errors = lock(&shared.follower_errors);
                    errors.push((part.partition, LOADER.to_string(), reason.clone()));
                    drop(errors);
                    shared.emit_event(
                        EventLevel::Error,
                        Some(part.partition),
                        EventKind::ComponentStopped {
                            component: "loader",
                            id: Some(part.partition),
                            reason: &reason,
                        },
                    );
                }
            }
        }
        if !worked {
            fence(Ordering::SeqCst);
            if inbox.as_deref().is_some_and(LoaderInbox::has_pending)
                || shared.workers_stop.load(Ordering::SeqCst)
            {
                continue;
            }
            if parts.is_empty() && inbox.is_some() {
                std::thread::park();
            } else {
                std::thread::park_timeout(if waiting { RETRY } else { LOADER_IDLE });
            }
        }
    }
    if let Some(inbox) = inbox.as_deref() {
        inbox.close();
    }
}

/// Spawns the loader threads for `loader_parts`, dividing partitions across
/// them in the same order `runtime::loaded` reports on shutdown.
pub(crate) fn spawn<A: App>(
    lease: &Lease,
    shared: &Arc<Shared<A>>,
    loader_parts: Vec<LoaderPart<A>>,
    workers: &mut Vec<HeldThread>,
) -> io::Result<()> {
    if loader_parts.is_empty() {
        return Ok(());
    }
    let count = shared.cfg.loaders.clamp(1, loader_parts.len());
    let mut groups: Vec<Vec<_>> = (0..count).map(|_| Vec::new()).collect();
    for (at, part) in loader_parts.into_iter().enumerate() {
        groups[at % count].push(part);
    }
    for (at, group) in groups.into_iter().enumerate() {
        let shared = shared.clone();
        let handle = lease.spawn(&format!("zr-load-{at}"), None, move || run(shared, group))?;
        workers.push(handle);
    }
    Ok(())
}

/// Spawns a fixed pool of loader threads (`inboxes.len()`) listening on
/// `inboxes`, indexed by `partition % inboxes.len()`, so empty partition slots
/// in a replication group can attach and detach tables dynamically.
pub(crate) fn spawn_with_inboxes<A: App>(
    lease: &Lease,
    shared: &Arc<Shared<A>>,
    loader_parts: Vec<LoaderPart<A>>,
    inboxes: &[Arc<LoaderInbox<A>>],
    workers: &mut Vec<HeldThread>,
) -> io::Result<()> {
    if inboxes.is_empty() {
        return Ok(());
    }
    let count = inboxes.len();
    let mut groups: Vec<Vec<_>> = (0..count).map(|_| Vec::new()).collect();
    for part in loader_parts {
        let bucket = part.partition as usize % count;
        groups[bucket].push(part);
    }
    for (at, (group, inbox)) in groups.into_iter().zip(inboxes).enumerate() {
        let shared = shared.clone();
        let inbox_for_thread = inbox.clone();
        let handle = match lease.spawn(&format!("zr-load-{at}"), None, move || {
            run_with_inbox(shared, group, inbox_for_thread)
        }) {
            Ok(handle) => handle,
            Err(err) => {
                for inbox in inboxes {
                    inbox.close();
                }
                return Err(err);
            }
        };
        inbox.set_thread(handle.thread().clone());
        workers.push(handle);
    }
    Ok(())
}

/// What one partition's threads are each given.
pub(crate) struct Link<A: App> {
    pub(crate) shared: Arc<TablesShared<A>>,
    pub(crate) partition: PartitionTables<A>,
    pub(crate) follower: FollowerTables<A>,
    pub(crate) loader: LoaderPart<A>,
}

/// The settings a link takes.
pub(crate) struct TablesConfig {
    pub(crate) loads_max: usize,
    pub(crate) publish_gap: Duration,
    pub(crate) publish_floor: Duration,
    pub(crate) readers: ReaderSettings,
    pub(crate) snapshot_every: u64,
    pub(crate) device_rate: Option<u64>,
    pub(crate) records_rate: Option<u64>,
    /// The kinds of the application's tables, and the clock its readers'
    /// views are timed by.
    pub(crate) kinds: Arc<[(TableId, TableKind)]>,
    pub(crate) clock: Arc<dyn Clock>,
}

impl TablesConfig {
    /// Derives the table-linking settings from the runtime configuration and
    /// application table declarations.
    pub(crate) fn new<A: App>(
        cfg: &RuntimeConfig,
        app: &A,
        clock: &Arc<dyn Clock>,
    ) -> TablesConfig {
        TablesConfig {
            loads_max: cfg.engine.loads_max,
            publish_gap: cfg.publish_gap,
            publish_floor: cfg.publish_floor,
            readers: cfg.readers.clone(),
            snapshot_every: cfg.snapshot_every,
            device_rate: cfg.device_rate,
            records_rate: cfg.records_rate,
            kinds: TablesVersion::kinds(app.tables()),
            clock: clock.clone(),
        }
    }
}

/// Links an engine's tables to the other threads, its loader's slot seeded
/// with the version the engine was built with. `None` for an application
/// with no tables; an error if the engine was built with no version.
pub(crate) fn link<A: App>(
    residency: Option<Arc<zr_engine::Residency>>,
    head: Option<Arc<dyn StateVersion>>,
    partition: PartitionId,
    cfg: &TablesConfig,
) -> Option<Result<Link<A>, &'static str>> {
    let residency = residency?;
    let Some(head) = head else {
        return Some(Err(
            "the engine of an application with tables was built with no version of its store",
        ));
    };
    Some(Ok(link_parts(residency, head, partition, cfg, 1, true)))
}

/// Links a group replica's standby tables to the follower, loader, readers and
/// partition thread before any primary engine has been promoted.
pub(crate) fn link_standby<A: App>(
    standby: &Replica<A>,
    partition: PartitionId,
    engine_cfg: &EngineConfig,
    cfg: &TablesConfig,
) -> Result<Link<A>, &'static str> {
    let Some(head) = standby.core().tables_version() else {
        return Err(
            "the standby of an application with tables was built with no version of its store",
        );
    };
    let residency = Arc::new(Residency::for_config(
        standby.core().app().tables(),
        engine_cfg.state_table_bytes,
    ));
    Ok(link_parts(residency, head, partition, cfg, 0, false))
}

/// Links a disk-backed partition's engine, standby, grouped loader,
/// and [`ViewPool`]-registered readers.
#[allow(
    clippy::too_many_arguments,
    reason = "wires shared cache tracker, view pool, export-aware dir, and initial checkpoint"
)]
pub(crate) fn link_disk<A: App>(
    residency: Arc<Residency>,
    head: &DiskVersion,
    checkpoint: Option<&DiskVersion>,
    partition: PartitionId,
    state_dir: Arc<dyn Dir>,
    view_pool: Arc<ViewPool>,
    export_bytes: u64,
    cache_tracker: Arc<SharedCacheTracker>,
    device: Arc<SharedDeviceState>,
    initial_health: DiskStoreHealth,
    sealing: Option<zr_state::DiskStoreSealing>,
    cfg: &TablesConfig,
) -> (Link<A>, Arc<ExportAwareDir>, Arc<DiskVersion>) {
    link_disk_inner(
        residency,
        head,
        checkpoint,
        partition,
        state_dir,
        view_pool,
        export_bytes,
        cache_tracker,
        device,
        initial_health,
        sealing,
        cfg,
        1,
        true,
    )
}

/// Links a group replica's disk-backed standby tables before any primary engine
/// has been promoted (`engine_gen = 0`, `copies = false`).
#[allow(
    clippy::too_many_arguments,
    reason = "wires shared cache tracker, view pool, export-aware dir, and initial checkpoint"
)]
pub(crate) fn link_disk_standby<A: App>(
    residency: Arc<Residency>,
    head: &DiskVersion,
    checkpoint: Option<&DiskVersion>,
    partition: PartitionId,
    state_dir: Arc<dyn Dir>,
    view_pool: Arc<ViewPool>,
    export_bytes: u64,
    cache_tracker: Arc<SharedCacheTracker>,
    device: Arc<SharedDeviceState>,
    initial_health: DiskStoreHealth,
    sealing: Option<zr_state::DiskStoreSealing>,
    cfg: &TablesConfig,
) -> (Link<A>, Arc<ExportAwareDir>, Arc<DiskVersion>) {
    link_disk_inner(
        residency,
        head,
        checkpoint,
        partition,
        state_dir,
        view_pool,
        export_bytes,
        cache_tracker,
        device,
        initial_health,
        sealing,
        cfg,
        0,
        false,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "wires shared cache tracker, view pool, export-aware dir, and initial checkpoint"
)]
fn link_disk_inner<A: App>(
    residency: Arc<Residency>,
    head: &DiskVersion,
    checkpoint: Option<&DiskVersion>,
    partition: PartitionId,
    state_dir: Arc<dyn Dir>,
    view_pool: Arc<ViewPool>,
    export_bytes: u64,
    cache_tracker: Arc<SharedCacheTracker>,
    device: Arc<SharedDeviceState>,
    initial_health: DiskStoreHealth,
    sealing: Option<zr_state::DiskStoreSealing>,
    cfg: &TablesConfig,
    engine_gen: u64,
    copies: bool,
) -> (Link<A>, Arc<ExportAwareDir>, Arc<DiskVersion>) {
    let readers = Readers::new(cfg.readers.clone(), cfg.clock.clone());
    let view_dir =
        view_pool.register_partition(u64::from(partition), state_dir, export_bytes, &readers);
    let view_dyn: Arc<dyn Dir> = view_dir.clone();
    let head_ver = Arc::new(head.with_dir(view_dyn.clone()));
    let now = cfg.clock.now();
    let published_fresh = readers
        .publish(Arc::new(DiskSnapshot::new(head_ver.clone())), now)
        .is_ok();
    let initial_cp = checkpoint.map(|cp| Arc::new(cp.with_dir(view_dyn)));
    let published_cp = initial_cp.as_ref().is_some_and(|cp_ver| {
        readers
            .publish_checkpoint(Arc::new(DiskSnapshot::new(cp_ver.clone())), now)
            .is_ok()
    });
    let disk_link = DiskTablesLink::new(
        head_ver.clone(),
        view_dir.clone(),
        view_pool,
        cache_tracker,
        device.clone(),
        initial_health,
        sealing,
    );
    device.register_link(partition, &disk_link);
    let head_dyn: Arc<dyn StateVersion> = head_ver.clone();
    let mut link = link_parts_with_readers(
        residency,
        head_dyn,
        readers,
        Some(disk_link),
        partition,
        cfg,
        engine_gen,
        copies,
    );
    if published_fresh {
        link.follower.last_fresh_disk = Some(head_ver.clone());
    } else {
        link.follower.unread_disk = Some(head_ver.clone());
    }
    if let Some(cp_ver) = initial_cp {
        if published_cp {
            link.follower.last_checkpoint_disk = Some(cp_ver);
        } else {
            link.follower.unread_checkpoint = Some(cp_ver);
        }
    }
    (link, view_dir, head_ver)
}

fn link_parts<A: App>(
    residency: Arc<Residency>,
    head: Arc<dyn StateVersion>,
    partition: PartitionId,
    cfg: &TablesConfig,
    engine_gen: u64,
    copies: bool,
) -> Link<A> {
    // The readers start from the initial version the engine or standby holds.
    let readers = Readers::new(cfg.readers.clone(), cfg.clock.clone());
    let first = Arc::new(TablesVersion::new(head.clone(), cfg.kinds.clone()));
    let _ = readers.publish(first, cfg.clock.now());
    link_parts_with_readers(
        residency, head, readers, None, partition, cfg, engine_gen, copies,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal constructor shared by in-memory and disk-backed table links"
)]
fn link_parts_with_readers<A: App>(
    residency: Arc<Residency>,
    head: Arc<dyn StateVersion>,
    readers: Readers,
    disk: Option<Arc<DiskTablesLink>>,
    partition: PartitionId,
    cfg: &TablesConfig,
    engine_gen: u64,
    copies: bool,
) -> Link<A> {
    let slotted = head.position();
    let (versions_tx, versions_rx) = spsc::channel(VERSIONS);
    let (retired_tx, retired_rx) = spsc::channel(RETIRED);
    let loads = cfg.loads_max.max(1);
    let (jobs_tx, jobs_rx) = spsc::channel(loads);
    let (done_tx, done_rx) = spsc::channel(loads + HINTS);
    let (spare_tx, spare_rx) = spsc::channel(loads + HINTS);
    let (hints_tx, hints_rx) = mpsc::channel(HINT_QUEUE);
    let shared = Arc::new(TablesShared {
        slot: Mutex::new(head),
        moved: Condvar::new(),
        waiting: AtomicUsize::new(0),
        asked: AtomicBool::new(false),
        hints: hints_tx,
        residency,
        engine_gen: AtomicU64::new(engine_gen),
        loader: OnceLock::new(),
        follower: OnceLock::new(),
        copying: Mutex::new(Copying {
            asked: None,
            given: None,
            disk_version: None,
        }),
        copy_given: AtomicBool::new(false),
        hints_sent: AtomicU64::new(0),
        hints_dropped: AtomicU64::new(0),
        published: AtomicU64::new(0),
        published_early: AtomicU64::new(0),
        health: Mutex::new(TablesHealth::default()),
        readers,
        disk,
        kinds: cfg.kinds.clone(),
        clock: cfg.clock.clone(),
    });
    Link {
        partition: PartitionTables {
            shared: shared.clone(),
            versions: versions_rx,
            retired: retired_tx,
            jobs: jobs_tx,
            done: done_rx,
            spare: spare_tx,
            held_jobs: Vec::with_capacity(loads),
            held_spare: Vec::with_capacity(loads + HINTS),
            held_retired: Vec::with_capacity(RETIRED),
            engine_gen,
            next_gen: engine_gen,
            copies,
            wake_loader: false,
            copy_asked: None,
            copy_unasked: false,
            asked: false,
            health_behind: false,
            disk_halted: false,
        },
        follower: FollowerTables {
            shared: shared.clone(),
            partition,
            versions: versions_tx,
            retired: retired_rx,
            unslotted: None,
            unsent: None,
            unread: None,
            unslotted_disk: None,
            unread_disk: None,
            unread_checkpoint: None,
            last_fresh_disk: None,
            last_checkpoint_disk: None,
            slotted,
            last: None,
            gap: cfg.publish_gap,
            floor: cfg.publish_floor,
            due: None,
            bound: Bound {
                snapshot_every: cfg.snapshot_every,
                device_rate: cfg.device_rate,
                records_rate: cfg.records_rate,
                seen: None,
            },
        },
        loader: LoaderPart {
            shared: shared.clone(),
            partition,
            jobs: jobs_rx,
            done: done_tx,
            spare: spare_rx,
            hints: hints_rx,
            pool: (0..HINTS).map(|_| LoadJob::hint(TableId(0), &[])).collect(),
            unsent: None,
            broken: false,
        },
        shared,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use zr_base::{Rng, SmallBytes};
    use zr_core::RefusalCode;
    use zr_engine::{EngineStats, Outcome};
    use zr_testkit::shelf::{Command, Shelf};

    use crate::config::RuntimeConfig;
    use crate::{Call, EdgeEvent, EdgePort, Origin, Runtime};

    /// How long a test waits for an answer before it fails.
    const LONG: Duration = Duration::from_secs(60);

    fn start(partitions: u32, tune: impl FnOnce(&mut RuntimeConfig)) -> Runtime<Shelf> {
        Runtime::builder(Shelf::new())
            .partitions(partitions)
            .configure(tune)
            .memory()
            .start()
            .expect("the runtime starts")
    }

    fn item(n: u64) -> Vec<u8> {
        format!("item-{n:07}").into_bytes()
    }

    fn stats(runtime: &Runtime<Shelf>, partition: u32) -> EngineStats {
        runtime
            .handle()
            .stats(partition)
            .wait()
            .expect("the partition answers")
    }

    /// 64 readers wait on positions of a partition's store, each on a
    /// thread of its own, so that its standby publishes as often as the
    /// floor lets it, while commands that read ranges miss on the
    /// partition's thread and their loads run on the loader's: the loads
    /// that come back read below R are under 1% of the loads.
    #[test]
    fn loads_are_not_dropped_under_many_waits_across_threads() {
        let runtime = start(1, |_| {});
        let handle = runtime.handle();
        let tables = runtime.shared.parts[0]
            .tables()
            .expect("the shelf has tables");
        let stop = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..64)
            .map(|_| {
                let (tables, stop) = (Arc::clone(&tables), Arc::clone(&stop));
                thread::spawn(move || {
                    let mut waits = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let at = tables.newest().position().next();
                        tables.wait(at, Duration::from_millis(5));
                        waits += 1;
                    }
                    waits
                })
            })
            .collect();
        // Items spread thin over a wide space of keys, then sums over short
        // ranges that start anywhere in it: each misses and asks for a load,
        // and writes its sum, so the standby has a version to publish after
        // nearly every record.
        let mut rng = Rng::new(11);
        let puts: Vec<_> = (0..4_096)
            .map(|_| {
                let key = item(rng.below(1 << 20));
                let value = rng.next_u64().to_le_bytes().to_vec();
                let put = Command::Put {
                    item: key.clone(),
                    value,
                };
                handle.command(key, put)
            })
            .collect();
        for call in puts {
            assert!(matches!(call.wait(), Outcome::Accepted { .. }));
        }
        let mut sums = 0u64;
        for round in 0..240 {
            let calls: Vec<_> = (0..32)
                .map(|_| {
                    let from = rng.below(1 << 20);
                    let sum = Command::Sum {
                        from: item(from),
                        to: item(from + 1 + rng.below(64)),
                        tag: format!("sum-{}", rng.below(16)).into_bytes(),
                    };
                    handle.command(b"sums".to_vec(), sum)
                })
                .collect();
            for call in calls {
                assert!(
                    matches!(call.wait(), Outcome::Accepted { .. }),
                    "every sum is accepted"
                );
                sums += 1;
            }
            if round + 1 >= 80 && tables.published_early.load(Ordering::Relaxed) >= 100 {
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        let waits: u64 = readers.into_iter().map(|r| r.join().unwrap()).sum();
        let s = stats(&runtime, 0);
        let early = tables.published_early.load(Ordering::Relaxed);
        let published = tables.published.load(Ordering::Relaxed);
        println!(
            "{sums} sums, {} loads, {} dropped, {published} versions published, {early} early, \
             {waits} waits",
            s.loads, s.loads_dropped
        );
        assert!(s.loads >= sums / 2, "{} loads for {sums} sums", s.loads);
        assert!(
            early >= 100,
            "the readers made the standby publish {early} of {published} times"
        );
        assert!(
            s.loads_dropped * 100 < s.loads,
            "{} of {} loads dropped",
            s.loads_dropped,
            s.loads
        );
        assert_eq!(s.table_refusals, 0);
        runtime.shutdown();
    }

    /// Eight threads bump 512 items over two partitions, with one loader
    /// for both and tables at their smallest; then puts of other items
    /// fill the tables until every bumped item is evicted, while each
    /// standby publishes on its own thread; then the eight threads bump the
    /// same items again, each read again from the store's versions. Each
    /// item's replies are every number from 0 up, each once.
    #[test]
    fn bumps_are_counted_once_across_threads() {
        const ITEMS: u64 = 512;
        // The tables keep two records' entries free, 8,192 of their 16,384
        // at the least, and a written entry is passed over once before it
        // is evicted: 30,000 puts on each partition move the hand over
        // every entry twice.
        const COLD: u64 = 60_000;
        type Senders = Vec<thread::JoinHandle<(Vec<(u64, u64)>, u64)>>;
        let runtime = start(2, |cfg| {
            cfg.engine.state_table_bytes = 0;
            cfg.loaders = 1;
        });
        let bumps = |phase: u64| -> Senders {
            (0..8u64)
                .map(|t| {
                    let handle = runtime.handle();
                    thread::spawn(move || {
                        let mut rng = Rng::new(16 * phase + t + 1);
                        let (mut seen, mut refused) = (Vec::new(), 0u64);
                        for _ in 0..125 {
                            let calls: Vec<_> = (0..8)
                                .map(|_| {
                                    let n = rng.below(ITEMS);
                                    let bump = Command::Bump { item: item(n) };
                                    (n, handle.command(item(n), bump))
                                })
                                .collect();
                            for (n, call) in calls {
                                match call.wait() {
                                    Outcome::Accepted { reply, .. } => seen.push((n, reply)),
                                    Outcome::Refused(r) if r.code == RefusalCode::Overloaded => {
                                        refused += 1
                                    }
                                    _ => {
                                        panic!("a bump was neither accepted nor refused at a bound")
                                    }
                                }
                            }
                        }
                        (seen, refused)
                    })
                })
                .collect()
        };
        let join = |senders: Senders, by_item: &mut BTreeMap<u64, Vec<u64>>| -> u64 {
            let mut refused = 0;
            for sender in senders {
                let (seen, more) = sender.join().unwrap();
                refused += more;
                for (n, reply) in seen {
                    by_item.entry(n).or_default().push(reply);
                }
            }
            refused
        };
        let mut by_item = BTreeMap::new();
        let mut refused = join(bumps(0), &mut by_item);
        // A put is refused only at a bound, while the standby has yet to
        // publish what would let the hand evict.
        let cold = |outcome: Outcome<Shelf>| match outcome {
            Outcome::Accepted { .. } => 0,
            Outcome::Refused(r) if r.code == RefusalCode::Overloaded => 1,
            _ => panic!("a put was neither accepted nor refused at a bound"),
        };
        let before = (stats(&runtime, 0), stats(&runtime, 1));
        let handle = runtime.handle();
        let mut calls = VecDeque::new();
        for n in 0..COLD {
            let put = Command::Put {
                item: format!("cold-{n:07}").into_bytes(),
                value: n.to_le_bytes().to_vec(),
            };
            calls.push_back(handle.command(format!("cold-{n:07}").into_bytes(), put));
            if calls.len() == 64 {
                let call: Call<Outcome<Shelf>> = calls.pop_front().expect("one is on its way");
                refused += cold(call.wait());
            }
        }
        for call in calls {
            refused += cold(call.wait());
        }
        refused += join(bumps(1), &mut by_item);
        let mut accepted = 0;
        for (n, replies) in &mut by_item {
            replies.sort_unstable();
            let all: Vec<u64> = (0..replies.len() as u64).collect();
            assert_eq!(*replies, all, "the replies of item {n}");
            accepted += replies.len();
        }
        let (a, b) = (stats(&runtime, 0), stats(&runtime, 1));
        let evicted = a.evicted + b.evicted;
        let first = before.0.misses + before.1.misses;
        let again = a.misses + b.misses - first;
        println!(
            "{accepted} bumps accepted, {refused} refused; evicted {evicted}; {first} misses in \
             the first bumps, {again} in the second"
        );
        assert!(
            accepted >= 8 * 250 * 8 / 2,
            "{accepted} accepted, {refused} refused"
        );
        assert!(evicted >= COLD / 2, "only {evicted} evicted");
        // Every item bumped in the second round was evicted by then, so
        // read again: about all 512 of them.
        assert!(again >= ITEMS / 2, "{again} misses in the second bumps");
        runtime.shutdown();
    }

    /// A record that breaks its limits is refused, and health shows the
    /// partition's time within a minute of the breach, with the breach
    /// under the tenant of the command that broke it; that alone does not
    /// make the runtime unhealthy.
    #[test]
    fn a_breach_shows_in_health_by_tenant() {
        let runtime = start(1, |_| {});
        let handle = runtime.handle();
        let from = |tenant: &str| Origin {
            key: b"big".as_slice().into(),
            principal: SmallBytes::new(),
            tenant: tenant.as_bytes().into(),
            admission: None,
        };
        let put = Command::Put {
            item: b"big".to_vec(),
            value: vec![7; zr_core::limits::VALUE_BYTES + 1],
        };
        match handle.command_from(from("acme"), None, put).wait() {
            Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::TooLarge, "{r:?}"),
            _ => panic!("the record that breaks its limits is refused"),
        }
        let deadline = Instant::now() + LONG;
        let mut n = 0u64;
        let health = loop {
            // Commands keep the partition turning, so it counts its time.
            n += 1;
            // Until the engine is built again from the standby's copy it
            // refuses what it is offered as overloaded.
            let bump = Command::Bump { item: item(n % 8) };
            match handle.command(item(n % 8), bump).wait() {
                Outcome::Accepted { .. } => {}
                Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Overloaded, "{r:?}"),
                other => panic!("a bump is decided or refused: {other:?}"),
            }
            // The time in the window and the breaches are published apart.
            let health = runtime.health();
            if health
                .windows
                .first()
                .is_some_and(|w| w.nanos > 0 && !w.breaches.is_empty())
            {
                break health;
            }
            assert!(Instant::now() < deadline, "health never showed the breach");
            thread::sleep(Duration::from_millis(1));
        };
        let window = &health.windows[0];
        assert_eq!(window.partition, 0);
        assert_eq!(window.breaches, vec![(b"acme".to_vec(), 1)]);
        assert!(health.stuck_timers.is_empty());
        assert!(health.is_ok(), "a breach alone leaves the runtime healthy");
        runtime.shutdown();
    }

    /// The engine built again after a breach reads from the version of the
    /// copy it was built from: with the standby publishing one version of
    /// its own, after the first of eight records, and none after, the first
    /// command after the rebuild is decided, none set aside is refused for
    /// loads that did not come, and the keys written before the breach read
    /// back.
    #[test]
    fn the_engine_built_again_reads_from_its_copys_version() {
        let runtime = start(1, |cfg| {
            cfg.publish_gap = LONG;
            cfg.publish_floor = LONG;
        });
        let handle = runtime.handle();
        let tables = runtime.shared.parts[0]
            .tables()
            .expect("the shelf has tables");
        let start = tables.newest().position();
        let deadline = Instant::now() + LONG;
        let mut first = start;
        for n in 0..8 {
            let bump = Command::Bump { item: item(n) };
            match handle.command(item(n), bump).wait() {
                Outcome::Accepted { reply, .. } => assert_eq!(reply, 0, "item {n}"),
                other => panic!("a bump is accepted: {other:?}"),
            }
            if n == 0 {
                // A reader waits, so the standby publishes its first
                // version, which holds the first record alone.
                while tables
                    .wait(start.next(), Duration::from_millis(5))
                    .position()
                    <= start
                {
                    assert!(Instant::now() < deadline, "the standby never published");
                }
                first = tables.newest().position();
            }
        }
        // The standby published nothing after its first version: the
        // loaders' slot is below the head.
        assert!(first > start, "{first:?}");
        assert_eq!(tables.newest().position(), first);
        let put = Command::Put {
            item: b"big".to_vec(),
            value: vec![7; zr_core::limits::VALUE_BYTES + 1],
        };
        match handle.command(b"big".to_vec(), put).wait() {
            Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::TooLarge, "{r:?}"),
            other => panic!("the record that breaks its limits is refused: {other:?}"),
        }
        let mut n = 0;
        while n < 8 {
            let bump = Command::Bump { item: item(n) };
            match handle.command(item(n), bump).wait() {
                // Each item was bumped once before.
                Outcome::Accepted { reply, .. } => {
                    assert_eq!(reply, 1, "item {n}");
                    n += 1;
                }
                Outcome::Refused(r) => {
                    assert_eq!(r.code, RefusalCode::Overloaded, "{r:?}");
                    assert!(!r.detail.contains("load_wait_ms"), "{r:?}");
                    assert!(
                        Instant::now() < deadline,
                        "the engine was never built again"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                other => panic!("a bump is accepted or refused: {other:?}"),
            }
        }
        let s = stats(&runtime, 0);
        assert_eq!((s.limit_breaches, s.limit_rebuilds), (1, 1), "{s:?}");
        assert_eq!(s.table_refusals, 0, "{s:?}");
        runtime.shutdown();
    }

    /// Bumps `n` through `port` as request `request`, and waits for it to be
    /// accepted.
    fn bump(port: &mut EdgePort<Shelf>, request: u64, n: u64) {
        let command = Command::Bump { item: item(n) };
        port.command(1, request, Origin::key(item(n)), None, command)
            .expect("the port takes it");
        let deadline = Instant::now() + LONG;
        loop {
            match port.poll() {
                Some(EdgeEvent::Outcome {
                    request: answered,
                    outcome,
                    ..
                }) if answered == request => {
                    assert!(matches!(outcome, Outcome::Accepted { .. }));
                    return;
                }
                Some(_) => panic!("nothing else was asked for"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "request {request} was never answered"
                    );
                    thread::sleep(Duration::from_micros(100));
                }
            }
        }
    }

    /// An edge sends the loader a hint for each key a command names that
    /// the engine's table does not hold, and the loader's jobs for hints come
    /// back to it: 500 commands on cold keys, one after another, each send
    /// a hint and none is dropped for want of a job, though the loader holds
    /// 64; the same keys again, resident now, send almost none.
    #[test]
    fn hints_are_sent_for_cold_keys_and_their_jobs_come_back() {
        let runtime = start(1, |_| {});
        let tables = runtime.shared.parts[0]
            .tables()
            .expect("the shelf has tables");
        let mut port = runtime.edge(|| {}).expect("an edge");
        for n in 0..500 {
            bump(&mut port, n, n);
        }
        let sent = tables.hints_sent.load(Ordering::Relaxed);
        assert_eq!(tables.hints_dropped.load(Ordering::Relaxed), 0);
        assert!(
            (450..=500).contains(&sent),
            "{sent} hints for 500 cold keys"
        );
        for n in 0..500 {
            bump(&mut port, 500 + n, n);
        }
        let again = tables.hints_sent.load(Ordering::Relaxed) - sent;
        assert!(again <= 25, "{again} hints for 500 resident keys");
        assert_eq!(tables.hints_dropped.load(Ordering::Relaxed), 0);
        drop(port);
        runtime.shutdown();
    }

    #[test]
    fn active_loader_checkout_pins_run_files_across_compaction_and_ignores_stale_damage() {
        use std::collections::BTreeSet;
        use zr_io::{Faults, SimClock, SimDisk};
        use zr_state::damage::{LoaderPool, RangeDamage};
        use zr_state::listing::DamageCheck;
        use zr_state::merge::DeviceMeasureMode;
        use zr_state::{DiskStoreConfig, FileId, Settings};
        use zr_testkit::shelf::ITEMS;

        use super::MAX_QUEUED_DAMAGE;
        use crate::DirStorage;

        let clock = SimClock::new(91);
        let sim_disk = SimDisk::new(91, clock.clone());
        sim_disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let root = sim_disk.dir("root");
        let rt = Runtime::builder(Shelf::new())
            .partitions(1)
            .clock(Arc::new(clock))
            .configure(|cfg| {
                cfg.snapshot_every = 10;
                cfg.publish_gap = Duration::from_millis(1);
                cfg.publish_floor = Duration::from_millis(1);
                cfg.follower_idle = Duration::from_millis(1);
                cfg.engine.state_table_bytes = 2 * 1024;
                cfg.engine.pin_bytes = 0;
                cfg.disk_state = Some(DiskStoreConfig {
                    settings: Settings {
                        block_size: 4096,
                        table_bytes: 2 * 1024,
                        snapshot_every: 10,
                        tier_ratio: 2,
                        piece_bytes: 64 * 1024,
                        ..Settings::default()
                    },
                    stated_device_rate: Some(6_000_000_000),
                    device_measure: DeviceMeasureMode::Never,
                    block_cache_bytes: Some(8 * 1024),
                    cache_account_bytes: 8 * 1024,
                    cache_shards: 1,
                    log_reserve_bytes: 0,
                    ..DiskStoreConfig::default()
                });
            })
            .storage(DirStorage::new(root))
            .start()
            .expect("disk runtime starts");

        let handle = rt.handle();
        let watch_key = b"pin-0000".to_vec();
        let watch_val = vec![0x42u8; 512];
        for i in 0u64..24 {
            let k = format!("pin-{i:04}").into_bytes();
            let v = if i == 0 {
                watch_val.clone()
            } else {
                vec![(i & 0xff) as u8; 512]
            };
            assert!(matches!(
                handle
                    .command(k.clone(), Command::Put { item: k, value: v })
                    .wait(),
                Outcome::Accepted { .. }
            ));
        }

        let deadline = Instant::now() + LONG;
        while Instant::now() < deadline {
            if rt
                .disk_store_health(0)
                .is_some_and(|h| h.sealed_frontier > 0 && h.frozen_tables == 0 && h.runs_owed == 0)
            {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        // Emit one marker write and wait so `disk_slot` contains flushed `.run` files.
        let marker_lsn = match handle
            .command(
                b"marker".to_vec(),
                Command::Put {
                    item: b"marker".to_vec(),
                    value: b"ok".to_vec(),
                },
            )
            .wait()
        {
            Outcome::Accepted { position, .. } => position.lsn,
            other => panic!("unexpected outcome: {other:?}"),
        };
        let _ = handle
            .reader(0)
            .expect("reader")
            .wait(marker_lsn, LONG)
            .expect("reader caught up");

        let disk_link = Arc::clone(
            rt.shared.parts[0]
                .tables()
                .expect("tables")
                .disk
                .as_ref()
                .expect("disk link"),
        );
        let checkout = disk_link.checkout_newest();
        let mut pinned_ids: BTreeSet<FileId> = BTreeSet::new();
        checkout.version().extend_file_ids(&mut pinned_ids);
        assert!(
            !pinned_ids.is_empty(),
            "checked-out DiskVersion should reference flushed run files"
        );

        // Overwrite across 9 more checkpoint boundaries so compactions and seal
        // evictions would unlink `checkout`'s obsolete runs if not pinned.
        for round in 1u64..=4 {
            for i in 0u64..24 {
                let k = format!("pin-{i:04}").into_bytes();
                let v = vec![((round * 17 + i) & 0xff) as u8; 512];
                assert!(matches!(
                    handle
                        .command(k.clone(), Command::Put { item: k, value: v })
                        .wait(),
                    Outcome::Accepted { .. }
                ));
            }
        }
        let deadline = Instant::now() + LONG;
        while Instant::now() < deadline {
            if rt
                .disk_store_health(0)
                .is_some_and(|h| h.floor >= 80 && h.frozen_tables == 0 && h.runs_owed == 0)
            {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        let state_dir = sim_disk.dir("root/p0000/state");
        for fid in &pinned_ids {
            assert!(
                state_dir
                    .exists(&fid.file_name())
                    .expect("check pinned run exists"),
                "active loader checkout run file {} was unlinked mid-read",
                fid.file_name()
            );
        }
        let mut pool = LoaderPool::new(
            checkout.version().block_size(),
            checkout.version().read_align(),
        );
        let lookup = checkout
            .version()
            .lookup_grouped(ITEMS, &watch_key, &mut pool)
            .expect("lookup on pinned checkout succeeds");
        assert!(lookup.resolved);
        assert!(lookup.damaged.is_empty());
        assert_eq!(lookup.value, Some(watch_val));
        drop(checkout);

        // Stale damage notifications for already-reclaimed files are drained
        // and ignored by the live follower without halting the partition.
        disk_link.push_damage(vec![RangeDamage {
            file: FileId::new(999_999, 0, 0).expect("file id"),
            slot: 0,
            check: DamageCheck::Checksum,
            reason: "stale reclaimed file".to_string(),
        }]);
        let after_stale = match handle
            .command(
                b"after-stale".to_vec(),
                Command::Put {
                    item: b"after-stale".to_vec(),
                    value: b"ok".to_vec(),
                },
            )
            .wait()
        {
            Outcome::Accepted { position, .. } => position.lsn,
            other => panic!("unexpected outcome: {other:?}"),
        };
        let _ = handle
            .reader(0)
            .expect("reader")
            .wait(after_stale, LONG)
            .expect("reader caught up after stale damage");
        assert!(rt.health().is_ok(), "{:?}", rt.health());
        let dh = rt.disk_store_health(0).expect("disk health");
        assert!(dh.stopped.is_none());
        assert!(dh.damage_marks.is_empty());
        rt.shutdown();

        // Queue overflow drops are counted accurately once no follower thread
        // is concurrently draining the shared drop counter.
        let _ = disk_link.take_damage();
        let _ = disk_link.take_damage_dropped();
        let overflow = (0..=(MAX_QUEUED_DAMAGE + 4))
            .map(|i| RangeDamage {
                file: FileId::new(900_000 + i as u64, 0, 0).expect("file id"),
                slot: 0,
                check: DamageCheck::Checksum,
                reason: "stale reclaimed file".to_string(),
            })
            .collect();
        disk_link.push_damage(overflow);
        assert_eq!(disk_link.take_damage_dropped(), 5);
        assert_eq!(disk_link.take_damage().len(), MAX_QUEUED_DAMAGE);
    }

    #[test]
    fn shared_device_state_keeps_lowered_rate_across_idle_partitions_and_bg_lift() {
        use zr_state::ViewPool;
        use zr_state::listing::{DeviceRecord, RateSource};
        use zr_state::merge::{default_view_pool_bytes, effective_device_rate};

        use super::SharedDeviceState;

        let provisional = DeviceRecord {
            rate: 1_000_000_000,
            source: RateSource::Measured {
                window_ms: 2_000,
                run_ms: 10_000,
            },
            found_ms: 1_000,
            provisional: true,
            background_bytes: 0,
            lowered: 0,
            lowered_ms: 0,
        };
        let pool = ViewPool::for_device_rate(provisional.rate, None);
        let shared = SharedDeviceState::new(provisional);

        // Partition 0 lowers `L` to 400 MB/s.
        let mut p0_rec = provisional;
        p0_rec.lowered = 400_000_000;
        p0_rec.lowered_ms = 2_000;
        assert_eq!(shared.seed_from(&mut p0_rec, &pool), 400_000_000);
        assert_eq!(pool.limit_bytes(), default_view_pool_bytes(400_000_000));

        // Idle partition 1 still holds `lowered = 0`: reconciling adopts `L`
        // and never raises the shared pool above 400 MB/s.
        let mut p1_rec = provisional;
        assert_eq!(shared.seed_from(&mut p1_rec, &pool), 400_000_000);
        assert_eq!(p1_rec.lowered, 400_000_000);
        assert_eq!(
            shared.sync_view_pool(&pool),
            default_view_pool_bytes(400_000_000)
        );

        // Background full run on partition 0 lifts provisional `B` to 4 GB/s
        // while `L = 400 MB/s` remains below `B`: pool stays sized to `min(B, L)`.
        p0_rec.rate = 4_000_000_000;
        p0_rec.provisional = false;
        p0_rec.source = RateSource::Measured {
            window_ms: 60_000,
            run_ms: 600_000,
        };
        {
            let mut canonical = shared.lock_io();
            SharedDeviceState::reconcile(&mut canonical, &mut p0_rec);
            let eff = effective_device_rate(&canonical);
            assert_eq!(eff, 400_000_000);
            assert!(!canonical.provisional);
            assert_eq!(canonical.rate, 4_000_000_000);
            let _ = pool.update_device_rate(eff);
        }
        assert_eq!(pool.limit_bytes(), default_view_pool_bytes(400_000_000));

        // Partition 1 picks up the lifted `B` while preserving lowered `L`.
        assert_eq!(shared.seed_from(&mut p1_rec, &pool), 400_000_000);
        assert!(!p1_rec.provisional);
        assert_eq!(p1_rec.rate, 4_000_000_000);
        assert_eq!(p1_rec.lowered, 400_000_000);

        // Background active flag propagates across all partition handles.
        assert!(!shared.is_bg_active());
        shared.set_bg_active(true);
        assert!(shared.is_bg_active());
        shared.set_bg_active(false);
        assert!(!shared.is_bg_active());
    }
}
