//! A watch on the disk from outside the partitions' threads.
//!
//! A write-and-sync that the device never answers holds up its partition:
//! the thread that waits for it cannot say so, and nothing it waits for is
//! acknowledged. The thread that waits for the disk (a partition's own, or
//! a replica's disk thread) stamps the time a write-and-sync began, and the
//! stamp is cleared as soon as it ends: on a partition's own thread by the
//! engine, as it collects the end of the append and before the hooks told
//! of it run ([`Engine::append_stamp`](zr_engine::Engine::append_stamp)),
//! so that a hook that holds the thread does not keep a write that has
//! ended listed. A thread of the runtime's own reads the stamps a few times
//! a second and marks a partition stalled once its write has been
//! outstanding for [`stall_after`](crate::RuntimeConfig::stall_after),
//! counting each such write once. Health lists the partitions marked, with
//! how long each has waited, and leaves out at once one whose write has
//! ended.
//!
//! Nothing is retried and nothing is answered early on a single node or a
//! sole-member group: the watch tells health and metrics, while in a
//! multi-replica group a primary whose log device stalls steps down without
//! issuing another disk write so the remaining quorum can fail over.
//! The cost on the command path is the stamp: a reading of the clock
//! (`Instant::now()`) as a write-and-sync begins and two stores to a line of
//! its own for each write, one as it begins and one as it ends, and in a
//! turn that begins none, one compare. A replica's disk thread reads the
//! clock for each operation anyway, for its counts, and the stamp reuses
//! that reading.
//!
//! What is stamped is a write-and-sync of the log, and nothing else: a
//! partition's appends and the operations of a replica that write and sync
//! its log or its superblock. A snapshot written or installed, and a read,
//! take as long as their size asks, and are not stamped.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use zr_base::CachePadded;
use zr_core::App;

use crate::events::{EventKind, EventLevel};
use crate::held::{Lease, Thread};
use crate::shared::Shared;

/// The most time between two looks at the stamps.
const MAX_TICK: Duration = Duration::from_millis(250);

/// The least time between two looks at the stamps. A
/// [`stall_after`](crate::RuntimeConfig::stall_after) short enough to ask
/// for less is refused at start, so this holds only for a look made in a
/// test.
const MIN_TICK: Duration = Duration::from_millis(1);

/// How often the watch looks at the stamps: a quarter of `stall_after`, so
/// that a stall shows within a quarter more than it, and at least four
/// times a second, and never more than a thousand.
pub(crate) fn tick(stall_after: Duration) -> Duration {
    (stall_after / 4).clamp(MIN_TICK, MAX_TICK)
}

/// The instant stamps are counted from: the first time anything here asks
/// for it in this process. Not the runtime's clock, which a test may stop
/// or move: a stall is time that passed.
fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// The stamp of `at`: nanoseconds since the epoch, plus one, so that no
/// stamp is 0, which stands for none.
pub(crate) fn stamp(at: Instant) -> u64 {
    let nanos = at.saturating_duration_since(epoch()).as_nanos();
    u64::try_from(nanos).unwrap_or(u64::MAX - 1) + 1
}

/// The time from stamp `since` to `now`.
pub(crate) fn since(stamp: u64, now: Instant) -> Duration {
    now.saturating_duration_since(epoch() + Duration::from_nanos(stamp - 1))
}

/// What the watch looks at for one partition, and what it found. The field
/// [`PartShared::stall`](crate::shared::PartShared) holds it.
///
/// Each half has a line of its own (`CachePadded`, 128 bytes on the
/// machines this runs on): the first is written only by the thread that
/// waits for the disk, twice for each write-and-sync (once by its engine,
/// on a partition's own thread), and read by the watch once a tick; the
/// second is written only by the watch, when what it finds changes. No edge
/// and no sender writes either.
pub(crate) struct Stall {
    /// The stamp of the time the write-and-sync outstanding began; 0 while
    /// none is.
    since: Arc<CachePadded<AtomicU64>>,
    found: CachePadded<Found>,
}

#[derive(Default)]
struct Found {
    /// The stamp of the write the watch marked stalled; 0 while it marks
    /// none.
    stalled: AtomicU64,
    /// The writes the watch has marked stalled since the start.
    stalls: AtomicU64,
    /// Tests only: the stores made to `since`.
    #[cfg(test)]
    stores: AtomicU64,
}

impl Stall {
    pub(crate) fn new() -> Stall {
        Stall::over(Arc::default())
    }

    /// A watch on the stamp in `since`, a cell that the engine that writes
    /// the log also clears as each write ends
    /// ([`Engine::append_stamp`](zr_engine::Engine::append_stamp)).
    pub(crate) fn over(since: Arc<CachePadded<AtomicU64>>) -> Stall {
        // Before any write can be stamped.
        let _ = epoch();
        Stall {
            since,
            found: CachePadded::default(),
        }
    }

    /// A write-and-sync began at `at`.
    pub(crate) fn begin(&self, at: Instant) {
        self.since.store(stamp(at), Ordering::Relaxed);
        #[cfg(test)]
        self.found.stores.fetch_add(1, Ordering::Relaxed);
    }

    /// The write-and-sync outstanding ended, whatever its outcome.
    pub(crate) fn end(&self) {
        self.since.store(0, Ordering::Relaxed);
        #[cfg(test)]
        self.found.stores.fetch_add(1, Ordering::Relaxed);
    }

    /// How long the write-and-sync outstanding has been waited for at
    /// `now`, if one is, stalled or not yet. Tests only, until something
    /// outside them reads it.
    #[cfg(test)]
    pub(crate) fn waiting(&self, now: Instant) -> Option<Duration> {
        match self.since.load(Ordering::Relaxed) {
            0 => None,
            stamp => Some(since(stamp, now)),
        }
    }

    /// Whether a write-and-sync is currently outstanding on this partition.
    pub(crate) fn is_busy(&self) -> bool {
        self.since.load(Ordering::Relaxed) != 0
    }

    /// Whether the currently outstanding write-and-sync has waited at least
    /// `after` as of `now`.
    pub(crate) fn exceeded(&self, now: Instant, after: Duration) -> bool {
        let stamp = self.since.load(Ordering::Relaxed);
        stamp != 0 && since(stamp, now) >= after
    }

    /// Lock-free check whether the watch currently marks this partition's
    /// still-outstanding write-and-sync as stalled.
    pub(crate) fn is_marked(&self) -> bool {
        let marked = self.found.stalled.load(Ordering::Relaxed);
        marked != 0 && self.since.load(Ordering::Relaxed) == marked
    }

    /// If the watch has marked the partition stalled and the write it
    /// marked is still outstanding, how long it has been waited for at
    /// `now`. The stamp is read as well as the mark: a write that ended
    /// after the watch stopped, at a shutdown, is not listed, nor one whose
    /// log is gone.
    pub(crate) fn stalled(&self, now: Instant) -> Option<Duration> {
        let marked = self.found.stalled.load(Ordering::Relaxed);
        if marked == 0 || self.since.load(Ordering::Relaxed) != marked {
            return None;
        }
        Some(since(marked, now))
    }

    /// The writes marked stalled since the start.
    pub(crate) fn stalls(&self) -> u64 {
        self.found.stalls.load(Ordering::Relaxed)
    }

    /// Looks at the stamp at `now`, and marks or unmarks the partition.
    /// `marked` is the stamp the watch marked last, kept by the watch so
    /// that a look reads one line only. A write is counted once, however
    /// long it lasts; one that ends unmarks the partition, and the next
    /// that stalls counts again. Returns `true` when the stall mark changed.
    pub(crate) fn look(&self, now: Instant, stall_after: Duration, marked: &mut u64) -> bool {
        let stamp = self.since.load(Ordering::Relaxed);
        let stalled = stamp != 0 && since(stamp, now) >= stall_after;
        let mark = if stalled { stamp } else { 0 };
        if mark == *marked {
            return false;
        }
        *marked = mark;
        self.found.stalled.store(mark, Ordering::Relaxed);
        if stalled {
            self.found.stalls.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Tests only: the stores made to the stamp so far.
    #[cfg(test)]
    pub(crate) fn stores(&self) -> u64 {
        self.found.stores.load(Ordering::Relaxed)
    }
}

/// The name of the watch's thread.
pub(crate) const THREAD: &str = "zr-watch";

/// Starts the watch: a thread, kept off the partitions' cores, that looks
/// at every partition's stamp once a tick until the runtime's workers stop.
pub(crate) fn spawn<A: App>(lease: &Lease, shared: &Arc<Shared<A>>) -> std::io::Result<Thread> {
    let shared = shared.clone();
    lease.spawn(THREAD, None, move || run(&shared))
}

fn run<A: App>(shared: &Shared<A>) {
    let stall_after = shared.cfg.stall_after;
    let stall_tick = tick(stall_after);
    let mut marked = vec![0; shared.parts.len()];
    let wm_interval = shared
        .storage_watermark
        .as_ref()
        .map(|wm| wm.poll_interval.max(MIN_TICK));
    let mut next_wm_poll = wm_interval.map(|iv| Instant::now() + iv);
    let mut last_wm_level = shared
        .storage_watermark
        .as_ref()
        .map(|wm| wm.monitor.level());
    let group_ctrl = shared.parts.first().and_then(|p| p.group_control.get());
    let gossip_tick = group_ctrl
        .map(|ctrl| Duration::from_nanos(ctrl.gossip_tick_ns()).clamp(MIN_TICK, stall_tick));
    while !shared.workers_stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        for (idx, (part, marked)) in shared.parts.iter().zip(&mut marked).enumerate() {
            if part.stall.look(now, stall_after, marked) {
                if shared.event_sink.is_some() {
                    let stalled = *marked != 0;
                    let waited_ms = if stalled {
                        since(*marked, now).as_millis() as u64
                    } else {
                        0
                    };
                    shared.emit_event(
                        if stalled {
                            EventLevel::Warn
                        } else {
                            EventLevel::Info
                        },
                        Some(idx as u32),
                        EventKind::PartitionStall { stalled, waited_ms },
                    );
                }
                if part.group.get().is_some() {
                    part.wake();
                }
            }
        }
        let mut sleep_for = stall_tick;
        if let (Some(ctrl), Some(gt)) = (group_ctrl, gossip_tick) {
            ctrl.tick_gossip(shared.clock.now());
            sleep_for = sleep_for.min(gt);
        }
        if let (Some(wm), Some(iv), Some(due)) =
            (&shared.storage_watermark, wm_interval, next_wm_poll)
        {
            if now >= due {
                let _ = wm.monitor.poll_source();
                if shared.event_sink.is_some() {
                    let cur_level = wm.monitor.level();
                    if let Some(prev_level) = last_wm_level
                        && cur_level != prev_level
                    {
                        let stats = wm.monitor.stats();
                        shared.emit_event(
                            if cur_level == zr_wal::StorageWatermarkLevel::Normal {
                                EventLevel::Info
                            } else {
                                EventLevel::Warn
                            },
                            None,
                            EventKind::StorageWatermarkChanged {
                                old_level: wm_level_name(prev_level),
                                new_level: wm_level_name(cur_level),
                                usage_pct: stats.usage_pct,
                                used_bytes: stats.used_bytes,
                                total_bytes: stats.total_bytes,
                            },
                        );
                    }
                    last_wm_level = Some(cur_level);
                }
                let next = Instant::now() + iv;
                next_wm_poll = Some(next);
                sleep_for = sleep_for.min(iv);
            } else {
                sleep_for = sleep_for.min(due.saturating_duration_since(now).max(MIN_TICK));
            }
        }
        std::thread::park_timeout(sleep_for);
    }
    if let Some(ctrl) = group_ctrl
        && !shared
            .parts
            .iter()
            .any(|p| p.stall.is_busy() || p.left.load(Ordering::Relaxed))
    {
        ctrl.flush_hints_on_shutdown(shared.clock.now());
    }
}

const fn wm_level_name(level: zr_wal::StorageWatermarkLevel) -> &'static str {
    match level {
        zr_wal::StorageWatermarkLevel::Normal => "normal",
        zr_wal::StorageWatermarkLevel::Warn => "warn",
        zr_wal::StorageWatermarkLevel::Shed => "shed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DirStorage, Outcome, Runtime};
    use zr_core::IdemKey;
    use zr_io::{Faults, SimClock, SimDisk};
    use zr_testkit::ledger::{Command, Ledger, Query};

    #[test]
    fn a_stall_is_marked_once_after_its_time_and_unmarked_when_its_write_ends() {
        let stall = Stall::new();
        let after = Duration::from_secs(2);
        let mut marked = 0;
        let begun = Instant::now();
        stall.begin(begun);
        assert_eq!(stall.waiting(begun), Some(Duration::ZERO));
        stall.look(begun + after / 2, after, &mut marked);
        assert_eq!(
            (stall.stalled(begun + after / 2), stall.stalls()),
            (None, 0)
        );
        for later in [after, after * 2, after * 10] {
            stall.look(begun + later, after, &mut marked);
            assert_eq!(stall.stalled(begun + later), Some(later));
            assert_eq!(stall.stalls(), 1);
        }
        stall.end();
        stall.look(begun + after * 11, after, &mut marked);
        assert_eq!(
            (stall.stalled(begun + after * 11), stall.stalls()),
            (None, 1)
        );
        assert_eq!(stall.waiting(begun + after * 11), None);
        // The next write that stalls counts again.
        let again = begun + after * 12;
        stall.begin(again);
        stall.look(again + after, after, &mut marked);
        assert_eq!(
            (stall.stalled(again + after), stall.stalls()),
            (Some(after), 2)
        );
        assert_eq!(stall.stores(), 3);
    }

    #[test]
    fn the_tick_is_a_quarter_of_stall_after_and_at_most_a_quarter_second() {
        assert_eq!(tick(Duration::from_millis(400)), Duration::from_millis(100));
        assert_eq!(tick(Duration::from_secs(2)), Duration::from_millis(250));
    }

    /// The partition stamps each write-and-sync once, as it begins, and
    /// makes no store in a turn that begins none: the engine clears the
    /// stamp as the write ends, before anything is answered.
    #[test]
    fn a_partition_stamps_each_write_once_and_nothing_else() {
        let disk = SimDisk::new(1, SimClock::new(0));
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("data")))
            .start()
            .unwrap();
        let handle = runtime.handle();
        let part = &runtime.shared.parts[0];
        let batches = || handle.stats_snapshot(0).unwrap().engine.batches;
        let (stores, before) = (part.stall.stores(), batches());
        for i in 1..=50u128 {
            let outcome = handle
                .command_once("a", IdemKey(i), Command::Deposit(1))
                .wait();
            assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
            assert_eq!(part.stall.waiting(Instant::now()), None);
        }
        let made = batches() - before;
        assert!(made >= 50, "{made} batches");
        assert_eq!(part.stall.stores() - stores, made);
        // Queries, and turns with nothing to do, store nothing.
        let stores = part.stall.stores();
        for _ in 0..50 {
            let outcome = handle.query("a", Query::Balance).wait();
            assert!(matches!(outcome, Outcome::Answer { .. }), "{outcome:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(part.stall.stores(), stores);
        assert_eq!(part.stall.waiting(Instant::now()), None);
        runtime.shutdown();
    }
}
