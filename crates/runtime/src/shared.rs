//! What every thread of a runtime can see.

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::thread::Thread;
use std::time::{Duration, Instant};

use zr_base::{AtomicHistogram, CachePadded, Histogram, mpsc};
use zr_cluster::{DecodeError, MAX_REPLICAS, ReadOnlyFence, ReadOnlyFenceStats};
use zr_core::{
    App, EraseKeyStore, IdemDeriver, LogHalt, LogReaderFactory, Lsn, OpenCut, PartitionId,
    Partitioner, Refusal, RefusalCode,
};
use zr_engine::{BlobPins, SharedView};
use zr_io::{Clock, Doorbell};

use crate::blob::{BlobJob, BlobShared, PastBytes, too_large};
use crate::catchup::CatchUpLink;
use crate::config::RuntimeConfig;
use crate::edge::{EdgeShared, no_blobs, share_for};
use crate::events::{EventKind, EventLevel, EventSink, OperationalEvent};
use crate::follow::FollowerLagTable;
use crate::group::{GroupControl, GroupInbox};
use crate::load::TablesShared;
use crate::observer::{ObserverCursorPin, ObserverPinSlot};
use crate::priority_admission::BlobEvictingWatermarkListener;
use crate::request::{Request, Token};
use crate::resident::{AtomicPathCounts, ResidentPortSlot, ResidentSlot, ResidentWaker};
use crate::scrub::ScrubCounts;
use crate::stats::{AtomicEngineStats, PartitionStats};
use crate::system::SystemShared;
use crate::watch::Stall;

/// A partition's thread is awake, or about to look at its queue.
pub(crate) const AWAKE: u8 = 0;
/// It sleeps where an unpark wakes it.
pub(crate) const PARKED: u8 = 1;
/// It sleeps in its log, where only its bell wakes it (D406).
pub(crate) const IN_RING: u8 = 2;
/// It sleeps in its resident's poller (or in a ring watching that poller's
/// descriptor without a bell), where its resident waker wakes it.
pub(crate) const IN_POLL: u8 = 3;

/// One partition, as other threads see it.
pub(crate) struct PartShared<A: App> {
    pub(crate) tx: mpsc::Sender<Request<A>>,
    /// How the thread sleeps, if it does: [`AWAKE`], [`PARKED`], [`IN_RING`],
    /// or [`IN_POLL`].
    pub(crate) sleeping: AtomicU8,
    pub(crate) thread: OnceLock<Thread>,
    /// The thread's bell, where there are bells.
    pub(crate) bell: OnceLock<Arc<Doorbell>>,
    pub(crate) stopped: AtomicBool,
    pub(crate) reason: Mutex<Option<String>>,
    pub(crate) sleeps: SleepCounts,
    /// The engine's counters as the partition last published them
    /// (D448). Only the partition's thread writes them, and it does so
    /// often, so they keep off the line senders read `sleeping` from.
    pub(crate) stats: CachePadded<AtomicEngineStats>,
    /// Requests refused because the queue was full. Senders write it, so it
    /// has a line of its own too.
    pub(crate) queue_refused: CachePadded<AtomicU64>,
    /// What the embedding program holds of the queue. Its senders write it,
    /// so it has a line of its own too.
    pub(crate) embedded: CachePadded<Embedded<A>>,
    /// Subscriptions catching up from the log, on their way to the follower
    /// thread and back.
    pub(crate) catch_up: CatchUpLink<A>,
    /// What reaches the partition from its peers, its disk and its
    /// follower, when it is a replica of a group.
    pub(crate) group: OnceLock<Arc<GroupInbox<A>>>,
    /// What the partition's engine, its standby, its loader and the edges
    /// share, for an application with tables. `has_tables` stays `false` when
    /// no tables are attached so hot-path edge checks pay zero lock overhead.
    pub(crate) has_tables: AtomicBool,
    pub(crate) tables: RwLock<Option<Arc<TablesShared<A>>>>,
    /// The settings the system refused, each with why, for health. Written
    /// at start; read by health only.
    pub(crate) refused: Mutex<Vec<(&'static str, String)>>,
    /// What the scrub of the partition's log has done and found. Its
    /// follower thread writes it.
    pub(crate) scrub: ScrubCounts,
    /// What the open of the partition's log cut off beyond a batch it took
    /// for a torn write. Set at start; read by health only.
    pub(crate) log_cut: OnceLock<OpenCut>,
    /// Published lag state for each active follower of this partition.
    /// Updated when a follower thread takes or gives up the partition; read
    /// only on cold health and stats snapshot paths.
    pub(crate) follower_lag: Mutex<Option<Arc<FollowerLagTable>>>,
    /// Since when the partition's write-and-sync has been outstanding, and
    /// what the watch found of it: two lines of their own, which no edge
    /// and no sender writes.
    pub(crate) stall: Stall,
    /// A shutdown gave up waiting for the thread that writes the
    /// partition's log, and left it running: it ends the call it is in and
    /// makes no other of its disk. A stop it reports from then on is told
    /// after the note that it was left, not over it.
    pub(crate) left: AtomicBool,
    /// Halts the partition's own log, where it can be halted from another
    /// thread: a shutdown that leaves the partition's thread running halts
    /// it, so that the thread, once the call it is held in returns, begins
    /// nothing more on the disk, even within the turn that call was in.
    /// Unset for a replica of a group, whose disk thread reads `left`.
    pub(crate) halt: OnceLock<LogHalt>,
    /// Thread-safe factory producing independent [`zr_core::LogReader`] handles
    /// for off-thread consumers such as [`crate::ObserverCatchUpDriver`].
    pub(crate) log_reader: Mutex<Option<LogReaderFactory>>,
    /// Active off-thread observer cursor pins clamping single-node WAL release
    /// up to `RuntimeConfig::observer_pin_bytes`.
    pub(crate) observer_pins: Mutex<Vec<Weak<ObserverPinSlot>>>,
    /// A shutdown gave up waiting for the thread that runs the partition's
    /// followers, and left it running: once the call it is held in
    /// returns, it does no more for the partition. It releases none of the
    /// log and takes no snapshot; the partition's own log is halted as
    /// well, where it can be, so that a release it is held in removes
    /// nothing more.
    pub(crate) followers_left: AtomicBool,
    /// The submissions of the log's rings entered again, and the time paused
    /// for them in nanoseconds, as the thread that writes the log last
    /// published them. Written when they change, which is rare.
    resubmits: AtomicU64,
    resubmit_pause: AtomicU64,
    /// Current applied incarnation of this partition, published by the
    /// partition thread so durable catch-up pushes report the true incarnation.
    pub(crate) incarnation: AtomicU32,
    /// Per-partition command latency histogram, written only by the partition
    /// thread on its own cache line and read without locks.
    pub(crate) latency: CachePadded<AtomicHistogram>,
    /// Whether this slot currently holds no replica while its queue is closed
    /// (for a slot where no replica has ever started, or briefly during a live
    /// stop while the queue drains). Read only on the cold closed-queue path.
    pub(crate) no_replica: AtomicBool,
    /// Whether this node currently leads this partition. Always `true` on a
    /// single-node runtime; updated on role changes and replica lifecycle
    /// transitions in a replication group. Read lock-free on the calling
    /// thread only when [`App::route_key`] overrides a key's partition.
    pub(crate) leads: AtomicBool,
    /// Live replica lifecycle controller for a replication group runtime. Set
    /// once on partition 0 at group start; unset on single-node runtimes.
    pub(crate) group_control: OnceLock<Arc<GroupControl<A>>>,
    /// Hand-off slot for mounting or closing a partition resident.
    pub(crate) resident: ResidentSlot,
    /// Active resident's poller waker, invoked when waking a thread in
    /// [`IN_POLL`].
    pub(crate) resident_waker: Mutex<Option<Arc<dyn ResidentWaker>>>,
    /// Reusable lent edge port owned by the runtime for this partition's
    /// resident.
    pub(crate) resident_port: Mutex<ResidentPortSlot<A>>,
    /// Cross-thread hand-off and wake-up counts for this partition. Padded off
    /// the adjacent fields because senders and the partition thread both update
    /// it.
    pub(crate) path_counts: CachePadded<AtomicPathCounts>,
    /// Lock-free published read-only fence state and control submission slot
    /// for this partition.
    pub(crate) fence: FenceSlot,
    /// Optional structured event sink metadata (`(node_id, partition, sink)`),
    /// populated once when an event sink is attached so partition stops emit
    /// [`EventKind::ComponentStopped`] from every caller.
    pub(crate) event_sink: OnceLock<(Option<u64>, u32, Arc<dyn EventSink>)>,
}

impl<A: App> PartShared<A> {
    /// The partition that `tx` sends to, its writes watched through
    /// `stall`.
    pub(crate) fn new(tx: mpsc::Sender<Request<A>>, stall: Stall) -> PartShared<A> {
        PartShared {
            tx,
            sleeping: AtomicU8::new(AWAKE),
            thread: OnceLock::new(),
            bell: OnceLock::new(),
            stopped: AtomicBool::new(false),
            reason: Mutex::new(None),
            sleeps: SleepCounts::default(),
            stats: CachePadded::default(),
            queue_refused: CachePadded::default(),
            embedded: CachePadded::default(),
            catch_up: CatchUpLink::new(),
            group: OnceLock::new(),
            has_tables: AtomicBool::new(false),
            tables: RwLock::new(None),
            refused: Mutex::new(Vec::new()),
            scrub: ScrubCounts::default(),
            log_cut: OnceLock::new(),
            follower_lag: Mutex::new(None),
            stall,
            left: AtomicBool::new(false),
            halt: OnceLock::new(),
            log_reader: Mutex::new(None),
            observer_pins: Mutex::new(Vec::new()),
            followers_left: AtomicBool::new(false),
            resubmits: AtomicU64::new(0),
            resubmit_pause: AtomicU64::new(0),
            incarnation: AtomicU32::new(0),
            latency: CachePadded::default(),
            no_replica: AtomicBool::new(false),
            leads: AtomicBool::new(true),
            group_control: OnceLock::new(),
            resident: ResidentSlot::new(),
            resident_waker: Mutex::new(None),
            resident_port: Mutex::new(ResidentPortSlot::Unallocated),
            path_counts: CachePadded::default(),
            fence: FenceSlot::new(),
            event_sink: OnceLock::new(),
        }
    }

    /// How many requests have been sent to the partition so far. Read by
    /// the partition's thread just before it reads the time, it counts only
    /// requests sent before that time: one the thread takes past the count
    /// may have been sent after it, and is decided at a new reading, so that
    /// no command is stamped with a time from before it was sent.
    pub(crate) fn sent(&self) -> u64 {
        let sent = self.tx.pushed();
        // Nothing read after the count, the time least of all, is read
        // before it.
        fence(Ordering::Acquire);
        sent
    }

    /// How many requests the partition's thread has taken from its queue,
    /// counted as [`PartShared::sent`] counts them. Exact on that thread,
    /// which is the one that counts them.
    pub(crate) fn taken(&self) -> u64 {
        self.tx.taken()
    }

    /// Publishes what the rings of the calling thread, the one that writes
    /// the partition's log, entered again, if it changed since `seen`, the
    /// figures it published last: a read of the thread's own counts and a
    /// compare otherwise.
    pub(crate) fn note_resubmits(&self, seen: &mut zr_io::Resubmits) {
        self.publish_resubmits(zr_io::resubmits(), seen);
    }

    /// Publishes `now`, what the rings entered again, if it is not `seen`.
    fn publish_resubmits(&self, now: zr_io::Resubmits, seen: &mut zr_io::Resubmits) {
        if now == *seen {
            return;
        }
        *seen = now;
        let pause = u64::try_from(now.paused.as_nanos()).unwrap_or(u64::MAX);
        self.resubmit_pause.store(pause, Ordering::Relaxed);
        self.resubmits.store(now.count, Ordering::Relaxed);
    }

    /// Whether a shutdown left the thread that writes the log running.
    pub(crate) fn is_left(&self) -> bool {
        self.left.load(Ordering::SeqCst)
    }

    /// Whether a shutdown left the thread of the partition's followers
    /// running.
    pub(crate) fn are_followers_left(&self) -> bool {
        self.followers_left.load(Ordering::SeqCst)
    }

    /// Records why the partition stopped. A thread left running at shutdown
    /// is told of first, and stays told.
    pub(crate) fn report_stop(&self, reason: String) {
        let event_reason = {
            let mut held = self
                .reason
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Under the lock that the note of a thread left is written under:
            // whichever comes first, neither is lost.
            let combined = match held.take() {
                Some(note) if self.is_left() => format!("{note}; {reason}"),
                _ => reason,
            };
            let copy = self.event_sink.get().map(|_| combined.clone());
            *held = Some(combined);
            copy
        };
        self.stopped.store(true, Ordering::SeqCst);
        if let (Some((node_id, partition, sink)), Some(reason)) =
            (self.event_sink.get(), event_reason.as_deref())
        {
            sink.emit(&OperationalEvent::now(
                EventLevel::Error,
                *node_id,
                Some(*partition),
                EventKind::ComponentStopped {
                    component: "partition",
                    id: Some(*partition),
                    reason,
                },
            ));
        }
    }

    /// Records a setting the system refused, for health.
    pub(crate) fn note_refused(&self, setting: &'static str, why: String) {
        self.refused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((setting, why));
    }

    /// The partition's counters, read without asking it.
    pub(crate) fn snapshot(&self) -> PartitionStats {
        self.snapshot_with(self.latency.snapshot())
    }

    /// The partition's counters, read alongside a single latency snapshot that
    /// is also merged into `merged`.
    pub(crate) fn snapshot_into(&self, merged: &mut Histogram) -> PartitionStats {
        let hist = self.latency.snapshot();
        merged.merge(&hist);
        self.snapshot_with(hist)
    }

    /// Replaces or clears the published follower lag table for this partition.
    pub(crate) fn set_follower_lag(&self, lag: Option<Arc<FollowerLagTable>>) {
        *lock(&self.follower_lag) = lag;
    }

    /// Replaces or clears the off-thread [`LogReaderFactory`] for this
    /// partition.
    pub(crate) fn set_log_reader(&self, factory: Option<LogReaderFactory>) {
        *lock(&self.log_reader) = factory;
    }

    /// Registers a new [`ObserverCursorPin`] initialized at `initial_cursor`.
    pub(crate) fn register_observer_pin(&self, initial_cursor: u64) -> ObserverCursorPin {
        let slot = ObserverPinSlot::new(initial_cursor);
        let mut pins = lock(&self.observer_pins);
        pins.retain(|w| w.strong_count() > 0);
        pins.push(Arc::downgrade(&slot));
        ObserverCursorPin::new(slot)
    }

    /// Returns a cloned [`LogReaderFactory`] for this partition, if registered.
    pub(crate) fn log_reader(&self) -> Option<LogReaderFactory> {
        lock(&self.log_reader).clone()
    }

    /// Returns a cloned [`TablesShared`] handle when tables are currently
    /// attached to this partition slot, taking zero locks when unattached.
    #[inline]
    pub(crate) fn tables(&self) -> Option<Arc<TablesShared<A>>> {
        if !self.has_tables.load(Ordering::Acquire) {
            return None;
        }
        self.tables
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Attaches or detaches [`TablesShared`] on this partition slot, returning
    /// any previous value so callers can close and drop it outside the lock.
    pub(crate) fn set_tables(
        &self,
        next: Option<Arc<TablesShared<A>>>,
    ) -> Option<Arc<TablesShared<A>>> {
        let mut guard = self
            .tables
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let has = next.is_some();
        let prev = std::mem::replace(&mut *guard, next);
        self.has_tables.store(has, Ordering::Release);
        drop(guard);
        prev
    }

    /// Reads the current follower lag snapshot without holding the slot lock
    /// while querying the table's log reader.
    pub(crate) fn follower_lag_snapshot(&self, now: Instant) -> Vec<crate::stats::FollowerLag> {
        let table = lock(&self.follower_lag).clone();
        table.map(|lag| lag.snapshot(now)).unwrap_or_default()
    }

    /// Evaluates view and non-leader-only sink liveness for this partition.
    pub(crate) fn views_and_sinks_state(
        &self,
        commit: Lsn,
        healing: bool,
    ) -> (bool, Vec<String>, bool) {
        let table = lock(&self.follower_lag).clone();
        table.map_or((true, Vec::new(), true), |lag| {
            lag.views_and_sinks_state(commit, healing)
        })
    }

    fn snapshot_with(&self, hist: Histogram) -> PartitionStats {
        PartitionStats {
            engine: self.stats.load(),
            queued: self.tx.len(),
            queue_capacity: self.tx.capacity(),
            queue_refused: self.queue_refused.load(Ordering::Relaxed),
            group: self.group.get().map(|inbox| {
                let sleeps = self
                    .sleeps
                    .parked
                    .load(Ordering::Relaxed)
                    .saturating_add(self.sleeps.in_poll.load(Ordering::Relaxed));
                Box::new(inbox.stats(sleeps))
            }),
            scrub_passes: self.scrub.passes.load(Ordering::Relaxed),
            scrub_bytes: self.scrub.bytes.load(Ordering::Relaxed),
            scrub_damage: self.scrub.damage.load(Ordering::Relaxed),
            stalls: self.stall.stalls(),
            resubmits: self.resubmits.load(Ordering::Relaxed),
            resubmit_pause: Duration::from_nanos(self.resubmit_pause.load(Ordering::Relaxed)),
            followers: self.follower_lag_snapshot(Instant::now()),
            latency: hist.summary(),
        }
    }

    fn stopped_refusal(&self) -> Refusal {
        let reason = self
            .reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_else(|| "the partition stopped".to_string());
        Refusal::new(RefusalCode::Stopped, reason)
    }

    /// What a sender is told who finds the queue closed: `ShuttingDown` when
    /// the runtime is shutting down, `Stopped` with the failure reason when a
    /// partition failed while the runtime goes on, or `NotLeader` with no
    /// leader when the slot holds no replica (for instance before a first
    /// replica has ever started in it, during a live stop, or if it reopened
    /// while this refusal was being built).
    ///
    /// Re-reads `shutdown`, `stopped` and `no_replica` after observing
    /// `tx.is_closed()` (`Acquire`) so a concurrent reopen followed by a
    /// second close (failure, live stop, or shutdown) reports the reason of
    /// that latest close instead of a spurious `ShuttingDown`.
    pub(crate) fn closed(&self, shutdown: &AtomicBool) -> Refusal {
        for _ in 0..2 {
            if shutdown.load(Ordering::SeqCst) {
                return shutting_down();
            }
            if self.stopped.load(Ordering::SeqCst) {
                return self.stopped_refusal();
            }
            if self.no_replica.load(Ordering::SeqCst) || !self.tx.is_closed() {
                return no_replica();
            }
        }
        shutting_down()
    }

    /// Installs or clears the waker used to interrupt a mounted resident's
    /// poller when this partition is in [`IN_POLL`].
    pub(crate) fn set_resident_waker(&self, waker: Option<Arc<dyn ResidentWaker>>) {
        *lock(&self.resident_waker) = waker;
    }

    /// Marks this partition's lent resident port as permanently lost when it
    /// is dropped without being returned (for example on resident panic).
    pub(crate) fn mark_resident_port_lost(&self) {
        let mut slot = lock(&self.resident_port);
        if matches!(*slot, ResidentPortSlot::Lent) {
            *slot = ResidentPortSlot::Lost;
        }
    }

    /// Drops any pooled resident port during runtime shutdown so no
    /// `Arc<Shared<A>>` reference remains inside [`PartShared`]. The port is
    /// dropped outside the mutex.
    pub(crate) fn clear_resident_port(&self) {
        let old = {
            let mut slot = lock(&self.resident_port);
            if matches!(*slot, ResidentPortSlot::Available(_)) {
                Some(std::mem::replace(&mut *slot, ResidentPortSlot::Unallocated))
            } else {
                None
            }
        };
        drop(old);
    }

    /// Wakes the thread if it sleeps, for something just given to it.
    pub(crate) fn wake(&self) {
        // The partition sets `sleeping` and then looks at its queue; a
        // sender queues and then looks at `sleeping`. The fence makes sure
        // that at least one of the two sees the other.
        fence(Ordering::SeqCst);
        let _ = self.wake_if_sleeping();
    }

    /// [`wake`](Self::wake) for a caller that counts its wake-ups: calls
    /// `found` first if the thread says that it sleeps where an unpark or
    /// poller waker wakes it, and returns whether it did. The thread says so
    /// before it looks whether anything waits for it, so some that are found
    /// asleep never slept. The waking itself is `wake`'s.
    pub(crate) fn wake_noting(&self, found: impl FnOnce()) -> bool {
        fence(Ordering::SeqCst);
        self.wake_if_sleeping_noting(found)
    }

    /// [`wake_noting`](Self::wake_noting) for a caller that has already issued
    /// the `SeqCst` fence once after queueing a batch of messages (such as a
    /// peer reader finishing a single socket read).
    pub(crate) fn wake_if_sleeping_noting(&self, found: impl FnOnce()) -> bool {
        let state = self.sleeping.load(Ordering::Relaxed);
        let asleep = state == PARKED || state == IN_POLL;
        if asleep {
            found();
        }
        let _ = self.wake_if_sleeping();
        asleep
    }

    /// Wakes the partition if it says it sleeps, returning whether a wake-up
    /// was actually issued. Only for a sender that has queued and then made
    /// the fence of [`wake`](Self::wake) itself, once for everything it
    /// queued: an edge port, at the end of a turn.
    pub(crate) fn wake_if_sleeping(&self) -> bool {
        match self.sleeping.load(Ordering::Relaxed) {
            PARKED => {
                if let Some(thread) = self.thread.get() {
                    self.path_counts
                        .partition_wakeups
                        .fetch_add(1, Ordering::Relaxed);
                    thread.unpark();
                    return true;
                }
                false
            }
            // The bell is rung once for each such sleep, by the sender that
            // takes the thread out of it; the others see it awake.
            IN_RING
                if self
                    .sleeping
                    .compare_exchange(IN_RING, AWAKE, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok() =>
            {
                self.path_counts
                    .partition_wakeups
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(bell) = self.bell.get() {
                    bell.ring();
                    self.sleeps.rung.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(thread) = self.thread.get() {
                    thread.unpark();
                }
                true
            }
            // The resident's waker is called once for each poller sleep, by
            // the sender that takes the thread out of it; the others see it
            // awake.
            IN_POLL
                if self
                    .sleeping
                    .compare_exchange(IN_POLL, AWAKE, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok() =>
            {
                self.path_counts
                    .partition_wakeups
                    .fetch_add(1, Ordering::Relaxed);
                let waker = lock(&self.resident_waker).clone();
                if let Some(waker) = waker {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake()));
                }
                if let Some(thread) = self.thread.get() {
                    thread.unpark();
                }
                true
            }
            _ => false,
        }
    }
}

/// What the embedding program holds of one partition's queue: a count of
/// its requests in it, its drops that wait for room, and its requests
/// refused at its share (see [`Shared::send`]).
pub(crate) struct Embedded<A: App> {
    /// Its requests in the queue that took a place, those sent while a
    /// share holds and every request of a subscription of its own: a call
    /// sent while no share holds goes in uncounted ([`Request::count`]).
    queued: QueuedCount,
    /// How many of its drops wait in `held`. Every sender reads it, and the
    /// partition once a turn, so that the lock is taken only when one waits.
    waiting: WaitingCount,
    /// Its drops that found no room, oldest first.
    held: Mutex<VecDeque<Request<A>>>,
    refused: AtomicU64,
}

impl<A: App> Embedded<A> {
    /// The places its requests have taken in the queue.
    #[cfg(test)]
    pub(crate) fn places(&self) -> usize {
        self.queued.get()
    }
}

impl<A: App> Default for Embedded<A> {
    fn default() -> Embedded<A> {
        Embedded {
            queued: QueuedCount::new(),
            waiting: WaitingCount::new(),
            held: Mutex::new(VecDeque::new()),
            refused: AtomicU64::new(0),
        }
    }
}

impl<A: App> Embedded<A> {
    /// How many of the embedding program's requests were refused because
    /// they would have taken it past its share of the queue.
    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// How many of its drops wait for room in the queue, and how many of
    /// its requests are counted in it.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> (usize, usize) {
        (self.waiting.get(), self.queued.get())
    }
}

// Built with `--cfg loom`, the two counts below are made of loom's atomic and
// fence, so that the models at the end of this file run their code as it is.
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicUsize as CountCell, fence as count_fence};

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicUsize as CountCell, fence as count_fence};

/// The count of the embedding program's requests in one partition's queue,
/// kept without a lock: any thread may send for the embedding program.
///
/// A sender takes a place with one `fetch_add` before it pushes. While a
/// share holds, it goes in only if the count it found was below the share;
/// otherwise, or if its request does not go in, it gives the place back
/// with one `fetch_sub`. The partition gives back the places of the
/// embedding program's requests it takes, once a turn, after it has handed
/// them to the engine: for the length of a turn the count may be above what
/// is in the queue by the requests of that turn, never below. A call sent
/// while no share holds, with no edge port alive, goes in uncounted and
/// marked so ([`Request::count`]), so that a program with no port pays for
/// no count that every sender changes; the calls it queued before the first
/// port is made stand outside the share until the partition takes them.
/// Every count taken changes the one count, and every change is ordered
/// with every other, so no two senders both pass at the last place.
/// A sender may find the count raised for a moment by one that is about to
/// give its place back, and be refused although a place would have been
/// free a moment later: only while senders race for the share's last
/// places, and it is told what a sender at the share is told.
pub(crate) struct QueuedCount(CountCell);

impl QueuedCount {
    pub(crate) fn new() -> QueuedCount {
        QueuedCount(CountCell::new(0))
    }

    /// Takes a place, if fewer than `share` are taken while a share holds
    /// (`share` is not zero), and says whether it did.
    #[inline]
    pub(crate) fn reserve(&self, share: usize) -> bool {
        let before = self.0.fetch_add(1, Ordering::AcqRel);
        if share == 0 || before < share {
            return true;
        }
        self.release(1);
        false
    }

    /// Gives back `places` taken.
    #[inline]
    pub(crate) fn release(&self, places: usize) {
        if places > 0 {
            self.0.fetch_sub(places, Ordering::AcqRel);
        }
    }

    /// The places taken.
    #[cfg(any(test, loom))]
    pub(crate) fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// How many of the embedding program's drops wait for room in one
/// partition's queue. It is changed only under the lock of the drops that
/// wait, and read without it.
///
/// A drop waits when it finds no room, and room comes back when the
/// partition takes requests from the queue or a sender gives back a place
/// it took for a moment. The one that holds a drop counts it and then looks
/// for room once more; the one that makes room makes it and then looks
/// whether a drop waits. A fence between the two steps on both sides makes
/// sure that at least one of them sees the other, so a drop never waits
/// with room free and nobody to send it.
pub(crate) struct WaitingCount(CountCell);

impl WaitingCount {
    pub(crate) fn new() -> WaitingCount {
        WaitingCount(CountCell::new(0))
    }

    /// Counts a drop that now waits. The caller looks for room after this.
    pub(crate) fn held(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
        count_fence(Ordering::SeqCst);
    }

    /// Takes off `sent` drops that have gone into the queue, or were let go
    /// with a queue that closed.
    pub(crate) fn gone(&self, sent: usize) {
        if sent > 0 {
            self.0.fetch_sub(sent, Ordering::Relaxed);
        }
    }

    /// Whether a drop waits, read by one that has just made room.
    pub(crate) fn any_after_room(&self) -> bool {
        count_fence(Ordering::SeqCst);
        self.0.load(Ordering::Relaxed) > 0
    }

    /// The drops that wait, read on a sender's way in.
    #[inline]
    pub(crate) fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// The embedding program's share of each partition's queue, worked out
/// each time an edge port is made or dropped and read by every sender of the
/// embedding program (see [`Shared::embedded_share`]).
#[derive(Debug, Default)]
pub(crate) struct EmbeddedShare {
    /// How many edge ports are alive, under a lock so that the share is
    /// stored from the count as it stands.
    alive: Mutex<u32>,
    /// The same count, stored under that lock and read with none, by a
    /// port that holds its blob jobs by the queue alone while it is the
    /// only port alive ([`Shared::live_ports`]).
    live: AtomicU32,
    /// The share, or zero while the embedding program is held to none.
    share: AtomicUsize,
}

/// Per-view registry entry holding optional per-partition [`SharedView`] slots
/// (`None` for empty or retired partition slots).
pub(crate) struct ViewEntry {
    pub(crate) name: RwLock<Option<String>>,
    pub(crate) slots: Arc<[RwLock<Option<SharedView>>]>,
}

impl ViewEntry {
    pub(crate) fn new(partitions: u32) -> ViewEntry {
        let slots: Vec<RwLock<Option<SharedView>>> =
            (0..partitions).map(|_| RwLock::new(None)).collect();
        ViewEntry {
            name: RwLock::new(None),
            slots: slots.into(),
        }
    }

    pub(crate) fn is_named(&self) -> bool {
        self.name
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    pub(crate) fn matches_name(&self, want: &str) -> bool {
        self.name
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_deref()
            == Some(want)
    }

    pub(crate) fn set_slot(&self, partition: PartitionId, view_name: String, store: SharedView) {
        {
            let mut n = self
                .name
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if n.is_none() {
                *n = Some(view_name);
            }
        }
        let prev = if let Some(slot) = self.slots.get(partition as usize) {
            let mut guard = slot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.replace(store)
        } else {
            None
        };
        drop(prev);
    }

    pub(crate) fn clear_slot(&self, partition: PartitionId) {
        let prev = if let Some(slot) = self.slots.get(partition as usize) {
            let mut guard = slot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        } else {
            None
        };
        drop(prev);
    }
}

/// Why a request of the embedding program did not go into the queue.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NoRoom {
    /// It would have taken the embedding program past its share.
    Share,
    /// The queue was full, or closed.
    Queue,
}

/// Whether `request` took a place in the embedding program's count when it
/// went into the queue: one sent by the embedding program, through its
/// handle or a subscription of its own, and not by an edge port, unless it
/// is a call sent while no share held ([`Request::count`]). What the
/// partition gives back in [`Shared::taken_from_queue`].
#[inline]
pub(crate) fn from_embedding<A: App>(request: &Request<A>) -> bool {
    match request.to() {
        Token::Slot { counted, .. } => *counted,
        Token::Stream(_) => true,
        Token::Edge { .. } => false,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How often a partition's thread has slept, and how.
#[derive(Debug, Default)]
pub(crate) struct SleepCounts {
    pub(crate) parked: AtomicU64,
    pub(crate) naps: AtomicU64,
    pub(crate) in_ring: AtomicU64,
    pub(crate) rung: AtomicU64,
    pub(crate) in_poll: AtomicU64,
}

/// How often a partition's thread has slept so far, and how
/// ([`Handle::sleeps`](crate::Handle::sleeps)).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Sleeps {
    /// Sleeps parked, until a sender, a timer, the end of a wait for more
    /// commands (D419) or the end of a write made by a helper thread woke
    /// it.
    pub parked: u64,
    /// Short sleeps while a write was on its way to the disk, that a sender
    /// could not cut short.
    pub naps: u64,
    /// Sleeps in the log while a write was on its way, ended by the write or
    /// by a sender ringing the thread's bell, whichever came first (D406).
    pub in_ring: u64,
    /// The times a sender rang the bell.
    pub rung: u64,
    /// Sleeps in a mounted resident's poller (`IN_POLL`), ended by a socket,
    /// the resident's waker, a timer, or a helper thread's wake callback.
    pub in_poll: u64,
}

impl SleepCounts {
    pub(crate) fn snapshot(&self) -> Sleeps {
        Sleeps {
            parked: self.parked.load(Ordering::Relaxed),
            naps: self.naps.load(Ordering::Relaxed),
            in_ring: self.in_ring.load(Ordering::Relaxed),
            rung: self.rung.load(Ordering::Relaxed),
            in_poll: self.in_poll.load(Ordering::Relaxed),
        }
    }
}

/// Shared runtime storage capacity watermark monitor and registered cached-blob
/// eviction listeners.
pub(crate) struct RuntimeWatermarkState {
    pub(crate) monitor: Arc<zr_wal::StorageWatermarkMonitor>,
    pub(crate) evict_listeners: Box<[Arc<BlobEvictingWatermarkListener>]>,
    pub(crate) poll_interval: Duration,
}

impl RuntimeWatermarkState {
    pub(crate) fn evictions_total(&self) -> u64 {
        self.evict_listeners
            .iter()
            .map(|l| l.evictions_triggered())
            .fold(0u64, u64::saturating_add)
    }

    pub(crate) fn reclaimed_bytes_total(&self) -> u64 {
        self.evict_listeners
            .iter()
            .map(|l| l.reclaimed_bytes_total())
            .fold(0u64, u64::saturating_add)
    }

    pub(crate) fn snapshot(&self) -> (zr_wal::StorageWatermarkStats, u64, u64) {
        (
            self.monitor.stats(),
            self.evictions_total(),
            self.reclaimed_bytes_total(),
        )
    }
}

pub(crate) struct Shared<A: App> {
    pub(crate) app: Arc<A>,
    pub(crate) cfg: RuntimeConfig,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) parts: Vec<PartShared<A>>,
    /// Where each key goes: the number of partitions and the routing seed
    /// the storage keeps.
    pub(crate) placement: Partitioner,
    /// Derives idempotency keys from what a protocol carries in place of
    /// one, with the derivation key of the same seed. Never handed out.
    pub(crate) idem_deriver: IdemDeriver,
    pub(crate) edges: Box<[OnceLock<Arc<EdgeShared<A>>>]>,
    pub(crate) next_edge: AtomicU32,
    pub(crate) embedded_share: EmbeddedShare,
    pub(crate) blobs: Option<BlobShared>,
    /// Present when uploads are staged: the partitions' floors, the pin
    /// followers' horizons and what they found missing.
    pub(crate) pins: Option<Arc<BlobPins>>,
    /// The last error of the sweep of staged blobs, if its last run failed.
    pub(crate) sweep_error: Mutex<Option<String>>,
    /// Why the watch of stalls is not running, once it is not.
    pub(crate) watch_error: Mutex<Option<String>>,
    /// The type of the file system the storage was allowed on, though its
    /// locks may not keep out a runtime on another machine
    /// ([`Storage::not_local`](crate::Storage::not_local)).
    pub(crate) storage_not_local: Option<String>,
    /// What was wrong with the record of runs (or open-time floor test reads)
    /// at start, if anything. Kept until restart; does not make health fail.
    pub(crate) run_book: Option<String>,
    pub(crate) views: Arc<[ViewEntry]>,
    /// Partitions stop taking requests and wind down.
    pub(crate) shutdown: AtomicBool,
    /// Followers and workers finish and leave. Set after the partitions are
    /// done, so that followers see the whole log.
    pub(crate) workers_stop: AtomicBool,
    /// The last error of each follower that has one.
    pub(crate) follower_errors: Mutex<Vec<(PartitionId, String, String)>>,
    /// Monotonic count of views placed out of service on this node (at start
    /// because marked damaged or behind the log, or during a run when damage
    /// is discovered). Only grows while the node runs.
    pub(crate) views_out_of_service: AtomicU64,
    /// Monotonic count of view backup log pins dropped because they exceeded
    /// `view_pin_bytes`, the replication group batch cap, or the log's start.
    pub(crate) view_pins_dropped: AtomicU64,
    /// Per-view durable counts of damage marks cleared offline, read at start
    /// for views whose count is non-zero.
    pub(crate) view_marks_cleared: Vec<(PartitionId, String, u64)>,
    /// Health lines for dropped view backup pins, keyed by `(partition, view)`.
    pub(crate) view_pin_notes: Mutex<Vec<(PartitionId, String, String)>>,
    /// Startup warning emitted when configured view backup pins across
    /// partitions with pin-capable views could exceed free device space.
    pub(crate) view_pin_warning: Option<String>,
    /// How many follower threads there are.
    pub(crate) follower_threads: usize,
    /// When the followers stop catching up at a shutdown: the end of its
    /// grace, set before the followers are told to stop. A follower still
    /// catching up leaves then, with the whole margin after the grace left
    /// of the time the shutdown waits for it.
    pub(crate) followers_by: OnceLock<Instant>,
    /// The threads a shutdown left running that have not ended yet. Each
    /// takes itself off as it ends, once it has let go of the storage.
    pub(crate) left_running: Arc<AtomicUsize>,
    /// The peers a replica's links refused for placing keys otherwise, as
    /// [`Health::peers_refused`](crate::Health::peers_refused) lists them.
    pub(crate) peers_refused: Mutex<Vec<String>>,
    /// The system records of partition 0 ([`crate::system`]).
    pub(crate) system: Arc<SystemShared>,
    /// The messages from peers dropped because they could not be read.
    pub(crate) peer_drops: PeerDrops,
    /// Coordinates log-release holds for consistent live filesystem backups.
    pub(crate) release_hold: Arc<ReleaseGate>,
    /// Optional storage capacity watermark monitor and cached-blob eviction
    /// listeners polled periodically on `zr-watch`.
    pub(crate) storage_watermark: Option<Arc<RuntimeWatermarkState>>,
    /// Optional shared [`IngressGate`] attached to each partition's online
    /// [`PriorityAdmissionController`] queue.
    pub(crate) priority_online_gate: Option<Arc<crate::ingress::IngressGate>>,
    /// Optional shared [`IngressGate`] attached to each partition's background
    /// catch-up [`PriorityAdmissionController`] queue.
    pub(crate) priority_background_gate: Option<Arc<crate::ingress::IngressGate>>,
    /// Optional cryptographic erasure key store driven per partition.
    pub(crate) erase_key_store: Option<Arc<dyn EraseKeyStore>>,
    /// Optional fact decryptor shared between live partition observers and
    /// [`Handle::observer_catch_up`](crate::Handle::observer_catch_up).
    pub(crate) observer_decryptor: Option<Arc<dyn zr_engine::PayloadDecryptor>>,
    /// Optional disk-backed durable timer wheel configuration applied to every
    /// partition core and engine.
    pub(crate) disk_timer_wheel: Option<zr_state::TimerWheelConfig>,
    /// Optional TTL-bounded Bloom+disk idempotency store configuration applied
    /// to every partition core and engine.
    pub(crate) ttl_idempotency: Option<zr_engine::TtlIdemConfig>,
    /// Root directory handle used to open auxiliary spill stores, when available.
    pub(crate) aux_root_dir: Option<Arc<dyn zr_io::Dir>>,
    /// Node-wide disk-state device coordinator (set even when 0 group partitions
    /// are currently mounted so shutdown and device-wide stats still work).
    pub(crate) disk_device: OnceLock<Arc<crate::load::SharedDeviceState>>,
    /// Node-wide disk-state reader view pool (set even when 0 group partitions
    /// are currently mounted).
    pub(crate) view_pool: OnceLock<Arc<zr_state::ViewPool>>,
    /// Optional node-wide [`zr_store::StateViewResources`] shared across
    /// `StateBack` views opened via `Builder::state_view`.
    pub(crate) state_view_resources: Option<zr_store::StateViewResources>,
    /// Local node ID when running in a replication group (`None` standalone).
    pub(crate) node_id: Option<u64>,
    /// Optional structured operational event sink (normalized to `None` when
    /// disabled so cold transition checks cost a single `Option` branch).
    pub(crate) event_sink: Option<Arc<dyn EventSink>>,
}

impl<A: App> Shared<A> {
    /// Emits a cold-path operational event if an event sink is attached.
    #[inline]
    pub(crate) fn emit_event(
        &self,
        level: EventLevel,
        partition: Option<u32>,
        kind: EventKind<'_>,
    ) {
        if let Some(sink) = &self.event_sink {
            sink.emit(&OperationalEvent::now(level, self.node_id, partition, kind));
        }
    }

    /// Propagates the configured event sink to every partition slot so
    /// [`PartShared::report_stop`] emits [`EventKind::ComponentStopped`]
    /// without needing a back-pointer to `Shared`.
    pub(crate) fn bind_part_event_sinks(&self) {
        let Some(sink) = &self.event_sink else {
            return;
        };
        for (idx, part) in self.parts.iter().enumerate() {
            let pid = idx as u32;
            let _ = part.event_sink.set((self.node_id, pid, sink.clone()));
            part.scrub
                .set_event_sink(self.node_id, Some(pid), "wal", sink.clone());
        }
        if let Some(blobs) = &self.blobs {
            blobs.set_event_sink(self.node_id, sink.clone());
        }
    }
}

/// Gate that pauses log release across all follower threads while one or more
/// [`ReleaseHold`] guards are alive, waiting for any in-flight release to
/// finish before handing out a hold.
#[doc(hidden)]
#[derive(Default)]
pub struct ReleaseGate {
    holds: AtomicUsize,
    active: Mutex<usize>,
    done: std::sync::Condvar,
}

impl ReleaseGate {
    /// Creates a new unlocked release gate.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Acquires a [`ReleaseHold`] guard, waiting for any in-flight release to
    /// finish before returning.
    pub fn acquire(gate: Arc<ReleaseGate>) -> ReleaseHold {
        gate.holds.fetch_add(1, Ordering::AcqRel);
        let mut active = gate
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *active > 0 {
            active = gate
                .done
                .wait(active)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        drop(active);
        ReleaseHold { gate }
    }

    /// Returns whether at least one [`ReleaseHold`] guard is currently held.
    pub fn is_held(&self) -> bool {
        self.holds.load(Ordering::Acquire) > 0
    }

    pub(crate) fn try_enter(&self) -> Option<ReleaseGuard<'_>> {
        if self.is_held() {
            return None;
        }
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_held() {
            return None;
        }
        *active += 1;
        Some(ReleaseGuard { gate: self })
    }
}

/// Active follower log-release scope guarded against concurrent [`ReleaseHold`]
/// acquisition.
pub(crate) struct ReleaseGuard<'a> {
    gate: &'a ReleaseGate,
}

impl Drop for ReleaseGuard<'_> {
    fn drop(&mut self) {
        let mut active = self
            .gate
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = active.saturating_sub(1);
        if *active == 0 {
            self.gate.done.notify_all();
        }
    }
}

/// RAII guard preventing the runtime from releasing log segments or replica
/// batch files while a filesystem backup is being copied.
///
/// Acquired via [`Runtime::hold_release`](crate::Runtime::hold_release) or
/// [`Handle::hold_release`](crate::Handle::hold_release). Log release resumes
/// automatically once all active guards are dropped.
pub struct ReleaseHold {
    gate: Arc<ReleaseGate>,
}

impl std::fmt::Debug for ReleaseHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleaseHold")
            .field("active_holds", &self.gate.holds.load(Ordering::Relaxed))
            .finish()
    }
}

impl Drop for ReleaseHold {
    fn drop(&mut self) {
        if self.gate.holds.fetch_sub(1, Ordering::AcqRel) == 1 {
            let active = self
                .gate
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            drop(active);
            self.gate.done.notify_all();
        }
    }
}

/// The time `by` after `at`, or the latest that can be told before it: a
/// time too far ahead to count is one that is never reached.
pub(crate) fn later(at: Instant, by: Duration) -> Instant {
    let mut by = by;
    loop {
        if let Some(then) = at.checked_add(by) {
            return then;
        }
        by /= 2;
    }
}

/// A message from a peer that this node dropped because it could not read
/// it, as [`Health::last_dropped`](crate::Health::last_dropped) lists it.
/// A later release may tell more of it, so only a runtime makes one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DroppedMessage {
    /// The replica the message said it is from, if it was long enough to
    /// say.
    pub from: Option<u16>,
    /// The version of the peer protocol of the link it came over, which it
    /// was read at.
    pub version: u16,
    /// Why it could not be read: [`DecodeError::UnknownTag`] for a message
    /// of a tag this node does not know.
    pub error: DecodeError,
}

/// How many dropped messages [`PeerDrops`] keeps: the newest of each of its
/// slots, one for each replica a group can have and one for the rest.
const LAST_DROPPED: usize = MAX_REPLICAS as usize + 1;

/// How many reasons [`PeerDrops`] can list that are neither of a tag nor of
/// a version. A build of this source gives fewer than ten.
const REASONS: usize = 32;

/// Where the bytes of a message say its sender, after a tag of one byte,
/// the cluster of eight and the partition of four.
const SENDER_AT: usize = 13;

/// The messages from peers dropped because they could not be read, counted
/// and the newest kept for [`Health`](crate::Health), in a slot for each
/// replica a group can have and one for the messages that name none of
/// them.
///
/// A connection held to its peer hands on only messages that name that
/// peer, so a replica's slot is written by the one thread that reads that
/// peer: a drop writes no line of memory that another reader writes, and
/// takes no lock. A slot written by more than one, as the last may be,
/// keeps exact counts and the newest of one of them. The newest drop of a
/// slot is one word. A reason that is neither of a tag nor of a version
/// does not fit in a word, so it is listed the first time it is seen, and
/// the word names its place in the list: that first sight is the only slow
/// path.
///
/// Once the list is full, a drop of a reason it does not hold is counted,
/// and its sender's newest is left as it was.
#[derive(Debug, Default)]
pub(crate) struct PeerDrops {
    slots: [CachePadded<DropSlot>; LAST_DROPPED],
    /// The reasons that are neither of a tag nor of a version, in the order
    /// they were first seen.
    reasons: [OnceLock<DecodeError>; REASONS],
    /// For the tests: how many times a reason was seen at a free place of
    /// the list, the slow path.
    #[cfg(test)]
    pub(crate) slow: AtomicU64,
}

/// The drops of the messages that name one replica, or of those that name
/// no replica a group can have.
#[derive(Debug, Default)]
struct DropSlot {
    /// Those of a tag this node does not know.
    unknown: AtomicU64,
    /// The others.
    unreadable: AtomicU64,
    /// The newest, as [`pack`] packs it: 0 before any.
    newest: AtomicU64,
}

/// Where a packed drop holds what its reason says: the tag, the version, or
/// the reason's place in the list, in the low 16 bits; then the kind of
/// reason in 2 bits, the version of the link in 16, the sender in 16,
/// whether there is one in 1, and a bit set in every drop, so that none is
/// 0.
const KIND_AT: u32 = 16;
const VERSION_AT: u32 = 18;
const FROM_AT: u32 = 34;
const HAS_FROM: u64 = 1 << 50;
const A_DROP: u64 = 1 << 51;

/// The kinds of reason a packed drop holds.
const OF_A_TAG: u64 = 1;
const OF_A_VERSION: u64 = 2;
const LISTED: u64 = 3;

impl PeerDrops {
    /// Counts `message`, which came over a link that speaks `version` and
    /// could not be read for `error`, in the slot of its sender, and makes
    /// it that slot's newest.
    pub(crate) fn dropped(&self, version: u16, message: &[u8], error: DecodeError) {
        let from = message
            .get(SENDER_AT..SENDER_AT + 2)
            .map(|at| u16::from_le_bytes([at[0], at[1]]));
        let slot = &self.slots[slot_of(from)];
        let reason = match error {
            DecodeError::UnknownTag(tag) => Some((OF_A_TAG, u64::from(tag))),
            DecodeError::UnknownVersion(unknown) => Some((OF_A_VERSION, u64::from(unknown))),
            _ => self.listed(error).map(|at| (LISTED, at as u64)),
        };
        if let Some((kind, what)) = reason {
            slot.newest
                .store(pack(from, version, kind, what), Ordering::Release);
        }
        // Counted once it is the newest, so that a count that has been read
        // has this drop, or a newer one of its slot, as the newest read
        // after it, as the health reads the counts first.
        let counter = match error {
            DecodeError::UnknownTag(_) => &slot.unknown,
            _ => &slot.unreadable,
        };
        counter.fetch_add(1, Ordering::Release);
    }

    /// The place of `error`, a reason that is neither of a tag nor of a
    /// version, in the list, where it is put the first time it is seen.
    /// None once the list is full of others.
    fn listed(&self, error: DecodeError) -> Option<usize> {
        for (at, place) in self.reasons.iter().enumerate() {
            let held = match place.get() {
                Some(held) => held,
                None => {
                    // The slow path. Another reader may put a reason here
                    // first, and then this one is looked for further on.
                    #[cfg(test)]
                    self.slow.fetch_add(1, Ordering::Relaxed);
                    place.get_or_init(|| error)
                }
            };
            if *held == error {
                return Some(at);
            }
        }
        None
    }

    /// How many messages were dropped: of a tag this node does not know,
    /// and the others. Read before [`newest`](Self::newest).
    pub(crate) fn counts(&self) -> (u64, u64) {
        self.slots.iter().fold((0, 0), |(unknown, others), slot| {
            (
                unknown + slot.unknown.load(Ordering::Acquire),
                others + slot.unreadable.load(Ordering::Acquire),
            )
        })
    }

    /// The newest drop of each slot that has one: the replicas in order,
    /// then the messages that name none of them.
    pub(crate) fn newest(&self) -> Vec<DroppedMessage> {
        self.slots
            .iter()
            .filter_map(|slot| self.unpack(slot.newest.load(Ordering::Acquire)))
            .collect()
    }

    /// For the tests: the drops in the slot of `from`, of a tag this node
    /// does not know and the others, and the newest.
    #[cfg(test)]
    pub(crate) fn sender(&self, from: Option<u16>) -> (u64, u64, Option<DroppedMessage>) {
        let slot = &self.slots[slot_of(from)];
        (
            slot.unknown.load(Ordering::Acquire),
            slot.unreadable.load(Ordering::Acquire),
            self.unpack(slot.newest.load(Ordering::Acquire)),
        )
    }

    /// The drop that `packed` holds, as [`pack`] packed it: none for 0.
    fn unpack(&self, packed: u64) -> Option<DroppedMessage> {
        if packed == 0 {
            return None;
        }
        let what = packed & 0xffff;
        let error = match (packed >> KIND_AT) & 3 {
            OF_A_TAG => DecodeError::UnknownTag(what as u8),
            OF_A_VERSION => DecodeError::UnknownVersion(what as u16),
            _ => *self.reasons.get(what as usize)?.get()?,
        };
        Some(DroppedMessage {
            from: ((packed & HAS_FROM) != 0).then_some((packed >> FROM_AT) as u16),
            version: (packed >> VERSION_AT) as u16,
            error,
        })
    }
}

/// The slot of the drops of messages that name `from`: its own for a
/// replica a group can have, the last for the others and for those too
/// short to name one.
fn slot_of(from: Option<u16>) -> usize {
    match from {
        Some(replica) if replica < MAX_REPLICAS => usize::from(replica),
        _ => LAST_DROPPED - 1,
    }
}

/// A drop in one word, never 0: from `from`, over a link of `version`, for
/// a reason of `kind` that says `what`, which fits in 16 bits.
fn pack(from: Option<u16>, version: u16, kind: u64, what: u64) -> u64 {
    let from = from.map_or(0, |sender| HAS_FROM | (u64::from(sender) << FROM_AT));
    A_DROP | from | (u64::from(version) << VERSION_AT) | (kind << KIND_AT) | what
}

impl<A: App> Shared<A> {
    /// Checks external client write admission against the optional storage
    /// capacity watermark monitor, shedding [`zr_wal::WritePriority::NonCritical`]
    /// writes at or above `shed_pct` (`>= 90%` by default) with a typed
    /// [`RefusalCode::Overloaded`] refusal naming current usage and threshold.
    #[inline]
    pub(crate) fn check_client_write_watermark(&self, approx_bytes: u64) -> Result<(), Refusal> {
        let Some(wm) = &self.storage_watermark else {
            return Ok(());
        };
        match wm
            .monitor
            .check_write(zr_wal::WritePriority::NonCritical, approx_bytes)
        {
            Ok(_) => Ok(()),
            Err(shed) => Err(shed.to_refusal(self.cfg.engine.retry_after_ms)),
        }
    }

    /// Resolves the partition that owns `key`, consulting [`App::route_key`]
    /// on the placement key before falling back to the partitioner hash.
    ///
    /// Returns `(partition, true)` when [`App::route_key`] named a valid
    /// partition (`< partitions`), and `(partition, false)` when routing fell
    /// back to the hash function (on `None`, an out-of-range partition, or a
    /// key with no valid placement key under the partition rule).
    #[inline]
    pub(crate) fn route_key(&self, key: &[u8]) -> (PartitionId, bool) {
        let mut routed = false;
        let partition = match self.placement.route_with(key, |placement_key| {
            let target = self.app.route_key(placement_key);
            if let Some(partition) = target
                && partition < self.placement.partitions()
            {
                routed = true;
                return Some(partition);
            }
            None
        }) {
            Ok(partition) => partition,
            Err(_) => self.placement.partition_of(key),
        };
        (partition, routed)
    }

    #[inline]
    pub(crate) fn partition_of(&self, key: &[u8]) -> PartitionId {
        self.route_key(key).0
    }

    /// Refuses with [`RefusalCode::Moved`] naming `partition` when `routed` is
    /// `true` and this node does not currently lead `partition`.
    #[inline]
    pub(crate) fn check_routed_leader(
        &self,
        partition: PartitionId,
        routed: bool,
    ) -> Result<(), Refusal> {
        if routed && !self.parts[partition as usize].leads.load(Ordering::Acquire) {
            if self.shutdown.load(Ordering::Relaxed) {
                return Err(shutting_down());
            }
            return Err(Refusal::moved(
                Some(partition),
                "key belongs to another partition",
            ));
        }
        Ok(())
    }

    /// Resolves the target partition for `key` on the calling thread, refusing
    /// immediately with [`RefusalCode::Moved`] when [`App::route_key`] names a
    /// partition that this node does not currently lead.
    #[inline]
    pub(crate) fn route_local(&self, key: &[u8]) -> Result<PartitionId, Refusal> {
        let (partition, routed) = self.route_key(key);
        self.check_routed_leader(partition, routed)?;
        Ok(partition)
    }

    /// Queues a request of the embedding program's for a partition and wakes
    /// it, or hands the request back with the reason.
    ///
    /// The embedding program is one more source of requests beside the edge
    /// ports, held to the same share of each partition's queue while a port
    /// is alive (see [`Shared::embedded_share`]): past it a request is
    /// refused as overloaded, and the ports still enter. Its requests in the
    /// queue are counted without a lock ([`QueuedCount`]): one `fetch_add`
    /// on the way in, and the partition gives the places back once a turn.
    ///
    /// A drop is never refused and never let go. One that finds no room,
    /// past the share or with the queue full, waits here and goes first, on
    /// the next call and as soon as the partition has taken requests from
    /// the queue; it is told it was taken. Only a queue that has closed lets
    /// a drop go: the partition and its subscriptions are gone.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    #[inline]
    pub(crate) fn send(
        &self,
        partition: PartitionId,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        let part = &self.parts[partition as usize];
        let share = self.embedded_share.share.load(Ordering::Relaxed);
        if part.embedded.waiting.get() != 0 {
            return self.send_slowly(partition, part, share, request);
        }
        match push_counted(part, share, request) {
            Ok(()) => {
                part.wake();
                Ok(())
            }
            // A drop waits. A refusal has given back the place it took for a
            // moment, which a drop that waits may have been refused for.
            Err((request, _))
                if matches!(request, Request::Drop { .. })
                    || part.embedded.waiting.any_after_room() =>
            {
                self.send_slowly(partition, part, share, request)
            }
            Err((request, why)) => Err(self.refused(partition, part, request, why)),
        }
    }

    /// A request of the embedding program's that found no room for `why`,
    /// handed back with what its sender is told: that the queue has closed,
    /// that the embedding program has its whole share in use, or that the
    /// queue is full. The refusals at the share are counted.
    #[cold]
    fn refused(
        &self,
        partition: PartitionId,
        part: &PartShared<A>,
        request: Request<A>,
        why: NoRoom,
    ) -> (Request<A>, Refusal) {
        if why == NoRoom::Queue || part.tx.is_closed() {
            return self.not_queued(partition, part, request);
        }
        if !matches!(request, Request::Unsubscribe { .. }) {
            part.embedded.refused.fetch_add(1, Ordering::Relaxed);
        }
        let mut refusal = Refusal::overloaded(self.cfg.engine.retry_after_ms);
        refusal.detail =
            "the embedding program has its whole share of the partition's queue in use".into();
        (request, refusal)
    }

    /// The way in for a request of the embedding program's while its drops
    /// wait, or once it has found no room: under the lock of the drops that
    /// wait, they go first and then the request. A drop that finds no room
    /// waits behind them; any other request is refused for the reason the
    /// first that could not go found.
    #[cold]
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    fn send_slowly(
        &self,
        partition: PartitionId,
        part: &PartShared<A>,
        share: usize,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        let embedded = &part.embedded;
        let mut held = lock(&embedded.held);
        // A request that has just found no room tries again only once the
        // drops that wait have gone: it may have found the count raised for
        // a moment by a drop, or by a sender about to give its place back.
        let (mut sent, mut stopped) = send_held(part, share, &mut held);
        let mut request = Some(request);
        if stopped.is_none() {
            match push_counted(part, share, request.take().expect("not sent yet")) {
                Ok(()) => sent = true,
                Err((back, why)) => {
                    request = Some(back);
                    stopped = Some(why);
                }
            }
        }
        let outcome = match (request, stopped) {
            (None, _) => Ok(()),
            (Some(request), _) if part.tx.is_closed() => {
                // Nothing is taken from a queue that has closed, so what
                // waits for it is let go.
                embedded.waiting.gone(held.len());
                held.clear();
                Err(self.not_queued(partition, part, request))
            }
            (Some(request @ Request::Drop { .. }), _) => {
                held.push_back(request);
                embedded.waiting.held();
                // Room that came back before the drop was counted is found
                // here; room that comes back after it, by whoever makes it.
                sent |= send_held(part, share, &mut held).0;
                Ok(())
            }
            (Some(request), why) => {
                Err(self.refused(partition, part, request, why.unwrap_or(NoRoom::Queue)))
            }
        };
        drop(held);
        if sent {
            part.wake();
        }
        outcome
    }

    /// What a partition does once a turn in which it took requests from its
    /// queue, `embedded` of them the embedding program's: gives back their
    /// places, and sends the embedding program's drops that wait if room has
    /// come back. The partition does not wake itself; it looks at its queue
    /// again before it sleeps.
    #[inline]
    pub(crate) fn taken_from_queue(&self, partition: PartitionId, embedded: usize) {
        let part = &self.parts[partition as usize];
        part.embedded.queued.release(embedded);
        if part.embedded.waiting.any_after_room() {
            self.send_waiting(part);
        }
    }

    #[cold]
    fn send_waiting(&self, part: &PartShared<A>) {
        let share = self.embedded_share.share.load(Ordering::Relaxed);
        let mut held = lock(&part.embedded.held);
        send_held(part, share, &mut held);
        if part.tx.is_closed() {
            part.embedded.waiting.gone(held.len());
            held.clear();
        }
    }

    /// The most of the embedding program's requests that may be in one
    /// partition's queue at once: the share each port has
    /// ([`RuntimeConfig::edge_share`]), while a port is alive. While none is,
    /// before the first port is made and once every port made has been
    /// dropped, there is no other source to leave room for, and nothing is
    /// held back: the queue alone bounds it. `None` too when the share is
    /// the whole queue, which the queue bounds already. Its calls then go
    /// in uncounted, and those queued before the share holds stand outside
    /// it until the partition takes them ([`QueuedCount`]).
    pub(crate) fn embedded_share(&self) -> Option<usize> {
        let share = self.embedded_share.share.load(Ordering::Relaxed);
        (share != 0).then_some(share)
    }

    /// Counts an edge port made, and works out the embedding program's
    /// share anew.
    pub(crate) fn port_made(&self) {
        let mut alive = lock(&self.embedded_share.alive);
        *alive += 1;
        self.set_embedded_share(*alive);
    }

    /// Counts an edge port dropped, and works out the embedding program's
    /// share anew: none once no port is alive.
    pub(crate) fn port_gone(&self) {
        let mut alive = lock(&self.embedded_share.alive);
        *alive = alive.saturating_sub(1);
        self.set_embedded_share(*alive);
    }

    /// How many edge ports are alive, as last stored. A port made or
    /// dropped on another thread just now may not be counted yet.
    pub(crate) fn live_ports(&self) -> u32 {
        self.embedded_share.live.load(Ordering::Relaxed)
    }

    /// Stores the embedding program's share for `alive` ports alive, under
    /// the lock of that count. The share is worked out for every port made,
    /// those that are gone too, as a port's is.
    fn set_embedded_share(&self, alive: u32) {
        self.embedded_share.live.store(alive, Ordering::Relaxed);
        let queue = self.cfg.request_queue;
        let share = if alive == 0 {
            0
        } else {
            share_for(
                queue,
                self.cfg.max_edges,
                self.cfg.edge_share.map(NonZeroUsize::get),
                self.next_edge.load(Ordering::SeqCst),
            )
        };
        let share = if share < queue { share } else { 0 };
        self.embedded_share.share.store(share, Ordering::Relaxed);
    }

    /// Queues a request for a partition without waking it, or hands it back
    /// with the reason. The sender wakes the partition later, and must:
    /// with a fence after its last request, then
    /// [`PartShared::wake_if_sleeping`], before it waits for anything.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn enqueue(
        &self,
        partition: PartitionId,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        let part = &self.parts[partition as usize];
        match part.tx.push(request) {
            Ok(()) => Ok(()),
            Err(request) => Err(self.not_queued(partition, part, request)),
        }
    }

    /// A request the queue of `part` did not take, and why: it closed or it
    /// is full.
    fn not_queued(
        &self,
        partition: PartitionId,
        part: &PartShared<A>,
        request: Request<A>,
    ) -> (Request<A>, Refusal) {
        let refusal = if part.tx.is_closed() {
            let mut refusal = part.closed(&self.shutdown);
            if refusal.code == RefusalCode::NotLeader
                && let Some(ctrl) = self.parts.first().and_then(|p| p.group_control.get())
            {
                refusal = ctrl.refusal_for_unheld(partition);
            }
            refusal
        } else {
            // A drop or an unsubscribe is not refused for this: its sender
            // keeps it until there is room, or lets a drop go, so it is not
            // counted.
            if !matches!(request, Request::Drop { .. } | Request::Unsubscribe { .. }) {
                part.queue_refused.fetch_add(1, Ordering::Relaxed);
            }
            Refusal::overloaded(self.cfg.engine.retry_after_ms)
        };
        (request, refusal)
    }

    /// Queues a job of the embedding program's for the blob workers, or
    /// hands it back with the reason.
    #[allow(
        clippy::result_large_err,
        reason = "the job is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn blob(&self, job: BlobJob) -> Result<(), (BlobJob, Refusal)> {
        self.queue_blob(job, None)
            .map_err(|(job, refusal, _)| (job, refusal))
    }

    /// Queues a job of an edge port's for the blob workers, `tenants` if
    /// the port carries tenants, or hands it back with the reason and
    /// whether it was refused at its tenant's part of the bytes that may
    /// wait, over every port ([`BlobShared::admit_from_port`]).
    #[allow(
        clippy::result_large_err,
        reason = "the job is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn port_blob(
        &self,
        job: BlobJob,
        tenants: bool,
    ) -> Result<(), (BlobJob, Refusal, bool)> {
        self.queue_blob(job, Some(tenants))
    }

    /// Queues a job for the blob workers: an edge port's, with whether the
    /// port carries tenants, or the embedding program's (`None`).
    #[allow(
        clippy::result_large_err,
        reason = "the job is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    fn queue_blob(&self, job: BlobJob, port: Option<bool>) -> Result<(), (BlobJob, Refusal, bool)> {
        let Some(blobs) = &self.blobs else {
            return Err((job, no_blobs(), false));
        };
        if job.blob_len() > blobs.max_blob {
            return Err((job, too_large(), false));
        }
        let retry = self.cfg.engine.retry_after_ms;
        let waits = job.waits();
        // The queue is bounded in jobs and, for the blobs to be stored, in
        // bytes: a blob that waits is in memory that nothing else counts.
        // It is counted before it is queued, so that the worker that takes
        // it never takes off what was not yet added.
        let admitted = match port {
            None => {
                if blobs.admit(waits) {
                    blobs.embedded_enter();
                    Ok(())
                } else {
                    blobs.embedded_seen();
                    Err(PastBytes::Bound)
                }
            }
            Some(tenants) => blobs.admit_from_port(job.tenant(), waits, tenants),
        };
        let refused = match admitted {
            Ok(()) => match blobs.tx.push(job) {
                Ok(()) => {
                    blobs.wake();
                    return Ok(());
                }
                Err(job) => {
                    blobs.taken(&job);
                    job
                }
            },
            Err(PastBytes::Tenant) => {
                let mut refusal = Refusal::overloaded(retry);
                refusal.detail = if job.tenant().is_empty() {
                    "the requests that name no tenant have their whole part of the blob queue's bytes in use, over every edge"
                } else {
                    "the tenant has its whole part of the blob queue's bytes in use, over every edge"
                }
                .into();
                return Err((job, refusal, true));
            }
            Err(PastBytes::Bound) => job,
        };
        if blobs.tx.is_closed() {
            return Err((refused, shutting_down(), false));
        }
        Err((refused, Refusal::overloaded(retry), false))
    }

    pub(crate) fn edge(&self, id: u32) -> Option<&Arc<EdgeShared<A>>> {
        self.edges.get(id as usize)?.get()
    }
}

/// Pushes a request of the embedding program's into the queue of `part`,
/// counted against `share` unless it is zero, or hands it back with why it
/// found no room.
#[inline]
#[allow(
    clippy::result_large_err,
    reason = "the request is handed back whole so it can wait or be answered; boxing it would allocate"
)]
fn push_counted<A: App>(
    part: &PartShared<A>,
    share: usize,
    mut request: Request<A>,
) -> Result<(), (Request<A>, NoRoom)> {
    // With no share to hold it to, a call goes in uncounted, marked so, and
    // no sender touches the count ([`QueuedCount`]).
    let counted = request.count(share != 0);
    if counted && !part.embedded.queued.reserve(share) {
        return Err((request, NoRoom::Share));
    }
    match part.tx.push(request) {
        Ok(()) => Ok(()),
        Err(request) => {
            if counted {
                part.embedded.queued.release(1);
            }
            Err((request, NoRoom::Queue))
        }
    }
}

/// Sends the embedding program's drops that wait, oldest first, until one
/// finds no room. Says whether any went, and why the first that could not
/// go found no room. The caller holds the lock of `held`.
fn send_held<A: App>(
    part: &PartShared<A>,
    share: usize,
    held: &mut VecDeque<Request<A>>,
) -> (bool, Option<NoRoom>) {
    let mut sent = 0;
    let mut stopped = None;
    while let Some(request) = held.pop_front() {
        match push_counted(part, share, request) {
            Ok(()) => sent += 1,
            Err((back, why)) => {
                held.push_front(back);
                stopped = Some(why);
                break;
            }
        }
    }
    part.embedded.waiting.gone(sent);
    (sent > 0, stopped)
}

pub(crate) fn shutting_down() -> Refusal {
    Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down")
}

/// Refusal answered for a partition slot that currently holds no replica.
pub(crate) fn no_replica() -> Refusal {
    Refusal::not_leader(None, "this node does not hold a replica of the partition")
}

/// Default timeout waiting for a partition's read-only fence or unfence control
/// record to become durable (single-node) or VSR-committed (replication group).
pub(crate) const DEFAULT_FENCE_WAIT: Duration = Duration::from_secs(30);

/// A read-only fence or unfence control write waiting for a partition thread.
pub(crate) struct FenceWrite {
    pub(crate) fenced: bool,
    pub(crate) epoch: u64,
    pub(crate) answer: SyncSender<Result<Lsn, Refusal>>,
}

#[derive(Default)]
struct FenceQueue {
    writes: Vec<FenceWrite>,
    closed: Option<Refusal>,
}

/// Per-partition lock-free published [`ReadOnlyFence`] snapshot and bounded
/// control submission slot.
pub(crate) struct FenceSlot {
    slot: Mutex<FenceQueue>,
    news: AtomicBool,
    seq: AtomicU64,
    current_epoch: AtomicU64,
    fenced: AtomicBool,
    blocked_client_commands: AtomicU64,
    blocked_namespace_mutations: AtomicU64,
    blocked_timer_commits: AtomicU64,
}

impl Default for FenceSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl FenceSlot {
    pub(crate) fn new() -> Self {
        Self {
            slot: Mutex::new(FenceQueue::default()),
            news: AtomicBool::new(false),
            seq: AtomicU64::new(0),
            current_epoch: AtomicU64::new(0),
            fenced: AtomicBool::new(false),
            blocked_client_commands: AtomicU64::new(0),
            blocked_namespace_mutations: AtomicU64::new(0),
            blocked_timer_commits: AtomicU64::new(0),
        }
    }

    /// Publishes `fence` from the partition's thread.
    pub(crate) fn publish(&self, fence: &ReadOnlyFence) {
        let stats = fence.stats();
        self.blocked_client_commands
            .store(stats.blocked_client_commands, Ordering::Relaxed);
        self.blocked_namespace_mutations
            .store(stats.blocked_namespace_mutations, Ordering::Relaxed);
        self.blocked_timer_commits
            .store(stats.blocked_timer_commits, Ordering::Relaxed);
        let cur_ep = self.current_epoch.load(Ordering::Relaxed);
        let cur_f = self.fenced.load(Ordering::Relaxed);
        if cur_ep == fence.current_epoch() && cur_f == fence.is_fenced() {
            return;
        }
        let s = self.seq.load(Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Release);
        self.current_epoch
            .store(fence.current_epoch(), Ordering::Release);
        self.fenced.store(fence.is_fenced(), Ordering::Release);
        self.seq.store(s.wrapping_add(2), Ordering::Release);
    }

    /// Reads the last published [`ReadOnlyFence`] snapshot without locking or
    /// blocking any edge or caller thread.
    pub(crate) fn snapshot(&self) -> ReadOnlyFence {
        let (epoch, fenced) = loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let epoch = self.current_epoch.load(Ordering::Acquire);
            let fenced = self.fenced.load(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                break (epoch, fenced);
            }
        };
        let stats = ReadOnlyFenceStats {
            blocked_client_commands: self.blocked_client_commands.load(Ordering::Relaxed),
            blocked_namespace_mutations: self.blocked_namespace_mutations.load(Ordering::Relaxed),
            blocked_timer_commits: self.blocked_timer_commits.load(Ordering::Relaxed),
        };
        ReadOnlyFence::from_parts(epoch, fenced, stats)
    }

    #[inline]
    pub(crate) fn has_news(&self) -> bool {
        self.news.load(Ordering::Acquire)
    }

    pub(crate) fn take_writes(&self) -> Vec<FenceWrite> {
        self.news.store(false, Ordering::Release);
        std::mem::take(&mut lock(&self.slot).writes)
    }

    pub(crate) fn close(&self, refusal: &Refusal) {
        let left = {
            let mut slot = lock(&self.slot);
            slot.closed.get_or_insert_with(|| refusal.clone());
            std::mem::take(&mut slot.writes)
        };
        for write in left {
            let _ = write.answer.try_send(Err(refusal.clone()));
        }
    }
}

struct FenceWaiting {
    view: u64,
    lsn: Lsn,
    answer: SyncSender<Result<Lsn, Refusal>>,
}

/// Per-partition thread tracker settling in-flight fence/unfence control writes
/// once durable (single-node) or VSR-committed in the view they were written in.
#[derive(Default)]
pub(crate) struct FenceSide {
    waiting: VecDeque<FenceWaiting>,
}

impl FenceSide {
    pub(crate) fn wait(&mut self, view: u64, lsn: Lsn, answer: SyncSender<Result<Lsn, Refusal>>) {
        self.waiting.push_back(FenceWaiting { view, lsn, answer });
    }

    pub(crate) fn settle(&mut self, view: u64, through: Lsn, left: impl Fn() -> Refusal) -> bool {
        let mut any = false;
        while let Some(w) = self.waiting.front() {
            let answer = if w.view != view {
                Err(left())
            } else if w.lsn <= through {
                Ok(w.lsn)
            } else {
                break;
            };
            if let Some(w) = self.waiting.pop_front() {
                let _ = w.answer.try_send(answer);
            }
            any = true;
        }
        any
    }

    pub(crate) fn refuse_all(&mut self, refusal: &Refusal) -> bool {
        let any = !self.waiting.is_empty();
        for w in self.waiting.drain(..) {
            let _ = w.answer.try_send(Err(refusal.clone()));
        }
        any
    }

    pub(crate) fn is_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }
}

impl<A: App> Shared<A> {
    /// Lock-free snapshot of `partition`'s published [`ReadOnlyFence`], or
    /// `None` if `partition` is out of range.
    pub(crate) fn read_only_fence_state(&self, partition: PartitionId) -> Option<ReadOnlyFence> {
        self.parts
            .get(partition as usize)
            .map(|p| p.fence.snapshot())
    }

    /// Evaluates `(views_live, skipped_views, sinks_live)` for `partition`.
    pub(crate) fn views_and_sinks_state(
        &self,
        partition: PartitionId,
        commit: Lsn,
        healing: bool,
    ) -> (bool, Vec<String>, bool) {
        self.parts
            .get(partition as usize)
            .map_or((true, Vec::new(), true), |p| {
                p.views_and_sinks_state(commit, healing)
            })
    }

    /// Submits a read-only fence (`fenced = true`) or unfence (`fenced = false`)
    /// control write to `partition` and waits up to `wait` for durability or
    /// replication group commitment.
    pub(crate) fn submit_fence(
        &self,
        partition: PartitionId,
        fenced: bool,
        epoch: u64,
        wait: Duration,
    ) -> Result<Lsn, Refusal> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(shutting_down());
        }
        let Some(part) = self.parts.get(partition as usize) else {
            return Err(Refusal::no_such_position());
        };
        if part.stopped.load(Ordering::SeqCst) {
            let detail = lock(&part.reason)
                .clone()
                .unwrap_or_else(|| format!("partition {partition} has stopped"));
            return Err(Refusal::new(RefusalCode::Stopped, detail).with_partition(partition));
        }
        if part.no_replica.load(Ordering::SeqCst) {
            return Err(no_replica().with_partition(partition));
        }
        let (answer, answered) = sync_channel(1);
        {
            let mut slot = lock(&part.fence.slot);
            if let Some(closed) = &slot.closed {
                return Err(closed.clone());
            }
            slot.writes.push(FenceWrite {
                fenced,
                epoch,
                answer,
            });
        }
        part.fence.news.store(true, Ordering::Release);
        part.wake();
        match answered.recv_timeout(wait) {
            Ok(res) => res,
            Err(RecvTimeoutError::Timeout) => Err(Refusal::new(
                RefusalCode::Stopped,
                format!(
                    "no answer from partition {partition} within {wait:?}: the fence record may or may not be written"
                ),
            )
            .with_partition(partition)),
            Err(RecvTimeoutError::Disconnected) => Err(Refusal::new(
                RefusalCode::ShuttingDown,
                format!(
                    "partition {partition} is gone: the fence record may or may not be written"
                ),
            )
            .with_partition(partition)),
        }
    }
}

/// Models of the embedding program's count of places and of its drops that
/// wait, under loom.
///
/// The counts are the code of [`QueuedCount`] and [`WaitingCount`] itself:
/// built with `--cfg loom`, their atomic and fence are loom's. The steps of
/// a sender and of the partition around them are those of
/// [`Shared::send`], `send_slowly`, `send_held` and
/// [`Shared::taken_from_queue`], written out again here over the counts,
/// because those are tied to the partition's queue and its requests. If
/// they change there, they have to change here.
///
/// The models are built and run by nothing but this command, from the root
/// of the repository:
///
/// ```text
/// RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=3 \
///   cargo test -p zero-rs-runtime --lib --release --target-dir target/loom -- model::
/// ```
#[cfg(all(test, loom))]
mod model {
    use std::collections::VecDeque;

    use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    use super::{QueuedCount, WaitingCount};

    /// Runs `body` under every schedule within the bound on preemptions.
    fn check(body: impl Fn() + Send + Sync + 'static) {
        let mut model = loom::model::Builder::new();
        if model.preemption_bound.is_none() {
            model.preemption_bound = Some(3);
        }
        model.check(body);
    }

    #[test]
    fn two_senders_at_the_last_place_of_the_share_never_both_pass() {
        check(|| {
            // A share of two with one place taken: one place is left.
            let queued = Arc::new(QueuedCount::new());
            assert!(queued.reserve(2));
            let senders: Vec<_> = (0..2)
                .map(|_| {
                    let queued = queued.clone();
                    thread::spawn(move || queued.reserve(2))
                })
                .collect();
            let passed = senders
                .into_iter()
                .map(|sender| usize::from(sender.join().unwrap()))
                .sum::<usize>();
            assert_eq!(passed, 1, "exactly one sender takes the last place");
            assert_eq!(queued.get(), 2, "the one refused gave its place back");
        });
    }

    #[test]
    fn places_the_partition_gives_back_while_senders_race_are_counted_once() {
        check(|| {
            // A share of two, full; the partition takes one of the two from
            // the queue while two senders try for a place.
            let queued = Arc::new(QueuedCount::new());
            assert!(queued.reserve(2) && queued.reserve(2));
            let senders: Vec<_> = (0..2)
                .map(|_| {
                    let queued = queued.clone();
                    thread::spawn(move || queued.reserve(2))
                })
                .collect();
            queued.release(1);
            let passed = senders
                .into_iter()
                .map(|sender| usize::from(sender.join().unwrap()))
                .sum::<usize>();
            // At most the place given back is taken, and the count is what
            // is in the queue: the one left and those that passed.
            assert!(passed <= 1, "{passed} senders passed for one place");
            assert_eq!(queued.get(), 1 + passed);
        });
    }

    #[test]
    fn counted_requests_sent_while_no_share_holds_are_given_back_as_the_partition_takes_them() {
        check(|| {
            // No share holds (zero): a request that is counted, as a
            // subscription's always is, goes in. One is in the queue; the
            // partition takes it while two more are sent.
            let queued = Arc::new(QueuedCount::new());
            assert!(queued.reserve(0));
            let senders: Vec<_> = (0..2)
                .map(|_| {
                    let queued = queued.clone();
                    thread::spawn(move || queued.reserve(0))
                })
                .collect();
            queued.release(1);
            for sender in senders {
                assert!(sender.join().unwrap(), "no share holds");
            }
            // The count is what is counted in the queue, the moment a share
            // holds.
            assert_eq!(queued.get(), 2);
        });
    }

    /// What a sender of a drop does, and what the partition does once it has
    /// made room, over a count of places with a share of one that is full
    /// until the partition gives its one place back. The drop is sent once,
    /// whichever of the two comes last, and holds the one place. With
    /// `fenced` false the two fences are left out.
    fn a_drop_that_waits_at_the_share(fenced: bool) {
        check(move || {
            let queued = Arc::new(QueuedCount::new());
            assert!(queued.reserve(1));
            let waiting = Arc::new(WaitingCount::new());
            let unfenced = Arc::new(AtomicUsize::new(0));
            let held = Arc::new(Mutex::new(VecDeque::new()));
            let sent = Arc::new(AtomicUsize::new(0));
            let room = {
                let queued = queued.clone();
                move || queued.reserve(1)
            };
            let sender = {
                let (waiting, unfenced, held, sent, room) = (
                    waiting.clone(),
                    unfenced.clone(),
                    held.clone(),
                    sent.clone(),
                    room.clone(),
                );
                thread::spawn(move || {
                    let waits = if fenced {
                        waiting.get()
                    } else {
                        unfenced.load(Ordering::Relaxed)
                    };
                    if waits == 0 && room() {
                        sent.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    let mut held = held.lock().unwrap();
                    held.push_back(());
                    if fenced {
                        waiting.held();
                        send_held(&mut held, &waiting, &sent, &room);
                    } else {
                        unfenced.fetch_add(1, Ordering::Relaxed);
                        if room() && held.pop_front().is_some() {
                            sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            };
            // The partition takes the one request from the queue.
            queued.release(1);
            let waits = if fenced {
                waiting.any_after_room()
            } else {
                unfenced.load(Ordering::Relaxed) > 0
            };
            if waits {
                let mut held = held.lock().unwrap();
                if fenced {
                    send_held(&mut held, &waiting, &sent, &room);
                } else if !held.is_empty() && room() {
                    held.pop_front();
                    sent.fetch_add(1, Ordering::Relaxed);
                }
            }
            sender.join().unwrap();
            assert_eq!(sent.load(Ordering::Relaxed), 1, "the drop was sent once");
            assert!(held.lock().unwrap().is_empty());
            assert_eq!(queued.get(), 1, "the drop holds the one place");
            if fenced {
                assert_eq!(waiting.get(), 0);
            }
        });
    }

    #[test]
    fn a_drop_that_waits_at_the_share_is_sent_once_room_comes_back() {
        a_drop_that_waits_at_the_share(true);
    }

    /// The same steps without the two fences: the drop is still sent once.
    /// At the share each side looks for room by changing the one count of
    /// places, which the partition changes too to give a place back, and
    /// every change of it is ordered with every other and acquires what was
    /// done before the one it follows. So whichever of the two changes it
    /// last sees what the other did before: the sender sees the place given
    /// back, or the partition sees the drop counted. At a full queue
    /// (below) room is seen only through loads, and there the fences are
    /// what makes it so.
    #[test]
    fn without_the_fences_a_drop_that_waits_at_the_share_is_still_sent_once() {
        a_drop_that_waits_at_the_share(false);
    }

    /// The same with the queue full rather than the share: room comes back
    /// when the partition takes a request, which the sender sees only
    /// through the queue's own atomics.
    fn a_drop_that_waits_for_a_full_queue(fenced: bool) {
        check(move || {
            let full = Arc::new(AtomicBool::new(true));
            let waiting = Arc::new(WaitingCount::new());
            let unfenced = Arc::new(AtomicUsize::new(0));
            let held = Arc::new(Mutex::new(VecDeque::new()));
            let sent = Arc::new(AtomicUsize::new(0));
            let room = {
                let full = full.clone();
                move || !full.load(Ordering::Acquire)
            };
            let sender = {
                let (waiting, unfenced, held, sent, room) = (
                    waiting.clone(),
                    unfenced.clone(),
                    held.clone(),
                    sent.clone(),
                    room.clone(),
                );
                thread::spawn(move || {
                    if room() {
                        sent.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    let mut held = held.lock().unwrap();
                    held.push_back(());
                    if fenced {
                        waiting.held();
                        send_held(&mut held, &waiting, &sent, &room);
                    } else {
                        unfenced.fetch_add(1, Ordering::Relaxed);
                        if room() && held.pop_front().is_some() {
                            sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            };
            // The partition takes a request from the full queue.
            full.store(false, Ordering::Release);
            let waits = if fenced {
                waiting.any_after_room()
            } else {
                unfenced.load(Ordering::Relaxed) > 0
            };
            if waits {
                let mut held = held.lock().unwrap();
                if fenced {
                    send_held(&mut held, &waiting, &sent, &room);
                } else if room() && held.pop_front().is_some() {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
            }
            sender.join().unwrap();
            assert_eq!(
                sent.load(Ordering::Relaxed),
                1,
                "a drop waits with room free and nobody to send it"
            );
        });
    }

    #[test]
    fn a_drop_that_waits_for_a_full_queue_is_sent_once_room_comes_back() {
        a_drop_that_waits_for_a_full_queue(true);
    }

    /// The same steps without the two fences: the sender can miss the room
    /// while the partition misses the drop. This is what shows that the
    /// model above can fail.
    #[test]
    #[should_panic(expected = "a drop waits with room free")]
    fn without_the_fences_a_drop_can_wait_with_room_free() {
        a_drop_that_waits_for_a_full_queue(false);
    }

    /// `send_held` over the model's drops: oldest first, each while there
    /// is room.
    fn send_held(
        held: &mut VecDeque<()>,
        waiting: &WaitingCount,
        sent: &AtomicUsize,
        room: &impl Fn() -> bool,
    ) {
        let mut gone = 0;
        while !held.is_empty() && room() {
            held.pop_front();
            gone += 1;
        }
        waiting.gone(gone);
        sent.fetch_add(gone, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_testkit::ledger::Ledger;

    /// What the rings entered again reaches the partition's counters when
    /// it changes, and only then.
    #[test]
    fn what_the_rings_entered_again_reaches_the_partitions_counters() {
        let (tx, _rx) = mpsc::channel(4);
        let part = PartShared::<Ledger>::new(tx, Stall::new());
        let mut seen = zr_io::Resubmits::default();
        part.note_resubmits(&mut seen);
        assert_eq!(part.snapshot().resubmits, 0);
        let now = zr_io::Resubmits {
            count: 3,
            paused: Duration::from_micros(7_500),
        };
        part.publish_resubmits(now, &mut seen);
        assert_eq!(seen, now);
        let stats = part.snapshot();
        assert_eq!(
            (stats.resubmits, stats.resubmit_pause),
            (3, Duration::from_micros(7_500))
        );
        // Unchanged, nothing is written: what another value would have
        // stored is not seen.
        part.resubmits.store(99, Ordering::Relaxed);
        part.publish_resubmits(now, &mut seen);
        assert_eq!(part.snapshot().resubmits, 99);
    }

    /// The bytes of a message from replica `sender` that is not whole.
    fn from(sender: u16) -> Vec<u8> {
        let mut message = vec![0u8; SENDER_AT + 2];
        message[SENDER_AT..].copy_from_slice(&sender.to_le_bytes());
        message
    }

    fn kept(drops: &PeerDrops) -> Vec<DroppedMessage> {
        drops.newest()
    }

    #[test]
    fn a_drop_like_the_newest_kept_is_counted_and_not_kept_again() {
        let drops = PeerDrops::default();
        let unknown = DecodeError::UnknownTag(0xee);
        let cut = DecodeError::Malformed("message cut short");
        for _ in 0..20 {
            drops.dropped(1, &from(2), unknown);
        }
        assert_eq!(drops.counts().0, 20);
        assert_eq!(
            kept(&drops),
            [DroppedMessage {
                from: Some(2),
                version: 1,
                error: unknown
            }]
        );
        // Another sender, another reason, then the first again: each
        // sender keeps its own newest, listed by sender.
        drops.dropped(1, &from(3), unknown);
        drops.dropped(1, &from(3), cut);
        drops.dropped(1, &from(3), cut);
        drops.dropped(1, &from(2), unknown);
        let senders: Vec<(Option<u16>, DecodeError)> =
            kept(&drops).iter().map(|d| (d.from, d.error)).collect();
        assert_eq!(senders, [(Some(2), unknown), (Some(3), cut)]);
        assert_eq!(drops.counts(), (22, 2));
        // The newest of each of the sixteen slots is kept: one for each
        // replica a group can have, and the last for the senders past them.
        for n in 0..40u16 {
            drops.dropped(1, &from(n), unknown);
        }
        let last = kept(&drops);
        assert_eq!(last.len(), LAST_DROPPED);
        assert_eq!(last.first().and_then(|d| d.from), Some(0));
        assert_eq!(last.last().and_then(|d| d.from), Some(39));
        let senders: Vec<Option<u16>> = last.iter().map(|d| d.from).collect();
        let expected: Vec<Option<u16>> = (0..MAX_REPLICAS).chain([39]).map(Some).collect();
        assert_eq!(senders, expected);
    }

    #[test]
    fn peers_alternating_reasons_drop_without_a_lock_each_with_its_own_counts_and_newest() {
        let cut = DecodeError::Malformed("message cut short");
        let after = DecodeError::Malformed("bytes after the message");
        // Each of three peers alternates two reasons, and the peers take
        // turns: no drop has the sender and the reason of the one before
        // it, nor of the one before that from its own sender.
        let reason = |peer: u16, i: u64| {
            let (a, b) = match peer {
                1 => (DecodeError::UnknownTag(0xe0), DecodeError::UnknownTag(0xe1)),
                2 => (cut, after),
                _ => (DecodeError::UnknownTag(0xe0), cut),
            };
            if i.is_multiple_of(2) { a } else { b }
        };
        let version = |peer: u16| if peer == 3 { 2 } else { 1 };
        let newest = |peer: u16, error| {
            Some(DroppedMessage {
                from: Some(peer),
                version: version(peer),
                error,
            })
        };
        let rounds = 1000;
        let check = |drops: &PeerDrops| {
            assert_eq!(
                drops.sender(Some(1)),
                (1000, 0, newest(1, DecodeError::UnknownTag(0xe1)))
            );
            assert_eq!(drops.sender(Some(2)), (0, 1000, newest(2, after)));
            assert_eq!(drops.sender(Some(3)), (500, 500, newest(3, cut)));
            assert_eq!(drops.sender(Some(0)), (0, 0, None));
        };

        // One drop after another, the peers in turn.
        let drops = PeerDrops::default();
        for i in 0..rounds {
            for peer in 1..=3 {
                drops.dropped(version(peer), &from(peer), reason(peer, i));
            }
        }
        // The slow path was taken only to list each of the two reasons
        // that are not a tag, the first time it was seen.
        assert_eq!(drops.slow.load(Ordering::Relaxed), 2);
        check(&drops);

        // Each peer's drops on a thread of its own, as each peer's reader
        // is: a reason two of them see first at once may be listed by both
        // tries, one of which finds it listed.
        let drops = PeerDrops::default();
        std::thread::scope(|scope| {
            for peer in 1..=3u16 {
                let drops = &drops;
                scope.spawn(move || {
                    for i in 0..rounds {
                        drops.dropped(version(peer), &from(peer), reason(peer, i));
                    }
                });
            }
        });
        let slow = drops.slow.load(Ordering::Relaxed);
        assert!((2..=3).contains(&slow), "{slow}");
        check(&drops);
    }

    #[cfg(not(loom))]
    #[test]
    fn closed_distinguishes_shutting_down_stopped_and_no_replica() {
        let down_false = AtomicBool::new(false);
        let down_true = AtomicBool::new(true);
        let (tx, mut rx) = mpsc::channel::<Request<zr_testkit::ledger::Ledger>>(4);
        let part = PartShared::new(tx, Stall::new());

        // Never-started / live-stopping slot: publish `no_replica` before closing `rx`.
        part.no_replica.store(true, Ordering::SeqCst);
        rx.close(|_| {});
        let refusal = part.closed(&down_false);
        assert_eq!(refusal.code, RefusalCode::NotLeader);
        assert_eq!(refusal.leader, None);

        // Runtime shutdown takes precedence over `no_replica`.
        assert_eq!(part.closed(&down_true).code, RefusalCode::ShuttingDown);

        // If the queue reopened between a failed push and `closed`, still answer NotLeader.
        rx.reopen();
        part.no_replica.store(false, Ordering::SeqCst);
        let reopened = part.closed(&down_false);
        assert_eq!(reopened.code, RefusalCode::NotLeader);
        assert_eq!(reopened.leader, None);

        // Failed partition: publish `report_stop` before closing `rx`.
        part.report_stop("disk failed".to_string());
        rx.close(|_| {});
        let stopped = part.closed(&down_false);
        assert_eq!(stopped.code, RefusalCode::Stopped);
        assert_eq!(stopped.detail, "disk failed");
        assert_eq!(part.closed(&down_true).code, RefusalCode::ShuttingDown);

        // Plain closed queue with neither `stopped` nor `no_replica` answers ShuttingDown.
        let (tx2, mut rx2) = mpsc::channel::<Request<zr_testkit::ledger::Ledger>>(4);
        rx2.close(|_| {});
        let part2 = PartShared::new(tx2, Stall::new());
        assert_eq!(part2.closed(&down_false).code, RefusalCode::ShuttingDown);
    }

    #[test]
    fn partition_sleep_states_match_base_loom_model() {
        let shared_src = include_str!("shared.rs");
        let model_src = include_str!("../../base/src/model.rs");
        let mut states = Vec::new();
        for line in shared_src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("pub(crate) const ")
                && let Some((name, val)) = rest.split_once(": u8 = ")
                && let Some(val) = val.strip_suffix(';')
            {
                states.push((name.trim(), val.trim()));
            }
        }
        assert!(
            states.len() >= 4,
            "expected at least 4 partition sleep-state constants, found {states:?}"
        );
        for (name, val) in states {
            let expected = format!("const {name}: u8 = {val};");
            assert!(
                model_src.contains(&expected),
                "crates/base/src/model.rs is missing `{expected}` to match crates/runtime/src/shared.rs"
            );
        }
    }
}
