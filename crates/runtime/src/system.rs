//! The system's own records (flag bit 3), kept in partition 0's log for
//! whoever runs over the runtime, such as a server's revoked tokens:
//! written through [`System::write`], and handed back through one
//! [`SystemFeed`], in the order of the log, after the whole set held.
//!
//! Partition 0's thread takes the writes from a slot of their own beside
//! its queue of requests, which it looks at once a turn with one relaxed
//! load, on that thread only, so no other partition and no request pays
//! for it. A write is answered once its record is durable on a single
//! node, or committed in a group.
//!
//! What feeds the feed is the copy of partition 0 that applies its log in
//! order: the engine of a single node, on partition 0's thread; the
//! standby of a group, on its follower thread, which every replica has and
//! which applies only what its group committed. A group with no standby
//! (no snapshots) has nothing to feed from: its feed is never fresh.
//!
//! Beside the records, the feed says until when the node's copy is fresh
//! ([`SystemFeed::next`]): a single node's for good once the set is
//! handed over, since every write goes through it; a replica's for the
//! bound ([`GroupConfig::fresh_within`](crate::GroupConfig::fresh_within))
//! after the latest time as of which it held what its group had committed
//! ([`zr_cluster::Replica::confirmed`]), once its standby has applied
//! through the commit point it had then. The time is the runtime clock's
//! monotonic time ([`System::now`]), and it only moves forward.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zr_core::{Lsn, Nanos, Refusal, RefusalCode, Timestamp};
use zr_engine::{SystemApplied, SystemTable};
use zr_io::Clock;

/// What the feed hands out, in the order of partition 0's log.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SystemEvent {
    /// The entries the copy holds, by kind and key, each with its end, as
    /// of the record at `through`: at the start of the feed, and again when
    /// the copy started over from a snapshot. The records after it, handed
    /// out next, bring the copy's later changes, removals among them, in
    /// order. A taker that keeps what it was handed drops what a set lacks
    /// only if it means to mirror the copy: a set in the middle of the feed
    /// may follow records that were never handed out.
    Set {
        /// The position of the last record the copy had applied.
        through: Lsn,
        /// The entries in force, by kind and key, each with its end.
        entries: Vec<(u8, Vec<u8>, Timestamp)>,
    },
    /// A system record the copy applied: an entry with end zero removes its
    /// key, any other keeps the later of the end held and its own.
    Applied(SystemApplied),
}

/// A write waiting for partition 0's thread.
pub(crate) struct SystemWrite {
    pub(crate) kind: u8,
    pub(crate) entries: Vec<(Vec<u8>, Timestamp)>,
    pub(crate) answer: SyncSender<Result<Lsn, Refusal>>,
}

impl SystemWrite {
    /// The entries as the engine takes them.
    pub(crate) fn entries(&self) -> Vec<(&[u8], Timestamp)> {
        self.entries.iter().map(|(k, e)| (&k[..], *e)).collect()
    }
}

/// The writes waiting for partition 0's thread, and why it takes no more,
/// once it has left.
#[derive(Default)]
struct Slot {
    writes: Vec<SystemWrite>,
    closed: Option<Refusal>,
}

/// What the writers, partition 0's thread, the follower that feeds and the
/// feed's taker share.
pub(crate) struct SystemShared {
    slot: Mutex<Slot>,
    /// Whether something waits for partition 0's thread here: a write, or
    /// a new taker of the feed.
    news: AtomicBool,
    /// Whether the feed is taken.
    taken: AtomicBool,
    /// Counts the takers of the feed: a source hands the whole set again
    /// when it changes, and hands out nothing while the feed is not taken.
    /// Changed only with `events` held.
    generation: AtomicU64,
    events: Mutex<Events>,
    ready: Condvar,
    /// Until when the copy is fresh, on the runtime clock's monotonic
    /// time; 0 before it is known. Moved only with `events` held, and only
    /// once the taker was handed the whole set.
    fresh: AtomicU64,
    /// For a group: a commit point of the replica and the time it confirmed
    /// with it, published by partition 0's thread and kept until the
    /// standby has applied through that point; then the copy is fresh for
    /// `within` after the time, and the thread publishes the next pair.
    /// Kept rather than replaced, so a standby that trails a partition
    /// written to without a pause still reaches one. `open` says a pair
    /// waits: the thread reads it with one relaxed load a turn.
    pair: Mutex<Option<(u64, Nanos)>>,
    open: AtomicBool,
    /// How far the standby has applied, as its follower last published it
    /// after handing out what it applied.
    applied: AtomicU64,
    /// For a group: how long after a confirmed time the copy is fresh.
    within: Nanos,
}

/// The events waiting for the taker, and the taker that was handed the
/// whole set.
#[derive(Default)]
struct Events {
    queue: VecDeque<SystemEvent>,
    set_for: u64,
}

/// The lock of `m`, whatever a thread that panicked left in it: what is
/// kept here is only queued, never half changed.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl SystemShared {
    /// For a runtime whose replicas of partition 0 are fresh for `within`
    /// after a confirmed time; a single node's `within` is not used.
    pub(crate) fn new(within: Nanos) -> SystemShared {
        SystemShared {
            slot: Mutex::new(Slot::default()),
            news: AtomicBool::new(false),
            taken: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            events: Mutex::new(Events::default()),
            ready: Condvar::new(),
            fresh: AtomicU64::new(0),
            pair: Mutex::new(None),
            open: AtomicBool::new(false),
            applied: AtomicU64::new(0),
            within,
        }
    }

    /// Whether partition 0's thread has something to take here: one relaxed
    /// load, once a turn, on that thread only.
    #[inline]
    pub(crate) fn has_news(&self) -> bool {
        self.news.load(Ordering::Relaxed)
    }

    /// The writes waiting, taken.
    pub(crate) fn take_writes(&self) -> Vec<SystemWrite> {
        self.news.store(false, Ordering::Relaxed);
        std::mem::take(&mut lock(&self.slot).writes)
    }

    /// Partition 0's thread leaves: the writes waiting are refused with
    /// `refusal`, and so is every write from here on.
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

    /// The feed's taker, counted, while the feed is taken.
    pub(crate) fn feeding(&self) -> Option<u64> {
        self.taken
            .load(Ordering::Acquire)
            .then(|| self.generation.load(Ordering::Acquire))
    }

    /// Hands `event` out, if `generation` is still the taker's: what a
    /// source read for a taker that left is not handed to the next one,
    /// who gets the whole set first.
    pub(crate) fn push(&self, generation: u64, event: SystemEvent) {
        let mut events = lock(&self.events);
        if self.taken.load(Ordering::Acquire)
            && self.generation.load(Ordering::Acquire) == generation
        {
            if matches!(event, SystemEvent::Set { .. }) {
                events.set_for = generation;
            }
            events.queue.push_back(event);
            drop(events);
            self.ready.notify_all();
        }
    }

    /// Hands `event` out and raises freshness to at least `until` under one
    /// lock, if `generation` is still the taker's, so a single node hands
    /// out its initial set together with `u64::MAX`.
    pub(crate) fn push_fresh(&self, generation: u64, event: SystemEvent, until: Nanos) {
        let mut events = lock(&self.events);
        if self.taken.load(Ordering::Acquire)
            && self.generation.load(Ordering::Acquire) == generation
        {
            if matches!(event, SystemEvent::Set { .. }) {
                events.set_for = generation;
            }
            events.queue.push_back(event);
            if events.set_for != 0 && events.set_for == generation {
                self.fresh.fetch_max(until, Ordering::AcqRel);
            }
            drop(events);
            self.ready.notify_all();
        }
    }

    /// The copy is fresh until `until` at least, if the taker was handed
    /// the whole set: everything that vouches for it was handed out before.
    pub(crate) fn fresh_until(&self, until: Nanos) {
        if self.fresh.load(Ordering::Acquire) >= until {
            return;
        }
        let events = lock(&self.events);
        if events.set_for == 0 || events.set_for != self.generation.load(Ordering::Acquire) {
            return;
        }
        self.fresh.fetch_max(until, Ordering::AcqRel);
        drop(events);
        self.ready.notify_all();
    }

    /// Partition 0's thread in a group, once a turn: publishes its
    /// replica's commit point with the time it confirmed with it, if it did
    /// and no earlier pair waits for the standby. A turn with a pair
    /// waiting pays one relaxed load.
    ///
    /// The thread publishes the pair and then loads where the standby got
    /// to; the follower publishes where the standby got to and then loads
    /// whether a pair waits. Whichever comes second sees what the other
    /// published, so a pair the standby has reached is never left waiting.
    pub(crate) fn confirm(&self, commit: Lsn, confirmed: Option<Nanos>) {
        let Some(at) = confirmed else {
            return;
        };
        if self.open.load(Ordering::Relaxed) {
            return;
        }
        let mut pair = lock(&self.pair);
        if pair.is_some() {
            return;
        }
        *pair = Some((commit.0, at));
        self.open.store(true, Ordering::SeqCst);
        let applied = self.applied.load(Ordering::SeqCst);
        self.reach(&mut pair, applied);
    }

    /// The follower of partition 0 in a group: its standby has applied
    /// through `applied`, and handed out what it applied.
    pub(crate) fn standby_at(&self, applied: Lsn) {
        self.applied.store(applied.0, Ordering::SeqCst);
        if self.open.load(Ordering::SeqCst) {
            let mut pair = lock(&self.pair);
            self.reach(&mut pair, applied.0);
        }
    }

    /// If the standby has applied through the pair waiting, the copy is
    /// fresh for the bound after its time, and the pair is let go.
    fn reach(&self, pair: &mut Option<(u64, Nanos)>, applied: u64) {
        if let Some((commit, at)) = *pair
            && applied >= commit
        {
            *pair = None;
            self.open.store(false, Ordering::SeqCst);
            self.fresh_until(at.saturating_add(self.within));
        }
    }
}

/// A write taken and not yet answered.
struct Waiting {
    view: u64,
    lsn: Lsn,
    answer: SyncSender<Result<Lsn, Refusal>>,
}

/// Partition 0's side of the system records, on its thread: the writes
/// taken and not yet answered, each with its position and the view it was
/// written in, and the taker of the feed it last handed the whole set to.
#[derive(Default)]
pub(crate) struct SystemSide {
    waiting: VecDeque<Waiting>,
    pub(crate) fed: u64,
}

impl SystemSide {
    /// Keeps the answer to a record written at `lsn` in `view` (0 on a
    /// single node) until it is through.
    pub(crate) fn wait(&mut self, view: u64, lsn: Lsn, answer: SyncSender<Result<Lsn, Refusal>>) {
        self.waiting.push_back(Waiting { view, lsn, answer });
    }

    /// Answers the writes of `view` whose records are at or before
    /// `through`, and refuses with `left` those of an earlier view, whose
    /// records the next view may or may not have kept. Returns whether it
    /// answered any.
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

    /// Answers every write waiting with `refusal`. Returns whether there
    /// was any.
    pub(crate) fn refuse_all(&mut self, refusal: &Refusal) -> bool {
        let any = !self.waiting.is_empty();
        for w in self.waiting.drain(..) {
            let _ = w.answer.try_send(Err(refusal.clone()));
        }
        any
    }

    /// Whether writes wait for their records to be through.
    pub(crate) fn is_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }
}

/// The entries `table` holds as of the record at `through`, as
/// [`SystemEvent::Set`] hands them out.
pub(crate) fn set_of(table: &SystemTable, through: Lsn) -> SystemEvent {
    SystemEvent::Set {
        through,
        entries: table
            .entries()
            .map(|(kind, key, end)| (kind, key.to_vec(), end))
            .collect(),
    }
}

/// The system records of partition 0, for whoever runs over the runtime:
/// see the [module](self). Cheap to clone; every clone writes to the same
/// partition.
#[derive(Clone)]
pub struct System {
    shared: Arc<SystemShared>,
    wake: Arc<dyn Fn() + Send + Sync>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for System {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("System").finish_non_exhaustive()
    }
}

impl System {
    pub(crate) fn new(
        shared: Arc<SystemShared>,
        wake: Arc<dyn Fn() + Send + Sync>,
        clock: Arc<dyn Clock>,
    ) -> System {
        System {
            shared,
            wake,
            clock,
        }
    }

    /// Writes a system record of `kind` with `entries` into partition 0's
    /// log, and waits up to `wait` for it to be durable on a single node,
    /// committed in a group. Returns its position.
    ///
    /// # Errors
    ///
    /// The engine's refusal of the record ([`zr_engine::Engine::system`]):
    /// `TooLarge` when it would leave more entries of its kind in force
    /// than a partition holds, `BadMessage` for a record that is not one;
    /// `NotLeader` on a replica that is not partition 0's primary, naming
    /// the primary when it is known; `NotLeader` too, saying the outcome is
    /// not known, when the primary left its view before the record was
    /// committed; `Stopped` when partition 0 stopped, or no answer came
    /// within `wait`, the record then perhaps written; `ShuttingDown` when
    /// the runtime is shutting down.
    pub fn write(
        &self,
        kind: u8,
        entries: Vec<(Vec<u8>, Timestamp)>,
        wait: Duration,
    ) -> Result<Lsn, Refusal> {
        let (answer, answered) = sync_channel(1);
        {
            let mut slot = lock(&self.shared.slot);
            if let Some(closed) = &slot.closed {
                return Err(closed.clone());
            }
            slot.writes.push(SystemWrite {
                kind,
                entries,
                answer,
            });
        }
        self.shared.news.store(true, Ordering::Release);
        (self.wake)();
        match answered.recv_timeout(wait) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => Err(Refusal::new(
                RefusalCode::Stopped,
                format!(
                    "no answer from partition 0 within {wait:?}: the record may or may not be written"
                ),
            )),
            Err(RecvTimeoutError::Disconnected) => Err(Refusal::new(
                RefusalCode::ShuttingDown,
                "partition 0 is gone: the record may or may not be written",
            )),
        }
    }

    /// Takes the feed, the one reader of what partition 0 applies: `None`
    /// while another holds it. Dropping it gives it back, and the next
    /// taker is handed the whole set first.
    pub fn feed(&self) -> Option<SystemFeed> {
        if self
            .shared
            .taken
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        {
            let mut events = lock(&self.shared.events);
            events.queue.clear();
            self.shared.fresh.store(0, Ordering::Release);
            self.shared.generation.fetch_add(1, Ordering::AcqRel);
        }
        self.shared.news.store(true, Ordering::Release);
        (self.wake)();
        Some(SystemFeed {
            shared: self.shared.clone(),
            seen: 0,
        })
    }

    /// The runtime clock's monotonic time, which
    /// [`SystemFeed::fresh_until`] is told on.
    pub fn now(&self) -> Nanos {
        self.clock.now()
    }
}

/// What partition 0 applies of the system records, in the order of its
/// log: see [`System::feed`].
pub struct SystemFeed {
    shared: Arc<SystemShared>,
    /// The freshness last handed out.
    seen: Nanos,
}

impl fmt::Debug for SystemFeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemFeed")
            .field("fresh_until", &self.fresh_until())
            .finish_non_exhaustive()
    }
}

impl SystemFeed {
    /// Waits up to `wait` for an event, or for the copy's freshness to move
    /// from what was last handed out, and returns until when the copy is
    /// fresh with every event waiting, taken at once: once the events are
    /// applied, whoever reads them may vouch for its copy until then, on
    /// the runtime clock's monotonic time ([`System::now`]). The time is
    /// zero before it is known, `u64::MAX` on a single node once the set is
    /// handed out, and only moves forward.
    pub fn next(&mut self, wait: Duration) -> (Nanos, Vec<SystemEvent>) {
        let shared = &self.shared;
        let deadline = Instant::now().checked_add(wait);
        let mut events = lock(&shared.events);
        // The freshness moves only with the lock held, after what vouches
        // for it was queued.
        while events.queue.is_empty() && shared.fresh.load(Ordering::Acquire) == self.seen {
            let left = deadline.map_or(wait, |d| d.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                break;
            }
            events = shared
                .ready
                .wait_timeout(events, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        self.seen = shared.fresh.load(Ordering::Acquire);
        (self.seen, events.queue.drain(..).collect())
    }

    /// Until when the copy is fresh, as [`SystemFeed::next`] tells it,
    /// without the events that go with it.
    pub fn fresh_until(&self) -> Nanos {
        self.shared.fresh.load(Ordering::Acquire)
    }
}

impl Drop for SystemFeed {
    fn drop(&mut self) {
        let mut events = lock(&self.shared.events);
        events.queue.clear();
        self.shared.taken.store(false, Ordering::Release);
    }
}
