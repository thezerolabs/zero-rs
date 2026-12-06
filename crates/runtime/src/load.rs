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

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::thread::Thread;
use std::time::{Duration, Instant};

use zr_base::{SmallBytes, mpsc, spsc};
use zr_core::{App, Hooks, Lsn, PartitionId, ReadSet, StateVersion, TableId, TableKind};
use zr_engine::{Core, Engine, EngineStats, LoadJob, Replica};
use zr_io::Clock;
use zr_state::{ReaderSettings, Readers, TablesVersion};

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

/// A copy of the standby asked for by the engine after a breach, and the
/// answer.
struct Copying<A: App> {
    /// The position it is wanted at.
    asked: Option<Lsn>,
    /// The copy, or why there is none.
    given: Option<Result<Core<A>, String>>,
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
    residency: Arc<zr_engine::Residency>,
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

    /// Waits up to `timeout` for a version at `at` or later to be
    /// published, and returns the newest version then, whatever its
    /// position. While it waits, versions are published at most every
    /// `publish_floor`. The wait of a reader at a position: only the tests
    /// call it until the handle gives out readers.
    #[cfg(test)]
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
    jobs: spsc::Producer<LoadJob>,
    done: spsc::Consumer<LoadJob>,
    spare: spsc::Producer<LoadJob>,
    /// What a full queue did not take, handed on first at the next turn.
    /// Reserved at start; the queues are sized so that they stay empty.
    held_jobs: Vec<LoadJob>,
    held_spare: Vec<LoadJob>,
    held_retired: Vec<Arc<dyn StateVersion>>,
    /// The position a copy of the standby was asked for at.
    copy_asked: Option<Lsn>,
    /// Whether the engine wants a copy that could not be asked for yet: the
    /// follower held the lock.
    copy_unasked: bool,
    /// Whether the engine had requests set aside at the last turn.
    asked: bool,
    /// Whether what health reads is behind the engine's.
    health_behind: bool,
}

impl<A: App> PartitionTables<A> {
    /// Whether anything waits for the partition thread: a version, a load,
    /// a copy of the standby, or an ask for one it could not make yet.
    pub(crate) fn has_news(&self) -> bool {
        !self.versions.is_empty()
            || !self.done.is_empty()
            || self.shared.copy_given.load(Ordering::Acquire)
            || self.copy_unasked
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

    fn retire(&mut self, version: Arc<dyn StateVersion>) {
        if let Err(version) = self.retired.push(version) {
            self.held_retired.push(version);
        }
    }

    /// Before the engine's turn: hands it the versions and the loads that
    /// came in, and a copy of the standby it waits for. Returns whether
    /// there were any.
    pub(crate) fn before<T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
        &mut self,
        engine: &mut Engine<A, T, H>,
    ) -> bool {
        let mut worked = false;
        while let Some(version) = self.versions.pop() {
            if let Some(old) = engine.take_version(version) {
                self.retire(old);
            }
            worked = true;
        }
        while let Some(job) = self.done.pop() {
            engine.loaded(job);
            worked = true;
        }
        if self.copy_asked.is_some() && self.shared.copy_given.load(Ordering::Acquire) {
            let given = try_lock(&self.shared.copying).and_then(|mut copying| copying.given.take());
            if let Some(given) = given {
                self.shared.copy_given.store(false, Ordering::Release);
                self.copy_asked = None;
                let built = given.and_then(|core| engine.rebuild(core).map_err(|e| e.to_string()));
                if let Err(why) = built {
                    // Nothing is decided without a copy at the head: the
                    // partition stops, and health says why.
                    panic!("the engine could not be built again from its standby: {why}");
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
        if let Some(old) = engine.retired() {
            self.retire(old);
        }
        while let Some(version) = self.held_retired.pop() {
            if let Err(version) = self.retired.push(version) {
                self.held_retired.push(version);
                break;
            }
        }
        let mut handed = false;
        while let Some(job) = self.held_spare.pop().or_else(|| engine.spent()) {
            match self.spare.push(job) {
                Ok(()) => handed = true,
                Err(job) => {
                    self.held_spare.push(job);
                    break;
                }
            }
        }
        while let Some(job) = self.held_jobs.pop().or_else(|| engine.next_load()) {
            match self.jobs.push(job) {
                Ok(()) => handed = true,
                Err(job) => {
                    self.held_jobs.push(job);
                    break;
                }
            }
        }
        if handed && let Some(loader) = self.shared.loader.get() {
            loader.unpark();
        }
        let mut wake_follower = false;
        if parked != self.asked {
            self.asked = parked;
            self.shared.asked.store(parked, Ordering::Relaxed);
            wake_follower |= parked;
        }
        self.copy_unasked = false;
        if let Some(at) = engine.wants_state()
            && self.copy_asked != Some(at)
        {
            match try_lock(&self.shared.copying) {
                Some(mut copying) => {
                    copying.asked = Some(at);
                    copying.given = None;
                    self.shared.copy_given.store(false, Ordering::Release);
                    self.copy_asked = Some(at);
                    wake_follower = true;
                }
                // Asked again at the next turn, which comes at once.
                None => self.copy_unasked = true,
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
            if version.position() > self.slotted {
                self.unslotted = Some(version);
            }
        }
        if let Some(version) = self.unslotted.take() {
            match try_lock(&self.shared.slot) {
                Some(mut slot) => {
                    *slot = version.clone();
                    drop(slot);
                    self.slotted = version.position();
                    self.shared.moved.notify_all();
                    self.unread = Some(version.clone());
                    // One not queued yet is dropped here, on this thread.
                    self.unsent = Some(version);
                    progress = true;
                }
                None => self.unslotted = Some(version),
            }
        }
        if let Some(version) = self.unsent.take() {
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
                    if let Some(version) = core.tables_version()
                        && version.position() > self.slotted
                        && self
                            .unslotted
                            .as_ref()
                            .is_none_or(|held| held.position() < version.position())
                    {
                        self.unslotted = Some(version);
                    }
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
        copying.given = Some(given);
        drop(copying);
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
    jobs: spsc::Consumer<LoadJob>,
    done: spsc::Producer<LoadJob>,
    spare: spsc::Consumer<LoadJob>,
    hints: mpsc::Receiver<(TableId, SmallBytes)>,
    /// Hint jobs free to be asked.
    pool: Vec<LoadJob>,
    /// Whether it panicked; then it runs nothing more.
    broken: bool,
}

impl<A: App> LoaderPart<A> {
    /// Reads `job` from `version`, and again from a newer one if one was
    /// published while it read, up to [`READS`] times in all.
    fn read(&self, job: &mut LoadJob, version: &mut Arc<dyn StateVersion>) {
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
    fn round(&mut self, shared: &Shared<A>) -> bool {
        while let Some(job) = self.spare.pop() {
            self.pool.push(job);
        }
        if self.jobs.is_empty() && self.hints.is_empty() {
            return false;
        }
        let mut version = self.shared.newest();
        let mut worked = false;
        while let Some(mut job) = self.jobs.pop() {
            self.read(&mut job, &mut version);
            // The queue holds every load and every hint there is.
            let _ = self.done.push(job);
            worked = true;
        }
        while let Some((table, key)) = self.hints.pop() {
            let Some(mut job) = self.pool.pop() else {
                self.shared.hints_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            job.rehint(table, &key);
            self.read(&mut job, &mut version);
            let _ = self.done.push(job);
            worked = true;
        }
        if worked {
            shared.parts[self.partition as usize].wake();
        }
        worked
    }
}

/// The body of a loader thread: runs the loads of its partitions until the
/// runtime's workers stop.
pub(crate) fn run<A: App>(shared: Arc<Shared<A>>, mut parts: Vec<LoaderPart<A>>) {
    for part in &parts {
        let _ = part.shared.loader.set(std::thread::current());
    }
    while !shared.workers_stop.load(Ordering::SeqCst) {
        let mut worked = false;
        for part in &mut parts {
            if part.broken {
                continue;
            }
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| part.round(&shared))) {
                Ok(moved) => worked |= moved,
                Err(payload) => {
                    // The loads it held never come back: their requests
                    // are refused once `load_wait_ms` has passed.
                    part.broken = true;
                    let mut errors = lock(&shared.follower_errors);
                    errors.push((
                        part.partition,
                        LOADER.to_string(),
                        format!("panicked: {}", panic_text(&*payload)),
                    ));
                }
            }
        }
        if !worked {
            std::thread::park_timeout(LOADER_IDLE);
        }
    }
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

/// Links an engine's tables to the other threads, its loader's slot seeded
/// with the version the engine was built with. `None` for an application
/// with no tables; an error if the engine was built with no version.
pub(crate) fn link<A: App, T: Clone + Eq + std::hash::Hash, H: Hooks<A>>(
    engine: &Engine<A, T, H>,
    partition: PartitionId,
    cfg: &TablesConfig,
) -> Option<Result<Link<A>, &'static str>> {
    let residency = engine.residency()?;
    let Some(head) = engine.tables_version() else {
        return Some(Err(
            "the engine of an application with tables was built with no version of its store",
        ));
    };
    let slotted = head.position();
    // The readers start from the version the engine was built with.
    let readers = Readers::new(cfg.readers.clone(), cfg.clock.clone());
    let first = Arc::new(TablesVersion::new(head.clone(), cfg.kinds.clone()));
    let _ = readers.publish(first, cfg.clock.now());
    let (versions_tx, versions_rx) = spsc::channel(VERSIONS);
    let (retired_tx, retired_rx) = spsc::channel(RETIRED);
    let loads = cfg.loads_max.max(1);
    let (jobs_tx, jobs_rx) = spsc::channel(loads);
    let (done_tx, done_rx) = spsc::channel(loads + HINTS);
    let (spare_tx, spare_rx) = spsc::channel(HINTS);
    let (hints_tx, hints_rx) = mpsc::channel(HINT_QUEUE);
    let shared = Arc::new(TablesShared {
        slot: Mutex::new(head),
        moved: Condvar::new(),
        waiting: AtomicUsize::new(0),
        asked: AtomicBool::new(false),
        hints: hints_tx,
        residency,
        loader: OnceLock::new(),
        follower: OnceLock::new(),
        copying: Mutex::new(Copying {
            asked: None,
            given: None,
        }),
        copy_given: AtomicBool::new(false),
        hints_sent: AtomicU64::new(0),
        hints_dropped: AtomicU64::new(0),
        published: AtomicU64::new(0),
        published_early: AtomicU64::new(0),
        health: Mutex::new(TablesHealth::default()),
        readers,
        kinds: cfg.kinds.clone(),
        clock: cfg.clock.clone(),
    });
    Some(Ok(Link {
        partition: PartitionTables {
            shared: shared.clone(),
            versions: versions_rx,
            retired: retired_tx,
            jobs: jobs_tx,
            done: done_rx,
            spare: spare_tx,
            held_jobs: Vec::with_capacity(loads),
            held_spare: Vec::with_capacity(HINTS),
            held_retired: Vec::with_capacity(RETIRED),
            copy_asked: None,
            copy_unasked: false,
            asked: false,
            health_behind: false,
        },
        follower: FollowerTables {
            shared: shared.clone(),
            partition,
            versions: versions_tx,
            retired: retired_rx,
            unslotted: None,
            unsent: None,
            unread: None,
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
            broken: false,
        },
        shared,
    }))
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
        let tables = Arc::clone(
            runtime.shared.parts[0]
                .tables
                .get()
                .expect("the shelf has tables"),
        );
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
        let tables = Arc::clone(
            runtime.shared.parts[0]
                .tables
                .get()
                .expect("the shelf has tables"),
        );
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
        let tables = Arc::clone(
            runtime.shared.parts[0]
                .tables
                .get()
                .expect("the shelf has tables"),
        );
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
}
