//! The partition core: one thread that owns one partition's engine.
//!
//! Nothing here blocks on anyone else. The thread takes requests from its
//! queue, lets the engine decide them, moves the log along, and hands out
//! whatever the engine releases. When there is nothing to do it looks again
//! for a while and then sleeps until a sender wakes it.

use std::any::Any;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;
use std::sync::atomic::{Ordering, fence};
use std::time::{Duration, Instant};

use zr_base::{DrrConfig, TaggedCommand, mpsc};
use zr_core::{App, Hooks, Nanos, PartitionId, Promise, Refusal, RefusalCode};
use zr_engine::{Caller, Engine, EngineStats, Outcome};

#[cfg(feature = "latency-breakdown")]
use crate::breakdown::stamp_now;
use crate::config::Profile;
use crate::drr::{PartitionDrr, request_namespace};
use crate::edge::{EdgeEvent, EdgeRelease};
use crate::load::PartitionTables;
use crate::priority_admission::{
    DEFAULT_MAX_BACKGROUND_QUEUE, DEFAULT_MAX_ONLINE_QUEUE, DEFAULT_TICK_BUDGET,
    PriorityAdmissionController, TickCursor, request_admission_class, request_write_criticality,
};
use crate::request::{Request, Stamped, Token};
use crate::resident::{
    DoneSignal, IDLE_POLL_EVERY, PollMode, Resident, ResidentClose, ResidentExit,
};
use crate::shared::{
    AWAKE, FenceSide, IN_POLL, IN_RING, PARKED, Shared, from_embedding, later, shutting_down,
};
use crate::stream::Offer;
use crate::system::{SystemEvent, SystemSide, set_of};

/// One mounted [`Resident`] owned by a single-node partition thread.
struct MountedResident {
    resident: Box<dyn Resident>,
    done: Arc<DoneSignal>,
    /// Whether `self.engine.wait` watches the resident's poller descriptor
    /// (`true` for `io_uring`, `false` for helper-thread / memory / simulated
    /// logs).
    ring_watches_fd: bool,
}

/// The subscribes of one token that the fair queue or priority admission
/// holds, and the unsubscribes and drops of that token that came after the
/// first of them, in the order they came.
pub(crate) struct StagedSubscribe<A: App> {
    pub(crate) subscribes: u32,
    pub(crate) ends: Vec<Request<A>>,
}

/// How long the thread sleeps at a time while a write is on its way to the
/// disk, in a log whose wait the thread's bell cannot end, and nothing else
/// is happening.
const FLIGHT_NAP: Duration = Duration::from_micros(50);

/// Why a partition stops when a shutdown gives up on its disk.
const GAVE_UP: &str = "shutdown gave up waiting for the disk";

pub(crate) struct Partition<A: App, H: Hooks<A>> {
    id: PartitionId,
    shared: Arc<Shared<A>>,
    engine: Engine<A, Stamped<A>, H>,
    rx: mpsc::Receiver<Request<A>>,
    /// Optional per-namespace Deficit Round-Robin scheduler sitting between
    /// `rx` and `engine`.
    drr: Option<PartitionDrr<Request<A>>>,
    /// Optional priority admission controller separating live online traffic
    /// from capped background catch-up work (`<= background_ceiling_pct`).
    priority_admission: Option<PriorityAdmissionController<Request<A>>>,
    /// Under the fair queue or priority admission: the subscribes they hold
    /// and have not handed to the engine, by token, each with the
    /// unsubscribes and drops of its token that are to follow it in. See
    /// [`Partition::take_end`].
    staged_subscribes: HashMap<Token<A>, StagedSubscribe<A>>,
    /// Edges that were given something this turn and must be woken.
    touched: Vec<u32>,
    /// The edge request being decided (edge, generation, conn, request, arrival
    /// stamp), so that it still gets an answer and latency sample if the
    /// application panics while deciding it.
    current: Option<(u32, u16, u64, u64, u64)>,
    /// How many requests the engine had taken when `current` was noted. If
    /// it has taken one more since, the answer to `current` is the engine's
    /// to give (DX11201).
    taken: u64,
    /// How many requests had been sent when the engine's time was last
    /// read. See [`Partition::read_time`].
    sent_by_time: u64,
    reported_stop: bool,
    /// Whether a request has come in while an append was on its way to the
    /// disk, since the engine was last idle. Then more are likely to come
    /// in, and the thread waits where their senders can wake it.
    arriving: bool,
    /// The engine's counters as last published (D448).
    published: EngineStats,
    /// Which write-and-sync the stall stamp was last set for: the position
    /// after the last durable one while a write is outstanding, 0 while none
    /// is. See [`Partition::note_write`].
    stamped: u64,
    /// What the rings of the log entered again, as last published.
    resubmits: zr_io::Resubmits,
    /// For an application with tables: the ends of the queues to the
    /// standby and the loader.
    tables: Option<PartitionTables<A>>,
    /// Partition 0's side of the system records ([`crate::system`]);
    /// `None` on every other partition.
    system: Option<SystemSide>,
    /// Per-partition read-only fence control write tracker.
    fence: FenceSide,
    /// Optional partition-resident driver serving attached connections on this
    /// thread.
    resident: Option<MountedResident>,
    /// Monotonic timestamp recorded when the engine released the outcome
    /// currently being delivered (`0` when delivering without an engine release).
    #[cfg(feature = "latency-breakdown")]
    engine_at: Nanos,
}

/// Resolves an inbound command's optional promise before handing it to the
/// engine.
///
/// The engine always receives a concrete [`Promise`], never `None`. Clients
/// that cannot read promises arrive as `Some(Promise::Durable)`; capable
/// clients that left the promise bit clear arrive as `None`, resolved here to
/// `default_promise` (`Promise::Durable` on single-node partitions, or the
/// group's configured `default_promise` on replication-group partitions).
#[inline]
pub(crate) fn resolve_command_promise(
    promise: Option<Promise>,
    default_promise: Promise,
) -> Promise {
    promise.unwrap_or(default_promise)
}

/// Resolves an inbound read point for a query or subscription before handing
/// it to the engine. Leaving the bit clear always reads at the durable point.
#[inline]
pub(crate) fn resolve_read_point(promise: Option<Promise>) -> Promise {
    promise.unwrap_or(Promise::Durable)
}

/// Starts a priority-admission dispatch tick only when at least one queued
/// item is waiting and the engine can accept work, preventing idle spin loops
/// and WAL-sync stalls from advancing controller ticks, wait-tick metrics,
/// capped budget totals, or fractional small-budget credit.
#[inline]
pub(crate) fn begin_priority_admission_tick<T>(
    pa: &mut PriorityAdmissionController<T>,
    intake_burst: usize,
    can_accept: bool,
) -> Option<TickCursor> {
    if pa.is_empty() || !can_accept || intake_burst == 0 {
        return None;
    }
    let burst = u32::try_from(intake_burst).unwrap_or(u32::MAX);
    let tick_budget = if pa.config().tick_budget == DEFAULT_TICK_BUDGET
        && intake_burst > DEFAULT_TICK_BUDGET as usize
    {
        burst
    } else {
        pa.config().tick_budget.min(burst)
    };
    Some(pa.begin_tick_with_budget(tick_budget))
}

pub(crate) type StagingQueues<A> = (
    Option<PartitionDrr<Request<A>>>,
    Option<PriorityAdmissionController<Request<A>>>,
);

/// Builds the optional per-partition DRR fair queue or priority admission
/// controller configured on `shared`.
pub(crate) fn build_staging_queues<A: App>(shared: &Shared<A>) -> StagingQueues<A> {
    let cfg = &shared.cfg;
    let attach = |mut ctrl: PriorityAdmissionController<Request<A>>| {
        if let Some(gate) = &shared.priority_online_gate {
            ctrl = ctrl.with_online_gate(Arc::clone(gate));
        }
        if let Some(gate) = &shared.priority_background_gate {
            ctrl = ctrl.with_background_gate(Arc::clone(gate));
        }
        if let Some(wm) = &shared.storage_watermark {
            ctrl = ctrl.with_storage_watermark(Arc::clone(&wm.monitor));
        }
        ctrl
    };
    let default_drr_cap = DrrConfig::default().per_namespace_cap;
    match (cfg.priority_admission, cfg.drr) {
        (Some(mut pa_cfg), maybe_drr) => {
            if pa_cfg.max_online_queue == DEFAULT_MAX_ONLINE_QUEUE
                && cfg.request_queue != pa_cfg.max_online_queue
            {
                pa_cfg.max_online_queue = cfg.request_queue;
            }
            if pa_cfg.max_background_queue == DEFAULT_MAX_BACKGROUND_QUEUE
                && cfg.request_queue != pa_cfg.max_background_queue
            {
                pa_cfg.max_background_queue = cfg.request_queue;
            }
            let base_drr = maybe_drr.unwrap_or_default();
            let mut online_drr = base_drr;
            if online_drr.per_namespace_cap == default_drr_cap
                && pa_cfg.max_online_queue >= default_drr_cap
            {
                online_drr.per_namespace_cap = pa_cfg.max_online_queue;
                pa_cfg.max_online_queue = pa_cfg
                    .max_online_queue
                    .saturating_add((pa_cfg.max_online_queue / 4).max(256));
            }
            let mut bg_drr = base_drr;
            if bg_drr.per_namespace_cap == default_drr_cap
                && pa_cfg.max_background_queue >= default_drr_cap
            {
                bg_drr.per_namespace_cap = pa_cfg.max_background_queue;
                pa_cfg.max_background_queue = pa_cfg
                    .max_background_queue
                    .saturating_add((pa_cfg.max_background_queue / 4).max(256));
            }
            (
                None,
                Some(attach(PriorityAdmissionController::with_drr(
                    pa_cfg, online_drr, bg_drr,
                ))),
            )
        }
        (None, Some(mut drr_cfg)) => {
            let cap = if drr_cfg.per_namespace_cap == default_drr_cap
                && cfg.request_queue > drr_cfg.per_namespace_cap
            {
                drr_cfg.per_namespace_cap = cfg.request_queue;
                cfg.request_queue
                    .saturating_add((cfg.request_queue / 4).max(256))
            } else {
                drr_cfg
                    .max_namespaces
                    .saturating_mul(drr_cfg.per_namespace_cap)
                    .min(cfg.request_queue.max(drr_cfg.per_namespace_cap))
            };
            (Some(PartitionDrr::with_item_capacity(drr_cfg, cap)), None)
        }
        (None, None) => (None, None),
    }
}

/// What a panic said, for whoever is told of it.
pub(crate) fn panic_text(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "no message".to_string()
    }
}

/// Makes one step of what is done for a thread that failed. A step that
/// panics is left where it failed, and the next one is still made.
pub(crate) fn guarded(step: impl FnOnce()) {
    let _ = catch_unwind(AssertUnwindSafe(step));
}

impl<A: App, H: Hooks<A>> Partition<A, H> {
    pub(crate) fn new(
        id: PartitionId,
        shared: Arc<Shared<A>>,
        engine: Engine<A, Stamped<A>, H>,
        rx: mpsc::Receiver<Request<A>>,
    ) -> Partition<A, H> {
        shared.parts[id as usize]
            .incarnation
            .store(engine.incarnation(), Ordering::Release);
        shared.parts[id as usize]
            .fence
            .publish(engine.read_only_fence());
        let (drr, priority_admission) = build_staging_queues(&shared);
        Partition {
            id,
            shared,
            engine,
            rx,
            drr,
            priority_admission,
            staged_subscribes: HashMap::new(),
            touched: Vec::new(),
            current: None,
            taken: 0,
            sent_by_time: 0,
            reported_stop: false,
            arriving: false,
            published: EngineStats::default(),
            stamped: 0,
            resubmits: zr_io::Resubmits::default(),
            tables: None,
            system: (id == 0).then(SystemSide::default),
            fence: FenceSide::default(),
            resident: None,
            #[cfg(feature = "latency-breakdown")]
            engine_at: 0,
        }
    }

    /// Gives the partition the ends of its queues to the standby and the
    /// loader, for an application with tables.
    pub(crate) fn with_tables(mut self, tables: Option<PartitionTables<A>>) -> Partition<A, H> {
        self.tables = tables;
        self
    }

    /// Publishes the engine's counters for other threads, if they have
    /// changed since they were last published (D448), and what the log's
    /// rings entered again, which this thread counts.
    fn publish(&mut self) {
        let stats = self.engine.stats();
        let me = &self.shared.parts[self.id as usize];
        me.incarnation
            .store(self.engine.incarnation(), Ordering::Release);
        me.fence.publish(self.engine.read_only_fence());
        if stats != self.published {
            if let Some(tables) = &mut self.tables {
                tables.note_health(&self.engine, &stats, &self.published);
            }
            me.stats.store(&stats);
            self.published = stats;
        }
        me.note_resubmits(&mut self.resubmits);
    }

    /// The thread's body. Returns when the runtime shuts down, or once the
    /// thread has failed outside its turns.
    pub(crate) fn run(mut self) {
        // Each turn is guarded where it is made. This guard is for what is
        // done around the turns: after a panic, on the way to sleep, and
        // while winding down (DX11220).
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| self.serve())) {
            self.give_up(&*payload);
        }
    }

    /// Serves the partition until the runtime shuts down, then winds down.
    fn serve(&mut self) {
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let _ = me.thread.set(std::thread::current());
        // In the latency profile, the kernel's threads that run this
        // thread's data syncs (those of its rings) keep off the partitions'
        // processors, where the runtime's other threads are kept off: left
        // on this thread's own processor, they wait for a thread that never
        // sleeps (DX12403). Before the log makes its ring.
        if shared.cfg.profile == Profile::Latency {
            zr_io::keep_ring_workers_on(zr_io::thread::unpinned_kept_on());
        }
        // Before the log makes its ring on this thread, so that the ring
        // watches the bell. A thread without one never sleeps in its log.
        if shared.cfg.bell
            && let Some(bell) = zr_io::Doorbell::install()
        {
            let _ = me.bell.set(bell);
        }
        // What the engine recovered shows before the first request.
        self.publish();
        let spin = shared.cfg.spin.max(1);
        // In the latency profile the thread never sleeps: every turn looks
        // at the queue, the log and the timers, and it spins in between.
        let never_sleeps = shared.cfg.profile == Profile::Latency;
        let mut idle: u32 = 0;
        let mut panics = 0;
        let mut just_waited_in_poller = false;
        let mut force_poll = false;
        while !shared.shutdown.load(Ordering::Relaxed) {
            if me.resident.has_command() {
                self.sync_resident_slot(&mut idle);
            }
            // Step N1: resident take-in under its own panic guard so a failure
            // in network/check/decode code never harms the engine.
            let n1_worked = if self.resident.is_some() {
                let poll_mode = if just_waited_in_poller {
                    PollMode::SkipPoll
                } else if never_sleeps
                    || force_poll
                    || idle == 0
                    || idle.is_multiple_of(IDLE_POLL_EVERY)
                {
                    PollMode::Poll
                } else {
                    PollMode::SkipPoll
                };
                just_waited_in_poller = false;
                force_poll = false;
                self.resident_take_in(poll_mode)
            } else {
                just_waited_in_poller = false;
                force_poll = false;
                false
            };

            // Step E: the engine's turn, as without a resident.
            let engine_worked = match catch_unwind(AssertUnwindSafe(|| self.turn(true))) {
                Ok(worked) => worked,
                Err(payload) => {
                    panics += 1;
                    self.after_panic(&*payload);
                    if panics > 1 {
                        // Stopped engines do next to nothing. If even that
                        // fails, leave; the queue is closed below and every
                        // request in it refused.
                        self.close_resident_slot(ResidentExit::EngineStopped);
                        break;
                    }
                    true
                }
            };
            self.report_stop();
            // A partition whose engine has stopped has no resident.
            if self.engine.is_stopped() {
                self.close_resident_slot(ResidentExit::EngineStopped);
            }

            // Step N2: resident hand-out under its own panic guard.
            let n2_worked = if self.resident.is_some() {
                self.resident_hand_out()
            } else {
                false
            };
            let resident_pending = if self.resident.is_some() {
                self.resident_has_pending_work()
            } else {
                false
            };

            if n1_worked || engine_worked || n2_worked || resident_pending {
                idle = 0;
                continue;
            }
            if never_sleeps {
                if self.engine.is_idle() {
                    self.engine.note_idle();
                }
                std::hint::spin_loop();
                continue;
            }
            let spin_limit = if self.resident.is_some() {
                shared.cfg.spin
            } else {
                spin
            };
            if idle < spin_limit {
                idle += 1;
                std::hint::spin_loop();
                continue;
            }
            #[cfg(test)]
            crate::trip::at(&self.shared, self.id, crate::trip::Place::Sleep);
            // Nothing to do. Sleep until a sender wakes this thread, until a
            // timer is due, or, when a write is on its way to the disk, until
            // it is done: as long as the thread has nothing else to do where
            // a sender can end the wait, for a moment at most where not.
            let at_rest = self.engine.is_idle();
            if at_rest {
                self.engine.note_idle();
            }
            // A batch held back for more commands waits for a sender, or
            // for the time it may wait, which the timers include (D419).
            let gathering = self.engine.is_gathering();
            // A log that waits where this thread's bell reaches it ends the
            // wait when its write is done or when a sender rings (D406).
            let in_ring = !at_rest && self.engine.wait_ends_on_bell();
            let base_wait = if at_rest || in_ring || gathering {
                self.until_timer().min(shared.cfg.max_sleep)
            } else {
                FLIGHT_NAP
            };
            // A full engine takes nothing from the queue, so a waiting
            // request is no reason to stay awake.
            let can_take = self.engine.can_accept();
            if self.resident.is_some() {
                let Some((ring_watches_fd, deadline)) = self.resident_sleep_info() else {
                    idle = 0;
                    continue;
                };
                // Only sleep in `IN_RING` (and wait past `FLIGHT_NAP`) when
                // the log watches the resident's poller descriptor; otherwise
                // sleep in the resident's poller (`IN_POLL`) so sockets and
                // the waker always end the wait promptly.
                let resident_in_ring = in_ring && ring_watches_fd;
                let resident_base_wait = if at_rest || resident_in_ring || gathering {
                    self.until_timer().min(shared.cfg.max_sleep)
                } else {
                    FLIGHT_NAP
                };
                let wait = match deadline {
                    Some(at) => {
                        resident_base_wait.min(at.saturating_duration_since(Instant::now()))
                    }
                    None => resident_base_wait,
                };
                let wait_in_ring = resident_in_ring
                    || (!at_rest && !gathering && !self.arriving && ring_watches_fd);
                let how = if resident_in_ring { IN_RING } else { IN_POLL };
                me.sleeping.store(how, Ordering::SeqCst);
                // Pairs with `PartShared::wake` and `EdgePort::flush`.
                fence(Ordering::SeqCst);
                let Some(res_clear) = self.resident_prepare_sleep() else {
                    me.sleeping.store(AWAKE, Ordering::SeqCst);
                    idle = 0;
                    continue;
                };
                let has_queued = !self.rx.is_empty()
                    || self.drr.as_ref().is_some_and(|d| !d.is_empty())
                    || self
                        .priority_admission
                        .as_ref()
                        .is_some_and(|pa| !pa.is_empty());
                let waiting = !res_clear
                    || (can_take && has_queued)
                    || me.catch_up.has_reports()
                    || self.tables.as_ref().is_some_and(PartitionTables::has_news)
                    || (self.system.is_some() && shared.system.has_news())
                    || me.fence.has_news()
                    || me.resident.has_command();
                if !waiting && !shared.shutdown.load(Ordering::SeqCst) && !wait.is_zero() {
                    if wait_in_ring {
                        if resident_in_ring {
                            me.sleeps.in_ring.fetch_add(1, Ordering::Relaxed);
                        } else {
                            me.sleeps.naps.fetch_add(1, Ordering::Relaxed);
                        }
                        self.engine.wait(wait);
                        force_poll = true;
                    } else {
                        me.sleeps.in_poll.fetch_add(1, Ordering::Relaxed);
                        if !self.resident_wait(wait) {
                            me.sleeping.store(AWAKE, Ordering::SeqCst);
                            idle = 0;
                            continue;
                        }
                        just_waited_in_poller = true;
                    }
                } else {
                    // Sleep was aborted (work arrived, shutdown, or zero wait):
                    // poll on the next turn rather than stalling at a non-zero
                    // `idle` that is not a multiple of `IDLE_POLL_EVERY`.
                    force_poll = true;
                }
                me.sleeping.store(AWAKE, Ordering::SeqCst);
                if !self.resident_awake() {
                    idle = 0;
                }
            } else {
                let how = if in_ring { IN_RING } else { PARKED };
                me.sleeping.store(how, Ordering::SeqCst);
                // Pairs with the fence in `PartShared::wake`: either this thread
                // sees the request, or the sender sees that it sleeps, and how.
                fence(Ordering::SeqCst);
                let has_queued = !self.rx.is_empty()
                    || self.drr.as_ref().is_some_and(|d| !d.is_empty())
                    || self
                        .priority_admission
                        .as_ref()
                        .is_some_and(|pa| !pa.is_empty());
                let waiting = (can_take && has_queued)
                    || me.catch_up.has_reports()
                    || self.tables.as_ref().is_some_and(PartitionTables::has_news)
                    || (self.system.is_some() && shared.system.has_news())
                    || me.fence.has_news()
                    || me.resident.has_command();
                if !waiting && !shared.shutdown.load(Ordering::SeqCst) && !base_wait.is_zero() {
                    if in_ring {
                        me.sleeps.in_ring.fetch_add(1, Ordering::Relaxed);
                        self.engine.wait(base_wait);
                    } else if at_rest || gathering || self.arriving {
                        me.sleeps.parked.fetch_add(1, Ordering::Relaxed);
                        std::thread::park_timeout(base_wait);
                    } else {
                        // Nothing has come in during a write since the engine
                        // was last idle, as when a client waits for each reply.
                        // A log on io_uring without a bell wakes nothing when its
                        // write is done, so the wait is made on the log. A sender
                        // that comes meanwhile is seen when it ends, a few
                        // microseconds on.
                        me.sleeps.naps.fetch_add(1, Ordering::Relaxed);
                        self.engine.wait(base_wait);
                    }
                }
                me.sleeping.store(AWAKE, Ordering::SeqCst);
            }
        }
        self.wind_down();
    }

    /// Services a pending resident install or close request from the slot.
    fn sync_resident_slot(&mut self, idle: &mut u32) {
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let (pending, close) = me.resident.take_commands();
        if let Some(mut pending) = pending {
            if self.engine.is_stopped() {
                guarded(|| pending.resident.close(ResidentClose::Immediate));
                guarded(|| drop(pending.resident));
                me.resident
                    .finish_active(&pending.done, ResidentExit::EngineStopped);
                return;
            }
            if shared.shutdown.load(Ordering::SeqCst) {
                guarded(|| pending.resident.close(ResidentClose::Immediate));
                guarded(|| drop(pending.resident));
                me.resident
                    .finish_active(&pending.done, ResidentExit::RuntimeShutdown);
                return;
            }
            let resident = pending.resident;
            let done = pending.done;
            let setup = catch_unwind(AssertUnwindSafe(|| {
                let waker = resident.waker();
                #[cfg(unix)]
                let fd = resident.poll_fd();
                #[cfg(not(unix))]
                let fd: Option<i32> = None;
                (waker, fd)
            }));
            match setup {
                Ok((waker, fd)) => {
                    let wire = catch_unwind(AssertUnwindSafe(|| {
                        me.set_resident_waker(Some(waker.clone()));
                        let wake_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || waker.wake());
                        self.engine.set_wake(Some(wake_cb));
                        match fd {
                            Some(fd) => self.engine.watch_fd(Some(fd)),
                            None => false,
                        }
                    }));
                    match wire {
                        Ok(ring_watches_fd) => {
                            self.resident = Some(MountedResident {
                                resident,
                                done,
                                ring_watches_fd,
                            });
                            *idle = 0;
                        }
                        Err(payload) => {
                            let why = panic_text(&*payload);
                            guarded(|| {
                                self.engine.watch_fd(None);
                            });
                            guarded(|| {
                                self.engine.set_wake(None);
                            });
                            me.set_resident_waker(None);
                            guarded(|| drop(resident));
                            me.resident
                                .finish_active(&done, ResidentExit::Panicked(why));
                            return;
                        }
                    }
                }
                Err(payload) => {
                    let why = panic_text(&*payload);
                    guarded(|| drop(resident));
                    me.resident
                        .finish_active(&done, ResidentExit::Panicked(why));
                    return;
                }
            }
        }
        if let Some(how) = close
            && self.resident.is_some()
        {
            *idle = 0;
            let res = catch_unwind(AssertUnwindSafe(|| {
                if let Some(mounted) = self.resident.as_mut() {
                    mounted.resident.close(how);
                    mounted.resident.is_done()
                } else {
                    false
                }
            }));
            match res {
                Ok(true) => self.detach_resident(ResidentExit::Closed),
                Ok(false) => {}
                Err(payload) => {
                    self.detach_resident(ResidentExit::Panicked(panic_text(&*payload)));
                }
            }
        }
    }

    fn resident_take_in(&mut self, mode: PollMode) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Some(mounted) = self.resident.as_mut() {
                let worked = mounted.resident.take_in(mode);
                let done = mounted.resident.is_done();
                (worked, done)
            } else {
                (false, false)
            }
        }));
        match res {
            Ok((worked, done)) => {
                if done {
                    self.detach_resident(ResidentExit::Closed);
                }
                worked
            }
            Err(payload) => {
                self.detach_resident(ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    fn resident_hand_out(&mut self) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Some(mounted) = self.resident.as_mut() {
                let worked = mounted.resident.hand_out();
                let done = mounted.resident.is_done();
                (worked, done)
            } else {
                (false, false)
            }
        }));
        match res {
            Ok((worked, done)) => {
                if done {
                    self.detach_resident(ResidentExit::Closed);
                }
                worked
            }
            Err(payload) => {
                self.detach_resident(ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    fn resident_has_pending_work(&mut self) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            self.resident
                .as_ref()
                .is_some_and(|mounted| mounted.resident.has_pending_work())
        }));
        match res {
            Ok(pending) => pending,
            Err(payload) => {
                self.detach_resident(ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    fn resident_sleep_info(&mut self) -> Option<(bool, Option<Instant>)> {
        let res = catch_unwind(AssertUnwindSafe(|| {
            self.resident
                .as_ref()
                .map(|mounted| (mounted.ring_watches_fd, mounted.resident.next_deadline()))
        }));
        match res {
            Ok(info) => info,
            Err(payload) => {
                self.detach_resident(ResidentExit::Panicked(panic_text(&*payload)));
                None
            }
        }
    }

    fn resident_prepare_sleep(&mut self) -> Option<bool> {
        let res = catch_unwind(AssertUnwindSafe(|| {
            self.resident
                .as_mut()
                .is_some_and(|mounted| mounted.resident.sleep())
        }));
        match res {
            Ok(clear) => Some(clear),
            Err(payload) => {
                self.detach_resident(ResidentExit::Panicked(panic_text(&*payload)));
                None
            }
        }
    }

    fn resident_wait(&mut self, timeout: Duration) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Some(mounted) = self.resident.as_mut() {
                mounted.resident.wait(timeout);
            }
        }));
        match res {
            Ok(()) => true,
            Err(payload) => {
                self.detach_resident(ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    fn resident_awake(&mut self) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Some(mounted) = self.resident.as_mut() {
                mounted.resident.awake();
            }
        }));
        match res {
            Ok(()) => true,
            Err(payload) => {
                self.detach_resident(ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    /// Detaches and drops the mounted resident, clearing any `watch_fd` and
    /// helper wake callback strictly before the resident's poller descriptor
    /// can close.
    fn detach_resident(&mut self, exit: ResidentExit) {
        let Some(mut mounted) = self.resident.take() else {
            return;
        };
        guarded(|| {
            self.engine.watch_fd(None);
        });
        guarded(|| {
            self.engine.set_wake(None);
        });
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        me.set_resident_waker(None);
        if matches!(
            exit,
            ResidentExit::EngineStopped | ResidentExit::RuntimeShutdown
        ) {
            guarded(|| mounted.resident.close(ResidentClose::Immediate));
        }
        guarded(|| drop(mounted.resident));
        me.resident.finish_active(&mounted.done, exit);
    }

    /// Detaches any mounted resident and permanently closes this partition's
    /// resident slot, dropping any unmounted pending resident outside the lock.
    fn close_resident_slot(&mut self, exit: ResidentExit) {
        self.detach_resident(exit.clone());
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        if let Some(mut pending) = me.resident.mark_closed() {
            guarded(|| pending.resident.close(ResidentClose::Immediate));
            guarded(|| drop(pending.resident));
            pending.done.complete(exit);
        }
    }

    fn until_timer(&self) -> Duration {
        match self.engine.next_timer() {
            Some(at) => Duration::from_nanos(at.0.saturating_sub(self.shared.clock.wall().0)),
            None => Duration::MAX,
        }
    }

    /// Gives the engine the time, noting first how many requests had been
    /// sent by then. A command is decided at the time the engine has when it
    /// is taken; one taken past that count may have been sent after the
    /// time was read, by however long the thread was held up in between, so
    /// the time is read again for it. With more queued than a turn takes,
    /// the clock is read once a turn; with a queue that runs dry as it is
    /// taken, at most once a request.
    fn read_time(&mut self) {
        self.sent_by_time = self.shared.parts[self.id as usize].sent();
        self.engine.set_time(self.shared.clock.wall());
    }

    /// One round of work. Returns whether there was any.
    fn turn(&mut self, intake: bool) -> bool {
        let mut worked = false;
        self.read_time();
        let link = &self.shared.parts[self.id as usize].catch_up;
        if link.has_reports() {
            // What a follower handed a subscriber is in its queue already,
            // so whatever is released for it from here on comes after.
            for (id, through, how) in link.take_reports() {
                self.engine.caught_up(id, through, how);
            }
            let mismatches = link.take_mismatches();
            if mismatches > 0 {
                self.engine.note_publish_topic_mismatches(mismatches);
            }
            worked = true;
        }
        if let Some(tables) = &mut self.tables {
            // The versions and the loads that came in, before the turn.
            worked |= tables.before(&mut self.engine);
        }
        if let Some(pins) = &self.shared.pins {
            // Every record decided from here on gets this position or a
            // later one, and is stamped at this time or later.
            pins.publish(self.id, self.engine.assigned().next(), self.engine.now());
        }
        if intake {
            if self.engine.is_idle() {
                self.arriving = false;
            }
            let appending = self.engine.is_appending();
            let (mut taken, mut embedded) = (0, 0);
            let mut intake_now: Option<Nanos> = None;
            if self.priority_admission.is_some() {
                let pull_limit = self
                    .shared
                    .cfg
                    .request_queue
                    .max(self.shared.cfg.intake_burst.saturating_mul(4))
                    .max(64);
                let mut pulled = 0usize;
                while pulled < pull_limit {
                    let Some(request) = self.rx.pop() else { break };
                    pulled += 1;
                    embedded += usize::from(from_embedding(&request));
                    let Some((request, subscribe)) = self.take_end(request, &mut intake_now) else {
                        continue;
                    };
                    let ns = request_namespace(&request);
                    let class = request_admission_class(&request);
                    let crit = request_write_criticality(&request);
                    let admit_res = self
                        .priority_admission
                        .as_mut()
                        .expect("priority_admission checked Some")
                        .admit_with_criticality(class, crit, ns, 0, request);
                    match admit_res {
                        Ok(()) => self.staged(subscribe),
                        Err(err) => {
                            let refusal = err.to_refusal(self.shared.cfg.engine.retry_after_ms);
                            self.refuse(err.into_item(), refusal);
                            worked = true;
                        }
                    }
                }
                if pulled > 0 {
                    self.shared.taken_from_queue(self.id, embedded);
                }
                let can_accept = self.engine.can_accept();
                if let Some(mut cursor) = begin_priority_admission_tick(
                    self.priority_admission
                        .as_mut()
                        .expect("priority_admission checked Some"),
                    self.shared.cfg.intake_burst,
                    can_accept,
                ) {
                    while taken < self.shared.cfg.intake_burst && self.engine.can_accept() {
                        let Some((request, _class)) = self
                            .priority_admission
                            .as_mut()
                            .expect("priority_admission checked Some")
                            .next_for_tick(&mut cursor)
                        else {
                            break;
                        };
                        let ends = self.unstage(&request);
                        #[cfg(feature = "latency-breakdown")]
                        self.stamp_dequeue_partition(&request);
                        if self.shared.parts[self.id as usize].taken() > self.sent_by_time {
                            self.read_time();
                            intake_now = None;
                        }
                        self.offer(request, &mut intake_now);
                        taken += 1;
                        for end in ends {
                            self.offer_end(end, &mut intake_now);
                        }
                    }
                    let _report = self
                        .priority_admission
                        .as_mut()
                        .expect("priority_admission checked Some")
                        .finish_tick(cursor);
                }
                self.arriving |= appending && (pulled > 0 || taken > 0);
                worked |= pulled > 0 || taken > 0;
            } else if self.drr.is_some() {
                let pull_limit = self
                    .shared
                    .cfg
                    .request_queue
                    .max(self.shared.cfg.intake_burst.saturating_mul(4))
                    .max(64);
                let mut pulled = 0usize;
                while pulled < pull_limit {
                    let Some(request) = self.rx.pop() else { break };
                    pulled += 1;
                    embedded += usize::from(from_embedding(&request));
                    let Some((request, subscribe)) = self.take_end(request, &mut intake_now) else {
                        continue;
                    };
                    let ns = request_namespace(&request);
                    let push_res = self
                        .drr
                        .as_mut()
                        .expect("drr checked Some")
                        .push(TaggedCommand::new(ns, request));
                    match push_res {
                        Ok(()) => self.staged(subscribe),
                        Err(err) => {
                            let refusal =
                                Refusal::overloaded(self.shared.cfg.engine.retry_after_ms);
                            self.refuse(err.into_item(), refusal);
                            worked = true;
                        }
                    }
                }
                if pulled > 0 {
                    self.shared.taken_from_queue(self.id, embedded);
                }
                while taken < self.shared.cfg.intake_burst && self.engine.can_accept() {
                    let Some(tagged) = self.drr.as_mut().expect("drr checked Some").pop() else {
                        break;
                    };
                    let request = tagged.item;
                    let ends = self.unstage(&request);
                    #[cfg(feature = "latency-breakdown")]
                    self.stamp_dequeue_partition(&request);
                    if self.shared.parts[self.id as usize].taken() > self.sent_by_time {
                        self.read_time();
                        intake_now = None;
                    }
                    self.offer(request, &mut intake_now);
                    taken += 1;
                    for end in ends {
                        self.offer_end(end, &mut intake_now);
                    }
                }
                self.arriving |= appending && (pulled > 0 || taken > 0);
                worked |= pulled > 0 || taken > 0;
            } else {
                while taken < self.shared.cfg.intake_burst && self.engine.can_accept() {
                    let Some(request) = self.rx.pop() else { break };
                    #[cfg(feature = "latency-breakdown")]
                    self.stamp_dequeue_partition(&request);
                    if self.shared.parts[self.id as usize].taken() > self.sent_by_time {
                        self.read_time();
                        intake_now = None;
                    }
                    embedded += usize::from(from_embedding(&request));
                    self.offer(request, &mut intake_now);
                    taken += 1;
                }
                if taken > 0 {
                    // The places of the embedding program's requests come back,
                    // once for the turn.
                    self.shared.taken_from_queue(self.id, embedded);
                }
                self.arriving |= appending && taken > 0;
                worked |= taken > 0;
            }
        }
        if self.system.is_some() {
            // The system records written meanwhile go into the batch being
            // built, as the requests just taken do.
            worked |= self.take_system_writes();
        }
        worked |= self.take_fence_writes();
        let clock = &self.shared.clock;
        worked |= self.engine.tick_with_timer_clock(|| clock.now() / 1_000);
        if self.system.is_some() {
            worked |= self.system_after_tick();
        }
        worked |= self.fence_after_tick();
        self.note_write();
        if worked {
            // Before anything is handed out, so that whoever has an answer
            // reads counters that count its request.
            self.publish();
        }
        if let Some(tables) = &mut self.tables {
            // The loads the turn asked for, and what it let go of.
            tables.after(&mut self.engine, self.published.parked > 0);
        }
        if self.release() {
            // Handing out can end subscriptions.
            self.publish();
            worked = true;
        }
        // Only now, with everything released before them delivered.
        if let Some(first) = self.engine.take_catch_up() {
            let mut parts = vec![first];
            while let Some(more) = self.engine.take_catch_up() {
                parts.push(more);
            }
            self.shared.parts[self.id as usize]
                .catch_up
                .hand_over(parts);
            worked = true;
        }
        worked
    }

    /// Stamps the time a write-and-sync of the log began, for the watch
    /// outside this thread. The engine clears the stamp as it collects the
    /// write's end, before the hooks told of it run, so that a hook that
    /// holds the thread does not keep a write that has ended listed as
    /// stalled ([`Engine::append_stamp`](zr_engine::Engine::append_stamp)).
    /// Called once a turn, the turns of a shutdown's wait included: a turn
    /// that begins no write reads three of the engine's fields and
    /// compares, and stores nothing. A write is known by the position after
    /// the last append completed, which no two writes share, so that one
    /// that begins as the one before ends is stamped anew, once.
    ///
    /// A stopped engine has no write it waits for: one that failed has
    /// ended. An engine that stopped with a write it had not collected has
    /// not cleared the stamp, and it is cleared here. A shutdown that gave
    /// up on a write halts the engine and takes no more turns, so that write
    /// stays stamped, as it is still outstanding.
    fn note_write(&mut self) {
        let engine = &self.engine;
        let writing = if engine.is_appending() && !engine.is_stopped() {
            engine.settled().0 + 1
        } else {
            0
        };
        if writing != self.stamped {
            self.stamped = writing;
            let stall = &self.shared.parts[self.id as usize].stall;
            if writing != 0 {
                stall.begin(Instant::now());
            } else if engine.is_stopped() {
                stall.end();
            }
        }
    }

    /// Partition 0: writes the system records waiting in their slot, each
    /// answered once durable, or at once with the engine's refusal; and
    /// notes a new taker of the feed. One relaxed load when there is
    /// nothing.
    fn take_system_writes(&mut self) -> bool {
        let system = &self.shared.system;
        let Some(side) = self.system.as_mut() else {
            return false;
        };
        if !system.has_news() {
            return false;
        }
        for write in system.take_writes() {
            match self.engine.system(write.kind, &write.entries()) {
                Ok(lsn) => side.wait(0, lsn, write.answer),
                Err(refusal) => {
                    let _ = write.answer.try_send(Err(refusal));
                }
            }
        }
        true
    }

    /// Partition 0, once the log has moved: answers the system records
    /// written that are durable now, and feeds the feed's taker, if there
    /// is one, from the engine: the whole set first, and then each record
    /// as it is durable. A single node is fresh for good once the set is
    /// handed out: every record is written through it.
    fn system_after_tick(&mut self) -> bool {
        let system = &self.shared.system;
        let Some(side) = self.system.as_mut() else {
            return false;
        };
        let engine = &mut self.engine;
        let mut worked = false;
        if side.is_waiting() {
            // A single node has one view: nothing is refused for leaving it.
            worked |= side.settle(0, engine.durable(), shutting_down);
            if engine.is_stopped() && side.is_waiting() {
                worked |= side.refuse_all(&Refusal::new(
                    RefusalCode::Stopped,
                    format!(
                        "partition 0 stopped before the system record was durable: it may or may \
                         not be written: {}",
                        engine.stop_reason().unwrap_or("stopped")
                    ),
                ));
            }
        }
        match system.feeding() {
            Some(generation) if generation != side.fed => {
                engine.watch_system();
                // The set holds what these held.
                while engine.next_system().is_some() {}
                system.push_fresh(
                    generation,
                    set_of(engine.core().system(), engine.core().applied()),
                    u64::MAX,
                );
                side.fed = generation;
                worked = true;
            }
            Some(generation) => {
                while let Some(applied) = engine.next_system() {
                    system.push(generation, SystemEvent::Applied(applied));
                    worked = true;
                }
            }
            // Nobody takes them: what was kept for the last taker goes.
            None if side.fed != 0 => while engine.next_system().is_some() {},
            None => {}
        }
        worked
    }

    /// Partition 0, as its thread leaves: every system record written and
    /// not yet answered, and every write still in the slot, is refused.
    fn refuse_system(&mut self, refusal: &Refusal) {
        if let Some(side) = self.system.as_mut() {
            side.refuse_all(refusal);
            self.shared.system.close(refusal);
        }
    }

    fn take_fence_writes(&mut self) -> bool {
        let slot = &self.shared.parts[self.id as usize].fence;
        if !slot.has_news() {
            return false;
        }
        for write in slot.take_writes() {
            let res = if write.fenced {
                self.engine.fence_read_only(write.epoch)
            } else {
                self.engine.unfence_read_only(write.epoch)
            };
            match res {
                Ok(lsn) => self.fence.wait(0, lsn, write.answer),
                Err(refusal) => {
                    let _ = write.answer.try_send(Err(refusal));
                }
            }
        }
        self.shared.parts[self.id as usize]
            .fence
            .publish(self.engine.read_only_fence());
        true
    }

    fn fence_after_tick(&mut self) -> bool {
        if !self.fence.is_waiting() {
            return false;
        }
        let mut worked = self.fence.settle(0, self.engine.durable(), shutting_down);
        if self.engine.is_stopped() && self.fence.is_waiting() {
            worked |= self.fence.refuse_all(&Refusal::new(
                RefusalCode::Stopped,
                format!(
                    "partition {} stopped before the fence record was durable: {}",
                    self.id,
                    self.engine.stop_reason().unwrap_or("stopped")
                ),
            ));
        }
        self.shared.parts[self.id as usize]
            .fence
            .publish(self.engine.read_only_fence());
        worked
    }

    fn refuse_fence(&mut self, refusal: &Refusal) {
        self.fence.refuse_all(refusal);
        self.shared.parts[self.id as usize].fence.close(refusal);
    }

    /// Hands out everything the engine releases, and wakes the edges that
    /// got something.
    fn release(&mut self) -> bool {
        let mut any = false;
        let mut release_now: Option<Nanos> = None;
        let incarnation = self.engine.incarnation();
        while let Some((token, outcome, release)) = self.engine.next_released() {
            #[cfg(feature = "latency-breakdown")]
            if outcome.is_answer() && matches!(token.token, Token::Edge { .. }) {
                self.engine_at = stamp_now();
            }
            any = true;
            let released = Some(EdgeRelease {
                incarnation,
                release,
            });
            self.deliver(token, outcome, released, &mut release_now);
        }
        let counts = &self.shared.parts[self.id as usize].path_counts;
        for edge in self.touched.drain(..) {
            if let Some(port) = self.shared.edge(edge) {
                port.wake_with(Some(counts));
            }
        }
        any
    }

    /// Under the fair queue or priority admission, takes an unsubscribe or a
    /// drop just pulled from the queue instead of staging it, and gives back
    /// any other request, to be staged, with its token if it is a subscribe.
    ///
    /// An unsubscribe or a drop can only reduce work, so it is never refused
    /// or let go for want of room in the staging queues (D148, D150). It goes
    /// to the engine at once, unless a subscribe of its token is staged
    /// still: then it waits to follow the last such subscribe in, so that the
    /// engine never gets it before the subscribe it ends, however the
    /// staging queues order their requests. A subscribe sent after it under
    /// the same token, which a port does not send, could only be ended by it
    /// too early, never kept.
    fn take_end(
        &mut self,
        request: Request<A>,
        intake_now: &mut Option<Nanos>,
    ) -> Option<(Request<A>, Option<Token<A>>)> {
        match &request {
            Request::Unsubscribe { to, .. } | Request::Drop { to, .. } => {
                match self.staged_subscribes.get_mut(to) {
                    Some(staged) => staged.ends.push(request),
                    None => self.offer_end(request, intake_now),
                }
                None
            }
            Request::Subscribe { to, .. } => {
                let to = to.clone();
                Some((request, Some(to)))
            }
            _ => Some((request, None)),
        }
    }

    /// Notes that the subscribe of `token`, if it is one, has been staged.
    fn staged(&mut self, token: Option<Token<A>>) {
        if let Some(token) = token {
            self.staged_subscribes
                .entry(token)
                .or_insert_with(|| StagedSubscribe {
                    subscribes: 0,
                    ends: Vec::new(),
                })
                .subscribes += 1;
        }
    }

    /// Called as a staged request is handed to the engine: for the last
    /// staged subscribe of its token, gives back the unsubscribes and drops
    /// that are to follow it in.
    fn unstage(&mut self, request: &Request<A>) -> Vec<Request<A>> {
        let Request::Subscribe { to, .. } = request else {
            return Vec::new();
        };
        let Some(staged) = self.staged_subscribes.get_mut(to) else {
            return Vec::new();
        };
        staged.subscribes -= 1;
        if staged.subscribes > 0 {
            return Vec::new();
        }
        self.staged_subscribes
            .remove(to)
            .map(|staged| staged.ends)
            .unwrap_or_default()
    }

    /// Hands the engine an unsubscribe or a drop that passed the staging
    /// queues by.
    fn offer_end(&mut self, request: Request<A>, intake_now: &mut Option<Nanos>) {
        #[cfg(feature = "latency-breakdown")]
        self.stamp_dequeue_partition(&request);
        self.offer(request, intake_now);
    }

    fn offer(&mut self, request: Request<A>, intake_now: &mut Option<Nanos>) {
        match request {
            Request::Command {
                to,
                key,
                principal,
                tenant,
                meta,
                command,
            } => {
                let at = if self.shared.cfg.latency_histograms {
                    *intake_now.get_or_insert_with(|| self.shared.clock.now())
                } else {
                    0
                };
                if !self.engine.is_stopped() {
                    let approx_bytes = 64u64
                        .saturating_add(key.len() as u64)
                        .saturating_add(principal.len() as u64)
                        .saturating_add(tenant.len() as u64)
                        .saturating_add(std::mem::size_of_val(&command) as u64);
                    if let Err(refusal) = self.shared.check_client_write_watermark(approx_bytes) {
                        self.deliver(
                            Stamped::command(to, at),
                            Outcome::Refused(refusal),
                            None,
                            &mut None,
                        );
                        return;
                    }
                }
                let (idem, promise, causal) = meta.unpack();
                let promise = resolve_command_promise(promise, Promise::Durable);
                let stamped = Stamped::command(to, at);
                self.mark(&stamped);
                let caller = Caller::new(&key, &principal, &tenant);
                let cmd_meta = causal.map(|env| zr_engine::CommandMeta::new(*env));
                self.engine
                    .command_with_meta(stamped, &caller, idem, command, cmd_meta, promise);
            }
            Request::Query {
                to,
                key,
                principal,
                tenant,
                meta,
                query,
            } => {
                let (after, after_incarnation, promise) = meta.unpack();
                let promise = resolve_read_point(promise);
                let stamped = Stamped::plain(to);
                self.mark(&stamped);
                let caller = Caller::new(&key, &principal, &tenant);
                self.engine.query_with_incarnation(
                    stamped,
                    &caller,
                    after,
                    after_incarnation,
                    query,
                    promise,
                );
            }
            Request::Signal { to, key, payload } => {
                let stamped = Stamped::plain(to);
                self.mark(&stamped);
                self.engine.signal(stamped, &key, payload);
            }
            Request::Subscribe {
                to,
                key,
                caller,
                after,
                after_incarnation,
                promise,
            } => {
                let promise = resolve_read_point(promise);
                let stamped = Stamped::plain(to);
                if after.is_none() && after_incarnation.is_some() {
                    self.deliver(
                        stamped,
                        Outcome::Refused(Refusal::new(
                            RefusalCode::BadMessage,
                            "an incarnation of \"after\" requires an \"after\" mark",
                        )),
                        None,
                        &mut None,
                    );
                } else if let Some(caller) = caller {
                    self.mark(&stamped);
                    self.engine.subscribe_as_with(
                        stamped,
                        &caller,
                        &key,
                        after.map(|mark| *mark),
                        after_incarnation,
                        promise,
                    );
                } else if let Some(after) = after {
                    self.engine.subscribe_after_with_incarnation(
                        stamped,
                        &key,
                        *after,
                        after_incarnation,
                        promise,
                    );
                } else {
                    self.engine.subscribe_with(stamped, &key, promise);
                }
            }
            Request::Unsubscribe { to, key } => {
                self.engine.unsubscribe(Stamped::plain(to), &key);
            }
            Request::WaitDurable {
                to,
                incarnation,
                lsn,
            } => {
                self.engine
                    .wait_durable(Stamped::plain(to), incarnation, lsn);
            }
            Request::Boundaries { to, since } => {
                self.engine.boundaries(Stamped::plain(to), since);
            }
            Request::Drop { to, key } => {
                self.engine.drop_subscription(&Stamped::plain(to), &key);
            }
        }
        self.current = None;
    }

    fn mark(&mut self, stamped: &Stamped<A>) {
        if let Token::Edge {
            edge,
            generation,
            conn,
            request,
        } = stamped.token
        {
            self.current = Some((edge, generation, conn, request, stamped.arrived));
            self.taken = self.engine.taken();
        }
    }

    fn touch(&mut self, edge: u32) {
        if !self.touched.contains(&edge) {
            self.touched.push(edge);
        }
    }

    #[cfg(feature = "latency-breakdown")]
    fn stamp_dequeue_partition(&self, request: &Request<A>) {
        if matches!(request, Request::Drop { .. }) {
            return;
        }
        if let Token::Edge {
            edge,
            generation,
            conn,
            request,
        } = request.to()
            && let Some(port) = self.shared.edge(*edge)
        {
            port.stamps
                .stamp_dequeue_partition(*generation, *conn, *request, stamp_now());
        }
    }

    fn deliver(
        &mut self,
        stamped: Stamped<A>,
        outcome: Outcome<A>,
        released: Option<EdgeRelease>,
        release_now: &mut Option<Nanos>,
    ) {
        #[cfg(feature = "latency-breakdown")]
        let engine_at = std::mem::replace(&mut self.engine_at, 0);
        if stamped.arrived != 0 && outcome.is_answer() {
            let now = *release_now.get_or_insert_with(|| self.shared.clock.now());
            if let Some(elapsed) = stamped.elapsed(now) {
                self.shared.parts[self.id as usize].latency.record(elapsed);
            }
        }
        match stamped.token {
            Token::Slot { tx, .. } => tx.fill(outcome),
            Token::Stream(tx) => match tx.stream.offer(outcome) {
                Offer::Taken => {}
                Offer::Full(Outcome::Push { key, place, .. }) => {
                    // The subscriber is not reading. End the subscription
                    // rather than hold more for it; the stream takes nothing
                    // after its last item, so no later item slips through.
                    self.engine
                        .drop_subscription(&Stamped::plain(Token::Stream(tx.clone())), &key);
                    // The subscriber who hears of it sees it counted.
                    self.publish();
                    tx.stream.end(Outcome::Lagged {
                        key,
                        position: place.position(),
                    });
                }
                Offer::Gone(Outcome::Push { key, .. }) => {
                    self.engine
                        .drop_subscription(&Stamped::plain(Token::Stream(tx.clone())), &key);
                }
                Offer::Full(_) | Offer::Gone(_) => {}
            },
            Token::Edge {
                edge,
                generation,
                conn,
                request,
            } => {
                let Some(port) = self.shared.edge(edge).cloned() else {
                    return;
                };
                if port.closed.load(Ordering::Relaxed) {
                    // Nobody reads this port any more.
                    if let Outcome::Push { key, .. } = &outcome {
                        self.engine.drop_subscription(
                            &Stamped::plain(Token::Edge {
                                edge,
                                generation,
                                conn,
                                request,
                            }),
                            key,
                        );
                    }
                    return;
                }
                if outcome.is_answer() {
                    #[cfg(feature = "latency-breakdown")]
                    port.stamps.stamp_engine_and_reply_enqueue(
                        generation,
                        conn,
                        request,
                        engine_at,
                        stamp_now(),
                    );
                    port.answer_released_from(
                        Some(self.id),
                        Some(&self.shared.parts[self.id as usize].path_counts),
                        generation,
                        EdgeEvent::Outcome {
                            conn,
                            request,
                            outcome,
                        },
                        released,
                    );
                } else if matches!(outcome, Outcome::Push { .. }) {
                    if let Err(event) = port.item_released_gen(
                        generation,
                        EdgeEvent::Outcome {
                            conn,
                            request,
                            outcome,
                        },
                        released,
                    ) {
                        let EdgeEvent::Outcome {
                            outcome: Outcome::Push { key, place, .. },
                            ..
                        } = event
                        else {
                            return;
                        };
                        let position = place.position();
                        // The edge is not keeping up. The subscription ends
                        // here, and the items the engine holds for it go,
                        // so that nothing follows the one that was lost.
                        // Its subscriber is told so.
                        self.engine.cut_subscription(
                            &Stamped::plain(Token::Edge {
                                edge,
                                generation,
                                conn,
                                request,
                            }),
                            &key,
                        );
                        self.publish();
                        port.spill_released_gen(
                            generation,
                            EdgeEvent::Outcome {
                                conn,
                                request,
                                outcome: Outcome::Lagged { key, position },
                            },
                            released,
                        );
                    }
                } else {
                    port.notice_released_gen(
                        generation,
                        EdgeEvent::Outcome {
                            conn,
                            request,
                            outcome,
                        },
                        released,
                    );
                }
                self.touch(edge);
            }
        }
    }

    /// Answers a request without the engine.
    fn refuse(&mut self, request: Request<A>, refusal: Refusal) {
        match request {
            Request::Command { to, .. }
            | Request::Query { to, .. }
            | Request::Signal { to, .. }
            | Request::Subscribe { to, .. }
            | Request::Unsubscribe { to, .. }
            | Request::WaitDurable { to, .. }
            | Request::Boundaries { to, .. } => {
                self.deliver(
                    Stamped::plain(to),
                    Outcome::Refused(refusal),
                    None,
                    &mut None,
                );
            }
            Request::Drop { .. } => {}
        }
    }

    fn after_panic(&mut self, payload: &(dyn Any + Send)) {
        #[cfg(test)]
        crate::trip::at(&self.shared, self.id, crate::trip::Place::AfterPanic);
        let reason = format!("the partition failed: {}", panic_text(payload));
        // The request in hand is answered here only if the engine never
        // took it: then its token went with the panic and nothing else
        // answers it. A request the engine took has its answer there
        // already, as when the application panics while it publishes what
        // was just decided, and the halt below settles what that answer is.
        // A second one from here would be one too many (DX11201).
        let lost = self.current.filter(|_| self.engine.taken() == self.taken);
        // What the application left behind cannot be trusted. Nothing more
        // is decided on it; the log has what was durable.
        self.engine.halt(reason.clone());
        if let Some((edge, generation, conn, request, arrived)) = lost {
            // No longer in hand from here on: whatever becomes of this
            // answer, nobody gives the request another (DX11220).
            self.current = None;
            let refusal = Refusal::new(RefusalCode::Internal, reason);
            let mut release_now = None;
            self.deliver(
                Stamped {
                    token: Token::Edge {
                        edge,
                        generation,
                        conn,
                        request,
                    },
                    arrived,
                },
                Outcome::Refused(refusal),
                None,
                &mut release_now,
            );
        }
        self.current = None;
    }

    /// The thread failed outside its turns, and does not go on. Health is
    /// told why, nothing more is decided, and nobody is left waiting: what
    /// the engine holds is handed out, the queue is closed, and whoever is
    /// in it is told that the partition stopped. Each step has a guard of
    /// its own, so that one that fails does not keep the next from being
    /// made (DX11220).
    fn give_up(&mut self, payload: &(dyn Any + Send)) {
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let mut reason = format!("the partition's thread failed: {}", panic_text(payload));
        // First of all where health reads it, so that nothing below can
        // keep it from there. A reason given before stays in front: it is
        // where the trouble began.
        {
            let mut told = me
                .reason
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let earlier = told
                .clone()
                .or_else(|| self.engine.stop_reason().map(str::to_string));
            if let Some(earlier) = earlier {
                reason = format!("{earlier}; then {reason}");
            }
            *told = Some(reason.clone());
        }
        me.stopped.store(true, Ordering::SeqCst);
        self.reported_stop = true;
        guarded(|| self.close_resident_slot(ResidentExit::EngineStopped));
        // Whatever the thread was doing cannot be trusted either. Nothing
        // that was not durable is acknowledged: the engine refuses it.
        guarded(|| self.engine.halt(reason.clone()));
        // The request in hand, if its token went with a panic and its
        // caller has been told nothing (DX11201).
        let lost = self
            .current
            .take()
            .filter(|_| self.engine.taken() == self.taken);
        let mut release_now = None;
        if let Some((edge, generation, conn, request, arrived)) = lost {
            let refusal = Refusal::new(RefusalCode::Internal, reason.clone());
            guarded(|| {
                self.deliver(
                    Stamped {
                        token: Token::Edge {
                            edge,
                            generation,
                            conn,
                            request,
                        },
                        arrived,
                    },
                    Outcome::Refused(refusal),
                    None,
                    &mut release_now,
                );
            });
        }
        // What the engine holds: the one answer of every request it took,
        // and the notice that ends every subscription.
        loop {
            let next = catch_unwind(AssertUnwindSafe(|| {
                let incarnation = self.engine.incarnation();
                self.engine
                    .next_released()
                    .map(|(t, o, r)| (t, o, incarnation, r))
            }));
            let Ok(Some((token, outcome, incarnation, release))) = next else {
                break;
            };
            let released = Some(EdgeRelease {
                incarnation,
                release,
            });
            guarded(|| self.deliver(token, outcome, released, &mut release_now));
        }
        // From here on senders are told at the door that the partition
        // stopped, and whoever is in the queue is told so here.
        let mut left = Vec::new();
        if let Some(drr) = &mut self.drr {
            drr.drain_all(|tagged| left.push(tagged.item));
        }
        if let Some(pa) = &mut self.priority_admission {
            pa.drain_all(|request| left.push(request));
        }
        for (_, staged) in self.staged_subscribes.drain() {
            left.extend(staged.ends);
        }
        self.rx.close(|request| left.push(request));
        for request in left {
            let refusal = Refusal::new(RefusalCode::Stopped, reason.clone());
            guarded(|| self.refuse(request, refusal));
        }
        guarded(|| self.publish());
        let refusal = Refusal::new(RefusalCode::Stopped, reason.clone());
        guarded(|| self.refuse_system(&refusal));
        guarded(|| self.refuse_fence(&refusal));
        for edge in std::mem::take(&mut self.touched) {
            if let Some(port) = shared.edge(edge) {
                guarded(|| port.wake());
            }
        }
        // Nobody rings for a thread that is gone.
        me.sleeping.store(AWAKE, Ordering::SeqCst);
    }

    fn report_stop(&mut self) {
        if self.reported_stop || !self.engine.is_stopped() {
            return;
        }
        self.reported_stop = true;
        // Whoever learns of the stop from the health report finds it in the
        // counters too.
        self.publish();
        let reason = self.engine.stop_reason().unwrap_or("stopped").to_string();
        self.shared.parts[self.id as usize].report_stop(reason);
    }

    /// Leaves in order: no request is left without an answer, and what was
    /// decided is given the chance to reach the disk.
    fn wind_down(&mut self) {
        #[cfg(test)]
        crate::trip::at(&self.shared, self.id, crate::trip::Place::WindDown);
        self.close_resident_slot(ResidentExit::RuntimeShutdown);
        // From here on senders are refused at the door, and whatever is in
        // the queue is refused here.
        let mut left = Vec::new();
        if let Some(drr) = &mut self.drr {
            drr.drain_all(|tagged| left.push(tagged.item));
        }
        if let Some(pa) = &mut self.priority_admission {
            pa.drain_all(|request| left.push(request));
        }
        for (_, staged) in self.staged_subscribes.drain() {
            left.extend(staged.ends);
        }
        self.rx.close(|request| left.push(request));
        // Each under a guard of its own: a request that cannot be answered
        // does not take the answers of the rest with it. What failed is
        // passed on once they are given (DX11220).
        let mut failed = None;
        for request in left {
            let refused = catch_unwind(AssertUnwindSafe(|| {
                self.refuse(request, shutting_down());
            }));
            if let Err(payload) = refused
                && failed.is_none()
            {
                failed = Some(payload);
            }
        }
        if let Some(payload) = failed {
            resume_unwind(payload);
        }
        if self.system.is_some() {
            // No more system records are taken; those written may still be
            // made durable in the grace below.
            self.shared.system.close(&shutting_down());
        }
        self.shared.parts[self.id as usize]
            .fence
            .close(&shutting_down());
        // Nothing more comes in, so what is built is written as it is.
        self.engine.stop_gathering();
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let deadline = later(Instant::now(), self.shared.cfg.shutdown_grace);
        while !self.engine.is_idle() && !self.engine.is_stopped() {
            // A shutdown that left this thread running has given up on
            // the disk: the call it was held in has ended, and no other
            // is made.
            if me.is_left() {
                guarded(|| self.engine.halt(GAVE_UP));
                break;
            }
            match catch_unwind(AssertUnwindSafe(|| self.turn(false))) {
                Ok(true) => {}
                Ok(false) => {
                    if Instant::now() >= deadline {
                        guarded(|| self.engine.halt(GAVE_UP));
                        break;
                    }
                    guarded(|| self.engine.wait(FLIGHT_NAP));
                }
                Err(payload) => {
                    self.after_panic(&*payload);
                    break;
                }
            }
        }
        guarded(|| self.engine.end_subscriptions(shutting_down()));
        let mut release_now = None;
        loop {
            let next = catch_unwind(AssertUnwindSafe(|| {
                let incarnation = self.engine.incarnation();
                self.engine
                    .next_released()
                    .map(|(t, o, r)| (t, o, incarnation, r))
            }));
            let Ok(Some((token, outcome, incarnation, release))) = next else {
                break;
            };
            let released = Some(EdgeRelease {
                incarnation,
                release,
            });
            guarded(|| self.deliver(token, outcome, released, &mut release_now));
        }
        guarded(|| {
            if self.engine.is_idle() && !self.engine.is_stopped() && !me.is_left() {
                // Everything is durable and nothing more comes: the log is
                // told, so that it opens faster next time (D201). If it
                // cannot record that, its next open does the full work of
                // an open after a crash, which is safe.
                let _ = self.engine.close();
            }
        });
        guarded(|| {
            self.system_after_tick();
        });
        guarded(|| self.refuse_system(&shutting_down()));
        guarded(|| {
            self.fence_after_tick();
        });
        guarded(|| self.refuse_fence(&shutting_down()));
        guarded(|| self.publish());
        guarded(|| self.report_stop());
        let counts = &self.shared.parts[self.id as usize].path_counts;
        for edge in self.touched.drain(..) {
            if let Some(port) = shared.edge(edge) {
                guarded(|| port.wake_with(Some(counts)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_command_promise_and_read_point_without_passing_none_to_engine() {
        assert_eq!(
            resolve_command_promise(Some(Promise::Replicated), Promise::Durable),
            Promise::Replicated
        );
        assert_eq!(
            resolve_command_promise(Some(Promise::Durable), Promise::Durable),
            Promise::Durable
        );
        assert_eq!(
            resolve_command_promise(None, Promise::Durable),
            Promise::Durable
        );
        assert_eq!(
            resolve_command_promise(Some(Promise::Durable), Promise::Replicated),
            Promise::Durable
        );
        assert_eq!(
            resolve_command_promise(Some(Promise::Replicated), Promise::Replicated),
            Promise::Replicated
        );
        assert_eq!(
            resolve_command_promise(None, Promise::Replicated),
            Promise::Replicated
        );

        assert_eq!(
            resolve_read_point(Some(Promise::Replicated)),
            Promise::Replicated
        );
        assert_eq!(resolve_read_point(Some(Promise::Durable)), Promise::Durable);
        assert_eq!(resolve_read_point(None), Promise::Durable);
    }

    #[test]
    fn priority_admission_tick_skips_idle_spins_and_engine_stalls() {
        use crate::priority_admission::{AdmissionClass, PriorityAdmissionConfig};

        let cfg = PriorityAdmissionConfig::new(30, 2, 16, 16).with_strict_cap(true);
        let mut pa = PriorityAdmissionController::<u32>::new(cfg);

        // Idle spins with empty queues must never advance ticks, budgets, or
        // fractional small-budget credit.
        for _ in 0..200 {
            assert!(begin_priority_admission_tick(&mut pa, 64, true).is_none());
        }
        assert_eq!(pa.current_tick(), 0);
        assert_eq!(pa.stats().ticks_executed, 0);
        assert_eq!(pa.stats().capped_tick_budget_total, 0);

        pa.admit(AdmissionClass::Online, 100).unwrap();
        pa.admit(AdmissionClass::BackgroundCatchUp, 1).unwrap();
        pa.admit(AdmissionClass::BackgroundCatchUp, 2).unwrap();

        // Stalled spins while the engine cannot accept must not advance ticks
        // or inflate online wait ticks or small-budget credit.
        for _ in 0..200 {
            assert!(begin_priority_admission_tick(&mut pa, 64, false).is_none());
        }
        assert_eq!(pa.current_tick(), 0);
        assert_eq!(pa.stats().ticks_executed, 0);
        assert_eq!(pa.stats().capped_tick_budget_total, 0);
        assert_eq!(pa.len(), 3);

        // First real tick dispatches online with zero inflated wait and zero
        // spurious small-budget background credit (2 * 30 = 60 < 100).
        let mut cursor = begin_priority_admission_tick(&mut pa, 64, true)
            .expect("tick starts once work is queued and engine can accept");
        assert_eq!(
            pa.next_for_tick(&mut cursor),
            Some((100, AdmissionClass::Online))
        );
        assert_eq!(pa.next_for_tick(&mut cursor), None);
        let report = pa.finish_tick(cursor);
        assert_eq!(report.tick, 0);
        assert_eq!(report.online_dispatched, 1);
        assert_eq!(report.background_dispatched, 0);
        assert_eq!(pa.current_tick(), 1);
        assert_eq!(pa.stats().ticks_executed, 1);
        assert_eq!(pa.stats().peak_online_wait_ticks, 0);
        assert_eq!(pa.stats().capped_tick_budget_total, 2);
    }
}
