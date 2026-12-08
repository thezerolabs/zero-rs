//! Partition-resident drivers: serving attached connections on a partition's
//! own thread without cross-thread hand-offs or wake-ups.
//!
//! A [`Resident`] is installed on a single partition thread via
//! [`Runtime::attach_resident`](crate::Runtime::attach_resident). On every
//! turn the partition thread calls [`Resident::take_in`] (N1), runs its own
//! engine turn (E), and calls [`Resident::hand_out`] (N2), each under its own
//! panic guard. While a resident is mounted the partition thread never parks:
//! where it would park it waits in [`Resident::wait`] under sleep state
//! `IN_POLL`, and where it waits in an `io_uring` ring the ring watches
//! [`Resident::poll_fd`] with a one-shot poll.

use std::fmt;
#[cfg(unix)]
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use zr_core::{App, PartitionId};

use crate::edge::EdgePort;

/// How many idle spin turns pass between OS poller polls in the default
/// (frugal) profile. In [`Profile::Latency`](crate::Profile::Latency) the
/// poller is asked on every turn (constant 1).
pub const IDLE_POLL_EVERY: u32 = 16;

/// Wakes a [`Resident`]'s poller from another thread.
///
/// Calling [`ResidentWaker::wake`] must make [`Resident::wait`] return soon
/// and make the descriptor returned by [`Resident::poll_fd`] (if any)
/// readable. Calling it when the resident is not waiting must be harmless,
/// and a wake issued just before [`Resident::wait`] must remain pending until
/// the poller consumes it.
///
/// Because senders clone the waker handle outside locks and helper I/O threads
/// may finish in-flight writes as a resident detaches, [`ResidentWaker::wake`]
/// may be invoked concurrently with or after the [`Resident`] is dropped;
/// implementations must remain safe and harmless after drop.
pub trait ResidentWaker: Send + Sync + 'static {
    /// Signals the resident's poller to wake.
    fn wake(&self);
}

impl<F: Fn() + Send + Sync + 'static> ResidentWaker for F {
    fn wake(&self) {
        self();
    }
}

/// Tells [`Resident::take_in`] whether to ask its OS poller for newly ready
/// events on this turn.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PollMode {
    /// Ask the poller without waiting (active turn, latency profile, post-ring
    /// wakeup, or every [`IDLE_POLL_EVERY`]-th idle spin turn).
    Poll,
    /// Skip the poller system call on this turn (either the thread just
    /// returned from [`Resident::wait`], which already polled, or this is an
    /// intermediate idle spin turn). Still check the dock flag, timers, and
    /// any work left over from a prior turn.
    SkipPoll,
}

/// How a [`Resident`] is asked to close.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResidentClose {
    /// Drain in-flight work cleanly within the caller's grace period (for
    /// example on server shutdown).
    Drain,
    /// Drop connections and close the dock immediately (for example when the
    /// partition's engine stops or the runtime shuts down).
    Immediate,
}

/// Why a [`Resident`] left its partition thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResidentExit {
    /// Closed cleanly after a close request or once [`Resident::is_done`]
    /// became true.
    Closed,
    /// Panicked during a resident callback; dropped immediately while the
    /// partition continued serving other callers.
    Panicked(String),
    /// Detached immediately because the partition's engine stopped.
    EngineStopped,
    /// Detached because the runtime shut down.
    RuntimeShutdown,
}

/// One partition's resident network driver, run directly on the partition's
/// own thread so commands for that partition cross no thread boundary.
///
/// Implementations live outside `zero-rs-runtime` so the runtime stays free
/// of networking dependencies.
pub trait Resident: Send + 'static {
    /// Runs step N1 (take-in): adopts connections from the dock, polls the OS
    /// poller when `mode == PollMode::Poll`, fires due timers, reads ready
    /// connections up to the turn budget, queues requests through its lent
    /// [`EdgePort`], and flushes cross-partition sends.
    ///
    /// Returns `true` if any work was done on this turn.
    fn take_in(&mut self, mode: PollMode) -> bool;

    /// Runs step N2 (hand-out): polls outcomes from its lent [`EdgePort`],
    /// encodes them, and writes to ready sockets up to the turn budget.
    ///
    /// Returns `true` if any work was done on this turn.
    fn hand_out(&mut self) -> bool;

    /// Whether work cut off by a turn budget (or deferred because the dock's
    /// lock was contended) remains ready without a new OS event.
    ///
    /// When `true`, the partition thread treats the turn as active and does
    /// not sleep before running the next turn.
    fn has_pending_work(&self) -> bool;

    /// Prepares to sleep: flushes the resident's port, marks it sleeping, and
    /// re-checks the port queue, dock, and pending work behind a `SeqCst`
    /// fence.
    ///
    /// Returns `true` if nothing arrived and the partition thread may enter
    /// [`Resident::wait`] (or an `io_uring` wait); returns `false` if work is
    /// waiting and the thread must stay awake.
    fn sleep(&mut self) -> bool;

    /// Waits in the resident's poller for at most `timeout`, returning early
    /// on socket readiness or a call to [`Resident::waker`].
    ///
    /// Implementations must retain any OS readiness events observed during
    /// this wait so the immediately following [`Resident::take_in`] call (which
    /// receives [`PollMode::SkipPoll`] to avoid a redundant poller system call)
    /// can process them.
    fn wait(&mut self, timeout: Duration);

    /// Marks the resident awake again after a sleep or an aborted sleep.
    fn awake(&mut self);

    /// Nearest resident-side deadline (such as a connection idle or write
    /// timeout), if any, so the partition thread bounds its sleep by it.
    fn next_deadline(&self) -> Option<Instant> {
        None
    }

    /// A Unix file descriptor that becomes readable whenever
    /// [`Resident::wait`] would return (for example, an epoll fd).
    ///
    /// When `Some(fd)`, an `io_uring`-backed log watches `fd` with a one-shot
    /// poll while waiting on a write in flight.
    #[cfg(unix)]
    fn poll_fd(&self) -> Option<RawFd> {
        None
    }

    /// A waker other threads (and helper I/O threads) call to interrupt
    /// [`Resident::wait`] and make [`Resident::poll_fd`] readable.
    fn waker(&self) -> Arc<dyn ResidentWaker>;

    /// Asks the resident to close, either draining cleanly or stopping at
    /// once. Called on the partition thread.
    fn close(&mut self, how: ResidentClose);

    /// Whether the resident has finished closing and may be detached and
    /// dropped by the partition thread.
    fn is_done(&self) -> bool;
}

/// Cross-thread hand-off and wake-up counts for an [`EdgePort`] or partition.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PathCounts {
    /// Requests pushed onto a partition queue owned by another thread.
    pub request_handoffs: u64,
    /// Answers pushed onto an edge port owned by another thread.
    pub answer_handoffs: u64,
    /// Wake-ups issued to sleeping partition threads.
    pub partition_wakeups: u64,
    /// Wake-ups issued to sleeping edge or resident ports.
    pub edge_wakeups: u64,
}

impl PathCounts {
    /// Total cross-thread queue hand-offs (`request_handoffs + answer_handoffs`).
    pub fn total_handoffs(&self) -> u64 {
        self.request_handoffs.saturating_add(self.answer_handoffs)
    }

    /// Total cross-thread wake-ups (`partition_wakeups + edge_wakeups`).
    pub fn total_wakeups(&self) -> u64 {
        self.partition_wakeups.saturating_add(self.edge_wakeups)
    }
}

/// Atomic backing counters for [`PathCounts`].
#[derive(Debug, Default)]
pub(crate) struct AtomicPathCounts {
    pub(crate) request_handoffs: AtomicU64,
    pub(crate) answer_handoffs: AtomicU64,
    pub(crate) partition_wakeups: AtomicU64,
    pub(crate) edge_wakeups: AtomicU64,
}

impl AtomicPathCounts {
    pub(crate) fn snapshot(&self) -> PathCounts {
        PathCounts {
            request_handoffs: self.request_handoffs.load(Ordering::Relaxed),
            answer_handoffs: self.answer_handoffs.load(Ordering::Relaxed),
            partition_wakeups: self.partition_wakeups.load(Ordering::Relaxed),
            edge_wakeups: self.edge_wakeups.load(Ordering::Relaxed),
        }
    }
}

/// Small cloneable wake handle for one partition thread, used by edges after
/// placing an attached connection into that partition's dock.
#[derive(Clone)]
pub struct PartitionWake {
    partition: PartitionId,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl PartitionWake {
    pub(crate) fn new(partition: PartitionId, wake: Arc<dyn Fn() + Send + Sync>) -> PartitionWake {
        PartitionWake { partition, wake }
    }

    /// The partition this handle wakes.
    pub fn partition(&self) -> PartitionId {
        self.partition
    }

    /// Wakes the partition thread if it is currently sleeping (`PARKED`,
    /// `IN_RING`, or `IN_POLL`).
    pub fn wake(&self) {
        (self.wake)();
    }
}

impl fmt::Debug for PartitionWake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartitionWake")
            .field("partition", &self.partition)
            .finish_non_exhaustive()
    }
}

/// Control handle for one installed [`Resident`], returned by
/// [`Runtime::attach_resident`](crate::Runtime::attach_resident).
pub struct ResidentHandle {
    partition: PartitionId,
    done: Arc<DoneSignal>,
    wake: PartitionWake,
    request_close: Arc<dyn Fn(ResidentClose) + Send + Sync>,
}

impl ResidentHandle {
    pub(crate) fn new(
        partition: PartitionId,
        done: Arc<DoneSignal>,
        wake: PartitionWake,
        request_close: Arc<dyn Fn(ResidentClose) + Send + Sync>,
    ) -> ResidentHandle {
        ResidentHandle {
            partition,
            done,
            wake,
            request_close,
        }
    }

    /// The partition this resident is attached to.
    pub fn partition(&self) -> PartitionId {
        self.partition
    }

    /// Wakes the partition thread (for example after docking a connection).
    pub fn wake(&self) {
        self.wake.wake();
    }

    /// Returns a cloneable [`PartitionWake`] handle for this partition.
    pub fn partition_wake(&self) -> PartitionWake {
        self.wake.clone()
    }

    /// Requests that the partition thread close this resident and wakes it.
    pub fn close(&self, how: ResidentClose) {
        (self.request_close)(how);
    }

    /// Returns why the resident exited, if it has already been detached.
    pub fn exit(&self) -> Option<ResidentExit> {
        self.done.exit()
    }

    /// Waits up to `timeout` for the resident to be detached from its partition
    /// thread, returning its [`ResidentExit`] if it finished in time.
    pub fn wait(&self, timeout: Duration) -> Option<ResidentExit> {
        self.done.wait(timeout)
    }
}

impl fmt::Debug for ResidentHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResidentHandle")
            .field("partition", &self.partition)
            .field("exit", &self.done.exit())
            .finish_non_exhaustive()
    }
}

/// Completion notifier for one mounted resident instance.
pub(crate) struct DoneSignal {
    exit: Mutex<Option<ResidentExit>>,
    ready: Condvar,
}

impl DoneSignal {
    fn new() -> DoneSignal {
        DoneSignal {
            exit: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    pub(crate) fn complete(&self, exit: ResidentExit) {
        let mut slot = self
            .exit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_none() {
            *slot = Some(exit);
            self.ready.notify_all();
        }
    }

    fn exit(&self) -> Option<ResidentExit> {
        self.exit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn wait(&self, timeout: Duration) -> Option<ResidentExit> {
        let mut slot = self
            .exit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(exit) = slot.clone() {
            return Some(exit);
        }
        let deadline = Instant::now().checked_add(timeout);
        loop {
            if let Some(exit) = slot.clone() {
                return Some(exit);
            }
            let remaining = match deadline {
                Some(end) => match end.checked_duration_since(Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => return None,
                },
                None => timeout,
            };
            slot = match self.ready.wait_timeout(slot, remaining) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }
}

/// A newly attached resident waiting for its partition thread to mount it.
pub(crate) struct PendingResident {
    pub(crate) resident: Box<dyn Resident>,
    pub(crate) done: Arc<DoneSignal>,
}

struct SlotInner {
    occupied: bool,
    closed_for_good: bool,
    pending: Option<PendingResident>,
    close: Option<ResidentClose>,
    active_done: Option<Arc<DoneSignal>>,
}

/// Per-partition hand-off slot between control calls (`attach_resident`,
/// `ResidentHandle::close`) and the partition thread.
pub(crate) struct ResidentSlot {
    has_command: AtomicBool,
    state: Mutex<SlotInner>,
}

impl Default for ResidentSlot {
    fn default() -> ResidentSlot {
        ResidentSlot::new()
    }
}

impl ResidentSlot {
    pub(crate) fn new() -> ResidentSlot {
        ResidentSlot {
            has_command: AtomicBool::new(false),
            state: Mutex::new(SlotInner {
                occupied: false,
                closed_for_good: false,
                pending: None,
                close: None,
                active_done: None,
            }),
        }
    }

    /// Lock-free check for whether an install or close command awaits the
    /// partition thread.
    #[inline]
    pub(crate) fn has_command(&self) -> bool {
        self.has_command.load(Ordering::Acquire)
    }

    /// Installs `resident` into an empty, open slot, returning its completion
    /// signal.
    pub(crate) fn attach(
        &self,
        resident: Box<dyn Resident>,
    ) -> Result<Arc<DoneSignal>, &'static str> {
        let mut inner = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.closed_for_good {
            return Err("partition is stopped or shutting down");
        }
        if inner.occupied {
            return Err("partition already has a resident");
        }
        let done = Arc::new(DoneSignal::new());
        inner.occupied = true;
        inner.pending = Some(PendingResident {
            resident,
            done: done.clone(),
        });
        inner.close = None;
        inner.active_done = Some(done.clone());
        self.has_command.store(true, Ordering::Release);
        Ok(done)
    }

    /// Requests that the currently mounted (or pending) resident matching
    /// `target` close. Returns `true` if the command was recorded and the
    /// caller should wake the partition thread.
    pub(crate) fn request_close(&self, target: &Arc<DoneSignal>, how: ResidentClose) -> bool {
        let mut inner = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !inner
            .active_done
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, target))
        {
            return false;
        }
        match inner.close {
            None => inner.close = Some(how),
            Some(ResidentClose::Drain) if how == ResidentClose::Immediate => {
                inner.close = Some(ResidentClose::Immediate);
            }
            Some(_) => {}
        }
        self.has_command.store(true, Ordering::Release);
        true
    }

    /// Removes and returns an unmounted pending resident matching `target`
    /// when no partition thread exists to take it.
    pub(crate) fn cancel_pending(&self, target: &Arc<DoneSignal>) -> Option<PendingResident> {
        let mut inner = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let matches = inner
            .pending
            .as_ref()
            .is_some_and(|pending| Arc::ptr_eq(&pending.done, target));
        if !matches {
            return None;
        }
        let pending = inner.pending.take();
        inner.occupied = false;
        inner.close = None;
        inner.active_done = None;
        self.has_command.store(false, Ordering::Release);
        pending
    }

    /// Removes and returns any unmounted pending resident without closing the
    /// slot permanently, used when a group replica stops or parks in its
    /// empty-slot shell so a racing `attach_resident` cannot be left behind or
    /// mounted onto a stopped/retired slot.
    pub(crate) fn take_pending(&self) -> Option<PendingResident> {
        let mut inner = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pending = inner.pending.take();
        if pending.is_some() {
            inner.occupied = false;
            inner.active_done = None;
        }
        inner.close = None;
        self.has_command.store(false, Ordering::Release);
        pending
    }

    /// Takes any pending install and close command on the partition thread.
    pub(crate) fn take_commands(&self) -> (Option<PendingResident>, Option<ResidentClose>) {
        let mut inner = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pending = inner.pending.take();
        let close = inner.close.take();
        self.has_command.store(false, Ordering::Release);
        (pending, close)
    }

    /// Releases the slot after the partition thread has detached and dropped
    /// the active resident, notifying any waiters on `done`.
    pub(crate) fn finish_active(&self, done: &Arc<DoneSignal>, exit: ResidentExit) {
        {
            let mut inner = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if inner
                .active_done
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, done))
            {
                inner.occupied = false;
                inner.close = None;
                inner.active_done = None;
            }
        }
        done.complete(exit);
    }

    /// Permanently closes the slot to future residents (called when the
    /// partition's engine stops or the runtime shuts down) and returns any
    /// unmounted pending resident so the caller can close and drop it outside
    /// the lock.
    pub(crate) fn mark_closed(&self) -> Option<PendingResident> {
        let mut inner = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.closed_for_good = true;
        let pending = inner.pending.take();
        if pending.is_some() {
            inner.occupied = false;
            inner.close = None;
            inner.active_done = None;
        }
        self.has_command.store(false, Ordering::Release);
        pending
    }
}

/// Per-partition slot holding a runtime-owned resident [`EdgePort`] between
/// lendings so a second server on the same runtime reuses the same port id
/// without consuming another slot from `max_edges`.
pub(crate) enum ResidentPortSlot<A: App> {
    /// No resident port has been allocated for this partition yet.
    Unallocated,
    /// A thread is allocating this partition's resident port outside the lock.
    Allocating,
    /// The partition's resident port is currently lent out.
    Lent,
    /// The partition's resident port was cleanly returned and is ready to lend
    /// again with the same port id.
    Available(Box<EdgePort<A>>),
    /// The partition's resident port was dropped without being returned (for
    /// example after a resident panic) and is gone for the runtime's life.
    Lost,
}
