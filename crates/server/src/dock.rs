//! Connection hand-over dock between edge threads and partition residents,
//! plus return tickets and per-resident telemetry blocks.
//!
//! Each partition owns one [`Dock`] shared with every edge thread. An edge
//! reserves a bounded place ([`PlaceGuard`]) before detaching a native
//! connection from its poller and pushes the whole [`Conn`] into the dock;
//! the partition's resident adopts waiting connections without ever blocking
//! on the dock's lock (`try_lock`). Dropping a [`PlaceGuard`] releases the
//! dock place and returns a [`ReturnTicket`] to the accepting edge so
//! per-edge and per-address connection limits stay exact until the connection
//! ends.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};

use mio::Waker;
use zr_base::{AtomicHistogram, Histogram, Latency};
#[cfg(feature = "latency-breakdown")]
use zr_core::Nanos;
use zr_core::{PartitionId, RefusalCode};
use zr_runtime::PartitionWake;

use crate::conn::Conn;
use crate::door::Source;
use crate::stats::Label;

/// Accounting entry returned to the accepting edge when a lent attached
/// connection closes (either on its partition resident or while waiting in a
/// closing dock).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReturnTicket {
    /// Per-address source entry held by the accepting edge's [`Sources`].
    ///
    /// [`Sources`]: crate::door::Sources
    pub(crate) source: Option<Source>,
    /// Protocol label counted in the accepting edge's open-connection table.
    pub(crate) label: Option<Label>,
}

#[derive(Default)]
struct ReturnInner {
    tickets: VecDeque<ReturnTicket>,
    closed: bool,
}

/// Per-edge queue of [`ReturnTicket`]s pushed when lent attached connections
/// end.
///
/// The accepting edge checks an atomic flag at the top of each turn (paying
/// no lock when nothing closed) and drains returned tickets before counting
/// newly accepted connections. Because each ticket corresponds to one lent
/// connection counted against `max_connections`, the queue is bounded by the
/// edge's connection limit.
pub(crate) struct ReturnQueue {
    has_pending: AtomicBool,
    waker: Option<Arc<Waker>>,
    inner: Mutex<ReturnInner>,
}

impl ReturnQueue {
    /// Creates an open, empty return queue with no edge waker.
    pub(crate) fn new() -> ReturnQueue {
        ReturnQueue {
            has_pending: AtomicBool::new(false),
            waker: None,
            inner: Mutex::new(ReturnInner::default()),
        }
    }

    /// Creates an open, empty return queue that wakes `waker` whenever tickets
    /// arrive on an empty queue so the owning edge reclaims them promptly.
    pub(crate) fn with_waker(waker: Arc<Waker>) -> ReturnQueue {
        ReturnQueue {
            has_pending: AtomicBool::new(false),
            waker: Some(waker),
            inner: Mutex::new(ReturnInner::default()),
        }
    }

    /// Returns `ticket` to the accepting edge, unless that edge has already
    /// stopped.
    pub(crate) fn push(&self, ticket: ReturnTicket) {
        let should_wake = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.closed {
                return;
            }
            inner.tickets.push_back(ticket);
            !self.has_pending.swap(true, Ordering::AcqRel)
        };
        if should_wake && let Some(waker) = &self.waker {
            let _ = waker.wake();
        }
    }

    /// Whether at least one ticket is waiting to be reclaimed by the edge.
    pub(crate) fn has_pending(&self) -> bool {
        self.has_pending.load(Ordering::Acquire)
    }

    /// Moves all waiting tickets into `out`.
    pub(crate) fn drain(&self, out: &mut Vec<ReturnTicket>) {
        if !self.has_pending.load(Ordering::Acquire) {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        out.extend(inner.tickets.drain(..));
        self.has_pending.store(false, Ordering::Release);
    }

    /// Stops accepting tickets once the owning edge has ended, freeing any
    /// queued entries.
    pub(crate) fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.closed = true;
        inner.tickets.clear();
        self.has_pending.store(false, Ordering::Release);
    }
}

/// Why [`Dock::reserve`] refused to reserve an attached-connection place.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReserveError {
    /// The partition already holds `max_attached` attached or docked
    /// connections.
    Full,
    /// The dock closed because the server is shutting down.
    ShuttingDown,
    /// The dock closed because the partition's resident ended or stopped.
    Closed,
    /// The dock is closed because this node does not hold a running thread for
    /// this partition slot.
    Unheld,
}

/// Ownership guard for one reserved place in a partition's [`Dock`].
///
/// Dropping this guard always decrements the dock's taken count and, once a
/// [`ReturnTicket`] has been attached, pushes that ticket back to the
/// accepting edge's [`ReturnQueue`]. A place therefore cannot leak on panic,
/// rollback, or shutdown.
pub(crate) struct PlaceGuard {
    dock: Arc<Dock>,
    ticket: Option<(Arc<ReturnQueue>, ReturnTicket)>,
}

impl PlaceGuard {
    /// Attaches the accepting edge's return queue and ticket once the edge
    /// commits to handing the connection over.
    pub(crate) fn attach_ticket(&mut self, returns: Arc<ReturnQueue>, ticket: ReturnTicket) {
        self.ticket = Some((returns, ticket));
    }

    /// Detaches and returns the attached ticket during a failed hand-over
    /// rollback so dropping the guard frees only the dock place.
    pub(crate) fn cancel_ticket(&mut self) -> Option<ReturnTicket> {
        self.ticket.take().map(|(_, ticket)| ticket)
    }
}

impl Drop for PlaceGuard {
    fn drop(&mut self) {
        self.dock.taken.fetch_sub(1, Ordering::AcqRel);
        if let Some((returns, ticket)) = self.ticket.take() {
            returns.push(ticket);
        }
    }
}

/// An established TCP/TLS native connection waiting in a partition's dock
/// together with its place guard and the edge's trust-reload generation at the
/// moment of hand-over.
pub(crate) struct DockedConn {
    pub(crate) conn: Conn,
    pub(crate) guard: PlaceGuard,
    pub(crate) trusted_at: u64,
    #[cfg(feature = "latency-breakdown")]
    pub(crate) last_read_at: Option<Nanos>,
}

impl std::fmt::Debug for DockedConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DockedConn")
            .field("id", &self.conn.state.id())
            .field("trusted_at", &self.trusted_at)
            .finish_non_exhaustive()
    }
}

/// Outcome of a non-blocking [`Dock::try_take`] call on a partition thread.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum TryTake {
    /// No connection was waiting (checked without taking the lock).
    Empty,
    /// An edge thread held the dock lock; retry on the next turn.
    Contended,
    /// Took `usize` connections and emptied the dock.
    Done(usize),
    /// Took `usize` connections (hitting the per-turn adoption limit) and
    /// more remain waiting in the dock.
    More(usize),
}

struct DockInner {
    open: bool,
    shutting_down: bool,
    waiting: VecDeque<DockedConn>,
}

/// Per-partition hand-over queue shared by all edge threads and the
/// partition's resident.
pub(crate) struct Dock {
    max_attached: usize,
    taken: AtomicUsize,
    has_waiting: AtomicBool,
    open: AtomicBool,
    shutting_down: AtomicBool,
    unheld: AtomicBool,
    wake: PartitionWake,
    inner: Mutex<DockInner>,
}

impl Dock {
    /// Creates an open dock for a partition with capacity `max_attached` and
    /// partition thread waker `wake`.
    pub(crate) fn new(max_attached: usize, wake: PartitionWake) -> Arc<Dock> {
        Arc::new(Dock {
            max_attached,
            taken: AtomicUsize::new(0),
            has_waiting: AtomicBool::new(false),
            open: AtomicBool::new(true),
            shutting_down: AtomicBool::new(false),
            unheld: AtomicBool::new(false),
            wake,
            inner: Mutex::new(DockInner {
                open: true,
                shutting_down: false,
                waiting: VecDeque::new(),
            }),
        })
    }

    /// Creates a permanently closed dock for an unheld group partition slot so
    /// native `ATTACH(p)` immediately receives [`ReserveError::Unheld`].
    pub(crate) fn new_unheld(max_attached: usize, wake: PartitionWake) -> Arc<Dock> {
        Arc::new(Dock {
            max_attached,
            taken: AtomicUsize::new(0),
            has_waiting: AtomicBool::new(false),
            open: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            unheld: AtomicBool::new(true),
            wake,
            inner: Mutex::new(DockInner {
                open: false,
                shutting_down: false,
                waiting: VecDeque::new(),
            }),
        })
    }

    /// Reserves one place in this partition's dock without waiting on the
    /// dock mutex.
    pub(crate) fn reserve(self: &Arc<Dock>) -> Result<PlaceGuard, ReserveError> {
        if !self.open.load(Ordering::Acquire) {
            return Err(self.closed_error());
        }
        let reserved = self
            .taken
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max_attached).then_some(n + 1)
            });
        if reserved.is_err() {
            return Err(ReserveError::Full);
        }
        if !self.open.load(Ordering::Acquire) {
            self.taken.fetch_sub(1, Ordering::AcqRel);
            return Err(self.closed_error());
        }
        Ok(PlaceGuard {
            dock: Arc::clone(self),
            ticket: None,
        })
    }

    fn closed_error(&self) -> ReserveError {
        if self.shutting_down.load(Ordering::Acquire) {
            ReserveError::ShuttingDown
        } else if self.unheld.load(Ordering::Acquire) {
            ReserveError::Unheld
        } else {
            ReserveError::Closed
        }
    }

    /// Places a detached connection into the dock and wakes the partition's
    /// thread.
    ///
    /// If the dock closed after [`Dock::reserve`], returns the connection back
    /// to the caller along with the refusal code (`ShuttingDown` or `Stopped`)
    /// so the edge can re-register it and reply `ATTACHED` with that code.
    pub(crate) fn push(&self, docked: DockedConn) -> Result<(), Box<(DockedConn, RefusalCode)>> {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let inner = poisoned.into_inner();
                let code = if inner.shutting_down || self.shutting_down.load(Ordering::Acquire) {
                    RefusalCode::ShuttingDown
                } else {
                    RefusalCode::Stopped
                };
                return Err(Box::new((docked, code)));
            }
        };
        if !inner.open {
            let code = if inner.shutting_down {
                RefusalCode::ShuttingDown
            } else {
                RefusalCode::Stopped
            };
            return Err(Box::new((docked, code)));
        }
        inner.waiting.push_back(docked);
        self.has_waiting.store(true, Ordering::SeqCst);
        drop(inner);
        // Pairs with the fence in `Partition::serve` / `ServerResident::sleep`
        // so the partition either observes `has_waiting` or this wake sees its
        // sleep state.
        fence(Ordering::SeqCst);
        self.wake.wake();
        Ok(())
    }

    /// Non-blocking adoption step called on the partition thread during
    /// `take_in`: takes up to `limit` waiting connections without ever
    /// blocking on the dock mutex.
    pub(crate) fn try_take(&self, limit: usize, out: &mut Vec<DockedConn>) -> TryTake {
        if !self.has_waiting.load(Ordering::Acquire) {
            return TryTake::Empty;
        }
        let mut inner = match self.inner.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return TryTake::Contended,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        };
        let mut taken = 0;
        while taken < limit {
            let Some(docked) = inner.waiting.pop_front() else {
                break;
            };
            out.push(docked);
            taken += 1;
        }
        let more = !inner.waiting.is_empty();
        self.has_waiting.store(more, Ordering::Release);
        if more {
            TryTake::More(taken)
        } else {
            TryTake::Done(taken)
        }
    }

    /// Closes the dock and drops every waiting connection outside the lock,
    /// recovering cleanly even if a panic poisoned the dock's mutex.
    pub(crate) fn close(&self, shutting_down: bool) {
        if shutting_down {
            self.shutting_down.store(true, Ordering::SeqCst);
        }
        self.open.store(false, Ordering::SeqCst);
        let drained: Vec<DockedConn> = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.open = false;
            inner.shutting_down |= shutting_down;
            self.has_waiting.store(false, Ordering::Release);
            inner.waiting.drain(..).collect()
        };
        // Dropping outside the lock lets every PlaceGuard release its place
        // and return its ticket without holding the dock mutex.
        drop(drained);
    }

    /// Whether at least one connection is waiting to be adopted.
    pub(crate) fn has_waiting(&self) -> bool {
        self.has_waiting.load(Ordering::Acquire)
    }

    /// Wakes the partition thread directly (used when delivering check changes
    /// or shutdown signals to residents).
    pub(crate) fn wake_partition(&self) {
        fence(Ordering::SeqCst);
        self.wake.wake();
    }

    /// Number of currently reserved places (waiting plus adopted).
    #[cfg(test)]
    pub(crate) fn taken(&self) -> usize {
        self.taken.load(Ordering::Acquire)
    }

    /// Whether the dock is still open for new hand-overs.
    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    /// Poisons the dock mutex from a helper thread for recovery tests.
    #[cfg(test)]
    pub(crate) fn poison_for_test(self: &Arc<Dock>) {
        let dock = Arc::clone(self);
        let _ = std::thread::spawn(move || {
            let _guard = dock.inner.lock().unwrap();
            panic!("intentional dock lock poison for test");
        })
        .join();
    }
}

/// Snapshot of one partition resident's counters and turn timing, returned by
/// [`Server::resident_stats`](crate::Server::resident_stats).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResidentStats {
    /// The partition this resident serves.
    pub partition: PartitionId,
    /// Attached connections currently held by this resident.
    pub attached: u64,
    /// Requests on attached connections forwarded to another partition.
    pub foreign: u64,
    /// Number of `take_in` turns that performed work.
    pub take_in_turns: u64,
    /// Cumulative nanoseconds spent in `take_in`.
    pub take_in_nanos: u64,
    /// Longest single `take_in` turn in nanoseconds.
    pub take_in_max_nanos: u64,
    /// Number of `hand_out` turns that performed work.
    pub hand_out_turns: u64,
    /// Cumulative nanoseconds spent in `hand_out`.
    pub hand_out_nanos: u64,
    /// Longest single `hand_out` turn in nanoseconds.
    pub hand_out_max_nanos: u64,
    /// Connections dropped by this resident because serving, delivering,
    /// closing, or encoding outcomes for them panicked. Preserved if the
    /// resident later dies.
    pub connection_panics: u64,
    /// Bytes currently held in TCP transport links on this resident. Reset to
    /// `0` when the resident closes or dies.
    pub link_bytes: u64,
    /// Whether this resident has died (for example from a panic).
    pub dead: bool,
    /// Summary of request latencies in nanoseconds observed by this resident.
    pub latency: Latency,
}

/// Per-resident atomic telemetry block published by the partition thread and
/// read without locking by [`Server::resident_stats`](crate::Server::resident_stats).
#[derive(Debug, Default)]
pub(crate) struct ResidentBlock {
    attached: AtomicU64,
    foreign: AtomicU64,
    take_in_turns: AtomicU64,
    take_in_nanos: AtomicU64,
    take_in_max_nanos: AtomicU64,
    hand_out_turns: AtomicU64,
    hand_out_nanos: AtomicU64,
    hand_out_max_nanos: AtomicU64,
    connection_panics: AtomicU64,
    link_bytes: AtomicU64,
    dead: AtomicBool,
    latency: AtomicHistogram,
}

impl ResidentBlock {
    /// Records one completed `take_in` turn.
    pub(crate) fn record_take_in(
        &self,
        elapsed_ns: u64,
        worked: bool,
        attached: usize,
        foreign: u64,
    ) {
        let relaxed = Ordering::Relaxed;
        self.attached.store(attached as u64, relaxed);
        self.foreign.store(foreign, relaxed);
        if worked {
            self.take_in_turns.fetch_add(1, relaxed);
            self.take_in_nanos.fetch_add(elapsed_ns, relaxed);
            self.take_in_max_nanos.fetch_max(elapsed_ns, relaxed);
        }
    }

    /// Records one completed `hand_out` turn.
    pub(crate) fn record_hand_out(
        &self,
        elapsed_ns: u64,
        worked: bool,
        attached: usize,
        foreign: u64,
    ) {
        let relaxed = Ordering::Relaxed;
        self.attached.store(attached as u64, relaxed);
        self.foreign.store(foreign, relaxed);
        if worked {
            self.hand_out_turns.fetch_add(1, relaxed);
            self.hand_out_nanos.fetch_add(elapsed_ns, relaxed);
            self.hand_out_max_nanos.fetch_max(elapsed_ns, relaxed);
        }
    }

    /// Records one request latency sample in nanoseconds on the resident thread.
    pub(crate) fn record_latency(&self, nanos: u64) {
        self.latency.record(nanos);
    }

    /// Merges this resident's request latency histogram into `dst`.
    pub(crate) fn merge_latency(&self, dst: &mut Histogram) {
        self.latency.merge_into(dst);
    }

    /// Records one isolated per-connection panic on the resident thread.
    pub(crate) fn record_connection_panic(&self) {
        self.connection_panics.fetch_add(1, Ordering::Relaxed);
    }

    /// Publishes the current TCP link buffer bytes held by this resident.
    pub(crate) fn set_link_bytes(&self, bytes: usize) {
        self.link_bytes.store(bytes as u64, Ordering::Relaxed);
    }

    /// Reads the last-published TCP link buffer bytes held by this resident.
    pub(crate) fn link_bytes(&self) -> u64 {
        self.link_bytes.load(Ordering::Relaxed)
    }

    /// Marks the resident dead and clears its live attached connection count.
    pub(crate) fn died(&self) {
        let relaxed = Ordering::Relaxed;
        self.attached.store(0, relaxed);
        self.link_bytes.store(0, relaxed);
        self.dead.store(true, relaxed);
    }

    /// Clears the live attached connection count on clean resident shutdown.
    pub(crate) fn closed_clean(&self) {
        let relaxed = Ordering::Relaxed;
        self.attached.store(0, relaxed);
        self.link_bytes.store(0, relaxed);
    }

    /// Reads a snapshot of this resident's counters for `partition`.
    pub(crate) fn load(&self, partition: PartitionId) -> ResidentStats {
        let relaxed = Ordering::Relaxed;
        ResidentStats {
            partition,
            attached: self.attached.load(relaxed),
            foreign: self.foreign.load(relaxed),
            take_in_turns: self.take_in_turns.load(relaxed),
            take_in_nanos: self.take_in_nanos.load(relaxed),
            take_in_max_nanos: self.take_in_max_nanos.load(relaxed),
            hand_out_turns: self.hand_out_turns.load(relaxed),
            hand_out_nanos: self.hand_out_nanos.load(relaxed),
            hand_out_max_nanos: self.hand_out_max_nanos.load(relaxed),
            connection_panics: self.connection_panics.load(relaxed),
            link_bytes: self.link_bytes.load(relaxed),
            dead: self.dead.load(relaxed),
            latency: self.latency.summary(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, TcpListener, TcpStream as StdStream};

    use mio::net::TcpStream;
    use zr_core::Nanos;
    use zr_gateway::{Budget, ConnInfo};
    use zr_runtime::Runtime;
    use zr_testkit::Ledger;
    use zr_transport::TcpLink;

    use super::*;
    use crate::conn::Phase;

    fn assert_send<T: Send>() {}

    #[test]
    fn conn_and_docked_conn_are_send() {
        assert_send::<Conn>();
        assert_send::<DockedConn>();
        assert_send::<PlaceGuard>();
        assert_send::<ReturnTicket>();
    }

    fn make_conn() -> (Conn, StdStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = StdStream::connect(addr).unwrap();
        let (socket, _) = listener.accept().unwrap();
        socket.set_nonblocking(true).unwrap();
        let conn = Conn::new(
            TcpStream::from_std(socket),
            Box::new(TcpLink::new(ConnInfo::memory(1))),
            Phase::Closing,
            0,
            Nanos::MAX,
            Budget::unlimited(),
        );
        (conn, peer)
    }

    fn make_wake() -> (Runtime<Ledger>, PartitionWake) {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let wake = runtime.partition_wake(0).unwrap();
        (runtime, wake)
    }

    #[test]
    fn dock_enforces_capacity_and_guard_drop_returns_place_and_ticket() {
        let (runtime, wake) = make_wake();
        let dock = Dock::new(2, wake);
        let returns = Arc::new(ReturnQueue::new());
        let src = Some(Source::of("127.0.0.1".parse::<IpAddr>().unwrap()));

        let mut g1 = dock.reserve().unwrap();
        let mut g2 = dock.reserve().unwrap();
        assert_eq!(dock.taken(), 2);
        assert!(matches!(dock.reserve(), Err(ReserveError::Full)));

        g1.attach_ticket(
            returns.clone(),
            ReturnTicket {
                source: src,
                label: Some(Label::Zr1),
            },
        );
        let (c1, _p1) = make_conn();
        dock.push(DockedConn {
            conn: c1,
            guard: g1,
            trusted_at: 0,
            #[cfg(feature = "latency-breakdown")]
            last_read_at: None,
        })
        .unwrap();
        assert!(dock.has_waiting());

        // Cancel ticket on g2 and drop: frees place without returning a ticket.
        g2.attach_ticket(
            returns.clone(),
            ReturnTicket {
                source: src,
                label: Some(Label::Zr1),
            },
        );
        let cancelled = g2.cancel_ticket();
        assert_eq!(
            cancelled,
            Some(ReturnTicket {
                source: src,
                label: Some(Label::Zr1)
            })
        );
        drop(g2);
        assert_eq!(dock.taken(), 1);
        assert!(!returns.has_pending());

        // Take c1 from the dock and drop it -> releases place and sends ticket.
        let mut taken = Vec::new();
        assert_eq!(dock.try_take(16, &mut taken), TryTake::Done(1));
        assert!(!dock.has_waiting());
        assert_eq!(dock.taken(), 1);
        drop(taken);
        assert_eq!(dock.taken(), 0);
        assert!(returns.has_pending());
        let mut got = Vec::new();
        returns.drain(&mut got);
        assert_eq!(
            got,
            [ReturnTicket {
                source: src,
                label: Some(Label::Zr1)
            }]
        );
        assert!(!returns.has_pending());

        runtime.shutdown();
    }

    #[test]
    fn dock_try_take_reports_contention_without_blocking() {
        let (runtime, wake) = make_wake();
        let dock = Dock::new(4, wake);
        let g = dock.reserve().unwrap();
        let (c, _p) = make_conn();
        dock.push(DockedConn {
            conn: c,
            guard: g,
            trusted_at: 0,
            #[cfg(feature = "latency-breakdown")]
            last_read_at: None,
        })
        .unwrap();

        let _lock = dock.inner.lock().unwrap();
        let mut taken = Vec::new();
        assert_eq!(dock.try_take(16, &mut taken), TryTake::Contended);
        assert!(taken.is_empty());
        drop(_lock);

        assert_eq!(dock.try_take(16, &mut taken), TryTake::Done(1));
        assert_eq!(taken.len(), 1);
        drop(taken);
        runtime.shutdown();
    }

    #[test]
    fn dock_close_recovers_poisoned_mutex_and_drops_waiting_connections() {
        let (runtime, wake) = make_wake();
        let dock = Dock::new(4, wake);
        let returns = Arc::new(ReturnQueue::new());
        let src = Some(Source::of("192.0.2.9".parse::<IpAddr>().unwrap()));

        let mut g = dock.reserve().unwrap();
        g.attach_ticket(
            returns.clone(),
            ReturnTicket {
                source: src,
                label: Some(Label::Zr1),
            },
        );
        let (c, _p) = make_conn();
        dock.push(DockedConn {
            conn: c,
            guard: g,
            trusted_at: 0,
            #[cfg(feature = "latency-breakdown")]
            last_read_at: None,
        })
        .unwrap();
        assert_eq!(dock.taken(), 1);
        assert!(dock.has_waiting());

        // Poison the dock's mutex (simulating a panic while holding it).
        dock.poison_for_test();

        // Closing the poisoned dock must not panic, must mark the dock closed,
        // drop waiting connections, release places, and deliver return tickets.
        dock.close(false);
        assert!(!dock.is_open());
        assert!(!dock.has_waiting());
        assert_eq!(dock.taken(), 0);
        assert!(matches!(dock.reserve(), Err(ReserveError::Closed)));

        let mut tickets = Vec::new();
        returns.drain(&mut tickets);
        assert_eq!(
            tickets,
            [ReturnTicket {
                source: src,
                label: Some(Label::Zr1),
            }]
        );
        runtime.shutdown();
    }
}
