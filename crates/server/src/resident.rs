//! Partition-resident network driver implementing [`zr_runtime::Resident`].
//!
//! Each partition thread hosts one [`ServerResident`] when
//! [`ServerConfig::attach_to_partitions`](crate::ServerConfig::attach_to_partitions)
//! is enabled. On each partition turn the runtime calls `take_in`, runs its
//! engine turn, and calls `hand_out`, keeping every step within fixed per-turn
//! budgets while guaranteeing attached reads cannot starve under sustained
//! outbound pushes.

use std::io;
#[cfg(unix)]
use std::os::fd::RawFd;
use std::sync::atomic::{Ordering, fence};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use mio::{Events, Poll, Waker};
use zr_core::{App, PartitionId};
use zr_gateway::Checks;
use zr_gateway::carrier::{ATTACHED_MAX_BATCH, AttachedLimits};
use zr_runtime::{
    EdgePort, EventKind, EventLevel, PollMode, Resident, ResidentClose, ResidentWaker,
};

use crate::config::EdgeFailure;
use crate::dock::{Dock, DockedConn, TryTake};
use crate::edge::Edge;
use crate::edge::edge_turn::{HandOutBudget, TURN_BYTES, TURN_TIMERS, TakeInBudget};
use crate::server::Shared;
use crate::share::FrameAllowance;

/// Maximum connections adopted from the dock in one `take_in` turn.
const MAX_ADOPT_PER_TURN: usize = 16;

/// Normal per-turn decoded-frame wire byte cap across served connections.
const RESIDENT_FRAME_BYTES: usize = 64 * 1024;

/// Guaranteed minimum read share per `take_in` turn while `hand_out` still has
/// outbound backlog, preventing continuous subscription pushes from starving
/// incoming commands on clean attached connections.
const BACKPRESSURED_MIN_CONNECTIONS: usize = 16;
const BACKPRESSURED_MIN_READ_BYTES: usize = 16 * 1024;
const BACKPRESSURED_MIN_FRAME_BYTES: usize = 16 * 1024;
const BACKPRESSURED_MIN_REQUESTS: usize = 64;

/// Adapter exposing a `mio::Waker` as a [`zr_runtime::ResidentWaker`].
pub(crate) struct MioResidentWaker(Arc<Waker>);

impl MioResidentWaker {
    pub(crate) fn new(waker: Arc<Waker>) -> Arc<MioResidentWaker> {
        Arc::new(MioResidentWaker(waker))
    }
}

impl ResidentWaker for MioResidentWaker {
    fn wake(&self) {
        let _ = self.0.wake();
    }
}

/// Lifecycle outcome tracked by [`ServerResident`] so `Drop` distinguishes a
/// clean shutdown (returning the lent port to the runtime pool) from a panic
/// or fatal poll failure (retiring the port and reporting death).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ExitState {
    /// Never entered a runtime callback yet (for example dropped during startup
    /// rollback before mounting).
    Unmounted,
    /// Running normally between callbacks.
    Running,
    /// Inside a callback (stays set if the callback unwinds) or encountered a
    /// fatal poller failure.
    Panicked,
    /// Finished closing cleanly via `close(Immediate)` or completed `Drain`.
    Clean,
}

/// Server-side [`Resident`] mounted on one partition thread.
pub(crate) struct ServerResident<A: App> {
    partition: PartitionId,
    edge: Edge<A>,
    events: Events,
    events_pending: bool,
    dock: Arc<Dock>,
    dock_more: bool,
    adopted: Vec<DockedConn>,
    waker: Arc<dyn ResidentWaker>,
    all_wakers: Arc<[Arc<Waker>]>,
    shared: Arc<Shared>,
    inbox_index: usize,
    intake_burst: usize,
    attached_limits: AttachedLimits,
    hand_out_saturated: bool,
    closing_mode: Option<ResidentClose>,
    done: bool,
    exit: ExitState,
    poll_failed: Option<String>,
}

impl<A: App> ServerResident<A> {
    /// Builds a resident driver for `partition`, owning its lent [`EdgePort`],
    /// dedicated poller, check instances, and hand-over [`Dock`].
    #[allow(
        clippy::too_many_arguments,
        reason = "resident wiring takes partition id, poller, wakers, port, checks, dock, shared state, and intake burst"
    )]
    pub(crate) fn new(
        partition: PartitionId,
        inbox_index: usize,
        poll: Poll,
        waker: Arc<Waker>,
        all_wakers: Arc<[Arc<Waker>]>,
        port: EdgePort<A>,
        checks: Checks,
        dock: Arc<Dock>,
        shared: Arc<Shared>,
        intake_burst: usize,
    ) -> ServerResident<A> {
        let intake_burst = intake_burst.max(1);
        let attached_limits = AttachedLimits {
            max_batch: ATTACHED_MAX_BATCH.min(intake_burst),
            ..AttachedLimits::default()
        };
        let edge = Edge::for_resident(partition, inbox_index, poll, port, checks, shared.clone());
        ServerResident {
            partition,
            edge,
            events: Events::with_capacity(1024),
            events_pending: false,
            dock,
            dock_more: false,
            adopted: Vec::with_capacity(MAX_ADOPT_PER_TURN),
            waker: MioResidentWaker::new(waker),
            all_wakers,
            shared,
            inbox_index,
            intake_burst,
            attached_limits,
            hand_out_saturated: false,
            closing_mode: None,
            done: false,
            exit: ExitState::Unmounted,
            poll_failed: None,
        }
    }

    fn begin_drain_inner(&mut self) {
        self.closing_mode = Some(ResidentClose::Drain);
        self.dock.close(true);
        self.edge.begin_resident_drain();
    }
}

impl<A: App> Resident for ServerResident<A> {
    fn take_in(&mut self, mode: PollMode) -> bool {
        if self.done {
            return false;
        }
        let start = self.edge.now();
        self.exit = ExitState::Panicked;

        if self.shared.stop.load(Ordering::Acquire) && self.closing_mode.is_none() {
            self.begin_drain_inner();
        }

        // Adopt waiting connections from the partition's dock without blocking.
        self.adopted.clear();
        self.dock_more = match self.dock.try_take(MAX_ADOPT_PER_TURN, &mut self.adopted) {
            TryTake::Empty | TryTake::Done(_) => false,
            TryTake::Contended | TryTake::More(_) => true,
        };

        // Poll non-blocking unless wait() already filled self.events or the
        // runtime asked to skip polling on an intermediate idle spin turn.
        let do_poll = mode == PollMode::Poll && !self.events_pending;
        let has_retained = std::mem::take(&mut self.events_pending);

        let (budget, mut frame_budget, pause_backed_up) = if self.hand_out_saturated {
            (
                TakeInBudget {
                    max_timers: TURN_TIMERS,
                    max_connections: BACKPRESSURED_MIN_CONNECTIONS,
                    max_read_bytes: BACKPRESSURED_MIN_READ_BYTES,
                    max_write_bytes: TURN_BYTES,
                    max_flush_bytes: TURN_BYTES,
                },
                FrameAllowance::new(
                    BACKPRESSURED_MIN_FRAME_BYTES,
                    BACKPRESSURED_MIN_REQUESTS.min(self.intake_burst),
                ),
                true,
            )
        } else {
            (
                TakeInBudget::default(),
                FrameAllowance::new(RESIDENT_FRAME_BYTES, self.intake_burst),
                false,
            )
        };

        let result = self.edge.resident_take_in(
            &mut self.events,
            do_poll,
            has_retained,
            &mut self.adopted,
            budget,
            &mut frame_budget,
            pause_backed_up,
            self.attached_limits,
        );
        match result {
            Ok((worked, _report)) => {
                if self.shared.stop.load(Ordering::Acquire) && self.closing_mode.is_none() {
                    self.begin_drain_inner();
                }
                if self.closing_mode == Some(ResidentClose::Drain)
                    && self.edge.resident_drain_finished()
                    && self.poll_failed.is_none()
                {
                    self.done = true;
                    self.exit = ExitState::Clean;
                } else if self.poll_failed.is_none() {
                    self.exit = ExitState::Running;
                }
                let elapsed = self.edge.now().saturating_sub(start);
                let stats = &self.shared.resident_stats[self.partition as usize];
                stats.set_link_bytes(self.edge.link_bytes());
                stats.record_take_in(
                    elapsed,
                    worked,
                    self.edge.resident_attached_count(),
                    self.edge.resident_foreign_routed(),
                );
                worked
            }
            Err(why) => {
                self.poll_failed = Some(why);
                self.done = true;
                false
            }
        }
    }

    fn hand_out(&mut self) -> bool {
        if self.done {
            return false;
        }
        let start = self.edge.now();
        self.exit = ExitState::Panicked;

        let (worked, _report) = self.edge.resident_hand_out(HandOutBudget::default());
        self.hand_out_saturated = self.edge.has_hand_out_backlog();

        if self.closing_mode == Some(ResidentClose::Drain)
            && self.edge.resident_drain_finished()
            && self.poll_failed.is_none()
        {
            self.done = true;
            self.exit = ExitState::Clean;
        } else if self.poll_failed.is_none() {
            self.exit = ExitState::Running;
        }

        let elapsed = self.edge.now().saturating_sub(start);
        let stats = &self.shared.resident_stats[self.partition as usize];
        stats.set_link_bytes(self.edge.link_bytes());
        stats.record_hand_out(
            elapsed,
            worked,
            self.edge.resident_attached_count(),
            self.edge.resident_foreign_routed(),
        );
        worked
    }

    fn has_pending_work(&self) -> bool {
        if self.done {
            return false;
        }
        self.events_pending
            || self.dock_more
            || self.dock.has_waiting()
            || (self.shared.stop.load(Ordering::Acquire) && self.closing_mode.is_none())
            || self.edge.has_resident_pending_work(self.edge.now())
    }

    fn sleep(&mut self) -> bool {
        if self.done {
            return false;
        }
        self.exit = ExitState::Panicked;
        if self.has_pending_work() {
            self.exit = ExitState::Running;
            return false;
        }
        if !self.edge.resident_port_sleep() {
            self.exit = ExitState::Running;
            return false;
        }
        // Pairs with the fence in `Dock::push` and `Shared::deliver`.
        fence(Ordering::SeqCst);
        if self.has_pending_work() {
            self.edge.resident_port_awake();
            self.exit = ExitState::Running;
            return false;
        }
        self.exit = ExitState::Running;
        true
    }

    fn wait(&mut self, timeout: Duration) {
        if self.done {
            return;
        }
        self.exit = ExitState::Panicked;
        match self.edge.poll_wait(&mut self.events, timeout) {
            Ok(()) => {
                self.events_pending = !self.events.is_empty();
                self.exit = ExitState::Running;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                self.events_pending = false;
                self.exit = ExitState::Running;
            }
            Err(e) => {
                self.poll_failed = Some(format!("the resident's poll failed: {e}"));
                self.done = true;
            }
        }
    }

    fn awake(&mut self) {
        if self.done || self.poll_failed.is_some() {
            self.edge.resident_port_awake();
            return;
        }
        self.exit = ExitState::Panicked;
        self.edge.resident_port_awake();
        if !self.done && self.poll_failed.is_none() {
            self.exit = ExitState::Running;
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        let now = self.edge.now();
        let dur = self.edge.next_resident_deadline(now)?;
        Instant::now().checked_add(dur)
    }

    #[cfg(unix)]
    fn poll_fd(&self) -> Option<RawFd> {
        Some(self.edge.poll_fd())
    }

    fn waker(&self) -> Arc<dyn ResidentWaker> {
        self.waker.clone()
    }

    fn close(&mut self, how: ResidentClose) {
        self.exit = ExitState::Panicked;
        self.closing_mode = Some(how);
        self.dock.close(how == ResidentClose::Drain);
        match how {
            ResidentClose::Drain => {
                self.edge.begin_resident_drain();
                if self.edge.resident_drain_finished() {
                    self.done = true;
                    if self.poll_failed.is_none() {
                        self.exit = ExitState::Clean;
                    }
                } else if self.poll_failed.is_none() {
                    self.exit = ExitState::Running;
                }
            }
            ResidentClose::Immediate => {
                self.edge.shutdown_now();
                self.done = true;
                if self.poll_failed.is_none() {
                    self.exit = ExitState::Clean;
                }
            }
        }
    }

    fn is_done(&self) -> bool {
        self.done
    }
}

impl<A: App> Drop for ServerResident<A> {
    fn drop(&mut self) {
        // Always close the dock first (recovering even from a poisoned lock)
        // so waiting connections are dropped and their places and edge tickets
        // return promptly.
        self.dock
            .close(self.closing_mode == Some(ResidentClose::Drain));
        self.adopted.clear();
        self.shared.inboxes[self.inbox_index].close();
        self.edge.shutdown_now();

        match self.exit {
            ExitState::Clean | ExitState::Unmounted => {
                self.shared.resident_stats[self.partition as usize].closed_clean();
                if let Some(port) = self.edge.take_port() {
                    let _ = port.return_resident();
                }
            }
            ExitState::Running | ExitState::Panicked => {
                // Leave the lent EdgePort inside self.edge so its Drop marks
                // the partition's resident port slot permanently Lost.
                self.shared.resident_stats[self.partition as usize].died();
                let reason = self
                    .poll_failed
                    .take()
                    .unwrap_or_else(|| format!("partition {} resident panicked", self.partition));
                {
                    let mut slot = self.shared.resident_health[self.partition as usize]
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    *slot = Some(reason.clone());
                }
                self.shared.emit_event(
                    EventLevel::Error,
                    Some(self.partition),
                    EventKind::ComponentStopped {
                        component: "resident",
                        id: Some(self.partition),
                        reason: &reason,
                    },
                );
                if self.shared.config.on_edge_failure == EdgeFailure::Stop {
                    self.shared.stop.store(true, Ordering::SeqCst);
                    for waker in self.all_wakers.iter() {
                        let _ = waker.wake();
                    }
                    if let Some(docks) = &self.shared.docks {
                        for dock in docks.iter() {
                            dock.wake_partition();
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, TcpListener, TcpStream as StdStream};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    use mio::net::TcpStream;
    use zr_base::CachePadded;
    use zr_core::Nanos;
    use zr_gateway::{Budget, ConnInfo};
    use zr_io::SystemClock;
    use zr_runtime::Runtime;
    use zr_testkit::Ledger;
    use zr_transport::TcpLink;

    use super::*;
    use crate::admin::Certificates;
    use crate::config::ServerConfig;
    use crate::conn::{Conn, Phase};
    use crate::dock::{ResidentBlock, ReturnQueue, ReturnTicket};
    use crate::door::Source;
    use crate::edge::WAKER;
    use crate::health::EdgeHealth;
    use crate::server::{Faults, Inbox};
    use crate::stats::{EdgeBlock, Label};

    fn assert_send<T: Send>() {}

    #[test]
    fn server_resident_is_send() {
        assert_send::<ServerResident<Ledger>>();
    }

    #[test]
    fn resident_drop_closes_poisoned_dock_and_returns_places_and_tickets() {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let port = runtime.lend_resident_port(0).unwrap();
        let wake = runtime.partition_wake(0).unwrap();
        let dock = Dock::new(4, wake);
        let returns = Arc::new(ReturnQueue::new());

        let poll = Poll::new().unwrap();
        let waker = Arc::new(Waker::new(poll.registry(), WAKER).unwrap());
        let all_wakers: Arc<[Arc<Waker>]> = Arc::from([waker.clone()]);

        let config = ServerConfig {
            edges: 1,
            attach_to_partitions: true,
            max_attached: 4,
            ..ServerConfig::default()
        };
        let h1 = config.h1.clone();
        let h2 = config.h2.clone();
        let budget = config.budget();
        let share = config.share();
        let handle = runtime.handle();
        let shared = Arc::new(Shared {
            h1,
            h2,
            quic_budget: budget.share(config.quic_part()),
            budget,
            share,
            health: Arc::from([Mutex::new(EdgeHealth::default())]),
            policies: Vec::new(),
            certificates: Arc::new(Certificates::new(None, None, None, None, None)),
            recheck: Vec::new().into(),
            admin_cert_policy: None,
            inboxes: [
                CachePadded::new(Inbox::default()),
                CachePadded::new(Inbox::default()),
            ]
            .into(),
            changes: Mutex::new(0),
            partitions: handle.partitions(),
            cluster_id: runtime.cluster_id(),
            routing_hash: handle.routing_hash(),
            partition_rule: handle.partition_rule(),
            docks: Some(Arc::from([dock.clone()])),
            resident_stats: Arc::from([CachePadded::new(ResidentBlock::default())]),
            #[cfg(feature = "latency-breakdown")]
            resident_breakdown: Arc::from([CachePadded::new(
                zr_runtime::AtomicLatencyBreakdown::new(),
            )]),
            resident_health: Arc::from([Mutex::new(None)]),
            edge_lent: Arc::from([std::sync::atomic::AtomicUsize::new(0)]),
            faults: Faults::default(),
            config,
            tls: Vec::new().into(),
            routers: Vec::new().into(),
            edge_stats: Arc::from([CachePadded::new(EdgeBlock::default())]),
            io_offload_stats: Arc::from([CachePadded::default()]),
            enable_ktls: false,
            ktls_probe: zr_io::ktls::probe_ktls_support(),
            enable_uring_recv: false,
            multishot_recv_support: zr_io::uring_buf_ring::probe_multishot_recv_support(),
            uring_buf_ring: zr_io::uring_buf_ring::BufRingConfig::default(),
            ingress_shedder: None,
            #[cfg(feature = "latency-breakdown")]
            edge_breakdown: Arc::from([
                CachePadded::new(zr_runtime::AtomicLatencyBreakdown::new()),
            ]),
            stop: AtomicBool::new(false),
            clock: SystemClock::new(),
            node_id: None,
            event_sink: None,
        });

        let mut resident = ServerResident::new(
            0,
            1,
            poll,
            waker,
            all_wakers,
            port,
            Checks::new(),
            dock.clone(),
            shared.clone(),
            runtime.config().intake_burst,
        );

        // Place a real TCP connection into the dock and poison the dock lock.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _peer = StdStream::connect(addr).unwrap();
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
        let src = Some(Source::of("198.51.100.7".parse::<IpAddr>().unwrap()));
        let mut guard = dock.reserve().unwrap();
        guard.attach_ticket(
            returns.clone(),
            ReturnTicket {
                source: src,
                label: Some(Label::Zr1),
            },
        );
        dock.push(DockedConn {
            conn,
            guard,
            trusted_at: 0,
            #[cfg(feature = "latency-breakdown")]
            last_read_at: None,
        })
        .unwrap();
        dock.poison_for_test();

        // Simulate a resident panic: exit is Panicked when Drop runs.
        resident.exit = ExitState::Panicked;
        drop(resident);

        assert!(!dock.is_open());
        assert_eq!(dock.taken(), 0);
        assert!(shared.resident_stats[0].load(0).dead);
        assert!(shared.resident_health[0].lock().unwrap().is_some());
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

    #[test]
    fn fatal_poll_failure_is_not_overwritten_by_subsequent_callbacks() {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let port = runtime.lend_resident_port(0).unwrap();
        let wake = runtime.partition_wake(0).unwrap();
        let dock = Dock::new(4, wake);

        let poll = Poll::new().unwrap();
        let waker = Arc::new(Waker::new(poll.registry(), WAKER).unwrap());
        let all_wakers: Arc<[Arc<Waker>]> = Arc::from([waker.clone()]);

        let config = ServerConfig {
            edges: 1,
            attach_to_partitions: true,
            max_attached: 4,
            ..ServerConfig::default()
        };
        let h1 = config.h1.clone();
        let h2 = config.h2.clone();
        let budget = config.budget();
        let share = config.share();
        let handle = runtime.handle();
        let shared = Arc::new(Shared {
            h1,
            h2,
            quic_budget: budget.share(config.quic_part()),
            budget,
            share,
            health: Arc::from([Mutex::new(EdgeHealth::default())]),
            policies: Vec::new(),
            certificates: Arc::new(Certificates::new(None, None, None, None, None)),
            recheck: Vec::new().into(),
            admin_cert_policy: None,
            inboxes: [
                CachePadded::new(Inbox::default()),
                CachePadded::new(Inbox::default()),
            ]
            .into(),
            changes: Mutex::new(0),
            partitions: handle.partitions(),
            cluster_id: runtime.cluster_id(),
            routing_hash: handle.routing_hash(),
            partition_rule: handle.partition_rule(),
            docks: Some(Arc::from([dock.clone()])),
            resident_stats: Arc::from([CachePadded::new(ResidentBlock::default())]),
            #[cfg(feature = "latency-breakdown")]
            resident_breakdown: Arc::from([CachePadded::new(
                zr_runtime::AtomicLatencyBreakdown::new(),
            )]),
            resident_health: Arc::from([Mutex::new(None)]),
            edge_lent: Arc::from([std::sync::atomic::AtomicUsize::new(0)]),
            faults: Faults::default(),
            config,
            tls: Vec::new().into(),
            routers: Vec::new().into(),
            edge_stats: Arc::from([CachePadded::new(EdgeBlock::default())]),
            io_offload_stats: Arc::from([CachePadded::default()]),
            enable_ktls: false,
            ktls_probe: zr_io::ktls::probe_ktls_support(),
            enable_uring_recv: false,
            multishot_recv_support: zr_io::uring_buf_ring::probe_multishot_recv_support(),
            uring_buf_ring: zr_io::uring_buf_ring::BufRingConfig::default(),
            ingress_shedder: None,
            #[cfg(feature = "latency-breakdown")]
            edge_breakdown: Arc::from([
                CachePadded::new(zr_runtime::AtomicLatencyBreakdown::new()),
            ]),
            stop: AtomicBool::new(false),
            clock: SystemClock::new(),
            node_id: None,
            event_sink: None,
        });

        let mut resident = ServerResident::new(
            0,
            1,
            poll,
            waker,
            all_wakers,
            port,
            Checks::new(),
            dock,
            shared.clone(),
            runtime.config().intake_burst,
        );

        // Simulate wait() recording a fatal poller error.
        resident.exit = ExitState::Panicked;
        resident.poll_failed = Some("the resident's poll failed: injected".to_string());
        resident.done = true;

        // Follow-up lifecycle callbacks must short-circuit without clearing Panicked.
        resident.awake();
        assert!(!resident.take_in(PollMode::Poll));
        assert!(!resident.hand_out());
        assert!(!resident.sleep());
        resident.wait(Duration::from_millis(1));
        assert!(!resident.has_pending_work());
        assert!(resident.is_done());
        assert_eq!(resident.exit, ExitState::Panicked);

        drop(resident);
        assert!(shared.resident_stats[0].load(0).dead);
        assert_eq!(
            shared.resident_health[0].lock().unwrap().as_deref(),
            Some("the resident's poll failed: injected")
        );
        runtime.shutdown();
    }
}
