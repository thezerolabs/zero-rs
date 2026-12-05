//! Starting and stopping a server.

use std::any::Any;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use mio::{Interest, Poll, Waker};
use quinn_udp::{UdpSockRef, UdpSocketState};
use zr_base::CachePadded;
use zr_core::{App, Timestamp};
use zr_gateway::{Budget, Checks, Refused, Revoke};
use zr_h1::H1Config;
use zr_h2::H2Config;
use zr_http::HttpBinding;
use zr_io::SystemClock;
use zr_runtime::Runtime;
use zr_transport::{QuicEndpoint, QuicGroup, rustls};
use zr_web::{PlainBinding, Router};

use crate::config::{Listener, Protocol, ServerConfig, TlsSettings};
use crate::edge::{self, EdgeMemory, EdgeParts, QuicSide, WAKER, listener_token};
use crate::error::ServerError;
use crate::health::{EdgeHealth, HealthBinding, ServerHealth};
use crate::listen;
use crate::metrics::MetricsBinding;
use crate::stats::{EdgeBlock, EdgeStats};
use crate::steer::Steer;

/// What every edge thread of a server shares.
pub(crate) struct Shared {
    pub(crate) config: ServerConfig,
    /// HTTP/1.1 and HTTP/2 settings, with `alt-svc` filled in when HTTP/3
    /// is advertised.
    pub(crate) h1: H1Config,
    pub(crate) h2: H2Config,
    /// TLS over TCP, for HTTPS.
    pub(crate) tls_tcp: Option<Arc<rustls::ServerConfig>>,
    /// TLS over TCP, for SMTPS and for STARTTLS on plain SMTP.
    pub(crate) tls_smtp: Option<Arc<rustls::ServerConfig>>,
    /// The HTTP bindings, in the order they are asked.
    pub(crate) router: Arc<Router>,
    /// The same with `/metrics` after `/healthz`, for the listeners in
    /// [`ServerConfig::metrics_listeners`]. `None` if there are none.
    pub(crate) metrics_router: Option<Arc<Router>>,
    /// What each edge last published of its counters, by edge.
    pub(crate) edge_stats: Arc<[CachePadded<EdgeBlock>]>,
    /// Set when the server is to stop.
    pub(crate) stop: AtomicBool,
    /// One clock for every edge, so their times compare.
    pub(crate) clock: SystemClock,
    /// What the connections of every edge hold for their clients, against
    /// [`ServerConfig::memory_budget`].
    pub(crate) budget: Budget,
    /// The most of the budget one connection may hold:
    /// [`ServerConfig::share`], worked out once.
    pub(crate) share: usize,
    /// What each edge says of itself, by edge.
    pub(crate) health: Arc<[Mutex<EdgeHealth>]>,
    /// The changes sent to each edge's checks, by edge.
    pub(crate) inboxes: Box<[CachePadded<Inbox>]>,
    /// What a test of this crate has switched on.
    #[cfg(test)]
    pub(crate) faults: Faults,
}

/// Faults a test of this crate can switch on in a running server, and what
/// the edges count for such a test.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Faults {
    /// While set, every read of a UDP socket fails.
    pub(crate) udp_reads_fail: AtomicBool,
    /// How many reads of UDP sockets failed because of it.
    pub(crate) udp_reads_failed: std::sync::atomic::AtomicU64,
    /// How many turns the edges' loops have made.
    pub(crate) turns: std::sync::atomic::AtomicU64,
    /// When set, the next poll of an edge fails, and that edge clears it.
    pub(crate) poll_fails: AtomicBool,
    /// Where each edge's working space for reads is, by name, first
    /// address and length in bytes, written by the edge before its loop.
    pub(crate) buffers: Mutex<Vec<(&'static str, usize, usize)>>,
    /// How many times the edges took the lock on the changes sent to their
    /// checks.
    pub(crate) change_locks: std::sync::atomic::AtomicU64,
}

/// What became of a change sent to the checks of every edge: see
/// [`Server::change_checks`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Applied {
    /// How many edges applied the change: every edge that runs.
    pub edges: usize,
    /// How many checks applied it, over all those edges.
    pub checks: usize,
    /// How many edges had ended, and serve nothing: they were not given the
    /// change. [`Server::health`] says why each one ended.
    pub dead: usize,
}

/// Why a change sent to the checks of every edge has not taken effect on
/// every edge: see [`Server::change_checks`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeError {
    /// No check of edge `edge` applied the change: none of them knows a
    /// change of its type, or the one that does could not take it, as a
    /// token check cannot take a revoke while its table of revoked ids is
    /// full of ids that have not run out. This is the first such edge in
    /// the order of the edges; others may have applied the change.
    NotApplied {
        /// The edge, by its place in the order of the edges.
        edge: usize,
    },
    /// Some edges that run had not taken the change in when the wait for
    /// them ended. They apply it at their next round; the others have.
    NotEverywhere {
        /// What the edges that took the change in did.
        applied: Applied,
        /// How many edges have yet to take it in.
        waiting: usize,
    },
    /// Every edge has ended. Nothing serves, and nothing applied the
    /// change.
    NoEdge,
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeError::NotApplied { edge } => {
                write!(f, "no check of edge {edge} applied the change")
            }
            ChangeError::NotEverywhere { applied, waiting } => write!(
                f,
                "{waiting} edges have yet to take the change in; {} have applied it",
                applied.edges
            ),
            ChangeError::NoEdge => write!(f, "every edge has ended, and none applied the change"),
        }
    }
}

impl std::error::Error for ChangeError {}

/// How long [`Server::change_checks`] waits for every edge to take a change
/// in.
const CHANGE_WAIT: Duration = Duration::from_secs(5);

/// A change on its way to the checks of one edge.
pub(crate) struct Change {
    /// The change, shared by every edge it is sent to.
    pub(crate) what: Arc<dyn Any + Send + Sync>,
    /// Where the edge says how many of its checks applied it, with its
    /// place among the edges.
    pub(crate) done: mpsc::Sender<(usize, usize)>,
}

/// The changes waiting for one edge's checks. The edge reads `waiting`
/// once a round, a load that is all a round with no change pays, and takes
/// the lock only when it is set.
#[derive(Default)]
pub(crate) struct Inbox {
    waiting: AtomicBool,
    queue: Mutex<Queue>,
}

#[derive(Default)]
struct Queue {
    changes: Vec<Change>,
    /// The edge has ended and takes nothing more.
    closed: bool,
}

impl Inbox {
    /// Puts `change` in, unless the edge has ended, and says which.
    fn put(&self, change: Change) -> bool {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.closed {
            return false;
        }
        queue.changes.push(change);
        self.waiting.store(true, Ordering::Release);
        true
    }

    /// Whether a change waits.
    pub(crate) fn waiting(&self) -> bool {
        self.waiting.load(Ordering::Acquire)
    }

    /// Moves the changes that wait into `into`.
    pub(crate) fn take(&self, into: &mut Vec<Change>) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        self.waiting.store(false, Ordering::Relaxed);
        into.append(&mut queue.changes);
    }

    /// Takes nothing more, for the edge has ended, and lets go of what
    /// waits, so that a call waiting for the edge learns of it.
    pub(crate) fn close(&self) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.closed = true;
        queue.changes.clear();
        self.waiting.store(false, Ordering::Relaxed);
    }

    fn closed(&self) -> bool {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed
    }
}

impl Shared {
    /// The bindings for a connection made through listener `listener`, by
    /// its place in the configuration.
    pub(crate) fn router(&self, listener: usize) -> &Arc<Router> {
        match &self.metrics_router {
            Some(router) if self.config.metrics_listeners.contains(&listener) => router,
            _ => &self.router,
        }
    }
}

/// Sets up a server over a runtime.
pub struct ServerBuilder<'r, A: App> {
    runtime: &'r Runtime<A>,
    config: ServerConfig,
    checks: Box<dyn FnMut(usize) -> Checks + 'r>,
    bindings: Vec<Arc<dyn HttpBinding>>,
}

impl<'r, A: App> ServerBuilder<'r, A> {
    /// Replaces the whole configuration.
    pub fn config(mut self, config: ServerConfig) -> Self {
        self.config = config;
        self
    }

    /// Changes the configuration in place.
    pub fn configure(mut self, change: impl FnOnce(&mut ServerConfig)) -> Self {
        change(&mut self.config);
        self
    }

    /// Adds a listener.
    pub fn listen(mut self, protocol: Protocol, addr: SocketAddr) -> Self {
        self.config.listeners.push(Listener { protocol, addr });
        self
    }

    /// Adds a listener that also answers `GET /metrics`. It must speak
    /// HTTP: [`Protocol::Http`], [`Protocol::Https`] or [`Protocol::Http3`].
    /// See [`ServerConfig::metrics_listeners`].
    pub fn listen_with_metrics(mut self, protocol: Protocol, addr: SocketAddr) -> Self {
        let at = self.config.listeners.len();
        self.config.listeners.push(Listener { protocol, addr });
        self.config.metrics_listeners.push(at);
        self
    }

    /// Sets the certificate for HTTPS, HTTP/3 and SMTPS.
    pub fn tls(mut self, tls: TlsSettings) -> Self {
        self.config.tls = Some(tls);
        self
    }

    /// Sets how the check slots of each edge thread are filled. It is called
    /// once per edge thread with the thread's index, because every edge
    /// keeps its own checks and their state.
    pub fn checks(mut self, make: impl FnMut(usize) -> Checks + 'r) -> Self {
        self.checks = Box::new(make);
        self
    }

    /// Adds an HTTP binding. Bindings are asked in the order they were added,
    /// after `/healthz` and before the plain binding.
    pub fn binding(mut self, binding: Arc<dyn HttpBinding>) -> Self {
        self.bindings.push(binding);
        self
    }

    /// Binds every listener and starts the edge threads.
    pub fn start(mut self) -> Result<Server, ServerError> {
        let mut config = self.config.clone();
        config.check_limits()?;
        let profile = config.edge_profile(self.runtime.config(), zr_io::thread::can_pin())?;
        if profile == zr_runtime::Profile::Latency {
            config.edge_room(
                self.runtime.config(),
                &self.runtime.health().refused,
                zr_io::thread::allowed_cores().as_ref(),
            )?;
        }
        config.profile = Some(profile);
        if config.listeners.is_empty() {
            return Err(ServerError::Config("no listener was given".into()));
        }
        if config.edges == 0 {
            return Err(ServerError::Config("edges must be at least one".into()));
        }
        if config.listeners.iter().any(|l| l.protocol.needs_tls()) && config.tls.is_none() {
            return Err(ServerError::Config(
                "HTTPS, HTTP/3 and SMTPS listeners need a certificate: call tls()".into(),
            ));
        }
        for &at in &config.metrics_listeners {
            match config.listeners.get(at) {
                None => {
                    return Err(ServerError::Config(format!(
                        "metrics_listeners names listener {at}, but there are only {}",
                        config.listeners.len()
                    )));
                }
                Some(listener)
                    if !matches!(
                        listener.protocol,
                        Protocol::Http | Protocol::Https | Protocol::Http3
                    ) =>
                {
                    return Err(ServerError::Config(format!(
                        "listener {at} speaks {:?}, which cannot answer GET /metrics",
                        listener.protocol
                    )));
                }
                Some(_) => {}
            }
        }

        // Every listener keeps its place in the configuration, which gives
        // its poll token.
        let mut bound = Vec::new();
        let mut udp = Vec::new();
        let mut addrs = Vec::new();
        for (i, listener) in config.listeners.iter().enumerate() {
            if listener.protocol.is_udp() {
                let sockets = listen::udp(listener.addr, config.edges).map_err(|e| {
                    ServerError::io(format!("could not listen on {} (UDP)", listener.addr), e)
                })?;
                let addr = sockets[0]
                    .local_addr()
                    .map_err(|e| ServerError::io("could not read a UDP socket's address", e))?;
                addrs.push((listener.protocol, addr));
                let sockets: Vec<_> = sockets.into_iter().map(Some).collect();
                udp.push((i, sockets, addr));
                continue;
            }
            let sockets = listen::tcp(listener.addr, config.edges).map_err(|e| {
                ServerError::io(format!("could not listen on {}", listener.addr), e)
            })?;
            let addr = sockets[0]
                .local_addr()
                .map_err(|e| ServerError::io("could not read a listener's address", e))?;
            addrs.push((listener.protocol, addr));
            bound.push((i, listener.protocol, sockets));
        }

        // HTTP/3 has a TLS configuration of its own: its one protocol is h3,
        // and it takes early data, which the gateway lets through only for
        // requests that are safe to repeat. Where there is a limit for one
        // address it takes none: early data is served before the client has
        // proved its address, and so before its connection can be counted
        // (DX11106).
        let early_data = config.max_connections_per_address.is_none();
        let tls_quic = match (&config.tls, udp.is_empty()) {
            (Some(tls), false) => {
                let tls = tls.clone();
                Some(
                    zr_transport::server_config(tls.cert_chain, tls.key, &[b"h3"], early_data)
                        .map_err(|e| ServerError::Tls(e.to_string()))?,
                )
            }
            _ => None,
        };
        let mut h1 = config.h1.clone();
        let mut h2 = config.h2.clone();
        if let Some((_, h3)) = addrs.iter().find(|(p, _)| p.is_udp())
            && config.advertise_h3
        {
            let alt_svc = format!("h3=\":{}\"; ma=86400", h3.port());
            h1.alt_svc.get_or_insert_with(|| alt_svc.clone());
            h2.alt_svc.get_or_insert(alt_svc);
        }

        let tls_tcp = match (
            &config.tls,
            config
                .listeners
                .iter()
                .any(|l| l.protocol == Protocol::Https),
        ) {
            (Some(tls), true) => {
                let alpn: &[&[u8]] = &[b"h2", b"http/1.1", zr_wire::ALPN];
                let tls = tls.clone();
                Some(
                    zr_transport::server_config(tls.cert_chain, tls.key, alpn, false)
                        .map_err(|e| ServerError::Tls(e.to_string()))?,
                )
            }
            _ => None,
        };

        // SMTP has one of its own too, for SMTPS and for STARTTLS: it
        // chooses no protocol, so a client that asks for one is not turned
        // away, and nothing else is spoken on it.
        let tls_smtp = match (
            &config.tls,
            config
                .listeners
                .iter()
                .any(|l| matches!(l.protocol, Protocol::Smtp | Protocol::Smtps)),
        ) {
            (Some(tls), true) => {
                let tls = tls.clone();
                Some(
                    zr_transport::server_config(tls.cert_chain, tls.key, &[], false)
                        .map_err(|e| ServerError::Tls(e.to_string()))?,
                )
            }
            _ => None,
        };

        let budget = Budget::new(config.memory_budget);
        let edge_stats: Arc<[CachePadded<EdgeBlock>]> =
            (0..config.edges).map(|_| CachePadded::default()).collect();
        let edge_health: Arc<[Mutex<EdgeHealth>]> =
            (0..config.edges).map(|_| Mutex::default()).collect();
        let handle = self.runtime.handle();
        let health: Arc<dyn HttpBinding> = Arc::new(HealthBinding::new(
            move || handle.health(),
            edge_health.clone(),
        ));
        let plain: Arc<dyn HttpBinding> = Arc::new(PlainBinding::new(config.plain.clone()));
        let router_with = |metrics: Option<Arc<dyn HttpBinding>>| {
            let mut router = Router::new().mount(health.clone());
            if let Some(metrics) = metrics {
                router = router.mount(metrics);
            }
            for binding in &self.bindings {
                router = router.mount(binding.clone());
            }
            Arc::new(router.mount(plain.clone()))
        };
        let router = router_with(None);
        // Where no listener serves `/metrics`, no binding for it is made.
        let metrics_router = (!config.metrics_listeners.is_empty()).then(|| {
            let handle = self.runtime.handle();
            let partitions = move || {
                (0..handle.partitions())
                    .filter_map(|partition| handle.stats_snapshot(partition))
                    .collect()
            };
            let metrics = MetricsBinding::new(partitions, edge_stats.clone(), budget.clone());
            router_with(Some(Arc::new(metrics)))
        });

        let shared = Arc::new(Shared {
            h1,
            h2,
            budget,
            share: config.share(),
            health: edge_health,
            inboxes: (0..config.edges)
                .map(|_| CachePadded::new(Inbox::default()))
                .collect(),
            #[cfg(test)]
            faults: Faults::default(),
            config,
            tls_tcp,
            tls_smtp,
            router,
            metrics_router,
            edge_stats,
            stop: AtomicBool::new(false),
            clock: SystemClock::new(),
        });

        // Where every edge has a UDP socket of its own, every edge serves
        // HTTP/3, each with a QUIC endpoint of its own in one group, and
        // passes on the datagrams of the others' connections. Otherwise the
        // first edge serves it alone.
        let edges = shared.config.edges;
        let group = if udp.iter().any(|(_, sockets, _)| sockets.len() > 1) {
            Some(QuicGroup::new(edges).map_err(|e| ServerError::Config(format!("HTTP/3: {e}")))?)
        } else {
            None
        };
        let mut polls = Vec::with_capacity(edges);
        let mut wakers = Vec::with_capacity(edges);
        for _ in 0..edges {
            let poll = Poll::new().map_err(|e| ServerError::io("could not make a poll", e))?;
            let waker = Arc::new(
                Waker::new(poll.registry(), WAKER)
                    .map_err(|e| ServerError::io("could not make a waker", e))?,
            );
            polls.push(poll);
            wakers.push(waker);
        }
        let mut steers: Vec<Option<Steer>> = match &group {
            Some(group) => Steer::all(group, &wakers).into_iter().map(Some).collect(),
            None => (0..edges).map(|_| None).collect(),
        };
        // Every edge's thread holds the wakers of all of them: one that
        // dies may have to stop the others.
        let wakers: Arc<[Arc<Waker>]> = wakers.into();

        let mut server = Server {
            shared: shared.clone(),
            wakers: Vec::new(),
            threads: Vec::new(),
            addrs,
        };
        // Every edge's checks are made and asked before any edge takes its
        // port or starts, so a server refused here leaves nothing running.
        // A listener with TLS carries the server name a client asks for.
        let named = shared.config.listeners.iter().enumerate().find(|(_, l)| {
            l.protocol.needs_tls() || (l.protocol == Protocol::Smtp && shared.config.tls.is_some())
        });
        let mut edge_checks = Vec::with_capacity(edges);
        for index in 0..edges {
            let checks = (self.checks)(index);
            if let Some(why) = checks.misconfigured()
                && let Some((at, listener)) = named
            {
                return Err(ServerError::Config(format!(
                    "listener {at} ({:?} on {}) carries the server name a client asks for, and {why}",
                    listener.protocol, listener.addr
                )));
            }
            edge_checks.push(checks);
        }
        for (index, poll) in polls.into_iter().enumerate() {
            let waker = wakers[index].clone();
            let wake = waker.clone();
            let port = self.runtime.edge(move || {
                let _ = wake.wake();
            })?;
            let mut listeners: Vec<_> = (0..shared.config.listeners.len()).map(|_| None).collect();
            for (i, protocol, sockets) in &bound {
                // A socket of the edge's own where the kernel spreads the
                // connections, and otherwise the one all edges share.
                let socket = sockets.get(index).unwrap_or(&sockets[0]);
                let clone = socket
                    .try_clone()
                    .map_err(|e| ServerError::io("could not share a listener", e))?;
                let mut listener = mio::net::TcpListener::from_std(clone);
                poll.registry()
                    .register(&mut listener, listener_token(*i), Interest::READABLE)
                    .map_err(|e| ServerError::io("could not watch a listener", e))?;
                listeners[*i] = Some((*protocol, listener));
            }
            let mut quic = Vec::new();
            if let Some(tls) = &tls_quic {
                for (i, sockets, addr) in &mut udp {
                    let (i, addr) = (*i, *addr);
                    // The edge's own socket, or the one there is, on the
                    // first edge.
                    let Some(socket) = sockets.get_mut(index).and_then(Option::take) else {
                        continue;
                    };
                    let mut seed = [0u8; 32];
                    rustls::crypto::ring::default_provider()
                        .secure_random
                        .fill(&mut seed)
                        .map_err(|_| ServerError::Tls("could not draw random bytes".into()))?;
                    let udp = UdpSocketState::new(UdpSockRef::from(&socket))
                        .map_err(|e| ServerError::io("could not set up a UDP socket", e))?;
                    let mut cfg = shared.config.quic.clone();
                    // No more datagrams in one transmit than the system can
                    // send in one call.
                    cfg.max_segments = cfg.max_segments.min(udp.max_gso_segments()).max(1);
                    let mut endpoint = match &group {
                        Some(group) => {
                            QuicEndpoint::in_group(cfg, Some(tls.clone()), seed, group, index)
                        }
                        None => QuicEndpoint::new(cfg, Some(tls.clone()), seed),
                    }
                    .map_err(|e| ServerError::Config(format!("HTTP/3: {e}")))?;
                    endpoint.set_local_addr(addr);
                    let mut socket = mio::net::UdpSocket::from_std(socket);
                    poll.registry()
                        .register(
                            &mut socket,
                            listener_token(i),
                            Interest::READABLE | Interest::WRITABLE,
                        )
                        .map_err(|e| ServerError::io("could not watch a UDP socket", e))?;
                    quic.push(QuicSide::new(i, socket, udp, endpoint));
                }
            }
            let parts = EdgeParts {
                index,
                poll,
                port,
                checks: std::mem::take(&mut edge_checks[index]),
                listeners,
                quic,
                steer: steers[index].take(),
                shared: shared.clone(),
                memory: EdgeMemory {
                    prefault: self.runtime.config().prefault,
                    huge_pages: self.runtime.config().huge_pages,
                },
            };
            // Where nothing can be pinned, edges run unpinned, as they did.
            let core = (shared.config.pin_from)
                .filter(|_| zr_io::thread::can_pin())
                .map(|first| first + index);
            let all = wakers.clone();
            let thread = zr_io::thread::spawn(&format!("zr-edge-{index}"), core, move || {
                edge::guarded(parts, all)
            })
            .map_err(|e| ServerError::io("could not start an edge thread", e))?;
            server.wakers.push(waker);
            server.threads.push(thread);
        }
        Ok(server)
    }
}

/// A running server. Dropping it stops it.
pub struct Server {
    shared: Arc<Shared>,
    wakers: Vec<Arc<Waker>>,
    threads: Vec<JoinHandle<()>>,
    addrs: Vec<(Protocol, SocketAddr)>,
}

impl Server {
    /// Starts setting up a server over `runtime`.
    pub fn builder<A: App>(runtime: &Runtime<A>) -> ServerBuilder<'_, A> {
        ServerBuilder {
            runtime,
            config: ServerConfig::default(),
            checks: Box::new(|_| Checks::new()),
            bindings: Vec::new(),
        }
    }

    /// The addresses the server listens on, with what each speaks, in the
    /// order the listeners were given.
    pub fn addrs(&self) -> &[(Protocol, SocketAddr)] {
        &self.addrs
    }

    /// The address of the first listener for `protocol`.
    pub fn addr(&self, protocol: Protocol) -> Option<SocketAddr> {
        self.addrs
            .iter()
            .find(|(p, _)| *p == protocol)
            .map(|(_, addr)| *addr)
    }

    /// The configuration the server runs with.
    pub fn config(&self) -> &ServerConfig {
        &self.shared.config
    }

    /// The bytes the connections hold for their clients now, against
    /// [`ServerConfig::memory_budget`].
    pub fn memory_held(&self) -> usize {
        self.shared.budget.used()
    }

    /// What the connections were refused so far for want of memory: how
    /// often one could not hold more because the server's budget was full
    /// (`full`), how often because its own share of the budget was
    /// (`share`, see [`ServerConfig::connection_share`]), and how many
    /// answers were not queued because their connection had no room for
    /// them (`replies`).
    pub fn memory_refused(&self) -> Refused {
        self.shared.budget.refused()
    }

    /// How the server's own threads are doing: which edge threads have
    /// died and why, and which UDP sockets keep failing. The runtime's
    /// health, [`zr_runtime::Handle::health`], tells of the partitions.
    ///
    /// An edge that has died stays dead, and with one edge the server then
    /// serves nothing, while the process runs on. A program that is to act
    /// on that asks here now and then (see
    /// [`ServerConfig::on_edge_failure`]).
    pub fn health(&self) -> ServerHealth {
        ServerHealth::read(&self.shared.health)
    }

    /// The faults a test can switch on.
    #[cfg(test)]
    pub(crate) fn faults(&self) -> &Faults {
        &self.shared.faults
    }

    /// What each edge thread has counted, as it last published it: by edge,
    /// in the order of their threads. These are the figures `/metrics`
    /// shows for the edges.
    pub fn edge_stats(&self) -> Vec<EdgeStats> {
        self.shared
            .edge_stats
            .iter()
            .map(|block| block.load().stats())
            .collect()
    }

    /// Sends `change` to the checks of every edge, and returns once each
    /// edge that runs has handed it to its checks between two of its rounds
    /// of work: see [`Check::change`](zr_gateway::Check::change). A request
    /// is checked against what its edge's checks held before the change or
    /// after it, never a mix, and no check takes a lock or reads anything
    /// shared to learn of it: each edge takes the change from a queue of its
    /// own, which it looks at once a round and locks only when something
    /// waits there.
    ///
    /// An edge takes a change in within one round, which is short unless
    /// one event takes long. The call waits up to 5 seconds for every edge
    /// and then says how many have yet to; those apply it at their next
    /// round.
    ///
    /// # Errors
    ///
    /// [`ChangeError::NotApplied`] when no check of some edge applied the
    /// change, so that a change that reaches nothing fails loudly;
    /// [`ChangeError::NotEverywhere`] when some edge that runs had not taken
    /// it in after the wait; [`ChangeError::NoEdge`] when every edge has
    /// ended.
    pub fn change_checks(&self, change: impl Any + Send + Sync) -> Result<Applied, ChangeError> {
        let what: Arc<dyn Any + Send + Sync> = Arc::new(change);
        let inboxes = &self.shared.inboxes;
        let (done, acks) = mpsc::channel();
        let mut sent = vec![false; inboxes.len()];
        for (index, inbox) in inboxes.iter().enumerate() {
            let change = Change {
                what: what.clone(),
                done: done.clone(),
            };
            if inbox.put(change) {
                sent[index] = true;
                if let Some(waker) = self.wakers.get(index) {
                    let _ = waker.wake();
                }
            }
        }
        // The edges hold the only senders left: once each has applied the
        // change or ended, the wait is over.
        drop(done);
        let mut took: Vec<Option<usize>> = vec![None; inboxes.len()];
        let mut left = sent.iter().filter(|&&sent| sent).count();
        let deadline = Instant::now() + CHANGE_WAIT;
        while left > 0 {
            let wait = deadline.saturating_duration_since(Instant::now());
            let Ok((index, checks)) = acks.recv_timeout(wait) else {
                break;
            };
            if took[index].replace(checks).is_none() {
                left -= 1;
            }
        }
        let mut applied = Applied::default();
        let mut waiting = 0;
        for (index, took) in took.iter().enumerate() {
            match took {
                Some(checks) => {
                    applied.edges += 1;
                    applied.checks += checks;
                }
                None if sent[index] && !inboxes[index].closed() => waiting += 1,
                None => applied.dead += 1,
            }
        }
        if let Some(edge) = took.iter().position(|&took| took == Some(0)) {
            Err(ChangeError::NotApplied { edge })
        } else if waiting > 0 {
            Err(ChangeError::NotEverywhere { applied, waiting })
        } else if applied.edges == 0 {
            Err(ChangeError::NoEdge)
        } else {
            Ok(applied)
        }
    }

    /// Gives the token checks of every edge `keys`, the keys of the
    /// authentication extension, in place of those they hold: a key added
    /// there verifies tokens on every edge from then on, with no restart,
    /// and one left out is refused. Key material goes to each edge's own
    /// checks and nowhere else. As [`Server::change_checks`] with `keys`.
    ///
    /// # Errors
    ///
    /// As [`Server::change_checks`]: [`ChangeError::NotApplied`] if `keys`
    /// is not of the type an edge's token check takes, or an edge has none.
    pub fn rotate_token_keys(&self, keys: impl Any + Send + Sync) -> Result<Applied, ChangeError> {
        self.change_checks(keys)
    }

    /// Revokes the token with the id `id` on every edge: the token checks
    /// refuse it from then on, until `until`, the time it would have
    /// expired anyway, and every subscription made under it ends with a
    /// refusal that says it was revoked. As [`Server::change_checks`] with a
    /// [`Revoke`].
    ///
    /// # Errors
    ///
    /// As [`Server::change_checks`].
    pub fn revoke_token(&self, id: [u8; 16], until: Timestamp) -> Result<Applied, ChangeError> {
        self.change_checks(Revoke::new(id, until))
    }

    /// Stops taking connections, closes each one once it has nothing on its
    /// way, and returns when every edge thread has finished, or once
    /// [`ServerConfig::shutdown_grace`] has passed.
    ///
    /// The runtime keeps running. Shut it down after the server, so the
    /// answers on their way still reach their connections.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        for waker in &self.wakers {
            let _ = waker.wake();
        }
        for (index, thread) in self.threads.drain(..).enumerate() {
            // An edge that panics says so itself, in the server's health,
            // before its thread ends. A join that fails all the same means
            // the thread died while it was saying so: it is written here
            // for it, unless it got as far as writing it.
            if thread.join().is_err() {
                let mut health = self.shared.health[index]
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if health.dead.is_none() {
                    health.dead = Some("the edge's thread panicked as it ended".to_string());
                }
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}
