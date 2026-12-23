//! Starting and stopping a server.

use std::any::Any;
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use mio::unix::SourceFd;
use mio::{Interest, Poll, Waker};
use quinn_udp::{UdpSockRef, UdpSocketState};
use zr_base::{CachePadded, Histogram};
use zr_core::record::SYSTEM_BODY_MAX;
use zr_core::{App, PartitionId, PartitionRule, Refusal, RefusalCode, RoutingHash, Timestamp};
use zr_gateway::{
    Budget, ChangeRefusal, Charge, Checks, Ends, Hold, Refused, RetireKey, Revocation, Revoke,
    Taken, Unrevoke,
};
use zr_h1::H1Config;
use zr_h2::H2Config;
use zr_http::HttpBinding;
use zr_io::{Clock, SystemClock};
#[cfg(feature = "latency-breakdown")]
use zr_runtime::{AtomicLatencyBreakdown, LatencyBreakdown};
use zr_runtime::{
    EdgePort, EventKind, EventLevel, EventSink, EventSinkHandle, OperationalEvent, ResidentClose,
    ResidentHandle, Runtime,
};
use zr_transport::{ClientAuth, ClientCerts, QuicEndpoint, QuicGroup, ServerCerts, rustls};
use zr_web::{PlainBinding, Router};

use crate::admin::{
    Admin, AdminBinding, AdminCertPolicy, AdminCertVerifier, AdminRuntime, Certificates,
    FnAdminRuntime, NO_NODE, NodeSnapshot, PartitionRole, RuntimeAdminBridge,
};
use crate::config::{AdminToken, Listener, Protocol, ServerConfig, TlsSettings};
use crate::dock::{Dock, ResidentBlock, ResidentStats, ReturnQueue};
use crate::edge::{
    self, EdgeMemory, EdgeParts, QuicSide, WAKER, listener_token, shm_listener_token,
};
use crate::error::ServerError;
use crate::health::{EdgeHealth, HealthBinding, ServerHealth};
use crate::listen;
use crate::metrics::MetricsBinding;
use crate::peer::PeerTls;
use crate::resident::ServerResident;
use crate::revokes::{self, KIND_RETIRE, KIND_REVOKE, Revokes};
use crate::stats::{EdgeBlock, EdgeIoOffloadBlock, EdgeIoOffloadStats, EdgeStats};
use crate::steer::Steer;

/// Default per-edge `io_uring` provided-buffer count (`128` × `4 KiB` = `512 KiB`
/// shared across all connections on one edge thread).
pub(crate) const DEFAULT_SERVER_URING_BUF_COUNT: u16 = 128;

/// What every edge thread of a server shares.
pub(crate) struct Shared {
    pub(crate) config: ServerConfig,
    /// HTTP/1.1 and HTTP/2 settings, with `alt-svc` filled in when HTTP/3
    /// is advertised.
    pub(crate) h1: H1Config,
    pub(crate) h2: H2Config,
    /// The TLS configuration of each listener, by its place in the
    /// configuration: for HTTPS, HTTP/3, SMTPS and STARTTLS on plain SMTP
    /// where the server has a certificate, `None` otherwise. Listeners of
    /// one kind that ask the same of their clients share one.
    pub(crate) tls: Box<[Option<Arc<rustls::ServerConfig>>]>,
    /// The HTTP bindings of each listener, by its place in the
    /// configuration, in the order they are asked: `/healthz` (where mounted
    /// by [`ServerConfig::health_listeners`]), then `/metrics` for the
    /// listeners in [`ServerConfig::metrics_listeners`], then the operator's
    /// path for those in [`ServerConfig::admin_listeners`], then the
    /// application's and the plain binding. Listeners that serve the same
    /// paths share one.
    pub(crate) routers: Box<[Arc<Router>]>,
    /// What each edge last published of its counters, by edge.
    pub(crate) edge_stats: Arc<[CachePadded<EdgeBlock>]>,
    /// Per-edge `kTLS`, `io_uring` multishot receive, and `TlsBufferSlab`
    /// counters, by edge.
    pub(crate) io_offload_stats: Arc<[CachePadded<EdgeIoOffloadBlock>]>,
    /// Whether post-handshake Linux `kTLS` offload is enabled when probed.
    pub(crate) enable_ktls: bool,
    /// Startup Linux `kTLS` (`>= 6.1`) capability probe outcome.
    pub(crate) ktls_probe: zr_io::ktls::KtlsProbeResult,
    /// Whether `io_uring` provided-buffer multishot receive is enabled when probed.
    pub(crate) enable_uring_recv: bool,
    /// Startup `io_uring` `PROVIDE_BUFFERS` + `RECV_MULTISHOT` probe outcome.
    pub(crate) multishot_recv_support: zr_io::uring_buf_ring::MultishotRecvSupport,
    /// Per-edge provided-buffer group configuration for `UringRecvRing`.
    pub(crate) uring_buf_ring: zr_io::uring_buf_ring::BufRingConfig,
    /// Optional server-wide hard ingress queue-depth shedder shared across
    /// edge threads and partition residents.
    pub(crate) ingress_shedder: Option<crate::ingress_shed::EdgeIngressShedder>,
    /// Per-edge nine-stamp request latency breakdown collector.
    #[cfg(feature = "latency-breakdown")]
    pub(crate) edge_breakdown: Arc<[CachePadded<AtomicLatencyBreakdown>]>,
    /// Set when the server is to stop.
    pub(crate) stop: AtomicBool,
    /// One clock for every edge, so their times compare.
    pub(crate) clock: SystemClock,
    /// What the connections of every edge hold for their clients, against
    /// [`ServerConfig::memory_budget`].
    pub(crate) budget: Budget,
    /// The part of the budget what QUIC holds for HTTP/3 clients may take,
    /// on every edge together: [`ServerConfig::quic_part`].
    pub(crate) quic_budget: Budget,
    /// The most of the budget one connection may hold:
    /// [`ServerConfig::share`], worked out once.
    pub(crate) share: usize,
    /// What each edge says of itself, by edge.
    pub(crate) health: Arc<[Mutex<EdgeHealth>]>,
    /// The origin policy of each listener, by its place in the
    /// configuration: [`ServerConfig::origin_policy`] unless
    /// [`ServerConfig::listener_origin_policies`] names the listener.
    pub(crate) policies: Vec<Arc<zr_web::OriginPolicy>>,
    /// The certificates in use, and how many times a reload has replaced
    /// what client certificates are checked against.
    pub(crate) certificates: Arc<Certificates>,
    /// What the client certificates of each listener's connections are
    /// checked against, by its place in the configuration: the client
    /// roots for those in [`ServerConfig::client_auth`], the admin roots
    /// for the HTTPS listeners of the operator's path, `None` for the
    /// rest. A reload's sweep checks only these again.
    pub(crate) recheck: Box<[Option<Arc<ClientCerts>>]>,
    /// Identity policy enforced on client certificates presented on HTTPS
    /// listeners in [`ServerConfig::admin_listeners`]; `None` when no admin
    /// listener is configured.
    pub(crate) admin_cert_policy: Option<Arc<AdminCertPolicy>>,
    /// The changes sent to each edge's checks, by edge.
    pub(crate) inboxes: Box<[CachePadded<Inbox>]>,
    /// The number of partitions, which every native client is told.
    pub(crate) partitions: u32,
    /// The non-zero fleet identity of a formatted replication group runtime,
    /// told on every native connection; `None` on single-node runtimes.
    pub(crate) cluster_id: Option<u64>,
    /// How the runtime places keys, which the native clients of the
    /// listeners in [`ServerConfig::tell_routing`] are told.
    pub(crate) routing_hash: RoutingHash,
    /// The partition rule that extracts placement keys, told alongside
    /// [`Self::routing_hash`] on listeners in [`ServerConfig::tell_routing`].
    pub(crate) partition_rule: PartitionRule,
    /// Per-partition hand-over docks when `attach_to_partitions` is enabled;
    /// `None` otherwise.
    pub(crate) docks: Option<Arc<[Arc<Dock>]>>,
    /// Per-partition resident telemetry blocks (empty when
    /// `attach_to_partitions` is off).
    pub(crate) resident_stats: Arc<[CachePadded<ResidentBlock>]>,
    /// Per-partition resident nine-stamp request latency breakdown collector
    /// (empty when `attach_to_partitions` is off).
    #[cfg(feature = "latency-breakdown")]
    pub(crate) resident_breakdown: Arc<[CachePadded<AtomicLatencyBreakdown>]>,
    /// Per-partition resident death reason, written when a resident dies.
    pub(crate) resident_health: Arc<[Mutex<Option<String>>]>,
    /// Count of attached connections currently lent by each edge thread.
    pub(crate) edge_lent: Arc<[AtomicUsize]>,
    /// Local node ID when running in a replication group (`None` standalone).
    pub(crate) node_id: Option<u64>,
    /// Optional structured operational event sink (inherited from `Runtime`
    /// unless overridden on `ServerBuilder` or `ServerConfig`).
    pub(crate) event_sink: Option<Arc<dyn EventSink>>,
    /// The number of the last change sent to the checks. Held while a
    /// change is put into every edge's inbox, so that changes reach the
    /// edges in one order, the order of their numbers.
    pub(crate) changes: Mutex<u64>,
    /// What a test of this crate has switched on.
    #[cfg(test)]
    pub(crate) faults: Faults,
}

impl Shared {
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

    fn emit_local_admin<T, E: fmt::Display>(&self, action: &'static str, result: &Result<T, E>) {
        if self.event_sink.is_none() {
            return;
        }
        match result {
            Ok(_) => self.emit_event(
                EventLevel::Info,
                None,
                EventKind::AdminAction {
                    principal: "local_api",
                    peer: None,
                    action,
                    accepted: true,
                    status: 200,
                    detail: "ok",
                },
            ),
            Err(err) => {
                let detail = err.to_string();
                self.emit_event(
                    EventLevel::Warn,
                    None,
                    EventKind::AdminAction {
                        principal: "local_api",
                        peer: None,
                        action,
                        accepted: false,
                        status: 500,
                        detail: &detail,
                    },
                );
            }
        }
    }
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
    /// The client's verified name each TLS or QUIC handshake left in its
    /// connection's gateway state, in the order the handshakes ended.
    pub(crate) names: Mutex<Vec<Option<zr_gateway::VerifiedName>>>,
    /// How many times the edges took the lock on the changes sent to their
    /// checks.
    pub(crate) change_locks: std::sync::atomic::AtomicU64,
    /// Runs once, in [`Server::change_checks`], after a change is put into
    /// the first edge's inbox and before it is put into the next.
    pub(crate) between_puts: Hook,
}

/// Something a test runs once at a set point.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Hook(Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(test)]
impl fmt::Debug for Hook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hook")
    }
}

#[cfg(test)]
impl Hook {
    /// Sets what runs, the next time the point is reached.
    pub(crate) fn set(&self, hook: impl FnOnce() + Send + 'static) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// Runs what was set, if anything was, and forgets it.
    fn run(&self) {
        let hook = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(hook) = hook {
            hook();
        }
    }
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
    /// No check of edge `edge` applied the change: none of them takes a
    /// change of its type. This is the first edge, in the order of the
    /// edges, that did not apply it; others may have.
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
    /// A check of edge `edge` takes changes of this type and turned this
    /// one down, for `reason`, as a token check turns down a revoke while
    /// its table of revoked ids is full of ids that have not run out
    /// ([`ChangeRefusal::Full`]), a revoke whose time has passed
    /// ([`ChangeRefusal::Passed`]), and keys that bind the id of a key it
    /// holds to another secret ([`ChangeRefusal::Rebound`]). This is the
    /// first edge, in the order of the edges, that did not apply the
    /// change; others may have. Every edge's checks are handed the same
    /// change and turn it down for the same reason, unless they hold
    /// different state.
    Refused {
        /// The edge, by its place in the order of the edges.
        edge: usize,
        /// Why the first check of that edge to turn the change down did.
        reason: ChangeRefusal,
    },
    /// A change kept in partition 0's log (a revoke, an unrevoke or the
    /// ids of keys retired by a rotation) was not written because the log
    /// refused the record.
    ///
    /// On a replica that is not partition 0's primary, `refusal` carries
    /// [`RefusalCode::NotLeader`] and names the primary when it is known;
    /// [`on_primary`](crate::on_primary) follows it and retries while a
    /// primary is chosen or a node is stopping or busy.
    ///
    /// For [`Server::rotate_token_keys`], the new keys were already given
    /// to this node's edges, and `keys` names the retired key ids still to
    /// be written: pass them to [`Server::retire_token_keys`] on partition
    /// 0's primary. Empty for revokes and unrevokes.
    NotWritten {
        /// The log's refusal of the system record.
        refusal: Refusal,
        /// For [`Server::rotate_token_keys`] and
        /// [`Server::retire_token_keys`], the retired key ids not yet
        /// written to the log; empty otherwise.
        keys: Vec<u32>,
    },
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
            ChangeError::Refused { edge, reason } => {
                write!(f, "a check of edge {edge} turned the change down: {reason}")
            }
            ChangeError::NotWritten { refusal, keys } if keys.is_empty() => {
                write!(f, "the change was not written to the log: {refusal}")
            }
            ChangeError::NotWritten { refusal, keys } => write!(
                f,
                "the retired keys {keys:?} were not written to the log: {refusal}"
            ),
        }
    }
}

impl std::error::Error for ChangeError {}

/// How long [`Server::change_checks`] waits for every edge to take a change
/// in, and how long a system record waits to be written and handed out.
pub(crate) const CHANGE_WAIT: Duration = Duration::from_secs(5);

/// What became of one change sent to the checks of every edge.
pub(crate) struct Delivery {
    took: Vec<Option<Taken>>,
    applied: Applied,
    waiting: usize,
}

impl Delivery {
    /// Whether every edge that still runs has taken the change in.
    pub(crate) fn everywhere(&self) -> bool {
        self.waiting == 0
    }

    /// What became of the change across the edges.
    pub(crate) fn result(&self) -> Result<Applied, ChangeError> {
        // The first edge that turned the change down, or took none of it,
        // says why.
        let failed = self.took.iter().enumerate().find_map(|(edge, took)| {
            let taken = took.as_ref()?;
            match &taken.refused {
                Some(reason) => Some(ChangeError::Refused {
                    edge,
                    reason: reason.clone(),
                }),
                None if taken.applied == 0 => Some(ChangeError::NotApplied { edge }),
                None => None,
            }
        });
        if let Some(failed) = failed {
            Err(failed)
        } else if self.waiting > 0 {
            Err(ChangeError::NotEverywhere {
                applied: self.applied.clone(),
                waiting: self.waiting,
            })
        } else if self.applied.edges == 0 {
            Err(ChangeError::NoEdge)
        } else {
            Ok(self.applied.clone())
        }
    }

    /// The key ids whose grants the edges' checks said may end with this
    /// change, sorted with duplicates removed.
    fn ended_keys(&self) -> Vec<u32> {
        let mut keys = Vec::new();
        for taken in self.took.iter().flatten() {
            if let Ends::Keys(removed) = &taken.ends {
                keys.extend_from_slice(removed);
            }
        }
        keys.sort_unstable();
        keys.dedup();
        keys
    }
}

/// A change on its way to the checks of one edge.
pub(crate) struct Change {
    /// The number of the change: each one sent has a higher number than
    /// the one before. An edge applies none older than one it has applied.
    pub(crate) seq: u64,
    /// The change, shared by every edge it is sent to.
    pub(crate) what: Arc<dyn Any + Send + Sync>,
    /// Where the edge says what its checks did with it, with its place
    /// among the edges.
    pub(crate) done: mpsc::Sender<(usize, Taken)>,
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
    pub(crate) fn put(&self, change: Change) -> bool {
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
        &self.routers[listener]
    }

    /// The origin policy for a connection made through listener
    /// `listener`, by its place in the configuration.
    pub(crate) fn policy(&self, listener: usize) -> &Arc<zr_web::OriginPolicy> {
        &self.policies[listener]
    }

    /// How many edge threads still take changes (their inbox is open).
    pub(crate) fn running(&self) -> usize {
        self.inboxes.iter().filter(|inbox| !inbox.closed()).count()
    }

    /// Whether post-handshake Linux `kTLS` (`>= 6.1`) offload is active.
    pub(crate) fn use_ktls(&self) -> bool {
        self.enable_ktls && self.ktls_probe.is_ktls_available()
    }

    /// Whether per-edge `io_uring` provided-buffer multishot receive is active.
    pub(crate) fn use_uring_recv(&self) -> bool {
        self.enable_uring_recv
            && self.config.buffer_pool == 0
            && self.multishot_recv_support.is_supported()
    }

    /// Sends `changes` in order to every edge's checks and waits up to
    /// [`CHANGE_WAIT`] in total for every running edge to take them in.
    pub(crate) fn deliver(
        &self,
        wakers: &[Arc<Waker>],
        changes: &[Arc<dyn Any + Send + Sync>],
    ) -> Vec<Delivery> {
        let inboxes = &self.inboxes;
        let mut pending = Vec::with_capacity(changes.len());
        // Numbered and put into every edge's inbox under one lock, so that
        // every edge receives the changes in one order: two callers at once
        // cannot leave one edge on the first and another on the second.
        // The lock is let go before waiting for the edges.
        let mut last = self.changes.lock().unwrap_or_else(PoisonError::into_inner);
        for what in changes {
            let (done, acks) = mpsc::channel();
            let mut sent = vec![false; inboxes.len()];
            *last += 1;
            let seq = *last;
            for (index, inbox) in inboxes.iter().enumerate() {
                #[cfg(test)]
                if index > 0 {
                    self.faults.between_puts.run();
                }
                let change = Change {
                    seq,
                    what: what.clone(),
                    done: done.clone(),
                };
                if inbox.put(change) {
                    sent[index] = true;
                    if let Some(waker) = wakers.get(index) {
                        let _ = waker.wake();
                    }
                    if index >= self.config.edges
                        && let Some(docks) = &self.docks
                        && let Some(dock) = docks.get(index - self.config.edges)
                    {
                        dock.wake_partition();
                    }
                }
            }
            // The edges hold the only senders left: once each has applied
            // the change or ended, the wait for it is over.
            drop(done);
            pending.push((sent, acks));
        }
        drop(last);
        let deadline = Instant::now() + CHANGE_WAIT;
        let mut out = Vec::with_capacity(pending.len());
        for (sent, acks) in pending {
            let mut took: Vec<Option<Taken>> = vec![None; inboxes.len()];
            let mut left = sent.iter().filter(|&&sent| sent).count();
            while left > 0 {
                let wait = deadline.saturating_duration_since(Instant::now());
                let Ok((index, taken)) = acks.recv_timeout(wait) else {
                    break;
                };
                if took[index].replace(taken).is_none() {
                    left -= 1;
                }
            }
            let mut applied = Applied::default();
            let mut waiting = 0;
            for (index, took) in took.iter().enumerate() {
                match took {
                    Some(taken) => {
                        applied.edges += 1;
                        applied.checks += taken.applied;
                    }
                    None if sent[index] && !inboxes[index].closed() => waiting += 1,
                    None => applied.dead += 1,
                }
            }
            out.push(Delivery {
                took,
                applied,
                waiting,
            });
        }
        out
    }
}

/// Type-erased loader that reads fresh token signing keys from a configured
/// source (such as a file on disk), returning a value accepted by
/// `Check::change` (for example `zero_rs_auth::Keys`).
pub(crate) type KeyLoader =
    Arc<dyn Fn() -> Result<Arc<dyn Any + Send + Sync>, String> + Send + Sync>;

/// Why [`TokenOps::reload_token_keys`] refused to reload keys.
#[derive(Debug)]
pub(crate) enum ReloadKeysError {
    /// No loader was installed with [`ServerBuilder::token_keys_loader`].
    Unconfigured,
    /// The loader itself returned an error.
    Load(String),
    /// The loaded keys were rejected by the edges or partition 0's log.
    Change(ChangeError),
}

impl fmt::Display for ReloadKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReloadKeysError::Unconfigured => {
                write!(
                    f,
                    "no token keys loader was configured: call token_keys_loader()"
                )
            }
            ReloadKeysError::Load(why) => write!(f, "could not load token keys: {why}"),
            ReloadKeysError::Change(err) => err.fmt(f),
        }
    }
}

/// Shared runtime path for token key rotation, key retirement, and token
/// revocation/unrevocation, used by both [`Server`] methods and `zr-admin`.
pub(crate) struct TokenOps {
    shared: Arc<Shared>,
    wakers: Arc<[Arc<Waker>]>,
    revokes: Option<Arc<Revokes>>,
    key_loader: Option<KeyLoader>,
    /// Serializes `reload_token_keys` so two concurrent reloads cannot load
    /// older and newer key files out of order and deliver the older set last.
    reload_lock: Mutex<()>,
}

impl TokenOps {
    pub(crate) fn new(
        shared: Arc<Shared>,
        wakers: Arc<[Arc<Waker>]>,
        revokes: Option<Arc<Revokes>>,
        key_loader: Option<KeyLoader>,
    ) -> TokenOps {
        TokenOps {
            shared,
            wakers,
            revokes,
            key_loader,
            reload_lock: Mutex::new(()),
        }
    }

    pub(crate) fn change_checks(
        &self,
        what: Arc<dyn Any + Send + Sync>,
    ) -> Result<Applied, ChangeError> {
        self.shared
            .deliver(&self.wakers, &[what])
            .pop()
            .map_or(Err(ChangeError::NoEdge), |d| d.result())
    }

    pub(crate) fn rotate_token_keys(
        &self,
        what: Arc<dyn Any + Send + Sync>,
    ) -> Result<Applied, ChangeError> {
        let Some(delivery) = self.shared.deliver(&self.wakers, &[what]).pop() else {
            return Err(ChangeError::NoEdge);
        };
        let applied = delivery.result()?;
        if let Some(revokes) = &self.revokes {
            let removed = revokes.unretired(delivery.ended_keys());
            if !removed.is_empty() {
                self.retire_unretired(revokes, removed)?;
            }
        }
        Ok(applied)
    }

    pub(crate) fn reload_token_keys(&self) -> Result<Applied, ReloadKeysError> {
        let Some(loader) = &self.key_loader else {
            return Err(ReloadKeysError::Unconfigured);
        };
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let keys = loader().map_err(ReloadKeysError::Load)?;
        self.rotate_token_keys(keys)
            .map_err(ReloadKeysError::Change)
    }

    pub(crate) fn retire_token_keys(&self, keys: &[u32]) -> Result<Applied, ChangeError> {
        let mut unique = keys.to_vec();
        unique.sort_unstable();
        unique.dedup();
        let Some(revokes) = &self.revokes else {
            let mut last = None;
            for key in unique {
                last = Some(self.change_checks(Arc::new(RetireKey::new(key)))?);
            }
            return match last {
                Some(applied) => Ok(applied),
                None => self.idle_applied(),
            };
        };
        let todo = revokes.unretired(unique);
        if todo.is_empty() {
            return self.idle_applied();
        }
        self.retire_unretired(revokes, todo)
    }

    pub(crate) fn revoke_token(
        &self,
        id: [u8; 16],
        until: Timestamp,
    ) -> Result<Applied, ChangeError> {
        let Some((revokes, policy)) = self
            .revokes
            .as_ref()
            .and_then(|r| r.revocation.map(|policy| (r, policy)))
        else {
            return self.change_checks(Arc::new(Revoke::new(id, until)));
        };
        let end = match policy.end(until, self.shared.clock.wall(), revokes.skew) {
            Ok(end) => end,
            Err(reason) => {
                let _ = self.change_checks(Arc::new(Hold::new(id, Timestamp(0))));
                return Err(ChangeError::Refused { edge: 0, reason });
            }
        };
        match revokes.write(KIND_REVOKE, vec![(id.to_vec(), end)], &self.shared) {
            Ok(outcome) => outcome,
            Err(refusal) if refusal.code == RefusalCode::TooLarge => {
                let _ = self.change_checks(Arc::new(Hold::new(id, Timestamp(0))));
                Err(ChangeError::Refused {
                    edge: 0,
                    reason: ChangeRefusal::Full,
                })
            }
            Err(refusal) => Err(ChangeError::NotWritten {
                refusal,
                keys: Vec::new(),
            }),
        }
    }

    pub(crate) fn unrevoke_token(&self, id: [u8; 16]) -> Result<Applied, ChangeError> {
        let Some(revokes) = self.revokes.as_ref().filter(|r| r.revocation.is_some()) else {
            return self.change_checks(Arc::new(Unrevoke::new(id)));
        };
        revokes
            .write(KIND_REVOKE, vec![(id.to_vec(), Timestamp(0))], &self.shared)
            .map_err(|refusal| ChangeError::NotWritten {
                refusal,
                keys: Vec::new(),
            })?
    }

    fn idle_applied(&self) -> Result<Applied, ChangeError> {
        let running = self.shared.running();
        if running == 0 {
            Err(ChangeError::NoEdge)
        } else {
            Ok(Applied {
                edges: running,
                checks: 0,
                dead: self.shared.inboxes.len() - running,
            })
        }
    }

    fn retire_unretired(&self, revokes: &Revokes, keys: Vec<u32>) -> Result<Applied, ChangeError> {
        const CHUNK: usize = (SYSTEM_BODY_MAX - 1) / (1 + 4 + 8);
        let mut last = Applied::default();
        for (offset, chunk) in keys.chunks(CHUNK).enumerate() {
            let start = offset * CHUNK;
            let entries = chunk
                .iter()
                .map(|key| (key.to_le_bytes().to_vec(), Timestamp(u64::MAX)))
                .collect();
            last = revokes
                .write(KIND_RETIRE, entries, &self.shared)
                .map_err(|refusal| ChangeError::NotWritten {
                    refusal,
                    keys: keys[start..].to_vec(),
                })??;
        }
        Ok(last)
    }
}

/// Sets up a server over a runtime.
pub struct ServerBuilder<'r, A: App> {
    runtime: &'r Runtime<A>,
    config: ServerConfig,
    checks: Box<dyn FnMut(usize, usize) -> Checks + 'r>,
    bindings: Vec<Arc<dyn HttpBinding>>,
    peer: Option<PeerTls>,
    token_keys_loader: Option<KeyLoader>,
    admin_runtime: Option<Arc<dyn AdminRuntime>>,
    enable_ktls: bool,
    enable_uring_recv: bool,
    uring_buf_ring: zr_io::uring_buf_ring::BufRingConfig,
    ingress_shedder: Option<crate::ingress_shed::EdgeIngressShedder>,
    event_sink_override: Option<EventSinkHandle>,
    mqtt_require_credential: Option<bool>,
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

    /// Configures a Unix-domain socket path for local shared-memory native
    /// (`zr1`) connections. See [`ServerConfig::shm_path`].
    pub fn listen_shm(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.shm_path = Some(path.into());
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

    /// Restricts `GET /healthz` to the listener indices in `listeners` (served
    /// with full detail). Pass an empty iterator to disable `GET /healthz`
    /// on every listener. See [`ServerConfig::health_listeners`].
    pub fn health_listeners(mut self, listeners: impl IntoIterator<Item = usize>) -> Self {
        self.config.health_listeners = Some(listeners.into_iter().collect());
        self
    }

    /// Adds a listener that serves full-detail `GET /healthz` and opts other
    /// listeners out unless also added via [`ServerBuilder::health_listeners`]
    /// or [`ServerBuilder::listen_with_health`]. It must speak HTTP:
    /// [`Protocol::Http`], [`Protocol::Https`] or [`Protocol::Http3`]. See
    /// [`ServerConfig::health_listeners`].
    pub fn listen_with_health(mut self, protocol: Protocol, addr: SocketAddr) -> Self {
        let at = self.config.listeners.len();
        self.config.listeners.push(Listener { protocol, addr });
        self.config
            .health_listeners
            .get_or_insert_with(Vec::new)
            .push(at);
        self
    }

    /// Adds a listener that also serves the operator's admin paths:
    ///
    /// * Read-only: `/admin/node`, `/admin/placement`,
    ///   `/admin/members/<partition>`, `/admin/commands/<id>`.
    /// * TLS and token administration: `/admin/reload-tls`,
    ///   `/admin/rotate-token-keys`, `/admin/retire-token-keys`,
    ///   `/admin/revoke-token`, `/admin/unrevoke-token`.
    /// * Membership, view-rebuild, fencing, and loss-waiver mutations
    ///   (destructive and cluster-state-changing operations):
    ///   `/admin/members/join`, `/admin/members/change`,
    ///   `/admin/members/drop-change`, `/admin/members/drop-partition`,
    ///   `/admin/members/forget`, `/admin/members/new-group`,
    ///   `/admin/members/transfer-leadership`, `/admin/views/rebuild`,
    ///   `/admin/fence`, `/admin/unfence`, and `/admin/accept-loss`.
    ///
    /// It must speak HTTP: [`Protocol::Http`], [`Protocol::Https`] or
    /// [`Protocol::Http3`], and must bind to a loopback address or speak HTTPS
    /// with [`TlsSettings::with_admin_roots`]. See
    /// [`ServerConfig::admin_listeners`].
    pub fn listen_with_admin(mut self, protocol: Protocol, addr: SocketAddr) -> Self {
        let at = self.config.listeners.len();
        self.config.listeners.push(Listener { protocol, addr });
        self.config.admin_listeners.push(at);
        self
    }

    /// Adds a listener that asks each client for a certificate, as `auth`
    /// says. It must speak HTTPS, HTTP/3, SMTPS or SMTP, and the
    /// [`TlsSettings`] must have client roots. See
    /// [`ServerConfig::client_auth`].
    pub fn listen_with_client_auth(
        mut self,
        protocol: Protocol,
        addr: SocketAddr,
        auth: ClientAuth,
    ) -> Self {
        let at = self.config.listeners.len();
        self.config.listeners.push(Listener { protocol, addr });
        self.config.client_auth.push((at, auth));
        self
    }

    /// Has the listener at place `listener` in [`ServerConfig::listeners`]
    /// tell its clients of the native protocol how keys are placed. It must
    /// speak [`Protocol::Native`] or [`Protocol::Https`]. See
    /// [`ServerConfig::tell_routing`].
    pub fn tell_routing(mut self, listener: usize) -> Self {
        if !self.config.tell_routing.contains(&listener) {
            self.config.tell_routing.push(listener);
        }
        self
    }

    /// Sets the token the operator's path asks for. See
    /// [`ServerConfig::admin_token`].
    pub fn admin_token(mut self, token: AdminToken) -> Self {
        self.config.admin_token = Some(token);
        self
    }

    /// Sets the cluster DNS suffix authorizing `n<number>.<suffix>` node
    /// client certificates on HTTPS admin listeners. See
    /// [`ServerConfig::admin_cluster_suffix`].
    pub fn admin_cluster_suffix(mut self, suffix: impl Into<String>) -> Self {
        self.config.admin_cluster_suffix = Some(suffix.into());
        self
    }

    /// Adds an authorized operator DNS name for client certificates presented
    /// on HTTPS admin listeners. See [`ServerConfig::admin_operators`].
    pub fn admin_operator(mut self, name: impl Into<String>) -> Self {
        self.config.admin_operators.push(name.into());
        self
    }

    /// Supplies a non-blocking snapshot function used by `GET /admin/node` on
    /// [`ServerConfig::admin_listeners`] to report this node's number
    /// (`0..=65,534`), cluster identity, and held partitions with their roles.
    ///
    /// When unset, `GET /admin/node` reports the node number from
    /// [`ServerBuilder::peer_tls`] (if any), no cluster identity, and each
    /// partition from the runtime's last-published snapshot (`"member"` when
    /// replicated, `"standalone"` otherwise). The function runs on an edge
    /// thread and must never block or perform I/O.
    pub fn node_snapshot<F>(mut self, snapshot: F) -> Self
    where
        F: Fn() -> (Option<u16>, Option<u64>, Vec<(u32, String)>) + Send + Sync + 'static,
    {
        self.admin_runtime = Some(Arc::new(FnAdminRuntime::new(move || {
            let (node, cluster, partitions) = snapshot();
            NodeSnapshot {
                node,
                cluster,
                partitions: partitions
                    .into_iter()
                    .map(|(partition, role)| PartitionRole { partition, role })
                    .collect(),
            }
        })));
        self
    }

    /// Sets the loader called when [`Server::reload_token_keys`] or
    /// `POST /admin/rotate-token-keys` asks the server to read its token
    /// signing keys again from their configured source, such as a file on
    /// disk.
    ///
    /// The loader runs on the calling thread or on `zr-admin`, never on an
    /// edge thread, so raw key material never travels over HTTP or
    /// command-line arguments. Error messages from `E` are returned in the
    /// admin status report's `detail` field and must never include secret
    /// key bytes.
    pub fn token_keys_loader<K, E, F>(mut self, load: F) -> Self
    where
        K: Any + Send + Sync + 'static,
        E: fmt::Display,
        F: Fn() -> Result<K, E> + Send + Sync + 'static,
    {
        self.token_keys_loader = Some(Arc::new(move || {
            load()
                .map(|keys| Arc::new(keys) as Arc<dyn Any + Send + Sync>)
                .map_err(|err| err.to_string())
        }));
        self
    }

    /// Sets the certificate for HTTPS, HTTP/3 and SMTPS.
    pub fn tls(mut self, tls: TlsSettings) -> Self {
        self.config.tls = Some(tls);
        self
    }

    /// Hands the server the TLS of this node's links to its group, the
    /// same [`PeerTls`] the node's [`TlsLinks`](crate::TlsLinks) were made
    /// with, or a clone of it, so that [`Server::reload_peer_tls`] and
    /// [`Server::reload_tls_files`] reach them.
    pub fn peer_tls(mut self, peer: PeerTls) -> Self {
        self.peer = Some(peer);
        self
    }

    /// Sets how the check slots of each serving thread are filled. Until it
    /// (or [`ServerBuilder::checks_with_total`]) is called the lineup is
    /// [`Checks::new`], which has no check: the server is open, and admits
    /// every caller that reaches a listener to its commands, queries,
    /// subscriptions and blobs without a credential. Install an
    /// authenticating check (for example `TokenAuth` of `zero-rs-auth`)
    /// before listening on an address that is not loopback.
    ///
    /// It is called once per edge thread (`0..edges`) and, when
    /// [`ServerConfig::attach_to_partitions`] is enabled, once per partition
    /// resident (`edges..edges + partitions`), because every serving thread
    /// keeps its own checks and their state.
    ///
    /// When a check divides a global limit across all serving instances, use
    /// [`ServerBuilder::checks_with_total`] to receive the total instance count
    /// alongside each index.
    pub fn checks(mut self, mut make: impl FnMut(usize) -> Checks + 'r) -> Self {
        self.checks = Box::new(move |index, _total| make(index));
        self
    }

    /// Sets how the check slots of each serving thread are filled, passing
    /// `(index, total)` where `total` is `edges` when
    /// [`ServerConfig::attach_to_partitions`] is off and `edges + partitions`
    /// when it is on.
    ///
    /// Callers that divide a server-wide quota (such as a per-server rate
    /// limit) across every edge and partition resident can divide by `total`.
    pub fn checks_with_total(mut self, make: impl FnMut(usize, usize) -> Checks + 'r) -> Self {
        self.checks = Box::new(make);
        self
    }

    /// Adds an HTTP binding. Bindings are asked in the order they were added,
    /// after `/healthz` and before the plain binding.
    ///
    /// Bindings that accept request bodies arriving in pieces should implement
    /// [`HttpBinding::head_caller`](zr_http::HttpBinding::head_caller) so the
    /// gateway authenticates and authorizes the caller from the head before
    /// buffering the body or sending `100 Continue`; custom bindings inherit
    /// the default `None`.
    pub fn binding(mut self, binding: Arc<dyn HttpBinding>) -> Self {
        self.bindings.push(binding);
        self
    }

    /// Sets the origin policy of every HTTP listener that has none of its
    /// own. See [`ServerConfig::origin_policy`].
    pub fn origin_policy(mut self, policy: zr_web::OriginPolicy) -> Self {
        self.config.origin_policy = policy;
        self
    }

    /// Sets the origin policy of the listener at place `listener` in
    /// [`ServerConfig::listeners`], in place of any it was given before.
    /// It must speak HTTP: [`Protocol::Http`], [`Protocol::Https`] or
    /// [`Protocol::Http3`]. See [`ServerConfig::listener_origin_policies`].
    pub fn listener_origin_policy(mut self, listener: usize, policy: zr_web::OriginPolicy) -> Self {
        let policies = &mut self.config.listener_origin_policies;
        policies.retain(|(at, _)| *at != listener);
        policies.push((listener, policy));
        self
    }

    /// Enables or disables post-handshake Linux `kTLS` (`>= 6.1`) offload when
    /// [`zr_io::ktls::probe_ktls_support`] reports
    /// [`zr_io::ktls::TlsDataPath::KernelTls`] (enabled by default).
    ///
    /// When disabled or unavailable, TLS connections use user-space `rustls`
    /// backed by thread-local [`zr_io::ktls::TlsBufferSlab`] scratch buffers
    /// that are drained before idle poll waits.
    pub fn ktls(mut self, enabled: bool) -> Self {
        self.enable_ktls = enabled;
        self
    }

    /// Enables or disables per-edge Linux `io_uring` provided-buffer multishot
    /// receive (`PROVIDE_BUFFERS` + `RECV_MULTISHOT`) when
    /// [`zr_io::uring_buf_ring::probe_multishot_recv_support`] reports
    /// [`zr_io::uring_buf_ring::MultishotRecvSupport::Supported`] and
    /// [`ServerConfig::buffer_pool`] is `0` (enabled by default).
    pub fn uring_recv(mut self, enabled: bool) -> Self {
        self.enable_uring_recv = enabled;
        self
    }

    /// Configures the per-edge `io_uring` provided-buffer group used when
    /// [`ServerBuilder::uring_recv`] is active (defaults to `128` buffers of
    /// `4,096` bytes each in group `0`).
    pub fn uring_buf_ring(mut self, config: zr_io::uring_buf_ring::BufRingConfig) -> Self {
        self.uring_buf_ring = config;
        self
    }

    /// Configures a server-wide lock-free [`EdgeIngressShedder`](crate::EdgeIngressShedder)
    /// enforcing `config` (`max_depth` and `retry_after_ms`) across all edge
    /// threads and partition residents.
    ///
    /// When concurrent in-flight requests admitted across the server reach
    /// [`IngressCapConfig::max_depth`](zr_runtime::IngressCapConfig::max_depth),
    /// excess requests shed immediately:
    /// * HTTP/1.1, HTTP/2, and HTTP/3 requests receive `503 Service Unavailable`
    ///   with `Retry-After` and `Zr-Retry-After-Ms` headers and
    ///   [`OVERLOADED_JSON_BODY`](crate::OVERLOADED_JSON_BODY).
    /// * Upgraded WebSocket connections submitting new requests close with RFC
    ///   6455 code `1013` (`Try Again Later`) and reason `"overloaded"`.
    /// * Native (`zr1`) requests receive [`RefusalCode::Overloaded`] carrying
    ///   `retry_after_ms` and [`OVERLOADED_DETAIL`](crate::OVERLOADED_DETAIL).
    pub fn ingress_cap(mut self, config: zr_runtime::IngressCapConfig) -> Self {
        self.ingress_shedder = Some(crate::ingress_shed::EdgeIngressShedder::new(config));
        self
    }

    /// Attaches a pre-constructed [`EdgeIngressShedder`](crate::EdgeIngressShedder)
    /// (for example, wrapping a shared [`zr_runtime::IngressGate`]) across all
    /// edge threads and partition residents.
    pub fn ingress_shedder(mut self, shedder: crate::ingress_shed::EdgeIngressShedder) -> Self {
        self.ingress_shedder = Some(shedder);
        self
    }

    /// Overrides the structured operational event sink for this server.
    ///
    /// By default, [`Server::builder`] inherits the runtime's event sink; pass
    /// [`zr_runtime::NoopEventSink`] to suppress server events independently.
    pub fn event_sink(mut self, sink: impl EventSink) -> Self {
        self.event_sink_override = Some(EventSinkHandle::new(sink));
        self
    }

    /// Explicitly sets whether MQTT `CONNECT` requires a password accepted by
    /// the gateway's checks, overriding both
    /// [`MqttConfig::require_credential`](zr_mqtt::MqttConfig::require_credential)
    /// and the automatic default that enables it when the lineup reports
    /// [`Checks::requires_credential`].
    pub fn mqtt_require_credential(mut self, require: bool) -> Self {
        self.mqtt_require_credential = Some(require);
        self
    }

    /// Binds every listener and starts the edge threads.
    ///
    /// On Linux, checks the process's `Max open files` soft limit from
    /// `/proc/self/limits` before binding any listener, refusing to start with
    /// [`ServerError::Config`] (naming both the soft limit and the required
    /// count) when it is below what the configuration allows the server to
    /// hold. Other systems are not checked.
    pub fn start(mut self) -> Result<Server, ServerError> {
        if self.enable_uring_recv {
            self.uring_buf_ring
                .validate()
                .map_err(|e| ServerError::Config(format!("invalid uring_buf_ring: {e}")))?;
        }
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
        if config.listeners.is_empty() && config.shm_path.is_none() {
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
        for &at in &config.tell_routing {
            match config.listeners.get(at) {
                None => {
                    return Err(ServerError::Config(format!(
                        "tell_routing names listener {at}, but there are only {}",
                        config.listeners.len()
                    )));
                }
                Some(listener)
                    if !matches!(listener.protocol, Protocol::Native | Protocol::Https) =>
                {
                    return Err(ServerError::Config(format!(
                        "tell_routing names listener {at}, which speaks {:?}: only native and \
                         HTTPS listeners speak the native protocol",
                        listener.protocol
                    )));
                }
                Some(_) => {}
            }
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
        if let Some(health_listeners) = &config.health_listeners {
            for (i, &at) in health_listeners.iter().enumerate() {
                match config.listeners.get(at) {
                    None => {
                        return Err(ServerError::Config(format!(
                            "health_listeners names listener {at}, but there are only {}",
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
                            "listener {at} speaks {:?}, which cannot answer GET /healthz",
                            listener.protocol
                        )));
                    }
                    Some(_) if health_listeners[..i].contains(&at) => {
                        return Err(ServerError::Config(format!(
                            "health_listeners names listener {at} more than once"
                        )));
                    }
                    Some(_) => {}
                }
            }
        }
        let policies = origin_policies(&config)?;
        // Every admin listener must bind to a loopback address or require a
        // client certificate (HTTPS with admin roots), and must have a
        // credential to verify before any socket is bound.
        config.check_admin_listeners()?;
        let admin_cert_policy = (!config.admin_listeners.is_empty())
            .then(|| {
                AdminCertPolicy::from_config(
                    config.admin_cluster_suffix.as_deref(),
                    &config.admin_operators,
                )
                .map(Arc::new)
            })
            .transpose()?;
        for (i, &(at, _)) in config.client_auth.iter().enumerate() {
            match config.listeners.get(at) {
                None => {
                    return Err(ServerError::Config(format!(
                        "client_auth names listener {at}, but there are only {}",
                        config.listeners.len()
                    )));
                }
                Some(listener)
                    if !matches!(
                        listener.protocol,
                        Protocol::Https | Protocol::Http3 | Protocol::Smtps | Protocol::Smtp
                    ) =>
                {
                    return Err(ServerError::Config(format!(
                        "listener {at} speaks {:?}, which has no TLS handshake to ask for \
                         a client certificate in",
                        listener.protocol
                    )));
                }
                Some(_) if config.client_auth[..i].iter().any(|&(was, _)| was == at) => {
                    return Err(ServerError::Config(format!(
                        "client_auth names listener {at} twice"
                    )));
                }
                Some(_) if config.tls.is_none() => {
                    return Err(ServerError::Config(
                        "a listener that asks for a client certificate needs a certificate \
                         of its own: call tls()"
                            .into(),
                    ));
                }
                Some(_) => {}
            }
        }
        let partitions = self.runtime.handle().partitions();
        let (has_group_links, replication_peers) = self.runtime.replication_descriptor_shape();
        crate::open_files::check(
            &config,
            crate::open_files::RuntimeOpenFiles {
                partitions,
                has_group_links,
                replication_peers,
            },
        )?;
        let mut lent_ports = LentPortsGuard::new();
        let mut docks_vec = Vec::new();
        let mut resident_active = Vec::new();
        if config.attach_to_partitions {
            let new_resident_ports = self.runtime.resident_ports_needed();
            let needed = new_resident_ports.saturating_add(config.edges);
            if self.runtime.edge_ports_remaining() < needed {
                return Err(ServerError::Config(format!(
                    "runtime has only {} free edge port(s) remaining in max_edges, need {} \
                     ({} edge(s) plus {} new resident port(s); raise max_edges)",
                    self.runtime.edge_ports_remaining(),
                    needed,
                    config.edges,
                    new_resident_ports,
                )));
            }
            resident_active.resize(partitions as usize, false);
            for partition in 0..partitions {
                if self.runtime.partition_accepts_resident(partition) {
                    let port = self.runtime.lend_resident_port(partition)?;
                    lent_ports.push(port);
                    resident_active[partition as usize] = true;
                }
            }
            if self.runtime.edge_ports_remaining() < config.edges {
                let lent_count = resident_active.iter().filter(|&&active| active).count();
                return Err(ServerError::Config(format!(
                    "runtime has only {} free edge port(s) remaining in max_edges after lending \
                     {} resident port(s), need {} for edges (raise max_edges)",
                    self.runtime.edge_ports_remaining(),
                    lent_count,
                    config.edges,
                )));
            }
            for partition in 0..partitions {
                let wake = self.runtime.partition_wake(partition)?;
                if resident_active[partition as usize] {
                    docks_vec.push(Dock::new(config.max_attached, wake));
                } else {
                    docks_vec.push(Dock::new_unheld(config.max_attached, wake));
                }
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
            let sockets = listen::tcp(listener.addr, config.edges, config.listen_backlog as i32)
                .map_err(|e| {
                    ServerError::io(format!("could not listen on {}", listener.addr), e)
                })?;
            let addr = sockets[0]
                .local_addr()
                .map_err(|e| ServerError::io("could not read a listener's address", e))?;
            addrs.push((listener.protocol, addr));
            bound.push((i, listener.protocol, sockets));
        }

        let (shm_bound, mut shm_guard) = match &config.shm_path {
            Some(path) => {
                let (listener, id) =
                    listen::unix(path, config.listen_backlog as i32, config.shm_socket_mode)
                        .map_err(|e| {
                            ServerError::io(
                                format!(
                                    "could not listen on shared-memory socket {}",
                                    path.display()
                                ),
                                e,
                            )
                        })?;
                (
                    Some(listener),
                    ShmSocketGuard {
                        socket: Some((path.clone(), id)),
                    },
                )
            }
            None => (None, ShmSocketGuard { socket: None }),
        };

        // Every TLS configuration below chooses its certificate from one
        // table, read once for each handshake, which a reload replaces
        // without a new configuration; and those that ask clients for a
        // certificate check it against one set of roots, which a reload
        // replaces the same way.
        let public = match &config.tls {
            Some(tls) => Some(Arc::new(ServerCerts::new(tls.table()?))),
            None => None,
        };
        let clients = match &config.tls {
            Some(tls) if !config.client_auth.is_empty() => Some(Arc::new(tls.client_certs()?)),
            _ => None,
        };
        // Loopback HTTPS admin listeners request an admin client certificate
        // optionally (so clients without one receive HTTP 401 on `/admin/*` or
        // authenticate with `admin_token`); non-loopback HTTPS admin listeners
        // require a verified, authorized client certificate at the handshake.
        let admin_certs = match &config.tls {
            Some(tls) => tls.admin_certs()?.map(Arc::new),
            None => None,
        };
        let admin_https = |at: usize| {
            config.admin_listeners.contains(&at)
                && config.listeners[at].protocol == Protocol::Https
                && admin_certs.is_some()
        };
        let admin_auth = |at: usize| -> Option<ClientAuth> {
            admin_https(at).then(|| {
                if config.listeners[at].addr.ip().is_loopback() {
                    ClientAuth::Optional
                } else {
                    ClientAuth::Required
                }
            })
        };
        let recheck: Box<[Option<Arc<ClientCerts>>]> = (0..config.listeners.len())
            .map(|at| {
                if config.client_auth.iter().any(|&(was, _)| was == at) {
                    clients.clone()
                } else if admin_https(at) {
                    admin_certs.clone()
                } else {
                    None
                }
            })
            .collect();

        // HTTP/3 has a TLS configuration of its own: its one protocol is h3,
        // and it takes early data, which the gateway lets through only for
        // requests that are safe to repeat. Where there is a limit for one
        // address it takes none: early data is served before the client has
        // proved its address, and so before its connection can be counted
        // (DX11106). SMTP has one of its own too, for SMTPS and for
        // STARTTLS: it chooses no protocol, so a client that asks for one is
        // not turned away, and nothing else is spoken on it. A listener that
        // asks for a client certificate takes no early data.
        let early_data = config.max_connections_per_address.is_none();
        const HTTPS: &[&[u8]] = &[b"h2", b"http/1.1", zr_wire::ALPN];
        const H3: &[&[u8]] = &[b"h3"];
        // Each configuration made, by the listeners' kind and what they ask
        // of their clients, and whether they check the admin roots.
        type Asks = (Protocol, Option<ClientAuth>, bool);
        let mut made: Vec<(Asks, Arc<rustls::ServerConfig>)> = Vec::new();
        let mut tls = Vec::with_capacity(config.listeners.len());
        for (at, listener) in config.listeners.iter().enumerate() {
            let (kind, alpn, early) = match listener.protocol {
                Protocol::Https => (Protocol::Https, HTTPS, false),
                Protocol::Http3 => (Protocol::Http3, H3, early_data),
                Protocol::Smtp | Protocol::Smtps => (Protocol::Smtps, &[][..], false),
                _ => {
                    tls.push(None);
                    continue;
                }
            };
            let Some(certs) = &public else {
                tls.push(None);
                continue;
            };
            let auth = config
                .client_auth
                .iter()
                .find(|&&(was, _)| was == at)
                .map(|&(_, auth)| auth);
            let admin = admin_https(at);
            let effective_auth = admin_auth(at).or(auth);
            let key = (kind, effective_auth, admin);
            if let Some((_, made)) = made.iter().find(|(made, _)| *made == key) {
                tls.push(Some(made.clone()));
                continue;
            }
            let verifier = match admin_certs
                .as_ref()
                .zip(admin_auth(at))
                .zip(admin_cert_policy.as_ref())
            {
                Some(((admin_certs, mode), policy)) => Some(AdminCertVerifier::wrap(
                    admin_certs.verifier(mode),
                    policy.clone(),
                )),
                None => auth
                    .zip(clients.as_ref())
                    .map(|(auth, clients)| clients.verifier(auth)),
            };
            let (session_cache_size, profile, stateless_tickets, ticket_lifetime_secs) =
                match config.tls.as_ref() {
                    Some(t) => (
                        t.session_cache_size(),
                        t.profile(),
                        t.stateless_tickets(),
                        t.ticket_lifetime_secs(),
                    ),
                    None => (
                        TlsSettings::DEFAULT_SESSION_CACHE_SIZE,
                        zr_transport::TlsProfile::HybridPq,
                        true,
                        zr_transport::DEFAULT_TICKET_LIFETIME_SECS,
                    ),
                };
            // QUIC 0-RTT early data requires rustls's stateful single-use
            // ticket store so replayed 0-RTT tickets are rejected on second
            // take (`Aes256GcmTicketer` intentionally sets
            // `max_early_data_size = 0`). Keep stateless 256-bit tickets on
            // HTTPS, SMTPS, and 0-RTT-disabled HTTP/3 listeners.
            let use_stateless = stateless_tickets && !(early && session_cache_size > 0);
            let resumption = zr_transport::TlsSessionResumptionConfig {
                stateless_tickets: use_stateless,
                server_cache_size: session_cache_size,
                ticket_lifetime_secs,
                early_data: early && !use_stateless && session_cache_size > 0,
                ..zr_transport::TlsSessionResumptionConfig::default()
            };
            let built = zr_transport::server_config_from_with_resumption(
                certs.clone(),
                verifier,
                alpn,
                profile,
                &resumption,
                &zr_base::OsEntropy,
            )
            .map_err(|e| ServerError::Tls(e.to_string()))?;
            made.push((key, built.clone()));
            tls.push(Some(built));
        }
        let tls: Box<[Option<Arc<rustls::ServerConfig>>]> = tls.into();

        let mut h1 = config.h1.clone();
        let mut h2 = config.h2.clone();
        if let Some((_, h3)) = addrs.iter().find(|(p, _)| p.is_udp())
            && config.advertise_h3
        {
            let alt_svc = format!("h3=\":{}\"; ma=86400", h3.port());
            h1.alt_svc.get_or_insert_with(|| alt_svc.clone());
            h2.alt_svc.get_or_insert(alt_svc);
        }

        let certificates = Arc::new(Certificates::new(
            public,
            clients,
            admin_certs,
            config.tls.clone(),
            self.peer.take(),
        ));

        let budget = config.budget();
        let pool_bytes = config.pool_bytes();
        let mut pool_charges = Vec::with_capacity(config.edges);
        for _ in 0..config.edges {
            let mut charge = Charge::new();
            if pool_bytes > 0 && !charge.hold(&budget, pool_bytes) {
                return Err(ServerError::Config(format!(
                    "buffer_pool ({}) across {} edge(s) exceeds memory_budget ({})",
                    config.buffer_pool, config.edges, config.memory_budget
                )));
            }
            pool_charges.push(charge);
        }
        let edge_stats: Arc<[CachePadded<EdgeBlock>]> =
            (0..config.edges).map(|_| CachePadded::default()).collect();
        let io_offload_stats: Arc<[CachePadded<EdgeIoOffloadBlock>]> =
            (0..config.edges).map(|_| CachePadded::default()).collect();
        let ktls_probe = zr_io::ktls::probe_ktls_support();
        let multishot_recv_support = zr_io::uring_buf_ring::probe_multishot_recv_support();
        let edge_health: Arc<[Mutex<EdgeHealth>]> =
            (0..config.edges).map(|_| Mutex::default()).collect();
        let resident_health: Arc<[Mutex<Option<String>>]> = if config.attach_to_partitions {
            (0..partitions).map(|_| Mutex::new(None)).collect()
        } else {
            Vec::new().into()
        };
        let handle = self.runtime.handle();
        let handle_full = handle.clone();
        let health_public: Arc<dyn HttpBinding> = Arc::new(HealthBinding::new(
            move || handle.health(),
            edge_health.clone(),
            resident_health.clone(),
            false,
        ));
        let health_full: Arc<dyn HttpBinding> = Arc::new(HealthBinding::new(
            move || handle_full.health(),
            edge_health.clone(),
            resident_health.clone(),
            true,
        ));
        let plain: Arc<dyn HttpBinding> = Arc::new(PlainBinding::new(config.plain.clone()));
        let plain_no_health: Arc<dyn HttpBinding> = Arc::new(NoHealthBinding(plain.clone()));
        let least_share = config.share().min(config.memory_budget);
        let bindings: Vec<Arc<dyn HttpBinding>> = self
            .bindings
            .iter()
            .map(|binding| {
                binding
                    .with_share(least_share)
                    .unwrap_or_else(|| binding.clone())
            })
            .collect();
        let router_with = |health: Option<&Arc<dyn HttpBinding>>,
                           metrics: Option<&Arc<dyn HttpBinding>>,
                           admin: Option<&Arc<dyn HttpBinding>>| {
            let mut router = Router::new();
            for binding in health.into_iter().chain(metrics).chain(admin) {
                router = router.mount(binding.clone());
            }
            for binding in &bindings {
                router = router.mount(binding.clone());
            }
            let tail = if health.is_some() {
                plain.clone()
            } else {
                plain_no_health.clone()
            };
            Arc::new(router.mount(tail))
        };
        // Where no listener serves `/metrics`, no binding for it is made.
        let metrics = (!config.metrics_listeners.is_empty()).then(|| {
            let handle = self.runtime.handle();
            let wm_handle = self.runtime.handle();
            let arch_handle = self.runtime.handle();
            let group_handle = self.runtime.handle();
            let partitions = move || {
                let (stats, merged) = handle.stats_with_latency();
                (stats, merged.summary())
            };
            let watermark = move || wm_handle.storage_watermark_snapshot();
            let archives = move || arch_handle.archive_metrics_snapshot();
            let group: Arc<dyn Fn() -> Vec<zr_runtime::GroupPartitionMetrics> + Send + Sync> =
                Arc::new(move || group_handle.group_metrics_snapshot());
            let metrics = MetricsBinding::new(
                partitions,
                watermark,
                archives,
                group,
                edge_stats.clone(),
                budget.clone(),
                certificates.clone(),
            );
            Arc::new(metrics) as Arc<dyn HttpBinding>
        });
        // Nor for the operator's path, and then no admin thread is started.
        let admin = (!config.admin_listeners.is_empty())
            .then(|| Arc::new(Admin::new(certificates.clone())));
        let admin_runtime = admin.as_ref().map(|_| {
            if let Some(rt_admin) = self.runtime.admin() {
                let client_addr = addrs
                    .iter()
                    .enumerate()
                    .find(|(_, (p, a))| *p == Protocol::Native && !a.ip().is_unspecified())
                    .or_else(|| {
                        addrs.iter().enumerate().find(|(at, (p, a))| {
                            *p == Protocol::Https
                                && !config.admin_listeners.contains(at)
                                && !a.ip().is_unspecified()
                        })
                    })
                    .map(|(_, (_, a))| a.to_string());
                let admin_addr = config
                    .admin_listeners
                    .iter()
                    .filter_map(|&at| addrs.get(at))
                    .find(|(_, a)| !a.ip().is_unspecified())
                    .map(|(_, a)| a.to_string());
                rt_admin.set_listener_addresses(client_addr, admin_addr);
                self.admin_runtime
                    .take()
                    .unwrap_or_else(|| Arc::new(RuntimeAdminBridge::new(rt_admin)))
            } else {
                self.admin_runtime.take().unwrap_or_else(|| {
                    let handle = self.runtime.handle();
                    let handle_for_fence = handle.clone();
                    let node = certificates
                        .peer()
                        .map(PeerTls::me)
                        .filter(|&n| n != NO_NODE);
                    Arc::new(FnAdminRuntime::with_fence(
                        move || {
                            let count = handle.partitions();
                            let mut partitions = Vec::with_capacity(count as usize);
                            for partition in 0..count {
                                let role = match handle.stats_snapshot(partition) {
                                    Some(stats) if stats.group.is_some() => "member",
                                    _ => "standalone",
                                };
                                partitions.push(PartitionRole {
                                    partition,
                                    role: role.to_string(),
                                });
                            }
                            NodeSnapshot {
                                node,
                                cluster: None,
                                partitions,
                            }
                        },
                        move || {
                            let count = handle_for_fence.partitions();
                            let mut out = Vec::with_capacity(count as usize);
                            for p in 0..count {
                                if let Some(f) = handle_for_fence.read_only_fence_state(p) {
                                    out.push((p, f));
                                }
                            }
                            out
                        },
                    ))
                })
            }
        });
        let has_local_admin = config
            .admin_listeners
            .iter()
            .any(|&at| config.listeners[at].addr.ip().is_loopback());
        let has_remote_admin = config
            .admin_listeners
            .iter()
            .any(|&at| !config.listeners[at].addr.ip().is_loopback());
        let event_sink = self
            .event_sink_override
            .as_ref()
            .map(|h| h.as_arc().cloned())
            .unwrap_or_else(|| {
                config
                    .event_sink
                    .as_arc()
                    .cloned()
                    .or_else(|| self.runtime.event_sink().cloned())
            });
        let node_id = self.peer.as_ref().map(|p| u64::from(p.me()));
        let admin_local = if has_local_admin {
            admin
                .as_ref()
                .zip(admin_runtime.as_ref())
                .map(|(admin, runtime)| {
                    let binding = AdminBinding::new(
                        admin.clone(),
                        runtime.clone(),
                        config.admin_token.clone(),
                        false,
                        node_id,
                        event_sink.clone(),
                    );
                    Arc::new(binding) as Arc<dyn HttpBinding>
                })
        } else {
            None
        };
        let admin_remote = if has_remote_admin {
            admin
                .as_ref()
                .zip(admin_runtime.as_ref())
                .map(|(admin, runtime)| {
                    let binding = AdminBinding::new(
                        admin.clone(),
                        runtime.clone(),
                        None,
                        true,
                        node_id,
                        event_sink.clone(),
                    );
                    Arc::new(binding) as Arc<dyn HttpBinding>
                })
        } else {
            None
        };
        let mut made: [Option<Arc<Router>>; 18] = Default::default();
        let routers = (0..config.listeners.len())
            .map(|at| {
                let (health_mode, health) = match &config.health_listeners {
                    Some(list) if !list.contains(&at) => (0usize, None),
                    Some(_) => (2usize, Some(&health_full)),
                    None if config.metrics_listeners.contains(&at)
                        || config.admin_listeners.contains(&at) =>
                    {
                        (2usize, Some(&health_full))
                    }
                    None => (1usize, Some(&health_public)),
                };
                let metrics = metrics
                    .as_ref()
                    .filter(|_| config.metrics_listeners.contains(&at));
                let (admin_mode, admin) = if config.admin_listeners.contains(&at) {
                    if config.listeners[at].addr.ip().is_loopback() {
                        (1usize, admin_local.as_ref())
                    } else {
                        (2usize, admin_remote.as_ref())
                    }
                } else {
                    (0usize, None)
                };
                let which = usize::from(metrics.is_some()) + admin_mode * 2 + health_mode * 6;
                made[which]
                    .get_or_insert_with(|| router_with(health, metrics, admin))
                    .clone()
            })
            .collect();

        let edges = config.edges;
        let total_instances = if config.attach_to_partitions {
            edges + partitions as usize
        } else {
            edges
        };
        let docks: Option<Arc<[Arc<Dock>]>> = config.attach_to_partitions.then(|| docks_vec.into());
        let resident_stats: Arc<[CachePadded<ResidentBlock>]> = if config.attach_to_partitions {
            (0..partitions).map(|_| CachePadded::default()).collect()
        } else {
            Vec::new().into()
        };
        #[cfg(feature = "latency-breakdown")]
        let edge_breakdown: Arc<[CachePadded<AtomicLatencyBreakdown>]> = (0..edges)
            .map(|_| CachePadded::new(AtomicLatencyBreakdown::new()))
            .collect();
        #[cfg(feature = "latency-breakdown")]
        let resident_breakdown: Arc<[CachePadded<AtomicLatencyBreakdown>]> =
            if config.attach_to_partitions {
                (0..partitions)
                    .map(|_| CachePadded::new(AtomicLatencyBreakdown::new()))
                    .collect()
            } else {
                Vec::new().into()
            };
        let edge_lent: Arc<[AtomicUsize]> = (0..edges).map(|_| AtomicUsize::new(0)).collect();

        // Every edge's and resident's checks are made and validated before
        // `Shared` is built or any edge starts, so a server refused here
        // leaves `shm_guard` armed to clean up and nothing running. A
        // listener with TLS carries the server name a client asks for.
        let named = config.listeners.iter().enumerate().find(|(_, l)| {
            l.protocol.needs_tls() || (l.protocol == Protocol::Smtp && config.tls.is_some())
        });
        let mut edge_checks = Vec::with_capacity(total_instances);
        for index in 0..total_instances {
            let checks = (self.checks)(index, total_instances);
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
        if let Some(req) = self.mqtt_require_credential {
            config.mqtt.require_credential = req;
        } else if !config.mqtt.require_credential
            && edge_checks.iter().any(Checks::requires_credential)
        {
            config.mqtt.require_credential = true;
        }

        let shared = Arc::new(Shared {
            h1,
            h2,
            quic_budget: budget.share(config.quic_part()),
            budget,
            share: config.share(),
            health: edge_health,
            policies,
            certificates: certificates.clone(),
            recheck,
            admin_cert_policy,
            inboxes: (0..total_instances)
                .map(|_| CachePadded::new(Inbox::default()))
                .collect(),
            changes: Mutex::new(0),
            partitions,
            cluster_id: self.runtime.cluster_id(),
            routing_hash: self.runtime.handle().routing_hash(),
            partition_rule: self.runtime.handle().partition_rule(),
            docks,
            resident_stats,
            #[cfg(feature = "latency-breakdown")]
            resident_breakdown,
            resident_health,
            edge_lent,
            node_id,
            event_sink,
            #[cfg(test)]
            faults: Faults::default(),
            config,
            tls,
            routers,
            edge_stats,
            io_offload_stats,
            enable_ktls: self.enable_ktls,
            ktls_probe,
            enable_uring_recv: self.enable_uring_recv,
            multishot_recv_support,
            uring_buf_ring: self.uring_buf_ring,
            ingress_shedder: self.ingress_shedder,
            #[cfg(feature = "latency-breakdown")]
            edge_breakdown,
            stop: AtomicBool::new(false),
            clock: SystemClock::new(),
        });

        // Where every edge has a UDP socket of its own, every edge serves
        // HTTP/3, each with a QUIC endpoint of its own in one group, and
        // passes on the datagrams of the others' connections. Otherwise the
        // first edge serves it alone.
        let group = if udp.iter().any(|(_, sockets, _)| sockets.len() > 1) {
            Some(QuicGroup::new(edges).map_err(|e| ServerError::Config(format!("HTTP/3: {e}")))?)
        } else {
            None
        };
        let mut polls = Vec::with_capacity(edges);
        let mut resident_polls = Vec::with_capacity(total_instances - edges);
        let mut wakers = Vec::with_capacity(total_instances);
        for _ in 0..edges {
            let poll = Poll::new().map_err(|e| ServerError::io("could not make a poll", e))?;
            let waker = Arc::new(
                Waker::new(poll.registry(), WAKER)
                    .map_err(|e| ServerError::io("could not make a waker", e))?,
            );
            polls.push(poll);
            wakers.push(waker);
        }
        if shared.config.attach_to_partitions {
            for _ in 0..partitions {
                let poll = Poll::new().map_err(|e| ServerError::io("could not make a poll", e))?;
                let waker = Arc::new(
                    Waker::new(poll.registry(), WAKER)
                        .map_err(|e| ServerError::io("could not make a waker", e))?,
                );
                resident_polls.push(poll);
                wakers.push(waker);
            }
        }
        let mut steers: Vec<Option<Steer>> = match &group {
            Some(group) => Steer::all(group, &wakers[..edges])
                .into_iter()
                .map(Some)
                .collect(),
            None => (0..edges).map(|_| None).collect(),
        };
        // Every edge and resident holds the wakers of all serving instances:
        // one that dies may have to stop the others.
        let wakers: Arc<[Arc<Waker>]> = wakers.into();
        // A reload that replaces what client certificates are checked
        // against wakes them all, to check their connections again.
        certificates.wake_edges(wakers.clone());

        let mut server = Server {
            shared: shared.clone(),
            wakers: Vec::new(),
            threads: Vec::new(),
            residents: Vec::new(),
            addrs,
            shm_socket: shm_guard.disarm(),
            certificates,
            admin: None,
            tokens: Arc::new(TokenOps::new(shared.clone(), wakers.clone(), None, None)),
            feed: None,
        };
        // Hand every token check the freshness gate and, when at least one
        // takes it, take partition 0's system feed and seed every edge's
        // checks from the copy's whole set before any edge runs.
        let word = Arc::new(AtomicU64::new(0));
        let gate = revokes::freshness(word.clone());
        let wall = shared.clock.wall();
        let mut gated = false;
        let mut revocation: Option<Revocation> = None;
        for checks in &mut edge_checks {
            if checks.change(&gate, wall).applied > 0 {
                gated = true;
            }
            if let Some(policy) = checks.revocation() {
                revocation = Some(match revocation {
                    Some(held) => held.and(policy),
                    None => policy,
                });
            }
        }
        let skew = u64::try_from(shared.config.clock_skew.as_nanos()).unwrap_or(u64::MAX);
        let (revokes_handle, feed) = if gated {
            let Some((revokes, feed, published)) = Revokes::start(
                self.runtime.system(),
                revocation,
                skew,
                word,
                &mut edge_checks,
                &shared.clock,
            ) else {
                return Err(ServerError::Config(
                    "another server already holds this runtime's feed of system records: \
                     only one server with token checks may run on a runtime at a time"
                        .into(),
                ));
            };
            let revokes = Arc::new(revokes);
            (Some(revokes.clone()), Some((feed, revokes, published)))
        } else {
            (None, None)
        };
        let tokens = Arc::new(TokenOps::new(
            shared.clone(),
            wakers.clone(),
            revokes_handle,
            self.token_keys_loader.take(),
        ));
        server.tokens = tokens.clone();
        let mut resident_wakers = Vec::with_capacity(resident_polls.len());
        if let Some(docks) = &shared.docks {
            let intake_burst = self.runtime.config().intake_burst;
            for (p, res_poll) in resident_polls.into_iter().enumerate() {
                if !resident_active.get(p).copied().unwrap_or(false) {
                    continue;
                }
                let partition = p as PartitionId;
                let inbox_index = edges + p;
                let Some(port) = lent_ports.pop_front() else {
                    return Err(ServerError::Config(
                        "missing lent resident port during server startup".into(),
                    ));
                };
                let resident = ServerResident::new(
                    partition,
                    inbox_index,
                    res_poll,
                    wakers[inbox_index].clone(),
                    wakers.clone(),
                    port,
                    std::mem::take(&mut edge_checks[inbox_index]),
                    docks[p].clone(),
                    shared.clone(),
                    intake_burst,
                );
                let handle = self
                    .runtime
                    .attach_resident(partition, Box::new(resident))?;
                server.residents.push(handle);
                resident_wakers.push(wakers[inbox_index].clone());
            }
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
            let shm_listener = match &shm_bound {
                Some(listener) => {
                    let clone = listener.try_clone().map_err(|e| {
                        ServerError::io("could not share shared-memory listener", e)
                    })?;
                    let raw_fd = clone.as_raw_fd();
                    poll.registry()
                        .register(
                            &mut SourceFd(&raw_fd),
                            shm_listener_token(shared.config.listeners.len()),
                            Interest::READABLE,
                        )
                        .map_err(|e| {
                            ServerError::io("could not watch shared-memory listener", e)
                        })?;
                    Some(clone)
                }
                None => None,
            };
            let mut quic = Vec::new();
            for (i, sockets, addr) in &mut udp {
                let (i, addr) = (*i, *addr);
                // HTTP/3 needs a certificate, so each of its listeners
                // has a TLS configuration.
                let Some(tls) = &shared.tls[i] else {
                    continue;
                };
                // The edge's own socket, or the one there is, on the
                // first edge.
                let Some(socket) = sockets.get_mut(index).and_then(Option::take) else {
                    continue;
                };
                let mut seed = [0u8; 32];
                rustls::crypto::aws_lc_rs::default_provider()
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
                // What QUIC may hold for each client counts against its
                // part of the memory budget from the moment the client is
                // taken in.
                endpoint.set_budget(
                    shared.quic_budget.clone(),
                    zr_h3::error::H3_REQUEST_REJECTED,
                );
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
            let parts = EdgeParts {
                index,
                poll,
                port,
                checks: std::mem::take(&mut edge_checks[index]),
                listeners,
                shm_listener,
                quic,
                steer: steers[index].take(),
                shared: shared.clone(),
                returns: Arc::new(ReturnQueue::with_waker(waker.clone())),
                pool_charge: std::mem::take(&mut pool_charges[index]),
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
        server.wakers.extend(resident_wakers);
        if let Some((feed, revokes, published)) = feed {
            let thread = zr_io::thread::spawn("zr-revokes", None, move || {
                revokes::feed(feed, revokes, published, shared, wakers)
            })
            .map_err(|e| ServerError::io("could not start the revokes feed thread", e))?;
            server.feed = Some(thread);
        }
        if let Some(admin) = admin {
            let run = admin.clone();
            let thread = zr_io::thread::spawn("zr-admin", None, move || run.run(tokens))
                .map_err(|e| ServerError::io("could not start the admin thread", e))?;
            server.admin = Some((admin, thread));
        }
        Ok(server)
    }
}

/// The origin policy of each listener, by its place in the configuration,
/// or why the configuration's policies cannot be applied: a policy for a
/// listener that does not exist or does not speak HTTP, or two for one
/// listener, which a server does not guess between.
fn origin_policies(config: &ServerConfig) -> Result<Vec<Arc<zr_web::OriginPolicy>>, ServerError> {
    let shared = Arc::new(config.origin_policy.clone());
    let mut policies = vec![shared; config.listeners.len()];
    let mut named = vec![false; config.listeners.len()];
    for (at, policy) in &config.listener_origin_policies {
        let at = *at;
        match config.listeners.get(at) {
            None => {
                return Err(ServerError::Config(format!(
                    "listener_origin_policies names listener {at}, but there are only {}",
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
                    "listener {at} speaks {:?}, which has no origin policy",
                    listener.protocol
                )));
            }
            Some(_) if named[at] => {
                return Err(ServerError::Config(format!(
                    "listener_origin_policies names listener {at} twice"
                )));
            }
            Some(_) => {
                named[at] = true;
                policies[at] = Arc::new(policy.clone());
            }
        }
    }
    Ok(policies)
}

/// Returns any lent resident [`EdgePort`]s still held if
/// `ServerBuilder::start` fails before mounting them on their partition
/// threads.
struct LentPortsGuard<A: App> {
    ports: VecDeque<EdgePort<A>>,
}

impl<A: App> LentPortsGuard<A> {
    fn new() -> LentPortsGuard<A> {
        LentPortsGuard {
            ports: VecDeque::new(),
        }
    }

    fn push(&mut self, port: EdgePort<A>) {
        self.ports.push_back(port);
    }

    fn pop_front(&mut self) -> Option<EdgePort<A>> {
        self.ports.pop_front()
    }
}

impl<A: App> Drop for LentPortsGuard<A> {
    fn drop(&mut self) {
        for port in self.ports.drain(..) {
            let _ = port.return_resident();
        }
    }
}

/// Removes a bound Unix-domain shared-memory socket if `ServerBuilder::start`
/// fails before handing ownership to [`Server`].
struct ShmSocketGuard {
    socket: Option<(PathBuf, listen::UnixSocketId)>,
}

impl ShmSocketGuard {
    fn disarm(&mut self) -> Option<(PathBuf, listen::UnixSocketId)> {
        self.socket.take()
    }
}

impl Drop for ShmSocketGuard {
    fn drop(&mut self) {
        if let Some((path, id)) = self.socket.take() {
            listen::remove_unix(&path, id);
        }
    }
}

/// A running server. Dropping it stops it.
pub struct Server {
    shared: Arc<Shared>,
    wakers: Vec<Arc<Waker>>,
    threads: Vec<JoinHandle<()>>,
    residents: Vec<ResidentHandle>,
    addrs: Vec<(Protocol, SocketAddr)>,
    /// Bound Unix-domain shared-memory socket path and inode identity, if any.
    shm_socket: Option<(PathBuf, listen::UnixSocketId)>,
    /// What the reloads change.
    certificates: Arc<Certificates>,
    /// The operator's jobs and the thread that does them, where a listener
    /// serves the operator's path.
    admin: Option<(Arc<Admin>, JoinHandle<()>)>,
    /// Shared path for token key rotation, retirement, and revocation across
    /// edges and partition 0's system log.
    tokens: Arc<TokenOps>,
    /// The thread that feeds partition 0's system records to the edges.
    feed: Option<JoinHandle<()>>,
}

impl Server {
    /// Starts setting up a server over `runtime`.
    ///
    /// The server it sets up has no checks: it is open, and admits every
    /// caller that reaches one of its listeners, until checks are installed
    /// with [`ServerBuilder::checks`] (for example `TokenAuth` of
    /// `zero-rs-auth`). Listen on loopback only until they are.
    pub fn builder<A: App>(runtime: &Runtime<A>) -> ServerBuilder<'_, A> {
        ServerBuilder {
            runtime,
            config: ServerConfig::default(),
            checks: Box::new(|_, _| Checks::new()),
            bindings: Vec::new(),
            peer: None,
            token_keys_loader: None,
            admin_runtime: None,
            enable_ktls: true,
            enable_uring_recv: true,
            uring_buf_ring: zr_io::uring_buf_ring::BufRingConfig::new(
                0,
                DEFAULT_SERVER_URING_BUF_COUNT,
                zr_io::uring_buf_ring::DEFAULT_BUF_SIZE,
            ),
            ingress_shedder: None,
            event_sink_override: None,
            mqtt_require_credential: None,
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

    /// The Unix-domain socket path the server listens on for shared-memory
    /// native (`zr1`) connections, if configured.
    pub fn shm_path(&self) -> Option<&Path> {
        self.shm_socket.as_ref().map(|(path, _)| path.as_path())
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

    /// Bytes currently held across all edge and partition-resident TCP
    /// transport links (last published by each thread).
    pub fn link_bytes(&self) -> usize {
        let edges: usize = self
            .shared
            .edge_stats
            .iter()
            .map(|block| block.link_bytes() as usize)
            .sum();
        let residents: usize = self
            .shared
            .resident_stats
            .iter()
            .map(|block| block.link_bytes() as usize)
            .sum();
        edges.saturating_add(residents)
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

    /// Returns a reference to the server-wide [`EdgeIngressShedder`](crate::EdgeIngressShedder)
    /// when configured via [`ServerBuilder::ingress_cap`] or
    /// [`ServerBuilder::ingress_shedder`], or `None` when disabled.
    pub fn ingress_shedder(&self) -> Option<&crate::ingress_shed::EdgeIngressShedder> {
        self.shared.ingress_shedder.as_ref()
    }

    /// Snapshot of server-wide ingress depth and overload-shedding counters when
    /// [`ServerBuilder::ingress_cap`] or [`ServerBuilder::ingress_shedder`] is
    /// configured, or `None` when disabled.
    pub fn ingress_stats(&self) -> Option<zr_runtime::IngressStats> {
        self.shared
            .ingress_shedder
            .as_ref()
            .map(crate::ingress_shed::EdgeIngressShedder::stats)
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
        let mut health =
            ServerHealth::read_with_residents(&self.shared.health, &self.shared.resident_health);
        health.request_latency = self.latency().summary();
        health
    }

    /// Merged request latency histogram in nanoseconds across every edge
    /// thread and partition resident, from each request's first byte read to
    /// its answer's last byte written.
    pub fn latency(&self) -> Histogram {
        let mut merged = Histogram::new();
        for block in self.shared.edge_stats.iter() {
            block.merge_latency(&mut merged);
        }
        for block in self.shared.resident_stats.iter() {
            block.merge_latency(&mut merged);
        }
        merged
    }

    /// Merged nine-stamp per-step request latency breakdown across every edge
    /// thread and partition resident.
    #[cfg(feature = "latency-breakdown")]
    pub fn latency_breakdown(&self) -> LatencyBreakdown {
        let mut merged = LatencyBreakdown::new();
        for block in self.shared.edge_breakdown.iter() {
            block.merge_into(&mut merged);
        }
        for block in self.shared.resident_breakdown.iter() {
            block.merge_into(&mut merged);
        }
        merged
    }

    /// Counters and turn timing for each partition resident, in partition
    /// order. Empty when
    /// [`ServerConfig::attach_to_partitions`](crate::ServerConfig::attach_to_partitions)
    /// is off.
    pub fn resident_stats(&self) -> Vec<ResidentStats> {
        self.shared
            .resident_stats
            .iter()
            .enumerate()
            .map(|(partition, block)| block.load(partition as PartitionId))
            .collect()
    }

    /// Number of attached connections currently lent by each edge thread.
    #[doc(hidden)]
    pub fn edge_lent(&self) -> Vec<usize> {
        self.shared
            .edge_lent
            .iter()
            .map(|lent| lent.load(Ordering::Relaxed))
            .collect()
    }

    /// Snapshot of one edge thread's request latency histogram in nanoseconds,
    /// or `None` if `edge` is out of range.
    pub fn edge_latency(&self, edge: usize) -> Option<Histogram> {
        self.shared
            .edge_stats
            .get(edge)
            .map(|block| block.latency_snapshot())
    }

    /// Gives the handshakes of HTTPS, HTTP/3, SMTPS and STARTTLS that begin
    /// from now on the certificates of `tls`, and, on the listeners that ask
    /// for a client certificate, its client roots and revocation lists.
    /// Connections already made keep their server certificate. Where the
    /// client roots, their lists or the admin roots change, each edge then
    /// checks again the client certificate of every connection on those
    /// listeners, once for each certificate, and closes the connections it
    /// no longer trusts: each is counted in
    /// [`EdgeStats::closed_untrusted`], and why is kept in
    /// [`Server::last_untrusted`]. A connection still in its handshake is
    /// checked once the handshake ends. Nothing is checked again for each
    /// request. Returns whether
    /// anything changed: settings that hold the certificates, keys, roots
    /// and lists in use change nothing. A server with a listener that asks
    /// for a client certificate refuses settings without client roots.
    ///
    /// The certificates are read and checked on the calling thread, and
    /// swapped in only if all of them are good: one that is not leaves
    /// those in use as they are, and the error says why. The edges never
    /// wait for a reload; a handshake that begins while one is swapped in
    /// gets the old certificates or the new ones, whole. Files `tls` was
    /// read from are what [`Server::reload_tls_files`] reads from then on.
    /// [`Server::config`] still shows the settings the server started with.
    ///
    /// A server started without a certificate has none to reload, and
    /// refuses.
    pub fn reload_tls(&self, tls: TlsSettings) -> Result<bool, ServerError> {
        let res = self.certificates.reload_tls(tls);
        self.shared.emit_local_admin("reload_tls", &res);
        res
    }

    /// Gives the links to the group that are made from now on `peer`: the
    /// node's certificate, the group's authority and its revocation lists.
    /// Where the authority or the lists change, each open link's peer
    /// certificate is checked again, and a link no longer trusted is closed
    /// ([`PeerTls::closed_untrusted`], [`PeerTls::last_untrusted`]); the
    /// others go on. `peer` must be for the same replica of the
    /// same group as the [`PeerTls`] given to [`ServerBuilder::peer_tls`],
    /// and the links must have been made with that one or a clone of it.
    /// Returns whether anything changed. `peer` was checked when it was
    /// made, so nothing here can fail but a `peer` for another replica, a
    /// server given no [`PeerTls`], or one whose [`PeerTls`] the links were
    /// not made with.
    pub fn reload_peer_tls(&self, peer: PeerTls) -> Result<bool, ServerError> {
        let res = self.certificates.reload_peer(peer);
        self.shared.emit_local_admin("reload_peer_tls", &res);
        res
    }

    /// Reads again every file the server's certificates were read from,
    /// those of [`ServerConfig::tls`] and those of the [`PeerTls`] given to
    /// [`ServerBuilder::peer_tls`], and reloads them all as
    /// [`Server::reload_tls`] and [`Server::reload_peer_tls`] do: all of
    /// them, or, if one file does not read or check, none. Returns whether
    /// anything changed: settings given whole, not read from files, stay
    /// as they are.
    ///
    /// The operator's path, `POST /admin/reload-tls` on a listener of
    /// [`ServerConfig::admin_listeners`], asks for the same, done on the
    /// server's admin thread.
    pub fn reload_tls_files(&self) -> Result<bool, ServerError> {
        let res = self.certificates.reload_files(None, None, None);
        self.shared.emit_local_admin("reload_tls_files", &res);
        res
    }

    /// Why the last few connections closed by a reload were closed, oldest
    /// first: whose client certificate was no longer trusted, on which
    /// edge, from which address. The server writes no log; this is what it
    /// keeps instead. The links to the group keep their own,
    /// [`PeerTls::last_untrusted`].
    pub fn last_untrusted(&self) -> Vec<String> {
        self.certificates.last_untrusted()
    }

    /// The faults a test can switch on.
    #[cfg(test)]
    pub(crate) fn faults(&self) -> &Faults {
        &self.shared.faults
    }

    /// What the server's certificates are now, for a test.
    #[cfg(test)]
    pub(crate) fn certificates(&self) -> &Certificates {
        &self.certificates
    }

    /// The inbox of the edge `edge`, for a test that puts a change there
    /// itself.
    #[cfg(test)]
    pub(crate) fn inbox(&self, edge: usize) -> &Inbox {
        &self.shared.inboxes[edge]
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

    /// Startup Linux `kTLS` (`>= 6.1`) capability probe outcome for this server.
    pub fn ktls_probe(&self) -> &zr_io::ktls::KtlsProbeResult {
        &self.shared.ktls_probe
    }

    /// Startup `io_uring` `PROVIDE_BUFFERS` + `RECV_MULTISHOT` capability probe
    /// outcome for this server.
    pub fn multishot_recv_support(&self) -> &zr_io::uring_buf_ring::MultishotRecvSupport {
        &self.shared.multishot_recv_support
    }

    /// Per-edge Linux `kTLS`, `io_uring` provided-buffer multishot receive, and
    /// `TlsBufferSlab` counters, in the order of the edge threads.
    pub fn io_offload_stats(&self) -> Vec<EdgeIoOffloadStats> {
        self.shared
            .io_offload_stats
            .iter()
            .map(|block| block.load())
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
    /// Changes sent from several threads at once reach every edge in one
    /// order: each is numbered and put into every edge's queue before the
    /// next is, and an edge applies no change older than one it has
    /// applied. So every edge ends on the same last change.
    ///
    /// An edge takes a change in within one round, which is short unless
    /// one event takes long. The call waits up to 5 seconds for every edge
    /// and then says how many have yet to; those apply it at their next
    /// round.
    ///
    /// # Errors
    ///
    /// [`ChangeError::Refused`] when a check of some edge turned the change
    /// down, with the reason it gave; [`ChangeError::NotApplied`] when no
    /// check of some edge takes a change of its type, so that a change that
    /// reaches nothing fails loudly; [`ChangeError::NotEverywhere`] when
    /// some edge that runs had not taken it in after the wait;
    /// [`ChangeError::NoEdge`] when every edge has ended. The first two name
    /// the first such edge in the order of the edges.
    pub fn change_checks(&self, change: impl Any + Send + Sync) -> Result<Applied, ChangeError> {
        self.tokens.change_checks(Arc::new(change))
    }

    /// Gives the token checks of every edge `keys`, the keys of the
    /// authentication extension, in place of those they hold: a key added
    /// there verifies tokens on every edge from then on, with no restart,
    /// and one left out is refused. Key material goes to each edge's own
    /// checks and nowhere else.
    ///
    /// When the server keeps revokes in partition 0's log, the ids of keys
    /// left out of `keys` that are not already retired there are written as
    /// retired keys so every restart and every node of the group keeps
    /// refusing them, without writing any key material.
    ///
    /// # Errors
    ///
    /// As [`Server::change_checks`]: [`ChangeError::NotApplied`] if `keys`
    /// is not of the type an edge's token check takes or an edge has none;
    /// [`ChangeError::Refused`], with [`ChangeRefusal::Rebound`], if `keys`
    /// binds the id of a key the checks hold to another secret, or with
    /// [`ChangeRefusal::Retired`] if it brings back a retired key id: a new
    /// secret takes a new id; [`ChangeError::NotWritten`] if the new keys
    /// reached this node's edges but retiring the removed ids in partition
    /// 0's log was refused (for example `NotLeader` on a backup), with the
    /// unwritten ids in `keys` to pass to [`Server::retire_token_keys`] on
    /// partition 0's primary.
    pub fn rotate_token_keys(&self, keys: impl Any + Send + Sync) -> Result<Applied, ChangeError> {
        let res = self.tokens.rotate_token_keys(Arc::new(keys));
        self.shared.emit_local_admin("rotate_token_keys", &res);
        res
    }

    /// Reads the token signing keys again through the loader given to
    /// [`ServerBuilder::token_keys_loader`] and delivers them to the token
    /// checks of every edge, as [`Server::rotate_token_keys`] does.
    ///
    /// The operator's path, `POST /admin/rotate-token-keys` on a listener of
    /// [`ServerConfig::admin_listeners`], asks for the same, run on `zr-admin`.
    pub fn reload_token_keys(&self) -> Result<Applied, ServerError> {
        let res = self
            .tokens
            .reload_token_keys()
            .map_err(|err| ServerError::Config(err.to_string()));
        self.shared.emit_local_admin("reload_token_keys", &res);
        res
    }

    /// Retires the token key ids in `keys` for good in partition 0's log
    /// and waits for every edge of this node to take them in: every token
    /// signed under those ids is refused, every subscription made under
    /// them ends, and later rotations cannot add them back. Only the ids
    /// are written, never key material. Ids already retired through this
    /// node's feed are skipped, so a call whose outcome was unknown may be
    /// tried again, for example through [`on_primary`](crate::on_primary)
    /// with the `keys` returned in [`ChangeError::NotWritten`].
    ///
    /// On a server whose checks do not keep revokes in the log, sends a
    /// [`RetireKey`] to every edge's checks directly.
    ///
    /// # Errors
    ///
    /// [`ChangeError::NotWritten`] if partition 0 refused the record, with
    /// the key ids still unwritten in `keys`; otherwise as
    /// [`Server::change_checks`].
    pub fn retire_token_keys(&self, keys: &[u32]) -> Result<Applied, ChangeError> {
        let res = self.tokens.retire_token_keys(keys);
        self.shared.emit_local_admin("retire_token_keys", &res);
        res
    }

    /// Revokes the token with the id `id` on every edge: the token checks
    /// refuse it from then on, at least until `until`, the time it would
    /// have expired anyway, and for as long as a token that passed when
    /// they took the revoke could still pass (plus
    /// [`ServerConfig::clock_skew`] when kept in the log); a token check
    /// with no cap on lifetimes holds it until [`Server::unrevoke_token`].
    /// Every subscription made under it ends with a refusal that says it
    /// was revoked.
    ///
    /// When the server's checks take a freshness gate, the revoke is
    /// written to partition 0's log and the call returns once the feed
    /// thread has handed it to every edge of this node. Otherwise it runs
    /// through [`Server::change_checks`] with a [`Revoke`].
    ///
    /// # Errors
    ///
    /// As [`Server::change_checks`]: [`ChangeError::Refused`], with
    /// [`ChangeRefusal::Passed`], if `until`, with the checks' leeway, has
    /// passed, since a token that expired then cannot pass now; with
    /// [`ChangeRefusal::Full`] if the table holds as many revoked ids as
    /// it can and none has run out. In both cases nothing is written to the
    /// log and the checks do not hold the id, though open subscriptions
    /// made under it on this node end all the same: unrevoke some ids, or
    /// retire the key the tokens were signed with instead, which refuses
    /// all of them. [`ChangeError::NotWritten`] when partition 0 refused
    /// the record for another reason, such as `NotLeader` on a backup.
    pub fn revoke_token(&self, id: [u8; 16], until: Timestamp) -> Result<Applied, ChangeError> {
        let res = self.tokens.revoke_token(id, until);
        self.shared.emit_local_admin("revoke_token", &res);
        res
    }

    /// Takes the token with the id `id` again on every edge, which ends
    /// what [`Server::revoke_token`] began for it: the token checks pass it
    /// from then on, if it passes otherwise. Subscriptions the revoke ended
    /// stay ended. A token check takes it whether or not it holds the id,
    /// so a call that did not reach every edge can be made again.
    ///
    /// When the server's checks keep revokes in partition 0's log, the
    /// removal is written there and the call returns once the feed thread
    /// has handed it to every edge of this node. Otherwise it runs through
    /// [`Server::change_checks`] with an [`Unrevoke`].
    ///
    /// # Errors
    ///
    /// [`ChangeError::NotWritten`] when partition 0 refused the record;
    /// otherwise as [`Server::change_checks`].
    pub fn unrevoke_token(&self, id: [u8; 16]) -> Result<Applied, ChangeError> {
        let res = self.tokens.unrevoke_token(id);
        self.shared.emit_local_admin("unrevoke_token", &res);
        res
    }

    /// Stops taking connections, tells every open connection to drain at once
    /// so requests already read finish while later ones are refused in each
    /// protocol's own way, and returns when every edge thread has finished or
    /// once [`ServerConfig::shutdown_grace`] has passed.
    ///
    /// The runtime keeps running. Shut it down after the server, so the
    /// answers on their way still reach their connections.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        let began = Instant::now();
        self.shared.stop.store(true, Ordering::SeqCst);
        // The admin thread is told to stop now, and waited for last, and
        // no longer than the grace: a reload it is reading files for may
        // take longer, and is then left to end on its own.
        let admin = self.admin.take();
        if let Some((admin, _)) = &admin {
            admin.stop();
        }
        for resident in &self.residents {
            resident.close(ResidentClose::Drain);
        }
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
                    let reason = "the edge's thread panicked as it ended";
                    health.dead = Some(reason.to_string());
                    drop(health);
                    self.shared.emit_event(
                        EventLevel::Error,
                        None,
                        EventKind::ComponentStopped {
                            component: "edge",
                            id: Some(index as u32),
                            reason,
                        },
                    );
                }
            }
        }
        let resident_deadline = began
            .checked_add(self.shared.config.shutdown_grace)
            .and_then(|d| d.checked_add(Duration::from_millis(500)));
        for resident in self.residents.drain(..) {
            let wait = resident_deadline.map_or(self.shared.config.shutdown_grace, |end| {
                end.saturating_duration_since(Instant::now())
            });
            if resident.wait(wait).is_none() {
                resident.close(ResidentClose::Immediate);
                let _ = resident.wait(Duration::from_secs(1));
            }
        }
        if let Some((path, id)) = self.shm_socket.take() {
            listen::remove_unix(&path, id);
        }
        if let Some(thread) = self.feed.take() {
            let _ = thread.join();
        }
        if let Some((admin, thread)) = admin
            && admin.wait_gone(began.checked_add(self.shared.config.shutdown_grace))
        {
            let _ = thread.join();
        }
    }
}

/// Wraps [`PlainBinding`] on listeners where `health_listeners` disables
/// `/healthz`, so the plain binding's built-in `200 ok` fallback does not
/// answer `/healthz` while user-mounted bindings ahead of it still may.
struct NoHealthBinding(Arc<dyn HttpBinding>);

impl HttpBinding for NoHealthBinding {
    fn matches(&self, head: &zr_http::HttpRequest) -> bool {
        head.path.as_ref() != b"/healthz" && self.0.matches(head)
    }

    fn body_limit(&self, head: &zr_http::HttpRequest) -> Option<usize> {
        self.0.body_limit(head)
    }

    fn head(
        &self,
        head: &zr_http::HttpRequest,
        conn: &zr_gateway::ConnInfo,
    ) -> Result<Option<zr_gateway::Message>, zr_http::HttpResponse> {
        self.0.head(head, conn)
    }

    fn head_caller(
        &self,
        head: &zr_http::HttpRequest,
        conn: &zr_gateway::ConnInfo,
    ) -> Option<zr_gateway::Message> {
        self.0.head_caller(head, conn)
    }

    fn too_large(&self, head: &zr_http::HttpRequest) -> Option<zr_gateway::Message> {
        self.0.too_large(head)
    }

    fn refused(
        &self,
        head: &zr_http::HttpRequest,
        refusal: &Refusal,
    ) -> Option<zr_http::HttpResponse> {
        self.0.refused(head, refusal)
    }

    fn with_share(&self, share: usize) -> Option<Arc<dyn HttpBinding>> {
        self.0
            .with_share(share)
            .map(|b| Arc::new(NoHealthBinding(b)) as Arc<dyn HttpBinding>)
    }

    fn over_share(&self, head: &zr_http::HttpRequest) -> Option<zr_http::HttpResponse> {
        self.0.over_share(head)
    }

    fn start(&self, request: zr_http::HttpRequest, conn: &zr_gateway::ConnInfo) -> zr_http::Step {
        self.0.start(request, conn)
    }

    fn start_in(
        &self,
        request: zr_http::HttpRequest,
        conn: &zr_gateway::ConnInfo,
        share: Option<usize>,
    ) -> zr_http::Step {
        self.0.start_in(request, conn, share)
    }

    fn resume(&self, state: zr_http::State, reply: zr_gateway::Reply) -> zr_http::Step {
        self.0.resume(state, reply)
    }

    fn resume_over_share(&self, state: zr_http::State, refusal: Refusal) -> zr_http::Step {
        self.0.resume_over_share(state, refusal)
    }

    fn held(&self, state: &zr_http::State) -> usize {
        self.0.held(state)
    }

    fn blob_key(&self, state: &zr_http::State) -> bytes::Bytes {
        self.0.blob_key(state)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}
