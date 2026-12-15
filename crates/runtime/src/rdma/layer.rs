//! Runtime coordinator joining [`Node`] and [`PeerSender`] to `TcpLinks`.
//!
//! Owns the optional `zr-rdma` completion-poller thread, runs the startup
//! selection and proof steps, drives the offerer-only setup latency guard
//! between probe proof and `Switch`, and exposes type-erased handles so
//! `TcpLinks` remains non-generic over the verbs provider.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_io::rdma::Unavailable;
use zr_io::rdma::buffers::{Shape, check_memlock, cq_entries, memlock_limit_kib, self_test};
use zr_io::rdma::frame::Lane;
use zr_io::rdma::net::{Sysfs, interface_of};
use zr_io::rdma::verbs::{GidKind, LibVerbs, LinkLayer, Route, Verbs};

use crate::config::Profile;
use crate::links::{Inbound, RdmaConfig, RdmaMode};

use super::control::{ControlFrame, Decoded, NoReason, Sealing};
use super::select::{
    Cause, GUARD_SAMPLES, PeerState, PeerStats, RdmaCounters, RdmaStats, choose_timeout,
    evaluate_guard, local_sealing, select_device,
};
use super::session::{
    AskWord, AtomicCounters, ClassLimits, ClassQueues, DirectLanePoster, DirectPostOutcome,
    Entropy, InboundWrap, Node, NodeConfig, PeerGates, PeerSender, PeerShared, RdmaKeys,
    TcpCloseHook, TcpWriteBatch,
};
use super::wait::{WaitPolicy, Wake, run_guarded};

/// Payload size (in bytes) of each TCP `Ping` / `Pong` frame sent by the setup
/// latency guard.
pub const GUARD_PING_PAYLOAD_LEN: usize = 256;

/// Timeout bound for the startup loopback self-test.
const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Sleep interval for the poller when no session is active, setting up, or closing.
const IDLE_POLL_WAIT: Duration = Duration::from_millis(50);

/// Sleep interval while any session is setting up or closing.
const SETUP_POLL_WAIT: Duration = Duration::from_micros(200);

/// Adaptive sleep intervals while at least one RDMA session is `Up` in event mode.
const ACTIVE_POLL_FAST: Duration = Duration::from_micros(200);
const ACTIVE_POLL_MID: Duration = Duration::from_millis(1);
const ACTIVE_POLL_SLOW: Duration = Duration::from_millis(5);

/// Maximum wait when requesting a live [`RdmaStats`] or dynamic peer update
/// from the poller thread.
const RPC_TIMEOUT: Duration = Duration::from_secs(5);

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read_unpoisoned<T>(rw: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(PoisonError::into_inner)
}

fn write_unpoisoned<T>(rw: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(PoisonError::into_inner)
}

/// Type-erased non-blocking direct RDMA poster for one peer lane (`S(L)`).
pub(crate) trait DirectLane: Send + Sync {
    fn try_post(&self, messages: &[(u16, Bytes)], now: Instant) -> DirectPostOutcome;
    fn disarm(&self);
}

impl<V: Verbs + Send + Sync + 'static> DirectLane for DirectLanePoster<V>
where
    V::Context: Send,
    V::Pd: Send,
    V::Cq: Send,
    V::Channel: Send,
{
    #[inline]
    fn try_post(&self, messages: &[(u16, Bytes)], now: Instant) -> DirectPostOutcome {
        DirectLanePoster::try_post(self, messages, now)
    }

    #[inline]
    fn disarm(&self) {
        DirectLanePoster::disarm(self);
    }
}

/// Type-erased peer sender driver owned by a peer's dedicated TCP sender thread `T`.
pub(crate) trait PeerDriver: Send {
    fn set_tcp_connection(&mut self, connected: bool, version: u16);
    fn has_outbound_control(&self) -> bool;
    fn can_take_now(&self, now: Instant) -> bool;
    fn step_tcp_and_transitions(&mut self, now: Instant, batch: &mut TcpWriteBatch);
    fn step_rdma_posts(&mut self, now: Instant) -> bool;
    fn transports_u8(&self) -> [u8; 3];
    fn hand_over_on_exit(&mut self, now: Instant);
}

impl<V: Verbs + Send + 'static> PeerDriver for PeerSender<V>
where
    V::Context: Send,
    V::Pd: Send,
    V::Cq: Send,
    V::Channel: Send,
{
    #[inline]
    fn set_tcp_connection(&mut self, connected: bool, version: u16) {
        PeerSender::set_tcp_connection(self, connected, version);
    }

    #[inline]
    fn has_outbound_control(&self) -> bool {
        self.shared().has_outbound_control()
    }

    #[inline]
    fn can_take_now(&self, now: Instant) -> bool {
        PeerSender::can_take_now(self, now)
    }

    #[inline]
    fn step_tcp_and_transitions(&mut self, now: Instant, batch: &mut TcpWriteBatch) {
        PeerSender::step_tcp_and_transitions(self, now, batch);
    }

    #[inline]
    fn step_rdma_posts(&mut self, now: Instant) -> bool {
        PeerSender::step_rdma_posts(self, now)
    }

    #[inline]
    fn transports_u8(&self) -> [u8; 3] {
        PeerSender::transports_u8(self)
    }

    #[inline]
    fn hand_over_on_exit(&mut self, now: Instant) {
        PeerSender::hand_over_on_exit(self, now);
    }
}

/// Test-hook configuration for constructing an [`RdmaProvider`] backed by a
/// custom [`Verbs`] implementation (such as the in-process stand-in).
#[doc(hidden)]
pub struct RdmaTestConfig<V> {
    /// Verbs binding to expose to the layer.
    pub verbs: V,
    /// Sysfs root inspected for software-device detection and GID matching.
    pub sysfs: Sysfs,
    /// Optional override for `RLIMIT_MEMLOCK` in KiB (`Some(None)` = unlimited).
    pub memlock_limit_kib: Option<Option<u64>>,
    /// When `true`, skip matching `local_addr` against the OS interface GID table.
    pub skip_gid_match: bool,
    /// Artificial bias (ns) added to each RDMA guard RTT sample.
    pub guard_rdma_bias_ns: u64,
    /// Artificial bias (ns) added to each TCP guard RTT sample.
    pub guard_tcp_bias_ns: u64,
    /// Per-lane buffer geometry.
    pub shapes: [Shape; 3],
    /// When `true`, skip the startup loopback self-test.
    pub skip_self_test: bool,
    /// Optional deterministic entropy seed for session IDs, nonces, and PSNs.
    pub entropy_seed: Option<u64>,
    /// When `true` (matching production), an opt-in software device under `auto`
    /// still collects and records the guard measurement and then promotes.
    pub force_guard_pass_on_software: bool,
}

impl<V> RdmaTestConfig<V> {
    /// Builds default test options around `verbs` and `sysfs`.
    pub fn new(verbs: V, sysfs: Sysfs) -> Self {
        Self {
            verbs,
            sysfs,
            memlock_limit_kib: Some(None),
            skip_gid_match: true,
            guard_rdma_bias_ns: 0,
            guard_tcp_bias_ns: 0,
            shapes: Shape::LANES,
            skip_self_test: false,
            entropy_seed: None,
            force_guard_pass_on_software: true,
        }
    }
}

/// Pluggable verbs provider injected by runtime RDMA integration tests.
#[doc(hidden)]
#[derive(Clone)]
pub struct RdmaProvider {
    opener: Arc<dyn ProviderOpener>,
}

impl RdmaProvider {
    /// Provider that reports a missing verbs library with `reason`.
    pub fn missing_library(reason: impl Into<String>) -> Self {
        Self {
            opener: Arc::new(MissingLibraryOpener {
                reason: reason.into(),
                cause: Cause::LibraryMissing,
            }),
        }
    }

    /// Provider wrapping `verbs` and `sysfs` with default test options.
    pub fn from_verbs<V: Verbs + Clone + Send + Sync + 'static>(verbs: V, sysfs: Sysfs) -> Self
    where
        V::Context: Send,
        V::Pd: Send,
        V::Cq: Send,
        V::Channel: Send,
    {
        Self::custom(RdmaTestConfig::new(verbs, sysfs))
    }

    /// Provider wrapping a fully customized [`RdmaTestConfig`].
    pub fn custom<V: Verbs + Clone + Send + Sync + 'static>(cfg: RdmaTestConfig<V>) -> Self
    where
        V::Context: Send,
        V::Pd: Send,
        V::Cq: Send,
        V::Channel: Send,
    {
        Self {
            opener: Arc::new(CustomOpener(cfg)),
        }
    }

    fn system() -> Self {
        Self {
            opener: Arc::new(SystemOpener),
        }
    }
}

trait ProviderOpener: Send + Sync {
    fn open(&self, params: StartParams) -> io::Result<StartedLayer>;
}

struct MissingLibraryOpener {
    reason: String,
    cause: Cause,
}

impl ProviderOpener for MissingLibraryOpener {
    fn open(&self, params: StartParams) -> io::Result<StartedLayer> {
        if params.rdma.mode == RdmaMode::On {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("RDMA is required but unavailable: {}", self.reason),
            ));
        }
        let counters = Arc::new(AtomicCounters::new());
        counters.note_cause(self.cause);
        Ok(StartedLayer {
            layer: Layer::inactive(
                Some(self.reason.clone()),
                Some(self.cause),
                NoReason::NoDevice,
                false,
                counters,
                params.initial_peer_ids(),
            ),
            inbound: params.inbound,
            peers: BTreeMap::new(),
        })
    }
}

struct SystemOpener;

impl ProviderOpener for SystemOpener {
    fn open(&self, params: StartParams) -> io::Result<StartedLayer> {
        let verbs = match LibVerbs::load() {
            Ok(v) => v,
            Err(err) => {
                let reason = err.to_string();
                let cause = cause_of_unavailable(&err);
                if params.rdma.mode == RdmaMode::On {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("RDMA is required but unavailable: {reason}"),
                    ));
                }
                let counters = Arc::new(AtomicCounters::new());
                counters.note_cause(cause);
                return Ok(StartedLayer {
                    layer: Layer::inactive(
                        Some(reason),
                        Some(cause),
                        NoReason::NoDevice,
                        false,
                        counters,
                        params.initial_peer_ids(),
                    ),
                    inbound: params.inbound,
                    peers: BTreeMap::new(),
                });
            }
        };
        let opts = OpenOptions {
            sysfs: Sysfs::system(),
            memlock_limit_kib: None,
            skip_gid_match: false,
            guard_rdma_bias_ns: 0,
            guard_tcp_bias_ns: 0,
            shapes: Shape::LANES,
            skip_self_test: false,
            entropy_seed: None,
            force_guard_pass_on_software: true,
        };
        open_with_verbs(verbs, &opts, params)
    }
}

struct CustomOpener<V>(RdmaTestConfig<V>);

impl<V: Verbs + Clone + Send + Sync + 'static> ProviderOpener for CustomOpener<V>
where
    V::Context: Send,
    V::Pd: Send,
    V::Cq: Send,
    V::Channel: Send,
{
    fn open(&self, params: StartParams) -> io::Result<StartedLayer> {
        let cfg = &self.0;
        let opts = OpenOptions {
            sysfs: cfg.sysfs.clone(),
            memlock_limit_kib: cfg.memlock_limit_kib,
            skip_gid_match: cfg.skip_gid_match,
            guard_rdma_bias_ns: cfg.guard_rdma_bias_ns,
            guard_tcp_bias_ns: cfg.guard_tcp_bias_ns,
            shapes: cfg.shapes,
            skip_self_test: cfg.skip_self_test,
            entropy_seed: cfg.entropy_seed,
            force_guard_pass_on_software: cfg.force_guard_pass_on_software,
        };
        open_with_verbs(cfg.verbs.clone(), &opts, params)
    }
}

struct OpenOptions {
    sysfs: Sysfs,
    memlock_limit_kib: Option<Option<u64>>,
    skip_gid_match: bool,
    guard_rdma_bias_ns: u64,
    guard_tcp_bias_ns: u64,
    shapes: [Shape; 3],
    skip_self_test: bool,
    entropy_seed: Option<u64>,
    force_guard_pass_on_software: bool,
}

const fn cause_of_unavailable(err: &Unavailable) -> Cause {
    match err {
        Unavailable::NoLibrary(_) | Unavailable::NoDeviceList(_) => Cause::LibraryMissing,
        Unavailable::MissingSymbol { .. } => Cause::SymbolMissing,
        Unavailable::ForkSupportRefused(_) => Cause::ForkSupportRefused,
        Unavailable::LayoutCheck(_) => Cause::LayoutCheckFailed,
    }
}

/// Parameters supplied by `TcpLinks::start` when starting the RDMA layer.
pub(crate) struct StartParams {
    pub local: u16,
    pub cluster_id: u64,
    pub local_addr: SocketAddr,
    pub peer_addrs: Vec<(u16, SocketAddr)>,
    pub max_peers: usize,
    pub max_message: usize,
    pub rdma: RdmaConfig,
    pub profile: Profile,
    pub latency_spin: Duration,
    pub failure_bound: Duration,
    pub tls: bool,
    pub keys: Option<Arc<dyn RdmaKeys>>,
    pub class_limits: ClassLimits,
    pub initial_peers: Vec<(u16, Arc<ClassQueues>, u16)>,
    pub inbound: Arc<dyn Inbound>,
    pub provider: Option<RdmaProvider>,
}

impl StartParams {
    fn initial_peer_ids(&self) -> Vec<u16> {
        self.initial_peers.iter().map(|(p, _, _)| *p).collect()
    }
}

/// Per-peer handles returned when the RDMA layer opens with a usable device.
pub(crate) struct PeerHandles {
    pub driver: Box<dyn PeerDriver>,
    pub direct: [Arc<dyn DirectLane>; 3],
}

/// Result of [`Layer::start`].
pub(crate) struct StartedLayer {
    pub layer: Layer,
    /// Either the original `inbound` (when `mode == Off` or the library could
    /// not be loaded) or an [`InboundWrap`] guarding open RDMA receive gates.
    pub inbound: Arc<dyn Inbound>,
    /// Per-peer sender drivers and direct RDMA lane posters (empty when no
    /// usable RDMA device opened).
    pub peers: BTreeMap<u16, PeerHandles>,
}

type AddPeerReply = mpsc::SyncSender<Result<PeerHandles, String>>;

enum LayerEvent {
    TcpOut {
        peer: u16,
        up: bool,
        version: u16,
    },
    TcpIn {
        peer: u16,
        up: bool,
        version: u16,
    },
    Control {
        peer: u16,
        decoded: Decoded,
    },
    AddPeer {
        shared: Arc<PeerShared>,
        tcp_version: u16,
        reply: AddPeerReply,
    },
    RemovePeer {
        peer: u16,
    },
    FailLaneQp {
        peer: u16,
        lane: Lane,
        reply: mpsc::SyncSender<bool>,
    },
    InjectPanic,
    Snapshot {
        reply: mpsc::SyncSender<RdmaStats>,
    },
}

/// Soft cap on pending inbound kind-5 `Control` events queued for `zr-rdma`.
/// Lifecycle events (`TcpOut`, `TcpIn`, `AddPeer`, `RemovePeer`, `FailLaneQp`,
/// `Snapshot`) are never dropped.
const MAX_CONTROL_EVENTS: usize = 256;

#[derive(Default)]
struct EventQueue {
    items: VecDeque<LayerEvent>,
    control_count: usize,
}

impl EventQueue {
    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn is_critical_control(event: &LayerEvent) -> bool {
        matches!(
            event,
            LayerEvent::Control {
                decoded: Decoded::Frame(ControlFrame::Down { .. } | ControlFrame::Switch { .. }),
                ..
            }
        )
    }

    fn push(&mut self, event: LayerEvent) -> bool {
        if matches!(event, LayerEvent::Control { .. }) {
            let critical = Self::is_critical_control(&event);
            if self.control_count >= MAX_CONTROL_EVENTS {
                if !critical {
                    return false;
                }
                if let Some(pos) = self.items.iter().position(|ev| {
                    matches!(ev, LayerEvent::Control { .. }) && !Self::is_critical_control(ev)
                }) {
                    self.items.remove(pos);
                    self.control_count -= 1;
                } else if self.control_count >= MAX_CONTROL_EVENTS * 2
                    && let Some(pos) = self
                        .items
                        .iter()
                        .position(|ev| matches!(ev, LayerEvent::Control { .. }))
                {
                    self.items.remove(pos);
                    self.control_count -= 1;
                }
            }
            self.control_count += 1;
        }
        self.items.push_back(event);
        true
    }

    fn swap_into(&mut self, dst: &mut VecDeque<LayerEvent>) {
        core::mem::swap(&mut self.items, dst);
        self.control_count = 0;
    }
}

struct ActiveLayer {
    events: Arc<Mutex<EventQueue>>,
    wake: Arc<Wake>,
    stopped: Arc<AtomicBool>,
    gates: Arc<PeerGates>,
    shared_peers: Arc<RwLock<BTreeMap<u16, Arc<PeerShared>>>>,
    rdma_peers: Arc<AtomicU64>,
    poller_wakes: Arc<AtomicU64>,
    guard_go_sent: Arc<AtomicU64>,
    guard_stay_sent: Arc<AtomicU64>,
    cq_capacity: u32,
    timeout_code: u8,
    memlock_override: Option<Option<u64>>,
    poller: Mutex<Option<JoinHandle<()>>>,
    final_stats: Arc<Mutex<Option<RdmaStats>>>,
}

/// Running (or cleanly inactive) RDMA layer owned by `TcpLinks`.
pub(crate) struct Layer {
    active: Option<ActiveLayer>,
    counters: Arc<AtomicCounters>,
    unavailable: Option<String>,
    unavailable_cause: Option<Cause>,
    no_reason: NoReason,
    reader_wrapped: bool,
    inactive_peers: RwLock<Vec<u16>>,
}

impl Layer {
    /// Starts the RDMA layer according to `params.rdma.mode`.
    ///
    /// - Under [`RdmaMode::Off`], does not load the verbs library, leaves
    ///   `inbound` unwrapped, spawns no thread, and maps no memory.
    /// - Under [`RdmaMode::Auto`], stays on TCP with a recorded reason whenever
    ///   the library or a usable device is unavailable, wrapping `inbound` only
    ///   when the library loaded.
    /// - Under [`RdmaMode::On`], returns `Err` when the library, timer bound,
    ///   sealing keys, device, locked memory, or self-test cannot be met.
    pub(crate) fn start(params: StartParams) -> io::Result<StartedLayer> {
        if params.rdma.mode == RdmaMode::Off {
            return Ok(StartedLayer {
                layer: Self::inactive(
                    None,
                    None,
                    NoReason::Off,
                    false,
                    Arc::new(AtomicCounters::new()),
                    params.initial_peer_ids(),
                ),
                inbound: params.inbound,
                peers: BTreeMap::new(),
            });
        }
        let provider = params.provider.clone().unwrap_or_else(RdmaProvider::system);
        provider.opener.open(params)
    }

    fn inactive(
        unavailable: Option<String>,
        unavailable_cause: Option<Cause>,
        no_reason: NoReason,
        reader_wrapped: bool,
        counters: Arc<AtomicCounters>,
        peers: Vec<u16>,
    ) -> Self {
        Self {
            active: None,
            counters,
            unavailable,
            unavailable_cause,
            no_reason,
            reader_wrapped,
            inactive_peers: RwLock::new(peers),
        }
    }

    #[inline]
    pub(crate) fn is_active(&self) -> bool {
        self.active.is_some()
    }

    #[inline]
    pub(crate) fn reader_wrapped(&self) -> bool {
        self.reader_wrapped
    }

    #[inline]
    pub(crate) fn cq_capacity(&self) -> Option<u32> {
        self.active.as_ref().map(|a| a.cq_capacity)
    }

    #[inline]
    pub(crate) fn timeout_code(&self) -> Option<u8> {
        self.active.as_ref().map(|a| a.timeout_code)
    }

    #[inline]
    pub(crate) fn no_reason(&self) -> NoReason {
        self.no_reason
    }

    #[inline]
    pub(crate) fn poller_wakes(&self) -> u64 {
        self.active
            .as_ref()
            .map_or(0, |a| a.poller_wakes.load(Ordering::Relaxed))
    }

    #[inline]
    pub(crate) fn guard_outcomes(&self) -> (u64, u64) {
        match &self.active {
            Some(a) => (
                a.guard_go_sent.load(Ordering::Relaxed),
                a.guard_stay_sent.load(Ordering::Relaxed),
            ),
            None => (0, 0),
        }
    }

    /// Lock-free snapshot of RDMA counters for `TcpLinks::stats()`.
    #[inline]
    pub(crate) fn quick_counters(&self) -> RdmaCounters {
        let peers = self
            .active
            .as_ref()
            .map_or(0, |a| a.rdma_peers.load(Ordering::Relaxed));
        self.counters.snapshot(peers)
    }

    /// Detailed snapshot of node availability, per-peer RDMA state, guard
    /// measurements, and buffer counters for `TcpLinks::rdma()`.
    pub(crate) fn stats(&self) -> RdmaStats {
        let Some(active) = &self.active else {
            let peers = read_unpoisoned(&self.inactive_peers)
                .iter()
                .map(|&peer| PeerStats {
                    peer,
                    state: PeerState::Tcp,
                    last_reason: self.unavailable.clone(),
                    last_cause: self.unavailable_cause,
                    guard: None,
                })
                .collect();
            return RdmaStats {
                unavailable: self.unavailable.clone(),
                peers,
                counters: self.counters.snapshot(0),
            };
        };
        if active.stopped.load(Ordering::Acquire) {
            if let Some(saved) = lock_unpoisoned(&active.final_stats).clone() {
                return saved;
            }
            return RdmaStats {
                unavailable: self.unavailable.clone(),
                peers: Vec::new(),
                counters: self.counters.snapshot(0),
            };
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.push_event(LayerEvent::Snapshot { reply: tx });
        match rx.recv_timeout(RPC_TIMEOUT) {
            Ok(snap) => snap,
            Err(_) => {
                if let Some(saved) = lock_unpoisoned(&active.final_stats).clone() {
                    saved
                } else {
                    RdmaStats {
                        unavailable: self.unavailable.clone(),
                        peers: Vec::new(),
                        counters: self.quick_counters(),
                    }
                }
            }
        }
    }

    pub(crate) fn set_tcp_out(&self, peer: u16, up: bool, version: u16) {
        self.push_event(LayerEvent::TcpOut { peer, up, version });
    }

    pub(crate) fn set_tcp_in(&self, peer: u16, up: bool, version: u16) {
        self.push_event(LayerEvent::TcpIn { peer, up, version });
    }

    pub(crate) fn on_decoded_control(&self, peer: u16, decoded: Decoded) {
        self.push_event(LayerEvent::Control { peer, decoded });
    }

    /// Synchronously opens `lane`'s RDMA receive gate on the TCP reader thread
    /// right after the reader has flushed all preceding TCP messages, provided
    /// `session_id` is current, open, and its peer probe on `lane` has already
    /// been verified. Returns `false` when the frame should be handed to the
    /// poller thread instead (e.g., probe not yet answered or stale switch).
    pub(crate) fn try_open_switch_gate_sync(&self, peer: u16, session_id: u64, lane: Lane) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        let Some(session) = active.gates.get(peer) else {
            return false;
        };
        if session.session_id != session_id
            || session.state.is_closed_or_later()
            || !session.is_probe_answered(lane)
        {
            return false;
        }
        let shared = read_unpoisoned(&active.shared_peers).get(&peer).cloned();
        let Some(shared) = shared else {
            return false;
        };
        if !shared.is_current(session_id) {
            return false;
        }
        match session.open_gate(lane, true) {
            Some(true) => {
                shared.ask().set(AskWord::credit_bit(lane));
                active.wake.ring();
                true
            }
            Some(false) => true,
            None => false,
        }
    }

    /// Registers a dynamically added peer with the running RDMA poller,
    /// returning `None` if RDMA is inactive, locked memory is insufficient, or
    /// the completion queue / gate table has no room (peer stays on TCP).
    pub(crate) fn add_peer(
        &self,
        peer: u16,
        queues: Arc<ClassQueues>,
        tcp_version: u16,
    ) -> Option<PeerHandles> {
        let Some(active) = &self.active else {
            let mut list = write_unpoisoned(&self.inactive_peers);
            if !list.contains(&peer) {
                list.push(peer);
            }
            return None;
        };
        if active.stopped.load(Ordering::Acquire) {
            return None;
        }
        let next_count = {
            let map = read_unpoisoned(&active.shared_peers);
            if map.contains_key(&peer) {
                map.len()
            } else {
                map.len().saturating_add(1)
            }
        };
        let limit_kib = match active.memlock_override {
            Some(v) => v,
            None => memlock_limit_kib().ok()?,
        };
        if check_memlock(next_count.max(1) as u32, limit_kib).is_err() {
            self.counters.note_cause(Cause::Memlock);
            return None;
        }
        let shared = Arc::new(PeerShared::with_queues(
            peer,
            queues,
            Arc::clone(&self.counters),
        ));
        let (tx, rx) = mpsc::sync_channel(1);
        self.push_event(LayerEvent::AddPeer {
            shared,
            tcp_version,
            reply: tx,
        });
        match rx.recv_timeout(RPC_TIMEOUT) {
            Ok(Ok(handles)) => Some(handles),
            _ => None,
        }
    }

    /// Removes `peer` from active RDMA membership, ending any live session.
    pub(crate) fn remove_peer(&self, peer: u16) {
        if self.active.is_none() {
            write_unpoisoned(&self.inactive_peers).retain(|&p| p != peer);
            return;
        }
        self.push_event(LayerEvent::RemovePeer { peer });
    }

    /// Moves `peer`'s active queue pair on `lane` to the verbs error state so
    /// completion handling drives fallback (used by integration tests).
    pub(crate) fn fail_lane_qp(&self, peer: u16, lane: Lane) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        if active.stopped.load(Ordering::Acquire) {
            return false;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.push_event(LayerEvent::FailLaneQp {
            peer,
            lane,
            reply: tx,
        });
        rx.recv_timeout(RPC_TIMEOUT).unwrap_or(false)
    }

    pub(crate) fn inject_poller_panic(&self) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        if active.stopped.load(Ordering::Acquire) {
            return false;
        }
        self.push_event(LayerEvent::InjectPanic);
        true
    }

    /// Stops and joins the `zr-rdma` poller thread, running `Node::stop` and
    /// `Owner::stop`. Callers **must** join all peer sender threads `T` and
    /// disarm all [`DirectLane`] handles before calling this method.
    pub(crate) fn stop(&self) {
        let Some(active) = &self.active else {
            return;
        };
        active.stopped.store(true, Ordering::SeqCst);
        active.wake.ring();
        if let Some(handle) = lock_unpoisoned(&active.poller).take() {
            let _ = handle.join();
        }
        active.rdma_peers.store(0, Ordering::Release);
    }

    fn push_event(&self, event: LayerEvent) {
        let Some(active) = &self.active else {
            return;
        };
        if active.stopped.load(Ordering::Acquire) {
            return;
        }
        if lock_unpoisoned(&active.events).push(event) {
            active.wake.ring();
        }
    }
}

fn reject_after_load(
    params: StartParams,
    gate_cap: usize,
    cause: Cause,
    reason: String,
    no_reason: NoReason,
) -> io::Result<StartedLayer> {
    if params.rdma.mode == RdmaMode::On {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("RDMA is required but unavailable: {reason}"),
        ));
    }
    let counters = Arc::new(AtomicCounters::new());
    counters.note_cause(cause);
    // The verbs library loaded and mode != off, so keep Inbound wrapped with an
    // empty gate table while spawning no poller thread and mapping no memory.
    let gates = Arc::new(PeerGates::new(gate_cap));
    let hook: TcpCloseHook = Arc::new(|_, _, _| {});
    let wrapped: Arc<dyn Inbound> = Arc::new(InboundWrap::new(params.inbound, gates, hook));
    let peer_ids = params.initial_peers.iter().map(|(p, _, _)| *p).collect();
    Ok(StartedLayer {
        layer: Layer::inactive(
            Some(reason),
            Some(cause),
            no_reason,
            true,
            counters,
            peer_ids,
        ),
        inbound: wrapped,
        peers: BTreeMap::new(),
    })
}

fn probe_local_ip(remote: SocketAddr) -> Option<IpAddr> {
    let bind_addr: SocketAddr = match remote {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.connect(remote).ok()?;
    Some(sock.local_addr().ok()?.ip())
}

fn open_with_verbs<V: Verbs + Clone + Send + Sync + 'static>(
    verbs: V,
    opts: &OpenOptions,
    params: StartParams,
) -> io::Result<StartedLayer>
where
    V::Context: Send,
    V::Pd: Send,
    V::Cq: Send,
    V::Channel: Send,
{
    let max_peer_id = params
        .initial_peers
        .iter()
        .map(|(p, _, _)| usize::from(*p))
        .max()
        .unwrap_or(0);
    let gate_cap = max_peer_id
        .saturating_add(1)
        .max(params.max_peers.saturating_add(1))
        .max(usize::from(params.local).saturating_add(1));

    // 1. Transport timer must sit inside half of the smallest election timeout.
    let election_timeout = params.failure_bound.saturating_mul(2);
    if let Err(why) = choose_timeout(election_timeout) {
        return reject_after_load(
            params,
            gate_cap,
            Cause::ElectionTimeoutTooShort,
            why.to_owned(),
            NoReason::Timer,
        );
    }

    // 2. TLS sealing requirement check.
    let sealing = local_sealing(
        params.tls,
        params.rdma.trusted_fabric,
        params.keys.is_some(),
    );
    if sealing == Sealing::Required && params.keys.is_none() {
        return reject_after_load(
            params,
            gate_cap,
            Cause::CannotSeal,
            "TLS is active without RDMA key export or rdma.trusted_fabric".to_owned(),
            NoReason::CannotSeal,
        );
    }

    // 3. Match the TCP listener's interface and address when checking RoCE/IB GIDs.
    let first_peer = params.peer_addrs.first().map(|(p, _)| *p);
    let (local_iface, local_ip) = if opts.skip_gid_match {
        (None, None)
    } else {
        let ip = if !params.local_addr.ip().is_unspecified() {
            Some(params.local_addr.ip())
        } else {
            params
                .peer_addrs
                .first()
                .and_then(|&(_, sa)| probe_local_ip(sa))
        };
        let iface = ip.and_then(|addr| interface_of(addr).ok().flatten());
        (iface, ip)
    };

    // 4. Device and port selection (prefers hardware over software devices).
    let chosen = match select_device(
        &verbs,
        &opts.sysfs,
        params.rdma,
        first_peer,
        local_iface.as_ref(),
        local_ip,
    ) {
        Ok(dev) => dev,
        Err(rejected) => {
            let no_reason = match rejected.cause {
                Cause::SoftwareDeviceOnly => NoReason::SoftwareDeviceNotAccepted,
                Cause::NotOnThisNetwork => NoReason::NotOnThisNetwork,
                _ => NoReason::NoDevice,
            };
            return reject_after_load(params, gate_cap, rejected.cause, rejected.reason, no_reason);
        }
    };

    // 5. Inspect device CQ limit and resolve GID + route.
    let (max_cqe, gid, sgid_index) = {
        let ctx = match verbs.open(&chosen.name) {
            Ok(c) => c,
            Err(err) => {
                return reject_after_load(
                    params,
                    gate_cap,
                    Cause::NoDevice,
                    format!("failed to open RDMA device {}: {err}", chosen.name),
                    NoReason::NoDevice,
                );
            }
        };
        let facts = match verbs.query_device(&ctx) {
            Ok(f) => f,
            Err(err) => {
                let _ = verbs.close(ctx);
                return reject_after_load(
                    params,
                    gate_cap,
                    Cause::NoDevice,
                    format!("failed to query RDMA device {}: {err}", chosen.name),
                    NoReason::NoDevice,
                );
            }
        };
        let resolved_gid = if let Some(g) = chosen.gid {
            Some(g)
        } else if chosen.link_layer == LinkLayer::Ethernet {
            verbs.gids(&ctx, chosen.port).ok().and_then(|table| {
                let pick = |kind: GidKind| {
                    table
                        .iter()
                        .copied()
                        .find(|g| g.kind == kind && g.raw != [0u8; 16])
                };
                pick(GidKind::RoceV2)
                    .or_else(|| pick(GidKind::RoceV1))
                    .or_else(|| table.first().copied())
            })
        } else {
            None
        };
        let _ = verbs.close(ctx);
        match (chosen.link_layer, resolved_gid) {
            (LinkLayer::Ethernet, Some(g)) => {
                let Ok(idx) = u8::try_from(g.index) else {
                    return reject_after_load(
                        params,
                        gate_cap,
                        Cause::NotOnThisNetwork,
                        format!("RDMA GID index {} exceeds wire limit 255", g.index),
                        NoReason::NotOnThisNetwork,
                    );
                };
                (facts.max_cqe, g.raw, idx)
            }
            (LinkLayer::Ethernet, None) => {
                return reject_after_load(
                    params,
                    gate_cap,
                    Cause::NotOnThisNetwork,
                    format!(
                        "no usable GID on RoCE device {} port {}",
                        chosen.name, chosen.port
                    ),
                    NoReason::NotOnThisNetwork,
                );
            }
            (LinkLayer::InfiniBand | LinkLayer::Unspecified, Some(g)) => {
                (facts.max_cqe, g.raw, u8::try_from(g.index).unwrap_or(0))
            }
            (LinkLayer::InfiniBand | LinkLayer::Unspecified, None) => (facts.max_cqe, [0u8; 16], 0),
        }
    };

    let Ok(active_mtu) = u8::try_from(chosen.active_mtu) else {
        return reject_after_load(
            params,
            gate_cap,
            Cause::NoDevice,
            format!("invalid RDMA active MTU code {}", chosen.active_mtu),
            NoReason::NoDevice,
        );
    };

    let per_peer_cqe = cq_entries(1);
    let device_peer_cap = (u32::try_from(max_cqe).unwrap_or(0) / per_peer_cqe) as usize;
    let min_needed = params.initial_peers.len().max(1);
    if device_peer_cap < min_needed {
        return reject_after_load(
            params,
            gate_cap,
            Cause::NoDevice,
            format!(
                "RDMA device {} completion queue limit ({max_cqe}) cannot hold {min_needed} peer(s)",
                chosen.name
            ),
            NoReason::NoDevice,
        );
    }
    let cq_peers = params
        .max_peers
        .max(min_needed)
        .min(device_peer_cap)
        .min(usize::from(u16::MAX)) as u16;
    let cq_capacity = cq_entries(cq_peers);

    // 6. Locked-memory check (RLIMIT_MEMLOCK).
    let limit_kib = match opts.memlock_limit_kib {
        Some(v) => v,
        None => match memlock_limit_kib() {
            Ok(v) => v,
            Err(err) => {
                return reject_after_load(
                    params,
                    gate_cap,
                    Cause::Memlock,
                    format!("failed to read locked-memory limit: {err}"),
                    NoReason::Memlock,
                );
            }
        },
    };
    if let Err(why) = check_memlock(min_needed as u32, limit_kib) {
        return reject_after_load(params, gate_cap, Cause::Memlock, why, NoReason::Memlock);
    }

    // 7. Loopback self-test before committing to RDMA.
    let self_route = match chosen.link_layer {
        LinkLayer::Ethernet => Route::Gid { gid, sgid_index },
        LinkLayer::InfiniBand | LinkLayer::Unspecified => Route::Lid(chosen.lid),
    };
    if !opts.skip_self_test
        && let Err(err) = self_test(
            verbs.clone(),
            &chosen.name,
            chosen.port,
            self_route,
            SELF_TEST_TIMEOUT,
        )
    {
        return reject_after_load(
            params,
            gate_cap,
            Cause::ProbeFailed,
            format!("RDMA self-test failed on {}: {err}", chosen.name),
            NoReason::NoDevice,
        );
    }

    // 8. Open Node with completion queue sized for two generations of `cq_peers`.
    let mut node_cfg = NodeConfig::with_defaults(
        params.local,
        params.cluster_id,
        gate_cap,
        chosen.name.clone(),
    );
    node_cfg.rdma = params.rdma;
    node_cfg.port = chosen.port;
    node_cfg.link_layer = chosen.link_layer;
    node_cfg.active_mtu = active_mtu;
    node_cfg.lid = chosen.lid;
    node_cfg.gid = gid;
    node_cfg.sgid_index = sgid_index;
    node_cfg.device_software = chosen.software;
    node_cfg.smallest_election_timeout = election_timeout;
    node_cfg.max_message = params.max_message;
    node_cfg.shapes = opts.shapes;
    node_cfg.class_limits = params.class_limits;
    node_cfg.sealing = sealing;
    node_cfg.keys = params.keys.clone();
    node_cfg.auto_go_after_probe = false;
    node_cfg.entropy = match opts.entropy_seed {
        Some(seed) => Entropy::seeded(seed),
        None => Entropy::System,
    };

    let mut node = match Node::open(verbs, node_cfg, Arc::clone(&params.inbound), cq_peers) {
        Ok(n) => n,
        Err(why) => {
            return reject_after_load(params, gate_cap, Cause::NoDevice, why, NoReason::NoDevice);
        }
    };
    let timeout_code = node.timeout_code();
    let counters = Arc::clone(node.counters());
    let gates = Arc::clone(node.peer_gates());
    let shared_peers: Arc<RwLock<BTreeMap<u16, Arc<PeerShared>>>> =
        Arc::new(RwLock::new(BTreeMap::new()));

    // 9. Register initial peers sharing each peer's three ClassQueues directly.
    let mut peer_handles = BTreeMap::new();
    for (peer, queues, tcp_version) in &params.initial_peers {
        let shared = Arc::new(PeerShared::with_queues(
            *peer,
            Arc::clone(queues),
            Arc::clone(&counters),
        ));
        match node.add_peer_with_shared(Arc::clone(&shared), *tcp_version) {
            Ok(sender) => {
                let direct: [Arc<dyn DirectLane>; 3] = [
                    Arc::new(sender.lane_poster(Lane::Protocol)),
                    Arc::new(sender.lane_poster(Lane::Control)),
                    Arc::new(sender.lane_poster(Lane::Bulk)),
                ];
                write_unpoisoned(&shared_peers).insert(*peer, shared);
                peer_handles.insert(
                    *peer,
                    PeerHandles {
                        driver: Box::new(sender),
                        direct,
                    },
                );
            }
            Err(why) => {
                // Drop already-built senders before stopping node so Owner::stop succeeds.
                for (_, mut h) in peer_handles {
                    for d in &h.direct {
                        d.disarm();
                    }
                    h.driver.hand_over_on_exit(Instant::now());
                }
                let _ = node.stop(Instant::now());
                return reject_after_load(
                    params,
                    gate_cap,
                    Cause::NoDevice,
                    why,
                    NoReason::NoDevice,
                );
            }
        }
    }

    // 10. Wrap TCP reader's Inbound so a TCP partition message closes any open RDMA gate.
    let hook_peers = Arc::clone(&shared_peers);
    let hook_counters = Arc::clone(&counters);
    let wake = Arc::new(zr_io::Doorbell::standalone().map_or_else(Wake::new, Wake::with_doorbell));
    let hook_wake = Arc::clone(&wake);
    let hook: TcpCloseHook = Arc::new(move |peer, session_id, delivered| {
        hook_counters.note_cause(Cause::TcpMessageWhileOpen);
        if let Some(shared) = read_unpoisoned(&hook_peers).get(&peer).cloned() {
            shared.queue_control(ControlFrame::Down {
                session_id,
                unknown: false,
                delivered,
            });
            shared.note_close_request(session_id, Cause::TcpMessageWhileOpen);
            shared.ask().set(AskWord::FALL_BACK_ALL);
            hook_wake.ring();
        }
    });
    let wrapped_inbound: Arc<dyn Inbound> =
        Arc::new(InboundWrap::new(params.inbound, Arc::clone(&gates), hook));

    // 11. Spawn the node's single `zr-rdma` poller thread.
    let events = Arc::new(Mutex::new(EventQueue::default()));
    let stopped = Arc::new(AtomicBool::new(false));
    let rdma_peers = Arc::new(AtomicU64::new(0));
    let poller_wakes = Arc::new(AtomicU64::new(0));
    let guard_go_sent = Arc::new(AtomicU64::new(0));
    let guard_stay_sent = Arc::new(AtomicU64::new(0));
    let final_stats = Arc::new(Mutex::new(None));

    let policy = WaitPolicy::from_config(params.rdma.poll, params.profile, params.latency_spin);
    let poller_ctx = PollerCtx {
        events: Arc::clone(&events),
        wake: Arc::clone(&wake),
        stopped: Arc::clone(&stopped),
        shared_peers: Arc::clone(&shared_peers),
        rdma_peers: Arc::clone(&rdma_peers),
        poller_wakes: Arc::clone(&poller_wakes),
        final_stats: Arc::clone(&final_stats),
        mode: params.rdma.mode,
        policy,
        guard: GuardRunner::new(
            params.rdma,
            chosen.software,
            opts.force_guard_pass_on_software,
            opts.guard_rdma_bias_ns,
            opts.guard_tcp_bias_ns,
            Arc::clone(&guard_go_sent),
            Arc::clone(&guard_stay_sent),
        ),
    };

    let thread_name = format!("zr-rdma-{}", params.local);
    let handle = match thread::Builder::new()
        .name(thread_name)
        .spawn(move || poller_main(node, poller_ctx))
    {
        Ok(h) => h,
        Err(err) => {
            if params.rdma.mode == RdmaMode::On {
                return Err(err);
            }
            for (_, mut h) in peer_handles {
                for d in &h.direct {
                    d.disarm();
                }
                h.driver.hand_over_on_exit(Instant::now());
            }
            let c = Arc::new(AtomicCounters::new());
            c.note_cause(Cause::NoDevice);
            let peer_ids = params.initial_peers.iter().map(|(p, _, _)| *p).collect();
            return Ok(StartedLayer {
                layer: Layer::inactive(
                    Some(format!("failed to spawn RDMA poller thread: {err}")),
                    Some(Cause::NoDevice),
                    NoReason::NoDevice,
                    true,
                    c,
                    peer_ids,
                ),
                inbound: wrapped_inbound,
                peers: BTreeMap::new(),
            });
        }
    };

    Ok(StartedLayer {
        layer: Layer {
            active: Some(ActiveLayer {
                events,
                wake,
                stopped,
                gates,
                shared_peers,
                rdma_peers,
                poller_wakes,
                guard_go_sent,
                guard_stay_sent,
                cq_capacity,
                timeout_code,
                memlock_override: opts.memlock_limit_kib,
                poller: Mutex::new(Some(handle)),
                final_stats,
            }),
            counters,
            unavailable: None,
            unavailable_cause: None,
            no_reason: NoReason::Busy,
            reader_wrapped: true,
            inactive_peers: RwLock::new(Vec::new()),
        },
        inbound: wrapped_inbound,
        peers: peer_handles,
    })
}

struct PollerCtx {
    events: Arc<Mutex<EventQueue>>,
    wake: Arc<Wake>,
    stopped: Arc<AtomicBool>,
    shared_peers: Arc<RwLock<BTreeMap<u16, Arc<PeerShared>>>>,
    rdma_peers: Arc<AtomicU64>,
    poller_wakes: Arc<AtomicU64>,
    final_stats: Arc<Mutex<Option<RdmaStats>>>,
    mode: RdmaMode,
    policy: WaitPolicy,
    guard: GuardRunner,
}

fn poller_main<V: Verbs + Send + Sync + 'static>(mut node: Node<V>, mut ctx: PollerCtx)
where
    V::Context: Send,
    V::Pd: Send,
    V::Cq: Send,
    V::Channel: Send,
{
    let mut local_events = VecDeque::with_capacity(16);
    let mut quiet_loops = 0u32;
    let mut panicked = false;
    let channel_fd = {
        let owner = lock_unpoisoned(node.owner());
        owner.verbs().channel_fd(owner.channel())
    };

    while !ctx.stopped.load(Ordering::Acquire) {
        ctx.poller_wakes.fetch_add(1, Ordering::Relaxed);
        let mut made_progress = false;
        let ok = run_guarded(
            || {
                let now = Instant::now();
                {
                    lock_unpoisoned(&ctx.events).swap_into(&mut local_events);
                }
                while let Some(ev) = local_events.pop_front() {
                    made_progress = true;
                    match ev {
                        LayerEvent::TcpOut { peer, up, version } => {
                            node.set_tcp_out(peer, up, version, now);
                        }
                        LayerEvent::TcpIn { peer, up, version } => {
                            node.set_tcp_in(peer, up, version, now);
                        }
                        LayerEvent::Control { peer, decoded } => {
                            node.on_decoded_control(peer, decoded, now);
                        }
                        LayerEvent::AddPeer {
                            shared,
                            tcp_version,
                            reply,
                        } => {
                            let peer = shared.peer();
                            let res = node
                                .add_peer_with_shared(Arc::clone(&shared), tcp_version)
                                .map(|sender| {
                                    write_unpoisoned(&ctx.shared_peers).insert(peer, shared);
                                    let direct: [Arc<dyn DirectLane>; 3] = [
                                        Arc::new(sender.lane_poster(Lane::Protocol)),
                                        Arc::new(sender.lane_poster(Lane::Control)),
                                        Arc::new(sender.lane_poster(Lane::Bulk)),
                                    ];
                                    PeerHandles {
                                        driver: Box::new(sender),
                                        direct,
                                    }
                                });
                            let _ = reply.send(res);
                        }
                        LayerEvent::RemovePeer { peer } => {
                            ctx.guard.remove(peer);
                            write_unpoisoned(&ctx.shared_peers).remove(&peer);
                            node.remove_peer(peer, now);
                        }
                        LayerEvent::FailLaneQp { peer, lane, reply } => {
                            let _ = reply.send(node.fail_lane_qp(peer, lane));
                        }
                        LayerEvent::InjectPanic => {
                            panic!("injected RDMA poller panic");
                        }
                        LayerEvent::Snapshot { reply } => {
                            let _ = reply.send(node.stats(now));
                        }
                    }
                }

                let polled = node.poll_batch(now);
                if polled > 0 {
                    made_progress = true;
                }
                if ctx.guard.step(&mut node, now) {
                    made_progress = true;
                }
                node.tick(now);
                ctx.rdma_peers
                    .store(node.rdma_peer_count(), Ordering::Relaxed);
            },
            || {},
        );
        if !ok {
            panicked = true;
            ctx.guard.clear();
            node.on_panic_end_all(Instant::now());
            ctx.rdma_peers.store(0, Ordering::Relaxed);
            break;
        }
        if ctx.stopped.load(Ordering::Acquire) {
            break;
        }
        if made_progress || ctx.guard.is_active() {
            quiet_loops = 0;
            if !made_progress {
                core::hint::spin_loop();
            }
            continue;
        }

        let live = node.has_live_rdma();
        let transitioning = node.has_setting_up_or_closing();
        if (live || transitioning) && matches!(ctx.policy, WaitPolicy::Busy) {
            core::hint::spin_loop();
            continue;
        }
        if (live || transitioning)
            && let WaitPolicy::SpinThenEvent { spin_for } = ctx.policy
            && quiet_loops == 0
        {
            let until = Instant::now()
                .checked_add(spin_for)
                .unwrap_or_else(Instant::now);
            let mut woke = false;
            let spin_ok = run_guarded(
                || {
                    while Instant::now() < until {
                        if ctx.stopped.load(Ordering::Acquire) || ctx.wake.take() {
                            woke = true;
                            break;
                        }
                        if node.poll_batch(Instant::now()) > 0 {
                            woke = true;
                            break;
                        }
                        core::hint::spin_loop();
                    }
                },
                || {},
            );
            if !spin_ok {
                panicked = true;
                ctx.guard.clear();
                node.on_panic_end_all(Instant::now());
                ctx.rdma_peers.store(0, Ordering::Relaxed);
                break;
            }
            if woke {
                continue;
            }
        }

        let wait = if transitioning {
            SETUP_POLL_WAIT
        } else if live {
            if quiet_loops < 16 {
                ACTIVE_POLL_FAST
            } else if quiet_loops < 48 {
                ACTIVE_POLL_MID
            } else {
                ACTIVE_POLL_SLOW
            }
        } else {
            IDLE_POLL_WAIT
        };
        quiet_loops = quiet_loops.saturating_add(1);

        // Standard arm -> poll -> wait -> take_cq_event cycle without holding
        // `owner` while sleeping so senders and direct posters never block.
        let mut polled_before_wait = false;
        let arm_ok = run_guarded(
            || {
                {
                    let owner = lock_unpoisoned(node.owner());
                    let _ = owner.verbs().arm(owner.cq());
                }
                if node.poll_batch(Instant::now()) > 0 {
                    polled_before_wait = true;
                }
            },
            || {},
        );
        if !arm_ok {
            panicked = true;
            ctx.guard.clear();
            node.on_panic_end_all(Instant::now());
            ctx.rdma_peers.store(0, Ordering::Relaxed);
            break;
        }
        if polled_before_wait {
            quiet_loops = 0;
            continue;
        }
        if ctx.stopped.load(Ordering::Acquire) || !lock_unpoisoned(&ctx.events).is_empty() {
            continue;
        }
        let _ = ctx.wake.wait_channel_timeout(Some(channel_fd), wait);
        let ack_ok = run_guarded(
            || {
                let owner = lock_unpoisoned(node.owner());
                while matches!(owner.verbs().take_cq_event(owner.cq()), Ok(true)) {}
            },
            || {},
        );
        if !ack_ok {
            panicked = true;
            ctx.guard.clear();
            node.on_panic_end_all(Instant::now());
            ctx.rdma_peers.store(0, Ordering::Relaxed);
            break;
        }
    }

    let now = Instant::now();
    let mut final_snap = node.stats(now);
    let final_counters = node.stop(now);
    final_snap.counters = final_counters;
    if panicked {
        let reason = "RDMA poller stopped after panic; carrying traffic on TCP".to_owned();
        final_snap.unavailable = Some(reason.clone());
        let failed_state = match ctx.mode {
            RdmaMode::On => PeerState::RequiredOnTcp,
            _ => PeerState::BackingOff,
        };
        for peer in &mut final_snap.peers {
            peer.state = failed_state;
            if peer.last_cause.is_none() {
                peer.last_cause = Some(Cause::Panic);
            }
            if peer.last_reason.is_none() {
                peer.last_reason = Some(reason.clone());
            }
        }
    } else {
        for peer in &mut final_snap.peers {
            peer.state = PeerState::Tcp;
        }
    }
    *lock_unpoisoned(&ctx.final_stats) = Some(final_snap);
    ctx.rdma_peers.store(0, Ordering::Release);
    ctx.stopped.store(true, Ordering::Release);
    let mut leftover = VecDeque::new();
    lock_unpoisoned(&ctx.events).swap_into(&mut leftover);
    drop(leftover);
}

enum GuardPhase {
    RdmaWait {
        idx: usize,
        started: Instant,
        prev_answers: u64,
    },
    TcpWait {
        idx: usize,
        seq: u32,
        started: Instant,
    },
}

struct GuardState {
    session_id: u64,
    pass: u8,
    phase: GuardPhase,
    rdma_samples: [u64; GUARD_SAMPLES],
    tcp_samples: [u64; GUARD_SAMPLES],
    first_rdma: [u64; GUARD_SAMPLES],
    first_tcp: [u64; GUARD_SAMPLES],
}

/// Offerer-only setup latency guard comparing 128 RDMA probe RTTs against 128
/// 256-byte TCP `Ping` / `Pong` RTTs at p50 and p90 (with one retry on failure
/// under `auto` on hardware devices).
struct GuardRunner {
    rdma: RdmaConfig,
    device_software: bool,
    force_pass_on_software: bool,
    rdma_bias_ns: u64,
    tcp_bias_ns: u64,
    active: BTreeMap<u16, Box<GuardState>>,
    ready_scratch: Vec<(u16, u64)>,
    go_sent: Arc<AtomicU64>,
    stay_sent: Arc<AtomicU64>,
}

impl GuardRunner {
    fn new(
        rdma: RdmaConfig,
        device_software: bool,
        force_pass_on_software: bool,
        rdma_bias_ns: u64,
        tcp_bias_ns: u64,
        go_sent: Arc<AtomicU64>,
        stay_sent: Arc<AtomicU64>,
    ) -> Self {
        Self {
            rdma,
            device_software,
            force_pass_on_software,
            rdma_bias_ns,
            tcp_bias_ns,
            active: BTreeMap::new(),
            ready_scratch: Vec::with_capacity(4),
            go_sent,
            stay_sent,
        }
    }

    #[inline]
    fn is_active(&self) -> bool {
        !self.active.is_empty()
    }

    fn remove(&mut self, peer: u16) {
        self.active.remove(&peer);
    }

    fn clear(&mut self) {
        self.active.clear();
    }

    fn step<V: Verbs>(&mut self, node: &mut Node<V>, now: Instant) -> bool {
        let mut progress = false;
        node.guard_ready_peers(&mut self.ready_scratch);

        // Drop states whose sessions ended or changed.
        self.active.retain(|&peer, state| {
            self.ready_scratch
                .iter()
                .any(|&(p, sid)| p == peer && sid == state.session_id)
        });

        // Start guard for any newly probe-proven offerer session.
        for &(peer, sid) in &self.ready_scratch {
            if self.active.contains_key(&peer) {
                continue;
            }
            let Some(prev_answers) = node.guard_probe_answers(peer, sid) else {
                continue;
            };
            if node.send_guard_probe(peer, sid) {
                self.active.insert(
                    peer,
                    Box::new(GuardState {
                        session_id: sid,
                        pass: 1,
                        phase: GuardPhase::RdmaWait {
                            idx: 0,
                            started: Instant::now(),
                            prev_answers,
                        },
                        rdma_samples: [0; GUARD_SAMPLES],
                        tcp_samples: [0; GUARD_SAMPLES],
                        first_rdma: [0; GUARD_SAMPLES],
                        first_tcp: [0; GUARD_SAMPLES],
                    }),
                );
                progress = true;
            }
        }

        let mut finished = Vec::new();
        for (&peer, state) in &mut self.active {
            let sid = state.session_id;
            match state.phase {
                GuardPhase::RdmaWait {
                    idx,
                    started,
                    prev_answers,
                } => {
                    let Some(cur) = node.guard_probe_answers(peer, sid) else {
                        finished.push((peer, None));
                        continue;
                    };
                    if cur <= prev_answers {
                        continue;
                    }
                    let elapsed = now
                        .saturating_duration_since(started)
                        .as_nanos()
                        .min(u128::from(u64::MAX)) as u64;
                    state.rdma_samples[idx] = elapsed.saturating_add(self.rdma_bias_ns);
                    progress = true;
                    if idx + 1 < GUARD_SAMPLES {
                        if node.send_guard_probe(peer, sid) {
                            state.phase = GuardPhase::RdmaWait {
                                idx: idx + 1,
                                started: Instant::now(),
                                prev_answers: cur,
                            };
                        } else {
                            finished.push((peer, None));
                        }
                    } else {
                        let base_seq = u32::from(state.pass.saturating_sub(1))
                            .saturating_mul(GUARD_SAMPLES as u32);
                        if node.send_guard_ping(peer, sid, base_seq, GUARD_PING_PAYLOAD_LEN) {
                            state.phase = GuardPhase::TcpWait {
                                idx: 0,
                                seq: base_seq,
                                started: Instant::now(),
                            };
                        } else {
                            finished.push((peer, None));
                        }
                    }
                }
                GuardPhase::TcpWait { idx, seq, started } => {
                    if !node.guard_pongs(peer).contains(&seq) {
                        continue;
                    }
                    let elapsed = now
                        .saturating_duration_since(started)
                        .as_nanos()
                        .min(u128::from(u64::MAX)) as u64;
                    state.tcp_samples[idx] = elapsed.saturating_add(self.tcp_bias_ns);
                    progress = true;
                    if idx + 1 < GUARD_SAMPLES {
                        let next_seq = seq.saturating_add(1);
                        if node.send_guard_ping(peer, sid, next_seq, GUARD_PING_PAYLOAD_LEN) {
                            state.phase = GuardPhase::TcpWait {
                                idx: idx + 1,
                                seq: next_seq,
                                started: Instant::now(),
                            };
                        } else {
                            finished.push((peer, None));
                        }
                    } else if state.pass == 1 {
                        let mut r1 = state.rdma_samples;
                        let mut t1 = state.tcp_samples;
                        let m = evaluate_guard(&mut r1, &mut t1, None);
                        if m.passed || self.rdma.mode == RdmaMode::On {
                            finished.push((peer, Some((m, false))));
                        } else if self.device_software
                            && self.rdma.software
                            && self.force_pass_on_software
                        {
                            finished.push((peer, Some((m, true))));
                        } else {
                            state.first_rdma = state.rdma_samples;
                            state.first_tcp = state.tcp_samples;
                            state.pass = 2;
                            if let Some(prev) = node.guard_probe_answers(peer, sid)
                                && node.send_guard_probe(peer, sid)
                            {
                                state.phase = GuardPhase::RdmaWait {
                                    idx: 0,
                                    started: Instant::now(),
                                    prev_answers: prev,
                                };
                            } else {
                                finished.push((peer, None));
                            }
                        }
                    } else {
                        let mut r1 = state.first_rdma;
                        let mut t1 = state.first_tcp;
                        let mut r2 = state.rdma_samples;
                        let mut t2 = state.tcp_samples;
                        let m = evaluate_guard(&mut r1, &mut t1, Some((&mut r2, &mut t2)));
                        finished.push((peer, Some((m, false))));
                    }
                }
            }
        }

        for (peer, outcome) in finished {
            self.active.remove(&peer);
            if let Some((measurement, force_go)) = outcome {
                if force_go {
                    if node.force_guard_go(peer, measurement, now) {
                        self.go_sent.fetch_add(1, Ordering::Relaxed);
                    }
                } else if node.apply_guard_outcome(peer, measurement, now) {
                    if measurement.passed || self.rdma.mode == RdmaMode::On {
                        self.go_sent.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.stay_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        progress
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_queue_caps_best_effort_control_while_preserving_lifecycle_and_down() {
        let mut q = EventQueue::default();
        for seq in 0..(MAX_CONTROL_EVENTS as u32 + 50) {
            let accepted = q.push(LayerEvent::Control {
                peer: 1,
                decoded: Decoded::Frame(ControlFrame::Ping {
                    session_id: 1,
                    seq,
                    go: false,
                    payload: Vec::new(),
                }),
            });
            assert_eq!(accepted, (seq as usize) < MAX_CONTROL_EVENTS);
        }
        assert_eq!(q.control_count, MAX_CONTROL_EVENTS);

        // Critical Down evicts oldest best-effort Ping rather than dropping.
        assert!(q.push(LayerEvent::Control {
            peer: 1,
            decoded: Decoded::Frame(ControlFrame::Down {
                session_id: 1,
                unknown: false,
                delivered: [1, 2, 3],
            }),
        }));
        assert_eq!(q.control_count, MAX_CONTROL_EVENTS);

        // Lifecycle events are never dropped even while control is saturated.
        assert!(q.push(LayerEvent::TcpOut {
            peer: 1,
            up: false,
            version: 1,
        }));
        assert!(q.push(LayerEvent::RemovePeer { peer: 1 }));
        assert_eq!(q.items.len(), MAX_CONTROL_EVENTS + 2);

        let mut drained = VecDeque::new();
        q.swap_into(&mut drained);
        assert_eq!(q.control_count, 0);
        assert!(q.is_empty());
        assert!(drained.iter().any(|ev| matches!(
            ev,
            LayerEvent::Control {
                decoded: Decoded::Frame(ControlFrame::Down { session_id: 1, .. }),
                ..
            }
        )));
        assert!(
            drained
                .iter()
                .any(|ev| matches!(ev, LayerEvent::RemovePeer { peer: 1 }))
        );
    }
}
