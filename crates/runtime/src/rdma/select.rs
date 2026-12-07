//! RDMA configuration, failure causes, counters, timer selection, exponential
//! backoff, device selection, and setup latency guard evaluation.

use core::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use zr_io::rdma::net::{Interface, Sysfs, choose_gid, software_signs};
use zr_io::rdma::verbs::{Gid, LinkLayer, Refused, Verbs};

use super::control::{NoReason, Sealing};

/// Bound on waiting for a peer's `Down` control frame during fallback.
pub const HANDOVER_BOUND: Duration = Duration::from_millis(100);

/// Bound on completing session setup through the probe exchange.
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a sender waits with zero credit movement before ending a session.
pub const CREDIT_STALL_TIMEOUT: Duration = Duration::from_secs(2);

/// Interval between repeated `Switch` or `Down` control frames.
pub const REPEAT_INTERVAL: Duration = Duration::from_millis(20);

/// Initial per-peer backoff after a failed or refused session.
pub const BACKOFF_INITIAL: Duration = Duration::from_secs(1);

/// Maximum per-peer backoff (also used immediately when a peer is set to `off`).
pub const BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Session uptime after which the peer's backoff resets to [`BACKOFF_INITIAL`].
pub const BACKOFF_RESET_UPTIME: Duration = Duration::from_secs(60);

/// Smallest transport timer code considered when fitting an election timeout.
pub const MIN_TIMEOUT_CODE: u8 = 8;

/// Largest 5-bit InfiniBand transport timer code.
pub const MAX_TIMEOUT_CODE: u8 = 31;

/// Number of samples per transport in one setup latency guard measurement.
pub const GUARD_SAMPLES: usize = 128;

/// Total tries made by the transport timer (`retry_count = 4` means 5 tries).
const RETRY_TRIES: u128 = 5;

/// Worst-case multiplier allowed by the InfiniBand transport timer definition.
const TIMER_WORST_CASE_FACTOR: u128 = 4;

/// Nominal base tick of the transport timer: 4.096 microseconds.
const TIMER_BASE_NS: u128 = 4_096;

/// How a node chooses whether to use RDMA for peer links.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RdmaMode {
    /// Use a proven hardware device when it is not slower than TCP; stay on
    /// TCP with no error otherwise.
    #[default]
    Auto,
    /// Require a local device at start (refusing startup if unavailable), and
    /// report an error while carrying traffic over TCP for any peer without a
    /// live session.
    On,
    /// Never load or use RDMA.
    Off,
}

/// How the RDMA completion poller waits for completions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RdmaPoll {
    /// Follow the runtime's [`Profile`](crate::Profile): wait on completion
    /// events under frugal, spin then wait under latency.
    #[default]
    Profile,
    /// Poll continuously without sleeping, dedicating one processor core.
    Busy,
}

/// Configuration for RDMA peer links.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RdmaConfig {
    /// Whether RDMA is automatic, required, or disabled.
    pub mode: RdmaMode,
    /// Operator assertion that the fabric is trusted; both sides must enable
    /// this to leave a TLS-backed RDMA session unsealed.
    pub trusted_fabric: bool,
    /// Allow `auto` to use software RDMA providers (intended for testing).
    pub software: bool,
    /// Completion waiting policy.
    pub poll: RdmaPoll,
}

/// Current state of one peer's RDMA lifecycle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PeerState {
    /// Carrying traffic over TCP with no active session or backoff.
    #[default]
    Tcp,
    /// Exchanging control frames, connecting queue pairs, and probing.
    SettingUp,
    /// Carrying traffic over RDMA.
    Rdma,
    /// Waiting out exponential backoff after a failure or refusal.
    BackingOff,
    /// Mode is `on`, but the peer is currently carried over TCP due to an error.
    RequiredOnTcp,
}

/// Recorded cause of RDMA unavailability, session refusal, or session end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Cause {
    /// Shared verbs library could not be opened.
    LibraryMissing = 0,
    /// Required symbol missing at the expected version.
    SymbolMissing = 1,
    /// Run-time structure layout check failed.
    LayoutCheckFailed = 2,
    /// No active non-iWARP RDMA device was found.
    NoDevice = 3,
    /// Only a software device was found under `auto` without `software = true`.
    SoftwareDeviceOnly = 4,
    /// No device had a GID matching the TCP connection's local interface and address.
    NotOnThisNetwork = 5,
    /// Locked-memory limit too small for the registered buffers.
    Memlock = 6,
    /// Setup did not finish within [`SETUP_TIMEOUT`].
    SetupTimedOut = 7,
    /// Setup probe verification failed.
    ProbeFailed = 8,
    /// A queue pair reported an error completion.
    QueuePairError = 9,
    /// The device context reported a fatal asynchronous event.
    AsyncEvent = 10,
    /// A fragment or credit count failed validation.
    CheckFailed = 11,
    /// A sealed fragment failed authentication.
    SealFailed = 12,
    /// Credits failed to move for [`CREDIT_STALL_TIMEOUT`] while data waited.
    CreditStall = 13,
    /// Either peer TCP connection closed.
    TcpClosed = 14,
    /// The underlying TLS key generation changed or disappeared.
    KeysChanged = 15,
    /// The peer declined the session with `No`.
    PeerSaidNo = 16,
    /// The peer's `Down` did not arrive within [`HANDOVER_BOUND`].
    LostInHandOver = 17,
    /// Fork protection initialization failed.
    ForkSupportRefused = 18,
    /// One side required sealing and the other could not seal.
    CannotSeal = 19,
    /// A fragment's sealed flag disagreed with the session's fixed mode.
    SealingMismatch = 20,
    /// A probe arrived without the `Accept`'s nonce.
    ProbeMissingAcceptNonce = 21,
    /// An `Accept` named a session this node did not offer.
    AcceptUnknownSession = 22,
    /// Smallest election timeout is too short for RDMA failure detection.
    ElectionTimeoutTooShort = 23,
    /// A fresh `Offer` replaced an active or in-progress session.
    NewOffer = 24,
    /// A panic on the RDMA poller ended every session on the node.
    Panic = 25,
    /// The setup guard found RDMA slower than TCP at p50 or p90.
    SlowerThanTcp = 26,
    /// Posting a work request failed.
    PostFailed = 27,
    /// Destroying a queue pair failed; the peer stays on TCP for process life.
    DestroyFailed = 28,
    /// The links stopped cleanly.
    Stopped = 29,
    /// The peer left the group's membership list.
    MembershipRemoved = 30,
    /// The peer ended the session with `Down`.
    PeerDown = 31,
    /// The peer answered `Down` with the unknown-session flag after restarting.
    PeerRestarted = 32,
    /// A partition message arrived over TCP while that lane's RDMA gate was open.
    TcpMessageWhileOpen = 33,
}

impl Cause {
    /// Total number of [`Cause`] variants.
    pub const COUNT: usize = 34;

    /// Dense array index for counter tables.
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Maps a peer's [`NoReason`] into the corresponding [`Cause`].
    #[inline]
    pub const fn from_no_reason(reason: NoReason) -> Self {
        match reason {
            NoReason::CannotSeal => Self::CannotSeal,
            NoReason::SlowerThanTcp => Self::SlowerThanTcp,
            NoReason::Timer => Self::ElectionTimeoutTooShort,
            _ => Self::PeerSaidNo,
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::LibraryMissing => "library missing",
            Self::SymbolMissing => "symbol missing",
            Self::LayoutCheckFailed => "layout check failed",
            Self::NoDevice => "no device",
            Self::SoftwareDeviceOnly => "software device only",
            Self::NotOnThisNetwork => "not on this network",
            Self::Memlock => "memlock limit too low",
            Self::SetupTimedOut => "setup timed out",
            Self::ProbeFailed => "probe failed",
            Self::QueuePairError => "queue pair error",
            Self::AsyncEvent => "async event",
            Self::CheckFailed => "check failed",
            Self::SealFailed => "seal failed",
            Self::CreditStall => "credit stall",
            Self::TcpClosed => "TCP closed",
            Self::KeysChanged => "keys changed",
            Self::PeerSaidNo => "peer said no",
            Self::LostInHandOver => "lost in hand-over",
            Self::ForkSupportRefused => "fork support refused",
            Self::CannotSeal => "cannot seal",
            Self::SealingMismatch => "sealing differs from session",
            Self::ProbeMissingAcceptNonce => "probe missing Accept nonce",
            Self::AcceptUnknownSession => "Accept for unknown session",
            Self::ElectionTimeoutTooShort => "election timeout too short",
            Self::NewOffer => "new Offer",
            Self::Panic => "panic",
            Self::SlowerThanTcp => "slower than TCP",
            Self::PostFailed => "post failed",
            Self::DestroyFailed => "destroy failed",
            Self::Stopped => "stopped",
            Self::MembershipRemoved => "membership removed",
            Self::PeerDown => "peer sent Down",
            Self::PeerRestarted => "peer restarted",
            Self::TcpMessageWhileOpen => "TCP message arrived with RDMA gate open",
        };
        f.write_str(text)
    }
}

/// Snapshot of RDMA layer counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdmaCounters {
    /// Peers currently carrying traffic over RDMA.
    pub rdma_peers: u64,
    /// Messages posted over RDMA.
    pub rdma_sent: u64,
    /// Messages delivered over RDMA.
    pub rdma_received: u64,
    /// Lane switches from TCP to RDMA.
    pub rdma_switches: u64,
    /// Session fallbacks from RDMA to TCP.
    pub rdma_fallbacks: u64,
    /// Messages placed in TCP resend blocks after a fallback.
    pub rdma_resent: u64,
    /// Unconfirmed messages dropped when a hand-over timed out or peer restarted.
    pub rdma_lost: u64,
    /// Peers unable to run RDMA while configured in `on` mode.
    pub rdma_required_unmet: u64,
    /// Stale completions dropped by the buffer owner.
    pub stale_completions: u64,
    /// Receive buffers still posted when their pair was destroyed.
    pub past_bound_recv: u64,
    /// Send buffers still posted when their pair was destroyed.
    pub past_bound_send: u64,
    /// Failed send or receive posts.
    pub post_failed: u64,
    /// Failed transitions of a queue pair to the error state.
    pub drain_failed: u64,
    /// Failed drain marker posts.
    pub marker_post_failed: u64,
    /// Failed queue pair destroys.
    pub destroy_failed: u64,
    /// Failed memory region deregistrations.
    pub dereg_failed: u64,
    /// Buffers or verbs objects kept out of use after a destroy failure.
    pub held_out: u64,
    /// `Switch` frames ignored because the session was closed or not current.
    pub stale_switches: u64,
    /// Switch requests dropped by the sender because the session moved past `Up`.
    pub dropped_switches: u64,
    /// `Down` frames ignored because the hand-over had already timed out.
    pub late_downs: u64,
    /// Kind-5 frames skipped due to an unrecognized sub-kind byte.
    pub unknown_sub_kinds: u64,
    /// Poller panics caught by the top-level unwind guard.
    pub panics: u64,
    /// `Accept` frames ignored because they named no offered session.
    pub accept_unknown_session: u64,
    /// Probes rejected because their `Accept` nonce or identity did not match.
    pub probe_missing_nonce: u64,
    /// Active or pending sessions ended due to a new `Offer` identity.
    pub new_offers: u64,
    /// Messages dropped because their encoded version differed from the active link.
    pub stale_versions: u64,
    /// Messages dropped because a class queue reached its bound.
    pub dropped_queue_full: u64,
    /// Per-cause event counts indexed by [`Cause::index`].
    pub by_cause: [u64; Cause::COUNT],
}

impl Default for RdmaCounters {
    fn default() -> Self {
        Self {
            rdma_peers: 0,
            rdma_sent: 0,
            rdma_received: 0,
            rdma_switches: 0,
            rdma_fallbacks: 0,
            rdma_resent: 0,
            rdma_lost: 0,
            rdma_required_unmet: 0,
            stale_completions: 0,
            past_bound_recv: 0,
            past_bound_send: 0,
            post_failed: 0,
            drain_failed: 0,
            marker_post_failed: 0,
            destroy_failed: 0,
            dereg_failed: 0,
            held_out: 0,
            stale_switches: 0,
            dropped_switches: 0,
            late_downs: 0,
            unknown_sub_kinds: 0,
            panics: 0,
            accept_unknown_session: 0,
            probe_missing_nonce: 0,
            new_offers: 0,
            stale_versions: 0,
            dropped_queue_full: 0,
            by_cause: [0; Cause::COUNT],
        }
    }
}

impl RdmaCounters {
    /// Increments the counter for `cause`.
    #[inline]
    pub fn note_cause(&mut self, cause: Cause) {
        self.by_cause[cause.index()] = self.by_cause[cause.index()].saturating_add(1);
    }

    /// Reads the recorded count for `cause`.
    #[inline]
    pub const fn cause_count(&self, cause: Cause) -> u64 {
        self.by_cause[cause.index()]
    }

    /// Copies buffer-owner drain and posting counters into this snapshot.
    pub fn apply_buffer_stats(&mut self, stats: zr_io::rdma::buffers::Stats) {
        self.stale_completions = stats.stale_completions;
        self.post_failed = stats.post_failed;
        self.drain_failed = stats.drain_failed;
        self.marker_post_failed = stats.marker_post_failed;
        self.past_bound_recv = stats.past_bound_recv;
        self.past_bound_send = stats.past_bound_send;
        self.destroy_failed = stats.destroy_failed;
        self.dereg_failed = stats.dereg_failed;
        self.held_out = stats.held_out;
    }
}

/// Status snapshot for one peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStats {
    /// Peer replica number.
    pub peer: u16,
    /// Current RDMA state.
    pub state: PeerState,
    /// Last recorded human-readable reason the peer is not on RDMA.
    pub last_reason: Option<String>,
    /// Last recorded cause.
    pub last_cause: Option<Cause>,
    /// Latest latency guard measurement, if run.
    pub guard: Option<GuardMeasurement>,
}

/// Node-wide RDMA status snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RdmaStats {
    /// Reason RDMA is unavailable across the node, if any.
    pub unavailable: Option<String>,
    /// Per-peer state and latest reason.
    pub peers: Vec<PeerStats>,
    /// Aggregate counters.
    pub counters: RdmaCounters,
}

/// Computes the local sealing declaration from link security properties.
#[inline]
pub const fn local_sealing(tls: bool, trusted_fabric: bool, has_keys: bool) -> Sealing {
    if !tls {
        Sealing::Unable
    } else if !trusted_fabric {
        Sealing::Required
    } else if has_keys {
        Sealing::Able
    } else {
        Sealing::Unable
    }
}

/// Returns the worst-case transport retry-exceeded time in nanoseconds for
/// queue pair timer code `code` (`5 * 4 * 4.096 us * 2^code`).
#[inline]
pub const fn timeout_worst_case_ns(code: u8) -> u128 {
    let shift = if code > MAX_TIMEOUT_CODE {
        MAX_TIMEOUT_CODE
    } else {
        code
    };
    (RETRY_TRIES * TIMER_WORST_CASE_FACTOR * TIMER_BASE_NS) << shift
}

/// Chooses the largest InfiniBand transport timer code (`>= 8`) whose worst-case
/// detection time plus [`HANDOVER_BOUND`] (100 ms) stays strictly below half of
/// `smallest_election_timeout`.
///
/// Returns `Err` when `smallest_election_timeout` is too short (below roughly
/// 242 ms).
pub const fn choose_timeout(smallest_election_timeout: Duration) -> Result<u8, &'static str> {
    let half_ns = smallest_election_timeout.as_nanos() / 2;
    let handover_ns = HANDOVER_BOUND.as_nanos();
    let mut code = MAX_TIMEOUT_CODE;
    while code >= MIN_TIMEOUT_CODE {
        let total = timeout_worst_case_ns(code).saturating_add(handover_ns);
        if total < half_ns {
            return Ok(code);
        }
        code -= 1;
    }
    Err("election timeout too short for RDMA's failure detection")
}

/// Exponential per-peer retry backoff: starts at 1 s, doubles to 300 s, resets
/// after 60 s of continuous session uptime or upon TCP reconnection, and jumps
/// directly to 300 s when the peer reports its mode is `off`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    next_wait: Duration,
    wait_until: Option<Instant>,
}

impl Backoff {
    /// Creates a fresh backoff ready to attempt immediately.
    #[inline]
    pub const fn new() -> Self {
        Self {
            next_wait: BACKOFF_INITIAL,
            wait_until: None,
        }
    }

    /// Returns whether a new attempt may begin at `now`.
    #[inline]
    pub fn ready(&self, now: Instant) -> bool {
        self.wait_until.is_none_or(|until| now >= until)
    }

    /// Earliest instant at which the peer may be retried, if currently waiting.
    #[inline]
    pub const fn next_try(&self) -> Option<Instant> {
        self.wait_until
    }

    /// Duration that the next failure will wait before doubling.
    #[inline]
    pub const fn current_wait(&self) -> Duration {
        self.next_wait
    }

    /// Records a failure or refusal at `now`, returning the scheduled wait.
    pub fn on_failure(&mut self, now: Instant) -> Duration {
        let wait = self.next_wait;
        self.wait_until = Some(now.checked_add(wait).unwrap_or(now));
        let doubled = wait.saturating_mul(2);
        self.next_wait = if doubled > BACKOFF_MAX {
            BACKOFF_MAX
        } else {
            doubled
        };
        wait
    }

    /// Records that the peer refused with `NoReason::Off`, waiting the full
    /// [`BACKOFF_MAX`] immediately.
    pub fn on_peer_off(&mut self, now: Instant) -> Duration {
        self.next_wait = BACKOFF_MAX;
        self.wait_until = Some(now.checked_add(BACKOFF_MAX).unwrap_or(now));
        BACKOFF_MAX
    }

    /// Resets the backoff step to [`BACKOFF_INITIAL`] when a session lasted at
    /// least [`BACKOFF_RESET_UPTIME`].
    pub fn on_session_uptime(&mut self, uptime: Duration) {
        if uptime >= BACKOFF_RESET_UPTIME {
            self.next_wait = BACKOFF_INITIAL;
        }
    }

    /// Resets the backoff step and clears any active wait when either TCP
    /// connection to the peer is established again.
    pub fn on_tcp_reconnect(&mut self) {
        self.next_wait = BACKOFF_INITIAL;
        self.wait_until = None;
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Usable RDMA device and port chosen for a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedDevice {
    /// Device name.
    pub name: String,
    /// Active 1-based port number.
    pub port: u8,
    /// Link layer reported by the port.
    pub link_layer: LinkLayer,
    /// Active MTU code reported by the port.
    pub active_mtu: u32,
    /// Port local identifier (InfiniBand).
    pub lid: u16,
    /// Matched GID entry when a local interface and address were supplied.
    pub gid: Option<Gid>,
    /// Whether the device is classified as a software device.
    pub software: bool,
}

/// Why no RDMA device was selected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRejected {
    /// Structured rejection cause.
    pub cause: Cause,
    /// Human-readable reason string.
    pub reason: String,
}

/// Selects a usable RDMA device matching `cfg` and optional local TCP
/// connection interface/address, preferring hardware devices over software
/// devices when both are present.
pub fn select_device<V: Verbs>(
    verbs: &V,
    sysfs: &Sysfs,
    cfg: RdmaConfig,
    peer: Option<u16>,
    local_iface: Option<&Interface>,
    local_addr: Option<IpAddr>,
) -> Result<SelectedDevice, DeviceRejected> {
    if cfg.mode == RdmaMode::Off {
        return Err(DeviceRejected {
            cause: Cause::NoDevice,
            reason: "RDMA is turned off".to_owned(),
        });
    }
    let names = verbs.device_names().map_err(|err| match err {
        Refused::Unavailable(why) => DeviceRejected {
            cause: Cause::LibraryMissing,
            reason: why.to_string(),
        },
        other => DeviceRejected {
            cause: Cause::NoDevice,
            reason: other.to_string(),
        },
    })?;
    if names.is_empty() {
        return Err(DeviceRejected {
            cause: Cause::NoDevice,
            reason: "no RDMA device found".to_owned(),
        });
    }

    let allow_software = cfg.software || cfg.mode == RdmaMode::On;
    let mut software_candidate: Option<SelectedDevice> = None;
    let mut rejected_software_name: Option<String> = None;
    let mut saw_active_port = false;

    for name in names {
        let Ok(ctx) = verbs.open(&name) else {
            continue;
        };
        let facts = verbs.query_device(&ctx);
        let Ok(facts) = facts else {
            let _ = verbs.close(ctx);
            continue;
        };
        if facts.iwarp {
            let _ = verbs.close(ctx);
            continue;
        }
        let is_sw = software_signs(sysfs, &name, facts.vendor_id).is_software();
        for port in 1..=facts.ports {
            let Ok(pf) = verbs.query_port(&ctx, port) else {
                continue;
            };
            if !pf.active() {
                continue;
            }
            saw_active_port = true;
            let gid = match (local_iface, local_addr) {
                (Some(iface), Some(addr)) => {
                    let Ok(gids) = verbs.gids(&ctx, port) else {
                        continue;
                    };
                    let Some(chosen) = choose_gid(&gids, pf.link_layer, iface, addr, sysfs) else {
                        continue;
                    };
                    Some(chosen)
                }
                _ => None,
            };
            let candidate = SelectedDevice {
                name: name.clone(),
                port,
                link_layer: pf.link_layer,
                active_mtu: pf.active_mtu,
                lid: pf.lid,
                gid,
                software: is_sw,
            };
            if !is_sw {
                let _ = verbs.close(ctx);
                return Ok(candidate);
            }
            if allow_software && software_candidate.is_none() {
                software_candidate = Some(candidate);
            } else if !allow_software && rejected_software_name.is_none() {
                rejected_software_name = Some(name.clone());
            }
        }
        let _ = verbs.close(ctx);
    }

    if let Some(chosen) = software_candidate {
        return Ok(chosen);
    }
    if let Some(name) = rejected_software_name {
        return Err(DeviceRejected {
            cause: Cause::SoftwareDeviceOnly,
            reason: format!(
                "software device {name} found and not used: it runs over the same network card as \
                 TCP and adds work. Set rdma.software to use it."
            ),
        });
    }
    if saw_active_port && let Some(addr) = local_addr {
        let who = peer.map_or_else(|| "peer".to_owned(), |id| format!("peer {id}"));
        return Err(DeviceRejected {
            cause: Cause::NotOnThisNetwork,
            reason: format!("no RDMA device on the network of {who} (local address {addr})"),
        });
    }
    Err(DeviceRejected {
        cause: Cause::NoDevice,
        reason: "no active InfiniBand or RoCE RDMA port found".to_owned(),
    })
}

/// Result of comparing RDMA and TCP round-trip latency during session setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardMeasurement {
    /// RDMA median round-trip time, in nanoseconds.
    pub rdma_p50_ns: u64,
    /// TCP median round-trip time, in nanoseconds.
    pub tcp_p50_ns: u64,
    /// RDMA 90th-percentile round-trip time, in nanoseconds.
    pub rdma_p90_ns: u64,
    /// TCP 90th-percentile round-trip time, in nanoseconds.
    pub tcp_p90_ns: u64,
    /// Whether the guard re-measured once after the first pass exceeded TCP.
    pub retried: bool,
    /// True when RDMA was at or below TCP at both p50 and p90.
    pub passed: bool,
}

impl GuardMeasurement {
    /// Formats the rejection reason for `peer` in microseconds.
    pub fn slower_reason(&self, peer: u16) -> String {
        format!(
            "slower than TCP with peer {peer}: p50 {} against {} µs, p90 {} against {} µs",
            self.rdma_p50_ns / 1_000,
            self.tcp_p50_ns / 1_000,
            self.rdma_p90_ns / 1_000,
            self.tcp_p90_ns / 1_000,
        )
    }
}

/// Computes the nearest-rank percentile `num / den` from an already-sorted
/// slice of nanosecond samples using integer arithmetic only.
pub fn percentile_sorted(sorted: &[u64], num: usize, den: usize) -> u64 {
    if sorted.is_empty() || den == 0 {
        return 0;
    }
    let rank = sorted.len().saturating_mul(num).div_ceil(den);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Evaluates the setup latency guard over `first_rdma` and `first_tcp`
/// (sorting each in place). If RDMA exceeds TCP at p50 or p90 and `retry` is
/// supplied, evaluates `retry` once more and returns that second measurement.
pub fn evaluate_guard(
    first_rdma: &mut [u64],
    first_tcp: &mut [u64],
    retry: Option<(&mut [u64], &mut [u64])>,
) -> GuardMeasurement {
    let first = measure_once(first_rdma, first_tcp, false);
    if first.passed {
        return first;
    }
    match retry {
        Some((rdma_retry, tcp_retry)) => measure_once(rdma_retry, tcp_retry, true),
        None => first,
    }
}

fn measure_once(rdma: &mut [u64], tcp: &mut [u64], retried: bool) -> GuardMeasurement {
    rdma.sort_unstable();
    tcp.sort_unstable();
    let rdma_p50_ns = percentile_sorted(rdma, 50, 100);
    let tcp_p50_ns = percentile_sorted(tcp, 50, 100);
    let rdma_p90_ns = percentile_sorted(rdma, 90, 100);
    let tcp_p90_ns = percentile_sorted(tcp, 90, 100);
    let passed = rdma_p50_ns <= tcp_p50_ns && rdma_p90_ns <= tcp_p90_ns;
    GuardMeasurement {
        rdma_p50_ns,
        tcp_p50_ns,
        rdma_p90_ns,
        tcp_p90_ns,
        retried,
        passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_timer_follows_the_smallest_election_timeout() {
        assert_eq!(choose_timeout(Duration::from_millis(500)), Ok(10));
        assert_eq!(choose_timeout(Duration::from_millis(600)), Ok(11));
        assert_eq!(choose_timeout(Duration::from_millis(250)), Ok(8));
        assert!(choose_timeout(Duration::from_millis(241)).is_err());
        assert!(choose_timeout(Duration::from_millis(100)).is_err());
    }

    #[test]
    fn backoff_doubles_to_300s_resets_after_60s_and_on_reconnect() {
        let t0 = Instant::now();
        let mut b = Backoff::new();
        assert!(b.ready(t0));
        let expected = [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300];
        let mut now = t0;
        for secs in expected {
            let wait = b.on_failure(now);
            assert_eq!(wait, Duration::from_secs(secs));
            assert!(!b.ready(now + wait - Duration::from_millis(1)));
            assert!(b.ready(now + wait));
            now += wait;
        }
        // Short uptime does not reset backoff.
        b.on_session_uptime(Duration::from_secs(59));
        assert_eq!(b.current_wait(), BACKOFF_MAX);
        // 60 s uptime resets to 1 s.
        b.on_session_uptime(Duration::from_secs(60));
        assert_eq!(b.current_wait(), BACKOFF_INITIAL);

        // Peer reporting mode off jumps straight to 300 s.
        assert_eq!(b.on_peer_off(now), BACKOFF_MAX);
        assert!(!b.ready(now + Duration::from_secs(299)));
        // TCP reconnect clears the wait and resets to 1 s.
        b.on_tcp_reconnect();
        assert!(b.ready(now));
        assert_eq!(b.current_wait(), BACKOFF_INITIAL);
    }

    #[test]
    fn guard_evaluates_p50_and_p90_and_retries_once() {
        let mut fast = [5_000u64; GUARD_SAMPLES];
        let mut tcp = [20_000u64; GUARD_SAMPLES];
        let g = evaluate_guard(&mut fast, &mut tcp, None);
        assert!(g.passed && !g.retried);

        // First run fails at p90 (noisy tail), retry passes.
        let mut noisy = [5_000u64; GUARD_SAMPLES];
        for slot in &mut noisy[110..] {
            *slot = 50_000;
        }
        let mut retry_rdma = [6_000u64; GUARD_SAMPLES];
        let mut retry_tcp = [20_000u64; GUARD_SAMPLES];
        let g = evaluate_guard(
            &mut noisy,
            &mut tcp,
            Some((&mut retry_rdma, &mut retry_tcp)),
        );
        assert!(g.passed && g.retried);

        // Both runs slower at p50 -> rejected with microsecond message.
        let mut slow1 = [30_000u64; GUARD_SAMPLES];
        let mut slow2 = [31_000u64; GUARD_SAMPLES];
        let mut tcp2 = [20_000u64; GUARD_SAMPLES];
        let g = evaluate_guard(&mut slow1, &mut tcp, Some((&mut slow2, &mut tcp2)));
        assert!(!g.passed && g.retried);
        let msg = g.slower_reason(2);
        assert!(msg.contains("slower than TCP with peer 2"), "{msg}");
        assert!(msg.contains("31 against 20"), "{msg}");
    }

    #[test]
    fn local_sealing_follows_link_security_rules() {
        assert_eq!(local_sealing(false, false, false), Sealing::Unable);
        assert_eq!(local_sealing(false, true, true), Sealing::Unable);
        assert_eq!(local_sealing(true, false, true), Sealing::Required);
        assert_eq!(local_sealing(true, false, false), Sealing::Required);
        assert_eq!(local_sealing(true, true, true), Sealing::Able);
        assert_eq!(local_sealing(true, true, false), Sealing::Unable);
    }
}
