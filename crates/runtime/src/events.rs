//! Structured operational event sink and non-blocking log writer.
//!
//! Operational events record cold-path state transitions across the runtime and
//! server — view, role, and epoch changes, membership outcomes and refusals,
//! peer link and client TLS activity, damaged and repaired consensus batches,
//! scrub/blob/archive faults, component stops and stalls, storage watermarks,
//! checkpoint stream transfers, and admin actions.
//!
//! # Hot-path overhead
//!
//! Call sites only fire on already-cold transition branches and check
//! [`EventSinkHandle::is_enabled`] (a single `Option` check) or
//! [`EventSink::enabled`] before building event payloads. With no sink or with
//! [`NoopEventSink`], zero formatting, allocation, or I/O occurs.
//!
//! # Non-blocking output
//!
//! [`LogEventSink`] formats lines off the hot path into a bounded
//! [`zr_base::mpsc`] queue drained by an unpinned `zr-log` background thread,
//! so slow `stderr` pipes or stalled disks never block partition or edge
//! threads. Network-triggerable refusals ([`EventKind::PeerLinkRefused`],
//! [`EventKind::ClientTlsRefused`], and unauthorized
//! [`EventKind::AdminAction`] events) are rate-limited per second with a
//! lock-free token bucket that carries `suppressed=N` onto the next emitted
//! line in a later window (or onto the shutdown summary line).
//!
//! # Redaction (D440)
//!
//! Event types intentionally omit fields for secrets (`BlobSecret`,
//! `AdminToken`, bearer tokens, signing keys, TLS private keys, and raw
//! capability `BlobId` digests). Helpers such as [`redact_secret`],
//! [`redact_bearer_principal`], [`redact_blob_kind`], and [`BlobSummary`]
//! enforce D440 at call sites, and [`LogEventSink`] additionally sanitizes
//! `Authorization: Bearer ...`, `Bearer ...`, and secret-bearing `key=value`
//! fragments before encoding output.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle, Thread};
use std::time::{SystemTime, UNIX_EPOCH};

use zr_base::mpsc::{self, Receiver, Sender};

/// Bounded queue depth used by [`LogEventSink`].
pub const DEFAULT_LOG_QUEUE_CAPACITY: usize = 1_024;

/// Maximum network-triggerable refusal events emitted per UTC second by
/// [`LogEventSink`].
pub const REFUSAL_RATE_LIMIT_PER_SEC: u64 = 64;

/// Placeholder emitted in place of redacted credentials or secret material.
pub const REDACTED: &str = "[REDACTED]";

/// Nanoseconds in one second.
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Bits allocated to the per-second admitted counter inside
/// [`RefusalRateLimiter::bucket`]. The remaining high 40 bits hold the Unix
/// epoch second (sufficient past year 36,000; `u64` epoch nanoseconds end in
/// year 2554).
const BUCKET_COUNT_BITS: u32 = 24;
const BUCKET_COUNT_MASK: u64 = (1u64 << BUCKET_COUNT_BITS) - 1;

/// Severity of an [`OperationalEvent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventLevel {
    /// Normal operational transition (view change, link up, reload succeeded).
    Info,
    /// Recoverable anomaly, refusal, stall, or repaired damage.
    Warn,
    /// Unrecoverable component stop, un-repaired corruption, or fault.
    Error,
}

impl EventLevel {
    /// Returns the uppercase level name emitted in structured logs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            EventLevel::Info => "INFO",
            EventLevel::Warn => "WARN",
            EventLevel::Error => "ERROR",
        }
    }
}

impl fmt::Display for EventLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Borrowed, allocation-free structured operational event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OperationalEvent<'a> {
    /// Wall-clock time in nanoseconds since the Unix epoch. When `0`,
    /// [`LogEventSink`] substitutes the current wall-clock time on emit.
    pub timestamp_ns: u64,
    /// Event severity.
    pub level: EventLevel,
    /// Local node identifier when running in a replicated group or cluster.
    pub node_id: Option<u64>,
    /// Partition identifier when the event belongs to one partition.
    pub partition: Option<u32>,
    /// Specific operational transition and borrowed payload fields.
    pub kind: EventKind<'a>,
}

impl<'a> OperationalEvent<'a> {
    /// Creates an event stamped with the current Unix epoch time in
    /// nanoseconds.
    pub fn now(
        level: EventLevel,
        node_id: Option<u64>,
        partition: Option<u32>,
        kind: EventKind<'a>,
    ) -> Self {
        Self {
            timestamp_ns: current_timestamp_ns(),
            level,
            node_id,
            partition,
            kind,
        }
    }

    /// Creates an event with an explicit Unix epoch timestamp in nanoseconds.
    #[inline]
    pub const fn with_timestamp(
        timestamp_ns: u64,
        level: EventLevel,
        node_id: Option<u64>,
        partition: Option<u32>,
        kind: EventKind<'a>,
    ) -> Self {
        Self {
            timestamp_ns,
            level,
            node_id,
            partition,
            kind,
        }
    }
}

/// Borrowed payload describing one operational event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventKind<'a> {
    // --- Consensus, view, role, and epoch transitions ---
    /// Consensus view changed for a partition.
    ViewChanged {
        /// Current membership epoch.
        epoch: u32,
        /// Previous view number.
        old_view: u64,
        /// New view number.
        new_view: u64,
        /// Current replica role name (for example `"primary"` or `"backup"`).
        role: &'a str,
        /// Current known leader node ID, if any.
        leader: Option<u64>,
    },
    /// Replica or partition role changed.
    RoleChanged {
        /// Current membership epoch.
        epoch: u32,
        /// Current view number.
        view: u64,
        /// Previous role name.
        old_role: &'a str,
        /// New role name.
        new_role: &'a str,
        /// Current known leader node ID, if any.
        leader: Option<u64>,
    },
    /// Membership epoch or durable epoch advanced for a partition.
    EpochChanged {
        /// Previous membership epoch.
        old_epoch: u32,
        /// New membership epoch.
        new_epoch: u32,
        /// Highest durable membership epoch on this node.
        durable_epoch: u32,
        /// Current view number.
        view: u64,
        /// Current role name.
        role: &'a str,
        /// Current known leader node ID, if any.
        leader: Option<u64>,
    },
    /// Primary stepped down voluntarily or after losing quorum/disk health.
    PrimarySteppedDown {
        /// View number in which the step-down occurred.
        view: u64,
        /// Reason code such as `"quorum_lost"` or `"disk_stalled"`.
        reason: &'a str,
    },
    /// Replica installed a consensus snapshot received from a peer.
    SnapshotInstalled {
        /// Snapshot LSN installed on this replica.
        lsn: u64,
    },
    /// Consensus log beside the superblock was distrusted at open.
    DistrustedLogAtOpen,
    /// Unexpected replication protocol anomaly was observed.
    ProtocolAnomaly {
        /// Static or concise call-site identifier.
        site: &'a str,
    },

    // --- Membership changes ---
    /// Membership change proposal accepted or refused, or autonomous
    /// retirement/learner-drop completed.
    MembershipChange {
        /// Action name such as `"add_learner"`, `"promote"`, `"remove"`,
        /// `"move"`, `"addresses"`, `"retire"`, `"drop_learner"`, or
        /// `"forget"`.
        action: &'a str,
        /// Target node ID, when applicable.
        target_node: Option<u64>,
        /// Resulting or proposed epoch, when known.
        epoch: Option<u32>,
        /// `true` when accepted/completed, `false` when refused.
        accepted: bool,
        /// Concise outcome or refusal detail.
        detail: &'a str,
    },

    // --- Peer links and client TLS ---
    /// Authenticated or plain peer link was established.
    PeerLinkEstablished {
        /// Remote peer socket address, when available.
        addr: Option<SocketAddr>,
        /// Authenticated or announced peer node ID.
        peer: u64,
        /// `true` for inbound accepted links, `false` for outbound dials.
        inbound: bool,
        /// `true` when protected by mutual TLS.
        tls: bool,
    },
    /// An established peer link closed or was dropped.
    PeerLinkDropped {
        /// Remote peer socket address, when available.
        addr: Option<SocketAddr>,
        /// Peer node ID.
        peer: u64,
        /// Reason the link ended.
        reason: &'a str,
    },
    /// Peer link connection, handshake, or mTLS identity check was refused.
    ///
    /// Rate-limited by [`LogEventSink`] (`64/s`).
    PeerLinkRefused {
        /// Remote socket address, when known.
        addr: Option<SocketAddr>,
        /// Claimed or certificate peer node ID, when known.
        peer: Option<u64>,
        /// Refusal reason.
        reason: &'a str,
    },
    /// Client TLS or mTLS handshake was refused on a listener.
    ///
    /// Rate-limited by [`LogEventSink`] (`64/s`).
    ClientTlsRefused {
        /// Local listener socket address.
        listener: SocketAddr,
        /// Listener protocol name (for example `"https"`, `"h3"`, `"smtps"`).
        protocol: &'a str,
        /// Client peer socket address.
        peer: SocketAddr,
        /// Refusal reason.
        reason: &'a str,
    },

    // --- Batch damage, repair, scrub, blob, and archive faults ---
    /// Consensus log batch was found damaged locally.
    BatchDamaged {
        /// First LSN in the damaged batch.
        first_lsn: u64,
        /// Last LSN in the damaged batch.
        last_lsn: u64,
        /// Corruption or verification reason.
        reason: &'a str,
    },
    /// Damaged consensus log batch was repaired in place from a peer.
    BatchRepaired {
        /// First LSN in the repaired batch.
        first_lsn: u64,
        /// Last LSN in the repaired batch.
        last_lsn: u64,
        /// Batch view number.
        view: u64,
        /// Peer node ID supplying the intact batch, when known.
        from_peer: Option<u64>,
    },
    /// Background scrub or open-time check detected storage damage.
    StorageDamageDetected {
        /// Store name such as `"wal"`, `"state"`, `"blob"`, or `"archive"`.
        store: &'a str,
        /// Byte offset or record position associated with the damage.
        offset: u64,
        /// Corruption reason.
        reason: &'a str,
    },
    /// Corrupt local blob was quarantined for peer repair (D440-safe: never
    /// carries raw capability digests or secrets).
    BlobQuarantined {
        /// Blob naming kind (`"keyed"` or `"named"`).
        kind: &'a str,
        /// Quarantine reason.
        reason: &'a str,
    },
    /// Missing blob reference count recorded during pinning (D440-safe: never
    /// carries raw capability digests).
    BlobMissing {
        /// Number of missing blob references observed in this notice.
        count: u64,
        /// Log sequence number where the reference was pinned, when known.
        lsn: Option<u64>,
    },
    /// Archive write, scrub, fetch, or repair encountered a fault.
    ArchiveFault {
        /// Archive stage such as `"write"`, `"scrub"`, `"fetch"`, or `"repair"`.
        stage: &'a str,
        /// Fault reason.
        reason: &'a str,
    },

    // --- Component stops, stalls, and watermarks ---
    /// A runtime or server component stopped or failed.
    ComponentStopped {
        /// Component name such as `"partition"`, `"replica"`, `"standby"`,
        /// `"boot_isolated"`, `"follower"`, `"loader"`, `"blob_worker"`,
        /// `"state_disk"`, `"archive_follower"`, `"sweep"`, `"edge"`, or
        /// `"resident"`.
        component: &'a str,
        /// Optional worker, edge, or slot identifier.
        id: Option<u32>,
        /// Stop or failure reason.
        reason: &'a str,
    },
    /// A projection view failed rebuild or apply and was taken out of service.
    ViewOutOfService {
        /// View name.
        view: &'a str,
        /// Failure reason.
        reason: &'a str,
    },
    /// A partition entered or recovered from a stall.
    PartitionStall {
        /// `true` when entering stall, `false` when recovered.
        stalled: bool,
        /// Elapsed wait duration in milliseconds.
        waited_ms: u64,
    },
    /// Storage watermark level transitioned.
    StorageWatermarkChanged {
        /// Previous watermark level name.
        old_level: &'a str,
        /// New watermark level name.
        new_level: &'a str,
        /// Current usage percentage (`0..=100`).
        usage_pct: u8,
        /// Current used bytes.
        used_bytes: u64,
        /// Total capacity bytes.
        total_bytes: u64,
    },
    /// An edge UDP socket started failing reads or recovered.
    EdgeUdpReadError {
        /// Edge thread index.
        edge: usize,
        /// Bound UDP socket address.
        addr: SocketAddr,
        /// `true` when failing, `false` when recovered.
        failing: bool,
        /// Error or recovery reason.
        reason: &'a str,
    },

    // --- Checkpoint stream transfers ---
    /// A disk state-store checkpoint stream transfer started.
    CheckpointTransferStarted {
        /// Transfer identifier.
        transfer_id: u64,
        /// Direction (`"send"` or `"receive"`).
        direction: &'a str,
        /// Remote peer node ID, when known.
        peer: Option<u64>,
        /// Target checkpoint LSN.
        target_lsn: u64,
        /// Transfer mode (`"now"` or `"when_able"`).
        mode: &'a str,
    },
    /// A disk state-store checkpoint stream transfer completed.
    CheckpointTransferCompleted {
        /// Transfer identifier.
        transfer_id: u64,
        /// Direction (`"send"` or `"receive"`).
        direction: &'a str,
        /// Remote peer node ID, when known.
        peer: Option<u64>,
        /// Target checkpoint LSN.
        target_lsn: u64,
        /// Total bytes transferred.
        bytes: u64,
        /// Total duration in milliseconds.
        duration_ms: u64,
    },
    /// A disk state-store checkpoint stream transfer failed or aborted.
    CheckpointTransferFailed {
        /// Transfer identifier.
        transfer_id: u64,
        /// Direction (`"send"` or `"receive"`).
        direction: &'a str,
        /// Remote peer node ID, when known.
        peer: Option<u64>,
        /// Target checkpoint LSN.
        target_lsn: u64,
        /// Failure reason.
        reason: &'a str,
    },

    // --- Administrative actions and refusals ---
    /// An HTTP or local administrative action succeeded or was refused.
    ///
    /// Unauthorized refusals (`!accepted` with status `401`/`403` or action
    /// `"unauthorized"`) are rate-limited by [`LogEventSink`] (`64/s`).
    AdminAction {
        /// Caller identity (mTLS SAN, `"bearer"`, or `"local_api"` — never a
        /// raw token or secret).
        principal: &'a str,
        /// Remote socket address, when invoked over HTTP.
        peer: Option<SocketAddr>,
        /// Action name such as `"reload_tls"`, `"rotate_token_keys"`,
        /// `"revoke_token"`, or `"unauthorized"`.
        action: &'a str,
        /// `true` when accepted, `false` when refused.
        accepted: bool,
        /// HTTP-style status code (`200`, `401`, `403`, `409`, `500`, etc.).
        status: u16,
        /// Concise outcome detail (never raw keys or tokens).
        detail: &'a str,
    },
}

impl EventKind<'_> {
    /// Returns the stable `snake_case` event name emitted in structured logs.
    pub const fn event_name(&self) -> &'static str {
        match self {
            EventKind::ViewChanged { .. } => "view_changed",
            EventKind::RoleChanged { .. } => "role_changed",
            EventKind::EpochChanged { .. } => "epoch_changed",
            EventKind::PrimarySteppedDown { .. } => "primary_stepped_down",
            EventKind::SnapshotInstalled { .. } => "snapshot_installed",
            EventKind::DistrustedLogAtOpen => "distrusted_log_at_open",
            EventKind::ProtocolAnomaly { .. } => "protocol_anomaly",
            EventKind::MembershipChange { .. } => "membership_change",
            EventKind::PeerLinkEstablished { .. } => "peer_link_established",
            EventKind::PeerLinkDropped { .. } => "peer_link_dropped",
            EventKind::PeerLinkRefused { .. } => "peer_link_refused",
            EventKind::ClientTlsRefused { .. } => "client_tls_refused",
            EventKind::BatchDamaged { .. } => "batch_damaged",
            EventKind::BatchRepaired { .. } => "batch_repaired",
            EventKind::StorageDamageDetected { .. } => "storage_damage_detected",
            EventKind::BlobQuarantined { .. } => "blob_quarantined",
            EventKind::BlobMissing { .. } => "blob_missing",
            EventKind::ArchiveFault { .. } => "archive_fault",
            EventKind::ComponentStopped { .. } => "component_stopped",
            EventKind::ViewOutOfService { .. } => "view_out_of_service",
            EventKind::PartitionStall { .. } => "partition_stall",
            EventKind::StorageWatermarkChanged { .. } => "storage_watermark_changed",
            EventKind::EdgeUdpReadError { .. } => "edge_udp_read_error",
            EventKind::CheckpointTransferStarted { .. } => "checkpoint_transfer_started",
            EventKind::CheckpointTransferCompleted { .. } => "checkpoint_transfer_completed",
            EventKind::CheckpointTransferFailed { .. } => "checkpoint_transfer_failed",
            EventKind::AdminAction { .. } => "admin_action",
        }
    }

    /// Returns `true` for network-triggerable refusal events subject to
    /// per-second rate limiting in [`LogEventSink`].
    #[inline]
    pub const fn is_rate_limited(&self) -> bool {
        match self {
            EventKind::PeerLinkRefused { .. } | EventKind::ClientTlsRefused { .. } => true,
            EventKind::AdminAction {
                accepted: false,
                status,
                action,
                ..
            } => *status == 401 || *status == 403 || str_eq(action, "unauthorized"),
            _ => false,
        }
    }
}

/// Const-compatible byte equality helper for `&str`.
const fn str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if ab[i] != bb[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Receiver for structured [`OperationalEvent`] records.
///
/// Implementations must not panic or block partition or edge threads on slow
/// I/O.
pub trait EventSink: Send + Sync + 'static {
    /// Records one operational event.
    fn emit(&self, event: &OperationalEvent<'_>);

    /// Fast-path hint allowing callers to skip preparing borrowed fields when
    /// events are discarded.
    #[inline]
    fn enabled(&self) -> bool {
        true
    }

    /// Flushes any buffered events synchronously.
    fn flush(&self) {}
}

/// An [`EventSink`] that discards every event with zero overhead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    #[inline]
    fn emit(&self, _event: &OperationalEvent<'_>) {}

    #[inline]
    fn enabled(&self) -> bool {
        false
    }
}

/// Cloneable, `Debug`-friendly optional handle to a shared [`EventSink`].
///
/// Config structs can hold an `EventSinkHandle` directly while preserving
/// `Clone`, `Debug`, and `Default`. Disabled sinks are normalized to `None` so
/// callers pay only a single predicted-not-taken branch.
#[derive(Clone, Default)]
pub struct EventSinkHandle(Option<Arc<dyn EventSink>>);

impl EventSinkHandle {
    /// Creates an empty (disabled) handle.
    #[inline]
    pub const fn none() -> Self {
        Self(None)
    }

    /// Wraps `sink`, normalizing sinks with [`EventSink::enabled`] returning
    /// `false` to `None`.
    pub fn new(sink: impl EventSink) -> Self {
        if !sink.enabled() {
            return Self(None);
        }
        Self(Some(Arc::new(sink)))
    }

    /// Wraps an existing `Arc<dyn EventSink>`, normalizing disabled sinks to
    /// `None`.
    pub fn from_arc(sink: Arc<dyn EventSink>) -> Self {
        if !sink.enabled() {
            return Self(None);
        }
        Self(Some(sink))
    }

    /// Returns `true` when an active sink is attached.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.0.is_some()
    }

    /// Returns the inner sink reference, if enabled.
    #[inline]
    pub fn as_arc(&self) -> Option<&Arc<dyn EventSink>> {
        self.0.as_ref()
    }

    /// Emits `event` if a sink is attached.
    #[inline]
    pub fn emit(&self, event: &OperationalEvent<'_>) {
        if let Some(sink) = &self.0 {
            sink.emit(event);
        }
    }

    /// Flushes the attached sink, if any.
    #[inline]
    pub fn flush(&self) {
        if let Some(sink) = &self.0 {
            sink.flush();
        }
    }
}

impl fmt::Debug for EventSinkHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventSinkHandle")
            .field("enabled", &self.0.is_some())
            .finish()
    }
}

/// Output encoding used by [`LogEventSink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogFormat {
    /// Single-line structured `key=value` format prefixed by an RFC 3339 UTC
    /// microsecond timestamp.
    Text,
    /// Single-line newline-delimited JSON (NDJSON/JSONL).
    Json,
}

/// D440 redaction helper for raw secrets, tokens, or private key bytes.
///
/// Always returns [`REDACTED`] without exposing content, prefix, or length.
#[inline]
pub const fn redact_secret(_secret: &[u8]) -> &'static str {
    REDACTED
}

/// D440 redaction helper for an HTTP admin principal or `Authorization` header.
///
/// Never returns raw bearer token material. Strings starting with ASCII
/// case-insensitive `bearer ` or `authorization:` are collapsed to `"bearer"`.
pub fn redact_bearer_principal(principal: &str) -> &str {
    let trimmed = principal.trim_start();
    if starts_with_ascii_ci(trimmed.as_bytes(), b"bearer ")
        || starts_with_ascii_ci(trimmed.as_bytes(), b"authorization:")
    {
        "bearer"
    } else {
        principal
    }
}

/// D440 redaction helper mapping a blob naming mode to a static label without
/// exposing any capability `BlobId` digest.
#[inline]
pub const fn redact_blob_kind(named_capability: bool) -> &'static str {
    if named_capability { "named" } else { "keyed" }
}

/// Allocation-free, D440-safe summary of a blob reference for logs and events.
///
/// Records only the partition and naming kind (`"named"` vs `"keyed"`), never
/// raw capability `BlobId` digest bytes or `BlobSecret` material.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlobSummary {
    /// Partition owning the blob reference.
    pub partition: u32,
    /// `true` for shared-named capability blobs, `false` for keyed blobs.
    pub named_capability: bool,
}

impl BlobSummary {
    /// Creates a new D440-safe blob summary.
    #[inline]
    pub const fn new(partition: u32, named_capability: bool) -> Self {
        Self {
            partition,
            named_capability,
        }
    }

    /// Returns `"named"` or `"keyed"`.
    #[inline]
    pub const fn kind(self) -> &'static str {
        redact_blob_kind(self.named_capability)
    }
}

impl fmt::Display for BlobSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "blob(partition={},kind={})", self.partition, self.kind())
    }
}

/// Returns the current Unix epoch time in nanoseconds, saturating at `0` if the
/// system clock precedes the Unix epoch or `u64::MAX` on overflow.
pub fn current_timestamp_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Formats `timestamp_ns` (Unix epoch nanoseconds) as an RFC 3339 UTC
/// microsecond timestamp (`YYYY-MM-DDTHH:MM:SS.uuuuuuZ`) into a stack-allocated
/// 27-byte buffer with zero heap allocation.
pub fn format_rfc3339_utc_micros(timestamp_ns: u64) -> [u8; 27] {
    let secs = timestamp_ns / NANOS_PER_SEC;
    let micros = (timestamp_ns % NANOS_PER_SEC) / 1_000;
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = (sod / 3_600) as u32;
    let minute = ((sod % 3_600) / 60) as u32;
    let second = (sod % 60) as u32;
    let (year, month, day) = civil_from_days(days);

    // `u64` epoch nanoseconds stay within years 1970..=2554 (always 4 digits).
    let mut out = *b"0000-00-00T00:00:00.000000Z";
    write_digits(&mut out[0..4], year as u64);
    write_digits(&mut out[5..7], u64::from(month));
    write_digits(&mut out[8..10], u64::from(day));
    write_digits(&mut out[11..13], u64::from(hour));
    write_digits(&mut out[14..16], u64::from(minute));
    write_digits(&mut out[17..19], u64::from(second));
    write_digits(&mut out[20..26], micros);
    out
}

/// Converts days since `1970-01-01` to proleptic Gregorian `(year, month, day)`.
///
/// Uses Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

#[inline]
fn write_digits(dst: &mut [u8], mut val: u64) {
    let mut i = dst.len();
    while i > 0 {
        i -= 1;
        dst[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
}

/// Lock-free per-second token bucket for network-triggerable refusal events.
struct RefusalRateLimiter {
    limit_per_sec: u64,
    /// High 40 bits: epoch second. Low 24 bits: admitted count in that second.
    bucket: AtomicU64,
    /// Suppressed refusals waiting to be carried onto a subsequent emitted line.
    suppressed: AtomicU64,
    /// Cumulative suppressed refusal count.
    total_suppressed: AtomicU64,
}

impl RefusalRateLimiter {
    fn new(limit_per_sec: u64) -> Self {
        Self {
            limit_per_sec: limit_per_sec.min(BUCKET_COUNT_MASK),
            bucket: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
            total_suppressed: AtomicU64::new(0),
        }
    }

    /// Checks whether a rate-limited refusal at `sec` may be emitted.
    ///
    /// Returns `Some(carried_suppressed)` if admitted, or `None` if suppressed.
    fn check(&self, sec: u64) -> Option<u64> {
        let mut cur = self.bucket.load(Ordering::Relaxed);
        loop {
            let cur_sec = cur >> BUCKET_COUNT_BITS;
            let cur_count = cur & BUCKET_COUNT_MASK;
            let next = if sec > cur_sec {
                if self.limit_per_sec == 0 {
                    self.record_suppressed();
                    return None;
                }
                (sec << BUCKET_COUNT_BITS) | 1
            } else if cur_count >= self.limit_per_sec {
                self.record_suppressed();
                return None;
            } else {
                cur + 1
            };

            match self
                .bucket
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    let carried = if sec > cur_sec {
                        self.suppressed.swap(0, Ordering::AcqRel)
                    } else {
                        0
                    };
                    return Some(carried);
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn record_suppressed(&self) {
        self.suppressed.fetch_add(1, Ordering::Relaxed);
        self.total_suppressed.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn has_suppressed_from_prior_window(&self, sec: u64) -> bool {
        self.suppressed.load(Ordering::Relaxed) > 0
            && sec > (self.bucket.load(Ordering::Relaxed) >> BUCKET_COUNT_BITS)
    }

    #[inline]
    fn take_suppressed(&self) -> u64 {
        self.suppressed.swap(0, Ordering::AcqRel)
    }

    #[inline]
    fn restore_suppressed(&self, count: u64) {
        self.suppressed.fetch_add(count, Ordering::Relaxed);
    }

    #[inline]
    fn total_suppressed(&self) -> u64 {
        self.total_suppressed.load(Ordering::Relaxed)
    }
}

struct SharedWorkerState {
    parked: AtomicBool,
    shutdown: AtomicBool,
    flush_requested: AtomicU64,
    flush_target: AtomicU64,
    /// `(completed_flush_gen, worker_exited)`.
    flush_state: Mutex<(u64, bool)>,
    flush_cv: Condvar,
    total_dropped: AtomicU64,
    unreported_dropped: AtomicU64,
    limiter: RefusalRateLimiter,
    format: LogFormat,
}

impl SharedWorkerState {
    fn new(format: LogFormat, rate_limit_per_sec: u64) -> Self {
        Self {
            parked: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            flush_requested: AtomicU64::new(0),
            flush_target: AtomicU64::new(0),
            flush_state: Mutex::new((0, false)),
            flush_cv: Condvar::new(),
            total_dropped: AtomicU64::new(0),
            unreported_dropped: AtomicU64::new(0),
            limiter: RefusalRateLimiter::new(rate_limit_per_sec),
            format,
        }
    }
}

struct ExitGuard<'a>(&'a SharedWorkerState);

impl Drop for ExitGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .0
            .flush_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.1 = true;
        self.0.flush_cv.notify_all();
    }
}

enum SinkBackend {
    Async {
        tx: Sender<Vec<u8>>,
        worker_thread: Thread,
        worker: Option<JoinHandle<()>>,
    },
    /// Fallback used only if spawning the `zr-log` thread fails under OS
    /// resource exhaustion so constructors stay infallible and `emit` never
    /// panics.
    Direct(Mutex<Box<dyn Write + Send>>),
}

/// Non-blocking structured operational event sink backed by a bounded
/// [`zr_base::mpsc`] queue and a dedicated unpinned `zr-log` background thread.
///
/// Dropping [`LogEventSink`] flushes all accepted events, emits a trailing
/// `log_summary` line if any dropped or suppressed counts remain unreported,
/// and joins the `zr-log` thread cleanly.
pub struct LogEventSink {
    state: Arc<SharedWorkerState>,
    backend: SinkBackend,
    queue_capacity: usize,
}

impl LogEventSink {
    /// Creates a sink writing formatted events to `stderr`.
    pub fn stderr(format: LogFormat) -> Self {
        Self::writer(Box::new(io::stderr()), format)
    }

    /// Opens `path` in create-and-append mode and creates a sink writing to it.
    pub fn append_file(path: impl AsRef<Path>, format: LogFormat) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self::writer(Box::new(file), format))
    }

    /// Creates a sink writing formatted events to an arbitrary `Write + Send`
    /// destination on a dedicated unpinned `zr-log` background thread.
    pub fn writer(w: Box<dyn Write + Send>, format: LogFormat) -> Self {
        Self::with_options(
            w,
            format,
            DEFAULT_LOG_QUEUE_CAPACITY,
            REFUSAL_RATE_LIMIT_PER_SEC,
        )
    }

    fn with_options(
        w: Box<dyn Write + Send>,
        format: LogFormat,
        queue_capacity: usize,
        rate_limit_per_sec: u64,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(queue_capacity);
        let actual_capacity = tx.capacity();
        let state = Arc::new(SharedWorkerState::new(format, rate_limit_per_sec));
        let worker_state = state.clone();

        // Keep ownership of `w` recoverable if thread spawning fails.
        let writer_slot = Arc::new(Mutex::new(Some(w)));
        let worker_writer = writer_slot.clone();

        let spawned = thread::Builder::new().name("zr-log".into()).spawn(move || {
            let Some(writer) = worker_writer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            else {
                return;
            };
            drop(worker_writer);
            run_log_worker(rx, writer, worker_state);
        });

        let backend = match spawned {
            Ok(handle) => SinkBackend::Async {
                tx,
                worker_thread: handle.thread().clone(),
                worker: Some(handle),
            },
            Err(_) => {
                let recovered = writer_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                    .unwrap_or_else(|| Box::new(io::sink()));
                SinkBackend::Direct(Mutex::new(recovered))
            }
        };

        Self {
            state,
            backend,
            queue_capacity: actual_capacity,
        }
    }

    /// Returns the total number of events dropped because the bounded queue was
    /// full.
    #[inline]
    pub fn dropped_count(&self) -> u64 {
        self.state.total_dropped.load(Ordering::Relaxed)
    }

    /// Returns the total number of network-triggerable refusal events
    /// suppressed by the per-second rate limiter.
    #[inline]
    pub fn suppressed_count(&self) -> u64 {
        self.state.limiter.total_suppressed()
    }

    /// Synchronously drains all events enqueued before this call and flushes
    /// the underlying writer.
    pub fn flush(&self) {
        match &self.backend {
            SinkBackend::Async {
                tx, worker_thread, ..
            } => {
                let target = tx.pushed();
                self.state.flush_target.fetch_max(target, Ordering::AcqRel);
                let generation = self.state.flush_requested.fetch_add(1, Ordering::AcqRel) + 1;
                wake_worker(&self.state.parked, worker_thread);

                let mut guard = self
                    .state
                    .flush_state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                while guard.0 < generation && !guard.1 {
                    guard = self
                        .state
                        .flush_cv
                        .wait(guard)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
            SinkBackend::Direct(writer) => {
                let mut guard = writer
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let _ = guard.flush();
            }
        }
    }

    fn emit_inner(&self, event: &OperationalEvent<'_>) {
        let ts_ns = if event.timestamp_ns == 0 {
            current_timestamp_ns()
        } else {
            event.timestamp_ns
        };
        let sec = ts_ns / NANOS_PER_SEC;

        let mut carried_suppressed = 0u64;
        if event.kind.is_rate_limited() {
            match self.state.limiter.check(sec) {
                Some(n) => carried_suppressed = n,
                None => return,
            }
        } else if self.state.limiter.has_suppressed_from_prior_window(sec) {
            carried_suppressed = self.state.limiter.take_suppressed();
        }

        let carried_dropped = self.state.unreported_dropped.swap(0, Ordering::AcqRel);

        let mut line = Vec::with_capacity(256);
        format_event(
            &mut line,
            self.state.format,
            ts_ns,
            event,
            carried_suppressed,
            carried_dropped,
        );

        match &self.backend {
            SinkBackend::Async {
                tx, worker_thread, ..
            } => {
                if tx.push(line).is_err() {
                    self.state.total_dropped.fetch_add(1, Ordering::Relaxed);
                    self.state
                        .unreported_dropped
                        .fetch_add(carried_dropped.saturating_add(1), Ordering::Relaxed);
                    if carried_suppressed > 0 {
                        self.state.limiter.restore_suppressed(carried_suppressed);
                    }
                    return;
                }
                wake_worker(&self.state.parked, worker_thread);
            }
            SinkBackend::Direct(writer) => {
                let mut guard = writer
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let _ = guard.write_all(&line);
            }
        }
    }
}

impl EventSink for LogEventSink {
    fn emit(&self, event: &OperationalEvent<'_>) {
        self.emit_inner(event);
    }

    fn flush(&self) {
        LogEventSink::flush(self);
    }
}

impl Drop for LogEventSink {
    fn drop(&mut self) {
        if let SinkBackend::Async {
            worker_thread,
            worker,
            ..
        } = &mut self.backend
        {
            self.state.shutdown.store(true, Ordering::Release);
            wake_worker(&self.state.parked, worker_thread);
            if let Some(handle) = worker.take() {
                let _ = handle.join();
            }
        }
    }
}

impl fmt::Debug for LogEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogEventSink")
            .field("format", &self.state.format)
            .field("queue_capacity", &self.queue_capacity)
            .field("dropped_count", &self.dropped_count())
            .field("suppressed_count", &self.suppressed_count())
            .finish()
    }
}

#[inline]
fn wake_worker(parked: &AtomicBool, worker_thread: &Thread) {
    // Pairs with the `SeqCst` fence in `run_log_worker` between storing
    // `parked = true` and re-checking queue/flush/shutdown state.
    std::sync::atomic::fence(Ordering::SeqCst);
    if parked.load(Ordering::Relaxed) && parked.swap(false, Ordering::AcqRel) {
        worker_thread.unpark();
    }
}

fn run_log_worker(
    mut rx: Receiver<Vec<u8>>,
    mut writer: Box<dyn Write + Send>,
    state: Arc<SharedWorkerState>,
) {
    let _exit_guard = ExitGuard(&state);
    let mut drained: u64 = 0;
    let mut done_gen: u64 = 0;

    loop {
        let want_gen = state.flush_requested.load(Ordering::Acquire);
        let want_target = state.flush_target.load(Ordering::Acquire);

        let mut wrote_any = false;
        while let Some(line) = rx.pop() {
            let _ = writer.write_all(&line);
            drained = drained.wrapping_add(1);
            wrote_any = true;
        }

        if (want_target.wrapping_sub(drained) as i64) > 0 {
            if state.shutdown.load(Ordering::Acquire) {
                break;
            }
            std::hint::spin_loop();
            continue;
        }

        if want_gen > done_gen {
            let _ = writer.flush();
            done_gen = want_gen;
            let mut guard = state
                .flush_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.0 = done_gen;
            state.flush_cv.notify_all();
            continue;
        }

        if wrote_any {
            let _ = writer.flush();
        }

        if state.shutdown.load(Ordering::Acquire) {
            break;
        }

        state.parked.store(true, Ordering::Release);
        std::sync::atomic::fence(Ordering::SeqCst);
        let idle = rx.is_empty()
            && state.flush_requested.load(Ordering::Acquire) == done_gen
            && !state.shutdown.load(Ordering::Acquire);
        if idle {
            thread::park();
        }
        state.parked.store(false, Ordering::Release);
    }

    rx.close(|line| {
        let _ = writer.write_all(&line);
    });

    let trailing_dropped = state.unreported_dropped.swap(0, Ordering::AcqRel);
    let trailing_suppressed = state.limiter.take_suppressed();
    if trailing_dropped > 0 || trailing_suppressed > 0 {
        let mut summary = Vec::with_capacity(128);
        format_summary(
            &mut summary,
            state.format,
            current_timestamp_ns(),
            trailing_suppressed,
            trailing_dropped,
        );
        let _ = writer.write_all(&summary);
    }
    let _ = writer.flush();
}

// ---------------------------------------------------------------------------
// Line formatting (Text logfmt & NDJSON) + D440 defensive redaction
// ---------------------------------------------------------------------------

fn format_event(
    buf: &mut Vec<u8>,
    format: LogFormat,
    timestamp_ns: u64,
    event: &OperationalEvent<'_>,
    suppressed: u64,
    dropped_events: u64,
) {
    let mut enc = Encoder::new(buf, format);
    enc.begin(
        timestamp_ns,
        event.level,
        event.node_id,
        event.partition,
        event.kind.event_name(),
    );
    encode_kind(&mut enc, &event.kind);
    if suppressed > 0 {
        enc.u64_field("suppressed", suppressed);
    }
    if dropped_events > 0 {
        enc.u64_field("dropped_events", dropped_events);
    }
    enc.finish();
}

fn format_summary(
    buf: &mut Vec<u8>,
    format: LogFormat,
    timestamp_ns: u64,
    suppressed: u64,
    dropped_events: u64,
) {
    let mut enc = Encoder::new(buf, format);
    enc.begin(timestamp_ns, EventLevel::Warn, None, None, "log_summary");
    if suppressed > 0 {
        enc.u64_field("suppressed", suppressed);
    }
    if dropped_events > 0 {
        enc.u64_field("dropped_events", dropped_events);
    }
    enc.finish();
}

fn encode_kind(enc: &mut Encoder<'_>, kind: &EventKind<'_>) {
    match kind {
        EventKind::ViewChanged {
            epoch,
            old_view,
            new_view,
            role,
            leader,
        } => {
            enc.u64_field("epoch", u64::from(*epoch));
            enc.u64_field("old_view", *old_view);
            enc.u64_field("new_view", *new_view);
            enc.str_field("role", role);
            enc.opt_u64_field("leader", *leader);
        }
        EventKind::RoleChanged {
            epoch,
            view,
            old_role,
            new_role,
            leader,
        } => {
            enc.u64_field("epoch", u64::from(*epoch));
            enc.u64_field("view", *view);
            enc.str_field("old_role", old_role);
            enc.str_field("new_role", new_role);
            enc.opt_u64_field("leader", *leader);
        }
        EventKind::EpochChanged {
            old_epoch,
            new_epoch,
            durable_epoch,
            view,
            role,
            leader,
        } => {
            enc.u64_field("old_epoch", u64::from(*old_epoch));
            enc.u64_field("new_epoch", u64::from(*new_epoch));
            enc.u64_field("durable_epoch", u64::from(*durable_epoch));
            enc.u64_field("view", *view);
            enc.str_field("role", role);
            enc.opt_u64_field("leader", *leader);
        }
        EventKind::PrimarySteppedDown { view, reason } => {
            enc.u64_field("view", *view);
            enc.str_field("reason", reason);
        }
        EventKind::SnapshotInstalled { lsn } => {
            enc.u64_field("lsn", *lsn);
        }
        EventKind::DistrustedLogAtOpen => {}
        EventKind::ProtocolAnomaly { site } => {
            enc.str_field("site", site);
        }
        EventKind::MembershipChange {
            action,
            target_node,
            epoch,
            accepted,
            detail,
        } => {
            enc.str_field("action", action);
            enc.opt_u64_field("target_node", *target_node);
            enc.opt_u64_field("epoch", epoch.map(u64::from));
            enc.bool_field("accepted", *accepted);
            enc.str_field("detail", detail);
        }
        EventKind::PeerLinkEstablished {
            addr,
            peer,
            inbound,
            tls,
        } => {
            enc.opt_addr_field("addr", *addr);
            enc.u64_field("peer", *peer);
            enc.bool_field("inbound", *inbound);
            enc.bool_field("tls", *tls);
        }
        EventKind::PeerLinkDropped { addr, peer, reason } => {
            enc.opt_addr_field("addr", *addr);
            enc.u64_field("peer", *peer);
            enc.str_field("reason", reason);
        }
        EventKind::PeerLinkRefused { addr, peer, reason } => {
            enc.opt_addr_field("addr", *addr);
            enc.opt_u64_field("peer", *peer);
            enc.str_field("reason", reason);
        }
        EventKind::ClientTlsRefused {
            listener,
            protocol,
            peer,
            reason,
        } => {
            enc.addr_field("listener", *listener);
            enc.str_field("protocol", protocol);
            enc.addr_field("peer", *peer);
            enc.str_field("reason", reason);
        }
        EventKind::BatchDamaged {
            first_lsn,
            last_lsn,
            reason,
        } => {
            enc.u64_field("first_lsn", *first_lsn);
            enc.u64_field("last_lsn", *last_lsn);
            enc.str_field("reason", reason);
        }
        EventKind::BatchRepaired {
            first_lsn,
            last_lsn,
            view,
            from_peer,
        } => {
            enc.u64_field("first_lsn", *first_lsn);
            enc.u64_field("last_lsn", *last_lsn);
            enc.u64_field("view", *view);
            enc.opt_u64_field("from_peer", *from_peer);
        }
        EventKind::StorageDamageDetected {
            store,
            offset,
            reason,
        } => {
            enc.str_field("store", store);
            enc.u64_field("offset", *offset);
            enc.str_field("reason", reason);
        }
        EventKind::BlobQuarantined { kind, reason } => {
            enc.str_field("kind", kind);
            enc.str_field("reason", reason);
        }
        EventKind::BlobMissing { count, lsn } => {
            enc.u64_field("count", *count);
            enc.opt_u64_field("lsn", *lsn);
        }
        EventKind::ArchiveFault { stage, reason } => {
            enc.str_field("stage", stage);
            enc.str_field("reason", reason);
        }
        EventKind::ComponentStopped {
            component,
            id,
            reason,
        } => {
            enc.str_field("component", component);
            enc.opt_u64_field("id", id.map(u64::from));
            enc.str_field("reason", reason);
        }
        EventKind::ViewOutOfService { view, reason } => {
            enc.str_field("view", view);
            enc.str_field("reason", reason);
        }
        EventKind::PartitionStall { stalled, waited_ms } => {
            enc.bool_field("stalled", *stalled);
            enc.u64_field("waited_ms", *waited_ms);
        }
        EventKind::StorageWatermarkChanged {
            old_level,
            new_level,
            usage_pct,
            used_bytes,
            total_bytes,
        } => {
            enc.str_field("old_level", old_level);
            enc.str_field("new_level", new_level);
            enc.u64_field("usage_pct", u64::from(*usage_pct));
            enc.u64_field("used_bytes", *used_bytes);
            enc.u64_field("total_bytes", *total_bytes);
        }
        EventKind::EdgeUdpReadError {
            edge,
            addr,
            failing,
            reason,
        } => {
            enc.u64_field("edge", *edge as u64);
            enc.addr_field("addr", *addr);
            enc.bool_field("failing", *failing);
            enc.str_field("reason", reason);
        }
        EventKind::CheckpointTransferStarted {
            transfer_id,
            direction,
            peer,
            target_lsn,
            mode,
        } => {
            enc.u64_field("transfer_id", *transfer_id);
            enc.str_field("direction", direction);
            enc.opt_u64_field("peer", *peer);
            enc.u64_field("target_lsn", *target_lsn);
            enc.str_field("mode", mode);
        }
        EventKind::CheckpointTransferCompleted {
            transfer_id,
            direction,
            peer,
            target_lsn,
            bytes,
            duration_ms,
        } => {
            enc.u64_field("transfer_id", *transfer_id);
            enc.str_field("direction", direction);
            enc.opt_u64_field("peer", *peer);
            enc.u64_field("target_lsn", *target_lsn);
            enc.u64_field("bytes", *bytes);
            enc.u64_field("duration_ms", *duration_ms);
        }
        EventKind::CheckpointTransferFailed {
            transfer_id,
            direction,
            peer,
            target_lsn,
            reason,
        } => {
            enc.u64_field("transfer_id", *transfer_id);
            enc.str_field("direction", direction);
            enc.opt_u64_field("peer", *peer);
            enc.u64_field("target_lsn", *target_lsn);
            enc.str_field("reason", reason);
        }
        EventKind::AdminAction {
            principal,
            peer,
            action,
            accepted,
            status,
            detail,
        } => {
            enc.principal_field("principal", principal);
            enc.opt_addr_field("peer", *peer);
            enc.str_field("action", action);
            enc.bool_field("accepted", *accepted);
            enc.u64_field("status", u64::from(*status));
            enc.str_field("detail", detail);
        }
    }
}

struct Encoder<'a> {
    buf: &'a mut Vec<u8>,
    format: LogFormat,
}

impl<'a> Encoder<'a> {
    fn new(buf: &'a mut Vec<u8>, format: LogFormat) -> Self {
        Self { buf, format }
    }

    fn begin(
        &mut self,
        timestamp_ns: u64,
        level: EventLevel,
        node_id: Option<u64>,
        partition: Option<u32>,
        event_name: &'static str,
    ) {
        let ts = format_rfc3339_utc_micros(timestamp_ns);
        match self.format {
            LogFormat::Text => {
                self.buf.extend_from_slice(&ts);
                self.raw_str_field("level", level.as_str());
                self.opt_u64_field("node_id", node_id);
                self.opt_u64_field("partition", partition.map(u64::from));
                self.raw_str_field("event", event_name);
            }
            LogFormat::Json => {
                self.buf.extend_from_slice(b"{\"ts\":\"");
                self.buf.extend_from_slice(&ts);
                self.buf.extend_from_slice(b"\",\"level\":\"");
                self.buf.extend_from_slice(level.as_str().as_bytes());
                self.buf.push(b'"');
                self.opt_u64_field("node_id", node_id);
                self.opt_u64_field("partition", partition.map(u64::from));
                self.raw_str_field("event", event_name);
            }
        }
    }

    fn finish(self) {
        if matches!(self.format, LogFormat::Json) {
            self.buf.push(b'}');
        }
        self.buf.push(b'\n');
    }

    fn key_prefix(&mut self, key: &str) {
        match self.format {
            LogFormat::Text => {
                self.buf.push(b' ');
                self.buf.extend_from_slice(key.as_bytes());
                self.buf.push(b'=');
            }
            LogFormat::Json => {
                self.buf.extend_from_slice(b",\"");
                self.buf.extend_from_slice(key.as_bytes());
                self.buf.extend_from_slice(b"\":");
            }
        }
    }

    fn raw_str_field(&mut self, key: &str, value: &str) {
        self.key_prefix(key);
        match self.format {
            LogFormat::Text => self.buf.extend_from_slice(value.as_bytes()),
            LogFormat::Json => {
                self.buf.push(b'"');
                self.buf.extend_from_slice(value.as_bytes());
                self.buf.push(b'"');
            }
        }
    }

    fn str_field(&mut self, key: &str, value: &str) {
        self.key_prefix(key);
        match self.format {
            LogFormat::Text => write_text_redacted(self.buf, value),
            LogFormat::Json => write_json_redacted(self.buf, value),
        }
    }

    fn principal_field(&mut self, key: &str, value: &str) {
        self.str_field(key, redact_bearer_principal(value));
    }

    fn u64_field(&mut self, key: &str, value: u64) {
        self.key_prefix(key);
        push_u64(self.buf, value);
    }

    fn opt_u64_field(&mut self, key: &str, value: Option<u64>) {
        if let Some(v) = value {
            self.u64_field(key, v);
        }
    }

    fn bool_field(&mut self, key: &str, value: bool) {
        self.key_prefix(key);
        self.buf
            .extend_from_slice(if value { b"true" } else { b"false" });
    }

    fn addr_field(&mut self, key: &str, addr: SocketAddr) {
        self.key_prefix(key);
        match self.format {
            LogFormat::Text => {
                let _ = write!(self.buf, "{addr}");
            }
            LogFormat::Json => {
                self.buf.push(b'"');
                let _ = write!(self.buf, "{addr}");
                self.buf.push(b'"');
            }
        }
    }

    fn opt_addr_field(&mut self, key: &str, addr: Option<SocketAddr>) {
        if let Some(a) = addr {
            self.addr_field(key, a);
        }
    }
}

fn push_u64(buf: &mut Vec<u8>, mut value: u64) {
    if value == 0 {
        buf.push(b'0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut pos = tmp.len();
    while value > 0 {
        pos -= 1;
        tmp[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    buf.extend_from_slice(&tmp[pos..]);
}

fn write_json_redacted(buf: &mut Vec<u8>, value: &str) {
    buf.push(b'"');
    for_each_redacted_segment(value, |seg| write_json_escaped(buf, seg));
    buf.push(b'"');
}

fn write_json_escaped(buf: &mut Vec<u8>, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let escaped = match b {
            b'"' => Some(&b"\\\""[..]),
            b'\\' => Some(&b"\\\\"[..]),
            0x08 => Some(&b"\\b"[..]),
            0x0c => Some(&b"\\f"[..]),
            b'\n' => Some(&b"\\n"[..]),
            b'\r' => Some(&b"\\r"[..]),
            b'\t' => Some(&b"\\t"[..]),
            0x00..=0x1f => None,
            _ => continue,
        };
        if start < i {
            buf.extend_from_slice(&bytes[start..i]);
        }
        if let Some(seq) = escaped {
            buf.extend_from_slice(seq);
        } else {
            let uni = [
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(b >> 4) as usize],
                HEX[(b & 0x0f) as usize],
            ];
            buf.extend_from_slice(&uni);
        }
        start = i + 1;
    }
    if start < bytes.len() {
        buf.extend_from_slice(&bytes[start..]);
    }
}

fn write_text_redacted(buf: &mut Vec<u8>, value: &str) {
    let mut needs_quote = value.is_empty();
    if !needs_quote {
        for_each_redacted_segment(value, |seg| {
            if !needs_quote && seg.bytes().any(needs_text_quoting) {
                needs_quote = true;
            }
        });
    }
    if !needs_quote {
        for_each_redacted_segment(value, |seg| buf.extend_from_slice(seg.as_bytes()));
        return;
    }
    buf.push(b'"');
    for_each_redacted_segment(value, |seg| write_text_escaped(buf, seg));
    buf.push(b'"');
}

#[inline]
fn needs_text_quoting(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'[' | b']'))
}

fn write_text_escaped(buf: &mut Vec<u8>, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let escaped = match b {
            b'"' => Some(&b"\\\""[..]),
            b'\\' => Some(&b"\\\\"[..]),
            b'\n' => Some(&b"\\n"[..]),
            b'\r' => Some(&b"\\r"[..]),
            b'\t' => Some(&b"\\t"[..]),
            0x00..=0x1f | 0x7f => None,
            _ => continue,
        };
        if start < i {
            buf.extend_from_slice(&bytes[start..i]);
        }
        if let Some(seq) = escaped {
            buf.extend_from_slice(seq);
        } else {
            let hex = [
                b'\\',
                b'x',
                HEX[(b >> 4) as usize],
                HEX[(b & 0x0f) as usize],
            ];
            buf.extend_from_slice(&hex);
        }
        start = i + 1;
    }
    if start < bytes.len() {
        buf.extend_from_slice(&bytes[start..]);
    }
}

/// Scans `s` without heap allocation, replacing secret-bearing `key=value`
/// and `Bearer <token>` fragments with [`REDACTED`].
fn for_each_redacted_segment(s: &str, mut emit: impl FnMut(&str)) {
    const KV_KEYS: &[&[u8]] = &[
        b"admin_token=",
        b"blob_secret=",
        b"signing_key=",
        b"private_key=",
        b"authorization=",
        b"password=",
        b"secret=",
        b"token=",
    ];

    let bytes = s.as_bytes();
    let mut i = 0;
    let mut last_emit = 0;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_ident_char(bytes[i - 1]);
        if at_boundary && bytes[i].is_ascii_alphabetic() {
            let rest = &bytes[i..];
            if let Some(key) = KV_KEYS
                .iter()
                .copied()
                .find(|k| starts_with_ascii_ci(rest, k))
            {
                let mut val_start = i + key.len();
                if key == b"authorization=" && starts_with_ascii_ci(&bytes[val_start..], b"bearer ")
                {
                    val_start += b"bearer ".len();
                    while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                        val_start += 1;
                    }
                }
                let val_end = scan_secret_value_end(bytes, val_start);
                if val_end > val_start {
                    emit(&s[last_emit..val_start]);
                    emit(REDACTED);
                    i = val_end;
                    last_emit = val_end;
                    continue;
                }
            }
            if starts_with_ascii_ci(rest, b"authorization:") {
                let mut p = i + b"authorization:".len();
                while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                    p += 1;
                }
                if starts_with_ascii_ci(&bytes[p..], b"bearer ") {
                    p += b"bearer ".len();
                    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                        p += 1;
                    }
                }
                let val_end = scan_secret_value_end(bytes, p);
                if val_end > p {
                    emit(&s[last_emit..p]);
                    emit(REDACTED);
                    i = val_end;
                    last_emit = val_end;
                    continue;
                }
            }
            if starts_with_ascii_ci(rest, b"bearer ") {
                let mut p = i + b"bearer ".len();
                while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                    p += 1;
                }
                let val_end = scan_secret_value_end(bytes, p);
                if val_end > p {
                    emit(&s[last_emit..p]);
                    emit(REDACTED);
                    i = val_end;
                    last_emit = val_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    if last_emit < bytes.len() {
        emit(&s[last_emit..]);
    }
}

#[inline]
fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn starts_with_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack[..needle.len()]
            .iter()
            .zip(needle)
            .all(|(h, n)| h.to_ascii_lowercase() == *n)
}

#[inline]
fn scan_secret_value_end(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() {
        let b = bytes[pos];
        if b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'&' | b'"' | b'\'' | b')' | b']') {
            break;
        }
        pos += 1;
    }
    pos
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc as std_mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl SharedBuf {
        fn text(&self) -> String {
            let guard = self.0.lock().unwrap();
            String::from_utf8(guard.clone()).unwrap()
        }
    }

    struct SharedWriter(SharedBuf);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct GatedWriter {
        buf: SharedBuf,
        entered: std_mpsc::Sender<()>,
        release: Arc<(Mutex<bool>, Condvar)>,
        block_once: bool,
    }

    impl Write for GatedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.block_once {
                self.block_once = false;
                let _ = self.entered.send(());
                let (lock, cv) = &*self.release;
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = cv.wait(ready).unwrap();
                }
            }
            self.buf.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn doc_addr_a() -> SocketAddr {
        "192.0.2.10:7071".parse().unwrap()
    }

    fn doc_addr_b() -> SocketAddr {
        "198.51.100.20:8443".parse().unwrap()
    }

    fn all_sample_kinds() -> Vec<EventKind<'static>> {
        vec![
            EventKind::ViewChanged {
                epoch: 3,
                old_view: 10,
                new_view: 11,
                role: "primary",
                leader: Some(1),
            },
            EventKind::RoleChanged {
                epoch: 3,
                view: 11,
                old_role: "backup",
                new_role: "primary",
                leader: Some(1),
            },
            EventKind::EpochChanged {
                old_epoch: 2,
                new_epoch: 3,
                durable_epoch: 2,
                view: 11,
                role: "primary",
                leader: Some(1),
            },
            EventKind::PrimarySteppedDown {
                view: 11,
                reason: "quorum_lost",
            },
            EventKind::SnapshotInstalled { lsn: 4096 },
            EventKind::DistrustedLogAtOpen,
            EventKind::ProtocolAnomaly {
                site: "prepare_view_gap",
            },
            EventKind::MembershipChange {
                action: "add_learner",
                target_node: Some(4),
                epoch: Some(4),
                accepted: true,
                detail: "queued",
            },
            EventKind::PeerLinkEstablished {
                addr: Some(doc_addr_a()),
                peer: 2,
                inbound: false,
                tls: true,
            },
            EventKind::PeerLinkDropped {
                addr: Some(doc_addr_a()),
                peer: 2,
                reason: "eof",
            },
            EventKind::PeerLinkRefused {
                addr: Some(doc_addr_a()),
                peer: Some(9),
                reason: "bad_san",
            },
            EventKind::ClientTlsRefused {
                listener: doc_addr_b(),
                protocol: "h3",
                peer: doc_addr_a(),
                reason: "unknown_ca",
            },
            EventKind::BatchDamaged {
                first_lsn: 100,
                last_lsn: 115,
                reason: "crc_mismatch",
            },
            EventKind::BatchRepaired {
                first_lsn: 100,
                last_lsn: 115,
                view: 11,
                from_peer: Some(2),
            },
            EventKind::StorageDamageDetected {
                store: "wal",
                offset: 8192,
                reason: "torn_header",
            },
            EventKind::BlobQuarantined {
                kind: redact_blob_kind(true),
                reason: "digest_mismatch",
            },
            EventKind::BlobMissing {
                count: 2,
                lsn: Some(500),
            },
            EventKind::ArchiveFault {
                stage: "scrub",
                reason: "short_read",
            },
            EventKind::ComponentStopped {
                component: "standby",
                id: Some(7),
                reason: "disk_error",
            },
            EventKind::ViewOutOfService {
                view: "balances",
                reason: "apply_failed",
            },
            EventKind::PartitionStall {
                stalled: true,
                waited_ms: 2500,
            },
            EventKind::StorageWatermarkChanged {
                old_level: "normal",
                new_level: "warn",
                usage_pct: 82,
                used_bytes: 820,
                total_bytes: 1000,
            },
            EventKind::EdgeUdpReadError {
                edge: 0,
                addr: doc_addr_b(),
                failing: true,
                reason: "would_block_loop",
            },
            EventKind::CheckpointTransferStarted {
                transfer_id: 42,
                direction: "send",
                peer: Some(3),
                target_lsn: 9000,
                mode: "now",
            },
            EventKind::CheckpointTransferCompleted {
                transfer_id: 42,
                direction: "send",
                peer: Some(3),
                target_lsn: 9000,
                bytes: 1_048_576,
                duration_ms: 120,
            },
            EventKind::CheckpointTransferFailed {
                transfer_id: 43,
                direction: "receive",
                peer: Some(3),
                target_lsn: 9001,
                reason: "peer_reset",
            },
            EventKind::AdminAction {
                principal: "ops.example.internal",
                peer: Some(doc_addr_a()),
                action: "reload_tls",
                accepted: true,
                status: 200,
                detail: "reloaded",
            },
        ]
    }

    #[test]
    fn rfc3339_formats_epoch_leap_day_and_modern_dates() {
        let fmt = |ns: u64| {
            let b = format_rfc3339_utc_micros(ns);
            std::str::from_utf8(&b).unwrap().to_owned()
        };
        assert_eq!(fmt(0), "1970-01-01T00:00:00.000000Z");
        // 1970-01-01T00:00:01.000042Z
        assert_eq!(fmt(1_000_042_999), "1970-01-01T00:00:01.000042Z");
        // 2000-02-29T12:34:56.789012Z (leap year divisible by 400)
        // Days from 1970-01-01 to 2000-02-29 = 11_016.
        let y2k_leap =
            (11_016u64 * 86_400 + 12 * 3_600 + 34 * 60 + 56) * NANOS_PER_SEC + 789_012_000;
        assert_eq!(fmt(y2k_leap), "2000-02-29T12:34:56.789012Z");
        // 2024-02-29T23:59:59.999999Z
        // Days from 1970-01-01 to 2024-02-29 = 19_782.
        let y2024_leap =
            (19_782u64 * 86_400 + 23 * 3_600 + 59 * 60 + 59) * NANOS_PER_SEC + 999_999_000;
        assert_eq!(fmt(y2024_leap), "2024-02-29T23:59:59.999999Z");
        // 2026-12-21T01:23:45.678901Z
        // Days from 1970-01-01 to 2026-12-21 = 20_808.
        let modern = (20_808u64 * 86_400 + 3_600 + 23 * 60 + 45) * NANOS_PER_SEC + 678_901_000;
        assert_eq!(fmt(modern), "2026-12-21T01:23:45.678901Z");
    }

    #[test]
    fn json_and_text_escaping_handles_quotes_slashes_and_control_bytes() {
        let nasty = "a\"b\\c\nline2\r\t\x00\x08\x0c\x1f";
        let mut json_buf = Vec::new();
        write_json_redacted(&mut json_buf, nasty);
        let json = String::from_utf8(json_buf).unwrap();
        assert_eq!(json, "\"a\\\"b\\\\c\\nline2\\r\\t\\u0000\\b\\f\\u001f\"");

        let mut text_buf = Vec::new();
        write_text_redacted(&mut text_buf, nasty);
        let text = String::from_utf8(text_buf).unwrap();
        assert_eq!(text, "\"a\\\"b\\\\c\\nline2\\r\\t\\x00\\x08\\x0c\\x1f\"");

        // Safe tokens stay unquoted in text mode.
        let mut plain = Vec::new();
        write_text_redacted(&mut plain, "quorum_lost");
        assert_eq!(String::from_utf8(plain).unwrap(), "quorum_lost");
    }

    #[test]
    fn renders_every_event_kind_in_text_and_json() {
        let ts = 19_782u64 * 86_400 * NANOS_PER_SEC;
        let kinds = all_sample_kinds();

        for format in [LogFormat::Text, LogFormat::Json] {
            let buf = SharedBuf::default();
            let sink = LogEventSink::writer(Box::new(SharedWriter(buf.clone())), format);
            for kind in &kinds {
                sink.emit(&OperationalEvent::with_timestamp(
                    ts,
                    EventLevel::Warn,
                    Some(1),
                    Some(0),
                    *kind,
                ));
            }
            sink.flush();
            let output = buf.text();
            let lines: Vec<&str> = output.lines().collect();
            assert_eq!(lines.len(), kinds.len(), "format={format:?}");

            for (line, kind) in lines.iter().zip(&kinds) {
                let name = kind.event_name();
                match format {
                    LogFormat::Text => {
                        assert!(line.starts_with("2024-02-29T00:00:00.000000Z "));
                        assert!(line.contains(" level=WARN "));
                        assert!(line.contains(" node_id=1 "));
                        assert!(line.contains(" partition=0 "));
                        assert!(line.contains(&format!(" event={name}")), "{line}");
                    }
                    LogFormat::Json => {
                        assert!(line.starts_with("{\"ts\":\"2024-02-29T00:00:00.000000Z\""));
                        assert!(line.ends_with('}'));
                        assert!(line.contains("\"level\":\"WARN\""));
                        assert!(line.contains("\"node_id\":1"));
                        assert!(line.contains("\"partition\":0"));
                        assert!(line.contains(&format!("\"event\":\"{name}\"")), "{line}");
                    }
                }
            }
        }
    }

    #[test]
    fn rate_limits_network_refusals_and_carries_suppressed_count() {
        let buf = SharedBuf::default();
        let sink = LogEventSink::writer(Box::new(SharedWriter(buf.clone())), LogFormat::Text);
        let base_ts = 1_700_000_000 * NANOS_PER_SEC;

        // 70 peer refusals in one second -> 64 emitted, 6 suppressed.
        for i in 0..70 {
            sink.emit(&OperationalEvent::with_timestamp(
                base_ts + i,
                EventLevel::Warn,
                Some(0),
                None,
                EventKind::PeerLinkRefused {
                    addr: Some(doc_addr_a()),
                    peer: Some(i),
                    reason: "bad_hello",
                },
            ));
        }
        // Also verify ClientTlsRefused and unauthorized AdminAction share the limit.
        sink.emit(&OperationalEvent::with_timestamp(
            base_ts + 100,
            EventLevel::Warn,
            Some(0),
            None,
            EventKind::ClientTlsRefused {
                listener: doc_addr_b(),
                protocol: "https",
                peer: doc_addr_a(),
                reason: "missing_cert",
            },
        ));
        sink.emit(&OperationalEvent::with_timestamp(
            base_ts + 101,
            EventLevel::Warn,
            Some(0),
            None,
            EventKind::AdminAction {
                principal: "anonymous",
                peer: Some(doc_addr_a()),
                action: "unauthorized",
                accepted: false,
                status: 401,
                detail: "bad_token",
            },
        ));
        // Non-refusal events are never suppressed.
        sink.emit(&OperationalEvent::with_timestamp(
            base_ts + 102,
            EventLevel::Info,
            Some(0),
            Some(0),
            EventKind::SnapshotInstalled { lsn: 77 },
        ));

        // In the next second, the next refusal carries suppressed=8.
        sink.emit(&OperationalEvent::with_timestamp(
            base_ts + NANOS_PER_SEC,
            EventLevel::Warn,
            Some(0),
            None,
            EventKind::PeerLinkRefused {
                addr: Some(doc_addr_a()),
                peer: Some(99),
                reason: "bad_hello",
            },
        ));
        sink.flush();

        assert_eq!(sink.suppressed_count(), 8);
        let text = buf.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 64 + 1 + 1);
        assert!(lines[64].contains("event=snapshot_installed"));
        assert!(
            lines[65].contains("event=peer_link_refused") && lines[65].contains("suppressed=8"),
            "{}",
            lines[65]
        );
    }

    #[test]
    fn queue_overflow_drops_without_blocking_and_reports_dropped_count() {
        let buf = SharedBuf::default();
        let (entered_tx, entered_rx) = std_mpsc::channel();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let sink = LogEventSink::with_options(
            Box::new(GatedWriter {
                buf: buf.clone(),
                entered: entered_tx,
                release: release.clone(),
                block_once: true,
            }),
            LogFormat::Json,
            8,
            REFUSAL_RATE_LIMIT_PER_SEC,
        );

        let ts = 1_700_000_000 * NANOS_PER_SEC;
        // First event enters the writer and blocks the worker thread.
        sink.emit(&OperationalEvent::with_timestamp(
            ts,
            EventLevel::Info,
            Some(0),
            Some(0),
            EventKind::SnapshotInstalled { lsn: 0 },
        ));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Queue capacity is 8; pushing 20 more must return immediately and drop 12.
        for i in 1..=20 {
            sink.emit(&OperationalEvent::with_timestamp(
                ts + i,
                EventLevel::Info,
                Some(0),
                Some(0),
                EventKind::SnapshotInstalled { lsn: i },
            ));
        }
        assert_eq!(sink.dropped_count(), 12);

        // Release worker, emit one more event to verify dropped_events=12 is
        // carried directly on the next emitted line, and verify drop joins cleanly.
        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        sink.flush();
        sink.emit(&OperationalEvent::with_timestamp(
            ts + 21,
            EventLevel::Info,
            Some(0),
            Some(0),
            EventKind::SnapshotInstalled { lsn: 21 },
        ));
        drop(sink);

        let text = buf.text();
        assert!(
            text.contains("\"dropped_events\":12"),
            "missing dropped_events=12 in {text}"
        );
        assert!(
            text.contains("\"lsn\":21"),
            "missing post-drain event in {text}"
        );
        assert_eq!(text.lines().count(), 1 + 8 + 1);
    }

    #[test]
    fn drop_emits_summary_for_unreported_suppressed_refusals() {
        let buf = SharedBuf::default();
        let sink = LogEventSink::writer(Box::new(SharedWriter(buf.clone())), LogFormat::Json);
        let base_ts = 1_700_000_000 * NANOS_PER_SEC;
        for i in 0..(REFUSAL_RATE_LIMIT_PER_SEC + 5) {
            sink.emit(&OperationalEvent::with_timestamp(
                base_ts + i,
                EventLevel::Warn,
                Some(0),
                None,
                EventKind::PeerLinkRefused {
                    addr: Some(doc_addr_a()),
                    peer: Some(i),
                    reason: "bad_hello",
                },
            ));
        }
        drop(sink);
        let text = buf.text();
        let last = text.lines().last().unwrap();
        assert!(
            last.contains("\"event\":\"log_summary\"") && last.contains("\"suppressed\":5"),
            "{last}"
        );
        assert_eq!(
            text.lines().count(),
            REFUSAL_RATE_LIMIT_PER_SEC as usize + 1
        );
    }

    #[test]
    fn flush_and_drop_join_cleanly_without_losing_trailing_events() {
        let buf = SharedBuf::default();
        let sink = LogEventSink::writer(Box::new(SharedWriter(buf.clone())), LogFormat::Text);
        let ts = 1_700_000_000 * NANOS_PER_SEC;
        for i in 0..50 {
            sink.emit(&OperationalEvent::with_timestamp(
                ts + i,
                EventLevel::Info,
                Some(2),
                Some(1),
                EventKind::SnapshotInstalled { lsn: i },
            ));
        }
        sink.flush();
        assert_eq!(buf.text().lines().count(), 50);

        // Trailing events emitted after flush must be drained on Drop.
        for i in 50..75 {
            sink.emit(&OperationalEvent::with_timestamp(
                ts + i,
                EventLevel::Info,
                Some(2),
                Some(1),
                EventKind::SnapshotInstalled { lsn: i },
            ));
        }
        drop(sink);
        assert_eq!(buf.text().lines().count(), 75);
    }

    #[test]
    fn d440_redaction_never_leaks_secrets_tokens_or_blob_digests() {
        assert_eq!(redact_secret(b"top-secret-signing-key"), REDACTED);
        assert_eq!(redact_bearer_principal("Bearer tok_live_abc123"), "bearer");
        assert_eq!(
            redact_bearer_principal("Authorization: Bearer tok_live_xyz"),
            "bearer"
        );
        assert_eq!(
            redact_bearer_principal("node-1.example.internal"),
            "node-1.example.internal"
        );
        assert_eq!(redact_blob_kind(true), "named");
        assert_eq!(redact_blob_kind(false), "keyed");
        assert_eq!(
            BlobSummary::new(3, true).to_string(),
            "blob(partition=3,kind=named)"
        );

        let buf = SharedBuf::default();
        let sink = LogEventSink::writer(Box::new(SharedWriter(buf.clone())), LogFormat::Json);
        sink.emit(&OperationalEvent::with_timestamp(
            1_700_000_000 * NANOS_PER_SEC,
            EventLevel::Warn,
            Some(0),
            None,
            EventKind::AdminAction {
                principal: "Bearer super_secret_bearer_token",
                peer: Some(doc_addr_a()),
                action: "unauthorized",
                accepted: false,
                status: 401,
                detail: "Authorization: Bearer nested_secret authorization=Bearer eq_secret admin_token=adm999 blob_secret=bs888 signing_key=sk777",
            },
        ));
        sink.flush();

        let out = buf.text();
        for forbidden in [
            "super_secret_bearer_token",
            "nested_secret",
            "eq_secret",
            "adm999",
            "bs888",
            "sk777",
        ] {
            assert!(!out.contains(forbidden), "leaked {forbidden} in {out}");
        }
        assert!(out.contains("\"principal\":\"bearer\""), "{out}");
        assert!(out.contains("[REDACTED]"), "{out}");
    }

    #[test]
    fn noop_sink_and_handle_behave_cleanly() {
        let noop = EventSinkHandle::new(NoopEventSink);
        assert!(!noop.is_enabled());
        assert!(noop.as_arc().is_none());
        noop.emit(&OperationalEvent::now(
            EventLevel::Info,
            None,
            None,
            EventKind::DistrustedLogAtOpen,
        ));
        noop.flush();
        assert!(format!("{noop:?}").contains("enabled: false"));

        let buf = SharedBuf::default();
        let active = EventSinkHandle::new(LogEventSink::writer(
            Box::new(SharedWriter(buf.clone())),
            LogFormat::Text,
        ));
        assert!(active.is_enabled());
        active.emit(&OperationalEvent::with_timestamp(
            1_700_000_000 * NANOS_PER_SEC,
            EventLevel::Info,
            Some(0),
            None,
            EventKind::DistrustedLogAtOpen,
        ));
        active.flush();
        assert_eq!(buf.text().lines().count(), 1);
    }

    #[test]
    fn append_file_creates_and_appends_lines() {
        let unique = format!(
            "zr-events-test-{}-{}.log",
            std::process::id(),
            current_timestamp_ns()
        );
        let path = std::env::temp_dir().join(unique);
        {
            let sink = LogEventSink::append_file(&path, LogFormat::Text).unwrap();
            sink.emit(&OperationalEvent::with_timestamp(
                1_700_000_000 * NANOS_PER_SEC,
                EventLevel::Info,
                Some(1),
                Some(2),
                EventKind::SnapshotInstalled { lsn: 10 },
            ));
        }
        {
            let sink = LogEventSink::append_file(&path, LogFormat::Text).unwrap();
            sink.emit(&OperationalEvent::with_timestamp(
                1_700_000_001 * NANOS_PER_SEC,
                EventLevel::Info,
                Some(1),
                Some(2),
                EventKind::SnapshotInstalled { lsn: 11 },
            ));
        }
        let content = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(content.lines().count(), 2);
        assert!(content.contains("lsn=10"));
        assert!(content.contains("lsn=11"));
    }
}
