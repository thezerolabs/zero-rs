//! Shared-memory single-stream link and Unix-socket descriptor handshake.
//!
//! [`ShmLink`] adapts a [`zr_io::shm`] single-producer ring pair (`c2s` and
//! `s2c`) to [`zr_gateway::Connection`] so unchanged protocol carriers (such
//! as `WireCarrier` speaking `zr1`) run over shared memory with bounded memory
//! buffers, optional [`zr_gateway::Budget`] share accounting, and strict
//! per-connection fault isolation.
//!
//! This module contains zero `unsafe` code (`#![forbid(unsafe_code)]` at the
//! crate root). All shared-memory mapping, atomic byte copy, `SCM_RIGHTS`,
//! `SO_PEERCRED` / `getpeereid`, `eventfd`, and pipe operations stay inside
//! `zero-rs-io`.
//!
//! # Driving a link
//!
//! Unlike [`TcpLink`](crate::TcpLink), which has an event loop push and pull
//! socket bytes through [`ByteLink`](crate::ByteLink), [`ShmLink`] owns its
//! [`ShmSender`] and [`ShmReceiver`] halves directly and exposes non-blocking
//! ring-step methods:
//!
//! 1. Call [`ShmLink::poll_rx`] (or [`ShmLink::read_ring`] for one frame at a
//!    time with zero intermediate queue copy) to copy pending frames out of
//!    the inbound shared-memory ring into caller-owned staging memory.
//! 2. Drive the carrier via [`Connection`]. When sharing one [`Budget`] share
//!    between the link and its carrier, bracket `carrier.drive(...)` with
//!    [`ShmLink::uncharge_buffers`] and [`ShmLink::charge_buffers`] so in-turn
//!    bytes are never counted twice.
//! 3. Call [`ShmLink::flush_tx`] to copy queued outbound bytes into the
//!    outbound shared-memory ring (in chunks of at most `max_frame`), close
//!    the outbound ring once finished or closed and empty, and notify the
//!    optional peer wake handle strictly *after* publishing.
//! 4. When sleeping with wakes enabled, avoid lost wakeups by draining first,
//!    polling the ring, and waiting only if no progress occurred:
//!    `drain_wake()` -> `if poll_rx() { ... }` -> `wait_wake(timeout)`.
//!    In busy-poll latency mode ([`ShmWakeMode::None`]), omit wakes entirely;
//!    `notify_peer()` and `wait_wake()` become non-blocking no-ops.
//!
//! # Fault isolation
//!
//! A peer holding a `MAP_SHARED` read-write descriptor can mutate any mapped
//! byte at any instant. On any [`ShmError::Protocol`] (or other ring error)
//! returned by [`ShmReceiver::try_read`] or [`ShmSender::try_write`],
//! [`ShmLink`] drops its local buffers, immediately releases its [`Charge`]
//! back to `0`, closes its outbound ring slot, latches a permanent fault, and
//! emits [`ConnEvent::Closed`] with [`CloseReason::Failed`]. Sibling links
//! are unaffected.

use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use zr_gateway::{
    Budget, Charge, CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId,
    StreamKind, Transport,
};
pub use zr_io::shm::{
    MAX_RING_CAP, MIN_RING_CAP, PeerCred, ReadStatus, Role, ShmConfig, ShmError, ShmHeader,
    ShmMapping, ShmReceiver, ShmSender, ShmWake,
};
use zr_io::shm::{mapping_size, peer_credentials, recv_fds, send_fds};

use crate::link::{LinkLimits, Signals};

/// Magic prefix identifying a version-1 shared-memory Unix-socket handshake.
pub const HANDSHAKE_MAGIC: [u8; 8] = *b"ZRSHMHS1";

/// Shared-memory Unix-socket handshake wire version.
pub const HANDSHAKE_VERSION: u32 = 1;

/// Exact byte length of the client handshake request message.
pub const HANDSHAKE_REQ_LEN: usize = 16;

/// Exact byte length of the server handshake response message.
pub const HANDSHAKE_RESP_LEN: usize = 24;

/// Maximum total ring frames [`ShmLink::poll_rx`] drains in a single call so
/// one busy peer cannot starve an event-loop turn.
const MAX_POLL_FRAMES: usize = 4096;

/// Maximum consecutive zero-byte ring frames [`ShmLink::poll_rx`] skips in a
/// single call before yielding control (defends against empty-frame spin DoS).
const MAX_EMPTY_FRAMES_PER_POLL: usize = 64;

/// Maximum number of descriptors transferred in a single handshake response
/// (`map_fd` plus two directional wake descriptors).
const MAX_HANDSHAKE_FDS: usize = 3;

/// Handshake response status byte indicating acceptance.
const STATUS_OK: u8 = 0;

/// Wire encoding for no wake descriptors (busy-poll mode).
const WAKE_WIRE_NONE: u8 = 0;

/// Wire encoding for a Linux directional `eventfd` pair (`[map, c2s, s2c]`).
const WAKE_WIRE_EVENTFD: u8 = 1;

/// Wire encoding for a non-Linux unidirectional split pipe pair
/// (`[map, c2s_write, s2c_read]`).
const WAKE_WIRE_PIPE: u8 = 2;

/// Whether a shared-memory link uses kernel wakeup descriptors or pure
/// busy-polling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShmWakeMode {
    /// No wakeup descriptors (single mapping fd transferred). Use for
    /// busy-poll latency profiles where the event loop polls rings directly.
    None,
    /// Directional wakeup descriptors (`eventfd` pair on Linux, unidirectional
    /// split pipes created via [`ShmWake::pipe_pair`] on non-Linux Unix).
    ///
    /// # Linux untrusted-peer caveat
    ///
    /// On Linux, `eventfd` descriptors transferred via `SCM_RIGHTS` share the
    /// same kernel open file description (`struct file`), including its
    /// `O_NONBLOCK` flag. A hostile peer holding its end can clear `O_NONBLOCK`
    /// via `fcntl(F_SETFL, 0)` and cause subsequent `notify` / `drain` calls
    /// (including inside [`ShmLink::flush_tx`] and [`ShmLink::drain_wake`]) to
    /// block the calling thread (denial of service). Deployments exposing
    /// shared-memory links to untrusted peers on Linux should select
    /// [`ShmWakeMode::None`] (busy-poll) until unidirectional split-pipe
    /// wakeups are wired for Linux; see [`ShmWake`].
    #[default]
    Enabled,
}

/// Peer user-ID authorization policy applied during [`accept_shm`] and
/// [`connect_shm`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PeerUidRule {
    /// Require the peer's kernel-verified UID from `peer_credentials` to match
    /// the mapping file's [`ShmMapping::owner_uid`].
    ///
    /// On the server this checks `peer_cred.uid == server_mapping.owner_uid()`;
    /// on the client this checks `attached_mapping.owner_uid() == peer_cred.uid`
    /// so a peer cannot forward another user's descriptor.
    #[default]
    SameAsOwner,
    /// Require the peer's kernel-verified UID (and, on the client, the mapping
    /// file's owner UID) to equal this exact UID.
    Exact(u32),
    /// Accept any kernel-verified peer UID. Callers should inspect
    /// [`ShmHandshake::peer_cred`] and [`ShmHandshake::owner_uid`] themselves.
    Any,
}

/// Server-side settings for [`accept_shm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShmServerConfig {
    /// Ring capacity and maximum frame size for the newly created mapping.
    pub shm: ShmConfig,
    /// Bounded local receive/send staging queue limits for [`ShmLink`].
    pub limits: LinkLimits,
    /// Maximum wake mode offered by the server. If either side selects
    /// [`ShmWakeMode::None`], the handshake negotiates [`ShmWakeMode::None`].
    ///
    /// On Linux, [`ShmWakeMode::Enabled`] shares `eventfd` open file
    /// descriptions with the peer, so a hostile client can clear `O_NONBLOCK`
    /// and block wake reads/writes; set [`ShmWakeMode::None`] when serving
    /// untrusted Linux peers until Linux split-pipe wakeups are wired.
    pub wake: ShmWakeMode,
    /// Peer UID authorization rule checked before transmitting the mapping fd.
    pub peer_uid: PeerUidRule,
    /// Optional directory for an unlinked file-backed mapping created with
    /// [`ShmMapping::create_in`] instead of [`ShmMapping::create`].
    ///
    /// On Linux, `None` (the default) uses a pre-allocated, size-sealed
    /// `memfd` (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`). Regular files
    /// created with `Some(dir)` cannot carry `memfd` seals, so Linux clients
    /// must explicitly enable [`ShmClientConfig::allow_unsealed`].
    pub dir: Option<PathBuf>,
}

impl Default for ShmServerConfig {
    fn default() -> ShmServerConfig {
        ShmServerConfig {
            shm: ShmConfig::default(),
            limits: LinkLimits::default(),
            wake: ShmWakeMode::Enabled,
            peer_uid: PeerUidRule::SameAsOwner,
            dir: None,
        }
    }
}

/// Client-side settings for [`connect_shm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShmClientConfig {
    /// Bounded local receive/send staging queue limits for [`ShmLink`].
    pub limits: LinkLimits,
    /// Wake mode requested from the server. When set to [`ShmWakeMode::None`],
    /// a server response attempting to supply wake descriptors is rejected.
    /// When set to [`ShmWakeMode::Enabled`], the server may still negotiate
    /// [`ShmWakeMode::None`].
    pub wake: ShmWakeMode,
    /// Server UID and mapping owner UID authorization rule.
    pub peer_uid: PeerUidRule,
    /// Largest per-ring byte capacity this client will accept before calling
    /// `mmap` (clamped to [`MAX_RING_CAP`]).
    pub max_ring_cap: usize,
    /// On Linux, opt in to attaching unsealed regular-file mappings via
    /// [`ShmMapping::attach_unsealed`] (default `false`, requiring `memfd`
    /// size seals to prevent peer truncation `SIGBUS`).
    ///
    /// Non-Linux Unix platforms lack `memfd` size seals and always attach
    /// unsealed file-backed mappings; only attach descriptors from trusted
    /// peers on those platforms.
    pub allow_unsealed: bool,
}

impl Default for ShmClientConfig {
    fn default() -> ShmClientConfig {
        ShmClientConfig {
            limits: LinkLimits::default(),
            wake: ShmWakeMode::Enabled,
            peer_uid: PeerUidRule::SameAsOwner,
            max_ring_cap: MAX_RING_CAP,
            allow_unsealed: false,
        }
    }
}

/// Completed Unix-socket handshake result produced by [`accept_shm`] or
/// [`connect_shm`].
#[derive(Debug)]
pub struct ShmHandshake {
    link: ShmLink,
    peer_cred: PeerCred,
    owner_uid: u32,
    wake_mode: ShmWakeMode,
}

impl ShmHandshake {
    /// Consumes the handshake wrapper and returns the ready [`ShmLink`].
    pub fn into_link(self) -> ShmLink {
        self.link
    }

    /// Borrows the established [`ShmLink`].
    pub fn link(&self) -> &ShmLink {
        &self.link
    }

    /// Mutably borrows the established [`ShmLink`].
    pub fn link_mut(&mut self) -> &mut ShmLink {
        &mut self.link
    }

    /// Kernel-verified credentials of the peer connected to the Unix socket.
    pub fn peer_cred(&self) -> PeerCred {
        self.peer_cred
    }

    /// Owner user ID reported by `fstat` for the backing mapping descriptor.
    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    /// Negotiated wakeup mode attached to the link.
    pub fn wake_mode(&self) -> ShmWakeMode {
        self.wake_mode
    }
}

/// Directional wakeup handle owned by one end of an [`ShmLink`].
///
/// On Linux this pairs two `eventfd` [`ShmWake`] instances (`rx` to wait/drain
/// notifications from the peer, `tx` to notify the peer after publishing ring
/// frames or closing). On non-Linux Unix platforms this wraps one
/// unidirectional split pipe pair created via [`ShmWake::pipe_pair`] so each
/// endpoint holds only its own read and write pipe ends (distinct kernel open
/// file descriptions).
#[derive(Debug)]
pub struct ShmLinkWake {
    #[cfg(target_os = "linux")]
    rx: ShmWake,
    #[cfg(target_os = "linux")]
    tx: ShmWake,
    #[cfg(not(target_os = "linux"))]
    inner: ShmWake,
}

impl ShmLinkWake {
    /// Creates a connected `(server_wake, client_wake)` pair for in-process or
    /// custom-handoff setups.
    pub fn pair() -> io::Result<(ShmLinkWake, ShmLinkWake)> {
        #[cfg(target_os = "linux")]
        {
            let c2s = ShmWake::new()?;
            let s2c = ShmWake::new()?;
            let client_tx = ShmWake::from_fd(c2s.as_fd().try_clone_to_owned()?)?;
            let client_rx = ShmWake::from_fd(s2c.as_fd().try_clone_to_owned()?)?;
            Ok((
                ShmLinkWake { rx: c2s, tx: s2c },
                ShmLinkWake {
                    rx: client_rx,
                    tx: client_tx,
                },
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (c2s_read, c2s_write) = ShmWake::pipe_pair()?;
            let (s2c_read, s2c_write) = ShmWake::pipe_pair()?;
            let server = ShmLinkWake::from_pipe(c2s_read, s2c_write)?;
            let client = ShmLinkWake::from_pipe(s2c_read, c2s_write)?;
            Ok((server, client))
        }
    }

    /// Wraps a pair of Linux `eventfd` wakeup handles (`rx` inbound, `tx`
    /// outbound).
    #[cfg(target_os = "linux")]
    pub fn from_eventfds(rx: ShmWake, tx: ShmWake) -> ShmLinkWake {
        ShmLinkWake { rx, tx }
    }

    /// Wraps a non-Linux unidirectional split pipe pair (`rx_read` written by
    /// the peer, `tx_write` read by the peer).
    #[cfg(not(target_os = "linux"))]
    pub fn from_pipe(rx_read: OwnedFd, tx_write: OwnedFd) -> io::Result<ShmLinkWake> {
        Ok(ShmLinkWake {
            inner: ShmWake::from_pipe(rx_read, tx_write)?,
        })
    }

    /// Borrows the descriptor signaled when the peer writes frames or closes
    /// its outbound ring (for registration with an external poller).
    pub fn rx_fd(&self) -> BorrowedFd<'_> {
        #[cfg(target_os = "linux")]
        {
            self.rx.as_fd()
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.inner.read_fd()
        }
    }

    /// Borrows the descriptor written to notify the peer.
    pub fn tx_fd(&self) -> BorrowedFd<'_> {
        #[cfg(target_os = "linux")]
        {
            self.tx.as_fd()
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.inner.write_fd()
        }
    }

    /// Signals the peer without blocking. Saturated wakes succeed.
    pub fn notify(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.tx.notify()
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.inner.notify()
        }
    }

    /// Drains pending inbound wakeups without blocking.
    pub fn drain(&self) -> io::Result<u64> {
        #[cfg(target_os = "linux")]
        {
            self.rx.drain()
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.inner.drain()
        }
    }

    /// Waits up to `timeout` for a peer notification and drains it.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        {
            self.rx.wait(timeout)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.inner.wait(timeout)
        }
    }
}

/// First-in, first-out byte queue that retains its allocated capacity while
/// active (so warm links perform zero steady-state reallocations) and frees
/// all memory on [`WarmQueue::clear_and_reclaim`].
#[derive(Debug, Default)]
struct WarmQueue {
    bytes: VecDeque<u8>,
}

impl WarmQueue {
    fn new() -> WarmQueue {
        WarmQueue {
            bytes: VecDeque::new(),
        }
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn push(&mut self, data: &[u8]) {
        self.bytes.extend(data);
    }

    fn pop_into(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.bytes.len());
        let (first, second) = self.bytes.as_slices();
        let a = n.min(first.len());
        dst[..a].copy_from_slice(&first[..a]);
        dst[a..n].copy_from_slice(&second[..n - a]);
        self.consume(n);
        n
    }

    fn as_slices(&self) -> (&[u8], &[u8]) {
        self.bytes.as_slices()
    }

    fn consume(&mut self, n: usize) {
        let take = n.min(self.bytes.len());
        if take == self.bytes.len() {
            self.bytes.clear();
        } else {
            self.bytes.drain(..take);
        }
    }

    fn clear_and_reclaim(&mut self) {
        self.bytes = VecDeque::new();
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
}

/// Outcome of a single non-blocking inbound ring read step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RingStep {
    /// Copied this many (> 0) payload bytes into the inbound staging buffer.
    Bytes(usize),
    /// Read a valid zero-byte frame (contributes no stream bytes).
    EmptyFrame,
    /// Inbound ring currently has no unread frames and remains open.
    RingEmpty,
    /// Inbound ring reached graceful end-of-stream (`ReadStatus::Closed`).
    Eof,
    /// Peer violated the ring protocol; link latched faulted and closed.
    Faulted,
    /// Did not touch the ring because the link is closed, at EOF, or paused.
    Paused,
}

/// Single-stream shared-memory connection implementing [`Connection`].
///
/// Wraps a [`ShmSender`] and [`ShmReceiver`] pair with bounded local queues,
/// a reused `max_frame`-bounded staging buffer (`0` heap allocations once
/// warm), optional [`Budget`] share accounting, and an optional
/// [`ShmLinkWake`] handle (omitted for busy-poll latency operation).
///
/// [`ConnInfo::transport`] is set to [`Transport::Memory`].
pub struct ShmLink {
    info: ConnInfo,
    owner_uid: u32,
    peer_cred: Option<PeerCred>,
    limits: LinkLimits,
    sig: Signals,
    tx: ShmSender,
    rx: ShmReceiver,
    /// Reused staging buffer for [`ShmReceiver::try_read`]; holds the newest
    /// unread frame directly when `rx_stage_pos < rx_stage.len()`.
    rx_stage: Vec<u8>,
    /// Read offset inside `rx_stage` (`rx_stage_pos <= rx_stage.len()`).
    rx_stage_pos: usize,
    /// FIFO overflow for older unread inbound frames drained before the
    /// carrier called [`Connection::read`]. Empty on the single-frame fast path.
    recv: WarmQueue,
    /// Bounded outbound stream queue flushed into `tx` in chunks up to
    /// `tx.max_frame()`.
    send: WarmQueue,
    /// Reused staging buffer used only when an outbound chunk wraps across
    /// `send`'s two ring slices.
    tx_stage: Vec<u8>,
    budget: Budget,
    charge: Charge,
    charging_paused: bool,
    budget_write_blocked: bool,
    wake: Option<ShmLinkWake>,
    recv_eof: bool,
    send_fin: bool,
    tx_closed: bool,
    closed: bool,
    faulted: bool,
}

impl fmt::Debug for ShmLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShmLink")
            .field("id", &self.info.id)
            .field("owner_uid", &self.owner_uid)
            .field("peer_cred", &self.peer_cred)
            .field("limits", &self.limits)
            .field("rx_buffered", &self.rx_buffered())
            .field("tx_buffered", &self.send.len())
            .field("charged", &self.charge.bytes())
            .field("has_wake", &self.wake.is_some())
            .field("recv_eof", &self.recv_eof)
            .field("send_fin", &self.send_fin)
            .field("tx_closed", &self.tx_closed)
            .field("closed", &self.closed)
            .field("faulted", &self.faulted)
            .finish_non_exhaustive()
    }
}

impl Drop for ShmLink {
    fn drop(&mut self) {
        if !self.tx_closed {
            self.tx.close();
            self.tx_closed = true;
            self.notify_tx_wake();
        }
    }
}

impl ShmLink {
    /// Creates a link over `mapping` with default [`LinkLimits`] and an
    /// unlimited [`Budget`].
    ///
    /// [`ConnInfo::transport`] is set to [`Transport::Memory`].
    pub fn new(info: ConnInfo, mapping: ShmMapping) -> ShmLink {
        ShmLink::with_limits(info, mapping, LinkLimits::default())
    }

    /// Creates a link over `mapping` with explicit [`LinkLimits`] (zeros are
    /// raised to `1`) and an unlimited [`Budget`].
    pub fn with_limits(info: ConnInfo, mapping: ShmMapping, limits: LinkLimits) -> ShmLink {
        ShmLink::with_budget(info, mapping, limits, Budget::unlimited())
    }

    /// Creates a link over `mapping` with explicit [`LinkLimits`] and a
    /// [`Budget`] (typically a per-connection share from [`Budget::share`]).
    pub fn with_budget(
        info: ConnInfo,
        mapping: ShmMapping,
        limits: LinkLimits,
        budget: Budget,
    ) -> ShmLink {
        let owner_uid = mapping.owner_uid();
        let (tx, rx) = mapping.split();
        ShmLink::from_parts(info, tx, rx, owner_uid, limits, budget)
    }

    /// Creates a link from pre-split [`ShmSender`] and [`ShmReceiver`] halves.
    ///
    /// If either half has already latched a protocol fault, the link starts
    /// faulted and immediately queues [`ConnEvent::Closed`] with
    /// [`CloseReason::Failed`].
    pub fn from_parts(
        mut info: ConnInfo,
        tx: ShmSender,
        rx: ShmReceiver,
        owner_uid: u32,
        limits: LinkLimits,
        budget: Budget,
    ) -> ShmLink {
        info.transport = Transport::Memory;
        let limits = limits.usable();
        let pre_faulted = tx.is_faulted() || rx.is_faulted();
        let mut link = ShmLink {
            info,
            owner_uid,
            peer_cred: None,
            limits,
            sig: Signals::new(),
            tx,
            rx,
            rx_stage: Vec::new(),
            rx_stage_pos: 0,
            recv: WarmQueue::new(),
            send: WarmQueue::new(),
            tx_stage: Vec::new(),
            budget,
            charge: Charge::new(),
            charging_paused: false,
            budget_write_blocked: false,
            wake: None,
            recv_eof: false,
            send_fin: false,
            tx_closed: false,
            closed: false,
            faulted: false,
        };
        if pre_faulted {
            link.fault(&ShmError::Protocol("link already faulted"));
        }
        link
    }

    /// Attaches a directional [`ShmLinkWake`] handle to this link.
    pub fn with_wake(mut self, wake: ShmLinkWake) -> ShmLink {
        self.wake = Some(wake);
        self
    }

    /// Records the kernel-verified Unix-socket peer credentials on this link.
    pub fn with_peer_cred(mut self, cred: PeerCred) -> ShmLink {
        self.peer_cred = Some(cred);
        self
    }

    /// Replaces or clears the optional wakeup handle.
    pub fn set_wake(&mut self, wake: Option<ShmLinkWake>) {
        self.wake = wake;
    }

    /// Borrows the attached wakeup handle, or `None` in busy-poll mode.
    pub fn wake(&self) -> Option<&ShmLinkWake> {
        self.wake.as_ref()
    }

    /// Detaches and returns the optional wakeup handle.
    pub fn take_wake(&mut self) -> Option<ShmLinkWake> {
        self.wake.take()
    }

    /// Borrows the inbound wakeup descriptor for registration with an external
    /// poller, or `None` in busy-poll mode.
    pub fn rx_wake_fd(&self) -> Option<BorrowedFd<'_>> {
        self.wake.as_ref().map(ShmLinkWake::rx_fd)
    }

    /// Borrows the outbound wakeup descriptor, or `None` in busy-poll mode.
    pub fn tx_wake_fd(&self) -> Option<BorrowedFd<'_>> {
        self.wake.as_ref().map(ShmLinkWake::tx_fd)
    }

    /// Signals the peer without blocking, or returns `Ok(())` when no wake
    /// handle is attached (busy-poll mode).
    pub fn notify_peer(&self) -> io::Result<()> {
        match &self.wake {
            Some(wake) => wake.notify(),
            None => Ok(()),
        }
    }

    /// Drains pending inbound peer wakeups without blocking, returning `0`
    /// when no wake handle is attached.
    ///
    /// On Linux with an `eventfd` wake shared via `SCM_RIGHTS`, an untrusted
    /// peer can clear the shared open file description's `O_NONBLOCK` flag and
    /// cause `drain_wake` to block; use [`ShmWakeMode::None`] for untrusted
    /// Linux peers until Linux split-pipe wakeups are wired.
    pub fn drain_wake(&self) -> io::Result<u64> {
        match &self.wake {
            Some(wake) => wake.drain(),
            None => Ok(0),
        }
    }

    /// Waits up to `timeout` for a peer wakeup and drains it, immediately
    /// returning `Ok(false)` without blocking when no wake handle is attached.
    pub fn wait_wake(&self, timeout: Duration) -> io::Result<bool> {
        match &self.wake {
            Some(wake) => wake.wait(timeout),
            None => Ok(false),
        }
    }

    /// Replaces the [`Budget`] charged for this link's buffered bytes.
    ///
    /// Releases any active charge against the previous budget before charging
    /// currently buffered bytes (up to available room) against `budget`.
    pub fn set_budget(&mut self, budget: Budget) {
        self.charge.shrink(0);
        self.budget = budget;
        if !self.charging_paused {
            self.charge_up_to_room();
        }
        self.maybe_wake_budget_writer();
    }

    /// Temporarily releases this link's [`Charge`] and pauses automatic
    /// charging while a carrier sharing the same [`Budget`] share runs
    /// `drive` / `deliver`, preventing double-counting of in-turn bytes.
    ///
    /// Pair every call with [`ShmLink::charge_buffers`] immediately after the
    /// carrier finishes its turn.
    pub fn uncharge_buffers(&mut self) {
        self.charge.shrink(0);
        self.charging_paused = true;
    }

    /// Resumes automatic budget accounting after
    /// [`ShmLink::uncharge_buffers`] and charges currently buffered bytes up
    /// to available room in the configured [`Budget`].
    pub fn charge_buffers(&mut self) {
        self.charging_paused = false;
        self.charge_up_to_room();
        self.maybe_wake_budget_writer();
    }

    /// Signals [`ConnEvent::Writable`] if a prior write was cut short by the
    /// [`Budget`] (for example, while a sibling connection filled the shared
    /// server budget) and room is now available.
    pub fn notify_budget_writable(&mut self) {
        self.maybe_wake_budget_writer();
    }

    /// Kernel-verified peer credentials recorded during handshake, if any.
    pub fn peer_cred(&self) -> Option<PeerCred> {
        self.peer_cred
    }

    /// Owner user ID reported by `fstat` for the backing mapping descriptor.
    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    /// Maximum single-frame payload byte length on the outbound ring.
    pub fn max_frame(&self) -> usize {
        self.tx.max_frame()
    }

    /// Per-ring byte capacity of the outbound shared-memory ring.
    pub fn ring_capacity(&self) -> usize {
        self.tx.capacity()
    }

    /// Configured queue limits (with zeros raised to `1`).
    pub fn limits(&self) -> LinkLimits {
        self.limits
    }

    /// Whether this link latched a shared-memory protocol fault.
    pub fn is_faulted(&self) -> bool {
        self.faulted
    }

    /// Whether this link has been closed (locally, via [`fail`](Self::fail),
    /// or due to a protocol fault).
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether the outbound shared-memory ring's `closed` flag has been
    /// published.
    pub fn tx_ring_closed(&self) -> bool {
        self.tx_closed
    }

    /// Bytes currently held inside this link's receive and send staging
    /// queues (bytes awaiting [`Connection::read`] plus bytes awaiting
    /// [`ShmLink::flush_tx`]).
    pub fn buffered(&self) -> usize {
        self.buffered_bytes()
    }

    /// Buffered bytes kept outside any external [`BlockPool`](crate::BlockPool)
    /// (identical to [`ShmLink::buffered`]).
    pub fn unpooled_buffered(&self) -> usize {
        self.buffered_bytes()
    }

    /// Bytes currently held in this link's internal [`Charge`].
    pub fn charged(&self) -> usize {
        self.charge.bytes()
    }

    /// Whether outbound bytes are queued waiting for [`ShmLink::flush_tx`].
    pub fn has_output(&self) -> bool {
        !self.send.is_empty()
    }

    /// Whether the single stream is currently open for outbound writes.
    pub fn can_write_stream(&self) -> bool {
        !self.closed && !self.send_fin
    }

    /// Whether a prior [`Connection::write`] was cut short due to [`Budget`]
    /// exhaustion rather than `limits.send`.
    pub fn budget_write_blocked(&self) -> bool {
        self.budget_write_blocked
    }

    /// Whether the local sending side finished and every queued outbound byte
    /// has been flushed into the shared-memory ring.
    pub fn wants_write_shutdown(&self) -> bool {
        self.send_fin && self.send.is_empty()
    }

    /// Whether the connection is over and every outbound byte and close marker
    /// has been flushed to shared memory, so the link can be dropped.
    ///
    /// Callers should drain any remaining inbound bytes with
    /// [`Connection::read`] (until [`Read::End`], [`Read::Blocked`], or
    /// [`StreamError::Closed`]) before dropping the link when this turns true.
    pub fn wants_shutdown(&self) -> bool {
        self.faulted || (self.send.is_empty() && self.tx_closed && (self.closed || self.recv_eof))
    }

    /// Whether inbound ring polling is paused because the receive buffer has
    /// reached `limits.recv` or the configured [`Budget`] currently has zero
    /// room.
    pub fn read_paused(&self) -> bool {
        if self.closed || self.recv_eof {
            return false;
        }
        if self.rx_buffered() >= self.limits.recv {
            return true;
        }
        !self.charging_paused && self.budget.limit().is_some() && self.budget.room() == 0
    }

    /// Releases idle heap capacity held by the internal staging buffers and
    /// queues when their corresponding direction holds zero queued bytes.
    pub fn reclaim_idle(&mut self) {
        if self.rx_buffered() == 0 {
            self.recv.clear_and_reclaim();
            self.rx_stage = Vec::new();
            self.rx_stage_pos = 0;
        }
        if self.send.is_empty() {
            self.send.clear_and_reclaim();
            self.tx_stage = Vec::new();
        }
    }

    /// Fails the connection with [`CloseReason::Failed`], drops all queued
    /// inbound and outbound bytes, immediately releases the [`Budget`] charge
    /// to `0`, and publishes the outbound ring close marker.
    pub fn fail(&mut self, reason: &str) {
        self.abort_with_reason(reason.to_string(), false);
    }

    /// Attempts to read at most **one** frame from the inbound shared-memory
    /// ring without blocking.
    ///
    /// On the common path where `rx_stage` is empty, the frame stays directly
    /// in `rx_stage` and [`Connection::read`] reads straight from it without
    /// copying through the overflow queue or allocating once warm.
    ///
    /// Returns `true` if payload bytes arrived, graceful EOF was observed, or
    /// the peer triggered a protocol fault.
    pub fn read_ring(&mut self) -> bool {
        matches!(
            self.read_ring_step(),
            RingStep::Bytes(_) | RingStep::Eof | RingStep::Faulted
        )
    }

    /// Drains pending frames from the inbound shared-memory ring without
    /// blocking until the ring is empty, [`ShmLink::read_paused`] turns true,
    /// EOF or a protocol fault occurs, or the per-call frame cap is reached.
    ///
    /// Consecutive zero-byte frames are bounded so a hostile peer cannot spin
    /// the calling thread. Does not automatically notify the peer wake handle
    /// (avoiding spurious wakes on request/reply workloads); callers wanting
    /// explicit credit-return notifications may invoke [`ShmLink::notify_peer`].
    ///
    /// Returns `true` if any payload bytes arrived, EOF was observed, or the
    /// link faulted.
    pub fn poll_rx(&mut self) -> bool {
        let mut progressed = false;
        let mut frames = 0usize;
        let mut empty_run = 0usize;
        while frames < MAX_POLL_FRAMES {
            match self.read_ring_step() {
                RingStep::Bytes(_) => {
                    progressed = true;
                    frames += 1;
                    empty_run = 0;
                }
                RingStep::EmptyFrame => {
                    frames += 1;
                    empty_run += 1;
                    if empty_run >= MAX_EMPTY_FRAMES_PER_POLL {
                        break;
                    }
                }
                RingStep::Eof | RingStep::Faulted => {
                    progressed = true;
                    break;
                }
                RingStep::RingEmpty | RingStep::Paused => break,
            }
        }
        progressed
    }

    /// Flushes queued outbound bytes into the outbound shared-memory ring in
    /// chunks of at most [`ShmLink::max_frame`] without blocking.
    ///
    /// Contiguous slices at the front of the send queue are passed straight to
    /// [`ShmSender::try_write`] without copying; chunks straddling the queue
    /// wrap boundary reuse an internal staging buffer (`0` allocations once
    /// warm). If the local stream finished or closed cleanly and the send
    /// queue empties, publishes [`ShmSender::close`]. Notifies the optional
    /// peer wake handle strictly *after* publishing frames or closing.
    ///
    /// On Linux with an `eventfd` wake shared via `SCM_RIGHTS`, an untrusted
    /// peer can clear the shared open file description's `O_NONBLOCK` flag and
    /// cause the post-publish wake write to block; use [`ShmWakeMode::None`]
    /// for untrusted Linux peers until Linux split-pipe wakeups are wired.
    ///
    /// Returns `true` if bytes were published, the outbound ring was closed,
    /// a protocol fault occurred, or a waiting writer was woken.
    pub fn flush_tx(&mut self) -> bool {
        if self.faulted {
            return false;
        }
        let mut wrote_any = false;
        let chunk_max = self.tx.max_frame();
        while !self.send.is_empty() {
            if self.tx_closed {
                self.fault(&ShmError::Closed);
                return true;
            }
            let want = self.send.len().min(chunk_max);
            let write_res = {
                let (first, second) = self.send.as_slices();
                if first.len() >= want {
                    self.tx.try_write(&first[..want])
                } else {
                    let take_second = want - first.len();
                    self.tx_stage.clear();
                    self.tx_stage.extend_from_slice(first);
                    self.tx_stage.extend_from_slice(&second[..take_second]);
                    self.tx.try_write(&self.tx_stage)
                }
            };
            self.tx_stage.clear();
            match write_res {
                Ok(true) => {
                    self.send.consume(want);
                    wrote_any = true;
                }
                Ok(false) => break,
                Err(err) => {
                    self.fault(&err);
                    return true;
                }
            }
        }

        let mut woke_writer = false;
        if wrote_any {
            self.shrink_charge_to_held();
            if self.budget_write_blocked {
                woke_writer = self.maybe_wake_budget_writer();
            } else if !self.closed
                && !self.send_fin
                && self.send.len() <= self.limits.send / 2
                && self.sig.writer_waiting()
            {
                self.sig.room();
                woke_writer = true;
            }
        } else {
            woke_writer = self.maybe_wake_budget_writer();
        }

        let mut closed_now = false;
        if (self.send_fin || self.closed) && self.send.is_empty() && !self.tx_closed {
            self.tx.close();
            self.tx_closed = true;
            closed_now = true;
        }

        if wrote_any || closed_now {
            self.notify_tx_wake();
        }

        wrote_any || closed_now || woke_writer
    }

    /// Convenience non-blocking step running [`ShmLink::poll_rx`] followed by
    /// [`ShmLink::flush_tx`]. Returns `true` if either made progress.
    pub fn step(&mut self) -> bool {
        let rx = self.poll_rx();
        let tx = self.flush_tx();
        rx || tx
    }

    fn rx_buffered(&self) -> usize {
        self.recv.len() + (self.rx_stage.len() - self.rx_stage_pos)
    }

    fn buffered_bytes(&self) -> usize {
        self.rx_buffered() + self.send.len()
    }

    fn read_ring_step(&mut self) -> RingStep {
        if self.closed || self.recv_eof || self.read_paused() {
            return RingStep::Paused;
        }
        if self.rx_stage_pos < self.rx_stage.len() {
            self.recv.push(&self.rx_stage[self.rx_stage_pos..]);
            self.rx_stage.clear();
            self.rx_stage_pos = 0;
        }
        match self.rx.try_read(&mut self.rx_stage) {
            Ok(ReadStatus::Frame) => {
                self.rx_stage_pos = 0;
                let len = self.rx_stage.len();
                if len == 0 {
                    return RingStep::EmptyFrame;
                }
                if !self.charging_paused && self.budget.limit().is_some() {
                    let held = self.buffered_bytes();
                    if !self.charge.hold(&self.budget, held) {
                        let fits = held.min(self.charge.bytes().saturating_add(self.budget.room()));
                        if fits > self.charge.bytes() {
                            let _ = self.charge.hold(&self.budget, fits);
                        }
                    }
                }
                self.sig.data_ready();
                RingStep::Bytes(len)
            }
            Ok(ReadStatus::Empty) => RingStep::RingEmpty,
            Ok(ReadStatus::Closed) => {
                self.recv_eof = true;
                self.sig.data_ready();
                RingStep::Eof
            }
            Err(err) => {
                self.fault(&err);
                RingStep::Faulted
            }
        }
    }

    fn shrink_charge_to_held(&mut self) {
        if self.charging_paused {
            return;
        }
        let held = self.buffered_bytes();
        if held < self.charge.bytes() {
            self.charge.shrink(held);
        }
    }

    fn charge_up_to_room(&mut self) {
        if self.budget.limit().is_none() {
            self.charge.shrink(0);
            return;
        }
        let held = self.buffered_bytes();
        let charged = self.charge.bytes();
        if held <= charged {
            self.charge.shrink(held);
            return;
        }
        let fits = held.min(charged.saturating_add(self.budget.room()));
        if fits > charged {
            let _ = self.charge.hold(&self.budget, fits);
        }
    }

    fn maybe_wake_budget_writer(&mut self) -> bool {
        let uncharged_debt = self.buffered_bytes().saturating_sub(self.charge.bytes());
        if self.budget_write_blocked
            && !self.closed
            && !self.send_fin
            && self.send.len() < self.limits.send
            && (self.charging_paused || self.budget.room() > uncharged_debt)
        {
            self.budget_write_blocked = false;
            if self.sig.writer_waiting() {
                self.sig.room();
                return true;
            }
        }
        false
    }

    fn notify_tx_wake(&self) {
        if let Some(wake) = &self.wake {
            let _ = wake.notify();
        }
    }

    fn fault(&mut self, err: &ShmError) {
        self.abort_with_reason(err.to_string(), true);
    }

    fn abort_with_reason(&mut self, reason: String, mark_faulted: bool) {
        self.recv.clear_and_reclaim();
        self.rx_stage = Vec::new();
        self.rx_stage_pos = 0;
        self.send.clear_and_reclaim();
        self.tx_stage = Vec::new();
        self.charge.shrink(0);
        self.charging_paused = false;
        self.budget_write_blocked = false;
        self.recv_eof = false;
        if mark_faulted {
            self.faulted = true;
        }
        if !self.tx_closed {
            self.tx.close();
            self.tx_closed = true;
            self.notify_tx_wake();
        }
        // Withdraw any pending `Readable` now that unread inbound bytes were dropped.
        self.sig.read_blocked();
        self.shut(CloseReason::Failed(reason));
    }

    fn shut(&mut self, reason: CloseReason) {
        if !self.closed {
            self.closed = true;
            self.budget_write_blocked = false;
            self.sig.close(reason);
        }
    }
}

impl Connection for ShmLink {
    fn info(&self) -> &ConnInfo {
        &self.info
    }

    fn is_multi_stream(&self) -> bool {
        false
    }

    fn in_early_data(&self) -> bool {
        false
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.sig.poll()
    }

    fn open(&mut self, _kind: StreamKind) -> Result<StreamId, StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        Err(StreamError::Unsupported)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if self.rx_buffered() > 0 && !buf.is_empty() {
            let mut copied = 0usize;
            if !self.recv.is_empty() {
                copied = self.recv.pop_into(buf);
            }
            if copied < buf.len() && self.rx_stage_pos < self.rx_stage.len() {
                let rem = &self.rx_stage[self.rx_stage_pos..];
                let take = (buf.len() - copied).min(rem.len());
                buf[copied..copied + take].copy_from_slice(&rem[..take]);
                self.rx_stage_pos += take;
                copied += take;
                if self.rx_stage_pos == self.rx_stage.len() {
                    self.rx_stage.clear();
                    self.rx_stage_pos = 0;
                }
            }
            self.shrink_charge_to_held();
            self.maybe_wake_budget_writer();
            return Ok(Read::Data(copied));
        }
        if self.rx_buffered() == 0 && self.recv_eof {
            return Ok(Read::End);
        }
        if self.closed {
            return Err(StreamError::Closed);
        }
        self.sig.read_blocked();
        Ok(Read::Blocked)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if self.send_fin {
            return Err(StreamError::Finished);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let limit_room = self.limits.send.saturating_sub(self.send.len());
        let want = limit_room.min(data.len());
        if want == 0 {
            self.sig.write_short();
            self.budget_write_blocked = false;
            return Ok(0);
        }
        let n = if self.charging_paused || self.budget.limit().is_none() {
            want
        } else {
            let held = self.buffered_bytes();
            let Some(target) = held.checked_add(want) else {
                self.sig.write_short();
                self.budget_write_blocked = true;
                return Ok(0);
            };
            if self.charge.hold(&self.budget, target) {
                want
            } else {
                let charged = self.charge.bytes();
                let uncharged_debt = held.saturating_sub(charged);
                let avail = self.budget.room().saturating_sub(uncharged_debt);
                let fit = avail.min(want);
                if fit > 0 && self.charge.hold(&self.budget, held.saturating_add(fit)) {
                    fit
                } else {
                    0
                }
            }
        };
        if n > 0 {
            self.send.push(&data[..n]);
        }
        if n < data.len() {
            self.sig.write_short();
            self.budget_write_blocked = n < want;
        } else {
            self.budget_write_blocked = false;
        }
        Ok(n)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if self.send_fin {
            return Err(StreamError::Finished);
        }
        self.send_fin = true;
        self.budget_write_blocked = false;
        Ok(())
    }

    fn reset(&mut self, _stream: StreamId, code: u64) {
        self.close(code, b"");
    }

    fn stop(&mut self, _stream: StreamId, code: u64) {
        self.close(code, b"");
    }

    fn close(&mut self, _code: u64, _reason: &[u8]) {
        self.shut(CloseReason::Local);
    }
}

/// Server side of the Unix-socket shared-memory handshake.
///
/// Authenticates the connected peer via kernel
/// [`peer_credentials`](zr_io::shm::peer_credentials), reads and
/// validates the 16-byte client request (rejecting any unexpected `SCM_RIGHTS`
/// descriptors), creates the owner-only (`0600`) mapping (a pre-allocated,
/// size-sealed `memfd` on Linux unless [`ShmServerConfig::dir`] is set),
/// verifies [`ShmServerConfig::peer_uid`] **before** sending any file
/// descriptor, transfers the mapping descriptor (plus optional directional
/// wake descriptors) over `SCM_RIGHTS`, and drops the local copy of the
/// mapping descriptor once transferred.
///
/// Callers should configure socket read/write timeouts on `stream` before
/// calling when facing untrusted peers. On Linux, configure
/// [`ShmWakeMode::None`] in [`ShmServerConfig::wake`] when serving untrusted
/// peers: shared `eventfd` descriptors share one kernel `O_NONBLOCK` flag that
/// a hostile peer can clear to block `flush_tx` or `drain_wake` until Linux
/// split-pipe wakeups are wired.
pub fn accept_shm(
    stream: &UnixStream,
    info: ConnInfo,
    config: &ShmServerConfig,
    budget: Budget,
) -> Result<ShmHandshake, ShmError> {
    let _ = config.shm.validate()?;
    let peer_cred = peer_credentials(stream)?;
    if let PeerUidRule::Exact(expected) = config.peer_uid
        && peer_cred.uid != expected
    {
        return Err(ShmError::Permissions("peer uid rejected by server policy"));
    }

    let req = read_exact_no_fds(stream)?;
    let client_wake = decode_request(&req)?;

    let (mapping, map_fd) = match &config.dir {
        Some(dir) => ShmMapping::create_in(dir, config.shm)?,
        None => ShmMapping::create(config.shm)?,
    };
    let owner_uid = mapping.owner_uid();
    if let PeerUidRule::SameAsOwner = config.peer_uid
        && peer_cred.uid != owner_uid
    {
        return Err(ShmError::Permissions(
            "peer uid does not match mapping owner uid",
        ));
    }

    let header = mapping.header();
    let ring_cap_u32 = u32::try_from(header.cap)
        .map_err(|_| ShmError::Protocol("ring capacity exceeds u32 handshake field"))?;
    let max_frame_u32 = u32::try_from(header.max_frame)
        .map_err(|_| ShmError::Protocol("max frame exceeds u32 handshake field"))?;

    let negotiated = match (config.wake, client_wake) {
        (ShmWakeMode::Enabled, ShmWakeMode::Enabled) => ShmWakeMode::Enabled,
        _ => ShmWakeMode::None,
    };

    let server_wake = match negotiated {
        ShmWakeMode::None => {
            let resp = encode_response(WAKE_WIRE_NONE, ring_cap_u32, max_frame_u32);
            send_all_with_fds(stream, &resp, &[map_fd.as_fd()])?;
            None
        }
        ShmWakeMode::Enabled => {
            #[cfg(target_os = "linux")]
            {
                let c2s = ShmWake::new()?;
                let s2c = ShmWake::new()?;
                let resp = encode_response(WAKE_WIRE_EVENTFD, ring_cap_u32, max_frame_u32);
                send_all_with_fds(stream, &resp, &[map_fd.as_fd(), c2s.as_fd(), s2c.as_fd()])?;
                Some(ShmLinkWake::from_eventfds(c2s, s2c))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let (c2s_read, c2s_write) = ShmWake::pipe_pair()?;
                let (s2c_read, s2c_write) = ShmWake::pipe_pair()?;
                let wake = ShmLinkWake::from_pipe(c2s_read, s2c_write)?;
                let resp = encode_response(WAKE_WIRE_PIPE, ring_cap_u32, max_frame_u32);
                send_all_with_fds(
                    stream,
                    &resp,
                    &[map_fd.as_fd(), c2s_write.as_fd(), s2c_read.as_fd()],
                )?;
                // `c2s_write` and `s2c_read` are dropped here so each side
                // holds only its own pipe ends.
                Some(wake)
            }
        }
    };
    drop(map_fd);

    let mut link =
        ShmLink::with_budget(info, mapping, config.limits, budget).with_peer_cred(peer_cred);
    if let Some(wake) = server_wake {
        link = link.with_wake(wake);
    }

    Ok(ShmHandshake {
        link,
        peer_cred,
        owner_uid,
        wake_mode: negotiated,
    })
}

/// Client side of the Unix-socket shared-memory handshake.
///
/// Checks the server's kernel
/// [`peer_credentials`](zr_io::shm::peer_credentials), sends the 16-byte client
/// request, receives the 24-byte server response and `SCM_RIGHTS` descriptors,
/// checks `ring_cap` against [`ShmClientConfig::max_ring_cap`] and validates
/// the received descriptor's regular-file type, owner UID, and exact byte
/// length via `fstat` strictly before calling `mmap`, attaches via
/// [`ShmMapping::attach`] (requiring `memfd` size seals on Linux unless
/// [`ShmClientConfig::allow_unsealed`] is `true`; non-Linux platforms always
/// attach unsealed regular files), verifies the post-attach header and
/// authoritative `mapping.owner_uid()` against [`ShmClientConfig::peer_uid`],
/// and drops the received mapping descriptor after `mmap`.
///
/// Callers should configure socket read/write timeouts on `stream` before
/// calling when facing untrusted servers.
pub fn connect_shm(
    stream: &UnixStream,
    info: ConnInfo,
    config: &ShmClientConfig,
    budget: Budget,
) -> Result<ShmHandshake, ShmError> {
    let peer_cred = peer_credentials(stream)?;
    if let PeerUidRule::Exact(expected) = config.peer_uid
        && peer_cred.uid != expected
    {
        return Err(ShmError::Permissions(
            "server uid rejected by client policy",
        ));
    }

    let req = encode_request(config.wake);
    write_all_nosigpipe(stream, &req)?;

    let (resp, mut fds) = read_response_with_fds(stream)?;
    let parsed = decode_response(&resp)?;

    if config.wake == ShmWakeMode::None && parsed.wake_wire != WAKE_WIRE_NONE {
        return Err(ShmError::Protocol(
            "server returned wake descriptors when client requested none",
        ));
    }

    let cap_limit = config.max_ring_cap.min(MAX_RING_CAP);
    if !(MIN_RING_CAP..=cap_limit).contains(&parsed.ring_cap) {
        return Err(ShmError::Protocol(
            "server ring capacity outside client bounds",
        ));
    }
    let expected_len =
        mapping_size(parsed.ring_cap).ok_or(ShmError::Protocol("invalid server ring capacity"))?;
    let expected_len_u64 =
        u64::try_from(expected_len).map_err(|_| ShmError::Protocol("mapping size exceeds u64"))?;

    let expected_fds = match parsed.wake_wire {
        WAKE_WIRE_NONE => 1,
        WAKE_WIRE_EVENTFD => {
            #[cfg(target_os = "linux")]
            {
                3
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(ShmError::Protocol(
                    "eventfd wake mode is only supported on Linux",
                ));
            }
        }
        WAKE_WIRE_PIPE => {
            #[cfg(not(target_os = "linux"))]
            {
                3
            }
            #[cfg(target_os = "linux")]
            {
                return Err(ShmError::Protocol(
                    "pipe wake mode is not supported on Linux handshake",
                ));
            }
        }
        _ => return Err(ShmError::Protocol("unknown wake mode")),
    };

    if fds.len() != expected_fds {
        return Err(ShmError::Protocol(
            "unexpected descriptor count in handshake response",
        ));
    }

    let mut drain = fds.drain(..);
    let map_fd = drain
        .next()
        .ok_or(ShmError::Protocol("missing mapping descriptor"))?;

    // Pre-validate descriptor type, owner UID, and exact byte length via
    // `fstat` strictly before calling `mmap` so a hostile server cannot coax
    // the client into mapping an oversized or foreign-owned file. Post-attach
    // header and owner UID checks below remain authoritative (after Linux
    // `F_GET_SEALS` verification inside `ShmMapping::attach`).
    let map_file = File::from(map_fd);
    let meta = map_file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(ShmError::Permissions("mapping fd is not a regular file"));
    }
    check_client_owner_uid(config.peer_uid, peer_cred.uid, meta.uid())?;
    if meta.len() != expected_len_u64 {
        return Err(ShmError::Protocol(
            "mapping file size disagrees with handshake response",
        ));
    }

    let mapping = attach_client_mapping(map_file.as_fd(), config.allow_unsealed)?;
    drop(map_file);

    let header = mapping.header();
    if header.cap != parsed.ring_cap || header.max_frame != parsed.max_frame {
        return Err(ShmError::Protocol(
            "handshake response disagrees with mapping header",
        ));
    }

    let owner_uid = mapping.owner_uid();
    check_client_owner_uid(config.peer_uid, peer_cred.uid, owner_uid)?;

    let (wake_mode, client_wake) = match parsed.wake_wire {
        WAKE_WIRE_NONE => (ShmWakeMode::None, None),
        #[cfg(target_os = "linux")]
        WAKE_WIRE_EVENTFD => {
            let c2s_fd = drain
                .next()
                .ok_or(ShmError::Protocol("missing c2s wake descriptor"))?;
            let s2c_fd = drain
                .next()
                .ok_or(ShmError::Protocol("missing s2c wake descriptor"))?;
            let tx = ShmWake::from_fd(c2s_fd)?;
            let rx = ShmWake::from_fd(s2c_fd)?;
            (
                ShmWakeMode::Enabled,
                Some(ShmLinkWake::from_eventfds(rx, tx)),
            )
        }
        #[cfg(not(target_os = "linux"))]
        WAKE_WIRE_PIPE => {
            let c2s_write = drain
                .next()
                .ok_or(ShmError::Protocol("missing c2s pipe descriptor"))?;
            let s2c_read = drain
                .next()
                .ok_or(ShmError::Protocol("missing s2c pipe descriptor"))?;
            let wake = ShmLinkWake::from_pipe(s2c_read, c2s_write)?;
            (ShmWakeMode::Enabled, Some(wake))
        }
        _ => return Err(ShmError::Protocol("unsupported wake mode")),
    };

    let mut link =
        ShmLink::with_budget(info, mapping, config.limits, budget).with_peer_cred(peer_cred);
    if let Some(wake) = client_wake {
        link = link.with_wake(wake);
    }

    Ok(ShmHandshake {
        link,
        peer_cred,
        owner_uid,
        wake_mode,
    })
}

fn check_client_owner_uid(
    rule: PeerUidRule,
    peer_uid: u32,
    owner_uid: u32,
) -> Result<(), ShmError> {
    match rule {
        PeerUidRule::SameAsOwner if owner_uid != peer_uid => Err(ShmError::Permissions(
            "mapping owner uid does not match server socket uid",
        )),
        PeerUidRule::Exact(expected) if owner_uid != expected => Err(ShmError::Permissions(
            "mapping owner uid does not match expected server uid",
        )),
        PeerUidRule::SameAsOwner | PeerUidRule::Exact(_) | PeerUidRule::Any => Ok(()),
    }
}

fn attach_client_mapping(fd: BorrowedFd<'_>, allow_unsealed: bool) -> Result<ShmMapping, ShmError> {
    #[cfg(target_os = "linux")]
    {
        if allow_unsealed {
            ShmMapping::attach_unsealed(fd, Role::Client)
        } else {
            ShmMapping::attach(fd, Role::Client)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Non-Linux platforms lack memfd size seals; explicitly invoke
        // `attach_unsealed` so the unsealed contract stays visible.
        let _ = allow_unsealed;
        ShmMapping::attach_unsealed(fd, Role::Client)
    }
}

/// Decoded fields of a validated version-1 handshake response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedResponse {
    wake_wire: u8,
    ring_cap: usize,
    max_frame: usize,
}

fn encode_request(wake: ShmWakeMode) -> [u8; HANDSHAKE_REQ_LEN] {
    let mut buf = [0u8; HANDSHAKE_REQ_LEN];
    buf[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
    buf[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
    buf[12] = match wake {
        ShmWakeMode::None => 0,
        ShmWakeMode::Enabled => 1,
    };
    buf
}

fn decode_request(req: &[u8; HANDSHAKE_REQ_LEN]) -> Result<ShmWakeMode, ShmError> {
    if req[0..8] != HANDSHAKE_MAGIC {
        return Err(ShmError::Protocol("invalid handshake request magic"));
    }
    let version = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
    if version != HANDSHAKE_VERSION {
        return Err(ShmError::Protocol("unsupported handshake request version"));
    }
    if req[13] != 0 || req[14] != 0 || req[15] != 0 {
        return Err(ShmError::Protocol(
            "non-zero reserved bytes in handshake request",
        ));
    }
    match req[12] {
        0 => Ok(ShmWakeMode::None),
        1 => Ok(ShmWakeMode::Enabled),
        _ => Err(ShmError::Protocol("invalid requested wake mode")),
    }
}

fn encode_response(wake_wire: u8, ring_cap: u32, max_frame: u32) -> [u8; HANDSHAKE_RESP_LEN] {
    let mut buf = [0u8; HANDSHAKE_RESP_LEN];
    buf[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
    buf[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
    buf[12] = STATUS_OK;
    buf[13] = wake_wire;
    buf[16..20].copy_from_slice(&ring_cap.to_le_bytes());
    buf[20..24].copy_from_slice(&max_frame.to_le_bytes());
    buf
}

fn decode_response(resp: &[u8; HANDSHAKE_RESP_LEN]) -> Result<ParsedResponse, ShmError> {
    if resp[0..8] != HANDSHAKE_MAGIC {
        return Err(ShmError::Protocol("invalid handshake response magic"));
    }
    let version = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
    if version != HANDSHAKE_VERSION {
        return Err(ShmError::Protocol("unsupported handshake response version"));
    }
    if resp[12] != STATUS_OK {
        return Err(ShmError::Protocol("server refused shared-memory handshake"));
    }
    if resp[14] != 0 || resp[15] != 0 {
        return Err(ShmError::Protocol(
            "non-zero reserved bytes in handshake response",
        ));
    }
    let wake_wire = resp[13];
    if !matches!(
        wake_wire,
        WAKE_WIRE_NONE | WAKE_WIRE_EVENTFD | WAKE_WIRE_PIPE
    ) {
        return Err(ShmError::Protocol(
            "unknown wake mode in handshake response",
        ));
    }
    let ring_cap_u32 = u32::from_le_bytes([resp[16], resp[17], resp[18], resp[19]]);
    let max_frame_u32 = u32::from_le_bytes([resp[20], resp[21], resp[22], resp[23]]);
    let ring_cap = usize::try_from(ring_cap_u32)
        .map_err(|_| ShmError::Protocol("ring capacity exceeds addressable size"))?;
    let max_frame = usize::try_from(max_frame_u32)
        .map_err(|_| ShmError::Protocol("max frame exceeds addressable size"))?;
    Ok(ParsedResponse {
        wake_wire,
        ring_cap,
        max_frame,
    })
}

fn write_all_nosigpipe(stream: &UnixStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = send_fds(stream, buf, &[])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "handshake write returned zero bytes",
            ));
        }
        buf = &buf[n..];
    }
    Ok(())
}

fn send_all_with_fds(stream: &UnixStream, buf: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let sent = send_fds(stream, buf, fds)?;
    if sent == 0 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "handshake response wrote zero bytes",
        ));
    }
    if sent < buf.len() {
        write_all_nosigpipe(stream, &buf[sent..])?;
    }
    Ok(())
}

fn read_exact_no_fds(stream: &UnixStream) -> io::Result<[u8; HANDSHAKE_REQ_LEN]> {
    let mut buf = [0u8; HANDSHAKE_REQ_LEN];
    let mut read = 0usize;
    while read < buf.len() {
        let (n, fds) = recv_fds(stream, &mut buf[read..], 0)?;
        if !fds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected file descriptor in handshake request",
            ));
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated shared-memory handshake request",
            ));
        }
        read += n;
    }
    Ok(buf)
}

fn read_response_with_fds(
    stream: &UnixStream,
) -> io::Result<([u8; HANDSHAKE_RESP_LEN], Vec<OwnedFd>)> {
    let mut buf = [0u8; HANDSHAKE_RESP_LEN];
    let mut read = 0usize;
    let mut collected = Vec::new();
    while read < buf.len() {
        // Once ancillary descriptors have arrived, disallow any additional
        // descriptors on trailing stream fragments.
        let max_fds = if collected.is_empty() {
            MAX_HANDSHAKE_FDS
        } else {
            0
        };
        let (n, fds) = recv_fds(stream, &mut buf[read..], max_fds)?;
        if !fds.is_empty() {
            collected.extend(fds);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated shared-memory handshake response",
            ));
        }
        read += n;
    }
    Ok((buf, collected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_request_round_trip_and_validation() {
        for mode in [ShmWakeMode::None, ShmWakeMode::Enabled] {
            let enc = encode_request(mode);
            assert_eq!(decode_request(&enc).unwrap(), mode);
        }

        let mut bad_magic = encode_request(ShmWakeMode::None);
        bad_magic[0] ^= 0xff;
        assert!(matches!(
            decode_request(&bad_magic),
            Err(ShmError::Protocol(_))
        ));

        let mut bad_ver = encode_request(ShmWakeMode::None);
        bad_ver[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(matches!(
            decode_request(&bad_ver),
            Err(ShmError::Protocol(_))
        ));

        let mut bad_mode = encode_request(ShmWakeMode::None);
        bad_mode[12] = 2;
        assert!(matches!(
            decode_request(&bad_mode),
            Err(ShmError::Protocol(_))
        ));

        for idx in [13, 14, 15] {
            let mut bad_res = encode_request(ShmWakeMode::Enabled);
            bad_res[idx] = 1;
            assert!(matches!(
                decode_request(&bad_res),
                Err(ShmError::Protocol(_))
            ));
        }
    }

    #[test]
    fn handshake_response_round_trip_and_validation() {
        for wake_wire in [WAKE_WIRE_NONE, WAKE_WIRE_EVENTFD, WAKE_WIRE_PIPE] {
            let enc = encode_response(wake_wire, 16_384, 4_096);
            let parsed = decode_response(&enc).unwrap();
            assert_eq!(
                parsed,
                ParsedResponse {
                    wake_wire,
                    ring_cap: 16_384,
                    max_frame: 4_096,
                }
            );
        }

        let mut bad_magic = encode_response(WAKE_WIRE_NONE, 4096, 1024);
        bad_magic[7] = b'2';
        assert!(matches!(
            decode_response(&bad_magic),
            Err(ShmError::Protocol(_))
        ));

        let mut bad_ver = encode_response(WAKE_WIRE_NONE, 4096, 1024);
        bad_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
        assert!(matches!(
            decode_response(&bad_ver),
            Err(ShmError::Protocol(_))
        ));

        let mut bad_status = encode_response(WAKE_WIRE_NONE, 4096, 1024);
        bad_status[12] = 1;
        assert!(matches!(
            decode_response(&bad_status),
            Err(ShmError::Protocol(_))
        ));

        let mut bad_wake = encode_response(WAKE_WIRE_NONE, 4096, 1024);
        bad_wake[13] = 7;
        assert!(matches!(
            decode_response(&bad_wake),
            Err(ShmError::Protocol(_))
        ));

        for idx in [14, 15] {
            let mut bad_res = encode_response(WAKE_WIRE_NONE, 4096, 1024);
            bad_res[idx] = 0x80;
            assert!(matches!(
                decode_response(&bad_res),
                Err(ShmError::Protocol(_))
            ));
        }
    }

    #[test]
    fn warm_queue_retains_capacity_until_reclaimed() {
        let mut q = WarmQueue::new();
        let block = vec![0xab; 4096];
        q.push(&block);
        let cap = q.capacity();
        assert!(cap >= 4096);
        let mut out = vec![0u8; 4096];
        assert_eq!(q.pop_into(&mut out), 4096);
        assert_eq!(out, block);
        assert!(q.is_empty());
        assert_eq!(q.capacity(), cap);

        // Force wrap-around inside the deque and verify FIFO order.
        q.push(&[1u8; 2000]);
        q.consume(1800);
        q.push(&[2u8; 2000]);
        let mut wrapped = vec![0u8; 2200];
        assert_eq!(q.pop_into(&mut wrapped), 2200);
        assert!(wrapped[..200].iter().all(|&b| b == 1));
        assert!(wrapped[200..].iter().all(|&b| b == 2));

        q.clear_and_reclaim();
        assert_eq!(q.capacity(), 0);
    }

    #[cfg(not(miri))]
    #[test]
    fn warm_staging_buffers_do_not_reallocate_in_steady_state() {
        let cfg = ShmConfig {
            ring_cap: 16 * 1024,
            max_frame: 4096,
        };
        let (server_map, fd) = ShmMapping::create(cfg).unwrap();
        let client_map = attach_client_mapping(fd.as_fd(), false).unwrap();
        drop(fd);

        let mut server = ShmLink::new(ConnInfo::memory(1), server_map);
        let mut client = ShmLink::new(ConnInfo::memory(2), client_map);
        let payload = vec![0x5cu8; 2048];
        let mut buf = vec![0u8; 2048];

        // Warm up single-frame `read_ring` fast path.
        assert_eq!(client.write(StreamId::SINGLE, &payload), Ok(2048));
        assert!(client.flush_tx());
        assert!(server.read_ring());
        assert_eq!(
            server.read(StreamId::SINGLE, &mut buf),
            Ok(Read::Data(2048))
        );
        assert_eq!(buf, payload);

        let rx_stage_cap = server.rx_stage.capacity();
        let send_cap = client.send.capacity();
        let tx_stage_cap = client.tx_stage.capacity();
        assert_eq!(
            server.recv.capacity(),
            0,
            "single-frame path skips overflow queue"
        );
        assert!(rx_stage_cap >= 2048);

        for _ in 0..200 {
            assert_eq!(client.write(StreamId::SINGLE, &payload), Ok(2048));
            assert!(client.flush_tx());
            assert!(server.read_ring());
            assert_eq!(
                server.read(StreamId::SINGLE, &mut buf),
                Ok(Read::Data(2048))
            );
            assert_eq!(server.rx_stage.capacity(), rx_stage_cap);
            assert_eq!(server.recv.capacity(), 0);
            assert_eq!(client.send.capacity(), send_cap);
            assert_eq!(client.tx_stage.capacity(), tx_stage_cap);
        }

        // Warm up multi-frame `poll_rx` path and verify capacity stays steady.
        assert_eq!(client.write(StreamId::SINGLE, &payload), Ok(2048));
        assert!(client.flush_tx());
        assert!(server.poll_rx());
        assert_eq!(
            server.read(StreamId::SINGLE, &mut buf),
            Ok(Read::Data(2048))
        );
        let recv_cap = server.recv.capacity();
        let rx_stage_cap2 = server.rx_stage.capacity();

        for _ in 0..200 {
            assert_eq!(client.write(StreamId::SINGLE, &payload), Ok(2048));
            assert!(client.flush_tx());
            assert!(server.poll_rx());
            assert_eq!(
                server.read(StreamId::SINGLE, &mut buf),
                Ok(Read::Data(2048))
            );
            assert_eq!(server.rx_stage.capacity(), rx_stage_cap2);
            assert_eq!(server.recv.capacity(), recv_cap);
        }

        // `reclaim_idle` drops all idle heap buffers back to zero capacity.
        server.reclaim_idle();
        client.reclaim_idle();
        assert_eq!(server.rx_stage.capacity(), 0);
        assert_eq!(server.recv.capacity(), 0);
        assert_eq!(client.send.capacity(), 0);
        assert_eq!(client.tx_stage.capacity(), 0);
    }
}
