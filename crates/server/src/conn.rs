//! One TCP connection on an edge thread: its socket, its transport link, the
//! carrier speaking its protocol and what the gateway keeps for it.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::mem;
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use mio::net::TcpStream;
use zr_core::Nanos;
use zr_gateway::{
    Budget, Carrier, Charge, ConnEvent, ConnInfo, ConnState, Connection, Read as StreamRead,
    StreamError, StreamId, StreamKind, Transport,
};
use zr_transport::{BLOCK_SIZE, BlockId, BlockPool, ByteLink, LinkLimits, TlsLink, rustls};

use crate::door::Source;
use crate::stats::Label;

/// How much is read from a socket at a time.
pub(crate) const READ_CHUNK: usize = 64 * 1024;
/// How much is read from one socket before others get their turn.
pub(crate) const READ_BUDGET: usize = 256 * 1024;

/// Which carrier a connection runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    H1,
    H2,
    Native,
    Mqtt,
    Smtp,
}

/// Where a connection is in its life.
pub(crate) enum Phase {
    /// Plain HTTP: waiting for enough bytes to tell HTTP/1.1 from HTTP/2.
    Sniff(Vec<u8>),
    /// TLS: waiting for the handshake. It chooses the protocol by ALPN, or
    /// the listener has chosen it already.
    Handshake(Option<Choice>),
    /// A carrier runs the connection.
    Running(Box<dyn Carrier>),
    /// The carrier asked for TLS on its plain connection, and waits while
    /// the link, turned into TLS, does its handshake.
    Upgrading(Box<dyn Carrier>),
    /// No carrier runs it. Waiting for the link to flush and close.
    Closing,
}

/// Whether a plain connection can turn into TLS, as STARTTLS asks.
pub(crate) enum Upgrade {
    /// It cannot.
    No,
    /// It can, with this configuration.
    Offered(Arc<rustls::ServerConfig>),
    /// The carrier has asked for it. The link turns once everything
    /// written before has been sent.
    Asked(Arc<rustls::ServerConfig>),
}

/// Maximum `IoSlice` segments forwarded in one capped `write_vectored` call
/// (matches `rustls`'s vectored limit and exceeds `TcpLink`'s 16-block gather).
const MAX_CAPPED_IOV: usize = 64;

/// A connection as its carrier sees it: the link, with the events the edge
/// read while it was choosing a carrier handed out first.
pub(crate) struct Held<'a> {
    pub(crate) socket: &'a mut TcpStream,
    pub(crate) writable: bool,
    pub(crate) write_calls: &'a mut u64,
    pub(crate) link: &'a mut (dyn ByteLink + Send),
    pub(crate) events: &'a mut VecDeque<ConnEvent>,
    pub(crate) upgrade: &'a mut Upgrade,
    pub(crate) pool: &'a mut BlockPool,
    /// Whether `Connection::read` may pull bytes from the link (`false` during
    /// write-only hand-out flushes).
    pub(crate) allow_read: bool,
    /// Optional remaining plaintext byte allowance for this turn. Charged on
    /// bytes handed to the link so TLS encryption work is bounded before
    /// socket writes.
    pub(crate) write_budget: Option<&'a mut usize>,
    /// Optional remaining edge-wide unpooled TCP link byte allowance. `None`
    /// for pooled links.
    pub(crate) link_write_room: Option<usize>,
    /// Plaintext bytes accepted by the link (or written directly) in this call.
    pub(crate) plaintext_written: usize,
    /// Set when `write_budget` cut a write short while the link accepted all
    /// offered bytes (or a budgeted direct socket write ended early), so the
    /// edge must deliver a synthetic `Writable` event once budget is renewed.
    pub(crate) budget_write_blocked: bool,
    /// Set when `link_write_room` cut a write short (or a zero-room direct
    /// socket write hit `WouldBlock`), so the edge stalls further writes until
    /// unpooled link bytes fall below `link_cap` or the empty socket becomes
    /// writable again.
    pub(crate) link_write_blocked: bool,
    /// Set when `allow_read == false` suppressed a `read` call or buffered a
    /// non-`Writable` event in `poll_event`, so the edge must schedule a
    /// `take_in` pass to replay it.
    pub(crate) budget_read_blocked: bool,
    /// Set if a direct socket write during pool exhaustion or link-cap bypass
    /// failed.
    pub(crate) failed: bool,
}

impl Connection for Held<'_> {
    fn info(&self) -> &ConnInfo {
        self.link.info()
    }

    fn is_multi_stream(&self) -> bool {
        self.link.is_multi_stream()
    }

    fn in_early_data(&self) -> bool {
        self.link.in_early_data()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        if self.allow_read {
            return self.events.pop_front().or_else(|| self.link.poll_event());
        }
        if let Some(pos) = self
            .events
            .iter()
            .position(|ev| matches!(ev, ConnEvent::Writable { .. }))
        {
            let ev = self.events.remove(pos);
            if self
                .events
                .iter()
                .any(|rest| !matches!(rest, ConnEvent::Writable { .. }))
            {
                self.budget_read_blocked = true;
            }
            return ev;
        }
        if !self.events.is_empty() {
            self.budget_read_blocked = true;
        }
        while let Some(ev) = self.link.poll_event() {
            if matches!(ev, ConnEvent::Writable { .. }) {
                return Some(ev);
            }
            self.events.push_back(ev);
            self.budget_read_blocked = true;
        }
        None
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.link.open(kind)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<StreamRead, StreamError> {
        if !self.allow_read {
            self.budget_read_blocked = true;
            return Ok(StreamRead::Blocked);
        }
        // What the plain link still holds came before TLS: it is never read.
        if matches!(self.upgrade, Upgrade::Asked(_)) {
            return Ok(StreamRead::Blocked);
        }
        self.link.read_pooled(stream, buf, self.pool)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        let single_call = self.write_budget.is_some();
        let wb = self.write_budget.as_deref().copied();
        let lr = self.link_write_room;
        if !data.is_empty() && wb == Some(0) {
            // Validate stream state (Closed, Unknown, Finished) without
            // handing plaintext to the link or triggering TLS encryption.
            let _ = self.link.write_pooled(stream, &[], self.pool)?;
            self.budget_write_blocked = true;
            return Ok(0);
        }
        // When the edge pool is exhausted on a plain TCP link, or when the
        // per-edge unpooled link-bytes cap is full on an unpooled plain TCP or
        // `kTLS` link, with an empty send queue and a writable socket, write
        // directly to the socket so outbound replies make forward progress
        // without deadlock. On link-cap bypass, `WouldBlock` leaves the
        // remainder with the carrier instead of spilling into `self.link`.
        let can_direct_pool = self.link.is_pooled()
            && !self.pool.has_free()
            && !self.link.has_output()
            && self.writable
            && stream == StreamId::SINGLE
            && !data.is_empty()
            && self.link.can_write_stream();
        let can_direct_link = !self.link.is_pooled()
            && lr == Some(0)
            && !self.link.has_output()
            && self.writable
            && stream == StreamId::SINGLE
            && !data.is_empty()
            && self.link.can_write_stream();
        if !data.is_empty() && lr == Some(0) && !can_direct_link {
            let _ = self.link.write_pooled(stream, &[], self.pool)?;
            self.link_write_blocked = true;
            return Ok(0);
        }
        let mut cap = data.len();
        if let Some(avail) = wb {
            cap = cap.min(avail);
        }
        if !can_direct_link && let Some(room) = lr {
            cap = cap.min(room);
        }
        let offered = &data[..cap];
        let mut direct_short = false;
        let result = if (can_direct_pool || can_direct_link) && !offered.is_empty() {
            let mut sent = 0;
            let mut hit_would_block = false;
            while sent < offered.len() {
                *self.write_calls += 1;
                match self.socket.write(&offered[sent..]) {
                    Ok(0) => {
                        self.failed = true;
                        self.link.fail_pooled("the socket took no bytes", self.pool);
                        return Err(StreamError::Closed);
                    }
                    Ok(n) => {
                        sent += n;
                        if single_call {
                            if sent < offered.len() {
                                direct_short = true;
                            }
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.writable = false;
                        if can_direct_link {
                            hit_would_block = true;
                        } else {
                            let _ = self.link.write_pooled(stream, &offered[sent..], self.pool);
                        }
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.failed = true;
                        self.link.fail_pooled(&e.to_string(), self.pool);
                        return Err(StreamError::Closed);
                    }
                }
            }
            if hit_would_block {
                self.link_write_blocked = true;
            }
            Ok(sent)
        } else {
            let res = self.link.write_pooled(stream, offered, self.pool);
            if let Ok(n) = res
                && let Some(room) = self.link_write_room.as_mut()
            {
                *room = room.saturating_sub(n);
            }
            res
        };
        if let Ok(n) = result {
            self.plaintext_written = self.plaintext_written.saturating_add(n);
            let wb_capped = wb.is_some_and(|avail| avail < data.len() && avail == cap && n == cap);
            let lr_capped = !can_direct_link
                && lr.is_some_and(|room| room < data.len() && room == cap && n == cap);
            if let Some(remaining) = self.write_budget.as_deref_mut() {
                *remaining = remaining.saturating_sub(n);
                if wb_capped || direct_short {
                    self.budget_write_blocked = true;
                }
            }
            if lr_capped && !wb_capped {
                self.link_write_blocked = true;
            }
        }
        result
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.link.finish(stream)
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.link.reset(stream, code)
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.link.stop(stream, code)
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.link.close(code, reason)
    }

    fn can_start_tls(&self) -> bool {
        matches!(self.upgrade, Upgrade::Offered(_))
    }

    fn start_tls(&mut self) -> bool {
        match mem::replace(self.upgrade, Upgrade::No) {
            Upgrade::Offered(config) => {
                *self.upgrade = Upgrade::Asked(config);
                true
            }
            other => {
                *self.upgrade = other;
                false
            }
        }
    }

    fn verified_name(&self) -> Option<zr_gateway::VerifiedName> {
        self.link.verified_name()
    }
}

/// Result of one [`Conn::flush`] call.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Flush {
    /// Bytes moved out of the transport link.
    pub(crate) taken: usize,
    /// Bytes accepted by the TCP socket.
    pub(crate) written: usize,
    /// Whether the socket write failed and dropped pending output.
    pub(crate) failed: bool,
    /// Whether flushing stopped because the edge's buffer pool had no free
    /// block to hold outbound bytes taken from a non-pooled (TLS) link.
    pub(crate) pool_blocked: bool,
    /// Whether flushing stopped due to a turn byte/call allowance while the
    /// socket remained writable and output remained queued.
    pub(crate) budget_stopped: bool,
}

/// Socket wrapper that counts `write` and `write_vectored` system calls made
/// while draining a link directly via [`ByteLink::write_output`], optionally
/// capping the bytes offered to one call.
struct CountingWriter<'a> {
    socket: &'a mut TcpStream,
    calls: &'a mut u64,
    limit: Option<usize>,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let slice = match self.limit {
            Some(max) => &buf[..buf.len().min(max)],
            None => buf,
        };
        if slice.is_empty() {
            return Ok(0);
        }
        *self.calls += 1;
        self.socket.write(slice)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let Some(mut left) = self.limit else {
            *self.calls += 1;
            return self.socket.write_vectored(bufs);
        };
        let mut capped = [io::IoSlice::new(&[]); MAX_CAPPED_IOV];
        let mut count = 0;
        for slice in bufs {
            if left == 0 || count == MAX_CAPPED_IOV {
                break;
            }
            let bytes: &[u8] = slice;
            if bytes.is_empty() {
                continue;
            }
            let take = bytes.len().min(left);
            capped[count] = io::IoSlice::new(&bytes[..take]);
            count += 1;
            left -= take;
        }
        if count == 0 {
            return Ok(0);
        }
        *self.calls += 1;
        if count == 1 {
            self.socket.write(&capped[0])
        } else {
            self.socket.write_vectored(&capped[..count])
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

/// Single-block staging buffer used only for non-pooled (TLS) links when the
/// edge's [`BlockPool`] is enabled. Plain TCP links and unpooled TLS links
/// write straight from their queue to the socket without staging.
struct PooledOut {
    block: BlockId,
    at: u16,
    len: u16,
}

impl PooledOut {
    const EMPTY: PooledOut = PooledOut {
        block: BlockId::NONE,
        at: 0,
        len: 0,
    };

    fn remaining(&self) -> usize {
        (self.len - self.at) as usize
    }

    fn release(&mut self, pool: &mut BlockPool) {
        if self.block.is_some() {
            pool.release(self.block);
            *self = PooledOut::EMPTY;
        }
    }
}

const FLAG_READ_EOF: u16 = 1 << 0;
const FLAG_WRITE_SHUT: u16 = 1 << 1;
const FLAG_READ_WAITING: u16 = 1 << 2;
const FLAG_WRITE_WAITING: u16 = 1 << 3;
const FLAG_READ_CLOSED: u16 = 1 << 4;
const FLAG_BUDGET_WRITABLE: u16 = 1 << 5;
const FLAG_BUDGET_READABLE: u16 = 1 << 6;
const FLAG_WRITE_QUEUED: u16 = 1 << 7;
const FLAG_READABLE: u16 = 1 << 8;
const FLAG_WRITABLE: u16 = 1 << 9;
const FLAG_QUEUED: u16 = 1 << 10;
const FLAG_CLOSING: u16 = 1 << 11;
const FLAG_TRACKED_UNPOOLED: u16 = 1 << 12;
const FLAG_LINK_WRITE_BLOCKED: u16 = 1 << 13;
const FLAG_AWAITING_FIRST_BYTES: u16 = 1 << 14;

/// One TCP connection.
pub(crate) struct Conn {
    pub(crate) socket: TcpStream,
    pub(crate) link: Box<dyn ByteLink + Send>,
    pub(crate) phase: Phase,
    /// The listener it came in on, by its place in the configuration.
    pub(crate) listener: usize,
    /// What it is counted under, from when it has a carrier.
    pub(crate) label: Option<Label>,
    /// Events read from the link while choosing a carrier, or while it
    /// turned into TLS.
    pub(crate) held: VecDeque<ConnEvent>,
    /// Whether the link can turn into TLS.
    pub(crate) upgrade: Upgrade,
    pub(crate) state: ConnState,
    /// Its share of the server's memory budget: what everything it is
    /// charged is counted against.
    pub(crate) share: Budget,
    /// What it is charged for the bytes its link holds and those on their
    /// way to the socket (DX11112).
    buffers: Charge,
    /// What it is counted under among the connections of its address, where
    /// [`ServerConfig::max_connections_per_address`] is set.
    ///
    /// [`ServerConfig::max_connections_per_address`]: crate::ServerConfig::max_connections_per_address
    pub(crate) source: Option<Source>,
    /// Packed connection state bits (`read_eof`, `write_shut`, `read_waiting`,
    /// `write_waiting`, `read_closed`, `budget_writable`, `budget_readable`,
    /// `write_queued`, `readable`, `writable`, `queued`, `closing`,
    /// `tracked_unpooled`, `link_write_blocked`, `awaiting_first_bytes`) so
    /// `Conn` stays within its measured table entry size.
    flags: u16,
    /// Optional single-block pool staging buffer for pooled TLS links.
    out: PooledOut,
    /// Bytes last accounted to this edge's `link_bytes` (and
    /// `unpooled_link_bytes` when `FLAG_TRACKED_UNPOOLED` is set).
    pub(crate) tracked_link_bytes: usize,
    /// Count of socket `read` system calls issued for this connection.
    pub(crate) read_calls: u64,
    /// Count of socket `write` / `write_vectored` system calls issued for this
    /// connection.
    pub(crate) write_calls: u64,
    /// When the carrier next wants to be driven.
    pub(crate) carrier_due: Option<Nanos>,
    /// When the connection is dropped whatever it is doing: the end of the
    /// handshake time, or of the linger after a close.
    pub(crate) hard_deadline: Option<Nanos>,
    /// The deadline the edge has filed for it.
    pub(crate) filed: Option<Nanos>,
}

impl Conn {
    pub(crate) fn new(
        socket: TcpStream,
        link: Box<dyn ByteLink + Send>,
        phase: Phase,
        listener: usize,
        hard_deadline: Nanos,
        share: Budget,
    ) -> Conn {
        let state = ConnState::new(link.info().clone());
        Conn {
            socket,
            link,
            phase,
            listener,
            label: None,
            held: VecDeque::new(),
            upgrade: Upgrade::No,
            state,
            share,
            buffers: Charge::new(),
            source: None,
            flags: FLAG_READABLE | FLAG_WRITABLE,
            out: PooledOut::EMPTY,
            tracked_link_bytes: 0,
            read_calls: 0,
            write_calls: 0,
            carrier_due: None,
            hard_deadline: Some(hard_deadline),
            filed: None,
        }
    }

    fn set_flag(&mut self, bit: u16, on: bool) {
        if on {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }

    pub(crate) fn readable(&self) -> bool {
        self.flags & FLAG_READABLE != 0
    }

    pub(crate) fn set_readable(&mut self, on: bool) {
        self.set_flag(FLAG_READABLE, on);
    }

    pub(crate) fn writable(&self) -> bool {
        self.flags & FLAG_WRITABLE != 0
    }

    pub(crate) fn set_writable(&mut self, on: bool) {
        self.set_flag(FLAG_WRITABLE, on);
    }

    /// Whether this connection is on the edge's list of connections to serve.
    pub(crate) fn queued(&self) -> bool {
        self.flags & FLAG_QUEUED != 0
    }

    pub(crate) fn set_queued(&mut self, on: bool) {
        self.set_flag(FLAG_QUEUED, on);
    }

    /// Whether the edge has asked this connection to close.
    pub(crate) fn closing(&self) -> bool {
        self.flags & FLAG_CLOSING != 0
    }

    pub(crate) fn set_closing(&mut self, on: bool) {
        self.set_flag(FLAG_CLOSING, on);
        if on {
            self.flags &= !FLAG_AWAITING_FIRST_BYTES;
        }
    }

    /// Marks whether this running connection is still waiting for its client's
    /// first bytes under `handshake_timeout`.
    pub(crate) fn set_awaiting_first_bytes(&mut self, on: bool) {
        self.set_flag(FLAG_AWAITING_FIRST_BYTES, on);
    }

    /// Clears the first-byte wait flag and, when still running without an
    /// active close or STARTTLS upgrade, clears `hard_deadline`.
    pub(crate) fn note_first_bytes(&mut self) {
        if self.flags & FLAG_AWAITING_FIRST_BYTES == 0 {
            return;
        }
        self.flags &= !FLAG_AWAITING_FIRST_BYTES;
        if !self.closing()
            && !matches!(self.upgrade, Upgrade::Asked(_))
            && matches!(self.phase, Phase::Running(_))
        {
            self.hard_deadline = None;
        }
    }

    /// Whether `tracked_link_bytes` is currently counted in `unpooled_link_bytes`.
    pub(crate) fn tracked_unpooled(&self) -> bool {
        self.flags & FLAG_TRACKED_UNPOOLED != 0
    }

    pub(crate) fn set_tracked_unpooled(&mut self, on: bool) {
        self.set_flag(FLAG_TRACKED_UNPOOLED, on);
    }

    /// Whether a carrier write was cut short by the per-edge unpooled link cap.
    pub(crate) fn link_write_blocked(&self) -> bool {
        self.flags & FLAG_LINK_WRITE_BLOCKED != 0
    }

    pub(crate) fn set_link_write_blocked(&mut self, on: bool) {
        self.set_flag(FLAG_LINK_WRITE_BLOCKED, on);
    }

    /// Records that the poller reported peer half-close or socket error so
    /// short reads continue draining until `read` observes `Ok(0)` or an error.
    pub(crate) fn mark_read_closed(&mut self) {
        self.flags |= FLAG_READ_CLOSED;
    }

    /// Whether the poller has reported peer half-close or socket error.
    pub(crate) fn read_closed(&self) -> bool {
        self.flags & FLAG_READ_CLOSED != 0
    }

    /// Number of socket `read` calls issued for this connection.
    #[allow(dead_code, reason = "per-connection syscall counter read in tests")]
    pub(crate) fn read_calls(&self) -> u64 {
        self.read_calls
    }

    /// Number of socket `write` / `write_vectored` calls issued for this
    /// connection.
    #[allow(dead_code, reason = "per-connection syscall counter read in tests")]
    pub(crate) fn write_calls(&self) -> u64 {
        self.write_calls
    }

    /// Whether this connection id is queued waiting for a pool block to read.
    pub(crate) fn read_waiting(&self) -> bool {
        self.flags & FLAG_READ_WAITING != 0
    }

    pub(crate) fn set_read_waiting(&mut self, on: bool) {
        self.set_flag(FLAG_READ_WAITING, on);
    }

    /// Whether this connection id is queued waiting for a pool block to write or flush.
    pub(crate) fn write_waiting(&self) -> bool {
        self.flags & FLAG_WRITE_WAITING != 0
    }

    pub(crate) fn set_write_waiting(&mut self, on: bool) {
        self.set_flag(FLAG_WRITE_WAITING, on);
    }

    /// Whether a carrier write was cut short by a turn plaintext allowance and
    /// needs a synthetic `Writable` event once budget is renewed.
    pub(crate) fn budget_writable(&self) -> bool {
        self.flags & FLAG_BUDGET_WRITABLE != 0
    }

    pub(crate) fn set_budget_writable(&mut self, on: bool) {
        self.set_flag(FLAG_BUDGET_WRITABLE, on);
    }

    /// Whether a carrier read was suppressed during a write-only hand-out pass
    /// and needs a synthetic `Readable` event on the next take-in turn.
    pub(crate) fn budget_readable(&self) -> bool {
        self.flags & FLAG_BUDGET_READABLE != 0
    }

    pub(crate) fn set_budget_readable(&mut self, on: bool) {
        self.set_flag(FLAG_BUDGET_READABLE, on);
    }

    /// Whether this connection id is queued on the edge's outbound flush list.
    pub(crate) fn write_queued(&self) -> bool {
        self.flags & FLAG_WRITE_QUEUED != 0
    }

    pub(crate) fn set_write_queued(&mut self, on: bool) {
        self.set_flag(FLAG_WRITE_QUEUED, on);
    }

    /// Resets per-edge scheduling flags and updates the gateway connection id
    /// when a partition resident adopts this connection from its dock.
    ///
    /// Edge-triggered poller registrations do not re-emit readiness for bytes
    /// that arrived while the socket was between pollers, so both `readable`
    /// and `writable` are reset to `true`. Clearing `queued` and `filed`
    /// guarantees the resident's ready queue and timer set accept the
    /// connection afresh. `link.info().id` is unused post-adoption; all
    /// gateway and runtime routing keys off `self.state.id()`.
    pub(crate) fn reset_for_adoption(&mut self, new_id: u64) {
        self.state.set_id(new_id);
        self.filed = None;
        self.flags = (self.flags
            & !(FLAG_QUEUED
                | FLAG_READ_WAITING
                | FLAG_WRITE_WAITING
                | FLAG_BUDGET_WRITABLE
                | FLAG_BUDGET_READABLE
                | FLAG_WRITE_QUEUED
                | FLAG_LINK_WRITE_BLOCKED))
            | FLAG_READABLE
            | FLAG_WRITABLE;
    }

    /// Reads what the socket has, up to `allowance` (or `READ_BUDGET` when
    /// `None`), into the link or the sniff buffer. When `allowance` is `Some`,
    /// performs at most one completed `read` call (`Some(0)` performs no call
    /// and leaves `readable` intact). A short read (`0 < n < limit`) on a TCP
    /// stream socket marks the socket drained without a follow-up `WouldBlock`
    /// read unless the poller already reported half-close or error
    /// (`read_closed`), in which case reading continues until `Ok(0)` or an
    /// error is observed. When `pool` is enabled and has no free block (and
    /// the link has no remaining tail space in its current receive block),
    /// stops reading without clearing `readable`. Returns total bytes read.
    pub(crate) fn read_socket(
        &mut self,
        buf: &mut [u8],
        pool: &mut BlockPool,
        now: Nanos,
        allowance: Option<usize>,
    ) -> usize {
        // Once TLS has been asked for, what the client sends is for the TLS
        // link to come. It waits in the socket until then.
        if matches!(self.upgrade, Upgrade::Asked(_)) {
            return 0;
        }
        let single_call = allowance.is_some();
        let mut budget = match allowance {
            Some(0) => {
                self.probe_closed(pool);
                return 0;
            }
            Some(limit) => READ_BUDGET.min(limit),
            None => READ_BUDGET,
        };
        let mut total = 0;
        if !pool.is_enabled() {
            let use_tls_slab = !matches!(self.phase, Phase::Sniff(_))
                && self.link.info().transport == Transport::Tls
                && !self.link.is_ktls();
            let mut tls_slab_buf = if use_tls_slab {
                let mut g = zr_io::ktls::checkout_thread_tls_buf();
                g.resize(zr_io::ktls::DEFAULT_TLS_SLAB_BUF_CAP, 0);
                Some(g)
            } else {
                None
            };
            while self.readable() && !self.read_eof() && budget > 0 {
                let sniffing = matches!(self.phase, Phase::Sniff(_));
                if !sniffing && self.link.read_paused() {
                    break;
                }
                let scratch: &mut [u8] = match tls_slab_buf.as_mut() {
                    Some(g) if !sniffing => g.as_mut_slice(),
                    _ => buf,
                };
                let limit = scratch.len().min(budget);
                if limit == 0 {
                    break;
                }
                self.read_calls += 1;
                match self.socket.read(&mut scratch[..limit]) {
                    Ok(0) => {
                        self.flags |= FLAG_READ_EOF;
                        self.set_readable(false);
                        if !sniffing {
                            self.link.feed_eof();
                        }
                    }
                    Ok(n) => {
                        total += n;
                        budget = budget.saturating_sub(n);
                        if n < limit && !self.read_closed() {
                            self.set_readable(false);
                        }
                        match &mut self.phase {
                            Phase::Sniff(sniffed) => {
                                sniffed.extend_from_slice(&scratch[..n]);
                                // The decision needs four bytes; stop there so
                                // the link is fed within its limits.
                                if sniffed.len() >= 4 {
                                    break;
                                }
                            }
                            _ => self.link.feed(&scratch[..n], now),
                        }
                        if single_call {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.set_readable(false),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e)
                        if self.link.is_ktls() && zr_io::ktls::is_ktls_control_record_error(&e) =>
                    {
                        let got = self.drain_ktls_control(buf, pool, now);
                        total += got;
                        budget = budget.saturating_sub(got);
                        if single_call {
                            break;
                        }
                    }
                    Err(e) => {
                        self.set_readable(false);
                        self.flags |= FLAG_READ_EOF;
                        self.link.fail(&e.to_string());
                    }
                }
            }
            if total > 0 {
                self.note_first_bytes();
            }
            return total;
        }

        while self.readable() && !self.read_eof() && budget > 0 {
            if matches!(self.phase, Phase::Sniff(_)) {
                if !pool.has_free() {
                    break;
                }
                let Phase::Sniff(sniffed) = &mut self.phase else {
                    unreachable!()
                };
                // Keep sniffed bytes within one block so feeding them after
                // protocol detection always fits in the available block.
                let limit = BLOCK_SIZE
                    .saturating_sub(sniffed.len())
                    .min(budget)
                    .min(buf.len());
                if limit == 0 {
                    break;
                }
                let read_closed = self.flags & FLAG_READ_CLOSED != 0;
                self.read_calls += 1;
                match self.socket.read(&mut buf[..limit]) {
                    Ok(0) => {
                        self.flags |= FLAG_READ_EOF;
                        self.flags &= !FLAG_READABLE;
                    }
                    Ok(n) => {
                        total += n;
                        budget = budget.saturating_sub(n);
                        if n < limit && !read_closed {
                            self.flags &= !FLAG_READABLE;
                        }
                        sniffed.extend_from_slice(&buf[..n]);
                        if sniffed.len() >= 4 || single_call {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.flags &= !FLAG_READABLE,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.flags &= !FLAG_READABLE;
                        self.flags |= FLAG_READ_EOF;
                        self.link.fail_pooled(&e.to_string(), pool);
                    }
                }
                continue;
            }
            if self.link.read_paused() {
                break;
            }
            if self.link.is_pooled() {
                if let Some(spare) = self.link.recv_spare(pool) {
                    let limit = spare.len().min(budget);
                    self.read_calls += 1;
                    match self.socket.read(&mut spare[..limit]) {
                        Ok(0) => {
                            self.flags |= FLAG_READ_EOF;
                            self.set_readable(false);
                            self.link.feed_eof();
                        }
                        Ok(n) => {
                            total += n;
                            budget = budget.saturating_sub(n);
                            if n < limit && !self.read_closed() {
                                self.set_readable(false);
                            }
                            self.link.commit_recv(n, now, pool);
                            if single_call {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.set_readable(false),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e)
                            if self.link.is_ktls()
                                && zr_io::ktls::is_ktls_control_record_error(&e) =>
                        {
                            let got = self.drain_ktls_control(buf, pool, now);
                            total += got;
                            budget = budget.saturating_sub(got);
                            if single_call {
                                break;
                            }
                        }
                        Err(e) => {
                            self.set_readable(false);
                            self.flags |= FLAG_READ_EOF;
                            self.link.fail_pooled(&e.to_string(), pool);
                        }
                    }
                } else {
                    let Some(block) = pool.acquire() else {
                        break;
                    };
                    let limit = BLOCK_SIZE.min(budget);
                    self.read_calls += 1;
                    match self.socket.read(&mut pool.block_mut(block)[..limit]) {
                        Ok(0) => {
                            pool.release(block);
                            self.flags |= FLAG_READ_EOF;
                            self.set_readable(false);
                            self.link.feed_eof();
                        }
                        Ok(n) => {
                            total += n;
                            budget = budget.saturating_sub(n);
                            if n < limit && !self.read_closed() {
                                self.set_readable(false);
                            }
                            self.link.push_recv_block(block, n, now, pool);
                            if single_call {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            pool.release(block);
                            self.set_readable(false);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                            pool.release(block);
                        }
                        Err(e)
                            if self.link.is_ktls()
                                && zr_io::ktls::is_ktls_control_record_error(&e) =>
                        {
                            pool.release(block);
                            let got = self.drain_ktls_control(buf, pool, now);
                            total += got;
                            budget = budget.saturating_sub(got);
                            if single_call {
                                break;
                            }
                        }
                        Err(e) => {
                            pool.release(block);
                            self.set_readable(false);
                            self.flags |= FLAG_READ_EOF;
                            self.link.fail_pooled(&e.to_string(), pool);
                        }
                    }
                }
                continue;
            }
            // Non-pooled (TLS) link under an active edge pool: still obey the
            // stop-reading rule while the pool has no free block.
            if !pool.has_free() {
                break;
            }
            let use_tls_slab = self.link.info().transport == Transport::Tls && !self.link.is_ktls();
            let mut tls_slab_buf = if use_tls_slab {
                let mut g = zr_io::ktls::checkout_thread_tls_buf();
                g.resize(zr_io::ktls::DEFAULT_TLS_SLAB_BUF_CAP, 0);
                Some(g)
            } else {
                None
            };
            let scratch: &mut [u8] = match tls_slab_buf.as_mut() {
                Some(g) => g.as_mut_slice(),
                None => buf,
            };
            let limit = BLOCK_SIZE.min(budget).min(scratch.len());
            if limit == 0 {
                break;
            }
            self.read_calls += 1;
            match self.socket.read(&mut scratch[..limit]) {
                Ok(0) => {
                    self.flags |= FLAG_READ_EOF;
                    self.set_readable(false);
                    self.link.feed_eof();
                }
                Ok(n) => {
                    total += n;
                    budget = budget.saturating_sub(n);
                    if n < limit && !self.read_closed() {
                        self.set_readable(false);
                    }
                    self.link.feed(&scratch[..n], now);
                    if single_call {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.set_readable(false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if self.link.is_ktls() && zr_io::ktls::is_ktls_control_record_error(&e) => {
                    drop(tls_slab_buf);
                    let got = self.drain_ktls_control(buf, pool, now);
                    total += got;
                    budget = budget.saturating_sub(got);
                    if single_call {
                        break;
                    }
                }
                Err(e) => {
                    self.set_readable(false);
                    self.flags |= FLAG_READ_EOF;
                    self.link.fail(&e.to_string());
                }
            }
        }
        if total > 0 {
            self.note_first_bytes();
        }
        total
    }

    /// Probes a peer-closed or errored socket when read allowance is zero so a
    /// disconnected connection can still observe EOF or socket error and free
    /// its buffered bytes without consuming data or incrementing `read_calls`.
    fn probe_closed(&mut self, pool: &mut BlockPool) {
        if !self.read_closed() || self.read_eof() {
            return;
        }
        match self.socket.take_error() {
            Ok(Some(e)) => {
                self.set_readable(false);
                self.flags |= FLAG_READ_EOF;
                self.link.fail_pooled(&e.to_string(), pool);
                return;
            }
            Ok(None) => {}
            Err(e) => {
                self.set_readable(false);
                self.flags |= FLAG_READ_EOF;
                self.link.fail_pooled(&e.to_string(), pool);
                return;
            }
        }
        if self.link.is_ktls() {
            return;
        }
        let mut byte = [0u8; 1];
        match self.socket.peek(&mut byte) {
            Ok(0) => {
                self.flags |= FLAG_READ_EOF;
                self.set_readable(false);
                if !matches!(self.phase, Phase::Sniff(_)) {
                    self.link.feed_eof();
                }
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => {
                self.set_readable(false);
                self.flags |= FLAG_READ_EOF;
                self.link.fail_pooled(&e.to_string(), pool);
            }
        }
    }

    /// Whether the peer has ended its side.
    pub(crate) fn read_eof(&self) -> bool {
        self.flags & FLAG_READ_EOF != 0
    }

    /// Writes what the link has for the socket, up to `allowance` (at most one
    /// completed write call when `Some`; unbounded when `None`), returning any
    /// emptied pool blocks to `pool` immediately. Plain TCP links and unpooled
    /// TLS links write straight from the link's queue via `write` or
    /// `write_vectored` with no staging copy.
    pub(crate) fn flush(&mut self, pool: &mut BlockPool, allowance: Option<usize>) -> Flush {
        let mut taken = 0;
        let mut written = 0;
        let mut failed = false;
        let mut pool_blocked = false;
        let single_call = allowance.is_some();
        if allowance == Some(0) {
            if self.flags & FLAG_WRITE_SHUT == 0
                && self.flushed()
                && self.link.wants_write_shutdown()
            {
                self.flags |= FLAG_WRITE_SHUT;
                let _ = self.socket.shutdown(Shutdown::Write);
            }
            return Flush {
                taken: 0,
                written: 0,
                failed: false,
                pool_blocked: false,
                budget_stopped: self.writable() && !self.flushed(),
            };
        }
        if self.link.is_pooled() || !pool.is_enabled() {
            while self.writable() && self.link.has_output() {
                let mut writer = CountingWriter {
                    socket: &mut self.socket,
                    calls: &mut self.write_calls,
                    limit: allowance,
                };
                match self.link.write_output(&mut writer, pool) {
                    Ok(0) => {
                        if !self.link.has_output() {
                            break;
                        }
                        self.link.fail_pooled("the socket took no bytes", pool);
                        failed = true;
                        break;
                    }
                    Ok(n) => {
                        taken += n;
                        written += n;
                        if single_call {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.set_writable(false);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.link.fail_pooled(&e.to_string(), pool);
                        failed = true;
                        break;
                    }
                }
            }
        } else {
            loop {
                if self.out.at == self.out.len {
                    self.out.release(pool);
                    if !self.writable() || !self.link.has_output() {
                        break;
                    }
                    let Some(b) = pool.acquire() else {
                        pool_blocked = true;
                        break;
                    };
                    let n = self.link.take_output_into(pool.block_mut(b));
                    if n == 0 {
                        pool.release(b);
                        break;
                    }
                    self.out = PooledOut {
                        block: b,
                        at: 0,
                        len: n as u16,
                    };
                    taken += n;
                }
                if !self.writable() {
                    break;
                }
                let at = self.out.at as usize;
                let avail = (self.out.len - self.out.at) as usize;
                let step = match allowance {
                    Some(max) => avail.min(max),
                    None => avail,
                };
                self.write_calls += 1;
                match self
                    .socket
                    .write(&pool.block(self.out.block)[at..at + step])
                {
                    Ok(0) => {
                        self.link.fail("the socket took no bytes");
                        self.out.release(pool);
                        failed = true;
                        break;
                    }
                    Ok(n) => {
                        self.out.at += n as u16;
                        written += n;
                        if single_call {
                            if self.out.at == self.out.len {
                                self.out.release(pool);
                            }
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.set_writable(false);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.link.fail(&e.to_string());
                        self.out.release(pool);
                        failed = true;
                        break;
                    }
                }
            }
        }
        if !failed
            && self.writable()
            && self.out_remaining() == 0
            && !self.link.has_output()
            && self.link.needs_ktls_close_notify()
        {
            loop {
                self.write_calls += 1;
                match zr_io::ktls::send_ktls_close_notify(self.socket.as_raw_fd()) {
                    Ok(()) => {
                        self.link.mark_ktls_close_notify_sent();
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.set_writable(false);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.link.fail_pooled(&e.to_string(), pool);
                        failed = true;
                        break;
                    }
                }
            }
        }
        if self.flags & FLAG_WRITE_SHUT == 0 && self.flushed() && self.link.wants_write_shutdown() {
            self.flags |= FLAG_WRITE_SHUT;
            let _ = self.socket.shutdown(Shutdown::Write);
        }
        let budget_stopped =
            single_call && !failed && !pool_blocked && self.writable() && !self.flushed();
        Flush {
            taken,
            written,
            failed,
            pool_blocked,
            budget_stopped,
        }
    }

    /// Bytes already taken from the link that wait for the socket to take them.
    pub(crate) fn out_remaining(&self) -> usize {
        self.out.remaining()
    }

    /// Returns every block borrowed from `pool` by this connection and its link.
    pub(crate) fn release_pool(&mut self, pool: &mut BlockPool) {
        self.out.release(pool);
        self.link.release_pooled(pool);
    }

    /// Turns the link into TLS once the carrier has asked for it and
    /// everything written before has been sent, as STARTTLS asks (RFC 3207).
    /// What the plain link had read and the carrier had not goes with it.
    /// From the asking on, the connection has until `deadline` to finish
    /// the handshake. Returns whether the link was turned.
    pub(crate) fn upgrade(
        &mut self,
        limits: LinkLimits,
        deadline: Nanos,
        pool: &mut BlockPool,
    ) -> bool {
        let Upgrade::Asked(config) = &self.upgrade else {
            return false;
        };
        if !matches!(self.phase, Phase::Running(_)) {
            return false;
        }
        self.flags &= !FLAG_AWAITING_FIRST_BYTES;
        self.hard_deadline.get_or_insert(deadline);
        if self.closing() || self.link.wants_shutdown() || !self.flushed() {
            return false;
        }
        let config = config.clone();
        self.upgrade = Upgrade::No;
        match TlsLink::with_limits(config, self.link.info().clone(), limits) {
            Ok(link) => {
                self.link.release_pooled(pool);
                self.link = Box::new(link);
                self.held.clear();
                self.flags &= !(FLAG_BUDGET_WRITABLE | FLAG_BUDGET_READABLE);
                if self.read_eof() {
                    self.link.feed_eof();
                }
                self.phase = match mem::replace(&mut self.phase, Phase::Closing) {
                    Phase::Running(carrier) => Phase::Upgrading(carrier),
                    other => other,
                };
                self.carrier_due = None;
                true
            }
            Err(_) => {
                self.link.close(1, b"TLS could not start");
                false
            }
        }
    }

    /// Lets go of what the connection is charged for its link's bytes, if
    /// it has a carrier. The edge does it each time before it hands the
    /// link to the carrier. The carrier is about to take what the link has
    /// received and to give it new bytes, and it charges what it holds
    /// itself: so no byte is counted twice, and what the link holds never
    /// stands in the way of what its own carrier asks for (DX11112). The
    /// connection is served after it, and charged again there.
    pub(crate) fn uncharge_buffers(&mut self) {
        if matches!(self.phase, Phase::Running(_)) {
            self.buffers.shrink(0);
        }
    }

    /// Charges the connection's share for what its link holds and for what
    /// is on its way to the socket, as far as the share and the budget
    /// have room. Bytes kept in an edge buffer pool are excluded because the
    /// pool is charged to the server's budget as a whole.
    pub(crate) fn charge_buffers(&mut self) {
        let held = self.link.unpooled_buffered();
        let charged = self.buffers.bytes();
        if held <= charged {
            self.buffers.shrink(held);
            return;
        }
        // No more is asked for than there is, so the budget counts no
        // refusal for a link. Only if another edge takes the room between
        // the asking and the taking is this refused and counted; the
        // charge then stays as it was until this connection's next turn.
        let fits = held.min(charged.saturating_add(self.share.room()));
        self.buffers.hold(&self.share, fits);
    }

    /// Whether everything handed to the socket has been written.
    pub(crate) fn flushed(&self) -> bool {
        self.out_remaining() == 0 && !self.link.has_output() && !self.link.needs_ktls_close_notify()
    }

    /// Extracts directional TLS 1.3 traffic secrets from a completed user-space
    /// `TlsLink` once all handshake and ticket records have flushed, installs
    /// kernel `kTLS` (`SOL_TLS` `TLS_TX` + `TLS_RX`) on `self.socket`, and
    /// swaps `self.link` to a zero-idle-buffer `KtlsLink`.
    pub(crate) fn try_upgrade_ktls(
        &mut self,
        limits: LinkLimits,
        pooled: bool,
        pool: &mut BlockPool,
    ) -> bool {
        if self.closing()
            || !self.flushed()
            || !matches!(self.phase, Phase::Running(_))
            || self.link.is_ktls()
            || !self.link.can_extract_ktls()
        {
            return false;
        }
        let Some((ktls_link, tx_keys, rx_keys)) = self.link.extract_ktls(limits, pooled, pool)
        else {
            return false;
        };
        self.out.release(pool);
        self.link = ktls_link;
        if let Err(e) = zr_io::ktls::install_ktls(self.socket.as_raw_fd(), &tx_keys, &rx_keys) {
            self.set_readable(false);
            self.flags |= FLAG_READ_EOF;
            self.link.fail_pooled(&e.to_string(), pool);
            return false;
        }
        true
    }

    /// Drains a non-application-data TLS record (or queued record) from an
    /// active Linux `kTLS` socket after `read(2)` or `IORING_OP_RECV` reported
    /// `-EIO`. Returns any application-data bytes read during the drain.
    pub(crate) fn drain_ktls_control(
        &mut self,
        buf: &mut [u8],
        pool: &mut BlockPool,
        now: Nanos,
    ) -> usize {
        loop {
            self.read_calls += 1;
            match zr_io::ktls::recv_ktls_control_record(self.socket.as_raw_fd(), buf) {
                Ok((_, 0)) => {
                    self.flags |= FLAG_READ_EOF;
                    self.set_readable(false);
                    self.link.feed_eof();
                    return 0;
                }
                Ok((zr_io::ktls::TLS_RECORD_TYPE_ALERT, n)) => {
                    if n >= 2 && buf[1] == 0 {
                        self.flags |= FLAG_READ_EOF;
                        self.set_readable(false);
                        self.link.note_ktls_peer_close_notify();
                    } else {
                        let code = buf.get(1).copied().unwrap_or(0);
                        self.flags |= FLAG_READ_EOF;
                        self.set_readable(false);
                        self.link
                            .fail_pooled(&format!("peer sent TLS alert {code}"), pool);
                    }
                    return 0;
                }
                Ok((zr_io::ktls::TLS_RECORD_TYPE_HANDSHAKE, _)) => {
                    // Post-handshake control message consumed; return so the
                    // caller can continue reading or re-arm multishot receive.
                    return 0;
                }
                Ok((zr_io::ktls::TLS_RECORD_TYPE_APPLICATION_DATA, n)) => {
                    self.feed_uring_data(&buf[..n], now, pool);
                    return n;
                }
                Ok((other, _)) => {
                    self.flags |= FLAG_READ_EOF;
                    self.set_readable(false);
                    self.link.fail_pooled(
                        &format!("unexpected kTLS record content type {other}"),
                        pool,
                    );
                    return 0;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.set_readable(false);
                    return 0;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.flags |= FLAG_READ_EOF;
                    self.set_readable(false);
                    self.link.fail_pooled(&e.to_string(), pool);
                    return 0;
                }
            }
        }
    }

    /// Feeds inbound bytes delivered by an `io_uring` `RECV_MULTISHOT`
    /// provided-buffer completion into this connection's link.
    pub(crate) fn feed_uring_data(&mut self, data: &[u8], now: Nanos, pool: &mut BlockPool) {
        if data.is_empty() || self.read_eof() {
            return;
        }
        self.note_first_bytes();
        match &mut self.phase {
            Phase::Sniff(sniffed) => sniffed.extend_from_slice(data),
            _ => {
                if pool.is_enabled() && self.link.is_pooled() {
                    let pushed = self.link.feed_pooled(data, now, pool);
                    if pushed < data.len() {
                        self.set_readable(false);
                        self.flags |= FLAG_READ_EOF;
                        self.link.fail_pooled(
                            "edge buffer pool exhausted during multishot receive",
                            pool,
                        );
                    }
                } else {
                    self.link.feed(data, now);
                }
            }
        }
    }

    /// Marks peer EOF delivered by an `io_uring` `RECV_MULTISHOT` completion.
    pub(crate) fn feed_uring_eof(&mut self) {
        if self.read_eof() {
            return;
        }
        self.flags |= FLAG_READ_EOF;
        self.set_readable(false);
        if !matches!(self.phase, Phase::Sniff(_)) {
            self.link.feed_eof();
        }
    }

    /// Fails the connection on a non-recoverable `io_uring` receive error.
    pub(crate) fn feed_uring_error(&mut self, reason: &str, pool: &mut BlockPool) {
        self.flags |= FLAG_READ_EOF;
        self.set_readable(false);
        self.link.fail_pooled(reason, pool);
    }

    /// Whether the connection can be dropped now.
    pub(crate) fn is_over(&self, now: Nanos) -> bool {
        if self.hard_deadline.is_some_and(|at| at <= now) {
            return true;
        }
        if !self.flushed() {
            return false;
        }
        if self.link.wants_shutdown() {
            return true;
        }
        match &self.phase {
            Phase::Running(carrier) => carrier.is_done(),
            Phase::Closing => true,
            Phase::Sniff(_) => self.read_eof(),
            Phase::Handshake(_) | Phase::Upgrading(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream as StdStream};
    use std::thread;
    use std::time::Duration;

    use zr_transport::TcpLink;

    use super::*;

    /// A connection over the loopback interface with no carrier, and the
    /// other end of its socket.
    fn pair() -> (Conn, StdStream) {
        pair_with(false)
    }

    fn pair_with(pooled: bool) -> (Conn, StdStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("no listener");
        let address = listener.local_addr().expect("no address");
        let peer = StdStream::connect(address).expect("no connection");
        let (socket, _) = listener.accept().expect("nothing accepted");
        socket.set_nonblocking(true).expect("a blocking socket");
        let link = if pooled {
            TcpLink::pooled(ConnInfo::memory(1), LinkLimits::default())
        } else {
            TcpLink::new(ConnInfo::memory(1))
        };
        let conn = Conn::new(
            TcpStream::from_std(socket),
            Box::new(link),
            Phase::Closing,
            0,
            Nanos::MAX,
            Budget::unlimited(),
        );
        (conn, peer)
    }

    /// Writes `data` to the connection's link and flushes until the socket
    /// has taken all of it. Nothing polls the socket here, so it is tried
    /// again whenever it was full.
    fn send(conn: &mut Conn, data: &[u8]) {
        let mut pool = BlockPool::disabled();
        let mut written = 0;
        for _ in 0..20_000 {
            if written < data.len() {
                written += conn
                    .link
                    .write(StreamId::SINGLE, &data[written..])
                    .expect("the link took no bytes");
            }
            conn.set_writable(true);
            conn.flush(&mut pool, None);
            if written == data.len() && conn.flushed() {
                return;
            }
            thread::sleep(Duration::from_millis(1));
        }
        panic!("the socket did not take {} bytes", data.len());
    }

    #[test]
    fn bytes_the_socket_has_taken_leave_nothing_behind_whatever_their_number() {
        // On both sides of 64 KiB, and well under it.
        for size in [2_000, 60_000, 65_000, 65_536, 300_000] {
            let (mut conn, mut peer) = pair();
            let reader = thread::spawn(move || {
                let mut got = vec![0u8; size];
                peer.read_exact(&mut got).expect("the peer read too little");
                got
            });
            send(&mut conn, &vec![7u8; size]);
            assert_eq!(reader.join().expect("the reader failed"), vec![7u8; size]);
            assert!(conn.flushed(), "after {size} bytes");
            assert_eq!(conn.out_remaining(), 0, "after {size} bytes");
            assert_eq!(conn.link.buffered(), 0, "after {size} bytes");
        }
    }

    #[test]
    fn small_writes_flush_directly_in_one_call_each() {
        let (mut conn, mut peer) = pair();
        send(&mut conn, &[7u8; 300]);
        assert!(conn.flushed());
        assert_eq!(conn.out_remaining(), 0);
        assert_eq!(conn.link.buffered(), 0);
        for _ in 0..100 {
            send(&mut conn, &[7u8; 300]);
            assert_eq!(conn.out_remaining(), 0);
            assert_eq!(conn.link.buffered(), 0);
        }
        assert_eq!(conn.write_calls(), 101);
        let mut got = vec![0u8; 101 * 300];
        peer.read_exact(&mut got).expect("the peer read too little");
        assert_eq!(got, vec![7u8; 101 * 300]);
    }

    #[test]
    fn pooled_conn_streams_large_writes_with_a_single_block_and_leaves_zero_in_use() {
        let size = 4 * BLOCK_SIZE + 123;
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let (mut conn, mut peer) = pair_with(true);
        let mut pool = BlockPool::with_blocks(1);
        let reader = thread::spawn(move || {
            let mut got = vec![0u8; size];
            peer.read_exact(&mut got).expect("the peer read too little");
            got
        });
        let mut written = 0;
        for _ in 0..20_000 {
            if written < payload.len() {
                written += conn
                    .link
                    .write_pooled(StreamId::SINGLE, &payload[written..], &mut pool)
                    .expect("the link took no bytes");
            }
            conn.set_writable(true);
            conn.flush(&mut pool, None);
            assert!(pool.in_use() <= 1);
            if written == payload.len() && conn.flushed() {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(written, payload.len());
        assert!(conn.flushed());
        assert_eq!(pool.in_use(), 0);
        assert_eq!(pool.peak(), 1);
        assert_eq!(reader.join().expect("the reader failed"), payload);
        conn.release_pool(&mut pool);
        assert_eq!(pool.in_use(), 0);
    }

    #[test]
    fn single_buffer_request_and_reply_take_one_read_and_one_write() {
        use std::time::Instant;

        use mio::{Events, Interest, Poll, Token};

        for pooled in [false, true] {
            let (mut conn, mut peer) = pair_with(pooled);
            peer.set_nodelay(true).expect("nodelay");
            let mut pool = if pooled {
                BlockPool::with_blocks(4)
            } else {
                BlockPool::disabled()
            };
            let mut poll = Poll::new().expect("poll");
            poll.registry()
                .register(
                    &mut conn.socket,
                    Token(1),
                    Interest::READABLE | Interest::WRITABLE,
                )
                .expect("register");
            let mut events = Events::with_capacity(8);
            let mut buf = vec![0u8; READ_CHUNK];
            conn.set_readable(false);

            for round in 0..2u8 {
                let req = [0x10 + round; 64];
                let rep = [0x80 + round; 128];
                peer.write_all(&req).expect("write req");

                let deadline = Instant::now() + Duration::from_secs(5);
                while !conn.readable() {
                    assert!(Instant::now() < deadline, "timed out waiting for readable");
                    poll.poll(&mut events, Some(Duration::from_millis(50)))
                        .expect("poll");
                    for ev in &events {
                        if ev.is_readable() || ev.is_read_closed() || ev.is_error() {
                            conn.set_readable(true);
                        }
                        if ev.is_read_closed() || ev.is_error() {
                            conn.mark_read_closed();
                        }
                    }
                }

                let reads_before = conn.read_calls();
                let writes_before = conn.write_calls();
                assert!(conn.read_socket(&mut buf, &mut pool, 0, None) > 0);
                assert_eq!(
                    conn.read_calls() - reads_before,
                    1,
                    "pooled={pooled} round={round}: short read must stop without EAGAIN retry"
                );
                assert!(!conn.readable());
                let mut got_req = [0u8; 64];
                assert_eq!(
                    conn.link
                        .read_pooled(StreamId::SINGLE, &mut got_req, &mut pool),
                    Ok(StreamRead::Data(64))
                );
                assert_eq!(got_req, req);

                assert_eq!(
                    conn.link.write_pooled(StreamId::SINGLE, &rep, &mut pool),
                    Ok(rep.len())
                );
                conn.set_writable(true);
                let flush = conn.flush(&mut pool, None);
                assert!(!flush.failed);
                assert!(conn.flushed());
                assert_eq!(flush.written, rep.len());
                assert_eq!(
                    conn.write_calls() - writes_before,
                    1,
                    "pooled={pooled} round={round}: single-buffer reply must flush in one write"
                );

                let mut got_rep = [0u8; 128];
                peer.read_exact(&mut got_rep).expect("read rep");
                assert_eq!(got_rep, rep);
            }
            conn.release_pool(&mut pool);
            assert_eq!(pool.in_use(), 0);
        }
    }

    #[test]
    fn wrapped_heap_queue_flushes_in_one_writev_call() {
        let (mut conn, mut peer) = pair();
        let mut pool = BlockPool::disabled();
        assert_eq!(conn.link.write(StreamId::SINGLE, &[1u8; 700]), Ok(700));
        let mut dropped = Vec::new();
        assert_eq!(conn.link.take_output(&mut dropped, 600), 600);
        assert_eq!(conn.link.write(StreamId::SINGLE, &[2u8; 500]), Ok(500));

        let flush = conn.flush(&mut pool, None);
        assert!(!flush.failed);
        assert!(conn.flushed());
        assert_eq!(flush.written, 600);
        assert_eq!(conn.write_calls(), 1);

        let mut got = vec![0u8; 600];
        peer.read_exact(&mut got).expect("read wrapped");
        let mut want = vec![1u8; 100];
        want.extend_from_slice(&[2u8; 500]);
        assert_eq!(got, want);
    }

    #[test]
    fn pooled_multi_block_reply_flushes_in_one_writev_call() {
        let (mut conn, mut peer) = pair_with(true);
        let mut pool = BlockPool::with_blocks(4);
        let size = BLOCK_SIZE + 123;
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            conn.link
                .write_pooled(StreamId::SINGLE, &payload, &mut pool),
            Ok(size)
        );
        assert_eq!(pool.in_use(), 2);

        let flush = conn.flush(&mut pool, None);
        assert!(!flush.failed);
        assert!(conn.flushed());
        assert_eq!(flush.written, size);
        assert_eq!(conn.write_calls(), 1);
        assert_eq!(pool.in_use(), 0);

        let mut got = vec![0u8; size];
        peer.read_exact(&mut got).expect("read pooled reply");
        assert_eq!(got, payload);
    }

    #[test]
    fn short_read_with_fin_drains_data_and_eof_under_edge_triggered_poll() {
        use std::time::Instant;

        use mio::{Events, Interest, Poll, Token};

        let payload = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        for pooled in [false, true] {
            for sniffing in [false, true] {
                let (mut conn, mut peer) = pair_with(pooled);
                if sniffing {
                    conn.phase = Phase::Sniff(Vec::new());
                }
                let mut pool = if pooled {
                    BlockPool::with_blocks(4)
                } else {
                    BlockPool::disabled()
                };
                let mut poll = Poll::new().expect("poll");
                poll.registry()
                    .register(
                        &mut conn.socket,
                        Token(1),
                        Interest::READABLE | Interest::WRITABLE,
                    )
                    .expect("register");
                peer.write_all(payload).expect("write payload");
                peer.shutdown(Shutdown::Write).expect("shutdown write");

                let mut events = Events::with_capacity(8);
                let deadline = Instant::now() + Duration::from_secs(5);
                while !conn.read_closed() {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for read_closed"
                    );
                    poll.poll(&mut events, Some(Duration::from_millis(50)))
                        .expect("poll");
                    for ev in &events {
                        if ev.is_read_closed() || ev.is_error() {
                            conn.mark_read_closed();
                        }
                    }
                }
                conn.set_readable(true);
                let mut buf = vec![0u8; READ_CHUNK];
                assert!(conn.read_socket(&mut buf, &mut pool, 0, None) > 0);
                if sniffing {
                    // Sniff stops once 4 bytes arrive, keeping readable true so the
                    // next round still drains EOF.
                    assert!(conn.readable());
                    let Phase::Sniff(sniffed) = &conn.phase else {
                        panic!("expected sniff phase");
                    };
                    assert_eq!(sniffed.as_slice(), payload);
                    conn.phase = Phase::Closing;
                    conn.read_socket(&mut buf, &mut pool, 0, None);
                }
                assert!(conn.read_eof(), "pooled={pooled} sniffing={sniffing}");
                assert!(!conn.readable());
                assert_eq!(conn.read_calls(), 2);
                if !sniffing {
                    let mut got = vec![0u8; payload.len()];
                    assert_eq!(
                        conn.link.read_pooled(StreamId::SINGLE, &mut got, &mut pool),
                        Ok(StreamRead::Data(payload.len()))
                    );
                    assert_eq!(got.as_slice(), payload);
                    assert_eq!(
                        conn.link.read_pooled(StreamId::SINGLE, &mut got, &mut pool),
                        Ok(StreamRead::End)
                    );
                }
                conn.release_pool(&mut pool);
                assert_eq!(pool.in_use(), 0);
            }
        }
    }

    #[test]
    fn pooled_out_stays_compact() {
        assert_eq!(std::mem::size_of::<PooledOut>(), 8);
    }

    #[test]
    fn budgeted_read_and_flush_bound_bytes_and_keep_readiness() {
        let (mut conn, mut peer) = pair();
        peer.set_nodelay(true).expect("nodelay");
        let mut pool = BlockPool::disabled();
        let incoming: Vec<u8> = (0..500).map(|i| (i % 251) as u8).collect();
        peer.write_all(&incoming).expect("write incoming");

        // Wait until the loopback kernel queue holds the full 500 bytes.
        let mut buf = vec![0u8; READ_CHUNK];
        assert_eq!(conn.read_socket(&mut buf, &mut pool, 0, Some(0)), 0);
        assert_eq!(conn.read_calls(), 0);
        assert!(conn.readable());

        let mut got = Vec::new();
        for _ in 0..200 {
            conn.set_readable(true);
            let n = conn.read_socket(&mut buf, &mut pool, 0, Some(120));
            assert!(n <= 120);
            if n == 120 {
                assert!(conn.readable(), "full allowance read must stay readable");
            }
            let mut chunk = [0u8; 128];
            while let Ok(StreamRead::Data(k)) =
                conn.link
                    .read_pooled(StreamId::SINGLE, &mut chunk, &mut pool)
            {
                got.extend_from_slice(&chunk[..k]);
            }
            if got.len() == incoming.len() {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(got, incoming);

        // Wrapped heap queue capped by flush allowance drains across single-call flushes.
        assert_eq!(conn.link.write(StreamId::SINGLE, &[1u8; 700]), Ok(700));
        let mut dropped = Vec::new();
        assert_eq!(conn.link.take_output(&mut dropped, 600), 600);
        assert_eq!(conn.link.write(StreamId::SINGLE, &[2u8; 500]), Ok(500));

        let f0 = conn.flush(&mut pool, Some(0));
        assert_eq!(f0.written, 0);
        assert!(f0.budget_stopped);
        assert_eq!(conn.write_calls(), 0);

        let f1 = conn.flush(&mut pool, Some(250));
        assert_eq!(f1.written, 250);
        assert!(f1.budget_stopped);
        assert_eq!(conn.write_calls(), 1);

        let f2 = conn.flush(&mut pool, Some(500));
        assert_eq!(f2.written, 350);
        assert!(!f2.budget_stopped);
        assert!(conn.flushed());
        assert_eq!(conn.write_calls(), 2);

        let mut out = vec![0u8; 600];
        peer.read_exact(&mut out).expect("read out");
        let mut want = vec![1u8; 100];
        want.extend_from_slice(&[2u8; 500]);
        assert_eq!(out, want);
    }

    #[test]
    fn held_write_caps_plaintext_handed_to_tls_link() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let key = zr_transport::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let cfg = zr_transport::server_config(vec![cert.der().clone()], key, &[], false).unwrap();
        let (mut conn, _peer) = pair();
        conn.link = Box::new(TlsLink::new(cfg, ConnInfo::memory(7)).unwrap());
        let mut pool = BlockPool::disabled();
        let mut budget = 1024usize;
        let payload = vec![0x42u8; 16 * 1024];
        {
            let writable = conn.writable();
            let mut held = Held {
                socket: &mut conn.socket,
                writable,
                write_calls: &mut conn.write_calls,
                link: &mut *conn.link,
                events: &mut conn.held,
                upgrade: &mut conn.upgrade,
                pool: &mut pool,
                allow_read: false,
                write_budget: Some(&mut budget),
                link_write_room: None,
                plaintext_written: 0,
                budget_write_blocked: false,
                link_write_blocked: false,
                budget_read_blocked: false,
                failed: false,
            };
            let n = held.write(StreamId::SINGLE, &payload).unwrap();
            assert_eq!(n, 1024);
            assert_eq!(held.plaintext_written, 1024);
            assert!(held.budget_write_blocked);
            // A second write with zero remaining budget hands zero bytes to the link.
            assert_eq!(held.write(StreamId::SINGLE, &payload[1024..]).unwrap(), 0);
            assert_eq!(held.plaintext_written, 1024);
            // Suppressed read sets budget_read_blocked without pulling from link.
            let mut scratch = [0u8; 16];
            assert_eq!(
                held.read(StreamId::SINGLE, &mut scratch),
                Ok(StreamRead::Blocked)
            );
            assert!(held.budget_read_blocked);
        }
        assert_eq!(budget, 0);
    }

    #[test]
    fn held_poll_event_buffers_non_writable_events_when_reads_suppressed() {
        let (mut conn, _peer) = pair();
        while conn.link.poll_event().is_some() {}
        let mut pool = BlockPool::disabled();

        // 1. Pre-queued events: Writable is surfaced while Readable and Closed stay ordered.
        conn.held.push_back(ConnEvent::Readable {
            stream: StreamId::SINGLE,
        });
        conn.held.push_back(ConnEvent::Writable {
            stream: StreamId::SINGLE,
        });
        conn.held.push_back(ConnEvent::Closed {
            reason: zr_gateway::CloseReason::Local,
        });
        {
            let writable = conn.writable();
            let mut held = Held {
                socket: &mut conn.socket,
                writable,
                write_calls: &mut conn.write_calls,
                link: &mut *conn.link,
                events: &mut conn.held,
                upgrade: &mut conn.upgrade,
                pool: &mut pool,
                allow_read: false,
                write_budget: None,
                link_write_room: None,
                plaintext_written: 0,
                budget_write_blocked: false,
                link_write_blocked: false,
                budget_read_blocked: false,
                failed: false,
            };
            assert!(matches!(
                held.poll_event(),
                Some(ConnEvent::Writable {
                    stream: StreamId::SINGLE
                })
            ));
            assert!(held.budget_read_blocked);
            assert!(held.poll_event().is_none());
        }
        {
            let writable = conn.writable();
            let mut held = Held {
                socket: &mut conn.socket,
                writable,
                write_calls: &mut conn.write_calls,
                link: &mut *conn.link,
                events: &mut conn.held,
                upgrade: &mut conn.upgrade,
                pool: &mut pool,
                allow_read: true,
                write_budget: None,
                link_write_room: None,
                plaintext_written: 0,
                budget_write_blocked: false,
                link_write_blocked: false,
                budget_read_blocked: false,
                failed: false,
            };
            assert!(matches!(
                held.poll_event(),
                Some(ConnEvent::Readable {
                    stream: StreamId::SINGLE
                })
            ));
            assert!(matches!(
                held.poll_event(),
                Some(ConnEvent::Closed {
                    reason: zr_gateway::CloseReason::Local
                })
            ));
            assert!(held.poll_event().is_none());
        }

        // 2. Link-queued events: fill send buffer, drain to raise Writable, feed bytes and fail.
        let chunk = vec![1u8; 64 * 1024];
        loop {
            let n = conn.link.write(StreamId::SINGLE, &chunk).unwrap();
            if n < chunk.len() {
                break;
            }
        }
        let mut drained = Vec::new();
        assert!(conn.link.take_output(&mut drained, usize::MAX) > 0);
        conn.link.feed(b"tail", 0);
        conn.link.fail("gone");
        {
            let writable = conn.writable();
            let mut held = Held {
                socket: &mut conn.socket,
                writable,
                write_calls: &mut conn.write_calls,
                link: &mut *conn.link,
                events: &mut conn.held,
                upgrade: &mut conn.upgrade,
                pool: &mut pool,
                allow_read: false,
                write_budget: None,
                link_write_room: None,
                plaintext_written: 0,
                budget_write_blocked: false,
                link_write_blocked: false,
                budget_read_blocked: false,
                failed: false,
            };
            assert!(matches!(
                held.poll_event(),
                Some(ConnEvent::Writable {
                    stream: StreamId::SINGLE
                })
            ));
            assert!(held.budget_read_blocked);
            assert!(held.poll_event().is_none());
        }
        {
            let writable = conn.writable();
            let mut held = Held {
                socket: &mut conn.socket,
                writable,
                write_calls: &mut conn.write_calls,
                link: &mut *conn.link,
                events: &mut conn.held,
                upgrade: &mut conn.upgrade,
                pool: &mut pool,
                allow_read: true,
                write_budget: None,
                link_write_room: None,
                plaintext_written: 0,
                budget_write_blocked: false,
                link_write_blocked: false,
                budget_read_blocked: false,
                failed: false,
            };
            assert!(matches!(
                held.poll_event(),
                Some(ConnEvent::Readable {
                    stream: StreamId::SINGLE
                })
            ));
            assert!(matches!(
                held.poll_event(),
                Some(ConnEvent::Closed {
                    reason: zr_gateway::CloseReason::Failed(_)
                })
            ));
            assert!(held.poll_event().is_none());
        }
    }

    #[test]
    fn held_write_direct_bypasses_link_cap_without_spilling_would_block() {
        let (mut conn, mut peer) = pair();
        let mut pool = BlockPool::disabled();
        let chunk = vec![0x55u8; 64 * 1024];
        let mut total_sent = 0usize;
        for _ in 0..1024 {
            let (sent, blocked, writable_after) = {
                let writable = conn.writable();
                let mut held = Held {
                    socket: &mut conn.socket,
                    writable,
                    write_calls: &mut conn.write_calls,
                    link: &mut *conn.link,
                    events: &mut conn.held,
                    upgrade: &mut conn.upgrade,
                    pool: &mut pool,
                    allow_read: true,
                    write_budget: None,
                    link_write_room: Some(0),
                    plaintext_written: 0,
                    budget_write_blocked: false,
                    link_write_blocked: false,
                    budget_read_blocked: false,
                    failed: false,
                };
                let n = held.write(StreamId::SINGLE, &chunk).unwrap();
                (n, held.link_write_blocked, held.writable)
            };
            conn.set_writable(writable_after);
            total_sent += sent;
            assert_eq!(
                conn.link.buffered(),
                0,
                "WouldBlock remainder must not spill into link"
            );
            if blocked {
                assert!(!conn.writable());
                break;
            }
        }
        assert!(total_sent > 0 && !conn.writable());
        let mut got = vec![0u8; total_sent];
        peer.read_exact(&mut got).unwrap();
        assert!(got.iter().all(|&b| b == 0x55));
    }
}
