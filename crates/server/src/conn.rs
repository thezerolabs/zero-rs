//! One TCP connection on an edge thread: its socket, its transport link, the
//! carrier speaking its protocol and what the gateway keeps for it.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::mem;
use std::net::Shutdown;
use std::sync::Arc;

use mio::net::TcpStream;
use zr_core::Nanos;
use zr_gateway::{
    Budget, Carrier, Charge, ConnEvent, ConnInfo, ConnState, Connection, Read as StreamRead,
    StreamError, StreamId, StreamKind,
};
use zr_transport::{BLOCK_SIZE, BlockId, BlockPool, ByteLink, LinkLimits, TlsLink, rustls};

use crate::door::Source;
use crate::stats::Label;

/// How much is read from a socket at a time.
pub(crate) const READ_CHUNK: usize = 64 * 1024;
/// How much is read from one socket before others get their turn.
const READ_BUDGET: usize = 256 * 1024;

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

/// A connection as its carrier sees it: the link, with the events the edge
/// read while it was choosing a carrier handed out first.
pub(crate) struct Held<'a> {
    pub(crate) socket: &'a mut TcpStream,
    pub(crate) writable: &'a mut bool,
    pub(crate) write_calls: &'a mut u64,
    pub(crate) link: &'a mut (dyn ByteLink + Send),
    pub(crate) events: &'a mut VecDeque<ConnEvent>,
    pub(crate) upgrade: &'a mut Upgrade,
    pub(crate) pool: &'a mut BlockPool,
    /// Set if a direct socket write during pool exhaustion failed.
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
        self.events.pop_front().or_else(|| self.link.poll_event())
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.link.open(kind)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<StreamRead, StreamError> {
        // What the plain link still holds came before TLS: it is never read.
        if matches!(self.upgrade, Upgrade::Asked(_)) {
            return Ok(StreamRead::Blocked);
        }
        self.link.read_pooled(stream, buf, self.pool)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        // When the edge pool is exhausted on a plain TCP link with an empty
        // send queue and a writable socket, write directly to the socket so
        // outbound replies still make forward progress without deadlock (even
        // with a single-block pool under pipelining).
        if self.link.is_pooled()
            && !self.pool.has_free()
            && !self.link.has_output()
            && *self.writable
            && stream == StreamId::SINGLE
            && !data.is_empty()
            && self.link.can_write_stream()
        {
            let mut sent = 0;
            while sent < data.len() {
                *self.write_calls += 1;
                match self.socket.write(&data[sent..]) {
                    Ok(0) => {
                        self.failed = true;
                        self.link.fail_pooled("the socket took no bytes", self.pool);
                        return Err(StreamError::Closed);
                    }
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        *self.writable = false;
                        let _ = self.link.write_pooled(stream, &data[sent..], self.pool);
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
            return Ok(sent);
        }
        self.link.write_pooled(stream, data, self.pool)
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
}

/// Socket wrapper that counts `write` and `write_vectored` system calls made
/// while draining a link directly via [`ByteLink::write_output`].
struct CountingWriter<'a> {
    socket: &'a mut TcpStream,
    calls: &'a mut u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        *self.calls += 1;
        self.socket.write(buf)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        *self.calls += 1;
        self.socket.write_vectored(bufs)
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

const FLAG_READ_EOF: u8 = 1 << 0;
const FLAG_WRITE_SHUT: u8 = 1 << 1;
const FLAG_READ_WAITING: u8 = 1 << 2;
const FLAG_WRITE_WAITING: u8 = 1 << 3;
const FLAG_READ_CLOSED: u8 = 1 << 4;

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
    pub(crate) readable: bool,
    pub(crate) writable: bool,
    /// Packed connection state bits (`read_eof`, `write_shut`, `read_waiting`,
    /// `write_waiting`, `read_closed`) so `Conn` stays within its measured
    /// table entry size.
    flags: u8,
    /// Optional single-block pool staging buffer for pooled TLS links.
    out: PooledOut,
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
    /// Whether it is on the edge's list of connections to serve.
    pub(crate) queued: bool,
    /// Whether the edge has asked it to close.
    pub(crate) closing: bool,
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
            readable: true,
            writable: true,
            flags: 0,
            out: PooledOut::EMPTY,
            read_calls: 0,
            write_calls: 0,
            carrier_due: None,
            hard_deadline: Some(hard_deadline),
            filed: None,
            queued: false,
            closing: false,
        }
    }

    fn set_flag(&mut self, bit: u8, on: bool) {
        if on {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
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

    /// Reads what the socket has, up to a budget, into the link or the sniff
    /// buffer. A short read (`0 < n < limit`) on a TCP stream socket marks the
    /// socket drained without a follow-up `WouldBlock` read unless the poller
    /// already reported half-close or error (`read_closed`), in which case
    /// reading continues until `Ok(0)` or an error is observed. When `pool` is
    /// enabled and has no free block (and the link has no remaining tail space
    /// in its current receive block), stops reading without clearing
    /// `readable`. Returns whether anything arrived.
    pub(crate) fn read_socket(&mut self, buf: &mut [u8], pool: &mut BlockPool, now: Nanos) -> bool {
        // Once TLS has been asked for, what the client sends is for the TLS
        // link to come. It waits in the socket until then.
        if matches!(self.upgrade, Upgrade::Asked(_)) {
            return false;
        }
        let mut budget = READ_BUDGET;
        let mut any = false;
        if !pool.is_enabled() {
            while self.readable && !self.read_eof() && budget > 0 {
                let sniffing = matches!(self.phase, Phase::Sniff(_));
                if !sniffing && self.link.read_paused() {
                    break;
                }
                let limit = buf.len().min(budget);
                if limit == 0 {
                    break;
                }
                self.read_calls += 1;
                match self.socket.read(&mut buf[..limit]) {
                    Ok(0) => {
                        self.flags |= FLAG_READ_EOF;
                        self.readable = false;
                        if !sniffing {
                            self.link.feed_eof();
                        }
                    }
                    Ok(n) => {
                        any = true;
                        budget = budget.saturating_sub(n);
                        if n < limit && !self.read_closed() {
                            self.readable = false;
                        }
                        match &mut self.phase {
                            Phase::Sniff(sniffed) => {
                                sniffed.extend_from_slice(&buf[..n]);
                                // The decision needs four bytes; stop there so
                                // the link is fed within its limits.
                                if sniffed.len() >= 4 {
                                    break;
                                }
                            }
                            _ => self.link.feed(&buf[..n], now),
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.readable = false,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.readable = false;
                        self.flags |= FLAG_READ_EOF;
                        self.link.fail(&e.to_string());
                    }
                }
            }
            return any;
        }

        while self.readable && !self.read_eof() && budget > 0 {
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
                        self.readable = false;
                    }
                    Ok(n) => {
                        any = true;
                        budget = budget.saturating_sub(n);
                        if n < limit && !read_closed {
                            self.readable = false;
                        }
                        sniffed.extend_from_slice(&buf[..n]);
                        if sniffed.len() >= 4 {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.readable = false,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.readable = false;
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
                            self.readable = false;
                            self.link.feed_eof();
                        }
                        Ok(n) => {
                            any = true;
                            budget = budget.saturating_sub(n);
                            if n < limit && !self.read_closed() {
                                self.readable = false;
                            }
                            self.link.commit_recv(n, now, pool);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.readable = false,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => {
                            self.readable = false;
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
                            self.readable = false;
                            self.link.feed_eof();
                        }
                        Ok(n) => {
                            any = true;
                            budget = budget.saturating_sub(n);
                            if n < limit && !self.read_closed() {
                                self.readable = false;
                            }
                            self.link.push_recv_block(block, n, now, pool);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            pool.release(block);
                            self.readable = false;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                            pool.release(block);
                        }
                        Err(e) => {
                            pool.release(block);
                            self.readable = false;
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
            let limit = BLOCK_SIZE.min(budget).min(buf.len());
            if limit == 0 {
                break;
            }
            self.read_calls += 1;
            match self.socket.read(&mut buf[..limit]) {
                Ok(0) => {
                    self.flags |= FLAG_READ_EOF;
                    self.readable = false;
                    self.link.feed_eof();
                }
                Ok(n) => {
                    any = true;
                    budget = budget.saturating_sub(n);
                    if n < limit && !self.read_closed() {
                        self.readable = false;
                    }
                    self.link.feed(&buf[..n], now);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.readable = false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.readable = false;
                    self.flags |= FLAG_READ_EOF;
                    self.link.fail(&e.to_string());
                }
            }
        }
        any
    }

    /// Whether the peer has ended its side.
    pub(crate) fn read_eof(&self) -> bool {
        self.flags & FLAG_READ_EOF != 0
    }

    /// Writes what the link has for the socket, as far as the socket takes
    /// it, returning any emptied pool blocks to `pool` immediately. Plain TCP
    /// links and unpooled TLS links write straight from the link's queue via
    /// `write` or `write_vectored` with no staging copy.
    pub(crate) fn flush(&mut self, pool: &mut BlockPool) -> Flush {
        let mut taken = 0;
        let mut written = 0;
        let mut failed = false;
        let mut pool_blocked = false;
        if self.link.is_pooled() || !pool.is_enabled() {
            while self.writable && self.link.has_output() {
                let mut writer = CountingWriter {
                    socket: &mut self.socket,
                    calls: &mut self.write_calls,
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
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.writable = false;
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
                    if !self.writable || !self.link.has_output() {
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
                self.write_calls += 1;
                match self
                    .socket
                    .write(&pool.block(self.out.block)[self.out.at as usize..self.out.len as usize])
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
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.writable = false;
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
        if self.flags & FLAG_WRITE_SHUT == 0 && self.flushed() && self.link.wants_write_shutdown() {
            self.flags |= FLAG_WRITE_SHUT;
            let _ = self.socket.shutdown(Shutdown::Write);
        }
        Flush {
            taken,
            written,
            failed,
            pool_blocked,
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
        self.hard_deadline.get_or_insert(deadline);
        if self.closing || self.link.wants_shutdown() || !self.flushed() {
            return false;
        }
        let config = config.clone();
        self.upgrade = Upgrade::No;
        match TlsLink::with_limits(config, self.link.info().clone(), limits) {
            Ok(link) => {
                self.link.release_pooled(pool);
                self.link = Box::new(link);
                self.held.clear();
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
        self.out_remaining() == 0 && !self.link.has_output()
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
            conn.writable = true;
            conn.flush(&mut pool);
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
            conn.writable = true;
            conn.flush(&mut pool);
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
            conn.readable = false;

            for round in 0..2u8 {
                let req = [0x10 + round; 64];
                let rep = [0x80 + round; 128];
                peer.write_all(&req).expect("write req");

                let deadline = Instant::now() + Duration::from_secs(5);
                while !conn.readable {
                    assert!(Instant::now() < deadline, "timed out waiting for readable");
                    poll.poll(&mut events, Some(Duration::from_millis(50)))
                        .expect("poll");
                    for ev in &events {
                        if ev.is_readable() || ev.is_read_closed() || ev.is_error() {
                            conn.readable = true;
                        }
                        if ev.is_read_closed() || ev.is_error() {
                            conn.mark_read_closed();
                        }
                    }
                }

                let reads_before = conn.read_calls();
                let writes_before = conn.write_calls();
                assert!(conn.read_socket(&mut buf, &mut pool, 0));
                assert_eq!(
                    conn.read_calls() - reads_before,
                    1,
                    "pooled={pooled} round={round}: short read must stop without EAGAIN retry"
                );
                assert!(!conn.readable);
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
                conn.writable = true;
                let flush = conn.flush(&mut pool);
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

        let flush = conn.flush(&mut pool);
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

        let flush = conn.flush(&mut pool);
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
                conn.readable = true;
                let mut buf = vec![0u8; READ_CHUNK];
                assert!(conn.read_socket(&mut buf, &mut pool, 0));
                if sniffing {
                    // Sniff stops once 4 bytes arrive, keeping readable true so the
                    // next round still drains EOF.
                    assert!(conn.readable);
                    let Phase::Sniff(sniffed) = &conn.phase else {
                        panic!("expected sniff phase");
                    };
                    assert_eq!(sniffed.as_slice(), payload);
                    conn.phase = Phase::Closing;
                    conn.read_socket(&mut buf, &mut pool, 0);
                }
                assert!(conn.read_eof(), "pooled={pooled} sniffing={sniffing}");
                assert!(!conn.readable);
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
}
