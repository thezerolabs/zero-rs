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
use zr_transport::{ByteLink, LinkLimits, TlsLink, rustls};

use crate::door::Source;
use crate::stats::Label;

/// How much is read from a socket at a time.
pub(crate) const READ_CHUNK: usize = 64 * 1024;
/// How much is read from one socket before others get their turn.
const READ_BUDGET: usize = 256 * 1024;
/// How much is taken from a link for the socket at a time.
const WRITE_CHUNK: usize = 64 * 1024;
/// The most room a connection keeps for bytes on their way to the socket
/// once the socket has taken them all. A buffer that has grown past it is
/// given back whole: a connection that waits holds next to nothing,
/// whatever it once sent, and one whose answers fit in it allocates nothing
/// from one to the next (DX14101).
const KEEP_OUT: usize = 1024;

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
    pub(crate) link: &'a mut (dyn ByteLink + Send),
    pub(crate) events: &'a mut VecDeque<ConnEvent>,
    pub(crate) upgrade: &'a mut Upgrade,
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
        self.link.read(stream, buf)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        self.link.write(stream, data)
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
}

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
    read_eof: bool,
    write_shut: bool,
    /// Bytes taken from the link that the socket has not taken yet.
    out: Vec<u8>,
    out_at: usize,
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
            read_eof: false,
            write_shut: false,
            out: Vec::new(),
            out_at: 0,
            carrier_due: None,
            hard_deadline: Some(hard_deadline),
            filed: None,
            queued: false,
            closing: false,
        }
    }

    /// Reads what the socket has, up to a budget, into the link or the sniff
    /// buffer. Returns whether anything arrived.
    pub(crate) fn read_socket(&mut self, buf: &mut [u8], now: Nanos) -> bool {
        // Once TLS has been asked for, what the client sends is for the TLS
        // link to come. It waits in the socket until then.
        if matches!(self.upgrade, Upgrade::Asked(_)) {
            return false;
        }
        let mut budget = READ_BUDGET;
        let mut any = false;
        while self.readable && !self.read_eof && budget > 0 {
            let sniffing = matches!(self.phase, Phase::Sniff(_));
            if !sniffing && self.link.read_paused() {
                break;
            }
            match self.socket.read(buf) {
                Ok(0) => {
                    self.read_eof = true;
                    self.readable = false;
                    if !sniffing {
                        self.link.feed_eof();
                    }
                }
                Ok(n) => {
                    any = true;
                    budget = budget.saturating_sub(n);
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
                    self.read_eof = true;
                    self.link.fail(&e.to_string());
                }
            }
        }
        any
    }

    /// Whether the peer has ended its side.
    pub(crate) fn read_eof(&self) -> bool {
        self.read_eof
    }

    /// Writes what the link has for the socket, as far as the socket takes
    /// it.
    pub(crate) fn flush(&mut self) -> Flush {
        let mut taken = 0;
        let mut written = 0;
        let mut failed = false;
        loop {
            if self.out_at == self.out.len() {
                self.out.clear();
                self.out_at = 0;
                // Taking from the link only when the socket can take more
                // keeps the back-pressure in the link, where the carrier
                // sees it.
                if !self.writable {
                    break;
                }
                let n = self.link.take_output(&mut self.out, WRITE_CHUNK);
                if n == 0 {
                    break;
                }
                taken += n;
            }
            match self.socket.write(&self.out[self.out_at..]) {
                Ok(0) => {
                    self.link.fail("the socket took no bytes");
                    self.out.clear();
                    self.out_at = 0;
                    failed = true;
                    break;
                }
                Ok(n) => {
                    self.out_at += n;
                    written += n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.writable = false;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.link.fail(&e.to_string());
                    self.out.clear();
                    self.out_at = 0;
                    failed = true;
                    break;
                }
            }
        }
        // Here and not at each chunk: what the link has for the socket is
        // taken a chunk at a time, and all of it goes through one buffer.
        if self.out.is_empty() && self.out.capacity() > KEEP_OUT {
            self.out = Vec::new();
        }
        if !self.write_shut && self.flushed() && self.link.wants_write_shutdown() {
            self.write_shut = true;
            let _ = self.socket.shutdown(Shutdown::Write);
        }
        Flush {
            taken,
            written,
            failed,
        }
    }

    /// Bytes already taken from the link that wait for the socket to take them.
    pub(crate) fn out_remaining(&self) -> usize {
        self.out.len() - self.out_at
    }

    /// Turns the link into TLS once the carrier has asked for it and
    /// everything written before has been sent, as STARTTLS asks (RFC 3207).
    /// What the plain link had read and the carrier had not goes with it.
    /// From the asking on, the connection has until `deadline` to finish
    /// the handshake. Returns whether the link was turned.
    pub(crate) fn upgrade(&mut self, limits: LinkLimits, deadline: Nanos) -> bool {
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
                self.link = Box::new(link);
                self.held.clear();
                if self.read_eof {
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
    /// have room. The edge does it when it has done with the connection
    /// for a turn. What does not fit is not charged. The bytes are in the
    /// server already and the link's limits bound them, so nothing is
    /// refused and nothing is closed for them (DX11112).
    pub(crate) fn charge_buffers(&mut self) {
        let held = self.link.buffered() + (self.out.len() - self.out_at);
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
        self.out_at == self.out.len() && !self.link.has_output()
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
            Phase::Sniff(_) => self.read_eof,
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
        let listener = TcpListener::bind("127.0.0.1:0").expect("no listener");
        let address = listener.local_addr().expect("no address");
        let peer = StdStream::connect(address).expect("no connection");
        let (socket, _) = listener.accept().expect("nothing accepted");
        socket.set_nonblocking(true).expect("a blocking socket");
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

    /// Writes `data` to the connection's link and flushes until the socket
    /// has taken all of it. Nothing polls the socket here, so it is tried
    /// again whenever it was full.
    fn send(conn: &mut Conn, data: &[u8]) {
        let mut written = 0;
        for _ in 0..20_000 {
            if written < data.len() {
                written += conn
                    .link
                    .write(StreamId::SINGLE, &data[written..])
                    .expect("the link took no bytes");
            }
            conn.writable = true;
            conn.flush();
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
            assert_eq!(conn.out.capacity(), 0, "after {size} bytes");
            assert_eq!(conn.out_at, 0);
        }
    }

    #[test]
    fn small_writes_keep_the_buffer_from_one_to_the_next() {
        let (mut conn, mut peer) = pair();
        send(&mut conn, &[7u8; 300]);
        let kept = conn.out.capacity();
        assert!((300..=1024).contains(&kept), "{kept}");
        for _ in 0..100 {
            send(&mut conn, &[7u8; 300]);
            assert_eq!(conn.out.capacity(), kept);
        }
        let mut got = vec![0u8; 101 * 300];
        peer.read_exact(&mut got).expect("the peer read too little");
        assert_eq!(got, vec![7u8; 101 * 300]);
    }
}
