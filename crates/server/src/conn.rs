//! One TCP connection on an edge thread: its socket, its transport link, the
//! carrier speaking its protocol and what the gateway keeps for it.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::Shutdown;

use mio::net::TcpStream;
use zr_core::Nanos;
use zr_gateway::{
    Carrier, ConnEvent, ConnInfo, ConnState, Connection, Read as StreamRead, StreamError, StreamId,
    StreamKind,
};
use zr_transport::ByteLink;

/// How much is read from a socket at a time.
pub(crate) const READ_CHUNK: usize = 64 * 1024;
/// How much is read from one socket before others get their turn.
const READ_BUDGET: usize = 256 * 1024;
/// How much is taken from a link for the socket at a time.
const WRITE_CHUNK: usize = 64 * 1024;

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
    /// No carrier runs it. Waiting for the link to flush and close.
    Closing,
}

/// A connection as its carrier sees it: the link, with the events the edge
/// read while it was choosing a carrier handed out first.
pub(crate) struct Held<'a> {
    pub(crate) link: &'a mut (dyn ByteLink + Send),
    pub(crate) events: &'a mut VecDeque<ConnEvent>,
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
}

/// One TCP connection.
pub(crate) struct Conn {
    pub(crate) socket: TcpStream,
    pub(crate) link: Box<dyn ByteLink + Send>,
    pub(crate) phase: Phase,
    /// Events read from the link while choosing a carrier.
    pub(crate) held: VecDeque<ConnEvent>,
    pub(crate) state: ConnState,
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
        hard_deadline: Nanos,
    ) -> Conn {
        let state = ConnState::new(link.info().clone());
        Conn {
            socket,
            link,
            phase,
            held: VecDeque::new(),
            state,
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
    /// it. Returns how many bytes were taken from the link.
    pub(crate) fn flush(&mut self) -> usize {
        let mut taken = 0;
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
                    break;
                }
                Ok(n) => self.out_at += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.writable = false;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.link.fail(&e.to_string());
                    self.out.clear();
                    self.out_at = 0;
                    break;
                }
            }
        }
        if !self.write_shut && self.flushed() && self.link.wants_write_shutdown() {
            self.write_shut = true;
            let _ = self.socket.shutdown(Shutdown::Write);
        }
        taken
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
            Phase::Handshake(_) => false,
        }
    }
}
