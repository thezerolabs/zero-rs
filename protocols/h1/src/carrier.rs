//! The connection state machine.

use std::collections::VecDeque;
use std::io::Write as _;

use bytes::{Buf, Bytes, BytesMut};
use zr_core::Nanos;
use zr_gateway::{
    Carrier, Charge, ConnEvent, Connection, Dispatch, Outbound, Pace, Read, StreamId,
};
use zr_hcodec::date::{DATE_LEN, http_date};
use zr_http::{
    Headers, HttpHandler, HttpOut, HttpRequest, HttpResponse, body_limit_within, count_too_large,
    hand_over, reason,
};

use crate::config::H1Config;
use crate::parse::{self, Chunked, Framing, Head, Reject};

/// How much is read from the connection at a time.
const READ_CHUNK: usize = 8 * 1024;

/// Bodies and pieces up to this size are copied behind their head so that
/// they reach the connection in one write. Larger ones are queued as they
/// are, without a copy.
const COALESCE: usize = 16 * 1024;

/// The code given to `Connection::close` when the connection is given up
/// rather than ended cleanly.
const ABANDONED: u64 = 1;

/// Why a request or a connection is turned away when the server's budget
/// for what connections hold has no room.
const SHORT_OF_MEMORY: &str = "the server is short of memory";

/// Why an unread request arriving at shutdown is turned away.
const SHUTTING_DOWN: &str = "the server is shutting down";

/// What the carrier is doing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting for a request head, or holding part of one.
    Head,
    /// Reading the body of a request.
    Body,
    /// A request is with the handler and its response has not started.
    Handling,
    /// A response body is being sent in pieces.
    Streaming,
    /// The connection is a tunnel.
    Tunnel,
    /// Everything to send is queued. The connection ends once it is written.
    Closing,
    /// Finished.
    Done,
}

/// A request whose body is still arriving.
struct Incoming {
    request: HttpRequest,
    body: BytesMut,
    /// Bytes still to come, for a body with a length.
    remaining: u64,
    /// The decoder, for a chunked body.
    chunked: Option<Chunked>,
    /// The most the body may hold.
    limit: usize,
    /// Whether the handler has been asked if the body may be kept
    /// ([`HttpHandler::holding_body`]).
    judged: bool,
}

/// What must be remembered about the request being answered.
#[derive(Copy, Clone, Debug, Default)]
struct Exchange {
    /// The number the handler knows the exchange by.
    stream: u64,
    /// The request was `HEAD`: the response has no body.
    head_only: bool,
    /// The client spoke HTTP/1.0.
    http10: bool,
    /// The connection ends after this exchange.
    close: bool,
    /// A streamed body is sent with the chunked transfer coding.
    chunked: bool,
    /// A streamed body is not sent at all, because the response may not
    /// carry one.
    bodiless: bool,
}

/// The outcome of trying to read from the connection.
enum Fill {
    /// This many bytes were read.
    Data(usize),
    /// Nothing to read now.
    Blocked,
    /// The client finished sending.
    End,
    /// The connection failed.
    Failed,
}

/// HTTP/1.1 on one connection.
///
/// It parses requests off a single-stream [`Connection`], hands each to the
/// [`HttpHandler`] it was built with, and writes what the handler asks for.
/// See the [crate documentation](crate) for its rules.
pub struct H1Carrier<H: HttpHandler> {
    handler: H,
    config: H1Config,
    phase: Phase,
    /// Bytes read and not yet used.
    inbuf: BytesMut,
    /// How much of `inbuf` has been looked at without finding a whole head.
    scanned: usize,
    incoming: Option<Incoming>,
    exchange: Exchange,
    next_stream: u64,
    /// Output the connection has not taken yet.
    out: VecDeque<Bytes>,
    /// The number of bytes in `out`.
    pending: usize,
    /// The stream may have bytes: it has not said `Blocked` since the last
    /// `Readable`.
    readable: bool,
    /// A write was cut short and no `Writable` has followed yet.
    write_blocked: bool,
    /// The client finished sending.
    peer_end: bool,
    /// `drive` has been called at least once.
    started: bool,
    /// Part of a request head has arrived.
    head_started: bool,
    /// When the oldest unread request byte currently in `inbuf` arrived.
    buf_at: Option<Nanos>,
    /// When the first byte of the request being read or handled arrived.
    request_at: Option<Nanos>,
    /// Start timestamp of the response whose final byte has been queued into
    /// `out` and is waiting to be handed to the connection.
    response_at: Option<Nanos>,
    /// When the head, the body or the idle wait runs out. The bytes of a
    /// head or a body that arrive move it on by the time they are worth at
    /// the minimum rate; nothing moves the idle wait (DX11753).
    deadline: Option<Pace>,
    /// When unsent output is given up on, kept while any waits: what the
    /// connection takes moves it on only by the time those bytes are worth
    /// at the minimum rate (DX11750).
    stall: Option<Pace>,
    /// What waits in `out` was queued for a streamed body or a tunnel, and
    /// so is counted against the bound on pending output. It stays so once
    /// the handler has ended the stream or the tunnel, until all of it has
    /// left (DX11751).
    bounded: bool,
    scratch: Vec<HttpOut>,
    /// The last `Date` value formatted, and the second it is for.
    date: Option<(u64, [u8; DATE_LEN])>,
    /// What is taken from the server's budget for the output that waits,
    /// as it stood when the carrier last returned.
    charge: Charge,
    /// What is taken from it, as input, for the part of a request body
    /// that has arrived, as it stood then.
    input: Charge,
}

impl<H: HttpHandler> H1Carrier<H> {
    /// A carrier for a new connection, with `handler` deciding what each
    /// request means.
    pub fn new(handler: H, config: H1Config) -> H1Carrier<H> {
        H1Carrier {
            handler,
            config,
            phase: Phase::Head,
            inbuf: BytesMut::new(),
            scanned: 0,
            incoming: None,
            exchange: Exchange::default(),
            next_stream: 1,
            out: VecDeque::new(),
            pending: 0,
            readable: true,
            write_blocked: false,
            peer_end: false,
            started: false,
            head_started: false,
            buf_at: None,
            request_at: None,
            response_at: None,
            deadline: None,
            stall: None,
            bounded: false,
            scratch: Vec::new(),
            date: None,
            charge: Charge::new(),
            input: Charge::new(),
        }
    }

    /// Sets the arrival time of the first request byte when bytes were read
    /// before the carrier was constructed (for example during protocol sniff).
    pub fn with_first_byte(mut self, at: Nanos) -> Self {
        self.buf_at = Some(at);
        self
    }

    /// The handler.
    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// The handler, to change.
    pub fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    /// Whether the handler has been given a request it has not finished
    /// answering.
    fn exchange_open(&self) -> bool {
        matches!(
            self.phase,
            Phase::Handling | Phase::Streaming | Phase::Tunnel
        )
    }

    /// Does everything that can be done now: writes, reads, requests.
    fn pump(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        // The reads of one turn share a buffer, made at the first of them,
        // so it is zeroed once a turn rather than once a read: the last read
        // of a turn mostly finds nothing (D214).
        let mut buf = None;
        loop {
            if self.phase == Phase::Done {
                return;
            }
            if !self.flush(conn, gateway, now) {
                self.abandon(conn, gateway, b"write failed");
                return;
            }
            if self.bounded && self.pending > self.config.max_pending_output {
                self.abandon(conn, gateway, b"client is not reading");
                return;
            }
            let again = match self.phase {
                // The next request is not looked at until the last response
                // has been handed to the connection in full.
                Phase::Head => {
                    self.out.is_empty() && self.advance_head(conn, gateway, now, &mut buf)
                }
                Phase::Body => self.advance_body(conn, gateway, now, &mut buf),
                Phase::Tunnel => self.advance_tunnel(conn, gateway, now, &mut buf),
                Phase::Streaming => self.watch_streaming(conn, gateway, now, &mut buf),
                Phase::Closing => {
                    if self.out.is_empty() {
                        // An error here means the connection is already gone.
                        let _ = conn.finish(StreamId::SINGLE);
                        self.finished();
                    }
                    false
                }
                Phase::Handling | Phase::Done => false,
            };
            if !again && self.charge_held(conn, gateway, now) {
                if self.phase == Phase::Tunnel {
                    self.scratch = Vec::new();
                    if self.out.is_empty() {
                        self.out = VecDeque::new();
                    }
                }
                return;
            }
        }
    }

    /// Charges the server's budget for what the connection holds until the
    /// client or the handler acts again: the part of a request body that has
    /// arrived, as input, which leaves the budget's reserve free, and output
    /// the client has not taken. Returns whether that fits. If it does not, a request whose body is arriving is answered 503,
    /// with a second to wait before trying again, and the connection closed
    /// after it, and otherwise the connection is given up; the caller goes
    /// round again. The body fits the budget's limit, which caps the limit
    /// on bodies, so a wait may make room for it.
    ///
    /// Before the part of a body that has arrived is first kept, the
    /// handler is asked whether it may be: a request it turns down then is
    /// answered, and the connection closed after it, with none of the body
    /// kept.
    fn charge_held(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        if self.phase == Phase::Body && !self.judge_body(conn, gateway, now) {
            return false;
        }
        let body = self
            .incoming
            .as_ref()
            .map_or(0, |incoming| incoming.body.len());
        // What either has let go of goes back first, for the other to take.
        self.input.shrink(body);
        self.charge.shrink(self.pending);
        if self.charge.hold(gateway.budget(), self.pending)
            && self.input.hold_input(gateway.budget(), body)
        {
            return true;
        }
        if self.phase == Phase::Body {
            let head_only = self.exchange.head_only;
            self.reject(Reject::for_now(503, SHORT_OF_MEMORY), head_only, gateway);
        } else {
            self.abandon(conn, gateway, SHORT_OF_MEMORY.as_bytes());
        }
        false
    }

    /// Asks the handler, once for a request, whether the body that is
    /// arriving may be kept. Returns false where it turned the request
    /// down: its answer is on its way, the connection is closed after it,
    /// and the body is let go.
    fn judge_body(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        let Some(incoming) = self.incoming.as_mut().filter(|incoming| !incoming.judged) else {
            return true;
        };
        incoming.judged = true;
        let stream = self.exchange.stream;
        let Some(response) = self
            .handler
            .holding_body(stream, &incoming.request, gateway)
        else {
            return true;
        };
        self.incoming = None;
        self.turn_down(response, true, conn, gateway, now);
        false
    }

    /// Makes progress on a request head, reading into `buf`, which is made
    /// if it is not there yet. Returns whether to go round again.
    fn advance_head(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> bool {
        if !self.head_started && !self.inbuf.is_empty() {
            self.skip_empty_lines();
            if self.inbuf.is_empty() {
                self.buf_at = None;
            }
        }
        if !self.inbuf.is_empty()
            && (self.head_started || self.peer_end || &self.inbuf[..] != b"\r")
        {
            if !self.head_started {
                self.head_started = true;
                self.request_at = self.buf_at.take().or(Some(now));
                self.deadline = Some(Pace::start(now, self.config.head_timeout));
            }
            // Parsing starts over each time, so it is tried only when a line
            // has been completed since the last try, or the limit is reached.
            let full = self.inbuf.len() >= self.config.max_head_bytes;
            let scanned = self.scanned.min(self.inbuf.len());
            if scanned == 0 || full || self.inbuf[scanned..].contains(&b'\n') {
                let secure = conn.info().is_secure();
                let (max_head, max_headers) = (self.config.max_head_bytes, self.config.max_headers);
                match parse::parse_head(&mut self.inbuf, max_head, max_headers, secure) {
                    Ok(Some(head)) => {
                        self.scanned = 0;
                        if !self.inbuf.is_empty() {
                            self.buf_at = Some(now);
                        }
                        self.begin(head, conn, gateway, now);
                        return true;
                    }
                    Ok(None) => self.scanned = self.inbuf.len(),
                    Err(reject) => {
                        self.reject(reject, false, gateway);
                        return true;
                    }
                }
            }
        }
        if self.peer_end {
            if self.inbuf.is_empty() {
                self.deadline = None;
                self.phase = Phase::Closing;
            } else {
                self.reject(Reject::new(400, "incomplete request"), false, gateway);
            }
            return true;
        }
        let buf = buf.get_or_insert_with(|| [0; READ_CHUNK]);
        match self.read(conn, buf) {
            Fill::Data(n) => {
                let was_empty = self.inbuf.is_empty();
                self.inbuf.extend_from_slice(&buf[..n]);
                if was_empty && self.buf_at.is_none() {
                    self.buf_at = Some(now);
                }
                if self.head_started {
                    self.note_input(n, self.config.head_timeout, now);
                }
                true
            }
            Fill::End => true,
            Fill::Blocked => false,
            Fill::Failed => {
                self.abandon(conn, gateway, b"read failed");
                false
            }
        }
    }

    /// Moves the deadline of the head or the body that is arriving on by
    /// the time `moved` bytes of it are worth at the minimum rate, and never
    /// past `grace` from now. A client that keeps to the rate is so given
    /// the time it needs, and one that sends a byte now and then is not.
    /// With no minimum rate nothing moves the deadline, which is then the
    /// time the whole head or body may take, as it was before there was a
    /// rate (DX11753).
    fn note_input(&mut self, moved: usize, grace: Nanos, now: Nanos) {
        if self.config.min_rate == 0 {
            return;
        }
        match &mut self.deadline {
            // Bytes that come once the time has run out buy no more of it.
            Some(pace) if !pace.expired(now) => {
                pace.moved(now, moved, self.config.min_rate, grace);
            }
            _ => {}
        }
    }

    /// Reads while a response streams, so that a client that has gone is
    /// noticed. What arrives waits in the buffer for the next exchange, up
    /// to the size of a request head; then nothing more is read until the
    /// response ends.
    ///
    /// A client that ends its side during a streamed response ends the
    /// exchange: the handler is told the stream closed, what is queued is
    /// still sent, and the connection is closed. A stream of events has no
    /// end of its own, so this is how a client that has gone stops holding
    /// what the stream holds.
    fn watch_streaming(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> bool {
        if self.inbuf.len() >= self.config.max_head_bytes {
            return false;
        }
        let buf = buf.get_or_insert_with(|| [0; READ_CHUNK]);
        let room = (self.config.max_head_bytes - self.inbuf.len()).min(READ_CHUNK);
        match self.read(conn, &mut buf[..room]) {
            Fill::Data(n) => {
                let was_empty = self.inbuf.is_empty();
                self.inbuf.extend_from_slice(&buf[..n]);
                if was_empty && self.buf_at.is_none() {
                    self.buf_at = Some(now);
                }
                true
            }
            Fill::End => {
                self.handler.stream_closed(self.exchange.stream, gateway);
                self.deadline = None;
                self.phase = Phase::Closing;
                true
            }
            Fill::Blocked => false,
            Fill::Failed => {
                self.abandon(conn, gateway, b"read failed");
                false
            }
        }
    }

    /// Drops empty lines before a request line, as RFC 9112 section 2.2
    /// asks. They do not count as the start of a request.
    fn skip_empty_lines(&mut self) {
        loop {
            if self.inbuf.starts_with(b"\r\n") {
                self.inbuf.advance(2);
            } else if self.inbuf.starts_with(b"\n") {
                self.inbuf.advance(1);
            } else {
                return;
            }
        }
    }

    /// Takes a parsed head: shows it to the handler, which may turn the
    /// request down at once, then checks the body against the handler's
    /// limit and either starts reading the body or hands the request over.
    fn begin(
        &mut self,
        head: Head,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let Head {
            mut request,
            framing,
            http10,
            close,
            expect_continue,
            head_only,
        } = head;
        self.exchange = Exchange {
            stream: self.next_stream,
            head_only,
            http10,
            close,
            ..Exchange::default()
        };
        self.next_stream += 1;
        let (length, chunked) = match framing {
            Framing::Length(n) => (n, None),
            Framing::Chunked => (0, Some(Chunked::new())),
        };
        request.early = conn.in_early_data();
        if let Some(response) = self.handler.head(self.exchange.stream, &request, gateway) {
            let body_follows = length > 0 || chunked.is_some();
            self.turn_down(response, body_follows, conn, gateway, now);
            return;
        }
        let limit = body_limit_within(
            self.handler.body_limit(self.exchange.stream, &request),
            gateway.budget(),
        );
        if length > limit as u64 {
            let stream = self.exchange.stream;
            if let Some(response) = self.handler.too_large(stream, &request, length, gateway) {
                self.turn_down(response, true, conn, gateway, now);
                return;
            }
            count_too_large(gateway.budget(), length);
            self.reject(
                Reject::new(413, "request body too large"),
                head_only,
                gateway,
            );
            return;
        }
        if length == 0 && chunked.is_none() {
            self.dispatch(request, Bytes::new(), conn, gateway, now);
            return;
        }
        // A client that waits to be told the body is wanted is told so only
        // where a body is taken, and only once the handler has said that it
        // may be kept: where none is, any it sends is answered without being
        // asked for.
        let continues = expect_continue && limit > 0;
        if continues
            && let Some(response) =
                self.handler
                    .holding_body(self.exchange.stream, &request, gateway)
        {
            self.turn_down(response, true, conn, gateway, now);
            return;
        }
        if continues {
            self.queue(Bytes::from_static(b"HTTP/1.1 100 Continue\r\n\r\n"));
        }
        self.deadline = Some(Pace::start(now, self.config.body_timeout));
        self.incoming = Some(Incoming {
            request,
            body: BytesMut::new(),
            remaining: length,
            chunked,
            limit,
            judged: continues,
        });
        self.phase = Phase::Body;
    }

    /// Sends the handler's answer to a request it turned down at its head.
    /// None of the body is read for it: where one may follow, the connection
    /// is closed after the answer, so that what is left of the body is never
    /// read, nor taken for the next request.
    fn turn_down(
        &mut self,
        response: HttpResponse,
        body_follows: bool,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        self.exchange.close |= body_follows;
        self.deadline = None;
        self.phase = Phase::Handling;
        let mut outs = std::mem::take(&mut self.scratch);
        outs.push(HttpOut::Response {
            stream: self.exchange.stream,
            response,
        });
        self.apply(&mut outs, conn, gateway, now);
        self.scratch = outs;
    }

    /// Makes progress on a request body, reading into `buf`, which is made
    /// if it is not there yet. Returns whether to go round again.
    fn advance_body(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> bool {
        let Some(mut incoming) = self.incoming.take() else {
            self.phase = Phase::Closing;
            return true;
        };
        let had = incoming.body.len();
        let complete = match incoming.chunked.as_mut() {
            Some(chunked) => {
                let (max_bytes, max_fields) = (self.config.max_head_bytes, self.config.max_headers);
                let (input, body) = (&mut self.inbuf, &mut incoming.body);
                match chunked.decode(input, body, incoming.limit, max_bytes, max_fields) {
                    Ok(done) => done,
                    Err(reject) => {
                        if reject.status == 413 {
                            let (stream, head) = (self.exchange.stream, &incoming.request);
                            let bytes = (incoming.limit as u64).saturating_add(1);
                            if let Some(response) =
                                self.handler.too_large(stream, head, bytes, gateway)
                            {
                                self.turn_down(response, true, conn, gateway, now);
                                return true;
                            }
                            count_too_large(gateway.budget(), bytes);
                        }
                        self.reject(reject, self.exchange.head_only, gateway);
                        return true;
                    }
                }
            }
            None => {
                let take = incoming.remaining.min(self.inbuf.len() as u64) as usize;
                if take > 0 {
                    if incoming.body.is_empty() && take as u64 == incoming.remaining {
                        // The whole body arrived with the head: no copy.
                        incoming.body = self.inbuf.split_to(take);
                    } else {
                        incoming.body.extend_from_slice(&self.inbuf[..take]);
                        self.inbuf.advance(take);
                    }
                    incoming.remaining -= take as u64;
                }
                incoming.remaining == 0
            }
        };
        if complete {
            if self.inbuf.is_empty() {
                self.buf_at = None;
            } else {
                self.buf_at.get_or_insert(now);
            }
            let Incoming { request, body, .. } = incoming;
            self.dispatch(request, body.freeze(), conn, gateway, now);
            return true;
        }
        if self.peer_end {
            let head_only = self.exchange.head_only;
            self.reject(
                Reject::new(400, "incomplete request body"),
                head_only,
                gateway,
            );
            return true;
        }
        let buf = buf.get_or_insert_with(|| [0; READ_CHUNK]);
        // A body with a length is read no further than its end, so that a
        // request behind it stays in the transport.
        let want = match incoming.chunked {
            Some(_) => READ_CHUNK,
            None => incoming.remaining.min(READ_CHUNK as u64) as usize,
        };
        let again = match self.read(conn, &mut buf[..want]) {
            Fill::Data(n) => {
                if incoming.chunked.is_some() {
                    self.inbuf.extend_from_slice(&buf[..n]);
                } else {
                    incoming.body.extend_from_slice(&buf[..n]);
                    incoming.remaining -= n as u64;
                }
                true
            }
            Fill::End => true,
            Fill::Blocked => false,
            Fill::Failed => {
                self.abandon(conn, gateway, b"read failed");
                return false;
            }
        };
        // Only what has become body counts: the framing of a chunked body
        // and its trailers buy no time.
        let arrived = incoming.body.len() - had;
        self.incoming = Some(incoming);
        self.note_input(arrived, self.config.body_timeout, now);
        again
    }

    /// Passes what the client sent on a tunnel to the handler, reading into
    /// `buf`, which is made if it is not there yet. Returns whether to go
    /// round again.
    fn advance_tunnel(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> bool {
        if !self.inbuf.is_empty() {
            // Bytes that arrived behind the request that opened the tunnel.
            let early = self.inbuf.split();
            self.inbuf = BytesMut::new();
            self.tunnel_in(&early, conn, gateway, now);
            return true;
        }
        if self.peer_end {
            // The client ended its side without the handler ending the
            // tunnel. What is queued is still sent.
            self.handler.stream_closed(self.exchange.stream, gateway);
            self.phase = Phase::Closing;
            return true;
        }
        let buf = buf.get_or_insert_with(|| [0; READ_CHUNK]);
        match self.read(conn, buf) {
            Fill::Data(n) => {
                self.tunnel_in(&buf[..n], conn, gateway, now);
                true
            }
            Fill::End => true,
            Fill::Blocked => false,
            Fill::Failed => {
                self.abandon(conn, gateway, b"read failed");
                false
            }
        }
    }

    /// Hands tunnel bytes to the handler and does what it asks.
    fn tunnel_in(
        &mut self,
        data: &[u8],
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let mut outs = std::mem::take(&mut self.scratch);
        self.handler
            .tunnel_data(self.exchange.stream, data, gateway, &mut outs);
        self.apply(&mut outs, conn, gateway, now);
        self.scratch = outs;
    }

    /// Reads from the connection, keeping track of what it said last.
    fn read(&mut self, conn: &mut dyn Connection, buf: &mut [u8]) -> Fill {
        if self.peer_end {
            return Fill::End;
        }
        if !self.readable || buf.is_empty() {
            return Fill::Blocked;
        }
        match conn.read(StreamId::SINGLE, buf) {
            Ok(Read::Data(n)) if n > 0 => Fill::Data(n.min(buf.len())),
            Ok(Read::Data(_)) | Ok(Read::Blocked) => {
                self.readable = false;
                Fill::Blocked
            }
            Ok(Read::End) => {
                self.readable = false;
                self.peer_end = true;
                Fill::End
            }
            Err(_) => Fill::Failed,
        }
    }

    /// Hands a complete request to the handler and does what it asks.
    fn dispatch(
        &mut self,
        mut request: HttpRequest,
        body: Bytes,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        request.body = body;
        request.early = conn.in_early_data();
        // The body goes to the handler now, which charges it for as long as
        // the request is in hand, so the connection holds it no more: it
        // hands over the body's charge with the body.
        let charge = std::mem::take(&mut self.input);
        self.deadline = None;
        self.phase = Phase::Handling;
        let mut outs = std::mem::take(&mut self.scratch);
        let stream = self.exchange.stream;
        hand_over(
            &mut self.handler,
            stream,
            request,
            charge,
            gateway,
            &mut outs,
        );
        self.apply(&mut outs, conn, gateway, now);
        self.scratch = outs;
    }

    /// Carries out what the handler asked for, in order.
    fn apply(
        &mut self,
        outs: &mut Vec<HttpOut>,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        for out in outs.drain(..) {
            let stream = match &out {
                HttpOut::Response { stream, .. }
                | HttpOut::Head { stream, .. }
                | HttpOut::Tunnel { stream, .. }
                | HttpOut::Data { stream, .. }
                | HttpOut::End { stream }
                | HttpOut::Reset { stream } => *stream,
            };
            // Output for an exchange that is over is dropped.
            if stream != self.exchange.stream || !self.exchange_open() {
                continue;
            }
            match (out, self.phase) {
                (HttpOut::Response { response, .. }, Phase::Handling) => {
                    self.send_response(response, gateway);
                    self.response_at = self.request_at.take();
                    self.end_exchange(now);
                }
                (HttpOut::Head { response, .. }, Phase::Handling) => {
                    self.send_head(response, gateway);
                }
                (HttpOut::Tunnel { response, .. }, Phase::Handling) => {
                    self.send_tunnel(response);
                    self.response_at = self.request_at.take();
                }
                (HttpOut::Data { data, .. }, Phase::Streaming) => self.send_piece(data),
                (HttpOut::Data { data, .. }, Phase::Tunnel) => self.queue(data),
                (HttpOut::End { .. }, Phase::Streaming) => {
                    if self.exchange.chunked {
                        self.queue(Bytes::from_static(b"0\r\n\r\n"));
                    }
                    self.response_at = self.request_at.take();
                    self.end_exchange(now);
                }
                (HttpOut::End { .. }, Phase::Tunnel) => self.phase = Phase::Closing,
                // The handler gave the exchange up, or ended one it never
                // answered. Either way there is nothing coherent left to
                // send on this connection.
                (HttpOut::Reset { .. }, _) | (HttpOut::End { .. }, Phase::Handling) => {
                    conn.close(ABANDONED, b"exchange reset");
                    self.finished();
                }
                // Anything else is out of order for the exchange; ignore it.
                _ => {}
            }
        }
    }

    /// The exchange is over. Either wait for the next request or end the
    /// connection.
    fn end_exchange(&mut self, now: Nanos) {
        if self.exchange.close || self.peer_end {
            self.phase = Phase::Closing;
            return;
        }
        self.phase = Phase::Head;
        self.head_started = false;
        self.scanned = 0;
        self.deadline = Some(Pace::start(now, self.config.idle_timeout));
        if self.inbuf.is_empty() {
            // Do not keep a read buffer for a connection that sits idle.
            self.inbuf = BytesMut::new();
        }
    }

    /// Queues a whole response.
    fn send_response(&mut self, response: HttpResponse, gateway: &dyn Dispatch) {
        let HttpResponse {
            status,
            headers,
            body,
        } = response;
        if headers.has_token("connection", "close") {
            self.exchange.close = true;
        }
        let mut head = Vec::with_capacity(256 + body.len().min(COALESCE));
        let options = self.write_head(&mut head, status, &headers, gateway);
        if !has_no_content(status) {
            let _ = write!(head, "content-length: {}\r\n", body.len());
        }
        write_connection(&mut head, &options, self.exchange.close);
        head.extend_from_slice(b"\r\n");
        if self.exchange.head_only || has_no_content(status) || body.is_empty() {
            self.queue(head.into());
        } else if body.len() <= COALESCE {
            head.extend_from_slice(&body);
            self.queue(head.into());
        } else {
            self.queue(head.into());
            self.queue(body);
        }
    }

    /// Queues the start of a response whose body follows in pieces.
    fn send_head(&mut self, response: HttpResponse, gateway: &dyn Dispatch) {
        let HttpResponse {
            status,
            headers,
            body,
        } = response;
        if headers.has_token("connection", "close") {
            self.exchange.close = true;
        }
        let bodiless = self.exchange.head_only || has_no_content(status);
        // An HTTP/1.0 client does not know the chunked coding, so for it the
        // body runs to the end of the connection.
        let chunked = !bodiless && !self.exchange.http10;
        if !bodiless && !chunked {
            self.exchange.close = true;
        }
        let mut head = Vec::with_capacity(256);
        let options = self.write_head(&mut head, status, &headers, gateway);
        if chunked {
            head.extend_from_slice(b"transfer-encoding: chunked\r\n");
        }
        write_connection(&mut head, &options, self.exchange.close);
        head.extend_from_slice(b"\r\n");
        self.queue(head.into());
        self.exchange.chunked = chunked;
        self.exchange.bodiless = bodiless;
        self.phase = Phase::Streaming;
        self.bounded = true;
        self.send_piece(body);
    }

    /// Queues one piece of a streamed body.
    fn send_piece(&mut self, data: Bytes) {
        // An empty chunk would end the body, so an empty piece sends nothing.
        if data.is_empty() || self.exchange.bodiless {
            return;
        }
        if !self.exchange.chunked {
            self.queue(data);
            return;
        }
        let mut frame = Vec::with_capacity(20 + data.len().min(COALESCE));
        let _ = write!(frame, "{:x}\r\n", data.len());
        if data.len() <= COALESCE {
            frame.extend_from_slice(&data);
            frame.extend_from_slice(b"\r\n");
            self.queue(frame.into());
        } else {
            self.queue(frame.into());
            self.queue(data);
            self.queue(Bytes::from_static(b"\r\n"));
        }
    }

    /// Queues the response that accepts a tunnel, exactly as the handler
    /// gave it, and turns the connection into one.
    fn send_tunnel(&mut self, response: HttpResponse) {
        let HttpResponse {
            status,
            headers,
            body,
        } = response;
        let mut head = Vec::with_capacity(256 + body.len());
        write_status_line(&mut head, status);
        for (name, value) in headers.iter() {
            write_field(&mut head, name, value);
        }
        head.extend_from_slice(b"\r\n");
        head.extend_from_slice(&body);
        self.queue(head.into());
        self.exchange.close = true;
        self.phase = Phase::Tunnel;
        self.bounded = true;
        if self.inbuf.is_empty() {
            self.inbuf = BytesMut::new();
        }
    }

    /// Queues a response of the carrier's own, for a request it turns down,
    /// and ends the connection after it.
    fn reject(&mut self, reject: Reject, head_only: bool, gateway: &dyn Dispatch) {
        let mut head = Vec::with_capacity(256);
        let _ = self.write_head(&mut head, reject.status, &Headers::new(), gateway);
        head.extend_from_slice(b"content-type: text/plain; charset=utf-8\r\n");
        if reject.for_now {
            head.extend_from_slice(b"retry-after: 1\r\nzr-retry-after-ms: 1000\r\n");
        }
        let _ = write!(head, "content-length: {}\r\n", reject.detail.len() + 1);
        head.extend_from_slice(b"connection: close\r\n\r\n");
        if !head_only {
            head.extend_from_slice(reject.detail.as_bytes());
            head.push(b'\n');
        }
        self.queue(head.into());
        let started = self.request_at.take();
        if self.response_at.is_none() {
            self.response_at = started;
        }
        self.incoming = None;
        self.deadline = None;
        self.phase = Phase::Closing;
    }

    /// Writes the status line and the header fields that do not depend on
    /// how the body is framed: the handler's own, `date` and `alt-svc`.
    ///
    /// Returns the connection options the handler asked for other than
    /// `close` and `keep-alive`, such as the `Upgrade` that goes with a 426,
    /// for the one `connection` field the carrier writes.
    fn write_head(
        &mut self,
        out: &mut Vec<u8>,
        status: u16,
        headers: &Headers,
        gateway: &dyn Dispatch,
    ) -> Vec<u8> {
        write_status_line(out, status);
        let (mut has_date, mut has_alt_svc) = (false, false);
        let mut options = Vec::new();
        for (name, value) in headers.iter() {
            // Framing is the carrier's business.
            if &name[..] == b"connection" {
                for option in value.split(|&b| b == b',').map(|o| o.trim_ascii()) {
                    let ours = option.eq_ignore_ascii_case(b"close")
                        || option.eq_ignore_ascii_case(b"keep-alive");
                    if !ours && is_token(option) {
                        if !options.is_empty() {
                            options.extend_from_slice(b", ");
                        }
                        options.extend_from_slice(option);
                    }
                }
                continue;
            }
            if matches!(
                &name[..],
                b"content-length" | b"transfer-encoding" | b"keep-alive"
            ) {
                continue;
            }
            has_date |= &name[..] == b"date";
            has_alt_svc |= &name[..] == b"alt-svc";
            write_field(out, name, value);
        }
        if !has_date {
            let secs = gateway.wall().0 / 1_000_000_000;
            let date = match self.date {
                Some((at, date)) if at == secs => date,
                _ => http_date(secs),
            };
            self.date = Some((secs, date));
            write_field(out, b"date", &date);
        }
        if !has_alt_svc && let Some(alt_svc) = &self.config.alt_svc {
            write_field(out, b"alt-svc", alt_svc.as_bytes());
        }
        options
    }

    /// Adds bytes to the output queue.
    fn queue(&mut self, data: Bytes) {
        if !data.is_empty() {
            self.pending += data.len();
            self.out.push_back(data);
        }
    }

    /// Writes as much queued output as the connection takes. Returns false
    /// if the connection failed.
    fn flush(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) -> bool {
        let mut taken = 0;
        while !self.write_blocked {
            let Some(front) = self.out.front_mut() else {
                break;
            };
            match conn.write(StreamId::SINGLE, front) {
                Ok(n) => {
                    let n = n.min(front.len());
                    self.pending -= n;
                    taken += n;
                    if n == front.len() {
                        self.out.pop_front();
                    } else {
                        front.advance(n);
                        self.write_blocked = true;
                    }
                }
                Err(_) => return false,
            }
        }
        if self.out.is_empty()
            && let Some(started) = self.response_at.take()
        {
            gateway.request_finished(started);
        }
        // The more the connection holds, the faster its client has to take
        // it: what it holds must be able to drain within the drain time.
        let rate = Pace::rate_to_drain(
            self.config.min_rate,
            gateway.budget().used(),
            self.config.drain_time,
        );
        self.note_output(taken, rate, now);
        true
    }

    /// Keeps the deadline for stalled output in step with the queue, of
    /// which the connection has just taken `taken` bytes, owed at `rate`.
    fn note_output(&mut self, taken: usize, rate: u32, now: Nanos) {
        if self.out.is_empty() {
            if !matches!(self.phase, Phase::Streaming | Phase::Tunnel) {
                self.bounded = false;
            }
            let was_waiting = self.stall.take().is_some();
            if was_waiting && self.phase == Phase::Head && !self.head_started {
                // The wait for the next request starts when the last
                // response has left, however long the client took over it.
                self.deadline = Some(Pace::start(now, self.config.idle_timeout));
            }
            return;
        }
        let grace = self.config.write_timeout;
        match &mut self.stall {
            // Bytes taken once the time has run out buy no more of it.
            Some(pace) if pace.expired(now) => {}
            Some(pace) => pace.moved(now, taken, rate, grace),
            None => self.stall = Some(Pace::start(now, grace)),
        }
    }

    /// Acts on the deadlines that have passed.
    fn expire(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase == Phase::Done {
            return;
        }
        if !self.flush(conn, gateway, now) {
            self.abandon(conn, gateway, b"write failed");
            return;
        }
        if self.stall.is_some_and(|pace| pace.expired(now)) {
            self.abandon(conn, gateway, b"client is not reading");
            return;
        }
        if self.deadline.is_some_and(|pace| pace.expired(now)) {
            self.deadline = None;
            match self.phase {
                // Nothing of a request has arrived: close without a word.
                // While the last response is still leaving, the deadline
                // for stalled output is the one that counts.
                Phase::Head if !self.head_started => {
                    if self.out.is_empty() {
                        self.phase = Phase::Closing;
                    }
                }
                Phase::Head => self.reject(Reject::new(408, "request timed out"), false, gateway),
                Phase::Body => {
                    let head_only = self.exchange.head_only;
                    self.reject(Reject::new(408, "request timed out"), head_only, gateway);
                }
                _ => {}
            }
        }
    }

    /// Calls the handler's `tick` if its time has come.
    fn tick(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase != Phase::Done && self.handler.next_timeout().is_some_and(|at| at <= now) {
            let mut outs = std::mem::take(&mut self.scratch);
            self.handler.tick(now, gateway, &mut outs);
            self.apply(&mut outs, conn, gateway, now);
            self.scratch = outs;
        }
    }

    /// Gives the connection up: tells the handler, if it has an exchange
    /// open, and closes without sending what is queued.
    fn abandon(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, why: &[u8]) {
        if self.exchange_open() {
            self.handler.stream_closed(self.exchange.stream, gateway);
        }
        conn.close(ABANDONED, why);
        self.finished();
    }

    /// Enters the final state and lets go of every buffer.
    fn finished(&mut self) {
        self.phase = Phase::Done;
        self.out = VecDeque::new();
        self.pending = 0;
        self.inbuf = BytesMut::new();
        self.buf_at = None;
        self.request_at = None;
        self.response_at = None;
        self.incoming = None;
        self.deadline = None;
        self.stall = None;
        self.bounded = false;
        self.charge.shrink(0);
        self.input.shrink(0);
    }
}

impl<H: HttpHandler> Carrier for H1Carrier<H> {
    fn drive(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase == Phase::Done {
            return;
        }
        if !self.started {
            self.started = true;
            self.deadline = Some(Pace::start(now, self.config.head_timeout));
        }
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Readable { .. } => self.readable = true,
                ConnEvent::Writable { .. } => self.write_blocked = false,
                ConnEvent::Closed { .. } => {
                    if self.exchange_open() {
                        self.handler.stream_closed(self.exchange.stream, gateway);
                    }
                    self.finished();
                    return;
                }
                ConnEvent::Reset { .. } | ConnEvent::Stopped { .. } => {
                    self.abandon(conn, gateway, b"stream abandoned by the client");
                    return;
                }
                ConnEvent::Connected | ConnEvent::Opened { .. } => {}
            }
        }
        // A second round only if handling what arrived made the handler want
        // a tick at once.
        for _ in 0..2 {
            self.tick(conn, gateway, now);
            self.expire(conn, gateway, now);
            self.pump(conn, gateway, now);
            if !self.handler.next_timeout().is_some_and(|at| at <= now) {
                break;
            }
        }
    }

    fn deliver(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        out: Outbound,
        now: Nanos,
    ) {
        if self.phase == Phase::Done {
            return;
        }
        let mut outs = std::mem::take(&mut self.scratch);
        self.handler.outbound(out, gateway, &mut outs);
        self.apply(&mut outs, conn, gateway, now);
        self.scratch = outs;
        self.pump(conn, gateway, now);
    }

    fn next_timeout(&self) -> Option<Nanos> {
        if self.phase == Phase::Done {
            return None;
        }
        if !self.started {
            // Ask to be driven at once, to learn the time.
            return Some(0);
        }
        let deadline = self.deadline.map(|pace| pace.deadline());
        let stall = self.stall.map(|pace| pace.deadline());
        [deadline, stall, self.handler.next_timeout()]
            .into_iter()
            .flatten()
            .min()
    }

    fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Marks any open exchange to carry `connection: close` and end the
    /// connection once answered. On an idle connection, closes immediately
    /// after any queued response finishes flushing; if an unread request is
    /// already buffered, refuses it with `503 Service Unavailable` and
    /// `connection: close` without invoking the handler.
    fn shutdown(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        match self.phase {
            Phase::Done | Phase::Closing => return true,
            Phase::Handling | Phase::Body | Phase::Streaming | Phase::Tunnel => {
                self.exchange.close = true;
                return true;
            }
            Phase::Head => {}
        }
        self.started = true;
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Readable { .. } => self.readable = true,
                ConnEvent::Writable { .. } => self.write_blocked = false,
                ConnEvent::Closed { .. } => {
                    self.finished();
                    return true;
                }
                ConnEvent::Reset { .. } | ConnEvent::Stopped { .. } => {
                    self.abandon(conn, gateway, b"stream abandoned by the client");
                    return true;
                }
                ConnEvent::Connected | ConnEvent::Opened { .. } => {}
            }
        }
        if !self.head_started {
            self.skip_empty_lines();
        }
        if self.inbuf.is_empty() && !self.head_started && self.readable && !self.peer_end {
            let mut buf = [0u8; READ_CHUNK];
            match self.read(conn, &mut buf) {
                Fill::Data(n) => {
                    self.inbuf.extend_from_slice(&buf[..n]);
                    self.skip_empty_lines();
                }
                Fill::Failed => {
                    self.abandon(conn, gateway, b"read failed");
                    return true;
                }
                Fill::Blocked | Fill::End => {}
            }
        }
        if self.head_started || !self.inbuf.is_empty() {
            let head_only = self.inbuf.starts_with(b"HEAD ");
            if self.request_at.is_none() {
                self.request_at = self.buf_at.take().or(Some(now));
            }
            self.inbuf = BytesMut::new();
            self.scanned = 0;
            self.head_started = false;
            self.reject(Reject::for_now(503, SHUTTING_DOWN), head_only, gateway);
        } else {
            self.deadline = None;
            self.phase = Phase::Closing;
        }
        self.pump(conn, gateway, now);
        true
    }
}

/// Whether a response with this status never carries content (RFC 9110
/// section 6.4.1).
fn has_no_content(status: u16) -> bool {
    (100..200).contains(&status) || status == 204 || status == 304
}

/// Writes a status line. A status that is not three digits cannot be sent
/// and becomes 500.
fn write_status_line(out: &mut Vec<u8>, status: u16) {
    let status = if (100..=999).contains(&status) {
        status
    } else {
        500
    };
    let _ = write!(out, "HTTP/1.1 {status} {}\r\n", reason_phrase(status));
}

/// The reason phrase for a status, including some the shared table lacks.
fn reason_phrase(status: u16) -> &'static str {
    match reason(status) {
        "" => match status {
            406 => "Not Acceptable",
            410 => "Gone",
            412 => "Precondition Failed",
            416 => "Range Not Satisfiable",
            417 => "Expectation Failed",
            428 => "Precondition Required",
            502 => "Bad Gateway",
            504 => "Gateway Timeout",
            _ => "",
        },
        phrase => phrase,
    }
}

/// Whether `bytes` is a token (RFC 9110 section 5.6.2): what a field name or
/// a connection option must be.
fn is_token(bytes: &[u8]) -> bool {
    let tchar = |&b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    !bytes.is_empty() && bytes.iter().all(tchar)
}

/// Writes the `connection` field, if there is anything to say in it.
fn write_connection(out: &mut Vec<u8>, options: &[u8], close: bool) {
    if options.is_empty() && !close {
        return;
    }
    out.extend_from_slice(b"connection: ");
    out.extend_from_slice(options);
    if close {
        out.extend_from_slice(if options.is_empty() {
            b"close"
        } else {
            b", close"
        });
    }
    out.extend_from_slice(b"\r\n");
}

/// Writes one header field, unless its name or value could not be sent
/// without changing what the response means.
fn write_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    if !is_token(name) {
        return;
    }
    if value.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
        return;
    }
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_that_would_split_a_response_are_left_out() {
        let mut out = Vec::new();
        write_field(&mut out, b"x-ok", b"fine value");
        write_field(&mut out, b"x-bad", b"a\r\nset-cookie: stolen");
        write_field(&mut out, b"x-bad", b"a\nb");
        write_field(&mut out, b"x-bad", b"a\0b");
        write_field(&mut out, b"bad name", b"v");
        write_field(&mut out, b"bad:name", b"v");
        write_field(&mut out, b"", b"v");
        write_field(&mut out, b"x-empty", b"");
        assert_eq!(out, b"x-ok: fine value\r\nx-empty: \r\n");
    }

    #[test]
    fn the_connection_field_joins_the_handlers_options_with_close() {
        let line = |options: &[u8], close| {
            let mut out = Vec::new();
            write_connection(&mut out, options, close);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(line(b"", false), "");
        assert_eq!(line(b"", true), "connection: close\r\n");
        assert_eq!(line(b"Upgrade", false), "connection: Upgrade\r\n");
        assert_eq!(line(b"Upgrade", true), "connection: Upgrade, close\r\n");
        assert!(is_token(b"Upgrade") && !is_token(b"") && !is_token(b"a b") && !is_token(b"a\r"));
    }

    #[test]
    fn status_lines_and_content_rules() {
        let mut out = Vec::new();
        write_status_line(&mut out, 200);
        write_status_line(&mut out, 406);
        write_status_line(&mut out, 599);
        write_status_line(&mut out, 7);
        write_status_line(&mut out, 1000);
        assert_eq!(
            out,
            b"HTTP/1.1 200 OK\r\nHTTP/1.1 406 Not Acceptable\r\nHTTP/1.1 599 \r\n\
              HTTP/1.1 500 Internal Server Error\r\nHTTP/1.1 500 Internal Server Error\r\n"
        );
        assert!(has_no_content(100) && has_no_content(101) && has_no_content(204));
        assert!(has_no_content(304) && !has_no_content(200) && !has_no_content(404));
    }
}
