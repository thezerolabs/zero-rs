//! A small HTTP/3 client for the benchmarks: QPACK with the static table
//! only, one control stream, one request at a time.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use zr_core::IdemKey;
use zr_gateway::{ConnEvent, Connection, Read, StreamError, StreamId, StreamKind};
use zr_h3::{frame, qpack, varint};
use zr_transport::{QuicConfig, QuicEndpoint, QuicHandle, insecure_client_config};

/// How long the client waits for a datagram before it looks at its timers.
const WAIT: Duration = Duration::from_millis(1);

/// How long a handshake or a response may take.
const PATIENCE: Duration = Duration::from_secs(10);

/// One HTTP/3 connection on a UDP socket of its own.
pub(crate) struct H3Client {
    socket: UdpSocket,
    endpoint: QuicEndpoint,
    handle: QuicHandle,
    start: Instant,
    connected: bool,
    closed: bool,
    /// What arrived on each request stream, and whether it ended.
    streams: HashMap<u64, (Vec<u8>, bool)>,
    /// Encoded request bytes waiting for stream flow-control credit in
    /// non-blocking mode: `(stream, frame_bytes, written_offset)`.
    pending_writes: VecDeque<(StreamId, Vec<u8>, usize)>,
    nonblocking: bool,
    buf: Vec<u8>,
    tx: Vec<u8>,
    chunk: Vec<u8>,
}

fn failed(what: &str) -> io::Error {
    io::Error::other(what.to_string())
}

impl H3Client {
    /// Connects to `server`, which must take any certificate's name
    /// `localhost`, and opens the control stream.
    pub(crate) fn connect(server: SocketAddr, seed: u8) -> io::Result<H3Client> {
        let local: SocketAddr = if server.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        }
        .parse()
        .map_err(|_| failed("bad local address"))?;
        let socket = UdpSocket::bind(local)?;
        socket.connect(server)?;
        socket.set_read_timeout(Some(WAIT))?;
        let mut endpoint = QuicEndpoint::new(QuicConfig::default(), None, [seed; 32])
            .map_err(|e| failed(&e.to_string()))?;
        endpoint.set_local_addr(socket.local_addr()?);
        let handle = endpoint
            .connect(0, insecure_client_config(&[b"h3"]), server, "localhost")
            .map_err(|e| failed(&e.to_string()))?;
        let mut client = H3Client {
            socket,
            endpoint,
            handle,
            start: Instant::now(),
            connected: false,
            closed: false,
            streams: HashMap::new(),
            pending_writes: VecDeque::new(),
            nonblocking: false,
            buf: vec![0; 65_536],
            tx: Vec::new(),
            chunk: vec![0; 16 * 1024],
        };
        let deadline = Instant::now() + PATIENCE;
        while !client.connected {
            if client.closed || Instant::now() > deadline {
                return Err(failed("the handshake did not finish"));
            }
            client.step()?;
        }
        // The control stream, with empty settings: no dynamic table.
        let mut out = Vec::new();
        varint::encode(frame::stream_type::CONTROL, &mut out);
        frame::encode_frame(frame::SETTINGS, &[], &mut out);
        let control = client
            .conn()?
            .open(StreamKind::Uni)
            .map_err(|_| failed("no control stream"))?;
        client.write_all(control, &out)?;
        Ok(client)
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }

    fn conn(&mut self) -> io::Result<&mut dyn Connection> {
        match self.endpoint.conn(self.handle) {
            Some(conn) => Ok(conn),
            None => Err(failed("the connection is gone")),
        }
    }

    /// Switches the underlying UDP socket and polling loop between blocking
    /// and non-blocking mode.
    pub(crate) fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        self.socket.set_nonblocking(nonblocking)?;
        self.nonblocking = nonblocking;
        if nonblocking {
            self.socket.set_read_timeout(None)?;
        } else {
            self.socket.set_read_timeout(Some(WAIT))?;
        }
        Ok(())
    }

    fn flush_transmits(&mut self, now: u64) {
        loop {
            self.tx.clear();
            let Some(t) = self.endpoint.poll_transmit(now, &mut self.tx) else {
                break;
            };
            let data = &self.tx[self.tx.len() - t.len..];
            for datagram in data.chunks(t.segment_size.unwrap_or(t.len).max(1)) {
                // A datagram the socket refuses is lost, and QUIC sends it
                // again.
                let _ = self.socket.send(datagram);
            }
        }
    }

    fn drain_events(&mut self) {
        let Some(conn) = self.endpoint.conn(self.handle) else {
            self.closed = true;
            return;
        };
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Connected => self.connected = true,
                ConnEvent::Readable { stream } => loop {
                    match conn.read(stream, &mut self.chunk) {
                        Ok(Read::Data(n)) => self
                            .streams
                            .entry(stream.0)
                            .or_default()
                            .0
                            .extend_from_slice(&self.chunk[..n]),
                        Ok(Read::End) => {
                            self.streams.entry(stream.0).or_default().1 = true;
                            break;
                        }
                        Ok(Read::Blocked) | Err(_) => break,
                    }
                },
                ConnEvent::Closed { .. } => self.closed = true,
                _ => {}
            }
        }
    }

    fn flush_pending_writes(&mut self) -> io::Result<()> {
        let count = self.pending_writes.len();
        for _ in 0..count {
            let Some((stream, data, mut written)) = self.pending_writes.pop_front() else {
                break;
            };
            let res = self.conn()?.write(stream, &data[written..]);
            match res {
                Ok(n) => {
                    written += n;
                    if written >= data.len() {
                        self.conn()?
                            .finish(stream)
                            .map_err(|_| failed("could not finish the stream"))?;
                    } else {
                        self.pending_writes.push_back((stream, data, written));
                    }
                }
                Err(_) => return Err(failed("the stream refused data")),
            }
        }
        Ok(())
    }

    /// One round: sends what is to be sent, waits a little for a datagram,
    /// fires the timers and takes the connection's events.
    fn step(&mut self) -> io::Result<()> {
        let now = self.now();
        self.flush_transmits(now);
        if let Ok(n) = self.socket.recv(&mut self.buf) {
            let now = self.now();
            let peer = self.socket.peer_addr()?;
            self.endpoint
                .handle_datagram(now, peer, None, None, &self.buf[..n]);
        }
        let now = self.now();
        if self.endpoint.next_timeout().is_some_and(|at| at <= now) {
            self.endpoint.handle_timeout(now);
        }
        while self.endpoint.poll_ready().is_some() {}
        self.drain_events();
        Ok(())
    }

    /// Non-blocking poll round for open-loop HTTP/3 traffic: flushes queued
    /// stream writes and outbound datagrams, drains all waiting inbound
    /// datagrams, fires due timers, collects stream events, and transmits any
    /// resulting ACKs.
    pub(crate) fn step_nonblocking(&mut self) -> io::Result<()> {
        if !self.pending_writes.is_empty() {
            self.flush_pending_writes()?;
        }
        let now = self.now();
        self.flush_transmits(now);
        let peer = self.socket.peer_addr()?;
        loop {
            match self.socket.recv(&mut self.buf) {
                Ok(n) => {
                    let now = self.now();
                    self.endpoint
                        .handle_datagram(now, peer, None, None, &self.buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        let now = self.now();
        if self.endpoint.next_timeout().is_some_and(|at| at <= now) {
            self.endpoint.handle_timeout(now);
        }
        while self.endpoint.poll_ready().is_some() {}
        self.drain_events();
        let now = self.now();
        self.flush_transmits(now);
        if self.closed {
            return Err(failed("the connection is gone"));
        }
        Ok(())
    }

    fn encode_post(path: &str, body: &[u8], idem: Option<IdemKey>) -> Vec<u8> {
        let idem = idem.map(|idem| format!("{:032x}", idem.0));
        let mut lines: Vec<(&[u8], &[u8])> = vec![
            (&b":method"[..], &b"POST"[..]),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", path.as_bytes()),
        ];
        if let Some(idem) = &idem {
            lines.push((&b"idempotency-key"[..], idem.as_bytes()));
        }
        let mut fields = Vec::new();
        qpack::encode_field_section(lines, &mut fields);
        let mut out = Vec::new();
        frame::encode_frame(frame::HEADERS, &fields, &mut out);
        frame::encode_frame(frame::DATA, body, &mut out);
        out
    }

    /// Attempts to start a POST request without blocking. Returns `Ok(None)`
    /// when the peer's concurrent bidirectional stream limit (`max_bidi_streams`)
    /// is temporarily exhausted, or `Ok(Some(stream_id))` once the stream is
    /// opened (buffering any unwritten tail for `step_nonblocking`).
    pub(crate) fn try_start_post(
        &mut self,
        path: &str,
        body: &[u8],
        idem: Option<IdemKey>,
    ) -> io::Result<Option<u64>> {
        if self.closed {
            return Err(failed("the connection is gone"));
        }
        let stream = match self.conn()?.open(StreamKind::Bi) {
            Ok(stream) => stream,
            Err(StreamError::Limit) => return Ok(None),
            Err(_) => return Err(failed("no stream")),
        };
        let out = Self::encode_post(path, body, idem);
        let written = self
            .conn()?
            .write(stream, &out)
            .map_err(|_| failed("the stream refused data"))?;
        if written >= out.len() {
            self.conn()?
                .finish(stream)
                .map_err(|_| failed("could not finish the stream"))?;
        } else {
            self.pending_writes.push_back((stream, out, written));
        }
        Ok(Some(stream.0))
    }

    /// Drains all streams whose responses have finished, returning
    /// `(stream_id, http_status)`.
    pub(crate) fn take_finished(&mut self) -> Vec<(u64, u16)> {
        let done: Vec<u64> = self
            .streams
            .iter()
            .filter_map(|(&id, (_, ended))| (*ended).then_some(id))
            .collect();
        done.into_iter()
            .map(|id| {
                let (raw, _) = self.streams.remove(&id).unwrap_or_default();
                (id, status(&raw).unwrap_or(0))
            })
            .collect()
    }

    fn write_all(&mut self, stream: StreamId, mut data: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + PATIENCE;
        while !data.is_empty() {
            let n = self
                .conn()?
                .write(stream, data)
                .map_err(|_| failed("the stream refused data"))?;
            data = &data[n..];
            if n == 0 {
                if self.closed || Instant::now() > deadline {
                    return Err(failed("the stream took no data"));
                }
                self.step()?;
            }
        }
        Ok(())
    }

    /// Sends a POST to `path` with `body` and waits for the whole response.
    /// Returns its status. With `idem`, the request carries that
    /// idempotency key in its `idempotency-key` field, as 32 hex digits,
    /// which the server takes for the key itself.
    pub(crate) fn post(
        &mut self,
        path: &str,
        body: &[u8],
        idem: Option<IdemKey>,
    ) -> io::Result<u16> {
        let stream = self
            .conn()?
            .open(StreamKind::Bi)
            .map_err(|_| failed("no stream"))?;
        let out = Self::encode_post(path, body, idem);
        self.write_all(stream, &out)?;
        self.conn()?
            .finish(stream)
            .map_err(|_| failed("could not finish the stream"))?;
        let deadline = Instant::now() + PATIENCE;
        loop {
            if self.streams.get(&stream.0).is_some_and(|(_, ended)| *ended) {
                break;
            }
            if self.closed || Instant::now() > deadline {
                return Err(failed("no response"));
            }
            self.step()?;
        }
        let (raw, _) = self.streams.remove(&stream.0).unwrap_or_default();
        Ok(status(&raw).unwrap_or(0))
    }
}

/// The status in the first HEADERS frame of a response.
fn status(mut raw: &[u8]) -> Option<u16> {
    while let Some((ty, a)) = varint::decode(raw) {
        let (len, b) = varint::decode(&raw[a..])?;
        let start = a + b;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        let payload = raw.get(start..end)?;
        if ty == frame::HEADERS {
            let fields = qpack::decode_field_section(payload, 64 << 10).ok()?;
            let status = fields.iter().find(|f| &f.name[..] == b":status")?;
            return std::str::from_utf8(&status.value).ok()?.parse().ok();
        }
        raw = &raw[end..];
    }
    None
}
