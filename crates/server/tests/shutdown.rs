//! End-to-end graceful shutdown and connection drain across HTTP/2, HTTP/3,
//! HTTP/1.1, and the native wire protocol, plus startup validation of
//! `shutdown_grace` against `linger`.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, ErrorKind, Read as _, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_server::{Protocol, Server, ServerConfig, ServerError, TlsSettings};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    RefusalCode,
};
use zr_gateway::{
    CloseReason, ConnEvent, Connection, Message, Outbound, Read, Reply, StreamId, StreamKind,
};
use zr_h2::hpack::{Decoder, Encoder};
use zr_h3::error::{H3_NO_ERROR, H3_REQUEST_REJECTED};
use zr_h3::{frame as h3_frame, qpack, varint};
use zr_runtime::Runtime;
use zr_transport::{QuicConfig, QuicEndpoint, QuicHandle, insecure_client_config};
use zr_wire::frame::{self as wframe, Direction, FrameDecoder, OutboundBatch};
use zr_wire::{ClientEvent, FrameLimits, PREFACE as WIRE_PREFACE};

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_DATA: u8 = 0x0;
const H2_HEADERS: u8 = 0x1;
const H2_RST_STREAM: u8 = 0x3;
const H2_SETTINGS: u8 = 0x4;
const H2_PING: u8 = 0x6;
const H2_GOAWAY: u8 = 0x7;
const H2_WINDOW_UPDATE: u8 = 0x8;
const H2_CONTINUATION: u8 = 0x9;
const H2_END_STREAM: u8 = 0x1;
const H2_ACK: u8 = 0x1;
const H2_END_HEADERS: u8 = 0x4;
const H2_PADDED: u8 = 0x8;
const H2_PRIORITY: u8 = 0x20;
const H2_ALL_STREAMS: u32 = 0x7fff_ffff;

/// A reusable barrier that pauses `decide` on partition threads while the edge
/// thread continues serving sockets and running shutdown drain.
#[derive(Default)]
struct Gate {
    state: Mutex<(bool, usize)>,
    wake: Condvar,
    executed: AtomicUsize,
}

impl Gate {
    fn held() -> Arc<Gate> {
        Arc::new(Gate {
            state: Mutex::new((true, 0)),
            wake: Condvar::new(),
            executed: AtomicUsize::new(0),
        })
    }

    fn enter(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 += 1;
        self.wake.notify_all();
        let deadline = Instant::now() + Duration::from_secs(10);
        while state.0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            state = self.wake.wait_timeout(state, left).unwrap().0;
        }
        self.executed.fetch_add(1, Ordering::SeqCst);
    }

    fn wait_entered(&self, count: usize) {
        let mut state = self.state.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while state.1 < count {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "timed out waiting for {count} requests at gate (saw {})",
                state.1
            );
            state = self.wake.wait_timeout(state, left).unwrap().0;
        }
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 = false;
        self.wake.notify_all();
    }

    fn guard(self: &Arc<Self>) -> Release {
        Release(self.clone())
    }

    fn executed(&self) -> usize {
        self.executed.load(Ordering::SeqCst)
    }
}

struct Release(Arc<Gate>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct GatedApp {
    gate: Arc<Gate>,
}

impl App for GatedApp {
    type Command = Vec<u8>;
    type Query = ();
    type Fact = u8;
    type Reply = Vec<u8>;
    type Answer = Vec<u8>;
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) -> Self::State {}

    fn decide(
        &self,
        _state: &Self::State,
        command: &Vec<u8>,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u8>,
    ) -> Result<Vec<u8>, ()> {
        self.gate.enter();
        facts.push(1);
        Ok(command.clone())
    }

    fn apply(&self, _state: &mut Self::State, _fact: &u8, _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &Self::State, _query: &(), _ctx: &QueryCtx<'_>) -> Vec<u8> {
        b"pong".to_vec()
    }

    fn encode_fact(&self, fact: &u8, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.push(*fact);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u8>, CodecError> {
        match bytes {
            [b] => Ok(DecodeOutcome::Value(*b)),
            _ => Err(CodecError::new("expected one byte")),
        }
    }

    fn encode_reply(&self, reply: &Vec<u8>, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(reply);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.to_vec()))
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Vec<u8>, CodecError> {
        match name {
            "hold" => Ok(payload.to_vec()),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn decode_query(&self, name: &str, _payload: &[u8]) -> Result<(), CodecError> {
        match name {
            "ping" => Ok(()),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_answer(&self, answer: &Vec<u8>, out: &mut Vec<u8>) {
        out.extend_from_slice(answer);
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn connect_tcp(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Waits until the TCP listener at `addr` refuses connections (confirming
/// `begin_drain` has deregistered the listener and executed `drain_step`).
fn wait_listener_closed(addr: SocketAddr) {
    wait_for("the listener to close", || match TcpStream::connect(addr) {
        Err(_) => true,
        Ok(mut probe) => {
            let _ = probe.set_read_timeout(Some(Duration::from_millis(100)));
            let mut b = [0u8; 1];
            matches!(probe.read(&mut b), Ok(0))
        }
    });
    // Allow the same edge turn's `drain_step` right after listener drop to finish.
    std::thread::sleep(Duration::from_millis(20));
}

fn h2_try_write_frame(
    out: &mut impl Write,
    kind: u8,
    flags: u8,
    stream: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len() as u32;
    let mut head = [0u8; 9];
    head[..3].copy_from_slice(&len.to_be_bytes()[1..]);
    head[3] = kind;
    head[4] = flags;
    head[5..].copy_from_slice(&stream.to_be_bytes());
    out.write_all(&head)?;
    out.write_all(payload)
}

fn h2_write_frame(out: &mut impl Write, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    h2_try_write_frame(out, kind, flags, stream, payload).unwrap();
}

#[derive(Debug, Default)]
struct H2Response {
    status: u16,
    body: Vec<u8>,
    done: bool,
}

struct H2Client {
    io: TcpStream,
    encoder: Encoder,
    decoder: Decoder,
    next_stream: u32,
    responses: HashMap<u32, H2Response>,
    block: Option<(u32, u8, Vec<u8>)>,
    goaways: Vec<(u32, u32)>,
    pings: Vec<[u8; 8]>,
    auto_ack_ping: bool,
    unacked_window: u32,
}

impl H2Client {
    fn connect(addr: SocketAddr) -> H2Client {
        let mut io = connect_tcp(addr);
        io.write_all(H2_PREFACE).unwrap();
        h2_write_frame(&mut io, H2_SETTINGS, 0, 0, &[]);
        io.flush().unwrap();
        H2Client {
            io,
            encoder: Encoder::new(),
            decoder: Decoder::new(4096, 64 << 10),
            next_stream: 1,
            responses: HashMap::new(),
            block: None,
            goaways: Vec::new(),
            pings: Vec::new(),
            auto_ack_ping: false,
            unacked_window: 0,
        }
    }

    fn send(&mut self, method: &str, path: &str, body: &[u8]) -> u32 {
        let stream = self.next_stream;
        self.next_stream += 2;
        let mut block = Vec::new();
        let fields: [(&[u8], &[u8]); 4] = [
            (b":method", method.as_bytes()),
            (b":scheme", b"http"),
            (b":path", path.as_bytes()),
            (b":authority", b"localhost"),
        ];
        self.encoder.encode(fields, &mut block);
        let flags = if body.is_empty() {
            H2_END_HEADERS | H2_END_STREAM
        } else {
            H2_END_HEADERS
        };
        h2_write_frame(&mut self.io, H2_HEADERS, flags, stream, &block);
        if !body.is_empty() {
            h2_write_frame(&mut self.io, H2_DATA, H2_END_STREAM, stream, body);
        }
        self.io.flush().unwrap();
        stream
    }

    fn ack_ping(&mut self, payload: [u8; 8]) {
        h2_write_frame(&mut self.io, H2_PING, H2_ACK, 0, &payload);
        self.io.flush().unwrap();
    }

    fn read_frame(&mut self) -> bool {
        let mut head = [0u8; 9];
        match self.io.read_exact(&mut head) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ) =>
            {
                return false;
            }
            Err(e) => panic!("read frame failed: {e}"),
        }
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut payload = vec![0; len];
        self.io.read_exact(&mut payload).unwrap();
        match kind {
            H2_SETTINGS if flags & H2_ACK == 0 => {
                h2_write_frame(&mut self.io, H2_SETTINGS, H2_ACK, 0, &[]);
                self.io.flush().unwrap();
            }
            H2_PING if flags & H2_ACK == 0 => {
                let bytes: [u8; 8] = payload.try_into().unwrap();
                if self.auto_ack_ping {
                    self.ack_ping(bytes);
                } else {
                    self.pings.push(bytes);
                }
            }
            H2_HEADERS => {
                let mut fragment = &payload[..];
                if flags & H2_PADDED != 0 {
                    let pad = fragment[0] as usize;
                    fragment = &fragment[1..fragment.len() - pad];
                }
                if flags & H2_PRIORITY != 0 {
                    fragment = &fragment[5..];
                }
                self.block = Some((stream, flags, fragment.to_vec()));
                if flags & H2_END_HEADERS != 0 {
                    self.end_block();
                }
            }
            H2_CONTINUATION => {
                let (_, _, block) = self.block.as_mut().unwrap();
                block.extend_from_slice(&payload);
                if flags & H2_END_HEADERS != 0 {
                    self.end_block();
                }
            }
            H2_DATA => {
                let mut data = &payload[..];
                if flags & H2_PADDED != 0 {
                    let pad = data[0] as usize;
                    data = &data[1..data.len() - pad];
                }
                let response = self.responses.entry(stream).or_default();
                response.body.extend_from_slice(data);
                if flags & H2_END_STREAM != 0 {
                    response.done = true;
                }
                if len > 0 {
                    self.unacked_window += len as u32;
                    let mut wrote = false;
                    let mut update = |id: u32, amount: u32| match h2_try_write_frame(
                        &mut self.io,
                        H2_WINDOW_UPDATE,
                        0,
                        id,
                        &amount.to_be_bytes(),
                    ) {
                        Ok(()) => wrote = true,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                            ) => {}
                        Err(e) => panic!("write WINDOW_UPDATE failed: {e}"),
                    };
                    if self.unacked_window >= 16_384 {
                        let amount = std::mem::take(&mut self.unacked_window);
                        update(0, amount);
                    }
                    if flags & H2_END_STREAM == 0 {
                        update(stream, len as u32);
                    }
                    if wrote {
                        match self.io.flush() {
                            Ok(()) => {}
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                                ) => {}
                            Err(e) => panic!("flush WINDOW_UPDATE failed: {e}"),
                        }
                    }
                }
            }
            H2_RST_STREAM => {
                let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
                panic!("unexpected RST_STREAM on stream {stream}: {code:#x}");
            }
            H2_GOAWAY => {
                let last = u32::from_be_bytes(payload[..4].try_into().unwrap()) & 0x7fff_ffff;
                let code = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                self.goaways.push((last, code));
            }
            _ => {}
        }
        true
    }

    fn end_block(&mut self) {
        let (stream, flags, block) = self.block.take().unwrap();
        let mut fields = Vec::new();
        self.decoder.decode(&block, &mut fields).unwrap();
        let response = self.responses.entry(stream).or_default();
        for (name, value) in fields {
            if &name[..] == b":status" {
                response.status = std::str::from_utf8(&value).unwrap().parse().unwrap();
            }
        }
        if flags & H2_END_STREAM != 0 {
            response.done = true;
        }
    }
}

struct H3Client {
    socket: UdpSocket,
    endpoint: QuicEndpoint,
    handle: QuicHandle,
    start: Instant,
    connected: bool,
    closed: Option<CloseReason>,
    raw: HashMap<u64, Vec<u8>>,
    ended: HashSet<u64>,
    resets: HashMap<u64, u64>,
    buf: Vec<u8>,
}

impl H3Client {
    fn connect(server: SocketAddr) -> H3Client {
        let socket = UdpSocket::bind(local()).unwrap();
        let mut endpoint = QuicEndpoint::new(QuicConfig::default(), None, [11; 32]).unwrap();
        endpoint.set_local_addr(socket.local_addr().unwrap());
        let handle = endpoint
            .connect(0, insecure_client_config(&[b"h3"]), server, "localhost")
            .unwrap();
        let mut h3 = H3Client {
            socket,
            endpoint,
            handle,
            start: Instant::now(),
            connected: false,
            closed: None,
            raw: HashMap::new(),
            ended: HashSet::new(),
            resets: HashMap::new(),
            buf: vec![0; 65_536],
        };
        h3.until("the handshake", |h3| h3.connected || h3.closed.is_some());
        assert!(h3.connected, "handshake failed: {:?}", h3.closed);
        let control = h3.conn().open(StreamKind::Uni).unwrap();
        let mut out = Vec::new();
        varint::encode(h3_frame::stream_type::CONTROL, &mut out);
        h3_frame::encode_frame(h3_frame::SETTINGS, &[], &mut out);
        h3.write_all(control, &out);
        h3
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }

    fn conn(&mut self) -> &mut dyn Connection {
        self.endpoint.conn(self.handle).expect("connection dropped")
    }

    fn step(&mut self) {
        let now = self.now();
        loop {
            let mut tx = Vec::new();
            let Some(t) = self.endpoint.poll_transmit(now, &mut tx) else {
                break;
            };
            let data = &tx[tx.len() - t.len..];
            for datagram in data.chunks(t.segment_size.unwrap_or(t.len).max(1)) {
                self.socket.send_to(datagram, t.peer).unwrap();
            }
        }
        let wait = self
            .endpoint
            .next_timeout()
            .map_or(10_000_000, |at| at.saturating_sub(now))
            .clamp(1_000_000, 10_000_000);
        self.socket
            .set_read_timeout(Some(Duration::from_nanos(wait)))
            .unwrap();
        if let Ok((n, peer)) = self.socket.recv_from(&mut self.buf) {
            let now = self.now();
            self.endpoint
                .handle_datagram(now, peer, None, None, &self.buf[..n]);
        }
        let now = self.now();
        if self.endpoint.next_timeout().is_some_and(|at| at <= now) {
            self.endpoint.handle_timeout(now);
        }
        while self.endpoint.poll_ready().is_some() {}
        let Some(conn) = self.endpoint.conn(self.handle) else {
            self.closed.get_or_insert(CloseReason::Local);
            return;
        };
        let mut chunk = [0u8; 16 * 1024];
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Connected => self.connected = true,
                ConnEvent::Readable { stream } => loop {
                    match conn.read(stream, &mut chunk) {
                        Ok(Read::Data(n)) => self
                            .raw
                            .entry(stream.0)
                            .or_default()
                            .extend_from_slice(&chunk[..n]),
                        Ok(Read::End) => {
                            self.ended.insert(stream.0);
                            break;
                        }
                        Ok(Read::Blocked) | Err(_) => break,
                    }
                },
                ConnEvent::Reset { stream, code } => {
                    self.resets.insert(stream.0, code);
                }
                ConnEvent::Closed { reason } => self.closed = Some(reason),
                _ => {}
            }
        }
    }

    fn until(&mut self, what: &str, done: impl Fn(&H3Client) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(4);
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            if !matches!(what, "the close" | "the handshake") {
                assert!(
                    self.closed.is_none(),
                    "closed waiting for {what}: {:?}",
                    self.closed
                );
            }
            self.step();
        }
    }

    fn write_all(&mut self, stream: StreamId, mut data: &[u8]) {
        while !data.is_empty() {
            let n = self.conn().write(stream, data).unwrap();
            data = &data[n..];
            if n == 0 {
                self.step();
            }
        }
    }

    fn send(&mut self, method: &str, path: &str, body: &[u8]) -> u64 {
        let stream = self.conn().open(StreamKind::Bi).unwrap();
        let mut fields = Vec::new();
        qpack::encode_field_section(
            [
                (&b":method"[..], method.as_bytes()),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", path.as_bytes()),
            ],
            &mut fields,
        );
        let mut out = Vec::new();
        h3_frame::encode_frame(h3_frame::HEADERS, &fields, &mut out);
        if !body.is_empty() {
            h3_frame::encode_frame(h3_frame::DATA, body, &mut out);
        }
        self.write_all(stream, &out);
        self.conn().finish(stream).unwrap();
        stream.0
    }

    fn response(&mut self, stream: u64) -> (u16, String) {
        self.until("a response", |h3| h3.ended.contains(&stream));
        let raw = self.raw.remove(&stream).unwrap_or_default();
        let mut status = 0;
        let mut body = Vec::new();
        for (ty, payload) in h3_frames(&raw) {
            match ty {
                h3_frame::HEADERS => {
                    for field in qpack::decode_field_section(payload, 64 << 10).unwrap() {
                        if &field.name[..] == b":status" {
                            status = std::str::from_utf8(&field.value).unwrap().parse().unwrap();
                        }
                    }
                }
                h3_frame::DATA => body.extend_from_slice(payload),
                _ => {}
            }
        }
        (status, String::from_utf8(body).unwrap())
    }

    fn goaway(&self) -> Option<u64> {
        for (id, raw) in &self.raw {
            if id & 3 != 3 {
                continue;
            }
            let Some((ty, used)) = varint::decode(raw) else {
                continue;
            };
            if ty != h3_frame::stream_type::CONTROL {
                continue;
            }
            for (ty, payload) in h3_frames(&raw[used..]) {
                if ty == h3_frame::GOAWAY {
                    return varint::decode(payload).map(|(id, _)| id);
                }
            }
        }
        None
    }
}

fn h3_frames(mut raw: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    while let Some((ty, a)) = varint::decode(raw) {
        let Some((len, b)) = varint::decode(&raw[a..]) else {
            break;
        };
        let start = a + b;
        let end = start + len as usize;
        if end > raw.len() {
            break;
        }
        out.push((ty, &raw[start..end]));
        raw = &raw[end..];
    }
    out
}

fn read_h1_response(reader: &mut BufReader<TcpStream>) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "connection closed before response status line");
    let status = line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut headers = Vec::new();
    let mut length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        let (name, value) = trimmed.split_once(':').unwrap();
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "content-length" {
            length = value.parse().unwrap();
        }
        headers.push((name, value));
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    (status, headers, body)
}

#[test]
fn server_config_checks_shutdown_grace_against_linger_at_start() {
    let defaults = ServerConfig::default();
    assert!(
        defaults.shutdown_grace >= defaults.linger,
        "default shutdown_grace {:?} < linger {:?}",
        defaults.shutdown_grace,
        defaults.linger
    );
    defaults.check_limits().expect("default config is valid");

    let gate = Gate::held();
    gate.release();
    let runtime = Runtime::builder(GatedApp { gate })
        .memory()
        .partitions(1)
        .start()
        .unwrap();

    let err = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|c| {
            c.shutdown_grace = Duration::from_secs(2);
            c.linger = Duration::from_secs(3);
        })
        .start()
        .err()
        .expect("shutdown_grace < linger must be refused at start");
    match err {
        ServerError::Config(why) => {
            assert!(why.contains("shutdown_grace"), "{why}");
            assert!(why.contains("linger"), "{why}");
        }
        other => panic!("expected ServerError::Config, got {other:?}"),
    }

    // Equal and greater both start cleanly.
    for (grace, linger) in [(2, 2), (4, 1)] {
        let server = Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|c| {
                c.shutdown_grace = Duration::from_secs(grace);
                c.linger = Duration::from_secs(linger);
            })
            .start()
            .unwrap();
        server.shutdown();
    }
    runtime.shutdown();
}

#[test]
fn http2_overlapping_streams_receive_goaway_at_once_and_all_complete() {
    let gate = Gate::held();
    let _release = gate.guard();
    let runtime = Runtime::builder(GatedApp { gate: gate.clone() })
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    let mut h2 = H2Client::connect(addr);
    let s1 = h2.send("POST", "/c/hold?key=a", b"one");
    let s2 = h2.send("POST", "/c/hold?key=a", b"two");
    gate.wait_entered(1);
    wait_for("both HTTP/2 streams routed", || {
        server.edge_stats()[0].gateway.routed == 2
    });

    let stopping = std::thread::spawn(move || server.shutdown());
    // While both streams are still held in flight, the first GOAWAY and PING arrive immediately.
    h2.io
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    while h2.goaways.is_empty() || h2.pings.is_empty() {
        assert!(h2.read_frame(), "closed before first GOAWAY");
    }
    assert_eq!(h2.goaways[0], (H2_ALL_STREAMS, 0));

    // A stream sent before acknowledging the PING crosses the first GOAWAY and is served.
    let s3 = h2.send("POST", "/c/hold?key=a", b"three");
    let ping = h2.pings.remove(0);
    h2.ack_ping(ping);

    while h2.goaways.len() < 2 {
        assert!(h2.read_frame(), "closed before second GOAWAY");
    }
    assert_eq!(h2.goaways[1], (s3, 0));

    // A stream opened after the second GOAWAY must not run.
    let late = h2.send("POST", "/c/hold?key=a", b"four");

    gate.release();
    while h2.read_frame() {}

    for (stream, expected) in [(s1, b"one".as_slice()), (s2, b"two"), (s3, b"three")] {
        let resp = h2
            .responses
            .get(&stream)
            .unwrap_or_else(|| panic!("stream {stream} was cut"));
        assert!(resp.done, "stream {stream} did not finish");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, expected);
    }
    assert!(
        !h2.responses.contains_key(&late),
        "late stream must not be answered"
    );
    assert_eq!(gate.executed(), 3);

    stopping.join().unwrap();
    runtime.shutdown();
}

#[test]
fn http3_overlapping_streams_receive_goaway_at_once_and_all_complete() {
    let gate = Gate::held();
    let _release = gate.guard();
    let runtime = Runtime::builder(GatedApp { gate: gate.clone() })
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();

    let mut h3 = H3Client::connect(addr);
    let s1 = h3.send("POST", "/c/hold?key=a", b"one");
    let s2 = h3.send("POST", "/c/hold?key=a", b"two");
    h3.until("both HTTP/3 streams routed", |_| {
        server.edge_stats()[0].gateway.routed == 2
    });
    gate.wait_entered(1);

    let stopping = std::thread::spawn(move || server.shutdown());
    // While both streams are still held in flight, GOAWAY(8) arrives at once.
    h3.until("GOAWAY while streams are open", |h3| h3.goaway().is_some());
    assert_eq!(h3.goaway(), Some(s2 + 4));

    // A later stream is rejected with H3_REQUEST_REJECTED so the client knows it did not run.
    let late = h3.send("POST", "/c/hold?key=a", b"three");
    h3.until("late stream rejected", |h3| h3.resets.contains_key(&late));
    assert_eq!(h3.resets[&late], H3_REQUEST_REJECTED);

    gate.release();
    assert_eq!(h3.response(s1), (200, "one".to_string()));
    assert_eq!(h3.response(s2), (200, "two".to_string()));
    h3.until("the close", |h3| h3.closed.is_some());
    match &h3.closed {
        Some(CloseReason::Peer { code, .. }) => assert_eq!(*code, H3_NO_ERROR),
        other => panic!("expected clean H3_NO_ERROR close, got {other:?}"),
    }
    assert_eq!(gate.executed(), 2);

    stopping.join().unwrap();
    runtime.shutdown();
}

#[test]
fn http1_in_flight_response_carries_connection_close_and_skips_pipelined_request() {
    let gate = Gate::held();
    let _release = gate.guard();
    let runtime = Runtime::builder(GatedApp { gate: gate.clone() })
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    let stream = connect_tcp(addr);
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);

    // First keep-alive exchange carries no `connection: close`.
    writer
        .write_all(b"GET /q/ping?key=a HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .unwrap();
    let (status, headers, body) = read_h1_response(&mut reader);
    assert_eq!((status, body.as_slice()), (200, b"pong".as_slice()));
    assert!(
        !headers
            .iter()
            .any(|(n, v)| n == "connection" && v.eq_ignore_ascii_case("close")),
        "unexpected connection: close before shutdown: {headers:?}"
    );

    // Second request enters the partition gate; a pipelined third follows behind it.
    writer
        .write_all(
            b"POST /c/hold?key=a HTTP/1.1\r\nhost: localhost\r\ncontent-length: 3\r\n\r\ntwo\
              POST /c/hold?key=a HTTP/1.1\r\nhost: localhost\r\ncontent-length: 5\r\n\r\nthree",
        )
        .unwrap();
    gate.wait_entered(1);

    let stopping = std::thread::spawn(move || server.shutdown());
    wait_listener_closed(addr);
    gate.release();

    let (status, headers, body) = read_h1_response(&mut reader);
    assert_eq!((status, body.as_slice()), (200, b"two".as_slice()));
    assert!(
        headers
            .iter()
            .any(|(n, v)| n == "connection" && v.eq_ignore_ascii_case("close")),
        "expected connection: close on final HTTP/1.1 response: {headers:?}"
    );
    let mut extra = [0u8; 16];
    assert_eq!(reader.read(&mut extra).unwrap(), 0, "expected clean EOF");
    assert_eq!(gate.executed(), 1, "pipelined third request must not run");

    stopping.join().unwrap();
    runtime.shutdown();
}

#[test]
fn native_overlapping_requests_drain_refuse_later_ones_and_end_with_goaway() {
    let gate = Gate::held();
    let _release = gate.guard();
    let runtime = Runtime::builder(GatedApp { gate: gate.clone() })
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let limits = FrameLimits::default();

    let mut tcp = connect_tcp(addr);
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut out = WIRE_PREFACE.to_vec();
    wframe::put_message(
        &mut out,
        &Message::command(1, "hold", "a", "one"),
        limits.max_frame,
    )
    .unwrap();
    wframe::put_message(
        &mut out,
        &Message::command(2, "hold", "a", "two"),
        limits.max_frame,
    )
    .unwrap();
    tcp.write_all(&out).unwrap();
    gate.wait_entered(1);
    wait_for("both native commands routed", || {
        server.edge_stats()[0].gateway.routed == 2
    });

    let stopping = std::thread::spawn(move || server.shutdown());
    wait_listener_closed(addr);

    // Send a third command while commands 1 and 2 are still held in flight.
    let mut late = Vec::new();
    wframe::put_message(
        &mut late,
        &Message::command(3, "hold", "a", "three"),
        limits.max_frame,
    )
    .unwrap();
    tcp.write_all(&late).unwrap();

    let mut decoder = FrameDecoder::new(Direction::ToClient, limits);
    let mut buf = [0u8; 4096];
    let mut read_events = |tcp: &mut TcpStream, events: &mut Vec<ClientEvent>| -> bool {
        match tcp.read(&mut buf) {
            Ok(0) => false,
            Ok(n) => {
                let mut input = &buf[..n];
                while let Some(got) = decoder.decode(&mut input).unwrap() {
                    if got.kind == wframe::OUTBOUND_BATCH {
                        for item in OutboundBatch::parse(got, &limits).unwrap() {
                            events.push(ClientEvent::Outbound(item.unwrap()));
                        }
                    } else {
                        events.push(ClientEvent::parse(got).unwrap());
                    }
                }
                true
            }
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset) => false,
            Err(e) => panic!("native read failed: {e}"),
        }
    };

    // Refusal for command 3 arrives immediately while commands 1 and 2 are still held.
    let mut events = Vec::new();
    while events.is_empty() {
        assert!(read_events(&mut tcp, &mut events), "closed before refusal");
    }
    assert!(
        matches!(
            &events[0],
            ClientEvent::Outbound(Outbound {
                request: 3,
                reply: Reply::Refused(r),
                ..
            }) if r.code == RefusalCode::ShuttingDown
        ),
        "expected ShuttingDown refusal for late command, got {:?}",
        events[0]
    );

    gate.release();
    while read_events(&mut tcp, &mut events) {}

    assert_eq!(events.len(), 4, "{events:?}");
    let mut bodies = HashMap::new();
    for event in &events[1..3] {
        match event {
            ClientEvent::Outbound(Outbound {
                request,
                reply: Reply::Accepted { body, .. },
                ..
            }) => {
                bodies.insert(*request, body.clone());
            }
            other => panic!("expected accepted reply, got {other:?}"),
        }
    }
    assert_eq!(bodies.get(&1), Some(&Bytes::from_static(b"one")));
    assert_eq!(bodies.get(&2), Some(&Bytes::from_static(b"two")));
    assert!(matches!(
        &events[3],
        ClientEvent::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        }
    ));
    assert_eq!(gate.executed(), 2);

    stopping.join().unwrap();
    runtime.shutdown();
}

#[test]
fn in_flight_request_longer_than_linger_finishes_within_shutdown_grace() {
    let gate = Gate::held();
    let _release = gate.guard();
    let runtime = Runtime::builder(GatedApp { gate: gate.clone() })
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|c| {
            c.linger = Duration::from_millis(100);
            c.shutdown_grace = Duration::from_secs(3);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    let mut h2 = H2Client::connect(addr);
    h2.io
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    h2.auto_ack_ping = true;
    let s1 = h2.send("POST", "/c/hold?key=a", b"patient");
    gate.wait_entered(1);

    let stopping = std::thread::spawn(move || server.shutdown());
    while h2.goaways.len() < 2 {
        assert!(h2.read_frame(), "closed before second GOAWAY");
    }
    // Hold past `linger` (100 ms), still well inside `shutdown_grace` (3 s).
    std::thread::sleep(Duration::from_millis(250));
    gate.release();
    while h2.read_frame() {}

    let resp = h2.responses.get(&s1).expect("stream was cut at linger");
    assert!(resp.done);
    assert_eq!(
        (resp.status, resp.body.as_slice()),
        (200, b"patient".as_slice())
    );
    stopping.join().unwrap();
    runtime.shutdown();
}
