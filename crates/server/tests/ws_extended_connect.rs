//! End-to-end tests for WebSocket over HTTP/2 extended `CONNECT` (RFC 8441)
//! and HTTP/3 extended `CONNECT` (RFC 9220) against a live server.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_gateway::{
    CloseReason, ConnEvent, Connection, Message, Outbound, Read, Reply, StreamId, StreamKind, codec,
};
use zr_h2::hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder};
use zr_h3::error::H3_NO_ERROR;
use zr_h3::{frame, qpack, varint};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};
use zr_transport::{QuicConfig, QuicEndpoint, QuicHandle, insecure_client_config};
use zr_web::ws::{self, WsEvent};

const MAX_WS_MESSAGE: usize = 1 << 20;
const CLIENT_MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
const TIMEOUT: Duration = Duration::from_secs(10);

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_DATA: u8 = 0x0;
const H2_HEADERS: u8 = 0x1;
const H2_RST_STREAM: u8 = 0x3;
const H2_SETTINGS: u8 = 0x4;
const H2_PING: u8 = 0x6;
const H2_WINDOW_UPDATE: u8 = 0x8;
const H2_CONTINUATION: u8 = 0x9;

const H2_FLAG_END_STREAM: u8 = 0x1;
const H2_FLAG_ACK: u8 = 0x1;
const H2_FLAG_END_HEADERS: u8 = 0x4;
const H2_FLAG_PADDED: u8 = 0x8;
const H2_FLAG_PRIORITY: u8 = 0x20;

const H2_SETTING_ENABLE_CONNECT_PROTOCOL: u16 = 0x8;
const H2_NO_ERROR: u32 = 0;

fn runtime(partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(partitions)
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn ws_server(runtime: &Runtime<Ledger>) -> Server {
    Server::builder(runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Https, local())
        .listen(Protocol::Http3, local())
        .configure(|c| c.edges = 1)
        .start()
        .unwrap()
}

fn protocol_open(server: &Server, name: &str) -> u64 {
    server
        .edge_stats()
        .iter()
        .filter_map(|s| s.protocol(name))
        .map(|p| p.open)
        .sum()
}

fn protocol_requests(server: &Server, name: &str) -> u64 {
    server
        .edge_stats()
        .iter()
        .filter_map(|s| s.protocol(name))
        .map(|p| p.requests)
        .sum()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn encode_ws_message(message: &Message) -> Vec<u8> {
    let mut payload = Vec::new();
    codec::encode_message(message, &mut payload);
    let mut out = Vec::new();
    ws::encode_message(&mut out, &payload, true, Some(CLIENT_MASK));
    out
}

fn encode_ws_close(code: u16, reason: &str) -> Vec<u8> {
    let mut out = Vec::new();
    ws::encode_close(&mut out, Some(code), reason, Some(CLIENT_MASK));
    out
}

fn decode_ws_events(decoder: &mut ws::Decoder, bytes: &[u8], out: &mut VecDeque<WsEvent>) {
    let mut input = bytes;
    while !input.is_empty() {
        if let Some(event) = decoder.decode(&mut input).unwrap() {
            out.push_back(event);
        }
    }
}

fn write_h2_frame(out: &mut impl std::io::Write, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    let mut head = [0u8; 9];
    head[..3].copy_from_slice(&len.to_be_bytes()[1..]);
    head[3] = kind;
    head[4] = flags;
    head[5..].copy_from_slice(&stream.to_be_bytes());
    out.write_all(&head).unwrap();
    out.write_all(payload).unwrap();
}

#[derive(Default)]
struct H2Stream {
    status: u16,
    headers: Vec<(Bytes, Bytes)>,
    headers_done: bool,
    ended: bool,
    decoder: Option<ws::Decoder>,
    ws_events: VecDeque<WsEvent>,
}

impl H2Stream {
    fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| &n[..] == name.as_bytes())
            .map(|(_, v)| &v[..])
    }
}

struct H2Client<S: std::io::Read + std::io::Write> {
    io: S,
    encoder: HpackEncoder,
    decoder: HpackDecoder,
    next_stream: u32,
    server_settings: HashMap<u16, u32>,
    got_settings: bool,
    streams: HashMap<u32, H2Stream>,
    block: Option<(u32, u8, Vec<u8>)>,
}

impl<S: std::io::Read + std::io::Write> H2Client<S> {
    fn new(mut io: S) -> Self {
        io.write_all(H2_PREFACE).unwrap();
        write_h2_frame(&mut io, H2_SETTINGS, 0, 0, &[]);
        io.flush().unwrap();
        Self {
            io,
            encoder: HpackEncoder::new(),
            decoder: HpackDecoder::new(4096, 64 << 10),
            next_stream: 1,
            server_settings: HashMap::new(),
            got_settings: false,
            streams: HashMap::new(),
            block: None,
        }
    }

    fn wait_server_settings(&mut self) {
        while !self.got_settings {
            assert!(self.read_frame(), "closed before server SETTINGS");
        }
    }

    fn open_ws(&mut self, path: &str, subprotocol: &str) -> u32 {
        let stream = self.next_stream;
        self.next_stream += 2;
        let mut block = Vec::new();
        let fields: [(&[u8], &[u8]); 7] = [
            (b":method", b"CONNECT"),
            (b":protocol", b"websocket"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", path.as_bytes()),
            (b"sec-websocket-version", b"13"),
            (b"sec-websocket-protocol", subprotocol.as_bytes()),
        ];
        self.encoder.encode(fields, &mut block);
        self.streams.insert(
            stream,
            H2Stream {
                decoder: Some(ws::Decoder::client(MAX_WS_MESSAGE)),
                ..H2Stream::default()
            },
        );
        write_h2_frame(
            &mut self.io,
            H2_HEADERS,
            H2_FLAG_END_HEADERS,
            stream,
            &block,
        );
        self.io.flush().unwrap();
        stream
    }

    fn send_data(&mut self, stream: u32, payload: &[u8]) {
        write_h2_frame(&mut self.io, H2_DATA, 0, stream, payload);
        self.io.flush().unwrap();
    }

    fn send_ws_message(&mut self, stream: u32, message: &Message) {
        self.send_data(stream, &encode_ws_message(message));
    }

    fn send_ws_close(&mut self, stream: u32, code: u16, reason: &str) {
        self.send_data(stream, &encode_ws_close(code, reason));
    }

    fn wait_headers(&mut self, stream: u32) -> (u16, Option<Vec<u8>>, Option<Vec<u8>>, bool) {
        while !self.streams[&stream].headers_done {
            assert!(
                self.read_frame(),
                "closed before response headers on stream {stream}"
            );
        }
        let s = &self.streams[&stream];
        (
            s.status,
            s.header("sec-websocket-protocol").map(<[u8]>::to_vec),
            s.header("content-length").map(<[u8]>::to_vec),
            s.ended,
        )
    }

    fn next_ws_event(&mut self, stream: u32) -> WsEvent {
        loop {
            if let Some(event) = self.streams.get_mut(&stream).unwrap().ws_events.pop_front() {
                return event;
            }
            assert!(
                self.read_frame(),
                "closed before WebSocket event on stream {stream}"
            );
        }
    }

    fn next_outbound(&mut self, stream: u32) -> Outbound {
        match self.next_ws_event(stream) {
            WsEvent::Message { data, binary: true } => codec::decode_outbound(&data).unwrap(),
            other => panic!("expected binary WS message on stream {stream}, got {other:?}"),
        }
    }

    fn wait_stream_end(&mut self, stream: u32) {
        while !self.streams[&stream].ended {
            assert!(self.read_frame(), "closed before stream {stream} ended");
        }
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
            Err(e) => panic!("H2 read error: {e}"),
        }
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut payload = vec![0u8; len];
        self.io.read_exact(&mut payload).unwrap();
        if let Some((open, _, _)) = &self.block {
            assert_eq!(
                (kind, stream),
                (H2_CONTINUATION, *open),
                "header block interrupted"
            );
        }
        match kind {
            H2_SETTINGS if flags & H2_FLAG_ACK == 0 => {
                assert_eq!(payload.len() % 6, 0, "malformed SETTINGS payload");
                for entry in payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([entry[0], entry[1]]);
                    let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                    self.server_settings.insert(id, value);
                }
                self.got_settings = true;
                write_h2_frame(&mut self.io, H2_SETTINGS, H2_FLAG_ACK, 0, &[]);
                self.io.flush().unwrap();
            }
            H2_PING if flags & H2_FLAG_ACK == 0 => {
                write_h2_frame(&mut self.io, H2_PING, H2_FLAG_ACK, 0, &payload);
                self.io.flush().unwrap();
            }
            H2_HEADERS => {
                let mut fragment = &payload[..];
                if flags & H2_FLAG_PADDED != 0 {
                    let pad = fragment[0] as usize;
                    fragment = &fragment[1..fragment.len() - pad];
                }
                if flags & H2_FLAG_PRIORITY != 0 {
                    fragment = &fragment[5..];
                }
                self.block = Some((stream, flags, fragment.to_vec()));
                if flags & H2_FLAG_END_HEADERS != 0 {
                    self.finish_header_block();
                }
            }
            H2_CONTINUATION => {
                let (_, _, block) = self.block.as_mut().expect("CONTINUATION without HEADERS");
                block.extend_from_slice(&payload);
                if flags & H2_FLAG_END_HEADERS != 0 {
                    self.finish_header_block();
                }
            }
            H2_DATA => {
                let mut data = &payload[..];
                if flags & H2_FLAG_PADDED != 0 {
                    let pad = data[0] as usize;
                    data = &data[1..data.len() - pad];
                }
                let state = self.streams.entry(stream).or_default();
                if let Some(decoder) = state.decoder.as_mut() {
                    decode_ws_events(decoder, data, &mut state.ws_events);
                }
                if flags & H2_FLAG_END_STREAM != 0 {
                    state.ended = true;
                }
                if len > 0 {
                    write_h2_frame(
                        &mut self.io,
                        H2_WINDOW_UPDATE,
                        0,
                        0,
                        &(len as u32).to_be_bytes(),
                    );
                    if flags & H2_FLAG_END_STREAM == 0 {
                        write_h2_frame(
                            &mut self.io,
                            H2_WINDOW_UPDATE,
                            0,
                            stream,
                            &(len as u32).to_be_bytes(),
                        );
                    }
                    self.io.flush().unwrap();
                }
            }
            H2_RST_STREAM => {
                let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
                // After the server ends its side of a tunnel, RFC 9113 allows
                // RST_STREAM(NO_ERROR) to tell the client it may stop sending.
                let ended = self.streams.get(&stream).is_some_and(|s| s.ended);
                assert!(
                    ended && code == H2_NO_ERROR,
                    "unexpected RST_STREAM on stream {stream} with code {code:#x}"
                );
            }
            _ => {}
        }
        true
    }

    fn finish_header_block(&mut self) {
        let (stream, flags, block) = self.block.take().unwrap();
        let mut fields = Vec::new();
        self.decoder.decode(&block, &mut fields).unwrap();
        let state = self.streams.entry(stream).or_default();
        for (name, value) in fields {
            if &name[..] == b":status" {
                state.status = std::str::from_utf8(&value).unwrap().parse().unwrap();
            } else {
                state.headers.push((name, value));
            }
        }
        state.headers_done = true;
        if flags & H2_FLAG_END_STREAM != 0 {
            state.ended = true;
        }
    }
}

#[derive(Default)]
struct H3Stream {
    raw: Vec<u8>,
    status: u16,
    headers: Vec<(String, String)>,
    headers_done: bool,
    ended: bool,
    decoder: Option<ws::Decoder>,
    ws_events: VecDeque<WsEvent>,
}

impl H3Stream {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

struct H3Client {
    socket: UdpSocket,
    endpoint: QuicEndpoint,
    handle: QuicHandle,
    start: Instant,
    connected: bool,
    closed: Option<CloseReason>,
    server_settings: HashMap<u64, u64>,
    got_settings: bool,
    control_raw: HashMap<u64, Vec<u8>>,
    streams: HashMap<u64, H3Stream>,
    ended: HashSet<u64>,
    buf: Vec<u8>,
}

impl H3Client {
    fn connect(server: SocketAddr) -> Self {
        let socket = UdpSocket::bind(local()).unwrap();
        let mut endpoint = QuicEndpoint::new(QuicConfig::default(), None, [9; 32]).unwrap();
        endpoint.set_local_addr(socket.local_addr().unwrap());
        let client = insecure_client_config(&[b"h3"]);
        let handle = endpoint.connect(0, client, server, "localhost").unwrap();
        let mut h3 = Self {
            socket,
            endpoint,
            handle,
            start: Instant::now(),
            connected: false,
            closed: None,
            server_settings: HashMap::new(),
            got_settings: false,
            control_raw: HashMap::new(),
            streams: HashMap::new(),
            ended: HashSet::new(),
            buf: vec![0u8; 65_536],
        };
        h3.until("QUIC handshake", |c| c.connected);
        let control = h3.conn().open(StreamKind::Uni).unwrap();
        let mut out = Vec::new();
        varint::encode(frame::stream_type::CONTROL, &mut out);
        frame::encode_frame(frame::SETTINGS, &[], &mut out);
        h3.write_all(control, &out);
        h3.until("server SETTINGS", |c| c.got_settings);
        h3
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }

    fn conn(&mut self) -> &mut dyn Connection {
        self.endpoint
            .conn(self.handle)
            .expect("QUIC connection is gone")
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
            .map_or(20_000_000, |at| at.saturating_sub(now))
            .clamp(1_000_000, 20_000_000);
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
        let mut received = Vec::new();
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Connected => self.connected = true,
                ConnEvent::Readable { stream } => loop {
                    match conn.read(stream, &mut chunk) {
                        Ok(Read::Data(n)) => received.push((stream.0, chunk[..n].to_vec())),
                        Ok(Read::End) => {
                            self.ended.insert(stream.0);
                            if let Some(s) = self.streams.get_mut(&stream.0) {
                                s.ended = true;
                            }
                            break;
                        }
                        Ok(Read::Blocked) | Err(_) => break,
                    }
                },
                ConnEvent::Reset { stream, code } => {
                    panic!(
                        "unexpected QUIC reset on stream {} with {code:#x}",
                        stream.0
                    );
                }
                ConnEvent::Closed { reason } => self.closed = Some(reason),
                _ => {}
            }
        }
        for (id, bytes) in received {
            if id & 3 == 3 {
                self.control_raw
                    .entry(id)
                    .or_default()
                    .extend_from_slice(&bytes);
                self.parse_control_stream(id);
            } else {
                let state = self.streams.entry(id).or_default();
                state.raw.extend_from_slice(&bytes);
                parse_h3_stream(state);
            }
        }
    }

    fn parse_control_stream(&mut self, id: u64) {
        let Some(raw) = self.control_raw.get(&id) else {
            return;
        };
        let Some((ty, used)) = varint::decode(raw) else {
            return;
        };
        if ty != frame::stream_type::CONTROL {
            return;
        }
        let mut rest = &raw[used..];
        while let Some((frame_ty, a)) = varint::decode(rest) {
            let Some((len, b)) = varint::decode(&rest[a..]) else {
                break;
            };
            let start = a + b;
            let end = start + len as usize;
            if end > rest.len() {
                break;
            }
            if frame_ty == frame::SETTINGS {
                let mut payload = &rest[start..end];
                while let Some((key, ka)) = varint::decode(payload) {
                    let Some((val, va)) = varint::decode(&payload[ka..]) else {
                        break;
                    };
                    self.server_settings.insert(key, val);
                    payload = &payload[ka + va..];
                }
                self.got_settings = true;
            }
            rest = &rest[end..];
        }
    }

    fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + TIMEOUT;
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            assert!(
                self.closed.is_none(),
                "QUIC connection closed waiting for {what}: {:?}",
                self.closed
            );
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

    fn open_ws(&mut self, path: &str, subprotocol: &str) -> u64 {
        let stream = self.conn().open(StreamKind::Bi).unwrap();
        let mut section = Vec::new();
        qpack::encode_field_section(
            [
                (&b":method"[..], &b"CONNECT"[..]),
                (b":protocol", b"websocket"),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", path.as_bytes()),
                (b"sec-websocket-version", b"13"),
                (b"sec-websocket-protocol", subprotocol.as_bytes()),
            ],
            &mut section,
        );
        let mut out = Vec::new();
        frame::encode_frame(frame::HEADERS, &section, &mut out);
        self.streams.insert(
            stream.0,
            H3Stream {
                decoder: Some(ws::Decoder::client(MAX_WS_MESSAGE)),
                ..H3Stream::default()
            },
        );
        self.write_all(stream, &out);
        stream.0
    }

    fn send_data(&mut self, stream: u64, payload: &[u8]) {
        let mut out = Vec::new();
        frame::encode_frame(frame::DATA, payload, &mut out);
        self.write_all(StreamId(stream), &out);
    }

    fn send_ws_message(&mut self, stream: u64, message: &Message) {
        self.send_data(stream, &encode_ws_message(message));
    }

    fn send_ws_close(&mut self, stream: u64, code: u16, reason: &str) {
        self.send_data(stream, &encode_ws_close(code, reason));
    }

    fn wait_headers(&mut self, stream: u64) -> (u16, Option<String>, Option<String>, bool) {
        self.until("H3 extended CONNECT headers", |c| {
            c.streams.get(&stream).is_some_and(|s| s.headers_done)
        });
        let s = &self.streams[&stream];
        (
            s.status,
            s.header("sec-websocket-protocol").map(str::to_string),
            s.header("content-length").map(str::to_string),
            s.ended,
        )
    }

    fn next_ws_event(&mut self, stream: u64) -> WsEvent {
        self.until("H3 WebSocket event", |c| {
            c.streams
                .get(&stream)
                .is_some_and(|s| !s.ws_events.is_empty())
        });
        self.streams
            .get_mut(&stream)
            .unwrap()
            .ws_events
            .pop_front()
            .unwrap()
    }

    fn next_outbound(&mut self, stream: u64) -> Outbound {
        match self.next_ws_event(stream) {
            WsEvent::Message { data, binary: true } => codec::decode_outbound(&data).unwrap(),
            other => panic!("expected binary WS message on stream {stream}, got {other:?}"),
        }
    }

    fn wait_stream_end(&mut self, stream: u64) {
        self.until("H3 tunnel end", |c| c.ended.contains(&stream));
    }

    fn close(mut self) {
        self.step();
        self.conn().close(H3_NO_ERROR, b"");
        self.step();
    }
}

fn parse_h3_stream(state: &mut H3Stream) {
    let mut consumed = 0usize;
    loop {
        let rest = &state.raw[consumed..];
        let Some((ty, a)) = varint::decode(rest) else {
            break;
        };
        let Some((len, b)) = varint::decode(&rest[a..]) else {
            break;
        };
        let start = a + b;
        let end = start + len as usize;
        if end > rest.len() {
            break;
        }
        let payload = &rest[start..end];
        match ty {
            frame::HEADERS => {
                for field in qpack::decode_field_section(payload, 64 << 10).unwrap() {
                    let name = String::from_utf8(field.name.to_vec()).unwrap();
                    let value = String::from_utf8(field.value.to_vec()).unwrap();
                    if name == ":status" {
                        state.status = value.parse().unwrap();
                    } else {
                        state.headers.push((name, value));
                    }
                }
                state.headers_done = true;
            }
            frame::DATA => {
                if let Some(decoder) = state.decoder.as_mut() {
                    decode_ws_events(decoder, payload, &mut state.ws_events);
                }
            }
            _ => {}
        }
        consumed += end;
    }
    if consumed > 0 {
        state.raw.drain(..consumed);
    }
}

#[test]
fn ws_over_h2_extended_connect_runs_command_subscription_fanout_and_close() {
    let runtime = runtime(1);
    let server = ws_server(&runtime);
    let addr = server.addr(Protocol::Https).unwrap();

    let config = insecure_client_config(&[b"h2"]);
    let conn = ClientConnection::new(config, ServerName::try_from("localhost").unwrap()).unwrap();
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
    tcp.set_nodelay(true).unwrap();
    let mut h2 = H2Client::new(StreamOwned::new(conn, tcp));
    assert_eq!(h2.io.conn.alpn_protocol(), Some(&b"h2"[..]));

    h2.wait_server_settings();
    assert_eq!(
        h2.server_settings.get(&H2_SETTING_ENABLE_CONNECT_PROTOCOL),
        Some(&1),
        "server must advertise SETTINGS_ENABLE_CONNECT_PROTOCOL = 1"
    );

    let s1 = h2.open_ws("/ws", "zr.v3");
    assert_eq!(
        h2.wait_headers(s1),
        (200, Some(b"zr.v3".to_vec()), None, false)
    );
    let s2 = h2.open_ws("/ws", "zr.v3");
    assert_eq!(
        h2.wait_headers(s2),
        (200, Some(b"zr.v3".to_vec()), None, false)
    );
    wait_for("two H2 WebSocket tunnels open", || {
        protocol_open(&server, "ws") == 2
    });

    // Subscribe on both multiplexed WebSocket tunnels.
    h2.send_ws_message(s1, &Message::subscribe(1, "alice"));
    let sub1 = h2.next_outbound(s1);
    assert_eq!(sub1.request, 1);
    assert!(matches!(sub1.reply, Reply::Subscribed { .. }), "{sub1:?}");

    h2.send_ws_message(s2, &Message::subscribe(10, "alice"));
    let sub2 = h2.next_outbound(s2);
    assert_eq!(sub2.request, 10);
    assert!(matches!(sub2.reply, Reply::Subscribed { .. }), "{sub2:?}");

    // Send a command on stream 1; verify command reply and push fan-out on both streams.
    h2.send_ws_message(s1, &Message::command(2, "deposit", "alice", "5"));
    let mut got_accepted = false;
    let mut got_push_s1 = false;
    while !(got_accepted && got_push_s1) {
        let out = h2.next_outbound(s1);
        match (out.request, out.reply) {
            (2, Reply::Accepted { body, .. }) => {
                assert_eq!(&body[..], b"5");
                got_accepted = true;
            }
            (1, Reply::Push { topic, body, .. }) => {
                assert_eq!(&topic[..], b"alice");
                assert_eq!(&body[..], b"deposited 5");
                got_push_s1 = true;
            }
            other => panic!("unexpected outbound on H2 stream {s1}: {other:?}"),
        }
    }
    let push_s2 = h2.next_outbound(s2);
    assert_eq!(push_s2.request, 10);
    match push_s2.reply {
        Reply::Push { topic, body, .. } => {
            assert_eq!(&topic[..], b"alice");
            assert_eq!(&body[..], b"deposited 5");
        }
        other => panic!("unexpected outbound on H2 stream {s2}: {other:?}"),
    }
    assert!(protocol_requests(&server, "ws") >= 3);

    // Exchange clean RFC 6455 close (1000) on both tunnels.
    for stream in [s1, s2] {
        h2.send_ws_close(stream, ws::close::NORMAL, "done");
        match h2.next_ws_event(stream) {
            WsEvent::Close { code, .. } => assert_eq!(code, Some(ws::close::NORMAL)),
            other => panic!("expected Close(1000) on H2 stream {stream}, got {other:?}"),
        }
        h2.wait_stream_end(stream);
    }
    wait_for("all H2 WebSocket tunnels closed", || {
        protocol_open(&server, "ws") == 0
    });

    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn ws_over_h3_extended_connect_runs_command_subscription_fanout_and_close() {
    let runtime = runtime(1);
    let server = ws_server(&runtime);
    let addr = server.addr(Protocol::Http3).unwrap();

    let mut h3 = H3Client::connect(addr);
    assert_eq!(
        h3.server_settings
            .get(&frame::setting::ENABLE_CONNECT_PROTOCOL),
        Some(&1),
        "server must advertise SETTINGS_ENABLE_CONNECT_PROTOCOL = 1"
    );

    let s1 = h3.open_ws("/ws", "zr.v3");
    assert_eq!(
        h3.wait_headers(s1),
        (200, Some("zr.v3".to_string()), None, false)
    );
    let s2 = h3.open_ws("/ws", "zr.v3");
    assert_eq!(
        h3.wait_headers(s2),
        (200, Some("zr.v3".to_string()), None, false)
    );
    wait_for("two H3 WebSocket tunnels open", || {
        protocol_open(&server, "ws") == 2
    });

    // Subscribe on both multiplexed HTTP/3 WebSocket streams.
    h3.send_ws_message(s1, &Message::subscribe(1, "bob"));
    let sub1 = h3.next_outbound(s1);
    assert_eq!(sub1.request, 1);
    assert!(matches!(sub1.reply, Reply::Subscribed { .. }), "{sub1:?}");

    h3.send_ws_message(s2, &Message::subscribe(10, "bob"));
    let sub2 = h3.next_outbound(s2);
    assert_eq!(sub2.request, 10);
    assert!(matches!(sub2.reply, Reply::Subscribed { .. }), "{sub2:?}");

    // Send a command on stream 1; verify command reply and push fan-out on both streams.
    h3.send_ws_message(s1, &Message::command(2, "deposit", "bob", "7"));
    let mut got_accepted = false;
    let mut got_push_s1 = false;
    while !(got_accepted && got_push_s1) {
        let out = h3.next_outbound(s1);
        match (out.request, out.reply) {
            (2, Reply::Accepted { body, .. }) => {
                assert_eq!(&body[..], b"7");
                got_accepted = true;
            }
            (1, Reply::Push { topic, body, .. }) => {
                assert_eq!(&topic[..], b"bob");
                assert_eq!(&body[..], b"deposited 7");
                got_push_s1 = true;
            }
            other => panic!("unexpected outbound on H3 stream {s1}: {other:?}"),
        }
    }
    let push_s2 = h3.next_outbound(s2);
    assert_eq!(push_s2.request, 10);
    match push_s2.reply {
        Reply::Push { topic, body, .. } => {
            assert_eq!(&topic[..], b"bob");
            assert_eq!(&body[..], b"deposited 7");
        }
        other => panic!("unexpected outbound on H3 stream {s2}: {other:?}"),
    }
    assert!(protocol_requests(&server, "ws") >= 3);

    // Exchange clean RFC 6455 close (1000) on both tunnels.
    for stream in [s1, s2] {
        h3.send_ws_close(stream, ws::close::NORMAL, "done");
        match h3.next_ws_event(stream) {
            WsEvent::Close { code, .. } => assert_eq!(code, Some(ws::close::NORMAL)),
            other => panic!("expected Close(1000) on H3 stream {stream}, got {other:?}"),
        }
        h3.wait_stream_end(stream);
    }
    wait_for("all H3 WebSocket tunnels closed", || {
        protocol_open(&server, "ws") == 0
    });

    h3.close();
    server.shutdown();
    runtime.shutdown();
}
