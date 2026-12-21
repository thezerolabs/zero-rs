//! Clients that hold request bodies open, without a credential and from
//! one address, cannot keep a server with the default settings from
//! answering others. Nine HTTP/2 connections each hold as many unfinished
//! uploads as the server lets them, sent as far as their last kibibyte and
//! left there, as a client sending the rest at the minimum rate would
//! leave them for minutes. Another client from the same address can still
//! subscribe, send a command whose 64 KiB body arrives in two writes, and
//! read its answer: what clients send in pieces may not take the part of
//! `ServerConfig::memory_budget` kept for the rest, and one connection's
//! share of it is small enough that nine of them leave room. Nor can
//! HTTP/3 clients that open every stream they may: what QUIC holds has a
//! part of its own.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{ClientConfig, Connection, DatagramEvent, Dir, Endpoint, EndpointConfig, Event};
use zero_rs_server::{Protocol, Server, ServerConfig, TlsSettings};
use zr_h2::hpack::{Decoder, Encoder};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::insecure_client_config;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
/// `SETTINGS_INITIAL_WINDOW_SIZE`.
const INITIAL_WINDOW_SIZE: u16 = 0x4;

/// What the server has said on one stream.
#[derive(Clone, Debug, Default)]
struct Answer {
    status: Option<u16>,
    reset: bool,
    ended: bool,
    body: Vec<u8>,
}

impl Answer {
    fn over(&self) -> bool {
        self.ended || self.reset
    }
}

/// An HTTP/2 client by prior knowledge that sends bodies as fast as the
/// server's flow control lets it, and notes what the server says.
struct H2 {
    io: TcpStream,
    encoder: Encoder,
    decoder: Decoder,
    /// What may still be sent on the connection as a whole.
    window: i64,
    /// What a new stream may send before the server gives it more.
    initial: i64,
    /// What may still be sent on each stream.
    windows: HashMap<u32, i64>,
    answers: HashMap<u32, Answer>,
    next: u32,
}

impl H2 {
    fn new(addr: SocketAddr) -> H2 {
        let mut io = TcpStream::connect(addr).unwrap();
        io.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        io.set_nodelay(true).unwrap();
        io.write_all(PREFACE).unwrap();
        frame(&mut io, SETTINGS, 0, 0, &[]);
        H2 {
            io,
            encoder: Encoder::new(),
            decoder: Decoder::new(4096, 64 << 10),
            window: 65_535,
            initial: 65_535,
            windows: HashMap::new(),
            answers: HashMap::new(),
            next: 1,
        }
    }

    /// Opens a stream with a request head, which ends the request if `end`
    /// says so.
    fn open(&mut self, method: &str, path: &str, extra: &[(&str, &str)], end: bool) -> u32 {
        let id = self.next;
        self.next += 2;
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", method.as_bytes()),
            (b":scheme", b"http"),
            (b":path", path.as_bytes()),
            (b":authority", b"test"),
        ];
        fields.extend(extra.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())));
        let mut block = Vec::new();
        self.encoder.encode(fields, &mut block);
        let flags = END_HEADERS | if end { END_STREAM } else { 0 };
        frame(&mut self.io, HEADERS, flags, id, &block);
        self.windows.insert(id, self.initial);
        id
    }

    /// Whether the server has answered the request on `id` or reset it.
    fn turned_away(&self, id: u32) -> bool {
        self.answers
            .get(&id)
            .is_some_and(|answer| answer.status.is_some() || answer.reset)
    }

    /// Sends `len` bytes of body on `id` as the server gives room, and
    /// ends the request after them if `end` says so. Returns false if the
    /// server answered the request or reset it before all of it was sent.
    fn body(&mut self, id: u32, len: usize, end: bool) -> bool {
        let chunk = [b'x'; 16_384];
        let mut left = len;
        loop {
            if self.turned_away(id) {
                return false;
            }
            if left == 0 && !end {
                return true;
            }
            let room = self.window.min(self.windows[&id]).max(0) as usize;
            let n = left.min(chunk.len()).min(room);
            if n == 0 && left > 0 {
                self.read_frame();
                continue;
            }
            let last = end && n == left;
            frame(
                &mut self.io,
                DATA,
                if last { END_STREAM } else { 0 },
                id,
                &chunk[..n],
            );
            left -= n;
            self.window -= n as i64;
            *self.windows.get_mut(&id).unwrap() -= n as i64;
            if last {
                return true;
            }
        }
    }

    /// Reads until the head of the answer on `id` has come, or the stream
    /// is reset.
    fn head(&mut self, id: u32) -> Answer {
        while !self.turned_away(id) {
            self.read_frame();
        }
        self.answers[&id].clone()
    }

    /// Reads until the answer on `id` has ended, or the stream is reset.
    fn answer(&mut self, id: u32) -> Answer {
        while !self.answers.get(&id).is_some_and(Answer::over) {
            self.read_frame();
        }
        self.answers[&id].clone()
    }

    /// Reads one frame and takes note of what it says.
    fn read_frame(&mut self) {
        let mut head = [0u8; 9];
        self.io
            .read_exact(&mut head)
            .expect("the server sent nothing or closed the connection");
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let on = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut payload = vec![0; len];
        self.io.read_exact(&mut payload).unwrap();
        match kind {
            SETTINGS if flags & ACK == 0 => {
                for [a, b, c, d, e, f] in payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([*a, *b]);
                    let value = i64::from(u32::from_be_bytes([*c, *d, *e, *f]));
                    if id == INITIAL_WINDOW_SIZE {
                        for window in self.windows.values_mut() {
                            *window += value - self.initial;
                        }
                        self.initial = value;
                    }
                }
                frame(&mut self.io, SETTINGS, ACK, 0, &[]);
            }
            PING if flags & ACK == 0 => frame(&mut self.io, PING, ACK, 0, &payload),
            WINDOW_UPDATE => {
                let more = i64::from(
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff,
                );
                if on == 0 {
                    self.window += more;
                } else if let Some(window) = self.windows.get_mut(&on) {
                    *window += more;
                }
            }
            HEADERS => {
                // Every block is read, whatever its stream, to keep the
                // decoder's table as the server's. The answers here come in
                // one frame, with no padding and no priority.
                assert_eq!(flags & END_HEADERS, END_HEADERS, "a header block in pieces");
                let mut fields = Vec::new();
                self.decoder.decode(&payload, &mut fields).unwrap();
                let answer = self.answers.entry(on).or_default();
                for (name, value) in fields {
                    if &name[..] == b":status" && answer.status.is_none() {
                        let status = std::str::from_utf8(&value).unwrap().parse().unwrap();
                        // An interim answer is no answer.
                        if status >= 200 {
                            answer.status = Some(status);
                        }
                    }
                }
                answer.ended |= flags & END_STREAM != 0;
            }
            DATA => {
                let answer = self.answers.entry(on).or_default();
                answer.body.extend_from_slice(&payload);
                answer.ended |= flags & END_STREAM != 0;
            }
            RST_STREAM => self.answers.entry(on).or_default().reset = true,
            GOAWAY => panic!("the server sent GOAWAY: {payload:?}"),
            _ => {}
        }
    }
}

fn frame(out: &mut impl Write, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    let mut head = [0u8; 9];
    head[..3].copy_from_slice(&len.to_be_bytes()[1..]);
    head[3] = kind;
    head[4] = flags;
    head[5..].copy_from_slice(&stream.to_be_bytes());
    out.write_all(&head).unwrap();
    out.write_all(payload).unwrap();
}

/// The largest upload the plain binding takes by default, less the last
/// kibibyte, which never comes.
const UPLOAD: usize = (16 << 20) - 1024;

/// Uploads on one connection, one after the other, each sent but for its
/// end, until the server turns one away for want of room. Returns how many
/// it holds.
fn hold_uploads(h2: &mut H2) -> usize {
    let mut held = 0;
    // More than any share the server could give lets through.
    while held < 64 {
        let id = h2.open("POST", "/blobs", &[], false);
        if !h2.body(id, UPLOAD, false) {
            break;
        }
        held += 1;
    }
    held
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn nine_connections_holding_uploads_open_leave_room_to_subscribe_and_to_send_a_command_in_pieces() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    // The settings are the defaults: the listener is all that is added.
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let defaults = ServerConfig::default();

    // Nine connections hold all the uploads they are let: at least three
    // each.
    let mut holders: Vec<H2> = (0..9).map(|_| H2::new(addr)).collect();
    let held: Vec<usize> = holders.iter_mut().map(hold_uploads).collect();
    wait_for("the uploads held", || {
        server.memory_held() >= holders.len() * 3 * UPLOAD
    });
    assert!(server.memory_held() <= defaults.memory_budget);

    // Another client, from the same address, subscribes...
    let mut client = H2::new(addr);
    let subscription = client.open("GET", "/sub?key=probe", &[], true);
    let subscribed = client.head(subscription);
    assert_eq!(
        subscribed.status,
        Some(200),
        "held {held:?}: {subscribed:?}"
    );
    assert!(!subscribed.reset, "{subscribed:?}");

    // ...sends a command of 64 KiB in two writes, the first of which the
    // server keeps until the second arrives...
    let command = client.open(
        "POST",
        "/c/memo?key=probe",
        &[("content-length", "65536")],
        false,
    );
    assert!(
        client.body(command, 32 << 10, false),
        "held {held:?}: {:?}",
        client.answers[&command]
    );
    std::thread::sleep(Duration::from_millis(200));
    client.body(command, 32 << 10, true);

    // ...and reads its answer.
    let answer = client.answer(command);
    assert_eq!(answer.status, Some(200), "held {held:?}: {answer:?}");

    // What the uploads held comes back once their clients leave.
    drop(holders);
    drop(client);
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn the_largest_uploads_still_go_through_with_the_defaults_from_one_address() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    // Eight clients behind one address, as behind a proxy, each upload the
    // largest blob the plain binding takes, all at once.
    let mut clients: Vec<(H2, u32)> = (0..8)
        .map(|_| {
            let mut h2 = H2::new(addr);
            let id = h2.open("POST", "/blobs", &[], false);
            assert!(h2.body(id, UPLOAD, false), "{:?}", h2.answers[&id]);
            (h2, id)
        })
        .collect();
    for (h2, id) in &mut clients {
        assert!(h2.body(*id, 1024, true));
        let answer = h2.answer(*id);
        assert_eq!(answer.status, Some(201), "{answer:?}");
    }

    // One connection carries four of them at once: its whole share.
    let mut h2 = H2::new(addr);
    let ids: Vec<u32> = (0..4)
        .map(|_| {
            let id = h2.open("POST", "/blobs", &[], false);
            assert!(h2.body(id, UPLOAD, false), "{:?}", h2.answers[&id]);
            id
        })
        .collect();
    for &id in &ids {
        assert!(h2.body(id, 1024, true));
    }
    for &id in &ids {
        let answer = h2.answer(id);
        assert_eq!(answer.status, Some(201), "{answer:?}");
    }

    // The largest blob the native protocol takes arrives in one frame.
    let mut native = zr_client::Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    native
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let blob = vec![7u8; ServerConfig::default().limits.max_blob];
    match native.store_blob(&blob).unwrap() {
        zr_client::Reply::BlobStored { blob: stored } => {
            assert_eq!(stored.len, blob.len() as u64)
        }
        other => panic!("{other:?}"),
    }

    drop((clients, h2, native));
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

/// An HTTP/3 client that has opened every stream the server lets it, with
/// the first byte of a frame on each, and reads nothing more: each stream
/// stays open, and is charged what QUIC may hold for it.
struct Streams {
    _socket: UdpSocket,
    _conn: Connection,
}

/// Sends every datagram `conn` has ready.
fn flush(socket: &UdpSocket, conn: &mut Connection) {
    let mut out = Vec::with_capacity(1500);
    loop {
        out.clear();
        let Some(transmit) = conn.poll_transmit(Instant::now(), 1, &mut out) else {
            return;
        };
        let _ = socket.send_to(&out[..transmit.size], transmit.destination);
    }
}

/// Connects to `server` and opens every stream it may, or returns `None`
/// if the server refuses the connection.
fn open_every_stream(server: SocketAddr) -> Option<Streams> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
    let crypto = QuicClientConfig::try_from(insecure_client_config(&[b"h3"])).unwrap();
    let config = ClientConfig::new(Arc::new(crypto));
    let (handle, mut conn) = endpoint
        .connect(Instant::now(), config, server, "localhost")
        .unwrap();
    let mut buf = vec![0; 65_536];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut connected = None;
    while connected.is_none_or(|at: Instant| at.elapsed() < Duration::from_millis(50)) {
        if Instant::now() > deadline {
            return None;
        }
        flush(&socket, &mut conn);
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let mut response = Vec::new();
            let event = endpoint.handle(
                Instant::now(),
                from,
                None,
                None,
                BytesMut::from(&buf[..n]),
                &mut response,
            );
            if let Some(DatagramEvent::ConnectionEvent(_, event)) = event {
                conn.handle_event(event);
            }
            while let Some(event) = conn.poll_endpoint_events() {
                if let Some(event) = endpoint.handle_event(handle, event) {
                    conn.handle_event(event);
                }
            }
        }
        while let Some(event) = conn.poll() {
            match event {
                Event::Connected => connected = Some(Instant::now()),
                Event::ConnectionLost { .. } => return None,
                _ => {}
            }
        }
        let now = Instant::now();
        if conn.poll_timeout().is_some_and(|due| due <= now) {
            conn.handle_timeout(now);
        }
    }
    // The first byte of a two-byte number: a frame type, or on a one-way
    // stream its type, that never ends.
    for dir in [Dir::Bi, Dir::Uni] {
        while let Some(id) = conn.streams().open(dir) {
            conn.send_stream(id).write(&[0x40]).unwrap();
        }
    }
    flush(&socket, &mut conn);
    Some(Streams {
        _socket: socket,
        _conn: conn,
    })
}

#[test]
fn http3_clients_that_open_every_stream_they_may_leave_room_for_input_on_the_other_protocols() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    // The settings are the defaults except for an explicit small QUIC cap so
    // fewer than 64 clients holding every stream fill it.
    const QUIC_PART: usize = 4 * 1024 * 1024;
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .listen(Protocol::Http3, "127.0.0.1:0".parse().unwrap())
        .configure(|c| {
            c.quic_memory = Some(QUIC_PART);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let quic = server.addr(Protocol::Http3).unwrap();
    let defaults = ServerConfig::default();
    let part = QUIC_PART;

    // HTTP/3 clients open every stream they may until one is refused for
    // want of room.
    let mut clients = Vec::new();
    while clients.len() < 64 {
        match open_every_stream(quic) {
            Some(streams) => clients.push(streams),
            None => break,
        }
    }
    std::thread::sleep(Duration::from_millis(200));
    let held = server.memory_held();
    let refused = server.memory_refused();
    let report = format!("{} clients, {held} held, {refused:?}", clients.len());
    assert!(clients.len() < 64, "{report}");
    assert!(held <= part, "{report}");
    assert!(held + defaults.quic.connection_memory() > part, "{report}");
    // The part of the budget QUIC may take was full; the budget was not.
    assert!(refused.share > 0, "{report}");
    assert_eq!(refused.full, 0, "{report}");

    // An upload in pieces still goes through on HTTP/2...
    let mut uploader = H2::new(addr);
    let upload = uploader.open("POST", "/blobs", &[], false);
    assert!(uploader.body(upload, 1 << 20, false), "{report}");
    std::thread::sleep(Duration::from_millis(200));
    assert!(uploader.body(upload, 1024, true), "{report}");
    let answer = uploader.answer(upload);
    assert_eq!(answer.status, Some(201), "{report}: {answer:?}");

    // ...and another client subscribes, sends a command in two writes and
    // reads its answer.
    let mut client = H2::new(addr);
    let subscription = client.open("GET", "/sub?key=probe", &[], true);
    assert_eq!(client.head(subscription).status, Some(200), "{report}");
    let command = client.open(
        "POST",
        "/c/memo?key=probe",
        &[("content-length", "65536")],
        false,
    );
    assert!(client.body(command, 32 << 10, false), "{report}");
    std::thread::sleep(Duration::from_millis(200));
    client.body(command, 32 << 10, true);
    let answer = client.answer(command);
    assert_eq!(answer.status, Some(200), "{report}: {answer:?}");

    // A new HTTP/3 client is refused, and counted.
    let before = server.memory_refused().share;
    assert!(open_every_stream(quic).is_none(), "{report}");
    assert!(server.memory_refused().share > before, "{report}");

    drop((clients, uploader, client));
    server.shutdown();
    runtime.shutdown();
}
