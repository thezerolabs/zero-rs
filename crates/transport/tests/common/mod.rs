//! Helpers shared by the transport tests.

#![allow(dead_code)]

pub mod quic;

use zero_rs_transport::ByteLink;
use zero_rs_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zr_base::Rng;
use zr_gateway::{ConnEvent, Connection, Read, StreamError, StreamId};

/// The event that says the single stream of a byte link can be read.
pub const READABLE: ConnEvent = ConnEvent::Readable {
    stream: StreamId::SINGLE,
};

/// The event that says the single stream of a byte link can be written.
pub const WRITABLE: ConnEvent = ConnEvent::Writable {
    stream: StreamId::SINGLE,
};

/// Takes every pending event of a connection.
pub fn events<C: Connection + ?Sized>(conn: &mut C) -> Vec<ConnEvent> {
    std::iter::from_fn(|| conn.poll_event()).collect()
}

/// A self-signed certificate for `localhost` and its key.
///
/// The key is Ed25519, whose signatures have a fixed length, so handshakes
/// take the same number of bytes every time.
pub fn identity() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (vec![cert.der().clone()], key)
}

/// `len` bytes that depend only on `seed`.
pub fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut data = vec![0u8; len];
    Rng::new(seed).fill(&mut data);
    data
}

/// Reads a stream until it has nothing more to give now. Returns what was
/// read and the result that ended the reading: blocked, end, or an error.
pub fn read_available<C: Connection + ?Sized>(
    conn: &mut C,
    stream: StreamId,
) -> (Vec<u8>, Result<Read, StreamError>) {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match conn.read(stream, &mut buf) {
            Ok(Read::Data(n)) => {
                assert!(n > 0 && n <= buf.len(), "a read may not report {n} bytes");
                data.extend_from_slice(&buf[..n]);
            }
            other => return (data, other),
        }
    }
}

/// Writes one stream's worth of bytes the way a carrier must: it stops when
/// a write is cut short and goes on only after a `Writable` event.
pub struct Sender {
    stream: StreamId,
    data: Vec<u8>,
    sent: usize,
    may_write: bool,
    finish: bool,
    finished: bool,
    /// How many times a write was cut short.
    pub stalls: usize,
}

impl Sender {
    /// A sender of `data` on `stream`. With `finish`, it finishes the stream
    /// after the last byte.
    pub fn new(stream: StreamId, data: Vec<u8>, finish: bool) -> Sender {
        Sender {
            stream,
            data,
            sent: 0,
            may_write: true,
            finish,
            finished: false,
            stalls: 0,
        }
    }

    /// Whether everything has been written, and the stream finished if that
    /// was asked for.
    pub fn done(&self) -> bool {
        self.sent == self.data.len() && (self.finished || !self.finish)
    }

    /// How many bytes the connection has taken so far.
    pub fn sent(&self) -> usize {
        self.sent
    }

    /// Looks at one event and writes as much as the connection takes.
    pub fn on_event<C: Connection + ?Sized>(&mut self, conn: &mut C, event: &ConnEvent) {
        if *event
            == (ConnEvent::Writable {
                stream: self.stream,
            })
        {
            assert!(!self.may_write, "a writable event nobody was waiting for");
            self.may_write = true;
        }
        self.pump(conn);
    }

    /// Writes as much as the connection takes, if writing is allowed now.
    pub fn pump<C: Connection + ?Sized>(&mut self, conn: &mut C) {
        while self.may_write && self.sent < self.data.len() {
            let offered = self.data.len() - self.sent;
            let n = conn.write(self.stream, &self.data[self.sent..]).unwrap();
            assert!(n <= offered);
            self.sent += n;
            if n < offered {
                self.may_write = false;
                self.stalls += 1;
            }
        }
        if self.sent == self.data.len() && self.finish && !self.finished {
            conn.finish(self.stream).unwrap();
            self.finished = true;
        }
    }
}

/// Reads one stream the way a carrier must: only after a `Readable` event,
/// and then until the stream has nothing more to give.
pub struct Receiver {
    stream: StreamId,
    /// Everything read so far.
    pub data: Vec<u8>,
    /// Whether the end of the stream has been read.
    pub ended: bool,
    /// How many `Readable` events were acted on.
    pub wakeups: usize,
}

impl Receiver {
    /// A receiver for `stream`.
    pub fn new(stream: StreamId) -> Receiver {
        Receiver {
            stream,
            data: Vec::new(),
            ended: false,
            wakeups: 0,
        }
    }

    /// Looks at one event and, if it says the stream is readable, reads it
    /// dry.
    pub fn on_event<C: Connection + ?Sized>(&mut self, conn: &mut C, event: &ConnEvent) {
        if *event
            != (ConnEvent::Readable {
                stream: self.stream,
            })
        {
            return;
        }
        assert!(!self.ended, "a readable event after the end of the stream");
        self.wakeups += 1;
        let (data, last) = read_available(conn, self.stream);
        self.data.extend_from_slice(&data);
        match last {
            Ok(Read::End) => self.ended = true,
            Ok(Read::Blocked) => {}
            other => panic!("unexpected read result {other:?}"),
        }
    }
}

/// Two sockets joined in memory: moves the bytes each link wants to send
/// into the other link, as an event loop would.
pub struct Wire {
    /// The most bytes taken from a link in one go.
    pub chunk: usize,
    /// Whether the end of the stream has been delivered, per direction.
    eof: [bool; 2],
    /// How many bytes have crossed, per direction.
    pub moved: [usize; 2],
}

impl Default for Wire {
    fn default() -> Wire {
        Wire::new()
    }
}

impl Wire {
    /// A wire that moves up to 16 KiB at a time.
    pub fn new() -> Wire {
        Wire {
            chunk: 16 * 1024,
            eof: [false; 2],
            moved: [0; 2],
        }
    }

    /// Moves what can move now in both directions. Returns whether anything
    /// did.
    pub fn step(&mut self, a: &mut dyn ByteLink, b: &mut dyn ByteLink) -> bool {
        let forward = self.one_way(0, a, b);
        let backward = self.one_way(1, b, a);
        forward || backward
    }

    /// Moves bytes until nothing more can move.
    pub fn run(&mut self, a: &mut dyn ByteLink, b: &mut dyn ByteLink) {
        while self.step(a, b) {}
    }

    /// Moves bytes from `a` to `b` only.
    pub fn run_one_way(&mut self, a: &mut dyn ByteLink, b: &mut dyn ByteLink) {
        while self.one_way(0, a, b) {}
    }

    fn one_way(&mut self, dir: usize, from: &mut dyn ByteLink, to: &mut dyn ByteLink) -> bool {
        let mut moved = false;
        let mut buf = Vec::new();
        while from.has_output() && !to.read_paused() {
            buf.clear();
            let n = from.take_output(&mut buf, self.chunk);
            assert_eq!(n, buf.len());
            assert!(n <= self.chunk);
            if n == 0 {
                break;
            }
            to.feed(&buf, 0);
            self.moved[dir] += n;
            moved = true;
        }
        let ended = from.wants_shutdown() || from.wants_write_shutdown();
        if ended && !from.has_output() && !self.eof[dir] {
            self.eof[dir] = true;
            to.feed_eof();
            moved = true;
        }
        moved
    }
}
