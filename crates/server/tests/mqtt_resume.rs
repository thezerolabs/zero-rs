//! A kept MQTT session through a running server: a subscriber at QoS 1 that
//! is cut off again and again, while another client publishes to its key,
//! misses nothing it did not acknowledge.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

/// How often the subscriber is cut off.
const CUTS: u64 = 1_000;

/// How many deposits the publisher makes: two for each cut on average.
const ITEMS: u64 = 2 * CUTS;

/// The key published to and followed.
const KEY: &str = "nora";

/// The seed of the subscriber's choices, unless `ZR_MQTT_SEED` gives one.
const SEED: u64 = 0x5eed_2026_1204;

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

fn string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    let mut len = body.len();
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

/// Reads one packet: its first byte and its body.
fn try_read_packet(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first)?;
    let mut len = 0usize;
    let mut shift = 0;
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        len |= ((byte[0] & 0x7f) as usize) << shift;
        shift += 7;
        if byte[0] & 0x80 == 0 {
            break;
        }
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body)?;
    Ok((first[0], body))
}

fn read_packet(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    try_read_packet(stream).unwrap()
}

/// A CONNECT from `client`, with a session kept unless `clean`.
fn connect_packet(client: &str, clean: bool) -> Vec<u8> {
    let mut body = Vec::new();
    string(&mut body, "MQTT");
    body.extend_from_slice(&[4, if clean { 0x02 } else { 0 }, 0, 60]);
    string(&mut body, client);
    packet(0x10, &body)
}

/// Connects `client` and returns the connection and whether the server
/// says a session was kept for it.
fn mqtt_connect(addr: SocketAddr, client: &str, clean: bool) -> (TcpStream, bool) {
    let mut stream = connect(addr);
    stream.write_all(&connect_packet(client, clean)).unwrap();
    let (kind, body) = read_packet(&mut stream);
    assert_eq!(kind, 0x20, "CONNACK");
    assert_eq!(body[1], 0, "CONNACK, accepted");
    (stream, body[0] & 1 == 1)
}

/// A small generator of choices that a seed repeats.
struct Choices(u64);

impl Choices {
    fn next(&mut self, below: u64) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % below
    }
}

/// One push: its packet identifier and the amount deposited.
fn push(kind: u8, body: &[u8]) -> (u16, u64) {
    assert_eq!(kind & 0xf6, 0x32, "a PUBLISH at QoS 1, not {kind:#x}");
    let topic = u16::from_be_bytes([body[0], body[1]]) as usize;
    assert_eq!(&body[2..2 + topic], format!("t/{KEY}").as_bytes());
    let id = u16::from_be_bytes([body[2 + topic], body[3 + topic]]);
    let text = std::str::from_utf8(&body[4 + topic..]).unwrap();
    let amount = text
        .strip_prefix("deposited ")
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("not a deposit: {text:?}"));
    (id, amount)
}

/// What the subscriber has had.
struct Had {
    seed: u64,
    /// The highest amount acknowledged, every one below it acknowledged
    /// before it.
    acknowledged: u64,
    /// Pushes that came again after they were acknowledged.
    again: u64,
}

impl Had {
    /// Reads the next push at `step`, the one before it on this connection
    /// being `prev`, and checks that it is in order: the first on a
    /// connection is at most one past the highest acknowledged, and each
    /// after it is the one after the push before it. Returns its packet
    /// identifier and its amount.
    fn read(&mut self, stream: &mut TcpStream, step: u64, prev: Option<u64>) -> (u16, u64) {
        let next = prev.map_or(self.acknowledged, |prev| prev.max(self.acknowledged)) + 1;
        let (kind, body) = try_read_packet(stream).unwrap_or_else(|e| {
            panic!(
                "seed {:#x}, step {step}: item {next} did not come ({e})",
                self.seed
            )
        });
        let (id, amount) = push(kind, &body);
        let expected = prev.map_or(self.acknowledged + 1, |prev| prev + 1);
        assert!(
            amount <= expected,
            "seed {:#x}, step {step}: item {expected} is missing, {amount} came in its place",
            self.seed
        );
        if let Some(prev) = prev {
            assert_eq!(
                amount, expected,
                "seed {:#x}, step {step}: {amount} came after {prev}, out of order",
                self.seed
            );
        }
        if amount <= self.acknowledged {
            self.again += 1;
        }
        (id, amount)
    }

    fn acknowledge(&mut self, stream: &mut TcpStream, id: u16, amount: u64) {
        stream.write_all(&packet(0x40, &id.to_be_bytes())).unwrap();
        self.acknowledged = self.acknowledged.max(amount);
    }
}

#[test]
fn a_kept_session_cut_off_a_thousand_times_misses_nothing_it_did_not_acknowledge() {
    let seed = std::env::var("ZR_MQTT_SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(SEED);
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Mqtt, "127.0.0.1:0".parse().unwrap())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Mqtt).unwrap();
    let before = server.memory_held();

    // The subscriber's session, at QoS 1.
    let (mut stream, present) = mqtt_connect(addr, "sub", false);
    assert!(!present, "a session before the first CONNECT");
    let mut subscribe = vec![0, 1];
    string(&mut subscribe, &format!("t/{KEY}"));
    subscribe.push(1);
    stream.write_all(&packet(0x82, &subscribe)).unwrap();
    assert_eq!(
        read_packet(&mut stream),
        (0x90, vec![0, 1, 1]),
        "SUBACK, QoS 1"
    );

    // The publisher keeps two deposits ahead of each cut, so that
    // publishing goes on for as long as the cuts do.
    let cuts = Arc::new(AtomicU64::new(0));
    let published = Arc::new(AtomicU64::new(0));
    let publisher = {
        let (cuts, published) = (cuts.clone(), published.clone());
        thread::spawn(move || {
            let (mut out, _) = mqtt_connect(addr, "pub", true);
            for amount in 1..=ITEMS {
                while amount > 2 * (cuts.load(Ordering::Acquire) + 1) {
                    thread::sleep(Duration::from_micros(100));
                }
                let id = (amount % 65_535 + 1) as u16;
                let mut body = Vec::new();
                string(&mut body, &format!("c/deposit/{KEY}"));
                body.extend_from_slice(&id.to_be_bytes());
                body.extend_from_slice(amount.to_string().as_bytes());
                out.write_all(&packet(0x32, &body)).unwrap();
                assert_eq!(
                    read_packet(&mut out),
                    (0x40, id.to_be_bytes().to_vec()),
                    "PUBACK of deposit {amount}"
                );
                published.store(amount, Ordering::Release);
            }
            out.write_all(&[0xe0, 0]).unwrap();
        })
    };

    let mut choices = Choices(seed | 1);
    let mut had = Had {
        seed,
        acknowledged: 0,
        again: 0,
    };
    let started = Instant::now();
    let mut first = Some(stream);
    for step in 0..CUTS {
        let mut stream = match first.take() {
            Some(stream) => stream,
            None => {
                let (stream, present) = mqtt_connect(addr, "sub", false);
                assert!(
                    present,
                    "seed {seed:#x}, step {step}: the session was not kept"
                );
                stream
            }
        };
        // Read up to four pushes, but only those sure to come: there is one
        // after the highest seen as long as that is below what was
        // published.
        let take = choices.next(5);
        let withhold = choices.next(3) == 0;
        let mut prev = None;
        let mut last = None;
        for _ in 0..take {
            let seen = prev.map_or(had.acknowledged, |prev: u64| prev.max(had.acknowledged));
            if seen >= published.load(Ordering::Acquire) {
                break;
            }
            let (id, amount) = had.read(&mut stream, step, prev);
            prev = Some(amount);
            if let Some((id, amount)) = last.replace((id, amount)) {
                had.acknowledge(&mut stream, id, amount);
            }
        }
        // The last push read is acknowledged too, unless it is withheld:
        // then it must come again.
        if let Some((id, amount)) = last
            && !withhold
        {
            had.acknowledge(&mut stream, id, amount);
        }
        // Cut off: no DISCONNECT.
        stream.shutdown(Shutdown::Both).ok();
        drop(stream);
        cuts.store(step + 1, Ordering::Release);
    }
    let cutting = started.elapsed();
    publisher.join().unwrap();

    // Once more, to the end: every item, in order.
    let (mut stream, present) = mqtt_connect(addr, "sub", false);
    assert!(
        present,
        "seed {seed:#x}: the session was not kept at the end"
    );
    let mut prev = None;
    while had.acknowledged < ITEMS {
        let (id, amount) = had.read(&mut stream, CUTS, prev);
        prev = Some(amount);
        had.acknowledge(&mut stream, id, amount);
    }
    stream.write_all(&[0xe0, 0]).unwrap();
    drop(stream);
    eprintln!(
        "seed {seed:#x}: {CUTS} cuts in {cutting:?}, {ITEMS} items, {} pushes came again",
        had.again
    );

    // A clean session ends the kept one, and what it held is given back.
    let (stream, present) = mqtt_connect(addr, "sub", true);
    assert!(!present, "a clean session is never one that was kept");
    let mut stream = stream;
    stream.write_all(&[0xe0, 0]).unwrap();
    drop(stream);
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.memory_held() != before {
        assert!(
            Instant::now() < deadline,
            "the budget holds {} bytes, {before} before the session",
            server.memory_held()
        );
        thread::sleep(Duration::from_millis(10));
    }

    server.shutdown();
    runtime.shutdown();
}
