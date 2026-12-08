//! Integration tests for a callable server edge turn with explicit per-turn
//! budgets, TLS plaintext write allowances, bounded oversize single replies,
//! and dropped-connection accounting.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_server::edge_turn::{
    CallableEdge, FRAME_HEADER_FLOOR, HandOutBudget, MAX_SINGLE_REPLY_BYTES, TURN_BYTES,
    TakeInBudget,
};
use zero_rs_server::{Protocol, ServerConfig};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    RefusalCode,
};
use zr_gateway::{Message, Reply};
use zr_runtime::Runtime;
use zr_transport::pki_types::{PrivateKeyDer, ServerName};
use zr_transport::rustls::{ClientConnection, StreamOwned};
use zr_wire::ClientEvent;
use zr_wire::frame::{self, ClientHello, Direction, FrameDecoder, FrameLimits};

const DEADLINE: Duration = Duration::from_secs(10);
const CLIENT_MAX_FRAME: u32 = 1 << 20;

/// Replies to each `"fill"` command with a body of the requested byte length
/// and counts applied commands so tests can wait for partition execution.
#[derive(Clone, Default)]
struct Filler {
    applied: Arc<AtomicU64>,
}

impl App for Filler {
    type Command = u32;
    type Query = ();
    type Fact = u8;
    type Reply = u32;
    type Answer = u64;
    type Rejection = ();
    type State = HashMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        HashMap::new()
    }

    fn decide(
        &self,
        _state: &Self::State,
        command: &u32,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u8>,
    ) -> Result<u32, ()> {
        facts.push(1);
        Ok(*command)
    }

    fn apply(&self, state: &mut Self::State, _fact: &u8, ctx: &mut ApplyCtx<'_>) {
        *state.entry(ctx.key.to_vec()).or_default() += 1;
        if !ctx.replay {
            self.applied.fetch_add(1, Ordering::Release);
        }
    }

    fn query(&self, state: &Self::State, _query: &(), ctx: &QueryCtx<'_>) -> u64 {
        state.get(ctx.key).copied().unwrap_or(0)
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
            [fact] => Ok(DecodeOutcome::Value(*fact)),
            _ => Err(CodecError::new("a fact is one byte")),
        }
    }

    fn encode_reply(&self, reply: &u32, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.resize(out.len() + *reply as usize, b'r');
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u32>, CodecError> {
        u32::try_from(bytes.len())
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("reply past 32 bits"))
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<u32, CodecError> {
        match name {
            "fill" => payload
                .try_into()
                .map(u32::from_le_bytes)
                .map_err(|_| CodecError::new("a length is four bytes")),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn decode_query(&self, name: &str, _payload: &[u8]) -> Result<(), CodecError> {
        match name {
            "count" => Ok(()),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_answer(&self, answer: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(&answer.to_le_bytes());
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn hello_bytes() -> Vec<u8> {
    let hello = ClientHello {
        version: zr_wire::VERSION,
        capabilities: 0,
        max_frame: CLIENT_MAX_FRAME,
    };
    let mut out = zr_wire::PREFACE.to_vec();
    frame::put_ping(&mut out, &hello.encode()).unwrap();
    out
}

fn push_fill(out: &mut Vec<u8>, request: u64, key: &str, reply_len: u32) {
    let command = Message::command(
        request,
        "fill",
        key.to_string(),
        reply_len.to_le_bytes().to_vec(),
    );
    frame::put_message(out, &command, usize::MAX).unwrap();
}

fn decoder() -> FrameDecoder {
    FrameDecoder::new(
        Direction::ToClient,
        FrameLimits {
            max_frame: CLIENT_MAX_FRAME as usize,
            ..FrameLimits::default()
        },
    )
}

/// Non-blocking plain TCP client helper paired with a single-threaded `CallableEdge`.
struct PlainClient {
    stream: TcpStream,
    decoder: FrameDecoder,
    hello_seen: bool,
    replies: Vec<(u64, Reply)>,
}

impl PlainClient {
    fn connect_and_hello(edge: &mut CallableEdge<Filler>) -> PlainClient {
        let mut stream = TcpStream::connect(edge.addr()).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.set_nonblocking(true).unwrap();
        write_all_nonblocking(&mut stream, &hello_bytes());
        let mut client = PlainClient {
            stream,
            decoder: decoder(),
            hello_seen: false,
            replies: Vec::new(),
        };
        let stop = Instant::now() + DEADLINE;
        while !client.hello_seen {
            assert!(Instant::now() < stop, "timed out waiting for server hello");
            edge.turn(Some(Duration::from_millis(5)), None).unwrap();
            client.drain();
        }
        client
    }

    fn send(&mut self, data: &[u8]) {
        write_all_nonblocking(&mut self.stream, data);
    }

    fn drain(&mut self) {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut input = &buf[..n];
                    while let Some(got) = self.decoder.decode(&mut input).unwrap() {
                        if got.kind == frame::HELLO {
                            self.hello_seen = true;
                            continue;
                        }
                        if let ClientEvent::Outbound(out) = ClientEvent::parse(got).unwrap() {
                            self.replies.push((out.request, out.reply));
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => panic!("client read failed: {e}"),
            }
        }
    }
}

fn write_all_nonblocking(stream: &mut TcpStream, mut data: &[u8]) {
    let stop = Instant::now() + DEADLINE;
    while !data.is_empty() {
        assert!(Instant::now() < stop, "timed out writing to loopback");
        match stream.write(data) {
            Ok(0) => panic!("loopback write returned zero"),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => panic!("client write failed: {e}"),
        }
    }
}

fn wait_applied(counter: &AtomicU64, target: u64) {
    let stop = Instant::now() + DEADLINE;
    while counter.load(Ordering::Acquire) < target {
        assert!(
            Instant::now() < stop,
            "timed out waiting for {target} applied commands (saw {})",
            counter.load(Ordering::Acquire)
        );
        thread::sleep(Duration::from_millis(1));
    }
    // Give the partition thread a brief window to finish releasing the final outcome to the port.
    thread::sleep(Duration::from_millis(10));
}

#[test]
fn an_edge_given_no_budget_serves_a_turn_as_before() {
    let app = Filler::default();
    let runtime = Runtime::builder(app.clone())
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Native,
        local(),
        None,
        ServerConfig::default(),
    )
    .unwrap();
    let mut client = PlainClient::connect_and_hello(&mut edge);

    let count = 16u64;
    let mut batch = Vec::new();
    for id in 1..=count {
        push_fill(&mut batch, id, "same", 64);
    }
    client.send(&batch);

    let stop = Instant::now() + DEADLINE;
    let mut max_read = 0usize;
    while client.replies.len() < count as usize {
        assert!(Instant::now() < stop, "timed out waiting for replies");
        let report = edge.turn(Some(Duration::from_millis(5)), None).unwrap();
        max_read = max_read.max(report.bytes_read);
        client.drain();
    }
    assert_eq!(
        max_read,
        batch.len(),
        "unbounded turn reads the whole burst"
    );
    assert_eq!(client.replies.len(), count as usize);
    for (idx, (req, reply)) in client.replies.iter().enumerate() {
        assert_eq!(*req, (idx + 1) as u64);
        match reply {
            Reply::Accepted { body, .. } => assert_eq!(body.len(), 64),
            other => panic!("expected Accepted, got {other:?}"),
        }
    }

    edge.shutdown();
    runtime.shutdown();
}

#[test]
fn a_connection_cut_off_by_the_turns_budget_is_served_in_the_next_turn_without_a_new_event() {
    let app = Filler::default();
    let runtime = Runtime::builder(app.clone())
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Native,
        local(),
        None,
        ServerConfig::default(),
    )
    .unwrap();
    let mut client = PlainClient::connect_and_hello(&mut edge);

    // Queue ~5.5 KiB of pipelined commands in one burst, well above the 512 B
    // read allowance, then send nothing more.
    let count = 24u64;
    let mut batch = Vec::new();
    for id in 1..=count {
        let key = format!("k-{id:0196}");
        push_fill(&mut batch, id, &key, 16);
    }
    assert!(batch.len() > 4096, "batch len {}", batch.len());
    client.send(&batch);

    // Wait for the burst to become readable and take the first capped slice.
    // On kqueue a writable readiness edge can wake the edge before loopback
    // bytes land in the receive buffer, so polling stops once the first
    // budgeted read sees data; every remaining byte must then drain under the
    // turn budget without another OS poll.
    let read_cap = 512usize;
    let budget = TakeInBudget {
        max_read_bytes: read_cap,
        ..TakeInBudget::default()
    };
    let stop = Instant::now() + DEADLINE;
    let mut total_read = 0usize;
    let mut read_turns = 0usize;
    let mut saw_cutoff_more = false;
    while total_read == 0 {
        assert!(Instant::now() < stop, "timed out waiting for initial read");
        while !edge.has_more() {
            assert!(Instant::now() < stop, "timed out waiting for initial event");
            edge.poll_once(Some(Duration::from_millis(10))).unwrap();
        }
        let calls_before = edge.open_read_calls();
        let report = edge.take_in(false, None, Some(budget)).unwrap();
        assert!(
            edge.open_read_calls() - calls_before <= 1,
            "budgeted take_in issues at most one read per connection"
        );
        assert!(
            report.bytes_read <= read_cap,
            "read {} exceeded cap {read_cap}",
            report.bytes_read
        );
        if report.bytes_read > 0 {
            total_read += report.bytes_read;
            read_turns += 1;
            if total_read < batch.len() {
                assert!(
                    report.has_more,
                    "cut-off connection must stay queued for the next turn"
                );
                saw_cutoff_more = true;
            }
        }
    }
    while total_read < batch.len() {
        assert!(
            Instant::now() < stop,
            "stalled without new event at {total_read}/{} bytes",
            batch.len()
        );
        let calls_before = edge.open_read_calls();
        let report = edge.take_in(false, None, Some(budget)).unwrap();
        assert!(
            edge.open_read_calls() - calls_before <= 1,
            "budgeted take_in issues at most one read per connection"
        );
        assert!(
            report.bytes_read <= read_cap,
            "read {} exceeded cap {read_cap}",
            report.bytes_read
        );
        assert!(
            report.bytes_read > 0,
            "expected forward progress without repolling at {total_read}/{}",
            batch.len()
        );
        total_read += report.bytes_read;
        read_turns += 1;
        if total_read < batch.len() {
            assert!(
                report.has_more,
                "cut-off connection must stay queued for the next turn"
            );
            saw_cutoff_more = true;
        }
    }
    assert_eq!(total_read, batch.len());
    assert!(
        read_turns >= 9,
        "expected many capped turns, got {read_turns}"
    );
    assert!(saw_cutoff_more);

    wait_applied(&app.applied, count);
    while client.replies.len() < count as usize {
        assert!(Instant::now() < stop, "timed out handing out answers");
        let _ = edge.hand_out(None);
        client.drain();
        if client.replies.len() < count as usize {
            thread::sleep(Duration::from_millis(1));
        }
    }
    for (idx, (req, reply)) in client.replies.iter().enumerate() {
        assert_eq!(*req, (idx + 1) as u64);
        match reply {
            Reply::Accepted { body, .. } => assert_eq!(body.len(), 16),
            other => panic!("expected Accepted, got {other:?}"),
        }
    }

    edge.shutdown();
    runtime.shutdown();
}

#[test]
fn outcomes_left_over_by_the_budget_are_handed_out_in_the_next_turn() {
    let app = Filler::default();
    let runtime = Runtime::builder(app.clone())
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Native,
        local(),
        None,
        ServerConfig::default(),
    )
    .unwrap();
    let mut client = PlainClient::connect_and_hello(&mut edge);

    // Part 1: capped by `max_outcomes = 3` across 12 queued replies.
    let first_batch = 12u64;
    let mut wire = Vec::new();
    for id in 1..=first_batch {
        push_fill(&mut wire, id, "o", 100);
    }
    client.send(&wire);
    let stop = Instant::now() + DEADLINE;
    while app.applied.load(Ordering::Acquire) < first_batch {
        assert!(Instant::now() < stop, "timed out submitting first batch");
        edge.take_in(true, Some(Duration::from_millis(5)), None)
            .unwrap();
    }
    wait_applied(&app.applied, first_batch);

    let count_budget = HandOutBudget {
        max_outcomes: 3,
        ..HandOutBudget::default()
    };
    let mut delivered = 0usize;
    let mut nonempty_turns = 0usize;
    let mut saw_more = false;
    while delivered < first_batch as usize {
        assert!(
            Instant::now() < stop,
            "timed out draining outcomes by count"
        );
        let report = edge.hand_out(Some(count_budget));
        assert!(
            report.outcomes_delivered <= 3,
            "delivered {} > 3",
            report.outcomes_delivered
        );
        if report.outcomes_delivered > 0 {
            nonempty_turns += 1;
            delivered += report.outcomes_delivered;
            if delivered < first_batch as usize {
                assert!(report.has_more);
                saw_more = true;
            }
        } else {
            thread::sleep(Duration::from_millis(1));
        }
        client.drain();
    }
    assert!(nonempty_turns >= 4);
    assert!(saw_more);
    while client.replies.len() < first_batch as usize {
        assert!(Instant::now() < stop, "timed out reading first batch");
        let _ = edge.hand_out(Some(count_budget));
        client.drain();
        thread::sleep(Duration::from_millis(1));
    }

    // Part 2: capped by `max_encoded_bytes = 2_500` across 6 replies of 1_000 B each
    // (defers the 3rd reply in-place and hands it out on the next turn without loss).
    let second_batch = 6u64;
    let mut wire2 = Vec::new();
    for i in 1..=second_batch {
        push_fill(&mut wire2, first_batch + i, "b", 1_000);
    }
    client.send(&wire2);
    let total_cmds = first_batch + second_batch;
    while app.applied.load(Ordering::Acquire) < total_cmds {
        assert!(Instant::now() < stop, "timed out submitting second batch");
        edge.take_in(true, Some(Duration::from_millis(5)), None)
            .unwrap();
    }
    wait_applied(&app.applied, total_cmds);

    let byte_budget = HandOutBudget {
        max_outcomes: 64,
        max_encoded_bytes: 2_500,
        ..HandOutBudget::default()
    };
    let mut delivered2 = 0usize;
    let mut byte_turns = 0usize;
    while delivered2 < second_batch as usize {
        assert!(
            Instant::now() < stop,
            "timed out draining outcomes by bytes"
        );
        let report = edge.hand_out(Some(byte_budget));
        assert!(
            report.encoded_bytes <= 2_500,
            "encoded {} > 2500",
            report.encoded_bytes
        );
        assert!(report.outcomes_delivered <= 2);
        if report.outcomes_delivered > 0 {
            byte_turns += 1;
            delivered2 += report.outcomes_delivered;
        } else {
            thread::sleep(Duration::from_millis(1));
        }
        client.drain();
    }
    assert!(byte_turns >= 3);
    while client.replies.len() < total_cmds as usize {
        assert!(Instant::now() < stop, "timed out reading second batch");
        let _ = edge.hand_out(Some(byte_budget));
        client.drain();
        thread::sleep(Duration::from_millis(1));
    }
    for id in 1..=total_cmds {
        let (got_id, reply) = &client.replies[(id - 1) as usize];
        assert_eq!(*got_id, id);
        let want_len = if id <= first_batch { 100 } else { 1_000 };
        match reply {
            Reply::Accepted { body, .. } => assert_eq!(body.len(), want_len),
            other => panic!("unexpected reply for {id}: {other:?}"),
        }
    }

    edge.shutdown();
    runtime.shutdown();
}

#[test]
fn tls_plaintext_allowance_bounds_bytes_handed_to_link_per_turn() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let tls_cfg =
        zr_transport::server_config(vec![cert.der().clone()], key_der, &[zr_wire::ALPN], false)
            .unwrap();

    let app = Filler::default();
    let runtime = Runtime::builder(app.clone())
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Https,
        local(),
        Some(tls_cfg),
        ServerConfig::default(),
    )
    .unwrap();
    let addr = edge.addr();

    let reply_len: u32 = 128 * 1024;
    let (hello_tx, hello_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let client_thread = thread::spawn(move || {
        let client_cfg = zr_transport::insecure_client_config(&[zr_wire::ALPN]);
        let name = ServerName::try_from("localhost").unwrap();
        let conn = ClientConnection::new(client_cfg, name).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(DEADLINE)).unwrap();
        tcp.set_write_timeout(Some(DEADLINE)).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(&hello_bytes()).unwrap();
        tls.flush().unwrap();

        let mut dec = decoder();
        let mut chunk = [0u8; 16 * 1024];
        let mut saw_hello = false;
        while !saw_hello {
            let n = tls.read(&mut chunk).unwrap();
            assert!(n > 0, "server closed before hello");
            let mut input = &chunk[..n];
            while let Some(got) = dec.decode(&mut input).unwrap() {
                if got.kind == frame::HELLO {
                    saw_hello = true;
                }
            }
        }
        hello_tx.send(()).unwrap();

        let mut req = Vec::new();
        push_fill(&mut req, 1, "tls-key", reply_len);
        tls.write_all(&req).unwrap();
        tls.flush().unwrap();

        loop {
            let n = tls.read(&mut chunk).unwrap();
            assert!(n > 0, "server closed before TLS reply completed");
            let mut input = &chunk[..n];
            while let Some(got) = dec.decode(&mut input).unwrap() {
                if let ClientEvent::Outbound(out) = ClientEvent::parse(got).unwrap() {
                    done_tx.send(out).unwrap();
                    return;
                }
            }
        }
    });

    // Complete TLS 1.3 handshake and native hello with unbounded turns.
    let stop = Instant::now() + DEADLINE;
    while hello_rx.try_recv().is_err() {
        assert!(Instant::now() < stop, "timed out during TLS handshake");
        edge.turn(Some(Duration::from_millis(5)), None).unwrap();
    }

    // Take in the single command that requests a 128 KiB reply (well below
    // rustls's 256 KiB send buffer cap, so without charging plaintext before
    // encryption the link would encrypt the entire reply in one turn).
    while app.applied.load(Ordering::Acquire) < 1 {
        assert!(Instant::now() < stop, "timed out reading TLS request");
        edge.take_in(true, Some(Duration::from_millis(5)), None)
            .unwrap();
    }
    wait_applied(&app.applied, 1);

    let plaintext_cap = 16 * 1024;
    let hand_out_budget = HandOutBudget {
        max_write_bytes: plaintext_cap,
        max_flush_bytes: 32 * 1024,
        ..HandOutBudget::default()
    };
    let take_in_budget = TakeInBudget {
        max_write_bytes: plaintext_cap,
        max_flush_bytes: 32 * 1024,
        ..TakeInBudget::default()
    };
    let mut write_turns = 0usize;
    let mut total_plaintext = 0usize;
    let mut saw_oversize_alone = false;
    let out = loop {
        if let Ok(out) = done_rx.try_recv() {
            break out;
        }
        assert!(
            Instant::now() < stop,
            "timed out draining budgeted TLS reply"
        );
        let report = edge.hand_out(Some(hand_out_budget));
        assert!(
            report.plaintext_written <= plaintext_cap,
            "TLS plaintext {} exceeded allowance {plaintext_cap}",
            report.plaintext_written
        );
        if report.plaintext_written > 0 {
            write_turns += 1;
            total_plaintext += report.plaintext_written;
        }
        saw_oversize_alone |= report.oversize_taken_alone;
        if let Ok(out) = done_rx.try_recv() {
            break out;
        }
        if !report.has_more {
            // Only needed if loopback momentarily returned WouldBlock while client reads.
            let ti = edge
                .take_in(true, Some(Duration::from_millis(5)), Some(take_in_budget))
                .unwrap();
            assert!(
                ti.plaintext_written <= plaintext_cap,
                "take_in TLS plaintext {} exceeded allowance {plaintext_cap}",
                ti.plaintext_written
            );
            if ti.plaintext_written > 0 {
                write_turns += 1;
                total_plaintext += ti.plaintext_written;
            }
        }
    };
    assert_eq!(out.request, 1);
    match out.reply {
        Reply::Accepted { body, .. } => {
            assert_eq!(body.len(), reply_len as usize);
            assert!(body.iter().all(|&b| b == b'r'));
        }
        other => panic!("expected Accepted over TLS, got {other:?}"),
    }
    assert!(
        saw_oversize_alone,
        "128 KiB reply exceeds 64 KiB TURN_BYTES"
    );
    assert!(
        write_turns >= 8,
        "expected 128 KiB reply split across >= 8 16 KiB TLS plaintext turns, got {write_turns}"
    );
    assert!(total_plaintext >= reply_len as usize);

    client_thread.join().unwrap();
    edge.shutdown();
    runtime.shutdown();
}

#[test]
fn reply_longer_than_turn_budget_is_taken_alone_and_past_hard_bound_is_capped() {
    assert_eq!(MAX_SINGLE_REPLY_BYTES, zr_wire::frame::DEFAULT_MAX_FRAME);

    let app = Filler::default();
    let runtime = Runtime::builder(app.clone())
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Native,
        local(),
        None,
        ServerConfig::default(),
    )
    .unwrap();
    let mut client = PlainClient::connect_and_hello(&mut edge);

    // Queue: small (200 B), oversize (80_000 B > 64 KiB), small (200 B).
    let oversize = (TURN_BYTES + 14_464) as u32;
    assert_eq!(oversize, 80_000);
    let mut wire = Vec::new();
    push_fill(&mut wire, 1, "a", 200);
    push_fill(&mut wire, 2, "a", oversize);
    push_fill(&mut wire, 3, "a", 200);
    client.send(&wire);

    let stop = Instant::now() + DEADLINE;
    while app.applied.load(Ordering::Acquire) < 3 {
        assert!(Instant::now() < stop, "timed out taking in 3 commands");
        edge.take_in(true, Some(Duration::from_millis(5)), None)
            .unwrap();
    }
    wait_applied(&app.applied, 3);

    let budget = HandOutBudget {
        max_encoded_bytes: TURN_BYTES,
        max_single_reply_bytes: 256 * 1024,
        max_write_bytes: 256 * 1024,
        max_flush_bytes: 256 * 1024,
        ..HandOutBudget::default()
    };
    let mut alone_turns = 0usize;
    let mut delivered = 0usize;
    while delivered < 3 {
        assert!(Instant::now() < stop, "timed out delivering 3 replies");
        let report = edge.hand_out(Some(budget));
        if report.oversize_taken_alone {
            alone_turns += 1;
            assert_eq!(
                report.outcomes_delivered, 1,
                "oversize reply must be taken strictly alone"
            );
            assert_eq!(report.encoded_bytes, oversize as usize + FRAME_HEADER_FLOOR);
            assert_eq!(report.oversize_capped, 0);
        }
        delivered += report.outcomes_delivered;
        client.drain();
        if report.outcomes_delivered == 0 {
            thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(alone_turns, 1);
    while client.replies.len() < 3 {
        assert!(Instant::now() < stop, "timed out reading 3 replies");
        let _ = edge.hand_out(Some(budget));
        client.drain();
        thread::sleep(Duration::from_millis(1));
    }
    for (idx, want_len) in [(0usize, 200usize), (1, oversize as usize), (2, 200)] {
        match &client.replies[idx].1 {
            Reply::Accepted { body, .. } => assert_eq!(body.len(), want_len),
            other => panic!("unexpected reply {idx}: {other:?}"),
        }
    }

    // Now send a command whose reply exceeds `max_single_reply_bytes` and verify
    // it is replaced with a bounded Internal refusal before carrier framing.
    let mut huge = Vec::new();
    push_fill(&mut huge, 4, "a", 200_000);
    client.send(&huge);
    while app.applied.load(Ordering::Acquire) < 4 {
        assert!(Instant::now() < stop, "timed out taking in huge command");
        edge.take_in(true, Some(Duration::from_millis(5)), None)
            .unwrap();
    }
    wait_applied(&app.applied, 4);

    let strict = HandOutBudget {
        max_encoded_bytes: TURN_BYTES,
        max_single_reply_bytes: 100_000,
        ..HandOutBudget::default()
    };
    let mut capped = 0usize;
    while client.replies.len() < 4 {
        assert!(Instant::now() < stop, "timed out reading capped refusal");
        let report = edge.hand_out(Some(strict));
        capped += report.oversize_capped;
        assert!(
            report.plaintext_written < 1024,
            "capped reply must not pass 200 KiB to the link (wrote {})",
            report.plaintext_written
        );
        client.drain();
        if client.replies.len() < 4 {
            thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(capped, 1);
    assert_eq!(client.replies[3].0, 4);
    match &client.replies[3].1 {
        Reply::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Internal),
        other => panic!("expected Internal refusal for capped Accepted, got {other:?}"),
    }

    // Hard cap must still apply when `max_single_reply_bytes < max_encoded_bytes`.
    let mut medium = Vec::new();
    push_fill(&mut medium, 5, "a", 1_000);
    client.send(&medium);
    while app.applied.load(Ordering::Acquire) < 5 {
        assert!(Instant::now() < stop, "timed out taking in medium command");
        edge.take_in(true, Some(Duration::from_millis(5)), None)
            .unwrap();
    }
    wait_applied(&app.applied, 5);

    let hard_below_turn = HandOutBudget {
        max_encoded_bytes: TURN_BYTES,
        max_single_reply_bytes: 500,
        ..HandOutBudget::default()
    };
    let mut hard_capped = 0usize;
    let mut saw_alone = false;
    while client.replies.len() < 5 {
        assert!(
            Instant::now() < stop,
            "timed out reading capped medium reply"
        );
        let report = edge.hand_out(Some(hard_below_turn));
        hard_capped += report.oversize_capped;
        saw_alone |= report.oversize_taken_alone;
        assert!(
            report.plaintext_written < 500,
            "capped reply must stay below hard bound (wrote {})",
            report.plaintext_written
        );
        client.drain();
        if client.replies.len() < 5 {
            thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(hard_capped, 1);
    assert!(
        !saw_alone,
        "reply <= max_encoded_bytes is not turn-oversize"
    );
    assert_eq!(client.replies[4].0, 5);
    match &client.replies[4].1 {
        Reply::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Internal),
        other => panic!("expected Internal refusal when hard cap < turn budget, got {other:?}"),
    }

    edge.shutdown();
    runtime.shutdown();
}

#[test]
fn gateway_closed_counts_connections_and_subscriptions_dropped_in_a_turn() {
    let app = Filler::default();
    let runtime = Runtime::builder(app)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Native,
        local(),
        None,
        ServerConfig::default(),
    )
    .unwrap();

    let mut c1 = PlainClient::connect_and_hello(&mut edge);
    let c2 = PlainClient::connect_and_hello(&mut edge);
    assert_eq!(edge.connections(), 2);
    assert_eq!(edge.gateway_closed(), 0);
    assert_eq!(edge.subscriptions_dropped(), 0);

    // Open two subscriptions on c1 so Gateway::closed drops both on disconnect.
    let mut subs = Vec::new();
    frame::put_message(&mut subs, &Message::subscribe(1, "topic-a"), usize::MAX).unwrap();
    frame::put_message(&mut subs, &Message::subscribe(2, "topic-b"), usize::MAX).unwrap();
    c1.send(&subs);
    let stop = Instant::now() + DEADLINE;
    while c1.replies.len() < 2 {
        assert!(Instant::now() < stop, "timed out subscribing");
        edge.turn(Some(Duration::from_millis(5)), None).unwrap();
        c1.drain();
    }
    for (_, reply) in &c1.replies {
        assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
    }

    // Drop c1 and observe the budgeted turn count one gateway.closed call and
    // two dropped subscriptions.
    drop(c1);
    let mut closed_sum = 0u64;
    let mut subs_sum = 0u64;
    while edge.connections() > 1 {
        assert!(Instant::now() < stop, "timed out dropping c1");
        let report = edge
            .take_in(
                true,
                Some(Duration::from_millis(10)),
                Some(TakeInBudget::default()),
            )
            .unwrap();
        closed_sum += report.gateway_closed;
        subs_sum += report.subscriptions_dropped;
    }
    assert_eq!(closed_sum, 1);
    assert_eq!(subs_sum, 2);
    assert_eq!(edge.gateway_closed(), 1);
    assert_eq!(edge.subscriptions_dropped(), 2);

    // Drop c2 (zero subscriptions) and verify cumulative counts advance by (1, 0).
    drop(c2);
    let mut closed_c2 = 0u64;
    while edge.connections() > 0 {
        assert!(Instant::now() < stop, "timed out dropping c2");
        let report = edge
            .take_in(
                true,
                Some(Duration::from_millis(10)),
                Some(TakeInBudget::default()),
            )
            .unwrap();
        closed_c2 += report.gateway_closed;
        assert_eq!(report.subscriptions_dropped, 0);
    }
    assert_eq!(closed_c2, 1);
    assert_eq!(edge.gateway_closed(), 2);
    assert_eq!(edge.subscriptions_dropped(), 2);

    edge.shutdown();
    runtime.shutdown();
}

#[test]
fn budgeted_connections_advance_in_fifo_round_robin_without_starvation() {
    let app = Filler::default();
    let runtime = Runtime::builder(app.clone())
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Native,
        local(),
        None,
        ServerConfig::default(),
    )
    .unwrap();

    let mut a = PlainClient::connect_and_hello(&mut edge);
    let mut b = PlainClient::connect_and_hello(&mut edge);

    let per_client = 8u64;
    let mut wire_a = Vec::new();
    let mut wire_b = Vec::new();
    for id in 1..=per_client {
        push_fill(&mut wire_a, id, &format!("a-{id:0120}"), 8);
        push_fill(&mut wire_b, id, &format!("b-{id:0120}"), 8);
    }
    a.send(&wire_a);
    b.send(&wire_b);

    let stop = Instant::now() + DEADLINE;
    // Poll until both sockets have delivered their readiness event (brief settle).
    thread::sleep(Duration::from_millis(10));
    while !edge.has_more() {
        assert!(Instant::now() < stop, "timed out waiting for events");
        edge.poll_once(Some(Duration::from_millis(10))).unwrap();
    }
    // Drain any second socket's initial readiness event once if split across polls.
    let _ = edge.poll_once(Some(Duration::ZERO)).unwrap();

    let budget = TakeInBudget {
        max_connections: 1,
        max_read_bytes: 256,
        ..TakeInBudget::default()
    };
    let want_bytes = wire_a.len() + wire_b.len();
    let mut total_read = 0usize;
    while total_read < want_bytes {
        assert!(
            Instant::now() < stop,
            "stalled at {total_read}/{want_bytes}"
        );
        let report = edge.take_in(false, None, Some(budget)).unwrap();
        assert!(report.connections_served <= 1);
        assert!(report.bytes_read <= 256);
        total_read += report.bytes_read;
        if report.bytes_read == 0 && !report.has_more {
            // Only if the second client's TCP segment arrived after our single poll.
            edge.poll_once(Some(Duration::from_millis(10))).unwrap();
        }
    }

    wait_applied(&app.applied, 2 * per_client);
    while a.replies.len() < per_client as usize || b.replies.len() < per_client as usize {
        assert!(Instant::now() < stop, "timed out handing out replies");
        let _ = edge.hand_out(None);
        a.drain();
        b.drain();
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(a.replies.len(), per_client as usize);
    assert_eq!(b.replies.len(), per_client as usize);

    edge.shutdown();
    runtime.shutdown();
}

#[test]
fn writable_connection_behind_read_only_connection_is_not_starved_when_read_budget_is_zero() {
    let app = Filler::default();
    let runtime = Runtime::builder(app.clone())
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Native,
        local(),
        None,
        ServerConfig::default(),
    )
    .unwrap();

    let mut a = PlainClient::connect_and_hello(&mut edge);
    let mut b = PlainClient::connect_and_hello(&mut edge);

    // Stage a 32 KiB outbound reply on `b`, partially written into `b`'s link
    // with zero socket bytes flushed so both `budget_writable` and `!flushed` hold.
    let mut wire_b1 = Vec::new();
    push_fill(&mut wire_b1, 1, "b", 32_000);
    b.send(&wire_b1);
    let stop = Instant::now() + DEADLINE;
    while app.applied.load(Ordering::Acquire) < 1 {
        assert!(Instant::now() < stop, "timed out taking in b1");
        edge.take_in(true, Some(Duration::from_millis(5)), None)
            .unwrap();
    }
    wait_applied(&app.applied, 1);

    let stage = HandOutBudget {
        max_write_bytes: 4_096,
        max_flush_bytes: 0,
        ..HandOutBudget::default()
    };
    loop {
        assert!(Instant::now() < stop, "timed out staging b1 outcome");
        let r = edge.hand_out(Some(stage));
        assert_eq!(r.socket_written, 0);
        if r.outcomes_delivered == 1 {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    // Clear any stale waker event from the completed partition turn.
    let _ = edge.poll_once(Some(Duration::ZERO)).unwrap();

    // Enqueue read-only `a` FIRST on `ready`, then `b` BEHIND `a`.
    let mut wire_a = Vec::new();
    push_fill(&mut wire_a, 1, "alpha", 16);
    a.send(&wire_a);
    while edge.poll_once(Some(Duration::from_millis(5))).unwrap() == 0 {
        assert!(Instant::now() < stop, "timed out waiting for a readability");
    }

    let mut wire_b2 = Vec::new();
    push_fill(&mut wire_b2, 2, "b", 8);
    b.send(&wire_b2);
    while edge.poll_once(Some(Duration::from_millis(5))).unwrap() == 0 {
        assert!(Instant::now() < stop, "timed out waiting for b readability");
    }

    // With `max_read_bytes == 0`, `take_in` must scan past read-only `a` and
    // drain `b`'s 32 KiB reply without reading inbound bytes from either peer.
    let no_read = TakeInBudget {
        max_read_bytes: 0,
        max_write_bytes: TURN_BYTES,
        max_flush_bytes: TURN_BYTES,
        ..TakeInBudget::default()
    };
    while b.replies.is_empty() {
        assert!(Instant::now() < stop, "timed out flushing b behind a");
        let r = edge.take_in(false, None, Some(no_read)).unwrap();
        assert_eq!(r.bytes_read, 0, "zero read budget must not read sockets");
        b.drain();
        if b.replies.is_empty() && r.socket_written == 0 && r.plaintext_written == 0 {
            let _ = edge.poll_once(Some(Duration::from_millis(5))).unwrap();
        }
    }
    match &b.replies[0].1 {
        Reply::Accepted { body, .. } => assert_eq!(body.len(), 32_000),
        other => panic!("unexpected reply for b1: {other:?}"),
    }
    assert_eq!(
        app.applied.load(Ordering::Acquire),
        1,
        "neither a nor b2 may be read while max_read_bytes == 0"
    );

    // Restoring read budget with `max_connections == 1` must serve `a` first,
    // proving untouched read-only connections kept their FIFO front slot.
    let one_conn = TakeInBudget {
        max_connections: 1,
        max_read_bytes: TURN_BYTES,
        ..TakeInBudget::default()
    };
    let first = edge.take_in(false, None, Some(one_conn)).unwrap();
    assert_eq!(first.connections_served, 1);
    assert_eq!(first.bytes_read, wire_a.len());
    wait_applied(&app.applied, 2);
    while a.replies.is_empty() {
        assert!(Instant::now() < stop, "timed out handing out a reply");
        let _ = edge.hand_out(Some(HandOutBudget::default()));
        a.drain();
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(a.replies.len(), 1);
    assert_eq!(b.replies.len(), 1);
    assert_eq!(app.applied.load(Ordering::Acquire), 2);

    edge.shutdown();
    runtime.shutdown();
}

#[test]
fn single_connection_is_served_at_most_once_per_budgeted_turn() {
    let app = Filler::default();
    let runtime = Runtime::builder(app.clone())
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let mut edge = CallableEdge::bind(
        &runtime,
        Protocol::Native,
        local(),
        None,
        ServerConfig::default(),
    )
    .unwrap();

    let mut client = PlainClient::connect_and_hello(&mut edge);
    let count = 20u64;
    let mut wire = Vec::new();
    for id in 1..=count {
        push_fill(&mut wire, id, &format!("k-{id:0140}"), 8);
    }
    client.send(&wire);

    let stop = Instant::now() + DEADLINE;
    while !edge.has_more() {
        assert!(Instant::now() < stop, "timed out waiting for readability");
        let _ = edge.poll_once(Some(Duration::from_millis(5))).unwrap();
    }

    let read_budget = TakeInBudget {
        max_connections: 64,
        max_read_bytes: 512,
        ..TakeInBudget::default()
    };
    let mut total_read = 0usize;
    let mut read_turns = 0usize;
    while total_read < wire.len() {
        assert!(
            Instant::now() < stop,
            "stalled at {total_read}/{}",
            wire.len()
        );
        let calls_before = edge.open_read_calls();
        let r = edge.take_in(false, None, Some(read_budget)).unwrap();
        assert!(
            r.connections_served <= 1,
            "single connection served {} times in one take_in turn",
            r.connections_served
        );
        assert!(
            edge.open_read_calls() - calls_before <= 1,
            "single connection issued more than one read call in one take_in turn"
        );
        assert!(r.bytes_read <= 512);
        if r.bytes_read > 0 {
            read_turns += 1;
        }
        total_read += r.bytes_read;
        if r.bytes_read == 0 && !r.has_more {
            let _ = edge.poll_once(Some(Duration::from_millis(5))).unwrap();
        }
    }
    assert!(read_turns >= 3, "expected multiple turns, got {read_turns}");

    // Queue a 16 KiB reply and verify `hand_out` with `max_connections == 64`
    // likewise drives the single connection at most once per turn.
    let mut big = Vec::new();
    push_fill(&mut big, count + 1, "big", 16_384);
    client.send(&big);
    let want = count + 1;
    while app.applied.load(Ordering::Acquire) < want {
        assert!(Instant::now() < stop, "timed out taking in big command");
        edge.take_in(true, Some(Duration::from_millis(5)), None)
            .unwrap();
    }
    wait_applied(&app.applied, want);

    let write_budget = HandOutBudget {
        max_connections: 64,
        max_write_bytes: 2_048,
        max_flush_bytes: 2_048,
        ..HandOutBudget::default()
    };
    let mut flush_turns = 0usize;
    while client.replies.len() < want as usize {
        assert!(Instant::now() < stop, "timed out draining budgeted replies");
        let r = edge.hand_out(Some(write_budget));
        assert!(
            r.connections_served <= 1,
            "single connection flushed {} times in one hand_out turn",
            r.connections_served
        );
        assert!(r.plaintext_written <= 2_048);
        assert!(r.socket_written <= 2_048);
        if r.socket_written > 0 {
            flush_turns += 1;
        }
        client.drain();
        if r.outcomes_delivered == 0 && r.socket_written == 0 && r.plaintext_written == 0 {
            thread::sleep(Duration::from_millis(1));
        }
    }
    assert!(
        flush_turns >= 4,
        "expected >= 4 flush turns, got {flush_turns}"
    );

    edge.shutdown();
    runtime.shutdown();
}
