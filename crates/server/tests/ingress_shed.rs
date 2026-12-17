//! End-to-end `Server` and `Runtime` ingress overload shedding and priority
//! admission gate tests (`#495`):
//! - configures `ServerBuilder::ingress_cap` (`EdgeIngressShedder`) on a live
//!   `Server` speaking HTTP/1.1, WebSocket (`zr.v3`), and native (`zr1`);
//! - holds `max_depth` concurrent requests in flight on the partition thread and
//!   verifies that excess requests shed immediately:
//!   * HTTP/1.1 receives `503 Service Unavailable` with `Retry-After`,
//!     `Zr-Retry-After-Ms`, and `OVERLOADED_JSON_BODY`,
//!   * an upgraded WebSocket connection submitting a request receives an RFC
//!     6455 Close frame with code `1013` (`Try Again Later`) and reason
//!     `"overloaded"`,
//!   * a native `zr1` client receives `RefusalCode::Overloaded` with
//!     `retry_after_ms` and `OVERLOADED_DETAIL`;
//! - releases the held partition requests and verifies `Server::ingress_stats()`
//!   returns `depth == 0` and subsequent HTTP, WebSocket, and native requests
//!   succeed cleanly;
//! - verifies `Builder::priority_admission_gates` (`with_online_gate`,
//!   `with_background_gate`) and `with_storage_watermark` on a live `Runtime`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_server::{OVERLOADED_DETAIL, OVERLOADED_JSON_BODY, Protocol, Server};
use zr_client::{Client, Reply as ClientReply};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    RefusalCode,
};
use zr_gateway::{Message, Reply as GatewayReply, codec};
use zr_io::{Faults, SimClock, SimDisk};
use zr_runtime::{
    AdmissionClass, DirStorage, IngressCapConfig, IngressGate, ManualDiskUsage, Origin, Outcome,
    PriorityAdmissionConfig, Runtime, RuntimeWatermarkConfig, StorageWatermarkLevel,
};
use zr_web::ws;

const PATIENCE: Duration = Duration::from_secs(15);

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[derive(Default)]
struct HoldGate {
    state: Mutex<(usize, bool)>,
    cv: Condvar,
}

impl HoldGate {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn enter_and_wait(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.0 += 1;
        self.cv.notify_all();
        while !guard.1 {
            guard = self.cv.wait(guard).unwrap_or_else(|p| p.into_inner());
        }
    }

    fn wait_entered(&self, target: usize) {
        let deadline = Instant::now() + PATIENCE;
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while guard.0 < target {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for {target} held requests"
            );
            let (g, _) = self
                .cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(|p| p.into_inner());
            guard = g;
        }
    }

    fn release_all(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.1 = true;
        self.cv.notify_all();
    }
}

#[derive(Clone)]
struct BlockingApp {
    hold: Arc<HoldGate>,
    /// How long each command takes to decide: a fixed service time for the
    /// saturation test (`#218`), zero elsewhere.
    service: Duration,
}

impl App for BlockingApp {
    type Command = (bool, u64);
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = String;
    type State = BTreeMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        BTreeMap::new()
    }

    fn decide(
        &self,
        state: &Self::State,
        &(should_hold, add): &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        if should_hold {
            self.hold.enter_and_wait();
        }
        if !self.service.is_zero() {
            thread::sleep(self.service);
        }
        let cur = state.get(ctx.key).copied().unwrap_or(0);
        facts.push(add);
        Ok(cur + add)
    }

    fn apply(&self, state: &mut Self::State, &add: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        *state.entry(ctx.key.to_vec()).or_insert(0) += add;
    }

    fn query(&self, state: &Self::State, (): &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer {
        state.get(ctx.key).copied().unwrap_or(0)
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Self::Command, CodecError> {
        let n: u64 = std::str::from_utf8(payload)
            .map_err(|_| CodecError::new("utf8"))?
            .trim()
            .parse()
            .map_err(|_| CodecError::new("u64"))?;
        match name {
            "hold" => Ok((true, n)),
            "add" => Ok((false, n)),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn decode_query(&self, name: &str, _payload: &[u8]) -> Result<Self::Query, CodecError> {
        match name {
            "get" => Ok(()),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        let arr: [u8; 8] = bytes.try_into().map_err(|_| CodecError::new("fact len"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn encode_reply(&self, reply: &Self::Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(reply.to_string().as_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        let n: u64 = std::str::from_utf8(bytes)
            .map_err(|_| CodecError::new("reply utf8"))?
            .parse()
            .map_err(|_| CodecError::new("reply u64"))?;
        Ok(DecodeOutcome::Value(n))
    }

    fn encode_answer(&self, answer: &Self::Answer, out: &mut Vec<u8>) {
        out.extend_from_slice(answer.to_string().as_bytes());
    }

    fn encode_rejection(&self, rej: &Self::Rejection, out: &mut Vec<u8>) {
        out.extend_from_slice(rej.as_bytes());
    }
}

fn http_post_with_headers(
    addr: SocketAddr,
    target: &str,
    body: &[u8],
) -> (u16, BTreeMap<String, String>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST {target} HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status")
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = Some(val.parse().unwrap());
            }
            headers.insert(key, val);
        }
    }
    let mut resp_bytes = Vec::new();
    if let Some(n) = content_len {
        resp_bytes.resize(n, 0);
        reader.read_exact(&mut resp_bytes).unwrap();
    } else {
        reader.read_to_end(&mut resp_bytes).unwrap();
    }
    (status, headers, String::from_utf8(resp_bytes).unwrap())
}

struct PlainWsClient {
    reader: BufReader<TcpStream>,
    decoder: ws::Decoder,
}

impl PlainWsClient {
    fn connect(addr: SocketAddr) -> Self {
        let mut tcp = TcpStream::connect(addr).expect("connect ws");
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.write_all(
            b"GET /ws HTTP/1.1\r\n\
              Host: localhost\r\n\
              Origin: http://localhost\r\n\
              Upgrade: websocket\r\n\
              Connection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Protocol: zr.v3\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .unwrap();
        tcp.flush().unwrap();

        let mut reader = BufReader::new(tcp);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        assert!(
            status_line.starts_with("HTTP/1.1 101 "),
            "expected 101 Switching Protocols, got {status_line:?}"
        );
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        Self {
            reader,
            decoder: ws::Decoder::client(1 << 20),
        }
    }

    fn send(&mut self, msg: &Message) {
        let mut payload = Vec::new();
        codec::encode_message(msg, &mut payload);
        let mut frame = Vec::new();
        ws::encode_message(&mut frame, &payload, true, Some([0x11, 0x22, 0x33, 0x44]));
        self.reader.get_mut().write_all(&frame).unwrap();
        self.reader.get_mut().flush().unwrap();
    }

    fn next_event(&mut self) -> ws::WsEvent {
        loop {
            let buf = self.reader.fill_buf().expect("fill_buf ws");
            assert!(!buf.is_empty(), "unexpected EOF on WebSocket");
            let mut slice = buf;
            let ev = self.decoder.decode(&mut slice).expect("decode ws frame");
            let used = buf.len() - slice.len();
            self.reader.consume(used);
            if let Some(ev) = ev {
                return ev;
            }
        }
    }
}

#[test]
fn server_ingress_cap_sheds_http_503_ws_1013_and_native_overloaded_then_recovers() {
    let hold = HoldGate::new();
    let runtime = Runtime::builder(BlockingApp {
        hold: Arc::clone(&hold),
        service: Duration::ZERO,
    })
    .partitions(2)
    .memory()
    .start()
    .expect("start runtime");

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 2;
        })
        .ingress_cap(IngressCapConfig::new(2, 1250))
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
        .start()
        .expect("start server with ingress_cap");

    assert!(server.ingress_shedder().is_some());
    let http_addr = server.addr(Protocol::Http).expect("http addr");
    let native_addr = server.addr(Protocol::Native).expect("native addr");

    // Open an upgraded WebSocket and a native client before saturating the cap.
    let mut ws_client = PlainWsClient::connect(http_addr);
    let mut native_client = Client::connect(native_addr).expect("connect native");

    // Occupy both `max_depth = 2` permits on the two partitions.
    let t1 = thread::spawn(move || http_post_with_headers(http_addr, "/c/hold?key=k-part-a", b"5"));
    let t2 = thread::spawn(move || http_post_with_headers(http_addr, "/c/hold?key=k-part-b", b"7"));

    wait_for("ingress depth reaches max_depth = 2", || {
        server.ingress_stats().is_some_and(|st| st.depth == 2)
    });

    // 1. HTTP/1.1 request at max_depth sheds with 503 + Retry-After: 2 + Zr-Retry-After-Ms: 1250.
    let (status, headers, body) = http_post_with_headers(http_addr, "/c/add?key=k-shed", b"1");
    assert_eq!(status, 503, "expected HTTP 503 at max_depth, got {body}");
    assert_eq!(headers.get("retry-after").map(String::as_str), Some("2"));
    assert_eq!(
        headers.get("zr-retry-after-ms").map(String::as_str),
        Some("1250")
    );
    assert_eq!(body, OVERLOADED_JSON_BODY);

    // 2. Already-upgraded WebSocket submitting a request at max_depth closes with 1013 Try Again Later.
    ws_client.send(&Message::command(1, "add", "k-ws-shed", "1"));
    match ws_client.next_event() {
        ws::WsEvent::Close { code, reason } => {
            assert_eq!(code, Some(ws::close::TRY_AGAIN_LATER));
            assert_eq!(reason, "overloaded");
        }
        other => panic!("expected RFC 6455 1013 Close on overloaded WebSocket, got {other:?}"),
    }

    // 3. Native zr1 request at max_depth sheds with RefusalCode::Overloaded + retry_after_ms.
    match native_client
        .command("add", "k-native-shed", "1")
        .expect("native command under cap saturation")
    {
        ClientReply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Overloaded);
            assert_eq!(refusal.retry_after_ms, 1250);
            assert_eq!(refusal.detail, OVERLOADED_DETAIL);
        }
        other => panic!("expected Overloaded refusal on native client, got {other:?}"),
    }

    let saturated_stats = server.ingress_stats().expect("ingress_stats");
    assert_eq!(saturated_stats.depth, 2);
    assert_eq!(saturated_stats.cap, 2);
    assert_eq!(saturated_stats.high_water, 2);
    assert!(
        saturated_stats.shed_total >= 3,
        "expected >= 3 shed events, got {saturated_stats:?}"
    );

    // Release the held commands and verify permits drain cleanly back to depth 0.
    hold.release_all();
    let (s1, _, b1) = t1.join().expect("join t1");
    let (s2, _, b2) = t2.join().expect("join t2");
    assert_eq!((s1, b1.as_str()), (200, "5"));
    assert_eq!((s2, b2.as_str()), (200, "7"));

    wait_for("ingress depth drains back to 0", || {
        server.ingress_stats().is_some_and(|st| st.depth == 0)
    });

    // Post-overload requests across HTTP, WebSocket, and native zr1 succeed cleanly.
    let (s_ok, _, b_ok) = http_post_with_headers(http_addr, "/c/add?key=k-part-a", b"10");
    assert_eq!((s_ok, b_ok.as_str()), (200, "15"));

    let mut ws_recovered = PlainWsClient::connect(http_addr);
    ws_recovered.send(&Message::query(1, "get", "k-part-a", ""));
    match ws_recovered.next_event() {
        ws::WsEvent::Message { data, binary: true } => {
            let out = codec::decode_outbound(&data).expect("decode ws reply");
            assert_eq!(out.request, 1);
            match out.reply {
                GatewayReply::Answer { body, .. } => {
                    assert_eq!(body.as_ref(), b"15");
                }
                other => panic!("expected Answer on recovered WebSocket, got {other:?}"),
            }
        }
        other => panic!("expected binary reply on recovered WebSocket, got {other:?}"),
    }

    match native_client
        .command("add", "k-part-b", "3")
        .expect("recovered native command")
    {
        ClientReply::Accepted { body, .. } => assert_eq!(body.as_ref(), b"10"),
        other => panic!("expected Accepted on recovered native client, got {other:?}"),
    }

    let final_stats = server.ingress_stats().expect("final ingress_stats");
    assert_eq!(final_stats.depth, 0);
    assert_eq!(final_stats.admitted_total, final_stats.completed_total);
    assert!(final_stats.admitted_total >= 5);

    drop(native_client);
    drop(server);
    runtime.shutdown();
}

#[test]
fn runtime_priority_admission_gates_and_storage_watermark_shed_and_recover() {
    const TOTAL_BYTES: u64 = 10_000_000;
    let hold = HoldGate::new();
    let disk = SimDisk::new(0x0495_0001, SimClock::new(1_700_000_000_000_000_000));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let usage = Arc::new(ManualDiskUsage::new(TOTAL_BYTES, 1_000_000));
    let online_gate = IngressGate::shared(IngressCapConfig::new(8, 100));
    let bg_gate = IngressGate::shared(IngressCapConfig::new(1, 350));

    let runtime = Runtime::builder(BlockingApp {
        hold: Arc::clone(&hold),
        service: Duration::ZERO,
    })
    .partitions(1)
    .priority_admission(PriorityAdmissionConfig {
        background_ceiling_pct: 30,
        tick_budget: 16,
        max_online_queue: 32,
        max_background_queue: 32,
        strict_cap: true,
    })
    .priority_admission_gates(Some(Arc::clone(&online_gate)), Some(Arc::clone(&bg_gate)))
    .disk_usage_source(Arc::clone(&usage) as Arc<dyn zr_runtime::DiskUsageSource>)
    .storage_watermark(
        RuntimeWatermarkConfig::new()
            .with_total_bytes(TOTAL_BYTES)
            .with_poll_interval(Duration::from_millis(10)),
    )
    .storage(DirStorage::new(disk.dir("node")))
    .start()
    .expect("start runtime with priority_admission_gates + storage_watermark");
    let handle = runtime.handle();

    // Hold the partition thread busy on 1 online write while submitting 2 background writes
    // against `bg_gate` (`max_depth = 1`) so the second background write is shed by `bg_gate`
    // while another online write is admitted by `online_gate`!
    let held_call = handle.command_from(Origin::new("k-hold", "user", "live"), None, (true, 1));
    hold.wait_entered(1);

    let bg_1 = handle.command_from(
        Origin::new("k-bg-1", "sync", "acme").with_admission(AdmissionClass::BackgroundCatchUp),
        None,
        (false, 2),
    );
    let bg_2 = handle.command_from(
        Origin::new("k-bg-2", "sync", "acme").with_admission(AdmissionClass::BackgroundCatchUp),
        None,
        (false, 3),
    );
    let online_2 = handle.command_from(Origin::new("k-online-2", "user", "live"), None, (false, 4));

    hold.release_all();
    assert!(matches!(
        held_call.wait(),
        Outcome::Accepted { reply: 1, .. }
    ));
    assert!(matches!(
        online_2.wait(),
        Outcome::Accepted { reply: 4, .. }
    ));

    let bg_outcomes = [bg_1.wait(), bg_2.wait()];
    let bg_shed_count = bg_outcomes
        .iter()
        .filter(|o| matches!(o, Outcome::Refused(r) if r.code == RefusalCode::Overloaded))
        .count();
    assert_eq!(bg_gate.stats().admitted_total, 1);
    assert_eq!(bg_gate.stats().shed_total, 1);
    assert_eq!(bg_shed_count, 1);
    assert!(
        online_gate.stats().admitted_total >= 1,
        "priority_admission_gates must admit through online_gate"
    );

    // Drive storage watermark >= 90% and verify client writes shed while queries stay open!
    usage.set_used(9_400_000);
    wait_for("watermark enters Shed", || {
        runtime
            .health()
            .storage_watermark
            .is_some_and(|wm| wm.level == StorageWatermarkLevel::Shed)
    });
    match handle
        .command_from(Origin::new("k-shed-wm", "user", "live"), None, (false, 9))
        .wait()
    {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Overloaded),
        other => panic!("expected Overloaded under storage watermark Shed, got {other:?}"),
    }
    assert!(matches!(
        handle.query("k-online-2", ()).wait(),
        Outcome::Answer { answer: 4, .. }
    ));

    drop(handle);
    runtime.shutdown();
}

/// `#218`: a live `Server` with `ingress_cap` driven at five times what its
/// one partition can serve keeps its queue at the cap, refuses the excess at
/// once with `Overloaded` and the configured retry hint, answers everything
/// it admits, and keeps the latency of what it admits bounded by the queue
/// it holds rather than by the offered load.
#[test]
fn server_at_five_times_saturation_bounds_queue_depth_latency_and_sheds_the_rest() {
    const CAP: usize = 8;
    const RETRY_MS: u32 = 40;
    const SERVICE: Duration = Duration::from_millis(2);
    // Five closed-loop clients for every place in the queue: five times the
    // concurrency the cap admits.
    const CLIENTS: usize = 5 * CAP;
    const RUN: Duration = Duration::from_secs(2);

    let runtime = Runtime::builder(BlockingApp {
        hold: HoldGate::new(),
        service: SERVICE,
    })
    .partitions(1)
    .memory()
    .start()
    .expect("start runtime");
    let server = Server::builder(&runtime)
        .configure(|c| c.edges = 2)
        .ingress_cap(IngressCapConfig::new(CAP, RETRY_MS))
        .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
        .start()
        .expect("start server");
    let addr = server.addr(Protocol::Native).expect("native addr");

    #[derive(Default)]
    struct Seen {
        accepted: u64,
        refused: u64,
        latencies: Vec<Duration>,
        wrong: Vec<String>,
    }
    let stop_at = Instant::now() + RUN;
    let workers: Vec<_> = (0..CLIENTS)
        .map(|i| {
            thread::spawn(move || {
                let mut seen = Seen::default();
                let mut client = Client::connect(addr).expect("connect native");
                let key = format!("k-{i}");
                while Instant::now() < stop_at {
                    let began = Instant::now();
                    match client.command("add", key.clone(), "1") {
                        Ok(ClientReply::Accepted { .. }) => {
                            seen.accepted += 1;
                            seen.latencies.push(began.elapsed());
                        }
                        Ok(ClientReply::Refused(refusal)) => {
                            if refusal.code != RefusalCode::Overloaded
                                || refusal.retry_after_ms != RETRY_MS
                                || refusal.detail != OVERLOADED_DETAIL
                            {
                                seen.wrong.push(format!("{refusal:?}"));
                            }
                            seen.refused += 1;
                            // A well-behaved client backs off a little.
                            thread::sleep(Duration::from_millis(1));
                        }
                        other => seen.wrong.push(format!("{other:?}")),
                    }
                }
                seen
            })
        })
        .collect();
    let mut all = Seen::default();
    for w in workers {
        let seen = w.join().expect("client thread");
        all.accepted += seen.accepted;
        all.refused += seen.refused;
        all.latencies.extend(seen.latencies);
        all.wrong.extend(seen.wrong);
    }

    assert!(all.wrong.is_empty(), "unexpected outcomes: {:?}", all.wrong);
    assert!(all.accepted > 0, "nothing was admitted");
    assert!(
        all.refused > 0,
        "five times the cap's concurrency must be shed in part"
    );

    wait_for("ingress depth drains back to 0", || {
        server.ingress_stats().is_some_and(|st| st.depth == 0)
    });
    let stats = server.ingress_stats().expect("ingress_stats");
    // The queue never held more than the cap, however much was offered.
    assert!(stats.high_water <= CAP, "{stats:?}");
    assert_eq!(stats.cap, CAP);
    // Every admitted request finished, and every request was either
    // admitted or shed: none waited without a bound.
    assert_eq!(stats.admitted_total, stats.completed_total, "{stats:?}");
    assert_eq!(stats.admitted_total, all.accepted, "{stats:?}");
    assert_eq!(stats.shed_total, all.refused, "{stats:?}");

    // What was admitted waited behind at most the cap's worth of service:
    // `CAP * SERVICE` = 16 ms of queue. The bound is wide for a busy shared
    // host and an unoptimised build, yet far below what an unbounded queue
    // fed 5x would reach over the run.
    all.latencies.sort_unstable();
    let p99 = all.latencies[(all.latencies.len() * 99 / 100).min(all.latencies.len() - 1)];
    assert!(
        p99 <= Duration::from_millis(500),
        "p99 of admitted requests was {p99:?} with a {CAP}-deep cap"
    );

    drop(server);
    runtime.shutdown();
}
