//! Heartbeat latency behind full-rate snapshot transfers and per-peer queue
//! byte/message bounds for [`TcpLinks`].
//!
//! Verifies:
//! 1. Each peer's outbound traffic classes enforce their byte and message bounds
//!    (`CONTROL_MAX_BYTES = 8 MiB`, `BULK_MAX_BYTES = 32 MiB`,
//!    `MAX_NON_PROTOCOL_MSGS = 2,048`, and `LinkConfig::queue` for protocol)
//!    with immediate non-blocking refusal and exact `LinkStats::dropped`
//!    accounting, while keeping protocol frames isolated and delivering them
//!    ahead of a saturated 32 MiB bulk backlog.
//! 2. Under a continuous full-rate 1 MiB snapshot-chunk (`InstallSnap`) flood
//!    over loopback TCP — tested with both `direct_send = true` (default) and
//!    `direct_send = false` (pure 3-class scheduler) — protocol heartbeat
//!    (`Commit`) p99 latency stays strictly within its stated bound with zero
//!    protocol drops.

#![forbid(unsafe_code)]

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Inbound, LinkConfig, LinkSecurity, LinkStream, PeerLinks, RdmaConfig, RdmaMode, TcpLinks,
    message_class_for_tag,
};
use zr_cluster::{Body, MarkedHeader, Message, Versions};
use zr_core::Lsn;
use zr_wal::batch::BatchHeader;

const CLUSTER_ID: u64 = 0x156b_01c0;
const AT: u16 = Versions::RELEASED.highest();
const PATIENCE: Duration = Duration::from_secs(20);

const CLASS_PROTOCOL: u8 = 0;
const CLASS_CONTROL: u8 = 1;
const CLASS_BULK: u8 = 2;

const CONTROL_MAX_BYTES: usize = 8 * 1024 * 1024;
const BULK_MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_NON_PROTOCOL_MSGS: usize = 2_048;

/// 1 MiB snapshot chunk payload (matches `ReplicaConfig::snapshot_chunk`).
const SNAP_CHUNK_BYTES: usize = 1024 * 1024;

/// Stated median and p99 bounds for protocol heartbeats behind a full-rate
/// 1 MiB snapshot transfer over loopback TCP.
///
/// Grounded in `ReplicaConfig`'s default timings (`heartbeat = 50 ms`,
/// `election_timeout = 500 ms`):
/// - `p50 <= 25 ms` (half a heartbeat period; fails immediately if protocol
///   frames queue FIFO behind the 32 MiB bulk backlog).
/// - `p99 <= 250 ms` (half an election timeout; fails immediately on protocol
///   starvation behind bulk while absorbing Linux loopback kernel socket-buffer
///   drain and shared-host scheduler preemption).
const HEARTBEAT_P50_BOUND: Duration = Duration::from_millis(25);
const HEARTBEAT_P99_BOUND: Duration = Duration::from_millis(250);

fn heartbeat_frame(from: u16, round: u64) -> Bytes {
    let mut out = Vec::with_capacity(64);
    Message::new(
        CLUSTER_ID,
        0,
        from,
        1,
        Body::Commit {
            commit: round,
            commit_mem: round,
            head: round,
            round,
        },
    )
    .encode_at(AT, &mut out)
    .expect("encode Commit heartbeat");
    assert_eq!(message_class_for_tag(out[0]), CLASS_PROTOCOL);
    Bytes::from(out)
}

fn bulk_snapshot_frame(from: u16, partition: u32, offset: u64, chunk_len: usize) -> Bytes {
    let payload = vec![0x5a; chunk_len];
    let crc = zr_base::crc32c(&payload);
    let mut out = Vec::with_capacity(chunk_len + 96);
    Message::new(
        CLUSTER_ID,
        partition,
        from,
        1,
        Body::InstallSnap {
            snap_lsn: 1_000,
            total_len: 1 << 30,
            base: 1_000,
            base_hash: 0x1234_5678,
            offset,
            crc,
            chunk: Bytes::from(payload),
        },
    )
    .encode_at(AT, &mut out)
    .expect("encode InstallSnap bulk frame");
    assert_eq!(message_class_for_tag(out[0]), CLASS_BULK);
    Bytes::from(out)
}

fn control_headers_frame(from: u16, header_count: usize) -> Bytes {
    let headers: Vec<MarkedHeader> = (0..header_count)
        .map(|i| {
            MarkedHeader::plain(BatchHeader {
                first: Lsn(i as u64 + 1),
                count: 1,
                view: 1,
                parent: i as u64,
                body_len: 64,
                body_crc: 0,
            })
        })
        .collect();
    let mut out = Vec::with_capacity(header_count * 40 + 128);
    Message::new(
        CLUSTER_ID,
        0,
        from,
        1,
        Body::Headers {
            normal: true,
            log_view: 1,
            head: header_count as u64,
            head_hash: 1,
            after: 0,
            after_hash: 0,
            base: 0,
            base_hash: 0,
            headers,
        },
    )
    .encode_at(AT, &mut out)
    .expect("encode Headers control frame");
    assert_eq!(message_class_for_tag(out[0]), CLASS_CONTROL);
    Bytes::from(out)
}

fn small_control_frame(from: u16, offset: u64) -> Bytes {
    let mut out = Vec::with_capacity(64);
    Message::new(
        CLUSTER_ID,
        0,
        from,
        1,
        Body::SnapRequest {
            snap_lsn: 1_000,
            offset,
        },
    )
    .encode_at(AT, &mut out)
    .expect("encode SnapRequest control frame");
    assert_eq!(message_class_for_tag(out[0]), CLASS_CONTROL);
    Bytes::from(out)
}

#[track_caller]
fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

// ---- Deterministic dial-barrier LinkSecurity for exact queue-bound proofs

#[derive(Default)]
struct GateState {
    entered: bool,
    released: bool,
}

#[derive(Default)]
struct DialGate {
    state: Mutex<GateState>,
    changed: Condvar,
}

impl DialGate {
    fn wait_entered(&self) {
        let deadline = Instant::now() + PATIENCE;
        let mut g = self.state.lock().unwrap();
        while !g.entered {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for sender to enter dial");
            g = self.changed.wait_timeout(g, rem).unwrap().0;
        }
    }

    fn release(&self) {
        let mut g = self.state.lock().unwrap();
        g.released = true;
        self.changed.notify_all();
    }
}

struct BarrierSecurity {
    accept_peer: u16,
    gate: Option<Arc<DialGate>>,
}

impl LinkSecurity for BarrierSecurity {
    fn dial(
        &self,
        _to: u16,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<Box<dyn LinkStream>> {
        if let Some(gate) = &self.gate {
            let mut g = gate.state.lock().unwrap();
            g.entered = true;
            gate.changed.notify_all();
            while !g.released {
                if give_up() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "dial barrier timed out",
                    ));
                }
                g = gate
                    .changed
                    .wait_timeout(g, Duration::from_millis(5))
                    .unwrap()
                    .0;
            }
        }
        Ok(Box::new(tcp))
    }

    fn accept(
        &self,
        tcp: TcpStream,
        _give_up: &dyn Fn() -> bool,
    ) -> io::Result<(Box<dyn LinkStream>, u16)> {
        Ok((Box::new(tcp), self.accept_peer))
    }
}

/// Records arrival counts by traffic class and snapshots how many bulk frames
/// arrived before the last expected protocol frame was delivered.
struct OrderCollector {
    expected_protocol: usize,
    protocol: AtomicUsize,
    control: AtomicUsize,
    bulk: AtomicUsize,
    bulk_when_protocol_finished: AtomicUsize,
}

impl OrderCollector {
    fn new(expected_protocol: usize) -> Arc<OrderCollector> {
        Arc::new(OrderCollector {
            expected_protocol,
            protocol: AtomicUsize::new(0),
            control: AtomicUsize::new(0),
            bulk: AtomicUsize::new(0),
            bulk_when_protocol_finished: AtomicUsize::new(usize::MAX),
        })
    }
}

impl Inbound for OrderCollector {
    fn deliver(&self, _version: u16, message: Bytes) {
        let class = message
            .first()
            .copied()
            .map_or(CLASS_PROTOCOL, message_class_for_tag);
        match class {
            CLASS_PROTOCOL => {
                let n = self.protocol.fetch_add(1, Ordering::AcqRel) + 1;
                if n == self.expected_protocol {
                    let seen_bulk = self.bulk.load(Ordering::Acquire);
                    self.bulk_when_protocol_finished
                        .store(seen_bulk, Ordering::Release);
                }
            }
            CLASS_CONTROL => {
                self.control.fetch_add(1, Ordering::AcqRel);
            }
            CLASS_BULK => {
                self.bulk.fetch_add(1, Ordering::AcqRel);
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct NoopInbound;

impl Inbound for NoopInbound {
    fn deliver(&self, _version: u16, _message: Bytes) {}
}

/// RAII guard that stops a [`TcpLinks`] instance on drop even when a test
/// assertion unwinds.
struct StopLinksGuard(Arc<TcpLinks>);

impl Drop for StopLinksGuard {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// RAII guard that releases a [`DialGate`] on drop so a panicking test never
/// leaves a sender thread parked inside [`BarrierSecurity::dial`].
struct ReleaseGateGuard(Arc<DialGate>);

impl Drop for ReleaseGateGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// RAII guard that signals and joins the bulk flooder thread on normal
/// completion or assertion panic.
struct FlooderGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FlooderGuard {
    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("bulk flooder exits cleanly");
        }
    }
}

impl Drop for FlooderGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn tcp_config(queue: usize, direct_send: bool) -> LinkConfig {
    LinkConfig {
        queue,
        direct_send,
        keep_alive: Duration::ZERO,
        rdma: RdmaConfig {
            mode: RdmaMode::Off,
            ..RdmaConfig::default()
        },
        ..LinkConfig::default()
    }
}

fn bind_pair_listeners() -> (TcpListener, TcpListener, Vec<SocketAddr>) {
    let l0 = TcpListener::bind("127.0.0.1:0").expect("bind node 0");
    let l1 = TcpListener::bind("127.0.0.1:0").expect("bind node 1");
    let peers = vec![l0.local_addr().unwrap(), l1.local_addr().unwrap()];
    (l0, l1, peers)
}

#[test]
fn peer_queues_enforce_byte_and_message_bounds_and_deliver_protocol_ahead_of_bulk() {
    const PROTO_CAP: usize = 64;

    let (l0, l1, peers) = bind_pair_listeners();
    let gate = Arc::new(DialGate::default());
    let cfg = tcp_config(PROTO_CAP, false);

    let la = Arc::new(
        TcpLinks::new(0, l0, peers.clone(), cfg)
            .unwrap()
            .secured(Arc::new(BarrierSecurity {
                accept_peer: 1,
                gate: Some(gate.clone()),
            })),
    );
    let lb = Arc::new(TcpLinks::new(1, l1, peers, cfg).unwrap().secured(Arc::new(
        BarrierSecurity {
            accept_peer: 0,
            gate: None,
        },
    )));
    // Drop order is reverse of declaration: release gate first, then stop lb, then stop la.
    let _stop_la = StopLinksGuard(la.clone());
    let _stop_lb = StopLinksGuard(lb.clone());
    let _release_gate = ReleaseGateGuard(gate.clone());

    let collector = OrderCollector::new(PROTO_CAP);
    la.start(Arc::new(NoopInbound)).unwrap();
    lb.start(collector.clone()).unwrap();

    // Pre-build all bulk, control, and protocol frames before tripping the dial
    // barrier so the 2 s setup deadline is barely touched while saturating all
    // three traffic classes.
    let bulk_frame = bulk_snapshot_frame(0, 0, 0, SNAP_CHUNK_BYTES);
    let ctrl_frame = control_headers_frame(0, 7_000);
    let proto_frames: Vec<Bytes> = (1..=(PROTO_CAP as u64 + 5))
        .map(|round| heartbeat_frame(0, round))
        .collect();

    // Send 1 protocol heartbeat to wake node 0's sender thread into the dial
    // barrier; the sender thread does not pop from OutQueue until dial returns.
    assert!(la.send(1, AT, proto_frames[0].clone()));
    gate.wait_entered();

    // 1. Saturate CLASS_BULK with 1 MiB snapshot chunks -> capped strictly at BULK_MAX_BYTES (32 MiB).
    let mut accepted_bulk = 0usize;
    let mut accepted_bulk_bytes = 0usize;
    while la.send(1, AT, bulk_frame.clone()) {
        accepted_bulk += 1;
        accepted_bulk_bytes += bulk_frame.len();
        assert!(
            accepted_bulk_bytes <= BULK_MAX_BYTES,
            "bulk queue accepted {accepted_bulk_bytes} bytes past {BULK_MAX_BYTES}"
        );
    }
    assert!(accepted_bulk > 0, "bulk queue accepted zero frames");
    assert!(
        accepted_bulk_bytes + bulk_frame.len() > BULK_MAX_BYTES,
        "bulk queue stopped early at {accepted_bulk_bytes} bytes (frame={})",
        bulk_frame.len()
    );
    let dropped_after_bulk_fill = la.stats().dropped;
    assert_eq!(dropped_after_bulk_fill, 1);
    for _ in 0..10 {
        assert!(
            !la.send(1, AT, bulk_frame.clone()),
            "full bulk queue must reject excess bulk frames"
        );
    }
    assert_eq!(la.stats().dropped, dropped_after_bulk_fill + 10);

    // 2. Saturate CLASS_CONTROL with ~259 KiB Headers frames -> capped strictly at CONTROL_MAX_BYTES (8 MiB).
    let mut accepted_ctrl = 0usize;
    let mut accepted_ctrl_bytes = 0usize;
    while la.send(1, AT, ctrl_frame.clone()) {
        accepted_ctrl += 1;
        accepted_ctrl_bytes += ctrl_frame.len();
        assert!(
            accepted_ctrl_bytes <= CONTROL_MAX_BYTES,
            "control queue accepted {accepted_ctrl_bytes} bytes past {CONTROL_MAX_BYTES}"
        );
    }
    assert!(accepted_ctrl > 0, "control queue accepted zero frames");
    assert!(
        accepted_ctrl_bytes + ctrl_frame.len() > CONTROL_MAX_BYTES,
        "control queue stopped early at {accepted_ctrl_bytes} bytes (frame={})",
        ctrl_frame.len()
    );
    let dropped_after_ctrl_fill = la.stats().dropped;
    for _ in 0..10 {
        assert!(
            !la.send(1, AT, ctrl_frame.clone()),
            "full control queue must reject excess control frames"
        );
    }
    assert_eq!(la.stats().dropped, dropped_after_ctrl_fill + 10);

    // 3. Even while bulk (32 MiB) and control (8 MiB) are 100% full, protocol
    //    accepts all remaining slots up to `cfg.queue` and rejects past it.
    for (idx, frame) in proto_frames[1..PROTO_CAP].iter().enumerate() {
        let round = idx + 2;
        assert!(
            la.send(1, AT, frame.clone()),
            "protocol frame {round} must not be blocked by full bulk/control queues"
        );
    }
    let dropped_before_proto_overflow = la.stats().dropped;
    for frame in &proto_frames[PROTO_CAP..] {
        assert!(
            !la.send(1, AT, frame.clone()),
            "full protocol queue must reject past cfg.queue"
        );
    }
    assert_eq!(la.stats().dropped, dropped_before_proto_overflow + 5);

    // 4. Release the dial barrier first so no I/O happens while held, then
    //    verify protocol heartbeats overtake the 31+ MiB bulk backlog.
    gate.release();

    println!(
        "bulk_heartbeat [bounds] bulk={accepted_bulk} frames ({accepted_bulk_bytes}/{BULK_MAX_BYTES} B) \
         control={accepted_ctrl} frames ({accepted_ctrl_bytes}/{CONTROL_MAX_BYTES} B) \
         protocol={PROTO_CAP}/{PROTO_CAP} frames"
    );

    wait_for("all protocol heartbeats delivered", || {
        collector.protocol.load(Ordering::Acquire) == PROTO_CAP
    });
    let bulk_before_proto_done = collector
        .bulk_when_protocol_finished
        .load(Ordering::Acquire);
    println!(
        "bulk_heartbeat [priority] all {PROTO_CAP} protocol heartbeats delivered with \
         {bulk_before_proto_done}/{accepted_bulk} queued bulk chunks delivered before them"
    );
    assert!(
        bulk_before_proto_done < accepted_bulk / 2,
        "protocol heartbeats waited behind bulk backlog: {bulk_before_proto_done}/{accepted_bulk} \
         bulk chunks arrived before the last protocol heartbeat"
    );

    wait_for("queued control and bulk frames drained", || {
        collector.control.load(Ordering::Acquire) == accepted_ctrl
            && collector.bulk.load(Ordering::Acquire) == accepted_bulk
    });
}

#[test]
fn bulk_and_control_message_caps_also_bound_small_frames() {
    let (l0, l1, peers) = bind_pair_listeners();
    let gate = Arc::new(DialGate::default());
    let cfg = tcp_config(4_096, false);

    let la = Arc::new(
        TcpLinks::new(0, l0, peers.clone(), cfg)
            .unwrap()
            .secured(Arc::new(BarrierSecurity {
                accept_peer: 1,
                gate: Some(gate.clone()),
            })),
    );
    let lb = Arc::new(TcpLinks::new(1, l1, peers, cfg).unwrap().secured(Arc::new(
        BarrierSecurity {
            accept_peer: 0,
            gate: None,
        },
    )));
    let _stop_la = StopLinksGuard(la.clone());
    let _stop_lb = StopLinksGuard(lb.clone());
    let _release_gate = ReleaseGateGuard(gate.clone());

    la.start(Arc::new(NoopInbound)).unwrap();
    lb.start(Arc::new(NoopInbound)).unwrap();

    let small_bulk = bulk_snapshot_frame(0, 0, 0, 64);
    let small_ctrl = small_control_frame(0, 0);
    let proto1 = heartbeat_frame(0, 1);
    let proto2 = heartbeat_frame(0, 2);

    assert!(la.send(1, AT, proto1));
    gate.wait_entered();

    let mut bulk_ok = 0usize;
    while la.send(1, AT, small_bulk.clone()) {
        bulk_ok += 1;
        assert!(bulk_ok <= MAX_NON_PROTOCOL_MSGS);
    }
    assert_eq!(bulk_ok, MAX_NON_PROTOCOL_MSGS);

    let mut ctrl_ok = 0usize;
    while la.send(1, AT, small_ctrl.clone()) {
        ctrl_ok += 1;
        assert!(ctrl_ok <= MAX_NON_PROTOCOL_MSGS);
    }
    assert_eq!(ctrl_ok, MAX_NON_PROTOCOL_MSGS);

    // Protocol remains open independently of both non-protocol message caps.
    assert!(la.send(1, AT, proto2));

    gate.release();
}

// ---- Live loopback full-rate snapshot flood + heartbeat p99 latency probe

struct LatencyInbound {
    bulk_chunks: AtomicU64,
    bulk_bytes: AtomicU64,
    warmup_seen: AtomicBool,
    latest: Mutex<(u64, Option<Instant>)>,
    arrived: Condvar,
}

impl LatencyInbound {
    fn new() -> Arc<LatencyInbound> {
        Arc::new(LatencyInbound {
            bulk_chunks: AtomicU64::new(0),
            bulk_bytes: AtomicU64::new(0),
            warmup_seen: AtomicBool::new(false),
            latest: Mutex::new((0, None)),
            arrived: Condvar::new(),
        })
    }

    fn wait_round(&self, round: u64) -> Instant {
        let deadline = Instant::now() + PATIENCE;
        let mut guard = self.latest.lock().unwrap();
        while guard.0 < round {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for heartbeat round {round} behind bulk flood (last={})",
                guard.0
            );
            let (next, _) = self.arrived.wait_timeout(guard, remaining).unwrap();
            guard = next;
        }
        guard.1.expect("arrived heartbeat must carry timestamp")
    }
}

impl Inbound for LatencyInbound {
    fn deliver(&self, version: u16, message: Bytes) {
        let now = Instant::now();
        let Some(&tag) = message.first() else {
            return;
        };
        match message_class_for_tag(tag) {
            CLASS_BULK => {
                self.bulk_chunks.fetch_add(1, Ordering::Relaxed);
                self.bulk_bytes
                    .fetch_add(message.len() as u64, Ordering::Relaxed);
            }
            CLASS_PROTOCOL => {
                let Ok(decoded) = Message::decode_at(version, &message) else {
                    return;
                };
                if let Body::Commit { round, .. } = decoded.body {
                    if round == 0 {
                        self.warmup_seen.store(true, Ordering::Release);
                        return;
                    }
                    let mut guard = self.latest.lock().unwrap();
                    if round > guard.0 {
                        *guard = (round, Some(now));
                        self.arrived.notify_one();
                    }
                }
            }
            _ => {}
        }
    }
}

fn percentile_ns(sorted: &[u64], pct: f64) -> u64 {
    assert!(!sorted.is_empty());
    let idx = ((sorted.len() as f64 * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn measure_heartbeat_behind_bulk(direct_send: bool) {
    const HEARTBEATS: usize = 200;
    const PRE_BULK_CHUNKS: u64 = 16;
    const MIN_BULK_CHUNKS_DURING_WINDOW: u64 = 32;

    let (l0, l1, peers) = bind_pair_listeners();
    let cfg = tcp_config(4_096, direct_send);
    let la = Arc::new(TcpLinks::new(0, l0, peers.clone(), cfg).unwrap());
    let lb = Arc::new(TcpLinks::new(1, l1, peers, cfg).unwrap());
    let _stop_la = StopLinksGuard(la.clone());
    let _stop_lb = StopLinksGuard(lb.clone());

    let inbound = LatencyInbound::new();
    la.start(Arc::new(NoopInbound)).unwrap();
    lb.start(inbound.clone()).unwrap();

    // Establish the loopback connection before starting the bulk flood.
    let deadline = Instant::now() + PATIENCE;
    while !inbound.warmup_seen.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "warmup heartbeat never arrived");
        let _ = la.send(1, AT, heartbeat_frame(0, 0));
        std::thread::sleep(Duration::from_millis(10));
    }

    // Pre-build 4 distinct 1 MiB snapshot chunks across partitions 0..4 to
    // saturate bulk throughput without allocating inside the flood loop.
    let chunks: Vec<Bytes> = (0..4u32)
        .map(|p| {
            bulk_snapshot_frame(
                0,
                p,
                u64::from(p) * SNAP_CHUNK_BYTES as u64,
                SNAP_CHUNK_BYTES,
            )
        })
        .collect();

    let hb_frames: Vec<Bytes> = (1..=HEARTBEATS)
        .map(|round| heartbeat_frame(0, round as u64))
        .collect();

    let stop_flood = Arc::new(AtomicBool::new(false));
    let flood_rejected = Arc::new(AtomicU64::new(0));
    let flood_links = la.clone();
    let flood_stop = stop_flood.clone();
    let flood_rej = flood_rejected.clone();
    let mut flooder = FlooderGuard {
        stop: stop_flood,
        handle: Some(std::thread::spawn(move || {
            let mut idx = 0usize;
            while !flood_stop.load(Ordering::Relaxed) {
                let frame = chunks[idx & 3].clone();
                idx = idx.wrapping_add(1);
                if !flood_links.send(1, AT, frame) {
                    flood_rej.fetch_add(1, Ordering::Relaxed);
                    // Bulk queue is already at its 32 MiB brim (~20+ ms of wire
                    // data); pause briefly so we stay 100% saturated without
                    // spinning a CPU core on rejected pushes.
                    std::thread::sleep(Duration::from_micros(500));
                }
            }
        })),
    };

    // Wait until full-rate bulk frames are actively flowing across TCP.
    wait_for("bulk saturation to begin", || {
        inbound.bulk_chunks.load(Ordering::Relaxed) >= PRE_BULK_CHUNKS
    });

    let bulk_chunks_start = inbound.bulk_chunks.load(Ordering::Relaxed);
    let bulk_bytes_start = inbound.bulk_bytes.load(Ordering::Relaxed);
    let window_start = Instant::now();

    // Probe 200 independent protocol heartbeats spaced 2 ms apart (~400+ ms
    // window, spanning >= 8x the 50 ms class-floor threshold) while bulk
    // continuously saturates the link. Waiting for each probe before sending
    // the next prevents a single transient host-scheduler pause from inflating
    // many samples at once while still measuring every heartbeat's full
    // enqueue-to-delivery latency behind the active 32 MiB bulk flood.
    let mut samples = Vec::with_capacity(HEARTBEATS);
    for (idx, frame) in hb_frames.iter().enumerate() {
        let round = (idx + 1) as u64;
        let sent_at = Instant::now();
        assert!(
            la.send(1, AT, frame.clone()),
            "protocol heartbeat {round} was dropped under bulk flood (direct_send={direct_send})"
        );
        let delivered_at = inbound.wait_round(round);
        let ns = u64::try_from(delivered_at.saturating_duration_since(sent_at).as_nanos())
            .unwrap_or(u64::MAX);
        samples.push(ns);
        std::thread::sleep(Duration::from_millis(2));
    }

    let window_elapsed = window_start.elapsed();
    let bulk_chunks_window = inbound
        .bulk_chunks
        .load(Ordering::Relaxed)
        .saturating_sub(bulk_chunks_start);
    let bulk_bytes_window = inbound
        .bulk_bytes
        .load(Ordering::Relaxed)
        .saturating_sub(bulk_bytes_start);

    flooder.stop_and_join();

    assert_eq!(samples.len(), HEARTBEATS);
    samples.sort_unstable();

    let p50 = Duration::from_nanos(percentile_ns(&samples, 0.50));
    let p95 = Duration::from_nanos(percentile_ns(&samples, 0.95));
    let p99 = Duration::from_nanos(percentile_ns(&samples, 0.99));
    let max = Duration::from_nanos(*samples.last().unwrap());
    let bulk_mib = bulk_bytes_window as f64 / (1024.0 * 1024.0);
    let bulk_mib_s = bulk_mib / window_elapsed.as_secs_f64().max(1e-6);
    let rejected = flood_rejected.load(Ordering::Relaxed);
    let stats = la.stats();

    println!(
        "bulk_heartbeat [direct_send={direct_send}] heartbeats={HEARTBEATS} \
         p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms \
         bulk_delivered={bulk_chunks_window} chunks ({bulk_mib:.1} MiB, {bulk_mib_s:.1} MiB/s) \
         bulk_rejected={rejected} link_sent={} link_dropped={}",
        p50.as_secs_f64() * 1e3,
        p95.as_secs_f64() * 1e3,
        p99.as_secs_f64() * 1e3,
        max.as_secs_f64() * 1e3,
        stats.sent,
        stats.dropped,
    );

    assert!(
        bulk_chunks_window >= MIN_BULK_CHUNKS_DURING_WINDOW,
        "expected >= {MIN_BULK_CHUNKS_DURING_WINDOW} MiB of bulk snapshot chunks delivered during \
         heartbeat window, got {bulk_chunks_window} (direct_send={direct_send})"
    );
    assert!(
        p50 <= HEARTBEAT_P50_BOUND,
        "heartbeat p50 latency {p50:?} exceeded bound {HEARTBEAT_P50_BOUND:?} behind full-rate \
         snapshot transfer (direct_send={direct_send}, p95={p95:?}, p99={p99:?}, max={max:?})"
    );
    assert!(
        p99 <= HEARTBEAT_P99_BOUND,
        "heartbeat p99 latency {p99:?} exceeded bound {HEARTBEAT_P99_BOUND:?} behind full-rate \
         snapshot transfer (direct_send={direct_send}, p50={p50:?}, p95={p95:?}, max={max:?})"
    );
}

#[test]
fn heartbeat_p99_latency_stays_bounded_behind_full_rate_snapshot_transfer() {
    measure_heartbeat_behind_bulk(true);
    measure_heartbeat_behind_bulk(false);
}
