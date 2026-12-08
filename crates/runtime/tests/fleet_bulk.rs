//! Heartbeat latency under concurrent fleet moves at `move_rate` and
//! move-meter timing measurements over loopback [`TcpLinks`].
//!
//! Verifies:
//! 1. With two concurrent snapshot moves into each of two target nodes at
//!    `move_rate` (one primary-served and one backup-served per target), a
//!    non-moving partition's protocol heartbeat (`Commit`) delay stays within
//!    the same median (`25 ms`) and p99 (`250 ms`) bounds as
//!    `bulk_heartbeat.rs` with zero protocol drops, under both
//!    `direct_send = true` and `direct_send = false`.
//! 2. Move-meter timing rows over real on-disk snapshot reads and loopback
//!    `TcpLinks` for:
//!    - two learners on one sender at default `move_rate` (`128 MiB/s`), and
//!    - one learner on one sender at `move_rate` `16 MiB/s`,
//!    recording goodput per learner, sender snapshot bytes read and sent,
//!    copies dropped, and transfers restarted.

#![forbid(unsafe_code)]

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Inbound, LinkConfig, PeerLinks, RdmaConfig, RdmaMode, TcpLinks, message_class_for_tag,
};
use zr_base::crc::crc32c;
use zr_cluster::{Body, Message, Versions};
use zr_io::{Dir, StdDir, StdOptions};

const CLUSTER_ID: u64 = 0x27f1_0001;
const AT: u16 = Versions::RELEASED.highest();
const PATIENCE: Duration = Duration::from_secs(20);

const CLASS_PROTOCOL: u8 = 0;
const CLASS_BULK: u8 = 2;

/// 1 MiB snapshot chunk payload (matches `ReplicaConfig::snapshot_chunk`).
const SNAP_CHUNK_BYTES: usize = 1024 * 1024;
/// Default fleet move rate (`128 MiB/s`).
const DEFAULT_MOVE_RATE_BPS: u64 = 128 * 1024 * 1024;
/// Throttled fleet move rate (`16 MiB/s`).
const LOW_MOVE_RATE_BPS: u64 = 16 * 1024 * 1024;

/// Identical stated bounds as `bulk_heartbeat.rs`.
const HEARTBEAT_P50_BOUND: Duration = Duration::from_millis(25);
const HEARTBEAT_P99_BOUND: Duration = Duration::from_millis(250);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-fleet-bulk-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct StopLinksGuard(Arc<TcpLinks>);

impl Drop for StopLinksGuard {
    fn drop(&mut self) {
        self.0.stop();
    }
}

struct WorkerGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl WorkerGuard {
    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            h.join().expect("bulk move worker exits cleanly");
        }
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn tcp_config(direct_send: bool) -> LinkConfig {
    LinkConfig {
        queue: 4_096,
        direct_send,
        keep_alive: Duration::ZERO,
        rdma: RdmaConfig {
            mode: RdmaMode::Off,
            ..RdmaConfig::default()
        },
        ..LinkConfig::default()
    }
}

fn bind_listeners(count: usize) -> (Vec<TcpListener>, Vec<SocketAddr>) {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|i| TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind node {i}: {e}")))
        .collect();
    let addrs = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    (listeners, addrs)
}

fn heartbeat_frame(from: u16, partition: u32, round: u64) -> Bytes {
    let mut out = Vec::with_capacity(64);
    Message::new(
        CLUSTER_ID,
        partition,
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

fn install_snap_frame(
    from: u16,
    partition: u32,
    snap_lsn: u64,
    total_len: u64,
    offset: u64,
    payload: Bytes,
) -> Bytes {
    let crc = crc32c(&payload);
    let mut out = Vec::with_capacity(payload.len() + 96);
    Message::new(
        CLUSTER_ID,
        partition,
        from,
        1,
        Body::InstallSnap {
            snap_lsn,
            total_len,
            base: snap_lsn,
            base_hash: 0xfeed_face_0000_0001,
            offset,
            crc,
            chunk: payload,
        },
    )
    .encode_at(AT, &mut out)
    .expect("encode InstallSnap bulk frame");
    assert_eq!(message_class_for_tag(out[0]), CLASS_BULK);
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

fn percentile_ns(sorted: &[u64], pct: f64) -> u64 {
    assert!(!sorted.is_empty());
    let idx = ((sorted.len() as f64 * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

// ---------------------------------------------------------------------------
// Token-bucket move meter pacing sender bytes at `move_rate`
// ---------------------------------------------------------------------------

struct MoveMeter {
    rate_bps: u64,
    burst_bytes: f64,
    tokens: f64,
    last: Instant,
    bytes_read: u64,
    bytes_sent: u64,
    copies_dropped: u64,
    transfers_restarted: u64,
}

impl MoveMeter {
    fn new(rate_bps: u64, burst_bytes: u64) -> Self {
        assert!(rate_bps > 0);
        Self {
            rate_bps,
            burst_bytes: burst_bytes as f64,
            tokens: burst_bytes as f64,
            last: Instant::now(),
            bytes_read: 0,
            bytes_sent: 0,
            copies_dropped: 0,
            transfers_restarted: 0,
        }
    }

    /// Waits until `bytes` tokens are available at `rate_bps`, returning `false`
    /// early if `stop` flips while waiting.
    fn acquire(&mut self, bytes: u64, stop: Option<&AtomicBool>) -> bool {
        let need = bytes as f64;
        loop {
            if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                return false;
            }
            let now = Instant::now();
            let dt = now.saturating_duration_since(self.last).as_secs_f64();
            self.last = now;
            self.tokens = (self.tokens + dt * self.rate_bps as f64).min(self.burst_bytes);
            if self.tokens >= need {
                self.tokens -= need;
                return true;
            }
            let deficit = need - self.tokens;
            let wait_secs = deficit / self.rate_bps as f64;
            let sleep_dur = Duration::from_secs_f64(wait_secs).min(Duration::from_millis(5));
            std::thread::sleep(sleep_dur.max(Duration::from_micros(200)));
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1: Heartbeat p99 with two moves into each of two nodes at `move_rate`
//         (one primary-served and one backup-served per target node)
// ---------------------------------------------------------------------------

struct FleetInbound {
    primary_bulk_chunks: AtomicU64,
    primary_bulk_bytes: AtomicU64,
    backup_bulk_chunks: AtomicU64,
    backup_bulk_bytes: AtomicU64,
    bad_crc_chunks: AtomicU64,
    warmup_seen: AtomicBool,
    latest: Mutex<(u64, Option<Instant>)>,
    arrived: Condvar,
}

impl FleetInbound {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            primary_bulk_chunks: AtomicU64::new(0),
            primary_bulk_bytes: AtomicU64::new(0),
            backup_bulk_chunks: AtomicU64::new(0),
            backup_bulk_bytes: AtomicU64::new(0),
            bad_crc_chunks: AtomicU64::new(0),
            warmup_seen: AtomicBool::new(false),
            latest: Mutex::new((0, None)),
            arrived: Condvar::new(),
        })
    }

    fn wait_round(&self, round: u64) -> Instant {
        let deadline = Instant::now() + PATIENCE;
        let mut guard = self.latest.lock().unwrap();
        while guard.0 < round {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for heartbeat round {round} (last={})",
                guard.0
            );
            let (next, _) = self.arrived.wait_timeout(guard, rem).unwrap();
            guard = next;
        }
        guard.1.expect("arrived heartbeat must carry timestamp")
    }
}

impl Inbound for FleetInbound {
    fn deliver(&self, version: u16, message: Bytes) {
        let now = Instant::now();
        let Some(&tag) = message.first() else {
            return;
        };
        match message_class_for_tag(tag) {
            CLASS_BULK => {
                let Ok(decoded) = Message::decode_at(version, &message) else {
                    return;
                };
                if let Body::InstallSnap { crc, chunk, .. } = decoded.body {
                    if crc32c(&chunk) != crc {
                        self.bad_crc_chunks.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    if decoded.from == 0 {
                        self.primary_bulk_chunks.fetch_add(1, Ordering::Relaxed);
                        self.primary_bulk_bytes
                            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    } else if decoded.from == 1 {
                        self.backup_bulk_chunks.fetch_add(1, Ordering::Relaxed);
                        self.backup_bulk_bytes
                            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                }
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

fn measure_heartbeat_with_concurrent_fleet_moves(direct_send: bool) {
    const HEARTBEATS: usize = 200;
    const PRE_CHUNKS_PER_SENDER: u64 = 4;
    const MIN_CHUNKS_PER_TARGET: u64 = 8;

    let (listeners, peers) = bind_listeners(4);
    let cfg = tcp_config(direct_send);
    let links: Vec<Arc<TcpLinks>> = listeners
        .into_iter()
        .enumerate()
        .map(|(i, l)| Arc::new(TcpLinks::new(i as u16, l, peers.clone(), cfg).unwrap()))
        .collect();
    let _guards: Vec<StopLinksGuard> = links.iter().cloned().map(StopLinksGuard).collect();

    let inbounds: Vec<Arc<FleetInbound>> = (0..4).map(|_| FleetInbound::new()).collect();
    for (link, inbound) in links.iter().zip(inbounds.iter()) {
        link.start(inbound.clone()).unwrap();
    }

    // Establish connections from primary sender (0) to non-moving backup (1) and both
    // move targets (2, 3), and from backup sender (1) to both move targets (2, 3).
    wait_for("warmup heartbeats connect all fleet links", || {
        let _ = links[0].send(1, AT, heartbeat_frame(0, 0, 0));
        let _ = links[0].send(2, AT, heartbeat_frame(0, 0, 0));
        let _ = links[0].send(3, AT, heartbeat_frame(0, 0, 0));
        let _ = links[1].send(2, AT, heartbeat_frame(1, 0, 0));
        let _ = links[1].send(3, AT, heartbeat_frame(1, 0, 0));
        inbounds[1].warmup_seen.load(Ordering::Acquire)
            && inbounds[2].warmup_seen.load(Ordering::Acquire)
            && inbounds[3].warmup_seen.load(Ordering::Acquire)
    });

    // Pre-build 1 MiB snapshot chunks for 4 concurrent moves:
    // - Primary sender (node 0) -> target node 2 (partition 1) & target node 3 (partition 3)
    // - Backup sender (node 1) -> target node 2 (partition 2) & target node 3 (partition 4)
    let payload_a = Bytes::from(vec![0x5a; SNAP_CHUNK_BYTES]);
    let payload_b = Bytes::from(vec![0xa5; SNAP_CHUNK_BYTES]);
    let p_frame_t2 = install_snap_frame(0, 1, 10_000, 1 << 30, 0, payload_a.clone());
    let p_frame_t3 = install_snap_frame(0, 3, 10_000, 1 << 30, 0, payload_a);
    let b_frame_t2 = install_snap_frame(1, 2, 10_000, 1 << 30, 0, payload_b.clone());
    let b_frame_t3 = install_snap_frame(1, 4, 10_000, 1 << 30, 0, payload_b);

    let stop = Arc::new(AtomicBool::new(false));
    let primary_sender_links = links[0].clone();
    let backup_sender_links = links[1].clone();

    let mut primary_worker = WorkerGuard {
        stop: stop.clone(),
        handle: Some(std::thread::spawn({
            let stop = stop.clone();
            move || {
                let mut meter = MoveMeter::new(DEFAULT_MOVE_RATE_BPS, 2 * SNAP_CHUNK_BYTES as u64);
                let mut toggle = false;
                while meter.acquire(SNAP_CHUNK_BYTES as u64, Some(&stop)) {
                    let (to, frame) = if toggle {
                        (3u16, p_frame_t3.clone())
                    } else {
                        (2u16, p_frame_t2.clone())
                    };
                    toggle = !toggle;
                    if !primary_sender_links.send(to, AT, frame) {
                        meter.copies_dropped += 1;
                    } else {
                        meter.bytes_sent += SNAP_CHUNK_BYTES as u64;
                    }
                }
            }
        })),
    };
    let mut backup_worker = WorkerGuard {
        stop: stop.clone(),
        handle: Some(std::thread::spawn({
            let stop = stop.clone();
            move || {
                let mut meter = MoveMeter::new(DEFAULT_MOVE_RATE_BPS, 2 * SNAP_CHUNK_BYTES as u64);
                let mut toggle = false;
                while meter.acquire(SNAP_CHUNK_BYTES as u64, Some(&stop)) {
                    let (to, frame) = if toggle {
                        (3u16, b_frame_t3.clone())
                    } else {
                        (2u16, b_frame_t2.clone())
                    };
                    toggle = !toggle;
                    if !backup_sender_links.send(to, AT, frame) {
                        meter.copies_dropped += 1;
                    } else {
                        meter.bytes_sent += SNAP_CHUNK_BYTES as u64;
                    }
                }
            }
        })),
    };

    // Wait until both targets are actively receiving both primary-served and backup-served moves.
    wait_for("all four concurrent moves actively delivering", || {
        inbounds[2].primary_bulk_chunks.load(Ordering::Relaxed) >= PRE_CHUNKS_PER_SENDER
            && inbounds[2].backup_bulk_chunks.load(Ordering::Relaxed) >= PRE_CHUNKS_PER_SENDER
            && inbounds[3].primary_bulk_chunks.load(Ordering::Relaxed) >= PRE_CHUNKS_PER_SENDER
            && inbounds[3].backup_bulk_chunks.load(Ordering::Relaxed) >= PRE_CHUNKS_PER_SENDER
    });

    let t2_p_start = inbounds[2].primary_bulk_chunks.load(Ordering::Relaxed);
    let t2_b_start = inbounds[2].backup_bulk_chunks.load(Ordering::Relaxed);
    let t3_p_start = inbounds[3].primary_bulk_chunks.load(Ordering::Relaxed);
    let t3_b_start = inbounds[3].backup_bulk_chunks.load(Ordering::Relaxed);
    let window_start = Instant::now();

    // Probe 200 independent heartbeats on the non-moving partition `p0` across:
    // - node 0 -> node 1 (peer link sharing the primary sender host with active moves), and
    // - node 0 -> node 2 (the exact TCP link carrying active primary-served bulk chunks).
    let mut non_moving_samples = Vec::with_capacity(HEARTBEATS);
    let mut shared_link_samples = Vec::with_capacity(HEARTBEATS);
    for round in 1..=(HEARTBEATS as u64) {
        let frame = heartbeat_frame(0, 0, round);

        let sent_nm = Instant::now();
        assert!(
            links[0].send(1, AT, frame.clone()),
            "non-moving heartbeat {round} dropped (direct_send={direct_send})"
        );
        let delivered_nm = inbounds[1].wait_round(round);
        non_moving_samples.push(
            u64::try_from(delivered_nm.saturating_duration_since(sent_nm).as_nanos())
                .unwrap_or(u64::MAX),
        );

        let sent_shared = Instant::now();
        assert!(
            links[0].send(2, AT, frame),
            "shared-link heartbeat {round} dropped (direct_send={direct_send})"
        );
        let delivered_shared = inbounds[2].wait_round(round);
        shared_link_samples.push(
            u64::try_from(
                delivered_shared
                    .saturating_duration_since(sent_shared)
                    .as_nanos(),
            )
            .unwrap_or(u64::MAX),
        );

        std::thread::sleep(Duration::from_millis(2));
    }

    let elapsed = window_start.elapsed();
    let t2_p = inbounds[2]
        .primary_bulk_chunks
        .load(Ordering::Relaxed)
        .saturating_sub(t2_p_start);
    let t2_b = inbounds[2]
        .backup_bulk_chunks
        .load(Ordering::Relaxed)
        .saturating_sub(t2_b_start);
    let t3_p = inbounds[3]
        .primary_bulk_chunks
        .load(Ordering::Relaxed)
        .saturating_sub(t3_p_start);
    let t3_b = inbounds[3]
        .backup_bulk_chunks
        .load(Ordering::Relaxed)
        .saturating_sub(t3_b_start);

    primary_worker.stop_and_join();
    backup_worker.stop_and_join();

    let t2_p_bytes = inbounds[2].primary_bulk_bytes.load(Ordering::Relaxed);
    let t2_b_bytes = inbounds[2].backup_bulk_bytes.load(Ordering::Relaxed);
    let t3_p_bytes = inbounds[3].primary_bulk_bytes.load(Ordering::Relaxed);
    let t3_b_bytes = inbounds[3].backup_bulk_bytes.load(Ordering::Relaxed);
    assert!(
        t2_p_bytes > 0 && t2_b_bytes > 0 && t3_p_bytes > 0 && t3_b_bytes > 0,
        "all four move streams must deliver bulk bytes: t2=({t2_p_bytes},{t2_b_bytes}) t3=({t3_p_bytes},{t3_b_bytes})"
    );
    assert_eq!(inbounds[2].bad_crc_chunks.load(Ordering::Relaxed), 0);
    assert_eq!(inbounds[3].bad_crc_chunks.load(Ordering::Relaxed), 0);

    non_moving_samples.sort_unstable();
    shared_link_samples.sort_unstable();

    let nm_p50 = Duration::from_nanos(percentile_ns(&non_moving_samples, 0.50));
    let nm_p99 = Duration::from_nanos(percentile_ns(&non_moving_samples, 0.99));
    let sh_p50 = Duration::from_nanos(percentile_ns(&shared_link_samples, 0.50));
    let sh_p99 = Duration::from_nanos(percentile_ns(&shared_link_samples, 0.99));

    let total_chunks = t2_p + t2_b + t3_p + t3_b;
    let total_mib_s = total_chunks as f64 / elapsed.as_secs_f64().max(1e-6);

    println!(
        "fleet_bulk [direct_send={direct_send}] non_moving p50={:.3}ms p99={:.3}ms | \
         shared_bulk_link p50={:.3}ms p99={:.3}ms | \
         target2(pri={t2_p},bak={t2_b}) target3(pri={t3_p},bak={t3_b}) total={total_mib_s:.1} MiB/s",
        nm_p50.as_secs_f64() * 1e3,
        nm_p99.as_secs_f64() * 1e3,
        sh_p50.as_secs_f64() * 1e3,
        sh_p99.as_secs_f64() * 1e3,
    );

    assert!(
        t2_p + t2_b >= MIN_CHUNKS_PER_TARGET && t2_p > 0 && t2_b > 0,
        "target 2 must receive both primary-served and backup-served moves: pri={t2_p}, bak={t2_b}"
    );
    assert!(
        t3_p + t3_b >= MIN_CHUNKS_PER_TARGET && t3_p > 0 && t3_b > 0,
        "target 3 must receive both primary-served and backup-served moves: pri={t3_p}, bak={t3_b}"
    );
    assert!(
        nm_p50 <= HEARTBEAT_P50_BOUND && nm_p99 <= HEARTBEAT_P99_BOUND,
        "non-moving heartbeat latency exceeded bounds: p50={nm_p50:?} p99={nm_p99:?}"
    );
    assert!(
        sh_p50 <= HEARTBEAT_P50_BOUND && sh_p99 <= HEARTBEAT_P99_BOUND,
        "shared bulk-link heartbeat latency exceeded bounds: p50={sh_p50:?} p99={sh_p99:?}"
    );
}

#[test]
fn heartbeat_p99_stays_within_bound_during_two_moves_per_node_at_move_rate() {
    measure_heartbeat_with_concurrent_fleet_moves(true);
    measure_heartbeat_with_concurrent_fleet_moves(false);
}

// ---------------------------------------------------------------------------
// Test 2: Move-meter timing rows on real snapshot file reads + loopback TCP
//         (two learners @ 128 MiB/s default; one learner @ 16 MiB/s)
// ---------------------------------------------------------------------------

struct LearnerSink {
    total_len: u64,
    warmup_seen: AtomicBool,
    bytes_received: AtomicU64,
    chunks_received: AtomicU64,
    copies_dropped: AtomicU64,
    done_at: Mutex<Option<Instant>>,
    done_cv: Condvar,
}

impl LearnerSink {
    fn new(total_len: u64) -> Arc<Self> {
        Arc::new(Self {
            total_len,
            warmup_seen: AtomicBool::new(false),
            bytes_received: AtomicU64::new(0),
            chunks_received: AtomicU64::new(0),
            copies_dropped: AtomicU64::new(0),
            done_at: Mutex::new(None),
            done_cv: Condvar::new(),
        })
    }

    fn wait_done(&self) -> Instant {
        let deadline = Instant::now() + PATIENCE;
        let mut g = self.done_at.lock().unwrap();
        while g.is_none() {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "learner timed out after {}/{} bytes",
                self.bytes_received.load(Ordering::Relaxed),
                self.total_len
            );
            let (next, _) = self.done_cv.wait_timeout(g, rem).unwrap();
            g = next;
        }
        g.unwrap()
    }
}

impl Inbound for LearnerSink {
    fn deliver(&self, version: u16, message: Bytes) {
        let Ok(decoded) = Message::decode_at(version, &message) else {
            return;
        };
        match decoded.body {
            Body::Commit { round: 0, .. } => {
                self.warmup_seen.store(true, Ordering::Release);
            }
            Body::InstallSnap { crc, chunk, .. } => {
                if crc32c(&chunk) != crc {
                    self.copies_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                self.chunks_received.fetch_add(1, Ordering::Relaxed);
                let prev = self
                    .bytes_received
                    .fetch_add(chunk.len() as u64, Ordering::AcqRel);
                if prev + chunk.len() as u64 >= self.total_len {
                    let mut g = self.done_at.lock().unwrap();
                    if g.is_none() {
                        *g = Some(Instant::now());
                        self.done_cv.notify_all();
                    }
                }
            }
            _ => {}
        }
    }
}

fn write_snapshot_file(dir: &dyn Dir, name: &str, chunks: usize) -> u64 {
    let mut file = dir.create(name).unwrap();
    let mut offset = 0u64;
    for idx in 0..chunks {
        let buf = vec![(idx as u8).wrapping_mul(31).wrapping_add(7); SNAP_CHUNK_BYTES];
        file.write_at(offset, &buf).unwrap();
        offset += buf.len() as u64;
    }
    file.sync().unwrap();
    dir.sync().unwrap();
    offset
}

fn run_move_meter_row(label: &str, learners: usize, chunks_per_learner: usize, move_rate_bps: u64) {
    assert!(learners == 1 || learners == 2);
    let tmp = TempDir::new("meter-row");
    let std_dir = StdDir::open(&tmp.0, StdOptions::default()).unwrap();
    let snap_name = "snap-00001000.snap";
    let total_len = write_snapshot_file(&*std_dir, snap_name, chunks_per_learner);

    let (listeners, peers) = bind_listeners(learners + 1);
    let cfg = tcp_config(true);
    let links: Vec<Arc<TcpLinks>> = listeners
        .into_iter()
        .enumerate()
        .map(|(i, l)| Arc::new(TcpLinks::new(i as u16, l, peers.clone(), cfg).unwrap()))
        .collect();
    let _guards: Vec<StopLinksGuard> = links.iter().cloned().map(StopLinksGuard).collect();

    let sender_sink = LearnerSink::new(u64::MAX);
    links[0].start(sender_sink).unwrap();
    let learner_sinks: Vec<Arc<LearnerSink>> =
        (0..learners).map(|_| LearnerSink::new(total_len)).collect();
    for (idx, sink) in learner_sinks.iter().enumerate() {
        links[idx + 1].start(sink.clone()).unwrap();
    }

    wait_for("warmup links connected for move-meter row", || {
        for idx in 0..learners {
            let _ = links[0].send((idx + 1) as u16, AT, heartbeat_frame(0, idx as u32, 0));
        }
        learner_sinks
            .iter()
            .all(|s| s.warmup_seen.load(Ordering::Acquire))
    });

    let snap_file = std_dir.open(snap_name).unwrap();
    let mut meter = MoveMeter::new(move_rate_bps, SNAP_CHUNK_BYTES as u64);
    let started = Instant::now();
    let mut read_buf = vec![0u8; SNAP_CHUNK_BYTES];

    // Round-robin chunks across all active learners on the single sender, reading
    // from the on-disk snapshot file and pacing through the shared `move_rate` meter.
    for chunk_idx in 0..chunks_per_learner {
        let offset = (chunk_idx * SNAP_CHUNK_BYTES) as u64;
        for learner_idx in 0..learners {
            assert!(meter.acquire(SNAP_CHUNK_BYTES as u64, None));
            let mut got = 0usize;
            while got < SNAP_CHUNK_BYTES {
                let n = snap_file
                    .read_at(offset + got as u64, &mut read_buf[got..])
                    .unwrap();
                assert!(n > 0, "unexpected EOF reading snapshot at offset {offset}");
                got += n;
            }
            meter.bytes_read += got as u64;
            let frame = install_snap_frame(
                0,
                learner_idx as u32,
                1_000,
                total_len,
                offset,
                Bytes::copy_from_slice(&read_buf),
            );
            let to = (learner_idx + 1) as u16;
            let mut attempts = 0u32;
            while !links[0].send(to, AT, frame.clone()) {
                meter.copies_dropped += 1;
                attempts += 1;
                if attempts > 100 {
                    meter.transfers_restarted += 1;
                    attempts = 0;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            meter.bytes_sent += got as u64;
        }
    }

    let mut per_learner_mib_s = Vec::with_capacity(learners);
    let mut total_rx_dropped = 0u64;
    for (idx, sink) in learner_sinks.iter().enumerate() {
        let done = sink.wait_done();
        let secs = done
            .saturating_duration_since(started)
            .as_secs_f64()
            .max(1e-6);
        let mib = total_len as f64 / (1024.0 * 1024.0);
        per_learner_mib_s.push(mib / secs);
        total_rx_dropped += sink.copies_dropped.load(Ordering::Relaxed);
        assert_eq!(
            sink.bytes_received.load(Ordering::Acquire),
            total_len,
            "{label}: learner {idx} byte count mismatch"
        );
        assert_eq!(
            sink.chunks_received.load(Ordering::Acquire),
            chunks_per_learner as u64,
            "{label}: learner {idx} chunk count mismatch"
        );
    }

    let wall_secs = started.elapsed().as_secs_f64().max(1e-6);
    let total_sent_mib = meter.bytes_sent as f64 / (1024.0 * 1024.0);
    let aggregate_mib_s = total_sent_mib / wall_secs;
    let total_dropped = meter.copies_dropped + total_rx_dropped;

    println!(
        "fleet_bulk [meter: {label}] learners={learners} move_rate={:.1} MiB/s \
         goodput_per_learner={per_learner_mib_s:.1?} MiB/s aggregate={aggregate_mib_s:.1} MiB/s \
         sender_read={} B sender_sent={} B copies_dropped={total_dropped} \
         transfers_restarted={}",
        move_rate_bps as f64 / (1024.0 * 1024.0),
        meter.bytes_read,
        meter.bytes_sent,
        meter.transfers_restarted,
    );

    let expected_total_bytes = total_len * learners as u64;
    assert_eq!(meter.bytes_read, expected_total_bytes);
    assert_eq!(meter.bytes_sent, expected_total_bytes);
    assert_eq!(total_rx_dropped, 0, "{label}: CRC drops must be zero");
    assert_eq!(
        meter.transfers_restarted, 0,
        "{label}: healthy loopback move must not restart transfers"
    );

    // Verify pacing ceiling (accounting for the initial 1-chunk token burst) and
    // steady forward progress.
    let total_chunks = (chunks_per_learner * learners) as f64;
    let paced_chunks = (total_chunks - 1.0).max(1.0);
    let rate_mib_s = move_rate_bps as f64 / (1024.0 * 1024.0);
    let theoretical_max_mib_s = rate_mib_s * (total_chunks / paced_chunks) * 1.15;
    assert!(
        aggregate_mib_s <= theoretical_max_mib_s,
        "{label}: aggregate goodput {aggregate_mib_s:.2} MiB/s exceeded move_rate ceiling \
         ({theoretical_max_mib_s:.2} MiB/s for {rate_mib_s:.1} MiB/s)"
    );
    assert!(
        aggregate_mib_s >= (rate_mib_s * 0.25).min(4.0),
        "{label}: aggregate goodput {aggregate_mib_s:.2} MiB/s unexpectedly stalled"
    );
}

#[test]
fn move_meter_timing_rows_two_learners_default_rate_and_one_learner_16_mib_s() {
    run_move_meter_row(
        "two learners on one sender, default move_rate (128 MiB/s)",
        2,
        16,
        DEFAULT_MOVE_RATE_BPS,
    );
    run_move_meter_row(
        "one learner on one sender, move_rate 16 MiB/s",
        1,
        8,
        LOW_MOVE_RATE_BPS,
    );
}
