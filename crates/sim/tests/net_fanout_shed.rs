//! Integration and allocation tests for:
//! 1. 1-to-10,000 subscriber [`SharedFrame`] WebSocket broadcast fan-out
//!    proving the frame is encoded and allocated exactly once (verified via
//!    `Arc::strong_count` and [`zr_base::alloc::Counting`]) with zero per-
//!    recipient allocations across both the `kTLS` direct path and the
//!    slab-pooled user-space TLS scratch fallback path.
//! 2. 5x saturation ingress overload shedding verifying hard queue-depth cap
//!    enforcement, bounded wait latency, zero-allocation `503 Service
//!    Unavailable` / `Retry-After` shedding, typed `RefusalCode::Overloaded`
//!    mapping, and RFC 6455 `1013 Try Again Later` WebSocket close framing.
//! 3. Startup probe invariants and zero idle per-connection buffer retention
//!    across [`ProvidedBufPool`] and [`TlsBufferSlab`].

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use zr_base::alloc::Counting;
use zr_base::{Entropy, SimRng};
use zr_core::RefusalCode;
use zr_io::ktls::{TlsBufferSlab, TlsDataPath, TlsSlabConfig, probe_ktls_support};
#[cfg(target_os = "linux")]
use zr_io::uring_buf_ring::MultishotRecvSupport;
use zr_io::uring_buf_ring::{
    BufRingConfig, ProvidedBufPool, UringRecvRing, probe_multishot_recv_support,
};
use zr_io::{Clock, SimClock};
use zr_runtime::{IngressCapConfig, IngressGate, IngressOverloaded, OwnedIngressPermit};
use zr_server::{
    EdgeIngressShedder, OVERLOADED_JSON_BODY, format_overloaded_http_response,
    format_overloaded_ws_close, overloaded_http_response, overloaded_refusal,
    write_overloaded_http_response,
};
use zr_web::{
    KtlsDirectSink, ScratchEncryptor, ScratchTlsRecipient, SharedFrame, SinkStatus,
    fanout_shared_frame, fanout_shared_frame_with_scratch, flush_shared_sinks,
    flush_tls_recipients_with_scratch, ws,
};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// Serializes tests that toggle [`ALLOCATOR`] so `start_here()`/`stop()` never
/// contend across parallel test threads.
static ALLOC_LOCK: Mutex<()> = Mutex::new(());

/// Fixed-capacity inline writer representing a pre-allocated kernel socket
/// send buffer so sink writes perform zero heap allocations.
struct FixedBufWriter {
    buf: [u8; 128],
    len: usize,
}

impl FixedBufWriter {
    const fn new() -> FixedBufWriter {
        FixedBufWriter {
            buf: [0u8; 128],
            len: 0,
        }
    }

    fn written(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl io::Write for FixedBufWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let end = self.len + data.len();
        if end > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "fixed test writer capacity exceeded",
            ));
        }
        self.buf[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Deterministic per-recipient stream encryptor that tags and XORs plaintext
/// into the shared per-edge scratch buffer without owning any buffer of its own.
struct XorRecordEncryptor {
    key: u8,
}

impl ScratchEncryptor for XorRecordEncryptor {
    fn encrypt_into(&mut self, plaintext: &[u8], scratch: &mut Vec<u8>) -> io::Result<usize> {
        scratch.push(self.key);
        for &b in plaintext {
            scratch.push(b ^ self.key);
        }
        Ok(scratch.len())
    }
}

fn decrypt_xor_record(wire: &[u8]) -> Vec<u8> {
    let (&key, body) = wire.split_first().expect("key tag byte");
    body.iter().map(|&b| b ^ key).collect()
}

fn decode_single_ws_text(wire: &[u8]) -> String {
    let mut decoder = ws::Decoder::client(64 * 1024);
    let mut input = wire;
    let ev = decoder
        .decode(&mut input)
        .expect("valid server ws frame")
        .expect("complete ws message");
    assert!(input.is_empty());
    match ev {
        ws::WsEvent::Message { data, binary } => {
            assert!(!binary);
            String::from_utf8(data.to_vec()).expect("valid UTF-8")
        }
        other => panic!("expected text WsEvent::Message, got {other:?}"),
    }
}

#[test]
fn shared_frame_fanout_to_10000_subscribers_encodes_and_allocates_once() {
    const SUBSCRIBERS: usize = 10_000;
    let payload = r#"{"topic":"market.tick","seq":100001,"px":421950,"qty":12}"#;

    let _alloc_guard = ALLOC_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    // Pre-size subscriber handle slots so only frame encoding / cloning is counted.
    let mut held_clones: Vec<SharedFrame> = Vec::with_capacity(SUBSCRIBERS);

    ALLOCATOR.start_here();
    let frame = SharedFrame::encode_ws_text(payload);
    for _ in 0..SUBSCRIBERS {
        held_clones.push(frame.clone());
    }
    let encode_and_clone_allocs = ALLOCATOR.stop();

    assert_eq!(
        encode_and_clone_allocs, 1,
        "encoding SharedFrame and cloning across 10,000 subscribers must make exactly 1 heap allocation"
    );
    assert_eq!(frame.ref_count(), SUBSCRIBERS + 1);
    assert!(held_clones.iter().all(|c| frame.ptr_eq(c)));
    drop(held_clones);
    assert_eq!(frame.ref_count(), 1);

    // Path A: 10,000-subscriber direct kTLS zero-copy fan-out (0 allocations).
    let mut ktls_sinks: Vec<KtlsDirectSink<FixedBufWriter>> = (0..SUBSCRIBERS)
        .map(|_| KtlsDirectSink::new(FixedBufWriter::new()))
        .collect();

    ALLOCATOR.start_here();
    let ktls_report = fanout_shared_frame(&frame, &mut ktls_sinks);
    let ktls_fanout_allocs = ALLOCATOR.stop();

    assert_eq!(
        ktls_fanout_allocs, 0,
        "kTLS direct fan-out must not allocate"
    );
    assert_eq!(ktls_report.delivered, SUBSCRIBERS);
    assert_eq!(ktls_report.queued, 0);
    assert_eq!(ktls_report.failed, 0);
    assert!(ktls_report.incomplete.is_empty());
    assert_eq!(ktls_report.bytes_written, SUBSCRIBERS * frame.len());
    for sink in &ktls_sinks {
        assert_eq!(sink.inner().written(), frame.as_bytes());
    }

    // Path B: 10,000-subscriber slab-pooled TLS fallback reusing ONE scratch buffer (0 allocations).
    let slab = TlsBufferSlab::new(TlsSlabConfig::new(4096, 4));
    let mut scratch = slab.checkout();
    let scratch_ptr_before = scratch.as_ptr();
    let mut tls_recipients: Vec<ScratchTlsRecipient<XorRecordEncryptor, FixedBufWriter>> = (0
        ..SUBSCRIBERS)
        .map(|i| {
            ScratchTlsRecipient::new(
                XorRecordEncryptor {
                    key: ((i % 251) + 1) as u8,
                },
                FixedBufWriter::new(),
            )
        })
        .collect();

    ALLOCATOR.start_here();
    let tls_report =
        fanout_shared_frame_with_scratch(&frame, &mut tls_recipients, scratch.buf_mut());
    let tls_fanout_allocs = ALLOCATOR.stop();

    assert_eq!(
        tls_fanout_allocs, 0,
        "slab-pooled TLS fallback fan-out must reuse 1 scratch buffer with 0 allocations"
    );
    assert_eq!(tls_report.delivered, SUBSCRIBERS);
    assert_eq!(tls_report.queued, 0);
    assert_eq!(tls_report.failed, 0);
    assert!(tls_report.incomplete.is_empty());
    assert_eq!(tls_report.bytes_written, SUBSCRIBERS * (frame.len() + 1));
    assert_eq!(
        scratch.as_ptr(),
        scratch_ptr_before,
        "scratch buffer must never reallocate across 10,000 recipients"
    );

    // Dropping the single scratch guard leaves idle connections with 0 retained bytes.
    drop(scratch);
    let slab_stats = slab.stats();
    assert_eq!(slab_stats.idle_conn_bytes, 0);
    assert_eq!(slab_stats.checked_out, 0);
    assert_eq!(slab_stats.active_slabs, 1);
    assert_eq!(slab_stats.pooled, 1);

    // Verify exact plaintext + RFC 6455 WebSocket parity across kTLS and fallback paths.
    for (i, recipient) in tls_recipients.iter().enumerate() {
        let decrypted = decrypt_xor_record(recipient.writer().written());
        assert_eq!(decrypted.as_slice(), ktls_sinks[i].inner().written());
        if i % 1000 == 0 || i == SUBSCRIBERS - 1 {
            assert_eq!(decode_single_ws_text(&decrypted), payload);
        }
    }
}

/// A unit-level model of the shedder against a queue this test drains
/// itself: its latency bound follows from the model's own drain loop. The
/// shipped server at five times its capacity is measured in
/// `crates/server/tests/ingress_shed.rs`
/// (`server_at_five_times_saturation_bounds_queue_depth_latency_and_sheds_the_rest`, #218).
#[test]
fn ingress_5x_saturation_bounds_queue_depth_latency_and_sheds_503_retry_after() {
    const MAX_DEPTH: usize = 64;
    const RETRY_AFTER_MS: u32 = 250;
    const SERVICE_PER_TICK: usize = 16;
    const ARRIVALS_PER_TICK: usize = SERVICE_PER_TICK * 5; // 5x saturation
    const TICKS: usize = 200;
    const TICK_NS: u64 = 1_000_000; // 1 ms

    let clock = SimClock::new(1_000_000_000);
    let rng = SimRng::new(0x0310_0154);
    let shedder = EdgeIngressShedder::new(IngressCapConfig::new(MAX_DEPTH, RETRY_AFTER_MS));

    let mut queue: VecDeque<(OwnedIngressPermit, u64)> = VecDeque::with_capacity(MAX_DEPTH);
    let mut shed_wire_buf = Vec::with_capacity(256);
    let mut max_queue_len = 0usize;
    let mut max_wait_ns = 0u64;
    let mut total_arrivals = 0u64;
    let mut checked_responses = 0u64;

    for _tick in 0..TICKS {
        // 1. Service drains up to SERVICE_PER_TICK requests per 1 ms tick.
        for _ in 0..SERVICE_PER_TICK {
            if let Some((permit, admitted_at)) = queue.pop_front() {
                let wait_ns = clock.now().saturating_sub(admitted_at);
                max_wait_ns = max_wait_ns.max(wait_ns);
                drop(permit);
            }
        }

        // 2. 5x oversubscribed burst arrives within the same tick.
        for _ in 0..ARRIVALS_PER_TICK {
            total_arrivals += 1;
            let sample_check = (rng.next_u64().expect("sim rng") & 0x3f) == 0;
            match shedder.admit_owned() {
                Ok(permit) => {
                    assert!(permit.depth_after_admit() <= MAX_DEPTH);
                    assert!(shedder.gate().depth() <= MAX_DEPTH);
                    queue.push_back((permit, clock.now()));
                    max_queue_len = max_queue_len.max(queue.len());
                }
                Err(overloaded) => {
                    assert_eq!(
                        overloaded,
                        IngressOverloaded {
                            depth: MAX_DEPTH,
                            cap: MAX_DEPTH,
                            retry_after_ms: RETRY_AFTER_MS,
                        }
                    );
                    shed_wire_buf.clear();
                    write_overloaded_http_response(overloaded, &mut shed_wire_buf);
                    if sample_check {
                        let text = std::str::from_utf8(&shed_wire_buf).expect("valid HTTP/1.1");
                        assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
                        assert!(text.contains("Retry-After: 1\r\n"));
                        assert!(text.contains("Zr-Retry-After-Ms: 250\r\n"));
                        assert!(text.ends_with(OVERLOADED_JSON_BODY));

                        let refusal = overloaded_refusal(overloaded);
                        assert_eq!(refusal.code, RefusalCode::Overloaded);
                        assert_eq!(refusal.retry_after_ms, RETRY_AFTER_MS);

                        let http_resp = overloaded_http_response(overloaded);
                        assert_eq!(http_resp.status, 503);
                        assert_eq!(http_resp.headers.get_str("retry-after"), Some("1"));
                        checked_responses += 1;
                    }
                }
            }
        }

        clock.advance(TICK_NS);
    }

    // Drain any remaining queued requests at service rate.
    while !queue.is_empty() {
        for _ in 0..SERVICE_PER_TICK {
            if let Some((permit, admitted_at)) = queue.pop_front() {
                let wait_ns = clock.now().saturating_sub(admitted_at);
                max_wait_ns = max_wait_ns.max(wait_ns);
                drop(permit);
            }
        }
        clock.advance(TICK_NS);
    }

    let stats = shedder.stats();
    assert_eq!(stats.depth, 0);
    assert_eq!(max_queue_len, MAX_DEPTH);
    assert_eq!(stats.high_water, MAX_DEPTH);
    assert_eq!(stats.admitted_total + stats.shed_total, total_arrivals);
    assert_eq!(stats.completed_total, stats.admitted_total);
    assert!(
        stats.shed_total >= (total_arrivals * 7) / 10,
        "at 5x saturation most excess traffic must shed cleanly: {stats:?}"
    );
    assert!(checked_responses > 0);

    // Hard depth cap of 64 at 16 req/ms bounds worst-case queueing wait to <= 5 ms
    // (compared to ~800 ms without shedding under 5x saturation).
    let max_expected_wait_ns = ((MAX_DEPTH / SERVICE_PER_TICK) as u64 + 1) * TICK_NS;
    assert!(
        max_wait_ns <= max_expected_wait_ns,
        "queue wait latency spiraled: observed {max_wait_ns} ns > bound {max_expected_wait_ns} ns"
    );

    // Verify WS close shedding frame (1013 Try Again Later) and standalone HTTP formatter.
    let overloaded = IngressOverloaded {
        depth: MAX_DEPTH,
        cap: MAX_DEPTH,
        retry_after_ms: RETRY_AFTER_MS,
    };
    let wire = format_overloaded_http_response(overloaded);
    assert!(wire.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));
    let ws_close = format_overloaded_ws_close(overloaded);
    let mut dec = ws::Decoder::client(1024);
    let mut slice = ws_close.as_bytes();
    assert_eq!(
        dec.decode(&mut slice).unwrap().unwrap(),
        ws::WsEvent::Close {
            code: Some(ws::close::TRY_AGAIN_LATER),
            reason: "overloaded".to_string(),
        }
    );

    // Verify zero-allocation shedding on the HTTP/1.1 fast path while saturated.
    let _alloc_guard = ALLOC_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let held: Vec<OwnedIngressPermit> = (0..MAX_DEPTH)
        .map(|_| shedder.admit_owned().expect("fill to cap"))
        .collect();
    let mut reuse_out = Vec::with_capacity(256);

    ALLOCATOR.start_here();
    for _ in 0..1000 {
        assert!(shedder.admit_or_http_503(&mut reuse_out).is_none());
    }
    let shed_allocs = ALLOCATOR.stop();
    assert_eq!(
        shed_allocs, 0,
        "saturated HTTP 503 shedding into a reused buffer must perform 0 heap allocations"
    );
    drop(held);
    assert_eq!(shedder.stats().depth, 0);
}

#[test]
fn ingress_gate_multithreaded_contention_never_exceeds_hard_cap() {
    const CAP: usize = 32;
    let gate = IngressGate::shared(IngressCapConfig::new(CAP, 100));

    let mut handles = Vec::new();
    for _ in 0..8 {
        let g = Arc::clone(&gate);
        handles.push(std::thread::spawn(move || {
            for _ in 0..2000 {
                match g.try_admit() {
                    Ok(permit) => {
                        assert!(permit.depth_after_admit() <= CAP);
                        assert!(g.depth() <= CAP);
                        drop(permit);
                    }
                    Err(overloaded) => {
                        assert_eq!(overloaded.cap, CAP);
                        assert_eq!(overloaded.depth, CAP);
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("worker joined");
    }
    let st = gate.stats();
    assert_eq!(st.depth, 0);
    assert!(st.high_water <= CAP);
    assert_eq!(st.admitted_total + st.shed_total, 16_000);
    assert_eq!(st.completed_total, st.admitted_total);
}

#[test]
fn ktls_probe_and_uring_buf_pool_idle_zero_memory_parity() {
    let ktls_probe = probe_ktls_support();
    let uring_probe = probe_multishot_recv_support();

    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(ktls_probe.data_path, TlsDataPath::SlabPooledFallback);
        assert!(!ktls_probe.is_ktls_available());
        assert!(!uring_probe.is_supported());
        let Err(err) = UringRecvRing::new(BufRingConfig::new(0, 16, 4096), 16) else {
            panic!("non-Linux UringRecvRing::new must return Unsupported");
        };
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
    #[cfg(target_os = "linux")]
    {
        if ktls_probe.is_ktls_available() {
            assert_eq!(ktls_probe.data_path, TlsDataPath::KernelTls);
        } else {
            assert_eq!(ktls_probe.data_path, TlsDataPath::SlabPooledFallback);
        }
        match uring_probe {
            MultishotRecvSupport::Supported => {
                let ring = UringRecvRing::new(BufRingConfig::new(0, 16, 4096), 16)
                    .expect("Supported multishot probe must allow UringRecvRing::new");
                assert_eq!(ring.pool().idle_conn_bytes(), 0);
            }
            MultishotRecvSupport::Unsupported { reason } => {
                assert!(
                    std::env::var_os("ZR_EXPECT_URING").is_none(),
                    "ZR_EXPECT_URING is set, but io_uring multishot recv is unavailable: {reason}"
                );
                assert!(!reason.is_empty());
                let Err(err) = UringRecvRing::new(BufRingConfig::new(0, 16, 4096), 16) else {
                    panic!("Unsupported multishot probe must reject UringRecvRing::new");
                };
                assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            }
        }
    }

    // ProvidedBufPool retains 0 bytes per idle connection across lease/reclaim cycles.
    let pool = ProvidedBufPool::new(BufRingConfig::new(0, 16, 4096)).expect("create pool");
    assert_eq!(pool.idle_conn_bytes(), 0);
    {
        let lease = pool.lease_copy(b"ws-frame-bytes").expect("lease");
        assert_eq!(lease.as_slice(), b"ws-frame-bytes");
        assert_eq!(pool.leased_count(), 1);
    }
    assert_eq!(pool.leased_count(), 0);
    assert_eq!(pool.reclaim_returned(), 1);
    assert_eq!(pool.stats().idle_conn_bytes, 0);

    // TlsBufferSlab retains 0 bytes per idle connection and makes 0 steady-state
    // heap allocations on repeated checkout/return cycles after warm-up.
    let slab = TlsBufferSlab::new(TlsSlabConfig::new(16 * 1024, 8));
    {
        let mut warm = slab.checkout();
        warm.extend_from_slice(b"warm");
    }
    assert_eq!(slab.idle_conn_bytes(), 0);

    let _alloc_guard = ALLOC_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    ALLOCATOR.start_here();
    for _ in 0..500 {
        let mut guard = slab.checkout();
        guard.extend_from_slice(b"encrypted-tls-record");
    }
    let steady_allocs = ALLOCATOR.stop();
    assert_eq!(
        steady_allocs, 0,
        "TlsBufferSlab steady-state checkouts must make 0 heap allocations"
    );
    let st = slab.stats();
    assert_eq!(st.idle_conn_bytes, 0);
    assert_eq!(st.checked_out, 0);
    assert_eq!(st.misses, 1);
    assert_eq!(st.reuses, 500);
    assert_eq!(st.active_slabs, 1);
}

#[test]
fn seeded_fanout_and_ingress_shedder_fault_injection_sweep() {
    #[derive(Clone, Copy)]
    enum SinkFault {
        None,
        WouldBlock,
        BrokenPipe,
        ConnectionReset,
        TruncatedCap(usize),
    }

    struct FaultyBufWriter {
        buf: [u8; 128],
        len: usize,
        fault: SinkFault,
    }

    impl FaultyBufWriter {
        const fn new(fault: SinkFault) -> Self {
            Self {
                buf: [0u8; 128],
                len: 0,
                fault,
            }
        }

        fn written(&self) -> &[u8] {
            &self.buf[..self.len]
        }
    }

    impl io::Write for FaultyBufWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            match self.fault {
                SinkFault::WouldBlock => {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "slow subscriber"));
                }
                SinkFault::BrokenPipe => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "peer closed"));
                }
                SinkFault::ConnectionReset => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, "peer reset"));
                }
                SinkFault::TruncatedCap(cap) => {
                    if self.len + data.len() > cap {
                        let room = cap.saturating_sub(self.len);
                        if room > 0 {
                            self.buf[self.len..self.len + room].copy_from_slice(&data[..room]);
                            self.len += room;
                            return Ok(room);
                        }
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "socket full"));
                    }
                }
                SinkFault::None => {}
            }
            let end = self.len + data.len();
            self.buf[self.len..end].copy_from_slice(data);
            self.len = end;
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FaultyXorEncryptor {
        key: u8,
        fail: bool,
    }

    impl ScratchEncryptor for FaultyXorEncryptor {
        fn encrypt_into(&mut self, plaintext: &[u8], scratch: &mut Vec<u8>) -> io::Result<usize> {
            // Partially write garbage before failing to verify subsequent healthy
            // recipients reusing the same slab scratch buffer never observe stale bytes!
            scratch.extend_from_slice(b"CORRUPT-PARTIAL-RECORD");
            if self.fail {
                return Err(io::Error::other("simulated TLS session fault"));
            }
            scratch.clear();
            scratch.push(self.key);
            for &b in plaintext {
                scratch.push(b ^ self.key);
            }
            Ok(scratch.len())
        }
    }

    let payload = r#"{"topic":"orders.book","seq":222,"bid":10125,"ask":10130}"#;
    let frame = SharedFrame::encode_ws_text(payload);

    for seed in [0x0222_1531_u64, 0x0222_1532, 0x0222_1533] {
        let rng = SimRng::new(seed);
        const N: usize = 1_000;

        let mut ktls_queued = vec![false; N];
        let mut ktls_failed = vec![false; N];
        let mut expected_ktls_bytes = 0usize;
        let mut ktls_sinks: Vec<KtlsDirectSink<FaultyBufWriter>> = (0..N)
            .map(|i| {
                let roll = rng.next_u64().unwrap() % 20;
                let fault = match roll {
                    0 => SinkFault::WouldBlock,
                    1 => SinkFault::BrokenPipe,
                    2 => SinkFault::ConnectionReset,
                    3 => SinkFault::TruncatedCap(frame.len() / 2),
                    _ => SinkFault::None,
                };
                match fault {
                    SinkFault::None => expected_ktls_bytes += frame.len(),
                    SinkFault::WouldBlock => ktls_queued[i] = true,
                    SinkFault::BrokenPipe | SinkFault::ConnectionReset => ktls_failed[i] = true,
                    SinkFault::TruncatedCap(cap) => {
                        ktls_failed[i] = true;
                        expected_ktls_bytes += cap;
                    }
                }
                KtlsDirectSink::new(FaultyBufWriter::new(fault))
            })
            .collect();

        let ktls_rep = fanout_shared_frame(&frame, &mut ktls_sinks);
        let expected_ktls_queued = ktls_queued.iter().filter(|&&f| f).count();
        let expected_ktls_failed = ktls_failed.iter().filter(|&&f| f).count();
        assert_eq!(ktls_rep.queued, expected_ktls_queued);
        assert_eq!(ktls_rep.failed, expected_ktls_failed);
        assert_eq!(
            ktls_rep.delivered,
            N - expected_ktls_queued - expected_ktls_failed
        );
        assert_eq!(ktls_rep.bytes_written, expected_ktls_bytes);
        assert_eq!(
            ktls_rep.incomplete.len(),
            expected_ktls_queued + expected_ktls_failed
        );
        for (i, sink) in ktls_sinks.iter().enumerate() {
            if !ktls_queued[i] && !ktls_failed[i] {
                assert_eq!(decode_single_ws_text(sink.inner().written()), payload);
            }
            assert_eq!(sink.is_broken(), ktls_failed[i]);
            assert_eq!(sink.pending_frames(), usize::from(ktls_queued[i]));
        }

        let slab = TlsBufferSlab::new(TlsSlabConfig::new(4096, 2));
        let mut scratch = slab.checkout();
        let mut tls_queued = vec![false; N];
        let mut tls_failed = vec![false; N];
        let mut expected_tls_bytes = 0usize;
        let mut tls_sinks: Vec<ScratchTlsRecipient<FaultyXorEncryptor, FaultyBufWriter>> = (0..N)
            .map(|i| {
                let roll = rng.next_u64().unwrap() % 20;
                let enc_fail = roll == 4;
                let fault = match roll {
                    0 => SinkFault::WouldBlock,
                    1 => SinkFault::BrokenPipe,
                    2 => SinkFault::TruncatedCap(8),
                    _ => SinkFault::None,
                };
                if enc_fail {
                    tls_failed[i] = true;
                } else {
                    match fault {
                        SinkFault::None => expected_tls_bytes += frame.len() + 1,
                        SinkFault::WouldBlock => tls_queued[i] = true,
                        SinkFault::BrokenPipe | SinkFault::ConnectionReset => tls_failed[i] = true,
                        SinkFault::TruncatedCap(cap) => {
                            tls_failed[i] = true;
                            expected_tls_bytes += cap;
                        }
                    }
                }
                ScratchTlsRecipient::new(
                    FaultyXorEncryptor {
                        key: ((i % 251) + 1) as u8,
                        fail: enc_fail,
                    },
                    FaultyBufWriter::new(fault),
                )
            })
            .collect();

        let tls_rep = fanout_shared_frame_with_scratch(&frame, &mut tls_sinks, scratch.buf_mut());
        let expected_tls_queued = tls_queued.iter().filter(|&&f| f).count();
        let expected_tls_failed = tls_failed.iter().filter(|&&f| f).count();
        assert_eq!(tls_rep.queued, expected_tls_queued);
        assert_eq!(tls_rep.failed, expected_tls_failed);
        assert_eq!(
            tls_rep.delivered,
            N - expected_tls_queued - expected_tls_failed
        );
        assert_eq!(tls_rep.bytes_written, expected_tls_bytes);
        assert_eq!(
            tls_rep.incomplete.len(),
            expected_tls_queued + expected_tls_failed
        );
        for (i, rec) in tls_sinks.iter().enumerate() {
            if !tls_queued[i] && !tls_failed[i] {
                let plain = decrypt_xor_record(rec.writer().written());
                assert_eq!(decode_single_ws_text(&plain), payload);
            }
            assert_eq!(rec.is_broken(), tls_failed[i]);
            assert_eq!(rec.pending_frames(), usize::from(tls_queued[i]));
        }
        drop(scratch);
        assert_eq!(slab.stats().idle_conn_bytes, 0);

        // Seeded ingress shedder fault sweep (#154): out-of-order drops + panicking
        // handlers must never leak permits or exceed MAX_DEPTH.
        const CAP: usize = 24;
        let shedder = EdgeIngressShedder::new(IngressCapConfig::new(CAP, 150));
        let mut active: Vec<OwnedIngressPermit> = Vec::new();
        for _step in 0..800 {
            let op = rng.next_u64().unwrap() % 10;
            if op < 7 {
                if let Ok(permit) = shedder.admit_owned() {
                    assert!(shedder.gate().depth() <= CAP);
                    if rng.next_u64().unwrap().is_multiple_of(9) {
                        // Simulate abrupt handler panic while holding permit.
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            let _held = permit;
                            panic!("simulated handler fault");
                        }));
                    } else {
                        active.push(permit);
                    }
                }
            } else if !active.is_empty() {
                let idx = (rng.next_u64().unwrap() as usize) % active.len();
                let _dropped = active.swap_remove(idx);
            }
        }
        drop(active);
        let st = shedder.stats();
        assert_eq!(
            st.depth, 0,
            "seed {seed}: permit leaked across handler faults"
        );
        assert!(st.high_water <= CAP);
        assert_eq!(st.completed_total, st.admitted_total);
    }
}

#[test]
fn partial_write_would_block_isolates_healthy_sinks_and_flushes_remainder() {
    struct PartialWriter {
        out: Vec<u8>,
        allow: usize,
        fatal: Option<io::ErrorKind>,
    }

    impl PartialWriter {
        fn unrestricted() -> Self {
            Self {
                out: Vec::new(),
                allow: usize::MAX,
                fatal: None,
            }
        }

        fn capped(allow: usize) -> Self {
            Self {
                out: Vec::new(),
                allow,
                fatal: None,
            }
        }
    }

    impl io::Write for PartialWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if let Some(kind) = self.fatal {
                return Err(io::Error::new(kind, "fatal write error"));
            }
            if self.allow == 0 {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "would block"));
            }
            let take = data.len().min(self.allow);
            self.out.extend_from_slice(&data[..take]);
            if self.allow != usize::MAX {
                self.allow -= take;
            }
            Ok(take)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct SeqEncryptor {
        key: u8,
        seq: u64,
    }

    impl ScratchEncryptor for SeqEncryptor {
        fn encrypt_into(&mut self, plaintext: &[u8], scratch: &mut Vec<u8>) -> io::Result<usize> {
            let seq = self.seq;
            self.seq += 1;
            scratch.extend_from_slice(&seq.to_le_bytes());
            scratch.push(self.key);
            let mask = self.key ^ (seq as u8);
            for &b in plaintext {
                scratch.push(b ^ mask);
            }
            Ok(scratch.len())
        }
    }

    fn decrypt_seq_records(mut wire: &[u8], record_len: usize) -> Vec<(u64, Vec<u8>)> {
        let mut records = Vec::new();
        while !wire.is_empty() {
            let (rec, rest) = wire.split_at(record_len);
            let seq = u64::from_le_bytes(rec[..8].try_into().unwrap());
            let key = rec[8];
            let mask = key ^ (seq as u8);
            let plain = rec[9..].iter().map(|&b| b ^ mask).collect();
            records.push((seq, plain));
            wire = rest;
        }
        records
    }

    let frame1 = SharedFrame::encode_ws_binary(b"first-broadcast-frame");
    let frame2 = SharedFrame::encode_ws_binary(b"second-broadcast-fram");
    assert_eq!(frame1.len(), frame2.len());
    let half = frame1.len() / 2;

    // 1. KtlsDirectSink: sink 1 accepts half then WouldBlock; sinks 0 and 2 get full frame.
    let mut ktls_sinks = [
        KtlsDirectSink::new(PartialWriter::unrestricted()),
        KtlsDirectSink::new(PartialWriter::capped(half)),
        KtlsDirectSink::new(PartialWriter::unrestricted()),
    ];
    let rep = fanout_shared_frame(&frame1, &mut ktls_sinks);
    assert_eq!(rep.delivered, 2);
    assert_eq!(rep.queued, 1);
    assert_eq!(rep.failed, 0);
    assert_eq!(rep.bytes_written, 2 * frame1.len() + half);
    assert_eq!(rep.incomplete.len(), 1);
    assert_eq!(rep.incomplete[0].index, 1);
    assert_eq!(rep.incomplete[0].bytes_written, half);
    assert_eq!(
        rep.incomplete[0].status,
        SinkStatus::Queued {
            pending_bytes: frame1.len() - half,
            pending_frames: 1,
        }
    );
    assert_eq!(ktls_sinks[0].inner().out, frame1.as_bytes());
    assert_eq!(ktls_sinks[2].inner().out, frame1.as_bytes());
    assert_eq!(ktls_sinks[1].inner().out, &frame1.as_bytes()[..half]);

    // Queue a second frame while sink 1 is still blocked.
    let rep2 = fanout_shared_frame(&frame2, &mut ktls_sinks);
    assert_eq!(rep2.delivered, 2);
    assert_eq!(rep2.queued, 1);
    assert_eq!(rep2.failed, 0);
    assert_eq!(rep2.bytes_written, 2 * frame2.len());
    assert_eq!(ktls_sinks[1].pending_frames(), 2);
    assert_eq!(
        ktls_sinks[1].pending_bytes(),
        (frame1.len() - half) + frame2.len()
    );

    // Unblock sink 1 and flush exact remainder.
    ktls_sinks[1].inner_mut().allow = usize::MAX;
    let flush_rep = flush_shared_sinks(&mut ktls_sinks);
    assert_eq!(flush_rep.delivered, 3);
    assert_eq!(flush_rep.queued, 0);
    assert_eq!(flush_rep.failed, 0);
    assert!(flush_rep.incomplete.is_empty());
    assert_eq!(
        flush_rep.bytes_written,
        (frame1.len() - half) + frame2.len()
    );
    assert_eq!(ktls_sinks[1].pending_bytes(), 0);
    assert_eq!(ktls_sinks[1].pending_frames(), 0);
    let mut expected_ktls = Vec::new();
    expected_ktls.extend_from_slice(frame1.as_bytes());
    expected_ktls.extend_from_slice(frame2.as_bytes());
    assert_eq!(ktls_sinks[1].inner().out, expected_ktls);

    // 2. ScratchTlsRecipient: preserves AEAD sequence across partial write + queued frame.
    let ct_len = 8 + 1 + frame1.len();
    let ct_half = ct_len / 2;
    let mut tls_recipients = [
        ScratchTlsRecipient::new(
            SeqEncryptor { key: 0x11, seq: 0 },
            PartialWriter::unrestricted(),
        ),
        ScratchTlsRecipient::new(
            SeqEncryptor { key: 0x22, seq: 0 },
            PartialWriter::capped(ct_half),
        ),
        ScratchTlsRecipient::new(
            SeqEncryptor { key: 0x33, seq: 0 },
            PartialWriter::unrestricted(),
        ),
    ];
    let mut scratch = Vec::with_capacity(256);
    let trep = fanout_shared_frame_with_scratch(&frame1, &mut tls_recipients, &mut scratch);
    assert_eq!(trep.delivered, 2);
    assert_eq!(trep.queued, 1);
    assert_eq!(trep.failed, 0);
    assert_eq!(trep.bytes_written, 2 * ct_len + ct_half);
    assert_eq!(trep.incomplete.len(), 1);
    assert_eq!(trep.incomplete[0].index, 1);
    assert_eq!(trep.incomplete[0].bytes_written, ct_half);
    assert_eq!(
        trep.incomplete[0].status,
        SinkStatus::Queued {
            pending_bytes: ct_len - ct_half,
            pending_frames: 1,
        }
    );
    assert_eq!(
        decrypt_seq_records(&tls_recipients[0].writer().out, ct_len),
        vec![(0, frame1.as_bytes().to_vec())]
    );
    assert_eq!(
        decrypt_seq_records(&tls_recipients[2].writer().out, ct_len),
        vec![(0, frame1.as_bytes().to_vec())]
    );
    // Second frame stays unencrypted until the partial ciphertext tail finishes draining.
    let trep2 = fanout_shared_frame_with_scratch(&frame2, &mut tls_recipients, &mut scratch);
    assert_eq!(trep2.delivered, 2);
    assert_eq!(trep2.queued, 1);
    assert_eq!(tls_recipients[1].encryptor().seq, 1);
    assert_eq!(tls_recipients[1].pending_frames(), 2);

    tls_recipients[1].writer_mut().allow = usize::MAX;
    let tflush = flush_tls_recipients_with_scratch(&mut tls_recipients, &mut scratch);
    assert_eq!(tflush.delivered, 3);
    assert_eq!(tflush.queued, 0);
    assert_eq!(tflush.failed, 0);
    assert!(tflush.incomplete.is_empty());
    assert_eq!(tflush.bytes_written, (ct_len - ct_half) + ct_len);
    assert_eq!(tls_recipients[1].pending_bytes(), 0);
    assert_eq!(tls_recipients[1].pending_frames(), 0);
    assert_eq!(tls_recipients[1].encryptor().seq, 2);
    assert_eq!(
        decrypt_seq_records(&tls_recipients[1].writer().out, ct_len),
        vec![
            (0, frame1.as_bytes().to_vec()),
            (1, frame2.as_bytes().to_vec()),
        ]
    );

    // 3. Queue overflow permanently latches Broken on both sink types.
    let mut overflow_ktls =
        [KtlsDirectSink::new(PartialWriter::capped(0)).with_queue_limits(1, 1024)];
    assert_eq!(fanout_shared_frame(&frame1, &mut overflow_ktls).queued, 1);
    let over_rep = fanout_shared_frame(&frame2, &mut overflow_ktls);
    assert_eq!(over_rep.failed, 1);
    assert!(overflow_ktls[0].is_broken());
    assert_eq!(overflow_ktls[0].pending_bytes(), 0);
    overflow_ktls[0].inner_mut().allow = usize::MAX;
    let after_over = flush_shared_sinks(&mut overflow_ktls);
    assert_eq!(after_over.failed, 1);

    let mut overflow_tls =
        [
            ScratchTlsRecipient::new(SeqEncryptor { key: 0x44, seq: 0 }, PartialWriter::capped(0))
                .with_queue_limits(1, 1024),
        ];
    assert_eq!(
        fanout_shared_frame_with_scratch(&frame1, &mut overflow_tls, &mut scratch).queued,
        1
    );
    let over_tls = fanout_shared_frame_with_scratch(&frame2, &mut overflow_tls, &mut scratch);
    assert_eq!(over_tls.failed, 1);
    assert!(overflow_tls[0].is_broken());
    assert_eq!(overflow_tls[0].pending_bytes(), 0);
    overflow_tls[0].writer_mut().allow = usize::MAX;
    let after_over_tls = flush_tls_recipients_with_scratch(&mut overflow_tls, &mut scratch);
    assert_eq!(after_over_tls.failed, 1);

    // 4. BrokenPipe permanently latches Broken on both sink types.
    let mut pipe_ktls = [KtlsDirectSink::new(PartialWriter {
        out: Vec::new(),
        allow: usize::MAX,
        fatal: Some(io::ErrorKind::BrokenPipe),
    })];
    let pipe_rep = fanout_shared_frame(&frame1, &mut pipe_ktls);
    assert_eq!(pipe_rep.failed, 1);
    assert_eq!(
        pipe_rep.incomplete[0].status,
        SinkStatus::Broken {
            kind: io::ErrorKind::BrokenPipe
        }
    );
    pipe_ktls[0].inner_mut().fatal = None;
    assert!(pipe_ktls[0].is_broken());
    assert_eq!(fanout_shared_frame(&frame2, &mut pipe_ktls).failed, 1);

    let mut pipe_tls = [ScratchTlsRecipient::new(
        SeqEncryptor { key: 0x55, seq: 0 },
        PartialWriter {
            out: Vec::new(),
            allow: usize::MAX,
            fatal: Some(io::ErrorKind::BrokenPipe),
        },
    )];
    let pipe_tls_rep = fanout_shared_frame_with_scratch(&frame1, &mut pipe_tls, &mut scratch);
    assert_eq!(pipe_tls_rep.failed, 1);
    assert_eq!(
        pipe_tls_rep.incomplete[0].status,
        SinkStatus::Broken {
            kind: io::ErrorKind::BrokenPipe
        }
    );
    pipe_tls[0].writer_mut().fatal = None;
    assert!(pipe_tls[0].is_broken());
    assert_eq!(
        fanout_shared_frame_with_scratch(&frame2, &mut pipe_tls, &mut scratch).failed,
        1
    );
}
