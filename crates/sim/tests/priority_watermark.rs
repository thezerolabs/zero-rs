//! Deterministic simulation tests for:
//! 1. 500-spoke reconnect storm after 72 simulated hours offline flooding bulk
//!    catch-up deltas into a single partition while live online writes run
//!    concurrently — proving background catch-up stays strictly `<= 30%` of
//!    partition tick budget, online p99 stays sub-millisecond (`< 1,000 µs`),
//!    all 500 spokes complete catch-up in FIFO order, and the hot path performs
//!    zero heap allocations.
//! 2. Live `Runtime` partition integration with `Builder::priority_admission`.
//! 3. Storage watermark backpressure (`80%` warn -> cached blob eviction,
//!    `90%` shed -> non-critical shedding while critical writes stay alive)
//!    under a `SimDisk`-backed WAL + off-WAL blob store, including sudden
//!    `SimDisk::crash()` power loss at `>= 90%` full and clean recovery with
//!    uninterrupted critical-write continuity.
//! 4. Watermark hysteresis oscillation suppression, config validation, and
//!    OS filesystem availability probing via `PathDiskUsage`.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use zr_base::alloc::Counting;
use zr_base::{DrrConfig, Entropy, KeyScopeId, NamespaceId, SimRng};
use zr_blob::{
    BlobCacheEvictor, BlobRef, BlobWatermarkError, BlobWatermarkPolicy, ContentAddressedBlobStore,
    EvictableBlobCache, OffWalBlobSource, WatermarkedBlobStore,
};
use zr_core::{Log, Lsn, Records};
use zr_io::{Clock, SimClock, SimDisk};
use zr_runtime::{
    AdmissionClass, AdmissionShedReason, BlobEvictingWatermarkListener, CallbackWatermarkListener,
    IngressCapConfig, IngressGate, Origin, Outcome, PathDiskUsage, PriorityAdmissionConfig,
    PriorityAdmissionController, Runtime, SimDiskUsage, StorageWatermarkConfig,
    StorageWatermarkEvent, StorageWatermarkLevel, StorageWatermarkMonitor, WatermarkConfigError,
    WatermarkDecision, WatermarkShedError, WatermarkedWal, WatermarkedWalError, WriteCriticality,
    WritePriority, usage_percent,
};
use zr_testkit::ledger::{Command, Ledger};
use zr_wal::{Wal, WalConfig};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// Serializes global allocator measurement windows across parallel test threads.
static ALLOC_GUARD: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug)]
struct PartitionWork {
    /// Logical spoke index (`0..500`) for background deltas, or online client id.
    source_id: u32,
    /// Per-source monotonic sequence number.
    seq: u64,
    /// Simulated monotonic arrival timestamp in nanoseconds.
    enqueued_ns: u64,
}

/// Appends one batch to `wal` with `priority` and advances `clock` until durable.
fn append_durable_prioritized(
    wal: &mut WatermarkedWal,
    clock: &SimClock,
    priority: WritePriority,
    payloads: &[&[u8]],
) -> Result<(WatermarkDecision, Lsn), WatermarkedWalError> {
    let mut records = Records::new();
    for payload in payloads {
        records.push(payload);
    }
    let decision = wal.begin_append_with_priority(priority, &records)?;
    loop {
        if let Some(outcome) = wal.poll_append() {
            let lsn = outcome?;
            return Ok((decision, lsn));
        }
        clock.advance(25_000);
    }
}

#[test]
fn reconnect_storm_500_spokes_72h_offline_caps_background_at_30_pct_and_keeps_online_p99_sub_ms() {
    const SPOKES: usize = 500;
    const DELTAS_PER_SPOKE: u64 = 20;
    const ONLINE_CLIENTS: usize = 32;
    const ONLINE_PHASE_TICKS: u64 = 250;
    const TICK_BUDGET: u32 = 100;
    const CEILING_PCT: u8 = 30;
    const ITEM_SERVICE_NS: u64 = 1_000; // 1 us per dispatched item => 100 us/tick
    const OFFLINE_HOURS: u64 = 72;
    const OFFLINE_NS: u64 = OFFLINE_HOURS * 3_600 * 1_000_000_000;

    let clock = SimClock::new(1_700_000_000_000_000_000);
    let rng = SimRng::new(0x0310_0157);

    // Simulate 72 hours of edge disconnect before the reconnect storm hits.
    clock.advance(OFFLINE_NS);
    assert_eq!(clock.now(), OFFLINE_NS);

    let cfg = PriorityAdmissionConfig {
        background_ceiling_pct: CEILING_PCT,
        tick_budget: TICK_BUDGET,
        max_online_queue: 1_024,
        max_background_queue: 2_048,
        strict_cap: false,
    };
    let online_drr = DrrConfig {
        default_quantum: 4,
        max_namespaces: 64,
        per_namespace_cap: 128,
    };
    let background_drr = DrrConfig {
        default_quantum: 1,
        max_namespaces: 512,
        per_namespace_cap: 8,
    };
    let online_gate = IngressGate::shared(IngressCapConfig::new(1_024, 25));
    let bg_gate = IngressGate::shared(IngressCapConfig::new(2_048, 100));

    let mut ctrl =
        PriorityAdmissionController::<PartitionWork>::with_drr(cfg, online_drr, background_drr)
            .with_online_gate(Arc::clone(&online_gate))
            .with_background_gate(Arc::clone(&bg_gate));

    let online_namespaces: Vec<NamespaceId> = (0..ONLINE_CLIENTS)
        .map(|i| NamespaceId::new(10 + i as u128))
        .collect();

    struct SpokeState {
        ns: NamespaceId,
        reconnect_tick: u64,
        next_send_seq: u64,
        next_expected_seq: u64,
    }

    // 500 edge spokes reconnect concurrently with seeded jitter over [0..40) ticks.
    let mut spokes: Vec<SpokeState> = (0..SPOKES)
        .map(|i| {
            let jitter = rng.next_u64().expect("seeded jitter") % 40;
            SpokeState {
                ns: NamespaceId::new(1_000 + i as u128),
                reconnect_tick: jitter,
                next_send_seq: 0,
                next_expected_seq: 0,
            }
        })
        .collect();

    let mut online_latencies_us: Vec<u64> = Vec::with_capacity((ONLINE_PHASE_TICKS * 55) as usize);
    let mut online_expected_seq = vec![0u64; ONLINE_CLIENTS];
    let mut online_next_seq = vec![0u64; ONLINE_CLIENTS];
    let mut total_online_sent = 0u64;
    let mut total_online_served = 0u64;
    let mut total_bg_served = 0u64;
    let target_bg_total = (SPOKES as u64) * DELTAS_PER_SPOKE;
    let mut online_ticks_checked = 0u64;
    let mut idle_high_throughput_ticks = 0u64;

    let mut tick = 0u64;
    while tick < ONLINE_PHASE_TICKS || total_bg_served < target_bg_total {
        // 1. Live online traffic arrives steadily throughout the reconnect storm.
        if tick < ONLINE_PHASE_TICKS {
            let online_burst = 40 + (rng.next_u64().expect("online jitter") % 16) as usize;
            let arrival_ns = clock.now();
            for j in 0..online_burst {
                let client = ((tick as usize) * 7 + j) % ONLINE_CLIENTS;
                let seq = online_next_seq[client];
                ctrl.admit_tagged(
                    AdmissionClass::Online,
                    online_namespaces[client],
                    PartitionWork {
                        source_id: client as u32,
                        seq,
                        enqueued_ns: arrival_ns,
                    },
                )
                .expect("online traffic must never be shed by background storm");
                online_next_seq[client] += 1;
                total_online_sent += 1;
            }
        }

        // 2. All reconnected spokes attempt to stream their 72-hour catch-up backlog.
        let arrival_ns = clock.now();
        for (spoke_idx, spoke) in spokes.iter_mut().enumerate() {
            if tick < spoke.reconnect_tick || spoke.next_send_seq >= DELTAS_PER_SPOKE {
                continue;
            }
            // Each reconnecting spoke pushes up to 2 catch-up deltas per tick,
            // retrying on QueueFull / IngressOverloaded backpressure.
            for _ in 0..2 {
                if spoke.next_send_seq >= DELTAS_PER_SPOKE {
                    break;
                }
                let seq = spoke.next_send_seq;
                let res = ctrl.admit_tagged(
                    AdmissionClass::BackgroundCatchUp,
                    spoke.ns,
                    PartitionWork {
                        source_id: spoke_idx as u32,
                        seq,
                        enqueued_ns: arrival_ns,
                    },
                );
                match res {
                    Ok(()) => {
                        spoke.next_send_seq += 1;
                    }
                    Err(err) => {
                        assert!(matches!(
                            err.reason,
                            AdmissionShedReason::QueueFull
                                | AdmissionShedReason::IngressOverloaded(_)
                        ));
                        break;
                    }
                }
            }
        }

        // 3. Partition executes one tick, prioritizing online and hard-capping
        //    background at <= 30% whenever online traffic is present.
        let mut saw_bg_in_tick = false;
        let report = ctrl.dispatch_tick(
            || true,
            |work, class| {
                clock.advance(ITEM_SERVICE_NS);
                match class {
                    AdmissionClass::Online => {
                        assert!(
                            !saw_bg_in_tick,
                            "online items must always dispatch ahead of background within a tick"
                        );
                        let client = work.source_id as usize;
                        assert_eq!(work.seq, online_expected_seq[client]);
                        online_expected_seq[client] += 1;
                        total_online_served += 1;
                        let latency_us = clock.now().saturating_sub(work.enqueued_ns) / 1_000;
                        online_latencies_us.push(latency_us);
                    }
                    AdmissionClass::BackgroundCatchUp => {
                        saw_bg_in_tick = true;
                        let spoke = &mut spokes[work.source_id as usize];
                        assert_eq!(
                            work.seq, spoke.next_expected_seq,
                            "spoke {} delta order violation",
                            work.source_id
                        );
                        spoke.next_expected_seq += 1;
                        total_bg_served += 1;
                    }
                }
            },
        );

        let dispatched = report.online_dispatched + report.background_dispatched;
        if dispatched < TICK_BUDGET {
            clock.advance(u64::from(TICK_BUDGET - dispatched) * ITEM_SERVICE_NS);
        }

        if report.online_was_present {
            online_ticks_checked += 1;
            assert!(
                report.background_dispatched <= 30,
                "tick {tick}: background dispatched {} exceeded 30% ceiling",
                report.background_dispatched
            );
            assert!(
                u64::from(report.background_dispatched) * 100
                    <= u64::from(report.tick_budget) * u64::from(CEILING_PCT)
            );
        } else if report.background_dispatched > 30 {
            idle_high_throughput_ticks += 1;
        }

        tick += 1;
        assert!(tick < 10_000, "500-spoke catch-up did not converge in time");
    }

    assert_eq!(online_ticks_checked, ONLINE_PHASE_TICKS);
    assert_eq!(total_online_served, total_online_sent);
    assert_eq!(total_bg_served, target_bg_total);
    for (idx, spoke) in spokes.iter().enumerate() {
        assert_eq!(
            spoke.next_expected_seq, DELTAS_PER_SPOKE,
            "spoke {idx} did not complete catch-up"
        );
    }

    let stats = ctrl.stats();
    assert_eq!(stats.online_shed, 0);
    assert!(stats.background_throttled > 0);
    assert!(stats.background_shed > 0);
    assert!(
        stats.background_share_pct_under_cap() <= 30.0,
        "cumulative background share under online contention was {:.2}%, expected <= 30%",
        stats.background_share_pct_under_cap()
    );
    assert_eq!(stats.peak_online_wait_ticks, 0);
    assert!(
        idle_high_throughput_ticks > 0,
        "work-conserving mode should allow idle ticks to exceed 30% for fast catch-up"
    );

    online_latencies_us.sort_unstable();
    let p99_idx = ((online_latencies_us.len() * 99) / 100).min(online_latencies_us.len() - 1);
    let p99_us = online_latencies_us[p99_idx];
    let max_us = *online_latencies_us.last().unwrap();
    assert!(
        p99_us < 1_000,
        "online p99 latency {p99_us} us exceeded sub-millisecond (< 1,000 us) SLO (max={max_us} us)"
    );
    assert!(
        max_us < 1_000,
        "online max latency {max_us} us exceeded 1,000 us under 500-spoke storm"
    );
    assert_eq!(online_gate.depth(), 0);
    assert_eq!(bg_gate.depth(), 0);

    // Verify strict_cap = true holds background strictly <= 30% even on idle ticks.
    let mut strict_ctrl = PriorityAdmissionController::<u32>::new(
        PriorityAdmissionConfig::new(30, 100, 128, 512).with_strict_cap(true),
    );
    for i in 0..200u32 {
        strict_ctrl
            .admit(AdmissionClass::BackgroundCatchUp, i)
            .unwrap();
    }
    let mut strict_total = 0u32;
    while !strict_ctrl.is_empty() {
        let rep = strict_ctrl.dispatch_tick(|| true, |_, _| {});
        assert!(!rep.online_was_present);
        assert!(rep.background_dispatched <= 30);
        strict_total += rep.background_dispatched;
    }
    assert_eq!(strict_total, 200);
    assert!(strict_ctrl.stats().background_share_pct_under_cap() <= 30.0);

    // Verify ZERO heap allocations on the warmed PriorityAdmissionController hot path.
    let hot_gate = IngressGate::shared(IngressCapConfig::new(512, 50));
    let mut hot_ctrl = PriorityAdmissionController::<PartitionWork>::with_drr(
        PriorityAdmissionConfig::new(30, 64, 256, 512),
        DrrConfig {
            default_quantum: 2,
            max_namespaces: 32,
            per_namespace_cap: 32,
        },
        DrrConfig {
            default_quantum: 1,
            max_namespaces: 64,
            per_namespace_cap: 16,
        },
    )
    .with_background_gate(hot_gate);

    // Warm one cycle.
    for i in 0..16u128 {
        hot_ctrl
            .admit_tagged(
                AdmissionClass::Online,
                NamespaceId::new(i + 1),
                PartitionWork {
                    source_id: i as u32,
                    seq: 0,
                    enqueued_ns: 0,
                },
            )
            .unwrap();
        hot_ctrl
            .admit_tagged(
                AdmissionClass::BackgroundCatchUp,
                NamespaceId::new(100 + i),
                PartitionWork {
                    source_id: i as u32,
                    seq: 0,
                    enqueued_ns: 0,
                },
            )
            .unwrap();
    }
    hot_ctrl.dispatch_tick(|| true, |_, _| {});

    let hot_allocs = {
        let _guard = ALLOC_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        ALLOCATOR.start_here();
        let mut dispatched = 0u64;
        for round in 0..200u64 {
            for k in 0..20u128 {
                let _ = hot_ctrl.admit_tagged(
                    AdmissionClass::Online,
                    NamespaceId::new(k + 1),
                    PartitionWork {
                        source_id: k as u32,
                        seq: round,
                        enqueued_ns: round,
                    },
                );
            }
            for k in 0..40u128 {
                let _ = hot_ctrl.admit_tagged(
                    AdmissionClass::BackgroundCatchUp,
                    NamespaceId::new(100 + k),
                    PartitionWork {
                        source_id: k as u32,
                        seq: round,
                        enqueued_ns: round,
                    },
                );
            }
            let rep = hot_ctrl.dispatch_tick(|| true, |_, _| {});
            dispatched += u64::from(rep.online_dispatched + rep.background_dispatched);
        }
        while !hot_ctrl.is_empty() {
            let rep = hot_ctrl.dispatch_tick(|| true, |_, _| {});
            dispatched += u64::from(rep.online_dispatched + rep.background_dispatched);
        }
        assert!(dispatched > 0);
        ALLOCATOR.stop()
    };
    assert_eq!(
        hot_allocs, 0,
        "PriorityAdmissionController hot path performed {hot_allocs} heap allocations; expected 0"
    );
}

#[test]
fn runtime_partition_priority_admission_serves_online_and_capped_background_cleanly() {
    let pa_cfg = PriorityAdmissionConfig {
        background_ceiling_pct: 30,
        tick_budget: 64,
        max_online_queue: 256,
        max_background_queue: 512,
        strict_cap: false,
    };
    let drr_cfg = DrrConfig {
        default_quantum: 2,
        max_namespaces: 64,
        per_namespace_cap: 128,
    };
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .drr(drr_cfg)
        .priority_admission(pa_cfg)
        .memory()
        .start()
        .expect("runtime with priority admission starts cleanly");
    let handle = runtime.handle();

    let mut online_calls = Vec::new();
    let mut bg_calls = Vec::new();
    for i in 0..40u64 {
        let bg_tenant = format!("bg:spoke-{}", i % 10);
        bg_calls.push(handle.command_from(
            Origin::new(format!("bg-acct-{i}"), "sync", bg_tenant),
            None,
            Command::Deposit(1),
        ));
        if i.is_multiple_of(2) {
            online_calls.push(handle.command_from(
                Origin::new(format!("online-acct-{i}"), "user", "tenant-live"),
                None,
                Command::Deposit(10),
            ));
        }
    }
    for call in online_calls {
        assert!(matches!(call.wait(), Outcome::Accepted { .. }));
    }
    for call in bg_calls {
        assert!(matches!(call.wait(), Outcome::Accepted { .. }));
    }

    drop(handle);
    runtime.shutdown();
}

#[test]
fn ordinary_tenant_catch_up_traffic_is_capped_via_server_side_admission_without_tenant_prefix() {
    use zr_core::RefusalCode;
    use zr_io::Faults;
    use zr_runtime::DirStorage;

    // Add 3ms per WAL sync so the partition thread holds appends briefly while a burst of
    // ordinary-tenant (`"acme"`, no `bg:` or `catchup:` prefix) catch-up commands and live
    // online commands arrive together.
    let clock = SimClock::new(0);
    let disk = SimDisk::new(28001, clock.clone());
    disk.set_faults(Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: (3_000_000, 3_000_000),
        ..Faults::default()
    });
    let stop_clock = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_clock);
    let tick_clock = clock.clone();
    let clock_thread = std::thread::spawn(move || {
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_micros(250));
            tick_clock.advance(500_000);
        }
    });
    let pa_cfg = PriorityAdmissionConfig {
        background_ceiling_pct: 30,
        tick_budget: 10,
        max_online_queue: 256,
        max_background_queue: 4,
        strict_cap: true,
    };
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .priority_admission(pa_cfg)
        .storage(DirStorage::new(disk.dir("node")))
        .start()
        .expect("runtime with strict priority admission starts cleanly");
    let handle = runtime.handle();

    // Prime the partition with 1 append in flight, then enqueue 64 server-tagged catch-up
    // commands and 24 online commands all under the exact same ordinary tenant `"acme"`.
    let warmup = handle.command_from(
        Origin::new("live-warmup", "live-user", "acme"),
        None,
        Command::Deposit(1),
    );
    let mut bg_calls = Vec::new();
    for i in 0..64u64 {
        bg_calls.push(
            handle.command_from(
                Origin::new(format!("spoke-acct-{}", i % 8), "spoke-session", "acme")
                    .with_admission(AdmissionClass::BackgroundCatchUp),
                None,
                Command::Deposit(1),
            ),
        );
    }
    let mut online_calls = Vec::new();
    for i in 0..24u64 {
        online_calls.push(handle.command_from(
            Origin::new(format!("live-acct-{i}"), "live-user", "acme"),
            None,
            Command::Deposit(10),
        ));
    }
    assert!(matches!(warmup.wait(), Outcome::Accepted { .. }));

    let mut online_accepted = 0usize;
    for call in online_calls {
        match call.wait() {
            Outcome::Accepted { .. } => online_accepted += 1,
            other => {
                panic!("online request for ordinary tenant `acme` must not be shed: {other:?}")
            }
        }
    }
    assert_eq!(online_accepted, 24);

    let mut bg_accepted = 0usize;
    let mut bg_shed = 0usize;
    for call in bg_calls {
        match call.wait() {
            Outcome::Accepted { .. } => bg_accepted += 1,
            Outcome::Refused(r) if r.code == RefusalCode::Overloaded => bg_shed += 1,
            other => panic!("unexpected background outcome: {other:?}"),
        }
    }
    assert!(
        bg_shed > 0,
        "ordinary-tenant catch-up burst must be capped/shed at max_background_queue=4 (accepted={bg_accepted}, shed={bg_shed})"
    );

    drop(handle);
    runtime.shutdown();
    stop_clock.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = clock_thread.join();
}

#[test]
fn storage_watermark_80_evicts_cached_blobs_and_90_sheds_non_critical_across_power_loss() {
    const TOTAL_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB total capacity (10% headroom = ~410 KiB)
    const WAL_SEGMENT_SIZE: u64 = 64 * 1024; // 64 KiB WAL segments
    const BLOB_PAYLOAD_LEN: usize = 64 * 1024; // 64 KiB off-WAL blobs

    // Exercise multiple deterministic crash seeds covering torn, lost, and
    // kept unsynced tail outcomes at >= 90% disk utilization.
    for seed in [0x0310_9080u64, 0x0310_9081, 0x0310_9082] {
        let clock = SimClock::new(1_700_000_000_000_000_000);
        let disk = SimDisk::new(seed, clock.clone());
        disk.set_room(Some(TOTAL_BYTES));

        let wal_cfg = WalConfig {
            segment_size: WAL_SEGMENT_SIZE,
            reuse_segments: 0,
            writes_in_flight: 1,
        };
        let wal = Wal::open(disk.dir("wal"), wal_cfg.clone()).expect("open WAL");
        let cache = Arc::new(EvictableBlobCache::open(disk.dir("blobs")));

        let wm_cfg = StorageWatermarkConfig::new(TOTAL_BYTES);
        assert_eq!(wm_cfg.warn_pct, 80);
        assert_eq!(wm_cfg.shed_pct, 90);
        assert_eq!(wm_cfg.hysteresis_pct, 2);

        let usage_src = Arc::new(SimDiskUsage::new(disk.clone(), TOTAL_BYTES));
        let monitor = Arc::new(
            StorageWatermarkMonitor::with_source(wm_cfg, usage_src).expect("valid watermark"),
        );

        let recorded_events = Arc::new(Mutex::new(Vec::<StorageWatermarkEvent>::new()));
        let events_sink = Arc::clone(&recorded_events);
        monitor.add_listener(Arc::new(CallbackWatermarkListener::new(move |ev| {
            events_sink
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ev);
        })));

        let evict_listener = Arc::new(BlobEvictingWatermarkListener::new(
            Arc::clone(&cache) as Arc<dyn BlobCacheEvictor>,
            70,
        ));
        monitor
            .add_listener(Arc::clone(&evict_listener) as Arc<dyn zr_wal::StorageWatermarkListener>);

        let mut watermarked_wal = WatermarkedWal::new(wal, Arc::clone(&monitor));
        let watermarked_blobs =
            WatermarkedBlobStore::new(Arc::clone(&cache), BlobWatermarkPolicy::new(TOTAL_BYTES))
                .expect("valid blob watermark policy");

        let ns = NamespaceId::new(42);
        let ks = KeyScopeId::new(7);
        let mut pinned_blobs: Vec<(BlobRef, Vec<u8>)> = Vec::new();
        let mut committed_wal_records: Vec<Vec<u8>> = Vec::new();
        let mut blob_seq = 0u32;

        // -----------------------------------------------------------------
        // Phase 1 (< 80% Normal): populate pinned + cached blobs & WAL rows.
        // -----------------------------------------------------------------
        for _ in 0..4u32 {
            blob_seq += 1;
            let mut payload = vec![0u8; BLOB_PAYLOAD_LEN];
            payload[0..4].copy_from_slice(&blob_seq.to_be_bytes());
            payload[4..8].copy_from_slice(b"PIN!");
            let blob_ref = cache.put_pinned(ns, ks, 1, &payload).expect("put pinned");
            pinned_blobs.push((blob_ref, payload));
        }
        for _ in 0..42u32 {
            blob_seq += 1;
            let mut payload = vec![0u8; BLOB_PAYLOAD_LEN];
            payload[0..4].copy_from_slice(&blob_seq.to_be_bytes());
            payload[4..8].copy_from_slice(b"CACH");
            cache.put_cached(ns, ks, 1, &payload).expect("put cached");
        }
        assert!(
            usage_percent(disk.used(), TOTAL_BYTES) < 80,
            "Phase 1 must remain below 80% (got {}%)",
            usage_percent(disk.used(), TOTAL_BYTES)
        );
        assert_eq!(monitor.poll_source().unwrap(), None);
        assert_eq!(monitor.level(), StorageWatermarkLevel::Normal);

        for i in 0..5u32 {
            let rec = format!("phase1-noncrit-{i}").into_bytes();
            let (dec, _) = append_durable_prioritized(
                &mut watermarked_wal,
                &clock,
                WritePriority::NonCritical,
                &[&rec],
            )
            .expect("normal non-critical WAL write succeeds");
            assert_eq!(dec, WatermarkDecision::Allow);
            committed_wal_records.push(rec);

            let crit = format!("phase1-crit-{i}").into_bytes();
            let (dec, _) = append_durable_prioritized(
                &mut watermarked_wal,
                &clock,
                WritePriority::Critical,
                &[&crit],
            )
            .expect("normal critical WAL write succeeds");
            assert_eq!(dec, WatermarkDecision::Allow);
            committed_wal_records.push(crit);
        }

        // -----------------------------------------------------------------
        // Phase 2 (Cross 80% Warn): Warn event automatically evicts cached blobs.
        // -----------------------------------------------------------------
        while usage_percent(disk.used(), TOTAL_BYTES) < 80 {
            blob_seq += 1;
            let mut payload = vec![0u8; BLOB_PAYLOAD_LEN];
            payload[0..4].copy_from_slice(&blob_seq.to_be_bytes());
            payload[4..8].copy_from_slice(b"WARN");
            cache
                .put_cached(ns, ks, 1, &payload)
                .expect("push past 80%");
        }
        let used_at_warn = disk.used();
        assert!(usage_percent(used_at_warn, TOTAL_BYTES) >= 80);

        let warn_ev = monitor
            .poll_source()
            .unwrap()
            .expect("crossing 80% must emit Warn event");
        assert_eq!(warn_ev.previous, StorageWatermarkLevel::Normal);
        assert_eq!(warn_ev.current, StorageWatermarkLevel::Warn);
        assert!(warn_ev.usage_pct >= 80);

        // Listener evicted LRU cached blobs from SimDisk, reclaiming real disk bytes.
        assert!(evict_listener.evictions_triggered() >= 1);
        assert!(evict_listener.reclaimed_bytes_total() > 0);
        assert!(
            disk.used() < wm_cfg.warn_bytes(),
            "cached blob eviction must bring disk usage back below 80% (used={}, warn={})",
            disk.used(),
            wm_cfg.warn_bytes()
        );
        // Pinned blobs survive eviction untouched.
        for (blob_ref, expected) in &pinned_blobs {
            assert_eq!(cache.get_verified(blob_ref).unwrap(), *expected);
        }
        // Re-polling after eviction recovers cleanly to Normal below 78%.
        let recov_ev = monitor
            .poll_source()
            .unwrap()
            .expect("dropping below 78% recovers Warn -> Normal");
        assert_eq!(recov_ev.previous, StorageWatermarkLevel::Warn);
        assert_eq!(recov_ev.current, StorageWatermarkLevel::Normal);

        // -----------------------------------------------------------------
        // Phase 3 (Drive past 90% Shed): non-critical sheds, critical stays alive!
        // -----------------------------------------------------------------
        while usage_percent(disk.used(), TOTAL_BYTES) < 90 {
            blob_seq += 1;
            let mut payload = vec![0u8; BLOB_PAYLOAD_LEN];
            payload[0..4].copy_from_slice(&blob_seq.to_be_bytes());
            payload[4..8].copy_from_slice(b"CRIT");
            let blob_ref = cache
                .put_pinned(ns, ks, 1, &payload)
                .expect("put pinned while approaching 90%");
            pinned_blobs.push((blob_ref, payload));
            let _ = monitor.poll_source().unwrap();
        }
        let _ = monitor.poll_source().unwrap();
        assert_eq!(monitor.level(), StorageWatermarkLevel::Shed);
        assert!(usage_percent(disk.used(), TOTAL_BYTES) >= 90);
        assert_eq!(
            cache.evictable_bytes(),
            0,
            "all evictable cached blobs should have been drained before hitting 90% Shed"
        );

        // Non-critical WAL writes MUST shed cleanly with typed WatermarkShedError.
        let non_crit_shed = append_durable_prioritized(
            &mut watermarked_wal,
            &clock,
            WritePriority::NonCritical,
            &[b"must-be-shed-at-90-pct"],
        )
        .expect_err("non-critical WAL write must shed at >= 90%");
        assert!(matches!(
            non_crit_shed,
            WatermarkedWalError::Shed(WatermarkShedError { shed_pct: 90, .. })
        ));
        assert!(
            !watermarked_wal.inner().is_stopped(),
            "shedding non-critical writes must never halt the WAL"
        );

        // Non-critical off-WAL blob writes MUST shed cleanly too.
        let blob_shed = watermarked_blobs
            .put_non_critical(disk.used(), ns, ks, 1, &[0xee; 4096])
            .expect_err("non-critical blob write must shed at >= 90%");
        assert!(matches!(
            blob_shed,
            BlobWatermarkError::Shed { shed_pct: 90, .. }
        ));

        // PriorityAdmissionController paired with monitor also sheds non-critical
        // while keeping critical online traffic admitted.
        let mut pa = PriorityAdmissionController::<u32>::new(PriorityAdmissionConfig::default())
            .with_storage_watermark(Arc::clone(&monitor));
        assert!(matches!(
            pa.admit_with_criticality(
                AdmissionClass::BackgroundCatchUp,
                WriteCriticality::NonCritical,
                ns,
                256,
                1,
            ),
            Err(err) if matches!(err.reason, AdmissionShedReason::StorageWatermark(_))
        ));
        pa.admit_with_criticality(
            AdmissionClass::Online,
            WriteCriticality::Critical,
            ns,
            256,
            2,
        )
        .expect("critical online admission stays alive at >= 90%");

        // Critical WAL commits continue succeeding in reserved 10% headroom!
        for i in 0..8u32 {
            let rec = format!("phase3-critical-at-90pct-{i}").into_bytes();
            let (dec, _) = append_durable_prioritized(
                &mut watermarked_wal,
                &clock,
                WritePriority::Critical,
                &[&rec],
            )
            .expect("critical WAL commit must succeed at >= 90% full");
            assert_eq!(dec, WatermarkDecision::EvictAndAllow);
            committed_wal_records.push(rec);
        }

        // Critical pinned blob writes also succeed at >= 90% full.
        for i in 0..2u32 {
            let mut payload = vec![0x7c; 4096];
            payload[0..4].copy_from_slice(&(90_000 + i).to_be_bytes());
            let (crit_ref, _) = watermarked_blobs
                .put_critical(disk.used(), ns, ks, 1, &payload)
                .expect("critical blob write must succeed at >= 90%");
            pinned_blobs.push((crit_ref, payload));
        }

        // -----------------------------------------------------------------
        // Phase 4: Sudden SimDisk::crash() power loss at >= 90% full!
        // -----------------------------------------------------------------
        let in_flight_payload = b"in-flight-unsynced-at-crash".to_vec();
        let mut in_flight_records = Records::new();
        in_flight_records.push(&in_flight_payload);
        let crash_dec = watermarked_wal
            .begin_append_with_priority(WritePriority::Critical, &in_flight_records)
            .expect("start unsynced critical append right before power loss");
        assert_eq!(crash_dec, WatermarkDecision::EvictAndAllow);

        assert!(
            usage_percent(disk.used(), TOTAL_BYTES) >= 90,
            "disk must still be >= 90% full at power-loss injection"
        );
        // Sudden power loss without closing or syncing the in-flight batch!
        disk.crash();
        drop(watermarked_wal);
        drop(watermarked_blobs);
        drop(cache);

        // Verify disk remains >= 90% full after crash and recovers cleanly.
        assert!(
            usage_percent(disk.used(), TOTAL_BYTES) >= 90,
            "post-crash disk usage must remain >= 90% (got {}%)",
            usage_percent(disk.used(), TOTAL_BYTES)
        );
        let mut recovered_wal = Wal::open(disk.dir("wal"), wal_cfg.clone())
            .expect("WAL must recover cleanly after power loss at >= 90% full");

        let mut replayed: Vec<(Lsn, Vec<u8>)> = Vec::new();
        recovered_wal
            .replay(Lsn(1), &mut |lsn, payload| {
                replayed.push((lsn, payload.to_vec()));
                Ok(())
            })
            .expect("replay after crash at >= 90% full");

        assert!(
            replayed.len() == committed_wal_records.len()
                || replayed.len() == committed_wal_records.len() + 1,
            "seed {seed}: expected {} or {} replayed records, got {}",
            committed_wal_records.len(),
            committed_wal_records.len() + 1,
            replayed.len()
        );
        for (idx, expected) in committed_wal_records.iter().enumerate() {
            assert_eq!(replayed[idx].0, Lsn((idx + 1) as u64));
            assert_eq!(
                &replayed[idx].1, expected,
                "seed {seed}: durable record {idx} lost or corrupted across >= 90% crash"
            );
        }
        if replayed.len() == committed_wal_records.len() + 1 {
            assert_eq!(replayed.last().unwrap().1, in_flight_payload);
            committed_wal_records.push(in_flight_payload);
        }

        // Verify every critical pinned blob survived the power loss intact.
        let recovered_blobs = ContentAddressedBlobStore::open(disk.dir("blobs"));
        for (blob_ref, expected) in &pinned_blobs {
            assert_eq!(
                recovered_blobs
                    .get_verified(blob_ref)
                    .expect("pinned blob intact after >= 90% power loss"),
                *expected
            );
        }

        // Verify post-recovery watermark enforcement and uninterrupted critical commits!
        let post_monitor = Arc::new(
            StorageWatermarkMonitor::with_source(
                wm_cfg,
                Arc::new(SimDiskUsage::new(disk.clone(), TOTAL_BYTES)),
            )
            .expect("valid post-crash monitor"),
        );
        let post_ev = post_monitor
            .poll_source()
            .unwrap()
            .expect("post-crash monitor immediately detects >= 90% Shed");
        assert_eq!(post_ev.current, StorageWatermarkLevel::Shed);

        let mut post_wal = WatermarkedWal::new(recovered_wal, Arc::clone(&post_monitor));

        // Non-critical still sheds after crash recovery at >= 90%.
        let post_shed = append_durable_prioritized(
            &mut post_wal,
            &clock,
            WritePriority::NonCritical,
            &[b"post-crash-noncrit-shed"],
        )
        .expect_err("post-crash non-critical write must still shed at >= 90%");
        assert!(matches!(post_shed, WatermarkedWalError::Shed(_)));

        // Critical commits continue uninterrupted post-recovery!
        for i in 0..5u32 {
            let rec = format!("phase4-post-crash-critical-{i}").into_bytes();
            let (dec, lsn) =
                append_durable_prioritized(&mut post_wal, &clock, WritePriority::Critical, &[&rec])
                    .expect("post-crash critical WAL commit must continue uninterrupted");
            assert_eq!(dec, WatermarkDecision::EvictAndAllow);
            committed_wal_records.push(rec);
            assert_eq!(lsn, Lsn(committed_wal_records.len() as u64));
        }

        // Final full replay verifies complete unbroken LSN continuity.
        let mut final_records = Vec::new();
        post_wal
            .inner_mut()
            .replay(Lsn(1), &mut |lsn, payload| {
                final_records.push((lsn, payload.to_vec()));
                Ok(())
            })
            .expect("final replay succeeds");
        assert_eq!(final_records.len(), committed_wal_records.len());
        for (idx, expected) in committed_wal_records.iter().enumerate() {
            assert_eq!(final_records[idx].0, Lsn((idx + 1) as u64));
            assert_eq!(&final_records[idx].1, expected);
        }

        let events = recorded_events.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            events
                .iter()
                .any(|e| e.current == StorageWatermarkLevel::Warn),
            "must have emitted Warn event at 80%"
        );
        assert!(
            events
                .iter()
                .any(|e| e.current == StorageWatermarkLevel::Shed),
            "must have emitted Shed event at 90%"
        );
    }
}

#[test]
fn watermark_hysteresis_config_validation_and_os_path_probe() {
    assert_eq!(
        StorageWatermarkConfig::new(0).validate(),
        Err(WatermarkConfigError::ZeroTotalBytes)
    );
    assert_eq!(
        StorageWatermarkConfig::new(1_000)
            .with_thresholds(85, 85)
            .validate(),
        Err(WatermarkConfigError::InvalidThresholds {
            warn_pct: 85,
            shed_pct: 85,
        })
    );

    let cfg = StorageWatermarkConfig::new(10_000).with_hysteresis_pct(2);
    let monitor = StorageWatermarkMonitor::new(cfg).unwrap();
    let count = Arc::new(Mutex::new(0usize));
    let count_ref = Arc::clone(&count);
    monitor.add_listener(Arc::new(CallbackWatermarkListener::new(move |_| {
        *count_ref.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    })));

    assert!(monitor.evaluate(8_000).is_some()); // Normal -> Warn
    // Oscillate around 80% inside hysteresis band [78%, 89%]: zero transitions.
    for used in [7_900, 8_050, 7_800, 8_200, 7_850, 8_999] {
        assert!(monitor.evaluate(used).is_none());
    }
    assert!(monitor.evaluate(9_000).is_some()); // Warn -> Shed
    // Oscillate around 90% inside hysteresis band [88%, 100%]: zero transitions.
    for used in [8_900, 9_100, 8_800, 9_500, 8_850] {
        assert!(monitor.evaluate(used).is_none());
    }
    assert!(monitor.evaluate(8_700).is_some()); // Shed -> Warn
    assert!(monitor.evaluate(7_700).is_some()); // Warn -> Normal
    assert_eq!(*count.lock().unwrap_or_else(|e| e.into_inner()), 4);

    // Real OS statfs/statvfs integration via PathDiskUsage.
    let probe = PathDiskUsage::new(std::env::temp_dir(), u64::MAX / 2);
    assert!(probe.free_bytes().expect("temp_dir free_bytes") > 0);
    let sample = zr_wal::DiskUsageSource::sample(&probe).expect("sample temp_dir");
    assert_eq!(sample.total_bytes, u64::MAX / 2);
}
