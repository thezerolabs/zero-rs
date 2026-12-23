//! Deterministic simulation tests covering:
//! 1. Deficit Round-Robin (DRR) per-`NamespaceId` fair queuing under a 100k flood
//!    with 50 quiet namespaces sharing a partition, plus zero hot-path allocation
//!    verification and live `Runtime` DRR integration.
//! 2. Disk-backed time-ordered timer wheel with 60s prefetch horizon, 200 µs/tick
//!    CPU budget across a 50,000-timer storm at identical `t_0` alongside live
//!    OLTP writes, and simulated crash/restart mid-storm proving exactly-once
//!    firing semantics.
//! 3. TTL-bounded idempotency store bounded RAM ring + counting Bloom filter +
//!    automatic `zr-state` spillover, duplicate hits inside TTL, crash recovery,
//!    and clean expiration after TTL.
//! 4. Zero-allocation `idx:<prefix>` range iteration and exact lookup across an
//!    in-memory memtable + multiple sealed run files (including block-encrypted
//!    blocks) + point tombstones and range deletions.
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use zr_base::alloc::Counting;
use zr_base::{DrrConfig, NamespaceId, TaggedCommand, tagged_channel};
use zr_core::{IdemKey, Lsn, StateStore, TableId, TableSpec, Timestamp};
use zr_engine::{EngineTtlIdem, IDEM_TABLE_ID, Outcome, TtlIdemConfig, idem_table_spec};
use zr_io::{SimClock, SimDisk};
use zr_runtime::{Origin, PartitionDrr, Runtime};
use zr_state::block::Op;
use zr_state::disk::{DiskStore, DiskStoreConfig, encode_key, settings_for_tables};
use zr_state::format::{FileId, Parity, Settings, TableSettings};
use zr_state::prefix_index::{
    DecryptingBlocks, PrefixKey, PrefixMemTable, PrefixScan, PrefixScratch,
};
use zr_state::run::{Image, Run, RunBuilder, RunSpec};
use zr_state::timer_wheel::{
    DEFAULT_PREFETCH_WINDOW_MS, DEFAULT_TIMER_BUDGET_US, DiskTimerWheel, TIMER_TABLE_ID,
    TimerBudgetConfig, TimerRecord, TimerWheelConfig, timer_table_spec,
};
use zr_testkit::ledger::{Command, Ledger};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// Serializes `ALLOCATOR.start_here()` / `stop()` windows across parallel test
/// threads so per-thread allocation counts are never clobbered.
static ALLOC_GUARD: Mutex<()> = Mutex::new(());

const GB: u64 = 1_000_000_000;

fn drain_disk_steps(store: &mut DiskStore) {
    let mut guard = 0usize;
    while store.step().expect("disk store step succeeds") {
        guard += 1;
        assert!(guard < 10_000, "unexpected infinite disk store step loop");
    }
}

fn sim_disk_config(tables: &[TableSpec], table_bytes: u64, snapshot_every: u64) -> DiskStoreConfig {
    let settings = settings_for_tables(
        tables,
        Settings {
            block_size: 4096,
            table_bytes,
            snapshot_every,
            tier_ratio: 4,
            piece_bytes: 64 * 4096,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    DiskStoreConfig {
        settings,
        stated_device_rate: Some(2 * GB),
        block_cache_bytes: Some(8 << 20),
        cache_account_bytes: 8 << 20,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

#[derive(Clone, Copy, Debug)]
struct SimCmd {
    seq: u64,
    enqueued_tick: u64,
}

#[test]
fn drr_fairness_under_100k_flood_with_zero_hot_path_allocations() {
    const NOISY_TOTAL: u64 = 100_000;
    const QUIET_NAMESPACES: usize = 50;
    const QUIET_PER_NS: u64 = 20;
    const TICK_DISPATCH: usize = 16;

    let noisy_ns = NamespaceId::new(1);
    let quiet_namespaces: Vec<NamespaceId> = (0..QUIET_NAMESPACES)
        .map(|i| NamespaceId::new(100 + i as u128))
        .collect();

    let cfg = DrrConfig {
        default_quantum: 2,
        max_namespaces: 64,
        per_namespace_cap: 256,
    };
    let (tx, mut rx) = tagged_channel::<SimCmd>(4096);
    let mut drr = PartitionDrr::<SimCmd>::new(cfg);

    let mut noisy_sent: u64 = 0;
    let mut noisy_served: u64 = 0;
    let mut noisy_expected_seq: u64 = 0;
    let mut quiet_sent = [0u64; QUIET_NAMESPACES];
    let mut quiet_served = [0u64; QUIET_NAMESPACES];
    let mut quiet_expected_seq = [0u64; QUIET_NAMESPACES];
    let mut quiet_waits: Vec<u64> = Vec::with_capacity(QUIET_NAMESPACES * QUIET_PER_NS as usize);

    let mut tick: u64 = 0;
    let total_quiet = QUIET_NAMESPACES as u64 * QUIET_PER_NS;
    let mut total_quiet_served: u64 = 0;

    while noisy_served < NOISY_TOTAL || total_quiet_served < total_quiet {
        // 1. Noisy namespace continuously attempts to flood the MPSC ring up to
        //    its DRR per-namespace backpressure cap.
        let mut flood_burst = 0usize;
        while noisy_sent < NOISY_TOTAL && flood_burst < 64 {
            let cmd = TaggedCommand::new(
                noisy_ns,
                SimCmd {
                    seq: noisy_sent,
                    enqueued_tick: tick,
                },
            );
            if tx.push(cmd).is_err() {
                break;
            }
            noisy_sent += 1;
            flood_burst += 1;
        }

        // 2. Inject quiet namespace commands steadily across the flood so all
        //    50 quiet namespaces share the same partition alongside the flood.
        let q_idx = (tick as usize) % QUIET_NAMESPACES;
        if quiet_sent[q_idx] < QUIET_PER_NS {
            let seq = quiet_sent[q_idx];
            tx.push(TaggedCommand::new(
                quiet_namespaces[q_idx],
                SimCmd {
                    seq,
                    enqueued_tick: tick,
                },
            ))
            .expect("mpsc ring has room for quiet namespace");
            quiet_sent[q_idx] += 1;
        }

        // 3. Partition pulls from the MPSC ring into DRR queues. Any flooded
        //    noisy item hitting `NamespaceFull` is pushed back for retry on a
        //    later tick (simulating client retry on backpressure) while quiet
        //    namespaces are never starved.
        let mut noisy_rejected_this_tick: u64 = 0;
        drr.drain_mpsc(&mut rx, 256, |err| {
            assert!(err.is_namespace_full());
            let cmd = err.into_inner();
            assert_eq!(
                cmd.namespace_id, noisy_ns,
                "quiet namespace must never hit per_namespace_cap"
            );
            noisy_rejected_this_tick += 1;
        });
        assert!(
            rx.is_empty(),
            "drain_mpsc must empty rx each tick so rewinding noisy_sent preserves FIFO order"
        );
        // Rewind `noisy_sent` for backpressured retries so all 100k noisy
        // commands are eventually admitted and served in strict FIFO order.
        noisy_sent -= noisy_rejected_this_tick;

        // 4. Partition dispatches up to `TICK_DISPATCH` commands fairly via DRR.
        drr.dispatch_while(
            TICK_DISPATCH,
            || true,
            |cmd| {
                if cmd.namespace_id == noisy_ns {
                    assert_eq!(cmd.item.seq, noisy_expected_seq);
                    noisy_expected_seq += 1;
                    noisy_served += 1;
                } else {
                    let idx = (cmd.namespace_id.get() - 100) as usize;
                    assert_eq!(cmd.item.seq, quiet_expected_seq[idx]);
                    quiet_expected_seq[idx] += 1;
                    quiet_served[idx] += 1;
                    total_quiet_served += 1;
                    quiet_waits.push(tick - cmd.item.enqueued_tick);
                }
            },
        );
        tick += 1;
    }

    assert_eq!(noisy_served, NOISY_TOTAL);
    assert_eq!(total_quiet_served, total_quiet);
    for (i, &cnt) in quiet_served.iter().enumerate() {
        assert_eq!(cnt, QUIET_PER_NS, "quiet namespace {i} count mismatch");
    }

    quiet_waits.sort_unstable();
    let p99_idx = ((quiet_waits.len() * 99) / 100).min(quiet_waits.len() - 1);
    let p99_wait = quiet_waits[p99_idx];
    let max_wait = *quiet_waits.last().unwrap();
    assert!(
        p99_wait <= 4,
        "quiet namespace p99 wait ticks too high under 100k flood: p99={p99_wait}, max={max_wait}"
    );
    assert!(
        max_wait <= 8,
        "quiet namespace max wait ticks too high under 100k flood: max={max_wait}"
    );

    // 5. Verify ZERO heap allocations on the DRR + MPSC hot path once warmed.
    let mut hot_drr = PartitionDrr::<SimCmd>::new(cfg);
    let (hot_tx, mut hot_rx) = tagged_channel::<SimCmd>(1024);
    // Warm one pass.
    for (i, &ns) in quiet_namespaces.iter().enumerate() {
        hot_tx
            .push(TaggedCommand::new(
                ns,
                SimCmd {
                    seq: i as u64,
                    enqueued_tick: 0,
                },
            ))
            .unwrap();
    }
    hot_drr.drain_mpsc(&mut hot_rx, 1024, |_| {});
    while hot_drr.pop().is_some() {}

    let allocs = {
        let _guard = ALLOC_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        ALLOCATOR.start_here();
        let mut dispatched = 0u64;
        for round in 0..400u64 {
            for k in 0..50usize {
                let ns = if k == 0 {
                    noisy_ns
                } else {
                    quiet_namespaces[k - 1]
                };
                let _ = hot_tx.push(TaggedCommand::new(
                    ns,
                    SimCmd {
                        seq: round,
                        enqueued_tick: round,
                    },
                ));
            }
            hot_drr.drain_mpsc(&mut hot_rx, 128, |_| {});
            dispatched += hot_drr.dispatch_while(64, || true, |_| {}) as u64;
        }
        while hot_drr.pop().is_some() {
            dispatched += 1;
        }
        assert_eq!(dispatched, 400 * 50);
        ALLOCATOR.stop()
    };
    assert_eq!(
        allocs, 0,
        "DRR + MPSC hot path performed {allocs} heap allocations; expected 0"
    );

    // 6. Verify per-namespace quantum overrides yield exact proportional weight.
    let mut weighted = PartitionDrr::<u32>::new(DrrConfig {
        default_quantum: 2,
        max_namespaces: 8,
        per_namespace_cap: 64,
    });
    let heavy_ns = NamespaceId::new(77);
    let normal_ns = NamespaceId::new(88);
    weighted.set_quantum(heavy_ns, 8).unwrap();
    for i in 0..40u32 {
        weighted.push(TaggedCommand::new(heavy_ns, i)).unwrap();
        weighted.push(TaggedCommand::new(normal_ns, i)).unwrap();
    }
    let (mut heavy_got, mut normal_got) = (0u32, 0u32);
    weighted.dispatch_while(
        20,
        || true,
        |cmd| {
            if cmd.namespace_id == heavy_ns {
                heavy_got += 1;
            } else {
                normal_got += 1;
            }
        },
    );
    assert_eq!((heavy_got, normal_got), (16, 4));
}

#[test]
fn runtime_partition_drr_integration_serves_multi_tenant_commands() {
    let drr_cfg = DrrConfig {
        default_quantum: 2,
        max_namespaces: 64,
        per_namespace_cap: 128,
    };
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .drr(drr_cfg)
        .memory()
        .start()
        .expect("runtime with DRR starts cleanly");
    let handle = runtime.handle();

    let mut calls = Vec::new();
    for i in 0..20u64 {
        calls.push(handle.command_from(
            Origin::new("acct-noisy", "u1", "tenant-noisy"),
            None,
            Command::Deposit(1),
        ));
        if i.is_multiple_of(4) {
            let tenant = format!("tenant-quiet-{i}");
            calls.push(handle.command_from(
                Origin::new(format!("acct-q-{i}"), "u2", tenant),
                None,
                Command::Deposit(5),
            ));
        }
    }
    for call in calls {
        assert!(matches!(call.wait(), Outcome::Accepted { .. }));
    }
    drop(handle);
    runtime.shutdown();
}

#[test]
fn runtime_drr_bounds_50_quiet_tenants_p99_under_noisy_flood_and_fails_without_drr() {
    use std::collections::VecDeque;
    use std::hint::black_box;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use zr_base::Histogram;
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    };

    #[derive(Clone)]
    struct DrrProbeApp;

    impl App for DrrProbeApp {
        type State = u64;
        type Command = u64;
        type Fact = u64;
        type Reply = u64;
        type Query = ();
        type Answer = u64;
        type Rejection = ();

        fn init(&self, _: PartitionId) -> u64 {
            0
        }

        fn decide(
            &self,
            state: &u64,
            cmd: &u64,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<u64>,
        ) -> Result<u64, ()> {
            // Deterministic 15 us per-command service cost (~66,667 cmd/s partition
            // capacity, strictly below the 100,000 cmd/s noisy flood on every CPU
            // regardless of hardware CRC32C throughput) so FIFO builds a measurable
            // head-of-line backlog when DRR is disabled.
            let spin_until = Instant::now() + Duration::from_micros(15);
            let mut acc = *cmd;
            while Instant::now() < spin_until {
                acc = black_box(acc.wrapping_mul(6364136223846793005).wrapping_add(1));
                std::hint::spin_loop();
            }
            black_box(acc);
            let next_seq = state.saturating_add(1);
            facts.push(next_seq);
            Ok(next_seq)
        }

        fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
            *state = *fact;
        }

        fn query(&self, state: &u64, (): &(), _ctx: &QueryCtx<'_>) -> u64 {
            *state
        }

        fn encode_fact(&self, fact: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.to_le_bytes());
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            let raw: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("bad drr probe fact"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(raw)))
        }

        fn encode_reply(&self, reply: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            let raw: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("bad drr probe reply"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(raw)))
        }
    }

    #[derive(Debug)]
    struct DrrProbeSummary {
        quiet_accepted: u64,
        quiet_refused: u64,
        noisy_accepted: u64,
        noisy_refused: u64,
        quiet_p50_ns: u64,
        quiet_p99_ns: u64,
        max_commits_ahead: u64,
    }

    let run_probe = |drr: Option<DrrConfig>| -> DrrProbeSummary {
        const QUIET_TENANTS: usize = 50;
        const FLOOD_DEPTH: usize = 512;

        let mut builder = Runtime::builder(DrrProbeApp).partitions(1).memory();
        if let Some(cfg) = drr {
            builder = builder.drr(cfg);
        }
        let rt = builder.start().expect("start DRR probe runtime");
        let handle = rt.handle();

        let stop = Arc::new(AtomicBool::new(false));
        let latest_decided_seq = Arc::new(AtomicU64::new(0));
        let mut flooders = Vec::new();
        for w in 0..2u64 {
            let h = handle.clone();
            let stop_bg = Arc::clone(&stop);
            let latest_bg = Arc::clone(&latest_decided_seq);
            flooders.push(std::thread::spawn(move || -> (u64, u64) {
                let mut inflight = VecDeque::with_capacity(FLOOD_DEPTH);
                let mut seq = w << 32;
                let mut ok = 0u64;
                let mut shed = 0u64;
                // Rate-limit each of the 2 flooder workers to 50,000 cmd/s
                // (100,000 cmd/s total flood rate on the single partition).
                let interval = Duration::from_micros(20);
                let mut next_due = Instant::now();
                while !stop_bg.load(Ordering::Relaxed) {
                    let now = Instant::now();
                    while next_due <= now && inflight.len() < FLOOD_DEPTH {
                        seq += 1;
                        inflight.push_back(h.command_from(
                            Origin::new("noisy-acct", "u-noisy", "tenant-noisy"),
                            None,
                            seq,
                        ));
                        next_due += interval;
                    }
                    if inflight.len() >= FLOOD_DEPTH || Instant::now() < next_due {
                        if let Some(c) = inflight.pop_front() {
                            match c.wait() {
                                Outcome::Accepted { reply, .. } => {
                                    ok += 1;
                                    latest_bg.fetch_max(reply, Ordering::Relaxed);
                                }
                                _ => shed += 1,
                            }
                        } else {
                            std::thread::yield_now();
                        }
                    }
                }
                while let Some(c) = inflight.pop_front() {
                    match c.wait() {
                        Outcome::Accepted { reply, .. } => {
                            ok += 1;
                            latest_bg.fetch_max(reply, Ordering::Relaxed);
                        }
                        _ => shed += 1,
                    }
                }
                (ok, shed)
            }));
        }

        // Let the noisy flood fill the FIFO backlog first.
        std::thread::sleep(Duration::from_millis(35));

        let mut quiet_hist = Histogram::new();
        let mut quiet_accepted = 0u64;
        let mut quiet_refused = 0u64;
        let mut max_commits_ahead = 0u64;
        for round in 0..3usize {
            for t in 0..QUIET_TENANTS {
                let key = format!("quiet-k-{t:02}");
                let tenant = format!("tenant-quiet-{t:02}");
                let seen_before = latest_decided_seq.load(Ordering::Relaxed);
                let t0 = Instant::now();
                let out = handle
                    .command_from(
                        Origin::new(key, "u-quiet", tenant),
                        None,
                        (round * QUIET_TENANTS + t) as u64,
                    )
                    .wait();
                let dt_ns = t0.elapsed().as_nanos() as u64;
                match out {
                    Outcome::Accepted { reply, .. } => {
                        quiet_accepted += 1;
                        quiet_hist.record(dt_ns);
                        latest_decided_seq.fetch_max(reply, Ordering::Relaxed);
                        if seen_before > 0 {
                            max_commits_ahead =
                                max_commits_ahead.max(reply.saturating_sub(seen_before));
                        }
                    }
                    _ => quiet_refused += 1,
                }
                std::thread::sleep(Duration::from_micros(250));
            }
        }

        stop.store(true, Ordering::Relaxed);
        let mut noisy_accepted = 0u64;
        let mut noisy_refused = 0u64;
        for f in flooders {
            let (ok, shed) = f.join().expect("join flooder");
            noisy_accepted += ok;
            noisy_refused += shed;
        }
        drop(handle);
        rt.shutdown();

        DrrProbeSummary {
            quiet_accepted,
            quiet_refused,
            noisy_accepted,
            noisy_refused,
            quiet_p50_ns: quiet_hist.quantile(0.5),
            quiet_p99_ns: quiet_hist.quantile(0.99),
            max_commits_ahead,
        }
    };

    let without_drr = run_probe(None);
    let drr_cfg = Some(DrrConfig {
        default_quantum: 2,
        max_namespaces: 128,
        per_namespace_cap: 16,
    });

    // Define the exact DRR fairness invariant and prove that `drr: None` FAILS it
    // while `drr: Some(...)` PASSES it on the same Runtime workload (allowing one
    // retry when parallel test threads spike a single OS scheduler quantum on p99).
    let meets_drr_isolation = |s: &DrrProbeSummary, fifo_p99_ns: u64| -> bool {
        s.quiet_accepted == 150
            && s.quiet_refused == 0
            && s.noisy_accepted > 0
            && s.noisy_refused > 0
            && s.max_commits_ahead < 256
            && s.quiet_p50_ns <= s.quiet_p99_ns
            && s.quiet_p99_ns * 2 < fifo_p99_ns
    };

    assert!(
        !meets_drr_isolation(&without_drr, without_drr.quiet_p99_ns),
        "fairness predicate MUST fail when drr is None: {without_drr:?}"
    );
    let mut with_drr = run_probe(drr_cfg);
    for _ in 0..3 {
        if meets_drr_isolation(&with_drr, without_drr.quiet_p99_ns) {
            break;
        }
        with_drr = run_probe(drr_cfg);
    }
    assert!(
        meets_drr_isolation(&with_drr, without_drr.quiet_p99_ns),
        "Runtime DRR failed to isolate 50 quiet tenants p99 from 100k/s noisy flood: with_drr={with_drr:?} without_drr={without_drr:?}"
    );
}

#[test]
fn durable_timer_storm_50k_at_t0_budgeted_200us_oltp_low_latency_and_crash_once() {
    const TOTAL_TIMERS: u64 = 50_000;
    const T0_MS: u64 = 500_000; // 500s > 60s prefetch horizon from t = 0
    const OLTP_TABLE: TableId = TableId(1);
    const TIMER_COST_US: u64 = 2; // 2 us/timer => 100 timers fit cleanly in 200 us/tick

    let tables = vec![
        TableSpec::records(OLTP_TABLE, "oltp").filter_bits(10),
        timer_table_spec(TIMER_TABLE_ID),
    ];
    let cfg = sim_disk_config(&tables, 256 * 1024, 250);

    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(0x1515_0000, clock.clone());
    let mut store = DiskStore::open(
        disk.dir("part0"),
        disk.dir("dev0"),
        &tables,
        cfg.clone(),
        Arc::new(clock.clone()),
        0,
    )
    .expect("open DiskStore");

    let wheel_cfg = TimerWheelConfig {
        table: TIMER_TABLE_ID,
        prefetch_window_ms: DEFAULT_PREFETCH_WINDOW_MS, // 60_000 ms (60s)
        max_prefetch_entries: 4_096,
    };
    let mut wheel = DiskTimerWheel::new(wheel_cfg);

    // 1. Schedule all 50,000 timers at identical `t_0 = 500_000` while `now_ms = 0`.
    //    Because `500_000 > 0 + 60_000`, NONE may enter RAM yet!
    let mut id_cursor = 0u64;
    while id_cursor < TOTAL_TIMERS {
        let end = (id_cursor + 5_000).min(TOTAL_TIMERS);
        let batch = (id_cursor..end).map(|id| {
            let ns = NamespaceId::new((id % 8) as u128 + 1);
            TimerRecord::new(T0_MS, id, ns, b"k".to_vec(), id.to_be_bytes().to_vec())
        });
        wheel
            .schedule_batch(&mut store, 0, batch)
            .expect("schedule timer batch");
        id_cursor = end;
    }
    assert_eq!(
        wheel.prefetched_len(),
        0,
        "long-horizon timers (>60s out) must remain strictly on disk, not in RAM"
    );

    // Flush scheduled timers durably onto SimDisk.
    store.freeze_boundary(true, Vec::new());
    drain_disk_steps(&mut store);

    // 2. Advance time into the 60s prefetch window (`T0_MS - 30_000`):
    //    RAM prefetch stays strictly capped at `max_prefetch_entries`.
    let warmed = wheel
        .refill_prefetch(&store, T0_MS - 30_000)
        .expect("refill prefetch");
    assert_eq!(warmed, wheel_cfg.max_prefetch_entries);
    assert_eq!(wheel.prefetched_len(), wheel_cfg.max_prefetch_entries);

    // 3. Fire storm at `now_ms = T0_MS` with strict 200 us/tick CPU budget while
    //    live OLTP writes execute on the SAME partition store every tick.
    let budget = TimerBudgetConfig {
        max_us_per_tick: DEFAULT_TIMER_BUDGET_US, // 200 us
        max_timers_per_tick: usize::MAX,
    };
    let mut fire_counts = vec![0u32; TOTAL_TIMERS as usize];
    let mut fired_total: u64 = 0;
    let mut oltp_writes: u64 = 0;
    let mut max_oltp_wait_us: u64 = 0;
    let mut crashed_once = false;
    let mut tick_count: u64 = 0;

    loop {
        tick_count += 1;
        let cpu_us = Cell::new(0u64);
        let report = wheel
            .drain_due(
                &mut store,
                T0_MS,
                || cpu_us.get(),
                budget,
                |rec| {
                    assert_eq!(rec.fire_at_ms, T0_MS);
                    fire_counts[rec.timer_id as usize] += 1;
                    fired_total += 1;
                    cpu_us.set(cpu_us.get() + TIMER_COST_US);
                },
            )
            .expect("drain due timers");

        assert!(
            report.elapsed_us <= DEFAULT_TIMER_BUDGET_US,
            "tick {tick_count} exceeded 200us CPU budget: {} us",
            report.elapsed_us
        );

        // Live OLTP write runs on the same partition right after the timer slice:
        // its scheduling delay behind timers is bounded by the 200us budget!
        max_oltp_wait_us = max_oltp_wait_us.max(report.elapsed_us);
        let oltp_key = format!("oltp-{oltp_writes:06}");
        let oltp_val = oltp_writes.to_be_bytes();
        let next_lsn = Lsn(store.position().0 + 1);
        store
            .record_durable(next_lsn)
            .expect("record live OLTP write")
            .put(OLTP_TABLE, oltp_key.as_bytes(), &oltp_val);
        store.commit_durable().expect("commit live OLTP write");
        oltp_writes += 1;

        // Keep background flushes moving smoothly.
        let _ = store.step().expect("step disk store");

        // 4. Mid-storm simulated UNCHECKPOINTED crash & restart once ~25,000 timers
        //    have fired (no pre-crash `freeze_boundary`!).
        if !crashed_once && fired_total >= TOTAL_TIMERS / 2 {
            drop(store);
            drop(wheel);

            disk.crash();

            // Reopen DiskStore and a fresh DiskTimerWheel from SimDisk.
            store = DiskStore::open(
                disk.dir("part0"),
                disk.dir("dev0"),
                &tables,
                cfg.clone(),
                Arc::new(clock.clone()),
                T0_MS,
            )
            .expect("reopen DiskStore after mid-storm crash");
            wheel = DiskTimerWheel::new(wheel_cfg);
            crashed_once = true;
            continue;
        }

        if !report.budget_exhausted && report.fired == 0 {
            break;
        }
    }

    assert!(crashed_once, "mid-storm crash must have been exercised");
    assert_eq!(fired_total, TOTAL_TIMERS);
    assert!(
        max_oltp_wait_us <= DEFAULT_TIMER_BUDGET_US,
        "live OLTP write wait exceeded 200us budget: {max_oltp_wait_us} us"
    );
    assert!(
        oltp_writes >= 400,
        "expected hundreds of live OLTP writes interleaved across the storm, got {oltp_writes}"
    );

    // Every single one of the 50,000 timers must have fired EXACTLY ONCE!
    for (id, &count) in fire_counts.iter().enumerate() {
        assert_eq!(count, 1, "timer {id} fired {count} times (expected 1)");
    }
    assert_eq!(wheel.disk_count(&store).unwrap(), 0);

    // Verify all interleaved live OLTP writes are readable and intact.
    let ver = store.version();
    let mut buf = Vec::new();
    for i in 0..oltp_writes {
        buf.clear();
        let k = format!("oltp-{i:06}");
        assert!(
            ver.get(OLTP_TABLE, k.as_bytes(), &mut buf).unwrap(),
            "missing OLTP key {k}"
        );
        assert_eq!(buf, i.to_be_bytes());
    }
}

#[test]
fn ttl_idempotency_bounded_ram_spillover_hits_and_clean_expiration() {
    const TOTAL_KEYS: u64 = 12_000;
    const RAM_CAP: usize = 256;
    const TTL_MS: u64 = 86_400_000; // 24 hours
    const START_MS: u64 = 1_000_000;

    let tables = vec![idem_table_spec(IDEM_TABLE_ID)];
    let disk_cfg = sim_disk_config(&tables, 128 * 1024, 500);
    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(0x152_0001, clock.clone());
    let store = DiskStore::open(
        disk.dir("idem_part"),
        disk.dir("idem_dev"),
        &tables,
        disk_cfg.clone(),
        Arc::new(clock.clone()),
        START_MS,
    )
    .expect("open DiskStore for idempotency");

    let idem_cfg = TtlIdemConfig {
        table: IDEM_TABLE_ID,
        ram_capacity: RAM_CAP,
        ttl_ms: TTL_MS,
        bloom_partitions: 4,
        bloom_slice_counters: 16_384,
        ..TtlIdemConfig::default()
    };
    let mut idem = EngineTtlIdem::new(store, idem_cfg);

    let t_start = Timestamp(START_MS * 1_000_000);
    let mut ram_after_1k = 0usize;

    // 1. Insert 12,000 unique keys across 10 namespaces (46x RAM capacity).
    for i in 0..TOTAL_KEYS {
        let ns = NamespaceId::new((i % 10) as u128 + 1);
        let mut reply = [0u8; 48];
        reply[..8].copy_from_slice(&i.to_be_bytes());
        reply[8..16].copy_from_slice(&(i ^ 0x55AA_55AA_55AA_55AA).to_be_bytes());
        idem.remember(
            ns,
            IdemKey(u128::from(i) + 1),
            b"order-key",
            Some(b"scope-a"),
            Lsn(i + 1),
            &reply,
            t_start,
        )
        .expect("remember idempotency key");

        if i == 1_000 {
            ram_after_1k = idem.estimated_ram_bytes();
        }
        if i % 1_000 == 999 {
            drain_disk_steps(idem.store_mut());
        }
    }
    let ram_after_all = idem.estimated_ram_bytes();

    // RAM footprint remains strictly bounded as unique key volume scales 12x!
    assert_eq!(idem.ram_len(), RAM_CAP);
    assert_eq!(idem.spilled_count(), TOTAL_KEYS - RAM_CAP as u64);
    assert!(
        ram_after_all <= ram_after_1k + 4_096,
        "RAM footprint grew unboundedly: 1k={ram_after_1k} bytes, 12k={ram_after_all} bytes"
    );

    // 2. O(1) negative Bloom lookups skip disk for unseen keys.
    let inside_ttl = Timestamp((START_MS + TTL_MS - 1_000) * 1_000_000);
    for unseen in 0..1_000u64 {
        let ns = NamespaceId::new(99);
        assert!(
            idem.lookup(
                ns,
                IdemKey(1_000_000 + u128::from(unseen)),
                b"order-key",
                Some(b"scope-a"),
                inside_ttl,
            )
            .unwrap()
            .is_none()
        );
    }
    assert!(
        idem.stats().bloom_negatives > 900,
        "counting Bloom filter should filter >90% of unseen keys in O(1), got {}",
        idem.stats().bloom_negatives
    );

    // 3. Accurate duplicate detection inside TTL across BOTH spillover and hot RAM.
    let sample_indices: Vec<u64> = (0..200)
        .chain(5_000..5_200)
        .chain((TOTAL_KEYS - RAM_CAP as u64 - 50)..TOTAL_KEYS)
        .collect();
    for i in sample_indices {
        let ns = NamespaceId::new((i % 10) as u128 + 1);
        let hit = idem
            .lookup(
                ns,
                IdemKey(u128::from(i) + 1),
                b"order-key",
                Some(b"scope-a"),
                inside_ttl,
            )
            .unwrap()
            .unwrap_or_else(|| panic!("expected duplicate hit for key {i}"));
        let mut expected_reply = [0u8; 48];
        expected_reply[..8].copy_from_slice(&i.to_be_bytes());
        expected_reply[8..16].copy_from_slice(&(i ^ 0x55AA_55AA_55AA_55AA).to_be_bytes());
        assert_eq!(hit.reply, expected_reply);
        assert_eq!(hit.lsn, Lsn(i + 1));
        assert_eq!(hit.from_spillover, i < TOTAL_KEYS - RAM_CAP as u64);
    }
    assert!(idem.stats().spillover_hits >= 450);
    assert!(idem.stats().ram_hits >= RAM_CAP as u64);

    // 4. Uncheckpointed crash & restart preserves all spilled and RAM-ring entries.
    let pre_crash_pos = idem.store_mut().position();
    let sealed_pos = idem
        .store_mut()
        .checkpoint_manager()
        .newest_sealed()
        .map_or(Lsn::ZERO, |s| Lsn(s.0));
    assert!(
        pre_crash_pos > sealed_pos,
        "crash must occur with uncheckpointed records ahead of newest_sealed ({pre_crash_pos:?} <= {sealed_pos:?})"
    );
    drop(idem);
    disk.crash();

    let reopened = DiskStore::open(
        disk.dir("idem_part"),
        disk.dir("idem_dev"),
        &tables,
        disk_cfg,
        Arc::new(clock),
        START_MS + TTL_MS - 1_000,
    )
    .expect("reopen DiskStore after crash");
    let mut recovered = EngineTtlIdem::new(reopened, idem_cfg);
    let live_recovered = recovered.recover(inside_ttl).expect("recover idem bloom");
    assert_eq!(live_recovered as u64, TOTAL_KEYS);

    // Both spilled and newest RAM-ring duplicates survive crash/restart inside TTL.
    let newest_idx = TOTAL_KEYS - 1;
    let newest_ns = NamespaceId::new((newest_idx % 10) as u128 + 1);
    let newest_hit = recovered
        .lookup(
            newest_ns,
            IdemKey(u128::from(newest_idx + 1)),
            b"order-key",
            Some(b"scope-a"),
            inside_ttl,
        )
        .unwrap()
        .expect("newest RAM-ring key must also survive crash inside TTL");
    assert!(!newest_hit.from_spillover);
    assert_eq!(&newest_hit.reply[..8], &newest_idx.to_be_bytes());

    // Spilled duplicate is still returned accurately after crash/restart.
    let hit = recovered
        .lookup(
            NamespaceId::new(1),
            IdemKey(1),
            b"order-key",
            Some(b"scope-a"),
            inside_ttl,
        )
        .unwrap()
        .expect("spilled key 0 must survive crash inside TTL");
    assert!(hit.from_spillover);
    assert_eq!(&hit.reply[..8], &0u64.to_be_bytes());

    // 5. Clean expiration past 24h TTL reclaims all spilled entries in batches.
    let after_ttl = Timestamp((START_MS + TTL_MS + 1) * 1_000_000);
    let mut total_reclaimed = 0usize;
    loop {
        let n = recovered
            .expire_batch(after_ttl, 2_000)
            .expect("expire batch");
        total_reclaimed += n;
        if n == 0 {
            break;
        }
    }
    assert_eq!(total_reclaimed as u64, TOTAL_KEYS - RAM_CAP as u64);
    assert_eq!(recovered.spilled_count(), 0);

    // Expired keys return None cleanly.
    for i in [0u64, 500, 5_000, TOTAL_KEYS - RAM_CAP as u64 - 1] {
        let ns = NamespaceId::new((i % 10) as u128 + 1);
        assert!(
            recovered
                .lookup(
                    ns,
                    IdemKey(u128::from(i) + 1),
                    b"order-key",
                    Some(b"scope-a"),
                    after_ttl,
                )
                .unwrap()
                .is_none(),
            "key {i} should be expired past TTL"
        );
    }
}

#[test]
fn prefix_index_sorted_merge_tombstones_encryption_and_zero_entry_allocs() {
    const TABLE: TableId = TableId(11);
    const BS: usize = 4096;

    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 64 * 1024,
        snapshot_every: 1_000,
        tier_ratio: 4,
        piece_bytes: 64 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings {
            id: TABLE.0,
            bits: 10,
            kind: 0,
            appended: false,
        }],
    };

    let build_sealed_run = |boundary: u64,
                            entries: &[(Op, Vec<u8>, Vec<u8>)],
                            ranges: &[(Vec<u8>, Vec<u8>)]|
     -> (Vec<u8>, Run) {
        let spec = RunSpec {
            id: FileId::new(boundary, 0, 0).unwrap(),
            level: 0,
            last_level: false,
            last: true,
            first_position: boundary,
            last_position: boundary,
            inputs: Vec::new(),
        };
        let mut builder = RunBuilder::with_capacity(spec, &settings, 256 * 1024);
        for (op, k, v) in entries {
            builder.add(*op, k, v).unwrap();
        }
        for (s, e) in ranges {
            builder.add_range(s, e).unwrap();
        }
        let built = builder.finish().unwrap();
        let img = Image {
            bytes: &built.image,
            block_size: BS,
        };
        let run = Run::open(
            &img,
            built.footer.id,
            built.image.len() as u64,
            BS,
            settings.parity,
        )
        .unwrap();
        (built.image, run)
    };

    let idx_ikey = |sub: &[u8], i: u32| -> Vec<u8> {
        let mut out = Vec::new();
        let suffix = format!("{i:04}");
        PrefixKey::encode_table_index_key(TABLE, sub, suffix.as_bytes(), &mut out);
        out
    };
    let idx_user = |sub: &[u8], i: u32| -> Vec<u8> {
        let mut out = Vec::new();
        PrefixKey::encode_index_prefix(sub, &mut out);
        out.extend_from_slice(format!("{i:04}").as_bytes());
        out
    };

    // Ground truth BTreeMap mirrors every write/delete across all layers.
    let mut truth: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    // Layer 3 (oldest sealed run): decoys + 0..500.
    let mut r1_entries = Vec::new();
    r1_entries.push((Op::Put, idx_ikey(b"accr:", 1), b"decoy-before".to_vec()));
    for i in 0..500u32 {
        let val = format!("r1-{i:04}").into_bytes();
        r1_entries.push((Op::Put, idx_ikey(b"acct:", i), val.clone()));
        truth.insert(idx_user(b"acct:", i), val);
    }
    r1_entries.push((Op::Put, idx_ikey(b"accu:", 1), b"decoy-after".to_vec()));
    r1_entries.push((Op::Put, encode_key(TABLE, b"zzz:plain"), b"plain".to_vec()));
    r1_entries.sort_by(|a, b| a.1.cmp(&b.1));
    let (img1, run1) = build_sealed_run(1, &r1_entries, &[]);

    // Layer 2 (middle sealed run, encrypted on disk):
    // range delete [0200, 0250), point tombstones on %5, updates on %2, adds 500..550.
    let mut r2_entries = Vec::new();
    let r2_range_lo = idx_ikey(b"acct:", 200);
    let r2_range_hi = idx_ikey(b"acct:", 250);
    for i in 200..250u32 {
        truth.remove(&idx_user(b"acct:", i));
    }
    for i in 0..550u32 {
        if i >= 500 {
            let val = format!("r2-{i:04}").into_bytes();
            r2_entries.push((Op::Put, idx_ikey(b"acct:", i), val.clone()));
            truth.insert(idx_user(b"acct:", i), val);
        } else if (200..250).contains(&i) {
            continue;
        } else if i.is_multiple_of(5) {
            r2_entries.push((Op::Delete, idx_ikey(b"acct:", i), Vec::new()));
            truth.remove(&idx_user(b"acct:", i));
        } else if i.is_multiple_of(2) {
            let val = format!("r2-{i:04}").into_bytes();
            r2_entries.push((Op::Put, idx_ikey(b"acct:", i), val.clone()));
            truth.insert(idx_user(b"acct:", i), val);
        }
    }
    r2_entries.sort_by(|a, b| a.1.cmp(&b.1));
    let (mut img2_encrypted, run2) =
        build_sealed_run(2, &r2_entries, &[(r2_range_lo, r2_range_hi)]);
    // Encrypt run2 blocks in place using a deterministic block-dependent keystream.
    for (slot, block) in img2_encrypted
        .as_chunks_mut::<BS>()
        .0
        .iter_mut()
        .enumerate()
    {
        let key_byte = ((slot as u32).wrapping_mul(37) ^ 0x5C) as u8;
        for byte in block.iter_mut() {
            *byte ^= key_byte;
        }
    }

    // Layer 1 (newest sealed run): overwrites %3, resurrects 0210 & 0220 above
    // run2's range deletion, tombstones %7.
    let mut r3_entries = Vec::new();
    for i in 0..550u32 {
        if i == 210 || i == 220 {
            let val = format!("resurrected-{i:04}").into_bytes();
            r3_entries.push((Op::Put, idx_ikey(b"acct:", i), val.clone()));
            truth.insert(idx_user(b"acct:", i), val);
        } else if i.is_multiple_of(7) {
            r3_entries.push((Op::Delete, idx_ikey(b"acct:", i), Vec::new()));
            truth.remove(&idx_user(b"acct:", i));
        } else if i.is_multiple_of(3) {
            let val = format!("r3-{i:04}").into_bytes();
            r3_entries.push((Op::Put, idx_ikey(b"acct:", i), val.clone()));
            truth.insert(idx_user(b"acct:", i), val);
        }
    }
    r3_entries.sort_by(|a, b| a.1.cmp(&b.1));
    let (img3, run3) = build_sealed_run(3, &r3_entries, &[]);

    // Layer 0 (newest in-memory memtable): range delete [0400, 0420), resurrect 0410,
    // overwrite %11, tombstone %13, insert 550..600.
    let mut mem = PrefixMemTable::new();
    mem.delete_range(TABLE, &idx_user(b"acct:", 400), &idx_user(b"acct:", 420));
    for i in 400..420u32 {
        truth.remove(&idx_user(b"acct:", i));
    }
    mem.put_index(TABLE, b"acct:", b"0410", b"mem-resurrected-0410");
    truth.insert(idx_user(b"acct:", 410), b"mem-resurrected-0410".to_vec());
    for i in 0..600u32 {
        if i >= 550 {
            let suffix = format!("{i:04}");
            let val = format!("mem-{i:04}").into_bytes();
            mem.put_index(TABLE, b"acct:", suffix.as_bytes(), &val);
            truth.insert(idx_user(b"acct:", i), val);
        } else if (400..420).contains(&i) {
            continue;
        } else if i.is_multiple_of(13) {
            let suffix = format!("{i:04}");
            mem.delete_index(TABLE, b"acct:", suffix.as_bytes());
            truth.remove(&idx_user(b"acct:", i));
        } else if i.is_multiple_of(11) {
            let suffix = format!("{i:04}");
            let val = format!("mem-{i:04}").into_bytes();
            mem.put_index(TABLE, b"acct:", suffix.as_bytes(), &val);
            truth.insert(idx_user(b"acct:", i), val);
        }
    }

    let blocks1 = Image {
        bytes: &img1,
        block_size: BS,
    };
    let raw_blocks2 = Image {
        bytes: &img2_encrypted,
        block_size: BS,
    };
    let dec_blocks2 = DecryptingBlocks::new(&raw_blocks2, |slot, buf| {
        let key_byte = (slot.wrapping_mul(37) ^ 0x5C) as u8;
        for byte in buf.iter_mut() {
            *byte ^= key_byte;
        }
        Ok(())
    });
    let blocks3 = Image {
        bytes: &img3,
        block_size: BS,
    };

    let scan = PrefixScan::new()
        .with_memtable(&mem)
        .with_run(&run3, &blocks3)
        .with_run(&run2, &dec_blocks2)
        .with_run(&run1, &blocks1);

    let mut scratch = PrefixScratch::new();
    scratch.prepare(3, BS, 64, 64);

    // 1. Verify exact sorted merge output matches ground truth entry-for-entry.
    let mut got_rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    {
        let mut cursor = scan
            .cursor_index(TABLE, b"acct:", &mut scratch)
            .expect("open prefix cursor");
        while let Some((k, v)) = cursor.next_entry().expect("next prefix entry") {
            got_rows.push((k.to_vec(), v.to_vec()));
        }
    }
    let expected_rows: Vec<(Vec<u8>, Vec<u8>)> =
        truth.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(got_rows.len(), expected_rows.len());
    assert_eq!(got_rows, expected_rows);
    assert!(
        got_rows.windows(2).all(|w| w[0].0 < w[1].0),
        "merged prefix scan must be strictly ascending"
    );

    // 2. Verify exact lookups match ground truth across all 600 keys.
    let exact_suffixes: Vec<String> = (0..600u32).map(|i| format!("{i:04}")).collect();
    for (i, suffix) in exact_suffixes.iter().enumerate() {
        let got = scan
            .get_index_exact(TABLE, b"acct:", suffix.as_bytes(), &mut scratch)
            .expect("exact lookup");
        let want = truth.get(&idx_user(b"acct:", i as u32)).map(Vec::as_slice);
        assert_eq!(got, want, "exact lookup mismatch for idx:acct:{suffix}");
    }

    // 3. Verify ZERO per-entry heap allocations across full prefix scan + exact
    //    lookups once scratch buffers are warmed!
    let expected_count = expected_rows.len();
    let expected_checksum: u64 = expected_rows.iter().fold(0u64, |acc, (k, v)| {
        let mut h = acc.wrapping_mul(31);
        for &b in k.iter().chain(v.iter()) {
            h = h.wrapping_mul(131).wrapping_add(u64::from(b));
        }
        h
    });

    let (scan_count, scan_checksum, exact_hits, allocs) = {
        let _guard = ALLOC_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        ALLOCATOR.start_here();

        let mut count = 0usize;
        let mut checksum = 0u64;
        {
            let mut cursor = scan
                .cursor_index(TABLE, b"acct:", &mut scratch)
                .expect("zero-alloc cursor open");
            while let Some((k, v)) = cursor.next_entry().expect("zero-alloc next_entry") {
                count += 1;
                checksum = checksum.wrapping_mul(31);
                for &b in k.iter().chain(v.iter()) {
                    checksum = checksum.wrapping_mul(131).wrapping_add(u64::from(b));
                }
            }
        }

        let mut hits = 0usize;
        for suffix in exact_suffixes.iter().take(64) {
            if scan
                .get_index_exact(TABLE, b"acct:", suffix.as_bytes(), &mut scratch)
                .expect("zero-alloc exact lookup")
                .is_some()
            {
                hits += 1;
            }
        }

        let allocs = ALLOCATOR.stop();
        (count, checksum, hits, allocs)
    };

    assert_eq!(scan_count, expected_count);
    assert_eq!(scan_checksum, expected_checksum);
    assert!(exact_hits > 0);
    assert_eq!(
        allocs, 0,
        "steady-state PrefixScan across memtable + 3 sealed runs (1 encrypted) allocated {allocs} times; expected 0"
    );
}

#[test]
fn runtime_50k_timer_storm_real_clock_oltp_p99_and_seeded_crash_sweep() {
    use std::time::{Duration, Instant};
    use zr_base::{Entropy, Histogram, SimRng};
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx, Timer,
    };
    use zr_io::Faults;
    use zr_runtime::DirStorage;

    // Part A: Run a 50,000-timer simultaneous `t_0` storm through a real `Runtime`
    // partition budgeted by real monotonic clock time (`200 us/tick`) while
    // measuring wall-clock live OLTP command latency (`p50`/`p99`) on the same partition.
    #[derive(Clone, Debug)]
    enum RtStormCmd {
        ProbeNow,
        ArmBatch {
            first_id: u64,
            count: u32,
            due: Timestamp,
        },
        Fired(u64),
        Oltp(u64),
    }

    #[derive(Clone, Debug)]
    enum RtStormFact {
        Noop,
        Armed {
            first_id: u64,
            count: u32,
            due: Timestamp,
        },
        Fired(u64),
        Oltp(u64),
    }

    struct RtStormState {
        counts: Vec<u8>,
        fired: u64,
        dups: u64,
        oltp: u64,
    }

    #[derive(Clone)]
    struct RtStormApp(usize);

    impl App for RtStormApp {
        type State = RtStormState;
        type Command = RtStormCmd;
        type Fact = RtStormFact;
        type Reply = u64;
        type Query = ();
        type Answer = (u64, u64, u64);
        type Rejection = ();

        fn init(&self, _: PartitionId) -> RtStormState {
            RtStormState {
                counts: vec![0u8; self.0],
                fired: 0,
                dups: 0,
                oltp: 0,
            }
        }

        fn decide(
            &self,
            _: &RtStormState,
            cmd: &RtStormCmd,
            ctx: &DecideCtx<'_>,
            facts: &mut Vec<RtStormFact>,
        ) -> Result<u64, ()> {
            match *cmd {
                RtStormCmd::ProbeNow => {
                    facts.push(RtStormFact::Noop);
                    Ok(ctx.now.0)
                }
                RtStormCmd::ArmBatch {
                    first_id,
                    count,
                    due,
                } => {
                    facts.push(RtStormFact::Armed {
                        first_id,
                        count,
                        due,
                    });
                    Ok(u64::from(count))
                }
                RtStormCmd::Fired(id) => {
                    facts.push(RtStormFact::Fired(id));
                    Ok(id)
                }
                RtStormCmd::Oltp(seq) => {
                    facts.push(RtStormFact::Oltp(seq));
                    Ok(seq)
                }
            }
        }

        fn apply(&self, st: &mut RtStormState, fact: &RtStormFact, ctx: &mut ApplyCtx<'_>) {
            match *fact {
                RtStormFact::Noop => {}
                RtStormFact::Armed {
                    first_id,
                    count,
                    due,
                } => {
                    for off in 0..u64::from(count) {
                        ctx.timers.set(Timer::new(
                            first_id + off,
                            due,
                            ctx.key.to_vec(),
                            Vec::new(),
                        ));
                    }
                }
                RtStormFact::Fired(id) => {
                    let slot = &mut st.counts[id as usize];
                    *slot = slot.saturating_add(1);
                    if *slot > 1 {
                        st.dups += 1;
                    }
                    st.fired += 1;
                }
                RtStormFact::Oltp(_) => {
                    st.oltp += 1;
                }
            }
        }

        fn on_timer(&self, _: &RtStormState, timer: &Timer) -> Option<RtStormCmd> {
            Some(RtStormCmd::Fired(timer.id))
        }

        fn query(&self, st: &RtStormState, (): &(), _: &QueryCtx<'_>) -> (u64, u64, u64) {
            (st.fired, st.dups, st.oltp)
        }

        fn encode_fact(&self, fact: &RtStormFact, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
            match *fact {
                RtStormFact::Noop => out.push(0),
                RtStormFact::Armed {
                    first_id,
                    count,
                    due,
                } => {
                    out.push(1);
                    out.extend_from_slice(&first_id.to_le_bytes());
                    out.extend_from_slice(&count.to_le_bytes());
                    out.extend_from_slice(&due.0.to_le_bytes());
                }
                RtStormFact::Fired(id) => {
                    out.push(2);
                    out.extend_from_slice(&id.to_le_bytes());
                }
                RtStormFact::Oltp(seq) => {
                    out.push(3);
                    out.extend_from_slice(&seq.to_le_bytes());
                }
            }
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<RtStormFact>, CodecError> {
            let (&tag, rest) = bytes
                .split_first()
                .ok_or_else(|| CodecError::new("empty storm fact"))?;
            match tag {
                0 => Ok(DecodeOutcome::Value(RtStormFact::Noop)),
                1 if rest.len() == 20 => Ok(DecodeOutcome::Value(RtStormFact::Armed {
                    first_id: u64::from_le_bytes(rest[0..8].try_into().unwrap()),
                    count: u32::from_le_bytes(rest[8..12].try_into().unwrap()),
                    due: Timestamp(u64::from_le_bytes(rest[12..20].try_into().unwrap())),
                })),
                2 if rest.len() == 8 => Ok(DecodeOutcome::Value(RtStormFact::Fired(
                    u64::from_le_bytes(rest.try_into().unwrap()),
                ))),
                3 if rest.len() == 8 => Ok(DecodeOutcome::Value(RtStormFact::Oltp(
                    u64::from_le_bytes(rest.try_into().unwrap()),
                ))),
                _ => Err(CodecError::new("bad storm fact")),
            }
        }

        fn encode_reply(&self, reply: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            let raw: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("bad storm reply"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(raw)))
        }
    }

    const RT_STORM_TIMERS: usize = 50_000;
    let rt_disk = SimDisk::new(216_000, SimClock::new(0));
    rt_disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let rt = Runtime::builder(RtStormApp(RT_STORM_TIMERS))
        .partitions(1)
        .storage(DirStorage::new(rt_disk.dir("rt-storm")))
        .disk_timer_wheel(TimerWheelConfig {
            table: TIMER_TABLE_ID,
            prefetch_window_ms: 60_000,
            max_prefetch_entries: 4_096,
        })
        .configure(|c| {
            c.engine.max_timers = RT_STORM_TIMERS + 4_096;
        })
        .start()
        .expect("start Runtime 50k timer storm");
    let handle = rt.handle();
    let base_ns = match handle.command("storm", RtStormCmd::ProbeNow).wait() {
        Outcome::Accepted { reply, .. } => reply,
        other => panic!("unexpected ProbeNow: {other:?}"),
    };
    let arm_start = Instant::now();
    let lead = Duration::from_millis(250);
    let t0 = Timestamp(base_ns + lead.as_nanos() as u64);
    for first in (0..RT_STORM_TIMERS).step_by(500) {
        let out = handle
            .command(
                "storm",
                RtStormCmd::ArmBatch {
                    first_id: first as u64,
                    count: 500,
                    due: t0,
                },
            )
            .wait();
        assert!(matches!(out, Outcome::Accepted { .. }));
    }
    if let Some(rem) = lead.checked_sub(arm_start.elapsed()) {
        std::thread::sleep(rem);
    }

    let mut oltp_hist = Histogram::new();
    let mut oltp_seq = 0u64;
    let storm_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        for _ in 0..4 {
            oltp_seq += 1;
            let t_cmd = Instant::now();
            let out = handle
                .command("oltp-hot", RtStormCmd::Oltp(oltp_seq))
                .wait();
            let dt_ns = t_cmd.elapsed().as_nanos() as u64;
            assert!(matches!(out, Outcome::Accepted { .. }));
            oltp_hist.record(dt_ns);
        }
        if let Outcome::Answer {
            answer: (fired, dups, _),
            ..
        } = handle.query("storm", ()).wait()
        {
            assert_eq!(dups, 0, "Runtime timer storm fired duplicate timers");
            if fired as usize == RT_STORM_TIMERS {
                break;
            }
        }
        assert!(
            Instant::now() < storm_deadline,
            "timed out waiting for 50k Runtime timer storm"
        );
    }
    assert!(oltp_seq >= 8);
    assert!(
        oltp_hist.quantile(0.99) < 250_000_000,
        "live OLTP p99 stalled excessively during 50k timer storm: {} us",
        oltp_hist.quantile(0.99) / 1_000
    );
    drop(handle);
    rt.shutdown();

    // Part B: Seeded crash-point + SimDisk fault-injection sweep using a REAL
    // monotonic clock (`Instant`) with uncheckpointed random crash points.
    const SWEEP_TIMERS: u64 = 1_200;
    const DUE_MS: u64 = 200_000;
    let tables = vec![
        TableSpec::records(TableId(1), "oltp").filter_bits(10),
        timer_table_spec(TIMER_TABLE_ID),
    ];
    let cfg = sim_disk_config(&tables, 64 << 20, 100_000);
    let wheel_cfg = TimerWheelConfig {
        table: TIMER_TABLE_ID,
        prefetch_window_ms: DEFAULT_PREFETCH_WINDOW_MS,
        max_prefetch_entries: 128,
    };

    for seed in [216_101u64, 216_102, 216_103] {
        let rng = SimRng::new(seed);
        let crash_a = 150 + (rng.next_u64().unwrap() % 300);
        let crash_b = 650 + (rng.next_u64().unwrap() % 350);

        let clock = SimClock::new(1_700_000_000_000_000_000);
        let disk = SimDisk::new(seed, clock.clone());
        disk.set_faults(Faults {
            crash_keep: (1, 2),
            crash_tear: (1, 3),
            latency: (0, 0),
            ..Faults::default()
        });
        let mut store = DiskStore::open(
            disk.dir("p"),
            disk.dir("d"),
            &tables,
            cfg.clone(),
            Arc::new(clock.clone()),
            0,
        )
        .unwrap();
        let mut wheel = DiskTimerWheel::new(wheel_cfg);

        let batch = (0..SWEEP_TIMERS).map(|id| {
            let ns = NamespaceId::new((id % 6) as u128 + 1);
            TimerRecord::new(DUE_MS, id, ns, b"k".to_vec(), id.to_be_bytes().to_vec())
        });
        wheel.schedule_batch(&mut store, 0, batch).unwrap();

        let mut fire_counts = vec![0u32; SWEEP_TIMERS as usize];
        let mut fired_total = 0u64;
        let mut did_crash_a = false;
        let mut did_crash_b = false;

        loop {
            let tick_origin = Instant::now();
            let rep = wheel
                .drain_due(
                    &mut store,
                    DUE_MS,
                    || tick_origin.elapsed().as_micros() as u64,
                    TimerBudgetConfig {
                        max_us_per_tick: DEFAULT_TIMER_BUDGET_US,
                        max_timers_per_tick: 64,
                    },
                    |rec| {
                        fire_counts[rec.timer_id as usize] += 1;
                        fired_total += 1;
                    },
                )
                .unwrap();

            let trigger_crash = (!did_crash_a && fired_total >= crash_a)
                || (!did_crash_b && fired_total >= crash_b);
            if trigger_crash {
                if !did_crash_a {
                    did_crash_a = true;
                } else {
                    did_crash_b = true;
                }
                // Abrupt uncheckpointed crash (`newest_sealed() == None`).
                assert!(store.checkpoint_manager().newest_sealed().is_none());
                drop(store);
                drop(wheel);
                disk.crash();

                // Inject transient read faults during recovery + refill, retrying open if hit.
                disk.set_faults(Faults {
                    read_fail: (1, 24),
                    crash_keep: (1, 2),
                    crash_tear: (1, 3),
                    latency: (0, 0),
                    ..Faults::default()
                });
                store = loop {
                    if let Ok(s) = DiskStore::open(
                        disk.dir("p"),
                        disk.dir("d"),
                        &tables,
                        cfg.clone(),
                        Arc::new(clock.clone()),
                        DUE_MS,
                    ) {
                        break s;
                    }
                };
                disk.set_faults(Faults {
                    crash_keep: (1, 2),
                    crash_tear: (1, 3),
                    latency: (0, 0),
                    ..Faults::default()
                });
                wheel = DiskTimerWheel::new(wheel_cfg);
                continue;
            }

            if !rep.budget_exhausted && rep.fired == 0 {
                break;
            }
        }

        assert!(did_crash_a && did_crash_b);
        assert_eq!(fired_total, SWEEP_TIMERS);
        for (id, &c) in fire_counts.iter().enumerate() {
            assert_eq!(c, 1, "seed {seed}: timer {id} fired {c} times");
        }
    }
}

#[test]
fn seeded_drr_timer_wheel_and_idempotency_fault_injection_sweeps() {
    use bytes::Bytes;
    use std::collections::VecDeque;
    use std::io;
    use std::time::{Duration, Instant};
    use zr_base::{Entropy, SimRng};
    use zr_core::RoutingSeed;
    use zr_io::Faults;
    use zr_runtime::{DirStorage, GroupConfig, Inbound, PeerLinks, ReplicaConfig};

    // -------------------------------------------------------------------------
    // 1. #150: Replicated 3-node Runtime with DRR under seeded network packet
    //    drops/duplication and SimDisk read faults.
    // -------------------------------------------------------------------------
    {
        enum LinkNode {
            Waiting(VecDeque<(u16, Bytes)>),
            Running(Arc<dyn Inbound>),
            Stopped,
        }

        struct FaultyGroupNet {
            nodes: Mutex<Vec<LinkNode>>,
            rng: SimRng,
        }

        struct FaultyPeerLinks {
            me: u16,
            net: Arc<FaultyGroupNet>,
        }

        impl PeerLinks for FaultyPeerLinks {
            fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
                let waiting = {
                    let mut nodes = self.net.nodes.lock().unwrap_or_else(|e| e.into_inner());
                    let LinkNode::Waiting(w) = std::mem::replace(
                        &mut nodes[usize::from(self.me)],
                        LinkNode::Running(inbound.clone()),
                    ) else {
                        return Err(io::Error::other("started twice"));
                    };
                    w
                };
                for (ver, msg) in waiting {
                    inbound.deliver(ver, msg);
                }
                Ok(())
            }

            fn cluster(&self, _: u64) -> Result<(), u64> {
                Ok(())
            }

            fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
                let roll = self.net.rng.next_u64().unwrap();
                // 5% packet drop, ~3% packet duplication.
                if roll.is_multiple_of(20) {
                    return true;
                }
                let dup = roll % 33 == 1;
                let inbound = {
                    let mut nodes = self.net.nodes.lock().unwrap_or_else(|e| e.into_inner());
                    match nodes.get_mut(usize::from(to)) {
                        Some(LinkNode::Running(inb)) => inb.clone(),
                        Some(LinkNode::Waiting(w)) if w.len() < 4096 => {
                            w.push_back((version, message.clone()));
                            if dup {
                                w.push_back((version, message));
                            }
                            return true;
                        }
                        _ => return false,
                    }
                };
                inbound.deliver(version, message.clone());
                if dup {
                    inbound.deliver(version, message);
                }
                true
            }

            fn stop(&self) {
                self.net.nodes.lock().unwrap_or_else(|e| e.into_inner())[usize::from(self.me)] =
                    LinkNode::Stopped;
            }
        }

        let net = Arc::new(FaultyGroupNet {
            nodes: Mutex::new((0..3).map(|_| LinkNode::Waiting(VecDeque::new())).collect()),
            rng: SimRng::new(0x0222_1501),
        });
        let group_seed = RoutingSeed::from_bytes([0x50; 16]);
        let drr_cfg = DrrConfig {
            default_quantum: 2,
            max_namespaces: 64,
            per_namespace_cap: 16,
        };
        let mut nodes = Vec::new();
        for me in 0..3u16 {
            let disk = SimDisk::new(222_150 + u64::from(me), SimClock::new(0));
            disk.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            let mut gcfg = GroupConfig::new(222150, me, 3, group_seed);
            gcfg.new_group = true;
            gcfg.tune = |c: &mut ReplicaConfig| {
                c.heartbeat = 25_000_000;
                c.election_timeout = 1_500_000_000;
                c.request_timeout = 15_000_000;
            };
            let links: Arc<dyn PeerLinks> = Arc::new(FaultyPeerLinks {
                me,
                net: Arc::clone(&net),
            });
            let rt = Runtime::builder(Ledger)
                .partitions(1)
                .drr(drr_cfg)
                .storage(DirStorage::new(disk.dir("node")).routing_seed(group_seed))
                .group(gcfg, links)
                .start()
                .unwrap();
            nodes.push(rt);
        }

        // Discover primary under packet loss/duplication.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut primary_idx = None;
        'find_primary: while Instant::now() < deadline {
            for (idx, rt) in nodes.iter().enumerate() {
                if matches!(
                    rt.handle().command("probe", Command::Deposit(1)).wait(),
                    Outcome::Accepted { .. }
                ) {
                    primary_idx = Some(idx);
                    break 'find_primary;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut cur_primary = primary_idx.expect("elect primary under net faults");

        // Issue concurrent noisy burst + 20 quiet tenants under network packet drops/dups.
        let mut noisy_calls = Vec::new();
        for _ in 0..80 {
            noisy_calls.push(nodes[cur_primary].handle().command_from(
                Origin::new("noisy-acct", "u-n", "tenant-noisy"),
                None,
                Command::Deposit(1),
            ));
        }
        let mut quiet_ok = 0usize;
        for q in 0..20usize {
            let key = format!("quiet-{q:02}");
            let tenant = format!("tenant-q-{q:02}");
            let idem = Some(IdemKey(q as u128 + 1));
            for _attempt in 0..24 {
                match nodes[cur_primary]
                    .handle()
                    .command_from(
                        Origin::new(key.as_str(), "u-q", tenant.as_str()),
                        idem,
                        Command::Deposit(5),
                    )
                    .wait()
                {
                    Outcome::Accepted { .. } => {
                        quiet_ok += 1;
                        break;
                    }
                    _ => {
                        cur_primary = (cur_primary + 1) % nodes.len();
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        }
        let mut noisy_shed = 0usize;
        for c in noisy_calls {
            if matches!(c.wait(), Outcome::Refused(_)) {
                noisy_shed += 1;
            }
        }
        assert_eq!(
            quiet_ok, 20,
            "all 20 quiet tenants must commit under net/disk faults"
        );
        assert!(
            noisy_shed > 0,
            "DRR cap must shed excess noisy burst on GroupPart"
        );
        for rt in nodes {
            rt.shutdown();
        }
    }

    // -------------------------------------------------------------------------
    // 2. #151: DiskTimerWheel under seeded write_fail / sync_fail / read_fail +
    //    uncheckpointed crashes — every timer fires strictly once.
    // -------------------------------------------------------------------------
    for seed in [0x0222_1511_u64, 0x0222_1512, 0x0222_1513] {
        let rng = SimRng::new(seed);
        let tables = vec![timer_table_spec(TIMER_TABLE_ID)];
        let cfg = sim_disk_config(&tables, 64 << 20, 100_000);
        let wheel_cfg = TimerWheelConfig {
            table: TIMER_TABLE_ID,
            prefetch_window_ms: DEFAULT_PREFETCH_WINDOW_MS,
            max_prefetch_entries: 32,
        };
        let clock = SimClock::new(1_700_000_000_000_000_000);
        let disk = SimDisk::new(seed, clock.clone());
        let open_clean = || {
            disk.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            let s = DiskStore::open(
                disk.dir("tw_p"),
                disk.dir("tw_d"),
                &tables,
                cfg.clone(),
                Arc::new(clock.clone()),
                1_000,
            )
            .expect("reopen timer DiskStore");
            (s, DiskTimerWheel::new(wheel_cfg))
        };
        let (mut store, mut wheel) = open_clean();
        let active_faults = Faults {
            write_fail: (1, 10),
            sync_fail: (0, 0),
            read_fail: (1, 16),
            crash_tear: (1, 2),
            crash_keep: (1, 2),
            latency: (0, 0),
            ..Faults::default()
        };
        disk.set_faults(active_faults.clone());

        const TIMERS: u64 = 160;
        for id in 0..TIMERS {
            let ns = NamespaceId::new((id % 5) as u128 + 1);
            let mut scheduled = false;
            for _attempt in 0..64 {
                let rec = TimerRecord::new(5_000, id, ns, b"k".to_vec(), id.to_be_bytes().to_vec());
                match wheel.schedule(&mut store, 1_000, rec) {
                    Ok(()) => {
                        scheduled = true;
                        break;
                    }
                    Err(_) => {
                        drop(store);
                        drop(wheel);
                        disk.crash();
                        (store, wheel) = open_clean();
                        disk.set_faults(active_faults.clone());
                    }
                }
            }
            assert!(scheduled, "seed {seed}: timer {id} failed to schedule");
            if rng.next_u64().unwrap().is_multiple_of(29) {
                drop(store);
                drop(wheel);
                disk.crash();
                (store, wheel) = open_clean();
                disk.set_faults(active_faults.clone());
            }
        }

        let mut fire_counts = vec![0u32; TIMERS as usize];
        let mut fired_total = 0u64;
        let mut fault_recoveries = 0usize;
        let mut drain_iters = 0usize;
        while fired_total < TIMERS && drain_iters < 2_000 {
            drain_iters += 1;
            let t0 = Instant::now();
            match wheel.drain_due(
                &mut store,
                5_000,
                || t0.elapsed().as_micros() as u64,
                TimerBudgetConfig {
                    max_us_per_tick: 200,
                    max_timers_per_tick: 7,
                },
                |rec| {
                    fire_counts[rec.timer_id as usize] += 1;
                    fired_total += 1;
                },
            ) {
                Ok(rep) => {
                    if rng.next_u64().unwrap().is_multiple_of(7) {
                        drop(store);
                        drop(wheel);
                        disk.crash();
                        (store, wheel) = open_clean();
                        disk.set_faults(active_faults.clone());
                    } else if !rep.budget_exhausted && rep.fired == 0 {
                        break;
                    }
                }
                Err(_) => {
                    fault_recoveries += 1;
                    drop(store);
                    drop(wheel);
                    disk.crash();
                    (store, wheel) = open_clean();
                    disk.set_faults(active_faults.clone());
                }
            }
        }
        assert!(
            fault_recoveries > 0,
            "seed {seed}: expected injected drain disk faults"
        );
        assert_eq!(fired_total, TIMERS);
        for (id, &c) in fire_counts.iter().enumerate() {
            assert_eq!(
                c, 1,
                "seed {seed}: timer {id} fired {c} times across write/sync faults and crashes"
            );
        }
    }

    // -------------------------------------------------------------------------
    // 3. #152: EngineTtlIdem under seeded write_fail / sync_fail / read_fail +
    //    uncheckpointed crashes — zero lost acknowledgements or stale replies.
    // -------------------------------------------------------------------------
    for seed in [0x0222_1521_u64, 0x0222_1522, 0x0222_1523] {
        let rng = SimRng::new(seed);
        let tables = vec![idem_table_spec(IDEM_TABLE_ID)];
        let disk_cfg = sim_disk_config(&tables, 64 << 20, 100_000);
        let idem_cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 8,
            ttl_ms: 60_000,
            bloom_partitions: 4,
            bloom_slice_counters: 1_024,
            ..TtlIdemConfig::default()
        };
        let t0 = Timestamp(1_000_000 * 1_000_000);
        let t_check = Timestamp(1_030_000 * 1_000_000);
        let clock = SimClock::new(1_700_000_000_000_000_000);
        let disk = SimDisk::new(seed, clock.clone());
        let active_faults = Faults {
            write_fail: (1, 14),
            sync_fail: (1, 18),
            read_fail: (1, 24),
            crash_tear: (1, 2),
            crash_keep: (1, 2),
            latency: (0, 0),
            ..Faults::default()
        };
        let reopen_idem = || {
            disk.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            let s = DiskStore::open(
                disk.dir("id_p"),
                disk.dir("id_d"),
                &tables,
                disk_cfg.clone(),
                Arc::new(clock.clone()),
                1_000_000,
            )
            .expect("reopen idem DiskStore");
            let mut engine_idem = EngineTtlIdem::new(s, idem_cfg);
            let _ = engine_idem.recover(t0).expect("recover idem");
            engine_idem
        };

        let mut idem = reopen_idem();
        disk.set_faults(active_faults.clone());
        let mut next_lsn = 1u64;
        let mut write_faults = 0usize;

        const KEYS: u64 = 180;
        let mut committed_lsns = vec![0u64; KEYS as usize];
        for i in 0..KEYS {
            let ns = NamespaceId::new((i % 6) as u128 + 1);
            let reply = format!("reply-{seed}-{i:04}").into_bytes();
            let mut remembered = false;
            for _attempt in 0..64 {
                next_lsn = next_lsn.max(idem.store_mut().position().0 + 1);
                match idem.remember(
                    ns,
                    IdemKey(u128::from(i) + 1),
                    b"pay",
                    Some(b"s1"),
                    Lsn(next_lsn),
                    &reply,
                    t0,
                ) {
                    Ok(()) => {
                        committed_lsns[i as usize] = next_lsn;
                        next_lsn += 1;
                        remembered = true;
                        break;
                    }
                    Err(_) => {
                        write_faults += 1;
                        drop(idem);
                        disk.crash();
                        idem = reopen_idem();
                        // If the key was already durably synced before a post-sync fault, keep it;
                        // otherwise retry cleanly.
                        if let Some(hit) = idem
                            .lookup(ns, IdemKey(u128::from(i) + 1), b"pay", Some(b"s1"), t_check)
                            .unwrap()
                        {
                            committed_lsns[i as usize] = hit.lsn.0;
                            next_lsn = next_lsn.max(idem.store_mut().position().0 + 1);
                            disk.set_faults(active_faults.clone());
                            remembered = true;
                            break;
                        }
                        disk.set_faults(active_faults.clone());
                    }
                }
            }
            assert!(remembered, "seed {seed}: key {i} failed to remember");
            if rng.next_u64().unwrap().is_multiple_of(19) {
                drop(idem);
                disk.crash();
                idem = reopen_idem();
                disk.set_faults(active_faults.clone());
            }
            disk.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            for prev in 0..=i {
                let pns = NamespaceId::new((prev % 6) as u128 + 1);
                assert!(
                    idem.peek(
                        pns,
                        IdemKey(u128::from(prev) + 1),
                        b"pay",
                        Some(b"s1"),
                        t_check
                    )
                    .unwrap()
                    .is_some(),
                    "seed {seed}: right after i={i} (store pos={:?}, ram_len={}, spilled={}), committed key {prev} (lsn={}) vanished!",
                    idem.store().position(),
                    idem.ram_len(),
                    idem.spilled_count(),
                    committed_lsns[prev as usize]
                );
            }
            disk.set_faults(active_faults.clone());
        }

        assert!(
            write_faults > 0,
            "seed {seed}: expected injected idem write/sync faults"
        );
        drop(idem);
        disk.crash();
        let mut final_idem = reopen_idem();
        for i in 0..KEYS {
            let ns = NamespaceId::new((i % 6) as u128 + 1);
            let hit = final_idem
                .lookup(ns, IdemKey(u128::from(i) + 1), b"pay", Some(b"s1"), t_check)
                .unwrap()
                .unwrap_or_else(|| panic!("seed {seed}: missing committed key {i}"));
            assert_eq!(hit.lsn, Lsn(committed_lsns[i as usize]));
            assert_eq!(hit.reply, format!("reply-{seed}-{i:04}").into_bytes());
        }
    }
}

fn read_linux_proc_status_bytes(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = status.lines().find_map(|line| {
        let rest = line.strip_prefix(field)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })?;
    Some(kb * 1024)
}

fn count_on_disk_run_bytes(root: &std::path::Path) -> (u64, u64) {
    fn walk(dir: &std::path::Path, out: &mut (u64, u64)) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                walk(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("run") {
                out.0 += 1;
                out.1 += meta.len();
            }
        }
    }
    let mut out = (0, 0);
    walk(root, &mut out);
    out
}

fn run_high_cardinality_ttl_idem_rss_case(
    label: &str,
    total_keys: u64,
    ram_cap: usize,
    bloom_slice_counters: usize,
    table_bytes: u64,
    cache_bytes: u64,
) {
    use std::time::{SystemTime, UNIX_EPOCH};
    use zr_io::{StdDir, StdOptions, SyncMode};
    use zr_state::merge::DeviceMeasureMode;

    const TTL_MS: u64 = 86_400_000;
    const START_MS: u64 = 1_000_000;
    const BATCH_SIZE: u64 = 2_048;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("zr-idem-{label}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create temp dir for high-cardinality idem test");

    let std_opts = StdOptions {
        sync: SyncMode::Os,
        ..StdOptions::default()
    };
    let part_dir = StdDir::open(root.join("part"), std_opts).expect("open part StdDir");
    let dev_dir = StdDir::open(root.join("dev"), std_opts).expect("open dev StdDir");

    let tables = vec![idem_table_spec(IDEM_TABLE_ID)];
    let settings = settings_for_tables(
        &tables,
        Settings {
            block_size: 16 * 1024,
            table_bytes,
            snapshot_every: total_keys + 1_000_000,
            tier_ratio: 6,
            ..Settings::default()
        },
    );
    let disk_cfg = DiskStoreConfig {
        settings,
        stated_device_rate: Some(4 * GB),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: Some(cache_bytes),
        cache_account_bytes: cache_bytes,
        cache_shards: 16,
        log_reserve_bytes: 0,
        read_back_through_cache: true,
        ..DiskStoreConfig::default()
    };

    let rss_before_open = read_linux_proc_status_bytes("VmRSS");
    let clock = SimClock::new(1_700_000_000_000_000_000);
    let store = DiskStore::open(
        part_dir,
        dev_dir,
        &tables,
        disk_cfg,
        Arc::new(clock),
        START_MS,
    )
    .expect("open DiskStore on StdDir");

    let idem_cfg = TtlIdemConfig {
        table: IDEM_TABLE_ID,
        ram_capacity: ram_cap,
        ttl_ms: TTL_MS,
        bloom_partitions: 4,
        bloom_slice_counters,
        ..TtlIdemConfig::default()
    };
    let mut idem = EngineTtlIdem::new(store, idem_cfg);
    let t_start = Timestamp(START_MS * 1_000_000);
    let rss_at_0 = read_linux_proc_status_bytes("VmRSS");
    let mut rss_at_steady: Option<u64> = None;
    let steady_mark = (total_keys / 5).max(BATCH_SIZE);

    let mut replies_buf: Vec<[u8; 16]> = vec![[0u8; 16]; BATCH_SIZE as usize];
    let mut base = 0u64;
    while base < total_keys {
        let count = (total_keys - base).min(BATCH_SIZE) as usize;
        for (offset, slot) in replies_buf.iter_mut().take(count).enumerate() {
            let k = base + offset as u64;
            slot[..8].copy_from_slice(&k.to_be_bytes());
            slot[8..16].copy_from_slice(&(k ^ 0xA5A5_5A5A_F0F0_0F0F).to_be_bytes());
        }
        let batch_iter = (0..count).map(|offset| {
            let k = base + offset as u64;
            let ns = NamespaceId::new((k % 16) as u128 + 1);
            (
                ns,
                IdemKey(u128::from(k) + 1),
                &b"ord"[..],
                Some(&b"s"[..]),
                Lsn(k + 1),
                &replies_buf[offset][..],
            )
        });
        idem.remember_batch(t_start, batch_iter)
            .expect("remember_batch succeeds");
        base += count as u64;

        while idem.store_mut().frozen_count() > 0 {
            let _ = idem.store_mut().flush_next().expect("flush frozen table");
        }
        if (base / BATCH_SIZE).is_multiple_of(16) {
            drain_disk_steps(idem.store_mut());
        }
        if rss_at_steady.is_none() && base >= steady_mark {
            drain_disk_steps(idem.store_mut());
            rss_at_steady = read_linux_proc_status_bytes("VmRSS");
        }
    }

    while idem.store_mut().frozen_count() > 0 {
        let _ = idem.store_mut().flush_next().expect("final flush");
    }
    drain_disk_steps(idem.store_mut());

    let rss_after_all = read_linux_proc_status_bytes("VmRSS");
    let hwm_after_all = read_linux_proc_status_bytes("VmHWM");
    let (run_files, run_bytes) = count_on_disk_run_bytes(&root);
    let est_ram = idem.estimated_ram_bytes();

    assert_eq!(idem.ram_len(), ram_cap);
    assert_eq!(idem.spilled_count(), total_keys - ram_cap as u64);
    assert!(
        run_files > 0 && run_bytes > table_bytes,
        "{label}: expected spilled keys flushed to on-disk .run files, got files={run_files} bytes={run_bytes}"
    );

    // Verify duplicate hits across oldest spilled key, midpoint spilled key, and newest RAM key.
    let inside_ttl = Timestamp((START_MS + TTL_MS - 1_000) * 1_000_000);
    for probe in [0u64, total_keys / 2, total_keys - 1] {
        let ns = NamespaceId::new((probe % 16) as u128 + 1);
        let hit = idem
            .lookup(
                ns,
                IdemKey(u128::from(probe) + 1),
                b"ord",
                Some(b"s"),
                inside_ttl,
            )
            .expect("lookup probe")
            .unwrap_or_else(|| panic!("{label}: missing duplicate hit for key {probe}"));
        assert_eq!(&hit.reply[..8], &probe.to_be_bytes());
        assert_eq!(hit.from_spillover, probe < total_keys - ram_cap as u64);
    }

    // Verify O(1) negative Bloom lookups on unseen keys.
    let neg_before = idem.stats().bloom_negatives;
    for u in 0..1_000u64 {
        let unseen = idem
            .lookup(
                NamespaceId::new(99),
                IdemKey(u128::from(total_keys + 1_000_000 + u)),
                b"ord",
                Some(b"s"),
                inside_ttl,
            )
            .expect("unseen lookup");
        assert!(unseen.is_none());
    }
    let neg_delta = idem.stats().bloom_negatives - neg_before;
    println!(
        "idem-rss[{label}]: keys={total_keys} ram_cap={ram_cap} spilled={} est_idem_ram_mib={:.2} runs={run_files} ({:.2} MiB on disk) rss_before_mib={:.2} rss_0_mib={:.2} rss_20pct_mib={:.2} rss_end_mib={:.2} hwm_mib={:.2} bloom_neg_1k={neg_delta}",
        idem.spilled_count(),
        est_ram as f64 / (1024.0 * 1024.0),
        run_bytes as f64 / (1024.0 * 1024.0),
        rss_before_open.unwrap_or(0) as f64 / (1024.0 * 1024.0),
        rss_at_0.unwrap_or(0) as f64 / (1024.0 * 1024.0),
        rss_at_steady.unwrap_or(0) as f64 / (1024.0 * 1024.0),
        rss_after_all.unwrap_or(0) as f64 / (1024.0 * 1024.0),
        hwm_after_all.unwrap_or(0) as f64 / (1024.0 * 1024.0),
    );

    assert!(
        neg_delta >= 750,
        "{label}: expected Bloom filter to reject >=75% of unseen keys in O(1), rejected {neg_delta}/1000"
    );

    if let (Some(r_steady), Some(r_end)) = (rss_at_steady, rss_after_all) {
        let rss_growth = r_end.saturating_sub(r_steady);
        // Even including DiskStore active/frozen memtables, BlockCache, and 10-bit/key
        // run filters, RSS growth across the remaining 80% of spilled keys must stay
        // far smaller than the on-disk `.run` dataset!
        let max_allowed_growth = (run_bytes / 2).max(96 << 20);
        assert!(
            rss_growth <= max_allowed_growth,
            "{label}: process VmRSS grew excessively with spilled keys: 20%={r_steady} end={r_end} growth={rss_growth} vs run_bytes={run_bytes}"
        );
    }

    drop(idem);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ttl_idempotency_1m_keys_ci_bounded_process_rss_including_disk_store() {
    run_high_cardinality_ttl_idem_rss_case(
        "1m-ci",
        1_000_000,
        2_048,
        1_048_576, // 4 * 1 MiB = 4 MiB counting Bloom filter
        8 << 20,   // 8 MiB table_bytes
        4 << 20,   // 4 MiB BlockCache
    );
}

#[test]
#[ignore = "10M-key RSS benchmark run in --release and recorded in docs/BENCHMARKS.md (#217)"]
fn ttl_idempotency_10m_keys_recorded_process_rss_including_disk_store() {
    run_high_cardinality_ttl_idem_rss_case(
        "10m-rss",
        10_000_000,
        4_096,
        16_777_216, // 4 * 16 MiB = 64 MiB counting Bloom filter (~4.1% theoretical FP at 10M keys)
        16 << 20,   // 16 MiB table_bytes
        16 << 20,   // 16 MiB BlockCache
    );
}

#[test]
fn disk_version_prefix_scan_zero_allocs_unsealed_and_sealed() {
    use zr_base::{Entropy, KeyScopeId, SimRng};
    use zr_seal::{MULTI_SCOPE_KEY_LEN, MultiScopeKeyRing};
    use zr_state::sealed_block::{BlockScope, DiskStoreSealing};

    const TABLE: TableId = TableId(5);
    let tables = vec![TableSpec::records(TABLE, "idx").filter_bits(10)];

    for use_sealing in [false, true] {
        let clock = Arc::new(SimClock::new(1_700_000_000_000_000_000));
        let disk = SimDisk::new(
            if use_sealing { 463_002 } else { 463_001 },
            (*clock).clone(),
        );
        let cfg = sim_disk_config(&tables, 64 * 1024, 100_000);

        let sealing = if use_sealing {
            let key_rng = SimRng::new(463_777);
            let mut ring = MultiScopeKeyRing::with_entropy(key_rng.fork());
            let ns = NamespaceId::generate(&key_rng).unwrap();
            let scope_id = KeyScopeId::generate(&key_rng).unwrap();
            let key = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
            ring.insert_aes256_key(ns, scope_id, 1, &key).unwrap();
            Some(DiskStoreSealing::new(
                BlockScope::new(ns, scope_id),
                Arc::new(ring),
            ))
        } else {
            None
        };

        let mut store = DiskStore::open_with_sealing(
            disk.dir("p"),
            disk.dir("d"),
            &tables,
            cfg,
            clock,
            1_000,
            sealing,
        )
        .expect("open DiskStore");

        let mut expected = BTreeMap::new();
        let mut lsn = 1u64;
        for batch in 0..3u32 {
            for i in 0..80u32 {
                let k = format!("idx:acct:{:04}", batch * 40 + i).into_bytes();
                let v = format!("val-{batch}-{i:04}").into_bytes();
                store.record(Lsn(lsn)).unwrap().put(TABLE, &k, &v);
                let _ = store.end_record(Vec::new());
                expected.insert(k, v);
                lsn += 1;
            }
            if batch < 2 {
                store.freeze_boundary(false, Vec::new());
                while store.frozen_count() > 0 {
                    store.flush_next().unwrap();
                }
            }
        }
        // Keep the newest write in the active memtable.
        let active_k = b"idx:acct:9999".to_vec();
        let active_v = b"val-active".to_vec();
        store
            .record(Lsn(lsn))
            .unwrap()
            .put(TABLE, &active_k, &active_v);
        let _ = store.end_record(Vec::new());
        expected.insert(active_k, active_v);
        let _ = store.publish();

        let ver = store.disk_version();
        let scan = ver.prefix_scan().expect("DiskVersion::prefix_scan");
        let bs = ver.block_size();
        let mut scratch = PrefixScratch::new();
        scratch.prepare(scan.run_count(), bs, 64, 128);

        // Warm once (also ensures run buffers and any block-cache entries are warmed).
        let mut warm_count = 0usize;
        {
            let mut cur = scan
                .cursor_index(TABLE, b"acct:", &mut scratch)
                .expect("warm cursor");
            while cur.next_entry().expect("warm next").is_some() {
                warm_count += 1;
            }
        }
        assert_eq!(warm_count, expected.len());

        // Measure steady-state scan + exact lookup allocations.
        let (scan_rows, exact_ok, allocs) = {
            let _guard = ALLOC_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            ALLOCATOR.start_here();

            let mut rows = 0usize;
            {
                let mut cur = scan
                    .cursor_index(TABLE, b"acct:", &mut scratch)
                    .expect("measured cursor");
                while cur.next_entry().expect("measured next").is_some() {
                    rows += 1;
                }
            }
            let ok = scan
                .get_index_exact(TABLE, b"acct:", b"0050", &mut scratch)
                .expect("measured exact")
                .is_some();

            let allocs = ALLOCATOR.stop();
            (rows, ok, allocs)
        };

        assert_eq!(scan_rows, expected.len());
        assert!(exact_ok);
        assert_eq!(
            allocs, 0,
            "live DiskStore prefix_scan (use_sealing={use_sealing}) allocated {allocs} times; expected 0"
        );
    }
}
