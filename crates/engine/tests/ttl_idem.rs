//! End-to-end `Engine` tests for `TtlIdempotencyStore` / `EngineTtlIdem`
//! deduplication, disk spillover, bounded RAM, and TTL expiry (`#313`).

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use zero_rs_engine::{
    Caller, Core, Engine, EngineConfig, IDEM_TABLE_ID, Outcome, TtlIdemConfig, idem_table_spec,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Log, LogError,
    LogReader, Lsn, PartitionId, Position, QueryCtx, Records, Timestamp,
};
use zr_io::{SimClock, StdDir, StdOptions, SyncMode};
use zr_state::disk::settings_for_tables;
use zr_state::merge::DeviceMeasureMode;
use zr_state::{DiskStore, DiskStoreConfig, Settings};

const MS_NS: u64 = 1_000_000;
const GB: u64 = 1_000_000_000;

struct CounterApp;

impl App for CounterApp {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = [u8; 16];
    type Answer = u64;
    type Rejection = String;
    type State = u64;

    fn init(&self, _partition: PartitionId) -> Self::State {
        0
    }

    fn decide(
        &self,
        _state: &Self::State,
        command: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        facts.push(*command);
        let mut reply = [0u8; 16];
        reply[..8].copy_from_slice(&command.to_be_bytes());
        reply[8..16].copy_from_slice(&(command ^ 0xA5A5_5A5A_F0F0_0F0F).to_be_bytes());
        Ok(reply)
    }

    fn apply(&self, state: &mut Self::State, _fact: &Self::Fact, _ctx: &mut ApplyCtx<'_>) {
        *state += 1;
    }

    fn query(
        &self,
        state: &Self::State,
        _query: &Self::Query,
        _ctx: &QueryCtx<'_>,
    ) -> Self::Answer {
        *state
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad fact len"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn encode_reply(&self, reply: &Self::Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(reply);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad reply len"))?;
        Ok(DecodeOutcome::Value(arr))
    }
}

struct NullWal {
    last: u64,
    flying: Option<u64>,
}

impl NullWal {
    fn new() -> Self {
        Self {
            last: 0,
            flying: None,
        }
    }
}

struct EmptyReader;

impl LogReader for EmptyReader {
    fn last(&self) -> Lsn {
        Lsn(0)
    }

    fn read(
        &mut self,
        from: Lsn,
        _max: usize,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        Ok(from)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

impl Log for NullWal {
    fn last(&self) -> Lsn {
        Lsn(self.last)
    }

    fn first(&self) -> Lsn {
        Lsn(1)
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.flying.is_some() {
            return Err(LogError::Busy);
        }
        self.last += records.len() as u64;
        self.flying = Some(self.last);
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.flying.take().map(|last| Ok(Lsn(last)))
    }

    fn replay(
        &mut self,
        _from: Lsn,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        Ok(())
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(EmptyReader))
    }
}

fn read_linux_proc_status_bytes(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            let trimmed = rest.trim_start_matches(':').trim();
            let kb_str = trimmed.split_whitespace().next()?;
            let kb: u64 = kb_str.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

fn count_run_files(dir: &Path) -> (usize, u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut files = 0usize;
    let mut bytes = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("run")
            && let Ok(meta) = entry.metadata()
        {
            files += 1;
            bytes += meta.len();
        }
    }
    (files, bytes)
}

fn run_engine_ttl_idem_case(
    label: &str,
    total_keys: u64,
    ram_cap: usize,
    bloom_slice_counters: usize,
    table_bytes: u64,
    cache_bytes: u64,
) {
    const TTL_MS: u64 = 86_400_000; // 24 hours
    const START_MS: u64 = 1_000_000;
    const CHUNK: u64 = 512;

    let started = Instant::now();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "zr-eng-idem-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create temp root");

    let opts = StdOptions {
        sync: SyncMode::Os,
        ..StdOptions::default()
    };
    let part_dir = StdDir::open(root.join("part"), opts).expect("open part dir");
    let dev_dir = StdDir::open(root.join("dev"), opts).expect("open dev dir");

    let tables = [idem_table_spec(IDEM_TABLE_ID)];
    let settings = settings_for_tables(
        &tables,
        Settings {
            block_size: 16 * 1024,
            table_bytes,
            snapshot_every: u64::MAX / 2,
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
        run_merges_in_step: true,
        ..DiskStoreConfig::default()
    };
    let clock = Arc::new(SimClock::new(1_700_000_000_000_000_000));
    let store = DiskStore::open(part_dir, dev_dir, &tables, disk_cfg, clock, START_MS)
        .expect("open DiskStore");

    let idem_cfg = TtlIdemConfig {
        table: IDEM_TABLE_ID,
        ram_capacity: ram_cap,
        ttl_ms: TTL_MS,
        bloom_partitions: 4,
        bloom_slice_counters,
        ..TtlIdemConfig::default()
    };

    let cfg = EngineConfig {
        partition: 0,
        max_waiting: (CHUNK as usize) + 64,
        // Tiny legacy limit proves Engine uses TtlIdempotencyStore, not in-RAM IdemTable.
        idem_entries: 64,
        idem_bytes: 64 * 1024,
        ..EngineConfig::default()
    };

    let core = Core::new(Arc::new(CounterApp), 0, cfg.idem_entries, cfg.idem_bytes)
        .with_ttl_idempotency(store, idem_cfg);
    let mut engine: Engine<CounterApp, u64> =
        Engine::from_core(core, (), Box::new(NullWal::new()), cfg).expect("open engine");

    let t0 = Timestamp(START_MS * MS_NS);
    engine.set_time(t0);

    let caller_alice = Caller::new(b"acct-1", b"alice", b"tenant-a");
    let mut rss_at_steady: Option<u64> = None;
    let steady_mark = (total_keys / 5).max(CHUNK);

    let mut sent = 0u64;
    while sent < total_keys {
        let batch = (total_keys - sent).min(CHUNK);
        for off in 0..batch {
            let seq = sent + off + 1;
            engine.command(seq, &caller_alice, Some(IdemKey(u128::from(seq))), seq);
        }
        while engine.tick() {}
        let mut drained = 0u64;
        while let Some((tok, outcome)) = engine.next_outcome() {
            match outcome {
                Outcome::Accepted {
                    position,
                    reply,
                    duplicate,
                } => {
                    assert!(!duplicate, "initial command {tok} must not be duplicate");
                    assert_eq!(position.lsn, Lsn(tok));
                    let mut expected = [0u8; 16];
                    expected[..8].copy_from_slice(&tok.to_be_bytes());
                    expected[8..16].copy_from_slice(&(tok ^ 0xA5A5_5A5A_F0F0_0F0F).to_be_bytes());
                    assert_eq!(reply, expected);
                    drained += 1;
                }
                other => panic!("unexpected outcome for {tok}: {other:?}"),
            }
        }
        assert_eq!(drained, batch);
        sent += batch;
        if rss_at_steady.is_none() && sent >= steady_mark {
            engine.flush_auxiliary_stores();
            rss_at_steady = read_linux_proc_status_bytes("VmRSS");
        }
    }
    engine.flush_auxiliary_stores();

    let rss_end = read_linux_proc_status_bytes("VmRSS");
    let hwm_end = read_linux_proc_status_bytes("VmHWM");
    let (run_files, run_bytes) = count_run_files(&root.join("part"));

    assert_eq!(*engine.core().state(), total_keys);
    assert_eq!(engine.stats().remembered, total_keys as usize);
    assert_eq!(engine.ttl_idem_ram_len(), Some(ram_cap));
    assert_eq!(
        engine.ttl_idem_spilled_count(),
        Some(total_keys - ram_cap as u64)
    );
    assert!(
        run_files > 0 && run_bytes > table_bytes,
        "{label}: expected spilled .run files on disk, got files={run_files} bytes={run_bytes}"
    );

    if let (Some(r_steady), Some(r_end)) = (rss_at_steady, rss_end) {
        let rss_growth = r_end.saturating_sub(r_steady);
        let max_allowed_growth = (run_bytes / 2).max(128 << 20);
        assert!(
            rss_growth <= max_allowed_growth,
            "{label}: excessive VmRSS growth across spilled keys: 20%={r_steady} end={r_end} growth={rss_growth} vs run_bytes={run_bytes}"
        );
    }

    // 2. Inside the 24h TTL (`t0 + 12h`), repeat the VERY FIRST key (`IdemKey(1)`):
    //    must hit spillover on disk and return the original reply without re-deciding!
    let t_inside = Timestamp((START_MS + TTL_MS / 2) * MS_NS);
    engine.set_time(t_inside);
    engine.command(999_000_001, &caller_alice, Some(IdemKey(1)), 777_777);
    while engine.tick() {}
    let (_, dup_out) = engine.next_outcome().expect("duplicate outcome");
    let mut expected_first = [0u8; 16];
    expected_first[..8].copy_from_slice(&1u64.to_be_bytes());
    expected_first[8..16].copy_from_slice(&(1u64 ^ 0xA5A5_5A5A_F0F0_0F0F).to_be_bytes());
    match dup_out {
        Outcome::Accepted {
            position,
            reply,
            duplicate,
        } => {
            assert!(
                duplicate,
                "first key inside TTL must be detected as duplicate"
            );
            assert_eq!(
                position,
                Position {
                    partition: 0,
                    lsn: Lsn(1)
                }
            );
            assert_eq!(reply, expected_first);
        }
        other => panic!("expected Accepted duplicate for key 1, got {other:?}"),
    }
    assert_eq!(
        *engine.core().state(),
        total_keys,
        "duplicate command must not apply a second time"
    );

    // 3. Different caller scope or different routing key with `IdemKey(1)` must NOT collide.
    let caller_bob = Caller::new(b"acct-1", b"bob", b"tenant-b");
    engine.command(999_000_002, &caller_bob, Some(IdemKey(1)), 2);
    let caller_other_route = Caller::new(b"acct-2", b"alice", b"tenant-a");
    engine.command(999_000_003, &caller_other_route, Some(IdemKey(1)), 3);
    while engine.tick() {}
    for _ in 0..2 {
        let (_, out) = engine.next_outcome().unwrap();
        match out {
            Outcome::Accepted { duplicate, .. } => {
                assert!(
                    !duplicate,
                    "distinct scope or routing key must decide fresh"
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(*engine.core().state(), total_keys + 2);

    // 4. Advance past the 24h TTL (`t0 + 25h`): `IdemKey(1)` for `caller_alice`
    //    must expire and decide fresh!
    let t_expired = Timestamp((START_MS + TTL_MS + 3_600_000) * MS_NS);
    engine.set_time(t_expired);
    engine.command(999_000_004, &caller_alice, Some(IdemKey(1)), 42);
    while engine.tick() {}
    let (_, post_ttl) = engine.next_outcome().unwrap();
    match post_ttl {
        Outcome::Accepted {
            reply, duplicate, ..
        } => {
            assert!(!duplicate, "expired key past TTL must decide fresh");
            let mut expected_42 = [0u8; 16];
            expected_42[..8].copy_from_slice(&42u64.to_be_bytes());
            expected_42[8..16].copy_from_slice(&(42u64 ^ 0xA5A5_5A5A_F0F0_0F0F).to_be_bytes());
            assert_eq!(reply, expected_42);
        }
        other => panic!("unexpected post-TTL outcome: {other:?}"),
    }
    assert_eq!(*engine.core().state(), total_keys + 3);

    println!(
        "engine-ttl-idem[{label}]: keys={total_keys} ram_cap={ram_cap} spilled={} runs={run_files} ({:.2} MiB on disk) rss_20pct_mib={:.2} rss_end_mib={:.2} hwm_mib={:.2} elapsed_s={:.2}",
        total_keys - ram_cap as u64,
        run_bytes as f64 / (1024.0 * 1024.0),
        rss_at_steady.unwrap_or(0) as f64 / (1024.0 * 1024.0),
        rss_end.unwrap_or(0) as f64 / (1024.0 * 1024.0),
        hwm_end.unwrap_or(0) as f64 / (1024.0 * 1024.0),
        started.elapsed().as_secs_f64(),
    );

    drop(engine);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn engine_remembers_1m_keys_ci_with_bounded_ram_and_detects_first_key_duplicate_inside_ttl() {
    run_engine_ttl_idem_case(
        "1m-engine-ci",
        1_000_000,
        2_048,
        1_048_576, // 4 * 1 MiB = 4 MiB CountingBloomFilter
        8 << 20,
        4 << 20,
    );
}

#[test]
#[ignore = "10M-key 13.5 GiB DiskStore Engine test run in --release and recorded in docs/BENCHMARKS.md (#313)"]
fn engine_remembers_10m_keys_on_one_partition_with_bounded_ram_and_detects_first_key_duplicate() {
    run_engine_ttl_idem_case(
        "10m-engine",
        10_000_000,
        4_096,
        16_777_216, // 4 * 16 MiB = 64 MiB CountingBloomFilter
        16 << 20,
        16 << 20,
    );
}
