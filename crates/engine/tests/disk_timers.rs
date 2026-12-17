//! End-to-end `Engine` and replica `Core` tests for `DiskTimerWheel` and the
//! 60-second bounded RAM prefetch window (`#312`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use zero_rs_engine::{
    Caller, Core, Engine, EngineConfig, Outcome, TIMER_TABLE_ID, TimerWheelConfig, timer_table_spec,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Log, LogError, LogReader, Lsn,
    PartitionId, QueryCtx, Records, SnapshotCtx, Timer, TimerPlan, Timestamp,
};
use zr_io::{SimClock, StdDir, StdOptions, SyncMode};
use zr_state::disk::settings_for_tables;
use zr_state::merge::DeviceMeasureMode;
use zr_state::{DiskStore, DiskStoreConfig, Settings};

const MS_NS: u64 = 1_000_000;
const GB: u64 = 1_000_000_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct StormState {
    scheduled_total: u64,
    fired_count: u64,
    fired_sum: u128,
    fired_xor: u64,
    fired_order_sample: Vec<u64>,
}

#[derive(Clone, Debug)]
enum StormCmd {
    ScheduleBatch {
        first_id: u64,
        count: u32,
        base_due_ns: u64,
        stride_ns: u64,
    },
    Cancel(u64),
    TimerFired(u64),
}

#[derive(Clone, Debug)]
enum StormFact {
    ScheduleBatch {
        first_id: u64,
        count: u32,
        base_due_ns: u64,
        stride_ns: u64,
    },
    Cancel(u64),
    TimerFired(u64),
}

struct TimerStormApp {
    record_order_sample_limit: usize,
}

impl App for TimerStormApp {
    type Command = StormCmd;
    type Query = ();
    type Fact = StormFact;
    type Reply = u64;
    type Answer = StormState;
    type Rejection = String;
    type State = StormState;

    fn init(&self, _partition: PartitionId) -> Self::State {
        StormState::default()
    }

    fn on_timer(&self, _state: &Self::State, timer: &Timer) -> Option<Self::Command> {
        Some(StormCmd::TimerFired(timer.id))
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        match *command {
            StormCmd::ScheduleBatch {
                first_id,
                count,
                base_due_ns,
                stride_ns,
            } => {
                facts.push(StormFact::ScheduleBatch {
                    first_id,
                    count,
                    base_due_ns,
                    stride_ns,
                });
                Ok(state.scheduled_total + u64::from(count))
            }
            StormCmd::Cancel(id) => {
                facts.push(StormFact::Cancel(id));
                Ok(id)
            }
            StormCmd::TimerFired(id) => {
                facts.push(StormFact::TimerFired(id));
                Ok(id)
            }
        }
    }

    fn apply_timers(&self, fact: &Self::Fact, key: &[u8], timers: &mut TimerPlan) {
        match *fact {
            StormFact::ScheduleBatch {
                first_id, count, ..
            } => {
                for offset in 0..u64::from(count) {
                    timers.set(first_id + offset, key.len(), 8);
                }
            }
            StormFact::Cancel(id) => {
                timers.cancel(id);
            }
            StormFact::TimerFired(_) => {}
        }
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        match *fact {
            StormFact::ScheduleBatch {
                first_id,
                count,
                base_due_ns,
                stride_ns,
            } => {
                for offset in 0..u64::from(count) {
                    let id = first_id + offset;
                    let due = Timestamp(base_due_ns + offset.saturating_mul(stride_ns));
                    ctx.timers.set(Timer::new(
                        id,
                        due,
                        ctx.key.to_vec(),
                        id.to_be_bytes().to_vec(),
                    ));
                }
                state.scheduled_total += u64::from(count);
            }
            StormFact::Cancel(id) => {
                ctx.timers.cancel(id);
            }
            StormFact::TimerFired(id) => {
                state.fired_count += 1;
                state.fired_sum += u128::from(id);
                state.fired_xor ^= id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                if state.fired_order_sample.len() < self.record_order_sample_limit {
                    state.fired_order_sample.push(id);
                }
            }
        }
    }

    fn query(
        &self,
        state: &Self::State,
        _query: &Self::Query,
        _ctx: &QueryCtx<'_>,
    ) -> Self::Answer {
        state.clone()
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match *fact {
            StormFact::ScheduleBatch {
                first_id,
                count,
                base_due_ns,
                stride_ns,
            } => {
                out.push(1);
                out.extend_from_slice(&first_id.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(&base_due_ns.to_le_bytes());
                out.extend_from_slice(&stride_ns.to_le_bytes());
            }
            StormFact::Cancel(id) => {
                out.push(2);
                out.extend_from_slice(&id.to_le_bytes());
            }
            StormFact::TimerFired(id) => {
                out.push(3);
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        match bytes.first().copied() {
            Some(1) if bytes.len() == 29 => {
                let first_id = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
                let count = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
                let base_due_ns = u64::from_le_bytes(bytes[13..21].try_into().unwrap());
                let stride_ns = u64::from_le_bytes(bytes[21..29].try_into().unwrap());
                Ok(DecodeOutcome::Value(StormFact::ScheduleBatch {
                    first_id,
                    count,
                    base_due_ns,
                    stride_ns,
                }))
            }
            Some(2) if bytes.len() == 9 => {
                let id = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
                Ok(DecodeOutcome::Value(StormFact::Cancel(id)))
            }
            Some(3) if bytes.len() == 9 => {
                let id = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
                Ok(DecodeOutcome::Value(StormFact::TimerFired(id)))
            }
            _ => Err(CodecError::new("corrupt StormFact")),
        }
    }

    fn encode_reply(&self, reply: &Self::Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("corrupt reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn snapshot(&self, state: &Self::State, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&state.scheduled_total.to_le_bytes());
        out.extend_from_slice(&state.fired_count.to_le_bytes());
        out.extend_from_slice(&state.fired_sum.to_le_bytes());
        out.extend_from_slice(&state.fired_xor.to_le_bytes());
        let len = state.fired_order_sample.len() as u32;
        out.extend_from_slice(&len.to_le_bytes());
        for &id in &state.fired_order_sample {
            out.extend_from_slice(&id.to_le_bytes());
        }
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        if bytes.len() < 44 {
            return Err(CodecError::new("truncated StormState snapshot"));
        }
        let scheduled_total = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let fired_count = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let fired_sum = u128::from_le_bytes(bytes[16..32].try_into().unwrap());
        let fired_xor = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        let len = u32::from_le_bytes(bytes[40..44].try_into().unwrap()) as usize;
        if bytes.len() != 44 + len * 8 {
            return Err(CodecError::new("mismatched StormState sample length"));
        }
        let mut fired_order_sample = Vec::with_capacity(len);
        for i in 0..len {
            let off = 44 + i * 8;
            fired_order_sample.push(u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()));
        }
        Ok(StormState {
            scheduled_total,
            fired_count,
            fired_sum,
            fired_xor,
            fired_order_sample,
        })
    }
}

type ReplicaStream = Arc<Mutex<VecDeque<(Lsn, Vec<u8>)>>>;

/// Streaming WAL log that forwards every appended `(Lsn, Vec<u8>)` record to a
/// replica queue without retaining historical records in memory.
struct StreamingReplicationLog {
    last: u64,
    flying: Option<u64>,
    replica_stream: ReplicaStream,
}

impl StreamingReplicationLog {
    fn new(replica_stream: ReplicaStream) -> Self {
        Self {
            last: 0,
            flying: None,
            replica_stream,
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

impl Log for StreamingReplicationLog {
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
        let mut q = self
            .replica_stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for rec in records.iter() {
            self.last += 1;
            q.push_back((Lsn(self.last), rec.to_vec()));
        }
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

fn open_timer_disk_store(root: &Path, label: &str) -> DiskStore {
    let opts = StdOptions {
        sync: SyncMode::Os,
        ..StdOptions::default()
    };
    let part_dir = StdDir::open(root.join(format!("{label}-part")), opts).expect("open part dir");
    let dev_dir = StdDir::open(root.join(format!("{label}-dev")), opts).expect("open dev dir");
    let tables = [timer_table_spec(TIMER_TABLE_ID)];
    let settings = settings_for_tables(
        &tables,
        Settings {
            block_size: 16 * 1024,
            table_bytes: 8 << 20,
            snapshot_every: u64::MAX / 2,
            tier_ratio: 6,
            ..Settings::default()
        },
    );
    let cfg = DiskStoreConfig {
        settings,
        stated_device_rate: Some(4 * GB),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: Some(8 << 20),
        cache_account_bytes: 8 << 20,
        cache_shards: 8,
        log_reserve_bytes: 0,
        read_back_through_cache: true,
        run_merges_in_step: true,
        ..DiskStoreConfig::default()
    };
    let clock = Arc::new(SimClock::new(1_700_000_000_000_000_000));
    DiskStore::open(part_dir, dev_dir, &tables, cfg, clock, 1_000).expect("open timer DiskStore")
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

#[test]
fn engine_schedules_500k_timers_with_bounded_ram_and_fires_all_once_on_primary_and_replica() {
    const TOTAL_TIMERS: u64 = 500_000;
    const PER_CMD: u32 = 1_000;
    const MAX_PREFETCH: usize = 2_048;
    const PREFETCH_WINDOW_MS: u64 = 60_000;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("zr-500k-timers-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create temp root");

    let primary_store = open_timer_disk_store(&root, "primary");
    let replica_store = open_timer_disk_store(&root, "replica");
    let wheel_cfg = TimerWheelConfig {
        table: TIMER_TABLE_ID,
        prefetch_window_ms: PREFETCH_WINDOW_MS,
        max_prefetch_entries: MAX_PREFETCH,
    };

    let app = Arc::new(TimerStormApp {
        record_order_sample_limit: 16,
    });
    let replica_stream = Arc::new(Mutex::new(VecDeque::new()));
    let log = Box::new(StreamingReplicationLog::new(Arc::clone(&replica_stream)));

    let cfg = EngineConfig {
        partition: 0,
        max_timers: TOTAL_TIMERS as usize,
        timer_burst: 1_024,
        idem_entries: 1_024,
        idem_bytes: 256 * 1024,
        ..EngineConfig::default()
    };

    let primary_core = Core::new(Arc::clone(&app), 0, cfg.idem_entries, cfg.idem_bytes)
        .with_disk_timer_wheel(primary_store, wheel_cfg);
    let mut engine: Engine<TimerStormApp, u64> =
        Engine::from_core(primary_core, (), log, cfg).expect("open primary engine");
    let mut replica = Core::new(Arc::clone(&app), 0, 1_024, 256 * 1024)
        .with_disk_timer_wheel(replica_store, wheel_cfg);

    let drain_to_replica = |stream: &ReplicaStream, replica: &mut Core<TimerStormApp>| {
        let mut q = stream.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some((lsn, bytes)) = q.pop_front() {
            replica
                .apply_record(lsn, &bytes)
                .expect("replica apply_record");
        }
    };

    // 1. At `t = 0`, schedule 500,000 timers due across `[120s .. 170s]` — strictly
    //    outside the 60s prefetch window (`0 + 60s = 60s < 120s`), so ZERO timers
    //    may enter the RAM prefetch cache while all 500,000 spill to DiskStore!
    engine.set_time(Timestamp(0));
    let cmds = (TOTAL_TIMERS / u64::from(PER_CMD)) as usize;
    for batch_idx in 0..cmds {
        let first_id = (batch_idx as u64) * u64::from(PER_CMD) + 1;
        let base_due_ns = 120_000 * MS_NS + (batch_idx as u64) * 100 * MS_NS;
        let caller = Caller::key(b"sched");
        engine.command(
            batch_idx as u64,
            &caller,
            None,
            StormCmd::ScheduleBatch {
                first_id,
                count: PER_CMD,
                base_due_ns,
                stride_ns: 100_000, // 0.1 ms stride across 1,000 timers
            },
        );
        while engine.tick() {}
        while let Some((_, outcome)) = engine.next_outcome() {
            assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
        }
        assert_eq!(
            engine.timer_prefetched_len(),
            0,
            "long-horizon timers beyond 60s prefetch window must stay off RAM"
        );
        drain_to_replica(&replica_stream, &mut replica);
        assert_eq!(replica.timer_prefetched_len(), 0);
    }
    engine.flush_auxiliary_stores();
    replica.flush_auxiliary_stores();

    assert_eq!(engine.stats().timers, TOTAL_TIMERS as usize);
    assert_eq!(replica.timers(), TOTAL_TIMERS as usize);
    assert_eq!(engine.timer_prefetched_len(), 0);
    assert_eq!(replica.timer_prefetched_len(), 0);

    let (primary_runs, primary_run_bytes) = count_run_files(&root.join("primary-part"));
    let (replica_runs, replica_run_bytes) = count_run_files(&root.join("replica-part"));
    assert!(
        primary_runs > 0 && primary_run_bytes > 4 << 20,
        "primary DiskStore must spill 500k timers to sorted .run files on disk: runs={primary_runs} bytes={primary_run_bytes}"
    );
    assert!(
        replica_runs > 0 && replica_run_bytes > 4 << 20,
        "replica DiskStore must spill 500k timers to sorted .run files on disk: runs={replica_runs} bytes={replica_run_bytes}"
    );

    // 2. Advance clock to `t = 80s` (`80s + 60s = 140s >= 120s`): prefetch window
    //    must warm to at most `MAX_PREFETCH = 2,048` timers in RAM!
    engine.set_time(Timestamp(80_000 * MS_NS));
    assert_eq!(
        engine.timer_prefetched_len(),
        MAX_PREFETCH,
        "RAM prefetch must cap strictly at max_prefetch_entries"
    );

    // 3. Advance clock to `t = 200s` so all 500,000 timers are due and fire them
    //    all through `Engine::tick`, streaming every committed WAL record onto `replica`.
    engine.set_time(Timestamp(200_000 * MS_NS));
    let mut ticks = 0usize;
    while engine.stats().timers > 0 || engine.tick() {
        ticks += 1;
        assert!(
            engine.timer_prefetched_len() <= MAX_PREFETCH,
            "RAM prefetch exceeded bound {} on tick {ticks}: {}",
            MAX_PREFETCH,
            engine.timer_prefetched_len()
        );
        let _ = engine.tick();
        while engine.next_outcome().is_some() {}
        drain_to_replica(&replica_stream, &mut replica);
        assert!(replica.timer_prefetched_len() <= MAX_PREFETCH);
    }
    drain_to_replica(&replica_stream, &mut replica);
    engine.flush_auxiliary_stores();
    replica.flush_auxiliary_stores();

    // 4. Advance further to `t = 300s` to verify zero duplicate firings.
    engine.set_time(Timestamp(300_000 * MS_NS));
    assert!(!engine.tick());
    drain_to_replica(&replica_stream, &mut replica);

    let stats = engine.stats();
    assert_eq!(stats.timers_fired, TOTAL_TIMERS);
    assert_eq!(stats.timers_dropped, 0);
    assert_eq!(stats.timers, 0);
    assert_eq!(replica.timers(), 0);
    assert_eq!(engine.timer_prefetched_len(), 0);
    assert_eq!(replica.timer_prefetched_len(), 0);

    let expected_sum: u128 = u128::from(TOTAL_TIMERS) * u128::from(TOTAL_TIMERS + 1) / 2;
    let primary_state = engine.core().state();
    let replica_state = replica.state();
    assert_eq!(primary_state.fired_count, TOTAL_TIMERS);
    assert_eq!(primary_state.fired_sum, expected_sum);
    assert_eq!(
        primary_state, replica_state,
        "primary and replica states must match identically after firing all 500,000 timers"
    );
    let expected_first_16: Vec<u64> = (1..=16).collect();
    assert_eq!(primary_state.fired_order_sample, expected_first_16);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn disk_timer_wheel_engine_preserves_sub_ms_order_cancel_and_streaming_snapshot_restore() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("zr-snap-timers-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create temp root");

    let wheel_cfg = TimerWheelConfig {
        table: TIMER_TABLE_ID,
        prefetch_window_ms: 60_000,
        max_prefetch_entries: 16,
    };
    let app = Arc::new(TimerStormApp {
        record_order_sample_limit: 64,
    });
    let replica_stream = Arc::new(Mutex::new(VecDeque::new()));
    let log = Box::new(StreamingReplicationLog::new(Arc::clone(&replica_stream)));

    let cfg = EngineConfig {
        max_timers: 4_096,
        ..EngineConfig::default()
    };
    let primary_core = Core::new(Arc::clone(&app), 0, cfg.idem_entries, cfg.idem_bytes)
        .with_disk_timer_wheel(open_timer_disk_store(&root, "snap-p"), wheel_cfg);
    let mut engine: Engine<TimerStormApp, u64> =
        Engine::from_core(primary_core, (), log, cfg.clone()).unwrap();

    // Schedule 40 timers beyond 60s (`t = 120s`) with sub-millisecond spacing,
    // then cancel timer #2 and replace timer #5 to an earlier nanosecond within
    // the SAME millisecond as timer #1 (`120_000_000_100 ns` < `120_000_000_500 ns`)!
    engine.set_time(Timestamp(0));
    let caller = Caller::key(b"k");
    engine.command(
        1,
        &caller,
        None,
        StormCmd::ScheduleBatch {
            first_id: 1,
            count: 40,
            base_due_ns: 120_000 * MS_NS + 500,
            stride_ns: 1_000,
        },
    );
    engine.command(2, &caller, None, StormCmd::Cancel(2));
    engine.command(
        3,
        &caller,
        None,
        StormCmd::ScheduleBatch {
            first_id: 5,
            count: 1,
            base_due_ns: 120_000 * MS_NS + 100, // Earlier sub-ms within 120_000 ms than id=1!
            stride_ns: 0,
        },
    );
    while engine.tick() {}
    while engine.next_outcome().is_some() {}
    engine.flush_auxiliary_stores();
    assert_eq!(engine.stats().timers, 39);
    assert_eq!(engine.timer_prefetched_len(), 0);

    // Take a snapshot while all 39 timers are unprefetched on disk and restore
    // into a fresh disk-backed Core (`max_prefetch_entries = 16`).
    let mut snap_bytes = Vec::new();
    let snap_lsn = engine.core().applied();
    assert!(engine.core().snapshot(&mut snap_bytes));

    let root_for_factory = root.clone();
    let factory = Arc::new(move || {
        let store = open_timer_disk_store(&root_for_factory, "snap-restored");
        Ok((Box::new(store) as Box<dyn zr_core::StateStore>, wheel_cfg))
    });
    let restored_core = Core::restore_with_timer_factory(
        Arc::clone(&app),
        0,
        cfg.idem_entries,
        cfg.idem_bytes,
        snap_lsn,
        &snap_bytes,
        Some(factory),
    )
    .expect("restore snapshot into disk timer wheel");
    assert_eq!(restored_core.timers(), 39);
    assert_eq!(restored_core.timer_prefetched_len(), 0);

    let log2 = Box::new(StreamingReplicationLog {
        last: snap_lsn.0,
        flying: None,
        replica_stream: Arc::new(Mutex::new(VecDeque::new())),
    });
    let mut restored_engine: Engine<TimerStormApp, u64> =
        Engine::from_core(restored_core, (), log2, cfg).unwrap();
    restored_engine.set_time(Timestamp(130_000 * MS_NS));
    while restored_engine.stats().timers > 0 || restored_engine.tick() {
        assert!(restored_engine.timer_prefetched_len() <= 16);
        let _ = restored_engine.tick();
        while restored_engine.next_outcome().is_some() {}
    }
    assert_eq!(restored_engine.stats().timers_fired, 39);
    // Timer #5 (`120_000 ms + 100 ns`) must fire BEFORE Timer #1 (`120_000 ms + 500 ns`),
    // and cancelled Timer #2 must never fire!
    let sample = &restored_engine.core().state().fired_order_sample;
    assert_eq!(sample[0], 5);
    assert_eq!(sample[1], 1);
    assert_eq!(sample[2], 3);
    assert_eq!(sample[3], 4);
    assert_eq!(sample[4], 6);
    assert!(!sample.contains(&2));

    let _ = std::fs::remove_dir_all(&root);
}
