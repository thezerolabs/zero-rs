//! Integration test for priority admission under a reconnect storm (`#219`).
//!
//! Runs a live single-partition [`Runtime`] backed by [`SimDisk`] with
//! simulated write/sync latency advanced by a background clock driver, floods
//! the partition with background catch-up commands under an ordinary tenant
//! (no `bg:` or `catchup:` prefix), and submits two waves of live online
//! commands on the same tenant:
//! - Wave 1 arrives right behind the queued background burst.
//! - Wave 2 arrives mid-storm while the background backlog is draining.
//!
//! Compares `run_storm(true)` (priority admission enabled) against
//! `run_storm(false)` (strict FIFO intake) using commit ordering and
//! simulated-clock timestamps captured inside `App::apply` so results stay
//! deterministic and independent of wall-clock speed on shared hosts.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zero_rs_runtime::{
    AdmissionClass, DirStorage, IngressCapConfig, IngressGate, Origin, Outcome,
    PriorityAdmissionConfig, Runtime,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
};
use zr_io::{Clock, Faults, SimClock, SimDisk};

const WAIT: Duration = Duration::from_secs(15);
const BG_COUNT: usize = 48;
const WAVE1_ONLINE: usize = 4;
const WAVE2_ONLINE: usize = 4;
const ONLINE_TOTAL: usize = WAVE1_ONLINE + WAVE2_ONLINE;
const INTAKE_BURST: usize = 10;
const MAX_BATCH_RECORDS: usize = 10;
const BG_CEILING_PCT: u8 = 30;
const SYNC_LATENCY_NS: u64 = 3_000_000;
const CLOCK_STEP_NS: u64 = 500_000;
const CLOCK_TICK_SLEEP: Duration = Duration::from_micros(250);
const WAVE2_TRIGGER_BG_INDEX: usize = 5;
const MAX_BG_BEFORE_ONLINE: usize = 16;

const TAG_WARMUP: u8 = 0;
const TAG_BACKGROUND: u8 = 1;
const TAG_ONLINE_WAVE1: u8 = 2;
const TAG_ONLINE_WAVE2: u8 = 3;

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
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 += 1;
        self.cv.notify_all();
        while !guard.1 {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn wait_entered(&self, target: usize) {
        let deadline = Instant::now() + WAIT;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.0 < target {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for {target} held call(s)"
            );
            let (g, _) = self
                .cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
    }

    fn release_all(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = true;
        self.cv.notify_all();
    }
}

struct ClockDriver {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ClockDriver {
    fn start(clock: SimClock) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                thread::sleep(CLOCK_TICK_SLEEP);
                clock.advance(CLOCK_STEP_NS);
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ClockDriver {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

#[derive(Clone, Copy, Debug)]
struct StormCommand {
    tag: u8,
    id: u32,
    hold_slot: u8,
}

#[derive(Clone, Copy, Debug)]
struct AppliedEntry {
    tag: u8,
    applied_ns: u64,
}

#[derive(Clone)]
struct StormApp {
    clock: SimClock,
    hold_warmup: Arc<HoldGate>,
    hold_midstorm: Arc<HoldGate>,
    applied: Arc<Mutex<Vec<AppliedEntry>>>,
}

impl App for StormApp {
    type Command = StormCommand;
    type Query = ();
    type Fact = (u8, u32);
    type Reply = u32;
    type Answer = u64;
    type Rejection = String;
    type State = BTreeMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        BTreeMap::new()
    }

    fn decide(
        &self,
        _state: &Self::State,
        cmd: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        match cmd.hold_slot {
            1 => self.hold_warmup.enter_and_wait(),
            2 => self.hold_midstorm.enter_and_wait(),
            _ => {}
        }
        facts.push((cmd.tag, cmd.id));
        Ok(cmd.id)
    }

    fn apply(&self, state: &mut Self::State, &(tag, _id): &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        *state.entry(ctx.key.to_vec()).or_insert(0) += 1;
        if ctx.replay {
            return;
        }
        let applied_ns = self.clock.now();
        self.applied
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(AppliedEntry { tag, applied_ns });
    }

    fn query(&self, state: &Self::State, (): &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer {
        state.get(ctx.key).copied().unwrap_or(0)
    }

    fn decode_command(&self, _name: &str, _payload: &[u8]) -> Result<Self::Command, CodecError> {
        Err(CodecError::unsupported())
    }

    fn decode_query(&self, _name: &str, _payload: &[u8]) -> Result<Self::Query, CodecError> {
        Err(CodecError::unsupported())
    }

    fn encode_fact(&self, &(tag, id): &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.push(tag);
        out.extend_from_slice(&id.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        if bytes.len() != 5 {
            return Err(CodecError::new("fact len"));
        }
        let tag = bytes[0];
        let id = u32::from_le_bytes(bytes[1..5].try_into().map_err(|_| CodecError::new("id"))?);
        Ok(DecodeOutcome::Value((tag, id)))
    }

    fn encode_reply(&self, reply: &Self::Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        let arr: [u8; 4] = bytes.try_into().map_err(|_| CodecError::new("reply len"))?;
        Ok(DecodeOutcome::Value(u32::from_le_bytes(arr)))
    }

    fn encode_answer(&self, answer: &Self::Answer, out: &mut Vec<u8>) {
        out.extend_from_slice(&answer.to_le_bytes());
    }

    fn encode_rejection(&self, rej: &Self::Rejection, out: &mut Vec<u8>) {
        out.extend_from_slice(rej.as_bytes());
    }
}

#[derive(Debug)]
struct StormMetrics {
    wave1_max_bg_before: usize,
    max_bg_before_online: usize,
    bg_before_first_online: usize,
    bg_after_last_online: usize,
    online_max_applied_ns: u64,
    bg_last_applied_ns: u64,
    online_accepted: usize,
    bg_accepted: usize,
}

fn run_storm(enable_priority_admission: bool) -> StormMetrics {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(0x0219_0001, clock.clone());
    disk.set_faults(Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: (SYNC_LATENCY_NS, SYNC_LATENCY_NS),
        ..Faults::default()
    });
    let mut clock_driver = ClockDriver::start(clock.clone());

    let hold_warmup = HoldGate::new();
    let hold_midstorm = HoldGate::new();
    let applied = Arc::new(Mutex::new(Vec::with_capacity(1 + BG_COUNT + ONLINE_TOTAL)));

    let app = StormApp {
        clock,
        hold_warmup: Arc::clone(&hold_warmup),
        hold_midstorm: Arc::clone(&hold_midstorm),
        applied: Arc::clone(&applied),
    };

    let online_gate = IngressGate::shared(IngressCapConfig::new(256, 100));
    let bg_gate = IngressGate::shared(IngressCapConfig::new(256, 100));

    let mut builder = Runtime::builder(app)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("storm")))
        .configure(|cfg| {
            cfg.intake_burst = INTAKE_BURST;
            cfg.request_queue = 512;
            cfg.engine.max_batch_records = MAX_BATCH_RECORDS;
            cfg.engine.max_waiting = 512;
        });

    if enable_priority_admission {
        builder = builder
            .priority_admission(PriorityAdmissionConfig {
                background_ceiling_pct: BG_CEILING_PCT,
                tick_budget: INTAKE_BURST as u32,
                max_online_queue: 256,
                max_background_queue: 256,
                strict_cap: false,
            })
            .priority_admission_gates(Some(Arc::clone(&online_gate)), Some(Arc::clone(&bg_gate)));
    }

    let runtime = builder.start().expect("storm runtime starts cleanly");
    let handle = runtime.handle();

    // Pin the partition inside `decide` so the entire initial background burst
    // and wave-1 online commands queue behind it in the intake ring.
    let warmup = handle.command_from(
        Origin::new("warmup", "live-user", "acme"),
        None,
        StormCommand {
            tag: TAG_WARMUP,
            id: 0,
            hold_slot: 1,
        },
    );
    hold_warmup.wait_entered(1);

    let mut bg_calls = Vec::with_capacity(BG_COUNT);
    for i in 0..BG_COUNT {
        bg_calls.push(
            handle.command_from(
                Origin::new(format!("spoke-acct-{}", i % 8), "spoke-sync", "acme")
                    .with_admission(AdmissionClass::BackgroundCatchUp),
                None,
                StormCommand {
                    tag: TAG_BACKGROUND,
                    id: i as u32,
                    hold_slot: if i == WAVE2_TRIGGER_BG_INDEX { 2 } else { 0 },
                },
            ),
        );
    }

    let mut online_calls = Vec::with_capacity(ONLINE_TOTAL);
    for i in 0..WAVE1_ONLINE {
        online_calls.push(handle.command_from(
            Origin::new(format!("live-w1-{i}"), "live-user", "acme"),
            None,
            StormCommand {
                tag: TAG_ONLINE_WAVE1,
                id: i as u32,
                hold_slot: 0,
            },
        ));
    }

    hold_warmup.release_all();

    // Once background catch-up begins draining, enqueue wave-2 online commands
    // mid-storm on the same ordinary tenant `"acme"`.
    hold_midstorm.wait_entered(1);
    for i in 0..WAVE2_ONLINE {
        online_calls.push(handle.command_from(
            Origin::new(format!("live-w2-{i}"), "live-user", "acme"),
            None,
            StormCommand {
                tag: TAG_ONLINE_WAVE2,
                id: (WAVE1_ONLINE + i) as u32,
                hold_slot: 0,
            },
        ));
    }
    hold_midstorm.release_all();

    assert!(matches!(
        warmup.wait_timeout(WAIT),
        Ok(Outcome::Accepted { .. })
    ));
    let mut online_accepted = 0usize;
    for call in online_calls {
        match call.wait_timeout(WAIT) {
            Ok(Outcome::Accepted { .. }) => online_accepted += 1,
            Ok(other) => panic!("online command did not succeed: {other:?}"),
            Err(_) => panic!("online command timed out"),
        }
    }
    let mut bg_accepted = 0usize;
    for call in bg_calls {
        match call.wait_timeout(WAIT) {
            Ok(Outcome::Accepted { .. }) => bg_accepted += 1,
            Ok(other) => panic!("background command did not succeed: {other:?}"),
            Err(_) => panic!("background command timed out"),
        }
    }

    drop(handle);
    runtime.shutdown();
    clock_driver.stop_and_join();

    if enable_priority_admission {
        assert_eq!(online_gate.stats().admitted_total, 1 + ONLINE_TOTAL as u64);
        assert_eq!(online_gate.stats().shed_total, 0);
        assert_eq!(online_gate.depth(), 0);
        assert_eq!(bg_gate.stats().admitted_total, BG_COUNT as u64);
        assert_eq!(bg_gate.stats().shed_total, 0);
        assert_eq!(bg_gate.depth(), 0);
    }

    let entries = applied.lock().unwrap_or_else(|e| e.into_inner());
    let mut bg_seen = 0usize;
    let mut wave1_max_bg_before = 0usize;
    let mut max_bg_before_online = 0usize;
    let mut bg_before_first_online = None;
    let mut last_online_pos = 0usize;
    let mut online_max_applied_ns = 0u64;
    let mut bg_last_applied_ns = 0u64;

    for (pos, entry) in entries.iter().enumerate() {
        match entry.tag {
            TAG_WARMUP => {}
            TAG_BACKGROUND => {
                bg_seen += 1;
                bg_last_applied_ns = bg_last_applied_ns.max(entry.applied_ns);
            }
            TAG_ONLINE_WAVE1 | TAG_ONLINE_WAVE2 => {
                if bg_before_first_online.is_none() {
                    bg_before_first_online = Some(bg_seen);
                }
                if entry.tag == TAG_ONLINE_WAVE1 {
                    wave1_max_bg_before = wave1_max_bg_before.max(bg_seen);
                }
                max_bg_before_online = max_bg_before_online.max(bg_seen);
                last_online_pos = pos;
                online_max_applied_ns = online_max_applied_ns.max(entry.applied_ns);
            }
            other => panic!("unexpected fact tag {other}"),
        }
    }

    let bg_after_last_online = entries[last_online_pos + 1..]
        .iter()
        .filter(|e| e.tag == TAG_BACKGROUND)
        .count();

    StormMetrics {
        wave1_max_bg_before,
        max_bg_before_online,
        bg_before_first_online: bg_before_first_online.expect("online commands applied"),
        bg_after_last_online,
        online_max_applied_ns,
        bg_last_applied_ns,
        online_accepted,
        bg_accepted,
    }
}

#[test]
fn priority_admission_protects_online_commands_during_reconnect_storm() {
    let with_pa = run_storm(true);
    let without_pa = run_storm(false);

    assert_eq!(with_pa.online_accepted, ONLINE_TOTAL);
    assert_eq!(with_pa.bg_accepted, BG_COUNT);
    assert_eq!(without_pa.online_accepted, ONLINE_TOTAL);
    assert_eq!(without_pa.bg_accepted, BG_COUNT);

    // With priority admission enabled, wave-1 online commands jump ahead of
    // the entire queued background burst, wave-2 online commands bypass the
    // unstarted backlog mid-storm, and all online commands finish before the
    // background burst drains on the simulated clock.
    assert_eq!(
        with_pa.wave1_max_bg_before, 0,
        "wave-1 online commands must bypass the queued background burst: {with_pa:?}"
    );
    assert!(
        with_pa.max_bg_before_online <= MAX_BG_BEFORE_ONLINE,
        "online commands waited behind too many background commands: {with_pa:?}"
    );
    assert!(
        with_pa.bg_after_last_online >= 32,
        "expected most background commands to drain after online waves: {with_pa:?}"
    );
    assert!(
        with_pa.online_max_applied_ns < with_pa.bg_last_applied_ns,
        "online commands must complete before the background drain on SimClock: {with_pa:?}"
    );

    // Control: without priority admission, strict FIFO forces every online
    // command to wait behind the entire 48-command background burst and finish
    // at or after the background tail on the simulated clock.
    assert_eq!(
        without_pa.bg_before_first_online, BG_COUNT,
        "FIFO control must stall the first online command behind all background work: {without_pa:?}"
    );
    assert!(
        without_pa.max_bg_before_online > MAX_BG_BEFORE_ONLINE,
        "FIFO control must violate the online wait bound: {without_pa:?}"
    );
    assert_eq!(
        without_pa.bg_after_last_online, 0,
        "FIFO control must drain all background commands before online completes: {without_pa:?}"
    );
    assert!(
        without_pa.online_max_applied_ns >= without_pa.bg_last_applied_ns,
        "FIFO control online completion must lag the background drain on SimClock: {without_pa:?}"
    );
}
