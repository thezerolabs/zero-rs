//! A record whose `apply` breaks a timer limit with a timer it did not
//! declare in `App::apply_timers` leaves the partition's state with part of
//! the record. The partition stops, says why in the health report, and its
//! thread sleeps, though the timers it holds are overdue.
//!
//! The runtime runs on a simulated clock, so that the timers fall due only
//! when the test moves the clock.

use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_runtime::{Call, Outcome, Runtime};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    RefusalCode, Timer, Timestamp,
};
use zr_io::SimClock;

const LONG: Duration = Duration::from_secs(20);

/// How long the partition's thread sleeps at most when nothing wakes it.
const SLEEP: Duration = Duration::from_millis(50);

const SECOND: u64 = 1_000_000_000;

/// The wall-clock time the simulated clock starts at.
const WALL: u64 = 1_700_000_000 * SECOND;

/// An application whose `apply` sets the timer its fact names and declares
/// none of them.
struct Undeclared;

/// Timer `id`, due at `due`, with a payload of `len` bytes.
type Set = (u64, u64, u32);

impl App for Undeclared {
    type Command = Set;
    type Query = ();
    type Fact = Set;
    type Reply = ();
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &Set,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Set>,
    ) -> Result<(), ()> {
        facts.push(*command);
        Ok(())
    }

    fn apply(&self, state: &mut u64, fact: &Set, ctx: &mut ApplyCtx<'_>) {
        *state += 1;
        let (id, due, len) = *fact;
        ctx.timers.set(Timer::new(
            id,
            Timestamp(due),
            ctx.key.to_vec(),
            vec![b'p'; len as usize],
        ));
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn encode_fact(&self, fact: &Set, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.0.to_le_bytes());
        out.extend_from_slice(&fact.1.to_le_bytes());
        out.extend_from_slice(&fact.2.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Set>, CodecError> {
        if bytes.len() != 20 {
            return Err(CodecError::new("expected 20 bytes"));
        }
        let id = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let due = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let len = u32::from_le_bytes(bytes[16..].try_into().unwrap());
        Ok(DecodeOutcome::Value((id, due, len)))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

fn answer(call: Call<Outcome<Undeclared>>) -> Outcome<Undeclared> {
    call.wait_timeout(LONG)
        .unwrap_or_else(|_| panic!("no answer in {LONG:?}"))
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_partition_left_incomplete_by_an_undeclared_timer_stops_and_sleeps() {
    let clock = SimClock::new(WALL);
    let runtime = Runtime::builder(Undeclared)
        .partitions(1)
        .memory()
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            cfg.max_sleep = SLEEP;
            cfg.engine.max_timer_bytes = 16;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();

    // A timer within the limit, due in ten seconds.
    let due = WALL + 10 * SECOND;
    let first = answer(handle.command("k", (1, due, 4)));
    assert!(matches!(first, Outcome::Accepted { .. }), "{first:?}");
    // One past it: `apply` has run when the limit is met.
    let second = answer(handle.command("k", (2, due, 64)));
    let refusal = second.refusal().expect("the second command is refused");
    assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");

    // The partition is reported stopped, with the breach as its reason.
    wait_for("the partition to be reported stopped", || {
        !runtime.health().stopped.is_empty()
    });
    let health = runtime.health();
    assert_eq!(health.stopped.len(), 1, "{:?}", health.stopped);
    assert!(
        health.stopped[0].1.contains("limit of timer bytes"),
        "{:?}",
        health.stopped
    );

    // Its timer is overdue now, and the thread still sleeps: no more
    // than its longest sleep allows in the time, and none of them short.
    clock.advance(60 * SECOND);
    let before = handle.sleeps(0);
    wait_for("the partition to sleep", || {
        handle.sleeps(0).parked > before.parked
    });
    let start = Instant::now();
    let parked = handle.sleeps(0).parked;
    std::thread::sleep(Duration::from_millis(400));
    let after = handle.sleeps(0);
    let most = (start.elapsed().as_nanos() / SLEEP.as_nanos()) as u64 + 2;
    assert!(
        after.parked - parked <= most,
        "{} sleeps in {:?}: the partition does not sleep",
        after.parked - parked,
        start.elapsed()
    );

    // Later requests are refused with the reason.
    let third = answer(handle.command("k", (3, due, 1)));
    let refusal = third.refusal().expect("the third command is refused");
    assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}");

    drop(handle);
    runtime.shutdown();
}
