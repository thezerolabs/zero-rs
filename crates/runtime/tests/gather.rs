//! A partition whose log says that its appends wait for a full flush of a
//! device other logs share holds its next append back for more commands
//! (D419). Its thread sleeps parked meanwhile, until a sender brings a
//! command or the wait runs out, and does not spin. A shutdown writes what
//! was held back at once.
//!
//! The runtime runs on a simulated clock, so that a wait runs out only when
//! the test moves the clock.

use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_runtime::{Call, EngineStats, Handle, Outcome, Runtime, RuntimeError, Sleeps, Storage};
use zr_core::{Log, Lsn, PartitionId, SnapshotStore, StoreError};
use zr_io::SimClock;
use zr_testkit::MemLog;
use zr_testkit::ledger::{Balance, Command, Ledger};

const LONG: Duration = Duration::from_secs(20);

/// Far longer than any wait for more commands: a partition that slept this
/// long would show.
const SLEEP: Duration = Duration::from_secs(30);

const MS: u64 = 1_000_000;

/// The wall-clock time the simulated clock starts at.
const WALL: u64 = 1_700_000_000_000 * MS;

/// How long the first append is made to take, on the simulated clock. The
/// appends after it take no time on that clock, so the smoothed time comes
/// to 700 ms for the fifth command and 612.5 ms for the eighth, and the wait
/// for more commands, a sixteenth of it, to about 44 and 38 ms.
const TOOK: u64 = 800 * MS;

/// Shorter than any wait for more commands here, as a real time: a
/// partition that wakes more often than once in this long is not sleeping.
const SHORTEST_WAIT: Duration = Duration::from_millis(35);

/// One partition's log, kept by the test.
struct OneLog(MemLog);

impl Storage for OneLog {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, _partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.0.reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(None)
    }

    /// Nothing to guard: its logs are this storage's own memory, which no
    /// other runtime opens.
    fn lock(&mut self) -> Result<Option<zero_rs_runtime::DirLock>, RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
    ) -> Result<Option<zero_rs_runtime::RunBook>, StoreError> {
        Ok(None)
    }
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn accepted(outcome: Outcome<Ledger>) -> u64 {
    match outcome {
        Outcome::Accepted {
            reply: Balance(balance),
            ..
        } => balance,
        other => panic!("expected the command to be accepted, got {other:?}"),
    }
}

/// The balance a command's answer gives, once it comes.
fn answered(call: Call<Outcome<Ledger>>) -> u64 {
    match call.wait_timeout(LONG) {
        Ok(outcome) => accepted(outcome),
        Err(_) => panic!("no answer in {LONG:?}"),
    }
}

fn engine(handle: &Handle<Ledger>) -> EngineStats {
    handle.stats_snapshot(0).unwrap().engine
}

/// Sends a deposit and waits until the partition has decided it, as the
/// `n`th command.
fn decided(handle: &Handle<Ledger>, n: u64) -> Call<Outcome<Ledger>> {
    let call = handle.command("a", Command::Deposit(1));
    wait_for("the command to be decided", || {
        engine(handle).assigned == Lsn(n)
    });
    call
}

/// Waits until the partition has gone to sleep since `before`, then lets
/// `real` pass, and checks that it slept parked all along: no naps, and no
/// more sleeps than its wait allows.
fn sleeps_parked(handle: &Handle<Ledger>, before: Sleeps, real: Duration) {
    wait_for("the partition to sleep", || {
        handle.sleeps(0).parked > before.parked
    });
    let start = Instant::now();
    let parked = handle.sleeps(0).parked;
    std::thread::sleep(real);
    let after = handle.sleeps(0);
    let most = (start.elapsed().as_nanos() / SHORTEST_WAIT.as_nanos()) as u64 + 2;
    assert!(
        after.parked - parked <= most,
        "{} sleeps in {:?}: the partition does not sleep until its wait runs out",
        after.parked - parked,
        start.elapsed()
    );
    assert_eq!(after.naps, before.naps, "it napped while waiting");
    assert_eq!(after.in_ring, before.in_ring, "it slept in its log");
}

#[test]
fn a_partition_waiting_for_more_commands_sleeps_until_one_comes_or_the_wait_runs_out() {
    let log = MemLog::new();
    log.share_full_flushes(true);
    let clock = SimClock::new(WALL);
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(OneLog(log.clone()))
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| cfg.max_sleep = SLEEP)
        .start()
        .unwrap();
    let handle = runtime.handle();

    // The log is timed: an append of one that takes `TOOK`, and one of the
    // three that came in meanwhile.
    log.hold(true);
    let first = decided(&handle, 1);
    let more: Vec<_> = (2..=4).map(|n| decided(&handle, n)).collect();
    clock.advance(TOOK);
    log.hold(false);
    assert_eq!(accepted(first.wait()), 1);
    for call in more {
        accepted(call.wait());
    }
    assert_eq!(log.appends(), 2);
    let e = engine(&handle);
    assert_eq!((e.gathers, e.gather_timeouts), (0, 0));

    // One command waits for two more. The clock stands still, so the wait
    // does not run out, and the partition sleeps.
    let before = handle.sleeps(0);
    let fifth = decided(&handle, 5);
    sleeps_parked(&handle, before, Duration::from_millis(300));
    assert!(!fifth.is_ready(), "the command was written alone");
    assert_eq!(log.appends(), 2);

    // Each new command wakes it, and the third makes the count.
    let sixth = handle.command("a", Command::Deposit(1));
    let seventh = handle.command("a", Command::Deposit(1));
    let mut balances: Vec<u64> = [fifth, sixth, seventh].into_iter().map(answered).collect();
    balances.sort_unstable();
    assert_eq!(balances, vec![5, 6, 7]);
    assert_eq!(log.appends(), 3, "the three went in one append");
    let e = engine(&handle);
    assert_eq!((e.gathers, e.gather_timeouts), (1, 0));

    // One more waits for two that do not come, until its wait runs out.
    let before = handle.sleeps(0);
    let eighth = decided(&handle, 8);
    sleeps_parked(&handle, before, Duration::from_millis(200));
    assert!(!eighth.is_ready());
    clock.advance(TOOK);
    assert_eq!(answered(eighth), 8);
    assert_eq!(log.appends(), 4);
    let e = engine(&handle);
    assert_eq!((e.gathers, e.gather_timeouts), (2, 1));

    // After an append of one, one does not wait.
    let ninth = handle.command("a", Command::Deposit(1));
    assert_eq!(answered(ninth), 9);
    assert_eq!(engine(&handle).gathers, 2);

    drop(handle);
    runtime.shutdown();
}

#[test]
fn a_shutdown_writes_what_a_partition_held_back_for_more_commands() {
    let log = MemLog::new();
    log.share_full_flushes(true);
    let clock = SimClock::new(WALL);
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(OneLog(log.clone()))
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| cfg.max_sleep = SLEEP)
        .start()
        .unwrap();
    let handle = runtime.handle();
    log.hold(true);
    let first = decided(&handle, 1);
    let more: Vec<_> = (2..=4).map(|n| decided(&handle, n)).collect();
    clock.advance(TOOK);
    log.hold(false);
    accepted(first.wait());
    for call in more {
        accepted(call.wait());
    }

    let before = handle.sleeps(0);
    let fifth = decided(&handle, 5);
    sleeps_parked(&handle, before, Duration::from_millis(50));
    drop(handle);
    let start = Instant::now();
    runtime.shutdown();
    assert!(
        start.elapsed() < LONG,
        "the shutdown waited {:?}",
        start.elapsed()
    );
    assert_eq!(answered(fifth), 5, "what was built is written, not dropped");
    assert_eq!(log.appends(), 3);
    assert_eq!(log.reopen().last(), Lsn(5));
}
