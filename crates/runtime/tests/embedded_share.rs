//! The embedding program's share of a partition's queue: what it counts,
//! and that senders on many threads at once stay within it.

use std::time::{Duration, Instant};

use zero_rs_runtime::{Call, Handle, Outcome, Runtime, RuntimeError, Storage};
use zr_core::{Log, PartitionId, RefusalCode, SnapshotStore, StoreError};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

/// Far longer than anything here takes when it works.
const LONG: Duration = Duration::from_secs(20);

/// The storage of one partition, whose log the test can hold up.
struct HeldLog(MemLog);

impl Storage for HeldLog {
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

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A runtime of one partition on `log`, with a queue of 64 and an engine
/// that takes four commands while the log holds them up.
fn start(log: &MemLog) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 64;
            cfg.engine.max_waiting = 4;
        })
        .start()
        .unwrap()
}

/// With the log held up, sends the four commands the engine takes, each
/// seen taken before the next is sent, so that the partition then takes
/// nothing more and what follows stays in its queue.
fn fill_engine(handle: &Handle<Ledger>) -> Vec<Call<Outcome<Ledger>>> {
    (1..=4)
        .map(|waiting| {
            let call = handle.command("alice", Command::Deposit(1));
            wait_for("the engine to take the command", || {
                handle.stats_snapshot(0).unwrap().engine.waiting == waiting
            });
            call
        })
        .collect()
}

/// Sends commands through `handle` until one is refused, and returns those
/// that were taken. The refusal must be the share's.
fn until_refused(handle: &Handle<Ledger>) -> Vec<Call<Outcome<Ledger>>> {
    let mut calls = Vec::new();
    loop {
        assert!(
            calls.len() <= 64,
            "the embedding program was never turned away"
        );
        let call = handle.command("alice", Command::Deposit(1));
        if call.is_ready() {
            match call.wait() {
                Outcome::Refused(refusal) => {
                    assert_eq!(
                        refusal.detail,
                        "the embedding program has its whole share of the partition's queue in use"
                    );
                    return calls;
                }
                other => panic!("the embedding program was answered {other:?}"),
            }
        }
        calls.push(call);
    }
}

/// Waits for every call, each of which must be accepted.
fn all_accepted(calls: Vec<Call<Outcome<Ledger>>>) {
    for call in calls {
        let Ok(outcome) = call.wait_timeout(LONG) else {
            panic!("a call was never answered");
        };
        assert!(
            matches!(outcome, Outcome::Accepted { .. }),
            "a call was answered {outcome:?}"
        );
    }
}

#[test]
fn calls_queued_before_a_port_is_made_stand_outside_the_embedding_programs_share() {
    let log = MemLog::new();
    let runtime = start(&log);
    let handle = runtime.handle();
    log.hold(true);
    let mut calls = fill_engine(&handle);
    // Six in the queue while nothing but the queue bounds the program. They
    // go in uncounted, so that no call pays for a count while no share
    // holds.
    calls.extend((0..6).map(|_| handle.command("alice", Command::Deposit(1))));
    assert_eq!(handle.queued(0), 6);

    let port = runtime.edge(|| {}).unwrap();
    let share = port.share();
    assert_eq!(handle.share(), Some(share));
    let more = until_refused(&handle);
    assert_eq!(
        (more.len(), handle.queued(0)),
        (share, share + 6),
        "the share counts what was sent once the port was made"
    );
    calls.extend(more);
    log.hold(false);
    all_accepted(calls);

    // Once those are taken, the program has its whole share again, and no
    // more.
    wait_for("the queue to drain", || handle.queued(0) == 0);
    log.hold(true);
    let mut calls = fill_engine(&handle);
    let more = until_refused(&handle);
    assert_eq!((more.len(), handle.queued(0)), (share, share));
    calls.extend(more);
    log.hold(false);
    all_accepted(calls);
    drop(port);
    runtime.shutdown();
}

#[test]
fn eight_threads_that_flood_a_partition_through_the_handle_stay_within_the_share() {
    let log = MemLog::new();
    let runtime = start(&log);
    let handle = runtime.handle();
    let port = runtime.edge(|| {}).unwrap();
    let share = port.share();
    log.hold(true);
    let mut calls = fill_engine(&handle);
    // Each thread sends until it has been refused eight times, so that the
    // threads race for the share's last places again and again.
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let handle = handle.clone();
                scope.spawn(move || {
                    let mut taken = Vec::new();
                    let mut refused = 0;
                    while refused < 8 {
                        let call = handle.command("alice", Command::Deposit(1));
                        if !call.is_ready() {
                            taken.push(call);
                            continue;
                        }
                        match call.wait() {
                            Outcome::Refused(refusal) => {
                                assert_eq!(refusal.code, RefusalCode::Overloaded);
                                refused += 1;
                            }
                            other => panic!("the embedding program was answered {other:?}"),
                        }
                    }
                    taken
                })
            })
            .collect();
        for thread in threads {
            calls.extend(thread.join().expect("a sender panicked"));
        }
    });
    let stats = handle.stats_snapshot(0).unwrap();
    assert!(
        stats.queued <= share,
        "{} of the embedding program's requests are in the queue, past its share of {share}",
        stats.queued
    );
    assert_eq!(stats.queued, calls.len() - 4, "the engine holds four");
    assert!(handle.share_refused() > 0);
    assert_eq!(stats.queue_refused, 0, "the queue was never full");
    log.hold(false);
    all_accepted(calls);
    drop(port);
    runtime.shutdown();
}
