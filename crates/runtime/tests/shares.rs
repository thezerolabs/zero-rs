//! The share of a partition's queue that each source of requests may hold:
//! the embedding program's own calls, as one more source beside the edge
//! ports.

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use zero_rs_runtime::{
    Call, EdgeEvent, EdgePort, Handle, Origin, Outcome, Runtime, RuntimeConfig, RuntimeError,
    Storage,
};
use zr_core::{Log, PartitionId, Refusal, RefusalCode, SnapshotStore, StoreError};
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

/// Reads the port's answers until `count` have come, each of them an
/// accepted command.
fn accepted_at(port: &mut EdgePort<Ledger>, count: usize) {
    let mut accepted = 0;
    wait_for("the edge's answers", || {
        while let Some(event) = port.poll() {
            match event {
                EdgeEvent::Outcome {
                    outcome: Outcome::Accepted { .. },
                    ..
                } => accepted += 1,
                EdgeEvent::Outcome {
                    request, outcome, ..
                } => panic!("request {request} of the edge was answered {outcome:?}"),
                _ => panic!("the edge was answered with something other than an outcome"),
            }
        }
        accepted == count
    });
}

#[test]
fn an_embedding_program_that_floods_a_partition_leaves_an_edge_its_share() {
    let log = MemLog::new();
    let runtime = Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 64;
            cfg.engine.max_waiting = 4;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();
    // An even part of the queue after an eighth is kept back, for the port
    // and the embedding program.
    let share = port.share();
    assert_eq!(share, 28);

    // With the disk held up the engine takes four commands and then nothing
    // more, so the embedding program sends to the partition far faster than
    // it takes them, until it is turned away.
    log.hold(true);
    let mut calls = Vec::new();
    let refusal = loop {
        assert!(
            calls.len() <= 64 + 4,
            "the embedding program was never turned away"
        );
        let call = handle.command("alice", Command::Deposit(1));
        if call.is_ready() {
            break call.wait();
        }
        calls.push(call);
    };
    match refusal {
        Outcome::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Overloaded),
        other => panic!("the embedding program was answered {other:?}"),
    }

    // The edge's commands for the same partition, as many as its share,
    // all enter.
    let refused: Vec<_> = (1..=share as u64)
        .filter_map(|request| {
            port.command(1, request, Origin::key("alice"), None, Command::Deposit(1))
                .err()
        })
        .collect();
    port.flush();
    log.hold(false);
    assert!(
        refused.is_empty(),
        "the embedding program kept the edge out of its share ({} of the edge's {share} commands were refused): {:?}",
        refused.len(),
        refused.first()
    );

    // With the disk going on again, every command that entered is accepted.
    accepted_at(&mut port, share);
    for call in calls {
        assert!(
            matches!(call.wait(), Outcome::Accepted { .. }),
            "a command the embedding program queued was not accepted"
        );
    }
    drop(port);
    runtime.shutdown();
}

/// A runtime of one partition on `log`, with a queue of 64 and an engine
/// that takes four commands while the log holds them up, changed by
/// `change`.
fn start(log: &MemLog, change: impl FnOnce(&mut RuntimeConfig)) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 64;
            cfg.engine.max_waiting = 4;
            change(cfg);
        })
        .start()
        .unwrap()
}

/// With the log held up, sends commands through `handle` until one is
/// refused, and returns the calls that were taken and the refusal. The
/// first four fill the engine, each seen taken before the next is sent, so
/// that the partition then takes nothing more and the rest stay in its
/// queue.
fn flood(handle: &Handle<Ledger>) -> (Vec<Call<Outcome<Ledger>>>, Refusal) {
    let mut calls = Vec::new();
    for waiting in 1..=4 {
        calls.push(handle.command("alice", Command::Deposit(1)));
        wait_for("the engine to take the command", || {
            handle.stats_snapshot(0).unwrap().engine.waiting == waiting
        });
    }
    loop {
        assert!(
            calls.len() <= 64 + 4,
            "the embedding program was never turned away"
        );
        let call = handle.command("alice", Command::Deposit(1));
        if call.is_ready() {
            match call.wait() {
                Outcome::Refused(refusal) => return (calls, refusal),
                other => panic!("the embedding program was answered {other:?}"),
            }
        }
        calls.push(call);
    }
}

/// Waits for every call, and returns how many were accepted. Any other
/// answer must be `code`.
fn accepted_of(calls: Vec<Call<Outcome<Ledger>>>, code: RefusalCode) -> usize {
    let mut accepted = 0;
    for call in calls {
        let Ok(outcome) = call.wait_timeout(LONG) else {
            panic!("a call was never answered");
        };
        match outcome {
            Outcome::Accepted { .. } => accepted += 1,
            Outcome::Refused(refusal) => assert_eq!(refusal.code, code, "{refusal:?}"),
            other => panic!("a call was answered {other:?}"),
        }
    }
    accepted
}

#[test]
fn past_its_share_the_embedding_program_is_refused_and_counted_and_a_drop_of_its_own_waits() {
    let log = MemLog::new();
    let runtime = start(&log, |_| {});
    let handle = runtime.handle();
    // Before a port is made, nothing but the queue bounds it.
    assert_eq!(handle.share(), None);
    let port = runtime.edge(|| {}).unwrap();
    let share = port.share();
    assert_eq!(handle.share(), Some(share));
    let mut kept = handle.subscribe("alice");
    assert!(matches!(
        kept.recv_timeout(LONG).unwrap(),
        Some(Outcome::Subscribed { .. })
    ));

    log.hold(true);
    let (calls, refusal) = flood(&handle);
    let mut refused = handle.subscribe("alice");
    let subscription = refused.recv_timeout(LONG).unwrap();
    // A drop past the share waits for room, and is not counted.
    drop(kept);
    let counted = handle.share_refused();
    let stats = handle.stats_snapshot(0).unwrap();
    log.hold(false);

    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(
        refusal.retry_after_ms,
        runtime.config().engine.retry_after_ms
    );
    assert_eq!(
        refusal.detail,
        "the embedding program has its whole share of the partition's queue in use"
    );
    assert_eq!(
        calls.len(),
        4 + share,
        "four in the engine, the share queued"
    );
    assert_eq!(stats.queued, share);
    match subscription {
        Some(Outcome::Refused(subscribe)) => assert_eq!(subscribe, refusal),
        other => panic!("the subscription past the share was answered {other:?}"),
    }
    assert_eq!(counted, 2, "the command and the subscription");
    assert_eq!(stats.queue_refused, 0, "the queue was never full");
    let queued = calls.len();
    assert_eq!(accepted_of(calls, RefusalCode::Overloaded), queued);
    drop(port);
    runtime.shutdown();
}

#[test]
fn drops_past_the_embedding_programs_share_leave_no_subscription_once_the_queue_drains() {
    let log = MemLog::new();
    let runtime = start(&log, |_| {});
    let handle = runtime.handle();
    let port = runtime.edge(|| {}).unwrap();
    // Subscriptions to a key that the commands do not write, so that
    // nothing published ends them.
    let mut subscriptions = Vec::new();
    for _ in 0..10 {
        let mut subscription = handle.subscribe("bob");
        assert!(matches!(
            subscription.recv_timeout(LONG).unwrap(),
            Some(Outcome::Subscribed { .. })
        ));
        subscriptions.push(subscription);
    }
    wait_for("the subscriptions to be counted", || {
        handle.stats_snapshot(0).unwrap().engine.subscriptions == 10
    });

    // With its whole share in the queue, the drops find no room.
    log.hold(true);
    let (calls, _) = flood(&handle);
    drop(subscriptions);
    log.hold(false);
    let queued = calls.len();
    assert_eq!(accepted_of(calls, RefusalCode::Overloaded), queued);

    // Once the queue has drained, none of them is left in the engine.
    wait_for("the subscriptions dropped to end", || {
        handle.stats_snapshot(0).unwrap().engine.subscriptions == 0
    });
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_share_of_the_whole_queue_holds_the_embedding_program_to_none_of_its_own() {
    let log = MemLog::new();
    let runtime = start(&log, |cfg| cfg.edge_share = NonZeroUsize::new(64));
    let handle = runtime.handle();
    let port = runtime.edge(|| {}).unwrap();
    assert_eq!((port.share(), handle.share()), (64, None));

    log.hold(true);
    let (calls, refusal) = flood(&handle);
    let stats = handle.stats_snapshot(0).unwrap();
    log.hold(false);

    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(refusal.detail, "", "refused for the full queue");
    assert_eq!(stats.queued, 64);
    assert_eq!((stats.queue_refused, handle.share_refused()), (1, 0));
    assert_eq!(calls.len(), 4 + 64, "four in the engine, the queue full");
    assert_eq!(accepted_of(calls, RefusalCode::Overloaded), 4 + 64);
    drop(port);
    runtime.shutdown();
}

#[test]
fn an_embedding_program_at_its_share_is_told_that_the_partition_stopped() {
    let log = MemLog::new();
    let runtime = start(&log, |_| {});
    let handle = runtime.handle();
    let port = runtime.edge(|| {}).unwrap();

    log.hold(true);
    let (calls, _) = flood(&handle);
    // The write in flight fails, which stops the partition while the
    // embedding program has its whole share in its queue.
    log.fail_next_appends(1);
    log.hold(false);
    assert_eq!(accepted_of(calls, RefusalCode::Stopped), 0);
    wait_for("the partition to stop", || port.is_stopped(0));

    match handle.command("alice", Command::Deposit(1)).wait() {
        Outcome::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Stopped),
        other => panic!("the embedding program was answered {other:?}"),
    }
    assert_eq!(handle.share_refused(), 1, "only the flood's last command");
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_queue_of_more_than_2_to_the_30_places_is_refused_before_it_is_made() {
    let past = (1 << 30) + 1;
    for queues in [(past, 1_024), (16, past)] {
        let started = Runtime::builder(Ledger)
            .memory()
            .configure(|cfg| (cfg.request_queue, cfg.blob_queue) = queues)
            .start();
        match started {
            Err(RuntimeError::Config(why)) => assert!(why.contains("2^30"), "{why}"),
            Err(other) => panic!("the wrong error: {other}"),
            Ok(_) => panic!("started with {queues:?}"),
        }
    }
}
