//! The runtime, driven the way an embedding program and a server drive it.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, EdgeEvent, EdgePort, Handle, Origin, Outcome, Runtime, RuntimeConfig, RuntimeError,
    Storage,
};
#[allow(deprecated)]
use zr_core::partition_of;
use zr_core::{
    App, ApplyCtx, BlobRef, BlobStore, BlobWriteId, CodecCtx, CodecError, Committed, DecideCtx,
    DecodeOutcome, IdemKey, Log, Lsn, PartitionId, PartitionRule, Partitioner, Position,
    Projection, QueryCtx, RefusalCode, RoutingSeed, Sink, SinkError, SnapshotStore, StoreError,
    Timestamp, ViewBatch,
};
use zr_io::{Clock, Dir, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_store::{FileViewStore, MemSnapshotStore, MemViewStore, ViewConfig};
use zr_testkit::ledger::{Answer, Balance, Command, Fact, Ledger, Query};
use zr_testkit::{HeldClock, MemLog};

const LONG: Duration = Duration::from_secs(20);

fn accepted(outcome: Outcome<Ledger>) -> (Position, u64) {
    match outcome {
        Outcome::Accepted {
            position,
            reply: Balance(balance),
            ..
        } => (position, balance),
        other => panic!("expected the command to be accepted, got {other:?}"),
    }
}

fn answer(outcome: Outcome<Ledger>) -> u64 {
    match outcome {
        Outcome::Answer {
            answer: Answer(n), ..
        } => n,
        other => panic!("expected an answer, got {other:?}"),
    }
}

fn refused(outcome: Outcome<Ledger>) -> RefusalCode {
    match outcome {
        Outcome::Refused(refusal) => refusal.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn push(outcome: Option<Outcome<Ledger>>) -> String {
    match outcome {
        Some(Outcome::Push { body, .. }) => String::from_utf8(body.to_vec()).unwrap(),
        other => panic!("expected an item, got {other:?}"),
    }
}

/// A key that the runtime routes to `partition`.
fn key_for(handle: &Handle<Ledger>, partition: PartitionId) -> String {
    (0..)
        .map(|i| format!("probe-{i}"))
        .find(|k| handle.partition_of(k.as_bytes()) == partition)
        .unwrap()
}

/// The sum of every account in every partition.
fn total(handle: &Handle<Ledger>) -> u64 {
    (0..handle.partitions())
        .map(|p| answer(handle.query(key_for(handle, p), Query::Total).wait()))
        .sum()
}

/// A disk in memory that outlives the runtimes opened on it.
fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// Storage whose logs the test can hold up and break.
#[derive(Clone)]
struct MemStorage {
    logs: Vec<MemLog>,
    snaps: Vec<MemSnapshotStore>,
}

impl MemStorage {
    fn new(partitions: usize) -> MemStorage {
        MemStorage {
            logs: (0..partitions).map(|_| MemLog::new()).collect(),
            snaps: (0..partitions).map(|_| MemSnapshotStore::new()).collect(),
        }
    }
}

impl Storage for MemStorage {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.logs[partition as usize].reopen()))
    }

    fn snapshots(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(Some(Box::new(self.snaps[partition as usize].clone())))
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

#[test]
fn every_deposit_from_every_thread_is_counted_once() {
    let runtime = Runtime::builder(Ledger)
        .partitions(4)
        .memory()
        .start()
        .unwrap();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let handle = runtime.handle();
            std::thread::spawn(move || {
                let key = format!("account-{t}");
                let mut last = Lsn::ZERO;
                let mut calls = VecDeque::new();
                let mut seen = 0;
                for sent in 0..2_000u64 {
                    calls.push_back(handle.command(key.clone(), Command::Deposit(1)));
                    // Keep a window of commands in flight, as a busy caller
                    // would.
                    if calls.len() == 32 || sent == 1_999 {
                        for call in calls.drain(..) {
                            let (position, balance) = accepted(call.wait());
                            seen += 1;
                            assert_eq!(balance, seen, "replies come in the order of the commands");
                            assert!(position.lsn > last);
                            last = position.lsn;
                        }
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let handle = runtime.handle();
    assert_eq!(total(&handle), 16_000);
    for t in 0..8 {
        assert_eq!(
            answer(handle.query(format!("account-{t}"), Query::Balance).wait()),
            2_000
        );
    }
    let mut records = 0;
    for p in 0..4 {
        let stats = handle.stats(p).wait().unwrap();
        assert!(!stats.stopped);
        assert_eq!(stats.durable, stats.assigned);
        records += stats.records;
    }
    assert_eq!(records, 16_000);
    assert!(runtime.health().is_ok());
    runtime.shutdown();
}

#[test]
fn a_call_is_a_future_too() {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Wake, Waker};

    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    fn block_on<F: Future>(future: F) -> F::Output {
        let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut future = pin!(future);
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                return value;
            }
            std::thread::park_timeout(Duration::from_secs(1));
        }
    }

    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let handle = runtime.handle();
    let balance = block_on(async {
        accepted(handle.command("alice", Command::Deposit(3)).await);
        accepted(handle.command("alice", Command::Deposit(4)).await).1
    });
    assert_eq!(balance, 7);
    let mut subscription = handle.subscribe("alice");
    let first = block_on(subscription.next());
    assert!(
        matches!(first, Some(Outcome::Subscribed { .. })),
        "{first:?}"
    );
    accepted(handle.command("alice", Command::Deposit(1)).wait());
    assert_eq!(push(block_on(subscription.next())), "deposited 1");
}

#[test]
fn a_reply_is_given_only_once_its_record_is_durable() {
    let storage = MemStorage::new(1);
    let log = storage.logs[0].clone();
    let runtime = Runtime::builder(Ledger).storage(storage).start().unwrap();
    let handle = runtime.handle();
    accepted(handle.command("alice", Command::Deposit(10)).wait());

    log.hold(true);
    let deposit = handle.command("alice", Command::Deposit(5));
    let deposit = deposit
        .wait_timeout(Duration::from_millis(100))
        .expect_err("not durable yet");
    // A query sees the deposit, so its answer waits with it.
    let balance = handle.query("alice", Query::Balance);
    let balance = balance
        .wait_timeout(Duration::from_millis(50))
        .expect_err("rests on it");
    // More commands are decided meanwhile and go out together afterwards.
    let more: Vec<_> = (0..10)
        .map(|_| handle.command("alice", Command::Deposit(1)))
        .collect();
    std::thread::sleep(Duration::from_millis(50));
    assert!(!deposit.is_ready() && !balance.is_ready());
    assert!(more.iter().all(|call| !call.is_ready()));
    let before = log.appends();

    log.hold(false);
    assert_eq!(accepted(deposit.wait()).1, 15);
    assert_eq!(answer(balance.wait()), 15);
    let balances: Vec<u64> = more
        .into_iter()
        .map(|call| accepted(call.wait()).1)
        .collect();
    assert_eq!(balances, (16..=25).collect::<Vec<u64>>());
    // Eleven commands were decided while the disk was busy with one write.
    // They did not take eleven more.
    let appends = log.appends() - before;
    assert!(
        (1..=3).contains(&appends),
        "{appends} appends for 11 commands"
    );
    runtime.shutdown();
}

#[test]
fn a_partition_whose_log_fails_stops_and_still_answers_everyone() {
    let storage = MemStorage::new(2);
    let logs = storage.logs.clone();
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .storage(storage)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let broken = key_for(&handle, 0);
    let healthy = key_for(&handle, 1);
    accepted(handle.command(broken.clone(), Command::Deposit(10)).wait());
    let mut subscription = handle.subscribe(broken.clone());
    assert!(matches!(
        subscription.recv(),
        Some(Outcome::Subscribed { .. })
    ));

    logs[0].fail_next_appends(1);
    assert_eq!(
        refused(handle.command(broken.clone(), Command::Deposit(5)).wait()),
        RefusalCode::Stopped
    );
    // It stays stopped: nothing is retried, nothing is decided on it.
    assert_eq!(
        refused(handle.command(broken.clone(), Command::Deposit(1)).wait()),
        RefusalCode::Stopped
    );
    assert_eq!(
        refused(handle.query(broken.clone(), Query::Balance).wait()),
        RefusalCode::Stopped
    );
    // The subscriber is told that it is over, once.
    match subscription.recv() {
        Some(Outcome::Ended { refusal, .. }) => assert_eq!(refusal.code, RefusalCode::Stopped),
        other => panic!("expected the end of the subscription, got {other:?}"),
    }
    assert!(subscription.recv().is_none());
    wait_for("the stop to show in health", || !runtime.health().is_ok());
    let health = runtime.health();
    assert_eq!(health.stopped.len(), 1);
    assert_eq!(health.stopped[0].0, 0);
    assert!(handle.stats(0).wait().unwrap().stopped);

    // The other partition has its own log and carries on.
    assert_eq!(
        accepted(handle.command(healthy.clone(), Command::Deposit(7)).wait()).1,
        7
    );
    runtime.shutdown();

    // After a restart the partition is what its log says: the failed deposit
    // is not there.
    let storage = MemStorage {
        logs,
        snaps: vec![MemSnapshotStore::new(), MemSnapshotStore::new()],
    };
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .storage(storage)
        .start()
        .unwrap();
    let handle = runtime.handle();
    assert_eq!(answer(handle.query(broken, Query::Balance).wait()), 10);
    assert_eq!(answer(handle.query(healthy, Query::Balance).wait()), 7);
}

#[test]
fn shutdown_answers_every_request_and_keeps_what_it_acknowledged() {
    let disk = disk();
    let storage = || DirStorage::new(disk.dir("data"));
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .storage(storage())
        .start()
        .unwrap();
    // The runtime is shut down only once a command has been accepted, so
    // that the test does not depend on how soon a busy machine runs it.
    let first = Arc::new(AtomicBool::new(false));
    let senders: Vec<_> = (0..4)
        .map(|t| {
            let handle = runtime.handle();
            let first = first.clone();
            std::thread::spawn(move || {
                let key = format!("account-{t}");
                let mut accepted = 0u64;
                let mut calls = VecDeque::new();
                let mut over = false;
                while !over || !calls.is_empty() {
                    if !over {
                        calls.push_back(handle.command(key.clone(), Command::Deposit(1)));
                    }
                    if calls.len() >= 16 || over {
                        let call = calls.pop_front().unwrap();
                        let outcome = call
                            .wait_timeout(LONG)
                            .ok()
                            .expect("every call is answered");
                        match outcome {
                            Outcome::Accepted { .. } => {
                                accepted += 1;
                                first.store(true, Ordering::Release);
                            }
                            Outcome::Refused(refusal) => match refusal.code {
                                RefusalCode::Overloaded => {}
                                RefusalCode::ShuttingDown => over = true,
                                other => panic!("unexpected refusal {other:?}"),
                            },
                            other => panic!("unexpected outcome {other:?}"),
                        }
                    }
                }
                accepted
            })
        })
        .collect();
    let start = Instant::now();
    while !first.load(Ordering::Acquire) {
        assert!(start.elapsed() < LONG, "no command was accepted");
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(100));
    runtime.shutdown();
    let acknowledged: u64 = senders.into_iter().map(|t| t.join().unwrap()).sum();
    assert!(acknowledged > 0);

    // What was acknowledged is there after a restart, and nothing that was
    // refused is.
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .storage(storage())
        .start()
        .unwrap();
    assert_eq!(total(&runtime.handle()), acknowledged);
}

#[test]
fn a_handle_that_outlives_the_runtime_is_refused() {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let handle = runtime.handle();
    let mut subscription = handle.subscribe("alice");
    assert!(matches!(
        subscription.recv(),
        Some(Outcome::Subscribed { .. })
    ));
    runtime.shutdown();
    match subscription.recv() {
        Some(Outcome::Ended { refusal, .. }) => assert_eq!(refusal.code, RefusalCode::ShuttingDown),
        other => panic!("expected the end of the subscription, got {other:?}"),
    }
    assert_eq!(
        refused(handle.command("alice", Command::Deposit(1)).wait()),
        RefusalCode::ShuttingDown
    );
    assert_eq!(
        refused(handle.query("alice", Query::Balance).wait()),
        RefusalCode::ShuttingDown
    );
    let mut late = handle.subscribe("alice");
    assert_eq!(refused(late.recv().unwrap()), RefusalCode::ShuttingDown);
    assert!(late.recv().is_none());
    assert_eq!(
        handle.stats(0).wait().unwrap_err().code,
        RefusalCode::ShuttingDown
    );
}

#[test]
fn a_full_queue_refuses_instead_of_waiting() {
    let storage = MemStorage::new(1);
    let log = storage.logs[0].clone();
    let runtime = Runtime::builder(Ledger)
        .storage(storage)
        .configure(|cfg| {
            cfg.request_queue = 8;
            cfg.engine.max_waiting = 4;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    log.hold(true);
    // With the disk held up the engine fills, then the queue in front of it.
    let calls: Vec<_> = (0..64)
        .map(|_| handle.command("alice", Command::Deposit(1)))
        .collect();
    std::thread::sleep(Duration::from_millis(50));
    let refused_now = calls.iter().filter(|call| call.is_ready()).count();
    assert!(
        refused_now >= 64 - 4 - 8 - 1,
        "only {refused_now} of 64 were turned away at once"
    );
    log.hold(false);
    let mut accepted_count = 0;
    for call in calls {
        match call.wait() {
            Outcome::Accepted { .. } => accepted_count += 1,
            Outcome::Refused(refusal) => {
                assert_eq!(refusal.code, RefusalCode::Overloaded);
                assert!(refusal.retry_after_ms > 0);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert!(
        (1..=13).contains(&accepted_count),
        "{accepted_count} accepted"
    );
    assert_eq!(
        answer(handle.query("alice", Query::Balance).wait()),
        accepted_count
    );
}

#[test]
fn a_partition_restarts_from_its_snapshot_and_the_rest_of_its_log() {
    let files = |snapshot_every: u64| {
        let disk = disk();
        let storage = || DirStorage::new(disk.dir("data")).segment_size(16 << 10);
        let start = || {
            Runtime::builder(Ledger)
                .storage(storage())
                .configure(|cfg| cfg.snapshot_every = snapshot_every)
                .start()
                .unwrap()
        };
        let runtime = start();
        let handle = runtime.handle();
        let mut calls = VecDeque::new();
        for i in 0..3_000u64 {
            calls.push_back(handle.command(format!("account-{}", i % 7), Command::Deposit(i)));
            if calls.len() == 64 {
                calls.drain(..).for_each(|call| {
                    accepted(call.wait());
                });
            }
        }
        calls.drain(..).for_each(|call| {
            accepted(call.wait());
        });
        let expected: u64 = (0..3_000).sum();
        assert_eq!(total(&handle), expected);
        runtime.shutdown();

        let part = disk.dir("data").subdir("p0000").unwrap();
        let logs = part.subdir("log").unwrap().list().unwrap().len();
        let snaps = part.subdir("snap").unwrap().list().unwrap().len();

        // Twice, so that the second start begins from the snapshot the first
        // shutdown left.
        for _ in 0..2 {
            let runtime = start();
            let handle = runtime.handle();
            assert_eq!(total(&handle), expected);
            assert_eq!(
                answer(handle.query("account-3", Query::Balance).wait()),
                (0..3_000).filter(|i| i % 7 == 3).sum::<u64>()
            );
            accepted(handle.command("account-3", Command::Touch).wait());
            assert!(runtime.health().is_ok(), "{:?}", runtime.health());
            runtime.shutdown();
        }
        (logs, snaps)
    };
    let (logs_without, snaps_without) = files(0);
    let (logs_with, snaps_with) = files(200);
    assert_eq!(snaps_without, 0);
    assert!(snaps_with >= 1);
    assert!(
        logs_with < logs_without,
        "snapshots let the log be shortened: {logs_with} segments against {logs_without}"
    );
}

#[test]
fn storage_made_for_one_number_of_partitions_refuses_another() {
    let disk = disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();
    accepted(
        runtime
            .handle()
            .command("alice", Command::Deposit(1))
            .wait(),
    );
    runtime.shutdown();
    let again = Runtime::builder(Ledger)
        .partitions(3)
        .storage(DirStorage::new(disk.dir("data")))
        .start();
    match again {
        Err(RuntimeError::Storage(StoreError::Invalid(why))) => {
            assert!(why.contains("2 partitions"), "{why}")
        }
        Err(other) => panic!("the wrong error: {other}"),
        Ok(_) => panic!("opened with another number of partitions"),
    }
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();
    assert_eq!(total(&runtime.handle()), 1);
}

#[test]
fn a_runtime_needs_to_be_told_where_to_keep_things() {
    assert!(matches!(
        Runtime::builder(Ledger).start(),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        Runtime::builder(Ledger).memory().partitions(0).start(),
        Err(RuntimeError::Config(_))
    ));
}

/// The keys the tests of placement place.
fn keys() -> Vec<String> {
    (0..1000).map(|i| format!("key-{i}")).collect()
}

#[test]
fn a_runtime_places_keys_with_the_seed_its_storage_keeps() {
    const SEED: RoutingSeed = RoutingSeed::from_bytes([7; 16]);
    let disk = disk();
    let start = |storage: DirStorage| {
        Runtime::builder(Ledger)
            .partitions(8)
            .storage(storage)
            .start()
            .unwrap()
    };
    let seeded = Partitioner::new(8, SEED);
    let runtime = start(DirStorage::new(disk.dir("data")).routing_seed(SEED));
    let handle = runtime.handle();
    for key in keys() {
        assert_eq!(
            handle.partition_of(key.as_bytes()),
            seeded.partition_of(key.as_bytes()),
            "{key}"
        );
    }
    for key in keys().iter().take(16) {
        accepted(handle.command(key.as_str(), Command::Deposit(3)).wait());
    }
    runtime.shutdown();

    // Opened again, with no seed given: the storage kept its own, and each
    // account is where it was.
    let runtime = start(DirStorage::new(disk.dir("data")));
    let handle = runtime.handle();
    for key in keys() {
        assert_eq!(
            handle.partition_of(key.as_bytes()),
            seeded.partition_of(key.as_bytes()),
            "{key}, opened again"
        );
    }
    for key in keys().iter().take(16) {
        assert_eq!(
            answer(handle.query(key.as_str(), Query::Balance).wait()),
            3,
            "{key}"
        );
    }
    runtime.shutdown();

    // A storage that keeps no seed places keys as before seeds.
    let runtime = start(DirStorage::new(disk.dir("plain")));
    let handle = runtime.handle();
    for key in keys() {
        #[allow(deprecated)]
        let legacy = partition_of(key.as_bytes(), 8);
        assert_eq!(
            handle.partition_of(key.as_bytes()),
            legacy,
            "{key}, with no seed"
        );
    }
    runtime.shutdown();
}

#[test]
fn a_runtime_in_a_new_directory_places_keys_with_a_seed_drawn_for_it() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!("zr-drawn-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let dir = base.join("data");
    let start = || {
        Runtime::builder(Ledger)
            .partitions(8)
            .dir(&dir)
            .start()
            .unwrap()
    };
    let runtime = start();
    let handle = runtime.handle();
    let placed: Vec<PartitionId> = keys()
        .iter()
        .map(|key| handle.partition_of(key.as_bytes()))
        .collect();
    // A key goes where the unseeded hash puts it one time in eight.
    #[allow(deprecated)]
    let moved = keys()
        .iter()
        .zip(&placed)
        .filter(|(key, p)| partition_of(key.as_bytes(), 8) != **p)
        .count();
    assert!(
        moved > 500,
        "{moved} of 1000 keys placed apart from the unseeded hash"
    );
    runtime.shutdown();
    // Opened again, it places every key where it did.
    let runtime = start();
    let handle = runtime.handle();
    for (key, p) in keys().iter().zip(&placed) {
        assert_eq!(handle.partition_of(key.as_bytes()), *p, "{key}");
    }
    runtime.shutdown();
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn a_runtime_enforces_and_persists_its_partition_rule() {
    const SEED: RoutingSeed = RoutingSeed::from_bytes([13; 16]);
    let rule = PartitionRule::prefix(0x1F, 2).unwrap();
    let other_rule = PartitionRule::prefix(0x1F, 1).unwrap();
    let disk = disk();

    // Invalid prefix field counts are refused as configuration errors before touching storage.
    for bad in [0u8, 5, 255] {
        let err = Runtime::builder(Ledger)
            .partitions(4)
            .partition_rule(PartitionRule::Prefix {
                separator: 0x1F,
                fields: bad,
            })
            .storage(DirStorage::new(disk.dir("bad")))
            .start()
            .err()
            .expect("invalid fields must fail to start");
        assert!(matches!(err, RuntimeError::Config(_)), "{bad}: {err:?}");
    }

    // Start fresh with Prefix(0x1F, 2): keys sharing `<tenant>\x1F<scope>` land on one partition.
    let dir = disk.dir("prefixed");
    let runtime = Runtime::builder(Ledger)
        .partitions(8)
        .partition_rule(rule)
        .storage(DirStorage::new(dir.clone()).routing_seed(SEED))
        .start()
        .unwrap();
    let handle = runtime.handle();
    assert_eq!(handle.partition_rule(), rule);
    let expected = Partitioner::new(8, SEED).with_rule(rule).unwrap();
    let p_a = handle.partition_of(b"acme\x1Froom-1\x1Fitem-a");
    let p_b = handle.partition_of(b"acme\x1Froom-1\x1Fitem-b");
    assert_eq!(p_a, p_b);
    assert_eq!(p_a, expected.partition_of(b"acme\x1Froom-1"));

    let pos = match handle
        .command("acme\x1Froom-1\x1Fitem-a", Command::Deposit(11))
        .wait()
    {
        Outcome::Accepted { position, .. } => position,
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(pos.partition, p_a);
    // Reading sibling key after that position succeeds because both share one partition.
    assert_eq!(
        answer(
            handle
                .query_after("acme\x1Froom-1\x1Fitem-b", pos, Query::Balance)
                .wait()
        ),
        0
    );
    runtime.shutdown();

    // Reopening with the same rule succeeds and retains state.
    let runtime = Runtime::builder(Ledger)
        .partitions(8)
        .partition_rule(rule)
        .storage(DirStorage::new(dir.clone()))
        .start()
        .unwrap();
    assert_eq!(runtime.handle().partition_rule(), rule);
    assert_eq!(
        answer(
            runtime
                .handle()
                .query("acme\x1Froom-1\x1Fitem-a", Query::Balance)
                .wait()
        ),
        11
    );
    runtime.shutdown();

    // Reopening with WholeKey (default) or another Prefix refuses naming both rules.
    let err = Runtime::builder(Ledger)
        .partitions(8)
        .storage(DirStorage::new(dir.clone()))
        .start()
        .err()
        .expect("mismatched WholeKey must fail")
        .to_string();
    assert!(err.contains("prefix 0x1f 2"), "{err}");
    assert!(err.contains("whole-key"), "{err}");

    let err = Runtime::builder(Ledger)
        .partitions(8)
        .partition_rule(other_rule)
        .storage(DirStorage::new(dir))
        .start()
        .err()
        .expect("mismatched Prefix must fail")
        .to_string();
    assert!(err.contains("prefix 0x1f 2"), "{err}");
    assert!(err.contains("prefix 0x1f 1"), "{err}");
}

#[test]
fn a_command_sent_twice_with_one_key_is_decided_once() {
    let disk = disk();
    let start = || {
        Runtime::builder(Ledger)
            .storage(DirStorage::new(disk.dir("data")))
            .start()
            .unwrap()
    };
    let runtime = start();
    let handle = runtime.handle();
    let first = handle
        .command_once("alice", IdemKey(7), Command::Deposit(5))
        .wait();
    let again = handle
        .command_once("alice", IdemKey(7), Command::Deposit(5))
        .wait();
    let (
        Outcome::Accepted {
            position,
            duplicate: false,
            ..
        },
        Outcome::Accepted {
            position: same,
            duplicate: true,
            reply: Balance(5),
        },
    ) = (first, again)
    else {
        panic!("expected the first reply twice");
    };
    assert_eq!(position, same);
    runtime.shutdown();
    let runtime = start();
    let handle = runtime.handle();
    let later = handle
        .command_once("alice", IdemKey(7), Command::Deposit(5))
        .wait();
    assert!(
        matches!(
            later,
            Outcome::Accepted {
                duplicate: true,
                reply: Balance(5),
                ..
            }
        ),
        "{later:?}"
    );
    assert_eq!(answer(handle.query("alice", Query::Balance).wait()), 5);
}

#[test]
fn a_query_can_ask_to_see_at_least_what_a_command_saw() {
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .unwrap();
    let handle = runtime.handle();
    let here = key_for(&handle, 0);
    let there = key_for(&handle, 1);
    let (position, _) = accepted(handle.command(here.clone(), Command::Deposit(5)).wait());
    assert_eq!(
        answer(
            handle
                .query_after(here.clone(), position, Query::Balance)
                .wait()
        ),
        5
    );
    let ahead = Position {
        partition: position.partition,
        lsn: Lsn(position.lsn.0 + 10),
    };
    assert!(matches!(
        handle
            .query_after(here.clone(), ahead, Query::Balance)
            .wait(),
        Outcome::Refused(_)
    ));
    assert_eq!(
        refused(handle.query_after(there, position, Query::Balance).wait()),
        RefusalCode::BadMessage
    );
}

#[test]
fn a_subscriber_gets_what_is_published_for_its_key_in_order() {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let handle = runtime.handle();
    let mut alice = handle.subscribe("alice");
    let mut second = handle.subscribe("alice");
    assert!(matches!(alice.recv(), Some(Outcome::Subscribed { .. })));
    assert!(matches!(second.recv(), Some(Outcome::Subscribed { .. })));
    assert_eq!(alice.key(), b"alice");

    accepted(handle.command("alice", Command::Deposit(5)).wait());
    accepted(handle.command("bob", Command::Deposit(9)).wait());
    accepted(handle.command("alice", Command::Withdraw(2)).wait());
    assert!(matches!(
        handle.signal("alice", "hello").wait(),
        Outcome::Signalled
    ));
    for subscription in [&mut alice, &mut second] {
        assert_eq!(push(subscription.recv()), "deposited 5");
        assert_eq!(push(subscription.recv()), "withdrew 2");
        assert_eq!(push(subscription.recv()), "hello");
    }
    assert!(alice.try_recv().is_none());
    assert!(alice.recv_timeout(Duration::from_millis(20)).is_err());

    // Dropping a subscription ends it; the other one goes on.
    drop(second);
    wait_for("the dropped subscription to be removed", || {
        handle.stats(0).wait().unwrap().subscriptions == 1
    });
    accepted(handle.command("alice", Command::Deposit(1)).wait());
    assert_eq!(push(alice.recv()), "deposited 1");
    runtime.shutdown();
    match alice.recv() {
        Some(Outcome::Ended { key, refusal }) => {
            assert_eq!(&key[..], b"alice");
            assert_eq!(refusal.code, RefusalCode::ShuttingDown);
        }
        other => panic!("expected the end of the subscription, got {other:?}"),
    }
    assert!(alice.recv().is_none());
    assert!(alice.is_ended());
}

#[test]
fn a_subscriber_that_does_not_read_is_cut_off_and_told() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.subscription_buffer = 8)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut slow = handle.subscribe("alice");
    let mut reader = handle.subscribe("alice");
    assert!(matches!(reader.recv(), Some(Outcome::Subscribed { .. })));
    for i in 1..=50u64 {
        accepted(handle.command("alice", Command::Deposit(i)).wait());
        assert_eq!(push(reader.recv()), format!("deposited {i}"));
    }
    // The slow one gets what fitted, in order and without a gap, and then
    // the news that it missed the rest.
    assert!(matches!(slow.recv(), Some(Outcome::Subscribed { .. })));
    let mut next = 1;
    loop {
        match slow.recv() {
            Some(Outcome::Push { body, .. }) => {
                assert_eq!(&body[..], format!("deposited {next}").as_bytes());
                next += 1;
            }
            Some(Outcome::Lagged { key, .. }) => {
                assert_eq!(&key[..], b"alice");
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!((2..=9).contains(&next), "it had read up to {next}");
    assert!(slow.recv().is_none());
    assert_eq!(handle.stats(0).wait().unwrap().subscriptions, 1);
}

#[test]
fn a_reminder_comes_due_without_anyone_asking() {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let handle = runtime.handle();
    let mut subscription = handle.subscribe("alice");
    assert!(matches!(
        subscription.recv(),
        Some(Outcome::Subscribed { .. })
    ));
    let set = Instant::now();
    accepted(
        handle
            .command(
                "alice",
                Command::Remind {
                    id: 1,
                    after: 30_000_000,
                    note: b"tea".to_vec(),
                },
            )
            .wait(),
    );
    // The partition is asleep by now. The timer wakes it.
    let item = subscription
        .recv_timeout(LONG)
        .expect("the reminder never came");
    assert_eq!(push(item), "reminded tea");
    assert!(
        set.elapsed() >= Duration::from_millis(30),
        "it came early: {:?}",
        set.elapsed()
    );
    assert_eq!(answer(handle.query("alice", Query::Reminded).wait()), 1);
}

#[test]
fn a_reminder_set_by_a_command_sent_after_its_partition_read_the_time_does_not_come_early() {
    // The partition's thread reads the time and is then held up, as a busy
    // machine can hold it up, while the command that sets the reminder is
    // sent. The command is decided at a time no earlier than it was sent,
    // so its reminder is not due before then and its wait.
    let clock = HeldClock::new(SimClock::new(1_000_000_000));
    let runtime = Runtime::builder(Ledger)
        .memory()
        .clock(Arc::new(clock.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();
    assert_eq!(answer(handle.query("alice", Query::Reminded).wait()), 0);
    clock.hold_next("zr-part-0");
    assert!(clock.wait_held(LONG), "the partition never read the time");
    clock.sim().advance(5_000_000);
    let sent = clock.sim().wall();
    let set = handle.command(
        "alice",
        Command::Remind {
            id: 1,
            after: 30_000_000,
            note: b"tea".to_vec(),
        },
    );
    clock.release();
    accepted(set.wait());

    // A nanosecond before it is due, it has not come: not in the turn that
    // answers the first query, nor in the one that answers the second.
    clock.sim().advance(30_000_000 - 1);
    for _ in 0..2 {
        assert_eq!(
            answer(handle.query("alice", Query::Reminded).wait()),
            0,
            "the reminder came before its time: sent at {}, it came by {}, before {}",
            sent.0,
            clock.sim().wall().0,
            sent.0 + 30_000_000
        );
    }
    clock.sim().advance(1);
    wait_for("the reminder to come when it is due", || {
        answer(handle.query("alice", Query::Reminded).wait()) == 1
    });
    runtime.shutdown();
}

#[test]
fn a_reminder_set_by_a_later_command_of_the_same_turn_does_not_come_early() {
    // The partition reads the time at the start of its turn and is held; a
    // first command is sent. It reads the time again for that command and
    // is held again, while the clock moves 5 ms and a second command, which
    // sets the reminder, is sent: the turn takes both. The second is
    // decided at a time no earlier than it was sent, though the turn read
    // the time again for the first, after the start of the turn.
    let clock = HeldClock::new(SimClock::new(1_000_000_000));
    let runtime = Runtime::builder(Ledger)
        .memory()
        .clock(Arc::new(clock.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();
    assert_eq!(answer(handle.query("alice", Query::Reminded).wait()), 0);
    clock.hold_next("zr-part-0");
    assert!(clock.wait_held(LONG), "the partition never read the time");
    let first = handle.command("alice", Command::Touch);
    clock.hold_next("zr-part-0");
    clock.release();
    assert!(
        clock.wait_held(LONG),
        "the partition did not read the time again for the first command"
    );
    clock.sim().advance(5_000_000);
    let sent = clock.sim().wall();
    let set = handle.command(
        "alice",
        Command::Remind {
            id: 1,
            after: 30_000_000,
            note: b"tea".to_vec(),
        },
    );
    clock.release();
    accepted(first.wait());
    accepted(set.wait());

    clock.sim().advance(30_000_000 - 1);
    for _ in 0..2 {
        assert_eq!(
            answer(handle.query("alice", Query::Reminded).wait()),
            0,
            "the reminder came before its time: sent at {}, it came by {}, before {}",
            sent.0,
            clock.sim().wall().0,
            sent.0 + 30_000_000
        );
    }
    clock.sim().advance(1);
    wait_for("the reminder to come when it is due", || {
        answer(handle.query("alice", Query::Reminded).wait()) == 1
    });
    runtime.shutdown();
}

fn poll_n<A: App>(port: &mut EdgePort<A>, n: usize) -> Vec<EdgeEvent<A>> {
    let deadline = Instant::now() + LONG;
    let mut events = Vec::new();
    while events.len() < n {
        match port.poll() {
            Some(event) => events.push(event),
            None => {
                assert!(
                    Instant::now() < deadline,
                    "only {} of {n} events came",
                    events.len()
                );
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    }
    events
}

fn outcome_of(event: EdgeEvent<Ledger>) -> (u64, u64, Outcome<Ledger>) {
    match event {
        EdgeEvent::Outcome {
            conn,
            request,
            outcome,
        } => (conn, request, outcome),
        _ => panic!("expected an outcome"),
    }
}

#[test]
fn an_edge_port_gets_one_answer_for_every_request_it_sends() {
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .unwrap();
    let woken = Arc::new(AtomicUsize::new(0));
    let counter = woken.clone();
    let mut port = runtime
        .edge(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
    assert_eq!(port.partitions(), 2);
    let app = port.app().clone();

    // The edge decodes on its own thread, as an adapter would.
    let mut sent = 0;
    for conn in 1..=4u64 {
        for request in 1..=50u64 {
            let command = app.decode_command("deposit", b"2").unwrap();
            let from = Origin::key(format!("account-{conn}"));
            port.command(conn, request, from, None, command).unwrap();
            sent += 1;
        }
    }
    assert_eq!(port.outstanding(), sent);
    let mut balances = [0u64; 5];
    let mut last_request = [0u64; 5];
    for event in poll_n(&mut port, sent) {
        assert!(event.is_answer());
        let (conn, request, outcome) = outcome_of(event);
        let (_, balance) = accepted(outcome);
        // Answers for one key come back in the order they were sent.
        assert!(request > last_request[conn as usize]);
        last_request[conn as usize] = request;
        balances[conn as usize] = balance;
    }
    assert_eq!(balances, [0, 100, 100, 100, 100]);
    assert_eq!(port.outstanding(), 0);
    assert!(port.poll().is_none());

    // An edge that says it sleeps is woken when something arrives.
    assert!(port.sleep());
    let before = woken.load(Ordering::SeqCst);
    let query = app.decode_query("balance", b"").unwrap();
    port.query(9, 1, Origin::key("account-1"), None, query)
        .unwrap();
    wait_for("the wake", || woken.load(Ordering::SeqCst) > before);
    port.awake();
    let (conn, request, outcome) = outcome_of(poll_n(&mut port, 1).pop().unwrap());
    assert_eq!((conn, request, answer(outcome)), (9, 1, 100));
    // With something waiting, it is told not to sleep at all.
    port.query(9, 2, Origin::key("account-1"), None, Query::Balance)
        .unwrap();
    wait_for("the answer to be queued", || !port.sleep());
    assert_eq!(poll_n(&mut port, 1).len(), 1);
    runtime.shutdown();
}

/// A runtime whose partitions sleep until they are woken, however long
/// that is: a wake that was lost would leave requests untaken for an hour.
fn sound_sleepers(partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .partitions(partitions)
        .memory()
        .configure(|cfg| {
            cfg.spin = 0;
            cfg.max_sleep = Duration::from_secs(3600);
        })
        .start()
        .unwrap()
}

/// Sends one turn's requests through `port`, three deposits of 1 for each
/// of `keys`, numbering them on from `request`.
fn send_turn(port: &mut EdgePort<Ledger>, keys: &[String], request: &mut u64) -> usize {
    for key in keys {
        for _ in 0..3 {
            *request += 1;
            port.command(
                1,
                *request,
                Origin::key(key.clone()),
                None,
                Command::Deposit(1),
            )
            .unwrap();
        }
    }
    keys.len() * 3
}

#[test]
fn every_partition_a_turn_sent_to_is_woken_when_the_port_is_flushed() {
    let runtime = sound_sleepers(4);
    let handle = runtime.handle();
    let keys: Vec<String> = (0..4).map(|p| key_for(&handle, p)).collect();
    let mut port = runtime.edge(|| {}).unwrap();
    let mut request = 0;
    for round in 0..100 {
        // Time for the partitions to fall asleep, as a rule; the test holds
        // either way.
        std::thread::sleep(Duration::from_millis(1));
        let sent = send_turn(&mut port, &keys, &mut request);
        port.flush();
        // Each partition takes what it was sent. Reading the length of a
        // queue wakes nobody.
        wait_for(&format!("round {round}: the requests to be taken"), || {
            (0..4).all(|p| handle.stats_snapshot(p).unwrap().queued == 0)
        });
        for event in poll_n(&mut port, sent) {
            accepted(outcome_of(event).2);
        }
    }
    assert_eq!(total(&handle), request);
    runtime.shutdown();
}

#[test]
fn an_edge_that_sleeps_after_a_turn_is_woken_with_every_answer_of_it() {
    let runtime = sound_sleepers(4);
    let handle = runtime.handle();
    let keys: Vec<String> = (0..4).map(|p| key_for(&handle, p)).collect();
    let woken = Arc::new((Mutex::new(0u64), Condvar::new()));
    let notify = woken.clone();
    let mut port = runtime
        .edge(move || {
            let (count, changed) = &*notify;
            *count.lock().unwrap() += 1;
            changed.notify_all();
        })
        .unwrap();
    let mut request = 0;
    for round in 0..100 {
        std::thread::sleep(Duration::from_millis(1));
        let sent = send_turn(&mut port, &keys, &mut request);
        // Nothing is polled before the edge sleeps, as at the end of a turn
        // of an edge's loop: `sleep` alone has to wake the partitions.
        let mut answered = 0;
        while answered < sent {
            let (count, changed) = &*woken;
            let before = *count.lock().unwrap();
            if port.sleep() {
                let guard = count.lock().unwrap();
                let (guard, _) = changed
                    .wait_timeout_while(guard, LONG, |count| *count == before)
                    .unwrap();
                assert!(
                    *guard > before,
                    "round {round}: the edge was not woken, with {answered} of {sent} answered"
                );
            }
            port.awake();
            while let Some(event) = port.poll() {
                accepted(outcome_of(event).2);
                answered += 1;
            }
        }
    }
    assert_eq!(total(&handle), request);
    runtime.shutdown();
}

#[test]
fn an_edge_port_takes_no_more_requests_than_it_has_room_to_answer() {
    let storage = MemStorage::new(1);
    let log = storage.logs[0].clone();
    let runtime = Runtime::builder(Ledger)
        .storage(storage)
        .configure(|cfg| cfg.edge_queue = 16)
        .start()
        .unwrap();
    let mut port = runtime.edge(|| {}).unwrap();
    assert_eq!(port.limit(), 8);
    log.hold(true);
    for request in 1..=8 {
        port.command(1, request, Origin::key("alice"), None, Command::Deposit(1))
            .unwrap();
    }
    for request in 9..=12 {
        let refusal = port.command(1, request, Origin::key("alice"), None, Command::Deposit(1));
        assert_eq!(refusal.unwrap_err().code, RefusalCode::Overloaded);
        assert_eq!(
            port.query(1, request, Origin::key("alice"), None, Query::Balance)
                .unwrap_err()
                .code,
            RefusalCode::Overloaded
        );
        assert_eq!(
            port.subscribe(1, request, Bytes::from_static(b"alice"))
                .unwrap_err()
                .code,
            RefusalCode::Overloaded
        );
    }
    assert!(port.poll().is_none());
    log.hold(false);
    let events = poll_n(&mut port, 8);
    let requests: Vec<u64> = events.into_iter().map(|e| outcome_of(e).1).collect();
    assert_eq!(requests, (1..=8).collect::<Vec<u64>>());
    assert_eq!(port.outstanding(), 0);
    // And there is room again.
    port.query(1, 13, Origin::key("alice"), None, Query::Balance)
        .unwrap();
    assert_eq!(answer(outcome_of(poll_n(&mut port, 1).pop().unwrap()).2), 8);
}

#[test]
fn an_edge_that_does_not_keep_up_loses_its_subscriptions_and_no_answer() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.edge_queue = 32)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();
    port.subscribe(1, 100, Bytes::from_static(b"alice"))
        .unwrap();
    port.subscribe(2, 200, Bytes::from_static(b"bob")).unwrap();
    wait_for("both subscriptions", || {
        handle.stats(0).wait().unwrap().subscriptions == 2
    });

    // Far more is published for alice than the port has room for, and the
    // edge reads none of it.
    for i in 1..=200u64 {
        accepted(handle.command("alice", Command::Deposit(i)).wait());
    }
    assert_eq!(
        handle.stats(0).wait().unwrap().subscriptions,
        1,
        "alice's was ended"
    );
    // Requests are still answered: their room was never given away.
    port.command(1, 101, Origin::key("alice"), None, Command::Deposit(1))
        .unwrap();
    port.query(2, 201, Origin::key("bob"), None, Query::Balance)
        .unwrap();

    let mut items = 0;
    let mut lagged = false;
    let mut answers = Vec::new();
    let deadline = Instant::now() + LONG;
    while !(lagged && answers.len() == 4) {
        assert!(
            Instant::now() < deadline,
            "lagged {lagged}, answers {answers:?}"
        );
        let Some(event) = port.poll() else {
            std::thread::sleep(Duration::from_micros(200));
            continue;
        };
        let (conn, request, outcome) = outcome_of(event);
        match (conn, request, outcome) {
            (1, 100, Outcome::Subscribed { .. }) => answers.push(100),
            (2, 200, Outcome::Subscribed { .. }) => answers.push(200),
            (
                1,
                101,
                Outcome::Accepted {
                    reply: Balance(balance),
                    ..
                },
            ) => {
                assert_eq!(balance, 20_101);
                answers.push(101)
            }
            (
                2,
                201,
                Outcome::Answer {
                    answer: Answer(0), ..
                },
            ) => answers.push(201),
            (1, 100, Outcome::Push { body, .. }) => {
                assert!(!lagged, "an item came after the subscription was ended");
                items += 1;
                // What did arrive is the beginning, in order, with no gap.
                assert_eq!(&body[..], format!("deposited {items}").as_bytes());
            }
            (1, 100, Outcome::Lagged { key, .. }) => {
                assert_eq!(&key[..], b"alice");
                assert!(!lagged, "told twice");
                lagged = true;
            }
            (conn, request, other) => panic!("unexpected {other:?} for {conn}/{request}"),
        }
    }
    assert!((1..200).contains(&items), "{items} items");
    assert_eq!(port.outstanding(), 0);

    // Bob's subscription was never touched: with the port read again, his
    // items arrive.
    accepted(handle.command("bob", Command::Deposit(3)).wait());
    let (conn, request, outcome) = outcome_of(poll_n(&mut port, 1).pop().unwrap());
    assert_eq!((conn, request), (2, 200));
    assert_eq!(push(Some(outcome)), "deposited 3");
    std::thread::sleep(Duration::from_millis(20));
    assert!(port.poll().is_none(), "nothing more");
}

#[test]
fn an_edge_port_can_unsubscribe_and_be_dropped() {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();
    let key = Bytes::from_static(b"alice");
    port.subscribe(1, 100, key.clone()).unwrap();
    port.signal(1, 101, key.clone(), Bytes::from_static(b"one"))
        .unwrap();
    port.unsubscribe(1, 100, key.clone()).unwrap();
    port.signal(1, 102, key.clone(), Bytes::from_static(b"two"))
        .unwrap();
    let seen: Vec<String> = poll_n(&mut port, 5)
        .into_iter()
        .map(|event| {
            let (_, request, outcome) = outcome_of(event);
            match outcome {
                Outcome::Subscribed { .. } => format!("{request} subscribed"),
                Outcome::Push { body, .. } => {
                    format!("{request} push {}", String::from_utf8_lossy(&body))
                }
                Outcome::Signalled => format!("{request} signalled"),
                Outcome::Unsubscribed => format!("{request} unsubscribed"),
                other => panic!("unexpected {other:?}"),
            }
        })
        .collect();
    assert_eq!(
        seen,
        [
            "100 subscribed",
            "100 push one",
            "101 signalled",
            "100 unsubscribed",
            "102 signalled"
        ]
    );

    // A subscription whose connection is gone is ended without an answer.
    port.subscribe(2, 1, key.clone()).unwrap();
    poll_n(&mut port, 1);
    assert!(port.drop_subscription(2, 1, key.clone()));
    wait_for("the subscription to go", || {
        handle.stats(0).wait().unwrap().subscriptions == 0
    });

    // A port that is dropped with a subscription in place stops costing the
    // partition anything the next time something is published.
    port.subscribe(3, 1, key.clone()).unwrap();
    poll_n(&mut port, 1);
    drop(port);
    accepted(handle.command("alice", Command::Deposit(1)).wait());
    wait_for("the subscription to go", || {
        handle.stats(0).wait().unwrap().subscriptions == 0
    });
    assert!(runtime.edge(|| {}).is_ok());
}

#[test]
fn a_drop_that_finds_the_queue_full_is_sent_once_there_is_room() {
    let storage = MemStorage::new(1);
    let log = storage.logs[0].clone();
    let runtime = Runtime::builder(Ledger)
        .storage(storage)
        .configure(|cfg| {
            cfg.request_queue = 8;
            cfg.engine.max_waiting = 4;
            // A share of the whole queue, so that the handle fills it.
            cfg.edge_share = std::num::NonZeroUsize::new(8);
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();
    let key = Bytes::from_static(b"alice");
    port.subscribe(7, 1, key.clone()).unwrap();
    poll_n(&mut port, 1);
    assert_eq!(handle.stats(0).wait().unwrap().subscriptions, 1);

    // With the disk held up the engine fills, one command at a time so that
    // each is in the engine before the next is sent. Then, since the engine
    // takes nothing more, the queue in front of it fills.
    log.hold(true);
    let mut calls = Vec::new();
    for _ in 0..4 {
        calls.push(handle.command("alice", Command::Deposit(1)));
        wait_for("the engine to take the command", || handle.queued(0) == 0);
    }
    for _ in 0..8 {
        calls.push(handle.command("alice", Command::Deposit(1)));
    }
    assert_eq!(handle.queued(0), 8);
    assert!(
        !port.drop_subscription(7, 1, key.clone()),
        "the queue is full"
    );
    assert_eq!(port.undropped(), 1);
    // The drop waits for room; nobody was refused.
    assert_eq!(handle.stats_snapshot(0).unwrap().queue_refused, 0);
    assert!(port.poll().is_none());
    assert_eq!(port.undropped(), 1, "still no room");

    log.hold(false);
    for call in calls {
        call.wait();
    }
    wait_for("the drop to be sent", || {
        while port.poll().is_some() {}
        port.undropped() == 0
    });
    wait_for("the subscription to go", || {
        handle.stats(0).wait().unwrap().subscriptions == 0
    });
}

#[test]
fn only_so_many_edge_ports_are_given_out() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.max_edges = 2)
        .start()
        .unwrap();
    let _one = runtime.edge(|| {}).unwrap();
    let _two = runtime.edge(|| {}).unwrap();
    assert!(matches!(runtime.edge(|| {}), Err(RuntimeError::Config(_))));
}

#[test]
fn blobs_are_stored_and_loaded_off_the_partition_cores() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .configure(|cfg| cfg.max_blob = 1 << 20)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let blob = handle.store_blob(data.clone()).wait().unwrap();
    assert_eq!(blob.len, data.len() as u64);
    assert_eq!(
        handle.store_blob(data.clone()).wait().unwrap(),
        blob,
        "the name is the content"
    );
    assert_eq!(&handle.load_blob(blob).wait().unwrap()[..], &data[..]);
    let empty = handle.store_blob(Bytes::new()).wait().unwrap();
    assert!(handle.load_blob(empty).wait().unwrap().is_empty());

    let missing = BlobRef {
        hash: [7; 32],
        len: 10,
    };
    assert_eq!(
        handle.load_blob(missing).wait().unwrap_err().code,
        RefusalCode::NotFound
    );
    let large = vec![0u8; (1 << 20) + 1];
    assert_eq!(
        handle.store_blob(large).wait().unwrap_err().code,
        RefusalCode::TooLarge
    );

    // The same through an edge port.
    let mut port = runtime.edge(|| {}).unwrap();
    port.store_blob(1, 1, Bytes::from(data.clone())).unwrap();
    let stored = match poll_n(&mut port, 1).pop().unwrap() {
        EdgeEvent::BlobStored {
            conn: 1,
            request: 1,
            result,
        } => result.unwrap(),
        _ => panic!("expected the name of the blob"),
    };
    assert_eq!(stored, blob);
    port.load_blob(1, 2, blob).unwrap();
    port.load_blob(1, 3, missing).unwrap();
    assert_eq!(port.outstanding(), 2);
    for event in poll_n(&mut port, 2) {
        match event {
            EdgeEvent::Blob {
                request: 2, result, ..
            } => {
                let (name, content) = result.unwrap();
                assert_eq!(name, blob);
                assert_eq!(&content[..], &data[..]);
            }
            EdgeEvent::Blob {
                request: 3, result, ..
            } => {
                assert_eq!(result.unwrap_err().code, RefusalCode::NotFound)
            }
            _ => panic!("unexpected event"),
        }
    }
    assert_eq!(port.outstanding(), 0);
    runtime.shutdown();
    assert_eq!(
        handle.store_blob(data).wait().unwrap_err().code,
        RefusalCode::ShuttingDown
    );
}

/// Holds every write of more than a mebibyte, on every handle of a store,
/// until it is opened.
#[derive(Default)]
struct WriteGate {
    open: Mutex<bool>,
    opened: Condvar,
    /// How many writes have come to the gate.
    held: AtomicUsize,
}

impl WriteGate {
    fn pass(&self) {
        self.held.fetch_add(1, Ordering::SeqCst);
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.opened.wait(open).unwrap();
        }
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }

    /// Opens the gate after `timeout`, unless it is opened before.
    fn open_after(self: &Arc<WriteGate>, timeout: Duration) -> std::thread::JoinHandle<()> {
        let gate = self.clone();
        std::thread::spawn(move || {
            let open = gate.open.lock().unwrap();
            let (mut open, _) = gate
                .opened
                .wait_timeout_while(open, timeout, |open| !*open)
                .unwrap();
            *open = true;
            gate.opened.notify_all();
        })
    }
}

/// A blob store whose large writes wait at a gate.
struct Gated {
    inner: Box<dyn BlobStore>,
    gate: Arc<WriteGate>,
}

impl BlobStore for Gated {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.inner.begin()
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        if data.len() > 1 << 20 {
            self.gate.pass();
        }
        self.inner.write(id, data)
    }

    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        self.inner.finish(id)
    }

    fn abort(&mut self, id: BlobWriteId) {
        self.inner.abort(id)
    }

    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        self.inner.contains(blob)
    }

    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.inner.read(blob, offset, buf)
    }

    fn share(&self) -> Option<Box<dyn BlobStore>> {
        Some(Box::new(Gated {
            inner: self.inner.share()?,
            gate: self.gate.clone(),
        }))
    }
}

/// Holds a blob of 4 MiB at the gate while it is being stored, and loads a
/// small blob meanwhile.
fn load_while_a_large_blob_is_stored(store: Box<dyn BlobStore>, what: &str) {
    let gate = Arc::new(WriteGate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: store,
            gate: gate.clone(),
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    let small = handle
        .store_blob(Bytes::from_static(b"small"))
        .wait()
        .unwrap();
    // The watchdog lets the large blob through in the end, so that a runtime
    // that holds the load up behind it fails this test instead of hanging.
    let watchdog = gate.open_after(Duration::from_secs(10));
    let large = handle.store_blob(vec![7u8; 4 << 20]);
    let deadline = Instant::now() + LONG;
    while gate.held.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "{what}: the large blob never reached the store"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let asked = Instant::now();
    let loaded = handle.load_blob(small).wait_timeout(Duration::from_secs(2));
    let waited = asked.elapsed();
    gate.open();
    let Ok(loaded) = loaded else {
        panic!("{what}: a load of 5 bytes waited {waited:?} behind a blob of 4 MiB being stored");
    };
    assert_eq!(&loaded.unwrap()[..], b"small", "{what}");
    assert_eq!(large.wait().unwrap().len, 4 << 20, "{what}");
    watchdog.join().unwrap();
    runtime.shutdown();
}

#[test]
fn a_large_blob_being_stored_does_not_hold_up_a_small_load() {
    load_while_a_large_blob_is_stored(Box::new(zr_blob::MemBlobStore::new()), "in memory");
    let disk = SimDisk::new(1, SimClock::new(0));
    let store = zr_blob::FileBlobStore::new(disk.dir("blobs")).unwrap();
    load_while_a_large_blob_is_stored(Box::new(store), "in files");
}

#[test]
fn one_byte_more_than_may_wait_for_the_blob_workers_is_refused_and_not_queued() {
    let gate = Arc::new(WriteGate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| {
            cfg.blob_workers = 1;
            cfg.max_blob = 2 << 20;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    // The watchdog opens the gate in the end, so that a blob that is queued
    // where it should be refused fails this test instead of hanging.
    let watchdog = gate.open_after(Duration::from_secs(10));
    // The one worker takes the first blob and is held at the gate with it.
    let first = handle.store_blob(vec![1u8; 2 << 20]);
    let deadline = Instant::now() + LONG;
    while gate.held.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the first blob never reached the store"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    // With one worker and blobs of up to 2 MiB, 2 MiB may wait. What the
    // worker has taken no longer waits, so these two fill the queue to the
    // byte.
    let second = handle.store_blob(vec![2u8; (2 << 20) - 1]);
    let third = handle.store_blob(Bytes::from_static(b"3"));
    // One byte more is refused at once.
    let fourth = handle
        .store_blob(Bytes::from_static(b"4"))
        .wait_timeout(Duration::from_secs(2));
    gate.open();
    let Ok(fourth) = fourth else {
        panic!("a blob of one byte was queued behind 2 MiB that waited, where 2 MiB may wait");
    };
    assert_eq!(fourth.unwrap_err().code, RefusalCode::Overloaded);
    assert_eq!(first.wait().unwrap().len, 2 << 20);
    assert_eq!(second.wait().unwrap().len, (2 << 20) - 1);
    assert_eq!(third.wait().unwrap().len, 1);
    // Once the worker has taken them, the queue has all its room again.
    let fifth = handle.store_blob(vec![5u8; 2 << 20]);
    assert_eq!(fifth.wait().unwrap().len, 2 << 20);
    watchdog.join().unwrap();
    runtime.shutdown();
}

#[test]
fn a_blob_that_finds_no_place_in_the_queue_is_not_counted_as_waiting() {
    let gate = Arc::new(WriteGate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| {
            cfg.blob_workers = 1;
            cfg.max_blob = 2 << 20;
            cfg.blob_queue = 2;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    let watchdog = gate.open_after(Duration::from_secs(10));
    let first = handle.store_blob(vec![1u8; 2 << 20]);
    let deadline = Instant::now() + LONG;
    while gate.held.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the first blob never reached the store"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    // The queue has two places, and two small blobs take them.
    let second = handle.store_blob(Bytes::from_static(b"2"));
    let third = handle.store_blob(Bytes::from_static(b"3"));
    // A blob that fits in the bytes that may wait, to the byte, finds no
    // place.
    let fourth = handle
        .store_blob(vec![4u8; (2 << 20) - 2])
        .wait_timeout(Duration::from_secs(2));
    gate.open();
    let Ok(fourth) = fourth else {
        panic!("a third blob was queued where two may wait");
    };
    assert_eq!(fourth.unwrap_err().code, RefusalCode::Overloaded);
    assert_eq!(first.wait().unwrap().len, 2 << 20);
    assert_eq!(second.wait().unwrap().len, 1);
    assert_eq!(third.wait().unwrap().len, 1);
    // Had the blob that was refused stayed in the count, this one would be
    // past the bound.
    let fifth = handle.store_blob(vec![5u8; 2 << 20]);
    assert_eq!(fifth.wait().unwrap().len, 2 << 20);
    watchdog.join().unwrap();
    runtime.shutdown();
}

/// A blob store that counts the handles onto it: those given, and those not
/// yet dropped.
struct Counted {
    inner: Box<dyn BlobStore>,
    /// Whether it gives more handles.
    shares: bool,
    given: Arc<AtomicUsize>,
    alive: Arc<AtomicUsize>,
}

impl Counted {
    fn new(inner: Box<dyn BlobStore>, shares: bool) -> Counted {
        Counted {
            inner,
            shares,
            given: Arc::new(AtomicUsize::new(1)),
            alive: Arc::new(AtomicUsize::new(1)),
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.alive.fetch_sub(1, Ordering::SeqCst);
    }
}

impl BlobStore for Counted {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.inner.begin()
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        self.inner.write(id, data)
    }

    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        self.inner.finish(id)
    }

    fn abort(&mut self, id: BlobWriteId) {
        self.inner.abort(id)
    }

    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        self.inner.contains(blob)
    }

    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.inner.read(blob, offset, buf)
    }

    fn share(&self) -> Option<Box<dyn BlobStore>> {
        if !self.shares {
            return None;
        }
        let inner = self.inner.share()?;
        self.given.fetch_add(1, Ordering::SeqCst);
        self.alive.fetch_add(1, Ordering::SeqCst);
        Some(Box::new(Counted {
            inner,
            shares: true,
            given: self.given.clone(),
            alive: self.alive.clone(),
        }))
    }
}

#[test]
fn each_blob_worker_has_a_handle_of_its_own() {
    // Workers asked for, whether the store gives more handles, the writes it
    // allows at once, and the handles, so the workers, there must be.
    for (workers, shares, max_open_writes, expected) in [
        (4, true, 64, 4),
        (3, true, 64, 3),
        (1, true, 64, 1),
        (4, true, 2, 2),
        (4, false, 64, 1),
    ] {
        let what = format!(
            "{workers} workers asked for, from a store that {} and allows {max_open_writes} \
             writes at once",
            if shares { "shares" } else { "does not share" }
        );
        let config = zr_blob::BlobConfig {
            max_open_writes,
            ..zr_blob::BlobConfig::default()
        };
        let inner = zr_blob::MemBlobStore::with_config(config).unwrap();
        let store = Counted::new(Box::new(inner), shares);
        let (given, alive) = (store.given.clone(), store.alive.clone());
        let runtime = Runtime::builder(Ledger)
            .memory()
            .blobs(store)
            .configure(|cfg| cfg.blob_workers = workers)
            .start()
            .unwrap();
        assert_eq!(given.load(Ordering::SeqCst), expected, "{what}");
        assert_eq!(alive.load(Ordering::SeqCst), expected, "{what}");
        let handle = runtime.handle();
        let stored: Vec<_> = (0..8u8)
            .map(|byte| handle.store_blob(vec![byte; 1000]))
            .collect();
        for (byte, stored) in stored.into_iter().enumerate() {
            let blob = stored.wait().unwrap();
            let loaded = handle.load_blob(blob).wait().unwrap();
            assert_eq!(&loaded[..], &[byte as u8; 1000][..], "{what}");
        }
        runtime.shutdown();
        assert_eq!(
            alive.load(Ordering::SeqCst),
            0,
            "{what}: every handle is dropped at shutdown"
        );
    }
    assert!(matches!(
        Runtime::builder(Ledger)
            .memory()
            .blobs(zr_blob::MemBlobStore::new())
            .configure(|cfg| cfg.blob_workers = 0)
            .start(),
        Err(RuntimeError::Config(_))
    ));
}

#[test]
fn without_a_blob_store_blobs_are_refused() {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let handle = runtime.handle();
    assert_eq!(
        handle.store_blob("x").wait().unwrap_err().code,
        RefusalCode::Unsupported
    );
    let blob = BlobRef {
        hash: [0; 32],
        len: 0,
    };
    assert_eq!(
        handle.load_blob(blob).wait().unwrap_err().code,
        RefusalCode::Unsupported
    );
    let mut port = runtime.edge(|| {}).unwrap();
    assert_eq!(
        port.store_blob(1, 1, Bytes::new()).unwrap_err().code,
        RefusalCode::Unsupported
    );
    assert_eq!(port.outstanding(), 0);
}

/// Every deposit, under the account and the position it was recorded at.
struct Deposits;

impl Projection<Ledger> for Deposits {
    fn name(&self) -> &str {
        "deposits"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(amount) = fact {
            let mut name = key.to_vec();
            name.push(b'/');
            name.extend_from_slice(&lsn.0.to_be_bytes());
            out.puts.push((name, amount.to_le_bytes().to_vec()));
        }
    }
}

/// What a sink was given, record by record.
type Given = Vec<(PartitionId, Lsn, Vec<u8>, usize)>;

#[derive(Clone, Default)]
struct Collected(Arc<Mutex<Given>>, Arc<AtomicBool>);

impl Sink for Collected {
    fn name(&self) -> &str {
        "collected"
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        let seen = self.0.lock().unwrap();
        Ok(seen
            .iter()
            .filter(|r| r.0 == partition)
            .map(|r| r.1)
            .max()
            .unwrap_or(Lsn::ZERO))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        if self.1.swap(false, Ordering::SeqCst) {
            return Err(SinkError("the sink is having a moment".to_string()));
        }
        let mut seen = self.0.lock().unwrap();
        for record in batch {
            seen.push((
                record.partition,
                record.lsn,
                record.key.to_vec(),
                record.facts.len(),
            ));
        }
        Ok(())
    }
}

#[test]
fn views_and_sinks_follow_the_log_and_resume_where_they_were() {
    let disk = disk();
    let views: Vec<MemViewStore> = (0..2).map(|_| MemViewStore::new()).collect();
    let sink = Collected::default();
    let start = || {
        let views = views.clone();
        let sink = sink.clone();
        Runtime::builder(Ledger)
            .partitions(2)
            .storage(DirStorage::new(disk.dir("data")))
            .view(move |partition| {
                Ok((
                    Box::new(Deposits) as Box<dyn Projection<Ledger>>,
                    Box::new(views[partition as usize].clone()) as _,
                ))
            })
            .sink(move |_| Box::new(sink.clone()))
            .start()
            .unwrap()
    };
    let deposits_of = |handle: &Handle<Ledger>, account: &str, upto: Position| -> Vec<u64> {
        let view = handle.view("deposits").expect("the view is there");
        assert_eq!(view.partitions(), 2);
        wait_for("the view to catch up", || {
            view.checkpoint(upto.partition).unwrap() >= upto.lsn
        });
        let mut amounts = Vec::new();
        view.scan(
            upto.partition,
            format!("{account}/").as_bytes(),
            |_, value| {
                amounts.push(u64::from_le_bytes(value.try_into().unwrap()));
                true
            },
        )
        .unwrap();
        amounts
    };

    let runtime = start();
    let handle = runtime.handle();
    assert!(handle.view("no such view").is_none());
    let mut last = Position::default();
    for i in 1..=20u64 {
        last = accepted(handle.command("alice", Command::Deposit(i)).wait()).0;
        accepted(handle.command("bob", Command::Deposit(100 + i)).wait());
    }
    accepted(handle.command("alice", Command::Withdraw(1)).wait());
    assert_eq!(
        deposits_of(&handle, "alice", last),
        (1..=20).collect::<Vec<u64>>()
    );
    // A sink that fails is tried again, and health says so meanwhile.
    sink.1.store(true, Ordering::SeqCst);
    accepted(handle.command("alice", Command::Deposit(21)).wait());
    let records = |sink: &Collected| sink.0.lock().unwrap().len();
    wait_for("the sink to be delivered everything", || {
        records(&sink) == 42
    });
    wait_for("health to recover", || runtime.health().is_ok());
    runtime.shutdown();

    let runtime = start();
    let handle = runtime.handle();
    let last = accepted(handle.command("alice", Command::Deposit(22)).wait()).0;
    assert_eq!(
        deposits_of(&handle, "alice", last),
        (1..=22).collect::<Vec<u64>>()
    );
    wait_for("the sink to be delivered the new record", || {
        records(&sink) == 43
    });
    runtime.shutdown();

    // Every record once, in order within its partition.
    let seen = sink.0.lock().unwrap();
    for partition in 0..2 {
        let positions: Vec<u64> = seen
            .iter()
            .filter(|r| r.0 == partition)
            .map(|r| r.1.0)
            .collect();
        assert_eq!(
            positions,
            (1..=positions.len() as u64).collect::<Vec<u64>>()
        );
    }
    assert!(seen.iter().all(|r| r.3 == 1));
    assert_eq!(seen.iter().filter(|r| r.2 == b"alice").count(), 23);
}

/// A view or sink that has got less far than the first record its log
/// still holds could never catch up, so the runtime does not start with it.
#[test]
fn a_view_or_sink_the_log_no_longer_reaches_back_to_is_refused() {
    let disk = disk();
    let start = |view: MemViewStore, sink: Collected| {
        Runtime::builder(Ledger)
            .storage(DirStorage::new(disk.dir("data")).segment_size(16 << 10))
            .configure(|cfg| cfg.snapshot_every = 200)
            .view(move |_| {
                Ok((
                    Box::new(Deposits) as Box<dyn Projection<Ledger>>,
                    Box::new(view.clone()) as _,
                ))
            })
            .sink(move |_| Box::new(sink.clone()))
            .start()
    };
    let (view, sink) = (MemViewStore::new(), Collected::default());
    let runtime = start(view.clone(), sink.clone()).unwrap();
    let handle = runtime.handle();
    let mut calls = VecDeque::new();
    let mut last = Position::default();
    for i in 0..3_000u64 {
        calls.push_back(handle.command(format!("account-{}", i % 7), Command::Deposit(i)));
        if calls.len() == 64 {
            calls
                .drain(..)
                .for_each(|call| last = accepted(call.wait()).0);
        }
    }
    calls
        .drain(..)
        .for_each(|call| last = accepted(call.wait()).0);
    let deposits = handle.view("deposits").expect("the view is there");
    wait_for("the view to catch up", || {
        deposits.checkpoint(0).unwrap() >= last.lsn
    });
    wait_for("the sink to catch up", || {
        sink.0.lock().unwrap().iter().any(|r| r.1 == last.lsn)
    });
    runtime.shutdown();
    let segments = disk.dir("data").subdir("p0000").unwrap();
    let segments = segments.subdir("log").unwrap().list().unwrap();
    assert!(
        !segments.iter().any(|name| name == "0000000001.seg"),
        "the start of the log was released: {segments:?}"
    );

    let refused = |view: MemViewStore, sink: Collected, what: &str, named: &str| {
        let error = match start(view, sink) {
            Ok(runtime) => {
                runtime.shutdown();
                panic!("the runtime started with a {what} that can never catch up");
            }
            Err(error) => error,
        };
        let text = error.to_string();
        match error {
            RuntimeError::Behind {
                partition,
                kind,
                name,
                at,
                first,
            } => {
                assert_eq!(
                    (partition, kind, name.as_str(), at),
                    (0, what, named, Lsn::ZERO)
                );
                assert!(first > Lsn(1), "{text}");
            }
            other => panic!("the wrong error: {other}"),
        }
        text
    };
    let error = refused(MemViewStore::new(), sink.clone(), "view", "deposits");
    for part in [
        "view deposits",
        "partition 0",
        "position 0",
        "starts at position",
    ] {
        assert!(error.contains(part), "{part:?} is not in: {error}");
    }
    let error = refused(view.clone(), Collected::default(), "sink", "collected");
    for part in [
        "sink collected",
        "partition 0",
        "position 0",
        "starts at position",
    ] {
        assert!(error.contains(part), "{part:?} is not in: {error}");
    }

    // The view and sink that kept up start as before.
    let runtime = start(view, sink.clone()).unwrap();
    let last = accepted(
        runtime
            .handle()
            .command("alice", Command::Deposit(1))
            .wait(),
    )
    .0;
    wait_for("the sink to be given the new record", || {
        sink.0.lock().unwrap().iter().any(|r| r.1 == last.lsn)
    });
    assert!(runtime.health().is_ok(), "{:?}", runtime.health());
    runtime.shutdown();
}

/// How long a call waits at a shut [`Gate`] before the gate opens by itself,
/// so that a test whose reads are held up fails instead of hanging.
const GATE_GIVES_UP: Duration = Duration::from_secs(3);

/// How long one read of a view may take while its follower waits on the
/// disk.
const QUICK: Duration = Duration::from_millis(500);

#[derive(Default)]
struct GateState {
    shut: bool,
    /// The calls that have come to the gate while it was shut.
    arrived: u64,
    /// How many of those may go on.
    allowed: u64,
    /// Whether a call waited so long that the gate opened by itself.
    gave_up: bool,
}

/// Holds up, one at a time while it is shut, the calls that change the
/// directories it wraps: a create, remove, rename or sync of a directory, and
/// a write, sync or resize of a file in one. Calls that only read go through.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<GateState>, Condvar)>);

impl Gate {
    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.0.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn shut(&self) {
        self.lock().shut = true;
    }

    fn open(&self) {
        self.lock().shut = false;
        self.0.1.notify_all();
    }

    /// Lets the first `n` calls that came to the shut gate go on.
    fn allow(&self, n: u64) {
        let mut state = self.lock();
        state.allowed = state.allowed.max(n);
        drop(state);
        self.0.1.notify_all();
    }

    fn arrived(&self) -> u64 {
        self.lock().arrived
    }

    /// Whether call `n` is still held at the gate.
    fn holds(&self, n: u64) -> bool {
        let state = self.lock();
        state.shut && state.arrived >= n && state.allowed < n
    }

    fn gave_up(&self) -> bool {
        self.lock().gave_up
    }

    /// Waits, while the gate is shut, until this call is allowed to go on.
    fn pass(&self) {
        let mut state = self.lock();
        if !state.shut {
            return;
        }
        state.arrived += 1;
        let ticket = state.arrived;
        self.0.1.notify_all();
        let deadline = Instant::now() + GATE_GIVES_UP;
        while state.shut && state.allowed < ticket {
            let now = Instant::now();
            if now >= deadline {
                state.gave_up = true;
                state.shut = false;
                self.0.1.notify_all();
                break;
            }
            state = self
                .0
                .1
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn wrap(&self, dir: Arc<dyn Dir>) -> Arc<dyn Dir> {
        Arc::new(GatedDir {
            inner: dir,
            gate: self.clone(),
        })
    }
}

struct GatedDir {
    inner: Arc<dyn Dir>,
    gate: Gate,
}

impl GatedDir {
    fn file(&self, file: Box<dyn File>) -> Box<dyn File> {
        Box::new(GatedFile {
            inner: file,
            gate: self.gate.clone(),
        })
    }
}

impl Dir for GatedDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.gate.pass();
        Ok(self.file(self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.gate.pass();
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.gate.pass();
        self.inner.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.gate.pass();
        self.inner.sync()
    }

    fn begin_sync(&self) -> Box<dyn Pending> {
        self.gate.pass();
        self.inner.begin_sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.gate.pass();
        Ok(self.gate.wrap(self.inner.subdir(name)?))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.gate.pass();
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

struct GatedFile {
    inner: Box<dyn File>,
    gate: Gate,
}

impl File for GatedFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.gate.pass();
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.gate.pass();
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.gate.pass();
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.gate.pass();
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        self.inner.wait_write_sync(timeout)
    }
}

/// Runs the deposits view on a [`FileViewStore`] in `disk`'s directory
/// `view`, behind a gate, and has it take one deposit. Then it shuts the gate
/// and makes a second deposit, and with `finish_compaction` a third so that a
/// compaction begun by the second moves to the next generation while held. At
/// every call the follower is held at, the test's thread reads the view: each
/// read must come back at once and show the view as it was before the deposit
/// being waited on. Returns the number of calls the follower was held at.
fn read_while_the_follower_waits(
    disk: &SimDisk,
    config: ViewConfig,
    finish_compaction: bool,
) -> u64 {
    let gate = Gate::default();
    let dir = gate.wrap(disk.dir("view"));
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("data")))
        .view(move |_| {
            Ok((
                Box::new(Deposits) as Box<dyn Projection<Ledger>>,
                Box::new(FileViewStore::open(dir.clone(), config.clone())?) as _,
            ))
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    let view = handle.view("deposits").expect("the view is there");
    let first = accepted(handle.command("alice", Command::Deposit(7)).wait()).0;
    wait_for("the view to take the first deposit", || {
        view.checkpoint(0).unwrap() >= first.lsn
    });
    let mut key = b"alice/".to_vec();
    key.extend_from_slice(&first.lsn.0.to_be_bytes());

    gate.shut();
    let second = accepted(handle.command("alice", Command::Deposit(8)).wait()).0;
    let mut held = 0;
    let mut step_until = |target: Lsn, expected_checkpoint: Lsn, expected_keys: &[Vec<u8>]| {
        loop {
            wait_for("the follower to reach the disk or be done", || {
                gate.arrived() > held || view.checkpoint(0).unwrap() >= target
            });
            if view.checkpoint(0).unwrap() >= target {
                break;
            }
            held += 1;
            let timed = |what: &str, read: &mut dyn FnMut()| {
                let started = Instant::now();
                read();
                let took = started.elapsed();
                assert!(
                    took < QUICK,
                    "{what} took {took:?} while the follower was held at call {held}"
                );
            };
            let mut value = None;
            timed("a get", &mut || value = view.get(0, &key).unwrap());
            let mut keys = Vec::new();
            timed("a scan", &mut || {
                view.scan(0, b"alice/", |key, _| {
                    keys.push(key.to_vec());
                    true
                })
                .unwrap()
            });
            let mut checkpoint = Lsn::ZERO;
            timed("a checkpoint", &mut || {
                checkpoint = view.checkpoint(0).unwrap()
            });
            assert!(
                gate.holds(held),
                "call {held} went on while the view was read"
            );
            assert_eq!(value, Some(7u64.to_le_bytes().to_vec()));
            assert_eq!(keys, expected_keys);
            assert_eq!(checkpoint, expected_checkpoint);
            gate.allow(held);
        }
    };
    step_until(second.lsn, first.lsn, std::slice::from_ref(&key));
    let expected_deposits = if finish_compaction {
        let mut second_key = b"alice/".to_vec();
        second_key.extend_from_slice(&second.lsn.0.to_be_bytes());
        let third = accepted(handle.command("alice", Command::Deposit(9)).wait()).0;
        step_until(third.lsn, second.lsn, &[key.clone(), second_key]);
        3
    } else {
        2
    };
    gate.open();
    assert!(!gate.gave_up(), "the gate had to open by itself");
    let mut deposits = 0;
    view.scan(0, b"alice/", |_, _| {
        deposits += 1;
        true
    })
    .unwrap();
    assert_eq!(deposits, expected_deposits);
    runtime.shutdown();
    held
}

/// The follower of a view holds its store while it hands a batch over, which
/// begins the write of a record and its sync. Reads of the view do not wait
/// for that.
#[test]
fn a_view_can_be_read_while_its_follower_syncs() {
    let disk = disk();
    let held = read_while_the_follower_waits(&disk, ViewConfig::default(), false);
    assert_eq!(
        held, 1,
        "a batch handed over is one write and sync, begun together"
    );
}

/// A group that compacts begins writing its base file alongside its record
/// and moves to the next generation over the polls that follow, with every
/// write and sync in flight. Reads of the view do not wait for any of that
/// either.
#[test]
fn a_view_can_be_read_while_its_follower_compacts() {
    let disk = disk();
    let compact_always = ViewConfig {
        compact_min_bytes: 0,
        compact_ratio: 0,
        ..ViewConfig::default()
    };
    let held = read_while_the_follower_waits(&disk, compact_always, true);
    assert!(held > 2, "only {held} calls: the commit did not compact");
    let names = disk.dir("view").list().unwrap();
    assert!(
        names.contains(&"view-00000000000000000001.base".to_string()),
        "no base file of generation 1 in {names:?}"
    );
}

/// An application that panics when it is asked to decide thirteen.
struct Fragile;

impl App for Fragile {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        state: &u64,
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, ()> {
        assert!(*command != 13, "thirteen is unlucky");
        facts.push(*command);
        Ok(state + command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        *state += fact;
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("not eight bytes"))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        self.decode_fact(bytes, ctx)
    }
}

#[test]
fn an_application_that_panics_stops_its_partition_and_nothing_else() {
    let disk = disk();
    let start = || {
        Runtime::builder(Fragile)
            .partitions(2)
            .storage(DirStorage::new(disk.dir("data")))
            .start()
            .unwrap()
    };
    let runtime = start();
    let handle = runtime.handle();
    let key = |partition| {
        (0..)
            .map(|i| format!("k{i}"))
            .find(|k| handle.partition_of(k.as_bytes()) == partition)
            .unwrap()
    };
    let (doomed, fine) = (key(0), key(1));
    assert!(matches!(
        handle.command(doomed.clone(), 5).wait(),
        Outcome::Accepted { reply: 5, .. }
    ));
    let mut port = runtime.edge(|| {}).unwrap();
    port.command(1, 1, Origin::key(doomed.clone()), None, 13)
        .unwrap();
    let event = poll_n(&mut port, 1).pop().unwrap();
    let EdgeEvent::Outcome {
        conn: 1,
        request: 1,
        outcome: Outcome::Refused(refusal),
    } = event
    else {
        panic!("the request that hit the panic still gets its answer");
    };
    assert_eq!(refusal.code, RefusalCode::Internal);
    assert_eq!(port.outstanding(), 0);
    let Outcome::Refused(refusal) = handle.command(doomed.clone(), 1).wait() else {
        panic!("a stopped partition decides nothing");
    };
    assert_eq!(refusal.code, RefusalCode::Stopped);
    assert!(
        refusal.detail.contains("thirteen is unlucky"),
        "{}",
        refusal.detail
    );
    assert!(matches!(
        handle.command(fine.clone(), 2).wait(),
        Outcome::Accepted { reply: 2, .. }
    ));
    assert_eq!(runtime.health().stopped.len(), 1);
    runtime.shutdown();

    // What was durable before the panic is what a restart finds.
    let runtime = start();
    let handle = runtime.handle();
    assert!(matches!(
        handle.query(doomed, ()).wait(),
        Outcome::Answer { answer: 5, .. }
    ));
    assert!(matches!(
        handle.query(fine, ()).wait(),
        Outcome::Answer { answer: 2, .. }
    ));
}

#[test]
fn the_defaults_are_sane() {
    let cfg = RuntimeConfig::default();
    assert_eq!(cfg.partitions, 1);
    assert!(
        cfg.edge_queue / 2 >= cfg.request_queue,
        "an edge can fill a partition's queue"
    );
    assert!(cfg.snapshot_on_shutdown);
}

/// A sink that, on partition 0, does not return from a delivery until it is
/// let go. On other partitions it takes everything at once.
struct Stuck {
    partition: PartitionId,
    entered: Arc<AtomicBool>,
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl Sink for Stuck {
    fn name(&self) -> &str {
        "stuck"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(Lsn::ZERO)
    }

    fn deliver(&mut self, _batch: &[Committed<'_>]) -> Result<(), SinkError> {
        if self.partition == 0 {
            self.entered.store(true, Ordering::SeqCst);
            let (open, cond) = &*self.gate;
            let mut open = open.lock().unwrap();
            while !*open {
                open = cond.wait(open).unwrap();
            }
        }
        Ok(())
    }
}

/// Lets a [`Stuck`] sink go when dropped, so that a failed test still shuts
/// its runtime down.
struct LetGo(Arc<(Mutex<bool>, Condvar)>);

impl Drop for LetGo {
    fn drop(&mut self) {
        let (open, cond) = &*self.0;
        *open.lock().unwrap() = true;
        cond.notify_all();
    }
}

#[test]
fn a_follower_that_is_stuck_holds_up_no_other_partition_by_default() {
    let views: Vec<MemViewStore> = (0..2).map(|_| MemViewStore::new()).collect();
    let entered = Arc::new(AtomicBool::new(false));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let runtime = {
        let views = views.clone();
        let (entered, gate) = (entered.clone(), gate.clone());
        Runtime::builder(Ledger)
            .partitions(2)
            .storage(DirStorage::new(disk().dir("data")))
            .view(move |partition| {
                Ok((
                    Box::new(Deposits) as Box<dyn Projection<Ledger>>,
                    Box::new(views[partition as usize].clone()) as _,
                ))
            })
            .sink(move |partition| {
                Box::new(Stuck {
                    partition,
                    entered: entered.clone(),
                    gate: gate.clone(),
                })
            })
            .start()
            .unwrap()
    };
    let _let_go = LetGo(gate);
    let handle = runtime.handle();
    accepted(
        handle
            .command(key_for(&handle, 0), Command::Deposit(1))
            .wait(),
    );
    wait_for("the sink of partition 0 to be stuck", || {
        entered.load(Ordering::SeqCst)
    });
    let at = accepted(
        handle
            .command(key_for(&handle, 1), Command::Deposit(2))
            .wait(),
    )
    .0;
    let view = handle.view("deposits").expect("the view is there");
    wait_for("the view of partition 1 to catch up", || {
        view.checkpoint(1).unwrap() >= at.lsn
    });
}

#[test]
fn a_runtime_shut_down_in_order_opens_its_logs_without_writing_them() {
    let disk = disk();
    let storage = || DirStorage::new(disk.dir("data"));
    // The first two partitions get records, and the third none.
    let logs = ["data/p0000/log", "data/p0001/log", "data/p0002/log"];
    let runtime = Runtime::builder(Ledger)
        .partitions(3)
        .storage(storage())
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut given = [0; 3];
    for key in (0..).map(|i| format!("account-{i}")) {
        let p = handle.partition_of(key.as_bytes()) as usize;
        if p < 2 && given[p] < 2 {
            accepted(handle.command(key, Command::Deposit(5)).wait());
            given[p] += 1;
        }
        if given == [2, 2, 0] {
            break;
        }
    }
    runtime.shutdown();
    for log in logs {
        assert!(
            disk.durable_names(log).iter().any(|n| n == "closed"),
            "{log}: the shutdown left no record of a close in order"
        );
    }

    let before = logs.map(|log| disk.stats_in(log));
    let runtime = Runtime::builder(Ledger)
        .partitions(3)
        .storage(storage())
        .start()
        .unwrap();
    assert_eq!(total(&runtime.handle()), 20);
    for (log, before) in logs.into_iter().zip(before) {
        let after = disk.stats_in(log);
        assert_eq!(
            (after.writes, after.syncs),
            (before.writes, before.syncs),
            "{log}: the start after a shutdown in order wrote or synced the log"
        );
        assert!(
            disk.durable_names(log).iter().any(|n| n == "closed"),
            "{log}: the start with nothing appended removed the record of the close"
        );
    }
}

#[test]
fn the_counters_answer_at_once_and_exactly_while_the_queue_is_full() {
    let storage = MemStorage::new(1);
    let log = storage.logs[0].clone();
    let runtime = Runtime::builder(Ledger)
        .storage(storage)
        .configure(|cfg| {
            cfg.request_queue = 8;
            cfg.engine.max_waiting = 4;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    // With the disk held up the engine fills, one command at a time, each
    // seen in the counters before the next is sent. Then, since the engine
    // takes nothing more, the queue in front of it fills, and every command
    // after that is turned away at the door.
    log.hold(true);
    let mut calls = Vec::new();
    for waiting in 1..=4 {
        calls.push(handle.command("alice", Command::Deposit(1)));
        wait_for("the engine to take the command", || {
            handle.stats_snapshot(0).unwrap().engine.waiting == waiting
        });
    }
    for _ in 0..8 {
        let call = handle.command("alice", Command::Deposit(1));
        assert!(!call.is_ready(), "the queue is full already");
        calls.push(call);
    }
    let turned_away = 5;
    for _ in 0..turned_away {
        assert_eq!(
            refused(handle.command("alice", Command::Deposit(1)).wait()),
            RefusalCode::Overloaded
        );
    }

    let started = Instant::now();
    let stats = handle.stats_snapshot(0).unwrap();
    let snapshot_took = started.elapsed();
    let started = Instant::now();
    let engine = handle.stats(0).wait().unwrap();
    let stats_took = started.elapsed();
    println!(
        "MEASURE saturated runtime: stats_snapshot {} ns, stats {} ns",
        snapshot_took.as_nanos(),
        stats_took.as_nanos()
    );
    assert_eq!(stats.engine.commands, 4);
    assert_eq!(stats.engine.waiting, 4);
    assert_eq!(stats.engine.refused, 0, "the engine never saw the others");
    assert_eq!(stats.queued, 8);
    assert_eq!(stats.queue_capacity, 8);
    assert_eq!(stats.queue_refused, turned_away);
    assert_eq!(engine, stats.engine);
    // Nothing here waits for the partition: a call that did would not return
    // while the disk is held. The bounds only catch a call that is slow and
    // still returns; the figures printed above are the real measure.
    assert!(snapshot_took < Duration::from_secs(10), "{snapshot_took:?}");
    assert!(stats_took < Duration::from_secs(10), "{stats_took:?}");

    log.hold(false);
    for call in calls {
        accepted(call.wait());
    }
    let stats = handle.stats_snapshot(0).unwrap();
    assert_eq!(stats.engine.commands, 12);
    assert_eq!(stats.engine.accepted, 12);
    assert_eq!(stats.engine.durable, stats.engine.assigned);
    assert_eq!(stats.queued, 0);
    assert_eq!(stats.queue_refused, turned_away);
    // An outcome stops waiting as it is handed out, and the partition
    // publishes that just after, so the last caller may be a moment ahead.
    wait_for("nothing to wait for the disk", || {
        handle.stats_snapshot(0).unwrap().engine.waiting == 0
    });
    runtime.shutdown();
}

#[test]
fn a_stopped_partition_still_shows_its_counters() {
    let storage = MemStorage::new(1);
    let log = storage.logs[0].clone();
    let runtime = Runtime::builder(Ledger).storage(storage).start().unwrap();
    let handle = runtime.handle();
    assert_eq!(handle.stats_snapshot(1), None);
    assert_eq!(
        handle.stats(1).wait().unwrap_err().code,
        RefusalCode::NotFound
    );
    accepted(handle.command("alice", Command::Deposit(10)).wait());
    log.fail_next_appends(1);
    assert_eq!(
        refused(handle.command("alice", Command::Deposit(5)).wait()),
        RefusalCode::Stopped
    );
    wait_for("the stop to show in health", || !runtime.health().is_ok());
    // The health report showed the stop, so the counters show it too.
    let stats = handle.stats_snapshot(0).unwrap();
    assert!(stats.engine.stopped);
    assert_eq!(stats.engine.commands, 2);

    // What a stopped partition refuses is counted as it is refused. The
    // refusal stops waiting as it is handed out, which the partition
    // publishes just after, so the counters are compared once it has.
    assert_eq!(
        refused(handle.command("alice", Command::Deposit(1)).wait()),
        RefusalCode::Stopped
    );
    wait_for("the refusal to be handed out", || {
        handle.stats_snapshot(0).unwrap().engine.waiting == 0
    });
    let after = handle.stats_snapshot(0).unwrap();
    assert_eq!(after.engine.commands, 3);
    assert_eq!(after.engine.refused, stats.engine.refused + 1);
    assert_eq!(handle.stats(0).wait().unwrap(), after.engine);

    // Once the runtime has shut down the counters can still be read, though
    // `stats` refuses as every other request does.
    runtime.shutdown();
    assert!(handle.stats_snapshot(0).unwrap().engine.stopped);
    assert_eq!(
        handle.stats(0).wait().unwrap_err().code,
        RefusalCode::ShuttingDown
    );
}
