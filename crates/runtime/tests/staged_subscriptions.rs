//! The end of a subscription under the fair queue and priority admission:
//! an unsubscribe or a drop is never handed to the engine before the
//! subscribe it ends, and is never refused or let go for want of room in
//! the queues those stage requests in.

use std::time::{Duration, Instant};

use zero_rs_runtime::{
    DrrConfig, EdgeEvent, EdgePort, Origin, Outcome, PriorityAdmissionConfig, Runtime,
    RuntimeConfig, RuntimeError, Storage,
};
use zr_core::{Log, PartitionId, Position, SnapshotStore, StoreError};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

/// Far longer than anything here takes when it works.
const LONG: Duration = Duration::from_secs(20);
/// The key subscribed to.
const ROOM: &str = "room";
/// The key of the commands that fill the engine, which publish nothing to
/// `ROOM`.
const FILLER: &str = "filler";
/// The connection of the commands.
const COMMANDS: u64 = 9;
/// A subscriber that stays, to show that what is published is pushed.
const STAYS: (u64, u64) = (2, 1);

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
/// that takes four commands while the log holds them up, set up further by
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

/// Everything a port was given, in order.
struct Seen(Vec<(u64, u64, Outcome<Ledger>)>);

impl Seen {
    fn new() -> Seen {
        Seen(Vec::new())
    }

    /// Polls `port` until `done` holds for what it has given so far.
    fn until(&mut self, port: &mut EdgePort<Ledger>, what: &str, done: impl Fn(&Seen) -> bool) {
        wait_for(what, || {
            while let Some(event) = port.poll() {
                match event {
                    EdgeEvent::Outcome {
                        conn,
                        request,
                        outcome,
                    } => self.0.push((conn, request, outcome)),
                    _ => panic!("the edge was given something other than an outcome"),
                }
            }
            done(self)
        });
    }

    /// The answers and notices for one request, pushes left out.
    fn answers(&self, (conn, request): (u64, u64)) -> Vec<&Outcome<Ledger>> {
        self.0
            .iter()
            .filter(|(c, r, o)| (*c, *r) == (conn, request) && !matches!(o, Outcome::Push { .. }))
            .map(|(_, _, o)| o)
            .collect()
    }

    fn pushes(&self, (conn, request): (u64, u64)) -> usize {
        self.0
            .iter()
            .filter(|(c, r, o)| (*c, *r) == (conn, request) && matches!(o, Outcome::Push { .. }))
            .count()
    }

    fn accepted(&self) -> usize {
        self.0
            .iter()
            .filter(|(c, _, o)| *c == COMMANDS && matches!(o, Outcome::Accepted { .. }))
            .count()
    }
}

/// Subscribes `(conn, request)` to `ROOM`, live and with no caller, and
/// waits until it is in place.
fn subscribe(port: &mut EdgePort<Ledger>, seen: &mut Seen, at: (u64, u64)) {
    port.subscribe(at.0, at.1, ROOM).unwrap();
    port.flush();
    seen.until(port, "the subscription to be in place", |seen| {
        matches!(seen.answers(at)[..], [Outcome::Subscribed { .. }])
    });
}

/// With the log held up, sends four commands through `port`, each seen
/// taken by the engine before the next is sent, so that the partition then
/// hands the engine nothing more and what comes next stays staged.
fn fill_the_engine(runtime: &Runtime<Ledger>, port: &mut EdgePort<Ledger>) {
    let handle = runtime.handle();
    for waiting in 1..=4 {
        port.command(
            COMMANDS,
            waiting as u64,
            Origin::key(FILLER),
            None,
            Command::Deposit(1),
        )
        .unwrap();
        port.flush();
        wait_for("the engine to take the command", || {
            handle.stats_snapshot(0).unwrap().engine.waiting == waiting
        });
    }
}

/// A request of the default namespace, staged with whatever comes next.
fn filler(port: &mut EdgePort<Ledger>) {
    port.command(COMMANDS, 5, Origin::key(FILLER), None, Command::Deposit(1))
        .unwrap();
}

/// Once the five commands are in, publishes for `ROOM` and makes one more
/// round trip, so that whatever that publish pushes has come. `STAYS` is
/// pushed the item.
fn publish(port: &mut EdgePort<Ledger>, seen: &mut Seen) {
    seen.until(port, "the commands staged with the rest", |seen| {
        seen.accepted() == 5
    });
    // One at a time: a staging queue may have room for only one.
    let pushed = seen.pushes(STAYS);
    port.command(COMMANDS, 6, Origin::key(ROOM), None, Command::Deposit(7))
        .unwrap();
    port.flush();
    seen.until(port, "the publish", |seen| {
        seen.accepted() == 6 && seen.pushes(STAYS) == pushed + 1
    });
    port.command(COMMANDS, 7, Origin::key(FILLER), None, Command::Deposit(1))
        .unwrap();
    port.flush();
    seen.until(port, "the round trip after the publish", |seen| {
        seen.accepted() == 7
    });
}

/// Waits until the engine holds only the subscription of `STAYS`, then
/// publishes, as [`publish`] does.
fn only_the_one_that_stays(
    runtime: &Runtime<Ledger>,
    port: &mut EdgePort<Ledger>,
    seen: &mut Seen,
) {
    let handle = runtime.handle();
    wait_for(
        "the engine to hold only the subscription that stays",
        || handle.stats_snapshot(0).unwrap().engine.subscriptions == 1,
    );
    publish(port, seen);
    assert_eq!(handle.stats_snapshot(0).unwrap().engine.subscriptions, 1);
}

#[test]
fn under_the_fair_queue_a_drop_staged_ahead_of_its_subscribe_still_ends_it() {
    let log = MemLog::new();
    let runtime = start(&log, |cfg| cfg.drr = Some(DrrConfig::default()));
    let mut port = runtime.edge(|| {}).unwrap();
    let mut seen = Seen::new();
    subscribe(&mut port, &mut seen, STAYS);

    // Staged together while the engine takes nothing: a request of the
    // default namespace, then a subscribe whose caller gives it a namespace
    // of its own, then its drop, which the default namespace stages.
    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    filler(&mut port);
    port.subscribe_as(1, 1, ROOM, None, "carol").unwrap();
    port.drop_subscription(1, 1, ROOM);
    port.flush();
    log.hold(false);

    only_the_one_that_stays(&runtime, &mut port, &mut seen);
    assert_eq!(
        seen.pushes((1, 1)),
        0,
        "the dropped subscription was pushed to"
    );
    drop(port);
    runtime.shutdown();
}

#[test]
fn under_the_fair_queue_an_unsubscribe_staged_ahead_of_its_subscribe_still_ends_it() {
    let log = MemLog::new();
    let runtime = start(&log, |cfg| cfg.drr = Some(DrrConfig::default()));
    let mut port = runtime.edge(|| {}).unwrap();
    let mut seen = Seen::new();
    subscribe(&mut port, &mut seen, STAYS);

    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    filler(&mut port);
    port.subscribe_as(1, 1, ROOM, None, "carol").unwrap();
    port.unsubscribe(1, 1, ROOM).unwrap();
    port.flush();
    log.hold(false);

    seen.until(
        &mut port,
        "the subscribe and its unsubscribe answered",
        |seen| seen.answers((1, 1)).len() == 2,
    );
    assert!(
        matches!(
            seen.answers((1, 1))[..],
            [Outcome::Subscribed { .. }, Outcome::Unsubscribed]
        ),
        "{:?}",
        seen.answers((1, 1))
    );
    only_the_one_that_stays(&runtime, &mut port, &mut seen);
    assert_eq!(
        seen.pushes((1, 1)),
        0,
        "the unsubscribed subscription was pushed to"
    );
    drop(port);
    runtime.shutdown();
}

#[test]
fn under_priority_admission_a_drop_does_not_overtake_its_resuming_subscribe() {
    let log = MemLog::new();
    let runtime = start(&log, |cfg| {
        cfg.priority_admission = Some(PriorityAdmissionConfig::default());
    });
    let mut port = runtime.edge(|| {}).unwrap();
    let mut seen = Seen::new();
    subscribe(&mut port, &mut seen, STAYS);
    let after: Position = match runtime.handle().command(ROOM, Command::Deposit(1)).wait() {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    };

    // A resume is background work and its drop online work, staged
    // together while the engine takes nothing.
    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    filler(&mut port);
    port.subscribe_after(1, 1, ROOM, after).unwrap();
    port.drop_subscription(1, 1, ROOM);
    port.flush();
    log.hold(false);

    only_the_one_that_stays(&runtime, &mut port, &mut seen);
    assert_eq!(
        seen.pushes((1, 1)),
        0,
        "the dropped subscription was pushed to"
    );
    drop(port);
    runtime.shutdown();
}

/// Two live subscriptions, `(1, 1)` and `(1, 2)`, besides the one that
/// stays; then, staged while the engine takes nothing, a request that fills
/// the staging queue, the drop of the first and the unsubscribe of the
/// second. Both end, and the unsubscribe is answered `Unsubscribed`.
fn a_full_staging_queue_neither_loses_a_drop_nor_refuses_an_unsubscribe(
    change: impl FnOnce(&mut RuntimeConfig),
) {
    let log = MemLog::new();
    let runtime = start(&log, change);
    let mut port = runtime.edge(|| {}).unwrap();
    let mut seen = Seen::new();
    subscribe(&mut port, &mut seen, STAYS);
    subscribe(&mut port, &mut seen, (1, 1));
    subscribe(&mut port, &mut seen, (1, 2));

    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    filler(&mut port);
    port.drop_subscription(1, 1, ROOM);
    port.unsubscribe(1, 2, ROOM).unwrap();
    port.flush();
    log.hold(false);

    seen.until(&mut port, "the unsubscribe answered", |seen| {
        seen.answers((1, 2)).len() == 2
    });
    publish(&mut port, &mut seen);
    assert_eq!(
        seen.pushes((1, 1)),
        0,
        "the dropped subscription was pushed to"
    );
    assert!(
        matches!(seen.answers((1, 2))[1], Outcome::Unsubscribed),
        "{:?}",
        seen.answers((1, 2))
    );
    assert_eq!(
        seen.pushes((1, 2)),
        0,
        "the unsubscribed subscription was pushed to"
    );
    let handle = runtime.handle();
    assert_eq!(handle.stats_snapshot(0).unwrap().engine.subscriptions, 1);
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_full_namespace_of_the_fair_queue_neither_loses_a_drop_nor_refuses_an_unsubscribe() {
    a_full_staging_queue_neither_loses_a_drop_nor_refuses_an_unsubscribe(|cfg| {
        cfg.drr = Some(DrrConfig {
            per_namespace_cap: 1,
            ..DrrConfig::default()
        });
    });
}

#[test]
fn a_full_online_queue_of_priority_admission_neither_loses_a_drop_nor_refuses_an_unsubscribe() {
    a_full_staging_queue_neither_loses_a_drop_nor_refuses_an_unsubscribe(|cfg| {
        cfg.priority_admission = Some(PriorityAdmissionConfig {
            max_online_queue: 1,
            ..PriorityAdmissionConfig::default()
        });
    });
}

#[test]
fn under_priority_admission_resuming_subscribe_and_unsubscribe_complete_under_online_saturation() {
    let log = MemLog::new();
    let runtime = start(&log, |cfg| {
        cfg.intake_burst = 8;
        cfg.engine.max_waiting = 4;
        cfg.priority_admission =
            Some(PriorityAdmissionConfig::new(25, 8, 256, 256).with_strict_cap(true));
    });
    let mut port = runtime.edge(|| {}).unwrap();
    let mut seen = Seen::new();
    subscribe(&mut port, &mut seen, STAYS);
    let after: Position = match runtime.handle().command(ROOM, Command::Deposit(1)).wait() {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected initial deposit to be accepted, got {other:?}"),
    };

    // Hold MemLog, fill the engine, and stage a resuming subscribe (BackgroundCatchUp)
    // immediately followed by its unsubscribe (staged behind it per D596).
    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    filler(&mut port);
    port.subscribe_after(1, 1, ROOM, after).unwrap();
    port.unsubscribe(1, 1, ROOM).unwrap();
    port.flush();
    log.hold(false);

    let handle = runtime.handle();
    let deadline = Instant::now() + LONG;
    let mut req = 10_000u64;
    while seen.answers((1, 1)).len() < 2 {
        assert!(
            Instant::now() < deadline,
            "resuming subscribe/unsubscribe starved under online saturation: {:?}",
            seen.answers((1, 1))
        );
        // Keep the online lane continuously saturated (>= tick_budget queued).
        for _ in 0..16 {
            if port
                .query(
                    COMMANDS,
                    req,
                    Origin::key(FILLER),
                    None,
                    zr_testkit::ledger::Query::Balance,
                )
                .is_ok()
            {
                req += 1;
            } else {
                break;
            }
        }
        port.flush();
        while let Some(event) = port.poll() {
            if let EdgeEvent::Outcome {
                conn,
                request,
                outcome,
            } = event
            {
                seen.0.push((conn, request, outcome));
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    assert!(
        matches!(
            seen.answers((1, 1))[..],
            [Outcome::Subscribed { .. }, Outcome::Unsubscribed]
        ),
        "{:?}",
        seen.answers((1, 1))
    );
    assert_eq!(handle.stats_snapshot(0).unwrap().engine.subscriptions, 1);
    drop(port);
    runtime.shutdown();
}
