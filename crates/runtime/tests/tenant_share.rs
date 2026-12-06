//! The part of an edge port's share of a partition's queue that one tenant
//! may hold, so that one tenant on an edge cannot keep the others out.

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use zero_rs_runtime::{EdgeEvent, EdgePort, Origin, Outcome, Runtime, RuntimeError, Storage};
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

/// A request of `tenant` for the key `key`.
fn of(tenant: &str, key: &str) -> Origin {
    Origin {
        key: key.into(),
        tenant: tenant.into(),
        ..Origin::default()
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

/// With the log held up, sends four commands that name no tenant through
/// `port`, each seen taken by the engine before the next is sent, so that
/// the partition then takes nothing more and the rest stay in its queue.
fn fill_the_engine(runtime: &Runtime<Ledger>, port: &mut EdgePort<Ledger>) {
    let handle = runtime.handle();
    for waiting in 1..=4 {
        port.command(
            9,
            waiting as u64,
            Origin::key("alice"),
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
fn one_tenant_on_an_edge_leaves_another_tenant_half_of_the_rest_of_the_edges_share() {
    let log = MemLog::new();
    let runtime = start(&log);
    let mut port = runtime.edge(|| {}).unwrap();
    let share = port.share();
    assert_eq!((share, port.tenant_share()), (28, Some(14)));

    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    // One tenant sends to the partition until it is turned away, and then
    // another.
    let (sent, refusal) = flood(&mut port, 1, "a");
    let (other, _) = flood(&mut port, 2, "b");
    port.flush();
    let counted = (port.tenant_refused(), port.share_refused());
    log.hold(false);

    let part = share / 2;
    assert_eq!(sent, part, "a tenant alone may have half the edge's share");
    assert_eq!(
        other,
        (share - sent) / 2,
        "another tenant may have half of what the first leaves"
    );
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(
        refusal.retry_after_ms,
        runtime.config().engine.retry_after_ms
    );
    assert_eq!(
        refusal.detail,
        "the tenant has its whole part of this edge's share of the partition's queue in use"
    );
    assert_eq!(
        counted,
        (2, 0),
        "refused for their tenant, not at the share"
    );

    // With the disk going on again every command that entered is accepted,
    // and once the partition has taken them the tenant may send again.
    accepted_at(&mut port, 4 + sent + other);
    for request in 0..part as u64 {
        port.command(
            1,
            100 + request,
            of("a", "alice"),
            None,
            Command::Deposit(1),
        )
        .unwrap();
    }
    accepted_at(&mut port, part);
    drop(port);
    runtime.shutdown();
}

/// Sends commands of `tenant` for the key `alice` on connection `conn`
/// through `port` until one is refused, and returns how many were taken and
/// the refusal.
fn flood(port: &mut EdgePort<Ledger>, conn: u64, tenant: &str) -> (usize, Refusal) {
    let mut sent = 0;
    loop {
        assert!(sent <= 64, "tenant {tenant} was never turned away");
        match port.command(
            conn,
            sent as u64 + 1,
            of(tenant, "alice"),
            None,
            Command::Deposit(1),
        ) {
            Ok(()) => sent += 1,
            Err(refusal) => return (sent, refusal),
        }
    }
}

#[test]
fn two_tenants_that_flood_a_partition_leave_a_third_tenant_room() {
    let log = MemLog::new();
    let runtime = start(&log);
    let mut port = runtime.edge(|| {}).unwrap();
    assert_eq!(port.share(), 28);

    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    let (a, _) = flood(&mut port, 1, "a");
    let (b, _) = flood(&mut port, 2, "b");
    let third = port.command(3, 1, of("c", "alice"), None, Command::Deposit(1));
    port.flush();
    log.hold(false);

    assert!(
        third.is_ok(),
        "two tenants kept a third out (they sent {a} and {b} of the edge's 28): {:?}",
        third.err()
    );
    accepted_at(&mut port, 4 + a + b + 1);
    drop(port);
    runtime.shutdown();
}

#[test]
fn while_a_partition_takes_nothing_each_tenant_that_comes_finds_half_of_what_is_left() {
    let log = MemLog::new();
    let runtime = Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 64;
            cfg.engine.max_waiting = 4;
            cfg.edge_share = NonZeroUsize::new(16);
        })
        .start()
        .unwrap();
    let mut port = runtime.edge(|| {}).unwrap();
    assert_eq!(port.share(), 16);

    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    // Each tenant that comes while the partition takes nothing may hold
    // half of what the others leave, less one: 8 of 16, 4 of the 8 left, 2
    // of 4, 1 of 2, and with 1 place left none.
    let mut sent = Vec::new();
    for (conn, tenant) in ["a", "b", "c", "d"].into_iter().enumerate() {
        sent.push(flood(&mut port, conn as u64 + 1, tenant).0);
    }
    let (none, refusal) = flood(&mut port, 5, "e");
    port.flush();
    let counted = (port.tenant_refused(), port.share_refused());
    log.hold(false);

    assert_eq!(sent, [8, 4, 2, 1], "what each tenant could send");
    assert_eq!(none, 0, "a fifth tenant with one place left");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(
        refusal.retry_after_ms,
        runtime.config().engine.retry_after_ms
    );
    assert_eq!(
        refusal.detail,
        "the tenant has its whole part of this edge's share of the partition's queue in use"
    );
    assert_eq!(counted, (5, 0), "each refused for its tenant");

    // Once the partition has taken them, the fifth tenant is let in.
    accepted_at(&mut port, 4 + 15);
    port.command(5, 100, of("e", "alice"), None, Command::Deposit(1))
        .unwrap();
    accepted_at(&mut port, 1);
    drop(port);
    runtime.shutdown();
}

#[test]
fn requests_that_name_no_tenant_are_held_as_a_tenant_is_once_the_edge_carries_tenants() {
    let log = MemLog::new();
    let runtime = start(&log);
    let mut port = runtime.edge(|| {}).unwrap();

    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    port.command(1, 1, of("a", "alice"), None, Command::Deposit(1))
        .unwrap();
    let (none, refusal) = flood(&mut port, 2, "");
    let other = port.command(3, 1, of("b", "alice"), None, Command::Deposit(1));
    port.flush();
    let counted = (port.tenant_refused(), port.share_refused());
    log.hold(false);

    assert!(
        other.is_ok(),
        "requests that name no tenant kept a tenant out ({none} of them entered): {:?}",
        other.err()
    );
    assert_eq!(
        none, 13,
        "requests that name no tenant hold at most half of what the others leave"
    );
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(
        refusal.detail,
        "the requests that name no tenant have their whole part of this edge's share of the partition's queue in use"
    );
    assert_eq!(counted, (1, 0), "refused as a tenant is, not at the share");
    accepted_at(&mut port, 4 + 1 + none + 1);
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_tenant_whose_drops_wait_at_the_edge_keeps_no_other_tenant_out() {
    let log = MemLog::new();
    let runtime = start(&log);
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();
    assert_eq!(port.share(), 28);

    // A tenant subscribes to a key the commands do not write, each
    // subscription seen made before the next is asked for.
    let subscriptions = 20;
    for request in 1..=subscriptions {
        port.subscribe_for(1, request, "a", "bob", None).unwrap();
        wait_for("the subscription", || match port.poll() {
            Some(EdgeEvent::Outcome {
                outcome: Outcome::Subscribed { .. },
                ..
            }) => true,
            Some(_) => panic!("the subscription was answered with something else"),
            None => false,
        });
    }

    // While the partition takes nothing, the tenant fills what it may hold
    // with commands, and its connection closes: its subscriptions are
    // dropped.
    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    let (sent, _) = flood(&mut port, 2, "a");
    for request in 1..=subscriptions {
        port.drop_subscription(1, request, "bob");
    }
    let other = port.command(3, 1, of("b", "alice"), None, Command::Deposit(1));
    port.flush();
    log.hold(false);

    assert!(
        other.is_ok(),
        "a tenant's drops kept another tenant out ({sent} commands sent, {} drops waiting at the edge): {:?}",
        port.undropped(),
        other.err()
    );

    // Every command is answered, and every drop goes in the end.
    let mut accepted = 0;
    wait_for("the answers and the drops", || {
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
        accepted == 4 + sent + 1 && port.undropped() == 0
    });
    wait_for("the subscriptions to end", || {
        handle.stats_snapshot(0).unwrap().engine.subscriptions == 0
    });
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_tenants_part_set_at_the_share_leaves_the_share_alone_to_bound_it() {
    let log = MemLog::new();
    let runtime = Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 64;
            cfg.engine.max_waiting = 4;
            cfg.tenant_share = NonZeroUsize::new(28);
        })
        .start()
        .unwrap();
    let mut port = runtime.edge(|| {}).unwrap();
    assert_eq!((port.share(), port.tenant_share()), (28, None));

    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    let mut sent = 0;
    let refusal = loop {
        assert!(sent <= 28, "the tenant was never turned away");
        match port.command(
            1,
            sent as u64 + 1,
            of("a", "alice"),
            None,
            Command::Deposit(1),
        ) {
            Ok(()) => sent += 1,
            Err(refusal) => break refusal,
        }
    };
    port.flush();
    let counted = (port.tenant_refused(), port.share_refused());
    log.hold(false);

    assert_eq!(sent, 28, "the tenant has the edge's whole share");
    assert_eq!(
        refusal.detail,
        "this edge has its whole share of the partition's queue in use"
    );
    assert_eq!(counted, (0, 1));
    accepted_at(&mut port, 4 + sent);
    drop(port);
    runtime.shutdown();
}
