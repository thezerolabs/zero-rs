//! The part of an edge port's share of a partition's queue that one tenant
//! may hold, so that one tenant on an edge cannot keep the others out.

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use zero_rs_runtime::{EdgeEvent, EdgePort, Origin, Outcome, Runtime, RuntimeError, Storage};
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
fn one_tenant_on_an_edge_leaves_another_tenant_its_part_of_the_edges_share() {
    let log = MemLog::new();
    let runtime = start(&log);
    let mut port = runtime.edge(|| {}).unwrap();
    let share = port.share();
    assert_eq!(share, 28);

    log.hold(true);
    fill_the_engine(&runtime, &mut port);
    // One tenant sends to the partition until it is turned away.
    let mut sent = 0;
    let refusal = loop {
        assert!(sent <= share, "the tenant was never turned away");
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
    // Another tenant's commands for the same partition, as many as half the
    // edge's share, all enter.
    let part = share / 2;
    let refused: Vec<_> = (1..=part as u64)
        .filter_map(|request| {
            port.command(2, request, of("b", "alice"), None, Command::Deposit(1))
                .err()
        })
        .collect();
    port.flush();
    let counted = (port.tenant_refused(), port.share_refused());
    log.hold(false);

    assert!(
        refused.is_empty(),
        "one tenant kept another out of the edge's share ({} of the second tenant's {part} commands were refused, after the first sent {sent}): {:?}",
        refused.len(),
        refused.first()
    );
    assert_eq!(sent, part, "a tenant may have half the edge's share");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(
        refusal.retry_after_ms,
        runtime.config().engine.retry_after_ms
    );
    assert_eq!(
        refusal.detail,
        "the tenant has its whole part of this edge's share of the partition's queue in use"
    );
    assert_eq!(counted, (1, 0), "refused for its tenant, not at the share");

    // With the disk going on again every command that entered is accepted,
    // and once the partition has taken them the tenant may send again.
    accepted_at(&mut port, 4 + sent + part);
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
