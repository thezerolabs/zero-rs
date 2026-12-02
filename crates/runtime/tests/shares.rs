//! The share of a partition's queue that each source of requests may hold:
//! the embedding program's own calls, as one more source beside the edge
//! ports.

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
