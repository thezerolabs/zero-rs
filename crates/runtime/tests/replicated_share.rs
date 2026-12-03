//! The embedding program's share of the queue of a partition that runs as a
//! replica of a replication group: the replica takes its requests from the
//! queue as a partition of its own does, and gives their places back.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, Handle, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
};
use zr_core::RefusalCode;
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Command, Ledger};

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const LONG: Duration = Duration::from_secs(20);

/// How long the disk's writes take while it is held up: far beyond any
/// time its clock, which only the test moves, comes to on its own.
const HELD: u64 = 1 << 50;

/// Timers for a group that elects its primary quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

/// The links of a group of one, which has no one to talk to.
struct Alone;

impl PeerLinks for Alone {
    fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
        Ok(())
    }

    fn send(&self, _to: u16, _message: Bytes) -> bool {
        false
    }

    fn stop(&self) {}
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Holds up the disk's writes, or lets those it held finish and the next
/// take no time.
fn hold(disk: &SimDisk, held: bool) {
    let latency = if held { (HELD, HELD) } else { (0, 0) };
    disk.set_faults(Faults {
        latency,
        ..Faults::default()
    });
    if !held {
        disk.clock().advance(2 * HELD);
    }
}

/// Sends commands through `handle` until the queue holds exactly the share,
/// and returns those taken. Each refusal must be the share's, and the queue
/// never holds more than the share. Once the engine is full the partition
/// takes nothing more, so the queue comes to hold the whole share.
fn fill_share(handle: &Handle<Ledger>, share: usize) -> Vec<Call<Outcome<Ledger>>> {
    let mut calls = Vec::new();
    let deadline = Instant::now() + LONG;
    while handle.queued(0) < share {
        assert!(Instant::now() < deadline, "the queue never held the share");
        let call = handle.command("alice", Command::Deposit(1));
        if call.is_ready() {
            match call.wait() {
                Outcome::Refused(refusal) => {
                    assert_eq!(refusal.code, RefusalCode::Overloaded);
                    assert_eq!(
                        refusal.detail,
                        "the embedding program has its whole share of the partition's queue in use"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                other => panic!("the embedding program was answered {other:?}"),
            }
        } else {
            calls.push(call);
        }
        assert!(
            handle.queued(0) <= share,
            "{} of the embedding program's requests are in the queue, past its share of {share}",
            handle.queued(0)
        );
    }
    calls
}

#[test]
fn a_replicated_partition_holds_the_embedding_program_to_its_share_and_gives_places_back() {
    let disk = SimDisk::new(1, SimClock::new(0));
    hold(&disk, false);
    let mut group = GroupConfig::new(7, 0, 1);
    group.new_group = true;
    group.tune = quick;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|cfg| {
            cfg.request_queue = 64;
            cfg.engine.max_waiting = 4;
        })
        .storage(DirStorage::new(disk.dir("node")))
        .group(group, Arc::new(Alone))
        .start()
        .unwrap();
    let handle = runtime.handle();
    // The group has its primary once a deposit is accepted.
    wait_for("the group to take a deposit", || {
        matches!(
            handle
                .command("alice", Command::Deposit(1))
                .wait_timeout(LONG),
            Ok(Outcome::Accepted { .. })
        )
    });
    let port = runtime.edge(|| {}).unwrap();
    let share = port.share();
    assert_eq!(handle.share(), Some(share));

    // Twice: the places of the first round must have come back for the
    // second to fill the share again.
    for round in 0..2 {
        hold(&disk, true);
        let calls = fill_share(&handle, share);
        let refused = handle.share_refused(0);
        // One more is refused for the share, with the queue full to it.
        assert!(handle.command("alice", Command::Deposit(1)).is_ready());
        assert_eq!(handle.share_refused(0), refused + 1, "round {round}");
        assert_eq!(handle.queued(0), share, "round {round}");
        hold(&disk, false);
        for call in calls {
            let Ok(outcome) = call.wait_timeout(LONG) else {
                panic!("round {round}: a call was never answered");
            };
            assert!(
                matches!(outcome, Outcome::Accepted { .. }),
                "round {round}: a call was answered {outcome:?}"
            );
        }
        wait_for("the queue to drain", || handle.queued(0) == 0);
    }
    drop(port);
    runtime.shutdown();
}
