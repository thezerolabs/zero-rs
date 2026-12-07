//! The embedding program's share of the queue of a partition that runs as a
//! replica of a replication group: the replica takes its requests from the
//! queue as a partition of its own does, and gives their places back.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, Handle, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    RefusalCode, SnapshotCtx, Timer,
};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Command, Ledger};

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const LONG: Duration = Duration::from_secs(20);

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

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, _to: u16, _version: u16, _message: Bytes) -> bool {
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

/// Stops a decision while it is set, until it is let go: the partition's
/// thread, which decides what it takes from its queue, then takes nothing
/// more. A replica of a group writes its log with calls that a disk's
/// latency does not hold up, so the partition is held here instead.
#[derive(Default)]
struct Hold {
    held: Mutex<bool>,
    changed: Condvar,
    /// How many decisions have stopped at it.
    stopped: AtomicUsize,
}

impl Hold {
    fn set(&self, held: bool) {
        *self.held.lock().unwrap() = held;
        self.changed.notify_all();
    }

    fn wait(&self) {
        let mut held = self.held.lock().unwrap();
        if !*held {
            return;
        }
        self.stopped.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + LONG;
        while *held && Instant::now() < deadline {
            held = self.changed.wait_timeout(held, LONG).unwrap().0;
        }
    }
}

/// Lets the hold go when dropped, before the runtime is: a test that fails
/// while the partition is held then fails at once, instead of waiting at the
/// hold for each decision left.
struct LetGo(Arc<Hold>);

impl Drop for LetGo {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// The ledger, whose decisions wait at the hold while it is set.
struct Held {
    ledger: Ledger,
    hold: Arc<Hold>,
}

impl App for Held {
    type Command = <Ledger as App>::Command;
    type Query = <Ledger as App>::Query;
    type Fact = <Ledger as App>::Fact;
    type Reply = <Ledger as App>::Reply;
    type Answer = <Ledger as App>::Answer;
    type Rejection = <Ledger as App>::Rejection;
    type State = <Ledger as App>::State;

    fn init(&self, partition: PartitionId) -> Self::State {
        self.ledger.init(partition)
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        self.hold.wait();
        self.ledger.decide(state, command, ctx, facts)
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        self.ledger.apply(state, fact, ctx);
    }

    fn query(&self, state: &Self::State, query: &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer {
        self.ledger.query(state, query, ctx)
    }

    fn publish(&self, key: &[u8], fact: &Self::Fact, out: &mut zr_core::Publish<'_>) {
        self.ledger.publish(key, fact, out);
    }

    fn on_timer(&self, state: &Self::State, timer: &Timer) -> Option<Self::Command> {
        self.ledger.on_timer(state, timer)
    }

    fn encode_fact(&self, fact: &Self::Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.ledger.encode_fact(fact, ctx, out);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        self.ledger.decode_fact(bytes, ctx)
    }

    fn encode_reply(&self, reply: &Self::Reply, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.ledger.encode_reply(reply, ctx, out);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        self.ledger.decode_reply(bytes, ctx)
    }

    fn snapshot(&self, state: &Self::State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        self.ledger.snapshot(state, ctx, out)
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        self.ledger.restore(bytes, ctx)
    }
}

/// A command of the embedding program's, offered to the held partition.
fn deposit(handle: &Handle<Held>) -> Call<Outcome<Held>> {
    handle.command("alice", Command::Deposit(1))
}

#[test]
fn a_replicated_partition_holds_the_embedding_program_to_its_share_and_gives_places_back() {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let mut group = GroupConfig::new(7, 0, 1, GROUP_SEED);
    group.new_group = true;
    group.tune = quick;
    let hold = Arc::new(Hold::default());
    let app = Held {
        ledger: Ledger,
        hold: hold.clone(),
    };
    let runtime = Runtime::builder(app)
        .partitions(1)
        .configure(|cfg| cfg.request_queue = 64)
        .storage(DirStorage::new(disk.dir("node")))
        .group(group, Arc::new(Alone))
        .start()
        .unwrap();
    let _let_go = LetGo(hold.clone());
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
        // The partition takes one deposit and stops in its decision. That
        // deposit keeps its place in the share until the partition's turn
        // is over, so the queue takes the rest of the share.
        hold.set(true);
        let mut calls = vec![deposit(&handle)];
        wait_for("the partition to stop at the hold", || {
            hold.stopped.load(Ordering::SeqCst) == round + 1
        });
        for sent in 1..share {
            let call = deposit(&handle);
            assert!(
                !call.is_ready(),
                "round {round}: deposit {sent} of the share was answered at once"
            );
            calls.push(call);
        }
        assert_eq!(handle.queued(0), share - 1, "round {round}");
        // One more is refused for the share, and the queue holds no more.
        let refused = handle.share_refused();
        let past = deposit(&handle);
        assert!(
            past.is_ready(),
            "round {round}: the deposit past the share waits"
        );
        match past.wait() {
            Outcome::Refused(refusal) => {
                assert_eq!(refusal.code, RefusalCode::Overloaded);
                assert_eq!(
                    refusal.detail,
                    "the embedding program has its whole share of the partition's queue in use"
                );
            }
            other => panic!("round {round}: the deposit past the share was answered {other:?}"),
        }
        assert_eq!(handle.share_refused(), refused + 1, "round {round}");
        assert_eq!(handle.queued(0), share - 1, "round {round}");
        hold.set(false);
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
