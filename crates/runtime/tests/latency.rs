//! Partition command latency histograms: exact counts, deterministic clock
//! percentiles, out-of-order answers, multi-partition merges, and replicated
//! group recording.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirLock, DirStorage, GroupConfig, Histogram, Inbound, Outcome, PeerLinks, Runtime,
    RuntimeError, Storage,
};
use zr_core::{IdemKey, Log, PartitionId, RefusalCode, RoutingSeed, SnapshotStore, StoreError};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};
use zr_testkit::{Ledger as LedgerApp, MemLog};

struct HeldLog(MemLog);

impl Storage for HeldLog {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
    ) -> Result<Option<zero_rs_runtime::RunBook>, StoreError> {
        Ok(None)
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

    fn lock(&mut self) -> Result<Option<DirLock>, RuntimeError> {
        Ok(None)
    }
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn counts_exact_answered_commands_and_excludes_queries_signals_timers_and_queue_refusals() {
    let clock = SimClock::new(1_000_000_000);
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .clock(Arc::new(clock.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();

    let mut answered = 0u64;
    // Accepted commands across both partitions.
    for i in 0..24u64 {
        let key = format!("acct-{i}");
        let out = handle.command(key, Command::Deposit(10)).wait();
        assert!(matches!(out, Outcome::Accepted { .. }), "{out:?}");
        answered += 1;
    }

    // Duplicate idempotent command: both original and duplicate are answered commands.
    let idem = IdemKey(9);
    assert!(matches!(
        handle
            .command_once("acct-0", idem, Command::Deposit(5))
            .wait(),
        Outcome::Accepted { .. }
    ));
    assert!(matches!(
        handle
            .command_once("acct-0", idem, Command::Deposit(5))
            .wait(),
        Outcome::Accepted { .. }
    ));
    answered += 2;

    // Application-rejected command (overdraft).
    let rejected = handle.command("acct-1", Command::Withdraw(999)).wait();
    assert!(matches!(rejected, Outcome::Rejected(_)), "{rejected:?}");
    answered += 1;

    // Schedule a timer command; the Remind command counts (1), the timer firing does NOT.
    assert!(matches!(
        handle
            .command(
                "acct-2",
                Command::Remind {
                    id: 1,
                    after: 5_000_000,
                    note: b"ping".to_vec(),
                },
            )
            .wait(),
        Outcome::Accepted { .. }
    ));
    answered += 1;
    clock.advance(10_000_000);
    wait_for("timer to fire", || {
        (0..2)
            .map(|p| handle.stats_snapshot(p).unwrap().engine.timers_fired)
            .sum::<u64>()
            == 1
    });

    // Queries and signals must not increment command latency counts.
    for i in 0..10u64 {
        let key = format!("acct-{i}");
        let q = handle.query(key.clone(), Query::Balance).wait();
        assert!(
            matches!(
                q,
                Outcome::Answer {
                    answer: Answer(_),
                    ..
                }
            ),
            "{q:?}"
        );
        let s = handle.signal(key, Bytes::new()).wait();
        assert!(matches!(s, Outcome::Signalled), "{s:?}");
    }

    let (stats, merged) = handle.stats_with_latency();
    assert_eq!(stats.len(), 2);
    let mut sum = 0u64;
    for (p, st) in stats.iter().enumerate() {
        assert_eq!(
            st.latency.count, st.engine.commands,
            "partition {p}: latency count must match answered commands"
        );
        let part_hist = handle.partition_latency(p as u32).unwrap();
        assert_eq!(part_hist.count(), st.latency.count);
        assert_eq!(
            runtime.partition_latency(p as u32).unwrap().count(),
            st.latency.count
        );
        sum += st.latency.count;
    }
    assert!(stats[0].latency.count > 0 && stats[1].latency.count > 0);
    assert_eq!(sum, answered);
    assert_eq!(merged.count(), answered);
    assert_eq!(handle.latency().count(), answered);
    assert_eq!(runtime.latency().count(), answered);
    assert!(handle.partition_latency(2).is_none());
    assert!(runtime.partition_latency(2).is_none());

    let health = runtime.health();
    assert!(health.is_ok());
    assert_eq!(health.command_latency, merged.summary());
    assert_eq!(handle.health().command_latency, merged.summary());

    drop(handle);
    runtime.shutdown();
}

#[test]
fn queue_full_refusals_do_not_increment_partition_latency_histogram() {
    let log = MemLog::new();
    let runtime = Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 4;
            cfg.engine.max_waiting = 2;
            cfg.edge_share = std::num::NonZeroUsize::new(4);
        })
        .start()
        .unwrap();
    let handle = runtime.handle();

    log.hold(true);
    let mut accepted_calls = Vec::new();
    // Fill engine waiting (2) and then wait until both are inside the engine.
    for _ in 0..2 {
        accepted_calls.push(handle.command("k", Command::Deposit(1)));
    }
    wait_for("engine waiting full", || {
        handle.stats_snapshot(0).unwrap().engine.waiting == 2
    });
    // Fill queue_capacity (4).
    for _ in 0..4 {
        accepted_calls.push(handle.command("k", Command::Deposit(1)));
    }
    wait_for("queue full", || {
        handle.stats_snapshot(0).unwrap().queued == 4
    });

    // Overflow attempts are refused before entering the partition.
    let mut refused = 0u64;
    for _ in 0..5 {
        match handle.command("k", Command::Deposit(1)).wait() {
            Outcome::Refused(r) if r.code == RefusalCode::Overloaded => refused += 1,
            other => panic!("expected queue-full Overloaded refusal, got {other:?}"),
        }
    }
    assert_eq!(refused, 5);
    assert_eq!(handle.partition_latency(0).unwrap().count(), 0);

    log.hold(false);
    for call in accepted_calls {
        assert!(matches!(
            call.wait(),
            Outcome::Accepted {
                reply: Balance(_),
                ..
            }
        ));
    }
    let st = handle.stats_snapshot(0).unwrap();
    assert_eq!(st.queue_refused, 5);
    assert_eq!(st.engine.commands, 6);
    assert_eq!(st.latency.count, 6);
    assert_eq!(handle.health().command_latency.count, 6);

    drop(handle);
    runtime.shutdown();
}

#[test]
fn deterministic_simclock_quantiles_max_zero_timestamp_and_out_of_order_answers() {
    // Wall base 0 exercises `SimClock::now() == 0` at first arrival.
    let clock = SimClock::new(0);
    let log = MemLog::new();
    let runtime = Runtime::builder(LedgerApp)
        .storage(HeldLog(log.clone()))
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            cfg.spin = 1;
            cfg.max_sleep = Duration::from_millis(1);
        })
        .start()
        .unwrap();
    let handle = runtime.handle();

    let mut expected = Histogram::new();
    let durations = [
        10_000u64, 20_000, 50_000, 100_000, 500_000, 2_000_000, 5_000_000,
    ];
    for (idx, &dur) in durations.iter().enumerate() {
        log.hold(true);
        let call = handle.command(format!("k{idx}"), Command::Deposit(1));
        let want = (idx + 1) as u64;
        wait_for("command waiting on held log", || {
            let s = handle.stats_snapshot(0).unwrap().engine;
            s.commands == want && s.waiting == 1
        });
        clock.advance(dur);
        log.hold(false);
        assert!(matches!(call.wait(), Outcome::Accepted { .. }));
        expected.record(dur);
    }

    // Seed an idempotent entry so we can answer a duplicate out of order
    // while a slow command waits on the held log.
    let idem = IdemKey(42);
    assert!(matches!(
        handle.command_once("dup", idem, Command::Deposit(7)).wait(),
        Outcome::Accepted { .. }
    ));
    expected.record(0);

    // Out-of-order: slow command arrives at T, duplicate arrives & finishes at T + 1 ms,
    // slow command finishes at T + 6 ms.
    log.hold(true);
    let slow = handle.command("slow", Command::Deposit(1));
    let want_slow = durations.len() as u64 + 2;
    wait_for("slow waiting on held log", || {
        let s = handle.stats_snapshot(0).unwrap().engine;
        s.commands == want_slow && s.waiting == 1
    });
    clock.advance(1_000_000);
    let fast = handle.command_once("dup", idem, Command::Deposit(7)).wait();
    assert!(matches!(fast, Outcome::Accepted { .. }), "{fast:?}");
    expected.record(0);

    clock.advance(5_000_000);
    log.hold(false);
    assert!(matches!(slow.wait(), Outcome::Accepted { .. }));
    expected.record(6_000_000);

    let got = handle.latency();
    assert_eq!(got.summary(), expected.summary());
    assert_eq!(got.count(), durations.len() as u64 + 3);
    assert_eq!(got.max(), 6_000_000);
    assert_eq!(runtime.health().command_latency, expected.summary());

    drop(handle);
    runtime.shutdown();
}

enum Slot {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
}

struct InMemNet {
    nodes: Mutex<Vec<Slot>>,
}

impl InMemNet {
    fn new(n: usize) -> Arc<Self> {
        Arc::new(Self {
            nodes: Mutex::new((0..n).map(|_| Slot::Waiting(VecDeque::new())).collect()),
        })
    }
}

struct NodeLink {
    me: u16,
    net: Arc<InMemNet>,
}

impl PeerLinks for NodeLink {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = self.net.nodes.lock().unwrap();
            let slot = &mut nodes[usize::from(self.me)];
            let Slot::Waiting(q) = std::mem::replace(slot, Slot::Running(inbound.clone())) else {
                return Err(io::Error::other("already started"));
            };
            q
        };
        for (version, msg) in waiting {
            inbound.deliver(version, msg);
        }
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        let inbound = {
            let mut nodes = self.net.nodes.lock().unwrap();
            match nodes.get_mut(usize::from(to)) {
                Some(Slot::Running(inbound)) => inbound.clone(),
                Some(Slot::Waiting(q)) => {
                    q.push_back((version, message));
                    return true;
                }
                None => return false,
            }
        };
        inbound.deliver(version, message);
        true
    }

    fn stop(&self) {
        let mut nodes = self.net.nodes.lock().unwrap();
        nodes[usize::from(self.me)] = Slot::Waiting(VecDeque::new());
    }
}

#[test]
fn replicated_group_records_command_latency_on_leader_and_follower_refusals() {
    let net = InMemNet::new(3);
    let seed = RoutingSeed::from_bytes([3; 16]);
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(11, me, 3, seed);
            cfg.new_group = true;
            cfg.tune = |r| {
                r.heartbeat = 20_000_000;
                r.election_timeout = 200_000_000;
                r.request_timeout = 50_000_000;
            };
            let sim_disk = SimDisk::new(u64::from(me), SimClock::new(0));
            sim_disk.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::new(sim_disk.dir("node")))
                .group(
                    cfg,
                    Arc::new(NodeLink {
                        me,
                        net: net.clone(),
                    }),
                )
                .start()
                .unwrap()
        })
        .collect();

    // Find the leader by trying node 0..3 until an accepted command succeeds.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut answered = [0u64; 3];
    let mut leader = None;
    while leader.is_none() {
        assert!(Instant::now() < deadline, "group did not elect a leader");
        for (i, node) in nodes.iter().enumerate() {
            let out = node.handle().command("acct", Command::Deposit(1)).wait();
            answered[i] += 1;
            if matches!(out, Outcome::Accepted { .. }) {
                leader = Some(i);
                break;
            }
        }
        if leader.is_none() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let leader = leader.unwrap();
    for _ in 0..4 {
        let out = nodes[leader]
            .handle()
            .command("acct", Command::Deposit(2))
            .wait();
        assert!(matches!(out, Outcome::Accepted { .. }), "{out:?}");
        answered[leader] += 1;
    }
    // Send one command to a follower so it answers with NotLeader.
    let follower = (leader + 1) % 3;
    let out = nodes[follower]
        .handle()
        .command("acct", Command::Deposit(1))
        .wait();
    assert!(matches!(out, Outcome::Refused(_)), "{out:?}");
    answered[follower] += 1;

    for (i, node) in nodes.iter().enumerate() {
        let h = node.health();
        assert_eq!(
            h.command_latency.count, answered[i],
            "replica {i} latency count must equal commands it answered"
        );
        assert_eq!(node.partition_latency(0).unwrap().count(), answered[i]);
    }
    assert!(nodes[leader].health().command_latency.max > 0);

    for node in nodes {
        node.shutdown();
    }
}
