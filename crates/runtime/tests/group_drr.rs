//! Integration tests verifying that `RuntimeConfig::drr` and
//! `RuntimeConfig::priority_admission` govern partition intake on replication
//! group replicas (`GroupPart`) identically to single-node partitions (#284).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, DrrConfig, GroupConfig, Inbound, Origin, Outcome, PeerLinks,
    PriorityAdmissionConfig, ReplicaConfig, Runtime, RuntimeConfig,
};
use zr_core::{RefusalCode, RoutingSeed};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Command, Ledger};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([0x84; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(15);

fn tune_stable_primary(c: &mut ReplicaConfig) {
    c.heartbeat = 25 * MS;
    c.election_timeout = 2_000 * MS;
    c.request_timeout = 15 * MS;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

enum Node {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<Node>>,
    cut: Mutex<Vec<bool>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
        })
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: Arc::clone(self),
        })
    }

    fn cut(&self, node: usize, cut: bool) {
        lock(&self.cut)[node] = cut;
    }
}

struct NetLinks {
    me: u16,
    net: Arc<Net>,
}

impl PeerLinks for NetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let node = &mut nodes[usize::from(self.me)];
            let Node::Waiting(waiting) = std::mem::replace(node, Node::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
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
        {
            let cut = lock(&self.net.cut);
            if cut[usize::from(self.me)] || cut.get(usize::from(to)).is_none_or(|&c| c) {
                return false;
            }
        }
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(Node::Running(inbound)) => inbound.clone(),
                Some(Node::Waiting(waiting)) if waiting.len() < 4096 => {
                    waiting.push_back((version, message));
                    return true;
                }
                _ => return false,
            }
        };
        inbound.deliver(version, message);
        true
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = Node::Stopped;
    }
}

fn fast_disk(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn start_group_with(
    change: impl Fn(&mut RuntimeConfig),
) -> (Arc<Net>, Vec<Runtime<Ledger>>, usize) {
    let net = Net::new(3);
    let mut nodes = Vec::with_capacity(3);
    for me in 0..3u16 {
        let disk = fast_disk(28400 + u64::from(me));
        let mut gcfg = GroupConfig::new(284, me, 3, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.tune = tune_stable_primary;
        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .configure(&change)
            .storage(DirStorage::new(disk.dir("node")))
            .group(gcfg, net.links(me))
            .start()
            .unwrap();
        let health = rt.health();
        assert!(health.is_ok(), "unexpected startup health: {health:?}");
        assert!(
            health.refused.is_empty(),
            "drr / priority_admission must be honored, not noted as refused: {:?}",
            health.refused
        );
        nodes.push(rt);
    }

    // Discover the active primary via a warmup write.
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0usize;
    let primary = loop {
        assert!(Instant::now() < deadline, "timed out finding group primary");
        let out = nodes[at]
            .handle()
            .command("warmup", Command::Deposit(1))
            .wait();
        match out {
            Outcome::Accepted { .. } => break at,
            Outcome::Refused(refusal) if refusal.code == RefusalCode::NotLeader => {
                if let Some(leader) = refusal.leader {
                    at = usize::from(leader);
                } else {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            Outcome::Refused(refusal)
                if matches!(
                    refusal.code,
                    RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown
                ) =>
            {
                at = (at + 1) % nodes.len();
                std::thread::sleep(Duration::from_millis(2));
            }
            other => panic!("unexpected warmup outcome: {other:?}"),
        }
    };
    (net, nodes, primary)
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn accepted_lsn(call: Call<Outcome<Ledger>>) -> u64 {
    match call.wait() {
        Outcome::Accepted { position, .. } => position.lsn.0,
        other => panic!("expected Accepted outcome, got {other:?}"),
    }
}

#[test]
fn replication_group_enforces_per_namespace_drr_fairness_and_namespace_cap() {
    let (net, nodes, primary) = start_group_with(|cfg| {
        cfg.request_queue = 256;
        cfg.intake_burst = 1;
        cfg.engine.max_waiting = 2;
        cfg.drr = Some(DrrConfig {
            default_quantum: 1,
            max_namespaces: 32,
            per_namespace_cap: 16,
        });
    });
    let h = nodes[primary].handle();
    let backups: Vec<usize> = (0..3).filter(|&n| n != primary).collect();

    // Pause replication acknowledgements briefly so the primary's 2 `max_waiting` slots fill,
    // causing subsequent arrivals to stage inside `GroupPart`'s `PartitionDrr`.
    for &b in &backups {
        net.cut(b, true);
    }
    let blocker_1 = h.command("blocker-1", Command::Deposit(1));
    let blocker_2 = h.command("blocker-2", Command::Deposit(1));
    wait_for("primary engine to fill max_waiting=2", || {
        h.stats_snapshot(0)
            .is_some_and(|s| s.engine.waiting >= 2 && s.queued == 0)
    });

    // Flood 20 commands for `tenant-flood` (4 over `per_namespace_cap = 16`), followed by
    // 4 commands for `tenant-quiet`.
    let mut flood_calls = Vec::with_capacity(20);
    for i in 0..20u64 {
        flood_calls.push(h.command_from(
            Origin::new(format!("flood-{i:02}"), "", "tenant-flood"),
            None,
            Command::Deposit(1),
        ));
    }
    let mut quiet_calls = Vec::with_capacity(4);
    for i in 0..4u64 {
        quiet_calls.push(h.command_from(
            Origin::new(format!("quiet-{i:02}"), "", "tenant-quiet"),
            None,
            Command::Deposit(1),
        ));
    }

    // Give `GroupPart` a moment to pull all 24 requests from `rx` into `PartitionDrr`.
    wait_for("GroupPart to drain rx into PartitionDrr", || {
        h.stats_snapshot(0).is_some_and(|s| s.queued == 0)
    });
    for &b in &backups {
        net.cut(b, false);
    }

    let _ = accepted_lsn(blocker_1);
    let _ = accepted_lsn(blocker_2);

    let mut flood_lsns = Vec::new();
    let mut flood_overloaded = 0usize;
    for call in flood_calls {
        match call.wait() {
            Outcome::Accepted { position, .. } => flood_lsns.push(position.lsn.0),
            Outcome::Refused(refusal) if refusal.code == RefusalCode::Overloaded => {
                flood_overloaded += 1;
            }
            other => panic!("unexpected flood outcome: {other:?}"),
        }
    }
    assert_eq!(
        flood_overloaded, 4,
        "per_namespace_cap=16 must shed the 4 excess tenant-flood commands with Overloaded"
    );
    assert_eq!(flood_lsns.len(), 16);

    let quiet_lsns: Vec<u64> = quiet_calls.into_iter().map(accepted_lsn).collect();
    assert_eq!(quiet_lsns.len(), 4);

    // Without DRR (FIFO), `quiet_lsns[0]` would commit strictly AFTER all 16 `flood_lsns`.
    // With DRR (quantum = 1), `tenant-quiet` interleaves round-robin with `tenant-flood`.
    assert!(
        quiet_lsns[0] <= flood_lsns[2],
        "first quiet command must interleave near head of flood (quiet={quiet_lsns:?}, flood={flood_lsns:?})"
    );
    assert!(
        *quiet_lsns.last().unwrap() < flood_lsns[10],
        "all 4 quiet commands must commit well ahead of flood tail (quiet={quiet_lsns:?}, flood={flood_lsns:?})"
    );

    for rt in nodes {
        rt.shutdown();
    }
}

#[test]
fn replication_group_enforces_priority_admission_background_cap() {
    let (net, nodes, primary) = start_group_with(|cfg| {
        cfg.request_queue = 256;
        cfg.intake_burst = 4;
        cfg.engine.max_waiting = 2;
        cfg.priority_admission =
            Some(PriorityAdmissionConfig::new(25, 4, 64, 64).with_strict_cap(true));
    });
    let h = nodes[primary].handle();
    let backups: Vec<usize> = (0..3).filter(|&n| n != primary).collect();

    for &b in &backups {
        net.cut(b, true);
    }
    let blocker_1 = h.command("pa-blocker-1", Command::Deposit(1));
    let blocker_2 = h.command("pa-blocker-2", Command::Deposit(1));
    wait_for("primary engine to fill max_waiting=2", || {
        h.stats_snapshot(0)
            .is_some_and(|s| s.engine.waiting >= 2 && s.queued == 0)
    });

    // Enqueue 18 `bg:` background catch-up writes first, then 9 live online writes.
    let mut bg_calls = Vec::with_capacity(18);
    for i in 0..18u64 {
        bg_calls.push(h.command_from(
            Origin::new(format!("bg-key-{i:02}"), "", "bg:backfill"),
            None,
            Command::Deposit(1),
        ));
    }
    let mut online_calls = Vec::with_capacity(9);
    for i in 0..9u64 {
        online_calls.push(h.command_from(
            Origin::new(format!("online-key-{i:02}"), "", "online-tenant"),
            None,
            Command::Deposit(1),
        ));
    }

    wait_for(
        "GroupPart to drain rx into PriorityAdmissionController",
        || h.stats_snapshot(0).is_some_and(|s| s.queued == 0),
    );
    for &b in &backups {
        net.cut(b, false);
    }

    let _ = accepted_lsn(blocker_1);
    let _ = accepted_lsn(blocker_2);
    let bg_lsns: Vec<u64> = bg_calls.into_iter().map(accepted_lsn).collect();
    let online_lsns: Vec<u64> = online_calls.into_iter().map(accepted_lsn).collect();

    // Under FIFO arrival order, `online_lsns[0]` would be > `bg_lsns[17]`.
    // Under `PriorityAdmissionConfig(25%, tick_budget=4)` (<= 1 bg per 3 online per tick),
    // all 9 online commands commit ahead of the majority of the 18 queued background commands.
    assert!(
        online_lsns[0] < bg_lsns[2],
        "first online command must jump ahead of queued bg burst (online={online_lsns:?}, bg={bg_lsns:?})"
    );
    assert!(
        *online_lsns.last().unwrap() < bg_lsns[8],
        "all 9 online commands must commit before background tail under 25% bg ceiling (online={online_lsns:?}, bg={bg_lsns:?})"
    );

    for rt in nodes {
        rt.shutdown();
    }
}
