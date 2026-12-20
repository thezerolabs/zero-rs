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

struct HeldMemLog {
    inner: zr_testkit::MemLog,
    max_batch: Arc<std::sync::atomic::AtomicUsize>,
}

impl zr_core::Log for HeldMemLog {
    fn last(&self) -> zr_core::Lsn {
        self.inner.last()
    }

    fn first(&self) -> zr_core::Lsn {
        self.inner.first()
    }

    fn max_batch(&self) -> usize {
        self.inner.max_batch()
    }

    fn begin_append(&mut self, batch: &zr_core::Records) -> Result<(), zr_core::LogError> {
        self.max_batch
            .fetch_max(batch.len(), std::sync::atomic::Ordering::Relaxed);
        self.inner.begin_append(batch)
    }

    fn poll_append(&mut self) -> Option<Result<zr_core::Lsn, zr_core::LogError>> {
        self.inner.poll_append()
    }

    fn replay(
        &mut self,
        from: zr_core::Lsn,
        visit: &mut dyn FnMut(zr_core::Lsn, &[u8]) -> Result<(), zr_core::LogError>,
    ) -> Result<(), zr_core::LogError> {
        self.inner.replay(from, visit)
    }

    fn release_before(&mut self, lsn: zr_core::Lsn) -> Result<(), zr_core::LogError> {
        self.inner.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn zr_core::LogReader>, zr_core::LogError> {
        self.inner.reader()
    }
}

struct HeldMemStorage {
    log: zr_testkit::MemLog,
    max_batch: Arc<std::sync::atomic::AtomicUsize>,
}

impl zero_rs_runtime::Storage for HeldMemStorage {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), zr_core::StoreError> {
        Ok(())
    }

    fn log(
        &mut self,
        _partition: zr_core::PartitionId,
    ) -> Result<Box<dyn zr_core::Log>, zero_rs_runtime::RuntimeError> {
        Ok(Box::new(HeldMemLog {
            inner: self.log.reopen(),
            max_batch: Arc::clone(&self.max_batch),
        }))
    }

    fn snapshots(
        &mut self,
        _partition: zr_core::PartitionId,
    ) -> Result<Option<Box<dyn zr_core::SnapshotStore>>, zero_rs_runtime::RuntimeError> {
        Ok(None)
    }

    fn lock(&mut self) -> Result<Option<zero_rs_runtime::DirLock>, zero_rs_runtime::RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
    ) -> Result<Option<zero_rs_runtime::RunBook>, zr_core::StoreError> {
        Ok(None)
    }
}

#[derive(Clone)]
struct GateLedger {
    entered: Arc<std::sync::atomic::AtomicBool>,
    release: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl GateLedger {
    fn new() -> Self {
        Self {
            entered: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            release: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
        }
    }

    fn wait_entered(&self) {
        wait_for("first command to enter decide", || {
            self.entered.load(std::sync::atomic::Ordering::Acquire)
        });
    }

    fn release_all(&self) {
        let (mu, cv) = &*self.release;
        *lock(mu) = true;
        cv.notify_all();
    }
}

impl zr_core::App for GateLedger {
    type Command = Command;
    type Query = zr_testkit::ledger::Query;
    type Fact = zr_testkit::ledger::Fact;
    type Reply = zr_testkit::ledger::Balance;
    type Answer = zr_testkit::ledger::Answer;
    type Rejection = zr_testkit::ledger::Rejection;
    type State = <Ledger as zr_core::App>::State;

    fn init(&self, partition: zr_core::PartitionId) -> Self::State {
        Ledger.init(partition)
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &zr_core::DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        if ctx.key == b"gate" {
            self.entered
                .store(true, std::sync::atomic::Ordering::Release);
            let (mu, cv) = &*self.release;
            let mut open = lock(mu);
            while !*open {
                open = cv.wait(open).unwrap_or_else(|p| p.into_inner());
            }
        }
        Ledger.decide(state, command, ctx, facts)
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut zr_core::ApplyCtx<'_>) {
        Ledger.apply(state, fact, ctx);
    }

    fn query(
        &self,
        state: &Self::State,
        query: &Self::Query,
        ctx: &zr_core::QueryCtx<'_>,
    ) -> Self::Answer {
        Ledger.query(state, query, ctx)
    }

    fn encode_fact(&self, fact: &Self::Fact, ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
        Ledger.encode_fact(fact, ctx, out);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &zr_core::CodecCtx<'_>,
    ) -> Result<zr_core::DecodeOutcome<Self::Fact>, zr_core::CodecError> {
        Ledger.decode_fact(bytes, ctx)
    }

    fn encode_reply(&self, reply: &Self::Reply, ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
        Ledger.encode_reply(reply, ctx, out);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &zr_core::CodecCtx<'_>,
    ) -> Result<zr_core::DecodeOutcome<Self::Reply>, zr_core::CodecError> {
        Ledger.decode_reply(bytes, ctx)
    }
}

fn single_tenant_burst_sees_zero_overloaded(change: impl FnOnce(&mut RuntimeConfig)) {
    let log = zr_testkit::MemLog::new();
    let max_batch = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(HeldMemStorage {
            log: log.clone(),
            max_batch,
        })
        .configure(change)
        .start()
        .unwrap();
    let h = rt.handle();

    log.hold(true);
    let mut calls = Vec::with_capacity(2_000);
    for i in 0..2_000u64 {
        calls.push(h.command_from(
            Origin::new(format!("burst-{i:04}"), "", "solo-tenant"),
            None,
            Command::Deposit(1),
        ));
    }
    wait_for("partition to drain 2,000-command burst from rx", || {
        h.stats_snapshot(0).is_some_and(|s| s.queued == 0)
    });
    log.hold(false);

    let mut overloaded = 0usize;
    let mut accepted = 0usize;
    for call in calls {
        match call.wait() {
            Outcome::Accepted { .. } => accepted += 1,
            Outcome::Refused(refusal) if refusal.code == RefusalCode::Overloaded => {
                overloaded += 1;
            }
            other => panic!("unexpected burst outcome: {other:?}"),
        }
    }
    assert_eq!(overloaded, 0, "expected 0 Overloaded refusals");
    assert_eq!(accepted, 2_000);

    drop(h);
    rt.shutdown();
}

#[test]
fn single_tenant_2000_burst_under_default_drr_sees_zero_overloaded() {
    single_tenant_burst_sees_zero_overloaded(|cfg| {
        cfg.drr = Some(DrrConfig::default());
    });
}

#[test]
fn single_tenant_2000_burst_under_default_priority_admission_sees_zero_overloaded() {
    single_tenant_burst_sees_zero_overloaded(|cfg| {
        cfg.priority_admission = Some(PriorityAdmissionConfig::default());
    });
}

#[test]
fn default_priority_admission_isolates_quiet_tenant_from_flood() {
    const REQ_QUEUE: usize = 512;
    const FLOOD_EXTRA: usize = 128;
    let log = zr_testkit::MemLog::new();
    let max_batch = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(HeldMemStorage {
            log: log.clone(),
            max_batch,
        })
        .configure(|cfg| {
            cfg.request_queue = REQ_QUEUE;
            cfg.intake_burst = 4;
            cfg.engine.max_waiting = 2;
            cfg.priority_admission = Some(PriorityAdmissionConfig::default());
        })
        .start()
        .unwrap();
    let h = rt.handle();

    log.hold(true);
    let b1 = h.command("pa-iso-b1", Command::Deposit(1));
    let b2 = h.command("pa-iso-b2", Command::Deposit(1));
    wait_for("engine to fill max_waiting=2", || {
        h.stats_snapshot(0)
            .is_some_and(|s| s.engine.waiting >= 2 && s.queued == 0)
    });

    let mut flood_calls = Vec::with_capacity(REQ_QUEUE + FLOOD_EXTRA);
    let mut seq = 0u64;
    for batch_len in [256usize, 256, FLOOD_EXTRA] {
        for _ in 0..batch_len {
            flood_calls.push(h.command_from(
                Origin::new(format!("flood-{seq:04}"), "", "tenant-flood"),
                None,
                Command::Deposit(1),
            ));
            seq += 1;
        }
        wait_for("priority_admission to drain flood batch from rx", || {
            h.stats_snapshot(0).is_some_and(|s| s.queued == 0)
        });
    }

    let mut quiet_calls = Vec::with_capacity(16);
    for i in 0..16u64 {
        quiet_calls.push(h.command_from(
            Origin::new(format!("quiet-{i:02}"), "", "tenant-quiet"),
            None,
            Command::Deposit(1),
        ));
    }
    wait_for("priority_admission to stage quiet tenant batch", || {
        h.stats_snapshot(0).is_some_and(|s| s.queued == 0)
    });
    log.hold(false);

    let _ = accepted_lsn(b1);
    let _ = accepted_lsn(b2);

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
    assert_eq!(flood_overloaded, FLOOD_EXTRA);
    assert_eq!(flood_lsns.len(), REQ_QUEUE);

    let mut quiet_lsns = Vec::new();
    let mut quiet_overloaded = 0usize;
    for call in quiet_calls {
        match call.wait() {
            Outcome::Accepted { position, .. } => quiet_lsns.push(position.lsn.0),
            Outcome::Refused(refusal) if refusal.code == RefusalCode::Overloaded => {
                quiet_overloaded += 1;
            }
            other => panic!("unexpected quiet outcome: {other:?}"),
        }
    }
    assert_eq!(quiet_overloaded, 0);
    assert_eq!(quiet_lsns.len(), 16);
    assert!(
        quiet_lsns[0] < flood_lsns[16],
        "quiet tenant must interleave ahead of flood tail (quiet={:?}, flood_head={:?})",
        &quiet_lsns[..4],
        &flood_lsns[..16]
    );

    drop(h);
    rt.shutdown();
}

#[test]
fn default_priority_admission_drains_full_intake_burst_per_turn() {
    const BURST: usize = 512;
    let log = zr_testkit::MemLog::new();
    let max_batch = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gate = GateLedger::new();
    let rt = Runtime::builder(gate.clone())
        .partitions(1)
        .storage(HeldMemStorage {
            log: log.clone(),
            max_batch: Arc::clone(&max_batch),
        })
        .configure(|cfg| {
            cfg.request_queue = 4_096;
            cfg.intake_burst = BURST;
            cfg.engine.max_waiting = BURST * 2;
            cfg.engine.max_batch_records = BURST;
            cfg.priority_admission = Some(PriorityAdmissionConfig::default());
        })
        .start()
        .unwrap();
    let h = rt.handle();

    let gate_call = h.command("gate", Command::Deposit(1));
    gate.wait_entered();

    let mut calls = Vec::with_capacity(BURST);
    for i in 0..BURST {
        calls.push(h.command_from(
            Origin::new(format!("online-{i:04}"), "", "online-tenant"),
            None,
            Command::Deposit(1),
        ));
    }
    gate.release_all();

    assert!(matches!(gate_call.wait(), Outcome::Accepted { .. }));
    for call in calls {
        assert!(matches!(call.wait(), Outcome::Accepted { .. }));
    }
    let largest_batch = max_batch.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        largest_batch, BURST,
        "expected online-only dispatch to drain full intake_burst={BURST} in one turn instead of capping at 64 (saw max batch {largest_batch})"
    );

    drop(h);
    rt.shutdown();
}
