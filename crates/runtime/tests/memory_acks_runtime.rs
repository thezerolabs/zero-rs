//! Multi-node runtime integration tests for replicated-memory acknowledgements:
//! configuration validation, `Majority`/`All` early answers, `wait_durable`,
//! `boundaries`, default query and subscriber isolation, shutdown give-up and
//! clean exposure clearing, strict/memory mode transitions, live stale-snapshot
//! boundary discard, and cross-version peer protocol fallback.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, Durability, GroupConfig, Inbound, MemoryAcks, MemoryQuorum, OnLoss, Origin,
    Outcome, PeerLinks, Promise, ReplicaConfig, Runtime, RuntimeConfig, RuntimeError,
};
use zr_cluster::Versions;
use zr_core::record::RecordWriter;
use zr_core::{
    Incarnation, Lsn, Nanos, Position, RefusalCode, RoutingSeed, SnapshotStore, Timestamp,
};
use zr_engine::Core;
use zr_io::{Clock, Dir, DirLock, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_store::FileSnapshotStore;
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};
use zr_wal::verify_superblock;

const MS: u64 = 1_000_000;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const PATIENCE: Duration = Duration::from_secs(20);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn fast_tuning(c: &mut ReplicaConfig) {
    c.heartbeat = 25 * MS;
    c.election_timeout = 500 * MS;
    c.request_timeout = 50 * MS;
    c.max_batches = 64;
    c.release_step = 4;
}

/// Memory-ack configuration for paused-disk integration tests that hold syncs
/// paused across multi-millisecond assertions without hitting the 10 ms default
/// unsynced-age cap.
fn paused_disk_memory_acks(quorum: MemoryQuorum) -> MemoryAcks {
    MemoryAcks::On {
        quorum,
        max_unsynced_bytes: 8 << 20,
        max_unsynced_age: 5_000 * MS,
    }
}

struct StepWallClock {
    started: Instant,
    wall_ns: AtomicU64,
}

impl StepWallClock {
    fn new(wall_ns: u64) -> Arc<StepWallClock> {
        Arc::new(StepWallClock {
            started: Instant::now(),
            wall_ns: AtomicU64::new(wall_ns),
        })
    }

    fn set_wall_ns(&self, wall_ns: u64) {
        self.wall_ns.store(wall_ns, Ordering::Release);
    }
}

impl Clock for StepWallClock {
    fn now(&self) -> Nanos {
        self.started.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    fn wall(&self) -> Timestamp {
        Timestamp(self.wall_ns.load(Ordering::Acquire))
    }
}

struct SyncGate {
    paused: Mutex<bool>,
    cut: AtomicBool,
    cv: Condvar,
}

impl SyncGate {
    fn new() -> Arc<SyncGate> {
        Arc::new(SyncGate {
            paused: Mutex::new(false),
            cut: AtomicBool::new(false),
            cv: Condvar::new(),
        })
    }

    fn pause(&self) {
        *lock(&self.paused) = true;
    }

    fn resume(&self) {
        *lock(&self.paused) = false;
        self.cv.notify_all();
    }

    fn cut(&self) {
        self.cut.store(true, Ordering::Release);
        self.resume();
    }

    fn check_cut(&self) -> io::Result<()> {
        if self.cut.load(Ordering::Acquire) {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated power cut",
            ))
        } else {
            Ok(())
        }
    }

    fn wait(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut paused = lock(&self.paused);
        while *paused && !self.cut.load(Ordering::Acquire) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            paused = match self.cv.wait_timeout(paused, deadline - now) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }
}

struct ResumeOnDrop(Arc<SyncGate>);

impl Drop for ResumeOnDrop {
    fn drop(&mut self) {
        self.0.resume();
    }
}

struct GateDir {
    inner: Arc<dyn Dir>,
    gate: Arc<SyncGate>,
}

impl GateDir {
    fn over(inner: Arc<dyn Dir>, gate: &Arc<SyncGate>) -> Arc<dyn Dir> {
        Arc::new(GateDir {
            inner,
            gate: gate.clone(),
        })
    }

    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(GateFile {
            inner,
            gate: self.gate.clone(),
        })
    }
}

impl Dir for GateDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.gate.check_cut()?;
        Ok(self.file(self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.link_into(name, subdir, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.gate.check_cut()?;
        self.gate.wait();
        self.gate.check_cut()?;
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(GateDir::over(self.inner.subdir(name)?, &self.gate))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self
            .inner
            .open_subdir(name)?
            .map(|dir| GateDir::over(dir, &self.gate)))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct GateFile {
    inner: Box<dyn File>,
    gate: Arc<SyncGate>,
}

impl File for GateFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.gate.check_cut()?;
        self.gate.wait();
        self.gate.check_cut()?;
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.gate.check_cut()?;
        self.gate.wait();
        self.gate.check_cut()?;
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

enum NetNode {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<NetNode>>,
    node_versions: Mutex<Vec<u16>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| NetNode::Waiting(VecDeque::new())).collect()),
            node_versions: Mutex::new(vec![Versions::RELEASED.highest(); n]),
        })
    }

    fn set_node_version(&self, node: usize, version: u16) {
        lock(&self.node_versions)[node] = version;
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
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
            let slot = &mut nodes[usize::from(self.me)];
            let NetNode::Waiting(waiting) =
                std::mem::replace(slot, NetNode::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
        };
        for (version, message) in waiting {
            inbound.deliver(version, message);
        }
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn versions(&self, into: &mut [u16]) {
        into.fill(Versions::RELEASED.highest());
        let vers = lock(&self.net.node_versions);
        let my_ver = vers
            .get(usize::from(self.me))
            .copied()
            .unwrap_or_else(|| Versions::RELEASED.highest());
        for (idx, &v) in vers.iter().enumerate() {
            if let Some(slot) = into.get_mut(idx) {
                *slot = v.min(my_ver);
            }
        }
    }

    fn version(&self, node: u16) -> u16 {
        let vers = lock(&self.net.node_versions);
        let default_v = Versions::RELEASED.highest();
        let my_ver = vers.get(usize::from(self.me)).copied().unwrap_or(default_v);
        let peer_ver = vers.get(usize::from(node)).copied().unwrap_or(default_v);
        peer_ver.min(my_ver)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        let link_ver = {
            let vers = lock(&self.net.node_versions);
            let a = vers.get(usize::from(self.me)).copied().unwrap_or(version);
            let b = vers.get(usize::from(to)).copied().unwrap_or(version);
            version.min(a).min(b)
        };
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(NetNode::Running(inbound)) => inbound.clone(),
                Some(NetNode::Waiting(waiting)) if waiting.len() < 4096 => {
                    waiting.push_back((link_ver, message));
                    return true;
                }
                _ => return false,
            }
        };
        inbound.deliver(link_ver, message);
        true
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = NetNode::Stopped;
    }
}

fn new_disk(seed: u64) -> SimDisk {
    let d = SimDisk::new(seed, SimClock::new(0));
    d.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    d
}

fn wait_call<T>(call: Call<T>, what: &str) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for {what}");
}

fn deposit_on_leader(
    nodes: &[Runtime<Ledger>],
    amount: u64,
    promise: Option<Promise>,
) -> (usize, Position, u64) {
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "no primary answered deposit");
        match wait_call(
            nodes[at].handle().command_with(
                Origin::key("alice"),
                None,
                Command::Deposit(amount),
                promise,
            ),
            "deposit",
        ) {
            Outcome::Accepted {
                position,
                reply: Balance(bal),
                ..
            } => return (at, position, bal),
            Outcome::Refused(r)
                if matches!(
                    r.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Stopped
                ) =>
            {
                if r.code == RefusalCode::NotLeader
                    && let Some(leader) = r.leader
                    && usize::from(leader) != at
                    && usize::from(leader) < nodes.len()
                {
                    at = usize::from(leader);
                } else {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            other => panic!("unexpected deposit outcome: {other:?}"),
        }
    }
}

fn warm_exposure(nodes: &[Runtime<Ledger>], expected_q: u8) -> (usize, u64) {
    let (leader, _, mut bal) = deposit_on_leader(nodes, 1, Some(Promise::Replicated));
    wait_until("all three replicas exposed and durably caught up", || {
        let all_exposed = nodes
            .iter()
            .all(|n| n.memory_stats(0).is_some_and(|s| s.exposed));
        if !all_exposed
            && let Ok(Outcome::Accepted {
                reply: Balance(next),
                ..
            }) = nodes[leader]
                .handle()
                .command_with(
                    Origin::key("alice"),
                    None,
                    Command::Deposit(1),
                    Some(Promise::Replicated),
                )
                .wait_timeout(PATIENCE)
        {
            bal = next;
        }
        nodes.iter().all(|n| {
            n.memory_stats(0).is_some_and(|s| {
                s.active
                    && s.exposed
                    && s.q_rec == expected_q
                    && s.commit >= Lsn(1)
                    && s.commit == s.commit_mem
                    && s.unsynced_batches == 0
            })
        })
    });
    (leader, bal)
}

#[test]
fn group_config_refuses_invalid_memory_acks_and_default_promise_combinations() {
    // 1. 1-replica group cannot enable memory_acks.
    {
        let disk = new_disk(1);
        let net = Net::new(1);
        let mut gcfg = GroupConfig::new(1, 0, 1, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
        let err = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("node")))
            .group(gcfg, net.links(0))
            .start()
            .err()
            .expect("1-replica group with memory_acks must be refused");
        assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");
    }

    // 2. Durability::Relaxed cannot be combined with memory_acks.
    {
        let disk = new_disk(2);
        let net = Net::new(3);
        let mut gcfg = GroupConfig::new(2, 0, 3, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
        let err = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c: &mut RuntimeConfig| {
                c.engine.durability = Durability::Relaxed;
            })
            .storage(DirStorage::new(disk.dir("node")))
            .group(gcfg, net.links(0))
            .start()
            .err()
            .expect("Relaxed durability with memory_acks must be refused");
        assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");
    }

    // 3. default_promise == Replicated requires memory_acks to be enabled.
    {
        let disk = new_disk(3);
        let net = Net::new(3);
        let mut gcfg = GroupConfig::new(3, 0, 3, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.memory_acks = MemoryAcks::Off;
        gcfg.default_promise = Promise::Replicated;
        let err = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("node")))
            .group(gcfg, net.links(0))
            .start()
            .err()
            .expect("default_promise Replicated with memory_acks Off must be refused");
        assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");
    }

    // 4. restart_quorum below majority (1 for n = 3) or above n (4 for n = 3) is refused.
    for bad_q in [1usize, 4] {
        let disk = new_disk(4 + bad_q as u64);
        let net = Net::new(3);
        let mut gcfg = GroupConfig::new(4, 0, 3, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
        gcfg.restart_quorum = Some(bad_q);
        let err = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("node")))
            .group(gcfg, net.links(0))
            .start()
            .err()
            .expect("out-of-range restart_quorum must be refused");
        assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");
    }

    // 5. Single-node runtime returns None for group memory APIs and Unsupported for accept_loss.
    let single = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .expect("start single-node runtime");
    assert_eq!(single.memory_stats(0), None);
    assert_eq!(single.discarded_snapshots(0), None);
    assert_eq!(
        single.accept_loss(0).unwrap_err().code,
        RefusalCode::Unsupported
    );
    let handle = single.handle();
    assert_eq!(handle.memory_stats(0), None);
    assert_eq!(handle.discarded_snapshots(0), None);
    assert_eq!(
        handle.accept_loss(0).unwrap_err().code,
        RefusalCode::Unsupported
    );
    single.shutdown();
}

fn run_quorum_integration(quorum: MemoryQuorum, expected_q: u8, cluster_id: u64) {
    let gate = SyncGate::new();
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3)
        .map(|i| new_disk(200 + cluster_id * 10 + i))
        .collect();
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(cluster_id, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = fast_tuning;
            gcfg.memory_acks = paused_disk_memory_acks(quorum);
            gcfg.default_promise = Promise::Durable;
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 0;
                })
                .storage(DirStorage::new(GateDir::over(
                    disks[usize::from(me)].dir("node"),
                    &gate,
                )))
                .group(gcfg, net.links(me))
                .start()
                .expect("start group replica")
        })
        .collect();
    let _resume = ResumeOnDrop(gate.clone());

    let (leader, bal_before) = warm_exposure(&nodes, expected_q);
    let handle = nodes[leader].handle();

    // Open a default (durable) subscription while disk syncs are open so it is live.
    let mut sub = handle.subscribe("alice");
    match sub
        .recv_timeout(PATIENCE)
        .expect("subscribe confirmation timed out")
    {
        Some(Outcome::Subscribed { .. }) => {}
        other => panic!("expected Subscribed, got {other:?}"),
    }

    // Pause all disk syncs so replicated-memory commits advance ahead of durable commits.
    gate.pause();

    let (pos_mem, bal_after) = match wait_call(
        handle.command_with(
            Origin::key("alice"),
            None,
            Command::Deposit(10),
            Some(Promise::Replicated),
        ),
        "replicated command while disks paused",
    ) {
        Outcome::Accepted {
            position,
            reply: Balance(b),
            ..
        } => (position, b),
        other => panic!("expected Accepted for Replicated command, got {other:?}"),
    };
    assert_eq!(bal_after, bal_before + 10);

    let stats = handle.memory_stats(0).expect("group memory stats");
    assert!(stats.active);
    assert!(stats.exposed);
    assert_eq!(stats.q_rec, expected_q);
    assert!(stats.commit_mem >= pos_mem.lsn);
    assert!(stats.commit < pos_mem.lsn);
    assert!(stats.unsynced_batches >= 1);
    assert_eq!(stats.incarnation, 0);

    // Opt-in query at the memory point sees bal_after immediately.
    match wait_call(
        handle.query_with(
            Origin::key("alice"),
            Some(pos_mem.lsn),
            Some(0),
            Query::Balance,
            Some(Promise::Replicated),
        ),
        "replicated query",
    ) {
        Outcome::Answer {
            answer: Answer(val),
            ..
        } => assert_eq!(val, bal_after),
        other => panic!("expected Answer at memory point, got {other:?}"),
    }

    // Default subscriber must never see a batch before durable commit.
    assert!(
        sub.recv_timeout(Duration::from_millis(30)).is_err(),
        "default subscriber saw memory-only batch before durable commit"
    );

    // Default durable query and wait_durable stay blocked while disks are paused.
    let q_durable = match handle
        .query("alice", Query::Balance)
        .wait_timeout(Duration::from_millis(30))
    {
        Err(pending) => pending,
        Ok(outcome) => panic!("default query resolved before durable commit: {outcome:?}"),
    };
    // A second opt-in query submitted behind the blocked durable query must still
    // resolve immediately at the memory point (no head-of-line blocking).
    match wait_call(
        handle.query_with(
            Origin::key("alice"),
            Some(pos_mem.lsn),
            Some(0),
            Query::Balance,
            Some(Promise::Replicated),
        ),
        "replicated query behind durable query",
    ) {
        Outcome::Answer {
            answer: Answer(val),
            ..
        } => assert_eq!(val, bal_after),
        other => panic!("expected Answer behind durable query, got {other:?}"),
    }
    let wait_pending = match handle
        .wait_durable(0, Incarnation(0), pos_mem.lsn)
        .wait_timeout(Duration::from_millis(30))
    {
        Err(pending) => pending,
        Ok(outcome) => panic!("wait_durable resolved before durable commit: {outcome:?}"),
    };

    // Boundaries at incarnation 0 is empty.
    assert_eq!(
        wait_call(handle.boundaries(0, None), "boundaries"),
        Outcome::Boundaries(Vec::new())
    );

    // Release disk syncs: durable commit advances, releasing query, subscriber, and wait_durable.
    gate.resume();

    match wait_call(q_durable, "durable query after resume") {
        Outcome::Answer {
            answer: Answer(val),
            ..
        } => assert_eq!(val, bal_after),
        other => panic!("expected Answer after resume, got {other:?}"),
    }

    match sub
        .recv_timeout(PATIENCE)
        .expect("subscriber push timed out after resume")
    {
        Some(Outcome::Push { place, .. }) => assert_eq!(place.position().lsn, pos_mem.lsn),
        other => panic!("expected Push after durable commit, got {other:?}"),
    }

    assert_eq!(
        wait_call(wait_pending, "wait_durable after resume"),
        Outcome::Durable {
            incarnation: 0,
            position: pos_mem,
        }
    );

    drop(sub);
    // Clean shutdown must durably clear the superblock exposure bit on every member.
    for node in nodes {
        node.shutdown();
    }
    for (idx, disk) in disks.iter().enumerate() {
        let meta = disk.dir("node/p0000/replica/meta");
        let report = verify_superblock(&*meta).expect("verify superblock after clean shutdown");
        assert!(
            report.is_clean(),
            "node {idx} superblock not clean: {report:?}"
        );
        let (_, _, state, _) = report.active.expect("active superblock");
        assert!(
            !state.exposed && state.q_rec == 0,
            "node {idx} still exposed after clean shutdown: {state:?}"
        );
    }
}

#[test]
fn three_node_memory_acks_majority_and_all_replicated_wait_durable_boundaries_and_default_isolation()
 {
    run_quorum_integration(MemoryQuorum::Majority, 2, 51);
    run_quorum_integration(MemoryQuorum::All, 3, 52);
}

#[test]
fn shutdown_that_gives_up_releases_no_durable_answer_held_only_in_memory() {
    let gate = SyncGate::new();
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|i| new_disk(300 + i)).collect();
    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(53, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = fast_tuning;
            gcfg.memory_acks = paused_disk_memory_acks(MemoryQuorum::Majority);
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 0;
                    c.shutdown_grace = Duration::from_millis(60);
                })
                .storage(DirStorage::new(GateDir::over(
                    disks[usize::from(me)].dir("node"),
                    &gate,
                )))
                .group(gcfg, net.links(me))
                .start()
                .expect("start group replica")
        })
        .map(Some)
        .collect();
    let _resume = ResumeOnDrop(gate.clone());

    let live: Vec<&Runtime<Ledger>> = nodes.iter().map(|n| n.as_ref().unwrap()).collect();
    let leader = {
        let deadline = Instant::now() + PATIENCE;
        let mut at = 0usize;
        loop {
            assert!(Instant::now() < deadline, "no leader answered warm-up");
            match wait_call(
                live[at].handle().command_with(
                    Origin::key("alice"),
                    None,
                    Command::Deposit(1),
                    Some(Promise::Replicated),
                ),
                "warm-up",
            ) {
                Outcome::Accepted { .. } => break at,
                Outcome::Refused(r) if r.code == RefusalCode::NotLeader => {
                    at = r.leader.map_or((at + 1) % 3, usize::from);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Outcome::Refused(_) => {
                    at = (at + 1) % 3;
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("unexpected warm-up outcome: {other:?}"),
            }
        }
    };
    wait_until("all three replicas exposed before give-up shutdown", || {
        let all_exposed = live
            .iter()
            .all(|n| n.memory_stats(0).is_some_and(|s| s.exposed));
        if !all_exposed {
            let _ = live[leader]
                .handle()
                .command_with(
                    Origin::key("alice"),
                    None,
                    Command::Deposit(1),
                    Some(Promise::Replicated),
                )
                .wait_timeout(PATIENCE);
        }
        live.iter().all(|n| {
            n.memory_stats(0).is_some_and(|s| {
                s.active
                    && s.exposed
                    && s.commit >= Lsn(1)
                    && s.commit == s.commit_mem
                    && s.unsynced_batches == 0
            })
        })
    });
    let base_commit = live[leader].memory_stats(0).unwrap().commit;

    // Pause disk syncs: replicated command resolves in memory; durable command waits.
    gate.pause();

    let rep_pos = match wait_call(
        live[leader].handle().command_with(
            Origin::key("alice"),
            None,
            Command::Deposit(5),
            Some(Promise::Replicated),
        ),
        "replicated command",
    ) {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted for replicated command, got {other:?}"),
    };
    assert!(rep_pos.lsn > base_commit);

    let cmds_before = live[leader]
        .handle()
        .stats_snapshot(0)
        .expect("leader stats")
        .engine
        .commands;
    let dur_call = live[leader].handle().command("alice", Command::Deposit(7));
    wait_until("durable command accepted by leader engine", || {
        live[leader]
            .handle()
            .stats_snapshot(0)
            .is_some_and(|s| s.engine.commands > cmds_before)
    });
    // Send one more Replicated probe so commit_mem advances strictly past the
    // pending Durable batch while durable commit remains at base_commit.
    let probe_pos = match wait_call(
        live[leader].handle().command_with(
            Origin::key("alice"),
            None,
            Command::Deposit(1),
            Some(Promise::Replicated),
        ),
        "replicated probe after durable command",
    ) {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted for replicated probe, got {other:?}"),
    };
    assert!(probe_pos.lsn.0 >= rep_pos.lsn.0 + 2);
    let stats = live[leader].memory_stats(0).unwrap();
    assert!(stats.commit_mem >= probe_pos.lsn);
    assert_eq!(stats.commit, base_commit);

    // Shut down the leader while disks remain paused: shutdown must give up and
    // refuse the pending Durable command, never releasing it as Accepted.
    let leader_rt = nodes[leader].take().unwrap();
    let stopper = std::thread::spawn(move || leader_rt.shutdown());

    let dur_outcome = dur_call
        .wait_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| {
            panic!("pending durable command did not resolve when shutdown gave up")
        });
    assert!(
        matches!(dur_outcome, Outcome::Refused(_)),
        "shutdown give-up must refuse durable command held only in memory, got {dur_outcome:?}"
    );

    // Unblock disk threads so shutdown joins cleanly without leaving threads behind.
    gate.resume();
    stopper.join().expect("shutdown thread panicked");
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn clean_restart_switches_between_strict_and_memory_modes_and_mixed_rolling_mode_stays_safe() {
    let disks: Vec<SimDisk> = (0..3).map(|i| new_disk(400 + i)).collect();

    let start_cluster = |new_group: bool, modes: [MemoryAcks; 3]| {
        let net = Net::new(3);
        let nodes: Vec<Runtime<Ledger>> = (0..3u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(54, me, 3, GROUP_SEED);
                gcfg.new_group = new_group;
                gcfg.tune = fast_tuning;
                gcfg.memory_acks = modes[usize::from(me)];
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(|c: &mut RuntimeConfig| {
                        c.snapshot_every = 0;
                    })
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .group(gcfg, net.links(me))
                    .start()
                    .expect("start mode-transition replica")
            })
            .collect();
        nodes
    };

    // Phase 1: start strict (MemoryAcks::Off).
    let nodes = start_cluster(true, [MemoryAcks::Off; 3]);
    let (_, _, bal1) = deposit_on_leader(&nodes, 10, Some(Promise::Durable));
    assert_eq!(bal1, 10);
    for node in &nodes {
        let stats = node.memory_stats(0).expect("memory stats");
        assert!(!stats.active && !stats.exposed && stats.incarnation == 0);
    }
    for node in nodes {
        node.shutdown();
    }

    // Phase 2: clean restart into MemoryAcks::All.
    let nodes = start_cluster(false, [MemoryAcks::with_defaults(MemoryQuorum::All); 3]);
    let (leader, bal2) = warm_exposure(&nodes, 3);
    assert!(bal2 > bal1);
    let (_, _, bal3) = deposit_on_leader(&nodes, 20, Some(Promise::Replicated));
    assert_eq!(bal3, bal2 + 20);
    wait_until(
        "all replicas durably catch up before clean shutdown",
        || {
            nodes.iter().all(|n| {
                n.memory_stats(0)
                    .is_some_and(|s| s.commit == s.commit_mem && s.unsynced_batches == 0)
            })
        },
    );
    assert!(nodes[leader].memory_stats(0).unwrap().exposed);
    for node in nodes {
        node.shutdown();
    }
    for disk in &disks {
        let report = verify_superblock(&*disk.dir("node/p0000/replica/meta")).unwrap();
        let (_, _, state, _) = report.active.expect("active superblock");
        assert!(!state.exposed && state.q_rec == 0);
    }

    // Phase 3: clean restart back into strict (MemoryAcks::Off) with zero lost_memory.
    let nodes = start_cluster(false, [MemoryAcks::Off; 3]);
    let (_, _, bal4) = deposit_on_leader(&nodes, 5, Some(Promise::Durable));
    assert_eq!(bal4, bal3 + 5);
    for node in &nodes {
        let stats = node.memory_stats(0).expect("memory stats");
        assert!(!stats.active && !stats.exposed && !stats.lost_memory && stats.incarnation == 0);
    }
    for node in nodes {
        node.shutdown();
    }

    // Phase 4: rolling mixed mode (node 0 Off, nodes 1 and 2 Majority) remains safe and live.
    let nodes = start_cluster(
        false,
        [
            MemoryAcks::Off,
            MemoryAcks::with_defaults(MemoryQuorum::Majority),
            MemoryAcks::with_defaults(MemoryQuorum::Majority),
        ],
    );
    let (_, _, bal5) = deposit_on_leader(&nodes, 15, Some(Promise::Durable));
    assert_eq!(bal5, bal4 + 15);
    for node in nodes {
        node.shutdown();
    }
}

#[test]
fn standby_snapshot_past_incarnation_boundary_is_discarded_and_rebuilt_on_live_runtime() {
    let t1 = 1_700_000_000_000_000_000u64;
    let t2 = t1 + 10_000_000_000;
    let clock = StepWallClock::new(t1);
    let disks: Vec<SimDisk> = (0..3).map(|i| new_disk(500 + i)).collect();

    // Phase 1: start exposed group with snapshots enabled and commit 4 writes.
    let cut_gate = SyncGate::new();
    let net1 = Net::new(3);
    let nodes1: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(55, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = fast_tuning;
            gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
            gcfg.on_loss = OnLoss::Automatic;
            gcfg.incarnation_auto_window_ms = 1_000;
            Runtime::builder(Ledger)
                .partitions(1)
                .clock(clock.clone())
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 4;
                    c.shutdown_grace = Duration::from_millis(80);
                })
                .storage(DirStorage::new(GateDir::over(
                    disks[usize::from(me)].dir("node"),
                    &cut_gate,
                )))
                .group(gcfg, net1.links(me))
                .start()
                .expect("start phase 1 replica")
        })
        .collect();

    let (_, mut bal) = warm_exposure(&nodes1, 3);
    for _ in 0..4 {
        let (_, _, next) = deposit_on_leader(&nodes1, 1, Some(Promise::Replicated));
        bal = next;
    }
    wait_until(
        "all three replicas exposed and durably synced at >= 4",
        || {
            nodes1.iter().all(|n| {
                n.memory_stats(0).is_some_and(|s| {
                    s.active
                        && s.exposed
                        && s.q_rec == 3
                        && s.commit >= Lsn(4)
                        && s.commit == s.commit_mem
                        && s.unsynced_batches == 0
                })
            })
        },
    );
    let commit_before_cut = nodes1[0].memory_stats(0).unwrap().commit;

    // Simulate a whole-group power cut while exposed: sever all disk mutations
    // so clean-shutdown exposure clears cannot land on any disk, then shut
    // down the processes and crash all three disks.
    cut_gate.cut();
    for node in nodes1 {
        node.shutdown();
    }
    for (idx, disk) in disks.iter().enumerate() {
        disk.crash();
        let report = verify_superblock(&*disk.dir("node/p0000/replica/meta")).unwrap();
        let (_, _, state, _) = report.active.expect("active superblock after crash");
        assert!(
            state.exposed && state.q_rec == 3,
            "node {idx} must remain exposed across simulated power cut: {state:?}"
        );
    }

    // Plant a stale incarnation-0 snapshot at LSN 99 (past the boundary H_0) on
    // node 2 before restart. At boot incarnation 1 is not yet committed, so the
    // standby opens at LSN 99 and must discard and rebuild once incarnation 1
    // commits live.
    let stale_lsn = Lsn(99);
    {
        let mut core = Core::new(Arc::new(Ledger), 0, 1024, 64 * 1024);
        let mut rec = Vec::new();
        RecordWriter::begin(&mut rec, Timestamp(t1), None, None, b"alice", &[]).finish();
        for seq in 1..=stale_lsn.0 {
            core.apply_record(Lsn(seq), &rec)
                .expect("apply empty record for stale snapshot");
        }
        let mut snap_bytes = Vec::new();
        assert!(core.snapshot(&mut snap_bytes));
        let snap_dir = disks[2].dir("node/p0000/replica/snap");
        core.save_pending_erasures(&*snap_dir)
            .expect("plant companion pending erasures for stale snapshot");
        let mut store = FileSnapshotStore::open(snap_dir, 4).expect("open node 2 snap store");
        store
            .save(stale_lsn, &snap_bytes)
            .expect("plant stale incarnation-0 snapshot");
    }

    // Phase 2: advance wall clock past auto-window and restart all three nodes.
    clock.set_wall_ns(t2);
    let net2 = Net::new(3);
    let nodes2: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(55, me, 3, GROUP_SEED);
            gcfg.new_group = false;
            gcfg.tune = fast_tuning;
            gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
            gcfg.on_loss = OnLoss::Automatic;
            gcfg.incarnation_auto_window_ms = 1_000;
            Runtime::builder(Ledger)
                .partitions(1)
                .clock(clock.clone())
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 4;
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net2.links(me))
                .start()
                .expect("start phase 2 replica")
        })
        .collect();

    // All three nodes automatically open incarnation 1 and node 2 discards its
    // stale LSN 99 snapshot once incarnation 1 commits.
    wait_until(
        "incarnation 1 committed and node 2 discarded stale snapshot",
        || {
            let all_inc1 = nodes2.iter().all(|n| {
                n.memory_stats(0)
                    .is_some_and(|s| s.incarnation == 1 && !s.lost_memory)
            });
            let discarded = nodes2[2].discarded_snapshots(0).unwrap_or(0) >= 1;
            all_inc1 && discarded
        },
    );

    // Stale snapshot file at LSN 99 must be gone from node 2's snapshot directory.
    {
        let snap_dir = disks[2].dir("node/p0000/replica/snap");
        let store = FileSnapshotStore::open(snap_dir, 4).expect("reopen node 2 snap store");
        assert!(
            !store.held().contains(&stale_lsn),
            "stale snapshot {stale_lsn} was not removed: {:?}",
            store.held()
        );
    }

    // Leader serves incarnation 1 writes and reports the closed incarnation 0 boundary.
    let (leader, _, bal_after) = deposit_on_leader(&nodes2, 5, Some(Promise::Durable));
    assert_eq!(bal_after, bal + 5);

    match wait_call(nodes2[leader].handle().boundaries(0, None), "boundaries") {
        Outcome::Boundaries(list) => {
            assert_eq!(
                list.len(),
                1,
                "expected 1 closed incarnation boundary: {list:?}"
            );
            assert_eq!(list[0].0, 0);
            assert!(
                list[0].1 >= commit_before_cut && list[0].1 < stale_lsn,
                "unexpected boundary {:?} vs commit_before_cut {commit_before_cut}",
                list[0]
            );
        }
        other => panic!("expected Boundaries, got {other:?}"),
    }

    for node in nodes2 {
        node.shutdown();
    }
}

#[test]
fn peer_protocol_version_one_disables_memory_acks_until_upgraded_to_version_two() {
    let gate = SyncGate::new();
    let net = Net::new(3);
    // Start with node 2 speaking peer protocol version 1.
    net.set_node_version(2, 1);

    let disks: Vec<SimDisk> = (0..3).map(|i| new_disk(600 + i)).collect();
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(56, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = fast_tuning;
            gcfg.memory_acks = paused_disk_memory_acks(MemoryQuorum::Majority);
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 0;
                })
                .storage(DirStorage::new(GateDir::over(
                    disks[usize::from(me)].dir("node"),
                    &gate,
                )))
                .group(gcfg, net.links(me))
                .start()
                .expect("start mixed-version replica")
        })
        .collect();
    let _resume = ResumeOnDrop(gate.clone());

    // While node 2 speaks v1, memory acks must remain inactive and never expose.
    let (leader, pos1, _) = deposit_on_leader(&nodes, 5, Some(Promise::Replicated));
    wait_until("v1 fallback keeps memory acks inactive", || {
        nodes[leader].memory_stats(0).is_some_and(|s| {
            !s.active && !s.exposed && s.commit >= pos1.lsn && s.commit == s.commit_mem
        })
    });

    // Upgrade node 2's peer link to version 2: memory acks activate automatically.
    net.set_node_version(2, 2);
    wait_until(
        "all three replicas activate memory acks after v2 upgrade",
        || {
            nodes
                .iter()
                .all(|n| n.memory_stats(0).is_some_and(|s| s.active))
        },
    );

    let (leader, _) = warm_exposure(&nodes, 2);

    // Pause disk syncs and prove Replicated commands now settle ahead of durable commit.
    gate.pause();
    let pos2 = match wait_call(
        nodes[leader].handle().command_with(
            Origin::key("alice"),
            None,
            Command::Deposit(9),
            Some(Promise::Replicated),
        ),
        "replicated command after v2 upgrade",
    ) {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted after v2 upgrade, got {other:?}"),
    };
    let stats = nodes[leader].memory_stats(0).unwrap();
    assert!(stats.active && stats.exposed);
    assert!(stats.commit_mem >= pos2.lsn);
    assert!(stats.commit < pos2.lsn);

    gate.resume();
    for node in nodes {
        node.shutdown();
    }
}

#[test]
fn restart_quorum_and_memory_acks_reconcile_across_membership_shrink_and_grow_restarts() {
    use zero_rs_runtime::{
        AddressUse, ChangeAccepted, DEFAULT_CHANGE_HOLD, LearnerMove, Member, MemberAddress,
        MemberChange,
    };

    fn peer_addr(me: u16) -> String {
        format!("127.0.0.1:{}", 19_000 + me)
    }

    fn member_with_peer(me: u16, stint: u64) -> Member {
        Member::new(
            me,
            stint,
            vec![MemberAddress::new(AddressUse::Peer, peer_addr(me)).unwrap()],
        )
        .unwrap()
    }

    fn wait_durable_epoch(nodes: &[&Runtime<Ledger>], want_epoch: u32, want_len: usize) {
        wait_until("durable epoch convergence", || {
            nodes.iter().all(|rt| {
                rt.members(0).ok().is_some_and(|m| {
                    m.durable_epoch() == Some(want_epoch)
                        && m.active()
                            .is_some_and(|a| a.info.record.members.len() == want_len)
                })
            })
        });
    }

    fn apply_change(nodes: &[&Runtime<Ledger>], change: MemberChange) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(Instant::now() < deadline, "timed out applying {change:?}");
            for rt in nodes {
                if let Ok(ChangeAccepted::UnderWay | ChangeAccepted::Done) =
                    rt.change(0, change.clone(), DEFAULT_CHANGE_HOLD)
                {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    // 1. Shrink 3 -> 2 with `restart_quorum = Some(3)` and restart remaining nodes.
    {
        let disks: Vec<SimDisk> = (0..3).map(|i| new_disk(2530 + i)).collect();
        let net = Net::new(3);
        let formation: Vec<Member> = (0..3u16).map(|me| member_with_peer(me, 0)).collect();
        let nodes: Vec<Runtime<Ledger>> = (0..3u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(2531, me, 3, GROUP_SEED)
                    .with_formation_members(formation.clone())
                    .with_peer_address(peer_addr(me));
                gcfg.new_group = true;
                gcfg.tune = fast_tuning;
                gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
                gcfg.restart_quorum = Some(3);
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(|c: &mut RuntimeConfig| {
                        c.snapshot_every = 0;
                    })
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .group(gcfg, net.links(me))
                    .start()
                    .expect("start initial 3-node group with restart_quorum = 3")
            })
            .collect();

        let (_, _, bal) = deposit_on_leader(&nodes, 10, Some(Promise::Durable));
        assert_eq!(bal, 10);
        let refs: Vec<&Runtime<Ledger>> = nodes.iter().collect();
        apply_change(&refs, MemberChange::Remove { node: 2, stint: 0 });
        wait_durable_epoch(&[&nodes[0], &nodes[1]], 1, 2);
        for node in nodes {
            node.shutdown();
        }

        let net2 = Net::new(3);
        let restarted: Vec<Runtime<Ledger>> = (0..2u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(2531, me, 3, GROUP_SEED)
                    .with_formation_members(formation.clone())
                    .with_peer_address(peer_addr(me));
                gcfg.tune = fast_tuning;
                gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
                gcfg.restart_quorum = Some(3);
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(|c: &mut RuntimeConfig| {
                        c.snapshot_every = 0;
                    })
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .group(gcfg, net2.links(me))
                    .start()
                    .expect("remaining 2-member replica must boot with restart_quorum = Some(3)")
            })
            .collect();
        assert!(
            restarted[0]
                .health()
                .refused
                .iter()
                .any(|(k, _)| *k == "restart_quorum"),
            "expected restart_quorum clamp note in health().refused: {:?}",
            restarted[0].health().refused
        );
        let (_, _, bal2) = deposit_on_leader(&restarted, 5, Some(Promise::Durable));
        assert_eq!(bal2, 15);
        for node in restarted {
            node.shutdown();
        }
    }

    // 2. Grow 3 -> 4 with `restart_quorum = Some(2)` (majority becomes 3 > 2) and restart.
    {
        let disks: Vec<SimDisk> = (0..4).map(|i| new_disk(2540 + i)).collect();
        let net = Net::new(4);
        let formation: Vec<Member> = (0..3u16).map(|me| member_with_peer(me, 0)).collect();
        let mut nodes: Vec<Runtime<Ledger>> = (0..3u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(2532, me, 3, GROUP_SEED)
                    .with_formation_members(formation.clone())
                    .with_peer_address(peer_addr(me));
                gcfg.new_group = true;
                gcfg.tune = fast_tuning;
                gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
                gcfg.restart_quorum = Some(2);
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(|c: &mut RuntimeConfig| {
                        c.snapshot_every = 0;
                    })
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .group(gcfg, net.links(me))
                    .start()
                    .expect("start initial 3-node group with restart_quorum = 2")
            })
            .collect();

        let (_, _, bal) = deposit_on_leader(&nodes, 7, Some(Promise::Durable));
        assert_eq!(bal, 7);

        let mut cfg3 = GroupConfig::node(2532, 3, GROUP_SEED).with_peer_address(peer_addr(3));
        cfg3.tune = fast_tuning;
        cfg3.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
        cfg3.restart_quorum = Some(2);
        let rt3 = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c: &mut RuntimeConfig| {
                c.snapshot_every = 0;
            })
            .storage(DirStorage::new(disks[3].dir("node")))
            .group(cfg3, net.links(3))
            .start()
            .expect("start empty fleet node 3");
        let rec0 = nodes[0]
            .members(0)
            .unwrap()
            .active()
            .unwrap()
            .info
            .record
            .clone();
        let joined3 = rt3.join(0, rec0, LearnerMove::default()).unwrap();
        nodes.push(rt3);

        let refs: Vec<&Runtime<Ledger>> = nodes.iter().collect();
        apply_change(
            &refs[..3],
            MemberChange::Add(member_with_peer(3, joined3.stint)),
        );
        wait_durable_epoch(&refs, 1, 4);
        for node in nodes {
            node.shutdown();
        }

        let net2 = Net::new(4);
        let restarted: Vec<Runtime<Ledger>> = (0..4u16)
            .map(|me| {
                let mut gcfg = if me < 3 {
                    GroupConfig::new(2532, me, 3, GROUP_SEED)
                        .with_formation_members(formation.clone())
                        .with_peer_address(peer_addr(me))
                } else {
                    GroupConfig::node(2532, me, GROUP_SEED).with_peer_address(peer_addr(me))
                };
                gcfg.tune = fast_tuning;
                gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
                gcfg.restart_quorum = Some(2);
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(|c: &mut RuntimeConfig| {
                        c.snapshot_every = 0;
                    })
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .group(gcfg, net2.links(me))
                    .start()
                    .expect("grown 4-member replica must boot with restart_quorum = Some(2)")
            })
            .collect();
        assert!(
            restarted[0]
                .health()
                .refused
                .iter()
                .any(|(k, _)| *k == "restart_quorum")
        );
        let (_, _, bal2) = deposit_on_leader(&restarted, 8, Some(Promise::Durable));
        assert_eq!(bal2, 15);
        for node in restarted {
            node.shutdown();
        }
    }

    // 3. Shrink 3 -> 2 -> 1 with `memory_acks` enabled and restart sole member.
    {
        let disks: Vec<SimDisk> = (0..3).map(|i| new_disk(2550 + i)).collect();
        let net = Net::new(3);
        let formation: Vec<Member> = (0..3u16).map(|me| member_with_peer(me, 0)).collect();
        let nodes: Vec<Runtime<Ledger>> = (0..3u16)
            .map(|me| {
                let mut gcfg = GroupConfig::new(2533, me, 3, GROUP_SEED)
                    .with_formation_members(formation.clone())
                    .with_peer_address(peer_addr(me));
                gcfg.new_group = true;
                gcfg.tune = fast_tuning;
                gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(|c: &mut RuntimeConfig| {
                        c.snapshot_every = 0;
                    })
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .group(gcfg, net.links(me))
                    .start()
                    .expect("start initial 3-node group with memory_acks")
            })
            .collect();

        let (_, _, bal) = deposit_on_leader(&nodes, 12, Some(Promise::Durable));
        assert_eq!(bal, 12);
        use zero_rs_runtime::Role;

        apply_change(
            &[&nodes[0], &nodes[1], &nodes[2]],
            MemberChange::Remove { node: 2, stint: 0 },
        );
        wait_durable_epoch(&[&nodes[0], &nodes[1]], 1, 2);
        wait_until("2-member primary elected", || {
            [0usize, 1].iter().any(|&i| {
                nodes[i]
                    .members(0)
                    .ok()
                    .and_then(|m| m.active().map(|a| a.consensus_role))
                    == Some(Role::Primary)
            })
        });
        let survivor = if nodes[0]
            .members(0)
            .unwrap()
            .active()
            .is_some_and(|a| a.consensus_role == Role::Primary)
        {
            0u16
        } else {
            1u16
        };
        let leaver = 1 - survivor;
        apply_change(
            &[&nodes[0], &nodes[1]],
            MemberChange::Remove {
                node: leaver,
                stint: 0,
            },
        );
        wait_durable_epoch(&[&nodes[usize::from(survivor)]], 2, 1);
        for node in nodes {
            node.shutdown();
        }

        let net2 = Net::new(3);
        let mut gcfg_solo = GroupConfig::new(2533, survivor, 3, GROUP_SEED)
            .with_formation_members(formation)
            .with_peer_address(peer_addr(survivor));
        gcfg_solo.tune = fast_tuning;
        gcfg_solo.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
        let rt0 = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c: &mut RuntimeConfig| {
                c.snapshot_every = 0;
            })
            .storage(DirStorage::new(disks[usize::from(survivor)].dir("node")))
            .group(gcfg_solo, net2.links(survivor))
            .start()
            .expect("sole remaining member must boot with memory_acks configured inactive");
        assert!(!rt0.memory_stats(0).unwrap().active);
        assert!(
            rt0.health()
                .refused
                .iter()
                .any(|(k, _)| *k == "memory_acks"),
            "expected memory_acks inactive note in health().refused: {:?}",
            rt0.health().refused
        );
        let solo = [rt0];
        let (_, _, bal2) = deposit_on_leader(&solo, 3, Some(Promise::Durable));
        assert_eq!(bal2, 15);
        for node in solo {
            node.shutdown();
        }
    }
}
