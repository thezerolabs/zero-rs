//! Integration tests for `SinkMode::LeaderOnly` and `SinkEvent::ReseedRequired`.

use std::collections::{BTreeSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, FollowerKind, FollowerLag, GroupConfig, Handle, Inbound, Outcome, PeerLinks,
    ReplicaConfig, Runtime, RuntimeError, SinkEvent, SinkMode,
};
use zr_core::{
    Committed, IdemKey, Lsn, PartitionId, Projection, RefusalCode, RoutingSeed, Sink, SinkError,
    SnapshotStore, Timestamp, ViewBatch,
};
use zr_engine::Core;
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::{FileSnapshotStore, MemViewStore};
use zr_testkit::ledger::{Answer, Command, Fact, Ledger, Query};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const MS: u64 = 1_000_000;
const LONG: Duration = Duration::from_secs(25);
const SEGMENT: u64 = 16 << 10;
const LOG_DIR: &str = "node/p0000/log";
const SNAP_DIR: &str = "node/p0000/snap";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn disk() -> SimDisk {
    let d = SimDisk::new(1, SimClock::new(0));
    d.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    d
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 500 * MS;
    c.request_timeout = 50 * MS;
    c.max_batches = 64;
    c.release_step = 4;
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < LONG, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(3));
    }
}

fn find_lag(lags: &[FollowerLag], kind: FollowerKind, name: &str) -> Option<FollowerLag> {
    lags.iter()
        .find(|f| f.kind == kind && f.follower == name)
        .cloned()
}

fn pad(handle: &Handle<Ledger>, key: &str, len: usize) -> u64 {
    match handle.command(key.to_string(), Command::Pad(len)).wait() {
        Outcome::Accepted { position, .. } => position.lsn.0,
        other => panic!("expected accepted, got {other:?}"),
    }
}

fn headed_segments(d: &SimDisk) -> Vec<(String, u64, u64)> {
    let dir = d.dir(LOG_DIR);
    let mut names: Vec<String> = dir
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let Ok(file) = dir.open(&name) else {
            continue;
        };
        let len = file.len().unwrap_or(0);
        if len < 24 {
            continue;
        }
        let mut head = [0u8; 24];
        if file.read_at(0, &mut head).unwrap_or(0) == 24 && head.iter().any(|&b| b != 0) {
            let first = u64::from_le_bytes(head[16..24].try_into().unwrap());
            out.push((name, first, len));
        }
    }
    out
}

fn batch_firsts(d: &SimDisk) -> Vec<u64> {
    let mut out: Vec<u64> = d
        .dir("node/p0000/replica/batches")
        .list()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|name| name.strip_suffix(".batch")?.parse::<u64>().ok())
        .collect();
    out.sort_unstable();
    out
}

// ---- In-process peer network for 3-node replicated group tests.

enum PeerSlot {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<PeerSlot>>,
    cut: Mutex<Vec<bool>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| PeerSlot::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
        })
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
    }

    fn cut(&self, node: usize, isolated: bool) {
        lock(&self.cut)[node] = isolated;
    }

    fn restart(&self, node: usize) {
        lock(&self.nodes)[node] = PeerSlot::Waiting(VecDeque::new());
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
            let PeerSlot::Waiting(waiting) =
                std::mem::replace(slot, PeerSlot::Running(inbound.clone()))
            else {
                return Err(io::Error::other("already started"));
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
        let from = usize::from(self.me);
        let dest = usize::from(to);
        {
            let cut = lock(&self.net.cut);
            if cut[from] || cut[dest] {
                return false;
            }
        }
        let target = {
            let mut nodes = lock(&self.net.nodes);
            match &mut nodes[dest] {
                PeerSlot::Running(inbound) => Some(inbound.clone()),
                PeerSlot::Waiting(q) => {
                    if q.len() < 4096 {
                        q.push_back((version, message));
                    }
                    return true;
                }
                PeerSlot::Stopped => return false,
            }
        };
        if let Some(inbound) = target {
            inbound.deliver(version, message);
            true
        } else {
            false
        }
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = PeerSlot::Stopped;
    }
}

fn group_submit(
    nodes: &[Option<Runtime<Ledger>>],
    key: &str,
    idem: u128,
    cmd: Command,
) -> (usize, Lsn) {
    let deadline = Instant::now() + LONG;
    let mut target = 0usize;
    loop {
        assert!(Instant::now() < deadline, "timed out committing command");
        let Some(node) = nodes[target].as_ref() else {
            target = (target + 1) % nodes.len();
            continue;
        };
        let call = node.handle().command_once(key, IdemKey(idem), cmd.clone());
        match call.wait_timeout(Duration::from_millis(400)) {
            Ok(Outcome::Accepted { position, .. }) => return (target, position.lsn),
            Ok(Outcome::Refused(r)) if r.code == RefusalCode::NotLeader => {
                target = r
                    .leader
                    .map(usize::from)
                    .filter(|&l| nodes.get(l).is_some_and(Option::is_some))
                    .unwrap_or_else(|| (target + 1) % nodes.len());
            }
            Ok(Outcome::Refused(_)) | Err(_) => {
                target = (target + 1) % nodes.len();
            }
            Ok(other) => panic!("unexpected outcome: {other:?}"),
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn force_leader(nodes: &[Option<Runtime<Ledger>>], net: &Net, want: usize, key: &str) {
    let deadline = Instant::now() + LONG;
    loop {
        assert!(Instant::now() < deadline, "node {want} never became leader");
        let call = nodes[want]
            .as_ref()
            .unwrap()
            .handle()
            .query(key, Query::Balance);
        let leader = match call.wait_timeout(Duration::from_millis(400)) {
            Ok(Outcome::Answer {
                answer: Answer(_), ..
            }) => return,
            Ok(Outcome::Refused(r)) if r.code == RefusalCode::NotLeader => r.leader,
            _ => None,
        };
        let Some(leader) = leader.map(usize::from).filter(|&l| l != want) else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        net.cut(leader, true);
        let moved = Instant::now() + LONG;
        loop {
            assert!(Instant::now() < moved, "group never left leader {leader}");
            let call = nodes[want]
                .as_ref()
                .unwrap()
                .handle()
                .query(key, Query::Balance);
            match call.wait_timeout(Duration::from_millis(400)) {
                Ok(Outcome::Refused(r))
                    if r.code == RefusalCode::NotLeader
                        && r.leader.map(usize::from) == Some(leader) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(Outcome::Refused(r)) if r.leader.is_none() => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
                _ => break,
            }
        }
        net.cut(leader, false);
    }
}

struct DummyView(&'static str);

impl Projection<Ledger> for DummyView {
    fn name(&self) -> &str {
        self.0
    }

    fn project(
        &mut self,
        _lsn: Lsn,
        _at: Timestamp,
        _key: &[u8],
        _fact: &Fact,
        _out: &mut ViewBatch,
    ) {
    }
}

struct Gate {
    open: Mutex<bool>,
    entered: AtomicBool,
    cv: Condvar,
}

impl Gate {
    fn open_gate() -> Self {
        Gate {
            open: Mutex::new(true),
            entered: AtomicBool::new(false),
            cv: Condvar::new(),
        }
    }

    fn close(&self) {
        *self.open.lock().unwrap() = false;
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }

    fn wait(&self) {
        let mut open = self.open.lock().unwrap();
        if !*open {
            self.entered.store(true, Ordering::Release);
            self.cv.notify_all();
        }
        while !*open {
            open = self.cv.wait(open).unwrap();
        }
    }
}

/// Shared external sink store used by all replicas of a 3-node group.
struct SharedStore {
    pos: AtomicU64,
    deliveries: Mutex<Vec<(usize, u64)>>,
    calls_by_node: [AtomicU64; 3],
    pos_calls_by_node: [AtomicU64; 3],
    gates: [Arc<Gate>; 3],
    block_on_lsn: AtomicU64,
}

impl SharedStore {
    fn new() -> Arc<Self> {
        Arc::new(SharedStore {
            pos: AtomicU64::new(0),
            deliveries: Mutex::new(Vec::new()),
            calls_by_node: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            pos_calls_by_node: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            gates: [
                Arc::new(Gate::open_gate()),
                Arc::new(Gate::open_gate()),
                Arc::new(Gate::open_gate()),
            ],
            block_on_lsn: AtomicU64::new(0),
        })
    }

    fn for_node(self: &Arc<Self>, name: &str, node: usize) -> SharedNodeSink {
        SharedNodeSink {
            name: name.to_string(),
            node,
            store: self.clone(),
        }
    }
}

#[derive(Clone)]
struct SharedNodeSink {
    name: String,
    node: usize,
    store: Arc<SharedStore>,
}

impl Sink for SharedNodeSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        self.store.pos_calls_by_node[self.node].fetch_add(1, Ordering::Relaxed);
        Ok(Lsn(self.store.pos.load(Ordering::Acquire)))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let block_at = self.store.block_on_lsn.load(Ordering::Acquire);
        if block_at > 0 && batch.iter().any(|r| r.lsn.0 >= block_at) {
            self.store.gates[self.node].wait();
        }
        self.store.calls_by_node[self.node].fetch_add(1, Ordering::Relaxed);
        let mut log = lock(&self.store.deliveries);
        for rec in batch {
            log.push((self.node, rec.lsn.0));
            self.store.pos.fetch_max(rec.lsn.0, Ordering::Release);
        }
        Ok(())
    }
}

/// Per-node controllable sink that optionally handles `SinkEvent::ReseedRequired`.
#[derive(Clone)]
struct ReseedSink {
    name: String,
    pos: Arc<AtomicU64>,
    fail_deliver: Arc<AtomicBool>,
    accept_reseed: Arc<AtomicBool>,
    deliver_calls: Arc<AtomicU64>,
    event_calls: Arc<AtomicU64>,
    delivered: Arc<Mutex<Vec<u64>>>,
    events: Arc<Mutex<Vec<SinkEvent>>>,
}

impl ReseedSink {
    fn new(name: &str, fail_deliver: bool, accept_reseed: bool) -> Self {
        ReseedSink {
            name: name.to_string(),
            pos: Arc::new(AtomicU64::new(0)),
            fail_deliver: Arc::new(AtomicBool::new(fail_deliver)),
            accept_reseed: Arc::new(AtomicBool::new(accept_reseed)),
            deliver_calls: Arc::new(AtomicU64::new(0)),
            event_calls: Arc::new(AtomicU64::new(0)),
            delivered: Arc::new(Mutex::new(Vec::new())),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn events(&self) -> Vec<SinkEvent> {
        lock(&self.events).clone()
    }

    fn delivered(&self) -> Vec<u64> {
        lock(&self.delivered).clone()
    }
}

impl Sink for ReseedSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(Lsn(self.pos.load(Ordering::Acquire)))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        self.deliver_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_deliver.load(Ordering::Acquire) {
            return Err(SinkError("sink stalled".into()));
        }
        let mut out = lock(&self.delivered);
        for rec in batch {
            out.push(rec.lsn.0);
            self.pos.store(rec.lsn.0, Ordering::Release);
        }
        Ok(())
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        self.event_calls.fetch_add(1, Ordering::Relaxed);
        lock(&self.events).push(event.clone());
        if self.accept_reseed.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(SinkError("reseed not supported".into()))
        }
    }
}

/// Sink using the trait's default `Sink::event` implementation.
#[derive(Clone)]
struct DefaultEventSink {
    name: String,
    pos: Arc<AtomicU64>,
}

impl Sink for DefaultEventSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(Lsn(self.pos.load(Ordering::Acquire)))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        if let Some(last) = batch.last() {
            self.pos.store(last.lsn.0, Ordering::Release);
        }
        Ok(())
    }
}

#[test]
fn invalid_sink_modes_and_sink_poll_are_refused_at_start() {
    // Unknown sink name with no sinks registered.
    let err = Runtime::builder(Ledger)
        .memory()
        .sink_mode("missing", SinkMode::LeaderOnly)
        .start()
        .err()
        .expect("unknown sink mode must fail");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // View name passed to sink_mode.
    let err = Runtime::builder(Ledger)
        .memory()
        .view(|_| Ok((Box::new(DummyView("v")), Box::new(MemViewStore::new()))))
        .sink_mode("v", SinkMode::LeaderOnly)
        .start()
        .err()
        .expect("view name in sink_mode must fail");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // Unknown sink name when another sink is registered.
    let s = ReseedSink::new("present", false, true);
    let err = Runtime::builder(Ledger)
        .memory()
        .sink(move |_| Box::new(s.clone()))
        .sink_mode("other", SinkMode::Every)
        .start()
        .err()
        .expect("unknown sink name must fail");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // Zero sink_poll is refused.
    let err = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.sink_poll = Duration::ZERO)
        .start()
        .err()
        .expect("zero sink_poll must fail");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // LeaderOnly in a group without sink_cap is refused.
    let net = Net::new(1);
    let mut g = GroupConfig::new(50, 0, 1, GROUP_SEED);
    g.new_group = true;
    g.tune = quick;
    let s = ReseedSink::new("only", false, true);
    let err = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk().dir("node")))
        .configure(|cfg| cfg.snapshot_every = 4)
        .sink(move |_| Box::new(s.clone()))
        .sink_mode("only", SinkMode::LeaderOnly)
        .group(g, net.links(0))
        .start()
        .err()
        .expect("leader-only sink in a group without sink_cap must fail");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // Unknown sink name in a group is refused.
    let net = Net::new(1);
    let mut g = GroupConfig::new(51, 0, 1, GROUP_SEED);
    g.new_group = true;
    g.tune = quick;
    let err = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk().dir("node")))
        .configure(|cfg| cfg.snapshot_every = 4)
        .sink_mode("ghost", SinkMode::LeaderOnly)
        .group(g, net.links(0))
        .start()
        .err()
        .expect("unknown sink mode in group must fail");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // Also check that explicit SinkMode::Every in a group needs no sink_cap.
    let net = Net::new(1);
    let mut g = GroupConfig::new(52, 0, 1, GROUP_SEED);
    g.new_group = true;
    g.tune = quick;
    let every = ReseedSink::new("every", false, true);
    let rt = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk().dir("node")))
        .configure(|cfg| cfg.snapshot_every = 4)
        .sink(move |_| Box::new(every.clone()))
        .sink_mode("every", SinkMode::Every)
        .group(g, net.links(0))
        .start()
        .unwrap();
    rt.shutdown();

    // Single-node runtime always leads, even with LeaderOnly and no sink_cap.
    let solo = ReseedSink::new("solo", false, true);
    let solo_check = solo.clone();
    let rt = Runtime::builder(Ledger)
        .memory()
        .sink(move |_| Box::new(solo.clone()))
        .sink_mode("solo", SinkMode::LeaderOnly)
        .start()
        .unwrap();
    let h = rt.handle();
    for _ in 0..5 {
        assert!(matches!(
            h.command("a", Command::Deposit(1)).wait(),
            Outcome::Accepted { .. }
        ));
    }
    wait_for("single-node leader-only sink catches up", || {
        solo_check.delivered() == vec![1, 2, 3, 4, 5]
    });
    rt.shutdown();
}

#[test]
fn bounded_sink_retention_raises_reseed_once_and_recovers_after_snapshot_reseed() {
    let d = disk();
    let cap = SEGMENT * 2 + SEGMENT / 2;
    let sink = ReseedSink::new("idx", true, true);
    let ctrl = sink.clone();
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(sink.clone()))
        .sink_cap("idx", cap)
        .start()
        .unwrap();
    let handle = rt.handle();

    let mut written = 0u64;
    while ctrl.events().is_empty() {
        written = pad(&handle, &format!("k{}", written % 4), 2048);
        assert!(written <= 60, "expected ReseedRequired within 60 writes");
        wait_for("snapshot replica caught up", || {
            find_lag(
                &handle.health().follower_lag,
                FollowerKind::Snapshot,
                "snapshots",
            )
            .is_some_and(|l| l.records == 0)
        });
        let segs = headed_segments(&d);
        let bytes: u64 = segs.iter().map(|(_, _, len)| *len).sum();
        assert!(
            bytes < cap + SEGMENT,
            "headed bytes {bytes} reached cap+segment {} ({segs:?})",
            cap + SEGMENT
        );
        // Once the first segment is released, wait briefly for the sink retry
        // to fire ReseedRequired before writing further snapshots.
        if segs.first().is_some_and(|(_, first, _)| *first > 1) {
            wait_for("ReseedRequired event", || !ctrl.events().is_empty());
        }
    }

    // Hold still across several 100 ms retry cycles: event must fire strictly once.
    std::thread::sleep(Duration::from_millis(280));
    let events = ctrl.events();
    assert_eq!(events.len(), 1, "expected exactly one event: {events:?}");
    let SinkEvent::ReseedRequired {
        partition,
        held,
        first,
        snapshot,
    } = events[0]
    else {
        panic!("unexpected event variant: {:?}", events[0]);
    };
    assert_eq!(partition, 0);
    assert_eq!(held, Lsn::ZERO);
    assert!(first > Lsn(1), "expected log first > 1, got {first}");
    assert!(
        snapshot.next() >= first,
        "snapshot {snapshot} must cover first {first}"
    );

    // Verify the advertised snapshot actually exists and restores cleanly.
    let mut snap_store = FileSnapshotStore::open(d.dir(SNAP_DIR), 2).unwrap();
    let (latest_lsn, snap_bytes) = snap_store.latest().unwrap().expect("snapshot present");
    assert_eq!(latest_lsn, snapshot);
    let restored = Core::restore(Arc::new(Ledger), 0, 1024, 1 << 20, latest_lsn, &snap_bytes)
        .expect("snapshot restores cleanly");
    assert_eq!(restored.applied(), snapshot);

    // While awaiting reseed, health stays degraded with lag.cut == true.
    let h = handle.health();
    assert!(!h.is_ok());
    assert!(find_lag(&h.follower_lag, FollowerKind::Sink, "idx").is_some_and(|l| l.cut));

    // Seed sink from `snapshot`, advance its position, and enable deliveries.
    ctrl.fail_deliver.store(false, Ordering::Release);
    ctrl.pos.store(snapshot.0, Ordering::Release);

    wait_for("sink resumes from reseed position", || {
        let h = handle.health();
        h.is_ok()
            && h.followers.is_empty()
            && find_lag(&h.follower_lag, FollowerKind::Sink, "idx")
                .is_some_and(|l| !l.cut && l.records == 0)
    });

    let last = written + 5;
    for i in (written + 1)..=last {
        assert_eq!(pad(&handle, &format!("k{}", i % 4), 256), i);
    }

    wait_for("sink catches up after post-reseed writes", || {
        let h = handle.health();
        h.is_ok()
            && h.followers.is_empty()
            && find_lag(&h.follower_lag, FollowerKind::Sink, "idx")
                .is_some_and(|l| !l.cut && l.records == 0)
    });

    let want: Vec<u64> = (snapshot.0 + 1..=last).collect();
    assert_eq!(ctrl.delivered(), want);
    assert_eq!(ctrl.events().len(), 1);
    rt.shutdown();
}

#[test]
fn slow_reseed_receives_second_event_with_newer_snapshot_and_recovers() {
    let d = disk();
    let cap = SEGMENT * 2 + SEGMENT / 2;
    let sink = ReseedSink::new("slow_idx", true, true);
    let ctrl = sink.clone();
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(sink.clone()))
        .sink_cap("slow_idx", cap)
        .start()
        .unwrap();
    let handle = rt.handle();

    let mut written = 0u64;
    while ctrl.events().is_empty() {
        written = pad(&handle, &format!("k{}", written % 4), 2048);
        assert!(written <= 60);
        wait_for("replica caught up before first reseed", || {
            find_lag(
                &handle.health().follower_lag,
                FollowerKind::Snapshot,
                "snapshots",
            )
            .is_some_and(|l| l.records == 0)
        });
        if headed_segments(&d)
            .first()
            .is_some_and(|(_, first, _)| *first > 1)
        {
            wait_for("first ReseedRequired", || !ctrl.events().is_empty());
        }
    }
    let SinkEvent::ReseedRequired {
        snapshot: snap1, ..
    } = ctrl.events()[0]
    else {
        panic!("unexpected event: {:?}", ctrl.events()[0]);
    };

    // Keep position stalled at 0 while writing past snap1 so the log releases
    // past snap1 without the reseeding sink holding the log back.
    while ctrl.events().len() < 2 {
        written = pad(&handle, &format!("k{}", written % 4), 2048);
        assert!(written <= 120);
        wait_for("replica caught up during slow reseed", || {
            find_lag(
                &handle.health().follower_lag,
                FollowerKind::Snapshot,
                "snapshots",
            )
            .is_some_and(|l| l.records == 0)
        });
        let segs = headed_segments(&d);
        let bytes: u64 = segs.iter().map(|(_, _, len)| *len).sum();
        assert!(
            bytes < cap + SEGMENT,
            "headed bytes {bytes} reached cap+segment {} ({segs:?})",
            cap + SEGMENT
        );
        if segs
            .first()
            .is_some_and(|(_, first, _)| *first > snap1.0 + 1)
        {
            wait_for("second ReseedRequired", || ctrl.events().len() >= 2);
        }
    }
    let events = ctrl.events();
    let SinkEvent::ReseedRequired {
        first: first2,
        snapshot: snap2,
        ..
    } = *events.last().unwrap()
    else {
        panic!("unexpected event: {events:?}");
    };
    assert!(
        first2 > snap1.next(),
        "expected {first2} > {}",
        snap1.next()
    );
    assert!(snap2 > snap1, "expected {snap2} > {snap1}");
    assert!(snap2.next() >= first2);

    // Reseed from snap2 and verify clean recovery.
    ctrl.fail_deliver.store(false, Ordering::Release);
    ctrl.pos.store(snap2.0, Ordering::Release);
    wait_for("slow_idx recovers from second snapshot", || {
        let h = handle.health();
        h.is_ok()
            && h.followers.is_empty()
            && find_lag(&h.follower_lag, FollowerKind::Sink, "slow_idx")
                .is_some_and(|l| !l.cut && l.records == 0)
    });
    let last = pad(&handle, "k0", 128);
    wait_for("slow_idx delivers trailing write", || {
        ctrl.pos.load(Ordering::Acquire) == last
    });
    assert_eq!(ctrl.delivered(), (snap2.0 + 1..=last).collect::<Vec<_>>());
    rt.shutdown();
}

#[test]
fn restart_behind_log_offers_reseed_before_behind_and_resumes() {
    let d = disk();
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .start()
        .unwrap();
    let handle = rt.handle();
    let mut written = 0u64;
    while headed_segments(&d)
        .first()
        .is_none_or(|(_, first, _)| *first == 1)
    {
        written = pad(&handle, "k", 2048);
        wait_for("replica caught up", || {
            find_lag(
                &handle.health().follower_lag,
                FollowerKind::Snapshot,
                "snapshots",
            )
            .is_some_and(|l| l.records == 0)
        });
    }
    let log_first = headed_segments(&d)[0].1;
    let snap_lsn = FileSnapshotStore::open(d.dir(SNAP_DIR), 2)
        .unwrap()
        .latest()
        .unwrap()
        .unwrap()
        .0;
    rt.shutdown();

    // Sink using default Sink::event is refused with Behind.
    let plain = DefaultEventSink {
        name: "plain".into(),
        pos: Arc::new(AtomicU64::new(0)),
    };
    let err = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .sink(move |_| Box::new(plain.clone()))
        .start()
        .err()
        .expect("default event sink behind log must return Behind");
    assert!(matches!(
        err,
        RuntimeError::Behind {
            partition: 0,
            kind: "sink",
            at: Lsn(0),
            first,
            ..
        } if first == Lsn(log_first)
    ));

    // Sink accepting ReseedRequired starts cleanly and receives the event once.
    let reseed = ReseedSink::new("reseed", false, true);
    let ctrl = reseed.clone();
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 100;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(reseed.clone()))
        .start()
        .unwrap();
    let handle = rt.handle();
    assert_eq!(
        ctrl.events(),
        vec![SinkEvent::ReseedRequired {
            partition: 0,
            held: Lsn(0),
            first: Lsn(log_first),
            snapshot: snap_lsn,
        }]
    );
    // Still fails health until position moves to >= log_first - 1, without repeating event.
    wait_for("awaiting reseed error noted", || {
        handle
            .health()
            .followers
            .iter()
            .any(|(p, n, _)| *p == 0 && n == "reseed")
    });
    std::thread::sleep(Duration::from_millis(160));
    assert_eq!(ctrl.events().len(), 1);

    ctrl.pos.store(snap_lsn.0, Ordering::Release);
    let end = written + 3;
    for i in (written + 1)..=end {
        assert_eq!(pad(&handle, "k", 128), i);
    }
    wait_for("restarted sink caught up", || {
        let h = handle.health();
        h.is_ok()
            && find_lag(&h.follower_lag, FollowerKind::Sink, "reseed")
                .is_some_and(|l| l.records == 0 && !l.cut)
    });
    assert_eq!(ctrl.delivered(), (snap_lsn.0 + 1..=end).collect::<Vec<_>>());
    assert_eq!(ctrl.events().len(), 1);
    rt.shutdown();
}

#[test]
fn cut_sink_with_refused_event_does_not_spin_on_retries() {
    let d = disk();
    let cap = SEGMENT * 2 + SEGMENT / 2;
    let sink = ReseedSink::new("refuse", true, false);
    let ctrl = sink.clone();
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(sink.clone()))
        .sink_cap("refuse", cap)
        .start()
        .unwrap();
    let handle = rt.handle();

    while ctrl.event_calls.load(Ordering::Relaxed) == 0 {
        let written = pad(&handle, "k", 2048);
        assert!(written <= 60);
        wait_for("replica caught up", || {
            find_lag(
                &handle.health().follower_lag,
                FollowerKind::Snapshot,
                "snapshots",
            )
            .is_some_and(|l| l.records == 0)
        });
        if headed_segments(&d)
            .first()
            .is_some_and(|(_, first, _)| *first > 1)
        {
            wait_for("refused ReseedRequired call", || {
                ctrl.event_calls.load(Ordering::Relaxed) >= 1
            });
        }
    }

    let delivers_after_refusal = ctrl.deliver_calls.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(350));
    assert_eq!(ctrl.event_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        ctrl.deliver_calls.load(Ordering::Relaxed),
        delivers_after_refusal
    );
    let h = handle.health();
    assert!(!h.is_ok());
    assert!(find_lag(&h.follower_lag, FollowerKind::Sink, "refuse").is_some_and(|l| l.cut));
    rt.shutdown();
}

#[test]
fn three_node_group_leader_only_sink_executes_on_primary_and_takes_over_on_crash() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let store = SharedStore::new();

    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3usize)
        .map(|me| {
            let mut g = GroupConfig::new(71, me as u16, 3, GROUP_SEED);
            g.new_group = true;
            g.tune = quick;
            let sink = store.for_node("shared", me);
            Some(
                Runtime::builder(Ledger)
                    .partitions(1)
                    .storage(DirStorage::new(disks[me].dir("node")))
                    .configure(|cfg| {
                        cfg.snapshot_every = 4;
                        cfg.snapshot_on_shutdown = false;
                        cfg.scrub_rate = 0;
                        cfg.sink_poll = Duration::from_millis(20);
                    })
                    .sink(move |_| Box::new(sink.clone()))
                    .sink_mode("shared", SinkMode::LeaderOnly)
                    .sink_cap("shared", 1 << 20)
                    .group(g, net.links(me as u16))
                    .start()
                    .unwrap(),
            )
        })
        .collect();

    // Commit first 24 records in steady state.
    let mut primary = 0;
    for i in 1..=24u64 {
        let (who, lsn) = group_submit(&nodes, "acct", u128::from(i), Command::Deposit(1));
        assert_eq!(lsn, Lsn(i));
        primary = who;
    }
    wait_for("shared sink reaches 24", || {
        store.pos.load(Ordering::Acquire) == 24
    });

    // Only the primary executed deliveries in steady state.
    let first_phase = lock(&store.deliveries).clone();
    assert!(
        first_phase.iter().all(|&(who, _)| who == primary),
        "expected only primary {primary} to deliver, got {first_phase:?}"
    );
    let first_lsns: Vec<u64> = first_phase.iter().map(|&(_, lsn)| lsn).collect();
    assert_eq!(first_lsns, (1..=24).collect::<Vec<_>>());

    // Paused backups polled position() and released old batch files without delivering.
    for backup in (0..3).filter(|&n| n != primary) {
        assert_eq!(store.calls_by_node[backup].load(Ordering::Relaxed), 0);
        wait_for("backup releases old batch files", || {
            batch_firsts(&disks[backup])
                .first()
                .is_some_and(|&first| first > 1)
        });
        assert!(store.pos_calls_by_node[backup].load(Ordering::Relaxed) >= 1);
    }

    // Stop the old primary and force failover to a new primary.
    nodes[primary].take().unwrap().shutdown();

    let mut next_primary = primary;
    for i in 25..=48u64 {
        let (who, lsn) = group_submit(&nodes, "acct", u128::from(i), Command::Deposit(1));
        assert_eq!(lsn, Lsn(i));
        next_primary = who;
    }
    assert_ne!(next_primary, primary);
    wait_for("shared sink reaches 48", || {
        store.pos.load(Ordering::Acquire) == 48
    });

    let all = lock(&store.deliveries).clone();
    // Every committed record 1..=48 was delivered, with zero gaps.
    let unique: BTreeSet<u64> = all.iter().map(|&(_, lsn)| lsn).collect();
    assert_eq!(unique, (1..=48).collect::<BTreeSet<_>>());
    // Records after the crash came only from the new primary.
    let after_failover: Vec<(usize, u64)> = all.into_iter().filter(|&(_, lsn)| lsn > 24).collect();
    assert!(
        after_failover.iter().all(|&(who, _)| who == next_primary),
        "expected only new primary {next_primary} after failover, got {after_failover:?}"
    );
    let after_lsns: Vec<u64> = after_failover.iter().map(|&(_, lsn)| lsn).collect();
    assert_eq!(after_lsns, (25..=48).collect::<Vec<_>>());

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn three_node_group_leader_only_failover_during_in_flight_delivery_is_at_least_once() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let store = SharedStore::new();

    let nodes: Vec<Option<Runtime<Ledger>>> = (0..3usize)
        .map(|me| {
            let mut g = GroupConfig::new(72, me as u16, 3, GROUP_SEED);
            g.new_group = true;
            g.tune = quick;
            let sink = store.for_node("shared", me);
            Some(
                Runtime::builder(Ledger)
                    .partitions(1)
                    .storage(DirStorage::new(disks[me].dir("node")))
                    .configure(|cfg| {
                        cfg.snapshot_every = 16;
                        cfg.snapshot_on_shutdown = false;
                        cfg.scrub_rate = 0;
                        cfg.sink_poll = Duration::from_millis(20);
                    })
                    .sink(move |_| Box::new(sink.clone()))
                    .sink_mode("shared", SinkMode::LeaderOnly)
                    .sink_cap("shared", 1 << 20)
                    .group(g, net.links(me as u16))
                    .start()
                    .unwrap(),
            )
        })
        .collect();

    let (primary, _) = group_submit(&nodes, "acct", 1, Command::Deposit(1));
    wait_for("initial record delivered", || {
        store.pos.load(Ordering::Acquire) >= 1
    });

    // Block primary's next delivery once record 2 reaches deliver().
    store.gates[primary].close();
    store.block_on_lsn.store(2, Ordering::Release);
    for i in 2..=6u64 {
        group_submit(&nodes, "acct", u128::from(i), Command::Deposit(1));
    }
    wait_for("old primary blocked inside deliver", || {
        store.gates[primary].entered.load(Ordering::Acquire)
    });

    // Isolate the old primary while its delivery is still in flight.
    net.cut(primary, true);
    let mut new_primary = primary;
    for i in 7..=14u64 {
        let (who, lsn) = group_submit(&nodes, "acct", u128::from(i), Command::Deposit(1));
        assert_eq!(lsn, Lsn(i));
        new_primary = who;
    }
    assert_ne!(new_primary, primary);
    wait_for("new primary delivers through 14", || {
        store.pos.load(Ordering::Acquire) == 14
    });

    // Let the isolated old primary finish its in-flight delivery and heal it.
    store.block_on_lsn.store(0, Ordering::Release);
    store.gates[primary].open();
    net.cut(primary, false);

    // Commit more records on the active primary after healing.
    for i in 15..=20u64 {
        let (_, lsn) = group_submit(&nodes, "acct", u128::from(i), Command::Deposit(1));
        assert_eq!(lsn, Lsn(i));
    }
    wait_for("shared sink reaches 20", || {
        store.pos.load(Ordering::Acquire) == 20
    });

    let all = lock(&store.deliveries).clone();
    let unique: BTreeSet<u64> = all.iter().map(|&(_, lsn)| lsn).collect();
    assert_eq!(unique, (1..=20).collect::<BTreeSet<_>>());
    // Any repeats occurred only around the isolated old primary's in-flight batch (2..=6).
    let mut seen_tail = Vec::new();
    for &(_, lsn) in &all {
        if lsn >= 15 {
            seen_tail.push(lsn);
        }
    }
    assert_eq!(seen_tail, (15..=20).collect::<Vec<_>>());

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn three_node_group_leader_only_backup_cut_raises_no_reseed_until_promoted() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    // Node-local positions: backups never see their position move, so they hit
    // sink_cap and release batch files while staying paused.
    let sinks: Vec<ReseedSink> = (0..3)
        .map(|_| ReseedSink::new("local", false, true))
        .collect();
    let cap = 3072;

    let start_node = |me: usize, new_group: bool| {
        let mut g = GroupConfig::new(73, me as u16, 3, GROUP_SEED);
        g.new_group = new_group;
        g.tune = quick;
        let sink = sinks[me].clone();
        Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disks[me].dir("node")))
            .configure(|cfg| {
                cfg.snapshot_every = 2;
                cfg.snapshot_on_shutdown = false;
                cfg.scrub_rate = 0;
                cfg.sink_poll = Duration::from_millis(25);
            })
            .sink(move |_| Box::new(sink.clone()))
            .sink_mode("local", SinkMode::LeaderOnly)
            .sink_cap("local", cap)
            .group(g, net.links(me as u16))
            .start()
            .unwrap()
    };

    let mut nodes: Vec<Option<Runtime<Ledger>>> =
        (0..3).map(|me| Some(start_node(me, true))).collect();

    let mut primary = 0;
    for i in 1..=16u64 {
        let (who, _) = group_submit(
            &nodes,
            &format!("k{}", i % 3),
            u128::from(i),
            Command::Pad(512),
        );
        primary = who;
    }

    let backup = (primary + 1) % 3;
    let other_backup = (primary + 2) % 3;
    for b in [backup, other_backup] {
        wait_for("backup sink cut", || {
            find_lag(
                &nodes[b].as_ref().unwrap().health().follower_lag,
                FollowerKind::Sink,
                "local",
            )
            .is_some_and(|l| l.cut)
        });
        wait_for("backup batch 1 released", || {
            batch_firsts(&disks[b]).first().is_some_and(|&f| f > 1)
        });
    }

    // Across several backup poll and retry intervals, paused backups emit zero
    // ReseedRequired events and zero deliveries.
    std::thread::sleep(Duration::from_millis(200));
    for b in [backup, other_backup] {
        assert!(
            sinks[b].events().is_empty(),
            "backup {b} must not receive ReseedRequired while paused: {:?}",
            sinks[b].events()
        );
        assert_eq!(sinks[b].deliver_calls.load(Ordering::Relaxed), 0);
    }

    // Restarting a behind LeaderOnly backup starts cleanly with neither Behind
    // nor ReseedRequired while it stays paused.
    nodes[other_backup].take().unwrap().shutdown();
    net.restart(other_backup);
    nodes[other_backup] = Some(start_node(other_backup, false));
    std::thread::sleep(Duration::from_millis(150));
    assert!(sinks[other_backup].events().is_empty());

    // Promote `backup` to primary: now it raises ReseedRequired once.
    force_leader(&nodes, &net, backup, "k0");
    wait_for("promoted leader raises ReseedRequired", || {
        !sinks[backup].events().is_empty()
    });
    std::thread::sleep(Duration::from_millis(180));
    let events = sinks[backup].events();
    assert_eq!(events.len(), 1, "expected one event: {events:?}");
    let SinkEvent::ReseedRequired {
        partition,
        held,
        first,
        snapshot,
    } = events[0]
    else {
        panic!("unexpected event: {:?}", events[0]);
    };
    assert_eq!(partition, 0);
    assert_eq!(held, Lsn::ZERO);
    assert!(first > Lsn(1), "expected first > 1, got {first}");
    assert!(snapshot.next() >= first);

    // Reseed promoted leader's sink to `snapshot`, wait for recovery, and commit one more record.
    sinks[backup].pos.store(snapshot.0, Ordering::Release);
    wait_for("promoted leader recovers after reseed", || {
        let h = nodes[backup].as_ref().unwrap().health();
        h.is_ok()
            && h.followers.is_empty()
            && find_lag(&h.follower_lag, FollowerKind::Sink, "local")
                .is_some_and(|l| !l.cut && l.records == 0)
    });
    let (who, last) = group_submit(&nodes, "k0", 100, Command::Deposit(9));
    assert_eq!(who, backup);
    wait_for("promoted leader delivers post-reseed record", || {
        let h = nodes[backup].as_ref().unwrap().health();
        h.is_ok()
            && h.followers.is_empty()
            && find_lag(&h.follower_lag, FollowerKind::Sink, "local")
                .is_some_and(|l| !l.cut && l.records == 0)
            && sinks[backup].pos.load(Ordering::Acquire) == last.0
    });
    assert_eq!(
        sinks[backup].delivered(),
        (snapshot.0 + 1..=last.0).collect::<Vec<_>>()
    );

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}
