//! Allocation criterion for the replication group path.
//!
//! Measures allocations per replicated command with [`zr_base::alloc::Counting`]
//! across two distinct log lengths (short log vs. long log, plus post-release):
//!
//! 1. Per-role isolation on a 3-replica protocol + engine + standby stack
//!    (`Counting::start_here`), measuring the primary and a backup separately
//!    without cross-thread noise and proving `O(1)` allocations per replicated
//!    command across a 20x longer log (and after log release).
//! 2. Full 3-node live `Runtime` replication group over segment-backed logs
//!    and loopback `TcpLinks` (`Counting::start`), measuring end-to-end
//!    replicated command allocations and steady-state live heap stability across
//!    short and long logs.
//!
//! The allocator counts for the whole process, so this binary holds this one
//! test only.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, FollowerKind, GroupConfig, GroupStats, Handle, LinkConfig, Outcome,
    RdmaConfig, RdmaMode, ReplicaConfig, Runtime, RuntimeConfig, TcpLinks,
};
use zr_base::alloc::Counting;
use zr_cluster::{
    Boot, Bounded, DiskDone, DiskOp, Found, Message, OpenReader, Output, ReadPoint, Replica, Role,
};
use zr_core::{LogError, LogReader, Lsn, RefusalCode, RoutingSeed, SnapshotStore, StoreError};
use zr_engine::{Caller, Core, EngineConfig, Follower, Member, Replica as Standby};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Command, Ledger};
use zr_wal::SuperblockState;
use zr_wal::batch::{batch_records, check_batch, decode_batch_header};

#[global_allocator]
static ALLOCATOR: Counting = Counting::keeping_bytes();

const CLUSTER_ID: u64 = 0x156a_110c;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([43; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(60);

/// Number of distinct hot ledger keys exercised after warm-up.
const KEYS: usize = 64;
/// Pipeline depth for the live 3-node runtime measurement (matches `allocs.rs`).
const DEPTH: usize = 64;

/// Maximum allowed O(1) milli-allocations per 1,000 replicated commands on
/// the isolated primary role path (`2.500/cmd`).
const MAX_PRIMARY_ROLE_ALLOCS_PER_KCMD: u64 = 2_500;
/// Maximum allowed O(1) milli-allocations per 1,000 replicated commands on
/// the isolated backup role path (`0.500/cmd`).
const MAX_BACKUP_ROLE_ALLOCS_PER_KCMD: u64 = 500;
/// Maximum allowed O(1) allocations per replicated command across all 3 live
/// runtime nodes combined (primary + 2 backups + segment store + TCP links).
const MAX_RUNTIME_ALLOCS_PER_CMD: u64 = 8;
/// Maximum retained heap growth tolerated across a steady-state 2,000-command
/// window on the 3-node runtime after warm-up (guards against per-command leaks).
const MAX_STEADY_HEAP_GROWTH_BYTES: usize = 16 * 1024 * 1024;

// ---- Part 1: zero-allocation harness for isolated primary vs backup measurement

type BatchRing = Arc<Mutex<VecDeque<(u64, Bytes)>>>;

struct RingReader(BatchRing);

impl LogReader for RingReader {
    fn last(&self) -> Lsn {
        let guard = self.0.lock().unwrap();
        guard
            .back()
            .and_then(|(_, b)| decode_batch_header(b).ok())
            .map_or(Lsn::ZERO, |h| h.last())
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let guard = self.0.lock().unwrap();
        let mut at = from;
        let mut count = 0;
        while count < max {
            let idx = guard.partition_point(|(first, _)| *first <= at.0);
            if idx == 0 {
                break;
            }
            let (first, bytes) = &guard[idx - 1];
            let header = check_batch(bytes).map_err(|e| LogError::Corrupt {
                lsn: Lsn(*first),
                detail: e.to_string(),
            })?;
            if header.last() < at {
                break;
            }
            for (k, record) in batch_records(bytes).enumerate() {
                let lsn = Lsn(*first + k as u64);
                if lsn < at {
                    continue;
                }
                if count == max {
                    return Ok(at);
                }
                visit(lsn, record)?;
                at = lsn.next();
                count += 1;
            }
        }
        Ok(at)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn first(&self) -> Option<Lsn> {
        let guard = self.0.lock().unwrap();
        guard.front().map(|(first, _)| Lsn(*first))
    }
}

struct NoopSnapshots;

impl SnapshotStore for NoopSnapshots {
    fn save(&mut self, _lsn: Lsn, _bytes: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        Ok(None)
    }
}

struct RoleNode {
    replica: Replica,
    member: Member<Ledger, u64>,
    standby: Standby<Ledger>,
    point: ReadPoint,
    batches: BatchRing,
    out: Vec<Output>,
}

impl RoleNode {
    fn new(id: u16, log_capacity: usize) -> RoleNode {
        let mut cfg = ReplicaConfig::new(CLUSTER_ID, 0, id, 3, 100 + u64::from(id));
        cfg.heartbeat = 50 * MS;
        cfg.election_timeout = 300 * MS;
        cfg.request_timeout = 50 * MS;
        cfg.scrub_interval = 0;
        cfg.trim_after = 0;
        cfg.max_batches = log_capacity;
        cfg.commit_every = 100_000;
        cfg.release_step = 4_096;

        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER_ID,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::<Found>::new(),
            repairs: true,
        };
        let mut out = Vec::with_capacity(32);
        let replica = Replica::new(cfg, boot, 0, &mut out).expect("replica boots");
        let batches: BatchRing = Arc::new(Mutex::new(VecDeque::with_capacity(log_capacity + 64)));
        let point = ReadPoint::new();
        let reader_batches = batches.clone();
        let open: OpenReader =
            Arc::new(
                move || Ok(Box::new(RingReader(reader_batches.clone())) as Box<dyn LogReader>),
            );
        let member = Member::new(EngineConfig::default(), point.clone(), open);
        let standby_reader = Bounded::new(Box::new(RingReader(batches.clone())), point.clone());
        let standby = Standby::new(
            Core::new(Arc::new(Ledger), 0, 1_000, 1 << 20),
            Box::new(standby_reader),
            Box::new(NoopSnapshots),
            0,
        );
        RoleNode {
            replica,
            member,
            standby,
            point,
            batches,
            out,
        }
    }

    fn apply_disk_op(&self, op: DiskOp) -> DiskDone {
        let mut ring = self.batches.lock().unwrap();
        match op {
            DiskOp::Append { first, frame } => {
                if ring
                    .back()
                    .is_none_or(|(last_first, _)| *last_first < first)
                {
                    ring.push_back((first, frame));
                } else {
                    let idx = ring.partition_point(|(f, _)| *f < first);
                    if ring.get(idx).is_some_and(|(f, _)| *f == first) {
                        ring[idx].1 = frame;
                    } else {
                        ring.insert(idx, (first, frame));
                    }
                }
                DiskDone::Done
            }
            DiskOp::Replace { first, frame } | DiskOp::Overwrite { first, frame } => {
                let idx = ring.partition_point(|(f, _)| *f < first);
                if ring.get(idx).is_some_and(|(f, _)| *f == first) {
                    ring[idx].1 = frame;
                } else {
                    ring.insert(idx, (first, frame));
                }
                DiskDone::Done
            }
            DiskOp::Truncate { after } => {
                while ring.back().is_some_and(|(f, _)| *f > after) {
                    ring.pop_back();
                }
                DiskDone::Done
            }
            DiskOp::Remove { first, last } => {
                ring.retain(|(f, _)| !(first..=last).contains(f));
                DiskDone::Done
            }
            DiskOp::Read { first } => {
                let idx = ring.partition_point(|(f, _)| *f < first);
                let found = ring
                    .get(idx)
                    .filter(|(f, _)| *f == first)
                    .map(|(_, b)| b.clone());
                DiskDone::Read(found)
            }
            DiskOp::Release { upto } => {
                while let Some((_, bytes)) = ring.front() {
                    let last = decode_batch_header(bytes).map(|h| h.last().0).unwrap_or(0);
                    if last <= upto {
                        ring.pop_front();
                    } else {
                        break;
                    }
                }
                DiskDone::Done
            }
            DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _) => DiskDone::Done,
            DiskOp::SnapRead { .. } => DiskDone::Chunk {
                total: 0,
                bytes: Bytes::new(),
            },
            DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => DiskDone::Refused,
        }
    }
}

struct RoleCluster {
    nodes: [RoleNode; 3],
    primary: usize,
    backup: usize,
    other_backup: usize,
    now: u64,
    next_token: u64,
    /// Pre-allocated scratch buffers so routing messages never allocates in
    /// measured slices.
    sent: Vec<(usize, Message)>,
    disk_ops: Vec<DiskOp>,
}

impl RoleCluster {
    fn boot(log_capacity: usize) -> RoleCluster {
        let mut nodes = [
            RoleNode::new(0, log_capacity),
            RoleNode::new(1, log_capacity),
            RoleNode::new(2, log_capacity),
        ];
        let mut now = 0u64;
        let mut wire: VecDeque<(usize, Message)> = VecDeque::with_capacity(64);
        let mut disk: [VecDeque<DiskOp>; 3] = [
            VecDeque::with_capacity(16),
            VecDeque::with_capacity(16),
            VecDeque::with_capacity(16),
        ];

        for (i, node) in nodes.iter_mut().enumerate() {
            for o in node.out.drain(..) {
                match o {
                    Output::Send { to, message } => wire.push_back((usize::from(to), message)),
                    Output::Disk(op) => disk[i].push_back(op),
                    _ => {}
                }
            }
        }

        let mut primary = None;
        for _ in 0..4_000 {
            while let Some((to, msg)) = wire.pop_front() {
                let n = &mut nodes[to];
                n.replica.receive(now, msg, &mut n.out);
                n.member.after(&mut n.replica, &mut n.out, &mut |_, _| {});
                for o in n.out.drain(..) {
                    match o {
                        Output::Send { to: dst, message } => {
                            wire.push_back((usize::from(dst), message));
                        }
                        Output::Disk(op) => disk[to].push_back(op),
                        _ => {}
                    }
                }
            }
            for (i, disk_q) in disk.iter_mut().enumerate() {
                while let Some(op) = disk_q.pop_front() {
                    let done = nodes[i].apply_disk_op(op);
                    let n = &mut nodes[i];
                    n.replica.disk_done(now, done, &mut n.out);
                    n.member.after(&mut n.replica, &mut n.out, &mut |_, _| {});
                    for o in n.out.drain(..) {
                        match o {
                            Output::Send { to: dst, message } => {
                                wire.push_back((usize::from(dst), message));
                            }
                            Output::Disk(op) => disk_q.push_back(op),
                            _ => {}
                        }
                    }
                }
            }
            for node in &mut nodes {
                if node.replica.role() == Role::Primary
                    && node.member.wants_core(&node.replica).is_some()
                {
                    let core = Core::new(Arc::new(Ledger), 0, 1_000, 1 << 20);
                    assert!(node.member.promote(&node.replica, core, ()).unwrap());
                }
            }
            primary = nodes
                .iter()
                .position(|n| n.replica.role() == Role::Primary && n.member.engine().is_some());
            let backups_ready = nodes
                .iter()
                .filter(|n| n.replica.role() == Role::Backup)
                .count()
                == 2;
            if primary.is_some()
                && backups_ready
                && wire.is_empty()
                && disk.iter().all(VecDeque::is_empty)
            {
                break;
            }
            now += 10 * MS;
            for (i, node) in nodes.iter_mut().enumerate() {
                node.replica.tick(now, &mut node.out);
                node.member
                    .after(&mut node.replica, &mut node.out, &mut |_, _| {});
                for o in node.out.drain(..) {
                    match o {
                        Output::Send { to: dst, message } => {
                            wire.push_back((usize::from(dst), message));
                        }
                        Output::Disk(op) => disk[i].push_back(op),
                        _ => {}
                    }
                }
            }
        }

        let primary = primary.expect("3-node role cluster elected and promoted a primary");
        let backup = (primary + 1) % 3;
        let other_backup = (primary + 2) % 3;
        RoleCluster {
            nodes,
            primary,
            backup,
            other_backup,
            now,
            next_token: 1,
            sent: Vec::with_capacity(16),
            disk_ops: Vec::with_capacity(16),
        }
    }

    /// Runs one full replicated command end-to-end across the 3 replicas and
    /// returns `(primary_allocs, backup_allocs)` when `measure` is `true`.
    fn run_one(&mut self, key: &[u8], measure: bool) -> (u64, u64) {
        let token = self.next_token;
        self.next_token += 1;
        let caller = Caller::key(key);
        let now = self.now;
        let p = self.primary;
        let b1 = self.backup;
        let b2 = self.other_backup;

        let mut primary_allocs = 0u64;
        let mut backup_allocs = 0u64;

        // Step 1: Primary decides command, builds batch, emits Append + Prepares.
        self.sent.clear();
        self.disk_ops.clear();
        if measure {
            ALLOCATOR.start_here();
        }
        {
            let node = &mut self.nodes[p];
            node.member
                .command(token, &caller, None, Command::Deposit(1));
            node.member
                .after(&mut node.replica, &mut node.out, &mut |_, _| {});
            for o in node.out.drain(..) {
                match o {
                    Output::Send { to, message } => self.sent.push((usize::from(to), message)),
                    Output::Disk(op) => self.disk_ops.push(op),
                    _ => {}
                }
            }
        }
        if measure {
            primary_allocs += ALLOCATOR.stop();
        }

        // Complete primary's disk write (outside allocation count so only
        // replica/engine code is measured, not the test ring).
        let mut p_done = false;
        for op in self.disk_ops.drain(..) {
            assert_eq!(self.nodes[p].apply_disk_op(op), DiskDone::Done);
            p_done = true;
        }
        assert!(p_done, "primary must emit a disk append for each command");

        // Route primary's Prepares to backup 1 (measured) and backup 2 (unmeasured).
        let mut ok_for_primary: Vec<Message> = Vec::with_capacity(4);
        let mut b1_msg: Option<Message> = None;
        let mut b2_msg: Option<Message> = None;
        for (to, msg) in self.sent.drain(..) {
            if to == b1 {
                b1_msg = Some(msg);
            } else if to == b2 {
                b2_msg = Some(msg);
            }
        }

        // Step 2: Measured backup receives Prepare, writes durably, emits
        // PrepareOk, and applies the committed prefix to its Standby.
        if let Some(msg) = b1_msg {
            self.disk_ops.clear();
            if measure {
                ALLOCATOR.start_here();
            }
            {
                let node = &mut self.nodes[b1];
                node.replica.receive(now, msg, &mut node.out);
                for o in node.out.drain(..) {
                    match o {
                        Output::Disk(op) => self.disk_ops.push(op),
                        Output::Send { to, message } if usize::from(to) == p => {
                            self.sent.push((p, message));
                        }
                        _ => {}
                    }
                }
            }
            if measure {
                backup_allocs += ALLOCATOR.stop();
            }

            let mut b1_dones = 0usize;
            for op in self.disk_ops.drain(..) {
                assert_eq!(self.nodes[b1].apply_disk_op(op), DiskDone::Done);
                b1_dones += 1;
            }

            if measure {
                ALLOCATOR.start_here();
            }
            {
                let node = &mut self.nodes[b1];
                for _ in 0..b1_dones {
                    node.replica.disk_done(now, DiskDone::Done, &mut node.out);
                }
                for o in node.out.drain(..) {
                    if let Output::Send { to, message } = o
                        && usize::from(to) == p
                    {
                        self.sent.push((p, message));
                    }
                }
                node.point.set_first(node.replica.base().next());
                node.point.set(node.replica.readable());
                let _ = node.standby.step().expect("backup standby applies");
            }
            if measure {
                backup_allocs += ALLOCATOR.stop();
            }
            for (_, m) in self.sent.drain(..) {
                ok_for_primary.push(m);
            }
        }

        // Step 2b: Second backup mirrors in lockstep (unmeasured).
        if let Some(msg) = b2_msg {
            self.disk_ops.clear();
            {
                let node = &mut self.nodes[b2];
                node.replica.receive(now, msg, &mut node.out);
                for o in node.out.drain(..) {
                    match o {
                        Output::Disk(op) => self.disk_ops.push(op),
                        Output::Send { to, message } if usize::from(to) == p => {
                            ok_for_primary.push(message);
                        }
                        _ => {}
                    }
                }
            }
            let b2_dones = self.disk_ops.len();
            for op in self.disk_ops.drain(..) {
                assert_eq!(self.nodes[b2].apply_disk_op(op), DiskDone::Done);
            }
            let node = &mut self.nodes[b2];
            for _ in 0..b2_dones {
                node.replica.disk_done(now, DiskDone::Done, &mut node.out);
            }
            for o in node.out.drain(..) {
                if let Output::Send { to, message } = o
                    && usize::from(to) == p
                {
                    ok_for_primary.push(message);
                }
            }
            node.point.set_first(node.replica.base().next());
            node.point.set(node.replica.readable());
            let _ = node.standby.step().expect("backup 2 standby applies");
        }

        // Step 3: Primary settles its own disk write and processes backups'
        // PrepareOk replies (`Replica::try_commit`), commits, and releases the
        // accepted outcome.
        let mut accepted = false;
        self.disk_ops.clear();
        if measure {
            ALLOCATOR.start_here();
        }
        {
            let node = &mut self.nodes[p];
            node.replica.disk_done(now, DiskDone::Done, &mut node.out);
            for msg in ok_for_primary.drain(..) {
                node.replica.receive(now, msg, &mut node.out);
            }
            node.member
                .after(&mut node.replica, &mut node.out, &mut |_, _| {});
            for o in node.out.drain(..) {
                if let Output::Disk(op) = o {
                    self.disk_ops.push(op);
                }
            }
            while let Some((t, outcome)) = node.member.next_outcome() {
                assert_eq!(t, token);
                assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
                accepted = true;
            }
        }
        if measure {
            primary_allocs += ALLOCATOR.stop();
        }
        assert!(accepted, "primary must commit and accept each command");

        // Drain any incidental superblock write emitted by commit_every.
        for op in self.disk_ops.drain(..) {
            let done = self.nodes[p].apply_disk_op(op);
            let node = &mut self.nodes[p];
            node.replica.disk_done(now, done, &mut node.out);
            node.member
                .after(&mut node.replica, &mut node.out, &mut |_, _| {});
            node.out.clear();
        }

        (primary_allocs, backup_allocs)
    }

    fn run_window(&mut self, keys: &[String], count: usize, measure: bool) -> (u64, u64) {
        let (mut primary_total, mut backup_total) = (0u64, 0u64);
        for i in 0..count {
            let (p, b) = self.run_one(keys[i % keys.len()].as_bytes(), measure);
            primary_total += p;
            backup_total += b;
        }
        (primary_total, backup_total)
    }

    /// Releases every replica's log up to `upto` (exercising `VecDeque::release_to`).
    fn release_all_to(&mut self, upto: Lsn) {
        let now = self.now;
        for node in &mut self.nodes {
            node.replica.snapshot_saved(upto);
            for _ in 0..64 {
                if node.replica.base() >= upto {
                    break;
                }
                node.replica.release(now, upto, &mut node.out);
                let mut ops = VecDeque::new();
                for o in node.out.drain(..) {
                    if let Output::Disk(op) = o {
                        ops.push_back(op);
                    }
                }
                if ops.is_empty() {
                    break;
                }
                while let Some(op) = ops.pop_front() {
                    let done = node.apply_disk_op(op);
                    node.replica.disk_done(now, done, &mut node.out);
                    for o in node.out.drain(..) {
                        if let Output::Disk(next) = o {
                            ops.push_back(next);
                        }
                    }
                }
            }
            node.member
                .after(&mut node.replica, &mut node.out, &mut |_, _| {});
            node.out.clear();
        }
    }
}

// ---- Part 2: full 3-node live Runtime with SegmentStore + loopback TcpLinks

fn fast_disk(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn tune_runtime_group(c: &mut ReplicaConfig) {
    c.heartbeat = 50 * MS;
    c.election_timeout = 1_500 * MS;
    c.request_timeout = 100 * MS;
    c.scrub_interval = 0;
    c.trim_after = 0;
    c.max_batches = 65_536;
    c.max_batch_bytes = 64 << 10;
    c.commit_every = 256;
    c.release_step = 1_024;
}

fn configure_runtime_node(c: &mut RuntimeConfig) {
    c.snapshot_every = 4_000;
}

fn start_three_node_runtime() -> (Vec<SimDisk>, Vec<Arc<TcpLinks>>, Vec<Runtime<Ledger>>) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind loopback peer port"))
        .collect();
    let peers: Vec<SocketAddr> = listeners
        .iter()
        .map(|l| l.local_addr().expect("local addr"))
        .collect();
    let link_cfg = LinkConfig {
        keep_alive: Duration::ZERO,
        rdma: RdmaConfig {
            mode: RdmaMode::Off,
            ..RdmaConfig::default()
        },
        ..LinkConfig::default()
    };

    let disks: Vec<SimDisk> = (0..3).map(|i| fast_disk(500 + i as u64)).collect();
    let links: Vec<Arc<TcpLinks>> = listeners
        .into_iter()
        .enumerate()
        .map(|(me, listener)| {
            Arc::new(
                TcpLinks::new(me as u16, listener, peers.clone(), link_cfg)
                    .expect("create TcpLinks"),
            )
        })
        .collect();

    let runtimes: Vec<Runtime<Ledger>> = (0..3)
        .map(|me| {
            let mut group = GroupConfig::new(CLUSTER_ID, me as u16, 3, GROUP_SEED)
                .with_segments()
                .with_segment_bytes(512 << 10)
                .with_reuse_segments(4);
            group.new_group = true;
            group.tune = tune_runtime_group;
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(configure_runtime_node)
                .storage(DirStorage::new(disks[me].dir("node")))
                .group(group, links[me].clone())
                .start()
                .expect("start group runtime")
        })
        .collect();

    (disks, links, runtimes)
}

fn find_primary(runtimes: &[Runtime<Ledger>]) -> usize {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0usize;
    loop {
        assert!(
            Instant::now() < deadline,
            "3-node group did not elect a primary in time"
        );
        let handle = runtimes[at].handle();
        let outcome = handle
            .command("probe", Command::Deposit(1))
            .wait_timeout(PATIENCE)
            .ok()
            .expect("probe timed out");
        match outcome {
            Outcome::Accepted { .. } => return at,
            Outcome::Refused(r) if r.code == RefusalCode::NotLeader => match r.leader {
                Some(leader)
                    if usize::from(leader) < runtimes.len() && usize::from(leader) != at =>
                {
                    at = usize::from(leader);
                }
                _ => {
                    at = (at + 1) % runtimes.len();
                    std::thread::sleep(Duration::from_millis(10));
                }
            },
            Outcome::Refused(r) if r.code == RefusalCode::Overloaded => {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => panic!("unexpected probe outcome: {other:?}"),
        }
    }
}

fn run_pipelined(
    handle: &Handle<Ledger>,
    keys: &[String],
    waiting: &mut VecDeque<Call<Outcome<Ledger>>>,
    count: usize,
) {
    for i in 0..count {
        if waiting.len() == DEPTH {
            let outcome = waiting
                .pop_front()
                .expect("call waiting")
                .wait_timeout(PATIENCE)
                .ok()
                .expect("replicated command timed out");
            assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
        }
        let key = keys[i % keys.len()].as_str();
        waiting.push_back(handle.command(key, Command::Deposit(1)));
    }
    while let Some(call) = waiting.pop_front() {
        let outcome = call
            .wait_timeout(PATIENCE)
            .ok()
            .expect("replicated command timed out");
        assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
    }
}

fn group_stats_of(runtime: &Runtime<Ledger>) -> GroupStats {
    *runtime
        .handle()
        .stats_snapshot(0)
        .expect("partition 0 stats")
        .group
        .expect("group stats")
}

/// Waits until every node's snapshot follower has caught up to its committed
/// log (`records == 0`) and, when `min_snapshot` is set, has saved and noted
/// a durable snapshot at or past `min_snapshot` so asynchronous snapshot and
/// log-release work settles before starting the next allocation window.
fn wait_followers_settled(runtimes: &[Runtime<Ledger>], min_snapshot: Option<Lsn>) {
    let deadline = Instant::now() + PATIENCE;
    let mut prev_disk: Option<Vec<(u64, u64, u64, u64)>> = None;
    let mut stable_ticks = 0u8;
    loop {
        let settled = runtimes.iter().all(|rt| {
            let caught_up = rt.handle().stats_snapshot(0).is_some_and(|stats| {
                stats
                    .followers
                    .iter()
                    .any(|f| f.kind == FollowerKind::Snapshot && f.records == 0)
            });
            let snap_ok = match min_snapshot {
                None => true,
                Some(target) => rt
                    .group_time_note(0)
                    .and_then(|note| note.noted)
                    .is_some_and(|(lsn, _)| lsn >= target),
            };
            caught_up && snap_ok
        });
        if settled {
            let cur_disk: Vec<(u64, u64, u64, u64)> = runtimes
                .iter()
                .map(|rt| {
                    let g = group_stats_of(rt);
                    (
                        g.disk.appends,
                        g.disk.others,
                        g.disk.segments.segments_zeroed,
                        g.disk.segments.segments_reused,
                    )
                })
                .collect();
            if prev_disk.as_ref() == Some(&cur_disk) {
                stable_ticks += 1;
                if stable_ticks >= 3 {
                    return;
                }
            } else {
                prev_disk = Some(cur_disk);
                stable_ticks = 0;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for all 3 nodes' disk/release work to settle (min_snapshot={min_snapshot:?})"
            );
            std::thread::sleep(Duration::from_millis(60));
            continue;
        }
        prev_disk = None;
        stable_ticks = 0;
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all 3 nodes' snapshot followers to settle (min_snapshot={min_snapshot:?})"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn replicated_commands_allocate_constantly_across_short_and_long_logs() {
    let keys: Vec<String> = (0..KEYS).map(|i| format!("k{i}")).collect();

    // ---- Part 1: Isolated Primary & Backup allocation criterion across 20x log growth
    const ROLE_WARMUP: usize = 500;
    const ROLE_WINDOW: usize = 1_000;
    const ROLE_ADVANCE: usize = 18_500;
    const ROLE_LOG_CAP: usize = 32_768;

    let mut cluster = RoleCluster::boot(ROLE_LOG_CAP);
    let _ = cluster.run_window(&keys, ROLE_WARMUP, false);

    // Short log (~500 -> ~1,500 entries).
    let (primary_short, backup_short) = cluster.run_window(&keys, ROLE_WINDOW, true);
    let short_batches = cluster.nodes[cluster.primary].replica.batches().count();

    // Advance log to >= 20,000 unreleased entries to stress log indexing and
    // `Replica::try_commit` across a 20x longer log.
    let _ = cluster.run_window(&keys, ROLE_ADVANCE, false);
    let long_batches_before = cluster.nodes[cluster.primary].replica.batches().count();
    assert!(
        long_batches_before >= 20_000,
        "expected long log >= 20,000 batches, got {long_batches_before}"
    );

    // Long log (~20,000 -> ~21,000 entries).
    let (primary_long, backup_long) = cluster.run_window(&keys, ROLE_WINDOW, true);
    assert!(
        cluster.nodes[cluster.backup].standby.core().applied().0 >= 20_000,
        "backup standby should have applied >= 20,000 committed records, got {:?}",
        cluster.nodes[cluster.backup].standby.core().applied()
    );

    // Release 20,000 entries (exercises `VecDeque::release_to`) and re-measure.
    let release_target = Lsn(20_000);
    cluster.release_all_to(release_target);
    assert!(
        cluster.nodes[cluster.primary].replica.base() >= release_target,
        "primary log release did not reach {release_target:?} (base={:?})",
        cluster.nodes[cluster.primary].replica.base()
    );
    let (primary_post_release, backup_post_release) = cluster.run_window(&keys, ROLE_WINDOW, true);

    let p_short_per = primary_short as f64 / ROLE_WINDOW as f64;
    let p_long_per = primary_long as f64 / ROLE_WINDOW as f64;
    let p_post_per = primary_post_release as f64 / ROLE_WINDOW as f64;
    let b_short_per = backup_short as f64 / ROLE_WINDOW as f64;
    let b_long_per = backup_long as f64 / ROLE_WINDOW as f64;
    let b_post_per = backup_post_release as f64 / ROLE_WINDOW as f64;

    println!(
        "group_allocs [role=primary] short({short_batches} batches)={primary_short} ({p_short_per:.3}/cmd) \
         long({long_batches_before} batches)={primary_long} ({p_long_per:.3}/cmd) \
         post_release={primary_post_release} ({p_post_per:.3}/cmd)"
    );
    println!(
        "group_allocs [role=backup]  short({short_batches} batches)={backup_short} ({b_short_per:.3}/cmd) \
         long({long_batches_before} batches)={backup_long} ({b_long_per:.3}/cmd) \
         post_release={backup_post_release} ({b_post_per:.3}/cmd)"
    );

    let primary_cap = (ROLE_WINDOW as u64 * MAX_PRIMARY_ROLE_ALLOCS_PER_KCMD) / 1_000;
    let backup_cap = (ROLE_WINDOW as u64 * MAX_BACKUP_ROLE_ALLOCS_PER_KCMD) / 1_000;
    assert!(
        primary_short <= primary_cap
            && primary_long <= primary_cap
            && primary_post_release <= primary_cap,
        "primary role allocations exceeded O(1) ceiling ({MAX_PRIMARY_ROLE_ALLOCS_PER_KCMD}/kcmd): \
         short={primary_short}, long={primary_long}, post_release={primary_post_release}"
    );
    assert!(
        backup_short <= backup_cap
            && backup_long <= backup_cap
            && backup_post_release <= backup_cap,
        "backup role allocations exceeded O(1) ceiling ({MAX_BACKUP_ROLE_ALLOCS_PER_KCMD}/kcmd): \
         short={backup_short}, long={backup_long}, post_release={backup_post_release}"
    );

    let growth_slack = (ROLE_WINDOW as u64 / 5) + 32;
    assert!(
        primary_long <= primary_short + growth_slack,
        "primary allocations grew with log length: short={primary_short} ({p_short_per:.3}/cmd) \
         vs long={primary_long} ({p_long_per:.3}/cmd)"
    );
    assert!(
        backup_long <= backup_short + growth_slack,
        "backup allocations grew with log length: short={backup_short} ({b_short_per:.3}/cmd) \
         vs long={backup_long} ({b_long_per:.3}/cmd)"
    );
    assert!(
        primary_post_release <= primary_short + growth_slack,
        "primary allocations grew after log release: short={primary_short} vs post_release={primary_post_release}"
    );
    assert!(
        backup_post_release <= backup_short + growth_slack,
        "backup allocations grew after log release: short={backup_short} vs post_release={backup_post_release}"
    );
    drop(cluster);

    // ---- Part 2: Live 3-node Runtime (SegmentStore + loopback TcpLinks)
    // With `snapshot_every = 4_000`, short window covers LSN ~1,001..3,001,
    // advance covers ~3,001..17,001 (crossing snapshots and log releases at
    // 4k, 8k, 12k, 16k), and long window covers ~17,001..19,001 without a
    // snapshot boundary inside either measured window.
    const RT_WARMUP: usize = 1_000;
    const RT_WINDOW: usize = 2_000;
    const RT_ADVANCE: usize = 14_000;

    let (_disks, links, runtimes) = start_three_node_runtime();
    let primary_idx = find_primary(&runtimes);
    let primary_handle = runtimes[primary_idx].handle();
    let mut waiting = VecDeque::with_capacity(DEPTH);

    // Warm up links, segment stores, standby followers, and handle call slots.
    run_pipelined(&primary_handle, &keys, &mut waiting, RT_WARMUP);
    wait_followers_settled(&runtimes, None);

    // Short-log steady-state window (~1,001 -> ~3,001 committed commands).
    let stats_before_short: Vec<GroupStats> = runtimes.iter().map(group_stats_of).collect();
    let live_before_short = ALLOCATOR.bytes();
    ALLOCATOR.start();
    run_pipelined(&primary_handle, &keys, &mut waiting, RT_WINDOW);
    let short_allocs = ALLOCATOR.stop();
    let live_after_short = ALLOCATOR.bytes();
    let short_deltas: Vec<GroupStats> = runtimes
        .iter()
        .zip(&stats_before_short)
        .map(|(rt, before)| group_stats_of(rt).since(before))
        .collect();
    let short_delta = &short_deltas[primary_idx];

    // Advance by 14,000 commands (crossing snapshots and log releases at
    // 4k, 8k, 12k, 16k -> ~17,001 committed commands) and wait for all 3 nodes'
    // asynchronous snapshot/release work to settle before measuring.
    run_pipelined(&primary_handle, &keys, &mut waiting, RT_ADVANCE);
    wait_followers_settled(&runtimes, Some(Lsn(16_000)));

    // Long-log steady-state window (~17,001 -> ~19,001 committed commands).
    let stats_before_long: Vec<GroupStats> = runtimes.iter().map(group_stats_of).collect();
    let live_before_long = ALLOCATOR.bytes();
    ALLOCATOR.start();
    run_pipelined(&primary_handle, &keys, &mut waiting, RT_WINDOW);
    let long_allocs = ALLOCATOR.stop();
    // Wait for background segment zeroing/release work triggered during the
    // window to finish before sampling retained steady-state heap bytes.
    wait_followers_settled(&runtimes, None);
    let live_after_long = ALLOCATOR.bytes();
    let long_deltas: Vec<GroupStats> = runtimes
        .iter()
        .zip(&stats_before_long)
        .map(|(rt, before)| group_stats_of(rt).since(before))
        .collect();
    let long_delta = &long_deltas[primary_idx];

    let short_per_cmd = short_allocs as f64 / RT_WINDOW as f64;
    let long_per_cmd = long_allocs as f64 / RT_WINDOW as f64;
    let short_rounds = short_delta.hand.rounds.max(1);
    let long_rounds = long_delta.hand.rounds.max(1);
    let short_per_round = short_allocs as f64 / short_rounds as f64;
    let long_per_round = long_allocs as f64 / long_rounds as f64;
    let long_heap_growth = live_after_long.saturating_sub(live_before_long);

    let sum_deltas = |deltas: &[GroupStats]| -> GroupStats {
        let mut total = GroupStats::default();
        for d in deltas {
            total.add(d);
        }
        total
    };
    let short_all = sum_deltas(&short_deltas);
    let long_all = sum_deltas(&long_deltas);

    println!(
        "group_allocs [3-node runtime] short={short_allocs} ({short_per_cmd:.3}/cmd, \
         {short_rounds} rounds, {short_per_round:.2}/round, live_bytes={live_before_short}->{live_after_short}, \
         appends={} others={} rlists={} sent={} deliv={} seg_zero={} seg_reuse={} waits={})",
        short_all.disk.appends,
        short_all.disk.others,
        short_all.disk.reader_lists,
        short_all.hand.sent,
        short_all.hand.delivered,
        short_all.disk.segments.segments_zeroed,
        short_all.disk.segments.segments_reused,
        short_all.disk.segments.step_waits,
    );
    println!(
        "group_allocs [3-node runtime] long={long_allocs} ({long_per_cmd:.3}/cmd, \
         {long_rounds} rounds, {long_per_round:.2}/round, live_bytes={live_before_long}->{live_after_long}, \
         appends={} others={} rlists={} sent={} deliv={} seg_zero={} seg_reuse={} waits={})",
        long_all.disk.appends,
        long_all.disk.others,
        long_all.disk.reader_lists,
        long_all.hand.sent,
        long_all.hand.delivered,
        long_all.disk.segments.segments_zeroed,
        long_all.disk.segments.segments_reused,
        long_all.disk.segments.step_waits,
    );
    println!(
        "group_allocs [3-node links] primary_sent={} primary_dropped={}",
        links[primary_idx].stats().sent,
        links[primary_idx].stats().dropped,
    );

    let runtime_cap = RT_WINDOW as u64 * MAX_RUNTIME_ALLOCS_PER_CMD;
    assert!(
        short_allocs <= runtime_cap && long_allocs <= runtime_cap,
        "3-node runtime allocations exceeded O(1) ceiling ({MAX_RUNTIME_ALLOCS_PER_CMD}/cmd): \
         short={short_allocs} ({short_per_cmd:.3}/cmd), long={long_allocs} ({long_per_cmd:.3}/cmd)"
    );
    assert!(
        long_allocs <= short_allocs.saturating_mul(2) + (RT_WINDOW as u64 * 4),
        "3-node runtime allocations grew with log length: short={short_allocs} ({short_per_cmd:.3}/cmd) \
         vs long={long_allocs} ({long_per_cmd:.3}/cmd)"
    );
    assert!(
        long_heap_growth <= MAX_STEADY_HEAP_GROWTH_BYTES,
        "3-node runtime retained heap grew by {long_heap_growth} bytes across steady-state long window \
         (limit {MAX_STEADY_HEAP_GROWTH_BYTES})"
    );

    drop(primary_handle);
    for runtime in runtimes {
        runtime.shutdown();
    }

    // ---- Part 3: Live 3-node Runtime with high node IDs (1_000, 2_000, 3_000) vs (0, 1, 2)
    let measure_ids = |ids: [u16; 3], seed_base: u64| -> u64 {
        let listeners: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind loopback peer port"))
            .collect();
        let addrs: Vec<SocketAddr> = listeners
            .iter()
            .map(|l| l.local_addr().expect("local addr"))
            .collect();
        let link_cfg = LinkConfig {
            keep_alive: Duration::ZERO,
            rdma: RdmaConfig {
                mode: RdmaMode::Off,
                ..RdmaConfig::default()
            },
            ..LinkConfig::default()
        };
        let members: Vec<zr_cluster::Member> = ids
            .iter()
            .zip(&addrs)
            .map(|(&id, addr)| {
                zr_cluster::Member::new(
                    id,
                    0,
                    vec![
                        zr_cluster::MemberAddress::new(
                            zr_cluster::AddressUse::Peer,
                            addr.to_string(),
                        )
                        .expect("peer addr"),
                    ],
                )
                .expect("cluster member")
            })
            .collect();
        let disks: Vec<SimDisk> = (0..3).map(|i| fast_disk(seed_base + i as u64)).collect();
        let links: Vec<Arc<TcpLinks>> = listeners
            .into_iter()
            .enumerate()
            .map(|(idx, listener)| {
                let l = Arc::new(
                    TcpLinks::listen(ids[idx], listener, link_cfg).expect("create TcpLinks"),
                );
                for (peer_idx, &peer_id) in ids.iter().enumerate() {
                    if peer_idx != idx {
                        zero_rs_runtime::PeerLinks::peer(
                            &*l,
                            peer_id,
                            Some(&addrs[peer_idx].to_string()),
                        );
                    }
                }
                l
            })
            .collect();
        let runtimes: Vec<Runtime<Ledger>> = (0..3)
            .map(|idx| {
                let mut group = GroupConfig::new(CLUSTER_ID + seed_base, ids[idx], 3, GROUP_SEED)
                    .with_formation_members(members.clone())
                    .with_segments()
                    .with_segment_bytes(512 << 10)
                    .with_reuse_segments(4);
                group.new_group = true;
                group.tune = tune_runtime_group;
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(configure_runtime_node)
                    .storage(DirStorage::new(disks[idx].dir("node")))
                    .group(group, links[idx].clone())
                    .start()
                    .expect("start high-id group runtime")
            })
            .collect();

        // Find primary using arbitrary node IDs.
        let deadline = Instant::now() + SETTLE;
        let mut at = 0usize;
        let primary_idx = loop {
            assert!(
                Instant::now() < deadline,
                "group {ids:?} did not elect primary"
            );
            let outcome = runtimes[at]
                .handle()
                .command("probe", Command::Deposit(1))
                .wait_timeout(PATIENCE)
                .ok()
                .expect("probe timed out");
            match outcome {
                Outcome::Accepted { .. } => break at,
                Outcome::Refused(r) if r.code == RefusalCode::NotLeader => match r.leader {
                    Some(leader) => {
                        if let Some(pos) = ids.iter().position(|&id| id == leader) {
                            at = pos;
                        } else {
                            at = (at + 1) % runtimes.len();
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                    None => {
                        at = (at + 1) % runtimes.len();
                        std::thread::sleep(Duration::from_millis(10));
                    }
                },
                Outcome::Refused(r) if r.code == RefusalCode::Overloaded => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => panic!("unexpected probe outcome: {other:?}"),
            }
        };

        // Verify zero-allocation `PeerLinks::version` lookups for every peer ID.
        ALLOCATOR.start_here();
        for &peer_id in &ids {
            let _ = zero_rs_runtime::PeerLinks::version(&*links[primary_idx], peer_id);
        }
        let version_lookup_allocs = ALLOCATOR.stop();
        assert_eq!(
            version_lookup_allocs, 0,
            "PeerLinks::version allocated for node IDs {ids:?}"
        );

        let handle = runtimes[primary_idx].handle();
        let mut waiting = VecDeque::with_capacity(DEPTH);
        run_pipelined(&handle, &keys, &mut waiting, 500);
        wait_followers_settled(&runtimes, None);

        ALLOCATOR.start();
        run_pipelined(&handle, &keys, &mut waiting, 1_000);
        let window_allocs = ALLOCATOR.stop();
        assert!(
            window_allocs <= 1_000 * MAX_RUNTIME_ALLOCS_PER_CMD,
            "group {ids:?} exceeded O(1) allocation ceiling: {window_allocs}"
        );

        drop(handle);
        for runtime in runtimes {
            runtime.shutdown();
        }
        window_allocs
    };

    let low_id_allocs = measure_ids([0, 1, 2], 700);
    let high_id_allocs = measure_ids([1_000, 2_000, 3_000], 800);
    println!(
        "group_allocs [node_ids] [0,1,2]={low_id_allocs} ({:.3}/cmd) vs [1000,2000,3000]={high_id_allocs} ({:.3}/cmd)",
        low_id_allocs as f64 / 1_000.0,
        high_id_allocs as f64 / 1_000.0,
    );
    assert!(
        high_id_allocs <= low_id_allocs.saturating_mul(2) + 4_000,
        "high node IDs [1000,2000,3000] allocated more than [0,1,2]: {high_id_allocs} vs {low_id_allocs}"
    );
}
