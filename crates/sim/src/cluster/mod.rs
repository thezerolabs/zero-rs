//! A replicated group in simulation: replicas of the cluster's core, each
//! with a store on a disk of its own, talking over a [`SimNet`], each with a
//! clock that runs at its own rate.
//!
//! [`ClusterWorld`] runs the group and keeps the history of what its
//! clients asked and were told. [`ClusterWorld::check`] holds a settled
//! group to the rules of [`ClusterRule`]: agreement, durability, recovery
//! from damage, and linearizable appends and reads. [`run_cluster`] drives a
//! group through a [`ClusterPlan`] of load and faults: crashes, processes
//! that die, partitions, stalls, damaged batches and superblocks, and
//! writes and syncs that fail. Damage and failures strike only the f
//! replicas the run marks as faulty (DX0520); crashes, partitions and
//! stalls strike anyone. Every choice comes from the seed.
//!
//! [`ClusterWorld::served`] makes a group that serves an application, and
//! [`run_served`] drives one: the engine runs on every replica, and the
//! engine's rules are held across failovers as well (DX0544).

mod history;
mod served;
mod store;

use std::collections::VecDeque;
use std::fmt;

use bytes::Bytes;
use zr_base::Rng;
use zr_base::crc::{crc32c, crc32c_append};
use zr_cluster::{Config, Counters, Message, Output, Replica, Role};
use zr_core::{Lsn, Nanos, Records, Refusal, RefusalCode};
use zr_io::{Faults, SimClock, SimDisk};
use zr_wal::batch::check_batch;

use crate::net::{NetFaults, NetStats, SimNet};
use history::{Batch, History, Read, Write, payload};
pub use history::{ClusterRule, ClusterViolation};
use served::Served;
pub use served::{CLUSTER_SNAP_DIR, ServedCounts};
pub use store::{
    BATCH_AT, BootStats, CLUSTER_LOG_DIR, CLUSTER_META_DIR, ReplicaStore, StoreStats, batch_file,
    batch_of,
};

/// The cluster id of every simulated group.
pub const SIM_CLUSTER: u64 = 0x5eed_c1a5;
const PARTITION: u32 = 0;
const MS: Nanos = 1_000_000;
/// The most messages kept for a stalled replica.
const INBOX: usize = 1 << 14;
/// The lines of the transcript kept.
const TRANSCRIPT: usize = 400;

/// How a simulated group is set up.
#[derive(Clone, Debug)]
pub struct ClusterConfig {
    /// The seed of every random choice.
    pub seed: u64,
    /// How many replicas: 1, 3, 5 and so on.
    pub replicas: u16,
    /// How the network misbehaves.
    pub net: NetFaults,
    /// What a crash does to writes that were not synced.
    pub disk: Faults,
    /// The shortest and longest time each phase of a disk operation takes.
    pub disk_latency: (Nanos, Nanos),
    /// Each replica's clock runs fast or slow by up to this many millionths.
    pub max_drift_ppm: u64,
    /// Each replica's clock starts up to this far from the others.
    pub max_offset: Nanos,
    /// Changes each replica's configuration after the simulator's timings
    /// are set.
    pub tune: fn(&mut Config),
}

fn as_is(_: &mut Config) {}

/// Why a group that serves an application takes no raw write or read.
fn not_raw() -> Refusal {
    Refusal::new(
        RefusalCode::BadMessage,
        "the group serves an application: only its engines write and read",
    )
}

impl ClusterConfig {
    /// A group of `replicas` on the default network, disk and clocks.
    pub fn new(seed: u64, replicas: u16) -> ClusterConfig {
        ClusterConfig {
            seed,
            replicas,
            net: NetFaults::default(),
            disk: Faults::default(),
            disk_latency: (10_000, 200_000),
            max_drift_ppm: 200_000,
            max_offset: 10_000 * MS,
            tune: as_is,
        }
    }

    /// The configuration of replica `i`: the core's, with timings that
    /// suit simulated time.
    pub fn replica(&self, i: u16) -> Config {
        let mut c = Config::new(
            SIM_CLUSTER,
            PARTITION,
            i,
            self.replicas,
            self.seed
                .wrapping_mul(0x9e37_79b9)
                .wrapping_add(u64::from(i)),
        );
        c.heartbeat = 10 * MS;
        c.election_timeout = 100 * MS;
        c.request_timeout = 20 * MS;
        c.scrub_interval = 2 * MS;
        c.max_batches = 1 << 14;
        (self.tune)(&mut c);
        c
    }
}

/// The load and the faults of a run. Chances are `(times, out of)`, drawn
/// once per step.
#[derive(Clone, Debug)]
pub struct ClusterPlan {
    /// Steps of load and faults, before the group is left to settle.
    pub steps: u64,
    /// How far each step moves the time.
    pub advance: (Nanos, Nanos),
    /// The chance of a write.
    pub write: (u64, u64),
    /// The chance of a read.
    pub read: (u64, u64),
    /// The chance that a replica's machine crashes: writes not synced are
    /// kept, lost or torn.
    pub crash: (u64, u64),
    /// The chance that a replica's process dies, with its machine up.
    pub kill: (u64, u64),
    /// How long a replica stays down.
    pub down_for: (Nanos, Nanos),
    /// The chance that a partition starts, when none holds.
    pub partition: (u64, u64),
    /// How long a partition holds.
    pub partition_for: (Nanos, Nanos),
    /// The chance that a replica stalls: it neither runs nor reads its
    /// messages, which wait for it.
    pub stall: (u64, u64),
    /// How long a stall lasts.
    pub stall_for: (Nanos, Nanos),
    /// How many replicas may suffer damage and failed writes: at most f.
    /// `None` draws it from the seed, f more often than not.
    pub damaged: Option<usize>,
    /// The chance that a byte of a batch file of a damaged replica flips.
    pub corrupt: (u64, u64),
    /// The chance that a byte of a damaged replica's superblock flips.
    pub damage_superblock: (u64, u64),
    /// The chance that the next write on a damaged replica's disk fails.
    pub fail_write: (u64, u64),
    /// The chance that the next sync on a damaged replica's disk fails.
    pub fail_sync: (u64, u64),
    /// How long the group may take to settle once the faults stop.
    pub settle_within: Nanos,
}

impl ClusterPlan {
    /// Load and time only.
    pub fn calm(steps: u64) -> ClusterPlan {
        ClusterPlan {
            steps,
            advance: (10_000, MS),
            write: (1, 3),
            read: (1, 5),
            crash: (0, 1),
            kill: (0, 1),
            down_for: (5 * MS, 300 * MS),
            partition: (0, 1),
            partition_for: (10 * MS, 500 * MS),
            stall: (0, 1),
            stall_for: (10 * MS, 400 * MS),
            damaged: Some(0),
            corrupt: (0, 1),
            damage_superblock: (0, 1),
            fail_write: (0, 1),
            fail_sync: (0, 1),
            settle_within: 30_000 * MS,
        }
    }
}

impl Default for ClusterPlan {
    /// Three thousand steps of everything, about one and a half seconds:
    /// often enough that faults overlap, and seldom enough that the group
    /// spends much of the time with a primary that can commit.
    fn default() -> ClusterPlan {
        ClusterPlan {
            crash: (1, 1000),
            kill: (1, 2000),
            partition: (1, 700),
            stall: (1, 1500),
            damaged: None,
            corrupt: (1, 60),
            damage_superblock: (1, 2000),
            fail_write: (1, 1500),
            fail_sync: (1, 1500),
            ..ClusterPlan::calm(3000)
        }
    }
}

/// What a run did, and how much of each kind of fault it met.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterReport {
    /// The seed.
    pub seed: u64,
    /// The number of replicas.
    pub replicas: u16,
    /// Simulated time, in nanoseconds.
    pub time: Nanos,
    /// Writes asked for, taken by a primary, and acknowledged.
    pub writes: [u64; 3],
    /// Reads asked for, taken by a primary, and answered.
    pub reads: [u64; 3],
    /// Batches in the settled log.
    pub batches: u64,
    /// The view the group settled in.
    pub view: u64,
    /// Machines that crashed.
    pub crashes: u64,
    /// Processes that died with their machine up.
    pub kills: u64,
    /// Starts of a replica, the first included.
    pub starts: u64,
    /// Starts that failed on a write or sync, and were tried again.
    pub failed_starts: u64,
    /// Partitions.
    pub partitions: u64,
    /// Stalls.
    pub stalls: u64,
    /// Bytes of batch files flipped.
    pub corruptions: u64,
    /// Bytes of superblocks flipped.
    pub superblock_damage: u64,
    /// Writes and syncs that failed on a disk.
    pub io_failures: u64,
    /// Replicas that stopped after a write or sync failed.
    pub stops: u64,
    /// What the replicas counted, over every start.
    pub view_changes: u64,
    /// Views started by their primary.
    pub views_started: u64,
    /// Recoveries with a nonce.
    pub recoveries: u64,
    /// Faulty batches repaired from a peer.
    pub repaired: u64,
    /// Batches truncated.
    pub truncated: u64,
    /// Batches found damaged while running.
    pub found_faulty: u64,
    /// Batches found faulty at a start.
    pub faulty_at_start: u64,
    /// Appends that never completed, dropped at a start.
    pub dropped_at_start: u64,
    /// Superblocks not trusted at a start.
    pub untrusted: u64,
    /// What the network did.
    pub net: NetStats,
    /// What the engines of a group that serves an application did, and
    /// what the checks of the engine's rules looked at.
    pub served: ServedCounts,
    /// A digest of everything that happened, which two runs of one seed
    /// share.
    pub digest: u64,
}

/// A run that broke rules: which, and the end of its transcript.
#[derive(Debug)]
pub struct ClusterFailure {
    /// The seed.
    pub seed: u64,
    /// What was broken.
    pub violations: Vec<ClusterViolation>,
    /// The last lines of the transcript.
    pub tail: String,
    /// What the run did up to then.
    pub report: ClusterReport,
}

impl ClusterFailure {
    /// Whether `rule` was broken.
    pub fn breaks(&self, rule: ClusterRule) -> bool {
        self.violations.iter().any(|v| v.rule == rule)
    }
}

impl fmt::Display for ClusterFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "seed {}, {} replicas: {} rule violation(s)",
            self.seed,
            self.report.replicas,
            self.violations.len()
        )?;
        for v in &self.violations {
            writeln!(f, "  {v}")?;
        }
        writeln!(f, "--- the last lines of the transcript ---")?;
        f.write_str(&self.tail)
    }
}

impl std::error::Error for ClusterFailure {}

struct Node {
    disk: SimDisk,
    replica: Option<Replica>,
    store: Option<ReplicaStore>,
    /// Down, to be started at this time.
    restart_at: Option<Nanos>,
    /// The machine restarts, losing its cache, before the replica starts.
    crash_first: bool,
    stalled_until: Option<Nanos>,
    inbox: VecDeque<(u16, Bytes)>,
    /// The replica's clock read `.1` at time `.0`, and runs fast or slow
    /// from there by `drift_ppm` millionths.
    clock_base: (Nanos, i128),
    drift_ppm: i64,
    damaged: bool,
    /// What earlier starts counted.
    counted: Counters,
    starts: u64,
}

fn add(sum: &mut Counters, c: &Counters) {
    sum.view_changes += c.view_changes;
    sum.views_started += c.views_started;
    sum.recoveries += c.recoveries;
    sum.truncated += c.truncated;
    sum.repaired += c.repaired;
    sum.found_faulty += c.found_faulty;
    sum.scrub_passes += c.scrub_passes;
    sum.anomalies += c.anomalies;
}

/// A replicated group in simulation.
pub struct ClusterWorld {
    cfg: ClusterConfig,
    n: usize,
    rng: Rng,
    now: Nanos,
    net: SimNet,
    nodes: Vec<Node>,
    history: History,
    out: Vec<Output>,
    encoded: Vec<u8>,
    next_op: u64,
    next_read: u64,
    report: ClusterReport,
    digest: u64,
    transcript: VecDeque<String>,
    /// The engine side, in a group that serves an application.
    served: Option<Box<Served>>,
}

impl ClusterWorld {
    /// A new group, its superblocks formatted and every replica started.
    pub fn new(cfg: ClusterConfig) -> ClusterWorld {
        ClusterWorld::build(cfg, false)
    }

    /// A new group that serves the reference ledger: every replica runs a
    /// member of the engine beside its core, with a standby that follows
    /// the committed log and saves snapshots in [`CLUSTER_SNAP_DIR`], and
    /// clients that send commands, queries and subscriptions take the
    /// place of the group's writes and reads (DX0544).
    pub fn served(cfg: ClusterConfig) -> ClusterWorld {
        ClusterWorld::build(cfg, true)
    }

    fn build(cfg: ClusterConfig, serve: bool) -> ClusterWorld {
        let n = cfg.replicas as usize;
        let mut rng = Rng::new(cfg.seed);
        let nodes: Vec<Node> = (0..n)
            .map(|_| {
                let disk = SimDisk::new(rng.next_u64(), SimClock::new(0));
                disk.set_faults(cfg.disk.clone());
                ReplicaStore::format(&disk, SIM_CLUSTER, PARTITION)
                    .expect("a disk with no faults armed formats");
                let drift = cfg.max_drift_ppm.min(900_000) as i64;
                Node {
                    disk,
                    replica: None,
                    store: None,
                    restart_at: None,
                    crash_first: false,
                    stalled_until: None,
                    inbox: VecDeque::new(),
                    clock_base: (0, i128::from(rng.below(cfg.max_offset + 1))),
                    drift_ppm: rng.range(0, 2 * drift as u64) as i64 - drift,
                    damaged: false,
                    counted: Counters::default(),
                    starts: 0,
                }
            })
            .collect();
        let net = SimNet::new(rng.next_u64(), n, cfg.net.clone());
        let served = serve.then(|| {
            let disks = nodes.iter().map(|node| node.disk.clone()).collect();
            Box::new(Served::new(rng.next_u64(), disks))
        });
        let mut world = ClusterWorld {
            n,
            rng,
            now: 0,
            net,
            nodes,
            history: History::new(n),
            out: Vec::new(),
            encoded: Vec::new(),
            next_op: 1,
            next_read: 1,
            report: ClusterReport {
                seed: cfg.seed,
                replicas: cfg.replicas,
                ..ClusterReport::default()
            },
            digest: 0xcbf2_9ce4_8422_2325,
            transcript: VecDeque::new(),
            served,
            cfg,
        };
        for i in 0..n {
            world.start(i);
        }
        world
    }

    // ----- Looking at it -----

    /// The configuration.
    pub fn config(&self) -> &ClusterConfig {
        &self.cfg
    }

    /// The time, in nanoseconds since the start.
    pub fn now(&self) -> Nanos {
        self.now
    }

    /// How many replicas may fail: f.
    pub fn faults(&self) -> usize {
        (self.n - 1) / 2
    }

    /// Replica `i`, while it runs.
    pub fn replica(&self, i: usize) -> Option<&Replica> {
        self.nodes[i].replica.as_ref()
    }

    /// Replica `i`'s disk.
    pub fn disk(&self, i: usize) -> &SimDisk {
        &self.nodes[i].disk
    }

    /// The replica that runs, is not stalled, and is the primary of the
    /// highest view among those that say they are.
    pub fn primary(&self) -> Option<usize> {
        (0..self.n)
            .filter(|&i| self.reachable(i))
            .filter_map(|i| {
                let r = self.nodes[i].replica.as_ref()?;
                (r.role() == Role::Primary).then_some((r.view(), i))
            })
            .max()
            .map(|(_, i)| i)
    }

    /// What replica `i` has counted over all its starts.
    pub fn counters(&self, i: usize) -> Counters {
        let mut c = self.nodes[i].counted.clone();
        if let Some(r) = &self.nodes[i].replica {
            add(&mut c, r.counters());
        }
        c
    }

    /// The violations seen so far.
    pub fn violations(&self) -> &[ClusterViolation] {
        &self.history.violations
    }

    /// The last `lines` lines of the transcript.
    pub fn tail(&self, lines: usize) -> String {
        let skip = self.transcript.len().saturating_sub(lines);
        let mut s = String::new();
        for line in self.transcript.iter().skip(skip) {
            s.push_str(line);
            s.push('\n');
        }
        s
    }

    /// What the run did so far.
    pub fn report(&self) -> ClusterReport {
        let mut r = self.report.clone();
        r.time = self.now;
        r.net = self.net.stats().clone();
        r.digest = self.digest;
        let mut c = Counters::default();
        for i in 0..self.n {
            add(&mut c, &self.counters(i));
        }
        r.view_changes = c.view_changes;
        r.views_started = c.views_started;
        r.recoveries = c.recoveries;
        r.repaired = c.repaired;
        r.truncated = c.truncated;
        r.found_faulty = c.found_faulty;
        r.io_failures = self
            .nodes
            .iter()
            .map(|n| {
                let s = n.disk.stats();
                s.failed_writes + s.failed_syncs
            })
            .sum();
        r.writes[0] = self.next_op - 1;
        r.writes[1] = self.history.writes.len() as u64;
        r.writes[2] = self
            .history
            .writes
            .iter()
            .filter(|w| w.acked.is_some())
            .count() as u64;
        r.reads[0] = self.next_read - 1;
        r.reads[1] = self.history.reads.len() as u64;
        r.reads[2] = self
            .history
            .reads
            .values()
            .filter(|r| r.answered.is_some())
            .count() as u64;
        r.served = self.served.as_ref().map(|s| s.counts()).unwrap_or_default();
        r
    }

    fn reachable(&self, i: usize) -> bool {
        self.nodes[i].stalled_until.is_none()
            && self.nodes[i]
                .replica
                .as_ref()
                .is_some_and(|r| r.role() != Role::Stopped)
    }

    /// Replica `i`'s clock at time `t`, which is never before the last
    /// change of its rate.
    fn local(&self, i: usize, t: Nanos) -> Nanos {
        let node = &self.nodes[i];
        let (t0, at) = node.clock_base;
        let dt = i128::from(t.saturating_sub(t0));
        let local = at + dt + dt * i128::from(node.drift_ppm) / 1_000_000;
        local.clamp(0, i128::from(Nanos::MAX)) as Nanos
    }

    /// What replica `i`'s clock reads now.
    pub fn clock(&self, i: usize) -> Nanos {
        self.local(i, self.now)
    }

    /// Makes replica `i`'s clock run fast or slow by `ppm` millionths from
    /// now on, down to a tenth of the true rate. It goes on from what it
    /// reads now, and never runs backwards.
    pub fn set_drift(&mut self, i: usize, ppm: i64) {
        let at = i128::from(self.local(i, self.now));
        let node = &mut self.nodes[i];
        node.clock_base = (self.now, at);
        node.drift_ppm = ppm.max(-900_000);
        self.note(|| format!("replica {i}: its clock runs {ppm} millionths off"));
    }

    fn note(&mut self, line: impl FnOnce() -> String) {
        if self.transcript.len() >= TRANSCRIPT {
            self.transcript.pop_front();
        }
        let t = self.now as f64 / MS as f64;
        self.transcript
            .push_back(format!("{t:>11.3} ms  {}", line()));
    }

    fn mix(&mut self, x: u64) {
        self.digest = (self.digest ^ x).wrapping_mul(0x0000_0100_0000_01b3);
    }

    // ----- Time -----

    /// Moves time on by `dt`: everything due by then happens in the order
    /// it is due, replicas due to start start, stalls due to end end, and
    /// every replica that runs has its timers checked.
    pub fn advance(&mut self, dt: Nanos) {
        let end = self.now + dt.max(1);
        self.run_until(end);
        self.now = end;
        for i in 0..self.n {
            if self.nodes[i].restart_at.is_some_and(|t| t <= end) {
                self.start(i);
            }
        }
        for i in 0..self.n {
            if self.nodes[i].stalled_until.is_some_and(|t| t <= end) {
                self.wake(i);
            }
        }
        for i in 0..self.n {
            if self.nodes[i].stalled_until.is_some() || self.nodes[i].replica.is_none() {
                continue;
            }
            let now = self.local(i, end);
            if let Some(r) = self.nodes[i].replica.as_mut() {
                r.tick(now, &mut self.out);
            }
            self.handle(i, end);
        }
    }

    /// Carries out every message delivery and disk step due by `end`, each
    /// at its time, or at once if its time has passed: a disk step held up
    /// by a stall comes due in the past.
    fn run_until(&mut self, end: Nanos) {
        loop {
            let net = self.net.next_due().filter(|&t| t <= end);
            let disk = (0..self.n)
                .filter(|&i| self.nodes[i].stalled_until.is_none())
                .filter_map(|i| {
                    let due = self.nodes[i].store.as_ref()?.due()?;
                    (due <= end).then_some((due, i))
                })
                .min();
            match (net, disk) {
                (Some(t), d) if d.is_none_or(|(dt, _)| t <= dt) => {
                    self.now = self.now.max(t);
                    if let Some((from, to, bytes)) = self.net.take_due(t) {
                        self.deliver(self.now, from, to, bytes);
                    }
                }
                (_, Some((t, i))) => {
                    self.now = self.now.max(t);
                    self.disk_step(i, self.now);
                }
                _ => return,
            }
        }
    }

    fn deliver(&mut self, t: Nanos, from: u16, to: u16, bytes: Bytes) {
        let i = to as usize;
        if self.nodes[i].replica.is_none() {
            return;
        }
        if self.nodes[i].stalled_until.is_some() {
            if self.nodes[i].inbox.len() < INBOX {
                self.nodes[i].inbox.push_back((from, bytes));
            }
            return;
        }
        self.receive(i, t, from, &bytes);
    }

    fn receive(&mut self, i: usize, t: Nanos, from: u16, bytes: &Bytes) {
        self.mix((u64::from(from) << 32) | i as u64);
        self.mix(u64::from(crc32c(bytes)));
        let message = match Message::decode(bytes) {
            Ok(m) => m,
            Err(e) => {
                self.history.broke(
                    ClusterRule::Anomaly,
                    format!("replica {i} could not decode a message from {from}: {e}"),
                );
                return;
            }
        };
        let now = self.local(i, t);
        if let Some(r) = self.nodes[i].replica.as_mut() {
            r.receive(now, message, &mut self.out);
            self.handle(i, t);
        }
    }

    fn disk_step(&mut self, i: usize, t: Nanos) {
        let done = self.nodes[i].store.as_mut().and_then(|s| s.advance(t));
        self.held(i);
        let Some(done) = done else {
            return;
        };
        self.mix(0xd15c ^ ((i as u64) << 8));
        let now = self.local(i, t);
        if let Some(r) = self.nodes[i].replica.as_mut() {
            r.disk_done(now, done, &mut self.out);
            self.handle(i, t);
        }
    }

    /// Carries out what replica `i` asked for at time `t`.
    fn handle(&mut self, i: usize, t: Nanos) {
        self.serve(i, t);
        let mut out = std::mem::take(&mut self.out);
        for o in out.drain(..) {
            match o {
                Output::Send { to, message } => {
                    self.encoded.clear();
                    message.encode(&mut self.encoded);
                    let bytes = Bytes::copy_from_slice(&self.encoded);
                    self.net.send(t, i as u16, to, bytes);
                }
                Output::Disk(op) => {
                    self.mix(0xd0 ^ ((i as u64) << 8));
                    if let Some(s) = self.nodes[i].store.as_mut() {
                        s.give(op, t);
                    }
                    self.held(i);
                }
                Output::Committed { lsn } => {
                    self.mix((lsn.0 << 8) | i as u64);
                    let ClusterWorld { nodes, history, .. } = self;
                    let Some(r) = nodes[i].replica.as_ref() else {
                        continue;
                    };
                    let hash = r.hash_at(lsn);
                    history.committed(i, lsn.0, hash, &|at| r.hash_at(Lsn(at)));
                }
                Output::ReadReady { id, lsn } => {
                    self.mix((id << 16) ^ lsn.0);
                    let hash = self.nodes[i].replica.as_ref().and_then(|r| r.hash_at(lsn));
                    let seq = self.history.next();
                    if let Some(read) = self.history.reads.get_mut(&id) {
                        read.answered = Some((seq, lsn.0, hash));
                    }
                }
                Output::ReadFailed { id, .. } => {
                    self.mix((id << 16) ^ 0xfa);
                }
                Output::Role { view, role } => {
                    self.mix((view << 8) ^ role as u64 ^ ((i as u64) << 4));
                    self.history.left(i);
                    if role == Role::Primary {
                        self.history.primary(i, view);
                    }
                    self.note(|| format!("replica {i}: view {view}, {role:?}"));
                    if role == Role::Stopped {
                        self.report.stops += 1;
                        let (lo, hi) = (MS, 50 * MS);
                        let after = self.rng.range(lo, hi);
                        let node = &mut self.nodes[i];
                        node.crash_first = true;
                        node.restart_at = Some(t + after);
                    }
                }
            }
        }
        self.out = out;
    }

    /// Hands what replica `i`'s store made durable, or stopped holding, to
    /// the engine side of a group that serves an application.
    fn held(&mut self, i: usize) {
        let Some(store) = self.nodes[i].store.as_mut() else {
            return;
        };
        let held = store.take_held();
        if let Some(s) = self.served.as_mut() {
            for h in held {
                s.held(i, h);
            }
        }
    }

    /// Runs the engine side of replica `i` after a call into the replica,
    /// at time `t`, before what the replica asked for is carried out. Each
    /// batch its engine hands the replica is a write of the history, known
    /// by its records (DX0544).
    fn serve(&mut self, i: usize, t: Nanos) {
        let Some(mut s) = self.served.take() else {
            return;
        };
        let now = self.local(i, t);
        let ClusterWorld {
            nodes,
            out,
            history,
            next_op,
            ..
        } = self;
        if let Some(r) = nodes[i].replica.as_mut() {
            for (first, count, digest) in s.after(i, now, t, r, out, history) {
                let last = first.0 + u64::from(count) - 1;
                let op = *next_op;
                *next_op += 1;
                let invoked = history.next();
                let hash = r.hash_at(Lsn(last)).unwrap_or(0);
                history.writes.push(Write {
                    op,
                    node: i,
                    first: first.0,
                    last,
                    hash,
                    count,
                    digest,
                    invoked,
                    acked: None,
                });
                history.engine.insert((first.0, hash), op);
                let w = history.writes.len() - 1;
                history.pending[i].push(w);
            }
        }
        for line in s.take_notes() {
            self.note(move || line);
        }
        let x = s.mixed();
        if x != 0 {
            self.mix(x);
        }
        self.served = Some(s);
    }

    // ----- Replicas going down and up -----

    /// Starts replica `i` from its disk, now. A start that fails on a
    /// write or a sync restarts the machine and is tried again later.
    fn start(&mut self, i: usize) {
        self.take_down(i);
        let node = &mut self.nodes[i];
        node.restart_at = None;
        if node.crash_first {
            node.crash_first = false;
            node.disk.crash();
            self.report.crashes += 1;
        }
        node.starts += 1;
        self.report.starts += 1;
        let seed = self.cfg.seed ^ ((i as u64) << 48) ^ (node.starts << 32);
        match ReplicaStore::boot(&node.disk, seed, self.cfg.disk_latency) {
            Err(e) => {
                self.report.failed_starts += 1;
                let node = &mut self.nodes[i];
                node.crash_first = true;
                node.restart_at = Some(self.now + 5 * MS);
                self.note(|| format!("replica {i}: start failed: {e}"));
            }
            Ok((store, boot, stats)) => {
                self.report.faulty_at_start += stats.faulty;
                self.report.dropped_at_start += stats.dropped;
                self.report.untrusted += stats.untrusted;
                let cfg = self.cfg.replica(i as u16);
                let now = self.local(i, self.now);
                let found = boot.batches.len();
                match Replica::new(cfg, boot, now, &mut self.out) {
                    Ok(r) => {
                        self.nodes[i].replica = Some(r);
                        self.nodes[i].store = Some(store);
                        self.held(i);
                        if let Some(s) = self.served.as_mut() {
                            s.started(i, &mut self.history);
                        }
                        self.note(|| {
                            format!(
                                "replica {i}: started with {found} batches, {} faulty, {} dropped, superblock {}",
                                stats.faulty,
                                stats.dropped,
                                if stats.untrusted > 0 { "not trusted" } else { "trusted" }
                            )
                        });
                        self.handle(i, self.now);
                    }
                    Err(e) => {
                        self.out.clear();
                        self.history.broke(
                            ClusterRule::Boot,
                            format!("replica {i} could not start from its disk: {e}"),
                        );
                    }
                }
            }
        }
    }

    /// Takes replica `i` down: what it held in memory is gone, and what
    /// its clients waited for has an unknown outcome.
    fn take_down(&mut self, i: usize) {
        let node = &mut self.nodes[i];
        if let Some(r) = node.replica.take() {
            add(&mut node.counted, r.counters());
        }
        node.store = None;
        node.stalled_until = None;
        node.inbox.clear();
        self.history.left(i);
        if let Some(s) = self.served.as_mut() {
            s.down(i);
        }
    }

    /// Crashes replica `i`'s machine: writes not synced are kept, lost or
    /// torn. It stays down until [`ClusterWorld::restart`].
    pub fn crash(&mut self, i: usize) {
        self.take_down(i);
        self.nodes[i].restart_at = None;
        self.nodes[i].crash_first = false;
        self.nodes[i].disk.crash();
        self.report.crashes += 1;
        self.mix(0xc4a5 ^ i as u64);
        self.note(|| format!("replica {i}: machine crashed"));
    }

    /// Kills replica `i`'s process. Its machine stays up, with whatever its
    /// cache holds. It stays down until [`ClusterWorld::restart`].
    pub fn kill(&mut self, i: usize) {
        self.take_down(i);
        self.nodes[i].restart_at = None;
        self.report.kills += 1;
        self.mix(0x4111 ^ i as u64);
        self.note(|| format!("replica {i}: process killed"));
    }

    /// Starts replica `i` again now, from its disk.
    pub fn restart(&mut self, i: usize) {
        self.start(i);
    }

    /// Starts replica `i` again once `after` has passed.
    pub fn restart_after(&mut self, i: usize, after: Nanos) {
        self.nodes[i].restart_at = Some(self.now + after);
    }

    /// Whether replica `i` is down.
    pub fn is_down(&self, i: usize) -> bool {
        self.nodes[i].replica.is_none()
    }

    /// Stalls replica `i` for `time`: it runs no timer and reads no message
    /// until then, and its messages wait.
    pub fn stall(&mut self, i: usize, time: Nanos) {
        if self.nodes[i].replica.is_none() {
            return;
        }
        self.nodes[i].stalled_until = Some(self.now + time);
        self.report.stalls += 1;
        self.mix(0x57a1 ^ i as u64);
        self.note(|| format!("replica {i}: stalled for {:.1} ms", time as f64 / MS as f64));
    }

    fn wake(&mut self, i: usize) {
        self.nodes[i].stalled_until = None;
        let inbox = std::mem::take(&mut self.nodes[i].inbox);
        self.note(|| format!("replica {i}: woke up with {} messages waiting", inbox.len()));
        let t = self.now;
        for (from, bytes) in inbox {
            if self.nodes[i].replica.is_none() || self.nodes[i].stalled_until.is_some() {
                break;
            }
            self.receive(i, t, from, &bytes);
        }
    }

    // ----- Links -----

    /// Cuts or restores the link from `from` to `to`, one way.
    pub fn cut(&mut self, from: usize, to: usize, cut: bool) {
        self.net.set_cut(from as u16, to as u16, cut);
    }

    /// Cuts or restores every link to and from replica `i`.
    pub fn isolate(&mut self, i: usize, cut: bool) {
        for j in 0..self.n {
            if j != i {
                self.cut(i, j, cut);
                self.cut(j, i, cut);
            }
        }
    }

    /// Restores every link.
    pub fn heal_links(&mut self) {
        self.net.heal();
    }

    // ----- Damage -----

    /// Flips the bits of `mask` in byte `offset` of the file of the batch
    /// that starts at `first` on replica `i`'s disk. Returns whether the
    /// byte exists.
    pub fn corrupt_batch(&mut self, i: usize, first: u64, offset: u64, mask: u8) -> bool {
        let hit = self.nodes[i]
            .disk
            .corrupt(CLUSTER_LOG_DIR, &batch_file(first), offset, mask);
        if hit {
            self.report.corruptions += 1;
            self.mix(0xbad ^ (first << 8) ^ i as u64);
            self.note(|| format!("replica {i}: byte {offset} of batch {first} flipped"));
        }
        hit
    }

    /// Flips the bits of `mask` in byte `offset` of replica `i`'s
    /// superblock.
    pub fn corrupt_superblock(&mut self, i: usize, offset: u64, mask: u8) -> bool {
        let hit =
            self.nodes[i]
                .disk
                .corrupt(CLUSTER_META_DIR, zr_wal::SUPERBLOCK_NAME, offset, mask);
        if hit {
            self.report.superblock_damage += 1;
            self.mix(0x5b ^ (offset << 8) ^ i as u64);
            self.note(|| format!("replica {i}: byte {offset} of the superblock flipped"));
        }
        hit
    }

    /// The first positions of the batches on replica `i`'s disk, in order.
    pub fn batch_files(&self, i: usize) -> Vec<u64> {
        let dir = self.nodes[i].disk.dir(CLUSTER_LOG_DIR);
        let mut firsts: Vec<u64> = dir
            .list()
            .unwrap_or_default()
            .iter()
            .filter_map(|name| batch_of(name))
            .collect();
        firsts.sort_unstable();
        firsts
    }

    // ----- Clients -----

    /// Asks replica `i` to append a batch of one to three records. Returns
    /// the position of its last record, or why it was refused. A group that
    /// serves an application refuses: its log is its engines'.
    pub fn write(&mut self, i: usize) -> Result<Lsn, Refusal> {
        if self.served.is_some() {
            return Err(not_raw());
        }
        let op = self.next_op;
        self.next_op += 1;
        if !self.reachable(i) {
            return Err(Refusal::new(
                RefusalCode::Stopped,
                "the replica cannot be reached",
            ));
        }
        let count = self.rng.range(1, 3) as u16;
        let mut records = Records::new();
        let mut digest = 0;
        for j in 0..count {
            let pad: u64 = if self.rng.chance(1, 4) {
                self.rng.range(200, 1400)
            } else {
                self.rng.below(40)
            };
            let p = payload(op, j, pad as usize);
            digest = crc32c_append(digest, &p);
            records.push(&p);
        }
        let invoked = self.history.next();
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        let result = r.submit(&records, &mut self.out);
        let hash = r.hash_at(r.head());
        match &result {
            Ok(last) => {
                self.mix((op << 16) ^ last.0);
                self.history.writes.push(Write {
                    op,
                    node: i,
                    first: last.0 + 1 - u64::from(count),
                    last: last.0,
                    hash: hash.unwrap_or(0),
                    count: u32::from(count),
                    digest,
                    invoked,
                    acked: None,
                });
                let w = self.history.writes.len() - 1;
                self.history.pending[i].push(w);
            }
            Err(_) => {
                self.history.refused.insert(op);
            }
        }
        self.handle(i, self.now);
        result
    }

    /// Asks replica `i` for a read. Returns its id, or why it was refused.
    /// A group that serves an application refuses: its engines' queries
    /// read through the replica themselves.
    pub fn read(&mut self, i: usize) -> Result<u64, Refusal> {
        if self.served.is_some() {
            return Err(not_raw());
        }
        let id = self.next_read;
        self.next_read += 1;
        if !self.reachable(i) {
            return Err(Refusal::new(
                RefusalCode::Stopped,
                "the replica cannot be reached",
            ));
        }
        let invoked = self.history.next();
        self.history.reads.insert(
            id,
            Read {
                node: i,
                invoked,
                answered: None,
            },
        );
        let now = self.local(i, self.now);
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        let result = r.read(now, id, &mut self.out);
        if result.is_err() {
            self.history.reads.remove(&id);
        }
        self.handle(i, self.now);
        result.map(|()| id)
    }

    /// Where read `id` was answered, if it was: the position it saw.
    pub fn read_answer(&self, id: u64) -> Option<Lsn> {
        self.history
            .reads
            .get(&id)
            .and_then(|r| r.answered)
            .map(|(_, at, _)| Lsn(at))
    }

    /// Records that a client read the state at position `at` from replica
    /// `i` without asking the group, as a read served from a replica's own
    /// state would. The checks hold it to the same rules as any read.
    pub fn read_locally(&mut self, i: usize, at: Lsn) {
        let id = self.next_read;
        self.next_read += 1;
        let invoked = self.history.next();
        let hash = self.nodes[i].replica.as_ref().and_then(|r| r.hash_at(at));
        let answered = self.history.next();
        self.history.reads.insert(
            id,
            Read {
                node: i,
                invoked,
                answered: Some((answered, at.0, hash)),
            },
        );
    }

    /// Records that the write whose last record is at `last`, and which is
    /// not acknowledged yet, was acknowledged now, whatever the group does
    /// with it, as a primary that answered before its batch was committed
    /// would. The checks hold it to the same rules as any write.
    pub fn acknowledge_early(&mut self, last: Lsn) {
        let seq = self.history.next();
        if let Some(w) = self
            .history
            .writes
            .iter_mut()
            .rev()
            .find(|w| w.last == last.0 && w.acked.is_none())
        {
            w.acked = Some(seq);
        }
    }

    // ----- Settling and checking -----

    /// Stops every fault: restores every link, ends every stall, disarms
    /// failures, lets the network lose nothing, and starts every replica
    /// that is down.
    pub fn calm_down(&mut self) {
        self.net.heal();
        let mut quiet = self.cfg.net.clone();
        quiet.drop = (0, 1);
        quiet.duplicate = (0, 1);
        quiet.hold = (0, 1);
        quiet.max_hold = 0;
        self.net.set_faults(quiet);
        for i in 0..self.n {
            self.nodes[i].disk.fail_next_writes_in(CLUSTER_LOG_DIR, 0);
            self.nodes[i].disk.fail_next_syncs_in(CLUSTER_LOG_DIR, 0);
            self.nodes[i].disk.fail_next_writes_in(CLUSTER_META_DIR, 0);
            self.nodes[i].disk.fail_next_syncs_in(CLUSTER_META_DIR, 0);
            if self.nodes[i].stalled_until.is_some() {
                self.wake(i);
            }
        }
        for i in 0..self.n {
            let stopped = self.nodes[i]
                .replica
                .as_ref()
                .is_some_and(|r| r.role() == Role::Stopped);
            if self.nodes[i].replica.is_none() || stopped {
                if stopped {
                    self.nodes[i].crash_first = true;
                }
                self.start(i);
            }
        }
        self.note(|| "every fault stops".to_string());
    }

    /// Whether every replica runs, in one view, with the same log, all of
    /// it committed, nothing faulty, and its primary's log in line.
    pub fn agreed(&self) -> bool {
        let mut first: Option<(u64, Lsn, Option<u64>)> = None;
        for node in &self.nodes {
            let Some(r) = node.replica.as_ref() else {
                return false;
            };
            if node.stalled_until.is_some()
                || !r.settled()
                || r.commit() != r.head()
                || r.faulty() > 0
            {
                return false;
            }
            let me = (r.view(), r.head(), r.hash_at(r.head()));
            match first {
                None => first = Some(me),
                Some(f) if f != me => return false,
                Some(_) => {}
            }
        }
        true
    }

    /// Calms everything down, then lets time pass until the group has
    /// agreed and every disk holds the same log, whole, or until `within`
    /// has passed. Returns the log it settled on: the last position and
    /// the chain hash of each batch.
    pub fn settle(&mut self, within: Nanos) -> Result<Vec<(Lsn, u64)>, ClusterViolation> {
        self.calm_down();
        let until = self.now + within;
        let mut audited = 0;
        let mut last_damage = String::new();
        while self.now < until {
            let dt = self.rng.range(200_000, 2 * MS);
            self.advance(dt);
            if !self.agreed() || self.now < audited {
                continue;
            }
            audited = self.now + 20 * MS;
            match self.audit() {
                Ok(log) => {
                    self.note(|| format!("settled with {} batches", log.len()));
                    return Ok(log
                        .iter()
                        .map(|b| (b.header.last(), b.header.hash()))
                        .collect());
                }
                Err(e) => last_damage = e,
            }
        }
        let violation = if last_damage.is_empty() {
            let states: Vec<String> = (0..self.n)
                .map(|i| match &self.nodes[i].replica {
                    None => format!("replica {i} down"),
                    Some(r) => format!(
                        "replica {i} {:?} in view {}, commit {}, head {}, {} faulty, settled {}",
                        r.role(),
                        r.view(),
                        r.commit().0,
                        r.head().0,
                        r.faulty(),
                        r.settled()
                    ),
                })
                .collect();
            ClusterViolation {
                rule: ClusterRule::Liveness,
                detail: format!(
                    "the group did not settle within {} ms: {}",
                    within / MS,
                    states.join("; ")
                ),
            }
        } else {
            ClusterViolation {
                rule: ClusterRule::Recovery,
                detail: format!(
                    "the group agreed, and damage on disk did not heal within {} ms: {last_damage}",
                    within / MS
                ),
            }
        };
        Err(violation)
    }

    /// Reads every replica's log from its disk: every batch must be whole,
    /// follow the one before it, and be the same on every replica.
    fn audit(&self) -> Result<Vec<Batch>, String> {
        let mut reference: Option<Vec<Batch>> = None;
        for i in 0..self.n {
            let mut log = Vec::new();
            let mut parent = 0;
            let mut next = 1;
            for first in self.batch_files(i) {
                let bytes = self.nodes[i]
                    .disk
                    .read_file(CLUSTER_LOG_DIR, &batch_file(first))
                    .unwrap_or_default();
                let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]).to_vec();
                let header = check_batch(&frame)
                    .map_err(|e| format!("replica {i}: the batch at {first} is damaged: {e}"))?;
                if header.first.0 != next || header.parent != parent || first != next {
                    return Err(format!(
                        "replica {i}: the batch at {first} does not follow the one before it"
                    ));
                }
                parent = header.hash();
                next = header.last().0 + 1;
                log.push(Batch {
                    header,
                    bytes: frame,
                });
            }
            let head = self.nodes[i].replica.as_ref().map_or(0, |r| r.head().0);
            if next - 1 != head {
                return Err(format!(
                    "replica {i}: its disk ends at {}, its log at {head}",
                    next - 1
                ));
            }
            match &reference {
                None => reference = Some(log),
                Some(r) if *r != log => {
                    return Err(format!("replica {i}'s log differs from replica 0's"));
                }
                Some(_) => {}
            }
        }
        Ok(reference.unwrap_or_default())
    }

    /// Crashes every machine at once, then starts every replica.
    pub fn crash_all(&mut self) {
        for i in 0..self.n {
            self.crash(i);
        }
        for i in 0..self.n {
            self.start(i);
        }
    }

    /// Checks the rules against the history and the log the group holds
    /// now. Call it once the group has settled.
    pub fn check(&mut self) -> Result<ClusterReport, Box<ClusterFailure>> {
        let mut anomalies = Vec::new();
        for i in 0..self.n {
            let c = self.counters(i).anomalies;
            if c > 0 {
                anomalies.push(format!("replica {i} counted {c} anomalies"));
            }
        }
        for detail in anomalies {
            self.history.broke(ClusterRule::Anomaly, detail);
        }
        match self.audit() {
            Ok(log) => {
                self.report.batches = log.len() as u64;
                self.report.view = self.nodes[0].replica.as_ref().map_or(0, |r| r.view());
                self.history.check(&log);
                if let Some(s) = self.served.as_mut() {
                    s.last_copies();
                    s.check(&log, &mut self.history);
                }
            }
            Err(e) => self.history.broke(ClusterRule::Agreement, e),
        }
        self.finish()
    }

    fn finish(&mut self) -> Result<ClusterReport, Box<ClusterFailure>> {
        let report = self.report();
        if self.history.violations.is_empty() {
            Ok(report)
        } else {
            Err(Box::new(ClusterFailure {
                seed: self.cfg.seed,
                violations: self.history.violations.clone(),
                tail: self.tail(120),
                report,
            }))
        }
    }

    // ----- Faults of a plan -----

    /// Marks `count` replicas, drawn from the seed, as the ones that may
    /// suffer damage and failed writes. At most f.
    pub fn mark_damaged(&mut self, count: usize) -> Vec<usize> {
        let count = count.min(self.faults());
        let mut all: Vec<usize> = (0..self.n).collect();
        let mut chosen = Vec::new();
        for _ in 0..count {
            let k = self.rng.below(all.len() as u64) as usize;
            chosen.push(all.swap_remove(k));
        }
        chosen.sort_unstable();
        for &i in &chosen {
            self.nodes[i].damaged = true;
        }
        self.note(|| format!("replicas that may be damaged: {chosen:?}"));
        chosen
    }

    /// The replica a client asks: most often the primary of the highest
    /// view, often any replica that takes itself for a primary, which may
    /// be one the group has left behind without its knowing, and now and
    /// then any replica at all.
    fn client_target(&mut self) -> Option<usize> {
        let up: Vec<usize> = (0..self.n).filter(|&i| self.reachable(i)).collect();
        let leaders: Vec<usize> = up
            .iter()
            .copied()
            .filter(|&i| {
                self.nodes[i]
                    .replica
                    .as_ref()
                    .is_some_and(|r| r.role() == Role::Primary)
            })
            .collect();
        match self.rng.below(10) {
            0..=4 => self.primary().or_else(|| self.pick(&up)),
            5..=7 if !leaders.is_empty() => self.pick(&leaders),
            _ => self.pick(&up),
        }
    }

    fn pick(&mut self, among: &[usize]) -> Option<usize> {
        if among.is_empty() {
            return None;
        }
        Some(among[self.rng.below(among.len() as u64) as usize])
    }

    /// One step of a plan: time passes, then load and faults come as the
    /// plan's chances say.
    fn chaos_step(&mut self, plan: &ClusterPlan, partition_until: &mut Option<Nanos>) {
        let dt = self
            .rng
            .range(plan.advance.0, plan.advance.1.max(plan.advance.0));
        self.advance(dt);

        if self.served.is_some() {
            self.serve_clients(plan);
        } else {
            if self.rng.chance(plan.write.0, plan.write.1)
                && let Some(i) = self.client_target()
            {
                let _ = self.write(i);
            }
            if self.rng.chance(plan.read.0, plan.read.1)
                && let Some(i) = self.client_target()
            {
                let _ = self.read(i);
            }
        }

        let running: Vec<usize> = (0..self.n)
            .filter(|&i| self.nodes[i].replica.is_some())
            .collect();
        if self.rng.chance(plan.crash.0, plan.crash.1)
            && let Some(i) = self.pick(&running)
        {
            self.crash(i);
            let after = self.rng.range(plan.down_for.0, plan.down_for.1);
            self.restart_after(i, after);
        } else if self.rng.chance(plan.kill.0, plan.kill.1)
            && let Some(i) = self.pick(&running)
        {
            self.kill(i);
            let after = self.rng.range(plan.down_for.0, plan.down_for.1);
            self.restart_after(i, after);
        }

        if partition_until.is_some_and(|t| self.now >= t) {
            *partition_until = None;
            self.heal_links();
            self.note(|| "links restored".to_string());
        } else if partition_until.is_none() && self.rng.chance(plan.partition.0, plan.partition.1) {
            self.partition();
            let lasts = self.rng.range(plan.partition_for.0, plan.partition_for.1);
            *partition_until = Some(self.now + lasts);
        }

        if self.rng.chance(plan.stall.0, plan.stall.1) {
            let up: Vec<usize> = (0..self.n).filter(|&i| self.reachable(i)).collect();
            let target = match self.primary() {
                Some(p) if self.rng.chance(1, 2) => Some(p),
                _ => self.pick(&up),
            };
            if let Some(i) = target {
                let time = self.rng.range(plan.stall_for.0, plan.stall_for.1);
                self.stall(i, time);
            }
        }

        let damaged: Vec<usize> = (0..self.n).filter(|&i| self.nodes[i].damaged).collect();
        if damaged.is_empty() {
            return;
        }
        if self.rng.chance(plan.corrupt.0, plan.corrupt.1)
            && let Some(i) = self.pick(&damaged)
        {
            let files = self.batch_files(i);
            if let Some(first) = self.pick_u64(&files) {
                let len = self.nodes[i]
                    .disk
                    .read_file(CLUSTER_LOG_DIR, &batch_file(first))
                    .map_or(0, |b| b.len() as u64);
                if len > BATCH_AT {
                    let offset = if self.rng.chance(1, 5) {
                        self.rng.below(48)
                    } else {
                        self.rng.range(BATCH_AT, len - 1)
                    };
                    let mask = 1u8 << self.rng.below(8);
                    self.corrupt_batch(i, first, offset, mask);
                }
            }
        }
        if self
            .rng
            .chance(plan.damage_superblock.0, plan.damage_superblock.1)
            && let Some(i) = self.pick(&damaged)
        {
            let offset = self.rng.below(1024);
            let mask = 1u8 << self.rng.below(8);
            self.corrupt_superblock(i, offset, mask);
        }
        if self.rng.chance(plan.fail_write.0, plan.fail_write.1)
            && let Some(i) = self.pick(&damaged)
        {
            let dir = if self.rng.chance(1, 4) {
                CLUSTER_META_DIR
            } else {
                CLUSTER_LOG_DIR
            };
            self.nodes[i].disk.fail_next_writes_in(dir, 1);
            self.note(|| format!("replica {i}: the next write in {dir} will fail"));
        }
        if self.rng.chance(plan.fail_sync.0, plan.fail_sync.1)
            && let Some(i) = self.pick(&damaged)
        {
            let dir = if self.rng.chance(1, 4) {
                CLUSTER_META_DIR
            } else {
                CLUSTER_LOG_DIR
            };
            self.nodes[i].disk.fail_next_syncs_in(dir, 1);
            self.note(|| format!("replica {i}: the next sync in {dir} will fail"));
        }
    }

    /// Each client of a group that serves an application asks what it
    /// asks, if anything, the plan's chances of a write and a read standing
    /// for those of a command and a query.
    fn serve_clients(&mut self, plan: &ClusterPlan) {
        let reached: Vec<bool> = (0..self.n).map(|i| self.reachable(i)).collect();
        let clients = self.served.as_ref().map_or(0, |s| s.clients());
        for c in 0..clients {
            let Some(mut s) = self.served.take() else {
                return;
            };
            let mut asked = None;
            if let Some((i, what)) = s.next_ask(c, plan, &reached, self.now) {
                let now = self.local(i, self.now);
                let ClusterWorld {
                    nodes,
                    out,
                    history,
                    ..
                } = self;
                if let Some(r) = nodes[i].replica.as_mut() {
                    s.ask(c, i, what, r, now, out, history);
                    asked = Some(i);
                }
            }
            self.served = Some(s);
            if let Some(i) = asked {
                self.handle(i, self.now);
            }
        }
    }

    /// Makes every replica started from now on, in a group that serves an
    /// application, run engines that release outcomes as soon as they are
    /// decided ([`Durability::Relaxed`](zr_engine::Durability)), which
    /// breaks `Engine(Early)` by design: the checks say so. A replica that
    /// runs keeps the configuration it started with.
    pub fn relax(&mut self) {
        if let Some(s) = self.served.as_mut() {
            s.relax();
        }
    }

    /// Runs the steps of `plan` on the group as it stands: its load and its
    /// faults. A partition the plan starts and that holds at the end is
    /// healed.
    pub fn drive(&mut self, plan: &ClusterPlan) {
        let mut partition_until = None;
        for _ in 0..plan.steps {
            self.chaos_step(plan, &mut partition_until);
        }
        if partition_until.is_some() {
            self.heal_links();
        }
    }

    /// Lets a tenth of a second pass, a millisecond at a time, then holds
    /// every replica that runs to having answered every request made of it,
    /// in a group that serves an application. Call it once the group has
    /// settled.
    pub fn answer_all(&mut self) {
        for _ in 0..100 {
            self.advance(MS);
        }
        let up: Vec<bool> = (0..self.n)
            .map(|i| self.nodes[i].replica.is_some())
            .collect();
        if let Some(s) = self.served.as_ref() {
            s.unanswered(&up, &mut self.history);
        }
    }

    fn pick_u64(&mut self, among: &[u64]) -> Option<u64> {
        if among.is_empty() {
            return None;
        }
        Some(among[self.rng.below(among.len() as u64) as usize])
    }

    /// Cuts links at random: one replica off, the group in two, one link
    /// one way, or one replica deaf or mute.
    fn partition(&mut self) {
        let n = self.n;
        if n < 2 {
            return;
        }
        self.report.partitions += 1;
        let a = self.rng.below(n as u64) as usize;
        match self.rng.below(5) {
            0 => {
                self.isolate(a, true);
                self.note(|| format!("partition: replica {a} cut off"));
            }
            1 => {
                let mut side = vec![false; n];
                let size = self.rng.range(1, n as u64 - 1) as usize;
                let mut all: Vec<usize> = (0..n).collect();
                for _ in 0..size {
                    let k = self.rng.below(all.len() as u64) as usize;
                    side[all.swap_remove(k)] = true;
                }
                for x in 0..n {
                    for y in 0..n {
                        if side[x] != side[y] {
                            self.cut(x, y, true);
                        }
                    }
                }
                self.note(|| format!("partition: {side:?} against the rest"));
            }
            2 => {
                let b = (a + 1 + self.rng.below(n as u64 - 1) as usize) % n;
                self.cut(a, b, true);
                self.note(|| format!("partition: replica {a} cannot reach {b}"));
            }
            3 => {
                for x in (0..n).filter(|&x| x != a) {
                    self.cut(x, a, true);
                }
                self.note(|| format!("partition: replica {a} hears no one"));
            }
            _ => {
                for x in (0..n).filter(|&x| x != a) {
                    self.cut(a, x, true);
                }
                self.note(|| format!("partition: no one hears replica {a}"));
            }
        }
    }
}

/// Runs a group through `plan`: its steps of load and faults, then it
/// settles; then every machine crashes at once and it settles again, with
/// the same log. Checks every rule.
pub fn run_cluster(
    cfg: ClusterConfig,
    plan: &ClusterPlan,
) -> Result<ClusterReport, Box<ClusterFailure>> {
    run_group(ClusterWorld::new(cfg), plan)
}

/// Runs a group that serves the reference ledger through `plan`, as
/// [`run_cluster`] runs one, and checks the engine's rules across every
/// failover as well as the group's: once the group has settled, every
/// request still open is answered ([`ClusterWorld::answer_all`]), and the
/// standbys, engines and snapshots that come back after every machine
/// crashed at once hold what the settled log gives.
pub fn run_served(
    cfg: ClusterConfig,
    plan: &ClusterPlan,
) -> Result<ClusterReport, Box<ClusterFailure>> {
    run_group(ClusterWorld::served(cfg), plan)
}

fn run_group(
    mut world: ClusterWorld,
    plan: &ClusterPlan,
) -> Result<ClusterReport, Box<ClusterFailure>> {
    let f = world.faults();
    let damaged = match plan.damaged {
        Some(k) => k,
        None if world.rng.chance(3, 4) => f,
        None => world.rng.below(f as u64 + 1) as usize,
    };
    world.mark_damaged(damaged);
    let mut partition_until = None;
    for _ in 0..plan.steps {
        world.chaos_step(plan, &mut partition_until);
    }
    let mut settled = world.settle(plan.settle_within);
    if settled.is_ok() && world.served.is_some() {
        world.answer_all();
        settled = world.settle(plan.settle_within);
    }
    let settled = match settled {
        Ok(log) => log,
        Err(v) => {
            world.history.violations.push(v);
            return world.finish();
        }
    };
    world.crash_all();
    match world.settle(plan.settle_within) {
        Ok(after) if after == settled => {}
        Ok(after) => world.history.broke(
            ClusterRule::Durability,
            format!(
                "after every machine crashed, the log ends at {:?} in {} batches, and it ended at {:?} in {} before",
                after.last(),
                after.len(),
                settled.last(),
                settled.len()
            ),
        ),
        Err(v) => {
            world.history.violations.push(v);
            return world.finish();
        }
    }
    world.check()
}
