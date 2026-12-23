//! A replication group of three nodes on one machine, and the closed loop
//! that measures it.
//!
//! Each loop also reads what the replicas counted of their own work before
//! it starts and after it ends, outside the time it measures, and the
//! group keeps the difference: the lines of [`LocalGroup::breakdown`],
//! which [`LocalGroup::shutdown`] prints at the end of a run (DX22009).
//! They say what an appended batch took of its replica's disk, how often
//! the stores and the readers of their logs listed a directory (DX22021),
//! and what the replicas' threads handed each other for each round
//! (DX22019).
//! The counters are read while the replicas' threads go on, so an append
//! or a round under way when a loop starts or ends is counted partly with
//! each side.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_core::RefusalCode;
use zr_io::StdDir;
use zr_runtime::{
    DirStorage, GroupConfig, Handle, Health, LinkConfig, LinkStats, Outcome, PartitionStats,
    PeerLinks, Runtime, RuntimeConfig, TcpLinks,
};
use zr_server::{PeerTls, TlsLinks, TlsSettings};
use zr_testkit::Ledger;
use zr_testkit::ledger::Query;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::{
    Counted, GateGuard, KeyBuf, Load, OPEN_LOOP_GRACE, PhaseGate, ProcessCpu, Report, due_after,
    keep_on_their_way_from, micros, on_their_way_at_most, read_process_cpu, scheduled_count,
};

/// How many nodes the group has.
pub const REPLICAS: usize = 3;

/// The identity of the group. A directory that a run left holds a group of
/// this identity, which a later run continues.
const CLUSTER_ID: u64 = 0x7a72_6265_6e63_6801;

/// How long [`LocalGroup::wait_ready`] waits before it asks again.
const READY_POLL: Duration = Duration::from_millis(5);

/// The names of the nodes of a group linked over TLS, by their numbers:
/// what each node's certificate names, and what the others check it for.
const NAMES: [&str; REPLICAS] = [
    "node-0.cluster.zr-bench.test",
    "node-1.cluster.zr-bench.test",
    "node-2.cluster.zr-bench.test",
];

/// How the nodes of a group are linked to each other.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Wire {
    /// Plain TCP: what every figure of `cluster` from before there was a
    /// choice was measured over.
    #[default]
    Plain,
    /// TLS that proves both ends, as the links of a `node` given the options
    /// of TLS are: each node presents a certificate that an authority made
    /// for this group alone names it by, and checks the other's.
    Tls,
}

impl std::fmt::Display for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Wire::Plain => "plain TCP",
            Wire::Tls => "TLS",
        })
    }
}

/// Which replica log store [`LocalGroup`] formats for newly created directories.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClusterStore {
    /// One file per batch (the default).
    #[default]
    Batches,
    /// Pre-written, reusable format-4 segment files with grouped appends and
    /// data-only durable writes.
    Segments,
}

impl ClusterStore {
    /// Selects the store named by `ZR_BENCH_STORE` (`batches` when unset or
    /// `"batches"`, `segments` when `"segments"`).
    pub fn from_env() -> io::Result<ClusterStore> {
        let Some(value) = std::env::var_os("ZR_BENCH_STORE") else {
            return Ok(ClusterStore::Batches);
        };
        match value.to_str() {
            Some("batches") => Ok(ClusterStore::Batches),
            Some("segments") => Ok(ClusterStore::Segments),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "ZR_BENCH_STORE={value:?} is invalid; expected \"batches\" or \"segments\""
                ),
            )),
        }
    }
}

impl std::fmt::Display for ClusterStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ClusterStore::Batches => "batches",
            ClusterStore::Segments => "segments",
        })
    }
}

fn parse_env_bool(name: &str) -> io::Result<Option<bool>> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(None);
    };
    match value.to_str() {
        Some("1" | "true" | "on") => Ok(Some(true)),
        Some("0" | "false" | "off") => Ok(Some(false)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name}={value:?} is invalid; expected 1/true/on or 0/false/off"),
        )),
    }
}

fn apply_segment_env(mut cfg: GroupConfig) -> io::Result<GroupConfig> {
    if let Some(value) = std::env::var_os("ZR_BENCH_SEG_REUSE") {
        let count = value
            .to_str()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("ZR_BENCH_SEG_REUSE={value:?} is not a non-negative integer"),
                )
            })?;
        cfg = cfg.with_reuse_segments(count);
    }
    if let Some(direct) = parse_env_bool("ZR_BENCH_SEG_DIRECT")? {
        cfg = cfg.with_segment_direct_io(direct);
    }
    if let Some(group) = parse_env_bool("ZR_BENCH_SEG_GROUP")? {
        cfg = cfg.with_group_appends(group);
    }
    if let Some(dsync) = parse_env_bool("ZR_BENCH_SEG_DATA_SYNC")? {
        cfg = cfg.with_data_sync_writes(dsync);
    }
    Ok(cfg)
}

/// The links of one node, by their kind, each kept for what it counts.
enum Kind {
    Plain(Arc<TcpLinks>),
    Tls(Arc<TlsLinks>),
}

impl Kind {
    fn local_addr(&self) -> SocketAddr {
        match self {
            Kind::Plain(links) => links.local_addr(),
            Kind::Tls(links) => links.local_addr(),
        }
    }

    fn stats(&self) -> LinkStats {
        match self {
            Kind::Plain(links) => links.stats(),
            Kind::Tls(links) => links.stats(),
        }
    }

    /// The links as a runtime takes them.
    fn shared(&self) -> Arc<dyn PeerLinks> {
        match self {
            Kind::Plain(links) => links.clone(),
            Kind::Tls(links) => links.clone(),
        }
    }
}

/// What the nodes of a group linked over TLS prove themselves with: an
/// authority of the group's own, made for the run and kept in memory, and
/// for each node a certificate for its name alone, for server and client
/// authentication both.
struct Proofs {
    ca: CertificateDer<'static>,
    nodes: Vec<TlsSettings>,
}

impl Proofs {
    fn new() -> io::Result<Proofs> {
        let made = |e: rcgen::Error| io::Error::other(format!("a certificate of the group: {e}"));
        let ca_key = rcgen::KeyPair::generate().map_err(made)?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(made)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zr-bench cluster authority");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca = params.self_signed(&ca_key).map_err(made)?;
        let nodes = NAMES
            .iter()
            .map(|name| {
                let key = rcgen::KeyPair::generate().map_err(made)?;
                let mut params =
                    rcgen::CertificateParams::new(vec![name.to_string()]).map_err(made)?;
                params.extended_key_usages = vec![
                    rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                    rcgen::ExtendedKeyUsagePurpose::ClientAuth,
                ];
                let cert = params.signed_by(&key, &ca, &ca_key).map_err(made)?;
                Ok(TlsSettings::new(
                    vec![cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                ))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Proofs {
            ca: ca.der().clone(),
            nodes,
        })
    }

    /// What node `me` proves itself with and checks the others against.
    fn peer(&self, me: u16) -> io::Result<PeerTls> {
        let identity = self.nodes[usize::from(me)].clone();
        PeerTls::new(me, &NAMES, vec![self.ca.clone()], identity)
            .map_err(|e| io::Error::other(format!("node {me}: {e}")))
    }
}

/// A replication group of three nodes on this machine: three runtimes,
/// each a replica of every partition, whose replicas talk over TCP on the
/// loopback interface.
pub struct LocalGroup {
    runtimes: Vec<Runtime<Ledger>>,
    handles: Vec<Handle<Ledger>>,
    links: Vec<Kind>,
    /// How the nodes are linked.
    wire: Wire,
    /// Replica log store requested for newly formatted directories.
    store: ClusterStore,
    /// Whether the nodes were started on filesystem directories rather than in memory.
    on_disk: bool,
    /// For each partition, the node its commands go to: the one that last
    /// answered for it, or that a refusal named.
    routes: Arc<[AtomicUsize]>,
    /// Where the system counts the commits of the journals under the
    /// nodes' directories, if it shows them.
    journals: Vec<PathBuf>,
    /// What the replicas counted during each [`group_loop`] run against
    /// the group so far, in the order of the loops.
    loops: Mutex<Vec<Looped>>,
}

/// What the replicas of a group counted while one loop ran.
struct Looped {
    /// Which loop it was: its threads, its depth and how long it ran.
    name: String,
    /// The counters of every replica of every partition, added up: what
    /// they were after the loop less what they were before it. The sum is
    /// in `group`, and nothing else is filled.
    counted: PartitionStats,
    /// How many transactions the journals committed meanwhile.
    journal: Option<u64>,
    /// Process and replica-thread CPU consumed during the loop.
    cpu: Option<ProcessCpu>,
    /// Number of accepted operations during the loop.
    ops: u64,
}

/// What a loop found before it started, for [`LocalGroup::looped`].
struct Before {
    counted: PartitionStats,
    journal: Option<u64>,
    cpu: Option<ProcessCpu>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl LocalGroup {
    /// Starts a new group of three nodes of `partitions` partitions each.
    /// With no `dirs`, each node keeps its partitions in memory; otherwise
    /// node `n` keeps them in `dirs[n]`. A directory a run left is taken up
    /// where that run ended.
    pub fn start(partitions: u32, dirs: &[Arc<StdDir>]) -> io::Result<LocalGroup> {
        LocalGroup::start_with(partitions, dirs, |_, _| {})
    }

    /// Starts a group as [`LocalGroup::start`] does, with the settings of
    /// each node's runtime changed by `configure`, which is given the
    /// node's number.
    pub fn start_with(
        partitions: u32,
        dirs: &[Arc<StdDir>],
        configure: impl Fn(usize, &mut RuntimeConfig),
    ) -> io::Result<LocalGroup> {
        LocalGroup::start_over(Wire::Plain, partitions, dirs, configure)
    }

    /// Starts a group as [`LocalGroup::start_with`] does, whose nodes are
    /// linked as `wire` says, selecting the replica log store from
    /// `ZR_BENCH_STORE` (defaulting to per-batch files).
    pub fn start_over(
        wire: Wire,
        partitions: u32,
        dirs: &[Arc<StdDir>],
        configure: impl Fn(usize, &mut RuntimeConfig),
    ) -> io::Result<LocalGroup> {
        let store = ClusterStore::from_env()?;
        LocalGroup::start_configured(wire, store, partitions, dirs, configure, |_, cfg| cfg)
    }

    /// Starts a group with explicit peer link transport (`wire`), replica log
    /// store choice (`store`), per-node runtime tuning, and per-node group
    /// configuration tuning.
    pub fn start_configured(
        wire: Wire,
        store: ClusterStore,
        partitions: u32,
        dirs: &[Arc<StdDir>],
        configure: impl Fn(usize, &mut RuntimeConfig),
        configure_group: impl Fn(usize, GroupConfig) -> GroupConfig,
    ) -> io::Result<LocalGroup> {
        LocalGroup::start_configured_with_links(
            wire,
            store,
            partitions,
            dirs,
            true,
            configure,
            configure_group,
        )
    }

    /// Starts a group like [`LocalGroup::start_configured`] with explicit
    /// `LinkConfig::direct_send`.
    pub fn start_configured_with_links(
        wire: Wire,
        store: ClusterStore,
        partitions: u32,
        dirs: &[Arc<StdDir>],
        direct_send: bool,
        configure: impl Fn(usize, &mut RuntimeConfig),
        configure_group: impl Fn(usize, GroupConfig) -> GroupConfig,
    ) -> io::Result<LocalGroup> {
        if !dirs.is_empty() && dirs.len() != REPLICAS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("a directory for each of the {REPLICAS} nodes, or none"),
            ));
        }
        let listeners = (0..REPLICAS)
            .map(|_| TcpListener::bind("127.0.0.1:0"))
            .collect::<io::Result<Vec<_>>>()?;
        let peers = listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect::<io::Result<Vec<_>>>()?;
        let proofs = match wire {
            Wire::Plain => None,
            Wire::Tls => Some(Proofs::new()?),
        };
        let mut group = LocalGroup {
            runtimes: Vec::new(),
            handles: Vec::new(),
            links: Vec::new(),
            wire,
            store,
            on_disk: !dirs.is_empty(),
            routes: (0..partitions).map(|_| AtomicUsize::new(0)).collect(),
            journals: journals(dirs),
            loops: Mutex::new(Vec::new()),
        };
        for (me, listener) in listeners.into_iter().enumerate() {
            let me = me as u16;
            let link_cfg = LinkConfig {
                cluster_id: CLUSTER_ID,
                direct_send,
                ..LinkConfig::default()
            };
            let links = match &proofs {
                None => Kind::Plain(Arc::new(TcpLinks::new(
                    me,
                    listener,
                    peers.clone(),
                    link_cfg,
                )?)),
                Some(proofs) => Kind::Tls(Arc::new(TlsLinks::new(
                    listener,
                    peers.clone(),
                    proofs.peer(me)?,
                    link_cfg,
                )?)),
            };
            let mut cfg = GroupConfig::new(CLUSTER_ID, me, REPLICAS as u16, crate::ROUTING_SEED);
            cfg.new_group = true;
            if store == ClusterStore::Segments {
                cfg = apply_segment_env(cfg.with_segments())?;
            }
            cfg = configure_group(usize::from(me), cfg);
            let builder = Runtime::builder(Ledger)
                .partitions(partitions)
                .configure(|cfg| configure(usize::from(me), cfg));
            let builder = match dirs.get(usize::from(me)) {
                Some(dir) => builder.storage(DirStorage::new(dir.clone())),
                None => builder.memory(),
            };
            let runtime = builder
                .group(cfg, links.shared())
                .start()
                .map_err(|e| io::Error::other(format!("node {me}: {e}")))?;
            group.handles.push(runtime.handle());
            group.runtimes.push(runtime);
            group.links.push(links);
        }
        Ok(group)
    }

    /// Which replica log store this group was started with.
    pub fn store_kind(&self) -> ClusterStore {
        self.store
    }

    /// How each node is doing, by its number in the group, with the
    /// settings its runtime was refused.
    pub fn health(&self) -> Vec<Health> {
        self.runtimes.iter().map(Runtime::health).collect()
    }

    /// The handle of each node, by its number in the group.
    pub fn handles(&self) -> &[Handle<Ledger>] {
        &self.handles
    }

    /// Where each node listens for the links of the others, by its number
    /// in the group: an address of the loopback interface whose port the
    /// system gave it as the group started.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.links.iter().map(Kind::local_addr).collect()
    }

    /// How the nodes are linked.
    pub fn wire(&self) -> Wire {
        self.wire
    }

    /// Waits until the primary of every partition answers, for at most
    /// `patience`, and sends each partition's commands to its primary from
    /// then on. Returns the primary of each partition.
    pub fn wait_ready(&self, patience: Duration) -> io::Result<Vec<usize>> {
        let deadline = Instant::now() + patience;
        let first = &self.handles[0];
        let mut primaries = Vec::new();
        for (partition, route) in self.routes.iter().enumerate() {
            let key = (0u64..)
                .map(|i| format!("ready{i}"))
                .find(|key| first.partition_of(key.as_bytes()) as usize == partition)
                .expect("some key falls in every partition");
            let mut node = route.load(Ordering::Relaxed);
            loop {
                match self.handles[node]
                    .query(key.as_str(), Query::Balance)
                    .wait()
                {
                    Outcome::Answer { .. } => break,
                    Outcome::Refused(refusal) if refusal.code == RefusalCode::NotLeader => {
                        node = next_node(node, refusal.leader);
                    }
                    _ => node = (node + 1) % REPLICAS,
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("partition {partition} found no primary in {patience:?}"),
                    ));
                }
                std::thread::sleep(READY_POLL);
            }
            route.store(node, Ordering::Relaxed);
            primaries.push(node);
        }
        Ok(primaries)
    }

    /// The node the commands of `partition` go to now.
    pub(crate) fn route(&self, partition: usize) -> usize {
        self.routes[partition].load(Ordering::Relaxed)
    }

    /// Hears the outcome of a command of `partition` that was sent to
    /// `node`: a refusal that says the node is not the primary sends the
    /// partition's next commands to the node it names.
    pub(crate) fn heard(&self, partition: usize, node: usize, outcome: &Outcome<Ledger>) {
        hear(&self.routes, partition, node, outcome);
    }

    /// The handle of the node that the commands for `key` go to now: the
    /// primary of the key's partition, once [`LocalGroup::wait_ready`] has
    /// found it. A subscription is made there.
    pub fn handle_for(&self, key: &[u8]) -> &Handle<Ledger> {
        let partition = self.handles[0].partition_of(key) as usize;
        &self.handles[self.route(partition)]
    }

    /// What the engines of the group have counted so far: for each
    /// partition, the engine of the node its commands go to now.
    pub fn counted(&self) -> Counted {
        let mut sum = Counted::default();
        for partition in 0..self.routes.len() {
            sum.add(&self.handles[self.route(partition)], partition as u32);
        }
        sum
    }

    /// What the links of the three nodes did, added up.
    pub fn link_stats(&self) -> LinkStats {
        let mut sum = LinkStats::default();
        for links in &self.links {
            let s = links.stats();
            sum.sent += s.sent;
            sum.received += s.received;
            sum.dropped += s.dropped;
            sum.stale += s.stale;
            sum.connects += s.connects;
            sum.refused += s.refused;
            sum.abandoned += s.abandoned;
            sum.misplaced += s.misplaced;
            sum.versions_refused += s.versions_refused;
            sum.skipped += s.skipped;
            sum.direct_send_attempts += s.direct_send_attempts;
            sum.direct_send_hits += s.direct_send_hits;
            sum.direct_send_partial += s.direct_send_partial;
            sum.direct_send_fallbacks += s.direct_send_fallbacks;
            sum.direct_send_contended += s.direct_send_contended;
            sum.direct_send_queued += s.direct_send_queued;
            sum.reader_wakes_coalesced += s.reader_wakes_coalesced;
            sum.busy_poll_applied += s.busy_poll_applied;
            sum.busy_poll_unset += s.busy_poll_unset;
            sum.rdma_peers += s.rdma_peers;
            sum.rdma_sent += s.rdma_sent;
            sum.rdma_received += s.rdma_received;
            sum.rdma_switches += s.rdma_switches;
            sum.rdma_fallbacks += s.rdma_fallbacks;
            sum.rdma_resent += s.rdma_resent;
            sum.rdma_lost += s.rdma_lost;
            sum.rdma_required_unmet += s.rdma_required_unmet;
        }
        sum
    }

    /// What every replica of every partition has counted of its own work
    /// so far, added up over the three nodes. The sum is in `group`.
    fn replicas_counted(&self) -> PartitionStats {
        let mut sum = PartitionStats::default();
        for handle in &self.handles {
            for partition in 0..handle.partitions() {
                let counted = handle.stats_snapshot(partition).and_then(|s| s.group);
                if let Some(counted) = counted {
                    sum.group.get_or_insert_default().add(&counted);
                }
            }
        }
        sum
    }

    /// What a loop finds before it starts.
    fn before_loop(&self) -> Before {
        Before {
            counted: self.replicas_counted(),
            journal: journal_commits(&self.journals),
            cpu: read_process_cpu(),
        }
    }

    /// Keeps what the replicas counted while the loop `name` ran: since
    /// `before`, up to now. A replica that is still writing what the loop
    /// sent counts the rest with the next loop.
    fn looped(&self, name: String, before: &Before, ops: u64) {
        let cpu_after = read_process_cpu();
        let after = self.replicas_counted();
        let group = match (after.group, &before.counted.group) {
            (Some(after), Some(before)) => Some(Box::new(after.since(before))),
            (after, _) => after,
        };
        let journal = match (journal_commits(&self.journals), before.journal) {
            (Some(after), Some(before)) => Some(after.saturating_sub(before)),
            _ => None,
        };
        let cpu = before.cpu.zip(cpu_after).map(|(b, a)| a.delta(&b));
        lock(&self.loops).push(Looped {
            name,
            counted: PartitionStats {
                group,
                ..PartitionStats::default()
            },
            journal,
            cpu,
            ops,
        });
    }

    /// What the replicas' own work cost during each [`group_loop`] run
    /// against the group so far, as lines to print: for each loop, what an
    /// appended batch took of its replica's disk and how long each step of
    /// an append took, then what the replicas' threads handed each other
    /// for each round and the wake-ups that took. Nothing for a group that
    /// no loop ran against.
    pub fn breakdown(&self) -> Vec<String> {
        let loops = lock(&self.loops);
        let lines = loops.iter().enumerate().flat_map(|(at, looped)| {
            let name = format!("loop {} ({})", at + 1, looped.name);
            let mut lines = counted_lines(&name, &looped.counted, looped.journal, self.on_disk);
            lines.extend(handed_lines(&name, &looped.counted));
            if let Some(d) = looped.cpu {
                let cmds = looped.ops.max(1) as f64;
                let src = if d.uses_schedstat() {
                    "schedstat"
                } else {
                    "proc stat"
                };
                lines.push(format!(
                    "  cpu in {name}: replica threads {:.2} ms ({:.2} µs/cmd), whole process {:.2} ms ({:.2} µs/cmd; {} ms user, {} ms sys) [{src}]",
                    d.replica_ms(),
                    d.replica_ms() * 1_000.0 / cmds,
                    d.process_ms(),
                    d.process_ms() * 1_000.0 / cmds,
                    d.user_ms(),
                    d.system_ms(),
                ));
            }
            lines
        });
        lines.collect()
    }

    /// Prints the lines of [`LocalGroup::breakdown`], and stops the three
    /// nodes.
    pub fn shutdown(self) {
        for line in self.breakdown() {
            println!("{line}");
        }
        let LocalGroup {
            runtimes, handles, ..
        } = self;
        drop(handles);
        for runtime in runtimes {
            runtime.shutdown();
        }
    }
}

/// The lines that say what the replicas counted during one loop. The sum
/// over the replicas is in `counted.group`; without one there is nothing to
/// say.
fn counted_lines(
    name: &str,
    counted: &PartitionStats,
    journal: Option<u64>,
    on_disk: bool,
) -> Vec<String> {
    let Some(group) = counted.group.as_deref() else {
        return Vec::new();
    };
    let disk = &group.disk;
    let calls = &disk.append_calls;
    let appends = disk.appends.max(1) as f64;
    let each = |n: u64| n as f64 / appends;
    // What today's store never does is said only once a store does it.
    let mut beside = format!(
        "{:.2} writes, {:.2} waits for the device",
        each(calls.writes),
        each(calls.waits())
    );
    if calls.write_syncs > 0 {
        beside += &format!(
            ", {:.2} writes that sync themselves",
            each(calls.write_syncs)
        );
    }
    if calls.prepares > 0 {
        beside += &format!(", {:.2} creations ahead", each(calls.prepares));
    }
    let mut lines = vec![format!(
        "replicas' disk work in {name}: {} batches appended on the {REPLICAS} nodes; for each, \
         {:.2} durable writes, {:.2} file syncs, {:.2} directory syncs, {:.2} creations ({beside})",
        disk.appends,
        each(calls.durable_writes),
        each(calls.file_syncs),
        each(calls.dir_syncs),
        each(calls.creates),
    )];
    let whole = &disk.append;
    lines.push(timed(
        "an append, start to end",
        whole.mean(),
        whole.quantile(0.5),
        whole.quantile(0.99),
        whole.count(),
    ));
    let mut in_steps = 0;
    for step in &disk.steps {
        let (Some(call), times) = (step.call, &step.times) else {
            continue;
        };
        if times.count() == 0 {
            continue;
        }
        in_steps += times.nanos();
        lines.push(timed(
            &format!("  {} {}", nth(step.nth), call.name()),
            times.mean(),
            times.quantile(0.5),
            times.quantile(0.99),
            times.count(),
        ));
    }
    lines.push(format!(
        "    outside those calls µs: mean {:.1}",
        whole.nanos().saturating_sub(in_steps) as f64 / appends / 1000.0
    ));
    if disk.unplaced > 0 {
        lines.push(format!(
            "    {} more calls of appends, timed with no step of their own",
            disk.unplaced
        ));
    }
    let others = &disk.other_calls;
    lines.push(format!(
        "  other disk operations (the superblock, reads, releases, snapshots): {}, with {} \
         durable writes, {} file syncs, {} directory syncs, {} creations; µs: mean {:.1}  p50 \
         {:.1}  p99 {:.1}",
        disk.others,
        others.durable_writes,
        others.file_syncs,
        others.dir_syncs,
        others.creates,
        disk.other.mean() / 1000.0,
        micros(disk.other.quantile(0.5)),
        micros(disk.other.quantile(0.99)),
    ));
    // A store that finds its batches without a listing shows none here.
    lines.push(format!(
        "  directory listings: {} by the stores' own operations, {} by readers of the log",
        calls.lists + others.lists,
        disk.reader_lists,
    ));
    if disk.segments.is_active() {
        let seg = &disk.segments;
        let groups = seg.groups_submitted.max(1) as f64;
        let per_group = |n: u64| n as f64 / groups;
        lines.push(format!(
            "  segment store: {} groups ({} grouped batches, max group {}, {} shared marks); \
             per group: {:.2} durable writes, {:.2} data syncs, {:.2} dir syncs, {:.2} waits; \
             per batch: {:.2} durable writes, {:.2} data syncs, {:.2} append dir syncs, {:.2} waits",
            seg.groups_submitted,
            seg.grouped_batches,
            seg.max_group_size,
            seg.shared_marks,
            per_group(seg.durable_writes),
            per_group(seg.data_syncs),
            per_group(seg.dir_syncs),
            per_group(seg.step_waits),
            each(seg.durable_writes),
            each(seg.data_syncs),
            each(seg.append_dir_syncs),
            each(seg.step_waits),
        ));
        lines.push(format!(
            "  segment counters: frame_writes={} frames={} marks_at_head={} marks_alone={} \
             append_syncs={} durable_writes={} direct_writes={} data_syncs={} dir_syncs={} \
             append_dir_syncs={} prepared={} waited_for_segment={} segments_zeroed={} \
             segments_reused={} write_through_bytes={} start_steps={} park_entries={} \
             park_bytes={} park_oldest_age={} step_waits={}",
            seg.frame_writes,
            seg.frames,
            seg.marks_at_head,
            seg.marks_alone,
            seg.append_syncs,
            seg.durable_writes,
            seg.direct_writes,
            seg.data_syncs,
            seg.dir_syncs,
            seg.append_dir_syncs,
            seg.prepared,
            seg.waited_for_segment,
            seg.segments_zeroed,
            seg.segments_reused,
            seg.write_through_bytes,
            seg.start_steps,
            seg.park_entries,
            seg.park_bytes,
            seg.park_oldest_age,
            seg.step_waits,
        ));
    }
    match journal {
        Some(commits) => lines.push(format!(
            "  the journals under the nodes' directories committed {commits} transactions, \
             {:.2} for each batch appended",
            each(commits)
        )),
        None if on_disk => lines.push(
            "  the journals under the nodes' directories: n/a (not ext4 or /proc/fs/jbd2 \
             unreadable)"
                .to_string(),
        ),
        None => {}
    }
    lines
}

/// One line of times, in µs: `mean` and the two quantiles are in
/// nanoseconds.
fn timed(what: &str, mean: f64, p50: u64, p99: u64, count: u64) -> String {
    format!(
        "  {what} µs: mean {:.1}  p50 {:.1}  p99 {:.1}  samples {count}",
        mean / 1000.0,
        micros(p50),
        micros(p99),
    )
}

/// The lines that say what the threads of the replicas handed each other
/// during one loop, and the wake-ups that took, for each round: a round is
/// one move of a primary's commit point, which under load can cover several
/// batches (DX22014). The sum over the replicas is in `counted.group`.
fn handed_lines(name: &str, counted: &PartitionStats) -> Vec<String> {
    let Some(group) = counted.group.as_deref() else {
        return Vec::new();
    };
    let hand = &group.hand;
    let rounds = hand.rounds.max(1) as f64;
    let each = |n: u64| n as f64 / rounds;
    let mut lines = vec![format!(
        "replicas' hand-offs in {name}: {} rounds committed (moves of a primary's commit point); \
         for each, on the {REPLICAS} nodes together, {:.2} messages handed to sender threads, \
         {:.2} delivered by reader threads, {:.2} operations given to disk threads, {:.2} reports \
         handed back by them",
        hand.rounds,
        each(hand.sent),
        each(hand.delivered),
        each(hand.disk_given),
        each(hand.disk_done),
    )];
    // Each message delivered and each report handed back is one wake-up of
    // a partition's thread, and each operation given is one of a disk
    // thread; most find their thread awake.
    lines.push(format!(
        "  wake-ups of partition threads for each round: {:.2} by reader threads, {:.2} of them \
         found the thread asleep; {:.2} by disk threads, {:.2} of them found it asleep; the \
         threads went to sleep {:.2} times",
        each(hand.delivered),
        each(hand.woken_by_readers),
        each(hand.disk_done),
        each(hand.woken_by_disk),
        each(hand.sleeps),
    ));
    lines.push(format!(
        "  wake-ups of disk threads for each round: {:.2}, {:.2} of them found the thread waiting",
        each(hand.disk_given),
        each(hand.disk_woken),
    ));
    if hand.unsent > 0 || hand.undelivered > 0 {
        lines.push(format!(
            "  messages lost on the way: {} that the links did not take, {} that found the \
             partition's inbox full",
            hand.unsent, hand.undelivered
        ));
    }
    for (what, times) in [
        ("an operation waiting for its disk thread", &hand.disk_queue),
        ("  those that found the thread waiting", &hand.disk_wake),
        ("a report waiting for its partition thread", &hand.done_wait),
        (
            "a partition thread found asleep, until it ran again",
            &hand.wake,
        ),
    ] {
        lines.push(timed(
            what,
            times.mean(),
            times.quantile(0.5),
            times.quantile(0.99),
            times.count(),
        ));
    }
    lines
}

/// `n` as a place in an order: 1st, 2nd, 3rd, 4th.
fn nth(n: u32) -> String {
    let suffix = match (n % 10, n % 100) {
        (_, 11..=13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("{n}{suffix}")
}

/// The files in which the system counts the transactions that the journals
/// under `dirs` committed: one for each device whose journal it shows.
/// None where it shows none: outside Linux, and on a file system that keeps
/// no journal of that kind.
#[cfg(target_os = "linux")]
fn journals(dirs: &[Arc<StdDir>]) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let mut found = Vec::new();
    for dir in dirs {
        let Ok(meta) = std::fs::metadata(dir.path()) else {
            continue;
        };
        // The number of the device, as the system splits it in two.
        let dev = meta.dev();
        let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
        let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
        let Ok(device) = std::fs::read_link(format!("/sys/dev/block/{major}:{minor}")) else {
            continue;
        };
        let Some(device) = device.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Ok(shown) = std::fs::read_dir("/proc/fs/jbd2") else {
            continue;
        };
        // A journal is shown under its device's name, a dash and a number.
        for journal in shown.flatten() {
            let of_device = journal
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix(device))
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|inode| inode.bytes().all(|b| b.is_ascii_digit()));
            let info = journal.path().join("info");
            if of_device && !found.contains(&info) {
                found.push(info);
            }
        }
    }
    found
}

#[cfg(not(target_os = "linux"))]
fn journals(_: &[Arc<StdDir>]) -> Vec<PathBuf> {
    Vec::new()
}

/// How many transactions the journals have committed so far, added up, or
/// `None` if the system shows none of them.
fn journal_commits(journals: &[PathBuf]) -> Option<u64> {
    if journals.is_empty() {
        return None;
    }
    let mut sum = 0u64;
    for info in journals {
        // The file starts with the number of transactions.
        let text = std::fs::read_to_string(info).ok()?;
        sum += text.split_whitespace().next()?.parse::<u64>().ok()?;
    }
    Some(sum)
}

/// The node to send to after a `NotLeader` refusal from `node`: the one it
/// names, or the next.
fn next_node(node: usize, leader: Option<u16>) -> usize {
    match leader.map(usize::from) {
        Some(leader) if leader < REPLICAS && leader != node => leader,
        _ => (node + 1) % REPLICAS,
    }
}

/// After a `NotLeader` refusal from `node` for a command of `partition`,
/// sends the partition's commands to the node the refusal names, or to the
/// next when it names none. Only the first to hear it moves the partition
/// on.
fn hear(routes: &[AtomicUsize], partition: usize, node: usize, outcome: &Outcome<Ledger>) {
    if let Outcome::Refused(refusal) = outcome
        && refusal.code == RefusalCode::NotLeader
    {
        let _ = routes[partition].compare_exchange(
            node,
            next_node(node, refusal.leader),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

/// Keeps `depth` commands of `load` on their way from each of `threads`
/// threads for `duration`, as [`closed_loop`](crate::closed_loop) does,
/// against a group: callers in this process send each command to the node
/// that is the primary of its partition, which commits it once a majority
/// of the group has it on its disk or, without directories, in its memory.
///
/// A command refused with `NotLeader` counts as failed, and sends the
/// partition's next commands to the node the refusal names, or to the
/// next node when it names none. Such a command may have been carried out
/// all the same, when the primary that took it stepped down before it was
/// answered.
///
/// As in a closed loop, each thread's clock starts when the thread first
/// runs, and its first commands go out at that instant: a thread that a
/// busy machine runs late still sends for `duration`, and a loop of any
/// duration above zero sends at least `depth` commands from each thread.
/// The report's time runs from the call to the last answer.
pub fn group_loop(
    group: &LocalGroup,
    threads: usize,
    depth: usize,
    load: &Load,
    duration: Duration,
) -> Report {
    let load = *load;
    let before = group.before_loop();
    let started = Instant::now();
    let workers: Vec<_> = (0..threads.max(1))
        .map(|t| {
            let handles = group.handles.clone();
            let routes = group.routes.clone();
            std::thread::spawn(move || {
                let first = Instant::now();
                let mut next = t as u64 * 1_000_003;
                let mut idem = load.idem_keys();
                keep_on_their_way_from(
                    depth,
                    first,
                    first + duration,
                    || {
                        next += 1;
                        let key = KeyBuf::new(next, load.keys);
                        let partition = handles[0].partition_of(key.as_bytes()) as usize;
                        let node = routes[partition].load(Ordering::Relaxed);
                        let call = load.send(&handles[node], &key, &mut idem);
                        ((partition, node), call)
                    },
                    |(partition, node), outcome| hear(&routes, partition, node, outcome),
                )
            })
        })
        .collect();
    let mut report = Report {
        name: format!(
            "cluster: a group of {REPLICAS} on the loopback interface, {threads} threads x \
             {depth} on their way, {load}"
        ),
        ops: 0,
        failed: 0,
        refused: BTreeMap::new(),
        elapsed: Duration::ZERO,
        latency: Histogram::new(),
        refused_latency: Histogram::new(),
        at_most: Some(on_their_way_at_most(threads, depth)),
    };
    for worker in workers {
        let (ops, failed, latency, refused_latency, refused) =
            worker.join().expect("a benchmark thread panicked");
        report.ops += ops;
        report.failed += failed;
        report.latency.merge(&latency);
        report.refused_latency.merge(&refused_latency);
        for (why, n) in refused {
            *report.refused.entry(why).or_default() += n;
        }
    }
    report.elapsed = started.elapsed();
    let name = format!(
        "{threads} threads x {depth} on their way, {:.2} s",
        report.elapsed.as_secs_f64()
    );
    group.looped(name, &before, report.ops);
    report
}

/// Sends `rate` commands of `load` a second across `senders` threads against
/// `group` for `duration`, timing every command from its scheduled due instant
/// and routing each command through `routes[partition]`.
pub fn group_open_loop(
    group: &LocalGroup,
    rate: u64,
    load: &Load,
    duration: Duration,
    senders: usize,
) -> Report {
    let load = *load;
    let rate = rate.max(1);
    let senders = senders.max(1);
    let total_scheduled = scheduled_count(duration, rate);
    let before = group.before_loop();
    let gate = PhaseGate::new(senders);
    let mut main_guard = GateGuard::new(&gate);
    let workers: Vec<_> = (0..senders)
        .map(|first| {
            let handles = group.handles.clone();
            let routes = group.routes.clone();
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                let mut guard = GateGuard::new(&gate);
                let mut latency = Histogram::new();
                let mut refused_latency = Histogram::new();
                let (mut ops, mut failed) = (0u64, 0u64);
                let mut refused = BTreeMap::new();
                let Some(started) = gate.worker_ready() else {
                    guard.disarm();
                    return (0, 0, latency, refused_latency, refused);
                };
                let give_up = started + duration + OPEN_LOOP_GRACE;
                let step = senders as u64;
                let mut next = first as u64;
                let mut idem = load.idem_keys();
                type WaitingCall = (Instant, usize, zr_runtime::Call<Outcome<Ledger>>);
                let mut waiting: Vec<VecDeque<WaitingCall>> = (0..handles[0].partitions())
                    .map(|_| VecDeque::new())
                    .collect();
                let mut outstanding = 0usize;
                let mut finish =
                    |partition: usize,
                     node: usize,
                     was_due: Instant,
                     call: zr_runtime::Call<Outcome<Ledger>>| {
                        let outcome = call.wait();
                        let took = was_due.elapsed().as_nanos() as u64;
                        hear(&routes, partition, node, &outcome);
                        if crate::accepted(&outcome) {
                            latency.record(took);
                            ops += 1;
                        } else {
                            refused_latency.record(took);
                            failed += 1;
                            crate::tally(&outcome, &mut refused);
                        }
                    };
                loop {
                    let now = Instant::now();
                    while next < total_scheduled {
                        let due = started + due_after(next, rate);
                        if due > now {
                            break;
                        }
                        let key = KeyBuf::new(next + 1, load.keys);
                        let partition = handles[0].partition_of(key.as_bytes()) as usize;
                        let node = routes[partition].load(Ordering::Relaxed);
                        let call = load.send(&handles[node], &key, &mut idem);
                        if call.is_ready() {
                            finish(partition, node, due, call);
                        } else {
                            waiting[partition].push_back((due, node, call));
                            outstanding += 1;
                        }
                        next = next.saturating_add(step);
                    }
                    for (partition, queue) in waiting.iter_mut().enumerate() {
                        while queue.front().is_some_and(|(_, _, call)| call.is_ready()) {
                            let (was_due, node, call) = queue.pop_front().expect("front");
                            outstanding -= 1;
                            finish(partition, node, was_due, call);
                        }
                    }
                    if (next >= total_scheduled && outstanding == 0) || Instant::now() >= give_up {
                        break;
                    }
                    if outstanding == 0 && next < total_scheduled {
                        let next_due = started + due_after(next, rate);
                        let wait = next_due.saturating_duration_since(Instant::now());
                        if wait > Duration::from_micros(200) {
                            std::thread::sleep((wait / 2).min(Duration::from_millis(1)));
                        } else {
                            std::hint::spin_loop();
                        }
                    } else {
                        std::hint::spin_loop();
                    }
                }
                let unissued = if next < total_scheduled {
                    (total_scheduled - next).div_ceil(step)
                } else {
                    0
                };
                if unissued > 0 {
                    failed += unissued;
                    *refused.entry("unsent".to_string()).or_default() += unissued;
                }
                if outstanding > 0 {
                    failed += outstanding as u64;
                    *refused.entry("unanswered".to_string()).or_default() += outstanding as u64;
                }
                gate.worker_done();
                guard.disarm();
                (ops, failed, latency, refused_latency, refused)
            })
        })
        .collect();
    if !gate.wait_all_ready() {
        main_guard.disarm();
        for worker in workers {
            let _ = worker.join().expect("a benchmark thread panicked");
        }
        panic!("a cluster open-loop thread exited before becoming ready");
    }
    let started = gate.release_start();
    if !gate.wait_all_done() {
        main_guard.disarm();
        for worker in workers {
            let _ = worker.join().expect("a benchmark thread panicked");
        }
        panic!("a cluster open-loop thread exited before completing the run");
    }
    let elapsed = started.elapsed();
    gate.release_finish();
    main_guard.disarm();

    let mut report = Report {
        name: format!(
            "cluster open loop: a group of {REPLICAS} on the loopback interface, {rate}/s from \
             {senders} threads, {load}"
        ),
        ops: 0,
        failed: 0,
        refused: BTreeMap::new(),
        elapsed,
        latency: Histogram::new(),
        refused_latency: Histogram::new(),
        at_most: None,
    };
    for worker in workers {
        let (ops, failed, latency, refused_latency, refused) =
            worker.join().expect("a benchmark thread panicked");
        report.ops += ops;
        report.failed += failed;
        report.latency.merge(&latency);
        report.refused_latency.merge(&refused_latency);
        for (why, n) in refused {
            *report.refused.entry(why).or_default() += n;
        }
    }
    let name = format!(
        "open loop {rate}/s from {senders} threads, {:.2} s",
        report.elapsed.as_secs_f64()
    );
    group.looped(name, &before, report.ops);
    report
}
