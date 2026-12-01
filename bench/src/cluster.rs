//! A replication group of three nodes on one machine, and the closed loop
//! that measures it.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_core::RefusalCode;
use zr_io::StdDir;
use zr_runtime::{
    Call, DirStorage, GroupConfig, Handle, LinkConfig, LinkStats, Outcome, Runtime, TcpLinks,
};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Command, Query};

use crate::{KeyBuf, Report, accepted, tally};

/// How many nodes the group has.
pub const REPLICAS: usize = 3;

/// The identity of the group. A directory that a run left holds a group of
/// this identity, which a later run continues.
const CLUSTER_ID: u64 = 0x7a72_6265_6e63_6801;

/// How long [`LocalGroup::wait_ready`] waits before it asks again.
const READY_POLL: Duration = Duration::from_millis(5);

/// A replication group of three nodes on this machine: three runtimes,
/// each a replica of every partition, whose replicas talk over TCP on the
/// loopback interface.
pub struct LocalGroup {
    runtimes: Vec<Runtime<Ledger>>,
    handles: Vec<Handle<Ledger>>,
    links: Vec<Arc<TcpLinks>>,
    /// For each partition, the node its commands go to: the one that last
    /// answered for it, or that a refusal named.
    routes: Arc<[AtomicUsize]>,
}

impl LocalGroup {
    /// Starts a new group of three nodes of `partitions` partitions each.
    /// With no `dirs`, each node keeps its partitions in memory; otherwise
    /// node `n` keeps them in `dirs[n]`. A directory a run left is taken up
    /// where that run ended.
    pub fn start(partitions: u32, dirs: &[Arc<StdDir>]) -> io::Result<LocalGroup> {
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
        let mut group = LocalGroup {
            runtimes: Vec::new(),
            handles: Vec::new(),
            links: Vec::new(),
            routes: (0..partitions).map(|_| AtomicUsize::new(0)).collect(),
        };
        for (me, listener) in listeners.into_iter().enumerate() {
            let me = me as u16;
            let links = Arc::new(TcpLinks::new(
                me,
                listener,
                peers.clone(),
                LinkConfig::default(),
            )?);
            let mut cfg = GroupConfig::new(CLUSTER_ID, me, REPLICAS as u16);
            cfg.new_group = true;
            let builder = Runtime::builder(Ledger).partitions(partitions);
            let builder = match dirs.get(usize::from(me)) {
                Some(dir) => builder.storage(DirStorage::new(dir.clone())),
                None => builder.memory(),
            };
            let runtime = builder
                .group(cfg, links.clone())
                .start()
                .map_err(|e| io::Error::other(format!("node {me}: {e}")))?;
            group.handles.push(runtime.handle());
            group.runtimes.push(runtime);
            group.links.push(links);
        }
        Ok(group)
    }

    /// The handle of each node, by its number in the group.
    pub fn handles(&self) -> &[Handle<Ledger>] {
        &self.handles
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

    /// What the links of the three nodes did, added up.
    pub fn link_stats(&self) -> LinkStats {
        let mut sum = LinkStats::default();
        for links in &self.links {
            let s = links.stats();
            sum.sent += s.sent;
            sum.received += s.received;
            sum.dropped += s.dropped;
            sum.connects += s.connects;
            sum.refused += s.refused;
        }
        sum
    }

    /// Stops the three nodes.
    pub fn shutdown(self) {
        let LocalGroup {
            runtimes, handles, ..
        } = self;
        drop(handles);
        for runtime in runtimes {
            runtime.shutdown();
        }
    }
}

/// The node to send to after a `NotLeader` refusal from `node`: the one it
/// names, or the next.
fn next_node(node: usize, leader: Option<u16>) -> usize {
    match leader.map(usize::from) {
        Some(leader) if leader < REPLICAS && leader != node => leader,
        _ => (node + 1) % REPLICAS,
    }
}

/// Keeps `depth` commands on their way from each of `threads` threads for
/// `duration`, as [`closed_loop`](crate::closed_loop) does, against a
/// group: callers in this process send each command to the node that is
/// the primary of its partition, which commits it once a majority of the
/// group has it on its disk or, without directories, in its memory.
///
/// A command refused with `NotLeader` counts as failed, and sends the
/// partition's next commands to the node the refusal names, or to the
/// next node when it names none. Such a command may have been carried out
/// all the same, when the primary that took it stepped down before it was
/// answered.
pub fn group_loop(
    group: &LocalGroup,
    threads: usize,
    depth: usize,
    keys: u64,
    duration: Duration,
) -> Report {
    let started = Instant::now();
    let deadline = started + duration;
    let workers: Vec<_> = (0..threads.max(1))
        .map(|t| {
            let handles = group.handles.clone();
            let routes = group.routes.clone();
            std::thread::spawn(move || {
                let mut latency = Histogram::new();
                let (mut ops, mut failed) = (0u64, 0u64);
                let mut refused = BTreeMap::new();
                let mut next = t as u64 * 1_000_003;
                let mut waiting: VecDeque<Waiting> = VecDeque::new();
                loop {
                    let now = Instant::now();
                    if now < deadline {
                        while waiting.len() < depth.max(1) {
                            next += 1;
                            let key = KeyBuf::new(next, keys);
                            let partition = handles[0].partition_of(key.as_bytes()) as usize;
                            let node = routes[partition].load(Ordering::Relaxed);
                            let call = handles[node].command(key.as_bytes(), Command::Deposit(1));
                            waiting.push_back(Waiting {
                                sent: Instant::now(),
                                partition,
                                node,
                                call,
                            });
                        }
                    }
                    let Some(w) = waiting.pop_front() else {
                        break;
                    };
                    let outcome = w.call.wait();
                    latency.record(w.sent.elapsed().as_nanos() as u64);
                    ops += 1;
                    if !accepted(&outcome) {
                        failed += 1;
                        tally(&outcome, &mut refused);
                        if let Outcome::Refused(refusal) = &outcome
                            && refusal.code == RefusalCode::NotLeader
                        {
                            // Only the first of the threads to hear it moves
                            // the partition on.
                            let _ = routes[w.partition].compare_exchange(
                                w.node,
                                next_node(w.node, refusal.leader),
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            );
                        }
                    }
                }
                (ops, failed, latency, refused)
            })
        })
        .collect();
    let mut report = Report {
        name: format!(
            "cluster: a group of {REPLICAS} on the loopback interface, {threads} threads x \
             {depth} on their way, {keys} keys"
        ),
        ops: 0,
        failed: 0,
        refused: BTreeMap::new(),
        elapsed: Duration::ZERO,
        latency: Histogram::new(),
    };
    for worker in workers {
        let (ops, failed, latency, refused) = worker.join().expect("a benchmark thread panicked");
        report.ops += ops;
        report.failed += failed;
        report.latency.merge(&latency);
        for (why, n) in refused {
            *report.refused.entry(why).or_default() += n;
        }
    }
    report.elapsed = started.elapsed();
    report
}

/// A command of [`group_loop`] on its way.
struct Waiting {
    sent: Instant,
    partition: usize,
    /// The node it was sent to.
    node: usize,
    call: Call<Outcome<Ledger>>,
}
