//! A replication group of three nodes on one machine, and the closed loop
//! that measures it.

use std::collections::BTreeMap;
use std::io;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_core::RefusalCode;
use zr_io::StdDir;
use zr_runtime::{
    DirStorage, GroupConfig, Handle, LinkConfig, LinkStats, Outcome, Runtime, TcpLinks,
};
use zr_testkit::Ledger;
use zr_testkit::ledger::Query;

use crate::{Counted, KeyBuf, Load, Report, keep_on_their_way, on_their_way_at_most};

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
pub fn group_loop(
    group: &LocalGroup,
    threads: usize,
    depth: usize,
    load: &Load,
    duration: Duration,
) -> Report {
    let load = *load;
    let started = Instant::now();
    let deadline = started + duration;
    let workers: Vec<_> = (0..threads.max(1))
        .map(|t| {
            let handles = group.handles.clone();
            let routes = group.routes.clone();
            std::thread::spawn(move || {
                let mut next = t as u64 * 1_000_003;
                let mut idem = load.idem_keys();
                keep_on_their_way(
                    depth,
                    deadline,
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
        at_most: Some(on_their_way_at_most(threads, depth)),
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
